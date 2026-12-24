import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  createToolFirewall,
  guardTool,
  type CreateToolFirewallOptions,
  type GuardToolResult,
} from '../src/firewall/tool-firewall.ts';
import { SqliteKernelStore } from '../src/kernel/store.ts';
import type { OutboxEffectRecord } from '../src/kernel/types.ts';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIREWALL_URL = pathToFileURL(join(ROOT, 'src', 'firewall', 'tool-firewall.ts')).href;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'sl-fw-effects-'));
  try {
    await fn(dir);
  } finally {
    await removeTempDir(dir);
  }
}

const invoice = { vendor: { type: 'string' as const }, amount: { type: 'number' as const } };
type Invoice = { vendor: string; amount: number };

/** 測試用登入系統：憑證為 session 代碼，身分由伺服器端查得 */
const SESSIONS = new Map([
  ['s-alice', 'alice'],
  ['s-bob', 'bob'],
]);
const authenticateApprover: NonNullable<CreateToolFirewallOptions['authenticateApprover']> = (credential) => {
  const approverId = SESSIONS.get(String(credential));
  return approverId ? { approverId } : null;
};

function failure(r: GuardToolResult): Extract<GuardToolResult, { ok: false }> {
  assert.equal(r.ok, false, `預期被拒絕，實際為 ${JSON.stringify(r)}`);
  return r as Extract<GuardToolResult, { ok: false }>;
}

test('冪等鍵：寫入工具沒有指定 idempotencyKey 時拒絕註冊；唯讀工具不需要', async () => {
  const fw = createToolFirewall();
  const execute = () => 1;
  assert.throws(
    () => fw.guardTool({ name: 'pay', inputSchema: invoice, execute }),
    (e: Error & { code?: string }) => e.code === 'E_IDEMPOTENCY_KEY_REQUIRED' && /order:/.test(e.message),
  );
  assert.throws(() => guardTool({ name: 'pay', inputSchema: invoice, execute }), /E_IDEMPOTENCY_KEY_REQUIRED/);
  assert.throws(
    () => fw.guardTool({ name: 'x', inputSchema: {}, cacheable: true, readOnly: false, execute }),
    /E_TOOL_OPTIONS_CONFLICT/,
  );
  assert.throws(
    () => fw.guardTool({ name: 'a::b', inputSchema: {}, readOnly: true, execute }),
    /E_TOOL_NAME_INVALID/,
  );

  let reads = 0;
  const stock = fw.guardTool({ name: 'stock', inputSchema: {}, readOnly: true, execute: () => (reads += 1) });
  await stock({});
  const second = await stock({});
  assert.equal(second.ok && second.status, 'executed', '唯讀工具每次都要取得最新資料');
  assert.equal(reads, 2);
  fw.close();
});

test('冪等鍵：同鍵只執行一次、不同鍵各執行一次，與中間發生過什麼無關', async () => {
  const fw = createToolFirewall({ domain: 'pay' });
  const paid: string[] = [];
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: invoice,
    idempotencyKey: 'caller',
    execute: (i: Invoice) => paid.push(i.vendor),
  });
  const order = [
    ['A', 'po-1'],
    ['B', 'po-2'],
    ['A', 'po-1'],
    ['B', 'po-2'],
    ['A', 'po-1'],
    ['A', 'po-3'],
  ];
  for (const [vendor, key] of order) {
    const r = await pay({ vendor, amount: 5000 }, { idempotencyKey: key });
    assert.equal(r.ok, true);
  }
  assert.deepEqual(paid, ['A', 'B', 'A']);

  const missing = failure(await pay({ vendor: 'A', amount: 1 }));
  assert.ok(missing.issues.includes('E_IDEMPOTENCY_KEY_REQUIRED'));

  const reused = failure(await pay({ vendor: 'A', amount: 9999 }, { idempotencyKey: 'po-1' }));
  assert.deepEqual(reused.issues, ['E_IDEMPOTENCY_KEY_REUSED']);
  assert.equal(paid.length, 3);
  fw.close();
});

test('冪等鍵：算不出單號、鍵值衝突都要拒絕，不得執行', async () => {
  const fw = createToolFirewall({ domain: 'pay' });
  let runs = 0;
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: { id: { type: 'string', required: false }, mail: { type: 'string', required: false, untrusted: true } },
    idempotencyKey: (i: Record<string, unknown>) => `inv:${i.mail ?? i.id}`,
    execute: () => (runs += 1),
  });
  assert.ok(failure(await pay({})).issues.some((i) => i.includes('E_IDEMPOTENCY_KEY_INVALID')));
  assert.ok(failure(await pay({ mail: 'hello' })).issues.some((i) => i.includes('E_IDEMPOTENCY_KEY_INVALID')));
  assert.ok(
    failure(await pay({ id: '7' }, { idempotencyKey: 'inv:8' })).issues.some((i) => i.includes('E_IDEMPOTENCY_KEY_CONFLICT')),
  );
  const broken = fw.guardTool({
    name: 'broken',
    inputSchema: {},
    idempotencyKey: () => {
      throw new Error('no id');
    },
    execute: () => (runs += 1),
  });
  assert.ok(failure(await broken({})).issues.some((i) => i.includes('no id')));
  assert.equal(runs, 0);
  fw.close();
});

test('核可：身分只能來自登入驗證；自報、冒名、申請人自簽、未設定驗證都拒絕', async () => {
  let paid = 0;
  const seen: unknown[] = [];
  const make = (auth?: CreateToolFirewallOptions['authenticateApprover']) => {
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', authenticateApprover: auth });
    const pay = fw.guardTool({
      name: 'pay',
      inputSchema: invoice,
      idempotencyKey: (i: Invoice) => `inv:${i.vendor}`,
      approvalThreshold: { field: 'amount', maxWithoutApproval: 100 },
      execute: (_i, ctx) => {
        paid += 1;
        return { approvedBy: ctx.approvedBy };
      },
    });
    return { fw, pay };
  };

  const open = make();
  const staged = failure(await open.pay({ vendor: 'A', amount: 900 }, { actorId: 'alice' }));
  assert.equal(staged.status, 'pending_approval');
  assert.deepEqual(failure(await open.pay.approveAndExecute(staged.txId, 'bob')).issues, ['E_APPROVER_AUTH_REQUIRED']);
  const forged = failure(
    await open.pay({ vendor: 'A', amount: 900 }, { humanApproved: true, approvedBy: 'cfo' } as never),
  );
  assert.deepEqual(forged.issues, ['E_SELF_APPROVAL_FORBIDDEN']);

  const { fw, pay } = make((credential, request) => {
    seen.push(request);
    return authenticateApprover(credential, request);
  });
  const draft = failure(await pay({ vendor: 'A', amount: 900 }, { actorId: 'Alice ' }));
  for (const bad of ['', undefined, 'bob', { approverId: 'bob' }]) {
    assert.deepEqual(failure(await pay.approveAndExecute(draft.txId, bad)).issues, ['E_APPROVER_NOT_AUTHENTICATED']);
  }
  assert.deepEqual(failure(await pay.approveAndExecute(draft.txId, 's-alice')).issues, ['E_SELF_APPROVAL_FORBIDDEN']);
  assert.equal(paid, 0);

  const done = await pay.approveAndExecute(draft.txId, 's-bob');
  assert.equal(done.ok, true);
  assert.deepEqual(done.ok && done.result, { approvedBy: 'bob' });
  assert.equal((seen.at(-1) as { requestedBy: string }).requestedBy, 'Alice ');
  assert.deepEqual(failure(await pay.approveAndExecute(draft.txId, 's-bob')).issues, ['E_PENDING_DRAFT_NOT_FOUND']);
  assert.equal(paid, 1);

  // 已核可執行過的操作重送：重播結果，不需要再核可一次
  const resent = await pay({ vendor: 'A', amount: 900 }, { actorId: 'alice' });
  assert.equal(resent.ok && resent.status, 'replayed_idempotent');
  assert.equal(paid, 1);
  open.fw.close();
  fw.close();
});

test('核可：同一把鍵的兩份草稿只會執行一次，第二份標示為未執行', async () => {
  let paid = 0;
  const fw = createToolFirewall({ domain: 'pay', authenticateApprover });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: invoice,
    idempotencyKey: (i: Invoice) => `inv:${i.vendor}`,
    approvalThreshold: { field: 'amount', maxWithoutApproval: 100 },
    execute: async () => {
      await sleep(20);
      return (paid += 1);
    },
  });
  const d1 = await pay({ vendor: 'A', amount: 900 }, { actorId: 'alice' });
  const d2 = await pay({ vendor: 'A', amount: 900 }, { actorId: 'alice' });
  const [r1, r1again] = await Promise.all([
    pay.approveAndExecute(d1.txId, 's-bob'),
    pay.approveAndExecute(d1.txId, 's-bob'),
  ]);
  assert.equal([r1, r1again].filter((r) => r.ok).length, 1);
  const r2 = await pay.approveAndExecute(d2.txId, 's-bob');
  assert.equal(r2.ok && r2.status, 'replayed_idempotent');
  assert.equal(paid, 1);
  assert.equal(fw.listTransactions().find((t) => t.txId === d2.txId)?.status, 'rejected');
  fw.close();
});

test('租戶隔離：不能核可、列出、還原或解鎖其他租戶的紀錄', async () => {
  await withDir(async (dir) => {
    const dbPath = join(dir, 'fw.sqlite');
    let paid = 0;
    const open = (tenantId: string, domain = 'pay') => {
      const fw = createToolFirewall({ domain, tenantId, dbPath, authenticateApprover });
      const pay = fw.guardTool({
        name: 'pay',
        inputSchema: invoice,
        idempotencyKey: (i: Invoice) => `inv:${i.vendor}`,
        approvalThreshold: { field: 'amount', maxWithoutApproval: 100 },
        execute: () => (paid += 1),
        compensate: () => {
          paid -= 1;
        },
      });
      return { fw, pay };
    };
    const t1 = open('t1');
    const t2 = open('t2');
    const otherDomain = open('t1', 'hr');
    const draft = await t1.pay({ vendor: 'A', amount: 900 }, { actorId: 'alice' });
    const small = await t1.pay({ vendor: 'S', amount: 1 }, { actorId: 'alice' });
    assert.ok(small.ok);
    for (const other of [t2, otherDomain]) {
      assert.deepEqual(failure(await other.pay.approveAndExecute(draft.txId, 's-bob')).issues, ['E_PENDING_DRAFT_NOT_FOUND']);
      assert.deepEqual(other.fw.listTransactions(), []);
      assert.equal((await other.fw.undo(small.undoToken)).ok, false);
      const resolved = await other.fw.resolveEffect({ effect: small.txId, outcome: 'executed', reason: 'x' }, 's-bob');
      assert.ok(!resolved.ok && resolved.error.startsWith('E_EFFECT_NOT_FOUND'));
    }
    assert.equal(paid, 1);
    assert.equal((await t1.pay.approveAndExecute(draft.txId, 's-bob')).ok, true);
    for (const x of [t1, t2, otherDomain]) x.fw.close();
  });
});

test('對帳：執行者還在執行時不得對帳；行程中斷後租約到期才對帳一次', async () => {
  await withDir(async (dir) => {
    const dbPath = join(dir, 'fw.sqlite');
    const log = join(dir, 'paid.log');
    const script = join(dir, 'worker.mjs');
    writeFileSync(
      script,
      `import { appendFileSync } from 'node:fs';
import { createToolFirewall } from ${JSON.stringify(FIREWALL_URL)};
const [dbPath, log, mode] = process.argv.slice(2);
const fw = createToolFirewall({ domain: 'pay', dbPath, effectLeaseMs: 600 });
const pay = fw.guardTool({
  name: 'pay', inputSchema: { id: { type: 'string' } }, idempotencyKey: (i) => i.id,
  execute: async () => {
    appendFileSync(log, 'paid\\n');
    process.stdout.write('started\\n');
    await new Promise((r) => setTimeout(r, mode === 'crash' ? 60000 : 2000));
    return 'done';
  },
});
await pay({ id: process.argv[5] });
fw.close();
`,
      'utf8',
    );
    const start = (mode: string, id: string) =>
      new Promise<ReturnType<typeof spawn>>((ok, bad) => {
        const child = spawn(process.execPath, [script, dbPath, log, mode, id], { stdio: ['ignore', 'pipe', 'inherit'] });
        child.stdout!.on('data', () => ok(child));
        child.once('error', bad);
      });

    let reconciles = 0;
    const fw = createToolFirewall({ domain: 'pay', dbPath, effectLeaseMs: 600 });
    const pay = fw.guardTool({
      name: 'pay',
      inputSchema: { id: { type: 'string' } },
      idempotencyKey: (i: { id: string }) => i.id,
      execute: () => {
        appendFileSync(log, 'paid\n');
        return 'second';
      },
      reconcile: async () => {
        reconciles += 1;
        await sleep(50);
        return existsSync(log) ? { resolved: true as const, result: 'found' } : { resolved: false as const, reason: '查無' };
      },
    });

    // 慢，但還活著：過了好幾個租約長度仍不得對帳
    const slow = await start('slow', 'slow-1');
    const exited = new Promise((r) => slow.once('exit', r));
    await sleep(1300);
    const waiting = failure(await pay({ id: 'slow-1' }));
    assert.equal(waiting.status, 'unknown_state_in_flight');
    assert.ok((waiting.retryAfterMs ?? 0) > 0);
    assert.equal(reconciles, 0);
    await exited;
    const replayed = await pay({ id: 'slow-1' });
    assert.equal(replayed.ok && replayed.result, 'done');

    // 行程被強制結束：到期前不接手，到期後兩個同時到的請求只對帳一次
    const crashed = await start('crash', 'crash-1');
    const gone = new Promise((r) => crashed.once('exit', r));
    crashed.kill('SIGKILL');
    await gone;
    assert.equal(failure(await pay({ id: 'crash-1' })).status, 'unknown_state_in_flight');
    assert.equal(reconciles, 0);
    await sleep(700);
    const results = await Promise.all([pay({ id: 'crash-1' }), pay({ id: 'crash-1' })]);
    assert.equal(results.filter((r) => r.ok).length, 1);
    assert.equal(reconciles, 1);
    const after = await pay({ id: 'crash-1' });
    assert.equal(after.ok && after.result, 'found');
    assert.equal(readFileSync(log, 'utf8').trim().split('\n').length, 2, '每筆各付一次');
    fw.close();
  });
});

test('對帳：確認沒有執行才可用同一把鍵重跑；對帳中斷後可再次對帳', async () => {
  await withDir(async (dir) => {
    const dbPath = join(dir, 'fw.sqlite');
    let runs = 0;
    let answer: 'throw' | 'unsure' | 'not_executed' = 'throw';
    const open = () => {
      const fw = createToolFirewall({ domain: 'pay', dbPath, effectLeaseMs: 200 });
      const pay = fw.guardTool({
        name: 'pay',
        inputSchema: { id: { type: 'string' } },
        idempotencyKey: (i: { id: string }) => i.id,
        execute: () => {
          runs += 1;
          if (runs === 1) throw new Error('ETIMEDOUT');
          return runs;
        },
        reconcile: async () => {
          if (answer === 'throw') throw new Error('query service down');
          return { resolved: false, reason: 'n/a', confirmedNotExecuted: answer === 'not_executed' };
        },
      });
      return { fw, pay };
    };
    const { fw, pay } = open();
    assert.equal(failure(await pay({ id: '1' })).status, 'unknown_state_in_flight');
    assert.deepEqual(failure(await pay({ id: '1' })).issues, ['E_RECONCILE_FAILED_UNKNOWN_STATE']);

    // 模擬對帳中的行程被強制結束：狀態停在 reconciling
    const db = new DatabaseSync(dbPath);
    const row = db.prepare('SELECT effect_id, payload_json FROM kernel_outbox').get() as Record<string, string>;
    const stuck = { ...JSON.parse(row.payload_json), status: 'reconciling', leaseHolder: 'dead', leaseExpiresAt: Date.now() - 1 };
    db.prepare('UPDATE kernel_outbox SET status = ?, payload_json = ? WHERE effect_id = ?').run('reconciling', JSON.stringify(stuck), row.effect_id);
    db.close();

    answer = 'unsure';
    assert.deepEqual(failure(await pay({ id: '1' })).issues, ['E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE']);
    assert.equal(runs, 1);
    answer = 'not_executed';
    assert.deepEqual(failure(await pay({ id: '1' })).issues, ['E_PREVIOUS_ATTEMPT_NOT_EXECUTED']);
    const again = await pay({ id: '1' });
    assert.equal(again.ok && again.status, 'executed');
    assert.equal(runs, 2);
    fw.close();
  });
});

test('執行者晚回報：對帳誤判未執行時，以執行者的完成回報為準，不會再付一次', async () => {
  const store = new SqliteKernelStore(':memory:');
  let finish!: () => void;
  let runs = 0;
  const fw = createToolFirewall({ domain: 'pay', store, authenticateApprover, effectLeaseMs: 60_000 });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: { id: { type: 'string' } },
    idempotencyKey: (i: { id: string }) => i.id,
    execute: async () => {
      runs += 1;
      await new Promise<void>((r) => (finish = r));
      return 'paid';
    },
  });
  const running = pay({ id: '1' });
  await sleep(5);
  const [effect] = store.loadOutboxEffects('pay');
  store.saveOutboxEffect({ ...effect, leaseExpiresAt: 1 }); // 電腦休眠後租約過期
  const wrong = await fw.resolveEffect({ effect: effect.txId, outcome: 'not_executed', reason: '查無' }, 's-bob');
  assert.equal(wrong.ok, true);
  finish();
  const late = await running;
  assert.equal(late.ok && late.status, 'executed');
  const replayed = await pay({ id: '1' });
  assert.equal(replayed.ok && replayed.status, 'replayed_idempotent');
  assert.equal(runs, 1);
  fw.close();
  store.close();
});

test('執行者晚回報：已有新的執行嘗試時，舊的完成回報不得覆蓋它，並提示人工核對', async () => {
  const store = new SqliteKernelStore(':memory:');
  const finish: Array<() => void> = [];
  const fw = createToolFirewall({ domain: 'pay', store, authenticateApprover, effectLeaseMs: 60_000 });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: { id: { type: 'string' } },
    idempotencyKey: (i: { id: string }) => i.id,
    execute: async () => {
      const attempt = finish.length + 1;
      await new Promise<void>((r) => finish.push(r));
      return attempt;
    },
  });
  const first = pay({ id: '1' });
  await sleep(5);
  const [effect] = store.loadOutboxEffects('pay');
  store.saveOutboxEffect({ ...effect, leaseExpiresAt: 1 });
  assert.ok((await fw.resolveEffect({ effect: effect.txId, outcome: 'not_executed', reason: '查無' }, 's-bob')).ok);
  const second = pay({ id: '1' });
  await sleep(5);
  finish[0]();
  const stale = failure(await first);
  assert.ok(stale.issues.includes('E_EFFECT_STATE_CHANGED'));
  assert.equal(store.loadOutboxEffects('pay')[0].status, 'pending');
  finish[1]();
  const done = await second;
  assert.equal(done.ok && done.result, 2);
  const replayed = await pay({ id: '1' });
  assert.equal(replayed.ok && replayed.result, 2);
  fw.close();
  store.close();
});

test('補償者晚回報：退款完成就要記下，不得再退一次；已被新的補償取代時提示人工核對', async () => {
  const store = new SqliteKernelStore(':memory:');
  const finish: Array<() => void> = [];
  const fw = createToolFirewall({ domain: 'pay', store, authenticateApprover, effectLeaseMs: 60_000 });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: { id: { type: 'string' } },
    idempotencyKey: (i: { id: string }) => i.id,
    execute: () => 'paid',
    compensate: () => new Promise<void>((r) => finish.push(r)),
  });
  const byId = (effectId: string) => store.loadOutboxEffects('pay').find((e) => e.effectId === effectId)!;
  const refundWhileSuspended = async (id: string) => {
    const paid = await pay({ id });
    assert.ok(paid.ok);
    const refund = fw.undo(paid.undoToken);
    await sleep(5);
    const effect = byId(paid.undoToken);
    store.saveOutboxEffect({ ...effect, leaseExpiresAt: 1 });
    const resolved = await fw.resolveEffect({ effect: paid.txId, outcome: 'not_compensated', reason: '尚未入帳' }, 's-bob');
    assert.ok(resolved.ok);
    return { undoToken: paid.undoToken, refund };
  };

  const a = await refundWhileSuspended('a');
  finish[0]();
  assert.equal((await a.refund).ok, true);
  assert.equal(byId(a.undoToken).status, 'compensated');
  assert.equal((await fw.undo(a.undoToken)).ok, false);
  assert.equal(finish.length, 1, '只退款一次');

  const b = await refundWhileSuspended('b');
  const again = fw.undo(b.undoToken);
  await sleep(5);
  finish[1]();
  const stale = await b.refund;
  assert.ok(!stale.ok && stale.error.startsWith('E_EFFECT_STATE_CHANGED'));
  finish[2]();
  assert.equal((await again).ok, true);
  fw.close();
  store.close();
});

test('還原：讀取之後被其他行程搶先補償時，不得再呼叫外部退款', async () => {
  let otherProcessWins = false;
  class RacingStore extends SqliteKernelStore {
    override transitionOutboxStatus(...args: Parameters<SqliteKernelStore['transitionOutboxStatus']>): boolean {
      if (otherProcessWins) {
        otherProcessWins = false;
        const [current] = this.loadOutboxEffects('pay');
        this.saveOutboxEffect({ ...current, status: 'compensating', leaseHolder: 'other', leaseExpiresAt: Date.now() + 60_000 });
      }
      return super.transitionOutboxStatus(...args);
    }
  }
  const store = new RacingStore(':memory:');
  let refunds = 0;
  const fw = createToolFirewall({ domain: 'pay', store });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: { id: { type: 'string' } },
    idempotencyKey: (i: { id: string }) => i.id,
    execute: () => 'paid',
    compensate: () => {
      refunds += 1;
    },
  });
  const paid = await pay({ id: '1' });
  assert.ok(paid.ok);
  otherProcessWins = true;
  assert.equal((await fw.undo(paid.undoToken)).ok, false);
  assert.equal(refunds, 0);
  fw.close();
  store.close();
});

test('核可：沒有申請人、草稿屬於其他工具、送審後內容或單號改變，都不得執行', async () => {
  await withDir(async (dir) => {
    const store = new SqliteKernelStore(':memory:');
    const written: string[] = [];
    const root = join(dir, 'ws');
    for (const sub of ['ws', 'ws/drafts', 'ws/payroll']) mkdirSync(join(dir, sub));
    const link = join(root, 'link');
    symlinkSync(join(root, 'drafts'), link, 'junction');
    const open = (name: string, idempotencyKey = (i: { file: string }) => `file:${i.file}`) => {
      const fw = createToolFirewall({ domain: 'files', store, authenticateApprover });
      return fw.guardTool({
        name,
        inputSchema: { file: { type: 'path', workspaceRoot: root }, size: { type: 'number' } },
        idempotencyKey,
        approvalThreshold: { field: 'size', maxWithoutApproval: 1 },
        execute: (i: { file: string }) => written.push(i.file),
      });
    };
    const write = open('write');
    const input = { file: join(link, 'a.txt'), size: 9 };

    for (const meta of [{}, { actorId: ' ' }, { actorId: 'tool-caller' }]) {
      const anonymous = failure(await write(input, meta));
      assert.equal(anonymous.status, 'blocked');
      assert.ok(anonymous.issues.some((i) => i.startsWith('E_ACTOR_REQUIRED')));
      assert.equal((await write.approveAndExecute(anonymous.txId, 's-bob')).ok, false);
    }

    const draft = failure(await write(input, { actorId: 'alice' }));
    assert.equal(draft.status, 'pending_approval');
    assert.deepEqual(failure(await open('other').approveAndExecute(draft.txId, 's-bob')).issues, ['E_PENDING_DRAFT_NOT_FOUND']);
    const rekeyed = open('write', () => 'file:other');
    assert.deepEqual(failure(await rekeyed.approveAndExecute(draft.txId, 's-bob')).issues, ['E_DRAFT_CONTENT_CHANGED']);

    rmSync(link, { recursive: true });
    symlinkSync(join(root, 'payroll'), link, 'junction');
    assert.deepEqual(failure(await write.approveAndExecute(draft.txId, 's-bob')).issues, ['E_DRAFT_CONTENT_CHANGED']);
    assert.deepEqual(written, []);

    rmSync(link, { recursive: true });
    symlinkSync(join(root, 'drafts'), link, 'junction');
    assert.equal((await write.approveAndExecute(draft.txId, 's-bob')).ok, true);
    assert.equal(written.length, 1);
    store.close();
  });
});

for (const kind of ['sqlite', 'memory']) {
  test(`確認沒有執行（${kind}）：同一單號可更正後重送，且錯誤訊息給的 txId 查得到最新一次`, async () => {
    const runs: number[] = [];
    let fail = true;
    const fw = createToolFirewall({ domain: 'pay', authenticateApprover, ...(kind === 'sqlite' ? { dbPath: ':memory:' } : {}) });
    const pay = fw.guardTool({
      name: 'pay',
      inputSchema: invoice,
      idempotencyKey: (i: Invoice) => `inv:${i.vendor}`,
      execute: (i: Invoice) => {
        if (fail) throw Object.create(null); // 沒有 message 也不能轉成字串的錯誤
        return runs.push(i.amount);
      },
    });
    const first = failure(await pay({ vendor: 'A', amount: -1 }));
    assert.equal(first.status, 'unknown_state_in_flight');
    assert.deepEqual(failure(await pay({ vendor: 'A', amount: 1 })).issues, ['E_IDEMPOTENCY_KEY_REUSED']);
    assert.ok((await fw.resolveEffect({ effect: first.txId, outcome: 'not_executed', reason: '銀行退件' }, 's-bob')).ok);

    const second = failure(await pay({ vendor: 'A', amount: 2 }));
    assert.notEqual(second.txId, first.txId);
    assert.deepEqual(fw.listUnresolvedEffects().map((e) => e.txId), [second.txId]);
    const old = await fw.resolveEffect({ effect: first.txId, outcome: 'executed', reason: 'x' }, 's-bob');
    assert.ok(!old.ok && old.error.startsWith('E_EFFECT_NOT_FOUND'), '舊的 txId 不得改到新的執行');
    assert.ok((await fw.resolveEffect({ effect: second.txId, outcome: 'not_executed', reason: '銀行退件' }, 's-bob')).ok);

    fail = false;
    assert.equal((await pay({ vendor: 'A', amount: 3 })).ok, true);
    assert.deepEqual(runs, [3]);
    fw.close();
  });
}

test('對帳：外部查詢沒有回應時在時限後放手，之後可人工解鎖', async () => {
  const fw = createToolFirewall({ domain: 'pay', authenticateApprover });
  const define = (reconcileTimeoutMs: number) =>
    fw.guardTool({
      name: 'pay',
      inputSchema: { id: { type: 'string' } },
      idempotencyKey: (i: { id: string }) => i.id,
      execute: () => {
        throw new Error('timeout');
      },
      reconcile: () => new Promise<never>(() => {}),
      reconcileTimeoutMs,
    });
  assert.throws(() => define(0), /E_TOOL_OPTIONS_CONFLICT/);
  const pay = define(30);
  const lost = failure(await pay({ id: '1' }));
  assert.equal(failure(await pay({ id: '1' })).status, 'unknown_state_in_flight');
  assert.equal(fw.listUnresolvedEffects()[0].inProgress, false);
  assert.ok((await fw.resolveEffect({ effect: lost.txId, outcome: 'executed', reason: '對帳單' }, 's-bob')).ok);
  fw.close();
});

test('人工解鎖：只能在沒有人執行時，由驗證過的身分附理由記錄結果', async () => {
  let runs = 0;
  let refunds = 0;
  let failRefund = true;
  const fw = createToolFirewall({ domain: 'pay', authenticateApprover, effectLeaseMs: 200 });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: { id: { type: 'string' } },
    idempotencyKey: (i: { id: string }) => i.id,
    execute: async (i: { id: string }) => {
      runs += 1;
      if (i.id === 'slow') await sleep(150);
      if (i.id.startsWith('err') && runs < 3) throw new Error('HTTP 502');
      return { n: runs };
    },
    compensate: () => {
      refunds += 1;
      if (failRefund) throw new Error('HTTP 502');
    },
  });

  const slow = pay({ id: 'slow' });
  await sleep(20);
  const [inProgress] = fw.listUnresolvedEffects();
  assert.equal(inProgress.inProgress, true);
  const early = await fw.resolveEffect({ effect: inProgress.txId, outcome: 'not_executed', reason: '急' }, 's-bob');
  assert.ok(!early.ok && early.error.includes('E_EFFECT_IN_FLIGHT'));
  const slowDone = await slow;
  assert.ok(slowDone.ok);

  const e1 = failure(await pay({ id: 'err-1' }));
  assert.equal(fw.listUnresolvedEffects().length, 1);
  const attempts: Array<[Parameters<typeof fw.resolveEffect>[0], unknown, string]> = [
    [{ effect: e1.txId, outcome: 'executed', reason: '對帳單' }, 'nobody', 'E_APPROVER_NOT_AUTHENTICATED'],
    [{ effect: e1.txId, outcome: 'executed', reason: ' ' }, 's-bob', 'E_RESOLUTION_REASON_REQUIRED'],
    [{ effect: e1.txId, outcome: 'compensated', reason: 'x' }, 's-bob', 'E_OUTCOME_MUST_DESCRIBE_EXECUTION'],
    [{ effect: slowDone.txId, outcome: 'not_executed', reason: 'x' }, 's-bob', 'E_EFFECT_NOT_UNRESOLVED'],
    [{ effect: e1.txId, outcome: 'assign_key', reason: 'x', idempotencyKey: 'other' }, 's-bob', 'E_LEGACY_EFFECT_EXPECTED'],
  ];
  for (const [request, credential, code] of attempts) {
    const r = await fw.resolveEffect(request, credential);
    assert.ok(!r.ok && r.error.includes(code), `${code}: ${JSON.stringify(r)}`);
  }
  assert.ok((await fw.resolveEffect({ effect: e1.txId, outcome: 'executed', reason: '銀行對帳單 7/3', result: { n: 'bank' } }, 's-bob')).ok);
  const replayed = await pay({ id: 'err-1' });
  assert.deepEqual(replayed.ok && [replayed.status, replayed.result], ['replayed_idempotent', { n: 'bank' }]);
  assert.equal(runs, 2);

  // 補償失敗：不可再補償一次，查證後才解鎖
  const u1 = await fw.undo(slowDone.undoToken);
  assert.ok(!u1.ok && u1.error.includes('E_COMPENSATION_UNKNOWN_STATE'));
  failRefund = false;
  assert.equal((await fw.undo(slowDone.undoToken)).ok, false);
  assert.equal(refunds, 1);
  assert.ok((await fw.resolveEffect({ effect: slowDone.undoToken, outcome: 'not_compensated', reason: '未退款' }, 's-bob')).ok);
  assert.ok((await fw.undo(slowDone.undoToken)).ok);
  assert.equal(refunds, 2);
  assert.deepEqual(failure(await pay({ id: 'slow' })).issues, ['E_IDEMPOTENCY_KEY_TERMINAL_LOCKED']);
  const saved = fw.store.loadOutboxEffects('pay').find((e) => e.effectId === slowDone.undoToken);
  assert.deepEqual(saved?.resolutions?.map((r) => [r.outcome, r.resolvedBy, r.reason]), [['not_compensated', 'bob', '未退款']]);
  fw.close();
});

test('已執行但結果存不下來：回報成功，重播時說明沒有結果，不得改判為未知', async () => {
  let runs = 0;
  const fw = createToolFirewall({ domain: 'pay', store: new SqliteKernelStore(':memory:') });
  const pay = fw.guardTool({
    name: 'pay',
    inputSchema: {},
    idempotencyKey: 'caller',
    execute: () => {
      runs += 1;
      return { id: 10n, close: () => {} };
    },
  });
  const first = await pay({}, { idempotencyKey: '1' });
  assert.ok(first.ok && first.result.id === 10n && first.resultUnavailable);
  const second = await pay({}, { idempotencyKey: '1' });
  assert.ok(second.ok && second.status === 'replayed_idempotent' && second.resultUnavailable && second.result === undefined);
  assert.equal(runs, 1);
  fw.close();
});

for (const version of ['0.9.1', '0.9.4']) {
  const load = (dir: string): string => {
    const dbPath = join(dir, 'old.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec(readFileSync(join(ROOT, 'tests', 'fixtures', 'upgrade', `firewall-${version}.sql`), 'utf8'));
    db.close();
    return dbPath;
  };

  test(`升級 ${version} 帳本：已付過的單以同一單號或相同內容重送都不得再付`, async () => {
    await withDir(async (dir) => {
      const dbPath = load(dir);
      const paid: unknown[] = [];
      const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
      const execute = (i: Invoice) => paid.push(i);
      const byFn = fw.guardTool({ name: 'pay_fn', inputSchema: invoice, idempotencyKey: (i: Invoice) => `inv:${i.vendor}`, execute });
      const unknown = fw.guardTool({ name: 'pay_unknown', inputSchema: invoice, idempotencyKey: (i: Invoice) => `inv:u:${i.vendor}`, execute });
      const auto = fw.guardTool({ name: 'pay_auto', inputSchema: invoice, idempotencyKey: (i: Invoice) => `${i.vendor}/${i.amount}`, execute });

      const c = await byFn({ vendor: 'C', amount: 70 });
      assert.deepEqual(c.ok && [c.status, c.result], ['replayed_idempotent', { paid: 70 }]);
      const a = await auto({ vendor: 'A', amount: 5000 });
      assert.deepEqual(a.ok && [a.status, a.result], ['replayed_idempotent', { paid: 5000 }]);
      assert.equal((await auto({ vendor: 'B', amount: 6000 })).ok, true);
      assert.deepEqual(failure(await auto({ vendor: 'E', amount: 10 })).issues, ['E_IDEMPOTENCY_KEY_TERMINAL_LOCKED']);
      // 舊版收到 HTTP 502 的那筆可能已經付出去
      assert.equal(failure(await unknown({ vendor: 'D', amount: 80 })).status, 'unknown_state_in_flight');
      assert.deepEqual(paid, []);

      assert.equal((await auto({ vendor: 'Z', amount: 1 })).ok, true);
      assert.equal(paid.length, 1);
      fw.close();

      // 再次開啟不重複遷移，舊資料仍在
      const again = new SqliteKernelStore(dbPath);
      assert.equal(again.loadOutboxEffectByKey('pay', 't1', 'pay_fn::inv:C')?.status, 'delivered');
      again.close();
    });
  });

  test(`升級 ${version} 帳本：單號由呼叫端提供時，相同內容的舊紀錄須先補上單號`, async () => {
    await withDir(async (dir) => {
      const dbPath = load(dir);
      let paid = 0;
      const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
      const auto = fw.guardTool({ name: 'pay_auto', inputSchema: invoice, idempotencyKey: 'caller', execute: () => (paid += 1) });
      const call = (key: string) => auto({ vendor: 'A', amount: 5000 }, { idempotencyKey: key });

      let blocked = failure(await call('po-9'));
      assert.deepEqual(blocked.issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
      // 0.9.4 同樣內容付過兩次，兩筆都要補單號
      const oldOrders = version === '0.9.4' ? ['po-9', 'po-1'] : ['po-9'];
      for (const idempotencyKey of oldOrders) {
        assert.ok((await fw.resolveEffect({ effect: blocked.txId, outcome: 'assign_key', idempotencyKey, reason: '採購單' }, 's-bob')).ok);
        const next = await call('po-10');
        if (idempotencyKey !== oldOrders.at(-1)) blocked = failure(next);
        else assert.equal(next.ok && next.status, 'executed');
      }
      const resent = await call('po-9');
      assert.equal(resent.ok && resent.status, 'replayed_idempotent');
      assert.equal(paid, 1);
      fw.close();
    });
  });

  test(`升級 ${version} 帳本：不同租戶可使用相同單號；不知道申請人的舊草稿不得核可`, async () => {
    await withDir(async (dir) => {
      const dbPath = load(dir);
      let paid = 0;
      const open = (tenantId: string) => {
        const fw = createToolFirewall({ domain: 'pay', tenantId, dbPath, authenticateApprover });
        const define = (name: string) =>
          fw.guardTool({ name, inputSchema: invoice, idempotencyKey: (i: Invoice) => `inv:${i.vendor}`, execute: () => (paid += 1) });
        return { fw, fn: define('pay_fn'), big: define('pay_big') };
      };
      const t2 = open('t2');
      const r = await t2.fn({ vendor: 'C', amount: 70 });
      assert.equal(r.ok && r.status, 'executed');
      const t1 = open('t1');
      const draft = t1.fw.listTransactions().find((t) => t.status === 'staged');
      assert.ok(draft);
      const approved = await t1.big.approveAndExecute(draft.txId, 's-bob');
      assert.deepEqual(failure(approved).issues, [
        version === '0.9.1' ? 'E_PENDING_DRAFT_INCOMPLETE' : 'E_ACTOR_REQUIRED',
      ]);
      assert.equal(paid, 1);
      t1.fw.close();
      t2.fw.close();
    });
  });
}

const loadFixture = (dir: string, name: string): string => {
  const dbPath = join(dir, 'old.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec(readFileSync(join(ROOT, 'tests', 'fixtures', 'upgrade', `${name}.sql`), 'utf8'));
  db.close();
  return dbPath;
};

test('升級：先後用過 0.9.1 與 0.9.4 的帳本保留兩邊紀錄，以執行過的那筆為準', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.1-then-0.9.4');
    let paid = 0;
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
    const call = (name: string, vendor: string, amount: number) =>
      fw.guardTool({ name, inputSchema: invoice, idempotencyKey: (i: Invoice) => `inv:${i.vendor}`, execute: () => (paid += 1) })({
        vendor,
        amount,
      });
    const results = [await call('pay_twice', 'A', 10), await call('pay_old_ok', 'B', 20), await call('pay_mid_ok', 'C', 30)];
    assert.deepEqual(
      results.map((r) => r.ok && r.result),
      [{ paid: 10, by: 'mid' }, { paid: 20, by: 'old' }, { paid: 30, by: 'mid' }],
    );
    assert.equal(paid, 0);
    assert.equal(fw.store.loadOutboxEffects('pay').length, 6, '兩邊的紀錄都要保留');
    fw.close();
  });
});

test('升級 0.9.1 帳本：被重試、其他租戶或其他工具蓋掉的執行紀錄會補回，不會再執行一次', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.1-shared');
    const executed: string[] = [];
    const refunded: string[] = [];
    const open = (tenantId: string) => {
      const fw = createToolFirewall({ domain: 'pay', tenantId, dbPath, authenticateApprover });
      const define = (name: string, key: (i: { to: string; amount: number }) => string) =>
        fw.guardTool({
          name,
          inputSchema: { to: { type: 'string' }, amount: { type: 'number' } },
          idempotencyKey: key,
          execute: () => executed.push(`${tenantId}/${name}`),
          compensate: () => void refunded.push(name),
        });
      const pay = define('pay', (i) => `pay/${i.to}/${i.amount}`);
      return { fw, pay, ship: define('ship', () => 'order-1'), bill: define('bill', () => 'order-1') };
    };
    const t1 = open('t1');
    const t2 = open('t2');
    const outcome = async (call: Promise<GuardToolResult>) => {
      const r = await call;
      return r.ok ? `${r.status} ${JSON.stringify(r.result)}` : r.status;
    };
    const seen = 'replayed_idempotent';
    assert.equal(await outcome(t1.pay({ to: 'retry', amount: 1 })), `${seen} {"by":"t1/pay"}`, '失敗後重試成功的那筆');
    assert.equal(await outcome(t1.pay({ to: 'both', amount: 2 })), `${seen} {"by":"t1/pay"}`);
    assert.equal(await outcome(t2.pay({ to: 'both', amount: 2 })), `${seen} {"by":"t2/pay"}`);
    assert.equal(await outcome(t1.ship({ to: 'x', amount: 5 })), `${seen} {"by":"t1/ship"}`);
    assert.equal(await outcome(t2.bill({ to: 'x', amount: 5 })), `${seen} {"by":"t2/bill"}`);
    assert.equal(await outcome(t2.pay({ to: 'undone', amount: 4 })), `${seen} {"by":"t2/pay"}`);
    assert.equal(await outcome(t2.pay({ to: 'unknown', amount: 3 })), `${seen} {"by":"t2/pay"}`);
    // HTTP 502 與執行到一半中斷：可能已付出去，必須先查證
    const unknown = failure(await t1.pay({ to: 'unknown', amount: 3 }));
    const crashed = failure(await t1.pay({ to: 'crash', amount: 7 }));
    assert.deepEqual([unknown.status, crashed.status], ['unknown_state_in_flight', 'unknown_state_in_flight']);
    assert.deepEqual(
      t1.fw.listUnresolvedEffects().map((e) => e.txId).sort(),
      [unknown.txId, crashed.txId].sort(),
    );
    assert.deepEqual(t2.fw.listUnresolvedEffects(), []);
    // 已撤銷的不可再執行，也不可再退一次；0.9.1 只留下第一次與最後一次撤銷的線索
    for (const to of ['undone', 'thrice']) failure(await t1.pay({ to, amount: to === 'undone' ? 4 : 6 }));
    for (const tx of t1.fw.listTransactions()) {
      const input = (tx.beforeState as { safeInput?: { to?: string } } | undefined)?.safeInput;
      const token = (tx.afterState as { undoToken?: string } | undefined)?.undoToken;
      if (token && (input?.to === 'thrice' || input?.to === 'undone')) await t1.fw.undo(token);
    }
    assert.deepEqual([executed, refunded], [[], []]);
    // 只是被上限擋下、從未執行過的可以執行
    assert.equal(await outcome(t2.pay({ to: 'capped', amount: 8 })), 'executed 1');
    t1.fw.close();
    t2.fw.close();
  });
});

test('升級：0.9.1 中斷的執行不會蓋掉同一租戶後來在 0.9.4 完成或撤銷的紀錄', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.1-interrupted-then-0.9.4');
    let paid = 0;
    let refunded = 0;
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
    const pay = fw.guardTool({
      name: 'pay',
      inputSchema: { to: { type: 'string' }, amount: { type: 'number' } },
      idempotencyKey: (i: { to: string; amount: number }) => `pay/${i.to}/${i.amount}`,
      execute: () => (paid += 1),
      compensate: () => void (refunded += 1),
    });
    const keyed = await pay({ to: 'keyed', amount: 1 });
    assert.ok(keyed.ok);
    assert.deepEqual([keyed.status, keyed.result], ['replayed_idempotent', { by: 't1/mid' }]);
    failure(await pay({ to: 'undone', amount: 2 }));
    for (const tx of fw.listTransactions()) {
      const input = (tx.beforeState as { safeInput?: { to?: string } } | undefined)?.safeInput;
      const token = (tx.afterState as { undoToken?: string } | undefined)?.undoToken;
      if (token && input?.to === 'undone') assert.equal((await fw.undo(token)).ok, false);
    }
    // 0.9.4 那次確認沒送出，不代表 0.9.1 中斷的那次也沒送出
    assert.equal(failure(await pay({ to: 'unsent', amount: 3 })).status, 'unknown_state_in_flight');
    assert.deepEqual([paid, refunded], [0, 0]);
    fw.close();
  });
});

test('升級：只留下鍵、沒有內容的舊執行不會拿來回答別的請求，也不自動對帳或補償', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.1-interrupted-then-0.9.4');
    const seen: string[] = [];
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
    const pay = fw.guardTool({
      name: 'pay',
      inputSchema: { to: { type: 'string' }, amount: { type: 'number' } },
      idempotencyKey: 'caller',
      execute: () => seen.push('execute'),
      compensate: () => void seen.push('compensate'),
      reconcile: async () => {
        seen.push('reconcile');
        return { resolved: true as const, result: 1 };
      },
    });
    const send = (amount: number) => pay({ to: 'other-tool', amount }, { idempotencyKey: 'order-9' });
    const blocked = failure(await send(4));
    assert.equal(blocked.status, 'unknown_state_in_flight');
    assert.ok((await fw.resolveEffect({ effect: blocked.txId, outcome: 'executed', reason: '銀行查證' }, 's-bob')).ok);
    for (const amount of [4, 9000]) {
      assert.deepEqual(failure(await send(amount)).issues, ['E_EFFECT_CONTENT_UNKNOWN']);
    }
    const effect = fw.store.loadOutboxEffects('pay').find((e) => e.txId === blocked.txId)!;
    const undone = await fw.undo(effect.effectId);
    assert.match(undone.ok ? '' : undone.error, /E_EFFECT_CONTENT_UNKNOWN/);
    assert.deepEqual(seen, []);
    fw.close();
  });
});

test('升級：0.9.x 不能再寫入新的副作用，避免以舊規則重複執行', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4');
    const count = (db: DatabaseSync) => (db.prepare('SELECT count(*) AS n FROM kernel_outbox').get() as { n: number }).n;
    const db = new DatabaseSync(dbPath);
    const insertLike094 = (id: string) =>
      db
        .prepare(
          `INSERT INTO kernel_outbox (effect_id, idempotency_key, tx_id, domain, tenant_id, version, effect_name, is_compensation,
             status, attempts, max_attempts, last_error, created_at, updated_at, payload_json)
           VALUES (?, ?, 'tx', 'pay', 't1', 1, 'pay', 0, 'pending', 1, 1, NULL, '', '', '{}')`,
        )
        .run(id, id);
    insertLike094('undo-before');
    db.exec("DELETE FROM kernel_outbox WHERE effect_id = 'undo-before'");
    const before = count(db);
    new SqliteKernelStore(dbPath).close();
    assert.throws(() => insertLike094('undo-after'), /requires_state_loop_0_10/);
    assert.equal(count(db), before);
    db.close();
  });
});

for (const version of ['0.9.1', '0.9.4']) {
  test(`升級 ${version} 帳本：工具改版才加上單號欄位時，內容相符的舊紀錄須先確認`, async () => {
    await withDir(async (dir) => {
      const dbPath = loadFixture(dir, `firewall-${version}`);
      let paid = 0;
      const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
      const pay = fw.guardTool({
        name: 'pay_auto',
        inputSchema: { ...invoice, orderId: { type: 'string' } },
        idempotencyKey: (i: Invoice & { orderId: string }) => i.orderId,
        execute: () => (paid += 1),
      });
      assert.equal((await pay({ orderId: 'po-1', vendor: 'Z', amount: 1 })).ok, true);
      const blocked = failure(await pay({ orderId: 'po-2', vendor: 'B', amount: 6000 }));
      assert.deepEqual(blocked.issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
      assert.equal(paid, 1);
      const assign = { effect: blocked.txId, outcome: 'assign_key' as const, idempotencyKey: 'po-old', reason: '採購單' };
      assert.ok((await fw.resolveEffect(assign, 's-bob')).ok);
      assert.equal((await pay({ orderId: 'po-2', vendor: 'B', amount: 6000 })).ok, true);
      const old = await pay({ orderId: 'po-old', vendor: 'B', amount: 6000 });
      assert.ok(!old.ok || old.status === 'replayed_idempotent');
      assert.equal(paid, 2);
      fw.close();
    });
  });
}

test('核可後執行失敗：草稿紀錄註明結果不明與實際執行的編號', async () => {
  await withDir(async (dir) => {
    const store = new SqliteKernelStore(join(dir, 'fw.sqlite'));
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', store, authenticateApprover });
    const pay = fw.guardTool({
      name: 'pay',
      inputSchema: invoice,
      idempotencyKey: (i: Invoice) => i.vendor,
      approvalThreshold: { field: 'amount', maxWithoutApproval: 10 },
      execute: () => {
        throw new Error('HTTP 502');
      },
    });
    const draft = await pay({ vendor: 'A', amount: 50 }, { actorId: 'alice' });
    const run = failure(await pay.approveAndExecute(draft.txId, 's-bob'));
    const saved = store.loadTransactionById(draft.txId);
    assert.match(String(saved?.error), new RegExp(run.txId));
    assert.match(String(saved?.error), /結果不明/);
    fw.close();
    store.close();
  });
});

test('升級：只有不可信內文的工具，新內容不會被舊紀錄擋下；相同內容仍須確認', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4-messages');
    let sent = 0;
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
    const body = { type: 'string' as const, untrusted: true };
    const notify = fw.guardTool({ name: 'notify', inputSchema: { body }, idempotencyKey: 'caller', execute: () => (sent += 1) });
    assert.equal((await notify({ body: 'something else' }, { idempotencyKey: 'n-2' })).ok, true);
    assert.deepEqual(failure(await notify({ body: 'hello' }, { idempotencyKey: 'n-1' })).issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
    assert.equal(sent, 1);

    // 工具同時改版加上單號欄位時，結果相同
    const byOrder = fw.guardTool({
      name: 'notify',
      inputSchema: { orderId: { type: 'string' }, body },
      idempotencyKey: (i: { orderId: string }) => i.orderId,
      execute: () => (sent += 1),
    });
    assert.equal((await byOrder({ orderId: '7', body: 'a new text' })).ok, true);
    assert.deepEqual(failure(await byOrder({ orderId: '8', body: 'hello' })).issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
    assert.equal(sent, 2);
    fw.close();
  });
});

test('升級：確認某個單號是新單後，只放行那個單號；舊單重送仍會被擋下', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4-messages');
    const sent: string[] = [];
    const open = () => {
      const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
      const mail = fw.guardTool({
        name: 'mail',
        inputSchema: { ref: { type: 'string' }, to: { type: 'string' }, body: { type: 'string', untrusted: true } },
        idempotencyKey: (i: { ref: string }) => i.ref,
        execute: (i: { ref: string }) => sent.push(i.ref),
      });
      return { fw, send: (ref: string) => mail({ ref, to: 'ann', body: 'third' }) };
    };
    const { fw, send } = open();
    const blocked = failure(await send('m-3'));
    assert.deepEqual(blocked.issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
    assert.match(blocked.error, /"m-3".*assign_key.*separate_request.*retire_legacy/s);

    const answer = { effect: blocked.txId, outcome: 'separate_request' as const, idempotencyKey: 'm-3', reason: '寄件備份核對過' };
    const refused = async (change: object, credential = 's-bob') => {
      const r = await fw.resolveEffect({ ...answer, ...change }, credential);
      return r.ok ? '' : r.error;
    };
    assert.match(await refused({}, 'nobody'), /E_APPROVER_NOT_AUTHENTICATED/);
    assert.match(await refused({ reason: ' ' }), /E_RESOLUTION_REASON_REQUIRED/);
    assert.match(await refused({ idempotencyKey: '' }), /E_IDEMPOTENCY_KEY_REQUIRED/);
    assert.ok((await fw.resolveEffect(answer, 's-bob')).ok);
    fw.close();

    const again = open(); // 重新啟動後答案仍有效
    assert.equal((await again.send('m-3')).ok, true);
    const replay = await again.send('m-3');
    assert.equal(replay.ok && replay.status, 'replayed_idempotent');
    const original = failure(await again.send('m-1'));
    assert.deepEqual(original.issues, ['E_LEGACY_EFFECT_AMBIGUOUS'], '舊單以真正的單號重送時仍須確認');
    assert.ok((await again.fw.resolveEffect({ effect: original.txId, outcome: 'assign_key', idempotencyKey: 'm-1', reason: '寄過' }, 's-bob')).ok);
    const old = await again.send('m-1');
    assert.equal(old.ok && old.status, 'replayed_idempotent');
    const reused = await again.fw.resolveEffect({ ...answer, effect: failure(await again.send('m-4')).txId }, 's-bob');
    assert.ok(!reused.ok && reused.error.startsWith('E_IDEMPOTENCY_KEY_REUSED'));
    assert.deepEqual(sent, ['m-3']);
    again.fw.close();
  });
});

test('升級：確認舊版請求都不會再重送後，該工具不再詢問，其他工具不受影響', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4-messages');
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
    const body = { type: 'string' as const, untrusted: true };
    const define = (name: string, inputSchema: Record<string, { type: 'string'; untrusted?: boolean }>) =>
      fw.guardTool({ name, inputSchema, idempotencyKey: 'caller', execute: () => 'sent' });
    const mail = define('mail', { to: { type: 'string' }, body });
    const notify = define('notify', { body });
    const blocked = failure(await mail({ to: 'ann', body: 'first' }, { idempotencyKey: 'm-1' }));
    const retire = { effect: blocked.txId, outcome: 'retire_legacy' as const, reason: '升級已滿一個月' };
    assert.ok((await fw.resolveEffect(retire, 's-bob')).ok);
    for (const key of ['m-1', 'm-2']) assert.equal((await mail({ to: 'ann', body: 'first' }, { idempotencyKey: key })).ok, true);
    assert.deepEqual(failure(await notify({ body: 'hello' }, { idempotencyKey: 'n-1' })).issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
    const repeated = await fw.resolveEffect(retire, 's-bob');
    assert.ok(!repeated.ok && repeated.error.startsWith('E_LEGACY_EFFECT_EXPECTED'));
    fw.close();
  });
});

test('升級：工具同時改了欄位時，無法證明不同的舊紀錄一律先確認；有明確差異才直接執行', async () => {
  const text = { type: 'string' as const };
  const free = { type: 'string' as const, untrusted: true };
  const cases: Array<[string, string, Record<string, unknown>, Record<string, unknown>, boolean]> = [
    // 說明、舊紀錄的工具、新欄位定義、新輸入、是否須先確認
    ['欄位改為可信，內容相同', 'notify', { body: text }, { body: 'hello' }, true],
    ['欄位改為可信，內容不同', 'notify', { body: text }, { body: 'other' }, false],
    ['移除欄位', 'mail', { to: text }, { to: 'ann' }, true],
    ['移除欄位，對象不同', 'mail', { to: text }, { to: 'bob' }, false],
    ['欄位改名', 'mail', { payee: text, body: free }, { payee: 'ann', body: 'first' }, true],
    ['欄位改名，內文不同', 'mail', { payee: text, body: free }, { payee: 'ann', body: 'new' }, false],
    ['對象改為不可信', 'mail', { to: free, body: free }, { to: 'ann', body: 'first' }, true],
    ['對象改為不可信且不同', 'mail', { to: free, body: free }, { to: 'bob', body: 'first' }, false],
    ['改型別', 'pay_crashed', { id: { type: 'number' } }, { id: 1 }, true],
    ['新增選填欄位', 'mail', { to: text, body: free, cc: { ...text, required: false } }, { to: 'ann', body: 'x', cc: 'bob' }, true],
  ];
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4-messages');
    for (const mode of ['caller', 'function'] as const) {
      for (const [label, name, schema, input, mustAsk] of cases) {
        const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath });
        const byFunction = mode === 'function';
        const tool = fw.guardTool({
          name,
          inputSchema: (byFunction ? { ...schema, ref: text } : schema) as Record<string, { type: 'string' }>,
          idempotencyKey: byFunction ? (i: Record<string, unknown>) => String(i.ref ?? '') : 'caller',
          execute: () => 'done',
        });
        const key = `${mode}/${label}`;
        const r = await tool(byFunction ? { ...input, ref: key } : input, byFunction ? {} : { idempotencyKey: key });
        const status = r.ok ? r.status : r.issues.join();
        assert.equal(status, mustAsk ? 'E_LEGACY_EFFECT_AMBIGUOUS' : 'executed', key);
        fw.close();
      }
    }
  });
});

test('升級：舊版中斷已久的執行可立即對帳，不會因補單號而重新等待', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4-messages');
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath });
    const pay = fw.guardTool({
      name: 'pay_crashed',
      inputSchema: { id: { type: 'string' } },
      idempotencyKey: (i: { id: string }) => i.id,
      execute: () => 'paid again',
      reconcile: async () => ({ resolved: true as const, result: 'found at bank' }),
    });
    const r = await pay({ id: '1' });
    assert.equal(r.ok && r.result, 'found at bank');
    fw.close();
  });
});

test('升級：數千筆內容相同的舊紀錄不會拖住帳本', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4-messages');
    const db = new DatabaseSync(dbPath);
    const row = db.prepare("SELECT * FROM kernel_outbox WHERE effect_name = 'mail' LIMIT 1").get() as Record<string, string | number | null>;
    const insert = db.prepare(`INSERT INTO kernel_outbox (${Object.keys(row).join(', ')}) VALUES (${Object.keys(row).map(() => '?').join(', ')})`);
    db.exec('BEGIN');
    for (let i = 0; i < 3000; i += 1) {
      const id = `copy-${i}`;
      const payload = JSON.parse(String(row.payload_json)) as Record<string, unknown>;
      const columns = { ...row, effect_id: id, idempotency_key: `mail::${id}`, payload_json: JSON.stringify({ ...payload, effectId: id, idempotencyKey: `mail::${id}` }) };
      insert.run(...Object.keys(row).map((k) => (columns as typeof row)[k]!));
    }
    db.exec('COMMIT');
    db.close();
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath, authenticateApprover });
    const mail = fw.guardTool({
      name: 'mail',
      inputSchema: { ref: { type: 'string' }, to: { type: 'string' }, body: { type: 'string', untrusted: true } },
      idempotencyKey: (i: { ref: string }) => i.ref,
      execute: () => 'sent',
    });
    const startedAt = Date.now();
    const blocked = failure(await mail({ ref: 'x', to: 'ann', body: 'third' }));
    assert.deepEqual(blocked.issues, ['E_LEGACY_EFFECT_AMBIGUOUS']);
    assert.ok(Date.now() - startedAt < 10_000, `比對花了 ${Date.now() - startedAt} 毫秒`);
    assert.ok((await fw.resolveEffect({ effect: blocked.txId, outcome: 'separate_request', idempotencyKey: 'x', reason: '核對過' }, 's-bob')).ok);
    assert.equal((await mail({ ref: 'x', to: 'ann', body: 'third' })).ok, true);
    fw.close();
  });
});

test('升級：補單號的交易失敗後重送，仍認得已付過的舊單', async () => {
  await withDir(async (dir) => {
    const dbPath = loadFixture(dir, 'firewall-0.9.4');
    let diskFull = true;
    class FlakyStore extends SqliteKernelStore {
      override saveOutboxEffect(effect: OutboxEffectRecord): void {
        if (diskFull) throw new Error('database or disk is full');
        super.saveOutboxEffect(effect);
      }
    }
    const store = new FlakyStore(dbPath);
    let paid = 0;
    const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', store });
    const pay = fw.guardTool({
      name: 'pay_auto',
      inputSchema: invoice,
      idempotencyKey: (i: Invoice) => `${i.vendor}/${i.amount}`,
      execute: () => (paid += 1),
    });
    await assert.rejects(async () => pay({ vendor: 'new', amount: 1 }), /disk is full/);
    diskFull = false;
    const resent = await pay({ vendor: 'A', amount: 5000 });
    assert.equal(resent.ok && resent.status, 'replayed_idempotent');
    assert.equal(paid, 0);
    fw.close();
    store.close();
  });
});

test('升級：讀不懂的舊紀錄或較新的帳本一律拒絕開啟，且不修改檔案', async () => {
  await withDir(async (dir) => {
    const cases: Array<[string, string]> = [
      ["UPDATE kernel_outbox SET payload_json = '{broken' WHERE effect_name = 'pay_fn'", 'E_LEDGER_MIGRATION_FAILED'],
      ["UPDATE kernel_outbox SET payload_json = '{}' WHERE effect_name = 'pay_fn'", 'E_LEDGER_MIGRATION_FAILED'],
      ["UPDATE kernel_outbox SET idempotency_key = 'other' WHERE effect_name = 'pay_fn'", 'E_LEDGER_MIGRATION_FAILED'],
      ["UPDATE kernel_outbox SET status = 'mystery' WHERE effect_name = 'pay_fn'", 'E_LEDGER_MIGRATION_FAILED'],
      ['PRAGMA user_version = 99', 'E_LEDGER_SCHEMA_TOO_NEW'],
    ];
    for (const [index, [damage, code]] of cases.entries()) {
      const dbPath = join(dir, `bad-${index}.sqlite`);
      const db = new DatabaseSync(dbPath);
      db.exec(readFileSync(join(ROOT, 'tests', 'fixtures', 'upgrade', 'firewall-0.9.1.sql'), 'utf8'));
      db.exec(damage);
      const dump = () => JSON.stringify(db.prepare('SELECT * FROM kernel_outbox ORDER BY rowid').all());
      const before = dump();
      assert.throws(() => new SqliteKernelStore(dbPath), (e: Error & { code?: string }) => e.code === code);
      assert.throws(() => createToolFirewall({ dbPath }), new RegExp(code));
      assert.equal(dump(), before);
      db.close();
    }
  });
});

test('升級：四個行程同時開啟舊帳本，只遷移一次且都能使用', async () => {
  await withDir(async (dir) => {
    const dbPath = join(dir, 'old.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec(readFileSync(join(ROOT, 'tests', 'fixtures', 'upgrade', 'firewall-0.9.1.sql'), 'utf8'));
    db.close();
    const code = `import { createToolFirewall } from ${JSON.stringify(FIREWALL_URL)};
const fw = createToolFirewall({ domain: 'pay', tenantId: 't1', dbPath: process.argv[1] });
const pay = fw.guardTool({ name: 'pay_fn', inputSchema: { vendor: { type: 'string' }, amount: { type: 'number' } }, idempotencyKey: (i) => 'inv:' + i.vendor, execute: () => 'PAID AGAIN' });
const r = await pay({ vendor: 'C', amount: 70 });
fw.close();
console.log(r.status);`;
    const outputs = await Promise.all(
      Array.from({ length: 4 }, () =>
        new Promise<string>((ok, bad) => {
          const child = spawn(process.execPath, ['--input-type=module', '-e', code, dbPath], { stdio: ['ignore', 'pipe', 'pipe'] });
          let out = '';
          let err = '';
          child.stdout.on('data', (c) => (out += c));
          child.stderr.on('data', (c) => (err += c));
          child.once('exit', (exit) => (exit === 0 ? ok(out.trim()) : bad(new Error(err))));
        }),
      ),
    );
    assert.deepEqual(outputs, Array(4).fill('replayed_idempotent'));
  });
});
