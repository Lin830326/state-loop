import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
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

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIREWALL_URL = pathToFileURL(join(ROOT, 'src', 'firewall', 'tool-firewall.ts')).href;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'sl-fw-effects-'));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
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

  test(`升級 ${version} 帳本：不同租戶可使用相同單號；待核可草稿不會被當成已執行`, async () => {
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
      if (version === '0.9.1') assert.deepEqual(failure(approved).issues, ['E_PENDING_DRAFT_INCOMPLETE']);
      else assert.equal(approved.ok, true);
      assert.equal(paid, version === '0.9.1' ? 1 : 2);
      t1.fw.close();
      t2.fw.close();
    });
  });
}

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
