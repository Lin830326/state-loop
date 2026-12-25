import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import type { ActorContext } from '../src/core/types.ts';
import { StateKernel, StaleTransactionError } from '../src/kernel/kernel.ts';
import { createGuardedKernel } from '../src/kernel/presets.ts';
import { SqliteStateDriver } from '../src/kernel/sqlite-driver.ts';
import { InMemoryKernelStore, SqliteKernelStore } from '../src/kernel/store.ts';
import { InMemoryStateDriver, RemoteVersionConflictError, type StateDriver } from '../src/kernel/types.ts';
import { removeTempDir } from './helpers/tmp.ts';

interface Items {
  items: string[];
}

const ACTOR: ActorContext = {
  userId: 'u1',
  tenantId: 'local',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
  rlsScope: {},
};

const VOLATILE = { code: 'E_VOLATILE_STATE_WITH_PERSISTENT_STORE' };
const memoryDriver = () =>
  new InMemoryStateDriver<Items>({ domain: 'd', initialState: { items: [] } });

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'sl-state-safety-'));
  let passed = false;
  try {
    await fn(dir);
    passed = true;
  } finally {
    try {
      await removeTempDir(dir);
    } catch (err) {
      // 斷言失敗時資料庫尚未關閉（Windows 無法刪檔），不可讓清理錯誤蓋掉原始失敗
      if (passed) throw err;
    }
  }
}

/** 以 0.9.1 實際寫出的 schema 與資料列重建舊資料庫 */
function loadOldDb(dir: string): string {
  const dbPath = join(dir, 'old.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec(readFileSync(join(import.meta.dirname, 'fixtures', 'upgrade', 'kernel-0.9.1.sql'), 'utf8'));
  db.close();
  return dbPath;
}

const addItem = (kernel: StateKernel<Items>, id: string) =>
  kernel.fulfill({
    actor: ACTOR,
    goal: `add ${id}`,
    params: { id },
    skipActionFastPath: true,
    maxAttempts: 1,
    planner: async () => ({
      transformCode: '(s, p) => ({ ...s, items: [...s.items, String(p.id)] })',
      tokensUsed: 1,
    }),
  });

test('持久化儲存搭配 InMemoryStateDriver 一律拒絕啟動', async () => {
  await withDir(async (dir) => {
    assert.throws(
      () => new StateKernel({ driver: memoryDriver(), governanceMode: 'direct_tx', dbPath: join(dir, 'a.sqlite') }),
      { ...VOLATILE, message: /SqliteStateDriver/ },
    );
    const store = new SqliteKernelStore(join(dir, 'b.sqlite'));
    assert.throws(
      () => new StateKernel({ driver: memoryDriver(), governanceMode: 'direct_tx', store }),
      VOLATILE,
    );
    store.close();
    await assert.rejects(
      createGuardedKernel({ driver: memoryDriver(), dbPath: join(dir, 'c.sqlite') }),
      VOLATILE,
    );

    new StateKernel({ driver: memoryDriver(), governanceMode: 'direct_tx', dbPath: ':memory:' }).close();
    new StateKernel({
      driver: memoryDriver(),
      governanceMode: 'direct_tx',
      dbPath: join(dir, 'd.sqlite'),
      allowVolatileState: true,
    }).close();
  });
});

test('createGuardedKernel 收到檔案型 store 覆寫時改用 SqliteStateDriver', async () => {
  await withDir(async (dir) => {
    const store = new SqliteKernelStore(join(dir, 'a.sqlite'));
    const made = await createGuardedKernel<Items>({ initialState: { items: [] }, kernelOverrides: { store } });
    assert.ok(made.driver instanceof SqliteStateDriver);
    await made.close();
  });
});

async function guarded(extra: Record<string, unknown> = {}) {
  return createGuardedKernel<Items>({ initialState: { items: [] }, tenantId: 'local', ...extra });
}

test('儲存交易紀錄失敗後重試，記憶體狀態只套用一次', async () => {
  const made = await guarded();
  const save = made.store.saveTransaction.bind(made.store);
  let armed = true;
  made.store.saveTransaction = (tx) => {
    if (armed && tx.status === 'committed') {
      armed = false;
      throw new Error('injected: saveTransaction');
    }
    save(tx);
  };
  await assert.rejects(addItem(made.kernel, 'X'), /injected/);
  assert.equal(made.driver.getCurrentVersion(), 0);
  assert.equal((await addItem(made.kernel, 'X')).tx.status, 'committed');
  assert.deepEqual((await made.kernel.getAgentContext(ACTOR)).state.items, ['X']);
  await made.close();
});

test('effectExtractor 拋錯後重試同一筆待審事務，狀態只套用一次', async () => {
  let armed = true;
  const made = await guarded({
    governanceMode: 'approval_gate',
    kernelOverrides: {
      effectExtractor: () => {
        if (armed) {
          armed = false;
          throw new Error('injected: effectExtractor');
        }
        return [{ effectName: 'notify', payload: {} }];
      },
    },
  });
  const { tx } = await addItem(made.kernel, 'X');
  await made.kernel.approveTransaction(tx.txId, ACTOR);
  await assert.rejects(made.kernel.commitTransaction(tx.txId, ACTOR), /injected/);
  assert.equal(made.driver.getCurrentVersion(), 0);
  assert.equal(made.kernel.getTransaction(tx.txId)?.status, 'staged');
  assert.equal((await made.kernel.commitTransaction(tx.txId, ACTOR)).status, 'committed');
  assert.deepEqual((await made.kernel.getAgentContext(ACTOR)).state.items, ['X']);
  assert.equal(made.kernel.listOutboxEffects('local').length, 1);
  await made.close();
});

function shopKernel(dbPath: string) {
  const store = new SqliteKernelStore(dbPath);
  const driver = new SqliteStateDriver<{ price: number }>({ domain: 'shop', store, initialState: { price: 100 } });
  return { store, driver, kernel: new StateKernel({ driver, store, governanceMode: 'approval_gate' }) };
}

test('0.9.1 資料庫的過期待審事務即使版本號相同也不得覆蓋新資料', async () => {
  await withDir(async (dir) => {
    const { store, driver, kernel } = shopKernel(loadOldDb(dir));
    const pending = kernel.listTransactions('local').find((t) => t.status === 'staged');
    assert.ok(pending);
    assert.equal(pending.baseVersion, driver.getCurrentVersion());
    await kernel.approveTransaction(pending.txId, ACTOR);
    await assert.rejects(kernel.commitTransaction(pending.txId, ACTOR), StaleTransactionError);
    assert.deepEqual(driver.getFullState(), { price: 200 });
    assert.equal(store.loadTransactionById(pending.txId)?.status, 'staged');
    kernel.close();
  });
});

const priceTo = (kernel: StateKernel<{ price: number }>, actor: ActorContext, price: number) =>
  kernel.fulfill({
    actor,
    goal: `set price ${price}`,
    params: { price },
    skipActionFastPath: true,
    planner: async () => ({ transformCode: '(s, p) => ({ ...s, price: p.price })' }),
  });

test('舊形式（無基底摘要）且內容未變的待審事務仍可提交', async () => {
  await withDir(async (dir) => {
    const { store, driver, kernel } = shopKernel(loadOldDb(dir));
    const { tx } = await priceTo(kernel, ACTOR, 300);
    const stored = store.loadTransactionById(tx.txId)!;
    delete stored.baseStateDigest;
    store.saveTransaction(stored);
    await kernel.approveTransaction(tx.txId, ACTOR);
    await kernel.commitTransaction(tx.txId, ACTOR);
    assert.deepEqual(driver.getFullState(), { price: 300 });
    kernel.close();
  });
});

test('提案者僅見 RLS 範圍時，全域核准者仍可提交未過期事務', async () => {
  type S = { a: number; secret: number };
  const driver = new InMemoryStateDriver<S>({
    domain: 'rls',
    initialState: { a: 1, secret: 9 },
    scopeFilter: (s, actor) => (actor.userId === 'boss' ? s : ({ a: s.a } as S)),
    mergeScoped: (full, next) => ({ ...full, ...next }),
  });
  const kernel = new StateKernel<S>({ driver, store: new InMemoryKernelStore(), governanceMode: 'approval_gate' });
  const { tx } = await kernel.fulfill({
    actor: ACTOR,
    goal: 'bump',
    planner: async () => ({ transformCode: '(s) => ({ ...s, a: s.a + 1 })' }),
  });
  const boss = { ...ACTOR, userId: 'boss' };
  await kernel.approveTransaction(tx.txId, boss);
  await kernel.commitTransaction(tx.txId, boss);
  assert.deepEqual(driver.getFullState(), { a: 2, secret: 9 });
});

test('未指定 tenantId 時沿用只含 default-tenant 的舊資料庫', async () => {
  await withDir(async (dir) => {
    const dbPath = loadOldDb(dir);
    const open = (extra: { tenantId?: string } = {}) =>
      createGuardedKernel<Items>({ initialState: { items: [] }, dbPath, ...extra });

    const made = await open();
    assert.equal(made.defaultActor.tenantId, 'default-tenant');
    const context = await made.kernel.getAgentContext(made.defaultActor, { goal: 'add item' });
    assert.equal(context.veteranLessons.length, 1);
    await made.close();

    const explicit = await open({ tenantId: 'local' });
    assert.equal(explicit.defaultActor.tenantId, 'local');
    await explicit.close();

    const fresh = await createGuardedKernel<Items>({ initialState: { items: [] }, dbPath: join(dir, 'new.sqlite') });
    assert.equal(fresh.defaultActor.tenantId, 'local');
    await fresh.close();
  });
});

test('回滾後其他行程立刻提交：回滾紀錄仍對應自己的版本，下一次 undo 還原正確', async () => {
  await withDir(async (dir) => {
    const store = new SqliteKernelStore(join(dir, 'k.sqlite'));
    const other = new SqliteStateDriver<Items>({ domain: 'd', initialState: { items: [] }, store });
    const kernel = new StateKernel<Items>({
      driver: new SqliteStateDriver<Items>({ domain: 'd', initialState: { items: [] }, store }),
      store,
      governanceMode: 'direct_tx',
    });
    await addItem(kernel, 'a'); // v1
    await addItem(kernel, 'b'); // v2
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a']); // v3
    await other.commitState({ items: ['other'] }, { version: 4, actor: ACTOR, summary: 'other process' });
    const rollback = store.loadTransactions('d').find((t) => t.mode === 'rollback');
    assert.equal(rollback?.nextVersion, 3);
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a'], 'v4 的前一版是 v3 的內容');
    kernel.close();
  });
});

// ---------------------------------------------------------------------------
// undo／rollback 原子性、補償唯一性、決策併發、agent 核准、派發租約
// ---------------------------------------------------------------------------

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
/** 在交易中同步停住，讓另一個行程有時間插入 */
const block = (ms: number) => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

const src = (rel: string) => pathToFileURL(resolve(import.meta.dirname, '..', 'src', rel)).href;

/** 以真實子行程開啟同一個資料庫；body 可用 kernel/store/ACTOR/addItem 與 marker（讓父行程知道已走到） */
function child(dir: string, body: string, mode = 'direct_tx') {
  const file = join(dir, `child-${Math.random().toString(36).slice(2)}.mjs`);
  writeFileSync(
    file,
    `import { writeFileSync } from 'node:fs';
import { StateKernel } from ${JSON.stringify(src('kernel/kernel.ts'))};
import { SqliteStateDriver } from ${JSON.stringify(src('kernel/sqlite-driver.ts'))};
import { SqliteKernelStore } from ${JSON.stringify(src('kernel/store.ts'))};
const ACTOR = ${JSON.stringify(ACTOR)};
const store = new SqliteKernelStore(${JSON.stringify(join(dir, 'p.sqlite'))});
const driver = new SqliteStateDriver({ domain: 'd', store, initialState: { items: [] } });
const kernel = new StateKernel({ driver, store, governanceMode: ${JSON.stringify(mode)},
  effectExtractor: () => [{ effectName: 'mail', payload: {} }] });
const marker = () => writeFileSync(${JSON.stringify(join(dir, 'marker'))}, '1');
const block = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
${body}
`,
  );
  const proc = spawn(process.execPath, [file], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  proc.stdout.on('data', (d) => (out += d));
  proc.stderr.on('data', (d) => (err += d));
  const done = new Promise<{ code: number | null; signal: string | null; out: string; err: string }>((res) =>
    proc.on('close', (code, signal) => res({ code, signal, out, err })),
  );
  return done;
}

async function waitMarker(dir: string): Promise<void> {
  for (let i = 0; i < 600; i += 1) {
    if (existsSync(join(dir, 'marker'))) return;
    await sleep(20);
  }
  throw new Error('子行程未到達注入點');
}

function fileKernel(
  dir: string,
  extra: Partial<ConstructorParameters<typeof StateKernel<Items>>[0]> = {},
  mode: 'direct_tx' | 'approval_gate' = 'direct_tx',
) {
  const store = new SqliteKernelStore(join(dir, 'p.sqlite'));
  const driver = new SqliteStateDriver<Items>({ domain: 'd', store, initialState: { items: [] } });
  const kernel = new StateKernel<Items>({ driver, store, governanceMode: mode, ...extra });
  return { store, driver, kernel };
}

const failOnceOnRollbackRecord = (store: { saveTransaction: (tx: any) => void }) => {
  const save = store.saveTransaction.bind(store);
  let armed = true;
  store.saveTransaction = (tx) => {
    if (armed && tx.mode === 'rollback') {
      armed = false;
      throw new Error('injected: disk full');
    }
    save(tx);
  };
};

test('undo 的回滾紀錄寫入失敗時狀態不變，重試不會把撤銷掉的變更放回來', async () => {
  await withDir(async (dir) => {
    const { store, driver, kernel } = fileKernel(dir);
    for (const id of ['a', 'b', 'c']) await addItem(kernel, id);
    failOnceOnRollbackRecord(store);
    await assert.rejects(kernel.undo(ACTOR), /injected/);
    assert.equal(driver.getCurrentVersion(), 3);
    assert.deepEqual(driver.getFullState().items, ['a', 'b', 'c']);
    assert.equal(kernel.listTransactions('local').filter((t) => t.status !== 'committed').length, 0);
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a', 'b']);
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a']);
    kernel.close();
  });
});

test('記憶體狀態驅動器：回滾紀錄寫不進去時狀態也不回滾', async () => {
  const store = new InMemoryKernelStore();
  const driver = memoryDriver();
  const kernel = new StateKernel<Items>({ driver, store, governanceMode: 'direct_tx' });
  for (const id of ['a', 'b']) await addItem(kernel, id);
  failOnceOnRollbackRecord(store);
  await assert.rejects(kernel.undo(ACTOR), /injected/);
  assert.equal(driver.getCurrentVersion(), 2);
  assert.deepEqual(driver.getFullState().items, ['a', 'b']);
  assert.deepEqual((await kernel.undo(ACTOR)).items, ['a']);
  assert.deepEqual((await kernel.undo(ACTOR)).items, []);
});

test('無法撤回的遠端型驅動器：明確回報未記錄，重試 undo 只補寫紀錄、不再多退一步', async () => {
  const inner = memoryDriver();
  const remote = {
    domain: 'd',
    getCurrentVersion: () => inner.getCurrentVersion(),
    readState: (a: ActorContext) => inner.readState(a),
    cloneState: (s: Items) => inner.cloneState(s),
    commitState: inner.commitState.bind(inner),
    rollbackState: inner.rollbackState.bind(inner),
    getVersionState: (v: number) => inner.getVersionState(v),
  };
  const store = new InMemoryKernelStore();
  const kernel = new StateKernel<Items>({ driver: remote, store, governanceMode: 'direct_tx' });
  for (const id of ['a', 'b', 'c']) await addItem(kernel, id);
  failOnceOnRollbackRecord(store);
  await assert.rejects(kernel.undo(ACTOR), { code: 'E_ROLLBACK_UNRECORDED' });
  assert.deepEqual((await kernel.undo(ACTOR)).items, ['a', 'b'], '重試完成同一次 undo');
  assert.deepEqual((await kernel.undo(ACTOR)).items, ['a']);
});

test('undo 途中行程被強制終止：狀態與紀錄要嘛都寫入、要嘛都沒有', async () => {
  await withDir(async (dir) => {
    const seed = fileKernel(dir);
    for (const id of ['a', 'b', 'c']) await addItem(seed.kernel, id);
    seed.kernel.close();
    const res = await child(
      dir,
      `const save = store.saveTransaction.bind(store);
store.saveTransaction = (tx) => { if (tx.mode === 'rollback') process.kill(process.pid, 'SIGKILL'); save(tx); };
await kernel.undo(ACTOR);`,
    );
    assert.ok(res.signal === 'SIGKILL' || res.code !== 0, res.err);
    const { driver, kernel } = fileKernel(dir);
    assert.equal(driver.getCurrentVersion(), 3);
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a', 'b']);
    kernel.close();
  });
});

test('另一個行程在 undo 進行中也按 undo，不會把剛撤銷的變更還原回來', async () => {
  await withDir(async (dir) => {
    const seed = fileKernel(dir);
    for (const id of ['a', 'b', 'c']) await addItem(seed.kernel, id);
    const done = child(
      dir,
      `const save = store.saveTransaction.bind(store);
store.saveTransaction = (tx) => { if (tx.mode === 'rollback') { marker(); block(1500); } save(tx); };
await kernel.undo(ACTOR); kernel.close();`,
    );
    await waitMarker(dir);
    try {
      await seed.kernel.undo(ACTOR);
    } catch (err) {
      assert.ok(err instanceof StaleTransactionError, String(err));
      await seed.kernel.undo(ACTOR);
    }
    const res = await done;
    assert.equal(res.code, 0, res.err);
    assert.deepEqual(seed.driver.getFullState().items, ['a']);
    seed.kernel.close();
  });
});

function effectKernel(dir?: string) {
  const sent: string[] = [];
  const store = dir ? new SqliteKernelStore(join(dir, 'p.sqlite')) : new InMemoryKernelStore();
  const driver = dir
    ? new SqliteStateDriver<Items>({ domain: 'd', store: store as SqliteKernelStore, initialState: { items: [] } })
    : memoryDriver();
  const kernel = new StateKernel<Items>({
    driver,
    store,
    governanceMode: 'direct_tx',
    effectExtractor: ({ tx }) => [{ effectName: 'charge', payload: { item: tx.params.id }, maxAttempts: 1 }],
  });
  const fail = { refund: false };
  kernel.registerEffectHandler('charge', {
    execute: async (e) => void sent.push(`charge ${e.payload.item}`),
    compensate: async (e) => {
      if (fail.refund) throw new Error('refund rejected');
      sent.push(`refund ${e.payload.item}`);
    },
  });
  return { store, kernel, sent, fail };
}

const refunds = (sent: string[]) => sent.filter((s) => s.startsWith('refund')).sort();

test('不論 undo／重做順序，每筆正向副作用只補償一次', async () => {
  await withDir(async (dir) => {
    const { kernel, sent } = effectKernel(dir);
    await addItem(kernel, 'a');
    await addItem(kernel, 'b');
    await kernel.dispatchPendingEffects();
    await kernel.undo(ACTOR);
    await kernel.undo(ACTOR); // 補償尚未派發時再 undo 一次
    await kernel.dispatchPendingEffects();
    assert.deepEqual(refunds(sent), ['refund a', 'refund b']);
    await addItem(kernel, 'c'); // 重做：新的副作用
    await kernel.dispatchPendingEffects();
    await kernel.undo(ACTOR);
    await kernel.dispatchPendingEffects();
    await kernel.rollbackTo(0, ACTOR);
    await kernel.dispatchPendingEffects();
    assert.deepEqual(refunds(sent), ['refund a', 'refund b', 'refund c']);
    kernel.close();
  });
});

test('補償進了 dead_letter 之後，再 undo 不會另開一筆補償', async () => {
  const { kernel, sent, fail } = effectKernel();
  await addItem(kernel, 'a');
  await addItem(kernel, 'b');
  await kernel.dispatchPendingEffects();
  fail.refund = true;
  await kernel.undo(ACTOR);
  await kernel.dispatchPendingEffects();
  fail.refund = false;
  await kernel.undo(ACTOR);
  await kernel.dispatchPendingEffects();
  assert.deepEqual(refunds(sent), ['refund a']);
  assert.equal(kernel.listOutboxEffects('local').filter((e) => e.isCompensation).length, 2);
});

test('舊鍵格式的補償紀錄：不再新增，已排入的重複補償也只執行一次', async () => {
  const { store, kernel, sent } = effectKernel();
  await addItem(kernel, 'a');
  await addItem(kernel, 'b');
  await kernel.dispatchPendingEffects();
  const forward = kernel.listOutboxEffects('local').find((e) => e.payload.item === 'b')!;
  for (const n of [1, 2]) {
    store.saveOutboxEffect({
      ...forward,
      effectId: `old-${n}`,
      idempotencyKey: `compensate:${forward.idempotencyKey}:v${n}:f${n}`,
      isCompensation: true,
      status: 'pending',
      attempts: 0,
    });
  }
  await kernel.undo(ACTOR);
  await kernel.dispatchPendingEffects();
  assert.deepEqual(refunds(sent), ['refund b']);
  assert.equal(kernel.listOutboxEffects('local').filter((e) => e.isCompensation).length, 2);
});

const stagedIn = async (kernel: StateKernel<Items>) => (await addItem(kernel, 'x')).tx.txId;

test('兩個行程同時核准同一筆事務：只有一方成功，不會蓋掉原核准人；提交前仍可駁回', async () => {
  await withDir(async (dir) => {
    const main = fileKernel(dir, {}, 'approval_gate');
    const txId = await stagedIn(main.kernel);
    const done = child(
      dir,
      `const save = store.saveTransaction.bind(store);
store.saveTransaction = (tx) => { marker(); block(1500); save(tx); };
await kernel.approveTransaction(${JSON.stringify(txId)}, ACTOR); kernel.close();`,
      'approval_gate',
    );
    await waitMarker(dir);
    try {
      const second = { ...ACTOR, userId: 'second' };
      await assert.rejects(main.kernel.approveTransaction(txId, second), { code: 'TX_ALREADY_DECIDED' });
      const res = await done;
      assert.equal(res.code, 0, res.err);
      assert.equal(main.kernel.getTransaction(txId)?.approval?.approvedBy, ACTOR.userId);
      await main.kernel.rejectTransaction(txId, second, 'veto');
      assert.equal(main.kernel.getTransaction(txId)?.status, 'rejected');
      await assert.rejects(main.kernel.commitTransaction(txId, ACTOR));
      assert.deepEqual(main.driver.getFullState().items, []);
    } finally {
      await done;
      main.kernel.close();
    }
  });
});

test('重算（rebase）期間完成的核准不會被悄悄清掉', async () => {
  let slow = false;
  const kernel = new StateKernel<Items>({
    driver: memoryDriver(),
    store: new InMemoryKernelStore(),
    governanceMode: 'approval_gate',
    validators: [
      async () => {
        if (slow) await sleep(100);
        return { ok: true, issues: [] };
      },
    ],
  });
  const txId = await stagedIn(kernel);
  slow = true;
  const [rebase, approve] = await Promise.allSettled([
    kernel.rebaseTransaction(txId, ACTOR),
    sleep(20).then(() => kernel.approveTransaction(txId, ACTOR)),
  ]);
  assert.equal(approve.status, 'fulfilled');
  assert.equal((rebase as PromiseRejectedResult).reason.code, 'TX_CONCURRENT_UPDATE');
  assert.equal(kernel.getTransaction(txId)?.approval?.approvedBy, ACTOR.userId);
});

test('提交進行中（非共享儲存的驅動器）不可駁回，已提交的事務不會倒回', async () => {
  const driver = memoryDriver();
  const commit = driver.commitState.bind(driver);
  driver.commitState = async (s, m) => {
    await sleep(100);
    await commit(s, m);
  };
  const kernel = new StateKernel<Items>({ driver, store: new InMemoryKernelStore(), governanceMode: 'approval_gate' });
  const txId = await stagedIn(kernel);
  await kernel.approveTransaction(txId, ACTOR);
  const results = await Promise.allSettled([
    kernel.commitTransaction(txId, ACTOR),
    sleep(20).then(() => kernel.rejectTransaction(txId, ACTOR, 'late')),
    sleep(20).then(() => kernel.commitTransaction(txId, ACTOR)),
  ]);
  assert.deepEqual(results.map((r) => r.status), ['fulfilled', 'rejected', 'rejected']);
  assert.equal(kernel.getTransaction(txId)?.status, 'committed');
  assert.deepEqual(driver.getFullState().items, ['x']);
});

test('外部儲存已套用、紀錄卻沒寫成：之後不可重算再套用一次，駁回也不會宣稱沒有生效', async () => {
  for (const applied of [true, false]) {
    await withDir(async (dir) => {
      const stateStore = new SqliteKernelStore(join(dir, 'state.sqlite'));
      const driver = new SqliteStateDriver<Items>({ domain: 'd', store: stateStore, initialState: { items: [] } });
      const store = new InMemoryKernelStore();
      const kernel = new StateKernel<Items>({ driver, store, governanceMode: 'approval_gate' });
      const txId = await stagedIn(kernel);
      await kernel.approveTransaction(txId, ACTOR);
      const save = store.saveTransaction.bind(store);
      const commit = driver.commitState.bind(driver);
      if (applied) {
        store.saveTransaction = (tx) => {
          if (tx.status === 'committed') throw new Error('disk full');
          save(tx);
        };
      } else {
        driver.commitState = async () => {
          throw new Error('network');
        };
      }
      await assert.rejects(kernel.commitTransaction(txId, ACTOR), applied ? /disk full/ : /network/);
      store.saveTransaction = save;
      driver.commitState = commit;
      if (applied) {
        await assert.rejects(kernel.rebaseTransaction(txId, ACTOR), { code: 'TX_COMMIT_OUTCOME_UNKNOWN' });
        await assert.rejects(kernel.commitTransaction(txId, ACTOR), StaleTransactionError);
        const closed = await kernel.rejectTransaction(txId, ACTOR, 'no');
        assert.equal(closed.status, 'failed');
        assert.match(closed.error ?? '', /TX_COMMIT_OUTCOME_UNKNOWN/);
        assert.deepEqual(driver.getFullState().items, ['x']);
      } else {
        // 沒收到回應：看起來沒生效，但那次提交可能還在路上
        const closed = await kernel.rejectTransaction(txId, ACTOR, 'no');
        assert.equal(closed.status, 'failed');
        assert.match(closed.error ?? '', /TX_COMMIT_OUTCOME_UNKNOWN.*仍是 v0/);
        assert.deepEqual(driver.getFullState().items, []);
      }
      kernel.close();
      stateStore.close();
    });
  }
});

/** 遠端狀態：驗版本後才套用；mode 決定下一次提交怎麼失敗 */
function remoteDriver() {
  const inner = memoryDriver();
  const remote = { late: undefined as undefined | (() => Promise<void>), mode: 'ok', readDelayMs: 0 };
  const items = () => inner.getFullState().items;
  const driver: StateDriver<Items> = {
    domain: 'd',
    getCurrentVersion: () => inner.getCurrentVersion(),
    cloneState: (state) => inner.cloneState(state),
    readState: (actor) => inner.readState(actor),
    getVersionState: () => undefined,
    rollbackState: async () => inner.getFullState(),
    readSnapshot: async (actor) => {
      const snapshot = { state: await inner.readState(actor), version: inner.getCurrentVersion() };
      if (remote.readDelayMs) await sleep(remote.readDelayMs);
      return snapshot;
    },
    commitState: async (state, meta) => {
      const { mode } = remote;
      remote.mode = 'ok';
      const send = async () => {
        if (meta.version !== inner.getCurrentVersion() + 1) {
          throw new RemoteVersionConflictError('conflict', { actualVersion: inner.getCurrentVersion() });
        }
        await inner.commitState(state, meta);
      };
      if (mode === 'late') {
        remote.late = send;
        throw new Error('timeout');
      }
      if (mode === 'late arrives first') await remote.late!();
      await send();
      if (mode === 'response lost') throw new Error('response lost');
    },
  };
  return { driver, remote, items };
}

async function approvedOnRemote() {
  const { driver, remote, items } = remoteDriver();
  const kernel = new StateKernel<Items>({ driver, store: new InMemoryKernelStore(), governanceMode: 'approval_gate' });
  const txId = await stagedIn(kernel);
  await kernel.approveTransaction(txId, ACTOR);
  return { items, remote, kernel, txId };
}

const UNKNOWN = { code: 'TX_COMMIT_OUTCOME_UNKNOWN' };

test('提交逾時後重試遇到版本衝突：第一次可能已生效，不可重算再套用', async () => {
  const { items, remote, kernel, txId } = await approvedOnRemote();
  remote.mode = 'late';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), /timeout/);
  remote.mode = 'late arrives first';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), StaleTransactionError);
  await assert.rejects(kernel.rebaseTransaction(txId, ACTOR), UNKNOWN);
  assert.deepEqual(items(), ['x']);
});

test('提交逾時後在版本未動時重算：遲到的提交生效後，不可再重算套用', async () => {
  const { items, remote, kernel, txId } = await approvedOnRemote();
  remote.mode = 'late';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), /timeout/);
  await kernel.rebaseTransaction(txId, ACTOR);
  await remote.late!();
  await kernel.approveTransaction(txId, ACTOR);
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), StaleTransactionError);
  await assert.rejects(kernel.rebaseTransaction(txId, ACTOR), UNKNOWN);
  assert.deepEqual(items(), ['x']);
});

test('直接提交沒收到回應：fulfill 停下回報，不會再套用一次', async () => {
  for (const mode of ['response lost', 'late']) {
    const { driver, remote, items } = remoteDriver();
    const store = new InMemoryKernelStore();
    const kernel = new StateKernel<Items>({ driver, store, governanceMode: 'direct_tx' });
    let planned = 0;
    remote.mode = mode;
    const error = await kernel
      .fulfill({
        actor: ACTOR,
        goal: 'g',
        planner: async () => {
          planned += 1;
          return { transformCode: "(s) => ({ ...s, items: [...s.items, 'x'] })" };
        },
      })
      .then(() => undefined, (e) => e);
    await remote.late?.();
    assert.equal(error?.code, 'TX_COMMIT_OUTCOME_UNKNOWN', mode);
    assert.equal(planned, 1);
    assert.deepEqual(items(), ['x']);
  }
});

test('核准後提交：變更已套用但紀錄寫不進去時回報結果不明，重試不會再套用', async () => {
  const { driver, items } = remoteDriver();
  const store = new InMemoryKernelStore();
  const kernel = new StateKernel<Items>({ driver, store, governanceMode: 'approval_gate' });
  const txId = await stagedIn(kernel);
  await kernel.approveTransaction(txId, ACTOR);
  const save = store.saveWatermark.bind(store);
  store.saveWatermark = () => {
    store.saveWatermark = save;
    throw new Error('disk full');
  };
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), { code: 'TX_COMMIT_OUTCOME_UNKNOWN', message: /disk full/ });
  await assert.rejects(kernel.commitTransaction(txId, ACTOR));
  assert.deepEqual(items(), ['x']);
});

test('直接提交時任何一個寫入點失敗，同一筆變更都不會套用兩次', async () => {
  const append = "(s) => ({ ...s, items: [...s.items, 'x'] })";
  const writes = (store: object) =>
    Object.getOwnPropertyNames(Object.getPrototypeOf(store)).filter((name) => /^(?:save|allocate|transition|rekey|prune|runAtomic)/.test(name));
  await withDir(async (dir) => {
    // 每個案例用自己的 domain，共用同一個檔案：連續開關上百個資料庫檔會讓作業系統停頓
    const sqlite = new SqliteKernelStore(join(dir, 'k.sqlite'));
    let cases = 0;
    const setups = {
      memory: () => {
        const driver = memoryDriver();
        return { store: new InMemoryKernelStore(), driver, items: () => driver.getFullState().items };
      },
      remote: () => ({ store: new InMemoryKernelStore(), ...remoteDriver() }),
      overridden: () => {
        const applied: string[] = [];
        class Mirror extends InMemoryStateDriver<Items> {
          override async commitState(...args: Parameters<InMemoryStateDriver<Items>['commitState']>) {
            await super.commitState(...args);
            applied.push('x');
          }
        }
        return { store: new InMemoryKernelStore(), driver: new Mirror({ domain: 'd', initialState: { items: [] } }), items: () => applied };
      },
      'sqlite shared': () => {
        const driver = new SqliteStateDriver<Items>({ domain: `d${cases}`, initialState: { items: [] }, store: sqlite });
        return { store: sqlite, driver, items: () => driver.getFullState().items };
      },
      'sqlite separate': () => {
        const driver = new SqliteStateDriver<Items>({ domain: `d${cases}`, initialState: { items: [] }, store: sqlite });
        return { store: new InMemoryKernelStore(), driver, items: () => driver.getFullState().items };
      },
    };
    const problems: string[] = [];
    const routes = new Set<string>();
    for (const [name, setup] of Object.entries(setups)) {
      for (const write of writes(setup().store)) {
        for (const times of [1, Infinity]) {
          for (const crystallized of [false, true]) {
            const { store, driver, items } = setup();
            const kernel = new StateKernel<Items>({ driver, store, governanceMode: 'direct_tx' });
            if (crystallized) {
              (kernel as unknown as { actionRegistry: { register(action: object): void } }).actionRegistry.register({
                name: 'add', description: '', domain: driver.domain, tenantId: ACTOR.tenantId, sourceCode: append, normalizedHash: 'h',
                diffSignature: 'items', paramKeys: [], promotedBy: 'u', autoCrystallized: false, regressionCount: 0,
                observationIds: [], usageCount: 0,
              });
            }
            const target = store as unknown as Record<string, (...args: unknown[]) => unknown>;
            const original = target[write]!;
            let left = times;
            target[write] = function (...args) {
              if (left > 0) {
                left -= 1;
                throw new Error('disk full');
              }
              return original.apply(this, args);
            };
            const result = await kernel
              .fulfill({ actor: ACTOR, goal: 'add', planner: async () => ({ transformCode: append }) })
              .then(
                (r) => {
                  routes.add(r.route);
                  return r.tx.status;
                },
                (e) => `threw ${e.code ?? e.message}`,
              );
            target[write] = original;
            cases += 1;
            const label = `${name} ${write}×${times}${crystallized ? ' action' : ''}: ${result}, ${items().length} 次`;
            if (items().length > 1 || (result === 'committed') !== (items().length === 1 && !result.startsWith('threw'))) problems.push(label);
            if (result.startsWith('threw') && items().length === 1 && !result.includes('TX_COMMIT_OUTCOME_UNKNOWN')) problems.push(label);
          }
        }
      }
    }
    sqlite.close();
    assert.deepEqual(problems, []);
    assert.ok(cases > 100, `只跑了 ${cases} 種`);
    assert.ok(routes.has('crystallized_action') && routes.has('agent_emergent'), [...routes].join());
  });
});

test('內建驅動器在寫入前拋錯：確定沒生效，駁回後是「已駁回」', async () => {
  const mergeScoped = () => {
    throw new Error('merge refused');
  };
  await withDir(async (dir) => {
    const sqlite = new SqliteKernelStore(join(dir, 'other.sqlite'));
    const initialState = { items: [] };
    for (const driver of [
      new InMemoryStateDriver<Items>({ domain: 'd', initialState, mergeScoped }),
      new SqliteStateDriver<Items>({ domain: 'd', store: sqlite, initialState, mergeScoped }),
    ]) {
      const kernel = new StateKernel<Items>({ driver, store: new InMemoryKernelStore(), governanceMode: 'approval_gate' });
      const txId = await stagedIn(kernel);
      await kernel.approveTransaction(txId, ACTOR);
      await assert.rejects(kernel.commitTransaction(txId, ACTOR), /merge refused/);
      assert.equal((await kernel.rejectTransaction(txId, ACTOR, 'no')).status, 'rejected');
    }
    sqlite.close();
  });
});

test('提交逾時後駁回，遲到的提交才生效：紀錄不會寫成「已駁回」', async () => {
  const { items, remote, kernel, txId } = await approvedOnRemote();
  remote.mode = 'late';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), /timeout/);
  const closed = await kernel.rejectTransaction(txId, ACTOR, 'no');
  await remote.late!();
  assert.deepEqual(items(), ['x']);
  assert.equal(closed.status, 'failed');
  assert.match(closed.error ?? '', /TX_COMMIT_OUTCOME_UNKNOWN/);
});

test('重算期間有人提交且沒收到回應：重算要重來，不可蓋掉那次提交的標記', async () => {
  const { items, remote, kernel, txId } = await approvedOnRemote();
  remote.readDelayMs = 100;
  const rebasing = assert.rejects(kernel.rebaseTransaction(txId, ACTOR), { code: 'TX_CONCURRENT_UPDATE' });
  await sleep(20);
  remote.readDelayMs = 0;
  remote.mode = 'response lost';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), /response lost/);
  await rebasing;
  await assert.rejects(kernel.rebaseTransaction(txId, ACTOR), UNKNOWN);
  assert.deepEqual(items(), ['x']);
});

test('alang_flow 提交沒收到回應後走到駁回終態：狀態是 failed 並說明可能已生效', async () => {
  const pack = {
    getFlowGatePrincipals: () => ({}),
    getFlowEdgePassedGates: () => [],
    getModuleHash: async () => 'h',
    createFlow: () => ({ state: 'review' }),
    stepFlow: (_f: string, _c: unknown, action: string) =>
      ({ ok: true, ctx: { state: action === 'ship' ? 'done' : 'rejected' }, effects: action === 'ship' ? ['commit'] : [] }),
  };
  const { driver, remote, items } = remoteDriver();
  const kernel = new StateKernel<Items>({
    driver,
    store: new InMemoryKernelStore(),
    governanceMode: 'alang_flow',
    flowPolicy: { pack: pack as never, flowName: 'f', commitEffect: 'commit' },
  });
  const tx = await kernel.evolveState({ actor: ACTOR, goal: 'g', transformCode: "(s) => ({ items: [...s.items, 'x'] })" });
  remote.mode = 'response lost';
  await assert.rejects(kernel.advanceTransaction(tx.txId, 'ship', ACTOR), /response lost/);
  const closed = await kernel.advanceTransaction(tx.txId, 'reject', ACTOR);
  assert.equal(closed.status, 'failed');
  assert.match(closed.error ?? '', /TX_COMMIT_OUTCOME_UNKNOWN/);
  assert.deepEqual(items(), ['x']);
});

test('alang_flow 併發推進同一事務：駁回不會被另一個推進悄悄蓋掉', async () => {
  const pack = {
    getFlowGatePrincipals: () => ({}),
    getFlowEdgePassedGates: () => [],
    getModuleHash: async () => 'h',
    createFlow: () => ({ state: 'draft' }),
    stepFlow: (_f: string, _c: unknown, action: string) => ({ ok: true, ctx: { state: action }, effects: [] }),
  };
  const kernel = new StateKernel<Items>({
    driver: memoryDriver(),
    store: new InMemoryKernelStore(),
    governanceMode: 'alang_flow',
    flowPolicy: { pack: pack as never, flowName: 'f', commitEffect: 'commit_state' },
  });
  const tx = await kernel.evolveState({ actor: ACTOR, goal: 'g', transformCode: '(s) => s' });
  const results = await Promise.allSettled([
    kernel.advanceTransaction(tx.txId, 'rejected', ACTOR),
    kernel.advanceTransaction(tx.txId, 'pm_pending', ACTOR),
  ]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  const loser = results.find((r) => r.status === 'rejected') as PromiseRejectedResult;
  assert.equal(loser.reason.code, 'TX_CONCURRENT_UPDATE');
  const winner = results.findIndex((r) => r.status === 'fulfilled');
  assert.equal(kernel.getTransaction(tx.txId)?.flowContext?.state, ['rejected', 'pm_pending'][winner]);
});

test('宿主宣告為 agent 的主體不可核准事務', async () => {
  const made = await guarded({ governanceMode: 'approval_gate' });
  const { tx } = await addItem(made.kernel, 'X');
  await assert.rejects(made.kernel.approveTransaction(tx.txId, { ...ACTOR, principalKind: 'agent' }), {
    code: 'E_AGENT_APPROVAL_FORBIDDEN',
  });
  assert.equal(made.kernel.getTransaction(tx.txId)?.approval, undefined);
  await made.kernel.approveTransaction(tx.txId, { ...ACTOR, principalKind: 'human' });
  await made.close();
});

const mailKernel = (dir: string, leaseMs: number) =>
  fileKernel(dir, { effectExtractor: () => [{ effectName: 'mail', payload: {} }], outboxLeaseMs: leaseMs });

test('派發中的行程死亡：租約到期後轉 dead_letter 並標明結果不明，絕不重送', async () => {
  await withDir(async (dir) => {
    const res = await child(
      dir,
      `kernel.registerEffectHandler('mail', { execute: async () => process.kill(process.pid, 'SIGKILL') });
await kernel.fulfill({ actor: ACTOR, goal: 'g', planner: async () => ({ transformCode: '(s) => ({ items: ["x"] })' }) });
await kernel.dispatchPendingEffects();`,
    );
    assert.ok(res.signal === 'SIGKILL' || res.code !== 0, res.err);
    const { store, kernel } = mailKernel(dir, 300);
    const [stuck] = kernel.listOutboxEffects('local');
    assert.equal(stuck.status, 'dispatching');
    assert.ok(stuck.leaseHolder && stuck.leaseExpiresAt);
    let calls = 0;
    kernel.registerEffectHandler('mail', { execute: async () => void (calls += 1) });
    await kernel.dispatchPendingEffects();
    assert.equal(kernel.listOutboxEffects('local')[0].status, 'dispatching', '租約未到期前不可接手');
    store.transitionOutboxStatus(stuck.effectId, ['dispatching'], { ...stuck, leaseExpiresAt: Date.now() - 1 });
    const report = await kernel.dispatchPendingEffects();
    const [dead] = kernel.listOutboxEffects('local');
    assert.equal(dead.status, 'dead_letter');
    assert.match(dead.lastError ?? '', /UNKNOWN_STATE/);
    assert.deepEqual(report.deadLettered, [stuck.effectId]);
    assert.equal(calls, 0);
    kernel.close();
  });
});

test('派發期間持續續租；租約仍被判過期時，晚到的成功照樣記為 delivered', async () => {
  await withDir(async (dir) => {
    const a = mailKernel(dir, 300);
    const b = mailKernel(dir, 300);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let calls = 0;
    a.kernel.registerEffectHandler('mail', {
      execute: async () => {
        calls += 1;
        await gate;
      },
    });
    b.kernel.registerEffectHandler('mail', { execute: async () => void (calls += 1) });
    await addItem(a.kernel, 'x');
    const running = a.kernel.dispatchPendingEffects();
    await sleep(900);
    await b.kernel.dispatchPendingEffects();
    const [held] = b.kernel.listOutboxEffects('local');
    assert.equal(held.status, 'dispatching');
    b.store.transitionOutboxStatus(held.effectId, ['dispatching'], { ...held, leaseExpiresAt: 0 });
    await b.kernel.dispatchPendingEffects();
    assert.equal(b.kernel.listOutboxEffects('local')[0].status, 'dead_letter');
    release();
    const report = await running;
    assert.deepEqual(report.delivered, [held.effectId]);
    assert.equal(b.kernel.listOutboxEffects('local')[0].status, 'delivered');
    assert.equal(calls, 1);
    a.kernel.close();
    b.kernel.close();
  });
});
