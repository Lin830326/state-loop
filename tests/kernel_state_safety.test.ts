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
      // DB may still be open on assertion failure (Windows locks file); do not mask original failure with cleanup error
      if (passed) throw err;
    }
  }
}

/** Reconstruct legacy database using the exact schema and rows written by 0.9.1 */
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

test('Persistent store paired with InMemoryStateDriver always refuses startup', async () => {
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

test('createGuardedKernel switches to SqliteStateDriver when given a file-backed store override', async () => {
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

test('Retrying after transaction record save failure applies in-memory state only once', async () => {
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

test('Retrying the same staged transaction after effectExtractor throws applies state only once', async () => {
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

test('Stale staged transaction from 0.9.1 DB cannot overwrite newer data even with matching version number', async () => {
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

test('Legacy-format staged transaction (without base digest) can still commit when state is unchanged', async () => {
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

test('When proposer only sees RLS scope, global approver can still commit a non-stale transaction', async () => {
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

test('Reuses legacy DB containing only default-tenant when tenantId is omitted', async () => {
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

test('Another process commits right after rollback: rollback record keeps its own version and next undo restores accurately', async () => {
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
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a'], 'Previous version of v4 is v3 content');
    kernel.close();
  });
});

// ---------------------------------------------------------------------------
// undo/rollback atomicity, compensation uniqueness, decision concurrency, agent approval, dispatch lease
// ---------------------------------------------------------------------------

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
/** Pause synchronously inside a transaction to give another process time to interleave */
const block = (ms: number) => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

const src = (rel: string) => pathToFileURL(resolve(import.meta.dirname, '..', 'src', rel)).href;

/** Open the same DB in a real child process; body can use kernel/store/ACTOR/addItem and marker (to signal parent) */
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
  throw new Error('Child process did not reach injection point');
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

test('When undo rollback record fails to write, state stays unchanged and retry does not restore undone change', async () => {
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

test('In-memory state driver: state does not roll back if rollback record fails to write', async () => {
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

test('Irreversible remote driver: explicitly reports unrecorded rollback; retrying undo only backfills record without stepping back again', async () => {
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
  assert.deepEqual((await kernel.undo(ACTOR)).items, ['a', 'b'], 'Retry completes the same undo');
  assert.deepEqual((await kernel.undo(ACTOR)).items, ['a']);
});

test('Process killed mid-undo: state and record are either both written or neither', async () => {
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

test('Concurrent undo from another process does not restore the just-undone change', async () => {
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

test('Regardless of undo/redo order, each forward side effect is compensated at most once', async () => {
  await withDir(async (dir) => {
    const { kernel, sent } = effectKernel(dir);
    await addItem(kernel, 'a');
    await addItem(kernel, 'b');
    await kernel.dispatchPendingEffects();
    await kernel.undo(ACTOR);
    await kernel.undo(ACTOR); // Undo again before compensation is dispatched
    await kernel.dispatchPendingEffects();
    assert.deepEqual(refunds(sent), ['refund a', 'refund b']);
    await addItem(kernel, 'c'); // Redo: new side effect
    await kernel.dispatchPendingEffects();
    await kernel.undo(ACTOR);
    await kernel.dispatchPendingEffects();
    await kernel.rollbackTo(0, ACTOR);
    await kernel.dispatchPendingEffects();
    assert.deepEqual(refunds(sent), ['refund a', 'refund b', 'refund c']);
    kernel.close();
  });
});

test('After compensation enters dead_letter, another undo does not create a duplicate compensation', async () => {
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

test('Legacy-key compensation records: no new duplicates created, and already queued duplicates run only once', async () => {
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

test('Two processes approving the same tx concurrently: only one succeeds without overwriting approver; still rejectable before commit', async () => {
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

test('Approval completed during rebase is not silently cleared', async () => {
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

test('Cannot reject while commit is in flight (non-shared-store driver), and committed tx never reverts', async () => {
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

test('External store applied but record failed to persist: cannot rebase and reapply, and reject will not claim no effect', async () => {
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
        // No response received: looks unapplied, but that commit may still be in flight
        const closed = await kernel.rejectTransaction(txId, ACTOR, 'no');
        assert.equal(closed.status, 'failed');
        assert.match(closed.error ?? '', /TX_COMMIT_OUTCOME_UNKNOWN.*v0/);
        assert.deepEqual(driver.getFullState().items, []);
      }
      kernel.close();
      stateStore.close();
    });
  }
});

/** Remote state: checks version before applying; mode controls how the next commit fails */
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

test('Retry after commit timeout hits version conflict: first attempt may have taken effect, cannot rebase and reapply', async () => {
  const { items, remote, kernel, txId } = await approvedOnRemote();
  remote.mode = 'late';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), /timeout/);
  remote.mode = 'late arrives first';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), StaleTransactionError);
  await assert.rejects(kernel.rebaseTransaction(txId, ACTOR), UNKNOWN);
  assert.deepEqual(items(), ['x']);
});

test('Rebase after commit timeout while version unchanged: once late commit lands, cannot rebase and reapply', async () => {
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

test('Direct commit receives no response: fulfill stops and reports without applying twice', async () => {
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

test('Commit after approval: when change applies but record fails to save, reports unknown outcome and retry does not reapply', async () => {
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

test('Failure at any write point during direct commit never applies the same change twice', async () => {
  const append = "(s) => ({ ...s, items: [...s.items, 'x'] })";
  const writes = (store: object) =>
    Object.getOwnPropertyNames(Object.getPrototypeOf(store)).filter((name) => /^(?:save|allocate|transition|rekey|prune|runAtomic)/.test(name));
  await withDir(async (dir) => {
    // Each case uses its own domain in a shared DB file: opening/closing hundreds of SQLite files stalls the OS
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
            const label = `${name} ${write}x${times}${crystallized ? ' action' : ''}: ${result}, ${items().length} times`;
            if (items().length > 1 || (result === 'committed') !== (items().length === 1 && !result.startsWith('threw'))) problems.push(label);
            if (result.startsWith('threw') && items().length === 1 && !result.includes('TX_COMMIT_OUTCOME_UNKNOWN')) problems.push(label);
          }
        }
      }
    }
    sqlite.close();
    assert.deepEqual(problems, []);
    assert.ok(cases > 100, `Only ran ${cases} cases`);
    assert.ok(routes.has('crystallized_action') && routes.has('agent_emergent'), [...routes].join());
  });
});

test('Built-in driver throws before writing: definitely not applied, status becomes rejected after rejection', async () => {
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

test('Rejected after commit timeout and late commit later lands: record does not say rejected', async () => {
  const { items, remote, kernel, txId } = await approvedOnRemote();
  remote.mode = 'late';
  await assert.rejects(kernel.commitTransaction(txId, ACTOR), /timeout/);
  const closed = await kernel.rejectTransaction(txId, ACTOR, 'no');
  await remote.late!();
  assert.deepEqual(items(), ['x']);
  assert.equal(closed.status, 'failed');
  assert.match(closed.error ?? '', /TX_COMMIT_OUTCOME_UNKNOWN/);
});

test('Someone commits with no response during rebase: rebase must restart and not overwrite that commit marker', async () => {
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

test('alang_flow reaches rejected terminal state after commit timeout: status is failed and notes possible side effect', async () => {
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

test('alang_flow concurrent advances on same tx: rejection is not silently overwritten by another advance', async () => {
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

test('Principal declared as agent by host cannot approve transactions', async () => {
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

test('Dispatching process dies: moves to dead_letter after lease expires with unknown outcome, never re-dispatched', async () => {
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
    assert.equal(kernel.listOutboxEffects('local')[0].status, 'dispatching', 'Cannot take over before lease expires');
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

test('Lease renews continuously during dispatch; if lease still expires, late completion is still marked delivered', async () => {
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
