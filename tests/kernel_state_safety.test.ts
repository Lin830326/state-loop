import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { StateKernel, StaleTransactionError } from '../src/kernel/kernel.ts';
import { createGuardedKernel } from '../src/kernel/presets.ts';
import { SqliteStateDriver } from '../src/kernel/sqlite-driver.ts';
import { InMemoryKernelStore, SqliteKernelStore } from '../src/kernel/store.ts';
import { InMemoryStateDriver } from '../src/kernel/types.ts';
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
    let interfere = false;
    class RacingDriver extends SqliteStateDriver<Items> {
      override async rollbackState(
        ...args: Parameters<SqliteStateDriver<Items>['rollbackState']>
      ): Promise<Items> {
        const restored = await super.rollbackState(...args);
        if (interfere) {
          interfere = false;
          const version = other.getCurrentVersion();
          await other.commitState({ items: ['other'] }, { version: version + 1, actor: ACTOR, summary: 'other process' });
        }
        return restored;
      }
    }
    const kernel = new StateKernel<Items>({
      driver: new RacingDriver({ domain: 'd', initialState: { items: [] }, store }),
      store,
      governanceMode: 'direct_tx',
    });
    await addItem(kernel, 'a'); // v1
    await addItem(kernel, 'b'); // v2
    interfere = true;
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a']); // v3，其他行程隨即提交 v4
    const rollback = store.loadTransactions('d').find((t) => t.mode === 'rollback');
    assert.equal(rollback?.nextVersion, 3);
    assert.deepEqual((await kernel.undo(ACTOR)).items, ['a'], 'v4 的前一版是 v3 的內容');
    kernel.close();
  });
});
