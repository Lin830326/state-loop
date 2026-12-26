// 一個核心治理多份遠端資料時，還原其中一份不可影響其他份
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { HttpStateDriver, type HttpStateDriverOptions } from '../src/kernel/remote.ts';
import { SqliteStateDriver } from '../src/kernel/sqlite-driver.ts';
import { InMemoryKernelStore, SqliteKernelStore, type KernelStore } from '../src/kernel/store.ts';
import type { KernelTransaction } from '../src/kernel/types.ts';
import { removeTempDir } from './helpers/tmp.ts';

interface Order {
  items: string[];
}

const actorFor = (entity: string, tenantId = 't1', extraScope: Record<string, string> = {}): ActorContext => ({
  userId: `user-${entity}`,
  tenantId,
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
  rlsScope: { entity, ...extraScope },
});

const A = actorFor('a');
const B = actorFor('b');
const AMBIGUOUS = { code: 'E_ROLLBACK_ENTITY_AMBIGUOUS' };

/** 遠端宿主：每個租戶的每個 entity 各有自己的版本號，還原時產生新版本 */
function remoteHost() {
  const histories = new Map<string, Order[]>();
  const historyOf = (actor: ActorContext): Order[] => {
    const key = `${actor.tenantId}/${actor.rlsScope.entity}`;
    if (!histories.has(key)) histories.set(key, [{ items: [] }]);
    return histories.get(key)!;
  };
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as Record<string, any>;
    const history = historyOf(body.actor);
    const path = new URL(String(url)).pathname;
    if (path === '/commit') {
      if (body.version !== history.length) return Response.json({ actualVersion: history.length - 1 }, { status: 409 });
      history.push(body.nextState);
    } else if (path === '/rollback') {
      history.push(structuredClone(history[body.targetVersion]));
    }
    return Response.json({ state: history.at(-1), version: history.length - 1 });
  }) as typeof fetch;
  return { fetchImpl, items: (actor: ActorContext) => historyOf(actor).at(-1)!.items, historyOf };
}

function setup(
  options: { store?: KernelStore; host?: ReturnType<typeof remoteHost>; entityId?: unknown } = {},
) {
  const host = options.host ?? remoteHost();
  const store = options.store ?? new InMemoryKernelStore();
  const driver = new HttpStateDriver<Order>({
    domain: 'orders',
    baseUrl: 'http://host.test',
    fetchImpl: host.fetchImpl,
    ...(options.entityId === undefined ? {} : { entityId: options.entityId }),
  } as HttpStateDriverOptions<Order>);
  const kernel = new StateKernel<Order>({
    driver,
    store,
    governanceMode: 'direct_tx',
    crystallizationMode: 'suggest',
    effectExtractor: ({ tx }) => [{ effectName: 'charge', payload: { item: tx.params.item } }],
  });
  const charged: unknown[] = [];
  const refunded: unknown[] = [];
  kernel.registerEffectHandler('charge', {
    execute: (effect) => void charged.push(effect.payload.item),
    compensate: (effect) => void refunded.push(effect.payload.item),
  });
  const add = async (actor: ActorContext, item: string): Promise<KernelTransaction<Order>> => {
    const tx = await kernel.evolveState({
      actor,
      goal: `add ${item}`,
      params: { item },
      transformCode: '(s, p) => ({ ...s, items: [...s.items, String(p.item)] })',
    });
    assert.equal(tx.status, 'committed');
    return tx;
  };
  const statusOf = (txId: string) => store.loadTransactions('orders').find((tx) => tx.txId === txId)?.status;
  const effectStatusOf = (txId: string) =>
    store.loadOutboxEffects('orders').filter((e) => e.txId === txId && !e.isCompensation).map((e) => e.status);
  return { host, store, driver, kernel, charged, refunded, add, statusOf, effectStatusOf };
}

for (const [label, other] of [
  ['同租戶的另一份資料', B],
  ['另一個租戶', actorFor('a', 't2')],
] as const) {
  test(`${label}先還原過，不影響這一份要還原到哪一版`, async () => {
    const { kernel, add, host } = setup();
    for (const item of ['b1', 'b2']) await add(other, item);
    await kernel.undo(other); // other 的 v3 是 v1 的內容
    for (const item of ['a1', 'a2', 'a3']) await add(A, item);
    assert.deepEqual((await kernel.undo(A)).items, ['a1', 'a2']);
    assert.deepEqual(host.items(A), ['a1', 'a2']);
    assert.deepEqual(host.items(other), ['b1']);
  });
}

test('還原甲不會把乙的交易標成已還原，也不會取消或補償乙的外部動作', async () => {
  const { kernel, add, charged, refunded, statusOf, effectStatusOf } = setup();
  const b1 = await add(B, 'b1');
  const a1 = await add(A, 'a1');
  await kernel.dispatchPendingEffects();
  const b2 = await add(B, 'b2');
  const a2 = await add(A, 'a2');
  await kernel.undo(A);
  await kernel.undo(A);
  await kernel.dispatchPendingEffects();

  assert.deepEqual([statusOf(a1.txId), statusOf(a2.txId)], ['rolled_back', 'rolled_back']);
  assert.deepEqual([statusOf(b1.txId), statusOf(b2.txId)], ['committed', 'committed']);
  assert.deepEqual(effectStatusOf(a2.txId), ['dead_letter'], '甲尚未送出的動作仍要取消');
  assert.deepEqual(effectStatusOf(b2.txId), ['delivered']);
  assert.deepEqual(charged, ['b1', 'a1', 'b2']);
  assert.deepEqual(refunded, ['a1']);
});

test('甲的還原紀錄寫入失敗時，乙的還原仍會真的執行，甲重試只補寫紀錄', async () => {
  const { kernel, add, host, store } = setup();
  for (const [actor, item] of [[A, 'a1'], [A, 'a2'], [B, 'b1'], [B, 'b2']] as const) await add(actor, item);
  const save = store.saveTransaction.bind(store);
  store.saveTransaction = () => {
    throw new Error('disk full');
  };
  await assert.rejects(kernel.undo(A), { code: 'E_ROLLBACK_UNRECORDED' });
  await assert.rejects(kernel.undo(B), { code: 'E_ROLLBACK_UNRECORDED' });
  store.saveTransaction = save;
  assert.deepEqual((await kernel.undo(B)).items, ['b1']);
  assert.deepEqual((await kernel.undo(A)).items, ['a1']);
  assert.deepEqual([host.historyOf(A).length, host.historyOf(B).length], [4, 4], '重試不會再多退一版');
});

test('重新開啟資料庫後仍分得出是哪一份資料', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-undo-entity-'));
  const host = remoteHost();
  const stores: SqliteKernelStore[] = [];
  const open = () => {
    stores.push(new SqliteKernelStore(join(dir, 'k.sqlite')));
    return setup({ host, store: stores.at(-1) });
  };
  try {
    const first = open();
    for (const item of ['b1', 'b2']) await first.add(B, item);
    await first.kernel.undo(B);
    for (const item of ['a1', 'a2', 'a3']) await first.add(A, item);
    await first.kernel.dispatchPendingEffects();

    const second = open();
    assert.deepEqual((await second.kernel.undo(A)).items, ['a1', 'a2']);
    assert.deepEqual((await second.kernel.undo(A)).items, ['a1']);
    await second.kernel.dispatchPendingEffects();
    assert.deepEqual(second.refunded, ['a3', 'a2']);
  } finally {
    for (const store of stores) store.close();
    await removeTempDir(dir);
  }
});

test('同一份資料由不同 rlsScope 的人提交：沒設 entityId 就拒絕，且什麼都不動', async () => {
  const approver = actorFor('a', 't1', { role: 'approver' });
  for (const revert of ['undo', 'rollbackTo'] as const) {
    const { kernel, add, host, store, refunded } = setup();
    await add(approver, 'a1');
    await add(A, 'a2');
    await kernel.dispatchPendingEffects();
    assert.deepEqual((await kernel.undo(A)).items, ['a1'], 'v2 是自己提交的，分得清楚');
    const before = JSON.stringify([store.loadTransactions('orders'), store.loadOutboxEffects('orders')]);
    await assert.rejects(revert === 'undo' ? kernel.undo(approver) : kernel.rollbackTo(0, A), AMBIGUOUS);
    assert.equal(host.historyOf(A).length, 4);
    assert.equal(JSON.stringify([store.loadTransactions('orders'), store.loadOutboxEffects('orders')]), before);
    await kernel.dispatchPendingEffects();
    assert.deepEqual(refunded, ['a2']);
  }
});

test('設定 entityId 後，不同 rlsScope 的人可以還原同一份資料，別份仍不受影響', async () => {
  const approver = actorFor('a', 't1', { role: 'approver' });
  const { kernel, add, host, refunded, statusOf } = setup({ entityId: (actor: ActorContext) => actor.rlsScope.entity });
  await add(approver, 'a1');
  await add(A, 'a2');
  const b1 = await add(B, 'b1');
  const other = await add(actorFor('a', 't2'), 'other-tenant');
  host.historyOf(B).push({ items: ['b1', '外部系統自己改的'] });
  await kernel.dispatchPendingEffects();
  // b 的 v2 是外部改的；a 的 v2 有宿主給的代號，確定不是 b 的，不必拒絕
  assert.deepEqual((await kernel.undo(B)).items, ['b1']);
  await kernel.undo(approver);
  await kernel.undo(A);
  await kernel.dispatchPendingEffects();
  assert.deepEqual([host.items(A), host.items(B)], [[], ['b1']]);
  assert.deepEqual(refunded, ['a2', 'a1']);
  assert.deepEqual([statusOf(b1.txId), statusOf(other.txId)], ['committed', 'committed']);
});

test('舊版寫入的紀錄沒有記下是哪一份：拒絕還原；宣告整個領域只有一份後可以', async () => {
  const { kernel, add, store, host } = setup();
  for (const item of ['a1', 'a2']) await add(A, item);
  for (const tx of store.loadTransactions<Order>('orders')) store.saveTransaction({ ...tx, entityKey: undefined });
  await assert.rejects(kernel.undo(A), AMBIGUOUS);
  const a3 = await add(A, 'a3');
  assert.deepEqual((await kernel.undo(A)).items, ['a1', 'a2'], '升級後的變更可以還原');
  assert.equal(store.loadTransactions('orders').find((tx) => tx.txId === a3.txId)?.status, 'rolled_back');
  await assert.rejects(kernel.undo(A), AMBIGUOUS);

  const single = setup({ store, host, entityId: 'the-only-order' });
  assert.deepEqual((await single.kernel.undo(A)).items, ['a1']);
  assert.deepEqual((await single.kernel.undo(actorFor('a', 't1', { role: 'approver' }))).items, []);
});

test('整個領域共用一份狀態時，另一個租戶接著還原會繼續往前，不會來回跳', async () => {
  const store = new SqliteKernelStore(':memory:');
  const driver = new SqliteStateDriver<Order>({ domain: 'shared', store, initialState: { items: [] } });
  const kernel = new StateKernel<Order>({ driver, store, governanceMode: 'direct_tx' });
  for (const item of ['x1', 'x2', 'x3']) {
    await kernel.evolveState({
      actor: A,
      goal: item,
      params: { item },
      transformCode: '(s, p) => ({ ...s, items: [...s.items, String(p.item)] })',
    });
  }
  assert.deepEqual((await kernel.undo(A)).items, ['x1', 'x2']);
  assert.deepEqual((await kernel.undo(actorFor('b', 't2'))).items, ['x1']);
  assert.ok(store.loadTransactions('shared').every((tx) => !('entityKey' in tx)));
  kernel.close();
});
