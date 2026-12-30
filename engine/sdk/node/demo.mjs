// End-to-end demo: agent proposes a price change, check blocks it, agent revises, human approves, worker writes, then rolls back.
// Also serves as an external-system integration template: replace Shop with your own system.
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Engine } from './index.mjs';

const CONFIG = { policies: [{
  entity: 'price/*',
  execution: 'worker', // External system; updated by the worker below
  hostChecks: ['jump'], // Must pass the worker-registered check
  approval: { count: 1 }, // Requires one human approval (cannot be the proposer)
  undo: { mode: 'compensate' },
}] };

/** In-memory mock store; in production this would be a database or API. */
class Shop {
  prices = new Map([['price/7', { version: '3', content: { price: 120 } }]]);
  done = new Map();

  async read(entity) {
    return this.prices.get(entity) ?? { version: '0', content: null };
  }

  async write({ change, entity }, content) {
    const version = String(Number((await this.read(entity)).version) + 1);
    this.prices.set(entity, { version, content });
    this.done.set(change, { receipt: `SHOP-${version}`, version }); // Persist change ID so find() can reconcile
    return this.done.get(change);
  }

  async find({ change }) {
    return this.done.get(change);
  }
}

function jump({ before, undoOf }, { price }) {
  const old = before.content.price;
  if (!undoOf && Math.abs(price - old) > old * 0.1) return [`max 10% change per step, currently ${old}`];
}

export async function demo() {
  const folder = await mkdtemp(join(tmpdir(), 'state-loop-demo-'));
  await writeFile(join(folder, 'config.json'), JSON.stringify(CONFIG));
  const engine = new Engine({ db: join(folder, 'ledger.db'), config: join(folder, 'config.json') });
  try {
    await run(engine, new Shop());
  } finally {
    await engine.close();
    await rm(folder, { recursive: true, force: true }).catch(() => {}); // Windows AV may briefly hold file handles
  }
}

async function run(engine, shop) {
  const [bot, amy] = [engine.agent('price-bot', { tenant: 't1' }), engine.human('amy', { tenant: 't1' })];
  const worker = engine.worker('shop-bridge', { tenant: 't1' });
  worker.check('jump', jump);
  worker.system('price/*', { read: (entity) => shop.read(entity), write: (change, content) => shop.write(change, content), find: (change) => shop.find(change) });
  // In production, run worker.run() in its own process instead of stepping with tick().
  const price = async () => (await shop.read('price/7')).content.price;

  let { change } = await bot.call('change.propose', { entity: 'price/7', key: 'raise-1', baseVersion: '3', after: { inline: { price: 500 } }, summary: 'Raise price' });
  await worker.tick();
  ({ change } = await bot.call('change.get', { change: change.change }));
  console.log(`1. Agent changes price/7 from 120 to 500. Blocked: ${change.issues[0].message}`);

  await bot.call('change.revise', { change: change.change, baseVersion: '3', after: { inline: { price: 130 } } });
  await worker.tick();
  ({ change } = await bot.call('change.get', { change: change.change }));
  console.log(`2. Agent retries with 130 based on the reason. Check passed, ${change.approvalsRequired} more approval needed`);

  await bot.call('change.decide', { change: change.change, decision: 'approve', digest: change.digest })
    .catch((error) => console.log(`3. Agent tries to approve its own change. Rejected: ${error.code}`));

  await amy.call('change.decide', { change: change.change, decision: 'approve', digest: change.digest });
  await worker.tick();
  ({ change } = await bot.call('change.get', { change: change.change }));
  console.log(`4. amy approves. Shop is now ${await price()}, receipt ${change.receipt}`);

  const undo = (await bot.call('change.undo', { change: change.change, key: 'undo-1', reason: 'Wrong price' })).change;
  await worker.tick();
  await amy.call('change.decide', { change: undo.change, decision: 'approve', digest: undo.digest });
  await worker.tick();
  console.log(`5. Agent requests rollback, amy approves. Shop is back to ${await price()}`);
}
