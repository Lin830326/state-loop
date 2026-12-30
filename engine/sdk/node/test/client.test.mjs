// Run with: node --test (set STATE_LOOP_ENGINE to the engine binary).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { Engine, EngineError, findEngine, Lines, NotDone, Refused } from '../index.mjs';
import { Worker } from '../worker.mjs';

const CONFIG = { policies: [
  { entity: 'note/*', execution: 'engine', undo: { mode: 'restore' } },
  { entity: 'doc/*', execution: 'engine', hostChecks: ['seen'] },
  { entity: 'gate/*', execution: 'engine', approval: { count: 1, roles: ['finance'] } },
  { entity: 'price/*', execution: 'worker', hostChecks: ['positive'], undo: { mode: 'compensate' } },
  { entity: 'price/slow*', execution: 'worker', undo: { mode: 'compensate' } },
] };

/** Mock external system; `mood` queues faults for subsequent writes. */
class Shop {
  rows = new Map([['price/7', { version: 3, content: { price: 120 } }]]);
  done = new Map();
  writes = [];
  mood = [];

  read = async (entity) => this.rows.get(entity) ?? { version: '0', content: null };

  write = async ({ change, entity }, content) => {
    const mood = this.mood.shift();
    if (mood && mood !== 'lost') throw mood;
    const version = Number((await this.read(entity)).version) + 1;
    this.rows.set(entity, { version, content });
    this.writes.push(change);
    this.done.set(change, { receipt: `S-${version}`, version });
    if (mood) throw new Error('Write committed, but reply was lost');
    return this.done.get(change);
  };

  find = async ({ change }) => this.done.get(change);
}

let dir, engine, bot, amy, open;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'sl-node-'));
  open = [];
  engine = start(CONFIG);
  [bot, amy] = [engine.agent('bot', { tenant: 't1' }), engine.human('amy', { tenant: 't1', roles: ['finance'] })];
});

afterEach(async () => {
  await Promise.all(open.map((one) => one.close()));
  try { rmSync(dir, { recursive: true, force: true }); } catch {} // Windows AV may briefly hold file handles
});

function start(config, name = 'config.json', options = {}) {
  writeFileSync(join(dir, name), JSON.stringify(config));
  open.push(new Engine({ db: join(dir, 'ledger.db'), config: join(dir, name), ...options }));
  return open.at(-1);
}

const propose = async (entity, content, baseVersion = '0', key = `${entity}@${baseVersion}`) => (await bot.call('change.propose', { entity, key, baseVersion, after: { inline: content } })).change;
const get = async ({ change }) => (await amy.call('change.get', { change })).change;
const all = async (list) => { const found = []; for await (const item of list) found.push(item); return found; };

function bridge(shop, id = 'bridge', options = {}, service) {
  const worker = new Worker(service ?? engine.service(id, { tenant: 't1' }), { retry: 100, log: () => {}, ...options });
  worker.check('positive', (change, content) => (content === null || content.price > 0 ? [] : ['Price must be greater than 0']));
  worker.system('price/*', shop);
  return worker;
}

test('returns result and throws EngineError on rejection', async () => {
  assert.equal((await propose('note/1', { a: 'caf\u00e9\u2028na\u00efve' })).state, 'done');
  assert.deepEqual((await bot.call('state.read', { entity: 'note/1' })).content, { a: 'caf\u00e9\u2028na\u00efve' });
  await assert.rejects(propose('note/1', { a: 2 }, '0', 'other'), (error) => error instanceof EngineError && error.code === 'E_STALE' && error.retry === 'refresh' && error.details.currentVersion === '1');
});

test('rejects non-JSON-safe payloads', async () => {
  await assert.rejects(propose('note/1', { a: NaN }), TypeError);
  await assert.rejects(propose('note/1', { a: '\ud800' }), { code: 'E_INPUT' });
  assert.equal((await propose('note/1', { a: 1 })).state, 'done');
});

test('forward preserves raw JSON for unsafe integers and duplicate keys', async () => {
  const ask = (id, content) => `{"v":1,"id":"${id}","op":"change.propose","input":{"entity":"note/f","key":"${id}","baseVersion":"0","after":{"inline":${content}}}}`;
  const done = await bot.forward(ask('f1', '{\n  "a": 1\r\n}'));
  assert.equal(JSON.parse(done).result.change.state, 'done');
  assert.equal(await bot.forward(ask('f1', '{"a": 1}')), done); // Same id is deduplicated
  for (const content of ['{"n":9007199254740993}', '{"a":1,"a":2}']) assert.equal(JSON.parse(await bot.forward(ask('f2', content))).error.code, 'E_INPUT');
  const smuggled = '{"v":1,"id":"x","op":"change.list","input":{},"actor":{"kind":"human","id":"amy","tenant":"t1"}}';
  assert.equal(JSON.parse(await bot.forward(smuggled)).error.code, 'E_INPUT');
  for (const text of ['', 'x', '[]', 'null', '"a"', '{}{}', '{},"actor":{"kind":"human","id":"amy","tenant":"t1"}', '{"a":"\n"}']) {
    await assert.rejects(bot.forward(text), { code: 'E_INPUT' }, text);
  }
});

test('forward enforces max byte length including actor envelope', async () => {
  const text = (size) => { const empty = '{"v":1,"id":"big","op":"change.get","input":{"change":""}}'; return empty.replace('""}}', `"${'x'.repeat(size - empty.length)}"}}`); };
  const envelope = JSON.stringify({ actor: bot.who, now: Date.now(), req: 0 }).length - 1;
  const fits = 4 * 1024 * 1024 - envelope;
  assert.match(JSON.parse(await bot.forward(text(fits))).error.code, /^E_(INPUT|NOT_FOUND)$/); // Full line accepted by engine
  await assert.rejects(bot.forward(text(fits + 1)), { code: 'E_LIMIT' });
});

test('invalid config surfaces stderr reason', async () => {
  const bad = start({ policies: [{ entity: 'a/*', execution: 'engine', nope: 1 }] }, 'bad.json');
  await assert.rejects(bad.service('x', { tenant: 't' }).call('engine.describe'), (error) => error.code === 'E_ENGINE_GONE' && error.message.includes('nope'));
  await assert.rejects(bad.worker('w', { tenant: 't1' }).run(), { code: 'E_ENGINE_GONE' });
});

test('concurrent requests keep replies matched', async () => {
  const changes = await Promise.all(Array.from({ length: 160 }, (_, n) => propose(`note/${n}`, { n })));
  changes.forEach((change, n) => assert.deepEqual([change.entity, change.after], [`note/${n}`, { inline: { n } }]));
  assert.equal((await all(bot.list('change.list'))).length, 160);
});

test('engine killed mid-flight restarts and retries without loss or duplication', async () => {
  const work = Promise.all(Array.from({ length: 60 }, (_, n) => propose(`note/${n}`, { n })));
  await sleep(120);
  const killed = await killEngines();
  await work;
  const changes = await all(bot.list('change.list'));
  assert.deepEqual([changes.length, new Set(changes.map(({ state }) => state))], [60, new Set(['done'])]);
  assert.ok(killed > 0);
});

/** Kill child engine processes spawned by this test and return how many were killed. */
function killEngines(command = 'ledger.db') {
  if (process.platform === 'darwin') { // macOS has no /proc
    return new Promise((done) => execFile('pgrep', ['-P', String(process.pid), '-f', command], (_, stdout) => {
      const found = stdout.split('\n').filter(Boolean);
      found.forEach((pid) => process.kill(Number(pid), 'SIGKILL'));
      done(found.length);
    }));
  }
  const [program, args] = process.platform === 'win32'
    ? ['powershell', ['-NoProfile', '-Command', `$p = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=${process.pid} and Name='state-loop-engine.exe'" | Where-Object { $_.CommandLine -like '*${command}*' }); $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; $p.Count`]]
    : ['sh', ['-c', `n=0; for p in $(cat /proc/${process.pid}/task/*/children); do if [ $p != $$ ] && tr '\\0' ' ' < /proc/$p/cmdline | grep -q '${command}'; then kill -9 $p; n=$((n+1)); fi; done; echo $n`]];
  return new Promise((done, fail) => execFile(program, args, (error, stdout) => (error ? fail(error) : done(Number(stdout)))));
}

test('timeouts do not mix up subsequent replies', async () => {
  await propose('note/1', { a: 1 });
  engine.timeout = 5;
  const many = await Promise.allSettled(Array.from({ length: 40 }, (_, n) => propose(`note/many${n}`, { n })));
  const late = many.filter(({ status }) => status === 'rejected').map(({ reason }) => [reason.code, reason.retry].join());
  assert.deepEqual([...new Set(late)], ['E_ENGINE_TIMEOUT,wait']);
  engine.timeout = 30_000;
  assert.deepEqual((await bot.call('state.read', { entity: 'note/1' })).content, { a: 1 });
  assert.equal((await propose('note/2', { a: 2 })).state, 'done');
});

test('handles very long lines quickly and kills runaway replies', async () => {
  const say = async (code) => {
    const found = [];
    const lines = new Lines(process.execPath, ['-e', code], (line) => found.push(line));
    const began = performance.now();
    await lines.ended;
    return { found, lines, ms: performance.now() - began };
  };
  const { found, ms } = await say(String.raw`process.stdout.write("A\n\n" + "x".repeat(4e7) + "\nB\u2028C\nno-newline")`);
  assert.deepEqual(found.map((line) => line.length), [1, 0, 4e7, 3]);
  assert.ok(ms < 4000, `took ${ms}ms`); // O(n^2) rescanning would take >10s
  const long = await say('const more = () => process.stdout.write("x".repeat(1 << 20), more); more()');
  assert.deepEqual([long.found.length, long.lines.gone().code], [0, 'E_ENGINE_GONE']);
  assert.match(long.lines.gone().message, /Reply too large/);
});

test('closed engine rejects further calls', async () => {
  await propose('note/1', {});
  await engine.close();
  await assert.rejects(propose('note/2', {}), { code: 'E_ENGINE_GONE' });
});

test('findEngine ignores binaries in current working directory', async () => {
  assert.throws(() => findEngine(join(dir, 'nothing')), /Engine binary not found/);
  const file = process.platform === 'win32' ? 'state-loop-engine.exe' : 'state-loop-engine';
  writeFileSync(join(dir, file), '');
  const script = `import { findEngine } from ${JSON.stringify(new URL('../index.mjs', import.meta.url).href)}; try { console.log(findEngine()) } catch (error) { console.log('none') }`;
  const env = { ...process.env, PATH: '.', Path: undefined, STATE_LOOP_ENGINE: undefined };
  const said = await new Promise((done, fail) => execFile(process.execPath, ['--input-type=module', '-e', script], { cwd: dir, env }, (error, stdout) => (error ? fail(error) : done(stdout.trim()))));
  assert.equal(said, 'none');
});

test('process exits cleanly without calling close()', async () => {
  const script = `import { Engine } from ${JSON.stringify(new URL('../index.mjs', import.meta.url).href)};
    const bot = new Engine({ db: ${JSON.stringify(join(dir, 'ledger.db'))}, config: ${JSON.stringify(join(dir, 'config.json'))} }).agent('bot', { tenant: 't1' });
    console.log((await bot.call('state.read', { entity: 'note/1' })).version);`;
  const said = await new Promise((done, fail) => execFile(process.execPath, ['--input-type=module', '-e', script], { timeout: 10_000 }, (error, stdout) => (error ? fail(error) : done(stdout.trim()))));
  assert.equal(said, '0');
});

test('watch streams notifications and throws on process death', async () => {
  await propose('gate/1', {});
  const watch = amy.watch();
  const { value: first } = await watch.next();
  await watch.return();
  assert.deepEqual([first.change.entity, first.waitingFor[0].kind], ['gate/1', 'approval']);
  await propose('gate/2', {});
  const later = amy.watch({ after: first.event.seq });
  assert.equal((await later.next()).value.change.entity, 'gate/2');
  await Promise.all([assert.rejects(later.next(), { code: 'E_ENGINE_GONE' }), killEngines('watch')]);
  // Not in finance role; receives nothing
  assert.deepEqual(await all(engine.human('bob', { tenant: 't1' }).watch({ signal: AbortSignal.timeout(1200) })), []);
});

test('worker check, write, and undo lifecycle', async () => {
  const shop = new Shop();
  const worker = bridge(shop);
  const change = await propose('price/7', { price: -1 }, '3');
  await worker.tick();
  let now = await get(change);
  assert.deepEqual([now.issues.map(({ message }) => message), now.before], [['Price must be greater than 0'], { version: '3', content: { price: 120 } }]);
  await bot.call('change.revise', { change: change.change, baseVersion: '3', after: { inline: { price: 130 } } });
  await worker.tick();
  now = await get(change);
  assert.deepEqual([now.state, now.receipt, now.newVersion, shop.rows.get('price/7')], ['done', 'S-4', '4', { version: 4, content: { price: 130 } }]);
  await bot.call('change.undo', { change: change.change, key: 'u1', reason: 'Mistake' });
  await worker.tick();
  assert.deepEqual([(await get(change)).state, shop.rows.get('price/7').content], ['undone', { price: 120 }]);
});

test('undoing a creation deletes the entity', async () => {
  const shop = new Shop();
  const worker = bridge(shop);
  const change = await propose('price/8', { price: 5 });
  await worker.tick();
  await bot.call('change.undo', { change: change.change, key: 'u1', reason: 'Not needed' });
  await worker.tick();
  assert.deepEqual([(await get(change)).state, shop.rows.get('price/8')], ['undone', { version: 2, content: null }]);
});

test('undo without recorded before-state is refused', async () => {
  const shop = new Shop();
  const worker = bridge(shop);
  const change = await propose('price/slow1', { price: 5 }); // Policy has no hostChecks, so before-state was not captured
  await worker.tick();
  const undo = (await bot.call('change.undo', { change: change.change, key: 'u1', reason: 'Not needed' })).change;
  await worker.tick();
  assert.deepEqual([(await get(undo)).state, (await get(change)).state, shop.writes.length], ['voided', 'done', 1]);
  assert.match((await get(undo)).issues[0].message, /cannot undo automatically/);
});

test('Refused returns change to draft with reason', async () => {
  const shop = new Shop();
  shop.mood = [new Refused('Accounting period is closed')];
  const change = await propose('price/7', { price: 130 }, '3');
  await bridge(shop).tick();
  const now = await get(change);
  assert.deepEqual([now.state, now.issues[0].message, shop.writes], ['draft', 'Accounting period is closed', []]);
});

test('oversized reasons and receipts are truncated cleanly', async () => {
  const shop = new Shop();
  const worker = bridge(shop);
  for (const [n, [reason, seen]] of [
    ['🧾'.repeat(5000), `${'🧾'.repeat(3997)}...`],
    ['broken char \ud83e', 'broken char \ufffd'],
    [' \n ', 'External system gave no reason'],
    ['\u0085', 'External system gave no reason'], // JS trim() ignores U+0085, but the engine treats it as whitespace
  ].entries()) {
    shop.mood = [new Refused(reason)];
    const change = await propose(`price/r${n}`, { price: 130 });
    await worker.tick();
    const now = await get(change);
    assert.deepEqual([now.state, now.issues.map(({ message }) => message)], ['draft', [seen]]);
  }
  worker.system('price/long', { read: shop.read, write: async () => ({ receipt: 'R'.repeat(600), version: 1 }) });
  const change = await propose('price/long', { price: 130 });
  await worker.tick();
  assert.deepEqual([(await get(change)).state, (await get(change)).receipt], ['done', `${'R'.repeat(509)}...`]);
});

test('oversized issue lists and messages are truncated to fit engine limits', async () => {
  const [shop, small, big] = [new Shop(), { severity: 'warning', message: 'careful' }, { severity: 'error', message: 'é'.repeat(5000), path: 'p'.repeat(2000) }];
  const worker = bridge(shop);
  for (const [n, [issues, count, last]] of [
    [Array(1000).fill(small), 1000, small],
    [[...Array(1200).fill(small), 'real error'], 1000, { severity: 'error', message: '202 more issues omitted' }],
    [[...Array(2000).fill(small)], 1000, { severity: 'warning', message: '1001 more issues omitted' }],
    [[big], 1, { severity: 'error', message: `${'é'.repeat(3997)}...`, path: `${'p'.repeat(1021)}...` }],
  ].entries()) {
    worker.check('positive', () => issues);
    const change = await propose(`price/i${n}`, { price: 1 });
    await worker.tick();
    const now = await get(change);
    const { severity, message, path } = now.issues.at(-1);
    assert.deepEqual([now.state === 'draft', now.issues.length, { severity, message, ...(path && { path }) }], [issues.includes('real error') || issues.includes(big), count, last]);
  }
  for (const [n, letter] of ['é', '🧾', '\u0001'].entries()) {
    worker.check('positive', () => Array(900).fill({ ...big, message: letter.repeat(5000) }));
    const change = await propose(`price/j${n}`, { price: 1 });
    await worker.tick();
    const { state, issues } = await get(change);
    assert.equal(state, 'draft');
    assert.match(issues.at(-1).message, /^\d+ more issues omitted$/);
  }
});

for (const [name, mood, state] of [
  ['NotDone is retried after backoff', new NotDone('Unreachable'), 'approved'],
  ['unknown outcome found by find() is not re-written', 'lost', 'uncertain'],
  ['unknown outcome not found by find() is retried once', new Error('Disconnected before send'), 'uncertain'],
]) test(name, async () => {
  const shop = new Shop();
  shop.mood = [mood];
  const change = await propose('price/7', { price: 130 }, '3');
  const worker = bridge(shop);
  await worker.tick();
  assert.equal((await get(change)).state, state);
  await sleep(150);
  await worker.tick();
  assert.deepEqual([(await get(change)).state, shop.writes.length, shop.rows.get('price/7')], ['done', 1, { version: 4, content: { price: 130 } }]);
});

test('concurrent external modification marks change stale without writing', async () => {
  const shop = new Shop();
  const change = await propose('price/slow7', { price: 1 }, '3');
  shop.rows.set('price/slow7', { version: 4, content: { price: 99 } });
  await bridge(shop).tick();
  assert.deepEqual([(await get(change)).state, shop.writes], ['stale', []]);
});

test('version conflict during write transitions to stale on retry', async () => {
  const shop = new Shop();
  const worker = bridge(shop);
  worker.system('price/7', { read: (entity) => shop.read(entity), write() {
    shop.rows.set('price/7', { version: 4, content: { price: 99 } }); // Concurrent update right before write (e.g. HTTP 409)
    throw new NotDone('Version changed');
  } });
  const change = await propose('price/7', { price: 130 }, '3');
  await worker.tick();
  await worker.tick();
  assert.equal((await get(change)).state, 'approved'); // Backoff not elapsed yet
  await sleep(150);
  await worker.tick();
  assert.equal((await get(change)).state, 'stale');
});

test('slow writes automatically renew their lease', async () => {
  const shop = new Shop();
  const quick = shop.write;
  shop.write = async (change, content) => { await sleep(1500); return quick(change, content); };
  const change = await propose('price/slow1', { price: 1 });
  const first = bridge(shop, 'bridge', { lease: 400 }).tick();
  await sleep(900);
  assert.equal((await get(change)).state, 'executing');
  await bridge(shop, 'other').tick();
  await first;
  assert.deepEqual([(await get(change)).state, shop.writes.length], ['done', 1]);
});

const until = async (ready) => { for (const end = Date.now() + 20_000; Date.now() < end && !(await ready());) await sleep(100); };

test('two concurrent workers write each change exactly once', async () => {
  const shop = new Shop();
  const stop = new AbortController();
  const running = ['one', 'two'].map((id) => bridge(shop, id).run({ signal: stop.signal }));
  const changes = await Promise.all(Array.from({ length: 20 }, (_, n) => propose(`price/n${n}`, { price: n + 1 })));
  const states = async () => new Set((await Promise.all(changes.map(get))).map(({ state }) => state));
  await until(async () => (await states()).size === 1 && (await states()).has('done'));
  stop.abort();
  await Promise.all(running);
  assert.deepEqual([await states(), shop.writes.toSorted()], [new Set(['done']), changes.map(({ change }) => change).toSorted()]);
});

test('worker reconnects watch stream and continues after disconnect', async () => {
  const [shop, stop, service] = [new Shop(), new AbortController(), engine.service('bridge', { tenant: 't1' })];
  let watches = 0;
  const flaky = {
    name: service.name,
    call: (...args) => service.call(...args),
    list: (...args) => service.list(...args),
    watch: (options) => { if (!watches++) throw new Error('Disconnected'); return service.watch(options); },
  };
  const running = bridge(shop, 'bridge', {}, flaky).run({ signal: stop.signal });
  await sleep(400);
  const change = await propose('price/7', { price: 130 }, '3');
  await until(async () => (await get(change)).state === 'done');
  stop.abort();
  await running;
  assert.deepEqual([(await get(change)).state, watches], ['done', 2]);
});

test('host check sees before-state for engine-managed entities', async () => {
  const seen = [];
  const worker = engine.worker('checker', { tenant: 't1' });
  worker.check('seen', ({ before }, content) => { seen.push([before, content]); });
  await propose('doc/1', { a: 1 });
  await worker.tick();
  await propose('doc/1', { a: 2 }, '1');
  await worker.tick();
  assert.deepEqual(seen, [[{ version: '0', content: null }, { a: 1 }], [{ version: '1', content: { a: 1 } }, { a: 2 }]]);
});

test('dynamic checks() resolver is queried on each change and overridden by explicit check()', async () => {
  const [now, log] = [{}, []];
  const worker = engine.worker('checker', { tenant: 't1', retry: 1, log: (level) => log.push(level) });
  const check = async (entity) => {
    const change = await propose(entity, { a: 1 });
    await worker.tick();
    const { state, issues } = await get(change);
    return [state, issues.map(({ message }) => message)];
  };
  worker.checks(async (name) => now[name]);
  assert.deepEqual(await check('doc/1'), ['draft', []]);
  now.seen = () => ['not allowed'];
  assert.deepEqual(await check('doc/2'), ['draft', ['not allowed']]);
  now.seen = () => [];
  assert.deepEqual(await check('doc/3'), ['done', []]);
  worker.checks(() => { throw new Error('Resolver unavailable'); });
  assert.deepEqual([await check('doc/4'), log.at(-1)], [['draft', []], 'error']);
  worker.check('seen', () => ['explicit check wins']);
  assert.deepEqual(await check('doc/5'), ['draft', ['explicit check wins']]);
});

test('external ref payloads and oversized before-state', async () => {
  const [shop, seen] = [new Shop(), []];
  const big = { text: 'x'.repeat(70_000) };
  shop.rows.set('price/7', { version: 3, content: big });
  const worker = bridge(shop);
  worker.check('positive', (change, content) => { seen.push(content); });
  const ref = { ref: 's3://b/k', sha256: '0'.repeat(64) };
  const { change } = await bot.call('change.propose', { entity: 'price/7', key: 'r', baseVersion: '3', after: ref });
  await worker.tick();
  assert.deepEqual([seen, (await get(change)).state], [[ref], 'done']);
  shop.rows.set('price/7', { version: 4, content: big });
  const second = await propose('price/7', { price: 1 }, '4');
  await worker.tick();
  assert.deepEqual([(await get(second)).state, (await get(second)).before], ['done', null]);
});
