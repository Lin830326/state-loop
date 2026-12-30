// A-Lang check tests. Requires alang >= 2.5.0 and z3; skipped if absent.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadAlang } from '../alang.mjs';
import { applyAlang, approvedAlang } from '../alang-ledger.mjs';
import { Engine, NotDone } from '../index.mjs';

const EXAMPLE = fileURLToPath(new URL('../../examples/alang', import.meta.url));
const skip = !spawnSync('alang', ['--version']).stdout || !spawnSync('z3', ['--version']).stdout ? 'alang or z3 not installed' : false;
let dir, loaded;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'sl rules '));
  cpSync(EXAMPLE, dir, { recursive: true });
  if (!skip) loaded = await loadAlang(join(dir, 'alang.json'));
});
after(async () => {
  await loaded?.close();
  try { rmSync(dir, { recursive: true, force: true }); } catch {}
});

const order = { discount: 10, customer: { vip: false }, due: '2026-02-01', lines: [{ qty: 2, price: 12.5 }] };
const change = (extra) => ({ entity: 'order/1', after: { inline: 0 }, before: { version: '1', content: { due: '2026-01-15' } }, ...extra });
const ask = (name, content, extra) => loaded.checks[name](change(extra), content);

async function load(settings, options) {
  const file = join(dir, `${Math.random()}.json`);
  writeFileSync(file, JSON.stringify(settings));
  return loadAlang(file, options);
}

/** Stub alang using Node: version/diff come from env vars; eval echoes `input.say` replacing `ID` (or stays silent if empty). */
function fake(t, version) {
  writeFileSync(join(dir, 'fake.cjs'), `
    const { readSync, writeSync } = require('node:fs');
    const answers = { version: process.env.FAKE_VERSION, diff: process.env.FAKE_DIFF, check: '{"ok":true}', ir: '{"ok":true}', inspect: '{"ok":true,"units":[{"kind":"rule","name":"r","inputs":[{"name":"say"}]}]}' };
    const answer = answers[require('node:path').basename(process.argv[1])];
    if (answer) { writeSync(1, answer); process.exit(); }
    for (const line = Buffer.alloc(9999);;) {
      const { id, input } = JSON.parse(line.subarray(0, readSync(0, line)));
      if (input.input.say) writeSync(1, input.input.say.replace('ID', id) + '\\n');
    }`);
  Object.assign(process.env, { FAKE_VERSION: version, NODE_OPTIONS: `--require ${JSON.stringify(join(dir, 'fake.cjs'))}` });
  t.after(() => { delete process.env.FAKE_VERSION; delete process.env.NODE_OPTIONS; });
  return { alang: process.execPath };
}

test('valid orders pass all checks', { skip }, async () => {
  for (const name of ['discount', 'lines', 'due']) assert.deepEqual(await ask(name, order), []);
  assert.deepEqual(await ask('lines', { lines: [] }), []);
});

test('rule violations return rule notes', { skip }, async () => {
  assert.deepEqual(await ask('discount', { ...order, discount: 50 }), [
    { severity: 'error', message: 'Standard customer discount cannot exceed 25% (E_NON_VIP_CAP)' },
    { severity: 'error', message: 'Discount cannot exceed 40% for any customer (E_HARD_CAP)' },
  ]);
  assert.deepEqual(await ask('discount', { discount: 30, customer: { vip: true } }), []);
  assert.equal((await ask('discount', { discount: 30 })).length, 1); // Missing vip defaults to false
  assert.deepEqual(await ask('due', { due: '2026-01-14' }), [{ severity: 'error', message: 'Due date can only be extended, not moved earlier (E_DUE_EARLIER)' }]);
});

test('type errors report the offending field path', { skip }, async () => {
  assert.deepEqual(await ask('discount', { discount: '10', customer: { vip: 'no' } }), [
    { severity: 'error', message: 'discount: must be an integer', path: 'discount' },
    { severity: 'error', message: 'customer.vip: must be true or false', path: 'customer.vip' },
  ]);
  assert.deepEqual(await ask('discount', {}), [{ severity: 'error', message: 'discount: missing (must be an integer)', path: 'discount' }]);
  assert.deepEqual(await ask('due', { due: '2026-02-30' }), [{ severity: 'error', message: 'due: must be a date like 2026-01-31', path: 'due' }]);
  assert.equal((await ask('due', {}))[0].message, 'due: missing (must be a date like 2026-01-31)');
  assert.deepEqual((await ask('discount', null)).map(({ message }) => message), ['discount: missing (must be an integer)', 'customer.vip: missing (must be true or false)']); // Defaults do not apply to deletions
});

test('wildcard checks validate every list item', { skip }, async () => {
  const lines = [{ qty: 1, price: 1 }, { qty: 2000, price: 500.01 }, { qty: 0, price: 1.234 }];
  assert.deepEqual(await ask('lines', { lines }), [
    { severity: 'error', message: 'Unit price cannot exceed 500 when quantity exceeds 1000 (E_BULK_PRICE)', path: 'lines.1' },
    { severity: 'error', message: 'lines.2.qty: out of range', path: 'lines.2.qty' },
    { severity: 'error', message: 'lines.2.price: too many decimal places', path: 'lines.2.price' },
  ]);
  for (const wrong of [undefined, null, 'x', { 0: { qty: 1, price: 1 } }]) assert.deepEqual(await ask('lines', { lines: wrong }), [{ severity: 'error', message: 'lines must be a list', path: 'lines' }]);
  const many = await ask('lines', { lines: Array(30).fill({}) });
  assert.deepEqual([many.length, many.at(-1).message], [20, 'More issues found; fix the ones above first']);
});

test('before-state, rollbacks, and external refs', { skip }, async () => {
  assert.deepEqual(await ask('due', { due: '2026-01-01' }, { before: { version: '0', content: null } }), []);
  await assert.rejects(ask('due', { due: '2026-01-01' }, { before: null }), NotDone);
  assert.deepEqual(await ask('due', { due: '2026-01-14' }, { undoOf: 'chg_1' }), [{ severity: 'warning', message: 'Due date can only be extended, not moved earlier (E_DUE_EARLIER)' }]);
  assert.deepEqual(await ask('discount', null, { undoOf: 'chg_1' }), []);
  assert.equal((await ask('discount', { ref: 'x' }, { after: { ref: 'x', sha256: 'y' } })).length, 1);
});

test('vec rules report nested element paths and memory invariants work', { skip }, async () => {
  writeFileSync(join(dir, 'whole.alang'), '(module "whole")\n(type Line (record (qty (int 1 99))))\n(rule few (inputs (lines (vec Line 0 50))) (require (<= (len lines) 2) "E_MANY" (note "At most \\"2\\" lines")))\n(memory cap (epoch 1) (parent_hash "genesis") (evolution tighten) (inputs (n (int 0 100))) (invariant (<= n 5) "E_N" (note "At most 5")))');
  const { checks, close } = await load({ checks: { few: { file: 'whole.alang', rule: 'few' }, cap: { file: 'whole.alang', rule: 'cap' } } });
  const run = (name, content) => checks[name](change(), content);
  assert.deepEqual(await run('few', { lines: [{ qty: 1 }] }), []);
  assert.deepEqual(await run('few', { lines: [{ qty: 1 }, { qty: 0 }] }), [{ severity: 'error', message: 'lines.1.qty: out of range', path: 'lines.1.qty' }]);
  assert.deepEqual(await run('few', { lines: [{ qty: 1 }, { qty: 1 }, { qty: 1 }] }), [{ severity: 'error', message: 'At most "2" lines (E_MANY)' }]);
  assert.deepEqual(await run('cap', { n: 6 }), [{ severity: 'error', message: 'At most 5 (E_N)' }]);
  await close();
});

test('rule error codes are preserved and evaluation faults include cause', { skip }, async () => {
  writeFileSync(join(dir, 'codes.alang'), '(module "codes")\n(rule few (inputs (qty (int 0 9))) (require (<= qty 5) "qty:not_integer" (note "At most 5")))\n(rule area (inputs (side (int 0 9000000000000000000))) (require (<= (mul_bounded side side) 100) "E_AREA"))');
  // Z3 proof flags potential overflow on `area`, so load with prove: false.
  const { checks, close } = await load({ checks: { few: { file: 'codes.alang', rule: 'few' }, area: { file: 'codes.alang', rule: 'area' } } }, { prove: false });
  assert.deepEqual(await checks.few(change(), { qty: 6 }), [{ severity: 'error', message: 'At most 5 (qty:not_integer)' }]);
  assert.deepEqual(await checks.area(change(), { side: 11 }), [{ severity: 'error', message: 'Failed rule E_AREA' }]);
  assert.deepEqual(await checks.area(change(), { side: 9e18 }), [{ severity: 'error', message: 'Failed rule E_AREA, evaluation failed: E_INT64_OVERFLOW' }]);
  await close();
});

test('concurrent evaluations return isolated results', { skip }, async () => {
  const found = await Promise.all(Array.from({ length: 50 }, (_, discount) => ask('discount', { discount })));
  assert.deepEqual(found.map((issues) => issues.length), found.map((_, discount) => (discount > 40 ? 2 : discount > 25 ? 1 : 0)));
});

test('rejects unsupported alang versions on startup', async (t) => {
  for (const [version, why] of [
    ['alang 2.4.3', /is alang 2\.4\.3, requires >= 2\.5\.0/],
    ['alang 1.9.0', /requires >= 2\.5\.0/],
    ['alang 2.10.0', /ENOENT/], // Version accepted; proceeds to read config file
    ['alang 3.0.0', /ENOENT/],
  ]) await assert.rejects(loadAlang(join(dir, 'no-such-file'), fake(t, version)), why);
  // Ledger-stored rules require `alang diff` (>= 2.6.0)
  const old = fake(t, 'alang 2.5.9');
  for (const start of [() => approvedAlang(null, old), () => applyAlang(join(dir, 'no-such-file'), old)]) await assert.rejects(start, /is alang 2\.5\.9, requires >= 2\.6\.0/);
});

test('alang diff fails closed when status is not explicitly non-loosening', async (t) => {
  const rules = { files: { 'any.alang': [''] }, checks: { r: { file: 'any.alang', rule: 'r' } }, needsApproval: false };
  const checked = { newVersion: '1', checks: { 'host:alang-diff': 'passed' } };
  const { diff, close } = await approvedAlang({ async* list() { yield checked; } }, fake(t, 'alang 2.6.0'));
  t.after(close);
  const ask = (answer) => {
    process.env.FAKE_DIFF = JSON.stringify(answer);
    return diff({ requester: 'human:dev', before: { version: '1', content: rules } }, rules);
  };
  const unit = { kind: 'rule', name: 'r', status: 'looser' };
  for (const status of ['same', 'tighter', 'not_looser']) assert.deepEqual(await ask({ units: [{ ...unit, status }] }), []);
  for (const answer of [{}, { units: [] }, { units: [{ ...unit, status: 'same', kind: 'transform' }] }, { units: [unit] }, { units: [{ ...unit, looser: [], unknown: [] }] }]) {
    assert.equal((await ask(answer))[0], 'r could not be proven non-loosening: no diff result');
  }
  assert.equal((await ask({ ok: false, message: 'file unreadable' }))[0], 'r could not be proven non-loosening: file unreadable');
  delete process.env.FAKE_DIFF;
});

test('protocol errors and timeouts fail closed instead of passing', async (t) => {
  const { checks, close } = await load({ checks: { r: { file: 'any.alang', rule: 'r' } } }, fake(t, 'alang 2.5.0'));
  const ask = (say) => checks.r(change(), { say });
  const passed = '{"v":1,"id":"ID","ok":true,"result":{}}';
  assert.deepEqual(await ask(passed), []);
  for (const say of [
    '{"v":1,"id":"ID","ok":false,"error":{"code":"E_INTERNAL","message":"alang internal error","retry":"human"}}',
    '{"v":1,"id":"ID","ok":false,"error":{"code":"E_RULE","message":"missing issues","retry":"no"}}',
    '{"v":1,"id":"other","ok":true,"result":{}}',
    '{"v":1,"id":"ID"}',
    'null',
    'not-json',
  ]) await assert.rejects(ask(say), undefined, say);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const silent = assert.rejects(ask(''), /alang exited without a result/);
  t.mock.timers.tick(10_000);
  await silent;
  assert.deepEqual(await ask(passed), []); // Recovers on next call
  await close();
});

test('compiled bytecode is isolated from later source edits and fails closed after close()', { skip }, async () => {
  const { checks, close } = await load({ checks: { discount: { file: 'order.alang', rule: 'discount_limit', input: { discount_pct: 'discount', vip: 'vip' } } } });
  const source = readFileSync(join(dir, 'order.alang'), 'utf8');
  writeFileSync(join(dir, 'order.alang'), '(rule');
  const run = () => checks.discount(change(), { discount: 30, vip: false });
  assert.equal((await run()).length, 1);
  await close();
  await assert.rejects(run(), /alang exited without a result/);
  writeFileSync(join(dir, 'order.alang'), source);
});

test('deletions fail by default and pass when allowDelete is true', { skip }, async () => {
  const { checks, close } = await load({ checks: { discount: { file: 'order.alang', rule: 'discount_limit', input: { discount_pct: 'discount', vip: 'vip' }, allowDelete: true } } }, { prove: false });
  try {
    assert.deepEqual(await checks.discount(change(), null), []);
    assert.equal((await checks.discount(change(), {})).length, 2); // Only null is allowed; missing fields still fail
    assert.equal((await ask('lines', null)).length, 1);
  } finally {
    await close();
  }
});

test('deletions ignore defaults while before-only rules still run', { skip }, async () => {
  writeFileSync(join(dir, 'closed.alang'), '(module "closed")\n(rule open (inputs (closed bool)) (require (not closed) "E_CLOSED" (note "Already closed")))');
  const { checks, close } = await load({ checks: {
    discount: { file: 'order.alang', rule: 'discount_limit', input: { discount_pct: 'discount', vip: 'vip' }, default: { discount_pct: 0, vip: false } },
    open: { file: 'closed.alang', rule: 'open', before: { closed: 'closed' }, default: { closed: false } },
  } }, { prove: false });
  try {
    assert.deepEqual(await checks.discount(change(), {}), []);
    assert.deepEqual((await checks.discount(change(), null)).map(({ path }) => path), ['discount', 'vip']);
    assert.deepEqual(await checks.discount(change({ undoOf: 'chg_1' }), null), []);
    const gone = (closed) => checks.open(change({ before: { version: '1', content: { closed } } }), null);
    assert.deepEqual([await gone(false), await gone(true)], [[], [{ severity: 'error', message: 'Already closed (E_CLOSED)' }]]);
  } finally {
    await close();
  }
});

test('findAlang ignores binaries planted in current working directory', async () => {
  const planted = join(dir, 'planted', 'node_modules', 'alang', 'dist');
  mkdirSync(planted, { recursive: true });
  for (const name of ['alang', 'alang.exe']) writeFileSync(join(planted, name), '');
  const script = `import(${JSON.stringify(new URL('../alang.mjs', import.meta.url).href)}).then(({ loadAlang }) => loadAlang('none.json')).catch((error) => console.log(error.message))`;
  for (const path of [delimiter, `.${delimiter}x`, join('a', '..')]) {
    const { stdout } = spawnSync(process.execPath, ['-e', script], { cwd: join(dir, 'planted'), env: { SystemRoot: process.env.SystemRoot, PATH: path }, encoding: 'utf8' });
    assert.match(stdout, /alang not found/, path);
  }
});

test('rejects invalid alang.json configurations before starting', { skip }, async () => {
  const rule = { file: 'order.alang', rule: 'discount_limit' };
  writeFileSync(join(dir, 'bad.alang'), '(module "b")\n(rule r (inputs (a (int 0 9))) (require (> a 10) "E_NEVER"))');
  for (const [given, why] of [
    [{}, /empty checks/],
    [{ checks: { a: { ...rule, inputs: {} } } }, /unknown field\(s\): inputs/],
    [{ checks: { a: { file: 'order.alang' } } }, /must specify file and rule/],
    [{ checks: { a: { ...rule, rule: 'nope' } } }, /has no rule 'nope'; available: discount_limit/],
    [{ checks: { a: { ...rule, input: { discount_pct: 'd', vipp: 'v' } } } }, /no input\(s\) vipp/],
    [{ checks: { a: { ...rule, input: { discount_pct: 'd' } } } }, /missing mapping for input\(s\): vip/],
    [{ checks: { a: { ...rule, input: { discount_pct: 'a.*.d', vip: 'b.*.v' } } } }, /same list/],
    [{ checks: { a: { ...rule, input: { discount_pct: 'a.*.*', vip: 'v' } } } }, /at most one '\*'/],
    [{ checks: { a: { ...rule, input: { discount_pct: 'a..b', vip: 'v' } } } }, /invalid path/],
    [{ checks: { a: { ...rule, input: { vip: 'v' }, before: { discount_pct: 'd' } } } }, /requires a default value/],
    [{ checks: { a: { file: 'bad.alang', rule: 'r' } } }, /failed alang check/],
    [{ checks: { a: { file: 'missing.alang', rule: 'r' } } }, /missing\.alang/],
  ]) await assert.rejects(load(given), why);
  await assert.rejects(load({ checks: { a: rule } }, { alang: join(dir, 'no-such-program') }));
});

test('CLI end-to-end: agent proposes, checker validates, results recorded', { skip, timeout: 30_000 }, async () => {
  mkdirSync(join(dir, 'run'));
  const files = ['--db', join(dir, 'run', 'ledger.db'), '--config', join(dir, 'config.json')];
  const checker = spawn(process.execPath, [fileURLToPath(new URL('../cli.mjs', import.meta.url)), 'alang', ...files, '--tenant', 't1', '--rules', join(dir, 'alang.json')]);
  let said = '';
  for (const stream of [checker.stdout, checker.stderr]) stream.setEncoding('utf8').on('data', (text) => { said += text; });
  const engine = new Engine({ db: files[1], config: files[3] });
  const bot = engine.agent('bot', { tenant: 't1' });
  const settled = async (state, call) => {
    let { change } = await call;
    while (Object.values(change.checks).includes('pending')) ({ change } = await bot.call('change.get', { change: change.change }));
    assert.equal(change.state, state, JSON.stringify([change.issues, said]));
    return change;
  };
  try {
    const inline = { ...order, discount: 30, lines: [{ qty: 2000, price: 501 }] };
    const bad = await settled('draft', bot.call('change.propose', { entity: 'order/1', key: 'a', baseVersion: '0', after: { inline } }));
    assert.deepEqual(bad.issues.map(({ check, message }) => [check, message]).sort(), [
      ['host:discount', 'Standard customer discount cannot exceed 25% (E_NON_VIP_CAP)'],
      ['host:lines', 'Unit price cannot exceed 500 when quantity exceeds 1000 (E_BULK_PRICE)'],
    ]);
    await settled('done', bot.call('change.revise', { change: bad.change, baseVersion: '0', after: { inline: order } }));
    await settled('draft', bot.call('change.propose', { entity: 'order/1', key: 'b', baseVersion: '1', after: { inline: { ...order, due: '2026-01-31' } } }));
    await settled('done', bot.call('change.undo', { change: bad.change, key: 'u', reason: 'Not needed' }));
    assert.match(said, /Rules verified with Z3; watching checks: discount, lines, due/);
  } finally {
    checker.kill();
    await engine.close();
  }
});
