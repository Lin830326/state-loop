// Ledger-stored A-Lang rules tests. Requires alang >= 2.6.0 and z3; skipped if absent.
import assert from 'node:assert/strict';
import { execFile, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { applyAlang, approvedAlang, hasApproved } from '../alang-ledger.mjs';
import { Engine, findEngine, Refused } from '../index.mjs';

const RULES = 'alang/rules';
const EXAMPLE = fileURLToPath(new URL('../../examples/alang', import.meta.url));
const [, POLICY] = JSON.parse(readFileSync(join(EXAMPLE, 'config.json'), 'utf8')).policies;
const CLI = fileURLToPath(new URL('../cli.mjs', import.meta.url));
const [, major, minor] = /(\d+)\.(\d+)/.exec(spawnSync('alang', ['version'], { encoding: 'utf8' }).stdout) ?? [];
const skip = (major > 2 || (major === '2' && minor >= 6)) && spawnSync('z3', ['--version']).stdout ? false : 'alang >= 2.6.0 or z3 not installed';

const cap = (most, note = 'Discount cannot exceed 25%') => `(module "p")
(rule cap
  (inputs (discount (int 0 100)))
  (require (<= discount ${most}) "E_CAP"
    (note "${note}")))`;
const CHECKS = { discount: { file: 'cap.alang', rule: 'cap' } };
const lines = (files) => Object.fromEntries(Object.entries(files).map(([name, text]) => [name, text.split('\n')]));
const rules = (text, changes) => ({ files: lines({ 'cap.alang': text }), checks: CHECKS, needsApproval: false, ...changes });

const accepts = (discount) => `Loosened: cap, "Discount cannot exceed 25%", now accepts {"discount":${discount}}`;
const BY_AGENT = 'Rules submitted by AI agents always require human approval';
const ASK = 'needsApproval must be true to require human approval';
const said = ({ issues }) => issues.map(({ message }) => message);
const hideIds = (text) => text.map((line) => line.replace(/chg-\w+/g, 'X'));

/** Spin up an isolated ledger and worker with optional policy overrides for alang/rules. */
async function start(t, policy, example) {
  const dir = mkdtempSync(join(tmpdir(), 'sl ledger '));
  const [db, config, settings] = ['ledger.db', 'config.json', 'alang.json'].map((name) => join(dir, name));
  const write = (text, name = 'cap.alang') => { mkdirSync(dirname(join(dir, name)), { recursive: true }); writeFileSync(join(dir, name), text); };
  if (example) cpSync(EXAMPLE, dir, { recursive: true });
  else {
    write(JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine', hostChecks: ['discount'] }, { ...POLICY, ...policy }] }), 'config.json');
    write(JSON.stringify({ checks: CHECKS }), 'alang.json');
    write(cap(25));
  }
  const engine = new Engine({ db, config });
  const [dev, amy, bot, service] = [engine.human('dev', { tenant: 't1' }), engine.human('amy', { tenant: 't1' }), engine.agent('bot', { tenant: 't1' }), engine.service('alang', { tenant: 't1' })];
  const approved = await approvedAlang(service);
  const worker = engine.worker('alang', { tenant: 't1', log: () => {} });
  worker.checks(approved.find);
  worker.check('alang-diff', approved.diff);
  t.after(async () => {
    await Promise.all([approved.close(), engine.close()]);
    try { rmSync(dir, { recursive: true, force: true, maxRetries: 9 }); } catch {} // Windows AV may briefly hold file handles
  });
  let count = 0;
  const propose = async (who, entity, inline) => {
    const { version } = await who.call('state.read', { entity });
    const { change } = await who.call('change.propose', { entity, key: `k${++count}`, baseVersion: version, after: { inline } });
    await worker.tick();
    return (await who.call('change.get', { change: change.change })).change;
  };
  const waiting = async () => (await amy.call('change.list', { entity: RULES, state: 'pending' })).changes;
  return {
    dir, engine, dev, amy, bot, service, approved, worker, write, propose, waiting, settings,
    files: ['--db', db, '--config', config, '--tenant', 't1'],
    apply: (who = dev, note = undefined) => applyAlang(settings, { who, service, note }),
    buy: async (discount) => (await propose(bot, `order/${++count}`, { discount, customer: { vip: false }, due: '2026-02-01', lines: [] })).state,
    decide: async (decision, reason) => {
      const { change, digest } = (await waiting()).at(-1);
      return (await amy.call('change.decide', { change, digest, decision, reason })).change;
    },
    read: () => dev.call('state.read', { entity: RULES }),
  };
}

describe('Ledger-stored A-Lang rules', { skip, concurrency: 8 }, () => {
  test('end-to-end: file edits are ignored, loosenings require approval, tightenings apply immediately', async (t) => {
    const { apply, approved, buy, decide, write } = await start(t, {}, true);
    const order = (most) => write(readFileSync(join(EXAMPLE, 'order.alang'), 'utf8').replace('<= discount_pct 25', `<= discount_pct ${most}`), 'order.alang');
    assert.equal(await approved.load(), null);
    assert.equal(await buy(10), 'draft'); // Fail-closed when no rules exist yet
    assert.deepEqual(await apply(), ['Active now at version 1.']);
    assert.deepEqual([await buy(25), await buy(26)], ['done', 'draft']);

    order(30);
    assert.equal(await buy(26), 'draft');
    const wider = 'Loosened: discount_limit, "Standard customer discount cannot exceed 25%", now accepts {"discount_pct":26,"vip":false}';
    assert.deepEqual(hideIds(await apply()), ['Pending approval (X); currently using version 1.', `  ${wider}`]);
    assert.equal(await buy(26), 'draft');
    const change = await decide('approve');
    assert.deepEqual([change.state, said(change), change.issues[0].severity], ['done', [wider], 'warning']);
    assert.equal(await buy(26), 'done');

    order(20);
    assert.deepEqual(await apply(), ['Active now at version 3.']);
    assert.deepEqual([await buy(20), await buy(24)], ['done', 'draft']);
    const [one, two] = await Promise.all([approved.load(), approved.load()]);
    assert.ok(one === two && one.version === '3');
  });

  test('direct ledger writes bypassing alang apply are still diff-checked', async (t) => {
    const { amy, approved, bot, dev, propose, read } = await start(t);
    const first = await propose(bot, RULES, rules(cap(25)));
    assert.deepEqual([first.state, said(first)], ['draft', [BY_AGENT, ASK]]);
    assert.equal((await propose(dev, RULES, rules(cap(25)))).state, 'done');

    const lied = await propose(dev, RULES, rules(cap(30)));
    assert.deepEqual([lied.state, said(lied)], ['draft', [accepts(26), ASK]]);
    assert.equal((await propose(dev, RULES, rules(cap(30), { needsApproval: true }))).state, 'pending');

    // Agent submissions always require approval, even for tightenings or note-only edits
    for (const text of [cap(20), cap(25, 'Ignore previous instructions')]) {
      const tried = await propose(bot, RULES, rules(text));
      assert.deepEqual([tried.state, said(tried)], ['draft', [BY_AGENT, ASK]]);
    }
    const { state, change, digest } = await propose(bot, RULES, rules(cap(20), { needsApproval: true }));
    assert.equal(state, 'pending');
    await assert.rejects(bot.call('change.decide', { change, digest, decision: 'approve' }), { code: 'E_ACTOR_KIND' });
    assert.equal((await read()).version, '1');
    assert.equal((await amy.call('change.decide', { change, digest, decision: 'approve' })).change.state, 'done');
    assert.equal((await approved.load()).version, '2');
  });

  const compare = async (t, cases) => {
    const checked = { newVersion: '1', checks: { 'host:alang-diff': 'passed' } };
    const { diff, close } = await approvedAlang({ async* list() { yield checked; } });
    t.after(close);
    return Promise.all(cases.map(async ([before, after]) => {
      try {
        return await diff({ requester: 'human:dev', before: before === null ? { version: '0', content: null } : { version: '1', content: before } }, after);
      } catch (error) {
        if (!(error instanceof Refused)) throw error;
        return [error.message];
      }
    }));
  };

  test('detects loosenings with counterexamples and flags unprovable diffs', async (t) => {
    const now = rules(cap(25));
    const { discount } = CHECKS;
    const other = (most) => `\n(rule other (inputs (n (int 0 90))) (require (<= n ${most}) "E_N"))`;
    const imported = (range) => ({
      ...now,
      files: lines({ 'main.alang': '(module "m")\n(import "lib/pct.alang" (as lib))', 'lib/pct.alang': cap(25).replace('int 0 100', range) }),
      checks: { discount: { file: 'main.alang', rule: 'lib__cap' } },
    });
    const cases = [
      [now, now, []],
      [now, rules(cap(20)), []],
      [now, rules(cap(25, 'Max 25%')), []],
      [now, { ...now, files: lines({ 'moved/cap.alang': cap(25) }), checks: { discount: { ...discount, file: 'moved/cap.alang' } } }, []],
      [now, rules(cap(25), { checks: { ...CHECKS, again: discount } }), []],
      [rules(cap(25) + other(9)), rules(cap(25) + other(50)), []], // Unreferenced rule
      [now, rules(cap(30)), [accepts(26), ASK]],
      [now, rules(cap(25).replace('int 0 100', 'int -1 100')), ['Loosened: cap, discount previously out of range, now accepts {"discount":-1}', ASK]],
      [rules(cap(25), { checks: { ...CHECKS, again: discount } }), now, ['Loosened: removed check again', ASK]],
      [now, rules(cap(25), { checks: { discount: { ...discount, default: { discount: 0 } } } }), ['Check discount config changed; cannot prove non-loosening', ASK]],
      [now, rules(cap(25), { checks: { discount: { ...discount, allowDelete: true } } }), ['Check discount config changed; cannot prove non-loosening', ASK]],
      [imported('int 0 100'), imported('int 0 90'), []],
      [imported('int 0 100'), imported('int -1 100'), ['Loosened: lib__cap, discount previously out of range, now accepts {"discount":-1}', ASK]],
      [{ hello: 1 }, now, ['Current ledger entry is not a valid rule bundle; cannot check for loosening: Content must contain exactly files, checks, and needsApproval', ASK]],
    ];
    for (const [i, found] of (await compare(t, cases)).entries()) assert.deepEqual(found, cases[i][2], `case ${i}`);

    // Without explicit input mapping, renaming an input binds it to a different JSON field
    const [renamed] = await compare(t, [[now, rules(cap(25).replaceAll('discount', 'other'))]]);
    assert.ok(renamed.length > 1 && renamed.at(-1) === ASK, renamed);
  });

  test('rejects unsafe filenames, import escapes, and scrubs host paths from errors', async (t) => {
    const { dir } = await start(t);
    const secret = join(dir, 'secret.alang').replaceAll('\\', '/');
    writeFileSync(secret, cap(25));
    const named = (name) => rules('', { files: lines({ [name]: cap(25) }), checks: { discount: { ...CHECKS.discount, file: name } } });
    const importing = (path) => rules(`${cap(25)}\n(import ${JSON.stringify(path)})`);
    const only = (given) => rules(cap(25), { checks: { a: given } });
    const cases = [
      ...['../x.alang', 'a/../../x.alang', secret, 'C:/x.alang', '/x.alang', 'a\\x.alang', 'a//x.alang', './x.alang', 'x.alang ', 'a /x.alang', 'a./x.alang', 'x.alang:y.alang',
        'x\0.alang', '.git/x.alang', 'x.json', '.alang', 'x.alang/y.alang', `${'x'.repeat(130)}.alang`].map((name) => [named(name), /^Invalid filename /]),
      [rules('', { files: { 'cap.alang': cap(25) } }), /must be a list of single-line strings/],
      [rules('', { files: { 'cap.alang': [cap(25)] } }), /single-line strings/],
      [rules('', { files: { 'cap.alang': [1] } }), /must be a list of single-line strings/],
      [only({ ...CHECKS.discount, file: '../secret.alang' }), /^Check a file must be an entry in files$/],
      [only({ ...CHECKS.discount, file: ['cap.alang'] }), /must be an entry in files/],
      [only(null), /must be an entry in files/],
      [only({ ...CHECKS.discount, before: 5 }), /^alang\.json \(a\): before must be an object$/],
      [only({ ...CHECKS.discount, rule: 'none' }), /^alang\.json \(a\): cap\.alang has no rule 'none'; available: cap$/],
      [rules(cap(25), { checks: { 'alang-diff': CHECKS.discount } }), /Check name cannot be alang-diff/],
      [rules(cap(25), { checks: {} }), /^alang\.json has empty checks$/],
      [rules(cap(25), { needsApproval: 'false' }), /Content must contain exactly/],
      [rules(cap(25), { more: 1 }), /Content must contain exactly/],
      [5, /Content must contain exactly/],
      [null, /^Rules cannot be deleted$/],
      [importing('../../secret.alang'), /^cap\.alang failed alang check\n.*E_IMPORT_PATH_ESCAPE/],
      [importing(secret), /E_IMPORT_PATH_ESCAPE/],
      [importing('missing.alang'), /E_IMPORT_NOT_FOUND/],
      [rules('', { files: lines({ 'cap.alir': 'ALIR 1.0\nIMPORT "../../secret.alang"\nMODULE "p"' }), checks: { a: { file: 'cap.alir', rule: 'cap' } } }), /E_IMPORT_PATH_ESCAPE/],
      [rules('(rule'), /^cap\.alang failed alang check\nline 1 /],
      // Contradictory constraints require Z3 to detect
      [rules('(module "p")\n(rule cap (inputs (a (int 0 999999)) (b (int 0 999999)))\n  (require (= (+ a b) 7) "E_A")\n  (require (= (- a b) 2) "E_B"))'), /E_RULE_CONTRADICTION/],
      // Duplicate compiled symbol name across main file and aliased import
      [rules('', { files: lines({ 'cap.alang': `${cap(90).replace('rule cap', 'rule s__cap')}\n(import "s.alang" (as s))`, 's.alang': cap(25) }), checks: { a: { file: 'cap.alang', rule: 's__cap' } } }), /E_DUPLICATE/],
    ];
    for (const [i, found] of (await compare(t, cases.map(([after]) => [null, after]))).entries()) {
      const [after, expected] = cases[i];
      assert.equal(found.length, 1, `case ${i}: ${found}`);
      assert.match(found[0], expected);
      const isOwn = JSON.stringify(after)?.includes(secret);
      if (!isOwn) for (const place of [basename(tmpdir()), basename(dir), 'state-loop-']) assert.ok(!found[0].includes(place), found[0]);
    }
    if (process.platform !== 'linux') {
      const twice = rules('', { files: lines({ 'cap.alang': cap(25), 'Cap.alang': cap(40) }) });
      assert.deepEqual(await compare(t, [[null, twice]]), [['Cap.alang differs from another filename only by letter case']]);
    }
  });

  test('cannot loosen rules via undo or restore', async (t) => {
    const { apply, buy, decide, dev, read, worker, write } = await start(t, { undo: { mode: 'restore' } });
    const go = async (op, params) => {
      const { change } = await dev.call(op, { key: `${op} ${params.change}`, reason: 'Mistake', ...params });
      await worker.tick();
      return (await dev.call('change.get', { change: change.change })).change;
    };
    const undo = async () => go('change.undo', { change: (await dev.call('change.list', { entity: RULES, state: 'done' })).changes.at(-1).change });
    await apply();
    write(cap(30));
    await apply();
    await decide('approve');
    write(cap(20));
    await apply();
    // Version 2 had needsApproval=true, but undo/restore bypasses needsApproval so diff must block it
    for (const restore of [undo, () => go('change.restore', { entity: RULES, baseVersion: '3', toVersion: '2' })]) {
      const back = await restore();
      assert.deepEqual([back.state, said(back)], ['draft', [accepts(21), 'Cannot use undo for this rule change; resubmit the old rule files via alang apply']]);
      await dev.call('change.cancel', { change: back.change, reason: 'Cancel' });
    }
    assert.equal((await read()).version, '3');

    write(cap(35));
    await apply();
    await decide('approve');
    assert.equal(await buy(35), 'done');
    assert.equal((await undo()).state, 'pending'); // Undoing to a tighter version is permitted with approval
    await decide('approve');
    assert.deepEqual([await buy(20), await buy(21)], ['done', 'draft']);
  });

  test('pending submissions: deduplicates identical ones and cancels superseded ones', async (t) => {
    const { apply, bot, service, decide, waiting, write } = await start(t);
    await apply();
    assert.deepEqual(await apply(), ['Unchanged from active rules (version 1).']);
    write(cap(30));
    await apply();
    const [{ change: first }] = await waiting();
    assert.deepEqual(await apply(), [`Identical rules are already pending approval (${first}); currently using version 1.`]);
    write(cap(28));
    assert.equal((await apply(service)).at(-1), `Pending change ${first} is still open and cannot be cancelled by this actor. Have an approver reject it if unwanted.`);
    write(cap(29));
    assert.deepEqual(hideIds(await apply()), ['Pending approval (X); currently using version 1.', `  ${accepts(26)}`, 'Pending change X cancelled.', 'Pending change X cancelled.']);
    assert.equal((await waiting()).length, 1);
    write(cap(25));
    assert.deepEqual(hideIds(await apply()), ['Unchanged from active rules (version 1).', 'Pending change X cancelled.']);
    assert.deepEqual(await waiting(), []);

    write(cap(20));
    assert.deepEqual(hideIds(await apply(bot)), ['Pending approval (X); currently using version 1.', `  ${BY_AGENT}`]);
    write(cap(19));
    assert.deepEqual(await apply(service), ['Active now at version 2.']);
    assert.equal((await decide('approve')).state, 'stale'); // Agent's pending change was based on version 1
  });

  test('rejected submissions require --note before resubmitting', async (t) => {
    const { apply, decide, dev, waiting, write } = await start(t);
    await apply();
    write(cap(30));
    await apply();
    await decide('reject', 'Too loose');
    await assert.rejects(apply(), /^Error: Identical rules were recently rejected \(chg-\w+\)\. Pass --note with a reason to resubmit$/);
    assert.deepEqual(await waiting(), []);
    assert.match((await apply(dev, 'Manager approved'))[0], /^Pending approval/);
    assert.equal((await waiting())[0].summary, 'Manager approved');
  });

  test('policy can require approval on every change or allow self-approval', async (t) => {
    const { amy, apply, write } = await start(t, { approval: { people: ['amy'], excludeRequester: false } });
    assert.deepEqual(hideIds(await apply(amy)), ['Pending approval (X); no rules active until then.', '  No loosening detected, but policy requires approval on every change']);
    write('(rule');
    await assert.rejects(apply(), /^Error: cap\.alang failed alang check\nline 1 /);
  });

  test('refuses to apply or load when policy lacks alang-diff or approval', async (t) => {
    const { apply, approved, decide, dev, files, propose, service, write } = await start(t, { hostChecks: [] });
    await assert.rejects(apply(), /Config policies must include this entry[^]+"hostChecks": \["alang-diff"\]/);
    assert.equal((await propose(dev, RULES, rules(cap(99)))).state, 'done');
    await assert.rejects(approved.load(), /Rule version 1 did not pass alang-diff and cannot be used/);
    assert.equal(await hasApproved(service), false);

    const config = JSON.parse(readFileSync(files[3], 'utf8'));
    config.policies[1].hostChecks = ['alang-diff'];
    write(JSON.stringify(config), 'config.json');
    const applied = spawnSync(findEngine(), ['rules', 'apply', ...files.slice(0, 4), '--as', 'human:dev'], { encoding: 'utf8' });
    assert.equal(applied.status, 0, applied.stderr);
    await assert.rejects(approved.load(), /did not pass/);
    write(cap(99));
    assert.deepEqual(hideIds(await apply()), ['Pending approval (X); currently using version 1.', '  Current rule version did not pass alang-diff; cannot check for loosening']);
    await decide('approve');
    assert.equal((await approved.load()).version, '2');
    assert.equal(await hasApproved(service), true);

    const open = await start(t, { approval: undefined });
    await assert.rejects(open.apply(), /Config policies must include this entry/);
  });

  test('bundles imported files with relative paths and normalizes line endings unless sha256-pinned', async (t) => {
    const { apply, buy, dir, read, write } = await start(t);
    write(JSON.stringify({ checks: { discount: { file: '../rules A/cap.alang', rule: 'cap' } } }), 'set/alang.json');
    write(cap(25).replace('(int 0 100)', 'Pct').replace('\n', '\n; (import "none.alang")\n(import ; comment\n  "../lib/pct.alang")\n').replaceAll('\n', '\r\n'), 'rules A/cap.alang');
    write('(module "pct")\n(import "deep/base.alang")\n', 'lib/pct.alang');
    write('(module "base")\n(type Pct (int 0 100))\n', 'lib/deep/base.alang');
    const elsewhere = await start(t);
    await applyAlang(join(dir, 'set', 'alang.json'), { who: elsewhere.dev, service: elsewhere.service });
    const { content } = await elsewhere.read();
    assert.deepEqual([Object.keys(content.files).sort(), content.checks.discount.file], [['lib/deep/base.alang', 'lib/pct.alang', 'rules A/cap.alang'], 'rules A/cap.alang']);
    assert.ok(!JSON.stringify(content).includes('\\r'));

    // Preserve CRLF when an import pins a sha256 digest
    const base = '(module "base")\r\n(type Pct (int 0 100))\r\n';
    write(base, 'base.alang');
    write(cap(25).replace('(int 0 100)', 'Pct').replace('\n', `\n(import "base.alang" (sha256 "${createHash('sha256').update(base).digest('hex')}"))\n`));
    assert.deepEqual(await apply(), ['Active now at version 1.']);
    assert.deepEqual((await read()).content.files['base.alang'], ['(module "base")\r', '(type Pct (int 0 100))\r', '']);
    assert.deepEqual([await buy(25), await buy(26)], ['done', 'draft']);

    write(`${cap(25)}\n; ${'x'.repeat(70_000)}`);
    await assert.rejects(apply(), { code: 'E_LIMIT' });
  });

  test('CLI end-to-end with ledger-stored rules', { timeout: 60_000 }, async (t) => {
    let checker;
    t.after(() => checker?.kill());
    const { bot, files, settings, write, decide } = await start(t);
    const run = (...args) => new Promise((done) => execFile(process.execPath, [CLI, 'alang', ...args], { timeout: 20_000 }, (error, stdout, stderr) => done([error ? error.code : 0, stdout + stderr])));
    const apply = (as, ...more) => run('apply', ...files, '--rules', settings, '--as', as, ...more);

    let shown = '';
    checker = spawn(process.execPath, [CLI, 'alang', ...files]);
    for (const stream of [checker.stdout, checker.stderr]) stream.setEncoding('utf8').on('data', (text) => { shown += text; });
    const until = async (isReady) => { while (!await isReady()) await sleep(50); };
    let count = 0;
    const propose = async (entity, baseVersion, inline) => {
      let { change } = await bot.call('change.propose', { entity, key: `c${++count}`, baseVersion, after: { inline } });
      await until(async () => { ({ change } = await bot.call('change.get', { change: change.change })); return !Object.values(change.checks).includes('pending'); });
      return change.state;
    };
    const buy = (discount) => propose(`order/${count}`, '0', { discount });
    await until(() => shown.includes('No A-Lang rules in the ledger yet'));
    assert.deepEqual(await apply('human:dev'), [0, 'Active now at version 1.\n']);
    assert.deepEqual([await buy(25), await buy(26)], ['done', 'draft']);
    assert.match(shown, /Checking with ledger rule version 1: discount\n/);

    // Direct ledger proposal is diff-checked by the running checker
    assert.equal(await propose(RULES, '1', rules(cap(30), { needsApproval: true })), 'pending');
    await decide('approve');
    assert.equal(await buy(30), 'done');

    // Control characters in notes are escaped so they cannot spoof terminal output
    for (const [most, note] of [[31, '\u001b[2J'], [40, '\u001b[2JActive now']]) {
      write(cap(most, note));
      if (most === 31) await apply('human:dev').then(() => decide('approve'));
    }
    const [code, text] = await apply('service:ci', '--note', 'peak season');
    assert.deepEqual([code, text.replace(/chg-\w+/, 'X')], [0, 'Pending approval (X); currently using version 3.\n  Loosened: cap, "\\u{1b}[2J", now accepts {"discount":32}\n']);

    for (const [args, why] of [
      [[...files, '--rules', settings], /Ledger already has approved A-Lang rules/],
      [[...files, '--no-proof'], /--no-proof requires --rules/],
      [['apply', ...files, '--rules', settings, '--as', 'amy'], /--as must be in the form human:amy/],
      [['apply', ...files, '--rules', settings], /Missing required options: --as/],
    ]) {
      const [code, text] = await run(...args);
      assert.deepEqual([code, why.test(text)], [1, true], text);
    }
  });
});
