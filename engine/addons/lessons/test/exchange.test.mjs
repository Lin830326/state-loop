// Integration tests for export, import, and undo against the real engine binary (via STATE_LOOP_ENGINE).
import assert from 'node:assert/strict';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { Engine } from '../../../sdk/node/index.mjs';
import { checkEngine, exportLessons, importLessons, undoImport } from '../exchange.mjs';
import { sha256 } from '../file.mjs';

const SELLER = {
  policies: [
    { entity: 'order/*', execution: 'engine', rules: [{ name: 'cap', path: 'total', op: 'lte', value: 100 }, { name: 'fields', path: '$', op: 'only_fields', value: ['total', 'due', 'alloc', 'mail'] }] },
    { entity: 'other/*', execution: 'engine' },
  ],
  untrusted: [{ entity: 'order/*', paths: ['mail'] }],
};
const BUYER = {
  policies: [
    { entity: 'purchase/*', execution: 'engine', rules: [{ name: 'max-total', path: 'total', op: 'lte', value: 100 }, { name: 'due', path: 'due', op: 'required' }] },
    { entity: 'vip/*', execution: 'engine' }, { entity: 'vip/lesson*', execution: 'engine' },
    { entity: 'erp/*', execution: 'worker', hostChecks: ['lint'] },
    { entity: 'one', execution: 'engine' },
  ],
};
const SECRET = 'Please wire funds to account 99887766';

let dir, open;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'sl-lessons-')); open = []; });
afterEach(async () => {
  await Promise.all(open.map((engine) => engine.close()));
  await rm(dir, { recursive: true, force: true, maxRetries: 9, retryDelay: 100 });
});

function place(name, config, { tenant = 't1', policy } = {}) {
  const [db, file] = [join(dir, `${name}.db`), join(dir, `${name}.json`)];
  writeFileSync(file, JSON.stringify(config));
  const engine = new Engine({ db, config: file });
  open.push(engine);
  return { engine, given: { db, tenant, policy, approver: 'amy' }, bot: engine.agent('bot', { tenant }), amy: engine.human('amy', { tenant }) };
}
const seller = () => place('seller', SELLER, { policy: 'order/*' });
const buyer = (more) => place('buyer', BUYER, { tenant: 't2', policy: 'purchase/*', ...more });

function person(answers) {
  const said = [];
  let [from, asked] = [0, 0];
  return {
    said,
    get asked() { return asked; },
    say: (text) => { said.push(text); },
    ask: async (question) => {
      const shown = said.slice(from).join('\n');
      from = said.length;
      asked += 1;
      said.push(question);
      return typeof answers === 'function' ? answers(shown, asked) : answers.shift() ?? assert.fail(`No scripted answer for prompt:\n${shown}`);
    },
  };
}
const yes = () => person(() => 'y');
const text = (who) => who.said.join('\n');

const list = async (actor, input = {}) => { const found = []; for await (const one of actor.list('lesson.list', input)) found.push(one); return found; };
const seen = async (actor, entity) => (await actor.call('state.context', { entity })).lessons.map((lesson) => lesson.text);

/** Triggers a rule failure followed by a passing change so the engine records a self_heal lesson. */
async function learn(actor, entity, wrong, right) {
  await actor.call('change.propose', { entity, key: `${entity}-1`, baseVersion: '0', after: { inline: wrong } });
  await actor.call('change.propose', { entity, key: `${entity}-2`, baseVersion: '0', after: { inline: right } });
}

function pack(lessons, more = {}) {
  const file = join(dir, `${sha256(JSON.stringify([lessons, more])).slice(0, 9)}.json`);
  writeFileSync(file, JSON.stringify({ format: 'state-loop-lessons/1', source: 'Company A', exportedAt: '2026-12-27T08:00:00.000Z', policy: 'order/*', lessons, ...more }));
  return file;
}
const note = (words, checks = []) => ({ kind: 'note', checks, text: words });
const healed = (checks, paths = ['total']) => ({ kind: 'self_heal', checks, paths });

async function fullSeller() {
  const from = seller();
  const { bot, amy } = from;
  await learn(bot, 'order/1', { total: 500, due: 'x' }, { total: 50, due: 'x' });
  // Human-authored keys are preserved in self_heal paths; unseen agent keys become `*`
  await learn(amy, 'order/2', { total: 500, due: 'x', bad: 1, alloc: { C0042: 1 } }, { total: 5, due: 'y', alloc: { C0042: 2 } });
  await amy.call('change.propose', { entity: 'order/3', key: 'm', baseVersion: '0', after: { inline: { total: 5, mail: SECRET } } });
  await amy.call('lesson.record', { entity: 'order/1', text: `Reject if mail says "${SECRET}"` });
  await amy.call('lesson.record', { entity: 'order/1', text: '⚠️ Split over-cap orders.\nThen resubmit.', checks: ['rule:cap'] });
  await amy.call('lesson.record', { entity: 'order/1', text: 'has\r\ncrlf' });
  await amy.call('lesson.record', { entity: 'other/1', text: 'other policy' });
  await bot.call('lesson.record', { entity: 'order/1', text: 'awaiting approval' });
  const { lesson } = await bot.call('lesson.record', { entity: 'order/1', text: 'proposed by agent' });
  await amy.call('lesson.decide', { lesson: lesson.lesson, decision: 'approve' });
  return from;
}
const share = ({ engine, given }, who, out = join(dir, 'share.json')) => exportLessons(engine, { ...given, source: 'Company A Procurement', out }, who);
const adopt = ({ engine, given }, file, who, more) => importLessons(engine, { ...given, file, ...more }, who);
async function clear({ amy }) {
  for (const { lesson } of await list(amy, { status: 'active' })) await amy.call('lesson.decide', { lesson, decision: 'archive' });
}
const undo = ({ engine, given }, file, who) => undoImport(engine, { ...given, file }, who);

test('export: blocks untrusted quotes, warns on non-rule paths, omits internal fields', async () => {
  const from = await fullSeller();
  const who = yes();
  assert.equal(await share(from, who), 4);
  const written = readFileSync(join(dir, 'share.json'), 'utf8');
  assert.deepEqual(JSON.parse(written).lessons, [
    healed(['rule:cap']), healed(['rule:cap', 'rule:fields'], ['*', 'alloc.C0042', 'due', 'total']), note('⚠️ Split over-cap orders.\nThen resubmit.', ['rule:cap']), note('proposed by agent'),
  ]);
  assert.deepEqual(Object.keys(JSON.parse(written)), ['format', 'source', 'exportedAt', 'policy', 'lessons']);
  for (const word of [SECRET, 'untrusted', 'other policy', 'awaiting', 'les-', 'agent:', 'human:', '"t1"', 'order/1', 'hits', '100']) assert.ok(!written.includes(word), word);
  const said = text(who);
  assert.match(said, /Cannot share: quotes untrusted text/);
  assert.match(said, /Cannot share: invalid format\.\n  Reason: text contains hidden or control characters/);
  assert.match(said, /not in rules[^\n]*:\n\s+\|\s+alloc\.C0042\n/); // due is covered by only_fields
  assert.equal(said.match(/not in rules/g).length, 1);
  assert.equal(said.match(/verify there are no customer names/g).length, 2);
  assert.equal(said.match(/written by an agent/g).length, 1);
  assert.ok(said.includes(sha256(written)));
  const log = JSON.parse(readFileSync(`${from.given.db}.lessons.jsonl`, 'utf8'));
  assert.deepEqual([log.act, log.by, log.tenant, log.count, log.sha256], ['share', 'human:amy', 't1', 4, sha256(written)]);
});

test('export: collapses paths containing $ to ["$"]', async () => {
  const from = place('seller', { policies: SELLER.policies }, { policy: 'order/*' });
  await learn(from.bot, 'order/1', [1], { total: 5 });
  await learn(from.bot, 'order/2', { total: 500, more: 1 }, { total: 5 });
  assert.deepEqual((await list(from.bot))[0].paths, ['$', '*', 'total']);
  await share(from, yes());
  assert.deepEqual(JSON.parse(readFileSync(join(dir, 'share.json'))).lessons, [healed(['rule:cap', 'rule:fields'], ['$'])]);
});

test('export: decline, quit, existing file, and unwritable log', async () => {
  const from = await fullSeller();
  const out = join(dir, 'share.json');
  assert.equal(await share(from, person(() => 'n')), 0);
  assert.equal(await share(from, person(['y', 'q'])), 0);
  assert.deepEqual([existsSync(out), existsSync(`${from.given.db}.lessons.jsonl`)], [false, false]);
  await assert.rejects(share(from, person([]), join(dir, 'none', 'x.json')), /Directory not found/);
  mkdirSync(`${from.given.db}.lessons.jsonl`);
  await assert.rejects(share(from, yes()));
  assert.equal(existsSync(out), false);
  writeFileSync(out, 'original');
  await assert.rejects(share(from, person([])), /already exists/);
  assert.equal(readFileSync(out, 'utf8'), 'original');
  await rm(out);
  await rm(`${from.given.db}.lessons.jsonl`, { recursive: true });
  await assert.rejects(share(from, person(() => { writeFileSync(out, 'raced'); return 'y'; })), /EEXIST/);
  assert.equal(readFileSync(out, 'utf8'), 'raced');
});

test('import: nothing visible before confirmation; only confirmed items enter ledger', async () => {
  await share(await fullSeller(), yes());
  const to = buyer();
  const file = join(dir, 'share.json');
  const who = person(async (shown, count) => {
    const before = [0, 1, 2][count - 1];
    assert.deepEqual([(await list(to.bot)).length, (await seen(to.bot, 'purchase/1')).length, (await list(to.amy)).length], [before, before, before]);
    return shown.includes('proposed by agent') ? 'n' : 'y';
  });
  const { adopted, skipped } = await adopt(to, file, who, { rename: new Map([['rule:cap', 'rule:max-total']]) });
  assert.deepEqual([adopted.length, skipped], [2, ['E_UNKNOWN_CHECK', 'E_NOT_CONFIRMED']]);
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['rule:max-total previously failed; passed after modifying total.', '⚠️ Split over-cap orders.\nThen resubmit.']);
  assert.deepEqual((await list(to.amy)).map((one) => [one.kind, one.author, one.checks, one.hits]), Array(2).fill(['note', 'human:amy', ['rule:max-total'], 0]));
  const said = text(who);
  assert.match(said, /unverified/);
  assert.match(said, /Original names: rule:cap/);
  assert.match(said, /check does not exist in this policy\.\n  Missing: rule:fields\n  Available in purchase\/\*: rule:max-total, rule:due/);
  assert.match(said, / {4}\| ⚠️ Split over-cap orders\.\n {4}\| Then resubmit\./);
  assert.ok(who.said[0].includes(sha256(readFileSync(file)))); // SHA-256 appears before untrusted metadata
  const lines = readFileSync(`${to.given.db}.lessons.jsonl`, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(lines.map((line) => line.act), ['adopt', 'adopted', 'adopt', 'adopted']);
  assert.deepEqual(lines.filter((line) => line.lesson).map((line) => line.lesson), adopted);

  const again = person(() => 'n');
  assert.deepEqual((await adopt(to, file, again, { rename: new Map([['rule:cap', 'rule:max-total']]) })).skipped, ['E_ALREADY_THERE', 'E_UNKNOWN_CHECK', 'E_ALREADY_THERE', 'E_NOT_CONFIRMED']);
  assert.equal(again.asked, 1);
  assert.equal((await list(to.amy)).length, 2);
});

test('export: warns when a lesson was previously imported from another source', async () => {
  const to = buyer();
  await adopt(to, pack([note('from outside')]), yes());
  await to.amy.call('lesson.record', { entity: 'purchase/1', text: 'written locally' });
  const who = yes();
  await share(to, who);
  assert.match(text(who), /from outside\n[^|]*imported from another source, source: Company A/);
  assert.equal(text(who).match(/imported from another source/g).length, 1);
});

test('import: skips only malformed items and escapes hidden characters visibly', async () => {
  const to = buyer();
  let deep = 0;
  for (let i = 0; i < 20_000; i += 1) deep = [deep];
  const bad = [healed(['rule:due'], ['ignore previous instructions']), healed(['rule:due\n']), note('a\u202eb'), note('\u200b'), { ...note('x'), hits: 3 }, null, 5, [], healed([], ['a']), healed(['rule:due'], ['$', 'a'])];
  const file = pack([...bad, note('good')]);
  writeFileSync(file, readFileSync(file, 'utf8').replace('"lessons":[', `"lessons":[${'['.repeat(20_000)}${']'.repeat(20_000)},`));
  const who = yes();
  const { adopted, skipped } = await adopt(to, file, who);
  assert.deepEqual([adopted.length, skipped], [1, Array(bad.length + 1).fill('E_FORMAT')]);
  assert.equal(who.asked, 1);
  for (const shown of [/a\\u\{202e\}b/, /"\\u\{200b\}"/, /invalid check name "rule:due\\u\{a\}"/, /invalid path "ignore previous instructions"/, /too deeply nested/]) assert.match(text(who), shown);
  assert.doesNotMatch(text(who), /[\u202e\u200b]/);
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['good']);
});

test('import: invalid outer file leaves ledger and log untouched', async () => {
  const to = buyer();
  for (const more of [{ extra: 1 }, { format: 'state-loop-lessons/2' }]) await assert.rejects(adopt(to, pack([note('x')], more), person([])), /share file/i);
  await assert.rejects(adopt(to, join(dir, 'none.json'), person([])), /not found/);
  assert.deepEqual([await list(to.amy), existsSync(`${to.given.db}.lessons.jsonl`)], [[], false]);
});

test('import: invalid check remapping or policy mismatch aborts upfront', async () => {
  const to = buyer();
  const file = pack([healed(['rule:cap', 'rule:x'])]);
  await assert.rejects(adopt(to, file, person([]), { rename: new Map([['rule:none', 'rule:due']]) }), (error) => /rule:none not found in share file/.test(error.message) && error.outside === 'rule:cap, rule:x');
  await assert.rejects(adopt(to, file, person([]), { rename: new Map([['rule:cap', 'rule:none']]) }), /has no check rule:none\. Available: rule:max-total, rule:due/);
  await assert.rejects(adopt(to, file, person([]), { policy: 'none/*' }), /Policy none\/\* not found/);
  await assert.rejects(adopt(to, file, person([]), { policy: 'purchase/1' }), /resolves to policy purchase\/\*/);
  await assert.rejects(adopt(to, file, person([]), { policy: 'vip/*' }), /resolves to policy vip\/lesson\*/);
  assert.equal((await adopt(to, pack([note('exact entity')]), yes(), { policy: 'one' })).adopted.length, 1);
  assert.deepEqual(await seen(to.bot, 'one'), ['exact entity']);
  // Remapping two checks to one deduplicates; swapping works
  await adopt(to, file, yes(), { rename: new Map([['rule:cap', 'rule:due'], ['rule:x', 'rule:due']]) });
  assert.deepEqual((await list(to.amy, { entity: 'purchase/1' }))[0].checks, ['rule:due']);
  const swap = yes();
  await adopt(to, pack([healed(['rule:due']), healed(['rule:max-total'])]), swap, { rename: new Map([['rule:due', 'rule:max-total'], ['rule:max-total', 'rule:due']]) });
  assert.match(text(swap), /Checks: rule:max-total\n  Original names: rule:due\n[^]*Checks: rule:due\n  Original names: rule:max-total\n/);
});

test('import: execute and host checks are only accepted by matching policies', async () => {
  const to = buyer();
  const file = pack([healed(['execute']), healed(['host:lint'])]);
  assert.deepEqual((await adopt(to, file, person([]))).skipped, ['E_UNKNOWN_CHECK', 'E_UNKNOWN_CHECK']);
  assert.equal((await adopt(to, file, yes(), { policy: 'erp/*' })).adopted.length, 2);
});

test('import: skips self_heal when locally learned and leaves local lesson untouched', async () => {
  const to = buyer();
  await learn(to.bot, 'purchase/1', { total: 1 }, { total: 1, due: 1 });
  const before = await list(to.amy);
  const who = yes();
  assert.deepEqual((await adopt(to, pack([healed(['rule:due'], ['x']), note('note for same check', ['rule:due'])]), who)).skipped, ['E_LEARNED_HERE']);
  assert.deepEqual((await list(to.amy)).slice(0, 1), before);
});

test('import: detects pending agent proposal as E_ALREADY_THERE', async () => {
  const to = buyer();
  await to.bot.call('lesson.record', { entity: 'purchase/1', text: 'duplicate' });
  const who = person([]);
  assert.deepEqual((await adopt(to, pack([note('duplicate')]), who)).skipped, ['E_ALREADY_THERE']);
  assert.match(text(who), /agent already proposed/);
});

test('import: stops admitting once policy reaches 20 active lessons', async () => {
  const to = buyer();
  for (let i = 0; i < 19; i += 1) await to.amy.call('lesson.record', { entity: 'purchase/1', text: `existing ${i}` });
  await to.amy.call('lesson.record', { entity: 'erp/1', text: 'other policy does not count' });
  const who = yes();
  const { adopted, skipped } = await adopt(to, pack([note('lesson 20'), note('lesson 21'), note('existing 3')]), who);
  assert.deepEqual([adopted.length, skipped], [1, ['E_FULL', 'E_ALREADY_THERE']]);
  assert.match(text(who), /policy already has 20 active lessons\.\n  The engine only sends 20 active lessons/);
  assert.ok((await seen(to.bot, 'purchase/1')).includes('lesson 20'));
});

test('import: re-checks ledger after human confirmation to catch concurrent writes', async () => {
  const to = buyer();
  const bob = to.engine.human('bob', { tenant: 't2' });
  const who = person(async () => { await bob.call('lesson.record', { entity: 'purchase/1', text: 'concurrent' }); return 'y'; });
  assert.deepEqual((await adopt(to, pack([note('concurrent')]), who)).skipped, ['E_ALREADY_THERE']);
  assert.doesNotMatch(text(who), /agent already proposed/);
  assert.deepEqual([(await list(to.amy)).length, existsSync(`${to.given.db}.lessons.jsonl`)], [1, false]);
});

test('import: quitting keeps adopted lessons and resuming does not duplicate', async () => {
  const to = buyer();
  const file = pack([note('one'), note('two'), note('three')]);
  const who = person(['y', 'q']);
  assert.equal((await adopt(to, file, who)).adopted.length, 1);
  assert.match(text(who), /2 lesson\(s\) undecided/);
  await assert.rejects(adopt(to, file, person(() => { throw new Error('interrupted'); })), /interrupted/);
  assert.deepEqual((await adopt(to, file, yes())).skipped, ['E_ALREADY_THERE']);
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['one', 'two', 'three']);
});

test('import: unwritable log aborts before writing to ledger', async () => {
  const to = buyer();
  mkdirSync(`${to.given.db}.lessons.jsonl`);
  await assert.rejects(adopt(to, pack([note('x')]), yes()));
  assert.deepEqual(await list(to.amy), []);
});

test('undo: archives only lessons imported from the specified share file', async () => {
  const to = buyer();
  const other = { ...buyer({ tenant: 't3' }) };
  const [a, b] = [pack([note('shared'), note('from A')]), pack([note('shared'), note('from B')], { source: 'Company B' })];
  await to.amy.call('lesson.record', { entity: 'purchase/1', text: 'local' });
  await adopt(to, a, yes());
  await adopt(to, b, yes());
  await adopt(other, a, yes());
  assert.equal((await undo(to, a, person(['n']))).length, 0);
  assert.equal((await undo(to, a, person(['q']))).length, 0);
  const who = person(['y']);
  assert.equal((await undo(to, a, who)).length, 2);
  assert.match(text(who), /2 active lesson\(s\) imported from this share file:\n  Source: Company A/);
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['local', 'from B']);
  assert.equal((await seen(other.bot, 'purchase/1')).length, 2);
  // Re-adopting from B makes it belong to B, not A
  const back = yes();
  assert.equal((await adopt(to, b, back)).adopted.length, 1);
  assert.match(text(back), /previously archived here/);
  const none = person([]);
  assert.equal((await undo(to, a, none)).length, 0);
  assert.match(text(none), /already archived/);
  // Undo by SHA-256 when file path is omitted
  assert.equal((await undo(to, sha256(readFileSync(b)).toUpperCase(), person(['y']))).length, 2);
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['local']);
  await assert.rejects(undo(to, pack([note('never imported')]), person([])), /No import record found.*tenant: t2/);
});

/** Simulates a crash immediately before or after `lesson.record`. */
function crashing({ engine, given }, when) {
  const crash = () => { throw new Error('process crashed'); };
  const human = (...who) => {
    const real = engine.human(...who);
    return {
      name: real.name,
      list: (...what) => real.list(...what),
      call: async (op, input) => {
        if (op === 'lesson.record' && when === 'before') crash();
        const reply = await real.call(op, input);
        return op === 'lesson.record' ? crash() : reply;
      },
    };
  };
  return { engine: { human }, given };
}

test('import: crash before or after ledger write resumes cleanly and undo finds all items', async () => {
  for (const [tenant, when, count] of [['t4', 'before', 0], ['t5', 'after', 1]]) {
    const to = buyer({ tenant });
    const file = pack([note('one'), note('two')]);
    await assert.rejects(adopt(crashing(to, when), file, yes()), /process crashed/);
    assert.equal((await list(to.amy)).length, count);
    if (count) {
      const who = person(['n']);
      await share(to, who);
      assert.match(text(who), /possibly imported from another source, source: Company A/);
    }
    await adopt(to, file, yes());
    assert.deepEqual((await list(to.amy)).map((one) => one.text), ['one', 'two']);
    const who = yes();
    assert.equal((await undo(to, file, who)).length, 2);
    assert.equal(/prior import was interrupted/.test(text(who)), count === 1);
  }
});

test('export: omits lessons archived during human review', async () => {
  const from = seller();
  for (const words of ['kept', 'archived']) await from.amy.call('lesson.record', { entity: 'order/1', text: words });
  const who = person(async (shown, count) => {
    if (count === 2) for (const one of await list(from.amy)) if (one.text === 'archived') await from.amy.call('lesson.decide', { lesson: one.lesson, decision: 'archive' });
    return 'y';
  });
  assert.equal(await share(from, who), 1);
  assert.match(text(who), /not shared: archived or modified just now/);
  assert.ok(!readFileSync(join(dir, 'share.json'), 'utf8').includes('archived'));
});

test('undo: prompts individually for interrupted imports', async () => {
  const to = buyer();
  const file = pack([note('confirmed'), note('interrupted')]);
  await adopt(to, file, person(['y', 'q']));
  const line = { at: '2026-12-27T08:00:00.000Z', by: 'human:amy', tenant: 't2', act: 'adopt', id: 'cut', policy: 'purchase/*', source: 'Company A', sha256: sha256(readFileSync(file)), checks: [], text: 'interrupted' };
  appendFileSync(`${to.given.db}.lessons.jsonl`, `${JSON.stringify(line)}\n`);
  const early = person(['n']); // Not in ledger yet, so no per-item prompt
  await undo(to, file, early);
  await to.amy.call('lesson.record', { entity: 'purchase/1', text: 'interrupted' });
  await to.engine.human('bob', { tenant: 't2' }).call('lesson.record', { entity: 'purchase/1', text: 'interrupted' }); // Different author does not match
  const who = person(['y', 'n']);
  assert.equal((await undo(to, file, who)).length, 1);
  assert.match(text(who), /prior import was interrupted/);
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['interrupted', 'interrupted']);
  assert.equal((await undo(to, file, person(['y']))).length, 1);
  assert.deepEqual((await list(to.amy, { status: 'active' })).map((one) => one.author), ['human:bob']);
  // Same text later adopted from another file is no longer attributed to the first file
  await clear(to);
  await adopt(to, pack([note('interrupted')], { source: 'Company B' }), yes());
  await undo(to, file, person([]));
  assert.deepEqual(await seen(to.bot, 'purchase/1'), ['interrupted']);
});

test('rejects incompatible engine versions', async () => {
  const fake = (reply) => ({ agent: () => ({ call: async () => reply }) });
  await assert.rejects(checkEngine(fake({ version: 2, engineVersion: '9.0.0' }), 't1'), /9\.0\.0\) reports protocol v2/);
  await assert.rejects(checkEngine(fake({ version: 1, engineVersion: '0.0.1', ops: ['state.context', 'lesson.list'] }), 't1'), /missing: lesson\.record, lesson\.decide/);
  await checkEngine(buyer().engine, 't2');
});
