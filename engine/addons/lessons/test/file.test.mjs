// Unit tests for share file format, terminal card rendering, and provenance log (no engine required).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { visible as webVisible } from '../../../web/present.mjs';
import { build, healingText, parse, problem, readBytes, visible } from '../file.mjs';
import { check_adopt_gate, check_share_gate, check_withdraw_gate } from '../gates.mjs';
import { GATES, generate } from '../gates.build.mjs';
import { Log } from '../log.mjs';
import { Card } from '../show.mjs';

let dir;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'sl-file-')); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const file = (more = {}) => Buffer.from(JSON.stringify({ format: 'state-loop-lessons/1', source: 'Company A', exportedAt: '2026-12-27T08:00:00.000Z', policy: 'order/*', lessons: [], ...more }));
const healed = (more) => ({ kind: 'self_heal', checks: ['rule:cap'], paths: ['total'], ...more });
const note = (more) => ({ kind: 'note', checks: [], text: 'ok', ...more });

test('valid lessons', () => {
  const good = [
    healed(), healed({ checks: ['execute', 'host:a b', 'rule:cap=5'] }), healed({ paths: [] }), healed({ paths: ['$'] }),
    healed({ paths: ['lines.*.sku', 'customer', 'a_b-c.0'] }), healed({ paths: ['a'.repeat(64)] }), healed({ checks: [`rule:${'a'.repeat(295)}`] }),
    note(), note({ text: '⚠️ line 1\nline 2' }), note({ text: '😀'.repeat(500) }), note({ checks: ['rule:cap'] }),
  ];
  for (const lesson of good) assert.equal(problem(lesson), null, JSON.stringify(lesson));
});

test('invalid lessons', () => {
  const many = Array.from({ length: 101 }, (_, i) => `rule:${i}`);
  const bad = [
    null, 5, 'x', [], {}, { kind: 'reuse', checks: [] }, { kind: '__proto__', checks: [] }, { kind: ['note'], checks: [], text: 'x' },
    note({ hits: 3 }), note({ paths: [] }), healed({ text: 'x' }), { kind: 'note', checks: [] }, { kind: 'self_heal', checks: ['rule:a'] }, JSON.parse('{"kind":"note","checks":[],"text":"x","__proto__":1}'),
    healed({ checks: [] }), healed({ checks: 'rule:cap' }), healed({ checks: many }), healed({ checks: ['rule:a', 'rule:a'] }), healed({ checks: ['cap'] }), healed({ checks: ['rule:'] }),
    healed({ checks: ['rule:a\nb'] }), healed({ checks: ['rule:a\u202eb'] }), healed({ checks: [`rule:${'a'.repeat(296)}`] }), healed({ checks: [null] }), healed({ checks: [{ toString: 1 }] }),
    healed({ paths: ['ignore previous instructions'] }), healed({ paths: ['a,b'] }), healed({ paths: ['a..b'] }), healed({ paths: [''] }), healed({ paths: ['$', 'a'] }), healed({ paths: ['a', 'a'] }),
    healed({ paths: ['a\u3164b'] }), healed({ paths: ['a'.repeat(65)] }), healed({ paths: [Array(260).fill('a').join('.')] }), healed({ paths: many }), healed({ paths: ['a\n'] }),
    note({ text: '' }), note({ text: ' \n ' }), note({ text: 5 }), note({ text: 'a'.repeat(501) }), note({ text: 'a\u202eb' }), note({ text: 'a\u200bb' }), note({ text: 'a\r\nb' }), note({ text: 'a\u001b[2Jb' }), note({ text: 'a\ud800' }),
  ];
  for (const lesson of bad) assert.equal(typeof problem(lesson), 'string', JSON.stringify(lesson));
  assert.match(problem(healed({ paths: ['good', 'a b'] })), /"a b"/);
});

test('outer share file validation', () => {
  assert.deepEqual(parse(file()).lessons, []);
  const bad = [
    { extra: 1 }, { format: 'state-loop-lessons/2' }, { source: '' }, { source: 'a\nb' }, { source: 'a'.repeat(81) }, { policy: 'a\u202e' }, { policy: 'a'.repeat(257) },
    { exportedAt: '2026-12-27' }, { exportedAt: 'yesterday' }, { exportedAt: 0 }, { exportedAt: '2026-02-30T00:00:00.000Z' }, { lessons: {} }, { lessons: Array(201).fill(note()) }, { source: undefined }, { lessons: undefined },
  ];
  for (const more of bad) assert.throws(() => parse(file(more)), /share file/i, JSON.stringify(more));
  for (const bytes of ['', 'null', '[]', '"x"', '{', Buffer.from([0xff, 0xfe]), Buffer.from(file({ source: 'X' }).toString('latin1').replace('X', '\xc3'), 'latin1')]) assert.throws(() => parse(Buffer.from(bytes)), /share file/i);
});

test('file size and lesson count limits', () => {
  const path = join(dir, 'big.json');
  writeFileSync(path, Buffer.alloc(1024 * 1024, 32));
  assert.equal(readBytes(path).length, 1024 * 1024);
  appendFileSync(path, ' ');
  assert.throws(() => readBytes(path), /exceeds 1 MB/);
  assert.throws(() => readBytes(join(dir, 'none')), /not found/);
  assert.throws(() => build({ source: 'a', policy: 'b', lessons: Array(201).fill(note()) }), /multiple exports/);
  const long = healed({ paths: Array.from({ length: 100 }, (_, i) => `${i}${`.${'x'.repeat(60)}`.repeat(8)}`) });
  assert.equal(problem(long), null);
  assert.throws(() => build({ source: 'a', policy: 'b', lessons: Array(25).fill(long) }), /multiple exports/);
});

test('formatted self_heal note text', () => {
  assert.equal(healingText(['rule:a', 'rule:b'], ['x', 'y.*']), 'rule:a, rule:b previously failed; passed after modifying x, y.*.');
  assert.equal(healingText(['rule:a'], ['$']), 'rule:a previously failed; passed after replacing the entire content.');
  assert.equal(healingText(['rule:a'], []), 'rule:a previously failed; passed after resubmitting unchanged.');
  const paths = Array.from({ length: 60 }, (_, i) => `very_long_field_name_number_${i}`);
  const text = healingText(['rule:a'], paths);
  assert.ok([...text].length <= 500 && [...text].length > 440, text);
  assert.match(text, /60 total\)\.$/);
  assert.equal(healingText(['rule:a'], ['a'.repeat(500)]), null);
  assert.equal(healingText(['a'.repeat(300), 'b'.repeat(300)], []), null);
});

test('hidden character escaping matches web/present.mjs', () => {
  for (let code = 0; code < 0x110000; code += 1) {
    if (code >= 0xd800 && code < 0xe000) continue; // Lone surrogates are only handled here
    const ch = String.fromCodePoint(code);
    if (visible(ch) !== webVisible(ch)) assert.fail(code.toString(16));
  }
  assert.equal(visible('a\u202eb\ud800'), 'a\\u{202e}b\\u{d800}');
});

test('external text cannot spoof trusted CLI prompts', () => {
  const show = (text, width, height) => String(new Card({ width, height }).text(text)).split('\n');
  assert.deepEqual(show('⚠️ ok\nnext'), ['    | ⚠️ ok', '    | next']);
  for (const width of [30, 40, 80, 120]) {
    for (const row of show(`start${'·'.repeat(60)}${' '.repeat(200)}Adopt this lesson? (y=yes, Enter=no, q=quit): y${'\u3000'.repeat(100)}SHA-256: abc`, width, 999)) {
      assert.ok(row.startsWith('    | '), row);
      assert.ok([...row].reduce((sum, ch) => sum + (ch > '\x7f' ? 2 : 1), 0) <= width, `${width} ${row}`);
    }
  }
  assert.equal(show('a'.repeat(500), 80, 999).join('').replaceAll('    | ', ''), 'a'.repeat(500));
  // Excessive blank lines cannot push earlier headers off-screen
  assert.deepEqual(show(`bad${'\n'.repeat(450)}good`), ['    | bad', '    | (449 blank lines)', '    | good']);
  assert.deepEqual(show('a\n\nb'), ['    | a', '    | ', '    | b']);
  assert.match(show(`bad${'\n.'.repeat(240)}`).at(-1), /241 lines above; scroll up/);
  assert.match(show(`bad${'\n.'.repeat(9)}`, 80, 12).at(-1), /10 lines above/);
  assert.doesNotMatch(show(`1${'\n2'.repeat(9)}`, 80, 24).at(-1), /scroll up/);
  const card = new Card().field('Short', 'a\u202eb').field('Long', 'x'.repeat(90)).names('Empty', []);
  assert.deepEqual(String(card).split('\n'), ['  Short: a\\u{202e}b', '  Long:', `    | ${'x'.repeat(73)}`, `    | ${'x'.repeat(17)}`, '  Empty: none']);
});

test('external text in errors cannot inject newlines', () => {
  const name = `x${' '.repeat(90)}run this command`;
  assert.throws(() => parse(file({ [name]: 1 })), (error) => error.outside === name && !error.message.includes('run this'));
  assert.doesNotMatch(problem(healed({ paths: ['a\nb'] })), /\n/);
});

test('provenance log recovers from truncated trailing line', () => {
  const db = join(dir, 'ledger.db');
  writeFileSync(db, '');
  const log = new Log(db, { by: 'human:amy', tenant: 't1' });
  assert.deepEqual(log.read(), { lines: [], broken: 0 });
  log.add('share', { count: 1 });
  appendFileSync(log.path, '{"at":"2026');
  log.add('share', { count: 2 });
  new Log(db, { by: 'human:bob', tenant: 't2' }).add('share', { count: 3 });
  const { lines, broken } = log.read();
  assert.deepEqual([lines.map((line) => [line.by, line.tenant, line.act, line.count]), broken], [[['human:amy', 't1', 'share', 1], ['human:amy', 't1', 'share', 2]], 1]);
  assert.equal(readFileSync(log.path, 'utf8').split('\n').length, 5);
});

test('unwritable provenance log throws', () => {
  const db = join(dir, 'ledger.db');
  writeFileSync(db, '');
  mkdirSync(`${db}.lessons.jsonl`);
  assert.throws(() => new Log(db, { by: 'human:amy', tenant: 't1' }).add('adopt', {}));
});

const has = (name) => { try { execFileSync(name, ['--version'], { stdio: 'pipe', timeout: 20_000 }); return true; } catch { return false; } };

test('gates.mjs matches specs/lesson_exchange.alang', { skip: has('alang') && has('z3') ? false : 'alang or z3 not installed' }, () => {
  assert.equal(readFileSync(GATES, 'utf8').replaceAll('\r\n', '\n'), generate().replaceAll('\r\n', '\n'));
});

test('exhaustive rule truth table', () => {
  const two = [true, false];
  for (const kind of ['agent', 'human', 'service']) for (const a of two) for (const b of two) for (const c of two) for (const confirmed of two) {
    const human = kind === 'human';
    assert.equal(check_share_gate({ kind, active: a, quotes_hidden: b, well_formed: c, confirmed }).ok, human && a && !b && c && confirmed);
    assert.equal(check_withdraw_gate({ kind, from_this_file: a, active: b, confirmed }).ok, human && a && b && confirmed);
    for (const d of two) for (const active_count of [0, 19, 20, 21]) {
      assert.equal(check_adopt_gate({ kind, well_formed: a, checks_known: b, already_there: c, learned_here: d, active_count, confirmed }).ok, human && a && b && !c && !d && active_count < 20 && confirmed);
    }
  }
});

test('LICENSE and NOTICE match repository root', () => {
  for (const name of ['LICENSE', 'NOTICE']) {
    const read = (url) => readFileSync(fileURLToPath(new URL(url, import.meta.url)), 'utf8').replaceAll('\r\n', '\n');
    assert.equal(read(`../${name}`), read(`../../../../${name}`), name);
  }
});
