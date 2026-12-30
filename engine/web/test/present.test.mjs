import assert from 'node:assert/strict';
import test from 'node:test';
import { buildDetailView, compareContent, describeOutcome, formatEntity, visible } from '../present.mjs';

test('visible escapes control and bidi characters while preserving normal text and arrows', () => {
  assert.equal(visible('a\u202eb\u001b[2J\u200b\nc'), 'a\\u{202e}b\\u{1b}[2J\\u{200b}\\u{a}c');
  assert.equal(visible('Acme Corp → 100'), 'Acme Corp → 100');
  assert.equal(visible('<script>alert(1)</script>'), '<script>alert(1)</script>');
  assert.equal(visible('a\u034f\u17b4\u2800\u{1bca0}\u{1d173}b'), 'a\\u{34f}\\u{17b4}\\u{2800}\\u{1bca0}\\u{1d173}b');
});

test('path byte budget collapses oversized subtrees without affecting normal diffs', () => {
  const of = (value) => ({ ['k'.repeat(30_000)]: Array(15_000).fill(value), ['m'.repeat(900)]: { x: value }, z: value });
  const { diffs } = compareContent(true, of(0), of(1));
  assert.deepEqual(diffs.map(({ path }) => path.replace(/(.)\1+/, '$1...')), ['k...', 'm....x', 'z'], 'oversized subtree collapses while smaller subtrees expand');
  assert.ok(diffs[0].before.startsWith('[0,0,') && diffs[0].after.startsWith('[1,1,'));
  assert.ok(JSON.stringify(diffs).length < 200_000);
  const short = (value) => ({ ['k'.repeat(30)]: Array(15_000).fill(value) });
  assert.equal(compareContent(true, short(0), short(1)).diffs.length, 15_000, 'normal key lengths still expand');
});

test('RTL text is wrapped in bidi isolates so adjacent numbers cannot reorder', () => {
  const [first, last] = ['\u2068', '\u2069'];
  const { diffs } = compareContent(true, { 'שם': [1] }, { 'שם': [2, 'אב', 3, { 'ג': 'a"ד' }], b: 'è' });
  assert.deepEqual(diffs.map(({ path, after }) => [path, after]), [
    [`${first}שם${last}.0`, '2'],
    [`${first}שם${last}.1`, `${first}"אב"${last}`],
    [`${first}שם${last}.2`, '3'],
    [`${first}שם${last}.3`, `{${first}"ג"${last}:${first}"a\\"ד"${last}}`],
    ['b', '"è"'],
  ]);
  assert.equal(formatEntity('order/אב:1'), `order/${first}אב${last}:1`);
  assert.equal(formatEntity('a\u2068b'), '"a\\u{2068}b"', 'embedded isolate characters are still escaped');
  const change = { entity: 'erp/1', policy: 'erp/*', requester: 'agent:bot', after: { inline: {} }, issues: [{ check: 'host:a', message: 'אב 100', path: 'שם.1' }] };
  const [issue] = buildDetailView({ change, currentState: { version: null } }).issues;
  assert.deepEqual([issue.message, issue.path], [`${first}אב 100${last}`, `${first}שם.1${last}`]);
});

test('compareContent diffs nested objects and arrays field by field', () => {
  const { title, diffs } = compareContent(true, { a: 1, b: [1, 2], old: 'x' }, { a: 1, b: [1, 3, 4], added: true });
  assert.equal(title, 'Proposed changes:');
  assert.deepEqual(
    diffs.map((d) => [d.path, d.before, d.after]),
    [
      ['b.1', '2', '3'],
      ['b.2', '(none)', '4'],
      ['old', '"x"', '(removed)'],
      ['added', '(none)', 'true'],
    ],
  );
});

test('buildDetailView covers all four content-source modes and stale version warnings', () => {
  const baseChange = {
    change: 'chg-1',
    policy: 'order/*',
    entity: 'order/1',
    state: 'pending',
    digest: 'sha256:abc',
    baseVersion: '1',
    after: { inline: { total: 200 } },
    summary: 'Price adjustment',
    requester: 'agent:bot',
    revisions: 0,
    issues: [{ check: 'host:lint', severity: 'warning', message: 'Please review', path: 'total' }],
    approvals: [],
    approvalsRequired: 1,
    approvalStages: null,
    expiresAt: Date.now() + 3_600_000,
    before: null,
    undoOf: null,
  };

  // 1. Engine-managed entity with stale base version
  const engineView = buildDetailView({
    change: baseChange,
    currentState: { entity: 'order/1', version: '2', content: { total: 150 } },
  });
  assert.equal(engineView.sourceKind, 'engine');
  assert.ok(engineView.staleWarning && engineView.staleWarning.includes('will not write'));
  assert.equal(engineView.diffs[0].before, '150');
  assert.equal(engineView.diffs[0].after, '200');

  // 2. External entity with unknown current state
  const extUnknown = buildDetailView({
    change: { ...baseChange, entity: 'erp/1', before: null },
    currentState: { entity: 'erp/1', version: null, content: null },
  });
  assert.equal(extUnknown.sourceKind, 'external');
  assert.equal(extUnknown.staleWarning, null);
  assert.match(extUnknown.contentTitle, /current state unknown/);
  assert.equal(extUnknown.diffs[0].path, 'total');

  // 3. External undo showing what the original change did
  const extUndo = buildDetailView({
    change: {
      ...baseChange,
      change: 'chg-undo',
      entity: 'erp/1',
      undoOf: 'chg-orig',
      after: { inline: { compensate: 'chg-orig', receipt: 'ERP-99' } },
    },
    currentState: { entity: 'erp/1', version: null, content: null },
    undoneOriginal: {
      change: 'chg-orig',
      before: { version: 'v1', content: { price: 100 } },
      after: { inline: { price: 180 } },
    },
  });
  assert.equal(extUndo.sourceKind, 'external-undo');
  assert.match(extUndo.contentTitle, /ERP-99/);
  assert.equal(extUndo.diffs[0].before, '100');
  assert.equal(extUndo.diffs[0].after, '180');

  // 4. External payload reference (after.ref)
  const extRef = buildDetailView({
    change: {
      ...baseChange,
      after: { ref: 's3://bucket/doc.bin', sha256: 'a'.repeat(64) },
    },
    currentState: { entity: 'erp/1', version: null, content: null },
  });
  assert.equal(extRef.sourceKind, 'external-ref');
  assert.equal(extRef.externalRef.ref, 's3://bucket/doc.bin');
  assert.equal(extRef.externalRef.sha256, 'a'.repeat(64));
  assert.equal(extRef.contentComplete, false);
});

test('describeOutcome distinguishes committed, multi-stage pending, external execution, and stale', () => {
  const stale = describeOutcome({ change: { entity: 'order/1', state: 'stale' }, waitingFor: [{ kind: 'refresh' }] }, 'approve');
  assert.equal(stale.applied, false);
  assert.match(stale.headline, /Not applied/);
  assert.doesNotMatch(stale.headline, /committed|Approved/);

  const done = describeOutcome({ change: { entity: 'order/1', state: 'done', newVersion: '3' }, waitingFor: [] }, 'approve');
  assert.equal(done.applied, true);
  assert.match(done.message, /version 3/);

  const approved = describeOutcome({ change: { entity: 'erp/1', state: 'approved' }, waitingFor: [{ kind: 'execute' }] }, 'approve');
  assert.match(approved.headline, /external execution/);

  const pending = describeOutcome({
    change: {
      entity: 'order/1',
      state: 'pending',
      approvals: [{ by: 'human:amy', at: 1 }],
      approvalsRequired: 2,
      approvalStages: [
        { name: 'Manager', count: 1, given: 1, people: ['amy'], roles: [] },
        { name: 'Finance', count: 1, given: 0, people: [], roles: ['finance'] },
      ],
    },
    waitingFor: [{ kind: 'approval', remaining: 1, stage: 'Finance' }],
  }, 'approve');
  assert.match(pending.message, /1 more approval/);
  assert.match(pending.message, /Finance/);
});
