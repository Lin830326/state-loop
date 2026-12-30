// Unit tests for the Lessons board using a fake engine actor.
import assert from 'node:assert/strict';
import test from 'node:test';
import { EngineError } from '../../sdk/node/index.mjs';
import { decideLesson, readLessons, SHOWN } from '../lessons.mjs';

const lesson = (id, more = {}) => ({ lesson: id, policy: 'order/*', kind: 'note', status: 'active', author: 'human:amy', text: id, checks: [], paths: [], hits: 0, ...more });

function fake(lessons) {
  const actor = { read: 0 };
  actor.list = async function* (op, { status }) {
    assert.equal(op, 'lesson.list');
    for (const one of lessons.filter((each) => each.status === status)) {
      actor.read += 1;
      yield one;
    }
  };
  return actor;
}

test('active lessons are ranked in agent visibility order and items beyond 20 are marked unseen', async () => {
  const many = Array.from({ length: SHOWN }, (_, i) => lesson(`n${i}`));
  const board = await readLessons(fake([
    ...many,
    lesson('frequent', { kind: 'self_heal', author: 'agent:bot', hits: 3 }),
    lesson('most-frequent', { kind: 'self_heal', author: 'agent:bot', hits: 9 }),
    lesson('other', { policy: 'customer/*' }),
    lesson('pending', { status: 'proposed', author: 'agent:bot' }),
  ]));
  assert.deepEqual(board.policies.map((one) => [one.policy, one.lessons.length]), [['customer/*', 1], ['order/*', SHOWN + 2]]);
  const order = board.policies[1].lessons;
  assert.deepEqual(order.slice(0, 3).map((one) => one.lesson), ['most-frequent', 'frequent', 'n0']);
  assert.deepEqual(order.filter((one) => !one.seen).map((one) => one.lesson), ['n18', 'n19']);
  assert.deepEqual([board.proposed[0].activeCount, board.proposed[0].byAgent, board.truncated], [SHOWN + 2, true, false]);
});

test('hidden characters are escaped while newlines are kept, and excess paths are counted', async () => {
  const [shown] = (await readLessons(fake([
    lesson('a', { text: 'line1\nline\u202e2\u200b', checks: ['x\ny'], paths: Array.from({ length: 53 }, (_, i) => `p${i}\u200b`), author: 'human:a\u202eb', policy: 'or\u200bder/*' }),
  ]))).policies[0].lessons;
  assert.equal(shown.text, 'line1\nline\\u{202e}2\\u{200b}');
  assert.deepEqual([shown.checks, shown.author, shown.policy], [['x\\u{a}y'], 'human:a\\u{202e}b', 'or\\u{200b}der/*']);
  assert.deepEqual([shown.paths.length, shown.paths[0], shown.morePaths], [50, 'p0\\u{200b}', 3]);
});

test('reading caps at 1000 lessons per status and sets truncated', async () => {
  const actor = fake(Array.from({ length: 5000 }, (_, i) => lesson(`p${i}`, { status: 'proposed', author: 'agent:bot' })));
  const board = await readLessons(actor);
  assert.deepEqual([board.proposed.length, board.truncated, actor.read], [1000, true, 1001]);
});

test('engine errors propagate instead of being reported as stale', async () => {
  const actor = fake([lesson('a')]);
  const decide = (code) => {
    actor.call = async () => { throw new EngineError(code, code); };
    return decideLesson(actor, 'a', { decision: 'archive', status: 'active' });
  };
  await assert.rejects(decide('E_INTERNAL'), { code: 'E_INTERNAL' });
  assert.equal((await decide('E_STATE')).outcome, null);
});

test('handles refresh failure and truncated visibility honestly after recording a decision', async () => {
  const lessons = [lesson('a', { status: 'proposed' })];
  const actor = fake(lessons);
  const list = actor.list;
  const approve = async () => {
    lessons[0].status = 'active';
    return { lesson: lessons[0] };
  };
  actor.call = async () => {
    actor.list = async function* () { throw new EngineError('E_TIMEOUT', 'timed out'); };
    return approve();
  };
  const decision = { decision: 'approve', status: 'proposed' };
  const noBoard = await decideLesson(actor, 'a', decision);
  assert.deepEqual([noBoard.board, noBoard.outcome.tone], [null, 'warning']);
  assert.match(noBoard.outcome.message, /Approved, but the list could not refresh/);

  // Another policy fills the 1000-item read cap before this lesson
  lessons[0].status = 'proposed';
  lessons.unshift(...Array.from({ length: 1000 }, (_, i) => lesson(`n${i}`, { policy: 'customer/*' })));
  Object.assign(actor, { list, call: async () => { lessons.at(-1).status = 'active'; return { lesson: lessons.at(-1) }; } });
  const many = await decideLesson(actor, 'a', decision);
  assert.equal(many.board.truncated, true);
  assert.match(many.outcome.message, /unable to verify whether agents currently see this one/);
});
