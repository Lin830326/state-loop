// Lessons board: reads lessons from the engine, computes which ones agents see in `state.context`, and submits human decisions.
import { EngineError } from '../sdk/node/index.mjs';
import { visible } from './present.mjs';

/** Maximum active lessons per policy returned to agents by `state.context` (SPEC.md section 6). */
export const SHOWN = 20;
/** Per-status read cap so an agent flooding proposals cannot freeze the page. */
const MOST = 1000;
/** Max paths rendered per self_heal lesson. */
const PLACES = 50;

const kindOf = ({ kind, author }) => {
  if (kind === 'self_heal') return 'Auto-recorded self-heal';
  return author.startsWith('agent:') ? 'Agent note' : 'Human note';
};

function view(lesson) {
  return {
    lesson: lesson.lesson,
    policy: visible(lesson.policy),
    status: lesson.status,
    kind: kindOf(lesson),
    byAgent: lesson.kind === 'note' && lesson.author.startsWith('agent:'),
    author: visible(lesson.author),
    text: lesson.text.split('\n').map(visible).join('\n'),
    checks: lesson.checks.map(visible),
    paths: lesson.paths.slice(0, PLACES).map(visible),
    morePaths: Math.max(0, lesson.paths.length - PLACES),
    hits: lesson.hits,
  };
}

/**
 * Loads proposed lessons and active lessons grouped by policy, ranked in agent visibility order (highest hits first).
 * When `truncated` is true, `seen` indicators may be approximate.
 */
export async function readLessons(actor) {
  let truncated = false;
  async function read(status) {
    const found = [];
    for await (const lesson of actor.list('lesson.list', { status })) {
      if (found.length === MOST) {
        truncated = true;
        break;
      }
      found.push(lesson);
    }
    return found;
  }
  const proposed = await read('proposed');
  const policies = Map.groupBy(await read('active'), (lesson) => lesson.policy);
  const count = (policy) => policies.get(policy)?.length ?? 0;
  return {
    shown: SHOWN,
    truncated,
    proposed: proposed.map((lesson) => ({ ...view(lesson), activeCount: count(lesson.policy) })),
    policies: [...policies].sort(([a], [b]) => (a < b ? -1 : 1)).map(([policy, lessons]) => ({
      policy: visible(policy),
      lessons: lessons.sort((a, b) => b.hits - a.hits).map((lesson, i) => ({ ...view(lesson), activeCount: lessons.length, seen: i < SHOWN })),
    })),
  };
}

/** Verifies the lesson is still in the status shown on screen before mutating. */
async function isStill(actor, id, status) {
  let read = 0;
  for await (const { lesson } of actor.list('lesson.list', { status })) {
    if (lesson === id) return true;
    if (++read === MOST) break;
  }
  return false;
}

/**
 * Records a human decision if the lesson is still in `status` (prevents archiving a lesson another user just approved).
 * Returns `{ outcome, board }`: `outcome` is null if stale; `board` is null if the refresh read failed.
 */
export async function decideLesson(actor, id, { decision, status }) {
  if (await isStill(actor, id, status)) {
    let lesson;
    try {
      ({ lesson } = await actor.call('lesson.decide', { lesson: id, decision }));
    } catch (error) {
      if (!(error instanceof EngineError) || !['E_STATE', 'E_NOT_FOUND'].includes(error.code)) throw error;
    }
    if (lesson) {
      const board = await readLessons(actor).catch(() => null);
      return { outcome: describe(lesson, board), board };
    }
  }
  return { outcome: null, board: await readLessons(actor) };
}

function describe(lesson, board) {
  const policy = visible(lesson.policy);
  const archived = lesson.status === 'archived';
  if (!board) return { tone: 'warning', message: `${archived ? 'Archived' : 'Approved'}, but the list could not refresh. Click Refresh.` };
  if (archived) return { tone: 'info', message: `Archived. Agents working on ${policy} will no longer see this lesson.` };
  if (board.truncated) return { tone: 'warning', message: 'Approved. Too many lessons to load all; unable to verify whether agents currently see this one.' };
  const now = board.policies.flatMap((one) => one.lessons).find((one) => one.lesson === lesson.lesson);
  if (!now) return { tone: 'warning', message: 'Approved, but it was archived by someone else immediately afterward.' };
  if (now.seen) return { tone: 'success', message: `Approved. Agents working on ${policy} will now see this lesson.` };
  return { tone: 'warning', message: `Approved, but agents cannot see it yet: ${policy} has more than ${SHOWN} active lessons. Archive unused ones first.` };
}
