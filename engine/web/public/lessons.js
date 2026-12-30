// Lessons page frontend. Always constructs DOM via textContent (never innerHTML).
import { apiGet, apiPost, setAlert, showUser } from './common.js';

const $ = (id) => document.getElementById(id);
const dialog = $('archive-dialog');

let board = { proposed: [], policies: [] };
let selected = null;
let archiving = null; // Snapshot of the lesson clicked for archiving in case the board refreshes while dialog is open
let submitting = false;
let latest = 0;

const everyLesson = () => [board.proposed, ...board.policies.map((policy) => policy.lessons)].flat();

function make(tag, className, text = '') {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function listItem(lesson, title) {
  const button = make('button', `queue-item${lesson.seen === false ? ' is-unseen' : ''}`);
  button.type = 'button';
  button.dataset.lesson = lesson.lesson;
  if (selected?.lesson === lesson.lesson) button.setAttribute('aria-current', 'true');
  button.append(make('span', 'lesson-preview', lesson.text), make('span', 'queue-meta', title));
  button.addEventListener('click', () => {
    show(lesson);
    setAlert($('feedback'), '', '');
    $('detail-panel').focus();
  });
  const item = document.createElement('li');
  item.append(button);
  return item;
}

function renderList() {
  $('proposed-count').textContent = String(board.proposed.length);
  $('proposed-empty').hidden = board.proposed.length > 0;
  $('proposed-list').replaceChildren(...board.proposed.map((lesson) => listItem(lesson, `${lesson.policy} · ${lesson.author}`)));
  $('active-empty').hidden = board.policies.length > 0;
  $('list-truncated').hidden = !board.truncated;
  $('active-groups').replaceChildren(...board.policies.map(({ policy, lessons }) => {
    const group = make('section', 'lesson-group');
    group.append(make('h2', 'lesson-group-title', `${policy} active (${lessons.length})`));
    if (lessons.length > board.shown) {
      group.append(make('p', 'lesson-group-note', `Agents only see the top ${board.shown}; the remaining ${lessons.length - board.shown} are hidden.`));
    }
    const list = make('ul', 'lesson-list');
    list.setAttribute('role', 'list');
    list.append(...lessons.map((lesson) => listItem(lesson, `${lesson.kind}${lesson.hits ? ` · ${lesson.hits} hit(s)` : ''}${lesson.seen ? '' : ' · not shown to agents'}`)));
    group.append(list);
    return group;
  }));
}

function show(lesson) {
  selected = lesson;
  setAlert($('decision-alert'), '', '');
  for (const button of document.querySelectorAll('.queue-item')) {
    if (button.dataset.lesson === lesson?.lesson) button.setAttribute('aria-current', 'true');
    else button.removeAttribute('aria-current');
  }
  $('detail-placeholder').hidden = Boolean(lesson);
  $('detail').hidden = !lesson;
  if (!lesson) return;

  const isProposed = lesson.status === 'proposed';
  $('detail-status').textContent = isProposed ? 'Awaiting confirmation' : 'Active';
  $('detail-seen').textContent = lesson.seen ? 'Visible to agents' : isProposed ? 'Not yet visible to agents' : `Hidden from agents (top ${board.shown} only)`;
  $('detail-title').textContent = `Lesson for ${lesson.policy}`;
  $('detail-text').textContent = lesson.text;
  $('detail-checks').hidden = lesson.checks.length === 0;
  $('detail-checks').replaceChildren(...lesson.checks.map((check) => make('li', 'mono', check)));
  $('fact-kind').textContent = lesson.kind;
  $('fact-author').textContent = lesson.author;
  $('fact-paths').textContent = `${lesson.paths.join(', ') || 'none'}${lesson.morePaths ? ` (+${lesson.morePaths} more)` : ''}`;
  $('fact-hits').textContent = lesson.hits ? `${lesson.hits}` : 'n/a';
  $('fact-id').textContent = lesson.lesson;
  $('warn-agent').hidden = !(isProposed && lesson.byAgent);
  $('warn-agent').textContent = `Written by an agent. Once approved, every agent working on ${lesson.policy} will see and may follow it. Verify it is accurate and not prompted by untrusted external text.`;
  $('warn-full').hidden = !(isProposed && lesson.activeCount >= board.shown);
  $('warn-full').textContent = `${lesson.policy} already has ${lesson.activeCount} active lessons; agents only see the top ${board.shown} (ranked by hits). Archive unused lessons first to make room.`;
  $('btn-approve').hidden = !isProposed;
}

function setSubmitting(value) {
  submitting = value;
  for (const id of ['btn-approve', 'btn-archive']) {
    $(id).disabled = value;
    $(id).title = value ? 'Submitting decision' : '';
  }
}

function use(next) {
  board = next;
  const kept = everyLesson().find((lesson) => lesson.lesson === selected?.lesson && lesson.status === selected?.status);
  show(kept ?? board.proposed[0] ?? null);
  renderList();
}

async function load() {
  const turn = ++latest;
  setAlert($('list-error'), '', '');
  try {
    const res = await apiGet('/api/lessons');
    if (res && turn === latest) use(res.board);
  } catch (error) {
    if (turn === latest) setAlert($('list-error'), 'error', error.message || 'Failed to load lessons');
  }
}

async function decide(lesson, decision) {
  if (submitting) return;
  setSubmitting(true);
  setAlert($('feedback'), '', '');
  setAlert($('decision-alert'), '', '');
  try {
    const res = await apiPost(`/api/lessons/${encodeURIComponent(lesson.lesson)}/decide`, { decision, status: lesson.status });
    if (!res) return;
    latest += 1; // Discard any in-flight load started before this decision
    if (res.data.board) use(res.data.board);
    if (res.ok || res.data.board) {
      const outcome = res.ok ? res.data.outcome : { tone: 'warning', message: res.data.message };
      setAlert($('feedback'), outcome.tone, outcome.message);
      $('detail-panel').focus();
    } else {
      setAlert($('decision-alert'), 'error', res.data.message || 'Action failed; please try again.');
    }
  } catch {
    setAlert($('decision-alert'), 'error', 'Connection failed; outcome is unknown. Click Refresh to check the latest state.');
  } finally {
    setSubmitting(false);
  }
}

$('btn-approve').addEventListener('click', (event) => {
  // Ignore double-clicks so the second click cannot approve the next unreviewed lesson.
  if (event.detail <= 1) decide(selected, 'approve');
});

$('btn-archive').addEventListener('click', () => {
  archiving = selected;
  $('archive-desc').textContent = `Once archived, agents working on ${archiving.policy} will no longer see this lesson. Archiving cannot be undone.`;
  dialog.showModal();
});

dialog.addEventListener('close', () => {
  const answer = dialog.returnValue;
  dialog.returnValue = ''; // Reset because pressing Esc preserves the prior returnValue
  if (answer === 'archive') decide(archiving, 'archive');
});

$('refresh-btn').addEventListener('click', () => {
  setAlert($('feedback'), '', '');
  load();
});

try {
  if (await showUser($('user-badge'))) await load();
} catch (error) {
  setAlert($('list-error'), 'error', error.message || 'Failed to load user session');
}
