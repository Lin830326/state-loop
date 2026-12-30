// State-Loop Approval Desk frontend. Always constructs DOM via textContent (never innerHTML).
import { apiGet, apiPost, clear, setAlert, showUser } from './common.js';

const DEFAULT_VISIBLE_DIFFS = 200;

const state = {
  user: null,
  items: [],
  selectedId: null,
  detail: null,
  showAllDiffs: false,
  submitting: false,
  detailSeq: 0,
};

const el = {
  userBadge: document.getElementById('user-badge'),
  refreshBtn: document.getElementById('refresh-btn'),
  queueCount: document.getElementById('queue-count'),
  queueError: document.getElementById('queue-error'),
  queueEmpty: document.getElementById('queue-empty'),
  queueList: document.getElementById('queue-list'),
  queueTruncated: document.getElementById('queue-truncated'),
  globalFeedback: document.getElementById('global-feedback'),
  detailPanel: document.getElementById('detail-panel'),
  detailPlaceholder: document.getElementById('detail-placeholder'),
  detailContent: document.getElementById('detail-content'),
  detailStageBadge: document.getElementById('detail-stage-badge'),
  detailTimeLeft: document.getElementById('detail-time-left'),
  detailStateText: document.getElementById('detail-state-text'),
  detailTitle: document.getElementById('detail-title'),
  factId: document.getElementById('fact-id'),
  factEntity: document.getElementById('fact-entity'),
  factRequester: document.getElementById('fact-requester'),
  factVersion: document.getElementById('fact-version'),
  detailSummaryBox: document.getElementById('detail-summary-box'),
  detailSummary: document.getElementById('detail-summary'),
  detailStaleAlert: document.getElementById('detail-stale-alert'),
  detailIssuesBox: document.getElementById('detail-issues-box'),
  detailIssues: document.getElementById('detail-issues'),
  diffTitle: document.getElementById('diff-title'),
  refBox: document.getElementById('ref-box'),
  refLocation: document.getElementById('ref-location'),
  refSha256: document.getElementById('ref-sha256'),
  diffList: document.getElementById('diff-list'),
  diffUnexpanded: document.getElementById('diff-unexpanded'),
  diffUnexpandedText: document.getElementById('diff-unexpanded-text'),
  expandAllBtn: document.getElementById('expand-all-btn'),
  detailConsequence: document.getElementById('detail-consequence'),
  detailStagesWrap: document.getElementById('detail-stages-wrap'),
  detailStages: document.getElementById('detail-stages'),
  detailNoApprovals: document.getElementById('detail-no-approvals'),
  detailApprovals: document.getElementById('detail-approvals'),
  decisionSection: document.getElementById('decision-section'),
  decisionAlert: document.getElementById('decision-alert'),
  decisionReason: document.getElementById('decision-reason'),
  btnApprove: document.getElementById('btn-approve'),
  btnReturn: document.getElementById('btn-return'),
  btnReject: document.getElementById('btn-reject'),
};

function renderQueue() {
  clear(el.queueList);
  el.queueCount.textContent = String(state.items.length);
  el.queueEmpty.hidden = state.items.length > 0;

  for (const item of state.items) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'queue-item';
    btn.dataset.changeId = item.change;
    btn.setAttribute('role', 'listitem');
    if (item.change === state.selectedId) {
      btn.setAttribute('aria-current', 'true');
    }

    const top = document.createElement('div');
    top.className = 'queue-item-top';

    const entity = document.createElement('span');
    entity.className = 'queue-entity';
    entity.textContent = item.entity;

    const time = document.createElement('span');
    time.className = 'queue-time';
    time.textContent = item.timeLeft;

    top.append(entity, time);
    btn.appendChild(top);

    const meta = document.createElement('span');
    meta.className = 'queue-meta';
    const stagePart = item.stageLabel ? ` · ${item.stageLabel}` : '';
    const undoPart = item.isUndo ? ' (undo)' : '';
    meta.textContent = `${item.requester}${undoPart}${stagePart}`;
    btn.appendChild(meta);

    if (item.summary) {
      const summary = document.createElement('span');
      summary.className = 'queue-summary';
      summary.textContent = item.summary;
      btn.appendChild(summary);
    }

    btn.addEventListener('click', () => selectChange(item.change, { moveFocus: true }));
    el.queueList.appendChild(btn);
  }
}

function renderDiffs(detail) {
  clear(el.diffList);
  el.diffTitle.textContent = detail.contentTitle;

  if (detail.externalRef) {
    el.refBox.hidden = false;
    el.refLocation.textContent = detail.externalRef.ref;
    el.refSha256.textContent = detail.externalRef.sha256;
    el.diffUnexpanded.hidden = true;
    return;
  }
  el.refBox.hidden = true;

  const total = detail.diffs.length;
  const shownCount = state.showAllDiffs ? total : Math.min(total, DEFAULT_VISIBLE_DIFFS);
  const hiddenCount = total - shownCount;

  for (let i = 0; i < shownCount; i += 1) {
    const item = detail.diffs[i];
    const row = document.createElement('div');
    row.className = 'diff-row';
    row.setAttribute('role', 'listitem');

    const path = document.createElement('div');
    path.className = 'diff-path';
    path.textContent = item.path;
    row.appendChild(path);

    const values = document.createElement('div');
    if (item.kind === 'plain') {
      values.className = 'diff-values single';
      const val = document.createElement('div');
      val.className = 'diff-val';
      val.textContent = item.after;
      values.appendChild(val);
    } else {
      values.className = 'diff-values';
      const oldVal = document.createElement('div');
      oldVal.className = 'diff-val diff-val-old';
      oldVal.textContent = item.before;

      const arrow = document.createElement('div');
      arrow.className = 'diff-arrow';
      arrow.setAttribute('aria-hidden', 'true');
      arrow.textContent = '→';

      const newVal = document.createElement('div');
      newVal.className = 'diff-val diff-val-new';
      newVal.textContent = item.after;

      values.append(oldVal, arrow, newVal);
    }
    row.appendChild(values);
    el.diffList.appendChild(row);
  }

  if (hiddenCount > 0) {
    el.diffUnexpandedText.textContent = `${hiddenCount} more change(s) not yet expanded. Click "Show all changes" to review everything before deciding.`;
    el.diffUnexpanded.hidden = false;
  } else {
    el.diffUnexpanded.hidden = true;
  }
}

function updateDecisionButtons() {
  const detail = state.detail;
  const hasHiddenDiffs = Boolean(detail && !detail.externalRef && !state.showAllDiffs && detail.diffs.length > DEFAULT_VISIBLE_DIFFS);
  const isPending = Boolean(detail && detail.state === 'pending');

  const disabledCommon = state.submitting || !isPending;
  el.btnApprove.disabled = disabledCommon || hasHiddenDiffs;
  el.btnReturn.disabled = disabledCommon;
  el.btnReject.disabled = disabledCommon;

  if (state.submitting) {
    el.btnApprove.title = 'Submitting decision';
    el.btnReturn.title = 'Submitting decision';
    el.btnReject.title = 'Submitting decision';
  } else if (!isPending) {
    const reason = 'This change is no longer pending approval';
    el.btnApprove.title = reason;
    el.btnReturn.title = reason;
    el.btnReject.title = reason;
  } else if (hasHiddenDiffs) {
    el.btnApprove.title = 'Expand all changes before approving';
    el.btnReturn.title = '';
    el.btnReject.title = '';
  } else {
    el.btnApprove.title = '';
    el.btnReturn.title = '';
    el.btnReject.title = '';
  }
}

function renderDetail() {
  const detail = state.detail;
  if (!detail) {
    el.detailPlaceholder.hidden = false;
    el.detailContent.hidden = true;
    return;
  }
  el.detailPlaceholder.hidden = true;
  el.detailContent.hidden = false;

  if (detail.stageLabel) {
    el.detailStageBadge.textContent = `Stage: ${detail.stageLabel}`;
    el.detailStageBadge.hidden = false;
  } else {
    el.detailStageBadge.hidden = true;
  }
  el.detailTimeLeft.textContent = detail.timeLeft;
  el.detailStateText.textContent = `State: ${detail.state}`;
  el.detailTitle.textContent = detail.headline;
  el.factId.textContent = detail.change;
  el.factEntity.textContent = detail.entity;
  el.factRequester.textContent = detail.requester;
  el.factVersion.textContent = detail.currentVersion !== null
    ? `Base v${detail.baseVersion} (current v${detail.currentVersion})`
    : `External version ${detail.baseVersion}`;

  if (detail.summary) {
    el.detailSummary.textContent = detail.summary;
    el.detailSummaryBox.hidden = false;
  } else {
    el.detailSummaryBox.hidden = true;
  }

  setAlert(el.detailStaleAlert, 'warning', detail.staleWarning || '');

  clear(el.detailIssues);
  if (detail.issues.length > 0) {
    for (const issue of detail.issues) {
      const li = document.createElement('li');
      li.className = `issue-item${issue.severity === 'error' ? ' issue-error' : ''}`;
      const pathPart = issue.path ? ` (${issue.path})` : '';
      li.textContent = `[${issue.check}] ${issue.message}${pathPart}`;
      el.detailIssues.appendChild(li);
    }
    el.detailIssuesBox.hidden = false;
  } else {
    el.detailIssuesBox.hidden = true;
  }

  renderDiffs(detail);

  el.detailConsequence.textContent = detail.consequence;

  clear(el.detailStages);
  if (Array.isArray(detail.stages) && detail.stages.length > 0) {
    for (const stage of detail.stages) {
      const li = document.createElement('li');
      li.className = 'stage-item';
      const title = stage.name ? `"${stage.name}"` : 'Required approval';
      const who = [...stage.people, ...stage.roles.map((r) => `role ${r}`)].join(', ');
      li.textContent = `${title}: ${stage.given} / ${stage.count} approved${who ? ` (${who})` : ''}`;
      el.detailStages.appendChild(li);
    }
    el.detailStagesWrap.hidden = false;
  } else {
    el.detailStagesWrap.hidden = true;
  }

  clear(el.detailApprovals);
  if (detail.approvals.length > 0) {
    for (const app of detail.approvals) {
      const li = document.createElement('li');
      li.className = 'approval-item';
      const stagePart = app.stage ? ` (${app.stage})` : '';
      li.textContent = `${app.by}${stagePart}`;
      el.detailApprovals.appendChild(li);
    }
    el.detailNoApprovals.hidden = true;
    el.detailApprovals.hidden = false;
  } else {
    el.detailNoApprovals.hidden = false;
    el.detailApprovals.hidden = true;
  }

  updateDecisionButtons();
}

async function selectChange(changeId, { moveFocus = false, reload = false } = {}) {
  const isOpen = state.detail?.change === changeId && state.selectedId === changeId;
  // Avoid redundant fetches when clicking the already-open item unless Refresh was requested.
  if (isOpen && !reload) {
    if (moveFocus) el.detailPanel.focus({ preventScroll: true });
    return;
  }
  const seq = ++state.detailSeq;
  const seenDigest = isOpen ? state.detail.digest : null;
  state.selectedId = changeId;
  setAlert(el.decisionAlert, '', '');
  if (!isOpen) {
    state.showAllDiffs = false;
    el.decisionReason.value = '';
  }
  renderQueue();
  try {
    const res = await apiGet(`/api/changes/${encodeURIComponent(changeId)}`);
    if (!res || seq !== state.detailSeq) return;
    state.detail = res.detail;
    if (isOpen && res.detail.digest !== seenDigest) {
      state.showAllDiffs = false;
      setAlert(el.decisionAlert, 'warning', 'This change was updated just now. Please review the new content before deciding.');
    }
    renderDetail();
    if (moveFocus) {
      el.detailPanel.focus({ preventScroll: true });
    }
  } catch (error) {
    if (seq !== state.detailSeq) return;
    setAlert(el.globalFeedback, 'error', error.message || 'Failed to load change details');
  }
}

async function loadPending({ keepSelection = true } = {}) {
  setAlert(el.queueError, '', '');
  try {
    const res = await apiGet('/api/pending');
    if (!res) return;
    state.items = res.items;
    el.queueTruncated.hidden = !res.truncated;

    const stillInList = keepSelection && state.selectedId && state.items.some((i) => i.change === state.selectedId);
    if (!stillInList) {
      state.selectedId = state.items[0]?.change ?? null;
    }
    renderQueue();
    if (state.selectedId) {
      await selectChange(state.selectedId, { reload: true });
    } else {
      state.detail = null;
      renderDetail();
    }
  } catch (error) {
    setAlert(el.queueError, 'error', error.message || 'Failed to load pending queue');
  }
}

async function submitDecision(decision) {
  if (!state.detail || state.submitting) return;
  const reason = el.decisionReason.value.trim();
  if ((decision === 'return' || decision === 'reject') && !reason) {
    setAlert(el.decisionAlert, 'error', 'A reason is required to return or reject a change.');
    el.decisionReason.focus();
    return;
  }

  state.submitting = true;
  setAlert(el.decisionAlert, '', '');
  updateDecisionButtons();

  try {
    // Always submit the exact digest shown on screen; never re-fetch before deciding.
    const res = await apiPost(`/api/changes/${encodeURIComponent(state.detail.change)}/decide`, {
      decision,
      digest: state.detail.digest,
      ...(reason ? { reason } : {}),
    });
    if (!res) return;

    if (res.ok) {
      const outcome = res.data.outcome;
      const tone = outcome.tone === 'neutral' ? 'info' : outcome.tone;
      el.decisionReason.value = '';
      await loadPending({ keepSelection: false });
      state.submitting = false;
      updateDecisionButtons();
      setAlert(el.globalFeedback, tone, `${outcome.headline}: ${outcome.message}`);
      return;
    }

    // On conflict (409), display the refreshed content for human review without auto-retrying.
    const msg = res.data?.message || 'Action failed; please try again.';
    setAlert(el.decisionAlert, 'error', msg);
    if (res.data?.refreshed) {
      state.detail = res.data.refreshed;
      state.showAllDiffs = false;
      renderDetail();
    }
  } catch {
    setAlert(el.decisionAlert, 'error', 'Connection failed; outcome is unknown. Click Refresh to check the latest state.');
  } finally {
    state.submitting = false;
    updateDecisionButtons();
  }
}

async function init() {
  try {
    state.user = await showUser(el.userBadge);
    if (!state.user) return;
    await loadPending({ keepSelection: false });
  } catch (error) {
    setAlert(el.globalFeedback, 'error', error.message || 'Initialization failed');
  }
}

el.refreshBtn.addEventListener('click', () => {
  setAlert(el.globalFeedback, '', '');
  loadPending({ keepSelection: true });
});

el.expandAllBtn.addEventListener('click', () => {
  state.showAllDiffs = true;
  if (state.detail) {
    renderDiffs(state.detail);
    updateDecisionButtons();
  }
});

el.btnApprove.addEventListener('click', (event) => {
  // Ignore double-clicks so the second click cannot approve the next unreviewed item.
  if (event.detail <= 1) submitDecision('approve');
});
el.btnReturn.addEventListener('click', () => submitDecision('return'));
el.btnReject.addEventListener('click', () => submitDecision('reject'));

init();
