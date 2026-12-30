// Formats changes into structured, spoof-resistant views for human approvers.
// Character escaping (`visible`) and diffing (`compareContent`) mirror `engine/src/present.rs`.

/** Default cap on expanded diff rows; remaining rows can be expanded on demand with an explicit notice. */
export const DEFAULT_VISIBLE_DIFFS = 200;

/**
 * Total byte budget for expanded diff paths; falls back to whole-subtree diff if exceeded to prevent memory blowup.
 */
const PLACE_BYTES = 1024 * 1024;

/**
 * Escapes control, invisible, and bidi-override characters as `\u{...}` (matching `engine/src/present.rs`).
 */
export function visible(text) {
  let out = '';
  for (const ch of String(text ?? '')) {
    const cp = ch.codePointAt(0);
    const isControl = cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f);
    const isHidden =
      isControl ||
      cp === 0xad ||
      cp === 0x34f ||
      cp === 0x61c ||
      cp === 0x115f ||
      cp === 0x1160 ||
      cp === 0x17b4 ||
      cp === 0x17b5 ||
      (cp >= 0x180b && cp <= 0x180f) ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x2028 && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x206f) ||
      cp === 0x2800 ||
      cp === 0x3164 ||
      (cp >= 0xfe00 && cp <= 0xfe0f) ||
      cp === 0xfeff ||
      cp === 0xffa0 ||
      (cp >= 0xfff0 && cp <= 0xfffb) ||
      (cp >= 0x1bca0 && cp <= 0x1bca3) ||
      (cp >= 0x1d173 && cp <= 0x1d17a) ||
      (cp >= 0xe0000 && cp <= 0xe0fff);
    out += isHidden ? `\\u{${cp.toString(16)}}` : ch;
  }
  return out;
}

const RIGHT_TO_LEFT = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefe\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;

/**
 * Wraps RTL text in Unicode FSI/PDI isolates so surrounding numbers and punctuation cannot be visually reordered.
 */
function isolate(text) {
  return RIGHT_TO_LEFT.test(text) ? `\u2068${text}\u2069` : text;
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isMarked(value) {
  return isObject(value) && Object.hasOwn(value, '$untrusted');
}

function sameValue(a, b) {
  if (a === b) return true;
  if (typeof a === 'number' && typeof b === 'number') return a === b;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => sameValue(item, b[i]));
  }
  if (isObject(a) && isObject(b)) {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) return false;
    return aKeys.every((k) => Object.hasOwn(b, k) && sameValue(a[k], b[k]));
  }
  return false;
}

function quoteUnless(name, allowedPattern) {
  if (name.length > 0 && allowedPattern.test(name)) return name;
  return JSON.stringify(name);
}

function segment(name) {
  return isolate(visible(quoteUnless(name, /^[\p{L}\p{N}_-]+$/u)));
}

export function formatEntity(entity) {
  return visible(quoteUnless(String(entity ?? ''), /^[\p{L}\p{N}_\-/.:@#]+$/u)).replace(/[^/.:@#]+/g, isolate);
}

function jsonText(value) {
  return visible(JSON.stringify(value)).replace(/"(?:[^"\\]|\\.)*"/g, isolate);
}

function listFields(value, out) {
  if (isObject(value) && Object.keys(value).length > 0 && !isMarked(value)) {
    for (const [k, v] of Object.entries(value)) {
      out.push({ path: segment(k), kind: 'plain', before: null, after: jsonText(v) });
    }
    return;
  }
  out.push({ path: '(entire content)', kind: 'plain', before: null, after: jsonText(value) });
}

function partsOf(before, after) {
  if (Array.isArray(before) && Array.isArray(after)) {
    return Array.from({ length: Math.max(before.length, after.length) }, (_, i) => [String(i), i < before.length, before[i], i < after.length, after[i]]);
  }
  if (!isObject(before) || !isObject(after) || isMarked(before) || isMarked(after)) return null;
  return [
    ...Object.entries(before).map(([k, v]) => [segment(k), true, v, Object.hasOwn(after, k), after[k]]),
    ...Object.entries(after).filter(([k]) => !Object.hasOwn(before, k)).map(([k, v]) => [segment(k), false, undefined, true, v]),
  ];
}

function compareNodes(at, hasBefore, before, hasAfter, after, room, out) {
  if (hasBefore && hasAfter) {
    if (sameValue(before, after)) return;
    const parts = partsOf(before, after)?.filter(([, hasOld, old, hasNew, now]) => !(hasOld && hasNew && sameValue(old, now)));
    const size = parts?.reduce((sum, [name]) => sum + Buffer.byteLength(at) + 1 + Buffer.byteLength(name), 0);
    if (size <= room.left) {
      room.left -= size;
      for (const [name, ...sides] of parts) compareNodes(at ? `${at}.${name}` : name, ...sides, room, out);
      return;
    }
  }

  out.push({
    path: at || '(entire content)',
    kind: !hasBefore ? 'added' : !hasAfter ? 'removed' : 'changed',
    before: hasBefore ? jsonText(before) : '(none)',
    after: hasAfter ? jsonText(after) : '(removed)',
  });
}

/**
 * Compares before and after content (`hasBefore === false` indicates an external system with unknown current state).
 */
export function compareContent(hasBefore, before, after) {
  const diffs = [];
  if (!hasBefore) {
    listFields(after, diffs);
    return { title: 'Data lives in an external system (current state unknown). Proposed content:', diffs };
  }
  if (before === null && after !== null) {
    listFields(after, diffs);
    return { title: 'Currently empty. Content to create:', diffs };
  }
  if (before !== null && after === null) {
    listFields(before, diffs);
    return { title: 'Will clear all content. Current content:', diffs };
  }
  compareNodes('', true, before, true, after, { left: PLACE_BYTES }, diffs);
  return {
    title: diffs.length === 0 ? 'Content is identical to current state.' : 'Proposed changes:',
    diffs,
  };
}

export function timeLeft(change, now = Date.now()) {
  if (typeof change.expiresAt !== 'number') return 'No expiration';
  const minutes = Math.floor(Math.max(0, change.expiresAt - now) / 60_000);
  if (minutes === 0) return '< 1 min left';
  if (minutes < 120) return `${minutes} min left`;
  if (minutes < 2880) return `${Math.floor(minutes / 60)} hr left`;
  return `${Math.floor(minutes / 1440)} d left`;
}

export function stageAfter(change, more = 0) {
  const stages = Array.isArray(change.approvalStages) ? change.approvalStages : [];
  if (stages.length === 0) return null;
  let left = (change.approvals?.length ?? 0) + more;
  const stage = stages.find((s) => {
    left -= s.count ?? 0;
    return left < 0;
  });
  if (!stage) return null;
  if (stage.name) return `"${visible(stage.name)}"`;
  const who = [
    ...(stage.people ?? []).map((p) => visible(p)),
    ...(stage.roles ?? []).map((r) => `role ${visible(r)}`),
  ];
  return who.length === 0 ? 'anyone' : `assigned approver (${who.join(', ')})`;
}

export function requestHeadline(change) {
  const requester = visible(change.requester);
  const entity = formatEntity(change.entity);
  if (!change.undoOf) return `${requester} wants to modify ${entity}`;
  const target = Number(change.restoresVersion);
  const base = Number(change.baseVersion);
  if (Number.isInteger(target) && Number.isInteger(base) && base - target > 1) {
    return `${requester} wants to restore ${entity} to version ${target}, reverting versions ${target + 1}-${base}`;
  }
  return `${requester} wants to undo change ${visible(change.undoOf)} on ${entity}`;
}

function buildConsequence(change, isEngineManaged, isStaleVersion, now) {
  const given = change.approvals ?? [];
  const remaining = Math.max(0, (change.approvalsRequired ?? 1) - given.length);
  const currentStage = stageAfter(change, 0);
  const nextStage = stageAfter(change, 1);
  let nextText;
  if (isStaleVersion) {
    nextText = 'The underlying version has changed; approving will mark this change stale without writing, and it must be resubmitted.';
  } else if (remaining >= 2) {
    const following = nextStage && nextStage !== currentStage ? `, followed by ${nextStage}` : '';
    nextText = `After your approval, ${remaining - 1} more approval(s) will be required${following}.`;
  } else if (isEngineManaged) {
    nextText = 'Your approval will apply and commit this change immediately.';
  } else {
    nextText = 'Your approval will dispatch this change to the external worker.';
  }
  const stagePrefix = currentStage ? `Current stage: ${currentStage}. ` : '';
  return `${stagePrefix}${nextText} Deadline: ${timeLeft(change, now)}.`;
}

export function buildListItem(change, now = Date.now()) {
  const stage = stageAfter(change, 0);
  return {
    change: change.change,
    entity: formatEntity(change.entity),
    requester: visible(change.requester),
    summary: visible(change.summary || ''),
    stage: stage ? stage.replace(/^"|"$/g, '') : null,
    stageLabel: stage,
    timeLeft: timeLeft(change, now),
    expiresAt: change.expiresAt ?? null,
    approvalsGiven: change.approvals?.length ?? 0,
    approvalsRequired: change.approvalsRequired ?? 1,
    isUndo: Boolean(change.undoOf),
    createdAt: change.createdAt,
  };
}

/**
 * Builds the full detail view across all four content-source modes, including stale warnings, issues, and consequences.
 */
export function buildDetailView({ change, waitingFor = [], currentState, undoneOriginal = null, now = Date.now() }) {
  const isEngineManaged = currentState?.version !== null && currentState?.version !== undefined;
  const currentVersion = isEngineManaged ? String(currentState.version) : null;
  const staleWarning =
    isEngineManaged && currentVersion !== change.baseVersion
      ? `Warning: this change was proposed against version ${visible(change.baseVersion)}, but current version is ${visible(currentVersion)}. Approving will not write; it must be resubmitted.`
      : null;

  let sourceKind;
  let contentTitle;
  let diffs = [];
  let externalRef = null;
  let contentComplete = true;

  const isExternalUndo = Boolean(change.undoOf) && !isEngineManaged;
  const targetAfter = isExternalUndo ? undoneOriginal?.after : change.after;

  if (targetAfter && Object.hasOwn(targetAfter, 'ref')) {
    sourceKind = 'external-ref';
    contentTitle = isExternalUndo
      ? 'Original change payload is stored externally and cannot be diffed inline:'
      : 'Payload is stored externally and cannot be diffed inline:';
    externalRef = {
      ref: visible(targetAfter.ref),
      sha256: visible(targetAfter.sha256),
    };
    contentComplete = false;
  } else if (isExternalUndo) {
    sourceKind = 'external-undo';
    const receipt = change.after?.inline?.receipt;
    const receiptText = receipt !== undefined ? jsonText(receipt) : '(none)';
    if (undoneOriginal && Object.hasOwn(undoneOriginal.after ?? {}, 'inline')) {
      const hasOrigBefore = undoneOriginal.before !== null && undoneOriginal.before !== undefined;
      const compared = compareContent(hasOrigBefore, hasOrigBefore ? undoneOriginal.before.content : undefined, undoneOriginal.after.inline);
      contentTitle = hasOrigBefore
        ? `Will undo change ${visible(change.undoOf)} (receipt ${receiptText}). Modifications made by that change:`
        : `Will undo change ${visible(change.undoOf)} (receipt ${receiptText}). Content written by that change (prior state unknown):`;
      diffs = compared.diffs;
    } else {
      contentTitle = `Will undo external change ${visible(change.undoOf)} (receipt ${receiptText}), but the original change content could not be loaded.`;
      contentComplete = false;
    }
  } else if (isEngineManaged) {
    sourceKind = 'engine';
    const compared = compareContent(true, currentState.content, change.after.inline);
    contentTitle = compared.title;
    diffs = compared.diffs;
  } else {
    sourceKind = 'external';
    const hasBefore = change.before !== null && change.before !== undefined;
    const compared = compareContent(hasBefore, hasBefore ? change.before.content : undefined, change.after.inline);
    contentTitle = compared.title;
    diffs = compared.diffs;
  }

  const issues = (change.issues ?? []).map((item) => ({
    check: visible(item.check ?? ''),
    severity: item.severity === 'error' ? 'error' : 'warning',
    message: isolate(visible(item.message ?? '')),
    path: item.path ? isolate(visible(item.path)) : '',
  }));

  const approvals = (change.approvals ?? []).map((item) => ({
    by: visible(item.by),
    at: item.at,
    stage: item.stage ? visible(item.stage) : null,
  }));

  const stages = Array.isArray(change.approvalStages)
    ? change.approvalStages.map((s) => ({
        name: s.name ? visible(s.name) : null,
        count: s.count,
        given: s.given,
        people: (s.people ?? []).map((p) => visible(p)),
        roles: (s.roles ?? []).map((r) => visible(r)),
      }))
    : null;

  return {
    change: change.change,
    state: change.state,
    digest: change.digest,
    entity: formatEntity(change.entity),
    policy: visible(change.policy),
    requester: visible(change.requester),
    summary: visible(change.summary || ''),
    baseVersion: visible(change.baseVersion),
    currentVersion: currentVersion !== null ? visible(currentVersion) : null,
    revisions: change.revisions ?? 0,
    isEngineManaged,
    isUndo: Boolean(change.undoOf),
    undoOf: change.undoOf ? visible(change.undoOf) : null,
    restoresVersion: change.restoresVersion !== null && change.restoresVersion !== undefined ? visible(String(change.restoresVersion)) : null,
    headline: requestHeadline(change),
    sourceKind,
    contentTitle,
    diffs,
    externalRef,
    contentComplete,
    issues,
    staleWarning,
    approvals,
    approvalsRequired: change.approvalsRequired ?? 0,
    stages,
    stageLabel: stageAfter(change, 0),
    timeLeft: timeLeft(change, now),
    expiresAt: change.expiresAt ?? null,
    consequence: buildConsequence(change, isEngineManaged, Boolean(staleWarning), now),
    waitingFor,
  };
}

/** Describes the post-decision outcome accurately so stale/voided states are never reported as committed. */
export function describeOutcome(result, decision) {
  const change = result.change;
  const waitingFor = result.waitingFor ?? [];
  const entity = formatEntity(change.entity);
  switch (change.state) {
    case 'done':
      return {
        tone: 'success',
        applied: true,
        headline: 'Approved and committed',
        message: `${entity} is now at version ${visible(change.newVersion)}.`,
      };
    case 'approved':
      return {
        tone: 'info',
        applied: true,
        headline: 'Approved; awaiting external execution',
        message: `${entity} has been approved and queued for the external worker.`,
      };
    case 'pending': {
      const approvalWait = waitingFor.find((w) => w.kind === 'approval');
      const remaining = approvalWait?.remaining ?? Math.max(1, (change.approvalsRequired ?? 1) - (change.approvals?.length ?? 0));
      const stage = stageAfter(change, 0);
      return {
        tone: 'info',
        applied: true,
        headline: 'Approval recorded; further approval required',
        message: `${remaining} more approval(s) needed${stage ? ` (current stage: ${stage})` : ''}.`,
      };
    }
    case 'stale':
      return {
        tone: 'warning',
        applied: false,
        headline: 'Not applied (underlying data changed)',
        message: `${entity} was updated to a newer version before your approval. Nothing was written; the requester must resubmit.`,
      };
    case 'voided':
      return {
        tone: 'warning',
        applied: false,
        headline: 'Not applied (change voided)',
        message: `The change on ${entity} has been voided; nothing was written.`,
      };
    case 'draft':
      return {
        tone: 'neutral',
        applied: true,
        headline: decision === 'return' ? 'Returned for revision' : 'Moved back to draft',
        message: `${entity} was returned to the requester for revision and re-validation.`,
      };
    case 'rejected':
      return {
        tone: 'neutral',
        applied: true,
        headline: 'Rejected',
        message: `The change on ${entity} was rejected and will not be executed.`,
      };
    default:
      return {
        tone: 'neutral',
        applied: false,
        headline: `State: ${visible(change.state)}`,
        message: `Current change state is ${visible(change.state)}.`,
      };
  }
}
