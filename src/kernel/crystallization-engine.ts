import type { CrystallizedAction } from './types.ts';

// ============================================================================
// StateKernel internal crystallized action routing engine (extracted from kernel.ts)
// Responsibilities: multilingual intent tokenization, antonym-verb hard veto
//                   (preventing add/remove or grant/revoke misrouting), and
//                   unique-top-score selection of 0-Token crystallized actions.
// ============================================================================

const INTENT_STOPWORDS = new Set([
  'the',
  'a',
  'an',
  'to',
  'of',
  'in',
  'on',
  'for',
  'by',
  'with',
  'from',
  'and',
  'or',
  'is',
  'are',
  'this',
  'that',
  'action',
  'auto',
  'token',
  '0',
]);

const ANTONYM_VERB_PAIRS: ReadonlyArray<[string, string]> = [
  ['add', 'remove'],
  ['add', 'delete'],
  ['create', 'delete'],
  ['create', 'remove'],
  ['insert', 'delete'],
  ['insert', 'remove'],
  ['grant', 'revoke'],
  ['allow', 'deny'],
  ['enable', 'disable'],
  ['lock', 'unlock'],
  ['open', 'close'],
  ['approve', 'reject'],
  ['attach', 'detach'],
  ['link', 'unlink'],
  ['start', 'stop'],
  ['push', 'pull'],
  ['increase', 'decrease'],
  ['\u65b0\u589e', '\u79fb\u9664'],
  ['\u65b0\u589e', '\u522a\u9664'],
  ['\u5efa\u7acb', '\u522a\u9664'],
  ['\u6388\u6b0a', '\u64a4\u92b7'],
  ['\u958b\u555f', '\u95dc\u9589'],
  ['\u555f\u7528', '\u505c\u7528'],
  ['\u5141\u8a31', '\u62d2\u7d55'],
];

export function extractGoalKeywords(goal: string): string[] {
  return goal
    .toLowerCase()
    .split(/[\s,.;:!?/\\|()[\]{}"'`]+/)
    .filter(Boolean);
}

/** Deterministic intent tokenizer (supports snake_case, camelCase, Latin words, and CJK 2-grams for safe multi-action routing). */
export function tokenizeIntentText(text: string): Set<string> {
  const tokens = new Set<string>();
  const spaced = text.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase();
  const latinParts = spaced.match(/[a-z0-9]+/g) ?? [];
  for (const part of latinParts) {
    if (part.length >= 2 && !INTENT_STOPWORDS.has(part)) {
      tokens.add(part);
    }
  }
  const cjkRuns = text.match(/[\u4e00-\u9fff]+/g) ?? [];
  for (const run of cjkRuns) {
    if (run.length === 1) {
      tokens.add(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.add(run.slice(i, i + 2));
      }
    }
  }
  return tokens;
}

export function hasAntonymVerbConflict(goalTokens: Set<string>, candTokens: Set<string>): boolean {
  for (const [a, b] of ANTONYM_VERB_PAIRS) {
    if (goalTokens.has(a) && candTokens.has(b) && !candTokens.has(a)) return true;
    if (goalTokens.has(b) && candTokens.has(a) && !candTokens.has(b)) return true;
  }
  return false;
}

/** Extract the true intent text of an action (stripping auto-crystallization boilerplate while keeping name and goal). */
export function extractActionIntentText(cand: CrystallizedAction): string {
  const goalMatch = /(?:\(Goal:\s*([^)]+)\)|\uff08\u76ee\u6a19\uff1a([^\uff09]+)\uff09)/.exec(
    cand.description,
  );
  if (goalMatch) {
    return `${cand.name} ${goalMatch[1] ?? goalMatch[2]}`;
  }
  const cleanedDesc = cand.description
    .replace(/Auto-crystallized 0-Token Action[^.]*\.?/gi, '')
    .replace(
      /\u81ea\u52d5\u89c0\u5bdf\u91cd\u8907\s*\d+\s*\u6b21\u4e26\u901a\u904e\u56de\u6b78\u9a57\u8b49\u56fa\u5316\u4e4b\s*0-Token\s*Action/g,
      '',
    );
  return `${cand.name} ${cleanedDesc}`;
}

/**
 * Under the `intent_and_param_keys` strategy, selects the unique strictly highest-scoring candidate
 * using deterministic token overlap plus antonym-verb hard veto:
 * - If goal and candidate contain conflicting antonym verbs (e.g. remove vs add, revoke vs grant), hard-veto.
 * - On ties or zero overlap, return undefined to safely fall back to the slow path.
 */
export function selectActionByIntent(
  goal: string,
  candidates: CrystallizedAction[],
): CrystallizedAction | undefined {
  const goalTokens = tokenizeIntentText(goal);
  if (goalTokens.size === 0 || candidates.length === 0) return undefined;

  let best: CrystallizedAction | undefined;
  let bestScore = 0;
  let tied = false;

  for (const cand of candidates) {
    const candTokens = tokenizeIntentText(extractActionIntentText(cand));
    if (hasAntonymVerbConflict(goalTokens, candTokens)) {
      continue;
    }
    let overlap = 0;
    for (const tok of goalTokens) {
      if (candTokens.has(tok)) overlap += 1;
    }
    if (overlap > bestScore) {
      bestScore = overlap;
      best = cand;
      tied = false;
    } else if (overlap > 0 && overlap === bestScore) {
      tied = true;
    }
  }

  return bestScore >= 1 && !tied ? best : undefined;
}
