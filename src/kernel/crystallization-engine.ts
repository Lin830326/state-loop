import type { CrystallizedAction } from './types.ts';

// ============================================================================
// StateKernel 內部結晶動作路由引擎（自 kernel.ts 拆出之高內聚模組）
// 職責：中英目標意圖分詞、反義動詞硬否決（防 add/remove、grant/revoke 誤路由）
//       與 0-Token 結晶動作唯一最高分挑選。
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
  ['新增', '移除'],
  ['新增', '刪除'],
  ['建立', '刪除'],
  ['授權', '撤銷'],
  ['開啟', '關閉'],
  ['啟用', '停用'],
  ['允許', '拒絕'],
];

export function extractGoalKeywords(goal: string): string[] {
  return goal
    .toLowerCase()
    .split(/[\s,.;:!?/\\|()[\]{}"'`]+/)
    .filter(Boolean);
}

/** 確定性中英意圖分詞（支援 snake_case / camelCase / 英文詞與中文 2-gram，供多動作同參數鍵安全路由） */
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

/** 萃取 Action 的真實意圖文字（排除自動結晶樣板詞，保留名稱與目標記錄） */
export function extractActionIntentText(cand: CrystallizedAction): string {
  const goalMatch = /（目標：([^）]+)）/.exec(cand.description);
  if (goalMatch) {
    return `${cand.name} ${goalMatch[1]}`;
  }
  const cleanedDesc = cand.description.replace(
    /自動觀察重複\s*\d+\s*次並通過回歸驗證固化之\s*0-Token\s*Action/g,
    '',
  );
  return `${cand.name} ${cleanedDesc}`;
}

/**
 * 當啟用 `intent_and_param_keys` 策略時，以確定性詞元重疊＋反義動詞硬否決選出「唯一嚴格最高分」的候選；
 * - 若 goal 與候選存在相反動詞（如 remove vs add、revoke vs grant），直接硬否決（絕不誤觸反動作！）
 * - 若平手或無重疊（0 分），回傳 undefined 安全退回慢路徑，絕不張冠李戴。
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
