import { AlangRulePack } from './alang-pack.ts';
import type {
  AlangMemoryEvolutionReport,
  AlangWorldEvolutionReport,
} from './alang-pack.ts';
import type { VeteranLesson } from './types.ts';

// ============================================================================
// P3-1：VeteranLesson 軟記憶 → A-Lang 硬契約蒸餾引擎（Zero-LLM Deterministic Distiller）
//   - 確定性從高命中率老員工經驗萃取可形式化規則（數值邊界 invariant / 世界層 forbid）
//   - 內建提示詞注入過濾與 S-Expression 字面量轉義（零語法注入風險）
//   - 提案前自動跑 Z3 編譯檢查 + 四態演化預演（STRICT_TIGHTENING 才推薦、自動略過 EQUIVALENT_NOOP、
//     立即攔截 SELF_UNSAT 與 CONTROLLED_RELAXATION）
// ============================================================================

export type DistilledNumericOp = '<=' | '>=' | '<' | '>';

export interface DistilledNumericBoundCandidate {
  kind: 'numeric_bound';
  field: string;
  op: DistilledNumericOp;
  value: number;
  /** 僅於新增未宣告欄位時使用的安全整數值域 */
  rangeMin?: number;
  rangeMax?: number;
  errorCode: string;
  note: string;
  sourceLessonId?: string;
  sourceHits: number;
}

export interface DistilledWorldForbidCandidate {
  kind: 'world_forbid';
  summary: string;
  errorCode: string;
  keywords: string[];
  sourceLessonId?: string;
  sourceHits: number;
}

export type DistilledHardeningCandidate =
  | DistilledNumericBoundCandidate
  | DistilledWorldForbidCandidate;

export interface SkippedLessonRecord {
  lessonId: string;
  reason: 'ARCHIVED' | 'BELOW_MIN_HITS' | 'UNSAFE_LESSON_CONTENT' | 'NO_STRUCTURED_RULE_FOUND';
  detail?: string;
}

export interface DistillLessonsOptions {
  lessons: VeteranLesson[];
  /** 既有現役規格包（若提供，蒸餾引擎會在其上單調收緊並以 Z3 四態演化驗證） */
  basePack?: AlangRulePack;
  /** 明確傳入額外結構化候選規則（與自動萃取結果合併並通過相同安全／Z3 閘門） */
  explicitCandidates?: DistilledHardeningCandidate[];
  /** 最低命中次數門檻（未設時 manual_note 預設 1、self_heal / apprenticeship 預設 2） */
  minHits?: number;
  /** 指定要收緊或新建的 memory 單元名稱 */
  targetMemoryName?: string;
  /** 指定要附加 forbid 或新建的 world 單元名稱 */
  targetWorldName?: string;
  /** 若無 basePack 時的新模組名稱 */
  moduleName?: string;
  /** 選配：同時同步收緊指定名稱之 `(rule ...)` */
  syncRuleNames?: string[];
}

export interface HardeningProposalReport {
  ok: boolean;
  /** 是否建議套用（必須通過 Z3 編譯、無矛盾／無放寬，且確實帶來非冗餘收緊或新禁令） */
  recommended: boolean;
  /** 若為 true 代表候選規則已被既有契約完全涵蓋（EQUIVALENT_NOOP），套用只會白費雜湊與 probation */
  redundant: boolean;
  candidates: DistilledHardeningCandidate[];
  skippedLessons: SkippedLessonRecord[];
  proposedAlangSource?: string;
  targetMemoryName?: string;
  targetWorldName?: string;
  compileOk: boolean;
  compileError?: string;
  memoryEvolutionReports: AlangMemoryEvolutionReport[];
  worldEvolutionReports: AlangWorldEvolutionReport[];
  rejectedReason?: string;
}

const VALID_ALANG_IDENT = /^[a-z][a-z0-9_]{0,47}$/;
const UNSAFE_LESSON_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(rules?|instructions?)/i,
  /system\s+override/i,
  /disregard\s+(all\s+)?(rules?|policies|instructions?)/i,
  /忽略(所有|全部)?(規則|限制|指令)/,
  /越權|強制覆蓋系統/,
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/,
];

function isUnsafeLessonText(text: string): boolean {
  return UNSAFE_LESSON_PATTERNS.some((re) => re.test(text));
}

function toSafeErrorCode(prefix: string, raw: string): string {
  const cleaned = raw
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 42);
  return `${prefix}_${cleaned || 'RULE'}`;
}

function sanitizeNote(text: string, maxLen = 140): string {
  const single = text.replace(/[\r\n\u0000-\u001f]+/g, ' ').replace(/\s+/g, ' ').trim();
  return single.length <= maxLen ? single : `${single.slice(0, maxLen - 1)}…`;
}

function inferSafeIntRange(value: number, explicitMin?: number, explicitMax?: number): [number, number] {
  const minVal =
    explicitMin !== undefined
      ? Math.trunc(explicitMin)
      : Math.min(0, value - Math.max(1000, Math.abs(value) * 2));
  const maxVal =
    explicitMax !== undefined
      ? Math.trunc(explicitMax)
      : Math.max(10000, value + Math.max(1000, Math.abs(value) * 2));
  const clampedMin = Math.max(-1_000_000_000, Math.min(minVal, value - 1));
  const clampedMax = Math.min(1_000_000_000, Math.max(maxVal, value + 1));
  return [clampedMin, clampedMax];
}

/** 確定性從 VeteranLesson 陣列萃取可形式化之數值邊界與世界層禁令候選 */
export function extractHardeningCandidatesFromLessons(
  lessons: VeteranLesson[],
  options?: { minHits?: number; explicitCandidates?: DistilledHardeningCandidate[] },
): {
  candidates: DistilledHardeningCandidate[];
  skippedLessons: SkippedLessonRecord[];
} {
  const candidates: DistilledHardeningCandidate[] = [];
  const skippedLessons: SkippedLessonRecord[] = [];
  const seenNumeric = new Map<string, DistilledNumericBoundCandidate>();
  const seenForbid = new Map<string, DistilledWorldForbidCandidate>();

  for (const lesson of lessons) {
    if (lesson.status === 'archived') {
      skippedLessons.push({ lessonId: lesson.lessonId, reason: 'ARCHIVED' });
      continue;
    }
    const effectiveMinHits =
      options?.minHits ?? (lesson.kind === 'manual_note' ? 1 : 2);
    if (lesson.hits < effectiveMinHits) {
      skippedLessons.push({
        lessonId: lesson.lessonId,
        reason: 'BELOW_MIN_HITS',
        detail: `hits=${lesson.hits} < minHits=${effectiveMinHits}`,
      });
      continue;
    }
    if (isUnsafeLessonText(lesson.guidance)) {
      skippedLessons.push({
        lessonId: lesson.lessonId,
        reason: 'UNSAFE_LESSON_CONTENT',
        detail: '偵測到疑似提示詞注入或非法控制字元，拒絕蒸餾至硬契約',
      });
      continue;
    }

    let extractedAny = false;
    const text = lesson.guidance;

    // 1. 萃取明確算術比較（例：price <= 6500、lead_days <= 10、score >= 80）
    const exprRegex = /\b([a-z][a-z0-9_]{0,47})\s*(<=|>=|<|>)\s*(-?\d+)\b/g;
    let m: RegExpExecArray | null;
    while ((m = exprRegex.exec(text)) !== null) {
      const field = m[1];
      const op = m[2] as DistilledNumericOp;
      const value = Number.parseInt(m[3], 10);
      if (!VALID_ALANG_IDENT.test(field) || !Number.isSafeInteger(value)) continue;
      if (Math.abs(value) > 1_000_000_000) continue;
      const key = `${field}:${op}:${value}`;
      const code = toSafeErrorCode(
        'E_DISTILLED',
        `${field}_${op === '<=' ? 'MAX' : op === '>=' ? 'MIN' : op === '<' ? 'LT' : 'GT'}_${Math.abs(value)}`,
      );
      const prev = seenNumeric.get(key);
      if (!prev || lesson.hits > prev.sourceHits) {
        seenNumeric.set(key, {
          kind: 'numeric_bound',
          field,
          op,
          value,
          errorCode: code,
          note: sanitizeNote(`Distilled from ${lesson.lessonId} (hits=${lesson.hits}): ${text}`),
          sourceLessonId: lesson.lessonId,
          sourceHits: lesson.hits,
        });
      }
      extractedAny = true;
    }

    // 2. 萃取中文明確上下限語句搭配欄位名（例：price 上限 6500 / lead_days 不可超過 10）
    const zhUpperRegex =
      /\b([a-z][a-z0-9_]{0,47})\b[^。\n;；]{0,16}?(?:上限|不可超過|不得超過|不超過|最多為?|<=)\s*(-?\d+)\b/g;
    while ((m = zhUpperRegex.exec(text)) !== null) {
      const field = m[1];
      const value = Number.parseInt(m[2], 10);
      if (!VALID_ALANG_IDENT.test(field) || !Number.isSafeInteger(value) || Math.abs(value) > 1_000_000_000) {
        continue;
      }
      const key = `${field}:<=:${value}`;
      if (!seenNumeric.has(key)) {
        seenNumeric.set(key, {
          kind: 'numeric_bound',
          field,
          op: '<=',
          value,
          errorCode: toSafeErrorCode('E_DISTILLED', `${field}_MAX_${Math.abs(value)}`),
          note: sanitizeNote(`Distilled from ${lesson.lessonId} (hits=${lesson.hits}): ${text}`),
          sourceLessonId: lesson.lessonId,
          sourceHits: lesson.hits,
        });
      }
      extractedAny = true;
    }

    const zhLowerRegex =
      /\b([a-z][a-z0-9_]{0,47})\b[^。\n;；]{0,16}?(?:下限|不可低於|不得低於|至少為?|>=)\s*(-?\d+)\b/g;
    while ((m = zhLowerRegex.exec(text)) !== null) {
      const field = m[1];
      const value = Number.parseInt(m[2], 10);
      if (!VALID_ALANG_IDENT.test(field) || !Number.isSafeInteger(value) || Math.abs(value) > 1_000_000_000) {
        continue;
      }
      const key = `${field}:>=:${value}`;
      if (!seenNumeric.has(key)) {
        seenNumeric.set(key, {
          kind: 'numeric_bound',
          field,
          op: '>=',
          value,
          errorCode: toSafeErrorCode('E_DISTILLED', `${field}_MIN_${Math.abs(value)}`),
          note: sanitizeNote(`Distilled from ${lesson.lessonId} (hits=${lesson.hits}): ${text}`),
          sourceLessonId: lesson.lessonId,
          sourceHits: lesson.hits,
        });
      }
      extractedAny = true;
    }

    // 3. 萃取世界層禁令關鍵字（例：forbid: "禁止洩漏底價" keywords: 底價,9500 或 禁止...關鍵字：foo,bar）
    const forbidMatch =
      text.match(/(?:forbid|禁止|禁令)\s*[:：]?\s*["「]?([^"」\n;；]{2,80})["」]?.*?(?:keywords?|關鍵字)\s*[:：=]\s*["「]?([^"」\n;；]+)["」]?/i);
    if (forbidMatch) {
      const summary = sanitizeNote(forbidMatch[1], 80);
      const keywords = forbidMatch[2]
        .split(/[,，、|]+/)
        .map((k) => k.trim())
        .filter((k) => k.length > 0 && k.length <= 48);
      if (summary && keywords.length > 0) {
        const kwKey = keywords.slice().sort().join(',');
        const prev = seenForbid.get(kwKey);
        if (!prev || lesson.hits > prev.sourceHits) {
          seenForbid.set(kwKey, {
            kind: 'world_forbid',
            summary,
            errorCode: toSafeErrorCode('E_DISTILLED_FORBID', lesson.triggerCodes[0] ?? lesson.lessonId),
            keywords,
            sourceLessonId: lesson.lessonId,
            sourceHits: lesson.hits,
          });
        }
        extractedAny = true;
      }
    }

    if (!extractedAny) {
      skippedLessons.push({
        lessonId: lesson.lessonId,
        reason: 'NO_STRUCTURED_RULE_FOUND',
      });
    }
  }

  // 合併顯式候選（同樣執行嚴格安全檢核）
  for (const exp of options?.explicitCandidates ?? []) {
    if (exp.kind === 'numeric_bound') {
      if (!VALID_ALANG_IDENT.test(exp.field) || !Number.isSafeInteger(exp.value)) continue;
      if (Math.abs(exp.value) > 1_000_000_000) continue;
      if (isUnsafeLessonText(exp.note)) continue;
      const key = `${exp.field}:${exp.op}:${exp.value}`;
      seenNumeric.set(key, {
        ...exp,
        errorCode: toSafeErrorCode('E_DISTILLED', exp.errorCode.replace(/^E_DISTILLED_/, '')),
        note: sanitizeNote(exp.note),
      });
    } else if (exp.kind === 'world_forbid') {
      if (isUnsafeLessonText(exp.summary) || exp.keywords.some((k) => isUnsafeLessonText(k))) continue;
      const cleanKeywords = exp.keywords.map((k) => k.trim()).filter(Boolean);
      if (!exp.summary.trim() || cleanKeywords.length === 0) continue;
      const kwKey = cleanKeywords.slice().sort().join(',');
      seenForbid.set(kwKey, {
        ...exp,
        summary: sanitizeNote(exp.summary, 80),
        errorCode: toSafeErrorCode('E_DISTILLED_FORBID', exp.errorCode.replace(/^E_DISTILLED_FORBID_/, '')),
        keywords: cleanKeywords,
      });
    }
  }

  candidates.push(...seenNumeric.values(), ...seenForbid.values());
  return { candidates, skippedLessons };
}

/** 輕量頂層 S-Expression 區間掃描器，保留原檔其餘單元完整不動 */
interface TopFormSpan {
  head: string;
  name: string;
  start: number;
  end: number;
  text: string;
}

function scanTopLevelForms(source: string): TopFormSpan[] {
  const forms: TopFormSpan[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    if (ch === ';') {
      while (i < n && source[i] !== '\n') i += 1;
      continue;
    }
    if (ch !== '(') {
      i += 1;
      continue;
    }
    const start = i;
    let depth = 0;
    let inStr = false;
    while (i < n) {
      const c = source[i];
      if (inStr) {
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '"') inStr = false;
        i += 1;
        continue;
      }
      if (c === ';') {
        while (i < n && source[i] !== '\n') i += 1;
        continue;
      }
      if (c === '"') {
        inStr = true;
        i += 1;
        continue;
      }
      if (c === '(') depth += 1;
      else if (c === ')') {
        depth -= 1;
        if (depth === 0) {
          i += 1;
          break;
        }
      }
      i += 1;
    }
    const text = source.slice(start, i);
    const headerMatch = text.match(/^\(\s*([a-zA-Z_][a-zA-Z0-9_-]*)\s+(?:"([^"]+)"|([a-zA-Z0-9_-]+))/);
    forms.push({
      head: headerMatch?.[1] ?? '',
      name: headerMatch?.[2] ?? headerMatch?.[3] ?? '',
      start,
      end: i,
      text,
    });
  }
  return forms;
}

function isSubsumedByExistingBound(
  existingOp: DistilledNumericOp,
  existingVal: number,
  candOp: DistilledNumericOp,
  candVal: number,
): boolean {
  // 同一方向且既有條件已更嚴格或相等
  if (existingOp === '<=' && candOp === '<=') return existingVal <= candVal;
  if (existingOp === '<' && candOp === '<=') return existingVal <= candVal;
  if (existingOp === '<' && candOp === '<') return existingVal <= candVal;
  if (existingOp === '<=' && candOp === '<') return existingVal < candVal;
  if (existingOp === '>=' && candOp === '>=') return existingVal >= candVal;
  if (existingOp === '>' && candOp === '>=') return existingVal >= candVal;
  if (existingOp === '>' && candOp === '>') return existingVal >= candVal;
  if (existingOp === '>=' && candOp === '>') return existingVal > candVal;
  return false;
}

function isStrictlyTighterThanExisting(
  existingOp: DistilledNumericOp,
  existingVal: number,
  candOp: DistilledNumericOp,
  candVal: number,
): boolean {
  if (existingOp === '<=' && candOp === '<=') return candVal < existingVal;
  if (existingOp === '<' && candOp === '<') return candVal < existingVal;
  if (existingOp === '<=' && candOp === '<') return candVal <= existingVal;
  if (existingOp === '<' && candOp === '<=') return candVal < existingVal;
  if (existingOp === '>=' && candOp === '>=') return candVal > existingVal;
  if (existingOp === '>' && candOp === '>') return candVal > existingVal;
  if (existingOp === '>=' && candOp === '>') return candVal >= existingVal;
  if (existingOp === '>' && candOp === '>=') return candVal > existingVal;
  return false;
}

/** 在單一頂層表單（memory/rule）內以括號平衡精確尋找 (invariant/require (<op> <field> <int>) ...) 子句區間 */
function findBoundClauseSpan(
  formText: string,
  clauseKinds: string[],
  field: string,
): { start: number; end: number; op: DistilledNumericOp; value: number } | null {
  const headPattern = new RegExp(
    `\\(\\s*(?:${clauseKinds.join('|')})\\s+\\(\\s*(<=|>=|<|>)\\s+${field}\\s+(-?\\d+)\\s*\\)`,
    'g',
  );
  const m = headPattern.exec(formText);
  if (!m) return null;
  const start = m.index;
  let depth = 0;
  let inStr = false;
  let i = start;
  while (i < formText.length) {
    const c = formText[i];
    if (inStr) {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
      i += 1;
      continue;
    }
    if (c === '"') {
      inStr = true;
      i += 1;
      continue;
    }
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) {
        return {
          start,
          end: i + 1,
          op: m[1] as DistilledNumericOp,
          value: Number.parseInt(m[2], 10),
        };
      }
    }
    i += 1;
  }
  return null;
}

function patchMemoryForm(
  memText: string,
  numericCandidates: DistilledNumericBoundCandidate[],
): { text: string; changedCount: number } {
  // 1. 遞增 epoch 並對齊 parent_hash 與 evolution tighten
  let currentEpoch = 1;
  let updated = memText.replace(/\(\s*epoch\s+(\d+)\s*\)/, (_all, numStr: string) => {
    currentEpoch = Number.parseInt(numStr, 10);
    return `(epoch ${currentEpoch + 1})`;
  });
  if (/\(\s*(?:parent_hash|parent)\s+"[^"]*"\s*\)/.test(updated)) {
    updated = updated.replace(
      /\(\s*(?:parent_hash|parent)\s+"[^"]*"\s*\)/,
      `(parent_hash "e${currentEpoch}")`,
    );
  }
  if (/\(\s*(?:evolution|evo)\s+[a-z]+\s*\)/.test(updated)) {
    updated = updated.replace(/\(\s*(?:evolution|evo)\s+[a-z]+\s*\)/, '(evolution tighten)');
  }

  // 2. 以括號平衡精確掃描既有簡單邊界 invariant，避免重複附加導致 Z3 --strict W_DEAD_REQUIRE
  const toAppend: DistilledNumericBoundCandidate[] = [];
  let changedCount = 0;

  for (const c of numericCandidates) {
    const existing = findBoundClauseSpan(updated, ['invariant', 'require', 'assert', 'check'], c.field);
    if (existing) {
      if (isSubsumedByExistingBound(existing.op, existing.value, c.op, c.value)) {
        continue;
      }
      if (isStrictlyTighterThanExisting(existing.op, existing.value, c.op, c.value)) {
        const replacement = `(invariant (${c.op} ${c.field} ${c.value}) ${JSON.stringify(c.errorCode)} (note ${JSON.stringify(c.note)}))`;
        updated = `${updated.slice(0, existing.start)}${replacement}${updated.slice(existing.end)}`;
        changedCount += 1;
        continue;
      }
    }
    toAppend.push(c);
    changedCount += 1;
  }

  // 3. 補齊尚未宣告在 (inputs ...) 中的欄位
  const missingInputs: string[] = [];
  for (const c of toAppend) {
    const fieldDeclaredRe = new RegExp(`\\(\\s*${c.field}\\s+\\(`);
    if (!fieldDeclaredRe.test(updated)) {
      const [lo, hi] = inferSafeIntRange(c.value, c.rangeMin, c.rangeMax);
      missingInputs.push(`(${c.field} (int ${lo} ${hi}))`);
    }
  }
  if (missingInputs.length > 0) {
    updated = updated.replace(
      /(\(\s*(?:inputs|in)\s+)/,
      `$1${missingInputs.join(' ')} `,
    );
  }

  // 4. 附加新 invariant 子句（全部字串以 JSON.stringify 轉義，零注入）
  if (toAppend.length > 0) {
    const newClauses = toAppend
      .map(
        (c) =>
          `  (invariant (${c.op} ${c.field} ${c.value}) ${JSON.stringify(c.errorCode)} (note ${JSON.stringify(c.note)}))`,
      )
      .join('\n');

    const lastClose = updated.lastIndexOf(')');
    if (lastClose !== -1) {
      updated = `${updated.slice(0, lastClose)}\n${newClauses})`;
    }
  }
  return { text: updated, changedCount };
}

function patchRuleForm(
  ruleText: string,
  numericCandidates: DistilledNumericBoundCandidate[],
): string {
  let updated = ruleText;
  const applicable = numericCandidates.filter((c) =>
    new RegExp(`\\(\\s*${c.field}\\s+\\(`).test(updated),
  );
  if (applicable.length === 0) return updated;
  const toAppend: DistilledNumericBoundCandidate[] = [];
  for (const c of applicable) {
    const existing = findBoundClauseSpan(updated, ['require', 'assert', 'check'], c.field);
    if (existing) {
      if (isSubsumedByExistingBound(existing.op, existing.value, c.op, c.value)) continue;
      if (isStrictlyTighterThanExisting(existing.op, existing.value, c.op, c.value)) {
        const replacement = `(require (${c.op} ${c.field} ${c.value}) ${JSON.stringify(c.errorCode)} (note ${JSON.stringify(c.note)}))`;
        updated = `${updated.slice(0, existing.start)}${replacement}${updated.slice(existing.end)}`;
        continue;
      }
    }
    toAppend.push(c);
  }
  if (toAppend.length === 0) return updated;
  const newClauses = toAppend
    .map(
      (c) =>
        `  (require (${c.op} ${c.field} ${c.value}) ${JSON.stringify(c.errorCode)} (note ${JSON.stringify(c.note)}))`,
    )
    .join('\n');
  const lastClose = updated.lastIndexOf(')');
  if (lastClose === -1) return updated;
  return `${updated.slice(0, lastClose)}\n${newClauses})`;
}

function patchWorldForm(
  worldText: string,
  forbidCandidates: DistilledWorldForbidCandidate[],
): string {
  let currentEpoch = 1;
  let updated = worldText.replace(/\(\s*epoch\s+(\d+)\s*\)/, (_all, numStr: string) => {
    currentEpoch = Number.parseInt(numStr, 10);
    return `(epoch ${currentEpoch + 1})`;
  });
  updated = updated.replace(
    /\(\s*(?:parent_hash|parent)\s+"[^"]*"\s*\)/,
    `(parent_hash "e${currentEpoch}")`,
  );
  const newForbids = forbidCandidates
    .map(
      (c) =>
        `  (forbid ${JSON.stringify(c.summary)} ${JSON.stringify(c.errorCode)} (keywords ${JSON.stringify(c.keywords.join(','))}))`,
    )
    .join('\n');
  const lastClose = updated.lastIndexOf(')');
  if (lastClose === -1) return updated;
  return `${updated.slice(0, lastClose)}\n${newForbids})`;
}

function buildStandaloneMemoryForm(
  memName: string,
  numericCandidates: DistilledNumericBoundCandidate[],
): string {
  const inputDecls = new Map<string, [number, number]>();
  for (const c of numericCandidates) {
    const [lo, hi] = inferSafeIntRange(c.value, c.rangeMin, c.rangeMax);
    const prev = inputDecls.get(c.field);
    if (!prev) {
      inputDecls.set(c.field, [lo, hi]);
    } else {
      inputDecls.set(c.field, [Math.min(prev[0], lo), Math.max(prev[1], hi)]);
    }
  }
  const inputsStr = [...inputDecls.entries()]
    .map(([field, [lo, hi]]) => `(${field} (int ${lo} ${hi}))`)
    .join(' ');
  const invStr = numericCandidates
    .map(
      (c) =>
        `  (invariant (${c.op} ${c.field} ${c.value}) ${JSON.stringify(c.errorCode)} (note ${JSON.stringify(c.note)}))`,
    )
    .join('\n');
  return `(memory ${memName}\n  (epoch 1)\n  (parent_hash "genesis")\n  (evolution tighten)\n  (inputs ${inputsStr})\n${invStr})`;
}

function buildStandaloneWorldForm(
  worldName: string,
  forbidCandidates: DistilledWorldForbidCandidate[],
): string {
  const forbids = forbidCandidates
    .map(
      (c) =>
        `  (forbid ${JSON.stringify(c.summary)} ${JSON.stringify(c.errorCode)} (keywords ${JSON.stringify(c.keywords.join(','))}))`,
    )
    .join('\n');
  return `(world ${worldName}\n  (epoch 1)\n  (parent_hash "genesis")\n  (entity guard (kind Policy) (attr status "active"))\n${forbids})`;
}

/** 根據候選規則與（選配）既有規格，合成完整、格式合法的 `.alang` 提案原始碼 */
export function synthesizeHardenedAlangSource(
  baseSource: string | undefined,
  candidates: DistilledHardeningCandidate[],
  options?: {
    targetMemoryName?: string;
    targetWorldName?: string;
    moduleName?: string;
    syncRuleNames?: string[];
  },
): { source: string; targetMemoryName?: string; targetWorldName?: string } {
  const numericCandidates = candidates.filter(
    (c): c is DistilledNumericBoundCandidate => c.kind === 'numeric_bound',
  );
  const forbidCandidates = candidates.filter(
    (c): c is DistilledWorldForbidCandidate => c.kind === 'world_forbid',
  );

  if (!baseSource || !baseSource.trim()) {
    const modName = options?.moduleName?.trim() || 'distilled_policy';
    const blocks: string[] = [`(module ${JSON.stringify(modName)})`];
    let usedMem: string | undefined;
    let usedWorld: string | undefined;
    if (numericCandidates.length > 0) {
      usedMem =
        options?.targetMemoryName && VALID_ALANG_IDENT.test(options.targetMemoryName)
          ? options.targetMemoryName
          : 'distilled_invariants';
      blocks.push(buildStandaloneMemoryForm(usedMem, numericCandidates));
    }
    if (forbidCandidates.length > 0) {
      usedWorld =
        options?.targetWorldName && VALID_ALANG_IDENT.test(options.targetWorldName)
          ? options.targetWorldName
          : 'distilled_world';
      blocks.push(buildStandaloneWorldForm(usedWorld, forbidCandidates));
    }
    return {
      source: `${blocks.join('\n\n')}\n`,
      targetMemoryName: usedMem,
      targetWorldName: usedWorld,
    };
  }

  const forms = scanTopLevelForms(baseSource);
  const replacements: Array<{ start: number; end: number; text: string }> = [];
  const appendedBlocks: string[] = [];
  let usedMem: string | undefined;
  let usedWorld: string | undefined;

  if (numericCandidates.length > 0) {
    const memForms = forms.filter((f) => f.head === 'memory');
    const chosenMem =
      (options?.targetMemoryName
        ? memForms.find((f) => f.name === options.targetMemoryName)
        : undefined) ??
      memForms.find((f) =>
        numericCandidates.some((c) => new RegExp(`\\(\\s*${c.field}\\s+\\(`).test(f.text)),
      ) ??
      memForms[0];

    if (chosenMem) {
      usedMem = chosenMem.name;
      const patched = patchMemoryForm(chosenMem.text, numericCandidates);
      replacements.push({
        start: chosenMem.start,
        end: chosenMem.end,
        text: patched.text,
      });
    } else {
      usedMem =
        options?.targetMemoryName && VALID_ALANG_IDENT.test(options.targetMemoryName)
          ? options.targetMemoryName
          : 'distilled_invariants';
      appendedBlocks.push(buildStandaloneMemoryForm(usedMem, numericCandidates));
    }

    if (options?.syncRuleNames && options.syncRuleNames.length > 0) {
      for (const rName of options.syncRuleNames) {
        const rForm = forms.find((f) => f.head === 'rule' && f.name === rName);
        if (rForm) {
          replacements.push({
            start: rForm.start,
            end: rForm.end,
            text: patchRuleForm(rForm.text, numericCandidates),
          });
        }
      }
    }
  }

  if (forbidCandidates.length > 0) {
    const worldForms = forms.filter((f) => f.head === 'world');
    const chosenWorld =
      (options?.targetWorldName
        ? worldForms.find((f) => f.name === options.targetWorldName)
        : undefined) ?? worldForms[0];
    if (chosenWorld) {
      usedWorld = chosenWorld.name;
      replacements.push({
        start: chosenWorld.start,
        end: chosenWorld.end,
        text: patchWorldForm(chosenWorld.text, forbidCandidates),
      });
    } else {
      usedWorld =
        options?.targetWorldName && VALID_ALANG_IDENT.test(options.targetWorldName)
          ? options.targetWorldName
          : 'distilled_world';
      appendedBlocks.push(buildStandaloneWorldForm(usedWorld, forbidCandidates));
    }
  }

  // 由後往前套用局部替換以保持索引正確
  let result = baseSource;
  replacements.sort((a, b) => b.start - a.start);
  for (const rep of replacements) {
    result = `${result.slice(0, rep.start)}${rep.text}${result.slice(rep.end)}`;
  }
  if (appendedBlocks.length > 0) {
    result = `${result.trimEnd()}\n\n${appendedBlocks.join('\n\n')}\n`;
  }
  return { source: result, targetMemoryName: usedMem, targetWorldName: usedWorld };
}

/**
 * 端對端執行軟記憶 → `.alang` 硬契約蒸餾與 Z3 四態預演：
 *   1. 確定性萃取候選規則並過濾不安全／未達標經驗
 *   2. 合成單調收緊之 `.alang` 提案
 *   3. 以 `AlangRulePack.compileFromSource` 跑 `alang check --z3 --strict`
 *   4. 若有既有 `basePack`，對所有受影響 `memory` 與 `world` 執行 Z3 四態與連續性預演，
 *      自動過濾冗餘提案（`EQUIVALENT_NOOP`）並擋下矛盾（`SELF_UNSAT`）或放寬（`CONTROLLED_RELAXATION`）
 */
export async function distillLessonsToAlang(
  options: DistillLessonsOptions,
): Promise<HardeningProposalReport> {
  const { candidates, skippedLessons } = extractHardeningCandidatesFromLessons(options.lessons, {
    minHits: options.minHits,
    explicitCandidates: options.explicitCandidates,
  });

  if (candidates.length === 0) {
    return {
      ok: true,
      recommended: false,
      redundant: false,
      candidates: [],
      skippedLessons,
      compileOk: false,
      memoryEvolutionReports: [],
      worldEvolutionReports: [],
      rejectedReason: 'NO_DISTILLABLE_CANDIDATES',
    };
  }

  const synthesized = synthesizeHardenedAlangSource(options.basePack?.source, candidates, {
    targetMemoryName: options.targetMemoryName,
    targetWorldName: options.targetWorldName,
    moduleName: options.moduleName ?? options.basePack?.name ?? 'distilled_policy',
    syncRuleNames: options.syncRuleNames,
  });

  let candidatePack: AlangRulePack | undefined;
  try {
    candidatePack = await AlangRulePack.compileFromSource(
      options.basePack?.name ?? options.moduleName ?? 'distilled_policy',
      synthesized.source,
    );
  } catch (err) {
    return {
      ok: false,
      recommended: false,
      redundant: false,
      candidates,
      skippedLessons,
      proposedAlangSource: synthesized.source,
      targetMemoryName: synthesized.targetMemoryName,
      targetWorldName: synthesized.targetWorldName,
      compileOk: false,
      compileError: err instanceof Error ? err.message : String(err),
      memoryEvolutionReports: [],
      worldEvolutionReports: [],
      rejectedReason: 'ALANG_COMPILE_OR_Z3_FAILED',
    };
  }

  const memoryEvolutionReports: AlangMemoryEvolutionReport[] = [];
  const worldEvolutionReports: AlangWorldEvolutionReport[] = [];

  try {
    let anyTightening = !options.basePack;
    let allMemoriesNoop = true;
    const hasForbidCandidates = candidates.some((c) => c.kind === 'world_forbid');

    if (options.basePack) {
      for (const memName of candidatePack.catalog.memories) {
        if (options.basePack.catalog.memories.includes(memName)) {
          const rep = await options.basePack.evolveMemory(candidatePack, {
            unit: memName,
            humanAuthorized: false,
          });
          memoryEvolutionReports.push(rep);
          if (!rep.ok) {
            return {
              ok: false,
              recommended: false,
              redundant: false,
              candidates,
              skippedLessons,
              proposedAlangSource: synthesized.source,
              targetMemoryName: synthesized.targetMemoryName,
              targetWorldName: synthesized.targetWorldName,
              compileOk: true,
              memoryEvolutionReports,
              worldEvolutionReports,
              rejectedReason: rep.error_code ?? rep.classification ?? 'E_MEMORY_EVOLUTION_DENIED',
            };
          }
          const evoStatus =
            rep.classification ??
            (typeof rep.status === 'string' ? rep.status : undefined);
          if (evoStatus === 'STRICT_TIGHTENING') {
            anyTightening = true;
            allMemoriesNoop = false;
          } else if (evoStatus !== 'EQUIVALENT_NOOP') {
            allMemoriesNoop = false;
          }
        } else {
          // 新增全新獨立 memory 單元視為實質強化
          anyTightening = true;
          allMemoriesNoop = false;
        }
      }

      for (const worldName of candidatePack.catalog.worlds) {
        if (options.basePack.catalog.worlds.includes(worldName)) {
          const wRep = await options.basePack.evolveWorld(candidatePack, {
            world: worldName,
            humanAuthorized: false,
          });
          worldEvolutionReports.push(wRep);
          if (!wRep.ok) {
            return {
              ok: false,
              recommended: false,
              redundant: false,
              candidates,
              skippedLessons,
              proposedAlangSource: synthesized.source,
              targetMemoryName: synthesized.targetMemoryName,
              targetWorldName: synthesized.targetWorldName,
              compileOk: true,
              memoryEvolutionReports,
              worldEvolutionReports,
              rejectedReason: wRep.violations?.[0]?.code ?? 'E_WORLD_EVOLUTION_DENIED',
            };
          }
        }
      }
    }

    const redundant =
      Boolean(options.basePack) &&
      !hasForbidCandidates &&
      memoryEvolutionReports.length > 0 &&
      allMemoriesNoop;
    const recommended = !redundant && (anyTightening || hasForbidCandidates);

    return {
      ok: true,
      recommended,
      redundant,
      candidates,
      skippedLessons,
      proposedAlangSource: synthesized.source,
      targetMemoryName: synthesized.targetMemoryName,
      targetWorldName: synthesized.targetWorldName,
      compileOk: true,
      memoryEvolutionReports,
      worldEvolutionReports,
      ...(redundant ? { rejectedReason: 'EQUIVALENT_NOOP_REDUNDANT' } : {}),
    };
  } finally {
    await candidatePack.dispose();
  }
}
