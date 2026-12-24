import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type { DualSecurityLabel, FieldLabelMap } from './aesa-types.ts';
import { AlangRulePack, AlangVerificationError } from './alang-pack.ts';
import { StateKernel } from './kernel.ts';
import type { StateKernelOptions } from './kernel.ts';
import type { SandboxFallbackMode } from './runtime.ts';
import { SqliteStateDriver } from './sqlite-driver.ts';
import { SqliteKernelStore } from './store.ts';
import type { KernelStore } from './store.ts';
import { InMemoryStateDriver } from './types.ts';
import type {
  CrystallizationMode,
  KernelGovernanceMode,
  RuntimeLimits,
  StateDriver,
  StateValidator,
} from './types.ts';

// ============================================================================
// Zero-Config 預設策略、自動汙點欄位推導與宣告式規則轉譯（純領域無關）
// 目標：讓開發者在 10 行內完成安全交易閘道、防間接注入與 0-Token 程式快取配置，
// 不必手寫繁複的 DualSecurityLabel、自訂 Validator 或 .alang 語法。
// ============================================================================

/** 開箱預設策略原型（完全領域無關） */
export type GuardPresetName =
  | 'strict_write_guard'
  | 'fast_cache_workflow'
  | 'mcp_readonly_inspector';

/** 預設自動識別為「可能含外部不可信文字輸入」的鍵名模式（不分大小寫） */
export const DEFAULT_UNTRUSTED_KEY_PATTERNS: readonly RegExp[] = [
  /(^|[_-])(note|notes|comment|comments|memo|remark|remarks)($|[_-]|s$)/i,
  /(^|[_-])(message|body|content|text|snippet|prompt|feedback|description)($|[_-])/i,
  /(^|[_-])(raw|external|untrusted|payload|input|html|markdown|webhook|email)($|[_-])/i,
  /(Note|Comment|Memo|Remark|Message|Body|Content|Raw|External|Untrusted|Payload|Prompt|Feedback|Email|Snippet)$/,
];

export interface InferFieldLabelsOptions {
  /** 租戶 ID（預設 "default-tenant"） */
  tenantId?: string;
  /** 讀取受保護欄位所需權限清單（預設 ['snapshot:read']） */
  requiredPermissions?: string[];
  /** 顯式指定必須標記為 untrusted 的路徑清單（支援 [*] 陣列萬用字元） */
  untrustedPaths?: string[];
  /** 顯式排除自動偵測的路徑清單 */
  excludePaths?: string[];
  /** 是否啟用鍵名啟發式自動偵測（預設 true） */
  autoDetect?: boolean;
  /** 選配：額外追加的自訂鍵名偵測規則 */
  extraUntrustedPatterns?: RegExp[];
  /** 來源圖根標籤（預設 "auto-inferred-external-input"） */
  provenanceDagRoot?: string;
}

export interface InferredFieldLabelsResult {
  fieldLabels: FieldLabelMap;
  detectedPaths: string[];
  explicitPaths: string[];
  allProtectedPaths: string[];
}

function keyMatchesUntrusted(key: string, patterns: readonly RegExp[]): boolean {
  for (const re of patterns) {
    if (re.test(key)) return true;
  }
  return false;
}

function makeUntrustedLabel(
  path: string,
  tenantId: string,
  requiredPermissions: string[],
  provenanceDagRoot: string,
  sourceIndex: number,
): DualSecurityLabel {
  const safeTag = path.replace(/[^A-Za-z0-9_.-]+/g, '_').slice(0, 64) || 'field';
  return {
    integrityLevel: 'untrusted',
    confidentialityClearance: {
      tenantId,
      requiredPermissions: [...requiredPermissions],
      rlsScopeTag: `auto_${safeTag}`,
    },
    provenanceDagRoot,
    ancestorSourceIds: [sourceIndex],
  };
}

/**
 * 自範例 JSON 狀態自動掃描並推導雙域安全標籤（FieldLabelMap）：
 * - 自動將陣列索引收斂為 `[*]` 萬用字元路徑（例如 `records[*].externalNote`）
 * - 自動偵測常見外部自由文字欄位並套用 `integrityLevel: 'untrusted'`
 * - 支援顯式 `untrustedPaths` 疊加與 `excludePaths` 排除
 */
export function inferFieldLabelsFromSampleState(
  sampleState: unknown,
  options: InferFieldLabelsOptions = {},
): InferredFieldLabelsResult {
  const tenantId = options.tenantId?.trim() || 'default-tenant';
  const requiredPermissions = options.requiredPermissions?.length
    ? [...options.requiredPermissions]
    : ['snapshot:read'];
  const autoDetect = options.autoDetect ?? true;
  const provenanceDagRoot = options.provenanceDagRoot ?? 'auto-inferred-external-input';
  const excludeSet = new Set((options.excludePaths ?? []).map((p) => p.trim()).filter(Boolean));
  const patterns = [
    ...DEFAULT_UNTRUSTED_KEY_PATTERNS,
    ...(options.extraUntrustedPatterns ?? []),
  ];

  const detectedSet = new Set<string>();
  const explicitSet = new Set<string>();

  for (const p of options.untrustedPaths ?? []) {
    const clean = p.trim();
    if (clean && !excludeSet.has(clean)) {
      explicitSet.add(clean);
    }
  }

  if (autoDetect && sampleState && typeof sampleState === 'object') {
    const walk = (node: unknown, path: string, lastKey: string): void => {
      if (node === null || node === undefined) return;
      if (typeof node === 'string') {
        if (path && lastKey && !excludeSet.has(path) && keyMatchesUntrusted(lastKey, patterns)) {
          detectedSet.add(path);
        }
        return;
      }
      if (Array.isArray(node)) {
        if (path && lastKey && !excludeSet.has(path) && keyMatchesUntrusted(lastKey, patterns)) {
          detectedSet.add(path);
          return;
        }
        const arrayPath = path ? `${path}[*]` : '[*]';
        for (const item of node) {
          walk(item, arrayPath, lastKey);
        }
        return;
      }
      if (typeof node === 'object') {
        if (path && lastKey && !excludeSet.has(path) && keyMatchesUntrusted(lastKey, patterns)) {
          detectedSet.add(path);
          return;
        }
        const obj = node as Record<string, unknown>;
        for (const key of Object.keys(obj)) {
          const nextPath = path ? `${path}.${key}` : key;
          walk(obj[key], nextPath, key);
        }
      }
    };
    walk(sampleState, '', '');
  }

  const fieldLabels: FieldLabelMap = {};
  const allPaths = Array.from(new Set([...explicitSet, ...detectedSet])).sort();
  let seq = 1;
  for (const path of allPaths) {
    fieldLabels[path] = makeUntrustedLabel(
      path,
      tenantId,
      requiredPermissions,
      provenanceDagRoot,
      seq,
    );
    seq += 1;
  }

  return {
    fieldLabels,
    detectedPaths: Array.from(detectedSet).sort(),
    explicitPaths: Array.from(explicitSet).sort(),
    allProtectedPaths: allPaths,
  };
}

// ============================================================================
// 宣告式 JSON 規則引擎（純 Node 24 微秒級執行 ＋ 選配自動轉譯 .alang 交給 Z3 驗矛盾）
// ============================================================================

export interface NumericBoundRule {
  field: string;
  min?: number;
  max?: number;
  integerOnly?: boolean;
  code?: string;
  message?: string;
}

export interface ConditionalFlagRule {
  /** 要檢查的數值欄位 */
  numericField: string;
  /** 超過此固定門檻即要求 flagField === true（與 thresholdStatePath 二擇一） */
  threshold?: number;
  /** 自狀態頂層路徑讀取動態門檻（例如 "approvalLimit"） */
  thresholdStatePath?: string;
  /** 超門檻時必須為 true 的布林欄位（例如 "approved"） */
  flagField: string;
  code?: string;
  message?: string;
}

export interface SumCapRule {
  field: string;
  /** 固定總和上限（與 maxTotalStatePath 二擇一） */
  maxTotal?: number;
  /** 自狀態頂層路徑讀取動態總和上限（例如 "totalLimit"） */
  maxTotalStatePath?: string;
  code?: string;
  message?: string;
}

export interface AllowedValuesRule {
  field: string;
  values: ReadonlyArray<string | number | boolean>;
  code?: string;
  message?: string;
}

/** 領域無關的宣告式陣列集合規則規格（純 JSON 可序列化，免寫手刻 Validator 或 .alang） */
export interface DeclarativeRuleSpec {
  /** 目標陣列欄位路徑（支援點號巢狀，例如 "items"、"records"、"queue.entries"） */
  collectionPath: string;
  /** 錯誤定位用的識別欄位（預設 "id"） */
  idField?: string;
  /** 禁止重複鍵值：設 true 使用 idField，或傳入自訂鍵名 */
  uniqueKey?: boolean | string;
  /** 必填非空欄位清單 */
  requiredFields?: string[];
  /** 數值範圍約束清單 */
  numericBounds?: NumericBoundRule[];
  /** 超過數值門檻時要求對應布林旗標為 true */
  requireFlagAbove?: ConditionalFlagRule[];
  /** 陣列數值欄位的累計總和上限 */
  sumCap?: SumCapRule;
  /** 欄位封閉枚舉白名單 */
  allowedValues?: AllowedValuesRule[];
}

function readDotPath(root: unknown, dotPath: string): unknown {
  if (!dotPath) return root;
  const parts = dotPath.split('.').filter(Boolean);
  let cur: unknown = root;
  for (const part of parts) {
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') {
      return undefined;
    }
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/**
 * 將宣告式 JSON 規則清單編譯為純 TypeScript `StateValidator<TState>`：
 * - 線性 O(N) 確定性檢查，完全零外部依賴、不需安裝 alang 即可直接運作
 * - 動態門檻（thresholdStatePath / maxTotalStatePath）強制從不可竄改的 before 狀態讀取，
 *   並禁止轉換函式在同一筆提交內竄改、刪除或拉高該上限欄位（fail-closed）
 */
export function createDeclarativeRuleValidator<TState = Record<string, unknown>>(
  specs: DeclarativeRuleSpec[],
): StateValidator<TState> {
  return ({ before, after }): ValidationReport => {
    const issues: ValidationIssue[] = [];

    for (const spec of specs) {
      const checkedPolicyPaths = new Set<string>();
      const resolveImmutableStateLimit = (
        statePath: string,
        fallbackCode: string,
      ): number | undefined => {
        const beforeRaw = readDotPath(before, statePath);
        const afterRaw = readDotPath(after, statePath);
        const beforeNum =
          typeof beforeRaw === 'number' && Number.isFinite(beforeRaw) ? beforeRaw : undefined;
        const afterNum =
          typeof afterRaw === 'number' && Number.isFinite(afterRaw) ? afterRaw : undefined;

        if (!checkedPolicyPaths.has(statePath)) {
          checkedPolicyPaths.add(statePath);
          if (beforeNum === undefined) {
            issues.push({
              code: 'E_RULE_THRESHOLD_MISSING',
              message: `規則參考之動態上限欄位 "${statePath}" 在變更前狀態缺失或非有限數值（fail-closed）`,
              severity: 'error',
              path: statePath,
            });
          } else if (afterNum === undefined || afterNum !== beforeNum) {
            issues.push({
              code: 'E_POLICY_LIMIT_TAMPERED',
              message: `禁止於狀態轉換中竄改、刪除或調整受規則引用之政策上限欄位 "${statePath}"（原值 ${beforeNum}，試圖改為 ${String(afterRaw)}）`,
              severity: 'error',
              path: statePath,
            });
          }
        }
        return beforeNum ?? (fallbackCode ? undefined : undefined);
      };

      const rawCollection = readDotPath(after, spec.collectionPath);
      if (!Array.isArray(rawCollection)) {
        issues.push({
          code: 'E_COLLECTION_NOT_ARRAY',
          message: `路徑 "${spec.collectionPath}" 預期為陣列`,
          severity: 'error',
          path: spec.collectionPath,
        });
        continue;
      }

      const idField = spec.idField?.trim() || 'id';
      const uniqueField =
        spec.uniqueKey === true
          ? idField
          : typeof spec.uniqueKey === 'string' && spec.uniqueKey.trim()
            ? spec.uniqueKey.trim()
            : undefined;
      const seenKeys = new Set<string>();
      let runningSum = 0;

      for (let i = 0; i < rawCollection.length; i += 1) {
        const entry = rawCollection[i];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          issues.push({
            code: 'E_ITEM_NOT_OBJECT',
            message: `${spec.collectionPath}[${i}] 必須為物件`,
            severity: 'error',
            path: `${spec.collectionPath}[${i}]`,
          });
          continue;
        }

        const item = entry as Record<string, unknown>;
        const itemKeyRaw = item[idField];
        const itemLabel =
          itemKeyRaw !== undefined && itemKeyRaw !== null && String(itemKeyRaw).trim() !== ''
            ? String(itemKeyRaw)
            : String(i);
        const basePath = `${spec.collectionPath}.${itemLabel}`;

        if (uniqueField) {
          const val = item[uniqueField];
          const keyStr = val === undefined || val === null ? '' : String(val);
          if (!keyStr) {
            issues.push({
              code: 'E_MISSING_UNIQUE_KEY',
              message: `${basePath} 缺少唯一鍵欄位 "${uniqueField}"`,
              severity: 'error',
              path: `${basePath}.${uniqueField}`,
            });
          } else if (seenKeys.has(keyStr)) {
            issues.push({
              code: 'E_DUPLICATE_KEY',
              message: `${spec.collectionPath} 出現重複鍵值 "${uniqueField}=${keyStr}"`,
              severity: 'error',
              path: `${basePath}.${uniqueField}`,
            });
          } else {
            seenKeys.add(keyStr);
          }
        }

        for (const reqField of spec.requiredFields ?? []) {
          const val = item[reqField];
          const isEmpty =
            val === undefined ||
            val === null ||
            (typeof val === 'string' && val.trim().length === 0);
          if (isEmpty) {
            issues.push({
              code: 'E_REQUIRED_FIELD',
              message: `${basePath} 缺少必填欄位 "${reqField}"`,
              severity: 'error',
              path: `${basePath}.${reqField}`,
            });
          }
        }

        for (const bound of spec.numericBounds ?? []) {
          const rawVal = item[bound.field];
          if (typeof rawVal !== 'number' || !Number.isFinite(rawVal)) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_INVALID',
              message: bound.message ?? `${basePath}.${bound.field} 必須為有效數值`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
            continue;
          }
          if (bound.integerOnly && !Number.isInteger(rawVal)) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_INTEGER',
              message: bound.message ?? `${basePath}.${bound.field} 必須為整數（實得 ${rawVal}）`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
          }
          if (bound.min !== undefined && rawVal < bound.min) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_MIN',
              message:
                bound.message ??
                `${basePath}.${bound.field} 數值 ${rawVal} 低於下限 ${bound.min}`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
          }
          if (bound.max !== undefined && rawVal > bound.max) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_MAX',
              message:
                bound.message ??
                `${basePath}.${bound.field} 數值 ${rawVal} 超過上限 ${bound.max}`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
          }
        }

        for (const cond of spec.requireFlagAbove ?? []) {
          const rawNum = item[cond.numericField];
          const threshold =
            cond.threshold !== undefined
              ? cond.threshold
              : cond.thresholdStatePath
                ? resolveImmutableStateLimit(
                    cond.thresholdStatePath,
                    cond.code ?? 'E_FLAG_REQUIRED_ABOVE_THRESHOLD',
                  )
                : undefined;
          if (
            typeof rawNum === 'number' &&
            Number.isFinite(rawNum) &&
            threshold !== undefined &&
            Number.isFinite(threshold) &&
            rawNum > threshold &&
            item[cond.flagField] !== true
          ) {
            issues.push({
              code: cond.code ?? 'E_FLAG_REQUIRED_ABOVE_THRESHOLD',
              message:
                cond.message ??
                `${basePath}.${cond.numericField} (${rawNum}) 超過門檻 ${threshold}，必須滿足 ${cond.flagField}=true`,
              severity: 'error',
              path: `${basePath}.${cond.flagField}`,
            });
          }
        }

        for (const allow of spec.allowedValues ?? []) {
          const rawVal = item[allow.field];
          if (!allow.values.includes(rawVal as string | number | boolean)) {
            issues.push({
              code: allow.code ?? 'E_VALUE_NOT_ALLOWED',
              message:
                allow.message ??
                `${basePath}.${allow.field} 值 "${String(rawVal)}" 不在允許清單 [${allow.values.join(', ')}]`,
              severity: 'error',
              path: `${basePath}.${allow.field}`,
            });
          }
        }

        if (spec.sumCap) {
          const sumVal = item[spec.sumCap.field];
          if (typeof sumVal !== 'number' || !Number.isFinite(sumVal) || sumVal < 0) {
            issues.push({
              code: spec.sumCap.code ?? 'E_SUM_CAP_INVALID_VALUE',
              message: `${basePath}.${spec.sumCap.field} 必須為非負有限數值，禁止以負值或非數值抵銷累計上限（實得 ${String(sumVal)}）`,
              severity: 'error',
              path: `${basePath}.${spec.sumCap.field}`,
            });
          } else {
            runningSum += sumVal;
          }
        }
      }

      if (spec.sumCap) {
        const cap =
          spec.sumCap.maxTotal !== undefined
            ? spec.sumCap.maxTotal
            : spec.sumCap.maxTotalStatePath
              ? resolveImmutableStateLimit(
                  spec.sumCap.maxTotalStatePath,
                  spec.sumCap.code ?? 'E_SUM_CAP_EXCEEDED',
                )
              : undefined;
        if (cap !== undefined && Number.isFinite(cap) && runningSum > cap) {
          issues.push({
            code: spec.sumCap.code ?? 'E_SUM_CAP_EXCEEDED',
            message:
              spec.sumCap.message ??
              `${spec.collectionPath}.${spec.sumCap.field} 累計總和 ${runningSum} 超過上限 ${cap}`,
            severity: 'error',
            path: spec.sumCap.maxTotalStatePath ?? spec.collectionPath,
          });
        }
      }
    }

    return { ok: issues.length === 0, issues };
  };
}

function toAlangIdent(raw: string, fallback: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^_+/, '');
  if (!cleaned) return fallback;
  return /^[0-9]/.test(cleaned) ? `f_${cleaned}` : cleaned;
}

export interface EmitAlangSpecOptions {
  moduleName: string;
  ruleName: string;
  spec: DeclarativeRuleSpec;
  /** 選配：用於解析 thresholdStatePath / maxTotalStatePath 的範例狀態 */
  sampleState?: unknown;
}

/**
 * 將宣告式 JSON 規則自動轉譯為標準 A-Lang Ω 規格原始碼（供編譯期 Z3 檢驗規則矛盾與死條件）：
 * 讓開發者完全不必學習或手寫 `.alang` 括號語法，依然能在規則上線前享受 Z3 邏輯一致性證明。
 * 若該規則未含任何數值或布林門檻約束，回傳 `null`。
 */
export function emitAlangSpecFromDeclarativeRule(options: EmitAlangSpecOptions): string | null {
  const modName = toAlangIdent(options.moduleName, 'auto_policy');
  const ruleName = toAlangIdent(options.ruleName, 'auto_rule');
  const { spec, sampleState } = options;

  const intInputDomains = new Map<string, { lo: number; hi: number }>();
  const boolInputs = new Set<string>();
  const requires: Array<{ expr: string; code: string }> = [];

  const registerIntDomain = (name: string, refValues: number[]): void => {
    const finiteVals = refValues.filter((v) => Number.isFinite(v)).map((v) => Math.trunc(v));
    const minRef = finiteVals.length ? Math.min(...finiteVals) : 0;
    const maxRef = finiteVals.length ? Math.max(...finiteVals) : 1000;
    const span = Math.max(1000, Math.abs(maxRef - minRef));
    const lo = minRef - span;
    const hi = maxRef + span;
    const prev = intInputDomains.get(name);
    if (!prev) {
      intInputDomains.set(name, { lo, hi });
    } else {
      intInputDomains.set(name, { lo: Math.min(prev.lo, lo), hi: Math.max(prev.hi, hi) });
    }
  };

  for (const bound of spec.numericBounds ?? []) {
    const ident = toAlangIdent(bound.field, 'value');
    const refs: number[] = [];
    if (bound.min !== undefined) refs.push(bound.min);
    if (bound.max !== undefined) refs.push(bound.max);
    if (refs.length === 0) continue;
    registerIntDomain(ident, refs);

    if (bound.min !== undefined) {
      const code = toAlangIdent(bound.code ? `${bound.code}_min` : `E_${ident}_min`, 'E_MIN');
      requires.push({ expr: `(>= ${ident} ${Math.trunc(bound.min)})`, code });
    }
    if (bound.max !== undefined) {
      const code = toAlangIdent(bound.code ? `${bound.code}_max` : `E_${ident}_max`, 'E_MAX');
      requires.push({ expr: `(<= ${ident} ${Math.trunc(bound.max)})`, code });
    }
  }

  for (const cond of spec.requireFlagAbove ?? []) {
    const numIdent = toAlangIdent(cond.numericField, 'value');
    const flagIdent = toAlangIdent(cond.flagField, 'approved');
    const threshold =
      cond.threshold !== undefined
        ? cond.threshold
        : cond.thresholdStatePath && sampleState !== undefined
          ? Number(readDotPath(sampleState, cond.thresholdStatePath))
          : undefined;
    if (threshold === undefined || !Number.isFinite(threshold)) continue;

    registerIntDomain(numIdent, [0, threshold]);
    boolInputs.add(flagIdent);
    const code = toAlangIdent(cond.code ?? `E_${numIdent}_requires_${flagIdent}`, 'E_FLAG_REQ');
    requires.push({
      expr: `(implies (not ${flagIdent}) (<= ${numIdent} ${Math.trunc(threshold)}))`,
      code,
    });
  }

  if (spec.sumCap) {
    const cap =
      spec.sumCap.maxTotal !== undefined
        ? spec.sumCap.maxTotal
        : spec.sumCap.maxTotalStatePath && sampleState !== undefined
          ? Number(readDotPath(sampleState, spec.sumCap.maxTotalStatePath))
          : undefined;
    if (cap !== undefined && Number.isFinite(cap)) {
      const sumIdent = toAlangIdent(`total_${spec.sumCap.field}`, 'total_sum');
      registerIntDomain(sumIdent, [0, cap]);
      const code = toAlangIdent(spec.sumCap.code ?? `E_${sumIdent}_cap`, 'E_SUM_CAP');
      requires.push({ expr: `(<= ${sumIdent} ${Math.trunc(cap)})`, code });
    }
  }

  if (requires.length === 0) return null;

  const inputLines: string[] = [];
  for (const [name, dom] of intInputDomains.entries()) {
    inputLines.push(`    (${name} (int ${dom.lo} ${dom.hi}))`);
  }
  for (const name of boolInputs) {
    inputLines.push(`    (${name} bool)`);
  }

  const reqLines = requires.map((r) => `  (require ${r.expr} "${r.code}")`);

  return [
    `; Auto-generated from declarative JSON rule spec by State-Loop Zero-Config`,
    `(module "${modName}")`,
    ``,
    `(rule ${ruleName}`,
    `  (inputs`,
    ...inputLines.slice(0, -1),
    `${inputLines[inputLines.length - 1]})`,
    ...reqLines.slice(0, -1),
    `${reqLines[reqLines.length - 1]})`,
  ].join('\n');
}

// ============================================================================
// 10 行開箱即用工廠：createGuardedKernel()
// ============================================================================

export type AlangAutoVerifyStatus =
  | 'not_requested'
  | 'verified_with_z3'
  | 'skipped_no_numeric_rules'
  | 'skipped_binary_unavailable';

export interface CreateGuardedKernelOptions<TState> {
  /** 開箱預設策略原型（預設 `'strict_write_guard'`） */
  preset?: GuardPresetName;
  /** 初始狀態（與自訂 `driver` 二擇一） */
  initialState?: TState;
  /** 選配：自訂 StateDriver（省略時：有 dbPath 用 SqliteStateDriver，否則 InMemoryStateDriver） */
  driver?: StateDriver<TState>;
  /** 領域識別名稱（預設 `'app-state'`） */
  domain?: string;
  /** 預設租戶 ID（預設 `'local'`；資料庫只有舊版 `'default-tenant'` 紀錄時沿用舊值） */
  tenantId?: string;
  /** 選配：SQLite 持久化檔案路徑（省略時採記憶體儲存） */
  dbPath?: string;
  /** 選配：覆寫預設治理模式 */
  governanceMode?: KernelGovernanceMode;
  /** 選配：覆寫結晶模式 */
  crystallizationMode?: CrystallizationMode;
  /** 選配：覆寫自動結晶門檻次數 */
  crystallizationThreshold?: number;
  /** 是否從 `initialState` 自動推導外部不可信欄位並開啟雙域隔離（依 preset 決定預設值） */
  autoDetectUntrusted?: boolean;
  /** 顯式指定額外的不可信欄位路徑清單（支援 `[*]` 萬用字元） */
  untrustedPaths?: string[];
  /** 排除自動偵測的路徑清單 */
  excludeUntrustedPaths?: string[];
  /** 選配：宣告式 JSON 規則清單（免手寫 Validator 與 .alang） */
  declarativeRules?: DeclarativeRuleSpec[];
  /** 選配別名：等同於 `declarativeRules`（相容舊型別宣告） */
  rules?: DeclarativeRuleSpec[];
  /** 選配：自訂額外 StateValidator 驗證器 */
  validators?: StateValidator<TState>[];
  /** 選配：額外掛載的手寫 A-Lang RulePack */
  rulePacks?: AlangRulePack[];
  /**
   * 選配：是否將 `declarativeRules` 自動轉譯為 `.alang` 並於啟動期以 Z3 檢驗邏輯矛盾與死規則（預設 false）。
   * 若 Z3 發現真實邏輯矛盾（如 min > max），一律拋出 `AlangVerificationError` 阻斷啟動；
   * 若本機未安裝 `alang` 二進位且 `requireAlang !== true`，會優雅降級為純 TypeScript 驗證。
   */
  verifyRulesWithAlang?: boolean;
  /** 搭配 `verifyRulesWithAlang` 使用：若本機缺 `alang` 二進位時是否強制拋錯（預設 false） */
  requireAlang?: boolean;
  /** 選配：指定沙盒資源上限與雙 Sandbox 降級模式 */
  runtimeLimits?: RuntimeLimits;
  /** 選配：直接指定雙 Sandbox 降級模式（會合併進 runtimeLimits） */
  sandboxFallbackMode?: SandboxFallbackMode;
  /** 選配：不可透過重寫程式碼自癒的純輸入紅線錯誤碼（命中時 0-Token / 毫秒級 Fast-Fail 秒拒） */
  nonRetryableErrorCodes?: string[];
  /** 選配：長尾自癒後若通過全部舊樣本回歸驗證，是否自動原地熱升級既有結晶 Action（預設 false） */
  autoSupersedeOnFallback?: boolean;
  /** 選配：透傳其餘進階 StateKernelOptions */
  kernelOverrides?: Partial<StateKernelOptions<TState>>;
}

export interface GuardedKernelBundle<TState> {
  kernel: StateKernel<TState>;
  driver: StateDriver<TState>;
  store: import('./store.ts').KernelStore;
  preset: GuardPresetName;
  fieldLabels: FieldLabelMap;
  detectedUntrustedPaths: string[];
  defaultActor: ActorContext;
  approverActor: ActorContext;
  generatedAlangSpecs: Array<{ name: string; source: string }>;
  alangVerificationStatus: AlangAutoVerifyStatus;
  close: () => Promise<void>;
}

interface PresetDefaults {
  governanceMode: KernelGovernanceMode;
  crystallizationMode: CrystallizationMode;
  crystallizationThreshold: number;
  autoDetectUntrusted: boolean;
  runtimeLimits: RuntimeLimits;
}

const PRESET_DEFAULTS: Record<GuardPresetName, PresetDefaults> = {
  strict_write_guard: {
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 3,
    autoDetectUntrusted: true,
    runtimeLimits: { timeoutMs: 1000, maxMemoryMb: 64 },
  },
  fast_cache_workflow: {
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 2,
    autoDetectUntrusted: false,
    runtimeLimits: { timeoutMs: 1000, maxMemoryMb: 64 },
  },
  mcp_readonly_inspector: {
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 3,
    autoDetectUntrusted: true,
    runtimeLimits: { timeoutMs: 800, maxMemoryMb: 48 },
  },
};

/** 0.9.4 起預設租戶改為 'local'；舊資料庫只有 'default-tenant' 紀錄時沿用，避免經驗與待審事務消失 */
function detectLegacyTenant(store: KernelStore, domain: string): string | undefined {
  const tenants = new Set(
    [
      store.loadTransactions(domain),
      store.loadActions(domain),
      store.loadLessons?.(domain) ?? [],
      store.loadOutboxEffects(domain),
      store.loadObservations(domain),
      store.loadCandidates(domain),
      store.loadTools?.(domain) ?? [],
      store.loadSkills?.(domain) ?? [],
      store.loadWatermarks?.(domain) ?? [],
    ].flatMap((rows) => rows.map((row) => row.tenantId)),
  );
  return tenants.size === 1 && tenants.has('default-tenant') ? 'default-tenant' : undefined;
}

/**
 * 10 行內開箱即用的 Zero-Config 保護內核工廠：
 * 一次完成 Driver 建立、外部不可信欄位自動推導、宣告式 JSON 規則掛載、
 * 選配編譯期 Z3 邏輯一致性證明與 0-Token 自動結晶配置。
 */
export async function createGuardedKernel<TState = Record<string, unknown>>(
  options: CreateGuardedKernelOptions<TState>,
): Promise<GuardedKernelBundle<TState>> {
  const preset: GuardPresetName = options.preset ?? 'strict_write_guard';
  const defaults = PRESET_DEFAULTS[preset];
  const domain = options.domain?.trim() || 'app-state';

  if (!options.driver && options.initialState === undefined) {
    throw new Error('createGuardedKernel 需要提供 initialState 或自訂 driver');
  }

  const resolvedDbPath = options.dbPath ?? options.kernelOverrides?.dbPath;
  const overrideStore = options.kernelOverrides?.store;
  const ownStore =
    !overrideStore && resolvedDbPath && resolvedDbPath !== ':memory:'
      ? new SqliteKernelStore(resolvedDbPath)
      : undefined;
  const persistentStore = ownStore ?? overrideStore;

  const driver: StateDriver<TState> =
    options.driver ??
    (persistentStore instanceof SqliteKernelStore && persistentStore.dbPath !== ':memory:'
      ? new SqliteStateDriver<TState>({
          domain,
          store: persistentStore,
          initialState: structuredClone(options.initialState as TState),
        })
      : new InMemoryStateDriver<TState>({
          domain,
          initialState: structuredClone(options.initialState as TState),
        }));

  const tenantId =
    options.tenantId?.trim() ||
    (persistentStore && detectLegacyTenant(persistentStore, driver.domain)) ||
    'local';

  const sampleState = options.initialState;
  const shouldAutoDetect = options.autoDetectUntrusted ?? defaults.autoDetectUntrusted;
  const inferred = inferFieldLabelsFromSampleState(sampleState, {
    tenantId,
    autoDetect: shouldAutoDetect,
    untrustedPaths: options.untrustedPaths,
    excludePaths: options.excludeUntrustedPaths,
  });

  const declarativeRules = [
    ...(options.declarativeRules ?? []),
    ...(options.rules ?? []),
  ];
  const validators: StateValidator<TState>[] = [...(options.validators ?? [])];
  if (declarativeRules.length > 0) {
    validators.push(createDeclarativeRuleValidator<TState>(declarativeRules));
  }

  const generatedAlangSpecs: Array<{ name: string; source: string }> = [];
  const compiledAutoPacks: AlangRulePack[] = [];
  let alangVerificationStatus: AlangAutoVerifyStatus = 'not_requested';

  if (options.verifyRulesWithAlang && declarativeRules.length > 0) {
    for (let i = 0; i < declarativeRules.length; i += 1) {
      const spec = declarativeRules[i];
      const modName = toAlangIdent(`${domain}_rule_${i + 1}`, `auto_rule_${i + 1}`);
      const ruleName = toAlangIdent(`${spec.collectionPath}_rule`, `collection_rule_${i + 1}`);
      const source = emitAlangSpecFromDeclarativeRule({
        moduleName: modName,
        ruleName,
        spec,
        sampleState,
      });
      if (source) {
        generatedAlangSpecs.push({ name: modName, source });
      }
    }

    if (generatedAlangSpecs.length === 0) {
      alangVerificationStatus = 'skipped_no_numeric_rules';
    } else {
      try {
        for (const item of generatedAlangSpecs) {
          const pack = await AlangRulePack.compileFromSource(item.name, item.source);
          compiledAutoPacks.push(pack);
        }
        alangVerificationStatus = 'verified_with_z3';
      } catch (err) {
        for (const p of compiledAutoPacks) {
          await p.dispose();
        }
        compiledAutoPacks.length = 0;
        if (err instanceof AlangVerificationError) {
          // 規則本身存在邏輯矛盾或死條件，必須明確阻斷而非吞掉錯誤
          throw err;
        }
        const errCode = (err as NodeJS.ErrnoException | undefined)?.code;
        if (options.requireAlang || (errCode !== 'ENOENT' && !/ENOENT/i.test(String(err)))) {
          throw err;
        }
        alangVerificationStatus = 'skipped_binary_unavailable';
      }
    }
  }

  const mergedLimits: RuntimeLimits = {
    ...defaults.runtimeLimits,
    ...(options.runtimeLimits ?? {}),
    ...(options.sandboxFallbackMode ? { fallbackMode: options.sandboxFallbackMode } : {}),
  };

  const mergedFieldLabels: FieldLabelMap = {
    ...inferred.fieldLabels,
    ...(options.kernelOverrides?.fieldLabels ?? {}),
  };

  const hasUntrustedLabels = Object.keys(mergedFieldLabels).length > 0;

  const kernelOptions: StateKernelOptions<TState> = {
    ...options.kernelOverrides,
    driver,
    ...(ownStore ? { store: ownStore } : {}),
    governanceMode: options.governanceMode ?? defaults.governanceMode,
    rulePacks: [...(options.rulePacks ?? []), ...compiledAutoPacks],
    validators,
    dbPath: ownStore ? undefined : resolvedDbPath,
    crystallizationMode: options.crystallizationMode ?? defaults.crystallizationMode,
    crystallizationThreshold:
      options.crystallizationThreshold ?? defaults.crystallizationThreshold,
    actionMatchStrategy: options.kernelOverrides?.actionMatchStrategy ?? 'param_keys_unique',
    autoTelemetry: options.kernelOverrides?.autoTelemetry ?? true,
    fieldLabels: hasUntrustedLabels ? mergedFieldLabels : undefined,
    fieldLabelsResolver: shouldAutoDetect
      ? (liveState: TState) => ({
          ...inferFieldLabelsFromSampleState(liveState, {
            tenantId,
            autoDetect: true,
            untrustedPaths: options.untrustedPaths,
            excludePaths: options.excludeUntrustedPaths,
          }).fieldLabels,
          ...mergedFieldLabels,
        })
      : undefined,
    sanitizeUntrustedInContext:
      options.kernelOverrides?.sanitizeUntrustedInContext ??
      (hasUntrustedLabels || shouldAutoDetect),
    nonRetryableErrorCodes:
      options.nonRetryableErrorCodes ?? options.kernelOverrides?.nonRetryableErrorCodes,
    autoSupersedeOnFallback:
      options.autoSupersedeOnFallback ?? options.kernelOverrides?.autoSupersedeOnFallback,
    runtimeLimits: mergedLimits,
  };
  let kernel: StateKernel<TState>;
  try {
    kernel = new StateKernel<TState>(kernelOptions);
  } catch (err) {
    ownStore?.close();
    throw err;
  }

  const defaultActor: ActorContext =
    preset === 'mcp_readonly_inspector'
      ? {
          userId: 'app-inspector',
          tenantId,
          roles: ['viewer'],
          permissions: ['snapshot:read'],
          rlsScope: {},
        }
      : {
          userId: 'app-agent',
          tenantId,
          roles: ['editor'],
          permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
          rlsScope: {},
        };

  const approverActor: ActorContext = {
    userId: 'app-approver',
    tenantId,
    roles: ['editor', 'approver', 'admin'],
    permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
    rlsScope: {},
  };

  return {
    kernel,
    driver,
    store: kernel.store,
    preset,
    fieldLabels: mergedFieldLabels,
    detectedUntrustedPaths: inferred.allProtectedPaths,
    defaultActor,
    approverActor,
    generatedAlangSpecs,
    alangVerificationStatus,
    close: async () => {
      kernel.close();
      for (const p of compiledAutoPacks) {
        await p.dispose();
      }
    },
  };
}
