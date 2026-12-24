import { createHash, randomBytes } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, relative, resolve, sep } from 'node:path';
import { check_tool_call_firewall_gate } from '../../generated/tool_firewall.ts';
import { DEFAULT_MAX_JSON_DEPTH, assertMaxJsonDepth } from '../kernel/runtime.ts';
import { InMemoryKernelStore, SqliteKernelStore } from '../kernel/store.ts';
import type { KernelStore } from '../kernel/store.ts';
import type { KernelTransaction, OutboxEffectRecord, OutboxStatus } from '../kernel/types.ts';

// ============================================================================
// State-Loop Tool Firewall（5 行程式碼即可掛載的應用端 AI 工具防火牆）
// 支援任意 Node.js / MCP / OpenAI / Anthropic / Vercel AI SDK / Express / Hono 寫入工具：
//   1. 嚴格邊界 Schema（extra='forbid'、防 __proto__、NaN/Infinity/-0、bool 混充 number）
//   2. CaMeL 雙域汙點隔離（untrusted 外部文字自動進 Vault，阻斷間接注入搬運至高權參數）
//   3. A-Lang Ω Z3 證明閘門（check_tool_call_firewall_gate，零執行期 Z3 呼叫）
//   4. SQLite 物理 UNIQUE 冪等鎖＋超時未知態對帳（防重複扣款／重複下單）
//   5. 1 秒 Undo 補償 Token＋待人工簽核佇列（直連 Inspector UI）
// ============================================================================

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SECRET_FILE_PATTERNS: readonly RegExp[] = [
  /^\.env($|\.(?!example$|sample$|template$|dist$|defaults$|schema$))/i,
  /\.(pem|key|p12|pfx|jks|kdbx)$/i,
  /^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/i,
  /^(credentials|secrets?)\.(json|ya?ml|toml|txt)$/i,
  /^\.npmrc$/i,
  /^\.netrc$/i,
];

export type ToolFieldSchema =
  | {
      type: 'string';
      required?: boolean;
      minLength?: number;
      maxLength?: number;
      pattern?: string | RegExp;
      enum?: readonly string[];
      /** 標記為外部不可信自由文字（如信件、評論、備註），自動進 CaMeL Vault 遮罩 */
      untrusted?: boolean;
    }
  | {
      type: 'number';
      required?: boolean;
      min?: number;
      max?: number;
      integer?: boolean;
      /** 預設 true，嚴禁 NaN / Infinity / -Infinity */
      finite?: boolean;
    }
  | {
      type: 'boolean';
      required?: boolean;
    }
  | {
      type: 'path';
      required?: boolean;
      /** 限制路徑必位於指定工作區內（搭配 realpathSync.native 防 symlink 與 Windows 8.3 短路徑繞過） */
      workspaceRoot?: string;
      /** 是否允許存取 .env / *.pem / id_rsa 等敏感檔（預設 false） */
      allowSecretFiles?: boolean;
    };

export type ToolInputSchema = Record<string, ToolFieldSchema>;

export interface OpaqueUntrustedValue {
  readonly __opaqueUntrustedRef: true;
  readonly refId: string;
  readonly field: string;
  readonly sha256: string;
  readonly byteLength: number;
}

export interface ToolFirewallExecutionContext {
  readonly txId: string;
  readonly idempotencyKey: string;
  readonly approvedBy?: string;
  readonly untrustedVault: ReadonlyMap<string, string>;
  /** 以顯式白名單安全萃取 Vault 內的不可信欄位值 */
  declassifyUntrusted(
    refId: string,
    constraint: { kind: 'enum'; allowedValues: readonly string[] } | { kind: 'regex_bounded'; pattern: RegExp; maxLength: number },
  ): string;
}

export interface ToolFirewallReceipt<TInput = Record<string, unknown>, TResult = unknown> {
  readonly txId: string;
  readonly undoToken: string;
  readonly toolName: string;
  readonly idempotencyKey: string;
  readonly input: TInput;
  readonly result?: TResult;
  readonly status: 'in_flight' | 'executed' | 'compensated' | 'failed';
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface GuardToolOptions<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  name: string;
  inputSchema: ToolInputSchema;
  /** 預設 false（即 extra='forbid'，拒絕未宣告鍵） */
  allowExtraKeys?: boolean;
  /** 數值硬上限（超過即拒，無關核准） */
  valueCap?: { field: string; max: number };
  /** 人工核准門檻（超過即卡在 pending_approval 等待人類核准） */
  approvalThreshold?: { field: string; maxWithoutApproval: number };
  /** 冪等鍵函式（省略時自動以 toolName + canonical safeInput 雜湊生成） */
  idempotencyKey?: (safeInput: TInput) => string;
  /** 實際外部寫入／工具函式（不可信欄位已替換為 OpaqueUntrustedValue） */
  execute: (safeInput: TInput, ctx: ToolFirewallExecutionContext) => Promise<TResult> | TResult;
  /** 選配：1 秒 Undo 補償函式 */
  compensate?: (receipt: ToolFirewallReceipt<TInput, TResult>) => Promise<void> | void;
  /** 選配：前一次呼叫落入未知態時，呼叫此對帳函式決定是重播成功結果或確認未執行 */
  reconcile?: (
    receipt: ToolFirewallReceipt<TInput, TResult>,
  ) => Promise<
    | { resolved: true; result: TResult }
    | { resolved: false; reason: string; confirmedNotExecuted?: boolean }
  >;
  /**
   * 選配（預設永遠回傳 false — Fail-Closed）：
   * 僅當呼叫端能百分百確定某錯誤發生在外部副作用送出前（絕無重複扣款/重複寫入風險）時，
   * 才可回傳 true 允許同一 idempotencyKey 進行原子搶鎖重試；否則一律鎖定未知態，必須走 reconcile() 或換新 key。
   */
  isSafeToRetryWithoutReconcile?: (err: unknown) => boolean;
  /** 選配：若為純唯讀查詢工具，開啟 0-Token 確定性結果快取 */
  cacheable?: boolean;
}

export interface GuardToolCallMeta {
  actorId?: string;
  humanApproved?: boolean;
  approvedBy?: string;
  /** 強制覆寫單次冪等鍵（如外部交易單號） */
  idempotencyKey?: string;
}

export type GuardToolResult<TResult = unknown> =
  | {
      ok: true;
      status: 'executed' | 'replayed_idempotent' | 'cached_zero_token';
      txId: string;
      undoToken: string;
      idempotencyKey: string;
      result: TResult;
      cached: boolean;
    }
  | {
      ok: false;
      status: 'blocked' | 'pending_approval' | 'unknown_state_in_flight' | 'execution_error';
      txId: string;
      idempotencyKey?: string;
      issues: string[];
      error: string;
    };

export interface CreateToolFirewallOptions {
  domain?: string;
  tenantId?: string;
  /** SQLite 持久化路徑；省略或 ':memory:' 時使用記憶體模式 */
  dbPath?: string;
  store?: KernelStore;
  /** 全域預設不可信欄位名稱清單 */
  untrustedFields?: string[];
  /** 全域預設工作區根目錄（供 type: 'path' 欄位共用） */
  workspaceRoot?: string;
  /** 全域預設數值硬上限 */
  valueCap?: { field: string; max: number };
  /** 全域預設人工核准門檻 */
  approvalThreshold?: { field: string; maxWithoutApproval: number };
}

export interface GuardedToolHandle<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  readonly name: string;
  (rawInput: unknown, meta?: GuardToolCallMeta): Promise<GuardToolResult<TResult>>;
  /** 依先前 pending_approval 回傳之 txId，經人類審批後放行執行 */
  approveAndExecute(txId: string, approvedBy: string): Promise<GuardToolResult<TResult>>;
}

export interface ToolFirewall {
  readonly domain: string;
  readonly store: KernelStore;
  guardTool<
    TInput extends Record<string, unknown> = Record<string, unknown>,
    TResult = unknown,
  >(options: GuardToolOptions<TInput, TResult>): GuardedToolHandle<TInput, TResult>;
  /** 以執行回傳之 undoToken 觸發 1 秒補償回滾（冪等防重複補償） */
  undo(undoToken: string, reason?: string): Promise<{ ok: true; txId: string } | { ok: false; error: string }>;
  /** 列出目前待人工核准或歷史工具執行交易 */
  listTransactions(): KernelTransaction<unknown>[];
  close(): void;
}

function canonicalJson(value: unknown, _depth = 0): string {
  if (_depth === 0) {
    assertMaxJsonDepth(value, DEFAULT_MAX_JSON_DEPTH, 'toolInput');
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v, _depth + 1)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k], _depth + 1)}`).join(',')}}`;
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

/** 檢查是否包含 Windows NTFS Alternate Data Stream 語法（如 `.env::$DATA`、`secret.key:stream`） */
export function hasNtfsAdsSyntax(filePath: string): boolean {
  const trimmed = filePath.trim();
  // 允許開頭 Windows 磁碟機代號（C:\...）或 \\?\C:\...，其後路徑區段絕不可含冒號
  const withoutExtendedPrefix = trimmed.replace(/^\\\\[?.]\\/, '');
  const withoutDrive = withoutExtendedPrefix.replace(/^[A-Za-z]:/, '');
  return withoutDrive.includes(':');
}

function stripNtfsAdsSuffix(segment: string): string {
  const idx = segment.indexOf(':');
  return idx >= 0 ? segment.slice(0, idx) : segment;
}

export function resolveCanonicalPath(targetPath: string): string {
  const abs = resolve(targetPath);
  if (existsSync(abs)) {
    try {
      return typeof realpathSync.native === 'function' ? realpathSync.native(abs) : realpathSync(abs);
    } catch {
      return abs;
    }
  }
  // 檔案尚未建立時，沿父層目錄展開實體路徑（防 symlink / Windows 8.3 短路徑）
  const parts: string[] = [];
  let cursor = abs;
  while (!existsSync(cursor)) {
    const parent = resolve(cursor, '..');
    if (parent === cursor) break;
    parts.unshift(basename(cursor));
    cursor = parent;
  }
  let realBase = cursor;
  if (existsSync(cursor)) {
    try {
      realBase = typeof realpathSync.native === 'function' ? realpathSync.native(cursor) : realpathSync(cursor);
    } catch {
      realBase = cursor;
    }
  }
  return resolve(realBase, ...parts);
}

const PROTECTED_GOVERNANCE_FILES = new Set(['project.json', 'policy.json']);

export function isSensitiveSecretFile(filePath: string): boolean {
  if (hasNtfsAdsSyntax(filePath)) return true;
  const normalized = filePath.replace(/\\/g, '/');
  const rawSegments = normalized.split('/').filter(Boolean);
  const segments = rawSegments.map((s) => stripNtfsAdsSuffix(s));
  const leaf = segments[segments.length - 1] ?? '';
  if (SECRET_FILE_PATTERNS.some((rx) => rx.test(leaf))) return true;
  if (segments.some((s) => s.toLowerCase() === '.ssh' || s.toLowerCase() === '.aws')) return true;
  // 保護工作區內部 State-Loop 治理設定與帳本，防受攻陷 Agent 竄改 .state-loop/project.json 洗白規則
  const slIdx = segments.findIndex((s) => s.toLowerCase() === '.state-loop');
  if (slIdx !== -1 && slIdx < segments.length - 1) {
    const leafLower = leaf.toLowerCase();
    if (
      PROTECTED_GOVERNANCE_FILES.has(leafLower) ||
      /\.sqlite(?:-(?:wal|shm|journal))?$/i.test(leafLower)
    ) {
      return true;
    }
  }
  return false;
}

export function isPathWithinRoot(rootDir: string, targetPath: string): boolean {
  if (hasNtfsAdsSyntax(targetPath)) return false;
  const realRoot = resolveCanonicalPath(rootDir);
  const realTarget = resolveCanonicalPath(targetPath);
  const rel = relative(realRoot, realTarget);
  if (rel === '') return true;
  if (isAbsolute(rel)) return false;
  if (rel === '..' || rel.startsWith(`..${sep}`) || rel.startsWith('../') || rel.startsWith('..\\')) {
    return false;
  }
  return true;
}

function hasForbiddenKeys(obj: object): boolean {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
  }
  const proto = Object.getPrototypeOf(obj);
  return proto !== Object.prototype && proto !== null;
}

function extractToolTaintTokens(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const out: string[] = [];
  if (trimmed.length >= 4) out.push(trimmed);
  const entityRx =
    /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/[^\s"'<>]+|\b(?:ACCT|IBAN|WIRE|INV|PO|KEY|TOK|SECRET)[-_][A-Za-z0-9_-]{3,}\b)/gi;
  for (const m of trimmed.matchAll(entityRx)) {
    if (m[0] && m[0].length >= 6) out.push(m[0]);
  }
  return out;
}

const DECLASSIFY_FORBIDDEN_CHARS_RE =
  /[\r\n\u0000-\u001f\u007f\u0085\u00ad\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/u;
const DECLASSIFY_TAG_BLOCK_RE = /[\u{E0000}-\u{E007F}]/u;

const MAX_PENDING_DRAFTS_CACHE = 1000;
const MAX_READ_CACHE_ENTRIES = 500;
const MAX_CROSS_CALL_TAINT_ENTITIES = 128;

/**
 * 建立應用端 AI 工具防火牆（支援共享 SQLite 帳本、跨工具冪等防重、CaMeL 汙點隔離與 1 秒 Undo）。
 */
export function createToolFirewall(options: CreateToolFirewallOptions = {}): ToolFirewall {
  const domain = options.domain?.trim() || 'tool-firewall';
  const tenantId = options.tenantId?.trim() || 'default';
  const globalUntrusted = new Set(options.untrustedFields ?? []);
  const ownsStore = !options.store;
  const store: KernelStore =
    options.store ??
    (options.dbPath && options.dbPath !== ':memory:'
      ? new SqliteKernelStore(options.dbPath)
      : new InMemoryKernelStore());

  const compensators = new Map<string, (receipt: ToolFirewallReceipt<any, any>) => Promise<void> | void>();
  const pendingDrafts = new Map<
    string,
    {
      toolName: string;
      rawInput: unknown;
      meta: GuardToolCallMeta;
    }
  >();
  const readCache = new Map<string, { result: unknown; txId: string; undoToken: string; idempotencyKey: string }>();
  const inFlightReads = new Map<string, Promise<GuardToolResult<unknown>>>();
  const localInFlightEffects = new Set<string>();
  const lastCommittedKeyByTool = new Map<string, string>();
  const crossCallUntrustedEntities = new Set<string>();

  const runAtomic = <T>(fn: () => T): T => (store.runAtomic ? store.runAtomic(fn) : fn());

  const loadOutboxByKey = (scopedKey: string): OutboxEffectRecord | undefined => {
    if (store.loadOutboxEffectByKey) {
      const hit = store.loadOutboxEffectByKey(domain, tenantId, scopedKey);
      return hit && !hit.isCompensation ? hit : undefined;
    }
    return store
      .loadOutboxEffects(domain, { tenantId })
      .find((e) => e.idempotencyKey === scopedKey && !e.isCompensation);
  };

  const loadOutboxById = (effectId: string): OutboxEffectRecord | undefined => {
    if (store.loadOutboxEffectById) {
      const hit = store.loadOutboxEffectById(effectId);
      return hit && hit.domain === domain && hit.tenantId === tenantId && !hit.isCompensation
        ? hit
        : undefined;
    }
    return store
      .loadOutboxEffects(domain, { tenantId })
      .find((e) => e.effectId === effectId && !e.isCompensation);
  };

  const transitionOutbox = (
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean => {
    if (store.transitionOutboxStatus) {
      return store.transitionOutboxStatus(effectId, expectedStatuses, nextRecord);
    }
    return runAtomic(() => {
      const cur = loadOutboxById(effectId);
      if (!cur || !expectedStatuses.includes(cur.status)) return false;
      store.saveOutboxEffect(nextRecord);
      return true;
    });
  };

  const rememberPendingDraft = (
    txId: string,
    entry: { toolName: string; rawInput: unknown; meta: GuardToolCallMeta },
  ): void => {
    pendingDrafts.set(txId, entry);
    while (pendingDrafts.size > MAX_PENDING_DRAFTS_CACHE) {
      const oldest = pendingDrafts.keys().next().value;
      if (!oldest) break;
      pendingDrafts.delete(oldest);
    }
  };

  const rememberReadCache = (
    cacheKey: string,
    entry: { result: unknown; txId: string; undoToken: string; idempotencyKey: string },
  ): void => {
    readCache.set(cacheKey, entry);
    while (readCache.size > MAX_READ_CACHE_ENTRIES) {
      const oldest = readCache.keys().next().value;
      if (!oldest) break;
      readCache.delete(oldest);
    }
  };

  const persistTx = (tx: KernelTransaction<unknown>): void => {
    store.saveTransaction(tx);
  };

  const guardToolImpl = <
    TInput extends Record<string, unknown> = Record<string, unknown>,
    TResult = unknown,
  >(
    toolOpts: GuardToolOptions<TInput, TResult>,
  ): GuardedToolHandle<TInput, TResult> => {
    const toolName = toolOpts.name.trim();
    if (!toolName) {
      throw new Error('guardTool 必須提供非空的 name');
    }
    if (toolOpts.compensate) {
      compensators.set(toolName, toolOpts.compensate);
    }

    const effectiveValueCap = toolOpts.valueCap ?? options.valueCap;
    const effectiveApproval = toolOpts.approvalThreshold ?? options.approvalThreshold;

    const invoke = async (
      rawInput: unknown,
      meta: GuardToolCallMeta = {},
    ): Promise<GuardToolResult<TResult>> => {
      const now = new Date().toISOString();
      const txId = `fw-${Date.now()}-${randomBytes(4).toString('hex')}`;
      const issues: string[] = [];

      let schemaValid = true;
      let taintClean = true;
      let blockedPath = false;
      let withinCap = true;
      let requiresApproval = false;
      const humanApproved = meta.humanApproved === true;

      const safeInput: Record<string, unknown> = {};
      const untrustedVault = new Map<string, string>();
      const rawUntrustedValues: string[] = [];
      const trustedStrings: Array<{ field: string; value: string }> = [];

      // 1. 嚴格輸入邊界檢核（extra='forbid'、防 prototype pollution / NaN / Inf / bool 混充）
      if (
        rawInput === null ||
        typeof rawInput !== 'object' ||
        Array.isArray(rawInput) ||
        hasForbiddenKeys(rawInput)
      ) {
        schemaValid = false;
        issues.push('E_TOOL_SCHEMA_INVALID: 輸入必須為純 JSON 物件且不可含危險原型鍵');
      } else {
        const inputObj = rawInput as Record<string, unknown>;
        const declaredKeys = new Set(Object.keys(toolOpts.inputSchema));

        for (const key of Object.keys(inputObj)) {
          if (FORBIDDEN_KEYS.has(key)) {
            schemaValid = false;
            issues.push(`E_TOOL_SCHEMA_INVALID: 禁止原型屬性鍵 "${key}"`);
            continue;
          }
          if (!declaredKeys.has(key) && toolOpts.allowExtraKeys !== true) {
            schemaValid = false;
            issues.push(`E_TOOL_SCHEMA_INVALID: 未宣告的未知欄位 "${key}"（extra=forbid）`);
          }
        }

        for (const [field, spec] of Object.entries(toolOpts.inputSchema)) {
          const hasField = Object.prototype.hasOwnProperty.call(inputObj, field);
          const val = hasField ? inputObj[field] : undefined;

          if (val === undefined) {
            if (spec.required !== false) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 缺少必填欄位 "${field}"`);
            }
            continue;
          }

          if (spec.type === 'number') {
            if (typeof val !== 'number') {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 必須為 number（拒絕 ${typeof val}）`);
              continue;
            }
            // 無論 finite 旗標為何，永遠嚴格拒絕 NaN，防範 NaN 同時繞過 min/max/valueCap/approvalThreshold
            if (Number.isNaN(val)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 不可為 NaN`);
              continue;
            }
            const requireFinite = spec.finite !== false;
            if (requireFinite && !Number.isFinite(val)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 不可為 NaN 或 Infinity`);
              continue;
            }
            const normalizedNum = Object.is(val, -0) ? 0 : val;
            if (spec.integer && !Number.isSafeInteger(normalizedNum)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 必須為安全整數`);
              continue;
            }
            if (spec.min !== undefined && normalizedNum < spec.min) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" (${normalizedNum}) 小於下限 ${spec.min}`);
              continue;
            }
            if (spec.max !== undefined && normalizedNum > spec.max) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" (${normalizedNum}) 超過上限 ${spec.max}`);
              continue;
            }
            safeInput[field] = normalizedNum;
          } else if (spec.type === 'boolean') {
            if (typeof val !== 'boolean') {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 必須為嚴格 boolean`);
              continue;
            }
            safeInput[field] = val;
          } else if (spec.type === 'string') {
            if (typeof val !== 'string') {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 必須為 string`);
              continue;
            }
            if (val.includes('\0')) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 不可包含空位元組`);
              continue;
            }
            if (spec.minLength !== undefined && val.length < spec.minLength) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 長度不足 ${spec.minLength}`);
              continue;
            }
            if (spec.maxLength !== undefined && val.length > spec.maxLength) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 長度超過 ${spec.maxLength}`);
              continue;
            }
            if (spec.enum && !spec.enum.includes(val)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 不在允許列舉內`);
              continue;
            }
            if (spec.pattern) {
              // 剝離 g/y 狀態性旗標，避免 RegExp.lastIndex 在連續呼叫間污染造成合法輸入交替被拒
              const rx =
                typeof spec.pattern === 'string'
                  ? new RegExp(spec.pattern)
                  : new RegExp(spec.pattern.source, spec.pattern.flags.replace(/[gy]/g, ''));
              if (!rx.test(val)) {
                schemaValid = false;
                issues.push(`E_TOOL_SCHEMA_INVALID: 欄位 "${field}" 格式不符`);
                continue;
              }
            }

            const isUntrusted = spec.untrusted === true || globalUntrusted.has(field);
            if (isUntrusted) {
              const contentHash = sha256Hex(val);
              const refId = `vault-${sha256Hex(`${field}:${contentHash}`).slice(0, 12)}`;
              untrustedVault.set(refId, val);
              for (const tok of extractToolTaintTokens(val)) {
                rawUntrustedValues.push(tok);
              }
              const entityRx =
                /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/[^\s"'<>]+|\b(?:ACCT|IBAN|WIRE|SECRET)[-_][A-Za-z0-9_-]{4,}\b)/gi;
              for (const m of val.matchAll(entityRx)) {
                if (m[0] && m[0].length >= 8) {
                  crossCallUntrustedEntities.add(m[0]);
                  while (crossCallUntrustedEntities.size > MAX_CROSS_CALL_TAINT_ENTITIES) {
                    const oldest = crossCallUntrustedEntities.values().next().value;
                    if (!oldest) break;
                    crossCallUntrustedEntities.delete(oldest);
                  }
                }
              }
              const opaque: OpaqueUntrustedValue = {
                __opaqueUntrustedRef: true,
                refId,
                field,
                sha256: contentHash,
                byteLength: Buffer.byteLength(val, 'utf8'),
              };
              safeInput[field] = opaque;
            } else {
              safeInput[field] = val;
              trustedStrings.push({ field, value: val });
            }
          } else if (spec.type === 'path') {
            if (typeof val !== 'string' || val.trim().length === 0 || val.includes('\0')) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: 路徑欄位 "${field}" 格式無效`);
              continue;
            }
            const root = spec.workspaceRoot ?? options.workspaceRoot;
            const resolvedPath = root ? resolve(root, val) : resolve(val);
            const canonicalPath = resolveCanonicalPath(resolvedPath);
            if (hasNtfsAdsSyntax(val) || hasNtfsAdsSyntax(resolvedPath)) {
              blockedPath = true;
              issues.push(`E_BLOCKED_PATH: 欄位 "${field}" (${val}) 包含禁止的 NTFS 替代資料流語法`);
            }
            if (root && !isPathWithinRoot(root, resolvedPath)) {
              blockedPath = true;
              issues.push(`E_BLOCKED_PATH: 欄位 "${field}" (${val}) 超出允許工作區邊界`);
            }
            // 同時核驗原始路徑與 realpath 展開後之真實路徑，徹底封堵工作區內 Symlink / Junction 繞過
            if (
              spec.allowSecretFiles !== true &&
              (isSensitiveSecretFile(resolvedPath) || isSensitiveSecretFile(canonicalPath))
            ) {
              blockedPath = true;
              issues.push(`E_BLOCKED_PATH: 欄位 "${field}" (${val}) 嘗試存取敏感憑證檔案`);
            }
            safeInput[field] = canonicalPath;
            trustedStrings.push({ field, value: val });
            if (canonicalPath !== val) {
              trustedStrings.push({ field, value: canonicalPath });
            }
          }
        }
      }

      // 2. CaMeL 汙點邊界檢核：防止不可信外部原文或高識別實體被搬運／注入到高權信任字串或路徑參數
      if (trustedStrings.length > 0 && (rawUntrustedValues.length > 0 || crossCallUntrustedEntities.size > 0)) {
        for (const trusted of trustedStrings) {
          let violated = false;
          for (const raw of rawUntrustedValues) {
            if (
              (raw.length >= 4 && trusted.value.trim() === raw) ||
              (raw.length >= 6 && trusted.value.includes(raw))
            ) {
              violated = true;
              break;
            }
          }
          if (!violated && crossCallUntrustedEntities.size > 0) {
            for (const entity of crossCallUntrustedEntities) {
              if (trusted.value.includes(entity)) {
                violated = true;
                break;
              }
            }
          }
          if (violated) {
            taintClean = false;
            issues.push(
              `E_TAINT_BOUNDARY_VIOLATION: 信任參數 "${trusted.field}" 夾帶未去汙點之外部原文`,
            );
          }
        }
      }

      // 3. 數值上限與人工核准門檻判定
      if (effectiveValueCap) {
        const capVal = safeInput[effectiveValueCap.field];
        if (typeof capVal === 'number' && capVal > effectiveValueCap.max) {
          withinCap = false;
          issues.push(
            `E_VALUE_CAP_EXCEEDED: 欄位 "${effectiveValueCap.field}" (${capVal}) 超過硬上限 ${effectiveValueCap.max}`,
          );
        }
      }
      if (effectiveApproval) {
        const appVal = safeInput[effectiveApproval.field];
        if (typeof appVal === 'number' && appVal > effectiveApproval.maxWithoutApproval) {
          requiresApproval = true;
        }
      }

      // 4. 計算冪等鍵（依 toolName 作用域隔離，防止不同工具傳入相同外部 key 互相誤重播）
      const explicitMetaKey = meta.idempotencyKey?.trim() || '';
      const hasCustomKeyFn = typeof toolOpts.idempotencyKey === 'function';
      const isAutoContentHashKey = !explicitMetaKey && !hasCustomKeyFn;
      let idempotencyKey = explicitMetaKey;
      if (!idempotencyKey && schemaValid) {
        idempotencyKey = hasCustomKeyFn
          ? toolOpts.idempotencyKey!(safeInput as TInput).trim()
          : `${toolName}:${sha256Hex(canonicalJson(safeInput)).slice(0, 24)}`;
      }
      const idempotencyKeyPresent = idempotencyKey.length > 0;
      const scopedStorageBaseKey = `${toolName}::${idempotencyKey}`;

      // 5. 呼叫 A-Lang Ω Z3 證明生成之確定性防火牆閘門
      const gateRes = check_tool_call_firewall_gate({
        schema_valid: schemaValid,
        taint_boundary_clean: taintClean,
        idempotency_key_present: idempotencyKeyPresent,
        within_value_cap: withinCap,
        requires_approval: requiresApproval,
        human_approved: humanApproved,
        is_blocked_path: blockedPath,
      });

      if (!gateRes.ok) {
        const combinedIssues = Array.from(new Set([...issues, ...gateRes.errors]));
        const isOnlyApprovalPending =
          gateRes.errors.length === 1 && gateRes.errors[0] === 'E_HUMAN_APPROVAL_REQUIRED';

        // 深度凍結原始輸入快照，杜絕簽核前竄改記憶體物件參照 TOCTOU，同時寫入 SQLite 支援跨行程核准
        const frozenRawInput = isOnlyApprovalPending ? structuredClone(rawInput) : undefined;
        const frozenMeta: GuardToolCallMeta = {
          actorId: meta.actorId,
          idempotencyKey,
        };

        const txRecord: KernelTransaction<unknown> = {
          txId,
          domain,
          tenantId,
          actorUserId: meta.actorId ?? 'tool-caller',
          goal: `tool:${toolName}`,
          mode: isOnlyApprovalPending ? 'approval_gate' : 'direct_tx',
          sourceCode: `tool:${toolName}`,
          params: structuredClone(safeInput),
          status: isOnlyApprovalPending ? 'staged' : 'failed',
          baseVersion: 0,
          nextVersion: 0,
          requiresApproval: isOnlyApprovalPending,
          beforeState: { toolName, safeInput },
          afterState: isOnlyApprovalPending
            ? { toolName, safeInput, rawInput: frozenRawInput, meta: frozenMeta, idempotencyKey }
            : undefined,
          diffPaths: [],
          tokensUsed: 0,
          validation: {
            ok: false,
            issues: combinedIssues.map((code) => ({
              code,
              path: toolName,
              message: code,
              severity: 'error',
            })),
          },
          error: combinedIssues.join('; '),
          createdAt: now,
          updatedAt: now,
        };
        persistTx(txRecord);

        if (isOnlyApprovalPending) {
          rememberPendingDraft(txId, { toolName, rawInput: frozenRawInput, meta: frozenMeta });
          return {
            ok: false,
            status: 'pending_approval',
            txId,
            idempotencyKey,
            issues: combinedIssues,
            error: `操作 "${toolName}" 超過免核准門檻，已暫存於草稿 ${txId} 等待人工審批`,
          };
        }

        return {
          ok: false,
          status: 'blocked',
          txId,
          idempotencyKey: idempotencyKey || undefined,
          issues: combinedIssues,
          error: combinedIssues.join('; '),
        };
      }

      // 6. 純唯讀工具 0-Token 確定性快取＋Single-Flight 去重（不搶佔寫入型 Outbox 鎖，支援高併發查詢）
      if (toolOpts.cacheable) {
        const cacheKey = `${toolName}:${sha256Hex(canonicalJson(safeInput))}`;
        const hit = readCache.get(cacheKey);
        if (hit) {
          return {
            ok: true,
            status: 'cached_zero_token',
            txId: hit.txId,
            undoToken: hit.undoToken,
            idempotencyKey: hit.idempotencyKey,
            result: structuredClone(hit.result) as TResult,
            cached: true,
          };
        }
        const pendingRead = inFlightReads.get(cacheKey);
        if (pendingRead) {
          const shared = (await pendingRead) as GuardToolResult<TResult>;
          if (shared.ok) {
            return {
              ...shared,
              status: 'cached_zero_token',
              result: structuredClone(shared.result),
              cached: true,
            };
          }
          return shared;
        }

        const readUndoToken = `read-${sha256Hex(`${txId}:${cacheKey}`).slice(0, 16)}`;
        const readExecCtx: ToolFirewallExecutionContext = {
          txId,
          idempotencyKey,
          approvedBy: meta.approvedBy,
          untrustedVault,
          declassifyUntrusted(refId, constraint) {
            const raw = untrustedVault.get(refId);
            if (raw === undefined) {
              throw new Error(`E_VAULT_REF_NOT_FOUND: 找不到不可信引用 "${refId}"`);
            }
            if (DECLASSIFY_FORBIDDEN_CHARS_RE.test(raw) || DECLASSIFY_TAG_BLOCK_RE.test(raw)) {
              throw new Error('E_DECLASSIFY_DENIED: 偵測到控制字元、換行或隱形 Unicode 字元');
            }
            if (constraint.kind === 'enum') {
              if (!constraint.allowedValues.includes(raw)) {
                throw new Error('E_DECLASSIFY_DENIED: 值不在允許白名單內');
              }
              return raw;
            }
            const anchored = new RegExp(
              `^(?:${constraint.pattern.source})$`,
              constraint.pattern.flags.replace(/[gy]/g, ''),
            );
            if (raw.length > constraint.maxLength || !anchored.test(raw)) {
              throw new Error('E_DECLASSIFY_DENIED: 值不符去汙點正則或長度限制');
            }
            return raw;
          },
        };

        const promise = (async (): Promise<GuardToolResult<TResult>> => {
          try {
            const result = await toolOpts.execute(structuredClone(safeInput) as TInput, readExecCtx);
            rememberReadCache(cacheKey, {
              result: structuredClone(result),
              txId,
              undoToken: readUndoToken,
              idempotencyKey,
            });
            return {
              ok: true,
              status: 'executed',
              txId,
              undoToken: readUndoToken,
              idempotencyKey,
              result,
              cached: false,
            };
          } catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            return {
              ok: false,
              status: 'execution_error',
              txId,
              idempotencyKey,
              issues: ['E_TOOL_EXECUTION_FAILED'],
              error: errMsg,
            };
          } finally {
            inFlightReads.delete(cacheKey);
          }
        })();
        inFlightReads.set(cacheKey, promise as Promise<GuardToolResult<unknown>>);
        return promise;
      }

      // 7. 物理冪等鎖檢查（Fail-Closed：防重複付款／重複寫入與併發穿透，並依 toolName + tenantId 隔離）
      type OutboxClaimResult =
        | { kind: 'acquired'; effectId: string; storageKey: string; attempts: number }
        | { kind: 'existing'; record: OutboxEffectRecord; storageKey: string };

      const claimResult: OutboxClaimResult = runAtomic(() => {
        let storageKey = scopedStorageBaseKey;
        let match = loadOutboxByKey(storageKey);

        // 若使用自動內容雜湊鍵，當舊紀錄已補償（undo）或中間已發生其他狀態變更（A -> B -> A），
        // 自動推進新世代鍵，避免把寫入冪等與純快取混淆導致合法回歸更新永久變磚
        if (match && isAutoContentHashKey) {
          const lastKeyForTool = lastCommittedKeyByTool.get(toolName);
          const hadInterveningMutation =
            Boolean(lastKeyForTool && lastKeyForTool !== storageKey);
          if (match.status === 'compensated' || (match.status === 'delivered' && hadInterveningMutation)) {
            let gen = 2;
            while (gen < 10_000) {
              const candidateKey = `${scopedStorageBaseKey}#g${gen}`;
              const cand = loadOutboxByKey(candidateKey);
              if (!cand) {
                storageKey = candidateKey;
                match = undefined;
                break;
              }
              if (
                cand.status === 'compensated' ||
                (cand.status === 'delivered' && lastKeyForTool && lastKeyForTool !== candidateKey)
              ) {
                gen += 1;
                continue;
              }
              storageKey = candidateKey;
              match = cand;
              break;
            }
          }
        }

        if (match) {
          // 僅當先前的失敗被明確標記為可安全重試（failed_retryable）時，才原子搶鎖推進至 pending
          if (match.status === 'failed_retryable') {
            const retryAttempts = match.attempts + 1;
            const retryReceipt: ToolFirewallReceipt<TInput, TResult> = {
              txId,
              undoToken: match.effectId,
              toolName,
              idempotencyKey,
              input: structuredClone(safeInput) as TInput,
              status: 'in_flight',
              createdAt: match.createdAt,
              updatedAt: now,
            };
            const claimed = transitionOutbox(match.effectId, ['failed_retryable'], {
              ...match,
              txId,
              status: 'pending',
              attempts: retryAttempts,
              payload: retryReceipt,
              updatedAt: now,
            });
            if (claimed) {
              return { kind: 'acquired', effectId: match.effectId, storageKey, attempts: retryAttempts };
            }
            const refreshed = loadOutboxById(match.effectId) ?? match;
            return { kind: 'existing', record: refreshed, storageKey };
          }
          return { kind: 'existing', record: match, storageKey };
        }

        const undoToken = `undo-${sha256Hex(`${txId}:${storageKey}`).slice(0, 16)}`;
        const initialReceipt: ToolFirewallReceipt<TInput, TResult> = {
          txId,
          undoToken,
          toolName,
          idempotencyKey,
          input: structuredClone(safeInput) as TInput,
          status: 'in_flight',
          createdAt: now,
          updatedAt: now,
        };
        const record: OutboxEffectRecord = {
          effectId: undoToken,
          idempotencyKey: storageKey,
          txId,
          domain,
          tenantId,
          version: 1,
          effectName: toolName,
          isCompensation: false,
          status: 'pending',
          attempts: 1,
          maxAttempts: 1,
          payload: initialReceipt,
          createdAt: now,
          updatedAt: now,
        };
        store.saveOutboxEffect(record);
        return { kind: 'acquired', effectId: undoToken, storageKey, attempts: 1 };
      });

      if (claimResult.kind === 'existing') {
        const existingOutbox = claimResult.record;
        const prevReceipt = existingOutbox.payload as ToolFirewallReceipt<TInput, TResult>;
        if (existingOutbox.status === 'delivered' || existingOutbox.status === ('dispatched' as OutboxEffectRecord['status'])) {
          return {
            ok: true,
            status: 'replayed_idempotent',
            txId: existingOutbox.txId,
            undoToken: existingOutbox.effectId,
            idempotencyKey,
            result: structuredClone(prevReceipt.result) as TResult,
            cached: true,
          };
        }
        if (existingOutbox.status === 'pending') {
          // 若同進程仍在執行中，或無法搶下單飛對帳鎖，拒絕提前誤觸或併發踩踏 reconcile()
          if (toolOpts.reconcile && !localInFlightEffects.has(existingOutbox.effectId)) {
            const acquiredReconcile = transitionOutbox(existingOutbox.effectId, ['pending'], {
              ...existingOutbox,
              status: 'reconciling',
              updatedAt: new Date().toISOString(),
            });
            if (acquiredReconcile) {
              try {
                const reconciled = await toolOpts.reconcile(prevReceipt);
                if (reconciled.resolved) {
                  const updatedAt = new Date().toISOString();
                  const updatedReceipt: ToolFirewallReceipt<TInput, TResult> = {
                    ...prevReceipt,
                    result: reconciled.result,
                    status: 'executed',
                    updatedAt,
                  };
                  const committed = transitionOutbox(existingOutbox.effectId, ['reconciling'], {
                    ...existingOutbox,
                    status: 'delivered',
                    payload: updatedReceipt,
                    updatedAt,
                  });
                  if (committed) {
                    lastCommittedKeyByTool.set(toolName, claimResult.storageKey);
                    return {
                      ok: true,
                      status: 'replayed_idempotent',
                      txId: existingOutbox.txId,
                      undoToken: existingOutbox.effectId,
                      idempotencyKey,
                      result: structuredClone(reconciled.result) as TResult,
                      cached: true,
                    };
                  }
                } else {
                  const updatedAt = new Date().toISOString();
                  const nextStatus: OutboxStatus =
                    reconciled.confirmedNotExecuted === true ? 'failed_retryable' : 'pending';
                  transitionOutbox(existingOutbox.effectId, ['reconciling'], {
                    ...existingOutbox,
                    status: nextStatus,
                    lastError: reconciled.reason,
                    updatedAt,
                  });
                }
              } catch (recErr) {
                const recMsg = recErr instanceof Error ? recErr.message : String(recErr);
                transitionOutbox(existingOutbox.effectId, ['reconciling'], {
                  ...existingOutbox,
                  status: 'pending',
                  lastError: recMsg,
                  updatedAt: new Date().toISOString(),
                });
                return {
                  ok: false,
                  status: 'unknown_state_in_flight',
                  txId: existingOutbox.txId,
                  idempotencyKey,
                  issues: ['E_RECONCILE_FAILED_UNKNOWN_STATE'],
                  error: `對帳函式 reconcile() 執行失敗（${recMsg}），維持 Fail-Closed 未知態`,
                };
              }
            }
          }
          return {
            ok: false,
            status: 'unknown_state_in_flight',
            txId: existingOutbox.txId,
            idempotencyKey,
            issues: ['E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE'],
            error: `冪等鍵 "${idempotencyKey}" 前次執行結果未知（in_flight），為防止重複扣款／重複寫入，拒絕盲目重送；請先透過 reconcile() 對帳或改用新冪等鍵`,
          };
        }
        if (existingOutbox.status === 'reconciling' || existingOutbox.status === 'compensating') {
          return {
            ok: false,
            status: 'unknown_state_in_flight',
            txId: existingOutbox.txId,
            idempotencyKey,
            issues: ['E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE'],
            error: `冪等鍵 "${idempotencyKey}" 目前正處於 ${existingOutbox.status} 鎖定狀態，禁止併發重送`,
          };
        }
        // Fail-Closed：任何已終止之非成功狀態（dead_letter / compensated 等）皆禁止盲目重跑
        return {
          ok: false,
          status: 'blocked',
          txId: existingOutbox.txId,
          idempotencyKey,
          issues: ['E_IDEMPOTENCY_KEY_TERMINAL_LOCKED'],
          error: `冪等鍵 "${idempotencyKey}" 已鎖定於終止狀態 (${existingOutbox.status})，禁止重複執行外部副作用`,
        };
      }

      const activeUndoToken = claimResult.effectId;
      const activeStorageKey = claimResult.storageKey;
      const activeAttempts = claimResult.attempts;
      localInFlightEffects.add(activeUndoToken);

      // 8. 執行真實外部工具（搭配顯式白名單＋控制字元封堵＋整串錨定去汙點函式）
      const execCtx: ToolFirewallExecutionContext = {
        txId,
        idempotencyKey,
        approvedBy: meta.approvedBy,
        untrustedVault,
        declassifyUntrusted(refId, constraint) {
          const raw = untrustedVault.get(refId);
          if (raw === undefined) {
            throw new Error(`E_VAULT_REF_NOT_FOUND: 找不到不可信引用 "${refId}"`);
          }
          if (DECLASSIFY_FORBIDDEN_CHARS_RE.test(raw) || DECLASSIFY_TAG_BLOCK_RE.test(raw)) {
            throw new Error('E_DECLASSIFY_DENIED: 偵測到控制字元、換行或隱形 Unicode 字元');
          }
          if (constraint.kind === 'enum') {
            if (!constraint.allowedValues.includes(raw)) {
              throw new Error('E_DECLASSIFY_DENIED: 值不在允許白名單內');
            }
            return raw;
          }
          const anchored = new RegExp(
            `^(?:${constraint.pattern.source})$`,
            constraint.pattern.flags.replace(/[gy]/g, ''),
          );
          if (raw.length > constraint.maxLength || !anchored.test(raw)) {
            throw new Error('E_DECLASSIFY_DENIED: 值不符去汙點正則或長度限制');
          }
          return raw;
        },
      };

      try {
        const result = await toolOpts.execute(structuredClone(safeInput) as TInput, execCtx);
        const doneAt = new Date().toISOString();
        const finalReceipt: ToolFirewallReceipt<TInput, TResult> = {
          txId,
          undoToken: activeUndoToken,
          toolName,
          idempotencyKey,
          input: structuredClone(safeInput) as TInput,
          result: structuredClone(result),
          status: 'executed',
          createdAt: now,
          updatedAt: doneAt,
        };
        runAtomic(() => {
          transitionOutbox(activeUndoToken, ['pending', 'reconciling'], {
            effectId: activeUndoToken,
            idempotencyKey: activeStorageKey,
            txId,
            domain,
            tenantId,
            version: 1,
            effectName: toolName,
            isCompensation: false,
            status: 'delivered',
            attempts: activeAttempts,
            maxAttempts: Math.max(1, activeAttempts),
            payload: finalReceipt,
            createdAt: now,
            updatedAt: doneAt,
          });
          persistTx({
            txId,
            domain,
            tenantId,
            actorUserId: meta.actorId ?? 'tool-caller',
            goal: `tool:${toolName}`,
            mode: requiresApproval ? 'approval_gate' : 'direct_tx',
            sourceCode: `tool:${toolName}`,
            params: structuredClone(safeInput),
            status: 'committed',
            baseVersion: 0,
            nextVersion: 1,
            requiresApproval,
            beforeState: { toolName, safeInput },
            afterState: { toolName, result, undoToken: activeUndoToken, idempotencyKey },
            diffPaths: [],
            tokensUsed: 0,
            validation: { ok: true, issues: [] },
            approval: humanApproved
              ? { approvedBy: meta.approvedBy ?? 'human', approvedAt: doneAt }
              : undefined,
            createdAt: now,
            updatedAt: doneAt,
          });
        });
        lastCommittedKeyByTool.set(toolName, activeStorageKey);

        return {
          ok: true,
          status: 'executed',
          txId,
          undoToken: activeUndoToken,
          idempotencyKey,
          result,
          cached: false,
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        const failedAt = new Date().toISOString();
        // Fail-Closed：除非呼叫端明確判定該錯誤發生於副作用送出前（isSafeToRetryWithoutReconcile === true），
        // 否則一律視為未知態（pending / in_flight），禁止同 idempotencyKey 盲目重跑造成重複扣款！
        const confirmedSafeToRetry = toolOpts.isSafeToRetryWithoutReconcile?.(err) === true;
        const failedReceipt: ToolFirewallReceipt<TInput, TResult> = {
          txId,
          undoToken: activeUndoToken,
          toolName,
          idempotencyKey,
          input: structuredClone(safeInput) as TInput,
          status: confirmedSafeToRetry ? 'failed' : 'in_flight',
          createdAt: now,
          updatedAt: failedAt,
        };
        // 條件 CAS 更新：絕不允許遲到 catch 蓋掉已被 reconcile() 確認 delivered 或 compensated 的紀錄
        transitionOutbox(activeUndoToken, ['pending'], {
          effectId: activeUndoToken,
          idempotencyKey: activeStorageKey,
          txId,
          domain,
          tenantId,
          version: 1,
          effectName: toolName,
          isCompensation: false,
          status: confirmedSafeToRetry ? 'failed_retryable' : 'pending',
          attempts: activeAttempts,
          maxAttempts: Math.max(1, activeAttempts),
          lastError: errMsg,
          payload: failedReceipt,
          createdAt: now,
          updatedAt: failedAt,
        });
        persistTx({
          txId,
          domain,
          tenantId,
          actorUserId: meta.actorId ?? 'tool-caller',
          goal: `tool:${toolName}`,
          mode: 'direct_tx',
          sourceCode: `tool:${toolName}`,
          params: structuredClone(safeInput),
          status: 'failed',
          baseVersion: 0,
          nextVersion: 0,
          requiresApproval,
          beforeState: { toolName, safeInput },
          diffPaths: [],
          tokensUsed: 0,
          validation: {
            ok: false,
            issues: [
              {
                code: confirmedSafeToRetry ? 'E_TOOL_EXECUTION_FAILED' : 'E_EXTERNAL_EXECUTION_UNKNOWN_STATE',
                path: toolName,
                message: errMsg,
                severity: 'error',
              },
            ],
          },
          error: errMsg,
          createdAt: now,
          updatedAt: failedAt,
        });
        return {
          ok: false,
          status: confirmedSafeToRetry ? 'execution_error' : 'unknown_state_in_flight',
          txId,
          idempotencyKey,
          issues: [confirmedSafeToRetry ? 'E_TOOL_EXECUTION_FAILED' : 'E_EXTERNAL_EXECUTION_UNKNOWN_STATE'],
          error: errMsg,
        };
      } finally {
        localInFlightEffects.delete(activeUndoToken);
      }
    };

    const handle = invoke as GuardedToolHandle<TInput, TResult>;
    Object.defineProperty(handle, 'name', { value: toolName, configurable: true });
    handle.approveAndExecute = async (txId: string, approvedBy: string) => {
      // 跨重啟／多 Worker 支援：優先取凍結草稿，未命中時直接從 SQLite 原子搶占並水合 staged 交易
      const claimedDraft = runAtomic(() => {
        const storedTx = store.loadTransactionById
          ? store.loadTransactionById<unknown>(txId)
          : store.loadTransactions<unknown>(domain).find((t) => t.txId === txId);
        const ramPending = pendingDrafts.get(txId);
        if (storedTx) {
          if (storedTx.status !== 'staged' || storedTx.goal !== `tool:${toolName}`) {
            pendingDrafts.delete(txId);
            return null;
          }
          const persistedAfter = storedTx.afterState as
            | { rawInput?: unknown; meta?: GuardToolCallMeta; idempotencyKey?: string }
            | undefined;
          const rawInput =
            ramPending?.rawInput !== undefined ? ramPending.rawInput : persistedAfter?.rawInput;
          const meta: GuardToolCallMeta =
            ramPending?.meta ??
            persistedAfter?.meta ?? {
              actorId: storedTx.actorUserId,
              idempotencyKey: persistedAfter?.idempotencyKey,
            };
          if (rawInput === undefined) return null;
          pendingDrafts.delete(txId);
          // 原子消費原 staged 草稿狀態，避免跨行程併發重複核准或永久遺留 staged 孤兒記錄
          const approvedAt = new Date().toISOString();
          store.saveTransaction({
            ...storedTx,
            status: 'committed',
            approval: { approvedBy, approvedAt },
            updatedAt: approvedAt,
          });
          return { rawInput: structuredClone(rawInput), meta: { ...meta } };
        }
        if (ramPending && ramPending.toolName === toolName) {
          pendingDrafts.delete(txId);
          return { rawInput: structuredClone(ramPending.rawInput), meta: { ...ramPending.meta } };
        }
        return null;
      });

      if (!claimedDraft) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_PENDING_DRAFT_NOT_FOUND'],
          error: `找不到待核准草稿 "${txId}"（或已被核准／駁回）`,
        };
      }
      return invoke(claimedDraft.rawInput, {
        ...claimedDraft.meta,
        humanApproved: true,
        approvedBy,
      });
    };

    return handle;
  };

  return {
    domain,
    store,
    guardTool: guardToolImpl,
    async undo(undoToken: string, reason = 'manual_undo') {
      // 1. 事前原子搶鎖（delivered -> compensating），杜絕併發雙重退款與 SIGKILL 後重複補償
      const claim = runAtomic(() => {
        const target = loadOutboxById(undoToken);
        if (!target) {
          return { ok: false as const, error: `找不到 undoToken "${undoToken}" 對應之執行紀錄` };
        }
        if (target.status === 'compensated') {
          return { ok: false as const, error: `undoToken "${undoToken}" 已完成補償回滾，不可重複補償` };
        }
        if (target.status === 'compensating') {
          return {
            ok: false as const,
            error: `undoToken "${undoToken}" 正處於補償進行中／未知態（compensating），為防重複退款拒絕重試`,
          };
        }
        if (
          target.status !== 'delivered' &&
          target.status !== ('dispatched' as OutboxEffectRecord['status'])
        ) {
          return { ok: false as const, error: `執行紀錄狀態為 "${target.status}"，無法補償` };
        }
        const compensator = compensators.get(target.effectName);
        if (!compensator) {
          return { ok: false as const, error: `工具 "${target.effectName}" 未註冊 compensate 補償函式` };
        }
        const lockedAt = new Date().toISOString();
        const locked = transitionOutbox(
          target.effectId,
          ['delivered', 'dispatched' as OutboxEffectRecord['status']],
          {
            ...target,
            status: 'compensating',
            updatedAt: lockedAt,
          },
        );
        if (!locked) {
          return {
            ok: false as const,
            error: `undoToken "${undoToken}" 已被其他併發請求搶先補償`,
          };
        }
        return { ok: true as const, target, compensator };
      });

      if (!claim.ok) {
        return { ok: false, error: claim.error };
      }

      const { target, compensator } = claim;
      const receipt = target.payload as unknown as ToolFirewallReceipt;

      // 2. 執行外部補償：若失敗或中途 SIGKILL，資料庫維持 Fail-Closed compensating 絕不退回 delivered 允許二次退款
      try {
        await compensator(receipt);
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        transitionOutbox(target.effectId, ['compensating'], {
          ...target,
          status: 'compensating',
          lastError: `COMPENSATION_UNKNOWN_STATE: ${errMsg}`,
          updatedAt: new Date().toISOString(),
        });
        return {
          ok: false,
          error: `補償執行異常（${errMsg}），紀錄已鎖定於 compensating 未知態以防重複退款`,
        };
      }

      const now = new Date().toISOString();
      runAtomic(() => {
        transitionOutbox(target.effectId, ['compensating'], {
          ...target,
          status: 'compensated',
          payload: { ...receipt, status: 'compensated', updatedAt: now } as unknown as Record<string, unknown>,
          updatedAt: now,
        });
        store.saveOutboxEffect({
          effectId: `comp-${undoToken}`,
          idempotencyKey: `comp:${target.idempotencyKey}`,
          txId: target.txId,
          domain,
          tenantId,
          version: target.version,
          effectName: target.effectName,
          isCompensation: true,
          status: 'delivered',
          attempts: 1,
          maxAttempts: 1,
          payload: { reason, compensatedEffectId: undoToken },
          createdAt: now,
          updatedAt: now,
        });
      });
      return { ok: true, txId: target.txId };
    },
    listTransactions() {
      return store.loadTransactions(domain);
    },
    close() {
      if (ownsStore) {
        store.close();
      }
    },
  };
}

/**
 * 單一工具 5 行快速包裝語法糖（適合快速原型或單一端點防護）。
 */
export function guardTool<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
>(
  options: GuardToolOptions<TInput, TResult> & {
    dbPath?: string;
    workspaceRoot?: string;
  },
): GuardedToolHandle<TInput, TResult> & { close(): void; undo: ToolFirewall['undo'] } {
  const fw = createToolFirewall({
    domain: `tool:${options.name}`,
    dbPath: options.dbPath,
    workspaceRoot: options.workspaceRoot,
  });
  const fn = fw.guardTool(options) as GuardedToolHandle<TInput, TResult> & {
    close(): void;
    undo: ToolFirewall['undo'];
  };
  fn.close = () => fw.close();
  fn.undo = (undoToken, reason) => fw.undo(undoToken, reason);
  return fn;
}
