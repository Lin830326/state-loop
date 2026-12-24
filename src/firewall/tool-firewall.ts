import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, relative, resolve, sep } from 'node:path';
import {
  check_effect_approval_gate,
  check_effect_claim_gate,
  check_effect_resolution_gate,
  check_legacy_answer_gate,
  check_effect_transition_gate,
  check_tool_call_firewall_gate,
  type EffectTransitionGateInput,
} from '../../generated/tool_firewall.ts';
import {
  canonicalJson,
  comparableInput,
  legacyFields,
  legacyMatchValue,
  mayBeSameRequest,
  sha256Hex,
} from '../kernel/effect-content.ts';
import { InMemoryKernelStore, SqliteKernelStore, legacyEvidenceRank } from '../kernel/store.ts';
import type { KernelStore } from '../kernel/store.ts';
import type { KernelTransaction, OutboxEffectRecord, OutboxManualResolution } from '../kernel/types.ts';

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
  /** 請一併送給支援冪等鍵的外部系統：行程被系統暫停而租約逾時時，由對方擋下重複執行 */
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
  /**
   * 寫入工具必填。只有呼叫端知道「內容相同的第二次呼叫」是重送還是第二張單，防火牆不代為猜測：
   *   - 函式：由輸入算出業務單號，例如 (i) => `order:${i.orderId}`
   *   - 'caller'：每次呼叫由 meta.idempotencyKey 帶入
   */
  idempotencyKey?: ((safeInput: TInput) => string) | 'caller';
  /** 工具不會改變任何外部狀態。唯讀工具不需要冪等鍵，每次呼叫都會實際執行 */
  readOnly?: boolean;
  /** 實際外部寫入／工具函式（不可信欄位已替換為 OpaqueUntrustedValue） */
  execute: (safeInput: TInput, ctx: ToolFirewallExecutionContext) => Promise<TResult> | TResult;
  /** 選配：1 秒 Undo 補償函式 */
  compensate?: (receipt: ToolFirewallReceipt<TInput, TResult>) => Promise<void> | void;
  /**
   * 選配：前一次執行結果不明時向外部系統查單。只會在前一位執行者的租約到期後才呼叫。
   * confirmedNotExecuted 只有在外部系統確定「沒有、之後也不會有」這筆交易時才可回 true。
   */
  reconcile?: (
    receipt: ToolFirewallReceipt<TInput, TResult>,
  ) => Promise<
    | { resolved: true; result: TResult }
    | { resolved: false; reason: string; confirmedNotExecuted?: boolean }
  >;
  /** reconcile 的時限（預設 30000 毫秒）；逾時視為仍無法確認，可再次對帳或人工解鎖 */
  reconcileTimeoutMs?: number;
  /**
   * 選配（預設永遠回傳 false — Fail-Closed）：
   * 僅當呼叫端能百分百確定某錯誤發生在外部副作用送出前（絕無重複扣款/重複寫入風險）時，
   * 才可回傳 true 允許同一 idempotencyKey 進行原子搶鎖重試；否則一律鎖定未知態，必須走 reconcile() 或換新 key。
   */
  isSafeToRetryWithoutReconcile?: (err: unknown) => boolean;
  /** 選配：唯讀查詢工具的結果快取（隱含 readOnly） */
  cacheable?: boolean;
}

export interface GuardToolCallMeta {
  /** 提出這次操作的登入身分。需要核可的操作必填：核可人不得與其相同 */
  actorId?: string;
  /** idempotencyKey: 'caller' 的工具必填（如外部交易單號） */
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
      /** 已執行，但結果無法序列化保存；重播時 result 為 undefined */
      resultUnavailable?: true;
    }
  | {
      ok: false;
      status: 'blocked' | 'pending_approval' | 'unknown_state_in_flight' | 'execution_error';
      txId: string;
      idempotencyKey?: string;
      issues: string[];
      error: string;
      /** 另一個行程仍在執行同一筆操作時，建議多久後再查 */
      retryAfterMs?: number;
    };

/** 需要由登入身分授權的動作 */
export interface ApproverAuthenticationRequest {
  purpose: 'approve_draft' | 'resolve_effect';
  domain: string;
  tenantId: string;
  toolName: string;
  txId: string;
  requestedBy: string;
  input: unknown;
}

export interface ResolveEffectRequest {
  /** 呼叫結果回傳的 txId 或 undoToken */
  effect: string;
  /**
   * executed／not_executed：執行結果不明時的查證結論
   * compensated／not_compensated：補償結果不明時的查證結論
   * 以下回答 E_LEGACY_EFFECT_AMBIGUOUS（effect 填錯誤訊息指出的舊紀錄）：
   * assign_key：新請求就是那筆舊紀錄，之後以 idempotencyKey 辨認
   * separate_request：idempotencyKey 這個單號是新單；其他單號仍會再問
   * retire_legacy：這個工具在 0.9.x 時期的請求都不會再重送，舊紀錄不再與新請求比對
   */
  outcome: OutboxManualResolution['outcome'];
  reason: string;
  /** outcome 為 executed 時，之後重播要回傳的結果 */
  result?: unknown;
  /** outcome 為 assign_key 或 separate_request 時的業務單號 */
  idempotencyKey?: string;
}

export interface UnresolvedEffect {
  txId: string;
  undoToken: string;
  toolName: string;
  idempotencyKey: string;
  status: string;
  /** true 表示仍有行程持有租約，尚不能人工解鎖 */
  inProgress: boolean;
  leaseExpiresAt?: string;
  lastError?: string;
  input: unknown;
  updatedAt: string;
}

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
  /**
   * 驗證核可人的登入憑證並回傳其身分；驗證不過回傳 null。
   * 未設定時一律不能核可或人工解鎖：身分必須來自主控端的登入系統，不接受呼叫端自報姓名。
   */
  authenticateApprover?: (
    credential: unknown,
    request: ApproverAuthenticationRequest,
  ) => Promise<{ approverId: string } | null> | { approverId: string } | null;
  /** 執行者租約長度（預設 30000 毫秒）。執行期間自動續租；行程中斷後，過了租約才允許他人對帳 */
  effectLeaseMs?: number;
}

/** 防火牆或工具的設定不安全，拒絕啟用 */
export class ToolFirewallConfigError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = 'ToolFirewallConfigError';
    this.code = code;
  }
}

export interface GuardedToolHandle<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  readonly name: string;
  (rawInput: unknown, meta?: GuardToolCallMeta): Promise<GuardToolResult<TResult>>;
  /**
   * 核可 pending_approval 的草稿並執行。credential 為核可人的登入憑證，
   * 由 authenticateApprover 驗證後取得身分；申請人不得核可自己的草稿。
   */
  approveAndExecute(txId: string, credential: unknown): Promise<GuardToolResult<TResult>>;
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
  /** 列出本租戶的待核可草稿與歷史交易 */
  listTransactions(): KernelTransaction<unknown>[];
  /** 列出結果不明、需要對帳或人工解鎖的副作用 */
  listUnresolvedEffects(): UnresolvedEffect[];
  /** 人工解鎖：查證外部系統後，記錄真正的結果。仍有人在執行時拒絕 */
  resolveEffect(
    request: ResolveEffectRequest,
    credential: unknown,
  ): Promise<{ ok: true; txId: string; status: string } | { ok: false; error: string }>;
  close(): void;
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

const DEFAULT_EFFECT_LEASE_MS = 30_000;
const DEFAULT_RECONCILE_TIMEOUT_MS = 30_000;
/** 0.9.x 寫入的執行中紀錄沒有租約，舊行程可能還活著，先等這段時間再接手 */
const LEGACY_IN_FLIGHT_GRACE_MS = 5 * 60_000;
const MAX_READ_CACHE_ENTRIES = 500;
const MAX_CROSS_CALL_TAINT_ENTITIES = 128;

type EffectStatus = EffectTransitionGateInput['from'];

const EFFECT_STATUSES: ReadonlySet<string> = new Set<EffectStatus>([
  'pending',
  'reconciling',
  'failed_retryable',
  'delivered',
  'compensating',
  'compensated',
]);

function isEffectStatus(status: string): status is EffectStatus {
  return EFFECT_STATUSES.has(status);
}

function isLeaseAlive(effect: OutboxEffectRecord): boolean {
  if (effect.leaseExpiresAt !== undefined) {
    return effect.leaseHolder !== undefined && effect.leaseExpiresAt > Date.now();
  }
  const mayBeRunning =
    effect.lastError === undefined &&
    (effect.status === 'pending' || effect.status === 'reconciling' || effect.status === 'compensating');
  return mayBeRunning && Date.parse(effect.updatedAt) + LEGACY_IN_FLIGHT_GRACE_MS > Date.now();
}

async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`超過 ${ms} 毫秒沒有回應`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** 副作用已經發生，結果存不下來也不能改判為失敗 */
function toStorableResult(result: unknown): { result?: unknown; resultUnavailable?: true } {
  try {
    JSON.stringify(result);
    return { result: structuredClone(result) };
  } catch {
    return { resultUnavailable: true };
  }
}

function errorText(err: unknown): string {
  try {
    return (err instanceof Error ? err.message : String(err)) || 'unknown error';
  } catch {
    return 'unknown error'; // 例如 throw Object.create(null)
  }
}

/** 欄位缺漏或誤用不可信欄位時，不同單據會得到同一把鍵，第二張單就會被當成重送 */
function validateKey(key: string): { key: string } | { problem: string } {
  if (!key) return { problem: 'E_IDEMPOTENCY_KEY_REQUIRED' };
  if (/\[object Object\]|\bundefined\b|\bNaN\b/.test(key)) {
    return { problem: `E_IDEMPOTENCY_KEY_INVALID: 鍵值 "${key}" 含有未取得的欄位` };
  }
  return { key };
}

/** 0.9.x 在呼叫端沒有提供 actorId 時填入的值；代表申請人不明 */
const UNKNOWN_ACTOR = 'tool-caller';

function normalizeIdentity(id: string): string {
  return id.normalize('NFKC').trim().toLowerCase();
}

/**
 * 建立應用端 AI 工具防火牆（支援共享 SQLite 帳本、跨工具冪等防重、CaMeL 汙點隔離與 1 秒 Undo）。
 */
export function createToolFirewall(options: CreateToolFirewallOptions = {}): ToolFirewall {
  const domain = options.domain?.trim() || 'tool-firewall';
  const tenantId = options.tenantId?.trim() || 'default';
  const globalUntrusted = new Set(options.untrustedFields ?? []);
  const leaseMs = options.effectLeaseMs ?? DEFAULT_EFFECT_LEASE_MS;
  if (!Number.isInteger(leaseMs) || leaseMs < 100) {
    throw new ToolFirewallConfigError('E_EFFECT_LEASE_INVALID', 'effectLeaseMs 必須為 100 以上的整數毫秒');
  }
  const ownsStore = !options.store;
  const store: KernelStore =
    options.store ??
    (options.dbPath && options.dbPath !== ':memory:'
      ? new SqliteKernelStore(options.dbPath)
      : new InMemoryKernelStore());

  const compensators = new Map<string, (receipt: ToolFirewallReceipt<any, any>) => Promise<void> | void>();
  const readCache = new Map<string, { result: unknown; txId: string; undoToken: string; idempotencyKey: string }>();
  const inFlightReads = new Map<string, Promise<GuardToolResult<unknown>>>();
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

  type EffectActor =
    /** 目前的租約持有者（續租、釋放、回報失敗、完成對帳或補償） */
    | { as: 'holder'; holder: string }
    /** 執行者回報已完成：即使租約已過期，只要沒有新的執行嘗試，仍以它為準 */
    | { as: 'executor_done'; attempts: number }
    /** 補償者回報已完成：同樣以最近一次補償嘗試為準，避免晚到的退款被忽略後又退一次 */
    | { as: 'compensator_done'; attempts: number }
    /** 接手沒有人持有的副作用（對帳、補償、人工解鎖）；from 為讀取當時的狀態 */
    | { as: 'takeover'; from: OutboxEffectRecord['status'] };
  type EffectChange =
    | { ok: true; record: OutboxEffectRecord }
    | { ok: false; errors: string[]; current?: OutboxEffectRecord };

  /** 帳本上所有狀態變更的唯一出口：同一筆交易內讀取、過閘門、寫入 */
  const changeEffect = (
    effectId: string,
    actor: EffectActor,
    build: (current: OutboxEffectRecord) => Partial<OutboxEffectRecord>,
  ): EffectChange =>
    runAtomic((): EffectChange => {
      const current = loadOutboxById(effectId);
      if (!current) return { ok: false, errors: ['E_EFFECT_NOT_FOUND'] };
      if (actor.as === 'holder' && current.leaseHolder !== actor.holder) {
        return { ok: false, errors: ['E_EFFECT_LEASE_LOST'], current };
      }
      if (actor.as === 'takeover' && current.status !== actor.from) {
        return { ok: false, errors: ['E_EFFECT_STATE_CHANGED'], current };
      }
      const next: OutboxEffectRecord = {
        ...current,
        ...build(current),
        updatedAt: new Date().toISOString(),
      };
      if (!isEffectStatus(current.status) || !isEffectStatus(next.status)) {
        return { ok: false, errors: ['E_EFFECT_STATUS_UNKNOWN'], current };
      }
      const gate = check_effect_transition_gate({
        from: current.status,
        to: next.status,
        is_lease_holder: actor.as === 'holder',
        lease_alive: isLeaseAlive(current),
        is_same_attempt:
          (actor.as === 'executor_done' && actor.attempts === current.attempts) ||
          (actor.as === 'compensator_done' && actor.attempts === (current.compensationAttempts ?? 0)),
        executor_reports_done: actor.as === 'executor_done',
        compensator_reports_done: actor.as === 'compensator_done',
      });
      if (!gate.ok) return { ok: false, errors: gate.errors, current };
      if (store.transitionOutboxStatus) {
        if (!store.transitionOutboxStatus(effectId, [current.status], next)) {
          return { ok: false, errors: ['E_EFFECT_IN_FLIGHT'], current };
        }
      } else {
        store.saveOutboxEffect(next);
      }
      return { ok: true, record: next };
    });

  const newLease = (holder: string) => ({ leaseHolder: holder, leaseExpiresAt: Date.now() + leaseMs });
  const releasedLease = { leaseHolder: undefined, leaseExpiresAt: 0 };

  /** 執行期間持續續租；行程中斷後不再續租，其他行程才能在到期後接手 */
  const keepLease = (effectId: string, holder: string): (() => void) => {
    const timer = setInterval(() => {
      try {
        const renewed = changeEffect(effectId, { as: 'holder', holder }, () => newLease(holder));
        if (!renewed.ok) clearInterval(timer);
      } catch {
        // 資料庫暫時忙碌：下一輪再續；一直續不到就讓租約自然到期
      }
    }, Math.floor(leaseMs / 3));
    timer.unref();
    return () => clearInterval(timer);
  };

  const rekeyEffect = (
    effect: OutboxEffectRecord,
    userKey: string,
    storageKey = `${effect.effectName}::${userKey}`,
    extra: Partial<OutboxEffectRecord> = {},
  ): OutboxEffectRecord | undefined => {
    const next: OutboxEffectRecord = {
      ...effect,
      ...extra,
      idempotencyKey: storageKey,
      // updatedAt 不變：0.9.x 紀錄沒有租約，靠它判斷是否可能還在執行
      payload: { ...effect.payload, idempotencyKey: userKey },
    };
    return store.rekeyOutboxEffect?.(effect.effectId, next) ? next : undefined;
  };

  const loadUnkeyedLegacy = (toolName: string, match?: string): OutboxEffectRecord[] =>
    store.loadLegacyOutboxEffects?.(domain, tenantId, toolName, match) ?? [];

  const isUnkeyedLegacy = (effect: OutboxEffectRecord): boolean => {
    const input = (effect.payload as { input?: unknown }).input;
    return loadUnkeyedLegacy(effect.effectName, legacyMatchValue(effect.effectName, input)).some(
      (e) => e.effectId === effect.effectId,
    );
  };

  /** 解除舊紀錄標記但保留原鍵：這筆不會再被拿來和新的請求比對 */
  const detachLegacy = (effect: OutboxEffectRecord, extra: Partial<OutboxEffectRecord> = {}) =>
    rekeyEffect(
      effect,
      String((effect.payload as { idempotencyKey?: unknown }).idempotencyKey),
      effect.idempotencyKey,
      extra,
    );

  /** 升級時只剩下鍵的舊紀錄：結果可以查證，內容無從得知 */
  const isContentUnknown = (effect: OutboxEffectRecord): boolean =>
    (effect.payload as { inputUnknown?: boolean }).inputUnknown === true;

  const isSameInput = (previous: OutboxEffectRecord, safeInput: Record<string, unknown>): boolean => {
    const { input } = previous.payload as { input?: unknown };
    if (isContentUnknown(previous) || comparableInput(input) === comparableInput(safeInput)) return true;
    // 已由人工認定為同一筆的舊紀錄：升級時增減的欄位不算內容不同
    return (
      previous.resolutions?.some((r) => r.outcome === 'assign_key') === true &&
      mayBeSameRequest(legacyFields(input), legacyFields(safeInput))
    );
  };

  const loadTx = (txId: string): KernelTransaction<unknown> | undefined => {
    const tx = store.loadTransactionById
      ? store.loadTransactionById<unknown>(txId)
      : store.loadTransactions<unknown>(domain).find((t) => t.txId === txId);
    return tx;
  };

  const authenticate = async (
    credential: unknown,
    request: ApproverAuthenticationRequest,
  ): Promise<{ approverId: string } | { error: string }> => {
    if (!options.authenticateApprover) {
      return {
        error:
          'E_APPROVER_AUTH_REQUIRED: 未設定 authenticateApprover，無法確認核可人身分。請在 createToolFirewall 傳入驗證登入憑證的函式',
      };
    }
    try {
      const identity = await options.authenticateApprover(credential, request);
      const approverId = typeof identity?.approverId === 'string' ? identity.approverId.trim() : '';
      if (approverId) return { approverId };
      return { error: 'E_APPROVER_NOT_AUTHENTICATED: 登入憑證驗證未通過' };
    } catch (err) {
      return { error: `E_APPROVER_NOT_AUTHENTICATED: 登入憑證驗證失敗（${errorText(err)}）` };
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
    if (toolName.includes('::')) {
      throw new ToolFirewallConfigError('E_TOOL_NAME_INVALID', `工具名稱 "${toolName}" 不可包含 "::"（帳本鍵值的分隔符）`);
    }
    if (toolOpts.cacheable && toolOpts.readOnly === false) {
      throw new ToolFirewallConfigError('E_TOOL_OPTIONS_CONFLICT', `工具 "${toolName}" 會寫入外部狀態，不可設定 cacheable`);
    }
    if (
      toolOpts.reconcileTimeoutMs !== undefined &&
      !(Number.isInteger(toolOpts.reconcileTimeoutMs) && toolOpts.reconcileTimeoutMs > 0)
    ) {
      throw new ToolFirewallConfigError('E_TOOL_OPTIONS_CONFLICT', 'reconcileTimeoutMs 必須為正整數毫秒');
    }
    const isReadOnly = toolOpts.readOnly === true || toolOpts.cacheable === true;
    const keySource = toolOpts.idempotencyKey;
    if (!isReadOnly && typeof keySource !== 'function' && keySource !== 'caller') {
      throw new ToolFirewallConfigError(
        'E_IDEMPOTENCY_KEY_REQUIRED',
        `寫入工具 "${toolName}" 必須指定 idempotencyKey。` +
          '可由輸入算出單號時傳函式，例如 idempotencyKey: (i) => `order:${i.orderId}`；' +
          "每次呼叫才知道單號時傳 'caller'，並在呼叫時帶 meta.idempotencyKey；不會改變外部狀態的工具請設 readOnly: true",
      );
    }
    if (toolOpts.compensate) {
      compensators.set(toolName, toolOpts.compensate);
    }

    /** 由工具定義算出單號；算不出來或含有未取得的欄位時回傳原因 */
    const computeKey = (safeInput: Record<string, unknown>): { key: string } | { problem: string } => {
      if (typeof keySource !== 'function') return { problem: 'E_IDEMPOTENCY_KEY_REQUIRED' };
      try {
        const computed: unknown = keySource(structuredClone(safeInput) as TInput);
        return validateKey(typeof computed === 'string' ? computed.trim() : '');
      } catch (err) {
        return { problem: `E_IDEMPOTENCY_KEY_REQUIRED: idempotencyKey 函式執行失敗（${errorText(err)}）` };
      }
    };

    /** 算不出單號的 0.9.x 紀錄，相同內容只留一份（legacy_match → 欄位）；補單號的交易成功後才會有值 */
    let unkeyedLegacy: Map<string, ReturnType<typeof legacyFields>> | undefined;
    /**
     * 0.9.x 的紀錄沒有單號。工具能由輸入算出單號時，替該工具的所有舊紀錄補上，
     * 之後以相同單號重送（即使金額或信件內文不同）都能認出這張單已經執行過。
     * 回傳仍算不出單號的內容。
     */
    const assignLegacyKeys = (): NonNullable<typeof unkeyedLegacy> => {
      const unkeyed: NonNullable<typeof unkeyedLegacy> = new Map();
      const rows = loadUnkeyedLegacy(toolName);
      rows.sort((a, b) => legacyEvidenceRank(b.status) - legacyEvidenceRank(a.status));
      for (const row of rows) {
        const input = (row.payload as { input?: Record<string, unknown> }).input ?? {};
        const computed = computeKey(input);
        if (!('key' in computed)) {
          const match = legacyMatchValue(toolName, input);
          // 確認未執行過的紀錄不需要比對
          if (row.status !== 'failed_retryable' && !unkeyed.has(match)) unkeyed.set(match, legacyFields(input));
        } else if (!rekeyEffect(row, computed.key) && !detachLegacy(row)) {
          // 同一張單在舊版執行過不只一次時，單號由另一筆持有，這筆只解除標記；兩者都失敗就不可放行
          throw new Error(`E_LEDGER_INCONSISTENT: 無法替舊紀錄 ${row.txId} 補上單號，為避免重複執行，拒絕繼續`);
        }
      }
      return unkeyed;
    };

    /** 可能是同一筆、但不知道單號的舊紀錄 */
    const findUnkeyedLegacy = (
      safeInput: Record<string, unknown>,
      unkeyed: NonNullable<typeof unkeyedLegacy>,
    ): OutboxEffectRecord | undefined => {
      if (unkeyed.size === 0) return undefined;
      const next = legacyFields(safeInput);
      for (const [match, old] of unkeyed) {
        if (!mayBeSameRequest(old, next)) continue;
        const rows = loadUnkeyedLegacy(toolName, match);
        if (rows.length === 0) unkeyed.delete(match); // 已由人工處理；舊版不能再寫入，不會再出現
        const found = rows.findLast((e) => e.status !== 'failed_retryable');
        if (found) return found;
      }
      return undefined;
    };

    const effectiveValueCap = toolOpts.valueCap ?? options.valueCap;
    const effectiveApproval = toolOpts.approvalThreshold ?? options.approvalThreshold;

    const invoke = async (
      rawInput: unknown,
      meta: GuardToolCallMeta,
      approval?: { draftTxId: string; approverId: string; approvedInput: unknown; approvedKey?: string },
    ): Promise<GuardToolResult<TResult>> => {
      const now = new Date().toISOString();
      const txId = `fw-${Date.now()}-${randomBytes(4).toString('hex')}`;
      const issues: string[] = [];

      let schemaValid = true;
      let taintClean = true;
      let blockedPath = false;
      let withinCap = true;
      let requiresApproval = false;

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

      // 4. 計算冪等鍵。自報核可一律拒絕：核可只能經由 approveAndExecute
      if ('humanApproved' in meta || 'approvedBy' in meta) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_SELF_APPROVAL_FORBIDDEN'],
          error:
            'E_SELF_APPROVAL_FORBIDDEN: meta 不接受 humanApproved／approvedBy。請由核可人以登入憑證呼叫 approveAndExecute(txId, credential)',
        };
      }
      const metaKey = typeof meta.idempotencyKey === 'string' ? meta.idempotencyKey.trim() : '';
      let idempotencyKey = '';
      if (schemaValid && !isReadOnly) {
        const computed = typeof keySource === 'function' ? computeKey(safeInput) : validateKey(metaKey);
        if ('problem' in computed) {
          issues.push(computed.problem);
        } else if (metaKey && metaKey !== computed.key) {
          issues.push('E_IDEMPOTENCY_KEY_CONFLICT: meta.idempotencyKey 與工具定義算出的鍵不同');
        } else {
          idempotencyKey = computed.key;
        }
      } else if (isReadOnly) {
        idempotencyKey = metaKey || `read:${txId}`;
      }
      const storageKey = `${toolName}::${idempotencyKey}`;

      // 路徑捷徑改指他處、工具定義改版等情況，會讓同一份輸入解析出不同內容；執行的必須是核可人看到的那一份
      if (
        approval &&
        (approval.approvedKey !== idempotencyKey ||
          comparableInput(approval.approvedInput) !== comparableInput(safeInput))
      ) {
        return {
          ok: false,
          status: 'blocked',
          txId: approval.draftTxId,
          issues: ['E_DRAFT_CONTENT_CHANGED'],
          error: `E_DRAFT_CONTENT_CHANGED: 草稿 "${approval.draftTxId}" 的內容或單號與送審時不同，未執行。請申請人重新送出${issues.length > 0 ? `（${issues.join('; ')}）` : ''}`,
        };
      }

      // 5. A-Lang Ω Z3 證明生成之確定性防火牆閘門；只有會產生新的執行時才需要核可
      const evaluateGate = (startsNewExecution: boolean) =>
        check_tool_call_firewall_gate({
          schema_valid: schemaValid,
          taint_boundary_clean: taintClean,
          idempotency_key_present: idempotencyKey.length > 0,
          within_value_cap: withinCap,
          requires_approval: requiresApproval && startsNewExecution,
          human_approved: approval !== undefined,
          is_blocked_path: blockedPath,
        });

      const refuse = (errors: string[]): GuardToolResult<TResult> => {
        const onlyNeedsApproval = errors.length === 1 && errors[0] === 'E_HUMAN_APPROVAL_REQUIRED';
        const requester = meta.actorId?.trim();
        const awaitsApproval = onlyNeedsApproval && !!requester && requester !== UNKNOWN_ACTOR;
        if (onlyNeedsApproval && !awaitsApproval) {
          issues.push('E_ACTOR_REQUIRED: 這項操作需要核可，必須以 meta.actorId 提供申請人的登入身分，才能確認核可人不是本人');
        }
        const combinedIssues = Array.from(new Set([...issues, ...errors]));
        persistTx({
          txId,
          domain,
          tenantId,
          actorUserId: meta.actorId ?? UNKNOWN_ACTOR,
          goal: `tool:${toolName}`,
          mode: awaitsApproval ? 'approval_gate' : 'direct_tx',
          sourceCode: `tool:${toolName}`,
          params: structuredClone(safeInput),
          status: awaitsApproval ? 'staged' : 'failed',
          baseVersion: 0,
          nextVersion: 0,
          requiresApproval: awaitsApproval,
          beforeState: { toolName, safeInput },
          // 保存輸入快照：核可時執行的就是這一份，之後改動原物件不影響
          afterState: awaitsApproval
            ? {
                toolName,
                safeInput,
                rawInput: structuredClone(rawInput),
                meta: { actorId: meta.actorId, idempotencyKey },
                idempotencyKey,
              }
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
        });
        if (awaitsApproval) {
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
      };

      const execCtx: ToolFirewallExecutionContext = {
        txId,
        idempotencyKey,
        approvedBy: approval?.approverId,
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

      // 6. 唯讀工具：不佔用寫入帳本；設定 cacheable 時才快取並合併同時進行的相同查詢
      if (isReadOnly) {
        const gate = evaluateGate(true);
        if (!gate.ok) return refuse(gate.errors);
        if (approval && !consumeDraft(approval)) return draftNotFound(approval.draftTxId);

        const cacheKey = `${toolName}:${sha256Hex(canonicalJson(safeInput))}`;
        if (toolOpts.cacheable) {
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
        }

        const undoToken = `read-${sha256Hex(`${txId}:${cacheKey}`).slice(0, 16)}`;
        const runRead = async (): Promise<GuardToolResult<TResult>> => {
          try {
            const result = await toolOpts.execute(structuredClone(safeInput) as TInput, execCtx);
            if (toolOpts.cacheable) {
              rememberReadCache(cacheKey, {
                result: structuredClone(result),
                txId,
                undoToken,
                idempotencyKey,
              });
            }
            return { ok: true, status: 'executed', txId, undoToken, idempotencyKey, result, cached: false };
          } catch (err) {
            return {
              ok: false,
              status: 'execution_error',
              txId,
              idempotencyKey,
              issues: ['E_TOOL_EXECUTION_FAILED'],
              error: errorText(err),
            };
          } finally {
            if (toolOpts.cacheable) inFlightReads.delete(cacheKey);
          }
        };
        const promise = runRead();
        if (toolOpts.cacheable) {
          inFlightReads.set(cacheKey, promise as Promise<GuardToolResult<unknown>>);
        }
        return promise;
      }

      // 7. 認領：在同一筆交易內查前次紀錄、過閘門、消耗核可草稿並寫入執行中紀錄
      const holder = randomUUID();
      type Claim =
        | { kind: 'acquired'; record: OutboxEffectRecord }
        | { kind: 'existing'; record: OutboxEffectRecord }
        | { kind: 'key_reused'; record: OutboxEffectRecord }
        | { kind: 'legacy_ambiguous'; record: OutboxEffectRecord }
        | { kind: 'refused'; errors: string[] }
        | { kind: 'draft_gone' };

      let stillUnkeyed: typeof unkeyedLegacy;
      const claim: Claim = runAtomic((): Claim => {
        stillUnkeyed = unkeyedLegacy; // 交易可能因資料庫忙碌而整段重做，不可沿用上一輪的結果
        let previous: OutboxEffectRecord | undefined;
        if (idempotencyKey) {
          previous = loadOutboxByKey(storageKey);
          if (!previous) {
            stillUnkeyed ??= assignLegacyKeys();
            previous = loadOutboxByKey(storageKey);
            const legacy = previous ? undefined : findUnkeyedLegacy(safeInput, stillUnkeyed);
            if (legacy) return { kind: 'legacy_ambiguous', record: legacy };
          }
        }
        const confirmedNotExecuted = previous?.status === 'failed_retryable';
        const gate = evaluateGate(previous === undefined || confirmedNotExecuted);
        if (!gate.ok) return { kind: 'refused', errors: gate.errors };
        if (approval && !isDraftStaged(approval.draftTxId)) return { kind: 'draft_gone' };

        const claimGate = check_effect_claim_gate({
          has_previous_effect: previous !== undefined,
          same_input_as_previous: previous !== undefined && isSameInput(previous, safeInput),
          previous_confirmed_not_executed: confirmedNotExecuted,
        });
        if (previous && !claimGate.ok) {
          if (claimGate.errors.includes('E_IDEMPOTENCY_KEY_REUSED')) {
            return { kind: 'key_reused', record: previous };
          }
          if (approval && previous.status === 'delivered') {
            supersedeDraft(approval, previous.txId);
          }
          return { kind: 'existing', record: previous };
        }

        const effectId = previous?.effectId ?? `undo-${sha256Hex(`${txId}:${storageKey}`).slice(0, 16)}`;
        const receipt: ToolFirewallReceipt<TInput, TResult> = {
          txId,
          undoToken: effectId,
          toolName,
          idempotencyKey,
          input: structuredClone(safeInput) as TInput,
          status: 'in_flight',
          createdAt: previous?.createdAt ?? now,
          updatedAt: now,
        };
        const payload = receipt as unknown as Record<string, unknown>;
        let record: OutboxEffectRecord;
        if (previous) {
          const reclaimed = changeEffect(previous.effectId, { as: 'takeover', from: previous.status }, (cur) => ({
            txId,
            status: 'pending',
            attempts: cur.attempts + 1,
            maxAttempts: Math.max(cur.maxAttempts, cur.attempts + 1),
            lastError: undefined,
            payload,
            ...newLease(holder),
          }));
          if (!reclaimed.ok) return { kind: 'existing', record: reclaimed.current ?? previous };
          record = reclaimed.record;
        } else {
          record = {
            effectId,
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
            payload,
            createdAt: now,
            updatedAt: now,
            ...newLease(holder),
          };
          store.saveOutboxEffect(record);
        }
        if (approval) consumeDraft(approval);
        return { kind: 'acquired', record };
      });

      unkeyedLegacy = stillUnkeyed;

      if (claim.kind === 'refused') return refuse(claim.errors);
      if (claim.kind === 'draft_gone') return draftNotFound(approval!.draftTxId);
      if (claim.kind === 'key_reused') {
        return {
          ok: false,
          status: 'blocked',
          txId: claim.record.txId,
          idempotencyKey,
          issues: ['E_IDEMPOTENCY_KEY_REUSED'],
          error: `E_IDEMPOTENCY_KEY_REUSED: 冪等鍵 "${idempotencyKey}" 已用於內容不同的操作（${claim.record.txId}，狀態 "${claim.record.status}"）。同一單號只能執行一次：若這是另一張單，請使用它自己的單號`,
        };
      }
      if (claim.kind === 'legacy_ambiguous') {
        return {
          ok: false,
          status: 'blocked',
          txId: claim.record.txId,
          idempotencyKey,
          issues: ['E_LEGACY_EFFECT_AMBIGUOUS'],
          error:
            `E_LEGACY_EFFECT_AMBIGUOUS: 舊版執行過可能相同、但沒有單號的操作（${claim.record.txId}），無法判斷這次是重送還是新單。` +
            `查證後以 resolveEffect({ effect: "${claim.record.txId}", outcome, idempotencyKey: "${idempotencyKey}", reason }, credential) 回答：` +
            '"assign_key"＝就是那一筆，不可再執行；"separate_request"＝這個單號是新單，請再送一次；' +
            '"retire_legacy"＝此工具在舊版時期的請求都不會再重送，之後不再比對舊紀錄',
        };
      }
      if (claim.kind === 'existing') return settleExisting(claim.record, idempotencyKey);

      // 8. 執行外部動作；執行期間持續續租
      const { effectId, attempts, createdAt } = claim.record;
      const receiptNow = claim.record.payload as unknown as ToolFirewallReceipt<TInput, TResult>;
      const stopRenewing = keepLease(effectId, holder);
      let result: TResult;
      try {
        result = await toolOpts.execute(structuredClone(safeInput) as TInput, execCtx);
      } catch (err) {
        stopRenewing();
        return recordFailure(err);
      }
      stopRenewing();
      return recordSuccess(result);

      function txFields(at: string) {
        return {
          txId,
          domain,
          tenantId,
          actorUserId: meta.actorId ?? UNKNOWN_ACTOR,
          goal: `tool:${toolName}`,
          sourceCode: `tool:${toolName}`,
          params: structuredClone(safeInput),
          baseVersion: 0,
          requiresApproval,
          beforeState: { toolName, safeInput },
          diffPaths: [],
          tokensUsed: 0,
          approval: approval ? { approvedBy: approval.approverId, approvedAt: at } : undefined,
          createdAt,
          updatedAt: at,
        };
      }

      function recordSuccess(value: TResult): GuardToolResult<TResult> {
        const doneAt = new Date().toISOString();
        const stored = toStorableResult(value);
        const executed: GuardToolResult<TResult> = {
          ok: true,
          status: 'executed',
          txId,
          undoToken: effectId,
          idempotencyKey,
          result: value,
          cached: false,
          ...(stored.resultUnavailable ? { resultUnavailable: true as const } : {}),
        };
        let change: EffectChange;
        try {
          change = runAtomic(() => {
            const recorded = changeEffect(effectId, { as: 'executor_done', attempts }, () => ({
              status: 'delivered',
              lastError: undefined,
              payload: { ...receiptNow, ...stored, status: 'executed', updatedAt: doneAt },
              ...releasedLease,
            }));
            // 對帳或人工查證已先記為「已執行」時，這次的完成回報與帳本一致，照常記錄交易
            const alreadyDelivered =
              !recorded.ok &&
              recorded.current?.status === 'delivered' &&
              recorded.current.attempts === attempts;
            if (recorded.ok || alreadyDelivered) {
              persistTx({
                ...txFields(doneAt),
                mode: requiresApproval ? 'approval_gate' : 'direct_tx',
                status: 'committed',
                nextVersion: 1,
                afterState: { toolName, ...stored, undoToken: effectId, idempotencyKey },
                validation: { ok: true, issues: [] },
              });
            }
            return alreadyDelivered && !recorded.ok ? { ok: true, record: recorded.current! } : recorded;
          });
        } catch (err) {
          return {
            ok: false,
            status: 'unknown_state_in_flight',
            txId,
            idempotencyKey,
            issues: ['E_EFFECT_NOT_RECORDED'],
            error: `E_EFFECT_NOT_RECORDED: 外部動作已完成，但帳本寫入失敗（${errorText(err)}）。請勿重送，待對帳或人工解鎖`,
          };
        }
        if (change.ok) return executed;
        return {
          ok: false,
          status: 'unknown_state_in_flight',
          txId,
          idempotencyKey,
          issues: ['E_EFFECT_STATE_CHANGED', ...change.errors],
          error: `E_EFFECT_STATE_CHANGED: 外部動作已完成，但執行期間帳本狀態已被改為 "${change.current?.status ?? '不存在'}"，請人工核對是否重複執行`,
        };
      }

      function recordFailure(err: unknown): GuardToolResult<TResult> {
        const message = errorText(err);
        const failedAt = new Date().toISOString();
        // Fail-Closed：除非呼叫端明確判定錯誤發生在送出之前，否則一律視為結果不明，不得直接重跑
        let safeToRetry = false;
        try {
          safeToRetry = toolOpts.isSafeToRetryWithoutReconcile?.(err) === true;
        } catch {
          safeToRetry = false;
        }
        const code = safeToRetry ? 'E_TOOL_EXECUTION_FAILED' : 'E_EXTERNAL_EXECUTION_UNKNOWN_STATE';
        try {
          runAtomic(() => {
            changeEffect(effectId, { as: 'holder', holder }, () => ({
              status: safeToRetry ? 'failed_retryable' : 'pending',
              lastError: message,
              payload: { ...receiptNow, status: safeToRetry ? 'failed' : 'in_flight', updatedAt: failedAt },
              ...releasedLease,
            }));
            const draft = approval ? loadTx(approval.draftTxId) : undefined;
            if (draft) persistTx({ ...draft, error: `${code}: 已核可，但執行失敗或結果不明，見 ${txId}`, updatedAt: failedAt });
            persistTx({
              ...txFields(failedAt),
              mode: 'direct_tx',
              status: 'failed',
              nextVersion: 0,
              validation: {
                ok: false,
                issues: [{ code, path: toolName, message, severity: 'error' }],
              },
              error: message,
            });
          });
        } catch {
          // 帳本寫不進去時維持 pending：租約到期後走對帳，不會被當成沒執行過
        }
        return {
          ok: false,
          status: safeToRetry ? 'execution_error' : 'unknown_state_in_flight',
          txId,
          idempotencyKey,
          issues: [code],
          error: message,
        };
      }
    };

    const isDraftStaged = (draftTxId: string): boolean => {
      const draft = loadTx(draftTxId);
      return draft?.status === 'staged' && draft.domain === domain && draft.tenantId === tenantId;
    };

    /** 草稿只能使用一次；與認領副作用在同一筆交易內完成 */
    const consumeDraft = (approval: { draftTxId: string; approverId: string }): boolean =>
      runAtomic(() => {
        const draft = isDraftStaged(approval.draftTxId) ? loadTx(approval.draftTxId) : undefined;
        if (!draft) return false;
        const approvedAt = new Date().toISOString();
        persistTx({
          ...draft,
          status: 'committed',
          approval: { approvedBy: approval.approverId, approvedAt },
          updatedAt: approvedAt,
        });
        return true;
      });

    const supersedeDraft = (approval: { draftTxId: string }, executedTxId: string): void => {
      const draft = loadTx(approval.draftTxId);
      if (!draft) return;
      persistTx({
        ...draft,
        status: 'rejected',
        error: `E_EFFECT_ALREADY_CLAIMED: 相同冪等鍵的操作已由 ${executedTxId} 執行，本草稿未再執行`,
        updatedAt: new Date().toISOString(),
      });
    };

    const draftNotFound = (txId: string): GuardToolResult<TResult> => ({
      ok: false,
      status: 'blocked',
      txId,
      issues: ['E_PENDING_DRAFT_NOT_FOUND'],
      error: `找不到待核准草稿 "${txId}"（或已被核准／駁回）`,
    });

    const replay = (record: OutboxEffectRecord, idempotencyKey: string): GuardToolResult<TResult> => {
      const receipt = record.payload as unknown as ToolFirewallReceipt<TInput, TResult> & {
        resultUnavailable?: true;
      };
      return {
        ok: true,
        status: 'replayed_idempotent',
        txId: record.txId,
        undoToken: record.effectId,
        idempotencyKey,
        result: structuredClone(receipt.result) as TResult,
        cached: true,
        ...(receipt.resultUnavailable ? { resultUnavailable: true as const } : {}),
      };
    };

    /** 同一把鍵已有紀錄：重播結果、等待執行者、對帳，或說明如何人工解鎖 */
    const settleExisting = async (
      record: OutboxEffectRecord,
      idempotencyKey: string,
    ): Promise<GuardToolResult<TResult>> => {
      const unknownState = (
        code: string,
        error: string,
        retryAfterMs?: number,
      ): GuardToolResult<TResult> => ({
        ok: false,
        status: 'unknown_state_in_flight',
        txId: record.txId,
        idempotencyKey,
        issues: [code],
        error,
        ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
      });
      const howToUnlock = `查證外部系統後，以 resolveEffect({ effect: "${record.txId}", outcome, reason }, credential) 記錄真正的結果`;

      const contentUnknown = isContentUnknown(record);
      if (record.status === 'delivered' && contentUnknown) {
        return {
          ok: false,
          status: 'blocked',
          txId: record.txId,
          idempotencyKey,
          issues: ['E_EFFECT_CONTENT_UNKNOWN'],
          error:
            `E_EFFECT_CONTENT_UNKNOWN: 冪等鍵 "${idempotencyKey}" 在舊版已執行過一次（${record.txId}），但當時的內容沒有留下紀錄，` +
            '無法確認是不是這次的請求，因此不回傳舊結果，也不再執行。請到外部系統核對；若這是另一張單，請使用它自己的單號',
        };
      }
      if (record.status === 'delivered') return replay(record, idempotencyKey);
      if (record.status !== 'pending' && record.status !== 'reconciling' && record.status !== 'compensating') {
        return {
          ok: false,
          status: 'blocked',
          txId: record.txId,
          idempotencyKey,
          issues: ['E_IDEMPOTENCY_KEY_TERMINAL_LOCKED'],
          error: `冪等鍵 "${idempotencyKey}" 的操作已結束（${record.status}），不會再次執行。要重新執行請使用新的鍵`,
        };
      }
      if (isLeaseAlive(record)) {
        return unknownState(
          'E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE',
          `冪等鍵 "${idempotencyKey}" 的操作正在進行中（${record.status}），請稍後再查，不要重送`,
          Math.max(0, (record.leaseExpiresAt ?? Date.parse(record.updatedAt) + LEGACY_IN_FLIGHT_GRACE_MS) - Date.now()),
        );
      }
      if (record.status === 'compensating') {
        return unknownState('E_COMPENSATION_UNKNOWN_STATE', `前次補償的結果不明，禁止重送。${howToUnlock}`);
      }
      // 不知道當時的內容就無從自動對帳，只能由人查證
      if (!toolOpts.reconcile || contentUnknown) {
        return unknownState(
          'E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE',
          `冪等鍵 "${idempotencyKey}" 前次執行結果不明，為避免重複執行拒絕重送。${howToUnlock}`,
        );
      }

      const holder = randomUUID();
      const locked = changeEffect(record.effectId, { as: 'takeover', from: record.status }, () => ({
        status: 'reconciling',
        ...newLease(holder),
      }));
      if (!locked.ok) {
        if (locked.current?.status === 'delivered') return replay(locked.current, idempotencyKey);
        return unknownState('E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE', '其他行程正在對帳，請稍後再查，不要重送', leaseMs);
      }

      const receipt = record.payload as unknown as ToolFirewallReceipt<TInput, TResult>;
      const stopRenewing = keepLease(record.effectId, holder);
      const finish = (next: Partial<OutboxEffectRecord>): EffectChange =>
        changeEffect(record.effectId, { as: 'holder', holder }, () => ({ ...next, ...releasedLease }));
      try {
        const outcome = await withTimeout(
          Promise.resolve(toolOpts.reconcile(structuredClone(receipt))),
          toolOpts.reconcileTimeoutMs ?? DEFAULT_RECONCILE_TIMEOUT_MS,
        );
        stopRenewing();
        if (outcome.resolved) {
          const done = finish({
            status: 'delivered',
            lastError: undefined,
            payload: {
              ...receipt,
              ...toStorableResult(outcome.result),
              status: 'executed',
              updatedAt: new Date().toISOString(),
            },
          });
          const latest = done.ok ? done.record : done.current;
          if (latest?.status === 'delivered') return replay(latest, idempotencyKey);
          return unknownState('E_EFFECT_LEASE_LOST', `對帳期間狀態已被其他行程改變，請稍後再查。${howToUnlock}`);
        }
        const reason = outcome.reason || '對帳未取得結論';
        const notExecuted = outcome.confirmedNotExecuted === true;
        const released = finish({ status: notExecuted ? 'failed_retryable' : 'pending', lastError: reason });
        if (!released.ok && released.current?.status === 'delivered') {
          return replay(released.current, idempotencyKey);
        }
        if (notExecuted && released.ok) {
          return {
            ok: false,
            status: 'execution_error',
            txId: record.txId,
            idempotencyKey,
            issues: ['E_PREVIOUS_ATTEMPT_NOT_EXECUTED'],
            error: `前次操作確認沒有執行（${reason}）。以同一把鍵再送一次即可執行`,
          };
        }
        return unknownState('E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE', `對帳仍無法確認結果（${reason}）。${howToUnlock}`);
      } catch (err) {
        stopRenewing();
        const message = errorText(err);
        try {
          finish({ status: 'pending', lastError: message });
        } catch {
          // 寫不進去時等租約到期，其他行程可再次對帳
        }
        return unknownState('E_RECONCILE_FAILED_UNKNOWN_STATE', `對帳函式執行失敗（${message}），結果仍不明。${howToUnlock}`);
      }
    };

    const handle = ((rawInput: unknown, meta: GuardToolCallMeta = {}) =>
      invoke(rawInput, meta)) as GuardedToolHandle<TInput, TResult>;
    Object.defineProperty(handle, 'name', { value: toolName, configurable: true });
    handle.approveAndExecute = async (txId: string, credential: unknown) => {
      const draft = loadTx(txId);
      const inScope = draft !== undefined && draft.domain === domain && draft.tenantId === tenantId;
      const sameTool = draft?.goal === `tool:${toolName}`;
      const staged = draft?.status === 'staged';
      // 範圍外的草稿一律回「找不到」，也不送進核可人驗證，避免透露其他租戶的資料
      if (!draft || !inScope || !sameTool || !staged) return draftNotFound(txId);

      const saved = draft.afterState as
        | { rawInput?: unknown; idempotencyKey?: string; safeInput?: unknown }
        | undefined;
      if (saved?.rawInput === undefined) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_PENDING_DRAFT_INCOMPLETE'],
          error: `草稿 "${txId}" 由舊版建立，沒有保存原始輸入，請申請人重新送出`,
        };
      }
      if (draft.actorUserId === UNKNOWN_ACTOR) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_ACTOR_REQUIRED'],
          error: `E_ACTOR_REQUIRED: 草稿 "${txId}" 沒有記錄申請人，無法確認核可人不是本人。請以 meta.actorId 重新送出`,
        };
      }
      const identity = await authenticate(credential, {
        purpose: 'approve_draft',
        domain,
        tenantId,
        toolName,
        txId,
        requestedBy: draft.actorUserId,
        input: structuredClone(saved.safeInput),
      });
      const approverId = 'approverId' in identity ? identity.approverId : undefined;
      const gate = check_effect_approval_gate({
        same_tenant_and_domain: inScope,
        same_tool: sameTool,
        draft_is_staged: staged,
        approver_authenticated: approverId !== undefined,
        approver_is_requester:
          approverId !== undefined && normalizeIdentity(approverId) === normalizeIdentity(draft.actorUserId),
      });
      if (!gate.ok || approverId === undefined) {
        const errors = gate.ok ? ['E_APPROVER_NOT_AUTHENTICATED'] : gate.errors;
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: 'error' in identity ? [identity.error.split(':')[0]] : errors,
          error: 'error' in identity ? identity.error : `${errors.join('; ')}: 申請人不得核可自己提出的操作`,
        };
      }
      return invoke(
        structuredClone(saved.rawInput),
        {
          actorId: draft.actorUserId,
          ...(keySource === 'caller' ? { idempotencyKey: saved.idempotencyKey } : {}),
        },
        { draftTxId: txId, approverId, approvedInput: saved.safeInput, approvedKey: saved.idempotencyKey },
      );
    };

    return handle;
  };

  const findEffect = (idOrTxId: string): OutboxEffectRecord | undefined =>
    loadOutboxById(idOrTxId) ??
    store.loadOutboxEffects(domain, { tenantId, txId: idOrTxId }).find((e) => !e.isCompensation);

  return {
    domain,
    store,
    guardTool: guardToolImpl,
    async undo(undoToken: string, reason = 'manual_undo') {
      const target = loadOutboxById(undoToken);
      if (!target) {
        return { ok: false, error: `找不到 undoToken "${undoToken}" 對應之執行紀錄` };
      }
      const compensator = compensators.get(target.effectName);
      if (!compensator) {
        return { ok: false, error: `工具 "${target.effectName}" 未註冊 compensate 補償函式` };
      }
      const howToUnlock = `查證後以 resolveEffect({ effect: "${undoToken}", outcome: "compensated" 或 "not_compensated", reason }, credential) 解鎖`;
      if (target.status === 'compensated') {
        return { ok: false, error: `undoToken "${undoToken}" 已完成補償回滾，不可重複補償` };
      }
      if (target.status === 'compensating') {
        return {
          ok: false,
          error: isLeaseAlive(target)
            ? `E_EFFECT_IN_FLIGHT: undoToken "${undoToken}" 正在補償中`
            : `E_COMPENSATION_UNKNOWN_STATE: 前次補償結果不明，為避免重複退款拒絕重試。${howToUnlock}`,
        };
      }
      if (target.status !== 'delivered') {
        return { ok: false, error: `執行紀錄狀態為 "${target.status}"，無法補償` };
      }
      if (isContentUnknown(target)) {
        return {
          ok: false,
          error: `E_EFFECT_CONTENT_UNKNOWN: 舊紀錄 "${undoToken}" 沒有留下當時的內容，無法自動補償；請直接在外部系統處理`,
        };
      }

      // 先搶鎖（delivered -> compensating）再呼叫外部補償，避免同時退款兩次
      const holder = randomUUID();
      const locked = changeEffect(undoToken, { as: 'takeover', from: 'delivered' }, (cur) => ({
        status: 'compensating',
        compensationAttempts: (cur.compensationAttempts ?? 0) + 1,
        lastError: undefined,
        ...newLease(holder),
      }));
      if (!locked.ok) {
        return { ok: false, error: `undoToken "${undoToken}" 已被其他併發請求搶先補償` };
      }
      const attempts = locked.record.compensationAttempts ?? 0;
      const receipt = target.payload as unknown as ToolFirewallReceipt;
      const stopRenewing = keepLease(undoToken, holder);
      try {
        await compensator(structuredClone(receipt));
      } catch (err) {
        stopRenewing();
        const message = errorText(err);
        try {
          changeEffect(undoToken, { as: 'holder', holder }, () => ({
            status: 'compensating',
            lastError: `COMPENSATION_UNKNOWN_STATE: ${message}`,
            ...releasedLease,
          }));
        } catch {
          // 寫不進去時租約會到期，仍維持 compensating
        }
        return {
          ok: false,
          error: `E_COMPENSATION_UNKNOWN_STATE: 補償執行異常（${message}），結果不明。${howToUnlock}`,
        };
      }
      stopRenewing();

      try {
        const done = runAtomic(() => {
          const now = new Date().toISOString();
          const change = changeEffect(undoToken, { as: 'compensator_done', attempts }, () => ({
            status: 'compensated',
            lastError: undefined,
            payload: { ...receipt, status: 'compensated', updatedAt: now },
            ...releasedLease,
          }));
          if (change.ok) recordCompensation(change.record, reason, now);
          return change;
        });
        const alreadyRecorded =
          !done.ok &&
          done.current?.status === 'compensated' &&
          done.current.compensationAttempts === attempts;
        if (done.ok || alreadyRecorded) return { ok: true, txId: target.txId };
        return {
          ok: false,
          error: `E_EFFECT_STATE_CHANGED: 這次補償已完成，但期間又有另一次補償開始（目前為 "${done.current?.status ?? '不存在'}"），請人工核對是否重複退款`,
        };
      } catch (err) {
        return {
          ok: false,
          error: `E_EFFECT_NOT_RECORDED: 補償已執行，但帳本寫入失敗（${errorText(err)}）。請勿重試。${howToUnlock}`,
        };
      }
    },
    listTransactions() {
      return store.loadTransactions(domain).filter((tx) => tx.tenantId === tenantId);
    },
    listUnresolvedEffects() {
      return (['pending', 'reconciling', 'compensating'] as const)
        .flatMap((status) => store.loadOutboxEffects(domain, { tenantId, status }))
        .filter((e) => !e.isCompensation)
        .map((e) => ({
          txId: e.txId,
          undoToken: e.effectId,
          toolName: e.effectName,
          idempotencyKey: String((e.payload as { idempotencyKey?: unknown }).idempotencyKey ?? e.idempotencyKey),
          status: e.status,
          inProgress: isLeaseAlive(e),
          ...(e.leaseExpiresAt ? { leaseExpiresAt: new Date(e.leaseExpiresAt).toISOString() } : {}),
          ...(e.lastError ? { lastError: e.lastError } : {}),
          input: (e.payload as { input?: unknown }).input,
          updatedAt: e.updatedAt,
        }));
    },
    async resolveEffect(request: ResolveEffectRequest, credential: unknown) {
      const target = findEffect(request.effect);
      if (!target) {
        return { ok: false, error: `E_EFFECT_NOT_FOUND: 找不到 "${request.effect}" 對應的副作用紀錄` };
      }
      const reason = typeof request.reason === 'string' ? request.reason.trim() : '';
      const identity = await authenticate(credential, {
        purpose: 'resolve_effect',
        domain,
        tenantId,
        toolName: target.effectName,
        txId: target.txId,
        requestedBy: loadTx(target.txId)?.actorUserId ?? UNKNOWN_ACTOR,
        input: (target.payload as { input?: unknown }).input,
      });
      if ('error' in identity) return { ok: false, error: identity.error };

      return runAtomic((): { ok: true; txId: string; status: string } | { ok: false; error: string } => {
        const current = loadOutboxById(target.effectId);
        if (!current) return { ok: false, error: 'E_EFFECT_NOT_FOUND' };
        const now = new Date().toISOString();
        const resolutions: OutboxManualResolution[] = [
          ...(current.resolutions ?? []),
          { outcome: request.outcome, resolvedBy: identity.approverId, reason, resolvedAt: now },
        ];

        if (
          request.outcome === 'assign_key' ||
          request.outcome === 'separate_request' ||
          request.outcome === 'retire_legacy'
        ) {
          return answerLegacy(current, request.outcome, String(request.idempotencyKey ?? '').trim(), resolutions);
        }

        if (!isEffectStatus(current.status)) {
          return { ok: false, error: `E_EFFECT_NOT_UNRESOLVED: 狀態為 "${current.status}"` };
        }
        const gate = check_effect_resolution_gate({
          status: current.status,
          outcome: request.outcome,
          lease_alive: isLeaseAlive(current),
          resolver_authenticated: true,
          reason_present: reason.length > 0,
        });
        if (!gate.ok) {
          return {
            ok: false,
            error:
              `${gate.errors.join('; ')}: 紀錄 ${current.txId} 目前為 "${current.status}"，無法記錄 "${request.outcome}"` +
              (gate.errors.includes('E_EFFECT_IN_FLIGHT')
                ? '。仍有行程在執行；若該行程已卡住，請先結束它，租約到期後再解鎖'
                : ''),
          };
        }
        const nextStatus = (
          {
            executed: 'delivered',
            not_executed: 'failed_retryable',
            compensated: 'compensated',
            not_compensated: 'delivered',
          } as const
        )[request.outcome];
        const change = changeEffect(current.effectId, { as: 'takeover', from: current.status }, (cur) => ({
          status: nextStatus,
          resolutions,
          ...(request.outcome === 'not_executed' ? {} : { lastError: undefined }),
          payload: {
            ...cur.payload,
            ...(request.outcome === 'executed'
              ? { ...toStorableResult(request.result), status: 'executed' }
              : request.outcome === 'compensated'
                ? { status: 'compensated' }
                : {}),
            updatedAt: now,
          },
          ...releasedLease,
        }));
        if (!change.ok) return { ok: false, error: change.errors.join('; ') };
        if (request.outcome === 'compensated') recordCompensation(change.record, reason, now);
        return { ok: true, txId: change.record.txId, status: change.record.status };
      });
    },
    close() {
      if (ownsStore) {
        store.close();
      }
    },
  };

  /** 人工回答新請求與沒有單號的舊紀錄是什麼關係；須在交易內呼叫 */
  function answerLegacy(
    old: OutboxEffectRecord,
    answer: 'assign_key' | 'separate_request' | 'retire_legacy',
    key: string,
    resolutions: OutboxManualResolution[],
  ): { ok: true; txId: string; status: string } | { ok: false; error: string } {
    const resolution: OutboxManualResolution = {
      ...resolutions.at(-1)!,
      ...(answer === 'retire_legacy' ? {} : { idempotencyKey: key }),
    };
    const withAnswer = (row: OutboxEffectRecord) => ({ resolutions: [...(row.resolutions ?? []), resolution] });
    const storageKey = `${old.effectName}::${key}`;
    const gate = check_legacy_answer_gate({
      answer,
      is_keyless_legacy: isUnkeyedLegacy(old),
      resolver_authenticated: true,
      reason_present: resolution.reason.length > 0,
      request_key_present: key.length > 0,
      request_key_in_use: key.length > 0 && loadOutboxByKey(storageKey) !== undefined,
    });
    if (!gate.ok) {
      return { ok: false, error: `${gate.errors.join('; ')}: 舊紀錄 ${old.txId}，"${answer}"，單號 "${key}"` };
    }
    if (answer === 'assign_key') {
      if (!rekeyEffect(old, key, undefined, withAnswer(old))) {
        return { ok: false, error: `E_IDEMPOTENCY_KEY_REUSED: 單號 "${key}" 已有其他紀錄` };
      }
    } else if (answer === 'retire_legacy') {
      for (const row of loadUnkeyedLegacy(old.effectName)) detachLegacy(row, withAnswer(row));
    } else {
      // 只替這個單號記下「確認未執行過」；舊紀錄維持待確認，真正的重送仍會被擋下
      const at = resolution.resolvedAt;
      const txId = `fw-${Date.now()}-${randomBytes(4).toString('hex')}`;
      const effectId = `undo-${sha256Hex(`${txId}:${storageKey}`).slice(0, 16)}`;
      store.saveOutboxEffect({
        effectId,
        idempotencyKey: storageKey,
        txId,
        domain,
        tenantId,
        version: 1,
        effectName: old.effectName,
        isCompensation: false,
        status: 'failed_retryable',
        attempts: 0,
        maxAttempts: 1,
        payload: {
          txId,
          undoToken: effectId,
          toolName: old.effectName,
          idempotencyKey: key,
          input: {},
          status: 'failed',
          createdAt: at,
          updatedAt: at,
        },
        createdAt: at,
        updatedAt: at,
        resolutions: [{ ...resolution, comparedWithTxId: old.txId }],
      });
    }
    return { ok: true, txId: old.txId, status: old.status };
  }

  function recordCompensation(target: OutboxEffectRecord, reason: string, at: string): void {
    store.saveOutboxEffect({
      effectId: `comp-${target.effectId}`,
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
      payload: { reason, compensatedEffectId: target.effectId },
      createdAt: at,
      updatedAt: at,
    });
  }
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
    authenticateApprover?: CreateToolFirewallOptions['authenticateApprover'];
  },
): GuardedToolHandle<TInput, TResult> & {
  close(): void;
  undo: ToolFirewall['undo'];
  resolveEffect: ToolFirewall['resolveEffect'];
} {
  const fw = createToolFirewall({
    domain: `tool:${options.name}`,
    dbPath: options.dbPath,
    workspaceRoot: options.workspaceRoot,
    authenticateApprover: options.authenticateApprover,
  });
  const fn = fw.guardTool(options) as GuardedToolHandle<TInput, TResult> & {
    close(): void;
    undo: ToolFirewall['undo'];
    resolveEffect: ToolFirewall['resolveEffect'];
  };
  fn.close = () => fw.close();
  fn.resolveEffect = (request, credential) => fw.resolveEffect(request, credential);
  fn.undo = (undoToken, reason) => fw.undo(undoToken, reason);
  return fn;
}
