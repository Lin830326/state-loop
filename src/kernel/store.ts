import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { verifyDetachedEd25519 } from './capability.ts';
import type { PersistedRevocationRecord } from './capability.ts';
import { legacyContentHashKey, legacyMatchValue, sha256Hex } from './effect-content.ts';
import type {
  BurnableHoldoutEpoch,
  CanonicalReadOnlyTool,
  ConsolidatedSkillPack,
} from './aesa-types.ts';
import type { ExecutionTraceRecord } from './causal-sleep.ts';
import type {
  CrystallizationCandidate,
  CrystallizedAction,
  EffectHandlerEvolutionState,
  ExecutionObservation,
  FencingWatermarkRecord,
  KernelTransaction,
  OutboxEffectRecord,
  OutboxFilter,
  OutboxStatus,
  RuleApprovalRecord,
  VeteranLesson,
} from './types.ts';

/** 計算程式碼原文的 SHA-256 雜湊值，供持久化防竄改驗簽使用 */
export function computeCodeDigest(sourceCode: string): string {
  return createHash('sha256').update(sourceCode, 'utf8').digest('hex');
}

/** 從持久化儲存載入已結晶 Action 時，若發現程式碼雜湊與驗簽不符則拋出此錯誤 */
export class ActionIntegrityError extends Error {
  readonly code = 'ACTION_CODE_INTEGRITY_VIOLATION';
  readonly actionId: string;
  readonly actionName: string;

  constructor(actionId: string, actionName: string, message?: string) {
    super(
      message ??
        `已結晶 Action "${actionName}" (${actionId}) 的程式碼雜湊驗簽失敗，疑似遭外部竄改`,
    );
    this.name = 'ActionIntegrityError';
    this.actionId = actionId;
    this.actionName = actionName;
  }
}

/** 從持久化儲存載入唯讀工具時，若發現程式碼雜湊與驗簽不符則拋出此錯誤 */
export class ToolIntegrityError extends Error {
  readonly code = 'TOOL_CODE_INTEGRITY_VIOLATION';
  readonly toolId: string;
  readonly toolName: string;

  constructor(toolId: string, toolName: string, message?: string) {
    super(
      message ??
        `唯讀工具 "${toolName}" (${toolId}) 的程式碼雜湊驗簽失敗，疑似遭外部竄改`,
    );
    this.name = 'ToolIntegrityError';
    this.toolId = toolId;
    this.toolName = toolName;
  }
}

/**
 * 內嵌核心的領域無關持久化介面（KernelStore）。
 * 保存版本鏈、事務紀錄、行為觀察、結晶候選與已結晶的 0-Token Action。
 */
export interface KernelStore {
  /** 選配：在原子交易（如 SQLite BEGIN IMMEDIATE）中執行批次操作 */
  runAtomic?<T>(fn: () => T): T;
  saveVersion<TState>(domain: string, version: number, state: TState): void;
  /** 選配：原子比對目前最新版本並寫入下一版（防多進程 TOCTOU） */
  saveVersionCas?<TState>(
    domain: string,
    expectedVersion: number,
    nextVersion: number,
    state: TState,
  ): { ok: true } | { ok: false; actualVersion: number };
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  loadVersion?<TState>(domain: string, version: number): TState | undefined;
  loadLatestVersion?<TState>(domain: string): { version: number; state: TState } | undefined;
  getLatestVersionNumber?(domain: string): number;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  loadTransactionById?<TState>(txId: string): KernelTransaction<TState> | undefined;
  saveObservation<TState>(obs: ExecutionObservation<TState>): void;
  loadObservations<TState>(domain: string): ExecutionObservation<TState>[];
  saveCandidate(candidate: CrystallizationCandidate): void;
  loadCandidates(domain: string): CrystallizationCandidate[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: OutboxFilter): OutboxEffectRecord[];
  loadOutboxEffectByKey?(
    domain: string,
    tenantId: string,
    idempotencyKey: string,
  ): OutboxEffectRecord | undefined;
  loadOutboxEffectById?(effectId: string): OutboxEffectRecord | undefined;
  transitionOutboxStatus?(
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean;
  /** 選配：替 0.9.x 自動產生鍵值的副作用換上真正的單號，並解除舊紀錄標記；單號已被使用則回傳 false */
  rekeyOutboxEffect?(effectId: string, nextRecord: OutboxEffectRecord): boolean;
  /** 選配：列出尚未補上單號的 0.9.x 副作用；matchValue 指定時只回傳內容相同者 */
  loadLegacyOutboxEffects?(
    domain: string,
    tenantId: string,
    toolName: string,
    matchValue?: string,
  ): OutboxEffectRecord[];
  saveWatermark?(record: FencingWatermarkRecord): void;
  loadWatermarks?(domain: string): FencingWatermarkRecord[];
  allocateNextFencingToken?(
    domain: string,
    tenantId: string,
    currentVersion: number,
    activeSpecHash: string,
    casMerkleRoot: string,
  ): number;
  saveLesson?(lesson: VeteranLesson): void;
  loadLessons?(domain: string): VeteranLesson[];
  saveTool?(tool: CanonicalReadOnlyTool): void;
  loadTools?(domain: string): CanonicalReadOnlyTool[];
  saveSkill?(skill: ConsolidatedSkillPack): void;
  loadSkills?(domain: string): ConsolidatedSkillPack[];
  saveHoldoutEpoch?(epoch: BurnableHoldoutEpoch): void;
  loadHoldoutEpochs?(domain: string): BurnableHoldoutEpoch[];
  saveExecutionTrace?(trace: ExecutionTraceRecord): void;
  loadExecutionTraces?(domain: string, tenantId?: string): ExecutionTraceRecord[];
  saveEffectHandlerState?(domain: string, state: EffectHandlerEvolutionState): void;
  loadEffectHandlerStates?(domain: string): EffectHandlerEvolutionState[];
  saveRevocation?(domain: string, record: PersistedRevocationRecord): void;
  loadRevocations?(domain: string): PersistedRevocationRecord[];
  /** 選配：新增一筆規則核准；帳本最新序號不是 expectedLatestSeq 時不寫入，回傳 false */
  appendRuleApproval?(record: RuleApprovalRecord, expectedLatestSeq: number): boolean;
  /** 選配：最新一次的規則核准 */
  loadLatestRuleApproval?(scope: string): RuleApprovalRecord | undefined;
  /** 選配：最新核准的序號，沒有紀錄為 0 */
  latestRuleApprovalSeq?(scope: string): number;
  /** 選配：列出目前帳本中所有已知 domain */
  listDomains?(): string[];
  close(): void;
}

/** 預設記憶體儲存實作 */
export class InMemoryKernelStore implements KernelStore {
  private readonly versions = new Map<string, Map<number, unknown>>();
  private readonly txs = new Map<string, KernelTransaction>();
  private readonly observations = new Map<string, ExecutionObservation>();
  private readonly candidates = new Map<string, CrystallizationCandidate>();
  private readonly actions = new Map<string, CrystallizedAction>();
  private readonly outbox = new Map<string, OutboxEffectRecord>();
  private readonly watermarks = new Map<string, FencingWatermarkRecord>();
  private readonly lessons = new Map<string, VeteranLesson>();
  private readonly tools = new Map<string, CanonicalReadOnlyTool>();
  private readonly skills = new Map<string, ConsolidatedSkillPack>();
  private readonly holdoutEpochs = new Map<string, BurnableHoldoutEpoch>();
  private readonly executionTraces = new Map<string, ExecutionTraceRecord>();
  private readonly effectHandlerStates = new Map<string, EffectHandlerEvolutionState>();
  private readonly revocations = new Map<string, PersistedRevocationRecord>();

  runAtomic<T>(fn: () => T): T {
    return fn();
  }

  saveVersionCas<TState>(
    domain: string,
    expectedVersion: number,
    nextVersion: number,
    state: TState,
  ): { ok: true } | { ok: false; actualVersion: number } {
    const actualVersion = this.getLatestVersionNumber(domain);
    if (actualVersion !== expectedVersion || nextVersion !== expectedVersion + 1) {
      return { ok: false, actualVersion };
    }
    this.saveVersion(domain, nextVersion, state);
    return { ok: true };
  }

  loadVersion<TState>(domain: string, version: number): TState | undefined {
    const state = this.versions.get(domain)?.get(version);
    return state === undefined ? undefined : (structuredClone(state) as TState);
  }

  loadLatestVersion<TState>(domain: string): { version: number; state: TState } | undefined {
    const domainMap = this.versions.get(domain);
    if (!domainMap || domainMap.size === 0) return undefined;
    let maxVer = -1;
    for (const v of domainMap.keys()) {
      if (v > maxVer) maxVer = v;
    }
    if (maxVer < 0) return undefined;
    return { version: maxVer, state: structuredClone(domainMap.get(maxVer)) as TState };
  }

  getLatestVersionNumber(domain: string): number {
    const domainMap = this.versions.get(domain);
    if (!domainMap || domainMap.size === 0) return 0;
    let maxVer = 0;
    for (const v of domainMap.keys()) {
      if (v > maxVer) maxVer = v;
    }
    return maxVer;
  }

  saveVersion<TState>(domain: string, version: number, state: TState): void {
    let domainMap = this.versions.get(domain);
    if (!domainMap) {
      domainMap = new Map();
      this.versions.set(domain, domainMap);
    }
    domainMap.set(version, structuredClone(state));
  }

  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }> {
    const domainMap = this.versions.get(domain);
    if (!domainMap) return [];
    return Array.from(domainMap.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([version, state]) => ({ version, state: structuredClone(state) as TState }));
  }

  pruneVersionsAfter(domain: string, maxVersion: number): void {
    const domainMap = this.versions.get(domain);
    if (!domainMap) return;
    for (const ver of Array.from(domainMap.keys())) {
      if (ver > maxVersion) domainMap.delete(ver);
    }
  }

  saveTransaction<TState>(tx: KernelTransaction<TState>): void {
    this.txs.set(tx.txId, structuredClone(tx));
  }

  loadTransactions<TState>(domain: string): KernelTransaction<TState>[] {
    return Array.from(this.txs.values())
      .filter((tx) => tx.domain === domain)
      .map((tx) => structuredClone(tx) as KernelTransaction<TState>);
  }

  loadTransactionById<TState>(txId: string): KernelTransaction<TState> | undefined {
    const found = this.txs.get(txId);
    return found ? (structuredClone(found) as KernelTransaction<TState>) : undefined;
  }

  saveObservation<TState>(obs: ExecutionObservation<TState>): void {
    this.observations.set(obs.observationId, structuredClone(obs));
  }

  loadObservations<TState>(domain: string): ExecutionObservation<TState>[] {
    return Array.from(this.observations.values())
      .filter((o) => o.domain === domain)
      .map((o) => structuredClone(o) as ExecutionObservation<TState>);
  }

  saveCandidate(candidate: CrystallizationCandidate): void {
    this.candidates.set(candidate.candidateId, structuredClone(candidate));
  }

  loadCandidates(domain: string): CrystallizationCandidate[] {
    return Array.from(this.candidates.values())
      .filter((c) => c.domain === domain)
      .map((c) => structuredClone(c));
  }

  saveAction(action: CrystallizedAction): void {
    // 依 (domain, tenantId, name) 唯一鍵去重，與 SQLite UNIQUE(domain, tenant_id, name) 一致
    for (const [id, existing] of this.actions.entries()) {
      if (
        existing.domain === action.domain &&
        existing.tenantId === action.tenantId &&
        existing.name === action.name &&
        id !== action.actionId
      ) {
        this.actions.delete(id);
      }
    }
    this.actions.set(action.actionId, structuredClone(action));
  }

  loadActions(domain: string): CrystallizedAction[] {
    return Array.from(this.actions.values())
      .filter((a) => a.domain === domain)
      .map((a) => structuredClone(a));
  }

  private outboxScopeKey(domain: string, tenantId: string, idempotencyKey: string): string {
    return `${domain}\0${tenantId}\0${idempotencyKey}`;
  }

  saveOutboxEffect(effect: OutboxEffectRecord): void {
    this.outbox.set(
      this.outboxScopeKey(effect.domain, effect.tenantId, effect.idempotencyKey),
      structuredClone(effect),
    );
  }

  loadOutboxEffects(domain: string, filter?: OutboxFilter): OutboxEffectRecord[] {
    return Array.from(this.outbox.values())
      .filter((e) => {
        if (e.domain !== domain) return false;
        if (filter?.tenantId && e.tenantId !== filter.tenantId) return false;
        if (filter?.status && e.status !== filter.status) return false;
        if (filter?.txId && e.txId !== filter.txId) return false;
        return true;
      })
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .map((e) => structuredClone(e));
  }

  loadOutboxEffectByKey(
    domain: string,
    tenantId: string,
    idempotencyKey: string,
  ): OutboxEffectRecord | undefined {
    const found = this.outbox.get(this.outboxScopeKey(domain, tenantId, idempotencyKey));
    return found ? structuredClone(found) : undefined;
  }

  loadOutboxEffectById(effectId: string): OutboxEffectRecord | undefined {
    for (const e of this.outbox.values()) {
      if (e.effectId === effectId) return structuredClone(e);
    }
    return undefined;
  }

  transitionOutboxStatus(
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean {
    for (const [k, e] of this.outbox.entries()) {
      if (e.effectId === effectId) {
        if (!expectedStatuses.includes(e.status)) return false;
        this.outbox.set(k, structuredClone(nextRecord));
        return true;
      }
    }
    return false;
  }

  saveWatermark(record: FencingWatermarkRecord): void {
    const key = `${record.domain}::${record.tenantId}`;
    const prev = this.watermarks.get(key);
    const merged: FencingWatermarkRecord = prev
      ? {
          ...record,
          lastFencingToken: Math.max(prev.lastFencingToken, record.lastFencingToken),
        }
      : record;
    this.watermarks.set(key, structuredClone(merged));
  }

  allocateNextFencingToken(
    domain: string,
    tenantId: string,
    currentVersion: number,
    activeSpecHash: string,
    casMerkleRoot: string,
  ): number {
    const key = `${domain}::${tenantId}`;
    const prev = this.watermarks.get(key);
    const nextToken = (prev?.lastFencingToken ?? 0) + 1;
    this.watermarks.set(key, {
      domain,
      tenantId,
      currentVersion,
      lastFencingToken: nextToken,
      activeSpecHash,
      casMerkleRoot,
      updatedAt: new Date().toISOString(),
    });
    return nextToken;
  }

  loadWatermarks(domain: string): FencingWatermarkRecord[] {
    return Array.from(this.watermarks.values())
      .filter((w) => w.domain === domain)
      .map((w) => structuredClone(w));
  }

  saveLesson(lesson: VeteranLesson): void {
    this.lessons.set(
      `${lesson.domain}::${lesson.tenantId}::${lesson.fingerprint}`,
      structuredClone(lesson),
    );
  }

  loadLessons(domain: string): VeteranLesson[] {
    return Array.from(this.lessons.values())
      .filter((l) => l.domain === domain)
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .map((l) => structuredClone(l));
  }

  saveTool(tool: CanonicalReadOnlyTool): void {
    this.tools.set(tool.toolId, structuredClone(tool));
  }

  loadTools(domain: string): CanonicalReadOnlyTool[] {
    return Array.from(this.tools.values())
      .filter((t) => t.domain === domain)
      .map((t) => structuredClone(t));
  }

  saveSkill(skill: ConsolidatedSkillPack): void {
    this.skills.set(skill.skillId, structuredClone(skill));
  }

  loadSkills(domain: string): ConsolidatedSkillPack[] {
    return Array.from(this.skills.values())
      .filter((s) => s.domain === domain)
      .map((s) => structuredClone(s));
  }

  saveHoldoutEpoch(epoch: BurnableHoldoutEpoch): void {
    this.holdoutEpochs.set(epoch.epochId, structuredClone(epoch));
  }

  loadHoldoutEpochs(domain: string): BurnableHoldoutEpoch[] {
    return Array.from(this.holdoutEpochs.values())
      .filter((e) => e.domain === domain)
      .map((e) => structuredClone(e));
  }

  saveExecutionTrace(trace: ExecutionTraceRecord): void {
    this.executionTraces.set(trace.traceId, structuredClone(trace));
  }

  loadExecutionTraces(domain: string, tenantId?: string): ExecutionTraceRecord[] {
    return Array.from(this.executionTraces.values())
      .filter((t) => t.domain === domain && (!tenantId || t.tenantId === tenantId))
      .map((t) => structuredClone(t));
  }

  saveEffectHandlerState(domain: string, state: EffectHandlerEvolutionState): void {
    this.effectHandlerStates.set(
      `${domain}::${state.effectName}::${state.handlerId}`,
      structuredClone(state),
    );
  }

  loadEffectHandlerStates(domain: string): EffectHandlerEvolutionState[] {
    const prefix = `${domain}::`;
    const out: EffectHandlerEvolutionState[] = [];
    for (const [key, value] of this.effectHandlerStates.entries()) {
      if (key.startsWith(prefix)) {
        out.push(structuredClone(value));
      }
    }
    return out;
  }

  saveRevocation(domain: string, record: PersistedRevocationRecord): void {
    this.revocations.set(
      `${domain}::${record.kind}::${record.value.trim().toLowerCase()}`,
      structuredClone(record),
    );
  }

  loadRevocations(domain: string): PersistedRevocationRecord[] {
    const prefix = `${domain}::`;
    const out: PersistedRevocationRecord[] = [];
    for (const [key, value] of this.revocations.entries()) {
      if (key.startsWith(prefix)) {
        out.push(structuredClone(value));
      }
    }
    return out;
  }

  listDomains(): string[] {
    const seen = new Set<string>();
    for (const d of this.versions.keys()) seen.add(d);
    for (const tx of this.txs.values()) seen.add(tx.domain);
    for (const lesson of this.lessons.values()) seen.add(lesson.domain);
    return Array.from(seen).sort();
  }

  close(): void {
    // 記憶體實作無需釋放外部資源
  }
}

export type KernelTableName =
  | 'kernel_versions'
  | 'kernel_transactions'
  | 'kernel_observations'
  | 'kernel_candidates'
  | 'kernel_actions'
  | 'kernel_outbox'
  | 'kernel_fencing_watermarks'
  | 'kernel_lessons'
  | 'kernel_tools'
  | 'kernel_skills'
  | 'kernel_holdout_epochs'
  | 'kernel_execution_traces'
  | 'kernel_effect_handlers'
  | 'kernel_revocations'
  | 'kernel_rule_approvals';

/**
 * 基於 Node 24 內建 `node:sqlite` 的 StateKernel 持久記憶儲存：
 *   - 5 張表全數領域無關，任意軟體 State 皆可無縫持久化與跨重啟恢復
 *   - `loadActions()` 內建 SHA-256 防竄改驗簽，杜絕外部修改 SQLite 檔注入惡意程式碼
 */
/**
 * 帳本結構版本（PRAGMA user_version）。版本 1：
 *   - 冪等鍵一律以「工具名::」開頭，唯一性以 domain + tenant 為範圍
 *   - requires_state_loop_0_10 沒有預設值：0.9.x 不認得這一欄，寫入新副作用時會失敗，
 *     因此不會用舊規則在已升級的帳本上重複執行
 *   - legacy_match 標記尚未補上單號的 0.9.x 紀錄
 */
export const KERNEL_LEDGER_SCHEMA_VERSION = 1;

/** 帳本無法安全開啟（版本過新，或舊資料無法判讀）。絕不把讀不懂的舊紀錄當成「沒執行過」 */
export class LedgerMigrationError extends Error {
  readonly code: 'E_LEDGER_SCHEMA_TOO_NEW' | 'E_LEDGER_MIGRATION_FAILED';
  constructor(code: LedgerMigrationError['code'], message: string) {
    super(`${code}: ${message}`);
    this.name = 'LedgerMigrationError';
    this.code = code;
  }
}

const FIREWALL_EFFECT_STATUSES: ReadonlySet<string> = new Set<OutboxStatus>([
  'pending',
  'reconciling',
  'failed_retryable',
  'delivered',
  'compensating',
  'compensated',
]);

interface LegacyOutboxRow {
  effect_id: string;
  idempotency_key: string;
  domain: string;
  tenant_id: string;
  effect_name: string;
  status: string;
  payload_json: string;
}

/** 升級時由交易紀錄或殘留欄位補回的執行；沒有 input 代表當時的內容無從得知 */
interface RestoredEffect {
  effectId: string;
  txId: string;
  domain: string;
  tenantId: string;
  toolName: string;
  userKey: string;
  input?: unknown;
  status: OutboxStatus;
  result?: unknown;
  lastError?: string;
  createdAt: string;
  updatedAt: string;
}

/** 同一操作有多筆舊紀錄時，以最能證明「外部動作發生過」的那筆為準 */
export function legacyEvidenceRank(status: string): number {
  if (status === 'delivered' || status === 'dispatched') return 3;
  if (status === 'compensated') return 1;
  if (status === 'failed_retryable') return 0;
  return 2;
}

const OUTBOX_TABLE_COLUMNS = `(
  effect_id TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL,
  tx_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  effect_name TEXT NOT NULL,
  is_compensation INTEGER NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  max_attempts INTEGER NOT NULL,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  legacy_match TEXT,
  requires_state_loop_0_10 INTEGER NOT NULL,
  UNIQUE (domain, tenant_id, idempotency_key)
)`;

export class SqliteKernelStore implements KernelStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private closed = false;
  private txDepth = 0;

  constructor(dbPath: string) {
    this.dbPath = dbPath === ':memory:' ? ':memory:' : resolve(dbPath);
    if (this.dbPath !== ':memory:') {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    try {
      // 必須先設 busy_timeout 再切換 WAL 與建表 DDL，避免多進程冷啟動瞬間觸發 SQLITE_BUSY
      if (this.dbPath !== ':memory:') {
        this.db.exec('PRAGMA busy_timeout = 5000;');
      }
      this.assertSupportedSchema(this.readUserVersion());
      for (let attempt = 0; attempt <= 12; attempt += 1) {
        try {
          if (this.dbPath !== ':memory:') {
            this.db.exec(`
              PRAGMA journal_mode = WAL;
              PRAGMA synchronous = NORMAL;
              PRAGMA temp_store = MEMORY;
              PRAGMA wal_autocheckpoint = 1000;
            `);
          }
          this.db.exec(`
      CREATE TABLE IF NOT EXISTS kernel_versions (
        domain TEXT NOT NULL,
        version INTEGER NOT NULL,
        state_json TEXT NOT NULL,
        saved_at TEXT NOT NULL,
        PRIMARY KEY (domain, version)
      );

      CREATE TABLE IF NOT EXISTS kernel_transactions (
        tx_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        status TEXT NOT NULL,
        mode TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_observations (
        observation_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        diff_signature TEXT NOT NULL,
        committed_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_candidates (
        candidate_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        status TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_actions (
        action_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        status TEXT NOT NULL,
        code_digest TEXT NOT NULL,
        promoted_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        UNIQUE (domain, tenant_id, name)
      );

      CREATE TABLE IF NOT EXISTS kernel_outbox ${OUTBOX_TABLE_COLUMNS};

      CREATE TABLE IF NOT EXISTS kernel_fencing_watermarks (
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        current_version INTEGER NOT NULL,
        last_fencing_token INTEGER NOT NULL,
        active_spec_hash TEXT NOT NULL,
        cas_merkle_root TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (domain, tenant_id)
      );

      CREATE TABLE IF NOT EXISTS kernel_lessons (
        lesson_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        kind TEXT NOT NULL,
        status TEXT NOT NULL,
        hits INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        UNIQUE (domain, tenant_id, fingerprint)
      );

      CREATE TABLE IF NOT EXISTS kernel_tools (
        tool_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        state TEXT NOT NULL,
        code_digest TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_skills (
        skill_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        state TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_holdout_epochs (
        epoch_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        status TEXT NOT NULL,
        rho_remaining REAL NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_execution_traces (
        trace_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        success INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS kernel_effect_handlers (
        domain TEXT NOT NULL,
        effect_name TEXT NOT NULL,
        handler_id TEXT NOT NULL,
        version TEXT NOT NULL,
        lifecycle_state TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (domain, effect_name, handler_id)
      );

      CREATE TABLE IF NOT EXISTS kernel_revocations (
        domain TEXT NOT NULL,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        revoked_at TEXT NOT NULL,
        reason TEXT NOT NULL,
        PRIMARY KEY (domain, kind, value)
      );

      CREATE TABLE IF NOT EXISTS kernel_rule_approvals (
        scope TEXT NOT NULL,
        seq INTEGER NOT NULL,
        via TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approved_at TEXT NOT NULL,
        digest TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (scope, seq)
      );
      CREATE TRIGGER IF NOT EXISTS kernel_rule_approvals_no_update
        BEFORE UPDATE ON kernel_rule_approvals
        BEGIN SELECT RAISE(ABORT, 'kernel_rule_approvals is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS kernel_rule_approvals_no_delete
        BEFORE DELETE ON kernel_rule_approvals
        BEGIN SELECT RAISE(ABORT, 'kernel_rule_approvals is append-only'); END;

      CREATE INDEX IF NOT EXISTS idx_kernel_versions_domain_ver
        ON kernel_versions (domain, version DESC);
      CREATE INDEX IF NOT EXISTS idx_kernel_tx_domain_created
        ON kernel_transactions (domain, tenant_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_kernel_outbox_domain_status
        ON kernel_outbox (domain, tenant_id, status);
      CREATE INDEX IF NOT EXISTS idx_kernel_outbox_scope_key
        ON kernel_outbox (domain, tenant_id, idempotency_key);
      CREATE INDEX IF NOT EXISTS idx_kernel_outbox_tx ON kernel_outbox (domain, tenant_id, tx_id);
      CREATE INDEX IF NOT EXISTS idx_kernel_lessons_domain_status
        ON kernel_lessons (domain, tenant_id, status);
    `);
          break;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const isBusy = /SQLITE_BUSY|SQLITE_LOCKED|database is locked/i.test(msg);
          if (isBusy && attempt < 12) {
            const delayMs = Math.min(35, 5 + attempt * 3);
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delayMs);
            continue;
          }
          throw err;
        }
      }
      this.migrateLedger();
    } catch (err) {
      try {
        this.db.close();
      } catch {
        // ignore secondary close error
      }
      throw err;
    }
  }

  private readUserVersion(): number {
    const row = this.db.prepare('PRAGMA user_version').get() as { user_version: number };
    return Number(row.user_version);
  }

  private assertSupportedSchema(version: number): void {
    if (version <= KERNEL_LEDGER_SCHEMA_VERSION) return;
    throw new LedgerMigrationError(
      'E_LEDGER_SCHEMA_TOO_NEW',
      `帳本結構版本為 ${version}，此版本只支援到 ${KERNEL_LEDGER_SCHEMA_VERSION}。請改用較新的 state-loop 開啟`,
    );
  }

  /**
   * 將 0.9.x 帳本轉成目前格式。整個過程在同一筆交易內：不是全部完成，就是維持原狀並拒絕開啟。
   */
  private migrateLedger(): void {
    if (this.readUserVersion() === KERNEL_LEDGER_SCHEMA_VERSION) return;

    this.runAtomic(() => {
      const locked = this.readUserVersion();
      this.assertSupportedSchema(locked);
      if (locked === KERNEL_LEDGER_SCHEMA_VERSION) return; // 另一個行程剛完成遷移
      const keysWereGlobal = this.rebuildOutbox();
      const { unprefixedKeys, interrupted } = this.alignOutboxIdentity();
      this.normalizeLegacyOutboxRows();
      if (keysWereGlobal) this.restoreOverwrittenEffects(unprefixedKeys, interrupted);
      this.db.exec(`CREATE INDEX IF NOT EXISTS idx_kernel_outbox_legacy
        ON kernel_outbox (domain, tenant_id, legacy_match) WHERE legacy_match IS NOT NULL`);
      this.db.exec(`PRAGMA user_version = ${KERNEL_LEDGER_SCHEMA_VERSION}`);
    });
  }

  /**
   * SQLite 不能直接移除 0.9.1 的全域 UNIQUE，也不能加入沒有預設值的必填欄位，因此重建資料表。
   * 回傳原表的冪等鍵是否為全域唯一（0.9.1 建立的帳本）。
   */
  private rebuildOutbox(): boolean {
    const columns = `effect_id, idempotency_key, tx_id, domain, tenant_id, version, effect_name,
      is_compensation, status, attempts, max_attempts, last_error, created_at, updated_at, payload_json`;
    const existing = this.getTableColumns('kernel_outbox');
    if (existing.includes('requires_state_loop_0_10')) return false; // 新建立的帳本
    const { sql } = this.db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'kernel_outbox'").get() as {
      sql: string;
    };
    this.db.exec(`
      CREATE TABLE kernel_outbox_migrating ${OUTBOX_TABLE_COLUMNS};
      INSERT INTO kernel_outbox_migrating (${columns}, requires_state_loop_0_10)
        SELECT ${columns}, 1 FROM kernel_outbox ORDER BY rowid;
      DROP TABLE kernel_outbox;
      ALTER TABLE kernel_outbox_migrating RENAME TO kernel_outbox;
      CREATE INDEX idx_kernel_outbox_domain_status ON kernel_outbox (domain, tenant_id, status);
      CREATE INDEX idx_kernel_outbox_scope_key ON kernel_outbox (domain, tenant_id, idempotency_key);
      CREATE INDEX idx_kernel_outbox_tx ON kernel_outbox (domain, tenant_id, tx_id);
    `);
    return /\bidempotency_key\s+TEXT\s+NOT\s+NULL\s+UNIQUE\b/i.test(sql);
  }

  /**
   * 0.9.x 以同一把鍵再次寫入時只換掉內容，編號、工具、租戶等欄位仍是第一次的。
   * 內容才是最後一次執行的事實，因此以它改正欄位。
   * 回傳還沒有工具名前綴的鍵，以及執行到一半中斷、又被別的租戶或工具蓋掉的執行（結果不明）。
   */
  private alignOutboxIdentity(): { unprefixedKeys: Set<string>; interrupted: RestoredEffect[] } {
    const rows = this.db
      .prepare(
        `SELECT effect_id, idempotency_key, tx_id, domain, tenant_id, effect_name, status, created_at, payload_json
         FROM kernel_outbox WHERE effect_id LIKE 'undo-%' ORDER BY rowid`,
      )
      .all() as unknown as Array<LegacyOutboxRow & { tx_id: string; created_at: string }>;
    const update = this.db.prepare(
      `UPDATE kernel_outbox SET effect_id = ?, tx_id = ?, domain = ?, tenant_id = ?, effect_name = ? WHERE effect_id = ?`,
    );
    const findTx = this.db.prepare('SELECT 1 FROM kernel_transactions WHERE tx_id = ?');
    const unprefixedKeys = new Set<string>();
    const interrupted: RestoredEffect[] = [];
    for (const row of rows) {
      const { record, userKey, needsPrefix } = this.readLegacyOutboxRow(row);
      if (needsPrefix) unprefixedKeys.add(row.idempotency_key);
      const actual = [record.effectId, record.txId, record.domain, record.tenantId, record.effectName];
      if (actual.some((v) => typeof v !== 'string' || !v) || !record.effectId.startsWith('undo-')) {
        throw new LedgerMigrationError(
          'E_LEDGER_MIGRATION_FAILED',
          `副作用紀錄 ${row.effect_id} 的內容缺少識別欄位，無法確認是否執行過，因此拒絕開啟。帳本未被修改`,
        );
      }
      const stored = [row.effect_id, row.tx_id, row.domain, row.tenant_id, row.effect_name];
      if (actual.every((v, i) => v === stored[i])) continue;
      update.run(...actual, row.effect_id);

      // 欄位所指的第一次執行沒有交易紀錄，代表它執行到一半就中斷
      const otherOwner = [2, 3, 4].some((i) => actual[i] !== stored[i]);
      if (!needsPrefix || !otherOwner || findTx.get(row.tx_id)) continue;
      const input = (record.payload as { input?: unknown }).input;
      const isContentKey = userKey === legacyContentHashKey(record.effectName, input);
      interrupted.push({
        effectId: row.effect_id,
        txId: row.tx_id,
        domain: row.domain,
        tenantId: row.tenant_id,
        toolName: row.effect_name,
        userKey: isContentKey ? legacyContentHashKey(row.effect_name, input) : userKey!,
        ...(isContentKey ? { input } : {}),
        status: 'pending',
        createdAt: row.created_at,
        updatedAt: row.created_at,
      });
    }
    return { unprefixedKeys, interrupted };
  }

  /**
   * 0.9.1 的鍵不分租戶、領域與工具，後寫的執行會蓋掉先前的。交易紀錄仍保有每一次執行，
   * 由它補回被蓋掉的部分，否則那些租戶重送時會再執行一次。
   */
  private restoreOverwrittenEffects(unprefixedKeys: Set<string>, interrupted: RestoredEffect[]): void {
    interface LegacyToolTx extends KernelTransaction<Record<string, unknown>> {
      afterState?: { undoToken?: unknown; idempotencyKey?: unknown; result?: unknown };
    }
    const recorded = new Set<unknown>();
    for (const r of this.db.prepare('SELECT effect_id, tx_id FROM kernel_outbox WHERE is_compensation = 0').all() as Array<{
      effect_id: string;
      tx_id: string;
    }>) {
      recorded.add(r.effect_id).add(r.tx_id);
    }
    // 由新到舊，且先處理已完成的執行：同一把鍵以最近一次執行過的為準
    const txs = (
      this.db
        .prepare(
          `SELECT tx_id, payload_json FROM kernel_transactions
           WHERE status IN ('committed', 'failed') ORDER BY status ASC, created_at DESC, rowid DESC`,
        )
        .all() as Array<{ tx_id: string; payload_json: string }>
    ).map((r) => {
      try {
        return JSON.parse(r.payload_json) as LegacyToolTx;
      } catch {
        throw new LedgerMigrationError(
          'E_LEDGER_MIGRATION_FAILED',
          `交易紀錄 ${r.tx_id} 的內容不是有效 JSON，無法確認是否執行過，因此拒絕開啟。帳本未被修改`,
        );
      }
    });
    const ageByToken = new Map(txs.map((tx, i) => [tx.afterState?.undoToken, i]));

    // 0.9.1 每把鍵只留一筆補償紀錄：欄位是第一次撤銷的，內容是最後一次撤銷的，中間的無從得知
    const undone = new Map<string, { first: string; last: string }>();
    const compensated = new Set<string>();
    for (const r of this.db
      .prepare('SELECT effect_id, idempotency_key, payload_json FROM kernel_outbox WHERE is_compensation = 1')
      .all() as Array<{ effect_id: string; idempotency_key: string; payload_json: string }>) {
      const [first, last] = [r.effect_id, String((JSON.parse(r.payload_json) as { effectId?: unknown }).effectId)].map(
        (id) => id.replace(/^comp-/, ''),
      ) as [string, string];
      undone.set(r.idempotency_key, { first, last });
      compensated.add(first).add(last);
    }
    const statusOf = (undoToken: string, userKey: string, age: number): OutboxStatus => {
      if (compensated.has(undoToken)) return 'compensated';
      const undos = undone.get(`comp:${userKey}`);
      if (!undos) return 'delivered';
      const newerThanLast = age < (ageByToken.get(undos.last) ?? -1);
      const olderThanFirst = age > (ageByToken.get(undos.first) ?? Infinity);
      return undos.first === undos.last || newerThanLast || olderThanFirst ? 'delivered' : 'compensating';
    };
    const findByKey = this.db.prepare(
      'SELECT effect_id, status FROM kernel_outbox WHERE domain = ? AND tenant_id = ? AND idempotency_key = ?',
    );

    txs.forEach((tx, age) => {
      if (recorded.has(tx.txId) || recorded.has(tx.afterState?.undoToken)) return;
      if (!String(tx.goal).startsWith('tool:')) return;
      if (tx.validation?.ok === false) return; // 被規則擋下，沒有執行
      const toolName = tx.goal.slice('tool:'.length);
      const input = (tx.beforeState as { safeInput?: unknown } | undefined)?.safeInput ?? {};
      const after = tx.afterState;
      const executed =
        tx.status === 'committed' && typeof after?.undoToken === 'string' && typeof after.idempotencyKey === 'string'
          ? { undoToken: after.undoToken, key: after.idempotencyKey }
          : undefined;
      if (!executed && tx.status === 'committed') return;
      // 失敗的交易沒有記下鍵，只能認出自動產生的鍵
      const userKey = executed?.key ?? legacyContentHashKey(toolName, input);
      if (!unprefixedKeys.has(userKey)) return;

      const status = executed ? statusOf(executed.undoToken, userKey, age) : 'pending';
      const key = `${toolName}::${userKey}`;
      const holder = findByKey.get(tx.domain, tx.tenantId, key) as { effect_id: string; status: string } | undefined;
      if (holder) {
        // 現有紀錄較新；只有它結果不明、而這筆確定執行過時才換手
        const replaces = executed && status !== 'compensated' && ['pending', 'reconciling', 'failed_retryable'].includes(holder.status);
        if (!replaces) return;
        this.parkOutboxKey(holder.effect_id, `${key}#0.9.1-${holder.effect_id}`);
      }
      this.insertRestoredEffect({
        effectId: executed?.undoToken ?? `undo-${sha256Hex(tx.txId).slice(0, 16)}`,
        txId: tx.txId,
        domain: tx.domain,
        tenantId: tx.tenantId,
        toolName,
        userKey,
        input,
        status,
        ...(executed ? { result: after?.result } : {}),
        ...(tx.error ? { lastError: tx.error } : {}),
        createdAt: tx.createdAt,
        updatedAt: tx.updatedAt,
      });
    });
    // 同一租戶、同一工具之後若有其他紀錄，以後來的為準；但「後來那次確認沒執行」不代表中斷的這次也沒執行
    for (const e of interrupted) {
      const key = `${e.toolName}::${e.userKey}`;
      const later = findByKey.get(e.domain, e.tenantId, key) as { effect_id: string; status: string } | undefined;
      if (later && later.status !== 'failed_retryable') continue;
      if (later) this.parkOutboxKey(later.effect_id, `${key}#0.9.1-${later.effect_id}`);
      this.insertRestoredEffect(e);
    }
  }

  private insertRestoredEffect(e: RestoredEffect): void {
    if (this.db.prepare('SELECT 1 FROM kernel_outbox WHERE effect_id = ?').get(e.effectId)) {
      throw new LedgerMigrationError(
        'E_LEDGER_MIGRATION_FAILED',
        `副作用紀錄 ${e.effectId} 重複，無法確認是否執行過，因此拒絕開啟。帳本未被修改`,
      );
    }
    this.saveOutboxEffect({
      effectId: e.effectId,
      idempotencyKey: `${e.toolName}::${e.userKey}`,
      txId: e.txId,
      domain: e.domain,
      tenantId: e.tenantId,
      version: 1,
      effectName: e.toolName,
      isCompensation: false,
      status: e.status,
      attempts: 1,
      maxAttempts: 1,
      ...(e.lastError ? { lastError: e.lastError } : {}),
      payload: {
        txId: e.txId,
        undoToken: e.effectId,
        toolName: e.toolName,
        idempotencyKey: e.userKey,
        input: e.input ?? {},
        ...('input' in e ? {} : { inputUnknown: true }),
        ...('result' in e ? { result: e.result } : {}),
        status: e.status === 'pending' ? 'in_flight' : e.status === 'compensated' ? 'compensated' : 'executed',
        createdAt: e.createdAt,
        updatedAt: e.updatedAt,
      },
      createdAt: e.createdAt,
      updatedAt: e.updatedAt,
    });
    if ('input' in e && e.userKey === legacyContentHashKey(e.toolName, e.input)) {
      this.db
        .prepare('UPDATE kernel_outbox SET legacy_match = ? WHERE effect_id = ?')
        .run(legacyMatchValue(e.toolName, e.input), e.effectId);
    }
  }

  private parkOutboxKey(effectId: string, parkedKey: string): void {
    this.db
      .prepare(
        `UPDATE kernel_outbox SET idempotency_key = ?,
           payload_json = json_set(payload_json, '$.idempotencyKey', ?) WHERE effect_id = ?`,
      )
      .run(parkedKey, parkedKey, effectId);
  }

  /** 補上工具名前綴、統一舊狀態名，並標記自動產生的鍵；任何一列讀不懂就整批放棄 */
  private normalizeLegacyOutboxRows(): void {
    const rows = this.db
      .prepare(
        `SELECT effect_id, idempotency_key, domain, tenant_id, effect_name, status, payload_json
         FROM kernel_outbox ORDER BY rowid`,
      )
      .all() as unknown as LegacyOutboxRow[];
    const update = this.db.prepare(
      'UPDATE kernel_outbox SET idempotency_key = ?, status = ?, payload_json = ?, legacy_match = ? WHERE effect_id = ?',
    );
    const findByKey = this.db.prepare(
      'SELECT effect_id, status FROM kernel_outbox WHERE domain = ? AND tenant_id = ? AND idempotency_key = ?',
    );
    const rowById = new Map(rows.map((r) => [r.effect_id, r]));
    for (const row of rows) {
      const { record, status, userKey, needsPrefix } = this.readLegacyOutboxRow(row);
      let key = row.idempotency_key;
      let legacyMatch: string | null = null;
      if (userKey !== undefined) {
        const input = (record.payload as { input?: unknown }).input;
        if (userKey === legacyContentHashKey(row.effect_name, input)) {
          legacyMatch = legacyMatchValue(row.effect_name, input);
        }
        if (needsPrefix) {
          // 先後用過 0.9.1 與 0.9.4 時，同一把鍵可能各執行過一次。兩筆都要保留：
          // 由「執行過」的那筆持有單號，另一筆改用後綴鍵
          const scoped = `${row.effect_name}::${userKey}`;
          key = scoped;
          const holder = findByKey.get(row.domain, row.tenant_id, scoped) as
            | { effect_id: string; status: string }
            | undefined;
          if (holder) {
            const spare = `${scoped}#0.9.1-${row.effect_id}`;
            if (legacyEvidenceRank(status) > legacyEvidenceRank(holder.status)) {
              const other = rowById.get(holder.effect_id)!;
              const parkedKey = `${scoped}#0.9.4-${other.effect_id}`;
              this.parkOutboxKey(other.effect_id, parkedKey);
              other.idempotency_key = parkedKey;
              other.payload_json = JSON.stringify({
                ...(JSON.parse(other.payload_json) as object),
                idempotencyKey: parkedKey,
              });
            } else {
              key = spare;
            }
          }
        }
      }
      if (key === row.idempotency_key && status === row.status && legacyMatch === null) continue;
      update.run(
        key,
        status,
        JSON.stringify({ ...record, idempotencyKey: key, status }),
        legacyMatch,
        row.effect_id,
      );
    }
  }

  private readLegacyOutboxRow(row: LegacyOutboxRow): {
    record: OutboxEffectRecord;
    status: OutboxStatus;
    userKey?: string;
    needsPrefix: boolean;
  } {
    const fail = (why: string): never => {
      throw new LedgerMigrationError(
        'E_LEDGER_MIGRATION_FAILED',
        `副作用紀錄 ${row.effect_id} ${why}，無法確認是否執行過，因此拒絕開啟。帳本未被修改`,
      );
    };
    let record: OutboxEffectRecord;
    try {
      record = JSON.parse(row.payload_json) as OutboxEffectRecord;
    } catch {
      return fail('的內容不是有效 JSON');
    }
    const status = (row.status === 'dispatched' ? 'delivered' : row.status) as OutboxStatus;
    // 工具防火牆寫入的紀錄以 undo- 開頭；其餘由 StateKernel 產生，鍵格式沒有變過
    if (!row.effect_id.startsWith('undo-')) return { record, status, needsPrefix: false };

    const userKey = (record?.payload as { idempotencyKey?: unknown } | undefined)?.idempotencyKey;
    if (typeof userKey !== 'string' || !userKey) return fail('缺少原始冪等鍵');
    const scoped = `${row.effect_name}::${userKey}`;
    if (row.idempotency_key === userKey) {
      // 0.9.1 把 HTTP 502 這類「可能已送達」的錯誤也標成失敗；一律改為結果不明，交由對帳或人工確認
      const known = row.status === 'failed' || status === 'failed_retryable' ? 'pending' : status;
      if (!FIREWALL_EFFECT_STATUSES.has(known)) return fail(`的狀態 "${row.status}" 無法辨識`);
      return { record, status: known, userKey, needsPrefix: true };
    }
    // 後綴為 0.9.4 的重複執行世代（#g2…）或上面剛改用的後綴鍵
    if (row.idempotency_key !== scoped && !row.idempotency_key.startsWith(`${scoped}#`)) {
      return fail('的冪等鍵格式無法辨識');
    }
    if (!FIREWALL_EFFECT_STATUSES.has(status)) return fail(`的狀態 "${row.status}" 無法辨識`);
    return { record, status, userKey, needsPrefix: false };
  }

  /**
   * 於 BEGIN IMMEDIATE 寫入交易中執行原子操作（支援巢狀 SAVEPOINT 與 SQLITE_BUSY 有限退避重試）。
   * 杜絕多進程／多視窗寫入交錯造成半套狀態或資料庫鎖定失敗。
   */
  runAtomic<T>(fn: () => T, maxBusyRetries = 12): T {
    if (this.txDepth > 0) {
      const spName = `sl_sp_${this.txDepth}`;
      this.txDepth += 1;
      this.db.exec(`SAVEPOINT ${spName};`);
      try {
        const result = fn();
        this.db.exec(`RELEASE SAVEPOINT ${spName};`);
        return result;
      } catch (err) {
        try {
          this.db.exec(`ROLLBACK TO SAVEPOINT ${spName}; RELEASE SAVEPOINT ${spName};`);
        } catch {
          // ignore secondary rollback failure
        }
        throw err;
      } finally {
        this.txDepth -= 1;
      }
    }

    for (let attempt = 0; attempt <= maxBusyRetries; attempt += 1) {
      let began = false;
      try {
        this.db.exec('BEGIN IMMEDIATE;');
        began = true;
        this.txDepth = 1;
        const result = fn();
        this.db.exec('COMMIT;');
        this.txDepth = 0;
        return result;
      } catch (err) {
        this.txDepth = 0;
        if (began) {
          try {
            this.db.exec('ROLLBACK;');
          } catch {
            // ignore rollback error when SQLite auto-rolled back
          }
        }
        const msg = err instanceof Error ? err.message : String(err);
        const isBusy =
          /SQLITE_BUSY|SQLITE_LOCKED|database is locked|database table is locked/i.test(msg);
        if (isBusy && attempt < maxBusyRetries) {
          // 同步短暫退避（僅在罕見多進程寫鎖爭用時觸發，單次 <= 25ms）
          const delayMs = Math.min(25, 3 + attempt * 2);
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delayMs);
          continue;
        }
        throw err;
      }
    }
    throw new Error('SQLITE_ATOMIC_RETRY_EXHAUSTED');
  }

  /**
   * 多進程安全 CAS 寫入：於 BEGIN IMMEDIATE 內核驗目前最新版本確實等於 expectedVersion 後才寫入 nextVersion。
   */
  saveVersionCas<TState>(
    domain: string,
    expectedVersion: number,
    nextVersion: number,
    state: TState,
  ): { ok: true } | { ok: false; actualVersion: number } {
    return this.runAtomic(() => {
      const row = this.db
        .prepare('SELECT COALESCE(MAX(version), -1) AS max_ver FROM kernel_versions WHERE domain = ?')
        .get(domain) as { max_ver: number } | undefined;
      const actualVersion = row && row.max_ver >= 0 ? Number(row.max_ver) : 0;
      if (actualVersion !== expectedVersion || nextVersion !== expectedVersion + 1) {
        return { ok: false, actualVersion };
      }
      this.db
        .prepare(
          `INSERT INTO kernel_versions (domain, version, state_json, saved_at)
           VALUES (?, ?, ?, ?)`,
        )
        .run(domain, nextVersion, JSON.stringify(state), new Date().toISOString());
      return { ok: true };
    });
  }

  /** 僅在尚無任何版本紀錄時以原子交易建立 v0 種子狀態 */
  ensureInitialVersion<TState>(domain: string, initialState: TState): number {
    return this.runAtomic(() => {
      const row = this.db
        .prepare('SELECT COALESCE(MAX(version), -1) AS max_ver FROM kernel_versions WHERE domain = ?')
        .get(domain) as { max_ver: number } | undefined;
      if (row && row.max_ver >= 0) {
        return Number(row.max_ver);
      }
      this.db
        .prepare(
          `INSERT OR IGNORE INTO kernel_versions (domain, version, state_json, saved_at)
           VALUES (?, 0, ?, ?)`,
        )
        .run(domain, JSON.stringify(initialState), new Date().toISOString());
      return 0;
    });
  }

  loadVersion<TState>(domain: string, version: number): TState | undefined {
    const row = this.db
      .prepare('SELECT state_json FROM kernel_versions WHERE domain = ? AND version = ?')
      .get(domain, version) as { state_json: string } | undefined;
    return row ? (JSON.parse(row.state_json) as TState) : undefined;
  }

  loadLatestVersion<TState>(domain: string): { version: number; state: TState } | undefined {
    const row = this.db
      .prepare(
        `SELECT version, state_json FROM kernel_versions
         WHERE domain = ?
         ORDER BY version DESC
         LIMIT 1`,
      )
      .get(domain) as { version: number; state_json: string } | undefined;
    if (!row) return undefined;
    return { version: Number(row.version), state: JSON.parse(row.state_json) as TState };
  }

  getLatestVersionNumber(domain: string): number {
    const row = this.db
      .prepare('SELECT COALESCE(MAX(version), 0) AS max_ver FROM kernel_versions WHERE domain = ?')
      .get(domain) as { max_ver: number } | undefined;
    return row ? Number(row.max_ver) : 0;
  }

  saveVersion<TState>(domain: string, version: number, state: TState): void {
    this.db
      .prepare(
        `INSERT INTO kernel_versions (domain, version, state_json, saved_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(domain, version) DO UPDATE SET
           state_json = excluded.state_json,
           saved_at = excluded.saved_at`,
      )
      .run(domain, version, JSON.stringify(state), new Date().toISOString());
  }

  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }> {
    const rows = this.db
      .prepare(
        'SELECT version, state_json FROM kernel_versions WHERE domain = ? ORDER BY version ASC',
      )
      .all(domain) as Array<{ version: number; state_json: string }>;
    return rows.map((row) => ({
      version: row.version,
      state: JSON.parse(row.state_json) as TState,
    }));
  }

  pruneVersionsAfter(domain: string, maxVersion: number): void {
    this.db
      .prepare('DELETE FROM kernel_versions WHERE domain = ? AND version > ?')
      .run(domain, maxVersion);
  }

  saveTransaction<TState>(tx: KernelTransaction<TState>): void {
    this.db
      .prepare(
        `INSERT INTO kernel_transactions (
           tx_id, domain, tenant_id, status, mode, created_at, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(tx_id) DO UPDATE SET
           status = excluded.status,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
      )
      .run(
        tx.txId,
        tx.domain,
        tx.tenantId,
        tx.status,
        tx.mode,
        tx.createdAt,
        tx.updatedAt,
        JSON.stringify(tx),
      );
  }

  loadTransactions<TState>(domain: string): KernelTransaction<TState>[] {
    const rows = this.db
      .prepare(
        'SELECT payload_json FROM kernel_transactions WHERE domain = ? ORDER BY created_at ASC, rowid ASC',
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as KernelTransaction<TState>);
  }

  loadTransactionById<TState>(txId: string): KernelTransaction<TState> | undefined {
    const row = this.db
      .prepare('SELECT payload_json FROM kernel_transactions WHERE tx_id = ? LIMIT 1')
      .get(txId) as { payload_json: string } | undefined;
    return row ? (JSON.parse(row.payload_json) as KernelTransaction<TState>) : undefined;
  }

  saveObservation<TState>(obs: ExecutionObservation<TState>): void {
    this.db
      .prepare(
        `INSERT INTO kernel_observations (
           observation_id, domain, tenant_id, diff_signature, committed_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(observation_id) DO UPDATE SET
           payload_json = excluded.payload_json`,
      )
      .run(
        obs.observationId,
        obs.domain,
        obs.tenantId,
        obs.diffSignature,
        obs.committedAt,
        JSON.stringify(obs),
      );
  }

  loadObservations<TState>(domain: string): ExecutionObservation<TState>[] {
    const rows = this.db
      .prepare(
        'SELECT payload_json FROM kernel_observations WHERE domain = ? ORDER BY committed_at ASC, rowid ASC',
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as ExecutionObservation<TState>);
  }

  saveCandidate(candidate: CrystallizationCandidate): void {
    this.db
      .prepare(
        `INSERT INTO kernel_candidates (
           candidate_id, domain, tenant_id, status, detected_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(candidate_id) DO UPDATE SET
           status = excluded.status,
           payload_json = excluded.payload_json`,
      )
      .run(
        candidate.candidateId,
        candidate.domain,
        candidate.tenantId,
        candidate.status,
        candidate.detectedAt,
        JSON.stringify(candidate),
      );
  }

  loadCandidates(domain: string): CrystallizationCandidate[] {
    const rows = this.db
      .prepare(
        'SELECT payload_json FROM kernel_candidates WHERE domain = ? ORDER BY detected_at ASC, rowid ASC',
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as CrystallizationCandidate);
  }

  saveAction(action: CrystallizedAction): void {
    const digest = computeCodeDigest(action.sourceCode);
    const signed: CrystallizedAction = { ...action, codeDigest: digest };
    // 同時相容 action_id 主鍵與 UNIQUE(domain, tenant_id, name)，徹底杜絕跨進程或自癒升級時撞鍵崩潰
    this.runAtomic(() => {
      const existingByName = this.db
        .prepare(
          'SELECT action_id FROM kernel_actions WHERE domain = ? AND tenant_id = ? AND name = ? LIMIT 1',
        )
        .get(signed.domain, signed.tenantId, signed.name) as { action_id: string } | undefined;
      if (existingByName && existingByName.action_id !== signed.actionId) {
        this.db
          .prepare('DELETE FROM kernel_actions WHERE action_id = ?')
          .run(existingByName.action_id);
      }
      this.db
        .prepare(
          `INSERT INTO kernel_actions (
             action_id, domain, tenant_id, name, status, code_digest, promoted_at, payload_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(action_id) DO UPDATE SET
             name = excluded.name,
             status = excluded.status,
             code_digest = excluded.code_digest,
             promoted_at = excluded.promoted_at,
             payload_json = excluded.payload_json`,
        )
        .run(
          signed.actionId,
          signed.domain,
          signed.tenantId,
          signed.name,
          signed.status,
          digest,
          signed.promotedAt,
          JSON.stringify(signed),
        );
    });
  }

  loadActions(domain: string): CrystallizedAction[] {
    const rows = this.db
      .prepare(
        'SELECT action_id, name, code_digest, payload_json FROM kernel_actions WHERE domain = ? ORDER BY promoted_at ASC, rowid ASC',
      )
      .all(domain) as Array<{
      action_id: string;
      name: string;
      code_digest: string;
      payload_json: string;
    }>;

    const actions: CrystallizedAction[] = [];
    for (const row of rows) {
      const action = JSON.parse(row.payload_json) as CrystallizedAction;
      const actualDigest = computeCodeDigest(action.sourceCode ?? '');
      if (actualDigest !== row.code_digest || actualDigest !== action.codeDigest) {
        throw new ActionIntegrityError(row.action_id, row.name);
      }
      // Tier-0 二進位產物（.wasm / .albc）與 Ed25519 分離簽章完整性驗證（防 1-bit 翻轉注入）
      if (action.wasmBase64) {
        const wasmSha = createHash('sha256')
          .update(Buffer.from(action.wasmBase64, 'base64'))
          .digest('hex');
        if (!action.wasmSha256 || wasmSha !== action.wasmSha256) {
          throw new ActionIntegrityError(
            row.action_id,
            row.name,
            `已結晶 Action "${row.name}" 的 WASM 二進位雜湊驗簽失敗（疑似 1-bit 翻轉竄改）`,
          );
        }
      }
      if (action.albcBase64) {
        const albcSha = createHash('sha256')
          .update(Buffer.from(action.albcBase64, 'base64'))
          .digest('hex');
        if (!action.albcSha256 || albcSha !== action.albcSha256) {
          throw new ActionIntegrityError(
            row.action_id,
            row.name,
            `已結晶 Action "${row.name}" 的 ALBC 位元組碼雜湊驗簽失敗（疑似竄改）`,
          );
        }
      }
      if (action.ed25519SigHex && action.signerPubKeyHex) {
        const signMaterial = `${action.codeDigest}:${action.wasmSha256 ?? ''}:${action.albcSha256 ?? ''}`;
        if (!verifyDetachedEd25519(signMaterial, action.ed25519SigHex, action.signerPubKeyHex)) {
          throw new ActionIntegrityError(
            row.action_id,
            row.name,
            `已結晶 Action "${row.name}" 的 Ed25519 數位簽章驗證失敗`,
          );
        }
      }
      actions.push(action);
    }
    return actions;
  }

  saveOutboxEffect(effect: OutboxEffectRecord): void {
    this.runAtomic(() => {
      const existing = this.db
        .prepare(
          `SELECT effect_id FROM kernel_outbox
           WHERE (domain = ? AND tenant_id = ? AND idempotency_key = ?) OR effect_id = ?
           LIMIT 1`,
        )
        .get(effect.domain, effect.tenantId, effect.idempotencyKey, effect.effectId) as
        | { effect_id: string }
        | undefined;
      if (existing) {
        this.db
          .prepare(
            `UPDATE kernel_outbox SET
               tx_id = ?,
               status = ?,
               attempts = ?,
               max_attempts = ?,
               last_error = ?,
               updated_at = ?,
               payload_json = ?
             WHERE effect_id = ?`,
          )
          .run(
            effect.txId,
            effect.status,
            effect.attempts,
            effect.maxAttempts,
            effect.lastError ?? null,
            effect.updatedAt,
            JSON.stringify(effect),
            existing.effect_id,
          );
      } else {
        this.db
          .prepare(
            `INSERT INTO kernel_outbox (
               effect_id, idempotency_key, tx_id, domain, tenant_id, version,
               effect_name, is_compensation, status, attempts, max_attempts,
               last_error, created_at, updated_at, payload_json, requires_state_loop_0_10
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
          )
          .run(
            effect.effectId,
            effect.idempotencyKey,
            effect.txId,
            effect.domain,
            effect.tenantId,
            effect.version,
            effect.effectName,
            effect.isCompensation ? 1 : 0,
            effect.status,
            effect.attempts,
            effect.maxAttempts,
            effect.lastError ?? null,
            effect.createdAt,
            effect.updatedAt,
            JSON.stringify(effect),
          );
      }
    });
  }

  loadOutboxEffects(domain: string, filter?: OutboxFilter): OutboxEffectRecord[] {
    const clauses: string[] = ['domain = ?'];
    const params: string[] = [domain];
    if (filter?.tenantId) {
      clauses.push('tenant_id = ?');
      params.push(filter.tenantId);
    }
    if (filter?.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }
    if (filter?.txId) {
      clauses.push('tx_id = ?');
      params.push(filter.txId);
    }
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM kernel_outbox WHERE ${clauses.join(' AND ')} ORDER BY created_at ASC, rowid ASC`,
      )
      .all(...params) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as OutboxEffectRecord);
  }

  loadOutboxEffectByKey(
    domain: string,
    tenantId: string,
    idempotencyKey: string,
  ): OutboxEffectRecord | undefined {
    const row = this.db
      .prepare(
        `SELECT payload_json FROM kernel_outbox
         WHERE domain = ? AND tenant_id = ? AND idempotency_key = ?
         LIMIT 1`,
      )
      .get(domain, tenantId, idempotencyKey) as { payload_json: string } | undefined;
    return row ? (JSON.parse(row.payload_json) as OutboxEffectRecord) : undefined;
  }

  loadOutboxEffectById(effectId: string): OutboxEffectRecord | undefined {
    const row = this.db
      .prepare('SELECT payload_json FROM kernel_outbox WHERE effect_id = ? LIMIT 1')
      .get(effectId) as { payload_json: string } | undefined;
    return row ? (JSON.parse(row.payload_json) as OutboxEffectRecord) : undefined;
  }

  transitionOutboxStatus(
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean {
    if (expectedStatuses.length === 0) return false;
    return this.runAtomic(() => {
      const placeholders = expectedStatuses.map(() => '?').join(', ');
      const res = this.db
        .prepare(
          `UPDATE kernel_outbox SET
             tx_id = ?,
             status = ?,
             attempts = ?,
             max_attempts = ?,
             last_error = ?,
             updated_at = ?,
             payload_json = ?
           WHERE effect_id = ? AND status IN (${placeholders})`,
        )
        .run(
          nextRecord.txId,
          nextRecord.status,
          nextRecord.attempts,
          nextRecord.maxAttempts,
          nextRecord.lastError ?? null,
          nextRecord.updatedAt,
          JSON.stringify(nextRecord),
          effectId,
          ...expectedStatuses,
        );
      return Number(res.changes) === 1;
    });
  }

  rekeyOutboxEffect(effectId: string, nextRecord: OutboxEffectRecord): boolean {
    return this.runAtomic(() => {
      const holder = this.loadOutboxEffectByKey(
        nextRecord.domain,
        nextRecord.tenantId,
        nextRecord.idempotencyKey,
      );
      if (holder && holder.effectId !== effectId) return false;
      const res = this.db
        .prepare(
          `UPDATE kernel_outbox SET idempotency_key = ?, updated_at = ?, payload_json = ?, legacy_match = NULL
           WHERE effect_id = ?`,
        )
        .run(
          nextRecord.idempotencyKey,
          nextRecord.updatedAt,
          JSON.stringify(nextRecord),
          effectId,
        );
      return Number(res.changes) === 1;
    });
  }

  loadLegacyOutboxEffects(
    domain: string,
    tenantId: string,
    toolName: string,
    matchValue?: string,
  ): OutboxEffectRecord[] {
    // legacy_match 為「工具名 + 換行 + 內容雜湊」；\v 是換行的下一個字元，兩者之間即為該工具的所有紀錄
    const [from, to] = matchValue === undefined ? [`${toolName}\n`, `${toolName}\v`] : [matchValue, matchValue];
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM kernel_outbox
         WHERE domain = ? AND tenant_id = ? AND legacy_match IS NOT NULL
           AND legacy_match >= ? AND legacy_match <= ?
         ORDER BY created_at ASC, rowid ASC`,
      )
      .all(domain, tenantId, from, to) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as OutboxEffectRecord);
  }

  saveWatermark(record: FencingWatermarkRecord): void {
    this.db
      .prepare(
        `INSERT INTO kernel_fencing_watermarks (
           domain, tenant_id, current_version, last_fencing_token,
           active_spec_hash, cas_merkle_root, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(domain, tenant_id) DO UPDATE SET
           current_version = MAX(kernel_fencing_watermarks.current_version, excluded.current_version),
           last_fencing_token = MAX(kernel_fencing_watermarks.last_fencing_token, excluded.last_fencing_token),
           active_spec_hash = excluded.active_spec_hash,
           cas_merkle_root = excluded.cas_merkle_root,
           updated_at = excluded.updated_at`,
      )
      .run(
        record.domain,
        record.tenantId,
        record.currentVersion,
        record.lastFencingToken,
        record.activeSpecHash,
        record.casMerkleRoot,
        record.updatedAt,
      );
  }

  allocateNextFencingToken(
    domain: string,
    tenantId: string,
    currentVersion: number,
    activeSpecHash: string,
    casMerkleRoot: string,
  ): number {
    return this.runAtomic(() => {
      const row = this.db
        .prepare(
          'SELECT last_fencing_token, current_version FROM kernel_fencing_watermarks WHERE domain = ? AND tenant_id = ? LIMIT 1',
        )
        .get(domain, tenantId) as { last_fencing_token: number; current_version: number } | undefined;
      const nextToken = (row ? Number(row.last_fencing_token) : 0) + 1;
      const nextVer = row ? Math.max(Number(row.current_version), currentVersion) : currentVersion;
      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO kernel_fencing_watermarks (
             domain, tenant_id, current_version, last_fencing_token,
             active_spec_hash, cas_merkle_root, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(domain, tenant_id) DO UPDATE SET
             current_version = excluded.current_version,
             last_fencing_token = excluded.last_fencing_token,
             active_spec_hash = excluded.active_spec_hash,
             cas_merkle_root = excluded.cas_merkle_root,
             updated_at = excluded.updated_at`,
        )
        .run(domain, tenantId, nextVer, nextToken, activeSpecHash, casMerkleRoot, now);
      return nextToken;
    });
  }

  loadWatermarks(domain: string): FencingWatermarkRecord[] {
    const rows = this.db
      .prepare(
        `SELECT domain, tenant_id, current_version, last_fencing_token,
                active_spec_hash, cas_merkle_root, updated_at
         FROM kernel_fencing_watermarks
         WHERE domain = ?`,
      )
      .all(domain) as Array<{
      domain: string;
      tenant_id: string;
      current_version: number;
      last_fencing_token: number;
      active_spec_hash: string;
      cas_merkle_root: string;
      updated_at: string;
    }>;
    return rows.map((r) => ({
      domain: r.domain,
      tenantId: r.tenant_id,
      currentVersion: r.current_version,
      lastFencingToken: r.last_fencing_token,
      activeSpecHash: r.active_spec_hash,
      casMerkleRoot: r.cas_merkle_root,
      updatedAt: r.updated_at,
    }));
  }

  saveLesson(lesson: VeteranLesson): void {
    this.db
      .prepare(
        `INSERT INTO kernel_lessons (
           lesson_id, domain, tenant_id, fingerprint, kind, status,
           hits, created_at, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(domain, tenant_id, fingerprint) DO UPDATE SET
           lesson_id = excluded.lesson_id,
           kind = excluded.kind,
           status = excluded.status,
           hits = excluded.hits,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
      )
      .run(
        lesson.lessonId,
        lesson.domain,
        lesson.tenantId,
        lesson.fingerprint,
        lesson.kind,
        lesson.status,
        lesson.hits,
        lesson.createdAt,
        lesson.updatedAt,
        JSON.stringify(lesson),
      );
  }

  loadLessons(domain: string): VeteranLesson[] {
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM kernel_lessons
         WHERE domain = ?
         ORDER BY updated_at DESC, rowid DESC`,
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as VeteranLesson);
  }

  saveTool(tool: CanonicalReadOnlyTool): void {
    const codeDigest = computeCodeDigest(tool.sourceCode);
    this.db
      .prepare(
        `INSERT INTO kernel_tools (
           tool_id, domain, tenant_id, name, state, code_digest, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(tool_id) DO UPDATE SET
           name = excluded.name,
           state = excluded.state,
           code_digest = excluded.code_digest,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
      )
      .run(
        tool.toolId,
        tool.domain,
        tool.tenantId,
        tool.name,
        tool.state,
        codeDigest,
        tool.updatedAt,
        JSON.stringify(tool),
      );
  }

  loadTools(domain: string): CanonicalReadOnlyTool[] {
    const rows = this.db
      .prepare(
        `SELECT tool_id, name, code_digest, payload_json FROM kernel_tools
         WHERE domain = ?
         ORDER BY updated_at ASC, rowid ASC`,
      )
      .all(domain) as Array<{
      tool_id: string;
      name: string;
      code_digest: string;
      payload_json: string;
    }>;

    return rows.map((row) => {
      const parsed = JSON.parse(row.payload_json) as CanonicalReadOnlyTool;
      const recomputed = computeCodeDigest(parsed.sourceCode);
      if (recomputed !== row.code_digest) {
        throw new ToolIntegrityError(
          row.tool_id,
          row.name,
          `唯讀工具 "${row.name}" (${row.tool_id}) 程式碼雜湊不符（預期 ${row.code_digest}，實際 ${recomputed}）`,
        );
      }
      return parsed;
    });
  }

  saveSkill(skill: ConsolidatedSkillPack): void {
    this.db
      .prepare(
        `INSERT INTO kernel_skills (
           skill_id, domain, tenant_id, name, state, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(skill_id) DO UPDATE SET
           name = excluded.name,
           state = excluded.state,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
      )
      .run(
        skill.skillId,
        skill.domain,
        skill.tenantId,
        skill.name,
        skill.state,
        skill.updatedAt,
        JSON.stringify(skill),
      );
  }

  loadSkills(domain: string): ConsolidatedSkillPack[] {
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM kernel_skills
         WHERE domain = ?
         ORDER BY updated_at ASC, rowid ASC`,
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as ConsolidatedSkillPack);
  }

  saveHoldoutEpoch(epoch: BurnableHoldoutEpoch): void {
    this.db
      .prepare(
        `INSERT INTO kernel_holdout_epochs (
           epoch_id, domain, status, rho_remaining, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(epoch_id) DO UPDATE SET
           status = excluded.status,
           rho_remaining = excluded.rho_remaining,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
      )
      .run(
        epoch.epochId,
        epoch.domain,
        epoch.status,
        epoch.rhoBudgetRemaining,
        epoch.burnedAt ?? new Date().toISOString(),
        JSON.stringify(epoch),
      );
  }

  loadHoldoutEpochs(domain: string): BurnableHoldoutEpoch[] {
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM kernel_holdout_epochs
         WHERE domain = ?
         ORDER BY rowid ASC`,
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as BurnableHoldoutEpoch);
  }

  saveExecutionTrace(trace: ExecutionTraceRecord): void {
    this.db
      .prepare(
        `INSERT INTO kernel_execution_traces (
           trace_id, domain, tenant_id, session_id, success, created_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(trace_id) DO UPDATE SET
           success = excluded.success,
           payload_json = excluded.payload_json`,
      )
      .run(
        trace.traceId,
        trace.domain,
        trace.tenantId,
        trace.sessionId,
        trace.success ? 1 : 0,
        trace.recordedAt ?? new Date().toISOString(),
        JSON.stringify(trace),
      );
  }

  loadExecutionTraces(domain: string, tenantId?: string): ExecutionTraceRecord[] {
    const rows = tenantId
      ? (this.db
          .prepare(
            `SELECT payload_json FROM kernel_execution_traces
             WHERE domain = ? AND tenant_id = ?
             ORDER BY rowid ASC`,
          )
          .all(domain, tenantId) as Array<{ payload_json: string }>)
      : (this.db
          .prepare(
            `SELECT payload_json FROM kernel_execution_traces
             WHERE domain = ?
             ORDER BY rowid ASC`,
          )
          .all(domain) as Array<{ payload_json: string }>);
    return rows.map((r) => JSON.parse(r.payload_json) as ExecutionTraceRecord);
  }

  saveEffectHandlerState(domain: string, state: EffectHandlerEvolutionState): void {
    this.db
      .prepare(
        `INSERT INTO kernel_effect_handlers (
           domain, effect_name, handler_id, version, lifecycle_state, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(domain, effect_name, handler_id) DO UPDATE SET
           version = excluded.version,
           lifecycle_state = excluded.lifecycle_state,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
      )
      .run(
        domain,
        state.effectName,
        state.handlerId,
        state.version,
        state.lifecycleState,
        state.updatedAt,
        JSON.stringify(state),
      );
  }

  loadEffectHandlerStates(domain: string): EffectHandlerEvolutionState[] {
    const rows = this.db
      .prepare(
        `SELECT payload_json FROM kernel_effect_handlers
         WHERE domain = ?
         ORDER BY rowid ASC`,
      )
      .all(domain) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(r.payload_json) as EffectHandlerEvolutionState);
  }

  saveRevocation(domain: string, record: PersistedRevocationRecord): void {
    this.db
      .prepare(
        `INSERT INTO kernel_revocations (domain, kind, value, revoked_at, reason)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(domain, kind, value) DO UPDATE SET
           revoked_at = excluded.revoked_at,
           reason = excluded.reason`,
      )
      .run(
        domain,
        record.kind,
        record.value.trim().toLowerCase(),
        record.revokedAt,
        record.reason,
      );
  }

  loadRevocations(domain: string): PersistedRevocationRecord[] {
    const rows = this.db
      .prepare(
        `SELECT kind, value, revoked_at, reason FROM kernel_revocations
         WHERE domain = ?
         ORDER BY rowid ASC`,
      )
      .all(domain) as Array<{
      kind: 'pub_key' | 'sig';
      value: string;
      revoked_at: string;
      reason: string;
    }>;
    return rows.map((r) => ({
      kind: r.kind,
      value: r.value,
      revokedAt: r.revoked_at,
      reason: r.reason,
    }));
  }

  appendRuleApproval(record: RuleApprovalRecord, expectedLatestSeq: number): boolean {
    return this.runAtomic(() => {
      if (this.latestRuleApprovalSeq(record.scope) !== expectedLatestSeq) return false;
      this.db
        .prepare(
          `INSERT INTO kernel_rule_approvals (scope, seq, via, approved_by, approved_at, digest, payload_json)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(record.scope, record.seq, record.via, record.approvedBy, record.approvedAt, record.digest, record.payload);
      return true;
    });
  }

  loadLatestRuleApproval(scope: string): RuleApprovalRecord | undefined {
    const row = this.db
      .prepare(
        `SELECT seq, via, approved_by, approved_at, digest, payload_json FROM kernel_rule_approvals
         WHERE scope = ? ORDER BY seq DESC LIMIT 1`,
      )
      .get(scope) as
      | { seq: number; via: string; approved_by: string; approved_at: string; digest: string; payload_json: string }
      | undefined;
    if (!row) return undefined;
    return {
      scope,
      seq: Number(row.seq),
      via: row.via as RuleApprovalRecord['via'],
      approvedBy: row.approved_by,
      approvedAt: row.approved_at,
      digest: row.digest,
      payload: row.payload_json,
    };
  }

  latestRuleApprovalSeq(scope: string): number {
    const row = this.db
      .prepare('SELECT MAX(seq) AS seq FROM kernel_rule_approvals WHERE scope = ?')
      .get(scope) as { seq: number | null };
    return Number(row.seq ?? 0);
  }

  /** 列出帳本中所有出現過的 domain（重用既有連線，避免請求期反覆開啟 SQLite Handle） */
  listDomains(): string[] {
    const seen = new Set<string>();
    for (const sql of [
      'SELECT DISTINCT domain FROM kernel_versions',
      'SELECT DISTINCT domain FROM kernel_transactions',
      'SELECT DISTINCT domain FROM kernel_lessons',
    ]) {
      try {
        const rows = this.db.prepare(sql).all() as Array<{ domain: string }>;
        for (const r of rows) {
          if (r.domain) seen.add(r.domain);
        }
      } catch {
        // table may not exist yet
      }
    }
    return Array.from(seen).sort();
  }

  /** 檢視資料表欄位清單（供架構純淨度測試檢查） */
  getTableColumns(tableName: KernelTableName): string[] {
    const rows = this.db.prepare(`PRAGMA table_info(${tableName})`).all() as Array<{
      name: string;
    }>;
    return rows.map((r) => r.name);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
