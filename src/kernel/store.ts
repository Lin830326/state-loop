import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { verifyDetachedEd25519 } from './capability.ts';
import type {
  CrystallizationCandidate,
  CrystallizedAction,
  ExecutionObservation,
  FencingWatermarkRecord,
  KernelTransaction,
  OutboxEffectRecord,
  OutboxFilter,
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

/**
 * 內嵌核心的領域無關持久化介面（KernelStore）。
 * 保存版本鏈、事務紀錄、行為觀察、結晶候選與已結晶的 0-Token Action。
 */
export interface KernelStore {
  saveVersion<TState>(domain: string, version: number, state: TState): void;
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  saveObservation<TState>(obs: ExecutionObservation<TState>): void;
  loadObservations<TState>(domain: string): ExecutionObservation<TState>[];
  saveCandidate(candidate: CrystallizationCandidate): void;
  loadCandidates(domain: string): CrystallizationCandidate[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: OutboxFilter): OutboxEffectRecord[];
  saveWatermark?(record: FencingWatermarkRecord): void;
  loadWatermarks?(domain: string): FencingWatermarkRecord[];
  saveLesson?(lesson: VeteranLesson): void;
  loadLessons?(domain: string): VeteranLesson[];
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
    this.actions.set(action.actionId, structuredClone(action));
  }

  loadActions(domain: string): CrystallizedAction[] {
    return Array.from(this.actions.values())
      .filter((a) => a.domain === domain)
      .map((a) => structuredClone(a));
  }

  saveOutboxEffect(effect: OutboxEffectRecord): void {
    this.outbox.set(effect.idempotencyKey, structuredClone(effect));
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

  saveWatermark(record: FencingWatermarkRecord): void {
    this.watermarks.set(`${record.domain}::${record.tenantId}`, structuredClone(record));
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
  | 'kernel_lessons';

/**
 * 基於 Node 24 內建 `node:sqlite` 的 StateKernel 持久記憶儲存：
 *   - 5 張表全數領域無關，任意軟體 State 皆可無縫持久化與跨重啟恢復
 *   - `loadActions()` 內建 SHA-256 防竄改驗簽，杜絕外部修改 SQLite 檔注入惡意程式碼
 */
export class SqliteKernelStore implements KernelStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath === ':memory:' ? ':memory:' : resolve(dbPath);
    if (this.dbPath !== ':memory:') {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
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

      CREATE TABLE IF NOT EXISTS kernel_outbox (
        effect_id TEXT PRIMARY KEY,
        idempotency_key TEXT NOT NULL UNIQUE,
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
        payload_json TEXT NOT NULL
      );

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
    `);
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
    this.db
      .prepare(
        `INSERT INTO kernel_actions (
           action_id, domain, tenant_id, name, status, code_digest, promoted_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(action_id) DO UPDATE SET
           status = excluded.status,
           code_digest = excluded.code_digest,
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
    this.db
      .prepare(
        `INSERT INTO kernel_outbox (
           effect_id, idempotency_key, tx_id, domain, tenant_id, version,
           effect_name, is_compensation, status, attempts, max_attempts,
           last_error, created_at, updated_at, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(idempotency_key) DO UPDATE SET
           status = excluded.status,
           attempts = excluded.attempts,
           last_error = excluded.last_error,
           updated_at = excluded.updated_at,
           payload_json = excluded.payload_json`,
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

  saveWatermark(record: FencingWatermarkRecord): void {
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
