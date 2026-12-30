import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AuditEvent, AuditFilter, RunFilter, RunRecord } from './types.ts';

/**
 * Domain-agnostic run and audit persistence interface (RunStore).
 * Stores only platform governance state machines, drafts, versions, and audit records,
 * without parsing or storing host-specific business fields.
 */
export interface RunStore {
  saveRun(run: RunRecord): void;
  getRun(runId: string): RunRecord | undefined;
  listRuns(filter?: RunFilter): RunRecord[];
  appendAudit(event: AuditEvent): void;
  listAudit(filter?: AuditFilter): AuditEvent[];
  close(): void;
}

/** Default in-memory store implementation (for short-lived tests without disk persistence). */
export class InMemoryRunStore implements RunStore {
  private readonly runs = new Map<string, RunRecord>();
  private readonly audits: AuditEvent[] = [];

  saveRun(run: RunRecord): void {
    this.runs.set(run.runId, structuredClone(run));
  }

  getRun(runId: string): RunRecord | undefined {
    const found = this.runs.get(runId);
    return found ? structuredClone(found) : undefined;
  }

  listRuns(filter?: RunFilter): RunRecord[] {
    return Array.from(this.runs.values())
      .filter((r) => {
        if (filter?.tenantId && r.actor.tenantId !== filter.tenantId) return false;
        if (filter?.domain && r.domain !== filter.domain) return false;
        if (filter?.state && r.lifecycle.state !== filter.state) return false;
        return true;
      })
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((r) => structuredClone(r));
  }

  appendAudit(event: AuditEvent): void {
    this.audits.push(structuredClone(event));
  }

  listAudit(filter?: AuditFilter): AuditEvent[] {
    return this.audits
      .filter((e) => {
        if (filter?.runId && e.runId !== filter.runId) return false;
        if (filter?.tenantId && e.tenantId !== filter.tenantId) return false;
        if (filter?.domain && e.domain !== filter.domain) return false;
        return true;
      })
      .map((e) => structuredClone(e));
  }

  close(): void {
    // In-memory store holds no external resources to release.
  }
}

/**
 * Zero-dependency persistent store built on Node 24's native `node:sqlite`.
 * Table schemas are completely domain-agnostic, leaving zero schema residue when domains are added or removed.
 */
export class SqliteRunStore implements RunStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath === ':memory:' ? ':memory:' : resolve(dbPath);
    if (this.dbPath !== ':memory:') {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    try {
      if (this.dbPath !== ':memory:') {
        this.db.exec('PRAGMA busy_timeout = 5000;');
        this.db.exec('PRAGMA journal_mode = WAL;');
      }
      this.db.exec(`
      CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        state TEXT NOT NULL,
        mode TEXT NOT NULL,
        recipe_id TEXT,
        tokens_used INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_runs_tenant_domain_state
        ON runs (tenant_id, domain, state);

      CREATE TABLE IF NOT EXISTS audit_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        run_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        action TEXT NOT NULL,
        from_state TEXT,
        to_state TEXT,
        detail_json TEXT NOT NULL,
        occurred_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_run_tenant
        ON audit_events (tenant_id, run_id, seq);
    `);
    } catch (err) {
      try {
        this.db.close();
      } catch {
        // ignore close error on init failure
      }
      throw err;
    }
  }

  saveRun(run: RunRecord): void {
    const stmt = this.db.prepare(`
      INSERT INTO runs (
        run_id, domain, tenant_id, actor_user_id, state, mode,
        recipe_id, tokens_used, created_at, updated_at, payload_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(run_id) DO UPDATE SET
        state = excluded.state,
        mode = excluded.mode,
        recipe_id = excluded.recipe_id,
        tokens_used = excluded.tokens_used,
        updated_at = excluded.updated_at,
        payload_json = excluded.payload_json
    `);
    stmt.run(
      run.runId,
      run.domain,
      run.actor.tenantId,
      run.actor.userId,
      run.lifecycle.state,
      run.mode,
      run.recipeId ?? null,
      run.tokensUsed,
      run.createdAt,
      run.updatedAt,
      JSON.stringify(run),
    );
  }

  getRun(runId: string): RunRecord | undefined {
    const stmt = this.db.prepare('SELECT payload_json FROM runs WHERE run_id = ?');
    const row = stmt.get(runId) as { payload_json: string } | undefined;
    if (!row) return undefined;
    return JSON.parse(row.payload_json) as RunRecord;
  }

  listRuns(filter?: RunFilter): RunRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (filter?.tenantId) {
      clauses.push('tenant_id = ?');
      params.push(filter.tenantId);
    }
    if (filter?.domain) {
      clauses.push('domain = ?');
      params.push(filter.domain);
    }
    if (filter?.state) {
      clauses.push('state = ?');
      params.push(filter.state);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const stmt = this.db.prepare(
      `SELECT payload_json FROM runs ${where} ORDER BY created_at DESC, rowid DESC`,
    );
    const rows = stmt.all(...params) as Array<{ payload_json: string }>;
    return rows.map((row) => JSON.parse(row.payload_json) as RunRecord);
  }

  appendAudit(event: AuditEvent): void {
    const stmt = this.db.prepare(`
      INSERT INTO audit_events (
        event_id, run_id, domain, tenant_id, actor_user_id,
        action, from_state, to_state, detail_json, occurred_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    stmt.run(
      event.eventId,
      event.runId,
      event.domain,
      event.tenantId,
      event.actorUserId,
      event.action,
      event.fromState ?? null,
      event.toState ?? null,
      JSON.stringify(event.detail),
      event.occurredAt,
    );
  }

  listAudit(filter?: AuditFilter): AuditEvent[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (filter?.runId) {
      clauses.push('run_id = ?');
      params.push(filter.runId);
    }
    if (filter?.tenantId) {
      clauses.push('tenant_id = ?');
      params.push(filter.tenantId);
    }
    if (filter?.domain) {
      clauses.push('domain = ?');
      params.push(filter.domain);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const stmt = this.db.prepare(
      `SELECT event_id, run_id, domain, tenant_id, actor_user_id, action, from_state, to_state, detail_json, occurred_at
       FROM audit_events ${where}
       ORDER BY seq ASC`,
    );
    const rows = stmt.all(...params) as Array<{
      event_id: string;
      run_id: string;
      domain: string;
      tenant_id: string;
      actor_user_id: string;
      action: string;
      from_state: string | null;
      to_state: string | null;
      detail_json: string;
      occurred_at: string;
    }>;

    return rows.map((row) => ({
      eventId: row.event_id,
      runId: row.run_id,
      domain: row.domain,
      tenantId: row.tenant_id,
      actorUserId: row.actor_user_id,
      action: row.action,
      fromState: row.from_state ?? undefined,
      toState: row.to_state ?? undefined,
      detail: JSON.parse(row.detail_json) as Record<string, unknown>,
      occurredAt: row.occurred_at,
    }));
  }

  /** Inspect column names of a given table (for schema verification and diagnostics). */
  getTableColumns(tableName: 'runs' | 'audit_events'): string[] {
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
