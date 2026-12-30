import type { ActorContext } from '../core/types.ts';
import { SqliteKernelStore } from './store.ts';
import {
  RemoteVersionConflictError,
  type StateCommitMeta,
  type StateDriver,
  type StateSnapshot,
} from './types.ts';

export interface SqliteStateDriverOptions<TState> {
  domain: string;
  /** SqliteKernelStore instance shared with StateKernel (single connection per process). */
  store: SqliteKernelStore;
  /** Written as v0 initial state only when no version records exist in the database yet. */
  initialState: TState;
  /** Optional: filter visible state based on actor permissions (RLS). */
  scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  /** Optional: merge actor's modified scoped state back into the full state. */
  mergeScoped?: (fullState: TState, nextScopedState: TState, actor: ActorContext) => TState;
}

/**
 * Multi-process concurrency-safe SQLite state driver (SqliteStateDriver).
 *
 * Unlike InMemoryStateDriver:
 * - All reads (readSnapshot / resolveCurrentVersion / getVersionState) read the latest
 *   committed version directly from SQLite, preventing stale RAM cache issues across windows or subagents.
 * - All commits (commitState) execute inside BEGIN IMMEDIATE + strict version CAS (saveVersionCas),
 *   immediately throwing RemoteVersionConflictError if another process advanced the version first.
 * - rollbackState restores and records a new monotonic version inside a single BEGIN IMMEDIATE transaction.
 */
export class SqliteStateDriver<TState = unknown> implements StateDriver<TState> {
  readonly domain: string;
  readonly storeBackedVersions = true;
  readonly store: SqliteKernelStore;
  private readonly scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  private readonly mergeScoped?: (
    fullState: TState,
    nextScopedState: TState,
    actor: ActorContext,
  ) => TState;

  constructor(options: SqliteStateDriverOptions<TState>) {
    this.domain = options.domain;
    this.store = options.store;
    this.scopeFilter = options.scopeFilter;
    this.mergeScoped = options.mergeScoped;
    this.store.ensureInitialVersion(this.domain, structuredClone(options.initialState));
  }

  getCurrentVersion(): number {
    return this.store.getLatestVersionNumber(this.domain);
  }

  getFullState(): TState {
    const latest = this.store.loadLatestVersion<TState>(this.domain);
    if (!latest) {
      throw new Error(`Missing state snapshot for domain "${this.domain}" in database`);
    }
    return latest.state;
  }

  async readState(actor: ActorContext): Promise<TState> {
    const snap = await this.readSnapshot(actor);
    return snap.state;
  }

  async readSnapshot(actor: ActorContext): Promise<StateSnapshot<TState>> {
    const latest = this.store.loadLatestVersion<TState>(this.domain);
    if (!latest) {
      throw new Error(`Missing state snapshot for domain "${this.domain}" in database`);
    }
    const visible = this.scopeFilter
      ? structuredClone(this.scopeFilter(latest.state, actor))
      : latest.state;
    return {
      version: latest.version,
      state: visible,
      revisionTag: `sqlite-v${latest.version}`,
    };
  }

  async resolveCurrentVersion(
    _actor: ActorContext,
  ): Promise<{ version: number; revisionTag?: string }> {
    const version = this.store.getLatestVersionNumber(this.domain);
    return { version, revisionTag: `sqlite-v${version}` };
  }

  cloneState(state: TState): TState {
    return structuredClone(state);
  }

  async commitState(nextState: TState, meta: StateCommitMeta): Promise<void> {
    this.commitStateSync(nextState, meta);
  }

  /**
   * Synchronous CAS commit: allows StateKernel to combine state write with
   * kernel_transactions / kernel_outbox / watermarks inside one SQLite BEGIN IMMEDIATE
   * transaction, preventing torn commits on SIGKILL.
   */
  commitStateSync(nextState: TState, meta: StateCommitMeta): void {
    const expectedVersion = meta.version - 1;
    if (expectedVersion < 0) {
      throw new RemoteVersionConflictError(
        `Invalid target version v${meta.version} (must be >= 1)`,
        { expectedVersion, actualVersion: this.getCurrentVersion() },
      );
    }

    const res = this.store.runAtomic(() => {
      const latest = this.store.loadLatestVersion<TState>(this.domain);
      const actualVersion = latest?.version ?? 0;
      if (actualVersion !== expectedVersion) {
        return { ok: false as const, actualVersion };
      }
      const nextFull =
        this.mergeScoped && latest
          ? structuredClone(this.mergeScoped(latest.state, nextState, meta.actor))
          : structuredClone(nextState);
      return this.store.saveVersionCas(this.domain, expectedVersion, meta.version, nextFull);
    });

    if (!res.ok) {
      throw new RemoteVersionConflictError(
        `SQLite optimistic lock conflict: expected base v${expectedVersion} to commit v${meta.version}, but database head is v${res.actualVersion}`,
        {
          expectedVersion,
          actualVersion: res.actualVersion,
          expectedRevisionTag: meta.expectedRevisionTag,
          actualRevisionTag: `sqlite-v${res.actualVersion}`,
        },
      );
    }
  }

  async rollbackState(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
    expectedCurrentVersion?: number,
  ): Promise<TState> {
    return this.rollbackStateSync(targetVersion, actor, reason, expectedCurrentVersion);
  }

  /** Synchronous rollback: combines state restoration with rollback records, watermarks, and outbox in one transaction. */
  rollbackStateSync(
    targetVersion: number,
    actor: ActorContext,
    _reason: string,
    expectedCurrentVersion?: number,
  ): TState {
    const res = this.store.runAtomic(() => {
      const currentVersion = this.store.getLatestVersionNumber(this.domain);
      if (expectedCurrentVersion !== undefined && currentVersion !== expectedCurrentVersion) {
        return {
          cas: { ok: false as const, actualVersion: currentVersion },
          target: undefined as unknown as TState,
          currentVersion: expectedCurrentVersion,
          nextVersion: expectedCurrentVersion + 1,
        };
      }
      if (targetVersion < 0 || targetVersion >= currentVersion) {
        throw new Error(
          `Invalid rollback target v${targetVersion} (current head version is v${currentVersion})`,
        );
      }
      const target = this.store.loadVersion<TState>(this.domain, targetVersion);
      if (target === undefined) {
        throw new Error(`State snapshot for version v${targetVersion} not found`);
      }
      // Monotonically increasing append-only rollback (never deletes history or reuses version numbers, preventing ABA overwrites).
      const nextVersion = currentVersion + 1;
      const cas = this.store.saveVersionCas(
        this.domain,
        currentVersion,
        nextVersion,
        structuredClone(target),
      );
      return { cas, target, currentVersion, nextVersion };
    });
    if (!res.cas.ok) {
      throw new RemoteVersionConflictError(
        `SQLite rollback optimistic lock conflict: expected base v${res.currentVersion} to write restored v${res.nextVersion}, but head is v${res.cas.actualVersion}`,
        { expectedVersion: res.currentVersion, actualVersion: res.cas.actualVersion },
      );
    }
    return this.scopeFilter ? structuredClone(this.scopeFilter(res.target, actor)) : res.target;
  }

  getVersionState(version: number): TState | undefined {
    return this.store.loadVersion<TState>(this.domain, version);
  }
}
