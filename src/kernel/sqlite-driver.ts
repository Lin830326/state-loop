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
  /** 與 StateKernel 共用的 SqliteKernelStore 實例（單進程單連線）或磁碟路徑 */
  store: SqliteKernelStore;
  /** 僅在資料庫尚無任何版本紀錄時寫入作為 v0 初始狀態 */
  initialState: TState;
  /** 選配：依操作者權限（RLS）過濾可見 State */
  scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  /** 選配：將操作者修改後的授權範圍 State 合併回完整 State */
  mergeScoped?: (fullState: TState, nextScopedState: TState, actor: ActorContext) => TState;
}

/**
 * 多進程併發安全的 SQLite 狀態驅動器（SqliteStateDriver）。
 *
 * 與 InMemoryStateDriver 不同：
 * - 所有讀取（readSnapshot / resolveCurrentVersion / getVersionState）皆直接讀取 SQLite 最新已提交版本，
 *   多視窗或多子代理同時開啟同一工作區時不會被舊進程 RAM 緩存誤導；
 * - 所有提交（commitState）走 BEGIN IMMEDIATE + 嚴格版本 CAS（saveVersionCas），
 *   若另一進程搶先推進版本，立即拋出 RemoteVersionConflictError 觸發 StateKernel 安全 rebase，
 *   徹底杜絕多進程 TOCTOU 與靜默覆寫；
 * - rollbackState 於同一個 BEGIN IMMEDIATE 交易內還原並修剪較新版本。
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
      throw new Error(`資料庫中遺失領域 "${this.domain}" 的狀態快照`);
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
      throw new Error(`資料庫中遺失領域 "${this.domain}" 的狀態快照`);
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
   * 同步 CAS 提交：供 StateKernel 與 kernel_transactions / kernel_outbox / watermarks
   * 合併於同一個 SQLite BEGIN IMMEDIATE 單一交易內執行，徹底杜絕 SIGKILL 撕裂提交。
   */
  commitStateSync(nextState: TState, meta: StateCommitMeta): void {
    const expectedVersion = meta.version - 1;
    if (expectedVersion < 0) {
      throw new RemoteVersionConflictError(
        `無效目標版本 v${meta.version}（不可小於 1）`,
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
        `SQLite 多進程樂觀鎖衝突：預期基底 v${expectedVersion} 以提交 v${meta.version}，但資料庫最新為 v${res.actualVersion}`,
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

  /** 同步回滾：供 StateKernel 與回滾紀錄、水位、Outbox 合併於同一個交易 */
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
          `無效回滾目標 v${targetVersion}（目前最新版本為 v${currentVersion}）`,
        );
      }
      const target = this.store.loadVersion<TState>(this.domain, targetVersion);
      if (target === undefined) {
        throw new Error(`找不到版本 v${targetVersion} 的狀態快照`);
      }
      // 單調遞增 Append-Only 回滾（永不刪歷史、永不重用舊版本號，徹底消除 ABA 覆寫漏洞）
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
        `SQLite 回滾樂觀鎖衝突：預期基底 v${res.currentVersion} 以寫入還原版 v${res.nextVersion}，但最新為 v${res.cas.actualVersion}`,
        { expectedVersion: res.currentVersion, actualVersion: res.cas.actualVersion },
      );
    }
    return this.scopeFilter ? structuredClone(this.scopeFilter(res.target, actor)) : res.target;
  }

  getVersionState(version: number): TState | undefined {
    return this.store.loadVersion<TState>(this.domain, version);
  }
}
