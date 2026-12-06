import type {
  ActorContext,
  CandidateArtifact,
  CommitRecord,
  DraftRecord,
  RollbackRecord,
  SnapshotBundle,
  ValidationReport,
} from './types.ts';

/**
 * 跨領域宿主系統接入介面（HostStateAdapter）。
 * 宿主不提供寫死的 Action 積木，只負責：
 *   1. 依當下使用者的 RBAC / RLS 匯出唯讀狀態快照
 *   2. 對沙盒交卷區產物執行確定性驗證
 *   3. 管理 Draft 暫存、版本化 Commit 與一鍵 Rollback
 */
export interface HostStateAdapter<TSnapshot = unknown, TCommitMeta = Record<string, unknown>> {
  readonly domain: string;
  readonly primaryOutputFile: string;

  getCurrentVersion(actor: ActorContext): Promise<number>;

  exportSnapshot(
    actor: ActorContext,
    params?: Record<string, unknown>,
  ): Promise<SnapshotBundle<TSnapshot>>;

  validateCandidate(
    candidate: CandidateArtifact,
    snapshot: SnapshotBundle<TSnapshot>,
    actor: ActorContext,
  ): Promise<ValidationReport>;

  stageDraft(draft: DraftRecord, actor: ActorContext): Promise<DraftRecord>;

  commitDraft(draft: DraftRecord, actor: ActorContext): Promise<CommitRecord<TCommitMeta>>;

  rollback(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
  ): Promise<RollbackRecord>;
}

/** RBAC / RLS 權限不足錯誤 */
export class PermissionDeniedError extends Error {
  readonly code: string;
  readonly requiredPermission: string;
  readonly userId: string;

  constructor(userId: string, requiredPermission: string, message?: string) {
    super(
      message ??
        `使用者 ${userId} 缺少必要權限 "${requiredPermission}"，操作已被拒絕`,
    );
    this.name = 'PermissionDeniedError';
    this.code = 'RBAC_PERMISSION_DENIED';
    this.requiredPermission = requiredPermission;
    this.userId = userId;
  }
}

/** 檢查操作者是否具備指定權限 */
export function hasPermission(actor: ActorContext, permission: string): boolean {
  return actor.permissions.includes(permission) || actor.permissions.includes('*');
}

/** 強制斷言操作者具備指定權限，否則拋出 PermissionDeniedError */
export function assertPermission(actor: ActorContext, permission: string): void {
  if (!hasPermission(actor, permission)) {
    throw new PermissionDeniedError(actor.userId, permission);
  }
}
