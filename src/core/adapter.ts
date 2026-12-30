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
 * Cross-domain host system integration interface (HostStateAdapter).
 * The host does not provide hard-coded action blocks; it is only responsible for:
 *   1. Exporting read-only state snapshots according to the current user's RBAC / RLS
 *   2. Running deterministic verification on sandbox output artifacts
 *   3. Managing draft staging, versioned commits, and one-click rollbacks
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

/** RBAC / RLS insufficient permissions error. */
export class PermissionDeniedError extends Error {
  readonly code: string;
  readonly requiredPermission: string;
  readonly userId: string;

  constructor(userId: string, requiredPermission: string, message?: string) {
    super(
      message ??
        `User ${userId} lacks required permission "${requiredPermission}"; operation denied`,
    );
    this.name = 'PermissionDeniedError';
    this.code = 'RBAC_PERMISSION_DENIED';
    this.requiredPermission = requiredPermission;
    this.userId = userId;
  }
}

/** Check whether the actor has the specified permission. */
export function hasPermission(actor: ActorContext, permission: string): boolean {
  return actor.permissions.includes(permission) || actor.permissions.includes('*');
}

/** Assert that the actor has the specified permission, throwing PermissionDeniedError otherwise. */
export function assertPermission(actor: ActorContext, permission: string): void {
  if (!hasPermission(actor, permission)) {
    throw new PermissionDeniedError(actor.userId, permission);
  }
}
