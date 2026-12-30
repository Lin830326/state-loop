import { computeCanonicalDigest } from './ssi-runtime.ts';
import type { KernelStore } from './store.ts';
import {
  InMemoryStateDriver,
  type FencingWatermarkRecord,
  type KernelTransaction,
  type OutboxEffectRecord,
  type StateDriver,
} from './types.ts';
import type { ActorContext } from '../core/types.ts';

// ============================================================================
// StateKernel internal transaction persistence engine (extracted from kernel.ts)
// Responsibilities: atomically commit version snapshots, transaction records,
//                   fencing watermarks, and outbox effects inside a single SQLite
//                   BEGIN IMMEDIATE transaction, avoiding duplicate version writes
//                   when backed by SqliteStateDriver.
// ============================================================================

export interface AtomicCommitPersistInput<TState> {
  store: KernelStore;
  driver: StateDriver<TState>;
  targetVersion: number;
  tx: KernelTransaction<TState>;
  watermark: FencingWatermarkRecord;
  persistTx: (tx: KernelTransaction<TState>) => void;
  enqueueEffects: () => void;
}

export function persistCommittedTransactionAtomically<TState>(
  input: AtomicCommitPersistInput<TState>,
): void {
  const runAtomic = input.store.runAtomic
    ? <T>(fn: () => T): T => input.store.runAtomic!(fn)
    : <T>(fn: () => T): T => fn();

  const alreadyVersionedInStore =
    (input.driver as { storeBackedVersions?: boolean }).storeBackedVersions === true;

  runAtomic(() => {
    // Persist transaction record first: if a non-rollback store fails here, version and watermark are not yet committed.
    input.persistTx(input.tx);
    if (!alreadyVersionedInStore) {
      const committedFull = input.driver.getVersionState(input.targetVersion);
      if (committedFull !== undefined) {
        input.store.saveVersion(input.driver.domain, input.targetVersion, committedFull);
      }
    }
    input.store.saveWatermark?.(input.watermark);
    input.enqueueEffects();
  });
}

// ============================================================================
// Pure decision rules for transactions and outbox leases
// ============================================================================

export type TxAction = 'approve' | 'reject' | 'advance' | 'rebase' | 'commit';

/** Single source of truth for whether a transaction can accept an action; returns undefined if allowed. */
export function decisionRefusal(
  tx: KernelTransaction<unknown>,
  action: TxAction,
  principalKind?: ActorContext['principalKind'],
): { code: string; message: string } | undefined {
  const verb = { approve: 'approve', reject: 'reject', advance: 'advance', rebase: 'rebase', commit: 'commit' }[action];
  if (tx.status !== 'staged') {
    return { code: 'TX_NOT_STAGED', message: `Transaction ${tx.txId} is in status ${tx.status} and cannot ${verb}` };
  }
  if (tx.commitClaim && tx.commitClaim.expiresAt > Date.now()) {
    return { code: 'TX_COMMIT_IN_PROGRESS', message: `Transaction ${tx.txId} has a commit in progress and cannot ${verb}` };
  }
  if (action === 'approve' && principalKind === 'agent') {
    return {
      code: 'E_AGENT_APPROVAL_FORBIDDEN',
      message: `Agent principal cannot approve transaction ${tx.txId}: human approval (principalKind: 'human') is required`,
    };
  }
  // An approved transaction may still be rejected before commit; duplicate approval must not overwrite the original approver.
  if (action === 'approve' && tx.approval) {
    return {
      code: 'TX_ALREADY_DECIDED',
      message: `Transaction ${tx.txId} was already approved by ${tx.approval.approvedBy} and cannot ${verb} again`,
    };
  }
  return undefined;
}

export const commitOutcomeUnknown = (tx: KernelTransaction<unknown>, headVersion: number): string =>
  `TX_COMMIT_OUTCOME_UNKNOWN: Transaction ${tx.txId} started committing without recording an outcome; ` +
  (headVersion === tx.baseVersion
    ? `state is still at v${headVersion}, though the commit may take effect later. Verify with the external system before resubmitting`
    : `state has advanced from v${tx.baseVersion} to v${headVersion} and may already include this change. Inspect current state before resubmitting`);

const DECLARED_ENTITY = 'id:';

/** Identifies which entity this actor reads/writes; undefined means the entire domain shares one version sequence. */
export function entityKeyFor(driver: StateDriver<unknown>, actor: ActorContext): string | undefined {
  const { entityId } = driver;
  if (typeof entityId === 'string') return undefined;
  if (typeof entityId === 'function') {
    const declared = entityId.call(driver, actor);
    if (typeof declared === 'string' && declared.trim()) return DECLARED_ENTITY + declared.trim();
  } else if (
    (driver as { storeBackedVersions?: boolean }).storeBackedVersions === true ||
    driver instanceof InMemoryStateDriver ||
    // getVersionState only takes a version number: a hit means the domain has a single version stream.
    driver.getVersionState(driver.getCurrentVersion()) !== undefined
  ) {
    return undefined;
  }
  // Round-trip through JSON to match how the remote side receives actor.rlsScope.
  return `scope:${computeCanonicalDigest(JSON.parse(JSON.stringify(actor.rlsScope ?? {})))}`;
}

/**
 * Within the rollback range (target, current], find any transaction whose ownership of this entity is ambiguous:
 * pre-0.10.0 records, or writes under a different rlsScope when the host did not configure entityId.
 * Versions that already have a record for this entity are skipped; distinct host-declared entity IDs are known to belong to another entity.
 */
export function findUnclearRollbackTx(
  txs: readonly KernelTransaction<unknown>[],
  scope: { tenantId: string; entityKey: string },
  range: { target: number; current: number },
): KernelTransaction<unknown> | undefined {
  const inRange = txs.filter(
    (tx) =>
      tx.tenantId === scope.tenantId &&
      (tx.status === 'committed' || tx.status === 'rolled_back') &&
      tx.nextVersion > range.target &&
      tx.nextVersion <= range.current,
  );
  const known = new Set(inRange.filter((tx) => tx.entityKey === scope.entityKey).map((tx) => tx.nextVersion));
  const declared = scope.entityKey.startsWith(DECLARED_ENTITY);
  return inRange.find(
    (tx) =>
      tx.status === 'committed' &&
      !known.has(tx.nextVersion) &&
      !(declared && tx.entityKey?.startsWith(DECLARED_ENTITY)),
  );
}

/** Fingerprint of decision-relevant fields; compared before write-back to prevent overwriting concurrent decisions. */
export function txRevision(tx: KernelTransaction<unknown>): string {
  return JSON.stringify([
    tx.status,
    tx.updatedAt,
    tx.baseVersion,
    tx.rebaseCount ?? 0,
    tx.approval ?? null,
    tx.flowContext ?? null,
  ]);
}

/** Compensation records for a forward effect (txId + effectName), regardless of legacy or current idempotency key format. */
export function compensationsOf(
  effects: OutboxEffectRecord[],
  of: Pick<OutboxEffectRecord, 'txId' | 'effectName'>,
): OutboxEffectRecord[] {
  return effects.filter((e) => e.isCompensation && e.txId === of.txId && e.effectName === of.effectName);
}

export const DISPATCH_LEASE_EXPIRED = 'E_DISPATCH_LEASE_EXPIRED';
/** Legacy 0.9.x dispatching records have no lease; consider abandoned only after this grace period. */
const LEGACY_DISPATCH_GRACE_MS = 5 * 60_000;

/** Only recognizes records dispatched by StateKernel itself; ToolFirewall manages its own leases. */
export function isAbandonedDispatch(e: OutboxEffectRecord, now: number): boolean {
  if (e.status !== 'dispatching') return false;
  if (e.leaseExpiresAt !== undefined) {
    return Boolean(e.leaseHolder?.startsWith('kernel-')) && e.leaseExpiresAt <= now;
  }
  const kernelKey =
    e.idempotencyKey === `${e.txId}:${e.effectName}` || e.idempotencyKey.startsWith('compensate:');
  return kernelKey && Date.parse(e.updatedAt) + LEGACY_DISPATCH_GRACE_MS <= now;
}

/** Periodically renews a lease during long-running work; renew returning false signals lease loss. Returns a stop function. */
export function keepRenewing(renew: () => boolean, leaseMs: number): () => void {
  const timer = setInterval(() => {
    try {
      if (!renew()) clearInterval(timer);
    } catch {
      // Database temporarily busy: retry next tick; if renewal keeps failing, let the lease expire naturally.
    }
  }, Math.floor(leaseMs / 3));
  timer.unref();
  return () => clearInterval(timer);
}
