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
// StateKernel 內部交易持久化引擎（自 kernel.ts 拆出之高內聚模組）
// 職責：於單一 SQLite BEGIN IMMEDIATE 原子交易內同步提交版本快照、交易紀錄、
//       圍欄水位與 Outbox 副作用，並於 SqliteStateDriver 情境避免重複寫入版本。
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
    // 交易紀錄先寫：不支援回滾的儲存在此失敗時，版本與水位尚未落地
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
// 事務決策與 Outbox 租約的純判定規則
// ============================================================================

export type TxAction = 'approve' | 'reject' | 'advance' | 'rebase' | 'commit';

/** 事務能否接受這個動作（唯一判定點）；可以時回傳 undefined */
export function decisionRefusal(
  tx: KernelTransaction<unknown>,
  action: TxAction,
  principalKind?: ActorContext['principalKind'],
): { code: string; message: string } | undefined {
  const verb = { approve: '核准', reject: '駁回', advance: '推進流程', rebase: 'Rebase', commit: 'Commit' }[action];
  if (tx.status !== 'staged') {
    return { code: 'TX_NOT_STAGED', message: `事務 ${tx.txId} 目前狀態為 ${tx.status}，無法${verb}` };
  }
  if (tx.commitClaim && tx.commitClaim.expiresAt > Date.now()) {
    return { code: 'TX_COMMIT_IN_PROGRESS', message: `事務 ${tx.txId} 正在提交中，無法${verb}` };
  }
  if (action === 'approve' && principalKind === 'agent') {
    return {
      code: 'E_AGENT_APPROVAL_FORBIDDEN',
      message: `agent 主體不可核准事務 ${tx.txId}：請由人類（principalKind: 'human'）核准`,
    };
  }
  // 尚未提交前仍可駁回已核准的事務；重複核准則不可蓋掉原核准人
  if (action === 'approve' && tx.approval) {
    return {
      code: 'TX_ALREADY_DECIDED',
      message: `事務 ${tx.txId} 已由 ${tx.approval.approvedBy} 核准，無法再${verb}`,
    };
  }
  return undefined;
}

export const commitOutcomeUnknown = (tx: KernelTransaction<unknown>, headVersion: number): string =>
  `TX_COMMIT_OUTCOME_UNKNOWN: 事務 ${tx.txId} 曾開始提交但沒有留下結果，` +
  (headVersion === tx.baseVersion
    ? `狀態目前仍是 v${headVersion}，但那次提交可能稍後才生效。請先向外部系統確認，再決定要不要重新提出`
    : `狀態已由 v${tx.baseVersion} 前進到 v${headVersion}，可能已包含這筆變更。請核對目前狀態；若沒有包含，請重新提出一筆`);

const DECLARED_ENTITY = 'id:';

/** 這位操作者讀寫的是哪一份資料；undefined 代表整個領域共用同一串版本號 */
export function entityKeyFor(driver: StateDriver<unknown>, actor: ActorContext): string | undefined {
  const { entityId } = driver;
  if (typeof entityId === 'string') return undefined;
  if (typeof entityId === 'function') {
    const declared = entityId.call(driver, actor);
    if (typeof declared === 'string' && declared.trim()) return DECLARED_ENTITY + declared.trim();
  } else if (
    (driver as { storeBackedVersions?: boolean }).storeBackedVersions === true ||
    driver instanceof InMemoryStateDriver ||
    // getVersionState 只認版本號：查得到就代表整個領域只有一串版本
    driver.getVersionState(driver.getCurrentVersion()) !== undefined
  ) {
    return undefined;
  }
  // 先轉成 JSON：遠端收到的 actor 也是這個樣子
  return `scope:${computeCanonicalDigest(JSON.parse(JSON.stringify(actor.rlsScope ?? {})))}`;
}

/**
 * 要還原的版本範圍（target, current] 內，找出無法判斷是否屬於這份資料的交易：
 * 0.10.0 以前的紀錄，或以不同 rlsScope 寫入而宿主沒有設定 entityId。
 * 該版本已有自己的紀錄時不算；雙方都有宿主給的代號且不同時，確定是別份資料。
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

/** 讀取當下的決策相關欄位指紋；寫回前比對，避免蓋掉併發的決策 */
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

/** 同一筆正向副作用（事務 + 副作用名稱）的補償紀錄，不論冪等鍵是新舊哪種格式 */
export function compensationsOf(
  effects: OutboxEffectRecord[],
  of: Pick<OutboxEffectRecord, 'txId' | 'effectName'>,
): OutboxEffectRecord[] {
  return effects.filter((e) => e.isCompensation && e.txId === of.txId && e.effectName === of.effectName);
}

export const DISPATCH_LEASE_EXPIRED = 'E_DISPATCH_LEASE_EXPIRED';
/** 0.9.x 的派發中紀錄沒有租約：超過此時間才視為中斷 */
const LEGACY_DISPATCH_GRACE_MS = 5 * 60_000;

/** 只認 StateKernel 自己派發的紀錄；ToolFirewall 的租約由它自己處理 */
export function isAbandonedDispatch(e: OutboxEffectRecord, now: number): boolean {
  if (e.status !== 'dispatching') return false;
  if (e.leaseExpiresAt !== undefined) {
    return Boolean(e.leaseHolder?.startsWith('kernel-')) && e.leaseExpiresAt <= now;
  }
  const kernelKey =
    e.idempotencyKey === `${e.txId}:${e.effectName}` || e.idempotencyKey.startsWith('compensate:');
  return kernelKey && Date.parse(e.updatedAt) + LEGACY_DISPATCH_GRACE_MS <= now;
}

/** 長時間工作期間定期續租；renew 回傳 false 代表已失去租約。回傳停止函式 */
export function keepRenewing(renew: () => boolean, leaseMs: number): () => void {
  const timer = setInterval(() => {
    try {
      if (!renew()) clearInterval(timer);
    } catch {
      // 資料庫暫時忙碌：下一輪再續；一直續不到就讓租約自然到期
    }
  }, Math.floor(leaseMs / 3));
  timer.unref();
  return () => clearInterval(timer);
}
