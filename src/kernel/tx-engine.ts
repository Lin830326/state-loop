import type { KernelStore } from './store.ts';
import type {
  FencingWatermarkRecord,
  KernelTransaction,
  StateDriver,
} from './types.ts';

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
