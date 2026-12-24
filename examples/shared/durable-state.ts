import { SqliteStateDriver } from '../../src/kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../../src/kernel/store.ts';
import { InMemoryStateDriver } from '../../src/kernel/types.ts';
import type { InMemoryStateDriverOptions } from '../../src/kernel/types.ts';

export type DurableStateDriver<TState> = InMemoryStateDriver<TState> | SqliteStateDriver<TState>;

/**
 * 依 dbPath 配對狀態驅動器與儲存：要落盤時以 SqliteStateDriver 共享同一個 store（多行程安全），
 * 否則全部留在記憶體。回傳值直接展開進 StateKernel 選項。
 */
export function durableState<TState>(
  options: InMemoryStateDriverOptions<TState>,
  dbPath?: string,
): {
  driver: DurableStateDriver<TState>;
  store?: SqliteKernelStore;
} {
  if (!dbPath || dbPath === ':memory:') {
    return { driver: new InMemoryStateDriver<TState>(options) };
  }
  const store = new SqliteKernelStore(dbPath);
  return { driver: new SqliteStateDriver<TState>({ ...options, store }), store };
}
