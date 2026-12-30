import { SqliteStateDriver } from '../../src/kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../../src/kernel/store.ts';
import { InMemoryStateDriver } from '../../src/kernel/types.ts';
import type { InMemoryStateDriverOptions } from '../../src/kernel/types.ts';

export type DurableStateDriver<TState> = InMemoryStateDriver<TState> | SqliteStateDriver<TState>;

/**
 * Pair a state driver and store according to dbPath: when persisting to disk,
 * share a single store with SqliteStateDriver (multi-process safe); otherwise
 * keep everything in memory. The return value spreads directly into StateKernel options.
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
