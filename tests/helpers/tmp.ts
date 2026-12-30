import { rm } from 'node:fs/promises';

/**
 * Remove a temporary test directory. On Windows, SQLite / child processes / antivirus scanners often hold handles briefly, requiring backoff retries.
 * Async only: Node 24's rmSync does not retry on EPERM despite maxRetries.
 */
export function removeTempDir(dir: string): Promise<void> {
  return rm(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
}
