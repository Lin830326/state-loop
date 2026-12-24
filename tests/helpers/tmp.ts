import { rm } from 'node:fs/promises';

/**
 * 刪除測試暫存目錄。Windows 上 SQLite / 子程序 / 防毒掃描常讓控制代碼晚一點才釋放，需退避重試。
 * 只提供非同步版：Node 24 的 rmSync 遇到 EPERM 時未依 maxRetries 重試。
 */
export function removeTempDir(dir: string): Promise<void> {
  return rm(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
}
