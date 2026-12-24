import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmod, readFile, realpath, stat, unlink, writeFile } from 'node:fs/promises';
import { dirname, extname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { DeclassifierSchema } from './aesa-types.ts';
import { declassifyExtractedValue } from './dual-llm.ts';

// ============================================================================
// Tier-2 雜湊驗真外部確定性 CLI 橋接器（Attested External Bridge）
// 零 Shell 注入（shell: false + stdin JSON）、執行前 SHA-256 驗真、
// 逾時強制終止防殭屍行程、輸出上限防護與選配 CaMeL 去汙點閘口。
// ============================================================================

export type ExternalBridgeErrorCode =
  | 'BRIDGE_EXECUTABLE_DENIED'
  | 'BRIDGE_DIGEST_MISMATCH'
  | 'BRIDGE_TIMEOUT'
  | 'BRIDGE_OUTPUT_TOO_LARGE'
  | 'BRIDGE_INVALID_JSON'
  | 'BRIDGE_SPAWN_ERROR'
  | 'BRIDGE_NON_ZERO_EXIT'
  | 'BRIDGE_CAPABILITY_MISMATCH';

export class ExternalBridgeError extends Error {
  readonly code: ExternalBridgeErrorCode;
  readonly bridgeId: string;

  constructor(code: ExternalBridgeErrorCode, bridgeId: string, message: string) {
    super(`${code}: [${bridgeId}] ${message}`);
    this.name = 'ExternalBridgeError';
    this.code = code;
    this.bridgeId = bridgeId;
  }
}

export interface AttestedExternalBridgeSpec {
  bridgeId: string;
  version: string;
  /** 允許執行的主程式（由宿主白名單控制，絕不使用 shell: true） */
  executable: string;
  /** 選配：腳本檔路徑與預期 SHA-256；若提供則每次執行前強制核對防竄改 */
  scriptPath?: string;
  expectedScriptSha256?: string;
  /** 固定旗標參數；動態業務輸入一律透過 stdin JSON 傳遞防注入 */
  fixedArgs: string[];
  capabilityMode: 'read_only_inspector' | 'outbox_effect';
  timeoutMs: number;
  maxOutputBytes?: number;
  /** 選配：子行程工作目錄 */
  cwd?: string;
  /** 選配：對回傳標量強制過 CaMeL 去汙點結構檢查 */
  outputDeclassifier?: DeclassifierSchema;
}

export interface ExternalBridgeResult {
  ok: boolean;
  stdoutJson?: unknown;
  stderr?: string;
  exitCode: number | null;
  durationMs: number;
  verifiedScriptSha256?: string;
  timedOut?: boolean;
  errorCode?: ExternalBridgeErrorCode;
}

const DEFAULT_BRIDGE_MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
const MAX_STDERR_CAPTURE_BYTES = 256 * 1024;

function normalizeExecPath(raw: string): string {
  const trimmed = raw.trim();
  const isPathLike = trimmed.includes('/') || trimmed.includes('\\');
  const normalized = isPathLike ? resolve(trimmed) : trimmed;
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}

function isExecutableAllowed(executable: string, allowedExecutables: string[]): boolean {
  const target = normalizeExecPath(executable);
  return allowedExecutables.some((allowed) => normalizeExecPath(allowed) === target);
}

/** 計算指定檔案之 SHA-256（小寫 64-hex），供外部腳本執行前防竄改驗真 */
export async function computeFileSha256(filePath: string): Promise<string> {
  const bytes = await readFile(filePath);
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * 執行前腳本雜湊驗真（Pre-Exec Attestation）：
 * 若提供 `expectedSha256`，任何 1-bit 異動或檔案無法讀取皆立即拋出 `BRIDGE_DIGEST_MISMATCH`。
 */
export async function verifyBridgeScriptAttestation(
  bridgeId: string,
  scriptPath?: string,
  expectedScriptSha256?: string,
): Promise<string | undefined> {
  if (expectedScriptSha256 && !scriptPath) {
    throw new ExternalBridgeError(
      'BRIDGE_DIGEST_MISMATCH',
      bridgeId,
      '已指定 expectedScriptSha256，但未提供 scriptPath，拒絕執行',
    );
  }
  if (!scriptPath) {
    return undefined;
  }

  let actualSha256: string;
  try {
    actualSha256 = await computeFileSha256(scriptPath);
  } catch (err) {
    throw new ExternalBridgeError(
      'BRIDGE_DIGEST_MISMATCH',
      bridgeId,
      `無法讀取待驗真腳本 "${scriptPath}"：${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (expectedScriptSha256) {
    const expected = expectedScriptSha256.trim().toLowerCase();
    if (actualSha256 !== expected) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        bridgeId,
        `腳本 "${scriptPath}" SHA-256 驗真失敗（預期 ${expected}，實際 ${actualSha256}），疑似遭外部修改或毀損`,
      );
    }
  }

  return actualSha256;
}

function buildMinimalBridgeEnv(extra?: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  const allowKeys = [
    'PATH',
    'Path',
    'PATHEXT',
    'SystemRoot',
    'WINDIR',
    'COMSPEC',
    'ComSpec',
    'TEMP',
    'TMP',
    'HOME',
    'USERPROFILE',
    'LANG',
    'LC_ALL',
  ];
  for (const key of allowKeys) {
    const val = process.env[key];
    if (val !== undefined) env[key] = val;
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      env[k] = v;
    }
  }
  return env;
}

function isNodeLikeExecutable(executable: string): boolean {
  const base = (executable.trim().split(/[\\/]/).pop() ?? '').toLowerCase();
  return base === 'node' || base === 'node.exe';
}

function buildBridgeArgs(
  spec: AttestedExternalBridgeSpec,
  canonicalScriptPath?: string,
  executionScriptPath?: string,
): string[] {
  const effectiveScriptPath = executionScriptPath ?? canonicalScriptPath ?? spec.scriptPath;
  if (!effectiveScriptPath) return [...spec.fixedArgs];

  const origNormalized = spec.scriptPath ? normalizeExecPath(spec.scriptPath) : '';
  const canonicalNormalized = canonicalScriptPath ? normalizeExecPath(canonicalScriptPath) : '';
  const filteredFlags: string[] = [];
  const trailingArgs: string[] = [];
  let sawScriptPosition = false;

  for (const arg of spec.fixedArgs) {
    const trimmed = arg.trim();
    const isThisScript =
      (spec.scriptPath && arg === spec.scriptPath) ||
      (origNormalized && normalizeExecPath(arg) === origNormalized) ||
      (canonicalNormalized && normalizeExecPath(arg) === canonicalNormalized);
    if (isThisScript) {
      sawScriptPosition = true;
      continue;
    }
    if (!sawScriptPosition && !trimmed.startsWith('-')) {
      // 嚴禁在受驗腳本之前塞入未驗雜湊之位置腳本路徑（防 fixedArgs[0] 頂替執行）
      throw new ExternalBridgeError(
        'BRIDGE_EXECUTABLE_DENIED',
        spec.bridgeId,
        `禁止於已驗真腳本之前傳入非旗標位置參數 "${arg}"（請將額外業務參數放在腳本路徑之後或透過 stdinPayload 傳入）`,
      );
    }
    if (sawScriptPosition) {
      trailingArgs.push(arg);
    } else {
      filteredFlags.push(arg);
    }
  }
  return [...filteredFlags, effectiveScriptPath, ...trailingArgs];
}

function killProcessTree(pid: number | undefined): void {
  if (!pid || pid <= 0) return;
  if (process.platform === 'win32') {
    try {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        timeout: 2000,
      });
    } catch {
      // fallback to direct kill
    }
    return;
  }
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // ignore already exited
    }
  }
}

/**
 * 執行經雜湊驗真之外部確定性 CLI 子行程：
 *   1. 若指定 `options.allowedExecutables`（包含空陣列 fail-closed）或 `requireAllowedExecutables`，先過宿主可執行檔白名單
 *   2. 執行前解析實體路徑（防 symlink 逃逸）並重算 `scriptPath` SHA-256 核對防竄改（不符即拋 `BRIDGE_DIGEST_MISMATCH`）
 *   3. 強制 `shell: false`、`windowsHide: true` 與最小化環境變數白名單，動態輸入僅透過 `stdin` JSON 傳入防命令注入
 *   4. 逾時與超出 `maxOutputBytes` 立即強制終止子行程，防範殭屍行程與記憶體膨脹
 *   5. 若設定 `outputDeclassifier`，強制通過 CaMeL 確定性去汙點閘口
 */
export async function invokeAttestedBridge(
  spec: AttestedExternalBridgeSpec,
  stdinPayload: Record<string, unknown>,
  options?: {
    allowedExecutables?: string[];
    requireAllowedExecutables?: boolean;
    requireScriptPinning?: boolean;
    env?: Record<string, string>;
  },
): Promise<ExternalBridgeResult> {
  if (
    options?.requireAllowedExecutables &&
    (!options.allowedExecutables || options.allowedExecutables.length === 0)
  ) {
    throw new ExternalBridgeError(
      'BRIDGE_EXECUTABLE_DENIED',
      spec.bridgeId,
      '宿主未配置允許之外部橋接可執行檔白名單（fail-closed）',
    );
  }
  if (
    options?.allowedExecutables !== undefined &&
    !isExecutableAllowed(spec.executable, options.allowedExecutables)
  ) {
    throw new ExternalBridgeError(
      'BRIDGE_EXECUTABLE_DENIED',
      spec.bridgeId,
      `可執行檔 "${spec.executable}" 不在宿主允許白名單內`,
    );
  }

  if (options?.requireScriptPinning && (!spec.scriptPath || !spec.expectedScriptSha256)) {
    throw new ExternalBridgeError(
      'BRIDGE_DIGEST_MISMATCH',
      spec.bridgeId,
      '此呼叫強制要求提供 scriptPath 與 expectedScriptSha256 進行雜湊釘選驗真',
    );
  }

  let canonicalScriptPath: string | undefined;
  if (spec.scriptPath) {
    try {
      canonicalScriptPath = await realpath(resolve(spec.scriptPath));
      const info = await stat(canonicalScriptPath);
      if (!info.isFile()) {
        throw new Error('目標不是一般檔案');
      }
    } catch (err) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        `無法解析待驗真腳本 "${spec.scriptPath}"：${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // TOCTOU 防護：讀取驗真位元組後立即以原子受控快照（同目錄唯讀隨機檔）交付子行程執行，
  // 確保執行前磁碟原路徑遭替換絕無法篡改實際執行的程式碼，並於執行後自動清理並二次核對摘要
  let verifiedScriptSha256: string | undefined;
  let attestedSnapshotPath: string | undefined;
  if (canonicalScriptPath || spec.expectedScriptSha256) {
    if (!canonicalScriptPath) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        '已指定 expectedScriptSha256，但未提供 scriptPath，拒絕執行',
      );
    }
    let scriptBytes: Buffer;
    try {
      scriptBytes = await readFile(canonicalScriptPath);
    } catch (err) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        `無法讀取待驗真腳本 "${canonicalScriptPath}"：${err instanceof Error ? err.message : String(err)}`,
      );
    }
    verifiedScriptSha256 = createHash('sha256').update(scriptBytes).digest('hex');
    if (spec.expectedScriptSha256) {
      const expected = spec.expectedScriptSha256.trim().toLowerCase();
      if (verifiedScriptSha256 !== expected) {
        throw new ExternalBridgeError(
          'BRIDGE_DIGEST_MISMATCH',
          spec.bridgeId,
          `腳本 "${canonicalScriptPath}" SHA-256 驗真失敗（預期 ${expected}，實際 ${verifiedScriptSha256}），疑似遭外部修改或毀損`,
        );
      }
      // 寫出僅供本次執行之不可變快照（保留原副檔名與目錄以便相對 import 運作，徹底消除 readFile->spawn TOCTOU）
      const ext = extname(canonicalScriptPath) || (isNodeLikeExecutable(spec.executable) ? '.mjs' : '');
      const snapName = `.sl-attested-${process.pid}-${randomBytes(8).toString('hex')}${ext}`;
      const snapCandidate = join(dirname(canonicalScriptPath), snapName);
      try {
        await writeFile(snapCandidate, scriptBytes, { flag: 'wx', mode: 0o400 });
        attestedSnapshotPath = snapCandidate;
      } catch {
        // 若目錄唯讀無法寫入快照，退回原路徑並於執行結束後二次雜湊核驗
        attestedSnapshotPath = undefined;
      }
    }
  }

  const timeoutMs = Math.max(1, Math.floor(spec.timeoutMs));
  const maxOutputBytes = Math.max(
    1,
    Math.floor(spec.maxOutputBytes ?? DEFAULT_BRIDGE_MAX_OUTPUT_BYTES),
  );
  const args = buildBridgeArgs(spec, canonicalScriptPath, attestedSnapshotPath);
  const startedAtMs = performance.now();

  let rawRun: {
    exitCode: number | null;
    stdoutBuf: Buffer;
    stderrText: string;
    timedOut: boolean;
    outputExceeded: boolean;
    spawnError?: Error;
  };
  try {
    rawRun = await new Promise((resolveRun) => {
      let settled = false;
      let timedOut = false;
      let outputExceeded = false;
      let stdoutBytes = 0;
      let stderrBytes = 0;
      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];

      const child = spawn(spec.executable, args, {
        shell: false,
        windowsHide: true,
        detached: process.platform !== 'win32',
        cwd: spec.cwd,
        env: buildMinimalBridgeEnv(options?.env),
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      const finish = (exitCode: number | null, spawnError?: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timeoutTimer);
        resolveRun({
          exitCode,
          stdoutBuf: Buffer.concat(stdoutChunks),
          stderrText: Buffer.concat(stderrChunks).toString('utf8'),
          timedOut,
          outputExceeded,
          spawnError,
        });
      };

      const terminateChildTree = (): void => {
        killProcessTree(child.pid);
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
        // 立即銷毀 stdio 管線，防止繼承管線的孫行程把 child.on('close') 永遠卡死
        try { child.stdout?.destroy(); } catch { /* ignore */ }
        try { child.stderr?.destroy(); } catch { /* ignore */ }
        try { child.stdin?.destroy(); } catch { /* ignore */ }
        finish(null);
      };

      const timeoutTimer = setTimeout(() => {
        if (settled) return;
        timedOut = true;
        terminateChildTree();
      }, timeoutMs);
      timeoutTimer.unref();

      child.stdout.on('data', (chunk: Buffer) => {
        if (settled) return;
        stdoutBytes += chunk.length;
        if (stdoutBytes > maxOutputBytes) {
          outputExceeded = true;
          terminateChildTree();
          return;
        }
        stdoutChunks.push(chunk);
      });

      child.stderr.on('data', (chunk: Buffer) => {
        if (settled || stderrBytes >= MAX_STDERR_CAPTURE_BYTES) return;
        const remain = MAX_STDERR_CAPTURE_BYTES - stderrBytes;
        const slice = chunk.length > remain ? chunk.subarray(0, remain) : chunk;
        stderrBytes += slice.length;
        stderrChunks.push(slice);
      });

      child.on('error', (err) => {
        finish(null, err);
      });

      child.on('close', (code) => {
        finish(code);
      });

      child.stdin.on('error', () => {
        // 子行程提前結束或被中止時可能觸發 EPIPE，交由 close 事件統一處理
      });

      try {
        child.stdin.end(JSON.stringify(stdinPayload), 'utf8');
      } catch {
        // 若寫入時子行程已關閉，交由 close/error 事件處理
      }
    });
  } finally {
    if (attestedSnapshotPath) {
      try {
        await chmod(attestedSnapshotPath, 0o600);
      } catch {
        // ignore chmod errors on Windows
      }
      try {
        await unlink(attestedSnapshotPath);
      } catch {
        // ignore cleanup error
      }
    }
  }

  // 若因目錄唯讀未能使用快照，執行後再核驗一次原檔雜湊防 TOCTOU
  if (!attestedSnapshotPath && canonicalScriptPath && spec.expectedScriptSha256) {
    const postHash = await computeFileSha256(canonicalScriptPath).catch(() => '');
    if (postHash !== spec.expectedScriptSha256.trim().toLowerCase()) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        `腳本 "${canonicalScriptPath}" 在執行期間發生磁碟竄改（TOCTOU），已拒絕採用輸出`,
      );
    }
  }

  const durationMs = Math.max(0, Math.round(performance.now() - startedAtMs));

  if (rawRun.spawnError) {
    return {
      ok: false,
      exitCode: null,
      stderr: `BRIDGE_SPAWN_ERROR: ${rawRun.spawnError.message}`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_SPAWN_ERROR',
    };
  }

  if (rawRun.timedOut) {
    const suffix = rawRun.stderrText.trim() ? ` | ${rawRun.stderrText.trim()}` : '';
    return {
      ok: false,
      exitCode: null,
      stderr: `BRIDGE_TIMEOUT: 外部橋接 "${spec.bridgeId}" 執行超過 ${timeoutMs}ms 已強制終止${suffix}`,
      durationMs,
      verifiedScriptSha256,
      timedOut: true,
      errorCode: 'BRIDGE_TIMEOUT',
    };
  }

  if (rawRun.outputExceeded) {
    return {
      ok: false,
      exitCode: rawRun.exitCode,
      stderr: `BRIDGE_OUTPUT_TOO_LARGE: 外部橋接 "${spec.bridgeId}" stdout 超過上限 ${maxOutputBytes} bytes 已中止`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_OUTPUT_TOO_LARGE',
    };
  }

  if (rawRun.exitCode !== 0) {
    return {
      ok: false,
      exitCode: rawRun.exitCode,
      stderr:
        rawRun.stderrText.trim() ||
        `BRIDGE_NON_ZERO_EXIT: 外部橋接 "${spec.bridgeId}" 以非零退出碼 ${rawRun.exitCode} 結束`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_NON_ZERO_EXIT',
    };
  }

  // 嚴格 UTF-8 驗證（fatal: true），杜絕非 UTF-8 二進位輸出被靜默替換為 U+FFFD 汙染業務 JSON
  let stdoutText: string;
  try {
    stdoutText = new TextDecoder('utf-8', { fatal: true }).decode(rawRun.stdoutBuf);
  } catch (err) {
    return {
      ok: false,
      exitCode: rawRun.exitCode,
      stderr: `BRIDGE_INVALID_JSON: 外部橋接 "${spec.bridgeId}" 輸出包含非法 UTF-8 位元組序列：${
        err instanceof Error ? err.message : String(err)
      }`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_INVALID_JSON',
    };
  }

  const trimmedStdout = stdoutText.trim();
  if (trimmedStdout.length === 0) {
    return {
      ok: false,
      exitCode: rawRun.exitCode,
      stderr: `BRIDGE_INVALID_JSON: 外部橋接 "${spec.bridgeId}" 回傳空白 stdout（預期合法 JSON 輸出）`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_INVALID_JSON',
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(trimmedStdout);
  } catch (err) {
    return {
      ok: false,
      exitCode: rawRun.exitCode,
      stderr: `BRIDGE_INVALID_JSON: 外部橋接 "${spec.bridgeId}" 回傳非合法 JSON：${
        err instanceof Error ? err.message : String(err)
      }`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_INVALID_JSON',
    };
  }

  if (spec.outputDeclassifier) {
    const declassified = declassifyExtractedValue({
      refId: `bridge:${spec.bridgeId}`,
      rawExtraction: parsedJson,
      schema: spec.outputDeclassifier,
      verifiedBy: `bridge-declassifier:${spec.bridgeId}`,
    });
    parsedJson = declassified.extracted;
  }

  return {
    ok: true,
    stdoutJson: parsedJson,
    ...(rawRun.stderrText.trim() ? { stderr: rawRun.stderrText.trim() } : {}),
    exitCode: 0,
    durationMs,
    verifiedScriptSha256,
  };
}
