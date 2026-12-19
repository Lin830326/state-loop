import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile, realpath, stat } from 'node:fs/promises';
import { resolve } from 'node:path';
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

function buildBridgeArgs(spec: AttestedExternalBridgeSpec, canonicalScriptPath?: string): string[] {
  const effectiveScriptPath = canonicalScriptPath ?? spec.scriptPath;
  if (!effectiveScriptPath) return [...spec.fixedArgs];

  const origNormalized = spec.scriptPath ? normalizeExecPath(spec.scriptPath) : '';
  const canonicalNormalized = normalizeExecPath(effectiveScriptPath);
  let replaced = false;
  const args = spec.fixedArgs.map((arg) => {
    if (
      (spec.scriptPath && arg === spec.scriptPath) ||
      (origNormalized && normalizeExecPath(arg) === origNormalized) ||
      normalizeExecPath(arg) === canonicalNormalized
    ) {
      replaced = true;
      return effectiveScriptPath;
    }
    return arg;
  });
  if (!replaced) {
    args.push(effectiveScriptPath);
  }
  return args;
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

  const verifiedScriptSha256 = await verifyBridgeScriptAttestation(
    spec.bridgeId,
    canonicalScriptPath ?? spec.scriptPath,
    spec.expectedScriptSha256,
  );

  const timeoutMs = Math.max(1, Math.floor(spec.timeoutMs));
  const maxOutputBytes = Math.max(
    1,
    Math.floor(spec.maxOutputBytes ?? DEFAULT_BRIDGE_MAX_OUTPUT_BYTES),
  );
  const args = buildBridgeArgs(spec, canonicalScriptPath);
  const startedAtMs = performance.now();

  const rawRun = await new Promise<{
    exitCode: number | null;
    stdoutText: string;
    stderrText: string;
    timedOut: boolean;
    outputExceeded: boolean;
    spawnError?: Error;
  }>((resolveRun) => {
    let settled = false;
    let timedOut = false;
    let outputExceeded = false;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let killEscalationTimer: NodeJS.Timeout | undefined;

    const child = spawn(spec.executable, args, {
      shell: false,
      windowsHide: true,
      cwd: spec.cwd,
      env: buildMinimalBridgeEnv(options?.env),
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const terminateChild = (): void => {
      try {
        child.kill('SIGTERM');
      } catch {
        // 忽略行程已結束之錯誤
      }
      killEscalationTimer = setTimeout(() => {
        try {
          if (child.exitCode === null && !child.killed) {
            child.kill('SIGKILL');
          } else if (child.exitCode === null) {
            child.kill('SIGKILL');
          }
        } catch {
          // 忽略行程已結束之錯誤
        }
      }, 120);
      killEscalationTimer.unref();
    };

    const timeoutTimer = setTimeout(() => {
      if (settled) return;
      timedOut = true;
      terminateChild();
    }, timeoutMs);
    timeoutTimer.unref();

    const finish = (exitCode: number | null, spawnError?: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (killEscalationTimer) clearTimeout(killEscalationTimer);
      resolveRun({
        exitCode,
        stdoutText: Buffer.concat(stdoutChunks).toString('utf8'),
        stderrText: Buffer.concat(stderrChunks).toString('utf8'),
        timedOut,
        outputExceeded,
        spawnError,
      });
    };

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > maxOutputBytes) {
        outputExceeded = true;
        terminateChild();
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBytes >= MAX_STDERR_CAPTURE_BYTES) return;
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

  const trimmedStdout = rawRun.stdoutText.trim();
  let parsedJson: unknown;
  if (trimmedStdout.length > 0) {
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
