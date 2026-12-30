import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmod, readFile, realpath, stat, unlink, writeFile } from 'node:fs/promises';
import { dirname, extname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { DeclassifierSchema } from './aesa-types.ts';
import { declassifyExtractedValue } from './dual-llm.ts';

// ============================================================================
// Tier-2 Hash-Attested External Deterministic CLI Bridge
// Zero shell injection (shell: false + stdin JSON), pre-exec SHA-256 attestation,
// forced process-tree termination on timeout, output size cap, and optional CaMeL declassifier.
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
  /** Allowed executable (controlled by host allowlist; never uses shell: true). */
  executable: string;
  /** Optional script path and expected SHA-256; verified before every execution against tampering. */
  scriptPath?: string;
  expectedScriptSha256?: string;
  /** Fixed flag arguments; dynamic inputs are always passed via stdin JSON to prevent injection. */
  fixedArgs: string[];
  capabilityMode: 'read_only_inspector' | 'outbox_effect';
  timeoutMs: number;
  maxOutputBytes?: number;
  /** Optional child process working directory. */
  cwd?: string;
  /** Optional CaMeL declassifier schema enforced on returned scalar output. */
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

/** Compute lowercase 64-hex SHA-256 of a file for pre-execution tamper attestation. */
export async function computeFileSha256(filePath: string): Promise<string> {
  const bytes = await readFile(filePath);
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Pre-execution script hash attestation:
 * If `expectedScriptSha256` is specified, any 1-bit change or unreadable file throws `BRIDGE_DIGEST_MISMATCH`.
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
      'expectedScriptSha256 was specified without scriptPath; execution denied',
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
      `Unable to read script "${scriptPath}" for attestation: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (expectedScriptSha256) {
    const expected = expectedScriptSha256.trim().toLowerCase();
    if (actualSha256 !== expected) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        bridgeId,
        `Script "${scriptPath}" SHA-256 attestation failed (expected ${expected}, got ${actualSha256}); possible tampering or corruption`,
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
      // Forbid positional script paths before the attested script (prevents fixedArgs[0] substitution).
      throw new ExternalBridgeError(
        'BRIDGE_EXECUTABLE_DENIED',
        spec.bridgeId,
        `Non-flag positional argument "${arg}" before the attested script is forbidden (place extra arguments after scriptPath or pass via stdinPayload)`,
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
 * Invoke a hash-attested external deterministic CLI subprocess:
 *   1. Enforces host executable allowlist when `options.allowedExecutables` or `requireAllowedExecutables` is set (fail-closed)
 *   2. Resolves realpath (blocks symlink escape) and verifies `scriptPath` SHA-256 before execution (`BRIDGE_DIGEST_MISMATCH`)
 *   3. Forces `shell: false`, `windowsHide: true`, minimal env allowlist, and stdin JSON payload delivery
 *   4. Kills the process tree immediately on timeout or `maxOutputBytes` overflow
 *   5. Runs optional `outputDeclassifier` through the CaMeL deterministic gate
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
      'Host did not configure an external bridge executable allowlist (fail-closed)',
    );
  }
  if (
    options?.allowedExecutables !== undefined &&
    !isExecutableAllowed(spec.executable, options.allowedExecutables)
  ) {
    throw new ExternalBridgeError(
      'BRIDGE_EXECUTABLE_DENIED',
      spec.bridgeId,
      `Executable "${spec.executable}" is not in the host allowlist`,
    );
  }

  if (options?.requireScriptPinning && (!spec.scriptPath || !spec.expectedScriptSha256)) {
    throw new ExternalBridgeError(
      'BRIDGE_DIGEST_MISMATCH',
      spec.bridgeId,
      'This call requires both scriptPath and expectedScriptSha256 for hash-pinned attestation',
    );
  }

  let canonicalScriptPath: string | undefined;
  if (spec.scriptPath) {
    try {
      canonicalScriptPath = await realpath(resolve(spec.scriptPath));
      const info = await stat(canonicalScriptPath);
      if (!info.isFile()) {
        throw new Error('Target is not a regular file');
      }
    } catch (err) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        `Unable to resolve script "${spec.scriptPath}" for attestation: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // TOCTOU defense: after verifying bytes, write an immutable read-only snapshot in the same directory
  // for child execution so disk swaps before spawn cannot tamper with executed code, then clean up.
  let verifiedScriptSha256: string | undefined;
  let attestedSnapshotPath: string | undefined;
  if (canonicalScriptPath || spec.expectedScriptSha256) {
    if (!canonicalScriptPath) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        'expectedScriptSha256 was specified without scriptPath; execution denied',
      );
    }
    let scriptBytes: Buffer;
    try {
      scriptBytes = await readFile(canonicalScriptPath);
    } catch (err) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        `Unable to read script "${canonicalScriptPath}" for attestation: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    verifiedScriptSha256 = createHash('sha256').update(scriptBytes).digest('hex');
    if (spec.expectedScriptSha256) {
      const expected = spec.expectedScriptSha256.trim().toLowerCase();
      if (verifiedScriptSha256 !== expected) {
        throw new ExternalBridgeError(
          'BRIDGE_DIGEST_MISMATCH',
          spec.bridgeId,
          `Script "${canonicalScriptPath}" SHA-256 attestation failed (expected ${expected}, got ${verifiedScriptSha256}); possible tampering or corruption`,
        );
      }
      // Write a single-use immutable snapshot (keeping extension & directory for relative imports, eliminating readFile->spawn TOCTOU).
      const ext = extname(canonicalScriptPath) || (isNodeLikeExecutable(spec.executable) ? '.mjs' : '');
      const snapName = `.sl-attested-${process.pid}-${randomBytes(8).toString('hex')}${ext}`;
      const snapCandidate = join(dirname(canonicalScriptPath), snapName);
      try {
        await writeFile(snapCandidate, scriptBytes, { flag: 'wx', mode: 0o400 });
        attestedSnapshotPath = snapCandidate;
      } catch {
        // If directory is read-only, fall back to original path and re-verify hash after execution.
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
        // Destroy stdio pipes immediately so grandchild processes holding inherited FDs cannot stall 'close'.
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
        // EPIPE may occur if child exits early; handled uniformly by the close event.
      });

      try {
        child.stdin.end(JSON.stringify(stdinPayload), 'utf8');
      } catch {
        // If child already closed during write, let close/error events handle it.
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

  // If snapshot could not be written (read-only dir), re-verify original file hash after execution against TOCTOU.
  if (!attestedSnapshotPath && canonicalScriptPath && spec.expectedScriptSha256) {
    const postHash = await computeFileSha256(canonicalScriptPath).catch(() => '');
    if (postHash !== spec.expectedScriptSha256.trim().toLowerCase()) {
      throw new ExternalBridgeError(
        'BRIDGE_DIGEST_MISMATCH',
        spec.bridgeId,
        `Script "${canonicalScriptPath}" was modified on disk during execution (TOCTOU); output rejected`,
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
      stderr: `BRIDGE_TIMEOUT: External bridge "${spec.bridgeId}" exceeded ${timeoutMs}ms and was terminated${suffix}`,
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
      stderr: `BRIDGE_OUTPUT_TOO_LARGE: External bridge "${spec.bridgeId}" stdout exceeded limit ${maxOutputBytes} bytes and was aborted`,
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
        `BRIDGE_NON_ZERO_EXIT: External bridge "${spec.bridgeId}" exited with non-zero code ${rawRun.exitCode}`,
      durationMs,
      verifiedScriptSha256,
      errorCode: 'BRIDGE_NON_ZERO_EXIT',
    };
  }

  // Strict UTF-8 decoding (fatal: true) prevents invalid binary output from silently turning into U+FFFD in JSON.
  let stdoutText: string;
  try {
    stdoutText = new TextDecoder('utf-8', { fatal: true }).decode(rawRun.stdoutBuf);
  } catch (err) {
    return {
      ok: false,
      exitCode: rawRun.exitCode,
      stderr: `BRIDGE_INVALID_JSON: External bridge "${spec.bridgeId}" emitted invalid UTF-8 bytes: ${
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
      stderr: `BRIDGE_INVALID_JSON: External bridge "${spec.bridgeId}" returned empty stdout (expected valid JSON)`,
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
      stderr: `BRIDGE_INVALID_JSON: External bridge "${spec.bridgeId}" returned invalid JSON: ${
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
