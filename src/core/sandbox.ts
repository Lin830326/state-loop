import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import {
  chmod,
  mkdir,
  readdir,
  readFile,
  realpath,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, isAbsolute, join, relative, resolve, delimiter } from 'node:path';
import type { LiveSampleStore } from './samples.ts';
import type { RecipeRegistry } from './recipes.ts';
import type {
  CandidateArtifact,
  CommandResult,
  SandboxHandle,
  SnapshotBundle,
  ValidationReport,
} from './types.ts';

/** Error thrown when sandbox read-only integrity is violated. */
export class SandboxIntegrityError extends Error {
  readonly code = 'SANDBOX_READONLY_VIOLATION';
  readonly details: string[];

  constructor(details: string[]) {
    super(`Sandbox read-only integrity verification failed: ${details.join('; ')}`);
    this.name = 'SandboxIntegrityError';
    this.details = details;
  }
}

export interface CreateSandboxOptions {
  baseDir: string;
  runId: string;
  snapshot: SnapshotBundle;
  skillMarkdown: string;
  sampleStore?: LiveSampleStore;
  recipeRegistry?: RecipeRegistry;
  onVerify: () => Promise<ValidationReport>;
}

function sha256(content: Buffer | string): string {
  return createHash('sha256').update(content).digest('hex');
}

function normalizeRelPath(baseDir: string, filePath: string): string {
  return relative(baseDir, filePath).replaceAll('\\', '/');
}

function assertSafeSubpath(baseDir: string, relPath: string, label: string): string {
  const cleaned = relPath.trim();
  if (!cleaned || isAbsolute(cleaned) || /^[a-zA-Z]:/.test(cleaned)) {
    throw new SandboxIntegrityError([`${label} forbids empty or absolute paths: ${relPath}`]);
  }
  const absBase = resolve(baseDir);
  const target = resolve(absBase, cleaned);
  const rel = relative(absBase, target);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    throw new SandboxIntegrityError([`${label} path attempts to escape sandbox boundary: ${relPath}`]);
  }
  return target;
}

async function listFilesRecursive(dir: string): Promise<string[]> {
  if (!existsSync(dir)) return [];
  const entries = await readdir(dir, { withFileTypes: true });
  const results: string[] = [];
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      throw new SandboxIntegrityError([`Symlinks are forbidden inside sandbox directory: ${normalizeRelPath(dir, full)}`]);
    }
    if (entry.isDirectory()) {
      results.push(...(await listFilesRecursive(full)));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  results.sort();
  return results;
}

async function lockFilesReadOnly(dir: string): Promise<Record<string, string>> {
  const manifest: Record<string, string> = {};
  const files = await listFilesRecursive(dir);
  for (const file of files) {
    const buf = await readFile(file);
    manifest[normalizeRelPath(dir, file)] = sha256(buf);
    await chmod(file, 0o444);
  }
  return manifest;
}

async function makeTreeWritable(dir: string): Promise<void> {
  if (!existsSync(dir)) return;
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      await makeTreeWritable(full);
      await chmod(full, 0o777);
    } else {
      await chmod(full, 0o666);
    }
  }
}

const VERIFY_CLI_SCRIPT = `#!/usr/bin/env node
const url = process.env.STATE_LOOP_VERIFY_URL;
const token = process.env.STATE_LOOP_VERIFY_TOKEN;

if (!url || !token) {
  console.error(JSON.stringify({
    ok: false,
    issues: [{
      code: 'VERIFY_ENV_MISSING',
      message: 'Missing STATE_LOOP_VERIFY_URL or STATE_LOOP_VERIFY_TOKEN environment variable',
      severity: 'error',
    }],
  }, null, 2));
  process.exit(1);
}

try {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + token,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ cwd: process.cwd() }),
  });
  const text = await res.text();
  let report;
  try {
    report = JSON.parse(text);
  } catch {
    report = {
      ok: false,
      issues: [{
        code: 'VERIFY_INVALID_RESPONSE',
        message: 'Verification server returned non-JSON response: ' + text,
        severity: 'error',
      }],
    };
  }
  console.log(JSON.stringify(report, null, 2));
  process.exit(report && report.ok ? 0 : 1);
} catch (err) {
  console.error(JSON.stringify({
    ok: false,
    issues: [{
      code: 'VERIFY_IPC_ERROR',
      message: err instanceof Error ? err.message : String(err),
      severity: 'error',
    }],
  }, null, 2));
  process.exit(1);
}
`;

/**
 * Unified controlled sandbox (SandboxRunner).
 * Creates an isolated workspace per run:
 *   - `/input` (read-only snapshot + SHA-256 integrity manifest)
 *   - `/context` (read-only SKILL.md, live samples/, and recipe tools/)
 *   - `/work` (read-write scratch workspace)
 *   - `/output` (read-write submission area)
 *   - `/bin/verify-output` (local loopback verification CLI)
 */
export class SandboxRunner implements SandboxHandle {
  readonly runId: string;
  readonly rootDir: string;
  readonly inputDir: string;
  readonly contextDir: string;
  readonly workDir: string;
  readonly outputDir: string;
  readonly binDir: string;

  private readonly inputManifest: Record<string, string>;
  private readonly contextManifest: Record<string, string>;
  private readonly verifyUrl: string;
  private readonly verifyToken: string;
  private readonly server: Server;
  private readonly onVerify: () => Promise<ValidationReport>;
  private closed = false;

  private constructor(params: {
    runId: string;
    rootDir: string;
    inputDir: string;
    contextDir: string;
    workDir: string;
    outputDir: string;
    binDir: string;
    inputManifest: Record<string, string>;
    contextManifest: Record<string, string>;
    verifyUrl: string;
    verifyToken: string;
    server: Server;
    onVerify: () => Promise<ValidationReport>;
  }) {
    this.runId = params.runId;
    this.rootDir = params.rootDir;
    this.inputDir = params.inputDir;
    this.contextDir = params.contextDir;
    this.workDir = params.workDir;
    this.outputDir = params.outputDir;
    this.binDir = params.binDir;
    this.inputManifest = params.inputManifest;
    this.contextManifest = params.contextManifest;
    this.verifyUrl = params.verifyUrl;
    this.verifyToken = params.verifyToken;
    this.server = params.server;
    this.onVerify = params.onVerify;
  }

  /** Create and initialize a controlled sandbox. */
  static async create(options: CreateSandboxOptions): Promise<SandboxRunner> {
    // Windows temp paths may use 8.3 short names (RUNNER~1); Node's permission model matches paths
    // by string, so the directory handed to scripts must match the canonical realpath allowlist.
    const requestedRoot = resolve(options.baseDir, options.runId);
    await mkdir(requestedRoot, { recursive: true });
    const rootDir = await realpath(requestedRoot);
    const inputDir = join(rootDir, 'input');
    const contextDir = join(rootDir, 'context');
    const workDir = join(rootDir, 'work');
    const outputDir = join(rootDir, 'output');
    const binDir = join(rootDir, 'bin');

    await mkdir(inputDir, { recursive: true });
    await mkdir(contextDir, { recursive: true });
    await mkdir(workDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });
    await mkdir(binDir, { recursive: true });

    // 1. Write read-only /input snapshot
    await writeFile(
      join(inputDir, 'snapshot.json'),
      JSON.stringify(options.snapshot, null, 2),
      'utf8',
    );
    for (const extra of options.snapshot.extraFiles ?? []) {
      const dest = assertSafeSubpath(inputDir, extra.path, 'snapshot.extraFiles');
      await mkdir(dirname(dest), { recursive: true });
      await writeFile(dest, extra.content, 'utf8');
    }
    const inputManifest = await lockFilesReadOnly(inputDir);

    // 2. Write read-only /context constitution, live samples, and tools
    await writeFile(join(contextDir, 'SKILL.md'), options.skillMarkdown, 'utf8');
    if (options.snapshot.hostNotes) {
      await writeFile(join(contextDir, 'host_notes.md'), options.snapshot.hostNotes, 'utf8');
    }
    if (options.sampleStore) {
      await options.sampleStore.projectToContext(
        options.snapshot.domain,
        options.snapshot.tenantId,
        join(contextDir, 'samples'),
      );
    }
    if (options.recipeRegistry) {
      await options.recipeRegistry.projectToolsToContext(
        options.snapshot.domain,
        options.snapshot.tenantId,
        join(contextDir, 'tools'),
      );
    }
    const contextManifest = await lockFilesReadOnly(contextDir);

    // 3. Write bin/verify-output (supports Windows .cmd and POSIX shell)
    await writeFile(join(binDir, 'verify-output.mjs'), VERIFY_CLI_SCRIPT, 'utf8');
    await writeFile(
      join(binDir, 'verify-output.cmd'),
      '@echo off\r\nnode "%~dp0verify-output.mjs" %*\r\n',
      'utf8',
    );
    await writeFile(
      join(binDir, 'verify-output'),
      '#!/usr/bin/env sh\nexec node "$(dirname "$0")/verify-output.mjs" "$@"\n',
      'utf8',
    );
    if (process.platform !== 'win32') {
      await chmod(join(binDir, 'verify-output'), 0o755);
      await chmod(join(binDir, 'verify-output.mjs'), 0o755);
    }

    // 4. Start loopback-only closed-loop verification HTTP IPC
    const verifyToken = randomBytes(24).toString('hex');
    const server = createServer((req, res) => {
      if (req.method !== 'POST' || req.url !== '/verify') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'not_found' }));
        return;
      }
      if (req.headers.authorization !== `Bearer ${verifyToken}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
        return;
      }
      // Drain request body to avoid hanging sockets
      req.resume();
      req.on('end', () => {
        void options
          .onVerify()
          .then((report) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(report));
          })
          .catch((err) => {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                ok: false,
                issues: [
                  {
                    code: 'VERIFY_INTERNAL_ERROR',
                    message: err instanceof Error ? err.message : String(err),
                    severity: 'error',
                  },
                ],
              }),
            );
          });
      });
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', rejectListen);
        server.unref();
        resolveListen();
      });
    });

    const address = server.address() as AddressInfo;
    const verifyUrl = `http://127.0.0.1:${address.port}/verify`;

    return new SandboxRunner({
      runId: options.runId,
      rootDir,
      inputDir,
      contextDir,
      workDir,
      outputDir,
      binDir,
      inputManifest,
      contextManifest,
      verifyUrl,
      verifyToken,
      server,
      onVerify: options.onVerify,
    });
  }

  /** Trigger one closed-loop verification pass. */
  async verifyOutput(): Promise<ValidationReport> {
    return this.onVerify();
  }

  /** Verify that `/input` and `/context` files were not modified, deleted, or added. */
  async assertReadOnlyIntegrity(): Promise<void> {
    const violations: string[] = [];

    const verifyDir = async (
      label: string,
      dir: string,
      expectedManifest: Record<string, string>,
    ): Promise<void> => {
      const actualFiles = await listFilesRecursive(dir);
      const actualMap = new Map<string, string>();
      for (const file of actualFiles) {
        const rel = normalizeRelPath(dir, file);
        const hash = sha256(await readFile(file));
        actualMap.set(rel, hash);
      }

      for (const [rel, expectedHash] of Object.entries(expectedManifest)) {
        const actualHash = actualMap.get(rel);
        if (!actualHash) {
          violations.push(`${label}/${rel} was deleted`);
        } else if (actualHash !== expectedHash) {
          violations.push(`${label}/${rel} was tampered with`);
        }
      }

      for (const rel of actualMap.keys()) {
        if (!(rel in expectedManifest)) {
          violations.push(`${label}/${rel} contains unauthorized added file`);
        }
      }
    };

    await verifyDir('input', this.inputDir, this.inputManifest);
    await verifyDir('context', this.contextDir, this.contextManifest);

    if (violations.length > 0) {
      throw new SandboxIntegrityError(violations);
    }
  }

  /** Collect all files under `/output` and any replayable script. */
  async collectOutput(
    primaryFile: string,
    explicitScriptRelPath?: string,
  ): Promise<CandidateArtifact> {
    const files: Record<string, string> = {};
    const outFiles = await listFilesRecursive(this.outputDir);
    for (const file of outFiles) {
      const rel = normalizeRelPath(this.outputDir, file);
      files[rel] = await readFile(file, 'utf8');
    }

    // Detect replayable script (prefer explicit path, then output/generate.mjs, work/generate.mjs, work/recipe_replay.mjs)
    let scriptPath: string | undefined;
    let scriptContent: string | undefined;
    const candidates: Array<{ abs: string; label: string }> = [];
    if (explicitScriptRelPath) {
      candidates.push({
        abs: assertSafeSubpath(this.rootDir, explicitScriptRelPath, 'explicitScriptRelPath'),
        label: explicitScriptRelPath,
      });
    }
    candidates.push(
      { abs: join(this.outputDir, 'generate.mjs'), label: 'output/generate.mjs' },
      { abs: join(this.workDir, 'generate.mjs'), label: 'work/generate.mjs' },
      { abs: join(this.workDir, 'recipe_replay.mjs'), label: 'work/recipe_replay.mjs' },
    );

    for (const cand of candidates) {
      if (existsSync(cand.abs)) {
        const info = await stat(cand.abs);
        if (info.isFile()) {
          scriptPath = cand.label;
          scriptContent = await readFile(cand.abs, 'utf8');
          break;
        }
      }
    }

    const hashBuilder = createHash('sha256');
    for (const key of Object.keys(files).sort()) {
      hashBuilder.update(key).update('\0').update(files[key]).update('\0');
    }

    return {
      files,
      primaryFile,
      scriptPath,
      scriptContent,
      contentHash: hashBuilder.digest('hex'),
    };
  }

  /** Build a minimal controlled environment for child processes. */
  private buildCommandEnv(): Record<string, string> {
    const env: Record<string, string> = {};
    const passKeys = [
      'SystemRoot',
      'SYSTEMROOT',
      'ComSpec',
      'COMSPEC',
      'WINDIR',
      'PATHEXT',
      'TEMP',
      'TMP',
      'HOME',
      'USERPROFILE',
    ];
    for (const key of passKeys) {
      const val = process.env[key];
      if (val) env[key] = val;
    }
    const existingPath = process.env.PATH ?? process.env.Path ?? '';
    const combinedPath = `${this.binDir}${delimiter}${dirname(process.execPath)}${
      existingPath ? delimiter + existingPath : ''
    }`;
    env.PATH = combinedPath;
    if (process.platform === 'win32') {
      env.Path = combinedPath;
    }

    env.STATE_LOOP_RUN_ID = this.runId;
    env.STATE_LOOP_ROOT_DIR = this.rootDir;
    env.STATE_LOOP_INPUT_DIR = this.inputDir;
    env.STATE_LOOP_CONTEXT_DIR = this.contextDir;
    env.STATE_LOOP_WORK_DIR = this.workDir;
    env.STATE_LOOP_OUTPUT_DIR = this.outputDir;
    env.STATE_LOOP_VERIFY_URL = this.verifyUrl;
    env.STATE_LOOP_VERIFY_TOKEN = this.verifyToken;
    return env;
  }

  /** Execute an external command or `verify-output` under the sandbox `/work` directory. */
  async runCommand(
    command: string,
    args: string[] = [],
    options?: { timeoutMs?: number; cwd?: string },
  ): Promise<CommandResult> {
    const cwd = options?.cwd ?? this.workDir;
    const timeout = options?.timeoutMs ?? 15_000;
    const env = this.buildCommandEnv();

    let resolvedCommand = command;
    let resolvedArgs = args;
    let useShell = false;

    if (command === 'verify-output') {
      resolvedCommand = process.execPath;
      resolvedArgs = [join(this.binDir, 'verify-output.mjs'), ...args];
    } else if (process.platform === 'win32' && command.toLowerCase().endsWith('.cmd')) {
      useShell = true;
    }

    return new Promise<CommandResult>((resolvePromise, rejectPromise) => {
      execFile(
        resolvedCommand,
        resolvedArgs,
        {
          cwd,
          env,
          timeout,
          shell: useShell,
          maxBuffer: 4 * 1024 * 1024,
        },
        (error, stdout, stderr) => {
          if (error && typeof (error as NodeJS.ErrnoException).code === 'string') {
            // Reject only on OS-level spawn errors such as ENOENT; non-zero exit codes resolve normally.
            const errCode = (error as NodeJS.ErrnoException).code;
            if (errCode === 'ENOENT') {
              rejectPromise(error);
              return;
            }
          }
          const exitCode =
            error && typeof (error as { code?: unknown }).code === 'number'
              ? (error as { code: number }).code
              : error
                ? 1
                : 0;
          resolvePromise({ exitCode, stdout, stderr });
        },
      );
    });
  }

  /** Write script to `/work` and run under Node 24 `--permission` filesystem boundary isolation. */
  async runNodeScript(
    scriptContent: string,
    filename = 'generate.mjs',
    timeoutMs = 15_000,
  ): Promise<CommandResult> {
    const scriptPath = assertSafeSubpath(this.workDir, filename, 'runNodeScript.filename');
    await mkdir(dirname(scriptPath), { recursive: true });
    await writeFile(scriptPath, scriptContent, 'utf8');
    const [realInput, realContext, realWork, realOutput] = await Promise.all([
      realpath(this.inputDir).catch(() => this.inputDir),
      realpath(this.contextDir).catch(() => this.contextDir),
      realpath(this.workDir).catch(() => this.workDir),
      realpath(this.outputDir).catch(() => this.outputDir),
    ]);
    return this.runCommand(
      process.execPath,
      [
        '--permission',
        `--allow-fs-read=${realInput}`,
        `--allow-fs-read=${realContext}`,
        `--allow-fs-read=${realWork}`,
        `--allow-fs-read=${realOutput}`,
        `--allow-fs-write=${realWork}`,
        `--allow-fs-write=${realOutput}`,
        scriptPath,
      ],
      { timeoutMs },
    );
  }

  /** Shut down the local loopback verification server. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await new Promise<void>((resolveClose) => {
      this.server.close(() => resolveClose());
    });
  }

  /** Shut down the server and remove the sandbox directory (restores write permissions on Windows first). */
  async cleanup(): Promise<void> {
    await this.close();
    if (!existsSync(this.rootDir)) return;
    await makeTreeWritable(this.rootDir);
    await rm(this.rootDir, { recursive: true, force: true });
  }
}
