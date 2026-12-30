import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { assertAlangVersion } from './alang-pack.ts';

export type BusPerformative =
  | 'PROPOSE'
  | 'ASK_RESIDUAL'
  | 'REFUTE_FARKAS'
  | 'ACCEPT_WITNESS'
  | 'COMMIT_RECEIPT';

/** Structured error thrown when the federated bus detects protocol violation, spoofing, stale fencing, or invalid payload. */
export class AlangBusError extends Error {
  readonly code: string;
  readonly rawBody: unknown;

  constructor(code: string, message: string, rawBody?: unknown) {
    super(`${code}: ${message}`);
    this.name = 'AlangBusError';
    this.code = code;
    this.rawBody = rawBody;
  }
}

export interface AlangBusBridgeOptions {
  /** Serverless local atomic-lock bus store directory (default: .alang-cas). */
  storeDir?: string;
  /** Optional remote `alang serve` HTTP URL; switches to remote daemon mode when set. */
  serverUrl?: string;
  /** Custom alang executable name or path. */
  alangBinary?: string;
}

export interface BusOpenSessionOptions {
  specPath: string;
  protocolName: string;
  requireSigned?: boolean;
  rolePubKeys?: Record<string, string>;
}

export interface BusSendStepOptions {
  sessionId: string;
  role: string;
  performative?: BusPerformative;
  branch?: string;
  stepId?: string;
  payload?: unknown;
  residual?: unknown;
  farkasProof?: unknown;
  ruleInputs?: Record<string, unknown>;
  /** 128-hex (64-byte) Ed25519 private key; when provided, automatically wraps and signs a 128-byte AL2A binary envelope. */
  privKeyHex?: string;
  fencingToken?: number;
  protocolHash?: string;
  kind?: number;
}

async function execAlang(
  alangBin: string,
  args: string[],
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  await assertAlangVersion(alangBin);
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(alangBin, args, { maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (error && (error as NodeJS.ErrnoException).code === 'ENOENT') {
        rejectPromise(error);
        return;
      }
      const exitCode =
        error && typeof (error as { code?: unknown }).code === 'number'
          ? (error as { code: number }).code
          : error
            ? 1
            : 0;
      resolvePromise({ exitCode, stdout, stderr });
    });
  });
}

async function writeKeyFile(dir: string, privKeyHex: string): Promise<string> {
  const keyFilePath = join(dir, 'role.key.json');
  await writeFile(keyFilePath, JSON.stringify({ priv_key: privKeyHex }), {
    encoding: 'utf8',
    mode: 0o600,
  });
  return keyFilePath;
}

function parseOrThrowBusResult<T = Record<string, unknown>>(
  res: { exitCode: number; stdout: string; stderr: string },
  fallbackOp: string,
): T {
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(res.stdout) as Record<string, unknown>;
  } catch {
    if (res.exitCode !== 0) {
      throw new AlangBusError(
        'E_BUS_EXEC_FAILED',
        res.stderr || res.stdout || `${fallbackOp} execution failed`,
      );
    }
    return { ok: true, raw: res.stdout } as unknown as T;
  }

  if (res.exitCode !== 0 || parsed.ok === false) {
    const errCode =
      (typeof parsed.error_code === 'string' && parsed.error_code) ||
      (typeof parsed.code === 'string' && parsed.code) ||
      (typeof parsed.error === 'string' && parsed.error) ||
      'E_BUS_STEP_REJECTED';
    const message =
      (typeof parsed.message === 'string' && parsed.message) ||
      (typeof parsed.error === 'string' && parsed.error) ||
      res.stderr ||
      `${fallbackOp} rejected by bus`;
    throw new AlangBusError(errCode, message, parsed);
  }

  return parsed as unknown as T;
}

/**
 * Zero-trust cross-system MPST + 128-byte AL2A federated bus bridge (AlangBusBridge):
 *   - Defaults to A-Lang Ω v2.2.0 serverless local atomic-lock bus (`--store <storeDir>`, zero daemon processes)
 *   - Seamlessly switches to remote `alang serve` HTTP/AL2A daemon when `serverUrl` is configured
 *   - Supports role public-key pinning, 128-byte AL2A Ed25519 signed envelopes, 0-Token symbolic residual solving, and RFC-6962 Merkle audit transcripts
 */
export class AlangBusBridge {
  readonly storeDir?: string;
  readonly serverUrl?: string;
  private readonly alangBinary: string;

  constructor(options?: AlangBusBridgeOptions) {
    this.serverUrl = options?.serverUrl?.replace(/\/+$/, '');
    this.storeDir = this.serverUrl ? undefined : resolve(options?.storeDir ?? '.alang-cas');
    this.alangBinary = options?.alangBinary ?? 'alang';
  }

  private transportFlags(): string[] {
    if (this.serverUrl) {
      return ['--server', this.serverUrl];
    }
    return ['--store', this.storeDir ?? '.alang-cas'];
  }

  /** Call `alang a2a keygen` to generate a 64-hex public key and 128-hex Ed25519 private key. */
  async keygen(): Promise<{ pub_key: string; priv_key: string }> {
    const res = await execAlang(this.alangBinary, ['a2a', 'keygen']);
    return parseOrThrowBusResult<{ pub_key: string; priv_key: string }>(res, 'a2a keygen');
  }

  /** Open a new zero-trust MPST cross-kernel negotiation session. */
  async openSession(options: BusOpenSessionOptions): Promise<{
    ok: boolean;
    session_id: string;
    protocol: string;
    protocol_hash: string;
    roles?: string[];
    [key: string]: unknown;
  }> {
    const args = [
      'bus',
      'open',
      ...this.transportFlags(),
      '--file',
      resolve(options.specPath),
      '--protocol',
      options.protocolName,
    ];
    if (options.requireSigned ?? true) {
      args.push('--require-signed');
    }
    if (options.rolePubKeys) {
      for (const [role, pubHex] of Object.entries(options.rolePubKeys)) {
        args.push('--role-key', `${role}=${pubHex}`);
      }
    }
    const res = await execAlang(this.alangBinary, args);
    return parseOrThrowBusResult(res, 'bus open');
  }

  /**
   * Join a session and pin a unique 32-byte Ed25519 public key (prevents spoofing and squatting).
   * Signed sessions require Proof of Possession (PoP): pass privKeyHex (passed to alang via a 0600 temp file, never on argv).
   */
  async joinSession(options: {
    sessionId: string;
    role: string;
    pubKeyHex?: string;
    privKeyHex?: string;
  }): Promise<Record<string, unknown>> {
    if (!options.pubKeyHex && !options.privKeyHex) {
      throw new AlangBusError('E_JOIN_KEY_REQUIRED', 'joinSession requires privKeyHex or pubKeyHex');
    }
    const args = [
      'bus',
      'join',
      ...this.transportFlags(),
      '--session',
      options.sessionId,
      '--role',
      options.role,
    ];
    if (options.pubKeyHex) args.push('--pub', options.pubKeyHex);
    const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-bus-join-'));
    try {
      if (options.privKeyHex) {
        args.push('--key-file', await writeKeyFile(tmpDir, options.privKeyHex));
      }
      const res = await execAlang(this.alangBinary, args);
      return parseOrThrowBusResult(res, 'bus join');
    } catch (err) {
      if (err instanceof AlangBusError && err.code === 'E_JOIN_POP_REQUIRED' && !options.privKeyHex) {
        throw new AlangBusError(
          err.code,
          `This session requires Proof of Possession; join role "${options.role}" with joinSession({ sessionId, role, privKeyHex })`,
          err.rawBody,
        );
      }
      throw err;
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }

  /** Advance an MPST session step (wraps in a 128-byte AL2A Ed25519 signed envelope when privKeyHex is provided). */
  async sendStep(options: BusSendStepOptions): Promise<Record<string, unknown>> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-bus-send-'));
    try {
      const args = [
        'bus',
        'send',
        ...this.transportFlags(),
        '--session',
        options.sessionId,
        '--role',
        options.role,
      ];
      if (options.performative) args.push('--performative', options.performative);
      if (options.branch) args.push('--branch', options.branch);
      if (options.stepId) args.push('--step-id', options.stepId);

      const attachJsonAtFile = async (flag: string, name: string, value: unknown): Promise<void> => {
        if (value === undefined) return;
        const fPath = join(tmpDir, `${name}.json`);
        await writeFile(fPath, JSON.stringify(value), 'utf8');
        args.push(flag, `@${fPath}`);
      };

      await attachJsonAtFile('--payload', 'payload', options.payload);
      await attachJsonAtFile('--residual', 'residual', options.residual);
      await attachJsonAtFile('--farkas', 'farkas', options.farkasProof);
      await attachJsonAtFile('--rule-inputs', 'rule_inputs', options.ruleInputs);

      if (options.privKeyHex) {
        args.push('--key-file', await writeKeyFile(tmpDir, options.privKeyHex));
      }
      if (typeof options.fencingToken === 'number') {
        args.push('--fencing', String(options.fencingToken));
      }
      if (options.protocolHash) args.push('--proto-hash', options.protocolHash);
      if (typeof options.kind === 'number') args.push('--kind', String(options.kind));

      const res = await execAlang(this.alangBinary, args);
      return parseOrThrowBusResult(res, 'bus send');
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }

  /** Poll a role's immutable inbox (supports long-polling wakeup and crash-recovery resume). */
  async pollInbox(options: {
    sessionId: string;
    role?: string;
    sinceSeq?: number;
    waitMs?: number;
  }): Promise<{
    ok: boolean;
    session_id?: string;
    messages?: Array<Record<string, unknown>>;
    [key: string]: unknown;
  }> {
    const args = ['bus', 'inbox', ...this.transportFlags(), '--session', options.sessionId];
    if (options.role) args.push('--role', options.role);
    if (typeof options.sinceSeq === 'number') args.push('--since', String(options.sinceSeq));
    if (typeof options.waitMs === 'number') args.push('--wait-ms', String(options.waitMs));

    const res = await execAlang(this.alangBinary, args);
    return parseOrThrowBusResult(res, 'bus inbox');
  }

  /** Fetch the full session transcript and RFC-6962 `transcript_merkle_root` audit proof. */
  async getTranscript(sessionId: string): Promise<{
    ok: boolean;
    session_id?: string;
    transcript_merkle_root: string;
    entries?: Array<Record<string, unknown>>;
    [key: string]: unknown;
  }> {
    const args = ['bus', 'transcript', ...this.transportFlags(), '--session', sessionId];
    const res = await execAlang(this.alangBinary, args);
    return parseOrThrowBusResult(res, 'bus transcript');
  }

  /** Symbolic residual partial evaluation (0 LLM tokens): bind known parameters and emit an exchangeable algebraic residual packet. */
  async partialEval(options: {
    specPath: string;
    unit?: string;
    known: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-a2a-pe-'));
    try {
      const knownPath = join(tmpDir, 'known.json');
      await writeFile(knownPath, JSON.stringify(options.known), 'utf8');
      const args = ['a2a', 'partial-eval', resolve(options.specPath), '--known', knownPath];
      if (options.unit) args.push('--unit', options.unit);
      const res = await execAlang(this.alangBinary, args);
      return parseOrThrowBusResult(res, 'a2a partial-eval');
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }

  /** Peer 0-LLM-Token Z3 Pareto-optimal solver (neither party reveals private reservation bounds). */
  async solveResidual(options: {
    peerSpecPath: string;
    unit?: string;
    residual: unknown;
    objective?: Record<string, 'min' | 'max'>;
  }): Promise<{
    ok: boolean;
    status?: string;
    solution?: Record<string, unknown>;
    [key: string]: unknown;
  }> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-a2a-solve-'));
    try {
      const resPath = join(tmpDir, 'residual.json');
      await writeFile(resPath, JSON.stringify(options.residual), 'utf8');
      const args = [
        'a2a',
        'solve',
        '--peer',
        resolve(options.peerSpecPath),
        '--residual',
        resPath,
      ];
      if (options.unit) args.push('--unit', options.unit);
      if (options.objective) {
        const objPath = join(tmpDir, 'objective.json');
        await writeFile(objPath, JSON.stringify(options.objective), 'utf8');
        args.push('--objective', objPath);
      }
      const res = await execAlang(this.alangBinary, args);
      return parseOrThrowBusResult(res, 'a2a solve');
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
}
