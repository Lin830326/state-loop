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

/** 跨核心聯邦匯流排發生協定違規、冒充、過期圍欄或載荷非法時拋出的結構化錯誤 */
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
  /** 免 Server 本地原子鎖匯流排儲存目錄（預設 .alang-cas） */
  storeDir?: string;
  /** 若提供遠端 alang serve HTTP 位址，自動切換為遠端 Daemon 模式 */
  serverUrl?: string;
  /** 自訂 alang 執行檔名稱或路徑 */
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
  /** 128-hex (64-byte) Ed25519 私鑰；提供時自動封裝並簽署 128-byte AL2A 二進位信封 */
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
        res.stderr || res.stdout || `${fallbackOp} 執行失敗`,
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
      `${fallbackOp} 被匯流排拒絕`;
    throw new AlangBusError(errCode, message, parsed);
  }

  return parsed as unknown as T;
}

/**
 * 跨系統零信任 MPST + 128-byte AL2A 聯邦匯流排橋接器（AlangBusBridge）：
 *   - 預設走 A-Lang Ω v2.2.0 免 Server 本地原子鎖匯流排（`--store <storeDir>`，零背景常駐進程）
 *   - 設定 `serverUrl` 時無縫切換至遠端 `alang serve` HTTP/AL2A Daemon
 *   - 完整支援角色公鑰釘選、128-byte AL2A Ed25519 簽章信封、符號殘差 0-Token 求解與 RFC-6962 Merkle 對話稽核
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

  /** 呼叫 `alang a2a keygen` 產生 64-hex 公鑰與 128-hex Ed25519 私鑰 */
  async keygen(): Promise<{ pub_key: string; priv_key: string }> {
    const res = await execAlang(this.alangBinary, ['a2a', 'keygen']);
    return parseOrThrowBusResult<{ pub_key: string; priv_key: string }>(res, 'a2a keygen');
  }

  /** 開啟全新的零信任 MPST 跨核心協商會話 */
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
   * 角色加入會話並釘選唯一 32-byte Ed25519 公鑰（防冒充與搶註）。
   * 強制簽章的會話須證明持有私鑰（PoP）：傳入 privKeyHex，私鑰只經 0600 暫存檔交給 alang，不出現在命令列。
   */
  async joinSession(options: {
    sessionId: string;
    role: string;
    pubKeyHex?: string;
    privKeyHex?: string;
  }): Promise<Record<string, unknown>> {
    if (!options.pubKeyHex && !options.privKeyHex) {
      throw new AlangBusError('E_JOIN_KEY_REQUIRED', 'joinSession 需要 privKeyHex 或 pubKeyHex');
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
          `此會話要求持鑰證明，請改以 joinSession({ sessionId, role, privKeyHex }) 加入角色 "${options.role}"`,
          err.rawBody,
        );
      }
      throw err;
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }

  /** 推進 MPST 會話步驟（提供 privKeyHex 時自動封裝 128-byte AL2A Ed25519 簽章信封） */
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

  /** 讀取角色不可變收件匣（支援長輪詢喚醒與崩潰重連續讀） */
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

  /** 取得完整會話紀錄與 RFC-6962 `transcript_merkle_root` 稽核存證 */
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

  /** 符號殘差部分求值（0 LLM Token）：固定已知參數並產出可交換之代數殘差封包 */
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

  /** 對端零 LLM Token Z3 帕累托最優解求解（雙方皆無須揭露私有底線） */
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
