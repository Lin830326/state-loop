import { unlinkSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { isDeepStrictEqual } from 'node:util';
import { computeStateDiffPaths, normalizeTransformCode } from '../kernel/observer.ts';
import {
  DEFAULT_MAX_MEMORY_MB,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_TIMEOUT_MS,
  RuntimeSecurityError,
  executeIsolatedTransform,
  probeRuntimePermissionModel,
} from '../kernel/runtime.ts';
import type { RuntimePermissionProbe } from '../kernel/runtime.ts';
import { computeCodeDigest } from '../kernel/store.ts';
import type { RuntimeLimits } from '../kernel/types.ts';

export const DEFAULT_RUNNER_MAX_BODY_BYTES = 12 * 1024 * 1024; // 12 MiB
export const DEFAULT_RUNNER_MAX_CONCURRENCY = 4;
export const DEFAULT_RUNNER_MAX_TIMEOUT_MS = 5000;
export const DEFAULT_RUNNER_MAX_MEMORY_MB = 128;
export const DEFAULT_RUNNER_MAX_REGRESSION_CASES = 50;

export interface TransformRunnerOptions {
  /** TCP 監聽位址（未設定 socketPath 時使用，預設 127.0.0.1） */
  host?: string;
  /** TCP 監聽埠（未設定 socketPath 時使用，預設 0 表示隨機埠） */
  port?: number;
  /** Unix Domain Socket 路徑（設定時優先使用 UDS，可搭配容器 --network none） */
  socketPath?: string;
  /** 單一請求 Body UTF-8 上限（bytes） */
  maxBodyBytes?: number;
  /** 同時執行隔離 Worker 的最大併發數 */
  maxConcurrency?: number;
  /** 伺服器硬性上限：呼叫端要求不得高於此值 */
  maxTimeoutMs?: number;
  maxMemoryMb?: number;
  maxOutputBytes?: number;
  /** /v1/regress 單次最多允許的回歸樣本數 */
  maxRegressionCases?: number;
}

export interface TransformRunnerServer {
  readonly server: Server;
  readonly address: string;
  readonly port: number | null;
  readonly socketPath: string | null;
  start(): Promise<void>;
  stop(): Promise<void>;
}

interface ExecutePayload {
  sourceCode: string;
  state: unknown;
  params: Record<string, unknown>;
  availableActions: Record<string, string>;
  limits: Required<RuntimeLimits>;
}

interface RegressionCaseInput {
  caseId: string;
  beforeState: unknown;
  params: Record<string, unknown>;
  hasExpected: boolean;
  expectedAfterState?: unknown;
}

interface RegressPayload {
  sourceCode: string;
  availableActions: Record<string, string>;
  limits: Required<RuntimeLimits>;
  includeActualStates: boolean;
  cases: RegressionCaseInput[];
}

class RunnerHttpError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'RunnerHttpError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

async function readJsonBody(
  req: IncomingMessage,
  maxBodyBytes: number,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > maxBodyBytes) {
      throw new RunnerHttpError(
        413,
        'RUNNER_BODY_TOO_LARGE',
        `請求大小超過上限 (${maxBodyBytes} bytes)`,
      );
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', '請求內容不可為空');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_JSON', '無法解析請求 JSON 內容');
  }

  if (!isPlainRecord(parsed)) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', '請求主體必須為 JSON 物件');
  }

  return parsed;
}

function parseAvailableActions(raw: unknown): Record<string, string> {
  if (raw === undefined) return {};
  if (!isPlainRecord(raw)) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      'availableActions 必須為字串對字串的物件映射',
    );
  }
  const actions: Record<string, string> = {};
  for (const [key, val] of Object.entries(raw)) {
    if (typeof val !== 'string' || !val.trim()) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `availableActions["${key}"] 必須為非空字串`,
      );
    }
    actions[key] = val;
  }
  return actions;
}

function parseAndClampLimits(
  raw: unknown,
  ceilings: Required<RuntimeLimits>,
): Required<RuntimeLimits> {
  if (raw !== undefined && !isPlainRecord(raw)) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'limits 必須為物件');
  }
  const input = (raw ?? {}) as Record<string, unknown>;

  const clampPositive = (
    name: keyof RuntimeLimits,
    defaultVal: number,
    ceiling: number,
  ): number => {
    const v = input[name];
    if (v === undefined) return Math.min(defaultVal, ceiling);
    if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0) {
      throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', `limits.${name} 必須為正數`);
    }
    return Math.min(Math.floor(v), ceiling);
  };

  return {
    timeoutMs: clampPositive('timeoutMs', DEFAULT_TIMEOUT_MS, ceilings.timeoutMs),
    maxMemoryMb: clampPositive('maxMemoryMb', DEFAULT_MAX_MEMORY_MB, ceilings.maxMemoryMb),
    maxOutputBytes: clampPositive(
      'maxOutputBytes',
      DEFAULT_MAX_OUTPUT_BYTES,
      ceilings.maxOutputBytes,
    ),
  };
}

function parseExecutePayload(
  body: Record<string, unknown>,
  ceilings: Required<RuntimeLimits>,
): ExecutePayload {
  const sourceCode = body.sourceCode;
  if (typeof sourceCode !== 'string' || !sourceCode.trim()) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'sourceCode 必須為非空字串');
  }
  if (!('state' in body) || body.state === null || typeof body.state !== 'object') {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'state 必須為物件或陣列');
  }
  const paramsRaw = body.params ?? {};
  if (!isPlainRecord(paramsRaw)) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'params 必須為 JSON 物件');
  }

  return {
    sourceCode,
    state: body.state,
    params: paramsRaw,
    availableActions: parseAvailableActions(body.availableActions),
    limits: parseAndClampLimits(body.limits, ceilings),
  };
}

function parseRegressPayload(
  body: Record<string, unknown>,
  ceilings: Required<RuntimeLimits>,
  maxCases: number,
): RegressPayload {
  const sourceCode = body.sourceCode;
  if (typeof sourceCode !== 'string' || !sourceCode.trim()) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'sourceCode 必須為非空字串');
  }
  if (!Array.isArray(body.cases) || body.cases.length === 0) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'cases 必須為非空陣列');
  }
  if (body.cases.length > maxCases) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      `cases 數量 (${body.cases.length}) 超過上限 (${maxCases})`,
    );
  }

  const cases: RegressionCaseInput[] = body.cases.map((item, idx) => {
    if (!isPlainRecord(item)) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `cases[${idx}] 必須為 JSON 物件`,
      );
    }
    const caseId =
      typeof item.caseId === 'string' && item.caseId.trim() ? item.caseId : `case-${idx + 1}`;
    if (!('beforeState' in item) || item.beforeState === null || typeof item.beforeState !== 'object') {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `cases[${idx}].beforeState 必須為物件或陣列`,
      );
    }
    const paramsRaw = item.params ?? {};
    if (!isPlainRecord(paramsRaw)) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `cases[${idx}].params 必須為 JSON 物件`,
      );
    }
    const hasExpected = 'expectedAfterState' in item && item.expectedAfterState !== undefined;
    return {
      caseId,
      beforeState: item.beforeState,
      params: paramsRaw,
      hasExpected,
      expectedAfterState: item.expectedAfterState,
    };
  });

  return {
    sourceCode,
    availableActions: parseAvailableActions(body.availableActions),
    limits: parseAndClampLimits(body.limits, ceilings),
    includeActualStates: body.includeActualStates === true,
    cases,
  };
}

/**
 * 建立無狀態、零依賴的 State-Loop 隔離執行 Runner（HTTP 或 Unix Domain Socket）。
 * 專供跨語言宿主（Python / Go / Java 等）在獨立容器內安全執行 AI 轉換函式與回歸驗證。
 */
export function createTransformRunnerServer(
  options: TransformRunnerOptions = {},
): TransformRunnerServer {
  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 0;
  const socketPath = options.socketPath?.trim() ? options.socketPath.trim() : null;
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_RUNNER_MAX_BODY_BYTES;
  const maxConcurrency = Math.max(1, options.maxConcurrency ?? DEFAULT_RUNNER_MAX_CONCURRENCY);
  const maxRegressionCases = Math.max(
    1,
    options.maxRegressionCases ?? DEFAULT_RUNNER_MAX_REGRESSION_CASES,
  );
  const ceilings: Required<RuntimeLimits> = {
    timeoutMs: Math.max(10, options.maxTimeoutMs ?? DEFAULT_RUNNER_MAX_TIMEOUT_MS),
    maxMemoryMb: Math.max(16, options.maxMemoryMb ?? DEFAULT_RUNNER_MAX_MEMORY_MB),
    maxOutputBytes: Math.max(256, options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES),
  };

  let activeExecutions = 0;
  let cachedPermissionProbe: RuntimePermissionProbe | null = null;
  let boundPort: number | null = null;
  let boundAddress = socketPath ? `unix://${socketPath}` : `http://${host}:${requestedPort}`;

  const acquireSlot = (): void => {
    if (activeExecutions >= maxConcurrency) {
      throw new RunnerHttpError(
        429,
        'RUNNER_BUSY',
        `隔離執行佇列已滿（上限 ${maxConcurrency} 併發），請稍後再試`,
      );
    }
    activeExecutions += 1;
  };

  const releaseSlot = (): void => {
    activeExecutions = Math.max(0, activeExecutions - 1);
  };

  const getPermissionProbe = async (): Promise<RuntimePermissionProbe> => {
    if (!cachedPermissionProbe) {
      cachedPermissionProbe = await probeRuntimePermissionModel();
    }
    return cachedPermissionProbe;
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? 'GET';
    const url = (req.url ?? '/').split('?')[0];

    try {
      if (method === 'GET' && url === '/health') {
        const perm = await getPermissionProbe();
        const healthy =
          perm.enforced && !perm.fsRead && !perm.fsWrite && !perm.child && !perm.worker;
        sendJson(res, healthy ? 200 : 503, {
          ok: healthy,
          service: 'state-loop-runner',
          nodeVersion: process.version,
          permissionModel: perm,
          activeExecutions,
          maxConcurrency,
          limits: {
            maxBodyBytes,
            maxTimeoutMs: ceilings.timeoutMs,
            maxMemoryMb: ceilings.maxMemoryMb,
            maxOutputBytes: ceilings.maxOutputBytes,
            maxRegressionCases,
          },
        });
        return;
      }

      if (method === 'POST' && url === '/v1/execute') {
        const body = await readJsonBody(req, maxBodyBytes);
        const payload = parseExecutePayload(body, ceilings);

        acquireSlot();
        try {
          const execRes = await executeIsolatedTransform({
            sourceCode: payload.sourceCode,
            state: payload.state,
            params: payload.params,
            availableActions: payload.availableActions,
            limits: payload.limits,
          });
          const { normalizedHash } = normalizeTransformCode(payload.sourceCode);
          const codeDigest = computeCodeDigest(payload.sourceCode);
          const diffPaths = computeStateDiffPaths(payload.state, execRes.nextState);
          const diffSignature =
            diffPaths.length > 0 ? diffPaths.join('|') : `noop:${normalizedHash.slice(0, 12)}`;

          sendJson(res, 200, {
            ok: true,
            nextState: execRes.nextState,
            durationMs: execRes.durationMs,
            outputBytes: execRes.outputBytes,
            codeDigest,
            normalizedHash,
            diffPaths,
            diffSignature,
          });
        } finally {
          releaseSlot();
        }
        return;
      }

      if (method === 'POST' && url === '/v1/regress') {
        const body = await readJsonBody(req, maxBodyBytes);
        const payload = parseRegressPayload(body, ceilings, maxRegressionCases);

        acquireSlot();
        try {
          const { normalizedHash } = normalizeTransformCode(payload.sourceCode);
          const codeDigest = computeCodeDigest(payload.sourceCode);
          const results: Array<{
            caseId: string;
            matched: boolean;
            durationMs?: number;
            outputBytes?: number;
            errorCode?: string;
            errorMessage?: string;
            actualAfterState?: unknown;
          }> = [];

          let passedCount = 0;
          let failureCaseId: string | undefined;
          let failureCode: string | undefined;
          let failureReason: string | undefined;

          for (const item of payload.cases) {
            try {
              const execRes = await executeIsolatedTransform({
                sourceCode: payload.sourceCode,
                state: item.beforeState,
                params: item.params,
                availableActions: payload.availableActions,
                limits: payload.limits,
              });
              const matched = item.hasExpected
                ? isDeepStrictEqual(execRes.nextState, item.expectedAfterState)
                : true;
              const entry: {
                caseId: string;
                matched: boolean;
                durationMs: number;
                outputBytes: number;
                actualAfterState?: unknown;
              } = {
                caseId: item.caseId,
                matched,
                durationMs: execRes.durationMs,
                outputBytes: execRes.outputBytes,
              };
              if (payload.includeActualStates) {
                entry.actualAfterState = execRes.nextState;
              }
              results.push(entry);

              if (matched) {
                passedCount += 1;
              } else {
                failureCaseId = item.caseId;
                failureCode = 'REGRESSION_OUTPUT_MISMATCH';
                failureReason = `樣本 ${item.caseId} 回歸輸出與預期結果不一致`;
                break;
              }
            } catch (err) {
              const code =
                err instanceof RuntimeSecurityError ? err.code : 'RUNTIME_EXECUTION_ERROR';
              const message = err instanceof Error ? err.message : String(err);
              results.push({
                caseId: item.caseId,
                matched: false,
                errorCode: code,
                errorMessage: message,
              });
              failureCaseId = item.caseId;
              failureCode = code;
              failureReason = `樣本 ${item.caseId} 執行失敗：${message}`;
              break;
            }
          }

          const allPassed = passedCount === payload.cases.length && !failureCode;
          sendJson(res, 200, {
            ok: allPassed,
            passedCount,
            totalCount: payload.cases.length,
            codeDigest,
            normalizedHash,
            ...(failureCaseId ? { failureCaseId, failureCode, failureReason } : {}),
            results,
          });
        } finally {
          releaseSlot();
        }
        return;
      }

      sendJson(res, 404, {
        ok: false,
        error: {
          code: 'RUNNER_NOT_FOUND',
          message: `不支援的路徑：${method} ${url}`,
        },
      });
    } catch (err) {
      if (err instanceof RunnerHttpError) {
        sendJson(res, err.statusCode, {
          ok: false,
          error: {
            code: err.code,
            message: err.message,
          },
        });
        return;
      }
      if (err instanceof RuntimeSecurityError) {
        sendJson(res, 422, {
          ok: false,
          error: {
            code: err.code,
            message: err.message,
          },
        });
        return;
      }
      sendJson(res, 500, {
        ok: false,
        error: {
          code: 'RUNNER_INTERNAL_ERROR',
          message: err instanceof Error ? err.message : String(err),
        },
      });
    }
  };

  const server = createServer((req, res) => {
    void handleRequest(req, res);
  });

  // 避免 slowloris / 永久掛起連線
  server.requestTimeout = Math.max(ceilings.timeoutMs * 4, 30_000);
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  return {
    server,
    get address(): string {
      return boundAddress;
    },
    get port(): number | null {
      return boundPort;
    },
    get socketPath(): string | null {
      return socketPath;
    },
    async start(): Promise<void> {
      // 啟動前預檢 --permission 權限模型（fail-closed）
      const perm = await getPermissionProbe();
      if (!perm.enforced || perm.fsRead || perm.fsWrite || perm.child || perm.worker) {
        throw new RuntimeSecurityError(
          'RUNTIME_PERMISSION_NOT_ENFORCED',
          '無法啟動 sl-runner：Node Worker --permission 權限模型未生效',
        );
      }

      if (socketPath) {
        try {
          unlinkSync(socketPath);
        } catch {
          // ignore if socket file does not exist
        }
        await new Promise<void>((resolvePromise, rejectPromise) => {
          server.once('error', rejectPromise);
          server.listen(socketPath, () => {
            server.off('error', rejectPromise);
            boundPort = null;
            boundAddress = `unix://${socketPath}`;
            resolvePromise();
          });
        });
        return;
      }

      await new Promise<void>((resolvePromise, rejectPromise) => {
        server.once('error', rejectPromise);
        server.listen(requestedPort, host, () => {
          server.off('error', rejectPromise);
          const addr = server.address() as AddressInfo;
          boundPort = addr.port;
          boundAddress = `http://${host}:${addr.port}`;
          resolvePromise();
        });
      });
    },
    async stop(): Promise<void> {
      await new Promise<void>((resolvePromise, rejectPromise) => {
        server.close((err) => {
          if (err) rejectPromise(err);
          else resolvePromise();
        });
      });
      if (socketPath) {
        try {
          unlinkSync(socketPath);
        } catch {
          // ignore cleanup failure
        }
      }
    },
  };
}
