import { timingSafeEqual } from 'node:crypto';
import { unlinkSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { isDeepStrictEqual } from 'node:util';
import { computeStateDiffPaths, normalizeTransformCode } from '../kernel/observer.ts';
import {
  DEFAULT_MAX_JSON_DEPTH,
  DEFAULT_MAX_MEMORY_MB,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_TIMEOUT_MS,
  RuntimeSecurityError,
  assertMaxJsonDepth,
  executeIsolatedTransform,
  probeRuntimePermissionModel,
} from '../kernel/runtime.ts';
import type { RuntimePermissionProbe } from '../kernel/runtime.ts';
import { computeCodeDigest } from '../kernel/store.ts';
import type { RuntimeLimits } from '../kernel/types.ts';

// 要能原樣收回自己回傳的最大狀態：Python 的 json.dumps 預設把非 ASCII 寫成 \uXXXX，體積約兩倍
export const DEFAULT_RUNNER_MAX_BODY_BYTES = 24 * 1024 * 1024; // 24 MiB
export const DEFAULT_RUNNER_MAX_CONCURRENCY = 4;
export const DEFAULT_RUNNER_MAX_TIMEOUT_MS = 5000;
export const DEFAULT_RUNNER_MAX_MEMORY_MB = 128;
export const DEFAULT_RUNNER_MAX_REGRESSION_CASES = 50;

// fallbackMode 不由請求決定，沿用 Runner 行程的 SL_SANDBOX_FALLBACK
type RunnerLimits = Required<Omit<RuntimeLimits, 'fallbackMode'>>;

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
  /** 選配 Bearer Token（非迴環 host 綁定時強制要求，除非 allowInsecureNoAuth=true） */
  authToken?: string;
  /** 是否允許非迴環位址在無 authToken 下啟動（預設 false） */
  allowInsecureNoAuth?: boolean;
  /** 允許的 HTTP Host 標頭主機名稱白名單（未設時於迴環監聽僅允許 localhost/127.0.0.1/[::1]） */
  allowedHosts?: string[];
  /** /v1/regress 單次請求總耗時預算上限（ms） */
  maxRegressDurationMs?: number;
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
  limits: RunnerLimits;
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
  limits: RunnerLimits;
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

  try {
    // state 包在請求主體（regress 再多兩層）內；state 本身的深度由沙盒檢查
    assertMaxJsonDepth(parsed, DEFAULT_MAX_JSON_DEPTH + 3, 'requestBody');
  } catch (err) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      err instanceof Error ? err.message : '請求主體巢狀深度超過安全上限',
    );
  }

  return parsed;
}

const MAX_AVAILABLE_ACTIONS = 64;
const MAX_AVAILABLE_ACTIONS_BYTES = 512 * 1024;

function parseAvailableActions(raw: unknown): Record<string, string> {
  if (raw === undefined) return {};
  if (!isPlainRecord(raw)) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      'availableActions 必須為字串對字串的物件映射',
    );
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_AVAILABLE_ACTIONS) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      `availableActions 數量 (${entries.length}) 超過上限 (${MAX_AVAILABLE_ACTIONS})`,
    );
  }
  const actions: Record<string, string> = {};
  let totalBytes = 0;
  for (const [key, val] of entries) {
    if (typeof val !== 'string' || !val.trim()) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `availableActions["${key}"] 必須為非空字串`,
      );
    }
    totalBytes += Buffer.byteLength(val, 'utf8');
    if (totalBytes > MAX_AVAILABLE_ACTIONS_BYTES) {
      throw new RunnerHttpError(
        413,
        'RUNNER_BODY_TOO_LARGE',
        `availableActions 總程式碼大小超過上限 (${MAX_AVAILABLE_ACTIONS_BYTES} bytes)`,
      );
    }
    actions[key] = val;
  }
  return actions;
}

function parseAndClampLimits(
  raw: unknown,
  ceilings: RunnerLimits,
): RunnerLimits {
  if (raw !== undefined && !isPlainRecord(raw)) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'limits 必須為物件');
  }
  const input = (raw ?? {}) as Record<string, unknown>;

  const clampPositive = (
    name: keyof RunnerLimits,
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
  ceilings: RunnerLimits,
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
  ceilings: RunnerLimits,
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

function isValidIpv4Loopback(host: string): boolean {
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  return Number(m[1]) <= 255 && Number(m[2]) <= 255 && Number(m[3]) <= 255;
}

function isLoopbackRunnerHost(host: string): boolean {
  const normalized = host.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    isValidIpv4Loopback(normalized)
  );
}

function isValidPortString(portStr: string): boolean {
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const p = Number(portStr);
  return p >= 1 && p <= 65535;
}

function extractHostHeaderName(hostHeader: string | undefined): string | null {
  if (!hostHeader || typeof hostHeader !== 'string') return null;
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed || /[\s/@\\]/.test(trimmed)) return null;
  if (trimmed.startsWith('[')) {
    const endIdx = trimmed.indexOf(']');
    if (endIdx <= 1) return null;
    const remainder = trimmed.slice(endIdx + 1);
    if (remainder.length > 0) {
      if (!remainder.startsWith(':') || !isValidPortString(remainder.slice(1))) {
        return null;
      }
    }
    const ipv6 = trimmed.slice(1, endIdx);
    if (!/^[0-9a-f:]+$/i.test(ipv6)) return null;
    return ipv6;
  }
  const firstColon = trimmed.indexOf(':');
  if (firstColon >= 0) {
    if (trimmed.indexOf(':', firstColon + 1) >= 0) return null;
    const portPart = trimmed.slice(firstColon + 1);
    if (!isValidPortString(portPart)) return null;
    const hostPart = trimmed.slice(0, firstColon);
    return hostPart && /^[a-z0-9._-]+$/.test(hostPart) ? hostPart : null;
  }
  return /^[a-z0-9._-]+$/.test(trimmed) ? trimmed : null;
}

function constantTimeTokenMatch(actual: string, expected: string): boolean {
  const a = Buffer.from(actual, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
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
  const ceilings: RunnerLimits = {
    timeoutMs: Math.max(10, options.maxTimeoutMs ?? DEFAULT_RUNNER_MAX_TIMEOUT_MS),
    maxMemoryMb: Math.max(16, options.maxMemoryMb ?? DEFAULT_RUNNER_MAX_MEMORY_MB),
    maxOutputBytes: Math.max(256, options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES),
  };
  const authToken = options.authToken?.trim() || undefined;
  const allowInsecureNoAuth = options.allowInsecureNoAuth ?? false;
  const maxRegressDurationMs = Math.max(
    10,
    options.maxRegressDurationMs ?? Math.min(ceilings.timeoutMs * 6, 25_000),
  );
  const hasExplicitAllowedHosts = Array.isArray(options.allowedHosts) && options.allowedHosts.length > 0;
  const allowedHostSet = new Set<string>(
    (hasExplicitAllowedHosts ? options.allowedHosts! : ['localhost', '127.0.0.1', '::1', host])
      .map((h) => h.trim().replace(/^\[|\]$/g, '').toLowerCase())
      .filter(Boolean),
  );

  let activeExecutions = 0;
  let cachedPermissionProbe: RuntimePermissionProbe | null = null;
  let boundPort: number | null = null;
  let boundAddress = socketPath ? `unix://${socketPath}` : `http://${host}:${requestedPort}`;

  const assertRequestSecurity = (req: IncomingMessage, isMutation: boolean): void => {
    if (authToken) {
      const authHdr = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
      const altHdr = typeof req.headers['x-runner-token'] === 'string' ? req.headers['x-runner-token'].trim() : '';
      let got = '';
      if (authHdr.toLowerCase().startsWith('bearer ')) {
        got = authHdr.slice(7).trim();
      } else if (altHdr) {
        got = altHdr;
      }
      if (!got || !constantTimeTokenMatch(got, authToken)) {
        throw new RunnerHttpError(401, 'RUNNER_UNAUTHORIZED', '缺少或無效的 Runner Bearer Token');
      }
    }
    if (!socketPath) {
      const hostName = extractHostHeaderName(
        typeof req.headers.host === 'string' ? req.headers.host : undefined,
      );
      const allowedByList = Boolean(hostName && allowedHostSet.has(hostName));
      const allowedByDefaultLoopback = Boolean(
        !hasExplicitAllowedHosts && hostName && isLoopbackRunnerHost(hostName),
      );
      if (!hostName || (!allowedByList && !allowedByDefaultLoopback)) {
        throw new RunnerHttpError(
          403,
          'RUNNER_FORBIDDEN_HOST',
          `拒絕未授權的 Host 標頭 "${String(req.headers.host ?? '')}"`,
        );
      }
      if (isMutation) {
        const rawCt =
          typeof req.headers['content-type'] === 'string' ? req.headers['content-type'] : '';
        const mimeType = rawCt.split(';', 1)[0]?.trim().toLowerCase() ?? '';
        if (mimeType !== 'application/json') {
          throw new RunnerHttpError(
            415,
            'RUNNER_UNSUPPORTED_MEDIA_TYPE',
            'Content-Type 必須為 application/json（禁止簡單表單／純文字跨站請求）',
          );
        }
      }
    }
  };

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
        assertRequestSecurity(req, false);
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
        assertRequestSecurity(req, true);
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
        assertRequestSecurity(req, true);
        const body = await readJsonBody(req, maxBodyBytes);
        const payload = parseRegressPayload(body, ceilings, maxRegressionCases);

        acquireSlot();
        try {
          const regressStartedAt = Date.now();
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
            const elapsedMs = Date.now() - regressStartedAt;
            const remainingBudgetMs = maxRegressDurationMs - elapsedMs;
            if (remainingBudgetMs <= 0) {
              results.push({
                caseId: item.caseId,
                matched: false,
                errorCode: 'REGRESSION_BUDGET_EXCEEDED',
                errorMessage: `回歸批次總耗時超過預算上限 (${maxRegressDurationMs}ms)`,
              });
              failureCaseId = item.caseId;
              failureCode = 'REGRESSION_BUDGET_EXCEEDED';
              failureReason = `樣本 ${item.caseId} 因總回歸預算 (${maxRegressDurationMs}ms) 耗盡而中止`;
              break;
            }
            const effectiveCaseTimeoutMs = Math.max(
              1,
              Math.min(payload.limits.timeoutMs, remainingBudgetMs),
            );
            try {
              const execRes = await executeIsolatedTransform({
                sourceCode: payload.sourceCode,
                state: item.beforeState,
                params: item.params,
                availableActions: payload.availableActions,
                limits: {
                  ...payload.limits,
                  timeoutMs: effectiveCaseTimeoutMs,
                },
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
              let code = err instanceof RuntimeSecurityError ? err.code : 'RUNTIME_EXECUTION_ERROR';
              let message = err instanceof Error ? err.message : String(err);
              // 時限是被批次剩餘預算縮短的：用完的是預算，不是這個樣本自己的時限
              if (code === 'RUNTIME_TIMEOUT' && effectiveCaseTimeoutMs < payload.limits.timeoutMs) {
                code = 'REGRESSION_BUDGET_EXCEEDED';
                message = `回歸批次總耗時超過預算上限 (${maxRegressDurationMs}ms)`;
              }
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

      if (!socketPath && !isLoopbackRunnerHost(host) && !authToken && !allowInsecureNoAuth) {
        throw new RunnerHttpError(
          403,
          'RUNNER_AUTH_REQUIRED',
          `拒絕在非迴環位址 (${host}) 無 Bearer Token 啟動 sl-runner（請設定 SL_RUNNER_AUTH_TOKEN / authToken）`,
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
