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

// Must accept back the largest state it can emit: Python json.dumps escapes non-ASCII as \uXXXX (~2x size).
export const DEFAULT_RUNNER_MAX_BODY_BYTES = 24 * 1024 * 1024; // 24 MiB
export const DEFAULT_RUNNER_MAX_CONCURRENCY = 4;
export const DEFAULT_RUNNER_MAX_TIMEOUT_MS = 5000;
export const DEFAULT_RUNNER_MAX_MEMORY_MB = 128;
export const DEFAULT_RUNNER_MAX_REGRESSION_CASES = 50;

// fallbackMode is not request-controlled; it inherits the Runner process SL_SANDBOX_FALLBACK setting.
type RunnerLimits = Required<Omit<RuntimeLimits, 'fallbackMode'>>;

export interface TransformRunnerOptions {
  /** TCP listen host (used when socketPath is unset; default: 127.0.0.1). */
  host?: string;
  /** TCP listen port (used when socketPath is unset; default: 0 for ephemeral port). */
  port?: number;
  /** Unix Domain Socket path (takes precedence over TCP; pairs with container `--network none`). */
  socketPath?: string;
  /** Max UTF-8 request body size (bytes). */
  maxBodyBytes?: number;
  /** Max concurrent isolated Worker executions. */
  maxConcurrency?: number;
  /** Server hard ceilings: caller-requested limits cannot exceed these values. */
  maxTimeoutMs?: number;
  maxMemoryMb?: number;
  maxOutputBytes?: number;
  /** Max regression cases allowed per `/v1/regress` call. */
  maxRegressionCases?: number;
  /** Optional Bearer Token (required on non-loopback host bindings unless allowInsecureNoAuth=true). */
  authToken?: string;
  /** Allow starting on a non-loopback host without authToken (default: false). */
  allowInsecureNoAuth?: boolean;
  /** Allowed HTTP Host header whitelist (when unset on loopback, allows localhost/127.0.0.1/[::1] only). */
  allowedHosts?: string[];
  /** Total wall-clock budget (ms) for a single `/v1/regress` request. */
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
        `Request body exceeds limit (${maxBodyBytes} bytes)`,
      );
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'Request body must not be empty');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_JSON', 'Unable to parse request JSON body');
  }

  if (!isPlainRecord(parsed)) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'Request body must be a JSON object');
  }

  try {
    // state is nested inside request body (regress adds two more levels); state depth itself is checked in the sandbox.
    assertMaxJsonDepth(parsed, DEFAULT_MAX_JSON_DEPTH + 3, 'requestBody');
  } catch (err) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      err instanceof Error ? err.message : 'Request body nesting depth exceeds safe limit',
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
      'availableActions must be an object mapping strings to strings',
    );
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_AVAILABLE_ACTIONS) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      `availableActions count (${entries.length}) exceeds limit (${MAX_AVAILABLE_ACTIONS})`,
    );
  }
  const actions: Record<string, string> = {};
  let totalBytes = 0;
  for (const [key, val] of entries) {
    if (typeof val !== 'string' || !val.trim()) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `availableActions["${key}"] must be a non-empty string`,
      );
    }
    totalBytes += Buffer.byteLength(val, 'utf8');
    if (totalBytes > MAX_AVAILABLE_ACTIONS_BYTES) {
      throw new RunnerHttpError(
        413,
        'RUNNER_BODY_TOO_LARGE',
        `availableActions total code size exceeds limit (${MAX_AVAILABLE_ACTIONS_BYTES} bytes)`,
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
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'limits must be an object');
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
      throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', `limits.${name} must be a positive number`);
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
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'sourceCode must be a non-empty string');
  }
  if (!('state' in body) || body.state === null || typeof body.state !== 'object') {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'state must be an object or array');
  }
  const paramsRaw = body.params ?? {};
  if (!isPlainRecord(paramsRaw)) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'params must be a JSON object');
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
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'sourceCode must be a non-empty string');
  }
  if (!Array.isArray(body.cases) || body.cases.length === 0) {
    throw new RunnerHttpError(400, 'RUNNER_INVALID_REQUEST', 'cases must be a non-empty array');
  }
  if (body.cases.length > maxCases) {
    throw new RunnerHttpError(
      400,
      'RUNNER_INVALID_REQUEST',
      `cases count (${body.cases.length}) exceeds limit (${maxCases})`,
    );
  }

  const cases: RegressionCaseInput[] = body.cases.map((item, idx) => {
    if (!isPlainRecord(item)) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `cases[${idx}] must be a JSON object`,
      );
    }
    const caseId =
      typeof item.caseId === 'string' && item.caseId.trim() ? item.caseId : `case-${idx + 1}`;
    if (!('beforeState' in item) || item.beforeState === null || typeof item.beforeState !== 'object') {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `cases[${idx}].beforeState must be an object or array`,
      );
    }
    const paramsRaw = item.params ?? {};
    if (!isPlainRecord(paramsRaw)) {
      throw new RunnerHttpError(
        400,
        'RUNNER_INVALID_REQUEST',
        `cases[${idx}].params must be a JSON object`,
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
 * Create a stateless, zero-dependency State-Loop isolated execution runner (HTTP or Unix Domain Socket).
 * Designed for cross-language hosts (Python / Go / Java, etc.) to safely run AI transforms and regression suites in an isolated container.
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
        throw new RunnerHttpError(401, 'RUNNER_UNAUTHORIZED', 'Missing or invalid Runner Bearer Token');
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
          `Rejected unauthorized Host header "${String(req.headers.host ?? '')}"`,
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
            'Content-Type must be application/json (simple form/text cross-site requests are forbidden)',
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
        `Isolated execution queue is full (limit ${maxConcurrency} concurrent); retry later`,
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
                errorMessage: `Regression batch total duration exceeded budget (${maxRegressDurationMs}ms)`,
              });
              failureCaseId = item.caseId;
              failureCode = 'REGRESSION_BUDGET_EXCEEDED';
              failureReason = `Case ${item.caseId} aborted because total regression budget (${maxRegressDurationMs}ms) was exhausted`;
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
                failureReason = `Case ${item.caseId} regression output did not match expected state`;
                break;
              }
            } catch (err) {
              let code = err instanceof RuntimeSecurityError ? err.code : 'RUNTIME_EXECUTION_ERROR';
              let message = err instanceof Error ? err.message : String(err);
              // Timeout was shortened by remaining batch budget: budget ran out, not the per-case limit.
              if (code === 'RUNTIME_TIMEOUT' && effectiveCaseTimeoutMs < payload.limits.timeoutMs) {
                code = 'REGRESSION_BUDGET_EXCEEDED';
                message = `Regression batch total duration exceeded budget (${maxRegressDurationMs}ms)`;
              }
              results.push({
                caseId: item.caseId,
                matched: false,
                errorCode: code,
                errorMessage: message,
              });
              failureCaseId = item.caseId;
              failureCode = code;
              failureReason = `Case ${item.caseId} execution failed: ${message}`;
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
          message: `Unsupported route: ${method} ${url}`,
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

  // Mitigate slowloris / indefinitely hanging connections.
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
      // Pre-flight check Node Worker --permission enforcement (fail-closed).
      const perm = await getPermissionProbe();
      if (!perm.enforced || perm.fsRead || perm.fsWrite || perm.child || perm.worker) {
        throw new RuntimeSecurityError(
          'RUNTIME_PERMISSION_NOT_ENFORCED',
          'Cannot start sl-runner: Node Worker --permission model is not enforced',
        );
      }

      if (!socketPath && !isLoopbackRunnerHost(host) && !authToken && !allowInsecureNoAuth) {
        throw new RunnerHttpError(
          403,
          'RUNNER_AUTH_REQUIRED',
          `Refusing to start sl-runner on non-loopback host (${host}) without a Bearer Token (set SL_RUNNER_AUTH_TOKEN / authToken)`,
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
