import { request as httpRequest } from 'node:http';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import { RemoteVersionConflictError } from './types.ts';
import type {
  StateCommitMeta,
  StateDriver,
  StateSnapshot,
  StateValidator,
} from './types.ts';

export const DEFAULT_REMOTE_STATE_TIMEOUT_MS = 15_000;
export const DEFAULT_REMOTE_VALIDATOR_TIMEOUT_MS = 30_000;

/** Error thrown on remote heterogeneous system connection, timeout, or unexpected HTTP status. */
export class RemoteTransportError extends Error {
  readonly code: string;
  readonly statusCode?: number;
  readonly endpoint: string;
  readonly responseBody?: unknown;

  constructor(
    code: string,
    message: string,
    details: {
      endpoint: string;
      statusCode?: number;
      responseBody?: unknown;
    },
  ) {
    super(message);
    this.name = 'RemoteTransportError';
    this.code = code;
    this.endpoint = details.endpoint;
    this.statusCode = details.statusCode;
    this.responseBody = details.responseBody;
  }
}

export interface RemoteTransportConfig {
  /** Remote service base URL (e.g. "http://127.0.0.1:8000"); provide either baseUrl or socketPath. */
  baseUrl?: string;
  /** Unix Domain Socket path (supports `--network none` container isolation); provide either baseUrl or socketPath. */
  socketPath?: string;
  /** Static extra HTTP headers (e.g. shared internal secret or service ID). */
  headers?: Record<string, string>;
  /** Dynamic header builder (can inject trace IDs or credentials per actor). */
  getHeaders?: (actor: ActorContext) => Record<string, string> | Promise<Record<string, string>>;
  /** Request timeout in milliseconds. */
  timeoutMs?: number;
  /** Custom fetch implementation (for testing or custom HTTP transport). */
  fetchImpl?: typeof fetch;
}

export type RemoteEndpointResolver = string | ((actor: ActorContext) => string);

export interface HttpStateDriverEndpoints {
  /** Snapshot read endpoint (default: "/state"). */
  readSnapshot?: RemoteEndpointResolver;
  /** Optional lightweight version/revisionTag endpoint (when unset, resolveCurrentVersion reuses readSnapshot). */
  readVersion?: RemoteEndpointResolver;
  /** Commit new state endpoint (default: "/commit"). */
  commitState?: RemoteEndpointResolver;
  /** Rollback to target version endpoint (default: "/rollback"). */
  rollbackState?: RemoteEndpointResolver;
}

export interface HttpStateDriverOptions<TState = unknown> extends RemoteTransportConfig {
  /** Domain name matching StateKernel and the governance ledger. */
  domain: string;
  /** Identifies which entity an actor reads/writes; use a fixed string if the domain has only one entity (see StateDriver.entityId). */
  entityId?: StateDriver<TState>['entityId'];
  /** Remote endpoint path overrides. */
  endpoints?: HttpStateDriverEndpoints;
  /** HTTP method for snapshot/version reads (default: 'POST' to safely pass full actor & rlsScope; may be 'GET'). */
  readMethod?: 'GET' | 'POST';
  /** Optional custom snapshot parser (default expects { state, version, revisionTag? }). */
  parseSnapshot?: (raw: unknown, etagHeader?: string) => StateSnapshot<TState>;
}

export interface RemoteDomainValidatorOptions extends RemoteTransportConfig {
  /** Validator identifier (used for error tracing and diagnostics). */
  name?: string;
  /** Remote validation endpoint path (default: "/validate"). */
  endpoint?: RemoteEndpointResolver;
  /** Transport/5xx error policy: 'fail_closed' (default, returns ok=false report) or 'throw'. */
  onTransportError?: 'fail_closed' | 'throw';
  /** Optional custom response parser (default expects standard ValidationReport JSON). */
  parseReport?: (raw: unknown) => ValidationReport;
}

interface RawHttpResponse {
  status: number;
  headers: Record<string, string>;
  text: string;
  json: unknown;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertTransportConfigured(config: RemoteTransportConfig, owner: string): void {
  const hasBase = typeof config.baseUrl === 'string' && config.baseUrl.trim().length > 0;
  const hasSock = typeof config.socketPath === 'string' && config.socketPath.trim().length > 0;
  if (!hasBase && !hasSock) {
    throw new Error(`${owner} must specify either baseUrl or socketPath`);
  }
}

function resolveEndpointPath(
  resolver: RemoteEndpointResolver | undefined,
  fallback: string,
  actor: ActorContext,
): string {
  const raw = typeof resolver === 'function' ? resolver(actor) : (resolver ?? fallback);
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function joinBaseUrl(baseUrl: string, endpointPath: string): string {
  if (/^https?:\/\//i.test(endpointPath)) return endpointPath;
  const normalizedBase = baseUrl.replace(/\/+$/, '');
  const normalizedPath = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
  return `${normalizedBase}${normalizedPath}`;
}

function tryParseJson(text: string): unknown {
  if (!text.trim()) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

async function buildRequestHeaders(
  config: RemoteTransportConfig,
  actor: ActorContext,
  extra?: Record<string, string>,
): Promise<Record<string, string>> {
  const dynamic = config.getHeaders ? await config.getHeaders(actor) : {};
  return {
    Accept: 'application/json',
    'x-sl-tenant-id': actor.tenantId,
    'x-sl-user-id': actor.userId,
    ...(config.headers ?? {}),
    ...dynamic,
    ...(extra ?? {}),
  };
}

async function requestOverUnixSocket(input: {
  socketPath: string;
  path: string;
  method: 'GET' | 'POST' | 'PUT';
  headers: Record<string, string>;
  bodyText?: string;
  timeoutMs: number;
}): Promise<RawHttpResponse> {
  return new Promise<RawHttpResponse>((resolvePromise, rejectPromise) => {
    const reqHeaders: Record<string, string> = { ...input.headers };
    if (input.bodyText !== undefined) {
      reqHeaders['Content-Type'] = 'application/json; charset=utf-8';
      reqHeaders['Content-Length'] = String(Buffer.byteLength(input.bodyText, 'utf8'));
    }

    const req = httpRequest(
      {
        socketPath: input.socketPath,
        path: input.path,
        method: input.method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const normalizedHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === 'string') normalizedHeaders[k.toLowerCase()] = v;
            else if (Array.isArray(v)) normalizedHeaders[k.toLowerCase()] = v.join(', ');
          }
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: normalizedHeaders,
            text,
            json: tryParseJson(text),
          });
        });
      },
    );

    req.setTimeout(input.timeoutMs, () => {
      req.destroy(
        new RemoteTransportError(
          'REMOTE_TIMEOUT',
          `Remote UDS request timed out (exceeded ${input.timeoutMs}ms): ${input.path}`,
          { endpoint: `unix://${input.socketPath}${input.path}` },
        ),
      );
    });

    req.on('error', (err) => {
      if (err instanceof RemoteTransportError) {
        rejectPromise(err);
        return;
      }
      rejectPromise(
        new RemoteTransportError(
          'REMOTE_NETWORK_ERROR',
          `Remote UDS connection failed (${input.path}): ${err.message}`,
          { endpoint: `unix://${input.socketPath}${input.path}` },
        ),
      );
    });

    if (input.bodyText !== undefined) {
      req.write(input.bodyText, 'utf8');
    }
    req.end();
  });
}

async function remoteJsonRequest(input: {
  config: RemoteTransportConfig;
  actor: ActorContext;
  path: string;
  method: 'GET' | 'POST' | 'PUT';
  body?: unknown;
  extraHeaders?: Record<string, string>;
  defaultTimeoutMs: number;
}): Promise<RawHttpResponse> {
  const timeoutMs = input.config.timeoutMs ?? input.defaultTimeoutMs;
  const headers = await buildRequestHeaders(input.config, input.actor, input.extraHeaders);
  const bodyText = input.body !== undefined ? JSON.stringify(input.body) : undefined;

  const socketPath = input.config.socketPath?.trim();
  if (socketPath && !input.config.fetchImpl) {
    return requestOverUnixSocket({
      socketPath,
      path: input.path,
      method: input.method,
      headers,
      bodyText,
      timeoutMs,
    });
  }

  const baseUrl = input.config.baseUrl?.trim();
  if (!baseUrl) {
    throw new RemoteTransportError(
      'REMOTE_INVALID_CONFIG',
      'Missing usable remote baseUrl configuration',
      { endpoint: input.path },
    );
  }

  const url = joinBaseUrl(baseUrl, input.path);
  const fetchFn = input.config.fetchImpl ?? fetch;
  const reqHeaders: Record<string, string> = { ...headers };
  if (bodyText !== undefined) {
    reqHeaders['Content-Type'] = 'application/json; charset=utf-8';
  }

  let res: Response;
  try {
    res = await fetchFn(url, {
      method: input.method,
      headers: reqHeaders,
      body: bodyText,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const isAbort =
      err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new RemoteTransportError(
      isAbort ? 'REMOTE_TIMEOUT' : 'REMOTE_NETWORK_ERROR',
      isAbort
        ? `Remote request timed out (exceeded ${timeoutMs}ms): ${url}`
        : `Remote request failed (${url}): ${err instanceof Error ? err.message : String(err)}`,
      { endpoint: url },
    );
  }

  const text = await res.text();
  const normalizedHeaders: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    normalizedHeaders[k.toLowerCase()] = v;
  });

  return {
    status: res.status,
    headers: normalizedHeaders,
    text,
    json: tryParseJson(text),
  };
}

function defaultParseSnapshot<TState>(
  raw: unknown,
  etagHeader?: string,
): StateSnapshot<TState> {
  if (!isPlainRecord(raw)) {
    throw new Error('Remote snapshot response must be a JSON object containing state and version');
  }
  if (!('state' in raw) || raw.state === undefined) {
    throw new Error('Remote snapshot response is missing state field');
  }
  const version = raw.version;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 0) {
    throw new Error(`Remote snapshot version must be a non-negative integer, got: ${String(version)}`);
  }
  const revisionTag =
    typeof raw.revisionTag === 'string' && raw.revisionTag.trim()
      ? raw.revisionTag.trim()
      : etagHeader?.trim() || undefined;
  return {
    state: raw.state as TState,
    version,
    revisionTag,
  };
}

/**
 * Zero-dependency remote HTTP / UDS state driver (HttpStateDriver):
 * Enables a Node-embedded StateKernel (with A-Lang, VeteranLesson, CaMeL, 0-Token crystallization,
 * and evolution loops) to govern any heterogeneous System of Record (Python / .NET / Java / Go),
 * supporting optimistic locking (HTTP 409 -> StaleTransactionError) and multi-entity routing.
 */
export class HttpStateDriver<TState = unknown> implements StateDriver<TState> {
  readonly domain: string;
  readonly entityId?: StateDriver<TState>['entityId'];
  private readonly options: HttpStateDriverOptions<TState>;
  private readonly readMethod: 'GET' | 'POST';
  private lastKnownVersion = 0;

  constructor(options: HttpStateDriverOptions<TState>) {
    if (!options.domain || !options.domain.trim()) {
      throw new Error('HttpStateDriver domain must not be empty');
    }
    assertTransportConfigured(options, 'HttpStateDriver');
    this.domain = options.domain.trim();
    this.entityId = options.entityId;
    this.options = options;
    this.readMethod = options.readMethod ?? 'POST';
  }

  getCurrentVersion(): number {
    return this.lastKnownVersion;
  }

  async readSnapshot(actor: ActorContext): Promise<StateSnapshot<TState>> {
    const path = resolveEndpointPath(this.options.endpoints?.readSnapshot, '/state', actor);
    const res = await remoteJsonRequest({
      config: this.options,
      actor,
      path,
      method: this.readMethod,
      body: this.readMethod === 'POST' ? { domain: this.domain, actor } : undefined,
      extraHeaders: { 'x-sl-domain': this.domain },
      defaultTimeoutMs: DEFAULT_REMOTE_STATE_TIMEOUT_MS,
    });

    if (res.status < 200 || res.status >= 300) {
      throw new RemoteTransportError(
        'REMOTE_READ_STATE_FAILED',
        `Remote readState failed (HTTP ${res.status}): ${path}`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    const parser = this.options.parseSnapshot ?? defaultParseSnapshot<TState>;
    let snapshot: StateSnapshot<TState>;
    try {
      snapshot = parser(res.json, res.headers.etag);
    } catch (err) {
      throw new RemoteTransportError(
        'REMOTE_INVALID_SNAPSHOT',
        `Failed to parse remote state snapshot (${path}): ${err instanceof Error ? err.message : String(err)}`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    this.lastKnownVersion = snapshot.version;
    return {
      state: structuredClone(snapshot.state),
      version: snapshot.version,
      revisionTag: snapshot.revisionTag,
    };
  }

  async resolveCurrentVersion(
    actor: ActorContext,
  ): Promise<{ version: number; revisionTag?: string }> {
    if (!this.options.endpoints?.readVersion) {
      const snap = await this.readSnapshot(actor);
      return { version: snap.version, revisionTag: snap.revisionTag };
    }

    const path = resolveEndpointPath(this.options.endpoints.readVersion, '/version', actor);
    const res = await remoteJsonRequest({
      config: this.options,
      actor,
      path,
      method: this.readMethod,
      body: this.readMethod === 'POST' ? { domain: this.domain, actor } : undefined,
      extraHeaders: { 'x-sl-domain': this.domain },
      defaultTimeoutMs: DEFAULT_REMOTE_STATE_TIMEOUT_MS,
    });

    if (res.status < 200 || res.status >= 300) {
      throw new RemoteTransportError(
        'REMOTE_READ_VERSION_FAILED',
        `Remote readVersion failed (HTTP ${res.status}): ${path}`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    if (
      !isPlainRecord(res.json) ||
      typeof res.json.version !== 'number' ||
      !Number.isInteger(res.json.version) ||
      res.json.version < 0
    ) {
      throw new RemoteTransportError(
        'REMOTE_INVALID_VERSION',
        `Invalid remote version response (${path}): expected non-negative integer version`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    const revisionTag =
      typeof res.json.revisionTag === 'string' && res.json.revisionTag.trim()
        ? res.json.revisionTag.trim()
        : res.headers.etag?.trim() || undefined;
    this.lastKnownVersion = res.json.version;
    return { version: res.json.version, revisionTag };
  }

  async readState(actor: ActorContext): Promise<TState> {
    const snap = await this.readSnapshot(actor);
    return snap.state;
  }

  cloneState(state: TState): TState {
    return structuredClone(state);
  }

  async commitState(nextState: TState, meta: StateCommitMeta): Promise<void> {
    const path = resolveEndpointPath(this.options.endpoints?.commitState, '/commit', meta.actor);
    const extraHeaders: Record<string, string> = { 'x-sl-domain': this.domain };
    if (meta.expectedRevisionTag) {
      extraHeaders['If-Match'] = meta.expectedRevisionTag;
    }

    const res = await remoteJsonRequest({
      config: this.options,
      actor: meta.actor,
      path,
      method: 'POST',
      body: {
        domain: this.domain,
        version: meta.version,
        nextState,
        actor: meta.actor,
        summary: meta.summary,
        approvedBy: meta.approvedBy,
        expectedRevisionTag: meta.expectedRevisionTag,
      },
      extraHeaders,
      defaultTimeoutMs: DEFAULT_REMOTE_STATE_TIMEOUT_MS,
    });

    if (res.status === 409) {
      const payload = isPlainRecord(res.json) ? res.json : {};
      const actualVersion =
        typeof payload.actualVersion === 'number' && Number.isInteger(payload.actualVersion)
          ? payload.actualVersion
          : undefined;
      const actualRevisionTag =
        typeof payload.actualRevisionTag === 'string' ? payload.actualRevisionTag : undefined;
      if (actualVersion !== undefined) {
        this.lastKnownVersion = actualVersion;
      }
      const serverMsg =
        typeof payload.message === 'string'
          ? payload.message
          : typeof payload.error === 'string'
            ? payload.error
            : `Remote state commit optimistic lock conflict (HTTP 409)`;
      throw new RemoteVersionConflictError(serverMsg, {
        expectedVersion: meta.version - 1,
        actualVersion,
        expectedRevisionTag: meta.expectedRevisionTag,
        actualRevisionTag,
      });
    }

    if (res.status < 200 || res.status >= 300) {
      throw new RemoteTransportError(
        'REMOTE_COMMIT_FAILED',
        `Remote state commit failed (HTTP ${res.status}): ${path}`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    const committedVersion =
      isPlainRecord(res.json) &&
      typeof res.json.version === 'number' &&
      Number.isInteger(res.json.version)
        ? res.json.version
        : meta.version;
    this.lastKnownVersion = committedVersion;
  }

  async rollbackState(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
  ): Promise<TState> {
    const path = resolveEndpointPath(this.options.endpoints?.rollbackState, '/rollback', actor);
    const res = await remoteJsonRequest({
      config: this.options,
      actor,
      path,
      method: 'POST',
      body: {
        domain: this.domain,
        targetVersion,
        actor,
        reason,
      },
      extraHeaders: { 'x-sl-domain': this.domain },
      defaultTimeoutMs: DEFAULT_REMOTE_STATE_TIMEOUT_MS,
    });

    if (res.status < 200 || res.status >= 300) {
      throw new RemoteTransportError(
        'REMOTE_ROLLBACK_FAILED',
        `Remote rollback failed (HTTP ${res.status}): ${path}`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    if (!isPlainRecord(res.json) || !('state' in res.json) || res.json.state === undefined) {
      throw new RemoteTransportError(
        'REMOTE_INVALID_ROLLBACK',
        `Remote rollback response is missing restored state field (${path})`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    const nextVer =
      typeof res.json.version === 'number' && Number.isInteger(res.json.version)
        ? res.json.version
        : targetVersion;
    this.lastKnownVersion = nextVer;
    return structuredClone(res.json.state as TState);
  }

  /**
   * The external System of Record owns historical version snapshots; do not duplicate into kernel_versions.
   */
  getVersionState(_version: number): TState | undefined {
    return undefined;
  }
}

function defaultParseValidationReport(raw: unknown, validatorName: string): ValidationReport {
  if (!isPlainRecord(raw)) {
    throw new Error(`Remote validator "${validatorName}" response must be a JSON object`);
  }
  if (typeof raw.ok !== 'boolean') {
    throw new Error(`Remote validator "${validatorName}" response is missing boolean ok field`);
  }
  if (!Array.isArray(raw.issues)) {
    throw new Error(`Remote validator "${validatorName}" response is missing array issues field`);
  }

  const issues: ValidationIssue[] = raw.issues.map((item, idx) => {
    if (!isPlainRecord(item)) {
      return {
        code: 'REMOTE_VALIDATION_ISSUE',
        message: String(item),
        severity: 'error',
        path: `issues[${idx}]`,
      };
    }
    const code =
      typeof item.code === 'string' && item.code.trim()
        ? item.code.trim()
        : 'REMOTE_VALIDATION_FAILED';
    const message =
      typeof item.message === 'string' && item.message.trim()
        ? item.message.trim()
        : `Remote validation failed (${code})`;
    const severity = item.severity === 'warning' ? 'warning' : 'error';
    const normalized: ValidationIssue = { code, message, severity };
    if (typeof item.path === 'string' && item.path.trim()) {
      normalized.path = item.path.trim();
    }
    if (typeof item.hint === 'string' && item.hint.trim()) {
      normalized.hint = item.hint.trim();
    }
    return normalized;
  });

  const report: ValidationReport = {
    ok: raw.ok,
    issues,
  };
  if (isPlainRecord(raw.summary)) {
    report.summary = raw.summary;
  }
  if (typeof raw.requiresHumanApproval === 'boolean') {
    report.requiresHumanApproval = raw.requiresHumanApproval;
  }
  return report;
}

/**
 * Create a zero-dependency remote domain deterministic validator (RemoteDomainValidator):
 * Delegates deterministic checks to external heterogeneous engines (e.g. numerical solvers,
 * dimensional checkers, or existing core validation services) after StateKernel transform and A-Lang checks,
 * feeding structured issues/hints back to self-healing and VeteranLesson distillation.
 */
export function createRemoteDomainValidator<TState = unknown>(
  options: RemoteDomainValidatorOptions,
): StateValidator<TState> {
  assertTransportConfigured(options, 'createRemoteDomainValidator');
  const validatorName = options.name?.trim() || 'remote-domain-validator';
  const onTransportError = options.onTransportError ?? 'fail_closed';

  return async (ctx): Promise<ValidationReport> => {
    const path = resolveEndpointPath(options.endpoint, '/validate', ctx.actor);
    try {
      const res = await remoteJsonRequest({
        config: options,
        actor: ctx.actor,
        path,
        method: 'POST',
        body: {
          before: ctx.before,
          after: ctx.after,
          params: ctx.params,
          actor: ctx.actor,
        },
        extraHeaders: { 'x-sl-validator': validatorName },
        defaultTimeoutMs: DEFAULT_REMOTE_VALIDATOR_TIMEOUT_MS,
      });

      // Accept both 200 OK and 422 Unprocessable Entity (common deterministic validation convention)
      if (res.status !== 200 && res.status !== 422) {
        throw new RemoteTransportError(
          'REMOTE_VALIDATOR_HTTP_ERROR',
          `Remote validator "${validatorName}" returned unexpected HTTP ${res.status}`,
          { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
        );
      }

      const parser = options.parseReport ?? ((r: unknown) => defaultParseValidationReport(r, validatorName));
      return parser(res.json);
    } catch (err) {
      if (onTransportError === 'throw') {
        throw err;
      }
      const code = err instanceof RemoteTransportError ? err.code : 'REMOTE_VALIDATOR_UNAVAILABLE';
      const message = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        issues: [
          {
            code,
            message: `Remote validator "${validatorName}" could not complete validation (fail-closed): ${message}`,
            severity: 'error',
            hint: 'Check remote validation service connectivity or response format and retry',
          },
        ],
      };
    }
  };
}
