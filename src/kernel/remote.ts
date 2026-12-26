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

/** 遠端異質系統連線、逾時或非預期狀態碼錯誤 */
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
  /** 遠端服務基底 URL（例如 "http://127.0.0.1:8000"），與 socketPath 擇一提供 */
  baseUrl?: string;
  /** Unix Domain Socket 路徑（支援容器內網 --network none 隔離），與 baseUrl 擇一提供 */
  socketPath?: string;
  /** 固定額外 HTTP 標頭（如內部共享金鑰或服務識別） */
  headers?: Record<string, string>;
  /** 動態標頭產生器（可依 actor 注入追蹤 ID 或憑證） */
  getHeaders?: (actor: ActorContext) => Record<string, string> | Promise<Record<string, string>>;
  /** 請求逾時毫秒數 */
  timeoutMs?: number;
  /** 自訂 fetch 實作（供測試或自訂 HTTP 傳輸層注入） */
  fetchImpl?: typeof fetch;
}

export type RemoteEndpointResolver = string | ((actor: ActorContext) => string);

export interface HttpStateDriverEndpoints {
  /** 讀取狀態快照端點（預設 "/state"） */
  readSnapshot?: RemoteEndpointResolver;
  /** 選配：輕量查詢版本與修訂標籤端點（未設時 resolveCurrentVersion 會複用 readSnapshot） */
  readVersion?: RemoteEndpointResolver;
  /** 提交新狀態端點（預設 "/commit"） */
  commitState?: RemoteEndpointResolver;
  /** 回滾至目標版本端點（預設 "/rollback"） */
  rollbackState?: RemoteEndpointResolver;
}

export interface HttpStateDriverOptions<TState = unknown> extends RemoteTransportConfig {
  /** 領域名稱（對應 StateKernel 與治理帳本之 domain） */
  domain: string;
  /** 這位操作者讀寫的是哪一份資料；整個領域只有一份時填固定字串（見 StateDriver.entityId） */
  entityId?: StateDriver<TState>['entityId'];
  /** 遠端端點路徑覆寫設定 */
  endpoints?: HttpStateDriverEndpoints;
  /** 讀取快照／版本之 HTTP 方法（預設 'POST' 以安全攜帶完整 actor 與 rlsScope；亦可設為 'GET'） */
  readMethod?: 'GET' | 'POST';
  /** 選配：自訂快照回應解譯器（預設預期 { state, version, revisionTag? }） */
  parseSnapshot?: (raw: unknown, etagHeader?: string) => StateSnapshot<TState>;
}

export interface RemoteDomainValidatorOptions extends RemoteTransportConfig {
  /** 驗證器識別名稱（用於錯誤追蹤與診斷） */
  name?: string;
  /** 遠端驗證端點路徑（預設 "/validate"） */
  endpoint?: RemoteEndpointResolver;
  /** 傳輸異常或 5xx 錯誤策略：'fail_closed'（預設，回傳 ok=false 報告）或 'throw' */
  onTransportError?: 'fail_closed' | 'throw';
  /** 選配：自訂回應解譯器（預設預期標準 ValidationReport JSON） */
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
    throw new Error(`${owner} 必須指定 baseUrl 或 socketPath 其中之一`);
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
          `遠端 UDS 請求逾時（超過 ${input.timeoutMs}ms）：${input.path}`,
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
          `遠端 UDS 連線失敗（${input.path}）：${err.message}`,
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
      '缺少可用的遠端 baseUrl 設定',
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
        ? `遠端請求逾時（超過 ${timeoutMs}ms）：${url}`
        : `遠端請求失敗（${url}）：${err instanceof Error ? err.message : String(err)}`,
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
    throw new Error('遠端快照回應必須為 JSON 物件（需含 state 與 version 欄位）');
  }
  if (!('state' in raw) || raw.state === undefined) {
    throw new Error('遠端快照回應缺少 state 欄位');
  }
  const version = raw.version;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 0) {
    throw new Error(`遠端快照回應的 version 必須為非負整數，實際為：${String(version)}`);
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
 * 零依賴遠端 HTTP / UDS 狀態驅動器（HttpStateDriver）：
 * 讓 Node 內嵌之完整 StateKernel（含 A-Lang、VeteranLesson、CaMeL、0-Token 結晶與演化閉環）
 * 可直接治理任何異質語言宿主（Python / .NET / Java / Go）的 System of Record，
 * 支援遠端版本雜湊樂觀鎖（HTTP 409 → StaleTransactionError）與多實體作用域路由。
 */
export class HttpStateDriver<TState = unknown> implements StateDriver<TState> {
  readonly domain: string;
  readonly entityId?: StateDriver<TState>['entityId'];
  private readonly options: HttpStateDriverOptions<TState>;
  private readonly readMethod: 'GET' | 'POST';
  private lastKnownVersion = 0;

  constructor(options: HttpStateDriverOptions<TState>) {
    if (!options.domain || !options.domain.trim()) {
      throw new Error('HttpStateDriver 的 domain 不可為空');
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
        `遠端讀取狀態失敗（HTTP ${res.status}）：${path}`,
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
        `無法解析遠端狀態快照（${path}）：${err instanceof Error ? err.message : String(err)}`,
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
        `遠端查詢版本失敗（HTTP ${res.status}）：${path}`,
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
        `遠端版本回應格式錯誤（${path}）：需包含非負整數 version`,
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
            : `遠端狀態提交發生樂觀鎖衝突（HTTP 409）`;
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
        `遠端狀態提交失敗（HTTP ${res.status}）：${path}`,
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
        `遠端版本回滾失敗（HTTP ${res.status}）：${path}`,
        { endpoint: path, statusCode: res.status, responseBody: res.json ?? res.text },
      );
    }

    if (!isPlainRecord(res.json) || !('state' in res.json) || res.json.state === undefined) {
      throw new RemoteTransportError(
        'REMOTE_INVALID_ROLLBACK',
        `遠端回滾回應缺少還原後的 state 欄位（${path}）`,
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
   * 外部 System of Record 自行保管歷史版本快照，不重複複製寫入 Kernel 的 kernel_versions 表。
   */
  getVersionState(_version: number): TState | undefined {
    return undefined;
  }
}

function defaultParseValidationReport(raw: unknown, validatorName: string): ValidationReport {
  if (!isPlainRecord(raw)) {
    throw new Error(`遠端驗證器 "${validatorName}" 回應必須為 JSON 物件`);
  }
  if (typeof raw.ok !== 'boolean') {
    throw new Error(`遠端驗證器 "${validatorName}" 回應缺少布林值 ok 欄位`);
  }
  if (!Array.isArray(raw.issues)) {
    throw new Error(`遠端驗證器 "${validatorName}" 回應缺少陣列型別 issues 欄位`);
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
        : `遠端驗證未通過（${code}）`;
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
 * 建立零依賴的遠端領域確定性驗證器（RemoteDomainValidator）：
 * 讓 StateKernel 執行完轉換與 A-Lang 規格檢查後，可無縫委派外部異質語言引擎
 * （例如數值求解器、量綱檢查或既有核心驗證服務）執行確定性檢核，
 * 並將結構化 issues / hint 回饋給自癒迴圈與 VeteranLesson 提煉器。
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

      // 同時接受 200 OK 與 422 Unprocessable Entity（常見確定性規則驗證回傳慣例）
      if (res.status !== 200 && res.status !== 422) {
        throw new RemoteTransportError(
          'REMOTE_VALIDATOR_HTTP_ERROR',
          `遠端驗證器 "${validatorName}" 回傳異常狀態碼 HTTP ${res.status}`,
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
            message: `遠端驗證器 "${validatorName}" 無法完成驗證（fail-closed）：${message}`,
            severity: 'error',
            hint: '請檢查遠端驗證服務連線狀態或回應格式後重試',
          },
        ],
      };
    }
  };
}
