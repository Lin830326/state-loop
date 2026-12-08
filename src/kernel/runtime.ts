import { Worker } from 'node:worker_threads';
import type { RuntimeLimits } from './types.ts';

/** 執行隔離圍欄攔截到非法操作或超時時拋出的錯誤 */
export class RuntimeSecurityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'RuntimeSecurityError';
    this.code = code;
  }
}

export interface IsolatedTransformRequest<TState = unknown> {
  /** 純狀態轉換函式表達式，簽章為 (state, params, actions) => nextState */
  sourceCode: string;
  state: TState;
  params: Record<string, unknown>;
  /** 已經過驗證固化的純函式映射，讓 Agent 可以組合呼叫 actions[name](state, params) */
  availableActions?: Record<string, string>;
  limits?: RuntimeLimits;
}

export const DEFAULT_TIMEOUT_MS = 1000;
export const DEFAULT_MAX_MEMORY_MB = 64;
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024; // 10 MiB

export interface IsolatedTransformResult<TState = unknown> {
  nextState: TState;
  durationMs: number;
  outputBytes: number;
}

export interface RuntimePermissionProbe {
  enforced: boolean;
  fsRead: boolean;
  fsWrite: boolean;
  child: boolean;
  worker: boolean;
}

/**
 * 執行期第 5 道防線 Worker 程式碼：
 * 1. Worker 啟動時帶 `--permission`（無 fs / 無 child_process / 無 worker 權限）
 * 2. 內部使用 `vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } })`
 * 3. 所有輸入與輸出都經過 JSON 字串跨越 realm，切斷任何原型鏈或閉包逃逸
 */
const ISOLATED_WORKER_SCRIPT = `
'use strict';
const { parentPort, workerData } = require('node:worker_threads');
const vm = require('node:vm');

function run() {
  if (
    !process.permission ||
    process.permission.has('fs.read') ||
    process.permission.has('fs.write') ||
    process.permission.has('child') ||
    process.permission.has('worker')
  ) {
    const err = new Error('Worker permission model 未正確啟用或具備非法權限');
    err.code = 'RUNTIME_PERMISSION_NOT_ENFORCED';
    throw err;
  }

  const { sourceCode, stateJson, paramsJson, actionSources, timeoutMs, maxOutputBytes } = workerData;
  const started = Date.now();

  const sandbox = Object.create(null);
  sandbox.__stateJson = stateJson;
  sandbox.__paramsJson = paramsJson;

  const ctx = vm.createContext(sandbox, {
    codeGeneration: { strings: false, wasm: false },
  });

  // 封鎖非確定性內建 API（Math.random / Date），確保純轉換可重跑與回歸驗證
  vm.runInContext(
    '(function() {' +
    '  function deny(api) {' +
    '    const e = new Error("禁止在確定性純轉換中使用 " + api + "，請改以確定性規則或透過 params 傳入");' +
    '    e.name = "DeterministicViolationError";' +
    '    e.code = "RUNTIME_NONDETERMINISTIC_API";' +
    '    throw e;' +
    '  }' +
    '  Object.defineProperty(Math, "random", { value: function() { deny("Math.random()"); }, writable: false, configurable: false });' +
    '  function BlockedDate() { deny("Date / new Date()"); }' +
    '  BlockedDate.now = function() { deny("Date.now()"); };' +
    '  BlockedDate.parse = function() { deny("Date.parse()"); };' +
    '  BlockedDate.UTC = function() { deny("Date.UTC()"); };' +
    '  Object.freeze(BlockedDate);' +
    '  Object.defineProperty(globalThis, "Date", { value: BlockedDate, writable: false, configurable: false });' +
    '  Object.freeze(Math);' +
    '})();',
    ctx,
    { timeout: timeoutMs },
  );

  // 在鎖死 realm 內注入安全且可處理循環參照的 structuredClone，確保 AI 產出的標準 JS 可用且 constructor 留在沙盒內
  vm.runInContext(
    '(function() {' +
    '  function cloneValue(val, seen) {' +
    '    if (val === null || typeof val !== "object") {' +
    '      if (typeof val === "function" || typeof val === "symbol") {' +
    '        const e = new Error("DataCloneError: function/symbol cannot be cloned");' +
    '        e.name = "DataCloneError";' +
    '        throw e;' +
    '      }' +
    '      return val;' +
    '    }' +
    '    if (seen.has(val)) return seen.get(val);' +
    '    if (Array.isArray(val)) {' +
    '      const arr = [];' +
    '      seen.set(val, arr);' +
    '      for (let i = 0; i < val.length; i++) {' +
    '        if (i in val) arr[i] = cloneValue(val[i], seen);' +
    '      }' +
    '      return arr;' +
    '    }' +
    '    if (val instanceof RegExp) {' +
    '      const re = new RegExp(val.source, val.flags);' +
    '      seen.set(val, re);' +
    '      return re;' +
    '    }' +
    '    if (val instanceof Map) {' +
    '      const m = new Map();' +
    '      seen.set(val, m);' +
    '      val.forEach(function(v, k) { m.set(cloneValue(k, seen), cloneValue(v, seen)); });' +
    '      return m;' +
    '    }' +
    '    if (val instanceof Set) {' +
    '      const s = new Set();' +
    '      seen.set(val, s);' +
    '      val.forEach(function(v) { s.add(cloneValue(v, seen)); });' +
    '      return s;' +
    '    }' +
    '    if (typeof ArrayBuffer !== "undefined" && val instanceof ArrayBuffer) {' +
    '      const copy = val.slice(0);' +
    '      seen.set(val, copy);' +
    '      return copy;' +
    '    }' +
    '    if (typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView(val)) {' +
    '      if (typeof DataView !== "undefined" && val instanceof DataView) {' +
    '        const dv = new DataView(val.buffer.slice(val.byteOffset, val.byteOffset + val.byteLength));' +
    '        seen.set(val, dv);' +
    '        return dv;' +
    '      }' +
    '      const TypedCtor = val.constructor;' +
    '      const ta = new TypedCtor(val.buffer.slice(val.byteOffset, val.byteOffset + val.byteLength));' +
    '      seen.set(val, ta);' +
    '      return ta;' +
    '    }' +
    '    const out = {};' +
    '    seen.set(val, out);' +
    '    const keys = Object.keys(val);' +
    '    for (let i = 0; i < keys.length; i++) {' +
    '      const k = keys[i];' +
    '      out[k] = cloneValue(val[k], seen);' +
    '    }' +
    '    return out;' +
    '  }' +
    '  function safeStructuredClone(value) {' +
    '    return cloneValue(value, new WeakMap());' +
    '  }' +
    '  Object.freeze(safeStructuredClone);' +
    '  Object.defineProperty(globalThis, "structuredClone", { value: safeStructuredClone, writable: false, configurable: false });' +
    '})();',
    ctx,
    { timeout: timeoutMs },
  );

  // 在鎖死 realm 內重新反序列化資料，確保連 state.constructor.constructor 都在鎖死 realm 裡
  vm.runInContext(
    'var __state = JSON.parse(__stateJson); var __params = JSON.parse(__paramsJson); delete __stateJson; delete __paramsJson;',
    ctx,
    { timeout: timeoutMs },
  );

  // 在同一個鎖死 realm 內建立可組合的已結晶 actions
  const actionEntries = [];
  for (const [name, code] of Object.entries(actionSources || {})) {
    actionEntries.push(JSON.stringify(name) + ': (' + code + ')');
  }
  const actionsLiteral = 'Object.freeze({' + actionEntries.join(',') + '})';
  vm.runInContext('var __actions = ' + actionsLiteral + ';', ctx, { timeout: timeoutMs });

  const invokeExpr =
    'JSON.stringify((function() {' +
    '  const fn = (' + sourceCode + ');' +
    '  if (typeof fn !== "function") { throw new TypeError("轉換程式必須是一個函式 (state, params, actions) => nextState"); }' +
    '  const out = fn(__state, __params, __actions);' +
    '  if (out === undefined || out === null || typeof out !== "object") { throw new TypeError("轉換函式必須回傳新狀態物件"); }' +
    '  return out;' +
    '})())';

  const resultJson = vm.runInContext(invokeExpr, ctx, { timeout: timeoutMs });
  if (typeof resultJson !== 'string') {
    const err = new Error('轉換函式未能序列化為有效 JSON 字串');
    err.code = 'RUNTIME_INVALID_OUTPUT';
    throw err;
  }
  const outputBytes = Buffer.byteLength(resultJson, 'utf8');
  if (outputBytes > maxOutputBytes) {
    const err = new Error(
      '轉換結果大小 (' + outputBytes + ' bytes) 超過上限 (' + maxOutputBytes + ' bytes)',
    );
    err.code = 'RUNTIME_OUTPUT_LIMIT_EXCEEDED';
    throw err;
  }
  parentPort.postMessage({
    ok: true,
    resultJson,
    outputBytes,
    durationMs: Date.now() - started,
  });
}

try {
  run();
} catch (err) {
  parentPort.postMessage({
    ok: false,
    errorName: err && err.name ? String(err.name) : 'Error',
    errorCode: err && err.code ? String(err.code) : 'RUNTIME_EXECUTION_ERROR',
    errorMessage: err && err.message ? String(err.message) : String(err),
  });
}
`;

interface WorkerResponsePayload {
  ok: boolean;
  resultJson?: string;
  outputBytes?: number;
  durationMs?: number;
  errorName?: string;
  errorCode?: string;
  errorMessage?: string;
}

const PERMISSION_PROBE_SCRIPT = `
'use strict';
const { parentPort } = require('node:worker_threads');
const perm = process.permission;
parentPort.postMessage({
  enforced: Boolean(perm),
  fsRead: perm ? perm.has('fs.read') : true,
  fsWrite: perm ? perm.has('fs.write') : true,
  child: perm ? perm.has('child') : true,
  worker: perm ? perm.has('worker') : true,
});
`;

/**
 * 探測隔離 Worker 是否確實啟用 Node Permission Model（--permission）且零權限。
 */
export async function probeRuntimePermissionModel(): Promise<RuntimePermissionProbe> {
  const worker = new Worker(PERMISSION_PROBE_SCRIPT, {
    eval: true,
    execArgv: ['--permission'],
  });
  try {
    return await new Promise<RuntimePermissionProbe>((resolvePromise, rejectPromise) => {
      worker.once('message', (msg: RuntimePermissionProbe) => resolvePromise(msg));
      worker.once('error', (err: Error) => rejectPromise(err));
      worker.once('exit', (code: number) => {
        if (code !== 0) {
          rejectPromise(new Error(`權限探測執行緒異常結束（exitCode=${code}）`));
        }
      });
    });
  } finally {
    await worker.terminate();
  }
}

/**
 * 零能力隔離執行引擎（ZeroCapabilityRuntime）：
 * 讓 Agent 撰寫的轉換函式「真的活在軟體內部執行」，同時完全無法碰觸檔案系統、網路、環境變數或卡死主執行緒。
 */
export async function executeIsolatedTransform<TState = unknown>(
  request: IsolatedTransformRequest<TState>,
): Promise<IsolatedTransformResult<TState>> {
  const timeoutMs = request.limits?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxMemoryMb = request.limits?.maxMemoryMb ?? DEFAULT_MAX_MEMORY_MB;
  const maxOutputBytes = request.limits?.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'timeoutMs 必須為正數');
  }
  if (!Number.isFinite(maxMemoryMb) || maxMemoryMb <= 0) {
    throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'maxMemoryMb 必須為正數');
  }
  if (!Number.isFinite(maxOutputBytes) || maxOutputBytes <= 0) {
    throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'maxOutputBytes 必須為正數');
  }

  const stateJson = JSON.stringify(request.state);
  const paramsJson = JSON.stringify(request.params ?? {});

  const worker = new Worker(ISOLATED_WORKER_SCRIPT, {
    eval: true,
    execArgv: ['--permission'],
    workerData: {
      sourceCode: request.sourceCode,
      stateJson,
      paramsJson,
      actionSources: request.availableActions ?? {},
      timeoutMs,
      maxOutputBytes,
    },
    resourceLimits: {
      maxOldGenerationSizeMb: maxMemoryMb,
      maxYoungGenerationSizeMb: Math.max(8, Math.floor(maxMemoryMb / 4)),
    },
  });

  let timer: NodeJS.Timeout | undefined;
  try {
    const payload = await new Promise<WorkerResponsePayload>((resolvePromise, rejectPromise) => {
      let settled = false;

      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        rejectPromise(
          new RuntimeSecurityError(
            'RUNTIME_TIMEOUT',
            `隔離執行超時（超過 ${timeoutMs}ms），已強制終止執行緒`,
          ),
        );
      }, timeoutMs + 150);

      worker.once('message', (msg: WorkerResponsePayload) => {
        if (settled) return;
        settled = true;
        resolvePromise(msg);
      });

      worker.once('error', (err: Error & { code?: string }) => {
        if (settled) return;
        settled = true;
        const isOom =
          err.code === 'ERR_WORKER_OUT_OF_MEMORY' ||
          /out of memory|heap limit/i.test(err.message);
        rejectPromise(
          new RuntimeSecurityError(
            isOom ? 'RUNTIME_MEMORY_LIMIT_EXCEEDED' : 'RUNTIME_WORKER_ERROR',
            isOom
              ? `隔離執行超出記憶體上限（${maxMemoryMb}MB）：${err.message}`
              : `隔離執行緒錯誤：${err.message}`,
          ),
        );
      });

      worker.once('exit', (code: number) => {
        if (settled) return;
        settled = true;
        rejectPromise(
          new RuntimeSecurityError(
            'RUNTIME_EXITED_UNEXPECTEDLY',
            `隔離執行緒異常結束（exitCode=${code}）`,
          ),
        );
      });
    });

    if (!payload.ok) {
      const code =
        payload.errorCode === 'ERR_SCRIPT_EXECUTION_TIMEOUT'
          ? 'RUNTIME_TIMEOUT'
          : payload.errorCode || 'RUNTIME_EXECUTION_ERROR';
      throw new RuntimeSecurityError(
        code,
        `${payload.errorName ?? 'Error'}: ${payload.errorMessage ?? '未知執行錯誤'}`,
      );
    }

    const rawResult = payload.resultJson ?? 'null';
    const outputBytes = payload.outputBytes ?? Buffer.byteLength(rawResult, 'utf8');
    if (outputBytes > maxOutputBytes) {
      throw new RuntimeSecurityError(
        'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
        `轉換結果大小 (${outputBytes} bytes) 超過上限 (${maxOutputBytes} bytes)`,
      );
    }

    const nextState = JSON.parse(rawResult) as TState;
    return {
      nextState,
      durationMs: payload.durationMs ?? 0,
      outputBytes,
    };
  } finally {
    if (timer) clearTimeout(timer);
    await worker.terminate();
  }
}
