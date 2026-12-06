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

export interface IsolatedTransformResult<TState = unknown> {
  nextState: TState;
  durationMs: number;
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
  const { sourceCode, stateJson, paramsJson, actionSources, timeoutMs } = workerData;
  const started = Date.now();

  const sandbox = Object.create(null);
  sandbox.__stateJson = stateJson;
  sandbox.__paramsJson = paramsJson;

  const ctx = vm.createContext(sandbox, {
    codeGeneration: { strings: false, wasm: false },
  });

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
  parentPort.postMessage({
    ok: true,
    resultJson,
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
  durationMs?: number;
  errorName?: string;
  errorCode?: string;
  errorMessage?: string;
}

/**
 * 零能力隔離執行引擎（ZeroCapabilityRuntime）：
 * 讓 Agent 撰寫的轉換函式「真的活在軟體內部執行」，同時完全無法碰觸檔案系統、網路、環境變數或卡死主執行緒。
 */
export async function executeIsolatedTransform<TState = unknown>(
  request: IsolatedTransformRequest<TState>,
): Promise<IsolatedTransformResult<TState>> {
  const timeoutMs = request.limits?.timeoutMs ?? 1000;
  const maxMemoryMb = request.limits?.maxMemoryMb ?? 64;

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

      worker.once('error', (err: Error) => {
        if (settled) return;
        settled = true;
        rejectPromise(
          new RuntimeSecurityError(
            'RUNTIME_WORKER_ERROR',
            `隔離執行緒錯誤：${err.message}`,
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

    const nextState = JSON.parse(payload.resultJson ?? 'null') as TState;
    return {
      nextState,
      durationMs: payload.durationMs ?? 0,
    };
  } finally {
    if (timer) clearTimeout(timer);
    await worker.terminate();
  }
}
