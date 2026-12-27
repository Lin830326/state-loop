import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import vm from 'node:vm';
import { types as utilTypes } from 'node:util';
import { hasOwnProcess, startSandboxWorker, takeSandboxSlot } from './sandbox-process.ts';
import type { SandboxWorker } from './sandbox-process.ts';
import type { RuntimeLimits } from './types.ts';

/** 雙 Sandbox 共存降級策略：預設 fail_closed，僅於外層已具容器/OS 沙盒且封鎖 Worker 時由呼叫端顯式開啟降級 */
export type SandboxFallbackMode = 'fail_closed' | 'vm_isolated_fallback';

/** 實際採用的隔離執行層級 */
export type SandboxExecutionMode = 'worker_permission' | 'vm_isolated_fallback';

/** 雙 Sandbox 環境共存探測報告 */
export interface SandboxCompatibilityReport {
  nodeVersion: string;
  outerPermissionModelActive: boolean;
  outerAllowsWorker: boolean;
  outerContainerHints: string[];
  innerWorkerPermissionSupported: boolean;
  innerWorkerZeroPrivilegeVerified: boolean;
  dualSandboxCoexistence:
    | 'full_dual_isolation'
    | 'outer_blocks_worker'
    | 'permission_flag_unavailable';
  recommendedFallbackMode: SandboxFallbackMode;
  activeFallbackMode: SandboxFallbackMode;
  probeDurationMs: number;
  diagnostics: string[];
  errorCode?: string;
  errorMessage?: string;
}

export interface ProbeSandboxOptions {
  /** 探測 Worker 逾時上限（預設 3000ms） */
  timeoutMs?: number;
  /** 覆寫檢查之目標降級策略（預設讀取 SL_SANDBOX_FALLBACK 或 fail_closed） */
  fallbackMode?: SandboxFallbackMode;
  /** 選配（測試與診斷用）：模擬外層沙盒封鎖 Worker 建立 */
  simulateOuterBlocksWorker?: boolean;
}

/** 執行隔離圍欄攔截到非法操作、二進位竄改或超時時拋出的錯誤 */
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
  /** 選配（測試與診斷用）：模擬外層沙盒封鎖 Worker 建立以驗證衝突診斷與降級路徑 */
  simulateOuterBlocksWorker?: boolean;
}

export const DEFAULT_TIMEOUT_MS = 1000;
export const DEFAULT_MAX_MEMORY_MB = 64;
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_JSON_DEPTH = 128;

/**
 * 迭代式 JSON 嵌套深度守衛（無遞迴、O(N)）：
 * 防止 30–72 KB 深層嵌套 JSON 觸發宿主端遞迴函式 RangeError 堆疊溢位。
 */
export function assertMaxJsonDepth(
  root: unknown,
  maxDepth = DEFAULT_MAX_JSON_DEPTH,
  label = 'input',
): void {
  if (root === null || typeof root !== 'object') return;
  const stack: Array<{ val: unknown; depth: number }> = [{ val: root, depth: 0 }];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur.depth > maxDepth) {
      throw new RuntimeSecurityError(
        'RUNTIME_INPUT_TOO_DEEP',
        `${label} 巢狀深度超過安全上限 (${maxDepth})`,
      );
    }
    const v = cur.val;
    if (v === null || typeof v !== 'object') continue;
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i += 1) {
        const item = v[i];
        if (item !== null && typeof item === 'object') {
          stack.push({ val: item, depth: cur.depth + 1 });
        }
      }
    } else {
      const obj = v as Record<string, unknown>;
      for (const k of Object.keys(obj)) {
        const child = obj[k];
        if (child !== null && typeof child === 'object') {
          stack.push({ val: child, depth: cur.depth + 1 });
        }
      }
    }
  }
}

/** 將 maxMemoryMb 量化至固定 16 MiB 級距桶位，杜絕傳入任意浮點數造成無界 Worker Isolate 洩漏 */
export function quantizeMemoryBucket(maxMemoryMb: number): number {
  const clamped = Math.min(1024, Math.max(16, maxMemoryMb));
  return Math.ceil(clamped / 16) * 16;
}

// ============================================================================
// 狀態大小上限：輸入與輸出用同一套量法，寫得出的狀態下一次一定讀得到
//   - 位元組：JSON 的 UTF-8 長度，與 maxOutputBytes 同單位
//   - 記憶體：依結構估算 Worker 解析後需要的 heap，Worker 的 resourceLimits 依此放大
// Worker 的 heap 不足時 V8 可能直接中止整個行程（resourceLimits 只是盡力攔截），
// 所以寧可高估 heap，超過估算上限就在送進 Worker 前拒絕。
// ============================================================================

/** 舊版本留下的超限狀態仍可讀入（最多為輸出上限的倍數），讓能縮小它的轉換得以執行 */
const STATE_SHRINK_FACTOR = 4;
/** 單一狀態的估算 heap 上限；10 MiB JSON 的最壞情形（全是空物件）約 800 MB */
const MAX_STATE_HEAP_MB = 1536;
const MAX_INPUT_HEAP_MB = 2560;
const MB_BYTES = 1024 * 1024;

const SHRINK_HINT =
  '請提交能縮小狀態的轉換或 mergePatch，或用 sl_undo（kernel.undo）回到較早的版本；函式庫呼叫端也可調高 maxOutputBytes';

/** 依結構估算 JSON 值在 Worker 內（含一次複製與序列化）占用的 heap bytes */
function estimateJsonHeapBytes(root: unknown): number {
  let total = 0;
  const keys = new Set<string>();
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const v = stack.pop();
    if (typeof v === 'string') total += 24 + v.length * 4;
    if (v === null || typeof v !== 'object') continue;
    if (Array.isArray(v)) {
      total += 100 + v.length * 32;
      for (const item of v) stack.push(item);
      continue;
    }
    total += 200;
    for (const k of Object.keys(v)) {
      total += 32;
      // 沒見過的鍵名會另外占用字串與 hidden class
      if (!keys.has(k)) {
        keys.add(k);
        total += 400 + k.length * 4;
      }
      stack.push((v as Record<string, unknown>)[k]);
    }
  }
  return total;
}

/**
 * 檢查一份狀態寫入後能否再被讀取；轉換輸出與初始狀態共用。
 * @param code 超過大小上限時的錯誤碼
 */
export function assertStateWithinLimits(
  state: unknown,
  options: { maxOutputBytes?: number; code?: string; label?: string; jsonBytes?: number; hint?: string } = {},
): void {
  const maxBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
  const code = options.code ?? 'RUNTIME_INPUT_LIMIT_EXCEEDED';
  const label = options.label ?? 'state';
  const hint = options.hint ?? SHRINK_HINT;
  assertMaxJsonDepth(state, DEFAULT_MAX_JSON_DEPTH, label);
  const bytes = options.jsonBytes ?? Buffer.byteLength(JSON.stringify(state) ?? '', 'utf8');
  if (bytes > maxBytes) {
    throw new RuntimeSecurityError(code, `${label} 大小 (${bytes} bytes) 超過上限 (${maxBytes} bytes)；${hint}`);
  }
  if (estimateJsonHeapBytes(state) > MAX_STATE_HEAP_MB * MB_BYTES) {
    throw new RuntimeSecurityError(
      code,
      `${label} 的物件與欄位數量過多（解析約需超過 ${MAX_STATE_HEAP_MB} MB 記憶體）；${hint}`,
    );
  }
}

/** 序列化並檢查送進 Worker 的輸入，回傳 Worker 需要的 heap 上限 */
export function prepareWorkerInput(input: {
  state: unknown;
  params: unknown;
  maxMemoryMb: number;
  maxOutputBytes: number;
}): { stateJson: string; paramsJson: string; heapMb: number; inputHeapMb: number } {
  assertMaxJsonDepth(input.state, DEFAULT_MAX_JSON_DEPTH, 'state');
  assertMaxJsonDepth(input.params ?? {}, DEFAULT_MAX_JSON_DEPTH, 'params');
  const stateJson = JSON.stringify(input.state);
  const paramsJson = JSON.stringify(input.params ?? {});

  const cap = Math.max(input.maxOutputBytes, DEFAULT_MAX_OUTPUT_BYTES);
  for (const [label, json, limit] of [
    ['state', stateJson, cap * STATE_SHRINK_FACTOR],
    ['params', paramsJson, cap],
  ] as const) {
    const bytes = Buffer.byteLength(json ?? '', 'utf8');
    if (bytes > limit) {
      throw new RuntimeSecurityError(
        'RUNTIME_INPUT_LIMIT_EXCEEDED',
        `${label} 大小 (${bytes} bytes) 超過上限 (${limit} bytes)；` +
          (label === 'state' ? SHRINK_HINT : '請分批提交'),
      );
    }
  }

  const inputHeapMb = Math.ceil(
    (estimateJsonHeapBytes(input.state) + estimateJsonHeapBytes(input.params ?? {})) / MB_BYTES,
  );
  if (inputHeapMb > MAX_INPUT_HEAP_MB) {
    throw new RuntimeSecurityError(
      'RUNTIME_INPUT_LIMIT_EXCEEDED',
      `state 加 params 的物件與欄位數量過多（解析約需 ${inputHeapMb} MB，上限 ${MAX_INPUT_HEAP_MB} MB）；` +
        '請分批提交，或用 sl_undo（kernel.undo）回到較早的版本',
    );
  }
  // maxMemoryMb 是轉換本身的額度；另加輸入（含餘裕）與輸出序列化所需
  const outputHeadroomMb = Math.ceil((input.maxOutputBytes * 6) / MB_BYTES);
  const heapMb = Math.ceil(Math.min(1024, Math.max(16, input.maxMemoryMb)) + inputHeapMb * 2 + outputHeadroomMb);
  return { stateJson, paramsJson, heapMb, inputHeapMb };
}

/** Worker 的 heap 上限同樣量化到 16 MiB 級距，但不受 maxMemoryMb 的 1024 上限限制 */
export function workerHeapBucket(heapMb: number): number {
  return Math.ceil(Math.max(16, heapMb) / 16) * 16;
}

/** 解析沙盒回傳的 JSON，並確認它能再當作下一次的輸入 */
export function parseSandboxResult(resultJson: string, maxOutputBytes: number): { value: unknown; outputBytes: number } {
  const outputBytes = Buffer.byteLength(resultJson, 'utf8');
  if (outputBytes > maxOutputBytes) {
    throw new RuntimeSecurityError(
      'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
      `轉換結果大小 (${outputBytes} bytes) 超過上限 (${maxOutputBytes} bytes)；${SHRINK_HINT}`,
    );
  }
  const value: unknown = JSON.parse(resultJson);
  try {
    assertStateWithinLimits(value, {
      maxOutputBytes,
      jsonBytes: outputBytes,
      code: 'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
      label: 'nextState',
    });
  } catch (err) {
    if (err instanceof RuntimeSecurityError && err.code === 'RUNTIME_INPUT_TOO_DEEP') {
      throw new RuntimeSecurityError('RUNTIME_OUTPUT_LIMIT_EXCEEDED', err.message);
    }
    throw err;
  }
  return { value, outputBytes };
}

/**
 * 沙盒內的序列化器原始碼（在 guest 程式執行前求值）。超大字串若讓 JSON.stringify 攤平會是單次配置，
 * 因此邊走邊扣預算；扣的量一定不高於真正輸出的長度（被省略的屬性不算）。
 */
export const BOUNDED_STRINGIFY_SOURCE =
  '(function() {' +
  '  const _stringify = JSON.stringify;' +
  '  const _isArray = Array.isArray;' +
  '  const _Array = Array;' +
  '  const _String = String;' +
  '  const _Error = Error;' +
  '  const _create = Object.create;' +
  '  const _protoOf = Object.getPrototypeOf;' +
  '  const _setProto = Object.setPrototypeOf;' +
  '  const _keys = Object.keys;' +
  '  const _objectProto = Object.prototype;' +
  '  const _bind = Function.prototype.call.bind(Function.prototype.bind, Function.prototype.call);' +
  '  const _descriptor = Object.getOwnPropertyDescriptor;' +
  '  const _tagKey = Symbol.toStringTag;' +
  '  const _tag = _bind(Object.prototype.toString);' +
  '  const _stringData = _bind(String.prototype.valueOf);' +
  '  const _isRaw = JSON.isRawJSON || function() { return false; };' +
  // 只有真正的字串物件才有內部字串；instanceof 會被原型騙過。
  // 一般物件也可能有 length 欄位：先看屬性描述排除，逐一拋例外會慢到超時
  '  const isBoxedString = function(v) {' +
  '    if (v === null || _isArray(v)) return false;' +
  '    try {' +
  '      const d = _descriptor(v, "length");' +
  '      if (d === undefined || d.writable !== false || d.enumerable || d.configurable) return false;' +
  '      _stringData(v);' +
  '      return true;' +
  '    } catch { return false; }' +
  '  };' +
  '  const NOT_PLAIN = _create(null);' +
  // 大陣列逐項呼叫 replacer 很慢（會擠掉轉換的時限）：先抄成純資料並扣預算，再走原生快速路徑。
  // 抄寫時每個值只讀一次，getter 或 Proxy 第二次才回傳的巨大內容進不了序列化。
  '  return function(value, limit) {' +
  '    let left = limit;' +
  '    let objects = 0;' +
  '    let props = 0;' +
  '    const copyPlain = function(v, depth) {' +
  '      const t = typeof v;' +
  '      if (t === "string") return (left -= v.length + 2) < 0 ? NOT_PLAIN : v;' +
  '      if (v === null || t === "number" || t === "boolean") return (left -= 1) < 0 ? NOT_PLAIN : v;' +
  '      if (t !== "object" || depth > 200 || ++objects > 100000 || v.toJSON !== undefined || _isRaw(v)) return NOT_PLAIN;' +
  '      left -= 1;' +
  '      if (_isArray(v)) {' +
  '        const n = v.length;' +
  '        if ((left -= n) < 0) return NOT_PLAIN;' +
  // 沒有原型：被動過手腳的 Array.prototype（索引存取子、toJSON）影響不到這份抄本
  '        const out = _setProto(new _Array(n), null);' +
  '        for (let i = 0; i < n; i++) {' +
  '          const item = v[i];' +
  '          if (typeof item === "number") { left -= 1; out[i] = item; continue; }' +
  '          const c = item === undefined ? null : copyPlain(item, depth + 1);' +
  '          if (c === NOT_PLAIN) return NOT_PLAIN;' +
  '          out[i] = c;' +
  '        }' +
  '        return left < 0 ? NOT_PLAIN : out;' +
  '      }' +
  '      const proto = _protoOf(v);' +
  // 原型被換掉的 Number、String 物件仍有內部值
  '      if ((proto !== _objectProto && proto !== null) || v[_tagKey] !== undefined || _tag(v) !== "[object Object]") return NOT_PLAIN;' +
  '      const keys = _keys(v);' +
  '      if ((props += keys.length) > 500000) return NOT_PLAIN;' +
  '      const out = _create(null);' +
  '      for (let i = 0; i < keys.length; i++) {' +
  '        const item = v[keys[i]];' +
  '        if (item === undefined || typeof item === "symbol" || (typeof item === "function" && item.toJSON === undefined)) continue;' +
  '        if ((left -= keys[i].length + 4) < 0) return NOT_PLAIN;' +
  '        const c = copyPlain(item, depth + 1);' +
  '        if (c === NOT_PLAIN) return NOT_PLAIN;' +
  '        out[keys[i]] = c;' +
  '      }' +
  '      return out;' +
  '    };' +
  // 抄寫多讀的欄位（原型、toStringTag）可能拋錯，JSON.stringify 不會讀：交給它決定
  '    let plain = NOT_PLAIN;' +
  '    try { plain = copyPlain(value, 0); } catch {}' +
  '    if (plain !== NOT_PLAIN) return _stringify(plain);' +
  '    let budget = limit;' +
  '    let root = true;' +
  '    return _stringify(value, function(key, v) {' +
  '      if (typeof v === "object" && isBoxedString(v)) v = _String(v);' +
  '      const t = typeof v;' +
  '      const omitted = t === "undefined" || t === "function" || t === "symbol";' +
  '      if (root) root = false;' +
  '      else if (_isArray(this)) budget -= 1;' +
  '      else if (omitted) return v;' +
  '      else budget -= key.length + 4;' +
  '      budget -= t === "string" ? v.length + 2 : t === "object" && _isRaw(v) ? v.rawJSON.length : 1;' +
  '      if (budget < 0) {' +
  '        const e = new _Error("轉換結果超過上限 (" + limit + " bytes)");' +
  '        e.code = "RUNTIME_OUTPUT_LIMIT_EXCEEDED";' +
  '        throw e;' +
  '      }' +
  '      return v;' +
  '    });' +
  '  };' +
  '})()';

/** 依 Node 版本回傳對應權限模型旗標（Node >= 23.5 / 24 用 --permission；Node 22.13+ LTS 用 --experimental-permission） */
export function getNodePermissionExecArgv(): string[] {
  const parts = process.versions.node.split('.');
  const major = Number.parseInt(parts[0] ?? '24', 10);
  const minor = Number.parseInt(parts[1] ?? '0', 10);
  if (major >= 24 || (major === 23 && minor >= 5)) {
    return ['--permission'];
  }
  return ['--experimental-permission'];
}

export interface IsolatedTransformResult<TState = unknown> {
  nextState: TState;
  durationMs: number;
  outputBytes: number;
  /** 本次實際採用的隔離執行層級（預設為 worker_permission） */
  executionMode?: SandboxExecutionMode;
}

export interface RuntimePermissionProbe {
  enforced: boolean;
  fsRead: boolean;
  fsWrite: boolean;
  child: boolean;
  worker: boolean;
}

// ============================================================================
// Tier-0 預熱 W3C WebAssembly 結晶反射引擎（零宿主 I/O、微秒級純標量 ABI）
// ============================================================================

export type WasmFieldAbi =
  | 'int'
  | 'bool'
  | 'date'
  | { kind: 'decimal'; scale: number }
  | { kind: 'opinion' }
  | { kind: 'record'; fields: Array<{ name: string; type: WasmFieldAbi }> };

export interface WasmInputBindingSpec {
  name: string;
  paramKey: string;
  type: WasmFieldAbi;
}

export interface WasmOutputBindingSpec {
  name: string;
  statePath: string;
  type: WasmFieldAbi;
}

/** 零浮點誤差：將數值或十進位字串精確轉換為定點 BigInt（scale 位小數） */
export function decimalToScaledBigInt(value: number | string, scale: number): bigint {
  const raw = typeof value === 'number' ? value.toFixed(scale) : value.trim();
  const match = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(raw);
  if (!match) {
    throw new RuntimeSecurityError('E_WASM_INVALID_DECIMAL', `無效的定點數值："${raw}"`);
  }
  const sign = match[1] === '-' ? -1n : 1n;
  const intPart = match[2];
  const fracPart = match[3] ?? '';
  if (fracPart.length > scale) {
    const extra = fracPart.slice(scale);
    if (!/^0*$/.test(extra)) {
      throw new RuntimeSecurityError(
        'E_WASM_DECIMAL_PRECISION',
        `定點數值 "${raw}" 小數位數超過允許精度 scale=${scale}`,
      );
    }
  }
  const paddedFrac = fracPart.slice(0, scale).padEnd(scale, '0');
  return sign * BigInt(intPart + paddedFrac);
}

/** 將定點 BigInt 精確還原為十進位數字（保留精確小數位） */
export function scaledBigIntToNumber(scaled: bigint, scale: number): number {
  if (scale <= 0) return Number(scaled);
  const negative = scaled < 0n;
  const abs = negative ? -scaled : scaled;
  const str = abs.toString().padStart(scale + 1, '0');
  const intPart = str.slice(0, str.length - scale);
  const fracPart = str.slice(str.length - scale);
  return Number(`${negative ? '-' : ''}${intPart}.${fracPart}`);
}

function dateToEpochDaysBigInt(value: unknown): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isInteger(value)) return BigInt(value);
  if (typeof value === 'string') {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value.trim());
    if (m) {
      const utcMs = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
      return BigInt(Math.floor(utcMs / 86_400_000));
    }
  }
  throw new RuntimeSecurityError('E_WASM_INVALID_DATE', `無效的日期值：${String(value)}`);
}

/** 依據 A-Lang Ω WASM ABI 規則，將輸入值遞迴攤平為 i64 (BigInt) 參數陣列 */
export function flattenWasmValue(value: unknown, abi: WasmFieldAbi, out: bigint[]): void {
  if (abi === 'int') {
    if (typeof value === 'bigint') {
      out.push(value);
      return;
    }
    if (typeof value !== 'number' || !Number.isInteger(value)) {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', `預期整數輸入，實得：${String(value)}`);
    }
    out.push(BigInt(value));
    return;
  }
  if (abi === 'bool') {
    if (typeof value !== 'boolean') {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', `預期布林輸入，實得：${String(value)}`);
    }
    out.push(value ? 1n : 0n);
    return;
  }
  if (abi === 'date') {
    out.push(dateToEpochDaysBigInt(value));
    return;
  }
  if (abi.kind === 'decimal') {
    if (typeof value !== 'number' && typeof value !== 'string') {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', `預期定點數輸入，實得：${String(value)}`);
    }
    out.push(decimalToScaledBigInt(value, abi.scale));
    return;
  }
  if (abi.kind === 'opinion') {
    const op = value as Record<string, unknown> | null;
    if (!op || typeof op !== 'object') {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', '預期 opinion 物件輸入');
    }
    out.push(
      BigInt(Number(op.b)),
      BigInt(Number(op.d)),
      BigInt(Number(op.u)),
      BigInt(Number(op.a)),
    );
    return;
  }
  if (abi.kind === 'record') {
    const rec = value as Record<string, unknown> | null;
    if (!rec || typeof rec !== 'object') {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', '預期 record 物件輸入');
    }
    for (const f of abi.fields) {
      flattenWasmValue(rec[f.name], f.type, out);
    }
  }
}

function decodeWasmLeaf(raw: bigint, abi: WasmFieldAbi): unknown {
  if (abi === 'int') return Number(raw);
  if (abi === 'bool') return raw !== 0n;
  if (abi === 'date') {
    const ms = Number(raw) * 86_400_000;
    return new Date(ms).toISOString().slice(0, 10);
  }
  if (typeof abi === 'object' && abi.kind === 'decimal') {
    return scaledBigIntToNumber(raw, abi.scale);
  }
  return Number(raw);
}

/**
 * Tier-0 零能力 WebAssembly 結晶反射執行池（WasmReflexPool）：
 *   - 實例化時傳入空 imports 物件 `{}`，物理上 0 宿主 I/O 能力
 *   - 每次載入強制驗證 SHA-256，任何 1-bit 二進位翻轉即拋出 E_WASM_INTEGRITY_MISMATCH
 *   - 預編譯 WebAssembly.Instance 常駐記憶體快取，單次轉換延遲達微秒級
 */
export class WasmReflexPool {
  private readonly instances = new Map<string, WebAssembly.Instance>();

  private getOrInstantiate(wasmBytes: Uint8Array, expectedSha256: string): WebAssembly.Instance {
    const actualSha256 = createHash('sha256').update(wasmBytes).digest('hex');
    if (actualSha256 !== expectedSha256) {
      throw new RuntimeSecurityError(
        'E_WASM_INTEGRITY_MISMATCH',
        `WASM 二進位完整性校驗失敗（預期 ${expectedSha256.slice(0, 12)}...，實得 ${actualSha256.slice(0, 12)}...），疑似遭位元翻轉竄改`,
      );
    }
    const cached = this.instances.get(actualSha256);
    if (cached) return cached;

    const mod = new WebAssembly.Module(new Uint8Array(wasmBytes));
    const instance = new WebAssembly.Instance(mod, {});
    this.instances.set(actualSha256, instance);
    return instance;
  }

  /** 執行 WASM 匯出之 `check_<unitName>` 規則或記憶驗證 */
  runCheck(params: {
    wasmBytes: Uint8Array;
    expectedSha256: string;
    unitName: string;
    inputSchema: Array<{ name: string; type: WasmFieldAbi }>;
    input: Record<string, unknown>;
  }): { ok: boolean; durationMs: number } {
    const started = performance.now();
    const instance = this.getOrInstantiate(params.wasmBytes, params.expectedSha256);
    const fn = instance.exports[`check_${params.unitName}`] as
      | ((...args: bigint[]) => number)
      | undefined;
    if (typeof fn !== 'function') {
      throw new RuntimeSecurityError(
        'E_WASM_EXPORT_MISSING',
        `WASM 模組缺少匯出函式 "check_${params.unitName}"`,
      );
    }
    const flatArgs: bigint[] = [];
    for (const field of params.inputSchema) {
      flattenWasmValue(params.input[field.name], field.type, flatArgs);
    }
    const ok = fn(...flatArgs) === 1;
    return { ok, durationMs: performance.now() - started };
  }

  /** 執行 WASM 匯出之 `transform_<transformName>__ok` 與各輸出葉欄位 */
  runTransform(params: {
    wasmBytes: Uint8Array;
    expectedSha256: string;
    transformName: string;
    inputSchema: WasmInputBindingSpec[];
    outputSchema: WasmOutputBindingSpec[];
    inputParams: Record<string, unknown>;
  }): { ok: boolean; outputs: Record<string, unknown>; durationMs: number } {
    const started = performance.now();
    const instance = this.getOrInstantiate(params.wasmBytes, params.expectedSha256);
    const okFn = instance.exports[`transform_${params.transformName}__ok`] as
      | ((...args: bigint[]) => number)
      | undefined;
    if (typeof okFn !== 'function') {
      throw new RuntimeSecurityError(
        'E_WASM_EXPORT_MISSING',
        `WASM 模組缺少匯出函式 "transform_${params.transformName}__ok"`,
      );
    }

    const flatArgs: bigint[] = [];
    for (const field of params.inputSchema) {
      flattenWasmValue(params.inputParams[field.paramKey], field.type, flatArgs);
    }

    const ok = okFn(...flatArgs) === 1;
    if (!ok) {
      return { ok: false, outputs: {}, durationMs: performance.now() - started };
    }

    const outputs: Record<string, unknown> = {};
    const readOutputField = (prefix: string, abi: WasmFieldAbi): unknown => {
      if (typeof abi === 'object' && abi.kind === 'record') {
        const rec: Record<string, unknown> = {};
        for (const f of abi.fields) {
          rec[f.name] = readOutputField(`${prefix}__${f.name}`, f.type);
        }
        return rec;
      }
      if (typeof abi === 'object' && abi.kind === 'opinion') {
        const readComp = (c: string): number => {
          const fn = instance.exports[`transform_${params.transformName}__${prefix}__${c}`] as
            | ((...args: bigint[]) => bigint)
            | undefined;
          if (typeof fn !== 'function') {
            throw new RuntimeSecurityError(
              'E_WASM_EXPORT_MISSING',
              `WASM 模組缺少 opinion 輸出函式 "transform_${params.transformName}__${prefix}__${c}"`,
            );
          }
          return Number(fn(...flatArgs));
        };
        return { b: readComp('b'), d: readComp('d'), u: readComp('u'), a: readComp('a') };
      }
      const fn = instance.exports[`transform_${params.transformName}__${prefix}`] as
        | ((...args: bigint[]) => bigint)
        | undefined;
      if (typeof fn !== 'function') {
        throw new RuntimeSecurityError(
          'E_WASM_EXPORT_MISSING',
          `WASM 模組缺少輸出函式 "transform_${params.transformName}__${prefix}"`,
        );
      }
      return decodeWasmLeaf(fn(...flatArgs), abi);
    };

    for (const outField of params.outputSchema) {
      outputs[outField.name] = readOutputField(outField.name, outField.type);
    }

    return { ok: true, outputs, durationMs: performance.now() - started };
  }

  clear(): void {
    this.instances.clear();
  }
}

// ============================================================================
// Tier-1 常駐預熱 ZeroCapabilityWorkerPool（--permission + 確定性封鎖 + 安全 structuredClone）
// ============================================================================

/**
 * ArrayBuffer / TypedArray 的配置不算進 V8 heap，resourceLimits 擋不住；在沙盒 realm 內
 * 以「單次執行累計位元組預算」把關。原始建構子換成 Proxy 後 guest 取不到原物；
 * 不經全域建構子的原生配置（slice / toSorted / transfer…）另行包裝。
 */
const LOCKED_VM_MEMORY_GUARD_SCRIPT = String.raw`
(function (limitBytes) {
  'use strict';
  const _construct = Reflect.construct;
  const _apply = Reflect.apply;
  const _define = Object.defineProperty;
  const _getProto = Object.getPrototypeOf;
  const _getDesc = Object.getOwnPropertyDescriptor;
  const _Proxy = Proxy;
  const _Error = Error;
  const _TypeError = TypeError;
  const _floor = Math.floor;
  const _iterator = Symbol.iterator;
  let remaining = limitBytes;

  function charge(bytes) {
    if (!(bytes > 0)) return;
    if (bytes > remaining) {
      const e = new _Error('二進位緩衝區配置超過記憶體上限（累計 ' + limitBytes + ' bytes）');
      e.name = 'MemoryLimitError';
      e.code = 'RUNTIME_MEMORY_LIMIT_EXCEEDED';
      throw e;
    }
    remaining -= bytes;
  }

  function replace(obj, name, value) {
    _define(obj, name, { value: value, writable: true, configurable: true, enumerable: false });
  }
  function getter(proto, name) {
    return _getDesc(proto, name).get;
  }
  function wrap(obj, name, cost) {
    const original = obj[name];
    if (typeof original !== 'function') return;
    replace(obj, name, {
      [name](...args) {
        charge(cost(this, args));
        return _apply(original, this, args);
      },
    }[name]);
  }

  const taProto = _getProto(Int8Array).prototype;
  const taLength = getter(taProto, 'length');
  const taTag = getter(taProto, Symbol.toStringTag);
  const bufferGetters = [getter(ArrayBuffer.prototype, 'byteLength')];
  if (typeof SharedArrayBuffer === 'function') {
    bufferGetters.push(getter(SharedArrayBuffer.prototype, 'byteLength'));
  }
  function isBuffer(value) {
    for (let i = 0; i < bufferGetters.length; i++) {
      try {
        _apply(bufferGetters[i], value, []);
        return true;
      } catch (_) {}
    }
    return false;
  }

  function guard(name, construct) {
    const Original = globalThis[name];
    const Guarded = new _Proxy(Original, { construct: construct });
    replace(Original.prototype, 'constructor', Guarded);
    replace(globalThis, name, Guarded);
  }

  const bytesPerElement = Object.create(null);
  const typedNames = [
    'Int8Array', 'Uint8Array', 'Uint8ClampedArray', 'Int16Array', 'Uint16Array', 'Int32Array',
    'Uint32Array', 'Float16Array', 'Float32Array', 'Float64Array', 'BigInt64Array', 'BigUint64Array',
  ];
  function constructTyped(bpe, target, args, newTarget) {
    const source = args[0];
    if (source === null || (typeof source !== 'object' && typeof source !== 'function')) {
      const n = source === undefined ? 0 : +source;
      charge(n * bpe);
      return _construct(target, [n], newTarget);
    }
    if (isBuffer(source)) return _construct(target, args, newTarget);
    if (_apply(taTag, source, []) !== undefined) {
      charge(_apply(taLength, source, []) * bpe);
      return _construct(target, [source], newTarget);
    }
    // 類陣列與可迭代物件可能謊報長度或永不結束：自行走訪、先計量再配置
    const method = source[_iterator];
    let items = source;
    let n = 0;
    if (method !== undefined && method !== null) {
      if (typeof method !== 'function') throw new _TypeError('Symbol.iterator 不是函式');
      items = [];
      for (const value of { [_iterator]: () => _apply(method, source, []) }) {
        charge(bpe);
        items[n++] = value;
      }
    } else {
      const length = +source.length;
      n = length > 0 ? _floor(length) : 0;
      charge(n * bpe);
    }
    const out = _construct(target, [n], newTarget);
    for (let i = 0; i < n; i++) out[i] = items[i];
    return out;
  }
  for (let i = 0; i < typedNames.length; i++) {
    const name = typedNames[i];
    if (typeof globalThis[name] !== 'function') continue;
    const bpe = globalThis[name].BYTES_PER_ELEMENT;
    bytesPerElement[name] = bpe;
    if (name === 'Uint8Array') {
      wrap(globalThis[name], 'fromBase64', (_, args) => ('' + args[0]).length);
      wrap(globalThis[name], 'fromHex', (_, args) => ('' + args[0]).length);
    }
    guard(name, (target, args, newTarget) => constructTyped(bpe, target, args, newTarget));
  }
  // species 可被 guest 改掉而退回內建建構子，所以複製型方法自己也要計量
  const copyCost = (self) => {
    const tag = _apply(taTag, self, []);
    return tag === undefined ? 0 : _apply(taLength, self, []) * bytesPerElement[tag];
  };
  for (const name of ['slice', 'map', 'filter', 'toSorted', 'toReversed', 'with']) {
    wrap(taProto, name, copyCost);
  }

  function guardBuffer(name) {
    if (typeof globalThis[name] !== 'function') return;
    const proto = globalThis[name].prototype;
    const byteLength = getter(proto, 'byteLength');
    const size = (self) => _apply(byteLength, self, []);
    // 長度引數只轉型一次，避免 valueOf 兩次回傳不同值
    const resized = (self, args) => {
      if (args[0] === undefined) return size(self);
      args[0] = +args[0];
      return args[0];
    };
    const grown = (self, args) => resized(self, args) - size(self);
    wrap(proto, 'slice', size);
    wrap(proto, 'transfer', resized);
    wrap(proto, 'transferToFixedLength', resized);
    wrap(proto, 'resize', grown);
    wrap(proto, 'grow', grown);
    guard(name, (target, args, newTarget) => {
      const length = args[0] === undefined ? 0 : +args[0];
      charge(length);
      return _construct(target, args.length > 1 ? [length, args[1]] : [length], newTarget);
    });
  }
  guardBuffer('ArrayBuffer');
  guardBuffer('SharedArrayBuffer');

  // 沙盒禁止 wasm 編譯，WebAssembly 只剩配置線性記憶體的用途
  replace(globalThis, 'WebAssembly', Object.freeze({ Memory: function () { charge(Infinity); } }));
})
`;

/**
 * 執行期第 5 道防線常駐 Worker 程式碼：
 *   1. Worker 啟動時強制帶 `--permission` 且檢查零 fs/child/worker 權限
 *   2. 每次請求皆建立全新鎖死 `vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } })`
 *   3. 封鎖非確定性 API（Math.random / Date）並注入鎖死 Realm 內支援循環參照之 safeStructuredClone
 *   4. 強制檢核 UTF-8 輸出上限 maxOutputBytes，所有進出資料純 JSON 跨越 Realm
 */
const POOLED_ISOLATED_WORKER_SCRIPT = `
'use strict';
const { parentPort } = require('node:worker_threads');
const { types: utilTypes } = require('node:util');
const vm = require('node:vm');

function rejectDynamicImport() {
  const e = new Error('禁止在零能力沙盒中使用動態 import()');
  e.name = 'DeterministicViolationError';
  e.code = 'RUNTIME_NONDETERMINISTIC_API';
  throw e;
}

// 捕獲任何沙盒內企圖逃逸的非同步未處理拒絕（例如動態 import()），禁止將錯誤洩漏並拖垮主行程
process.on('unhandledRejection', () => {
  // 標記並吞下閒置期間的孤立微任務拒絕；由同步入口與 importModuleDynamically 把關
});
process.on('uncaughtException', () => {
  process.exit(1);
});

function readSafeOwnStringProp(obj, prop) {
  const desc = Object.getOwnPropertyDescriptor(obj, prop);
  return desc && 'value' in desc && typeof desc.value === 'string' ? desc.value : undefined;
}

function extractSafeHostError(err) {
  if (utilTypes.isNativeError(err)) {
    const code = readSafeOwnStringProp(err, 'code');
    const name = readSafeOwnStringProp(err, 'name') || (err instanceof Error ? err.name : 'Error');
    const message = readSafeOwnStringProp(err, 'message') || 'Execution error';
    return {
      errorName: name || 'Error',
      errorCode: code || 'RUNTIME_EXECUTION_ERROR',
      errorMessage: message,
    };
  }
  return {
    errorName: 'Error',
    errorCode: 'RUNTIME_EXECUTION_ERROR',
    errorMessage: 'Guest threw a non-Error value',
  };
}

parentPort.on('message', (req) => {
  const { id, sourceCode, stateJson, paramsJson, actionSources, timeoutMs, maxOutputBytes, maxMemoryMb } = req;
  const started = performance.now();
  let ctx = null;
  try {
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

    const sandbox = Object.create(null);
    ctx = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
      microtaskMode: 'afterEvaluate',
    });

    // 封鎖非確定性與非同步逃逸 API（Math.random / Date / FinalizationRegistry）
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
      '  if (typeof FinalizationRegistry !== "undefined") {' +
      '    function BlockedFR() { deny("FinalizationRegistry"); }' +
      '    Object.freeze(BlockedFR);' +
      '    Object.defineProperty(globalThis, "FinalizationRegistry", { value: BlockedFR, writable: false, configurable: false });' +
      '  }' +
      '  if (typeof Promise !== "undefined") {' +
      '    if (Promise.prototype) {' +
      '      Object.defineProperty(Promise.prototype, "then", { value: function() { deny("Promise.prototype.then"); }, writable: false, configurable: false });' +
      '      Object.defineProperty(Promise.prototype, "catch", { value: function() { deny("Promise.prototype.catch"); }, writable: false, configurable: false });' +
      '      Object.defineProperty(Promise.prototype, "finally", { value: function() { deny("Promise.prototype.finally"); }, writable: false, configurable: false });' +
      '    }' +
      '    function BlockedPromise() { deny("Promise"); }' +
      '    BlockedPromise.resolve = function() { deny("Promise.resolve()"); };' +
      '    BlockedPromise.reject = function() { deny("Promise.reject()"); };' +
      '    BlockedPromise.all = function() { deny("Promise.all()"); };' +
      '    BlockedPromise.race = function() { deny("Promise.race()"); };' +
      '    BlockedPromise.any = function() { deny("Promise.any()"); };' +
      '    BlockedPromise.allSettled = function() { deny("Promise.allSettled()"); };' +
      '    BlockedPromise.withResolvers = function() { deny("Promise.withResolvers()"); };' +
      '    Object.freeze(BlockedPromise);' +
      '    Object.defineProperty(globalThis, "Promise", { value: BlockedPromise, writable: false, configurable: false });' +
      '  }' +
      '  if (typeof queueMicrotask !== "undefined") {' +
      '    Object.defineProperty(globalThis, "queueMicrotask", { value: function() { deny("queueMicrotask()"); }, writable: false, configurable: false });' +
      '  }' +
      '  Object.freeze(Math);' +
      '})();',
      ctx,
      { timeout: timeoutMs },
    );

    // 在鎖死 realm 內注入安全且支援循環參照的 structuredClone，確保 constructor 留在沙盒內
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

    vm.runInContext(${JSON.stringify(LOCKED_VM_MEMORY_GUARD_SCRIPT)}, ctx, { timeout: timeoutMs })(
      maxMemoryMb * 1048576,
    );

    // 預先在可信閉包內捕獲核心 intrinsics 與一次性執行器，避免 guest 竄改全域或拋出惡意 getter 逃出 timeout
    const harness = vm.runInContext(
      '(function() {' +
      '  const _JSONParse = JSON.parse;' +
      '  const _JSONStringify = JSON.stringify;' +
      '  const _ObjectCreate = Object.create;' +
      '  const _ObjectFreeze = Object.freeze;' +
      '  const _String = String;' +
      '  const _TypeError = TypeError;' +
      '  const _boundedStringify = ' + ${JSON.stringify(BOUNDED_STRINGIFY_SOURCE)} + ';' +
      '  let armedJob = null;' +
      '  let outputBudget = 0;' +
      '  function serializeErr(err) {' +
      '    let errorName = "Error";' +
      '    let errorCode = "RUNTIME_EXECUTION_ERROR";' +
      '    let errorMessage = "Execution error";' +
      '    try {' +
      '      if (err && typeof err.name === "string" && err.name) errorName = err.name;' +
      '      else if (err && err.name !== undefined) errorName = _String(err.name);' +
      '    } catch (_) {}' +
      '    try {' +
      '      if (err && typeof err.code === "string" && err.code) errorCode = err.code;' +
      '      else if (err && err.code !== undefined) errorCode = _String(err.code);' +
      '    } catch (_) {}' +
      '    try {' +
      '      if (err && typeof err.message === "string") errorMessage = err.message;' +
      '      else if (err && err.message !== undefined) errorMessage = _String(err.message);' +
      '      else errorMessage = _String(err);' +
      '    } catch (_) { errorMessage = "Unserializable guest exception"; }' +
      '    const env = _ObjectCreate(null);' +
      '    env.ok = false;' +
      '    env.errorName = errorName;' +
      '    env.errorCode = errorCode;' +
      '    env.errorMessage = errorMessage;' +
      '    return _JSONStringify(env);' +
      '  }' +
      '  const trampolineKey = "__sl_exec_" + _String(Math.floor(1000000));' +
      '  Object.defineProperty(globalThis, trampolineKey, {' +
      '    value: function() {' +
      '      const job = armedJob;' +
      '      armedJob = null;' +
      '      if (!job) throw new _TypeError("NOT_ARMED");' +
      '      try {' +
      '        const out = job();' +
      '        if (out === undefined || out === null || typeof out !== "object") {' +
      '          throw new _TypeError("轉換函式必須回傳新狀態物件");' +
      '        }' +
      '        const resultJson = _boundedStringify(out, outputBudget);' +
      '        if (typeof resultJson !== "string") {' +
      '          const e = new Error("轉換函式未能序列化為有效 JSON 字串");' +
      '          e.code = "RUNTIME_INVALID_OUTPUT";' +
      '          throw e;' +
      '        }' +
      '        const env = _ObjectCreate(null);' +
      '        env.ok = true;' +
      '        env.resultJson = resultJson;' +
      '        return _JSONStringify(env);' +
      '      } catch (err) {' +
      '        return serializeErr(err);' +
      '      }' +
      '    },' +
      '    writable: false,' +
      '    configurable: false,' +
      '    enumerable: false,' +
      '  });' +
      '  return {' +
      '    trampolineKey: trampolineKey,' +
      '    arm: function(fn, sJson, pJson, actionsObj, maxBytes) {' +
      '      outputBudget = maxBytes;' +
      '      const st = _JSONParse(sJson);' +
      '      const prm = _JSONParse(pJson);' +
      '      const frozenActions = _ObjectFreeze(actionsObj);' +
      '      armedJob = function() {' +
      '        if (typeof fn !== "function") {' +
      '          throw new _TypeError("轉換程式必須是一個函式 (state, params, actions) => nextState");' +
      '        }' +
      '        return fn(st, prm, frozenActions);' +
      '      };' +
      '    },' +
      '    armError: function(errVal) {' +
      '      armedJob = function() { throw errVal; };' +
      '    },' +
      '  };' +
      '})();',
      ctx,
      { timeout: timeoutMs },
    );

    const actionsObj = vm.runInContext('Object.create(null)', ctx, { timeout: timeoutMs });
    for (const [name, code] of Object.entries(actionSources || {})) {
      const actScript = new vm.Script('"use strict"; (\\n' + code + '\\n)', {
        importModuleDynamically: rejectDynamicImport,
      });
      actionsObj[name] = actScript.runInContext(ctx, { timeout: timeoutMs });
    }

    const userScript = new vm.Script('"use strict"; (\\n' + sourceCode + '\\n)', {
      importModuleDynamically: rejectDynamicImport,
    });
    let userFn;
    try {
      userFn = userScript.runInContext(ctx, { timeout: timeoutMs });
    } catch (compileRunErr) {
      if (utilTypes.isNativeError(compileRunErr)) throw compileRunErr;
      harness.armError(compileRunErr);
      const errJson = vm.runInContext('globalThis[' + JSON.stringify(harness.trampolineKey) + ']()', ctx, {
        timeout: Math.min(timeoutMs, 50),
      });
      const parsedErr = JSON.parse(errJson);
      parentPort.postMessage({
        id,
        ok: false,
        errorName: parsedErr.errorName,
        errorCode: parsedErr.errorCode,
        errorMessage: parsedErr.errorMessage,
      });
      return;
    }

    harness.arm(userFn, stateJson, paramsJson, actionsObj, maxOutputBytes);
    const envelopeJson = vm.runInContext('globalThis[' + JSON.stringify(harness.trampolineKey) + ']()', ctx, {
      timeout: timeoutMs,
    });
    const envelope = JSON.parse(envelopeJson);
    if (!envelope.ok) {
      parentPort.postMessage({
        id,
        ok: false,
        errorName: envelope.errorName,
        errorCode: envelope.errorCode,
        errorMessage: envelope.errorMessage,
      });
      return;
    }

    const resultJson = envelope.resultJson;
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
      id,
      ok: true,
      resultJson,
      outputBytes,
      durationMs: performance.now() - started,
    });
  } catch (err) {
    const safe = extractSafeHostError(err);
    parentPort.postMessage({
      id,
      ok: false,
      errorName: safe.errorName,
      errorCode: safe.errorCode,
      errorMessage: safe.errorMessage,
    });
  }
});
`;

const PERMISSION_PROBE_SCRIPT = `
'use strict';
const { parentPort } = require('node:worker_threads');
const perm = process.permission;
parentPort.once('message', () => parentPort.postMessage({
  enforced: Boolean(perm),
  fsRead: perm ? perm.has('fs.read') : true,
  fsWrite: perm ? perm.has('fs.write') : true,
  child: perm ? perm.has('child') : true,
  worker: perm ? perm.has('worker') : true,
}));
`;

/** 解析生效之雙 Sandbox 降級策略（預設嚴格 fail_closed，僅顯式設定或環境變數明示時啟用降級） */
export function resolveSandboxFallbackMode(explicit?: SandboxFallbackMode): SandboxFallbackMode {
  if (explicit === 'vm_isolated_fallback' || explicit === 'fail_closed') {
    return explicit;
  }
  const envVal = process.env.SL_SANDBOX_FALLBACK?.trim().toLowerCase();
  if (envVal === 'vm_isolated_fallback' || envVal === 'vm_isolated') {
    return 'vm_isolated_fallback';
  }
  return 'fail_closed';
}

export function isOuterSandboxWorkerBlockError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: unknown; message?: unknown };
  const code = typeof e.code === 'string' ? e.code : '';
  const msg = typeof e.message === 'string' ? e.message : String(err);
  if (
    code === 'ERR_ACCESS_DENIED' ||
    code === 'ERR_WORKER_INIT_FAILED' ||
    code === 'ERR_WORKER_INVALID_EXEC_ARGV'
  ) {
    return true;
  }
  return /Access to this API has been restricted|permission.*worker|not allowed in execArgv|worker_threads/i.test(
    msg,
  );
}

export const LOCKED_VM_DETERMINISM_BLOCK_SCRIPT =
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
  '  if (typeof FinalizationRegistry !== "undefined") {' +
  '    function BlockedFR() { deny("FinalizationRegistry"); }' +
  '    Object.freeze(BlockedFR);' +
  '    Object.defineProperty(globalThis, "FinalizationRegistry", { value: BlockedFR, writable: false, configurable: false });' +
  '  }' +
  '  if (typeof Promise !== "undefined") {' +
  '    if (Promise.prototype) {' +
  '      Object.defineProperty(Promise.prototype, "then", { value: function() { deny("Promise.prototype.then"); }, writable: false, configurable: false });' +
  '      Object.defineProperty(Promise.prototype, "catch", { value: function() { deny("Promise.prototype.catch"); }, writable: false, configurable: false });' +
  '      Object.defineProperty(Promise.prototype, "finally", { value: function() { deny("Promise.prototype.finally"); }, writable: false, configurable: false });' +
  '    }' +
  '    function BlockedPromise() { deny("Promise"); }' +
  '    BlockedPromise.resolve = function() { deny("Promise.resolve()"); };' +
  '    BlockedPromise.reject = function() { deny("Promise.reject()"); };' +
  '    BlockedPromise.all = function() { deny("Promise.all()"); };' +
  '    BlockedPromise.race = function() { deny("Promise.race()"); };' +
  '    BlockedPromise.any = function() { deny("Promise.any()"); };' +
  '    BlockedPromise.allSettled = function() { deny("Promise.allSettled()"); };' +
  '    BlockedPromise.withResolvers = function() { deny("Promise.withResolvers()"); };' +
  '    Object.freeze(BlockedPromise);' +
  '    Object.defineProperty(globalThis, "Promise", { value: BlockedPromise, writable: false, configurable: false });' +
  '  }' +
  '  if (typeof queueMicrotask !== "undefined") {' +
  '    Object.defineProperty(globalThis, "queueMicrotask", { value: function() { deny("queueMicrotask()"); }, writable: false, configurable: false });' +
  '  }' +
  '  Object.freeze(Math);' +
  '})();';

export const LOCKED_VM_SAFE_CLONE_SCRIPT =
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
  '})();';

/**
 * 外層沙盒明確阻擋 Node Worker 建立且呼叫端明示開啟 `vm_isolated_fallback` 時之同行程鎖死 VM 執行路徑：
 * 維持與 Worker 內部完全一致的無原型上下文、禁止字串動態編譯、禁止非確定性 API、逾時中斷與輸出大小上限。
 */
function executeInLockedVmFallback<TState = unknown>(input: {
  sourceCode: string;
  stateJson: string;
  paramsJson: string;
  availableActions?: Record<string, string>;
  timeoutMs: number;
  maxOutputBytes: number;
  maxMemoryMb: number;
}): IsolatedTransformResult<TState> {
  const started = performance.now();
  try {
    const sandbox: Record<string, unknown> = Object.create(null);

    const ctx = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
      microtaskMode: 'afterEvaluate',
    });

    vm.runInContext(LOCKED_VM_DETERMINISM_BLOCK_SCRIPT, ctx, { timeout: input.timeoutMs });
    vm.runInContext(LOCKED_VM_SAFE_CLONE_SCRIPT, ctx, { timeout: input.timeoutMs });
    (
      vm.runInContext(LOCKED_VM_MEMORY_GUARD_SCRIPT, ctx, { timeout: input.timeoutMs }) as (
        limitBytes: number,
      ) => void
    )(input.maxMemoryMb * 1024 * 1024);

    const harness = vm.runInContext(
      '(function() {' +
        '  const _JSONParse = JSON.parse;' +
        '  const _JSONStringify = JSON.stringify;' +
        '  const _ObjectCreate = Object.create;' +
        '  const _ObjectFreeze = Object.freeze;' +
        '  const _String = String;' +
        '  const _TypeError = TypeError;' +
        '  const _boundedStringify = ' + BOUNDED_STRINGIFY_SOURCE + ';' +
        '  let armedJob = null;' +
        '  let outputBudget = 0;' +
        '  function serializeErr(err) {' +
        '    let errorName = "Error";' +
        '    let errorCode = "RUNTIME_EXECUTION_ERROR";' +
        '    let errorMessage = "Execution error";' +
        '    try {' +
        '      if (err && typeof err.name === "string" && err.name) errorName = err.name;' +
        '      else if (err && err.name !== undefined) errorName = _String(err.name);' +
        '    } catch (_) {}' +
        '    try {' +
        '      if (err && typeof err.code === "string" && err.code) errorCode = err.code;' +
        '      else if (err && err.code !== undefined) errorCode = _String(err.code);' +
        '    } catch (_) {}' +
        '    try {' +
        '      if (err && typeof err.message === "string") errorMessage = err.message;' +
        '      else if (err && err.message !== undefined) errorMessage = _String(err.message);' +
        '      else errorMessage = _String(err);' +
        '    } catch (_) { errorMessage = "Unserializable guest exception"; }' +
        '    const env = _ObjectCreate(null);' +
        '    env.ok = false;' +
        '    env.errorName = errorName;' +
        '    env.errorCode = errorCode;' +
        '    env.errorMessage = errorMessage;' +
        '    return _JSONStringify(env);' +
        '  }' +
        '  const trampolineKey = "__sl_exec_fb";' +
        '  Object.defineProperty(globalThis, trampolineKey, {' +
        '    value: function() {' +
        '      const job = armedJob;' +
        '      armedJob = null;' +
        '      if (!job) throw new _TypeError("NOT_ARMED");' +
        '      try {' +
        '        const out = job();' +
        '        if (out === undefined || out === null || typeof out !== "object") {' +
        '          throw new _TypeError("轉換函式必須回傳新狀態物件");' +
        '        }' +
        '        const resultJson = _boundedStringify(out, outputBudget);' +
        '        if (typeof resultJson !== "string") {' +
        '          const e = new Error("轉換函式未能序列化為有效 JSON 字串");' +
        '          e.code = "RUNTIME_INVALID_OUTPUT";' +
        '          throw e;' +
        '        }' +
        '        const env = _ObjectCreate(null);' +
        '        env.ok = true;' +
        '        env.resultJson = resultJson;' +
        '        return _JSONStringify(env);' +
        '      } catch (err) {' +
        '        return serializeErr(err);' +
        '      }' +
        '    },' +
        '    writable: false,' +
        '    configurable: false,' +
        '    enumerable: false,' +
        '  });' +
        '  return {' +
        '    trampolineKey: trampolineKey,' +
        '    arm: function(fn, sJson, pJson, actionsObj, maxBytes) {' +
        '      outputBudget = maxBytes;' +
        '      const st = _JSONParse(sJson);' +
        '      const prm = _JSONParse(pJson);' +
        '      const frozenActions = _ObjectFreeze(actionsObj);' +
        '      armedJob = function() {' +
        '        if (typeof fn !== "function") {' +
        '          throw new _TypeError("轉換程式必須是一個函式 (state, params, actions) => nextState");' +
        '        }' +
        '        return fn(st, prm, frozenActions);' +
        '      };' +
        '    },' +
        '    armError: function(errVal) {' +
        '      armedJob = function() { throw errVal; };' +
        '    },' +
        '  };' +
        '})();',
      ctx,
      { timeout: input.timeoutMs },
    ) as {
      trampolineKey: string;
      arm: (fn: unknown, sJson: string, pJson: string, actionsObj: unknown, maxBytes: number) => void;
      armError: (errVal: unknown) => void;
    };

    const rejectFallbackDynamicImport = () => {
      throw new RuntimeSecurityError(
        'RUNTIME_NONDETERMINISTIC_API',
        '禁止在確定性同步沙盒中使用動態 import()',
      );
    };
    const actionsObj = vm.runInContext('Object.create(null)', ctx, {
      timeout: input.timeoutMs,
    }) as Record<string, unknown>;
    for (const [name, code] of Object.entries(input.availableActions ?? {})) {
      const actScript = new vm.Script(`"use strict"; (\n${code}\n)`, {
        importModuleDynamically: rejectFallbackDynamicImport as never,
      });
      actionsObj[name] = actScript.runInContext(ctx, { timeout: input.timeoutMs });
    }

    const userScript = new vm.Script(`"use strict"; (\n${input.sourceCode}\n)`, {
      importModuleDynamically: rejectFallbackDynamicImport as never,
    });
    let userFn: unknown;
    try {
      userFn = userScript.runInContext(ctx, { timeout: input.timeoutMs });
    } catch (compileRunErr) {
      if (utilTypes.isNativeError(compileRunErr)) throw compileRunErr;
      harness.armError(compileRunErr);
      const errJson = vm.runInContext(
        `globalThis[${JSON.stringify(harness.trampolineKey)}]()`,
        ctx,
        { timeout: Math.min(input.timeoutMs, 50) },
      ) as string;
      const parsedErr = JSON.parse(errJson) as {
        errorName?: string;
        errorCode?: string;
        errorMessage?: string;
      };
      throw new RuntimeSecurityError(
        parsedErr.errorCode || 'RUNTIME_EXECUTION_ERROR',
        `${parsedErr.errorName || 'Error'}: ${parsedErr.errorMessage || 'Execution error'}`,
      );
    }

    harness.arm(userFn, input.stateJson, input.paramsJson, actionsObj, input.maxOutputBytes);
    const envelopeJson = vm.runInContext(
      `globalThis[${JSON.stringify(harness.trampolineKey)}]()`,
      ctx,
      { timeout: input.timeoutMs },
    ) as string;
    const envelope = JSON.parse(envelopeJson) as {
      ok: boolean;
      resultJson?: string;
      errorName?: string;
      errorCode?: string;
      errorMessage?: string;
    };
    if (!envelope.ok) {
      throw new RuntimeSecurityError(
        envelope.errorCode || 'RUNTIME_EXECUTION_ERROR',
        `${envelope.errorName || 'Error'}: ${envelope.errorMessage || 'Execution error'}`,
      );
    }

    const resultJson = envelope.resultJson;
    if (typeof resultJson !== 'string') {
      throw new RuntimeSecurityError('RUNTIME_INVALID_OUTPUT', '轉換函式未能序列化為有效 JSON 字串');
    }
    const { value, outputBytes } = parseSandboxResult(resultJson, input.maxOutputBytes);

    return {
      nextState: value as TState,
      durationMs: performance.now() - started,
      outputBytes,
      executionMode: 'vm_isolated_fallback',
    };
  } catch (err) {
    if (err instanceof RuntimeSecurityError) throw err;
    if (utilTypes.isNativeError(err)) {
      const codeDesc = Object.getOwnPropertyDescriptor(err, 'code');
      const msgDesc = Object.getOwnPropertyDescriptor(err, 'message');
      const nameDesc = Object.getOwnPropertyDescriptor(err, 'name');
      const code =
        codeDesc && 'value' in codeDesc && typeof codeDesc.value === 'string'
          ? codeDesc.value
          : undefined;
      const msg =
        msgDesc && 'value' in msgDesc && typeof msgDesc.value === 'string'
          ? msgDesc.value
          : 'Execution error';
      const name =
        nameDesc && 'value' in nameDesc && typeof nameDesc.value === 'string'
          ? nameDesc.value
          : err instanceof Error
            ? err.name
            : 'Error';
      if (code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || msg.includes('timed out')) {
        throw new RuntimeSecurityError(
          'RUNTIME_TIMEOUT',
          `轉換程式超過執行上限 ${input.timeoutMs}ms，已由隔離沙盒強制中斷`,
        );
      }
      throw new RuntimeSecurityError(code || 'RUNTIME_EXECUTION_ERROR', `${name}: ${msg}`);
    }
    throw new RuntimeSecurityError('RUNTIME_EXECUTION_ERROR', 'Guest threw a non-Error value');
  }
}

/**
 * 探測隔離 Worker 是否確實啟用 Node Permission Model（--permission）且零權限。
 */
export async function probeRuntimePermissionModel(): Promise<RuntimePermissionProbe> {
  return (await probeSandboxWorker()).permission;
}

async function probeSandboxWorker(): Promise<{ permission: RuntimePermissionProbe; ownProcess: boolean }> {
  const worker = await startSandboxWorker(PERMISSION_PROBE_SCRIPT, { execArgv: getNodePermissionExecArgv() });
  try {
    const permission = await new Promise<RuntimePermissionProbe>((resolvePromise, rejectPromise) => {
      worker.once('message', (msg: RuntimePermissionProbe) => resolvePromise(msg));
      worker.once('error', (err: Error) => rejectPromise(err));
      worker.once('exit', (code: number) => {
        if (code !== 0) {
          rejectPromise(new Error(`權限探測執行緒異常結束（exitCode=${code}）`));
        }
      });
      worker.postMessage({});
    });
    return { permission, ownProcess: hasOwnProcess(worker) };
  } finally {
    await worker.terminate();
  }
}

/**
 * 雙 Sandbox 共存環境探測（供外層 Docker / 桌面多 CLI 沙盒 / MCP 掛載前即時自檢）：
 * 驗證外層宿主環境與 State-Loop 內建 Node `--permission` Worker 沙盒是否無衝突共存，
 * 若外層封鎖 Worker 建立，回傳明確的診斷原因與建議設定（--allow-worker 或 SL_SANDBOX_FALLBACK）。
 */
export async function probeSandboxCoexistence(
  options: ProbeSandboxOptions = {},
): Promise<SandboxCompatibilityReport> {
  const started = performance.now();
  const timeoutMs = options.timeoutMs ?? 3000;
  const activeFallbackMode = resolveSandboxFallbackMode(options.fallbackMode);

  const procPerm = (process as unknown as { permission?: { has: (scope: string) => boolean } })
    .permission;
  const outerPermissionModelActive = Boolean(procPerm);
  const outerAllowsWorker = procPerm ? Boolean(procPerm.has('worker')) : true;

  const outerContainerHints: string[] = [];
  const envChecks: Array<[string, string]> = [
    ['KUBERNETES_SERVICE_HOST', 'env:kubernetes'],
    ['container', 'env:container'],
    ['DOCKER_CONTAINER', 'env:docker'],
    ['SANDBOX', 'env:sandbox'],
    ['CODEX_SANDBOX', 'env:codex_sandbox'],
    ['CLAUDE_CODE_SANDBOX', 'env:claude_sandbox'],
    ['WSL_DISTRO_NAME', 'env:wsl'],
  ];
  for (const [envKey, label] of envChecks) {
    if (process.env[envKey]) {
      outerContainerHints.push(label);
    }
  }
  try {
    if (existsSync('/.dockerenv')) {
      outerContainerHints.push('fs:/.dockerenv');
    }
  } catch {
    // 外層若封鎖 fs.read，略過 /.dockerenv 檔案偵測即可
  }

  const diagnostics: string[] = [];
  if (outerPermissionModelActive) {
    diagnostics.push(
      `外層 Node 程序已啟用 --permission（worker 權限：${outerAllowsWorker ? '允許' : '封鎖'}）。`,
    );
  }
  if (outerContainerHints.length > 0) {
    diagnostics.push(`偵測到外層隔離／容器環境提示：${outerContainerHints.join(', ')}。`);
  }

  let timer: NodeJS.Timeout | undefined;
  try {
    if (options.simulateOuterBlocksWorker) {
      const simErr = new Error('Access to this API has been restricted (permission: worker)') as Error & {
        code: string;
      };
      simErr.code = 'ERR_ACCESS_DENIED';
      throw simErr;
    }

    const { permission: probe, ownProcess } = await Promise.race([
      probeSandboxWorker(),
      new Promise<never>((_, rejectPromise) => {
        timer = setTimeout(() => {
          rejectPromise(new Error(`雙 Sandbox 探測逾時（超過 ${timeoutMs}ms）`));
        }, timeoutMs);
      }),
    ]);

    if (!ownProcess) {
      diagnostics.push(
        '目前環境無法為沙盒開子行程（外層 --permission 未給 --allow-child-process、系統禁止，或執行檔不是 node），沙盒 Worker 與宿主同行程：能力隔離不變，但轉換用光記憶體時可能中止宿主行程。',
      );
    }

    const zeroPriv = Boolean(
      probe.enforced && !probe.fsRead && !probe.fsWrite && !probe.child && !probe.worker,
    );

    if (zeroPriv) {
      diagnostics.push(
        'State-Loop 內層 Worker --permission 沙盒驗證通過（零 fs/child/worker 權限），可與外層容器／CLI 沙盒無衝突共存。',
      );
      return {
        nodeVersion: process.version,
        outerPermissionModelActive,
        outerAllowsWorker,
        outerContainerHints,
        innerWorkerPermissionSupported: true,
        innerWorkerZeroPrivilegeVerified: true,
        dualSandboxCoexistence: 'full_dual_isolation',
        recommendedFallbackMode: 'fail_closed',
        activeFallbackMode,
        probeDurationMs: performance.now() - started,
        diagnostics,
      };
    }

    diagnostics.push(
      '內層 Worker 啟動成功，但未能確認零權限旗標完全生效，建議檢查 Node 版本（需 >= 24）與外層啟動參數。',
    );
    return {
      nodeVersion: process.version,
      outerPermissionModelActive,
      outerAllowsWorker,
      outerContainerHints,
      innerWorkerPermissionSupported: Boolean(probe.enforced),
      innerWorkerZeroPrivilegeVerified: false,
      dualSandboxCoexistence: 'permission_flag_unavailable',
      recommendedFallbackMode: 'fail_closed',
      activeFallbackMode,
      probeDurationMs: performance.now() - started,
      diagnostics,
    };
  } catch (err) {
    const e = err as Error & { code?: string };
    const blocked = isOuterSandboxWorkerBlockError(err);
    diagnostics.push(
      blocked
        ? '外層沙盒目前封鎖 Node Worker 建立（或限制 --permission 參數）。解法：(1) 外層改為允許 worker_threads；或 (2) 確認外層已有容器／OS 沙盒時，顯式設定 SL_SANDBOX_FALLBACK=vm_isolated_fallback。'
        : `內層隔離 Worker 探測失敗：${e?.message ?? String(err)}`,
    );
    return {
      nodeVersion: process.version,
      outerPermissionModelActive,
      outerAllowsWorker: blocked ? false : outerAllowsWorker,
      outerContainerHints,
      innerWorkerPermissionSupported: false,
      innerWorkerZeroPrivilegeVerified: false,
      dualSandboxCoexistence: blocked ? 'outer_blocks_worker' : 'permission_flag_unavailable',
      recommendedFallbackMode: blocked ? 'vm_isolated_fallback' : 'fail_closed',
      activeFallbackMode,
      probeDurationMs: performance.now() - started,
      diagnostics,
      errorCode: typeof e?.code === 'string' ? e.code : 'SANDBOX_PROBE_FAILED',
      errorMessage: e?.message ?? String(err),
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

interface WorkerResponsePayload {
  id: number;
  ok: boolean;
  resultJson?: string;
  outputBytes?: number;
  durationMs?: number;
  errorName?: string;
  errorCode?: string;
  errorMessage?: string;
}

interface PooledWorkerEntry {
  worker: SandboxWorker;
  maxMemoryMb: number;
  busy: boolean;
  dead: boolean;
}

/**
 * 預熱常駐零能力執行緒池（ZeroCapabilityWorkerPool），每個 Worker 各在自己的子行程（見 sandbox-process.ts）：
 *   - 依 maxMemoryMb 分桶隔離，閒置 Worker 一律 `unref()` 確保測試與 CLI 結束時進程自然乾淨退出
 *   - 超時（DoS 無窮迴圈）或觸發 V8 OOM 時立刻終止該 Worker 並剔除，不影響主程序與其他任務
 */
export class ZeroCapabilityWorkerPool {
  private readonly maxIdlePerBucket: number;
  private readonly maxTotalIdle: number;
  private readonly idleBuckets = new Map<number, PooledWorkerEntry[]>();
  private readonly idleLru: PooledWorkerEntry[] = [];
  private reqSeq = 0;

  constructor(maxIdlePerBucket = 4, maxTotalIdle = 8) {
    this.maxIdlePerBucket = Math.max(1, maxIdlePerBucket);
    this.maxTotalIdle = Math.max(this.maxIdlePerBucket, maxTotalIdle);
  }

  private evictEntry(entry: PooledWorkerEntry): void {
    entry.dead = true;
    const bucket = this.idleBuckets.get(entry.maxMemoryMb);
    if (bucket) {
      const idx = bucket.indexOf(entry);
      if (idx !== -1) bucket.splice(idx, 1);
      if (bucket.length === 0) this.idleBuckets.delete(entry.maxMemoryMb);
    }
    const lruIdx = this.idleLru.indexOf(entry);
    if (lruIdx !== -1) this.idleLru.splice(lruIdx, 1);
  }

  private async spawnWorker(heapMb: number): Promise<PooledWorkerEntry> {
    const bucketMb = workerHeapBucket(heapMb);
    const worker = await startSandboxWorker(POOLED_ISOLATED_WORKER_SCRIPT, {
      execArgv: getNodePermissionExecArgv(),
      resourceLimits: {
        maxOldGenerationSizeMb: bucketMb,
        maxYoungGenerationSizeMb: Math.min(128, Math.max(8, Math.floor(bucketMb / 4))),
      },
    });
    const entry: PooledWorkerEntry = { worker, maxMemoryMb: bucketMb, busy: true, dead: false };
    // 常駐底層防線：任何閒置 Worker 出現遲到錯誤或異常退出皆由池端靜默回收銷毀，絕不拖垮主行程
    worker.on('error', () => {
      this.evictEntry(entry);
      if (!entry.busy) {
        void worker.terminate();
      }
    });
    worker.on('exit', () => {
      this.evictEntry(entry);
    });
    return entry;
  }

  private async acquire(heapMb: number): Promise<PooledWorkerEntry> {
    const bucketMb = workerHeapBucket(heapMb);
    const bucket = this.idleBuckets.get(bucketMb);
    while (bucket && bucket.length > 0) {
      const entry = bucket.pop()!;
      const lruIdx = this.idleLru.indexOf(entry);
      if (lruIdx !== -1) this.idleLru.splice(lruIdx, 1);
      if (entry.dead) continue;
      entry.busy = true;
      entry.worker.ref();
      return entry;
    }
    return this.spawnWorker(bucketMb);
  }

  private release(entry: PooledWorkerEntry): void {
    entry.busy = false;
    if (entry.dead) {
      void entry.worker.terminate();
      return;
    }
    let bucket = this.idleBuckets.get(entry.maxMemoryMb);
    if (!bucket) {
      bucket = [];
      this.idleBuckets.set(entry.maxMemoryMb, bucket);
    }
    if (bucket.length < this.maxIdlePerBucket) {
      entry.worker.unref();
      bucket.push(entry);
      this.idleLru.push(entry);
      while (this.idleLru.length > this.maxTotalIdle) {
        const oldest = this.idleLru.shift();
        if (oldest) {
          this.evictEntry(oldest);
          void oldest.worker.terminate();
        }
      }
    } else {
      void entry.worker.terminate();
    }
  }

  async execute<TState = unknown>(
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

    const { stateJson, paramsJson, heapMb, inputHeapMb } = prepareWorkerInput({
      state: request.state,
      params: request.params,
      maxMemoryMb,
      maxOutputBytes,
    });
    const reqId = ++this.reqSeq;
    const fallbackMode = resolveSandboxFallbackMode(request.limits?.fallbackMode);

    const releaseSlot = await takeSandboxSlot();
    let entry: PooledWorkerEntry;
    try {
      if (request.simulateOuterBlocksWorker) {
        const simErr = new Error(
          'Access to this API has been restricted (permission: worker)',
        ) as Error & { code: string };
        simErr.code = 'ERR_ACCESS_DENIED';
        throw simErr;
      }
      entry = await this.acquire(heapMb);
    } catch (spawnErr) {
      releaseSlot();
      if (isOuterSandboxWorkerBlockError(spawnErr)) {
        if (fallbackMode === 'vm_isolated_fallback') {
          return executeInLockedVmFallback<TState>({
            sourceCode: request.sourceCode,
            stateJson,
            paramsJson,
            availableActions: request.availableActions,
            timeoutMs,
            maxOutputBytes,
            maxMemoryMb,
          });
        }
        const detail = spawnErr instanceof Error ? spawnErr.message : String(spawnErr);
        throw new RuntimeSecurityError(
          'RUNTIME_OUTER_SANDBOX_CONFLICT',
          `外層沙盒封鎖了 State-Loop 隔離 Worker 建立（${detail}）。` +
            `請在外層沙盒允許 Node worker_threads，或於確認外層已有隔離保護時顯式設定 fallbackMode="vm_isolated_fallback"（或環境變數 SL_SANDBOX_FALLBACK=vm_isolated_fallback）。`,
        );
      }
      throw spawnErr;
    }

    const { worker } = entry;

    let timer: NodeJS.Timeout | undefined;
    let poison = false;

    try {
      const payload = await new Promise<WorkerResponsePayload>((resolvePromise, rejectPromise) => {
        let settled = false;

        const cleanupListeners = (): void => {
          worker.off('message', onMessage);
          worker.off('error', onError);
          worker.off('exit', onExit);
        };

        const onMessage = (msg: WorkerResponsePayload): void => {
          if (msg.id !== reqId || settled) return;
          settled = true;
          cleanupListeners();
          resolvePromise(msg);
        };

        const onError = (err: Error & { code?: string }): void => {
          if (settled) return;
          settled = true;
          poison = true;
          cleanupListeners();
          const isOom =
            err.code === 'ERR_WORKER_OUT_OF_MEMORY' ||
            /out of memory|heap limit/i.test(err.message);
          if (isOuterSandboxWorkerBlockError(err)) {
            rejectPromise(
              new RuntimeSecurityError(
                'RUNTIME_OUTER_SANDBOX_CONFLICT',
                `外層沙盒封鎖了 State-Loop 隔離 Worker 啟動（${err.message}）。` +
                  `請在外層沙盒允許 Node worker_threads，或於確認外層已有隔離保護時顯式設定 fallbackMode="vm_isolated_fallback"（或環境變數 SL_SANDBOX_FALLBACK=vm_isolated_fallback）。`,
              ),
            );
            return;
          }
          rejectPromise(
            new RuntimeSecurityError(
              isOom ? 'RUNTIME_MEMORY_LIMIT_EXCEEDED' : 'RUNTIME_WORKER_ERROR',
              isOom
                ? `隔離執行超出記憶體上限（${maxMemoryMb}MB）：${err.message}`
                : `隔離執行緒錯誤：${err.message}`,
            ),
          );
        };

        const onExit = (code: number): void => {
          if (settled) return;
          settled = true;
          poison = true;
          cleanupListeners();
          rejectPromise(
            new RuntimeSecurityError(
              'RUNTIME_EXITED_UNEXPECTEDLY',
              `隔離執行環境異常結束（exitCode=${code}）`,
            ),
          );
        };

        timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          poison = true;
          cleanupListeners();
          void worker.terminate();
          rejectPromise(
            new RuntimeSecurityError(
              'RUNTIME_TIMEOUT',
              `隔離執行超時（超過 ${timeoutMs}ms），已強制終止隔離執行緒`,
            ),
          );
          // 大輸入的解析時間不算轉換逾時；轉換本身仍由沙盒內的 timeoutMs 中斷
        }, timeoutMs + 150 + inputHeapMb * 4);

        worker.on('message', onMessage);
        worker.on('error', onError);
        worker.on('exit', onExit);

        worker.postMessage({
          id: reqId,
          sourceCode: request.sourceCode,
          stateJson,
          paramsJson,
          actionSources: request.availableActions ?? {},
          timeoutMs,
          maxOutputBytes,
          maxMemoryMb,
        });
      });

      if (!payload.ok) {
        const msg = payload.errorMessage ?? '隔離執行失敗';
        if (payload.errorCode === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || msg.includes('timed out')) {
          poison = true;
          throw new RuntimeSecurityError(
            'RUNTIME_TIMEOUT',
            `轉換程式超過執行上限 ${timeoutMs}ms，已由隔離沙盒強制中斷`,
          );
        }
        throw new RuntimeSecurityError(
          payload.errorCode ?? 'RUNTIME_EXECUTION_ERROR',
          `${payload.errorName ?? 'Error'}: ${msg}` +
            (payload.errorCode === 'RUNTIME_OUTPUT_LIMIT_EXCEEDED' ? `；${SHRINK_HINT}` : ''),
        );
      }

      const rawResult = payload.resultJson ?? 'null';
      const { value, outputBytes } = parseSandboxResult(rawResult, maxOutputBytes);
      return {
        nextState: value as TState,
        durationMs: payload.durationMs ?? 0,
        outputBytes,
        executionMode: 'worker_permission',
      };
    } finally {
      if (timer) clearTimeout(timer);
      // 放大過 heap 的 Worker 用完即丟，避免閒置時扣住記憶體
      if (poison || inputHeapMb > 64) {
        entry.dead = true;
        await worker.terminate();
      } else {
        this.release(entry);
      }
      releaseSlot();
    }
  }

  async shutdown(): Promise<void> {
    const terms: Promise<number>[] = [];
    for (const bucket of this.idleBuckets.values()) {
      for (const entry of bucket) {
        terms.push(entry.worker.terminate());
      }
    }
    this.idleBuckets.clear();
    await Promise.all(terms);
  }
}

// 每個閒置 Worker 占一個行程，總數也壓在 4
const DEFAULT_WORKER_POOL = new ZeroCapabilityWorkerPool(4, 4);

/** 主動關閉全域預熱零能力 Worker 池（一般情況閒置 Worker 已 unref，無須手動呼叫） */
export async function shutdownZeroCapabilityPool(): Promise<void> {
  await DEFAULT_WORKER_POOL.shutdown();
}

/**
 * 確定性 JS 詞法狀態機掃描器（取代脆弱的正則替換）：
 * 正確追蹤單引號、雙引號、註解、正規表示式與巢狀模板插值 `${ ... }`，
 * 徹底杜絕 `"/*"` 註解錯位、正則內含引號與模板插值 `${async () => import(...)}` 繞過靜態防線。
 */
export function stripJsLiteralsAndComments(code: string): string {
  const out: string[] = [];
  const n = code.length;
  let i = 0;
  // 記錄每層 `${ ... }` 內部的花括號巢狀深度，遇到配對 `}` 時回到模板字面量模式
  const templateBraceDepths: number[] = [];
  // 追蹤前一個有效非空白 token，輔助判斷 `/` 是正則字面量開頭還是除法運算子
  let prevSignificant = '';
  let prevWord = '';
  const REGEX_PRECEDING_KEYWORDS = new Set([
    'return', 'throw', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'new', 'yield', 'await', 'else', 'do',
  ]);

  const canStartRegex = (): boolean => {
    if (!prevSignificant) return true;
    if (REGEX_PRECEDING_KEYWORDS.has(prevWord)) return true;
    return '([{:;,=!?&|+-*%^~<>'.includes(prevSignificant);
  };

  while (i < n) {
    const ch = code[i]!;
    const next = i + 1 < n ? code[i + 1] : '';

    // 1. 單行註解 // ...（含 V8 Script 支援的 HTML 式註解 <!-- 與行首 -->）
    if (
      (ch === '/' && next === '/') ||
      code.startsWith('<!--', i) ||
      (code.startsWith('-->', i) && /(?:^|[\n\r\u2028\u2029])\s*$/.test(code.slice(0, i)))
    ) {
      out.push(' ');
      i += 2;
      while (i < n && code[i] !== '\n' && code[i] !== '\r') i += 1;
      continue;
    }

    // 2. 區塊註解 /* ... */
    if (ch === '/' && next === '*') {
      out.push(' ');
      i += 2;
      while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i += 1;
      if (i < n) i += 2;
      continue;
    }

    // 3. 單／雙引號字串常值
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      out.push('""');
      prevSignificant = '"';
      prevWord = '';
      i += 1;
      while (i < n) {
        const c = code[i]!;
        if (c === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }

    // 4. 模板字面量 `...`（保留 `${ ... }` 內部真實表達式程式碼！）
    if (ch === '`') {
      out.push('""');
      prevSignificant = '`';
      prevWord = '';
      i += 1;
      while (i < n) {
        const c = code[i]!;
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '$' && code[i + 1] === '{') {
          out.push(' ; ( ');
          templateBraceDepths.push(0);
          prevSignificant = '(';
          prevWord = '';
          i += 2;
          break;
        }
        i += 1;
        if (c === '`') break;
      }
      continue;
    }

    // 5. 在 `${ ... }` 內追蹤 `{` / `}` 配對，關閉時續讀模板字串尾部
    if (templateBraceDepths.length > 0) {
      if (ch === '{') {
        templateBraceDepths[templateBraceDepths.length - 1] += 1;
        out.push(ch);
        prevSignificant = '{';
        prevWord = '';
        i += 1;
        continue;
      }
      if (ch === '}') {
        const depth = templateBraceDepths[templateBraceDepths.length - 1]!;
        if (depth === 0) {
          templateBraceDepths.pop();
          out.push(' ) ; ""');
          prevSignificant = '`';
          prevWord = '';
          i += 1;
          // 繼續消耗後續模板文字直到下一個 `${` 或結尾反引號
          while (i < n) {
            const c = code[i]!;
            if (c === '\\') {
              i += 2;
              continue;
            }
            if (c === '$' && code[i + 1] === '{') {
              out.push(' ; ( ');
              templateBraceDepths.push(0);
              prevSignificant = '(';
              prevWord = '';
              i += 2;
              break;
            }
            i += 1;
            if (c === '`') break;
          }
          continue;
        }
        templateBraceDepths[templateBraceDepths.length - 1] = depth - 1;
        out.push(ch);
        prevSignificant = '}';
        prevWord = '';
        i += 1;
        continue;
      }
    }

    // 6. 正規表示式字面量 /pattern/flags（正確處理字元集 [...] 內之斜線與引號）
    if (ch === '/' && canStartRegex()) {
      out.push(' /_/ ');
      prevSignificant = '/';
      prevWord = '';
      i += 1;
      let inCharClass = false;
      while (i < n) {
        const c = code[i]!;
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '[') {
          inCharClass = true;
          i += 1;
          continue;
        }
        if (c === ']') {
          inCharClass = false;
          i += 1;
          continue;
        }
        if (c === '\n' || c === '\r') break;
        i += 1;
        if (c === '/' && !inCharClass) {
          while (i < n && /[a-z]/i.test(code[i]!)) i += 1;
          break;
        }
      }
      continue;
    }

    // 7. 一般程式碼字元與識別字追蹤
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < n && /[\w$]/.test(code[i]!)) i += 1;
      const word = code.slice(start, i);
      out.push(word);
      prevWord = word;
      prevSignificant = word[word.length - 1]!;
      continue;
    }

    out.push(ch);
    if (!/\s/.test(ch)) {
      prevSignificant = ch;
      prevWord = '';
    }
    i += 1;
  }

  return out.join('');
}

const IMPORT_WORD = /(?<![$\p{ID_Continue}\u200c\u200d])import(?![$\p{ID_Continue}\u200c\u200d])/gu;

function parsesAsScript(sourceCode: string): boolean {
  try {
    // 只編譯、不執行
    new vm.Script(`"use strict"; (\n${sourceCode}\n)`);
    return true;
  } catch {
    return false;
  }
}

/**
 * 由 V8 解析器判斷是否有 import() / import.meta，不靠自製詞法器（註解、正則會騙過它）：
 * 把每個 `import` 換成 `class`。`class` 可當方法與屬性名稱，但不能被呼叫或取 `.meta`，
 * 換完仍能解析，代表所有 `import` 都只是名稱、字串或註解。
 */
function usesImportExpression(sourceCode: string, skeleton: string): boolean {
  if (sourceCode.search(IMPORT_WORD) < 0) return false;
  if (parsesAsScript(sourceCode.replace(IMPORT_WORD, 'class'))) return false;
  // 原始碼本身就有語法錯誤時交給沙盒回報，僅沿用詞法比對
  return parsesAsScript(sourceCode) || /(?:^|[^\w$.])import\s*(?:\(|\.)/.test(skeleton);
}

export function assertSyncPureSourceCode(sourceCode: string): void {
  const skeleton = stripJsLiteralsAndComments(sourceCode);
  if (/(?:^|[^\w$.])async\s*(?:\*|\bfunction\b|\(|[A-Za-z_$][\w$]*\s*(?:=>|\())/.test(skeleton)) {
    throw new RuntimeSecurityError(
      'RUNTIME_NONDETERMINISTIC_API',
      '禁止在確定性同步沙盒中使用 async 非同步函式或微任務排程',
    );
  }
  if (usesImportExpression(sourceCode, skeleton)) {
    throw new RuntimeSecurityError(
      'RUNTIME_NONDETERMINISTIC_API',
      '禁止在確定性同步沙盒中使用動態 import() 或 import.meta',
    );
  }
}

/**
 * 零能力隔離執行引擎（ZeroCapabilityRuntime）：
 * 透過常駐預熱的 `--permission` Worker 池與每次全新鎖死的 `vm.createContext` Realm，
 * 封鎖非確定性 API、提供安全循環參照 structuredClone、嚴格限制記憶體與輸出大小，
 * 讓 Agent 轉換函式以低延遲活在軟體內部執行。
 */
export async function executeIsolatedTransform<TState = unknown>(
  request: IsolatedTransformRequest<TState>,
): Promise<IsolatedTransformResult<TState>> {
  assertSyncPureSourceCode(request.sourceCode);
  for (const actCode of Object.values(request.availableActions ?? {})) {
    assertSyncPureSourceCode(actCode);
  }
  return DEFAULT_WORKER_POOL.execute(request);
}
