import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import vm from 'node:vm';
import { types as utilTypes } from 'node:util';
import { hasOwnProcess, startSandboxWorker, takeSandboxSlot } from './sandbox-process.ts';
import type { SandboxWorker } from './sandbox-process.ts';
import type { RuntimeLimits } from './types.ts';

/** Dual-sandbox coexistence fallback mode: defaults to fail_closed; enable vm_isolated_fallback only when an outer container/OS sandbox blocks workers */
export type SandboxFallbackMode = 'fail_closed' | 'vm_isolated_fallback';

/** Effective isolation execution tier */
export type SandboxExecutionMode = 'worker_permission' | 'vm_isolated_fallback';

/** Dual-sandbox coexistence probe report */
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
  /** Probe worker timeout in ms (default: 3000) */
  timeoutMs?: number;
  /** Override target fallback mode (defaults to SL_SANDBOX_FALLBACK or fail_closed) */
  fallbackMode?: SandboxFallbackMode;
  /** Optional (for tests/diagnostics): simulate outer sandbox blocking worker creation */
  simulateOuterBlocksWorker?: boolean;
}

/** Error thrown when the runtime isolation fence blocks an illegal operation, binary tampering, or timeout */
export class RuntimeSecurityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'RuntimeSecurityError';
    this.code = code;
  }
}

export interface IsolatedTransformRequest<TState = unknown> {
  /** Pure state transform function expression with signature (state, params, actions) => nextState */
  sourceCode: string;
  state: TState;
  params: Record<string, unknown>;
  /** Verified crystallized pure-function map so agents can compose actions[name](state, params) */
  availableActions?: Record<string, string>;
  limits?: RuntimeLimits;
  /** Optional (for tests/diagnostics): simulate outer sandbox blocking worker creation to test conflict diagnostics and fallback */
  simulateOuterBlocksWorker?: boolean;
}

export const DEFAULT_TIMEOUT_MS = 1000;
export const DEFAULT_MAX_MEMORY_MB = 64;
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_JSON_DEPTH = 128;

/**
 * Iterative JSON nesting depth guard (non-recursive, O(N)):
 * prevents deeply nested 30-72 KB JSON payloads from causing host-side RangeError stack overflows.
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
        `${label} nesting depth exceeds safe limit (${maxDepth})`,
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

/** Quantize maxMemoryMb into fixed 16 MiB buckets to prevent arbitrary floats from leaking unbounded Worker Isolates */
export function quantizeMemoryBucket(maxMemoryMb: number): number {
  const clamped = Math.min(1024, Math.max(16, maxMemoryMb));
  return Math.ceil(clamped / 16) * 16;
}

// ============================================================================
// State size limits: same measurement for input and output so any written state can be read back
//   - Bytes: UTF-8 JSON length, same unit as maxOutputBytes
//   - Memory: estimated V8 heap needed to parse in the Worker; Worker resourceLimits scale accordingly
// Because V8 may abort the entire process when a Worker hits OOM (resourceLimits are best-effort),
// we overestimate heap and reject oversized inputs before sending them to the Worker.
// ============================================================================

/** Oversized legacy states can still be read (up to this multiple of output limit) so shrinking transforms can run */
const STATE_SHRINK_FACTOR = 4;
/** Estimated heap cap for a single state; worst-case 10 MiB JSON (all empty objects) is ~800 MB */
const MAX_STATE_HEAP_MB = 1536;
const MAX_INPUT_HEAP_MB = 2560;
const MB_BYTES = 1024 * 1024;

const SHRINK_HINT =
  'submit a transform or mergePatch that shrinks the state, or use sl_undo (kernel.undo) to roll back; library callers can also increase maxOutputBytes';

/** Estimate heap bytes occupied by a JSON value inside the Worker (including one copy and serialization) */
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
      // Unseen keys also allocate string storage and hidden classes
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
 * Verify a state can be read back after writing; shared by transform outputs and initial states.
 * @param code Error code used when a size limit is exceeded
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
    throw new RuntimeSecurityError(code, `${label} size (${bytes} bytes) exceeds limit (${maxBytes} bytes); ${hint}`);
  }
  if (estimateJsonHeapBytes(state) > MAX_STATE_HEAP_MB * MB_BYTES) {
    throw new RuntimeSecurityError(
      code,
      `${label} has too many objects/fields (estimated parse heap exceeds ${MAX_STATE_HEAP_MB} MB); ${hint}`,
    );
  }
}

/** Serialize and validate Worker input, returning the required Worker heap limit */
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
        `${label} size (${bytes} bytes) exceeds limit (${limit} bytes); ` +
          (label === 'state' ? SHRINK_HINT : 'split into smaller batches'),
      );
    }
  }

  const inputHeapMb = Math.ceil(
    (estimateJsonHeapBytes(input.state) + estimateJsonHeapBytes(input.params ?? {})) / MB_BYTES,
  );
  if (inputHeapMb > MAX_INPUT_HEAP_MB) {
    throw new RuntimeSecurityError(
      'RUNTIME_INPUT_LIMIT_EXCEEDED',
      `Combined state and params have too many objects/fields (estimated ${inputHeapMb} MB, limit ${MAX_INPUT_HEAP_MB} MB); ` +
        'split into smaller batches or use sl_undo (kernel.undo) to roll back',
    );
  }
  // maxMemoryMb is the transform's own allowance; add headroom for input parsing and output serialization
  const outputHeadroomMb = Math.ceil((input.maxOutputBytes * 6) / MB_BYTES);
  const heapMb = Math.ceil(Math.min(1024, Math.max(16, input.maxMemoryMb)) + inputHeapMb * 2 + outputHeadroomMb);
  return { stateJson, paramsJson, heapMb, inputHeapMb };
}

/** Quantize Worker heap cap to 16 MiB buckets without the 1024 MiB cap applied to maxMemoryMb */
export function workerHeapBucket(heapMb: number): number {
  return Math.ceil(Math.max(16, heapMb) / 16) * 16;
}

/** Parse JSON returned by the sandbox and verify it can serve as the next input */
export function parseSandboxResult(resultJson: string, maxOutputBytes: number): { value: unknown; outputBytes: number } {
  const outputBytes = Buffer.byteLength(resultJson, 'utf8');
  if (outputBytes > maxOutputBytes) {
    throw new RuntimeSecurityError(
      'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
      `Transform result size (${outputBytes} bytes) exceeds limit (${maxOutputBytes} bytes); ${SHRINK_HINT}`,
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
 * In-sandbox serializer source (evaluated before guest code runs). Letting JSON.stringify flatten
 * huge strings causes a single large allocation, so we deduct from a byte budget while walking;
 * deductions never exceed the actual output length (omitted properties are not charged).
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
  // Only true boxed String objects have internal string data; instanceof can be spoofed via prototypes.
  // Plain objects may also have a length property: check the descriptor first to avoid slow throw-per-object checks.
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
  // Per-element replacer calls on large arrays are slow (can eat the transform timeout): copy plain data while
  // deducting budget, then use the native fast path. Each value is read once so getters/Proxies cannot return huge data on a second read.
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
  // Null prototype ensures tampered Array.prototype accessors or toJSON cannot affect this copy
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
  // Boxed Number/String objects with swapped prototypes still have internal slots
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
  // Extra metadata reads (proto, toStringTag) may throw where JSON.stringify would not: fall back to JSON.stringify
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
  '        const e = new _Error("Transform result exceeds limit (" + limit + " bytes)");' +
  '        e.code = "RUNTIME_OUTPUT_LIMIT_EXCEEDED";' +
  '        throw e;' +
  '      }' +
  '      return v;' +
  '    });' +
  '  };' +
  '})()';

/** Return the Node permission model CLI flag for the current Node version (--permission on >= 23.5/24, --experimental-permission on 22.13+ LTS) */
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
  /** Effective isolation tier used for this run (defaults to worker_permission) */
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
// Tier-0 Prewarmed W3C WebAssembly Crystallized Reflex Engine (zero host I/O, microsecond scalar ABI)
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

/** Zero floating-point error: convert a number or decimal string into a scaled fixed-point BigInt */
export function decimalToScaledBigInt(value: number | string, scale: number): bigint {
  const raw = typeof value === 'number' ? value.toFixed(scale) : value.trim();
  const match = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(raw);
  if (!match) {
    throw new RuntimeSecurityError('E_WASM_INVALID_DECIMAL', `Invalid fixed-point decimal value: "${raw}"`);
  }
  const sign = match[1] === '-' ? -1n : 1n;
  const intPart = match[2];
  const fracPart = match[3] ?? '';
  if (fracPart.length > scale) {
    const extra = fracPart.slice(scale);
    if (!/^0*$/.test(extra)) {
      throw new RuntimeSecurityError(
        'E_WASM_DECIMAL_PRECISION',
        `Fixed-point value "${raw}" has more decimal places than allowed scale=${scale}`,
      );
    }
  }
  const paddedFrac = fracPart.slice(0, scale).padEnd(scale, '0');
  return sign * BigInt(intPart + paddedFrac);
}

/** Convert a scaled fixed-point BigInt back to a decimal number preserving exact scale */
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
  throw new RuntimeSecurityError('E_WASM_INVALID_DATE', `Invalid date value: ${String(value)}`);
}

/** Recursively flatten an input value into i64 (BigInt) arguments per A-Lang Omega WASM ABI rules */
export function flattenWasmValue(value: unknown, abi: WasmFieldAbi, out: bigint[]): void {
  if (abi === 'int') {
    if (typeof value === 'bigint') {
      out.push(value);
      return;
    }
    if (typeof value !== 'number' || !Number.isInteger(value)) {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', `Expected integer input, got: ${String(value)}`);
    }
    out.push(BigInt(value));
    return;
  }
  if (abi === 'bool') {
    if (typeof value !== 'boolean') {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', `Expected boolean input, got: ${String(value)}`);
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
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', `Expected decimal input, got: ${String(value)}`);
    }
    out.push(decimalToScaledBigInt(value, abi.scale));
    return;
  }
  if (abi.kind === 'opinion') {
    const op = value as Record<string, unknown> | null;
    if (!op || typeof op !== 'object') {
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', 'Expected opinion object input');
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
      throw new RuntimeSecurityError('E_WASM_TYPE_MISMATCH', 'Expected record object input');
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
 * Tier-0 Zero-Capability WebAssembly Crystallized Reflex Pool (WasmReflexPool):
 *   - Instantiated with empty imports `{}` for physically zero host I/O capability
 *   - Verifies SHA-256 on every load; any 1-bit binary flip throws E_WASM_INTEGRITY_MISMATCH
 *   - Caches compiled WebAssembly.Instance objects in memory for microsecond latency
 */
export class WasmReflexPool {
  private readonly instances = new Map<string, WebAssembly.Instance>();

  private getOrInstantiate(wasmBytes: Uint8Array, expectedSha256: string): WebAssembly.Instance {
    const actualSha256 = createHash('sha256').update(wasmBytes).digest('hex');
    if (actualSha256 !== expectedSha256) {
      throw new RuntimeSecurityError(
        'E_WASM_INTEGRITY_MISMATCH',
        `WASM binary integrity check failed (expected ${expectedSha256.slice(0, 12)}..., got ${actualSha256.slice(0, 12)}...); possible tampering`,
      );
    }
    const cached = this.instances.get(actualSha256);
    if (cached) return cached;

    const mod = new WebAssembly.Module(new Uint8Array(wasmBytes));
    const instance = new WebAssembly.Instance(mod, {});
    this.instances.set(actualSha256, instance);
    return instance;
  }

  /** Execute exported WASM `check_<unitName>` rule or memory check */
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
        `WASM module is missing exported function "check_${params.unitName}"`,
      );
    }
    const flatArgs: bigint[] = [];
    for (const field of params.inputSchema) {
      flattenWasmValue(params.input[field.name], field.type, flatArgs);
    }
    const ok = fn(...flatArgs) === 1;
    return { ok, durationMs: performance.now() - started };
  }

  /** Execute exported WASM `transform_<transformName>__ok` and read all output leaf fields */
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
        `WASM module is missing exported function "transform_${params.transformName}__ok"`,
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
              `WASM module is missing opinion output function "transform_${params.transformName}__${prefix}__${c}"`,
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
          `WASM module is missing output function "transform_${params.transformName}__${prefix}"`,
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
// Tier-1 Prewarmed ZeroCapabilityWorkerPool (--permission + determinism lock + safe structuredClone)
// ============================================================================

/**
 * ArrayBuffer / TypedArray allocations live outside V8 heap and bypass resourceLimits; enforce
 * a per-execution cumulative byte budget inside the sandbox realm. Replacing constructors with
 * Proxies hides originals from guest code; native allocating methods (slice/toSorted/transfer...) are also wrapped.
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
      const e = new _Error('Binary buffer allocation exceeds memory limit (cumulative ' + limitBytes + ' bytes)');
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
    // Array-likes and iterables may lie about length or never terminate: iterate and charge before allocating
    const method = source[_iterator];
    let items = source;
    let n = 0;
    if (method !== undefined && method !== null) {
      if (typeof method !== 'function') throw new _TypeError('Symbol.iterator is not a function');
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
  // Guest code can override Symbol.species to fall back to built-in constructors, so copying methods must also charge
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
    // Coerce length argument once so valueOf cannot return two different values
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

  // WASM compilation is disabled in the sandbox; only WebAssembly.Memory could still allocate linear memory
  replace(globalThis, 'WebAssembly', Object.freeze({ Memory: function () { charge(Infinity); } }));
})
`;

/**
 * Defense layer 5 persistent Worker script:
 *   1. Starts with `--permission` and asserts zero fs/child/worker privileges
 *   2. Creates a fresh locked `vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } })` per request
 *   3. Blocks non-deterministic APIs (Math.random / Date) and injects a cycle-safe structuredClone inside the locked realm
 *   4. Enforces UTF-8 maxOutputBytes; all data crosses realms strictly as JSON
 */
const POOLED_ISOLATED_WORKER_SCRIPT = `
'use strict';
const { parentPort } = require('node:worker_threads');
const { types: utilTypes } = require('node:util');
const vm = require('node:vm');

function rejectDynamicImport() {
  const e = new Error('Dynamic import() is forbidden in the zero-capability sandbox');
  e.name = 'DeterministicViolationError';
  e.code = 'RUNTIME_NONDETERMINISTIC_API';
  throw e;
}

// Catch any unhandled async rejection (e.g. dynamic import()) so guest escapes cannot crash the host process
process.on('unhandledRejection', () => {
  // Swallow stray idle microtask rejections; synchronous entry and importModuleDynamically enforce the boundary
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
      const err = new Error('Worker permission model is not enforced or retains forbidden privileges');
      err.code = 'RUNTIME_PERMISSION_NOT_ENFORCED';
      throw err;
    }

    const sandbox = Object.create(null);
    ctx = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
      microtaskMode: 'afterEvaluate',
    });

    // Block non-deterministic and async escape APIs (Math.random / Date / FinalizationRegistry)
    vm.runInContext(
      '(function() {' +
      '  function deny(api) {' +
      '    const e = new Error("Using " + api + " in a deterministic pure transform is forbidden; use deterministic rules or pass values via params");' +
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

    // Inject cycle-safe structuredClone inside the locked realm so constructors stay inside the sandbox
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

    // Capture core intrinsics and a one-shot trampoline inside a trusted closure so guest code cannot tamper with globals or escape timeout via getters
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
      '          throw new _TypeError("Transform function must return a next-state object");' +
      '        }' +
      '        const resultJson = _boundedStringify(out, outputBudget);' +
      '        if (typeof resultJson !== "string") {' +
      '          const e = new Error("Transform output could not be serialized to valid JSON");' +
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
      '          throw new _TypeError("Transform code must evaluate to a function (state, params, actions) => nextState");' +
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
      const err = new Error('Transform output could not be serialized to valid JSON');
      err.code = 'RUNTIME_INVALID_OUTPUT';
      throw err;
    }
    const outputBytes = Buffer.byteLength(resultJson, 'utf8');
    if (outputBytes > maxOutputBytes) {
      const err = new Error(
        'Transform result size (' + outputBytes + ' bytes) exceeds limit (' + maxOutputBytes + ' bytes)',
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

/** Resolve active dual-sandbox fallback mode (defaults strictly to fail_closed unless explicitly configured) */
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
  '    const e = new Error("Using " + api + " in a deterministic pure transform is forbidden; use deterministic rules or pass values via params");' +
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
 * In-process locked VM fallback used when an outer sandbox blocks Node Worker creation and the caller
 * explicitly enables `vm_isolated_fallback`. Preserves null-prototype context, disabled string/wasm
 * codegen, determinism locks, timeouts, and output size limits.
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
        '          throw new _TypeError("Transform function must return a next-state object");' +
        '        }' +
        '        const resultJson = _boundedStringify(out, outputBudget);' +
        '        if (typeof resultJson !== "string") {' +
        '          const e = new Error("Transform output could not be serialized to valid JSON");' +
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
        '          throw new _TypeError("Transform code must evaluate to a function (state, params, actions) => nextState");' +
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
        'Dynamic import() is forbidden in the deterministic synchronous sandbox',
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
      throw new RuntimeSecurityError('RUNTIME_INVALID_OUTPUT', 'Transform output could not be serialized to valid JSON');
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
          `Transform exceeded timeout limit of ${input.timeoutMs}ms and was aborted by the sandbox`,
        );
      }
      throw new RuntimeSecurityError(code || 'RUNTIME_EXECUTION_ERROR', `${name}: ${msg}`);
    }
    throw new RuntimeSecurityError('RUNTIME_EXECUTION_ERROR', 'Guest threw a non-Error value');
  }
}

/**
 * Probe whether isolated Workers enforce the Node Permission Model (--permission) with zero privileges.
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
          rejectPromise(new Error(`Permission probe worker exited unexpectedly (exitCode=${code})`));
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
 * Dual-sandbox coexistence probe (for Docker / desktop CLI sandboxes / pre-MCP mount checks):
 * verifies that the outer host environment and State-Loop's inner Node `--permission` Worker sandbox
 * coexist without conflict, returning clear diagnostics and guidance if the outer sandbox blocks Workers.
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
    // If outer sandbox blocks fs.read, skip /.dockerenv detection
  }

  const diagnostics: string[] = [];
  if (outerPermissionModelActive) {
    diagnostics.push(
      `Outer Node process has --permission enabled (worker permission: ${outerAllowsWorker ? 'allowed' : 'blocked'}).`,
    );
  }
  if (outerContainerHints.length > 0) {
    diagnostics.push(`Detected outer isolation/container hints: ${outerContainerHints.join(', ')}.`);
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
          rejectPromise(new Error(`Dual-sandbox probe timed out (exceeded ${timeoutMs}ms)`));
        }, timeoutMs);
      }),
    ]);

    if (!ownProcess) {
      diagnostics.push(
        'Cannot spawn a child process for the sandbox (outer --permission lacks --allow-child-process, OS disallowed, or executable is not node). Sandbox Worker shares the host process: capability isolation still holds, but OOM inside a transform may abort the host process.',
      );
    }

    const zeroPriv = Boolean(
      probe.enforced && !probe.fsRead && !probe.fsWrite && !probe.child && !probe.worker,
    );

    if (zeroPriv) {
      diagnostics.push(
        'State-Loop inner Worker --permission sandbox verified (zero fs/child/worker privileges); coexists cleanly with outer container/CLI sandboxes.',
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
      'Inner Worker started, but zero-privilege flags could not be fully verified; check Node version (>= 24 required) and outer launch flags.',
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
        ? 'Outer sandbox currently blocks Node Worker creation (or restricts --permission). Fixes: (1) allow worker_threads in the outer sandbox; or (2) if an outer container/OS sandbox is present, explicitly set SL_SANDBOX_FALLBACK=vm_isolated_fallback.'
        : `Inner isolated Worker probe failed: ${e?.message ?? String(err)}`,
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
 * Prewarmed zero-capability worker pool (ZeroCapabilityWorkerPool), each Worker in its own child process (see sandbox-process.ts):
 *   - Bucketed by maxMemoryMb; idle Workers are `unref()`ed so tests and CLI processes exit cleanly
 *   - Immediately terminates and evicts any Worker that times out (infinite loop) or hits V8 OOM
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
    // Baseline guard: silently evict and terminate idle Workers on late errors or unexpected exit so the host never crashes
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
      throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'timeoutMs must be a positive number');
    }
    if (!Number.isFinite(maxMemoryMb) || maxMemoryMb <= 0) {
      throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'maxMemoryMb must be a positive number');
    }
    if (!Number.isFinite(maxOutputBytes) || maxOutputBytes <= 0) {
      throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'maxOutputBytes must be a positive number');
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
          `Outer sandbox blocked State-Loop isolated Worker creation (${detail}). ` +
            `Allow Node worker_threads in the outer sandbox, or explicitly set fallbackMode="vm_isolated_fallback" (or SL_SANDBOX_FALLBACK=vm_isolated_fallback) when an outer sandbox already provides isolation.`,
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
                `Outer sandbox blocked State-Loop isolated Worker startup (${err.message}). ` +
                  `Allow Node worker_threads in the outer sandbox, or explicitly set fallbackMode="vm_isolated_fallback" (or SL_SANDBOX_FALLBACK=vm_isolated_fallback) when an outer sandbox already provides isolation.`,
              ),
            );
            return;
          }
          rejectPromise(
            new RuntimeSecurityError(
              isOom ? 'RUNTIME_MEMORY_LIMIT_EXCEEDED' : 'RUNTIME_WORKER_ERROR',
              isOom
                ? `Isolated execution exceeded memory limit (${maxMemoryMb}MB): ${err.message}`
                : `Isolated worker error: ${err.message}`,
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
              `Isolated execution environment exited unexpectedly (exitCode=${code})`,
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
              `Isolated execution timed out (exceeded ${timeoutMs}ms); worker terminated`,
            ),
          );
          // Do not charge large-input parse time against transform timeout; the transform itself is still bounded by timeoutMs inside the sandbox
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
        const msg = payload.errorMessage ?? 'Isolated execution failed';
        if (payload.errorCode === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || msg.includes('timed out')) {
          poison = true;
          throw new RuntimeSecurityError(
            'RUNTIME_TIMEOUT',
            `Transform exceeded timeout limit of ${timeoutMs}ms and was aborted by the sandbox`,
          );
        }
        throw new RuntimeSecurityError(
          payload.errorCode ?? 'RUNTIME_EXECUTION_ERROR',
          `${payload.errorName ?? 'Error'}: ${msg}` +
            (payload.errorCode === 'RUNTIME_OUTPUT_LIMIT_EXCEEDED' ? `; ${SHRINK_HINT}` : ''),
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
      // Discard Workers with expanded heaps immediately after use so idle Workers do not retain large memory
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

// Each idle Worker owns a process, so cap total idle count at 4
const DEFAULT_WORKER_POOL = new ZeroCapabilityWorkerPool(4, 4);

/** Shut down the global prewarmed zero-capability Worker pool (idle Workers are already unref'd) */
export async function shutdownZeroCapabilityPool(): Promise<void> {
  await DEFAULT_WORKER_POOL.shutdown();
}

/**
 * Deterministic JS lexical state-machine scanner (replaces fragile regex stripping):
 * tracks single/double quotes, comments, regex literals, and nested template interpolations `${ ... }`,
 * preventing comment-inside-string misalignment, quotes inside regexes, and `${async () => import(...)}` bypasses.
 */
export function stripJsLiteralsAndComments(code: string): string {
  const out: string[] = [];
  const n = code.length;
  let i = 0;
  // Track brace nesting depth for each active `${ ... }` interpolation so matching `}` resumes template mode
  const templateBraceDepths: number[] = [];
  // Track previous significant token to disambiguate regex literal `/` vs division operator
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

    // 1. Single-line comments // ... (including V8 HTML-style <!-- and line-start -->)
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

    // 2. Block comments /* ... */
    if (ch === '/' && next === '*') {
      out.push(' ');
      i += 2;
      while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i += 1;
      if (i < n) i += 2;
      continue;
    }

    // 3. Single/double-quoted string literals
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

    // 4. Template literals `...` (preserve real expression code inside `${ ... }`)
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

    // 5. Track `{` / `}` inside `${ ... }` and resume scanning template tail on close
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
          // Continue consuming trailing template text until the next `${` or closing backtick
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

    // 6. Regular expression literals /pattern/flags (handles `/` and quotes inside [...] character classes)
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

    // 7. Regular code characters and identifier tracking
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
    // Compile only, do not execute
    new vm.Script(`"use strict"; (\n${sourceCode}\n)`);
    return true;
  } catch {
    return false;
  }
}

/**
 * Use V8's parser to detect import() / import.meta rather than relying solely on a custom lexer:
 * replace each `import` with `class` (valid as method/property name, invalid to call or access `.meta`).
 * If the replacement still parses, every `import` appeared only as an identifier, string, or comment.
 */
function usesImportExpression(sourceCode: string, skeleton: string): boolean {
  if (sourceCode.search(IMPORT_WORD) < 0) return false;
  if (parsesAsScript(sourceCode.replace(IMPORT_WORD, 'class'))) return false;
  // If original code already has a syntax error, let the sandbox report it; fall back to lexical check
  return parsesAsScript(sourceCode) || /(?:^|[^\w$.])import\s*(?:\(|\.)/.test(skeleton);
}

export function assertSyncPureSourceCode(sourceCode: string): void {
  const skeleton = stripJsLiteralsAndComments(sourceCode);
  if (/(?:^|[^\w$.])async\s*(?:\*|\bfunction\b|\(|[A-Za-z_$][\w$]*\s*(?:=>|\())/.test(skeleton)) {
    throw new RuntimeSecurityError(
      'RUNTIME_NONDETERMINISTIC_API',
      'Async functions and microtask scheduling are forbidden in the deterministic synchronous sandbox',
    );
  }
  if (usesImportExpression(sourceCode, skeleton)) {
    throw new RuntimeSecurityError(
      'RUNTIME_NONDETERMINISTIC_API',
      'Dynamic import() and import.meta are forbidden in the deterministic synchronous sandbox',
    );
  }
}

/**
 * Zero-Capability Isolated Execution Engine (ZeroCapabilityRuntime):
 * runs agent transform functions at low latency inside a prewarmed `--permission` Worker pool
 * with a fresh locked `vm.createContext` realm per call, determinism locks, cycle-safe structuredClone,
 * and strict memory/output limits.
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
