import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { types as utilTypes } from 'node:util';
import vm from 'node:vm';
import type {
  DeterministicExecutionEnv,
  DualSecurityLabel,
  FieldLabelMap,
  SSIAccessWitness,
  SSIConflictCheckResult,
  SSIConflictDetail,
  SSIContainerKeysetRead,
  SSIPointRead,
  SSIReadOnlyToolRequest,
  SSITransformRequest,
  VerifiedExecutionEnvelope,
  ZeroMemorizationScanResult,
} from './aesa-types.ts';
import type { EpistemicLevel } from './epistemic.ts';
import {
  DEFAULT_MAX_JSON_DEPTH,
  DEFAULT_MAX_MEMORY_MB,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_TIMEOUT_MS,
  LOCKED_VM_DETERMINISM_BLOCK_SCRIPT,
  LOCKED_VM_SAFE_CLONE_SCRIPT,
  RuntimeSecurityError,
  assertMaxJsonDepth,
  assertSyncPureSourceCode,
  getNodePermissionExecArgv,
  isOuterSandboxWorkerBlockError,
  BOUNDED_STRINGIFY_SOURCE,
  parseSandboxResult,
  prepareWorkerInput,
  workerHeapBucket,
  resolveSandboxFallbackMode,
  type SandboxFallbackMode,
} from './runtime.ts';
import { startSandboxWorker, takeSandboxSlot } from './sandbox-process.ts';
import type { SandboxWorker } from './sandbox-process.ts';

// ============================================================================
// 1. 規範化確定性序列化、路徑解析與精確差異計算
// ============================================================================

const DANGEROUS_PATH_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const EPISTEMIC_RANK: Record<EpistemicLevel, number> = {
  axiom: 0,
  verified: 1,
  grounded: 2,
  claim: 3,
  untrusted: 4,
};

const RANK_TO_EPISTEMIC: EpistemicLevel[] = [
  'axiom',
  'verified',
  'grounded',
  'claim',
  'untrusted',
];

/**
 * 規範化確定性 JSON 序列化：遞迴排序物件鍵，確保不同屬性插入順序產出完全一致的雜湊。
 */
export function canonicalJsonStringify(value: unknown, _depth = 0): string {
  if (_depth === 0) {
    assertMaxJsonDepth(value, DEFAULT_MAX_JSON_DEPTH, 'canonicalJson');
  }
  if (value === undefined) return 'undefined';
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? 'null' : canonicalJsonStringify(item, _depth + 1),
    );
    return `[${items.join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const v = obj[key];
    if (v === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalJsonStringify(v, _depth + 1)}`);
  }
  return `{${pairs.join(',')}}`;
}

/** 對含點號／中括號／反斜線的物件鍵名進行跳脫，避免與路徑分隔符混淆 */
function escapePathSegment(seg: string): string {
  return seg.replace(/\\/g, '\\\\').replace(/\./g, '\\.').replace(/\[/g, '\\[').replace(/\]/g, '\\]');
}

/** 計算任意 JSON 值之規範化 SHA-256 十六進位雜湊 */
export function computeCanonicalDigest(value: unknown): string {
  return createHash('sha256').update(canonicalJsonStringify(value), 'utf8').digest('hex');
}

/** 將路徑中的精確陣列索引 `[0]`、`[12]` 正規化為萬用路徑 `[*]` */
export function normalizePathForWildcard(path: string): string {
  return path.replace(/(?<!\\)\[\d+\]/g, '[*]');
}

/** 將點號與中括號混合路徑（支援 `\.` / `\[` 跳脫鍵名）拆解為安全區段陣列 */
function parseCanonicalPath(canonicalPath: string): string[] {
  if (!canonicalPath) return [];
  const segments: string[] = [];
  let cur = '';
  let i = 0;
  const pushCur = (): void => {
    if (!cur) return;
    if (DANGEROUS_PATH_KEYS.has(cur)) {
      throw new RuntimeSecurityError('RUNTIME_DANGEROUS_PATH', `禁止存取危險屬性路徑：${cur}`);
    }
    segments.push(cur);
    cur = '';
  };
  while (i < canonicalPath.length) {
    const ch = canonicalPath[i]!;
    if (ch === '\\' && i + 1 < canonicalPath.length) {
      cur += canonicalPath[i + 1]!;
      i += 2;
      continue;
    }
    if (ch === '.') {
      pushCur();
      i += 1;
      continue;
    }
    if (ch === '[') {
      pushCur();
      const close = canonicalPath.indexOf(']', i + 1);
      if (close === -1) {
        cur += canonicalPath.slice(i);
        break;
      }
      const idxSeg = canonicalPath.slice(i + 1, close);
      if (DANGEROUS_PATH_KEYS.has(idxSeg)) {
        throw new RuntimeSecurityError('RUNTIME_DANGEROUS_PATH', `禁止存取危險屬性路徑：${idxSeg}`);
      }
      if (idxSeg.length > 0) segments.push(idxSeg);
      i = close + 1;
      continue;
    }
    cur += ch;
    i += 1;
  }
  pushCur();
  return segments;
}

/** 依據規範路徑讀取目標物件中的精確值與存在性 */
export function readPathAt(root: unknown, canonicalPath: string): { exists: boolean; value: unknown } {
  if (canonicalPath === '') {
    return { exists: root !== undefined, value: root };
  }
  const segments = parseCanonicalPath(canonicalPath);
  let cursor: unknown = root;
  for (const seg of segments) {
    if (cursor === null || cursor === undefined || typeof cursor !== 'object') {
      return { exists: false, value: undefined };
    }
    if (Array.isArray(cursor)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cursor.length) {
        return { exists: false, value: undefined };
      }
      cursor = cursor[idx];
    } else {
      const obj = cursor as Record<string, unknown>;
      if (!Object.prototype.hasOwnProperty.call(obj, seg)) {
        return { exists: false, value: undefined };
      }
      cursor = obj[seg];
    }
  }
  return { exists: true, value: cursor };
}

/**
 * 計算兩個狀態物件間的精確差異路徑（保留陣列索引 `[0]`、`[1]`，供 SSI 衝突檢測使用）。
 */
export function computeExactDiffPaths(before: unknown, after: unknown): string[] {
  assertMaxJsonDepth(before, DEFAULT_MAX_JSON_DEPTH, 'beforeState');
  assertMaxJsonDepth(after, DEFAULT_MAX_JSON_DEPTH, 'afterState');
  const paths = new Set<string>();

  const walk = (a: unknown, b: unknown, prefix: string): void => {
    if (Object.is(a, b)) return;
    if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
      paths.add(prefix || '$');
      return;
    }

    const aIsArray = Array.isArray(a);
    const bIsArray = Array.isArray(b);
    if (aIsArray !== bIsArray) {
      paths.add(prefix || '$');
      return;
    }

    if (aIsArray && bIsArray) {
      if (a.length !== b.length) {
        paths.add(`${prefix || '$'}.$length`);
      }
      const maxLen = Math.max(a.length, b.length);
      for (let i = 0; i < maxLen; i += 1) {
        const nextPrefix = prefix ? `${prefix}[${i}]` : `[${i}]`;
        walk(a[i], b[i], nextPrefix);
      }
      return;
    }

    const objA = a as Record<string, unknown>;
    const objB = b as Record<string, unknown>;
    const keys = new Set([...Object.keys(objA), ...Object.keys(objB)]);
    for (const key of keys) {
      const escaped = escapePathSegment(key);
      const nextPrefix = prefix ? `${prefix}.${escaped}` : escaped;
      walk(objA[key], objB[key], nextPrefix);
    }
  };

  walk(before, after, '');
  return Array.from(paths).sort();
}

function pathsOverlap(pathA: string, pathB: string): boolean {
  if (pathA === pathB) return true;
  if (pathA === '$' || pathB === '$') return true;
  if (pathA.startsWith(`${pathB}.`) || pathA.startsWith(`${pathB}[`)) return true;
  if (pathB.startsWith(`${pathA}.`) || pathB.startsWith(`${pathA}[`)) return true;
  return false;
}

// ============================================================================
// 2. 欄位級雙重安全格汙點推導與零常數外洩掃描
// ============================================================================

function createDefaultLabel(): DualSecurityLabel {
  return {
    integrityLevel: 'verified',
    confidentialityClearance: {
      tenantId: 'default',
      requiredPermissions: [],
      rlsScopeTag: 'global_schema_only',
    },
    provenanceDagRoot: createHash('sha256').update('verified::default::[]', 'utf8').digest('hex'),
    ancestorSourceIds: [],
  };
}

function collectPathPrefixes(path: string): string[] {
  if (!path) return [''];
  const prefixes = new Set<string>();
  const addVariants = (p: string): void => {
    prefixes.add(p);
    prefixes.add(normalizePathForWildcard(p));
  };
  addVariants(path);

  const segments = parseCanonicalPath(path);
  let acc = '';
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (/^\d+$/.test(seg)) {
      acc = `${acc}[${seg}]`;
    } else {
      acc = acc ? `${acc}.${seg}` : seg;
    }
    addVariants(acc);
  }
  return Array.from(prefixes);
}

/**
 * 依據沙盒存取路徑與欄位安全標籤映射，計算雙重安全格上界（Lattice Join）：
 *   - 完整性等級取最大 rank（最低可信度），從執行層根治隱式控制流汙點洗白
 *   - 機密權限取聯集、RLS 範圍取最嚴格交集組合
 *   - 祖先證據 ID 以排序整數陣列合併（無 64-bit 位元遮罩上限）
 */
export function computeDerivedDualLabel(
  accessedPaths: string[],
  fieldLabels?: FieldLabelMap,
  defaultLabel?: DualSecurityLabel,
): DualSecurityLabel {
  const base = defaultLabel ?? createDefaultLabel();
  let maxRank = EPISTEMIC_RANK[base.integrityLevel];
  const tenantId = base.confidentialityClearance.tenantId;
  const permissions = new Set<string>(base.confidentialityClearance.requiredPermissions);
  const nonGlobalScopes = new Set<string>();
  if (
    base.confidentialityClearance.rlsScopeTag &&
    base.confidentialityClearance.rlsScopeTag !== 'global_schema_only'
  ) {
    nonGlobalScopes.add(base.confidentialityClearance.rlsScopeTag);
  }
  const ancestors = new Set<number>(base.ancestorSourceIds);
  const provenanceRoots = new Set<string>();
  if (base.provenanceDagRoot) {
    provenanceRoots.add(base.provenanceDagRoot);
  }

  if (fieldLabels) {
    for (const accessedPath of accessedPaths) {
      const candidates = collectPathPrefixes(accessedPath);
      for (const candidateKey of candidates) {
        const matched = fieldLabels[candidateKey];
        if (!matched) continue;
        const rank = EPISTEMIC_RANK[matched.integrityLevel];
        if (rank > maxRank) {
          maxRank = rank;
        }
        for (const perm of matched.confidentialityClearance.requiredPermissions) {
          permissions.add(perm);
        }
        const scope = matched.confidentialityClearance.rlsScopeTag;
        if (scope && scope !== 'global_schema_only') {
          nonGlobalScopes.add(scope);
        }
        for (const srcId of matched.ancestorSourceIds) {
          ancestors.add(srcId);
        }
        if (matched.provenanceDagRoot) {
          provenanceRoots.add(matched.provenanceDagRoot);
        }
      }
    }
  }

  const integrityLevel = RANK_TO_EPISTEMIC[maxRank] ?? 'untrusted';
  const sortedPerms = Array.from(permissions).sort();
  const sortedScopes = Array.from(nonGlobalScopes).sort();
  const rlsScopeTag = sortedScopes.length === 0 ? 'global_schema_only' : sortedScopes.join('+');
  const sortedAncestors = Array.from(ancestors).sort((a, b) => a - b);
  const sortedRoots = Array.from(provenanceRoots).sort();

  const provenanceDagRoot = createHash('sha256')
    .update(
      canonicalJsonStringify({
        integrityLevel,
        tenantId,
        rlsScopeTag,
        ancestors: sortedAncestors,
        parents: sortedRoots,
      }),
      'utf8',
    )
    .digest('hex');

  return {
    integrityLevel,
    confidentialityClearance: {
      tenantId,
      requiredPermissions: sortedPerms,
      rlsScopeTag,
    },
    provenanceDagRoot,
    ancestorSourceIds: sortedAncestors,
  };
}

/**
 * 零常數記憶外洩靜態掃描器（Zero-Memorization Constant Sanitizer）：
 * 移除註解後檢查候選工具碼是否寫死租戶特定私密字串、實體 ID 或機密常數。
 */
export function scanZeroMemorizationLeaks(
  sourceCode: string,
  sensitiveLiterals: string[],
): ZeroMemorizationScanResult {
  // 不可剝除 `//` 或 `/* */` 註解：註解內容與含 `https://` 之 URL 原文均會持久化並匯出至 SKILL.md / lessons.md
  const leaked = new Set<string>();
  for (const raw of sensitiveLiterals) {
    const literal = raw.trim();
    if (literal.length < 3) continue;
    if (sourceCode.includes(literal)) {
      leaked.add(literal);
    }
  }
  const leakedLiterals = Array.from(leaked).sort();
  return {
    passed: leakedLiterals.length === 0,
    leakedLiterals,
  };
}

// ============================================================================
// 3. 完整 SSI 衝突檢查器（寫-寫 / 讀-寫偏斜 / 插入幻讀 / 容器鍵集幻讀）
// ============================================================================

/**
 * 驗證分支之 `SSIAccessWitness` 在面對主線演進（`mainLineBefore -> mainLineAfter`）時
 * 是否滿足嚴格可序列化（Strict Serializability）無衝突條件。
 */
export function checkSSIConflict(
  witness: SSIAccessWitness,
  mainLineBefore: unknown,
  mainLineAfter: unknown,
): SSIConflictCheckResult {
  const conflicts: SSIConflictDetail[] = [];
  const mainDiffPaths = computeExactDiffPaths(mainLineBefore, mainLineAfter);

  // 1. Write-Write 衝突檢查
  for (const wPath of witness.writePaths) {
    for (const mPath of mainDiffPaths) {
      if (pathsOverlap(wPath, mPath)) {
        conflicts.push({
          kind: 'write_write',
          path: wPath,
          reason: `寫入路徑 "${wPath}" 與主線變更路徑 "${mPath}" 重疊`,
        });
        break;
      }
    }
  }

  // 2. Read-Write Skew 檢查（即使 writePaths 完全不相交，只要讀取前提被主線改動即攔截）
  for (const read of witness.pointReads) {
    const current = readPathAt(mainLineAfter, read.path);
    if (!current.exists) {
      conflicts.push({
        kind: 'read_write_skew',
        path: read.path,
        reason: `讀取前提路徑 "${read.path}" 已被主線移除`,
      });
      continue;
    }
    const currentDigest = computeCanonicalDigest(current.value);
    if (currentDigest !== read.valueDigest) {
      conflicts.push({
        kind: 'read_write_skew',
        path: read.path,
        reason: `讀取前提路徑 "${read.path}" 的值已遭主線異動（Write Skew 風險）`,
      });
    }
  }

  // 3. Absence Phantom 檢查（先前確認不存在的鍵已被主線插入）
  for (const absentPath of witness.absenceReads) {
    const current = readPathAt(mainLineAfter, absentPath);
    if (current.exists && current.value !== undefined) {
      conflicts.push({
        kind: 'phantom_insert',
        path: absentPath,
        reason: `原不存在之鍵 "${absentPath}" 已被主線新增（插入幻讀）`,
      });
    }
  }

  // 4. Container Keyset / Range Phantom 檢查（容器鍵集合或陣列長度已遭主線改變）
  for (const containerRead of witness.containerKeysetReads) {
    const current = readPathAt(mainLineAfter, containerRead.path);
    if (!current.exists || current.value === null || typeof current.value !== 'object') {
      conflicts.push({
        kind: 'phantom_keyset',
        path: containerRead.path,
        reason: `已掃描容器 "${containerRead.path || '<root>'}" 已不存在或型別改變`,
      });
      continue;
    }
    if (Array.isArray(current.value)) {
      const currentKeysetDigest = computeCanonicalDigest(Object.keys(current.value).sort());
      if (
        (containerRead.length !== undefined && current.value.length !== containerRead.length) ||
        currentKeysetDigest !== containerRead.keysetDigest
      ) {
        conflicts.push({
          kind: 'phantom_keyset',
          path: containerRead.path,
          reason: `已掃描陣列 "${containerRead.path || '<root>'}" 長度或索引鍵集已變動（區間幻讀）`,
        });
      }
    } else {
      const currentKeysetDigest = computeCanonicalDigest(
        Object.keys(current.value as Record<string, unknown>).sort(),
      );
      if (currentKeysetDigest !== containerRead.keysetDigest) {
        conflicts.push({
          kind: 'phantom_keyset',
          path: containerRead.path,
          reason: `已掃描物件 "${containerRead.path || '<root>'}" 鍵集合已變動（枚舉幻讀）`,
        });
      }
    }
  }

  const hasConflict = conflicts.length > 0;
  return {
    hasConflict,
    conflicts,
    canFastMerge: !hasConflict,
    requiresDeterministicReplay: hasConflict,
  };
}

// ============================================================================
// 4. 零能力 SSI Worker 執行緒池（含 Read/Write/Absence/Keyset Proxy）
// ============================================================================

const SSI_HARNESS_SCRIPT = `(function() {
  const _JSONParse = JSON.parse;
  const _JSONStringify = JSON.stringify;
  const _ObjectCreate = Object.create;
  const _ObjectFreeze = Object.freeze;
  const _ObjectKeys = Object.keys;
  const _HasOwn = Object.prototype.hasOwnProperty;
  const _ArrayIsArray = Array.isArray;
  const _ArrayFrom = Array.from;
  const _boundedStringify = ${BOUNDED_STRINGIFY_SOURCE};
  const _ArraySort = Array.prototype.sort;
  const _ArrayPush = Array.prototype.push;
  const _ArrayJoin = Array.prototype.join;
  const _Map = Map;
  const _MapSet = Map.prototype.set;
  const _MapGet = Map.prototype.get;
  const _MapHas = Map.prototype.has;
  const _MapForEach = Map.prototype.forEach;
  const _Set = Set;
  const _SetAdd = Set.prototype.add;
  const _SetHas = Set.prototype.has;
  const _WeakMap = WeakMap;
  const _WeakMapGet = WeakMap.prototype.get;
  const _WeakMapSet = WeakMap.prototype.set;
  const _Proxy = Proxy;
  const _ReflectGet = Reflect.get;
  const _ReflectOwnKeys = Reflect.ownKeys;
  const _ReflectGetOwnPropertyDescriptor = Reflect.getOwnPropertyDescriptor;
  const _ReflectSet = Reflect.set;
  const _ReflectDeleteProperty = Reflect.deleteProperty;
  const _ReflectDefineProperty = Reflect.defineProperty;
  const _ReflectSetPrototypeOf = Reflect.setPrototypeOf;
  const _ReflectPreventExtensions = Reflect.preventExtensions;
  const _String = String;
  const _FromCharCode = String.fromCharCode;
  const _Error = Error;
  const _TypeError = TypeError;
  const _RegExpTest = RegExp.prototype.test;
  const _INDEX_RE = /^(0|[1-9]\\d*)$/;
  const MUTATING_ARRAY_METHODS = new _Set(["push","pop","shift","unshift","splice","sort","reverse","fill","copyWithin"]);
  const IGNORED_PROPS = new _Set(["toJSON","then","valueOf","toString"]);
  let armedJob = null;
  function canonicalJson(val) {
    if (val === undefined) return "undefined";
    if (val === null || typeof val !== "object") return _JSONStringify(val);
    if (_ArrayIsArray(val)) {
      const parts = [];
      for (let i = 0; i < val.length; i++) _ArrayPush.call(parts, val[i] === undefined ? "null" : canonicalJson(val[i]));
      return "[" + _ArrayJoin.call(parts, ",") + "]";
    }
    const keys = _ArraySort.call(_ObjectKeys(val));
    const pairs = [];
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (val[k] === undefined) continue;
      _ArrayPush.call(pairs, _JSONStringify(k) + ":" + canonicalJson(val[k]));
    }
    return "{" + _ArrayJoin.call(pairs, ",") + "}";
  }
  function escapeSeg(seg) {
    const s = _String(seg);
    let out = "";
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code === 92 || code === 46 || code === 91 || code === 93) out += _FromCharCode(92) + s[i];
      else out += s[i];
    }
    return out;
  }
  function joinPath(base, prop, isArray) {
    if (isArray && _RegExpTest.call(_INDEX_RE, prop)) {
      return base ? base + "[" + prop + "]" : "[" + prop + "]";
    }
    const seg = escapeSeg(prop);
    return base ? base + "." + seg : seg;
  }
  function throwReadOnlyError(op, path) {
    const e = new _Error("唯讀工具禁止對狀態執行 " + op + " 操作：" + (path || "<root>"));
    e.name = "ReadOnlyMutationError";
    e.code = "RUNTIME_READONLY_MUTATION_VIOLATION";
    throw e;
  }
  function serializeErr(err) {
    let errorName = "Error";
    let errorCode = "RUNTIME_EXECUTION_ERROR";
    let errorMessage = "Execution error";
    try {
      if (err && typeof err.name === "string" && err.name) errorName = err.name;
      else if (err && err.name !== undefined) errorName = _String(err.name);
    } catch (_) {}
    try {
      if (err && typeof err.code === "string" && err.code) errorCode = err.code;
      else if (err && err.code !== undefined) errorCode = _String(err.code);
    } catch (_) {}
    try {
      if (err && typeof err.message === "string") errorMessage = err.message;
      else if (err && err.message !== undefined) errorMessage = _String(err.message);
      else errorMessage = _String(err);
    } catch (_) { errorMessage = "Unserializable guest exception"; }
    const env = _ObjectCreate(null);
    env.ok = false;
    env.errorName = errorName;
    env.errorCode = errorCode;
    env.errorMessage = errorMessage;
    return _JSONStringify(env);
  }
  const trampolineKey = "__sl_ssi_exec";
  Object.defineProperty(globalThis, trampolineKey, {
    value: function() {
      const job = armedJob;
      armedJob = null;
      if (!job) throw new _TypeError("NOT_ARMED");
      try {
        return job();
      } catch (err) {
        return serializeErr(err);
      }
    },
    writable: false,
    configurable: false,
    enumerable: false,
  });
  return {
    trampolineKey: trampolineKey,
    arm: function(fn, sJson, pJson, eJson, readOnly, actionsObj, maxBytes) {
      const __rawState = _JSONParse(sJson);
      const __params = _JSONParse(pJson);
      const __env = _ObjectFreeze(_JSONParse(eJson));
      const __actions = actionsObj ? _ObjectFreeze(actionsObj) : null;
      const __pointReads = new _Map();
      const __absenceReads = new _Set();
      const __containerKeysets = new _Map();
      const __vmWritePaths = new _Set();
      const __proxyCache = new _WeakMap();
      let __trackingEnabled = true;
      function recordContainerKeyset(target, path) {
        if (!__trackingEnabled) return;
        const keys = _ArraySort.call(_ObjectKeys(target));
        const entry = _ObjectCreate(null);
        entry.keysJson = canonicalJson(keys);
        if (_ArrayIsArray(target)) entry.length = target.length;
        _MapSet.call(__containerKeysets, path, entry);
      }
      function wrapProxy(target, path, isReadOnly) {
        if (target === null || typeof target !== "object") return target;
        let byPath = _WeakMapGet.call(__proxyCache, target);
        if (byPath && _MapHas.call(byPath, path)) return _MapGet.call(byPath, path);
        const isArr = _ArrayIsArray(target);
        const proxy = new _Proxy(target, {
          get(t, prop, receiver) {
            if (typeof prop === "symbol") {
              return _ReflectGet(t, prop, receiver);
            }
            if (isArr) {
              if (isReadOnly && _SetHas.call(MUTATING_ARRAY_METHODS, prop)) {
                return function() { throwReadOnlyError("Array." + prop, path); };
              }
              if (prop === "length") {
                recordContainerKeyset(t, path);
                return t.length;
              }
              if (!_HasOwn.call(t, prop) && typeof t[prop] === "function") {
                return _ReflectGet(t, prop, receiver);
              }
            }
            const childPath = joinPath(path, prop, isArr);
            if (!_HasOwn.call(t, prop)) {
              if (_SetHas.call(IGNORED_PROPS, prop)) {
                return _ReflectGet(t, prop, receiver);
              }
              if (__trackingEnabled) _SetAdd.call(__absenceReads, childPath);
              const protoVal = _ReflectGet(t, prop, receiver);
              return typeof protoVal === "function" ? protoVal : undefined;
            }
            const val = t[prop];
            if (val === undefined) {
              if (__trackingEnabled) _SetAdd.call(__absenceReads, childPath);
              return undefined;
            }
            if (val === null || typeof val !== "object") {
              if (__trackingEnabled) _MapSet.call(__pointReads, childPath, canonicalJson(val));
              return val;
            }
            return wrapProxy(val, childPath, isReadOnly);
          },
          getOwnPropertyDescriptor(t, prop) {
            const desc = _ReflectGetOwnPropertyDescriptor(t, prop);
            if (typeof prop === "symbol") {
              return desc;
            }
            if (isArr && prop === "length") {
              recordContainerKeyset(t, path);
              return desc;
            }
            const childPath = joinPath(path, prop, isArr);
            if (!desc) {
              if (__trackingEnabled) _SetAdd.call(__absenceReads, childPath);
              return undefined;
            }
            if ("value" in desc) {
              const val = desc.value;
              if (val === undefined) {
                if (__trackingEnabled) _SetAdd.call(__absenceReads, childPath);
                return desc;
              }
              if (val === null || typeof val !== "object") {
                if (__trackingEnabled) _MapSet.call(__pointReads, childPath, canonicalJson(val));
                return desc;
              }
              return {
                configurable: desc.configurable,
                enumerable: desc.enumerable,
                writable: desc.writable,
                value: wrapProxy(val, childPath, isReadOnly),
              };
            }
            return desc;
          },
          has(t, prop) {
            if (typeof prop === "string" && __trackingEnabled) {
              const childPath = joinPath(path, prop, isArr);
              if (_HasOwn.call(t, prop) && t[prop] !== undefined) {
                const v = t[prop];
                if (v === null || typeof v !== "object") _MapSet.call(__pointReads, childPath, canonicalJson(v));
              } else {
                _SetAdd.call(__absenceReads, childPath);
              }
            }
            return _HasOwn.call(t, prop);
          },
          ownKeys(t) {
            recordContainerKeyset(t, path);
            return _ReflectOwnKeys(t);
          },
          set(t, prop, val) {
            const childPath = typeof prop === "string" ? joinPath(path, prop, isArr) : path;
            if (isReadOnly) throwReadOnlyError("set", childPath);
            if (__trackingEnabled && typeof prop === "string") _SetAdd.call(__vmWritePaths, childPath);
            return _ReflectSet(t, prop, val);
          },
          deleteProperty(t, prop) {
            const childPath = typeof prop === "string" ? joinPath(path, prop, isArr) : path;
            if (isReadOnly) throwReadOnlyError("delete", childPath);
            if (__trackingEnabled && typeof prop === "string") _SetAdd.call(__vmWritePaths, childPath);
            return _ReflectDeleteProperty(t, prop);
          },
          defineProperty(t, prop, desc) {
            const childPath = typeof prop === "string" ? joinPath(path, prop, isArr) : path;
            if (isReadOnly) throwReadOnlyError("defineProperty", childPath);
            if (__trackingEnabled && typeof prop === "string") _SetAdd.call(__vmWritePaths, childPath);
            return _ReflectDefineProperty(t, prop, desc);
          },
          setPrototypeOf(t, proto) {
            if (isReadOnly) throwReadOnlyError("setPrototypeOf", path);
            return _ReflectSetPrototypeOf(t, proto);
          },
          preventExtensions(t) {
            if (isReadOnly) throwReadOnlyError("preventExtensions", path);
            return _ReflectPreventExtensions(t);
          },
        });
        if (!byPath) {
          byPath = new _Map();
          _WeakMapSet.call(__proxyCache, target, byPath);
        }
        _MapSet.call(byPath, path, proxy);
        return proxy;
      }
      const stateProxy = wrapProxy(__rawState, "", readOnly);
      armedJob = function() {
        if (typeof fn !== "function") {
          throw new _TypeError(readOnly ? "唯讀工具必須是一個函式 (state, params, env) => result" : "轉換程式必須是一個函式 (state, params, actions, env) => nextState");
        }
        const out = readOnly ? fn(stateProxy, __params, __env) : fn(stateProxy, __params, __actions, __env);
        __trackingEnabled = false;
        let resultJson;
        if (readOnly) {
          resultJson = out === undefined ? "null" : _boundedStringify(out, maxBytes);
          if (typeof resultJson !== "string") { throw new _TypeError("唯讀工具回傳值無法序列化為 JSON"); }
        } else {
          if (out === undefined || out === null || typeof out !== "object") { throw new _TypeError("轉換函式必須回傳新狀態物件"); }
          resultJson = _boundedStringify(out, maxBytes);
          if (typeof resultJson !== "string") { throw new _TypeError("轉換函式回傳值無法序列化為 JSON"); }
        }
        const pointReads = [];
        _MapForEach.call(__pointReads, function(canonicalVal, p) {
          const item = _ObjectCreate(null);
          item.path = p;
          item.canonicalVal = canonicalVal;
          _ArrayPush.call(pointReads, item);
        });
        const containerKeysetReads = [];
        _MapForEach.call(__containerKeysets, function(entry, p) {
          const item = _ObjectCreate(null);
          item.path = p;
          item.keysJson = entry.keysJson;
          if (entry.length !== undefined) item.length = entry.length;
          _ArrayPush.call(containerKeysetReads, item);
        });
        const witnessObj = _ObjectCreate(null);
        witnessObj.pointReads = pointReads;
        witnessObj.absenceReads = _ArrayFrom(__absenceReads);
        witnessObj.containerKeysetReads = containerKeysetReads;
        witnessObj.vmWritePaths = _ArrayFrom(__vmWritePaths);
        const env = _ObjectCreate(null);
        env.ok = true;
        env.resultJson = resultJson;
        env.rawWitnessJson = _JSONStringify(witnessObj);
        return _JSONStringify(env);
      };
    },
    armError: function(errVal) {
      armedJob = function() { throw errVal; };
    },
  };
})();`;

const SSI_WORKER_SCRIPT = `
'use strict';
const { parentPort } = require('node:worker_threads');
const vm = require('node:vm');

function rejectDynamicImport() {
  const e = new Error('禁止在 SSI 零能力沙盒中使用動態 import()');
  e.name = 'DeterministicViolationError';
  e.code = 'RUNTIME_NONDETERMINISTIC_API';
  throw e;
}

process.on('unhandledRejection', () => {});
process.on('uncaughtException', () => {
  process.exit(1);
});

parentPort.on('message', (req) => {
  const {
    id,
    mode,
    sourceCode,
    stateJson,
    paramsJson,
    envJson,
    actionSources,
    timeoutMs,
    maxOutputBytes,
  } = req;
  const started = performance.now();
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

    const ctx = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
      microtaskMode: 'afterEvaluate',
    });

    // 封鎖非確定性與非同步逃逸 API（Math.random / Date / FinalizationRegistry）
    vm.runInContext(
      '(function() {' +
      '  function deny(api) {' +
      '    const e = new Error("禁止在確定性沙盒中使用 " + api + "，請改用注入之 env.logicalTimestamp 或 env.deterministicSeed");' +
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

    // 注入完整安全結構化深拷貝（structuredClone：保留 RegExp / Map / Set / ArrayBuffer / TypedArray）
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
      '      const copy = new val.constructor(val.buffer.slice(val.byteOffset, val.byteOffset + val.byteLength));' +
      '      seen.set(val, copy);' +
      '      return copy;' +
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
      '  function safeStructuredClone(value) { return cloneValue(value, new WeakMap()); }' +
      '  Object.freeze(safeStructuredClone);' +
      '  Object.defineProperty(globalThis, "structuredClone", { value: safeStructuredClone, writable: false, configurable: false });' +
      '})();',
      ctx,
      { timeout: timeoutMs },
    );

    // 在不受 guest 觸及的可信閉包內建置 SSI Proxy 與見證收集器（單一事實來源 SSI_HARNESS_SCRIPT）
    const harness = vm.runInContext(${JSON.stringify(SSI_HARNESS_SCRIPT)}, ctx, { timeout: timeoutMs });

    // 凍結核心原型，徹底杜絕 guest 透過 Object.prototype getter / 偽鍵洩漏裸物件或繞過 absenceReads 幻讀檢測
    vm.runInContext(
      '(function() {' +
      '  Object.freeze(Object.prototype);' +
      '  Object.freeze(Array.prototype);' +
      '  Object.freeze(Function.prototype);' +
      '  Object.freeze(String.prototype);' +
      '  Object.freeze(Number.prototype);' +
      '  Object.freeze(Boolean.prototype);' +
      '})();',
      ctx,
      { timeout: timeoutMs },
    );

    let actionsObj = null;
    if (mode !== 'readonly') {
      actionsObj = vm.runInContext('Object.create(null)', ctx, { timeout: timeoutMs });
      for (const [name, code] of Object.entries(actionSources || {})) {
        const actScript = new vm.Script('"use strict"; (\\n' + code + '\\n)', {
          importModuleDynamically: rejectDynamicImport,
        });
        actionsObj[name] = actScript.runInContext(ctx, { timeout: timeoutMs });
      }
    }

    const userScript = new vm.Script('"use strict"; (\\n' + sourceCode + '\\n)', {
      importModuleDynamically: rejectDynamicImport,
    });
    let userFn;
    try {
      userFn = userScript.runInContext(ctx, { timeout: timeoutMs });
    } catch (compileRunErr) {
      const { types: utilTypes } = require('node:util');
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

    harness.arm(userFn, stateJson, paramsJson, envJson, mode === 'readonly', actionsObj, maxOutputBytes);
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
    const outputBytes = Buffer.byteLength(resultJson, 'utf8');
    if (outputBytes > maxOutputBytes) {
      const err = new Error(
        '沙盒執行結果大小 (' + outputBytes + ' bytes) 超過上限 (' + maxOutputBytes + ' bytes)',
      );
      err.code = 'RUNTIME_OUTPUT_LIMIT_EXCEEDED';
      throw err;
    }

    const rawWitnessJson = envelope.rawWitnessJson;

    parentPort.postMessage({
      id,
      ok: true,
      resultJson,
      rawWitnessJson,
      outputBytes,
      durationMs: performance.now() - started,
    });
  } catch (err) {
    const { types: utilTypes } = require('node:util');
    let errorName = 'Error';
    let errorCode = 'RUNTIME_EXECUTION_ERROR';
    let errorMessage = 'Guest threw a non-Error value';
    if (utilTypes.isNativeError(err)) {
      const codeDesc = Object.getOwnPropertyDescriptor(err, 'code');
      const nameDesc = Object.getOwnPropertyDescriptor(err, 'name');
      const msgDesc = Object.getOwnPropertyDescriptor(err, 'message');
      if (nameDesc && 'value' in nameDesc && typeof nameDesc.value === 'string' && nameDesc.value) {
        errorName = nameDesc.value;
      } else if (err instanceof Error && err.name) {
        errorName = err.name;
      }
      if (codeDesc && 'value' in codeDesc && typeof codeDesc.value === 'string' && codeDesc.value) {
        errorCode = codeDesc.value;
      }
      if (msgDesc && 'value' in msgDesc && typeof msgDesc.value === 'string') {
        errorMessage = msgDesc.value;
      } else {
        errorMessage = 'Execution error';
      }
    }
    parentPort.postMessage({
      id,
      ok: false,
      errorName,
      errorCode,
      errorMessage,
    });
  }
});
`;

interface SSIWorkerRawWitness {
  pointReads: Array<{ path: string; canonicalVal: string }>;
  absenceReads: string[];
  containerKeysetReads: Array<{ path: string; keysJson: string; length?: number }>;
  vmWritePaths: string[];
}

interface SSIWorkerResponsePayload {
  id: number;
  ok: boolean;
  resultJson?: string;
  rawWitnessJson?: string;
  outputBytes?: number;
  durationMs?: number;
  errorName?: string;
  errorCode?: string;
  errorMessage?: string;
}

interface PooledSSIWorkerEntry {
  worker: SandboxWorker;
  maxMemoryMb: number;
  busy: boolean;
  dead: boolean;
}

/**
 * 專用於 SL-AESA v3 之零能力 SSI Worker 池：
 * 強制啟用 Node `--permission`、支援唯讀硬屏障與完整 Read/Write/Absence/Keyset Witness 捕獲。
 */
export class SSIZeroCapabilityWorkerPool {
  private readonly maxIdlePerBucket: number;
  private readonly maxTotalIdle: number;
  private readonly idleBuckets = new Map<number, PooledSSIWorkerEntry[]>();
  private readonly idleLru: PooledSSIWorkerEntry[] = [];
  private reqSeq = 0;

  constructor(maxIdlePerBucket = 4, maxTotalIdle = 8) {
    this.maxIdlePerBucket = Math.max(1, maxIdlePerBucket);
    this.maxTotalIdle = Math.max(this.maxIdlePerBucket, maxTotalIdle);
  }

  private evictEntry(entry: PooledSSIWorkerEntry): void {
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

  private async spawnWorker(heapMb: number): Promise<PooledSSIWorkerEntry> {
    const bucketMb = workerHeapBucket(heapMb);
    const worker = await startSandboxWorker(SSI_WORKER_SCRIPT, {
      execArgv: getNodePermissionExecArgv(),
      resourceLimits: {
        maxOldGenerationSizeMb: bucketMb,
        maxYoungGenerationSizeMb: Math.min(128, Math.max(8, Math.floor(bucketMb / 4))),
      },
    });
    const entry: PooledSSIWorkerEntry = { worker, maxMemoryMb: bucketMb, busy: true, dead: false };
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

  private async acquire(heapMb: number): Promise<PooledSSIWorkerEntry> {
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

  private release(entry: PooledSSIWorkerEntry): void {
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

  async run<TState, TResult>(input: {
    mode: 'readonly' | 'transform';
    sourceCode: string;
    state: TState;
    params?: Record<string, unknown>;
    availableActions?: Record<string, string>;
    env?: DeterministicExecutionEnv;
    fieldLabels?: FieldLabelMap;
    defaultLabel?: DualSecurityLabel;
    timeoutMs: number;
    maxMemoryMb: number;
    maxOutputBytes: number;
    fallbackMode?: SandboxFallbackMode;
    simulateOuterBlocksWorker?: boolean;
  }): Promise<VerifiedExecutionEnvelope<TResult>> {
    const { timeoutMs, maxMemoryMb, maxOutputBytes } = input;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'timeoutMs 必須為正數');
    }
    if (!Number.isFinite(maxMemoryMb) || maxMemoryMb <= 0) {
      throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'maxMemoryMb 必須為正數');
    }
    if (!Number.isFinite(maxOutputBytes) || maxOutputBytes <= 0) {
      throw new RuntimeSecurityError('RUNTIME_INVALID_LIMIT', 'maxOutputBytes 必須為正數');
    }

    const env: DeterministicExecutionEnv = input.env ?? {
      logicalTimestamp: '1970-01-01T00:00:00.000Z',
      deterministicSeed: 0,
    };

    const prepared = prepareWorkerInput({
      state: input.state,
      params: input.params,
      maxMemoryMb,
      maxOutputBytes,
    });
    const { stateJson, paramsJson, inputHeapMb } = prepared;
    // 見證收集（Proxy 與逐一讀取的路徑）比一般轉換多占記憶體
    const heapMb = prepared.heapMb + inputHeapMb * 4;
    const envJson = JSON.stringify(env);
    const reqId = ++this.reqSeq;
    const fallbackMode = resolveSandboxFallbackMode(input.fallbackMode);

    const releaseSlot = await takeSandboxSlot();
    let entry: PooledSSIWorkerEntry;
    try {
      if (input.simulateOuterBlocksWorker) {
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
          return executeSsiInLockedVmFallback<TState, TResult>({
            ...input,
            env,
            stateJson,
            paramsJson,
            envJson,
          });
        }
        const detail = spawnErr instanceof Error ? spawnErr.message : String(spawnErr);
        throw new RuntimeSecurityError(
          'RUNTIME_OUTER_SANDBOX_CONFLICT',
          `外層沙盒封鎖了 State-Loop SSI 隔離 Worker 建立（${detail}）。請設定 fallbackMode="vm_isolated_fallback" 或環境變數 SL_SANDBOX_FALLBACK=vm_isolated_fallback。`,
        );
      }
      throw spawnErr;
    }
    const { worker } = entry;
    let timer: NodeJS.Timeout | undefined;
    let poison = false;

    try {
      const payload = await new Promise<SSIWorkerResponsePayload>((resolvePromise, rejectPromise) => {
        let settled = false;

        const cleanup = (): void => {
          worker.off('message', onMessage);
          worker.off('error', onError);
          worker.off('exit', onExit);
        };

        const onMessage = (msg: SSIWorkerResponsePayload): void => {
          if (msg.id !== reqId || settled) return;
          settled = true;
          cleanup();
          resolvePromise(msg);
        };

        const onError = (err: Error & { code?: string }): void => {
          if (settled) return;
          settled = true;
          poison = true;
          cleanup();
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
        };

        const onExit = (code: number): void => {
          if (settled) return;
          settled = true;
          poison = true;
          cleanup();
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
          cleanup();
          void worker.terminate();
          rejectPromise(
            new RuntimeSecurityError(
              'RUNTIME_TIMEOUT',
              `SSI 隔離執行超時（超過 ${timeoutMs}ms），已強制終止隔離執行緒`,
            ),
          );
        }, timeoutMs + 150 + inputHeapMb * 4);

        worker.on('message', onMessage);
        worker.on('error', onError);
        worker.on('exit', onExit);

        worker.postMessage({
          id: reqId,
          mode: input.mode,
          sourceCode: input.sourceCode,
          stateJson,
          paramsJson,
          envJson,
          actionSources: input.availableActions ?? {},
          timeoutMs,
          maxOutputBytes,
        });
      });

      if (!payload.ok) {
        const msg = payload.errorMessage ?? 'SSI 隔離執行失敗';
        if (payload.errorCode === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || msg.includes('timed out')) {
          poison = true;
          throw new RuntimeSecurityError(
            'RUNTIME_TIMEOUT',
            `程式超過執行上限 ${timeoutMs}ms，已由隔離沙盒強制中斷`,
          );
        }
        throw new RuntimeSecurityError(
          payload.errorCode ?? 'RUNTIME_EXECUTION_ERROR',
          `${payload.errorName ?? 'Error'}: ${msg}`,
        );
      }

      const rawResult = payload.resultJson ?? 'null';
      const { value: output, outputBytes } = parseSsiResult<TResult>(rawResult, input.mode, maxOutputBytes);

      const rawWitness = JSON.parse(
        payload.rawWitnessJson ??
          '{"pointReads":[],"absenceReads":[],"containerKeysetReads":[],"vmWritePaths":[]}',
      ) as SSIWorkerRawWitness;

      const pointReads: SSIPointRead[] = rawWitness.pointReads
        .map((r) => ({
          path: r.path,
          valueDigest: createHash('sha256').update(r.canonicalVal, 'utf8').digest('hex'),
        }))
        .sort((a, b) => a.path.localeCompare(b.path));

      const absenceReads = Array.from(new Set(rawWitness.absenceReads)).sort();

      const containerKeysetReads: SSIContainerKeysetRead[] = rawWitness.containerKeysetReads
        .map((c) => ({
          path: c.path,
          keysetDigest: createHash('sha256').update(c.keysJson, 'utf8').digest('hex'),
          length: c.length,
        }))
        .sort((a, b) => a.path.localeCompare(b.path));

      const writePaths =
        input.mode === 'readonly'
          ? []
          : Array.from(
              new Set([
                ...computeExactDiffPaths(input.state, output),
                ...rawWitness.vmWritePaths,
              ]),
            ).sort();

      const witness: SSIAccessWitness = {
        pointReads,
        absenceReads,
        containerKeysetReads,
        writePaths,
      };

      const accessedPaths = [
        ...pointReads.map((r) => r.path),
        ...absenceReads,
        ...containerKeysetReads.map((c) => c.path).filter(Boolean),
      ];

      const derivedOutputLabel = computeDerivedDualLabel(
        accessedPaths,
        input.fieldLabels,
        input.defaultLabel,
      );

      return {
        output,
        witness,
        derivedOutputLabel,
        durationMs: payload.durationMs ?? 0,
        outputBytes,
        env,
      };
    } finally {
      if (timer) clearTimeout(timer);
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

function parseSsiResult<TResult>(
  rawResult: string,
  mode: 'readonly' | 'transform',
  maxOutputBytes: number,
): { value: TResult; outputBytes: number } {
  if (mode === 'transform') {
    const parsed = parseSandboxResult(rawResult, maxOutputBytes);
    return { value: parsed.value as TResult, outputBytes: parsed.outputBytes };
  }
  // 唯讀工具的回傳值不會寫回狀態，只限大小
  const outputBytes = Buffer.byteLength(rawResult, 'utf8');
  if (outputBytes > maxOutputBytes) {
    throw new RuntimeSecurityError(
      'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
      `沙盒輸出大小 (${outputBytes} bytes) 超過上限 (${maxOutputBytes} bytes)`,
    );
  }
  return { value: JSON.parse(rawResult) as TResult, outputBytes };
}

function executeSsiInLockedVmFallback<TState, TResult>(input: {
  mode: 'readonly' | 'transform';
  sourceCode: string;
  state: TState;
  stateJson: string;
  paramsJson: string;
  envJson: string;
  env: DeterministicExecutionEnv;
  availableActions?: Record<string, string>;
  fieldLabels?: FieldLabelMap;
  defaultLabel?: DualSecurityLabel;
  timeoutMs: number;
  maxOutputBytes: number;
}): VerifiedExecutionEnvelope<TResult> {
  const started = performance.now();
  const rejectDynamicImport = () => {
    throw new RuntimeSecurityError(
      'RUNTIME_NONDETERMINISTIC_API',
      '禁止在 SSI 零能力降級沙盒中使用動態 import()',
    );
  };
  try {
    const sandbox = Object.create(null);
    const ctx = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
      microtaskMode: 'afterEvaluate',
    });
    vm.runInContext(LOCKED_VM_DETERMINISM_BLOCK_SCRIPT, ctx, { timeout: input.timeoutMs });
    vm.runInContext(LOCKED_VM_SAFE_CLONE_SCRIPT, ctx, { timeout: input.timeoutMs });

    const harness = vm.runInContext(SSI_HARNESS_SCRIPT, ctx, { timeout: input.timeoutMs }) as {
      trampolineKey: string;
      arm: (fn: unknown, s: string, p: string, e: string, ro: boolean, a: unknown, maxBytes: number) => void;
      armError: (err: unknown) => void;
    };
    vm.runInContext(
      'Object.freeze(Object.prototype);Object.freeze(Array.prototype);Object.freeze(Function.prototype);Object.freeze(String.prototype);Object.freeze(Number.prototype);Object.freeze(Boolean.prototype);',
      ctx,
      { timeout: input.timeoutMs },
    );

    let actionsObj: Record<string, unknown> | null = null;
    if (input.mode !== 'readonly') {
      actionsObj = vm.runInContext('Object.create(null)', ctx, {
        timeout: input.timeoutMs,
      }) as Record<string, unknown>;
      for (const [name, code] of Object.entries(input.availableActions ?? {})) {
        const actScript = new vm.Script(`"use strict"; (\n${code}\n)`, {
          importModuleDynamically: rejectDynamicImport as never,
        });
        actionsObj[name] = actScript.runInContext(ctx, { timeout: input.timeoutMs });
      }
    }

    const userScript = new vm.Script(`"use strict"; (\n${input.sourceCode}\n)`, {
      importModuleDynamically: rejectDynamicImport as never,
    });
    const userFn = userScript.runInContext(ctx, { timeout: input.timeoutMs });
    harness.arm(
      userFn,
      input.stateJson,
      input.paramsJson,
      input.envJson,
      input.mode === 'readonly',
      actionsObj,
      input.maxOutputBytes,
    );
    const envelopeJson = vm.runInContext(
      `globalThis[${JSON.stringify(harness.trampolineKey)}]()`,
      ctx,
      { timeout: input.timeoutMs },
    ) as string;
    const envelope = JSON.parse(envelopeJson) as {
      ok: boolean;
      resultJson?: string;
      rawWitnessJson?: string;
      errorName?: string;
      errorCode?: string;
      errorMessage?: string;
    };
    if (!envelope.ok) {
      throw new RuntimeSecurityError(
        envelope.errorCode ?? 'RUNTIME_EXECUTION_ERROR',
        `${envelope.errorName ?? 'Error'}: ${envelope.errorMessage ?? 'SSI 降級執行失敗'}`,
      );
    }
    const rawResult = envelope.resultJson ?? 'null';
    const { value: output, outputBytes } = parseSsiResult<TResult>(rawResult, input.mode, input.maxOutputBytes);
    const rawWitness = JSON.parse(
      envelope.rawWitnessJson ??
        '{"pointReads":[],"absenceReads":[],"containerKeysetReads":[],"vmWritePaths":[]}',
    ) as SSIWorkerRawWitness;
    const pointReads: SSIPointRead[] = rawWitness.pointReads
      .map((r) => ({
        path: r.path,
        valueDigest: createHash('sha256').update(r.canonicalVal, 'utf8').digest('hex'),
      }))
      .sort((a, b) => a.path.localeCompare(b.path));
    const absenceReads = Array.from(new Set(rawWitness.absenceReads)).sort();
    const containerKeysetReads: SSIContainerKeysetRead[] = rawWitness.containerKeysetReads
      .map((c) => ({
        path: c.path,
        keysetDigest: createHash('sha256').update(c.keysJson, 'utf8').digest('hex'),
        length: c.length,
      }))
      .sort((a, b) => a.path.localeCompare(b.path));
    const writePaths =
      input.mode === 'readonly'
        ? []
        : Array.from(
            new Set([
              ...computeExactDiffPaths(input.state, output),
              ...rawWitness.vmWritePaths,
            ]),
          ).sort();
    const witness: SSIAccessWitness = {
      pointReads,
      absenceReads,
      containerKeysetReads,
      writePaths,
    };
    const accessedPaths = [
      ...pointReads.map((r) => r.path),
      ...absenceReads,
      ...containerKeysetReads.map((c) => c.path).filter(Boolean),
    ];
    const derivedOutputLabel = computeDerivedDualLabel(
      accessedPaths,
      input.fieldLabels,
      input.defaultLabel,
    );
    return {
      output,
      witness,
      derivedOutputLabel,
      durationMs: performance.now() - started,
      outputBytes,
      env: input.env,
    };
  } catch (err) {
    if (err instanceof RuntimeSecurityError) throw err;
    if (utilTypes.isNativeError(err)) {
      const msg = err instanceof Error ? err.message : String(err);
      if ((err as { code?: string }).code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || msg.includes('timed out')) {
        throw new RuntimeSecurityError(
          'RUNTIME_TIMEOUT',
          `程式超過執行上限 ${input.timeoutMs}ms，已由 SSI 降級沙盒強制中斷`,
        );
      }
      throw new RuntimeSecurityError('RUNTIME_EXECUTION_ERROR', msg);
    }
    throw new RuntimeSecurityError('RUNTIME_EXECUTION_ERROR', 'Guest threw a non-Error value');
  }
}

const DEFAULT_SSI_WORKER_POOL = new SSIZeroCapabilityWorkerPool(4, 4);

/** 主動關閉全域 SSI 零能力 Worker 池 */
export async function shutdownSSIRuntimePool(): Promise<void> {
  await DEFAULT_SSI_WORKER_POOL.shutdown();
}

/**
 * 執行零能力唯讀診斷／輔助工具（`(state, params, env) => result`）：
 *   - 任何試圖突變 State 的操作皆立即拋出 `RUNTIME_READONLY_MUTATION_VIOLATION`
 *   - 自動捕獲完整 Read/Absence/Keyset Witness 並推導欄位級雙重安全格汙點標籤
 */
export async function executeReadOnlyToolWithWitness<TState = unknown, TResult = unknown>(
  request: SSIReadOnlyToolRequest<TState>,
): Promise<VerifiedExecutionEnvelope<TResult>> {
  assertSyncPureSourceCode(request.sourceCode);
  return DEFAULT_SSI_WORKER_POOL.run<TState, TResult>({
    mode: 'readonly',
    sourceCode: request.sourceCode,
    state: request.state,
    params: request.params,
    env: request.env,
    fieldLabels: request.fieldLabels,
    defaultLabel: request.defaultLabel,
    timeoutMs: request.limits?.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    maxMemoryMb: request.limits?.maxMemoryMb ?? DEFAULT_MAX_MEMORY_MB,
    maxOutputBytes: request.limits?.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    fallbackMode: request.limits?.fallbackMode,
    simulateOuterBlocksWorker: (request as { simulateOuterBlocksWorker?: boolean }).simulateOuterBlocksWorker,
  });
}

/**
 * 執行附帶完整 SSI 存取見證之狀態轉換（`(state, params, actions, env) => nextState`）：
 *   - 捕獲 ReadSet + AbsenceSet + ContainerKeyset + WriteSet，供後續 `checkSSIConflict` 偵測寫偏斜與幻讀
 */
export async function executeTransformWithSSIWitness<TState = unknown>(
  request: SSITransformRequest<TState>,
): Promise<VerifiedExecutionEnvelope<TState>> {
  assertSyncPureSourceCode(request.sourceCode);
  for (const actCode of Object.values(request.availableActions ?? {})) {
    assertSyncPureSourceCode(actCode);
  }
  return DEFAULT_SSI_WORKER_POOL.run<TState, TState>({
    mode: 'transform',
    sourceCode: request.sourceCode,
    state: request.state,
    params: request.params,
    availableActions: request.availableActions,
    env: request.env,
    fieldLabels: request.fieldLabels,
    defaultLabel: request.defaultLabel,
    timeoutMs: request.limits?.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    maxMemoryMb: request.limits?.maxMemoryMb ?? DEFAULT_MAX_MEMORY_MB,
    maxOutputBytes: request.limits?.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    fallbackMode: request.limits?.fallbackMode,
    simulateOuterBlocksWorker: (request as { simulateOuterBlocksWorker?: boolean }).simulateOuterBlocksWorker,
  });
}
