import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type { DualSecurityLabel, FieldLabelMap } from './aesa-types.ts';
import { AlangRulePack, AlangVerificationError } from './alang-pack.ts';
import { StateKernel } from './kernel.ts';
import type { StateKernelOptions } from './kernel.ts';
import type { SandboxFallbackMode } from './runtime.ts';
import { SqliteStateDriver } from './sqlite-driver.ts';
import { SqliteKernelStore } from './store.ts';
import type { KernelStore } from './store.ts';
import { InMemoryStateDriver } from './types.ts';
import type {
  CrystallizationMode,
  KernelGovernanceMode,
  RuntimeLimits,
  StateDriver,
  StateValidator,
} from './types.ts';

// ============================================================================
// Zero-Config presets, automatic taint field inference, and declarative rule compilation (domain-agnostic)
// Goal: let developers configure a safe transaction gateway, indirect prompt-injection isolation,
// and 0-token code caching in ~10 lines without hand-writing DualSecurityLabels, validators, or .alang.
// ============================================================================

/** Out-of-the-box preset policy profiles (domain-agnostic) */
export type GuardPresetName =
  | 'strict_write_guard'
  | 'fast_cache_workflow'
  | 'mcp_readonly_inspector';

/** Default key-name patterns heuristically treated as potentially untrusted external text (case-insensitive) */
export const DEFAULT_UNTRUSTED_KEY_PATTERNS: readonly RegExp[] = [
  /(^|[_-])(note|notes|comment|comments|memo|remark|remarks)($|[_-]|s$)/i,
  /(^|[_-])(message|body|content|text|snippet|prompt|feedback|description)($|[_-])/i,
  /(^|[_-])(raw|external|untrusted|payload|input|html|markdown|webhook|email)($|[_-])/i,
  /(Note|Comment|Memo|Remark|Message|Body|Content|Raw|External|Untrusted|Payload|Prompt|Feedback|Email|Snippet)$/,
];

export interface InferFieldLabelsOptions {
  /** Tenant ID (default "default-tenant") */
  tenantId?: string;
  /** Permissions required to read protected fields (default ['snapshot:read']) */
  requiredPermissions?: string[];
  /** Explicit paths to mark as untrusted (supports [*] array wildcards) */
  untrustedPaths?: string[];
  /** Explicit paths to exclude from automatic detection */
  excludePaths?: string[];
  /** Enable heuristic key-name auto-detection (default true) */
  autoDetect?: boolean;
  /** Optional additional custom key-name detection patterns */
  extraUntrustedPatterns?: RegExp[];
  /** Provenance DAG root label (default "auto-inferred-external-input") */
  provenanceDagRoot?: string;
}

export interface InferredFieldLabelsResult {
  fieldLabels: FieldLabelMap;
  detectedPaths: string[];
  explicitPaths: string[];
  allProtectedPaths: string[];
}

function keyMatchesUntrusted(key: string, patterns: readonly RegExp[]): boolean {
  for (const re of patterns) {
    if (re.test(key)) return true;
  }
  return false;
}

function makeUntrustedLabel(
  path: string,
  tenantId: string,
  requiredPermissions: string[],
  provenanceDagRoot: string,
  sourceIndex: number,
): DualSecurityLabel {
  const safeTag = path.replace(/[^A-Za-z0-9_.-]+/g, '_').slice(0, 64) || 'field';
  return {
    integrityLevel: 'untrusted',
    confidentialityClearance: {
      tenantId,
      requiredPermissions: [...requiredPermissions],
      rlsScopeTag: `auto_${safeTag}`,
    },
    provenanceDagRoot,
    ancestorSourceIds: [sourceIndex],
  };
}

/**
 * Scans a sample JSON state and infers a dual-domain security label map (FieldLabelMap):
 * - Collapses array indices into `[*]` wildcard paths (e.g. `records[*].externalNote`)
 * - Detects common external free-text fields and labels them `integrityLevel: 'untrusted'`
 * - Supports explicit `untrustedPaths` additions and `excludePaths` exclusions
 */
export function inferFieldLabelsFromSampleState(
  sampleState: unknown,
  options: InferFieldLabelsOptions = {},
): InferredFieldLabelsResult {
  const tenantId = options.tenantId?.trim() || 'default-tenant';
  const requiredPermissions = options.requiredPermissions?.length
    ? [...options.requiredPermissions]
    : ['snapshot:read'];
  const autoDetect = options.autoDetect ?? true;
  const provenanceDagRoot = options.provenanceDagRoot ?? 'auto-inferred-external-input';
  const excludeSet = new Set((options.excludePaths ?? []).map((p) => p.trim()).filter(Boolean));
  const patterns = [
    ...DEFAULT_UNTRUSTED_KEY_PATTERNS,
    ...(options.extraUntrustedPatterns ?? []),
  ];

  const detectedSet = new Set<string>();
  const explicitSet = new Set<string>();

  for (const p of options.untrustedPaths ?? []) {
    const clean = p.trim();
    if (clean && !excludeSet.has(clean)) {
      explicitSet.add(clean);
    }
  }

  if (autoDetect && sampleState && typeof sampleState === 'object') {
    const walk = (node: unknown, path: string, lastKey: string): void => {
      if (node === null || node === undefined) return;
      if (typeof node === 'string') {
        if (path && lastKey && !excludeSet.has(path) && keyMatchesUntrusted(lastKey, patterns)) {
          detectedSet.add(path);
        }
        return;
      }
      if (Array.isArray(node)) {
        if (path && lastKey && !excludeSet.has(path) && keyMatchesUntrusted(lastKey, patterns)) {
          detectedSet.add(path);
          return;
        }
        const arrayPath = path ? `${path}[*]` : '[*]';
        for (const item of node) {
          walk(item, arrayPath, lastKey);
        }
        return;
      }
      if (typeof node === 'object') {
        if (path && lastKey && !excludeSet.has(path) && keyMatchesUntrusted(lastKey, patterns)) {
          detectedSet.add(path);
          return;
        }
        const obj = node as Record<string, unknown>;
        for (const key of Object.keys(obj)) {
          const nextPath = path ? `${path}.${key}` : key;
          walk(obj[key], nextPath, key);
        }
      }
    };
    walk(sampleState, '', '');
  }

  const fieldLabels: FieldLabelMap = {};
  const allPaths = Array.from(new Set([...explicitSet, ...detectedSet])).sort();
  let seq = 1;
  for (const path of allPaths) {
    fieldLabels[path] = makeUntrustedLabel(
      path,
      tenantId,
      requiredPermissions,
      provenanceDagRoot,
      seq,
    );
    seq += 1;
  }

  return {
    fieldLabels,
    detectedPaths: Array.from(detectedSet).sort(),
    explicitPaths: Array.from(explicitSet).sort(),
    allProtectedPaths: allPaths,
  };
}

// ============================================================================
// Declarative JSON rule engine (pure Node 24 microsecond checks + optional .alang Z3 consistency check)
// ============================================================================

export interface NumericBoundRule {
  field: string;
  min?: number;
  max?: number;
  integerOnly?: boolean;
  code?: string;
  message?: string;
}

export interface ConditionalFlagRule {
  /** Numeric field to inspect */
  numericField: string;
  /** Fixed threshold above which flagField === true is required (mutually exclusive with thresholdStatePath) */
  threshold?: number;
  /** Top-level state path for a dynamic threshold (e.g. "approvalLimit") */
  thresholdStatePath?: string;
  /** Boolean field that must be true when above threshold (e.g. "approved") */
  flagField: string;
  code?: string;
  message?: string;
}

export interface SumCapRule {
  field: string;
  /** Fixed cumulative sum cap (mutually exclusive with maxTotalStatePath) */
  maxTotal?: number;
  /** Top-level state path for a dynamic cumulative sum cap (e.g. "totalLimit") */
  maxTotalStatePath?: string;
  code?: string;
  message?: string;
}

export interface AllowedValuesRule {
  field: string;
  values: ReadonlyArray<string | number | boolean>;
  code?: string;
  message?: string;
}

/** Domain-agnostic declarative array collection rule spec (pure JSON, no custom validator or .alang required) */
export interface DeclarativeRuleSpec {
  /** Target array field path (supports dot notation, e.g. "items", "records", "queue.entries") */
  collectionPath: string;
  /** Identifier field used in error paths (default "id") */
  idField?: string;
  /** Disallow duplicate keys: true uses idField, or pass a custom key name */
  uniqueKey?: boolean | string;
  /** Required non-empty fields */
  requiredFields?: string[];
  /** Numeric range constraints */
  numericBounds?: NumericBoundRule[];
  /** Require a boolean flag to be true when a numeric field exceeds a threshold */
  requireFlagAbove?: ConditionalFlagRule[];
  /** Cumulative sum cap across array items */
  sumCap?: SumCapRule;
  /** Closed enum allowlist for fields */
  allowedValues?: AllowedValuesRule[];
}

function readDotPath(root: unknown, dotPath: string): unknown {
  if (!dotPath) return root;
  const parts = dotPath.split('.').filter(Boolean);
  let cur: unknown = root;
  for (const part of parts) {
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') {
      return undefined;
    }
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/**
 * Compiles a list of declarative JSON rules into a pure TypeScript `StateValidator<TState>`:
 * - Linear O(N) deterministic checks with zero external dependencies (works without alang installed)
 * - Dynamic thresholds (thresholdStatePath / maxTotalStatePath) are strictly read from the immutable
 *   `before` state, and transforms are forbidden from modifying, deleting, or raising those limit fields
 *   in the same commit (fail-closed)
 */
export function createDeclarativeRuleValidator<TState = Record<string, unknown>>(
  specs: DeclarativeRuleSpec[],
): StateValidator<TState> {
  return ({ before, after }): ValidationReport => {
    const issues: ValidationIssue[] = [];

    for (const spec of specs) {
      const checkedPolicyPaths = new Set<string>();
      const resolveImmutableStateLimit = (
        statePath: string,
        fallbackCode: string,
      ): number | undefined => {
        const beforeRaw = readDotPath(before, statePath);
        const afterRaw = readDotPath(after, statePath);
        const beforeNum =
          typeof beforeRaw === 'number' && Number.isFinite(beforeRaw) ? beforeRaw : undefined;
        const afterNum =
          typeof afterRaw === 'number' && Number.isFinite(afterRaw) ? afterRaw : undefined;

        if (!checkedPolicyPaths.has(statePath)) {
          checkedPolicyPaths.add(statePath);
          if (beforeNum === undefined) {
            issues.push({
              code: 'E_RULE_THRESHOLD_MISSING',
              message: `Dynamic limit field "${statePath}" referenced by rule is missing or non-finite in before state (fail-closed)`,
              severity: 'error',
              path: statePath,
            });
          } else if (afterNum === undefined || afterNum !== beforeNum) {
            issues.push({
              code: 'E_POLICY_LIMIT_TAMPERED',
              message: `Mutating, deleting, or raising policy limit field "${statePath}" during a state transition is forbidden (was ${beforeNum}, attempted ${String(afterRaw)})`,
              severity: 'error',
              path: statePath,
            });
          }
        }
        return beforeNum ?? (fallbackCode ? undefined : undefined);
      };

      const rawCollection = readDotPath(after, spec.collectionPath);
      if (!Array.isArray(rawCollection)) {
        issues.push({
          code: 'E_COLLECTION_NOT_ARRAY',
          message: `Path "${spec.collectionPath}" must be an array`,
          severity: 'error',
          path: spec.collectionPath,
        });
        continue;
      }

      const idField = spec.idField?.trim() || 'id';
      const uniqueField =
        spec.uniqueKey === true
          ? idField
          : typeof spec.uniqueKey === 'string' && spec.uniqueKey.trim()
            ? spec.uniqueKey.trim()
            : undefined;
      const seenKeys = new Set<string>();
      let runningSum = 0;

      for (let i = 0; i < rawCollection.length; i += 1) {
        const entry = rawCollection[i];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          issues.push({
            code: 'E_ITEM_NOT_OBJECT',
            message: `${spec.collectionPath}[${i}] must be an object`,
            severity: 'error',
            path: `${spec.collectionPath}[${i}]`,
          });
          continue;
        }

        const item = entry as Record<string, unknown>;
        const itemKeyRaw = item[idField];
        const itemLabel =
          itemKeyRaw !== undefined && itemKeyRaw !== null && String(itemKeyRaw).trim() !== ''
            ? String(itemKeyRaw)
            : String(i);
        const basePath = `${spec.collectionPath}.${itemLabel}`;

        if (uniqueField) {
          const val = item[uniqueField];
          const keyStr = val === undefined || val === null ? '' : String(val);
          if (!keyStr) {
            issues.push({
              code: 'E_MISSING_UNIQUE_KEY',
              message: `${basePath} is missing unique key field "${uniqueField}"`,
              severity: 'error',
              path: `${basePath}.${uniqueField}`,
            });
          } else if (seenKeys.has(keyStr)) {
            issues.push({
              code: 'E_DUPLICATE_KEY',
              message: `Duplicate key "${uniqueField}=${keyStr}" in ${spec.collectionPath}`,
              severity: 'error',
              path: `${basePath}.${uniqueField}`,
            });
          } else {
            seenKeys.add(keyStr);
          }
        }

        for (const reqField of spec.requiredFields ?? []) {
          const val = item[reqField];
          const isEmpty =
            val === undefined ||
            val === null ||
            (typeof val === 'string' && val.trim().length === 0);
          if (isEmpty) {
            issues.push({
              code: 'E_REQUIRED_FIELD',
              message: `${basePath} is missing required field "${reqField}"`,
              severity: 'error',
              path: `${basePath}.${reqField}`,
            });
          }
        }

        for (const bound of spec.numericBounds ?? []) {
          const rawVal = item[bound.field];
          if (typeof rawVal !== 'number' || !Number.isFinite(rawVal)) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_INVALID',
              message: bound.message ?? `${basePath}.${bound.field} must be a finite number`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
            continue;
          }
          if (bound.integerOnly && !Number.isInteger(rawVal)) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_INTEGER',
              message: bound.message ?? `${basePath}.${bound.field} must be an integer (got ${rawVal})`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
          }
          if (bound.min !== undefined && rawVal < bound.min) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_MIN',
              message:
                bound.message ??
                `${basePath}.${bound.field} value ${rawVal} is below minimum ${bound.min}`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
          }
          if (bound.max !== undefined && rawVal > bound.max) {
            issues.push({
              code: bound.code ?? 'E_NUMERIC_MAX',
              message:
                bound.message ??
                `${basePath}.${bound.field} value ${rawVal} exceeds maximum ${bound.max}`,
              severity: 'error',
              path: `${basePath}.${bound.field}`,
            });
          }
        }

        for (const cond of spec.requireFlagAbove ?? []) {
          const rawNum = item[cond.numericField];
          const threshold =
            cond.threshold !== undefined
              ? cond.threshold
              : cond.thresholdStatePath
                ? resolveImmutableStateLimit(
                    cond.thresholdStatePath,
                    cond.code ?? 'E_FLAG_REQUIRED_ABOVE_THRESHOLD',
                  )
                : undefined;
          if (
            typeof rawNum === 'number' &&
            Number.isFinite(rawNum) &&
            threshold !== undefined &&
            Number.isFinite(threshold) &&
            rawNum > threshold &&
            item[cond.flagField] !== true
          ) {
            issues.push({
              code: cond.code ?? 'E_FLAG_REQUIRED_ABOVE_THRESHOLD',
              message:
                cond.message ??
                `${basePath}.${cond.numericField} (${rawNum}) exceeds threshold ${threshold}; ${cond.flagField}=true is required`,
              severity: 'error',
              path: `${basePath}.${cond.flagField}`,
            });
          }
        }

        for (const allow of spec.allowedValues ?? []) {
          const rawVal = item[allow.field];
          if (!allow.values.includes(rawVal as string | number | boolean)) {
            issues.push({
              code: allow.code ?? 'E_VALUE_NOT_ALLOWED',
              message:
                allow.message ??
                `${basePath}.${allow.field} value "${String(rawVal)}" is not in allowed values [${allow.values.join(', ')}]`,
              severity: 'error',
              path: `${basePath}.${allow.field}`,
            });
          }
        }

        if (spec.sumCap) {
          const sumVal = item[spec.sumCap.field];
          if (typeof sumVal !== 'number' || !Number.isFinite(sumVal) || sumVal < 0) {
            issues.push({
              code: spec.sumCap.code ?? 'E_SUM_CAP_INVALID_VALUE',
              message: `${basePath}.${spec.sumCap.field} must be a non-negative finite number; negative or non-numeric values cannot offset the cumulative cap (got ${String(sumVal)})`,
              severity: 'error',
              path: `${basePath}.${spec.sumCap.field}`,
            });
          } else {
            runningSum += sumVal;
          }
        }
      }

      if (spec.sumCap) {
        const cap =
          spec.sumCap.maxTotal !== undefined
            ? spec.sumCap.maxTotal
            : spec.sumCap.maxTotalStatePath
              ? resolveImmutableStateLimit(
                  spec.sumCap.maxTotalStatePath,
                  spec.sumCap.code ?? 'E_SUM_CAP_EXCEEDED',
                )
              : undefined;
        if (cap !== undefined && Number.isFinite(cap) && runningSum > cap) {
          issues.push({
            code: spec.sumCap.code ?? 'E_SUM_CAP_EXCEEDED',
            message:
              spec.sumCap.message ??
              `Cumulative sum of ${spec.collectionPath}.${spec.sumCap.field} (${runningSum}) exceeds cap ${cap}`,
            severity: 'error',
            path: spec.sumCap.maxTotalStatePath ?? spec.collectionPath,
          });
        }
      }
    }

    return { ok: issues.length === 0, issues };
  };
}

function toAlangIdent(raw: string, fallback: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_]+/g, '_').replace(/^_+/, '');
  if (!cleaned) return fallback;
  return /^[0-9]/.test(cleaned) ? `f_${cleaned}` : cleaned;
}

export interface EmitAlangSpecOptions {
  moduleName: string;
  ruleName: string;
  spec: DeclarativeRuleSpec;
  /** Optional sample state used to resolve thresholdStatePath / maxTotalStatePath */
  sampleState?: unknown;
}

/**
 * Automatically compiles a declarative JSON rule spec into standard A-Lang Ω source
 * (for compile-time Z3 checks for contradictions and dead conditions):
 * developers get Z3 logical consistency proofs before deployment without hand-writing `.alang`.
 * Returns `null` if the spec contains no numeric or boolean threshold constraints.
 */
export function emitAlangSpecFromDeclarativeRule(options: EmitAlangSpecOptions): string | null {
  const modName = toAlangIdent(options.moduleName, 'auto_policy');
  const ruleName = toAlangIdent(options.ruleName, 'auto_rule');
  const { spec, sampleState } = options;

  const intInputDomains = new Map<string, { lo: number; hi: number }>();
  const boolInputs = new Set<string>();
  const requires: Array<{ expr: string; code: string }> = [];

  const registerIntDomain = (name: string, refValues: number[]): void => {
    const finiteVals = refValues.filter((v) => Number.isFinite(v)).map((v) => Math.trunc(v));
    const minRef = finiteVals.length ? Math.min(...finiteVals) : 0;
    const maxRef = finiteVals.length ? Math.max(...finiteVals) : 1000;
    const span = Math.max(1000, Math.abs(maxRef - minRef));
    const lo = minRef - span;
    const hi = maxRef + span;
    const prev = intInputDomains.get(name);
    if (!prev) {
      intInputDomains.set(name, { lo, hi });
    } else {
      intInputDomains.set(name, { lo: Math.min(prev.lo, lo), hi: Math.max(prev.hi, hi) });
    }
  };

  for (const bound of spec.numericBounds ?? []) {
    const ident = toAlangIdent(bound.field, 'value');
    const refs: number[] = [];
    if (bound.min !== undefined) refs.push(bound.min);
    if (bound.max !== undefined) refs.push(bound.max);
    if (refs.length === 0) continue;
    registerIntDomain(ident, refs);

    if (bound.min !== undefined) {
      const code = toAlangIdent(bound.code ? `${bound.code}_min` : `E_${ident}_min`, 'E_MIN');
      requires.push({ expr: `(>= ${ident} ${Math.trunc(bound.min)})`, code });
    }
    if (bound.max !== undefined) {
      const code = toAlangIdent(bound.code ? `${bound.code}_max` : `E_${ident}_max`, 'E_MAX');
      requires.push({ expr: `(<= ${ident} ${Math.trunc(bound.max)})`, code });
    }
  }

  for (const cond of spec.requireFlagAbove ?? []) {
    const numIdent = toAlangIdent(cond.numericField, 'value');
    const flagIdent = toAlangIdent(cond.flagField, 'approved');
    const threshold =
      cond.threshold !== undefined
        ? cond.threshold
        : cond.thresholdStatePath && sampleState !== undefined
          ? Number(readDotPath(sampleState, cond.thresholdStatePath))
          : undefined;
    if (threshold === undefined || !Number.isFinite(threshold)) continue;

    registerIntDomain(numIdent, [0, threshold]);
    boolInputs.add(flagIdent);
    const code = toAlangIdent(cond.code ?? `E_${numIdent}_requires_${flagIdent}`, 'E_FLAG_REQ');
    requires.push({
      expr: `(implies (not ${flagIdent}) (<= ${numIdent} ${Math.trunc(threshold)}))`,
      code,
    });
  }

  if (spec.sumCap) {
    const cap =
      spec.sumCap.maxTotal !== undefined
        ? spec.sumCap.maxTotal
        : spec.sumCap.maxTotalStatePath && sampleState !== undefined
          ? Number(readDotPath(sampleState, spec.sumCap.maxTotalStatePath))
          : undefined;
    if (cap !== undefined && Number.isFinite(cap)) {
      const sumIdent = toAlangIdent(`total_${spec.sumCap.field}`, 'total_sum');
      registerIntDomain(sumIdent, [0, cap]);
      const code = toAlangIdent(spec.sumCap.code ?? `E_${sumIdent}_cap`, 'E_SUM_CAP');
      requires.push({ expr: `(<= ${sumIdent} ${Math.trunc(cap)})`, code });
    }
  }

  if (requires.length === 0) return null;

  const inputLines: string[] = [];
  for (const [name, dom] of intInputDomains.entries()) {
    inputLines.push(`    (${name} (int ${dom.lo} ${dom.hi}))`);
  }
  for (const name of boolInputs) {
    inputLines.push(`    (${name} bool)`);
  }

  const reqLines = requires.map((r) => `  (require ${r.expr} "${r.code}")`);

  return [
    `; Auto-generated from declarative JSON rule spec by State-Loop Zero-Config`,
    `(module "${modName}")`,
    ``,
    `(rule ${ruleName}`,
    `  (inputs`,
    ...inputLines.slice(0, -1),
    `${inputLines[inputLines.length - 1]})`,
    ...reqLines.slice(0, -1),
    `${reqLines[reqLines.length - 1]})`,
  ].join('\n');
}

// ============================================================================
// 10-line out-of-the-box factory: createGuardedKernel()
// ============================================================================

export type AlangAutoVerifyStatus =
  | 'not_requested'
  | 'verified_with_z3'
  | 'skipped_no_numeric_rules'
  | 'skipped_binary_unavailable';

export interface CreateGuardedKernelOptions<TState> {
  /** Out-of-the-box policy preset (default `'strict_write_guard'`) */
  preset?: GuardPresetName;
  /** Initial state (mutually exclusive with a custom `driver`) */
  initialState?: TState;
  /** Optional custom StateDriver (when omitted: uses SqliteStateDriver if dbPath is set, otherwise InMemoryStateDriver) */
  driver?: StateDriver<TState>;
  /** Domain identifier (default `'app-state'`) */
  domain?: string;
  /** Default tenant ID (default `'local'`; preserves legacy `'default-tenant'` if the database only has legacy records) */
  tenantId?: string;
  /** Optional SQLite persistence file path (uses in-memory storage when omitted) */
  dbPath?: string;
  /** Optional override for governance mode */
  governanceMode?: KernelGovernanceMode;
  /** Optional override for crystallization mode */
  crystallizationMode?: CrystallizationMode;
  /** Optional override for automatic crystallization threshold */
  crystallizationThreshold?: number;
  /** Auto-infer untrusted external fields from `initialState` and enable dual-domain isolation (default depends on preset) */
  autoDetectUntrusted?: boolean;
  /** Additional explicit untrusted field paths (supports `[*]` wildcards) */
  untrustedPaths?: string[];
  /** Paths excluded from automatic untrusted detection */
  excludeUntrustedPaths?: string[];
  /** Optional declarative JSON rule specs (no custom validator or .alang required) */
  declarativeRules?: DeclarativeRuleSpec[];
  /** Optional alias for `declarativeRules` (for backward compatibility) */
  rules?: DeclarativeRuleSpec[];
  /** Optional additional custom StateValidators */
  validators?: StateValidator<TState>[];
  /** Optional hand-written A-Lang RulePacks */
  rulePacks?: AlangRulePack[];
  /**
   * Optional: compile `declarativeRules` to `.alang` and verify with Z3 at startup for contradictions
   * and dead rules (default false). If Z3 finds a real contradiction (e.g. min > max), throws
   * `AlangVerificationError` to block startup; if the `alang` binary is absent and `requireAlang !== true`,
   * gracefully degrades to pure TypeScript validation.
   */
  verifyRulesWithAlang?: boolean;
  /** Used with `verifyRulesWithAlang`: throw if the local `alang` binary is missing (default false) */
  requireAlang?: boolean;
  /** Optional sandbox resource limits and dual-sandbox fallback mode */
  runtimeLimits?: RuntimeLimits;
  /** Optional dual-sandbox fallback mode (merged into runtimeLimits) */
  sandboxFallbackMode?: SandboxFallbackMode;
  /** Non-retryable input violation error codes (triggers 0-token / millisecond fast-fail rejection) */
  nonRetryableErrorCodes?: string[];
  /** Auto-supersede an existing crystallized Action in place after fallback self-healing passes full regression (default false) */
  autoSupersedeOnFallback?: boolean;
  /** Optional passthrough for advanced StateKernelOptions */
  kernelOverrides?: Partial<StateKernelOptions<TState>>;
}

export interface GuardedKernelBundle<TState> {
  kernel: StateKernel<TState>;
  driver: StateDriver<TState>;
  store: import('./store.ts').KernelStore;
  preset: GuardPresetName;
  fieldLabels: FieldLabelMap;
  detectedUntrustedPaths: string[];
  defaultActor: ActorContext;
  approverActor: ActorContext;
  generatedAlangSpecs: Array<{ name: string; source: string }>;
  alangVerificationStatus: AlangAutoVerifyStatus;
  close: () => Promise<void>;
}

interface PresetDefaults {
  governanceMode: KernelGovernanceMode;
  crystallizationMode: CrystallizationMode;
  crystallizationThreshold: number;
  autoDetectUntrusted: boolean;
  runtimeLimits: RuntimeLimits;
}

const PRESET_DEFAULTS: Record<GuardPresetName, PresetDefaults> = {
  strict_write_guard: {
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 3,
    autoDetectUntrusted: true,
    runtimeLimits: { timeoutMs: 1000, maxMemoryMb: 64 },
  },
  fast_cache_workflow: {
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 2,
    autoDetectUntrusted: false,
    runtimeLimits: { timeoutMs: 1000, maxMemoryMb: 64 },
  },
  mcp_readonly_inspector: {
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 3,
    autoDetectUntrusted: true,
    runtimeLimits: { timeoutMs: 800, maxMemoryMb: 48 },
  },
};

/** Since 0.9.4 the default tenant is 'local'; preserve 'default-tenant' for legacy databases so lessons and staged transactions stay visible */
function detectLegacyTenant(store: KernelStore, domain: string): string | undefined {
  const tenants = new Set(
    [
      store.loadTransactions(domain),
      store.loadActions(domain),
      store.loadLessons?.(domain) ?? [],
      store.loadOutboxEffects(domain),
      store.loadObservations(domain),
      store.loadCandidates(domain),
      store.loadTools?.(domain) ?? [],
      store.loadSkills?.(domain) ?? [],
      store.loadWatermarks?.(domain) ?? [],
    ].flatMap((rows) => rows.map((row) => row.tenantId)),
  );
  return tenants.size === 1 && tenants.has('default-tenant') ? 'default-tenant' : undefined;
}

/**
 * Zero-Config guarded kernel factory usable in ~10 lines:
 * sets up the Driver, auto-infers untrusted fields, attaches declarative JSON rules,
 * optionally runs compile-time Z3 consistency checks, and enables 0-token auto-crystallization.
 */
export async function createGuardedKernel<TState = Record<string, unknown>>(
  options: CreateGuardedKernelOptions<TState>,
): Promise<GuardedKernelBundle<TState>> {
  const preset: GuardPresetName = options.preset ?? 'strict_write_guard';
  const defaults = PRESET_DEFAULTS[preset];
  const domain = options.domain?.trim() || 'app-state';

  if (!options.driver && options.initialState === undefined) {
    throw new Error('createGuardedKernel requires either initialState or a custom driver');
  }

  const resolvedDbPath = options.dbPath ?? options.kernelOverrides?.dbPath;
  const overrideStore = options.kernelOverrides?.store;
  const ownStore =
    !overrideStore && resolvedDbPath && resolvedDbPath !== ':memory:'
      ? new SqliteKernelStore(resolvedDbPath)
      : undefined;
  const persistentStore = ownStore ?? overrideStore;

  const driver: StateDriver<TState> =
    options.driver ??
    (persistentStore instanceof SqliteKernelStore && persistentStore.dbPath !== ':memory:'
      ? new SqliteStateDriver<TState>({
          domain,
          store: persistentStore,
          initialState: structuredClone(options.initialState as TState),
        })
      : new InMemoryStateDriver<TState>({
          domain,
          initialState: structuredClone(options.initialState as TState),
        }));

  const tenantId =
    options.tenantId?.trim() ||
    (persistentStore && detectLegacyTenant(persistentStore, driver.domain)) ||
    'local';

  const sampleState = options.initialState;
  const shouldAutoDetect = options.autoDetectUntrusted ?? defaults.autoDetectUntrusted;
  const inferred = inferFieldLabelsFromSampleState(sampleState, {
    tenantId,
    autoDetect: shouldAutoDetect,
    untrustedPaths: options.untrustedPaths,
    excludePaths: options.excludeUntrustedPaths,
  });

  const declarativeRules = [
    ...(options.declarativeRules ?? []),
    ...(options.rules ?? []),
  ];
  const validators: StateValidator<TState>[] = [...(options.validators ?? [])];
  if (declarativeRules.length > 0) {
    validators.push(createDeclarativeRuleValidator<TState>(declarativeRules));
  }

  const generatedAlangSpecs: Array<{ name: string; source: string }> = [];
  const compiledAutoPacks: AlangRulePack[] = [];
  let alangVerificationStatus: AlangAutoVerifyStatus = 'not_requested';

  if (options.verifyRulesWithAlang && declarativeRules.length > 0) {
    for (let i = 0; i < declarativeRules.length; i += 1) {
      const spec = declarativeRules[i];
      const modName = toAlangIdent(`${domain}_rule_${i + 1}`, `auto_rule_${i + 1}`);
      const ruleName = toAlangIdent(`${spec.collectionPath}_rule`, `collection_rule_${i + 1}`);
      const source = emitAlangSpecFromDeclarativeRule({
        moduleName: modName,
        ruleName,
        spec,
        sampleState,
      });
      if (source) {
        generatedAlangSpecs.push({ name: modName, source });
      }
    }

    if (generatedAlangSpecs.length === 0) {
      alangVerificationStatus = 'skipped_no_numeric_rules';
    } else {
      try {
        for (const item of generatedAlangSpecs) {
          const pack = await AlangRulePack.compileFromSource(item.name, item.source);
          compiledAutoPacks.push(pack);
        }
        alangVerificationStatus = 'verified_with_z3';
      } catch (err) {
        for (const p of compiledAutoPacks) {
          await p.dispose();
        }
        compiledAutoPacks.length = 0;
        if (err instanceof AlangVerificationError) {
          // Real logical contradiction or dead rule: block startup explicitly instead of swallowing
          throw err;
        }
        const errCode = (err as NodeJS.ErrnoException | undefined)?.code;
        if (options.requireAlang || (errCode !== 'ENOENT' && !/ENOENT/i.test(String(err)))) {
          throw err;
        }
        alangVerificationStatus = 'skipped_binary_unavailable';
      }
    }
  }

  const mergedLimits: RuntimeLimits = {
    ...defaults.runtimeLimits,
    ...(options.runtimeLimits ?? {}),
    ...(options.sandboxFallbackMode ? { fallbackMode: options.sandboxFallbackMode } : {}),
  };

  const mergedFieldLabels: FieldLabelMap = {
    ...inferred.fieldLabels,
    ...(options.kernelOverrides?.fieldLabels ?? {}),
  };

  const hasUntrustedLabels = Object.keys(mergedFieldLabels).length > 0;

  const kernelOptions: StateKernelOptions<TState> = {
    ...options.kernelOverrides,
    driver,
    ...(ownStore ? { store: ownStore } : {}),
    governanceMode: options.governanceMode ?? defaults.governanceMode,
    rulePacks: [...(options.rulePacks ?? []), ...compiledAutoPacks],
    validators,
    dbPath: ownStore ? undefined : resolvedDbPath,
    crystallizationMode: options.crystallizationMode ?? defaults.crystallizationMode,
    crystallizationThreshold:
      options.crystallizationThreshold ?? defaults.crystallizationThreshold,
    actionMatchStrategy: options.kernelOverrides?.actionMatchStrategy ?? 'param_keys_unique',
    autoTelemetry: options.kernelOverrides?.autoTelemetry ?? true,
    fieldLabels: hasUntrustedLabels ? mergedFieldLabels : undefined,
    fieldLabelsResolver: shouldAutoDetect
      ? (liveState: TState) => ({
          ...inferFieldLabelsFromSampleState(liveState, {
            tenantId,
            autoDetect: true,
            untrustedPaths: options.untrustedPaths,
            excludePaths: options.excludeUntrustedPaths,
          }).fieldLabels,
          ...mergedFieldLabels,
        })
      : undefined,
    sanitizeUntrustedInContext:
      options.kernelOverrides?.sanitizeUntrustedInContext ??
      (hasUntrustedLabels || shouldAutoDetect),
    nonRetryableErrorCodes:
      options.nonRetryableErrorCodes ?? options.kernelOverrides?.nonRetryableErrorCodes,
    autoSupersedeOnFallback:
      options.autoSupersedeOnFallback ?? options.kernelOverrides?.autoSupersedeOnFallback,
    runtimeLimits: mergedLimits,
  };
  let kernel: StateKernel<TState>;
  try {
    kernel = new StateKernel<TState>(kernelOptions);
  } catch (err) {
    ownStore?.close();
    throw err;
  }

  const defaultActor: ActorContext =
    preset === 'mcp_readonly_inspector'
      ? {
          userId: 'app-inspector',
          tenantId,
          roles: ['viewer'],
          permissions: ['snapshot:read'],
          rlsScope: {},
        }
      : {
          userId: 'app-agent',
          tenantId,
          roles: ['editor'],
          permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
          rlsScope: {},
        };

  const approverActor: ActorContext = {
    userId: 'app-approver',
    tenantId,
    roles: ['editor', 'approver', 'admin'],
    permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
    rlsScope: {},
  };

  return {
    kernel,
    driver,
    store: kernel.store,
    preset,
    fieldLabels: mergedFieldLabels,
    detectedUntrustedPaths: inferred.allProtectedPaths,
    defaultActor,
    approverActor,
    generatedAlangSpecs,
    alangVerificationStatus,
    close: async () => {
      kernel.close();
      for (const p of compiledAutoPacks) {
        await p.dispose();
      }
    },
  };
}
