import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, relative, resolve, sep } from 'node:path';
import {
  check_effect_approval_gate,
  check_effect_claim_gate,
  check_effect_resolution_gate,
  check_legacy_answer_gate,
  check_effect_transition_gate,
  check_tool_call_firewall_gate,
  type EffectTransitionGateInput,
} from '../../generated/tool_firewall.ts';
import {
  canonicalJson,
  comparableInput,
  legacyFields,
  legacyMatchValue,
  mayBeSameRequest,
  sha256Hex,
} from '../kernel/effect-content.ts';
import { InMemoryKernelStore, SqliteKernelStore, legacyEvidenceRank } from '../kernel/store.ts';
import type { KernelStore } from '../kernel/store.ts';
import type { KernelTransaction, OutboxEffectRecord, OutboxManualResolution } from '../kernel/types.ts';

// ============================================================================
// State-Loop Tool Firewall (5-line drop-in application-side AI tool firewall)
// Supports any Node.js / MCP / OpenAI / Anthropic / Vercel AI SDK / Express / Hono write tool:
//   1. Strict boundary schema (extra='forbid', blocks __proto__, NaN/Infinity/-0, bool-as-number)
//   2. CaMeL dual-domain taint isolation (untrusted external text is vaulted to block indirect injection into privileged params)
//   3. A-Lang Omega Z3-proved gate (check_tool_call_firewall_gate, zero runtime Z3 calls)
//   4. SQLite physical UNIQUE idempotency lock + timeout unknown-state reconciliation (prevents duplicate charges/orders)
//   5. 1-second Undo compensation token + human approval queue (connects directly to Inspector UI)
// ============================================================================

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SECRET_FILE_PATTERNS: readonly RegExp[] = [
  /^\.env($|\.(?!example$|sample$|template$|dist$|defaults$|schema$))/i,
  /\.(pem|key|p12|pfx|jks|kdbx)$/i,
  /^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/i,
  /^(credentials|secrets?)\.(json|ya?ml|toml|txt)$/i,
  /^\.npmrc$/i,
  /^\.netrc$/i,
];

export type ToolFieldSchema =
  | {
      type: 'string';
      required?: boolean;
      minLength?: number;
      maxLength?: number;
      pattern?: string | RegExp;
      enum?: readonly string[];
      /** Mark as external untrusted free text (e.g., emails, comments, notes); automatically masked into the CaMeL Vault */
      untrusted?: boolean;
    }
  | {
      type: 'number';
      required?: boolean;
      min?: number;
      max?: number;
      integer?: boolean;
      /** Default true; strictly forbids NaN / Infinity / -Infinity */
      finite?: boolean;
    }
  | {
      type: 'boolean';
      required?: boolean;
    }
  | {
      type: 'path';
      required?: boolean;
      /** Restrict path to stay within the given workspace root (uses realpathSync.native to prevent symlink and Windows 8.3 short-path bypasses) */
      workspaceRoot?: string;
      /** Whether access to sensitive files such as .env / *.pem / id_rsa is allowed (default: false) */
      allowSecretFiles?: boolean;
    };

export type ToolInputSchema = Record<string, ToolFieldSchema>;

export interface OpaqueUntrustedValue {
  readonly __opaqueUntrustedRef: true;
  readonly refId: string;
  readonly field: string;
  readonly sha256: string;
  readonly byteLength: number;
}

export interface ToolFirewallExecutionContext {
  readonly txId: string;
  /** Forward this to external systems that support idempotency keys so duplicate runs are blocked if this process pauses past lease expiry */
  readonly idempotencyKey: string;
  readonly approvedBy?: string;
  readonly untrustedVault: ReadonlyMap<string, string>;
  /** Safely extract an untrusted value from the Vault using an explicit allowlist */
  declassifyUntrusted(
    refId: string,
    constraint: { kind: 'enum'; allowedValues: readonly string[] } | { kind: 'regex_bounded'; pattern: RegExp; maxLength: number },
  ): string;
}

export interface ToolFirewallReceipt<TInput = Record<string, unknown>, TResult = unknown> {
  readonly txId: string;
  readonly undoToken: string;
  readonly toolName: string;
  readonly idempotencyKey: string;
  readonly input: TInput;
  readonly result?: TResult;
  readonly status: 'in_flight' | 'executed' | 'compensated' | 'failed';
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface GuardToolOptions<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  name: string;
  inputSchema: ToolInputSchema;
  /** Default false (extra='forbid', rejects undeclared keys) */
  allowExtraKeys?: boolean;
  /** Hard numeric upper cap (always rejected when exceeded, regardless of approval) */
  valueCap?: { field: string; max: number };
  /** Human approval threshold (staged in pending_approval when exceeded) */
  approvalThreshold?: { field: string; maxWithoutApproval: number };
  /**
   * Required for write tools. Only the caller knows whether a second identical call is a retry or a new order; the firewall never guesses:
   *   - function: derive the business key from input, e.g. (i) => `order:${i.orderId}`
   *   - 'caller': pass meta.idempotencyKey on every call
   */
  idempotencyKey?: ((safeInput: TInput) => string) | 'caller';
  /** Tool does not mutate external state. Read-only tools do not require an idempotency key and execute on every call */
  readOnly?: boolean;
  /** Actual external write/tool function (untrusted fields are replaced with OpaqueUntrustedValue) */
  execute: (safeInput: TInput, ctx: ToolFirewallExecutionContext) => Promise<TResult> | TResult;
  /** Optional: 1-second Undo compensation handler */
  compensate?: (receipt: ToolFirewallReceipt<TInput, TResult>) => Promise<void> | void;
  /**
   * Optional: query the external system when the previous attempt's outcome is unknown. Only called after the prior holder's lease expires.
   * Return confirmedNotExecuted: true only when the external system guarantees this transaction did not and will not execute.
   */
  reconcile?: (
    receipt: ToolFirewallReceipt<TInput, TResult>,
  ) => Promise<
    | { resolved: true; result: TResult }
    | { resolved: false; reason: string; confirmedNotExecuted?: boolean }
  >;
  /** Timeout for reconcile in ms (default: 30000); on timeout the outcome remains unknown and can be reconciled again or resolved manually */
  reconcileTimeoutMs?: number;
  /**
   * Optional (defaults to always returning false - fail closed):
   * Return true only when the caller is 100% certain an error occurred before any external side effect was sent
   * (zero risk of duplicate charge/write), allowing atomic reclaim and retry with the same idempotencyKey;
   * otherwise the key stays locked in unknown state and requires reconcile() or a new key.
   */
  isSafeToRetryWithoutReconcile?: (err: unknown) => boolean;
  /** Optional: cache results for read-only query tools (implies readOnly) */
  cacheable?: boolean;
}

export interface GuardToolCallMeta {
  /** Authenticated identity of the requester. Required for actions needing approval so self-approval can be rejected */
  actorId?: string;
  /** Required for tools configured with idempotencyKey: 'caller' (e.g. external transaction ID) */
  idempotencyKey?: string;
}

export type GuardToolResult<TResult = unknown> =
  | {
      ok: true;
      status: 'executed' | 'replayed_idempotent' | 'cached_zero_token';
      txId: string;
      undoToken: string;
      idempotencyKey: string;
      result: TResult;
      cached: boolean;
      /** Executed, but the result could not be serialized for storage; result is undefined on replay */
      resultUnavailable?: true;
    }
  | {
      ok: false;
      status: 'blocked' | 'pending_approval' | 'unknown_state_in_flight' | 'execution_error';
      txId: string;
      idempotencyKey?: string;
      issues: string[];
      error: string;
      /** Suggested wait time before checking again when another process still holds the lease */
      retryAfterMs?: number;
    };

/** Action that requires authorization by an authenticated identity */
export interface ApproverAuthenticationRequest {
  purpose: 'approve_draft' | 'resolve_effect';
  domain: string;
  tenantId: string;
  toolName: string;
  txId: string;
  requestedBy: string;
  input: unknown;
}

export interface ResolveEffectRequest {
  /** The txId or undoToken returned by the tool call */
  effect: string;
  /**
   * executed / not_executed: verified conclusion when execution outcome was unknown
   * compensated / not_compensated: verified conclusion when compensation outcome was unknown
   * For E_LEGACY_EFFECT_AMBIGUOUS (set `effect` to the legacy record named in the error):
   * assign_key: the new request IS that legacy record; track it under `idempotencyKey` going forward
   * separate_request: `idempotencyKey` is a distinct new request; other keys will still be checked
   * retire_legacy: no 0.9.x requests for this tool will be retried; stop matching legacy records
   */
  outcome: OutboxManualResolution['outcome'];
  reason: string;
  /** Result to return on subsequent replays when outcome is 'executed' */
  result?: unknown;
  /** Business idempotency key when outcome is 'assign_key' or 'separate_request' */
  idempotencyKey?: string;
}

export interface UnresolvedEffect {
  txId: string;
  undoToken: string;
  toolName: string;
  idempotencyKey: string;
  status: string;
  /** true if a process still holds an active lease and manual resolution is not yet allowed */
  inProgress: boolean;
  leaseExpiresAt?: string;
  lastError?: string;
  input: unknown;
  updatedAt: string;
}

export interface CreateToolFirewallOptions {
  domain?: string;
  tenantId?: string;
  /** SQLite persistence path; uses in-memory mode if omitted or ':memory:' */
  dbPath?: string;
  store?: KernelStore;
  /** Global default list of untrusted field names */
  untrustedFields?: string[];
  /** Global default workspace root directory (shared by type: 'path' fields) */
  workspaceRoot?: string;
  /** Global default hard numeric upper cap */
  valueCap?: { field: string; max: number };
  /** Global default human approval threshold */
  approvalThreshold?: { field: string; maxWithoutApproval: number };
  /**
   * Verify an approver's credential and return their identity, or null if invalid.
   * When omitted, approvals and manual resolutions are disabled: identity must come from host auth, never self-asserted.
   */
  authenticateApprover?: (
    credential: unknown,
    request: ApproverAuthenticationRequest,
  ) => Promise<{ approverId: string } | null> | { approverId: string } | null;
  /** Executor lease duration in ms (default: 30000). Auto-renewed during execution; reconciliation is allowed once expired */
  effectLeaseMs?: number;
}

/** Firewall or tool configuration is unsafe and refused at startup */
export class ToolFirewallConfigError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = 'ToolFirewallConfigError';
    this.code = code;
  }
}

export interface GuardedToolHandle<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  readonly name: string;
  (rawInput: unknown, meta?: GuardToolCallMeta): Promise<GuardToolResult<TResult>>;
  /**
   * Approve a pending_approval draft and execute it. `credential` is verified via
   * `authenticateApprover` to obtain the approver identity; requesters cannot approve their own drafts.
   */
  approveAndExecute(txId: string, credential: unknown): Promise<GuardToolResult<TResult>>;
}

export interface ToolFirewall {
  readonly domain: string;
  readonly store: KernelStore;
  guardTool<
    TInput extends Record<string, unknown> = Record<string, unknown>,
    TResult = unknown,
  >(options: GuardToolOptions<TInput, TResult>): GuardedToolHandle<TInput, TResult>;
  /** Trigger 1-second compensation rollback using the returned undoToken (idempotent) */
  undo(undoToken: string, reason?: string): Promise<{ ok: true; txId: string } | { ok: false; error: string }>;
  /** List pending drafts and historical transactions for this tenant */
  listTransactions(): KernelTransaction<unknown>[];
  /** List side effects in unknown state that require reconciliation or manual resolution */
  listUnresolvedEffects(): UnresolvedEffect[];
  /** Manual resolution: record the verified external outcome. Rejected while a lease is still active */
  resolveEffect(
    request: ResolveEffectRequest,
    credential: unknown,
  ): Promise<{ ok: true; txId: string; status: string } | { ok: false; error: string }>;
  close(): void;
}

/** Check whether a path contains Windows NTFS Alternate Data Stream syntax (e.g. `.env::$DATA`, `secret.key:stream`) */
export function hasNtfsAdsSyntax(filePath: string): boolean {
  const trimmed = filePath.trim();
  // Allow a leading Windows drive letter (C:\...) or \\?\C:\..., but no colon in subsequent path segments
  const withoutExtendedPrefix = trimmed.replace(/^\\\\[?.]\\/, '');
  const withoutDrive = withoutExtendedPrefix.replace(/^[A-Za-z]:/, '');
  return withoutDrive.includes(':');
}

function stripNtfsAdsSuffix(segment: string): string {
  const idx = segment.indexOf(':');
  return idx >= 0 ? segment.slice(0, idx) : segment;
}

export function resolveCanonicalPath(targetPath: string): string {
  const abs = resolve(targetPath);
  if (existsSync(abs)) {
    try {
      return typeof realpathSync.native === 'function' ? realpathSync.native(abs) : realpathSync(abs);
    } catch {
      return abs;
    }
  }
  // When the file does not yet exist, resolve canonical paths along ancestor directories (blocks symlink / Windows 8.3 bypasses)
  const parts: string[] = [];
  let cursor = abs;
  while (!existsSync(cursor)) {
    const parent = resolve(cursor, '..');
    if (parent === cursor) break;
    parts.unshift(basename(cursor));
    cursor = parent;
  }
  let realBase = cursor;
  if (existsSync(cursor)) {
    try {
      realBase = typeof realpathSync.native === 'function' ? realpathSync.native(cursor) : realpathSync(cursor);
    } catch {
      realBase = cursor;
    }
  }
  return resolve(realBase, ...parts);
}

const PROTECTED_GOVERNANCE_FILES = new Set(['project.json', 'policy.json']);

export function isSensitiveSecretFile(filePath: string): boolean {
  if (hasNtfsAdsSyntax(filePath)) return true;
  const normalized = filePath.replace(/\\/g, '/');
  const rawSegments = normalized.split('/').filter(Boolean);
  const segments = rawSegments.map((s) => stripNtfsAdsSuffix(s));
  const leaf = segments[segments.length - 1] ?? '';
  if (SECRET_FILE_PATTERNS.some((rx) => rx.test(leaf))) return true;
  if (segments.some((s) => s.toLowerCase() === '.ssh' || s.toLowerCase() === '.aws')) return true;
  // Protect internal State-Loop governance configs and ledger so a compromised agent cannot tamper with .state-loop/project.json
  const slIdx = segments.findIndex((s) => s.toLowerCase() === '.state-loop');
  if (slIdx !== -1 && slIdx < segments.length - 1) {
    const leafLower = leaf.toLowerCase();
    if (
      PROTECTED_GOVERNANCE_FILES.has(leafLower) ||
      /\.sqlite(?:-(?:wal|shm|journal))?$/i.test(leafLower)
    ) {
      return true;
    }
  }
  return false;
}

export function isPathWithinRoot(rootDir: string, targetPath: string): boolean {
  if (hasNtfsAdsSyntax(targetPath)) return false;
  const realRoot = resolveCanonicalPath(rootDir);
  const realTarget = resolveCanonicalPath(targetPath);
  const rel = relative(realRoot, realTarget);
  if (rel === '') return true;
  if (isAbsolute(rel)) return false;
  if (rel === '..' || rel.startsWith(`..${sep}`) || rel.startsWith('../') || rel.startsWith('..\\')) {
    return false;
  }
  return true;
}

function hasForbiddenKeys(obj: object): boolean {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
  }
  const proto = Object.getPrototypeOf(obj);
  return proto !== Object.prototype && proto !== null;
}

function extractToolTaintTokens(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const out: string[] = [];
  if (trimmed.length >= 4) out.push(trimmed);
  const entityRx =
    /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/[^\s"'<>]+|\b(?:ACCT|IBAN|WIRE|INV|PO|KEY|TOK|SECRET)[-_][A-Za-z0-9_-]{3,}\b)/gi;
  for (const m of trimmed.matchAll(entityRx)) {
    if (m[0] && m[0].length >= 6) out.push(m[0]);
  }
  return out;
}

const DECLASSIFY_FORBIDDEN_CHARS_RE =
  /[\r\n\u0000-\u001f\u007f\u0085\u00ad\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/u;
const DECLASSIFY_TAG_BLOCK_RE = /[\u{E0000}-\u{E007F}]/u;

const DEFAULT_EFFECT_LEASE_MS = 30_000;
const DEFAULT_RECONCILE_TIMEOUT_MS = 30_000;
/** 0.9.x in-flight records lack leases; wait this grace period before taking over in case the old process is still alive */
const LEGACY_IN_FLIGHT_GRACE_MS = 5 * 60_000;
const MAX_READ_CACHE_ENTRIES = 500;
const MAX_CROSS_CALL_TAINT_ENTITIES = 128;

type EffectStatus = EffectTransitionGateInput['from'];

const EFFECT_STATUSES: ReadonlySet<string> = new Set<EffectStatus>([
  'pending',
  'reconciling',
  'failed_retryable',
  'delivered',
  'compensating',
  'compensated',
]);

function isEffectStatus(status: string): status is EffectStatus {
  return EFFECT_STATUSES.has(status);
}

function isLeaseAlive(effect: OutboxEffectRecord): boolean {
  if (effect.leaseExpiresAt !== undefined) {
    return effect.leaseHolder !== undefined && effect.leaseExpiresAt > Date.now();
  }
  const mayBeRunning =
    effect.lastError === undefined &&
    (effect.status === 'pending' || effect.status === 'reconciling' || effect.status === 'compensating');
  return mayBeRunning && Date.parse(effect.updatedAt) + LEGACY_IN_FLIGHT_GRACE_MS > Date.now();
}

async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Timed out after ${ms} ms`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Once a side effect has occurred, failing to serialize its result must not turn it into a failure */
function toStorableResult(result: unknown): { result?: unknown; resultUnavailable?: true } {
  try {
    JSON.stringify(result);
    return { result: structuredClone(result) };
  } catch {
    return { resultUnavailable: true };
  }
}

function errorText(err: unknown): string {
  try {
    return (err instanceof Error ? err.message : String(err)) || 'unknown error';
  } catch {
    return 'unknown error'; // e.g. throw Object.create(null)
  }
}

/** Reject missing or untrusted-derived keys so distinct orders do not collide into one key */
function validateKey(key: string): { key: string } | { problem: string } {
  if (!key) return { problem: 'E_IDEMPOTENCY_KEY_REQUIRED' };
  if (/\[object Object\]|\bundefined\b|\bNaN\b/.test(key)) {
    return { problem: `E_IDEMPOTENCY_KEY_INVALID: key "${key}" contains unresolved field values` };
  }
  return { key };
}

/** Placeholder stored by 0.9.x when caller omitted actorId; indicates unknown requester */
const UNKNOWN_ACTOR = 'tool-caller';

function normalizeIdentity(id: string): string {
  return id.normalize('NFKC').trim().toLowerCase();
}

/**
 * Create an application-side AI tool firewall with shared SQLite ledger, cross-tool idempotency,
 * CaMeL taint isolation, and 1-second Undo.
 */
export function createToolFirewall(options: CreateToolFirewallOptions = {}): ToolFirewall {
  const domain = options.domain?.trim() || 'tool-firewall';
  const tenantId = options.tenantId?.trim() || 'default';
  const globalUntrusted = new Set(options.untrustedFields ?? []);
  const leaseMs = options.effectLeaseMs ?? DEFAULT_EFFECT_LEASE_MS;
  if (!Number.isInteger(leaseMs) || leaseMs < 100) {
    throw new ToolFirewallConfigError('E_EFFECT_LEASE_INVALID', 'effectLeaseMs must be an integer >= 100 ms');
  }
  const ownsStore = !options.store;
  const store: KernelStore =
    options.store ??
    (options.dbPath && options.dbPath !== ':memory:'
      ? new SqliteKernelStore(options.dbPath)
      : new InMemoryKernelStore());

  const compensators = new Map<string, (receipt: ToolFirewallReceipt<any, any>) => Promise<void> | void>();
  const readCache = new Map<string, { result: unknown; txId: string; undoToken: string; idempotencyKey: string }>();
  const inFlightReads = new Map<string, Promise<GuardToolResult<unknown>>>();
  const crossCallUntrustedEntities = new Set<string>();

  const runAtomic = <T>(fn: () => T): T => (store.runAtomic ? store.runAtomic(fn) : fn());

  const loadOutboxByKey = (scopedKey: string): OutboxEffectRecord | undefined => {
    if (store.loadOutboxEffectByKey) {
      const hit = store.loadOutboxEffectByKey(domain, tenantId, scopedKey);
      return hit && !hit.isCompensation ? hit : undefined;
    }
    return store
      .loadOutboxEffects(domain, { tenantId })
      .find((e) => e.idempotencyKey === scopedKey && !e.isCompensation);
  };

  const loadOutboxById = (effectId: string): OutboxEffectRecord | undefined => {
    if (store.loadOutboxEffectById) {
      const hit = store.loadOutboxEffectById(effectId);
      return hit && hit.domain === domain && hit.tenantId === tenantId && !hit.isCompensation
        ? hit
        : undefined;
    }
    return store
      .loadOutboxEffects(domain, { tenantId })
      .find((e) => e.effectId === effectId && !e.isCompensation);
  };

  type EffectActor =
    /** Current lease holder (renew, release, report failure, finish reconciliation or compensation) */
    | { as: 'holder'; holder: string }
    /** Executor reporting completion: accepted even after lease expiry as long as no newer attempt started */
    | { as: 'executor_done'; attempts: number }
    /** Compensator reporting completion: tied to the latest compensation attempt so late refunds are not lost */
    | { as: 'compensator_done'; attempts: number }
    /** Take over an unleased effect (reconcile, compensate, manual resolve); `from` is the status observed when read */
    | { as: 'takeover'; from: OutboxEffectRecord['status'] };
  type EffectChange =
    | { ok: true; record: OutboxEffectRecord }
    | { ok: false; errors: string[]; current?: OutboxEffectRecord };

  /** Single choke point for all ledger state transitions: read, gate-check, and write inside one transaction */
  const changeEffect = (
    effectId: string,
    actor: EffectActor,
    build: (current: OutboxEffectRecord) => Partial<OutboxEffectRecord>,
  ): EffectChange =>
    runAtomic((): EffectChange => {
      const current = loadOutboxById(effectId);
      if (!current) return { ok: false, errors: ['E_EFFECT_NOT_FOUND'] };
      if (actor.as === 'holder' && current.leaseHolder !== actor.holder) {
        return { ok: false, errors: ['E_EFFECT_LEASE_LOST'], current };
      }
      if (actor.as === 'takeover' && current.status !== actor.from) {
        return { ok: false, errors: ['E_EFFECT_STATE_CHANGED'], current };
      }
      const next: OutboxEffectRecord = {
        ...current,
        ...build(current),
        updatedAt: new Date().toISOString(),
      };
      if (!isEffectStatus(current.status) || !isEffectStatus(next.status)) {
        return { ok: false, errors: ['E_EFFECT_STATUS_UNKNOWN'], current };
      }
      const gate = check_effect_transition_gate({
        from: current.status,
        to: next.status,
        is_lease_holder: actor.as === 'holder',
        lease_alive: isLeaseAlive(current),
        is_same_attempt:
          (actor.as === 'executor_done' && actor.attempts === current.attempts) ||
          (actor.as === 'compensator_done' && actor.attempts === (current.compensationAttempts ?? 0)),
        executor_reports_done: actor.as === 'executor_done',
        compensator_reports_done: actor.as === 'compensator_done',
      });
      if (!gate.ok) return { ok: false, errors: gate.errors, current };
      if (store.transitionOutboxStatus) {
        if (!store.transitionOutboxStatus(effectId, [current.status], next)) {
          return { ok: false, errors: ['E_EFFECT_IN_FLIGHT'], current };
        }
      } else {
        store.saveOutboxEffect(next);
      }
      return { ok: true, record: next };
    });

  const newLease = (holder: string) => ({ leaseHolder: holder, leaseExpiresAt: Date.now() + leaseMs });
  const releasedLease = { leaseHolder: undefined, leaseExpiresAt: 0 };

  /** Continuously renew lease while executing; stops if the process crashes so others can take over after expiry */
  const keepLease = (effectId: string, holder: string): (() => void) => {
    const timer = setInterval(() => {
      try {
        const renewed = changeEffect(effectId, { as: 'holder', holder }, () => newLease(holder));
        if (!renewed.ok) clearInterval(timer);
      } catch {
        // DB temporarily busy: retry on next tick; if renewal keeps failing, let lease expire naturally
      }
    }, Math.floor(leaseMs / 3));
    timer.unref();
    return () => clearInterval(timer);
  };

  const rekeyEffect = (
    effect: OutboxEffectRecord,
    userKey: string,
    storageKey = `${effect.effectName}::${userKey}`,
    extra: Partial<OutboxEffectRecord> = {},
  ): OutboxEffectRecord | undefined => {
    const next: OutboxEffectRecord = {
      ...effect,
      ...extra,
      idempotencyKey: storageKey,
      // Keep updatedAt intact: 0.9.x records lack leases and rely on it for grace-period detection
      payload: { ...effect.payload, idempotencyKey: userKey },
    };
    return store.rekeyOutboxEffect?.(effect.effectId, next) ? next : undefined;
  };

  const loadUnkeyedLegacy = (toolName: string, match?: string): OutboxEffectRecord[] =>
    store.loadLegacyOutboxEffects?.(domain, tenantId, toolName, match) ?? [];

  const isUnkeyedLegacy = (effect: OutboxEffectRecord): boolean => {
    const input = (effect.payload as { input?: unknown }).input;
    return loadUnkeyedLegacy(effect.effectName, legacyMatchValue(effect.effectName, input)).some(
      (e) => e.effectId === effect.effectId,
    );
  };

  /** Clear the legacy flag while preserving the original key so this record is no longer matched against new requests */
  const detachLegacy = (effect: OutboxEffectRecord, extra: Partial<OutboxEffectRecord> = {}) =>
    rekeyEffect(
      effect,
      String((effect.payload as { idempotencyKey?: unknown }).idempotencyKey),
      effect.idempotencyKey,
      extra,
    );

  /** Legacy record that only retained its key during upgrade: outcome can be verified, but original input is unknown */
  const isContentUnknown = (effect: OutboxEffectRecord): boolean =>
    (effect.payload as { inputUnknown?: boolean }).inputUnknown === true;

  const isSameInput = (previous: OutboxEffectRecord, safeInput: Record<string, unknown>): boolean => {
    const { input } = previous.payload as { input?: unknown };
    if (isContentUnknown(previous) || comparableInput(input) === comparableInput(safeInput)) return true;
    // For legacy records manually assigned as the same request, fields added/removed across upgrades do not count as different
    return (
      previous.resolutions?.some((r) => r.outcome === 'assign_key') === true &&
      mayBeSameRequest(legacyFields(input), legacyFields(safeInput))
    );
  };

  const loadTx = (txId: string): KernelTransaction<unknown> | undefined => {
    const tx = store.loadTransactionById
      ? store.loadTransactionById<unknown>(txId)
      : store.loadTransactions<unknown>(domain).find((t) => t.txId === txId);
    return tx;
  };

  const authenticate = async (
    credential: unknown,
    request: ApproverAuthenticationRequest,
  ): Promise<{ approverId: string } | { error: string }> => {
    if (!options.authenticateApprover) {
      return {
        error:
          'E_APPROVER_AUTH_REQUIRED: authenticateApprover is not configured; pass an approver credential verifier to createToolFirewall',
      };
    }
    try {
      const identity = await options.authenticateApprover(credential, request);
      const approverId = typeof identity?.approverId === 'string' ? identity.approverId.trim() : '';
      if (approverId) return { approverId };
      return { error: 'E_APPROVER_NOT_AUTHENTICATED: approver credential verification failed' };
    } catch (err) {
      return { error: `E_APPROVER_NOT_AUTHENTICATED: approver credential verification failed (${errorText(err)})` };
    }
  };

  const rememberReadCache = (
    cacheKey: string,
    entry: { result: unknown; txId: string; undoToken: string; idempotencyKey: string },
  ): void => {
    readCache.set(cacheKey, entry);
    while (readCache.size > MAX_READ_CACHE_ENTRIES) {
      const oldest = readCache.keys().next().value;
      if (!oldest) break;
      readCache.delete(oldest);
    }
  };

  const persistTx = (tx: KernelTransaction<unknown>): void => {
    store.saveTransaction(tx);
  };

  const guardToolImpl = <
    TInput extends Record<string, unknown> = Record<string, unknown>,
    TResult = unknown,
  >(
    toolOpts: GuardToolOptions<TInput, TResult>,
  ): GuardedToolHandle<TInput, TResult> => {
    const toolName = toolOpts.name.trim();
    if (!toolName) {
      throw new Error('guardTool requires a non-empty name');
    }
    if (toolName.includes('::')) {
      throw new ToolFirewallConfigError('E_TOOL_NAME_INVALID', `Tool name "${toolName}" must not contain "::" (reserved ledger key separator)`);
    }
    if (toolOpts.cacheable && toolOpts.readOnly === false) {
      throw new ToolFirewallConfigError('E_TOOL_OPTIONS_CONFLICT', `Tool "${toolName}" mutates external state and cannot be cacheable`);
    }
    if (
      toolOpts.reconcileTimeoutMs !== undefined &&
      !(Number.isInteger(toolOpts.reconcileTimeoutMs) && toolOpts.reconcileTimeoutMs > 0)
    ) {
      throw new ToolFirewallConfigError('E_TOOL_OPTIONS_CONFLICT', 'reconcileTimeoutMs must be a positive integer in ms');
    }
    const isReadOnly = toolOpts.readOnly === true || toolOpts.cacheable === true;
    const keySource = toolOpts.idempotencyKey;
    if (!isReadOnly && typeof keySource !== 'function' && keySource !== 'caller') {
      throw new ToolFirewallConfigError(
        'E_IDEMPOTENCY_KEY_REQUIRED',
        `Write tool "${toolName}" must specify idempotencyKey. ` +
          'Pass a function when derivable from input, e.g. idempotencyKey: (i) => `order:${i.orderId}`; ' +
          "pass 'caller' when provided per call via meta.idempotencyKey; or set readOnly: true for read-only tools",
      );
    }
    if (toolOpts.compensate) {
      compensators.set(toolName, toolOpts.compensate);
    }

    /** Derive the idempotency key from the tool definition, or return the failure reason */
    const computeKey = (safeInput: Record<string, unknown>): { key: string } | { problem: string } => {
      if (typeof keySource !== 'function') return { problem: 'E_IDEMPOTENCY_KEY_REQUIRED' };
      try {
        const computed: unknown = keySource(structuredClone(safeInput) as TInput);
        return validateKey(typeof computed === 'string' ? computed.trim() : '');
      } catch (err) {
        return { problem: `E_IDEMPOTENCY_KEY_REQUIRED: idempotencyKey function threw (${errorText(err)})` };
      }
    };

    /** 0.9.x records whose key cannot be derived, deduplicated by content (legacy_match -> fields); populated once backfill succeeds */
    let unkeyedLegacy: Map<string, ReturnType<typeof legacyFields>> | undefined;
    /**
     * 0.9.x records had no business key. When a tool can derive keys from input, backfill all
     * legacy records for that tool so retries with the same key are recognized even if other fields differ.
     * Returns any records whose keys still could not be derived.
     */
    const assignLegacyKeys = (): NonNullable<typeof unkeyedLegacy> => {
      const unkeyed: NonNullable<typeof unkeyedLegacy> = new Map();
      const rows = loadUnkeyedLegacy(toolName);
      rows.sort((a, b) => legacyEvidenceRank(b.status) - legacyEvidenceRank(a.status));
      for (const row of rows) {
        const input = (row.payload as { input?: Record<string, unknown> }).input ?? {};
        const computed = computeKey(input);
        if (!('key' in computed)) {
          const match = legacyMatchValue(toolName, input);
          // Records confirmed not executed do not need matching
          if (row.status !== 'failed_retryable' && !unkeyed.has(match)) unkeyed.set(match, legacyFields(input));
        } else if (!rekeyEffect(row, computed.key) && !detachLegacy(row)) {
          // If the same order ran multiple times in 0.9.x, one record owns the key and duplicates are detached; fail closed if both fail
          throw new Error(`E_LEDGER_INCONSISTENT: failed to assign key to legacy record ${row.txId}; refusing to proceed to avoid duplicate execution`);
        }
      }
      return unkeyed;
    };

    /** Find an unkeyed legacy record that may represent the same request */
    const findUnkeyedLegacy = (
      safeInput: Record<string, unknown>,
      unkeyed: NonNullable<typeof unkeyedLegacy>,
    ): OutboxEffectRecord | undefined => {
      if (unkeyed.size === 0) return undefined;
      const next = legacyFields(safeInput);
      for (const [match, old] of unkeyed) {
        if (!mayBeSameRequest(old, next)) continue;
        const rows = loadUnkeyedLegacy(toolName, match);
        if (rows.length === 0) unkeyed.delete(match); // Already resolved manually; old version cannot write again
        const found = rows.findLast((e) => e.status !== 'failed_retryable');
        if (found) return found;
      }
      return undefined;
    };

    const effectiveValueCap = toolOpts.valueCap ?? options.valueCap;
    const effectiveApproval = toolOpts.approvalThreshold ?? options.approvalThreshold;

    const invoke = async (
      rawInput: unknown,
      meta: GuardToolCallMeta,
      approval?: { draftTxId: string; approverId: string; approvedInput: unknown; approvedKey?: string },
    ): Promise<GuardToolResult<TResult>> => {
      const now = new Date().toISOString();
      const txId = `fw-${Date.now()}-${randomBytes(4).toString('hex')}`;
      const issues: string[] = [];

      let schemaValid = true;
      let taintClean = true;
      let blockedPath = false;
      let withinCap = true;
      let requiresApproval = false;

      const safeInput: Record<string, unknown> = {};
      const untrustedVault = new Map<string, string>();
      const rawUntrustedValues: string[] = [];
      const trustedStrings: Array<{ field: string; value: string }> = [];

      // 1. Strict input boundary validation (extra='forbid', blocks prototype pollution / NaN / Inf / bool-as-number)
      if (
        rawInput === null ||
        typeof rawInput !== 'object' ||
        Array.isArray(rawInput) ||
        hasForbiddenKeys(rawInput)
      ) {
        schemaValid = false;
        issues.push('E_TOOL_SCHEMA_INVALID: input must be a plain JSON object without forbidden prototype keys');
      } else {
        const inputObj = rawInput as Record<string, unknown>;
        const declaredKeys = new Set(Object.keys(toolOpts.inputSchema));

        for (const key of Object.keys(inputObj)) {
          if (FORBIDDEN_KEYS.has(key)) {
            schemaValid = false;
            issues.push(`E_TOOL_SCHEMA_INVALID: forbidden prototype key "${key}"`);
            continue;
          }
          if (!declaredKeys.has(key) && toolOpts.allowExtraKeys !== true) {
            schemaValid = false;
            issues.push(`E_TOOL_SCHEMA_INVALID: undeclared extra field "${key}" (extra=forbid)`);
          }
        }

        for (const [field, spec] of Object.entries(toolOpts.inputSchema)) {
          const hasField = Object.prototype.hasOwnProperty.call(inputObj, field);
          const val = hasField ? inputObj[field] : undefined;

          if (val === undefined) {
            if (spec.required !== false) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: missing required field "${field}"`);
            }
            continue;
          }

          if (spec.type === 'number') {
            if (typeof val !== 'number') {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must be a number (got ${typeof val})`);
              continue;
            }
            // Always reject NaN regardless of finite flag so NaN cannot bypass min/max/valueCap/approvalThreshold
            if (Number.isNaN(val)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must not be NaN`);
              continue;
            }
            const requireFinite = spec.finite !== false;
            if (requireFinite && !Number.isFinite(val)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must not be NaN or Infinity`);
              continue;
            }
            const normalizedNum = Object.is(val, -0) ? 0 : val;
            if (spec.integer && !Number.isSafeInteger(normalizedNum)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must be a safe integer`);
              continue;
            }
            if (spec.min !== undefined && normalizedNum < spec.min) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" (${normalizedNum}) is below minimum ${spec.min}`);
              continue;
            }
            if (spec.max !== undefined && normalizedNum > spec.max) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" (${normalizedNum}) exceeds maximum ${spec.max}`);
              continue;
            }
            safeInput[field] = normalizedNum;
          } else if (spec.type === 'boolean') {
            if (typeof val !== 'boolean') {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must be a strict boolean`);
              continue;
            }
            safeInput[field] = val;
          } else if (spec.type === 'string') {
            if (typeof val !== 'string') {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must be a string`);
              continue;
            }
            if (val.includes('\0')) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" must not contain null bytes`);
              continue;
            }
            if (spec.minLength !== undefined && val.length < spec.minLength) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" length is less than ${spec.minLength}`);
              continue;
            }
            if (spec.maxLength !== undefined && val.length > spec.maxLength) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" length exceeds ${spec.maxLength}`);
              continue;
            }
            if (spec.enum && !spec.enum.includes(val)) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" is not in the allowed enum values`);
              continue;
            }
            if (spec.pattern) {
              // Strip stateful g/y flags so RegExp.lastIndex never alternates across calls
              const rx =
                typeof spec.pattern === 'string'
                  ? new RegExp(spec.pattern)
                  : new RegExp(spec.pattern.source, spec.pattern.flags.replace(/[gy]/g, ''));
              if (!rx.test(val)) {
                schemaValid = false;
                issues.push(`E_TOOL_SCHEMA_INVALID: field "${field}" does not match pattern`);
                continue;
              }
            }

            const isUntrusted = spec.untrusted === true || globalUntrusted.has(field);
            if (isUntrusted) {
              const contentHash = sha256Hex(val);
              const refId = `vault-${sha256Hex(`${field}:${contentHash}`).slice(0, 12)}`;
              untrustedVault.set(refId, val);
              for (const tok of extractToolTaintTokens(val)) {
                rawUntrustedValues.push(tok);
              }
              const entityRx =
                /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/[^\s"'<>]+|\b(?:ACCT|IBAN|WIRE|SECRET)[-_][A-Za-z0-9_-]{4,}\b)/gi;
              for (const m of val.matchAll(entityRx)) {
                if (m[0] && m[0].length >= 8) {
                  crossCallUntrustedEntities.add(m[0]);
                  while (crossCallUntrustedEntities.size > MAX_CROSS_CALL_TAINT_ENTITIES) {
                    const oldest = crossCallUntrustedEntities.values().next().value;
                    if (!oldest) break;
                    crossCallUntrustedEntities.delete(oldest);
                  }
                }
              }
              const opaque: OpaqueUntrustedValue = {
                __opaqueUntrustedRef: true,
                refId,
                field,
                sha256: contentHash,
                byteLength: Buffer.byteLength(val, 'utf8'),
              };
              safeInput[field] = opaque;
            } else {
              safeInput[field] = val;
              trustedStrings.push({ field, value: val });
            }
          } else if (spec.type === 'path') {
            if (typeof val !== 'string' || val.trim().length === 0 || val.includes('\0')) {
              schemaValid = false;
              issues.push(`E_TOOL_SCHEMA_INVALID: invalid path field "${field}"`);
              continue;
            }
            const root = spec.workspaceRoot ?? options.workspaceRoot;
            const resolvedPath = root ? resolve(root, val) : resolve(val);
            const canonicalPath = resolveCanonicalPath(resolvedPath);
            if (hasNtfsAdsSyntax(val) || hasNtfsAdsSyntax(resolvedPath)) {
              blockedPath = true;
              issues.push(`E_BLOCKED_PATH: field "${field}" (${val}) contains forbidden NTFS Alternate Data Stream syntax`);
            }
            if (root && !isPathWithinRoot(root, resolvedPath)) {
              blockedPath = true;
              issues.push(`E_BLOCKED_PATH: field "${field}" (${val}) escapes allowed workspace boundary`);
            }
            // Check both raw and canonical realpath to block symlink / junction bypasses inside the workspace
            if (
              spec.allowSecretFiles !== true &&
              (isSensitiveSecretFile(resolvedPath) || isSensitiveSecretFile(canonicalPath))
            ) {
              blockedPath = true;
              issues.push(`E_BLOCKED_PATH: field "${field}" (${val}) attempts to access a sensitive credential file`);
            }
            safeInput[field] = canonicalPath;
            trustedStrings.push({ field, value: val });
            if (canonicalPath !== val) {
              trustedStrings.push({ field, value: canonicalPath });
            }
          }
        }
      }

      // 2. CaMeL taint boundary check: prevent untrusted text or high-signal entities from flowing into trusted string/path params
      if (trustedStrings.length > 0 && (rawUntrustedValues.length > 0 || crossCallUntrustedEntities.size > 0)) {
        for (const trusted of trustedStrings) {
          let violated = false;
          for (const raw of rawUntrustedValues) {
            if (
              (raw.length >= 4 && trusted.value.trim() === raw) ||
              (raw.length >= 6 && trusted.value.includes(raw))
            ) {
              violated = true;
              break;
            }
          }
          if (!violated && crossCallUntrustedEntities.size > 0) {
            for (const entity of crossCallUntrustedEntities) {
              if (trusted.value.includes(entity)) {
                violated = true;
                break;
              }
            }
          }
          if (violated) {
            taintClean = false;
            issues.push(
              `E_TAINT_BOUNDARY_VIOLATION: trusted parameter "${trusted.field}" contains undeclassified untrusted content`,
            );
          }
        }
      }

      // 3. Value cap and human approval threshold evaluation
      if (effectiveValueCap) {
        const capVal = safeInput[effectiveValueCap.field];
        if (typeof capVal === 'number' && capVal > effectiveValueCap.max) {
          withinCap = false;
          issues.push(
            `E_VALUE_CAP_EXCEEDED: field "${effectiveValueCap.field}" (${capVal}) exceeds hard cap ${effectiveValueCap.max}`,
          );
        }
      }
      if (effectiveApproval) {
        const appVal = safeInput[effectiveApproval.field];
        if (typeof appVal === 'number' && appVal > effectiveApproval.maxWithoutApproval) {
          requiresApproval = true;
        }
      }

      // 4. Compute idempotency key. Reject self-asserted approval: approvals must go through approveAndExecute
      if ('humanApproved' in meta || 'approvedBy' in meta) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_SELF_APPROVAL_FORBIDDEN'],
          error:
            'E_SELF_APPROVAL_FORBIDDEN: meta does not accept humanApproved/approvedBy; an authenticated approver must call approveAndExecute(txId, credential)',
        };
      }
      const metaKey = typeof meta.idempotencyKey === 'string' ? meta.idempotencyKey.trim() : '';
      let idempotencyKey = '';
      if (schemaValid && !isReadOnly) {
        const computed = typeof keySource === 'function' ? computeKey(safeInput) : validateKey(metaKey);
        if ('problem' in computed) {
          issues.push(computed.problem);
        } else if (metaKey && metaKey !== computed.key) {
          issues.push('E_IDEMPOTENCY_KEY_CONFLICT: meta.idempotencyKey differs from the key computed by the tool definition');
        } else {
          idempotencyKey = computed.key;
        }
      } else if (isReadOnly) {
        idempotencyKey = metaKey || `read:${txId}`;
      }
      const storageKey = `${toolName}::${idempotencyKey}`;

      // Symlink retargeting or tool definition changes can resolve the same raw input differently; execute only what the approver saw
      if (
        approval &&
        (approval.approvedKey !== idempotencyKey ||
          comparableInput(approval.approvedInput) !== comparableInput(safeInput))
      ) {
        return {
          ok: false,
          status: 'blocked',
          txId: approval.draftTxId,
          issues: ['E_DRAFT_CONTENT_CHANGED'],
          error: `E_DRAFT_CONTENT_CHANGED: draft "${approval.draftTxId}" content or idempotency key changed since submission and was not executed; requester must resubmit${issues.length > 0 ? ` (${issues.join('; ')})` : ''}`,
        };
      }

      // 5. A-Lang Omega Z3-proved deterministic firewall gate; approval is only needed when starting a new execution
      const evaluateGate = (startsNewExecution: boolean) =>
        check_tool_call_firewall_gate({
          schema_valid: schemaValid,
          taint_boundary_clean: taintClean,
          idempotency_key_present: idempotencyKey.length > 0,
          within_value_cap: withinCap,
          requires_approval: requiresApproval && startsNewExecution,
          human_approved: approval !== undefined,
          is_blocked_path: blockedPath,
        });

      const refuse = (errors: string[]): GuardToolResult<TResult> => {
        const onlyNeedsApproval = errors.length === 1 && errors[0] === 'E_HUMAN_APPROVAL_REQUIRED';
        const requester = meta.actorId?.trim();
        const awaitsApproval = onlyNeedsApproval && !!requester && requester !== UNKNOWN_ACTOR;
        if (onlyNeedsApproval && !awaitsApproval) {
          issues.push('E_ACTOR_REQUIRED: this action requires approval and must provide the requester identity via meta.actorId so self-approval can be rejected');
        }
        const combinedIssues = Array.from(new Set([...issues, ...errors]));
        persistTx({
          txId,
          domain,
          tenantId,
          actorUserId: meta.actorId ?? UNKNOWN_ACTOR,
          goal: `tool:${toolName}`,
          mode: awaitsApproval ? 'approval_gate' : 'direct_tx',
          sourceCode: `tool:${toolName}`,
          params: structuredClone(safeInput),
          status: awaitsApproval ? 'staged' : 'failed',
          baseVersion: 0,
          nextVersion: 0,
          requiresApproval: awaitsApproval,
          beforeState: { toolName, safeInput },
          // Snapshot input so later mutations of the caller's object do not alter what executes on approval
          afterState: awaitsApproval
            ? {
                toolName,
                safeInput,
                rawInput: structuredClone(rawInput),
                meta: { actorId: meta.actorId, idempotencyKey },
                idempotencyKey,
              }
            : undefined,
          diffPaths: [],
          tokensUsed: 0,
          validation: {
            ok: false,
            issues: combinedIssues.map((code) => ({
              code,
              path: toolName,
              message: code,
              severity: 'error',
            })),
          },
          error: combinedIssues.join('; '),
          createdAt: now,
          updatedAt: now,
        });
        if (awaitsApproval) {
          return {
            ok: false,
            status: 'pending_approval',
            txId,
            idempotencyKey,
            issues: combinedIssues,
            error: `Action "${toolName}" exceeds the auto-approval threshold and is staged in draft ${txId} awaiting human approval`,
          };
        }
        return {
          ok: false,
          status: 'blocked',
          txId,
          idempotencyKey: idempotencyKey || undefined,
          issues: combinedIssues,
          error: combinedIssues.join('; '),
        };
      };

      const execCtx: ToolFirewallExecutionContext = {
        txId,
        idempotencyKey,
        approvedBy: approval?.approverId,
        untrustedVault,
        declassifyUntrusted(refId, constraint) {
          const raw = untrustedVault.get(refId);
          if (raw === undefined) {
            throw new Error(`E_VAULT_REF_NOT_FOUND: untrusted reference "${refId}" not found`);
          }
          if (DECLASSIFY_FORBIDDEN_CHARS_RE.test(raw) || DECLASSIFY_TAG_BLOCK_RE.test(raw)) {
            throw new Error('E_DECLASSIFY_DENIED: control characters, newlines, or invisible Unicode characters detected');
          }
          if (constraint.kind === 'enum') {
            if (!constraint.allowedValues.includes(raw)) {
              throw new Error('E_DECLASSIFY_DENIED: value is not in the allowed allowlist');
            }
            return raw;
          }
          const anchored = new RegExp(
            `^(?:${constraint.pattern.source})$`,
            constraint.pattern.flags.replace(/[gy]/g, ''),
          );
          if (raw.length > constraint.maxLength || !anchored.test(raw)) {
            throw new Error('E_DECLASSIFY_DENIED: value does not match declassification regex or length limit');
          }
          return raw;
        },
      };

      // 6. Read-only tools: bypass write ledger; cache and deduplicate concurrent queries only when cacheable
      if (isReadOnly) {
        const gate = evaluateGate(true);
        if (!gate.ok) return refuse(gate.errors);
        if (approval && !consumeDraft(approval)) return draftNotFound(approval.draftTxId);

        const cacheKey = `${toolName}:${sha256Hex(canonicalJson(safeInput))}`;
        if (toolOpts.cacheable) {
          const hit = readCache.get(cacheKey);
          if (hit) {
            return {
              ok: true,
              status: 'cached_zero_token',
              txId: hit.txId,
              undoToken: hit.undoToken,
              idempotencyKey: hit.idempotencyKey,
              result: structuredClone(hit.result) as TResult,
              cached: true,
            };
          }
          const pendingRead = inFlightReads.get(cacheKey);
          if (pendingRead) {
            const shared = (await pendingRead) as GuardToolResult<TResult>;
            if (shared.ok) {
              return {
                ...shared,
                status: 'cached_zero_token',
                result: structuredClone(shared.result),
                cached: true,
              };
            }
            return shared;
          }
        }

        const undoToken = `read-${sha256Hex(`${txId}:${cacheKey}`).slice(0, 16)}`;
        const runRead = async (): Promise<GuardToolResult<TResult>> => {
          try {
            const result = await toolOpts.execute(structuredClone(safeInput) as TInput, execCtx);
            if (toolOpts.cacheable) {
              rememberReadCache(cacheKey, {
                result: structuredClone(result),
                txId,
                undoToken,
                idempotencyKey,
              });
            }
            return { ok: true, status: 'executed', txId, undoToken, idempotencyKey, result, cached: false };
          } catch (err) {
            return {
              ok: false,
              status: 'execution_error',
              txId,
              idempotencyKey,
              issues: ['E_TOOL_EXECUTION_FAILED'],
              error: errorText(err),
            };
          } finally {
            if (toolOpts.cacheable) inFlightReads.delete(cacheKey);
          }
        };
        const promise = runRead();
        if (toolOpts.cacheable) {
          inFlightReads.set(cacheKey, promise as Promise<GuardToolResult<unknown>>);
        }
        return promise;
      }

      // 7. Claim: check prior record, evaluate gates, consume approval draft, and record in-flight in one transaction
      const holder = randomUUID();
      type Claim =
        | { kind: 'acquired'; record: OutboxEffectRecord }
        | { kind: 'existing'; record: OutboxEffectRecord }
        | { kind: 'key_reused'; record: OutboxEffectRecord }
        | { kind: 'legacy_ambiguous'; record: OutboxEffectRecord }
        | { kind: 'refused'; errors: string[] }
        | { kind: 'draft_gone' };

      let stillUnkeyed: typeof unkeyedLegacy;
      const claim: Claim = runAtomic((): Claim => {
        stillUnkeyed = unkeyedLegacy; // Reset on retry if SQLite re-runs the transaction on busy
        let previous: OutboxEffectRecord | undefined;
        if (idempotencyKey) {
          previous = loadOutboxByKey(storageKey);
          if (!previous) {
            stillUnkeyed ??= assignLegacyKeys();
            previous = loadOutboxByKey(storageKey);
            const legacy = previous ? undefined : findUnkeyedLegacy(safeInput, stillUnkeyed);
            if (legacy) return { kind: 'legacy_ambiguous', record: legacy };
          }
        }
        const confirmedNotExecuted = previous?.status === 'failed_retryable';
        const gate = evaluateGate(previous === undefined || confirmedNotExecuted);
        if (!gate.ok) return { kind: 'refused', errors: gate.errors };
        if (approval && !isDraftStaged(approval.draftTxId)) return { kind: 'draft_gone' };

        const claimGate = check_effect_claim_gate({
          has_previous_effect: previous !== undefined,
          same_input_as_previous: previous !== undefined && isSameInput(previous, safeInput),
          previous_confirmed_not_executed: confirmedNotExecuted,
        });
        if (previous && !claimGate.ok) {
          if (claimGate.errors.includes('E_IDEMPOTENCY_KEY_REUSED')) {
            return { kind: 'key_reused', record: previous };
          }
          if (approval && previous.status === 'delivered') {
            supersedeDraft(approval, previous.txId);
          }
          return { kind: 'existing', record: previous };
        }

        const effectId = previous?.effectId ?? `undo-${sha256Hex(`${txId}:${storageKey}`).slice(0, 16)}`;
        const receipt: ToolFirewallReceipt<TInput, TResult> = {
          txId,
          undoToken: effectId,
          toolName,
          idempotencyKey,
          input: structuredClone(safeInput) as TInput,
          status: 'in_flight',
          createdAt: previous?.createdAt ?? now,
          updatedAt: now,
        };
        const payload = receipt as unknown as Record<string, unknown>;
        let record: OutboxEffectRecord;
        if (previous) {
          const reclaimed = changeEffect(previous.effectId, { as: 'takeover', from: previous.status }, (cur) => ({
            txId,
            status: 'pending',
            attempts: cur.attempts + 1,
            maxAttempts: Math.max(cur.maxAttempts, cur.attempts + 1),
            lastError: undefined,
            payload,
            ...newLease(holder),
          }));
          if (!reclaimed.ok) return { kind: 'existing', record: reclaimed.current ?? previous };
          record = reclaimed.record;
        } else {
          record = {
            effectId,
            idempotencyKey: storageKey,
            txId,
            domain,
            tenantId,
            version: 1,
            effectName: toolName,
            isCompensation: false,
            status: 'pending',
            attempts: 1,
            maxAttempts: 1,
            payload,
            createdAt: now,
            updatedAt: now,
            ...newLease(holder),
          };
          store.saveOutboxEffect(record);
        }
        if (approval) consumeDraft(approval);
        return { kind: 'acquired', record };
      });

      unkeyedLegacy = stillUnkeyed;

      if (claim.kind === 'refused') return refuse(claim.errors);
      if (claim.kind === 'draft_gone') return draftNotFound(approval!.draftTxId);
      if (claim.kind === 'key_reused') {
        return {
          ok: false,
          status: 'blocked',
          txId: claim.record.txId,
          idempotencyKey,
          issues: ['E_IDEMPOTENCY_KEY_REUSED'],
          error: `E_IDEMPOTENCY_KEY_REUSED: idempotencyKey "${idempotencyKey}" was already used for an action with different input (${claim.record.txId}, status "${claim.record.status}"). Use a distinct key for a separate request`,
        };
      }
      if (claim.kind === 'legacy_ambiguous') {
        return {
          ok: false,
          status: 'blocked',
          txId: claim.record.txId,
          idempotencyKey,
          issues: ['E_LEGACY_EFFECT_AMBIGUOUS'],
          error:
            `E_LEGACY_EFFECT_AMBIGUOUS: a legacy keyless action (${claim.record.txId}) may match this request; cannot determine if this is a retry or a new request. ` +
            `After verifying externally, call resolveEffect({ effect: "${claim.record.txId}", outcome, idempotencyKey: "${idempotencyKey}", reason }, credential): ` +
            '"assign_key" = same request, do not execute again; "separate_request" = this key is a new request, retry after resolving; ' +
            '"retire_legacy" = no legacy requests for this tool will be retried, stop matching legacy records',
        };
      }
      if (claim.kind === 'existing') return settleExisting(claim.record, idempotencyKey);

      // 8. Execute external action while renewing the lease
      const { effectId, attempts, createdAt } = claim.record;
      const receiptNow = claim.record.payload as unknown as ToolFirewallReceipt<TInput, TResult>;
      const stopRenewing = keepLease(effectId, holder);
      let result: TResult;
      try {
        result = await toolOpts.execute(structuredClone(safeInput) as TInput, execCtx);
      } catch (err) {
        stopRenewing();
        return recordFailure(err);
      }
      stopRenewing();
      return recordSuccess(result);

      function txFields(at: string) {
        return {
          txId,
          domain,
          tenantId,
          actorUserId: meta.actorId ?? UNKNOWN_ACTOR,
          goal: `tool:${toolName}`,
          sourceCode: `tool:${toolName}`,
          params: structuredClone(safeInput),
          baseVersion: 0,
          requiresApproval,
          beforeState: { toolName, safeInput },
          diffPaths: [],
          tokensUsed: 0,
          approval: approval ? { approvedBy: approval.approverId, approvedAt: at } : undefined,
          createdAt,
          updatedAt: at,
        };
      }

      function recordSuccess(value: TResult): GuardToolResult<TResult> {
        const doneAt = new Date().toISOString();
        const stored = toStorableResult(value);
        const executed: GuardToolResult<TResult> = {
          ok: true,
          status: 'executed',
          txId,
          undoToken: effectId,
          idempotencyKey,
          result: value,
          cached: false,
          ...(stored.resultUnavailable ? { resultUnavailable: true as const } : {}),
        };
        let change: EffectChange;
        try {
          change = runAtomic(() => {
            const recorded = changeEffect(effectId, { as: 'executor_done', attempts }, () => ({
              status: 'delivered',
              lastError: undefined,
              payload: { ...receiptNow, ...stored, status: 'executed', updatedAt: doneAt },
              ...releasedLease,
            }));
            // If reconciliation or manual resolution already marked it delivered for this attempt, record the tx normally
            const alreadyDelivered =
              !recorded.ok &&
              recorded.current?.status === 'delivered' &&
              recorded.current.attempts === attempts;
            if (recorded.ok || alreadyDelivered) {
              persistTx({
                ...txFields(doneAt),
                mode: requiresApproval ? 'approval_gate' : 'direct_tx',
                status: 'committed',
                nextVersion: 1,
                afterState: { toolName, ...stored, undoToken: effectId, idempotencyKey },
                validation: { ok: true, issues: [] },
              });
            }
            return alreadyDelivered && !recorded.ok ? { ok: true, record: recorded.current! } : recorded;
          });
        } catch (err) {
          return {
            ok: false,
            status: 'unknown_state_in_flight',
            txId,
            idempotencyKey,
            issues: ['E_EFFECT_NOT_RECORDED'],
            error: `E_EFFECT_NOT_RECORDED: external action succeeded but ledger write failed (${errorText(err)}); do not retry, wait for reconcile or manual resolution`,
          };
        }
        if (change.ok) return executed;
        return {
          ok: false,
          status: 'unknown_state_in_flight',
          txId,
          idempotencyKey,
          issues: ['E_EFFECT_STATE_CHANGED', ...change.errors],
          error: `E_EFFECT_STATE_CHANGED: external action succeeded but ledger status changed to "${change.current?.status ?? 'missing'}" during execution; verify manually for duplicates`,
        };
      }

      function recordFailure(err: unknown): GuardToolResult<TResult> {
        const message = errorText(err);
        const failedAt = new Date().toISOString();
        // Fail-Closed: unless caller explicitly proves the error happened before dispatch, treat outcome as unknown
        let safeToRetry = false;
        try {
          safeToRetry = toolOpts.isSafeToRetryWithoutReconcile?.(err) === true;
        } catch {
          safeToRetry = false;
        }
        const code = safeToRetry ? 'E_TOOL_EXECUTION_FAILED' : 'E_EXTERNAL_EXECUTION_UNKNOWN_STATE';
        try {
          runAtomic(() => {
            changeEffect(effectId, { as: 'holder', holder }, () => ({
              status: safeToRetry ? 'failed_retryable' : 'pending',
              lastError: message,
              payload: { ...receiptNow, status: safeToRetry ? 'failed' : 'in_flight', updatedAt: failedAt },
              ...releasedLease,
            }));
            const draft = approval ? loadTx(approval.draftTxId) : undefined;
            if (draft) persistTx({ ...draft, error: `${code}: approved, but execution failed or outcome is unknown; see ${txId}`, updatedAt: failedAt });
            persistTx({
              ...txFields(failedAt),
              mode: 'direct_tx',
              status: 'failed',
              nextVersion: 0,
              validation: {
                ok: false,
                issues: [{ code, path: toolName, message, severity: 'error' }],
              },
              error: message,
            });
          });
        } catch {
          // If ledger write fails, stay pending so reconciliation runs after lease expiry
        }
        return {
          ok: false,
          status: safeToRetry ? 'execution_error' : 'unknown_state_in_flight',
          txId,
          idempotencyKey,
          issues: [code],
          error: message,
        };
      }
    };

    const isDraftStaged = (draftTxId: string): boolean => {
      const draft = loadTx(draftTxId);
      return draft?.status === 'staged' && draft.domain === domain && draft.tenantId === tenantId;
    };

    /** Drafts are single-use and consumed atomically alongside claiming the effect */
    const consumeDraft = (approval: { draftTxId: string; approverId: string }): boolean =>
      runAtomic(() => {
        const draft = isDraftStaged(approval.draftTxId) ? loadTx(approval.draftTxId) : undefined;
        if (!draft) return false;
        const approvedAt = new Date().toISOString();
        persistTx({
          ...draft,
          status: 'committed',
          approval: { approvedBy: approval.approverId, approvedAt },
          updatedAt: approvedAt,
        });
        return true;
      });

    const supersedeDraft = (approval: { draftTxId: string }, executedTxId: string): void => {
      const draft = loadTx(approval.draftTxId);
      if (!draft) return;
      persistTx({
        ...draft,
        status: 'rejected',
        error: `E_EFFECT_ALREADY_CLAIMED: action with the same idempotencyKey was already executed by ${executedTxId}; draft not executed`,
        updatedAt: new Date().toISOString(),
      });
    };

    const draftNotFound = (txId: string): GuardToolResult<TResult> => ({
      ok: false,
      status: 'blocked',
      txId,
      issues: ['E_PENDING_DRAFT_NOT_FOUND'],
      error: `Pending draft "${txId}" not found (or already approved/rejected)`,
    });

    const replay = (record: OutboxEffectRecord, idempotencyKey: string): GuardToolResult<TResult> => {
      const receipt = record.payload as unknown as ToolFirewallReceipt<TInput, TResult> & {
        resultUnavailable?: true;
      };
      return {
        ok: true,
        status: 'replayed_idempotent',
        txId: record.txId,
        undoToken: record.effectId,
        idempotencyKey,
        result: structuredClone(receipt.result) as TResult,
        cached: true,
        ...(receipt.resultUnavailable ? { resultUnavailable: true as const } : {}),
      };
    };

    /** Handle an existing record for the same key: replay, wait on active lease, reconcile, or guide manual resolution */
    const settleExisting = async (
      record: OutboxEffectRecord,
      idempotencyKey: string,
    ): Promise<GuardToolResult<TResult>> => {
      const unknownState = (
        code: string,
        error: string,
        retryAfterMs?: number,
      ): GuardToolResult<TResult> => ({
        ok: false,
        status: 'unknown_state_in_flight',
        txId: record.txId,
        idempotencyKey,
        issues: [code],
        error,
        ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
      });
      const howToUnlock = `After verifying externally, call resolveEffect({ effect: "${record.txId}", outcome, reason }, credential) to record the actual outcome`;

      const contentUnknown = isContentUnknown(record);
      if (record.status === 'delivered' && contentUnknown) {
        return {
          ok: false,
          status: 'blocked',
          txId: record.txId,
          idempotencyKey,
          issues: ['E_EFFECT_CONTENT_UNKNOWN'],
          error:
            `E_EFFECT_CONTENT_UNKNOWN: idempotencyKey "${idempotencyKey}" was executed in a legacy version (${record.txId}) without stored input; ` +
            'cannot verify if it matches this request, so neither replaying nor re-executing. Verify externally or use a new key for a separate request',
        };
      }
      if (record.status === 'delivered') return replay(record, idempotencyKey);
      if (record.status !== 'pending' && record.status !== 'reconciling' && record.status !== 'compensating') {
        return {
          ok: false,
          status: 'blocked',
          txId: record.txId,
          idempotencyKey,
          issues: ['E_IDEMPOTENCY_KEY_TERMINAL_LOCKED'],
          error: `Action for idempotencyKey "${idempotencyKey}" is already terminal (${record.status}) and will not re-execute; use a new key to run again`,
        };
      }
      if (isLeaseAlive(record)) {
        return unknownState(
          'E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE',
          `Action for idempotencyKey "${idempotencyKey}" is currently in progress (${record.status}); check back later without retrying`,
          Math.max(0, (record.leaseExpiresAt ?? Date.parse(record.updatedAt) + LEGACY_IN_FLIGHT_GRACE_MS) - Date.now()),
        );
      }
      if (record.status === 'compensating') {
        return unknownState('E_COMPENSATION_UNKNOWN_STATE', `Previous compensation outcome is unknown; retry forbidden. ${howToUnlock}`);
      }
      // Cannot auto-reconcile without stored input; requires manual verification
      if (!toolOpts.reconcile || contentUnknown) {
        return unknownState(
          'E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE',
          `Previous execution outcome for idempotencyKey "${idempotencyKey}" is unknown; refusing retry to prevent duplicates. ${howToUnlock}`,
        );
      }

      const holder = randomUUID();
      const locked = changeEffect(record.effectId, { as: 'takeover', from: record.status }, () => ({
        status: 'reconciling',
        ...newLease(holder),
      }));
      if (!locked.ok) {
        if (locked.current?.status === 'delivered') return replay(locked.current, idempotencyKey);
        return unknownState('E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE', 'Another process is currently reconciling; check back later without retrying', leaseMs);
      }

      const receipt = record.payload as unknown as ToolFirewallReceipt<TInput, TResult>;
      const stopRenewing = keepLease(record.effectId, holder);
      const finish = (next: Partial<OutboxEffectRecord>): EffectChange =>
        changeEffect(record.effectId, { as: 'holder', holder }, () => ({ ...next, ...releasedLease }));
      try {
        const outcome = await withTimeout(
          Promise.resolve(toolOpts.reconcile(structuredClone(receipt))),
          toolOpts.reconcileTimeoutMs ?? DEFAULT_RECONCILE_TIMEOUT_MS,
        );
        stopRenewing();
        if (outcome.resolved) {
          const done = finish({
            status: 'delivered',
            lastError: undefined,
            payload: {
              ...receipt,
              ...toStorableResult(outcome.result),
              status: 'executed',
              updatedAt: new Date().toISOString(),
            },
          });
          const latest = done.ok ? done.record : done.current;
          if (latest?.status === 'delivered') return replay(latest, idempotencyKey);
          return unknownState('E_EFFECT_LEASE_LOST', `Status changed in another process during reconciliation; check again later. ${howToUnlock}`);
        }
        const reason = outcome.reason || 'reconciliation inconclusive';
        const notExecuted = outcome.confirmedNotExecuted === true;
        const released = finish({ status: notExecuted ? 'failed_retryable' : 'pending', lastError: reason });
        if (!released.ok && released.current?.status === 'delivered') {
          return replay(released.current, idempotencyKey);
        }
        if (notExecuted && released.ok) {
          return {
            ok: false,
            status: 'execution_error',
            txId: record.txId,
            idempotencyKey,
            issues: ['E_PREVIOUS_ATTEMPT_NOT_EXECUTED'],
            error: `Previous attempt confirmed not executed (${reason}); safe to retry with the same key`,
          };
        }
        return unknownState('E_IDEMPOTENCY_IN_FLIGHT_UNKNOWN_STATE', `Reconciliation could not confirm outcome (${reason}). ${howToUnlock}`);
      } catch (err) {
        stopRenewing();
        const message = errorText(err);
        try {
          finish({ status: 'pending', lastError: message });
        } catch {
          // If ledger write fails, another process can reconcile once lease expires
        }
        return unknownState('E_RECONCILE_FAILED_UNKNOWN_STATE', `Reconcile function failed (${message}); outcome remains unknown. ${howToUnlock}`);
      }
    };

    const handle = ((rawInput: unknown, meta: GuardToolCallMeta = {}) =>
      invoke(rawInput, meta)) as GuardedToolHandle<TInput, TResult>;
    Object.defineProperty(handle, 'name', { value: toolName, configurable: true });
    handle.approveAndExecute = async (txId: string, credential: unknown) => {
      const draft = loadTx(txId);
      const inScope = draft !== undefined && draft.domain === domain && draft.tenantId === tenantId;
      const sameTool = draft?.goal === `tool:${toolName}`;
      const staged = draft?.status === 'staged';
      // Out-of-scope drafts always return not-found before auth to avoid leaking cross-tenant data
      if (!draft || !inScope || !sameTool || !staged) return draftNotFound(txId);

      const saved = draft.afterState as
        | { rawInput?: unknown; idempotencyKey?: string; safeInput?: unknown }
        | undefined;
      if (saved?.rawInput === undefined) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_PENDING_DRAFT_INCOMPLETE'],
          error: `Draft "${txId}" was created by an older version without raw input; requester must resubmit`,
        };
      }
      if (draft.actorUserId === UNKNOWN_ACTOR) {
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: ['E_ACTOR_REQUIRED'],
          error: `E_ACTOR_REQUIRED: draft "${txId}" has no recorded requester so self-approval cannot be ruled out; resubmit with meta.actorId`,
        };
      }
      const identity = await authenticate(credential, {
        purpose: 'approve_draft',
        domain,
        tenantId,
        toolName,
        txId,
        requestedBy: draft.actorUserId,
        input: structuredClone(saved.safeInput),
      });
      const approverId = 'approverId' in identity ? identity.approverId : undefined;
      const gate = check_effect_approval_gate({
        same_tenant_and_domain: inScope,
        same_tool: sameTool,
        draft_is_staged: staged,
        approver_authenticated: approverId !== undefined,
        approver_is_requester:
          approverId !== undefined && normalizeIdentity(approverId) === normalizeIdentity(draft.actorUserId),
      });
      if (!gate.ok || approverId === undefined) {
        const errors = gate.ok ? ['E_APPROVER_NOT_AUTHENTICATED'] : gate.errors;
        return {
          ok: false,
          status: 'blocked',
          txId,
          issues: 'error' in identity ? [identity.error.split(':')[0]] : errors,
          error: 'error' in identity ? identity.error : `${errors.join('; ')}: requester cannot approve their own action`,
        };
      }
      return invoke(
        structuredClone(saved.rawInput),
        {
          actorId: draft.actorUserId,
          ...(keySource === 'caller' ? { idempotencyKey: saved.idempotencyKey } : {}),
        },
        { draftTxId: txId, approverId, approvedInput: saved.safeInput, approvedKey: saved.idempotencyKey },
      );
    };

    return handle;
  };

  const findEffect = (idOrTxId: string): OutboxEffectRecord | undefined =>
    loadOutboxById(idOrTxId) ??
    store.loadOutboxEffects(domain, { tenantId, txId: idOrTxId }).find((e) => !e.isCompensation);

  return {
    domain,
    store,
    guardTool: guardToolImpl,
    async undo(undoToken: string, reason = 'manual_undo') {
      const target = loadOutboxById(undoToken);
      if (!target) {
        return { ok: false, error: `No execution record found for undoToken "${undoToken}"` };
      }
      const compensator = compensators.get(target.effectName);
      if (!compensator) {
        return { ok: false, error: `Tool "${target.effectName}" has no registered compensate handler` };
      }
      const howToUnlock = `After verifying externally, unlock via resolveEffect({ effect: "${undoToken}", outcome: "compensated" | "not_compensated", reason }, credential)`;
      if (target.status === 'compensated') {
        return { ok: false, error: `undoToken "${undoToken}" has already been compensated` };
      }
      if (target.status === 'compensating') {
        return {
          ok: false,
          error: isLeaseAlive(target)
            ? `E_EFFECT_IN_FLIGHT: undoToken "${undoToken}" is currently compensating`
            : `E_COMPENSATION_UNKNOWN_STATE: previous compensation outcome is unknown; refusing retry to prevent double refund. ${howToUnlock}`,
        };
      }
      if (target.status !== 'delivered') {
        return { ok: false, error: `Execution record status is "${target.status}" and cannot be compensated` };
      }
      if (isContentUnknown(target)) {
        return {
          ok: false,
          error: `E_EFFECT_CONTENT_UNKNOWN: legacy record "${undoToken}" has no stored input and cannot be auto-compensated; handle directly in the external system`,
        };
      }

      // Acquire lock (delivered -> compensating) before invoking external compensator to prevent concurrent double refunds
      const holder = randomUUID();
      const locked = changeEffect(undoToken, { as: 'takeover', from: 'delivered' }, (cur) => ({
        status: 'compensating',
        compensationAttempts: (cur.compensationAttempts ?? 0) + 1,
        lastError: undefined,
        ...newLease(holder),
      }));
      if (!locked.ok) {
        return { ok: false, error: `undoToken "${undoToken}" was already claimed by a concurrent compensation request` };
      }
      const attempts = locked.record.compensationAttempts ?? 0;
      const receipt = target.payload as unknown as ToolFirewallReceipt;
      const stopRenewing = keepLease(undoToken, holder);
      try {
        await compensator(structuredClone(receipt));
      } catch (err) {
        stopRenewing();
        const message = errorText(err);
        try {
          changeEffect(undoToken, { as: 'holder', holder }, () => ({
            status: 'compensating',
            lastError: `COMPENSATION_UNKNOWN_STATE: ${message}`,
            ...releasedLease,
          }));
        } catch {
          // If ledger write fails, lease will expire while remaining in compensating state
        }
        return {
          ok: false,
          error: `E_COMPENSATION_UNKNOWN_STATE: compensation threw (${message}); outcome is unknown. ${howToUnlock}`,
        };
      }
      stopRenewing();

      try {
        const done = runAtomic(() => {
          const now = new Date().toISOString();
          const change = changeEffect(undoToken, { as: 'compensator_done', attempts }, () => ({
            status: 'compensated',
            lastError: undefined,
            payload: { ...receipt, status: 'compensated', updatedAt: now },
            ...releasedLease,
          }));
          if (change.ok) recordCompensation(change.record, reason, now);
          return change;
        });
        const alreadyRecorded =
          !done.ok &&
          done.current?.status === 'compensated' &&
          done.current.compensationAttempts === attempts;
        if (done.ok || alreadyRecorded) return { ok: true, txId: target.txId };
        return {
          ok: false,
          error: `E_EFFECT_STATE_CHANGED: compensation succeeded but another compensation started concurrently (current status "${done.current?.status ?? 'missing'}"); verify manually for double refund`,
        };
      } catch (err) {
        return {
          ok: false,
          error: `E_EFFECT_NOT_RECORDED: compensation succeeded but ledger write failed (${errorText(err)}); do not retry. ${howToUnlock}`,
        };
      }
    },
    listTransactions() {
      return store.loadTransactions(domain).filter((tx) => tx.tenantId === tenantId);
    },
    listUnresolvedEffects() {
      return (['pending', 'reconciling', 'compensating'] as const)
        .flatMap((status) => store.loadOutboxEffects(domain, { tenantId, status }))
        .filter((e) => !e.isCompensation)
        .map((e) => ({
          txId: e.txId,
          undoToken: e.effectId,
          toolName: e.effectName,
          idempotencyKey: String((e.payload as { idempotencyKey?: unknown }).idempotencyKey ?? e.idempotencyKey),
          status: e.status,
          inProgress: isLeaseAlive(e),
          ...(e.leaseExpiresAt ? { leaseExpiresAt: new Date(e.leaseExpiresAt).toISOString() } : {}),
          ...(e.lastError ? { lastError: e.lastError } : {}),
          input: (e.payload as { input?: unknown }).input,
          updatedAt: e.updatedAt,
        }));
    },
    async resolveEffect(request: ResolveEffectRequest, credential: unknown) {
      const target = findEffect(request.effect);
      if (!target) {
        return { ok: false, error: `E_EFFECT_NOT_FOUND: no side-effect record found for "${request.effect}"` };
      }
      const reason = typeof request.reason === 'string' ? request.reason.trim() : '';
      const identity = await authenticate(credential, {
        purpose: 'resolve_effect',
        domain,
        tenantId,
        toolName: target.effectName,
        txId: target.txId,
        requestedBy: loadTx(target.txId)?.actorUserId ?? UNKNOWN_ACTOR,
        input: (target.payload as { input?: unknown }).input,
      });
      if ('error' in identity) return { ok: false, error: identity.error };

      return runAtomic((): { ok: true; txId: string; status: string } | { ok: false; error: string } => {
        const current = loadOutboxById(target.effectId);
        if (!current) return { ok: false, error: 'E_EFFECT_NOT_FOUND' };
        const now = new Date().toISOString();
        const resolutions: OutboxManualResolution[] = [
          ...(current.resolutions ?? []),
          { outcome: request.outcome, resolvedBy: identity.approverId, reason, resolvedAt: now },
        ];

        if (
          request.outcome === 'assign_key' ||
          request.outcome === 'separate_request' ||
          request.outcome === 'retire_legacy'
        ) {
          return answerLegacy(current, request.outcome, String(request.idempotencyKey ?? '').trim(), resolutions);
        }

        if (!isEffectStatus(current.status)) {
          return { ok: false, error: `E_EFFECT_NOT_UNRESOLVED: status is "${current.status}"` };
        }
        const gate = check_effect_resolution_gate({
          status: current.status,
          outcome: request.outcome,
          lease_alive: isLeaseAlive(current),
          resolver_authenticated: true,
          reason_present: reason.length > 0,
        });
        if (!gate.ok) {
          return {
            ok: false,
            error:
              `${gate.errors.join('; ')}: record ${current.txId} is currently "${current.status}" and cannot be resolved as "${request.outcome}"` +
              (gate.errors.includes('E_EFFECT_IN_FLIGHT')
                ? '. A process is still executing; stop it if stuck and wait for the lease to expire before resolving'
                : ''),
          };
        }
        const nextStatus = (
          {
            executed: 'delivered',
            not_executed: 'failed_retryable',
            compensated: 'compensated',
            not_compensated: 'delivered',
          } as const
        )[request.outcome];
        const change = changeEffect(current.effectId, { as: 'takeover', from: current.status }, (cur) => ({
          status: nextStatus,
          resolutions,
          ...(request.outcome === 'not_executed' ? {} : { lastError: undefined }),
          payload: {
            ...cur.payload,
            ...(request.outcome === 'executed'
              ? { ...toStorableResult(request.result), status: 'executed' }
              : request.outcome === 'compensated'
                ? { status: 'compensated' }
                : {}),
            updatedAt: now,
          },
          ...releasedLease,
        }));
        if (!change.ok) return { ok: false, error: change.errors.join('; ') };
        if (request.outcome === 'compensated') recordCompensation(change.record, reason, now);
        return { ok: true, txId: change.record.txId, status: change.record.status };
      });
    },
    close() {
      if (ownsStore) {
        store.close();
      }
    },
  };

  /** Record human disambiguation between a new request and a keyless legacy record; must be called inside a transaction */
  function answerLegacy(
    old: OutboxEffectRecord,
    answer: 'assign_key' | 'separate_request' | 'retire_legacy',
    key: string,
    resolutions: OutboxManualResolution[],
  ): { ok: true; txId: string; status: string } | { ok: false; error: string } {
    const resolution: OutboxManualResolution = {
      ...resolutions.at(-1)!,
      ...(answer === 'retire_legacy' ? {} : { idempotencyKey: key }),
    };
    const withAnswer = (row: OutboxEffectRecord) => ({ resolutions: [...(row.resolutions ?? []), resolution] });
    const storageKey = `${old.effectName}::${key}`;
    const gate = check_legacy_answer_gate({
      answer,
      is_keyless_legacy: isUnkeyedLegacy(old),
      resolver_authenticated: true,
      reason_present: resolution.reason.length > 0,
      request_key_present: key.length > 0,
      request_key_in_use: key.length > 0 && loadOutboxByKey(storageKey) !== undefined,
    });
    if (!gate.ok) {
      return { ok: false, error: `${gate.errors.join('; ')}: legacy record ${old.txId}, "${answer}", key "${key}"` };
    }
    if (answer === 'assign_key') {
      if (!rekeyEffect(old, key, undefined, withAnswer(old))) {
        return { ok: false, error: `E_IDEMPOTENCY_KEY_REUSED: key "${key}" is already in use by another record` };
      }
    } else if (answer === 'retire_legacy') {
      for (const row of loadUnkeyedLegacy(old.effectName)) detachLegacy(row, withAnswer(row));
    } else {
      // Mark only this specific key as confirmed not executed; the legacy record stays active to catch actual retries
      const at = resolution.resolvedAt;
      const txId = `fw-${Date.now()}-${randomBytes(4).toString('hex')}`;
      const effectId = `undo-${sha256Hex(`${txId}:${storageKey}`).slice(0, 16)}`;
      store.saveOutboxEffect({
        effectId,
        idempotencyKey: storageKey,
        txId,
        domain,
        tenantId,
        version: 1,
        effectName: old.effectName,
        isCompensation: false,
        status: 'failed_retryable',
        attempts: 0,
        maxAttempts: 1,
        payload: {
          txId,
          undoToken: effectId,
          toolName: old.effectName,
          idempotencyKey: key,
          input: {},
          status: 'failed',
          createdAt: at,
          updatedAt: at,
        },
        createdAt: at,
        updatedAt: at,
        resolutions: [{ ...resolution, comparedWithTxId: old.txId }],
      });
    }
    return { ok: true, txId: old.txId, status: old.status };
  }

  function recordCompensation(target: OutboxEffectRecord, reason: string, at: string): void {
    store.saveOutboxEffect({
      effectId: `comp-${target.effectId}`,
      idempotencyKey: `comp:${target.idempotencyKey}`,
      txId: target.txId,
      domain,
      tenantId,
      version: target.version,
      effectName: target.effectName,
      isCompensation: true,
      status: 'delivered',
      attempts: 1,
      maxAttempts: 1,
      payload: { reason, compensatedEffectId: target.effectId },
      createdAt: at,
      updatedAt: at,
    });
  }
}

/**
 * 5-line convenience wrapper for guarding a single tool (ideal for quick prototypes or single endpoints).
 */
export function guardTool<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
>(
  options: GuardToolOptions<TInput, TResult> & {
    dbPath?: string;
    workspaceRoot?: string;
    authenticateApprover?: CreateToolFirewallOptions['authenticateApprover'];
  },
): GuardedToolHandle<TInput, TResult> & {
  close(): void;
  undo: ToolFirewall['undo'];
  resolveEffect: ToolFirewall['resolveEffect'];
} {
  const fw = createToolFirewall({
    domain: `tool:${options.name}`,
    dbPath: options.dbPath,
    workspaceRoot: options.workspaceRoot,
    authenticateApprover: options.authenticateApprover,
  });
  const fn = fw.guardTool(options) as GuardedToolHandle<TInput, TResult> & {
    close(): void;
    undo: ToolFirewall['undo'];
    resolveEffect: ToolFirewall['resolveEffect'];
  };
  fn.close = () => fw.close();
  fn.resolveEffect = (request, credential) => fw.resolveEffect(request, credential);
  fn.undo = (undoToken, reason) => fw.undo(undoToken, reason);
  return fn;
}
