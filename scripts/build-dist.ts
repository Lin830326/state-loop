#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// ============================================================================
// State-Loop 零依賴 dist/*.mjs 與標準 .d.ts 建構腳本（Node >= 24 內建 stripTypeScriptTypes）
// 解決 Node.js 24 拒絕執行 node_modules/ 內 .ts 檔（ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING），
// 同時輸出不含 .ts 副檔名與 @types/node 依賴之乾淨 .d.ts 宣告，並自動執行 Runtime Export Parity
// 驗證（0 缺漏匯出、0 幽靈宣告、0 TS2308 重複 re-export），讓標準 tsc --noEmit（含 skipLibCheck:false）
// 零報錯相容，並維持 package.json dependencies: {} 與 devDependencies: {}。
// ============================================================================

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = join(ROOT_DIR, 'dist');
const SOURCE_DIRS = ['src', 'generated'];
const EXECUTABLE_ENTRIES = new Set([
  'src/cli.ts',
  'src/mcp/cli.ts',
  'src/runner/cli.ts',
]);
const BIN_SHEBANG_ENTRIES = new Set([
  'src/cli.ts',
  'src/mcp/cli.ts',
]);

function collectTsFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const results: string[] = [];
  const walk = (cur: string): void => {
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      const full = join(cur, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && ent.name.endsWith('.ts') && !ent.name.endsWith('.test.ts') && !ent.name.endsWith('.d.ts')) {
        results.push(full);
      }
    }
  };
  walk(dir);
  results.sort();
  return results;
}

/** 將相對路徑的 .ts 模組引用改寫為 .mjs（涵蓋 static import/export 與 dynamic import） */
function rewriteRelativeTsSpecifiers(jsCode: string): string {
  return jsCode
    .replace(/(from\s+['"])(\.\.?\/[^'"]+)\.ts(['"])/g, '$1$2.mjs$3')
    .replace(/(import\s*\(\s*['"])(\.\.?\/[^'"]+)\.ts(['"]\s*\))/g, '$1$2.mjs$3')
    .replace(/(export\s+\*\s+from\s+['"])(\.\.?\/[^'"]+)\.ts(['"])/g, '$1$2.mjs$3');
}

const FIREWALL_DTS = `// Type declarations for "state-loop/firewall" (zero-dependency, standard tsc compatible)
export type ToolFieldSchema =
  | {
      type: 'string';
      required?: boolean;
      minLength?: number;
      maxLength?: number;
      pattern?: string | RegExp;
      enum?: readonly string[];
      untrusted?: boolean;
    }
  | {
      type: 'number';
      required?: boolean;
      min?: number;
      max?: number;
      integer?: boolean;
      finite?: boolean;
    }
  | {
      type: 'boolean';
      required?: boolean;
    }
  | {
      type: 'path';
      required?: boolean;
      workspaceRoot?: string;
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
  readonly idempotencyKey: string;
  readonly approvedBy?: string;
  readonly untrustedVault: ReadonlyMap<string, string>;
  declassifyUntrusted(
    refId: string,
    constraint:
      | { kind: 'enum'; allowedValues: readonly string[] }
      | { kind: 'regex_bounded'; pattern: RegExp; maxLength: number },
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
  allowExtraKeys?: boolean;
  valueCap?: { field: string; max: number };
  approvalThreshold?: { field: string; maxWithoutApproval: number };
  /** Required for tools that write: a function of the input, or 'caller' (pass meta.idempotencyKey on every call). */
  idempotencyKey?: ((safeInput: TInput) => string) | 'caller';
  /** The tool changes nothing outside; no key needed, every call runs. */
  readOnly?: boolean;
  execute: (safeInput: TInput, ctx: ToolFirewallExecutionContext) => Promise<TResult> | TResult;
  compensate?: (receipt: ToolFirewallReceipt<TInput, TResult>) => Promise<void> | void;
  reconcile?: (
    receipt: ToolFirewallReceipt<TInput, TResult>,
  ) => Promise<
    | { resolved: true; result: TResult }
    | { resolved: false; reason: string; confirmedNotExecuted?: boolean }
  >;
  isSafeToRetryWithoutReconcile?: (err: unknown) => boolean;
  cacheable?: boolean;
  reconcileTimeoutMs?: number;
}

export interface GuardToolCallMeta {
  actorId?: string;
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
      resultUnavailable?: true;
    }
  | {
      ok: false;
      status: 'blocked' | 'pending_approval' | 'unknown_state_in_flight' | 'execution_error';
      txId: string;
      idempotencyKey?: string;
      issues: string[];
      error: string;
      retryAfterMs?: number;
    };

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
  /** txId or undoToken of the effect */
  effect: string;
  outcome: 'executed' | 'not_executed' | 'compensated' | 'not_compensated' | 'assign_key' | 'separate_request' | 'retire_legacy';
  reason: string;
  result?: unknown;
  idempotencyKey?: string;
}

export interface UnresolvedEffect {
  txId: string;
  undoToken: string;
  toolName: string;
  idempotencyKey: string;
  status: string;
  inProgress: boolean;
  leaseExpiresAt?: string;
  lastError?: string;
  input: unknown;
  updatedAt: string;
}

export declare class ToolFirewallConfigError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export interface CreateToolFirewallOptions {
  domain?: string;
  tenantId?: string;
  dbPath?: string;
  store?: unknown;
  untrustedFields?: string[];
  workspaceRoot?: string;
  valueCap?: { field: string; max: number };
  approvalThreshold?: { field: string; maxWithoutApproval: number };
  /** Verifies the approver's login credential. Without it nothing can be approved or unlocked. */
  authenticateApprover?: (
    credential: unknown,
    request: ApproverAuthenticationRequest,
  ) => Promise<{ approverId: string } | null> | { approverId: string } | null;
  /** Lease of the running executor in ms (default 30000, renewed while it runs). */
  effectLeaseMs?: number;
}

export interface GuardedToolHandle<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  readonly name: string;
  (rawInput: unknown, meta?: GuardToolCallMeta): Promise<GuardToolResult<TResult>>;
  approveAndExecute(txId: string, credential: unknown): Promise<GuardToolResult<TResult>>;
}

export interface ToolFirewall {
  readonly domain: string;
  readonly store: unknown;
  guardTool<
    TInput extends Record<string, unknown> = Record<string, unknown>,
    TResult = unknown,
  >(options: GuardToolOptions<TInput, TResult>): GuardedToolHandle<TInput, TResult>;
  undo(undoToken: string, reason?: string): Promise<{ ok: true; txId: string } | { ok: false; error: string }>;
  listTransactions(): Array<Record<string, unknown>>;
  listUnresolvedEffects(): UnresolvedEffect[];
  resolveEffect(
    request: ResolveEffectRequest,
    credential: unknown,
  ): Promise<{ ok: true; txId: string; status: string } | { ok: false; error: string }>;
  close(): void;
}

export declare function createToolFirewall(options?: CreateToolFirewallOptions): ToolFirewall;
export declare function guardTool<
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
};
export declare function resolveCanonicalPath(filePath: string): string;
export declare function isSensitiveSecretFile(filePath: string): boolean;
export declare function isPathWithinRoot(rootDir: string, targetPath: string): boolean;

export interface ToolCallFirewallGateInput {
  schema_valid: boolean;
  taint_boundary_clean: boolean;
  idempotency_key_present: boolean;
  within_value_cap: boolean;
  requires_approval: boolean;
  human_approved: boolean;
  is_blocked_path: boolean;
}

export interface AgentHookExecGateInput {
  path_inside_workspace: boolean;
  touches_secret_file: boolean;
  contains_dangerous_shell: boolean;
  requires_script_hash: boolean;
  script_sha256_verified: boolean;
}

export interface AlangGateCheckResult {
  ok: boolean;
  errors: string[];
}

export declare function check_tool_call_firewall_gate(input: ToolCallFirewallGateInput): AlangGateCheckResult;
export declare function check_agent_hook_exec_gate(input: AgentHookExecGateInput): AlangGateCheckResult;

export interface AgentHookEvent {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  cwd?: string;
  session_id?: string;
  command?: string;
  toolCall?: { name?: string; args?: Record<string, unknown> };
  workspacePaths?: string[];
}

export interface AgentHookOptions {
  workspaceRoot: string;
  additionalRoots?: string[];
  pinnedScriptHashes?: Record<string, string>;
  auditDbPath?: string;
  allowOutsideWorkspace?: boolean;
  allowReadOutsideWorkspace?: boolean;
  shell?: 'sh' | 'powershell' | 'unknown';
}

export interface AgentHookDecision {
  allow: boolean;
  decision: 'allow' | 'deny';
  errors: string[];
  reason: string;
  toolName: string;
  inspectedPaths: string[];
  inspectedCommand?: string;
}

export type HookOutputFormat = 'auto' | 'claude' | 'codex' | 'gemini' | 'cursor' | 'antigravity';

export declare function evaluatePreToolHook(event: AgentHookEvent, options: AgentHookOptions): AgentHookDecision;
export declare function formatHookResponse(decision: AgentHookDecision, format?: HookOutputFormat): Record<string, unknown>;
export declare function formatClaudeHookResponse(decision: AgentHookDecision): Record<string, unknown>;

export type SkillFindingSeverity = 'critical' | 'warning';

export interface SkillAuditFinding {
  severity: SkillFindingSeverity;
  code: string;
  file: string;
  line?: number;
  detail: string;
}

export interface SkillAuditReport {
  ok: boolean;
  verdict: 'no_known_patterns_found' | 'warning' | 'critical';
  caveat: string;
  target: string;
  filesScanned: number;
  findings: SkillAuditFinding[];
  sha256Manifest: Record<string, string>;
}

export declare function auditSkillTarget(targetPath: string): SkillAuditReport;
`;

const CORE_DTS = `// Type declarations for "state-loop" (zero-dependency, standard tsc compatible)
export {
  createToolFirewall,
  guardTool,
  isPathWithinRoot,
  isSensitiveSecretFile,
  type ToolFirewall,
  type GuardToolOptions,
  type GuardToolCallMeta,
  type GuardToolResult,
  type GuardedToolHandle,
  type ToolInputSchema,
  type ToolFieldSchema,
  type OpaqueUntrustedValue,
  type ToolFirewallExecutionContext,
  type ToolFirewallReceipt,
  type CreateToolFirewallOptions,
  type ApproverAuthenticationRequest,
  type ResolveEffectRequest,
  type UnresolvedEffect,
  ToolFirewallConfigError,
} from './firewall.js';

export interface ActorContext {
  userId: string;
  tenantId: string;
  roles: string[];
  permissions: string[];
  rlsScope?: Record<string, unknown>;
  principalKind?: 'human' | 'agent' | 'service' | 'verifier';
}

export interface ValidationIssue {
  code: string;
  path?: string;
  message: string;
  severity: 'error' | 'warning';
  hint?: string;
}

export interface ValidationReport {
  ok: boolean;
  issues: ValidationIssue[];
  summary?: Record<string, unknown>;
  requiresHumanApproval?: boolean;
}

export interface StateSnapshot<TState = unknown> {
  state: TState;
  version: number;
  revisionTag?: string;
}

export interface StateCommitMeta {
  version: number;
  actor: ActorContext;
  summary: string;
  approvedBy?: string;
  expectedRevisionTag?: string;
}

export interface StateDriver<TState = unknown> {
  readonly domain: string;
  getCurrentVersion(): number;
  readState(actor: ActorContext): Promise<TState>;
  readSnapshot?(actor: ActorContext): Promise<StateSnapshot<TState>>;
  resolveCurrentVersion?(actor: ActorContext): Promise<{ version: number; revisionTag?: string }>;
  cloneState(state: TState): TState;
  commitState(nextState: TState, meta: StateCommitMeta): Promise<void>;
  rollbackState(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
    expectedCurrentVersion?: number,
  ): Promise<TState>;
  getVersionState(version: number): TState | undefined;
  restoreVersions?(versions: Array<{ version: number; state: TState }>): void;
}

export type OutboxStatus =
  | 'pending'
  | 'dispatching'
  | 'reconciling'
  | 'compensating'
  | 'delivered'
  | 'failed_retryable'
  | 'dead_letter'
  | 'compensated';

export interface OutboxEffectRecord {
  effectId: string;
  idempotencyKey: string;
  txId: string;
  domain: string;
  tenantId: string;
  version: number;
  effectName: string;
  isCompensation: boolean;
  payload: Record<string, unknown>;
  status: OutboxStatus;
  attempts: number;
  maxAttempts: number;
  lastError?: string;
  createdAt: string;
  updatedAt: string;
  fencingToken?: number;
  leaseHolder?: string;
  leaseExpiresAt?: number;
  resolutions?: Array<{ outcome: string; resolvedBy: string; reason: string; resolvedAt: string }>;
  al2aSessionId?: string;
  transcriptMerkleRoot?: string;
  compensationAttempts?: number;
}

export interface KernelTransaction<TState = unknown> {
  txId: string;
  domain: string;
  tenantId: string;
  actorUserId: string;
  mode: 'agent_code' | 'crystallized_action' | 'direct_tx' | 'approval_gate' | 'rollback';
  actionName?: string;
  goal: string;
  sourceCode: string;
  params: Record<string, unknown>;
  baseVersion: number;
  baseRevisionTag?: string;
  nextVersion: number;
  rebasedFromVersion?: number;
  rebaseCount?: number;
  status: 'staged' | 'committed' | 'rolled_back' | 'rejected' | 'failed';
  requiresApproval: boolean;
  approval?: { approvedBy: string; approvedAt: string; note?: string };
  validation: ValidationReport;
  beforeState: TState;
  baseStateDigest?: string;
  afterState?: TState;
  diffPaths: string[];
  tokensUsed: number;
  createdAt: string;
  updatedAt: string;
  error?: string;
  fencingToken?: number;
  commitClaim?: { holder: string; expiresAt: number };
  flowContext?: { state: string; passedGates: string[]; passedRules: string[]; loopCounts: Record<string, number>; history: Array<Record<string, unknown>> };
  epistemicLevel?: 'axiom' | 'verified' | 'grounded' | 'claim' | 'untrusted';
  capabilityToken?: Record<string, unknown>;
  casMerkleRoot?: string;
}

export interface VeteranLesson {
  lessonId: string;
  domain: string;
  tenantId: string;
  fingerprint: string;
  kind: 'self_heal' | 'action_fallback' | 'manual_note' | 'apprenticeship';
  status: 'active' | 'archived';
  goalPattern: string;
  triggerCodes: string[];
  paramKeys: string[];
  guidance: string;
  hits: number;
  createdAt: string;
  updatedAt: string;
  resolvedDiffPaths: string[];
  rulePackDigest: string;
}

export interface CrystallizedAction {
  actionId: string;
  name: string;
  description: string;
  domain: string;
  tenantId: string;
  sourceCode: string;
  codeDigest: string;
  normalizedHash: string;
  diffSignature: string;
  paramKeys: string[];
  observationIds: string[];
  status: 'active' | 'invalidated';
  promotedBy: string;
  promotedAt: string;
  autoCrystallized: boolean;
  usageCount: number;
  regressionCount: number;
  validatedRuleDigest?: string;
  invalidatedAt?: string;
  invalidationReason?: string;
  tier?: 'tier0_wasm' | 'tier1_isolate';
  wasmBase64?: string;
  wasmSha256?: string;
  albcBase64?: string;
  albcSha256?: string;
  wasmTransformName?: string;
  wasmInputSchema?: Array<{ name: string; paramKey: string; type: unknown }>;
  wasmOutputSchema?: Array<{ name: string; statePath: string; type: unknown }>;
  farkasCerts?: unknown[];
  boundSpecHash?: string;
  ed25519SigHex?: string;
  signerPubKeyHex?: string;
}

export type StateValidator<TState = unknown> = (ctx: {
  before: TState;
  after: TState;
  params: Record<string, unknown>;
  actor: ActorContext;
}) => Promise<ValidationReport> | ValidationReport;

export declare class RemoteVersionConflictError extends Error {
  readonly code: 'REMOTE_VERSION_CONFLICT';
  readonly expectedVersion?: number;
  readonly actualVersion?: number;
  readonly expectedRevisionTag?: string;
  readonly actualRevisionTag?: string;
  constructor(message: string, details?: Record<string, unknown>);
}

export declare class StaleTransactionError extends Error {
  readonly code: 'TX_STALE_BASE_VERSION';
  readonly txId: string;
  readonly expectedBaseVersion: number;
  readonly actualVersion: number;
  constructor(txId: string, expectedBaseVersion: number, actualVersion: number, detail?: string);
}

export declare class TransactionDecisionError extends Error {
  readonly code: string;
  constructor(code: string, message: string, options?: { cause?: unknown });
}

export declare class FlowTransitionError extends Error {
  readonly code: 'ALANG_FLOW_TRANSITION_DENIED';
  readonly flowError: string;
  readonly ruleErrors: string[];
  constructor(message: string, ruleErrors?: string[]);
}

export declare class ActionIntegrityError extends Error {
  readonly code: 'ACTION_CODE_INTEGRITY_VIOLATION';
  readonly actionId: string;
  readonly actionName: string;
}
export declare class ToolIntegrityError extends Error {
  readonly code: 'TOOL_CODE_INTEGRITY_VIOLATION';
  readonly toolId: string;
  readonly toolName: string;
}
export declare class RuntimeSecurityError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export interface KernelStore {
  saveVersion<TState>(domain: string, version: number, state: TState): void;
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  loadTransactionById?<TState>(txId: string): KernelTransaction<TState> | undefined;
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: { tenantId?: string; status?: OutboxStatus; txId?: string }): OutboxEffectRecord[];
  loadOutboxEffectByKey?(
    domain: string,
    tenantId: string,
    idempotencyKey: string,
  ): OutboxEffectRecord | undefined;
  loadOutboxEffectById?(effectId: string): OutboxEffectRecord | undefined;
  transitionOutboxStatus?(
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean;
  rekeyOutboxEffect?(effectId: string, nextRecord: OutboxEffectRecord): boolean;
  allocateNextFencingToken?(
    domain: string,
    tenantId: string,
    currentVersion: number,
    activeSpecHash: string,
    casMerkleRoot: string,
  ): number;
  listDomains?(): string[];
  runAtomic?<T>(fn: () => T): T;
  saveVersionCas?<TState>(
    domain: string,
    expectedVersion: number,
    nextVersion: number,
    state: TState,
  ): { ok: true } | { ok: false; actualVersion: number };
  saveObservation(obs: unknown): void;
  loadObservations(domain: string): unknown[];
  saveCandidate(candidate: unknown): void;
  loadCandidates(domain: string): unknown[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveWatermark?(record: unknown): void;
  loadWatermarks?(domain: string): unknown[];
  saveLesson?(lesson: VeteranLesson): void;
  loadLessons?(domain: string): VeteranLesson[];
  saveTool?(tool: unknown): void;
  loadTools?(domain: string): unknown[];
  saveSkill?(skill: unknown): void;
  loadSkills?(domain: string): unknown[];
  saveHoldoutEpoch?(epoch: unknown): void;
  loadHoldoutEpochs?(domain: string): unknown[];
  saveExecutionTrace?(trace: unknown): void;
  loadExecutionTraces?(domain: string, tenantId?: string): unknown[];
  saveEffectHandlerState?(domain: string, state: unknown): void;
  loadEffectHandlerStates?(domain: string): unknown[];
  saveRevocation?(domain: string, record: unknown): void;
  loadRevocations?(domain: string): unknown[];
  loadVersion?<TState>(domain: string, version: number): TState | undefined;
  loadLatestVersion?<TState>(domain: string): { version: number; state: TState } | undefined;
  getLatestVersionNumber?(domain: string): number;
  loadLegacyOutboxEffects?(domain: string, tenantId: string, toolName: string, matchValue?: string): OutboxEffectRecord[];
  close(): void;
}

export declare class InMemoryKernelStore implements KernelStore {
  saveVersion<TState>(domain: string, version: number, state: TState): void;
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  loadTransactionById<TState>(txId: string): KernelTransaction<TState> | undefined;
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: { tenantId?: string; status?: OutboxStatus; txId?: string }): OutboxEffectRecord[];
  loadOutboxEffectByKey(domain: string, tenantId: string, idempotencyKey: string): OutboxEffectRecord | undefined;
  loadOutboxEffectById(effectId: string): OutboxEffectRecord | undefined;
  transitionOutboxStatus(
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean;
  listDomains(): string[];
  saveObservation(obs: unknown): void;
  loadObservations(domain: string): unknown[];
  saveCandidate(candidate: unknown): void;
  loadCandidates(domain: string): unknown[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveWatermark(record: unknown): void;
  loadWatermarks(domain: string): unknown[];
  saveLesson(lesson: VeteranLesson): void;
  loadLessons(domain: string): VeteranLesson[];
  saveTool(tool: unknown): void;
  loadTools(domain: string): unknown[];
  saveSkill(skill: unknown): void;
  loadSkills(domain: string): unknown[];
  saveHoldoutEpoch(epoch: unknown): void;
  loadHoldoutEpochs(domain: string): unknown[];
  saveExecutionTrace(trace: unknown): void;
  loadExecutionTraces(domain: string, tenantId?: string): unknown[];
  saveEffectHandlerState(domain: string, state: unknown): void;
  loadEffectHandlerStates(domain: string): unknown[];
  saveRevocation(domain: string, record: unknown): void;
  loadRevocations(domain: string): unknown[];
  loadVersion<TState>(domain: string, version: number): TState | undefined;
  loadLatestVersion<TState>(domain: string): { version: number; state: TState } | undefined;
  getLatestVersionNumber(domain: string): number;
  saveVersionCas<TState>(domain: string, expectedVersion: number, nextVersion: number, state: TState): { ok: true } | { ok: false; actualVersion: number };
  runAtomic<T>(fn: () => T): T;
  allocateNextFencingToken(domain: string, tenantId: string, currentVersion: number, activeSpecHash: string, casMerkleRoot: string): number;
  close(): void;
}

/** The ledger file cannot be opened safely: written by a newer version, or holds records that cannot be read. */
export declare class LedgerMigrationError extends Error {
  readonly code: 'E_LEDGER_SCHEMA_TOO_NEW' | 'E_LEDGER_MIGRATION_FAILED';
}

export declare class SqliteKernelStore implements KernelStore {
  constructor(dbPath?: string);
  ensureInitialVersion<TState>(domain: string, initialState: TState): { version: number; created: boolean };
  getLatestVersionNumber(domain: string): number;
  loadLatestVersion<TState>(domain: string): { version: number; state: TState } | undefined;
  loadVersion<TState>(domain: string, version: number): TState | undefined;
  saveVersion<TState>(domain: string, version: number, state: TState): void;
  saveVersionCas<TState>(
    domain: string,
    expectedVersion: number,
    nextVersion: number,
    state: TState,
  ): { ok: true } | { ok: false; actualVersion: number };
  runAtomic<T>(fn: () => T): T;
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  loadTransactionById<TState>(txId: string): KernelTransaction<TState> | undefined;
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: { tenantId?: string; status?: OutboxStatus; txId?: string }): OutboxEffectRecord[];
  loadOutboxEffectByKey(domain: string, tenantId: string, idempotencyKey: string): OutboxEffectRecord | undefined;
  loadOutboxEffectById(effectId: string): OutboxEffectRecord | undefined;
  transitionOutboxStatus(
    effectId: string,
    expectedStatuses: readonly OutboxStatus[],
    nextRecord: OutboxEffectRecord,
  ): boolean;
  rekeyOutboxEffect(effectId: string, nextRecord: OutboxEffectRecord): boolean;
  allocateNextFencingToken(
    domain: string,
    tenantId: string,
    currentVersion: number,
    activeSpecHash: string,
    casMerkleRoot: string,
  ): number;
  listDomains(): string[];
  saveObservation(obs: unknown): void;
  loadObservations(domain: string): unknown[];
  saveCandidate(candidate: unknown): void;
  loadCandidates(domain: string): unknown[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveWatermark(record: unknown): void;
  loadWatermarks(domain: string): unknown[];
  saveLesson(lesson: VeteranLesson): void;
  loadLessons(domain: string): VeteranLesson[];
  saveTool(tool: unknown): void;
  loadTools(domain: string): unknown[];
  saveSkill(skill: unknown): void;
  loadSkills(domain: string): unknown[];
  saveHoldoutEpoch(epoch: unknown): void;
  loadHoldoutEpochs(domain: string): unknown[];
  saveExecutionTrace(trace: unknown): void;
  loadExecutionTraces(domain: string, tenantId?: string): unknown[];
  saveEffectHandlerState(domain: string, state: unknown): void;
  loadEffectHandlerStates(domain: string): unknown[];
  saveRevocation(domain: string, record: unknown): void;
  loadRevocations(domain: string): unknown[];
  loadLegacyOutboxEffects(domain: string, tenantId: string, toolName: string, matchValue?: string): OutboxEffectRecord[];
  readonly dbPath: string;
  getTableColumns(table: string): string[];
  close(): void;
}

export interface SqliteStateDriverOptions<TState> {
  domain: string;
  store: SqliteKernelStore;
  initialState: TState;
  scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  mergeScoped?: (fullState: TState, nextScopedState: TState, actor: ActorContext) => TState;
}

export declare class SqliteStateDriver<TState = unknown> implements StateDriver<TState> {
  readonly domain: string;
  readonly store: SqliteKernelStore;
  readonly storeBackedVersions: true;
  constructor(options: SqliteStateDriverOptions<TState>);
  getCurrentVersion(): number;
  getFullState(): TState;
  readState(actor: ActorContext): Promise<TState>;
  readSnapshot(actor: ActorContext): Promise<StateSnapshot<TState>>;
  resolveCurrentVersion(actor: ActorContext): Promise<{ version: number; revisionTag?: string }>;
  cloneState(state: TState): TState;
  commitState(nextState: TState, meta: StateCommitMeta): Promise<void>;
  commitStateSync(nextState: TState, meta: StateCommitMeta): void;
  rollbackStateSync(targetVersion: number, actor: ActorContext, reason: string, expectedCurrentVersion?: number): TState;
  rollbackState(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
    expectedCurrentVersion?: number,
  ): Promise<TState>;
  getVersionState(version: number): TState | undefined;
}

export declare class InMemoryStateDriver<TState = unknown> implements StateDriver<TState> {
  readonly domain: string;
  constructor(options: {
    domain: string;
    initialState: TState;
    scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
    mergeScoped?: (fullState: TState, nextScopedState: TState, actor: ActorContext) => TState;
  });
  getCurrentVersion(): number;
  getFullState(): TState;
  readState(actor: ActorContext): Promise<TState>;
  cloneState(state: TState): TState;
  commitState(nextState: TState, meta: StateCommitMeta): Promise<void>;
  rollbackState(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
    expectedCurrentVersion?: number,
  ): Promise<TState>;
  getVersionState(version: number): TState | undefined;
  restoreVersions(versions: Array<{ version: number; state: TState }>): void;
  revertUncommitted(version: number): void;
}

export interface RuntimeLimits {
  timeoutMs?: number;
  maxMemoryMb?: number;
  maxOutputBytes?: number;
  fallbackMode?: SandboxFallbackMode;
}

export interface StateKernelOptions<TState = unknown> {
  driver: StateDriver<TState>;
  store?: KernelStore;
  dbPath?: string;
  /** InMemoryStateDriver 搭配持久化儲存需明確開啟（僅限單一行程） */
  allowVolatileState?: boolean;
  governanceMode?: 'direct_tx' | 'approval_gate' | 'alang_flow';
  validators?: StateValidator<TState>[];
  crystallizationMode?: 'suggest' | 'auto';
  crystallizationThreshold?: number;
  outboxLeaseMs?: number;
  rulePacks?: unknown[];
  runtimeLimits?: RuntimeLimits;
  flowPolicy?: { pack: unknown; flowName: string; commitEffect?: string; initialState?: string; actionPermissions?: Record<string, string>; actorContextResolver?: unknown };
  effectExtractor?: (beforeState: TState, afterState: TState, tx: KernelTransaction<TState>) => Array<{ effectName: string; payload: Record<string, unknown>; idempotencyKey?: string }>;
  epistemicPolicy?: Record<string, unknown>;
  casStoreDir?: string;
  autoDistillLessons?: boolean;
  maxLessonsInContext?: number;
  maxSkillsInContext?: number;
  toolPromotionThreshold?: { minDistinctSessions?: number; minDistinctTasks?: number };
  fieldLabels?: Record<string, unknown>;
  fieldLabelsResolver?: (state: TState) => Record<string, unknown>;
  canaryTrafficRatio?: number;
  autoTelemetry?: boolean;
  currentModelEpoch?: string;
  sanitizeUntrustedInContext?: boolean;
  actionMatchStrategy?: 'exact_name' | 'param_keys_unique' | 'intent_and_param_keys';
  autoSupersedeOnFallback?: boolean;
  allowedBridgeExecutables?: string[];
  nonRetryableErrorCodes?: string[];
}

export declare class StateKernel<TState = unknown> {
  readonly driver: StateDriver<TState>;
  readonly store: KernelStore;
  constructor(options: StateKernelOptions<TState>);
  getAgentContext(actor: ActorContext, options?: Record<string, unknown>): Promise<Record<string, unknown>>;
  evolveState(options: Record<string, unknown>): Promise<KernelTransaction<TState>>;
  fulfill(options: Record<string, unknown>): Promise<{ tx: KernelTransaction<TState>; route: string; [key: string]: unknown }>;
  approveTransaction(txId: string, actor: ActorContext, note?: string): Promise<KernelTransaction<TState>>;
  commitTransaction(txId: string, actor: ActorContext): Promise<KernelTransaction<TState>>;
  rebaseTransaction(txId: string, actor: ActorContext): Promise<KernelTransaction<TState>>;
  undo(actor: ActorContext, reason?: string, expectedCurrentVersion?: number): Promise<TState>;
  rollbackTo(targetVersion: number, actor: ActorContext, reason?: string, incomingFencingToken?: number, expectedCurrentVersion?: number): Promise<TState>;
  recordLesson(options: { actor: ActorContext; guidance: string; triggerCodes?: string[]; goalPattern?: string; paramKeys?: string[] }): VeteranLesson;
  listLessons(tenantId: string): VeteranLesson[];
  listActions(tenantId: string): CrystallizedAction[];
  close(): void;
  [key: string]: unknown;
}

export type GuardPresetName = 'strict_write_guard' | 'fast_cache_workflow' | 'mcp_readonly_inspector';
export type SandboxFallbackMode = 'fail_closed' | 'vm_isolated_fallback';

export interface DeclarativeRuleSpec {
  collectionPath: string;
  idField?: string;
  uniqueKey?: boolean | string;
  requiredFields?: string[];
  numericBounds?: Array<{ field: string; min?: number; max?: number; code?: string; message?: string }>;
  requireFlagAbove?: Array<{
    field: string;
    threshold?: number;
    thresholdStatePath?: string;
    flagField: string;
    code?: string;
    message?: string;
  }>;
  sumCap?: { field: string; maxTotal?: number; maxTotalStatePath?: string; code?: string; message?: string };
  allowedValues?: Array<{ field: string; values: ReadonlyArray<string | number | boolean>; code?: string; message?: string }>;
  [key: string]: unknown;
}

export interface CreateGuardedKernelOptions<TState = Record<string, unknown>> {
  domain?: string;
  tenantId?: string;
  initialState?: TState;
  driver?: StateDriver<TState>;
  preset?: GuardPresetName;
  dbPath?: string;
  governanceMode?: 'direct_tx' | 'approval_gate' | 'alang_flow';
  crystallizationMode?: 'suggest' | 'auto';
  crystallizationThreshold?: number;
  declarativeRules?: DeclarativeRuleSpec[];
  rules?: DeclarativeRuleSpec[];
  validators?: StateValidator<TState>[];
  untrustedPaths?: string[];
  excludeUntrustedPaths?: string[];
  autoDetectUntrusted?: boolean;
  verifyRulesWithAlang?: boolean;
  requireAlang?: boolean;
  sandboxFallbackMode?: SandboxFallbackMode;
  rulePacks?: unknown[];
  runtimeLimits?: RuntimeLimits;
  nonRetryableErrorCodes?: string[];
  autoSupersedeOnFallback?: boolean;
  kernelOverrides?: Partial<StateKernelOptions<TState>>;
}

export interface GuardedKernelBundle<TState = Record<string, unknown>> {
  kernel: StateKernel<TState>;
  driver: StateDriver<TState>;
  store: KernelStore;
  preset: GuardPresetName;
  fieldLabels: Record<string, unknown>;
  detectedUntrustedPaths: string[];
  defaultActor: ActorContext;
  approverActor: ActorContext;
  generatedAlangSpecs: Array<{ name: string; source: string }>;
  alangVerificationStatus: 'not_requested' | 'verified_with_z3' | 'skipped_no_numeric_rules' | 'skipped_binary_unavailable';
  close(): Promise<void>;
  [key: string]: unknown;
}

export interface SandboxCompatibilityReport {
  nodeVersion: string;
  outerPermissionModelActive: boolean;
  outerAllowsWorker: boolean;
  dualSandboxCoexistence: 'full_dual_isolation' | 'outer_blocks_worker' | 'permission_flag_unavailable';
  recommendedFallbackMode: SandboxFallbackMode;
  activeFallbackMode: SandboxFallbackMode;
  diagnostics: string[];
  outerContainerHints: string[];
  innerWorkerPermissionSupported: boolean;
  innerWorkerZeroPrivilegeVerified: boolean;
  probeDurationMs: number;
  errorCode?: string;
  errorMessage?: string;
}

export declare const DEFAULT_UNTRUSTED_KEY_PATTERNS: readonly RegExp[];
export declare function computeCodeDigest(code: string): string;
export declare function createGuardedKernel<TState = Record<string, unknown>>(
  options: CreateGuardedKernelOptions<TState>,
): Promise<GuardedKernelBundle<TState>>;
export declare function createDeclarativeRuleValidator<TState = Record<string, unknown>>(
  rules: DeclarativeRuleSpec[],
): StateValidator<TState>;
export declare function inferFieldLabelsFromSampleState(
  sampleState: unknown,
  options?: Record<string, unknown>,
): Record<string, unknown>;
export declare function emitAlangSpecFromDeclarativeRule(options: {
  moduleName?: string;
  ruleName?: string;
  spec: DeclarativeRuleSpec;
  sampleState?: unknown;
}): string | null;
export declare function executeIsolatedTransform<TState = unknown>(request: {
  sourceCode: string;
  state: TState;
  params: Record<string, unknown>;
  availableActions?: Record<string, string>;
  limits?: { timeoutMs?: number; maxMemoryMb?: number; maxOutputBytes?: number; fallbackMode?: SandboxFallbackMode };
}): Promise<{ nextState: TState; durationMs: number; outputBytes: number; executionMode?: string }>;
export declare function probeSandboxCoexistence(options?: {
  timeoutMs?: number;
  fallbackMode?: SandboxFallbackMode;
}): Promise<SandboxCompatibilityReport>;
export declare class UntrustedPayloadVault {
  [key: string]: unknown;
}
export declare function sanitizeStateForPrivilegedPlanner(...args: unknown[]): unknown;
export declare function runQuarantinedExtraction(...args: unknown[]): Promise<unknown>;
export declare function createOpenAICompatiblePlanner(options: Record<string, unknown>): unknown;
`;

const MCP_DTS = `// Type declarations for "state-loop/mcp" (zero-dependency, standard tsc compatible)
export declare const MAX_HOOK_SCAN_CHARS: number;
export declare const HOOK_PATTERNS: Record<string, RegExp>;
export declare function hookDenial(code: string, reason: string, toolName?: string): import('./firewall.js').AgentHookDecision;
export {
  evaluatePreToolHook,
  formatHookResponse,
  formatClaudeHookResponse,
  auditSkillTarget,
  type AgentHookEvent,
  type AgentHookOptions,
  type AgentHookDecision,
  type HookOutputFormat,
  type SkillAuditFinding,
  type SkillAuditReport,
  type SkillFindingSeverity,
} from './firewall.js';

export declare const STATE_LOOP_MCP_SERVER_NAME: string;
export declare const STATE_LOOP_MCP_SERVER_VERSION: string;
export declare const DEFAULT_MCP_PROTOCOL_VERSION: string;

export interface McpJsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface StateLoopMcpServerOptions {
  defaultWorkspaceDir?: string;
  allowedRootDirs?: string[];
  allowedBridgeExecutables?: string[];
  trustedHumanPublicKeys?: string[];
  allowFallbackModeOverride?: boolean;
  defaultTenantId?: string;
  defaultUserId?: string;
  registeredBridges?: Record<string, Record<string, unknown>>;
}

export declare class StateLoopMcpServer {
  constructor(options?: StateLoopMcpServerOptions);
  handleMessage(req: McpJsonRpcRequest | McpJsonRpcRequest[]): Promise<McpJsonRpcResponse | McpJsonRpcResponse[] | null>;
  closeAll(): Promise<void>;
}

export declare function createStateLoopMcpServer(options?: StateLoopMcpServerOptions): StateLoopMcpServer;

export type SupportedAgentClient = 'claude-code' | 'cursor' | 'antigravity' | 'codex' | 'gemini';

export interface InitWorkspaceOptions {
  workspaceDir: string;
  domain?: string;
  agent?: SupportedAgentClient;
  addDirs?: string[];
}

export interface InitWorkspaceResult {
  workspaceDir: string;
  agent: SupportedAgentClient;
  projectJsonPath: string;
  dbPath: string;
  created: boolean;
  mcpConfigSnippet: Record<string, unknown>;
  hookConfigSnippet: Record<string, unknown>;
  hookConfigFile: string;
  notes: string[];
}

export declare function initWorkspaceConfig(options: InitWorkspaceOptions): InitWorkspaceResult;

export interface InspectorServerOptions {
  dbPath: string;
  domain?: string;
  host?: string;
  port?: number;
  csrfToken?: string;
  approverId?: string;
}

export interface InspectorServerHandle {
  readonly port: number;
  readonly url: string;
  readonly launchUrl: string;
  readonly csrfToken: string;
  stop(): Promise<void>;
}

export declare function startStateKernelInspector(options: InspectorServerOptions): Promise<InspectorServerHandle>;
`;

const ALANG_DTS = `// Type declarations for "state-loop/alang" (zero-dependency, standard tsc compatible)
export {
  check_tool_call_firewall_gate,
  check_agent_hook_exec_gate,
  type ToolCallFirewallGateInput,
  type AgentHookExecGateInput,
  type AlangGateCheckResult,
} from './firewall.js';

export declare class AlangVerificationError extends Error {
  readonly code: 'ALANG_VERIFICATION_FAILED';
  readonly diagnostics: Array<Record<string, unknown>>;
  constructor(fileOrName: string, diagnostics: Array<Record<string, unknown>>, rawOutput?: string);
}

export declare const MIN_ALANG_VERSION: string;
export declare class AlangVersionError extends Error {
  readonly code: 'E_ALANG_VERSION_UNSUPPORTED';
  constructor(alangBin: string, reported: string);
}
export declare function assertAlangVersion(alangBin: string): Promise<void>;

export declare class AlangRulePack {
  readonly name: string;
  static compileFromSource(name: string, source: string, options?: Record<string, unknown>): Promise<AlangRulePack>;
  static compileFromFile(filePath: string, options?: Record<string, unknown>): Promise<AlangRulePack>;
  static loadWithFarkasFallback(
    filePath: string,
    certPath: string,
    options?: Record<string, unknown>,
  ): Promise<AlangRulePack>;
  checkRule(unitName: string, input: Record<string, unknown>): { ok: true } | { ok: false; errors: string[] };
  runTransform(
    unitName: string,
    input: Record<string, unknown>,
  ): { ok: true; value: Record<string, unknown> } | { ok: false; errors: string[] };
  dispose(): Promise<void>;
  [key: string]: unknown;
}

export declare function distillLessonsToAlang(...args: unknown[]): unknown;
export declare function computeFileSha256(filePath: string): Promise<string>;
export declare function invokeAttestedBridge(spec: Record<string, unknown>, payload?: unknown): Promise<unknown>;
export declare function verifyCapabilityToken(...args: unknown[]): unknown;
`;

const EVOLUTION_DTS = `// Type declarations for "state-loop/evolution" (zero-dependency, standard tsc compatible)
export declare function createBatchGroundedValidator<TState = unknown>(options: Record<string, unknown>): unknown;
export declare function exportActiveSkillPackToDir(...args: unknown[]): Promise<unknown>;
export declare function importSkillDirAsApprenticeship(...args: unknown[]): Promise<unknown>;
export declare function executeReadOnlyToolWithWitness<TState = unknown, TResult = unknown>(
  request: Record<string, unknown>,
): Promise<Record<string, unknown>>;
export declare function executeTransformWithSSIWitness<TState = unknown>(
  request: Record<string, unknown>,
): Promise<Record<string, unknown>>;
`;

const RUNNER_DTS = `// Type declarations for "state-loop/runner" (zero-dependency, standard tsc compatible)
export declare function createTransformRunnerServer(options?: Record<string, unknown>): {
  start(): Promise<void>;
  stop(): Promise<void>;
  [key: string]: unknown;
};
export declare class HttpStateDriver<TState = unknown> {
  readonly domain: string;
  constructor(options: Record<string, unknown>);
  [key: string]: unknown;
}
export declare function createRemoteDomainValidator<TState = unknown>(options: Record<string, unknown>): unknown;
`;

const LEGACY_DTS = `// Type declarations for "state-loop/legacy" (zero-dependency, standard tsc compatible)
export declare class StateLoopEngine {
  constructor(options?: Record<string, unknown>);
  [key: string]: unknown;
}
export declare class SqliteRunStore {
  constructor(dbPath?: string);
  close(): void;
  [key: string]: unknown;
}
`;

const FULL_INDEX_DTS = `// Type declarations for "state-loop/full" (zero-dependency, standard tsc compatible)
export * from './entries/core.js';
export * from './entries/firewall.js';
export * from './entries/mcp.js';
export * from './entries/alang.js';
export * from './entries/evolution.js';
export * from './entries/runner.js';
export * from './entries/legacy.js';
`;

/** 萃取一份 .d.ts 內所有已宣告或具名 re-export 的值級符號名稱 */
function extractDeclaredValueExports(dtsSource: string): {
  declaredHere: Set<string>;
  reexportedHere: Set<string>;
} {
  const declaredHere = new Set<string>();
  const reexportedHere = new Set<string>();

  for (const m of dtsSource.matchAll(/^export\s+declare\s+(?:const|let|var|function|class|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm)) {
    declaredHere.add(m[1]!);
  }
  for (const m of dtsSource.matchAll(/export\s*\{([\s\S]*?)\}\s*from\s*['"][^'"]+['"]/g)) {
    const body = m[1]!;
    for (const rawItem of body.split(',')) {
      const cleaned = rawItem.replace(/\/\/[^\n]*/g, '').trim();
      if (!cleaned || cleaned.startsWith('type ')) continue;
      const asParts = cleaned.split(/\s+as\s+/);
      const exportName = (asParts[1] ?? asParts[0] ?? '').trim();
      if (exportName && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(exportName)) {
        reexportedHere.add(exportName);
      }
    }
  }
  return { declaredHere, reexportedHere };
}

function formatAutoDeclaration(name: string, value: unknown): string {
  if (typeof value === 'function') {
    const src = Function.prototype.toString.call(value);
    const isErrorSub =
      value.prototype instanceof Error || /Error$/.test(name);
    const isClass =
      /^\s*class\b/.test(src) ||
      isErrorSub ||
      (/^[A-Z]/.test(name) && value.prototype && Object.getOwnPropertyNames(value.prototype).length > 1);
    if (isErrorSub) {
      return `export declare class ${name} extends Error {\n  [key: string]: unknown;\n  constructor(...args: unknown[]);\n}`;
    }
    if (isClass) {
      return `export declare class ${name} {\n  [key: string]: unknown;\n  constructor(...args: unknown[]);\n}`;
    }
    return `export declare function ${name}(...args: unknown[]): unknown;`;
  }
  return `export declare const ${name}: unknown;`;
}

interface DtsEntrySpec {
  id: string;
  dtsFile: string;
  mjsFile: string;
  baseContent: string;
  isFullIndex?: boolean;
}

async function build(): Promise<void> {
  if (typeof stripTypeScriptTypes !== 'function') {
    throw new Error('建構 dist/*.mjs 需要 Node.js >= 24（內建 node:module stripTypeScriptTypes）');
  }

  rmSync(DIST_DIR, { recursive: true, force: true });
  mkdirSync(DIST_DIR, { recursive: true });

  const allFiles: string[] = [];
  for (const dirName of SOURCE_DIRS) {
    allFiles.push(...collectTsFiles(join(ROOT_DIR, dirName)));
  }

  let builtCount = 0;
  for (const absSrc of allFiles) {
    const relPosix = relative(ROOT_DIR, absSrc).replace(/\\/g, '/');
    const rawTs = readFileSync(absSrc, 'utf8');

    // 保留開頭 shebang 並一律正規化為 Unix LF（\n），避免在 Windows 打包後於 Linux/macOS 出現 env: 'node\r' 錯誤
    let shebang = '';
    let bodyTs = rawTs;
    if (bodyTs.startsWith('#!')) {
      const nl = bodyTs.indexOf('\n');
      shebang = (nl === -1 ? `${bodyTs}\n` : bodyTs.slice(0, nl + 1)).replace(/\r\n?/g, '\n');
      bodyTs = nl === -1 ? '' : bodyTs.slice(nl + 1);
    }

    const stripped = stripTypeScriptTypes(bodyTs, { mode: 'transform' });
    const rewritten = rewriteRelativeTsSpecifiers(stripped).replace(/\r\n?/g, '\n');
    const finalCode = `${shebang}${rewritten}`;

    if (BIN_SHEBANG_ENTRIES.has(relPosix) && !finalCode.startsWith('#!/usr/bin/env node\n')) {
      throw new Error(`CLI binary ${relPosix} must start with Unix LF shebang "#!/usr/bin/env node\\n"`);
    }

    const outRel = relPosix.replace(/\.ts$/, '.mjs');
    const outPath = join(DIST_DIR, outRel);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, finalCode, 'utf8');

    if (EXECUTABLE_ENTRIES.has(relPosix)) {
      try {
        chmodSync(outPath, 0o755);
      } catch {
        // Windows chmod is best-effort
      }
    }
    builtCount += 1;
  }

  // 輸出零 .ts 副檔名引用、零 @types/node 外部依賴之標準 TypeScript .d.ts 宣告檔，
  // 並針對每個真實 dist/*.mjs 執行自動 Runtime Export Parity 補齊與幽靈宣告 Fail-Closed 檢核
  const dtsEntries: DtsEntrySpec[] = [
    { id: 'firewall', dtsFile: 'src/entries/firewall.d.ts', mjsFile: 'src/entries/firewall.mjs', baseContent: FIREWALL_DTS },
    { id: 'core', dtsFile: 'src/entries/core.d.ts', mjsFile: 'src/entries/core.mjs', baseContent: CORE_DTS },
    { id: 'mcp', dtsFile: 'src/entries/mcp.d.ts', mjsFile: 'src/entries/mcp.mjs', baseContent: MCP_DTS },
    { id: 'alang', dtsFile: 'src/entries/alang.d.ts', mjsFile: 'src/entries/alang.mjs', baseContent: ALANG_DTS },
    { id: 'evolution', dtsFile: 'src/entries/evolution.d.ts', mjsFile: 'src/entries/evolution.mjs', baseContent: EVOLUTION_DTS },
    { id: 'runner', dtsFile: 'src/entries/runner.d.ts', mjsFile: 'src/entries/runner.mjs', baseContent: RUNNER_DTS },
    { id: 'legacy', dtsFile: 'src/entries/legacy.d.ts', mjsFile: 'src/entries/legacy.mjs', baseContent: LEGACY_DTS },
    { id: 'full', dtsFile: 'src/index.d.ts', mjsFile: 'src/index.mjs', baseContent: FULL_INDEX_DTS, isFullIndex: true },
  ];

  // 記錄每個值級匯出的唯一宣告來源（entries/<id>.js），避免 export * 觸發 TS2308 衝突
  const canonicalOwnerBySymbol = new Map<string, string>();
  const allSubpathCoveredSymbols = new Set<string>();
  let autoAddedCount = 0;

  for (const item of dtsEntries) {
    const modUrl = pathToFileURL(join(DIST_DIR, item.mjsFile)).href;
    const mod = (await import(modUrl)) as Record<string, unknown>;
    const runtimeKeys = Object.keys(mod).filter((k) => k !== 'default' && k !== '__esModule').sort();
    const runtimeKeySet = new Set(runtimeKeys);

    const { declaredHere, reexportedHere } = extractDeclaredValueExports(item.baseContent);

    // 1. Fail-Closed 幽靈宣告防線：手寫 .d.ts 宣告的每個 value export 必須真實存在於執行期模組
    for (const sym of declaredHere) {
      if (!runtimeKeySet.has(sym)) {
        throw new Error(`Phantom .d.ts declaration "${sym}" in ${item.dtsFile} does not exist at runtime in ${item.mjsFile}`);
      }
      if (!item.isFullIndex && !canonicalOwnerBySymbol.has(sym)) {
        canonicalOwnerBySymbol.set(sym, item.id);
      }
    }
    for (const sym of reexportedHere) {
      if (!runtimeKeySet.has(sym)) {
        throw new Error(`Phantom .d.ts re-export "${sym}" in ${item.dtsFile} does not exist at runtime in ${item.mjsFile}`);
      }
    }

    const alreadyPresent = new Set<string>([...declaredHere, ...reexportedHere]);
    if (item.isFullIndex) {
      for (const sym of allSubpathCoveredSymbols) {
        alreadyPresent.add(sym);
      }
    }

    // 2. 自動補齊所有缺漏的真實執行期匯出，達到 100% Runtime Export Parity
    const reexportsByOwner = new Map<string, string[]>();
    const newDecls: string[] = [];

    for (const key of runtimeKeys) {
      if (alreadyPresent.has(key)) {
        if (!item.isFullIndex) allSubpathCoveredSymbols.add(key);
        continue;
      }
      const existingOwner = canonicalOwnerBySymbol.get(key);
      if (existingOwner && !item.isFullIndex) {
        const list = reexportsByOwner.get(existingOwner) ?? [];
        list.push(key);
        reexportsByOwner.set(existingOwner, list);
      } else {
        newDecls.push(formatAutoDeclaration(key, mod[key]));
        if (!item.isFullIndex) {
          canonicalOwnerBySymbol.set(key, item.id);
        }
      }
      if (!item.isFullIndex) allSubpathCoveredSymbols.add(key);
      autoAddedCount += 1;
    }

    const extraLines: string[] = [];
    if (reexportsByOwner.size > 0 || newDecls.length > 0) {
      extraLines.push('', '// Auto-generated runtime export parity declarations');
      for (const [ownerId, names] of reexportsByOwner.entries()) {
        extraLines.push(`export { ${names.join(', ')} } from './${ownerId}.js';`);
      }
      extraLines.push(...newDecls);
    }

    const normalized = `${item.baseContent.trimEnd()}${extraLines.length > 0 ? `\n${extraLines.join('\n')}` : ''}\n`.replace(/\r\n?/g, '\n');
    if (/from\s+['"][^'"]+\.ts['"]/.test(normalized)) {
      throw new Error(`Declaration ${item.dtsFile} must not import .ts specifiers (breaks standard tsc without allowImportingTsExtensions)`);
    }
    const p = join(DIST_DIR, item.dtsFile);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, normalized, 'utf8');
  }

  console.log(
    `Built ${builtCount} zero-dependency ESM modules + ${dtsEntries.length} parity-verified .d.ts files (${autoAddedCount} auto-synced runtime exports) into dist/ (Node >= 22.13 compatible).`,
  );
}

await build();
