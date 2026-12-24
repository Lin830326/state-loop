#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// ============================================================================
// State-Loop 零依賴 dist/*.mjs 與標準 .d.ts 建構腳本（Node >= 24 內建 stripTypeScriptTypes）
// 解決 Node.js 24 拒絕執行 node_modules/ 內 .ts 檔（ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING），
// 同時輸出不含 .ts 副檔名與 @types/node 依賴之乾淨 .d.ts 宣告，讓標準 tsc --noEmit（含 skipLibCheck:false）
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
      | { kind: 'pattern'; pattern: RegExp; maxLength: number },
  ): string;
}

export interface ToolFirewallReceipt<TInput = Record<string, unknown>, TResult = unknown> {
  txId: string;
  undoToken: string;
  toolName: string;
  idempotencyKey: string;
  input: TInput;
  result?: TResult;
  status: 'in_flight' | 'executed' | 'compensated' | 'failed';
  createdAt: string;
  updatedAt: string;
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
  idempotencyKey?: (safeInput: TInput) => string;
  execute: (safeInput: TInput, ctx: ToolFirewallExecutionContext) => Promise<TResult> | TResult;
  compensate?: (receipt: ToolFirewallReceipt<TInput, TResult>) => Promise<void> | void;
  reconcile?: (
    receipt: ToolFirewallReceipt<TInput, TResult>,
  ) => Promise<{ resolved: true; result: TResult } | { resolved: false; reason: string }>;
  isSafeToRetryWithoutReconcile?: (err: unknown) => boolean;
  cacheable?: boolean;
}

export interface GuardToolCallMeta {
  actorId?: string;
  humanApproved?: boolean;
  approvedBy?: string;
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
    }
  | {
      ok: false;
      status: 'blocked' | 'pending_approval' | 'unknown_state_in_flight' | 'execution_error';
      txId: string;
      idempotencyKey?: string;
      issues: string[];
      error: string;
    };

export interface CreateToolFirewallOptions {
  domain?: string;
  tenantId?: string;
  dbPath?: string;
  store?: unknown;
  untrustedFields?: string[];
  workspaceRoot?: string;
  valueCap?: { field: string; max: number };
  approvalThreshold?: { field: string; maxWithoutApproval: number };
}

export interface GuardedToolHandle<
  TInput extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
> {
  readonly name: string;
  (rawInput: unknown, meta?: GuardToolCallMeta): Promise<GuardToolResult<TResult>>;
  approveAndExecute(txId: string, approvedBy: string): Promise<GuardToolResult<TResult>>;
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
  },
): GuardedToolHandle<TInput, TResult> & { close(): void; undo: ToolFirewall['undo'] };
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
}

export interface AgentHookOptions {
  workspaceRoot: string;
  pinnedScriptHashes?: Record<string, string>;
  auditDbPath?: string;
  allowOutsideWorkspace?: boolean;
  allowReadOutsideWorkspace?: boolean;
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

export type HookOutputFormat = 'auto' | 'claude' | 'gemini';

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
} from './firewall.js';

export interface ActorContext {
  userId: string;
  tenantId: string;
  roles: string[];
  permissions: string[];
  rlsScope?: Record<string, unknown>;
}

export interface ValidationIssue {
  code: string;
  path: string;
  message: string;
  severity: 'error' | 'warning';
}

export interface ValidationReport {
  ok: boolean;
  issues: ValidationIssue[];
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
  rollbackState(targetVersion: number, actor: ActorContext, reason: string): Promise<TState>;
  getVersionState(version: number): TState | undefined;
  restoreVersions?(versions: Array<{ version: number; state: TState }>): void;
}

export type OutboxStatus = 'pending' | 'delivered' | 'failed_retryable' | 'dead_letter' | 'compensated';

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
}

export interface KernelTransaction<TState = unknown> {
  txId: string;
  domain: string;
  tenantId: string;
  actorUserId: string;
  mode: 'agent_code' | 'crystallized_action' | 'direct_tx' | 'approval_gate';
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
  afterState?: TState;
  diffPaths: string[];
  tokensUsed: number;
  createdAt: string;
  updatedAt: string;
  error?: string;
  fencingToken?: number;
}

export interface VeteranLesson {
  lessonId: string;
  domain: string;
  tenantId: string;
  fingerprint: string;
  kind: 'self_heal' | 'action_fallback' | 'manual_note';
  status: 'active' | 'archived';
  goalPattern: string;
  triggerCodes: string[];
  paramKeys: string[];
  guidance: string;
  hits: number;
  createdAt: string;
  updatedAt: string;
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
  readonly txId: string;
  readonly expectedBaseVersion: number;
  readonly actualVersion: number;
  constructor(txId: string, expectedBaseVersion: number, actualVersion: number);
}

export declare class FlowTransitionError extends Error {
  readonly ruleErrors: string[];
  constructor(message: string, ruleErrors?: string[]);
}

export declare class ActionIntegrityError extends Error {}
export declare class ToolIntegrityError extends Error {}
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
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: { tenantId?: string; status?: OutboxStatus }): OutboxEffectRecord[];
  runAtomic?<T>(fn: () => T): T;
  saveVersionCas?<TState>(
    domain: string,
    expectedVersion: number,
    nextVersion: number,
    state: TState,
  ): { ok: true; version: number } | { ok: false; actualVersion: number };
  close(): void;
  [key: string]: unknown;
}

export declare class InMemoryKernelStore implements KernelStore {
  saveVersion<TState>(domain: string, version: number, state: TState): void;
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: { tenantId?: string; status?: OutboxStatus }): OutboxEffectRecord[];
  close(): void;
  [key: string]: unknown;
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
  ): { ok: true; version: number } | { ok: false; actualVersion: number };
  runAtomic<T>(fn: () => T): T;
  loadVersions<TState>(domain: string): Array<{ version: number; state: TState }>;
  pruneVersionsAfter(domain: string, maxVersion: number): void;
  saveTransaction<TState>(tx: KernelTransaction<TState>): void;
  loadTransactions<TState>(domain: string): KernelTransaction<TState>[];
  saveOutboxEffect(effect: OutboxEffectRecord): void;
  loadOutboxEffects(domain: string, filter?: { tenantId?: string; status?: OutboxStatus }): OutboxEffectRecord[];
  close(): void;
  [key: string]: unknown;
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
  readonly storeBackedVersions: true;
  constructor(options: SqliteStateDriverOptions<TState>);
  getCurrentVersion(): number;
  getFullState(): TState;
  readState(actor: ActorContext): Promise<TState>;
  readSnapshot(actor: ActorContext): Promise<StateSnapshot<TState>>;
  resolveCurrentVersion(actor: ActorContext): Promise<{ version: number; revisionTag?: string }>;
  cloneState(state: TState): TState;
  commitState(nextState: TState, meta: StateCommitMeta): Promise<void>;
  rollbackState(targetVersion: number, actor: ActorContext, reason: string): Promise<TState>;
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
  rollbackState(targetVersion: number, actor: ActorContext, reason: string): Promise<TState>;
  getVersionState(version: number): TState | undefined;
  restoreVersions(versions: Array<{ version: number; state: TState }>): void;
}

export interface StateKernelOptions<TState = unknown> {
  driver: StateDriver<TState>;
  store?: KernelStore;
  dbPath?: string;
  governanceMode?: 'direct_tx' | 'approval_gate' | 'alang_flow';
  validators?: StateValidator<TState>[];
  crystallizationMode?: 'suggest' | 'auto';
  crystallizationThreshold?: number;
  [key: string]: unknown;
}

export declare class StateKernel<TState = unknown> {
  readonly driver: StateDriver<TState>;
  constructor(options: StateKernelOptions<TState>);
  getAgentContext(actor: ActorContext, options?: Record<string, unknown>): Promise<Record<string, unknown>>;
  evolveState(options: Record<string, unknown>): Promise<KernelTransaction<TState>>;
  fulfill(options: Record<string, unknown>): Promise<{ tx: KernelTransaction<TState>; route: string; [key: string]: unknown }>;
  approveTransaction(txId: string, actor: ActorContext, note?: string): Promise<KernelTransaction<TState>>;
  commitTransaction(txId: string, actor: ActorContext): Promise<KernelTransaction<TState>>;
  undo(actor: ActorContext, reason?: string): Promise<TState>;
  rollbackTo(targetVersion: number, actor: ActorContext, reason?: string, incomingFencingToken?: number): Promise<TState>;
  recordLesson(options: { actor: ActorContext; guidance: string; triggerCodes?: string[]; goalPattern?: string; paramKeys?: string[] }): VeteranLesson;
  listLessons(tenantId: string): VeteranLesson[];
  listActions(tenantId: string): CrystallizedAction[];
  close(): void;
  [key: string]: unknown;
}

export type GuardPresetName = 'strict_write_guard' | 'fast_cache_workflow' | 'mcp_readonly_inspector';
export type SandboxFallbackMode = 'fail_closed' | 'vm_isolated_fallback';

export interface DeclarativeRuleSpec {
  id: string;
  description?: string;
  [key: string]: unknown;
}

export interface CreateGuardedKernelOptions<TState = Record<string, unknown>> {
  domain: string;
  initialState: TState;
  preset?: GuardPresetName;
  dbPath?: string;
  rules?: DeclarativeRuleSpec[];
  untrustedPaths?: string[];
  autoDetectUntrusted?: boolean;
  [key: string]: unknown;
}

export interface GuardedKernelBundle<TState = Record<string, unknown>> {
  kernel: StateKernel<TState>;
  driver: StateDriver<TState>;
  store: KernelStore;
  close(): void;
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
  [key: string]: unknown;
}

export declare const DEFAULT_UNTRUSTED_KEY_PATTERNS: readonly RegExp[];
export declare function computeCodeDigest(code: string): string;
export declare function createGuardedKernel<TState = Record<string, unknown>>(
  options: CreateGuardedKernelOptions<TState>,
): GuardedKernelBundle<TState>;
export declare function createDeclarativeRuleValidator<TState = Record<string, unknown>>(
  rules: DeclarativeRuleSpec[],
): StateValidator<TState>;
export declare function inferFieldLabelsFromSampleState(
  sampleState: unknown,
  options?: Record<string, unknown>,
): Record<string, unknown>;
export declare function emitAlangSpecFromDeclarativeRule(rule: DeclarativeRuleSpec): string;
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
  [key: string]: unknown;
}

export declare class StateLoopMcpServer {
  constructor(options?: StateLoopMcpServerOptions);
  handleMessage(req: McpJsonRpcRequest): Promise<McpJsonRpcResponse | null>;
  closeAll(): Promise<void>;
}

export declare function createStateLoopMcpServer(options?: StateLoopMcpServerOptions): StateLoopMcpServer;

export type SupportedAgentClient = 'claude-code' | 'cursor' | 'antigravity' | 'codex';

export interface InitWorkspaceOptions {
  workspaceDir: string;
  domain?: string;
  agent?: SupportedAgentClient;
}

export interface InitWorkspaceResult {
  workspaceDir: string;
  projectJsonPath: string;
  dbPath: string;
  created: boolean;
  mcpConfigSnippet: Record<string, unknown>;
  hookConfigSnippet: Record<string, unknown>;
}

export declare function initWorkspaceConfig(options: InitWorkspaceOptions): InitWorkspaceResult;

export interface InspectorServerOptions {
  dbPath: string;
  domain?: string;
  port?: number;
}

export interface InspectorServerHandle {
  readonly port: number;
  readonly url: string;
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

export declare class AlangRulePack {
  readonly name: string;
  static fromSource(name: string, source: string, options?: Record<string, unknown>): Promise<AlangRulePack>;
  static fromFile(name: string, filePath: string, options?: Record<string, unknown>): Promise<AlangRulePack>;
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

function build(): void {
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

  // 輸出零 .ts 副檔名引用、零 @types/node 外部依賴之標準 TypeScript .d.ts 宣告檔
  const dtsEntries: Array<{ file: string; content: string }> = [
    { file: 'src/entries/firewall.d.ts', content: FIREWALL_DTS },
    { file: 'src/entries/core.d.ts', content: CORE_DTS },
    { file: 'src/entries/mcp.d.ts', content: MCP_DTS },
    { file: 'src/entries/alang.d.ts', content: ALANG_DTS },
    { file: 'src/entries/evolution.d.ts', content: EVOLUTION_DTS },
    { file: 'src/entries/runner.d.ts', content: RUNNER_DTS },
    { file: 'src/entries/legacy.d.ts', content: LEGACY_DTS },
    { file: 'src/index.d.ts', content: FULL_INDEX_DTS },
  ];
  for (const item of dtsEntries) {
    const normalized = item.content.replace(/\r\n?/g, '\n');
    if (/from\s+['"][^'"]+\.ts['"]/.test(normalized)) {
      throw new Error(`Declaration ${item.file} must not import .ts specifiers (breaks standard tsc without allowImportingTsExtensions)`);
    }
    const p = join(DIST_DIR, item.file);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, normalized, 'utf8');
  }

  console.log(`Built ${builtCount} zero-dependency ESM modules + ${dtsEntries.length} standalone .d.ts files into dist/ (Node >= 22.12 compatible).`);
}

build();
