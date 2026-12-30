#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { exportedTypes, loadSources, renderTypesDts, withSourceTypes } from './dts-types.ts';

// ============================================================================
// State-Loop zero-dependency dist/*.mjs and standard .d.ts build script (Node >= 24 built-in stripTypeScriptTypes).
// Solves Node.js 24 refusing to execute .ts files inside node_modules/ (ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING),
// emits clean .d.ts declarations with no .ts specifiers or @types/node dependencies, and runs Runtime Export Parity
// verification (0 missing exports, 0 phantom declarations, 0 TS2308 duplicate re-exports) so standard tsc --noEmit
// (including skipLibCheck: false) passes with zero errors while keeping dependencies: {} and devDependencies: {}.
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

/** Rewrite relative .ts module specifiers to .mjs (covering static import/export and dynamic import). */
function rewriteRelativeTsSpecifiers(jsCode: string): string {
  return jsCode
    .replace(/(from\s+['"])(\.\.?\/[^'"]+)\.ts(['"])/g, '$1$2.mjs$3')
    .replace(/(import\s*\(\s*['"])(\.\.?\/[^'"]+)\.ts(['"]\s*\))/g, '$1$2.mjs$3')
    .replace(/(export\s+\*\s+from\s+['"])(\.\.?\/[^'"]+)\.ts(['"])/g, '$1$2.mjs$3');
}

const FIREWALL_DTS = `export declare class ToolFirewallConfigError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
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

export interface AlangGateCheckResult {
  ok: boolean;
  errors: string[];
}

export declare function check_tool_call_firewall_gate(input: ToolCallFirewallGateInput): AlangGateCheckResult;
export declare function check_agent_hook_exec_gate(input: AgentHookExecGateInput): AlangGateCheckResult;

export declare function evaluatePreToolHook(event: AgentHookEvent, options: AgentHookOptions): AgentHookDecision;
export declare function formatHookResponse(decision: AgentHookDecision, format?: HookOutputFormat): Record<string, unknown>;
export declare function formatClaudeHookResponse(decision: AgentHookDecision): Record<string, unknown>;

export declare function auditSkillTarget(targetPath: string): SkillAuditReport;
`;

const CORE_DTS = `// Type declarations for "state-loop" (zero-dependency, standard tsc compatible)
export {
  createToolFirewall,
  guardTool,
  isPathWithinRoot,
  isSensitiveSecretFile,
  ToolFirewallConfigError,
} from './firewall.js';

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
  saveObservation<TState>(obs: ExecutionObservation<TState>): void;
  loadObservations<TState>(domain: string): ExecutionObservation<TState>[];
  saveCandidate(candidate: CrystallizationCandidate): void;
  loadCandidates(domain: string): CrystallizationCandidate[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveWatermark(record: FencingWatermarkRecord): void;
  loadWatermarks(domain: string): FencingWatermarkRecord[];
  saveLesson(lesson: VeteranLesson): void;
  loadLessons(domain: string): VeteranLesson[];
  saveTool(tool: CanonicalReadOnlyTool): void;
  loadTools(domain: string): CanonicalReadOnlyTool[];
  saveSkill(skill: ConsolidatedSkillPack): void;
  loadSkills(domain: string): ConsolidatedSkillPack[];
  saveHoldoutEpoch(epoch: BurnableHoldoutEpoch): void;
  loadHoldoutEpochs(domain: string): BurnableHoldoutEpoch[];
  saveExecutionTrace(trace: ExecutionTraceRecord): void;
  loadExecutionTraces(domain: string, tenantId?: string): ExecutionTraceRecord[];
  saveEffectHandlerState(domain: string, state: EffectHandlerEvolutionState): void;
  loadEffectHandlerStates(domain: string): EffectHandlerEvolutionState[];
  saveRevocation(domain: string, record: PersistedRevocationRecord): void;
  loadRevocations(domain: string): PersistedRevocationRecord[];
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
  saveObservation<TState>(obs: ExecutionObservation<TState>): void;
  loadObservations<TState>(domain: string): ExecutionObservation<TState>[];
  saveCandidate(candidate: CrystallizationCandidate): void;
  loadCandidates(domain: string): CrystallizationCandidate[];
  saveAction(action: CrystallizedAction): void;
  loadActions(domain: string): CrystallizedAction[];
  saveWatermark(record: FencingWatermarkRecord): void;
  loadWatermarks(domain: string): FencingWatermarkRecord[];
  saveLesson(lesson: VeteranLesson): void;
  loadLessons(domain: string): VeteranLesson[];
  saveTool(tool: CanonicalReadOnlyTool): void;
  loadTools(domain: string): CanonicalReadOnlyTool[];
  saveSkill(skill: ConsolidatedSkillPack): void;
  loadSkills(domain: string): ConsolidatedSkillPack[];
  saveHoldoutEpoch(epoch: BurnableHoldoutEpoch): void;
  loadHoldoutEpochs(domain: string): BurnableHoldoutEpoch[];
  saveExecutionTrace(trace: ExecutionTraceRecord): void;
  loadExecutionTraces(domain: string, tenantId?: string): ExecutionTraceRecord[];
  saveEffectHandlerState(domain: string, state: EffectHandlerEvolutionState): void;
  loadEffectHandlerStates(domain: string): EffectHandlerEvolutionState[];
  saveRevocation(domain: string, record: PersistedRevocationRecord): void;
  loadRevocations(domain: string): PersistedRevocationRecord[];
  appendRuleApproval(record: RuleApprovalRecord, expectedLatestSeq: number): boolean;
  loadLatestRuleApproval(scope: string): RuleApprovalRecord | undefined;
  latestRuleApprovalSeq(scope: string): number;
  loadLegacyOutboxEffects(domain: string, tenantId: string, toolName: string, matchValue?: string): OutboxEffectRecord[];
  readonly dbPath: string;
  getTableColumns(table: string): string[];
  close(): void;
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

export declare class StateKernel<TState = unknown> {
  readonly driver: StateDriver<TState>;
  readonly store: KernelStore;
  constructor(options: StateKernelOptions<TState>);
  getAgentContext(
    actor: ActorContext,
    taskHint?: { goal?: string; params?: Record<string, unknown>; sessionId?: string; includeCanary?: boolean },
  ): Promise<AgentKernelContext<TState>>;
  evolveState(options: EvolveStateOptions & { expectedBaseVersion?: number }): Promise<KernelTransaction<TState>>;
  fulfill(options: FulfillOptions<TState>): Promise<FulfillResult<TState>>;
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
  options?: InferFieldLabelsOptions,
): InferredFieldLabelsResult;
export declare function emitAlangSpecFromDeclarativeRule(options: {
  moduleName?: string;
  ruleName?: string;
  spec: DeclarativeRuleSpec;
  sampleState?: unknown;
}): string | null;
export declare function executeIsolatedTransform<TState = unknown>(
  request: IsolatedTransformRequest<TState>,
): Promise<IsolatedTransformResult<TState>>;
export declare function probeSandboxCoexistence(options?: ProbeSandboxOptions): Promise<SandboxCompatibilityReport>;
export declare class UntrustedPayloadVault {
  [key: string]: unknown;
}
export declare function sanitizeStateForPrivilegedPlanner(...args: unknown[]): unknown;
export declare function runQuarantinedExtraction(...args: unknown[]): Promise<unknown>;
export declare function createOpenAICompatiblePlanner<TState = unknown>(options: OpenAICompatiblePlannerOptions): KernelPlanner<TState>;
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
} from './firewall.js';

export declare const STATE_LOOP_MCP_SERVER_NAME: string;
export declare const STATE_LOOP_MCP_SERVER_VERSION: string;
export declare const DEFAULT_MCP_PROTOCOL_VERSION: string;

export declare class StateLoopMcpServer {
  constructor(options?: StateLoopMcpServerOptions);
  handleMessage(req: McpJsonRpcRequest | McpJsonRpcRequest[]): Promise<McpJsonRpcResponse | McpJsonRpcResponse[] | null>;
  reviewRules(workspaceDir?: string): Promise<RulesReview>;
  approveRules(review: RulesReview, approvedBy: string): Promise<RuleApprovalRecord>;
  closeAll(): Promise<void>;
}

export declare function createStateLoopMcpServer(options?: StateLoopMcpServerOptions): StateLoopMcpServer;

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
  static compileFromSource(name: string, source: string, options?: CompileAlangOptions): Promise<AlangRulePack>;
  static compileFromFile(filePath: string, options?: CompileAlangOptions): Promise<AlangRulePack>;
  static readSpecContent(specPath: string, baseDir: string): Promise<AlangSpecContent>;
  static compileFromContent(
    name: string,
    content: AlangSpecContent,
    options: Omit<CompileAlangOptions, 'name' | 'outDir'> & { baseDir: string },
  ): Promise<AlangRulePack>;
  static loadWithFarkasFallback(
    filePath: string,
    certificates: AlangProofCertificate[],
    options?: CompileAlangOptions,
  ): Promise<AlangRulePack>;
  checkRule(unitName: string, input: Record<string, unknown>): { ok: true } | { ok: false; errors: string[] };
  runTransform(
    unitName: string,
    input: Record<string, unknown>,
  ): { ok: true; value: Record<string, unknown> } | { ok: false; errors: string[] };
  getLoadedSpec(baseDir: string): AlangSpecContent;
  dispose(): Promise<void>;
  [key: string]: unknown;
}

export declare function distillLessonsToAlang(options: DistillLessonsOptions): Promise<HardeningProposalReport>;
export declare function computeFileSha256(filePath: string): Promise<string>;
export declare function invokeAttestedBridge(
  spec: AttestedExternalBridgeSpec,
  stdinPayload: Record<string, unknown>,
  options?: {
    allowedExecutables?: string[];
    requireAllowedExecutables?: boolean;
    requireScriptPinning?: boolean;
    env?: Record<string, string>;
  },
): Promise<ExternalBridgeResult>;
export declare function verifyCapabilityToken(token: CapabilityToken, options?: VerifyCapabilityOptions): void;
`;

const EVOLUTION_DTS = `// Type declarations for "state-loop/evolution" (zero-dependency, standard tsc compatible)
import type { StateKernel } from './core.js';
export declare function createBatchGroundedValidator<TState = unknown>(options: BatchGroundedValidatorOptions<TState>): StateValidator<TState>;
export declare function exportActiveSkillPackToDir(
  pack: ConsolidatedSkillPack,
  outDir: string,
  options?: ExportSkillPackOptions,
): Promise<ExportSkillPackResult>;
export declare function importSkillDirAsApprenticeship<TState>(
  kernel: StateKernel<TState>,
  actor: ActorContext,
  skillDir: string,
  options?: ImportSkillDirOptions,
): Promise<ImportSkillDirResult>;
export declare function executeReadOnlyToolWithWitness<TState = unknown, TResult = unknown>(
  request: SSIReadOnlyToolRequest<TState>,
): Promise<VerifiedExecutionEnvelope<TResult>>;
export declare function executeTransformWithSSIWitness<TState = unknown>(
  request: SSITransformRequest<TState>,
): Promise<VerifiedExecutionEnvelope<TState>>;
`;

const RUNNER_DTS = `// Type declarations for "state-loop/runner" (zero-dependency, standard tsc compatible)
export declare function createTransformRunnerServer(options?: TransformRunnerOptions): TransformRunnerServer;
export declare class HttpStateDriver<TState = unknown> {
  readonly domain: string;
  constructor(options: Record<string, unknown>);
  [key: string]: unknown;
}
export declare function createRemoteDomainValidator<TState = unknown>(options: RemoteDomainValidatorOptions): StateValidator<TState>;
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

/**
 * Single source of truth for class constructor parameter declarations (including auto-synced classes);
 * verified one-by-one against source by typecheck/dist-parity.ts.
 * null means the source constructor is private.
 */
const CONSTRUCTOR_PARAMS: Record<string, string | null> = {
  ActionIntegrityError: 'actionId: string, actionName: string, message?: string',
  ActionRegistry: '',
  AlangBusBridge: 'options?: AlangBusBridgeOptions',
  AlangBusError: 'code: string, message: string, rawBody?: unknown',
  AlangCASClient: 'storeDir?: string, alangBinary?: string',
  AlangRulePack: null,
  AlangVerificationError: 'fileOrName: string, diagnostics: AlangDiagnostic[], rawOutput?: string',
  BurnableHoldoutPool: '',
  CapabilityRevocationRegistry: '',
  CapabilitySecurityError: 'code: CapabilityErrorCode, message: string',
  EpistemicSecurityError: 'code: EpistemicErrorCode, message: string',
  ExternalBridgeError: 'code: ExternalBridgeErrorCode, bridgeId: string, message: string',
  FlowTransitionError: 'flowError: string, ruleErrors?: string[], hint?: string',
  HttpStateDriver: 'options: HttpStateDriverOptions<TState>',
  InMemoryKernelStore: '',
  InMemoryRunStore: '',
  InMemoryStateDriver: 'options: InMemoryStateDriverOptions<TState>',
  LedgerMigrationError: "code: 'E_LEDGER_SCHEMA_TOO_NEW' | 'E_LEDGER_MIGRATION_FAILED', message: string",
  LessonRegistry: '',
  LifecycleGateError: 'error: string, ruleErrors?: string[], state?: string',
  LiveSampleStore: 'storeDir?: string',
  MonotonicFencingSequencer: '',
  NarrativeReportAdapter: 'metrics?: NarrativeMetricRow[]',
  PatternObserver: 'options?: PatternObserverOptions',
  PermissionDeniedError: 'userId: string, requiredPermission: string, message?: string',
  RecipeRegistry: 'storeDir?: string',
  ReconciliationJsonAdapter: 'bankEntries?: ReconciliationEntry[], ledgerEntries?: ReconciliationEntry[]',
  RemoteTransportError: 'code: string, message: string, details: { endpoint: string; statusCode?: number; responseBody?: unknown }',
  RemoteVersionConflictError:
    'message: string, details?: { expectedVersion?: number; actualVersion?: number; expectedRevisionTag?: string; actualRevisionTag?: string }',
  RunNotFoundError: 'runId: string',
  SSIZeroCapabilityWorkerPool: 'maxIdlePerBucket?: number, maxTotalIdle?: number',
  SandboxIntegrityError: 'details: string[]',
  SandboxRunner: null,
  SkillPortabilityError: 'code: SkillPortabilityErrorCode, message: string',
  SkillRegistry: '',
  SqliteKernelStore: 'dbPath: string',
  SqliteRunStore: 'dbPath: string',
  StaleFencingTokenError: 'scope: string, incomingToken: number, lastSeenToken: number',
  StateLoopEngine: 'options: StateLoopEngineOptions',
  TenantIsolationError: 'message: string',
  ToolIntegrityError: 'toolId: string, toolName: string, message?: string',
  ToolRegistry: 'options?: ToolRegistryOptions',
  UntrustedPayloadVault: '',
  WasmReflexPool: '',
  ZeroCapabilityWorkerPool: 'maxIdlePerBucket?: number, maxTotalIdle?: number',
};

function withConstructors(dts: string): string {
  return dts.replace(/(export declare class (\w+)[^\n]*\{)([\s\S]*?)(\n\})/g, (all, head: string, name: string, body: string, tail: string) => {
    if (!Object.hasOwn(CONSTRUCTOR_PARAMS, name)) return all;
    const params = CONSTRUCTOR_PARAMS[name];
    const rest = body.replace(/\n  (?:private )?constructor\([\s\S]*?\);(?=\n|$)/g, '');
    const line = params === null ? '  private constructor();' : `  constructor(${params});`;
    return `${head}${rest}\n${line}${tail}`;
  });
}

/** Extract all declared or named re-exported value-level symbol names from a .d.ts source. */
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
    throw new Error('Building dist/*.mjs requires Node.js >= 24 (built-in node:module stripTypeScriptTypes)');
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

    // Preserve leading shebang and normalize to Unix LF (\n) to avoid env: 'node\r' errors on Linux/macOS when packed on Windows.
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

  // Emit standard TypeScript .d.ts declarations with no .ts extensions and no @types/node dependency,
  // and run automatic Runtime Export Parity syncing + fail-closed phantom declaration checks against each built dist/*.mjs.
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

  // Interfaces and types are copied verbatim from source (see dts-types.ts); each entry re-exports only what its source exports.
  const sources = loadSources(ROOT_DIR, SOURCE_DIRS);
  const typesDts = renderTypesDts(sources, './index.js');
  writeFileSync(join(DIST_DIR, 'src', 'types.d.ts'), typesDts, 'utf8');
  const typeNames = [...typesDts.matchAll(/^export (?:interface|type) (\w+)/gm)].map((m) => m[1]!);

  // Track the canonical declaration owner (entries/<id>.js) for each value export to prevent TS2308 conflicts from export *.
  const canonicalOwnerBySymbol = new Map<string, string>();
  const allSubpathCoveredSymbols = new Set<string>();
  let autoAddedCount = 0;

  for (const item of dtsEntries) {
    const modUrl = pathToFileURL(join(DIST_DIR, item.mjsFile)).href;
    const mod = (await import(modUrl)) as Record<string, unknown>;
    const runtimeKeys = Object.keys(mod).filter((k) => k !== 'default' && k !== '__esModule').sort();
    const runtimeKeySet = new Set(runtimeKeys);

    const { declaredHere, reexportedHere } = extractDeclaredValueExports(item.baseContent);

    // 1. Fail-closed phantom declaration check: every hand-written value export in .d.ts must exist at runtime.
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

    // 2. Auto-fill any missing runtime exports to achieve 100% Runtime Export Parity.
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

    const declared = withConstructors(
      `${item.baseContent.trimEnd()}${extraLines.length > 0 ? `\n${extraLines.join('\n')}` : ''}`,
    );
    const withTypes = withSourceTypes(
      declared,
      typeNames,
      [...exportedTypes(sources, item.dtsFile.replace(/\.d\.ts$/, '.ts')).keys()],
      item.isFullIndex ? './types.js' : '../types.js',
    );
    const normalized = `${withTypes.trimEnd()}\n`.replace(/\r\n?/g, '\n');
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
