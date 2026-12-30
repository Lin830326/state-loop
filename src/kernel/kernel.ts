import { createHash, randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { isDeepStrictEqual } from 'node:util';
import { assertPermission, hasPermission } from '../core/adapter.ts';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type {
  AssetLifecycleState,
  BurnableHoldoutEpoch,
  CanonicalReadOnlyTool,
  ConsolidatedSkillPack,
  CusumDriftState,
  DeclassifierSchema,
  DeterministicExecutionEnv,
  DualSecurityLabel,
  EProcessState,
  FieldLabelMap,
  QuarantinedExtractionResult,
  ThresholdoutVerdict,
  VerificationSovereigntyClass,
  VerifiedExecutionEnvelope,
} from './aesa-types.ts';
import { AlangCASClient } from './alang-pack.ts';
import type {
  AlangMemoryEvolutionReport,
  AlangRulePack,
  AlangWorldEvolutionReport,
} from './alang-pack.ts';
import { redactedErrorText, redactedIssueSummary, redactIssues } from './agent-redaction.ts';
import { assertCleanTextField, distillExemplarsPipeline } from './apprenticeship.ts';
import type { LearnFromExemplarsOptions, LearnFromExemplarsReport } from './apprenticeship.ts';
import {
  BurnableHoldoutPool,
  SkillRegistry,
  ToolRegistry,
  createInitialCusum,
  createInitialEProcess,
  updateCusum,
  updateEProcess,
} from './assets.ts';
import {
  consolidateSkillsOffline,
  selectNonConflictingSkills,
} from './causal-sleep.ts';
import type { CausalAssetAttribution, ExecutionTraceRecord } from './causal-sleep.ts';
import {
  UntrustedPayloadVault,
  runQuarantinedExtraction,
  sanitizeStateForPrivilegedPlanner,
} from './dual-llm.ts';
import {
  ExternalBridgeError,
  invokeAttestedBridge,
  verifyBridgeScriptAttestation,
} from './external-bridge.ts';
import type { AttestedExternalBridgeSpec } from './external-bridge.ts';
import { computeCanonicalDigest, executeReadOnlyToolWithWitness } from './ssi-runtime.ts';
import {
  CapabilityRevocationRegistry,
  CapabilitySecurityError,
  MonotonicFencingSequencer,
  signDetachedEd25519,
  verifyCapabilityToken,
} from './capability.ts';
import type { CapabilityToken } from './capability.ts';
import { EpistemicSecurityError, promoteQuorum } from './epistemic.ts';
import type { EpistemicLevel } from './epistemic.ts';
import {
  LessonRegistry,
  computeLessonFingerprint,
  distillActionFallbackLesson,
  distillSelfHealLesson,
} from './lessons.ts';
import {
  ActionRegistry,
  PatternObserver,
  computeStateDiffPaths,
  normalizeTransformCode,
  verifyRegressionSuite,
} from './observer.ts';
import { WasmReflexPool, executeIsolatedTransform } from './runtime.ts';
import {
  extractGoalKeywords,
  selectActionByIntent,
} from './crystallization-engine.ts';
import {
  handleModelEpochUpgrade,
  resolveSkillProbationInEngine,
  resolveToolProbationInEngine,
  runProbationAblationInEngine,
  type EvolutionEngineContext,
} from './evolution-engine.ts';
import {
  computeFullRulePacksDigest,
  computeRulePacksDigest,
  detectUntrustedTaintLaundering,
  matchAllNonRetryableErrorCodes,
  setValueAtDotPath,
  shouldSampleCanary,
} from './security-engine.ts';
import {
  DISPATCH_LEASE_EXPIRED,
  commitOutcomeUnknown,
  compensationsOf,
  decisionRefusal,
  entityKeyFor,
  findUnclearRollbackTx,
  isAbandonedDispatch,
  keepRenewing,
  persistCommittedTransactionAtomically,
  txRevision,
  type TxAction,
} from './tx-engine.ts';
import { InMemoryKernelStore, SqliteKernelStore, computeCodeDigest } from './store.ts';
import type { KernelStore } from './store.ts';
import { SqliteStateDriver } from './sqlite-driver.ts';
import { InMemoryStateDriver, RemoteVersionConflictError } from './types.ts';
import type {
  AgentKernelContext,
  AlangFlowContextShape,
  AlangFlowPolicy,
  CrystallizationCandidate,
  CrystallizationMode,
  CrystallizedAction,
  EffectDispatchReport,
  EffectExtractor,
  EffectHandler,
  EffectHandlerEvolutionState,
  EpistemicInputEnvelope,
  EvolveRulePacksReport,
  ExecutionObservation,
  FulfillResult,
  FulfillTelemetryReport,
  KernelEpistemicPolicy,
  KernelGovernanceMode,
  KernelPlanner,
  KernelTransaction,
  OutboxEffectRecord,
  OutboxStatus,
  PlannerFailureFeedback,
  ProbationAblationCase,
  ProbationAblationReport,
  RecordLessonOptions,
  RevalidationReport,
  RuntimeLimits,
  StateDriver,
  StateSnapshot,
  StateValidator,
  VersionedEffectHandlerRegistration,
  VeteranLesson,
  WasmReflexRegistrationOptions,
} from './types.ts';

interface VersionedEffectHandlerEntry {
  effectName: string;
  handlerId: string;
  version: string;
  lifecycleState: AssetLifecycleState;
  bridgeSpec?: AttestedExternalBridgeSpec;
  execute: EffectHandler['execute'];
  compensate?: EffectHandler['compensate'];
  eProcess: EProcessState;
  cusum: CusumDriftState;
  cusumOptions?: { baselineRate?: number; degradedRate?: number; alarmThreshold?: number };
  invocations: number;
  successes: number;
  failures: number;
  registeredAt: string;
  updatedAt: string;
}

/** Compare states in their persisted JSON form (ignoring undefined and key order) */
function toJsonValue(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value ?? null));
}

/** Concurrent transaction conflict: draft base version is stale and must be rebased first */
export class StaleTransactionError extends Error {
  readonly code = 'TX_STALE_BASE_VERSION';
  readonly txId: string;
  readonly expectedBaseVersion: number;
  readonly actualVersion: number;

  constructor(txId: string, expectedBaseVersion: number, actualVersion: number, detail?: string) {
    super(
      `Transaction ${txId} base version is stale (${detail ?? `expected v${expectedBaseVersion}, current state is v${actualVersion}`}); call rebaseTransaction() first`,
    );
    this.name = 'StaleTransactionError';
    this.txId = txId;
    this.expectedBaseVersion = expectedBaseVersion;
    this.actualVersion = actualVersion;
  }
}

/**
 * Transaction decision or rollback could not be completed; code is one of:
 * TX_NOT_STAGED / TX_ALREADY_DECIDED / TX_CONCURRENT_UPDATE / TX_COMMIT_IN_PROGRESS / TX_COMMIT_OUTCOME_UNKNOWN /
 * E_AGENT_APPROVAL_FORBIDDEN / E_ROLLBACK_UNRECORDED
 */
export class TransactionDecisionError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'TransactionDecisionError';
    this.code = code;
  }
}

const isOutcomeUnknown = (err: unknown): boolean =>
  err instanceof TransactionDecisionError && err.code === 'TX_COMMIT_OUTCOME_UNKNOWN';

/** Never treat an unknown commit outcome as a normal failure: retrying could apply the same change twice */
function unknownOutcomeError(tx: KernelTransaction<unknown>, err: unknown): TransactionDecisionError {
  const reason = err instanceof Error ? err.message : String(err);
  return new TransactionDecisionError(
    'TX_COMMIT_OUTCOME_UNKNOWN',
    `TX_COMMIT_OUTCOME_UNKNOWN: transaction ${tx.txId} started committing without returning a result; the change may already have taken effect. Check current state before retrying: ${reason}`,
    { cause: err },
  );
}

/** Lease duration for a commit claim (auto-renewed while committing) */
const COMMIT_CLAIM_MS = 60_000;

/** Error thrown when an A-Lang custom multi-stage state machine denies a transition */
export class FlowTransitionError extends Error {
  readonly code = 'ALANG_FLOW_TRANSITION_DENIED';
  readonly flowError: string;
  readonly ruleErrors: string[];

  constructor(flowError: string, ruleErrors: string[] = [], hint = '') {
    const suffix = (ruleErrors.length > 0 ? ` (${ruleErrors.join(', ')})` : '') + hint;
    super(`A-Lang flow gate denied transition: ${flowError}${suffix}`);
    this.name = 'FlowTransitionError';
    this.flowError = flowError;
    this.ruleErrors = ruleErrors;
  }
}

export interface StateKernelOptions<TState = unknown> {
  driver: StateDriver<TState>;
  governanceMode: KernelGovernanceMode;
  rulePacks?: AlangRulePack[];
  validators?: StateValidator<TState>[];
  crystallizationMode?: CrystallizationMode;
  crystallizationThreshold?: number;
  runtimeLimits?: RuntimeLimits;
  store?: KernelStore;
  /** If store is omitted and dbPath is given, automatically creates a SqliteKernelStore for persistent memory across restarts */
  dbPath?: string;
  /**
   * Allow InMemoryStateDriver with a persistent store (default: false). Only safe for single-process
   * usage that only wants to persist lessons/actions; concurrent multi-process writes will silently lose commits.
   */
  allowVolatileState?: boolean;
  /** Required when governanceMode === 'alang_flow'; defines the custom .alang flow and permission mapping */
  flowPolicy?: AlangFlowPolicy<TState>;
  /** Extracts external side effects to enqueue in the Transactional Outbox after a formal commit */
  effectExtractor?: EffectExtractor<TState>;
  /** 5-tier epistemic security lattice policy (defaults to blocking unpromoted untrusted / claim inputs) */
  epistemicPolicy?: KernelEpistemicPolicy;
  /** Optional persistent CAS store directory (for evolveRulePacks to write RFC-6962 transparency audit trees) */
  casStoreDir?: string;
  /** Auto-distill veteran lessons after fulfill() self-healing or action fallback succeeds (default: true) */
  autoDistillLessons?: boolean;
  /** Max veteran lessons injected per getAgentContext() call (default: 5; set 0 to disable) */
  maxLessonsInContext?: number;
  /** Max non-conflicting skill packs injected per getAgentContext() call (default: 3) */
  maxSkillsInContext?: number;
  /** Distinct session/task thresholds required to promote read-only tools to qualifying (default: 3 each) */
  toolPromotionThreshold?: { minDistinctSessions?: number; minDistinctTasks?: number };
  /** Field-level dual security lattice label map (used by runReadOnlyTool and getAgentContext CaMeL sanitization) */
  fieldLabels?: FieldLabelMap;
  /** Optional dynamic field label resolver (applies CaMeL Vault masking as new external text fields appear in initially empty arrays) */
  fieldLabelsResolver?: (state: TState) => FieldLabelMap;
  /** Deterministic online traffic split ratio for canary_active assets (0..1, default: 0.2; set 0 to disable) */
  canaryTrafficRatio?: number;
  /** Automatically record ExecutionTrace and report skill/tool outcomes when fulfill() finishes (default: true) */
  autoTelemetry?: boolean;
  /** Current model epoch label (default: 'epoch-default'; updated automatically by onModelEpochUpgraded) */
  currentModelEpoch?: string;
  /** Automatically enable CaMeL dual-domain sanitization in getAgentContext() when fieldLabels has untrusted fields (default: true) */
  sanitizeUntrustedInContext?: boolean;
  /** Default 0-Token Action matching strategy in fulfill() when no custom actionMatcher is provided (default: 'exact_name'; also supports 'param_keys_unique' and 'intent_and_param_keys') */
  actionMatchStrategy?: 'exact_name' | 'param_keys_unique' | 'intent_and_param_keys';
  /**
   * Optional: when a crystallized action falls back to the slow path for a long-tail input and self-heals,
   * automatically supersede it in place if the new code passes strict regression over all historical + new observations (default: false).
   */
  autoSupersedeOnFallback?: boolean;
  /** Optional: allowlist of executable names for Tier-2 external deterministic CLI bridges */
  allowedBridgeExecutables?: string[];
  /**
   * Optional: input-redline validation error codes that cannot be fixed by rewriting transform code.
   * When all error-level issues fall within this set, fulfill() fast-fails immediately (0-Token on fast path)
   * instead of wasting retries in the planner loop.
   */
  nonRetryableErrorCodes?: string[];
  /** Outbox dispatch lease duration in ms (default: 30000, min: 100); auto-renewed during dispatch */
  outboxLeaseMs?: number;
}

export interface EvolveStateOptions {
  actor: ActorContext;
  goal: string;
  /** Pure transform function expression (state, params, actions) => nextState */
  transformCode: string;
  params?: Record<string, unknown>;
  tokensUsed?: number;
  /** Optional epistemic security level and subjective logic opinion for external input (unpromoted taint is blocked) */
  epistemicInput?: EpistemicInputEnvelope;
  /** Optional monotonic fencing token supplied by caller (throws E_STALE_FENCING_TOKEN if <= current watermark) */
  fencingToken?: number;
}

export interface InvokeActionOptions {
  name: string;
  actor: ActorContext;
  params?: Record<string, unknown>;
  goal?: string;
  fencingToken?: number;
  epistemicInput?: EpistemicInputEnvelope;
  /** Version read by caller; throws StaleTransactionError if main state has advanced */
  expectedBaseVersion?: number;
}

export interface FulfillOptions<TState = unknown> {
  actor: ActorContext;
  goal: string;
  params?: Record<string, unknown>;
  /** Explicitly specify a preferred Action name to try first */
  preferredAction?: string;
  /** Custom matcher selecting which 0-Token Action to try first for a given goal and params */
  actionMatcher?: (input: {
    goal: string;
    params: Record<string, unknown>;
    actions: CrystallizedAction[];
  }) => CrystallizedAction | undefined;
  /** Emergent slow-path planner (invoked when no Action matches or when an Action hits a boundary error) */
  planner?: KernelPlanner<TState>;
  /** Maximum self-healing attempts (default: 3) */
  maxAttempts?: number;
  /** Optional epistemic security level and subjective logic opinion for external input */
  epistemicInput?: EpistemicInputEnvelope;
  /** Optional monotonic fencing token */
  fencingToken?: number;
  /** Optional session ID (used for deterministic canary routing and execution trace tracking) */
  sessionId?: string;
  /** Optional: read-only tool IDs already run by the host before calling fulfill() (included in causal attribution and CUSUM/e-Process telemetry) */
  usedToolIds?: string[];
  /** Optional: override whether to record ExecutionTrace and report skill/tool outcomes for this call */
  recordTelemetry?: boolean;
  /** Optional: allow this task to participate in canary_active asset traffic splitting (default: true) */
  includeCanary?: boolean;
  /** Optional: override canary traffic split ratio for this call (0..1) */
  canaryTrafficRatio?: number;
  /** Optional: override CaMeL sanitization of untrusted fields in context for this call */
  sanitizeUntrusted?: boolean;
  /** Optional: override 0-Token Action matching strategy for this call ('exact_name', 'param_keys_unique', or 'intent_and_param_keys') */
  actionMatchStrategy?: 'exact_name' | 'param_keys_unique' | 'intent_and_param_keys';
  /** Optional: override in-place superset regression upgrade after fallback self-healing */
  autoSupersedeOnFallback?: boolean;
  /** Optional: override non-retryable input-redline error codes for this call (pass [] to disable fast-fail) */
  nonRetryableErrorCodes?: string[];
  /** Optional: skip automatic 0-Token Action matching (prevents param_keys_unique from intercepting an explicit custom transformCode) */
  skipActionFastPath?: boolean;
  /** Optional: expected base version for atomic optimistic locking (throws StaleTransactionError on concurrent writes) */
  expectedBaseVersion?: number;
}

/**
 * Embedded software governance kernel (StateKernel):
 *   - 4 logic-safety pillars: RBAC/RLS permissions, transaction isolation (Draft + optimistic lock/Rebase), A-Lang rules/flows, version rollback
 *   - Layer-5 runtime fence: ZeroCapabilityRuntime (no fs, no network, no process, timeout & memory caps)
 *   - Persistent memory & safe egress: SqliteKernelStore + Transactional Outbox idempotent retry & compensation
 *   - Dual-loop self-healing entry: fulfill() tries 0-Token Actions first, falling back to the Planner loop on miss or boundary failure
 */
export class StateKernel<TState = unknown> {
  readonly driver: StateDriver<TState>;
  readonly governanceMode: KernelGovernanceMode;
  readonly observer: PatternObserver;
  readonly actionRegistry: ActionRegistry;
  readonly lessonRegistry = new LessonRegistry();
  readonly toolRegistry: ToolRegistry;
  readonly skillRegistry = new SkillRegistry();
  readonly holdoutPool = new BurnableHoldoutPool();
  readonly autoDistillLessons: boolean;
  readonly maxLessonsInContext: number;
  readonly maxSkillsInContext: number;
  readonly fieldLabels?: FieldLabelMap;
  private readonly fieldLabelsResolver?: (state: TState) => FieldLabelMap;
  readonly canaryTrafficRatio: number;
  readonly autoTelemetry: boolean;
  readonly sanitizeUntrustedInContext: boolean;
  readonly actionMatchStrategy: 'exact_name' | 'param_keys_unique' | 'intent_and_param_keys';
  readonly autoSupersedeOnFallback: boolean;
  readonly allowedBridgeExecutables?: string[];
  readonly nonRetryableErrorCodes: ReadonlySet<string>;
  readonly runtimeLimits?: RuntimeLimits;
  readonly store: KernelStore;
  readonly flowPolicy?: AlangFlowPolicy<TState>;
  readonly effectExtractor?: EffectExtractor<TState>;
  readonly epistemicPolicy?: KernelEpistemicPolicy;
  readonly casStoreDir?: string;
  readonly fencingSequencer = new MonotonicFencingSequencer();
  readonly revocationRegistry = new CapabilityRevocationRegistry();
  readonly wasmPool = new WasmReflexPool();

  private rulePacksData: AlangRulePack[];
  private validatorsData: StateValidator<TState>[];
  private currentModelEpochData: string;
  private readonly transactions = new Map<string, KernelTransaction<TState>>();
  private readonly effectHandlers = new Map<string, EffectHandler>();
  private readonly versionedEffectHandlers = new Map<string, VersionedEffectHandlerEntry[]>();
  private readonly persistedEffectHandlerStates = new Map<string, EffectHandlerEvolutionState>();
  private readonly executionTraces: ExecutionTraceRecord[] = [];
  private txSeq = 0;
  private effectSeq = 0;
  private traceSeq = 0;
  private lastCasMerkleRoot = '';
  private readonly outboxLeaseMs: number;
  private readonly leaseHolderId = `kernel-${process.pid}-${randomBytes(6).toString('hex')}`;
  /** Rollbacks already applied in the driver whose ledger records failed to persist (non-revertible driver); flushed on next undo/rollback */
  private readonly pendingRollbacks = new Map<
    string,
    { targetVersion: number; version: number; restored: TState; write: () => void }
  >();

  constructor(options: StateKernelOptions<TState>) {
    if (options.governanceMode === 'alang_flow' && !options.flowPolicy) {
      throw new Error('flowPolicy is required when governanceMode is "alang_flow"');
    }
    this.outboxLeaseMs = options.outboxLeaseMs ?? 30_000;
    if (!Number.isInteger(this.outboxLeaseMs) || this.outboxLeaseMs < 100) {
      throw new Error('outboxLeaseMs must be an integer >= 100 ms');
    }
    this.driver = options.driver;
    this.governanceMode = options.governanceMode;
    this.flowPolicy = options.flowPolicy;
    this.effectExtractor = options.effectExtractor;
    this.epistemicPolicy = options.epistemicPolicy;
    this.casStoreDir = options.casStoreDir;
    this.rulePacksData = options.rulePacks ? [...options.rulePacks] : [];
    this.validatorsData = options.validators ? [...options.validators] : [];
    this.observer = new PatternObserver({
      threshold: options.crystallizationThreshold ?? 3,
      mode: options.crystallizationMode ?? 'suggest',
    });
    this.actionRegistry = new ActionRegistry();
    this.toolRegistry = new ToolRegistry(options.toolPromotionThreshold);
    this.autoDistillLessons = options.autoDistillLessons ?? true;
    this.maxLessonsInContext = Math.max(0, options.maxLessonsInContext ?? 5);
    this.maxSkillsInContext = Math.max(0, options.maxSkillsInContext ?? 3);
    this.fieldLabels = options.fieldLabels;
    this.fieldLabelsResolver = options.fieldLabelsResolver;
    this.canaryTrafficRatio = Math.min(1, Math.max(0, options.canaryTrafficRatio ?? 0.2));
    this.autoTelemetry = options.autoTelemetry ?? true;
    this.sanitizeUntrustedInContext = options.sanitizeUntrustedInContext ?? true;
    this.actionMatchStrategy = options.actionMatchStrategy ?? 'exact_name';
    this.autoSupersedeOnFallback = options.autoSupersedeOnFallback ?? false;
    this.allowedBridgeExecutables = options.allowedBridgeExecutables
      ? [...options.allowedBridgeExecutables]
      : undefined;
    this.nonRetryableErrorCodes = new Set(
      (options.nonRetryableErrorCodes ?? []).map((code) => code.trim()).filter(Boolean),
    );
    this.currentModelEpochData = options.currentModelEpoch ?? 'epoch-default';
    this.runtimeLimits = options.runtimeLimits;
    const persistentPath =
      options.store instanceof SqliteKernelStore
        ? options.store.dbPath
        : options.store
          ? undefined
          : options.dbPath;
    if (
      !options.allowVolatileState &&
      options.driver instanceof InMemoryStateDriver &&
      persistentPath &&
      persistentPath !== ':memory:'
    ) {
      throw Object.assign(
        new Error(
          'InMemoryStateDriver cannot be paired with a persistent store: concurrent multi-process writes will silently lose commits. Use SqliteStateDriver sharing the same store instead:\n' +
            '  const store = new SqliteKernelStore(dbPath);\n' +
            '  const driver = new SqliteStateDriver({ domain, store, initialState });\n' +
            '  new StateKernel({ driver, store, governanceMode });\n' +
            'Or use createGuardedKernel({ initialState, dbPath }). Pass allowVolatileState: true only if single-process and you only need persistent lessons/actions.',
        ),
        { code: 'E_VOLATILE_STATE_WITH_PERSISTENT_STORE' },
      );
    }
    this.store =
      options.store ??
      (options.dbPath ? new SqliteKernelStore(options.dbPath) : new InMemoryKernelStore());

    this.revocationRegistry.setPersistenceHook((record) => {
      this.store.saveRevocation?.(this.driver.domain, record);
    });

    try {
      this.hydrateFromStore();
    } catch (err) {
      this.store.close();
      throw err;
    }
  }

  get rulePacks(): AlangRulePack[] {
    return [...this.rulePacksData];
  }

  get validators(): StateValidator<TState>[] {
    return [...this.validatorsData];
  }

  get currentModelEpoch(): string {
    return this.currentModelEpochData;
  }

  /**
   * Read a driver snapshot uniformly (prefers async readSnapshot to support remote heterogeneous Systems of Record and multi-entity routing).
   */
  private async readDriverSnapshot(actor: ActorContext): Promise<StateSnapshot<TState>> {
    if (this.driver.readSnapshot) {
      return this.driver.readSnapshot(actor);
    }
    const version = this.driver.resolveCurrentVersion
      ? (await this.driver.resolveCurrentVersion(actor)).version
      : this.driver.getCurrentVersion();
    const state = await this.driver.readState(actor);
    return { state, version };
  }

  /**
   * Resolve the current remote/local version and optional revision tag (prefers async resolveCurrentVersion or readSnapshot).
   */
  private async resolveDriverVersion(
    actor: ActorContext,
  ): Promise<{ version: number; revisionTag?: string }> {
    if (this.driver.resolveCurrentVersion) {
      return this.driver.resolveCurrentVersion(actor);
    }
    if (this.driver.readSnapshot) {
      const snap = await this.driver.readSnapshot(actor);
      return { version: snap.version, revisionTag: snap.revisionTag };
    }
    return { version: this.driver.getCurrentVersion() };
  }

  private hydrateFromStore(): void {
    const domain = this.driver.domain;

    const savedVersions = this.store.loadVersions<TState>(domain);
    if (savedVersions.length > 0 && this.driver.restoreVersions) {
      this.driver.restoreVersions(savedVersions);
    } else {
      const currentVer = this.driver.getCurrentVersion();
      const initial = this.driver.getVersionState(currentVer);
      if (initial !== undefined) {
        this.store.saveVersion(domain, currentVer, initial);
      }
    }

    const savedActions = this.store.loadActions(domain);
    this.actionRegistry.hydrate(savedActions);

    const savedTxs = this.store.loadTransactions<TState>(domain);
    for (const tx of savedTxs) {
      this.transactions.set(tx.txId, tx);
    }
    this.txSeq = savedTxs.length;

    const savedObservations = this.store.loadObservations<TState>(domain);
    const savedCandidates = this.store.loadCandidates(domain);
    this.observer.hydrate(savedObservations, savedCandidates, savedActions);

    const savedOutbox = this.store.loadOutboxEffects(domain);
    this.effectSeq = savedOutbox.length;

    const savedWatermarks = this.store.loadWatermarks?.(domain) ?? [];
    for (const wm of savedWatermarks) {
      this.fencingSequencer.hydrateWatermark(
        `${wm.domain}::${wm.tenantId}`,
        wm.lastFencingToken,
      );
      if (wm.casMerkleRoot) {
        this.lastCasMerkleRoot = wm.casMerkleRoot;
      }
    }

    const savedLessons = this.store.loadLessons?.(domain) ?? [];
    this.lessonRegistry.hydrate(savedLessons);

    const savedTools = this.store.loadTools?.(domain) ?? [];
    this.toolRegistry.hydrate(savedTools);

    const savedSkills = this.store.loadSkills?.(domain) ?? [];
    this.skillRegistry.hydrate(savedSkills);

    const savedEpochs = this.store.loadHoldoutEpochs?.(domain) ?? [];
    this.holdoutPool.hydrate(savedEpochs);

    const savedTraces = this.store.loadExecutionTraces?.(domain) ?? [];
    this.executionTraces.length = 0;
    for (const trace of savedTraces) {
      this.executionTraces.push(trace);
    }
    this.traceSeq = savedTraces.length;

    const savedHandlerStates = this.store.loadEffectHandlerStates?.(domain) ?? [];
    this.persistedEffectHandlerStates.clear();
    for (const hs of savedHandlerStates) {
      this.persistedEffectHandlerStates.set(`${hs.effectName}::${hs.handlerId}`, hs);
    }

    const savedRevocations = this.store.loadRevocations?.(domain) ?? [];
    if (savedRevocations.length > 0) {
      this.revocationRegistry.hydrate(savedRevocations);
    }
  }

  private resolveEffectiveFieldLabels(state: TState): FieldLabelMap | undefined {
    const dynamic = this.fieldLabelsResolver?.(state);
    if (!dynamic && !this.fieldLabels) return undefined;
    const merged: FieldLabelMap = {
      ...(dynamic ?? {}),
      ...(this.fieldLabels ?? {}),
    };
    return Object.keys(merged).length > 0 ? merged : undefined;
  }

  /** Whether error details returned to the model must be redacted (when state has untrusted fields and sanitization is enabled) */
  hidesUntrustedDetail(state: TState, enabled = this.sanitizeUntrustedInContext): boolean {
    if (!enabled) return false;
    const labels = this.resolveEffectiveFieldLabels(state);
    return Boolean(labels) && Object.keys(labels!).length > 0;
  }

  /** Every state exposed to the model passes through here: raw untrusted fields move into untrustedVault, leaving opaque refs */
  sanitizeStateForAgent(
    state: TState,
    enabled = this.sanitizeUntrustedInContext,
  ): Pick<AgentKernelContext<TState>, 'state' | 'untrustedRefs' | 'untrustedVault'> {
    const labels = enabled ? this.resolveEffectiveFieldLabels(state) : undefined;
    if (!labels) return { state };
    const sanitized = sanitizeStateForPrivilegedPlanner(state, labels);
    if (sanitized.redactedRefs.length === 0) return { state };
    return {
      state: sanitized.sanitizedState as TState,
      untrustedRefs: sanitized.redactedRefs,
      untrustedVault: sanitized.vault,
    };
  }

  /**
   * Build the embedded Agent context:
   *   - Enables CaMeL dual-domain sanitization by default (moves untrusted raw values into untrustedVault)
   *   - Injects active + deterministic canary-sampled read-only tools and non-conflicting skill packs
   */
  async getAgentContext(
    actor: ActorContext,
    taskHint?: {
      goal?: string;
      params?: Record<string, unknown>;
      sessionId?: string;
      includeCanary?: boolean;
      canaryTrafficRatio?: number;
      sanitizeUntrusted?: boolean;
    },
  ): Promise<AgentKernelContext<TState>> {
    assertPermission(actor, 'snapshot:read');
    const { state: rawState, version: stateVersion } = await this.readDriverSnapshot(actor);

    const {
      state: exposedState,
      untrustedRefs,
      untrustedVault,
    } = this.sanitizeStateForAgent(rawState, taskHint?.sanitizeUntrusted);

    const rulesSource = this.rulePacksData.map((pack) => ({
      name: pack.name,
      source: pack.source,
    }));
    const availableActions = this.actionRegistry
      .list(this.driver.domain, actor.tenantId, false)
      .map((a) => ({
        name: a.name,
        description: a.description,
        paramKeys: a.paramKeys,
      }));
    const veteranLessons = this.lessonRegistry.rankForTask(this.driver.domain, actor.tenantId, {
      goal: taskHint?.goal,
      params: taskHint?.params,
      limit: this.maxLessonsInContext,
    });
    const recentObservationsCount = this.observer.listObservations(
      this.driver.domain,
      actor.tenantId,
    ).length;

    const actorPermSet = new Set(actor.permissions);
    const goalTokens = extractGoalKeywords(taskHint?.goal ?? '');
    const paramKeys = Object.keys(taskHint?.params ?? {}).sort();
    const effectiveCanaryRatio =
      (taskHint?.includeCanary ?? true)
        ? Math.min(1, Math.max(0, taskHint?.canaryTrafficRatio ?? this.canaryTrafficRatio))
        : 0;
    const canarySeed =
      taskHint?.sessionId ??
      `${actor.tenantId}::${actor.userId}::${taskHint?.goal ?? ''}::${paramKeys.join(',')}`;

    const hasToolPermission = (tool: CanonicalReadOnlyTool): boolean =>
      tool.securityLabel.confidentialityClearance.requiredPermissions.every((p) =>
        actorPermSet.has(p),
      );
    const hasSkillPermission = (skill: ConsolidatedSkillPack): boolean =>
      skill.securityLabel.confidentialityClearance.requiredPermissions.every((p) =>
        actorPermSet.has(p),
      );

    const activeTools = this.toolRegistry
      .listTools({ domain: this.driver.domain, tenantId: actor.tenantId, state: 'active' })
      .filter(hasToolPermission);
    const eligibleCanaryTools =
      effectiveCanaryRatio > 0
        ? this.toolRegistry
            .listTools({
              domain: this.driver.domain,
              tenantId: actor.tenantId,
              state: 'canary_active',
            })
            .filter(hasToolPermission)
        : [];
    const sampledCanaryTools = eligibleCanaryTools.filter((t) =>
      shouldSampleCanary(`tool:${canarySeed}:${t.toolId}`, effectiveCanaryRatio),
    );

    const availableReadOnlyTools = [...activeTools, ...sampledCanaryTools].map((t) => ({
      toolId: t.toolId,
      name: t.name,
      description: t.description,
      integrityLevel: t.securityLabel.integrityLevel,
      rlsScopeTag: t.securityLabel.confidentialityClearance.rlsScopeTag,
      lifecycleState: t.state as 'active' | 'canary_active',
    }));

    const activeSkillCandidates = this.skillRegistry.listSkills({
      domain: this.driver.domain,
      tenantId: actor.tenantId,
      state: 'active',
    });
    const eligibleCanarySkills =
      effectiveCanaryRatio > 0
        ? this.skillRegistry
            .listSkills({
              domain: this.driver.domain,
              tenantId: actor.tenantId,
              state: 'canary_active',
            })
            .filter(hasSkillPermission)
        : [];
    const sampledCanarySkills = eligibleCanarySkills.filter((s) =>
      shouldSampleCanary(`skill:${canarySeed}:${s.skillId}`, effectiveCanaryRatio),
    );

    const selectedSkills = selectNonConflictingSkills({
      skills: [...activeSkillCandidates, ...sampledCanarySkills],
      intentKeywords: goalTokens,
      paramKeys,
      maxSkills: this.maxSkillsInContext,
      actorPermissions: actor.permissions,
      tenantId: actor.tenantId,
      allowedStates: ['active', 'canary_active'],
    }).map((s) => ({
      skillId: s.skillId,
      name: s.name,
      canonicalSop: [...s.canonicalSop],
      boundActionIds: [...s.boundActionIds],
      boundToolIds: [...s.boundToolIds],
      boundLessonFingerprints: [...s.boundLessonFingerprints],
      lifecycleState: s.state as 'active' | 'canary_active',
    }));

    const hasCanaryCandidates =
      eligibleCanaryTools.length > 0 || eligibleCanarySkills.length > 0;
    const hasCanaryInjected =
      sampledCanaryTools.length > 0 ||
      selectedSkills.some((s) => s.lifecycleState === 'canary_active');

    const context: AgentKernelContext<TState> = {
      domain: this.driver.domain,
      actor,
      state: exposedState,
      stateVersion,
      rulesSource,
      availableActions,
      veteranLessons,
      recentObservationsCount,
    };
    if (availableReadOnlyTools.length > 0) {
      context.availableReadOnlyTools = availableReadOnlyTools;
    }
    if (selectedSkills.length > 0) {
      context.activeSkills = selectedSkills;
    }
    if (hasCanaryCandidates) {
      context.canaryCohort = hasCanaryInjected ? 'treatment' : 'control';
    }
    if (untrustedRefs && untrustedRefs.length > 0 && untrustedVault) {
      context.untrustedRefs = untrustedRefs;
      context.untrustedVault = untrustedVault;
    }
    return context;
  }

  /**
   * Run quarantined Q-LLM extraction and deterministic declassification over an untrustedVault from getAgentContext(),
   * ensuring data from untrusted fields passes closed-schema validation before promotion to grounded.
   */
  async extractDeclassifiedField<T = unknown>(options: {
    vault: UntrustedPayloadVault;
    refId: string;
    schema: DeclassifierSchema;
    verifiedBy: string;
    qLlmExtractor: (payload: {
      rawValue: unknown;
      schema: DeclassifierSchema;
    }) => Promise<unknown> | unknown;
    auditedAt?: string;
  }): Promise<QuarantinedExtractionResult<T>> {
    return runQuarantinedExtraction<T>(options);
  }

  getTransaction(txId: string): KernelTransaction<TState> | undefined {
    const persisted = this.store.loadTransactionById?.<TState>(txId);
    if (persisted && persisted.domain === this.driver.domain) {
      this.transactions.set(txId, persisted);
      return persisted;
    }
    return this.transactions.get(txId);
  }

  listTransactions(tenantId?: string): KernelTransaction<TState>[] {
    return Array.from(this.transactions.values()).filter(
      (tx) => !tenantId || tx.tenantId === tenantId,
    );
  }

  listActions(tenantId: string, includeInvalidated = false): CrystallizedAction[] {
    return this.actionRegistry.list(this.driver.domain, tenantId, includeInvalidated);
  }

  listCrystallizationCandidates(
    tenantId: string,
    status?: CrystallizationCandidate['status'],
  ): CrystallizationCandidate[] {
    return this.observer.listCandidates(this.driver.domain, tenantId, status);
  }

  /** Manually record a veteran lesson / operator guidance note (immediately active and persisted for this tenant) */
  recordLesson(options: RecordLessonOptions): VeteranLesson {
    if (
      !hasPermission(options.actor, 'state:commit') &&
      !hasPermission(options.actor, 'recipe:promote')
    ) {
      assertPermission(options.actor, 'state:commit');
    }
    const rawGuidance = options.guidance.replace(/\s+/g, ' ').trim();
    if (!rawGuidance) {
      throw new Error('Lesson guidance must not be empty');
    }
    const guidance = assertCleanTextField('guidance', rawGuidance);
    const triggerCodes =
      options.triggerCodes && options.triggerCodes.length > 0
        ? Array.from(new Set(options.triggerCodes.map((c) => c.trim()).filter(Boolean))).sort()
        : ['MANUAL_NOTE'];
    const paramKeys = Array.from(
      new Set((options.paramKeys ?? []).map((k) => k.trim()).filter(Boolean)),
    ).sort();
    const fingerprint = computeLessonFingerprint({
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
      kind: 'manual_note',
      triggerCodes,
      paramKeys,
      manualGuidance: guidance,
    });
    const lesson = this.lessonRegistry.upsert({
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
      fingerprint,
      kind: 'manual_note',
      triggerCodes,
      goalPattern: (options.goalPattern ?? '').replace(/\s+/g, ' ').trim(),
      paramKeys,
      guidance,
      resolvedDiffPaths: [],
      status: 'active',
      rulePackDigest: computeRulePacksDigest(this.rulePacksData),
    });
    this.store.saveLesson?.(lesson);
    return lesson;
  }

  /**
   * Domain-agnostic Apprenticeship Learning Loop (replicate -> understand -> learn -> apply):
   *   1. Source allowlist check + CaMeL UntrustedPayloadVault isolation for all external exemplar materials
   *   2. Privilegeless deconstructor distills structure, mechanisms, and lessons through a deterministic declassifier
   *   3. Writes structured VeteranLesson (kind = 'apprenticeship') after prompt-injection and secret-leak checks
   *   4. Optionally synthesizes a candidate ConsolidatedSkillPack entering Holdout -> Canary -> Active / CUSUM lifecycle
   */
  async learnFromExemplars(
    options: LearnFromExemplarsOptions,
  ): Promise<LearnFromExemplarsReport> {
    if (
      !hasPermission(options.actor, 'state:commit') &&
      !hasPermission(options.actor, 'recipe:promote')
    ) {
      assertPermission(options.actor, 'state:commit');
    }

    const defaultLabel: DualSecurityLabel = options.defaultLabel ?? {
      integrityLevel: 'grounded',
      confidentialityClearance: {
        tenantId: options.actor.tenantId,
        requiredPermissions: ['snapshot:read'],
        rlsScopeTag: 'global_schema_only',
      },
      provenanceDagRoot: createHash('sha256')
        .update(`${this.driver.domain}\0${options.actor.tenantId}\0apprenticeship`, 'utf8')
        .digest('hex'),
      ancestorSourceIds: [],
    };

    const rulePackDigest = computeRulePacksDigest(this.rulePacksData);
    const pipeline = await distillExemplarsPipeline({
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
      rulePackDigest,
      modelEpoch: this.currentModelEpochData,
      exemplars: options.exemplars,
      deconstructor: options.deconstructor,
      allowedSourceMatcher: options.allowedSourceMatcher,
      allowedArchetypes: options.allowedArchetypes,
      sensitiveLiterals: options.sensitiveLiterals,
      synthesizeSkillPack: options.synthesizeSkillPack,
      skillPackName: options.skillPackName,
      defaultLabel,
      sovereigntyClass: options.sovereigntyClass,
      goalPattern: options.goalPattern,
    });

    const distilledLessons: VeteranLesson[] = [];
    for (const draft of pipeline.lessonDrafts) {
      const saved = this.lessonRegistry.upsert(draft);
      this.store.saveLesson?.(saved);
      distilledLessons.push(saved);
    }

    if (pipeline.candidateSkillPack) {
      this.skillRegistry.registerSkill(pipeline.candidateSkillPack);
      this.store.saveSkill?.(pipeline.candidateSkillPack);
    }

    return {
      totalExemplars: options.exemplars.length,
      acceptedExemplarIds: pipeline.acceptedExemplarIds,
      rejectedExemplars: pipeline.rejectedExemplars,
      distilledLessons,
      ...(pipeline.candidateSkillPack ? { candidateSkillPack: pipeline.candidateSkillPack } : {}),
      isolatedRefCount: pipeline.isolatedRefCount,
    };
  }

  /** List veteran lessons accumulated for a tenant (defaults to active lessons only) */
  listLessons(tenantId: string, includeArchived = false): VeteranLesson[] {
    return this.lessonRegistry.list(this.driver.domain, tenantId, includeArchived);
  }

  /** Archive a stale veteran lesson so it is no longer injected into AgentKernelContext */
  archiveLesson(lessonId: string, actor: ActorContext): VeteranLesson {
    if (
      !hasPermission(actor, 'state:commit') &&
      !hasPermission(actor, 'state:approve') &&
      !hasPermission(actor, 'recipe:promote')
    ) {
      assertPermission(actor, 'state:commit');
    }
    const archived = this.lessonRegistry.archive(this.driver.domain, actor.tenantId, lessonId);
    if (!archived) {
      throw new Error(`Lesson not found for tenant ${actor.tenantId}: ${lessonId}`);
    }
    this.store.saveLesson?.(archived);
    return archived;
  }

  /** Export a compact low-token summary of veteran lessons (suitable for custom agent prompts) */
  exportLessonsCompact(tenantId: string, limit = 10): string {
    return this.lessonRegistry.formatCompact(this.driver.domain, tenantId, limit);
  }

  /** Register execute and compensate handlers for an external side effect (run by host; sandbox code never touches the outside world) */
  registerEffectHandler(effectName: string, handler: EffectHandler): void {
    this.effectHandlers.set(effectName, handler);
  }

  /**
   * Register a versioned external side-effect handler (100% compatible with registerEffectHandler):
   *   - Supports coexisting `active` baseline and `canary_active` candidate handlers for the same effectName
   *   - Canary successes advance e-Process (auto-promoting to active and superseding the previous active handler)
   *   - Canary failures advance resettable CUSUM (auto-quarantining on alarm and falling back to the active handler)
   */
  registerVersionedEffectHandler(
    effectName: string,
    registration: VersionedEffectHandlerRegistration,
  ): EffectHandlerEvolutionState {
    if (!effectName.trim()) {
      throw new Error('effectName must not be empty');
    }
    if (!registration.handlerId.trim()) {
      throw new Error('VersionedEffectHandlerRegistration.handlerId must not be empty');
    }
    if (registration.bridgeSpec && registration.bridgeSpec.capabilityMode !== 'outbox_effect') {
      throw new ExternalBridgeError(
        'BRIDGE_CAPABILITY_MISMATCH',
        registration.bridgeSpec.bridgeId,
        `Outbox handler can only bind a bridge spec with capabilityMode "outbox_effect" (got "${registration.bridgeSpec.capabilityMode}")`,
      );
    }

    const now = new Date().toISOString();
    const list = this.versionedEffectHandlers.get(effectName) ?? [];
    const persistKey = `${effectName}::${registration.handlerId}`;
    const savedState = !registration.resetEvolutionState
      ? this.persistedEffectHandlerStates.get(persistKey)
      : undefined;
    const restoredFromStore = Boolean(savedState && savedState.version === registration.version);

    if (!restoredFromStore) {
      for (const existing of list) {
        if (existing.handlerId === registration.handlerId) continue;
        if (
          registration.lifecycleState === 'active' &&
          existing.lifecycleState === 'active'
        ) {
          existing.lifecycleState = 'superseded';
          existing.updatedAt = now;
          this.persistEffectHandlerState(existing);
        } else if (
          registration.lifecycleState === 'canary_active' &&
          existing.lifecycleState === 'canary_active'
        ) {
          existing.lifecycleState = 'superseded';
          existing.updatedAt = now;
          this.persistEffectHandlerState(existing);
        }
      }
    }

    const entry: VersionedEffectHandlerEntry = {
      effectName,
      handlerId: registration.handlerId,
      version: registration.version,
      lifecycleState: restoredFromStore ? savedState!.lifecycleState : registration.lifecycleState,
      bridgeSpec: registration.bridgeSpec ? structuredClone(registration.bridgeSpec) : undefined,
      execute: registration.execute,
      compensate: registration.compensate,
      eProcess: restoredFromStore
        ? structuredClone(savedState!.eProcess)
        : createInitialEProcess(registration.eProcessOptions),
      cusum: restoredFromStore
        ? structuredClone(savedState!.cusum)
        : createInitialCusum(registration.cusumOptions),
      cusumOptions: registration.cusumOptions ? { ...registration.cusumOptions } : undefined,
      invocations: restoredFromStore ? savedState!.invocations : 0,
      successes: restoredFromStore ? savedState!.successes : 0,
      failures: restoredFromStore ? savedState!.failures : 0,
      registeredAt: restoredFromStore ? savedState!.registeredAt : now,
      updatedAt: restoredFromStore ? savedState!.updatedAt : now,
    };

    const existingIdx = list.findIndex((item) => item.handlerId === registration.handlerId);
    if (existingIdx >= 0) {
      list[existingIdx] = entry;
    } else {
      list.push(entry);
    }
    this.versionedEffectHandlers.set(effectName, list);
    return this.persistEffectHandlerState(entry);
  }

  private persistEffectHandlerState(
    entry: VersionedEffectHandlerEntry,
  ): EffectHandlerEvolutionState {
    const state = this.toEffectHandlerEvolutionState(entry);
    this.persistedEffectHandlerStates.set(`${entry.effectName}::${entry.handlerId}`, state);
    this.store.saveEffectHandlerState?.(this.driver.domain, state);
    return state;
  }

  /** Query evolution state (e-Process / CUSUM / lifecycle) of registered versioned Outbox handlers */
  getEffectHandlerStatus(effectName?: string): EffectHandlerEvolutionState[] {
    if (effectName !== undefined) {
      return (this.versionedEffectHandlers.get(effectName) ?? []).map((e) =>
        this.toEffectHandlerEvolutionState(e),
      );
    }
    const all: EffectHandlerEvolutionState[] = [];
    for (const entries of this.versionedEffectHandlers.values()) {
      for (const entry of entries) {
        all.push(this.toEffectHandlerEvolutionState(entry));
      }
    }
    return all;
  }

  private toEffectHandlerEvolutionState(
    entry: VersionedEffectHandlerEntry,
  ): EffectHandlerEvolutionState {
    return {
      effectName: entry.effectName,
      handlerId: entry.handlerId,
      version: entry.version,
      lifecycleState: entry.lifecycleState,
      hasBridgeSpec: Boolean(entry.bridgeSpec),
      ...(entry.bridgeSpec ? { bridgeId: entry.bridgeSpec.bridgeId } : {}),
      eProcess: structuredClone(entry.eProcess),
      cusum: structuredClone(entry.cusum),
      invocations: entry.invocations,
      successes: entry.successes,
      failures: entry.failures,
      registeredAt: entry.registeredAt,
      updatedAt: entry.updatedAt,
    };
  }

  private hasCompensatorForEffect(effectName: string): boolean {
    if (this.effectHandlers.get(effectName)?.compensate) return true;
    const versioned = this.versionedEffectHandlers.get(effectName) ?? [];
    return versioned.some(
      (entry) =>
        (entry.lifecycleState === 'active' || entry.lifecycleState === 'canary_active') &&
        Boolean(entry.compensate),
    );
  }

  listOutboxEffects(tenantId: string, status?: OutboxStatus): OutboxEffectRecord[] {
    return this.store.loadOutboxEffects(this.driver.domain, { tenantId, status });
  }

  /**
   * Unified task entry point (Action-First + self-healing loop):
   *   1. Matches and tries a crystallized 0-Token Action first (fast path)
   *   2. On miss or boundary violation, falls back to the Planner self-healing loop (read .alang -> write f() -> fix on feedback)
   */
  async fulfill(options: FulfillOptions<TState>): Promise<FulfillResult<TState>> {
    const startedAtMs = performance.now();
    const params = options.params ?? {};
    const maxAttempts = Math.max(1, options.maxAttempts ?? 3);
    const sessionId =
      options.sessionId ??
      `fulfill-${this.traceSeq + 1}-${createHash('sha256')
        .update(`${options.actor.tenantId}\0${options.goal}\0${Date.now()}`, 'utf8')
        .digest('hex')
        .slice(0, 8)}`;
    const activeActions = this.listActions(options.actor.tenantId, false);
    const nonRetryableSet: ReadonlySet<string> =
      options.nonRetryableErrorCodes !== undefined
        ? new Set(options.nonRetryableErrorCodes.map((code) => code.trim()).filter(Boolean))
        : this.nonRetryableErrorCodes;

    let matchedAction: CrystallizedAction | undefined;
    if (options.skipActionFastPath === true) {
      matchedAction = undefined;
    } else if (options.preferredAction) {
      matchedAction = activeActions.find((a) => a.name === options.preferredAction);
    } else if (options.actionMatcher) {
      matchedAction = options.actionMatcher({
        goal: options.goal,
        params,
        actions: activeActions,
      });
    } else {
      matchedAction = activeActions.find((a) => a.name === options.goal.trim());
      const strategy = options.actionMatchStrategy ?? this.actionMatchStrategy;
      if (
        !matchedAction &&
        (strategy === 'param_keys_unique' || strategy === 'intent_and_param_keys')
      ) {
        const incomingKeys = Object.keys(params).sort().join(',');
        if (incomingKeys.length > 0) {
          const sameKeyActions = activeActions.filter(
            (a) => [...a.paramKeys].sort().join(',') === incomingKeys,
          );
          if (strategy === 'param_keys_unique') {
            if (sameKeyActions.length === 1) {
              matchedAction = sameKeyActions[0];
            }
          } else if (sameKeyActions.length >= 1) {
            matchedAction = selectActionByIntent(options.goal, sameKeyActions);
          }
        }
      }
    }

    let fallbackReason: string | undefined;
    let lastFailedActionTx: KernelTransaction<TState> | undefined;

    if (matchedAction) {
      try {
        const tx = await this.invokeAction({
          name: matchedAction.name,
          actor: options.actor,
          params,
          goal: options.goal,
          fencingToken: options.fencingToken,
          epistemicInput: options.epistemicInput,
          expectedBaseVersion: options.expectedBaseVersion,
        });
        if (tx.status === 'committed' || tx.status === 'staged') {
          const telemetry = this.emitFulfillTelemetry({
            options,
            sessionId,
            success: true,
            stepsUsed: 1,
            latencyMs: Math.max(0, Math.round(performance.now() - startedAtMs)),
            usedActionIds: [matchedAction.actionId],
            usedToolIds: options.usedToolIds ?? [],
            usedSkillIds: [],
            usedLessonFingerprints: [],
          });
          return {
            tx,
            route: 'crystallized_action',
            attempts: 1,
            totalTokensUsed: 0,
            previousErrors: [],
            ...(telemetry ? { telemetry } : {}),
          };
        }
        lastFailedActionTx = tx;
        fallbackReason = this.hidesUntrustedDetail(tx.beforeState, options.sanitizeUntrusted)
          ? redactedIssueSummary(tx.validation.issues)
          : tx.error ?? `Action "${matchedAction.name}" failed deterministic validation`;

        const fastFailCodes = matchAllNonRetryableErrorCodes(tx.validation.issues, nonRetryableSet);
        if (fastFailCodes) {
          const telemetry = this.emitFulfillTelemetry({
            options,
            sessionId,
            success: false,
            stepsUsed: 1,
            latencyMs: Math.max(0, Math.round(performance.now() - startedAtMs)),
            usedActionIds: [],
            usedToolIds: options.usedToolIds ?? [],
            usedSkillIds: [],
            usedLessonFingerprints: [],
          });
          return {
            tx,
            route: 'crystallized_action',
            attempts: 1,
            totalTokensUsed: 0,
            fastFailed: true,
            fastFailCodes,
            previousErrors: [],
            ...(telemetry ? { telemetry } : {}),
          };
        }
      } catch (err) {
        if (err instanceof StaleTransactionError || isOutcomeUnknown(err)) throw err;
        const { state } = await this.readDriverSnapshot(options.actor);
        fallbackReason = this.hidesUntrustedDetail(state, options.sanitizeUntrusted)
          ? redactedErrorText(err)
          : err instanceof Error ? err.message : String(err);
      }
    }

    if (!options.planner) {
      if (lastFailedActionTx) {
        const telemetry = this.emitFulfillTelemetry({
          options,
          sessionId,
          success: false,
          stepsUsed: 1,
          latencyMs: Math.max(0, Math.round(performance.now() - startedAtMs)),
          usedActionIds: matchedAction ? [matchedAction.actionId] : [],
          usedToolIds: options.usedToolIds ?? [],
          usedSkillIds: [],
          usedLessonFingerprints: [],
        });
        return {
          tx: lastFailedActionTx,
          route: 'crystallized_action',
          attempts: 1,
          totalTokensUsed: 0,
          fallbackReason,
          previousErrors: [],
          ...(telemetry ? { telemetry } : {}),
        };
      }
      throw new Error('NO_PLANNER_AVAILABLE: no crystallized Action matched and no planner was provided');
    }

    const previousErrors: PlannerFailureFeedback[] = [];
    let totalTokensUsed = 0;
    let lastTx: KernelTransaction<TState> | undefined;
    const collectedToolIds = new Set<string>(options.usedToolIds ?? []);
    const collectedSkillIds = new Set<string>();
    const collectedLessonFingerprints = new Set<string>();
    let lastInjectedSkillIds: string[] = [];
    let lastInjectedLessonIds: string[] = [];
    let attemptsExecuted = 0;
    let slowPathFastFailCodes: string[] | undefined;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      attemptsExecuted = attempt;
      const kernelContext = await this.getAgentContext(options.actor, {
        goal: options.goal,
        params,
        sessionId,
        includeCanary: options.includeCanary,
        canaryTrafficRatio: options.canaryTrafficRatio,
        sanitizeUntrusted: options.sanitizeUntrusted,
      });
      lastInjectedSkillIds = (kernelContext.activeSkills ?? []).map((s) => s.skillId);
      lastInjectedLessonIds = kernelContext.veteranLessons.map((l) => l.lessonId);

      const plan = await options.planner({
        attempt,
        maxAttempts,
        goal: options.goal,
        params,
        kernelContext,
        previousErrors: [...previousErrors],
      });

      const tokensThisAttempt = plan.tokensUsed ?? 0;
      totalTokensUsed += tokensThisAttempt;

      for (const tid of plan.usedToolIds ?? []) {
        if (tid) collectedToolIds.add(tid);
      }
      for (const sid of plan.usedSkillIds ?? []) {
        if (sid) collectedSkillIds.add(sid);
      }
      for (const fp of plan.usedLessonFingerprints ?? []) {
        if (fp) collectedLessonFingerprints.add(fp);
      }

      const effectiveEpistemic =
        options.epistemicInput ??
        (plan.epistemicLevel ? { level: plan.epistemicLevel } : undefined);

      try {
        const tx = await this.evolveState({
          actor: options.actor,
          goal: options.goal,
          transformCode: plan.transformCode,
          params,
          tokensUsed: tokensThisAttempt,
          epistemicInput: effectiveEpistemic,
          fencingToken: options.fencingToken,
          ...(options.expectedBaseVersion !== undefined
            ? { expectedBaseVersion: options.expectedBaseVersion }
            : {}),
        } as EvolveStateOptions);
        lastTx = tx;

        if (tx.status === 'committed' || tx.status === 'staged') {
          let distilledLesson: VeteranLesson | undefined;
          let supersededAction: FulfillResult<TState>['supersededAction'];
          // Post-commit lesson distillation and action superseding are best-effort and must never trigger retry of a committed tx
          try {
            if (this.autoDistillLessons) {
              const paramKeys = Object.keys(params).sort();
              const rulePackDigest = computeRulePacksDigest(this.rulePacksData);
              if (previousErrors.length > 0) {
                const draft = distillSelfHealLesson({
                  domain: this.driver.domain,
                  tenantId: options.actor.tenantId,
                  goal: options.goal,
                  paramKeys,
                  previousErrors,
                  resolvedDiffPaths: tx.diffPaths,
                  rulePackDigest,
                });
                distilledLesson = this.lessonRegistry.upsert(draft);
                this.store.saveLesson?.(distilledLesson);
              } else if (fallbackReason && matchedAction) {
                const draft = distillActionFallbackLesson({
                  domain: this.driver.domain,
                  tenantId: options.actor.tenantId,
                  actionName: matchedAction.name,
                  goal: options.goal,
                  paramKeys,
                  fallbackReason,
                  failedActionIssues: lastFailedActionTx?.validation.issues, // Only error codes are used
                  resolvedDiffPaths: tx.diffPaths,
                  rulePackDigest,
                });
                distilledLesson = this.lessonRegistry.upsert(draft);
                this.store.saveLesson?.(distilledLesson);
              }
            }

            const allowSupersede =
              options.autoSupersedeOnFallback ?? this.autoSupersedeOnFallback;
            if (
              allowSupersede &&
              fallbackReason &&
              matchedAction &&
              matchedAction.tier !== 'tier0_wasm' &&
              tx.status === 'committed' &&
              tx.afterState !== undefined &&
              normalizeTransformCode(plan.transformCode).normalizedHash !==
                matchedAction.normalizedHash
            ) {
              supersededAction = await this.trySupersedeFallbackAction({
                previousAction: matchedAction,
                newSourceCode: plan.transformCode,
                newBeforeState: tx.beforeState,
                newParams: params,
                newAfterState: tx.afterState,
                goal: options.goal,
                actor: options.actor,
              });
            }
          } catch {
            // State is already committed; side-channel learning/crystallization errors must not re-run the transform
          }

          const resolvedSkillIds =
            collectedSkillIds.size > 0 ? Array.from(collectedSkillIds) : lastInjectedSkillIds;
          const resolvedLessonFingerprints =
            collectedLessonFingerprints.size > 0
              ? Array.from(collectedLessonFingerprints)
              : this.resolveLessonFingerprintsByIds(options.actor.tenantId, lastInjectedLessonIds);

          const telemetry = this.emitFulfillTelemetry({
            options,
            sessionId,
            success: true,
            stepsUsed: attempt,
            latencyMs: Math.max(0, Math.round(performance.now() - startedAtMs)),
            usedActionIds: [],
            usedToolIds: Array.from(collectedToolIds),
            usedSkillIds: resolvedSkillIds,
            usedLessonFingerprints: resolvedLessonFingerprints,
          });

          return {
            tx,
            route: fallbackReason ? 'agent_fallback' : 'agent_emergent',
            attempts: attempt,
            totalTokensUsed,
            fallbackReason,
            previousErrors,
            ...(supersededAction ? { supersededAction } : {}),
            ...(distilledLesson ? { distilledLesson } : {}),
            ...(telemetry ? { telemetry } : {}),
          };
        }

        const hidden = this.hidesUntrustedDetail(tx.beforeState, options.sanitizeUntrusted);
        previousErrors.push({
          attempt,
          transformCode: plan.transformCode,
          error: hidden ? redactedIssueSummary(tx.validation.issues) : tx.error ?? 'Deterministic validation failed',
          issues: hidden ? redactIssues(tx.validation.issues) : tx.validation.issues,
        });

        const slowFastFail = matchAllNonRetryableErrorCodes(tx.validation.issues, nonRetryableSet);
        if (slowFastFail) {
          slowPathFastFailCodes = slowFastFail;
          break;
        }
      } catch (err) {
        if (err instanceof StaleTransactionError || err instanceof RemoteVersionConflictError || isOutcomeUnknown(err)) {
          throw err;
        }
        const { state } = await this.readDriverSnapshot(options.actor);
        const msg = this.hidesUntrustedDetail(state, options.sanitizeUntrusted)
          ? redactedErrorText(err)
          : err instanceof Error ? err.message : String(err);
        previousErrors.push({
          attempt,
          transformCode: plan.transformCode,
          error: msg,
          issues: [
            {
              code: 'RUNTIME_OR_EXECUTION_ERROR',
              message: msg,
              severity: 'error',
            },
          ],
        });
      }
    }

    const failedSkillIds =
      collectedSkillIds.size > 0 ? Array.from(collectedSkillIds) : lastInjectedSkillIds;
    const failedLessonFingerprints =
      collectedLessonFingerprints.size > 0
        ? Array.from(collectedLessonFingerprints)
        : this.resolveLessonFingerprintsByIds(options.actor.tenantId, lastInjectedLessonIds);

    const finalAttempts = Math.max(1, attemptsExecuted);
    const failureTelemetry = this.emitFulfillTelemetry({
      options,
      sessionId,
      success: false,
      stepsUsed: finalAttempts,
      latencyMs: Math.max(0, Math.round(performance.now() - startedAtMs)),
      usedActionIds: [],
      usedToolIds: Array.from(collectedToolIds),
      usedSkillIds: failedSkillIds,
      usedLessonFingerprints: failedLessonFingerprints,
    });

    if (lastTx) {
      return {
        tx: lastTx,
        route: fallbackReason ? 'agent_fallback' : 'agent_emergent',
        attempts: finalAttempts,
        totalTokensUsed,
        fallbackReason,
        previousErrors,
        ...(slowPathFastFailCodes
          ? { fastFailed: true, fastFailCodes: slowPathFastFailCodes }
          : {}),
        ...(failureTelemetry ? { telemetry: failureTelemetry } : {}),
      };
    }

    throw new Error(
      `Self-healing loop failed after ${maxAttempts} attempt(s): ${previousErrors.at(-1)?.error ?? 'unknown error'}`,
    );
  }

  private resolveLessonFingerprintsByIds(tenantId: string, lessonIds: string[]): string[] {
    if (lessonIds.length === 0) return [];
    const idSet = new Set(lessonIds);
    const activeLessons = this.lessonRegistry.list(this.driver.domain, tenantId, false);
    const fps: string[] = [];
    for (const lesson of activeLessons) {
      if (idSet.has(lesson.lessonId)) {
        fps.push(lesson.fingerprint);
      }
    }
    return fps;
  }

  /** State may already be committed: telemetry write failures must not throw or cause fulfill() to re-apply */
  private emitFulfillTelemetry(
    input: Parameters<StateKernel<TState>['recordFulfillTelemetry']>[0],
  ): FulfillTelemetryReport | undefined {
    try {
      return this.recordFulfillTelemetry(input);
    } catch {
      return undefined;
    }
  }

  private recordFulfillTelemetry(input: {
    options: FulfillOptions<TState>;
    sessionId: string;
    success: boolean;
    stepsUsed: number;
    latencyMs: number;
    usedActionIds: string[];
    usedToolIds: string[];
    usedSkillIds: string[];
    usedLessonFingerprints: string[];
  }): FulfillTelemetryReport | undefined {
    const shouldRecord = input.options.recordTelemetry ?? this.autoTelemetry;
    if (!shouldRecord) return undefined;

    this.traceSeq += 1;
    const recordedAt = new Date().toISOString();
    const traceId = `trace-${this.traceSeq}-${createHash('sha256')
      .update(`${this.driver.domain}\0${input.sessionId}\0${recordedAt}\0${this.traceSeq}`, 'utf8')
      .digest('hex')
      .slice(0, 10)}`;
    const rulePackDigest = computeRulePacksDigest(this.rulePacksData);
    const goalDigest = createHash('sha256')
      .update(input.options.goal, 'utf8')
      .digest('hex')
      .slice(0, 16);

    this.recordExecutionTrace({
      traceId,
      domain: this.driver.domain,
      tenantId: input.options.actor.tenantId,
      sessionId: input.sessionId,
      goalDigest,
      intentKeywords: extractGoalKeywords(input.options.goal),
      paramKeys: Object.keys(input.options.params ?? {}).sort(),
      success: input.success,
      usedActionIds: [...new Set(input.usedActionIds)],
      usedToolIds: [...new Set(input.usedToolIds)],
      usedLessonFingerprints: [...new Set(input.usedLessonFingerprints)],
      stepsUsed: input.stepsUsed,
      latencyMs: input.latencyMs,
      rulePackDigest,
      recordedAt,
      modelEpoch: this.currentModelEpochData,
    });

    const skillTransitions: Array<{ skillId: string; transitionedTo: AssetLifecycleState }> = [];
    for (const skillId of new Set(input.usedSkillIds)) {
      const skill = this.skillRegistry.getSkill(skillId);
      if (skill && (skill.state === 'active' || skill.state === 'canary_active')) {
        const res = this.recordSkillOnlineOutcome(skillId, { success: input.success });
        if (res.transitionedTo) {
          skillTransitions.push({ skillId, transitionedTo: res.transitionedTo });
        }
      }
    }

    const toolTransitions: Array<{ toolId: string; transitionedTo: AssetLifecycleState }> = [];
    for (const toolId of new Set(input.usedToolIds)) {
      const tool = this.toolRegistry.getTool(toolId);
      if (tool && (tool.state === 'active' || tool.state === 'canary_active')) {
        const res = this.recordToolOnlineOutcome(toolId, { success: input.success });
        if (res.transitionedTo) {
          toolTransitions.push({ toolId, transitionedTo: res.transitionedTo });
        }
      }
    }

    return {
      traceId,
      sessionId: input.sessionId,
      recordedAt,
      skillTransitions,
      toolTransitions,
    };
  }

  /**
   * Let an Agent evolve state by writing code within the software safety boundary (emergent main path).
   * Supports 5-tier epistemic security gating (epistemicInput) and monotonic fencing tokens (fencingToken).
   */
  async evolveState(
    options: EvolveStateOptions & { expectedBaseVersion?: number },
  ): Promise<KernelTransaction<TState>> {
    const epistemicLevel = this.enforceEpistemicInput(options.epistemicInput);
    return this.executeStateMutation({
      actor: options.actor,
      goal: options.goal,
      mode: 'agent_code',
      sourceCode: options.transformCode,
      params: options.params ?? {},
      tokensUsed: options.tokensUsed ?? 0,
      epistemicLevel,
      incomingFencingToken: options.fencingToken,
      expectedBaseVersion: options.expectedBaseVersion,
    });
  }

  /**
   * Register a Tier-0 zero-capability W3C WebAssembly crystallized reflex Action:
   *   - Compiles a Z3-verified `.alang` transform into `.wasm` + `.albc` + Farkas proof certificates
   *   - Pins binaries with SHA-256 (and optional detached Ed25519 signature) in persistent storage
   */
  async registerWasmReflexAction(
    options: WasmReflexRegistrationOptions,
  ): Promise<CrystallizedAction> {
    assertPermission(options.actor, 'recipe:promote');

    const [wasmBytes, albcResult, farkasCerts] = await Promise.all([
      options.pack.compileWasm(),
      options.pack.compileALBC(),
      options.pack.issueCertificates(options.signPrivKeyHex),
    ]);

    const wasmSha256 = createHash('sha256').update(wasmBytes).digest('hex');
    const albcSha256 = createHash('sha256').update(albcResult.albcBytes).digest('hex');
    const wasmBase64 = Buffer.from(wasmBytes).toString('base64');
    const albcBase64 = Buffer.from(albcResult.albcBytes).toString('base64');
    const sourceCode = `/* tier0_wasm:${options.pack.name}:${options.transformName}:${albcResult.canonicalHash} */`;
    const codeDigest = computeCodeDigest(sourceCode);

    let ed25519SigHex: string | undefined;
    let signerPubKeyHex: string | undefined;
    if (options.signPrivKeyHex) {
      const signed = signDetachedEd25519(
        `${codeDigest}:${wasmSha256}:${albcSha256}`,
        options.signPrivKeyHex,
      );
      ed25519SigHex = signed.sigHex;
      signerPubKeyHex = signed.pubKeyHex;
    }

    const action = this.actionRegistry.register({
      name: options.name,
      description: options.description,
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
      sourceCode,
      normalizedHash: wasmSha256,
      diffSignature: options.outputSchema.map((o) => o.statePath).sort().join('|'),
      paramKeys: options.inputSchema.map((i) => i.paramKey),
      validatedRuleDigest: computeRulePacksDigest(this.rulePacksData),
      promotedBy: options.actor.userId,
      autoCrystallized: false,
      regressionCount: farkasCerts.length,
      tier: 'tier0_wasm',
      wasmBase64,
      wasmSha256,
      albcBase64,
      albcSha256,
      wasmTransformName: options.transformName,
      wasmInputSchema: options.inputSchema,
      wasmOutputSchema: options.outputSchema,
      farkasCerts,
      boundSpecHash: albcResult.canonicalHash,
      ed25519SigHex,
      signerPubKeyHex,
    });
    this.store.saveAction(action);
    return action;
  }

  /**
   * Invoke a crystallized native Action at 0 tokens (supports Tier-0 WASM reflex and Tier-1 Isolate sandbox).
   */
  async invokeAction(options: InvokeActionOptions): Promise<KernelTransaction<TState>> {
    const action = this.actionRegistry.get(
      this.driver.domain,
      options.actor.tenantId,
      options.name,
    );
    if (!action) {
      throw new Error(
        `Crystallized Action "${options.name}" not found in domain "${this.driver.domain}"`,
      );
    }
    if (action.status === 'invalidated') {
      throw new Error(
        `ACTION_INVALIDATED: Action "${action.name}" was invalidated due to rule evolution (${action.invalidationReason ?? 'unknown'})`,
      );
    }

    const effectiveEpistemic = this.enforceEpistemicInput(options.epistemicInput);

    const tx =
      action.tier === 'tier0_wasm'
        ? await this.executeWasmReflexAction(action, options)
        : await this.executeStateMutation({
            actor: options.actor,
            goal: options.goal ?? `Invoke crystallized Action: ${action.name}`,
            mode: 'crystallized_action',
            actionName: action.name,
            sourceCode: action.sourceCode,
            params: options.params ?? {},
            tokensUsed: 0,
            epistemicLevel: effectiveEpistemic,
            incomingFencingToken: options.fencingToken,
            expectedBaseVersion: options.expectedBaseVersion,
          });

    if (tx.status === 'committed' || tx.status === 'staged') {
      try {
        const updated = this.actionRegistry.recordUsage(
          this.driver.domain,
          options.actor.tenantId,
          action.name,
        );
        if (updated) {
          this.store.saveAction(updated);
        }
      } catch {
        // State is already committed: usage counter failure must not throw or cause re-application
      }
    }
    return tx;
  }

  /**
   * Recompute a stale or conflicting draft on the latest state version (Rebase):
   *   - Re-runs original transformCode in ZeroCapabilityRuntime and re-validates all deterministic rules
   *   - Clears prior approval credentials and resets custom flow progress so old approvals cannot approve new state
   */
  async rebaseTransaction(
    txId: string,
    actor: ActorContext,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'snapshot:read');
    if (!hasPermission(actor, 'state:commit') && !hasPermission(actor, 'state:propose')) {
      assertPermission(actor, 'state:commit');
    }

    const txSnapshot = this.requireTx(txId, actor.tenantId);
    this.assertDecidable(txSnapshot, 'rebase');
    const loadedRevision = txRevision(txSnapshot);

    const prevBase = txSnapshot.baseVersion;
    const snapshot = await this.readDriverSnapshot(actor);
    const currentVersion = snapshot.version;
    const beforeState = snapshot.state;
    if (txSnapshot.commitClaim && currentVersion !== prevBase) {
      throw new TransactionDecisionError('TX_COMMIT_OUTCOME_UNKNOWN', commitOutcomeUnknown(txSnapshot, currentVersion));
    }
    const draftInputState = this.driver.cloneState(beforeState);
    const availableActions = this.actionRegistry.getSourceMap(
      this.driver.domain,
      actor.tenantId,
    );

    // Run isolated execution and deterministic validation in locals; never mutate tx.baseVersion before await (prevents concurrent approval TOCTOU)
    const isolated = await executeIsolatedTransform<TState>({
      sourceCode: txSnapshot.sourceCode,
      state: draftInputState,
      params: txSnapshot.params,
      availableActions,
      limits: this.runtimeLimits,
    });

    const afterState = isolated.nextState;
    const diffPaths = computeStateDiffPaths(beforeState, afterState);

    const validation = await this.validateStateWithValidators(
      beforeState,
      afterState,
      txSnapshot.params,
      actor,
      this.governanceMode !== 'direct_tx',
    );

    // Re-check latest persisted transaction after validation so concurrent commit/reject is never reverted to staged
    return this.atomic(() => {
      const latestTx = { ...this.requireTx(txId, actor.tenantId) };
      this.assertDecidable(latestTx, 'rebase');
      if (txRevision(latestTx) !== loadedRevision) {
        throw new TransactionDecisionError(
          'TX_CONCURRENT_UPDATE',
          `Transaction ${txId} was modified by another call or process during rebase (e.g. just approved); reload and retry`,
        );
      }
      // Keep the claim intact if version hasn't moved but commit outcome is still unknown: a late commit may still land
      this.assertClaimUnchanged(latestTx, txSnapshot);

      latestTx.rebasedFromVersion = prevBase;
      latestTx.rebaseCount = (latestTx.rebaseCount ?? 0) + 1;
      latestTx.baseVersion = currentVersion;
      latestTx.baseRevisionTag = snapshot.revisionTag;
      latestTx.nextVersion = currentVersion + 1;
      latestTx.beforeState = beforeState;
      latestTx.baseStateDigest = this.digestVersionState(currentVersion);
      latestTx.afterState = afterState;
      latestTx.diffPaths = diffPaths;
      latestTx.approval = undefined;

      if (this.governanceMode === 'alang_flow' && this.flowPolicy) {
        latestTx.flowContext = this.flowPolicy.pack.createFlow<AlangFlowContextShape>(
          this.flowPolicy.flowName,
        );
      }

      latestTx.validation = validation;
      latestTx.requiresApproval = Boolean(validation.requiresHumanApproval);

      if (!validation.ok) {
        latestTx.status = 'failed';
        latestTx.error = validation.issues.map((i) => `${i.code}: ${i.message}`).join('; ');
      } else {
        latestTx.status = 'staged';
        latestTx.error = undefined;
      }

      latestTx.updatedAt = new Date().toISOString();
      this.persistTx(latestTx);
      return latestTx;
    });
  }

  /**
   * Advance a custom A-Lang multi-stage flow (used only when governanceMode === 'alang_flow'):
   *   - Checks RBAC via actionPermissions
   *   - Verifies Ed25519 signature, revocation registry, principal kind, and monotonic fence when capability tokens are enabled or supplied
   *   - Enforces gates and loop bounds via generated stepFlow
   *   - Checks optimistic version lock and commits state + Outbox only when commitEffect fires
   */
  async advanceTransaction(
    txId: string,
    action: string,
    actor: ActorContext,
    extraRuleInputs?: Record<string, unknown>,
    capabilityToken?: CapabilityToken,
  ): Promise<KernelTransaction<TState>> {
    if (this.governanceMode !== 'alang_flow' || !this.flowPolicy) {
      throw new Error('advanceTransaction() can only be called when governanceMode is "alang_flow"');
    }

    const tx = { ...this.requireTx(txId, actor.tenantId) };
    this.assertDecidable(tx, 'advance');
    if (!tx.flowContext) {
      throw new Error(`Transaction ${txId} is in status "${tx.status}" and cannot advance flow`);
    }
    const loadedRevision = txRevision(tx);

    const requiredPerm = this.flowPolicy.actionPermissions?.[action];
    if (requiredPerm) {
      assertPermission(actor, requiredPerm);
    } else if (!hasPermission(actor, 'state:approve') && !hasPermission(actor, 'state:commit')) {
      assertPermission(actor, 'state:approve');
    }

    // Cryptographic non-self-signing gate check (human / verifier gates forbid agent self-signing or revoked keys)
    const gatePrincipals = this.flowPolicy.pack.getFlowGatePrincipals(this.flowPolicy.flowName);
    const passedGates = this.flowPolicy.pack.getFlowEdgePassedGates(
      this.flowPolicy.flowName,
      tx.flowContext.state,
      action,
    );
    const restrictedGates = passedGates.filter(
      (g) => gatePrincipals[g] === 'human' || gatePrincipals[g] === 'verifier',
    );
    const tokenVerifiedGates = new Set<string>();
    if (
      restrictedGates.length > 0 &&
      (this.flowPolicy.enforceCapabilityTokens || capabilityToken !== undefined)
    ) {
      if (!capabilityToken) {
        throw new CapabilitySecurityError(
          'E_PRINCIPAL_UNAUTHORIZED',
          `Action "${action}" crosses principal-protected gates [${restrictedGates.join(', ')}] and requires an Ed25519 CapabilityToken`,
        );
      }
      if (
        !this.flowPolicy.trustedPublicKeys ||
        Object.keys(this.flowPolicy.trustedPublicKeys).length === 0
      ) {
        throw new CapabilitySecurityError(
          'E_PRINCIPAL_UNAUTHORIZED',
          'flowPolicy.trustedPublicKeys must pin trusted principal public keys when CapabilityToken gates are enabled (fail-closed; self-signed keys forbidden)',
        );
      }
      this.revocationRegistry.assertNotRevoked(capabilityToken);
      const expectedSpecHash = await this.flowPolicy.pack.getModuleHash();
      if (!capabilityToken.spec_hash || !capabilityToken.spec_hash.trim()) {
        throw new CapabilitySecurityError(
          'E_INVALID_CAPABILITY_SIG',
          'CapabilityToken is missing required spec_hash binding',
        );
      }
      for (const gate of restrictedGates) {
        const reqPrincipal = gatePrincipals[gate];
        const boundKind = this.flowPolicy.trustedPublicKeys[capabilityToken.pub_key];
        if (boundKind !== reqPrincipal) {
          throw new CapabilitySecurityError(
            'E_PRINCIPAL_UNAUTHORIZED',
            `Public key is not authorized as principal "${reqPrincipal}" (cannot pass gate "${gate}")`,
          );
        }
        verifyCapabilityToken(capabilityToken, {
          requiredPrincipal: reqPrincipal,
          requiredGate: gate,
          expectedSpecHash,
        });
        tokenVerifiedGates.add(gate);
      }
      const flowFenceTenantKey = `${actor.tenantId}::flow`;
      const flowFenceScope = `${this.driver.domain}::${flowFenceTenantKey}`;
      const advancedFlowFence = this.fencingSequencer.validateAndAdvance(
        flowFenceScope,
        capabilityToken.fencing_token,
      );
      this.store.saveWatermark?.({
        domain: this.driver.domain,
        tenantId: flowFenceTenantKey,
        currentVersion: tx.baseVersion,
        lastFencingToken: advancedFlowFence,
        activeSpecHash: expectedSpecHash,
        casMerkleRoot: this.lastCasMerkleRoot,
        updatedAt: new Date().toISOString(),
      });
      tx.capabilityToken = capabilityToken;
    }

    const remoteHead = await this.resolveDriverVersion(actor);
    const currentVersion = remoteHead.version;
    const extracted = this.flowPolicy.ruleInputsExtractor?.({
      tx,
      action,
      actor,
      currentVersion,
    });
    // Trusted ruleInputsExtractor fields take precedence and cannot be overridden by caller extraRuleInputs
    const ruleInputs = { ...(extraRuleInputs ?? {}), ...(extracted ?? {}) };

    // Principal kind comes strictly from verified tokens or host-supplied ActorContext; extraRuleInputs cannot influence it
    const principalKind = actor.principalKind ?? 'agent';
    const enforceTokens = Boolean(this.flowPolicy.enforceCapabilityTokens);
    const step = this.flowPolicy.pack.stepFlow<AlangFlowContextShape>(
      this.flowPolicy.flowName,
      tx.flowContext,
      action,
      Object.keys(ruleInputs).length > 0 ? ruleInputs : undefined,
      {
        authorizeGate: (gate, required) =>
          tokenVerifiedGates.has(gate) ||
          (!(enforceTokens && (required === 'human' || required === 'verifier')) &&
            principalKind === required),
      },
    );

    if (!step.ok) {
      const hint = step.error.startsWith('principal_forbidden:')
        ? `. Current principal is '${principalKind}': have the host set ActorContext.principalKind or provide a CapabilityToken signed by a trusted key`
        : '';
      throw new FlowTransitionError(step.error, step.ruleErrors ?? [], hint);
    }

    const isCommitStep = step.effects.includes(this.flowPolicy.commitEffect);
    if (isCommitStep) {
      assertPermission(actor, 'state:commit');
      if (
        tx.baseVersion !== currentVersion ||
        (tx.baseRevisionTag !== undefined &&
          remoteHead.revisionTag !== undefined &&
          tx.baseRevisionTag !== remoteHead.revisionTag)
      ) {
        throw new StaleTransactionError(tx.txId, tx.baseVersion, currentVersion);
      }
      tx.flowContext = step.ctx;
      tx.approval = {
        approvedBy: capabilityToken ? capabilityToken.principal_id : actor.userId,
        approvedAt: new Date().toISOString(),
        note: `alang_flow:${action}`,
      };
      return this.commitVerifiedTransaction(tx, actor, step.effects, undefined, loadedRevision);
    }

    tx.flowContext = step.ctx;
    const rejectedStates = this.flowPolicy.rejectedStates ?? ['rejected'];
    if (rejectedStates.includes(step.ctx.state)) {
      const unknown = tx.commitClaim !== undefined;
      const reason = `Flow reached rejected terminal state: ${step.ctx.state}`;
      tx.status = unknown ? 'failed' : 'rejected';
      tx.error = unknown ? `${commitOutcomeUnknown(tx, currentVersion)}; ${reason}` : reason;
    }
    tx.updatedAt = new Date().toISOString();
    this.atomic(() => {
      const stored = this.assertUnchanged(txId, loadedRevision);
      if (stored) this.assertClaimUnchanged(stored, tx);
      this.persistTx(tx);
    });
    return tx;
  }

  /** Hot-update attached .alang rule packs and validators (call revalidateActions afterward) */
  updateRules(
    rulePacks: AlangRulePack[],
    validators: StateValidator<TState>[],
  ): void {
    this.rulePacksData = [...rulePacks];
    this.validatorsData = [...validators];
  }

  /**
   * Controlled 4-region memory evolution hot-upgrade (evolveRulePacks):
   *   1. Runs Z3 4-state evolution proof on all matching (memory ...) specs
   *      (blocks unauthorized relaxation E_MEMORY_ILLEGAL_RELAXATION or SELF_UNSAT)
   *   2. If casStoreDir is set, atomically commits to .alang-cas RFC-6962 audit tree and anchors Merkle Root
   *   3. Switches rule packs and runs revalidateActions to invalidate incompatible legacy Actions
   */
  async evolveRulePacks(
    nextPacks: AlangRulePack[],
    nextValidators: StateValidator<TState>[],
    actor: ActorContext,
    options?: {
      humanAuthorized?: boolean;
      casStoreDir?: string;
      author?: string;
      /** Automatically archive auto-distilled lessons from older rule digests on upgrade (preserves manual_note; default: true) */
      archiveStaleLessons?: boolean;
      /** Upgrade mode: 'replace' (full swap, default) or 'patch' (override only matching pack.name entries) */
      mode?: 'replace' | 'patch';
      /** Explicit list of legacy memory names allowed to be removed/refactored (requires humanAuthorized: true) */
      allowedRemovedMemories?: string[];
      /** Explicit list of legacy rule names allowed to be removed/refactored (requires humanAuthorized: true) */
      allowedRemovedRules?: string[];
    },
  ): Promise<EvolveRulePacksReport> {
    assertPermission(actor, 'state:approve');

    const mode = options?.mode ?? 'replace';
    const allowedRemoved = new Set(options?.allowedRemovedMemories ?? []);
    const allowedRemovedRules = new Set(options?.allowedRemovedRules ?? []);
    if (allowedRemoved.size > 0 && options?.humanAuthorized !== true) {
      throw new Error(
        `E_MEMORY_ILLEGAL_DELETION: specifying allowedRemovedMemories (${[...allowedRemoved].join(', ')}) requires humanAuthorized: true`,
      );
    }
    if (allowedRemovedRules.size > 0 && options?.humanAuthorized !== true) {
      throw new Error(
        `E_RULE_ILLEGAL_DELETION: specifying allowedRemovedRules (${[...allowedRemovedRules].join(', ')}) requires humanAuthorized: true`,
      );
    }
    const effectiveNextPacks: AlangRulePack[] =
      mode === 'patch'
        ? [
            ...this.rulePacksData.filter(
              (oldPack) => !nextPacks.some((np) => np.name === oldPack.name),
            ),
            ...nextPacks,
          ]
        : [...nextPacks];

    const nextMemoryNames = new Set<string>();
    const nextRuleNames = new Set<string>();
    const nextWorldNames = new Set<string>();
    for (const pack of effectiveNextPacks) {
      for (const m of pack.catalog.memories) nextMemoryNames.add(m);
      for (const r of pack.catalog.rules) nextRuleNames.add(r);
      for (const w of pack.catalog.worlds) nextWorldNames.add(w);
    }

    // 1a. Anti-rename / anti-silent-omission defense (V2 + S4): forbid unauthorized omission of existing memories, worlds, or rules
    if (options?.humanAuthorized !== true) {
      for (const oldPack of this.rulePacksData) {
        for (const oldMem of oldPack.catalog.memories) {
          if (!nextMemoryNames.has(oldMem)) {
            throw new Error(
              `E_MEMORY_ILLEGAL_DELETION: crystallized memory "${oldMem}" was omitted or renamed without authorization (requires humanAuthorized: true)`,
            );
          }
        }
        for (const oldRule of oldPack.catalog.rules) {
          if (!nextRuleNames.has(oldRule)) {
            throw new Error(
              `E_RULE_ILLEGAL_DELETION: rule "${oldRule}" was omitted or renamed without authorization (requires humanAuthorized: true)`,
            );
          }
        }
        for (const oldWorld of oldPack.catalog.worlds) {
          if (!nextWorldNames.has(oldWorld)) {
            throw new Error(
              `E_WORLD_ILLEGAL_DELETION: semantic world "${oldWorld}" was omitted or deleted without authorization (requires humanAuthorized: true)`,
            );
          }
        }
      }
    } else {
      // Even with humanAuthorized: true, if allowedRemovedMemories / allowedRemovedRules is provided, restrict deletions to those lists
      if (allowedRemoved.size > 0) {
        for (const oldPack of this.rulePacksData) {
          for (const oldMem of oldPack.catalog.memories) {
            if (!nextMemoryNames.has(oldMem) && !allowedRemoved.has(oldMem)) {
              throw new Error(
                `E_MEMORY_ILLEGAL_DELETION: crystallized memory "${oldMem}" is not listed in allowedRemovedMemories`,
              );
            }
          }
        }
      }
      if (allowedRemovedRules.size > 0) {
        for (const oldPack of this.rulePacksData) {
          for (const oldRule of oldPack.catalog.rules) {
            if (!nextRuleNames.has(oldRule) && !allowedRemovedRules.has(oldRule)) {
              throw new Error(
                `E_RULE_ILLEGAL_DELETION: rule "${oldRule}" is not listed in allowedRemovedRules`,
              );
            }
          }
        }
      }
    }

    // 1b. Z3 4-state evolution verification for matching memories (blocks unauthorized relaxation and SELF_UNSAT)
    const evolutionReports: AlangMemoryEvolutionReport[] = [];
    for (const nextPack of effectiveNextPacks) {
      if (nextPack.catalog.memories.length === 0) continue;
      const sameNameOldPack = this.rulePacksData.find((p) => p.name === nextPack.name);

      for (const memName of nextPack.catalog.memories) {
        const oldPack =
          sameNameOldPack && sameNameOldPack.catalog.memories.includes(memName)
            ? sameNameOldPack
            : this.rulePacksData.find((p) => p.catalog.memories.includes(memName));
        if (!oldPack || oldPack === nextPack) continue;
        const rep = await oldPack.evolveMemory(nextPack, {
          unit: memName,
          humanAuthorized: options?.humanAuthorized,
        });
        evolutionReports.push(rep);
        if (!rep.ok) {
          const code =
            rep.error_code ??
            (rep.classification === 'CONTROLLED_RELAXATION'
              ? 'E_MEMORY_ILLEGAL_RELAXATION'
              : 'E_MEMORY_EVOLUTION_DENIED');
          throw new Error(
            `${code}: crystallized memory "${memName}" failed evolution check (${rep.message ?? rep.classification ?? 'rejected'})`,
          );
        }
      }
    }

    // 1b-2. Z3 4-state anti-relaxation check for matching rules (S5: prevents silently relaxing a rule bound to sl_commit while leaving memory untouched)
    if (options?.humanAuthorized !== true) {
      for (const nextPack of effectiveNextPacks) {
        if (nextPack.catalog.rules.length === 0) continue;
        const sameNameOldPack = this.rulePacksData.find((p) => p.name === nextPack.name);
        for (const ruleName of nextPack.catalog.rules) {
          const oldPack =
            sameNameOldPack && sameNameOldPack.catalog.rules.includes(ruleName)
              ? sameNameOldPack
              : this.rulePacksData.find((p) => p.catalog.rules.includes(ruleName));
          if (!oldPack || oldPack === nextPack) continue;
          const ruleRep = await oldPack.evolveRule(nextPack, {
            unit: ruleName,
            humanAuthorized: false,
          });
          if (!ruleRep.ok) {
            const isRelax =
              ruleRep.error_code === 'E_MEMORY_ILLEGAL_RELAXATION' ||
              ruleRep.classification === 'CONTROLLED_RELAXATION';
            const code = isRelax
              ? 'E_RULE_ILLEGAL_RELAXATION'
              : ruleRep.error_code ?? 'E_RULE_EVOLUTION_DENIED';
            throw new Error(
              `${code}: rule "${ruleName}" was relaxed without authorization or failed evolution check (${ruleRep.message ?? ruleRep.classification ?? 'rejected'})`,
            );
          }
        }
      }
    }

    // 1c. Cross-generation semantic continuity check for matching worlds (must finish before CAS commit and in-memory swap)
    const worldEvolutionReports: AlangWorldEvolutionReport[] = [];
    for (const nextPack of effectiveNextPacks) {
      if (nextPack.catalog.worlds.length === 0) continue;
      const sameNameOldPack = this.rulePacksData.find((p) => p.name === nextPack.name);
      for (const worldName of nextPack.catalog.worlds) {
        const oldPack =
          sameNameOldPack && sameNameOldPack.catalog.worlds.includes(worldName)
            ? sameNameOldPack
            : this.rulePacksData.find((p) => p.catalog.worlds.includes(worldName));
        if (!oldPack || oldPack === nextPack) continue;
        const wRep = await oldPack.evolveWorld(nextPack, {
          world: worldName,
          humanAuthorized: options?.humanAuthorized,
        });
        worldEvolutionReports.push(wRep);
        if (!wRep.ok) {
          const primaryCode = wRep.violations?.[0]?.code ?? 'E_WORLD_EVOLUTION_DENIED';
          const detail =
            wRep.violations && wRep.violations.length > 0
              ? wRep.violations.map((v) => `${v.code}: ${v.message}`).join('; ')
              : 'rejected';
          throw new Error(
            `${primaryCode}: semantic world "${worldName}" failed evolution check (${detail})`,
          );
        }
      }
    }

    // 2. CAS commit (persisted only after all memory and world checks pass so failures leave no partial audit entries)
    const targetCasDir = options?.casStoreDir ?? this.casStoreDir;
    let casMerkleRoot: string | undefined;
    if (targetCasDir) {
      const cas = new AlangCASClient(targetCasDir);
      const packsToCommit = mode === 'patch' ? nextPacks : effectiveNextPacks;
      for (const pack of packsToCommit) {
        const receipt = await cas.commit(pack, {
          author: options?.author ?? actor.userId,
          humanAuthorized: options?.humanAuthorized,
        });
        if (!receipt.ok) {
          throw new Error(
            `${receipt.error_code ?? 'E_CAS_COMMIT_FAILED'}: CAS commit failed (${receipt.message ?? pack.name})`,
          );
        }
        if (receipt.merkle_root) {
          casMerkleRoot = receipt.merkle_root;
          this.lastCasMerkleRoot = receipt.merkle_root;
        }
      }
    }

    // 3. Layered digest check: if only world narrative evolved and contract digest is unchanged, avoid putting active tools/skills on probation
    const prevContractDigest = computeRulePacksDigest(this.rulePacksData);
    const nextContractDigest = computeRulePacksDigest(effectiveNextPacks);
    const contractChanged = prevContractDigest !== nextContractDigest;
    const fullSpecHash = computeFullRulePacksDigest(effectiveNextPacks);

    this.updateRules(effectiveNextPacks, nextValidators);
    const revalidation = await this.revalidateActions(actor, {
      archiveStaleLessons: contractChanged ? (options?.archiveStaleLessons ?? true) : false,
    });

    const activeSpecHash = revalidation.rulePackDigest;
    const probationToolIds = contractChanged
      ? this.toolRegistry.onRulePackEvolved(this.driver.domain, activeSpecHash)
      : [];
    for (const toolId of probationToolIds) {
      const updated = this.toolRegistry.getTool(toolId);
      if (updated) this.store.saveTool?.(updated);
    }

    const probationSkillIds = contractChanged
      ? this.skillRegistry.onRulePackEvolved(this.driver.domain, activeSpecHash)
      : [];
    for (const skillId of probationSkillIds) {
      const updated = this.skillRegistry.getSkill(skillId);
      if (updated) this.store.saveSkill?.(updated);
    }

    const scope = `${this.driver.domain}::${actor.tenantId}`;
    this.store.saveWatermark?.({
      domain: this.driver.domain,
      tenantId: actor.tenantId,
      currentVersion: this.driver.getCurrentVersion(),
      lastFencingToken: this.fencingSequencer.current(scope),
      activeSpecHash,
      casMerkleRoot: this.lastCasMerkleRoot,
      updatedAt: new Date().toISOString(),
    });

    return {
      evolutionReports,
      ...(worldEvolutionReports.length > 0 ? { worldEvolutionReports } : {}),
      casMerkleRoot,
      activeSpecHash,
      fullSpecHash,
      revalidation,
      probationToolIds,
      probationSkillIds,
      archivedLessonIds: revalidation.archivedLessonIds ?? [],
    };
  }

  /**
   * Full Action revalidation after rule upgrades:
   * replays historical observations of all active Actions against the new `.alang` rules;
   * compliant Actions are kept with updated digests, while non-compliant ones are invalidated and unlocked.
   */
  async revalidateActions(
    actor: ActorContext,
    options?: { archiveStaleLessons?: boolean },
  ): Promise<RevalidationReport> {
    if (
      !hasPermission(actor, 'state:approve') &&
      !hasPermission(actor, 'recipe:promote') &&
      !hasPermission(actor, 'state:commit')
    ) {
      assertPermission(actor, 'state:approve');
    }

    const rulePackDigest = computeRulePacksDigest(this.rulePacksData);
    const activeActions = this.listActions(actor.tenantId, false);
    const keptActions: string[] = [];
    const invalidatedActions: Array<{ actionId: string; name: string; reason: string }> = [];

    for (const action of activeActions) {
      if (action.tier === 'tier0_wasm') {
        if (action.validatedRuleDigest && action.validatedRuleDigest !== rulePackDigest) {
          const reason = 'Rules were upgraded; Tier-0 WASM reflex Action cannot auto-regress and must be recompiled and re-verified against the new rules';
          const invalidated = this.actionRegistry.invalidate(
            this.driver.domain,
            actor.tenantId,
            action.name,
            reason,
          );
          if (invalidated) {
            this.store.saveAction(invalidated);
          }
          invalidatedActions.push({ actionId: action.actionId, name: action.name, reason });
          continue;
        }
        const updated = this.actionRegistry.updateValidatedDigest(
          this.driver.domain,
          actor.tenantId,
          action.name,
          rulePackDigest,
        );
        if (updated) this.store.saveAction(updated);
        keptActions.push(action.name);
        continue;
      }

      let observations = action.observationIds
        .map((id) => this.observer.getObservation(id) as ExecutionObservation<TState> | undefined)
        .filter((o): o is ExecutionObservation<TState> => Boolean(o));

      if (observations.length === 0) {
        observations = this.observer
          .listObservations(this.driver.domain, actor.tenantId)
          .filter(
            (o) =>
              o.diffSignature === action.diffSignature &&
              o.paramKeys.join(',') === action.paramKeys.join(','),
          ) as ExecutionObservation<TState>[];
      }

      if (observations.length === 0) {
        if (action.validatedRuleDigest && action.validatedRuleDigest !== rulePackDigest) {
          const reason = 'Rules were upgraded and no historical regression samples exist to verify compatibility of this legacy Action';
          const invalidated = this.actionRegistry.invalidate(
            this.driver.domain,
            actor.tenantId,
            action.name,
            reason,
          );
          if (invalidated) {
            this.store.saveAction(invalidated);
            this.observer.unmarkCrystallized(
              this.driver.domain,
              actor.tenantId,
              action.diffSignature,
              action.paramKeys,
              action.normalizedHash,
            );
          }
          invalidatedActions.push({ actionId: action.actionId, name: action.name, reason });
          continue;
        }
        const updated = this.actionRegistry.updateValidatedDigest(
          this.driver.domain,
          actor.tenantId,
          action.name,
          rulePackDigest,
        );
        if (updated) this.store.saveAction(updated);
        keptActions.push(action.name);
        continue;
      }

      const regression = await verifyRegressionSuite<TState>({
        sourceCode: action.sourceCode,
        observations,
        availableActions: this.actionRegistry.getSourceMap(
          this.driver.domain,
          actor.tenantId,
        ),
        limits: this.runtimeLimits,
        validators: this.validatorsData,
        actor,
      });

      if (regression.ok) {
        const updated = this.actionRegistry.updateValidatedDigest(
          this.driver.domain,
          actor.tenantId,
          action.name,
          rulePackDigest,
        );
        if (updated) this.store.saveAction(updated);
        keptActions.push(action.name);
      } else {
        const reason = regression.failureReason ?? 'Failed validation against upgraded rules';
        const invalidated = this.actionRegistry.invalidate(
          this.driver.domain,
          actor.tenantId,
          action.name,
          reason,
        );
        if (invalidated) {
          this.store.saveAction(invalidated);
        }
        this.observer.unmarkCrystallized(
          this.driver.domain,
          actor.tenantId,
          action.diffSignature,
          action.paramKeys,
          action.normalizedHash,
        );
        invalidatedActions.push({
          actionId: action.actionId,
          name: action.name,
          reason,
        });
      }
    }

    let archivedLessonIds: string[] | undefined;
    if (options?.archiveStaleLessons) {
      const archivedLessons = this.lessonRegistry.archiveByStaleRuleDigest(
        this.driver.domain,
        actor.tenantId,
        rulePackDigest,
      );
      for (const lesson of archivedLessons) {
        this.store.saveLesson?.(lesson);
      }
      archivedLessonIds = archivedLessons.map((l) => l.lessonId);
    }

    return {
      rulePackDigest,
      checkedCount: activeActions.length,
      keptActions,
      invalidatedActions,
      ...(archivedLessonIds !== undefined ? { archivedLessonIds } : {}),
    };
  }

  /** Human approval of a pending transaction (approval_gate mode) */
  async approveTransaction(
    txId: string,
    approver: ActorContext,
    note?: string,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(approver, 'state:approve');
    return this.atomic(() => {
      const tx = { ...this.requireTx(txId, approver.tenantId) };
      this.assertDecidable(tx, 'approve', approver.principalKind);
      tx.approval = {
        approvedBy: approver.userId,
        approvedAt: new Date().toISOString(),
        note,
      };
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
      return tx;
    });
  }

  /** Reject a pending transaction */
  async rejectTransaction(
    txId: string,
    actor: ActorContext,
    reason: string,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'state:approve');
    const seen = this.requireTx(txId, actor.tenantId);
    // If a commit previously started without recording an outcome, it may have landed or still be in flight; never claim it didn't happen
    const head = seen.commitClaim ? (await this.resolveDriverVersion(actor)).version : seen.baseVersion;
    return this.atomic(() => {
      const tx = { ...this.requireTx(txId, actor.tenantId) };
      this.assertDecidable(tx, 'reject');
      this.assertClaimUnchanged(tx, seen);
      const unknown = tx.commitClaim !== undefined;
      tx.error = unknown ? `${commitOutcomeUnknown(tx, head)}; rejection reason: ${reason}` : `Transaction rejected: ${reason}`;
      tx.commitClaim = undefined;
      tx.status = unknown ? 'failed' : 'rejected';
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
      return tx;
    });
  }

  /** Commit a transaction that passed validation and approval gates (with optimistic version lock check) */
  async commitTransaction(
    txId: string,
    actor: ActorContext,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'state:commit');
    if (this.governanceMode === 'alang_flow') {
      throw new Error('In alang_flow mode, use advanceTransaction() to advance through the .alang flow to Commit');
    }

    const tx = { ...this.requireTx(txId, actor.tenantId) };
    this.assertDecidable(tx, 'commit');
    if (tx.afterState === undefined) {
      throw new Error(`Transaction ${txId} is in status "${tx.status}" and cannot be committed`);
    }
    if (tx.requiresApproval && !tx.approval) {
      throw new Error(`Transaction ${txId} requires human approval (state:approve) before committing`);
    }

    return this.commitVerifiedTransaction(tx, actor, []);
  }

  /**
   * Dispatch pending or retryable external side effects in the Transactional Outbox.
   * Guarantees idempotency: delivered or dead_letter records are never re-executed.
   * Also supports deterministic canary routing, e-Process promotion, and CUSUM quarantine fallback
   * for versioned handlers (registerVersionedEffectHandler).
   */
  async dispatchPendingEffects(
    tenantId?: string,
    options?: { canaryTrafficRatio?: number },
  ): Promise<EffectDispatchReport> {
    const abandoned = this.deadLetterAbandonedDispatches(tenantId);
    const all = this.store.loadOutboxEffects(this.driver.domain, { tenantId });
    const actionable = all.filter(
      (e) => e.status === 'pending' || e.status === 'failed_retryable',
    );
    const effectiveCanaryRatio = Math.min(
      1,
      Math.max(0, options?.canaryTrafficRatio ?? this.canaryTrafficRatio),
    );

    const report: EffectDispatchReport = {
      processed: 0,
      delivered: [],
      retryable: [],
      deadLettered: [...abandoned],
      skippedNoHandler: [],
    };
    const handlerRouting: NonNullable<EffectDispatchReport['handlerRouting']> = [];
    const handlerTransitions: NonNullable<EffectDispatchReport['handlerTransitions']> = [];

    const claimOutboxForDispatch = (effect: OutboxEffectRecord): boolean =>
      this.atomic(() => {
        const nowClaim = new Date().toISOString();
        if (effect.isCompensation) {
          // Older versions may have enqueued duplicate compensations: only the earliest may run, and once any delivers, the rest are dropped
          const siblings = compensationsOf(
            this.store.loadOutboxEffects(this.driver.domain, { tenantId: effect.tenantId, txId: effect.txId }),
            effect,
          );
          const redundant =
            siblings[0]?.effectId !== effect.effectId ||
            siblings.some(
              (s) => s.effectId !== effect.effectId && (s.status === 'delivered' || s.status === 'dispatching'),
            );
          if (redundant) {
            const dropped: OutboxEffectRecord = {
              ...effect,
              status: 'dead_letter',
              lastError: 'DUPLICATE_COMPENSATION_SUPPRESSED',
              updatedAt: nowClaim,
            };
            if (this.store.transitionOutboxStatus) {
              this.store.transitionOutboxStatus(effect.effectId, ['pending', 'failed_retryable'], dropped);
            } else {
              this.store.saveOutboxEffect(dropped);
            }
            return false;
          }
        }
        const nextRec: OutboxEffectRecord = {
          ...effect,
          status: 'dispatching',
          attempts: effect.attempts + 1,
          updatedAt: nowClaim,
          leaseHolder: this.leaseHolderId,
          leaseExpiresAt: Date.now() + this.outboxLeaseMs,
        };
        if (this.store.transitionOutboxStatus) {
          if (!this.store.transitionOutboxStatus(effect.effectId, ['pending', 'failed_retryable'], nextRec)) {
            return false;
          }
        } else {
          this.store.saveOutboxEffect(nextRec);
        }
        Object.assign(effect, nextRec);
        return true;
      });

    /** Renew dispatch lease while handler executes; stop and clear in-memory lease fields on completion or error */
    const runLeased = async (effect: OutboxEffectRecord, run: () => Promise<void> | void): Promise<void> => {
      const stop = keepRenewing(() => this.renewDispatchLease(effect.effectId), this.outboxLeaseMs);
      try {
        await run();
      } finally {
        stop();
        effect.leaseHolder = undefined;
        effect.leaseExpiresAt = undefined;
      }
    };

    const isUnknownStateNonRetryableError = (err: unknown, msg: string): boolean => {
      if (err && typeof err === 'object' && (err as { retryable?: unknown }).retryable === true) {
        return false;
      }
      return /\b(?:502|503|504)\b|bad gateway|gateway timeout|ETIMEDOUT|ECONNRESET|socket hang up|UNKNOWN_STATE/i.test(
        msg,
      );
    };

    const finalizeDeliveredWithBarrier = (effect: OutboxEffectRecord): boolean => {
      const doneRec: OutboxEffectRecord = {
        ...effect,
        status: 'delivered',
        lastError: undefined,
        updatedAt: new Date().toISOString(),
      };
      const delivered = this.atomic(() => {
        if (!this.store.transitionOutboxStatus) {
          this.store.saveOutboxEffect(doneRec);
          return true;
        }
        if (this.store.transitionOutboxStatus(effect.effectId, ['dispatching'], doneRec)) return true;
        const current = this.store.loadOutboxEffectById?.(effect.effectId);
        const expired =
          current?.status === 'dead_letter' && Boolean(current.lastError?.includes(DISPATCH_LEASE_EXPIRED));
        // Even if the lease was marked expired, the original dispatcher actually succeeded: still record as delivered
        if (expired) this.store.transitionOutboxStatus(effect.effectId, ['dead_letter'], doneRec);
        const rolledBack =
          !expired || this.store.loadTransactionById?.(effect.txId)?.status === 'rolled_back';
        if (!effect.isCompensation && rolledBack) {
          this.enqueueCompensation(
            effect,
            compensationsOf(
              this.store.loadOutboxEffects(effect.domain, { tenantId: effect.tenantId, txId: effect.txId }),
              effect,
            ).length > 0,
            effect.fencingToken,
            { rollbackReason: 'IN_FLIGHT_DISPATCH_POST_ROLLBACK_COMPENSATION' },
          );
        }
        return expired;
      });
      if (delivered) Object.assign(effect, doneRec);
      return delivered;
    };

    for (const effect of actionable) {
      const versionedList = this.versionedEffectHandlers.get(effect.effectName);
      const activeEntry = versionedList?.find(
        (e) => e.lifecycleState === 'active' && (!effect.isCompensation || Boolean(e.compensate)),
      );
      const canaryEntry = versionedList?.find(
        (e) =>
          e.lifecycleState === 'canary_active' && (!effect.isCompensation || Boolean(e.compensate)),
      );

      let selectedVersioned: VersionedEffectHandlerEntry | undefined;
      if (canaryEntry && activeEntry) {
        const hitCanary = shouldSampleCanary(
          `outbox:${effect.effectName}:${effect.effectId}:${canaryEntry.handlerId}`,
          effectiveCanaryRatio,
        );
        selectedVersioned = hitCanary ? canaryEntry : activeEntry;
      } else if (canaryEntry) {
        selectedVersioned = canaryEntry;
      } else if (activeEntry) {
        selectedVersioned = activeEntry;
      }

      if (selectedVersioned) {
        if (!claimOutboxForDispatch(effect)) {
          continue;
        }
        const chosenRoute =
          selectedVersioned.lifecycleState === 'canary_active' ? 'canary_active' : 'active';
        report.processed += 1;
        const now = effect.updatedAt;

        try {
          if (
            selectedVersioned.bridgeSpec?.scriptPath &&
            selectedVersioned.bridgeSpec?.expectedScriptSha256
          ) {
            await verifyBridgeScriptAttestation(
              selectedVersioned.bridgeSpec.bridgeId,
              selectedVersioned.bridgeSpec.scriptPath,
              selectedVersioned.bridgeSpec.expectedScriptSha256,
            );
          }

          const chosen = selectedVersioned;
          await runLeased(effect, () =>
            effect.isCompensation
              ? chosen.compensate!(structuredClone(effect))
              : chosen.execute(structuredClone(effect)),
          );

          selectedVersioned.invocations += 1;
          selectedVersioned.successes += 1;
          selectedVersioned.updatedAt = now;

          if (chosenRoute === 'canary_active') {
            const ep = updateEProcess(selectedVersioned.eProcess, 1.8);
            selectedVersioned.eProcess = ep.next;
            selectedVersioned.cusum = updateCusum(selectedVersioned.cusum, true);
            if (ep.promoted) {
              for (const other of versionedList ?? []) {
                if (
                  other.handlerId !== selectedVersioned.handlerId &&
                  other.lifecycleState === 'active'
                ) {
                  other.lifecycleState = 'superseded';
                  other.updatedAt = now;
                  this.persistEffectHandlerState(other);
                  handlerTransitions.push({
                    effectName: effect.effectName,
                    handlerId: other.handlerId,
                    version: other.version,
                    transitionedTo: 'superseded',
                  });
                }
              }
              selectedVersioned.lifecycleState = 'active';
              selectedVersioned.cusum = createInitialCusum(selectedVersioned.cusumOptions);
              handlerTransitions.push({
                effectName: effect.effectName,
                handlerId: selectedVersioned.handlerId,
                version: selectedVersioned.version,
                transitionedTo: 'active',
              });
            }
          } else {
            selectedVersioned.cusum = updateCusum(selectedVersioned.cusum, true);
          }

          this.persistEffectHandlerState(selectedVersioned);
          if (finalizeDeliveredWithBarrier(effect)) {
            report.delivered.push(effect.effectId);
          }
          handlerRouting.push({
            effectId: effect.effectId,
            effectName: effect.effectName,
            handlerId: selectedVersioned.handlerId,
            version: selectedVersioned.version,
            route: chosenRoute,
            succeeded: true,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          selectedVersioned.invocations += 1;
          selectedVersioned.failures += 1;
          selectedVersioned.updatedAt = now;

          let canaryQuarantinedWithFallback = false;
          if (chosenRoute === 'canary_active') {
            selectedVersioned.cusum = updateCusum(selectedVersioned.cusum, false);
            const ep = updateEProcess(selectedVersioned.eProcess, 0.4);
            selectedVersioned.eProcess = ep.next;

            if (selectedVersioned.cusum.alarmed) {
              selectedVersioned.lifecycleState = 'quarantined';
              handlerTransitions.push({
                effectName: effect.effectName,
                handlerId: selectedVersioned.handlerId,
                version: selectedVersioned.version,
                transitionedTo: 'quarantined',
              });
              canaryQuarantinedWithFallback = Boolean(activeEntry);
            } else if (ep.rejected) {
              selectedVersioned.lifecycleState = 'superseded';
              handlerTransitions.push({
                effectName: effect.effectName,
                handlerId: selectedVersioned.handlerId,
                version: selectedVersioned.version,
                transitionedTo: 'superseded',
              });
              canaryQuarantinedWithFallback = Boolean(activeEntry);
            }
          } else {
            selectedVersioned.cusum = updateCusum(selectedVersioned.cusum, false);
          }

          this.persistEffectHandlerState(selectedVersioned);
          const unknownNoBlindRetry =
            !effect.isCompensation &&
            !canaryQuarantinedWithFallback &&
            isUnknownStateNonRetryableError(err, msg);
          effect.lastError = unknownNoBlindRetry ? `UNKNOWN_STATE_NO_BLIND_RETRY: ${msg}` : msg;
          if (canaryQuarantinedWithFallback && effect.attempts >= effect.maxAttempts) {
            effect.maxAttempts = effect.attempts + 1;
          }
          effect.status =
            unknownNoBlindRetry || effect.attempts >= effect.maxAttempts
              ? 'dead_letter'
              : 'failed_retryable';
          if (this.store.transitionOutboxStatus) {
            this.store.transitionOutboxStatus(effect.effectId, ['dispatching'], effect);
          } else {
            this.store.saveOutboxEffect(effect);
          }
          if (effect.status === 'dead_letter') {
            report.deadLettered.push(effect.effectId);
          } else {
            report.retryable.push(effect.effectId);
          }
          handlerRouting.push({
            effectId: effect.effectId,
            effectName: effect.effectName,
            handlerId: selectedVersioned.handlerId,
            version: selectedVersioned.version,
            route: chosenRoute,
            succeeded: false,
          });
        }
        continue;
      }

      const handler = this.effectHandlers.get(effect.effectName);
      if (!handler || (effect.isCompensation && !handler.compensate)) {
        report.skippedNoHandler.push(effect.effectId);
        continue;
      }

      if (!claimOutboxForDispatch(effect)) {
        continue;
      }

      report.processed += 1;

      try {
        await runLeased(effect, () =>
          effect.isCompensation
            ? handler.compensate!(structuredClone(effect))
            : handler.execute(structuredClone(effect)),
        );
        if (finalizeDeliveredWithBarrier(effect)) {
          report.delivered.push(effect.effectId);
        }
        if (handlerRouting.length > 0) {
          handlerRouting.push({
            effectId: effect.effectId,
            effectName: effect.effectName,
            handlerId: 'legacy',
            version: 'legacy',
            route: 'legacy',
            succeeded: true,
          });
        }
      } catch (err) {
        if (err instanceof StaleTransactionError || err instanceof RemoteVersionConflictError) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        const unknownNoBlindRetry =
          !effect.isCompensation && isUnknownStateNonRetryableError(err, msg);
        effect.lastError = unknownNoBlindRetry ? `UNKNOWN_STATE_NO_BLIND_RETRY: ${msg}` : msg;
        effect.status =
          unknownNoBlindRetry || effect.attempts >= effect.maxAttempts
            ? 'dead_letter'
            : 'failed_retryable';
        if (this.store.transitionOutboxStatus) {
          this.store.transitionOutboxStatus(effect.effectId, ['dispatching'], effect);
        } else {
          this.store.saveOutboxEffect(effect);
        }
        if (effect.status === 'dead_letter') {
          report.deadLettered.push(effect.effectId);
        } else {
          report.retryable.push(effect.effectId);
        }
      }
    }

    if (handlerRouting.length > 0) {
      report.handlerRouting = handlerRouting;
    }
    if (handlerTransitions.length > 0) {
      report.handlerTransitions = handlerTransitions;
    }
    return report;
  }

  /** Dead-letter dispatching records whose lease expired: external outcome is unknown, so never auto-retry */
  private deadLetterAbandonedDispatches(tenantId?: string): string[] {
    const transition = this.store.transitionOutboxStatus?.bind(this.store);
    if (!transition) return [];
    return this.atomic(() => {
      const now = Date.now();
      return this.store
        .loadOutboxEffects(this.driver.domain, { tenantId, status: 'dispatching' })
        .filter(
          (e) =>
            isAbandonedDispatch(e, now) &&
            transition(e.effectId, ['dispatching'], {
              ...e,
              status: 'dead_letter',
              lastError: `UNKNOWN_STATE_NO_BLIND_RETRY: ${DISPATCH_LEASE_EXPIRED} dispatcher interrupted; external execution outcome is unknown, verify manually`,
              leaseHolder: undefined,
              leaseExpiresAt: undefined,
              updatedAt: new Date(now).toISOString(),
            }),
        )
        .map((e) => e.effectId);
    });
  }

  private renewDispatchLease(effectId: string): boolean {
    return this.atomic(() => {
      const current = this.store.loadOutboxEffectById?.(effectId);
      if (current?.status !== 'dispatching' || current.leaseHolder !== this.leaseHolderId) return false;
      return Boolean(
        this.store.transitionOutboxStatus?.(effectId, ['dispatching'], {
          ...current,
          leaseExpiresAt: Date.now() + this.outboxLeaseMs,
        }),
      );
    });
  }

  /** Trace the logical source version along the rollback tx chain in SQLite/memory to prevent append-only undo ping-pong */
  private resolveLogicalSourceVersion(physicalVersion: number, actor: ActorContext): number {
    const rollbackTargetByVersion = new Map<number, number>();
    const entityKey = entityKeyFor(this.driver, actor);
    for (const tx of this.store.loadTransactions<TState>(this.driver.domain)) {
      // Each entity has its own version sequence: ignore rollback records from other entities
      if (entityKey !== undefined && (tx.tenantId !== actor.tenantId || tx.entityKey !== entityKey)) continue;
      if (tx.mode === 'rollback' && tx.status === 'committed') {
        const target =
          typeof tx.params?.targetVersion === 'number' ? tx.params.targetVersion : undefined;
        if (target !== undefined) {
          rollbackTargetByVersion.set(tx.nextVersion, target);
        }
      }
    }
    let cursor = physicalVersion;
    const seen = new Set<number>();
    while (rollbackTargetByVersion.has(cursor) && !seen.has(cursor)) {
      seen.add(cursor);
      cursor = rollbackTargetByVersion.get(cursor)!;
    }
    return cursor;
  }

  /** One-click Undo to the previous logical version (monotonic append-only; consecutive undos walk back to v0 without ping-pong) */
  async undo(
    actor: ActorContext,
    reason = 'One-click Undo',
    expectedCurrentVersion?: number,
  ): Promise<TState> {
    const completed = await this.completePendingRollback(actor);
    if (completed) return completed.restored;
    const { version: current } = await this.resolveDriverVersion(actor);
    if (expectedCurrentVersion !== undefined && current !== expectedCurrentVersion) {
      throw new StaleTransactionError('undo', expectedCurrentVersion, current);
    }
    if (current <= 0) {
      throw new Error('Already at initial version v0; no changes to undo');
    }
    const logicalCurrent = this.resolveLogicalSourceVersion(current, actor);
    if (logicalCurrent <= 0) {
      throw new Error('Already at initial version v0; no changes to undo');
    }
    // Target is derived from `current`: fail if another writer advanced the version in the meantime
    return this.rollbackTo(logicalCurrent - 1, actor, reason, undefined, current);
  }

  /**
   * Roll back to a historical version (with Fenced Saga Outbox Barrier and rollback CAS against concurrent writes):
   *   - If incomingFencingToken is given, validates strict monotonicity against the SQLite watermark (blocks zombie rollbacks)
   *   - Runs atomic append-only rollback with expectedCurrentVersion=prevVersion so concurrent newer commits are not clobbered
   *   - Records a mode='rollback' tx chain entry so consecutive undo() calls trace logical prior versions cleanly
   *   - Cancels pending/dispatching forward Outbox effects and enqueues compensations for already-delivered ones
   */
  async rollbackTo(
    targetVersion: number,
    actor: ActorContext,
    reason = 'Version rollback',
    incomingFencingToken?: number,
    expectedCurrentVersion?: number,
  ): Promise<TState> {
    assertPermission(actor, 'state:rollback');
    const completed = await this.completePendingRollback(actor);
    if (completed && completed.targetVersion === targetVersion) return completed.restored;
    const scope = `${this.driver.domain}::${actor.tenantId}`;
    this.syncFencingWatermarkFromStore(scope, actor.tenantId);
    if (incomingFencingToken !== undefined) {
      this.fencingSequencer.assertFresh(scope, incomingFencingToken);
    }

    const { version: prevVersion } = await this.resolveDriverVersion(actor);
    if (expectedCurrentVersion !== undefined && prevVersion !== expectedCurrentVersion) {
      throw new StaleTransactionError('rollback', expectedCurrentVersion, prevVersion);
    }
    const entityKey = entityKeyFor(this.driver, actor);
    if (entityKey !== undefined) this.assertRollbackEntityClear(actor, entityKey, targetVersion, prevVersion);

    const shared =
      this.driver instanceof SqliteStateDriver && this.driver.store === this.store
        ? this.driver
        : undefined;
    let written: KernelTransaction<TState>[] = [];
    const record = (restored: TState, afterVersion: number): void => {
      written = this.writeRollbackRecords({
        actor,
        reason,
        targetVersion,
        prevVersion,
        afterVersion,
        restored,
        incomingFencingToken,
        entityKey,
      });
    };
    const cacheWritten = (): void => {
      for (const tx of written) this.transactions.set(tx.txId, tx);
    };

    if (shared) {
      if (shared.rollbackState !== SqliteStateDriver.prototype.rollbackState) {
        throw new TransactionDecisionError(
          'E_ROLLBACK_OVERRIDE_UNSUPPORTED',
          'Subclasses of SqliteStateDriver sharing a store must override rollbackStateSync() so rollback and audit records commit in one transaction',
        );
      }
      // Version, rollback record, watermark, and Outbox commit in a single transaction: all or nothing
      let restored: TState;
      try {
        restored = this.atomic(() => {
          const state = shared.rollbackStateSync(targetVersion, actor, reason, prevVersion);
          record(state, prevVersion + 1);
          return state;
        });
      } catch (err) {
        if (err instanceof RemoteVersionConflictError) {
          throw new StaleTransactionError('rollback', prevVersion, err.actualVersion ?? prevVersion);
        }
        throw err;
      }
      cacheWritten();
      return restored;
    }

    const restored = await this.driver.rollbackState(targetVersion, actor, reason, prevVersion);
    // On CAS success the new version is always prevVersion + 1; re-reading afterward might see another process's commit
    const storeBacked = (this.driver as { storeBackedVersions?: boolean }).storeBackedVersions === true;
    const afterVersion = storeBacked ? prevVersion + 1 : this.driver.getCurrentVersion();
    const write = (): void => {
      this.atomic(() => record(restored, afterVersion));
      cacheWritten();
    };
    try {
      write();
    } catch (err) {
      if (
        this.driver instanceof InMemoryStateDriver &&
        this.driver.rollbackState === InMemoryStateDriver.prototype.rollbackState &&
        this.driver.getCurrentVersion() === afterVersion
      ) {
        this.driver.revertUncommitted(afterVersion);
        throw err;
      }
      this.pendingRollbacks.set(this.pendingRollbackKey(actor), { targetVersion, version: afterVersion, restored, write });
      throw new TransactionDecisionError(
        'E_ROLLBACK_UNRECORDED',
        `State rolled back to v${targetVersion} content (now v${afterVersion}), but writing rollback records failed. ` +
          'Retry undo() in the same process after fixing storage to flush only the records; if the process exited, use rollbackTo() with an explicit version instead of undo()',
        { cause: err },
      );
    }
    return restored;
  }

  /** Rollback cancels/compensates external effects: refuse before mutating state if entity ownership of intermediate txs is ambiguous */
  private assertRollbackEntityClear(
    actor: ActorContext,
    entityKey: string,
    target: number,
    current: number,
  ): void {
    const unclear = findUnclearRollbackTx(
      this.store.loadTransactions<TState>(this.driver.domain),
      { tenantId: actor.tenantId, entityKey },
      { target, current },
    );
    if (!unclear) return;
    throw new TransactionDecisionError(
      'E_ROLLBACK_ENTITY_AMBIGUOUS',
      `Cannot roll back from v${current} to v${target}: transaction ${unclear.txId} at v${unclear.nextVersion} ` +
        (unclear.entityKey === undefined
          ? 'was written by an older version without an entity key'
          : 'was written with a different rlsScope or entityId configuration, so entity ownership is ambiguous') +
        '; rolling back could cancel or compensate another entity\'s side effects, so it was aborted. ' +
        'Set driver entityId to a constant string for single-entity domains, or a function of actor for multi-entity domains, and revert this transaction externally',
    );
  }

  private pendingRollbackKey(actor: ActorContext): string {
    return `${actor.tenantId}\n${entityKeyFor(this.driver, actor) ?? ''}`;
  }

  /** Flush previously unrecorded rollback audit records; if version is still at that rollback, return it as completed */
  private async completePendingRollback(
    actor: ActorContext,
  ): Promise<{ targetVersion: number; restored: TState } | undefined> {
    const key = this.pendingRollbackKey(actor);
    const pending = this.pendingRollbacks.get(key);
    if (!pending) return undefined;
    assertPermission(actor, 'state:rollback');
    // Read version first: keep pending entry if the read fails so we don't roll back an extra step next time
    const { version } = await this.resolveDriverVersion(actor);
    if (this.pendingRollbacks.get(key) !== pending) return undefined;
    pending.write();
    this.pendingRollbacks.delete(key);
    return version === pending.version ? pending : undefined;
  }

  /** Write all rollback records (caller manages transaction boundary); returns written txs to update cache after commit */
  private writeRollbackRecords(input: {
    actor: ActorContext;
    reason: string;
    targetVersion: number;
    prevVersion: number;
    afterVersion: number;
    restored: TState;
    incomingFencingToken?: number;
    entityKey?: string;
  }): KernelTransaction<TState>[] {
    const { actor, reason, targetVersion, prevVersion, afterVersion, restored, entityKey } = input;
    const scope = `${this.driver.domain}::${actor.tenantId}`;
    const specHash = computeRulePacksDigest(this.rulePacksData);
    const rollbackFencing = this.allocateFencingTokenForCommit(
      scope,
      actor.tenantId,
      afterVersion,
      specHash,
      input.incomingFencingToken,
    );
    const nowRollback = new Date().toISOString();

    if ((this.driver as { storeBackedVersions?: boolean }).storeBackedVersions !== true) {
      this.store.saveVersion(this.driver.domain, afterVersion, restored);
    }
    this.store.saveWatermark?.({
      domain: this.driver.domain,
      tenantId: actor.tenantId,
      currentVersion: afterVersion,
      lastFencingToken: rollbackFencing,
      activeSpecHash: specHash,
      casMerkleRoot: this.lastCasMerkleRoot,
      updatedAt: nowRollback,
    });

    this.txSeq += 1;
    const rollbackTx: KernelTransaction<TState> = {
      txId: `tx-rb-${Date.now()}-${this.txSeq}-${randomBytes(4).toString('hex')}`,
      domain: this.driver.domain,
      tenantId: actor.tenantId,
      actorUserId: actor.userId,
      mode: 'rollback',
      goal: reason,
      sourceCode: `rollback:v${prevVersion}->v${targetVersion}`,
      params: { targetVersion, revertedFromVersion: prevVersion },
      baseVersion: prevVersion,
      nextVersion: afterVersion,
      status: 'committed',
      requiresApproval: false,
      validation: { ok: true, issues: [] },
      beforeState: (this.driver.getVersionState(prevVersion) ?? restored) as TState,
      afterState: restored,
      diffPaths: [],
      tokensUsed: 0,
      fencingToken: rollbackFencing,
      createdAt: nowRollback,
      updatedAt: nowRollback,
      ...(entityKey === undefined ? {} : { entityKey }),
    };
    const written = [rollbackTx];
    this.store.saveTransaction(rollbackTx);

    const sameEntityTxIds = new Set<string>();
    for (const tx of this.store.loadTransactions<TState>(this.driver.domain)) {
      if (entityKey !== undefined && tx.entityKey !== entityKey) continue;
      sameEntityTxIds.add(tx.txId);
      if (
        tx.tenantId === actor.tenantId &&
        tx.status === 'committed' &&
        tx.mode !== 'rollback' &&
        tx.nextVersion > targetVersion &&
        tx.nextVersion <= prevVersion
      ) {
        tx.status = 'rolled_back';
        tx.updatedAt = nowRollback;
        this.store.saveTransaction(tx);
        written.push(tx);
      }
    }

    const effects = this.store.loadOutboxEffects(this.driver.domain, { tenantId: actor.tenantId });
    const effectKey = (e: OutboxEffectRecord): string => `${e.txId}\n${e.effectName}`;
    const compensated = new Set(effects.filter((e) => e.isCompensation).map(effectKey));
    for (const eff of effects) {
      if (eff.isCompensation || eff.version <= targetVersion || eff.version > prevVersion) continue;
      if (entityKey !== undefined && !sameEntityTxIds.has(eff.txId)) continue;
      if (eff.status === 'pending' || eff.status === 'failed_retryable' || eff.status === 'dispatching') {
        eff.status = 'dead_letter';
        eff.lastError = 'CANCELLED_BY_FENCED_ROLLBACK';
        eff.updatedAt = nowRollback;
        this.store.saveOutboxEffect(eff);
      } else if (eff.status === 'delivered') {
        this.enqueueCompensation(eff, compensated.has(effectKey(eff)), rollbackFencing, {
          rollbackToVersion: targetVersion,
          rollbackFencingToken: rollbackFencing,
          rollbackReason: reason,
          rolledBackBy: actor.userId,
        });
      }
    }
    return written;
  }

  /** Enqueue at most one compensation per forward side effect over its lifetime (across legacy keys, pending, and dead_letter) */
  private enqueueCompensation(
    eff: OutboxEffectRecord,
    alreadyCompensated: boolean,
    fencingToken: number | undefined,
    extraPayload: Record<string, unknown>,
  ): void {
    if (!this.hasCompensatorForEffect(eff.effectName)) return;
    if (alreadyCompensated) return;
    this.effectSeq += 1;
    const now = new Date().toISOString();
    this.store.saveOutboxEffect({
      effectId: `eff-${Date.now()}-${this.effectSeq}-${randomBytes(3).toString('hex')}`,
      idempotencyKey: `compensate:${eff.idempotencyKey}`,
      txId: eff.txId,
      domain: eff.domain,
      tenantId: eff.tenantId,
      version: eff.version,
      fencingToken,
      effectName: eff.effectName,
      isCompensation: true,
      payload: { ...structuredClone(eff.payload), ...extraPayload },
      status: 'pending',
      attempts: 0,
      maxAttempts: eff.maxAttempts,
      createdAt: now,
      updatedAt: now,
    });
  }

  /**
   * Manually approve and crystallize a candidate (for `suggest` mode):
   * runs 100% regression verification against historical observations before registering.
   */
  async approveCrystallization(
    candidateId: string,
    actor: ActorContext,
    input?: { name?: string; description?: string },
  ): Promise<CrystallizedAction> {
    assertPermission(actor, 'recipe:promote');
    const candidate = this.observer.getCandidate(candidateId, actor.tenantId);
    if (!candidate) {
      throw new Error(`Crystallization candidate not found: ${candidateId}`);
    }
    if (candidate.status !== 'pending') {
      throw new Error(`Crystallization candidate ${candidateId} is in status "${candidate.status}" and cannot be promoted again`);
    }

    return this.crystallizeCandidate(candidate, actor, {
      name: input?.name ?? candidate.suggestedName,
      description: input?.description ?? 'Action detected by PatternObserver and crystallized after regression verification',
      autoCrystallized: false,
    });
  }

  /** Close the persistent store connection (releases file locks) */
  close(): void {
    this.store.close();
  }

  private enforceEpistemicInput(envelope?: EpistemicInputEnvelope): EpistemicLevel {
    if (!envelope) return 'verified';
    const rejectUnpromoted = this.epistemicPolicy?.rejectUnpromotedTaint ?? true;
    if (!rejectUnpromoted) return envelope.level;

    if (
      envelope.level === 'axiom' ||
      envelope.level === 'verified' ||
      envelope.level === 'grounded'
    ) {
      return envelope.level;
    }

    if (envelope.level === 'untrusted') {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        'Refusing to evolve core state directly from unpromoted untrusted taint input',
      );
    }

    if (!envelope.opinion) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        'Claim-level input must provide a subjective logic opinion and pass promote_quorum before writing',
      );
    }

    const minBelief = this.epistemicPolicy?.minBeliefPpm ?? 800_000;
    const maxUncertainty = this.epistemicPolicy?.maxUncertaintyPpm ?? 150_000;
    const promoted = promoteQuorum(
      true,
      envelope.level,
      envelope.opinion,
      minBelief,
      maxUncertainty,
    );
    return promoted.level;
  }

  private async executeWasmReflexAction(
    action: CrystallizedAction,
    options: InvokeActionOptions,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(options.actor, 'snapshot:read');
    if (
      !hasPermission(options.actor, 'state:commit') &&
      !hasPermission(options.actor, 'state:propose')
    ) {
      assertPermission(options.actor, 'state:commit');
    }

    if (
      !action.wasmBase64 ||
      !action.wasmSha256 ||
      !action.wasmTransformName ||
      !action.wasmInputSchema ||
      !action.wasmOutputSchema
    ) {
      throw new Error(`Tier-0 WASM Action "${action.name}" is missing required binary or ABI metadata`);
    }

    const scope = `${this.driver.domain}::${options.actor.tenantId}`;
    if (options.fencingToken !== undefined) {
      this.fencingSequencer.assertFresh(scope, options.fencingToken);
    }

    this.txSeq += 1;
    const txId = `tx-${Date.now()}-${this.txSeq}-${randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();
    const snapshot = await this.readDriverSnapshot(options.actor);
    const baseVersion = snapshot.version;
    const beforeState = snapshot.state;
    const draftState = this.driver.cloneState(beforeState);
    const params = options.params ?? {};

    const tx: KernelTransaction<TState> = {
      txId,
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
      actorUserId: options.actor.userId,
      mode: 'crystallized_action',
      actionName: action.name,
      goal: options.goal ?? `Invoke Tier-0 WASM reflex Action: ${action.name}`,
      sourceCode: action.sourceCode,
      params: structuredClone(params),
      baseVersion,
      baseRevisionTag: snapshot.revisionTag,
      nextVersion: baseVersion + 1,
      status: 'failed',
      requiresApproval: this.governanceMode !== 'direct_tx',
      epistemicLevel: 'verified',
      validation: { ok: false, issues: [] },
      beforeState,
      diffPaths: [],
      tokensUsed: 0,
      createdAt: now,
      updatedAt: now,
    };

    try {
      const wasmBytes = new Uint8Array(Buffer.from(action.wasmBase64, 'base64'));
      const res = this.wasmPool.runTransform({
        wasmBytes,
        expectedSha256: action.wasmSha256,
        transformName: action.wasmTransformName,
        inputSchema: action.wasmInputSchema,
        outputSchema: action.wasmOutputSchema,
        inputParams: params,
      });

      if (!res.ok) {
        tx.status = 'failed';
        tx.error = `WASM_TRANSFORM_REJECTED: ${action.wasmTransformName} input failed formal pre- or post-conditions`;
        tx.validation = {
          ok: false,
          issues: [
            {
              code: `WASM:${action.wasmTransformName}:REJECTED`,
              message: tx.error,
              severity: 'error',
            },
          ],
        };
        tx.updatedAt = new Date().toISOString();
        this.persistTx(tx);
        return tx;
      }

      for (const outSpec of action.wasmOutputSchema) {
        setValueAtDotPath(draftState, outSpec.statePath, res.outputs[outSpec.name]);
      }

      tx.afterState = draftState;
      tx.diffPaths = computeStateDiffPaths(beforeState, draftState);

      const combinedReport = await this.validateStateWithValidators(
        beforeState,
        draftState,
        params,
        options.actor,
        tx.requiresApproval,
      );
      tx.validation = combinedReport;
      tx.requiresApproval = Boolean(combinedReport.requiresHumanApproval);

      if (!combinedReport.ok) {
        tx.status = 'failed';
        tx.error = combinedReport.issues.map((i) => `${i.code}: ${i.message}`).join('; ');
        tx.updatedAt = new Date().toISOString();
        this.persistTx(tx);
        return tx;
      }

      if (this.governanceMode === 'direct_tx' && !tx.requiresApproval) {
        assertPermission(options.actor, 'state:commit');
        return await this.commitVerifiedTransaction(tx, options.actor, [], options.fencingToken);
      }

      if (this.governanceMode === 'alang_flow' && this.flowPolicy) {
        tx.flowContext = this.flowPolicy.pack.createFlow<AlangFlowContextShape>(
          this.flowPolicy.flowName,
        );
      }

      tx.baseStateDigest = this.digestVersionState(tx.baseVersion);
      tx.status = 'staged';
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
      return tx;
    } catch (err) {
      tx.status = 'failed';
      tx.error = err instanceof Error ? err.message : String(err);
      tx.updatedAt = new Date().toISOString();
      try {
        this.persistTx(tx);
      } catch {
        // Even if persisting the tx fails, propagate the original error (especially TX_COMMIT_OUTCOME_UNKNOWN)
      }
      throw err;
    }
  }

  private async executeStateMutation(input: {
    actor: ActorContext;
    goal: string;
    mode: 'agent_code' | 'crystallized_action';
    actionName?: string;
    sourceCode: string;
    params: Record<string, unknown>;
    tokensUsed: number;
    epistemicLevel?: EpistemicLevel;
    incomingFencingToken?: number;
    expectedBaseVersion?: number;
  }): Promise<KernelTransaction<TState>> {
    assertPermission(input.actor, 'snapshot:read');
    if (
      !hasPermission(input.actor, 'state:commit') &&
      !hasPermission(input.actor, 'state:propose')
    ) {
      assertPermission(input.actor, 'state:commit');
    }

    const scope = `${this.driver.domain}::${input.actor.tenantId}`;
    if (input.incomingFencingToken !== undefined) {
      this.fencingSequencer.assertFresh(scope, input.incomingFencingToken);
    }

    this.txSeq += 1;
    const txId = `tx-${Date.now()}-${this.txSeq}-${randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();
    const snapshot = await this.readDriverSnapshot(input.actor);
    const baseVersion = snapshot.version;
    if (
      input.expectedBaseVersion !== undefined &&
      baseVersion !== input.expectedBaseVersion
    ) {
      throw new StaleTransactionError(txId, input.expectedBaseVersion, baseVersion);
    }
    const beforeState = snapshot.state;
    const draftInputState = this.driver.cloneState(beforeState);
    const availableActions = this.actionRegistry.getSourceMap(
      this.driver.domain,
      input.actor.tenantId,
    );

    const tx: KernelTransaction<TState> = {
      txId,
      domain: this.driver.domain,
      tenantId: input.actor.tenantId,
      actorUserId: input.actor.userId,
      mode: input.mode,
      actionName: input.actionName,
      goal: input.goal,
      sourceCode: input.sourceCode,
      params: structuredClone(input.params),
      baseVersion,
      baseRevisionTag: snapshot.revisionTag,
      nextVersion: baseVersion + 1,
      status: 'failed',
      requiresApproval: this.governanceMode !== 'direct_tx',
      epistemicLevel: input.epistemicLevel ?? 'verified',
      validation: { ok: false, issues: [] },
      beforeState,
      diffPaths: [],
      tokensUsed: input.tokensUsed,
      createdAt: now,
      updatedAt: now,
    };

    try {
      const isolated = await executeIsolatedTransform<TState>({
        sourceCode: input.sourceCode,
        state: draftInputState,
        params: input.params,
        availableActions,
        limits: this.runtimeLimits,
      });

      const afterState = isolated.nextState;
      tx.afterState = afterState;
      tx.diffPaths = computeStateDiffPaths(beforeState, afterState);

      // CaMeL taint-laundering guard: forbid copying vault-protected untrusted field contents into unprotected paths
      const taintLabels = this.resolveEffectiveFieldLabels(beforeState);
      if (taintLabels && Object.keys(taintLabels).length > 0) {
        const launderedPath = detectUntrustedTaintLaundering(beforeState, afterState, taintLabels);
        if (launderedPath) {
          throw new EpistemicSecurityError(
            'E_EPISTEMIC_TAINT_VIOLATION',
            `Detected suspected taint laundering: protected untrusted field content copied to unprotected path "${launderedPath}"`,
          );
        }
      }

      const combinedReport = await this.validateStateWithValidators(
        beforeState,
        afterState,
        input.params,
        input.actor,
        tx.requiresApproval,
      );
      tx.validation = combinedReport;
      tx.requiresApproval = Boolean(combinedReport.requiresHumanApproval);

      if (!combinedReport.ok) {
        tx.status = 'failed';
        tx.error = combinedReport.issues.map((i) => `${i.code}: ${i.message}`).join('; ');
        tx.updatedAt = new Date().toISOString();
        this.persistTx(tx);
        return tx;
      }

      if (this.governanceMode === 'direct_tx' && !tx.requiresApproval) {
        assertPermission(input.actor, 'state:commit');
        return await this.commitVerifiedTransaction(
          tx,
          input.actor,
          [],
          input.incomingFencingToken,
        );
      }

      if (this.governanceMode === 'alang_flow' && this.flowPolicy) {
        tx.flowContext = this.flowPolicy.pack.createFlow<AlangFlowContextShape>(
          this.flowPolicy.flowName,
        );
      }

      tx.baseStateDigest = this.digestVersionState(tx.baseVersion);
      tx.status = 'staged';
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
      return tx;
    } catch (err) {
      tx.status = 'failed';
      tx.error = err instanceof Error ? err.message : String(err);
      tx.updatedAt = new Date().toISOString();
      try {
        this.persistTx(tx);
      } catch {
        // Even if persisting the tx fails, propagate the original error (especially TX_COMMIT_OUTCOME_UNKNOWN)
      }
      throw err;
    }
  }

  private async validateStateWithValidators(
    beforeState: TState,
    afterState: TState,
    params: Record<string, unknown>,
    actor: ActorContext,
    initialRequiresApproval: boolean,
  ): Promise<ValidationReport> {
    const allIssues: ValidationIssue[] = [];
    let allOk = true;
    let validatorRequiresApproval = false;
    let mergedSummary: Record<string, unknown> | undefined;
    for (const validator of this.validatorsData) {
      const report = await validator({
        before: beforeState,
        after: afterState,
        params,
        actor,
      });
      if (report.requiresHumanApproval) {
        validatorRequiresApproval = true;
      }
      if (report.summary) {
        mergedSummary = { ...(mergedSummary ?? {}), ...report.summary };
      }
      if (report.issues.length > 0) {
        allIssues.push(...report.issues);
      }
      if (!report.ok) {
        allOk = false;
      }
    }
    const hasErrorIssue = allIssues.some((i) => i.severity === 'error');
    return {
      ok: allOk && !hasErrorIssue,
      issues: allIssues,
      ...(mergedSummary ? { summary: mergedSummary } : {}),
      requiresHumanApproval: initialRequiresApproval || validatorRequiresApproval,
    };
  }

  private syncFencingWatermarkFromStore(scope: string, tenantId: string): void {
    const watermarks = this.store.loadWatermarks?.(this.driver.domain);
    if (!watermarks) return;
    const found = watermarks.find((w) => w.tenantId === tenantId);
    if (found && found.lastFencingToken > this.fencingSequencer.current(scope)) {
      this.fencingSequencer.hydrateWatermark(scope, found.lastFencingToken);
    }
  }

  private allocateFencingTokenForCommit(
    scope: string,
    tenantId: string,
    currentVersion: number,
    specHash: string,
    incomingFencingToken?: number,
  ): number {
    this.syncFencingWatermarkFromStore(scope, tenantId);
    if (incomingFencingToken !== undefined) {
      return this.fencingSequencer.validateAndAdvance(scope, incomingFencingToken);
    }
    if (this.store.allocateNextFencingToken) {
      const allocated = this.store.allocateNextFencingToken(
        this.driver.domain,
        tenantId,
        currentVersion,
        specHash,
        this.lastCasMerkleRoot,
      );
      this.fencingSequencer.hydrateWatermark(scope, allocated);
      return allocated;
    }
    return this.fencingSequencer.issueNext(scope);
  }

  private digestVersionState(version: number): string | undefined {
    const state = this.driver.getVersionState(version);
    return state === undefined ? undefined : computeCanonicalDigest(toJsonValue(state));
  }

  /**
   * Identical version numbers do not guarantee identical content (0.9.1 reused versions after undo),
   * so staged transactions also compare content. Legacy transactions without a digest compare beforeState;
   * remote drivers without version history rely on version numbers and revisionTag.
   */
  private async assertStagedBaseUnchanged(
    tx: KernelTransaction<TState>,
    actor: ActorContext,
  ): Promise<void> {
    const full = this.driver.getVersionState(tx.baseVersion);
    if (full === undefined) return;
    const live = toJsonValue(full);
    let unchanged: boolean;
    if (tx.baseStateDigest !== undefined) {
      unchanged = computeCanonicalDigest(live) === tx.baseStateDigest;
    } else {
      const before = toJsonValue(tx.beforeState);
      unchanged =
        isDeepStrictEqual(before, live) ||
        isDeepStrictEqual(before, toJsonValue((await this.readDriverSnapshot(actor)).state));
    }
    if (!unchanged) {
      throw new StaleTransactionError(
        tx.txId,
        tx.baseVersion,
        tx.baseVersion,
        `version is still v${tx.baseVersion}, but state content changed since staging`,
      );
    }
  }

  private async commitVerifiedTransaction(
    tx: KernelTransaction<TState>,
    actor: ActorContext,
    flowEffects: string[],
    incomingFencingToken?: number,
    loadedRevision = txRevision(tx),
  ): Promise<KernelTransaction<TState>> {
    if (tx.afterState === undefined) {
      throw new Error(`Transaction ${tx.txId} is missing afterState and cannot be committed`);
    }

    const scope = `${this.driver.domain}::${actor.tenantId}`;
    this.syncFencingWatermarkFromStore(scope, actor.tenantId);
    if (incomingFencingToken !== undefined) {
      this.fencingSequencer.assertFresh(scope, incomingFencingToken);
    }

    const remoteHead = await this.resolveDriverVersion(actor);
    const currentVersion = remoteHead.version;
    if (
      tx.baseVersion !== currentVersion ||
      (tx.baseRevisionTag !== undefined &&
        remoteHead.revisionTag !== undefined &&
        tx.baseRevisionTag !== remoteHead.revisionTag)
    ) {
      throw new StaleTransactionError(tx.txId, tx.baseVersion, currentVersion);
    }
    if (tx.status === 'staged') {
      await this.assertStagedBaseUnchanged(tx, actor);
    }

    const targetVersion = currentVersion + 1;
    const entityKey = entityKeyFor(this.driver, actor);
    const specHash = computeRulePacksDigest(this.rulePacksData);
    const now = new Date().toISOString();
    // Snapshot pre-commit fields so the tx object can be restored cleanly if any step fails before commit
    const { status, baseVersion, nextVersion, fencingToken, casMerkleRoot, updatedAt } = tx;
    const restoreTx = (): void => {
      Object.assign(tx, { status, baseVersion, nextVersion, fencingToken, casMerkleRoot, updatedAt });
    };
    tx.commitClaim = undefined;

    if (this.driver instanceof SqliteStateDriver && this.driver.store === this.store) {
      try {
        this.driver.store.runAtomic(() => {
          this.assertUnchanged(tx.txId, loadedRevision);

          (this.driver as SqliteStateDriver<TState>).commitStateSync(tx.afterState!, {
            version: targetVersion,
            actor,
            summary: tx.goal,
            approvedBy: tx.approval?.approvedBy,
            expectedRevisionTag: tx.baseRevisionTag,
          });

          const effectiveFencing = this.allocateFencingTokenForCommit(
            scope,
            actor.tenantId,
            targetVersion,
            specHash,
            incomingFencingToken,
          );

          tx.baseVersion = currentVersion;
          tx.nextVersion = targetVersion;
          tx.fencingToken = effectiveFencing;
          if (this.lastCasMerkleRoot) {
            tx.casMerkleRoot = this.lastCasMerkleRoot;
          }
          tx.status = 'committed';
          tx.updatedAt = now;

          this.persistTx(tx);
          this.store.saveWatermark?.({
            domain: this.driver.domain,
            tenantId: actor.tenantId,
            currentVersion: targetVersion,
            lastFencingToken: effectiveFencing,
            activeSpecHash: specHash,
            casMerkleRoot: this.lastCasMerkleRoot,
            updatedAt: now,
          });
          this.saveOutboxRecords(this.buildCommitEffects(tx, actor, flowEffects));
        });
      } catch (err) {
        restoreTx();
        if (err instanceof RemoteVersionConflictError) {
          throw new StaleTransactionError(
            tx.txId,
            tx.baseVersion,
            err.actualVersion ?? currentVersion,
          );
        }
        throw err;
      }
    } else {
      // Async driver commit: claim the tx first so concurrent decisions/commits are rejected while in flight
      const releaseClaim = this.claimForCommit(tx, loadedRevision);
      let mayBeApplied = true;
      try {
        try {
          await this.driver.commitState(tx.afterState, {
            version: targetVersion,
            actor,
            summary: tx.goal,
            approvedBy: tx.approval?.approvedBy,
            expectedRevisionTag: tx.baseRevisionTag,
          });
        } catch (err) {
          if (err instanceof RemoteVersionConflictError) {
            mayBeApplied = false;
            throw new StaleTransactionError(
              tx.txId,
              tx.baseVersion,
              err.actualVersion ?? currentVersion,
            );
          }
          mayBeApplied = !this.knownNotCommitted(targetVersion);
          throw err;
        }

        try {
          const effectiveFencing = this.allocateFencingTokenForCommit(
            scope,
            actor.tenantId,
            targetVersion,
            specHash,
            incomingFencingToken,
          );

          tx.baseVersion = currentVersion;
          tx.nextVersion = targetVersion;
          tx.fencingToken = effectiveFencing;
          if (this.lastCasMerkleRoot) {
            tx.casMerkleRoot = this.lastCasMerkleRoot;
          }
          if (entityKey !== undefined) tx.entityKey = entityKey;
          tx.status = 'committed';
          tx.updatedAt = now;

          const effects = this.buildCommitEffects(tx, actor, flowEffects);
          persistCommittedTransactionAtomically({
            store: this.store,
            driver: this.driver,
            targetVersion,
            tx,
            watermark: {
              domain: this.driver.domain,
              tenantId: actor.tenantId,
              currentVersion: targetVersion,
              lastFencingToken: effectiveFencing,
              activeSpecHash: specHash,
              casMerkleRoot: this.lastCasMerkleRoot,
              updatedAt: now,
            },
            persistTx: (record) => this.persistTx(record),
            enqueueEffects: () => this.saveOutboxRecords(effects),
          });
        } catch (err) {
          // In-memory state has no transaction rollback: revert the version just written so retries do not double-apply
          if (
            this.driver instanceof InMemoryStateDriver &&
            this.driver.commitState === InMemoryStateDriver.prototype.commitState
          ) {
            this.driver.revertUncommitted(targetVersion);
            mayBeApplied = false;
            restoreTx();
          }
          throw err;
        }
      } catch (err) {
        throw mayBeApplied ? unknownOutcomeError(tx, err) : err;
      } finally {
        releaseClaim(mayBeApplied);
      }
    }

    if (tx.mode === 'agent_code') {
      try {
        await this.observeAndMaybeCrystallize(tx, actor, tx.params);
      } catch {
        // State is already committed; background observation/crystallization errors must never mark the tx as failed
      }
    }
    return tx;
  }

  private saveOutboxRecords(records: OutboxEffectRecord[]): void {
    for (const record of records) {
      this.store.saveOutboxEffect(record);
    }
  }

  private buildCommitEffects(
    tx: KernelTransaction<TState>,
    actor: ActorContext,
    flowEffects: string[],
  ): OutboxEffectRecord[] {
    const items = new Map<
      string,
      { effectName: string; payload: Record<string, unknown>; maxAttempts: number }
    >();

    if (this.effectExtractor) {
      for (const item of this.effectExtractor({ tx, actor, flowEffects })) {
        items.set(item.effectName, {
          effectName: item.effectName,
          payload: item.payload,
          maxAttempts: Math.max(1, item.maxAttempts ?? 3),
        });
      }
    }

    const commitEffectName = this.flowPolicy?.commitEffect;
    for (const effName of flowEffects) {
      if (effName === commitEffectName) continue;
      if (!items.has(effName)) {
        items.set(effName, {
          effectName: effName,
          payload: {
            txId: tx.txId,
            goal: tx.goal,
            version: tx.nextVersion,
            params: structuredClone(tx.params),
          },
          maxAttempts: 3,
        });
      }
    }

    return Array.from(items.values(), (item) => {
      this.effectSeq += 1;
      const now = new Date().toISOString();
      const record: OutboxEffectRecord = {
        effectId: `eff-${Date.now()}-${this.effectSeq}-${randomBytes(3).toString('hex')}`,
        idempotencyKey: `${tx.txId}:${item.effectName}`,
        txId: tx.txId,
        domain: tx.domain,
        tenantId: tx.tenantId,
        version: tx.nextVersion,
        fencingToken: tx.fencingToken,
        al2aSessionId:
          typeof item.payload.al2aSessionId === 'string'
            ? item.payload.al2aSessionId
            : undefined,
        transcriptMerkleRoot:
          typeof item.payload.transcriptMerkleRoot === 'string'
            ? item.payload.transcriptMerkleRoot
            : undefined,
        effectName: item.effectName,
        isCompensation: false,
        payload: structuredClone(item.payload),
        status: 'pending',
        attempts: 0,
        maxAttempts: item.maxAttempts,
        createdAt: now,
        updatedAt: now,
      };
      return record;
    });
  }

  private async observeAndMaybeCrystallize(
    tx: KernelTransaction<TState>,
    actor: ActorContext,
    params: Record<string, unknown> = {},
  ): Promise<void> {
    if (tx.afterState === undefined) return;
    const { observation, candidate } = this.observer.recordCommitted({
      domain: tx.domain,
      tenantId: tx.tenantId,
      actorUserId: tx.actorUserId,
      goal: tx.goal,
      sourceCode: tx.sourceCode,
      beforeState: tx.beforeState,
      params,
      afterState: tx.afterState,
    });
    this.store.saveObservation(observation);
    if (candidate) {
      this.store.saveCandidate(candidate);
    }

    if (candidate && this.observer.mode === 'auto') {
      const sampleGoals = Array.from(
        new Set(
          candidate.observationIds
            .map((id) => this.observer.getObservation(id)?.goal?.trim())
            .filter((g): g is string => Boolean(g)),
        ),
      ).slice(0, 3);
      const goalHint = sampleGoals.length > 0 ? ` (Goal: ${sampleGoals.join(' / ')})` : '';
      await this.crystallizeCandidate(candidate, actor, {
        name: candidate.suggestedName,
        description: `Auto-crystallized 0-Token Action after ${candidate.occurrences} verified observations${goalHint}`,
        autoCrystallized: true,
      });
    }
  }

  /**
   * In-place hot upgrade on long-tail fallback self-healing (Action Supersede):
   * runs strict regression with the new code over all historical observations + the new observation.
   * Replaces the old Action only on 100% pass across all cases and deterministic validators.
   */
  private async trySupersedeFallbackAction(input: {
    previousAction: CrystallizedAction;
    newSourceCode: string;
    newBeforeState: TState;
    newParams: Record<string, unknown>;
    newAfterState: TState;
    goal: string;
    actor: ActorContext;
  }): Promise<FulfillResult<TState>['supersededAction']> {
    const prev = input.previousAction;
    const oldObs = prev.observationIds
      .map((id) => this.observer.getObservation(id) as ExecutionObservation<TState> | undefined)
      .filter((o): o is ExecutionObservation<TState> => Boolean(o));

    const allObs = this.observer.listObservations(this.driver.domain, input.actor.tenantId) as ExecutionObservation<TState>[];
    const latestObs = allObs[allObs.length - 1];
    const syntheticNewObs: ExecutionObservation<TState> =
      latestObs && latestObs.goal === input.goal
        ? latestObs
        : {
            observationId: `obs-supersede-${Date.now()}`,
            domain: this.driver.domain,
            tenantId: input.actor.tenantId,
            actorUserId: input.actor.userId,
            goal: input.goal,
            sourceCode: input.newSourceCode,
            normalizedHash: normalizeTransformCode(input.newSourceCode).normalizedHash,
            diffSignature: prev.diffSignature,
            paramKeys: Object.keys(input.newParams).sort(),
            beforeState: structuredClone(input.newBeforeState),
            params: structuredClone(input.newParams),
            afterState: structuredClone(input.newAfterState),
            committedAt: new Date().toISOString(),
          };

    const combinedMap = new Map<string, ExecutionObservation<TState>>();
    for (const o of oldObs) combinedMap.set(o.observationId, o);
    combinedMap.set(syntheticNewObs.observationId, syntheticNewObs);
    const combinedObservations = Array.from(combinedMap.values());

    if (combinedObservations.length === 0) return undefined;

    const regression = await verifyRegressionSuite<TState>({
      sourceCode: input.newSourceCode,
      observations: combinedObservations,
      availableActions: this.actionRegistry.getSourceMap(
        this.driver.domain,
        input.actor.tenantId,
      ),
      limits: this.runtimeLimits,
      validators: this.validatorsData,
      actor: input.actor,
    });

    if (!regression.ok) {
      return undefined;
    }

    const invalidated = this.actionRegistry.invalidate(
      this.driver.domain,
      input.actor.tenantId,
      prev.name,
      'superseded_by_fallback_evolution',
    );
    if (invalidated) {
      this.store.saveAction(invalidated);
    }
    this.observer.unmarkCrystallized(
      this.driver.domain,
      input.actor.tenantId,
      prev.diffSignature,
      prev.paramKeys,
      prev.normalizedHash,
    );

    const { normalizedHash } = normalizeTransformCode(input.newSourceCode);
    const ruleDigest = computeRulePacksDigest(this.rulePacksData);
    const upgraded = this.actionRegistry.register({
      domain: this.driver.domain,
      tenantId: input.actor.tenantId,
      name: prev.name,
      description: prev.description,
      sourceCode: input.newSourceCode,
      normalizedHash,
      diffSignature: prev.diffSignature,
      paramKeys: [...prev.paramKeys],
      observationIds: combinedObservations.map((o) => o.observationId),
      validatedRuleDigest: ruleDigest,
      promotedBy: input.actor.userId,
      autoCrystallized: true,
      regressionCount: regression.passedCount,
    });
    this.store.saveAction(upgraded);

    return {
      previousActionId: prev.actionId,
      newActionId: upgraded.actionId,
      name: upgraded.name,
      regressionPassedCount: regression.passedCount,
    };
  }

  private async crystallizeCandidate(
    candidate: CrystallizationCandidate,
    actor: ActorContext,
    meta: { name: string; description: string; autoCrystallized: boolean },
  ): Promise<CrystallizedAction> {
    const observations = candidate.observationIds
      .map((id) => this.observer.getObservation(id))
      .filter((o): o is ExecutionObservation<TState> => Boolean(o));

    const regression = await verifyRegressionSuite<TState>({
      sourceCode: candidate.representativeCode,
      observations,
      availableActions: this.actionRegistry.getSourceMap(
        this.driver.domain,
        candidate.tenantId,
      ),
      limits: this.runtimeLimits,
      validators: this.validatorsData,
      actor,
    });

    if (!regression.ok) {
      throw new Error(`Auto-crystallization regression verification failed: ${regression.failureReason}`);
    }

    const { normalizedHash } = normalizeTransformCode(candidate.representativeCode);
    const ruleDigest = computeRulePacksDigest(this.rulePacksData);
    const action = this.actionRegistry.register({
      name: meta.name,
      description: meta.description,
      domain: candidate.domain,
      tenantId: candidate.tenantId,
      sourceCode: candidate.representativeCode,
      normalizedHash,
      diffSignature: candidate.diffSignature,
      paramKeys: candidate.paramKeys,
      observationIds: candidate.observationIds,
      validatedRuleDigest: ruleDigest,
      promotedBy: actor.userId,
      autoCrystallized: meta.autoCrystallized,
      regressionCount: regression.passedCount,
    });
    this.observer.markCrystallized(candidate.candidateId);
    this.store.saveAction(action);
    this.store.saveCandidate(candidate);
    return action;
  }

  // ============================================================================
  // SL-AESA v3: Read-only tool evolution, burnable holdout, causal sleep consolidation, and model-epoch upgrades
  // ============================================================================

  /** Register a burnable differentially private holdout epoch and persist it */
  registerHoldoutEpoch(epoch: BurnableHoldoutEpoch): void {
    this.holdoutPool.registerEpoch(epoch);
    this.store.saveHoldoutEpoch?.(epoch);
  }

  /** Rotate a burned holdout epoch to its causal successor epoch and persist it */
  rotateHoldoutEpoch(previousEpochId: string, nextEpoch: BurnableHoldoutEpoch): void {
    this.holdoutPool.rotateEpoch(previousEpochId, nextEpoch);
    this.store.saveHoldoutEpoch?.(nextEpoch);
  }

  /** Record a candidate read-only diagnostic tool observation (supports semantic merging, zero-literal-leak checks, tier2_attested_cli, and cross-task promotion) */
  registerReadOnlyToolObservation(input: {
    actor: ActorContext;
    name: string;
    description: string;
    sovereigntyClass?: VerificationSovereigntyClass;
    sourceCode?: string;
    behavioralSignatureHash: string;
    ioShapeSignature: string;
    taskGoalDigest: string;
    sessionId: string;
    securityLabel?: DualSecurityLabel;
    originModelEpoch?: string;
    sensitiveLiterals?: string[];
    tier?: 'tier0_wasm' | 'tier1_isolate' | 'tier2_attested_cli';
    externalBridge?: AttestedExternalBridgeSpec;
  }): { tool: CanonicalReadOnlyTool; merged: boolean; transitionedTo?: AssetLifecycleState } {
    const tier = input.tier ?? (input.externalBridge ? 'tier2_attested_cli' : 'tier1_isolate');
    if (tier === 'tier2_attested_cli') {
      if (!input.externalBridge) {
        throw new Error('tier2_attested_cli read-only tools must provide an externalBridge spec');
      }
      if (input.externalBridge.capabilityMode !== 'read_only_inspector') {
        throw new ExternalBridgeError(
          'BRIDGE_CAPABILITY_MISMATCH',
          input.externalBridge.bridgeId,
          `Read-only tool can only bind a bridge spec with capabilityMode "read_only_inspector" (got "${input.externalBridge.capabilityMode}")`,
        );
      }
    }
    const effectiveSourceCode =
      input.sourceCode ??
      (input.externalBridge
        ? `/* tier2_attested_cli:${input.externalBridge.bridgeId}@${input.externalBridge.version}:${input.externalBridge.expectedScriptSha256 ?? 'unpinned'} */`
        : '');
    if (!effectiveSourceCode) {
      throw new Error('registerReadOnlyToolObservation requires either sourceCode or externalBridge');
    }

    const defaultLabel: DualSecurityLabel = input.securityLabel ?? {
      integrityLevel: 'verified',
      confidentialityClearance: {
        tenantId: input.actor.tenantId,
        requiredPermissions: ['snapshot:read'],
        rlsScopeTag: 'global_schema_only',
      },
      provenanceDagRoot: createHash('sha256')
        .update(`${this.driver.domain}\0${input.actor.tenantId}\0${input.name}`, 'utf8')
        .digest('hex'),
      ancestorSourceIds: [],
    };
    const res = this.toolRegistry.registerCandidateObservation({
      tenantId: input.actor.tenantId,
      domain: this.driver.domain,
      name: input.name,
      description: input.description,
      sovereigntyClass: input.sovereigntyClass ?? 'class_a_formal',
      sourceCode: effectiveSourceCode,
      behavioralSignatureHash: input.behavioralSignatureHash,
      ioShapeSignature: input.ioShapeSignature,
      taskGoalDigest: input.taskGoalDigest,
      sessionId: input.sessionId,
      securityLabel: defaultLabel,
      validatedRuleDigest: computeRulePacksDigest(this.rulePacksData),
      originModelEpoch: input.originModelEpoch ?? this.currentModelEpochData,
      sensitiveLiterals: input.sensitiveLiterals,
      tier,
      externalBridge: input.externalBridge,
    });
    this.store.saveTool?.(res.tool);
    return res;
  }

  /** Register a SHA-256 attested Tier-2 external read-only CLI tool observation (auto-derives digests and integrates with Holdout/Canary/e-Process/CUSUM) */
  registerAttestedExternalTool(input: {
    actor: ActorContext;
    name: string;
    description: string;
    externalBridge: AttestedExternalBridgeSpec;
    taskGoalDigest: string;
    sessionId: string;
    sovereigntyClass?: VerificationSovereigntyClass;
    securityLabel?: DualSecurityLabel;
    originModelEpoch?: string;
    sensitiveLiterals?: string[];
  }): { tool: CanonicalReadOnlyTool; merged: boolean; transitionedTo?: AssetLifecycleState } {
    const bridgeDigest = createHash('sha256')
      .update(
        `${input.externalBridge.bridgeId}\0${input.externalBridge.version}\0${input.externalBridge.expectedScriptSha256 ?? ''}`,
        'utf8',
      )
      .digest('hex');
    const ioShapeDigest = createHash('sha256')
      .update(
        `${input.externalBridge.capabilityMode}\0${JSON.stringify(input.externalBridge.outputDeclassifier ?? null)}`,
        'utf8',
      )
      .digest('hex');
    return this.registerReadOnlyToolObservation({
      actor: input.actor,
      name: input.name,
      description: input.description,
      sovereigntyClass: input.sovereigntyClass ?? 'class_b_grounded',
      behavioralSignatureHash: bridgeDigest,
      ioShapeSignature: ioShapeDigest,
      taskGoalDigest: input.taskGoalDigest,
      sessionId: input.sessionId,
      securityLabel: input.securityLabel,
      originModelEpoch: input.originModelEpoch,
      sensitiveLiterals: input.sensitiveLiterals,
      tier: 'tier2_attested_cli',
      externalBridge: input.externalBridge,
    });
  }

  /** Evaluate a qualifying tool against a burnable differentially private holdout epoch and decide promotion to canary_active */
  qualifyToolWithHoldout(
    toolId: string,
    input: {
      epochId: string;
      trainScore: number;
      holdoutScore: number;
      threshold: number;
      maxGap: number;
      sigma: number;
      noiseSeed?: number;
    },
  ): { tool: CanonicalReadOnlyTool; verdict: ThresholdoutVerdict } {
    const verdict = this.holdoutPool.evaluateThresholdout(input);
    const updatedEpoch = this.holdoutPool.getEpoch(input.epochId);
    if (updatedEpoch) this.store.saveHoldoutEpoch?.(updatedEpoch);
    const tool = this.toolRegistry.promoteToCanary(toolId, verdict);
    this.store.saveTool?.(tool);
    return { tool, verdict };
  }

  /** Record an online outcome for a read-only tool (drives e-Process promotion or CUSUM drift alarm) */
  recordToolOnlineOutcome(
    toolId: string,
    input: { success: boolean; likelihoodRatio?: number },
  ): { tool: CanonicalReadOnlyTool; transitionedTo?: AssetLifecycleState } {
    const res = this.toolRegistry.recordOnlineOutcome(toolId, input);
    this.store.saveTool?.(res.tool);
    return res;
  }

  /** Execute an authorized read-only tool in the zero-capability SSI sandbox or a SHA-256 attested Tier-2 external CLI bridge */
  async runReadOnlyTool<TResult = unknown>(options: {
    actor: ActorContext;
    toolIdOrName: string;
    params?: Record<string, unknown>;
    env?: DeterministicExecutionEnv;
    fieldLabels?: FieldLabelMap;
    allowNonActive?: boolean;
  }): Promise<VerifiedExecutionEnvelope<TResult>> {
    assertPermission(options.actor, 'snapshot:read');
    const candidates = this.toolRegistry.listTools({
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
    });
    const tool = candidates.find(
      (t) => t.toolId === options.toolIdOrName || t.name === options.toolIdOrName,
    );
    if (!tool) {
      throw new Error(`Read-only tool not found: ${options.toolIdOrName}`);
    }
    if (!options.allowNonActive && tool.state !== 'active' && tool.state !== 'canary_active') {
      throw new Error(
        `Read-only tool "${tool.name}" (${tool.toolId}) is in state "${tool.state}" and cannot be invoked online`,
      );
    }
    for (const reqPerm of tool.securityLabel.confidentialityClearance.requiredPermissions) {
      assertPermission(options.actor, reqPerm);
    }

    const scopedState = await this.driver.readState(options.actor);

    if (tool.tier === 'tier2_attested_cli') {
      if (!tool.externalBridge) {
        throw new Error(`Tier-2 external read-only tool "${tool.name}" is missing an externalBridge spec`);
      }
      if (tool.externalBridge.capabilityMode !== 'read_only_inspector') {
        throw new ExternalBridgeError(
          'BRIDGE_CAPABILITY_MISMATCH',
          tool.externalBridge.bridgeId,
          'Read-only tool cannot dispatch a non-read_only_inspector external bridge spec',
        );
      }

      const bridgeRes = await invokeAttestedBridge(
        tool.externalBridge,
        {
          domain: this.driver.domain,
          tenantId: options.actor.tenantId,
          state: scopedState,
          params: options.params ?? {},
        },
        { allowedExecutables: this.allowedBridgeExecutables },
      );

      if (!bridgeRes.ok) {
        throw new ExternalBridgeError(
          bridgeRes.errorCode ?? 'BRIDGE_NON_ZERO_EXIT',
          tool.externalBridge.bridgeId,
          bridgeRes.stderr ?? 'External read-only tool execution failed',
        );
      }

      const output = bridgeRes.stdoutJson as TResult;
      const outputJson = JSON.stringify(output ?? null);
      const outputBytes = Buffer.byteLength(outputJson, 'utf8');
      const derivedLabel: DualSecurityLabel = structuredClone(tool.securityLabel);
      if (tool.externalBridge.outputDeclassifier) {
        derivedLabel.integrityLevel = 'grounded';
      }

      return {
        output,
        witness: {
          pointReads: [
            {
              path: `$bridge.${tool.externalBridge.bridgeId}`,
              valueDigest:
                bridgeRes.verifiedScriptSha256 ??
                createHash('sha256').update(outputJson, 'utf8').digest('hex'),
            },
          ],
          absenceReads: [],
          containerKeysetReads: [],
          writePaths: [],
        },
        derivedOutputLabel: derivedLabel,
        durationMs: bridgeRes.durationMs,
        outputBytes,
        env: options.env ?? {
          logicalTimestamp: new Date().toISOString(),
          deterministicSeed: 0,
        },
      };
    }

    const mergedLabels: FieldLabelMap | undefined =
      this.fieldLabels || options.fieldLabels
        ? { ...(this.fieldLabels ?? {}), ...(options.fieldLabels ?? {}) }
        : undefined;

    return executeReadOnlyToolWithWitness<TState, TResult>({
      sourceCode: tool.sourceCode,
      state: scopedState,
      params: options.params,
      env: options.env,
      fieldLabels: mergedLabels,
      defaultLabel: tool.securityLabel,
      limits: this.runtimeLimits,
    });
  }

  /** Semantic alias for runReadOnlyTool() (supports both tier1_isolate and tier2_attested_cli) */
  async invokeReadOnlyTool<TResult = unknown>(options: {
    actor: ActorContext;
    toolIdOrName: string;
    params?: Record<string, unknown>;
    env?: DeterministicExecutionEnv;
    fieldLabels?: FieldLabelMap;
    allowNonActive?: boolean;
  }): Promise<VerifiedExecutionEnvelope<TResult>> {
    return this.runReadOnlyTool<TResult>(options);
  }

  /** Record a task execution trace (success/failure contrast) for offline causal sleep consolidation */
  recordExecutionTrace(trace: ExecutionTraceRecord): void {
    const cloned = structuredClone(trace);
    if (!cloned.recordedAt) {
      cloned.recordedAt = new Date().toISOString();
    }
    if (!cloned.modelEpoch) {
      cloned.modelEpoch = this.currentModelEpochData;
    }
    this.executionTraces.push(cloned);
    this.store.saveExecutionTrace?.(cloned);
  }

  /** List recorded execution traces for a tenant (for auditing and custom queries) */
  listExecutionTraces(tenantId?: string): ExecutionTraceRecord[] {
    return this.executionTraces
      .filter((t) => t.domain === this.driver.domain && (!tenantId || t.tenantId === tenantId))
      .map((t) => structuredClone(t));
  }

  /** Run offline causal-attribution sleep consolidation to package high-contribution components into candidate skill packs */
  consolidateSkills(options: {
    actor: ActorContext;
    defaultLabel?: DualSecurityLabel;
    minCooccurrence?: number;
    pairwiseInterference?: Record<string, string[]>;
    sensitiveLiterals?: string[];
    evaluatedModelEpoch?: string;
    /** Filter traces by rule pack digest: 'current', 'all' (or omitted for no filter), or a specific digest */
    rulePackDigest?: string | 'current' | 'all';
    /** Filter traces by model epoch: 'current', 'all' (or omitted for no filter), or a specific epoch */
    modelEpoch?: string | 'current' | 'all';
    /** Only include traces recorded at or after this ISO timestamp */
    sinceTimestamp?: string;
    /** Sliding window max age in ms: only include traces within this window before `now` */
    maxTraceAgeMs?: number;
    /** Reference timestamp for sliding window calculation (defaults to current time) */
    now?: Date | string;
  }): {
    candidateSkills: ConsolidatedSkillPack[];
    prunedNoiseAssets: CausalAssetAttribution[];
    attributions: CausalAssetAttribution[];
    totalTraceCount: number;
    filteredTraceCount: number;
  } {
    const currentDigest = computeRulePacksDigest(this.rulePacksData);
    const tenantTraces = this.executionTraces.filter(
      (t) => t.domain === this.driver.domain && t.tenantId === options.actor.tenantId,
    );

    const targetRuleDigest =
      options.rulePackDigest === 'current'
        ? currentDigest
        : options.rulePackDigest && options.rulePackDigest !== 'all'
          ? options.rulePackDigest
          : undefined;
    const targetModelEpoch =
      options.modelEpoch === 'current'
        ? this.currentModelEpochData
        : options.modelEpoch && options.modelEpoch !== 'all'
          ? options.modelEpoch
          : undefined;

    const nowMs =
      options.now instanceof Date
        ? options.now.getTime()
        : typeof options.now === 'string'
          ? Date.parse(options.now)
          : Date.now();
    const sinceMs = options.sinceTimestamp ? Date.parse(options.sinceTimestamp) : undefined;
    const windowStartMs =
      options.maxTraceAgeMs !== undefined ? nowMs - Math.max(0, options.maxTraceAgeMs) : undefined;
    const cutoffMs =
      sinceMs !== undefined && windowStartMs !== undefined
        ? Math.max(sinceMs, windowStartMs)
        : sinceMs ?? windowStartMs;

    const filteredTraces = tenantTraces.filter((t) => {
      if (targetRuleDigest !== undefined && t.rulePackDigest !== targetRuleDigest) return false;
      if (targetModelEpoch !== undefined && t.modelEpoch !== targetModelEpoch) return false;
      if (cutoffMs !== undefined && Number.isFinite(cutoffMs)) {
        if (!t.recordedAt) return false;
        const ts = Date.parse(t.recordedAt);
        if (!Number.isFinite(ts) || ts < cutoffMs) return false;
      }
      return true;
    });

    const defaultLabel: DualSecurityLabel = options.defaultLabel ?? {
      integrityLevel: 'grounded',
      confidentialityClearance: {
        tenantId: options.actor.tenantId,
        requiredPermissions: ['snapshot:read'],
        rlsScopeTag: 'global_schema_only',
      },
      provenanceDagRoot: createHash('sha256')
        .update(`${this.driver.domain}\0${options.actor.tenantId}\0skills`, 'utf8')
        .digest('hex'),
      ancestorSourceIds: [],
    };
    const res = consolidateSkillsOffline({
      domain: this.driver.domain,
      tenantId: options.actor.tenantId,
      traces: filteredTraces,
      defaultLabel,
      rulePackDigest: currentDigest,
      minCooccurrence: options.minCooccurrence,
      pairwiseInterference: options.pairwiseInterference,
      sensitiveLiterals: options.sensitiveLiterals,
      evaluatedModelEpoch: options.evaluatedModelEpoch ?? this.currentModelEpochData,
    });
    for (const skill of res.candidateSkills) {
      this.skillRegistry.registerSkill(skill);
      this.store.saveSkill?.(skill);
    }
    return {
      ...res,
      totalTraceCount: tenantTraces.length,
      filteredTraceCount: filteredTraces.length,
    };
  }

  /** Evaluate a candidate skill pack against a burnable holdout epoch and decide promotion to canary_active */
  qualifySkillWithHoldout(
    skillId: string,
    input: {
      epochId: string;
      trainScore: number;
      holdoutScore: number;
      threshold: number;
      maxGap: number;
      sigma: number;
      noiseSeed?: number;
    },
  ): { skill: ConsolidatedSkillPack; verdict: ThresholdoutVerdict } {
    const verdict = this.holdoutPool.evaluateThresholdout(input);
    const updatedEpoch = this.holdoutPool.getEpoch(input.epochId);
    if (updatedEpoch) this.store.saveHoldoutEpoch?.(updatedEpoch);
    const skill = this.skillRegistry.promoteToCanary(skillId, verdict);
    this.store.saveSkill?.(skill);
    return { skill, verdict };
  }

  /** Record an online outcome for a skill pack (drives e-Process promotion or CUSUM drift demotion) */
  recordSkillOnlineOutcome(
    skillId: string,
    input: { success: boolean; likelihoodRatio?: number },
  ): { skill: ConsolidatedSkillPack; transitionedTo?: AssetLifecycleState } {
    const res = this.skillRegistry.recordOnlineOutcome(skillId, input);
    this.store.saveSkill?.(res.skill);
    return res;
  }

  private getEvolutionEngineContext(): EvolutionEngineContext {
    return {
      domain: this.driver.domain,
      toolRegistry: this.toolRegistry,
      skillRegistry: this.skillRegistry,
      lessonRegistry: this.lessonRegistry,
      store: this.store,
      getRulePacks: () => this.rulePacksData,
      getModelEpoch: () => this.currentModelEpochData,
      setModelEpoch: (epoch) => {
        this.currentModelEpochData = epoch;
      },
      probeReadOnlyTool: ({ actor, toolIdOrName, params }) =>
        this.runReadOnlyTool({ actor, toolIdOrName, params, allowNonActive: true }),
    };
  }

  /** Model-epoch upgrade scan: updates currentModelEpoch and moves older-epoch tools/skills into probation for counterfactual ablation */
  onModelEpochUpgraded(newModelEpoch: string): {
    probationToolIds: string[];
    probationSkillIds: string[];
  } {
    return handleModelEpochUpgrade(this.getEvolutionEngineContext(), newModelEpoch);
  }

  /** List read-only diagnostic tools for a tenant (optionally filtered by lifecycle state) */
  listTools(tenantId?: string, state?: AssetLifecycleState): CanonicalReadOnlyTool[] {
    return this.toolRegistry.listTools({
      domain: this.driver.domain,
      tenantId,
      state,
    });
  }

  /** List consolidated skill packs for a tenant (optionally filtered by lifecycle state) */
  listSkills(tenantId?: string, state?: AssetLifecycleState): ConsolidatedSkillPack[] {
    return this.skillRegistry.listSkills({
      domain: this.driver.domain,
      tenantId,
      state,
    });
  }

  /** List read-only tools and skill packs currently in probation awaiting counterfactual ablation */
  listProbationAssets(tenantId?: string): {
    tools: CanonicalReadOnlyTool[];
    skills: ConsolidatedSkillPack[];
  } {
    return {
      tools: this.toolRegistry.listTools({
        domain: this.driver.domain,
        tenantId,
        state: 'probation',
      }),
      skills: this.skillRegistry.listSkills({
        domain: this.driver.domain,
        tenantId,
        state: 'probation',
      }),
    };
  }

  /** Resolve a probation read-only tool and persist it (pass -> active, zero/negative gain -> superseded, violation -> quarantined) */
  resolveToolProbation(
    toolId: string,
    input: {
      actor: ActorContext;
      passedRuleCheck: boolean;
      passRateDeltaBps: number;
      newRuleDigest?: string;
      newModelEpoch?: string;
    },
  ): CanonicalReadOnlyTool {
    return resolveToolProbationInEngine(this.getEvolutionEngineContext(), toolId, input);
  }

  /** Resolve a probation skill pack and persist it (pass -> active, zero/negative gain -> superseded, violation -> quarantined; archives bound apprenticeship lessons on retire by default) */
  resolveSkillProbation(
    skillId: string,
    input: {
      actor: ActorContext;
      passedRuleCheck: boolean;
      passRateDeltaBps: number;
      newRuleDigest?: string;
      newModelEpoch?: string;
      /** Auto-archive bound apprenticeship lessons when the skill pack is retired to superseded or quarantined (default: true; preserves manual_note) */
      archiveBoundLessonsOnRetire?: boolean;
    },
  ): ConsolidatedSkillPack {
    return resolveSkillProbationInEngine(this.getEvolutionEngineContext(), skillId, input);
  }

  /**
   * Lightweight counterfactual probation ablation helper:
   * computes passRateDeltaBps from paired cases (withAsset vs withoutAsset) and optional tool sandbox probing,
   * then resolves and persists the asset as active / superseded / quarantined.
   */
  async runProbationAblation(options: {
    actor: ActorContext;
    assetKind: 'tool' | 'skill';
    assetId: string;
    cases?: ProbationAblationCase[];
    evaluator?: () => Promise<ProbationAblationCase[]> | ProbationAblationCase[];
    /** Optional probe params when assetKind === 'tool' to verify safe execution in the zero-capability sandbox first */
    toolProbeParams?: Record<string, unknown>;
    newModelEpoch?: string;
    /** Auto-archive bound apprenticeship lessons when a skill pack is retired to superseded/quarantined (default: true) */
    archiveBoundLessonsOnRetire?: boolean;
  }): Promise<ProbationAblationReport> {
    return runProbationAblationInEngine(this.getEvolutionEngineContext(), options);
  }

  private atomic<T>(fn: () => T): T {
    return this.store.runAtomic ? this.store.runAtomic(fn) : fn();
  }

  private assertDecidable(
    tx: KernelTransaction<TState>,
    action: TxAction,
    principalKind?: ActorContext['principalKind'],
  ): void {
    const refusal = decisionRefusal(tx, action, principalKind);
    if (refusal) throw new TransactionDecisionError(refusal.code, refusal.message);
  }

  /** Must be called inside atomic(): if a commit started while waiting, prior reads can no longer be trusted */
  private assertClaimUnchanged(latest: KernelTransaction<TState>, seen: KernelTransaction<TState>): void {
    if (latest.commitClaim?.holder !== seen.commitClaim?.holder) {
      throw new TransactionDecisionError('TX_CONCURRENT_UPDATE', `Transaction ${latest.txId} started committing during processing; reload and retry`);
    }
  }

  /** Must be called inside atomic(): reject writeback if stored transaction changed since it was read */
  private assertUnchanged(txId: string, loadedRevision: string): KernelTransaction<TState> | undefined {
    const stored = this.store.loadTransactionById?.<TState>(txId);
    if (!stored) return undefined;
    if (stored.status === 'rejected' || stored.status === 'committed') {
      throw new TransactionDecisionError(
        'TX_CONCURRENT_UPDATE',
        `Transaction ${txId} is already terminal ("${stored.status}") in the database; refusing duplicate commit or resurrection`,
      );
    }
    if (stored.commitClaim && stored.commitClaim.expiresAt > Date.now()) {
      throw new TransactionDecisionError('TX_COMMIT_IN_PROGRESS', `Transaction ${txId} is currently committing`);
    }
    if (txRevision(stored) !== loadedRevision) {
      throw new TransactionDecisionError(
        'TX_CONCURRENT_UPDATE',
        `Transaction ${txId} was modified by another call or process during handling; reload and retry`,
      );
    }
    return stored;
  }

  /** Whether a commit error proves the write did not land: only built-in local drivers cannot have late writes */
  private knownNotCommitted(targetVersion: number): boolean {
    const { commitState } = this.driver;
    // InMemoryStateDriver only throws before mutating state
    if (commitState === InMemoryStateDriver.prototype.commitState) return true;
    if (commitState !== SqliteStateDriver.prototype.commitState) return false;
    try {
      return this.driver.getCurrentVersion() < targetVersion;
    } catch {
      return false;
    }
  }

  /**
   * Claim a transaction for non-atomic driver commits; returns a release function (no-op once committed).
   * If the mutation may have landed without being recorded, leaves an expired claim marker so later
   * reject/rebase calls do not treat the commit as never having happened.
   */
  private claimForCommit(
    tx: KernelTransaction<TState>,
    loadedRevision: string,
  ): (mayBeApplied: boolean) => void {
    const { txId } = tx;
    const holder = `${this.leaseHolderId}-${randomBytes(4).toString('hex')}`;
    const write = (): boolean =>
      this.atomic(() => {
        const stored = this.store.loadTransactionById?.<TState>(txId);
        if (stored?.commitClaim?.holder !== holder) return false;
        this.store.saveTransaction({ ...stored, commitClaim: { holder, expiresAt: Date.now() + COMMIT_CLAIM_MS } });
        return true;
      });
    let earlier: string | undefined;
    const claimed = this.atomic(() => {
      const stored = this.assertUnchanged(txId, loadedRevision);
      earlier = stored?.commitClaim?.holder;
      if (stored) {
        this.store.saveTransaction({ ...stored, commitClaim: { holder, expiresAt: Date.now() + COMMIT_CLAIM_MS } });
      }
      return Boolean(stored);
    });
    if (!claimed) {
      // Direct-commit transactions are not yet persisted, so there is no claim to release
      return () => {};
    }
    const stop = keepRenewing(write, COMMIT_CLAIM_MS);
    return (mayBeApplied) => {
      stop();
      try {
        this.atomic(() => {
          const stored = this.store.loadTransactionById?.<TState>(txId);
          if (stored?.commitClaim?.holder === holder) {
            // Knowing this attempt didn't land does not clear an earlier unknown-outcome marker: restore it
            const left = mayBeApplied ? holder : earlier;
            this.store.saveTransaction({ ...stored, commitClaim: left ? { holder: left, expiresAt: 0 } : undefined });
          }
        });
      } catch {
        // Release failure must not mask the commit error; the claim expires automatically
      }
    };
  }

  private persistTx(tx: KernelTransaction<TState>): void {
    this.transactions.set(tx.txId, tx);
    while (this.transactions.size > 2000) {
      const oldestKey = this.transactions.keys().next().value;
      if (!oldestKey) break;
      this.transactions.delete(oldestKey);
    }
    this.store.saveTransaction(tx);
  }

  private requireTx(txId: string, tenantId: string): KernelTransaction<TState> {
    const persisted = this.store.loadTransactionById?.<TState>(txId);
    const tx =
      persisted && persisted.domain === this.driver.domain
        ? persisted
        : this.transactions.get(txId);
    if (!tx || tx.tenantId !== tenantId) {
      throw new Error(`Transaction not found: ${txId}`);
    }
    this.transactions.set(txId, tx);
    return tx;
  }
}
