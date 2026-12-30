import type {
  ActorContext,
  ApprovalDecision,
  ValidationIssue,
  ValidationReport,
} from '../core/types.ts';
import type {
  AssetLifecycleState,
  CusumDriftState,
  EProcessState,
  OpaqueUntrustedRef,
} from './aesa-types.ts';
import type {
  AlangMemoryEvolutionReport,
  AlangProofCertificate,
  AlangRulePack,
  AlangWorldEvolutionReport,
} from './alang-pack.ts';
import type { CapabilityToken, PrincipalKind } from './capability.ts';
import type { UntrustedPayloadVault } from './dual-llm.ts';
import type { EpistemicLevel, SubjectiveOpinion } from './epistemic.ts';
import type { AttestedExternalBridgeSpec } from './external-bridge.ts';
import type {
  SandboxFallbackMode,
  WasmInputBindingSpec,
  WasmOutputBindingSpec,
} from './runtime.ts';

/** Embedded governance mode: direct_tx commits immediately; approval_gate requires single-step human approval; alang_flow is driven by a custom .alang state machine */
export type KernelGovernanceMode = 'direct_tx' | 'approval_gate' | 'alang_flow';

/** Dual-loop crystallization mode: suggest creates candidates awaiting human confirmation; auto crystallizes into 0-token Actions once regression passes */
export type CrystallizationMode = 'suggest' | 'auto';

/** Transaction commit metadata */
export interface StateCommitMeta {
  version: number;
  actor: ActorContext;
  summary: string;
  approvedBy?: string;
  /** Optional: expected base revision tag before commit (for ETag / hash optimistic locking on a remote System of Record) */
  expectedRevisionTag?: string;
}

/** State snapshot with version number and optional revision tag (ETag / Git hash / RowVersion) */
export interface StateSnapshot<TState = unknown> {
  state: TState;
  version: number;
  revisionTag?: string;
}

/**
 * Thrown when a remote state driver detects an optimistic locking conflict (e.g. HTTP 409, ETag, or version hash mismatch).
 * StateKernel translates this automatically into StaleTransactionError for the rebaseTransaction() flow.
 */
export class RemoteVersionConflictError extends Error {
  readonly code = 'REMOTE_VERSION_CONFLICT';
  readonly expectedVersion?: number;
  readonly actualVersion?: number;
  readonly expectedRevisionTag?: string;
  readonly actualRevisionTag?: string;

  constructor(
    message: string,
    details?: {
      expectedVersion?: number;
      actualVersion?: number;
      expectedRevisionTag?: string;
      actualRevisionTag?: string;
    },
  ) {
    super(message);
    this.name = 'RemoteVersionConflictError';
    this.expectedVersion = details?.expectedVersion;
    this.actualVersion = details?.actualVersion;
    this.expectedRevisionTag = details?.expectedRevisionTag;
    this.actualRevisionTag = details?.actualRevisionTag;
  }
}

/**
 * Embedded host state driver interface (StateDriver).
 * Host applications do not need to export data across bridges; implementing this minimal interface
 * lets an agent safely evolve arbitrary state within governance boundaries.
 */
export interface StateDriver<TState = unknown> {
  readonly domain: string;
  /**
   * Optional: identifies which entity/document this actor reads and writes. Rollbacks only affect
   * transactions and outbox effects belonging to the same entity.
   * - Function: use when one driver serves multiple entities with independent version numbers. The same
   *   entity must always return the same identifier; different tenants are always treated as distinct entities.
   * - String: use when the entire domain has a single entity sharing one version sequence.
   * When unset, drivers that store their own version history are treated as single-entity; other (remote)
   * drivers partition by actor.rlsScope and reject undo()/rollbackTo() with E_ROLLBACK_ENTITY_AMBIGUOUS
   * when ambiguous. Must be set if the remote routes entities by anything other than rlsScope (e.g. userId).
   */
  readonly entityId?: string | ((actor: ActorContext) => string);
  getCurrentVersion(): number;
  readState(actor: ActorContext): Promise<TState>;
  /**
   * Optional: reads the current state, remote version, and revision tag (ETag / hash) in a single async call.
   * Used by remote heterogeneous systems (such as HttpStateDriver) to avoid stale sync caches and route multi-entity scopes.
   */
  readSnapshot?(actor: ActorContext): Promise<StateSnapshot<TState>>;
  /**
   * Optional: queries the remote system for the current version and revision tag of the actor's scope.
   * When omitted, StateKernel falls back to readSnapshot() or synchronous getCurrentVersion().
   */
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
  /** Restore historical version chain from persistent storage (for crash/restart recovery) */
  restoreVersions?(versions: Array<{ version: number; state: TState }>): void;
}

export interface InMemoryStateDriverOptions<TState> {
  domain: string;
  initialState: TState;
  /** Filter visible state according to the actor's permissions (RLS) */
  scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  /** Merge the actor's modified scoped state back into the full state */
  mergeScoped?: (fullState: TState, nextScopedState: TState, actor: ActorContext) => TState;
}

/** Out-of-the-box in-memory versioned state driver */
export class InMemoryStateDriver<TState = unknown> implements StateDriver<TState> {
  readonly domain: string;
  private currentVersion = 0;
  private readonly versions = new Map<number, TState>();
  private readonly scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  private readonly mergeScoped?: (
    fullState: TState,
    nextScopedState: TState,
    actor: ActorContext,
  ) => TState;

  constructor(options: InMemoryStateDriverOptions<TState>) {
    this.domain = options.domain;
    this.versions.set(0, structuredClone(options.initialState));
    this.scopeFilter = options.scopeFilter;
    this.mergeScoped = options.mergeScoped;
  }

  getCurrentVersion(): number {
    return this.currentVersion;
  }

  getFullState(): TState {
    const state = this.versions.get(this.currentVersion);
    if (state === undefined) {
      throw new Error(`Missing state for version v${this.currentVersion}`);
    }
    return structuredClone(state);
  }

  async readState(actor: ActorContext): Promise<TState> {
    const full = this.getFullState();
    return this.scopeFilter ? structuredClone(this.scopeFilter(full, actor)) : full;
  }

  cloneState(state: TState): TState {
    return structuredClone(state);
  }

  async commitState(nextState: TState, meta: StateCommitMeta): Promise<void> {
    if (meta.version !== this.currentVersion + 1) {
      throw new Error(
        `Optimistic version conflict: expected write v${this.currentVersion + 1}, got v${meta.version}`,
      );
    }
    const currentFull = this.getFullState();
    const mergedFull = this.mergeScoped
      ? this.mergeScoped(currentFull, structuredClone(nextState), meta.actor)
      : structuredClone(nextState);
    this.versions.set(meta.version, structuredClone(mergedFull));
    this.currentVersion = meta.version;
  }

  async rollbackState(
    targetVersion: number,
    _actor: ActorContext,
    _reason: string,
    expectedCurrentVersion?: number,
  ): Promise<TState> {
    if (expectedCurrentVersion !== undefined && this.currentVersion !== expectedCurrentVersion) {
      throw new RemoteVersionConflictError(
        `Rollback optimistic lock conflict: expected current version v${expectedCurrentVersion}, actual latest is v${this.currentVersion}`,
        { expectedVersion: expectedCurrentVersion, actualVersion: this.currentVersion },
      );
    }
    if (targetVersion < 0 || targetVersion >= this.currentVersion) {
      throw new Error(`Invalid rollback target version: v${targetVersion}`);
    }
    const target = this.versions.get(targetVersion);
    if (target === undefined) {
      throw new Error(`Historical snapshot not found for version v${targetVersion}`);
    }
    // Monotonic append-only rollback (preserves history and never reuses version numbers to prevent ABA overwrites)
    const nextVersion = this.currentVersion + 1;
    this.versions.set(nextVersion, structuredClone(target));
    this.currentVersion = nextVersion;
    return structuredClone(target);
  }

  getVersionState(version: number): TState | undefined {
    const state = this.versions.get(version);
    return state === undefined ? undefined : structuredClone(state);
  }

  /** Used by StateKernel to revert a just-written version if a subsequent commit step fails (only while still latest) */
  revertUncommitted(version: number): void {
    if (version !== this.currentVersion) return;
    this.versions.delete(version);
    this.currentVersion = version - 1;
  }

  restoreVersions(versions: Array<{ version: number; state: TState }>): void {
    if (versions.length === 0) return;
    this.versions.clear();
    let maxVer = 0;
    for (const entry of versions) {
      this.versions.set(entry.version, structuredClone(entry.state));
      if (entry.version > maxVer) maxVer = entry.version;
    }
    this.currentVersion = maxVer;
  }
}

/** Deterministic state validator */
export type StateValidator<TState = unknown> = (ctx: {
  before: TState;
  after: TState;
  params: Record<string, unknown>;
  actor: ActorContext;
}) => Promise<ValidationReport> | ValidationReport;

/** Resource limits for the 5th-layer execution isolation fence */
export interface RuntimeLimits {
  timeoutMs?: number;
  maxMemoryMb?: number;
  /** Maximum UTF-8 byte size for serialized transform output JSON (default 10 MiB) */
  maxOutputBytes?: number;
  /**
   * Dual-sandbox coexistence fallback mode:
   * - `'fail_closed'` (default): reject with an explicit diagnostic code when an outer sandbox blocks Node Workers
   * - `'vm_isolated_fallback'`: fall back to an in-process locked VM only when already inside an outer OS/container sandbox and explicitly opted in
   */
  fallbackMode?: SandboxFallbackMode;
}

/** 0-token native Action crystallized after observing repeated patterns and passing historical regression */
export interface CrystallizedAction {
  actionId: string;
  name: string;
  description: string;
  domain: string;
  tenantId: string;
  sourceCode: string;
  /** SHA-256 of the original sourceCode, verified against tampering when loaded from SQLite */
  codeDigest: string;
  normalizedHash: string;
  diffSignature: string;
  paramKeys: string[];
  /** Historical observation IDs used during crystallization, replayed when .alang rules evolve */
  observationIds: string[];
  status: 'active' | 'invalidated';
  validatedRuleDigest?: string;
  invalidatedAt?: string;
  invalidationReason?: string;
  promotedBy: string;
  promotedAt: string;
  autoCrystallized: boolean;
  usageCount: number;
  regressionCount: number;
  /** Crystallization tier: tier0_wasm uses a prewarmed W3C WASM reflex; tier1_isolate uses the zero-capability isolate pool (default) */
  tier?: 'tier0_wasm' | 'tier1_isolate';
  wasmBase64?: string;
  wasmSha256?: string;
  albcBase64?: string;
  albcSha256?: string;
  wasmTransformName?: string;
  wasmInputSchema?: WasmInputBindingSpec[];
  wasmOutputSchema?: WasmOutputBindingSpec[];
  farkasCerts?: AlangProofCertificate[];
  boundSpecHash?: string;
  ed25519SigHex?: string;
  signerPubKeyHex?: string;
}

/** Tenant-level monotonic fencing watermark and spec/CAS anchor record */
export interface FencingWatermarkRecord {
  domain: string;
  tenantId: string;
  currentVersion: number;
  lastFencingToken: number;
  activeSpecHash: string;
  casMerkleRoot: string;
  updatedAt: string;
}

/** A rule approval entry: only the approved snapshot is enforced as active rules. Append-only (no edits or deletes). */
export interface RuleApprovalRecord {
  /** Rule group identifier (e.g. MCP workspace); each scope has its own sequence */
  scope: string;
  /** Monotonic sequence starting from 1 */
  seq: number;
  /** first_load: accepted on initial load; update: compared with no unauthorized loosening; human: approved by a human after reviewing the diff */
  via: 'first_load' | 'update' | 'human';
  approvedBy: string;
  approvedAt: string;
  /** SHA-256 of payload */
  digest: string;
  /** Full serialized rules and configuration (JSON string) */
  payload: string;
}

/** Embedded kernel five-tier epistemic security lattice policy */
export interface KernelEpistemicPolicy {
  /** Whether to strictly block unpromoted untrusted/claim inputs (default true) */
  rejectUnpromotedTaint?: boolean;
  /** Minimum subjective belief (ppm) required to promote a claim (default 800,000) */
  minBeliefPpm?: number;
  /** Maximum uncertainty (ppm) allowed to promote a claim (default 150,000) */
  maxUncertaintyPpm?: number;
}

/** Epistemic level and subjective logic opinion attached to external input */
export interface EpistemicInputEnvelope {
  level: EpistemicLevel;
  opinion?: SubjectiveOpinion;
}

/** Options for registering a Tier-0 WASM crystallized reflex Action */
export interface WasmReflexRegistrationOptions {
  name: string;
  description: string;
  actor: ActorContext;
  pack: AlangRulePack;
  transformName: string;
  inputSchema: WasmInputBindingSpec[];
  outputSchema: WasmOutputBindingSpec[];
  /** If a 128-hex Ed25519 private key is provided, also sign the binary artifact with a detached signature */
  signPrivKeyHex?: string;
}

/** Four-brain rule evolution hot-upgrade report */
export interface EvolveRulePacksReport {
  evolutionReports: AlangMemoryEvolutionReport[];
  /** Cross-generation semantic `(world ...)` continuity evolution check reports */
  worldEvolutionReports?: AlangWorldEvolutionReport[];
  casMerkleRoot?: string;
  /** Layered contract hash (excludes pure world narrative edits; used for probation and Action revalidation) */
  activeSpecHash: string;
  /** Full spec hash (including world and all units) */
  fullSpecHash?: string;
  revalidation: RevalidationReport;
  /** IDs of read-only tools automatically moved to probation after rule evolution */
  probationToolIds?: string[];
  /** IDs of skill packs automatically moved to probation after rule evolution */
  probationSkillIds?: string[];
  /** IDs of stale veteran lessons automatically archived after rule evolution */
  archivedLessonIds?: string[];
}

/** Observation record for each successfully committed transform */
export interface ExecutionObservation<TState = unknown> {
  observationId: string;
  domain: string;
  tenantId: string;
  actorUserId: string;
  goal: string;
  sourceCode: string;
  normalizedHash: string;
  diffSignature: string;
  paramKeys: string[];
  beforeState: TState;
  params: Record<string, unknown>;
  afterState: TState;
  committedAt: string;
}

/** Pending or crystallized candidate detected from repeated transform patterns */
export interface CrystallizationCandidate {
  candidateId: string;
  domain: string;
  tenantId: string;
  suggestedName: string;
  diffSignature: string;
  normalizedHash: string;
  representativeCode: string;
  paramKeys: string[];
  occurrences: number;
  observationIds: string[];
  status: 'pending' | 'crystallized' | 'dismissed';
  detectedAt: string;
}

/** Embedded kernel transaction record */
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
  /** Base revision tag recorded at stage/rebase time if the driver supports external revision tags (e.g. ETag / Git hash) */
  baseRevisionTag?: string;
  nextVersion: number;
  rebasedFromVersion?: number;
  rebaseCount?: number;
  status: 'staged' | 'committed' | 'rolled_back' | 'rejected' | 'failed';
  requiresApproval: boolean;
  approval?: ApprovalDecision;
  flowContext?: AlangFlowContextShape;
  validation: ValidationReport;
  beforeState: TState;
  /** Digest of the unfiltered full base state at staging time, compared before commit */
  baseStateDigest?: string;
  afterState?: TState;
  diffPaths: string[];
  tokensUsed: number;
  createdAt: string;
  updatedAt: string;
  error?: string;
  /** Strictly monotonic fencing token (prevents zombie delayed overwrites and ABA replays) */
  fencingToken?: number;
  /** Epistemic security level of this transaction */
  epistemicLevel?: EpistemicLevel;
  /** Verified Ed25519 capability token used when crossing human / verifier gates */
  capabilityToken?: CapabilityToken;
  /** Merkle root anchored to the .alang-cas RFC-6962 transparency audit tree */
  casMerkleRoot?: string;
  /** Commit lease marker for non-shared-store drivers; expiration indicates the holder crashed */
  commitClaim?: { holder: string; expiresAt: number };
  /** Target entity key written by commit or rollback; omitted for single-entity domains and pre-0.10.0 records */
  entityKey?: string;
}

export type VeteranLessonKind = 'self_heal' | 'action_fallback' | 'manual_note' | 'apprenticeship';

/** Domain-agnostic veteran lesson distilled from self-healing, action fallbacks, or manual notes */
export interface VeteranLesson {
  lessonId: string;
  domain: string;
  tenantId: string;
  fingerprint: string;
  kind: VeteranLessonKind;
  triggerCodes: string[];
  goalPattern: string;
  paramKeys: string[];
  guidance: string;
  resolvedDiffPaths: string[];
  hits: number;
  status: 'active' | 'archived';
  rulePackDigest: string;
  createdAt: string;
  updatedAt: string;
}

/** Compact veteran lesson summary injected into AgentKernelContext */
export interface VeteranLessonContextItem {
  lessonId: string;
  kind: VeteranLessonKind;
  triggerCodes: string[];
  guidance: string;
  hits: number;
}

export interface RecordLessonOptions {
  actor: ActorContext;
  guidance: string;
  triggerCodes?: string[];
  goalPattern?: string;
  paramKeys?: string[];
}

/** Read-only diagnostic tool summary injected into AgentKernelContext */
export interface ReadOnlyToolContextItem {
  toolId: string;
  name: string;
  description: string;
  integrityLevel: EpistemicLevel;
  rlsScopeTag: string;
  /** Asset lifecycle state (for canary traffic routing) */
  lifecycleState?: 'active' | 'canary_active';
}

/** Active skill pack summary injected into AgentKernelContext */
export interface SkillPackContextItem {
  skillId: string;
  name: string;
  canonicalSop: string[];
  boundActionIds: string[];
  boundToolIds: string[];
  boundLessonFingerprints: string[];
  /** Asset lifecycle state (for canary traffic routing) */
  lifecycleState?: 'active' | 'canary_active';
}

/** Context view provided to an embedded agent */
export interface AgentKernelContext<TState = unknown> {
  domain: string;
  actor: ActorContext;
  state: TState;
  /** Version number from the same read as state (used as expectedVersion on write) */
  stateVersion: number;
  /** Raw A-Lang rule specifications authored by developers (exposed directly to AI so it does not have to guess) */
  rulesSource: Array<{ name: string; source: string }>;
  /** Crystallized 0-token native Actions available for composition by new transform code */
  availableActions: Array<{ name: string; description: string; paramKeys: string[] }>;
  /** Compact veteran lessons ranked for the current task (persisted across restarts to avoid repeating mistakes) */
  veteranLessons: VeteranLessonContextItem[];
  recentObservationsCount: number;
  /** Promoted (or canary-sampled) zero-capability read-only diagnostic tools, filtered by RLS permissions */
  availableReadOnlyTools?: ReadOnlyToolContextItem[];
  /** Active or canary skill packs selected for the current intent under mutual-exclusion constraints */
  activeSkills?: SkillPackContextItem[];
  /** When canary assets are sampled, indicates whether this context belongs to the treatment or control cohort */
  canaryCohort?: 'treatment' | 'control';
  /** Opaque references to untrusted fields extracted by CaMeL dual-domain sanitization (raw bytes are never exposed in state) */
  untrustedRefs?: OpaqueUntrustedRef[];
  /** Isolated raw payload vault paired with untrustedRefs (for safe Q-LLM extraction via declassification gates) */
  untrustedVault?: UntrustedPayloadVault;
}

/** Failure feedback from a single self-healing attempt that hit a rule violation */
export interface PlannerFailureFeedback {
  attempt: number;
  transformCode: string;
  error: string;
  issues: ValidationIssue[];
}

/** Self-healing loop context passed to the Planner */
export interface PlannerAttemptContext<TState = unknown> {
  attempt: number;
  maxAttempts: number;
  goal: string;
  params: Record<string, unknown>;
  kernelContext: AgentKernelContext<TState>;
  previousErrors: PlannerFailureFeedback[];
}

/** Abstract transform generator interface (connects to a mock, local Ollama, or any cloud LLM) */
export type KernelPlanner<TState = unknown> = (
  ctx: PlannerAttemptContext<TState>,
) => Promise<{
  transformCode: string;
  tokensUsed?: number;
  epistemicLevel?: EpistemicLevel;
  /** Optional: explicitly report read-only tool IDs invoked during this attempt for causal attribution and CUSUM/e-Process tracking */
  usedToolIds?: string[];
  /** Optional: explicitly report skill pack IDs adopted (defaults to activeSkills injected in context) */
  usedSkillIds?: string[];
  /** Optional: explicitly report veteran lesson fingerprints consulted */
  usedLessonFingerprints?: string[];
}>;

export type FulfillRoute = 'crystallized_action' | 'agent_emergent' | 'agent_fallback';

/** Summary produced by the fulfill() automatic telemetry hook */
export interface FulfillTelemetryReport {
  traceId: string;
  sessionId: string;
  recordedAt: string;
  skillTransitions: Array<{ skillId: string; transitionedTo: AssetLifecycleState }>;
  toolTransitions: Array<{ toolId: string; transitionedTo: AssetLifecycleState }>;
}

/** Unified execution result from fulfill() */
export interface FulfillResult<TState = unknown> {
  tx: KernelTransaction<TState>;
  route: FulfillRoute;
  attempts: number;
  totalTokensUsed: number;
  fallbackReason?: string;
  previousErrors: PlannerFailureFeedback[];
  /** True when all validation errors are non-retryable input violations (nonRetryableErrorCodes) and rejected immediately without retries */
  fastFailed?: boolean;
  /** Deterministic error codes that triggered fast-fail short-circuiting */
  fastFailCodes?: string[];
  /** In-place hot-upgrade summary when autoSupersedeOnFallback is enabled and new code passes full historical + new sample regression */
  supersededAction?: {
    previousActionId: string;
    newActionId: string;
    name: string;
    regressionPassedCount: number;
  };
  /** Veteran lesson distilled or reinforced when execution succeeded after self-healing or action fallback */
  distilledLesson?: VeteranLesson;
  /** Automatically recorded execution trace and asset lifecycle transitions when autoTelemetry is enabled */
  telemetry?: FulfillTelemetryReport;
}

/** Single counterfactual ablation comparison sample (used by resolveProbation to keep or retire an asset) */
export interface ProbationAblationCase {
  caseId?: string;
  withAssetPassed: boolean;
  withoutAssetPassed: boolean;
  ruleViolation?: boolean;
}

/** Summary report for counterfactual probation ablation */
export interface ProbationAblationReport {
  assetKind: 'tool' | 'skill';
  assetId: string;
  totalCases: number;
  withPassRate: number;
  withoutPassRate: number;
  passRateDeltaBps: number;
  passedRuleCheck: boolean;
  resolvedState: AssetLifecycleState;
  rulePackDigest: string;
  modelEpoch?: string;
}

/** Report from full action revalidation after .alang rule upgrades */
export interface RevalidationReport {
  rulePackDigest: string;
  checkedCount: number;
  keptActions: string[];
  invalidatedActions: Array<{
    actionId: string;
    name: string;
    reason: string;
  }>;
  /** IDs of stale veteran lessons archived when archiveStaleLessons is enabled */
  archivedLessonIds?: string[];
}

/** Runtime state snapshot shape for A-Lang (flow ...) */
export interface AlangFlowContextShape {
  state: string;
  passedGates: string[];
  passedRules: string[];
  loopCounts: Record<string, number>;
  history: Array<{
    from: string;
    to: string;
    action: string;
    effects: string[];
  }>;
}

/** Pluggable A-Lang multi-gate flow governance policy */
export interface AlangFlowPolicy<TState = unknown> {
  pack: AlangRulePack;
  flowName: string;
  /** Effect name emitted by a flow edge indicating the state can be formally committed */
  commitEffect: string;
  /** RBAC permissions per flow action (unlisted actions default to checking state:approve or state:commit) */
  actionPermissions?: Record<string, string>;
  /** Extracts ruleInputs required by a flow edge from the current transaction and state */
  ruleInputsExtractor?: (ctx: {
    tx: KernelTransaction<TState>;
    action: string;
    actor: ActorContext;
    currentVersion: number;
  }) => Record<string, unknown>;
  /** Terminal state names treated as rejected (default ['rejected']) */
  rejectedStates?: string[];
  /** Whether to enforce Ed25519 CapabilityToken signature verification on human / verifier gates */
  enforceCapabilityTokens?: boolean;
  /** Allowlist mapping trusted public keys to principal kinds (pubKeyHex -> PrincipalKind) */
  trustedPublicKeys?: Record<string, PrincipalKind>;
}

export type OutboxStatus =
  | 'pending'
  | 'dispatching'
  | 'reconciling'
  | 'delivered'
  | 'failed_retryable'
  | 'dead_letter'
  | 'compensating'
  | 'compensated';

/** Domain-agnostic transactional outbox event record */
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
  /** Bound monotonic fencing token (for downstream sequence-barrier compensation) */
  fencingToken?: number;
  /** AL2A session ID and Merkle audit root when triggered by cross-system federated negotiation */
  al2aSessionId?: string;
  transcriptMerkleRoot?: string;
  /** Current lease holder executing, reconciling, or compensating this effect; cleared on release */
  leaseHolder?: string;
  /** Lease expiration timestamp (epoch ms); other processes must not take over until expiry */
  leaseExpiresAt?: number;
  /** Number of compensation attempts; distinguishes late completion callbacks */
  compensationAttempts?: number;
  /** Manual resolution audit records (who, when, and on what basis) */
  resolutions?: OutboxManualResolution[];
}

export interface OutboxManualResolution {
  outcome:
    | 'executed'
    | 'not_executed'
    | 'compensated'
    | 'not_compensated'
    | 'assign_key'
    | 'separate_request'
    | 'retire_legacy';
  /** Idempotency key specified by assign_key and separate_request */
  idempotencyKey?: string;
  /** Previous transaction ID compared by separate_request */
  comparedWithTxId?: string;
  resolvedBy: string;
  reason: string;
  resolvedAt: string;
}

/** Filter options for querying outbox events */
export interface OutboxFilter {
  tenantId?: string;
  status?: OutboxStatus;
  txId?: string;
}

/** Extracts external side effects to enqueue into the outbox from a committed transaction */
export type EffectExtractor<TState = unknown> = (ctx: {
  tx: KernelTransaction<TState>;
  actor: ActorContext;
  flowEffects: string[];
}) => Array<{
  effectName: string;
  payload: Record<string, unknown>;
  maxAttempts?: number;
}>;

/** External side-effect handler with optional rollback compensator */
export interface EffectHandler {
  execute: (effect: OutboxEffectRecord) => Promise<void> | void;
  compensate?: (effect: OutboxEffectRecord) => Promise<void> | void;
}

/** Versioned external side-effect handler registration (supports canary routing, e-Process promotion, and CUSUM drift circuit breaking) */
export interface VersionedEffectHandlerRegistration extends EffectHandler {
  handlerId: string;
  version: string;
  lifecycleState: 'active' | 'canary_active';
  /** Optional: SHA-256-attested external CLI bridge spec for side effects */
  bridgeSpec?: AttestedExternalBridgeSpec;
  /** Optional: override e-Process promotion parameters (default promotionThreshold = 1000, alpha = 0.001) */
  eProcessOptions?: { promotionThreshold?: number; alpha?: number };
  /** Optional: override resetting CUSUM circuit-breaker parameters (default baselineRate = 0.95, degradedRate = 0.5, alarmThreshold = 4.6) */
  cusumOptions?: { baselineRate?: number; degradedRate?: number; alarmThreshold?: number };
  /** Optional: force-reset persisted e-Process/CUSUM and lifecycle state for this version (default false; resumes persisted telemetry on restart) */
  resetEvolutionState?: boolean;
}

/** Live evolution telemetry state of a versioned external side-effect handler */
export interface EffectHandlerEvolutionState {
  effectName: string;
  handlerId: string;
  version: string;
  lifecycleState: AssetLifecycleState;
  hasBridgeSpec: boolean;
  bridgeId?: string;
  eProcess: EProcessState;
  cusum: CusumDriftState;
  invocations: number;
  successes: number;
  failures: number;
  registeredAt: string;
  updatedAt: string;
}

/** Result report from a single outbox dispatch pass */
export interface EffectDispatchReport {
  processed: number;
  delivered: string[];
  retryable: string[];
  deadLettered: string[];
  skippedNoHandler: string[];
  /** Per-effect routing and outcome details when versioned handlers are involved */
  handlerRouting?: Array<{
    effectId: string;
    effectName: string;
    handlerId: string;
    version: string;
    route: 'active' | 'canary_active' | 'legacy';
    succeeded: boolean;
  }>;
  /** Lifecycle transitions triggered during this dispatch (promotion, supersession, or circuit-breaker quarantine) */
  handlerTransitions?: Array<{
    effectName: string;
    handlerId: string;
    version: string;
    transitionedTo: AssetLifecycleState;
  }>;
}
