import type { EpistemicLevel } from './epistemic.ts';
import type { AttestedExternalBridgeSpec } from './external-bridge.ts';
import type { RuntimeLimits } from './types.ts';

// ============================================================================
// 1. Dual Security Lattice & Unbounded Provenance
// ============================================================================

/** Confidentiality / RLS visibility clearance label. */
export interface ConfidentialityClearance {
  tenantId: string;
  requiredPermissions: string[];
  /** e.g. 'global_schema_only' | 'dept:finance' | 'tenant_private' */
  rlsScopeTag: string;
}

/**
 * Field-level epistemic integrity x confidentiality dual security lattice label.
 * Uses a serializable sorted integer array `ancestorSourceIds` instead of a 64-bit bitmask
 * to support unbounded provenance tracking.
 */
export interface DualSecurityLabel {
  integrityLevel: EpistemicLevel;
  confidentialityClearance: ConfidentialityClearance;
  provenanceDagRoot: string;
  ancestorSourceIds: number[];
}

/** Map of field paths to security labels (supports exact paths like `accounts.alice.balance` and wildcard array paths like `tickets[*].customerComment`). */
export type FieldLabelMap = Record<string, DualSecurityLabel>;

// ============================================================================
// 2. Serializable Snapshot Isolation (SSI) Witness & Deterministic Envelope
// ============================================================================

/** Point-property read witness. */
export interface SSIPointRead {
  path: string;
  valueDigest: string;
}

/** Container keyset / array-length read witness (prevents range and enumeration phantoms). */
export interface SSIContainerKeysetRead {
  path: string;
  keysetDigest: string;
  length?: number;
}

/**
 * Full SSI access witness (ReadSet + AbsenceSet + ContainerKeyset + WriteSet):
 * covers write skew, absence phantoms, and container keyset phantoms.
 */
export interface SSIAccessWitness {
  pointReads: SSIPointRead[];
  absenceReads: string[];
  containerKeysetReads: SSIContainerKeysetRead[];
  writePaths: string[];
}

export type SSIConflictKind =
  | 'write_write'
  | 'read_write_skew'
  | 'phantom_insert'
  | 'phantom_keyset';

export interface SSIConflictDetail {
  kind: SSIConflictKind;
  path: string;
  reason: string;
}

export interface SSIConflictCheckResult {
  hasConflict: boolean;
  conflicts: SSIConflictDetail[];
  canFastMerge: boolean;
  requiresDeterministicReplay: boolean;
}

/** Deterministic execution environment explicitly injected into the zero-capability sandbox (replaces host clock and RNG). */
export interface DeterministicExecutionEnv {
  logicalTimestamp: string;
  deterministicSeed: number;
}

/** Sandbox execution result carrying full SSI witness and field-level derived taint label. */
export interface VerifiedExecutionEnvelope<TResult = unknown> {
  output: TResult;
  witness: SSIAccessWitness;
  derivedOutputLabel: DualSecurityLabel;
  durationMs: number;
  outputBytes: number;
  env: DeterministicExecutionEnv;
}

// ============================================================================
// 3. Asset Lifecycle, Two-Tier Verification Sovereignty, Read-Only Tools & Skill Packs
// ============================================================================

export type AssetLifecycleState =
  | 'draft'
  | 'candidate'
  | 'qualifying'
  | 'canary_active'
  | 'active'
  | 'probation'
  | 'superseded'
  | 'quarantined';

/** Two-tier verification sovereignty: Class-A enforces formal mathematical proofs; Class-B uses DP holdouts, clean-room blind audits, and human gold calibration. */
export type VerificationSovereigntyClass = 'class_a_formal' | 'class_b_grounded';

/** Anytime-valid sequential test (e-Process) state. */
export interface EProcessState {
  wealth: number;
  observations: number;
  promotionThreshold: number;
  alpha: number;
}

/** Resetting CUSUM log-likelihood-ratio drift detector state. */
export interface CusumDriftState {
  statistic: number;
  alarmThreshold: number;
  baselineRate: number;
  degradedRate: number;
  observations: number;
  alarmed: boolean;
}

/** Burnable differentially private holdout epoch with zCDP privacy budget accounting. */
export interface BurnableHoldoutEpoch {
  epochId: string;
  domain: string;
  minSampleTimestamp: string;
  maxSampleTimestamp: string;
  rhoBudgetTotal: number;
  rhoBudgetRemaining: number;
  sampleCount: number;
  status: 'active' | 'burned';
  burnedAt?: string;
}

export interface ThresholdoutVerdict {
  epochId: string;
  passed: boolean;
  rhoConsumed: number;
  holdoutBurned: boolean;
  reason: string;
}

/** Canonical read-only general-purpose diagnostic tool. */
export interface CanonicalReadOnlyTool {
  toolId: string;
  tenantId: string;
  domain: string;
  name: string;
  description: string;
  sovereigntyClass: VerificationSovereigntyClass;
  astCanonicalHash: string;
  behavioralSignatureHash: string;
  ioShapeSignature: string;
  sourceCode: string;
  tier: 'tier0_wasm' | 'tier1_isolate' | 'tier2_attested_cli';
  wasmSha256?: string;
  /** When tier === 'tier2_attested_cli', binds the hash-attested external read-only CLI bridge spec. */
  externalBridge?: AttestedExternalBridgeSpec;
  distinctTaskDigests: string[];
  distinctSessionIds: string[];
  securityLabel: DualSecurityLabel;
  validatedRuleDigest: string;
  originModelEpoch: string;
  eProcess: EProcessState;
  cusum: CusumDriftState;
  state: AssetLifecycleState;
  ed25519SigHex?: string;
  casMerkleLeafHash?: string;
  createdAt: string;
  updatedAt: string;
}

export interface SkillAblationMetrics {
  evaluatedModelEpoch: string;
  passRateDeltaBps: number;
  medianStepsDelta: number;
  p99LatencyDeltaMs: number;
  causalShapleyGain: number;
  eValue: number;
}

/** Skill pack synthesized by the causal sleep consolidator. */
export interface ConsolidatedSkillPack {
  skillId: string;
  tenantId: string;
  domain: string;
  name: string;
  sovereigntyClass: VerificationSovereigntyClass;
  triggerSpec: {
    intentKeywords: string[];
    requiredStatePredicates: string[];
    paramKeyPatterns: string[];
  };
  boundActionIds: string[];
  boundToolIds: string[];
  boundLessonFingerprints: string[];
  canonicalSop: string[];
  mutuallyExclusiveWith: string[];
  securityLabel: DualSecurityLabel;
  ablationMetrics?: SkillAblationMetrics;
  eProcess: EProcessState;
  cusum: CusumDriftState;
  validatedRuleDigest: string;
  state: AssetLifecycleState;
  ed25519SigHex?: string;
  casMerkleLeafHash?: string;
  createdAt: string;
  updatedAt: string;
}

// ============================================================================
// 4. CaMeL Dual-LLM Privilege Separation, Host Anchoring & Symmetric Compensation
// ============================================================================

/** Opaque untrusted data handle visible to P-LLM (isolates raw untrusted bytes). */
export interface OpaqueUntrustedRef {
  refId: string;
  fieldPath: string;
  digest: string;
  label: DualSecurityLabel;
}

/** Closed output schema permitted by the deterministic Q-LLM declassifier gate. */
export type DeclassifierSchema =
  | { kind: 'enum'; allowedValues: string[] }
  | { kind: 'int_range'; min: number; max: number }
  | { kind: 'regex_bounded'; pattern: string; maxLength: number };

export interface QuarantinedExtractionResult<T = unknown> {
  refId: string;
  extracted: T;
  declassifiedTo: 'grounded';
  verifiedBy: string;
  auditedAt: string;
}

/** Host external database CDC/WAL conditional atomic write contract. */
export interface HostAnchoredCommitCondition {
  externalLsn: string;
  fencingToken: number;
  requiredReadDigests: SSIPointRead[];
}

/** Symmetric compensating Saga binding for irreversible external side effects. */
export interface CompensatingSagaBinding {
  effectName: string;
  compensatingEffectName: string;
  holdWindowMs?: number;
  requiresHardwareCoSign?: boolean;
}

/** Static scan result for zero constant-memorization leakage. */
export interface ZeroMemorizationScanResult {
  passed: boolean;
  leakedLiterals: string[];
}

/** Zero-capability read-only tool execution request. */
export interface SSIReadOnlyToolRequest<TState = unknown> {
  sourceCode: string;
  state: TState;
  params?: Record<string, unknown>;
  env?: DeterministicExecutionEnv;
  fieldLabels?: FieldLabelMap;
  defaultLabel?: DualSecurityLabel;
  limits?: RuntimeLimits;
}

/** State transform execution request with full SSI access witness. */
export interface SSITransformRequest<TState = unknown> {
  sourceCode: string;
  state: TState;
  params?: Record<string, unknown>;
  availableActions?: Record<string, string>;
  env?: DeterministicExecutionEnv;
  fieldLabels?: FieldLabelMap;
  defaultLabel?: DualSecurityLabel;
  limits?: RuntimeLimits;
}
