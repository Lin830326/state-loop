import type { EpistemicLevel } from './epistemic.ts';
import type { AttestedExternalBridgeSpec } from './external-bridge.ts';
import type { RuntimeLimits } from './types.ts';

// ============================================================================
// 1. 雙重安全格與無限維度證據血統（Dual Security Lattice & Provenance）
// ============================================================================

/** 機密性／RLS 可見度分級標籤 */
export interface ConfidentialityClearance {
  tenantId: string;
  requiredPermissions: string[];
  /** 例如 'global_schema_only' | 'dept:finance' | 'tenant_private' */
  rlsScopeTag: string;
}

/**
 * 欄位級認知完整性 × 機密性雙重安全格標籤。
 * 以可序列化排序整數陣列 `ancestorSourceIds` 取代 64-bit 位元遮罩，支援無限維度證據血統追蹤。
 */
export interface DualSecurityLabel {
  integrityLevel: EpistemicLevel;
  confidentialityClearance: ConfidentialityClearance;
  provenanceDagRoot: string;
  ancestorSourceIds: number[];
}

/** 欄位路徑到安全標籤的映射（支援精確路徑如 `accounts.alice.balance` 與陣列萬用路徑如 `tickets[*].customerComment`） */
export type FieldLabelMap = Record<string, DualSecurityLabel>;

// ============================================================================
// 2. 嚴格可序列化快照隔離見證與確定性執行信封（SSI Witness & Envelope）
// ============================================================================

/** 單點屬性讀取見證 */
export interface SSIPointRead {
  path: string;
  valueDigest: string;
}

/** 容器鍵集／陣列長度讀取見證（防範區間與枚舉幻讀） */
export interface SSIContainerKeysetRead {
  path: string;
  keysetDigest: string;
  length?: number;
}

/**
 * 完整 SSI 存取見證（ReadSet + AbsenceSet + ContainerKeyset + WriteSet）：
 * 覆蓋寫偏斜（Write Skew）、插入幻讀（Absence Phantom）與容器區間幻讀（Keyset Phantom）。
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

/** 由核心顯式注入零能力沙盒的確定性環境（取代宿主時鐘與非確定性亂數） */
export interface DeterministicExecutionEnv {
  logicalTimestamp: string;
  deterministicSeed: number;
}

/** 附帶完整 SSI 見證與欄位級汙點推導標籤的沙盒執行結果 */
export interface VerifiedExecutionEnvelope<TResult = unknown> {
  output: TResult;
  witness: SSIAccessWitness;
  derivedOutputLabel: DualSecurityLabel;
  durationMs: number;
  outputBytes: number;
  env: DeterministicExecutionEnv;
}

// ============================================================================
// 3. 資產生命週期、兩級驗證主權、唯讀工具與職業技能包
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

/** 兩級驗證主權：Class-A 強制形式化數學證明；Class-B 走差分隱私保留集＋淨室盲審＋人類金標校準 */
export type VerificationSovereigntyClass = 'class_a_formal' | 'class_b_grounded';

/** 隨時有效序貫檢定（Anytime-Valid e-Process）狀態 */
export interface EProcessState {
  wealth: number;
  observations: number;
  promotionThreshold: number;
  alpha: number;
}

/** 歸零式對數似然比累積和漂移偵測器（Resetting CUSUM）狀態 */
export interface CusumDriftState {
  statistic: number;
  alarmThreshold: number;
  baselineRate: number;
  degradedRate: number;
  observations: number;
  alarmed: boolean;
}

/** 具 zCDP 隱私預算記帳之可銷毀差分隱私保留集世代 */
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

/** 規範化唯讀通用工具（老師的粉筆與評分尺） */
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
  /** 當 tier === 'tier2_attested_cli' 時，綁定經雜湊驗真之外部唯讀 CLI 橋接規格 */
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

/** 經因果歸因睡眠整理器聚類合成之職業技能包（老師的教學方法論） */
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
// 4. CaMeL 雙 LLM 特權分離、宿主錨定與對稱補償契約
// ============================================================================

/** P-LLM 所見之不透明未信任資料控制碼（隔離原始 untrusted 位元組） */
export interface OpaqueUntrustedRef {
  refId: string;
  fieldPath: string;
  digest: string;
  label: DualSecurityLabel;
}

/** Q-LLM 確定性去汙點閘口所允許的封閉輸出結構 */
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

/** 宿主外部資料庫 CDC/WAL 條件原子寫入契約 */
export interface HostAnchoredCommitCondition {
  externalLsn: string;
  fencingToken: number;
  requiredReadDigests: SSIPointRead[];
}

/** 外部不可逆副作用對稱補償 Saga 綁定契約 */
export interface CompensatingSagaBinding {
  effectName: string;
  compensatingEffectName: string;
  holdWindowMs?: number;
  requiresHardwareCoSign?: boolean;
}

/** 零常數記憶外洩靜態掃描結果 */
export interface ZeroMemorizationScanResult {
  passed: boolean;
  leakedLiterals: string[];
}

/** 零能力唯讀工具執行請求 */
export interface SSIReadOnlyToolRequest<TState = unknown> {
  sourceCode: string;
  state: TState;
  params?: Record<string, unknown>;
  env?: DeterministicExecutionEnv;
  fieldLabels?: FieldLabelMap;
  defaultLabel?: DualSecurityLabel;
  limits?: RuntimeLimits;
}

/** 附帶完整 SSI 存取見證之狀態轉換執行請求 */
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
