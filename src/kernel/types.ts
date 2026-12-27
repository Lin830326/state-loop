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

/** 內嵌軟體的治理模式：direct_tx 即時提交；approval_gate 單關人工核准；alang_flow 由自訂 .alang 狀態機驅動 */
export type KernelGovernanceMode = 'direct_tx' | 'approval_gate' | 'alang_flow';

/** 雙循環結晶模式：suggest 為產生候選等人工確認；auto 為回歸全過後自動固化為 0-Token Action */
export type CrystallizationMode = 'suggest' | 'auto';

/** 事務提交中繼資料 */
export interface StateCommitMeta {
  version: number;
  actor: ActorContext;
  summary: string;
  approvedBy?: string;
  /** 選配：提交前預期的基底修訂標籤（供遠端 System of Record 執行 ETag / Hash 樂觀鎖） */
  expectedRevisionTag?: string;
}

/** 具版本號與選配修訂標籤（ETag / Git Hash / RowVersion）的狀態快照 */
export interface StateSnapshot<TState = unknown> {
  state: TState;
  version: number;
  revisionTag?: string;
}

/**
 * 遠端狀態驅動器偵測到樂觀鎖衝突（例如 HTTP 409、ETag 或版本雜湊不符）時拋出。
 * StateKernel 會自動轉譯為 StaleTransactionError，以銜接 rebaseTransaction() 流程。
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
 * 宿主軟體內嵌狀態驅動介面（StateDriver）。
 * 軟體不需要把資料搬出系統搭橋，只需實作這組最小介面，即可讓 Agent 在安全邊界內直接演化任意形態的 State。
 */
export interface StateDriver<TState = unknown> {
  readonly domain: string;
  /**
   * 選配：這位操作者讀寫的是哪一份資料。還原時只會動到同一份資料的交易與外部動作。
   * - 函式：一個驅動器服務多份資料、各有自己的版本號時使用。同一份資料必須永遠回傳同一個代號；
   *   不同租戶一律視為不同份資料。
   * - 字串：整個領域只有一份資料、共用同一串版本號。
   * 未設定時，自己保存歷史版本的驅動器視為只有一份資料；其他（遠端）驅動器以 actor.rlsScope 區分，
   * 分不清楚時 undo() 與 rollbackTo() 會拒絕（E_ROLLBACK_ENTITY_AMBIGUOUS）。
   * 若遠端依 rlsScope 以外的資訊（例如 userId）決定資料，必須設定。
   */
  readonly entityId?: string | ((actor: ActorContext) => string);
  getCurrentVersion(): number;
  readState(actor: ActorContext): Promise<TState>;
  /**
   * 選配：單次非同步同時讀取當前狀態、遠端版本號與修訂標籤（ETag / Hash）。
   * 供遠端異質系統（如 HttpStateDriver）避免同步快取過期並支援依 actor 作用域路由多實體。
   */
  readSnapshot?(actor: ActorContext): Promise<StateSnapshot<TState>>;
  /**
   * 選配：向遠端系統查詢指定操作者作用域的目前版本與修訂標籤。
   * 未實作時，StateKernel 會退回 readSnapshot() 或同步 getCurrentVersion()。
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
  /** 由持久化儲存還原歷史版本鏈（重啟恢復記憶用） */
  restoreVersions?(versions: Array<{ version: number; state: TState }>): void;
}

export interface InMemoryStateDriverOptions<TState> {
  domain: string;
  initialState: TState;
  /** 依操作者權限（RLS）過濾可見 State */
  scopeFilter?: (fullState: TState, actor: ActorContext) => TState;
  /** 將操作者修改後的授權範圍 State 合併回完整 State */
  mergeScoped?: (fullState: TState, nextScopedState: TState, actor: ActorContext) => TState;
}

/** 開箱即用的通用記憶體版本化狀態驅動器 */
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
      throw new Error(`遺失版本 v${this.currentVersion} 的狀態`);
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
        `樂觀版本衝突：預期寫入 v${this.currentVersion + 1}，但請求版本為 v${meta.version}`,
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
        `回滾樂觀鎖衝突：預期目前版本 v${expectedCurrentVersion}，實際最新為 v${this.currentVersion}`,
        { expectedVersion: expectedCurrentVersion, actualVersion: this.currentVersion },
      );
    }
    if (targetVersion < 0 || targetVersion >= this.currentVersion) {
      throw new Error(`無效的回滾目標版本：v${targetVersion}`);
    }
    const target = this.versions.get(targetVersion);
    if (target === undefined) {
      throw new Error(`找不到版本 v${targetVersion} 的歷史快照`);
    }
    // 單調遞增 Append-Only 回滾（不刪除歷史快照、不重用版本號，防 ABA 過期覆寫）
    const nextVersion = this.currentVersion + 1;
    this.versions.set(nextVersion, structuredClone(target));
    this.currentVersion = nextVersion;
    return structuredClone(target);
  }

  getVersionState(version: number): TState | undefined {
    const state = this.versions.get(version);
    return state === undefined ? undefined : structuredClone(state);
  }

  /** 供 StateKernel 在提交後續步驟失敗時撤回剛寫入的版本（僅限仍為最新版時） */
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

/** 確定性狀態校驗器 */
export type StateValidator<TState = unknown> = (ctx: {
  before: TState;
  after: TState;
  params: Record<string, unknown>;
  actor: ActorContext;
}) => Promise<ValidationReport> | ValidationReport;

/** 第 5 道執行隔離圍欄的資源限制 */
export interface RuntimeLimits {
  timeoutMs?: number;
  maxMemoryMb?: number;
  /** 轉換結果 JSON 字串的 UTF-8 位元組上限（預設 10 MiB） */
  maxOutputBytes?: number;
  /**
   * 雙 Sandbox 共存降級策略：
   * - `'fail_closed'`（預設）：外層沙盒封鎖 Node Worker 時直接拒絕並回報明確診斷碼
   * - `'vm_isolated_fallback'`：僅在已處於外層 OS/容器沙盒且明示允許時，退回同行程鎖死 VM 執行
   */
  fallbackMode?: SandboxFallbackMode;
}

/** 觀察到重複模式並通過歷史回歸後，固化而成的 0-Token 原生 Action */
export interface CrystallizedAction {
  actionId: string;
  name: string;
  description: string;
  domain: string;
  tenantId: string;
  sourceCode: string;
  /** 原始 sourceCode 的 SHA-256，供 SQLite 載入時驗證未被竄改 */
  codeDigest: string;
  normalizedHash: string;
  diffSignature: string;
  paramKeys: string[];
  /** 結晶時依據的歷史觀察 ID，供日後 .alang 規則升級時自動回歸健檢 */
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
  /** 結晶層級：tier0_wasm 走預熱 W3C WASM 反射；tier1_isolate 走零能力 Isolate 池（預設） */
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

/** 租戶級單調圍欄水位與規格／CAS 錨定紀錄 */
export interface FencingWatermarkRecord {
  domain: string;
  tenantId: string;
  currentVersion: number;
  lastFencingToken: number;
  activeSpecHash: string;
  casMerkleRoot: string;
  updatedAt: string;
}

/** 一次規則核准：核准過的那份才是規則。只能新增，不能修改或刪除 */
export interface RuleApprovalRecord {
  /** 哪一組規則（例如 MCP 工作區）；各自編號 */
  scope: string;
  /** 從 1 開始往上加 */
  seq: number;
  /** first_load：第一次載入時收下；update：比對過、沒有未授權的放寬；human：人看過差異後核准 */
  via: 'first_load' | 'update' | 'human';
  approvedBy: string;
  approvedAt: string;
  /** payload 的 SHA-256 */
  digest: string;
  /** 規則與設定的完整內容（JSON 文字） */
  payload: string;
}

/** 內嵌核心五階認知安全格策略 */
export interface KernelEpistemicPolicy {
  /** 是否嚴格阻斷未經晉升的 untrusted / claim 輸入（預設 true） */
  rejectUnpromotedTaint?: boolean;
  /** claim 晉升所需的最低主觀信度（ppm，預設 800,000） */
  minBeliefPpm?: number;
  /** claim 晉升允許的最高不確定度（ppm，預設 150,000） */
  maxUncertaintyPpm?: number;
}

/** 外部輸入附帶的認知等級與主觀邏輯意見 */
export interface EpistemicInputEnvelope {
  level: EpistemicLevel;
  opinion?: SubjectiveOpinion;
}

/** 註冊 Tier-0 WASM 結晶反射 Action 的設定 */
export interface WasmReflexRegistrationOptions {
  name: string;
  description: string;
  actor: ActorContext;
  pack: AlangRulePack;
  transformName: string;
  inputSchema: WasmInputBindingSpec[];
  outputSchema: WasmOutputBindingSpec[];
  /** 若提供 128-hex Ed25519 私鑰，同時對二進位產物執行分離簽章保護 */
  signPrivKeyHex?: string;
}

/** 四腦區規則演化熱升級報告 */
export interface EvolveRulePacksReport {
  evolutionReports: AlangMemoryEvolutionReport[];
  /** 跨代語意世界 `(world ...)` 連續性演化檢核報告 */
  worldEvolutionReports?: AlangWorldEvolutionReport[];
  casMerkleRoot?: string;
  /** 分層契約雜湊（排除純 world 敘事變動，供 probation 與 Action 重驗比對） */
  activeSpecHash: string;
  /** 完整規格雜湊（含 world 與所有單元） */
  fullSpecHash?: string;
  revalidation: RevalidationReport;
  /** 規則熱升級後自動進入 probation 重驗之唯讀工具 ID 清單 */
  probationToolIds?: string[];
  /** 規則熱升級後自動進入 probation 重驗之職業技能包 ID 清單 */
  probationSkillIds?: string[];
  /** 規則熱升級後自動歸檔之舊規格老員工踩坑經驗 ID 清單 */
  archivedLessonIds?: string[];
}

/** 每次成功提交的轉換觀察紀錄 */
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

/** 偵測到重複編寫後產生的待確認／已固化結晶候選 */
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

/** 內嵌事務狀態紀錄 */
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
  /** 若驅動器支援外部修訂標籤（如 ETag / Git Hash），紀錄建立或 Rebase 時的基底標籤 */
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
  /** 暫存當下基底版本完整狀態（不經 RLS 過濾）的摘要，提交前比對內容用 */
  baseStateDigest?: string;
  afterState?: TState;
  diffPaths: string[];
  tokensUsed: number;
  createdAt: string;
  updatedAt: string;
  error?: string;
  /** 嚴格單調遞增之圍欄序號（防殭屍延遲覆寫與 ABA 重放） */
  fencingToken?: number;
  /** 本事務之認知安全等級 */
  epistemicLevel?: EpistemicLevel;
  /** 跨越 human / verifier 閘門時驗證通過之 Ed25519 能力憑證 */
  capabilityToken?: CapabilityToken;
  /** 錨定至 .alang-cas RFC-6962 透明稽核樹之 Merkle Root */
  casMerkleRoot?: string;
  /** 非共享儲存的驅動器提交期間的佔用標記；到期視為持有者已中斷 */
  commitClaim?: { holder: string; expiresAt: number };
  /** 提交或還原寫進哪一份資料；整個領域只有一份資料時不填，0.10.0 以前的紀錄也沒有 */
  entityKey?: string;
}

export type VeteranLessonKind = 'self_heal' | 'action_fallback' | 'manual_note' | 'apprenticeship';

/** 老員工踩坑經驗紀錄（由撞牆自癒、結晶退回或人工口述筆記沉澱而成，全領域無關） */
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

/** 注入至 AgentKernelContext 的極簡經驗摘要項目 */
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

/** 注入至 AgentKernelContext 之唯讀診斷工具摘要 */
export interface ReadOnlyToolContextItem {
  toolId: string;
  name: string;
  description: string;
  integrityLevel: EpistemicLevel;
  rlsScopeTag: string;
  /** 資產生命週期狀態（供金絲雀分流辨識） */
  lifecycleState?: 'active' | 'canary_active';
}

/** 注入至 AgentKernelContext 之現役職業技能包摘要 */
export interface SkillPackContextItem {
  skillId: string;
  name: string;
  canonicalSop: string[];
  boundActionIds: string[];
  boundToolIds: string[];
  boundLessonFingerprints: string[];
  /** 資產生命週期狀態（供金絲雀分流辨識） */
  lifecycleState?: 'active' | 'canary_active';
}

/** 提供給活在軟體裡的 Agent 的上下文視圖 */
export interface AgentKernelContext<TState = unknown> {
  domain: string;
  actor: ActorContext;
  state: TState;
  /** 與 state 出自同一次讀取的版本號（寫入時作為 expected 版本） */
  stateVersion: number;
  /** 開發者用 A-Lang 編寫的原始規則規格（直接暴露給 AI 讀，無須猜測） */
  rulesSource: Array<{ name: string; source: string }>;
  /** 目前軟體已沉澱出的 0-Token 原生 Action，可被新程式直接組合呼叫 */
  availableActions: Array<{ name: string; description: string; paramKeys: string[] }>;
  /** 依當前任務排序的精簡老員工踩坑經驗（跨重啟持久化，防範重蹈覆轍） */
  veteranLessons: VeteranLessonContextItem[];
  recentObservationsCount: number;
  /** 目前已晉升（或金絲雀抽樣命中）之零能力唯讀診斷工具清單（受 RLS 權限過濾） */
  availableReadOnlyTools?: ReadOnlyToolContextItem[];
  /** 依當前任務意圖與互斥約束選出之現役／金絲雀職業技能包清單 */
  activeSkills?: SkillPackContextItem[];
  /** 若存在金絲雀資產抽樣命中，標示本次上下文屬於實驗組（treatment）或對照組（control） */
  canaryCohort?: 'treatment' | 'control';
  /** CaMeL 雙域淨化所抽離之未信任欄位不透明參照清單（原始位元組絕不暴露在 state 中） */
  untrustedRefs?: OpaqueUntrustedRef[];
  /** 與 untrustedRefs 配對之隔離原始資料保險庫（僅供 Q-LLM 搭配去汙點閘口安全萃取） */
  untrustedVault?: UntrustedPayloadVault;
}

/** 單次自癒嘗試撞到規則後的錯誤回饋 */
export interface PlannerFailureFeedback {
  attempt: number;
  transformCode: string;
  error: string;
  issues: ValidationIssue[];
}

/** 傳遞給 Planner 的自癒迴圈上下文 */
export interface PlannerAttemptContext<TState = unknown> {
  attempt: number;
  maxAttempts: number;
  goal: string;
  params: Record<string, unknown>;
  kernelContext: AgentKernelContext<TState>;
  previousErrors: PlannerFailureFeedback[];
}

/** 抽象化的轉換產生器介面（可接模擬器、本機 Ollama 或任意雲端 LLM） */
export type KernelPlanner<TState = unknown> = (
  ctx: PlannerAttemptContext<TState>,
) => Promise<{
  transformCode: string;
  tokensUsed?: number;
  epistemicLevel?: EpistemicLevel;
  /** 選配：明確回報本次實際呼叫之唯讀工具 ID，供自動因果歸因與 CUSUM/e-Process 追蹤 */
  usedToolIds?: string[];
  /** 選配：明確回報本次實際採納之技能包 ID（未填時預設歸因於上下文注入之 activeSkills） */
  usedSkillIds?: string[];
  /** 選配：明確回報本次參考之老員工經驗指紋 */
  usedLessonFingerprints?: string[];
}>;

export type FulfillRoute = 'crystallized_action' | 'agent_emergent' | 'agent_fallback';

/** fulfill() 自動遙測掛鉤之產出摘要 */
export interface FulfillTelemetryReport {
  traceId: string;
  sessionId: string;
  recordedAt: string;
  skillTransitions: Array<{ skillId: string; transitionedTo: AssetLifecycleState }>;
  toolTransitions: Array<{ toolId: string; transitionedTo: AssetLifecycleState }>;
}

/** fulfill() 統一入口的執行結果 */
export interface FulfillResult<TState = unknown> {
  tx: KernelTransaction<TState>;
  route: FulfillRoute;
  attempts: number;
  totalTokensUsed: number;
  fallbackReason?: string;
  previousErrors: PlannerFailureFeedback[];
  /** 若所有驗證錯誤皆屬不可自癒之輸入紅線（nonRetryableErrorCodes），標記為 true 並免重試秒拒 */
  fastFailed?: boolean;
  /** 觸發 Fast-Fail 短路拒單的確定性錯誤碼清單 */
  fastFailCodes?: string[];
  /** 若開啟 autoSupersedeOnFallback 且新程式碼通過全歷史舊樣本＋新樣本回歸驗證，附帶原地熱升級摘要 */
  supersededAction?: {
    previousActionId: string;
    newActionId: string;
    name: string;
    regressionPassedCount: number;
  };
  /** 若本次執行歷經撞牆自癒或 Action 退回而成功，附帶本次沉澱或強化之老員工經驗 */
  distilledLesson?: VeteranLesson;
  /** 若啟用 autoTelemetry，附帶本次自動寫入之執行軌跡與資產狀態轉移摘要 */
  telemetry?: FulfillTelemetryReport;
}

/** 反事實消融重測單一樣本對照結果（用於 resolveProbation 自動判定保留或淘汰） */
export interface ProbationAblationCase {
  caseId?: string;
  withAssetPassed: boolean;
  withoutAssetPassed: boolean;
  ruleViolation?: boolean;
}

/** 反事實消融重測總結報告 */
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

/** .alang 規則升級後執行全面健檢的報告 */
export interface RevalidationReport {
  rulePackDigest: string;
  checkedCount: number;
  keptActions: string[];
  invalidatedActions: Array<{
    actionId: string;
    name: string;
    reason: string;
  }>;
  /** 當啟用 archiveStaleLessons 時，列出本次自動歸檔的舊規格踩坑經驗 ID */
  archivedLessonIds?: string[];
}

/** A-Lang (flow ...) 執行期狀態快照形狀 */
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

/** 可插拔 A-Lang 多關卡流程治理策略 */
export interface AlangFlowPolicy<TState = unknown> {
  pack: AlangRulePack;
  flowName: string;
  /** 當 flow edge 發出此 effect 名稱時，代表可正式寫入主狀態 */
  commitEffect: string;
  /** 各流程動作對應的 RBAC 權限（未列出者預設檢查 state:approve 或 state:commit） */
  actionPermissions?: Record<string, string>;
  /** 從當前事務與狀態提取給 flow edge 所需的 ruleInputs */
  ruleInputsExtractor?: (ctx: {
    tx: KernelTransaction<TState>;
    action: string;
    actor: ActorContext;
    currentVersion: number;
  }) => Record<string, unknown>;
  /** 視為駁回終態的 state 名稱列表（預設 ['rejected']） */
  rejectedStates?: string[];
  /** 是否強制對宣告為 human / verifier 的閘門執行 Ed25519 CapabilityToken 密碼學驗簽 */
  enforceCapabilityTokens?: boolean;
  /** 受信任公鑰與主體類別映射表（選配白名單：pubKeyHex -> PrincipalKind） */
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

/** Transactional Outbox 領域無關出站事件紀錄 */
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
  /** 綁定之單調圍欄序號（供下游執行序號屏障補償） */
  fencingToken?: number;
  /** 若為跨系統聯邦協商觸發之副作用，記錄 AL2A 會話 ID 與 Merkle 稽核根 */
  al2aSessionId?: string;
  transcriptMerkleRoot?: string;
  /** 目前正在執行、對帳或補償此副作用的持有者；結束或釋放後清空 */
  leaseHolder?: string;
  /** 租約到期時間（epoch 毫秒）。到期前其他行程不得接手，到期代表持有者已中斷 */
  leaseExpiresAt?: number;
  /** 補償已嘗試的次數；用來辨認晚到的補償完成回報屬於哪一次 */
  compensationAttempts?: number;
  /** 人工解鎖紀錄（誰、何時、依據什麼判定結果） */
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
  /** assign_key 與 separate_request 指定的單號 */
  idempotencyKey?: string;
  /** separate_request 比對過的舊紀錄 */
  comparedWithTxId?: string;
  resolvedBy: string;
  reason: string;
  resolvedAt: string;
}

/** 查詢 Outbox 事件的過濾條件 */
export interface OutboxFilter {
  tenantId?: string;
  status?: OutboxStatus;
  txId?: string;
}

/** 從已 Commit 事務萃取出要排入 Outbox 的外部副作用清單 */
export type EffectExtractor<TState = unknown> = (ctx: {
  tx: KernelTransaction<TState>;
  actor: ActorContext;
  flowEffects: string[];
}) => Array<{
  effectName: string;
  payload: Record<string, unknown>;
  maxAttempts?: number;
}>;

/** 外部副作用執行器與可選的回滾補償器 */
export interface EffectHandler {
  execute: (effect: OutboxEffectRecord) => Promise<void> | void;
  compensate?: (effect: OutboxEffectRecord) => Promise<void> | void;
}

/** 版本化外部副作用執行器註冊設定（支援 Canary 分流、e-Process 自動轉正與 CUSUM 漂移熔斷回退） */
export interface VersionedEffectHandlerRegistration extends EffectHandler {
  handlerId: string;
  version: string;
  lifecycleState: 'active' | 'canary_active';
  /** 選配：綁定經 SHA-256 驗真之外部副作用 CLI 橋接規格 */
  bridgeSpec?: AttestedExternalBridgeSpec;
  /** 選配：覆寫 e-Process 轉正參數（預設 promotionThreshold = 1000, alpha = 0.001） */
  eProcessOptions?: { promotionThreshold?: number; alpha?: number };
  /** 選配：覆寫重置式 CUSUM 熔斷參數（預設 baselineRate = 0.95, degradedRate = 0.5, alarmThreshold = 4.6） */
  cusumOptions?: { baselineRate?: number; degradedRate?: number; alarmThreshold?: number };
  /** 選配：強制重置此版本在持久化儲存中的 e-Process / CUSUM 與生命週期狀態（預設 false，重啟時自動延續歷史遙測） */
  resetEvolutionState?: boolean;
}

/** 版本化外部副作用執行器之即時演化遙測狀態 */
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

/** 單次派發 Outbox 的結果報告 */
export interface EffectDispatchReport {
  processed: number;
  delivered: string[];
  retryable: string[];
  deadLettered: string[];
  skippedNoHandler: string[];
  /** 若涉及版本化處理器，記錄每筆事件的路由與成敗明細 */
  handlerRouting?: Array<{
    effectId: string;
    effectName: string;
    handlerId: string;
    version: string;
    route: 'active' | 'canary_active' | 'legacy';
    succeeded: boolean;
  }>;
  /** 若本次派發觸發版本晉升、取代或熔斷隔離，列出所有狀態轉移 */
  handlerTransitions?: Array<{
    effectName: string;
    handlerId: string;
    version: string;
    transitionedTo: AssetLifecycleState;
  }>;
}
