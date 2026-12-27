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

/** 以持久化後的 JSON 形式比對狀態（忽略 undefined、鍵序） */
function toJsonValue(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value ?? null));
}

/** 併發事務衝突：草稿所基於的基底版本已過期，必須先執行 Rebase */
export class StaleTransactionError extends Error {
  readonly code = 'TX_STALE_BASE_VERSION';
  readonly txId: string;
  readonly expectedBaseVersion: number;
  readonly actualVersion: number;

  constructor(txId: string, expectedBaseVersion: number, actualVersion: number, detail?: string) {
    super(
      `事務 ${txId} 基底版本過期（${detail ?? `預期 v${expectedBaseVersion}，目前主狀態為 v${actualVersion}`}），請先執行 rebaseTransaction()`,
    );
    this.name = 'StaleTransactionError';
    this.txId = txId;
    this.expectedBaseVersion = expectedBaseVersion;
    this.actualVersion = actualVersion;
  }
}

/**
 * 事務決策或回滾無法完成：code 為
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

/** 提交沒有收到結果時不可當成一般失敗：重試會把同一筆變更套用兩次 */
function unknownOutcomeError(tx: KernelTransaction<unknown>, err: unknown): TransactionDecisionError {
  const reason = err instanceof Error ? err.message : String(err);
  return new TransactionDecisionError(
    'TX_COMMIT_OUTCOME_UNKNOWN',
    `TX_COMMIT_OUTCOME_UNKNOWN: 事務 ${tx.txId} 開始提交後沒有收到結果，變更可能已經生效；請先核對目前狀態再重試：${reason}`,
    { cause: err },
  );
}

/** 提交佔用標記的租期（期間會自動續租） */
const COMMIT_CLAIM_MS = 60_000;

/** A-Lang 自訂多關卡狀態機拒絕推進時拋出的錯誤 */
export class FlowTransitionError extends Error {
  readonly code = 'ALANG_FLOW_TRANSITION_DENIED';
  readonly flowError: string;
  readonly ruleErrors: string[];

  constructor(flowError: string, ruleErrors: string[] = [], hint = '') {
    const suffix = (ruleErrors.length > 0 ? ` (${ruleErrors.join(', ')})` : '') + hint;
    super(`A-Lang 流程閘門拒絕推進：${flowError}${suffix}`);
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
  /** 若未提供 store 而指定 dbPath，將自動建立 SqliteKernelStore 實現跨重啟持久記憶 */
  dbPath?: string;
  /**
   * 允許 InMemoryStateDriver 搭配持久化儲存（預設 false）。僅適用單一行程且只想保存經驗／Action 的情境：
   * 多行程併寫會靜默遺失已提交的變更。
   */
  allowVolatileState?: boolean;
  /** governanceMode === 'alang_flow' 時必傳，定義自訂 .alang 流程與權限映射 */
  flowPolicy?: AlangFlowPolicy<TState>;
  /** 萃取正式 Commit 後應寫入 Transactional Outbox 的外部副作用 */
  effectExtractor?: EffectExtractor<TState>;
  /** 五階認知安全格策略（預設嚴格阻斷未晉升之 untrusted / claim 輸入） */
  epistemicPolicy?: KernelEpistemicPolicy;
  /** 選配四腦區持久化 CAS 儲存目錄（供 evolveRulePacks 寫入 RFC-6962 透明稽核樹） */
  casStoreDir?: string;
  /** 是否在 fulfill() 撞牆自癒或 Action 邊界退回成功後自動提煉老員工踩坑經驗（預設 true） */
  autoDistillLessons?: boolean;
  /** getAgentContext() 單次注入之老員工踩坑經驗上限（預設 5，設為 0 可停用注入） */
  maxLessonsInContext?: number;
  /** getAgentContext() 單次注入之無衝突職業技能包上限（預設 3） */
  maxSkillsInContext?: number;
  /** 唯讀工具跨任務晉升至 qualifying 所需之獨立 Session / Task 次數門檻（預設皆為 3） */
  toolPromotionThreshold?: { minDistinctSessions?: number; minDistinctTasks?: number };
  /** 欄位級雙重安全格標籤映射（供 runReadOnlyTool 與 getAgentContext CaMeL 淨化使用） */
  fieldLabels?: FieldLabelMap;
  /** 選配動態欄位安全標籤推導器（用於初始陣列為空時，於後續新增外部文字欄位時即時套用 CaMeL Vault 遮蔽） */
  fieldLabelsResolver?: (state: TState) => FieldLabelMap;
  /** 金絲雀（canary_active）資產之確定性線上抽樣分流比例（0..1，預設 0.2，設為 0 停用分流） */
  canaryTrafficRatio?: number;
  /** 是否在 fulfill() 結束時自動寫入 ExecutionTrace 並回報注入之技能／工具線上成敗（預設 true） */
  autoTelemetry?: boolean;
  /** 目前模型世代標籤（預設 'epoch-default'，呼叫 onModelEpochUpgraded 時自動同步更新） */
  currentModelEpoch?: string;
  /** 當設定 fieldLabels 且含 untrusted 欄位時，是否在 getAgentContext() 自動啟用 CaMeL 雙域淨化（預設 true） */
  sanitizeUntrustedInContext?: boolean;
  /** fulfill() 未提供自訂 actionMatcher 時的 0-Token Action 比對策略（預設 'exact_name'；支援 'param_keys_unique' 與多動作同參數鍵分流 'intent_and_param_keys'） */
  actionMatchStrategy?: 'exact_name' | 'param_keys_unique' | 'intent_and_param_keys';
  /**
   * 選配：當已結晶 Action 因長尾輸入格式退回慢路徑自癒成功後，若新程式碼通過「全部舊歷史樣本＋本次新樣本」
   * 嚴格回歸驗證（不破壞任何既有案例），是否自動原地熱升級該 Action（預設 false）。
   */
  autoSupersedeOnFallback?: boolean;
  /** 選配：Tier-2 外部確定性 CLI 橋接器允許執行的主程式白名單 */
  allowedBridgeExecutables?: string[];
  /**
   * 選配：不可透過重寫轉換程式碼自癒的「純輸入紅線」驗證錯誤碼清單。
   * 當結晶快路徑或慢路徑驗證失敗，且所有 error 級問題碼皆落於此清單時，
   * fulfill() 將直接 Fast-Fail 拒單（快路徑 0-Token / 毫秒級秒拒），不再徒勞退回模型重試。
   */
  nonRetryableErrorCodes?: string[];
  /** Outbox 派發租約（毫秒，預設 30000，最小 100）；派發期間自動續租 */
  outboxLeaseMs?: number;
}

export interface EvolveStateOptions {
  actor: ActorContext;
  goal: string;
  /** 純轉換函式表達式 (state, params, actions) => nextState */
  transformCode: string;
  params?: Record<string, unknown>;
  tokensUsed?: number;
  /** 選配外部輸入之認知安全等級與主觀邏輯意見（未晉升污點將被阻斷） */
  epistemicInput?: EpistemicInputEnvelope;
  /** 選配呼叫方明確攜帶之單調圍欄權杖（若 <= 當前水位將拋出 E_STALE_FENCING_TOKEN） */
  fencingToken?: number;
}

export interface InvokeActionOptions {
  name: string;
  actor: ActorContext;
  params?: Record<string, unknown>;
  goal?: string;
  fencingToken?: number;
  epistemicInput?: EpistemicInputEnvelope;
  /** 呼叫端讀到的版本；主狀態已前進時拋出 StaleTransactionError */
  expectedBaseVersion?: number;
}

export interface FulfillOptions<TState = unknown> {
  actor: ActorContext;
  goal: string;
  params?: Record<string, unknown>;
  /** 明確指定優先嘗試的 Action 名稱 */
  preferredAction?: string;
  /** 自訂比對器：依目標與參數選出應先嘗試的 0-Token Action */
  actionMatcher?: (input: {
    goal: string;
    params: Record<string, unknown>;
    actions: CrystallizedAction[];
  }) => CrystallizedAction | undefined;
  /** 湧現路徑產生器（未命中 Action 或 Action 遭遇邊界例外時呼叫） */
  planner?: KernelPlanner<TState>;
  /** 撞牆自癒最大嘗試次數（預設 3 次） */
  maxAttempts?: number;
  /** 選配外部輸入之認知安全等級與主觀邏輯意見 */
  epistemicInput?: EpistemicInputEnvelope;
  /** 選配單調圍欄權杖 */
  fencingToken?: number;
  /** 選配會話 ID（供金絲雀確定性分流與執行軌跡追蹤使用） */
  sessionId?: string;
  /** 選配：宿主於呼叫 fulfill() 前已替本次任務執行之唯讀工具 ID 清單（併入因果歸因與 CUSUM/e-Process 回報） */
  usedToolIds?: string[];
  /** 選配：覆寫本次是否自動記錄 ExecutionTrace 與回報技能／工具成敗（未設時跟隨 Kernel.autoTelemetry） */
  recordTelemetry?: boolean;
  /** 選配：是否允許本次任務參與 canary_active 資產抽樣分流（預設 true） */
  includeCanary?: boolean;
  /** 選配：覆寫本次呼叫之金絲雀分流比例（0..1） */
  canaryTrafficRatio?: number;
  /** 選配：覆寫本次是否對上下文中 untrusted 欄位執行 CaMeL 淨化 */
  sanitizeUntrusted?: boolean;
  /** 選配：覆寫本次 0-Token Action 比對策略（'exact_name'、'param_keys_unique' 或 'intent_and_param_keys'） */
  actionMatchStrategy?: 'exact_name' | 'param_keys_unique' | 'intent_and_param_keys';
  /** 選配：覆寫本次退回自癒成功後是否執行嚴格超集回歸原地升級 */
  autoSupersedeOnFallback?: boolean;
  /** 選配：覆寫本次呼叫的不可重試輸入紅線錯誤碼清單（傳空陣列 [] 可暫停 Fast-Fail） */
  nonRetryableErrorCodes?: string[];
  /** 選配：跳過自動 0-Token Action 比對（當呼叫端明確提供專屬 transformCode 時避免遭 param_keys_unique 誤劫持） */
  skipActionFastPath?: boolean;
  /** 選配：原子樂觀鎖預期基底版本（併發寫入若基底已變動立即拋出 StaleTransactionError） */
  expectedBaseVersion?: number;
}

/**
 * 內嵌式未來軟體核心引擎（StateKernel）：
 *   - 邏輯安全 4 柱：RBAC/RLS 權限、事務隔離（Draft + 樂觀鎖/Rebase）、alang 規則與自訂流、版本撤銷
 *   - 執行安全第 5 圍欄：ZeroCapabilityRuntime（無 fs / 無網路 / 無 process / 超時與記憶體上限）
 *   - 長期記憶與安全出站：SqliteKernelStore 持久化 + Transactional Outbox 冪等重試與補償
 *   - 雙循環自癒入口：fulfill() 優先走 0-Token Action，未命中或遇邊界才退回 Planner 自癒閉環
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
  /** 驅動器已回滾但紀錄寫入失敗（無法撤回的驅動器）：同一份資料下次 undo/rollback 先補寫 */
  private readonly pendingRollbacks = new Map<
    string,
    { targetVersion: number; version: number; restored: TState; write: () => void }
  >();

  constructor(options: StateKernelOptions<TState>) {
    if (options.governanceMode === 'alang_flow' && !options.flowPolicy) {
      throw new Error('governanceMode 為 "alang_flow" 時必須提供 flowPolicy');
    }
    this.outboxLeaseMs = options.outboxLeaseMs ?? 30_000;
    if (!Number.isInteger(this.outboxLeaseMs) || this.outboxLeaseMs < 100) {
      throw new Error('outboxLeaseMs 必須是 >= 100 的整數毫秒');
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
          'InMemoryStateDriver 不可搭配持久化儲存：多行程併寫會靜默遺失變更。請改用共享同一 store 的 SqliteStateDriver：\n' +
            '  const store = new SqliteKernelStore(dbPath);\n' +
            '  const driver = new SqliteStateDriver({ domain, store, initialState });\n' +
            '  new StateKernel({ driver, store, governanceMode });\n' +
            '或使用 createGuardedKernel({ initialState, dbPath })。若確定只有單一行程且只需保存經驗／Action，請傳 allowVolatileState: true。',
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
   * 統一讀取驅動器快照（優先使用非同步 readSnapshot 以支援遠端異質 System of Record 與多實體路由）。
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
   * 統一解析目前遠端／本地版本與選配修訂標籤（優先走非同步 resolveCurrentVersion 或 readSnapshot）。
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

  /** 給模型的錯誤訊息是否必須隱去細節（此狀態有 untrusted 欄位且未關閉淨化） */
  hidesUntrustedDetail(state: TState, enabled = this.sanitizeUntrustedInContext): boolean {
    if (!enabled) return false;
    const labels = this.resolveEffectiveFieldLabels(state);
    return Boolean(labels) && Object.keys(labels!).length > 0;
  }

  /** 交給模型的狀態一律先經過這裡：untrusted 欄位的原文移進 untrustedVault，只留下參照 */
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
   * 取得活在軟體裡的 Agent 上下文：
   *   - 預設啟用 CaMeL 雙域淨化（若 fieldLabels 含 untrusted 欄位，原始資料抽離進 untrustedVault）
   *   - 支援 active + 確定性金絲雀（canary_active）分流注入唯讀工具與無衝突職業技能包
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
   * 搭配 getAgentContext() 產生的 untrustedVault 執行隔離 Q-LLM 萃取與確定性去汙點閘口，
   * 確保來自 untrusted 欄位的資訊必須通過封閉 Schema 校驗後才可升格為 grounded。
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

  /** 手動寫入一條老員工經驗／主管口述避坑筆記（立即對該租戶生效並持久化） */
  recordLesson(options: RecordLessonOptions): VeteranLesson {
    if (
      !hasPermission(options.actor, 'state:commit') &&
      !hasPermission(options.actor, 'recipe:promote')
    ) {
      assertPermission(options.actor, 'state:commit');
    }
    const rawGuidance = options.guidance.replace(/\s+/g, ' ').trim();
    if (!rawGuidance) {
      throw new Error('老員工經驗指引（guidance）不可為空');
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
   * 領域無關「複刻 → 理解 → 學習 → 應用」臨摹師承循環（Apprenticeship Learning Loop）：
   *   1. 來源白名單校驗 ＋ CaMeL UntrustedPayloadVault 物理隔離所有外部 exemplar 原始素材
   *   2. 交由無寫入權限的隔離拆解器（deconstructor）提煉結構、機制與經驗原則，並以確定性去汙點閘口把關
   *   3. 通過提示詞注入偵測與零記憶外洩掃描後，寫入結構化 VeteranLesson（kind = 'apprenticeship'）
   *   4. 選配合成候選 ConsolidatedSkillPack（state = 'candidate'），接軌 Holdout → Canary → Active / CUSUM 自動淘汰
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

  /** 列出指定租戶累積的老員工踩坑經驗（預設僅回傳現役 active 條目） */
  listLessons(tenantId: string, includeArchived = false): VeteranLesson[] {
    return this.lessonRegistry.list(this.driver.domain, tenantId, includeArchived);
  }

  /** 封存已過期的老員工經驗，使其不再注入 AgentKernelContext */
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
      throw new Error(`找不到屬於租戶 ${actor.tenantId} 的老員工經驗：${lessonId}`);
    }
    this.store.saveLesson?.(archived);
    return archived;
  }

  /** 輸出極簡低 Token 老員工經驗摘要文字（可直接貼入自訂代理喚醒提示） */
  exportLessonsCompact(tenantId: string, limit = 10): string {
    return this.lessonRegistry.formatCompact(this.driver.domain, tenantId, limit);
  }

  /** 註冊外部副作用的執行與回滾補償處理器（由宿主執行，Sandbox 內程式碼永遠不可直接觸及外界） */
  registerEffectHandler(effectName: string, handler: EffectHandler): void {
    this.effectHandlers.set(effectName, handler);
  }

  /**
   * 註冊版本化外部副作用處理器（與 registerEffectHandler 100% 並存相容）：
   *   - 支援同一 effectName 並存 active 基準版與 canary_active 金絲雀新版
   *   - 金絲雀成功推進 e-Process（達門檻自動晉升為新 active、舊版轉 superseded）
   *   - 金絲雀失敗推進重置式 CUSUM（達警戒自動打入 quarantined 並自動回退 active 舊版投遞）
   */
  registerVersionedEffectHandler(
    effectName: string,
    registration: VersionedEffectHandlerRegistration,
  ): EffectHandlerEvolutionState {
    if (!effectName.trim()) {
      throw new Error('effectName 不可為空');
    }
    if (!registration.handlerId.trim()) {
      throw new Error('VersionedEffectHandlerRegistration.handlerId 不可為空');
    }
    if (registration.bridgeSpec && registration.bridgeSpec.capabilityMode !== 'outbox_effect') {
      throw new ExternalBridgeError(
        'BRIDGE_CAPABILITY_MISMATCH',
        registration.bridgeSpec.bridgeId,
        `Outbox 處理器僅允許綁定 capabilityMode 為 "outbox_effect" 的橋接規格（目前為 "${registration.bridgeSpec.capabilityMode}"）`,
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

  /** 查詢已註冊之版本化 Outbox 副作用處理器演化狀態（e-Process / CUSUM / 生命週期） */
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
   * 統一任務入口（Action-First ＋ 自癒閉環）：
   *   1. 優先比對並嘗試已結晶的 0-Token Action（優化路徑）
   *   2. 未命中、或 Action 在邊界情境違規時，自動退回 Planner 進入「讀取 .alang → 寫 f() → 撞牆回饋修正」自癒迴圈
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
          : tx.error ?? `Action "${matchedAction.name}" 未通過確定性驗證`;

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
      throw new Error('NO_PLANNER_AVAILABLE: 未命中已結晶 Action，且未提供 planner');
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
          // 提交後之經驗沉澱與結晶升級採最佳努力隔離，絕不可拋入外層重試迴圈導致已入帳狀態被重複提交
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
                  failedActionIssues: lastFailedActionTx?.validation.issues, // 只取用代碼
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
            // 狀態已完成合法提交，旁路學習／結晶失敗不得觸發業務轉換重跑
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
          error: hidden ? redactedIssueSummary(tx.validation.issues) : tx.error ?? '確定性驗證未通過',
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
      `自癒閉環在 ${maxAttempts} 次嘗試後仍失敗：${previousErrors.at(-1)?.error ?? '未知錯誤'}`,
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

  /** 狀態可能已經提交：執行紀錄寫不進去時不可拋錯，否則 fulfill 會當作失敗再套用一次 */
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
   * 讓 Agent 在軟體安全邊界內直接寫程式演化狀態（湧現能力主路徑）。
   * 支援五階認知安全格把關（epistemicInput）與單調圍欄權杖防重放（fencingToken）。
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
   * 註冊 Tier-0 零能力 W3C WebAssembly 結晶反射 Action：
   *   - 將經 Z3 證明之 `.alang` transform 編譯為 `.wasm` ＋ `.albc` ＋ Farkas 證明憑證
   *   - 以 SHA-256（及選配 Ed25519 私鑰分離簽章）鎖定二進位產物並寫入持久化儲存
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
   * 以 0-Token 直接呼叫已結晶固化成型的原生 Action（支援 Tier-0 WASM 反射與 Tier-1 Isolate 沙盒）。
   */
  async invokeAction(options: InvokeActionOptions): Promise<KernelTransaction<TState>> {
    const action = this.actionRegistry.get(
      this.driver.domain,
      options.actor.tenantId,
      options.name,
    );
    if (!action) {
      throw new Error(
        `領域 "${this.driver.domain}" 找不到已結晶的 Action "${options.name}"`,
      );
    }
    if (action.status === 'invalidated') {
      throw new Error(
        `ACTION_INVALIDATED: Action "${action.name}" 已因規則改版失效（${action.invalidationReason ?? 'unknown'}）`,
      );
    }

    const effectiveEpistemic = this.enforceEpistemicInput(options.epistemicInput);

    const tx =
      action.tier === 'tier0_wasm'
        ? await this.executeWasmReflexAction(action, options)
        : await this.executeStateMutation({
            actor: options.actor,
            goal: options.goal ?? `執行已結晶 Action：${action.name}`,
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
        // 狀態已經提交：使用次數沒記到不可拋錯，否則呼叫端會再套用一次
      }
    }
    return tx;
  }

  /**
   * 在最新主狀態版本上重算過期或待衝突草稿（Rebase）：
   *   - 於 ZeroCapabilityRuntime 重跑原 transformCode 並重驗所有確定性規則
   *   - 強制清空舊簽核憑證與重置自訂多關卡進度，杜絕拿舊簽核放行新狀態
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

    // 先於區域變數完成隔離執行與確定性驗證，絕不在 await 之前原地預改 tx.baseVersion（防併發審批 TOCTOU）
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

    // 驗證完畢後重新核對最新交易狀態，避免期間已被併發 commit/reject 時把已結案交易倒回 staged
    return this.atomic(() => {
      const latestTx = { ...this.requireTx(txId, actor.tenantId) };
      this.assertDecidable(latestTx, 'rebase');
      if (txRevision(latestTx) !== loadedRevision) {
        throw new TransactionDecisionError(
          'TX_CONCURRENT_UPDATE',
          `事務 ${txId} 在重算期間已被其他呼叫或行程變更（例如剛完成核准），請重新讀取後再試`,
        );
      }
      // 版本沒動但提交結果仍不明時，標記要留著：遲到的提交可能在重算之後才生效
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
   * 推進自訂 A-Lang 多關卡流程（僅於 governanceMode === 'alang_flow' 使用）：
   *   - 依 actionPermissions 檢查 RBAC
   *   - 若啟用主體不可自簽模式或傳入 capabilityToken，強制核驗 Ed25519 簽章、動態撤銷表、主體類別與單調圍欄
   *   - 由 alang 轉譯出的 stepFlow 強制驗證閘門與迴圈上限
   *   - 唯有觸發 commitEffect 時，才核對樂觀版本鎖並正式寫入主狀態與 Outbox
   */
  async advanceTransaction(
    txId: string,
    action: string,
    actor: ActorContext,
    extraRuleInputs?: Record<string, unknown>,
    capabilityToken?: CapabilityToken,
  ): Promise<KernelTransaction<TState>> {
    if (this.governanceMode !== 'alang_flow' || !this.flowPolicy) {
      throw new Error('只有 governanceMode 為 "alang_flow" 時才能呼叫 advanceTransaction()');
    }

    const tx = { ...this.requireTx(txId, actor.tenantId) };
    this.assertDecidable(tx, 'advance');
    if (!tx.flowContext) {
      throw new Error(`事務 ${txId} 目前狀態為 ${tx.status}，無法推進流程`);
    }
    const loadedRevision = txRevision(tx);

    const requiredPerm = this.flowPolicy.actionPermissions?.[action];
    if (requiredPerm) {
      assertPermission(actor, requiredPerm);
    } else if (!hasPermission(actor, 'state:approve') && !hasPermission(actor, 'state:commit')) {
      assertPermission(actor, 'state:approve');
    }

    // 主體不可自簽密碼學閘門驗證（human / verifier 閘門嚴禁 agent 自簽或使用已撤銷金鑰）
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
          `動作 "${action}" 跨越主體保護閘門 [${restrictedGates.join(', ')}]，必須提供 Ed25519 CapabilityToken`,
        );
      }
      if (
        !this.flowPolicy.trustedPublicKeys ||
        Object.keys(this.flowPolicy.trustedPublicKeys).length === 0
      ) {
        throw new CapabilitySecurityError(
          'E_PRINCIPAL_UNAUTHORIZED',
          '啟用 CapabilityToken 閘門時必須於 flowPolicy.trustedPublicKeys 釘選可信主體公鑰清單（fail-closed，禁止自簽金鑰）',
        );
      }
      this.revocationRegistry.assertNotRevoked(capabilityToken);
      const expectedSpecHash = await this.flowPolicy.pack.getModuleHash();
      if (!capabilityToken.spec_hash || !capabilityToken.spec_hash.trim()) {
        throw new CapabilitySecurityError(
          'E_INVALID_CAPABILITY_SIG',
          'CapabilityToken 缺少必要之 spec_hash 規格雜湊綁定',
        );
      }
      for (const gate of restrictedGates) {
        const reqPrincipal = gatePrincipals[gate];
        const boundKind = this.flowPolicy.trustedPublicKeys[capabilityToken.pub_key];
        if (boundKind !== reqPrincipal) {
          throw new CapabilitySecurityError(
            'E_PRINCIPAL_UNAUTHORIZED',
            `公鑰未授權為主體 "${reqPrincipal}"（無法通過閘門 "${gate}"）`,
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
    // 可信 ruleInputsExtractor 欄位具最高優先權，禁止被呼叫端 extraRuleInputs 覆寫
    const ruleInputs = { ...(extraRuleInputs ?? {}), ...(extracted ?? {}) };

    // 主體只來自已驗簽的憑證或宿主提供的 ActorContext；extraRuleInputs 無法影響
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
        ? `。目前主體為 '${principalKind}'：請由宿主在 ActorContext.principalKind 宣告已驗證的主體類別，或提供受信任公鑰簽發的 CapabilityToken`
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
      const reason = `流程進入駁回終態：${step.ctx.state}`;
      tx.status = unknown ? 'failed' : 'rejected';
      tx.error = unknown ? `${commitOutcomeUnknown(tx, currentVersion)}；${reason}` : reason;
    }
    tx.updatedAt = new Date().toISOString();
    this.atomic(() => {
      const stored = this.assertUnchanged(txId, loadedRevision);
      if (stored) this.assertClaimUnchanged(stored, tx);
      this.persistTx(tx);
    });
    return tx;
  }

  /** 動態熱更新軟體掛載的 .alang 規則與校驗器（更新後建議接著呼叫 revalidateActions） */
  updateRules(
    rulePacks: AlangRulePack[],
    validators: StateValidator<TState>[],
  ): void {
    this.rulePacksData = [...rulePacks];
    this.validatorsData = [...validators];
  }

  /**
   * 四腦區受控記憶演化熱升級（evolveRulePacks）：
   *   1. 對所有既有與新版同名且含 (memory ...) 之規格執行 Z3 4 態演化證明
   *      （未授權放寬紅線 E_MEMORY_ILLEGAL_RELAXATION 或 SELF_UNSAT 立即阻斷上線）
   *   2. 若設定 casStoreDir，原子提交至 .alang-cas RFC-6962 透明稽核樹並錨定 Merkle Root
   *   3. 切換規則包並觸發 revalidateActions 自動淘汰不合規之舊世代 Action
   */
  async evolveRulePacks(
    nextPacks: AlangRulePack[],
    nextValidators: StateValidator<TState>[],
    actor: ActorContext,
    options?: {
      humanAuthorized?: boolean;
      casStoreDir?: string;
      author?: string;
      /** 規格熱升級時是否自動歸檔舊規格下產生的自動踩坑經驗（保留 manual_note，預設 true） */
      archiveStaleLessons?: boolean;
      /** 升級模式：replace（全量替換，預設）或 patch（僅依 pack.name 局部覆蓋，保留其他未提及規格包） */
      mode?: 'replace' | 'patch';
      /** 顯式允許移除或重構替換的舊結晶記憶名稱清單（未授權且未列入時禁止靜默省略/改名） */
      allowedRemovedMemories?: string[];
      /** 顯式允許移除或重構替換的舊規則名稱清單（未授權且未列入時禁止靜默省略/改名） */
      allowedRemovedRules?: string[];
    },
  ): Promise<EvolveRulePacksReport> {
    assertPermission(actor, 'state:approve');

    const mode = options?.mode ?? 'replace';
    const allowedRemoved = new Set(options?.allowedRemovedMemories ?? []);
    const allowedRemovedRules = new Set(options?.allowedRemovedRules ?? []);
    if (allowedRemoved.size > 0 && options?.humanAuthorized !== true) {
      throw new Error(
        `E_MEMORY_ILLEGAL_DELETION: 指定 allowedRemovedMemories (${[...allowedRemoved].join(', ')}) 必須搭配 humanAuthorized: true 才可移除或重構替換既有結晶記憶`,
      );
    }
    if (allowedRemovedRules.size > 0 && options?.humanAuthorized !== true) {
      throw new Error(
        `E_RULE_ILLEGAL_DELETION: 指定 allowedRemovedRules (${[...allowedRemovedRules].join(', ')}) 必須搭配 humanAuthorized: true 才可移除或重構替換既有規則`,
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

    // 1a. 反改名／反靜默省略防線（V2 + S4）：未授權不可靜默省略既有 memory、world 或 rule
    if (options?.humanAuthorized !== true) {
      for (const oldPack of this.rulePacksData) {
        for (const oldMem of oldPack.catalog.memories) {
          if (!nextMemoryNames.has(oldMem)) {
            throw new Error(
              `E_MEMORY_ILLEGAL_DELETION: 結晶記憶 "${oldMem}" 在未授權情況下遭到省略或改名刪除（防規則漂白；需 humanAuthorized: true 方可移除或重構替換）`,
            );
          }
        }
        for (const oldRule of oldPack.catalog.rules) {
          if (!nextRuleNames.has(oldRule)) {
            throw new Error(
              `E_RULE_ILLEGAL_DELETION: 規則 "${oldRule}" 在未授權情況下遭到省略或改名刪除（防規則漂白；需 humanAuthorized: true 方可移除或重構替換）`,
            );
          }
        }
        for (const oldWorld of oldPack.catalog.worlds) {
          if (!nextWorldNames.has(oldWorld)) {
            throw new Error(
              `E_WORLD_ILLEGAL_DELETION: 語意世界 "${oldWorld}" 在未授權情況下遭到省略或刪除（需 humanAuthorized: true 方可移除）`,
            );
          }
        }
      }
    } else {
      // 即使 humanAuthorized: true，若顯式提供 allowedRemovedMemories / allowedRemovedRules 則只允許刪除清單內項目
      if (allowedRemoved.size > 0) {
        for (const oldPack of this.rulePacksData) {
          for (const oldMem of oldPack.catalog.memories) {
            if (!nextMemoryNames.has(oldMem) && !allowedRemoved.has(oldMem)) {
              throw new Error(
                `E_MEMORY_ILLEGAL_DELETION: 結晶記憶 "${oldMem}" 未列於 allowedRemovedMemories，拒絕刪除`,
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
                `E_RULE_ILLEGAL_DELETION: 規則 "${oldRule}" 未列於 allowedRemovedRules，拒絕刪除`,
              );
            }
          }
        }
      }
    }

    // 1b. 同名 memory Z3 四態演化驗證（防未授權放寬與 SELF_UNSAT）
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
            `${code}: 結晶記憶 "${memName}" 演化檢核未通過（${rep.message ?? rep.classification ?? 'rejected'}）`,
          );
        }
      }
    }

    // 1b-2. 同名 rule Z3 四態反放寬驗證（S5：防止 memory 不動卻偷放寬綁定 sl_commit 的 rule）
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
              `${code}: 規則 "${ruleName}" 在未授權情況下遭放寬或演化檢核未通過（${ruleRep.message ?? ruleRep.classification ?? 'rejected'}）`,
            );
          }
        }
      }
    }

    // 1c. 同名 world 跨代語意連續性驗證（必須在 CAS 提交與記憶體切換前完成，確保失敗時原子無殘留）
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
            `${primaryCode}: 語意世界 "${worldName}" 跨代演化檢核未通過（${detail}）`,
          );
        }
      }
    }

    // 2. CAS 提交（僅於 memory 與 world 全部過關後落盤，避免前半失敗仍汙染稽核樹）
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
            `${receipt.error_code ?? 'E_CAS_COMMIT_FAILED'}: CAS 提交失敗（${receipt.message ?? pack.name}）`,
          );
        }
        if (receipt.merkle_root) {
          casMerkleRoot = receipt.merkle_root;
          this.lastCasMerkleRoot = receipt.merkle_root;
        }
      }
    }

    // 3. 分層雜湊判斷：若僅 world 敘事演進而契約雜湊未變，避免把現役 Tool/Skill 誤打入 probation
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
   * 規則改版全面健檢：
   * 當開發者更新了 `.alang` 規格後，對所有現役 Action 以其歷史樣本重跑新 `.alang` 規則；
   * 仍合規者保留並更新規格雜湊，不合規者自動標記 `invalidated` 並解除模式鎖定。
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
          const reason = '規則已升級，Tier-0 WASM 反射動作無法自動回歸，須依新版規則重新編譯驗真';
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
          const reason = '規則已升級且缺乏歷史回歸樣本，無法驗證舊結晶 Action 與新版規則相容';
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
        const reason = regression.failureReason ?? '未通過新版規則檢核';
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

  /** 人工核准待審事務（approval_gate 模式） */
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

  /** 駁回待審事務 */
  async rejectTransaction(
    txId: string,
    actor: ActorContext,
    reason: string,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'state:approve');
    const seen = this.requireTx(txId, actor.tenantId);
    // 曾開始提交卻沒有留下結果：可能已生效，也可能還在路上，不能宣稱這筆變更沒有生效
    const head = seen.commitClaim ? (await this.resolveDriverVersion(actor)).version : seen.baseVersion;
    return this.atomic(() => {
      const tx = { ...this.requireTx(txId, actor.tenantId) };
      this.assertDecidable(tx, 'reject');
      this.assertClaimUnchanged(tx, seen);
      const unknown = tx.commitClaim !== undefined;
      tx.error = unknown ? `${commitOutcomeUnknown(tx, head)}；駁回原因：${reason}` : `事務已被駁回：${reason}`;
      tx.commitClaim = undefined;
      tx.status = unknown ? 'failed' : 'rejected';
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
      return tx;
    });
  }

  /** 正式提交已通過驗證與核准閘門的事務（含樂觀版本鎖檢查） */
  async commitTransaction(
    txId: string,
    actor: ActorContext,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'state:commit');
    if (this.governanceMode === 'alang_flow') {
      throw new Error('alang_flow 模式請使用 advanceTransaction() 依 .alang 流程推進至 Commit');
    }

    const tx = { ...this.requireTx(txId, actor.tenantId) };
    this.assertDecidable(tx, 'commit');
    if (tx.afterState === undefined) {
      throw new Error(`事務 ${txId} 目前狀態為 ${tx.status}，無法 Commit`);
    }
    if (tx.requiresApproval && !tx.approval) {
      throw new Error(`事務 ${txId} 需要先經人工核准（state:approve）才能 Commit`);
    }

    return this.commitVerifiedTransaction(tx, actor, []);
  }

  /**
   * 派發 Transactional Outbox 中待處理或可重試的外部副作用。
   * 保證冪等：已 delivered 或已 dead_letter 的紀錄絕對不會重複執行。
   * 同時支援版本化處理器（registerVersionedEffectHandler）之確定性 Canary 分流、
   * e-Process 自動晉升轉正與 CUSUM 漂移隔離回退。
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
          // 舊版可能已排入重複補償：只有最早那筆可執行，且任一筆已送出後其餘作廢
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

    /** 處理器執行期間續租；結束（成功或失敗）即停止並清掉記憶體中的租約欄位 */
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
        // 租約被判過期但原派發者其實成功了：仍要記為已送達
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

  /** 租約過期的派發中紀錄：外部結果不明，轉 dead_letter 供人查證，絕不自動重送 */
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
              lastError: `UNKNOWN_STATE_NO_BLIND_RETRY: ${DISPATCH_LEASE_EXPIRED} 派發者中斷，外部動作是否已執行不明，請查證後人工處理`,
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

  /** 依據 SQLite/記憶體之 rollback 交易鏈推算實體版本的邏輯源版本，徹底消除 Append-Only Undo 無限乒乓 */
  private resolveLogicalSourceVersion(physicalVersion: number, actor: ActorContext): number {
    const rollbackTargetByVersion = new Map<number, number>();
    const entityKey = entityKeyFor(this.driver, actor);
    for (const tx of this.store.loadTransactions<TState>(this.driver.domain)) {
      // 每份資料各有自己的版本號：別份資料的回滾紀錄不可用來推算這一份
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

  /** 一鍵 Undo 至前一邏輯版本（單調遞增 Append-Only，連按兩次穩定向前回溯至 v0 絕不乒乓） */
  async undo(
    actor: ActorContext,
    reason = '一鍵 Undo',
    expectedCurrentVersion?: number,
  ): Promise<TState> {
    const completed = await this.completePendingRollback(actor);
    if (completed) return completed.restored;
    const { version: current } = await this.resolveDriverVersion(actor);
    if (expectedCurrentVersion !== undefined && current !== expectedCurrentVersion) {
      throw new StaleTransactionError('undo', expectedCurrentVersion, current);
    }
    if (current <= 0) {
      throw new Error('已經是初始版本 v0，沒有可撤銷的變更');
    }
    const logicalCurrent = this.resolveLogicalSourceVersion(current, actor);
    if (logicalCurrent <= 0) {
      throw new Error('已經是初始版本 v0，沒有可撤銷的變更');
    }
    // 目標是依 current 推算的：期間另一方改了版本就必須失敗，不可拿舊目標回滾
    return this.rollbackTo(logicalCurrent - 1, actor, reason, undefined, current);
  }

  /**
   * 回滾至指定歷史版本（含 Fenced Saga Outbox Barrier 與回滾 CAS 防併發覆蓋）：
   *   - 若傳入 incomingFencingToken，強制對齊 SQLite 最新水位驗證嚴格遞增（防殭屍回滾）
   *   - 以 expectedCurrentVersion=prevVersion 執行原子 Append-Only 回滾，防抹除併發新版提交
   *   - 寫入 mode='rollback' 交易鏈紀錄供連續 undo() 追溯邏輯前版（杜絕乒乓）
   *   - 自動作廢所有尚未派發／派發中之過期正向 Outbox，並對已派發者排入補償事件
   */
  async rollbackTo(
    targetVersion: number,
    actor: ActorContext,
    reason = '版本回滾',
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
          '共享 store 的 SqliteStateDriver 子類別請改為覆寫 rollbackStateSync()：回滾須與紀錄寫在同一個交易',
        );
      }
      // 版本、回滾紀錄、水位與 Outbox 在同一個交易：全部寫入或全部不寫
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
    // 回滾 CAS 成功時版本必為 prevVersion + 1；事後重讀可能讀到其他行程剛提交的版本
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
        `狀態已回滾至 v${targetVersion} 的內容（現為 v${afterVersion}），但回滾紀錄寫入失敗。` +
          '排除儲存問題後在同一行程重試 undo()，只會補寫紀錄；行程若已結束，請改用 rollbackTo() 指定版本，勿直接 undo()',
        { cause: err },
      );
    }
    return restored;
  }

  /** 還原會取消或補償外部動作：分不清楚是不是同一份資料的交易時，在動到狀態之前就拒絕 */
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
      `無法從 v${current} 還原到 v${target}：v${unclear.nextVersion} 的交易 ${unclear.txId} ` +
        (unclear.entityKey === undefined
          ? '是舊版寫入的，沒有記下屬於哪一份資料'
          : '以不同的 rlsScope 或 entityId 設定寫入，無法判斷是不是同一份資料') +
        '，還原可能取消或補償到別份資料的外部動作，因此沒有執行。整個領域只有一份資料時，請把驅動器的 entityId ' +
        '設為固定字串；有多份資料時，請設為依 actor 回傳代號的函式，之後的交易就能分辨，這筆則請在外部系統還原',
    );
  }

  private pendingRollbackKey(actor: ActorContext): string {
    return `${actor.tenantId}\n${entityKeyFor(this.driver, actor) ?? ''}`;
  }

  /** 補寫上次未寫入的回滾紀錄；版本仍停在那次回滾時，回傳它（視為同一次操作完成） */
  private async completePendingRollback(
    actor: ActorContext,
  ): Promise<{ targetVersion: number; restored: TState } | undefined> {
    const key = this.pendingRollbackKey(actor);
    const pending = this.pendingRollbacks.get(key);
    if (!pending) return undefined;
    assertPermission(actor, 'state:rollback');
    // 先讀版本：讀取失敗時保留這筆，下次才不會多退一版
    const { version } = await this.resolveDriverVersion(actor);
    if (this.pendingRollbacks.get(key) !== pending) return undefined;
    pending.write();
    this.pendingRollbacks.delete(key);
    return version === pending.version ? pending : undefined;
  }

  /** 回滾的所有紀錄寫入（呼叫端負責交易邊界）；回傳寫過的事務供成功後更新快取 */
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

  /** 每筆正向副作用終身只排一次補償（含舊鍵格式、待派發與 dead_letter 的紀錄） */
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
   * 人工確認固化結晶候選（suggest 模式使用）：
   * 固化前同樣會用歷史真實樣本執行 100% 回歸測試。
   */
  async approveCrystallization(
    candidateId: string,
    actor: ActorContext,
    input?: { name?: string; description?: string },
  ): Promise<CrystallizedAction> {
    assertPermission(actor, 'recipe:promote');
    const candidate = this.observer.getCandidate(candidateId, actor.tenantId);
    if (!candidate) {
      throw new Error(`找不到結晶候選：${candidateId}`);
    }
    if (candidate.status !== 'pending') {
      throw new Error(`結晶候選 ${candidateId} 狀態為 ${candidate.status}，無法重複固化`);
    }

    return this.crystallizeCandidate(candidate, actor, {
      name: input?.name ?? candidate.suggestedName,
      description: input?.description ?? '由觀察器自動偵測並經回歸驗證固化之 Action',
      autoCrystallized: false,
    });
  }

  /** 關閉持久化資料庫連線（避免殘留檔案鎖） */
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
        '拒絕將未經確定性驗證晉升的 untrusted 污點輸入直接演化至核心狀態',
      );
    }

    if (!envelope.opinion) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        'claim 等級輸入必須提供主觀邏輯共識意見並通過 promote_quorum 晉升後方可寫入',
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
      throw new Error(`Tier-0 WASM Action "${action.name}" 缺少必要二進位或 ABI 定義`);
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
      goal: options.goal ?? `執行 Tier-0 WASM 反射 Action：${action.name}`,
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
        tx.error = `WASM_TRANSFORM_REJECTED: ${action.wasmTransformName} 輸入未通過形式化前置或後置條件`;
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
        // 紀錄也寫不進去時，仍要讓呼叫端看到原本的錯誤（尤其是「結果不明」）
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

      // CaMeL 汙點搬運洗白防線：禁止轉換函式將受 Vault 保護之 untrusted 欄位原文複製到非 untrusted 欄位明文洩出
      const taintLabels = this.resolveEffectiveFieldLabels(beforeState);
      if (taintLabels && Object.keys(taintLabels).length > 0) {
        const launderedPath = detectUntrustedTaintLaundering(beforeState, afterState, taintLabels);
        if (launderedPath) {
          throw new EpistemicSecurityError(
            'E_EPISTEMIC_TAINT_VIOLATION',
            `偵測到疑似汙點搬運洗白：受保護之 untrusted 欄位內容遭複製至未受保護路徑 "${launderedPath}"`,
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
        // 紀錄也寫不進去時，仍要讓呼叫端看到原本的錯誤（尤其是「結果不明」）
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
   * 版本號相同不代表內容相同（0.9.1 於 undo 後會重用版本號），故先前暫存的事務須再比對內容。
   * 無摘要的舊事務改比對 beforeState（完整狀態或提交者可見範圍任一相符）；
   * 不保留歷史的遠端驅動器由版本號與 revisionTag 把關。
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
        `版本號同為 v${tx.baseVersion}，但狀態內容已與暫存時不同`,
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
      throw new Error(`事務 ${tx.txId} 缺少 afterState，無法提交`);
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
    // 提交途中任一步失敗時，事務物件須回到提交前的樣子，才能安全重試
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
      // 驅動器提交需要 await：先佔用事務，期間其他決策與提交一律拒絕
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
          // 記憶體狀態沒有交易可回滾：撤回剛寫入的版本，避免呼叫端重試時套用兩次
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
        // 狀態已成功提交，背景觀察／自動結晶衝突絕不可把已提交交易標為 failed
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
      const goalHint = sampleGoals.length > 0 ? `（目標：${sampleGoals.join(' / ')}）` : '';
      await this.crystallizeCandidate(candidate, actor, {
        name: candidate.suggestedName,
        description: `自動觀察重複 ${candidate.occurrences} 次並通過回歸驗證固化之 0-Token Action${goalHint}`,
        autoCrystallized: true,
      });
    }
  }

  /**
   * 長尾退回自癒原地熱升級（Action Supersede）：
   * 拿新程式碼重跑舊 Action 的「全部歷史樣本 ＋ 本次新樣本」嚴格回歸驗證。
   * 唯有 100% 相容所有舊樣本且通過全部確定性規則驗證器，才允許原地取代舊 Action；
   * 若破壞任何一筆舊樣本則直接拒絕升級，確保絕不退化。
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
      throw new Error(`自動結晶回歸驗證失敗：${regression.failureReason}`);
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
  // SL-AESA v3：唯讀工具演化、可銷毀保留集、因果睡眠整理與模型代際演進
  // ============================================================================

  /** 註冊可銷毀差分隱私保留集世代並寫入持久化儲存 */
  registerHoldoutEpoch(epoch: BurnableHoldoutEpoch): void {
    this.holdoutPool.registerEpoch(epoch);
    this.store.saveHoldoutEpoch?.(epoch);
  }

  /** 將已銷毀保留集輪換至因果後繼新世代並持久化 */
  rotateHoldoutEpoch(previousEpochId: string, nextEpoch: BurnableHoldoutEpoch): void {
    this.holdoutPool.rotateEpoch(previousEpochId, nextEpoch);
    this.store.saveHoldoutEpoch?.(nextEpoch);
  }

  /** 記錄候選唯讀診斷工具觀察（支援語意等價歸併、零常數外洩隔離、tier2_attested_cli 與跨任務門檻晉升） */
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
        throw new Error('tier2_attested_cli 唯讀工具必須提供 externalBridge 規格');
      }
      if (input.externalBridge.capabilityMode !== 'read_only_inspector') {
        throw new ExternalBridgeError(
          'BRIDGE_CAPABILITY_MISMATCH',
          input.externalBridge.bridgeId,
          `唯讀工具僅允許綁定 capabilityMode 為 "read_only_inspector" 的橋接規格（目前為 "${input.externalBridge.capabilityMode}"）`,
        );
      }
    }
    const effectiveSourceCode =
      input.sourceCode ??
      (input.externalBridge
        ? `/* tier2_attested_cli:${input.externalBridge.bridgeId}@${input.externalBridge.version}:${input.externalBridge.expectedScriptSha256 ?? 'unpinned'} */`
        : '');
    if (!effectiveSourceCode) {
      throw new Error('registerReadOnlyToolObservation 需要提供 sourceCode 或 externalBridge');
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

  /** 註冊經 SHA-256 驗真之 Tier-2 外部唯讀 CLI 工具觀察（自動推導行為指紋與錨定摘要，完整納入 Holdout/Canary/e-Process/CUSUM 演化閉環） */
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

  /** 使用可銷毀差分隱私保留集驗收 qualifying 工具並決定是否晉升至 canary_active */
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

  /** 記錄唯讀工具之線上隨機分流結果（驅動 e-Process 轉正或 CUSUM 退化警報） */
  recordToolOnlineOutcome(
    toolId: string,
    input: { success: boolean; likelihoodRatio?: number },
  ): { tool: CanonicalReadOnlyTool; transitionedTo?: AssetLifecycleState } {
    const res = this.toolRegistry.recordOnlineOutcome(toolId, input);
    this.store.saveTool?.(res.tool);
    return res;
  }

  /** 於零能力 SSI 沙盒或經雜湊驗真之 Tier-2 外部唯讀 CLI 橋接器中執行已授權唯讀工具，回傳結果、存取見證與雙重安全格標籤 */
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
      throw new Error(`找不到唯讀工具：${options.toolIdOrName}`);
    }
    if (!options.allowNonActive && tool.state !== 'active' && tool.state !== 'canary_active') {
      throw new Error(
        `唯讀工具 "${tool.name}" (${tool.toolId}) 目前狀態為 ${tool.state}，不允許於線上呼叫`,
      );
    }
    for (const reqPerm of tool.securityLabel.confidentialityClearance.requiredPermissions) {
      assertPermission(options.actor, reqPerm);
    }

    const scopedState = await this.driver.readState(options.actor);

    if (tool.tier === 'tier2_attested_cli') {
      if (!tool.externalBridge) {
        throw new Error(`Tier-2 外部唯讀工具 "${tool.name}" 缺少 externalBridge 規格`);
      }
      if (tool.externalBridge.capabilityMode !== 'read_only_inspector') {
        throw new ExternalBridgeError(
          'BRIDGE_CAPABILITY_MISMATCH',
          tool.externalBridge.bridgeId,
          `唯讀工具不可派發非 read_only_inspector 之外部橋接規格`,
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
          bridgeRes.stderr ?? '外部唯讀工具執行失敗',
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

  /** runReadOnlyTool() 之語意別名（支援 tier1_isolate 與 tier2_attested_cli 統一派發） */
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

  /** 記錄任務執行軌跡（含成功與失敗對照）供離線因果睡眠整理器使用 */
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

  /** 列出該租戶已紀錄之執行軌跡（支援稽核與自訂查詢） */
  listExecutionTraces(tenantId?: string): ExecutionTraceRecord[] {
    return this.executionTraces
      .filter((t) => t.domain === this.driver.domain && (!tenantId || t.tenantId === tenantId))
      .map((t) => structuredClone(t));
  }

  /** 執行離線因果歸因睡眠整理，將去噪後之高因果貢獻元件打包為候選職業技能包並持久化 */
  consolidateSkills(options: {
    actor: ActorContext;
    defaultLabel?: DualSecurityLabel;
    minCooccurrence?: number;
    pairwiseInterference?: Record<string, string[]>;
    sensitiveLiterals?: string[];
    evaluatedModelEpoch?: string;
    /** 依規格雜湊過濾軌跡：'current' 僅取當前規格包、'all' 或省略不過濾、或指定特定 digest */
    rulePackDigest?: string | 'current' | 'all';
    /** 依模型世代過濾軌跡：'current' 僅取當前模型世代、'all' 或省略不過濾、或指定特定 epoch */
    modelEpoch?: string | 'current' | 'all';
    /** 僅納入此 ISO 時間戳之後（含）的軌跡 */
    sinceTimestamp?: string;
    /** 滑動時間窗上限（毫秒）：僅納入距 now 不超過此時間窗的軌跡 */
    maxTraceAgeMs?: number;
    /** 計算滑動時間窗的基準時間（預設為當前時間） */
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

  /** 使用可銷毀保留集驗收候選技能包並決定是否進入 canary_active */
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

  /** 記錄職業技能包之線上表現（驅動 e-Process 轉正或 CUSUM 漂移降級） */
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

  /** 模型代際升級掃描：同步更新當前模型世代並將舊世代工具與技能包轉入 probation 以供反事實消融決定保留或淘汰 */
  onModelEpochUpgraded(newModelEpoch: string): {
    probationToolIds: string[];
    probationSkillIds: string[];
  } {
    return handleModelEpochUpgrade(this.getEvolutionEngineContext(), newModelEpoch);
  }

  /** 列出該租戶之唯讀診斷工具（可依生命週期狀態過濾） */
  listTools(tenantId?: string, state?: AssetLifecycleState): CanonicalReadOnlyTool[] {
    return this.toolRegistry.listTools({
      domain: this.driver.domain,
      tenantId,
      state,
    });
  }

  /** 列出該租戶之職業技能包（可依生命週期狀態過濾） */
  listSkills(tenantId?: string, state?: AssetLifecycleState): ConsolidatedSkillPack[] {
    return this.skillRegistry.listSkills({
      domain: this.driver.domain,
      tenantId,
      state,
    });
  }

  /** 列出目前處於 probation（留校察看／待反事實消融重測）狀態之唯讀工具與職業技能包 */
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

  /** 針對 probation 狀態之唯讀工具執行重考結案並持久化（通過轉 active、零/負增益轉 superseded、違規轉 quarantined） */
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

  /** 針對 probation 狀態之職業技能包執行重考結案並持久化（通過轉 active、零/負增益轉 superseded、違規轉 quarantined；淘汰時預設自動歸檔綁定之 apprenticeship 經驗） */
  resolveSkillProbation(
    skillId: string,
    input: {
      actor: ActorContext;
      passedRuleCheck: boolean;
      passRateDeltaBps: number;
      newRuleDigest?: string;
      newModelEpoch?: string;
      /** 技能包被淘汰為 superseded 或 quarantined 時，是否自動歸檔綁定之 apprenticeship 經驗（預設 true，保留 manual_note） */
      archiveBoundLessonsOnRetire?: boolean;
    },
  ): ConsolidatedSkillPack {
    return resolveSkillProbationInEngine(this.getEvolutionEngineContext(), skillId, input);
  }

  /**
   * 輕量反事實消融重測器（Probation Ablation Helper）：
   * 依據成對對照樣本（withAsset vs withoutAsset）或可選工具沙盒探測，自動計算 passRateDeltaBps
   * 並結案持久化為 active / superseded / quarantined，徹底打通 probation 出口閉環。
   */
  async runProbationAblation(options: {
    actor: ActorContext;
    assetKind: 'tool' | 'skill';
    assetId: string;
    cases?: ProbationAblationCase[];
    evaluator?: () => Promise<ProbationAblationCase[]> | ProbationAblationCase[];
    /** 當 assetKind === 'tool' 時可選傳入探測參數，先於零能力沙盒重驗該工具是否仍可安全無誤執行 */
    toolProbeParams?: Record<string, unknown>;
    newModelEpoch?: string;
    /** 當 assetKind === 'skill' 且結案淘汰為 superseded/quarantined 時，是否自動歸檔綁定之 apprenticeship 經驗（預設 true） */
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

  /** 須在 atomic() 內呼叫：等待期間有人開始提交過，就不能用先前讀到的結果判斷 */
  private assertClaimUnchanged(latest: KernelTransaction<TState>, seen: KernelTransaction<TState>): void {
    if (latest.commitClaim?.holder !== seen.commitClaim?.holder) {
      throw new TransactionDecisionError('TX_CONCURRENT_UPDATE', `事務 ${latest.txId} 在處理期間曾開始提交，請重新讀取後再試`);
    }
  }

  /** 須在 atomic() 內呼叫：儲存中的事務自讀取後被別人改過就拒絕寫回 */
  private assertUnchanged(txId: string, loadedRevision: string): KernelTransaction<TState> | undefined {
    const stored = this.store.loadTransactionById?.<TState>(txId);
    if (!stored) return undefined;
    if (stored.status === 'rejected' || stored.status === 'committed') {
      throw new TransactionDecisionError(
        'TX_CONCURRENT_UPDATE',
        `事務 ${txId} 在資料庫中已處於終態 "${stored.status}"，拒絕重複提交或復活`,
      );
    }
    if (stored.commitClaim && stored.commitClaim.expiresAt > Date.now()) {
      throw new TransactionDecisionError('TX_COMMIT_IN_PROGRESS', `事務 ${txId} 正在提交中`);
    }
    if (txRevision(stored) !== loadedRevision) {
      throw new TransactionDecisionError(
        'TX_CONCURRENT_UPDATE',
        `事務 ${txId} 在處理期間已被其他呼叫或行程變更，請重新讀取後再試`,
      );
    }
    return stored;
  }

  /** 提交拋錯後能否確定沒生效：只有內建的本機驅動器不會有遲到的寫入 */
  private knownNotCommitted(targetVersion: number): boolean {
    const { commitState } = this.driver;
    // 記憶體驅動器只會在寫入前拋錯
    if (commitState === InMemoryStateDriver.prototype.commitState) return true;
    if (commitState !== SqliteStateDriver.prototype.commitState) return false;
    try {
      return this.driver.getCurrentVersion() < targetVersion;
    } catch {
      return false;
    }
  }

  /**
   * 佔用事務供非原子的驅動器提交；回傳解除函式（提交成功時紀錄已覆寫，解除為無作用）。
   * 變更可能已生效卻沒有記錄到時，留下已過期的標記，之後的駁回與重算才不會當作沒發生。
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
      // 直接提交的事務還沒存檔，沒有標記可解除
      return () => {};
    }
    const stop = keepRenewing(write, COMMIT_CLAIM_MS);
    return (mayBeApplied) => {
      stop();
      try {
        this.atomic(() => {
          const stored = this.store.loadTransactionById?.<TState>(txId);
          if (stored?.commitClaim?.holder === holder) {
            // 這次確定沒生效，不代表更早那次也沒有：先前留下的標記要還原
            const left = mayBeApplied ? holder : earlier;
            this.store.saveTransaction({ ...stored, commitClaim: left ? { holder: left, expiresAt: 0 } : undefined });
          }
        });
      } catch {
        // 解除失敗不可蓋掉提交本身的錯誤；佔用標記到期後自動失效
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
      throw new Error(`找不到事務紀錄：${txId}`);
    }
    this.transactions.set(txId, tx);
    return tx;
  }
}
