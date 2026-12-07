import type {
  ActorContext,
  ApprovalDecision,
  ValidationIssue,
  ValidationReport,
} from '../core/types.ts';
import type { AlangRulePack } from './alang-pack.ts';

/** 內嵌軟體的治理模式：direct_tx 即時提交；approval_gate 單關人工核准；alang_flow 由自訂 .al 狀態機驅動 */
export type KernelGovernanceMode = 'direct_tx' | 'approval_gate' | 'alang_flow';

/** 雙循環結晶模式：suggest 為產生候選等人工確認；auto 為回歸全過後自動固化為 0-Token Action */
export type CrystallizationMode = 'suggest' | 'auto';

/** 事務提交中繼資料 */
export interface StateCommitMeta {
  version: number;
  actor: ActorContext;
  summary: string;
  approvedBy?: string;
}

/**
 * 宿主軟體內嵌狀態驅動介面（StateDriver）。
 * 軟體不需要把資料搬出系統搭橋，只需實作這組最小介面，即可讓 Agent 在安全邊界內直接演化任意形態的 State。
 */
export interface StateDriver<TState = unknown> {
  readonly domain: string;
  getCurrentVersion(): number;
  readState(actor: ActorContext): Promise<TState>;
  cloneState(state: TState): TState;
  commitState(nextState: TState, meta: StateCommitMeta): Promise<void>;
  rollbackState(targetVersion: number, actor: ActorContext, reason: string): Promise<TState>;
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
  ): Promise<TState> {
    if (targetVersion < 0 || targetVersion >= this.currentVersion) {
      throw new Error(`無效的回滾目標版本：v${targetVersion}`);
    }
    const target = this.versions.get(targetVersion);
    if (target === undefined) {
      throw new Error(`找不到版本 v${targetVersion} 的歷史快照`);
    }
    this.currentVersion = targetVersion;
    return structuredClone(target);
  }

  getVersionState(version: number): TState | undefined {
    const state = this.versions.get(version);
    return state === undefined ? undefined : structuredClone(state);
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
  /** 結晶時依據的歷史觀察 ID，供日後 .al 規則升級時自動回歸健檢 */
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
  mode: 'agent_code' | 'crystallized_action';
  actionName?: string;
  goal: string;
  sourceCode: string;
  params: Record<string, unknown>;
  baseVersion: number;
  nextVersion: number;
  rebasedFromVersion?: number;
  rebaseCount?: number;
  status: 'staged' | 'committed' | 'rolled_back' | 'rejected' | 'failed';
  requiresApproval: boolean;
  approval?: ApprovalDecision;
  flowContext?: AlangFlowContextShape;
  validation: ValidationReport;
  beforeState: TState;
  afterState?: TState;
  diffPaths: string[];
  tokensUsed: number;
  createdAt: string;
  updatedAt: string;
  error?: string;
}

/** 提供給活在軟體裡的 Agent 的上下文視圖 */
export interface AgentKernelContext<TState = unknown> {
  domain: string;
  actor: ActorContext;
  state: TState;
  /** 開發者用 A-Lang 編寫的原始規則規格（直接暴露給 AI 讀，無須猜測） */
  rulesSource: Array<{ name: string; source: string }>;
  /** 目前軟體已沉澱出的 0-Token 原生 Action，可被新程式直接組合呼叫 */
  availableActions: Array<{ name: string; description: string; paramKeys: string[] }>;
  recentObservationsCount: number;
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
) => Promise<{ transformCode: string; tokensUsed?: number }>;

export type FulfillRoute = 'crystallized_action' | 'agent_emergent' | 'agent_fallback';

/** fulfill() 統一入口的執行結果 */
export interface FulfillResult<TState = unknown> {
  tx: KernelTransaction<TState>;
  route: FulfillRoute;
  attempts: number;
  totalTokensUsed: number;
  fallbackReason?: string;
  previousErrors: PlannerFailureFeedback[];
}

/** .al 規則升級後執行全面健檢的報告 */
export interface RevalidationReport {
  rulePackDigest: string;
  checkedCount: number;
  keptActions: string[];
  invalidatedActions: Array<{
    actionId: string;
    name: string;
    reason: string;
  }>;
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
}

export type OutboxStatus = 'pending' | 'delivered' | 'failed_retryable' | 'dead_letter';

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

/** 單次派發 Outbox 的結果報告 */
export interface EffectDispatchReport {
  processed: number;
  delivered: string[];
  retryable: string[];
  deadLettered: string[];
  skippedNoHandler: string[];
}
