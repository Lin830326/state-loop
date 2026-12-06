import { createHash } from 'node:crypto';
import { assertPermission, hasPermission } from '../core/adapter.ts';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type { AlangRulePack } from './alang-pack.ts';
import {
  ActionRegistry,
  PatternObserver,
  computeStateDiffPaths,
  normalizeTransformCode,
  verifyRegressionSuite,
} from './observer.ts';
import { executeIsolatedTransform } from './runtime.ts';
import { InMemoryKernelStore, SqliteKernelStore } from './store.ts';
import type { KernelStore } from './store.ts';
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
  ExecutionObservation,
  FulfillResult,
  KernelGovernanceMode,
  KernelPlanner,
  KernelTransaction,
  OutboxEffectRecord,
  OutboxStatus,
  PlannerFailureFeedback,
  RevalidationReport,
  RuntimeLimits,
  StateDriver,
  StateValidator,
} from './types.ts';

/** 併發事務衝突：草稿所基於的基底版本已過期，必須先執行 Rebase */
export class StaleTransactionError extends Error {
  readonly code = 'TX_STALE_BASE_VERSION';
  readonly txId: string;
  readonly expectedBaseVersion: number;
  readonly actualVersion: number;

  constructor(txId: string, expectedBaseVersion: number, actualVersion: number) {
    super(
      `事務 ${txId} 基底版本過期（預期 v${expectedBaseVersion}，目前主狀態為 v${actualVersion}），請先執行 rebaseTransaction()`,
    );
    this.name = 'StaleTransactionError';
    this.txId = txId;
    this.expectedBaseVersion = expectedBaseVersion;
    this.actualVersion = actualVersion;
  }
}

/** A-Lang 自訂多關卡狀態機拒絕推進時拋出的錯誤 */
export class FlowTransitionError extends Error {
  readonly code = 'ALANG_FLOW_TRANSITION_DENIED';
  readonly flowError: string;
  readonly ruleErrors: string[];

  constructor(flowError: string, ruleErrors: string[] = []) {
    const suffix = ruleErrors.length > 0 ? ` (${ruleErrors.join(', ')})` : '';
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
  /** governanceMode === 'alang_flow' 時必傳，定義自訂 .al 流程與權限映射 */
  flowPolicy?: AlangFlowPolicy<TState>;
  /** 萃取正式 Commit 後應寫入 Transactional Outbox 的外部副作用 */
  effectExtractor?: EffectExtractor<TState>;
}

export interface EvolveStateOptions {
  actor: ActorContext;
  goal: string;
  /** 純轉換函式表達式 (state, params, actions) => nextState */
  transformCode: string;
  params?: Record<string, unknown>;
  tokensUsed?: number;
}

export interface InvokeActionOptions {
  name: string;
  actor: ActorContext;
  params?: Record<string, unknown>;
  goal?: string;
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
}

function computeRulePacksDigest(rulePacks: AlangRulePack[]): string {
  const hash = createHash('sha256');
  for (const pack of rulePacks) {
    hash.update(pack.name).update('\0').update(pack.source).update('\0');
  }
  return hash.digest('hex');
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
  readonly runtimeLimits?: RuntimeLimits;
  readonly store: KernelStore;
  readonly flowPolicy?: AlangFlowPolicy<TState>;
  readonly effectExtractor?: EffectExtractor<TState>;

  private rulePacksData: AlangRulePack[];
  private validatorsData: StateValidator<TState>[];
  private readonly transactions = new Map<string, KernelTransaction<TState>>();
  private readonly effectHandlers = new Map<string, EffectHandler>();
  private txSeq = 0;
  private effectSeq = 0;

  constructor(options: StateKernelOptions<TState>) {
    if (options.governanceMode === 'alang_flow' && !options.flowPolicy) {
      throw new Error('governanceMode 為 "alang_flow" 時必須提供 flowPolicy');
    }
    this.driver = options.driver;
    this.governanceMode = options.governanceMode;
    this.flowPolicy = options.flowPolicy;
    this.effectExtractor = options.effectExtractor;
    this.rulePacksData = options.rulePacks ? [...options.rulePacks] : [];
    this.validatorsData = options.validators ? [...options.validators] : [];
    this.observer = new PatternObserver({
      threshold: options.crystallizationThreshold ?? 3,
      mode: options.crystallizationMode ?? 'suggest',
    });
    this.actionRegistry = new ActionRegistry();
    this.runtimeLimits = options.runtimeLimits;
    this.store =
      options.store ??
      (options.dbPath ? new SqliteKernelStore(options.dbPath) : new InMemoryKernelStore());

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
  }

  /** 取得活在軟體裡的 Agent 上下文（授權 State + .al 規格原文 + 可組合 Action） */
  async getAgentContext(actor: ActorContext): Promise<AgentKernelContext<TState>> {
    assertPermission(actor, 'snapshot:read');
    const state = await this.driver.readState(actor);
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
    const recentObservationsCount = this.observer.listObservations(
      this.driver.domain,
      actor.tenantId,
    ).length;

    return {
      domain: this.driver.domain,
      actor,
      state,
      rulesSource,
      availableActions,
      recentObservationsCount,
    };
  }

  getTransaction(txId: string): KernelTransaction<TState> | undefined {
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

  /** 註冊外部副作用的執行與回滾補償處理器（由宿主執行，Sandbox 內程式碼永遠不可直接觸及外界） */
  registerEffectHandler(effectName: string, handler: EffectHandler): void {
    this.effectHandlers.set(effectName, handler);
  }

  listOutboxEffects(tenantId: string, status?: OutboxStatus): OutboxEffectRecord[] {
    return this.store.loadOutboxEffects(this.driver.domain, { tenantId, status });
  }

  /**
   * 統一任務入口（Action-First ＋ 自癒閉環）：
   *   1. 優先比對並嘗試已結晶的 0-Token Action（優化路徑）
   *   2. 未命中、或 Action 在邊界情境違規時，自動退回 Planner 進入「讀取 .al → 寫 f() → 撞牆回饋修正」自癒迴圈
   */
  async fulfill(options: FulfillOptions<TState>): Promise<FulfillResult<TState>> {
    const params = options.params ?? {};
    const maxAttempts = Math.max(1, options.maxAttempts ?? 3);
    const activeActions = this.listActions(options.actor.tenantId, false);

    let matchedAction: CrystallizedAction | undefined;
    if (options.preferredAction) {
      matchedAction = activeActions.find((a) => a.name === options.preferredAction);
    } else if (options.actionMatcher) {
      matchedAction = options.actionMatcher({
        goal: options.goal,
        params,
        actions: activeActions,
      });
    } else {
      matchedAction = activeActions.find((a) => a.name === options.goal.trim());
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
        });
        if (tx.status === 'committed' || tx.status === 'staged') {
          return {
            tx,
            route: 'crystallized_action',
            attempts: 1,
            totalTokensUsed: 0,
            previousErrors: [],
          };
        }
        lastFailedActionTx = tx;
        fallbackReason = tx.error ?? `Action "${matchedAction.name}" 未通過確定性驗證`;
      } catch (err) {
        fallbackReason = err instanceof Error ? err.message : String(err);
      }
    }

    if (!options.planner) {
      if (lastFailedActionTx) {
        return {
          tx: lastFailedActionTx,
          route: 'crystallized_action',
          attempts: 1,
          totalTokensUsed: 0,
          fallbackReason,
          previousErrors: [],
        };
      }
      throw new Error('NO_PLANNER_AVAILABLE: 未命中已結晶 Action，且未提供 planner');
    }

    const previousErrors: PlannerFailureFeedback[] = [];
    let totalTokensUsed = 0;
    let lastTx: KernelTransaction<TState> | undefined;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const kernelContext = await this.getAgentContext(options.actor);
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

      try {
        const tx = await this.evolveState({
          actor: options.actor,
          goal: options.goal,
          transformCode: plan.transformCode,
          params,
          tokensUsed: tokensThisAttempt,
        });
        lastTx = tx;

        if (tx.status === 'committed' || tx.status === 'staged') {
          return {
            tx,
            route: fallbackReason ? 'agent_fallback' : 'agent_emergent',
            attempts: attempt,
            totalTokensUsed,
            fallbackReason,
            previousErrors,
          };
        }

        previousErrors.push({
          attempt,
          transformCode: plan.transformCode,
          error: tx.error ?? '確定性驗證未通過',
          issues: tx.validation.issues,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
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

    if (lastTx) {
      return {
        tx: lastTx,
        route: fallbackReason ? 'agent_fallback' : 'agent_emergent',
        attempts: maxAttempts,
        totalTokensUsed,
        fallbackReason,
        previousErrors,
      };
    }

    throw new Error(
      `自癒閉環在 ${maxAttempts} 次嘗試後仍失敗：${previousErrors.at(-1)?.error ?? '未知錯誤'}`,
    );
  }

  /**
   * 讓 Agent 在軟體安全邊界內直接寫程式演化狀態（湧現能力主路徑）。
   */
  async evolveState(options: EvolveStateOptions): Promise<KernelTransaction<TState>> {
    return this.executeStateMutation({
      actor: options.actor,
      goal: options.goal,
      mode: 'agent_code',
      sourceCode: options.transformCode,
      params: options.params ?? {},
      tokensUsed: options.tokensUsed ?? 0,
    });
  }

  /**
   * 以 0-Token 直接呼叫已結晶固化成型的原生 Action，同樣受完整 4+1 安全邊界保護。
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

    const tx = await this.executeStateMutation({
      actor: options.actor,
      goal: options.goal ?? `執行已結晶 Action：${action.name}`,
      mode: 'crystallized_action',
      actionName: action.name,
      sourceCode: action.sourceCode,
      params: options.params ?? {},
      tokensUsed: 0,
    });

    if (tx.status === 'committed' || tx.status === 'staged') {
      const updated = this.actionRegistry.recordUsage(
        this.driver.domain,
        options.actor.tenantId,
        action.name,
      );
      if (updated) {
        this.store.saveAction(updated);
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

    const tx = this.requireTx(txId, actor.tenantId);
    if (tx.status !== 'staged') {
      throw new Error(`只有處於 staged 的事務可以 Rebase（目前為 ${tx.status}）`);
    }

    const prevBase = tx.baseVersion;
    const currentVersion = this.driver.getCurrentVersion();
    const beforeState = await this.driver.readState(actor);
    const draftInputState = this.driver.cloneState(beforeState);
    const availableActions = this.actionRegistry.getSourceMap(
      this.driver.domain,
      actor.tenantId,
    );

    tx.rebasedFromVersion = prevBase;
    tx.rebaseCount = (tx.rebaseCount ?? 0) + 1;
    tx.baseVersion = currentVersion;
    tx.nextVersion = currentVersion + 1;
    tx.beforeState = beforeState;
    tx.approval = undefined;

    if (this.governanceMode === 'alang_flow' && this.flowPolicy) {
      tx.flowContext = this.flowPolicy.pack.createFlow<AlangFlowContextShape>(
        this.flowPolicy.flowName,
      );
    }

    const isolated = await executeIsolatedTransform<TState>({
      sourceCode: tx.sourceCode,
      state: draftInputState,
      params: tx.params,
      availableActions,
      limits: this.runtimeLimits,
    });

    const afterState = isolated.nextState;
    tx.afterState = afterState;
    tx.diffPaths = computeStateDiffPaths(beforeState, afterState);

    const validation = await this.validateStateWithValidators(
      beforeState,
      afterState,
      tx.params,
      actor,
      this.governanceMode !== 'direct_tx',
    );
    tx.validation = validation;
    tx.requiresApproval = Boolean(validation.requiresHumanApproval);

    if (!validation.ok) {
      tx.status = 'failed';
      tx.error = validation.issues.map((i) => `${i.code}: ${i.message}`).join('; ');
    } else {
      tx.status = 'staged';
      tx.error = undefined;
    }

    tx.updatedAt = new Date().toISOString();
    this.persistTx(tx);
    return tx;
  }

  /**
   * 推進自訂 A-Lang 多關卡流程（僅於 governanceMode === 'alang_flow' 使用）：
   *   - 依 actionPermissions 檢查 RBAC
   *   - 由 alang 轉譯出的 stepFlow 強制驗證閘門與迴圈上限
   *   - 唯有觸發 commitEffect 時，才核對樂觀版本鎖並正式寫入主狀態與 Outbox
   */
  async advanceTransaction(
    txId: string,
    action: string,
    actor: ActorContext,
    extraRuleInputs?: Record<string, unknown>,
  ): Promise<KernelTransaction<TState>> {
    if (this.governanceMode !== 'alang_flow' || !this.flowPolicy) {
      throw new Error('只有 governanceMode 為 "alang_flow" 時才能呼叫 advanceTransaction()');
    }

    const tx = this.requireTx(txId, actor.tenantId);
    if (tx.status !== 'staged' || !tx.flowContext) {
      throw new Error(`事務 ${txId} 目前狀態為 ${tx.status}，無法推進流程`);
    }

    const requiredPerm = this.flowPolicy.actionPermissions?.[action];
    if (requiredPerm) {
      assertPermission(actor, requiredPerm);
    } else if (!hasPermission(actor, 'state:approve') && !hasPermission(actor, 'state:commit')) {
      assertPermission(actor, 'state:approve');
    }

    const currentVersion = this.driver.getCurrentVersion();
    const extracted = this.flowPolicy.ruleInputsExtractor?.({
      tx,
      action,
      actor,
      currentVersion,
    });
    const ruleInputs = { ...(extracted ?? {}), ...(extraRuleInputs ?? {}) };

    const step = this.flowPolicy.pack.stepFlow<AlangFlowContextShape>(
      this.flowPolicy.flowName,
      tx.flowContext,
      action,
      Object.keys(ruleInputs).length > 0 ? ruleInputs : undefined,
    );

    if (!step.ok) {
      throw new FlowTransitionError(step.error, step.ruleErrors ?? []);
    }

    const isCommitStep = step.effects.includes(this.flowPolicy.commitEffect);
    if (isCommitStep) {
      assertPermission(actor, 'state:commit');
      if (tx.baseVersion !== currentVersion) {
        throw new StaleTransactionError(tx.txId, tx.baseVersion, currentVersion);
      }
      tx.flowContext = step.ctx;
      tx.approval = {
        approvedBy: actor.userId,
        approvedAt: new Date().toISOString(),
        note: `alang_flow:${action}`,
      };
      return this.commitVerifiedTransaction(tx, actor, step.effects);
    }

    tx.flowContext = step.ctx;
    const rejectedStates = this.flowPolicy.rejectedStates ?? ['rejected'];
    if (rejectedStates.includes(step.ctx.state)) {
      tx.status = 'rejected';
      tx.error = `流程進入駁回終態：${step.ctx.state}`;
    }
    tx.updatedAt = new Date().toISOString();
    this.persistTx(tx);
    return tx;
  }

  /** 動態熱更新軟體掛載的 .al 規則與校驗器（更新後建議接著呼叫 revalidateActions） */
  updateRules(
    rulePacks: AlangRulePack[],
    validators: StateValidator<TState>[],
  ): void {
    this.rulePacksData = [...rulePacks];
    this.validatorsData = [...validators];
  }

  /**
   * 規則改版全面健檢：
   * 當開發者更新了 `.al` 規格後，對所有現役 Action 以其歷史樣本重跑新 `.al` 規則；
   * 仍合規者保留並更新規格雜湊，不合規者自動標記 `invalidated` 並解除模式鎖定。
   */
  async revalidateActions(actor: ActorContext): Promise<RevalidationReport> {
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

    return {
      rulePackDigest,
      checkedCount: activeActions.length,
      keptActions,
      invalidatedActions,
    };
  }

  /** 人工核准待審事務（approval_gate 模式） */
  async approveTransaction(
    txId: string,
    approver: ActorContext,
    note?: string,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(approver, 'state:approve');
    const tx = this.requireTx(txId, approver.tenantId);
    if (tx.status !== 'staged') {
      throw new Error(`事務 ${txId} 目前狀態為 ${tx.status}，無法核准`);
    }
    tx.approval = {
      approvedBy: approver.userId,
      approvedAt: new Date().toISOString(),
      note,
    };
    tx.updatedAt = new Date().toISOString();
    this.persistTx(tx);
    return tx;
  }

  /** 駁回待審事務 */
  async rejectTransaction(
    txId: string,
    actor: ActorContext,
    reason: string,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'state:approve');
    const tx = this.requireTx(txId, actor.tenantId);
    if (tx.status !== 'staged') {
      throw new Error(`事務 ${txId} 目前狀態為 ${tx.status}，無法駁回`);
    }
    tx.status = 'rejected';
    tx.error = `事務已被駁回：${reason}`;
    tx.updatedAt = new Date().toISOString();
    this.persistTx(tx);
    return tx;
  }

  /** 正式提交已通過驗證與核准閘門的事務（含樂觀版本鎖檢查） */
  async commitTransaction(
    txId: string,
    actor: ActorContext,
  ): Promise<KernelTransaction<TState>> {
    assertPermission(actor, 'state:commit');
    if (this.governanceMode === 'alang_flow') {
      throw new Error('alang_flow 模式請使用 advanceTransaction() 依 .al 流程推進至 Commit');
    }

    const tx = this.requireTx(txId, actor.tenantId);
    if (tx.status !== 'staged' || tx.afterState === undefined) {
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
   */
  async dispatchPendingEffects(tenantId?: string): Promise<EffectDispatchReport> {
    const all = this.store.loadOutboxEffects(this.driver.domain, { tenantId });
    const actionable = all.filter(
      (e) => e.status === 'pending' || e.status === 'failed_retryable',
    );

    const report: EffectDispatchReport = {
      processed: 0,
      delivered: [],
      retryable: [],
      deadLettered: [],
      skippedNoHandler: [],
    };

    for (const effect of actionable) {
      const handler = this.effectHandlers.get(effect.effectName);
      if (!handler || (effect.isCompensation && !handler.compensate)) {
        report.skippedNoHandler.push(effect.effectId);
        continue;
      }

      report.processed += 1;
      effect.attempts += 1;
      effect.updatedAt = new Date().toISOString();

      try {
        if (effect.isCompensation) {
          await handler.compensate!(structuredClone(effect));
        } else {
          await handler.execute(structuredClone(effect));
        }
        effect.status = 'delivered';
        effect.lastError = undefined;
        this.store.saveOutboxEffect(effect);
        report.delivered.push(effect.effectId);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        effect.lastError = msg;
        effect.status =
          effect.attempts >= effect.maxAttempts ? 'dead_letter' : 'failed_retryable';
        this.store.saveOutboxEffect(effect);
        if (effect.status === 'dead_letter') {
          report.deadLettered.push(effect.effectId);
        } else {
          report.retryable.push(effect.effectId);
        }
      }
    }

    return report;
  }

  /** 一鍵 Undo 至前一版本 */
  async undo(actor: ActorContext, reason = '一鍵 Undo'): Promise<TState> {
    const current = this.driver.getCurrentVersion();
    if (current <= 0) {
      throw new Error('已經是初始版本 v0，沒有可撤銷的變更');
    }
    return this.rollbackTo(current - 1, actor, reason);
  }

  /**
   * 回滾至指定歷史版本：
   *   - 裁剪版本鏈與標記 rolled_back 事務
   *   - 對曾已成功派發且有註冊 compensate 的副作用，自動於 Outbox 排入補償事件
   */
  async rollbackTo(
    targetVersion: number,
    actor: ActorContext,
    reason = '版本回滾',
  ): Promise<TState> {
    assertPermission(actor, 'state:rollback');
    const restored = await this.driver.rollbackState(targetVersion, actor, reason);
    this.store.pruneVersionsAfter(this.driver.domain, targetVersion);

    for (const tx of this.transactions.values()) {
      if (tx.tenantId === actor.tenantId && tx.status === 'committed' && tx.nextVersion > targetVersion) {
        tx.status = 'rolled_back';
        tx.updatedAt = new Date().toISOString();
        this.store.saveTransaction(tx);
      }
    }

    const delivered = this.store.loadOutboxEffects(this.driver.domain, {
      tenantId: actor.tenantId,
      status: 'delivered',
    });
    for (const eff of delivered) {
      if (eff.isCompensation || eff.version <= targetVersion) continue;
      const handler = this.effectHandlers.get(eff.effectName);
      if (!handler?.compensate) continue;

      this.effectSeq += 1;
      const now = new Date().toISOString();
      const compensation: OutboxEffectRecord = {
        effectId: `eff-${Date.now()}-${this.effectSeq}`,
        idempotencyKey: `compensate:${eff.idempotencyKey}:v${targetVersion}`,
        txId: eff.txId,
        domain: eff.domain,
        tenantId: eff.tenantId,
        version: eff.version,
        effectName: eff.effectName,
        isCompensation: true,
        payload: {
          ...structuredClone(eff.payload),
          rollbackToVersion: targetVersion,
          rollbackReason: reason,
          rolledBackBy: actor.userId,
        },
        status: 'pending',
        attempts: 0,
        maxAttempts: eff.maxAttempts,
        createdAt: now,
        updatedAt: now,
      };
      this.store.saveOutboxEffect(compensation);
    }

    return restored;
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

  private async executeStateMutation(input: {
    actor: ActorContext;
    goal: string;
    mode: 'agent_code' | 'crystallized_action';
    actionName?: string;
    sourceCode: string;
    params: Record<string, unknown>;
    tokensUsed: number;
  }): Promise<KernelTransaction<TState>> {
    assertPermission(input.actor, 'snapshot:read');
    if (
      !hasPermission(input.actor, 'state:commit') &&
      !hasPermission(input.actor, 'state:propose')
    ) {
      assertPermission(input.actor, 'state:commit');
    }

    this.txSeq += 1;
    const txId = `tx-${Date.now()}-${this.txSeq}`;
    const now = new Date().toISOString();
    const baseVersion = this.driver.getCurrentVersion();
    const beforeState = await this.driver.readState(input.actor);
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
      nextVersion: baseVersion + 1,
      status: 'failed',
      requiresApproval: this.governanceMode !== 'direct_tx',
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
        return await this.commitVerifiedTransaction(tx, input.actor, []);
      }

      if (this.governanceMode === 'alang_flow' && this.flowPolicy) {
        tx.flowContext = this.flowPolicy.pack.createFlow<AlangFlowContextShape>(
          this.flowPolicy.flowName,
        );
      }

      tx.status = 'staged';
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
      return tx;
    } catch (err) {
      tx.status = 'failed';
      tx.error = err instanceof Error ? err.message : String(err);
      tx.updatedAt = new Date().toISOString();
      this.persistTx(tx);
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
    let validatorRequiresApproval = false;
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
      if (!report.ok) {
        allIssues.push(...report.issues);
      }
    }
    return {
      ok: allIssues.length === 0,
      issues: allIssues,
      requiresHumanApproval: initialRequiresApproval || validatorRequiresApproval,
    };
  }

  private async commitVerifiedTransaction(
    tx: KernelTransaction<TState>,
    actor: ActorContext,
    flowEffects: string[],
  ): Promise<KernelTransaction<TState>> {
    if (tx.afterState === undefined) {
      throw new Error(`事務 ${tx.txId} 缺少 afterState，無法提交`);
    }

    const currentVersion = this.driver.getCurrentVersion();
    if (tx.baseVersion !== currentVersion) {
      throw new StaleTransactionError(tx.txId, tx.baseVersion, currentVersion);
    }

    const targetVersion = currentVersion + 1;
    await this.driver.commitState(tx.afterState, {
      version: targetVersion,
      actor,
      summary: tx.goal,
      approvedBy: tx.approval?.approvedBy,
    });

    const committedFull = this.driver.getVersionState(targetVersion);
    if (committedFull !== undefined) {
      this.store.saveVersion(this.driver.domain, targetVersion, committedFull);
    }

    tx.baseVersion = currentVersion;
    tx.nextVersion = targetVersion;
    tx.status = 'committed';
    tx.updatedAt = new Date().toISOString();
    this.persistTx(tx);

    this.enqueueCommitEffects(tx, actor, flowEffects);

    if (tx.mode === 'agent_code') {
      await this.observeAndMaybeCrystallize(tx, actor, tx.params);
    }
    return tx;
  }

  private enqueueCommitEffects(
    tx: KernelTransaction<TState>,
    actor: ActorContext,
    flowEffects: string[],
  ): void {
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

    for (const item of items.values()) {
      this.effectSeq += 1;
      const now = new Date().toISOString();
      const record: OutboxEffectRecord = {
        effectId: `eff-${Date.now()}-${this.effectSeq}`,
        idempotencyKey: `${tx.txId}:${item.effectName}`,
        txId: tx.txId,
        domain: tx.domain,
        tenantId: tx.tenantId,
        version: tx.nextVersion,
        effectName: item.effectName,
        isCompensation: false,
        payload: structuredClone(item.payload),
        status: 'pending',
        attempts: 0,
        maxAttempts: item.maxAttempts,
        createdAt: now,
        updatedAt: now,
      };
      this.store.saveOutboxEffect(record);
    }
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
      await this.crystallizeCandidate(candidate, actor, {
        name: candidate.suggestedName,
        description: `自動觀察重複 ${candidate.occurrences} 次並通過回歸驗證固化之 0-Token Action`,
        autoCrystallized: true,
      });
    }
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

  private persistTx(tx: KernelTransaction<TState>): void {
    this.transactions.set(tx.txId, tx);
    this.store.saveTransaction(tx);
  }

  private requireTx(txId: string, tenantId: string): KernelTransaction<TState> {
    const tx = this.transactions.get(txId);
    if (!tx || tx.tenantId !== tenantId) {
      throw new Error(`找不到事務紀錄：${txId}`);
    }
    return tx;
  }
}
