import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AlangRulePack,
  StateKernel,
  computeBehavioralSignature,
} from '../../../src/index.ts';
import type {
  ActorContext,
  AgentKernelContext,
  EffectDispatchReport,
  EvolveRulePacksReport,
  FieldLabelMap,
  FulfillResult,
  KernelPlanner,
  ProbationAblationCase,
  ProbationAblationReport,
  QuarantinedExtractionResult,
  StateValidator,
  ValidationIssue,
} from '../../../src/index.ts';
import { durableState } from '../../shared/durable-state.ts';
import type { DurableStateDriver } from '../../shared/durable-state.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
export const SITE_SPEC_V1_PATH = resolve(CURRENT_DIR, 'specs/site_change_v1.alang');
export const SITE_SPEC_V2_PATH = resolve(CURRENT_DIR, 'specs/site_change_v2.alang');

export type ChangeOrderUrgency = 'normal' | 'urgent';

/** 單筆工地設計變更單 */
export interface ChangeOrderItem {
  orderId: string;
  zone: string;
  title: string;
  amount: number;
  urgency: ChangeOrderUrgency;
  /** 來自外部 Line / 工班表單的原始備註（在 CaMeL 雙域模型中標為 untrusted） */
  vendorMessage: string;
  photoRef?: string;
}

/** 工地變更單專案狀態（交由 StateKernel 進行 Draft / Verify / Commit / Rollback 治理） */
export interface SiteChangeOrderState {
  projectName: string;
  contractBudget: number;
  orders: ChangeOrderItem[];
}

export interface SiteChangeOrderAppOptions {
  projectName?: string;
  contractBudget?: number;
  initialOrders?: ChangeOrderItem[];
  tenantId?: string;
  dbPath?: string;
  /** Outbox 匯出工地簽核報表（JSON + Markdown）的目標目錄 */
  outDir?: string;
  /** 啟用規格版本（冷重啟恢復時可指定 'v2'） */
  policyVersion?: 'v1' | 'v2';
  crystallizationThreshold?: number;
  canaryTrafficRatio?: number;
  autoTelemetry?: boolean;
  currentModelEpoch?: string;
}

/** 標準化的新增變更單純轉換函式（重複 3 次後會自動結晶成 0-Token Action） */
export const ADD_CHANGE_ORDER_CODE = `(state, params) => ({
  ...state,
  orders: [
    ...state.orders,
    {
      orderId: String(params.orderId),
      zone: String(params.zone),
      title: String(params.title),
      amount: Number(params.amount),
      urgency: params.urgency === 'urgent' ? 'urgent' : 'normal',
      vendorMessage: String(params.vendorMessage ?? ''),
      ...(params.photoRef ? { photoRef: String(params.photoRef) } : {}),
    },
  ],
})`;

/** 唯讀診斷工具：即時計算剩餘變更預備金、已使用比率與各工區追加金額統計 */
export const DIAGNOSE_BUDGET_HEADROOM_CODE = `(state, params) => {
  const spent = state.orders.reduce((sum, item) => sum + Number(item.amount || 0), 0);
  const remaining = state.contractBudget - spent;
  const zoneSpent = params && params.zone
    ? state.orders
        .filter((item) => item.zone === params.zone)
        .reduce((sum, item) => sum + Number(item.amount || 0), 0)
    : spent;
  const utilizationPct = state.contractBudget > 0
    ? Math.round((spent / state.contractBudget) * 10000) / 100
    : 0;
  return {
    orderCount: state.orders.length,
    spent,
    remaining,
    zoneSpent,
    utilizationPct,
  };
}`;

export interface BudgetHeadroomDiagnosis {
  orderCount: number;
  spent: number;
  remaining: number;
  zoneSpent: number;
  utilizationPct: number;
}

function createSiteValidators(pack: AlangRulePack): StateValidator<SiteChangeOrderState>[] {
  const alangRuleValidator = pack.createListRuleValidator<
    SiteChangeOrderState,
    { item: ChangeOrderItem; cumulativeTotal: number; contractBudget: number }
  >(
    'change_order_rule',
    (ctx) => {
      const cumulativeTotal = ctx.after.orders.reduce((s, o) => s + o.amount, 0);
      return ctx.after.orders.map((item) => ({
        item,
        cumulativeTotal,
        contractBudget: ctx.after.contractBudget,
      }));
    },
    ({ item, cumulativeTotal, contractBudget }) => ({
      path: `orders.${item.orderId}`,
      input: {
        amount: item.amount,
        is_urgent: item.urgency === 'urgent',
        cumulative_total: cumulativeTotal,
        contract_budget: contractBudget,
      },
    }),
  );

  // 結構確定性護欄：檢查 orderId 唯一性與必要欄位非空
  const structuralValidator: StateValidator<SiteChangeOrderState> = ({ after }) => {
    const issues: ValidationIssue[] = [];
    const seenIds = new Set<string>();
    for (const order of after.orders) {
      if (!order.orderId || !order.orderId.trim()) {
        issues.push({
          code: 'E_EMPTY_ORDER_ID',
          message: '變更單編號不可為空',
          severity: 'error',
        });
      } else if (seenIds.has(order.orderId)) {
        issues.push({
          code: 'E_DUPLICATE_ORDER_ID',
          message: `變更單編號重複：${order.orderId}`,
          severity: 'error',
          path: `orders.${order.orderId}`,
        });
      }
      seenIds.add(order.orderId);

      if (!order.zone || !order.zone.trim()) {
        issues.push({
          code: 'E_EMPTY_ZONE',
          message: `變更單 ${order.orderId} 缺少施工區域`,
          severity: 'error',
          path: `orders.${order.orderId}.zone`,
        });
      }
    }
    return { ok: issues.length === 0, issues };
  };

  return [alangRuleValidator, structuralValidator];
}

function renderSiteReportMarkdown(state: SiteChangeOrderState, version: number): string {
  const spent = state.orders.reduce((sum, item) => sum + item.amount, 0);
  const remaining = state.contractBudget - spent;
  const lines = [
    `# ${state.projectName} — 設計變更單控管報表 (v${version})`,
    '',
    `- **合約變更預備金**：${state.contractBudget.toLocaleString('en-US')} 元`,
    `- **累計核定追加**：${spent.toLocaleString('en-US')} 元`,
    `- **剩餘可用額度**：${remaining.toLocaleString('en-US')} 元`,
    `- **變更單總筆數**：${state.orders.length} 筆`,
    '',
    '| 單號 | 區域 | 變更項目 | 緊急程度 | 金額 (TWD) | 現場照片 |',
    '| :--- | :--- | :--- | :--- | ---: | :--- |',
  ];
  for (const item of state.orders) {
    lines.push(
      `| ${item.orderId} | ${item.zone} | ${item.title} | ${item.urgency} | ${item.amount.toLocaleString('en-US')} | ${item.photoRef ?? '-'} |`,
    );
  }
  lines.push('');
  return lines.join('\n');
}

/**
 * 工地變更單與請款控管小助手（SiteChangeOrderApp）
 *
 * 完整實戰展示 State-Loop v0.5.0：
 * - A-Lang Ω Z3 規格把關與 V1 -> V2 熱升級
 * - CaMeL 雙域汙點隔離（自動遮罩工班外部訊息 vendorMessage）
 * - Action-First 0-Token 結晶、老員工踩坑記憶與 Transactional Outbox 補償報表
 * - SL-AESA v3 全閉環：Canary 確定性分流、fulfill() 自動遙測、Probation 反事實消融重考
 */
export class SiteChangeOrderApp {
  readonly driver: DurableStateDriver<SiteChangeOrderState>;
  readonly kernel: StateKernel<SiteChangeOrderState>;
  readonly outDir?: string;
  readonly tenantId: string;

  private activePack: AlangRulePack;
  private v2Pack?: AlangRulePack;

  private constructor(input: {
    driver: DurableStateDriver<SiteChangeOrderState>;
    kernel: StateKernel<SiteChangeOrderState>;
    activePack: AlangRulePack;
    outDir?: string;
    tenantId: string;
  }) {
    this.driver = input.driver;
    this.kernel = input.kernel;
    this.activePack = input.activePack;
    this.outDir = input.outDir;
    this.tenantId = input.tenantId;
  }

  static async create(options: SiteChangeOrderAppOptions = {}): Promise<SiteChangeOrderApp> {
    const tenantId = options.tenantId ?? 'tenant-site-alpha';
    const specPath = options.policyVersion === 'v2' ? SITE_SPEC_V2_PATH : SITE_SPEC_V1_PATH;
    const activePack = await AlangRulePack.compileFromFile(specPath);

    const initialState: SiteChangeOrderState = {
      projectName: options.projectName ?? '中正路新建工程 A 棟',
      contractBudget: options.contractBudget ?? 800_000,
      orders: options.initialOrders ?? [],
    };

    const { driver, store } = durableState<SiteChangeOrderState>({
      domain: 'site-change-order',
      initialState,
    }, options.dbPath);

    // 將外部工班備註標記為 untrusted，預設在 getAgentContext() 自動啟用 CaMeL 汙點隔離
    const fieldLabels: FieldLabelMap = {
      'orders[*].vendorMessage': {
        integrityLevel: 'untrusted',
        confidentialityClearance: {
          tenantId,
          requiredPermissions: ['snapshot:read'],
          rlsScopeTag: 'site:vendor_note',
        },
        provenanceDagRoot: 'root-site-vendor-note',
        ancestorSourceIds: [301],
      },
    };

    const kernel = new StateKernel<SiteChangeOrderState>({
      driver,
      store,
      governanceMode: 'direct_tx',
      rulePacks: [activePack],
      validators: createSiteValidators(activePack),
      crystallizationMode: 'auto',
      crystallizationThreshold: options.crystallizationThreshold ?? 3,
      fieldLabels,
      canaryTrafficRatio: options.canaryTrafficRatio ?? 0.25,
      autoTelemetry: options.autoTelemetry ?? true,
      actionMatchStrategy: 'param_keys_unique',
      currentModelEpoch: options.currentModelEpoch ?? 'model-v1',
      toolPromotionThreshold: { minDistinctSessions: 1, minDistinctTasks: 1 },
      effectExtractor: ({ tx }) => {
        if (!options.outDir) return [];
        return [
          {
            effectName: 'export_site_report',
            payload: { version: tx.nextVersion, goal: tx.goal },
            maxAttempts: 3,
          },
        ];
      },
    });

    // 註冊 Outbox 副作用與回滾補償：Commit 與 Undo 都會同步重建實體 JSON + Markdown 報表
    if (options.outDir) {
      const targetOutDir = options.outDir;
      const writeReports = async (): Promise<void> => {
        await mkdir(targetOutDir, { recursive: true });
        const latestState = driver.getFullState();
        const latestVersion = driver.getCurrentVersion();
        await writeFile(
          join(targetOutDir, 'change-orders-summary.json'),
          JSON.stringify({ version: latestVersion, ...latestState }, null, 2),
          'utf8',
        );
        await writeFile(
          join(targetOutDir, 'change-orders-report.md'),
          renderSiteReportMarkdown(latestState, latestVersion),
          'utf8',
        );
      };

      kernel.registerEffectHandler('export_site_report', {
        execute: async () => {
          await writeReports();
        },
        compensate: async () => {
          await writeReports();
        },
      });
    }

    return new SiteChangeOrderApp({
      driver,
      kernel,
      activePack,
      outDir: options.outDir,
      tenantId,
    });
  }

  /** 取得最新完整專案狀態 */
  getState(): SiteChangeOrderState {
    return this.driver.getFullState();
  }

  /**
   * 內建確定性智慧工地 Planner（零外部依賴，亦可替換為 createOpenAICompatiblePlanner 接真實 LLM）：
   * - 自動從 kernelContext.rulesSource 解析當前 A-Lang 規則的緊急單與單筆上限
   * - 若先前嘗試被規則擋下，或從 veteranLessons 讀到過往踩坑紀錄，會自動將超額金額修正至合規上限
   */
  createAdaptivePlanner(options?: {
    usedToolIds?: string[];
    /** 測試用：模擬菜鳥第一次沒看規矩直接硬填原金額 */
    naiveFirstAttempt?: boolean;
  }): KernelPlanner<SiteChangeOrderState> {
    return async (ctx) => {
      const ruleText = ctx.kernelContext.rulesSource.map((r) => r.source).join('\n');
      const urgentMatch = /implies is_urgent \(<= amount (\d+)\)/.exec(ruleText);
      const singleMatch = /\(require \(<= amount (\d+)\)/.exec(ruleText);
      const urgentCap = urgentMatch ? Number(urgentMatch[1]) : 120_000;
      const singleCap = singleMatch ? Number(singleMatch[1]) : 200_000;

      const rawAmount = Number(ctx.params.amount ?? 0);
      const isUrgent = ctx.params.urgency === 'urgent';
      const hasUrgentLesson =
        isUrgent &&
        ctx.kernelContext.veteranLessons.some((l) =>
          l.triggerCodes.some((c) => c.includes('E_URGENT_FASTTRACK_CAP')),
        );
      const hitRuleError = ctx.previousErrors.some((e) =>
        e.issues.some(
          (i) =>
            i.code?.includes('E_URGENT_FASTTRACK_CAP') ||
            i.code?.includes('E_SINGLE_ORDER_CAP'),
        ),
      );

      const shouldClamp =
        hitRuleError || hasUrgentLesson || !options?.naiveFirstAttempt;

      if (!shouldClamp) {
        return {
          transformCode: ADD_CHANGE_ORDER_CODE,
          tokensUsed: 180,
          usedToolIds: options?.usedToolIds,
        };
      }

      const cap = isUrgent ? urgentCap : singleCap;

      // 若原金額合規，直接輸出完全一致的標準化程式碼以利 PatternObserver 結晶成 0-Token Action
      if (rawAmount <= cap) {
        return {
          transformCode: ADD_CHANGE_ORDER_CODE,
          tokensUsed: 120,
          usedToolIds: options?.usedToolIds,
        };
      }

      // 撞牆或有老員工記憶時，自動調整至合法額度上限
      const clampedCode = `(state, params) => ({
        ...state,
        orders: [
          ...state.orders,
          {
            orderId: String(params.orderId),
            zone: String(params.zone),
            title: String(params.title),
            amount: Math.min(Number(params.amount), ${cap}),
            urgency: params.urgency === 'urgent' ? 'urgent' : 'normal',
            vendorMessage: String(params.vendorMessage ?? ''),
            ...(params.photoRef ? { photoRef: String(params.photoRef) } : {}),
          },
        ],
      })`;

      return {
        transformCode: clampedCode,
        tokensUsed: 150,
        usedToolIds: options?.usedToolIds,
      };
    };
  }

  /** 提交一張工地設計變更單（優先走已結晶 0-Token Action，失敗或未命中才走 Planner 自癒）並派發 Outbox 報表 */
  async submitChangeOrder(input: {
    actor: ActorContext;
    order: ChangeOrderItem;
    goal?: string;
    planner?: KernelPlanner<SiteChangeOrderState>;
    sessionId?: string;
    usedToolIds?: string[];
    canaryTrafficRatio?: number;
    recordTelemetry?: boolean;
    maxAttempts?: number;
    /** 選配：跳過 0-Token Action 快路徑，強制走 Planner 湧現路徑（適用於需載入技能包評估的複雜任務） */
    bypassFastPath?: boolean;
  }): Promise<{
    result: FulfillResult<SiteChangeOrderState>;
    outboxReport?: EffectDispatchReport;
  }> {
    const params: Record<string, unknown> = {
      orderId: input.order.orderId,
      zone: input.order.zone,
      title: input.order.title,
      amount: input.order.amount,
      urgency: input.order.urgency,
      vendorMessage: input.order.vendorMessage,
      ...(input.order.photoRef ? { photoRef: input.order.photoRef } : {}),
    };

    const result = await this.kernel.fulfill({
      actor: input.actor,
      goal: input.goal ?? `新增工地變更單 ${input.order.orderId}`,
      params,
      sessionId: input.sessionId,
      usedToolIds: input.usedToolIds,
      canaryTrafficRatio: input.canaryTrafficRatio,
      recordTelemetry: input.recordTelemetry,
      maxAttempts: input.maxAttempts ?? 3,
      actionMatchStrategy: input.bypassFastPath ? 'exact_name' : 'param_keys_unique',
      planner: input.planner ?? this.createAdaptivePlanner({ usedToolIds: input.usedToolIds }),
    });

    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir && result.tx.status === 'committed') {
      outboxReport = await this.kernel.dispatchPendingEffects(input.actor.tenantId);
    }
    return { result, outboxReport };
  }

  /** 透過 CaMeL 隔離 Q-LLM + 確定性枚舉閘口，安全從 untrusted 工班訊息萃取出緊急等級 */
  async extractUrgencySafely(input: {
    context: AgentKernelContext<SiteChangeOrderState>;
    refId: string;
    classifier: (rawVendorMessage: string) => Promise<unknown> | unknown;
  }): Promise<QuarantinedExtractionResult<ChangeOrderUrgency>> {
    if (!input.context.untrustedVault) {
      throw new Error('當前上下文未包含 untrustedVault（沒有需要去汙點的未信任欄位）');
    }
    return this.kernel.extractDeclassifiedField<ChangeOrderUrgency>({
      vault: input.context.untrustedVault,
      refId: input.refId,
      schema: { kind: 'enum', allowedValues: ['urgent', 'normal'] },
      verifiedBy: 'site-q-llm-urgency-classifier',
      qLlmExtractor: ({ rawValue }) => input.classifier(String(rawValue ?? '')),
    });
  }

  /** 註冊「工地預算餘額診斷工具」並回傳工具 ID（支援重複觀察歸併與 Holdout 驗收） */
  async registerBudgetDiagnosisTool(actor: ActorContext): Promise<string> {
    const probeCorpus = [
      { state: this.getState(), params: { zone: 'B1-防水' } },
      {
        state: { projectName: 'probe', contractBudget: 500_000, orders: [] },
        params: {},
      },
    ];
    const sig = await computeBehavioralSignature(DIAGNOSE_BUDGET_HEADROOM_CODE, probeCorpus);
    const obs = this.kernel.registerReadOnlyToolObservation({
      actor,
      name: 'diagnose_budget_headroom',
      description: '即時盤點合約剩餘變更預備金與各施工區域累計追加金額',
      sourceCode: DIAGNOSE_BUDGET_HEADROOM_CODE,
      behavioralSignatureHash: sig.behavioralSignatureHash,
      ioShapeSignature: sig.ioShapeSignature,
      taskGoalDigest: 'diagnose-site-budget',
      sessionId: 'sess-budget-tool-seed',
      originModelEpoch: this.kernel.currentModelEpoch,
      securityLabel: {
        integrityLevel: 'verified',
        confidentialityClearance: {
          tenantId: actor.tenantId,
          requiredPermissions: ['snapshot:read'],
          rlsScopeTag: 'site:budget',
        },
        provenanceDagRoot: 'root-diagnose-budget-headroom',
        ancestorSourceIds: [101],
      },
    });
    return obs.tool.toolId;
  }

  /** 熱升級至 V2 收緊預算規格（經 Z3 4 態演化證明，自動歸檔舊自動筆記並將舊工具／技能轉 probation） */
  async upgradePolicyToV2(actor: ActorContext): Promise<EvolveRulePacksReport> {
    const nextPack = await AlangRulePack.compileFromFile(SITE_SPEC_V2_PATH);
    this.v2Pack = nextPack;
    return this.kernel.evolveRulePacks(
      [nextPack],
      createSiteValidators(nextPack),
      actor,
    );
  }

  /** 對 probation 狀態的工具或技能包執行反事實消融重考並結案 */
  async retestProbationAsset(input: {
    actor: ActorContext;
    assetKind: 'tool' | 'skill';
    assetId: string;
    cases: ProbationAblationCase[];
    toolProbeParams?: Record<string, unknown>;
  }): Promise<ProbationAblationReport> {
    return this.kernel.runProbationAblation({
      actor: input.actor,
      assetKind: input.assetKind,
      assetId: input.assetId,
      cases: input.cases,
      toolProbeParams: input.toolProbeParams,
    });
  }

  /** 一鍵 Undo 回到上一版並透過 Outbox 自動補償重建實體報表 */
  async undoLastChange(actor: ActorContext, reason: string): Promise<{
    restoredVersion: number;
    outboxReport?: EffectDispatchReport;
  }> {
    await this.kernel.undo(actor, reason);
    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir) {
      outboxReport = await this.kernel.dispatchPendingEffects(actor.tenantId);
    }
    return { restoredVersion: this.driver.getCurrentVersion(), outboxReport };
  }

  async dispose(): Promise<void> {
    this.kernel.close();
    await this.activePack.dispose();
    if (this.v2Pack) {
      await this.v2Pack.dispose();
    }
  }
}
