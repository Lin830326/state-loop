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

/** Single construction site design change order */
export interface ChangeOrderItem {
  orderId: string;
  zone: string;
  title: string;
  amount: number;
  urgency: ChangeOrderUrgency;
  /** Raw note from external messaging / contractor forms (marked untrusted in CaMeL dual-domain model) */
  vendorMessage: string;
  photoRef?: string;
}

/** Site change-order project state governed by StateKernel (Draft / Verify / Commit / Rollback) */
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
  /** Target directory for Outbox site approval reports (JSON + Markdown) */
  outDir?: string;
  /** Active policy spec version (can specify 'v2' when recovering from cold restart) */
  policyVersion?: 'v1' | 'v2';
  crystallizationThreshold?: number;
  canaryTrafficRatio?: number;
  autoTelemetry?: boolean;
  currentModelEpoch?: string;
}

/** Standard pure transform for adding a change order (auto-crystallizes into a 0-Token Action after 3 runs) */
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

/** Read-only diagnostic tool: computes remaining change-order budget headroom, utilization %, and per-zone totals */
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

  // Deterministic structural guardrail: verify unique orderId and non-empty required fields
  const structuralValidator: StateValidator<SiteChangeOrderState> = ({ after }) => {
    const issues: ValidationIssue[] = [];
    const seenIds = new Set<string>();
    for (const order of after.orders) {
      if (!order.orderId || !order.orderId.trim()) {
        issues.push({
          code: 'E_EMPTY_ORDER_ID',
          message: 'Change order ID must not be empty',
          severity: 'error',
        });
      } else if (seenIds.has(order.orderId)) {
        issues.push({
          code: 'E_DUPLICATE_ORDER_ID',
          message: `Duplicate change order ID: ${order.orderId}`,
          severity: 'error',
          path: `orders.${order.orderId}`,
        });
      }
      seenIds.add(order.orderId);

      if (!order.zone || !order.zone.trim()) {
        issues.push({
          code: 'E_EMPTY_ZONE',
          message: `Change order ${order.orderId} is missing construction zone`,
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
    `# ${state.projectName} — Change Order Control Report (v${version})`,
    '',
    `- **Contract Contingency Budget**: ${state.contractBudget.toLocaleString('en-US')} TWD`,
    `- **Cumulative Approved Additions**: ${spent.toLocaleString('en-US')} TWD`,
    `- **Remaining Headroom**: ${remaining.toLocaleString('en-US')} TWD`,
    `- **Total Change Orders**: ${state.orders.length}`,
    '',
    '| Order ID | Zone | Title | Urgency | Amount (TWD) | Site Photo |',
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
 * Construction Site Change-Order & Claim Governance Copilot (SiteChangeOrderApp)
 *
 * Full State-Loop v0.5.0 pilot demonstrating:
 * - A-Lang Z3 specification gating and V1 -> V2 hot upgrades
 * - CaMeL dual-domain taint isolation (auto-masking external vendorMessage fields)
 * - Action-First 0-Token crystallization, veteran lessons, and Transactional Outbox compensation reports
 * - SL-AESA v3 closed loops: deterministic canary routing, fulfill() auto-telemetry, and probation counterfactual ablation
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
      projectName: options.projectName ?? 'Zhongzheng Rd. New Build — Tower A',
      contractBudget: options.contractBudget ?? 800_000,
      orders: options.initialOrders ?? [],
    };

    const { driver, store } = durableState<SiteChangeOrderState>({
      domain: 'site-change-order',
      initialState,
    }, options.dbPath);

    // Mark external contractor notes as untrusted so getAgentContext() enforces CaMeL taint isolation by default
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

    // Register Outbox side effects and rollback compensation: both Commit and Undo rebuild JSON + Markdown reports on disk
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

  /** Get the latest full project state */
  getState(): SiteChangeOrderState {
    return this.driver.getFullState();
  }

  /**
   * Built-in deterministic site Planner (zero external dependencies; replaceable with createOpenAICompatiblePlanner):
   * - Automatically parses urgent and single-order caps from kernelContext.rulesSource
   * - Automatically clamps over-cap amounts when prior attempts fail validation or veteranLessons warn about the cap
   */
  createAdaptivePlanner(options?: {
    usedToolIds?: string[];
    /** For testing: simulate a rookie agent submitting the raw over-cap amount on attempt 1 */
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

      // If the raw amount is compliant, emit identical canonical code so PatternObserver crystallizes it into a 0-Token Action
      if (rawAmount <= cap) {
        return {
          transformCode: ADD_CHANGE_ORDER_CODE,
          tokensUsed: 120,
          usedToolIds: options?.usedToolIds,
        };
      }

      // After hitting a rule or reading veteran lessons, clamp to the compliant cap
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

  /** Submit a site design change order (prefers crystallized 0-Token Action, falls back to Planner self-healing) and dispatch Outbox reports */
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
    /** Optional: bypass the 0-Token Action fast path to force Planner execution (useful for complex tasks evaluating skill packs) */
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
      goal: input.goal ?? `Add site change order ${input.order.orderId}`,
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

  /** Safely extract urgency level from untrusted contractor messages via CaMeL quarantined Q-LLM + deterministic enum gate */
  async extractUrgencySafely(input: {
    context: AgentKernelContext<SiteChangeOrderState>;
    refId: string;
    classifier: (rawVendorMessage: string) => Promise<unknown> | unknown;
  }): Promise<QuarantinedExtractionResult<ChangeOrderUrgency>> {
    if (!input.context.untrustedVault) {
      throw new Error('Current context does not include untrustedVault (no untrusted fields require declassification)');
    }
    return this.kernel.extractDeclassifiedField<ChangeOrderUrgency>({
      vault: input.context.untrustedVault,
      refId: input.refId,
      schema: { kind: 'enum', allowedValues: ['urgent', 'normal'] },
      verifiedBy: 'site-q-llm-urgency-classifier',
      qLlmExtractor: ({ rawValue }) => input.classifier(String(rawValue ?? '')),
    });
  }

  /** Register the read-only site budget headroom diagnostic tool and return its toolId */
  async registerBudgetDiagnosisTool(actor: ActorContext): Promise<string> {
    const probeCorpus = [
      { state: this.getState(), params: { zone: 'B1-Waterproofing' } },
      {
        state: { projectName: 'probe', contractBudget: 500_000, orders: [] },
        params: {},
      },
    ];
    const sig = await computeBehavioralSignature(DIAGNOSE_BUDGET_HEADROOM_CODE, probeCorpus);
    const obs = this.kernel.registerReadOnlyToolObservation({
      actor,
      name: 'diagnose_budget_headroom',
      description: 'Inspect remaining contract contingency budget and cumulative additions per site zone',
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

  /** Hot-upgrade to tightened V2 budget policy (Z3 4-state evolution proof; archives stale auto lessons and moves tools/skills to probation) */
  async upgradePolicyToV2(actor: ActorContext): Promise<EvolveRulePacksReport> {
    const nextPack = await AlangRulePack.compileFromFile(SITE_SPEC_V2_PATH);
    this.v2Pack = nextPack;
    return this.kernel.evolveRulePacks(
      [nextPack],
      createSiteValidators(nextPack),
      actor,
    );
  }

  /** Run counterfactual ablation re-testing on a probation tool or skill pack and resolve its lifecycle */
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

  /** One-click Undo to previous version and rebuild disk reports via Outbox compensation */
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
