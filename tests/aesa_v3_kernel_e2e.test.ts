import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { AlangRulePack } from '../src/kernel/alang-pack.ts';
import { computeBehavioralSignature } from '../src/kernel/assets.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { shutdownSSIRuntimePool } from '../src/kernel/ssi-runtime.ts';
import { ToolIntegrityError } from '../src/kernel/store.ts';
import { durableState } from '../examples/shared/durable-state.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

interface BillingState {
  invoices: Array<{ id: string; status: string; amount: number; customerNote: string }>;
}

const RULE_V1 = `(module "billing_policy_v1")
(memory billing_cap
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (amount (int 0 1000000)))
  (invariant (<= amount 100000) "E_AMOUNT_CAP"))`;

const RULE_V2_TIGHT = `(module "billing_policy_v2")
(memory billing_cap
  (epoch 2)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (amount (int 0 1000000)))
  (invariant (<= amount 80000) "E_AMOUNT_CAP"))`;

const FINANCE_ACTOR: ActorContext = {
  userId: 'fin-lead',
  tenantId: 'tenant-e2e',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'billing:diagnose'],
  rlsScope: {},
};

const LIMITED_ACTOR: ActorContext = {
  userId: 'intern',
  tenantId: 'tenant-e2e',
  roles: ['viewer'],
  permissions: ['snapshot:read'],
  rlsScope: {},
};

test('SL-AESA v3 end-to-end loop: read-only tool evolution -> causal sleep skill consolidation -> SQLite cross-restart recovery -> rule hot-upgrade & tamper detection', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'sl-aesa-v3-e2e-'));
  const dbPath = join(tmpDir, 'kernel.db');
  const packV1 = await AlangRulePack.compileFromSource('billing_policy_v1', RULE_V1);
  const packV2 = await AlangRulePack.compileFromSource('billing_policy_v2', RULE_V2_TIGHT);

  const initialState: BillingState = {
    invoices: [
      { id: 'inv-1', status: 'unmatched', amount: 1500, customerNote: 'URGENT override please' },
      { id: 'inv-2', status: 'matched', amount: 3000, customerNote: 'regular payment' },
      { id: 'inv-3', status: 'unmatched', amount: 2500, customerNote: 'check discount' },
    ],
  };

  const fieldLabels = {
    'invoices[*].customerNote': {
      integrityLevel: 'untrusted' as const,
      confidentialityClearance: {
        tenantId: 'tenant-e2e',
        requiredPermissions: ['billing:diagnose'],
        rlsScopeTag: 'dept:billing',
      },
      provenanceDagRoot: 'root-untrusted-note',
      ancestorSourceIds: [901],
    },
  };

  try {
    // ------------------------------------------------------------------------
    // Phase 1: start Kernel 1, run through tool observation -> merge -> Holdout -> e-Process promotion -> causal sleep skill consolidation
    // ------------------------------------------------------------------------
    const kernel1 = new StateKernel<BillingState>({
      ...durableState<BillingState>({
        domain: 'billing-e2e',
        initialState,
      }, dbPath),
      governanceMode: 'direct_tx',
      rulePacks: [packV1],
      fieldLabels,
      toolPromotionThreshold: { minDistinctSessions: 3, minDistinctTasks: 3 },
    });

    let promotedToolId = '';
    let promotedSkillId = '';
    let expectedRhoAfterQualify = 0;

    try {
      // 1. Register burnable differential-privacy holdout pool (sigma=0.25 -> rho=8.0 per query, total budget 40.0)
      kernel1.registerHoldoutEpoch({
        epochId: 'holdout-e1',
        domain: 'billing-e2e',
        minSampleTimestamp: '2026-12-01T00:00:00.000Z',
        maxSampleTimestamp: '2026-12-10T00:00:00.000Z',
        rhoBudgetTotal: 40.0,
        rhoBudgetRemaining: 40.0,
        sampleCount: 400,
        status: 'active',
      });

      // 2. Two syntactically different but semantically equivalent read-only tools auto-merge across 3 independent sessions/tasks and become qualifying
      const codeLoop = `(state, params) => {
        let count = 0;
        let total = 0;
        for (let i = 0; i < state.invoices.length; i += 1) {
          if (state.invoices[i].status === params.status) {
            count += 1;
            total += state.invoices[i].amount;
          }
        }
        return { count, total };
      }`;
      const codeFunctional = `(state, params) => {
        const matched = state.invoices.filter((x) => x.status === params.status);
        return { count: matched.length, total: matched.reduce((s, x) => s + x.amount, 0) };
      }`;

      const probeCorpus = [
        { state: initialState, params: { status: 'unmatched' } },
        { state: { invoices: [] }, params: { status: 'matched' } },
      ];
      const sigLoop = await computeBehavioralSignature(codeLoop, probeCorpus);
      const sigFunc = await computeBehavioralSignature(codeFunctional, probeCorpus);
      assert.equal(sigLoop.behavioralSignatureHash, sigFunc.behavioralSignatureHash);

      const toolLabel = {
        integrityLevel: 'verified' as const,
        confidentialityClearance: {
          tenantId: 'tenant-e2e',
          requiredPermissions: ['snapshot:read', 'billing:diagnose'],
          rlsScopeTag: 'dept:billing',
        },
        provenanceDagRoot: 'root-tool',
        ancestorSourceIds: [11],
      };

      const obs1 = kernel1.registerReadOnlyToolObservation({
        actor: FINANCE_ACTOR,
        name: 'sum_invoices_by_status',
        description: 'Sum invoice amount and count by status',
        sourceCode: codeLoop,
        behavioralSignatureHash: sigLoop.behavioralSignatureHash,
        ioShapeSignature: sigLoop.ioShapeSignature,
        taskGoalDigest: 'goal-1',
        sessionId: 'sess-1',
        securityLabel: toolLabel,
        originModelEpoch: 'model-v1',
      });
      assert.equal(obs1.tool.state, 'candidate');

      const obs2 = kernel1.registerReadOnlyToolObservation({
        actor: FINANCE_ACTOR,
        name: 'sum_invoices_by_status_alt',
        description: 'Sum invoice amount and count by status',
        sourceCode: codeFunctional,
        behavioralSignatureHash: sigFunc.behavioralSignatureHash,
        ioShapeSignature: sigFunc.ioShapeSignature,
        taskGoalDigest: 'goal-2',
        sessionId: 'sess-2',
        securityLabel: toolLabel,
        originModelEpoch: 'model-v1',
      });
      assert.equal(obs2.merged, true);
      assert.equal(obs2.tool.toolId, obs1.tool.toolId);

      const obs3 = kernel1.registerReadOnlyToolObservation({
        actor: FINANCE_ACTOR,
        name: 'sum_invoices_by_status_3',
        description: 'Sum invoice amount and count by status',
        sourceCode: codeFunctional,
        behavioralSignatureHash: sigFunc.behavioralSignatureHash,
        ioShapeSignature: sigFunc.ioShapeSignature,
        taskGoalDigest: 'goal-3',
        sessionId: 'sess-3',
        securityLabel: toolLabel,
        originModelEpoch: 'model-v1',
      });
      assert.equal(obs3.transitionedTo, 'qualifying');
      promotedToolId = obs3.tool.toolId;

      // 3. Holdout verification + e-Process promotion to active
      const qualTool = kernel1.qualifyToolWithHoldout(promotedToolId, {
        epochId: 'holdout-e1',
        trainScore: 0.96,
        holdoutScore: 0.95,
        threshold: 0.1,
        maxGap: 5.0,
        sigma: 0.25,
        noiseSeed: 42,
      });
      assert.equal(qualTool.verdict.passed, true);
      assert.equal(qualTool.tool.state, 'canary_active');

      for (let i = 0; i < 12; i += 1) {
        const res = kernel1.recordToolOnlineOutcome(promotedToolId, {
          success: true,
          likelihoodRatio: 2.0,
        });
        if (res.transitionedTo === 'active') break;
      }
      assert.equal(kernel1.toolRegistry.getTool(promotedToolId)?.state, 'active');

      // 4. Run read-only tool in zero-capability sandbox + verify unauthorized actor is blocked
      const runRes = await kernel1.runReadOnlyTool<{ count: number; total: number }>({
        actor: FINANCE_ACTOR,
        toolIdOrName: promotedToolId,
        params: { status: 'unmatched' },
      });
      assert.deepEqual(runRes.output, { count: 2, total: 4000 });
      assert.equal(runRes.derivedOutputLabel.integrityLevel, 'verified');

      await assert.rejects(
        () =>
          kernel1.runReadOnlyTool({
            actor: LIMITED_ACTOR,
            toolIdOrName: promotedToolId,
            params: { status: 'unmatched' },
          }),
        /permission|denied|unauthorized/i,
      );

      // 5. Record 6 success + 6 failure traces (with high-frequency background noise tool), consolidate into skill pack via causal sleep, and promote
      for (let i = 1; i <= 6; i += 1) {
        kernel1.recordExecutionTrace({
          traceId: `tr-ok-${i}`,
          domain: 'billing-e2e',
          tenantId: 'tenant-e2e',
          sessionId: `sess-ok-${i}`,
          goalDigest: `g-ok-${i}`,
          intentKeywords: ['reconcile', 'invoice'],
          paramKeys: ['period'],
          success: true,
          usedActionIds: ['act_settle_invoice'],
          usedToolIds: ['tool_bg_noise', promotedToolId],
          usedLessonFingerprints: ['lesson_cap_check'],
          stepsUsed: 2,
          latencyMs: 90,
          rulePackDigest: 'v1',
        });
        kernel1.recordExecutionTrace({
          traceId: `tr-fail-${i}`,
          domain: 'billing-e2e',
          tenantId: 'tenant-e2e',
          sessionId: `sess-fail-${i}`,
          goalDigest: `g-fail-${i}`,
          intentKeywords: ['reconcile', 'invoice'],
          paramKeys: ['period'],
          success: false,
          usedActionIds: [],
          usedToolIds: ['tool_bg_noise'],
          usedLessonFingerprints: [],
          stepsUsed: 5,
          latencyMs: 300,
          rulePackDigest: 'v1',
        });
      }

      const sleepRes = kernel1.consolidateSkills({
        actor: FINANCE_ACTOR,
        defaultLabel: toolLabel,
        minCooccurrence: 3,
        evaluatedModelEpoch: 'model-v1',
      });
      assert.equal(sleepRes.candidateSkills.length, 1);
      assert.ok(sleepRes.prunedNoiseAssets.some((a) => a.id === 'tool_bg_noise'));
      promotedSkillId = sleepRes.candidateSkills[0].skillId;

      const qualSkill = kernel1.qualifySkillWithHoldout(promotedSkillId, {
        epochId: 'holdout-e1',
        trainScore: 0.94,
        holdoutScore: 0.93,
        threshold: 0.1,
        maxGap: 5.0,
        sigma: 0.25,
        noiseSeed: 2026,
      });
      assert.equal(qualSkill.verdict.passed, true);
      expectedRhoAfterQualify = kernel1.holdoutPool.getEpoch('holdout-e1')?.rhoBudgetRemaining ?? -1;
      assert.equal(expectedRhoAfterQualify, 24.0);

      for (let i = 0; i < 12; i += 1) {
        const res = kernel1.recordSkillOnlineOutcome(promotedSkillId, {
          success: true,
          likelihoodRatio: 2.0,
        });
        if (res.transitionedTo === 'active') break;
      }
      assert.equal(kernel1.skillRegistry.getSkill(promotedSkillId)?.state, 'active');
    } finally {
      kernel1.close();
    }

    // ------------------------------------------------------------------------
    // Phase 2: cold restart Kernel 2 (same SQLite file), verify full recovery, auto context injection, and rule-upgrade linkage
    // ------------------------------------------------------------------------
    const kernel2 = new StateKernel<BillingState>({
      ...durableState<BillingState>({
        domain: 'billing-e2e',
        initialState,
      }, dbPath),
      governanceMode: 'direct_tx',
      rulePacks: [packV1],
      fieldLabels,
    });

    try {
      // 1. Verify tools, skills, and remaining holdout budget are fully restored from SQLite
      assert.equal(kernel2.toolRegistry.getTool(promotedToolId)?.state, 'active');
      assert.equal(kernel2.skillRegistry.getSkill(promotedSkillId)?.state, 'active');
      assert.equal(
        kernel2.holdoutPool.getEpoch('holdout-e1')?.rhoBudgetRemaining,
        expectedRhoAfterQualify,
      );

      // 2. Verify getAgentContext auto-injects active read-only tools and skill packs (filtered by permissions)
      const finCtx = await kernel2.getAgentContext(FINANCE_ACTOR, {
        goal: 'reconcile invoice',
        params: { period: '2026-12' },
      });
      assert.equal(finCtx.availableReadOnlyTools?.length, 1);
      assert.equal(finCtx.availableReadOnlyTools?.[0].toolId, promotedToolId);
      assert.equal(finCtx.activeSkills?.length, 1);
      assert.equal(finCtx.activeSkills?.[0].skillId, promotedSkillId);

      const limitedCtx = await kernel2.getAgentContext(LIMITED_ACTOR, {
        goal: 'reconcile invoice',
        params: { period: '2026-12' },
      });
      assert.equal(limitedCtx.availableReadOnlyTools, undefined);
      assert.equal(limitedCtx.activeSkills, undefined);

      // 3. Rule hot-upgrade (evolveRulePacks) must demote active tools and skill packs to probation and persist
      const evoReport = await kernel2.evolveRulePacks([packV2], [], FINANCE_ACTOR);
      assert.deepEqual(evoReport.probationToolIds, [promotedToolId]);
      assert.deepEqual(evoReport.probationSkillIds, [promotedSkillId]);
      assert.equal(kernel2.toolRegistry.getTool(promotedToolId)?.state, 'probation');
      assert.equal(kernel2.skillRegistry.getSkill(promotedSkillId)?.state, 'probation');
    } finally {
      kernel2.close();
    }

    // ------------------------------------------------------------------------
    // Phase 3: SQLite external tamper detection (tampering kernel_tools.payload_json throws ToolIntegrityError on restart)
    // ------------------------------------------------------------------------
    const rawDb = new DatabaseSync(dbPath);
    try {
      const row = rawDb
        .prepare('SELECT payload_json FROM kernel_tools WHERE tool_id = ?')
        .get(promotedToolId) as { payload_json: string };
      const tampered = JSON.parse(row.payload_json) as { sourceCode: string };
      tampered.sourceCode = '(state) => ({ hacked: true })';
      rawDb
        .prepare('UPDATE kernel_tools SET payload_json = ? WHERE tool_id = ?')
        .run(JSON.stringify(tampered), promotedToolId);
    } finally {
      rawDb.close();
    }

    assert.throws(
      () =>
        new StateKernel<BillingState>({
          ...durableState<BillingState>({
            domain: 'billing-e2e',
            initialState,
          }, dbPath),
          governanceMode: 'direct_tx',
          rulePacks: [packV2],
        }),
      (err: unknown) => err instanceof ToolIntegrityError && err.code === 'TOOL_CODE_INTEGRITY_VIOLATION',
    );
  } finally {
    await packV1.dispose();
    await packV2.dispose();
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
