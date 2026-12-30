import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import type { DualSecurityLabel } from '../src/kernel/aesa-types.ts';
import {
  BurnableHoldoutPool,
  ToolRegistry,
  computeAlphaCanonicalHash,
  computeBehavioralSignature,
} from '../src/kernel/assets.ts';
import { shutdownSSIRuntimePool } from '../src/kernel/ssi-runtime.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

const BASE_LABEL: DualSecurityLabel = {
  integrityLevel: 'verified',
  confidentialityClearance: {
    tenantId: 'tenant-alpha',
    requiredPermissions: ['orders:read'],
    rlsScopeTag: 'global_schema_only',
  },
  provenanceDagRoot: 'root-base',
  ancestorSourceIds: [1],
};

test('Alpha-equivalent AST canonicalization and behavioral probe equivalence classes: renamed vars and different loops converge to same tool', async () => {
  const codeA = `(state, params) => state.orders.filter((x) => x.status === params.s).length`;
  const codeB = `// Isomorphic with all variables renamed
    (st, prm) => st.orders.filter((item) => item.status === prm.s).length`;
  const codeLoop = `(state, params) => {
    let count = 0;
    for (let i = 0; i < state.orders.length; i += 1) {
      if (state.orders[i].status === params.s) count += 1;
    }
    return count;
  }`;

  // 1. Alpha-equivalence: codeA and codeB produce identical AST hashes after variable renaming
  assert.equal(computeAlphaCanonicalHash(codeA), computeAlphaCanonicalHash(codeB));
  assert.notEqual(computeAlphaCanonicalHash(codeA), computeAlphaCanonicalHash(codeLoop));

  // 2. Behavioral probe equivalence: syntactically distinct codeA and codeLoop produce identical behavioralSignatureHash on probes
  const probeCorpus = [
    {
      state: { orders: [{ status: 'pending' }, { status: 'paid' }, { status: 'pending' }] },
      params: { s: 'pending' },
    },
    {
      state: { orders: [] },
      params: { s: 'paid' },
    },
  ];
  const sigA = await computeBehavioralSignature(codeA, probeCorpus);
  const sigLoop = await computeBehavioralSignature(codeLoop, probeCorpus);
  assert.equal(sigA.behavioralSignatureHash, sigLoop.behavioralSignatureHash);
  assert.equal(sigA.ioShapeSignature, sigLoop.ioShapeSignature);

  // 3. ToolRegistry independent cross-task gate: 5 repeats in same session do not promote; 3 distinct sessions and tasks promote to qualifying
  const registry = new ToolRegistry({ minDistinctSessions: 3, minDistinctTasks: 3 });

  let lastToolId = '';
  for (let i = 0; i < 5; i += 1) {
    const res = registry.registerCandidateObservation({
      tenantId: 'tenant-alpha',
      domain: 'orders',
      name: 'count_by_status',
      description: 'Count orders by status',
      sovereigntyClass: 'class_a_formal',
      sourceCode: codeLoop,
      behavioralSignatureHash: sigLoop.behavioralSignatureHash,
      ioShapeSignature: sigLoop.ioShapeSignature,
      taskGoalDigest: 'goal-same',
      sessionId: 'session-same',
      securityLabel: BASE_LABEL,
      validatedRuleDigest: 'rule-v1',
      originModelEpoch: 'model-v1',
    });
    lastToolId = res.tool.toolId;
    assert.equal(res.tool.state, 'candidate');
    assert.equal(res.tool.distinctSessionIds.length, 1);
  }

  // 2nd independent session/task using different syntax codeA should merge into the same toolId and keep the simpler implementation
  const res2 = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'orders',
    name: 'count_by_status_v2',
    description: 'Count orders by status',
    sovereigntyClass: 'class_a_formal',
    sourceCode: codeA,
    behavioralSignatureHash: sigA.behavioralSignatureHash,
    ioShapeSignature: sigA.ioShapeSignature,
    taskGoalDigest: 'goal-2',
    sessionId: 'session-2',
    securityLabel: BASE_LABEL,
    validatedRuleDigest: 'rule-v1',
    originModelEpoch: 'model-v1',
  });
  assert.equal(res2.merged, true);
  assert.equal(res2.tool.toolId, lastToolId);
  assert.equal(res2.tool.sourceCode, codeA);
  assert.equal(res2.tool.state, 'candidate');

  // 3rd independent session/task triggers candidate -> qualifying
  const res3 = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'orders',
    name: 'count_by_status_v3',
    description: 'Count orders by status',
    sovereigntyClass: 'class_a_formal',
    sourceCode: codeB,
    behavioralSignatureHash: sigA.behavioralSignatureHash,
    ioShapeSignature: sigA.ioShapeSignature,
    taskGoalDigest: 'goal-3',
    sessionId: 'session-3',
    securityLabel: BASE_LABEL,
    validatedRuleDigest: 'rule-v1',
    originModelEpoch: 'model-v1',
  });
  assert.equal(res3.merged, true);
  assert.equal(res3.transitionedTo, 'qualifying');
  assert.equal(res3.tool.state, 'qualifying');
  assert.equal(registry.listTools({ domain: 'orders' }).length, 1);
});

test('Zero-memorization leak gate: candidate tool hardcoding tenant secret literal is immediately quarantined', () => {
  const registry = new ToolRegistry();
  const res = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'orders',
    name: 'leaky_tool',
    description: 'Hardcoded secret ID',
    sovereigntyClass: 'class_a_formal',
    sourceCode: `(state) => state.orders.filter((o) => o.owner === 'SECRET_TENANT_9981')`,
    behavioralSignatureHash: 'beh-leaky',
    ioShapeSignature: 'io-leaky',
    taskGoalDigest: 'goal-1',
    sessionId: 'session-1',
    securityLabel: BASE_LABEL,
    validatedRuleDigest: 'rule-v1',
    originModelEpoch: 'model-v1',
    sensitiveLiterals: ['SECRET_TENANT_9981'],
  });

  assert.equal(res.transitionedTo, 'quarantined');
  assert.equal(res.tool.state, 'quarantined');
});

test('Chaos Scenarios G & J2: Burnable Holdout locks and burns when zCDP budget is exhausted and enforces causal time separation on rotation', () => {
  const pool = new BurnableHoldoutPool();
  // sigma = 0.5 -> each query consumes rho = 1 / (2 * 0.25) = 2.0; total budget 4.0 allows only 2 queries
  pool.registerEpoch({
    epochId: 'holdout-e1',
    domain: 'orders',
    minSampleTimestamp: '2026-12-01T00:00:00.000Z',
    maxSampleTimestamp: '2026-12-10T00:00:00.000Z',
    rhoBudgetTotal: 4.0,
    rhoBudgetRemaining: 4.0,
    sampleCount: 500,
    status: 'active',
  });

  const v1 = pool.evaluateThresholdout({
    epochId: 'holdout-e1',
    trainScore: 0.92,
    holdoutScore: 0.91,
    threshold: 0.1,
    maxGap: 5.0,
    sigma: 0.5,
    noiseSeed: 1001,
  });
  assert.equal(v1.rhoConsumed, 2.0);
  assert.equal(v1.holdoutBurned, false);
  assert.equal(pool.getEpoch('holdout-e1')?.rhoBudgetRemaining, 2.0);

  const v2 = pool.evaluateThresholdout({
    epochId: 'holdout-e1',
    trainScore: 0.92,
    holdoutScore: 0.91,
    threshold: 0.1,
    maxGap: 5.0,
    sigma: 0.5,
    noiseSeed: 1002,
  });
  assert.equal(v2.holdoutBurned, true);
  assert.equal(pool.getEpoch('holdout-e1')?.status, 'burned');
  assert.equal(pool.getEpoch('holdout-e1')?.rhoBudgetRemaining, 0);

  // 3rd query must be hard-blocked
  assert.throws(
    () =>
      pool.evaluateThresholdout({
        epochId: 'holdout-e1',
        trainScore: 0.95,
        holdoutScore: 0.95,
        threshold: 0.5,
        maxGap: 0.1,
        sigma: 0.5,
      }),
    /HOLDOUT_EPOCH_BURNED/,
  );

  // Rotating with stale-timestamp samples must trigger HOLDOUT_CAUSAL_LEAK
  assert.throws(
    () =>
      pool.rotateEpoch('holdout-e1', {
        epochId: 'holdout-e2-bad',
        domain: 'orders',
        minSampleTimestamp: '2026-12-05T00:00:00.000Z',
        maxSampleTimestamp: '2026-12-12T00:00:00.000Z',
        rhoBudgetTotal: 4.0,
        rhoBudgetRemaining: 4.0,
        sampleCount: 500,
        status: 'active',
      }),
    /HOLDOUT_CAUSAL_LEAK/,
  );

  // Rotating with strictly post-burnedAt causal future traffic succeeds
  pool.rotateEpoch('holdout-e1', {
    epochId: 'holdout-e2',
    domain: 'orders',
    minSampleTimestamp: '2099-01-01T00:00:00.000Z',
    maxSampleTimestamp: '2099-01-10T00:00:00.000Z',
    rhoBudgetTotal: 4.0,
    rhoBudgetRemaining: 4.0,
    sampleCount: 600,
    status: 'active',
  });
  assert.equal(pool.getEpoch('holdout-e2')?.status, 'active');
});

test('Chaos Scenario J3: e-Process promotion, zero-reset CUSUM momentum-free alarm, and automatic retirement on model epoch upgrade', () => {
  const registry = new ToolRegistry({ minDistinctSessions: 1, minDistinctTasks: 1 });
  const { tool } = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'billing',
    name: 'check_invoice_gap',
    description: 'Billing variance diagnostics',
    sovereigntyClass: 'class_a_formal',
    sourceCode: `(state) => state.invoices.length`,
    behavioralSignatureHash: 'beh-inv',
    ioShapeSignature: 'io-inv',
    taskGoalDigest: 'g1',
    sessionId: 's1',
    securityLabel: BASE_LABEL,
    validatedRuleDigest: 'rule-v1',
    originModelEpoch: 'model-v1',
  });
  assert.equal(tool.state, 'qualifying');

  // Passes Thresholdout into canary_active
  registry.promoteToCanary(tool.toolId, {
    epochId: 'e1',
    passed: true,
    rhoConsumed: 0.5,
    holdoutBurned: false,
    reason: 'ok',
  });
  assert.equal(registry.getTool(tool.toolId)?.state, 'canary_active');

  // 1. e-Process wealth crossing 1000 automatically promotes to active
  let promoted = false;
  for (let i = 0; i < 15; i += 1) {
    const out = registry.recordOnlineOutcome(tool.toolId, { success: true, likelihoodRatio: 2.0 });
    if (out.transitionedTo === 'active') {
      promoted = true;
      break;
    }
  }
  assert.equal(promoted, true);
  assert.equal(registry.getTool(tool.toolId)?.state, 'active');

  // 2. After 500 consecutive successes, CUSUM statistic stays at 0 (no historical momentum)
  for (let i = 0; i < 500; i += 1) {
    registry.recordOnlineOutcome(tool.toolId, { success: true });
  }
  assert.equal(registry.getTool(tool.toolId)?.cusum.statistic, 0);
  assert.equal(registry.getTool(tool.toolId)?.state, 'active');

  // 3. Sudden regression begins failing consecutively: CUSUM must alarm and demote to probation within <= 15 failures
  let failuresUntilAlarm = 0;
  for (let i = 1; i <= 15; i += 1) {
    const out = registry.recordOnlineOutcome(tool.toolId, { success: false });
    failuresUntilAlarm = i;
    if (out.transitionedTo === 'probation') break;
  }
  assert.ok(failuresUntilAlarm <= 15, `expected CUSUM alarm within <= 15 failures, got ${failuresUntilAlarm}`);
  assert.equal(registry.getTool(tool.toolId)?.state, 'probation');

  // 4. Restore to active, then simulate new model epoch + counterfactual ablation showing no gain -> auto-retire to superseded
  registry.resolveProbation(tool.toolId, {
    passedRuleCheck: true,
    passRateDeltaBps: 350,
    newRuleDigest: 'rule-v1',
    newModelEpoch: 'model-v1',
  });
  assert.equal(registry.getTool(tool.toolId)?.state, 'active');

  const moved = registry.onModelEpochUpgraded('billing', 'model-v2');
  assert.deepEqual(moved, [tool.toolId]);
  assert.equal(registry.getTool(tool.toolId)?.state, 'probation');

  const pruned = registry.resolveProbation(tool.toolId, {
    passedRuleCheck: true,
    passRateDeltaBps: 0,
    newModelEpoch: 'model-v2',
  });
  assert.equal(pruned.state, 'superseded');
});
