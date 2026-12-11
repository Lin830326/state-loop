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

test('Alpha-等價 AST 規範化與行為探針等價類：不同變數名與不同迴圈語法收斂為同一工具', async () => {
  const codeA = `(state, params) => state.orders.filter((x) => x.status === params.s).length`;
  const codeB = `// 同構但變數全改名
    (st, prm) => st.orders.filter((item) => item.status === prm.s).length`;
  const codeLoop = `(state, params) => {
    let count = 0;
    for (let i = 0; i < state.orders.length; i += 1) {
      if (state.orders[i].status === params.s) count += 1;
    }
    return count;
  }`;

  // 1. Alpha-等價：codeA 與 codeB 變數改名後 AST 雜湊完全一致
  assert.equal(computeAlphaCanonicalHash(codeA), computeAlphaCanonicalHash(codeB));
  assert.notEqual(computeAlphaCanonicalHash(codeA), computeAlphaCanonicalHash(codeLoop));

  // 2. 行為探針等價類：語法完全不同的 codeA 與 codeLoop 在探針集上產出相同 behavioralSignatureHash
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

  // 3. ToolRegistry 跨任務獨立計數閘門：同一 Session 重複 5 次不晉升；跨 3 個不同 Session 與 Task 才轉 qualifying
  const registry = new ToolRegistry({ minDistinctSessions: 3, minDistinctTasks: 3 });

  let lastToolId = '';
  for (let i = 0; i < 5; i += 1) {
    const res = registry.registerCandidateObservation({
      tenantId: 'tenant-alpha',
      domain: 'orders',
      name: 'count_by_status',
      description: '依狀態統計訂單數',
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

  // 第 2 個獨立 Session / Task 用完全不同語法的 codeA，應歸併至同一個 toolId 並保留更精簡實作
  const res2 = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'orders',
    name: 'count_by_status_v2',
    description: '依狀態統計訂單數',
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

  // 第 3 個獨立 Session / Task 觸發 candidate -> qualifying
  const res3 = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'orders',
    name: 'count_by_status_v3',
    description: '依狀態統計訂單數',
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

test('零常數記憶外洩閘門：候選工具寫死租戶機密常數直接隔離至 quarantined', () => {
  const registry = new ToolRegistry();
  const res = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'orders',
    name: 'leaky_tool',
    description: '硬編碼機密 ID',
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

test('混沌劇本 G & J2：Burnable Holdout zCDP 預算耗盡即鎖死銷毀，且強制因果時間分離輪換', () => {
  const pool = new BurnableHoldoutPool();
  // sigma = 0.5 -> 每次查詢消耗 rho = 1 / (2 * 0.25) = 2.0；總預算 4.0 只允許查詢 2 次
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

  // 第 3 次查詢必須被硬阻斷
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

  // 嘗試用舊時間戳樣本輪換必須觸發 HOLDOUT_CAUSAL_LEAK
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

  // 使用嚴格晚於 burnedAt 的未來因果後繼流量輪換成功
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

test('混沌劇本 J3：e-Process 晉升、歸零式 CUSUM 無動量突變警報與模型代際補丁自動淘汰', () => {
  const registry = new ToolRegistry({ minDistinctSessions: 1, minDistinctTasks: 1 });
  const { tool } = registry.registerCandidateObservation({
    tenantId: 'tenant-alpha',
    domain: 'billing',
    name: 'check_invoice_gap',
    description: '帳單差額診斷',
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

  // 通過 Thresholdout 進入 canary_active
  registry.promoteToCanary(tool.toolId, {
    epochId: 'e1',
    passed: true,
    rhoConsumed: 0.5,
    holdoutBurned: false,
    reason: 'ok',
  });
  assert.equal(registry.getTool(tool.toolId)?.state, 'canary_active');

  // 1. e-Process 累積財富值跨越 1000 自動轉正為 active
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

  // 2. 連續 500 次成功後，CUSUM 統計量維持 0（絕不累積歷史動量）
  for (let i = 0; i < 500; i += 1) {
    registry.recordOnlineOutcome(tool.toolId, { success: true });
  }
  assert.equal(registry.getTool(tool.toolId)?.cusum.statistic, 0);
  assert.equal(registry.getTool(tool.toolId)?.state, 'active');

  // 3. 業務突變開始連續失敗：CUSUM 應在 <= 15 筆失敗內立即警報並打回 probation
  let failuresUntilAlarm = 0;
  for (let i = 1; i <= 15; i += 1) {
    const out = registry.recordOnlineOutcome(tool.toolId, { success: false });
    failuresUntilAlarm = i;
    if (out.transitionedTo === 'probation') break;
  }
  assert.ok(failuresUntilAlarm <= 15, `預期 <= 15 筆內觸發 CUSUM，實際 ${failuresUntilAlarm}`);
  assert.equal(registry.getTool(tool.toolId)?.state, 'probation');

  // 4. 先復原回 active，再模擬新模型世代上線 + 反事實消融顯示無增益 -> 自動淘汰為 superseded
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
