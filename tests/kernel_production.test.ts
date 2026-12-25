import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AlangRulePack,
  FlowTransitionError,
  PermissionDeniedError,
  StaleTransactionError,
  StateKernel,
} from '../src/index.ts';
import type { ActorContext, AlangFlowPolicy } from '../src/index.ts';
import {
  DEFAULT_LEDGER_STATE,
  buildLedgerValidators,
  createLedgerApprovalKernel,
} from '../examples/embedded-apps/ledger-approval.ts';
import type { LedgerProjectState } from '../examples/embedded-apps/ledger-approval.ts';
import { create_run_lifecycle, step_run_lifecycle } from '../generated/run_lifecycle.ts';
import { durableState } from '../examples/shared/durable-state.ts';
import { removeTempDir } from './helpers/tmp.ts';

const MULTISTAGE_FLOW_SPEC = resolve(
  fileURLToPath(new URL('../examples/embedded-apps/specs/multistage_approval.alang', import.meta.url)),
);
const LEDGER_RULES_SPEC = resolve(
  fileURLToPath(new URL('../examples/embedded-apps/specs/ledger_rules.alang', import.meta.url)),
);

/** 斷言轉移成功並取出新 context */
function okCtx<T>(step: { ok: true; ctx: T } | { ok: false; error: string }): T {
  if (!step.ok) assert.fail(step.error);
  return step.ctx;
}

const EDITOR: ActorContext = {
  userId: 'eng-1',
  tenantId: 'tenant-alpha',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:propose', 'state:commit', 'flow:submit'],
  rlsScope: {},
};

const SITE_LEAD: ActorContext = {
  userId: 'site-lead',
  principalKind: 'human',
  tenantId: 'tenant-alpha',
  roles: ['site'],
  permissions: ['snapshot:read', 'flow:site'],
  rlsScope: {},
};

const PM_LEAD: ActorContext = {
  userId: 'pm-lead',
  principalKind: 'human',
  tenantId: 'tenant-alpha',
  roles: ['pm'],
  permissions: ['snapshot:read', 'flow:pm'],
  rlsScope: {},
};

const FINANCE_LEAD: ActorContext = {
  userId: 'fin-lead',
  principalKind: 'verifier',
  tenantId: 'tenant-alpha',
  roles: ['finance'],
  permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback', 'flow:finance'],
  rlsScope: {},
};

const ADD_CLAIM_CODE = `(state, params) => {
  const amt = Number(params.claimedAmount);
  const retention = Math.floor(amt * state.retentionPct / 100);
  return {
    ...state,
    claims: [
      ...state.claims,
      {
        itemId: String(params.itemId),
        description: String(params.description || '追加估驗'),
        claimedAmount: amt,
        approvedAmount: amt,
        retentionAmount: retention,
        netPayable: amt - retention,
      },
    ],
  };
}`;

test('模組 1：多人併發樂觀鎖擋下 Lost Update + rebaseTransaction 重算清空核准 + Rebase 違規止步', async () => {
  const app = await createLedgerApprovalKernel(DEFAULT_LEDGER_STATE, {
    crystallizationThreshold: 10,
  });

  try {
    // 1. A 與 B 同時基於 v0 起草兩筆互不相關的估驗項目
    const tx1 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '新增水電工程估驗',
      transformCode: ADD_CLAIM_CODE,
      params: { itemId: 'EST-MEP', claimedAmount: 400000 },
    });
    const tx2 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '新增景觀工程估驗',
      transformCode: ADD_CLAIM_CODE,
      params: { itemId: 'EST-LAND', claimedAmount: 300000 },
    });
    const tx3OverLimit = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '新增大型帷幕估驗（v0 下合規，但 v1 後會超合約上限）',
      transformCode: ADD_CLAIM_CODE,
      params: { itemId: 'EST-FACADE', claimedAmount: 2400000 },
    });

    assert.equal(tx1.baseVersion, 0);
    assert.equal(tx2.baseVersion, 0);
    assert.equal(tx3OverLimit.baseVersion, 0);

    // 2. 先核准並 Commit tx2 -> 主狀態前進至 v1（claims: 3 筆）
    await app.kernel.approveTransaction(tx2.txId, FINANCE_LEAD, '先核准景觀');
    const c2 = await app.kernel.commitTransaction(tx2.txId, FINANCE_LEAD);
    assert.equal(c2.nextVersion, 1);

    // 3. 嘗試直接 Commit 基於 v0 的 tx1（即使已核准）-> 必拋 StaleTransactionError
    await app.kernel.approveTransaction(tx1.txId, FINANCE_LEAD, '舊基底核准');
    await assert.rejects(
      app.kernel.commitTransaction(tx1.txId, FINANCE_LEAD),
      (err: unknown) =>
        err instanceof StaleTransactionError &&
        err.code === 'TX_STALE_BASE_VERSION' &&
        err.expectedBaseVersion === 0 &&
        err.actualVersion === 1,
    );
    assert.equal(app.driver.getCurrentVersion(), 1);

    // 4. 對 tx1 執行一鍵 Rebase：應更新至 baseVersion=1、重算為 4 筆、且強制清空舊核准
    const rebased1 = await app.kernel.rebaseTransaction(tx1.txId, EDITOR);
    assert.equal(rebased1.status, 'staged');
    assert.equal(rebased1.baseVersion, 1);
    assert.equal(rebased1.rebasedFromVersion, 0);
    assert.equal(rebased1.rebaseCount, 1);
    assert.equal(rebased1.approval, undefined);
    assert.equal(rebased1.afterState?.claims.length, 4);

    // 未重新核准不可 Commit
    await assert.rejects(
      app.kernel.commitTransaction(tx1.txId, FINANCE_LEAD),
      /人工核准/,
    );

    // 重新核准並 Commit 成 v2 -> 同時保留 EST-LAND 與 EST-MEP
    await app.kernel.approveTransaction(tx1.txId, FINANCE_LEAD, 'Rebase 後重新核准');
    const c1 = await app.kernel.commitTransaction(tx1.txId, FINANCE_LEAD);
    assert.equal(c1.nextVersion, 2);
    const finalClaims = app.driver.getFullState().claims.map((c) => c.itemId);
    assert.deepEqual(finalClaims, ['EST-01', 'EST-02', 'EST-LAND', 'EST-MEP']);

    // 5. 對 tx3OverLimit（240 萬）執行 Rebase：在 v2 (已請 320 萬 / 上限 500 萬) 下超額，必轉 failed 不汙染主狀態
    const rebased3 = await app.kernel.rebaseTransaction(tx3OverLimit.txId, EDITOR);
    assert.equal(rebased3.status, 'failed');
    assert.ok(rebased3.validation.issues.some((i) => i.code.includes('claim_exceeds_contract')));
    assert.equal(app.driver.getCurrentVersion(), 2);
  } finally {
    await app.dispose();
  }
});

test('模組 2 & 3：AlangFlowPolicy 三關簽核 + 跳關/越權/退回上限 + 跨重啟續簽 + Outbox 冪等重試死信與回滾補償', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-prod-'));
  const dbPath = join(tmpRoot, 'prod.sqlite');

  const createKernelWithDb = async () => {
    const rulePack = await AlangRulePack.compileFromFile(LEDGER_RULES_SPEC);
    const flowPack = await AlangRulePack.compileFromFile(MULTISTAGE_FLOW_SPEC);
    const { driver, store } = durableState<LedgerProjectState>(
      { domain: 'ledger-multistage', initialState: DEFAULT_LEDGER_STATE },
      dbPath,
    );

    const flowPolicy: AlangFlowPolicy<LedgerProjectState> = {
      pack: flowPack,
      flowName: 'three_stage_approval',
      commitEffect: 'commit_state',
      actionPermissions: {
        submit: 'flow:submit',
        site_approve: 'flow:site',
        site_back: 'flow:site',
        site_reject: 'flow:site',
        pm_approve: 'flow:pm',
        pm_back: 'flow:pm',
        pm_reject: 'flow:pm',
        finance_release: 'flow:finance',
        finance_reject: 'flow:finance',
      },
    };

    const kernel = new StateKernel<LedgerProjectState>({
      driver,
      store,
      governanceMode: 'alang_flow',
      flowPolicy,
      rulePacks: [rulePack, flowPack],
      validators: buildLedgerValidators(rulePack),
      effectExtractor: ({ tx }) => [
        {
          effectName: 'notify_erp',
          payload: { txId: tx.txId, version: tx.nextVersion, goal: tx.goal },
          maxAttempts: 3,
        },
        {
          effectName: 'always_fail_webhook',
          payload: { txId: tx.txId },
          maxAttempts: 2,
        },
      ],
    });

    return {
      kernel,
      driver,
      dispose: async () => {
        kernel.close();
        await rulePack.dispose();
        await flowPack.dispose();
      },
    };
  };

  let txId = '';
  try {
    // === 第一階段：起草 -> 測跳關/越權/退回上限 -> 走到 pm_pending 後關機 ===
    const app1 = await createKernelWithDb();
    try {
      const tx = await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '送審第三期鋼構估驗',
        transformCode: ADD_CLAIM_CODE,
        params: { itemId: 'EST-03', claimedAmount: 500000 },
      });
      txId = tx.txId;
      assert.equal(tx.status, 'staged');
      assert.equal(tx.flowContext?.state, 'draft');

      // 尚未 Commit 前，Outbox 必須是空的
      assert.equal(app1.kernel.listOutboxEffects('tenant-alpha').length, 0);

      // 跳關直接放行 -> 遭 A-Lang flow 阻擋
      await assert.rejects(
        app1.kernel.advanceTransaction(txId, 'finance_release', FINANCE_LEAD),
        (err: unknown) => err instanceof FlowTransitionError && err.flowError === 'illegal_transition',
      );

      // 1. 送審 submit
      await app1.kernel.advanceTransaction(txId, 'submit', EDITOR);

      // 2. 測試退回循環上限 (max_loops 2)：site_back 兩次可過，第三次必擋
      await app1.kernel.advanceTransaction(txId, 'site_back', SITE_LEAD);
      await app1.kernel.advanceTransaction(txId, 'submit', EDITOR);
      await app1.kernel.advanceTransaction(txId, 'site_back', SITE_LEAD);
      await app1.kernel.advanceTransaction(txId, 'submit', EDITOR);
      await assert.rejects(
        app1.kernel.advanceTransaction(txId, 'site_back', SITE_LEAD),
        (err: unknown) => err instanceof FlowTransitionError && err.flowError === 'loop_limit_exceeded',
      );

      // 3. 工地主任核准 -> 進入 pm_pending
      const afterSite = await app1.kernel.advanceTransaction(txId, 'site_approve', SITE_LEAD);
      assert.equal(afterSite.flowContext?.state, 'pm_pending');

      // 4. 工地主任越權按 pm_approve -> 遭 RBAC PermissionDeniedError 阻擋
      await assert.rejects(
        app1.kernel.advanceTransaction(txId, 'pm_approve', SITE_LEAD),
        PermissionDeniedError,
      );
    } finally {
      await app1.dispose();
    }

    // === 第二階段：重啟後從 SQLite 續簽 pm_approve -> finance_release -> Outbox 派發與重試死信 ===
    const app2 = await createKernelWithDb();
    let erpCalls = 0;
    let compCalls = 0;
    let webhookCalls = 0;

    const registerHandlers = (kernel: StateKernel<LedgerProjectState>, failFirstErp: boolean) => {
      kernel.registerEffectHandler('notify_erp', {
        execute: () => {
          erpCalls += 1;
          if (failFirstErp && erpCalls === 1) {
            // 503 屬「結果未知」，kernel 預設不重試；handler 須明示可安全重試
            throw Object.assign(new Error('ERP 暫時逾時 503'), { retryable: true });
          }
        },
        compensate: () => {
          compCalls += 1;
        },
      });
      kernel.registerEffectHandler('always_fail_webhook', {
        execute: () => {
          webhookCalls += 1;
          throw new Error('外部端點永久 500');
        },
      });
    };

    try {
      const restoredTx = app2.kernel.getTransaction(txId);
      assert.equal(restoredTx?.flowContext?.state, 'pm_pending');

      await app2.kernel.advanceTransaction(txId, 'pm_approve', PM_LEAD);
      const committedTx = await app2.kernel.advanceTransaction(txId, 'finance_release', FINANCE_LEAD);
      assert.equal(committedTx.status, 'committed');
      assert.equal(committedTx.flowContext?.state, 'committed');
      assert.equal(app2.driver.getCurrentVersion(), 1);

      // 確認 Commit 後兩筆 Outbox 事件已寫入（notify_erp 與 always_fail_webhook）
      const pending = app2.kernel.listOutboxEffects('tenant-alpha', 'pending');
      assert.equal(pending.length, 2);

      registerHandlers(app2.kernel, true);

      // 第 1 次派發：notify_erp 失敗進入 failed_retryable；always_fail_webhook 第 1 次失敗
      const d1 = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(d1.retryable.length, 2);
      assert.equal(erpCalls, 1);

      // 第 2 次派發：notify_erp 重試成功（delivered）；always_fail_webhook 達 maxAttempts=2 轉 dead_letter
      const d2 = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(d2.delivered.length, 1);
      assert.equal(d2.deadLettered.length, 1);
      assert.equal(erpCalls, 2);
      assert.equal(webhookCalls, 2);

      // 第 3 次派發：冪等保證——已 delivered 與 dead_letter 絕不重複執行
      const d3 = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(d3.processed, 0);
      assert.equal(erpCalls, 2);
      assert.equal(webhookCalls, 2);

      // === 第三階段：一鍵 Rollback 單調遞增還原 v0 狀態並自動排入補償事件 ===
      const verBeforeRb = app2.driver.getCurrentVersion();
      await app2.kernel.rollbackTo(0, FINANCE_LEAD, '本期估驗退件衝正');
      assert.equal(app2.driver.getCurrentVersion(), verBeforeRb + 1);

      const pendingComp = app2.kernel.listOutboxEffects('tenant-alpha', 'pending');
      assert.equal(pendingComp.length, 1);
      assert.equal(pendingComp[0].isCompensation, true);
      assert.equal(pendingComp[0].effectName, 'notify_erp');

      const dComp = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(dComp.delivered.length, 1);
      assert.equal(compCalls, 1);

      // 重複派發補償也同樣冪等
      await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(compCalls, 1);
    } finally {
      await app2.dispose();
    }
  } finally {
    await removeTempDir(tmpRoot);
  }
});

test('A-Lang v0.6.1：clears_gates / clears_rules、共享 rework_budget 與 AlangRulePack.explain()', async () => {
  // 1. run_lifecycle.alang 的 revise_draft 必須清除驗證與草稿憑證
  let rCtx = create_run_lifecycle();
  rCtx = okCtx(step_run_lifecycle(rCtx, 'start'));
  rCtx = okCtx(
    step_run_lifecycle(
      rCtx,
      'verify_pass',
      { verify_gate_rule: { verify_passed: true, error_count: 0, attempt: 1, max_attempts: 3 } },
      { principal: 'verifier' },
    ),
  );
  rCtx = okCtx(step_run_lifecycle(rCtx, 'stage_draft'));
  assert.ok(rCtx.passedGates.includes('deterministic_validate'));
  assert.ok(rCtx.passedGates.includes('draft_staged'));
  assert.ok(rCtx.passedRules.includes('verify_gate_rule'));

  const revised = okCtx(step_run_lifecycle(rCtx, 'revise_draft'));
  assert.deepEqual(revised.passedGates, []);
  assert.deepEqual(revised.passedRules, []);

  // 2. multistage_approval.alang 的 pm_back 清除 site_ok，且 site_back + pm_back 共用 rework_budget=3
  const flowPack = await AlangRulePack.compileFromFile(MULTISTAGE_FLOW_SPEC);
  const rulesPack = await AlangRulePack.compileFromFile(LEDGER_RULES_SPEC);
  try {
    let fCtx: any = flowPack.createFlow('three_stage_approval');
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'submit'));
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'site_back')); // budget 1
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'submit'));
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'site_back')); // budget 2
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'submit'));
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'site_approve', undefined, { principal: 'human' }));
    assert.ok(fCtx.passedGates.includes('site_ok'));

    const pmBack1 = flowPack.stepFlow('three_stage_approval', fCtx, 'pm_back'); // budget 3，清除 site_ok
    fCtx = okCtx(pmBack1);
    assert.equal(fCtx.passedGates.includes('site_ok'), false);

    // 再度送審核准後，即使 pm_back 單邊只走過 1 次 (< max_loops 2)，也應被共享 rework_budget=3 攔截
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'site_approve', undefined, { principal: 'human' }));
    const pmBack2 = flowPack.stepFlow('three_stage_approval', fCtx, 'pm_back');
    assert.equal(pmBack2.ok, false);
    assert.equal(pmBack2.error, 'loop_limit_exceeded');

    // 3. AlangRulePack.explain() 產出含 Z3 實例與 Mermaid 的繁中驗收單
    const flowMd = await flowPack.explain();
    assert.ok(flowMd.includes('# 規格驗收說明：'), flowMd);
    assert.ok(flowMd.includes('```mermaid'), flowMd);
    assert.ok(flowMd.includes('site_ok'), flowMd);

    const rulesMd = await rulesPack.explain();
    assert.ok(rulesMd.includes('# 規格驗收說明：'), rulesMd);
    if (rulesPack.proofs.length > 0) {
      assert.ok(rulesMd.includes('Z3 實例驗收表'), rulesMd);
      assert.ok(rulesMd.includes('✅ 應通過'), rulesMd);
    } else {
      assert.ok(rulesMd.includes('claim_bounds_rule'), rulesMd);
      assert.ok(rulesMd.includes('compute_net_payable'), rulesMd);
    }
  } finally {
    await flowPack.dispose();
    await rulesPack.dispose();
  }
});
