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

/** Assert transition succeeded and return the new context */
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
        description: String(params.description || 'Additional claim'),
        claimedAmount: amt,
        approvedAmount: amt,
        retentionAmount: retention,
        netPayable: amt - retention,
      },
    ],
  };
}`;

test('Module 1: multi-user optimistic locking blocks Lost Update + rebaseTransaction recomputes and clears approval + failing Rebase stops safely', async () => {
  const app = await createLedgerApprovalKernel(DEFAULT_LEDGER_STATE, {
    crystallizationThreshold: 10,
  });

  try {
    // 1. A and B simultaneously draft unrelated progress claims based on v0
    const tx1 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Add MEP engineering claim',
      transformCode: ADD_CLAIM_CODE,
      params: { itemId: 'EST-MEP', claimedAmount: 400000 },
    });
    const tx2 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Add landscaping engineering claim',
      transformCode: ADD_CLAIM_CODE,
      params: { itemId: 'EST-LAND', claimedAmount: 300000 },
    });
    const tx3OverLimit = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Add large curtain-wall claim (valid at v0, exceeds contract cap after v1)',
      transformCode: ADD_CLAIM_CODE,
      params: { itemId: 'EST-FACADE', claimedAmount: 2400000 },
    });

    assert.equal(tx1.baseVersion, 0);
    assert.equal(tx2.baseVersion, 0);
    assert.equal(tx3OverLimit.baseVersion, 0);

    // 2. Approve and commit tx2 first -> main state advances to v1 (3 claims)
    await app.kernel.approveTransaction(tx2.txId, FINANCE_LEAD, 'Approve landscaping first');
    const c2 = await app.kernel.commitTransaction(tx2.txId, FINANCE_LEAD);
    assert.equal(c2.nextVersion, 1);

    // 3. Attempting to directly commit tx1 based on v0 (even if approved) -> throws StaleTransactionError
    await app.kernel.approveTransaction(tx1.txId, FINANCE_LEAD, 'Approved on stale base');
    await assert.rejects(
      app.kernel.commitTransaction(tx1.txId, FINANCE_LEAD),
      (err: unknown) =>
        err instanceof StaleTransactionError &&
        err.code === 'TX_STALE_BASE_VERSION' &&
        err.expectedBaseVersion === 0 &&
        err.actualVersion === 1,
    );
    assert.equal(app.driver.getCurrentVersion(), 1);

    // 4. One-click Rebase on tx1: updates to baseVersion=1, recomputes to 4 claims, and clears prior approval
    const rebased1 = await app.kernel.rebaseTransaction(tx1.txId, EDITOR);
    assert.equal(rebased1.status, 'staged');
    assert.equal(rebased1.baseVersion, 1);
    assert.equal(rebased1.rebasedFromVersion, 0);
    assert.equal(rebased1.rebaseCount, 1);
    assert.equal(rebased1.approval, undefined);
    assert.equal(rebased1.afterState?.claims.length, 4);

    // Cannot commit without re-approval
    await assert.rejects(
      app.kernel.commitTransaction(tx1.txId, FINANCE_LEAD),
      /approv/i,
    );

    // Re-approve and commit as v2 -> preserves both EST-LAND and EST-MEP
    await app.kernel.approveTransaction(tx1.txId, FINANCE_LEAD, 'Re-approved after rebase');
    const c1 = await app.kernel.commitTransaction(tx1.txId, FINANCE_LEAD);
    assert.equal(c1.nextVersion, 2);
    const finalClaims = app.driver.getFullState().claims.map((c) => c.itemId);
    assert.deepEqual(finalClaims, ['EST-01', 'EST-02', 'EST-LAND', 'EST-MEP']);

    // 5. Rebase tx3OverLimit (2.4M): under v2 (3.2M claimed / 5M cap) it exceeds cap -> transitions to failed without polluting main state
    const rebased3 = await app.kernel.rebaseTransaction(tx3OverLimit.txId, EDITOR);
    assert.equal(rebased3.status, 'failed');
    assert.ok(rebased3.validation.issues.some((i) => i.code.includes('claim_exceeds_contract')));
    assert.equal(app.driver.getCurrentVersion(), 2);
  } finally {
    await app.dispose();
  }
});

test('Modules 2 & 3: AlangFlowPolicy 3-stage approval + skip/RBAC/rework limit + resume across restart + Outbox idempotent retry, dead-letter & rollback compensation', async () => {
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
    // === Phase 1: draft -> test skip/unauthorized/rework limit -> advance to pm_pending then shut down ===
    const app1 = await createKernelWithDb();
    try {
      const tx = await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Submit stage-3 steel structure claim',
        transformCode: ADD_CLAIM_CODE,
        params: { itemId: 'EST-03', claimedAmount: 500000 },
      });
      txId = tx.txId;
      assert.equal(tx.status, 'staged');
      assert.equal(tx.flowContext?.state, 'draft');

      // Before Commit, Outbox must be empty
      assert.equal(app1.kernel.listOutboxEffects('tenant-alpha').length, 0);

      // Skipping directly to release -> blocked by A-Lang flow
      await assert.rejects(
        app1.kernel.advanceTransaction(txId, 'finance_release', FINANCE_LEAD),
        (err: unknown) => err instanceof FlowTransitionError && err.flowError === 'illegal_transition',
      );

      // 1. Submit for review
      await app1.kernel.advanceTransaction(txId, 'submit', EDITOR);

      // 2. Test rework loop limit (max_loops 2): site_back passes twice, 3rd time blocked
      await app1.kernel.advanceTransaction(txId, 'site_back', SITE_LEAD);
      await app1.kernel.advanceTransaction(txId, 'submit', EDITOR);
      await app1.kernel.advanceTransaction(txId, 'site_back', SITE_LEAD);
      await app1.kernel.advanceTransaction(txId, 'submit', EDITOR);
      await assert.rejects(
        app1.kernel.advanceTransaction(txId, 'site_back', SITE_LEAD),
        (err: unknown) => err instanceof FlowTransitionError && err.flowError === 'loop_limit_exceeded',
      );

      // 3. Site supervisor approves -> enters pm_pending
      const afterSite = await app1.kernel.advanceTransaction(txId, 'site_approve', SITE_LEAD);
      assert.equal(afterSite.flowContext?.state, 'pm_pending');

      // 4. Site supervisor attempts pm_approve -> blocked by RBAC PermissionDeniedError
      await assert.rejects(
        app1.kernel.advanceTransaction(txId, 'pm_approve', SITE_LEAD),
        PermissionDeniedError,
      );
    } finally {
      await app1.dispose();
    }

    // === Phase 2: resume from SQLite after restart: pm_approve -> finance_release -> Outbox dispatch, retry & dead-letter ===
    const app2 = await createKernelWithDb();
    let erpCalls = 0;
    let compCalls = 0;
    let webhookCalls = 0;

    const registerHandlers = (kernel: StateKernel<LedgerProjectState>, failFirstErp: boolean) => {
      kernel.registerEffectHandler('notify_erp', {
        execute: () => {
          erpCalls += 1;
          if (failFirstErp && erpCalls === 1) {
            // 503 has unknown outcome; kernel does not retry by default unless handler explicitly marks retryable
            throw Object.assign(new Error('ERP transient timeout 503'), { retryable: true });
          }
        },
        compensate: () => {
          compCalls += 1;
        },
      });
      kernel.registerEffectHandler('always_fail_webhook', {
        execute: () => {
          webhookCalls += 1;
          throw new Error('External endpoint permanent 500');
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

      // Confirm both Outbox events were written after Commit (notify_erp and always_fail_webhook)
      const pending = app2.kernel.listOutboxEffects('tenant-alpha', 'pending');
      assert.equal(pending.length, 2);

      registerHandlers(app2.kernel, true);

      // 1st dispatch: notify_erp fails into failed_retryable; always_fail_webhook fails 1st attempt
      const d1 = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(d1.retryable.length, 2);
      assert.equal(erpCalls, 1);

      // 2nd dispatch: notify_erp succeeds on retry (delivered); always_fail_webhook hits maxAttempts=2 -> dead_letter
      const d2 = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(d2.delivered.length, 1);
      assert.equal(d2.deadLettered.length, 1);
      assert.equal(erpCalls, 2);
      assert.equal(webhookCalls, 2);

      // 3rd dispatch: idempotency guarantee -- delivered and dead_letter never re-run
      const d3 = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(d3.processed, 0);
      assert.equal(erpCalls, 2);
      assert.equal(webhookCalls, 2);

      // === Phase 3: one-click Rollback monotonically restores v0 state and enqueues compensation events ===
      const verBeforeRb = app2.driver.getCurrentVersion();
      await app2.kernel.rollbackTo(0, FINANCE_LEAD, 'Current period claim reversal');
      assert.equal(app2.driver.getCurrentVersion(), verBeforeRb + 1);

      const pendingComp = app2.kernel.listOutboxEffects('tenant-alpha', 'pending');
      assert.equal(pendingComp.length, 1);
      assert.equal(pendingComp[0].isCompensation, true);
      assert.equal(pendingComp[0].effectName, 'notify_erp');

      const dComp = await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(dComp.delivered.length, 1);
      assert.equal(compCalls, 1);

      // Repeated compensation dispatch is also idempotent
      await app2.kernel.dispatchPendingEffects('tenant-alpha');
      assert.equal(compCalls, 1);
    } finally {
      await app2.dispose();
    }
  } finally {
    await removeTempDir(tmpRoot);
  }
});

test('A-Lang v0.6.1: clears_gates / clears_rules, shared rework_budget, and AlangRulePack.explain()', async () => {
  // 1. revise_draft in run_lifecycle.alang must clear verification and draft gates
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

  // 2. pm_back in multistage_approval.alang clears site_ok, and site_back + pm_back share rework_budget=3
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

    const pmBack1 = flowPack.stepFlow('three_stage_approval', fCtx, 'pm_back'); // budget 3, clears site_ok
    fCtx = okCtx(pmBack1);
    assert.equal(fCtx.passedGates.includes('site_ok'), false);

    // After re-submitting and approving, even though pm_back alone ran only once (< max_loops 2), shared rework_budget=3 blocks it
    fCtx = okCtx(flowPack.stepFlow('three_stage_approval', fCtx, 'site_approve', undefined, { principal: 'human' }));
    const pmBack2 = flowPack.stepFlow('three_stage_approval', fCtx, 'pm_back');
    assert.equal(pmBack2.ok, false);
    assert.equal(pmBack2.error, 'loop_limit_exceeded');

    // 3. AlangRulePack.explain() emits Markdown acceptance report with Z3 witnesses and Mermaid diagram
    const flowMd = await flowPack.explain();
    assert.ok(flowMd.includes('# '), flowMd);
    assert.ok(flowMd.includes('```mermaid'), flowMd);
    assert.ok(flowMd.includes('site_ok'), flowMd);

    const rulesMd = await rulesPack.explain();
    assert.ok(rulesMd.includes('# '), rulesMd);
    if (rulesPack.proofs.length > 0) {
      assert.ok(rulesMd.includes('Z3'), rulesMd);
      assert.ok(rulesMd.includes('✅'), rulesMd);
    } else {
      assert.ok(rulesMd.includes('claim_bounds_rule'), rulesMd);
      assert.ok(rulesMd.includes('compute_net_payable'), rulesMd);
    }
  } finally {
    await flowPack.dispose();
    await rulesPack.dispose();
  }
});
