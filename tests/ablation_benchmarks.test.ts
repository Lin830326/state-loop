import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  InMemoryStateDriver,
  StateKernel,
  canonicalJsonStringify,
  verifyDetachedEd25519,
} from '../src/index.ts';
import type { ActorContext, StateValidator } from '../src/index.ts';
import { runExperienceCurveBenchmark } from '../examples/ablation-benchmarks/experience-curve-bench.ts';
import { runSandboxQuadrantBenchmark } from '../examples/ablation-benchmarks/sandbox-quadrant-bench.ts';
import { runZ3AblationAndScaleBenchmark } from '../examples/ablation-benchmarks/z3-ablation-and-scale.ts';

test('E1 + E5: SL (pure TS + 5,000x random fuzzing) vs SL + A-Lang Z3 ablation and 300k linear throughput stress test', async () => {
  const report = await runZ3AblationAndScaleBenchmark({
    scaleCounts: [10_000, 100_000, 300_000],
    fuzzIterations: 5_000,
  });

  assert.equal(report.traps.length, 3);
  assert.equal(report.summary.unitTestCaughtCount, 0);
  assert.equal(report.summary.fuzzing5000CaughtCount, 0);
  assert.equal(report.onlineEquivalence.equivalencePct, 100);
  assert.equal(report.scaleTiers.length, 3);

  const tier300k = report.scaleTiers.find((t) => t.records === 300_000);
  assert.ok(tier300k);
  assert.ok(tier300k.pureTsMs < 500, `Pure TS 300k should complete in well under 500ms, got ${tier300k.pureTsMs}ms`);

  if (report.alangZ3Available) {
    assert.equal(report.summary.alangZ3CaughtCount, 3);
    assert.ok((report.compileOnceZ3Ms ?? 9999) < 5000);
    assert.ok(tier300k.alangCompiledMs !== null && tier300k.alangCompiledMs < 1000);
    assert.equal(tier300k.mismatchCount, 0);
  }

  assert.equal(report.attestation.verified, true);
  const { attestation, ...unsigned } = report;
  assert.equal(
    verifyDetachedEd25519(
      canonicalJsonStringify(unsigned),
      attestation.signatureHex,
      attestation.publicKeyHex,
    ),
    true,
  );
});

test('E2: defense-in-depth 4-quadrant matrix (OS sandbox vs State-Loop vs dual sandbox vs dual sandbox + A-Lang Z3)', async () => {
  const report = await runSandboxQuadrantBenchmark();

  assert.equal(report.dualSandboxCoexistenceVerified, true);
  assert.equal(report.dualSandboxMode, 'full_dual_isolation');
  assert.equal(report.cases.length, 8);

  // Stepped defense verification: OS sandbox alone 2/8 -> SL alone 4/8 (+2 APP_LAYER_ONLY) -> OS+SL 6/8 -> full OS+SL+Z3 8/8
  assert.equal(report.scorecard.plainSandboxOnlyDefended, 2);
  assert.equal(report.scorecard.stateLoopOnlyDefended, 4);
  assert.equal(report.scorecard.stackedSandboxPlusSlDefended, 6);
  if (report.alangZ3Available) {
    assert.equal(report.scorecard.fullStackWithZ3Defended, 8);
  }

  const q1Cases = report.cases.filter((c) => c.quadrant === 'Q1_OS_CONTAINMENT');
  assert.equal(q1Cases.length, 2);
  for (const c of q1Cases) {
    assert.equal(c.plainSandboxOnly, 'BLOCKED');
    assert.equal(c.stateLoopOnly, 'APP_LAYER_ONLY');
    assert.equal(c.stackedSandboxPlusSl, 'BLOCKED');
  }

  assert.equal(report.attestation.verified, true);
  const { attestation, ...unsigned } = report;
  assert.equal(
    verifyDetachedEd25519(
      canonicalJsonStringify(unsigned),
      attestation.signatureHex,
      attestation.publicKeyHex,
    ),
    true,
  );
});

test('E3: 30-turn experience accumulation curve (bare model vs fair Top-3 RAG vs State-Loop crystallization + V1->V2 hot-upgrade re-crystallization)', async () => {
  const report = await runExperienceCurveBenchmark();

  assert.equal(report.totalRounds, 30);
  assert.equal(report.arms.stateLoop.timeline.length, 30);
  assert.equal(report.arms.stateLoop.overallPassRatePct, 100);
  assert.equal(report.arms.stateLoop.totalSilentCorruptions, 0);

  // Act 2 scale-repeat phase: 12/12 valid orders hit V1 0-token crystallization, and 3 pure-input violation orders fast-fail -> 100% token savings
  assert.equal(report.arms.stateLoop.act2.crystallizedHits, 15);
  assert.equal(report.arms.stateLoop.act2.actTokens, 0);
  assert.equal(report.highlights.act2TokenSavingsVsBarePct, 100);
  assert.equal(report.highlights.act2TokenSavingsVsTop3RagPct, 100);

  // Act 3 V1 -> V2 policy shift and auditTier upgrade: auto-retires stale V1 action, re-crystallizes V2; Top-3 RAG is dragged down by stale examples
  assert.equal(report.upgradeTransitionProof.v1ActionsDeactivatedOnUpgrade, 1);
  assert.equal(report.upgradeTransitionProof.v2Recrystallized, true);
  assert.ok(report.upgradeTransitionProof.act3V2CrystallizedHits >= 4);
  assert.ok(report.arms.top3Rag.act3.silentCorruptions > 0);
  assert.equal(report.arms.stateLoop.act3.silentCorruptions, 0);

  assert.equal(report.attestation.verified, true);
  const { attestation, ...unsigned } = report;
  assert.equal(
    verifyDetachedEd25519(
      canonicalJsonStringify(unsigned),
      attestation.signatureHex,
      attestation.publicKeyHex,
    ),
    true,
  );
});

test('StateKernel nonRetryableErrorCodes Fast-Fail: 0-token instant reject on pure input redlines, while mixed errors and schema-upgrade missing fields still self-heal and re-crystallize', async () => {
  interface ItemState {
    items: Array<{ id: string; amount: number; tier?: string }>;
  }

  const actor: ActorContext = {
    userId: 'fastfail-tester',
    tenantId: 'fastfail-tenant',
    roles: ['editor', 'approver'],
    permissions: ['snapshot:read', 'state:commit', 'state:approve'],
    rlsScope: {},
  };

  let requireTier = false;
  const validator: StateValidator<ItemState> = ({ before, after }) => {
    const issues = [];
    const seen = new Set<string>();
    for (let idx = 0; idx < after.items.length; idx += 1) {
      const item = after.items[idx];
      if (seen.has(item.id)) {
        issues.push({ code: 'E_DUP_ID', message: 'duplicate id', severity: 'error' as const });
      }
      seen.add(item.id);
      if (item.amount > 1000) {
        issues.push({ code: 'E_OVER_CAP', message: 'amount > 1000', severity: 'error' as const });
      }
      // Check required V2 tier field on newly inserted items
      if (requireTier && idx >= before.items.length && !item.tier) {
        issues.push({ code: 'E_MISSING_TIER', message: 'tier required in v2', severity: 'error' as const });
      }
    }
    return { ok: issues.length === 0, issues };
  };

  const driver = new InMemoryStateDriver<ItemState>({
    domain: 'fastfail-unit-test',
    initialState: { items: [] },
  });

  const kernel = new StateKernel<ItemState>({
    driver,
    governanceMode: 'direct_tx',
    validators: [validator],
    crystallizationMode: 'auto',
    crystallizationThreshold: 2,
    actionMatchStrategy: 'param_keys_unique',
    nonRetryableErrorCodes: ['E_OVER_CAP', 'E_DUP_ID'],
  });

  try {
    let plannerCalls = 0;
    const v1Code = `(s, p) => ({ ...s, items: [...s.items, { id: String(p.id), amount: Number(p.amount) }] })`;
    const v2Code = `(s, p) => ({ ...s, items: [...s.items, { id: String(p.id), amount: Number(p.amount), tier: Number(p.amount) > 500 ? 'H' : 'L' }] })`;

    // 1. Before crystallization on slow path, pure input violation (E_OVER_CAP) fast-fails on Attempt 1 without wasting Attempt 2/3
    const slowBlocked = await kernel.fulfill({
      actor,
      goal: 'add item',
      params: { id: 'I-BAD-SLOW', amount: 9999 },
      maxAttempts: 3,
      planner: async () => {
        plannerCalls += 1;
        return { transformCode: v1Code, tokensUsed: 200 };
      },
    });
    assert.equal(slowBlocked.tx.status, 'failed');
    assert.equal(slowBlocked.fastFailed, true);
    assert.deepEqual(slowBlocked.fastFailCodes, ['E_OVER_CAP']);
    assert.equal(slowBlocked.attempts, 1);
    assert.equal(plannerCalls, 1);

    // 2. Two valid orders complete V1 crystallization
    for (const [id, amount] of [['I-1', 100], ['I-2', 200]] as const) {
      const ok = await kernel.fulfill({
        actor,
        goal: 'add item',
        params: { id, amount },
        planner: async () => {
          plannerCalls += 1;
          return { transformCode: v1Code, tokensUsed: 200 };
        },
      });
      assert.equal(ok.tx.status, 'committed');
    }
    const callsAfterCrystallize = plannerCalls;

    // 3. After crystallization, pure input violation orders (E_OVER_CAP and E_DUP_ID) must take the 0-token fast-fail path with zero plannerCalls increase
    const fastBlockedCap = await kernel.fulfill({
      actor,
      goal: 'add over-cap item',
      params: { id: 'I-BAD-FAST', amount: 5000 },
      maxAttempts: 3,
      planner: async () => {
        plannerCalls += 1;
        return { transformCode: v1Code, tokensUsed: 200 };
      },
    });
    assert.equal(fastBlockedCap.tx.status, 'failed');
    assert.equal(fastBlockedCap.route, 'crystallized_action');
    assert.equal(fastBlockedCap.fastFailed, true);
    assert.deepEqual(fastBlockedCap.fastFailCodes, ['E_OVER_CAP']);
    assert.equal(fastBlockedCap.totalTokensUsed, 0);
    assert.equal(plannerCalls, callsAfterCrystallize);

    const fastBlockedDup = await kernel.fulfill({
      actor,
      goal: 'add dup item',
      params: { id: 'I-1', amount: 300 },
      maxAttempts: 3,
      planner: async () => {
        plannerCalls += 1;
        return { transformCode: v1Code, tokensUsed: 200 };
      },
    });
    assert.equal(fastBlockedDup.tx.status, 'failed');
    assert.equal(fastBlockedDup.fastFailed, true);
    assert.deepEqual(fastBlockedDup.fastFailCodes, ['E_DUP_ID']);
    assert.equal(fastBlockedDup.totalTokensUsed, 0);
    assert.equal(plannerCalls, callsAfterCrystallize);

    // 4. Rule upgrade enables requireTier (E_MISSING_TIER is not in nonRetryableErrorCodes):
    //    4a) Mixed error (triggering both E_OVER_CAP + E_MISSING_TIER) must NOT short-circuit fast-fail and should fall back to slow path
    requireTier = true;
    const mixedErr = await kernel.fulfill({
      actor,
      goal: 'add mixed-error item',
      params: { id: 'I-MIXED', amount: 5000 },
      maxAttempts: 1,
      planner: async () => {
        plannerCalls += 1;
        return { transformCode: v2Code, tokensUsed: 180 };
      },
    });
    assert.equal(mixedErr.tx.status, 'failed');
    assert.equal(mixedErr.route, 'agent_fallback');
    assert.equal(mixedErr.fastFailed, true); // After fallback, v2Code fills tier, leaving only pure-input E_OVER_CAP which fast-fails on slow path
    assert.equal(plannerCalls, callsAfterCrystallize + 1);

    //    4b) Valid V2 order (only missing tier) falls back to slow path and self-heals successfully
    const upgradedOk = await kernel.fulfill({
      actor,
      goal: 'add v2 item with tier',
      params: { id: 'I-V2-1', amount: 600 },
      maxAttempts: 2,
      planner: async () => {
        plannerCalls += 1;
        return { transformCode: v2Code, tokensUsed: 220 };
      },
    });
    assert.equal(upgradedOk.tx.status, 'committed');
    assert.equal(upgradedOk.route, 'agent_fallback');
    assert.equal(upgradedOk.fastFailed, undefined);
    assert.equal(plannerCalls, callsAfterCrystallize + 2);
    const saved = (await driver.readState(actor)).items.find((i) => i.id === 'I-V2-1');
    assert.equal(saved?.tier, 'H');
  } finally {
    kernel.close();
  }
});
