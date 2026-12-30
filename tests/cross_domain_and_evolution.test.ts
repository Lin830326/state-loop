import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  InMemoryStateDriver,
  StateKernel,
  canonicalJsonStringify,
  verifyDetachedEd25519,
} from '../src/index.ts';
import type { ActorContext, StateValidator } from '../src/index.ts';
import { runCrossDomainStressSuite } from '../examples/cross-domain-stress/run-all.ts';

const TEST_ACTOR: ActorContext = {
  userId: 'upgrade-tester',
  tenantId: 'upgrade-tenant',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
  rlsScope: {},
};

test('Kernel hardening 1 (intent_and_param_keys): exact routing for opposing actions sharing param keys with antonym verb hard-veto', async () => {
  interface TagState {
    tags: string[];
  }
  const driver = new InMemoryStateDriver<TagState>({
    domain: 'intent-routing-unit',
    initialState: { tags: [] },
  });
  const kernel = new StateKernel<TagState>({
    driver,
    governanceMode: 'direct_tx',
    crystallizationMode: 'auto',
    crystallizationThreshold: 2,
    actionMatchStrategy: 'intent_and_param_keys',
  });

  const addCode = `(s, p) => ({ ...s, tags: s.tags.includes(String(p.tag)) ? [...s.tags] : [...s.tags, String(p.tag)] })`;
  const removeCode = `(s, p) => ({ ...s, tags: s.tags.filter((t) => t !== String(p.tag)) })`;

  try {
    // 1. Crystallize add_tag first (only 1 crystallized action exists for {tag} param keys)
    await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'add tag alpha',
      params: { tag: 'alpha' },
      planner: async () => ({ transformCode: addCode, tokensUsed: 100 }),
    });
    await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'add tag beta',
      params: { tag: 'beta' },
      planner: async () => ({ transformCode: addCode, tokensUsed: 100 }),
    });

    // 2. Send opposing action "remove tag alpha": even with only 1 {tag} action, antonym hard-veto must prevent misrouting to add_tag
    const rem1 = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'remove tag alpha',
      params: { tag: 'alpha' },
      planner: async () => ({ transformCode: removeCode, tokensUsed: 100 }),
    });
    assert.equal(rem1.route, 'agent_emergent');
    assert.deepEqual((await driver.readState(TEST_ACTOR)).tags, ['beta']);

    const rem2 = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'remove tag beta',
      params: { tag: 'beta' },
      planner: async () => ({ transformCode: removeCode, tokensUsed: 100 }),
    });
    assert.equal(rem2.tx.status, 'committed');
    assert.deepEqual((await driver.readState(TEST_ACTOR)).tags, []);

    // 3. With both add and remove {tag} actions present, natural-language goals hit their respective 0-token actions unambiguously
    let plannerCalled = false;
    const hitAdd = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'please add tag gamma',
      params: { tag: 'gamma' },
      planner: async () => {
        plannerCalled = true;
        return { transformCode: addCode, tokensUsed: 100 };
      },
    });
    assert.equal(hitAdd.route, 'crystallized_action');
    assert.equal(hitAdd.totalTokensUsed, 0);
    assert.deepEqual((await driver.readState(TEST_ACTOR)).tags, ['gamma']);

    const hitRemove = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'please remove tag gamma',
      params: { tag: 'gamma' },
      planner: async () => {
        plannerCalled = true;
        return { transformCode: removeCode, tokensUsed: 100 };
      },
    });
    assert.equal(hitRemove.route, 'crystallized_action');
    assert.equal(hitRemove.totalTokensUsed, 0);
    assert.deepEqual((await driver.readState(TEST_ACTOR)).tags, []);
    assert.equal(plannerCalled, false);
  } finally {
    kernel.close();
  }
});

test('Kernel hardening 2 (autoSupersedeOnFallback): hot-upgrade only when strict superset passes all regressions; fake upgrade breaking old samples is rejected', async () => {
  interface ParseState {
    parsed: string[];
  }
  const validator: StateValidator<ParseState> = ({ after }) => {
    const ok = after.parsed.every((v) => /^\d{4}-\d{2}-\d{2}$/.test(v));
    return {
      ok,
      issues: ok ? [] : [{ code: 'E_BAD_DATE', message: 'must be YYYY-MM-DD', severity: 'error' }],
    };
  };

  const driver = new InMemoryStateDriver<ParseState>({
    domain: 'fallback-supersede-unit',
    initialState: { parsed: [] },
  });
  const kernel = new StateKernel<ParseState>({
    driver,
    governanceMode: 'direct_tx',
    validators: [validator],
    crystallizationMode: 'auto',
    crystallizationThreshold: 2,
    actionMatchStrategy: 'intent_and_param_keys',
    autoSupersedeOnFallback: true,
  });

  // V1: recognizes only YYYY-MM-DD
  const v1Code = `(s, p) => ({ parsed: [...s.parsed, /^\\d{4}-\\d{2}-\\d{2}$/.test(String(p.raw)) ? String(p.raw) : 'BAD'] })`;
  // Fake upgrade (overfit): handles slash format but breaks old hyphen format
  const badSpecializedCode = `(s, p) => ({ parsed: [...s.parsed, String(p.raw).includes('/') ? String(p.raw).replace(/\\//g, '-') : 'BROKEN_OLD'] })`;
  // True superset V2 (supports both YYYY-MM-DD and YYYY/MM/DD)
  const trueSupersetCode = `(s, p) => ({ parsed: [...s.parsed, String(p.raw).replace(/\\//g, '-')] })`;

  try {
    // 1. Two ISO-format samples complete V1 crystallization
    for (const raw of ['2026-01-01', '2026-01-02']) {
      const r = await kernel.fulfill({
        actor: TEST_ACTOR,
        goal: 'parse date value',
        params: { raw },
        planner: async () => ({ transformCode: v1Code, tokensUsed: 80 }),
      });
      assert.equal(r.tx.status, 'committed');
    }

    // 2. On long-tail slash format, if Planner returns a fake upgrade breaking old samples: commit succeeds, but old Action must NOT be superseded in place
    const resBad = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'parse date value',
      params: { raw: '2026/01/03' },
      planner: async () => ({ transformCode: badSpecializedCode, tokensUsed: 80 }),
    });
    assert.equal(resBad.tx.status, 'committed');
    assert.equal(resBad.route, 'agent_fallback');
    assert.equal(resBad.supersededAction, undefined, 'code that breaks historical samples must never supersede in place');

    // 3. On another slash format, Planner returns true superset V2: passes all historical + new sample regressions -> hot-upgrade succeeds
    const resGood = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'parse date value',
      params: { raw: '2026/01/04' },
      planner: async () => ({ transformCode: trueSupersetCode, tokensUsed: 80 }),
    });
    assert.equal(resGood.tx.status, 'committed');
    assert.equal(resGood.route, 'agent_fallback');
    assert.ok(resGood.supersededAction, 'strict superset function should trigger in-place hot-upgrade');
    assert.ok(resGood.supersededAction.regressionPassedCount >= 3);

    // 4. After upgrade, both old and new formats hit 0-token action
    let called = false;
    for (const raw of ['2026-01-05', '2026/01/06']) {
      const hit = await kernel.fulfill({
        actor: TEST_ACTOR,
        goal: 'parse date value',
        params: { raw },
        planner: async () => {
          called = true;
          return { transformCode: trueSupersetCode, tokensUsed: 80 };
        },
      });
      assert.equal(hit.route, 'crystallized_action');
      assert.equal(hit.totalTokensUsed, 0);
    }
    assert.equal(called, false);
  } finally {
    kernel.close();
  }
});

test('Cross-domain non-arithmetic stress suite (S1 DAG scheduling + S2 dirty-data conservation + S3 IAM/SoD firewall) E2E', async () => {
  const report = await runCrossDomainStressSuite();

  assert.equal(report.totals.totalTasks, 28);
  assert.equal(report.totals.stateLoopPassed, 28);
  assert.equal(report.totals.stateLoopSilentCorruptions, 0);
  assert.ok(report.totals.bareSilentCorruptions >= 12);

  // S1: DAG scheduling same-key multi-action routing and Fast-Fail
  assert.equal(report.s1DagSchedule.stateLoop.passRatePct, 100);
  assert.ok(report.s1DagSchedule.stateLoop.sameKeyDisambiguatedHits >= 2);
  assert.ok(report.s1DagSchedule.stateLoop.fastFailRejects >= 2);

  // S2: Dirty-data cleaning conservation and long-tail in-place hot-upgrade
  assert.equal(report.s2MessyDataCleaning.stateLoop.passRatePct, 100);
  assert.equal(report.s2MessyDataCleaning.stateLoop.fallbackSupersedeTriggered, true);
  assert.equal(report.s2MessyDataCleaning.stateLoop.postUpgradeZeroTokenHits, 4);

  // S3: IAM SoD, anti-self-lockout, Outbox 1-second Undo compensation, and Z3 SoD anti-relaxation
  assert.equal(report.s3IamSodFirewall.stateLoop.passRatePct, 100);
  assert.equal(report.s3IamSodFirewall.stateLoop.undoFirewallCompensationVerified, true);
  if (report.s3IamSodFirewall.stateLoop.z3SodRelaxationBlocked !== null) {
    assert.equal(report.s3IamSodFirewall.stateLoop.z3SodRelaxationBlocked, true);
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
