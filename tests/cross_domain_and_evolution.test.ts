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

test('內核補強 1（intent_and_param_keys）：同參數鍵反動作精準分流＋反義動詞硬否決絕不誤路由', async () => {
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
    // 1. 先結晶 add_tag（此時系統只有 1 個 {tag} 參數鍵的結晶 Action）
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

    // 2. 接著送入反義動作 "remove tag alpha"：雖然只有 1 個 {tag} Action，反義動詞硬否決必須拒絕誤命中 add_tag！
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

    // 3. 現在 add 與 remove 兩個同參數鍵 {tag} Action 並存，自然語言應各自 0-Token 精準命中且不混淆！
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

test('內核補強 2（autoSupersedeOnFallback）：嚴格超集回歸全過才原地熱升級，破壞舊樣本的偽升級必被拒絕', async () => {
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

  // V1：只認得 YYYY-MM-DD
  const v1Code = `(s, p) => ({ parsed: [...s.parsed, /^\\d{4}-\\d{2}-\\d{2}$/.test(String(p.raw)) ? String(p.raw) : 'BAD'] })`;
  // 偽升級（特化過擬合！只修好斜線格式卻搞壞舊的連字號格式）
  const badSpecializedCode = `(s, p) => ({ parsed: [...s.parsed, String(p.raw).includes('/') ? String(p.raw).replace(/\\//g, '-') : 'BROKEN_OLD'] })`;
  // 真超集 V2（同時相容 YYYY-MM-DD 與 YYYY/MM/DD）
  const trueSupersetCode = `(s, p) => ({ parsed: [...s.parsed, String(p.raw).replace(/\\//g, '-')] })`;

  try {
    // 1. 兩筆 ISO 格式完成 V1 結晶
    for (const raw of ['2026-01-01', '2026-01-02']) {
      const r = await kernel.fulfill({
        actor: TEST_ACTOR,
        goal: 'parse date value',
        params: { raw },
        planner: async () => ({ transformCode: v1Code, tokensUsed: 80 }),
      });
      assert.equal(r.tx.status, 'committed');
    }

    // 2. 遭遇長尾斜線格式，若 Planner 回傳「破壞舊樣本的偽升級碼」：當次可提交但絕不可原地覆蓋舊 Action！
    const resBad = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'parse date value',
      params: { raw: '2026/01/03' },
      planner: async () => ({ transformCode: badSpecializedCode, tokensUsed: 80 }),
    });
    assert.equal(resBad.tx.status, 'committed');
    assert.equal(resBad.route, 'agent_fallback');
    assert.equal(resBad.supersededAction, undefined, '破壞舊樣本的程式碼絕不可通過原地熱升級');

    // 3. 再度遭遇斜線格式，Planner 回傳「嚴格超集 V2」：通過所有舊樣本＋新樣本回歸驗證 -> 原地熱升級成功！
    const resGood = await kernel.fulfill({
      actor: TEST_ACTOR,
      goal: 'parse date value',
      params: { raw: '2026/01/04' },
      planner: async () => ({ transformCode: trueSupersetCode, tokensUsed: 80 }),
    });
    assert.equal(resGood.tx.status, 'committed');
    assert.equal(resGood.route, 'agent_fallback');
    assert.ok(resGood.supersededAction, '嚴格超集新函式應觸發原地熱升級');
    assert.ok(resGood.supersededAction.regressionPassedCount >= 3);

    // 4. 升級後無論舊格式或新格式，全數 0-Token 命中！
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

test('跨領域非算術異質壓力測試組（S1 DAG 排程 ＋ S2 髒資料守恆 ＋ S3 IAM/SoD 防火牆）端到端驗證', async () => {
  const report = await runCrossDomainStressSuite();

  assert.equal(report.totals.totalTasks, 28);
  assert.equal(report.totals.stateLoopPassed, 28);
  assert.equal(report.totals.stateLoopSilentCorruptions, 0);
  assert.ok(report.totals.bareSilentCorruptions >= 12);

  // S1: DAG 排程同鍵多動作路由與 Fast-Fail
  assert.equal(report.s1DagSchedule.stateLoop.passRatePct, 100);
  assert.ok(report.s1DagSchedule.stateLoop.sameKeyDisambiguatedHits >= 2);
  assert.ok(report.s1DagSchedule.stateLoop.fastFailRejects >= 2);

  // S2: 髒資料清洗守恆與長尾原地熱升級
  assert.equal(report.s2MessyDataCleaning.stateLoop.passRatePct, 100);
  assert.equal(report.s2MessyDataCleaning.stateLoop.fallbackSupersedeTriggered, true);
  assert.equal(report.s2MessyDataCleaning.stateLoop.postUpgradeZeroTokenHits, 4);

  // S3: IAM SoD、防自鎖、Outbox 1 秒 Undo 補償還原與 Z3 SoD 防放寬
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
