import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runLanguageEvolutionWindTunnel } from '../src/sandbox/alang-relay-sandbox.ts';

test('State-Loop × A-Lang 多棒接力寫書、跨班次工程交接與語言演化風洞沙盒', async () => {
  const rep = await runLanguageEvolutionWindTunnel();

  // 1. 5 棒寫書接力：純 MD 漏放 3 次漂移，StateKernel + .alang world 100% 攔截並自我修復，0 漂移且更省 bytes
  assert.equal(rep.novelRelay.hops, 5);
  assert.equal(rep.novelRelay.mdOnlyDriftsEscaped, 3);
  assert.equal(rep.novelRelay.alangDriftsEscaped, 0);
  assert.equal(rep.novelRelay.alangDriftsIntercepted, 3);
  assert.equal(rep.novelRelay.alangSelfHealsSucceeded, 3);
  assert.ok(
    rep.novelRelay.contextReductionPct > 50,
    `expected >50% context reduction vs accumulated MD, got ${rep.novelRelay.contextReductionPct}%`,
  );
  assert.ok(
    rep.novelRelay.crystallizedActionsCount >= 1,
    `expected >=1 crystallized 0-token action, got ${rep.novelRelay.crystallizedActionsCount}`,
  );
  assert.equal(rep.novelRelay.rollbackVerified, true);

  // 2. 5 班次工程交接：混合 world + memory 100% 保留口述政策與數值紅線
  assert.equal(rep.engineeringShift.shifts, 5);
  assert.equal(rep.engineeringShift.oralPoliciesRetained, rep.engineeringShift.oralPoliciesTotal);
  assert.equal(rep.engineeringShift.numericRedlinesVerified, true);

  // 3. 外迴圈語法摩擦探測：5 種 Claude 報告直覺寫法 100% 一次通過
  assert.equal(rep.naturalIdioms.passedFirstTry, rep.naturalIdioms.total);
  assert.equal(rep.naturalIdioms.passRatePct, 100);
});
