import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { runV4GroundedPipelineDemo } from '../examples/pilots/v4-grounded-pipeline/demo.ts';
import { shutdownSSIRuntimePool } from '../src/index.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

test('v4 端到端整合 Pilot：PR 1 批次實證自癒 → PR 2 外部驗真與跨重啟 Outbox Canary 晉升 → PR 3 跨領域技能降格遷移', async () => {
  const report = await runV4GroundedPipelineDemo();

  // PR 1：15 件產物切 3 批（6/6/3），撞牆一次自癒並沉澱 VeteranLesson
  assert.equal(report.groundedAttempts, 2);
  assert.equal(report.groundedBatchCount, 3);
  assert.equal(report.groundedSheetDigestCount, 3);
  assert.equal(report.distilledLessonCode, 'GROUNDED:layout_contact:OVERLAP_DRIFT');

  // PR 2：Tier-2 外部驗真 CLI 正確算出 15 * 90 = 1350；版本化 Outbox 跨重啟 6+6 自動晉升 v2
  assert.equal(report.externalToolScoreSum, 1350);
  assert.equal(report.outboxV1FinalState, 'superseded');
  assert.equal(report.outboxV2FinalState, 'active');

  // PR 3：匯出含 1 支附帶驗真腳本；匯入全新領域強制降格為 candidate（絕非 active）
  assert.equal(report.exportedScriptCount, 1);
  assert.ok(report.importedLessonCount >= 2);
  assert.equal(report.importedCandidateState, 'candidate');
});
