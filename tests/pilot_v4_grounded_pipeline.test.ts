import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { runV4GroundedPipelineDemo } from '../examples/pilots/v4-grounded-pipeline/demo.ts';
import { shutdownSSIRuntimePool } from '../src/index.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

test('v4 end-to-end integration pilot: PR 1 batch grounded self-healing -> PR 2 attested CLI & cross-restart Outbox Canary promotion -> PR 3 cross-domain skill downgrade import', async () => {
  const report = await runV4GroundedPipelineDemo();

  // PR 1: 15 artifacts split into 3 batches (6/6/3), hit guardrail once, self-heal, and distill VeteranLesson
  assert.equal(report.groundedAttempts, 2);
  assert.equal(report.groundedBatchCount, 3);
  assert.equal(report.groundedSheetDigestCount, 3);
  assert.equal(report.distilledLessonCode, 'GROUNDED:layout_contact:OVERLAP_DRIFT');

  // PR 2: Tier-2 attested external CLI computes 15 * 90 = 1350; versioned Outbox promotes v2 across restart (6+6)
  assert.equal(report.externalToolScoreSum, 1350);
  assert.equal(report.outboxV1FinalState, 'superseded');
  assert.equal(report.outboxV2FinalState, 'active');

  // PR 3: export includes 1 attested script; import into new domain forces downgrade to candidate (never active)
  assert.equal(report.exportedScriptCount, 1);
  assert.ok(report.importedLessonCount >= 2);
  assert.equal(report.importedCandidateState, 'candidate');
});
