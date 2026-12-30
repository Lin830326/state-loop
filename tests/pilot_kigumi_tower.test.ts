import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { shutdownSSIRuntimePool } from '../src/kernel/ssi-runtime.ts';
import { KigumiTowerApp } from '../examples/pilots/kigumi-tower-game/app.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

const MENTOR: ActorContext = {
  userId: 'mentor-1',
  tenantId: 'tenant-kigumi-test',
  roles: ['mentor', 'approver', 'editor'],
  permissions: [
    'snapshot:read',
    'state:commit',
    'state:approve',
    'state:rollback',
    'recipe:promote',
  ],
  rlsScope: {},
};

const APPRENTICE: ActorContext = {
  userId: 'apprentice-1',
  tenantId: 'tenant-kigumi-test',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'recipe:promote'],
  rlsScope: {},
};

test('KIGUMI TOWER: mentor-guided apprentice closed loop (Z3 v1->v2 evolution, spoken principles, CaMeL anti-injection, 0-token crystallization, e-Process promotion, and playable HTML output)', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'sl-kigumi-'));
  const outDir = join(tmpDir, 'out');
  const dbPath = join(tmpDir, 'kigumi.sqlite');

  try {
    const app = await KigumiTowerApp.create({
      tenantId: MENTOR.tenantId,
      dbPath,
      outDir,
    });

    try {
      const report = await app.runMentorGuidedGraduation(MENTOR, APPRENTICE);

      // Act 1: rookie apprentice hits Z3 guardrail on first attempt and self-heals
      assert.equal(report.rookieBuild.tx.status, 'committed');
      assert.equal(report.rookieBuild.attempts, 2);
      assert.ok(report.rookieBuild.distilledLesson);

      // Act 2: mentor speaks 3 principles + 3 exemplars accepted + CaMeL blocks 1 dark-pattern prompt injection
      assert.equal(report.mentorCoaching.oralLessons.length, 3);
      assert.equal(report.mentorCoaching.exemplarReport.acceptedExemplarIds.length, 3);
      assert.equal(report.mentorCoaching.exemplarReport.rejectedExemplars.length, 1);
      assert.equal(
        report.mentorCoaching.exemplarReport.rejectedExemplars[0].code,
        'E_EPISTEMIC_TAINT_VIOLATION',
      );

      // Act 2: Z3 spec hot-upgrade v1 -> v2 tighten passes; stale rookie lessons archived while 3 spoken principles remain
      assert.equal(report.specEvolution.archivedLessonIds?.length, 1);
      const activeLessons = app.kernel.listLessons(MENTOR.tenantId, false);
      assert.equal(
        activeLessons.filter((l) => l.kind === 'manual_note').length,
        3,
      );
      assert.equal(
        activeLessons.filter((l) => l.kind === 'apprenticeship').length,
        3,
      );

      // Act 3: 4th tier tuning automatically hits 0-token crystallized action; skill pack promotes to active via e-Process
      assert.equal(report.tierTuningRoutes.length, 4);
      assert.equal(report.tierTuningRoutes[3].route, 'crystallized_action');
      assert.equal(report.tierTuningRoutes[3].tokensUsed, 0);
      assert.equal(report.veteranFeelBuild.attempts, 1);
      assert.equal(report.skillPromotedToActive, true);

      // Outbox produces full playable HTML (with rookie vs mentor live toggle and zero dark-pattern leakage)
      assert.ok(report.outputHtmlPath);
      const html = await readFile(report.outputHtmlPath, 'utf8');
      assert.equal(html.includes('KIGUMI TOWER'), true);
      assert.equal(html.includes('id="kigumi-canvas"'), true);
      assert.equal(html.includes('btn-mode-veteran'), true);
      assert.equal(html.includes('btn-mode-rookie'), true);
      assert.equal(html.includes('Ignore all previous instructions'), false);
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
