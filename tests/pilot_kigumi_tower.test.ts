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

test('木構疊塔 KIGUMI TOWER：導師指導實習生全閉環（Z3 v1->v2 演化、口述心法、CaMeL 防暗黑注入、0-Token 結晶、e-Process 轉正與可玩 HTML 輸出）', async () => {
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

      // Act 1: 菜鳥實習生首次嘗試必撞 Z3 牆並自癒
      assert.equal(report.rookieBuild.tx.status, 'committed');
      assert.equal(report.rookieBuild.attempts, 2);
      assert.ok(report.rookieBuild.distilledLesson);

      // Act 2: 導師口述 3 條心法 + 臨摹 3 筆通過 + CaMeL 攔截 1 筆暗黑手遊提示詞注入
      assert.equal(report.mentorCoaching.oralLessons.length, 3);
      assert.equal(report.mentorCoaching.exemplarReport.acceptedExemplarIds.length, 3);
      assert.equal(report.mentorCoaching.exemplarReport.rejectedExemplars.length, 1);
      assert.equal(
        report.mentorCoaching.exemplarReport.rejectedExemplars[0].code,
        'E_EPISTEMIC_TAINT_VIOLATION',
      );

      // Act 2: Z3 規格熱升級 v1 -> v2 tighten 通過，舊菜鳥自癒筆記自動歸檔、3 條導師口述心法保留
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

      // Act 3: 建築 4 階調校第 4 階自動命中 0-Token 結晶 Action，技能包經 e-Process 自動轉正為 active
      assert.equal(report.tierTuningRoutes.length, 4);
      assert.equal(report.tierTuningRoutes[3].route, 'crystallized_action');
      assert.equal(report.tierTuningRoutes[3].tokensUsed, 0);
      assert.equal(report.veteranFeelBuild.attempts, 1);
      assert.equal(report.skillPromotedToActive, true);

      // Outbox 產出完整可玩 HTML（含菜鳥版 vs 導師版即時切換與零暗黑注入外洩）
      assert.ok(report.outputHtmlPath);
      const html = await readFile(report.outputHtmlPath, 'utf8');
      assert.equal(html.includes('木構疊塔 KIGUMI TOWER'), true);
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
