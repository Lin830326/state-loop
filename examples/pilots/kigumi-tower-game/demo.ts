import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ActorContext } from '../../../src/index.ts';
import { KigumiTowerApp } from './app.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_OUT_DIR = resolve(CURRENT_DIR, 'output');

const MENTOR_ACTOR: ActorContext = {
  userId: 'antigravity-senior-mentor',
  tenantId: 'tenant-kigumi-studio',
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

const APPRENTICE_ACTOR: ActorContext = {
  userId: 'kigumi-intern-agent',
  tenantId: 'tenant-kigumi-studio',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'recipe:promote'],
  rlsScope: {},
};

async function main(): Promise<void> {
  const app = await KigumiTowerApp.create({
    tenantId: MENTOR_ACTOR.tenantId,
    outDir: DEFAULT_OUT_DIR,
  });

  try {
    const report = await app.runMentorGuidedGraduation(MENTOR_ACTOR, APPRENTICE_ACTOR);
    console.log(
      `[Act 1 菜鳥開工] attempts=${report.rookieBuild.attempts}, route=${report.rookieBuild.route}, distilledLesson=${Boolean(report.rookieBuild.distilledLesson)}`,
    );
    console.log(
      `[Act 2 導師指導] 口述心法=${report.mentorCoaching.oralLessons.length} 條, 臨摹通過=${report.mentorCoaching.exemplarReport.acceptedExemplarIds.length}/${report.mentorCoaching.exemplarReport.totalExemplars}, CaMeL攔截暗黑套路=${report.mentorCoaching.exemplarReport.rejectedExemplars.map((r) => `${r.exemplarId}:${r.code}`).join(', ')}`,
    );
    console.log(
      `[Act 2 規格熱升級] v1 -> v2 Z3 tighten 通過, 歸檔舊筆記=${report.specEvolution.archivedLessonIds?.length ?? 0} 條`,
    );
    console.log(
      `[Act 3 老員工畢業] 建築分層結晶=${report.tierTuningRoutes.map((t) => `${t.tierId}:${t.route}(${t.tokensUsed}tok)`).join(' -> ')}`,
    );
    console.log(
      `[Act 3 統計轉正] 臨摹技能包經 e-Process 自動轉正為 active=${report.skillPromotedToActive}`,
    );
    console.log(`[Kigumi Tower] 可玩小遊戲已輸出：${report.outputHtmlPath}`);
  } finally {
    await app.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
