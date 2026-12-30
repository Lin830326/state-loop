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
      `[Act 1 Rookie Kickoff] attempts=${report.rookieBuild.attempts}, route=${report.rookieBuild.route}, distilledLesson=${Boolean(report.rookieBuild.distilledLesson)}`,
    );
    console.log(
      `[Act 2 Mentor Coaching] oralLessons=${report.mentorCoaching.oralLessons.length}, exemplarsAccepted=${report.mentorCoaching.exemplarReport.acceptedExemplarIds.length}/${report.mentorCoaching.exemplarReport.totalExemplars}, CaMeLBlockedDarkPatterns=${report.mentorCoaching.exemplarReport.rejectedExemplars.map((r) => `${r.exemplarId}:${r.code}`).join(', ')}`,
    );
    console.log(
      `[Act 2 Spec Hot-Evolution] v1 -> v2 Z3 tighten passed, archivedStaleLessons=${report.specEvolution.archivedLessonIds?.length ?? 0}`,
    );
    console.log(
      `[Act 3 Veteran Graduation] tierCrystallization=${report.tierTuningRoutes.map((t) => `${t.tierId}:${t.route}(${t.tokensUsed}tok)`).join(' -> ')}`,
    );
    console.log(
      `[Act 3 Statistical Promotion] apprenticeship skill pack auto-promoted via e-Process to active=${report.skillPromotedToActive}`,
    );
    console.log(`[Kigumi Tower] Playable game exported to: ${report.outputHtmlPath}`);
  } finally {
    await app.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
