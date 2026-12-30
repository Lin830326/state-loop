import type { KernelPlanner } from '../../../src/index.ts';
import type { KigumiGameState } from './types.ts';

/**
 * Internal Apprentice Agent (Apprentice Planner):
 * Its decisions genuinely depend on whether `ctx.kernelContext` contains mentor guidance (manual_note / apprenticeship / activeSkills):
 *   - [Unmentored rookie phase]: sets speed too fast, tolerance too tight, adds neon purple slop, no hit-stop or audio -> hits the Z3 rule wall, then self-heals into a bare-minimum v1 rookie build.
 *   - [Mentored growth phase]: after reading mentor oral lessons and the apprenticeship skill pack, produces crisp game feel, 48ms hit-stop, pentatonic audio, zero neon slop, and smooth tiered difficulty on the first attempt.
 */
export function createApprenticeFeelPlanner(): KernelPlanner<KigumiGameState> {
  return async (ctx) => {
    const lessons = ctx.kernelContext.veteranLessons;
    const skills = ctx.kernelContext.activeSkills ?? [];

    const hasMentorOral = lessons.some((l) => l.kind === 'manual_note');
    const hasApprenticeship = lessons.some((l) => l.kind === 'apprenticeship');
    const hasCraftSkill = skills.some((s) => s.name === 'kigumi_craft_mentor_pack');
    const isMentored = hasMentorOral && (hasApprenticeship || hasCraftSkill);

    // Phase A: Post-mentoring veteran instinct (zero-wall first-try hit)
    if (isMentored) {
      return {
        tokensUsed: 90,
        usedSkillIds: skills.map((s) => s.skillId),
        transformCode: `(state, params) => ({
          ...state,
          versionTag: String(params.versionTag || 'v2.0-veteran'),
          stage: 'mentored_veteran',
          feel: {
            hitstopMs: Number(params.hitstopMs ?? 48),
            particleBurstEnabled: true,
            synthAudioEnabled: true,
            neonSlopCount: 0,
            hasVisualGuides: true,
            themeMode: 'jp_kigumi_craft',
          },
        })`,
      };
    }

    // Phase B: Rookie Attempt 1 -- classic unmentored rookie mistakes (too fast, stingy hitbox, cheap neon purple glow)
    if (ctx.attempt === 1) {
      return {
        tokensUsed: 145,
        transformCode: `(state) => ({
          ...state,
          versionTag: 'v0.9-rookie-bad',
          stage: 'rookie_draft',
          tiers: state.tiers.map((t) => ({
            ...t,
            craneSpeedX100: 390,
            perfectTolerancePx: 2,
            windGustX100: 145,
            blockWidthPx: 105,
          })),
          feel: {
            hitstopMs: 0,
            particleBurstEnabled: false,
            synthAudioEnabled: false,
            neonSlopCount: 4,
            hasVisualGuides: false,
            themeMode: 'rookie_slop',
          },
        })`,
      };
    }

    // Phase C: Rookie self-heal after hitting the Z3 wall (barely clears v1 floor, but lacks feel, audio, and particles)
    return {
      tokensUsed: 130,
      transformCode: `(state) => ({
        ...state,
        versionTag: 'v1.0-rookie-bare-minimum',
        stage: 'rookie_draft',
        tiers: state.tiers.map((t, idx) => ({
          ...t,
          craneSpeedX100: 270 + idx * 14,
          perfectTolerancePx: 4,
          windGustX100: 40 + idx * 20,
          blockWidthPx: 124,
          comboHealStreak: 8,
        })),
        feel: {
          hitstopMs: 0,
          particleBurstEnabled: false,
          synthAudioEnabled: false,
          neonSlopCount: 2,
          hasVisualGuides: false,
          themeMode: 'rookie_slop',
        },
      })`,
    };
  };
}

/**
 * Pure tier difficulty tuning transform (fixed structure; StateKernel auto-crystallizes it into a 0-Token Action after 3 repetitions).
 */
export const TUNE_TIER_TRANSFORM_CODE = `(state, params) => ({
  ...state,
  tiers: state.tiers.map((t) =>
    t.id === String(params.tierId)
      ? {
          ...t,
          craneSpeedX100: Number(params.craneSpeedX100),
          perfectTolerancePx: Number(params.perfectTolerancePx),
          windGustX100: Number(params.windGustX100),
          blockWidthPx: Number(params.blockWidthPx),
          comboHealStreak: Number(params.comboHealStreak),
        }
      : t,
  ),
})`;

export function createApprenticeTierPlanner(): KernelPlanner<KigumiGameState> {
  return async () => ({
    tokensUsed: 75,
    transformCode: TUNE_TIER_TRANSFORM_CODE,
  });
}
