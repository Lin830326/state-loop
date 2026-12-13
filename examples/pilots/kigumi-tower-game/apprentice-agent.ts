import type { KernelPlanner } from '../../../src/index.ts';
import type { KigumiGameState } from './types.ts';

/**
 * 內部實習生 Agent（Apprentice Planner）：
 * 它的決策完全真實依賴 `ctx.kernelContext` 裡是否收到了導師指導（manual_note / apprenticeship / activeSkills）：
 *   - 【未受指導的菜鳥期】：憑直覺把速度調超快、容錯超窄、亂塞霓虹紫光、沒頓幀沒音效 → 先撞 Z3 規則牆，再自癒成「勉強過關但很無聊」的 v1 菜鳥版。
 *   - 【受導師指導後的成長期】：讀到導師口述心法與臨摹技能包後，第一發就直接寫出溫潤手感、48ms 頓幀、五聲音階音效、零霓虹紫光與順滑階梯難度。
 */
export function createApprenticeFeelPlanner(): KernelPlanner<KigumiGameState> {
  return async (ctx) => {
    const lessons = ctx.kernelContext.veteranLessons;
    const skills = ctx.kernelContext.activeSkills ?? [];

    const hasMentorOral = lessons.some((l) => l.kind === 'manual_note');
    const hasApprenticeship = lessons.some((l) => l.kind === 'apprenticeship');
    const hasCraftSkill = skills.some((s) => s.name === 'kigumi_craft_mentor_pack');
    const isMentored = hasMentorOral && (hasApprenticeship || hasCraftSkill);

    // 階段 A：受導師指導後的老員工直覺（零撞牆一次到位！）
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

    // 階段 B：菜鳥期 Attempt 1 — 典型的未受指導新手錯誤（速度太快、容錯太苛、廉價霓虹紫光）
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

    // 階段 C：菜鳥撞到 Z3 牆壁後的自癒修補（勉強壓在 v1 及格邊緣，但完全沒手感、沒音效、沒粒子）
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
 * 建築樓層難度微調純轉換（固定結構、可被 StateKernel 自動觀察重複 3 次後結晶成 0-Token Action！）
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
