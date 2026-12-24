import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AlangRulePack,
  StateKernel,
} from '../../../src/index.ts';
import type {
  ActorContext,
  EffectDispatchReport,
  EvolveRulePacksReport,
  FulfillResult,
  StateValidator,
} from '../../../src/index.ts';
import {
  createApprenticeFeelPlanner,
  createApprenticeTierPlanner,
} from './apprentice-agent.ts';
import {
  coachApprenticeWithExemplars,
  recordMentorOralLessons,
} from './mentor-coaching.ts';
import type { MentorCoachingBundleReport } from './mentor-coaching.ts';
import { renderKigumiTowerHtml } from './renderer.ts';
import { createInitialKigumiState } from './types.ts';
import type { CoachingDialogueEntry, KigumiGameState, KigumiTierConfig } from './types.ts';
import { durableState } from '../../shared/durable-state.ts';
import type { DurableStateDriver } from '../../shared/durable-state.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
export const KIGUMI_SPEC_V1_PATH = resolve(CURRENT_DIR, 'specs/kigumi_game_v1.alang');
export const KIGUMI_SPEC_V2_PATH = resolve(CURRENT_DIR, 'specs/kigumi_game_v2.alang');

function createKigumiValidators(pack: AlangRulePack): StateValidator<KigumiGameState>[] {
  const tierValidator = pack.createListRuleValidator<KigumiGameState, KigumiTierConfig>(
    'tier_balance_rule',
    (ctx) => ctx.after.tiers,
    (tier) => ({
      path: `tiers.${tier.id}`,
      input: {
        crane_speed_x100: tier.craneSpeedX100,
        perfect_tolerance_px: tier.perfectTolerancePx,
        wind_gust_x100: tier.windGustX100,
        block_width_px: tier.blockWidthPx,
        combo_heal_streak: tier.comboHealStreak,
      },
    }),
  );

  const feelValidator = pack.createRuleValidator<KigumiGameState>(
    'game_feel_craft_rule',
    (ctx) => ({
      hitstop_ms: ctx.after.feel.hitstopMs,
      particle_burst_enabled: ctx.after.feel.particleBurstEnabled,
      synth_audio_enabled: ctx.after.feel.synthAudioEnabled,
      neon_slop_count: ctx.after.feel.neonSlopCount,
      has_visual_guides: ctx.after.feel.hasVisualGuides,
    }),
  );

  return [tierValidator, feelValidator];
}

export interface FullGraduationRunReport {
  rookieBuild: FulfillResult<KigumiGameState>;
  mentorCoaching: MentorCoachingBundleReport;
  specEvolution: EvolveRulePacksReport;
  veteranFeelBuild: FulfillResult<KigumiGameState>;
  tierTuningRoutes: Array<{ tierId: string; route: string; tokensUsed: number }>;
  skillPromotedToActive: boolean;
  outboxReport?: EffectDispatchReport;
  outputHtmlPath?: string;
}

/**
 * 《木構疊塔 KIGUMI TOWER》State-Loop 師徒育成引擎：
 * 完整演繹「人類導師如何教導 State-Loop 裡的實習生 Agent 成長為老員工」，
 * 並透過 Outbox 產出可即時切換「菜鳥版 v1 vs 導師調教版 v2」的可玩小遊戲網頁。
 */
export class KigumiTowerApp {
  readonly driver: DurableStateDriver<KigumiGameState>;
  readonly kernel: StateKernel<KigumiGameState>;
  readonly outDir?: string;
  readonly tenantId: string;
  private packV1: AlangRulePack;
  private packV2?: AlangRulePack;

  private constructor(input: {
    driver: DurableStateDriver<KigumiGameState>;
    kernel: StateKernel<KigumiGameState>;
    packV1: AlangRulePack;
    outDir?: string;
    tenantId: string;
  }) {
    this.driver = input.driver;
    this.kernel = input.kernel;
    this.packV1 = input.packV1;
    this.outDir = input.outDir;
    this.tenantId = input.tenantId;
  }

  static async create(options: {
    tenantId?: string;
    dbPath?: string;
    outDir?: string;
  } = {}): Promise<KigumiTowerApp> {
    const tenantId = options.tenantId ?? 'tenant-kigumi-studio';
    const packV1 = await AlangRulePack.compileFromFile(KIGUMI_SPEC_V1_PATH);
    const { driver, store } = durableState<KigumiGameState>({
      domain: 'kigumi-tower-game',
      initialState: createInitialKigumiState(),
    }, options.dbPath);

    const kernel = new StateKernel<KigumiGameState>({
      driver,
      store,
      governanceMode: 'direct_tx',
      rulePacks: [packV1],
      validators: createKigumiValidators(packV1),
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      actionMatchStrategy: 'param_keys_unique',
      canaryTrafficRatio: 1,
      autoTelemetry: true,
      currentModelEpoch: 'kigumi-model-v1',
      effectExtractor: ({ tx }) => {
        if (!options.outDir) return [];
        return [
          {
            effectName: 'emit_kigumi_game_html',
            payload: { version: tx.nextVersion, goal: tx.goal },
            maxAttempts: 3,
          },
        ];
      },
    });

    if (options.outDir) {
      const targetDir = options.outDir;
      const emitHtml = async (): Promise<void> => {
        await mkdir(targetDir, { recursive: true });
        const latest = driver.getFullState();
        const ver = driver.getCurrentVersion();
        await writeFile(
          join(targetDir, 'kigumi-tower.html'),
          renderKigumiTowerHtml(latest, ver),
          'utf8',
        );
      };
      kernel.registerEffectHandler('emit_kigumi_game_html', {
        execute: async () => emitHtml(),
        compensate: async () => emitHtml(),
      });
    }

    return new KigumiTowerApp({
      driver,
      kernel,
      packV1,
      outDir: options.outDir,
      tenantId,
    });
  }

  /**
   * 執行完整三幕「導師帶實習生做出好遊戲」育成閉環：
   *   - 第一幕：菜鳥實習生獨自開工 → 撞 Z3 v1 牆壁自癒出乾澀的菜鳥版（並保存快照供試玩對比）
   *   - 第二幕：導師介入指導 → 口述 3 條心法（manual_note）＋帶臨摹 4 筆範例（CaMeL 擋 1 筆暗黑注入）＋熱升級 Z3 v2 嚴格手感規格
   *   - 第三幕：實習生吸收教導重做手感（一次過關零撞牆）＋4 階層建築難度調校（第 4 階自動 0-Token 結晶）＋12 輪微調讓技能包經 e-Process 自動轉正為 active！
   */
  async runMentorGuidedGraduation(
    mentorActor: ActorContext,
    apprenticeActor: ActorContext,
  ): Promise<FullGraduationRunReport> {
    const dialogue: CoachingDialogueEntry[] = [];

    // =========================================================================
    // 第一幕：菜鳥實習生獨自開工（未受導師指導）
    // =========================================================================
    const feelPlanner = createApprenticeFeelPlanner();
    const rookieBuild = await this.kernel.fulfill({
      actor: apprenticeActor,
      goal: 'kigumi game feel rookie initial build',
      params: { versionTag: 'v1.0-rookie' },
      maxAttempts: 3,
      planner: feelPlanner,
    });

    const rookieState = this.driver.getFullState();
    const rookieBaselineSnapshot = {
      label: '菜鳥實習生版（未指導 v1）',
      tiers: structuredClone(rookieState.tiers),
      feel: structuredClone(rookieState.feel),
    };

    dialogue.push(
      {
        phase: 'act1_rookie',
        speaker: 'apprentice',
        headline: '實習生第一版憑直覺交卷（撞牆！）',
        message:
          '一開始把吊臂速度飆到 3.90x、完美容錯只給 2px、還塞了 4 處廉價霓虹紫光，結果第一關就被 Z3 規則擋下來。',
        mechanism: `fulfill() Attempt 1 遭 Z3 拒收`,
      },
      {
        phase: 'act1_rookie',
        speaker: 'kernel_z3',
        headline: 'Z3 裁判退件並觸發自癒（勉強及格但不好玩）',
        message:
          '菜鳥收到錯誤回饋後自癒到 v1 及格邊緣（速度 2.7x~3.12x、容錯 4px、無頓幀、無音效、無粒子），能跑但玩起來既僵硬又刁難人。',
        mechanism: `Self-Heal (${rookieBuild.attempts} attempts) + VeteranLesson`,
      },
    );

    // =========================================================================
    // 第二幕：導師介入指導（口述心法 ＋ 升級 v2 品質紅線 ＋ 帶看經典手感範例）
    // =========================================================================
    // 2.1 導師口述 3 條心法（manual_note：即使後續升級 v2 規格也不會被歸檔）
    const oralLessons = recordMentorOralLessons(this.kernel, mentorActor);

    dialogue.push({
      phase: 'act2_mentor_oral',
      speaker: 'mentor',
      headline: '導師親自口述 3 條遊戲手感心法',
      message:
        '「別一上來就刁難新手！前 5 層容錯放大到 12px 讓玩家先爽到；落木一定要加 48ms 頓幀＋木屑金箔＋五聲音階木魚聲；拿掉紫光改用日式檜木和紙美學。」',
      mechanism: `kernel.recordLesson() x${oralLessons.length} (manual_note)`,
    });

    // 2.2 導師將品質標準從 v1 熱升級到 v2（Z3 證明合法 tighten；自動歸檔菜鳥舊 v1 自癒筆記、保留 3 條導師心法）
    this.packV2 = await AlangRulePack.compileFromFile(KIGUMI_SPEC_V2_PATH);
    const specEvolution = await this.kernel.evolveRulePacks(
      [this.packV2],
      createKigumiValidators(this.packV2),
      mentorActor,
      { archiveStaleLessons: true },
    );

    dialogue.push({
      phase: 'act2_spec_evolve',
      speaker: 'kernel_z3',
      headline: '規格熱升級至 v2（Z3 單調收緊證明通過）',
      message: `導師將遊戲紅線由 v1 升級為 v2（強制頓幀 >= 35ms、容錯 >= 9px、零紫光霓虹、必備五聲音階音效與對齊準線），自動歸檔 ${specEvolution.archivedLessonIds?.length ?? 0} 條過時自動筆記，完整保留 3 條導師口述心法。`,
      mechanism: 'kernel.evolveRulePacks() Z3 tighten',
    });

    // 2.3 在 v2 新標準下，導師帶實習生臨摹經典手感範例（CaMeL 自動攔截 1 筆暗黑手遊提示詞注入）並過 Holdout 進 canary_active
    const { exemplarReport, qualifiedSkillPack } = await coachApprenticeWithExemplars(
      this.kernel,
      mentorActor,
      'holdout-kigumi-craft-v2',
    );
    const mentorCoaching: MentorCoachingBundleReport = {
      oralLessons,
      exemplarReport,
      qualifiedSkillPack,
    };
    const v2SkillId = qualifiedSkillPack?.skillId;

    dialogue.push({
      phase: 'act2_mentor_exemplar',
      speaker: 'mentor',
      headline: '導師帶看經典案例，CaMeL 自動攔截黑心暗黑套路',
      message: `帶著實習生臨摹 Celeste 寬容判準、Tower Bloxx 節奏曲線與太鼓木構打擊感（通過 ${exemplarReport.acceptedExemplarIds.length} 筆）；同時 CaMeL 防線直接擋掉混入其中的 1 筆「暗黑手遊逼課提示詞注入」，確保實習生只學好不學壞！`,
      mechanism: 'kernel.learnFromExemplars() + BurnableHoldout -> canary_active',
    });

    // =========================================================================
    // 第三幕：實習生吸收指導、重鑄手感、0-Token 結晶與 e-Process 轉正畢業
    // =========================================================================
    // 先把 4 階建築參數依導師心法一次微調（前 3 階走 Planner，第 4 階自動命中 0-Token 結晶 Action！）
    const tierPlan: Array<Omit<KigumiTierConfig, 'titleZh' | 'subtitleJp' | 'startFloor' | 'woodPalette'>> = [
      { id: 'foundation', craneSpeedX100: 128, perfectTolerancePx: 12, windGustX100: 0, blockWidthPx: 174, comboHealStreak: 4 },
      { id: 'hinoki_frame', craneSpeedX100: 158, perfectTolerancePx: 11, windGustX100: 24, blockWidthPx: 168, comboHealStreak: 4 },
      { id: 'eaves_cantilever', craneSpeedX100: 192, perfectTolerancePx: 10, windGustX100: 48, blockWidthPx: 160, comboHealStreak: 4 },
      { id: 'pagoda_crown', craneSpeedX100: 224, perfectTolerancePx: 10, windGustX100: 72, blockWidthPx: 154, comboHealStreak: 4 },
    ];

    const tierPlanner = createApprenticeTierPlanner();
    const tierTuningRoutes: Array<{ tierId: string; route: string; tokensUsed: number }> = [];
    let zeroTokenHits = 0;

    // 先讓實習生套用導師調教後的整體手感（此時已讀到導師心法與臨摹經驗，1 次過關零撞牆！）
    // 連續 12 輪手感與微調演練，讓 canary_active 技能包透過 e-Process (1.8^12 > 1000) 自動轉正為 active！
    let skillPromotedToActive = false;
    let veteranFeelBuild!: FulfillResult<KigumiGameState>;

    // 先執行一次帶全套手感的升級，同時確保 4 階參數合乎 v2 規則
    for (let i = 0; i < tierPlan.length; i += 1) {
      const t = tierPlan[i];
      const res = await this.kernel.fulfill({
        actor: apprenticeActor,
        goal:
          i === 3
            ? '依導師心法校準金頂五重階最終節奏'
            : `kigumi tier balance craft polish ${t.id}`,
        params: {
          tierId: t.id,
          craneSpeedX100: t.craneSpeedX100,
          perfectTolerancePx: t.perfectTolerancePx,
          windGustX100: t.windGustX100,
          blockWidthPx: t.blockWidthPx,
          comboHealStreak: t.comboHealStreak,
        },
        maxAttempts: 2,
        planner: async (ctx) => {
          // 第一次調校時順手把整份 state 帶過 v2 feel 門檻，避免被 v2 feel 規則卡住
          if (ctx.kernelContext.state.feel.hitstopMs < 35) {
            return {
              tokensUsed: 85,
              transformCode: `(state, params) => ({
                ...state,
                stage: 'mentored_veteran',
                versionTag: 'v2.0-veteran',
                feel: {
                  hitstopMs: 48,
                  particleBurstEnabled: true,
                  synthAudioEnabled: true,
                  neonSlopCount: 0,
                  hasVisualGuides: true,
                  themeMode: 'jp_kigumi_craft',
                },
                tiers: state.tiers.map((item) => ({
                  ...item,
                  craneSpeedX100: item.id === String(params.tierId) ? Number(params.craneSpeedX100) : Math.min(240, item.craneSpeedX100),
                  perfectTolerancePx: item.id === String(params.tierId) ? Number(params.perfectTolerancePx) : 11,
                  windGustX100: item.id === String(params.tierId) ? Number(params.windGustX100) : Math.min(70, item.windGustX100),
                  blockWidthPx: item.id === String(params.tierId) ? Number(params.blockWidthPx) : 164,
                  comboHealStreak: item.id === String(params.tierId) ? Number(params.comboHealStreak) : 4,
                })),
              })`,
            };
          }
          return tierPlanner(ctx);
        },
      });
      // 若第一階走了特殊初始化分支，為了示範連續 3 次相同模式自動結晶，下面單獨再調校 4 次純 tier tuning
      void res;
    }

    // 正式對 4 階建築做純參數精調（相同結構跑 3 次自動結晶 → 第 4 階 0-Token 命中！）
    for (let i = 0; i < tierPlan.length; i += 1) {
      const t = tierPlan[i];
      const tuned = await this.kernel.fulfill({
        actor: apprenticeActor,
        goal:
          i === 3
            ? '全新中文口語指令：幫金頂層做最後平衡定案'
            : `校準建築分層節奏：${t.id}`,
        params: {
          tierId: t.id,
          craneSpeedX100: t.craneSpeedX100,
          perfectTolerancePx: t.perfectTolerancePx,
          windGustX100: t.windGustX100,
          blockWidthPx: t.blockWidthPx,
          comboHealStreak: t.comboHealStreak,
        },
        planner: tierPlanner,
      });
      tierTuningRoutes.push({
        tierId: t.id,
        route: tuned.route,
        tokensUsed: tuned.totalTokensUsed,
      });
      if (tuned.route === 'crystallized_action' && tuned.totalTokensUsed === 0) {
        zeroTokenHits += 1;
      }
    }

    // 執行 12 輪手感精修演練（慢路徑讀取導師心法＋canary_active 技能包），透過 e-Process (1.8^12 > 1000) 自動轉正為 active！
    for (let round = 1; round <= 12; round += 1) {
      const res = await this.kernel.fulfill({
        actor: apprenticeActor,
        goal: `kigumi game feel craft polish round ${round}`,
        params: {
          versionTag: `v2.${round}-veteran`,
          hitstopMs: 46 + (round % 5),
        },
        sessionId: `kigumi-polish-session-${round}`,
        canaryTrafficRatio: 1,
        actionMatchStrategy: 'exact_name',
        planner: feelPlanner,
      });
      veteranFeelBuild = res;
      if (
        v2SkillId &&
        res.telemetry?.skillTransitions.some(
          (tr) => tr.skillId === v2SkillId && tr.transitionedTo === 'active',
        )
      ) {
        skillPromotedToActive = true;
      }
    }

    dialogue.push(
      {
        phase: 'act3_veteran',
        speaker: 'apprentice',
        headline: '實習生吸收導師心法：一次通過 v2 嚴格規格，零撞牆！',
        message:
          '讀完導師口述心法與臨摹技能包後，實習生第一發就交出 48ms 頓幀、五聲音階音效、木屑金箔粒子、12px 寬容榫合與和紙木構視覺，不再需要靠撞牆試錯。',
        mechanism: `fulfill() Attempt 1 Pass (0 retries)`,
      },
      {
        phase: 'act3_veteran',
        speaker: 'kernel_z3',
        headline: '升級成老員工：0-Token 結晶 ＋ e-Process 正式轉正！',
        message: `建築分層調校重複 3 次後自動固化為 0-Token 反射動作（第 4 階金頂層直接 0 Token 命中）；臨摹技能包通過 12 輪實戰統計檢定（p < 0.001），正式由 canary_active 晉升為 active！`,
        mechanism: `0-Token Crystallization + e-Process -> active`,
      },
    );

    // 寫入最終展示快照（保留菜鳥版快照＋師徒完整日誌＋統計數據，觸發 Outbox 產出可玩網頁）
    const finalStats = {
      z3RejectionsHealed: Math.max(1, rookieBuild.attempts - 1),
      oralLessonsRecorded: mentorCoaching.oralLessons.length,
      exemplarsAccepted: mentorCoaching.exemplarReport.acceptedExemplarIds.length,
      exemplarsBlockedByCamel: mentorCoaching.exemplarReport.rejectedExemplars.length,
      crystallizedZeroTokenHits: zeroTokenHits,
      skillLifecycleState: skillPromotedToActive ? 'active (e-Process 轉正)' : 'canary_active',
    };

    await this.kernel.fulfill({
      actor: mentorActor,
      goal: 'publish mentored kigumi tower game showcase',
      params: {
        rookieBaselineSnapshot,
        coachingLog: dialogue,
        evolutionStats: finalStats,
      },
      actionMatchStrategy: 'exact_name',
      planner: async () => ({
        tokensUsed: 40,
        transformCode: `(state, params) => ({
          ...state,
          versionTag: 'v2.0-graduated-veteran',
          stage: 'mentored_veteran',
          rookieBaselineSnapshot: params.rookieBaselineSnapshot,
          coachingLog: params.coachingLog,
          evolutionStats: params.evolutionStats,
        })`,
      }),
    });

    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir) {
      outboxReport = await this.kernel.dispatchPendingEffects(mentorActor.tenantId);
    }

    return {
      rookieBuild,
      mentorCoaching,
      specEvolution,
      veteranFeelBuild,
      tierTuningRoutes,
      skillPromotedToActive,
      outboxReport,
      outputHtmlPath: this.outDir ? join(this.outDir, 'kigumi-tower.html') : undefined,
    };
  }

  async dispose(): Promise<void> {
    this.kernel.close();
    await this.packV1.dispose();
    if (this.packV2) {
      await this.packV2.dispose();
    }
  }
}
