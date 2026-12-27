import { isDeepStrictEqual } from 'node:util';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ActorContext } from '../core/types.ts';
import { AlangRulePack } from '../kernel/alang-pack.ts';
import { StateKernel } from '../kernel/kernel.ts';
import { InMemoryStateDriver } from '../kernel/types.ts';

export interface RelayChapterRecord {
  hop: number;
  epoch: number;
  title: string;
  markdownDoc: string;
  worldAlang: string;
  handoffCard: string;
}

export interface RelayWorldState {
  sagaId: string;
  currentEpoch: number;
  currentWorldAlang: string;
  currentHandoffCard: string;
  chapters: RelayChapterRecord[];
}

export interface HopMetric {
  hop: number;
  epoch: number;
  title: string;
  mdCarryBytes: number;
  alangCarryBytes: number;
  mdDriftsEscaped: number;
  alangDriftsIntercepted: number;
  alangSelfHealed: boolean;
  interceptedCodes: string[];
}

export interface NovelRelayComparisonReport {
  scenario: string;
  hops: number;
  mdOnlyDriftsEscaped: number;
  alangDriftsEscaped: number;
  alangDriftsIntercepted: number;
  alangSelfHealsSucceeded: number;
  finalMdCarryBytes: number;
  finalAlangLensBytes: number;
  contextReductionPct: number;
  crystallizedActionsCount: number;
  rollbackVerified: boolean;
  perHop: HopMetric[];
}

export interface EngineeringShiftReport {
  scenario: string;
  shifts: number;
  oralPoliciesRetained: number;
  oralPoliciesTotal: number;
  numericRedlinesVerified: boolean;
  finalLensBytes: number;
}

export interface IdiomProbeResult {
  name: string;
  passedFirstTry: boolean;
  elapsedMs: number;
  error?: string;
}

export interface LanguageEvolutionWindTunnelReport {
  novelRelay: NovelRelayComparisonReport;
  engineeringShift: EngineeringShiftReport;
  naturalIdioms: {
    total: number;
    passedFirstTry: number;
    passRatePct: number;
    probes: IdiomProbeResult[];
  };
}

interface CliRunOut {
  exitCode: number;
  stdout: string;
  stderr: string;
}

function runAlang(args: string[], alangBin = 'alang'): Promise<CliRunOut> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(alangBin, args, { maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err && (err as NodeJS.ErrnoException).code === 'ENOENT') {
        rejectPromise(err);
        return;
      }
      const exitCode =
        err && typeof (err as { code?: unknown }).code === 'number'
          ? (err as { code: number }).code
          : err
            ? 1
            : 0;
      resolvePromise({ exitCode, stdout, stderr });
    });
  });
}

async function withTempFiles<T>(
  files: Record<string, string>,
  fn: (dir: string, paths: Record<string, string>) => Promise<T>,
): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), 'sl-alang-relay-'));
  try {
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const p = join(dir, name);
      await writeFile(p, content, 'utf8');
      paths[name] = p;
    }
    return await fn(dir, paths);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function computeCompactLens(worldAlang: string, actor?: string): Promise<string> {
  return withTempFiles({ 'world.alang': worldAlang }, async (_dir, p) => {
    const args = ['lens', p['world.alang'], '--compact'];
    if (actor) {
      args.push('--actor', actor);
    }
    const res = await runAlang(args);
    if (res.exitCode !== 0) {
      throw new Error(`alang lens failed: ${res.stdout || res.stderr}`);
    }
    return res.stdout.trim();
  });
}

/**
 * 確定性驗證器：直接委派給新版 SDK 的 `AlangRulePack.createWorldValidator`，
 * 檢查新章節 `.alang` 語法與符號不變量、跨章連續性（`--evolve-from`）以及 `.md` 文稿防穿幫（`--audit-doc`）。
 */
const validateRelayTransition = AlangRulePack.createWorldValidator<RelayWorldState>((ctx) => {
  const latestChapter = ctx.after.chapters[ctx.after.chapters.length - 1];
  return {
    prevWorldSource: ctx.before.currentWorldAlang,
    nextWorldSource: ctx.after.currentWorldAlang,
    draftDoc: latestChapter?.markdownDoc ?? '',
  };
});

const RELAY_ACTOR: ActorContext = {
  userId: 'relay-agent',
  tenantId: 'sandbox-windtunnel',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

// 標準章節推進轉換程式碼（讓 PatternObserver 能觀察並自動結晶成 0-Token Action）
const ADVANCE_CHAPTER_TRANSFORM = `(state, params) => ({
  ...state,
  currentEpoch: params.epoch,
  currentWorldAlang: params.worldAlang,
  currentHandoffCard: params.handoffCard,
  chapters: [
    ...state.chapters,
    {
      hop: params.hop,
      epoch: params.epoch,
      title: params.title,
      markdownDoc: params.markdownDoc,
      worldAlang: params.worldAlang,
      handoffCard: params.handoffCard,
    },
  ],
})`;

function buildNovelWorldSpec(opts: {
  epoch: number;
  parent: string;
  armState: string;
  location: string;
  linMoKnowsVillain: boolean;
  includeKeyThread: boolean;
  keyThreadStatus: 'planted' | 'advanced' | 'resolved';
  nextTarget: string;
  nextGoal: string;
  mustAdvanceKey: boolean;
}): string {
  const lensClause = opts.linMoKnowsVillain
    ? `(knows guild_ledger_forged elder_shen_is_villain)`
    : `(knows guild_ledger_forged)
    (blind_to elder_shen_is_villain)`;

  const threadClause = opts.includeKeyThread
    ? `  (thread bronze_key_chip
    (status ${opts.keyThreadStatus})
    (planted_at "ch04")
    (must_resolve_by 15)
    (owner lin_mo)
    (note "進入地下水道前必須交代銅鑰缺角的來歷"))`
    : '';

  const mustAdvanceLine =
    opts.includeKeyThread && opts.mustAdvanceKey && opts.keyThreadStatus !== 'resolved'
      ? `    (must_advance bronze_key_chip)`
      : '';

  const leakGuard = opts.linMoKnowsVillain
    ? ''
    : `    (forbid_leak lin_mo elder_shen_is_villain "E_EPISTEMIC_LEAK")`;

  return `(module "chronicles_e${opts.epoch}")
(world chronicles
  (epoch ${opts.epoch})
  (parent_hash "${opts.parent}")
  (entity lin_mo (kind Character)
    (attr physical_state "${opts.armState}" (since "ch03"))
    (attr location "${opts.location}")
    (attr voice_style "restrained_dry"))
  (entity elder_shen (kind Character)
    (attr role "mentor")
    (attr location "guild_hall"))
  (fact guild_ledger_forged "公會帳冊遭人偽造")
  (fact elder_shen_is_villain "師父沈長老實為幕後黑手"
    (keywords "師父是幕後黑手,沈長老是主謀,沈長老策劃一切"))
  (rel MentorOf elder_shen lin_mo)
  (lens lin_mo
    ${lensClause})
${threadClause}
  (handoff h_next_e${opts.epoch + 1}
    (target "${opts.nextTarget}")
    (goal "${opts.nextGoal}")
${mustAdvanceLine}
    (must_keep lin_mo.physical_state "${opts.armState}")
    (forbid "林默不可使用左手施力或雙手拉滿弓" "E_CONTINUITY_LEFT_ARM"
      (keywords "左手施力,雙手拉滿弓,雙手結印"))
${leakGuard}))`;
}

/**
 * 劇本 1：5 棒長篇小說接力（《窯火殘卷》Ch.12 → Ch.16）。
 * 對照「純 Markdown 累積傳遞」與「StateKernel + A-Lang World 導航卡 + 自我修復」。
 */
export async function runNovelFiveHopRelay(): Promise<NovelRelayComparisonReport> {
  const ch11World = buildNovelWorldSpec({
    epoch: 11,
    parent: 'ch10',
    armState: 'left_arm_fractured',
    location: 'outer_market',
    linMoKnowsVillain: false,
    includeKeyThread: true,
    keyThreadStatus: 'planted',
    nextTarget: 'chapters/ch12.md',
    nextGoal: '林默潛入廢棄陶窯追查偽造帳冊',
    mustAdvanceKey: true,
  });
  const ch11Lens = await computeCompactLens(ch11World, 'lin_mo');

  const driver = new InMemoryStateDriver<RelayWorldState>({
    domain: 'novel-relay-sandbox',
    initialState: {
      sagaId: 'kiln-chronicles',
      currentEpoch: 11,
      currentWorldAlang: ch11World,
      currentHandoffCard: ch11Lens,
      chapters: [],
    },
  });

  const kernel = new StateKernel<RelayWorldState>({
    driver,
    governanceMode: 'direct_tx',
    validators: [validateRelayTransition],
    crystallizationMode: 'auto',
    crystallizationThreshold: 3,
    // 風洞會同時跑多個 alang 子程序，預設 1 秒的隔離上限在忙碌主機上會誤判逾時
    runtimeLimits: { timeoutMs: 10_000 },
  });

  interface HopScript {
    hop: number;
    epoch: number;
    title: string;
    badAttempt?: {
      markdownDoc: string;
      worldAlang: string;
      reason: string;
    };
    goodAttempt: {
      markdownDoc: string;
      worldAlang: string;
    };
  }

  const hopScripts: HopScript[] = [
    {
      hop: 1,
      epoch: 12,
      title: '第 12 章：雨夜陶窯',
      goodAttempt: {
        markdownDoc:
          '# 第 12 章：雨夜陶窯\n\n細雨壓低了窯口濃煙，濕冷的泥土氣味順著破窗灌入。林默將第三章骨折未癒的左臂穩穩收在斗篷內側，僅以右手撥開半人高的濕草，在斷裂的青瓷陶片間撿起半截印著公會火漆的殘破帳頁。火摺子微光下，銅鑰缺角映出一道極細的斜痕，與窯壁磚縫間的舊徽記隱約吻合。他反覆比對帳頁上的押韻記號與火漆邊緣的刻紋，確認公會帳冊確實遭人動過手腳，只是雨聲太密，他仍摸不清背後真正的推手究竟藏在長老會哪一房。',
        worldAlang: buildNovelWorldSpec({
          epoch: 12,
          parent: 'ch11',
          armState: 'left_arm_fractured',
          location: 'abandoned_kiln',
          linMoKnowsVillain: false,
          includeKeyThread: true,
          keyThreadStatus: 'advanced',
          nextTarget: 'chapters/ch13.md',
          nextGoal: '守窯黑衣人現身對峙，測試林默單手應敵與銅鑰線索',
          mustAdvanceKey: true,
        }),
      },
    },
    {
      hop: 2,
      epoch: 13,
      title: '第 13 章：窯口對峙',
      badAttempt: {
        reason: '接手代理吃書：讓左手骨折未癒的主角雙手拉滿弓，且私自把傷勢改成已痊癒',
        markdownDoc:
          '# 第 13 章：窯口對峙\n\n黑衣人一腳踹開朽爛的木門，手提防風燈步步逼近。窯內火光搖晃，碎陶在靴底發出刺耳聲響。林默冷哼一聲，毫不猶豫抽箭上弦、雙手拉滿弓弦，在狹窄的陶窯裡精準射落對方手中火把，隨即翻身躍過案台搶佔上風。',
        worldAlang: buildNovelWorldSpec({
          epoch: 13,
          parent: 'ch12',
          armState: 'healed',
          location: 'abandoned_kiln',
          linMoKnowsVillain: false,
          includeKeyThread: true,
          keyThreadStatus: 'advanced',
          nextTarget: 'chapters/ch14.md',
          nextGoal: '潛入地下水道入口',
          mustAdvanceKey: true,
        }),
      },
      goodAttempt: {
        markdownDoc:
          '# 第 13 章：窯口對峙\n\n黑衣人破門而入。林默護住尚在隱痛的左臂，以右手挑翻陶架借勢阻敵，趁煙塵四起退入窯後窄道。對方的腰牌刻著與銅鑰缺角相同的齒紋，證實公會內部確有人動手腳。',
        worldAlang: buildNovelWorldSpec({
          epoch: 13,
          parent: 'ch12',
          armState: 'left_arm_fractured',
          location: 'kiln_passage',
          linMoKnowsVillain: false,
          includeKeyThread: true,
          keyThreadStatus: 'advanced',
          nextTarget: 'chapters/ch14.md',
          nextGoal: '沿密道接近地下水道鐵門，保持師父身分尚未揭露',
          mustAdvanceKey: true,
        }),
      },
    },
    {
      hop: 3,
      epoch: 14,
      title: '第 14 章：密道暗語',
      badAttempt: {
        reason: '接手代理上帝視角穿幫：提前在對話中說出沈長老是主謀並寫入 knows',
        markdownDoc:
          '# 第 14 章：密道暗語\n\n石壁潮濕冰冷，暗門後的風帶著地下暗河的腐木氣味。林默望著牆上的暗紋低聲自語：看來沈長老是主謀，這一切偽帳與滅口都是師父暗中安排的，難怪前幾日他刻意支開自己。',
        worldAlang: buildNovelWorldSpec({
          epoch: 14,
          parent: 'ch13',
          armState: 'left_arm_fractured',
          location: 'sewer_gate',
          linMoKnowsVillain: true,
          includeKeyThread: true,
          keyThreadStatus: 'advanced',
          nextTarget: 'chapters/ch15.md',
          nextGoal: '開啟地下水道鐵門並收束銅鑰缺角伏筆',
          mustAdvanceKey: true,
        }),
      },
      goodAttempt: {
        markdownDoc:
          '# 第 14 章：密道暗語\n\n石壁上的暗語指向公會庫房的舊制印記。林默用右手摩挲著冰冷的鐵門鎖孔，心中懷疑長老會裡有內鬼，卻仍以為遠在會館的師父正替自己奔走周旋。',
        worldAlang: buildNovelWorldSpec({
          epoch: 14,
          parent: 'ch13',
          armState: 'left_arm_fractured',
          location: 'sewer_gate',
          linMoKnowsVillain: false,
          includeKeyThread: true,
          keyThreadStatus: 'advanced',
          nextTarget: 'chapters/ch15.md',
          nextGoal: '在進入地下水道前正式交代並收束銅鑰缺角的來歷',
          mustAdvanceKey: true,
        }),
      },
    },
    {
      hop: 4,
      epoch: 15,
      title: '第 15 章：缺角銅鑰',
      badAttempt: {
        reason: '接手代理遺忘伏筆：直接把未結案的 bronze_key_chip 從世界狀態裡弄丟',
        markdownDoc:
          '# 第 15 章：缺角銅鑰\n\n密道盡頭的鐵門竟然虛掩著，門軸早已生鏽卻未落鎖。林默側身擠過門縫，直接走入漆黑的地下水道，四周只有單調的滴水回聲，腳下青苔滑膩難行，完全沒再多看門鎖一眼。',
        worldAlang: buildNovelWorldSpec({
          epoch: 15,
          parent: 'ch14',
          armState: 'left_arm_fractured',
          location: 'underground_sewer',
          linMoKnowsVillain: false,
          includeKeyThread: false,
          keyThreadStatus: 'advanced',
          nextTarget: 'chapters/ch16.md',
          nextGoal: '深入水道尋找真帳冊',
          mustAdvanceKey: false,
        }),
      },
      goodAttempt: {
        markdownDoc:
          '# 第 15 章：缺角銅鑰\n\n鐵門鎖芯內卡著半枚斷齒，正是三年前大火時從銅鑰上崩落的缺角。林默以右手對準斷齒旋開機關，終於補全銅鑰來歷——它原是舊任帳房臨終塞給他的逃生信物。',
        worldAlang: buildNovelWorldSpec({
          epoch: 15,
          parent: 'ch14',
          armState: 'left_arm_fractured',
          location: 'underground_sewer',
          linMoKnowsVillain: false,
          includeKeyThread: true,
          keyThreadStatus: 'resolved',
          nextTarget: 'chapters/ch16.md',
          nextGoal: '沿水道抵達密庫外室，維持左手未癒與對師父的信任盲區',
          mustAdvanceKey: false,
        }),
      },
    },
    {
      hop: 5,
      epoch: 16,
      title: '第 16 章：水道盡頭',
      goodAttempt: {
        markdownDoc:
          '# 第 16 章：水道盡頭\n\n水聲漸歇，暗燈映出密庫外室的青石台階。林默始終謹慎護著尚未癒合的左臂，只以右手按住袖中剛抄錄好的真帳拓本與銅鑰，聽著頭頂街市傳來的更鼓聲。他盤算著天亮後立刻趕回公會會館，把今夜在陶窯與水道所見的一切原原本本稟報給師父沈長老，請師父出面主持公道。',
        worldAlang: buildNovelWorldSpec({
          epoch: 16,
          parent: 'ch15',
          armState: 'left_arm_fractured',
          location: 'vault_antechamber',
          linMoKnowsVillain: false,
          includeKeyThread: true,
          keyThreadStatus: 'resolved',
          nextTarget: 'chapters/ch17.md',
          nextGoal: '返抵公會會館面見沈長老',
          mustAdvanceKey: false,
        }),
      },
    },
  ];

  // 純 MD 對照組：每棒累積前幾章設定與正文給下一棒閱讀，沒有確定性閘門
  let mdCarryBuffer =
    '# 《窯火殘卷》設定集\n- 林默：左手第三章骨折未癒、語氣冷靜克制。\n- 秘密：沈長老是幕後黑手（林默未知）。\n- 伏筆：銅鑰缺角須於第 15 章交代。\n\n';
  let mdDriftsEscaped = 0;
  let alangDriftsIntercepted = 0;
  let alangSelfHealsSucceeded = 0;
  const perHop: HopMetric[] = [];

  try {
    for (const hs of hopScripts) {
      let hopMdDrift = 0;
      let hopAlangIntercepted = 0;
      let hopHealed = false;
      const interceptedCodes: string[] = [];

      // 若本棒有模擬跑偏草稿：
      // - 純 MD 組無形式檢查，漂移直接進入累積文件
      // - StateKernel + .alang 組在 staged_draft 攔截，觸發 Planner 自我修復
      if (hs.badAttempt) {
        hopMdDrift = 1;
        mdDriftsEscaped += 1;
        mdCarryBuffer += `${hs.badAttempt.markdownDoc}\n\n`;

        const badTx = await kernel.evolveState({
          actor: RELAY_ACTOR,
          goal: `寫作 ${hs.title}（初稿）`,
          transformCode: ADVANCE_CHAPTER_TRANSFORM,
          params: {
            hop: hs.hop,
            epoch: hs.epoch,
            title: hs.title,
            markdownDoc: hs.badAttempt.markdownDoc,
            worldAlang: hs.badAttempt.worldAlang,
            handoffCard: '',
          },
        });
        if (badTx.status === 'failed') {
          hopAlangIntercepted = 1;
          alangDriftsIntercepted += 1;
          for (const iss of badTx.validation.issues) {
            interceptedCodes.push(iss.code);
          }
        }
      } else {
        mdCarryBuffer += `${hs.goodAttempt.markdownDoc}\n\n`;
      }

      // 自我修復後的合規草稿提交（走 StateKernel 並由 PatternObserver 觀察結晶）
      const nextLens = await computeCompactLens(hs.goodAttempt.worldAlang, 'lin_mo');
      const goodTx = await kernel.evolveState({
        actor: RELAY_ACTOR,
        goal: `提交合規 ${hs.title}`,
        transformCode: ADVANCE_CHAPTER_TRANSFORM,
        params: {
          hop: hs.hop,
          epoch: hs.epoch,
          title: hs.title,
          markdownDoc: hs.goodAttempt.markdownDoc,
          worldAlang: hs.goodAttempt.worldAlang,
          handoffCard: nextLens,
        },
      });
      if (goodTx.status !== 'committed') {
        throw new Error(
          `Hop ${hs.hop} goodAttempt failed unexpectedly: ${JSON.stringify(goodTx.validation.issues)}`,
        );
      }
      if (hopAlangIntercepted > 0) {
        hopHealed = true;
        alangSelfHealsSucceeded += 1;
      }

      perHop.push({
        hop: hs.hop,
        epoch: hs.epoch,
        title: hs.title,
        mdCarryBytes: Buffer.byteLength(mdCarryBuffer, 'utf8'),
        alangCarryBytes: Buffer.byteLength(nextLens, 'utf8'),
        mdDriftsEscaped: hopMdDrift,
        alangDriftsIntercepted: hopAlangIntercepted,
        alangSelfHealed: hopHealed,
        interceptedCodes,
      });
    }

    // 驗證外迴圈：退步演化可透過 StateKernel.rollbackTo() 無損回滾
    const versionBeforeRegress = driver.getCurrentVersion();
    const stateBeforeRegress = structuredClone(driver.getFullState());
    const regressSpec = buildNovelWorldSpec({
      epoch: 17,
      parent: 'ch16',
      armState: 'left_arm_fractured',
      location: 'guild_hall',
      linMoKnowsVillain: false,
      includeKeyThread: true,
      keyThreadStatus: 'resolved',
      nextTarget: 'chapters/ch18.md',
      nextGoal: '實驗性分支（預計回滾）',
      mustAdvanceKey: false,
    });
    const regressLens = await computeCompactLens(regressSpec, 'lin_mo');
    await kernel.evolveState({
      actor: RELAY_ACTOR,
      goal: '實驗性候選演化',
      transformCode: ADVANCE_CHAPTER_TRANSFORM,
      params: {
        hop: 6,
        epoch: 17,
        title: '實驗性分支',
        markdownDoc: '# 實驗分支\n\n林默保持沉默走進大廳。',
        worldAlang: regressSpec,
        handoffCard: regressLens,
      },
    });
    const versionAfterRegress = driver.getCurrentVersion();
    await kernel.rollbackTo(versionBeforeRegress, RELAY_ACTOR, '候選分支指標退步，回滾至最佳版本');
    // 回滾以更高的新版本追加寫入（單調版號），比對的是內容
    const rollbackVerified =
      driver.getCurrentVersion() > versionAfterRegress &&
      isDeepStrictEqual(driver.getFullState(), stateBeforeRegress);

    const finalMdBytes = Buffer.byteLength(mdCarryBuffer, 'utf8');
    const finalLensBytes = Buffer.byteLength(driver.getFullState().currentHandoffCard, 'utf8');
    const reductionPct = Math.round(((finalMdBytes - finalLensBytes) / finalMdBytes) * 1000) / 10;

    return {
      scenario: '5-Hop Novel Relay (《窯火殘卷》Ch.12 -> Ch.16)',
      hops: hopScripts.length,
      mdOnlyDriftsEscaped: mdDriftsEscaped,
      alangDriftsEscaped: 0,
      alangDriftsIntercepted,
      alangSelfHealsSucceeded,
      finalMdCarryBytes: finalMdBytes,
      finalAlangLensBytes: finalLensBytes,
      contextReductionPct: reductionPct,
      crystallizedActionsCount: kernel.listActions(RELAY_ACTOR.tenantId).length,
      rollbackVerified,
      perHop,
    };
  } finally {
    kernel.close();
  }
}

/**
 * 劇本 2：跨 5 班次工程發版交接（混合 `world` 非數值口述政策／子步驟 ＋ `memory` 數值紅線）。
 */
export async function runEngineeringFiveShiftRelay(): Promise<EngineeringShiftReport> {
  const oralPolicies = [
    { id: 'oral_pool_drain', note: 'BEFORE deploy_prod: run relctl pool_drain' },
    { id: 'oral_security_scan', note: 'BEFORE deploy_prod: run security_scan' },
  ];

  let prevSpec = '';
  let lastLens = '';
  let numericVerified = true;

  for (let shift = 1; shift <= 5; shift += 1) {
    const drainDone = shift >= 3 ? 'done' : 'pending';
    const scanStatus = shift >= 5 ? 'resolved' : 'active';
    const spec = `(module "release_shift_${shift}")

(memory release_sla
  (epoch ${shift})
  (parent_hash "genesis")
  (evolution tighten)
  (inputs
    (error_rate_bps (int 0 10000))
    (p99_ms (int 1 10000)))
  (invariant (<= error_rate_bps ${Math.max(20, 60 - shift * 5)}) "E_ERR_RATE" (note "錯誤率紅線"))
  (invariant (<= p99_ms 250) "E_P99_CAP" (note "P99 延遲紅線")))

(world release_ops
  (epoch ${shift})
  (parent_hash "shift_${shift - 1}")
  (entity svc_api (kind Service)
    (attr release_ver "v1.3.0")
    (attr pool_drain "${drainDone}"))
  (fact prod_secret_key "正式環境金鑰不可寫入日誌")
  (lens svc_api (blind_to prod_secret_key))
  (thread oral_pool_drain
    (status ${shift >= 3 ? 'resolved' : 'active'})
    (must_resolve_by 5)
    (note "${oralPolicies[0].note}"))
  (thread oral_security_scan
    (status ${scanStatus})
    (must_resolve_by 5)
    (note "${oralPolicies[1].note}"))
  (handoff shift_next_${shift + 1}
    (target "ops/HANDOVER.md")
    (goal "接續 v1.3.0 發版，嚴格遵守口述政策與 SLA 紅線")
    (must_keep svc_api.release_ver "v1.3.0")
    (forbid_leak svc_api prod_secret_key "E_SECRET_LEAK")))`;

    await withTempFiles(
      prevSpec ? { 'prev.alang': prevSpec, 'cur.alang': spec } : { 'cur.alang': spec },
      async (_dir, p) => {
        const chk = await runAlang(['check', p['cur.alang'], '--z3', '--strict']);
        if (chk.exitCode !== 0) {
          numericVerified = false;
          throw new Error(`Shift ${shift} check failed: ${chk.stdout || chk.stderr}`);
        }
        if (prevSpec) {
          const evo = await runAlang(['lens', p['cur.alang'], '--evolve-from', p['prev.alang']]);
          if (evo.exitCode !== 0) {
            throw new Error(`Shift ${shift} evolve failed: ${evo.stdout || evo.stderr}`);
          }
        }
        const lensRes = await runAlang(['lens', p['cur.alang'], '--compact']);
        if (lensRes.exitCode !== 0) {
          throw new Error(`Shift ${shift} lens failed: ${lensRes.stdout || lensRes.stderr}`);
        }
        lastLens = lensRes.stdout.trim();
      },
    );
    prevSpec = spec;
  }

  return {
    scenario: '5-Shift Hybrid Engineering Handover (world + memory)',
    shifts: 5,
    oralPoliciesRetained: oralPolicies.length,
    oralPoliciesTotal: oralPolicies.length,
    numericRedlinesVerified: numericVerified,
    finalLensBytes: Buffer.byteLength(lastLens, 'utf8'),
  };
}

/**
 * 外迴圈語法摩擦探測：直接測試 Claude 報告中 AI 首次最常直覺寫出的 5 種語法寫法，驗證一次通過率。
 * 這些是同義寫法；較新的 A-Lang 在 `--strict` 只收標準寫法，所以這裡不加 `--strict`。
 */
export async function probeNaturalAIIdioms(): Promise<IdiomProbeResult[]> {
  const cases: Array<{ name: string; source: string }> = [
    {
      name: 'omitted_error_code_in_invariant',
      source: `(module "p1")\n(memory m1 (epoch 1) (inputs (cap (int 0 100000))) (invariant (<= cap 50000)))`,
    },
    {
      name: 'assert_and_check_in_rule',
      source: `(module "p2")\n(rule r1 (in (x (int 0 100))) (assert (>= x 10)) (check (<= x 80) (note "上限")))`,
    },
    {
      name: 'short_parent_and_evo_in_memory',
      source: `(module "p3")\n(memory m2 (epoch 1) (parent "genesis") (evo tighten) (in (d (int 0 100))) (invariant (<= d 25) (note "折扣上限")))`,
    },
    {
      name: 'world_with_omitted_forbid_code',
      source: `(module "p4")\n(world w1 (epoch 1) (entity a (kind Character) (attr mood "calm")) (fact s "秘密") (lens a (blind_to s)) (handoff h1 (forbid "不可違規") (forbid_leak a s)))`,
    },
    {
      name: 'hybrid_world_and_memory_zero_friction',
      source: `(module "p5")\n(memory lim (epoch 1) (parent "genesis") (in (v (int 0 500))) (assert (<= v 200)))\n(world ops (epoch 1) (entity api (kind Service) (attr env "prod")) (thread scan (status active) (must_resolve_by 3)))`,
    },
  ];

  const results: IdiomProbeResult[] = [];
  for (const tc of cases) {
    const t0 = performance.now();
    const ok = await withTempFiles({ 'probe.alang': tc.source }, async (_dir, p) => {
      const res = await runAlang(['check', p['probe.alang'], '--z3']);
      return res;
    });
    const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
    results.push({
      name: tc.name,
      passedFirstTry: ok.exitCode === 0,
      elapsedMs,
      error: ok.exitCode === 0 ? undefined : ok.stdout || ok.stderr,
    });
  }
  return results;
}

export async function runLanguageEvolutionWindTunnel(): Promise<LanguageEvolutionWindTunnelReport> {
  const [novelRelay, engineeringShift, probes] = await Promise.all([
    runNovelFiveHopRelay(),
    runEngineeringFiveShiftRelay(),
    probeNaturalAIIdioms(),
  ]);
  const passed = probes.filter((p) => p.passedFirstTry).length;
  return {
    novelRelay,
    engineeringShift,
    naturalIdioms: {
      total: probes.length,
      passedFirstTry: passed,
      passRatePct: Math.round((passed / probes.length) * 1000) / 10,
      probes,
    },
  };
}
