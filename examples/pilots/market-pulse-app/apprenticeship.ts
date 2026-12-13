/**
 * 實習生變老員工的四階段「臨摹師承循環」（Apprenticeship Loop）：
 * 直接呼叫 StateKernel 內建的 `kernel.learnFromExemplars()`：
 *   1. Replicate（複刻觀察）：外部設計網站案例一律先鎖進 CaMeL UntrustedPayloadVault
 *   2. Deconstruct（拆解理解）：透過無寫入權限的隔離拆解器萃取結構骨架、鉤子機制與封閉枚舉原形
 *   3. Distill（沉澱學習）：通過確定性去汙點閘口與零記憶外洩掃描後，寫入 VeteranLesson (kind='apprenticeship') 並合成候選 ConsolidatedSkillPack
 *   4. Apply（應用與淘汰閉環）：進 Holdout → Canary → Active，若實戰無效由 CUSUM + 消融自動淘汰並歸檔舊臨摹筆記
 */

import type {
  ActorContext,
  ExemplarInput,
  LearnFromExemplarsReport,
  StateKernel,
} from '../../../src/index.ts';

export interface ReferenceSiteStudy {
  id: string;
  sourceLabel: string;
  sourceUrl: string;
  category: 'tw_brand_marketing' | 'jp_minimal_25d' | 'ui_craft_motion';
  replicatedStructure: string;
  deconstructedHook: string;
  distilledPrinciple: string;
  triggerCode: string;
}

/** 鎖定台灣知名企業行銷官網（Newscan）＋日式精簡 2.5D 設計系統的實證拆解樣本 */
export const APPRENTICESHIP_STUDY_SET: ReferenceSiteStudy[] = [
  {
    id: 'study-newscan-food-brands',
    sourceLabel: '新視野知名企業案例（南僑讚岐／肉多多／中華食品／ABC Cooking）',
    sourceUrl: 'https://www.newscan.com.tw/web-design-cases/famous.htm',
    category: 'tw_brand_marketing',
    replicatedStructure:
      '首屏以高食慾真實食材／料理攝影佔據 55%+ 視覺重心，搭配一句直擊生活痛點的大標與立即可互動的鉤子按鈕，3 秒內說服訪客往下滑。',
    deconstructedHook:
      '一般消費者對抽象 3D 幾何方塊無感；真實可口且帶自然水珠與油花的食材特寫，加上「一秒省多少錢」的具象數字反差，才是行銷網站真正的成癮鉤子。',
    distilledPrinciple:
      '行銷首屏必須以真實感攝影作為視覺主體，禁用冰冷抽象 3D 幾何柱替代產品世界；在 3 秒內用具體省錢反差句勾住買菜痛點。',
    triggerCode: 'CRAFT_APP_HOOK_PHOTOGRAPHY',
  },
  {
    id: 'study-jp-minimal-25d',
    sourceLabel: '日式精簡 2.5D 雜誌行銷設計（S5-Style / I/O 3000 / 編輯部景深）',
    sourceUrl: 'https://www.s5-style.com/',
    category: 'jp_minimal_25d',
    replicatedStructure:
      '和紙暖白大面積「間（Ma）」留白 ＋ 縱排漢字視覺錨點 ＋ 2.5D 多圖層景深（底層真實食材攝影、中層細線標註引線、頂層懸浮價格字卡隨滑鼠與捲動錯層位移）。',
    deconstructedHook:
      '不靠厚重 WebGL，而是用輕量 2.5D 景深層次與立體書般的翻頁揭露，讓靜謐的高級感與互動玩味同時成立。',
    distilledPrinciple:
      '採日式 2.5D 三層景深（底圖攝影 × 細線準星引線 × 懸浮價格字卡）取代重型 WebGL，搭配縱排標題與大量和紙留白營造精品感。',
    triggerCode: 'CRAFT_JP_25D_LAYERING',
  },
  {
    id: 'study-scroll-addiction-loop',
    sourceLabel: '微互動與捲動敘事（GSAP ScrollTrigger + View Transitions + 打字機）',
    sourceUrl: 'https://emilkowal.ski/',
    category: 'ui_craft_motion',
    replicatedStructure:
      '點擊食材立刻觸發取景焦點鎖定、View Transitions 字卡翻出、數字滾輪跳動與可中斷打字機白話建議；捲動進入下章時多層 2.5D 卡片視差展開並銜接 30 秒防盤子小遊戲與下載轉換區。',
    deconstructedHook:
      '每次點擊都有即時正向回饋（視覺＋省錢計分＋知識揭曉），形成「掃一樣 → 看省多少 → 想再掃下一樣 → 測自己會不會當盤子 → 想下載 App」的成癮迴圈。',
    distilledPrinciple:
      '互動行銷頁必須建立「掃描回饋 → 數字跳動 → 打字機揭曉 → 遊戲測驗 → 下載轉換」的連續鉤子節奏，且所有動畫皆可即時中斷。',
    triggerCode: 'CRAFT_ADDICTIVE_MICRO_LOOP',
  },
];

const ALLOWED_REFERENCE_HOSTS = ['newscan.com.tw', 's5-style.com', 'emilkowal.ski'];

const ALLOWED_ARCHETYPES = [
  'tw_brand_marketing',
  'jp_minimal_25d',
  'ui_craft_motion',
];

export type ApprenticeshipRunReport = LearnFromExemplarsReport & {
  studiesProcessed: number;
  appliedDirectives: string[];
};

/**
 * 透過 StateKernel 原生 `learnFromExemplars()` 執行「複刻 → 理解 → 學習 → 應用」臨摹師承循環：
 *   - 來源網域白名單把關（僅接受授權參考設計站）
 *   - CaMeL 物理隔離 + 封閉枚舉去汙點 + 提示詞注入與敏感字面量掃描
 *   - 沉澱 `kind = 'apprenticeship'` 老員工經驗並合成候選 `ConsolidatedSkillPack`
 */
export async function runApprenticeshipCycle<TState>(
  kernel: StateKernel<TState>,
  actor: ActorContext,
  studies: ReferenceSiteStudy[] = APPRENTICESHIP_STUDY_SET,
): Promise<ApprenticeshipRunReport> {
  const exemplars: ExemplarInput[] = studies.map((s) => ({
    exemplarId: s.id,
    source: s.sourceUrl,
    category: s.category,
    rawArtifact: {
      sourceLabel: s.sourceLabel,
      replicatedStructure: s.replicatedStructure,
      deconstructedHook: s.deconstructedHook,
      distilledPrinciple: s.distilledPrinciple,
      triggerCode: s.triggerCode,
    },
  }));

  const report = await kernel.learnFromExemplars({
    actor,
    exemplars,
    allowedSourceMatcher: (source) =>
      ALLOWED_REFERENCE_HOSTS.some((host) => source.includes(host)),
    allowedArchetypes: ALLOWED_ARCHETYPES,
    synthesizeSkillPack: true,
    skillPackName: 'market_pulse_jp_25d_craft',
    goalPattern: 'marketing_frontend_25d_craft',
    deconstructor: ({ rawArtifact, category }) => {
      const artifact = rawArtifact as {
        sourceLabel: string;
        replicatedStructure: string;
        deconstructedHook: string;
        distilledPrinciple: string;
        triggerCode: string;
      };
      return {
        replicatedPattern: artifact.replicatedStructure,
        deconstructedMechanism: artifact.deconstructedHook,
        distilledPrinciple: `[${artifact.sourceLabel}] ${artifact.distilledPrinciple}`,
        principleCode: artifact.triggerCode,
        intentKeywords: ['market', 'price', 'frontend', '25d', 'craft'],
        paramKeys: ['productId', 'channel', 'nextPrice'],
        classifiedArchetype: category,
      };
    },
  });

  return {
    ...report,
    studiesProcessed: report.acceptedExemplarIds.length,
    appliedDirectives: report.distilledLessons.map((l) => l.guidance),
  };
}
