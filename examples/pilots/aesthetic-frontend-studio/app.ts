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
  FieldLabelMap,
  FulfillResult,
  StateValidator,
  ValidationIssue,
} from '../../../src/index.ts';
import { scoutDesignCommunities } from './design-scout.ts';
import type { DesignScoutOptions } from './design-scout.ts';
import { renderAiSlopHtml, renderCraftedStudioHtml } from './renderer.ts';
import type { FrontendDesignState, StudioProjectItem } from './renderer.ts';
import { durableState } from '../../shared/durable-state.ts';
import type { DurableStateDriver } from '../../shared/durable-state.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
export const AESTHETIC_SPEC_V1_PATH = resolve(CURRENT_DIR, 'specs/aesthetic_craft_v1.alang');
export const AESTHETIC_SPEC_V2_PATH = resolve(CURRENT_DIR, 'specs/aesthetic_craft_v2.alang');

export const INITIAL_STUDIO_PROJECTS: StudioProjectItem[] = [
  {
    id: 'dadaocheng-lightwell',
    code: 'FIG. 02',
    title: '大稻埕長屋光井再生',
    location: '台北・大同區',
    year: 2025,
    areaSqm: 148,
    category: 'residential',
    summary: '保留既有紅磚山牆與木構屋架，於深長街屋中段切開垂直天井，讓自然風與天光直落一樓日常起居。',
    materials: ['舊紅磚', '水洗磨石子', '台灣檜木'],
    materialSwatches: ['#9c4d35', '#cfc7ba', '#b99364'],
    daylightNote: '正午天窗直射光於中庭水盤反射至二樓書廊。',
    blueprintVariant: 'courtyard',
  },
  {
    id: 'yangming-concrete-study',
    code: 'FIG. 03',
    title: '陽明山霧林清水模書屋',
    location: '台北・士林區',
    year: 2026,
    areaSqm: 210,
    category: 'cultural',
    summary: '順應坡地高差以雙層錯落量體切入林間，北向長條高窗引入均勻散射天光，減少山區反光眩目。',
    materials: ['杉木紋清水模', '黑鐵格柵', '玄武岩板'],
    materialSwatches: ['#8d8a84', '#2c2926', '#56534e'],
    daylightNote: '全天候柔光適合長時間閱讀與模型製作。',
    blueprintVariant: 'pavilion',
  },
];

/** 初始「典型 AI Slop」狀態（刻意違反 V1 規格，用於展示菜鳥撞牆與 Before 對照） */
export function createAiSlopInitialState(): FrontendDesignState {
  return {
    brandName: '間物建築',
    brandSub: 'MA-MONO STUDIO',
    direction: 'ai_slop_generic',
    tagline: '✨ NEW 2026 AI-POWERED ARCHITECTURE 🚀',
    heroTitle: '引領未來的極致空間美學革命!!',
    heroSubtitle: '我們用最無縫、最創新的頂級設計魔法，全面賦能您的夢幻建築空間體驗，立即解鎖 10 倍效率！',
    primaryCta: '🚀 立即免費開啟旅程 ✨',
    secondaryCta: '探索更多 ✨',
    palette: {
      bg: '#09090b',
      surface: '#1e1b4b',
      raised: '#312e81',
      ink: '#f8fafc',
      secondary: '#cbd5e1',
      muted: '#94a3b8',
      accent: '#9333ea',
      accentText: '#ffffff',
    },
    typography: {
      displayFont: 'system-ui, sans-serif',
      bodyFont: 'system-ui, sans-serif',
      monoFont: 'monospace',
      heroPx: 30,
      bodyPx: 16,
    },
    metrics: {
      purpleGlowCount: 4,
      emojiIconCount: 6,
      hypeBadgeCount: 3,
      slopLoopAnimCount: 2,
      accentColorCount: 4,
      headingBodyRatioX100: 188,
      usesCjkEditorialFont: false,
      hasAsymmetricGrid: false,
      hasSignatureMoment: false,
    },
    scoutNotes: [],
    projects: structuredClone(INITIAL_STUDIO_PROJECTS),
    inquirySlotsOpen: 3,
  };
}

/** 確定性計算實際文案與指標是否藏有殘留 AI Slop 訊號 */
function createAestheticValidators(pack: AlangRulePack): StateValidator<FrontendDesignState>[] {
  const alangValidator = pack.createRuleValidator<FrontendDesignState>(
    'frontend_craft_rule',
    (ctx) => {
      const s = ctx.after;
      const ratioX100 = Math.round((s.typography.heroPx / Math.max(1, s.typography.bodyPx)) * 100);
      return {
        purple_glow_count: s.metrics.purpleGlowCount,
        emoji_icon_count: s.metrics.emojiIconCount,
        hype_badge_count: s.metrics.hypeBadgeCount,
        slop_loop_anim_count: s.metrics.slopLoopAnimCount,
        accent_color_count: s.metrics.accentColorCount,
        heading_body_ratio_x100: ratioX100,
        uses_cjk_editorial_font: s.metrics.usesCjkEditorialFont,
        has_asymmetric_grid: s.metrics.hasAsymmetricGrid,
        has_signature_moment: s.metrics.hasSignatureMoment,
      };
    },
  );

  // 文案與真實度掃描：避免 Agent 只偷改 metrics 數字卻留著 Emoji 或驚嘆號（防 Reward Hacking）
  const copyIntegrityValidator: StateValidator<FrontendDesignState> = ({ after }) => {
    const issues: ValidationIssue[] = [];
    const copyBlob = `${after.tagline} ${after.heroTitle} ${after.heroSubtitle} ${after.primaryCta}`;
    if (/[🚀✨🔥💡🎉👋]/.test(copyBlob)) {
      issues.push({
        code: 'E_COPY_CONTAINS_EMOJI',
        message: '介面文案仍殘留 Emoji 裝飾符號，請完全移除',
        severity: 'error',
      });
    }
    if (/!!|！/.test(after.heroTitle) || /!!/.test(copyBlob)) {
      issues.push({
        code: 'E_COPY_SHOUTING_EXCLAMATION',
        message: '標題與按鈕禁止使用驚嘆號浮誇語氣',
        severity: 'error',
      });
    }
    if (/AI-POWERED|極致空間美學革命|10 倍效率|設計魔法/i.test(copyBlob)) {
      issues.push({
        code: 'E_COPY_AI_HYPE_PHRASE',
        message: '文案含空洞 AI 行銷套話，請改為具體產品與材質陳述',
        severity: 'error',
      });
    }
    return { ok: issues.length === 0, issues };
  };

  return [alangValidator, copyIntegrityValidator];
}

export interface AestheticStudioAppOptions {
  tenantId?: string;
  dbPath?: string;
  outDir?: string;
  policyVersion?: 'v1' | 'v2';
}

/** 結晶用標準新增作品純轉換（重複 3 次後自動結晶為 0-Token Action） */
export const APPEND_PROJECT_CODE = `(state, params) => ({
  ...state,
  projects: [
    ...state.projects,
    {
      id: String(params.id),
      code: String(params.code),
      title: String(params.title),
      location: String(params.location),
      year: Number(params.year),
      areaSqm: Number(params.areaSqm),
      category: params.category === 'cultural' || params.category === 'public' ? params.category : 'residential',
      summary: String(params.summary),
      materials: Array.isArray(params.materials) ? params.materials.map(String) : ['清水模', '檜木', '石材'],
      materialSwatches: Array.isArray(params.materialSwatches) && params.materialSwatches.length === 3
        ? [String(params.materialSwatches[0]), String(params.materialSwatches[1]), String(params.materialSwatches[2])]
        : ['#8d8a84', '#b99364', '#cfc7ba'],
      daylightNote: String(params.daylightNote ?? '側向自然天光均勻落入室內。'),
      blueprintVariant: params.blueprintVariant === 'pavilion' || params.blueprintVariant === 'atelier' || params.blueprintVariant === 'gallery'
        ? params.blueprintVariant
        : 'courtyard',
    },
  ],
})`;

export class AestheticFrontendStudioApp {
  readonly driver: DurableStateDriver<FrontendDesignState>;
  readonly kernel: StateKernel<FrontendDesignState>;
  readonly outDir?: string;
  readonly tenantId: string;

  private activePack: AlangRulePack;
  private v2Pack?: AlangRulePack;

  private constructor(input: {
    driver: DurableStateDriver<FrontendDesignState>;
    kernel: StateKernel<FrontendDesignState>;
    activePack: AlangRulePack;
    outDir?: string;
    tenantId: string;
  }) {
    this.driver = input.driver;
    this.kernel = input.kernel;
    this.activePack = input.activePack;
    this.outDir = input.outDir;
    this.tenantId = input.tenantId;
  }

  static async create(options: AestheticStudioAppOptions = {}): Promise<AestheticFrontendStudioApp> {
    const tenantId = options.tenantId ?? 'tenant-ma-mono';
    const specPath = options.policyVersion === 'v2' ? AESTHETIC_SPEC_V2_PATH : AESTHETIC_SPEC_V1_PATH;
    const activePack = await AlangRulePack.compileFromFile(specPath);

    const { driver, store } = durableState<FrontendDesignState>({
      domain: 'aesthetic-frontend-studio',
      initialState: createAiSlopInitialState(),
    }, options.dbPath);

    // CaMeL 雙域汙點隔離：所有從外部設計網站／社群抓回來的原始貼文皆標為 untrusted
    const fieldLabels: FieldLabelMap = {
      'scoutNotes[*].rawExcerpt': {
        integrityLevel: 'untrusted',
        confidentialityClearance: {
          tenantId,
          requiredPermissions: ['snapshot:read'],
          rlsScopeTag: 'web:design_community',
        },
        provenanceDagRoot: 'root-web-design-scout',
        ancestorSourceIds: [701],
      },
    };

    const kernel = new StateKernel<FrontendDesignState>({
      driver,
      store,
      governanceMode: 'direct_tx',
      rulePacks: [activePack],
      validators: createAestheticValidators(activePack),
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      actionMatchStrategy: 'param_keys_unique',
      fieldLabels,
      autoTelemetry: true,
      effectExtractor: ({ tx }) => {
        if (!options.outDir) return [];
        return [
          {
            effectName: 'render_frontend_bundle',
            payload: { version: tx.nextVersion, goal: tx.goal },
            maxAttempts: 3,
          },
        ];
      },
    });

    if (options.outDir) {
      const targetOutDir = options.outDir;
      const emitBundle = async (): Promise<void> => {
        await mkdir(targetOutDir, { recursive: true });
        const latest = driver.getFullState();
        const ver = driver.getCurrentVersion();
        await writeFile(
          join(targetOutDir, 'after-crafted-studio.html'),
          renderCraftedStudioHtml(latest, ver),
          'utf8',
        );
        await writeFile(
          join(targetOutDir, 'design-state.json'),
          JSON.stringify({ version: ver, ...latest }, null, 2),
          'utf8',
        );
      };

      kernel.registerEffectHandler('render_frontend_bundle', {
        execute: async () => emitBundle(),
        compensate: async () => emitBundle(),
      });
    }

    return new AestheticFrontendStudioApp({
      driver,
      kernel,
      activePack,
      outDir: options.outDir,
      tenantId,
    });
  }

  getState(): FrontendDesignState {
    return this.driver.getFullState();
  }

  /** 將改造前的 AI Slop 初始頁面寫出，供人類肉眼對比 Before vs After */
  async exportBeforeSlopSnapshot(): Promise<string | undefined> {
    if (!this.outDir) return undefined;
    await mkdir(this.outDir, { recursive: true });
    const outPath = join(this.outDir, 'before-ai-slop.html');
    await writeFile(outPath, renderAiSlopHtml(createAiSlopInitialState()), 'utf8');
    return outPath;
  }

  /** 執行鎖定設計社群搜尋，並將未信任原文寫入狀態以進入 CaMeL 保護與去汙點流程 */
  async scoutAndUnslopToV1(
    actor: ActorContext,
    scoutOptions?: DesignScoutOptions,
  ): Promise<{
    scoutedCount: number;
    result: FulfillResult<FrontendDesignState>;
    outboxReport?: EffectDispatchReport;
  }> {
    const notes = await scoutDesignCommunities(
      'editorial architectural web design typography asymmetric grid craft',
      scoutOptions,
    );

    const result = await this.kernel.fulfill({
      actor,
      goal: '吸收設計社群研究並去除所有 AI Slop 視覺與文案缺陷',
      params: { scoutNotes: notes },
      maxAttempts: 3,
      planner: async (ctx) => {
        // Attempt 1：模擬原本「寫得很 AI 的菜鳥 Agent」只把筆記貼進來卻沒改掉紫藍發光與 Emoji
        if (ctx.attempt === 1) {
          return {
            tokensUsed: 190,
            transformCode: `(state, params) => ({
              ...state,
              scoutNotes: params.scoutNotes,
            })`,
          };
        }

        // Attempt 2：讀取 V1 規則回饋後，徹底去除紫藍漸層、Emoji、浮誇標語、循環動畫，轉為靜謐低飽和基底
        return {
          tokensUsed: 220,
          transformCode: `(state, params) => ({
            ...state,
            direction: 'clean_editorial',
            tagline: 'TAIPEI ARCHITECTURAL PRACTICE / EST. 2019',
            heroTitle: '以自然光與構造回應日常場所',
            heroSubtitle: '專注於台灣老屋再生、清水模構築與靜謐展演空間，透過精準比例與真實材質讓建築隨時間沉澱。',
            primaryCta: '預約基地諮詢',
            secondaryCta: '瀏覽空間典藏',
            palette: {
              bg: '#f7f4ee',
              surface: '#fdfbf7',
              raised: '#efe9df',
              ink: '#1f1b16',
              secondary: '#5e554a',
              muted: '#7b7266',
              accent: '#b44b27',
              accentText: '#fdfbf7',
            },
            typography: {
              displayFont: "'Noto Serif TC', Georgia, serif",
              bodyFont: "'Noto Sans TC', sans-serif",
              monoFont: "'IBM Plex Mono', monospace",
              heroPx: 40,
              bodyPx: 15,
            },
            metrics: {
              purpleGlowCount: 0,
              emojiIconCount: 0,
              hypeBadgeCount: 0,
              slopLoopAnimCount: 0,
              accentColorCount: 2,
              headingBodyRatioX100: 267,
              usesCjkEditorialFont: true,
              hasAsymmetricGrid: false,
              hasSignatureMoment: false,
            },
            scoutNotes: params.scoutNotes,
          })`,
        };
      },
    });

    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir && result.tx.status === 'committed') {
      outboxReport = await this.kernel.dispatchPendingEffects(actor.tenantId);
    }
    return { scoutedCount: notes.length, result, outboxReport };
  }

  /** 升級至 V2 畫廊與建築藝術感規格（Z3 4 態演化證明）並進化至終極藝術感設計狀態 */
  async upgradeToV2ArtisticCraft(actor: ActorContext): Promise<{
    evolution: EvolveRulePacksReport;
    declassifiedDirection: 'warm_architectural' | 'editorial_swiss' | 'tactile_monochrome';
    result: FulfillResult<FrontendDesignState>;
    outboxReport?: EffectDispatchReport;
  }> {
    // 1. 先從 CaMeL 保護的 getAgentContext 透過確定性去汙點閘口萃取乾淨設計方向（免疫外部貼文注入）
    const safeCtx = await this.kernel.getAgentContext(actor, {
      goal: 'extract clean design direction from community scout notes',
    });
    const firstRef = safeCtx.untrustedRefs?.[0];
    if (!firstRef || !safeCtx.untrustedVault) {
      throw new Error('CaMeL 汙點隔離未啟用：預期 scoutNotes[*].rawExcerpt 應被抽離至 untrustedVault');
    }

    const extracted = await this.kernel.extractDeclassifiedField<
      'warm_architectural' | 'editorial_swiss' | 'tactile_monochrome'
    >({
      vault: safeCtx.untrustedVault,
      refId: firstRef.refId,
      schema: {
        kind: 'enum',
        allowedValues: ['warm_architectural', 'editorial_swiss', 'tactile_monochrome'],
      },
      verifiedBy: 'design-direction-q-llm',
      qLlmExtractor: ({ rawValue }) => {
        const text = String(rawValue);
        if (text.includes('紙') || text.includes('建築') || text.includes('非對稱')) {
          return 'warm_architectural';
        }
        return 'editorial_swiss';
      },
    });

    // 2. 熱升級至 V2 藝術感規格（Z3 證明合法收緊並自動歸檔 V1 自動筆記）
    const nextPack = await AlangRulePack.compileFromFile(AESTHETIC_SPEC_V2_PATH);
    this.v2Pack = nextPack;
    const evolution = await this.kernel.evolveRulePacks(
      [nextPack],
      createAestheticValidators(nextPack),
      actor,
    );

    // 3. 依去汙點後的設計方向與 V2 嚴格規格，進化成具備非對稱網格、56px 明體張力與互動日照剖面的藝術版
    const result = await this.kernel.fulfill({
      actor,
      goal: '升級至 V2 建築雜誌藝術感版型與互動日照視覺核心',
      params: { declassifiedDirection: extracted.extracted },
      maxAttempts: 2,
      planner: async () => ({
        tokensUsed: 240,
        transformCode: `(state, params) => ({
          ...state,
          direction: 'warm_architectural',
          declassifiedDirection: params.declassifiedDirection,
          tagline: 'TAIPEI · ARCHITECTURAL SPACE & DAYLIGHT CRAFT',
          heroTitle: '以光與構造，重塑場所的時間感',
          heroSubtitle: '我們在老屋街廓與山林坡地之間，以低彩度礦物材質、精確的採光剖面與克制留白，構築能與歲月共處的安靜空間。',
          typography: {
            displayFont: "'Noto Serif TC', Georgia, serif",
            bodyFont: "'Noto Sans TC', sans-serif",
            monoFont: "'IBM Plex Mono', monospace",
            heroPx: 54,
            bodyPx: 15,
          },
          metrics: {
            purpleGlowCount: 0,
            emojiIconCount: 0,
            hypeBadgeCount: 0,
            slopLoopAnimCount: 0,
            accentColorCount: 1,
            headingBodyRatioX100: 360,
            usesCjkEditorialFont: true,
            hasAsymmetricGrid: true,
            hasSignatureMoment: true,
          },
        })`,
      }),
    });

    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir && result.tx.status === 'committed') {
      outboxReport = await this.kernel.dispatchPendingEffects(actor.tenantId);
    }

    return {
      evolution,
      declassifiedDirection: extracted.extracted,
      result,
      outboxReport,
    };
  }

  /** 新增典藏作品（重複 3 次後自動結晶為 0-Token Action，後續新增 0 Token 並透過 Outbox 重建 HTML） */
  async addStudioProject(
    actor: ActorContext,
    project: StudioProjectItem,
    goal?: string,
  ): Promise<{
    result: FulfillResult<FrontendDesignState>;
    outboxReport?: EffectDispatchReport;
  }> {
    const result = await this.kernel.fulfill({
      actor,
      goal: goal ?? `新增建築典藏作品 ${project.title}`,
      params: { ...project },
      planner: async () => ({
        transformCode: APPEND_PROJECT_CODE,
        tokensUsed: 110,
      }),
    });

    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir && result.tx.status === 'committed') {
      outboxReport = await this.kernel.dispatchPendingEffects(actor.tenantId);
    }
    return { result, outboxReport };
  }

  async dispose(): Promise<void> {
    this.kernel.close();
    await this.activePack.dispose();
    if (this.v2Pack) {
      await this.v2Pack.dispose();
    }
  }
}
