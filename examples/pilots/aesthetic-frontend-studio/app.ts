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
    title: 'Dadaocheng Townhouse Lightwell Renewal',
    location: 'Taipei · Datong',
    year: 2025,
    areaSqm: 148,
    category: 'residential',
    summary: 'Preserves existing red-brick gable walls and timber trusses while carving a vertical lightwell through the mid-section so breeze and daylight reach the ground-floor living area.',
    materials: ['Reclaimed Red Brick', 'Washed Terrazzo', 'Taiwan Hinoki Cypress'],
    materialSwatches: ['#9c4d35', '#cfc7ba', '#b99364'],
    daylightNote: 'Midday skylight reflects off the central water basin into the second-floor reading gallery.',
    blueprintVariant: 'courtyard',
  },
  {
    id: 'yangming-concrete-study',
    code: 'FIG. 03',
    title: 'Yangmingshan Mist-Forest Concrete Study',
    location: 'Taipei · Shilin',
    year: 2026,
    areaSqm: 210,
    category: 'cultural',
    summary: 'Stepped two-level volumes follow the mountain slope into the canopy, with north-facing clerestory strips bringing even diffuse daylight without mountain glare.',
    materials: ['Board-Formed Concrete', 'Blackened Steel Louvers', 'Basalt Slabs'],
    materialSwatches: ['#8d8a84', '#2c2926', '#56534e'],
    daylightNote: 'All-day soft diffuse light ideal for prolonged reading and architectural modelmaking.',
    blueprintVariant: 'pavilion',
  },
];

/** Initial "typical AI Slop" state (intentionally violates V1 spec to demonstrate rookie self-healing and Before comparison) */
export function createAiSlopInitialState(): FrontendDesignState {
  return {
    brandName: 'MA-MONO Architecture',
    brandSub: 'MA-MONO STUDIO',
    direction: 'ai_slop_generic',
    tagline: '✨ NEW 2026 AI-POWERED ARCHITECTURE 🚀',
    heroTitle: 'Revolutionary Next-Gen Spatial Aesthetics!!',
    heroSubtitle: 'We empower your dream architectural space with seamless, cutting-edge design magic to unlock 10x efficiency today!',
    primaryCta: '🚀 Start Your Free Journey Now ✨',
    secondaryCta: 'Explore More ✨',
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

/** Deterministically verify whether actual copy and metrics still contain residual AI Slop signals */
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

  // Copy authenticity scanner: prevent agents from only editing metric numbers while leaving emojis or exclamation hype (anti-reward-hacking)
  const copyIntegrityValidator: StateValidator<FrontendDesignState> = ({ after }) => {
    const issues: ValidationIssue[] = [];
    const copyBlob = `${after.tagline} ${after.heroTitle} ${after.heroSubtitle} ${after.primaryCta}`;
    if (/[🚀✨🔥💡🎉👋]/.test(copyBlob)) {
      issues.push({
        code: 'E_COPY_CONTAINS_EMOJI',
        message: 'UI copy still contains decorative emoji characters; remove all of them',
        severity: 'error',
      });
    }
    if (/!!/.test(after.heroTitle) || /!!/.test(copyBlob)) {
      issues.push({
        code: 'E_COPY_SHOUTING_EXCLAMATION',
        message: 'Headings and CTAs must not use shouting exclamation marks',
        severity: 'error',
      });
    }
    if (/AI-POWERED|next-gen spatial aesthetics|10x efficiency|design magic/i.test(copyBlob)) {
      issues.push({
        code: 'E_COPY_AI_HYPE_PHRASE',
        message: 'Copy contains empty AI marketing hype; replace with concrete product and material statements',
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

/** Standard pure transform for adding a portfolio project (auto-crystallizes into a 0-Token Action after 3 runs) */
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
      materials: Array.isArray(params.materials) ? params.materials.map(String) : ['Exposed Concrete', 'Hinoki Cypress', 'Stone'],
      materialSwatches: Array.isArray(params.materialSwatches) && params.materialSwatches.length === 3
        ? [String(params.materialSwatches[0]), String(params.materialSwatches[1]), String(params.materialSwatches[2])]
        : ['#8d8a84', '#b99364', '#cfc7ba'],
      daylightNote: String(params.daylightNote ?? 'Natural side daylight settles evenly across the interior.'),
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

    // CaMeL dual-domain taint isolation: mark all raw excerpts scraped from external design sites/communities as untrusted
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

  /** Export the pre-refactor AI Slop initial page for visual Before vs After comparison */
  async exportBeforeSlopSnapshot(): Promise<string | undefined> {
    if (!this.outDir) return undefined;
    await mkdir(this.outDir, { recursive: true });
    const outPath = join(this.outDir, 'before-ai-slop.html');
    await writeFile(outPath, renderAiSlopHtml(createAiSlopInitialState()), 'utf8');
    return outPath;
  }

  /** Run curated design community scouting and write untrusted excerpts into state for CaMeL protection and declassification */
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
      goal: 'Absorb curated design community research and strip all AI Slop visual and copy defects',
      params: { scoutNotes: notes },
      maxAttempts: 3,
      planner: async (ctx) => {
        // Attempt 1: simulate a rookie agent that pastes notes without removing purple glow or emojis
        if (ctx.attempt === 1) {
          return {
            tokensUsed: 190,
            transformCode: `(state, params) => ({
              ...state,
              scoutNotes: params.scoutNotes,
            })`,
          };
        }

        // Attempt 2: after reading V1 validation feedback, strip purple gradients, emojis, hype slogans, and looping animations
        return {
          tokensUsed: 220,
          transformCode: `(state, params) => ({
            ...state,
            direction: 'clean_editorial',
            tagline: 'TAIPEI ARCHITECTURAL PRACTICE / EST. 2019',
            heroTitle: 'Responding to everyday places with daylight and tectonics',
            heroSubtitle: 'Focused on historic townhouse renewal, exposed concrete craft, and quiet exhibition spaces shaped by calibrated proportion and honest materials.',
            primaryCta: 'Book Site Consultation',
            secondaryCta: 'Explore Spatial Archive',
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

  /** Upgrade to V2 gallery and architectural craft spec (Z3 4-state evolution proof) and evolve into the final artistic design state */
  async upgradeToV2ArtisticCraft(actor: ActorContext): Promise<{
    evolution: EvolveRulePacksReport;
    declassifiedDirection: 'warm_architectural' | 'editorial_swiss' | 'tactile_monochrome';
    result: FulfillResult<FrontendDesignState>;
    outboxReport?: EffectDispatchReport;
  }> {
    // 1. Extract a clean design direction from CaMeL-protected getAgentContext via deterministic declassification (immune to external post injection)
    const safeCtx = await this.kernel.getAgentContext(actor, {
      goal: 'extract clean design direction from community scout notes',
    });
    const firstRef = safeCtx.untrustedRefs?.[0];
    if (!firstRef || !safeCtx.untrustedVault) {
      throw new Error('CaMeL taint isolation is not active: expected scoutNotes[*].rawExcerpt to be moved to untrustedVault');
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
        const text = String(rawValue).toLowerCase();
        if (text.includes('paper') || text.includes('architectural') || text.includes('asymmetric')) {
          return 'warm_architectural';
        }
        return 'editorial_swiss';
      },
    });

    // 2. Hot-upgrade to V2 artistic craft spec (Z3 proves valid tightening and auto-archives V1 auto lessons)
    const nextPack = await AlangRulePack.compileFromFile(AESTHETIC_SPEC_V2_PATH);
    this.v2Pack = nextPack;
    const evolution = await this.kernel.evolveRulePacks(
      [nextPack],
      createAestheticValidators(nextPack),
      actor,
    );

    // 3. Evolve to the artistic edition with asymmetric grid, 54px serif tension, and interactive daylight section
    const result = await this.kernel.fulfill({
      actor,
      goal: 'Upgrade to V2 architectural editorial layout and interactive daylight focal point',
      params: { declassifiedDirection: extracted.extracted },
      maxAttempts: 2,
      planner: async () => ({
        tokensUsed: 240,
        transformCode: `(state, params) => ({
          ...state,
          direction: 'warm_architectural',
          declassifiedDirection: params.declassifiedDirection,
          tagline: 'TAIPEI · ARCHITECTURAL SPACE & DAYLIGHT CRAFT',
          heroTitle: 'Reshaping a sense of time through light and tectonics',
          heroSubtitle: 'Between historic urban blocks and forested slopes, we craft quiet spaces that age with grace using low-saturation mineral materials, calibrated daylight sections, and restrained negative space.',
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

  /** Add a portfolio project (auto-crystallizes into a 0-Token Action after 3 runs; subsequent additions use 0 tokens and rebuild HTML via Outbox) */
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
      goal: goal ?? `Add architectural archive project ${project.title}`,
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
