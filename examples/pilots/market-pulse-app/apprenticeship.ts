/**
 * Four-stage "Apprenticeship Loop" turning an intern agent into a seasoned craftsman,
 * backed directly by StateKernel's built-in `kernel.learnFromExemplars()`:
 *   1. Replicate: external design showcase exemplars are locked into the CaMeL UntrustedPayloadVault
 *   2. Deconstruct: a write-free isolated deconstructor extracts structural skeletons, hook mechanics, and closed-enum archetypes
 *   3. Distill: after deterministic declassification and zero-leak scanning, writes VeteranLesson (kind='apprenticeship') and synthesizes a candidate ConsolidatedSkillPack
 *   4. Apply: enters Holdout -> Canary -> Active; ineffective skills are automatically retired via CUSUM + ablation with bound lessons archived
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

/** Empirical deconstruction samples targeting brand marketing sites (Newscan) + Japanese minimal 2.5D design systems */
export const APPRENTICESHIP_STUDY_SET: ReferenceSiteStudy[] = [
  {
    id: 'study-newscan-food-brands',
    sourceLabel: 'Newscan Brand Cases (Namchow Sanuki / Rododo / Chunghwa Food / ABC Cooking)',
    sourceUrl: 'https://www.newscan.com.tw/web-design-cases/famous.htm',
    category: 'tw_brand_marketing',
    replicatedStructure:
      'Above the fold, appetizing real ingredient/dish photography occupies 55%+ of visual weight, paired with a pain-point headline and an immediate interactive hook button that convinces visitors to scroll within 3 seconds.',
    deconstructedHook:
      'Everyday shoppers feel nothing for abstract 3D geometric blocks; tactile close-up food photography with natural droplets and marbling, paired with concrete "how much you save per second" contrast, is the real marketing hook.',
    distilledPrinciple:
      'Marketing hero sections must use realistic photography as the visual centerpiece rather than cold abstract 3D pillars, hooking shopping pain points with concrete savings contrast within 3 seconds.',
    triggerCode: 'CRAFT_APP_HOOK_PHOTOGRAPHY',
  },
  {
    id: 'study-jp-minimal-25d',
    sourceLabel: 'Japanese Minimal 2.5D Editorial Marketing (S5-Style / I/O 3000 / Editorial Depth)',
    sourceUrl: 'https://www.s5-style.com/',
    category: 'jp_minimal_25d',
    replicatedStructure:
      'Generous warm washi negative space (Ma) + vertical typographic anchor + 2.5D multi-layer depth (base real ingredient photo, middle hairline callout leaders, top floating price cards shifting in parallax with cursor and scroll).',
    deconstructedHook:
      'Instead of heavy WebGL, lightweight 2.5D depth layering and pop-up-book reveal choreography deliver both quiet luxury and interactive delight.',
    distilledPrinciple:
      'Use Japanese 2.5D three-layer depth (base photography x hairline callout leaders x floating price cards) instead of heavy WebGL, paired with vertical display anchors and generous washi whitespace.',
    triggerCode: 'CRAFT_JP_25D_LAYERING',
  },
  {
    id: 'study-scroll-addiction-loop',
    sourceLabel: 'Micro-Interactions & Scroll Narrative (GSAP ScrollTrigger + View Transitions + Typewriter)',
    sourceUrl: 'https://emilkowal.ski/',
    category: 'ui_craft_motion',
    replicatedStructure:
      'Clicking an ingredient immediately triggers a viewfinder focus lock, View Transitions card flip, rolling number counter, and interruptible typewriter plain-language advice; scrolling into the next chapter unfolds layered 2.5D cards into a 30-second smart-shopper mini-game and download CTA.',
    deconstructedHook:
      'Every click delivers immediate positive feedback (visual + savings score + insight reveal), creating a compelling loop: scan one item -> see savings -> scan the next -> test your price intuition -> download the app.',
    distilledPrinciple:
      'Interactive marketing pages should establish a continuous hook cadence (scan feedback -> rolling numbers -> typewriter reveal -> mini-game -> download conversion) with every animation immediately interruptible.',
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
 * Execute the "Replicate -> Deconstruct -> Distill -> Apply" apprenticeship cycle via StateKernel's native `learnFromExemplars()`:
 *   - Source domain allowlist enforcement (only authorized design references accepted)
 *   - CaMeL physical isolation + closed-enum declassification + prompt-injection and sensitive-literal scanning
 *   - Distills `kind = 'apprenticeship'` veteran lessons and synthesizes a candidate `ConsolidatedSkillPack`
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
