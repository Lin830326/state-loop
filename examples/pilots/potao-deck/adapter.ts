import { existsSync } from 'node:fs';
import { mkdir, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type {
  CrystallizationMode,
  KernelGovernanceMode,
  StateValidator,
  ValidationIssue,
  ValidationReport,
} from '../../../src/index.ts';
import {
  AlangRulePack,
  StateKernel,
} from '../../../src/index.ts';
import { durableState } from '../../shared/durable-state.ts';
import type { DurableStateDriver } from '../../shared/durable-state.ts';

export interface PotaoStoryPage {
  type: string;
  title?: string;
  subtitle?: string;
  takeaway?: string;
  badge?: string;
  [key: string]: unknown;
}

export interface PotaoStoryState {
  schema: string;
  fileName: string;
  title: string;
  subtitle?: string;
  theme?: Record<string, unknown>;
  pages: PotaoStoryPage[];
  [key: string]: unknown;
}

export interface PotaoDeckModule {
  MAX_PAGES: number;
  CAPACITY: Record<string, unknown>;
  VARIANTS: Record<string, unknown>;
  validateStory: (input: unknown) => void;
  buildStory: (
    input: unknown,
    outDir: string,
    options?: Record<string, unknown>,
  ) => Promise<Record<string, unknown>>;
}

export interface PotaoDeckKernelOptions {
  governanceMode?: KernelGovernanceMode;
  crystallizationMode?: CrystallizationMode;
  crystallizationThreshold?: number;
  dbPath?: string;
  specPath?: string;
  outDir?: string;
  repoDir?: string;
  tenantId?: string;
}

const DEFAULT_SPEC_PATH = resolve(
  fileURLToPath(new URL('./specs/potao_deck_rules.alang', import.meta.url)),
);

export const DEFAULT_POTAO_REPO_DIR = resolve(
  process.env.POTAO_DECK_REPO ||
    fileURLToPath(new URL('../../../../potao-deck', import.meta.url)),
);

const moduleCache = new Map<string, Promise<PotaoDeckModule>>();

/** Dynamically load the sibling potao-deck public ESM API without modifying any potao-deck files. */
export function loadPotaoDeckModule(repoDir: string = DEFAULT_POTAO_REPO_DIR): Promise<PotaoDeckModule> {
  const resolved = resolve(repoDir);
  const cached = moduleCache.get(resolved);
  if (cached) return cached;

  const entryPath = join(resolved, 'src', 'index.mjs');
  if (!existsSync(entryPath)) {
    throw new Error(`potao-deck entry point not found: ${entryPath}`);
  }

  const loading = import(pathToFileURL(entryPath).href) as Promise<PotaoDeckModule>;
  moduleCache.set(resolved, loading);
  return loading;
}

/** Read potao-deck's built-in b-demo-onboarding.json and validate its initial integrity. */
export async function loadPotaoSampleDeck(
  repoDir: string = DEFAULT_POTAO_REPO_DIR,
): Promise<PotaoStoryState> {
  const resolved = resolve(repoDir);
  const potao = await loadPotaoDeckModule(resolved);
  const samplePath = join(resolved, 'examples', 'b-demo-onboarding.json');
  const raw = await readFile(samplePath, 'utf8');
  const deck = JSON.parse(raw) as PotaoStoryState;
  potao.validateStory(structuredClone(deck));
  return deck;
}

/** Compose dual-layer deterministic validators: A-Lang (Z3-verified) + native potao-deck validateStory. */
export function buildPotaoValidators(
  rulePack: AlangRulePack,
  potao: Pick<PotaoDeckModule, 'validateStory' | 'MAX_PAGES'>,
): StateValidator<PotaoStoryState>[] {
  const deckBudgetValidator = rulePack.createRuleValidator<PotaoStoryState>(
    'deck_budget_rule',
    ({ after }) => ({
      page_count: Array.isArray(after.pages) ? after.pages.length : 0,
      max_pages: potao.MAX_PAGES,
    }),
  );

  // Count Unicode code points with Array.from(str).length to match potao-deck's [...str].length
  const slideTextValidator = rulePack.createListRuleValidator<
    PotaoStoryState,
    { index: number; page: PotaoStoryPage }
  >(
    'slide_text_budget_rule',
    ({ after }) =>
      (Array.isArray(after.pages) ? after.pages : []).map((page, index) => ({
        index,
        page,
      })),
    ({ index, page }) => ({
      path: `pages[${index}]`,
      input: {
        is_cover: page.type === 'cover',
        title_len: typeof page.title === 'string' ? Array.from(page.title).length : 0,
        subtitle_len: typeof page.subtitle === 'string' ? Array.from(page.subtitle).length : 0,
        has_takeaway: typeof page.takeaway === 'string' && page.takeaway.length > 0,
        takeaway_len: typeof page.takeaway === 'string' ? Array.from(page.takeaway).length : 0,
      },
    }),
  );

  const nativeStoryValidator: StateValidator<PotaoStoryState> = ({ after }): ValidationReport => {
    const issues: ValidationIssue[] = [];
    try {
      potao.validateStory(structuredClone(after));
    } catch (err) {
      issues.push({
        code: 'POTAO_VALIDATE_STORY_ERROR',
        message: err instanceof Error ? err.message : String(err),
        severity: 'error',
        path: 'pages',
      });
    }
    return { ok: issues.length === 0, issues };
  };

  return [deckBudgetValidator, slideTextValidator, nativeStoryValidator];
}

/**
 * Mount the potao-deck slide generator onto StateKernel:
 * - Dual-layer spec checks: potao_deck_rules.alang + validateStory
 * - Switchable governanceMode: direct_tx / approval_gate
 * - Optional outDir: executes buildStory() via Transactional Outbox to emit .pptx / index.html, rebuilding on Undo/Rollback
 */
export async function createPotaoDeckKernel(
  initialState?: PotaoStoryState,
  options: PotaoDeckKernelOptions = {},
): Promise<{
  kernel: StateKernel<PotaoStoryState>;
  driver: DurableStateDriver<PotaoStoryState>;
  rulePack: AlangRulePack;
  potao: PotaoDeckModule;
  dispose: () => Promise<void>;
}> {
  const repoDir = resolve(options.repoDir ?? DEFAULT_POTAO_REPO_DIR);
  const potao = await loadPotaoDeckModule(repoDir);
  const seedState = initialState
    ? structuredClone(initialState)
    : await loadPotaoSampleDeck(repoDir);

  const rulePack = await AlangRulePack.compileFromFile(options.specPath ?? DEFAULT_SPEC_PATH);
  const { driver, store } = durableState<PotaoStoryState>({
    domain: 'potao-deck',
    initialState: seedState,
    scopeFilter: options.tenantId
      ? (full, actor) => {
          if (actor.tenantId !== options.tenantId) {
            throw new Error(`RLS access denied: tenant ${actor.tenantId} cannot access this presentation project`);
          }
          return full;
        }
      : undefined,
  }, options.dbPath);

  const targetOutDir = options.outDir ? resolve(options.outDir) : undefined;
  let kernel: StateKernel<PotaoStoryState>;

  try {
    kernel = new StateKernel<PotaoStoryState>({
      driver,
      store,
      governanceMode: options.governanceMode ?? 'direct_tx',
      rulePacks: [rulePack],
      validators: buildPotaoValidators(rulePack, potao),
      crystallizationMode: options.crystallizationMode ?? 'auto',
      crystallizationThreshold: options.crystallizationThreshold ?? 3,
      effectExtractor: targetOutDir
        ? ({ tx }) => [
            {
              effectName: 'render_deck',
              payload: {
                txId: tx.txId,
                version: tx.nextVersion,
                prevVersion: tx.baseVersion,
                outDir: targetOutDir,
              },
              idempotencyKey: `render_deck:${tx.txId}:v${tx.nextVersion}`,
              maxAttempts: 2,
            },
          ]
        : undefined,
    });

    if (targetOutDir) {
      kernel.registerEffectHandler('render_deck', {
        execute: async (effect) => {
          const version = Number(effect.payload.version);
          const state = driver.getVersionState(version) ?? driver.getFullState();
          await mkdir(targetOutDir, { recursive: true });
          // buildStory handles asset evidence and file I/O; always pass a deep clone to protect immutable version snapshots
          await potao.buildStory(structuredClone(state), targetOutDir);
        },
        compensate: async () => {
          const rolledBackState = driver.getFullState();
          await mkdir(targetOutDir, { recursive: true });
          await potao.buildStory(structuredClone(rolledBackState), targetOutDir);
        },
      });
    }
  } catch (err) {
    await rulePack.dispose();
    throw err;
  }

  return {
    kernel,
    driver,
    rulePack,
    potao,
    dispose: async () => {
      kernel.close();
      await rulePack.dispose();
    },
  };
}
