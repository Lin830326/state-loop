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

/** 動態載入鄰近 potao-deck 的公開 ESM API（不修改 potao-deck 任何檔案） */
export function loadPotaoDeckModule(repoDir: string = DEFAULT_POTAO_REPO_DIR): Promise<PotaoDeckModule> {
  const resolved = resolve(repoDir);
  const cached = moduleCache.get(resolved);
  if (cached) return cached;

  const entryPath = join(resolved, 'src', 'index.mjs');
  if (!existsSync(entryPath)) {
    throw new Error(`找不到 potao-deck 進入點：${entryPath}`);
  }

  const loading = import(pathToFileURL(entryPath).href) as Promise<PotaoDeckModule>;
  moduleCache.set(resolved, loading);
  return loading;
}

/** 讀取 potao-deck 內建 b-demo-onboarding.json 並驗證其初始完整性 */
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

/** 組合雙層確定性校驗器：A-Lang（Z3 驗證過）+ potao-deck 原生 validateStory */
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

  // Unicode 字數採 Array.from(str).length，與 potao-deck 的 [...str].length 完全一致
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
 * 將 potao-deck 簡報產生器掛載至 StateKernel：
 * - 雙層規格檢查：potao_deck_rules.al + validateStory
 * - 治理模式可切換 direct_tx / approval_gate
 * - 可選 outDir：透過 Transactional Outbox 執行 buildStory() 寫出 .pptx / index.html，Undo/Rollback 時補償重建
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
            throw new Error(`RLS 拒絕存取：租戶 ${actor.tenantId} 無權操作簡報專案`);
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
          // buildStory 會處理資源證據與寫檔，一律傳入深拷貝以保護不可變版本快照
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
