import { cp, mkdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AlangRulePack,
  StateKernel,
} from '../../../src/index.ts';
import type {
  ActorContext,
  EffectDispatchReport,
  FieldLabelMap,
  FulfillResult,
  StateValidator,
} from '../../../src/index.ts';
import { runApprenticeshipCycle } from './apprenticeship.ts';
import type { ApprenticeshipRunReport } from './apprenticeship.ts';
import { createInitialMarketPulseState } from './data.ts';
import type { ChannelId, MarketPulseState } from './data.ts';
import { renderMarketPulseHtml } from './renderer.ts';
import { durableState } from '../../shared/durable-state.ts';
import type { DurableStateDriver } from '../../shared/durable-state.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
export const MARKET_PULSE_SPEC_PATH = resolve(CURRENT_DIR, 'specs/market_pulse_v1.alang');
export const MARKET_PULSE_ASSETS_DIR = resolve(CURRENT_DIR, 'assets');

function createMarketValidators(pack: AlangRulePack): StateValidator<MarketPulseState>[] {
  const priceValidator = pack.createListRuleValidator<
    MarketPulseState,
    MarketPulseState['products'][number]
  >(
    'market_item_price_rule',
    (ctx) => ctx.after.products,
    (item) => ({
      path: `products.${item.id}`,
      input: {
        current_price: item.channelPrices.supermarket,
        last_year_price: item.lastYearAvg,
        last_quarter_price: item.lastQuarterAvg,
        channel_count: Object.keys(item.channelPrices).length,
      },
    }),
  );

  const uiCraftValidator = pack.createRuleValidator<MarketPulseState>(
    'market_ui_craft_rule',
    (ctx) => ({
      purple_glow_count: ctx.after.uiMetrics.purpleGlowCount,
      emoji_icon_count: ctx.after.uiMetrics.emojiIconCount,
      heading_body_ratio_x100: ctx.after.uiMetrics.headingBodyRatioX100,
      has_camera_scanner_moment: ctx.after.uiMetrics.hasCameraScannerMoment,
      has_scroll_choreography: ctx.after.uiMetrics.hasScrollChoreography,
      has_typewriter_feedback: ctx.after.uiMetrics.hasTypewriterFeedback,
    }),
  );

  return [priceValidator, uiCraftValidator];
}

export const UPDATE_CHANNEL_PRICE_CODE = `(state, params) => ({
  ...state,
  products: state.products.map((item) =>
    item.id === String(params.productId)
      ? {
          ...item,
          channelPrices: {
            ...item.channelPrices,
            [String(params.channel)]: Number(params.nextPrice),
          },
        }
      : item,
  ),
})`;

export class MarketPulseApp {
  readonly driver: DurableStateDriver<MarketPulseState>;
  readonly kernel: StateKernel<MarketPulseState>;
  readonly outDir?: string;
  readonly tenantId: string;
  private readonly pack: AlangRulePack;

  private constructor(input: {
    driver: DurableStateDriver<MarketPulseState>;
    kernel: StateKernel<MarketPulseState>;
    pack: AlangRulePack;
    outDir?: string;
    tenantId: string;
  }) {
    this.driver = input.driver;
    this.kernel = input.kernel;
    this.pack = input.pack;
    this.outDir = input.outDir;
    this.tenantId = input.tenantId;
  }

  static async create(options: {
    tenantId?: string;
    dbPath?: string;
    outDir?: string;
  } = {}): Promise<MarketPulseApp> {
    const tenantId = options.tenantId ?? 'tenant-market-pulse';
    const pack = await AlangRulePack.compileFromFile(MARKET_PULSE_SPEC_PATH);
    const { driver, store } = durableState<MarketPulseState>({
      domain: 'market-pulse-app',
      initialState: createInitialMarketPulseState(),
    }, options.dbPath);

    // CaMeL 雙域防護：所有外部爬蟲抓回來的市場備註皆標為 untrusted
    const fieldLabels: FieldLabelMap = {
      'products[*].scrapedFeedNote': {
        integrityLevel: 'untrusted',
        confidentialityClearance: {
          tenantId,
          requiredPermissions: ['snapshot:read'],
          rlsScopeTag: 'market:scraped_feed',
        },
        provenanceDagRoot: 'root-market-scraped-feed',
        ancestorSourceIds: [801],
      },
    };

    const kernel = new StateKernel<MarketPulseState>({
      driver,
      store,
      governanceMode: 'direct_tx',
      rulePacks: [pack],
      validators: createMarketValidators(pack),
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      actionMatchStrategy: 'param_keys_unique',
      fieldLabels,
      autoTelemetry: true,
      effectExtractor: ({ tx }) => {
        if (!options.outDir) return [];
        return [
          {
            effectName: 'emit_market_pulse_site',
            payload: { version: tx.nextVersion, goal: tx.goal },
            maxAttempts: 3,
          },
        ];
      },
    });

    if (options.outDir) {
      const targetDir = options.outDir;
      const emitSite = async (): Promise<void> => {
        await mkdir(targetDir, { recursive: true });
        await cp(MARKET_PULSE_ASSETS_DIR, join(targetDir, 'assets'), { recursive: true, force: true });
        const latest = driver.getFullState();
        const ver = driver.getCurrentVersion();
        await writeFile(
          join(targetDir, 'market-pulse.html'),
          renderMarketPulseHtml(latest, ver),
          'utf8',
        );
      };
      kernel.registerEffectHandler('emit_market_pulse_site', {
        execute: async () => emitSite(),
        compensate: async () => emitSite(),
      });
    }

    return new MarketPulseApp({ driver, kernel, pack, outDir: options.outDir, tenantId });
  }

  /** 執行「複刻 → 理解 → 學習 → 應用」四階段臨摹師承循環，將設計網站經驗經 CaMeL 去汙點沉澱至老員工記憶庫與候選技能包 */
  async learnFromReferenceSites(actor: ActorContext): Promise<ApprenticeshipRunReport> {
    return runApprenticeshipCycle(this.kernel, actor);
  }

  /** 更新單一通路單品報價（第 1 次若輸入異常離群價自動撞牆自癒，重複 3 次自動結晶成 0-Token Action） */
  async updatePrice(input: {
    actor: ActorContext;
    productId: string;
    channel: ChannelId;
    nextPrice: number;
    goal?: string;
  }): Promise<{
    result: FulfillResult<MarketPulseState>;
    outboxReport?: EffectDispatchReport;
  }> {
    const result = await this.kernel.fulfill({
      actor: input.actor,
      goal: input.goal ?? `更新 ${input.productId} 於 ${input.channel} 通路最新報價`,
      params: {
        productId: input.productId,
        channel: input.channel,
        nextPrice: input.nextPrice,
      },
      maxAttempts: 3,
      planner: async (ctx) => {
        const hitOutlier = ctx.previousErrors.some((e) =>
          e.issues.some(
            (i) =>
              i.code?.includes('E_PRICE_OUTLIER') ||
              i.code?.includes('E_PRICE_TOO_LOW') ||
              i.code?.includes('out_of_range'),
          ),
        );
        if (hitOutlier) {
          return {
            tokensUsed: 120,
            transformCode: `(state, params) => ({
              ...state,
              products: state.products.map((item) =>
                item.id === String(params.productId)
                  ? {
                      ...item,
                      channelPrices: {
                        ...item.channelPrices,
                        [String(params.channel)]: Math.min(20000, Math.max(5, Number(params.nextPrice))),
                      },
                    }
                  : item,
              ),
            })`,
          };
        }
        return {
          tokensUsed: 95,
          transformCode: UPDATE_CHANNEL_PRICE_CODE,
        };
      },
    });

    let outboxReport: EffectDispatchReport | undefined;
    if (this.outDir && result.tx.status === 'committed') {
      outboxReport = await this.kernel.dispatchPendingEffects(input.actor.tenantId);
    }
    return { result, outboxReport };
  }

  async dispose(): Promise<void> {
    this.kernel.close();
    await this.pack.dispose();
  }
}
