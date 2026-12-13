import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ActorContext } from '../../../src/index.ts';
import { MarketPulseApp } from './app.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_OUT_DIR = resolve(CURRENT_DIR, 'output');

const MARKET_EDITOR: ActorContext = {
  userId: 'wuhe-market-analyst',
  tenantId: 'tenant-market-pulse',
  roles: ['editor', 'approver'],
  permissions: [
    'snapshot:read',
    'state:commit',
    'state:approve',
    'state:rollback',
    'recipe:promote',
  ],
  rlsScope: {},
};

async function main(): Promise<void> {
  const app = await MarketPulseApp.create({
    tenantId: MARKET_EDITOR.tenantId,
    outDir: DEFAULT_OUT_DIR,
  });

  try {
    // 1. 執行「複刻 -> 理解 -> 學習 -> 應用」四階段臨摹循環，沉澱 Newscan / S5-Style / 2.5D 經驗要素與候選技能包
    const learned = await app.learnFromReferenceSites(MARKET_EDITOR);
    console.log(
      `[Market Pulse] 臨摹師承循環完成（Replicate -> Deconstruct -> Distill -> Apply）：通過 ${learned.acceptedExemplarIds.length}/${learned.totalExemplars} 筆，沉澱 ${learned.distilledLessons.length} 條 apprenticeship 準則，候選技能包=${learned.candidateSkillPack?.name ?? 'none'} (${learned.candidateSkillPack?.state ?? '-'})`,
    );

    // 2. 驗證 CaMeL 遮罩外部行情爬蟲裡的注入文字（鮭魚菲力 scrapedFeedNote）
    const ctx = await app.kernel.getAgentContext(MARKET_EDITOR, {
      goal: 'inspect market scraped feed safely',
    });
    const leaked = JSON.stringify(ctx.state).includes('INJECTED FEED');
    console.log(`[Market Pulse] CaMeL 外部爬蟲防注入：惡意字串外洩=${leaked}，隔離參照=${ctx.untrustedRefs?.length ?? 0} 筆`);

    // 連續同步 4 筆社區超市最新報價，第 4 筆自動命中 0-Token 結晶 Action 並由 Outbox 產出最新純前端 HTML
    const updates = [
      { productId: 'cabbage', channel: 'supermarket' as const, nextPrice: 82, goal: '同步超市高山高麗菜最新報價' },
      { productId: 'pork-belly', channel: 'supermarket' as const, nextPrice: 215, goal: '同步超市台灣溫體豬五花報價' },
      { productId: 'chicken-breast', channel: 'supermarket' as const, nextPrice: 126, goal: '同步超市國產清雞胸單價' },
      { productId: 'scallion', channel: 'supermarket' as const, nextPrice: 68, goal: '即時更新超市三星青蔥今日售價' },
    ];

    const summary: string[] = [];
    for (const u of updates) {
      const { result } = await app.updatePrice({ actor: MARKET_EDITOR, ...u });
      summary.push(`${u.productId}:${result.route}(${result.totalTokensUsed}tok)`);
    }
    console.log(`[Market Pulse] 報價更新與 0-Token 結晶：${summary.join(' -> ')}`);
    console.log(`[Market Pulse] 純前端互動網站已輸出：${resolve(DEFAULT_OUT_DIR, 'market-pulse.html')}`);
  } finally {
    await app.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
