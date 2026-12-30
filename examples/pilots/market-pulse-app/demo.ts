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
    // 1. Run the 4-stage apprenticeship cycle (Replicate -> Deconstruct -> Distill -> Apply) to distill Newscan / S5-Style / 2.5D principles and candidate skill pack
    const learned = await app.learnFromReferenceSites(MARKET_EDITOR);
    console.log(
      `[Market Pulse] Apprenticeship cycle done (Replicate -> Deconstruct -> Distill -> Apply): accepted ${learned.acceptedExemplarIds.length}/${learned.totalExemplars}, distilled ${learned.distilledLessons.length} apprenticeship lessons, candidate skill pack=${learned.candidateSkillPack?.name ?? 'none'} (${learned.candidateSkillPack?.state ?? '-'})`,
    );

    // 2. Verify CaMeL masks prompt-injection strings in external scraped market notes (salmon fillet scrapedFeedNote)
    const ctx = await app.kernel.getAgentContext(MARKET_EDITOR, {
      goal: 'inspect market scraped feed safely',
    });
    const leaked = JSON.stringify(ctx.state).includes('INJECTED FEED');
    console.log(`[Market Pulse] CaMeL scraped-feed defense: malicious string leaked=${leaked}, isolated refs=${ctx.untrustedRefs?.length ?? 0}`);

    // Sync 4 consecutive supermarket prices; the 4th auto-hits the 0-Token crystallized Action and Outbox emits the static HTML
    const updates = [
      { productId: 'cabbage', channel: 'supermarket' as const, nextPrice: 82, goal: 'Sync latest supermarket price for alpine cabbage' },
      { productId: 'pork-belly', channel: 'supermarket' as const, nextPrice: 215, goal: 'Sync latest supermarket price for local pork belly' },
      { productId: 'chicken-breast', channel: 'supermarket' as const, nextPrice: 126, goal: 'Sync latest supermarket unit price for chicken breast' },
      { productId: 'scallion', channel: 'supermarket' as const, nextPrice: 68, goal: 'Update today supermarket price for Sanxing scallions' },
    ];

    const summary: string[] = [];
    for (const u of updates) {
      const { result } = await app.updatePrice({ actor: MARKET_EDITOR, ...u });
      summary.push(`${u.productId}:${result.route}(${result.totalTokensUsed}tok)`);
    }
    console.log(`[Market Pulse] Price updates & 0-Token crystallization: ${summary.join(' -> ')}`);
    console.log(`[Market Pulse] Interactive frontend site exported to: ${resolve(DEFAULT_OUT_DIR, 'market-pulse.html')}`);
  } finally {
    await app.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
