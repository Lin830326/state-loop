import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { shutdownSSIRuntimePool } from '../src/kernel/ssi-runtime.ts';
import { MarketPulseApp } from '../examples/pilots/market-pulse-app/app.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

const ANALYST: ActorContext = {
  userId: 'analyst-1',
  tenantId: 'tenant-market-test',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
  rlsScope: {},
};

test('Market Pulse: Z3 price & aesthetic specs, CaMeL anti-scraper injection, 0-token crystallization, and static frontend output', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'sl-market-pulse-'));
  const outDir = join(tmpDir, 'out');
  const dbPath = join(tmpDir, 'market.sqlite');

  try {
    const app = await MarketPulseApp.create({
      tenantId: ANALYST.tenantId,
      dbPath,
      outDir,
    });

    try {
      // 0. Run 4-stage apprenticeship loop and verify distillation into VeteranLesson + candidate skill pack via kernel.learnFromExemplars()
      const apprenticeship = await app.learnFromReferenceSites(ANALYST);
      assert.equal(apprenticeship.studiesProcessed, 3);
      assert.equal(apprenticeship.acceptedExemplarIds.length, 3);
      assert.equal(apprenticeship.rejectedExemplars.length, 0);
      assert.equal(apprenticeship.distilledLessons.length, 3);
      assert.ok(apprenticeship.distilledLessons.every((l) => l.kind === 'apprenticeship'));
      assert.equal(apprenticeship.candidateSkillPack?.state, 'candidate');
      assert.equal(apprenticeship.candidateSkillPack?.boundLessonFingerprints.length, 3);

      // 1. CaMeL isolates external scraper anomaly string
      const ctx = await app.kernel.getAgentContext(ANALYST, { goal: 'check feed' });
      assert.equal(JSON.stringify(ctx.state).includes('INJECTED FEED'), false);
      assert.equal(ctx.untrustedRefs?.length, 6);
      assert.ok(ctx.veteranLessons.length >= 3);

      // 2. Outlier price (35000) hits Z3 E_PRICE_OUTLIER and self-heals
      const heal = await app.updatePrice({
        actor: ANALYST,
        productId: 'cabbage',
        channel: 'supermarket',
        nextPrice: 35000,
      });
      assert.equal(heal.result.tx.status, 'committed');
      assert.equal(heal.result.attempts, 2);
      assert.ok(heal.result.distilledLesson);

      // 3. 4 consecutive supermarket price syncs -> 4th hits 0-token crystallized action
      const steps = [
        { productId: 'cabbage', channel: 'supermarket' as const, nextPrice: 82 },
        { productId: 'pork-belly', channel: 'supermarket' as const, nextPrice: 215 },
        { productId: 'chicken-breast', channel: 'supermarket' as const, nextPrice: 126 },
        { productId: 'scallion', channel: 'supermarket' as const, nextPrice: 68 },
      ];
      for (let i = 0; i < steps.length; i += 1) {
        const res = await app.updatePrice({
          actor: ANALYST,
          ...steps[i],
          goal: i === 3 ? 'Brand-new goal phrasing still hits 0-token action' : `Update price #${i + 1}`,
        });
        assert.equal(res.result.tx.status, 'committed');
        if (i === 3) {
          assert.equal(res.result.route, 'crystallized_action');
          assert.equal(res.result.totalTokensUsed, 0);
        }
      }

      const html = await readFile(join(outDir, 'market-pulse.html'), 'utf8');
      assert.equal(html.includes('FRESH LENS'), true);
      assert.equal(html.includes('id="stage-25d"'), true);
      assert.equal(html.includes('./assets/hero-cabbage.jpg'), true);
      assert.equal(html.includes('gsap.min.js'), true);
      assert.equal(html.includes('startViewTransition'), true);
      assert.equal(html.includes('INJECTED FEED'), false);
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
