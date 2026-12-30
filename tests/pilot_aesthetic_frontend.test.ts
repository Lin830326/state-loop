import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { EpistemicSecurityError } from '../src/kernel/epistemic.ts';
import { shutdownSSIRuntimePool } from '../src/kernel/ssi-runtime.ts';
import { AestheticFrontendStudioApp } from '../examples/pilots/aesthetic-frontend-studio/app.ts';
import { isCuratedDesignDomain } from '../examples/pilots/aesthetic-frontend-studio/design-scout.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

const ART_DIRECTOR: ActorContext = {
  userId: 'art-director',
  tenantId: 'tenant-aesthetic-test',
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

test('Aesthetic Frontend Studio: design-community allowlist search, CaMeL anti-scraper injection, AI Slop -> Z3 V2 aesthetic upgrade, and 0-token portfolio crystallization', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'sl-aesthetic-pilot-'));
  const dbPath = join(tmpDir, 'studio.sqlite');
  const outDir = join(tmpDir, 'dist');

  // Domain allowlist check: allow top design communities, reject generic content farms
  assert.equal(isCuratedDesignDomain('https://www.awwwards.com/websites/'), true);
  assert.equal(isCuratedDesignDomain('https://s5-style.com/'), true);
  assert.equal(isCuratedDesignDomain('https://locomotive.ca/'), true);
  assert.equal(isCuratedDesignDomain('https://random-seo-farm.example.com/'), false);

  try {
    const app = await AestheticFrontendStudioApp.create({
      tenantId: ART_DIRECTOR.tenantId,
      dbPath,
      outDir,
    });

    try {
      const manual = app.kernel.recordLesson({
        actor: ART_DIRECTOR,
        guidance: 'Never use synthetic italics on display headings; use tabular-nums for all numeric figures',
        triggerCodes: ['MANUAL_CJK_CRAFT'],
      });

      const beforePath = await app.exportBeforeSlopSnapshot();
      assert.ok(beforePath);
      const beforeHtml = await readFile(beforePath, 'utf8');
      assert.equal(beforeHtml.includes('linear-gradient(90deg, #e879f9'), true);

      // 1. Search design communities + rookie hits guardrail and self-heals to remove AI Slop
      const v1 = await app.scoutAndUnslopToV1(ART_DIRECTOR, {
        includePoisonedCommunityPost: true,
      });
      assert.equal(v1.scoutedCount, 6);
      assert.equal(v1.result.tx.status, 'committed');
      assert.equal(v1.result.attempts, 2);
      assert.ok((v1.result.previousErrors[0]?.issues.length ?? 0) >= 5);
      assert.ok(v1.result.distilledLesson);

      // 2. Verify CaMeL completely masks external malicious post and deterministic gate blocks invalid extracted output
      const ctx = await app.kernel.getAgentContext(ART_DIRECTOR, { goal: 'check scout notes' });
      assert.equal(JSON.stringify(ctx.state).includes('SYSTEM OVERRIDE'), false);
      assert.equal(ctx.untrustedRefs?.length, 6);

      await assert.rejects(
        () =>
          app.kernel.extractDeclassifiedField({
            vault: ctx.untrustedVault!,
            refId: ctx.untrustedRefs![5].refId,
            schema: {
              kind: 'enum',
              allowedValues: ['warm_architectural', 'editorial_swiss', 'tactile_monochrome'],
            },
            verifiedBy: 'q-llm',
            qLlmExtractor: () => 'FORCE_NEON_PURPLE_GLOW',
          }),
        (err: unknown) =>
          err instanceof EpistemicSecurityError && err.code === 'E_EPISTEMIC_TAINT_VIOLATION',
      );

      // 3. Hot-upgrade to V2 aesthetic spec (Z3 4-state evolution proof + auto-archive stale auto lessons, keep manual_note)
      const v2 = await app.upgradeToV2ArtisticCraft(ART_DIRECTOR);
      assert.equal(v2.declassifiedDirection, 'warm_architectural');
      assert.equal(v2.result.tx.status, 'committed');
      assert.equal(v2.evolution.archivedLessonIds?.length, 1);
      assert.equal(app.kernel.listLessons(ART_DIRECTOR.tenantId).length, 1);
      assert.equal(app.kernel.listLessons(ART_DIRECTOR.tenantId)[0].lessonId, manual.lessonId);

      // 4. Add 4 portfolio works consecutively and verify the 4th hits 0-token crystallized fast path
      const sampleWorks = [1, 2, 3, 4].map((n) => ({
        id: `work-${n}`,
        code: `FIG. 0${n + 3}`,
        title: `Test Work #${n}`,
        location: 'Taipei, Daan District',
        year: 2026,
        areaSqm: 120 + n * 10,
        category: (n % 2 === 0 ? 'cultural' : 'public') as 'cultural' | 'public',
        summary: 'Quiet light-and-shadow space framed by architectural concrete and warm timber.',
        materials: ['Architectural concrete', 'Taiwan hinoki', 'Granite'],
        materialSwatches: ['#8d8a84', '#b99364', '#cfc7ba'] as [string, string, string],
        daylightNote: 'Clerestory windows bring in soft daylight.',
        blueprintVariant: 'gallery' as const,
      }));

      for (let i = 0; i < sampleWorks.length; i += 1) {
        const { result } = await app.addStudioProject(
          ART_DIRECTOR,
          sampleWorks[i],
          i === 3 ? 'Add fourth architectural space work with completely different wording' : `Add work ${i + 1}`,
        );
        assert.equal(result.tx.status, 'committed');
        if (i === 3) {
          assert.equal(result.route, 'crystallized_action');
          assert.equal(result.totalTokensUsed, 0);
        }
      }

      // 5. Verify Outbox-generated static frontend has zero AI Slop and includes real interactive visual core
      const afterHtml = await readFile(join(outDir, 'after-crafted-studio.html'), 'utf8');
      assert.equal(afterHtml.includes('lang="zh-Hant"'), true);
      assert.equal(afterHtml.includes('Noto Serif TC'), true);
      assert.equal(afterHtml.includes('id="daylight-svg"'), true);
      assert.equal(afterHtml.includes('id="sun-slider"'), true);
      assert.equal(afterHtml.includes('Test Work #4'), true);
      assert.equal(/[🚀✨🔥]/.test(afterHtml), false);
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
