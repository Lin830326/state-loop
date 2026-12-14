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

test('Aesthetic Frontend Studio：設計社群白名單搜尋、CaMeL 防爬蟲注入、AI Slop -> Z3 V2 藝術感進化與 0-Token 作品結晶', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'sl-aesthetic-pilot-'));
  const dbPath = join(tmpDir, 'studio.sqlite');
  const outDir = join(tmpDir, 'dist');

  // 白名單網域驗證：允許頂尖設計社群、拒絕一般內容農場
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
        guidance: '中文標題嚴禁系統斜體，數值統一 tabular-nums',
        triggerCodes: ['MANUAL_CJK_CRAFT'],
      });

      const beforePath = await app.exportBeforeSlopSnapshot();
      assert.ok(beforePath);
      const beforeHtml = await readFile(beforePath, 'utf8');
      assert.equal(beforeHtml.includes('linear-gradient(90deg, #e879f9'), true);

      // 1. 搜尋設計社群 + 菜鳥撞牆自癒去除 AI Slop
      const v1 = await app.scoutAndUnslopToV1(ART_DIRECTOR, {
        includePoisonedCommunityPost: true,
      });
      assert.equal(v1.scoutedCount, 6);
      assert.equal(v1.result.tx.status, 'committed');
      assert.equal(v1.result.attempts, 2);
      assert.ok((v1.result.previousErrors[0]?.issues.length ?? 0) >= 5);
      assert.ok(v1.result.distilledLesson);

      // 2. CaMeL 驗證外部惡意貼文完全被遮罩，且非法萃取輸出被確定性閘口攔截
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

      // 3. 熱升級至 V2 藝術感規格（Z3 4 態演化證明 + 自動歸檔舊自動筆記、保留口述筆記）
      const v2 = await app.upgradeToV2ArtisticCraft(ART_DIRECTOR);
      assert.equal(v2.declassifiedDirection, 'warm_architectural');
      assert.equal(v2.result.tx.status, 'committed');
      assert.equal(v2.evolution.archivedLessonIds?.length, 1);
      assert.equal(app.kernel.listLessons(ART_DIRECTOR.tenantId).length, 1);
      assert.equal(app.kernel.listLessons(ART_DIRECTOR.tenantId)[0].lessonId, manual.lessonId);

      // 4. 連續新增 4 筆典藏作品，驗證第 4 筆自動走 0-Token 結晶快路徑
      const sampleWorks = [1, 2, 3, 4].map((n) => ({
        id: `work-${n}`,
        code: `FIG. 0${n + 3}`,
        title: `作品測試 #${n}`,
        location: '台北・大安區',
        year: 2026,
        areaSqm: 120 + n * 10,
        category: (n % 2 === 0 ? 'cultural' : 'public') as 'cultural' | 'public',
        summary: '以清水模與溫潤木構圍塑靜謐光影空間。',
        materials: ['清水模', '台灣檜木', '花崗岩'],
        materialSwatches: ['#8d8a84', '#b99364', '#cfc7ba'] as [string, string, string],
        daylightNote: '高窗引入柔光。',
        blueprintVariant: 'gallery' as const,
      }));

      for (let i = 0; i < sampleWorks.length; i += 1) {
        const { result } = await app.addStudioProject(
          ART_DIRECTOR,
          sampleWorks[i],
          i === 3 ? '以完全不同描述新增第四件空間作品' : `新增作品 ${i + 1}`,
        );
        assert.equal(result.tx.status, 'committed');
        if (i === 3) {
          assert.equal(result.route, 'crystallized_action');
          assert.equal(result.totalTokensUsed, 0);
        }
      }

      // 5. 確認 Outbox 產出的最終純前端網站完全無 AI Slop 且含真實互動視覺核心
      const afterHtml = await readFile(join(outDir, 'after-crafted-studio.html'), 'utf8');
      assert.equal(afterHtml.includes('lang="zh-Hant"'), true);
      assert.equal(afterHtml.includes('Noto Serif TC'), true);
      assert.equal(afterHtml.includes('id="daylight-svg"'), true);
      assert.equal(afterHtml.includes('id="sun-slider"'), true);
      assert.equal(afterHtml.includes('作品測試 #4'), true);
      assert.equal(/[🚀✨🔥]/.test(afterHtml), false);
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
