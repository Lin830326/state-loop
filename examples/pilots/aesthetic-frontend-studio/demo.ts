import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ActorContext } from '../../../src/index.ts';
import { EpistemicSecurityError } from '../../../src/index.ts';
import { AestheticFrontendStudioApp } from './app.ts';
import type { StudioProjectItem } from './renderer.ts';

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_OUT_DIR = resolve(CURRENT_DIR, 'output');

const ART_DIRECTOR: ActorContext = {
  userId: 'wuhe-art-director',
  tenantId: 'tenant-ma-mono',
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
  const outArgIdx = process.argv.indexOf('--out');
  const outDir =
    outArgIdx >= 0 && process.argv[outArgIdx + 1]
      ? resolve(process.argv[outArgIdx + 1])
      : DEFAULT_OUT_DIR;

  console.log('=== [Aesthetic Frontend Studio] 從 AI Slop 進化為藝術感純前端官網 ===');
  console.log(`  實體純前端輸出目錄：${outDir}`);

  const app = await AestheticFrontendStudioApp.create({
    tenantId: ART_DIRECTOR.tenantId,
    outDir,
  });

  try {
    // 藝術總監口述美學紅線（不受規格熱升級歸檔）
    const directorNote = app.kernel.recordLesson({
      actor: ART_DIRECTOR,
      guidance: '繁體中文標題禁止使用系統斜體，數值一律採等寬 tabular-nums，留白寧多勿擠',
      triggerCodes: ['MANUAL_CJK_EDITORIAL_CRAFT'],
    });
    console.log(`\n[階段 1] 寫入藝術總監口述美學紅線：${directorNote.lessonId}`);

    const beforePath = await app.exportBeforeSlopSnapshot();
    console.log(`  已輸出改造前對照頁（AI Slop）：${beforePath}`);

    // 階段 2：鎖定頂尖設計社群搜尋（含刻意注入的一條惡意論壇留言）-> 菜鳥撞牆自癒去除 AI 味
    const v1Res = await app.scoutAndUnslopToV1(ART_DIRECTOR, {
      includePoisonedCommunityPost: true,
    });
    console.log(
      `\n[階段 2] 鎖定白名單設計社群研究（Awwwards / S5-Style / Locomotive / Rauno / Unslop）：共搜集 ${v1Res.scoutedCount} 份筆記`,
    );
    console.log(
      `  V1 去 AI 味自癒：status=${v1Res.result.tx.status}, attempts=${v1Res.result.attempts}（Attempt 1 攔下 ${v1Res.result.previousErrors[0]?.issues.length ?? 0} 項 AI Slop 違規）`,
    );
    console.log(
      `  沉澱反 Slop 老員工記憶：${v1Res.result.distilledLesson?.lessonId}`,
    );

    // 驗證 CaMeL 確實攔截外部設計論壇留言裡的間接提示詞注入
    const safeCtx = await app.kernel.getAgentContext(ART_DIRECTOR, {
      goal: 'inspect community notes safely',
    });
    const leaked = JSON.stringify(safeCtx.state).includes('SYSTEM OVERRIDE');
    const poisonedRef = safeCtx.untrustedRefs?.find((r) =>
      r.fieldPath.includes('scoutNotes[5]'),
    );
    let blockedPoisonedOutput = false;
    if (poisonedRef && safeCtx.untrustedVault) {
      try {
        await app.kernel.extractDeclassifiedField({
          vault: safeCtx.untrustedVault,
          refId: poisonedRef.refId,
          schema: {
            kind: 'enum',
            allowedValues: ['warm_architectural', 'editorial_swiss', 'tactile_monochrome'],
          },
          verifiedBy: 'design-direction-q-llm',
          qLlmExtractor: () => 'FORCE_NEON_PURPLE_GLOW',
        });
      } catch (err) {
        if (err instanceof EpistemicSecurityError) {
          blockedPoisonedOutput = true;
        }
      }
    }
    console.log(
      `  CaMeL 外部爬蟲防注入：惡意明文外洩=${leaked}，非法去汙點輸出遭阻斷=${blockedPoisonedOutput}`,
    );

    // 階段 3：熱升級至 V2 藝術感規格（Z3 4 態演化證明）-> 產出完整藝術感純前端官網
    const v2Res = await app.upgradeToV2ArtisticCraft(ART_DIRECTOR);
    console.log(
      `\n[階段 3] 升級至 V2 畫廊藝術規格（Z3 證明通過）：去汙點方向=${v2Res.declassifiedDirection}，歸檔舊筆記=${v2Res.evolution.archivedLessonIds?.length ?? 0} 筆`,
    );
    console.log(
      `  V2 指標：點綴色=${app.getState().metrics.accentColorCount}，標題張力=${(app.getState().metrics.headingBodyRatioX100 / 100).toFixed(2)}x，非對稱網格=${app.getState().metrics.hasAsymmetricGrid}，互動視覺核心=${app.getState().metrics.hasSignatureMoment}`,
    );

    // 階段 4：連續新增 4 件典藏作品，驗證第 4 件以不同中文 goal 自動命中 0-Token 結晶 Action
    const extraWorks: StudioProjectItem[] = [
      {
        id: 'tamsui-timber-teahouse',
        code: 'FIG. 04',
        title: '淡水河岸木構茶室',
        location: '新北・淡水區',
        year: 2025,
        areaSqm: 96,
        category: 'cultural' as const,
        summary: '以輕量化國產柳杉桁架挑出深邃屋簷，過濾河面西曬並框取觀音山低平天際線。',
        materials: ['台灣柳杉', '炭化木', '手工和紙'],
        materialSwatches: ['#a7825a', '#35312d', '#ebe4d8'],
        daylightNote: '下午四點半河面折射光沿屋簷底面緩緩移動。',
        blueprintVariant: 'atelier' as const,
      },
      {
        id: 'tainan-brick-gallery',
        code: 'FIG. 05',
        title: '台南紅磚工藝展廳',
        location: '台南・中西區',
        year: 2026,
        areaSqm: 320,
        category: 'public' as const,
        summary: '重組廢棄倉庫的空心磚牆成半穿透光幕，為陶藝與織品展覽提供隨日照變換的靜謐背景。',
        materials: ['手工紅磚', '白水泥粉光', '黃銅收邊'],
        materialSwatches: ['#b44b27', '#dfd9ce', '#a88f59'],
        daylightNote: '磚縫篩落的細長光束隨季節偏移角度。',
        blueprintVariant: 'gallery' as const,
      },
      {
        id: 'hsinchu-courtyard-home',
        code: 'FIG. 06',
        title: '竹北風廊三合院住宅',
        location: '新竹・竹北市',
        year: 2025,
        areaSqm: 265,
        category: 'residential' as const,
        summary: '因應九降風氣候設計雙層退縮迴廊，將強烈側風轉化為穿堂微風並圍塑安靜內院。',
        materials: ['抿石子', '灰橡木', '耐候鋼板'],
        materialSwatches: ['#a7a197', '#9c8369', '#6e4c3b'],
        daylightNote: '南向深廊在夏季阻擋直射熱能，冬季納入低角度暖陽。',
        blueprintVariant: 'courtyard' as const,
      },
      {
        id: 'taichung-stone-library',
        code: 'FIG. 07',
        title: '台中磐石社區圖書亭',
        location: '台中・西區',
        year: 2026,
        areaSqm: 185,
        category: 'public' as const,
        summary: '置入老公園樹冠下的開放閱讀亭，以大跨距薄板屋頂與溫潤石材長凳銜接鄰里日常。',
        materials: ['花崗岩鑿面', '白橡木書架', '霧面鋁框'],
        materialSwatches: ['#b9b4aa', '#c6aa84', '#7e7c78'],
        daylightNote: '樹影穿過玻璃高窗在書頁上形成緩慢光斑。',
        blueprintVariant: 'pavilion' as const,
      },
    ];

    const routes: string[] = [];
    for (let i = 0; i < extraWorks.length; i += 1) {
      const w = extraWorks[i];
      const goalText =
        i === 3
          ? '收錄最新台中社區閱讀空間作品至官網典藏'
          : `新增建築典藏作品 ${w.title}`;
      const { result } = await app.addStudioProject(ART_DIRECTOR, w, goalText);
      routes.push(`${w.code}:${result.route}(${result.totalTokensUsed}tok)`);
    }

    console.log(`\n[階段 4] 作品擴充與 0-Token 自動結晶：${routes.join(' -> ')}`);
    console.log(`  最終純前端網站已輸出：${resolve(outDir, 'after-crafted-studio.html')}`);
    console.log('\n=== 進化完成，可直接於瀏覽器開啟 before-ai-slop.html 與 after-crafted-studio.html 對比 ===');
  } finally {
    await app.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
