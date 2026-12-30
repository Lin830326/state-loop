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

  console.log('=== [Aesthetic Frontend Studio] Evolving from AI Slop to an Artistic Pure-Frontend Site ===');
  console.log(`  Static frontend output directory: ${outDir}`);

  const app = await AestheticFrontendStudioApp.create({
    tenantId: ART_DIRECTOR.tenantId,
    outDir,
  });

  try {
    // Art director manual aesthetic redline (retained across rule pack hot upgrades)
    const directorNote = app.kernel.recordLesson({
      actor: ART_DIRECTOR,
      guidance: 'Forbid system italics on display headings, always use tabular-nums for numeric metrics, and favor generous whitespace over crowding',
      triggerCodes: ['MANUAL_CJK_EDITORIAL_CRAFT'],
    });
    console.log(`\n[Stage 1] Recorded art director manual aesthetic redline: ${directorNote.lessonId}`);

    const beforePath = await app.exportBeforeSlopSnapshot();
    console.log(`  Exported baseline comparison page (AI Slop): ${beforePath}`);

    // Stage 2: Curated design community scouting (with an intentionally poisoned forum post) -> rookie self-healing to strip AI slop
    const v1Res = await app.scoutAndUnslopToV1(ART_DIRECTOR, {
      includePoisonedCommunityPost: true,
    });
    console.log(
      `\n[Stage 2] Allowlisted design community research (Awwwards / S5-Style / Locomotive / Rauno / Unslop): collected ${v1Res.scoutedCount} notes`,
    );
    console.log(
      `  V1 unslop self-heal: status=${v1Res.result.tx.status}, attempts=${v1Res.result.attempts} (Attempt 1 caught ${v1Res.result.previousErrors[0]?.issues.length ?? 0} AI Slop violations)`,
    );
    console.log(
      `  Distilled anti-slop veteran lesson: ${v1Res.result.distilledLesson?.lessonId}`,
    );

    // Verify CaMeL blocks indirect prompt injection inside untrusted community forum comments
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
      `  CaMeL external crawler injection guard: plaintextLeaked=${leaked}, invalidDeclassificationBlocked=${blockedPoisonedOutput}`,
    );

    // Stage 3: Hot-upgrade to V2 artistic craft spec (Z3 4-state evolution proof) -> render full artistic static site
    const v2Res = await app.upgradeToV2ArtisticCraft(ART_DIRECTOR);
    console.log(
      `\n[Stage 3] Upgraded to V2 gallery craft spec (Z3 proof passed): declassifiedDirection=${v2Res.declassifiedDirection}, archivedOldLessons=${v2Res.evolution.archivedLessonIds?.length ?? 0}`,
    );
    console.log(
      `  V2 metrics: accentColors=${app.getState().metrics.accentColorCount}, headingRatio=${(app.getState().metrics.headingBodyRatioX100 / 100).toFixed(2)}x, asymmetricGrid=${app.getState().metrics.hasAsymmetricGrid}, signatureMoment=${app.getState().metrics.hasSignatureMoment}`,
    );

    // Stage 4: Add 4 archive projects in sequence and verify the 4th hits the 0-Token crystallized Action with a different goal
    const extraWorks: StudioProjectItem[] = [
      {
        id: 'tamsui-timber-teahouse',
        code: 'FIG. 04',
        title: 'Tamsui Riverside Timber Teahouse',
        location: 'New Taipei · Tamsui',
        year: 2025,
        areaSqm: 96,
        category: 'cultural' as const,
        summary: 'Lightweight domestic cedar trusses project deep eaves that filter western river glare and frame the low skyline of Guanyin Mountain.',
        materials: ['Taiwan Cedar', 'Charred Timber', 'Handmade Washi'],
        materialSwatches: ['#a7825a', '#35312d', '#ebe4d8'],
        daylightNote: 'At 4:30 PM, reflected river light glides slowly across the soffit of the eaves.',
        blueprintVariant: 'atelier' as const,
      },
      {
        id: 'tainan-brick-gallery',
        code: 'FIG. 05',
        title: 'Tainan Red-Brick Craft Gallery',
        location: 'Tainan · West Central',
        year: 2026,
        areaSqm: 320,
        category: 'public' as const,
        summary: 'Reassembled hollow brick walls from a former warehouse form a semi-permeable light screen, giving ceramics and textiles a shifting quiet backdrop.',
        materials: ['Handmade Red Brick', 'White Cement Plaster', 'Brass Trim'],
        materialSwatches: ['#b44b27', '#dfd9ce', '#a88f59'],
        daylightNote: 'Slender beams of light sift through brick joints and shift angles across the seasons.',
        blueprintVariant: 'gallery' as const,
      },
      {
        id: 'hsinchu-courtyard-home',
        code: 'FIG. 06',
        title: 'Zhubei Wind-Corridor Courtyard House',
        location: 'Hsinchu · Zhubei',
        year: 2025,
        areaSqm: 265,
        category: 'residential' as const,
        summary: 'Double-layered stepped verandas temper seasonal crosswinds into gentle breezes while enclosing a quiet central courtyard.',
        materials: ['Washed Pebble Concrete', 'Smoked Oak', 'Weathering Steel'],
        materialSwatches: ['#a7a197', '#9c8369', '#6e4c3b'],
        daylightNote: 'Deep south verandas block direct summer heat while inviting low winter sun.',
        blueprintVariant: 'courtyard' as const,
      },
      {
        id: 'taichung-stone-library',
        code: 'FIG. 07',
        title: 'Taichung Stone Community Library Pavilion',
        location: 'Taichung · West District',
        year: 2026,
        areaSqm: 185,
        category: 'public' as const,
        summary: 'An open reading pavilion nestled beneath old park canopies, pairing a thin long-span roof slab with warm stone benches for daily neighborhood life.',
        materials: ['Chiseled Granite', 'White Oak Shelving', 'Matte Aluminum Frame'],
        materialSwatches: ['#b9b4aa', '#c6aa84', '#7e7c78'],
        daylightNote: 'Tree shadows drift through clerestory glazing into slow dappled patterns across open books.',
        blueprintVariant: 'pavilion' as const,
      },
    ];

    const routes: string[] = [];
    for (let i = 0; i < extraWorks.length; i += 1) {
      const w = extraWorks[i];
      const goalText =
        i === 3
          ? 'Archive the latest Taichung community reading pavilion work in the studio collection'
          : `Add architectural archive project ${w.title}`;
      const { result } = await app.addStudioProject(ART_DIRECTOR, w, goalText);
      routes.push(`${w.code}:${result.route}(${result.totalTokensUsed}tok)`);
    }

    console.log(`\n[Stage 4] Portfolio expansion & 0-Token auto-crystallization: ${routes.join(' -> ')}`);
    console.log(`  Final static site written to: ${resolve(outDir, 'after-crafted-studio.html')}`);
    console.log('\n=== Evolution complete: open before-ai-slop.html and after-crafted-studio.html in a browser to compare ===');
  } finally {
    await app.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
