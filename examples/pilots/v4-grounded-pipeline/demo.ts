import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AlangRulePack,
  InMemoryStateDriver,
  StateKernel,
  computeFileSha256,
  createBatchGroundedValidator,
  createInitialCusum,
  createInitialEProcess,
  exportActiveSkillPackToDir,
  importSkillDirAsApprenticeship,
  shutdownSSIRuntimePool,
} from '../../../src/index.ts';
import type {
  ActorContext,
  BatchGroundedPassSummary,
  ConsolidatedSkillPack,
} from '../../../src/index.ts';
import { durableState } from '../../shared/durable-state.ts';

// ============================================================================
// State-Loop v4 End-to-End Integration Pilot:
// Connects PR 1 (Batch Contact-Sheet Grounded Validation) + PR 2 (Tier-2 Attested
// External CLI & Versioned Outbox Canary Cross-Restart Promotion) + PR 3
// (ConsolidatedSkillPack <-> SKILL.md Cross-Domain Portability)
// ============================================================================

interface AssetItem {
  id: string;
  label: string;
  path: string;
  offsetPx: number;
  score: number;
}

interface PipelineState {
  batchSeq: number;
  assets: AssetItem[];
}

const PIPELINE_ALANG = `(module "v4_pipeline_policy")
(rule asset_score_rule
  (inputs (score (int 0 100)))
  (require (>= score 60) "E_LOW_QUALITY_SCORE" (note "Artifact quality score must be at least 60")))`;

const CURATOR: ActorContext = {
  userId: 'curator-v4',
  tenantId: 'tenant-v4-pilot',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

export interface V4PilotReport {
  groundedAttempts: number;
  groundedBatchCount: number;
  groundedSheetDigestCount: number;
  distilledLessonCode?: string;
  externalToolScoreSum: number;
  outboxV1FinalState: string;
  outboxV2FinalState: string;
  exportedSkillMdPath: string;
  exportedScriptCount: number;
  importedLessonCount: number;
  importedCandidateState: string;
}

export async function runV4GroundedPipelineDemo(): Promise<V4PilotReport> {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-v4-pilot-'));
  const pack = await AlangRulePack.compileFromSource('v4_pipeline_policy', PIPELINE_ALANG);

  try {
    const dbPath = join(workDir, 'v4-pilot.sqlite');
    const inspectorScriptPath = join(workDir, 'quality_inspector.mjs');
    await writeFile(
      inspectorScriptPath,
      `
        let buf = '';
        for await (const c of process.stdin) buf += c;
        const input = JSON.parse(buf || '{}');
        const assets = input.state?.assets ?? [];
        const scoreSum = assets.reduce((acc, a) => acc + Number(a.score ?? 0), 0);
        process.stdout.write(JSON.stringify({ count: assets.length, scoreSum }));
      `,
      'utf8',
    );
    const inspectorSha = await computeFileSha256(inspectorScriptPath);

    let lastGroundedSummary: BatchGroundedPassSummary | undefined;
    const batchGroundedValidator = createBatchGroundedValidator<PipelineState>({
      validatorName: 'layout_contact',
      maxItemsPerSheet: 6,
      requireExplicitVerdictPerItem: true,
      selectItems: ({ before, after }) => {
        if (before.assets.length === after.assets.length && after.batchSeq > 1) {
          return [];
        }
        return after.assets.map((a) => ({
          itemId: a.id,
          label: a.label,
          artifactPath: a.path,
          metadata: { offsetPx: a.offsetPx },
        }));
      },
      composeBatchSheet: async (items) => {
        const key = items.map((i) => `${i.itemId}:${i.metadata?.offsetPx}`).join('|');
        return {
          sheetPath: join(workDir, `sheet-${items.length}.png`),
          sheetSha256: createHash('sha256').update(key, 'utf8').digest('hex'),
        };
      },
      inspectBatchSheet: async ({ items }) =>
        items.map((item) => {
          const offsetPx = Number(item.metadata?.offsetPx ?? 0);
          if (offsetPx > 8) {
            return {
              itemId: item.itemId,
              passed: false,
              severity: 'error' as const,
              code: 'OVERLAP_DRIFT',
              message: `Asset ${item.itemId} offset ${offsetPx}px exceeds safety boundary`,
            };
          }
          return {
            itemId: item.itemId,
            passed: true,
            severity: 'error' as const,
            code: 'OK',
            message: 'Alignment passed',
          };
        }),
      onAllBatchesPassed: (summary) => {
        lastGroundedSummary = summary;
      },
    });

    const alangValidator = pack.createListRuleValidator<PipelineState, AssetItem>(
      'asset_score_rule',
      (ctx) => ctx.after.assets,
      (item) => ({ path: `assets.${item.id}`, input: { score: item.score } }),
    );

    const buildKernel = () =>
      new StateKernel<PipelineState>({
        ...durableState<PipelineState>({
          domain: 'v4-publishing-alpha',
          initialState: { batchSeq: 0, assets: [] },
        }, dbPath),
        governanceMode: 'direct_tx',
        rulePacks: [pack],
        validators: [alangValidator, batchGroundedValidator],
        canaryTrafficRatio: 1,
        toolPromotionThreshold: { minDistinctSessions: 1, minDistinctTasks: 1 },
        allowedBridgeExecutables: [process.execPath],
        effectExtractor: ({ tx }) =>
          tx.afterState
            ? [{ effectName: 'publish_release', payload: { batchSeq: tx.afterState.batchSeq } }]
            : [],
      });

    // ------------------------------------------------------------------------
    // Stage 1: PR 1 Batch Contact-Sheet Grounded Validation (15 items split into 6/6/3) + Self-Heal Lesson Distillation
    // ------------------------------------------------------------------------
    const k1 = buildKernel();
    let groundedAttempts = 0;
    let distilledLessonCode: string | undefined;
    let externalToolScoreSum = 0;
    let toolForExport;

    try {
      const fulfillRes = await k1.fulfill({
        actor: CURATOR,
        goal: 'Produce 15 standardized digital assets and pass batch contact-sheet inspection',
        params: { count: 15 },
        maxAttempts: 3,
        planner: async ({ attempt }) => {
          const offsetPx = attempt === 1 ? 18 : 2;
          return {
            transformCode: `(s, p) => {
              const count = Number(p.count);
              const assets = [];
              for (let i = 1; i <= count; i += 1) {
                assets.push({
                  id: 'asset-' + i,
                  label: 'Asset ' + i,
                  path: '/out/asset-' + i + '.png',
                  offsetPx: ${offsetPx},
                  score: 90
                });
              }
              return { batchSeq: s.batchSeq + 1, assets };
            }`,
            tokensUsed: 80,
          };
        },
      });
      groundedAttempts = fulfillRes.attempts;
      distilledLessonCode = fulfillRes.distilledLesson?.triggerCodes[0];

      // ----------------------------------------------------------------------
      // Stage 2A: PR 2 Tier-2 Hash-Attested External Read-Only CLI Registration, Holdout Qualification & Invocation
      // ----------------------------------------------------------------------
      const toolReg = k1.registerAttestedExternalTool({
        actor: CURATOR,
        name: 'quality_sum_cli',
        description: 'External deterministic quality score sum inspector',
        taskGoalDigest: 'audit-quality-sum',
        sessionId: 'sess-v4-1',
        externalBridge: {
          bridgeId: 'quality-sum-v1',
          version: '1.0.0',
          executable: process.execPath,
          scriptPath: inspectorScriptPath,
          expectedScriptSha256: inspectorSha,
          fixedArgs: [],
          capabilityMode: 'read_only_inspector',
          timeoutMs: 4000,
        },
      });
      k1.registerHoldoutEpoch({
        epochId: 'ep-v4-1',
        domain: 'v4-publishing-alpha',
        minSampleTimestamp: '2026-01-01T00:00:00.000Z',
        maxSampleTimestamp: '2026-01-02T00:00:00.000Z',
        rhoBudgetTotal: 1000,
        rhoBudgetRemaining: 1000,
        sampleCount: 40,
        status: 'active',
      });
      k1.qualifyToolWithHoldout(toolReg.tool.toolId, {
        epochId: 'ep-v4-1',
        trainScore: 0.98,
        holdoutScore: 0.96,
        threshold: 0.8,
        maxGap: 0.2,
        sigma: 0.02,
        noiseSeed: 7,
      });
      const toolOut = await k1.invokeReadOnlyTool<{ count: number; scoreSum: number }>({
        actor: CURATOR,
        toolIdOrName: 'quality_sum_cli',
      });
      externalToolScoreSum = toolOut.output.scoreSum;
      toolForExport = k1.toolRegistry.getTool(toolReg.tool.toolId);

      // ----------------------------------------------------------------------
      // Stage 2B: PR 2 Versioned Outbox Canary (run 6 successes then cold restart)
      // ----------------------------------------------------------------------
      k1.registerVersionedEffectHandler('publish_release', {
        handlerId: 'pub-v1',
        version: '1.0.0',
        lifecycleState: 'active',
        execute: async () => {},
      });
      k1.registerVersionedEffectHandler('publish_release', {
        handlerId: 'pub-v2',
        version: '2.0.0',
        lifecycleState: 'canary_active',
        execute: async () => {},
      });

      // 1st effect was already queued by fulfillRes; dispatch it, then run 5 more for 6 total
      await k1.dispatchPendingEffects(CURATOR.tenantId);
      for (let i = 2; i <= 6; i += 1) {
        await k1.evolveState({
          actor: CURATOR,
          goal: `release-wave-${i}`,
          transformCode: `(s) => ({ ...s, batchSeq: s.batchSeq + 1 })`,
        });
        await k1.dispatchPendingEffects(CURATOR.tenantId);
      }
    } finally {
      k1.close();
    }

    // Resume e-Process after cold restart; run 6 more successes (12 total) to auto-promote v2 to active
    const k2 = buildKernel();
    let outboxV1FinalState = '';
    let outboxV2FinalState = '';
    let lessonsForExport;
    try {
      k2.registerVersionedEffectHandler('publish_release', {
        handlerId: 'pub-v1',
        version: '1.0.0',
        lifecycleState: 'active',
        execute: async () => {},
      });
      k2.registerVersionedEffectHandler('publish_release', {
        handlerId: 'pub-v2',
        version: '2.0.0',
        lifecycleState: 'canary_active',
        execute: async () => {},
      });

      for (let i = 7; i <= 12; i += 1) {
        await k2.evolveState({
          actor: CURATOR,
          goal: `release-wave-${i}`,
          transformCode: `(s) => ({ ...s, batchSeq: s.batchSeq + 1 })`,
        });
        await k2.dispatchPendingEffects(CURATOR.tenantId);
      }

      const statuses = k2.getEffectHandlerStatus('publish_release');
      outboxV1FinalState = statuses.find((s) => s.handlerId === 'pub-v1')?.lifecycleState ?? '';
      outboxV2FinalState = statuses.find((s) => s.handlerId === 'pub-v2')?.lifecycleState ?? '';
      lessonsForExport = k2.listLessons(CURATOR.tenantId);
    } finally {
      k2.close();
    }

    // ------------------------------------------------------------------------
    // Stage 3: PR 3 Export active skill pack to SKILL.md and import into a new domain as apprenticeship candidate
    // ------------------------------------------------------------------------
    const eProcess = createInitialEProcess();
    eProcess.wealth = 1156.83;
    eProcess.observations = 12;
    const now = new Date().toISOString();
    const verifiedSkillPack: ConsolidatedSkillPack = {
      skillId: 'skill-v4-publishing',
      tenantId: CURATOR.tenantId,
      domain: 'v4-publishing-alpha',
      name: 'grounded_batch_publishing',
      sovereigntyClass: 'class_b_grounded',
      triggerSpec: {
        intentKeywords: ['batch', 'layout', 'publish'],
        requiredStatePredicates: ['assets.length > 0'],
        paramKeyPatterns: ['count'],
      },
      boundActionIds: [],
      boundToolIds: toolForExport ? [toolForExport.toolId] : [],
      boundLessonFingerprints: (lessonsForExport ?? []).map((l) => l.fingerprint),
      canonicalSop: [
        '1. [CONTACT_SHEET] Audit new artifacts in bounded contact sheets before commit.',
        '2. [ATTESTED_CLI] Run SHA-256 verified external quality inspector before release.',
      ],
      mutuallyExclusiveWith: [],
      securityLabel: {
        integrityLevel: 'grounded',
        confidentialityClearance: {
          tenantId: CURATOR.tenantId,
          requiredPermissions: ['snapshot:read'],
          rlsScopeTag: 'global_schema_only',
        },
        provenanceDagRoot: 'root-v4-pilot',
        ancestorSourceIds: [1],
      },
      eProcess,
      cusum: createInitialCusum(),
      validatedRuleDigest: 'v4-policy-digest',
      state: 'active',
      createdAt: now,
      updatedAt: now,
    };

    const exportDir = join(workDir, 'portable-skill');
    const exported = await exportActiveSkillPackToDir(verifiedSkillPack, exportDir, {
      alangSpecSource: PIPELINE_ALANG,
      lessons: lessonsForExport,
      tools: toolForExport ? [toolForExport] : [],
    });

    const targetKernel = new StateKernel<{ items: string[] }>({
      driver: new InMemoryStateDriver({
        domain: 'v4-publishing-beta',
        initialState: { items: [] },
      }),
      governanceMode: 'direct_tx',
    });

    try {
      const imported = await importSkillDirAsApprenticeship(targetKernel, CURATOR, exportDir, {
        allowedSourceMatcher: (src) => src.startsWith('skill:v4-publishing-alpha/'),
      });
      const candidateSkill = imported.candidateSkillId
        ? targetKernel.skillRegistry.getSkill(imported.candidateSkillId)
        : undefined;

      return {
        groundedAttempts,
        groundedBatchCount: lastGroundedSummary?.batchCount ?? 0,
        groundedSheetDigestCount: lastGroundedSummary?.sheetDigests.length ?? 0,
        distilledLessonCode,
        externalToolScoreSum,
        outboxV1FinalState,
        outboxV2FinalState,
        exportedSkillMdPath: exported.skillMdPath,
        exportedScriptCount: exported.manifest.scripts.length,
        importedLessonCount: imported.importedLessonIds.length,
        importedCandidateState: candidateSkill?.state ?? 'missing',
      };
    } finally {
      targetKernel.close();
    }
  } finally {
    await pack.dispose();
    await rm(workDir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

const isDirectRun =
  process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];

if (isDirectRun) {
  runV4GroundedPipelineDemo()
    .then(async (report) => {
      console.log('=== State-Loop v4 End-to-End Integration Pilot Report ===');
      console.log(JSON.stringify(report, null, 2));
      await shutdownSSIRuntimePool();
    })
    .catch(async (err) => {
      console.error(err);
      await shutdownSSIRuntimePool();
      process.exitCode = 1;
    });
}
