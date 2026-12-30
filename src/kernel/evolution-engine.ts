import { assertPermission, hasPermission } from '../core/adapter.ts';
import type { ActorContext } from '../core/types.ts';
import type { CanonicalReadOnlyTool, ConsolidatedSkillPack } from './aesa-types.ts';
import type { AlangRulePack } from './alang-pack.ts';
import type { SkillRegistry, ToolRegistry } from './assets.ts';
import type { LessonRegistry } from './lessons.ts';
import { computeRulePacksDigest } from './security-engine.ts';
import type { KernelStore } from './store.ts';
import type { ProbationAblationCase, ProbationAblationReport } from './types.ts';

// ============================================================================
// StateKernel internal statistical evolution & probation ablation engine (extracted from kernel.ts)
// ============================================================================

export interface EvolutionEngineContext {
  readonly domain: string;
  readonly toolRegistry: ToolRegistry;
  readonly skillRegistry: SkillRegistry;
  readonly lessonRegistry: LessonRegistry;
  readonly store: KernelStore;
  readonly getRulePacks: () => AlangRulePack[];
  readonly getModelEpoch: () => string;
  readonly setModelEpoch: (epoch: string) => void;
  readonly probeReadOnlyTool: (input: {
    actor: ActorContext;
    toolIdOrName: string;
    params: Record<string, unknown>;
  }) => Promise<unknown>;
}

export function handleModelEpochUpgrade(
  ctx: EvolutionEngineContext,
  newModelEpoch: string,
): { probationToolIds: string[]; probationSkillIds: string[] } {
  ctx.setModelEpoch(newModelEpoch);
  const probationToolIds = ctx.toolRegistry.onModelEpochUpgraded(ctx.domain, newModelEpoch);
  for (const toolId of probationToolIds) {
    const updated = ctx.toolRegistry.getTool(toolId);
    if (updated) ctx.store.saveTool?.(updated);
  }
  const probationSkillIds = ctx.skillRegistry.onModelEpochUpgraded(ctx.domain, newModelEpoch);
  for (const skillId of probationSkillIds) {
    const updated = ctx.skillRegistry.getSkill(skillId);
    if (updated) ctx.store.saveSkill?.(updated);
  }
  return { probationToolIds, probationSkillIds };
}

export function resolveToolProbationInEngine(
  ctx: EvolutionEngineContext,
  toolId: string,
  input: {
    actor: ActorContext;
    passedRuleCheck: boolean;
    passRateDeltaBps: number;
    newRuleDigest?: string;
    newModelEpoch?: string;
  },
): CanonicalReadOnlyTool {
  if (
    !hasPermission(input.actor, 'state:approve') &&
    !hasPermission(input.actor, 'recipe:promote') &&
    !hasPermission(input.actor, 'state:commit')
  ) {
    assertPermission(input.actor, 'state:approve');
  }
  const existing = ctx.toolRegistry.getTool(toolId);
  if (!existing || existing.domain !== ctx.domain || existing.tenantId !== input.actor.tenantId) {
    throw new Error(`Read-only tool not found for current tenant: ${toolId}`);
  }
  const effectiveRuleDigest =
    input.newRuleDigest ?? (input.passedRuleCheck ? computeRulePacksDigest(ctx.getRulePacks()) : undefined);
  const updated = ctx.toolRegistry.resolveProbation(toolId, {
    passedRuleCheck: input.passedRuleCheck,
    passRateDeltaBps: input.passRateDeltaBps,
    newRuleDigest: effectiveRuleDigest,
    newModelEpoch: input.newModelEpoch ?? ctx.getModelEpoch(),
  });
  ctx.store.saveTool?.(updated);
  return updated;
}

export function resolveSkillProbationInEngine(
  ctx: EvolutionEngineContext,
  skillId: string,
  input: {
    actor: ActorContext;
    passedRuleCheck: boolean;
    passRateDeltaBps: number;
    newRuleDigest?: string;
    newModelEpoch?: string;
    archiveBoundLessonsOnRetire?: boolean;
  },
): ConsolidatedSkillPack {
  if (
    !hasPermission(input.actor, 'state:approve') &&
    !hasPermission(input.actor, 'recipe:promote') &&
    !hasPermission(input.actor, 'state:commit')
  ) {
    assertPermission(input.actor, 'state:approve');
  }
  const existing = ctx.skillRegistry.getSkill(skillId);
  if (!existing || existing.domain !== ctx.domain || existing.tenantId !== input.actor.tenantId) {
    throw new Error(`Skill pack not found for current tenant: ${skillId}`);
  }
  const effectiveRuleDigest =
    input.newRuleDigest ?? (input.passedRuleCheck ? computeRulePacksDigest(ctx.getRulePacks()) : undefined);
  const updated = ctx.skillRegistry.resolveProbation(skillId, {
    passedRuleCheck: input.passedRuleCheck,
    passRateDeltaBps: input.passRateDeltaBps,
    newRuleDigest: effectiveRuleDigest,
    newModelEpoch: input.newModelEpoch ?? ctx.getModelEpoch(),
  });
  ctx.store.saveSkill?.(updated);

  if (
    (updated.state === 'superseded' || updated.state === 'quarantined') &&
    input.archiveBoundLessonsOnRetire !== false &&
    updated.boundLessonFingerprints.length > 0
  ) {
    const archived = ctx.lessonRegistry.archiveByFingerprints(
      ctx.domain,
      input.actor.tenantId,
      updated.boundLessonFingerprints,
      ['apprenticeship'],
    );
    for (const lesson of archived) {
      ctx.store.saveLesson?.(lesson);
    }
  }
  return updated;
}

export async function runProbationAblationInEngine(
  ctx: EvolutionEngineContext,
  options: {
    actor: ActorContext;
    assetKind: 'tool' | 'skill';
    assetId: string;
    cases?: ProbationAblationCase[];
    evaluator?: () => Promise<ProbationAblationCase[]> | ProbationAblationCase[];
    toolProbeParams?: Record<string, unknown>;
    newModelEpoch?: string;
    archiveBoundLessonsOnRetire?: boolean;
  },
): Promise<ProbationAblationReport> {
  const cases = options.evaluator ? await options.evaluator() : (options.cases ?? []);
  if (cases.length === 0) {
    throw new Error('E_ABLATION_EMPTY_CASES: Counterfactual ablation retest requires at least 1 comparison case');
  }

  let sandboxProbeOk = true;
  if (options.assetKind === 'tool' && options.toolProbeParams !== undefined) {
    try {
      await ctx.probeReadOnlyTool({
        actor: options.actor,
        toolIdOrName: options.assetId,
        params: options.toolProbeParams,
      });
    } catch {
      sandboxProbeOk = false;
    }
  }

  const totalCases = cases.length;
  const withPassed = cases.filter((c) => c.withAssetPassed).length;
  const withoutPassed = cases.filter((c) => c.withoutAssetPassed).length;
  const hasRuleViolation = cases.some((c) => c.ruleViolation === true);

  const withPassRate = withPassed / totalCases;
  const withoutPassRate = withoutPassed / totalCases;
  const passRateDeltaBps = Math.round((withPassRate - withoutPassRate) * 10000);
  const passedRuleCheck = sandboxProbeOk && !hasRuleViolation;
  const rulePackDigest = computeRulePacksDigest(ctx.getRulePacks());
  const effectiveModelEpoch = options.newModelEpoch ?? ctx.getModelEpoch();

  const resolved =
    options.assetKind === 'tool'
      ? resolveToolProbationInEngine(ctx, options.assetId, {
          actor: options.actor,
          passedRuleCheck,
          passRateDeltaBps,
          newRuleDigest: rulePackDigest,
          newModelEpoch: effectiveModelEpoch,
        })
      : resolveSkillProbationInEngine(ctx, options.assetId, {
          actor: options.actor,
          passedRuleCheck,
          passRateDeltaBps,
          newRuleDigest: rulePackDigest,
          newModelEpoch: effectiveModelEpoch,
          archiveBoundLessonsOnRetire: options.archiveBoundLessonsOnRetire,
        });

  return {
    assetKind: options.assetKind,
    assetId: options.assetId,
    totalCases,
    withPassRate: Number(withPassRate.toFixed(6)),
    withoutPassRate: Number(withoutPassRate.toFixed(6)),
    passRateDeltaBps,
    passedRuleCheck,
    resolvedState: resolved.state,
    rulePackDigest,
    modelEpoch: effectiveModelEpoch,
  };
}
