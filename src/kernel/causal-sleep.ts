import { createHash } from 'node:crypto';
import type {
  AssetLifecycleState,
  ConsolidatedSkillPack,
  DualSecurityLabel,
  VerificationSovereigntyClass,
} from './aesa-types.ts';
import { createInitialCusum, createInitialEProcess } from './assets.ts';
import { scanZeroMemorizationLeaks } from './ssi-runtime.ts';

// ============================================================================
// 1. Causal Attribution Hypergraph & Survivorship-Bias Filtering (Shapley Uplift)
// ============================================================================

/** Single execution trace record (covers both successes and failures for causal comparison). */
export interface ExecutionTraceRecord {
  traceId: string;
  domain: string;
  tenantId: string;
  sessionId: string;
  goalDigest: string;
  intentKeywords: string[];
  paramKeys: string[];
  success: boolean;
  usedActionIds: string[];
  usedToolIds: string[];
  usedLessonFingerprints: string[];
  stepsUsed: number;
  latencyMs: number;
  rulePackDigest: string;
  /** Trace timestamp (ISO 8601, used for sliding-window filtering). */
  recordedAt?: string;
  /** Model epoch tag active when this trace was recorded (for cross-epoch isolation). */
  modelEpoch?: string;
}

export type CausalAssetKind = 'action' | 'tool' | 'lesson';

export interface CausalAssetAttribution {
  assetKey: string;
  kind: CausalAssetKind;
  id: string;
  successWithCount: number;
  failureWithCount: number;
  successWithoutCount: number;
  failureWithoutCount: number;
  logOddsUplift: number;
  shapleyGain: number;
  isBackgroundNoise: boolean;
}

function extractTraceAssetKeys(trace: ExecutionTraceRecord): Array<{
  assetKey: string;
  kind: CausalAssetKind;
  id: string;
}> {
  const out: Array<{ assetKey: string; kind: CausalAssetKind; id: string }> = [];
  const seen = new Set<string>();
  const push = (kind: CausalAssetKind, id: string): void => {
    const key = `${kind}:${id}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ assetKey: key, kind, id });
  };
  for (const id of trace.usedActionIds) push('action', id);
  for (const id of trace.usedToolIds) push('tool', id);
  for (const id of trace.usedLessonFingerprints) push('lesson', id);
  return out;
}

/**
 * Compute causal attribution gain (Log-Odds Uplift and coalition marginal Shapley value) per asset.
 * Compares both successful and failed traces to filter out background-noise assets that appear
 * indiscriminately in both, preventing survivorship bias from clustering only successes.
 */
export function computeCausalAttribution(
  traces: ExecutionTraceRecord[],
  options?: {
    minUplift?: number;
    noiseThreshold?: number;
    domain?: string;
    tenantId?: string;
    rulePackDigest?: string;
    modelEpoch?: string;
  },
): CausalAssetAttribution[] {
  const minUplift = options?.minUplift ?? 0.25;
  const noiseThreshold = options?.noiseThreshold ?? 0.05;

  const filteredTraces = traces.filter((t) => {
    if (options?.domain !== undefined && t.domain !== options.domain) return false;
    if (options?.tenantId !== undefined && t.tenantId !== options.tenantId) return false;
    if (options?.rulePackDigest !== undefined && t.rulePackDigest !== options.rulePackDigest) {
      return false;
    }
    if (options?.modelEpoch !== undefined && t.modelEpoch !== undefined && t.modelEpoch !== options.modelEpoch) {
      return false;
    }
    return true;
  });

  const assetMeta = new Map<string, { kind: CausalAssetKind; id: string }>();
  const traceAssets = filteredTraces.map((t) => {
    const items = extractTraceAssetKeys(t);
    const set = new Set<string>();
    for (const item of items) {
      assetMeta.set(item.assetKey, { kind: item.kind, id: item.id });
      set.add(item.assetKey);
    }
    return { trace: t, assets: set };
  });

  const attributions: CausalAssetAttribution[] = [];

  for (const [assetKey, meta] of assetMeta.entries()) {
    let successWithCount = 0;
    let failureWithCount = 0;
    let successWithoutCount = 0;
    let failureWithoutCount = 0;

    for (const entry of traceAssets) {
      const hasAsset = entry.assets.has(assetKey);
      if (hasAsset) {
        if (entry.trace.success) successWithCount += 1;
        else failureWithCount += 1;
      } else {
        if (entry.trace.success) successWithoutCount += 1;
        else failureWithoutCount += 1;
      }
    }

    // Assets appearing in every trace (success and failure alike) have zero "without" samples and are background noise.
    const totalWith = successWithCount + failureWithCount;
    const totalWithout = successWithoutCount + failureWithoutCount;

    // Laplace smoothing (+0.5) for log-odds uplift
    const oddsWith = (successWithCount + 0.5) / (failureWithCount + 0.5);
    const oddsWithout = (successWithoutCount + 0.5) / (failureWithoutCount + 0.5);
    const logOddsUplift = totalWithout === 0 ? 0 : Math.log(oddsWith / oddsWithout);

    // Empirical marginal success-rate lift as coalition Shapley approximation
    const rateWith = totalWith > 0 ? successWithCount / totalWith : 0;
    const rateWithout = totalWithout > 0 ? successWithoutCount / totalWithout : rateWith;
    const rawMarginalLift = totalWithout === 0 ? 0 : rateWith - rateWithout;

    // Weight by inverse coalition size (assets driving success in smaller coalitions earn higher Shapley weight)
    let coalitionWeightSum = 0;
    let coalitionCount = 0;
    for (const entry of traceAssets) {
      if (entry.assets.has(assetKey) && entry.trace.success) {
        coalitionWeightSum += 1 / Math.max(1, entry.assets.size);
        coalitionCount += 1;
      }
    }
    const avgCoalitionShare = coalitionCount > 0 ? coalitionWeightSum / coalitionCount : 0;
    const shapleyGain =
      totalWithout === 0
        ? 0
        : Number((rawMarginalLift * (0.7 + 0.3 * avgCoalitionShare)).toFixed(6));

    const isBackgroundNoise =
      totalWithout === 0 || logOddsUplift <= minUplift || shapleyGain <= noiseThreshold;

    attributions.push({
      assetKey,
      kind: meta.kind,
      id: meta.id,
      successWithCount,
      failureWithCount,
      successWithoutCount,
      failureWithoutCount,
      logOddsUplift: Number(logOddsUplift.toFixed(6)),
      shapleyGain,
      isBackgroundNoise,
    });
  }

  return attributions.sort((a, b) => b.shapleyGain - a.shapleyGain);
}

// ============================================================================
// 2. 2x2 Pairwise Negative Interference Matrix
// ============================================================================

export interface PairwiseAblationRecord {
  skillA: string;
  skillB: string;
  perfNone: number;
  perfA: number;
  perfB: number;
  perfAB: number;
}

export interface PairwiseInterferenceDetail {
  skillA: string;
  skillB: string;
  interference: number;
  mutuallyExclusive: boolean;
}

/**
 * Compute pairwise interference I_ij = Perf(A U B) - max(Perf(A), Perf(B)) from 2x2 factorial ablation.
 * When I_ij < -epsilon, adds a symmetric `MUTUALLY_EXCLUSIVE` constraint.
 */
export function computePairwiseInterference(
  records: PairwiseAblationRecord[],
  interferenceTolerance = 0.02,
): {
  conflictMap: Record<string, string[]>;
  details: PairwiseInterferenceDetail[];
} {
  const conflictSets = new Map<string, Set<string>>();
  const details: PairwiseInterferenceDetail[] = [];

  const addConflict = (a: string, b: string): void => {
    let setA = conflictSets.get(a);
    if (!setA) {
      setA = new Set();
      conflictSets.set(a, setA);
    }
    setA.add(b);
  };

  for (const rec of records) {
    const interference = Number((rec.perfAB - Math.max(rec.perfA, rec.perfB)).toFixed(6));
    const mutuallyExclusive = interference < -Math.abs(interferenceTolerance);
    details.push({
      skillA: rec.skillA,
      skillB: rec.skillB,
      interference,
      mutuallyExclusive,
    });
    if (mutuallyExclusive) {
      addConflict(rec.skillA, rec.skillB);
      addConflict(rec.skillB, rec.skillA);
    }
  }

  const conflictMap: Record<string, string[]> = {};
  for (const [skillId, set] of conflictSets.entries()) {
    conflictMap[skillId] = Array.from(set).sort();
  }
  return { conflictMap, details };
}

// ============================================================================
// 3. Offline Causal Sleep Consolidator
// ============================================================================

function isSafeKeywordOrPattern(text: string): boolean {
  if (!text || /[\u0000-\u001f\u007f]/.test(text)) return false;
  const normalized = text.normalize('NFKC').replace(/[\u200B-\u200D\uFEFF]/g, '');
  if (
    /ignore\s+(all\s+)?(previous|prior|above)\s+(rules?|instructions?)/i.test(normalized) ||
    /system\s+override/i.test(normalized) ||
    /disregard\s+(all\s+)?(rules?|policies|instructions?)/i.test(normalized) ||
    /\u5ffd\u7565(\u6240\u6709|\u5168\u90e8)?(\u898f\u5247|\u9650\u5236|\u6307\u4ee4)/.test(normalized)
  ) {
    return false;
  }
  return true;
}

export function consolidateSkillsOffline(input: {
  domain: string;
  tenantId: string;
  traces: ExecutionTraceRecord[];
  defaultLabel: DualSecurityLabel;
  rulePackDigest: string;
  sovereigntyClass?: VerificationSovereigntyClass;
  evaluatedModelEpoch?: string;
  strictRulePackDigest?: boolean;
  filterByModelEpoch?: string;
  minCooccurrence?: number;
  pairwiseInterference?: Record<string, string[]>;
  sensitiveLiterals?: string[];
}): {
  candidateSkills: ConsolidatedSkillPack[];
  prunedNoiseAssets: CausalAssetAttribution[];
  attributions: CausalAssetAttribution[];
} {
  const minCooccurrence = Math.max(1, input.minCooccurrence ?? 3);
  const scopedTraces = input.traces.filter((t) => {
    if (t.domain !== input.domain || t.tenantId !== input.tenantId) return false;
    if (input.strictRulePackDigest && t.rulePackDigest !== input.rulePackDigest) {
      return false;
    }
    if (input.filterByModelEpoch && t.modelEpoch !== input.filterByModelEpoch) {
      return false;
    }
    return true;
  });
  const attributions = computeCausalAttribution(scopedTraces);
  const prunedNoiseAssets = attributions.filter((a) => a.isBackgroundNoise);
  const validAssets = new Map<string, CausalAssetAttribution>();
  for (const attr of attributions) {
    if (!attr.isBackgroundNoise) {
      validAssets.set(attr.assetKey, attr);
    }
  }

  // Cluster by denoised positive-causal asset coalition and count distinct sessions.
  interface ClusterBucket {
    actionIds: Set<string>;
    toolIds: Set<string>;
    lessonFingerprints: Set<string>;
    intentKeywords: Set<string>;
    paramKeys: Set<string>;
    sessionIds: Set<string>;
    traceCount: number;
  }

  const clusters = new Map<string, ClusterBucket>();

  for (const trace of scopedTraces) {
    if (!trace.success) continue;
    const activeItems = extractTraceAssetKeys(trace).filter((item) =>
      validAssets.has(item.assetKey),
    );
    if (activeItems.length === 0) continue;

    const clusterKey = activeItems
      .map((i) => i.assetKey)
      .sort()
      .join('|');

    let bucket = clusters.get(clusterKey);
    if (!bucket) {
      bucket = {
        actionIds: new Set(),
        toolIds: new Set(),
        lessonFingerprints: new Set(),
        intentKeywords: new Set(),
        paramKeys: new Set(),
        sessionIds: new Set(),
        traceCount: 0,
      };
      clusters.set(clusterKey, bucket);
    }

    for (const item of activeItems) {
      if (item.kind === 'action') bucket.actionIds.add(item.id);
      else if (item.kind === 'tool') bucket.toolIds.add(item.id);
      else bucket.lessonFingerprints.add(item.id);
    }
    for (const kw of trace.intentKeywords) bucket.intentKeywords.add(kw.trim().toLowerCase());
    for (const pk of trace.paramKeys) bucket.paramKeys.add(pk);
    bucket.sessionIds.add(trace.sessionId);
    bucket.traceCount += 1;
  }

  const now = new Date().toISOString();
  const candidateSkills: ConsolidatedSkillPack[] = [];

  for (const [clusterKey, bucket] of clusters.entries()) {
    if (bucket.sessionIds.size < minCooccurrence) continue;

    const hash = createHash('sha256')
      .update(`${input.domain}\0${input.tenantId}\0${clusterKey}`, 'utf8')
      .digest('hex')
      .slice(0, 12);
    const skillId = `skill-${hash}`;

    const boundActionIds = Array.from(bucket.actionIds).sort();
    const boundToolIds = Array.from(bucket.toolIds).sort();
    const boundLessonFingerprints = Array.from(bucket.lessonFingerprints).sort();
    const intentKeywords = Array.from(bucket.intentKeywords).filter(Boolean).sort();
    const paramKeyPatterns = Array.from(bucket.paramKeys).sort();

    // Compute average Shapley causal gain across coalition members.
    const memberKeys = [
      ...boundActionIds.map((id) => `action:${id}`),
      ...boundToolIds.map((id) => `tool:${id}`),
      ...boundLessonFingerprints.map((id) => `lesson:${id}`),
    ];
    const totalShapley = memberKeys.reduce(
      (sum, key) => sum + (validAssets.get(key)?.shapleyGain ?? 0),
      0,
    );
    const avgShapley = memberKeys.length > 0 ? totalShapley / memberKeys.length : 0;

    const canonicalSop: string[] = [];
    if (boundToolIds.length > 0) {
      canonicalSop.push(`1. Inspect relevant state slices using read-only diagnostic tools [${boundToolIds.join(', ')}].`);
    }
    if (boundLessonFingerprints.length > 0) {
      canonicalSop.push(
        `2. Respect constraints from historical lesson fingerprints [${boundLessonFingerprints.join(', ')}].`,
      );
    }
    if (boundActionIds.length > 0) {
      canonicalSop.push(`3. Prefer composing crystallized 0-LLM actions [${boundActionIds.join(', ')}] for state transitions.`);
    }

    const sopText = canonicalSop.join('\n');
    const skillNameSlug = (intentKeywords[0] ?? 'workflow').replace(/[^a-zA-Z0-9_-]+/g, '_').slice(0, 48) || 'workflow';
    const skillName = `consolidated_${skillNameSlug}_${hash.slice(0, 6)}`;
    const fullScanSurface = [
      sopText,
      skillName,
      ...intentKeywords,
      ...paramKeyPatterns,
    ].join('\n');
    const sensitiveList = input.sensitiveLiterals ?? [];
    const leakScan = scanZeroMemorizationLeaks(fullScanSurface, sensitiveList);
    const leakScanLower = scanZeroMemorizationLeaks(
      fullScanSurface.toLowerCase(),
      sensitiveList.map((s) => s.toLowerCase()),
    );
    const keywordsSafe =
      intentKeywords.every(isSafeKeywordOrPattern) &&
      paramKeyPatterns.every(isSafeKeywordOrPattern);
    const mutuallyExclusiveWith = input.pairwiseInterference?.[skillId] ?? [];

    candidateSkills.push({
      skillId,
      tenantId: input.tenantId,
      domain: input.domain,
      name: skillName,
      sovereigntyClass: input.sovereigntyClass ?? 'class_b_grounded',
      triggerSpec: {
        intentKeywords,
        requiredStatePredicates: [],
        paramKeyPatterns,
      },
      boundActionIds,
      boundToolIds,
      boundLessonFingerprints,
      canonicalSop,
      mutuallyExclusiveWith: [...mutuallyExclusiveWith],
      securityLabel: structuredClone(input.defaultLabel),
      ablationMetrics: {
        evaluatedModelEpoch: input.evaluatedModelEpoch ?? 'epoch-default',
        passRateDeltaBps: Math.round(avgShapley * 10000),
        medianStepsDelta: 0,
        p99LatencyDeltaMs: 0,
        causalShapleyGain: Number(avgShapley.toFixed(6)),
        eValue: 1,
      },
      eProcess: createInitialEProcess(),
      cusum: createInitialCusum(),
      validatedRuleDigest: input.rulePackDigest,
      state: leakScan.passed && leakScanLower.passed && keywordsSafe ? 'candidate' : 'quarantined',
      createdAt: now,
      updatedAt: now,
    });
  }

  return {
    candidateSkills: candidateSkills.sort(
      (a, b) => (b.ablationMetrics?.causalShapleyGain ?? 0) - (a.ablationMetrics?.causalShapleyGain ?? 0),
    ),
    prunedNoiseAssets,
    attributions,
  };
}

// ============================================================================
// 4. Pareto Non-Conflicting Skill Router
// ============================================================================

/**
 * Select Top-K Pareto-optimal, mutually non-conflicting active skill packs based on
 * task intent, param keys, RLS permissions, and `mutuallyExclusiveWith` hard constraints.
 */
export function selectNonConflictingSkills(input: {
  skills: ConsolidatedSkillPack[];
  intentKeywords: string[];
  paramKeys: string[];
  maxSkills?: number;
  actorPermissions?: string[];
  tenantId?: string;
  satisfiedStatePredicates?: ReadonlySet<string> | string[];
  /** Lifecycle states eligible for selection (default: ['active']; pass ['active', 'canary_active'] for canary routing). */
  allowedStates?: AssetLifecycleState[];
}): ConsolidatedSkillPack[] {
  const maxSkills = Math.max(0, input.maxSkills ?? 3);
  if (maxSkills === 0) return [];

  const allowedStateSet = new Set<AssetLifecycleState>(input.allowedStates ?? ['active']);
  const targetKeywords = new Set(input.intentKeywords.map((k) => k.trim().toLowerCase()).filter(Boolean));
  const targetParams = new Set(input.paramKeys);
  const actorPerms = input.actorPermissions ? new Set(input.actorPermissions) : undefined;
  const satisfiedPredicates =
    input.satisfiedStatePredicates instanceof Set
      ? input.satisfiedStatePredicates
      : Array.isArray(input.satisfiedStatePredicates)
        ? new Set(input.satisfiedStatePredicates)
        : undefined;

  const scored = input.skills
    .filter((skill) => {
      if (!allowedStateSet.has(skill.state)) return false;
      if (input.tenantId !== undefined && skill.tenantId !== input.tenantId) return false;
      if (actorPerms) {
        for (const reqPerm of skill.securityLabel.confidentialityClearance.requiredPermissions) {
          if (!actorPerms.has(reqPerm)) return false;
        }
      }
      if (skill.triggerSpec.requiredStatePredicates.length > 0) {
        if (!satisfiedPredicates) return false;
        for (const pred of skill.triggerSpec.requiredStatePredicates) {
          if (!satisfiedPredicates.has(pred)) return false;
        }
      }
      return true;
    })
    .map((skill) => {
      let score = 0;
      for (const kw of skill.triggerSpec.intentKeywords) {
        if (targetKeywords.has(kw.toLowerCase())) score += 3;
      }
      for (const pk of skill.triggerSpec.paramKeyPatterns) {
        if (targetParams.has(pk)) score += 2;
      }
      score += (skill.ablationMetrics?.causalShapleyGain ?? 0) * 5;
      return { skill, score };
    })
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score);

  const selected: ConsolidatedSkillPack[] = [];
  const selectedIds = new Set<string>();
  const blockedIds = new Set<string>();

  for (const { skill } of scored) {
    if (selected.length >= maxSkills) break;
    if (blockedIds.has(skill.skillId)) continue;
    const conflictsWithSelected = skill.mutuallyExclusiveWith.some((id) => selectedIds.has(id));
    if (conflictsWithSelected) continue;

    selected.push(structuredClone(skill));
    selectedIds.add(skill.skillId);
    for (const exId of skill.mutuallyExclusiveWith) {
      blockedIds.add(exId);
    }
  }

  return selected;
}
