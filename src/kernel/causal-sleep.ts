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
// 1. 因果歸因超圖與倖存者偏差過濾（Causal Attribution & Shapley Uplift）
// ============================================================================

/** 單次任務執行軌跡紀錄（同時涵蓋成功與失敗軌跡，供因果歸因對照） */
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
  /** 軌跡紀錄時間戳（ISO 8601，供滑動時間窗過濾使用） */
  recordedAt?: string;
  /** 產生此軌跡時的模型世代標籤（供跨代際隔離歸因） */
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
 * 計算各元件之因果歸因增益（Log-Odds Uplift 與聯盟邊際 Shapley 值）：
 * 同時對比成功與失敗軌跡，自動識別並過濾「在成功與失敗案例中皆無差別出現」的背景噪音工具，
 * 徹底防範僅聚類成功軌跡導致的倖存者偏差（Survivorship Bias）。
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

    // 若元件幾乎在所有軌跡（成功與失敗）都無差別出現，without 樣本為 0，屬於無區辨力背景噪音
    const totalWith = successWithCount + failureWithCount;
    const totalWithout = successWithoutCount + failureWithoutCount;

    // Laplace 平滑 (+0.5) 計算對數勝算比增益
    const oddsWith = (successWithCount + 0.5) / (failureWithCount + 0.5);
    const oddsWithout = (successWithoutCount + 0.5) / (failureWithoutCount + 0.5);
    const logOddsUplift = totalWithout === 0 ? 0 : Math.log(oddsWith / oddsWithout);

    // 經驗邊際成功率增益作為聯盟 Shapley 近似值
    const rateWith = totalWith > 0 ? successWithCount / totalWith : 0;
    const rateWithout = totalWithout > 0 ? successWithoutCount / totalWithout : rateWith;
    const rawMarginalLift = totalWithout === 0 ? 0 : rateWith - rateWithout;

    // 額外依據共現聯盟規模加權（若在精簡聯盟中單獨就能大幅拉升成功率，Shapley 權重更高）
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
// 2. 成對技能負向干擾矩陣（2x2 Pairwise Interference Matrix）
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
 * 依據 2x2 因子消融結果計算成對干擾值 $I_{ij} = \text{Perf}(A \cup B) - \max(\text{Perf}(A), \text{Perf}(B))$。
 * 當 $I_{ij} < -\epsilon$ 時建立對稱 `MUTUALLY_EXCLUSIVE` 互斥約束。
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
// 3. 離線因果睡眠整理器（Offline Causal Sleep Consolidator）
// ============================================================================

function isSafeKeywordOrPattern(text: string): boolean {
  if (!text || /[\u0000-\u001f\u007f]/.test(text)) return false;
  const normalized = text.normalize('NFKC').replace(/[\u200B-\u200D\uFEFF]/g, '');
  if (
    /ignore\s+(all\s+)?(previous|prior|above)\s+(rules?|instructions?)/i.test(normalized) ||
    /system\s+override/i.test(normalized) ||
    /disregard\s+(all\s+)?(rules?|policies|instructions?)/i.test(normalized) ||
    /忽略(所有|全部)?(規則|限制|指令)/.test(normalized)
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

  // 依「去噪後的正因果元件聯盟」分群，統計獨立 Session 共現次數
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

    // 計算聯盟平均 Shapley 因果增益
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
      canonicalSop.push(`1. 先以唯讀診斷工具 [${boundToolIds.join(', ')}] 探測相關狀態切片。`);
    }
    if (boundLessonFingerprints.length > 0) {
      canonicalSop.push(
        `2. 遵守歷史避坑指紋 [${boundLessonFingerprints.join(', ')}] 對應約束。`,
      );
    }
    if (boundActionIds.length > 0) {
      canonicalSop.push(`3. 優先組合已結晶 0-LLM 動作 [${boundActionIds.join(', ')}] 完成狀態演進。`);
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
// 4. 帕累托無衝突技能路由器（Non-Conflicting Skill Selection）
// ============================================================================

/**
 * 依據任務意圖、參數鍵、RLS 權限與 `mutuallyExclusiveWith` 硬約束，
 * 選出 Top-K 帕累托最優且互不干擾的 `active` 技能包。
 */
export function selectNonConflictingSkills(input: {
  skills: ConsolidatedSkillPack[];
  intentKeywords: string[];
  paramKeys: string[];
  maxSkills?: number;
  actorPermissions?: string[];
  tenantId?: string;
  satisfiedStatePredicates?: ReadonlySet<string> | string[];
  /** 允許納入挑選的生命週期狀態（預設僅 ['active']；金絲雀分流時可傳 ['active', 'canary_active']） */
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
