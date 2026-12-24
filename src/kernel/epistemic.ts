import { normalizeTransformCode } from './observer.ts';
import type { KernelPlanner, PlannerAttemptContext } from './types.ts';

/**
 * 五階認知安全格（Epistemic Security Lattice）：
 * axiom (0) < verified (1) < grounded (2) < claim (3) < untrusted (4)
 * 數值越小代表可信度越高；高風險狀態欄位不允許由低可信等級未經晉升直接流入。
 */
export type EpistemicLevel = 'axiom' | 'verified' | 'grounded' | 'claim' | 'untrusted';

const EPISTEMIC_RANK: Record<EpistemicLevel, number> = {
  axiom: 0,
  verified: 1,
  grounded: 2,
  claim: 3,
  untrusted: 4,
};

export type EpistemicErrorCode =
  | 'E_EPISTEMIC_TAINT_VIOLATION'
  | 'E_EPISTEMIC_ECHO_CHAMBER'
  | 'E_OPINION_SIMPLEX'
  | 'E_UNPROVEN_PROMOTION_GATE'
  | 'E_APPRENTICESHIP_EMPTY_FIELD'
  | 'E_ZERO_MEMORIZATION_LEAK';

/** 認知安全格違規、女巫回音室或晉升門檻不足時拋出的結構化錯誤 */
export class EpistemicSecurityError extends Error {
  readonly code: EpistemicErrorCode;

  constructor(code: EpistemicErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'EpistemicSecurityError';
    this.code = code;
  }
}

/**
 * Jøsang 主觀邏輯意見（Subjective Logic Opinion，定點 ppm 制，刻度 1,000,000）：
 *   - b + d + u === 1,000,000
 *   - a 為先驗基率（0..1,000,000）
 *   - ancestryMask 為 64-bit 證據祖先位元遮罩，用於靜態與執行期阻斷共享來源回音室
 */
export interface SubjectiveOpinion {
  b: number;
  d: number;
  u: number;
  a: number;
  ancestryMask?: bigint | number;
}

export const OPINION_SCALE_PPM = 1_000_000;
const OPINION_SCALE_BIG = 1_000_000n;

/** 檢查來源認知等級是否可安全流入目標等級（不可從低可信未晉升直接流入高可信） */
export function canFlowEpistemic(from: EpistemicLevel, targetMaxRank: EpistemicLevel): boolean {
  return EPISTEMIC_RANK[from] <= EPISTEMIC_RANK[targetMaxRank];
}

/** 強制檢核認知流向；違規拋出 E_EPISTEMIC_TAINT_VIOLATION */
export function assertEpistemicFlow(
  from: EpistemicLevel,
  requiredAtLeast: EpistemicLevel,
  contextLabel = 'state_mutation',
): void {
  if (!canFlowEpistemic(from, requiredAtLeast)) {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `操作 "${contextLabel}" 要求至少 "${requiredAtLeast}" 認知等級，但收到未晉升之 "${from}" 輸入`,
    );
  }
}

function toBigIntMask(mask: bigint | number | undefined): bigint {
  if (typeof mask === 'bigint') return mask;
  if (typeof mask === 'number' && Number.isFinite(mask) && mask >= 0) {
    return BigInt(Math.trunc(mask));
  }
  return 0n;
}

/** 驗證 Jøsang 單純形公理：b, d, u, a 皆在 [0, 1_000_000] 且 b + d + u === 1_000_000 */
export function assertOpinionSimplex(op: SubjectiveOpinion): void {
  const fields: Array<[string, number]> = [
    ['b', op.b],
    ['d', op.d],
    ['u', op.u],
    ['a', op.a],
  ];
  for (const [name, val] of fields) {
    if (!Number.isInteger(val) || val < 0 || val > OPINION_SCALE_PPM) {
      throw new EpistemicSecurityError(
        'E_OPINION_SIMPLEX',
        `主觀意見欄位 ${name}=${val} 超出定點範圍 [0, ${OPINION_SCALE_PPM}]`,
      );
    }
  }
  if (op.b + op.d + op.u !== OPINION_SCALE_PPM) {
    throw new EpistemicSecurityError(
      'E_OPINION_SIMPLEX',
      `違反單純形公理：b(${op.b}) + d(${op.d}) + u(${op.u}) !== ${OPINION_SCALE_PPM}`,
    );
  }
}

/** 建立經過單純形公理檢核的 Jøsang 主觀邏輯意見 */
export function createOpinion(
  b: number,
  d: number,
  u: number,
  a = 500_000,
  ancestryMask: bigint | number = 0n,
): SubjectiveOpinion {
  const op: SubjectiveOpinion = { b, d, u, a, ancestryMask: toBigIntMask(ancestryMask) };
  assertOpinionSimplex(op);
  return op;
}

/** 計算預期機率 E(ω) = b + a * u（定點 ppm） */
export function expectedProbabilityPpm(op: SubjectiveOpinion): number {
  assertOpinionSimplex(op);
  return Number(BigInt(op.b) + (BigInt(op.a) * BigInt(op.u)) / OPINION_SCALE_BIG);
}

/** 意見時間衰減：belief 與 disbelief 按 factorPpm 縮放，其餘回流至 uncertainty */
export function decayOpinion(op: SubjectiveOpinion, factorPpm: number): SubjectiveOpinion {
  assertOpinionSimplex(op);
  if (!Number.isInteger(factorPpm) || factorPpm < 0 || factorPpm > OPINION_SCALE_PPM) {
    throw new EpistemicSecurityError(
      'E_OPINION_SIMPLEX',
      `衰減係數 factorPpm=${factorPpm} 必須在 [0, ${OPINION_SCALE_PPM}]`,
    );
  }
  const f = BigInt(factorPpm);
  const nextB = Number((BigInt(op.b) * f) / OPINION_SCALE_BIG);
  const nextD = Number((BigInt(op.d) * f) / OPINION_SCALE_BIG);
  const nextU = OPINION_SCALE_PPM - nextB - nextD;
  return {
    b: nextB,
    d: nextD,
    u: nextU,
    a: op.a,
    ancestryMask: toBigIntMask(op.ancestryMask),
  };
}

/**
 * 防女巫回音室之 Jøsang 累積共識融合（Anti-Sybil Cumulative Fusion）：
 *   1. 嚴格檢核兩來源的證據祖先位元遮罩不可重疊（maskA & maskB === 0），否即拋出 E_EPISTEMIC_ECHO_CHAMBER
 *   2. 以 BigInt 定點精確運算，確保融合結果恆滿足 b + d + u === 1,000,000
 */
export function fuseOpinionsConsensus(
  opA: SubjectiveOpinion,
  opB: SubjectiveOpinion,
): SubjectiveOpinion {
  assertOpinionSimplex(opA);
  assertOpinionSimplex(opB);

  const maskA = toBigIntMask(opA.ancestryMask);
  const maskB = toBigIntMask(opB.ancestryMask);
  if (maskA !== 0n && maskB !== 0n && (maskA & maskB) !== 0n) {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_ECHO_CHAMBER',
      `偵測到共享證據祖先之女巫回音室融合（maskA=0x${maskA.toString(16)}, maskB=0x${maskB.toString(16)}）`,
    );
  }

  const bA = BigInt(opA.b);
  const dA = BigInt(opA.d);
  const uA = BigInt(opA.u);
  const aA = BigInt(opA.a);
  const bB = BigInt(opB.b);
  const dB = BigInt(opB.d);
  const uB = BigInt(opB.u);
  const aB = BigInt(opB.a);

  let nextB: number;
  let nextD: number;
  let nextU: number;
  let nextA: number;

  if (uA === 0n && uB === 0n) {
    nextB = Number((bA + bB) / 2n);
    nextD = Number((dA + dB) / 2n);
    nextU = OPINION_SCALE_PPM - nextB - nextD;
    nextA = Number((aA + aB) / 2n);
  } else {
    const kappa = uA * OPINION_SCALE_BIG + uB * OPINION_SCALE_BIG - uA * uB;
    nextB = Number((bA * uB * OPINION_SCALE_BIG + bB * uA * OPINION_SCALE_BIG) / kappa);
    nextD = Number((dA * uB * OPINION_SCALE_BIG + dB * uA * OPINION_SCALE_BIG) / kappa);
    if (nextB + nextD > OPINION_SCALE_PPM) {
      nextD = Math.max(0, OPINION_SCALE_PPM - nextB);
    }
    nextU = OPINION_SCALE_PPM - nextB - nextD;
    nextA = Number((aA + aB) / 2n);
  }

  return {
    b: nextB,
    d: nextD,
    u: nextU,
    a: nextA,
    ancestryMask: maskA | maskB,
  };
}

/** 經多模型共識意見門檻將 claim/grounded 晉升至 verified */
export function promoteQuorum<T>(
  value: T,
  currentLevel: EpistemicLevel,
  opinion: SubjectiveOpinion,
  minBeliefPpm = 800_000,
  maxUncertaintyPpm = 150_000,
): { value: T; level: EpistemicLevel; opinion: SubjectiveOpinion } {
  assertOpinionSimplex(opinion);
  if (currentLevel === 'untrusted') {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      'untrusted 原始外部輸入不可直接經 promote_quorum 晉升，必須先經過確定性驗證器（promote_verified）',
    );
  }
  if (opinion.b < minBeliefPpm || opinion.u > maxUncertaintyPpm) {
    throw new EpistemicSecurityError(
      'E_UNPROVEN_PROMOTION_GATE',
      `共識門檻未達標（belief=${opinion.b} < ${minBeliefPpm} 或 uncertainty=${opinion.u} > ${maxUncertaintyPpm}）`,
    );
  }
  return {
    value,
    level: currentLevel === 'axiom' ? 'axiom' : 'verified',
    opinion,
  };
}

/** 經確定性驗證器（如 Z3 或型別守衛）證明通過後，晉升至 verified */
export function promoteVerified<T>(
  value: T,
  guardPassed: boolean,
): { value: T; level: EpistemicLevel } {
  if (!guardPassed) {
    throw new EpistemicSecurityError(
      'E_UNPROVEN_PROMOTION_GATE',
      '確定性驗證守衛未通過，拒絕認知晉升',
    );
  }
  return { value, level: 'verified' };
}

export interface ConsensusModelMember<TState = unknown> {
  id: string;
  /** 此異構模型所代表之獨立證據祖先位元遮罩（不同模型必須互斥，否則觸發回音室阻斷） */
  ancestryBit: bigint;
  planner: KernelPlanner<TState>;
  /** 若模型未動態回傳 opinion，採用之預設主觀邏輯意見 */
  opinion?: SubjectiveOpinion;
}

export interface MultiModelConsensusPlannerOptions<TState = unknown> {
  models: ConsensusModelMember<TState>[];
  minBeliefPpm?: number;
  maxUncertaintyPpm?: number;
  /** 選配受約束解碼文法（例如由 alang grammar 匯出之 GBNF），附掛於上下文提供給支援模型 */
  constrainedGrammar?: string;
}

export interface ConsensusPlanOutput {
  transformCode: string;
  tokensUsed: number;
  consensusOpinion: SubjectiveOpinion;
  epistemicLevel: EpistemicLevel;
  supportingModels: string[];
}

/**
 * 多模型防回音室共識產生器（Multi-Model Anti-Sybil Consensus Planner）：
 *   1. 平行調度 N 個異構模型，依正規化程式碼分群
 *   2. 以 fuseOpinionsConsensus 疊加支持同一轉換之模型意見（重疊 ancestryBit 當場觸發 E_EPISTEMIC_ECHO_CHAMBER）
 *   3. 選出最高信度共識方案，並強制通過 promoteQuorum(minBeliefPpm, maxUncertaintyPpm) 門檻後方回傳
 */
export function createMultiModelConsensusPlanner<TState = unknown>(
  options: MultiModelConsensusPlannerOptions<TState>,
): (ctx: PlannerAttemptContext<TState>) => Promise<ConsensusPlanOutput> {
  if (!options.models || options.models.length === 0) {
    throw new Error('createMultiModelConsensusPlanner 至少需要一個模型成員');
  }
  const minBeliefPpm = options.minBeliefPpm ?? 800_000;
  const maxUncertaintyPpm = options.maxUncertaintyPpm ?? 150_000;

  return async (ctx: PlannerAttemptContext<TState>): Promise<ConsensusPlanOutput> => {
    const enrichedCtx: PlannerAttemptContext<TState> = options.constrainedGrammar
      ? {
          ...ctx,
          params: {
            ...ctx.params,
            __constrainedGrammar: options.constrainedGrammar,
          },
        }
      : ctx;

    const results = await Promise.all(
      options.models.map(async (m) => {
        const res = await m.planner(enrichedCtx);
        const baseOp = m.opinion ?? createOpinion(600_000, 50_000, 350_000, 500_000, m.ancestryBit);
        const opWithMask: SubjectiveOpinion = {
          ...baseOp,
          ancestryMask: toBigIntMask(baseOp.ancestryMask) || m.ancestryBit,
        };
        assertOpinionSimplex(opWithMask);
        return {
          modelId: m.id,
          transformCode: res.transformCode,
          tokensUsed: res.tokensUsed ?? 0,
          opinion: opWithMask,
        };
      }),
    );

    const totalTokens = results.reduce((sum, r) => sum + r.tokensUsed, 0);

    // 依正規化程式碼分群並執行防回音室 Jøsang 累積共識融合
    const groups = new Map<
      string,
      { representativeCode: string; fused: SubjectiveOpinion; models: string[] }
    >();

    for (const item of results) {
      const { normalizedHash } = normalizeTransformCode(item.transformCode);
      const existing = groups.get(normalizedHash);
      if (!existing) {
        groups.set(normalizedHash, {
          representativeCode: item.transformCode,
          fused: item.opinion,
          models: [item.modelId],
        });
      } else {
        existing.fused = fuseOpinionsConsensus(existing.fused, item.opinion);
        existing.models.push(item.modelId);
      }
    }

    let winner: { representativeCode: string; fused: SubjectiveOpinion; models: string[] } | undefined;
    for (const grp of groups.values()) {
      if (
        !winner ||
        grp.fused.b > winner.fused.b ||
        (grp.fused.b === winner.fused.b && grp.fused.u < winner.fused.u)
      ) {
        winner = grp;
      }
    }

    if (!winner) {
      throw new EpistemicSecurityError('E_UNPROVEN_PROMOTION_GATE', '多模型共識未產出任何候選轉換');
    }

    const promoted = promoteQuorum(
      winner.representativeCode,
      'claim',
      winner.fused,
      minBeliefPpm,
      maxUncertaintyPpm,
    );

    return {
      transformCode: promoted.value,
      tokensUsed: totalTokens,
      consensusOpinion: promoted.opinion,
      epistemicLevel: promoted.level,
      supportingModels: winner.models,
    };
  };
}
