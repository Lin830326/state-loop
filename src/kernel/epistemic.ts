import { normalizeTransformCode } from './observer.ts';
import type { KernelPlanner, PlannerAttemptContext } from './types.ts';

/**
 * Five-level Epistemic Security Lattice:
 * axiom (0) < verified (1) < grounded (2) < claim (3) < untrusted (4)
 * Lower rank means higher trust; high-risk state fields cannot accept direct flow from lower-trust levels without promotion.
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

/** Structured error thrown on epistemic lattice violation, Sybil echo chamber, or unmet promotion gate. */
export class EpistemicSecurityError extends Error {
  readonly code: EpistemicErrorCode;

  constructor(code: EpistemicErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'EpistemicSecurityError';
    this.code = code;
  }
}

/**
 * Jøsang Subjective Logic Opinion (fixed-point ppm scale, 1,000,000):
 *   - b + d + u === 1,000,000
 *   - a is the base rate prior (0..1,000,000)
 *   - ancestryMask is a 64-bit evidence ancestry bitmask blocking shared-source echo chambers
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

/** Check whether a source epistemic level can safely flow into a target level (no unpromoted upward trust flow). */
export function canFlowEpistemic(from: EpistemicLevel, targetMaxRank: EpistemicLevel): boolean {
  return EPISTEMIC_RANK[from] <= EPISTEMIC_RANK[targetMaxRank];
}

/** Enforce epistemic flow direction; throws E_EPISTEMIC_TAINT_VIOLATION on violation. */
export function assertEpistemicFlow(
  from: EpistemicLevel,
  requiredAtLeast: EpistemicLevel,
  contextLabel = 'state_mutation',
): void {
  if (!canFlowEpistemic(from, requiredAtLeast)) {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `Operation "${contextLabel}" requires at least "${requiredAtLeast}" epistemic level, but received unpromoted "${from}" input`,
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

/** Verify Jøsang simplex axioms: b, d, u, a in [0, 1_000_000] and b + d + u === 1_000_000. */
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
        `Subjective opinion field ${name}=${val} is out of fixed-point range [0, ${OPINION_SCALE_PPM}]`,
      );
    }
  }
  if (op.b + op.d + op.u !== OPINION_SCALE_PPM) {
    throw new EpistemicSecurityError(
      'E_OPINION_SIMPLEX',
      `Simplex axiom violated: b(${op.b}) + d(${op.d}) + u(${op.u}) !== ${OPINION_SCALE_PPM}`,
    );
  }
}

/** Create a simplex-verified Jøsang subjective logic opinion. */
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

/** Compute projected probability E(ω) = b + a * u (fixed-point ppm). */
export function expectedProbabilityPpm(op: SubjectiveOpinion): number {
  assertOpinionSimplex(op);
  return Number(BigInt(op.b) + (BigInt(op.a) * BigInt(op.u)) / OPINION_SCALE_BIG);
}

/** Time-decay an opinion: scale belief and disbelief by factorPpm and return the remainder to uncertainty. */
export function decayOpinion(op: SubjectiveOpinion, factorPpm: number): SubjectiveOpinion {
  assertOpinionSimplex(op);
  if (!Number.isInteger(factorPpm) || factorPpm < 0 || factorPpm > OPINION_SCALE_PPM) {
    throw new EpistemicSecurityError(
      'E_OPINION_SIMPLEX',
      `Decay factorPpm=${factorPpm} must be within [0, ${OPINION_SCALE_PPM}]`,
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
 * Anti-Sybil Jøsang Cumulative Fusion:
 *   1. Strictly enforces disjoint evidence ancestry bitmasks (maskA & maskB === 0), else throws E_EPISTEMIC_ECHO_CHAMBER
 *   2. Uses BigInt fixed-point arithmetic to guarantee b + d + u === 1,000,000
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
      `Detected Sybil echo-chamber fusion with overlapping evidence ancestry (maskA=0x${maskA.toString(16)}, maskB=0x${maskB.toString(16)})`,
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

/** Promote claim/grounded to verified when multi-model consensus meets belief and uncertainty thresholds. */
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
      'Raw external untrusted input cannot be promoted directly via promote_quorum; it must pass a deterministic verifier (promote_verified) first',
    );
  }
  if (opinion.b < minBeliefPpm || opinion.u > maxUncertaintyPpm) {
    throw new EpistemicSecurityError(
      'E_UNPROVEN_PROMOTION_GATE',
      `Consensus threshold not met (belief=${opinion.b} < ${minBeliefPpm} or uncertainty=${opinion.u} > ${maxUncertaintyPpm})`,
    );
  }
  return {
    value,
    level: currentLevel === 'axiom' ? 'axiom' : 'verified',
    opinion,
  };
}

/** Promote a value to verified after passing a deterministic verifier (such as Z3 or a type guard). */
export function promoteVerified<T>(
  value: T,
  guardPassed: boolean,
): { value: T; level: EpistemicLevel } {
  if (!guardPassed) {
    throw new EpistemicSecurityError(
      'E_UNPROVEN_PROMOTION_GATE',
      'Deterministic verification guard did not pass; epistemic promotion denied',
    );
  }
  return { value, level: 'verified' };
}

export interface ConsensusModelMember<TState = unknown> {
  id: string;
  /** Independent evidence ancestry bitmask for this heterogeneous model (must be disjoint across models to avoid echo-chamber rejection). */
  ancestryBit: bigint;
  planner: KernelPlanner<TState>;
  /** Default subjective logic opinion when the model does not return one dynamically. */
  opinion?: SubjectiveOpinion;
}

export interface MultiModelConsensusPlannerOptions<TState = unknown> {
  models: ConsensusModelMember<TState>[];
  minBeliefPpm?: number;
  maxUncertaintyPpm?: number;
  /** Optional constrained decoding grammar (e.g. GBNF exported by `alang grammar`), attached to context for compatible models. */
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
 * Multi-Model Anti-Sybil Consensus Planner:
 *   1. Dispatches N heterogeneous models in parallel and groups outputs by normalized code hash
 *   2. Fuses opinions supporting the same transform via fuseOpinionsConsensus (overlapping ancestryBit triggers E_EPISTEMIC_ECHO_CHAMBER)
 *   3. Picks the highest-belief consensus candidate and requires promoteQuorum(minBeliefPpm, maxUncertaintyPpm) before returning
 */
export function createMultiModelConsensusPlanner<TState = unknown>(
  options: MultiModelConsensusPlannerOptions<TState>,
): (ctx: PlannerAttemptContext<TState>) => Promise<ConsensusPlanOutput> {
  if (!options.models || options.models.length === 0) {
    throw new Error('createMultiModelConsensusPlanner requires at least one model member');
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

    // Group by normalized code hash and perform anti-Sybil Jøsang cumulative fusion.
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
      throw new EpistemicSecurityError('E_UNPROVEN_PROMOTION_GATE', 'Multi-model consensus produced no candidate transform');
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
