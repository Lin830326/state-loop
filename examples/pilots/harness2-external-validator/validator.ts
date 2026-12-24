import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ActorContext, ValidationIssue, ValidationReport } from '../../../src/core/types.ts';
import type { CusumDriftState, EProcessState, ThresholdoutVerdict } from '../../../src/kernel/aesa-types.ts';
import { AlangRulePack } from '../../../src/kernel/alang-pack.ts';
import type { AlangMemoryEvolutionReport } from '../../../src/kernel/alang-pack.ts';
import {
  BurnableHoldoutPool,
  createInitialCusum,
  createInitialEProcess,
  updateCusum,
  updateEProcess,
} from '../../../src/kernel/assets.ts';
import { StateKernel } from '../../../src/kernel/kernel.ts';
import type { StateValidator } from '../../../src/kernel/types.ts';
import { durableState } from '../../shared/durable-state.ts';
import type { DurableStateDriver } from '../../shared/durable-state.ts';
import type { Harness2ExperienceEntry } from './parser.ts';
import { scanHarness2DomainLibrary } from './parser.ts';

export type LessonLifecycleStage =
  | 'quarantined'
  | 'canary_exploration'
  | 'graduated_active'
  | 'probation'
  | 'retired'
  | 'rejected';

export type OutcomeVerdict = 'gain' | 'regression' | 'neutral';

export interface PreregisteredHoldoutSpec {
  suiteId: string;
  criteriaHash: string;
  taskSetHash: string;
  registeredAt: string;
}

export interface HeldOutAdjudicationReport {
  suiteId: string;
  taskSetHash: string;
  trainScore: number; // 0..1 (e.g. dev/probe hit rate)
  holdoutTargetHits: number;
  holdoutTargetTotal: number;
  neighborFalseCaptures: number;
  incumbentNetScore: number;
  candidateNetScore: number;
  noiseSeed?: number;
}

export interface ActivationOutcomeRecord {
  recordedAt: string;
  taskType: string;
  verdict: OutcomeVerdict;
  falseCapture: boolean;
  creditDeltaBps: number;
}

export interface AdjudicatedLessonRecord {
  candidateId: string;
  slug: string;
  taskId: string;
  harnessTreeSha256: string;
  experienceSha256: string;
  cue: string;
  lesson: string;
  evidence: string;
  stage: LessonLifecycleStage;
  isSelfGenerated: boolean;
  isPrimaryPick: boolean;
  explorationSlotBps: number;
  containsGraderVerdict: boolean;
  preregisteredHashMatched: boolean;
  thresholdoutVerdict?: ThresholdoutVerdict;
  realRuns: number;
  gains: number;
  regressions: number;
  neutrals: number;
  falseCaptures: number;
  successRateBps: number;
  decayedCreditBps: number;
  eProcess: EProcessState;
  cusum: CusumDriftState;
  rejectionReason?: string;
  outcomeLog: ActivationOutcomeRecord[];
}

export interface ExternalValidationLedgerState {
  tenantId: string;
  domain: string;
  preregisteredHoldout: PreregisteredHoldoutSpec;
  candidates: AdjudicatedLessonRecord[];
  activePrimaryIds: string[];
  lastAuditNote: string;
}

export interface ExternalValidatorOptions {
  domain: string;
  tenantId?: string;
  preregisteredHoldout: PreregisteredHoldoutSpec;
  dbPath?: string;
  specPath?: string;
  /** Set true to run pure Node >= 24 fallback without requiring local alang/z3 binaries */
  noAlang?: boolean;
  eProcessPromotionThreshold?: number;
  cusumAlarmThreshold?: number;
  holdoutRhoBudget?: number;
}

export const DEFAULT_SPEC_PATH = resolve(
  fileURLToPath(new URL('./specs/lesson_graduation.alang', import.meta.url)),
);

export const EXTERNAL_VERIFIER_ACTOR: ActorContext = {
  userId: 'external-adjudicator',
  tenantId: 'harness2-validation',
  roles: ['verifier', 'approver'],
  permissions: [
    'snapshot:read',
    'state:commit',
    'state:approve',
    'state:rollback',
    'recipe:promote',
  ],
  rlsScope: {},
};

/** Compute a deterministic SHA-256 digest for pre-registering held-out task sets & criteria */
export function computePreregisteredHash(payload: unknown): string {
  return createHash('sha256').update(JSON.stringify(payload), 'utf8').digest('hex');
}

function pureNodeCheckQuarantine(input: Record<string, unknown>): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (input.is_self_generated !== true) errors.push('E_CANDIDATE_ORIGIN_UNDECLARED');
  if (input.is_primary_pick !== false) errors.push('E_QUARANTINE_CANNOT_BE_PRIMARY');
  if (Number(input.exploration_slot_bps) > 2000) errors.push('E_EXPLORATION_SLOT_EXCEEDED');
  if (input.has_preregistered_holdout_hash !== true) {
    errors.push('E_PREREGISTERED_HOLDOUT_HASH_REQUIRED');
  }
  if (input.contains_grader_verdict !== false) errors.push('E_GRADER_VERDICT_LEAK_DETECTED');
  return { ok: errors.length === 0, errors };
}

function pureNodeCheckGraduation(input: Record<string, unknown>): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (input.preregistered_hash_matched !== true) errors.push('E_HOLDOUT_HASH_MISMATCH');
  if (Number(input.real_runs) < 3) errors.push('E_INSUFFICIENT_REAL_RUNS');
  if (Number(input.success_rate_bps) < 8000) errors.push('E_SUCCESS_RATE_BELOW_80PCT');
  if (Number(input.regressions) !== 0) errors.push('E_REGRESSION_BLOCKS_GRADUATION');
  if (Number(input.false_captures) !== 0) errors.push('E_FALSE_CAPTURE_REGRESSION');
  if (input.thresholdout_passed !== true) errors.push('E_THRESHOLDOUT_OVERFIT_BLOCKED');
  if (input.e_process_promoted !== true) errors.push('E_EPROCESS_EVIDENCE_INCOMPLETE');
  return { ok: errors.length === 0, errors };
}

function pureNodeCheckActiveHealth(input: Record<string, unknown>): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (input.cusum_alarmed !== false) errors.push('E_CUSUM_DRIFT_ALARM');
  if (Number(input.regressions) !== 0) errors.push('E_ACTIVE_REGRESSION_DETECTED');
  if (Number(input.false_captures) !== 0) errors.push('E_ACTIVE_FALSE_CAPTURE_DETECTED');
  if (Number(input.decayed_credit_bps) < 0) errors.push('E_NEGATIVE_DECAYED_CREDIT');
  return { ok: errors.length === 0, errors };
}

/**
 * External Validation Companion Kernel for google-research/harness2 libraries.
 *
 * Keeps Harness² as the mutation generator (Propose-Probe-Compose) while enforcing
 * independent quarantine, zCDP BurnableHoldoutPool Thresholdout, Anytime-Valid e-Process
 * promotion, Resetting CUSUM drift alarms, SQLite 1-second undo, and compile-time Z3
 * A-Lang graduation + anti-relaxation invariants outside the generator loop.
 */
export class Harness2ExternalValidator {
  readonly kernel: StateKernel<ExternalValidationLedgerState>;
  readonly driver: DurableStateDriver<ExternalValidationLedgerState>;
  readonly holdoutPool: BurnableHoldoutPool;
  readonly rulePack: AlangRulePack | null;
  readonly actor: ActorContext;
  readonly verificationEngine: 'alang_z3_strict' | 'pure_node_fallback';
  private readonly eProcessThreshold: number;
  private readonly cusumThreshold: number;

  private constructor(args: {
    kernel: StateKernel<ExternalValidationLedgerState>;
    driver: DurableStateDriver<ExternalValidationLedgerState>;
    holdoutPool: BurnableHoldoutPool;
    rulePack: AlangRulePack | null;
    actor: ActorContext;
    eProcessThreshold: number;
    cusumThreshold: number;
  }) {
    this.kernel = args.kernel;
    this.driver = args.driver;
    this.holdoutPool = args.holdoutPool;
    this.rulePack = args.rulePack;
    this.actor = args.actor;
    this.verificationEngine = args.rulePack ? 'alang_z3_strict' : 'pure_node_fallback';
    this.eProcessThreshold = args.eProcessThreshold;
    this.cusumThreshold = args.cusumThreshold;
  }

  static async create(options: ExternalValidatorOptions): Promise<Harness2ExternalValidator> {
    const tenantId = options.tenantId ?? EXTERNAL_VERIFIER_ACTOR.tenantId;
    const actor: ActorContext = { ...EXTERNAL_VERIFIER_ACTOR, tenantId };
    let rulePack: AlangRulePack | null = null;
    if (!options.noAlang) {
      rulePack = await AlangRulePack.compileFromFile(options.specPath ?? DEFAULT_SPEC_PATH);
    }

    const initialState: ExternalValidationLedgerState = {
      tenantId,
      domain: options.domain,
      preregisteredHoldout: structuredClone(options.preregisteredHoldout),
      candidates: [],
      activePrimaryIds: [],
      lastAuditNote: 'initialized external validation ledger',
    };

    const { driver, store } = durableState<ExternalValidationLedgerState>(
      { domain: `harness2-ext-val:${options.domain}`, initialState },
      options.dbPath,
    );

    const holdoutPool = new BurnableHoldoutPool();
    holdoutPool.registerEpoch({
      epochId: options.preregisteredHoldout.suiteId,
      domain: options.domain,
      minSampleTimestamp: options.preregisteredHoldout.registeredAt,
      maxSampleTimestamp: options.preregisteredHoldout.registeredAt,
      sampleCount: 10,
      rhoBudgetTotal: options.holdoutRhoBudget ?? 1000,
      rhoBudgetRemaining: options.holdoutRhoBudget ?? 1000,
      status: 'active',
    });

    const checkRule = (ruleName: string, input: Record<string, unknown>) => {
      if (rulePack) return rulePack.checkRule(ruleName, input);
      if (ruleName === 'quarantine_admission_rule') return pureNodeCheckQuarantine(input);
      if (ruleName === 'graduation_gate_rule') return pureNodeCheckGraduation(input);
      if (ruleName === 'active_lesson_health_rule') return pureNodeCheckActiveHealth(input);
      return { ok: true, errors: [] };
    };

    const ledgerValidator: StateValidator<ExternalValidationLedgerState> = ({
      after,
    }): ValidationReport => {
      const issues: ValidationIssue[] = [];
      const hasHoldoutHash =
        after.preregisteredHoldout.taskSetHash.length >= 16 &&
        after.preregisteredHoldout.criteriaHash.length >= 16;

      for (const cand of after.candidates) {
        if (cand.stage === 'quarantined' || cand.stage === 'canary_exploration') {
          const q = checkRule('quarantine_admission_rule', {
            is_self_generated: cand.isSelfGenerated,
            is_primary_pick: cand.isPrimaryPick,
            exploration_slot_bps: cand.explorationSlotBps,
            has_preregistered_holdout_hash: hasHoldoutHash,
            contains_grader_verdict: cand.containsGraderVerdict,
          });
          if (!q.ok) {
            for (const code of q.errors) {
              issues.push({
                code,
                message: `Candidate "${cand.candidateId}" failed quarantine_admission_rule: ${code}`,
                severity: 'error',
                path: `candidates.${cand.candidateId}`,
              });
            }
          }
        }

        if (cand.stage === 'graduated_active') {
          const g = checkRule('graduation_gate_rule', {
            preregistered_hash_matched: cand.preregisteredHashMatched,
            real_runs: cand.realRuns,
            success_rate_bps: cand.successRateBps,
            regressions: cand.regressions,
            false_captures: cand.falseCaptures,
            thresholdout_passed: Boolean(cand.thresholdoutVerdict?.passed),
            e_process_promoted: cand.eProcess.wealth >= cand.eProcess.promotionThreshold,
          });
          if (!g.ok) {
            for (const code of g.errors) {
              issues.push({
                code,
                message: `Candidate "${cand.candidateId}" blocked from graduation_gate_rule: ${code}`,
                severity: 'error',
                path: `candidates.${cand.candidateId}`,
              });
            }
          }
          const h = checkRule('active_lesson_health_rule', {
            cusum_alarmed: cand.cusum.alarmed,
            regressions: cand.regressions,
            false_captures: cand.falseCaptures,
            decayed_credit_bps: cand.decayedCreditBps,
          });
          if (!h.ok) {
            for (const code of h.errors) {
              issues.push({
                code,
                message: `Active lesson "${cand.candidateId}" failed active_lesson_health_rule: ${code}`,
                severity: 'error',
                path: `candidates.${cand.candidateId}`,
              });
            }
          }
        }
      }

      // Active primary list may only reference graduated_active lessons
      const activeSet = new Set(
        after.candidates.filter((c) => c.stage === 'graduated_active').map((c) => c.candidateId),
      );
      for (const id of after.activePrimaryIds) {
        if (!activeSet.has(id)) {
          issues.push({
            code: 'E_UNGRADUATED_PRIMARY_REFERENCE',
            message: `activePrimaryIds contains non-graduated candidate "${id}"`,
            severity: 'error',
            path: 'activePrimaryIds',
          });
        }
      }

      return { ok: issues.length === 0, issues };
    };

    const kernel = new StateKernel<ExternalValidationLedgerState>({
      driver,
      governanceMode: 'direct_tx',
      rulePacks: rulePack ? [rulePack] : [],
      validators: [ledgerValidator],
      crystallizationMode: 'suggest',
      store,
    });

    return new Harness2ExternalValidator({
      kernel,
      driver,
      holdoutPool,
      rulePack,
      actor,
      eProcessThreshold: options.eProcessPromotionThreshold ?? 5.0,
      cusumThreshold: options.cusumAlarmThreshold ?? 3.5,
    });
  }

  getState(): ExternalValidationLedgerState {
    return this.driver.getFullState();
  }

  /** Step 1 & 2: Scan a real Harness² domain directory and quarantine every new candidate */
  async ingestDomainLibrary(
    domainDir: string,
    explorationSlotBps = 1000,
  ): Promise<{ ingested: string[]; skipped: string[]; blocked: Array<{ slug: string; reason: string }> }> {
    const snap = await scanHarness2DomainLibrary(domainDir);
    const ingested: string[] = [];
    const skipped: string[] = [];
    const blocked: Array<{ slug: string; reason: string }> = [];

    for (const entry of snap.entries) {
      const existing = this.getState().candidates.find(
        (c) => c.slug === entry.slug && c.harnessTreeSha256 === entry.harnessTreeSha256,
      );
      if (existing) {
        skipped.push(existing.candidateId);
        continue;
      }
      const res = await this.registerQuarantinedCandidate(entry, explorationSlotBps);
      if (res.ok) {
        ingested.push(res.candidateId);
      } else {
        blocked.push({ slug: entry.slug, reason: res.reason });
      }
    }
    return { ingested, skipped, blocked };
  }

  async registerQuarantinedCandidate(
    entry: Harness2ExperienceEntry,
    explorationSlotBps = 1000,
  ): Promise<{ ok: true; candidateId: string } | { ok: false; reason: string }> {
    const candidateId = `${entry.slug}@${entry.harnessTreeSha256.slice(0, 8)}`;
    const record: AdjudicatedLessonRecord = {
      candidateId,
      slug: entry.slug,
      taskId: entry.taskId,
      harnessTreeSha256: entry.harnessTreeSha256,
      experienceSha256: entry.experienceSha256,
      cue: entry.cue,
      lesson: entry.lesson,
      evidence: entry.evidence,
      stage: 'quarantined',
      isSelfGenerated: true,
      isPrimaryPick: false,
      explorationSlotBps,
      containsGraderVerdict: entry.containsGraderVerdict,
      preregisteredHashMatched: false,
      realRuns: 0,
      gains: 0,
      regressions: 0,
      neutrals: 0,
      falseCaptures: 0,
      successRateBps: 0,
      decayedCreditBps: 0,
      eProcess: createInitialEProcess({ promotionThreshold: this.eProcessThreshold, alpha: 0.05 }),
      cusum: createInitialCusum({
        baselineRate: 0.9,
        degradedRate: 0.4,
        alarmThreshold: this.cusumThreshold,
      }),
      outcomeLog: [],
    };

    const tx = await this.kernel.evolveState({
      actor: this.actor,
      goal: `quarantine_harness2_candidate:${candidateId}`,
      params: { record },
      transformCode: `(s, p) => ({
        ...s,
        candidates: [...s.candidates, p.record],
        lastAuditNote: "quarantined " + p.record.candidateId
      })`,
    });

    if (tx.status !== 'committed') {
      const reason = tx.validation.issues.map((i) => i.code).join(', ') || tx.status;
      return { ok: false, reason };
    }
    return { ok: true, candidateId };
  }

  /**
   * Step 3 (PR #289): Independent held-out adjudication with pre-registered hash verification,
   * BurnableHoldoutPool zCDP Thresholdout check, and neighboring false-capture veto.
   */
  async adjudicateOnHeldOut(
    candidateId: string,
    report: HeldOutAdjudicationReport,
  ): Promise<{
    admittedToCanary: boolean;
    stage: LessonLifecycleStage;
    reason: string;
    thresholdout?: ThresholdoutVerdict;
  }> {
    const state = this.getState();
    const cand = state.candidates.find((c) => c.candidateId === candidateId);
    if (!cand) throw new Error(`Unknown candidate: ${candidateId}`);

    const hashMatched =
      report.suiteId === state.preregisteredHoldout.suiteId &&
      report.taskSetHash === state.preregisteredHoldout.taskSetHash;

    if (!hashMatched) {
      await this.rejectCandidate(candidateId, 'E_HOLDOUT_HASH_MISMATCH', 0);
      return {
        admittedToCanary: false,
        stage: 'rejected',
        reason: 'E_HOLDOUT_HASH_MISMATCH: held-out task set hash does not match pre-registered digest',
      };
    }

    // PR #289 key insight: stealing neighboring tasks is a regression, NEVER an improvement
    if (report.neighborFalseCaptures > 0) {
      await this.rejectCandidate(
        candidateId,
        `E_FALSE_CAPTURE_REGRESSION (${report.neighborFalseCaptures} neighboring false captures despite ${report.holdoutTargetHits}/${report.holdoutTargetTotal} target hits)`,
        report.neighborFalseCaptures,
      );
      return {
        admittedToCanary: false,
        stage: 'rejected',
        reason: `E_FALSE_CAPTURE_REGRESSION: ${report.neighborFalseCaptures} neighboring false captures blocked promotion`,
      };
    }

    const holdoutScore =
      report.holdoutTargetTotal > 0 ? report.holdoutTargetHits / report.holdoutTargetTotal : 0;

    const thresholdout = this.holdoutPool.evaluateThresholdout({
      epochId: report.suiteId,
      trainScore: report.trainScore,
      holdoutScore,
      threshold: 0.75,
      maxGap: 0.2,
      sigma: 0.05,
      noiseSeed: report.noiseSeed ?? 20261221,
    });

    if (!thresholdout.passed || report.candidateNetScore <= report.incumbentNetScore) {
      const reason = !thresholdout.passed
        ? `E_THRESHOLDOUT_OVERFIT_BLOCKED: ${thresholdout.reason}`
        : `E_NO_NET_GAIN_OVER_INCUMBENT (${report.candidateNetScore} <= ${report.incumbentNetScore})`;
      await this.rejectCandidate(candidateId, reason, 0, thresholdout);
      return {
        admittedToCanary: false,
        stage: 'rejected',
        reason,
        thresholdout,
      };
    }

    const tx = await this.kernel.evolveState({
      actor: this.actor,
      goal: `admit_canary_exploration:${candidateId}`,
      params: { candidateId, thresholdout },
      transformCode: `(s, p) => ({
        ...s,
        candidates: s.candidates.map((c) => c.candidateId === p.candidateId ? {
          ...c,
          stage: 'canary_exploration',
          preregisteredHashMatched: true,
          thresholdoutVerdict: p.thresholdout
        } : c),
        lastAuditNote: "admitted " + p.candidateId + " to bounded canary exploration"
      })`,
    });

    if (tx.status !== 'committed') {
      throw new Error(
        `Canary admission failed unexpectedly: ${tx.validation.issues.map((i) => i.code).join(', ')}`,
      );
    }

    return {
      admittedToCanary: true,
      stage: 'canary_exploration',
      reason: 'Passed pre-registered held-out adjudication & zero false-capture check',
      thresholdout,
    };
  }

  private async rejectCandidate(
    candidateId: string,
    reason: string,
    falseCaptures: number,
    thresholdout?: ThresholdoutVerdict,
  ): Promise<void> {
    await this.kernel.evolveState({
      actor: this.actor,
      goal: `reject_candidate:${candidateId}`,
      params: { candidateId, reason, falseCaptures, thresholdout: thresholdout ?? null },
      transformCode: `(s, p) => ({
        ...s,
        candidates: s.candidates.map((c) => c.candidateId === p.candidateId ? {
          ...c,
          stage: 'rejected',
          isPrimaryPick: false,
          falseCaptures: c.falseCaptures + p.falseCaptures,
          thresholdoutVerdict: p.thresholdout ?? c.thresholdoutVerdict,
          rejectionReason: p.reason
        } : c),
        lastAuditNote: "rejected " + p.candidateId + ": " + p.reason
      })`,
    });
  }

  /**
   * Step 4 (PR #289): Record an independent real-task activation outcome (`gain` / `regression` / `neutral`),
   * update decayed credit + e-Process / CUSUM, and either graduate (via A-Lang graduation_gate_rule)
   * or trigger automatic 1-second StateKernel.undo() rollback on drift/regression.
   */
  async recordRealActivation(
    candidateId: string,
    input: { verdict: OutcomeVerdict; taskType: string; falseCapture?: boolean },
  ): Promise<{
    stage: LessonLifecycleStage;
    graduated: boolean;
    rolledBackByUndo: boolean;
    reason: string;
  }> {
    const state = this.getState();
    const cand = state.candidates.find((c) => c.candidateId === candidateId);
    if (!cand) throw new Error(`Unknown candidate: ${candidateId}`);

    const falseCapture = Boolean(input.falseCapture);
    const isSuccess = input.verdict !== 'regression' && !falseCapture;
    const creditDeltaBps =
      falseCapture || input.verdict === 'regression'
        ? -2500
        : input.verdict === 'gain'
          ? 1200
          : 100;

    const nextRealRuns = cand.realRuns + 1;
    const nextGains = cand.gains + (input.verdict === 'gain' && !falseCapture ? 1 : 0);
    const nextRegressions = cand.regressions + (input.verdict === 'regression' ? 1 : 0);
    const nextNeutrals = cand.neutrals + (input.verdict === 'neutral' && !falseCapture ? 1 : 0);
    const nextFalseCaptures = cand.falseCaptures + (falseCapture ? 1 : 0);
    const nonFailureRuns = nextRealRuns - nextRegressions - nextFalseCaptures;
    const nextSuccessRateBps = Math.max(0, Math.round((nonFailureRuns / nextRealRuns) * 10000));
    const nextDecayedCreditBps = Math.round(cand.decayedCreditBps * 0.9) + creditDeltaBps;

    const entry: ActivationOutcomeRecord = {
      recordedAt: new Date().toISOString(),
      taskType: input.taskType,
      verdict: input.verdict,
      falseCapture,
      creditDeltaBps,
    };

    if (cand.stage === 'canary_exploration') {
      const lr = isSuccess ? 1.85 : 0.3;
      const epRes = updateEProcess(cand.eProcess, lr);
      const canTryGraduate =
        epRes.promoted &&
        nextRealRuns >= 3 &&
        nextSuccessRateBps >= 8000 &&
        nextRegressions === 0 &&
        nextFalseCaptures === 0;
      const shouldReject = epRes.rejected || nextRegressions > 0 || nextFalseCaptures > 0;
      const nextStage: LessonLifecycleStage = shouldReject
        ? 'rejected'
        : canTryGraduate
          ? 'graduated_active'
          : 'canary_exploration';

      const tx = await this.kernel.evolveState({
        actor: this.actor,
        goal: `record_canary_outcome:${candidateId}`,
        params: {
          candidateId,
          nextStage,
          nextRealRuns,
          nextGains,
          nextRegressions,
          nextNeutrals,
          nextFalseCaptures,
          nextSuccessRateBps,
          nextDecayedCreditBps,
          nextEProcess: epRes.next,
          entry,
        },
        transformCode: `(s, p) => {
          const nextCandidates = s.candidates.map((c) => c.candidateId === p.candidateId ? {
            ...c,
            stage: p.nextStage,
            isPrimaryPick: p.nextStage === 'graduated_active',
            realRuns: p.nextRealRuns,
            gains: p.nextGains,
            regressions: p.nextRegressions,
            neutrals: p.nextNeutrals,
            falseCaptures: p.nextFalseCaptures,
            successRateBps: p.nextSuccessRateBps,
            decayedCreditBps: p.nextDecayedCreditBps,
            eProcess: p.nextEProcess,
            outcomeLog: [...c.outcomeLog, p.entry]
          } : c);
          const nextPrimary = p.nextStage === 'graduated_active' && !s.activePrimaryIds.includes(p.candidateId)
            ? [...s.activePrimaryIds, p.candidateId]
            : s.activePrimaryIds;
          return {
            ...s,
            candidates: nextCandidates,
            activePrimaryIds: nextPrimary,
            lastAuditNote: "canary outcome (" + p.entry.verdict + ") -> " + p.nextStage
          };
        }`,
      });

      if (tx.status !== 'committed') {
        throw new Error(
          `Canary outcome commit rejected by gate: ${tx.validation.issues.map((i) => i.code).join(', ')}`,
        );
      }

      return {
        stage: nextStage,
        graduated: nextStage === 'graduated_active',
        rolledBackByUndo: false,
        reason:
          nextStage === 'graduated_active'
            ? `Graduated after ${nextRealRuns} runs (${(nextSuccessRateBps / 100).toFixed(1)}%, e-Process wealth=${epRes.next.wealth.toFixed(2)})`
            : nextStage === 'rejected'
              ? 'Rejected during canary exploration due to regression or false capture'
              : `Canary run ${nextRealRuns} recorded (e-Process wealth=${epRes.next.wealth.toFixed(2)}/${epRes.next.promotionThreshold})`,
      };
    }

    if (cand.stage === 'graduated_active') {
      const nextCusum = updateCusum(cand.cusum, isSuccess);
      const unhealthy =
        nextCusum.alarmed || nextRegressions > 0 || nextFalseCaptures > 0 || nextDecayedCreditBps < 0;

      if (unhealthy) {
        // 1. First verify State-Loop + A-Lang blocks keeping an unhealthy lesson active
        const blockedTx = await this.kernel.evolveState({
          actor: this.actor,
          goal: `verify_active_health_gate:${candidateId}`,
          params: {
            candidateId,
            nextRealRuns,
            nextRegressions,
            nextFalseCaptures,
            nextSuccessRateBps,
            nextDecayedCreditBps,
            nextCusum,
            entry,
          },
          transformCode: `(s, p) => ({
            ...s,
            candidates: s.candidates.map((c) => c.candidateId === p.candidateId ? {
              ...c,
              realRuns: p.nextRealRuns,
              regressions: p.nextRegressions,
              falseCaptures: p.nextFalseCaptures,
              successRateBps: p.nextSuccessRateBps,
              decayedCreditBps: p.nextDecayedCreditBps,
              cusum: p.nextCusum,
              outcomeLog: [...c.outcomeLog, p.entry]
            } : c)
          })`,
        });

        // 2. Execute 1-second transactional undo to immediately clear the active primary slot,
        //    then record clean retirement in the outcome ledger
        await this.kernel.undo(
          this.actor,
          `CUSUM/regression drift on ${candidateId} (blocked codes: ${blockedTx.validation.issues.map((i) => i.code).join(',')})`,
        );

        await this.kernel.evolveState({
          actor: this.actor,
          goal: `retire_drifted_lesson:${candidateId}`,
          params: {
            candidateId,
            nextRealRuns,
            nextRegressions,
            nextFalseCaptures,
            nextSuccessRateBps,
            nextDecayedCreditBps,
            nextCusum,
            entry,
          },
          transformCode: `(s, p) => ({
            ...s,
            activePrimaryIds: s.activePrimaryIds.filter((id) => id !== p.candidateId),
            candidates: s.candidates.map((c) => c.candidateId === p.candidateId ? {
              ...c,
              stage: 'retired',
              isPrimaryPick: false,
              realRuns: p.nextRealRuns,
              regressions: p.nextRegressions,
              falseCaptures: p.nextFalseCaptures,
              successRateBps: p.nextSuccessRateBps,
              decayedCreditBps: p.nextDecayedCreditBps,
              cusum: p.nextCusum,
              rejectionReason: 'Retired after post-graduation drift/regression + 1s undo',
              outcomeLog: [...c.outcomeLog, p.entry]
            } : c),
            lastAuditNote: "retired " + p.candidateId + " after CUSUM/regression drift + 1s undo"
          })`,
        });

        return {
          stage: 'retired',
          graduated: false,
          rolledBackByUndo: true,
          reason: `Active health gate tripped (${blockedTx.validation.issues.map((i) => i.code).join(', ')}); 1s undo executed and lesson retired`,
        };
      }

      await this.kernel.evolveState({
        actor: this.actor,
        goal: `record_active_outcome:${candidateId}`,
        params: {
          candidateId,
          nextRealRuns,
          nextGains,
          nextNeutrals,
          nextSuccessRateBps,
          nextDecayedCreditBps,
          nextCusum,
          entry,
        },
        transformCode: `(s, p) => ({
          ...s,
          candidates: s.candidates.map((c) => c.candidateId === p.candidateId ? {
            ...c,
            realRuns: p.nextRealRuns,
            gains: p.nextGains,
            neutrals: p.nextNeutrals,
            successRateBps: p.nextSuccessRateBps,
            decayedCreditBps: p.nextDecayedCreditBps,
            cusum: p.nextCusum,
            outcomeLog: [...c.outcomeLog, p.entry]
          } : c),
          lastAuditNote: "active outcome (" + p.entry.verdict + ") healthy"
        })`,
      });

      return {
        stage: 'graduated_active',
        graduated: true,
        rolledBackByUndo: false,
        reason: `Active lesson healthy (CUSUM=${nextCusum.statistic.toFixed(2)}/${nextCusum.alarmThreshold})`,
      };
    }

    return {
      stage: cand.stage,
      graduated: false,
      rolledBackByUndo: false,
      reason: `Candidate is in terminal/non-active stage: ${cand.stage}`,
    };
  }

  /**
   * Attempt direct promotion of an unverified candidate (used to prove A-Lang gate cannot be bypassed).
   */
  async attemptDirectUnverifiedPromotion(candidateId: string): Promise<{
    blocked: boolean;
    codes: string[];
  }> {
    const tx = await this.kernel.evolveState({
      actor: this.actor,
      goal: `unsafe_direct_promote:${candidateId}`,
      params: { candidateId },
      transformCode: `(s, p) => ({
        ...s,
        activePrimaryIds: [...s.activePrimaryIds, p.candidateId],
        candidates: s.candidates.map((c) => c.candidateId === p.candidateId ? {
          ...c,
          stage: 'graduated_active',
          isPrimaryPick: true
        } : c)
      })`,
    });
    return {
      blocked: tx.status !== 'committed',
      codes: tx.validation.issues.map((i) => i.code),
    };
  }

  /**
   * Verify a proposed policy change against the crystallized Z3 memory (lesson_validation_policy).
   * Blocks silent threshold relaxation (e.g., lowering success rate from 80% to 50%) at Z3 time.
   */
  async verifyPolicyEvolution(
    proposedAlangSource: string,
    humanAuthorized = false,
  ): Promise<AlangMemoryEvolutionReport> {
    if (!this.rulePack) {
      return {
        ok: false,
        error_code: 'E_ALANG_DISABLED',
        message: 'Z3 policy evolution check requires A-Lang mode (omit --no-alang)',
      };
    }
    return this.rulePack.evolveMemory(proposedAlangSource, {
      unit: 'lesson_validation_policy',
      humanAuthorized,
    });
  }

  async dispose(): Promise<void> {
    this.kernel.close();
    if (this.rulePack) {
      await this.rulePack.dispose();
    }
  }
}
