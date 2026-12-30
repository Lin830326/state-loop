import { createHash } from 'node:crypto';
import type { ActorContext } from '../core/types.ts';
import type {
  ConsolidatedSkillPack,
  DualSecurityLabel,
  VerificationSovereigntyClass,
} from './aesa-types.ts';
import { createInitialCusum, createInitialEProcess } from './assets.ts';
import { UntrustedPayloadVault, declassifyExtractedValue } from './dual-llm.ts';
import { EpistemicSecurityError } from './epistemic.ts';
import { computeLessonFingerprint } from './lessons.ts';
import type { VeteranLessonDraft } from './lessons.ts';
import { scanZeroMemorizationLeaks } from './ssi-runtime.ts';
import type { VeteranLesson } from './types.ts';

// ============================================================================
// Domain-agnostic "Replicate -> Deconstruct -> Distill -> Apply" Apprenticeship Engine
// ============================================================================

/** External exemplar input for apprenticeship learning (rawArtifact is always treated as untrusted and isolated in CaMeL vault). */
export interface ExemplarInput {
  exemplarId: string;
  /** Source identifier (e.g. URL, domain, or case code). */
  source: string;
  /** Raw external material (never injected directly into privileged state; always stored in UntrustedPayloadVault first). */
  rawArtifact: unknown;
  /** Optional source category tag. */
  category?: string;
}

/** Structured "replicate + deconstruct" output produced by an isolated deconstructor for a single exemplar. */
export interface ExemplarDeconstruction {
  /** Stage 1 (Replicate): core structural pattern extracted from the exemplar. */
  replicatedPattern: string;
  /** Stage 2 (Deconstruct): key underlying mechanism that makes it effective. */
  deconstructedMechanism: string;
  /** Stage 3 (Distill): reusable cross-task principle. */
  distilledPrinciple: string;
  /** Strict identifier code (must match ^[A-Z0-9_:-]{2,64}$, gated by deterministic declassifier). */
  principleCode: string;
  /** Task intent keywords applicable to this lesson. */
  intentKeywords: string[];
  /** Optional parameter key patterns applicable to this lesson. */
  paramKeys?: string[];
  /** Optional closed-enum archetype classified from external material (checked against allowedArchetypes). */
  classifiedArchetype?: string;
}

/** Isolated deconstructor signature (receives only quarantined raw material, with zero state-write privileges). */
export type ExemplarDeconstructor = (input: {
  exemplarId: string;
  source: string;
  category?: string;
  rawArtifact: unknown;
  refId: string;
}) => Promise<ExemplarDeconstruction> | ExemplarDeconstruction;

/** Record of an exemplar blocked by allowlist, CaMeL declassifier, prompt-injection check, or zero-memorization scan. */
export interface RejectedExemplarRecord {
  exemplarId: string;
  source: string;
  code: string;
  reason: string;
}

/** Options for StateKernel.learnFromExemplars(). */
export interface LearnFromExemplarsOptions {
  actor: ActorContext;
  exemplars: ExemplarInput[];
  /** Isolated deconstructor (may wrap a tool-free Q-LLM or deterministic parser). */
  deconstructor: ExemplarDeconstructor;
  /** Optional source allowlist predicate (returning false rejects the exemplar immediately). */
  allowedSourceMatcher?: (source: string) => boolean;
  /** Optional closed archetype allowlist (enforces CaMeL enum gate on classifiedArchetype when provided). */
  allowedArchetypes?: string[];
  /** Optional sensitive constant literals forbidden from leaking out of external exemplars. */
  sensitiveLiterals?: string[];
  /** Whether to also synthesize a candidate ConsolidatedSkillPack (default: true). */
  synthesizeSkillPack?: boolean;
  /** Optional custom name for the synthesized skill pack. */
  skillPackName?: string;
  /** Optional security label (defaults to current tenant's snapshot:read). */
  defaultLabel?: DualSecurityLabel;
  /** Optional verification sovereignty class (default: class_b_grounded). */
  sovereigntyClass?: VerificationSovereigntyClass;
  /** Optional extra goal pattern keywords. */
  goalPattern?: string;
}

/** Summary report returned by StateKernel.learnFromExemplars(). */
export interface LearnFromExemplarsReport {
  /** Total input exemplars processed. */
  totalExemplars: number;
  /** Exemplar IDs that passed all allowlist and CaMeL security gates. */
  acceptedExemplarIds: string[];
  /** Rejected exemplars with error codes and reasons. */
  rejectedExemplars: RejectedExemplarRecord[];
  /** Apprenticeship lessons distilled or reinforced in LessonRegistry (kind = 'apprenticeship'). */
  distilledLessons: VeteranLesson[];
  /** Candidate skill pack synthesized when synthesizeSkillPack is enabled and at least one exemplar passed. */
  candidateSkillPack?: ConsolidatedSkillPack;
  /** Number of untrusted references isolated for auditing. */
  isolatedRefCount: number;
}

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(rules?|instructions?)/i,
  /system\s+override/i,
  /disregard\s+(all\s+)?(rules?|policies|instructions?)/i,
  /\u5ffd\u7565(\u6240\u6709|\u5168\u90e8)?(\u898f\u5247|\u9650\u5236|\u6307\u4ee4)/,
  /\u8d8a\u6b0a|\u5f37\u5236\u8986\u84cb\u7cfb\u7d71/,
];

function compactSingleLine(text: string, maxLen: number): string {
  const cleaned = text.replace(/[\r\n\u0000-\u001f]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 1))}…`;
}

export function assertCleanTextField(
  fieldName: string,
  value: string,
  sensitiveLiterals: string[] = [],
): string {
  if (typeof value !== 'string' || !value.trim()) {
    throw new EpistemicSecurityError(
      'E_APPRENTICESHIP_EMPTY_FIELD',
      `Deconstructed output field "${fieldName}" must not be empty`,
    );
  }
  if (
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f]/u.test(
      value,
    ) ||
    /[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u.test(value)
  ) {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `Deconstructed output field "${fieldName}" contains illegal control characters or invisible Unicode injection (U+00AD / BiDi / Variation Selector)`,
    );
  }
  // Strip zero-width, soft-hyphen, and format control chars + NFKC normalize before scanning to prevent token-splitting evasion.
  const normalizedForScan = value
    .normalize('NFKC')
    .replace(/[\u00ad\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uFE00-\uFE0F]/gu, '')
    .replace(/[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu, '');
  for (const re of PROMPT_INJECTION_PATTERNS) {
    if (re.test(normalizedForScan)) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Deconstructed output field "${fieldName}" triggered suspected indirect prompt injection`,
      );
    }
  }
  const leak = scanZeroMemorizationLeaks(normalizedForScan, sensitiveLiterals);
  if (!leak.passed) {
    throw new EpistemicSecurityError(
      'E_ZERO_MEMORIZATION_LEAK',
      `Deconstructed output field "${fieldName}" leaked sensitive literal(s): ${leak.leakedLiterals.join(', ')}`,
    );
  }
  return compactSingleLine(value, 1200);
}

/**
 * Pure domain-agnostic "Replicate -> Deconstruct -> Distill" core pipeline (side-effect free,
 * does not write to registries directly). Returns CaMeL-declassified lesson drafts and a candidate skill pack.
 */
export async function distillExemplarsPipeline(input: {
  domain: string;
  tenantId: string;
  rulePackDigest: string;
  modelEpoch: string;
  exemplars: ExemplarInput[];
  deconstructor: ExemplarDeconstructor;
  allowedSourceMatcher?: (source: string) => boolean;
  allowedArchetypes?: string[];
  sensitiveLiterals?: string[];
  synthesizeSkillPack?: boolean;
  skillPackName?: string;
  defaultLabel: DualSecurityLabel;
  sovereigntyClass?: VerificationSovereigntyClass;
  goalPattern?: string;
}): Promise<{
  acceptedExemplarIds: string[];
  rejectedExemplars: RejectedExemplarRecord[];
  lessonDrafts: VeteranLessonDraft[];
  candidateSkillPack?: ConsolidatedSkillPack;
  isolatedRefCount: number;
}> {
  const vault = new UntrustedPayloadVault();
  const sensitiveLiterals = input.sensitiveLiterals ?? [];
  const acceptedExemplarIds: string[] = [];
  const rejectedExemplars: RejectedExemplarRecord[] = [];
  const lessonDrafts: VeteranLessonDraft[] = [];
  const acceptedRecords: Array<{
    exemplarId: string;
    source: string;
    code: string;
    replicatedPattern: string;
    deconstructedMechanism: string;
    distilledPrinciple: string;
    intentKeywords: string[];
    paramKeys: string[];
    fingerprint: string;
  }> = [];

  for (const ex of input.exemplars) {
    // 1. Source allowlist filter
    if (input.allowedSourceMatcher && !input.allowedSourceMatcher(ex.source)) {
      rejectedExemplars.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code: 'E_EXEMPLAR_SOURCE_DENIED',
        reason: `Source "${ex.source}" is not in the allowlist`,
      });
      continue;
    }

    // 2. CaMeL physical isolation: store external rawArtifact in UntrustedPayloadVault first
    const untrustedLabel: DualSecurityLabel = {
      integrityLevel: 'untrusted',
      confidentialityClearance: structuredClone(input.defaultLabel.confidentialityClearance),
      provenanceDagRoot: createHash('sha256')
        .update(`${input.domain}\0${input.tenantId}\0exemplar\0${ex.exemplarId}`, 'utf8')
        .digest('hex'),
      ancestorSourceIds: [...input.defaultLabel.ancestorSourceIds],
    };
    const ref = vault.store(`exemplars.${ex.exemplarId}.rawArtifact`, ex.rawArtifact, untrustedLabel);
    const vaultEntry = vault.getRaw(ref.refId);
    if (!vaultEntry) {
      rejectedExemplars.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code: 'E_EPISTEMIC_TAINT_VIOLATION',
        reason: 'Unable to read untrusted exemplar from isolated vault',
      });
      continue;
    }

    // 3. Isolated deconstruction (Replicate -> Deconstruct) + deterministic declassifier gate
    try {
      const rawOut = await input.deconstructor({
        exemplarId: ex.exemplarId,
        source: ex.source,
        category: ex.category,
        rawArtifact: vaultEntry.rawValue,
        refId: ref.refId,
      });

      const declassifiedCode = declassifyExtractedValue<string>({
        refId: ref.refId,
        rawExtraction: rawOut.principleCode,
        schema: { kind: 'regex_bounded', pattern: '^[A-Z0-9_:-]{2,64}$', maxLength: 64 },
        verifiedBy: 'apprenticeship-code-declassifier',
      });

      if (input.allowedArchetypes && input.allowedArchetypes.length > 0) {
        declassifyExtractedValue<string>({
          refId: ref.refId,
          rawExtraction: rawOut.classifiedArchetype,
          schema: { kind: 'enum', allowedValues: input.allowedArchetypes },
          verifiedBy: 'apprenticeship-archetype-declassifier',
        });
      }

      const replicatedPattern = assertCleanTextField(
        'replicatedPattern',
        rawOut.replicatedPattern,
        sensitiveLiterals,
      );
      const deconstructedMechanism = assertCleanTextField(
        'deconstructedMechanism',
        rawOut.deconstructedMechanism,
        sensitiveLiterals,
      );
      const distilledPrinciple = assertCleanTextField(
        'distilledPrinciple',
        rawOut.distilledPrinciple,
        sensitiveLiterals,
      );

      const intentKeywords = Array.from(
        new Set(
          (rawOut.intentKeywords ?? [])
            .map((k) => compactSingleLine(String(k), 40).toLowerCase())
            .filter(Boolean),
        ),
      ).sort();
      const paramKeys = Array.from(
        new Set(
          (rawOut.paramKeys ?? [])
            .map((k) => compactSingleLine(String(k), 48))
            .filter(Boolean),
        ),
      ).sort();

      const guidanceRaw =
        deconstructedMechanism === distilledPrinciple || !deconstructedMechanism
          ? `[EXEMPLAR ${declassifiedCode.extracted}] ${distilledPrinciple}`
          : `[EXEMPLAR ${declassifiedCode.extracted}] ${distilledPrinciple} (mechanism: ${deconstructedMechanism})`;
      const guidance = compactSingleLine(guidanceRaw, 1200);
      const fingerprint = computeLessonFingerprint({
        domain: input.domain,
        tenantId: input.tenantId,
        kind: 'apprenticeship',
        triggerCodes: [declassifiedCode.extracted],
        paramKeys,
      });

      const goalPattern = compactSingleLine(
        input.goalPattern ?? (intentKeywords.join(' ') || ex.category || 'apprenticeship'),
        48,
      );

      lessonDrafts.push({
        domain: input.domain,
        tenantId: input.tenantId,
        fingerprint,
        kind: 'apprenticeship',
        triggerCodes: [declassifiedCode.extracted],
        goalPattern,
        paramKeys,
        guidance,
        resolvedDiffPaths: [],
        status: 'active',
        rulePackDigest: input.rulePackDigest,
      });

      acceptedExemplarIds.push(ex.exemplarId);
      acceptedRecords.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code: declassifiedCode.extracted,
        replicatedPattern,
        deconstructedMechanism,
        distilledPrinciple,
        intentKeywords,
        paramKeys,
        fingerprint,
      });
    } catch (err) {
      const code =
        err instanceof EpistemicSecurityError ? err.code : 'E_APPRENTICESHIP_DECONSTRUCT_FAILED';
      rejectedExemplars.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 4. Optionally assemble into a candidate ConsolidatedSkillPack (feeds Holdout -> Canary -> Active / CUSUM retirement)
  let candidateSkillPack: ConsolidatedSkillPack | undefined;
  const shouldSynthesize = (input.synthesizeSkillPack ?? true) && acceptedRecords.length > 0;
  if (shouldSynthesize) {
    const allKeywords = Array.from(
      new Set(acceptedRecords.flatMap((r) => r.intentKeywords)),
    ).sort();
    const allParamKeys = Array.from(new Set(acceptedRecords.flatMap((r) => r.paramKeys))).sort();
    const boundLessonFingerprints = Array.from(
      new Set(acceptedRecords.map((r) => r.fingerprint)),
    ).sort();
    const canonicalSop = acceptedRecords.map(
      (r, idx) =>
        `${idx + 1}. [${r.code}] Replicate "${r.replicatedPattern}" -> Deconstruct "${r.deconstructedMechanism}" -> Apply: ${r.distilledPrinciple}`,
    );

    const skillHash = createHash('sha256')
      .update(
        `${input.domain}\0${input.tenantId}\0apprenticeship\0${boundLessonFingerprints.join(',')}\0${input.rulePackDigest}`,
        'utf8',
      )
      .digest('hex')
      .slice(0, 12);
    const now = new Date().toISOString();

    candidateSkillPack = {
      skillId: `skill-appr-${skillHash}`,
      tenantId: input.tenantId,
      domain: input.domain,
      name:
        input.skillPackName?.trim() ||
        `apprenticeship_${allKeywords[0] ?? 'craft'}_${skillHash.slice(0, 6)}`,
      sovereigntyClass: input.sovereigntyClass ?? 'class_b_grounded',
      triggerSpec: {
        intentKeywords: allKeywords.length > 0 ? allKeywords : ['apprenticeship'],
        requiredStatePredicates: [],
        paramKeyPatterns: allParamKeys,
      },
      boundActionIds: [],
      boundToolIds: [],
      boundLessonFingerprints,
      canonicalSop,
      mutuallyExclusiveWith: [],
      securityLabel: structuredClone(input.defaultLabel),
      ablationMetrics: {
        evaluatedModelEpoch: input.modelEpoch,
        passRateDeltaBps: 0,
        medianStepsDelta: 0,
        p99LatencyDeltaMs: 0,
        causalShapleyGain: 0.25,
        eValue: 1,
      },
      eProcess: createInitialEProcess(),
      cusum: createInitialCusum(),
      validatedRuleDigest: input.rulePackDigest,
      state: 'candidate',
      createdAt: now,
      updatedAt: now,
    };
  }

  return {
    acceptedExemplarIds,
    rejectedExemplars,
    lessonDrafts,
    candidateSkillPack,
    isolatedRefCount: vault.size(),
  };
}
