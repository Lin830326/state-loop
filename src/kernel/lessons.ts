import { createHash } from 'node:crypto';
import type { ValidationIssue } from '../core/types.ts';
import type {
  PlannerFailureFeedback,
  VeteranLesson,
  VeteranLessonContextItem,
  VeteranLessonKind,
} from './types.ts';

function normalizeUniqueStrings(values: string[]): string[] {
  const seen = new Set<string>();
  for (const raw of values) {
    const cleaned = raw.trim();
    if (cleaned) seen.add(cleaned);
  }
  return Array.from(seen).sort();
}

function compactText(text: string, maxLen: number): string {
  const singleLine = text.replace(/\s+/g, ' ').trim();
  if (singleLine.length <= maxLen) return singleLine;
  return `${singleLine.slice(0, Math.max(0, maxLen - 1))}…`;
}

/**
 * Compute a domain-agnostic lesson fingerprint (24-hex SHA-256) so repeated
 * identical rule failures within the same tenant increment `hits` in place instead of bloating context.
 */
export function computeLessonFingerprint(input: {
  domain: string;
  tenantId: string;
  kind: VeteranLessonKind;
  triggerCodes: string[];
  paramKeys: string[];
  manualGuidance?: string;
}): string {
  const codes = normalizeUniqueStrings(input.triggerCodes);
  const pKeys = normalizeUniqueStrings(input.paramKeys);
  const hash = createHash('sha256');
  hash
    .update(input.domain)
    .update('\0')
    .update(input.tenantId)
    .update('\0')
    .update(input.kind)
    .update('\0')
    .update(codes.join(','))
    .update('\0')
    .update(pKeys.join(','));
  if (input.kind === 'manual_note') {
    hash.update('\0').update((input.manualGuidance ?? '').replace(/\s+/g, ' ').trim());
  }
  return hash.digest('hex').slice(0, 24);
}

export type VeteranLessonDraft = Omit<
  VeteranLesson,
  'lessonId' | 'hits' | 'createdAt' | 'updatedAt'
>;

/**
 * 0-Token deterministic self-heal lesson distiller:
 * condenses "attempts 1..k-1 hit validation errors -> attempt k succeeded" into a single actionable note (<= 240 chars).
 */
export function distillSelfHealLesson(input: {
  domain: string;
  tenantId: string;
  goal: string;
  paramKeys: string[];
  previousErrors: PlannerFailureFeedback[];
  resolvedDiffPaths: string[];
  rulePackDigest: string;
}): VeteranLessonDraft {
  const codes: string[] = [];
  const snippets: string[] = [];
  for (const err of input.previousErrors) {
    for (const iss of err.issues) {
      if (iss.code) codes.push(iss.code);
      if (snippets.length < 2) {
        const msg = iss.hint ? `${iss.message} (${iss.hint})` : iss.message;
        const cleaned = compactText(msg, 64);
        if (cleaned && !snippets.includes(cleaned)) {
          snippets.push(cleaned);
        }
      }
    }
    if (err.issues.length === 0 && err.error && snippets.length < 2) {
      snippets.push(compactText(err.error, 64));
    }
  }

  const triggerCodes = normalizeUniqueStrings(codes.length > 0 ? codes : ['VALIDATION_FAILED']);
  const paramKeys = normalizeUniqueStrings(input.paramKeys);
  const resolvedDiffPaths = normalizeUniqueStrings(input.resolvedDiffPaths);
  const goalPattern = compactText(input.goal, 48);
  const paramList = paramKeys.length > 0 ? paramKeys.join(',') : 'none';
  const pathList = resolvedDiffPaths.length > 0 ? resolvedDiffPaths.join(',') : 'state';
  const issueSummary = snippets.length > 0 ? snippets.join('; ') : 'rule constraint violated';

  const guidance = compactText(
    `WHEN goal~"${goalPattern}" (params: ${paramList}): AVOID [${triggerCodes.join(', ')}] (${issueSummary}) -> RESOLVED BY updating [${pathList}]`,
    240,
  );

  const fingerprint = computeLessonFingerprint({
    domain: input.domain,
    tenantId: input.tenantId,
    kind: 'self_heal',
    triggerCodes,
    paramKeys,
  });

  return {
    domain: input.domain,
    tenantId: input.tenantId,
    fingerprint,
    kind: 'self_heal',
    triggerCodes,
    goalPattern,
    paramKeys,
    guidance,
    resolvedDiffPaths,
    status: 'active',
    rulePackDigest: input.rulePackDigest,
  };
}

/**
 * 0-Token deterministic crystallization-fallback lesson distiller:
 * records boundary risks when a crystallized 0-Token action falls back to the planner and succeeds.
 */
export function distillActionFallbackLesson(input: {
  domain: string;
  tenantId: string;
  actionName: string;
  goal: string;
  paramKeys: string[];
  fallbackReason: string;
  failedActionIssues?: ValidationIssue[];
  resolvedDiffPaths: string[];
  rulePackDigest: string;
}): VeteranLessonDraft {
  const rawCodes = (input.failedActionIssues ?? [])
    .map((i) => i.code)
    .filter((c): c is string => Boolean(c));
  const triggerCodes = normalizeUniqueStrings(
    rawCodes.length > 0 ? rawCodes : ['ACTION_BOUNDARY_FALLBACK'],
  );
  const paramKeys = normalizeUniqueStrings(input.paramKeys);
  const resolvedDiffPaths = normalizeUniqueStrings(input.resolvedDiffPaths);
  const goalPattern = compactText(input.goal, 48);
  const paramList = paramKeys.length > 0 ? paramKeys.join(',') : 'none';
  const pathList = resolvedDiffPaths.length > 0 ? resolvedDiffPaths.join(',') : 'state';
  const compactReason = compactText(input.fallbackReason || 'action validation failed', 80);

  const guidance = compactText(
    `WHEN action "${input.actionName}" hits boundary on (params: ${paramList}): AVOID [${triggerCodes.join(', ')}] (${compactReason}) -> FALLBACK to emergent transform updating [${pathList}]`,
    240,
  );

  const fingerprint = computeLessonFingerprint({
    domain: input.domain,
    tenantId: input.tenantId,
    kind: 'action_fallback',
    triggerCodes,
    paramKeys,
  });

  return {
    domain: input.domain,
    tenantId: input.tenantId,
    fingerprint,
    kind: 'action_fallback',
    triggerCodes,
    goalPattern,
    paramKeys,
    guidance,
    resolvedDiffPaths,
    status: 'active',
    rulePackDigest: input.rulePackDigest,
  };
}

/** Extract mixed Latin words and CJK 2-gram tokens for low-cost relevance ranking. */
function extractMatchTokens(text: string): Set<string> {
  const tokens = new Set<string>();
  const lower = text.toLowerCase();
  const latinWords = lower.match(/[a-z0-9_]{2,}/g) ?? [];
  for (const w of latinWords) tokens.add(w);

  const cjkRuns = lower.match(/[\u4e00-\u9fff]{2,}/g) ?? [];
  for (const run of cjkRuns) {
    for (let i = 0; i < run.length - 1; i += 1) {
      tokens.add(run.slice(i, i + 2));
    }
  }
  return tokens;
}

/**
 * Veteran lesson registry (LessonRegistry):
 *   - Deduplicates in place by (domain, tenantId, fingerprint) and accumulates hits to prevent memory bloat
 *   - Ranks lessons by goal/param relevance and manual-note priority, injecting only compact Top-K entries
 */
export class LessonRegistry {
  private readonly byId = new Map<string, VeteranLesson>();
  private readonly fpIndex = new Map<string, string>();

  private fpKey(domain: string, tenantId: string, fingerprint: string): string {
    return `${domain}::${tenantId}::${fingerprint}`;
  }

  hydrate(lessons: VeteranLesson[]): void {
    this.byId.clear();
    this.fpIndex.clear();
    for (const lesson of lessons) {
      const cloned = structuredClone(lesson);
      this.byId.set(cloned.lessonId, cloned);
      this.fpIndex.set(this.fpKey(cloned.domain, cloned.tenantId, cloned.fingerprint), cloned.lessonId);
    }
  }

  upsert(draft: VeteranLessonDraft): VeteranLesson {
    const now = new Date().toISOString();
    const fk = this.fpKey(draft.domain, draft.tenantId, draft.fingerprint);
    const existingId = this.fpIndex.get(fk);
    if (existingId) {
      const existing = this.byId.get(existingId);
      if (existing) {
        const updated: VeteranLesson = {
          ...existing,
          goalPattern: draft.goalPattern || existing.goalPattern,
          paramKeys: draft.paramKeys,
          triggerCodes: draft.triggerCodes,
          guidance: draft.guidance,
          resolvedDiffPaths: draft.resolvedDiffPaths,
          rulePackDigest: draft.rulePackDigest,
          status: 'active',
          hits: existing.hits + 1,
          updatedAt: now,
        };
        this.byId.set(updated.lessonId, updated);
        return structuredClone(updated);
      }
    }

    const created: VeteranLesson = {
      ...draft,
      lessonId: `lesson-${draft.fingerprint.slice(0, 12)}`,
      hits: 1,
      createdAt: now,
      updatedAt: now,
    };
    this.byId.set(created.lessonId, created);
    this.fpIndex.set(fk, created.lessonId);
    return structuredClone(created);
  }

  archive(domain: string, tenantId: string, lessonId: string): VeteranLesson | undefined {
    const existing = this.byId.get(lessonId);
    if (!existing || existing.domain !== domain || existing.tenantId !== tenantId) {
      return undefined;
    }
    const archived: VeteranLesson = {
      ...existing,
      status: 'archived',
      updatedAt: new Date().toISOString(),
    };
    this.byId.set(lessonId, archived);
    return structuredClone(archived);
  }

  archiveByStaleRuleDigest(
    domain: string,
    tenantId: string,
    currentRulePackDigest: string,
  ): VeteranLesson[] {
    const archivedList: VeteranLesson[] = [];
    const now = new Date().toISOString();
    for (const lesson of this.byId.values()) {
      if (
        lesson.domain === domain &&
        lesson.tenantId === tenantId &&
        lesson.status === 'active' &&
        lesson.kind !== 'manual_note' &&
        lesson.rulePackDigest !== '' &&
        lesson.rulePackDigest !== currentRulePackDigest
      ) {
        const updated: VeteranLesson = { ...lesson, status: 'archived', updatedAt: now };
        this.byId.set(updated.lessonId, updated);
        archivedList.push(structuredClone(updated));
      }
    }
    return archivedList;
  }

  /** Bulk-archive lessons by fingerprint set (used when retiring stale apprenticeship skill packs; defaults to apprenticeship only). */
  archiveByFingerprints(
    domain: string,
    tenantId: string,
    fingerprints: string[],
    allowedKinds: VeteranLessonKind[] = ['apprenticeship'],
  ): VeteranLesson[] {
    if (fingerprints.length === 0) return [];
    const fpSet = new Set(fingerprints);
    const kindSet = new Set(allowedKinds);
    const archivedList: VeteranLesson[] = [];
    const now = new Date().toISOString();
    for (const lesson of this.byId.values()) {
      if (
        lesson.domain === domain &&
        lesson.tenantId === tenantId &&
        lesson.status === 'active' &&
        kindSet.has(lesson.kind) &&
        fpSet.has(lesson.fingerprint)
      ) {
        const updated: VeteranLesson = { ...lesson, status: 'archived', updatedAt: now };
        this.byId.set(updated.lessonId, updated);
        archivedList.push(structuredClone(updated));
      }
    }
    return archivedList;
  }

  list(domain: string, tenantId: string, includeArchived = false): VeteranLesson[] {
    return Array.from(this.byId.values())
      .filter(
        (l) =>
          l.domain === domain &&
          l.tenantId === tenantId &&
          (includeArchived || l.status === 'active'),
      )
      .sort(
        (a, b) => b.updatedAt.localeCompare(a.updatedAt) || a.lessonId.localeCompare(b.lessonId),
      )
      .map((l) => structuredClone(l));
  }

  rankForTask(
    domain: string,
    tenantId: string,
    options?: { goal?: string; params?: Record<string, unknown>; limit?: number },
  ): VeteranLessonContextItem[] {
    const limit = options?.limit ?? 5;
    if (limit <= 0) return [];

    const active = this.list(domain, tenantId, false);
    if (active.length === 0) return [];

    const incomingParamKeys = new Set(Object.keys(options?.params ?? {}));
    const goalTokens = options?.goal ? extractMatchTokens(options.goal) : new Set<string>();

    const scored = active.map((lesson) => {
      let score = lesson.kind === 'manual_note' ? 5 : 0;
      for (const pk of lesson.paramKeys) {
        if (incomingParamKeys.has(pk)) score += 3;
      }
      if (goalTokens.size > 0) {
        const lessonTokens = extractMatchTokens(`${lesson.goalPattern} ${lesson.guidance}`);
        let overlapBonus = 0;
        for (const tok of goalTokens) {
          if (lessonTokens.has(tok)) {
            overlapBonus += 2;
            if (overlapBonus >= 8) break;
          }
        }
        score += overlapBonus;
      }
      score += Math.min(lesson.hits, 5) * 0.5;
      return { lesson, score };
    });

    scored.sort(
      (a, b) =>
        b.score - a.score ||
        b.lesson.updatedAt.localeCompare(a.lesson.updatedAt) ||
        a.lesson.lessonId.localeCompare(b.lesson.lessonId),
    );

    return scored.slice(0, limit).map(({ lesson }) => ({
      lessonId: lesson.lessonId,
      kind: lesson.kind,
      triggerCodes: [...lesson.triggerCodes],
      guidance: lesson.guidance,
      hits: lesson.hits,
    }));
  }

  formatCompact(domain: string, tenantId: string, limit = 10): string {
    const active = this.list(domain, tenantId, false);
    const lines = [
      `# VETERAN_LESSONS domain=${domain} tenant=${tenantId} active=${active.length}`,
    ];
    for (const l of active.slice(0, Math.max(0, limit))) {
      lines.push(`  - [${l.kind} hits=${l.hits} codes=${l.triggerCodes.join(',')}] ${l.guidance}`);
    }
    return lines.join('\n');
  }
}
