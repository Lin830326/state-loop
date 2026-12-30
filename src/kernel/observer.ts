import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type { ActorContext } from '../core/types.ts';
import {
  DEFAULT_MAX_JSON_DEPTH,
  assertMaxJsonDepth,
  executeIsolatedTransform,
} from './runtime.ts';
import { computeCodeDigest } from './store.ts';
import type {
  CrystallizationCandidate,
  CrystallizationMode,
  CrystallizedAction,
  ExecutionObservation,
  RuntimeLimits,
  StateValidator,
} from './types.ts';

/** Normalize transform source code (strip comments and extra whitespace) and compute SHA-256 hash. */
export function normalizeTransformCode(sourceCode: string): {
  normalized: string;
  normalizedHash: string;
} {
  const withoutComments = sourceCode
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n\r]*/g, '');
  const normalized = withoutComments.replace(/\s+/g, ' ').trim();
  const normalizedHash = createHash('sha256').update(normalized, 'utf8').digest('hex');
  return { normalized, normalizedHash };
}

/**
 * Recursively diff before/after states and return normalized changed field paths (array indices generalized to `[*]`).
 * Enables recognizing the same mutation pattern applied across different items.
 */
export function computeStateDiffPaths(before: unknown, after: unknown): string[] {
  assertMaxJsonDepth(before, DEFAULT_MAX_JSON_DEPTH, 'beforeState');
  assertMaxJsonDepth(after, DEFAULT_MAX_JSON_DEPTH, 'afterState');
  const paths = new Set<string>();

  const walk = (a: unknown, b: unknown, prefix: string): void => {
    if (Object.is(a, b)) return;
    if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
      paths.add(prefix || '$');
      return;
    }

    const aIsArray = Array.isArray(a);
    const bIsArray = Array.isArray(b);
    if (aIsArray !== bIsArray) {
      paths.add(prefix || '$');
      return;
    }

    if (aIsArray && bIsArray) {
      if (a.length !== b.length) {
        paths.add(`${prefix || '$'}.$length`);
      }
      const maxLen = Math.max(a.length, b.length);
      for (let i = 0; i < maxLen; i += 1) {
        walk(a[i], b[i], `${prefix}[*]`);
      }
      return;
    }

    const objA = a as Record<string, unknown>;
    const objB = b as Record<string, unknown>;
    const keys = new Set([...Object.keys(objA), ...Object.keys(objB)]);
    for (const key of keys) {
      const nextPrefix = prefix ? `${prefix}.${key}` : key;
      walk(objA[key], objB[key], nextPrefix);
    }
  };

  walk(before, after, '');
  return Array.from(paths).sort();
}

export interface PatternObserverOptions {
  /** Number of identical successful commits before triggering a crystallization candidate (default: 3). */
  threshold?: number;
  /** suggest: emit pending candidate for human review; auto: crystallize automatically after regression passes. */
  mode?: CrystallizationMode;
  maxHistoryPerPattern?: number;
  /** Global cap on observations kept in memory (default: 2000) to avoid unbounded growth. */
  maxTotalObservations?: number;
}

/**
 * Behavioral Pattern Observer (PatternObserver).
 * Continuously observes transform logic and state-diff signatures across transactions;
 * when a frequent stable pattern emerges, triggers regression verification and crystallizes a 0-Token Action.
 */
export class PatternObserver {
  readonly threshold: number;
  readonly mode: CrystallizationMode;
  private readonly maxHistoryPerPattern: number;
  private readonly maxTotalObservations: number;
  private readonly observations = new Map<string, ExecutionObservation>();
  private readonly patternGroups = new Map<string, string[]>();
  private readonly candidates = new Map<string, CrystallizationCandidate>();
  private readonly crystallizedKeys = new Set<string>();
  private obsSeq = 0;
  private candSeq = 0;

  constructor(options?: PatternObserverOptions) {
    this.threshold = Math.max(1, options?.threshold ?? 3);
    this.mode = options?.mode ?? 'suggest';
    this.maxHistoryPerPattern = options?.maxHistoryPerPattern ?? 20;
    this.maxTotalObservations = Math.max(this.maxHistoryPerPattern, options?.maxTotalObservations ?? 2000);
  }

  private buildPatternKey(
    domain: string,
    tenantId: string,
    diffSignature: string,
    paramKeys: string[],
    normalizedHash: string,
  ): string {
    return `${domain}::${tenantId}::${diffSignature}::${paramKeys.join(',')}::${normalizedHash}`;
  }

  recordCommitted<TState>(input: {
    domain: string;
    tenantId: string;
    actorUserId: string;
    goal: string;
    sourceCode: string;
    beforeState: TState;
    params: Record<string, unknown>;
    afterState: TState;
  }): { observation: ExecutionObservation<TState>; candidate?: CrystallizationCandidate } {
    this.obsSeq += 1;
    const observationId = `obs-${Date.now()}-${this.obsSeq}`;
    const { normalizedHash } = normalizeTransformCode(input.sourceCode);
    const diffPaths = computeStateDiffPaths(input.beforeState, input.afterState);
    const diffSignature =
      diffPaths.length > 0 ? diffPaths.join('|') : `noop:${normalizedHash.slice(0, 12)}`;
    const paramKeys = Object.keys(input.params ?? {}).sort();

    const observation: ExecutionObservation<TState> = {
      observationId,
      domain: input.domain,
      tenantId: input.tenantId,
      actorUserId: input.actorUserId,
      goal: input.goal,
      sourceCode: input.sourceCode,
      normalizedHash,
      diffSignature,
      paramKeys,
      beforeState: structuredClone(input.beforeState),
      params: structuredClone(input.params ?? {}),
      afterState: structuredClone(input.afterState),
      committedAt: new Date().toISOString(),
    };
    this.observations.set(observationId, observation);

    const patternKey = this.buildPatternKey(
      input.domain,
      input.tenantId,
      diffSignature,
      paramKeys,
      normalizedHash,
    );
    const list = this.patternGroups.get(patternKey) ?? [];
    list.push(observationId);
    while (list.length > this.maxHistoryPerPattern) {
      const evictedId = list.shift();
      if (evictedId) {
        this.observations.delete(evictedId);
      }
    }
    this.patternGroups.set(patternKey, list);
    while (this.observations.size > this.maxTotalObservations) {
      const oldestKey = this.observations.keys().next().value;
      if (!oldestKey) break;
      this.observations.delete(oldestKey);
    }

    // If not yet crystallized and repetition threshold reached, create or update a pending candidate.
    if (!this.crystallizedKeys.has(patternKey) && list.length >= this.threshold) {
      const existing = Array.from(this.candidates.values()).find(
        (c) =>
          c.domain === input.domain &&
          c.tenantId === input.tenantId &&
          c.diffSignature === diffSignature &&
          c.paramKeys.join(',') === paramKeys.join(',') &&
          c.normalizedHash === normalizedHash &&
          c.status === 'pending',
      );
      if (existing) {
        existing.occurrences = list.length;
        existing.observationIds = [...list];
        existing.representativeCode = input.sourceCode;
        existing.normalizedHash = normalizedHash;
        return { observation, candidate: existing };
      }

      this.candSeq += 1;
      const candidateId = `cand-${Date.now()}-${this.candSeq}`;
      const rawHint = (diffPaths[0] ?? 'action')
        .replace(/\[\*\]/g, '')
        .replace(/[^a-zA-Z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '')
        .toLowerCase();
      const suggestedName = `${rawHint || 'evolved_action'}_${this.candSeq}`;

      const candidate: CrystallizationCandidate = {
        candidateId,
        domain: input.domain,
        tenantId: input.tenantId,
        suggestedName,
        diffSignature,
        normalizedHash,
        representativeCode: input.sourceCode,
        paramKeys,
        occurrences: list.length,
        observationIds: [...list],
        status: 'pending',
        detectedAt: new Date().toISOString(),
      };
      this.candidates.set(candidateId, candidate);
      return { observation, candidate };
    }

    return { observation };
  }

  getObservation(observationId: string): ExecutionObservation | undefined {
    return this.observations.get(observationId);
  }

  listObservations(domain: string, tenantId: string): ExecutionObservation[] {
    return Array.from(this.observations.values()).filter(
      (o) => o.domain === domain && o.tenantId === tenantId,
    );
  }

  getCandidate(candidateId: string, tenantId: string): CrystallizationCandidate | undefined {
    const c = this.candidates.get(candidateId);
    if (!c || c.tenantId !== tenantId) return undefined;
    return c;
  }

  listCandidates(
    domain: string,
    tenantId: string,
    status?: CrystallizationCandidate['status'],
  ): CrystallizationCandidate[] {
    return Array.from(this.candidates.values()).filter((c) => {
      if (c.domain !== domain || c.tenantId !== tenantId) return false;
      if (status && c.status !== status) return false;
      return true;
    });
  }

  markCrystallized(candidateId: string): void {
    const c = this.candidates.get(candidateId);
    if (!c) return;
    c.status = 'crystallized';
    const key = this.buildPatternKey(
      c.domain,
      c.tenantId,
      c.diffSignature,
      c.paramKeys,
      c.normalizedHash,
    );
    this.crystallizedKeys.add(key);
  }

  dismissCandidate(candidateId: string): void {
    const c = this.candidates.get(candidateId);
    if (!c) return;
    c.status = 'dismissed';
  }

  /** Hydrate historical observations and candidates from persistent storage (avoids restart amnesia and ID collisions). */
  hydrate(
    observations: ExecutionObservation[],
    candidates: CrystallizationCandidate[],
    activeActions: CrystallizedAction[],
  ): void {
    this.observations.clear();
    this.patternGroups.clear();
    this.candidates.clear();
    this.crystallizedKeys.clear();

    for (const obs of observations) {
      this.observations.set(obs.observationId, structuredClone(obs));
      const key = this.buildPatternKey(
        obs.domain,
        obs.tenantId,
        obs.diffSignature,
        obs.paramKeys,
        obs.normalizedHash,
      );
      const list = this.patternGroups.get(key) ?? [];
      list.push(obs.observationId);
      if (list.length > this.maxHistoryPerPattern) {
        list.shift();
      }
      this.patternGroups.set(key, list);
    }

    for (const cand of candidates) {
      this.candidates.set(cand.candidateId, structuredClone(cand));
    }

    for (const act of activeActions) {
      if (act.status === 'active') {
        const key = this.buildPatternKey(
          act.domain,
          act.tenantId,
          act.diffSignature,
          act.paramKeys,
          act.normalizedHash,
        );
        this.crystallizedKeys.add(key);
      }
    }

    this.obsSeq = observations.length;
    this.candSeq = candidates.length;
  }

  /** Unlock crystallization for a pattern after an old action is invalidated by a rule upgrade. */
  unmarkCrystallized(
    domain: string,
    tenantId: string,
    diffSignature: string,
    paramKeys: string[],
    normalizedHash: string,
  ): void {
    const key = this.buildPatternKey(
      domain,
      tenantId,
      diffSignature,
      paramKeys,
      normalizedHash,
    );
    this.crystallizedKeys.delete(key);
  }
}

export type RegisterActionInput = Omit<
  CrystallizedAction,
  'actionId' | 'promotedAt' | 'usageCount' | 'codeDigest' | 'status' | 'observationIds'
> & {
  observationIds?: string[];
  validatedRuleDigest?: string;
};

/**
 * Live Code Registry (ActionRegistry):
 * Stores 0-Token native actions crystallized from repeated usage.
 * Actions are optimizations for high-frequency patterns, not capability boundaries.
 */
export class ActionRegistry {
  private readonly actions = new Map<string, CrystallizedAction>();
  private seq = 0;

  private makeKey(domain: string, tenantId: string, name: string): string {
    return `${domain}::${tenantId}::${name}`;
  }

  register(input: RegisterActionInput): CrystallizedAction {
    const key = this.makeKey(input.domain, input.tenantId, input.name);
    const existing = this.actions.get(key);
    if (existing && existing.status === 'active') {
      throw new Error(`Action "${input.name}" already exists in domain "${input.domain}"`);
    }
    this.seq += 1;
    const record: CrystallizedAction = {
      ...input,
      actionId: `act-${Date.now()}-${this.seq}`,
      codeDigest: computeCodeDigest(input.sourceCode),
      observationIds: input.observationIds ? [...input.observationIds] : [],
      status: 'active',
      promotedAt: new Date().toISOString(),
      usageCount: 0,
    };
    this.actions.set(key, record);
    return record;
  }

  hydrate(actions: CrystallizedAction[]): void {
    this.actions.clear();
    for (const act of actions) {
      const key = this.makeKey(act.domain, act.tenantId, act.name);
      this.actions.set(key, structuredClone(act));
    }
    this.seq = actions.length;
  }

  get(domain: string, tenantId: string, name: string): CrystallizedAction | undefined {
    return this.actions.get(this.makeKey(domain, tenantId, name));
  }

  list(domain: string, tenantId: string, includeInvalidated = false): CrystallizedAction[] {
    return Array.from(this.actions.values()).filter(
      (a) =>
        a.domain === domain &&
        a.tenantId === tenantId &&
        (includeInvalidated || a.status === 'active'),
    );
  }

  getSourceMap(domain: string, tenantId: string): Record<string, string> {
    const map: Record<string, string> = {};
    for (const action of this.list(domain, tenantId, false)) {
      if (action.tier === 'tier0_wasm') continue;
      map[action.name] = action.sourceCode;
    }
    return map;
  }

  recordUsage(domain: string, tenantId: string, name: string): CrystallizedAction | undefined {
    const rec = this.get(domain, tenantId, name);
    if (rec && rec.status === 'active') {
      rec.usageCount += 1;
      return rec;
    }
    return undefined;
  }

  /** Mark an outdated action that no longer complies with upgraded rules as invalidated. */
  invalidate(
    domain: string,
    tenantId: string,
    name: string,
    reason: string,
  ): CrystallizedAction | undefined {
    const rec = this.get(domain, tenantId, name);
    if (!rec) return undefined;
    rec.status = 'invalidated';
    rec.invalidatedAt = new Date().toISOString();
    rec.invalidationReason = reason;
    return rec;
  }

  updateValidatedDigest(
    domain: string,
    tenantId: string,
    name: string,
    ruleDigest: string,
  ): CrystallizedAction | undefined {
    const rec = this.get(domain, tenantId, name);
    if (!rec) return undefined;
    rec.validatedRuleDigest = ruleDigest;
    return rec;
  }
}

/**
 * Automated Regression Suite (ActionCrystallizer):
 * Replays all historical `(beforeState, params) -> afterState` samples for the same pattern;
 * requires 100% output parity and passing all deterministic validators before crystallizing into a 0-Token Action.
 */
export async function verifyRegressionSuite<TState>(input: {
  sourceCode: string;
  observations: ExecutionObservation<TState>[];
  availableActions: Record<string, string>;
  limits?: RuntimeLimits;
  validators: StateValidator<TState>[];
  actor: ActorContext;
}): Promise<{ ok: boolean; passedCount: number; failureReason?: string }> {
  if (input.observations.length === 0) {
    return { ok: false, passedCount: 0, failureReason: 'No historical observation samples available for regression verification' };
  }

  let passedCount = 0;
  for (const obs of input.observations) {
    try {
      const execRes = await executeIsolatedTransform<TState>({
        sourceCode: input.sourceCode,
        state: structuredClone(obs.beforeState),
        params: structuredClone(obs.params),
        availableActions: input.availableActions,
        limits: input.limits,
      });

      if (!isDeepStrictEqual(execRes.nextState, obs.afterState)) {
        return {
          ok: false,
          passedCount,
          failureReason: `Regression output mismatch on sample ${obs.observationId}`,
        };
      }

      for (const validator of input.validators) {
        const report = await validator({
          before: obs.beforeState,
          after: execRes.nextState,
          params: obs.params,
          actor: input.actor,
        });
        if (!report.ok) {
          return {
            ok: false,
            passedCount,
            failureReason: `Sample ${obs.observationId} failed deterministic validation: ${report.issues
              .map((i) => i.code)
              .join(', ')}`,
          };
        }
      }

      passedCount += 1;
    } catch (err) {
      return {
        ok: false,
        passedCount,
        failureReason: `Sample ${obs.observationId} failed during regression execution: ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }
  }

  return { ok: true, passedCount };
}
