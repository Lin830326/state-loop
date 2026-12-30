import { createHash, randomBytes } from 'node:crypto';
import type {
  AssetLifecycleState,
  BurnableHoldoutEpoch,
  CanonicalReadOnlyTool,
  ConsolidatedSkillPack,
  CusumDriftState,
  DualSecurityLabel,
  EProcessState,
  ThresholdoutVerdict,
  VerificationSovereigntyClass,
} from './aesa-types.ts';
import type { AttestedExternalBridgeSpec } from './external-bridge.ts';
import type { RuntimeLimits } from './types.ts';
import {
  canonicalJsonStringify,
  computeCanonicalDigest,
  executeReadOnlyToolWithWitness,
  scanZeroMemorizationLeaks,
} from './ssi-runtime.ts';

// ============================================================================
// 1. Alpha-Equivalent AST Canonicalization & Behavioral Probe Equivalence
// ============================================================================

const JS_PRESERVED_IDENTIFIERS = new Set([
  'const',
  'let',
  'var',
  'return',
  'if',
  'else',
  'for',
  'while',
  'do',
  'switch',
  'case',
  'default',
  'break',
  'continue',
  'function',
  'true',
  'false',
  'null',
  'undefined',
  'typeof',
  'in',
  'of',
  'new',
  'throw',
  'try',
  'catch',
  'finally',
  'Math',
  'Object',
  'Array',
  'Number',
  'String',
  'Boolean',
  'JSON',
  'Set',
  'Map',
  'BigInt',
  'Error',
  'TypeError',
]);

/**
 * Compute alpha-equivalent canonical source code hash:
 * strips comments and extra whitespace, preserves JS keywords and property accesses (after `.`),
 * and renames local identifiers sequentially to `v0, v1, ...` so renamed isomorphic code maps to the same hash.
 */
export function computeAlphaCanonicalHash(sourceCode: string): string {
  const withoutComments = sourceCode
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n\r]*/g, ' ');

  const tokenRe =
    /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\d+(?:\.\d+)?|[A-Za-z_$][A-Za-z0-9_$]*|=>|===|!==|==|!=|<=|>=|&&|\|\||\?\?|\.\.\.|[^\s]/g;

  const tokens: string[] = [];
  let match: RegExpExecArray | null = tokenRe.exec(withoutComments);
  while (match !== null) {
    tokens.push(match[0]);
    match = tokenRe.exec(withoutComments);
  }

  const varMap = new Map<string, string>();
  let varSeq = 0;
  const normalizedTokens: string[] = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : '';
    const next = i + 1 < tokens.length ? tokens[i + 1] : '';
    const isIdentifier = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(tok);

    if (
      isIdentifier &&
      !JS_PRESERVED_IDENTIFIERS.has(tok) &&
      prev !== '.' &&
      !(next === ':' && (prev === '{' || prev === ','))
    ) {
      let alias = varMap.get(tok);
      if (!alias) {
        alias = `v${varSeq}`;
        varSeq += 1;
        varMap.set(tok, alias);
      }
      normalizedTokens.push(alias);
    } else {
      normalizedTokens.push(tok);
    }
  }

  return createHash('sha256').update(normalizedTokens.join(' '), 'utf8').digest('hex');
}

function extractValueShape(val: unknown): unknown {
  if (val === null) return 'null';
  if (Array.isArray(val)) {
    if (val.length === 0) return ['empty'];
    return [extractValueShape(val[0])];
  }
  if (typeof val === 'object') {
    const obj = val as Record<string, unknown>;
    const shape: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      shape[key] = extractValueShape(obj[key]);
    }
    return shape;
  }
  return typeof val;
}

export interface BehavioralProbeCase {
  state: unknown;
  params?: Record<string, unknown>;
}

/**
 * Compute behavioral fingerprint over a canonical probe corpus:
 * evaluates the read-only tool in a deterministic zero-capability sandbox so syntactically distinct
 * but semantically equivalent tools (e.g. `filter().length` vs `for` loop) converge to the same `behavioralSignatureHash`.
 */
export async function computeBehavioralSignature(
  sourceCode: string,
  probeCorpus: BehavioralProbeCase[],
  limits?: RuntimeLimits,
): Promise<{ behavioralSignatureHash: string; ioShapeSignature: string }> {
  if (probeCorpus.length === 0) {
    throw new Error('probeCorpus must not be empty; provide at least one canonical probe state');
  }

  const outputs: unknown[] = [];
  const shapes: unknown[] = [];
  const fixedEnv = {
    logicalTimestamp: '2026-01-01T00:00:00.000Z',
    deterministicSeed: 1337,
  };

  for (const probe of probeCorpus) {
    const res = await executeReadOnlyToolWithWitness({
      sourceCode,
      state: probe.state,
      params: probe.params ?? {},
      env: fixedEnv,
      limits,
    });
    outputs.push(res.output);
    shapes.push({
      paramKeys: Object.keys(probe.params ?? {}).sort(),
      outputShape: extractValueShape(res.output),
    });
  }

  return {
    behavioralSignatureHash: computeCanonicalDigest(outputs),
    ioShapeSignature: computeCanonicalDigest(shapes),
  };
}

// ============================================================================
// 2. Online Anytime-Valid Sequential Test (e-Process) & Resetting CUSUM Drift Detector
// ============================================================================

export function createInitialEProcess(options?: {
  promotionThreshold?: number;
  alpha?: number;
}): EProcessState {
  const alpha = options?.alpha ?? 0.001;
  const promotionThreshold = options?.promotionThreshold ?? 1000;
  return {
    wealth: 1,
    observations: 0,
    promotionThreshold,
    alpha,
  };
}

/**
 * Update anytime-valid e-Process wealth:
 * `wealth >= promotionThreshold` promotes to active; `wealth <= alpha` rejects and retires.
 */
export function updateEProcess(
  state: EProcessState,
  likelihoodRatio: number,
): { next: EProcessState; promoted: boolean; rejected: boolean } {
  if (!Number.isFinite(likelihoodRatio) || likelihoodRatio <= 0) {
    throw new Error(`Invalid likelihoodRatio: ${likelihoodRatio}`);
  }
  const nextWealth = state.wealth * likelihoodRatio;
  const next: EProcessState = {
    wealth: nextWealth,
    observations: state.observations + 1,
    promotionThreshold: state.promotionThreshold,
    alpha: state.alpha,
  };
  return {
    next,
    promoted: nextWealth >= next.promotionThreshold,
    rejected: nextWealth <= next.alpha,
  };
}

export function createInitialCusum(options?: {
  baselineRate?: number;
  degradedRate?: number;
  alarmThreshold?: number;
}): CusumDriftState {
  return {
    statistic: 0,
    alarmThreshold: options?.alarmThreshold ?? 4.6,
    baselineRate: options?.baselineRate ?? 0.95,
    degradedRate: options?.degradedRate ?? 0.5,
    observations: 0,
    alarmed: false,
  };
}

/**
 * Resetting CUSUM log-likelihood-ratio detector:
 * pins `statistic` at 0 during normal operation (no historical momentum) so sudden degradation alarms rapidly.
 */
export function updateCusum(state: CusumDriftState, success: boolean): CusumDriftState {
  const p0 = Math.min(0.9999, Math.max(0.0001, state.baselineRate));
  const p1 = Math.min(0.9999, Math.max(0.0001, state.degradedRate));
  const llr = success ? Math.log(p1 / p0) : Math.log((1 - p1) / (1 - p0));
  const nextStat = Math.max(0, state.statistic + llr);
  const alarmed = state.alarmed || nextStat >= state.alarmThreshold;
  return {
    statistic: nextStat,
    alarmThreshold: state.alarmThreshold,
    baselineRate: state.baselineRate,
    degradedRate: state.degradedRate,
    observations: state.observations + 1,
    alarmed,
  };
}

// ============================================================================
// 3. Burnable Differentially Private Holdout Pool (zCDP Privacy Accounting)
// ============================================================================

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sampleUniform01(rng?: () => number): number {
  const raw = rng ? rng() : randomBytes(4).readUInt32BE(0) / 4294967296;
  return Math.min(1 - 1e-12, Math.max(1e-12, raw));
}

function sampleLaplace(scale: number, rng?: () => number): number {
  const u = sampleUniform01(rng) - 0.5;
  return -scale * Math.sign(u) * Math.log(1 - 2 * Math.abs(u));
}

/**
 * Burnable holdout pool with zCDP privacy-budget accounting:
 * each Thresholdout query deducts privacy budget; once exhausted, the epoch is permanently burned
 * and must rotate to a causally subsequent traffic epoch.
 */
export class BurnableHoldoutPool {
  private readonly epochs = new Map<string, BurnableHoldoutEpoch>();

  registerEpoch(epoch: BurnableHoldoutEpoch): void {
    if (epoch.rhoBudgetTotal <= 0 || epoch.rhoBudgetRemaining < 0) {
      throw new Error(`Invalid holdout privacy budget configuration: ${epoch.epochId}`);
    }
    this.epochs.set(epoch.epochId, structuredClone(epoch));
  }

  getEpoch(epochId: string): BurnableHoldoutEpoch | undefined {
    const found = this.epochs.get(epochId);
    return found ? structuredClone(found) : undefined;
  }

  hydrate(epochs: BurnableHoldoutEpoch[]): void {
    this.epochs.clear();
    for (const epoch of epochs) {
      this.epochs.set(epoch.epochId, structuredClone(epoch));
    }
  }

  listEpochs(domain?: string): BurnableHoldoutEpoch[] {
    return Array.from(this.epochs.values())
      .filter((e) => !domain || e.domain === domain)
      .map((e) => structuredClone(e));
  }

  evaluateThresholdout(input: {
    epochId: string;
    trainScore: number;
    holdoutScore: number;
    threshold: number;
    maxGap: number;
    sigma: number;
    noiseSeed?: number;
  }): ThresholdoutVerdict {
    const epoch = this.epochs.get(input.epochId);
    if (!epoch || epoch.status === 'burned' || epoch.rhoBudgetRemaining <= 0) {
      throw new Error(
        `HOLDOUT_EPOCH_BURNED: Holdout epoch "${input.epochId}" does not exist or its privacy budget is exhausted and burned`,
      );
    }
    if (!Number.isFinite(input.sigma) || input.sigma <= 0) {
      throw new Error(`Thresholdout noise scale sigma must be positive: ${input.sigma}`);
    }

    const rng = input.noiseSeed !== undefined ? mulberry32(input.noiseSeed) : undefined;
    const eta = sampleLaplace(input.sigma, rng);
    const xi = sampleLaplace(input.sigma, rng);
    const rhoConsumed = 1 / (2 * input.sigma * input.sigma);

    epoch.rhoBudgetRemaining = Math.max(0, epoch.rhoBudgetRemaining - rhoConsumed);
    let holdoutBurned = false;
    if (epoch.rhoBudgetRemaining <= 1e-12) {
      epoch.rhoBudgetRemaining = 0;
      epoch.status = 'burned';
      epoch.burnedAt = new Date().toISOString();
      holdoutBurned = true;
    }

    const meetsThreshold = input.holdoutScore >= input.threshold + eta;
    const withinGeneralizationGap = Math.abs(input.trainScore - input.holdoutScore) <= input.maxGap + xi;
    const passed = meetsThreshold && withinGeneralizationGap;

    const reason = passed
      ? 'Passed Thresholdout differentially private holdout generalization gate'
      : !meetsThreshold
        ? 'Noised holdout score did not meet promotion threshold'
        : 'Train-holdout gap exceeded noised generalization bound (suspected overfitting)';

    return {
      epochId: epoch.epochId,
      passed,
      rhoConsumed,
      holdoutBurned,
      reason,
    };
  }

  /**
   * Rotate a burned holdout epoch to a new epoch, enforcing temporal causal separation (`minSampleTimestamp > burnedAt`).
   */
  rotateEpoch(previousEpochId: string, nextEpoch: BurnableHoldoutEpoch): void {
    const previous = this.epochs.get(previousEpochId);
    if (!previous) {
      throw new Error(`Previous holdout epoch not found: "${previousEpochId}"`);
    }
    if (previous.status !== 'burned' || !previous.burnedAt) {
      throw new Error(`Previous holdout epoch "${previousEpochId}" is not burned yet and cannot rotate`);
    }
    if (nextEpoch.minSampleTimestamp <= previous.burnedAt) {
      throw new Error(
        `HOLDOUT_CAUSAL_LEAK: New epoch "${nextEpoch.epochId}" minSampleTimestamp (${nextEpoch.minSampleTimestamp}) must be strictly later than previous burnedAt (${previous.burnedAt})`,
      );
    }
    this.registerEpoch(nextEpoch);
  }
}

// ============================================================================
// 4. Read-Only Tool Registry (8-State Lifecycle, Semantic Merging & Distinct-Task Gate)
// ============================================================================

export interface ToolRegistryOptions {
  minDistinctSessions?: number;
  minDistinctTasks?: number;
}

export class ToolRegistry {
  private readonly minDistinctSessions: number;
  private readonly minDistinctTasks: number;
  private readonly tools = new Map<string, CanonicalReadOnlyTool>();
  private seq = 0;

  constructor(options?: ToolRegistryOptions) {
    this.minDistinctSessions = Math.max(1, options?.minDistinctSessions ?? 3);
    this.minDistinctTasks = Math.max(1, options?.minDistinctTasks ?? 3);
  }

  hydrate(tools: CanonicalReadOnlyTool[]): void {
    this.tools.clear();
    for (const tool of tools) {
      this.tools.set(tool.toolId, structuredClone(tool));
    }
    this.seq = Math.max(this.seq, tools.length);
  }

  registerCandidateObservation(input: {
    tenantId: string;
    domain: string;
    name: string;
    description: string;
    sovereigntyClass: VerificationSovereigntyClass;
    sourceCode: string;
    behavioralSignatureHash: string;
    ioShapeSignature: string;
    taskGoalDigest: string;
    sessionId: string;
    securityLabel: DualSecurityLabel;
    validatedRuleDigest: string;
    originModelEpoch: string;
    sensitiveLiterals?: string[];
    tier?: 'tier0_wasm' | 'tier1_isolate' | 'tier2_attested_cli';
    externalBridge?: AttestedExternalBridgeSpec;
  }): { tool: CanonicalReadOnlyTool; merged: boolean; transitionedTo?: AssetLifecycleState } {
    const now = new Date().toISOString();
    const tier = input.tier ?? 'tier1_isolate';
    const astCanonicalHash = computeAlphaCanonicalHash(input.sourceCode);
    const leakScan = scanZeroMemorizationLeaks(input.sourceCode, input.sensitiveLiterals ?? []);

    if (!leakScan.passed) {
      this.seq += 1;
      const toolId = `tool-${this.seq}-${astCanonicalHash.slice(0, 10)}`;
      const quarantinedTool: CanonicalReadOnlyTool = {
        toolId,
        tenantId: input.tenantId,
        domain: input.domain,
        name: input.name,
        description: `${input.description} [QUARANTINED: leaked literals ${leakScan.leakedLiterals.join(', ')}]`,
        sovereigntyClass: input.sovereigntyClass,
        astCanonicalHash,
        behavioralSignatureHash: input.behavioralSignatureHash,
        ioShapeSignature: input.ioShapeSignature,
        sourceCode: input.sourceCode,
        tier,
        ...(input.externalBridge ? { externalBridge: structuredClone(input.externalBridge) } : {}),
        distinctTaskDigests: [input.taskGoalDigest],
        distinctSessionIds: [input.sessionId],
        securityLabel: structuredClone(input.securityLabel),
        validatedRuleDigest: input.validatedRuleDigest,
        originModelEpoch: input.originModelEpoch,
        eProcess: createInitialEProcess(),
        cusum: createInitialCusum(),
        state: 'quarantined',
        createdAt: now,
        updatedAt: now,
      };
      this.tools.set(toolId, quarantinedTool);
      return { tool: structuredClone(quarantinedTool), merged: false, transitionedTo: 'quarantined' };
    }

    // Semantic equivalence merge: look up existing active/candidate class by alpha-AST hash or behavioral signature.
    const existing = Array.from(this.tools.values()).find(
      (t) =>
        t.tenantId === input.tenantId &&
        t.domain === input.domain &&
        t.tier === tier &&
        (tier !== 'tier2_attested_cli' ||
          t.externalBridge?.bridgeId === input.externalBridge?.bridgeId) &&
        t.state !== 'quarantined' &&
        t.state !== 'superseded' &&
        (t.astCanonicalHash === astCanonicalHash ||
          t.behavioralSignatureHash === input.behavioralSignatureHash),
    );

    if (existing) {
      if (!existing.distinctTaskDigests.includes(input.taskGoalDigest)) {
        existing.distinctTaskDigests.push(input.taskGoalDigest);
      }
      if (!existing.distinctSessionIds.includes(input.sessionId)) {
        existing.distinctSessionIds.push(input.sessionId);
      }
      const canMutateInPlace =
        existing.state === 'candidate' || existing.state === 'qualifying';
      if (
        canMutateInPlace &&
        tier !== 'tier2_attested_cli' &&
        input.sourceCode.length < existing.sourceCode.length
      ) {
        existing.sourceCode = input.sourceCode;
        existing.astCanonicalHash = astCanonicalHash;
      }
      if (canMutateInPlace && input.externalBridge) {
        existing.externalBridge = structuredClone(input.externalBridge);
      }
      existing.updatedAt = now;

      let transitionedTo: AssetLifecycleState | undefined;
      if (
        existing.state === 'candidate' &&
        existing.distinctSessionIds.length >= this.minDistinctSessions &&
        existing.distinctTaskDigests.length >= this.minDistinctTasks
      ) {
        existing.state = 'qualifying';
        transitionedTo = 'qualifying';
      }
      return { tool: structuredClone(existing), merged: true, transitionedTo };
    }

    this.seq += 1;
    const toolId = `tool-${this.seq}-${astCanonicalHash.slice(0, 10)}`;
    const initialState: AssetLifecycleState =
      this.minDistinctSessions <= 1 && this.minDistinctTasks <= 1 ? 'qualifying' : 'candidate';

    const created: CanonicalReadOnlyTool = {
      toolId,
      tenantId: input.tenantId,
      domain: input.domain,
      name: input.name,
      description: input.description,
      sovereigntyClass: input.sovereigntyClass,
      astCanonicalHash,
      behavioralSignatureHash: input.behavioralSignatureHash,
      ioShapeSignature: input.ioShapeSignature,
      sourceCode: input.sourceCode,
      tier,
      ...(input.externalBridge ? { externalBridge: structuredClone(input.externalBridge) } : {}),
      distinctTaskDigests: [input.taskGoalDigest],
      distinctSessionIds: [input.sessionId],
      securityLabel: structuredClone(input.securityLabel),
      validatedRuleDigest: input.validatedRuleDigest,
      originModelEpoch: input.originModelEpoch,
      eProcess: createInitialEProcess(),
      cusum: createInitialCusum(),
      state: initialState,
      createdAt: now,
      updatedAt: now,
    };

    this.tools.set(toolId, created);
    return {
      tool: structuredClone(created),
      merged: false,
      transitionedTo: initialState === 'qualifying' ? 'qualifying' : undefined,
    };
  }

  promoteToCanary(toolId: string, verdict: ThresholdoutVerdict): CanonicalReadOnlyTool {
    const tool = this.tools.get(toolId);
    if (!tool) throw new Error(`Tool not found: ${toolId}`);
    if (tool.state !== 'qualifying') {
      throw new Error(`Tool "${toolId}" is in state ${tool.state}; must be qualifying to promote to canary`);
    }
    tool.updatedAt = new Date().toISOString();
    tool.state = verdict.passed ? 'canary_active' : 'candidate';
    return structuredClone(tool);
  }

  quarantine(toolId: string, reason: string): CanonicalReadOnlyTool {
    const tool = this.tools.get(toolId);
    if (!tool) throw new Error(`Tool not found: ${toolId}`);
    tool.state = 'quarantined';
    tool.description = `${tool.description} [QUARANTINED: ${reason}]`;
    tool.updatedAt = new Date().toISOString();
    return structuredClone(tool);
  }

  recordOnlineOutcome(
    toolId: string,
    input: { success: boolean; likelihoodRatio?: number },
  ): { tool: CanonicalReadOnlyTool; transitionedTo?: AssetLifecycleState } {
    const tool = this.tools.get(toolId);
    if (!tool) throw new Error(`Tool not found: ${toolId}`);
    const now = new Date().toISOString();
    let transitionedTo: AssetLifecycleState | undefined;

    if (tool.state === 'canary_active') {
      const lr = input.likelihoodRatio ?? (input.success ? 1.8 : 0.4);
      const res = updateEProcess(tool.eProcess, lr);
      tool.eProcess = res.next;
      if (res.promoted) {
        tool.state = 'active';
        tool.cusum = createInitialCusum();
        transitionedTo = 'active';
      } else if (res.rejected) {
        tool.state = 'superseded';
        transitionedTo = 'superseded';
      }
    } else if (tool.state === 'active') {
      tool.cusum = updateCusum(tool.cusum, input.success);
      if (tool.cusum.alarmed) {
        tool.state = 'probation';
        transitionedTo = 'probation';
      }
    }

    tool.updatedAt = now;
    return { tool: structuredClone(tool), transitionedTo };
  }

  onRulePackEvolved(domain: string, newRuleDigest: string): string[] {
    const moved: string[] = [];
    const now = new Date().toISOString();
    for (const tool of this.tools.values()) {
      if (
        tool.domain === domain &&
        (tool.state === 'active' || tool.state === 'canary_active') &&
        tool.validatedRuleDigest !== newRuleDigest
      ) {
        tool.state = 'probation';
        tool.updatedAt = now;
        moved.push(tool.toolId);
      }
    }
    return moved;
  }

  onModelEpochUpgraded(domain: string, newModelEpoch: string): string[] {
    const moved: string[] = [];
    const now = new Date().toISOString();
    for (const tool of this.tools.values()) {
      if (
        tool.domain === domain &&
        (tool.state === 'active' || tool.state === 'canary_active') &&
        tool.originModelEpoch !== newModelEpoch
      ) {
        tool.state = 'probation';
        tool.updatedAt = now;
        moved.push(tool.toolId);
      }
    }
    return moved;
  }

  resolveProbation(
    toolId: string,
    input: {
      passedRuleCheck: boolean;
      passRateDeltaBps: number;
      newRuleDigest?: string;
      newModelEpoch?: string;
    },
  ): CanonicalReadOnlyTool {
    const tool = this.tools.get(toolId);
    if (!tool) throw new Error(`Tool not found: ${toolId}`);
    if (tool.state !== 'probation') {
      throw new Error(`Tool "${toolId}" is in state ${tool.state}, not probation`);
    }
    const now = new Date().toISOString();
    if (!input.passedRuleCheck) {
      tool.state = 'quarantined';
    } else if (input.passRateDeltaBps <= 0) {
      tool.state = 'superseded';
    } else {
      tool.state = 'active';
      tool.cusum = createInitialCusum();
      if (input.newRuleDigest) tool.validatedRuleDigest = input.newRuleDigest;
      if (input.newModelEpoch) tool.originModelEpoch = input.newModelEpoch;
    }
    tool.updatedAt = now;
    return structuredClone(tool);
  }

  getTool(toolId: string): CanonicalReadOnlyTool | undefined {
    const found = this.tools.get(toolId);
    return found ? structuredClone(found) : undefined;
  }

  listTools(filter?: {
    tenantId?: string;
    domain?: string;
    state?: AssetLifecycleState;
  }): CanonicalReadOnlyTool[] {
    return Array.from(this.tools.values())
      .filter((t) => {
        if (filter?.tenantId && t.tenantId !== filter.tenantId) return false;
        if (filter?.domain && t.domain !== filter.domain) return false;
        if (filter?.state && t.state !== filter.state) return false;
        return true;
      })
      .map((t) => structuredClone(t));
  }
}

// ============================================================================
// 5. Skill Pack Registry (SkillRegistry)
// ============================================================================

export class SkillRegistry {
  private readonly skills = new Map<string, ConsolidatedSkillPack>();

  hydrate(skills: ConsolidatedSkillPack[]): void {
    this.skills.clear();
    for (const skill of skills) {
      this.skills.set(skill.skillId, structuredClone(skill));
    }
  }

  registerSkill(skill: ConsolidatedSkillPack): ConsolidatedSkillPack {
    this.skills.set(skill.skillId, structuredClone(skill));
    return structuredClone(skill);
  }

  promoteToCanary(skillId: string, verdict: ThresholdoutVerdict): ConsolidatedSkillPack {
    const skill = this.skills.get(skillId);
    if (!skill) throw new Error(`Skill pack not found: ${skillId}`);
    if (skill.state !== 'qualifying' && skill.state !== 'candidate') {
      throw new Error(`Skill pack "${skillId}" is in state ${skill.state} and cannot promote to canary`);
    }
    skill.state = verdict.passed ? 'canary_active' : 'candidate';
    skill.updatedAt = new Date().toISOString();
    return structuredClone(skill);
  }

  recordOnlineOutcome(
    skillId: string,
    input: { success: boolean; likelihoodRatio?: number },
  ): { skill: ConsolidatedSkillPack; transitionedTo?: AssetLifecycleState } {
    const skill = this.skills.get(skillId);
    if (!skill) throw new Error(`Skill pack not found: ${skillId}`);
    const now = new Date().toISOString();
    let transitionedTo: AssetLifecycleState | undefined;

    if (skill.state === 'canary_active') {
      const lr = input.likelihoodRatio ?? (input.success ? 1.8 : 0.4);
      const res = updateEProcess(skill.eProcess, lr);
      skill.eProcess = res.next;
      if (res.promoted) {
        skill.state = 'active';
        skill.cusum = createInitialCusum();
        transitionedTo = 'active';
      } else if (res.rejected) {
        skill.state = 'superseded';
        transitionedTo = 'superseded';
      }
    } else if (skill.state === 'active') {
      skill.cusum = updateCusum(skill.cusum, input.success);
      if (skill.cusum.alarmed) {
        skill.state = 'probation';
        transitionedTo = 'probation';
      }
    }

    skill.updatedAt = now;
    return { skill: structuredClone(skill), transitionedTo };
  }

  onRulePackEvolved(domain: string, newRuleDigest: string): string[] {
    const moved: string[] = [];
    const now = new Date().toISOString();
    for (const skill of this.skills.values()) {
      if (
        skill.domain === domain &&
        (skill.state === 'active' || skill.state === 'canary_active') &&
        skill.validatedRuleDigest !== newRuleDigest
      ) {
        skill.state = 'probation';
        skill.updatedAt = now;
        moved.push(skill.skillId);
      }
    }
    return moved;
  }

  onModelEpochUpgraded(domain: string, newModelEpoch: string): string[] {
    const moved: string[] = [];
    const now = new Date().toISOString();
    for (const skill of this.skills.values()) {
      const evaluatedEpoch = skill.ablationMetrics?.evaluatedModelEpoch;
      if (
        skill.domain === domain &&
        (skill.state === 'active' || skill.state === 'canary_active') &&
        evaluatedEpoch !== newModelEpoch
      ) {
        skill.state = 'probation';
        skill.updatedAt = now;
        moved.push(skill.skillId);
      }
    }
    return moved;
  }

  resolveProbation(
    skillId: string,
    input: {
      passedRuleCheck: boolean;
      passRateDeltaBps: number;
      newRuleDigest?: string;
      newModelEpoch?: string;
    },
  ): ConsolidatedSkillPack {
    const skill = this.skills.get(skillId);
    if (!skill) throw new Error(`Skill pack not found: ${skillId}`);
    if (skill.state !== 'probation') {
      throw new Error(`Skill pack "${skillId}" is in state ${skill.state}, not probation`);
    }
    const now = new Date().toISOString();
    if (!input.passedRuleCheck) {
      skill.state = 'quarantined';
    } else if (input.passRateDeltaBps <= 0) {
      skill.state = 'superseded';
    } else {
      skill.state = 'active';
      skill.cusum = createInitialCusum();
      if (input.newRuleDigest) skill.validatedRuleDigest = input.newRuleDigest;
      if (input.newModelEpoch) {
        if (skill.ablationMetrics) {
          skill.ablationMetrics.evaluatedModelEpoch = input.newModelEpoch;
          skill.ablationMetrics.passRateDeltaBps = input.passRateDeltaBps;
        } else {
          skill.ablationMetrics = {
            evaluatedModelEpoch: input.newModelEpoch,
            passRateDeltaBps: input.passRateDeltaBps,
            medianStepsDelta: 0,
            p99LatencyDeltaMs: 0,
            causalShapleyGain: 0,
            eValue: skill.eProcess.wealth,
          };
        }
      }
    }
    skill.updatedAt = now;
    return structuredClone(skill);
  }

  getSkill(skillId: string): ConsolidatedSkillPack | undefined {
    const found = this.skills.get(skillId);
    return found ? structuredClone(found) : undefined;
  }

  listSkills(filter?: {
    tenantId?: string;
    domain?: string;
    state?: AssetLifecycleState;
  }): ConsolidatedSkillPack[] {
    return Array.from(this.skills.values())
      .filter((s) => {
        if (filter?.tenantId && s.tenantId !== filter.tenantId) return false;
        if (filter?.domain && s.domain !== filter.domain) return false;
        if (filter?.state && s.state !== filter.state) return false;
        return true;
      })
      .map((s) => structuredClone(s));
  }
}

export { canonicalJsonStringify };
