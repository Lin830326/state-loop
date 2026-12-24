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

/** 將轉換函式碼正規化（移除註解與多餘空白）並回傳 SHA-256 雜湊 */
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
 * 遞迴比對前後兩個 State，產出正規化後的欄位變更路徑（陣列索引統一泛化為 `[*]`）。
 * 這讓「在不同資料項目上做同一種修改」也能被穩定辨識成相同行為模式。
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
  /** 同一模式累積多少次成功提交後觸發結晶候選（預設 3 次） */
  threshold?: number;
  /** suggest：產生待人工確認候選；auto：回歸全過後自動固化為 Action */
  mode?: CrystallizationMode;
  maxHistoryPerPattern?: number;
  /** 全域最多保留於記憶體中的觀測總筆數（預設 2000，避免長期執行無界記憶體增長） */
  maxTotalObservations?: number;
}

/**
 * 行為模式觀察器（PatternObserver）。
 * 持續觀察活在軟體裡的 Agent 在各個事務中反覆編寫的轉換邏輯與 State Diff 特徵，
 * 當偵測到高頻穩定模式時，觸發回歸驗證並結晶為 0-Token Action。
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

    // 若此模式尚未結晶且達到重複門檻，產生或更新結晶候選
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

  /** 從持久化儲存還原歷史觀察與結晶候選（避免重啟失憶與 ID 碰撞） */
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

  /** 當舊 Action 因規則升級失效後，解除該模式的結晶鎖定，允許日後依新規則重新結晶 */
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
 * 活代碼區（ActionRegistry）：
 * 存放隨使用自然結晶出的 0-Token 原生 Action。
 * Action 不是能力的邊界，而是高頻穩定模式的優化結果。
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
      throw new Error(`Action "${input.name}" 已存在於領域 "${input.domain}"`);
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

  /** 將不再符合最新規則的舊 Action 標記為 invalidated */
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
 * 自動回歸驗證（ActionCrystallizer）：
 * 拿歷史上所有同模式的真實 `(beforeState, params) -> afterState` 樣本重跑一次，
 * 必須 100% 吻合歷史結果且通過所有確定性規則校驗，才准固化成 0-Token Action。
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
    return { ok: false, passedCount: 0, failureReason: '缺少歷史觀察樣本，無法回歸驗證' };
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
          failureReason: `樣本 ${obs.observationId} 回歸輸出與歷史結果不一致`,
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
            failureReason: `樣本 ${obs.observationId} 未通過確定性驗證：${report.issues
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
        failureReason: `樣本 ${obs.observationId} 回歸執行失敗：${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }
  }

  return { ok: true, passedCount };
}
