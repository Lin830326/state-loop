import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  create_run_lifecycle,
  step_run_lifecycle,
} from '../../generated/run_lifecycle.ts';
import type { RunLifecycleContext } from '../../generated/run_lifecycle.ts';
import { assertPermission, hasPermission } from './adapter.ts';
import type { HostStateAdapter } from './adapter.ts';
import { RecipeRegistry } from './recipes.ts';
import { LiveSampleStore } from './samples.ts';
import { SandboxRunner } from './sandbox.ts';
import { InMemoryRunStore, SqliteRunStore } from './store.ts';
import type { RunStore } from './store.ts';
import type {
  ActorContext,
  AgentExecutor,
  AuditEvent,
  AuditFilter,
  CandidateArtifact,
  CommitRecord,
  DraftRecord,
  OpenSandboxInfo,
  RecipeRecord,
  RollbackRecord,
  RunFilter,
  RunMode,
  RunRecord,
  SampleRecord,
  SnapshotBundle,
  ValidationReport,
} from './types.ts';

function resolveDefaultSkillPath(): string {
  const candidates: string[] = [];
  let baseDir: string | undefined;
  try {
    if (typeof import.meta?.url === 'string' && import.meta.url.startsWith('file:')) {
      baseDir = dirname(fileURLToPath(import.meta.url));
    }
  } catch {
    // bundled CJS environments may not provide a file: import.meta.url
  }
  if (baseDir) {
    // 1. 原始碼路徑 src/core/engine.ts -> ../../skills/SKILL.md
    candidates.push(resolve(baseDir, '../../skills/SKILL.md'));
    // 2. 編譯發布路徑 dist/src/core/engine.mjs -> ../../../skills/SKILL.md
    candidates.push(resolve(baseDir, '../../../skills/SKILL.md'));
  }
  candidates.push(resolve(process.cwd(), 'skills/SKILL.md'));
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return candidates[0] ?? resolve(process.cwd(), 'skills/SKILL.md');
}

/** 狀態機閘門或治理規則拒絕轉換時拋出的錯誤 */
export class LifecycleGateError extends Error {
  readonly code: string;
  readonly ruleErrors: string[];
  readonly state: string;

  constructor(error: string, ruleErrors: string[] = [], state = 'unknown') {
    const detail = ruleErrors.length > 0 ? ` (${ruleErrors.join(', ')})` : '';
    super(`治理狀態機拒絕操作：${error}${detail}，目前狀態：${state}`);
    this.name = 'LifecycleGateError';
    this.code = error;
    this.ruleErrors = ruleErrors;
    this.state = state;
  }
}

/** 找不到目標 Run 時拋出的錯誤 */
export class RunNotFoundError extends Error {
  readonly code = 'RUN_NOT_FOUND';
  readonly runId: string;

  constructor(runId: string) {
    super(`找不到任務紀錄：${runId}`);
    this.name = 'RunNotFoundError';
    this.runId = runId;
  }
}

/** 跨租戶存取遭拒錯誤 */
export class TenantIsolationError extends Error {
  readonly code = 'TENANT_ISOLATION_DENIED';

  constructor(message: string) {
    super(message);
    this.name = 'TenantIsolationError';
  }
}

export interface StateLoopEngineOptions {
  workspaceDir: string;
  skillPath?: string;
  sampleStore?: LiveSampleStore;
  recipeRegistry?: RecipeRegistry;
  runStore?: RunStore;
  /** 若未傳入 runStore 而指定 dbPath，會自動建立 SqliteRunStore */
  dbPath?: string;
  keepSandbox?: boolean;
}

export interface RunTaskOptions<TSnapshot = unknown> {
  adapter: HostStateAdapter<TSnapshot>;
  actor: ActorContext;
  goal: string;
  executor: AgentExecutor;
  params?: Record<string, unknown>;
  /** 最大確定性驗證嘗試次數（需符合 alang 規格 1..10，且受 retry_verify max_loops 5 約束） */
  maxVerifyAttempts?: number;
  mode?: RunMode;
  recipeId?: string;
  tokensUsed?: number;
}

export interface OpenSandboxRunOptions<TSnapshot = unknown> {
  adapter: HostStateAdapter<TSnapshot>;
  actor: ActorContext;
  goal: string;
  params?: Record<string, unknown>;
  maxVerifyAttempts?: number;
}

export interface OpenSandboxSession<TSnapshot = unknown> {
  readonly runId: string;
  readonly info: OpenSandboxInfo;
  readonly sandbox: SandboxRunner;
  readonly run: RunRecord<TSnapshot>;
  verify(): Promise<ValidationReport>;
  finalize(): Promise<RunRecord<TSnapshot>>;
  cancel(reason?: string): Promise<RunRecord<TSnapshot>>;
}

export interface ReplayRecipeOptions<TSnapshot = unknown> {
  recipeId: string;
  adapter: HostStateAdapter<TSnapshot>;
  actor: ActorContext;
  params?: Record<string, unknown>;
  goal?: string;
}

interface ActiveSandboxSession<TSnapshot = unknown> {
  runId: string;
  adapter: HostStateAdapter<TSnapshot>;
  actor: ActorContext;
  snapshot: SnapshotBundle<TSnapshot>;
  runRecord: RunRecord<TSnapshot>;
  sandbox: SandboxRunner;
  info: OpenSandboxInfo;
  maxVerifyAttempts: number;
  getState: () => {
    verifyAttempts: number;
    lastValidation?: ValidationReport;
    lastCandidate?: CandidateArtifact;
    budgetExhausted: boolean;
  };
  performVerification: () => Promise<ValidationReport>;
  markClosed: () => void;
}

/**
 * State-Loop 通用接入引擎（StateLoopEngine）。
 * 整合：
 *   - HostStateAdapter（唯讀快照 + 確定性驗證 + Draft/Commit/Rollback）
 *   - alang + Z3 驗證過的 run_lifecycle 治理狀態機
 *   - SandboxRunner（唯讀 /input、/context 與可讀寫 /work、/output + verify-output 閉環）
 *   - RunStore / SqliteRunStore（領域無關的治理狀態與稽核持久化）
 *   - LiveSampleStore（冷啟動極簡、人工核准沉澱活範本）
 *   - RecipeRegistry（雙循環沉澱引擎與 0-Token 重跑）
 */
export class StateLoopEngine {
  readonly workspaceDir: string;
  readonly skillPath: string;
  readonly sampleStore: LiveSampleStore;
  readonly recipeRegistry: RecipeRegistry;
  readonly runStore: RunStore;
  private readonly keepSandbox: boolean;
  private readonly runs = new Map<string, RunRecord>();
  private readonly openSessions = new Map<string, ActiveSandboxSession>();
  private runSeq = 0;
  private auditSeq = 0;

  constructor(options: StateLoopEngineOptions) {
    this.workspaceDir = resolve(options.workspaceDir);
    this.skillPath = options.skillPath ? resolve(options.skillPath) : resolveDefaultSkillPath();
    this.sampleStore = options.sampleStore ?? new LiveSampleStore();
    this.recipeRegistry = options.recipeRegistry ?? new RecipeRegistry();
    this.runStore =
      options.runStore ??
      (options.dbPath ? new SqliteRunStore(options.dbPath) : new InMemoryRunStore());
    this.keepSandbox = options.keepSandbox ?? false;
  }

  getRun(runId: string): RunRecord | undefined {
    const cached = this.runs.get(runId);
    if (cached) return cached;
    const stored = this.runStore.getRun(runId);
    if (stored) {
      this.runs.set(runId, stored);
    }
    return stored;
  }

  listRuns(filter?: RunFilter): RunRecord[] {
    return this.runStore.listRuns(filter);
  }

  listAudit(filter?: AuditFilter): AuditEvent[] {
    return this.runStore.listAudit(filter);
  }

  listOpenSandboxes(tenantId?: string): OpenSandboxInfo[] {
    const list: OpenSandboxInfo[] = [];
    for (const session of this.openSessions.values()) {
      if (tenantId && session.actor.tenantId !== tenantId) continue;
      list.push(session.info);
    }
    return list;
  }

  /**
   * 執行一次受控沙盒任務，結束時最多停在 `staged_draft`（或 `failed`），
   * 永遠不會跳過 Draft 與核准閘門直接 Commit。
   */
  async runTask<TSnapshot = unknown>(
    options: RunTaskOptions<TSnapshot>,
  ): Promise<RunRecord<TSnapshot>> {
    const session = await this.createActiveSession({
      adapter: options.adapter,
      actor: options.actor,
      goal: options.goal,
      params: options.params,
      maxVerifyAttempts: options.maxVerifyAttempts ?? 5,
      mode: options.mode ?? 'agent',
      recipeId: options.recipeId,
      tokensUsed: options.tokensUsed ?? 0,
    });

    try {
      await options.executor({
        runId: session.runId,
        goal: options.goal,
        actor: options.actor,
        snapshot: session.snapshot as SnapshotBundle,
        sandbox: session.sandbox,
        reportTokens: (delta: number) => {
          if (Number.isFinite(delta) && delta > 0) {
            session.runRecord.tokensUsed += Math.round(delta);
            session.runRecord.updatedAt = new Date().toISOString();
            this.persistRun(session.runRecord);
          }
        },
      });

      return await this.finalizeSession(session);
    } catch (err) {
      await this.failAndPersistSession(session, err);
      throw err;
    } finally {
      await this.disposeSandbox(session);
    }
  }

  /**
   * 開啟一個可暫停的外部 Agent 沙盒工作區（免 API Key 接力模式）：
   * 引擎建置好唯讀 `/input`、`/context` 與 `verify-output` 後停在 `running`，
   * 由外部（本機 CLI、IDE AI 助手或人工腳本）直接對 `/work` 與 `/output` 寫作並驗證，
   * 完成後呼叫 `finalizeSandboxRun(runId, actor)` 收卷進入 `staged_draft`。
   */
  async openSandboxRun<TSnapshot = unknown>(
    options: OpenSandboxRunOptions<TSnapshot>,
  ): Promise<OpenSandboxSession<TSnapshot>> {
    const session = await this.createActiveSession({
      adapter: options.adapter,
      actor: options.actor,
      goal: options.goal,
      params: options.params,
      maxVerifyAttempts: options.maxVerifyAttempts ?? 5,
      mode: 'agent',
      tokensUsed: 0,
    });

    this.openSessions.set(session.runId, session as ActiveSandboxSession);
    this.recordAudit(session.runRecord, options.actor, 'sandbox_opened', 'queued', 'running', {
      rootDir: session.info.rootDir,
      outputDir: session.info.outputDir,
    });

    return {
      runId: session.runId,
      info: session.info,
      sandbox: session.sandbox,
      run: session.runRecord,
      verify: () => this.verifySandboxRun(session.runId, options.actor),
      finalize: () =>
        this.finalizeSandboxRun(session.runId, options.actor) as Promise<RunRecord<TSnapshot>>,
      cancel: (reason?: string) =>
        this.cancelSandboxRun(session.runId, options.actor, reason) as Promise<
          RunRecord<TSnapshot>
        >,
    };
  }

  /** 對仍在開放中的外部沙盒執行一次確定性驗證 */
  async verifySandboxRun(runId: string, actor: ActorContext): Promise<ValidationReport> {
    const session = this.requireOpenSession(runId, actor);
    const report = await session.performVerification();
    this.persistRun(session.runRecord);
    return report;
  }

  /** 收卷外部沙盒，完成唯讀檢查、確定性驗證與先進 Draft */
  async finalizeSandboxRun(runId: string, actor: ActorContext): Promise<RunRecord> {
    const session = this.requireOpenSession(runId, actor);
    try {
      return await this.finalizeSession(session);
    } catch (err) {
      await this.failAndPersistSession(session, err);
      throw err;
    } finally {
      await this.disposeSandbox(session);
    }
  }

  /** 取消進行中的外部沙盒並標記為 failed */
  async cancelSandboxRun(
    runId: string,
    actor: ActorContext,
    reason = '外部任務已取消',
  ): Promise<RunRecord> {
    const session = this.requireOpenSession(runId, actor);
    try {
      const prevState = session.runRecord.lifecycle.state;
      if (prevState === 'running') {
        const failStep = step_run_lifecycle(session.runRecord.lifecycle, 'fail_run');
        if (failStep.ok) {
          session.runRecord.lifecycle = failStep.ctx;
        }
      }
      session.runRecord.error = reason;
      session.runRecord.updatedAt = new Date().toISOString();
      this.persistRun(session.runRecord);
      this.recordAudit(
        session.runRecord,
        actor,
        'sandbox_cancelled',
        prevState,
        session.runRecord.lifecycle.state,
        { reason },
      );
      return session.runRecord;
    } finally {
      await this.disposeSandbox(session);
    }
  }

  /** 人工核准 Draft（通過 RBAC 檢查後寫入 approval 憑證） */
  async approveDraft(
    runId: string,
    approver: ActorContext,
    note?: string,
  ): Promise<DraftRecord> {
    assertPermission(approver, 'state:approve');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== approver.tenantId) {
      throw new TenantIsolationError('不可跨租戶核准草稿');
    }
    if (run.lifecycle.state !== 'staged_draft' || !run.draft) {
      throw new LifecycleGateError('invalid_state_for_approval', [], run.lifecycle.state);
    }

    run.draft.approval = {
      approvedBy: approver.userId,
      approverKind: approver.principalKind ?? 'agent',
      approvedAt: new Date().toISOString(),
      note,
    };
    run.updatedAt = new Date().toISOString();
    this.persistRun(run);
    this.recordAudit(run, approver, 'draft_approved', 'staged_draft', 'staged_draft', {
      draftId: run.draft.draftId,
      note,
    });
    return run.draft;
  }

  /** 駁回 Draft */
  async rejectDraft(
    runId: string,
    actor: ActorContext,
    reason: string,
  ): Promise<RunRecord> {
    assertPermission(actor, 'state:approve');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('不可跨租戶駁回草稿');
    }
    const prevState = run.lifecycle.state;
    const step = step_run_lifecycle(run.lifecycle, 'reject_draft');
    if (!step.ok) {
      throw new LifecycleGateError(step.error, step.ruleErrors, run.lifecycle.state);
    }
    run.lifecycle = step.ctx;
    run.error = `草稿已被駁回：${reason}`;
    run.updatedAt = new Date().toISOString();
    this.persistRun(run);
    this.recordAudit(run, actor, 'draft_rejected', prevState, run.lifecycle.state, { reason });
    return run;
  }

  /**
   * 正式 Commit Draft。
   * 必須通過 alang 的 commit_policy_rule（RBAC + 條件式人工核准 + 版本號檢查）
   * 與 approval_gate 閘門，否則狀態保持不變並拋出 LifecycleGateError。
   */
  async commitRun<TCommitMeta = Record<string, unknown>>(
    runId: string,
    adapter: HostStateAdapter<unknown, TCommitMeta>,
    actor: ActorContext,
  ): Promise<CommitRecord<TCommitMeta>> {
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('不可跨租戶 Commit 草稿');
    }
    if (!run.draft) {
      throw new LifecycleGateError('draft_missing', [], run.lifecycle.state);
    }

    const prevState = run.lifecycle.state;
    const currentVersion = await adapter.getCurrentVersion(actor);
    const hasWrite = hasPermission(actor, 'state:commit');

    const step = step_run_lifecycle(run.lifecycle, 'commit', {
      commit_policy_rule: {
        has_write_permission: hasWrite,
        requires_human_approval: run.draft.requiresHumanApproval,
        human_approved: Boolean(run.draft.approval),
        base_version: currentVersion,
        draft_version: run.draft.draftVersion,
      },
    }, {
      // approval_gate 為 human 閘門：要求人工核准時，非 human 主體的核准紀錄一律拒絕。
      // 不要求核准、或尚無核准紀錄時交給 commit_policy_rule 判定（後者回報 human_approval_required）
      authorizeGate: () =>
        !run.draft?.requiresHumanApproval ||
        !run.draft.approval ||
        run.draft.approval.approverKind === 'human',
    });

    if (!step.ok) {
      throw new LifecycleGateError(step.error, step.ruleErrors, run.lifecycle.state);
    }

    const commit = await adapter.commitDraft(run.draft, actor);
    run.lifecycle = step.ctx;
    run.commit = commit as CommitRecord<Record<string, unknown>>;
    run.updatedAt = new Date().toISOString();
    this.persistRun(run);
    this.recordAudit(run, actor, 'state_committed', prevState, run.lifecycle.state, {
      commitId: commit.commitId,
      version: commit.version,
      previousVersion: commit.previousVersion,
    });
    return commit;
  }

  /**
   * 一鍵 Rollback 至指定歷史版本。
   * 必須通過 alang 的 rollback_policy_rule（RBAC + 目標版本嚴格小於目前版本）。
   */
  async rollbackRun(
    runId: string,
    adapter: HostStateAdapter,
    actor: ActorContext,
    targetVersion: number,
    reason: string,
  ): Promise<RollbackRecord> {
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('不可跨租戶執行 Rollback');
    }

    const prevState = run.lifecycle.state;
    const currentVersion = await adapter.getCurrentVersion(actor);
    const hasWrite = hasPermission(actor, 'state:rollback');

    const step = step_run_lifecycle(run.lifecycle, 'rollback', {
      rollback_policy_rule: {
        has_write_permission: hasWrite,
        current_version: currentVersion,
        target_version: targetVersion,
      },
    });

    if (!step.ok) {
      throw new LifecycleGateError(step.error, step.ruleErrors, run.lifecycle.state);
    }

    const rollback = await adapter.rollback(targetVersion, actor, reason);
    rollback.runId = runId;
    run.lifecycle = step.ctx;
    run.rollback = rollback;
    run.updatedAt = new Date().toISOString();
    this.persistRun(run);
    this.recordAudit(run, actor, 'state_rolled_back', prevState, run.lifecycle.state, {
      rollbackId: rollback.rollbackId,
      fromVersion: rollback.fromVersion,
      toVersion: rollback.toVersion,
      reason,
    });
    return rollback;
  }

  /** 設為參考範例（Promote to Sample）：只允許已 Commit 的滿意成品沉澱 */
  async promoteRunToSample(
    runId: string,
    actor: ActorContext,
    input: { title: string; tags?: string[]; note?: string },
  ): Promise<SampleRecord> {
    assertPermission(actor, 'sample:promote');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('不可跨租戶升格活範本');
    }
    if (run.lifecycle.state !== 'committed' || !run.commit || !run.draft) {
      throw new LifecycleGateError(
        'only_committed_run_can_promote_sample',
        [],
        run.lifecycle.state,
      );
    }

    const sample = await this.sampleStore.promoteSample({
      domain: run.domain,
      tenantId: run.actor.tenantId,
      runId: run.runId,
      commitId: run.commit.commitId,
      title: input.title,
      tags: input.tags,
      note: input.note,
      primaryFile: run.draft.candidate.primaryFile,
      files: run.draft.candidate.files,
      promotedBy: actor.userId,
    });
    this.recordAudit(run, actor, 'sample_promoted', run.lifecycle.state, run.lifecycle.state, {
      sampleId: sample.sampleId,
      title: sample.title,
    });
    return sample;
  }

  /** 將已 Commit 任務的可重跑腳本升格為 0-Token Recipe */
  async promoteRunToRecipe(
    runId: string,
    actor: ActorContext,
    input: { name: string; description: string; tags?: string[] },
  ): Promise<RecipeRecord> {
    assertPermission(actor, 'recipe:promote');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('不可跨租戶升格 0-Token 配方');
    }
    if (run.lifecycle.state !== 'committed') {
      throw new LifecycleGateError(
        'only_committed_run_can_promote_recipe',
        [],
        run.lifecycle.state,
      );
    }

    const recorded = await this.recipeRegistry.getRecordedExecution(runId);
    const scriptContent = run.scriptContent ?? recorded?.scriptContent;
    if (!scriptContent) {
      throw new Error(`任務 ${runId} 沒有可重跑腳本，無法升格為 Recipe`);
    }

    const recipe = await this.recipeRegistry.promoteToRecipe({
      domain: run.domain,
      tenantId: run.actor.tenantId,
      name: input.name,
      description: input.description,
      sourceRunId: runId,
      scriptContent,
      tags: input.tags,
      promotedBy: actor.userId,
    });
    this.recordAudit(run, actor, 'recipe_promoted', run.lifecycle.state, run.lifecycle.state, {
      recipeId: recipe.recipeId,
      name: recipe.name,
      toolFilename: recipe.toolFilename,
    });
    return recipe;
  }

  /**
   * 0-Token Recipe Replay：
   * 不呼叫任何 LLM（tokensUsed = 0），直接在受控沙盒內執行已沉澱配方腳本，
   * 並同樣經過確定性驗證與 Draft / 核准 / Commit 治理狀態機。
   */
  async replayRecipe<TSnapshot = unknown>(
    options: ReplayRecipeOptions<TSnapshot>,
  ): Promise<RunRecord<TSnapshot>> {
    const recipe = await this.recipeRegistry.getRecipe(
      options.recipeId,
      options.actor.tenantId,
    );
    if (!recipe) {
      throw new Error(`找不到配方 ${options.recipeId}（或租戶權限不符）`);
    }
    if (recipe.domain !== options.adapter.domain) {
      throw new Error(
        `配方領域 (${recipe.domain}) 與目標宿主領域 (${options.adapter.domain}) 不符`,
      );
    }

    const run = await this.runTask({
      adapter: options.adapter,
      actor: options.actor,
      goal: options.goal ?? `0-Token 重跑配方：${recipe.name}`,
      params: options.params,
      mode: 'recipe_replay',
      recipeId: recipe.recipeId,
      tokensUsed: 0,
      executor: async ({ sandbox }) => {
        const res = await sandbox.runNodeScript(recipe.scriptContent, 'recipe_replay.mjs');
        if (res.exitCode !== 0) {
          throw new Error(`配方腳本執行失敗 (exit ${res.exitCode}): ${res.stderr}`);
        }
        const verifyRes = await sandbox.runCommand('verify-output');
        if (verifyRes.exitCode !== 0) {
          // 交由引擎接續處理 fail_run 狀態轉換
          return;
        }
      },
    });

    const ok = run.lifecycle.state === 'staged_draft';
    await this.recipeRegistry.markReplayResult(recipe.recipeId, ok);
    return run;
  }

  /** 清理未關閉的開放沙盒並關閉持久化連線（避免測試或程序殘留 handle） */
  async close(): Promise<void> {
    const sessions = Array.from(this.openSessions.values());
    for (const session of sessions) {
      await this.disposeSandbox(session);
    }
    this.runStore.close();
  }

  private async createActiveSession<TSnapshot>(params: {
    adapter: HostStateAdapter<TSnapshot>;
    actor: ActorContext;
    goal: string;
    params?: Record<string, unknown>;
    maxVerifyAttempts: number;
    mode: RunMode;
    recipeId?: string;
    tokensUsed: number;
  }): Promise<ActiveSandboxSession<TSnapshot>> {
    this.runSeq += 1;
    const runId = `run-${Date.now()}-${this.runSeq}`;
    const now = new Date().toISOString();

    let lifecycle: RunLifecycleContext = create_run_lifecycle();
    const snapshot = await params.adapter.exportSnapshot(params.actor, params.params);
    const startStep = step_run_lifecycle(lifecycle, 'start');
    if (!startStep.ok) {
      throw new LifecycleGateError(startStep.error, startStep.ruleErrors, lifecycle.state);
    }
    lifecycle = startStep.ctx;

    const skillMarkdown = await readFile(this.skillPath, 'utf8');

    let verifyAttempts = 0;
    let lastValidation: ValidationReport | undefined;
    let lastCandidate: CandidateArtifact | undefined;
    let budgetExhausted = false;

    const runRecord: RunRecord<TSnapshot> = {
      runId,
      domain: params.adapter.domain,
      goal: params.goal,
      actor: params.actor,
      mode: params.mode,
      recipeId: params.recipeId,
      tokensUsed: params.tokensUsed,
      lifecycle,
      snapshot,
      verifyAttempts,
      createdAt: now,
      updatedAt: now,
    };
    this.persistRun(runRecord as RunRecord);
    this.recordAudit(runRecord as RunRecord, params.actor, 'run_started', 'queued', 'running', {
      mode: params.mode,
      recipeId: params.recipeId,
      goal: params.goal,
    });

    let sandbox: SandboxRunner | undefined;
    const performVerification = async (): Promise<ValidationReport> => {
      if (!sandbox) {
        throw new Error('沙盒尚未初始化');
      }

      if (budgetExhausted || verifyAttempts >= params.maxVerifyAttempts) {
        budgetExhausted = true;
        return {
          ok: false,
          issues: [
            {
              code: 'VERIFY_RETRY_BUDGET_EXCEEDED',
              message: `已達驗證重試上限（${params.maxVerifyAttempts} 次），請停止重試或檢視先前錯誤`,
              severity: 'error',
            },
          ],
        };
      }

      await sandbox.assertReadOnlyIntegrity();
      const candidate = await sandbox.collectOutput(params.adapter.primaryOutputFile);
      const report = await params.adapter.validateCandidate(candidate, snapshot, params.actor);

      verifyAttempts += 1;
      lastValidation = report;
      lastCandidate = candidate;
      runRecord.verifyAttempts = verifyAttempts;
      runRecord.lastValidation = report;
      runRecord.updatedAt = new Date().toISOString();

      if (!report.ok) {
        if (verifyAttempts >= params.maxVerifyAttempts) {
          budgetExhausted = true;
        } else {
          const retryStep = step_run_lifecycle(runRecord.lifecycle, 'retry_verify');
          if (!retryStep.ok) {
            budgetExhausted = true;
            return {
              ok: false,
              issues: [
                ...report.issues,
                {
                  code: 'LIFECYCLE_RETRY_LIMIT_EXCEEDED',
                  message: `狀態機已攔截超額重試：${retryStep.error}`,
                  severity: 'error',
                },
              ],
            };
          }
          runRecord.lifecycle = retryStep.ctx;
        }
      }

      this.persistRun(runRecord as RunRecord);
      return report;
    };

    sandbox = await SandboxRunner.create({
      baseDir: this.workspaceDir,
      runId,
      snapshot,
      skillMarkdown,
      sampleStore: this.sampleStore,
      recipeRegistry: this.recipeRegistry,
      onVerify: performVerification,
    });

    const verifyCommand =
      process.platform === 'win32'
        ? join(sandbox.binDir, 'verify-output.cmd')
        : join(sandbox.binDir, 'verify-output');

    const info: OpenSandboxInfo = {
      runId,
      domain: params.adapter.domain,
      rootDir: sandbox.rootDir,
      inputDir: sandbox.inputDir,
      contextDir: sandbox.contextDir,
      workDir: sandbox.workDir,
      outputDir: sandbox.outputDir,
      binDir: sandbox.binDir,
      verifyCommand,
    };

    return {
      runId,
      adapter: params.adapter,
      actor: params.actor,
      snapshot,
      runRecord,
      sandbox,
      info,
      maxVerifyAttempts: params.maxVerifyAttempts,
      getState: () => ({
        verifyAttempts,
        lastValidation,
        lastCandidate,
        budgetExhausted,
      }),
      performVerification,
      markClosed: () => {
        this.openSessions.delete(runId);
      },
    };
  }

  private async finalizeSession<TSnapshot>(
    session: ActiveSandboxSession<TSnapshot>,
  ): Promise<RunRecord<TSnapshot>> {
    const { sandbox, adapter, actor, snapshot, runRecord } = session;

    // 1. 確保沙盒唯讀區在執行結束後依然完好
    await sandbox.assertReadOnlyIntegrity();

    // 2. 若尚未驗證或 /output 內容在最後一次驗證後有變動，補跑一次確定性驗證
    const currentState = session.getState();
    if (!currentState.lastValidation || !currentState.lastValidation.ok) {
      if (!currentState.budgetExhausted) {
        await session.performVerification();
      }
    } else {
      const latestCandidate = await sandbox.collectOutput(adapter.primaryOutputFile);
      if (
        !currentState.lastCandidate ||
        latestCandidate.contentHash !== currentState.lastCandidate.contentHash
      ) {
        await session.performVerification();
      }
    }

    const finalState = session.getState();
    const lastValidation = finalState.lastValidation;
    const lastCandidate = finalState.lastCandidate;

    // 3. 若最終未通過驗證，進入 failed 終態
    if (!lastValidation || !lastValidation.ok || !lastCandidate) {
      const prevState = runRecord.lifecycle.state;
      const failStep = step_run_lifecycle(runRecord.lifecycle, 'fail_run');
      if (failStep.ok) {
        runRecord.lifecycle = failStep.ctx;
      }
      runRecord.error =
        lastValidation?.issues.map((i) => `${i.code}: ${i.message}`).join('; ') ??
        '確定性驗證未通過';
      runRecord.updatedAt = new Date().toISOString();
      this.persistRun(runRecord as RunRecord);
      this.recordAudit(
        runRecord as RunRecord,
        actor,
        'run_failed',
        prevState,
        runRecord.lifecycle.state,
        { error: runRecord.error },
      );
      return runRecord;
    }

    // 4. 通過 verify_gate_rule，推進至 validated（驗證器由本 Engine 執行，故主體為 verifier）
    const verifyPassStep = step_run_lifecycle(runRecord.lifecycle, 'verify_pass', {
      verify_gate_rule: {
        verify_passed: true,
        error_count: 0,
        attempt: finalState.verifyAttempts,
        max_attempts: session.maxVerifyAttempts,
      },
    }, { principal: 'verifier' });
    if (!verifyPassStep.ok) {
      const prevState = runRecord.lifecycle.state;
      const failStep = step_run_lifecycle(runRecord.lifecycle, 'fail_run');
      if (failStep.ok) runRecord.lifecycle = failStep.ctx;
      runRecord.error = `${verifyPassStep.error}: ${(verifyPassStep.ruleErrors ?? []).join(', ')}`;
      runRecord.updatedAt = new Date().toISOString();
      this.persistRun(runRecord as RunRecord);
      this.recordAudit(
        runRecord as RunRecord,
        actor,
        'run_failed',
        prevState,
        runRecord.lifecycle.state,
        { error: runRecord.error },
      );
      return runRecord;
    }
    runRecord.lifecycle = verifyPassStep.ctx;
    this.recordAudit(runRecord as RunRecord, actor, 'verify_passed', 'running', 'validated', {
      attempts: finalState.verifyAttempts,
    });

    // 5. 強制先進 Draft
    const stageStep = step_run_lifecycle(runRecord.lifecycle, 'stage_draft');
    if (!stageStep.ok) {
      throw new LifecycleGateError(
        stageStep.error,
        stageStep.ruleErrors,
        runRecord.lifecycle.state,
      );
    }
    runRecord.lifecycle = stageStep.ctx;

    const draftVersion = snapshot.baseVersion + 1;
    const requiresHumanApproval = Boolean(
      snapshot.requiresHumanApproval || lastValidation.requiresHumanApproval,
    );

    const draftInput: DraftRecord = {
      draftId: `draft-${runRecord.runId}`,
      runId: runRecord.runId,
      domain: adapter.domain,
      tenantId: actor.tenantId,
      actorUserId: actor.userId,
      baseVersion: snapshot.baseVersion,
      draftVersion,
      snapshotId: snapshot.snapshotId,
      candidate: lastCandidate,
      validation: lastValidation,
      requiresHumanApproval,
      stagedAt: new Date().toISOString(),
    };

    const stagedDraft = await adapter.stageDraft(draftInput, actor);

    // 6. 雙循環內循環：若有可重跑腳本，自動記錄到 RecipeRegistry
    if (lastCandidate.scriptContent) {
      const scriptFilename = lastCandidate.scriptPath ?? 'generate.mjs';
      await this.recipeRegistry.recordExecution({
        runId: runRecord.runId,
        domain: adapter.domain,
        tenantId: actor.tenantId,
        scriptFilename,
        scriptContent: lastCandidate.scriptContent,
      });
      runRecord.scriptFilename = scriptFilename;
      runRecord.scriptContent = lastCandidate.scriptContent;
    }

    runRecord.draft = stagedDraft;
    runRecord.updatedAt = new Date().toISOString();
    this.persistRun(runRecord as RunRecord);
    this.recordAudit(
      runRecord as RunRecord,
      actor,
      'draft_staged',
      'validated',
      'staged_draft',
      {
        draftId: stagedDraft.draftId,
        draftVersion: stagedDraft.draftVersion,
        requiresHumanApproval,
      },
    );
    return runRecord;
  }

  private async failAndPersistSession<TSnapshot>(
    session: ActiveSandboxSession<TSnapshot>,
    err: unknown,
  ): Promise<void> {
    const prevState = session.runRecord.lifecycle.state;
    if (prevState === 'running') {
      const failStep = step_run_lifecycle(session.runRecord.lifecycle, 'fail_run');
      if (failStep.ok) {
        session.runRecord.lifecycle = failStep.ctx;
      }
    }
    session.runRecord.error = err instanceof Error ? err.message : String(err);
    session.runRecord.updatedAt = new Date().toISOString();
    this.persistRun(session.runRecord as RunRecord);
    this.recordAudit(
      session.runRecord as RunRecord,
      session.actor,
      'run_failed',
      prevState,
      session.runRecord.lifecycle.state,
      { error: session.runRecord.error },
    );
  }

  private async disposeSandbox<TSnapshot>(
    session: ActiveSandboxSession<TSnapshot>,
  ): Promise<void> {
    session.markClosed();
    if (this.keepSandbox) {
      await session.sandbox.close();
    } else {
      await session.sandbox.cleanup();
    }
  }

  private requireOpenSession(runId: string, actor: ActorContext): ActiveSandboxSession {
    const session = this.openSessions.get(runId);
    if (!session) {
      throw new RunNotFoundError(runId);
    }
    if (session.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('不可跨租戶操作進行中的沙盒');
    }
    return session;
  }

  private persistRun(run: RunRecord): void {
    this.runs.set(run.runId, run);
    this.runStore.saveRun(run);
  }

  private recordAudit(
    run: RunRecord,
    actor: ActorContext,
    action: string,
    fromState: string | undefined,
    toState: string | undefined,
    detail: Record<string, unknown>,
  ): void {
    this.auditSeq += 1;
    this.runStore.appendAudit({
      eventId: `evt-${Date.now()}-${this.auditSeq}`,
      runId: run.runId,
      domain: run.domain,
      tenantId: run.actor.tenantId,
      actorUserId: actor.userId,
      action,
      fromState,
      toState,
      detail,
      occurredAt: new Date().toISOString(),
    });
  }

  private requireRun(runId: string): RunRecord {
    const run = this.getRun(runId);
    if (!run) {
      throw new RunNotFoundError(runId);
    }
    return run;
  }
}
