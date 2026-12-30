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
    // 1. Source path: src/core/engine.ts -> ../../skills/SKILL.md
    candidates.push(resolve(baseDir, '../../skills/SKILL.md'));
    // 2. Built distribution path: dist/src/core/engine.mjs -> ../../../skills/SKILL.md
    candidates.push(resolve(baseDir, '../../../skills/SKILL.md'));
  }
  candidates.push(resolve(process.cwd(), 'skills/SKILL.md'));
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return candidates[0] ?? resolve(process.cwd(), 'skills/SKILL.md');
}

/** Error thrown when a state machine gate or governance rule rejects a transition */
export class LifecycleGateError extends Error {
  readonly code: string;
  readonly ruleErrors: string[];
  readonly state: string;

  constructor(error: string, ruleErrors: string[] = [], state = 'unknown') {
    const detail = ruleErrors.length > 0 ? ` (${ruleErrors.join(', ')})` : '';
    super(`Governance state machine rejected operation: ${error}${detail}, current state: ${state}`);
    this.name = 'LifecycleGateError';
    this.code = error;
    this.ruleErrors = ruleErrors;
    this.state = state;
  }
}

/** Error thrown when the target Run cannot be found */
export class RunNotFoundError extends Error {
  readonly code = 'RUN_NOT_FOUND';
  readonly runId: string;

  constructor(runId: string) {
    super(`Run record not found: ${runId}`);
    this.name = 'RunNotFoundError';
    this.runId = runId;
  }
}

/** Error thrown when cross-tenant access is denied */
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
  /** Automatically creates a SqliteRunStore when dbPath is provided without runStore */
  dbPath?: string;
  keepSandbox?: boolean;
}

export interface RunTaskOptions<TSnapshot = unknown> {
  adapter: HostStateAdapter<TSnapshot>;
  actor: ActorContext;
  goal: string;
  executor: AgentExecutor;
  params?: Record<string, unknown>;
  /** Maximum deterministic verification attempts (must satisfy alang spec 1..10 and retry_verify max_loops 5) */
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
 * Universal State-Loop integration engine (StateLoopEngine).
 * Integrates:
 *   - HostStateAdapter (read-only snapshot + deterministic validation + Draft/Commit/Rollback)
 *   - alang + Z3-verified run_lifecycle governance state machine
 *   - SandboxRunner (read-only /input, /context and writable /work, /output + verify-output loop)
 *   - RunStore / SqliteRunStore (domain-agnostic governance state and audit persistence)
 *   - LiveSampleStore (minimal cold-start, human-approved live samples)
 *   - RecipeRegistry (dual-loop crystallization and 0-token replay)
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
   * Executes a controlled sandbox task, stopping at `staged_draft` (or `failed`) at most,
   * never bypassing Draft and approval gates to commit directly.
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
   * Opens a pausable external agent sandbox workspace (API-key-free handoff mode):
   * the engine sets up read-only `/input`, `/context`, and `verify-output` and stays in `running`,
   * allowing an external runner (local CLI, IDE AI assistant, or manual script) to write to `/work`
   * and `/output` and verify, then call `finalizeSandboxRun(runId, actor)` to stage into `staged_draft`.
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

  /** Run deterministic verification once on an open external sandbox */
  async verifySandboxRun(runId: string, actor: ActorContext): Promise<ValidationReport> {
    const session = this.requireOpenSession(runId, actor);
    const report = await session.performVerification();
    this.persistRun(session.runRecord);
    return report;
  }

  /** Finalize an open external sandbox: verify read-only integrity, run deterministic validation, and stage Draft */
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

  /** Cancel an active external sandbox and mark it as failed */
  async cancelSandboxRun(
    runId: string,
    actor: ActorContext,
    reason = 'External task cancelled',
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

  /** Human-approve a Draft (records approval credential after RBAC check) */
  async approveDraft(
    runId: string,
    approver: ActorContext,
    note?: string,
  ): Promise<DraftRecord> {
    assertPermission(approver, 'state:approve');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== approver.tenantId) {
      throw new TenantIsolationError('Cross-tenant draft approval is forbidden');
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

  /** Reject a Draft */
  async rejectDraft(
    runId: string,
    actor: ActorContext,
    reason: string,
  ): Promise<RunRecord> {
    assertPermission(actor, 'state:approve');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('Cross-tenant draft rejection is forbidden');
    }
    const prevState = run.lifecycle.state;
    const step = step_run_lifecycle(run.lifecycle, 'reject_draft');
    if (!step.ok) {
      throw new LifecycleGateError(step.error, step.ruleErrors, run.lifecycle.state);
    }
    run.lifecycle = step.ctx;
    run.error = `Draft rejected: ${reason}`;
    run.updatedAt = new Date().toISOString();
    this.persistRun(run);
    this.recordAudit(run, actor, 'draft_rejected', prevState, run.lifecycle.state, { reason });
    return run;
  }

  /**
   * Formally commit a Draft.
   * Must pass alang's commit_policy_rule (RBAC + conditional human approval + version check)
   * and approval_gate; otherwise state remains unchanged and LifecycleGateError is thrown.
   */
  async commitRun<TCommitMeta = Record<string, unknown>>(
    runId: string,
    adapter: HostStateAdapter<unknown, TCommitMeta>,
    actor: ActorContext,
  ): Promise<CommitRecord<TCommitMeta>> {
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('Cross-tenant draft commit is forbidden');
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
      // approval_gate is a human gate: when human approval is required, non-human approval records are rejected.
      // When approval is not required or missing, defer to commit_policy_rule (which reports human_approval_required).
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
   * One-click rollback to a specified historical version.
   * Must pass alang's rollback_policy_rule (RBAC + target version strictly less than current version).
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
      throw new TenantIsolationError('Cross-tenant rollback is forbidden');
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

  /** Promote to Sample: only committed artifacts may be promoted as reference samples */
  async promoteRunToSample(
    runId: string,
    actor: ActorContext,
    input: { title: string; tags?: string[]; note?: string },
  ): Promise<SampleRecord> {
    assertPermission(actor, 'sample:promote');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('Cross-tenant sample promotion is forbidden');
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

  /** Promote a committed run's replayable script into a 0-token Recipe */
  async promoteRunToRecipe(
    runId: string,
    actor: ActorContext,
    input: { name: string; description: string; tags?: string[] },
  ): Promise<RecipeRecord> {
    assertPermission(actor, 'recipe:promote');
    const run = this.requireRun(runId);
    if (run.actor.tenantId !== actor.tenantId) {
      throw new TenantIsolationError('Cross-tenant 0-token recipe promotion is forbidden');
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
      throw new Error(`Run ${runId} has no replayable script and cannot be promoted to a Recipe`);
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
   * 0-Token Recipe Replay:
   * Executes a crystallized recipe script directly in the controlled sandbox without calling any LLM
   * (tokensUsed = 0), still passing through deterministic validation and the Draft / Approval / Commit state machine.
   */
  async replayRecipe<TSnapshot = unknown>(
    options: ReplayRecipeOptions<TSnapshot>,
  ): Promise<RunRecord<TSnapshot>> {
    const recipe = await this.recipeRegistry.getRecipe(
      options.recipeId,
      options.actor.tenantId,
    );
    if (!recipe) {
      throw new Error(`Recipe ${options.recipeId} not found (or tenant access denied)`);
    }
    if (recipe.domain !== options.adapter.domain) {
      throw new Error(
        `Recipe domain (${recipe.domain}) does not match target host domain (${options.adapter.domain})`,
      );
    }

    const run = await this.runTask({
      adapter: options.adapter,
      actor: options.actor,
      goal: options.goal ?? `0-token replay recipe: ${recipe.name}`,
      params: options.params,
      mode: 'recipe_replay',
      recipeId: recipe.recipeId,
      tokensUsed: 0,
      executor: async ({ sandbox }) => {
        const res = await sandbox.runNodeScript(recipe.scriptContent, 'recipe_replay.mjs');
        if (res.exitCode !== 0) {
          throw new Error(`Recipe script failed (exit ${res.exitCode}): ${res.stderr}`);
        }
        const verifyRes = await sandbox.runCommand('verify-output');
        if (verifyRes.exitCode !== 0) {
          // Let the engine handle the fail_run state transition
          return;
        }
      },
    });

    const ok = run.lifecycle.state === 'staged_draft';
    await this.recipeRegistry.markReplayResult(recipe.recipeId, ok);
    return run;
  }

  /** Clean up any open sandboxes and close persistent connections (prevents lingering handles in tests/processes) */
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
        throw new Error('Sandbox has not been initialized');
      }

      if (budgetExhausted || verifyAttempts >= params.maxVerifyAttempts) {
        budgetExhausted = true;
        return {
          ok: false,
          issues: [
            {
              code: 'VERIFY_RETRY_BUDGET_EXCEEDED',
              message: `Verification retry limit reached (${params.maxVerifyAttempts} attempts); stop retrying or inspect prior errors`,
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
                  message: `State machine blocked excess retries: ${retryStep.error}`,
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

    // 1. Ensure sandbox read-only directories remain intact after execution
    await sandbox.assertReadOnlyIntegrity();

    // 2. Run deterministic verification if not yet verified or if /output changed since the last check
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

    // 3. Enter terminal failed state if final validation did not pass
    if (!lastValidation || !lastValidation.ok || !lastCandidate) {
      const prevState = runRecord.lifecycle.state;
      const failStep = step_run_lifecycle(runRecord.lifecycle, 'fail_run');
      if (failStep.ok) {
        runRecord.lifecycle = failStep.ctx;
      }
      runRecord.error =
        lastValidation?.issues.map((i) => `${i.code}: ${i.message}`).join('; ') ??
        'Deterministic validation failed';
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

    // 4. Pass verify_gate_rule and advance to validated (validator is run by this Engine, so principal is verifier)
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

    // 5. Mandatory staging into Draft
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

    // 6. Dual-loop inner loop: automatically record replayable script in RecipeRegistry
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
      throw new TenantIsolationError('Cross-tenant access to an active sandbox is forbidden');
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
