import type { RunLifecycleContext } from '../../generated/run_lifecycle.ts';

/**
 * Actor identity and permission context (RBAC / RLS).
 * Data always flows strictly within the current user's authorized scope, never leaking across tenants.
 */
export interface ActorContext {
  userId: string;
  tenantId: string;
  roles: string[];
  permissions: string[];
  /** Row-level security (RLS) filter predicates enforced by the host adapter. */
  rlsScope: Record<string, string>;
  /**
   * Principal category populated by the host from verified identity (never taken from agent or request body).
   * Omitted defaults to 'agent', which cannot pass .alang flow human / verifier gates.
   */
  principalKind?: 'human' | 'agent' | 'service' | 'verifier';
}

/** Auxiliary file attached to a snapshot. */
export interface SnapshotFile {
  path: string;
  content: string;
}

/** Read-only state snapshot exported by the host system. */
export interface SnapshotBundle<TSnapshot = unknown> {
  domain: string;
  snapshotId: string;
  baseVersion: number;
  capturedAt: string;
  actorUserId: string;
  tenantId: string;
  data: TSnapshot;
  extraFiles?: SnapshotFile[];
  hostNotes?: string;
  /** If true, this domain or snapshot requires human approval before commit. */
  requiresHumanApproval: boolean;
}

/** Candidate artifact produced in /output by an Agent or 0-Token Recipe. */
export interface CandidateArtifact {
  /** Map of relative paths to file contents inside /output. */
  files: Record<string, string>;
  /** Primary output filename defined by the host. */
  primaryFile: string;
  /** Source path of the replayable script, if any. */
  scriptPath?: string;
  /** Replayable script content (for RecipeRegistry recording and promotion). */
  scriptContent?: string;
  /** SHA-256 digest computed over all output files. */
  contentHash: string;
}

/** Single issue reported by deterministic validation. */
export interface ValidationIssue {
  code: string;
  message: string;
  severity: 'error' | 'warning';
  path?: string;
  hint?: string;
}

/** Deterministic validation report from the host system. */
export interface ValidationReport {
  ok: boolean;
  issues: ValidationIssue[];
  summary?: Record<string, unknown>;
  /** Host may dynamically require human approval during validation based on risk. */
  requiresHumanApproval?: boolean;
}

/** Human approval decision record. */
export interface ApprovalDecision {
  approvedBy: string;
  /** Principal kind declared by the host at approval time. */
  approverKind?: ActorContext['principalKind'];
  approvedAt: string;
  note?: string;
}

/** Staged record entering the Draft phase. */
export interface DraftRecord<TDraftMeta = Record<string, unknown>> {
  draftId: string;
  runId: string;
  domain: string;
  tenantId: string;
  actorUserId: string;
  baseVersion: number;
  draftVersion: number;
  snapshotId: string;
  candidate: CandidateArtifact;
  validation: ValidationReport;
  requiresHumanApproval: boolean;
  approval?: ApprovalDecision;
  metadata?: TDraftMeta;
  stagedAt: string;
}

/** Version record persisted after a formal commit. */
export interface CommitRecord<TCommitMeta = Record<string, unknown>> {
  commitId: string;
  runId: string;
  domain: string;
  tenantId: string;
  version: number;
  previousVersion: number;
  draftId: string;
  committedBy: string;
  committedAt: string;
  contentHash: string;
  metadata?: TCommitMeta;
}

/** One-click rollback record. */
export interface RollbackRecord {
  rollbackId: string;
  runId?: string;
  domain: string;
  tenantId: string;
  fromVersion: number;
  toVersion: number;
  rolledBackBy: string;
  rolledBackAt: string;
  reason: string;
}

/** Live Sample record distilled from a real approved output. */
export interface SampleRecord {
  sampleId: string;
  domain: string;
  tenantId: string;
  runId: string;
  commitId: string;
  title: string;
  tags: string[];
  note?: string;
  primaryFile: string;
  files: Record<string, string>;
  promotedBy: string;
  promotedAt: string;
}

/** Replayable script record captured from a successful run. */
export interface ExecutionScriptRecord {
  runId: string;
  domain: string;
  tenantId: string;
  scriptFilename: string;
  scriptContent: string;
  contentHash: string;
  recordedAt: string;
}

/** Promoted 0-Token replay recipe. */
export interface RecipeRecord {
  recipeId: string;
  domain: string;
  tenantId: string;
  name: string;
  description: string;
  toolFilename: string;
  sourceRunId: string;
  scriptContent: string;
  contentHash: string;
  tags: string[];
  promotedBy: string;
  promotedAt: string;
  usageCount: number;
  successCount: number;
  lastReplayedAt?: string;
}

/** Child process execution result. */
export interface CommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/** Sandbox interface exposed to Agents / Executors. */
export interface SandboxHandle {
  readonly runId: string;
  readonly rootDir: string;
  readonly inputDir: string;
  readonly contextDir: string;
  readonly workDir: string;
  readonly outputDir: string;
  readonly binDir: string;
  /** Trigger host deterministic validation (equivalent to running `verify-output`). */
  verifyOutput(): Promise<ValidationReport>;
  /** Execute a command under /work (PATH automatically includes verify-output). */
  runCommand(
    command: string,
    args?: string[],
    options?: { timeoutMs?: number; cwd?: string },
  ): Promise<CommandResult>;
  /** Execute a Node.js script directly under /work (for Agents or 0-Token Replay). */
  runNodeScript(
    scriptContent: string,
    filename?: string,
    timeoutMs?: number,
  ): Promise<CommandResult>;
  /** Verify that read-only /input and /context directories have not been tampered with. */
  assertReadOnlyIntegrity(): Promise<void>;
}

/** Task execution context passed to AgentExecutor. */
export interface AgentExecutionContext {
  runId: string;
  goal: string;
  actor: ActorContext;
  snapshot: SnapshotBundle;
  sandbox: SandboxHandle;
  /** Report LLM tokens consumed during this execution. */
  reportTokens(delta: number): void;
}

/** Sandbox metadata exposed for external relay writing (by external coding agents or humans). */
export interface OpenSandboxInfo {
  runId: string;
  domain: string;
  rootDir: string;
  inputDir: string;
  contextDir: string;
  workDir: string;
  outputDir: string;
  binDir: string;
  verifyCommand: string;
}

/** Domain-agnostic governance audit event. */
export interface AuditEvent {
  eventId: string;
  runId: string;
  domain: string;
  tenantId: string;
  actorUserId: string;
  action: string;
  fromState?: string;
  toState?: string;
  detail: Record<string, unknown>;
  occurredAt: string;
}

/** Generic filter for querying Run records. */
export interface RunFilter {
  tenantId?: string;
  domain?: string;
  state?: string;
}

/** Generic filter for querying audit events. */
export interface AuditFilter {
  runId?: string;
  tenantId?: string;
  domain?: string;
}

/** Function signature for an externally injected Coding Agent (or mock executor). */
export type AgentExecutor = (ctx: AgentExecutionContext) => Promise<void>;

/** Run execution mode. */
export type RunMode = 'agent' | 'recipe_replay';

/** Full lifecycle record for a single run. */
export interface RunRecord<TSnapshot = unknown, TCommitMeta = Record<string, unknown>> {
  runId: string;
  domain: string;
  goal: string;
  actor: ActorContext;
  mode: RunMode;
  recipeId?: string;
  /** LLM tokens consumed in this run (always 0 for 0-Token Recipe Replay). */
  tokensUsed: number;
  lifecycle: RunLifecycleContext;
  snapshot: SnapshotBundle<TSnapshot>;
  verifyAttempts: number;
  lastValidation?: ValidationReport;
  draft?: DraftRecord;
  commit?: CommitRecord<TCommitMeta>;
  rollback?: RollbackRecord;
  scriptFilename?: string;
  scriptContent?: string;
  error?: string;
  createdAt: string;
  updatedAt: string;
}
