import type { RunLifecycleContext } from '../../generated/run_lifecycle.ts';

/**
 * 執行任務的操作者身份與權限脈絡（RBAC / RLS）。
 * 資料永遠在當下使用者權限範圍內流動，不跨租戶或越權外流。
 */
export interface ActorContext {
  userId: string;
  tenantId: string;
  roles: string[];
  permissions: string[];
  /** 列級安全（RLS）過濾條件，由宿主 Adapter 強制套用 */
  rlsScope: Record<string, string>;
  /**
   * 主體類別，由宿主依已驗證的身分填入（不可取自 agent 或請求內容）。
   * 未填視為 'agent'，無法通過 .alang flow 的 human / verifier 閘門。
   */
  principalKind?: 'human' | 'agent' | 'service' | 'verifier';
}

/** 快照附屬檔案 */
export interface SnapshotFile {
  path: string;
  content: string;
}

/** 宿主系統匯出的唯讀狀態快照 */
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
  /** 若為 true，代表此領域或此快照在 Commit 前必須經過人工核准閘門 */
  requiresHumanApproval: boolean;
}

/** Agent 或 0-Token Recipe 在 /output 交出的候選產物 */
export interface CandidateArtifact {
  /** 以相對路徑為 key 的 /output 檔案內容映射 */
  files: Record<string, string>;
  /** 宿主定義的主產物檔名 */
  primaryFile: string;
  /** 可重跑腳本的來源路徑（若有） */
  scriptPath?: string;
  /** 可重跑腳本內容（供 RecipeRegistry 記錄與升格） */
  scriptContent?: string;
  /** 所有輸出檔計算出的 SHA-256 雜湊值 */
  contentHash: string;
}

/** 確定性驗證回報的單一問題 */
export interface ValidationIssue {
  code: string;
  message: string;
  severity: 'error' | 'warning';
  path?: string;
  hint?: string;
}

/** 宿主系統確定性驗證報告 */
export interface ValidationReport {
  ok: boolean;
  issues: ValidationIssue[];
  summary?: Record<string, unknown>;
  /** 宿主可在驗證階段依風險動態要求人工核准 */
  requiresHumanApproval?: boolean;
}

/** 人工核准決定紀錄 */
export interface ApprovalDecision {
  approvedBy: string;
  /** 核准當下宿主宣告的主體類別 */
  approverKind?: ActorContext['principalKind'];
  approvedAt: string;
  note?: string;
}

/** 進入 Draft 階段的暫存紀錄 */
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

/** 正式 Commit 後保留的版本紀錄 */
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

/** 一鍵 Rollback 紀錄 */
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

/** 活範本（Live Sample）紀錄：由真實滿意成品沉澱而來 */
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

/** 成功任務留存的可重跑腳本紀錄 */
export interface ExecutionScriptRecord {
  runId: string;
  domain: string;
  tenantId: string;
  scriptFilename: string;
  scriptContent: string;
  contentHash: string;
  recordedAt: string;
}

/** 升格後的 0-Token 重跑配方（Recipe） */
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

/** 子行程執行結果 */
export interface CommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/** 沙盒對 Agent / Executor 暴露的操作介面 */
export interface SandboxHandle {
  readonly runId: string;
  readonly rootDir: string;
  readonly inputDir: string;
  readonly contextDir: string;
  readonly workDir: string;
  readonly outputDir: string;
  readonly binDir: string;
  /** 觸發宿主確定性驗證（與執行 `verify-output` 指令等價） */
  verifyOutput(): Promise<ValidationReport>;
  /** 在 /work 下執行指令（PATH 已自動注入 verify-output） */
  runCommand(
    command: string,
    args?: string[],
    options?: { timeoutMs?: number; cwd?: string },
  ): Promise<CommandResult>;
  /** 直接在 /work 下執行 Node.js 腳本（供 Agent 或 0-Token Replay 使用） */
  runNodeScript(
    scriptContent: string,
    filename?: string,
    timeoutMs?: number,
  ): Promise<CommandResult>;
  /** 驗證 /input 與 /context 唯讀區未遭竄改 */
  assertReadOnlyIntegrity(): Promise<void>;
}

/** 傳遞給 AgentExecutor 的任務執行脈絡 */
export interface AgentExecutionContext {
  runId: string;
  goal: string;
  actor: ActorContext;
  snapshot: SnapshotBundle;
  sandbox: SandboxHandle;
  /** 回報本次執行期間消耗的 LLM Token 數量 */
  reportTokens(delta: number): void;
}

/** 對外開放接力寫作之沙盒資訊（供外部 Coding Agent 或人工使用） */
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

/** 領域無關的治理稽核事件 */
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

/** 查詢 Run 紀錄的通用過濾條件 */
export interface RunFilter {
  tenantId?: string;
  domain?: string;
  state?: string;
}

/** 查詢稽核事件的通用過濾條件 */
export interface AuditFilter {
  runId?: string;
  tenantId?: string;
  domain?: string;
}

/** 外部注入的 Coding Agent（或模擬執行器）函式簽名 */
export type AgentExecutor = (ctx: AgentExecutionContext) => Promise<void>;

/** 任務執行模式 */
export type RunMode = 'agent' | 'recipe_replay';

/** 單次任務的完整生命週期紀錄 */
export interface RunRecord<TSnapshot = unknown, TCommitMeta = Record<string, unknown>> {
  runId: string;
  domain: string;
  goal: string;
  actor: ActorContext;
  mode: RunMode;
  recipeId?: string;
  /** 本次消耗的 LLM Token 數（0-Token Recipe Replay 必為 0） */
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
