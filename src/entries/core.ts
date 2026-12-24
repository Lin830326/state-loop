// ============================================================================
// state-loop 精簡高訊號核心入口（Subpath: "state-loop"）
// 專注於 95% 開發者第一天需要的能力：開箱防護工廠、交易核心、SQLite 多進程驅動、
// 工具防火牆、CaMeL 汙點隔離、0-Token 動作結晶與跨會話 VeteranLesson。
// ============================================================================
export {
  StateKernel,
  StaleTransactionError,
  FlowTransitionError,
  TransactionDecisionError,
  type StateKernelOptions,
} from '../kernel/kernel.ts';
export {
  createGuardedKernel,
  createDeclarativeRuleValidator,
  inferFieldLabelsFromSampleState,
  emitAlangSpecFromDeclarativeRule,
  DEFAULT_UNTRUSTED_KEY_PATTERNS,
} from '../kernel/presets.ts';
export type {
  CreateGuardedKernelOptions,
  DeclarativeRuleSpec,
  GuardPresetName,
  GuardedKernelBundle,
} from '../kernel/presets.ts';
export { SqliteStateDriver, type SqliteStateDriverOptions } from '../kernel/sqlite-driver.ts';
export {
  LedgerMigrationError,
  SqliteKernelStore,
  InMemoryKernelStore,
  computeCodeDigest,
  ActionIntegrityError,
  ToolIntegrityError,
  type KernelStore,
} from '../kernel/store.ts';
export {
  InMemoryStateDriver,
  RemoteVersionConflictError,
  type StateDriver,
  type StateSnapshot,
  type StateCommitMeta,
  type StateValidator,
  type KernelTransaction,
  type VeteranLesson,
  type CrystallizedAction,
  type OutboxEffectRecord,
} from '../kernel/types.ts';
export {
  createToolFirewall,
  guardTool,
  isPathWithinRoot,
  isSensitiveSecretFile,
  ToolFirewallConfigError,
  type ToolFirewall,
  type GuardToolOptions,
  type GuardToolResult,
  type GuardedToolHandle,
  type ToolInputSchema,
  type OpaqueUntrustedValue,
  type CreateToolFirewallOptions,
  type ResolveEffectRequest,
  type UnresolvedEffect,
} from '../firewall/tool-firewall.ts';
export {
  UntrustedPayloadVault,
  sanitizeStateForPrivilegedPlanner,
  runQuarantinedExtraction,
} from '../kernel/dual-llm.ts';
export {
  executeIsolatedTransform,
  probeSandboxCoexistence,
  RuntimeSecurityError,
  type SandboxFallbackMode,
  type SandboxCompatibilityReport,
} from '../kernel/runtime.ts';
export { createOpenAICompatiblePlanner } from '../kernel/planner.ts';
export type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
