// ============================================================================
// state-loop core entry point (Subpath: "state-loop")
// Focused on day-1 capabilities needed by 95% of developers: out-of-the-box guard factory,
// transaction kernel, SQLite multi-process driver, tool firewall, CaMeL taint isolation,
// 0-token action crystallization, and cross-session VeteranLesson.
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
