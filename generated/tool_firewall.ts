// 由 alang 自動產生，請勿手動修改。
// 來源：tool_firewall.alang（module state_loop_tool_firewall）
// 此檔已通過 alang 靜態檢查與形式化驗證；零外部依賴。

const codePoints = (s: string): number => Array.from(s).length;

function isIsoDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000-')) return false;
  const d = new Date(value + 'T00:00:00Z');
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === value;
}

function dateDiff(a: string, b: string): number {
  return Math.round((Date.parse(a + 'T00:00:00Z') - Date.parse(b + 'T00:00:00Z')) / 86_400_000);
}

export type RuleResult = { ok: true } | { ok: false; errors: string[] };

// ---------- rule tool_call_firewall_gate ----------
export interface ToolCallFirewallGateInput {
  schema_valid: boolean;
  taint_boundary_clean: boolean;
  idempotency_key_present: boolean;
  within_value_cap: boolean;
  requires_approval: boolean;
  human_approved: boolean;
  is_blocked_path: boolean;
}

export function check_tool_call_firewall_gate(input: ToolCallFirewallGateInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.schema_valid !== 'boolean') errors.push("schema_valid:not_boolean");
  if (typeof input.taint_boundary_clean !== 'boolean') errors.push("taint_boundary_clean:not_boolean");
  if (typeof input.idempotency_key_present !== 'boolean') errors.push("idempotency_key_present:not_boolean");
  if (typeof input.within_value_cap !== 'boolean') errors.push("within_value_cap:not_boolean");
  if (typeof input.requires_approval !== 'boolean') errors.push("requires_approval:not_boolean");
  if (typeof input.human_approved !== 'boolean') errors.push("human_approved:not_boolean");
  if (typeof input.is_blocked_path !== 'boolean') errors.push("is_blocked_path:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.schema_valid === true)) errors.push("E_TOOL_SCHEMA_INVALID");
  if (!(input.taint_boundary_clean === true)) errors.push("E_TAINT_BOUNDARY_VIOLATION");
  if (!(input.idempotency_key_present === true)) errors.push("E_IDEMPOTENCY_KEY_REQUIRED");
  if (!(input.within_value_cap === true)) errors.push("E_VALUE_CAP_EXCEEDED");
  if (!(!input.requires_approval || input.human_approved)) errors.push("E_HUMAN_APPROVAL_REQUIRED");
  if (!(input.is_blocked_path === false)) errors.push("E_BLOCKED_PATH");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule agent_hook_exec_gate ----------
export interface AgentHookExecGateInput {
  path_inside_workspace: boolean;
  touches_secret_file: boolean;
  contains_dangerous_shell: boolean;
  requires_script_hash: boolean;
  script_sha256_verified: boolean;
}

export function check_agent_hook_exec_gate(input: AgentHookExecGateInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.path_inside_workspace !== 'boolean') errors.push("path_inside_workspace:not_boolean");
  if (typeof input.touches_secret_file !== 'boolean') errors.push("touches_secret_file:not_boolean");
  if (typeof input.contains_dangerous_shell !== 'boolean') errors.push("contains_dangerous_shell:not_boolean");
  if (typeof input.requires_script_hash !== 'boolean') errors.push("requires_script_hash:not_boolean");
  if (typeof input.script_sha256_verified !== 'boolean') errors.push("script_sha256_verified:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.path_inside_workspace === true)) errors.push("E_PATH_OUTSIDE_WORKSPACE");
  if (!(input.touches_secret_file === false)) errors.push("E_SECRET_FILE_ACCESS_DENIED");
  if (!(input.contains_dangerous_shell === false)) errors.push("E_DANGEROUS_SHELL_BLOCKED");
  if (!(!input.requires_script_hash || input.script_sha256_verified)) errors.push("E_SCRIPT_HASH_UNVERIFIED");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule effect_claim_gate ----------
export interface EffectClaimGateInput {
  has_previous_effect: boolean;
  same_input_as_previous: boolean;
  previous_confirmed_not_executed: boolean;
}

export function check_effect_claim_gate(input: EffectClaimGateInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.has_previous_effect !== 'boolean') errors.push("has_previous_effect:not_boolean");
  if (typeof input.same_input_as_previous !== 'boolean') errors.push("same_input_as_previous:not_boolean");
  if (typeof input.previous_confirmed_not_executed !== 'boolean') errors.push("previous_confirmed_not_executed:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!(!(input.has_previous_effect && (!input.previous_confirmed_not_executed)) || input.same_input_as_previous)) errors.push("E_IDEMPOTENCY_KEY_REUSED");
  if (!(!(input.has_previous_effect && input.same_input_as_previous) || input.previous_confirmed_not_executed)) errors.push("E_EFFECT_ALREADY_CLAIMED");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule effect_transition_gate ----------
export interface EffectTransitionGateInput {
  from: "pending" | "reconciling" | "failed_retryable" | "delivered" | "compensating" | "compensated";
  to: "pending" | "reconciling" | "failed_retryable" | "delivered" | "compensating" | "compensated";
  is_lease_holder: boolean;
  lease_alive: boolean;
  is_same_attempt: boolean;
  executor_reports_done: boolean;
  compensator_reports_done: boolean;
}

export function check_effect_transition_gate(input: EffectTransitionGateInput): RuleResult {
  const errors: string[] = [];
  if (!["pending", "reconciling", "failed_retryable", "delivered", "compensating", "compensated"].includes(input.from as string)) errors.push("from:not_in_enum");
  if (!["pending", "reconciling", "failed_retryable", "delivered", "compensating", "compensated"].includes(input.to as string)) errors.push("to:not_in_enum");
  if (typeof input.is_lease_holder !== 'boolean') errors.push("is_lease_holder:not_boolean");
  if (typeof input.lease_alive !== 'boolean') errors.push("lease_alive:not_boolean");
  if (typeof input.is_same_attempt !== 'boolean') errors.push("is_same_attempt:not_boolean");
  if (typeof input.executor_reports_done !== 'boolean') errors.push("executor_reports_done:not_boolean");
  if (typeof input.compensator_reports_done !== 'boolean') errors.push("compensator_reports_done:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!(!(input.from === "compensated"))) errors.push("E_EFFECT_TERMINAL");
  if (!(!(input.from === "delivered") || ((input.to === "compensating") || input.compensator_reports_done))) errors.push("E_EFFECT_ALREADY_DELIVERED");
  if (!(!(input.to === "compensating") || ((input.from === "delivered") || (input.from === "compensating")))) errors.push("E_COMPENSATE_BEFORE_DELIVERED");
  if (!(!(input.to === "compensated") || ((input.from === "compensating") || input.compensator_reports_done))) errors.push("E_COMPENSATED_WITHOUT_LOCK");
  if (!(!(input.from === "compensating") || ((input.to === "compensating") || (input.to === "compensated") || (input.to === "delivered")))) errors.push("E_COMPENSATING_CANNOT_RERUN");
  if (!(!((input.from === "compensating") && (input.to === "compensating")) || input.is_lease_holder)) errors.push("E_COMPENSATION_ALREADY_STARTED");
  if (!(!(input.to === "reconciling") || ((input.from === "pending") || (input.from === "reconciling")))) errors.push("E_NOTHING_TO_RECONCILE");
  if (!(!(input.lease_alive && (!input.is_lease_holder)) || (input.is_same_attempt && (input.executor_reports_done || input.compensator_reports_done)))) errors.push("E_EFFECT_IN_FLIGHT");
  if (!(!input.executor_reports_done || (input.is_same_attempt && (input.to === "delivered") && (!(input.from === "compensating"))))) errors.push("E_STALE_EXECUTOR");
  if (!(!input.compensator_reports_done || (input.is_same_attempt && (input.to === "compensated") && ((input.from === "compensating") || (input.from === "delivered"))))) errors.push("E_STALE_COMPENSATOR");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule effect_approval_gate ----------
export interface EffectApprovalGateInput {
  same_tenant_and_domain: boolean;
  same_tool: boolean;
  draft_is_staged: boolean;
  approver_authenticated: boolean;
  approver_is_requester: boolean;
}

export function check_effect_approval_gate(input: EffectApprovalGateInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.same_tenant_and_domain !== 'boolean') errors.push("same_tenant_and_domain:not_boolean");
  if (typeof input.same_tool !== 'boolean') errors.push("same_tool:not_boolean");
  if (typeof input.draft_is_staged !== 'boolean') errors.push("draft_is_staged:not_boolean");
  if (typeof input.approver_authenticated !== 'boolean') errors.push("approver_authenticated:not_boolean");
  if (typeof input.approver_is_requester !== 'boolean') errors.push("approver_is_requester:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!input.same_tenant_and_domain) errors.push("E_DRAFT_OUT_OF_SCOPE");
  if (!input.same_tool) errors.push("E_DRAFT_OTHER_TOOL");
  if (!input.draft_is_staged) errors.push("E_DRAFT_NOT_STAGED");
  if (!input.approver_authenticated) errors.push("E_APPROVER_NOT_AUTHENTICATED");
  if (!(!input.approver_is_requester)) errors.push("E_SELF_APPROVAL_FORBIDDEN");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule effect_resolution_gate ----------
export interface EffectResolutionGateInput {
  status: "pending" | "reconciling" | "failed_retryable" | "delivered" | "compensating" | "compensated";
  outcome: "executed" | "not_executed" | "compensated" | "not_compensated";
  lease_alive: boolean;
  resolver_authenticated: boolean;
  reason_present: boolean;
}

export function check_effect_resolution_gate(input: EffectResolutionGateInput): RuleResult {
  const errors: string[] = [];
  if (!["pending", "reconciling", "failed_retryable", "delivered", "compensating", "compensated"].includes(input.status as string)) errors.push("status:not_in_enum");
  if (!["executed", "not_executed", "compensated", "not_compensated"].includes(input.outcome as string)) errors.push("outcome:not_in_enum");
  if (typeof input.lease_alive !== 'boolean') errors.push("lease_alive:not_boolean");
  if (typeof input.resolver_authenticated !== 'boolean') errors.push("resolver_authenticated:not_boolean");
  if (typeof input.reason_present !== 'boolean') errors.push("reason_present:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!input.resolver_authenticated) errors.push("E_APPROVER_NOT_AUTHENTICATED");
  if (!input.reason_present) errors.push("E_RESOLUTION_REASON_REQUIRED");
  if (!(!input.lease_alive)) errors.push("E_EFFECT_IN_FLIGHT");
  if (!((input.status === "pending") || (input.status === "reconciling") || (input.status === "compensating"))) errors.push("E_EFFECT_NOT_UNRESOLVED");
  if (!(!(input.status === "compensating") || ((input.outcome === "compensated") || (input.outcome === "not_compensated")))) errors.push("E_OUTCOME_MUST_DESCRIBE_COMPENSATION");
  if (!(!((input.status === "pending") || (input.status === "reconciling")) || ((input.outcome === "executed") || (input.outcome === "not_executed")))) errors.push("E_OUTCOME_MUST_DESCRIBE_EXECUTION");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule legacy_answer_gate ----------
export interface LegacyAnswerGateInput {
  answer: "assign_key" | "separate_request" | "retire_legacy";
  is_keyless_legacy: boolean;
  resolver_authenticated: boolean;
  reason_present: boolean;
  request_key_present: boolean;
  request_key_in_use: boolean;
}

export function check_legacy_answer_gate(input: LegacyAnswerGateInput): RuleResult {
  const errors: string[] = [];
  if (!["assign_key", "separate_request", "retire_legacy"].includes(input.answer as string)) errors.push("answer:not_in_enum");
  if (typeof input.is_keyless_legacy !== 'boolean') errors.push("is_keyless_legacy:not_boolean");
  if (typeof input.resolver_authenticated !== 'boolean') errors.push("resolver_authenticated:not_boolean");
  if (typeof input.reason_present !== 'boolean') errors.push("reason_present:not_boolean");
  if (typeof input.request_key_present !== 'boolean') errors.push("request_key_present:not_boolean");
  if (typeof input.request_key_in_use !== 'boolean') errors.push("request_key_in_use:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!input.resolver_authenticated) errors.push("E_APPROVER_NOT_AUTHENTICATED");
  if (!input.reason_present) errors.push("E_RESOLUTION_REASON_REQUIRED");
  if (!input.is_keyless_legacy) errors.push("E_LEGACY_EFFECT_EXPECTED");
  if (!(input.request_key_present || (input.answer === "retire_legacy"))) errors.push("E_IDEMPOTENCY_KEY_REQUIRED");
  if (!(!input.request_key_in_use || (input.answer === "retire_legacy"))) errors.push("E_IDEMPOTENCY_KEY_REUSED");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}
