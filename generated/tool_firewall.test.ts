// 由 alang --emit-tests 自動產生，請勿手動修改。
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as mod from "./tool_firewall.ts";

// ---------- tool_call_firewall_gate ----------
test("tool_call_firewall_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":false,"idempotency_key_present":true,"is_blocked_path":false,"requires_approval":false,"schema_valid":true,"taint_boundary_clean":true,"within_value_cap":true});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("tool_call_firewall_gate：Z3 反例觸發錯誤碼 E_BLOCKED_PATH", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":true,"idempotency_key_present":true,"is_blocked_path":true,"requires_approval":false,"schema_valid":true,"taint_boundary_clean":true,"within_value_cap":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_BLOCKED_PATH"), JSON.stringify(res));
});

test("tool_call_firewall_gate：Z3 反例觸發錯誤碼 E_HUMAN_APPROVAL_REQUIRED", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":false,"idempotency_key_present":true,"is_blocked_path":false,"requires_approval":true,"schema_valid":true,"taint_boundary_clean":true,"within_value_cap":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_HUMAN_APPROVAL_REQUIRED"), JSON.stringify(res));
});

test("tool_call_firewall_gate：Z3 反例觸發錯誤碼 E_IDEMPOTENCY_KEY_REQUIRED", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":false,"idempotency_key_present":false,"is_blocked_path":false,"requires_approval":false,"schema_valid":true,"taint_boundary_clean":true,"within_value_cap":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_IDEMPOTENCY_KEY_REQUIRED"), JSON.stringify(res));
});

test("tool_call_firewall_gate：Z3 反例觸發錯誤碼 E_TAINT_BOUNDARY_VIOLATION", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":false,"idempotency_key_present":true,"is_blocked_path":false,"requires_approval":false,"schema_valid":true,"taint_boundary_clean":false,"within_value_cap":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_TAINT_BOUNDARY_VIOLATION"), JSON.stringify(res));
});

test("tool_call_firewall_gate：Z3 反例觸發錯誤碼 E_TOOL_SCHEMA_INVALID", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":false,"idempotency_key_present":true,"is_blocked_path":false,"requires_approval":false,"schema_valid":false,"taint_boundary_clean":true,"within_value_cap":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_TOOL_SCHEMA_INVALID"), JSON.stringify(res));
});

test("tool_call_firewall_gate：Z3 反例觸發錯誤碼 E_VALUE_CAP_EXCEEDED", () => {
  const res = mod.check_tool_call_firewall_gate({"human_approved":false,"idempotency_key_present":true,"is_blocked_path":false,"requires_approval":false,"schema_valid":true,"taint_boundary_clean":true,"within_value_cap":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_VALUE_CAP_EXCEEDED"), JSON.stringify(res));
});

// ---------- agent_hook_exec_gate ----------
test("agent_hook_exec_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_agent_hook_exec_gate({"contains_dangerous_shell":false,"path_inside_workspace":true,"requires_script_hash":false,"script_sha256_verified":false,"touches_secret_file":false});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("agent_hook_exec_gate：Z3 反例觸發錯誤碼 E_DANGEROUS_SHELL_BLOCKED", () => {
  const res = mod.check_agent_hook_exec_gate({"contains_dangerous_shell":true,"path_inside_workspace":true,"requires_script_hash":false,"script_sha256_verified":false,"touches_secret_file":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_DANGEROUS_SHELL_BLOCKED"), JSON.stringify(res));
});

test("agent_hook_exec_gate：Z3 反例觸發錯誤碼 E_PATH_OUTSIDE_WORKSPACE", () => {
  const res = mod.check_agent_hook_exec_gate({"contains_dangerous_shell":false,"path_inside_workspace":false,"requires_script_hash":false,"script_sha256_verified":false,"touches_secret_file":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_PATH_OUTSIDE_WORKSPACE"), JSON.stringify(res));
});

test("agent_hook_exec_gate：Z3 反例觸發錯誤碼 E_SCRIPT_HASH_UNVERIFIED", () => {
  const res = mod.check_agent_hook_exec_gate({"contains_dangerous_shell":false,"path_inside_workspace":true,"requires_script_hash":true,"script_sha256_verified":false,"touches_secret_file":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_SCRIPT_HASH_UNVERIFIED"), JSON.stringify(res));
});

test("agent_hook_exec_gate：Z3 反例觸發錯誤碼 E_SECRET_FILE_ACCESS_DENIED", () => {
  const res = mod.check_agent_hook_exec_gate({"contains_dangerous_shell":false,"path_inside_workspace":true,"requires_script_hash":false,"script_sha256_verified":false,"touches_secret_file":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_SECRET_FILE_ACCESS_DENIED"), JSON.stringify(res));
});

// ---------- effect_claim_gate ----------
test("effect_claim_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_effect_claim_gate({"has_previous_effect":false,"previous_confirmed_not_executed":false,"same_input_as_previous":false});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("effect_claim_gate：Z3 反例觸發錯誤碼 E_EFFECT_ALREADY_CLAIMED", () => {
  const res = mod.check_effect_claim_gate({"has_previous_effect":true,"previous_confirmed_not_executed":false,"same_input_as_previous":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_EFFECT_ALREADY_CLAIMED"), JSON.stringify(res));
});

test("effect_claim_gate：Z3 反例觸發錯誤碼 E_IDEMPOTENCY_KEY_REUSED", () => {
  const res = mod.check_effect_claim_gate({"has_previous_effect":true,"previous_confirmed_not_executed":false,"same_input_as_previous":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_IDEMPOTENCY_KEY_REUSED"), JSON.stringify(res));
});

// ---------- effect_transition_gate ----------
test("effect_transition_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"compensating","is_lease_holder":false,"is_same_attempt":true,"lease_alive":false,"to":"compensated"});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_COMPENSATED_WITHOUT_LOCK", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"failed_retryable","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"compensated"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_COMPENSATED_WITHOUT_LOCK"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_COMPENSATE_BEFORE_DELIVERED", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"failed_retryable","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"compensating"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_COMPENSATE_BEFORE_DELIVERED"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_COMPENSATING_CANNOT_RERUN", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"compensating","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"pending"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_COMPENSATING_CANNOT_RERUN"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_COMPENSATION_ALREADY_STARTED", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"compensating","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"compensating"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_COMPENSATION_ALREADY_STARTED"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_EFFECT_ALREADY_DELIVERED", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"delivered","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"pending"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_EFFECT_ALREADY_DELIVERED"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_EFFECT_IN_FLIGHT", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"reconciling","is_lease_holder":false,"is_same_attempt":false,"lease_alive":true,"to":"reconciling"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_EFFECT_IN_FLIGHT"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_EFFECT_TERMINAL", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"compensated","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"pending"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_EFFECT_TERMINAL"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_NOTHING_TO_RECONCILE", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":false,"from":"failed_retryable","is_lease_holder":false,"is_same_attempt":false,"lease_alive":false,"to":"reconciling"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_NOTHING_TO_RECONCILE"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_STALE_COMPENSATOR", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":true,"executor_reports_done":false,"from":"reconciling","is_lease_holder":true,"is_same_attempt":false,"lease_alive":false,"to":"reconciling"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_STALE_COMPENSATOR"), JSON.stringify(res));
});

test("effect_transition_gate：Z3 反例觸發錯誤碼 E_STALE_EXECUTOR", () => {
  const res = mod.check_effect_transition_gate({"compensator_reports_done":false,"executor_reports_done":true,"from":"reconciling","is_lease_holder":true,"is_same_attempt":false,"lease_alive":false,"to":"reconciling"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_STALE_EXECUTOR"), JSON.stringify(res));
});

// ---------- effect_approval_gate ----------
test("effect_approval_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_effect_approval_gate({"approver_authenticated":true,"approver_is_requester":false,"draft_is_staged":true,"same_tenant_and_domain":true,"same_tool":true});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("effect_approval_gate：Z3 反例觸發錯誤碼 E_APPROVER_NOT_AUTHENTICATED", () => {
  const res = mod.check_effect_approval_gate({"approver_authenticated":false,"approver_is_requester":false,"draft_is_staged":true,"same_tenant_and_domain":true,"same_tool":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_APPROVER_NOT_AUTHENTICATED"), JSON.stringify(res));
});

test("effect_approval_gate：Z3 反例觸發錯誤碼 E_DRAFT_NOT_STAGED", () => {
  const res = mod.check_effect_approval_gate({"approver_authenticated":true,"approver_is_requester":false,"draft_is_staged":false,"same_tenant_and_domain":true,"same_tool":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_DRAFT_NOT_STAGED"), JSON.stringify(res));
});

test("effect_approval_gate：Z3 反例觸發錯誤碼 E_DRAFT_OTHER_TOOL", () => {
  const res = mod.check_effect_approval_gate({"approver_authenticated":true,"approver_is_requester":false,"draft_is_staged":true,"same_tenant_and_domain":true,"same_tool":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_DRAFT_OTHER_TOOL"), JSON.stringify(res));
});

test("effect_approval_gate：Z3 反例觸發錯誤碼 E_DRAFT_OUT_OF_SCOPE", () => {
  const res = mod.check_effect_approval_gate({"approver_authenticated":true,"approver_is_requester":false,"draft_is_staged":true,"same_tenant_and_domain":false,"same_tool":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_DRAFT_OUT_OF_SCOPE"), JSON.stringify(res));
});

test("effect_approval_gate：Z3 反例觸發錯誤碼 E_SELF_APPROVAL_FORBIDDEN", () => {
  const res = mod.check_effect_approval_gate({"approver_authenticated":true,"approver_is_requester":true,"draft_is_staged":true,"same_tenant_and_domain":true,"same_tool":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_SELF_APPROVAL_FORBIDDEN"), JSON.stringify(res));
});

// ---------- effect_resolution_gate ----------
test("effect_resolution_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":false,"outcome":"compensated","reason_present":true,"resolver_authenticated":true,"status":"compensating"});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("effect_resolution_gate：Z3 反例觸發錯誤碼 E_APPROVER_NOT_AUTHENTICATED", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":false,"outcome":"compensated","reason_present":true,"resolver_authenticated":false,"status":"compensating"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_APPROVER_NOT_AUTHENTICATED"), JSON.stringify(res));
});

test("effect_resolution_gate：Z3 反例觸發錯誤碼 E_EFFECT_IN_FLIGHT", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":true,"outcome":"compensated","reason_present":true,"resolver_authenticated":true,"status":"compensating"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_EFFECT_IN_FLIGHT"), JSON.stringify(res));
});

test("effect_resolution_gate：Z3 反例觸發錯誤碼 E_EFFECT_NOT_UNRESOLVED", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":false,"outcome":"compensated","reason_present":true,"resolver_authenticated":true,"status":"failed_retryable"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_EFFECT_NOT_UNRESOLVED"), JSON.stringify(res));
});

test("effect_resolution_gate：Z3 反例觸發錯誤碼 E_OUTCOME_MUST_DESCRIBE_COMPENSATION", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":false,"outcome":"executed","reason_present":true,"resolver_authenticated":true,"status":"compensating"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_OUTCOME_MUST_DESCRIBE_COMPENSATION"), JSON.stringify(res));
});

test("effect_resolution_gate：Z3 反例觸發錯誤碼 E_OUTCOME_MUST_DESCRIBE_EXECUTION", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":false,"outcome":"compensated","reason_present":true,"resolver_authenticated":true,"status":"reconciling"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_OUTCOME_MUST_DESCRIBE_EXECUTION"), JSON.stringify(res));
});

test("effect_resolution_gate：Z3 反例觸發錯誤碼 E_RESOLUTION_REASON_REQUIRED", () => {
  const res = mod.check_effect_resolution_gate({"lease_alive":false,"outcome":"compensated","reason_present":false,"resolver_authenticated":true,"status":"compensating"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RESOLUTION_REASON_REQUIRED"), JSON.stringify(res));
});

// ---------- legacy_answer_gate ----------
test("legacy_answer_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_legacy_answer_gate({"answer":"retire_legacy","is_keyless_legacy":true,"reason_present":true,"request_key_in_use":false,"request_key_present":false,"resolver_authenticated":true});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("legacy_answer_gate：Z3 反例觸發錯誤碼 E_APPROVER_NOT_AUTHENTICATED", () => {
  const res = mod.check_legacy_answer_gate({"answer":"retire_legacy","is_keyless_legacy":true,"reason_present":true,"request_key_in_use":false,"request_key_present":false,"resolver_authenticated":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_APPROVER_NOT_AUTHENTICATED"), JSON.stringify(res));
});

test("legacy_answer_gate：Z3 反例觸發錯誤碼 E_IDEMPOTENCY_KEY_REQUIRED", () => {
  const res = mod.check_legacy_answer_gate({"answer":"assign_key","is_keyless_legacy":true,"reason_present":true,"request_key_in_use":false,"request_key_present":false,"resolver_authenticated":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_IDEMPOTENCY_KEY_REQUIRED"), JSON.stringify(res));
});

test("legacy_answer_gate：Z3 反例觸發錯誤碼 E_IDEMPOTENCY_KEY_REUSED", () => {
  const res = mod.check_legacy_answer_gate({"answer":"assign_key","is_keyless_legacy":true,"reason_present":true,"request_key_in_use":true,"request_key_present":true,"resolver_authenticated":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_IDEMPOTENCY_KEY_REUSED"), JSON.stringify(res));
});

test("legacy_answer_gate：Z3 反例觸發錯誤碼 E_LEGACY_EFFECT_EXPECTED", () => {
  const res = mod.check_legacy_answer_gate({"answer":"retire_legacy","is_keyless_legacy":false,"reason_present":true,"request_key_in_use":false,"request_key_present":false,"resolver_authenticated":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_LEGACY_EFFECT_EXPECTED"), JSON.stringify(res));
});

test("legacy_answer_gate：Z3 反例觸發錯誤碼 E_RESOLUTION_REASON_REQUIRED", () => {
  const res = mod.check_legacy_answer_gate({"answer":"retire_legacy","is_keyless_legacy":true,"reason_present":false,"request_key_in_use":false,"request_key_present":false,"resolver_authenticated":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RESOLUTION_REASON_REQUIRED"), JSON.stringify(res));
});
