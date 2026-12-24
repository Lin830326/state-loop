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
