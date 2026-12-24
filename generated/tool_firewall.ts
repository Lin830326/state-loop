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
