// 由 alang 自動產生，請勿手動修改。
// 來源：run_lifecycle.alang（module state_loop_lifecycle）
// 此檔已通過 alang 靜態檢查與形式化驗證；零外部依賴。

const codePoints = (s: string): number => Array.from(s).length;

function isIsoDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(value + 'T00:00:00Z');
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === value;
}

function dateDiff(a: string, b: string): number {
  return Math.round((Date.parse(a + 'T00:00:00Z') - Date.parse(b + 'T00:00:00Z')) / 86_400_000);
}

export type RuleResult = { ok: true } | { ok: false; errors: string[] };

// ---------- rule verify_gate_rule ----------
export interface VerifyGateRuleInput {
  verify_passed: boolean;
  error_count: number;
  attempt: number;
  max_attempts: number;
}

export function check_verify_gate_rule(input: VerifyGateRuleInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.verify_passed !== 'boolean') errors.push("verify_passed:not_boolean");
  if (typeof input.error_count !== 'number' || !Number.isInteger(input.error_count)) errors.push("error_count:not_integer");
  else if (input.error_count < 0 || input.error_count > 1000) errors.push("error_count:out_of_range");
  if (typeof input.attempt !== 'number' || !Number.isInteger(input.attempt)) errors.push("attempt:not_integer");
  else if (input.attempt < 1 || input.attempt > 10) errors.push("attempt:out_of_range");
  if (typeof input.max_attempts !== 'number' || !Number.isInteger(input.max_attempts)) errors.push("max_attempts:not_integer");
  else if (input.max_attempts < 1 || input.max_attempts > 10) errors.push("max_attempts:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.verify_passed === true)) errors.push("verify_not_passed");
  if (!(input.error_count === 0)) errors.push("validation_errors_present");
  if (!(input.attempt <= input.max_attempts)) errors.push("verify_retry_budget_exceeded");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule commit_policy_rule ----------
export interface CommitPolicyRuleInput {
  has_write_permission: boolean;
  requires_human_approval: boolean;
  human_approved: boolean;
  base_version: number;
  draft_version: number;
}

export function check_commit_policy_rule(input: CommitPolicyRuleInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.has_write_permission !== 'boolean') errors.push("has_write_permission:not_boolean");
  if (typeof input.requires_human_approval !== 'boolean') errors.push("requires_human_approval:not_boolean");
  if (typeof input.human_approved !== 'boolean') errors.push("human_approved:not_boolean");
  if (typeof input.base_version !== 'number' || !Number.isInteger(input.base_version)) errors.push("base_version:not_integer");
  else if (input.base_version < 0 || input.base_version > 1000000) errors.push("base_version:out_of_range");
  if (typeof input.draft_version !== 'number' || !Number.isInteger(input.draft_version)) errors.push("draft_version:not_integer");
  else if (input.draft_version < 0 || input.draft_version > 1000000) errors.push("draft_version:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.has_write_permission === true)) errors.push("rbac_write_denied");
  if (!(!input.requires_human_approval || input.human_approved)) errors.push("human_approval_required");
  if (!(input.draft_version > input.base_version)) errors.push("stale_draft_version");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule rollback_policy_rule ----------
export interface RollbackPolicyRuleInput {
  has_write_permission: boolean;
  current_version: number;
  target_version: number;
}

export function check_rollback_policy_rule(input: RollbackPolicyRuleInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.has_write_permission !== 'boolean') errors.push("has_write_permission:not_boolean");
  if (typeof input.current_version !== 'number' || !Number.isInteger(input.current_version)) errors.push("current_version:not_integer");
  else if (input.current_version < 0 || input.current_version > 1000000) errors.push("current_version:out_of_range");
  if (typeof input.target_version !== 'number' || !Number.isInteger(input.target_version)) errors.push("target_version:not_integer");
  else if (input.target_version < 0 || input.target_version > 1000000) errors.push("target_version:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.has_write_permission === true)) errors.push("rbac_rollback_denied");
  if (!(input.target_version < input.current_version)) errors.push("rollback_target_not_older");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- flow run_lifecycle ----------
export type RunLifecycleState = "queued" | "running" | "validated" | "staged_draft" | "committed" | "rolled_back" | "failed" | "rejected";

export interface RunLifecycleContext {
  state: RunLifecycleState;
  passedGates: string[];
  passedRules: string[];
  loopCounts: Record<string, number>;
  history: { from: RunLifecycleState; to: RunLifecycleState; action: string; effects: string[] }[];
}

interface RunLifecycleEdge {
  from: RunLifecycleState;
  to: RunLifecycleState;
  action: string;
  passes: string[];
  clearsGates: string[];
  clearsRules: string[];
  effects: string[];
  requiresRules: string[];
  usesBudgets: string[];
  maxLoops: number | null;
}

const RUN_LIFECYCLE_EDGES: RunLifecycleEdge[] = [
  {"action":"start","clearsGates":[],"clearsRules":[],"effects":[],"from":"queued","maxLoops":null,"passes":[],"requiresRules":[],"to":"running","usesBudgets":[]},
  {"action":"retry_verify","clearsGates":[],"clearsRules":[],"effects":[],"from":"running","maxLoops":5,"passes":[],"requiresRules":[],"to":"running","usesBudgets":[]},
  {"action":"verify_pass","clearsGates":[],"clearsRules":[],"effects":[],"from":"running","maxLoops":null,"passes":["deterministic_validate"],"requiresRules":["verify_gate_rule"],"to":"validated","usesBudgets":[]},
  {"action":"fail_run","clearsGates":[],"clearsRules":[],"effects":[],"from":"running","maxLoops":null,"passes":[],"requiresRules":[],"to":"failed","usesBudgets":[]},
  {"action":"stage_draft","clearsGates":[],"clearsRules":[],"effects":["stage_draft"],"from":"validated","maxLoops":null,"passes":["draft_staged"],"requiresRules":[],"to":"staged_draft","usesBudgets":[]},
  {"action":"revise_draft","clearsGates":["deterministic_validate","draft_staged"],"clearsRules":["verify_gate_rule"],"effects":[],"from":"staged_draft","maxLoops":3,"passes":[],"requiresRules":[],"to":"running","usesBudgets":[]},
  {"action":"reject_draft","clearsGates":[],"clearsRules":[],"effects":[],"from":"staged_draft","maxLoops":null,"passes":[],"requiresRules":[],"to":"rejected","usesBudgets":[]},
  {"action":"commit","clearsGates":[],"clearsRules":[],"effects":["commit_state"],"from":"staged_draft","maxLoops":null,"passes":["approval_gate"],"requiresRules":["commit_policy_rule"],"to":"committed","usesBudgets":[]},
  {"action":"rollback","clearsGates":[],"clearsRules":[],"effects":["rollback_state"],"from":"committed","maxLoops":null,"passes":[],"requiresRules":["rollback_policy_rule"],"to":"rolled_back","usesBudgets":[]},
];

const RUN_LIFECYCLE_BUDGETS: Record<string, number> = {};
const RUN_LIFECYCLE_EFFECT_GATES: Record<string, string[]> = {"commit_state":["deterministic_validate","draft_staged","approval_gate"],"rollback_state":["draft_staged"],"stage_draft":["deterministic_validate"]};
const RUN_LIFECYCLE_EFFECT_RULES: Record<string, string[]> = {"commit_state":["verify_gate_rule","commit_policy_rule"],"rollback_state":["rollback_policy_rule"],"stage_draft":["verify_gate_rule"]};
const RUN_LIFECYCLE_RULE_CHECKERS: Record<string, (input: never) => { ok: boolean; errors?: string[] }> = {
  "verify_gate_rule": check_verify_gate_rule as (input: never) => { ok: boolean; errors?: string[] },
  "commit_policy_rule": check_commit_policy_rule as (input: never) => { ok: boolean; errors?: string[] },
  "rollback_policy_rule": check_rollback_policy_rule as (input: never) => { ok: boolean; errors?: string[] },
};

export type RunLifecycleStep = { ok: true; ctx: RunLifecycleContext; effects: string[] } | { ok: false; error: string; ruleErrors?: string[] };

export function create_run_lifecycle(): RunLifecycleContext {
  return { state: "queued", passedGates: [], passedRules: [], loopCounts: {}, history: [] };
}

export function step_run_lifecycle(ctx: RunLifecycleContext, action: string, ruleInputs?: Record<string, unknown>): RunLifecycleStep {
  const edge = RUN_LIFECYCLE_EDGES.find((e) => e.from === ctx.state && e.action === action);
  if (!edge) return { ok: false, error: 'illegal_transition' };
  const key = edge.from + '->' + edge.to + ':' + edge.action;
  const used = ctx.loopCounts[key] ?? 0;
  if (edge.maxLoops !== null && used >= edge.maxLoops) return { ok: false, error: 'loop_limit_exceeded' };
  for (const b of edge.usesBudgets) {
    if ((ctx.loopCounts['budget:' + b] ?? 0) >= (RUN_LIFECYCLE_BUDGETS[b] ?? 0)) return { ok: false, error: 'loop_limit_exceeded' };
  }
  for (const rn of edge.requiresRules) {
    const fn = RUN_LIFECYCLE_RULE_CHECKERS[rn];
    const raw = ruleInputs?.[rn];
    if (!fn || raw === null || typeof raw !== 'object') return { ok: false, error: 'rule_failed:' + rn, ruleErrors: ['missing_rule_input'] };
    const res = fn(raw as never);
    if (!res.ok) return { ok: false, error: 'rule_failed:' + rn, ruleErrors: res.errors ?? [] };
  }
  const clearedGates = new Set(edge.clearsGates);
  const clearedRules = new Set(edge.clearsRules);
  const gates = Array.from(new Set([...ctx.passedGates.filter((g) => !clearedGates.has(g)), ...edge.passes]));
  const rules = Array.from(new Set([...ctx.passedRules.filter((r) => !clearedRules.has(r)), ...edge.requiresRules]));
  for (const effect of edge.effects) {
    for (const gate of RUN_LIFECYCLE_EFFECT_GATES[effect] ?? []) {
      if (!gates.includes(gate)) return { ok: false, error: 'gate_missing:' + gate };
    }
    for (const rn of RUN_LIFECYCLE_EFFECT_RULES[effect] ?? []) {
      if (!rules.includes(rn)) return { ok: false, error: 'rule_missing:' + rn };
    }
  }
  const nextLoops: Record<string, number> = { ...ctx.loopCounts, [key]: used + 1 };
  for (const b of edge.usesBudgets) nextLoops['budget:' + b] = (ctx.loopCounts['budget:' + b] ?? 0) + 1;
  return {
    ok: true,
    ctx: {
      state: edge.to,
      passedGates: gates,
      passedRules: rules,
      loopCounts: nextLoops,
      history: [...ctx.history, { from: edge.from, to: edge.to, action: edge.action, effects: edge.effects }],
    },
    effects: edge.effects,
  };
}
