// 由 alang 自動產生，請勿手動修改。
// 來源：run_lifecycle.alang（module state_loop_lifecycle）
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

const _DEC_STR_RE = /^-?\d+(?:\.\d+)?$/;
function toDecimal(value: unknown, scale: number): { ok: true; scaled: number } | { ok: false; reason: 'not_number' | 'bad_precision' | 'out_of_range' } {
  if (typeof value === 'string') {
    if (!_DEC_STR_RE.test(value)) return { ok: false, reason: 'not_number' };
    const neg = value.startsWith('-');
    const body = neg ? value.slice(1) : value;
    const dot = body.indexOf('.');
    const intPart = dot >= 0 ? body.slice(0, dot) : body;
    const fracPart = dot >= 0 ? body.slice(dot + 1) : '';
    const trimmedFrac = fracPart.replace(/0+$/, '');
    if (trimmedFrac.length > scale) return { ok: false, reason: 'bad_precision' };
    const trimmedInt = intPart.replace(/^0+/, '') || '0';
    if (trimmedInt.length > 30) return { ok: false, reason: 'out_of_range' };
    const digits = trimmedInt + trimmedFrac + '0'.repeat(scale - trimmedFrac.length);
    const bv = BigInt((neg && (trimmedInt !== '0' || trimmedFrac !== '')) ? ('-' + digits) : digits);
    if (bv < -9223372036854775808n || bv > 9223372036854775807n) return { ok: false, reason: 'out_of_range' };
    return { ok: true, scaled: Number(bv) };
  }
  if (typeof value !== 'number' || !Number.isFinite(value)) return { ok: false, reason: 'not_number' };
  const raw = value * 10 ** scale;
  const rounded = Math.round(raw);
  const tol = Math.max(1e-9, Math.abs(raw) * 1e-12);
  if (!Number.isFinite(raw) || Math.abs(raw - rounded) > tol) return { ok: false, reason: 'bad_precision' };
  if (!Number.isSafeInteger(rounded)) return { ok: false, reason: 'out_of_range' };
  return { ok: true, scaled: rounded };
}

function decScaled(value: unknown, scale: number): number {
  if (typeof value === 'string') {
    const r = toDecimal(value, scale);
    return r.ok ? r.scaled : 0;
  }
  return Math.round((value as number) * 10 ** scale);
}

const fromDecimal = (scaled: number, scale: number): number => Math.round(scaled) / 10 ** scale;

function alangAdd(a: number, b: number): number {
  const r = a + b;
  if (!Number.isSafeInteger(r)) throw new Error('E_INT64_OVERFLOW');
  return r;
}

function alangCheckQuorum(op: AlangOpinion, minB: number | bigint, maxU: number | bigint): true {
  if (BigInt(op.b) < BigInt(minB) || BigInt(op.u) > BigInt(maxU)) throw new Error('E_UNPROVEN_PROMOTION_GATE');
  return true;
}

function scaleMul(val: number, num: number, denom: number, mode: string): number {
  if (denom <= 0) throw new Error('E_INT64_OVERFLOW');
  const p = BigInt(Math.trunc(val)) * BigInt(Math.trunc(num));
  const d = BigInt(Math.trunc(denom));
  const r = ((p % d) + d) % d;
  let q = (p - r) / d;
  if (mode === 'round_ceil') {
    if (r !== 0n) q += 1n;
  } else if (mode === 'round_half_even') {
    const twoR = r * 2n;
    if (twoR > d) q += 1n;
    else if (twoR === d && (q & 1n) !== 0n) q += 1n;
  }
  if (q < -9223372036854775808n || q > 9223372036854775807n) throw new Error('E_INT64_OVERFLOW');
  return Number(q);
}

export interface AlangOpinion {
  b: number;
  d: number;
  u: number;
  a: number;
  ancestry?: number;
}

function isValidOpinion(v: unknown): v is AlangOpinion {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const o = v as Record<string, unknown>;
  const okInt = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 && x <= 1_000_000;
  if (!okInt(o.b) || !okInt(o.d) || !okInt(o.u) || !okInt(o.a)) return false;
  if (o.ancestry !== undefined && o.ancestry !== null) {
    const a = o.ancestry;
    if (!((typeof a === 'number' && Number.isSafeInteger(a) && a >= 0) || (typeof a === 'bigint' && a >= 0n))) return false;
  }
  return o.b + o.d + o.u === 1_000_000;
}

function withDefaultAncestry(o: AlangOpinion, slot: number): AlangOpinion {
  const anc = o.ancestry;
  if (anc !== undefined && anc !== null && anc !== 0) return { b: o.b, d: o.d, u: o.u, a: o.a, ancestry: anc };
  return { b: o.b, d: o.d, u: o.u, a: o.a, ancestry: 2 ** (slot % 53) };
}

function makeOpinion(b: number | bigint, d: number | bigint, u: number | bigint, a: number | bigint): AlangOpinion {
  const nb = Number(b), nd = Number(d), nu = Number(u), na = Number(a);
  const o: AlangOpinion = { b: nb, d: nd, u: nu, a: na };
  if (!isValidOpinion(o)) throw new Error('E_OPINION_SIMPLEX');
  return o;
}

export interface HandoffOffer {
  tx_ref: string;
  proposed_amount: number;
  fencing: number;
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
  if (typeof input.error_count !== 'number' || !Number.isSafeInteger(input.error_count)) errors.push("error_count:not_integer");
  else if (input.error_count < 0 || input.error_count > 1000) errors.push("error_count:out_of_range");
  if (typeof input.attempt !== 'number' || !Number.isSafeInteger(input.attempt)) errors.push("attempt:not_integer");
  else if (input.attempt < 1 || input.attempt > 10) errors.push("attempt:out_of_range");
  if (typeof input.max_attempts !== 'number' || !Number.isSafeInteger(input.max_attempts)) errors.push("max_attempts:not_integer");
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
  if (typeof input.base_version !== 'number' || !Number.isSafeInteger(input.base_version)) errors.push("base_version:not_integer");
  else if (input.base_version < 0 || input.base_version > 1000000) errors.push("base_version:out_of_range");
  if (typeof input.draft_version !== 'number' || !Number.isSafeInteger(input.draft_version)) errors.push("draft_version:not_integer");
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
  if (typeof input.current_version !== 'number' || !Number.isSafeInteger(input.current_version)) errors.push("current_version:not_integer");
  else if (input.current_version < 0 || input.current_version > 1000000) errors.push("current_version:out_of_range");
  if (typeof input.target_version !== 'number' || !Number.isSafeInteger(input.target_version)) errors.push("target_version:not_integer");
  else if (input.target_version < 0 || input.target_version > 1000000) errors.push("target_version:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.has_write_permission === true)) errors.push("rbac_rollback_denied");
  if (!(input.target_version < input.current_version)) errors.push("rollback_target_not_older");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule fenced_commit_policy_rule ----------
export interface FencedCommitPolicyRuleInput {
  has_write_permission: boolean;
  requires_human_approval: boolean;
  human_approved: boolean;
  base_version: number;
  draft_version: number;
  last_fencing: number;
  incoming_fencing: number;
}

export function check_fenced_commit_policy_rule(input: FencedCommitPolicyRuleInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.has_write_permission !== 'boolean') errors.push("has_write_permission:not_boolean");
  if (typeof input.requires_human_approval !== 'boolean') errors.push("requires_human_approval:not_boolean");
  if (typeof input.human_approved !== 'boolean') errors.push("human_approved:not_boolean");
  if (typeof input.base_version !== 'number' || !Number.isSafeInteger(input.base_version)) errors.push("base_version:not_integer");
  else if (input.base_version < 0 || input.base_version > 1000000) errors.push("base_version:out_of_range");
  if (typeof input.draft_version !== 'number' || !Number.isSafeInteger(input.draft_version)) errors.push("draft_version:not_integer");
  else if (input.draft_version < 0 || input.draft_version > 1000000) errors.push("draft_version:out_of_range");
  if (typeof input.last_fencing !== 'number' || !Number.isSafeInteger(input.last_fencing)) errors.push("last_fencing:not_integer");
  else if (input.last_fencing < 0 || input.last_fencing > 1000000000) errors.push("last_fencing:out_of_range");
  if (typeof input.incoming_fencing !== 'number' || !Number.isSafeInteger(input.incoming_fencing)) errors.push("incoming_fencing:not_integer");
  else if (input.incoming_fencing < 0 || input.incoming_fencing > 1000000000) errors.push("incoming_fencing:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.has_write_permission === true)) errors.push("rbac_write_denied");
  if (!(!input.requires_human_approval || input.human_approved)) errors.push("human_approval_required");
  try {
    if (!(input.draft_version === alangAdd(input.base_version, 1))) errors.push("non_sequential_draft_version");
  } catch (_e) {
    errors.push(_e instanceof Error ? _e.message : String(_e));
  }
  if (!(input.incoming_fencing > input.last_fencing)) errors.push("stale_fencing_token");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule fenced_rollback_policy_rule ----------
export interface FencedRollbackPolicyRuleInput {
  has_write_permission: boolean;
  current_version: number;
  target_version: number;
  last_fencing: number;
  incoming_fencing: number;
}

export function check_fenced_rollback_policy_rule(input: FencedRollbackPolicyRuleInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.has_write_permission !== 'boolean') errors.push("has_write_permission:not_boolean");
  if (typeof input.current_version !== 'number' || !Number.isSafeInteger(input.current_version)) errors.push("current_version:not_integer");
  else if (input.current_version < 0 || input.current_version > 1000000) errors.push("current_version:out_of_range");
  if (typeof input.target_version !== 'number' || !Number.isSafeInteger(input.target_version)) errors.push("target_version:not_integer");
  else if (input.target_version < 0 || input.target_version > 1000000) errors.push("target_version:out_of_range");
  if (typeof input.last_fencing !== 'number' || !Number.isSafeInteger(input.last_fencing)) errors.push("last_fencing:not_integer");
  else if (input.last_fencing < 0 || input.last_fencing > 1000000000) errors.push("last_fencing:out_of_range");
  if (typeof input.incoming_fencing !== 'number' || !Number.isSafeInteger(input.incoming_fencing)) errors.push("incoming_fencing:not_integer");
  else if (input.incoming_fencing < 0 || input.incoming_fencing > 1000000000) errors.push("incoming_fencing:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.has_write_permission === true)) errors.push("rbac_rollback_denied");
  if (!(input.target_version < input.current_version)) errors.push("rollback_target_not_older");
  if (!(input.incoming_fencing > input.last_fencing)) errors.push("stale_fencing_token");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- memory kernel_governance_invariants ----------
export interface KernelGovernanceInvariantsInput {
  max_verify_retries: number;
  max_rework_budget: number;
  min_quorum_belief_ppm: number;
  max_quorum_uncertainty_ppm: number;
}

export function check_kernel_governance_invariants(input: KernelGovernanceInvariantsInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.max_verify_retries !== 'number' || !Number.isSafeInteger(input.max_verify_retries)) errors.push("max_verify_retries:not_integer");
  else if (input.max_verify_retries < 1 || input.max_verify_retries > 10) errors.push("max_verify_retries:out_of_range");
  if (typeof input.max_rework_budget !== 'number' || !Number.isSafeInteger(input.max_rework_budget)) errors.push("max_rework_budget:not_integer");
  else if (input.max_rework_budget < 1 || input.max_rework_budget > 10) errors.push("max_rework_budget:out_of_range");
  if (typeof input.min_quorum_belief_ppm !== 'number' || !Number.isSafeInteger(input.min_quorum_belief_ppm)) errors.push("min_quorum_belief_ppm:not_integer");
  else if (input.min_quorum_belief_ppm < 0 || input.min_quorum_belief_ppm > 1000000) errors.push("min_quorum_belief_ppm:out_of_range");
  if (typeof input.max_quorum_uncertainty_ppm !== 'number' || !Number.isSafeInteger(input.max_quorum_uncertainty_ppm)) errors.push("max_quorum_uncertainty_ppm:not_integer");
  else if (input.max_quorum_uncertainty_ppm < 0 || input.max_quorum_uncertainty_ppm > 1000000) errors.push("max_quorum_uncertainty_ppm:out_of_range");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.max_verify_retries <= 5)) errors.push("verify_retry_hard_cap_5");
  if (!(input.max_rework_budget <= 3)) errors.push("rework_budget_hard_cap_3");
  if (!(input.min_quorum_belief_ppm >= 800000)) errors.push("epistemic_belief_floor_80pct");
  if (!(input.max_quorum_uncertainty_ppm <= 150000)) errors.push("epistemic_uncertainty_cap_15pct");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- transform epistemic_quorum_promotion ----------
export interface EpistemicQuorumPromotionInput {
  raw_estimate: number;
  consensus_opinion: AlangOpinion;
}

export interface EpistemicQuorumPromotionOutput {
  promoted_amount: number;
  net_after_reserve: number;
}

export type EpistemicQuorumPromotionResult = { ok: true; value: EpistemicQuorumPromotionOutput } | { ok: false; errors: string[] };

export function transform_epistemic_quorum_promotion(input: EpistemicQuorumPromotionInput): EpistemicQuorumPromotionResult {
  const errors: string[] = [];
  let _dec_raw_estimate = 0;
  const _r_raw_estimate = toDecimal(input.raw_estimate, 2);
  if (!_r_raw_estimate.ok) errors.push("raw_estimate:" + _r_raw_estimate.reason);
  else if (_r_raw_estimate.scaled < 0 || _r_raw_estimate.scaled > 10000000000) errors.push("raw_estimate:out_of_range");
  else _dec_raw_estimate = _r_raw_estimate.scaled;
  if (typeof input.consensus_opinion !== 'object' || input.consensus_opinion === null || Array.isArray(input.consensus_opinion)) errors.push("consensus_opinion:not_opinion");
  else if (!isValidOpinion(input.consensus_opinion)) errors.push("consensus_opinion:bad_opinion");
  if (errors.length > 0) return { ok: false, errors };
  let _opSlot = 0;
  const _op_consensus_opinion = withDefaultAncestry(input.consensus_opinion, _opSlot++);
  if (!(_dec_raw_estimate > 0)) errors.push("estimate_must_be_positive");
  if (!(((_op_consensus_opinion.b) >= 800000) && ((_op_consensus_opinion.u) <= 150000))) errors.push("quorum_not_met");
  if (errors.length > 0) return { ok: false, errors };
  try {
    const _out_dec_promoted_amount = (alangCheckQuorum(_op_consensus_opinion, 800000, 150000), (_dec_raw_estimate));
    const _out_dec_net_after_reserve = scaleMul((alangCheckQuorum(_op_consensus_opinion, 800000, 150000), (_dec_raw_estimate)), 9500, 10000, "round_half_even");
    const value: EpistemicQuorumPromotionOutput = {
      promoted_amount: fromDecimal(_out_dec_promoted_amount, 2),
      net_after_reserve: fromDecimal(_out_dec_net_after_reserve, 2),
    };
    if (_out_dec_promoted_amount < 0 || _out_dec_promoted_amount > 10000000000) errors.push("output:promoted_amount:out_of_range");
    if (_out_dec_net_after_reserve < 0 || _out_dec_net_after_reserve > 10000000000) errors.push("output:net_after_reserve:out_of_range");
    if (errors.length > 0) return { ok: false, errors };
    if (!(_out_dec_net_after_reserve <= _out_dec_promoted_amount)) errors.push("reserve_non_expanding");
    return errors.length === 0 ? { ok: true, value } : { ok: false, errors };
  } catch (_e) {
    errors.push(_e instanceof Error ? _e.message : String(_e));
    return { ok: false, errors };
  }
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
const RUN_LIFECYCLE_GATE_PRINCIPALS: Record<string, string> = {"approval_gate":"human","deterministic_validate":"verifier","draft_staged":"agent"};
const RUN_LIFECYCLE_EFFECT_GATES: Record<string, string[]> = {"commit_state":["deterministic_validate","draft_staged","approval_gate"],"rollback_state":["draft_staged"],"stage_draft":["deterministic_validate"]};
const RUN_LIFECYCLE_EFFECT_RULES: Record<string, string[]> = {"commit_state":["verify_gate_rule","commit_policy_rule"],"rollback_state":["rollback_policy_rule"],"stage_draft":["verify_gate_rule"]};
const RUN_LIFECYCLE_RULE_CHECKERS: Record<string, (input: never) => { ok: boolean; errors?: string[] }> = {
  "verify_gate_rule": check_verify_gate_rule as (input: never) => { ok: boolean; errors?: string[] },
  "commit_policy_rule": check_commit_policy_rule as (input: never) => { ok: boolean; errors?: string[] },
  "rollback_policy_rule": check_rollback_policy_rule as (input: never) => { ok: boolean; errors?: string[] },
};

export interface RunLifecycleStepOptions {
  principal?: string;
  authorizeGate?: (gate: string, requiredPrincipal: string) => boolean;
}

export type RunLifecycleStep = { ok: true; ctx: RunLifecycleContext; effects: string[] } | { ok: false; error: string; ruleErrors?: string[] };

export function create_run_lifecycle(): RunLifecycleContext {
  return { state: "queued", passedGates: [], passedRules: [], loopCounts: {}, history: [] };
}

export function step_run_lifecycle(ctx: RunLifecycleContext, action: string, ruleInputs?: Record<string, unknown>, opts?: RunLifecycleStepOptions): RunLifecycleStep {
  const edge = RUN_LIFECYCLE_EDGES.find((e) => e.from === ctx.state && e.action === action);
  if (!edge) return { ok: false, error: 'illegal_transition' };
  const key = edge.from + '->' + edge.to + ':' + edge.action;
  const used = ctx.loopCounts[key] ?? 0;
  if (edge.maxLoops !== null && used >= edge.maxLoops) return { ok: false, error: 'loop_limit_exceeded' };
  for (const b of edge.usesBudgets) {
    if ((ctx.loopCounts['budget:' + b] ?? 0) >= (RUN_LIFECYCLE_BUDGETS[b] ?? 0)) return { ok: false, error: 'loop_limit_exceeded' };
  }
  const callerPrincipal = (opts?.principal ?? 'agent').trim().toLowerCase() || 'agent';
  for (const gate of edge.passes) {
    const reqP = RUN_LIFECYCLE_GATE_PRINCIPALS[gate] ?? 'any';
    if (reqP !== '' && reqP !== 'any') {
      const allowed = opts?.authorizeGate ? Boolean(opts.authorizeGate(gate, reqP)) : (callerPrincipal === reqP);
      if (!allowed) return { ok: false, error: 'principal_forbidden:' + gate + ':requires_' + reqP };
    }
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

// ---------- flow run_lifecycle_omega ----------
export type RunLifecycleOmegaState = "queued" | "running" | "validated" | "staged_draft" | "committed" | "rolled_back" | "failed" | "rejected";

export interface RunLifecycleOmegaContext {
  state: RunLifecycleOmegaState;
  passedGates: string[];
  passedRules: string[];
  loopCounts: Record<string, number>;
  history: { from: RunLifecycleOmegaState; to: RunLifecycleOmegaState; action: string; effects: string[] }[];
}

interface RunLifecycleOmegaEdge {
  from: RunLifecycleOmegaState;
  to: RunLifecycleOmegaState;
  action: string;
  passes: string[];
  clearsGates: string[];
  clearsRules: string[];
  effects: string[];
  requiresRules: string[];
  usesBudgets: string[];
  maxLoops: number | null;
}

const RUN_LIFECYCLE_OMEGA_EDGES: RunLifecycleOmegaEdge[] = [
  {"action":"start","clearsGates":[],"clearsRules":[],"effects":[],"from":"queued","maxLoops":null,"passes":[],"requiresRules":[],"to":"running","usesBudgets":[]},
  {"action":"retry_verify","clearsGates":[],"clearsRules":[],"effects":[],"from":"running","maxLoops":5,"passes":[],"requiresRules":[],"to":"running","usesBudgets":[]},
  {"action":"verify_pass","clearsGates":[],"clearsRules":[],"effects":[],"from":"running","maxLoops":null,"passes":["deterministic_validate"],"requiresRules":["verify_gate_rule","kernel_governance_invariants"],"to":"validated","usesBudgets":[]},
  {"action":"fail_run","clearsGates":[],"clearsRules":[],"effects":[],"from":"running","maxLoops":null,"passes":[],"requiresRules":[],"to":"failed","usesBudgets":[]},
  {"action":"stage_draft","clearsGates":[],"clearsRules":[],"effects":["stage_draft"],"from":"validated","maxLoops":null,"passes":["draft_staged"],"requiresRules":[],"to":"staged_draft","usesBudgets":[]},
  {"action":"revise_draft","clearsGates":["deterministic_validate","draft_staged"],"clearsRules":["verify_gate_rule","kernel_governance_invariants"],"effects":[],"from":"staged_draft","maxLoops":null,"passes":[],"requiresRules":[],"to":"running","usesBudgets":["rework_pool"]},
  {"action":"reject_draft","clearsGates":[],"clearsRules":[],"effects":[],"from":"staged_draft","maxLoops":null,"passes":[],"requiresRules":[],"to":"rejected","usesBudgets":[]},
  {"action":"commit","clearsGates":[],"clearsRules":[],"effects":["commit_state"],"from":"staged_draft","maxLoops":null,"passes":["approval_gate"],"requiresRules":["fenced_commit_policy_rule"],"to":"committed","usesBudgets":[]},
  {"action":"rollback","clearsGates":[],"clearsRules":[],"effects":["rollback_state"],"from":"committed","maxLoops":null,"passes":[],"requiresRules":["fenced_rollback_policy_rule"],"to":"rolled_back","usesBudgets":[]},
];

const RUN_LIFECYCLE_OMEGA_BUDGETS: Record<string, number> = {"rework_pool":3};
const RUN_LIFECYCLE_OMEGA_GATE_PRINCIPALS: Record<string, string> = {"approval_gate":"human","deterministic_validate":"verifier","draft_staged":"agent"};
const RUN_LIFECYCLE_OMEGA_EFFECT_GATES: Record<string, string[]> = {"commit_state":["deterministic_validate","draft_staged","approval_gate"],"rollback_state":["draft_staged"],"stage_draft":["deterministic_validate"]};
const RUN_LIFECYCLE_OMEGA_EFFECT_RULES: Record<string, string[]> = {"commit_state":["verify_gate_rule","fenced_commit_policy_rule","kernel_governance_invariants"],"rollback_state":["fenced_rollback_policy_rule"],"stage_draft":["verify_gate_rule","kernel_governance_invariants"]};
const RUN_LIFECYCLE_OMEGA_RULE_CHECKERS: Record<string, (input: never) => { ok: boolean; errors?: string[] }> = {
  "verify_gate_rule": check_verify_gate_rule as (input: never) => { ok: boolean; errors?: string[] },
  "kernel_governance_invariants": check_kernel_governance_invariants as (input: never) => { ok: boolean; errors?: string[] },
  "fenced_commit_policy_rule": check_fenced_commit_policy_rule as (input: never) => { ok: boolean; errors?: string[] },
  "fenced_rollback_policy_rule": check_fenced_rollback_policy_rule as (input: never) => { ok: boolean; errors?: string[] },
};

export interface RunLifecycleOmegaStepOptions {
  principal?: string;
  authorizeGate?: (gate: string, requiredPrincipal: string) => boolean;
}

export type RunLifecycleOmegaStep = { ok: true; ctx: RunLifecycleOmegaContext; effects: string[] } | { ok: false; error: string; ruleErrors?: string[] };

export function create_run_lifecycle_omega(): RunLifecycleOmegaContext {
  return { state: "queued", passedGates: [], passedRules: [], loopCounts: {}, history: [] };
}

export function step_run_lifecycle_omega(ctx: RunLifecycleOmegaContext, action: string, ruleInputs?: Record<string, unknown>, opts?: RunLifecycleOmegaStepOptions): RunLifecycleOmegaStep {
  const edge = RUN_LIFECYCLE_OMEGA_EDGES.find((e) => e.from === ctx.state && e.action === action);
  if (!edge) return { ok: false, error: 'illegal_transition' };
  const key = edge.from + '->' + edge.to + ':' + edge.action;
  const used = ctx.loopCounts[key] ?? 0;
  if (edge.maxLoops !== null && used >= edge.maxLoops) return { ok: false, error: 'loop_limit_exceeded' };
  for (const b of edge.usesBudgets) {
    if ((ctx.loopCounts['budget:' + b] ?? 0) >= (RUN_LIFECYCLE_OMEGA_BUDGETS[b] ?? 0)) return { ok: false, error: 'loop_limit_exceeded' };
  }
  const callerPrincipal = (opts?.principal ?? 'agent').trim().toLowerCase() || 'agent';
  for (const gate of edge.passes) {
    const reqP = RUN_LIFECYCLE_OMEGA_GATE_PRINCIPALS[gate] ?? 'any';
    if (reqP !== '' && reqP !== 'any') {
      const allowed = opts?.authorizeGate ? Boolean(opts.authorizeGate(gate, reqP)) : (callerPrincipal === reqP);
      if (!allowed) return { ok: false, error: 'principal_forbidden:' + gate + ':requires_' + reqP };
    }
  }
  for (const rn of edge.requiresRules) {
    const fn = RUN_LIFECYCLE_OMEGA_RULE_CHECKERS[rn];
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
    for (const gate of RUN_LIFECYCLE_OMEGA_EFFECT_GATES[effect] ?? []) {
      if (!gates.includes(gate)) return { ok: false, error: 'gate_missing:' + gate };
    }
    for (const rn of RUN_LIFECYCLE_OMEGA_EFFECT_RULES[effect] ?? []) {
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
