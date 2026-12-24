// 由 alang --emit-tests 自動產生，請勿手動修改。
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as mod from "./run_lifecycle.ts";

// ---------- verify_gate_rule ----------
test("verify_gate_rule：Z3 見證輸入通過驗證", () => {
  const res = mod.check_verify_gate_rule({"attempt":1,"error_count":0,"max_attempts":1,"verify_passed":true});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("verify_gate_rule：Z3 反例觸發錯誤碼 validation_errors_present", () => {
  const res = mod.check_verify_gate_rule({"attempt":1,"error_count":1,"max_attempts":1,"verify_passed":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("validation_errors_present"), JSON.stringify(res));
});

test("verify_gate_rule：Z3 反例觸發錯誤碼 verify_not_passed", () => {
  const res = mod.check_verify_gate_rule({"attempt":1,"error_count":0,"max_attempts":1,"verify_passed":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("verify_not_passed"), JSON.stringify(res));
});

test("verify_gate_rule：Z3 反例觸發錯誤碼 verify_retry_budget_exceeded", () => {
  const res = mod.check_verify_gate_rule({"attempt":2,"error_count":0,"max_attempts":1,"verify_passed":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("verify_retry_budget_exceeded"), JSON.stringify(res));
});

test("verify_gate_rule：型別邊界攔截 error_count:out_of_range", () => {
  const bad = { ...{"attempt":1,"error_count":0,"max_attempts":1,"verify_passed":true}, error_count: 1001 };
  const res = mod.check_verify_gate_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("error_count:out_of_range"), JSON.stringify(res));
});

test("verify_gate_rule：型別邊界攔截 attempt:out_of_range", () => {
  const bad = { ...{"attempt":1,"error_count":0,"max_attempts":1,"verify_passed":true}, attempt: 11 };
  const res = mod.check_verify_gate_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("attempt:out_of_range"), JSON.stringify(res));
});

test("verify_gate_rule：型別邊界攔截 max_attempts:out_of_range", () => {
  const bad = { ...{"attempt":1,"error_count":0,"max_attempts":1,"verify_passed":true}, max_attempts: 11 };
  const res = mod.check_verify_gate_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("max_attempts:out_of_range"), JSON.stringify(res));
});

// ---------- commit_policy_rule ----------
test("commit_policy_rule：Z3 見證輸入通過驗證", () => {
  const res = mod.check_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":false});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("commit_policy_rule：Z3 反例觸發錯誤碼 human_approval_required", () => {
  const res = mod.check_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("human_approval_required"), JSON.stringify(res));
});

test("commit_policy_rule：Z3 反例觸發錯誤碼 rbac_write_denied", () => {
  const res = mod.check_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":false,"human_approved":false,"requires_human_approval":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("rbac_write_denied"), JSON.stringify(res));
});

test("commit_policy_rule：Z3 反例觸發錯誤碼 stale_draft_version", () => {
  const res = mod.check_commit_policy_rule({"base_version":0,"draft_version":0,"has_write_permission":true,"human_approved":true,"requires_human_approval":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("stale_draft_version"), JSON.stringify(res));
});

test("commit_policy_rule：型別邊界攔截 base_version:out_of_range", () => {
  const bad = { ...{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":false}, base_version: 1000001 };
  const res = mod.check_commit_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("base_version:out_of_range"), JSON.stringify(res));
});

test("commit_policy_rule：型別邊界攔截 draft_version:out_of_range", () => {
  const bad = { ...{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":false}, draft_version: 1000001 };
  const res = mod.check_commit_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("draft_version:out_of_range"), JSON.stringify(res));
});

// ---------- rollback_policy_rule ----------
test("rollback_policy_rule：Z3 見證輸入通過驗證", () => {
  const res = mod.check_rollback_policy_rule({"current_version":1,"has_write_permission":true,"target_version":0});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("rollback_policy_rule：Z3 反例觸發錯誤碼 rbac_rollback_denied", () => {
  const res = mod.check_rollback_policy_rule({"current_version":1,"has_write_permission":false,"target_version":0});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("rbac_rollback_denied"), JSON.stringify(res));
});

test("rollback_policy_rule：Z3 反例觸發錯誤碼 rollback_target_not_older", () => {
  const res = mod.check_rollback_policy_rule({"current_version":0,"has_write_permission":true,"target_version":0});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("rollback_target_not_older"), JSON.stringify(res));
});

test("rollback_policy_rule：型別邊界攔截 current_version:out_of_range", () => {
  const bad = { ...{"current_version":1,"has_write_permission":true,"target_version":0}, current_version: 1000001 };
  const res = mod.check_rollback_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("current_version:out_of_range"), JSON.stringify(res));
});

test("rollback_policy_rule：型別邊界攔截 target_version:out_of_range", () => {
  const bad = { ...{"current_version":1,"has_write_permission":true,"target_version":0}, target_version: 1000001 };
  const res = mod.check_rollback_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("target_version:out_of_range"), JSON.stringify(res));
});

// ---------- fenced_commit_policy_rule ----------
test("fenced_commit_policy_rule：Z3 見證輸入通過驗證", () => {
  const res = mod.check_fenced_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("fenced_commit_policy_rule：Z3 反例觸發錯誤碼 human_approval_required", () => {
  const res = mod.check_fenced_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":true});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("human_approval_required"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：Z3 反例觸發錯誤碼 non_sequential_draft_version", () => {
  const res = mod.check_fenced_commit_policy_rule({"base_version":0,"draft_version":2,"has_write_permission":true,"human_approved":true,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("non_sequential_draft_version"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：Z3 反例觸發錯誤碼 rbac_write_denied", () => {
  const res = mod.check_fenced_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":false,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("rbac_write_denied"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：Z3 反例觸發錯誤碼 stale_fencing_token", () => {
  const res = mod.check_fenced_commit_policy_rule({"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":true,"incoming_fencing":0,"last_fencing":0,"requires_human_approval":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("stale_fencing_token"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：型別邊界攔截 base_version:out_of_range", () => {
  const bad = { ...{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}, base_version: 1000001 };
  const res = mod.check_fenced_commit_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("base_version:out_of_range"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：型別邊界攔截 draft_version:out_of_range", () => {
  const bad = { ...{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}, draft_version: 1000001 };
  const res = mod.check_fenced_commit_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("draft_version:out_of_range"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：型別邊界攔截 last_fencing:out_of_range", () => {
  const bad = { ...{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}, last_fencing: 1000000001 };
  const res = mod.check_fenced_commit_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("last_fencing:out_of_range"), JSON.stringify(res));
});

test("fenced_commit_policy_rule：型別邊界攔截 incoming_fencing:out_of_range", () => {
  const bad = { ...{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}, incoming_fencing: 1000000001 };
  const res = mod.check_fenced_commit_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("incoming_fencing:out_of_range"), JSON.stringify(res));
});

// ---------- fenced_rollback_policy_rule ----------
test("fenced_rollback_policy_rule：Z3 見證輸入通過驗證", () => {
  const res = mod.check_fenced_rollback_policy_rule({"current_version":1,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("fenced_rollback_policy_rule：Z3 反例觸發錯誤碼 rbac_rollback_denied", () => {
  const res = mod.check_fenced_rollback_policy_rule({"current_version":1,"has_write_permission":false,"incoming_fencing":1,"last_fencing":0,"target_version":0});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("rbac_rollback_denied"), JSON.stringify(res));
});

test("fenced_rollback_policy_rule：Z3 反例觸發錯誤碼 rollback_target_not_older", () => {
  const res = mod.check_fenced_rollback_policy_rule({"current_version":0,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("rollback_target_not_older"), JSON.stringify(res));
});

test("fenced_rollback_policy_rule：Z3 反例觸發錯誤碼 stale_fencing_token", () => {
  const res = mod.check_fenced_rollback_policy_rule({"current_version":1,"has_write_permission":true,"incoming_fencing":0,"last_fencing":0,"target_version":0});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("stale_fencing_token"), JSON.stringify(res));
});

test("fenced_rollback_policy_rule：型別邊界攔截 current_version:out_of_range", () => {
  const bad = { ...{"current_version":1,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0}, current_version: 1000001 };
  const res = mod.check_fenced_rollback_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("current_version:out_of_range"), JSON.stringify(res));
});

test("fenced_rollback_policy_rule：型別邊界攔截 target_version:out_of_range", () => {
  const bad = { ...{"current_version":1,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0}, target_version: 1000001 };
  const res = mod.check_fenced_rollback_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("target_version:out_of_range"), JSON.stringify(res));
});

test("fenced_rollback_policy_rule：型別邊界攔截 last_fencing:out_of_range", () => {
  const bad = { ...{"current_version":1,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0}, last_fencing: 1000000001 };
  const res = mod.check_fenced_rollback_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("last_fencing:out_of_range"), JSON.stringify(res));
});

test("fenced_rollback_policy_rule：型別邊界攔截 incoming_fencing:out_of_range", () => {
  const bad = { ...{"current_version":1,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0}, incoming_fencing: 1000000001 };
  const res = mod.check_fenced_rollback_policy_rule(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("incoming_fencing:out_of_range"), JSON.stringify(res));
});

// ---------- epistemic_quorum_promotion ----------
test("epistemic_quorum_promotion：Z3 見證輸入通過驗證", () => {
  const res = mod.transform_epistemic_quorum_promotion({"consensus_opinion":{"a":0,"b":1000000,"d":0,"u":0},"raw_estimate":0.4});
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(typeof res.value, 'object');
});

test("epistemic_quorum_promotion：Z3 反例觸發錯誤碼 estimate_must_be_positive", () => {
  const res = mod.transform_epistemic_quorum_promotion({"consensus_opinion":{"a":0,"b":1000000,"d":0,"u":0},"raw_estimate":0});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("estimate_must_be_positive"), JSON.stringify(res));
});

test("epistemic_quorum_promotion：Z3 反例觸發錯誤碼 quorum_not_met", () => {
  const res = mod.transform_epistemic_quorum_promotion({"consensus_opinion":{"a":0,"b":799999,"d":200001,"u":0},"raw_estimate":0.4});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("quorum_not_met"), JSON.stringify(res));
});

test("epistemic_quorum_promotion：型別邊界攔截 raw_estimate:out_of_range", () => {
  const bad = { ...{"consensus_opinion":{"a":0,"b":1000000,"d":0,"u":0},"raw_estimate":0.4}, raw_estimate: 100000000.01 };
  const res = mod.transform_epistemic_quorum_promotion(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("raw_estimate:out_of_range"), JSON.stringify(res));
});

// ---------- flow run_lifecycle ----------
test("run_lifecycle：合法路徑從 queued 走到終點", () => {
  let ctx = mod.create_run_lifecycle();
  {
    const r = mod.step_run_lifecycle(ctx, "start");
    assert.equal(r.ok, true, JSON.stringify(r));
    ctx = r.ctx;
  }
  {
    const r = mod.step_run_lifecycle(ctx, "fail_run");
    assert.equal(r.ok, true, JSON.stringify(r));
    ctx = r.ctx;
  }
  assert.equal(ctx.state, "failed");
});

test("run_lifecycle：未授權主體不得通過閘門 deterministic_validate (verifier)", () => {
  const ctx = { ...mod.create_run_lifecycle(), state: "running" as const };
  const r = mod.step_run_lifecycle(ctx, "verify_pass");
  assert.equal(r.ok, false);
  assert.equal(r.error, "principal_forbidden:deterministic_validate:requires_verifier");
});

test("run_lifecycle：非法動作被拒", () => {
  const ctx = mod.create_run_lifecycle();
  const r = mod.step_run_lifecycle(ctx, '__illegal_action__');
  assert.deepEqual(r, { ok: false, error: 'illegal_transition' });
});

test("run_lifecycle：未過閘門 deterministic_validate 不得觸發 stage_draft", () => {
  const forged = { ...mod.create_run_lifecycle(), state: "validated" as const, passedGates: [] };
  const r = mod.step_run_lifecycle(forged, "stage_draft");
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:deterministic_validate");
});

test("run_lifecycle：未過閘門 deterministic_validate 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle(), state: "staged_draft" as const, passedGates: ["draft_staged","approval_gate"] };
  const r = mod.step_run_lifecycle(forged, "commit", {"commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:deterministic_validate");
});

test("run_lifecycle：未過閘門 draft_staged 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle(), state: "staged_draft" as const, passedGates: ["deterministic_validate","approval_gate"] };
  const r = mod.step_run_lifecycle(forged, "commit", {"commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:draft_staged");
});

test("run_lifecycle：未過閘門 draft_staged 不得觸發 rollback_state", () => {
  const forged = { ...mod.create_run_lifecycle(), state: "committed" as const, passedGates: [] };
  const r = mod.step_run_lifecycle(forged, "rollback", {"rollback_policy_rule":{"current_version":1,"has_write_permission":true,"target_version":0}});
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:draft_staged");
});

test("run_lifecycle：未過規則 verify_gate_rule 不得觸發 stage_draft", () => {
  const forged = { ...mod.create_run_lifecycle(), state: "validated" as const, passedGates: ["deterministic_validate"], passedRules: [] };
  const r = mod.step_run_lifecycle(forged, "stage_draft");
  assert.equal(r.ok, false);
  assert.equal(r.error, "rule_missing:verify_gate_rule");
});

test("run_lifecycle：未過規則 verify_gate_rule 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle(), state: "staged_draft" as const, passedGates: ["deterministic_validate","draft_staged","approval_gate"], passedRules: ["commit_policy_rule"] };
  const r = mod.step_run_lifecycle(forged, "commit", {"commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "rule_missing:verify_gate_rule");
});

// ---------- flow run_lifecycle_omega ----------
test("run_lifecycle_omega：合法路徑從 queued 走到終點", () => {
  let ctx = mod.create_run_lifecycle_omega();
  {
    const r = mod.step_run_lifecycle_omega(ctx, "start");
    assert.equal(r.ok, true, JSON.stringify(r));
    ctx = r.ctx;
  }
  {
    const r = mod.step_run_lifecycle_omega(ctx, "fail_run");
    assert.equal(r.ok, true, JSON.stringify(r));
    ctx = r.ctx;
  }
  assert.equal(ctx.state, "failed");
});

test("run_lifecycle_omega：未授權主體不得通過閘門 deterministic_validate (verifier)", () => {
  const ctx = { ...mod.create_run_lifecycle_omega(), state: "running" as const };
  const r = mod.step_run_lifecycle_omega(ctx, "verify_pass");
  assert.equal(r.ok, false);
  assert.equal(r.error, "principal_forbidden:deterministic_validate:requires_verifier");
});

test("run_lifecycle_omega：非法動作被拒", () => {
  const ctx = mod.create_run_lifecycle_omega();
  const r = mod.step_run_lifecycle_omega(ctx, '__illegal_action__');
  assert.deepEqual(r, { ok: false, error: 'illegal_transition' });
});

test("run_lifecycle_omega：未過閘門 deterministic_validate 不得觸發 stage_draft", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "validated" as const, passedGates: [] };
  const r = mod.step_run_lifecycle_omega(forged, "stage_draft");
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:deterministic_validate");
});

test("run_lifecycle_omega：未過閘門 deterministic_validate 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "staged_draft" as const, passedGates: ["draft_staged","approval_gate"] };
  const r = mod.step_run_lifecycle_omega(forged, "commit", {"fenced_commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:deterministic_validate");
});

test("run_lifecycle_omega：未過閘門 draft_staged 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "staged_draft" as const, passedGates: ["deterministic_validate","approval_gate"] };
  const r = mod.step_run_lifecycle_omega(forged, "commit", {"fenced_commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:draft_staged");
});

test("run_lifecycle_omega：未過閘門 draft_staged 不得觸發 rollback_state", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "committed" as const, passedGates: [] };
  const r = mod.step_run_lifecycle_omega(forged, "rollback", {"fenced_rollback_policy_rule":{"current_version":1,"has_write_permission":true,"incoming_fencing":1,"last_fencing":0,"target_version":0}});
  assert.equal(r.ok, false);
  assert.equal(r.error, "gate_missing:draft_staged");
});

test("run_lifecycle_omega：未過規則 verify_gate_rule 不得觸發 stage_draft", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "validated" as const, passedGates: ["deterministic_validate"], passedRules: ["kernel_governance_invariants"] };
  const r = mod.step_run_lifecycle_omega(forged, "stage_draft");
  assert.equal(r.ok, false);
  assert.equal(r.error, "rule_missing:verify_gate_rule");
});

test("run_lifecycle_omega：未過規則 kernel_governance_invariants 不得觸發 stage_draft", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "validated" as const, passedGates: ["deterministic_validate"], passedRules: ["verify_gate_rule"] };
  const r = mod.step_run_lifecycle_omega(forged, "stage_draft");
  assert.equal(r.ok, false);
  assert.equal(r.error, "rule_missing:kernel_governance_invariants");
});

test("run_lifecycle_omega：未過規則 verify_gate_rule 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "staged_draft" as const, passedGates: ["deterministic_validate","draft_staged","approval_gate"], passedRules: ["fenced_commit_policy_rule","kernel_governance_invariants"] };
  const r = mod.step_run_lifecycle_omega(forged, "commit", {"fenced_commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "rule_missing:verify_gate_rule");
});

test("run_lifecycle_omega：未過規則 kernel_governance_invariants 不得觸發 commit_state", () => {
  const forged = { ...mod.create_run_lifecycle_omega(), state: "staged_draft" as const, passedGates: ["deterministic_validate","draft_staged","approval_gate"], passedRules: ["verify_gate_rule","fenced_commit_policy_rule"] };
  const r = mod.step_run_lifecycle_omega(forged, "commit", {"fenced_commit_policy_rule":{"base_version":0,"draft_version":1,"has_write_permission":true,"human_approved":false,"incoming_fencing":1,"last_fencing":0,"requires_human_approval":false}}, { authorizeGate: () => true });
  assert.equal(r.ok, false);
  assert.equal(r.error, "rule_missing:kernel_governance_invariants");
});
