// 由 alang --emit-tests 自動產生，請勿手動修改。
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as mod from "./rule_approval.ts";

// ---------- approved_rules_load_gate ----------
test("approved_rules_load_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_approved_rules_load_gate({"marker_seq":0,"record_intact":true,"record_seq":1,"same_digest":false});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("approved_rules_load_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_CORRUPT", () => {
  const res = mod.check_approved_rules_load_gate({"marker_seq":0,"record_intact":false,"record_seq":1,"same_digest":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_CORRUPT"), JSON.stringify(res));
});

test("approved_rules_load_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_MISMATCH", () => {
  const res = mod.check_approved_rules_load_gate({"marker_seq":1,"record_intact":true,"record_seq":1,"same_digest":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_MISMATCH"), JSON.stringify(res));
});

test("approved_rules_load_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_MISSING", () => {
  const res = mod.check_approved_rules_load_gate({"marker_seq":1,"record_intact":false,"record_seq":0,"same_digest":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_MISSING"), JSON.stringify(res));
});

test("approved_rules_load_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_OUTDATED", () => {
  const res = mod.check_approved_rules_load_gate({"marker_seq":2,"record_intact":true,"record_seq":1,"same_digest":false});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_OUTDATED"), JSON.stringify(res));
});

test("approved_rules_load_gate：型別邊界攔截 record_seq:out_of_range", () => {
  const bad = { ...{"marker_seq":0,"record_intact":true,"record_seq":1,"same_digest":false}, record_seq: 1000000001 };
  const res = mod.check_approved_rules_load_gate(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("record_seq:out_of_range"), JSON.stringify(res));
});

test("approved_rules_load_gate：型別邊界攔截 marker_seq:out_of_range", () => {
  const bad = { ...{"marker_seq":0,"record_intact":true,"record_seq":1,"same_digest":false}, marker_seq: 1000000001 };
  const res = mod.check_approved_rules_load_gate(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("marker_seq:out_of_range"), JSON.stringify(res));
});

// ---------- rule_approval_append_gate ----------
test("rule_approval_append_gate：Z3 見證輸入通過驗證", () => {
  const res = mod.check_rule_approval_append_gate({"compared_with_approved":false,"confirmed_by_human":false,"latest_seq":0,"next_seq":1,"via":"first_load"});
  assert.equal(res.ok, true, JSON.stringify(res));
});

test("rule_approval_append_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_NOT_COMPARED", () => {
  const res = mod.check_rule_approval_append_gate({"compared_with_approved":false,"confirmed_by_human":false,"latest_seq":1,"next_seq":2,"via":"update"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_NOT_COMPARED"), JSON.stringify(res));
});

test("rule_approval_append_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_NOT_CONFIRMED", () => {
  const res = mod.check_rule_approval_append_gate({"compared_with_approved":true,"confirmed_by_human":false,"latest_seq":1,"next_seq":2,"via":"human"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_NOT_CONFIRMED"), JSON.stringify(res));
});

test("rule_approval_append_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_NOT_FIRST", () => {
  const res = mod.check_rule_approval_append_gate({"compared_with_approved":false,"confirmed_by_human":false,"latest_seq":1,"next_seq":2,"via":"first_load"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_NOT_FIRST"), JSON.stringify(res));
});

test("rule_approval_append_gate：Z3 反例觸發錯誤碼 E_RULE_APPROVAL_SEQ", () => {
  const res = mod.check_rule_approval_append_gate({"compared_with_approved":false,"confirmed_by_human":false,"latest_seq":0,"next_seq":0,"via":"first_load"});
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("E_RULE_APPROVAL_SEQ"), JSON.stringify(res));
});

test("rule_approval_append_gate：型別邊界攔截 latest_seq:out_of_range", () => {
  const bad = { ...{"compared_with_approved":false,"confirmed_by_human":false,"latest_seq":0,"next_seq":1,"via":"first_load" as const}, latest_seq: 1000000001 };
  const res = mod.check_rule_approval_append_gate(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("latest_seq:out_of_range"), JSON.stringify(res));
});

test("rule_approval_append_gate：型別邊界攔截 next_seq:out_of_range", () => {
  const bad = { ...{"compared_with_approved":false,"confirmed_by_human":false,"latest_seq":0,"next_seq":1,"via":"first_load" as const}, next_seq: 1000000001 };
  const res = mod.check_rule_approval_append_gate(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("next_seq:out_of_range"), JSON.stringify(res));
});
