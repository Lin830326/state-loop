// 由 alang 自動產生，請勿手動修改。
// 來源：rule_approval.alang（module state_loop_rule_approval）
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

// ---------- rule approved_rules_load_gate ----------
export interface ApprovedRulesLoadGateInput {
  record_seq: number;
  marker_seq: number;
  record_intact: boolean;
  same_digest: boolean;
}

export function check_approved_rules_load_gate(input: ApprovedRulesLoadGateInput): RuleResult {
  const errors: string[] = [];
  if (typeof input.record_seq !== 'number' || !Number.isSafeInteger(input.record_seq)) errors.push("record_seq:not_integer");
  else if (input.record_seq < 0 || input.record_seq > 1000000000) errors.push("record_seq:out_of_range");
  if (typeof input.marker_seq !== 'number' || !Number.isSafeInteger(input.marker_seq)) errors.push("marker_seq:not_integer");
  else if (input.marker_seq < 0 || input.marker_seq > 1000000000) errors.push("marker_seq:out_of_range");
  if (typeof input.record_intact !== 'boolean') errors.push("record_intact:not_boolean");
  if (typeof input.same_digest !== 'boolean') errors.push("same_digest:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!(!(input.marker_seq > 0) || (input.record_seq > 0))) errors.push("E_RULE_APPROVAL_MISSING");
  if (!(!(input.record_seq > 0) || input.record_intact)) errors.push("E_RULE_APPROVAL_CORRUPT");
  if (!(!(input.record_seq > 0) || (input.record_seq >= input.marker_seq))) errors.push("E_RULE_APPROVAL_OUTDATED");
  if (!(!((input.record_seq > 0) && (input.record_seq === input.marker_seq)) || input.same_digest)) errors.push("E_RULE_APPROVAL_MISMATCH");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

// ---------- rule rule_approval_append_gate ----------
export interface RuleApprovalAppendGateInput {
  via: "first_load" | "update" | "human";
  latest_seq: number;
  next_seq: number;
  compared_with_approved: boolean;
  confirmed_by_human: boolean;
}

export function check_rule_approval_append_gate(input: RuleApprovalAppendGateInput): RuleResult {
  const errors: string[] = [];
  if (!["first_load", "update", "human"].includes(input.via as string)) errors.push("via:not_in_enum");
  if (typeof input.latest_seq !== 'number' || !Number.isSafeInteger(input.latest_seq)) errors.push("latest_seq:not_integer");
  else if (input.latest_seq < 0 || input.latest_seq > 1000000000) errors.push("latest_seq:out_of_range");
  if (typeof input.next_seq !== 'number' || !Number.isSafeInteger(input.next_seq)) errors.push("next_seq:not_integer");
  else if (input.next_seq < 0 || input.next_seq > 1000000000) errors.push("next_seq:out_of_range");
  if (typeof input.compared_with_approved !== 'boolean') errors.push("compared_with_approved:not_boolean");
  if (typeof input.confirmed_by_human !== 'boolean') errors.push("confirmed_by_human:not_boolean");
  if (errors.length > 0) return { ok: false, errors };
  if (!(input.next_seq > input.latest_seq)) errors.push("E_RULE_APPROVAL_SEQ");
  if (!(!(input.via === "first_load") || (input.latest_seq === 0))) errors.push("E_RULE_APPROVAL_NOT_FIRST");
  if (!(!(input.via === "update") || input.compared_with_approved)) errors.push("E_RULE_APPROVAL_NOT_COMPARED");
  if (!(!(input.via === "human") || input.confirmed_by_human)) errors.push("E_RULE_APPROVAL_NOT_CONFIRMED");
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}
