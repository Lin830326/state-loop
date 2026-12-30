//! Authorization and lifecycle gate adapters mapping domain state to A-Lang generated gates (`gates.rs`)
//! and selecting the highest-priority contract error code.

use crate::config::{Config, Settings, UndoMode};
use crate::error::{self as e, Code, Fault};
use crate::fields::Result;
use crate::gates::*;
use crate::model::{Change, State, Verdict};
use crate::protocol::{Actor, Finish, Kind, Outcome};
use crate::stages::{can_be_filled, current, Stage};

fn verdict(result: RuleResult, order: &[Code]) -> Result<()> {
    if result.ok {
        return Ok(());
    }
    let first = order.iter().find(|code| result.errors.iter().any(|error| error == code.name));
    Err(first.map_or_else(|| Fault::internal(result.errors.join(", ")), |code| Fault::new(*code)))
}

const ANYONE: &[Kind] = &[Kind::Agent, Kind::Human, Kind::Service];
const PEOPLE: &[Kind] = &[Kind::Human];
const SERVICES: &[Kind] = &[Kind::Service];
const NOT_SERVICES: &[Kind] = &[Kind::Agent, Kind::Human];
const NOT_AGENTS: &[Kind] = &[Kind::Service, Kind::Human];

pub fn may_call(actor: &Actor, op: &str) -> Result<()> {
    let (gate, kinds) = match op {
        "change.propose" => ("propose", ANYONE),
        "change.revise" => ("revise", NOT_SERVICES),
        "change.cancel" => ("cancel", NOT_SERVICES),
        "change.undo" | "change.restore" => ("undo", NOT_SERVICES),
        "change.report" => ("report_check", SERVICES),
        "change.decide" => ("decide", PEOPLE),
        "change.begin" | "change.renew" | "change.finish" => ("execute", SERVICES),
        "change.reconcile" => ("reconcile", NOT_AGENTS),
        "state.import" => ("import", NOT_AGENTS),
        "change.close" => ("close", PEOPLE),
        "lesson.record" => ("lesson_record", NOT_SERVICES),
        "lesson.decide" => ("lesson_decide", PEOPLE),
        "run.charge" => ("read", &[Kind::Agent, Kind::Service][..]),
        "run.ask" => ("read", &[Kind::Agent][..]),
        "run.answer" => ("read", PEOPLE),
        _ => ("read", ANYONE),
    };
    if !kinds.contains(&actor.kind) {
        return Err(Fault::new(e::ACTOR_KIND));
    }
    actor_gate(actor, gate, true)
}

/// Agents may only revise or cancel their own changes.
pub fn may_touch(actor: &Actor, op: &str, change: &Change) -> Result<()> {
    actor_gate(actor, op, change.requester == actor.name)
}

fn actor_gate(actor: &Actor, op: &str, is_requester: bool) -> Result<()> {
    let input = ActorGateInput {
        kind: actor.kind.label().into(),
        op: op.into(),
        identity_from_host: true,
        // All queries are tenant-scoped, so any fetched record belongs to the same tenant.
        same_tenant: true,
        is_requester,
    };
    verdict(check_actor_gate(&input), &[e::ACTOR_KIND, e::NOT_REQUESTER])
}

pub fn checks_passed(change: &Change) -> bool {
    let count = |verdict| change.checks.iter().filter(|check| check.verdict == verdict).count() as i64;
    let input = ChecksGateInput {
        required_checks: change.checks.len() as i64,
        passed_checks: count(Verdict::Passed),
        error_issues: count(Verdict::Failed),
        reports_match_content: !change.returned,
    };
    check_checks_gate(&input).ok
}

/// When `approving` is `false` (reject or return), the requester is also permitted to decide.
pub fn may_decide(actor: &Actor, change: &Change, digest: &str, settings: &Settings, approving: bool) -> Result<()> {
    decide_gate(actor, change, digest, settings, approving, true)
}

/// Checks whether `actor` can approve right now, ignoring policy drift (approval triggers re-check under new policy).
pub fn may_approve_ignoring_policy(actor: &Actor, change: &Change, settings: &Settings) -> Result<()> {
    decide_gate(actor, change, &change.digest, settings, true, false)
}

fn decide_gate(
    actor: &Actor,
    change: &Change,
    digest: &str,
    settings: &Settings,
    approving: bool,
    check_policy: bool,
) -> Result<()> {
    let exclude_requester = settings.approval_of(change.undo_of.is_some()).exclude_requester;
    // Reserve the last approval slot for a non-requester when another approver is required.
    let last_slot = change.approvals.len() as i64 + 1 >= change.approvals_required;
    let reserved = change.needs_other_approver && last_slot && !change.approved_by_other();
    let input = ApprovalGateRuleInput {
        approver_is_human: actor.kind == Kind::Human,
        // Editors cannot self-approve their own revisions either.
        approver_is_requester: approving && change.is_author(&actor.name),
        policy_allows_self: !exclude_requester && !reserved,
        already_approved_by_same_person: approving && change.approvals.iter().any(|a| a.by == actor.name),
        digest_matches: change.digest == digest,
        // Reject/return never advance content so policy drift is ignored; pending lists also ignore drift to surface re-check.
        policy_unchanged: !approving || !check_policy || change.terms == settings.terms(),
        expired: false, // Expired changes are voided before reaching this gate.
    };
    verdict(check_approval_gate_rule(&input), &[e::ACTOR_KIND, e::CONTENT_CHANGED, e::STATE, e::SELF_APPROVAL, e::ALREADY_DECIDED])?;
    may_decide_stage(actor, change, settings, approving, check_policy)
}

fn may_decide_stage(
    actor: &Actor,
    change: &Change,
    settings: &Settings,
    approving: bool,
    check_policy: bool,
) -> Result<()> {
    let plan = settings.plan(change);
    let given = change.approvals.len() as i64;
    let stage = current(&plan, given);
    // If policy changed and removed stages, keep the change visible to approvers so deciding triggers re-check.
    if approving && !check_policy && change.terms != settings.terms() && stage.is_none() {
        let allowed = plan.is_empty() || plan.iter().any(|stage| stage.admits(actor));
        return if allowed {
            Ok(())
        } else {
            Err(Fault::because(e::NOT_APPROVER, "you are not an approver for the current stage of this change"))
        };
    }
    let input = StageGateInput {
        approving,
        approvals_given: given,
        approvals_before_stage: stage.map_or(0, |(before, _)| before),
        approvals_through_stage: stage.map_or(0, |(before, stage)| before + stage.count),
        approver_in_stage: stage.is_some_and(|(_, stage)| stage.admits(actor)),
        // Even if policy switched to no-approval, pending changes can still be rejected.
        approver_in_any_stage: plan.is_empty() || plan.iter().any(|stage| stage.admits(actor)),
        approver_is_requester: change.is_author(&actor.name),
    };
    let not_approver = |why: &str| {
        let mut fault = Fault::because(e::NOT_APPROVER, why);
        fault.details.extend(stage.and_then(|(_, stage)| stage.label()).map(|name| ("stage".to_string(), name.into())));
        fault
    };
    verdict(check_stage_gate(&input), &[e::STATE, e::NOT_APPROVER]).map_err(|fault| match fault.code {
        code if code != e::NOT_APPROVER => fault,
        _ if approving => not_approver("you are not an approver for the current stage of this change"),
        _ => not_approver("only designated approvers and the requester can return or reject this change"),
    })?;
    let has_approved = |id: &str| change.approvals.iter().map(|a| a.by.as_str()).chain([&actor.name[..]]).any(|by| by == person(id));
    let is_left = |id: &str| !has_approved(id) && !is_barred(change, settings, &plan, id);
    if approving && !can_be_filled(&plan, given + 1, is_left) {
        return Err(not_approver("a later stage requires you and each person can approve only once, so someone else must approve this stage"));
    }
    Ok(())
}

fn person(id: &str) -> String {
    format!("{}:{id}", Kind::Human.label())
}

fn is_barred(change: &Change, settings: &Settings, plan: &[&Stage], id: &str) -> bool {
    let is_only_slot = plan.iter().map(|stage| stage.count).sum::<i64>() == 1;
    let is_excluded = settings.approval_of(change.undo_of.is_some()).exclude_requester || (change.needs_other_approver && is_only_slot);
    is_excluded && change.is_author(&person(id))
}

/// Rejects proposals upfront if excluding authors leaves too few designated approvers to ever complete approval.
pub fn has_approvers(change: &Change, settings: &Settings) -> Result<()> {
    let plan = settings.plan(change);
    if can_be_filled(&plan, 0, |id| !is_barred(change, settings, &plan, id)) {
        return Ok(());
    }
    Err(Fault::because(e::SELF_APPROVAL, "excluding authors leaves too few designated approvers to approve this change; have someone else propose it or add more approvers in config"))
}

/// Checks whether an agent's change can be prompted in chat; `shown` is `None` if it cannot be displayed in full.
pub fn may_ask_in_chat(is_own: bool, is_allowed: bool, shown: Option<String>) -> Result<String> {
    chat_gate(is_own, is_allowed, shown.is_some(), true).map_err(|fault| match fault.code {
        code if code == e::APPROVAL_REQUIRED => Fault::because(code, "this policy does not allow in-chat approval; use the approval tool instead"),
        code if code == e::LIMIT => Fault::because(code, "content is too long or contains text that cannot be shown in chat; use the approval tool instead"),
        _ => fault,
    })?;
    shown.ok_or_else(passed_without)
}

pub fn answers_a_question<T>(question: Option<T>) -> Result<T> {
    let gate = chat_gate(true, true, true, question.is_some());
    let refused = |fault: Fault| Fault::because(fault.code, "this approval prompt has expired and the answer was ignored; the change is still pending and can be prompted again");
    gate.map_err(refused)?;
    question.ok_or_else(passed_without)
}

fn passed_without() -> Fault {
    Fault::internal("gate passed without expected payload")
}

fn chat_gate(own_change: bool, policy_allows_chat: bool, shown_in_full: bool, answers_open_question: bool) -> Result<()> {
    let input = ChatApprovalGateInput {
        approver_from_host: true,
        own_change,
        policy_allows_chat,
        shown_in_full,
        answers_open_question,
    };
    verdict(check_chat_approval_gate(&input), &[e::NOT_REQUESTER, e::APPROVAL_REQUIRED, e::LIMIT, e::EXPIRED])
}

pub fn may_compare(change: &Change, settings: &Settings, version: &str) -> Result<()> {
    let input = BeforeGateInput {
        engine_keeps_data: settings.engine,
        has_content_to_compare: change.after.inline().is_some(),
        version_is_base: change.base_version == version,
    };
    verdict(check_before_gate(&input), &[e::INPUT, e::STALE]).map_err(|fault| {
        let is_misplaced = fault.code == e::INPUT;
        if is_misplaced { Fault::because(e::INPUT, "before is only allowed for external entities with inline after content") } else { fault }
    })
}

/// Final gate before external execution or engine write.
pub fn may_dispatch(change: &Change, settings: &Settings, current_version: &str, busy: bool) -> Result<()> {
    let input = DispatchGateInput {
        checks_passed: checks_passed(change),
        approvals_required: change.approvals_required,
        approvals_given: change.approvals.len() as i64,
        digest_matches: change.digest == change.compute_digest(),
        policy_unchanged: change.terms == settings.terms(),
        expired: false,
        // Versions are opaque strings; map equality to 0 vs 1 for the integer gate input.
        base_version: 0,
        current_version: i64::from(change.base_version != current_version),
        entity_busy: busy,
        // Strictly increasing fence is guaranteed by the database primary key.
        last_fence: 0,
        new_fence: 1,
    };
    let order = [e::STATE, e::ENTITY_BUSY, e::STALE, e::CHECKS_FAILED, e::CHECKS_PENDING, e::APPROVAL_REQUIRED, e::CONTENT_CHANGED];
    verdict(check_dispatch_gate(&input), &order)
}

/// `dispatched` is the content digest recorded when `report.fence` was issued for this change.
pub fn may_finish(change: &Change, report: &Finish, dispatched: Option<&str>) -> Result<()> {
    let is_filled = |text: &Option<String>| text.as_ref().is_some_and(|text| !text.trim().is_empty());
    // Already-settled changes do not mutate further; late reports only append audit events.
    let settled = matches!(change.state, State::Done | State::Undone);
    let input = FinishGateInput {
        outcome: report.outcome.label().into(),
        was_dispatched: change.fence.is_some(),
        fence_was_issued: dispatched.is_some(),
        is_current_fence: change.fence == Some(report.fence),
        same_content_as_dispatched: settled || dispatched == Some(change.digest.as_str()),
        receipt_present: is_filled(&report.receipt),
        reason_present: is_filled(&report.reason),
    };
    verdict(check_finish_gate(&input), &[e::STATE, e::FENCE, e::RECEIPT_REQUIRED, e::REASON_REQUIRED, e::CONTENT_CHANGED])
}

pub fn may_reconcile(change: &Change, outcome: Outcome, has_evidence: bool) -> Result<()> {
    settle_unknown(change, outcome, has_evidence, None)
}

pub fn may_close(actor: &Actor, change: &Change, has_reason: bool) -> Result<()> {
    settle_unknown(change, Outcome::Unknown, false, Some((actor.kind == Kind::Human, has_reason)))
}

fn settle_unknown(change: &Change, outcome: Outcome, has_evidence: bool, closing: Option<(bool, bool)>) -> Result<()> {
    if !matches!(change.state, State::Executing | State::Uncertain) {
        return Err(Fault::new(e::STATE));
    }
    let (closer_is_human, reason_present) = closing.unwrap_or_default();
    let input = ReconcileGateInput {
        outcome: outcome.label().into(),
        evidence_present: has_evidence,
        closes_without_proof: closing.is_some(),
        closer_is_human,
        reason_present,
        // Expired leases are already materialized as `Uncertain` on load.
        lease_alive: change.state == State::Executing,
    };
    verdict(check_reconcile_gate(&input), &[e::IN_PROGRESS, e::EVIDENCE_REQUIRED, e::REASON_REQUIRED])
}

pub fn may_import(settings: &Settings, version: i64) -> Result<()> {
    let input = ImportGateInput {
        import_enabled: settings.allow_import,
        engine_keeps_data: settings.engine,
        // Gate only distinguishes version == 0 from version > 0; clamp to avoid range overflow.
        current_version: version.min(1),
    };
    verdict(check_import_gate(&input), &[e::UNSUPPORTED, e::STALE])
}

pub fn may_change_rules(actor: &Actor, change: &Change, old: &Config, new: &Config, version: i64, is_recovery: bool) -> Result<()> {
    let input = RulesGateInput {
        mode: old.rule_changes.mode.label().into(),
        first_start: version == 0,
        wider: !new.looser_than(old).is_empty(),
        touches_rule_changes: new.moves_rule_approval(old),
        touches_other_rules: new.differs_elsewhere(old),
        approvals_required: change.approvals_required,
        approvals_given: change.approvals.len() as i64,
        content_is_what_was_approved: change.digest == change.compute_digest(),
        base_is_current: change.base_version == version.to_string(),
        is_recovery,
        by_human_at_terminal: actor.kind == Kind::Human && actor.at_terminal,
        reason_present: !change.summary.trim().is_empty(),
    };
    verdict(check_rules_gate(&input), &[e::STALE, e::APPROVAL_REQUIRED, e::ACTOR_KIND, e::REASON_REQUIRED, e::CONTENT_CHANGED])
}

pub fn supersedes(newer: &Change, older: &Change) -> bool {
    let input = SupersedeGateInput {
        // Late receipts may belong to an earlier revision; require current checks to have passed.
        newer_done: newer.state == State::Done && checks_passed(newer),
        newer_is_ordinary: newer.undo_of.is_none() && !newer.imported,
        same_entity: newer.tenant == older.tenant && newer.entity == older.entity,
        same_policy: newer.policy == older.policy,
        same_requester: newer.requester == older.requester,
        older_first: older.row < newer.row,
        // Undo drafts cannot be revised or superseded by ordinary changes.
        older_waits_for_revision: older.waits_for_revision() && older.undo_of.is_none(),
    };
    check_supersede_gate(&input).ok
}

/// Externally executed changes (with a receipt) cannot be restored by engine-only rollback.
pub fn can_undo(settings: &Settings, original: &Change) -> bool {
    settings.undo_mode != UndoMode::None && original.receipt.is_none() == (settings.undo_mode == UndoMode::Restore)
}

pub struct UndoFacts {
    pub supported: bool,
    pub in_progress: bool,
    pub restores: bool,
    pub is_latest: bool,
}

pub fn may_undo(original: &Change, undo: &Change, facts: UndoFacts) -> Result<()> {
    let input = UndoGateInput {
        original_done: original.state == State::Done,
        same_entity: undo.entity == original.entity,
        undo_in_progress: facts.in_progress,
        undo_supported: facts.supported,
        restores_content: facts.restores,
        is_latest_version: facts.is_latest,
        original_approved_by_other: original.approved_by_other(),
        // Recorded on creation and enforced later by `may_decide`.
        undo_needs_other_approver: undo.needs_other_approver,
    };
    verdict(check_undo_gate(&input), &[e::STATE, e::UNDO_NOT_SUPPORTED, e::UNDO_IN_PROGRESS, e::STALE])
}

pub struct RestoreFacts {
    pub is_kept: bool,
    pub in_progress: bool,
    pub base: String,
    pub current: i64,
    pub target: i64,
    pub any_approved_by_other: bool,
}

pub fn may_restore(restore: &Change, settings: &Settings, facts: RestoreFacts) -> Result<()> {
    let input = RestoreGateInput {
        undo_supported: settings.undo_mode == UndoMode::Restore,
        content_was_kept: facts.is_kept,
        base_is_current: facts.base == facts.current.to_string(),
        // Map `target < current` to 0 vs 1 for the bounded integer gate input.
        target_version: i64::from(facts.target >= facts.current),
        current_version: 1,
        undo_in_progress: facts.in_progress,
        any_approved_by_other: facts.any_approved_by_other,
        undo_needs_other_approver: restore.needs_other_approver,
    };
    let order = [e::STALE, e::INPUT, e::UNDO_NOT_SUPPORTED, e::UNDO_IN_PROGRESS];
    verdict(check_restore_gate(&input), &order).map_err(|fault| match fault.code {
        code if code == e::STALE => fault.detail("currentVersion", facts.current.to_string()),
        code if code == e::INPUT => Fault::because(code, "toVersion must be earlier than the current version"),
        code if code == e::UNDO_NOT_SUPPORTED => Fault::because(code, "entity was imported and cannot be restored to before import"),
        _ => fault,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Value;
    use crate::model::{After, Check};

    fn change(row: i64, state: State, verdict: Verdict) -> Change {
        let checks = vec![Check { name: "rule:a".into(), verdict, issues: Vec::new() }];
        let draft = Change::draft("t", "order/*", "order/1", "agent:a", After::Inline(Value::Null));
        Change { row, state, checks, ..draft }
    }

    #[test]
    fn a_finished_change_replaces_only_older_drafts_it_fixes() {
        let done = || change(5, State::Done, Verdict::Passed);
        let failed = || change(3, State::Draft, Verdict::Failed);
        let returned = Change { returned: true, ..change(3, State::Draft, Verdict::Passed) };
        assert!(supersedes(&done(), &failed()) && supersedes(&done(), &returned));

        for (why, newer, older) in [
            ("still waiting for checks", done(), change(3, State::Draft, Verdict::Pending)),
            ("already finished", done(), change(3, State::Voided, Verdict::Failed)),
            ("created later", done(), change(6, State::Draft, Verdict::Failed)),
            ("different requester", done(), Change { requester: "agent:b".into(), ..failed() }),
            ("different entity", done(), Change { entity: "order/2".into(), ..failed() }),
            ("different policy", done(), Change { policy: "*".into(), ..failed() }),
            ("different tenant", done(), Change { tenant: "u".into(), ..failed() }),
            ("undo draft", done(), Change { undo_of: Some("chg-1".into()), ..failed() }),
            ("completed by undo", Change { undo_of: Some("chg-1".into()), ..done() }, failed()),
            ("completed by import", Change { imported: true, ..done() }, failed()),
            ("not yet done", change(5, State::Approved, Verdict::Passed), failed()),
            ("done content differs from current", change(5, State::Done, Verdict::Failed), failed()),
        ] {
            assert!(!supersedes(&newer, &older), "{why}");
        }
    }
}
