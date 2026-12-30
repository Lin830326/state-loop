import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  create_run_lifecycle,
  step_run_lifecycle,
} from '../generated/run_lifecycle.ts';

test('run_lifecycle: full valid path queued -> running -> validated -> staged_draft -> committed -> rolled_back', () => {
  let ctx = create_run_lifecycle();
  assert.equal(ctx.state, 'queued');

  const s1 = step_run_lifecycle(ctx, 'start');
  assert.equal(s1.ok, true);
  if (!s1.ok) return;
  ctx = s1.ctx;
  assert.equal(ctx.state, 'running');

  const s2 = step_run_lifecycle(ctx, 'verify_pass', {
    verify_gate_rule: {
      verify_passed: true,
      error_count: 0,
      attempt: 1,
      max_attempts: 5,
    },
  }, { principal: 'verifier' });
  assert.equal(s2.ok, true);
  if (!s2.ok) return;
  ctx = s2.ctx;
  assert.equal(ctx.state, 'validated');

  const s3 = step_run_lifecycle(ctx, 'stage_draft');
  assert.equal(s3.ok, true);
  if (!s3.ok) return;
  ctx = s3.ctx;
  assert.equal(ctx.state, 'staged_draft');
  assert.deepEqual(s3.effects, ['stage_draft']);

  const s4 = step_run_lifecycle(ctx, 'commit', {
    commit_policy_rule: {
      has_write_permission: true,
      requires_human_approval: true,
      human_approved: true,
      base_version: 0,
      draft_version: 1,
    },
  }, { principal: 'human' });
  assert.equal(s4.ok, true);
  if (!s4.ok) return;
  ctx = s4.ctx;
  assert.equal(ctx.state, 'committed');
  assert.deepEqual(s4.effects, ['commit_state']);

  const s5 = step_run_lifecycle(ctx, 'rollback', {
    rollback_policy_rule: {
      has_write_permission: true,
      current_version: 1,
      target_version: 0,
    },
  });
  assert.equal(s5.ok, true);
  if (!s5.ok) return;
  assert.equal(s5.ctx.state, 'rolled_back');
  assert.deepEqual(s5.effects, ['rollback_state']);
});

test('run_lifecycle: forbids skipping validation or Draft to commit directly', () => {
  const s1 = step_run_lifecycle(create_run_lifecycle(), 'start');
  assert.equal(s1.ok, true);
  if (!s1.ok) return;

  const directCommit = step_run_lifecycle(s1.ctx, 'commit');
  assert.equal(directCommit.ok, false);
  if (!directCommit.ok) {
    assert.equal(directCommit.error, 'illegal_transition');
  }

  const directStage = step_run_lifecycle(s1.ctx, 'stage_draft');
  assert.equal(directStage.ok, false);
  if (!directStage.ok) {
    assert.equal(directStage.error, 'illegal_transition');
  }
});

test('run_lifecycle: retry_verify is strictly bounded by max_loops 5', () => {
  const s1 = step_run_lifecycle(create_run_lifecycle(), 'start');
  assert.equal(s1.ok, true);
  if (!s1.ok) return;
  let ctx = s1.ctx;

  for (let i = 0; i < 5; i += 1) {
    const retry = step_run_lifecycle(ctx, 'retry_verify');
    assert.equal(retry.ok, true);
    if (!retry.ok) return;
    ctx = retry.ctx;
  }

  const sixth = step_run_lifecycle(ctx, 'retry_verify');
  assert.equal(sixth.ok, false);
  if (!sixth.ok) {
    assert.equal(sixth.error, 'loop_limit_exceeded');
  }
});

test('run_lifecycle: commit_policy_rule blocks unauthorized, unapproved, and stale commits; rollback_policy_rule blocks invalid versions', () => {
  const s1 = step_run_lifecycle(create_run_lifecycle(), 'start');
  assert.equal(s1.ok, true);
  if (!s1.ok) return;
  const s2 = step_run_lifecycle(s1.ctx, 'verify_pass', {
    verify_gate_rule: { verify_passed: true, error_count: 0, attempt: 1, max_attempts: 5 },
  }, { principal: 'verifier' });
  assert.equal(s2.ok, true);
  if (!s2.ok) return;
  const s3 = step_run_lifecycle(s2.ctx, 'stage_draft');
  assert.equal(s3.ok, true);
  if (!s3.ok) return;

  const agentCommit = step_run_lifecycle(s3.ctx, 'commit');
  assert.equal(agentCommit.ok, false);
  if (!agentCommit.ok) {
    assert.equal(agentCommit.error, 'principal_forbidden:approval_gate:requires_human');
  }

  const noApproval = step_run_lifecycle(s3.ctx, 'commit', {
    commit_policy_rule: {
      has_write_permission: true,
      requires_human_approval: true,
      human_approved: false,
      base_version: 0,
      draft_version: 1,
    },
  }, { principal: 'human' });
  assert.equal(noApproval.ok, false);
  if (!noApproval.ok) {
    assert.equal(noApproval.error, 'rule_failed:commit_policy_rule');
    assert.deepEqual(noApproval.ruleErrors, ['human_approval_required']);
  }

  const staleDraft = step_run_lifecycle(s3.ctx, 'commit', {
    commit_policy_rule: {
      has_write_permission: false,
      requires_human_approval: false,
      human_approved: false,
      base_version: 2,
      draft_version: 2,
    },
  }, { principal: 'human' });
  assert.equal(staleDraft.ok, false);
  if (!staleDraft.ok) {
    assert.deepEqual(staleDraft.ruleErrors, ['rbac_write_denied', 'stale_draft_version']);
  }

  const okCommit = step_run_lifecycle(s3.ctx, 'commit', {
    commit_policy_rule: {
      has_write_permission: true,
      requires_human_approval: false,
      human_approved: false,
      base_version: 0,
      draft_version: 1,
    },
  }, { principal: 'human' });
  assert.equal(okCommit.ok, true);
  if (!okCommit.ok) return;

  const badRollback = step_run_lifecycle(okCommit.ctx, 'rollback', {
    rollback_policy_rule: {
      has_write_permission: false,
      current_version: 1,
      target_version: 1,
    },
  });
  assert.equal(badRollback.ok, false);
  if (!badRollback.ok) {
    assert.deepEqual(badRollback.ruleErrors, [
      'rbac_rollback_denied',
      'rollback_target_not_older',
    ]);
  }
});
