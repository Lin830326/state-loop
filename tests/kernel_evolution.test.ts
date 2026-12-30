import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  AlangRulePack,
  AlangVerificationError,
  PermissionDeniedError,
} from '../src/index.ts';
import type { ActorContext } from '../src/index.ts';
import { createLedgerApprovalKernel } from '../examples/embedded-apps/ledger-approval.ts';
import { createTimelineEditorKernel } from '../examples/embedded-apps/timeline-editor.ts';

const EDITOR: ActorContext = {
  userId: 'creator-1',
  tenantId: 'tenant-alpha',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

const APPROVER: ActorContext = {
  userId: 'cfo-1',
  tenantId: 'tenant-alpha',
  roles: ['approver'],
  permissions: [
    'snapshot:read',
    'state:approve',
    'state:commit',
    'state:rollback',
    'recipe:promote',
  ],
  rlsScope: {},
};

const VIEWER: ActorContext = {
  userId: 'viewer-1',
  tenantId: 'tenant-alpha',
  roles: ['viewer'],
  permissions: ['snapshot:read'],
  rlsScope: {},
};

test('AlangRulePack: contradictory or invalid .alang rules are rejected by Z3 at load time', async () => {
  await assert.rejects(
    AlangRulePack.compileFromSource(
      'contradiction',
      `
      (module "contradiction")
      (rule bad_rule
        (inputs (x (int 1 100)))
        (require (>= x 50) "gt_50")
        (require (<= x 20) "lt_20"))
      `,
    ),
    AlangVerificationError,
  );
});

test('App A (embedded nonlinear timeline editor): visible .alang source + rule gate + emergent capability + auto-crystallization + composed Action + Undo', async () => {
  const app = await createTimelineEditorKernel();
  try {
    // 1. Agent context receives the raw .alang specification directly (no guessing black-box rules)
    const ctx = await app.kernel.getAgentContext(EDITOR);
    assert.equal(ctx.rulesSource.length, 1);
    assert.ok(ctx.rulesSource[0].source.includes('clip_bounds_rule'));

    // 2. Violating timeline_rules.alang (e.g. 260% volume or clip exceeding duration) is blocked and main state stays at v0
    const badTx = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Boost volume to clipping 260%',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) => ({
          ...t,
          clips: t.clips.map((c) => ({ ...c, volumePct: 260 })),
        })),
      })`,
    });
    assert.equal(badTx.status, 'failed');
    assert.ok(badTx.validation.issues.some((i) => i.code.includes('volume_over_limit')));
    assert.equal(app.driver.getCurrentVersion(), 0);

    // 3. Observe auto-crystallization (auto mode, threshold 3): run 3 structurally identical "ripple-close track gaps" transforms
    const compactTrackCode = `(state, params) => {
      const targetId = params.trackId;
      return {
        ...state,
        tracks: state.tracks.map((t) => {
          if (t.trackId !== targetId) return t;
          let cursor = 0;
          const nextClips = [...t.clips]
            .sort((a, b) => a.startSec - b.startSec)
            .map((c) => {
              const updated = { ...c, startSec: cursor };
              cursor += c.durationSec;
              return updated;
            });
          return { ...t, clips: nextClips };
        }),
      };
    }`;

    // 1st run: align track-v1 (clip-2 at 15s and clip-3 at 32s have gaps)
    const tx1 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Close track gaps #1',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 250,
    });
    assert.equal(tx1.status, 'committed');

    // Insert a clip with a gap on track-a1, then run 2nd alignment on track-a1
    await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Insert voiceover at 55s',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-a1'
            ? { ...t, clips: [...t.clips, { clipId: 'vo-1', label: 'Voiceover', startSec: 55, durationSec: 5, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx2 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Close track gaps #2',
      transformCode: compactTrackCode,
      params: { trackId: 'track-a1' },
      tokensUsed: 250,
    });
    assert.equal(tx2.status, 'committed');

    // Insert a trailing gap clip on track-v1, then run 3rd alignment on track-v1
    await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Insert outro at 60s',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-v1'
            ? { ...t, clips: [...t.clips, { clipId: 'clip-4', label: 'Outro Logo', startSec: 60, durationSec: 6, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx3 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Close track gaps #3',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 250,
    });
    assert.equal(tx3.status, 'committed');

    // Verify observer automatically regression-tested and crystallized it into a 0-Token Action
    const actions = app.kernel.listActions('tenant-alpha');
    assert.equal(actions.length, 1);
    assert.equal(actions[0].autoCrystallized, true);
    assert.equal(actions[0].regressionCount, 3);

    // 4. Directly invoke the crystallized Action via 0-Token invokeAction
    const actionName = actions[0].name;
    const invoked = await app.kernel.invokeAction({
      name: actionName,
      actor: EDITOR,
      params: { trackId: 'track-v1' },
    });
    assert.equal(invoked.tokensUsed, 0);
    assert.equal(invoked.status, 'committed');

    // 5. Advanced emergent capability: Agent composes actions[actionName] with global volume normalization
    const composedTx = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Compose existing align Action and normalize all clip volumes to 100%',
      transformCode: `(state, params, actions) => {
        const compacted = actions[${JSON.stringify(actionName)}](state, { trackId: params.trackId });
        return {
          ...compacted,
          tracks: compacted.tracks.map((t) => ({
            ...t,
            clips: t.clips.map((c) => ({ ...c, volumePct: 100 })),
          })),
        };
      }`,
      params: { trackId: 'track-v1' },
      tokensUsed: 180,
    });
    assert.equal(composedTx.status, 'committed');
    assert.equal(
      composedTx.afterState?.tracks.every((t) => t.clips.every((c) => c.volumePct === 100)),
      true,
    );

    // 6. One-click Undo monotonically restores previous state (version increments, never reuses old version)
    const verBeforeUndo = app.driver.getCurrentVersion();
    await app.kernel.undo(EDITOR, 'Revert volume adjustment');
    assert.equal(app.driver.getCurrentVersion(), verBeforeUndo + 1);
  } finally {
    await app.dispose();
  }
});

test('App B (embedded construction progress billing ledger): same StateKernel with ledger_rules.alang + approval_gate + suggest crystallization + Rollback', async () => {
  const app = await createLedgerApprovalKernel();
  try {
    // 1. Z3-verified net-payable formula gate: intentionally wrong netPayable must be rejected
    const wrongMathTx = await app.kernel.evolveState({
      actor: EDITOR,
      goal: 'Add a progress claim with miscalculated net payable',
      transformCode: `(state) => ({
        ...state,
        claims: [
          ...state.claims,
          {
            itemId: 'EST-BAD',
            description: 'Miscalculated amount',
            claimedAmount: 200000,
            approvedAmount: 200000,
            retentionAmount: 20000,
            netPayable: 199999,
          },
        ],
      })`,
    });
    assert.equal(wrongMathTx.status, 'failed');
    assert.ok(wrongMathTx.validation.issues.some((i) => i.code === 'LEDGER_NET_PAYABLE_MISMATCH'));

    // 2. Valid claim additions: because governanceMode = 'approval_gate', they must stay staged
    const addClaimCode = `(state, params) => {
      const amt = Number(params.claimedAmount);
      const retention = Math.floor(amt * state.retentionPct / 100);
      return {
        ...state,
        claims: [
          ...state.claims,
          {
            itemId: String(params.itemId),
            description: 'Additional progress billing',
            claimedAmount: amt,
            approvedAmount: amt,
            retentionAmount: retention,
            netPayable: amt - retention,
          },
        ],
      };
    }`;

    for (let i = 1; i <= 3; i += 1) {
      const tx = await app.kernel.evolveState({
        actor: EDITOR,
        goal: `Add progress claim #${i}`,
        transformCode: addClaimCode,
        params: { itemId: `EST-NEW-${i}`, claimedAmount: 100000 * i },
        tokensUsed: 300,
      });
      assert.equal(tx.status, 'staged');

      // Cannot commit directly without approval
      await assert.rejects(app.kernel.commitTransaction(tx.txId, EDITOR), /approv/i);

      // Viewer cannot approve
      await assert.rejects(
        app.kernel.approveTransaction(tx.txId, VIEWER, 'unauthorized'),
        PermissionDeniedError,
      );

      // Approver approves and commits
      await app.kernel.approveTransaction(tx.txId, APPROVER, 'Approved for posting');
      const committed = await app.kernel.commitTransaction(tx.txId, APPROVER);
      assert.equal(committed.status, 'committed');
    }

    // 3. suggest mode: detects 3 repeated billing patterns and produces a pending candidate (not yet auto-crystallized)
    assert.equal(app.kernel.listActions('tenant-alpha').length, 0);
    const candidates = app.kernel.listCrystallizationCandidates('tenant-alpha', 'pending');
    assert.equal(candidates.length, 1);
    assert.equal(candidates[0].occurrences, 3);

    // Human approves crystallization (runs automatic 3/3 historical regression test)
    const crystallized = await app.kernel.approveCrystallization(candidates[0].candidateId, APPROVER, {
      name: 'append_progress_claim',
      description: 'Automatically add progress billing entry using contract retention rate',
    });
    assert.equal(crystallized.autoCrystallized, false);
    assert.equal(crystallized.regressionCount, 3);

    // 4. Add 4th entry via 0-Token invokeAction (still enforced by approval_gate and claim_bounds_rule)
    const replayTx = await app.kernel.invokeAction({
      name: 'append_progress_claim',
      actor: EDITOR,
      params: { itemId: 'EST-NEW-4', claimedAmount: 200000 },
    });
    assert.equal(replayTx.tokensUsed, 0);
    assert.equal(replayTx.status, 'staged');

    // 5. One-click Rollback monotonically restores v0 state
    const verBeforeRollback = app.driver.getCurrentVersion();
    const restored = await app.kernel.rollbackTo(0, APPROVER, 'Period-end re-settlement');
    assert.equal(restored.claims.length, 2);
    assert.equal(app.driver.getCurrentVersion(), verBeforeRollback + 1);
  } finally {
    await app.dispose();
  }
});
