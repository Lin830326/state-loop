import type { ActorContext } from '../../src/index.ts';
import { createLedgerApprovalKernel } from './ledger-approval.ts';
import { createTimelineEditorKernel } from './timeline-editor.ts';

async function main(): Promise<void> {
  const editor: ActorContext = {
    userId: 'wuhe-creator',
    tenantId: 'tenant-alpha',
    roles: ['editor'],
    permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'recipe:promote'],
    rlsScope: {},
  };

  const approver: ActorContext = {
    userId: 'finance-controller',
    tenantId: 'tenant-alpha',
    roles: ['approver'],
    permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback', 'recipe:promote'],
    rlsScope: {},
  };

  console.log('=== [App A] Embedded Non-Linear Timeline Editor (direct_tx + auto crystallization) ===');
  const timelineApp = await createTimelineEditorKernel();
  try {
    const ctx = await timelineApp.kernel.getAgentContext(editor);
    console.log(`  .al rules loaded by Agent: ${ctx.rulesSource.length} (${ctx.rulesSource[0]?.name})`);

    // Emergent capability: without a preset Action, the Agent writes a transform to close gaps on a single track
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

    // 1st pass: compact track-v1 (initially has gaps)
    const tx1 = await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '1st pass: close track gaps',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 320,
    });
    console.log(`  1st evolveState: status=${tx1.status}, version=v${tx1.nextVersion}`);

    // Insert a voiceover clip on track-a1 leaving a gap, then run 2nd pass on track-a1
    await timelineApp.kernel.evolveState({
      actor: editor,
      goal: 'Insert voiceover clip at 55s',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-a1'
            ? { ...t, clips: [...t.clips, { clipId: 'vo-1', label: 'Voiceover', startSec: 55, durationSec: 5, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx2 = await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '2nd pass: close track gaps',
      transformCode: compactTrackCode,
      params: { trackId: 'track-a1' },
      tokensUsed: 320,
    });
    console.log(`  2nd evolveState: status=${tx2.status}, version=v${tx2.nextVersion}`);

    // Insert an outro clip on track-v1 leaving a gap, then run 3rd pass on track-v1
    await timelineApp.kernel.evolveState({
      actor: editor,
      goal: 'Insert outro clip at 60s',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-v1'
            ? { ...t, clips: [...t.clips, { clipId: 'clip-4', label: 'Outro', startSec: 60, durationSec: 6, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx3 = await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '3rd pass: close track gaps',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 320,
    });
    console.log(`  3rd evolveState: status=${tx3.status}, version=v${tx3.nextVersion}`);

    const autoActions = timelineApp.kernel.listActions('tenant-alpha');
    console.log(`  Auto-crystallized 0-Token Actions: ${autoActions.map((a) => `${a.name} (${a.regressionCount} regressions)`).join(', ')}`);

    // Subsequent calls can invoke the 0-Token Action directly or compose it into new transforms
    const actionTx = await timelineApp.kernel.invokeAction({
      name: autoActions[0].name,
      actor: editor,
      params: { trackId: 'track-v1' },
    });
    console.log(`  0-Token invokeAction done: tokensUsed=${actionTx.tokensUsed}, status=${actionTx.status}`);

    await timelineApp.kernel.undo(editor, 'Revert last seam adjustment');
    console.log(`  One-click Undo complete, current version: v${timelineApp.driver.getCurrentVersion()}`);
  } finally {
    await timelineApp.dispose();
  }

  console.log('\n=== [App B] Embedded Engineering Progress Claim Approval (approval_gate + suggest) ===');
  const ledgerApp = await createLedgerApprovalKernel();
  try {
    const addClaimCode = `(state, params) => {
      const amt = Number(params.claimedAmount);
      const retention = Math.floor(amt * state.retentionPct / 100);
      const nextClaims = [
        ...state.claims,
        {
          itemId: String(params.itemId),
          description: String(params.description || 'New progress claim item'),
          claimedAmount: amt,
          approvedAmount: amt,
          retentionAmount: retention,
          netPayable: amt - retention,
        },
      ];
      return { ...state, claims: nextClaims };
    }`;

    const stagedTx = await ledgerApp.kernel.evolveState({
      actor: editor,
      goal: 'Add Phase 3 waterproofing progress claim',
      transformCode: addClaimCode,
      params: { itemId: 'EST-03', description: 'Roof waterproofing works', claimedAmount: 500000 },
      tokensUsed: 410,
    });
    console.log(`  evolveState status: ${stagedTx.status} (intercepted by approval_gate, cannot post directly)`);

    await ledgerApp.kernel.approveTransaction(stagedTx.txId, approver, 'Verified and approved for payment');
    const committed = await ledgerApp.kernel.commitTransaction(stagedTx.txId, approver);
    console.log(`  Approved and committed by controller: v${committed.nextVersion}, total payable items=${committed.afterState?.claims.length}`);
  } finally {
    await ledgerApp.dispose();
  }
}

await main();
