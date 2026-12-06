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

  console.log('=== [軟體 A] 內嵌非線性時間軸剪輯器（direct_tx + auto 自動結晶）===');
  const timelineApp = await createTimelineEditorKernel();
  try {
    const ctx = await timelineApp.kernel.getAgentContext(editor);
    console.log(`  Agent 讀取到的 .al 規則數量：${ctx.rulesSource.length}（${ctx.rulesSource[0]?.name}）`);

    // 湧現能力：Agent 在完全沒有預設 Action 下，自由寫出「消弭單軌空隙並依序接縫」轉換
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

    // 第 1 次修整 track-v1（原本有空隙）
    const tx1 = await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '第 1 次修整軌道空隙',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 320,
    });
    console.log(`  第 1 次 evolveState：status=${tx1.status}, version=v${tx1.nextVersion}`);

    // 在 track-a1 插入新片段留出空隙，第 2 次修整 track-a1
    await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '插入旁白片段於 55 秒',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-a1'
            ? { ...t, clips: [...t.clips, { clipId: 'vo-1', label: '旁白', startSec: 55, durationSec: 5, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx2 = await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '第 2 次修整軌道空隙',
      transformCode: compactTrackCode,
      params: { trackId: 'track-a1' },
      tokensUsed: 320,
    });
    console.log(`  第 2 次 evolveState：status=${tx2.status}, version=v${tx2.nextVersion}`);

    // 在 track-v1 插入片尾片段留出空隙，第 3 次修整 track-v1
    await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '插入片尾片段於 60 秒',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-v1'
            ? { ...t, clips: [...t.clips, { clipId: 'clip-4', label: '片尾', startSec: 60, durationSec: 6, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx3 = await timelineApp.kernel.evolveState({
      actor: editor,
      goal: '第 3 次修整軌道空隙',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 320,
    });
    console.log(`  第 3 次 evolveState：status=${tx3.status}, version=v${tx3.nextVersion}`);

    const autoActions = timelineApp.kernel.listActions('tenant-alpha');
    console.log(`  觀察器自動結晶出的 0-Token Action：${autoActions.map((a) => `${a.name} (回歸 ${a.regressionCount} 次)`).join(', ')}`);

    // 之後可以直接 0-Token 呼叫，或讓新程式組合既有 Action
    const actionTx = await timelineApp.kernel.invokeAction({
      name: autoActions[0].name,
      actor: editor,
      params: { trackId: 'track-v1' },
    });
    console.log(`  0-Token invokeAction 完成：tokensUsed=${actionTx.tokensUsed}, status=${actionTx.status}`);

    await timelineApp.kernel.undo(editor, '撤銷最後一次接縫調整');
    console.log(`  已一鍵 Undo，當前版本：v${timelineApp.driver.getCurrentVersion()}`);
  } finally {
    await timelineApp.dispose();
  }

  console.log('\n=== [軟體 B] 內嵌工程估驗請款核銷（approval_gate + suggest 審核固化）===');
  const ledgerApp = await createLedgerApprovalKernel();
  try {
    const addClaimCode = `(state, params) => {
      const amt = Number(params.claimedAmount);
      const retention = Math.floor(amt * state.retentionPct / 100);
      const nextClaims = [
        ...state.claims,
        {
          itemId: String(params.itemId),
          description: String(params.description || '新增估驗項目'),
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
      goal: '新增第三期防水工程估驗請款',
      transformCode: addClaimCode,
      params: { itemId: 'EST-03', description: '屋頂防水工程', claimedAmount: 500000 },
      tokensUsed: 410,
    });
    console.log(`  evolveState 狀態：${stagedTx.status}（approval_gate 攔截，尚不可直接入帳）`);

    await ledgerApp.kernel.approveTransaction(stagedTx.txId, approver, '查驗無誤，准予計價');
    const committed = await ledgerApp.kernel.commitTransaction(stagedTx.txId, approver);
    console.log(`  主管核准並 Commit：v${committed.nextVersion}, 實付總項數=${committed.afterState?.claims.length}`);
  } finally {
    await ledgerApp.dispose();
  }
}

await main();
