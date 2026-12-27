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

test('AlangRulePack：矛盾或不合法的 .alang 規則在載入階段即被 Z3 攔截', async () => {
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

test('軟體 A（內嵌非線性時間軸剪輯器）：.alang 原文可見 + 規則把關 + 湧現能力 + 自動結晶 + 組合 Action + Undo', async () => {
  const app = await createTimelineEditorKernel();
  try {
    // 1. Agent 上下文直接拿到 .alang 規格原文（不需猜黑盒規則）
    const ctx = await app.kernel.getAgentContext(EDITOR);
    assert.equal(ctx.rulesSource.length, 1);
    assert.ok(ctx.rulesSource[0].source.includes('clip_bounds_rule'));

    // 2. 違反 timeline_rules.alang（例如音量 260% 或片段超出總長）必被攔截且主狀態保持 v0
    const badTx = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '把音量調成爆音 260%',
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

    // 3. 觀察自動結晶（auto 模式，門檻 3 次）：連續執行 3 次同結構的「修整軌道空隙」轉換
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

    // 第 1 次：對 track-v1（原本 clip-2 在 15s、clip-3 在 32s 有空隙）做對齊
    const tx1 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '修整軌道空隙 #1',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 250,
    });
    assert.equal(tx1.status, 'committed');

    // 在 track-a1 新增一個有空隙的片段後，第 2 次對 track-a1 做對齊
    await app.kernel.evolveState({
      actor: EDITOR,
      goal: '插入旁白在 55 秒處',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-a1'
            ? { ...t, clips: [...t.clips, { clipId: 'vo-1', label: '旁白', startSec: 55, durationSec: 5, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx2 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '修整軌道空隙 #2',
      transformCode: compactTrackCode,
      params: { trackId: 'track-a1' },
      tokensUsed: 250,
    });
    assert.equal(tx2.status, 'committed');

    // 在 track-v1 尾端再插入一個空隙片段後，第 3 次對 track-v1 做對齊
    await app.kernel.evolveState({
      actor: EDITOR,
      goal: '插入片尾在 60 秒處',
      transformCode: `(state) => ({
        ...state,
        tracks: state.tracks.map((t) =>
          t.trackId === 'track-v1'
            ? { ...t, clips: [...t.clips, { clipId: 'clip-4', label: '片尾 Logo', startSec: 60, durationSec: 6, volumePct: 100 }] }
            : t
        ),
      })`,
    });
    const tx3 = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '修整軌道空隙 #3',
      transformCode: compactTrackCode,
      params: { trackId: 'track-v1' },
      tokensUsed: 250,
    });
    assert.equal(tx3.status, 'committed');

    // 確認已被觀察器自動回歸驗證並固化為 0-Token Action
    const actions = app.kernel.listActions('tenant-alpha');
    assert.equal(actions.length, 1);
    assert.equal(actions[0].autoCrystallized, true);
    assert.equal(actions[0].regressionCount, 3);

    // 4. 直接以 0-Token invokeAction 執行已結晶 Action
    const actionName = actions[0].name;
    const invoked = await app.kernel.invokeAction({
      name: actionName,
      actor: EDITOR,
      params: { trackId: 'track-v1' },
    });
    assert.equal(invoked.tokensUsed, 0);
    assert.equal(invoked.status, 'committed');

    // 5. 湧現能力進階驗證：Agent 寫新程式直接組合呼叫 actions[actionName] 再疊加全局音量正規化
    const composedTx = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '組合既有對齊 Action 並把所有片段音量壓平到 100%',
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

    // 6. 一鍵 Undo 單調遞增還原至前一版本狀態（版本號 +1 不重用）
    const verBeforeUndo = app.driver.getCurrentVersion();
    await app.kernel.undo(EDITOR, '還原音量調整');
    assert.equal(app.driver.getCurrentVersion(), verBeforeUndo + 1);
  } finally {
    await app.dispose();
  }
});

test('軟體 B（內嵌工程估驗請款核銷）：同一 StateKernel 換掛 ledger_rules.alang + approval_gate + suggest 結晶 + Rollback', async () => {
  const app = await createLedgerApprovalKernel();
  try {
    // 1. Z3 證明的實付金額公式把關：故意算錯 netPayable 必被擋下
    const wrongMathTx = await app.kernel.evolveState({
      actor: EDITOR,
      goal: '新增一筆實付計算錯誤的估驗單',
      transformCode: `(state) => ({
        ...state,
        claims: [
          ...state.claims,
          {
            itemId: 'EST-BAD',
            description: '算錯金額',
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

    // 2. 正確新增請款項目：由於 governanceMode = 'approval_gate'，必停在 staged
    const addClaimCode = `(state, params) => {
      const amt = Number(params.claimedAmount);
      const retention = Math.floor(amt * state.retentionPct / 100);
      return {
        ...state,
        claims: [
          ...state.claims,
          {
            itemId: String(params.itemId),
            description: '追加工程估驗',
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
        goal: `追加第 ${i} 筆估驗`,
        transformCode: addClaimCode,
        params: { itemId: `EST-NEW-${i}`, claimedAmount: 100000 * i },
        tokensUsed: 300,
      });
      assert.equal(tx.status, 'staged');

      // 未核准不可直接 Commit
      await assert.rejects(app.kernel.commitTransaction(tx.txId, EDITOR), /人工核准/);

      // Viewer 不可核准
      await assert.rejects(
        app.kernel.approveTransaction(tx.txId, VIEWER, '越權'),
        PermissionDeniedError,
      );

      // Approver 核准並 Commit
      await app.kernel.approveTransaction(tx.txId, APPROVER, '合格准予過帳');
      const committed = await app.kernel.commitTransaction(tx.txId, APPROVER);
      assert.equal(committed.status, 'committed');
    }

    // 3. suggest 模式：偵測到 3 次重複請款模式，產生待審候選（尚未自動變成 Action）
    assert.equal(app.kernel.listActions('tenant-alpha').length, 0);
    const candidates = app.kernel.listCrystallizationCandidates('tenant-alpha', 'pending');
    assert.equal(candidates.length, 1);
    assert.equal(candidates[0].occurrences, 3);

    // 人工確認結晶（內含 3/3 歷史樣本自動回歸測試）
    const crystallized = await app.kernel.approveCrystallization(candidates[0].candidateId, APPROVER, {
      name: 'append_progress_claim',
      description: '依合約保留款比例自動追加工程估驗請款項',
    });
    assert.equal(crystallized.autoCrystallized, false);
    assert.equal(crystallized.regressionCount, 3);

    // 4. 用 0-Token invokeAction 追加第 4 筆（仍強制經過 approval_gate 與 claim_bounds_rule！）
    const replayTx = await app.kernel.invokeAction({
      name: 'append_progress_claim',
      actor: EDITOR,
      params: { itemId: 'EST-NEW-4', claimedAmount: 200000 },
    });
    assert.equal(replayTx.tokensUsed, 0);
    assert.equal(replayTx.status, 'staged');

    // 5. 一鍵 Rollback 單調遞增還原 v0 狀態
    const verBeforeRollback = app.driver.getCurrentVersion();
    const restored = await app.kernel.rollbackTo(0, APPROVER, '期末重新結算');
    assert.equal(restored.claims.length, 2);
    assert.equal(app.driver.getCurrentVersion(), verBeforeRollback + 1);
  } finally {
    await app.dispose();
  }
});
