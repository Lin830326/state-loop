import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import {
  ActionIntegrityError,
  AlangRulePack,
  createOpenAICompatiblePlanner,
  extractTransformCode,
} from '../src/index.ts';
import type { ActorContext, KernelPlanner } from '../src/index.ts';
import {
  DEFAULT_LEDGER_STATE,
  buildLedgerValidators,
  createLedgerApprovalKernel,
} from '../examples/embedded-apps/ledger-approval.ts';
import {
  DEFAULT_TIMELINE_STATE,
  createTimelineEditorKernel,
} from '../examples/embedded-apps/timeline-editor.ts';
import type { TimelineState } from '../examples/embedded-apps/timeline-editor.ts';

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

test('Kernel 持久記憶：SQLite 跨重啟恢復版本鏈、觀察紀錄與 0-Token Action（含 undo 不回彈）', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-kmem-'));
  const dbPath = join(tmpRoot, 'timeline.sqlite');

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

  try {
    // 階段 1：跑 3 次有效轉換觸發自動結晶，寫入 SQLite 後關閉
    const app1 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath });
    try {
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '壓縮 #1',
        transformCode: compactTrackCode,
        params: { trackId: 'track-v1' },
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '插入旁白',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) =>
            t.trackId === 'track-a1'
              ? { ...t, clips: [...t.clips, { clipId: 'vo-1', label: '旁白', startSec: 55, durationSec: 5, volumePct: 100 }] }
              : t
          ),
        })`,
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '壓縮 #2',
        transformCode: compactTrackCode,
        params: { trackId: 'track-a1' },
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '插入片尾',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) =>
            t.trackId === 'track-v1'
              ? { ...t, clips: [...t.clips, { clipId: 'clip-4', label: '片尾', startSec: 60, durationSec: 6, volumePct: 100 }] }
              : t
          ),
        })`,
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '壓縮 #3',
        transformCode: compactTrackCode,
        params: { trackId: 'track-v1' },
      });
      assert.equal(app1.driver.getCurrentVersion(), 5);
      assert.equal(app1.kernel.listActions('tenant-alpha').length, 1);
    } finally {
      await app1.dispose();
    }

    // 階段 2：模擬軟體重新啟動，驗證記憶完整恢復且 0-Token Action 直接可用，接著 undo
    const app2 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath });
    let restoredActionName = '';
    try {
      assert.equal(app2.driver.getCurrentVersion(), 5);
      const actions = app2.kernel.listActions('tenant-alpha');
      assert.equal(actions.length, 1);
      restoredActionName = actions[0].name;

      // 在重啟後新增一個有空隙的片段，然後直接 0-Token 呼叫恢復出來的 Action
      await app2.kernel.evolveState({
        actor: EDITOR,
        goal: '重啟後新增片段',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) =>
            t.trackId === 'track-v1'
              ? { ...t, clips: [...t.clips, { clipId: 'clip-5', label: '花絮', startSec: 70, durationSec: 4, volumePct: 100 }] }
              : t
          ),
        })`,
      });
      const tx = await app2.kernel.invokeAction({
        name: restoredActionName,
        actor: EDITOR,
        params: { trackId: 'track-v1' },
      });
      assert.equal(tx.tokensUsed, 0);
      assert.equal(tx.nextVersion, 7);

      await app2.kernel.undo(EDITOR, '撤銷 v7 還原 v6 狀態為單調遞增 v8');
      assert.equal(app2.driver.getCurrentVersion(), 8);
    } finally {
      await app2.dispose();
    }

    // 階段 3：再次重啟確認 undo 後的單調版本 v8 完整持久化不回彈，且 usageCount 也被記住
    const app3 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath });
    try {
      assert.equal(app3.driver.getCurrentVersion(), 8);
      const action = app3.kernel.listActions('tenant-alpha')[0];
      assert.equal(action.name, restoredActionName);
      assert.equal(action.usageCount, 1);
    } finally {
      await app3.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Kernel 防竄改驗簽：外部偷改 SQLite kernel_actions 程式碼必須在載入時拋出 ActionIntegrityError', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-tamper-'));
  const dbPath = join(tmpRoot, 'tamper.sqlite');

  try {
    const app1 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, {
      dbPath,
      crystallizationThreshold: 1,
    });
    try {
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: '單次即結晶',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) => ({
            ...t,
            clips: t.clips.map((c) => ({ ...c, volumePct: 100 })),
          })),
        })`,
      });
      assert.equal(app1.kernel.listActions('tenant-alpha').length, 1);
    } finally {
      await app1.dispose();
    }

    // 模擬攻擊者直接開啟 SQLite 檔偷改 Action 的 sourceCode
    const rawDb = new DatabaseSync(dbPath);
    try {
      const row = rawDb.prepare('SELECT action_id, payload_json FROM kernel_actions LIMIT 1').get() as {
        action_id: string;
        payload_json: string;
      };
      const parsed = JSON.parse(row.payload_json) as { sourceCode: string };
      parsed.sourceCode = '(state) => { while(true){} return state; }';
      rawDb
        .prepare('UPDATE kernel_actions SET payload_json = ? WHERE action_id = ?')
        .run(JSON.stringify(parsed), row.action_id);
    } finally {
      rawDb.close();
    }

    await assert.rejects(
      createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath }),
      ActionIntegrityError,
    );
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('fulfill() 自癒閉環 + Action-First 優先路由 + 邊界退回湧現 + OpenAI-Compatible Planner', async () => {
  const app = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, {
    crystallizationThreshold: 1,
  });

  try {
    let fetchCalls = 0;
    const mockFetch: typeof fetch = async () => {
      fetchCalls += 1;
      if (fetchCalls === 1) {
        // 第 1 次故意寫出音量 260% 違反 timeline_rules.alang
        return new Response(
          JSON.stringify({
            usage: { total_tokens: 180 },
            choices: [
              {
                message: {
                  content:
                    '```javascript\n(state, params) => ({ ...state, tracks: state.tracks.map((t) => ({ ...t, clips: t.clips.map((c) => ({ ...c, volumePct: Number(params.badOrGood || 260) })) })) })\n```',
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      // 第 2 次看到錯誤回饋後修正成合規音量（此處刻意依 params.targetVolume 讓後續可測退回）
      return new Response(
        JSON.stringify({
          usage: { total_tokens: 140 },
          choices: [
            {
              message: {
                content:
                  '```ts\n(state, params) => ({ ...state, tracks: state.tracks.map((t) => ({ ...t, clips: t.clips.map((c) => ({ ...c, volumePct: Number(params.targetVolume ?? 100) })) })) })\n```',
              },
            },
          ],
        }),
        { status: 200 },
      );
    };

    const ollamaPlanner = createOpenAICompatiblePlanner<TimelineState>({
      baseUrl: 'http://127.0.0.1:11434/v1',
      model: 'qwen2.5-coder:14b',
      fetchImpl: mockFetch,
    });

    assert.equal(extractTransformCode('```js\n(s) => s;\n```'), '(s) => s');

    // 1. 首次意圖未命中任何 Action -> 喚醒 Planner -> 撞到 volume_over_limit -> 第 2 次自癒成功並結晶
    const res1 = await app.kernel.fulfill({
      actor: EDITOR,
      goal: '調整整體音量',
      params: { targetVolume: 95 },
      planner: ollamaPlanner,
      maxAttempts: 3,
    });
    assert.equal(res1.route, 'agent_emergent');
    assert.equal(res1.attempts, 2);
    assert.equal(res1.totalTokensUsed, 320); // 180 + 140
    assert.equal(res1.previousErrors.length, 1);
    assert.ok(res1.previousErrors[0].issues.some((i) => i.code.includes('volume_over_limit')));

    const action = app.kernel.listActions('tenant-alpha')[0];
    assert.ok(action);

    // 2. 第二次命中同類意圖 -> 優先走 0-Token Action（不會呼叫 Planner / fetchCalls 不增加）
    const prevFetchCalls = fetchCalls;
    const res2 = await app.kernel.fulfill({
      actor: EDITOR,
      goal: '再次調整音量',
      preferredAction: action.name,
      params: { targetVolume: 80 },
      planner: ollamaPlanner,
    });
    assert.equal(res2.route, 'crystallized_action');
    assert.equal(res2.totalTokensUsed, 0);
    assert.equal(fetchCalls, prevFetchCalls);

    // 3. 當舊 Action 在特殊邊界輸入 (targetVolume: 300) 撞到 .alang 規則時，自動退回 Planner 補位
    const fallbackPlanner: KernelPlanner<TimelineState> = async ({ previousErrors }) => {
      assert.equal(previousErrors.length, 0);
      return {
        tokensUsed: 90,
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) => ({
            ...t,
            clips: t.clips.map((c) => ({ ...c, volumePct: 200 })),
          })),
        })`,
      };
    };

    const res3 = await app.kernel.fulfill({
      actor: EDITOR,
      goal: '把音量調到最大安全上限',
      preferredAction: action.name,
      params: { targetVolume: 300 }, // 讓舊 Action 撞牆
      planner: fallbackPlanner,
    });
    assert.equal(res3.route, 'agent_fallback');
    assert.ok(res3.fallbackReason?.includes('volume_over_limit'));
    assert.equal(res3.totalTokensUsed, 90);
    assert.equal(res3.tx.status, 'committed');
  } finally {
    await app.dispose();
  }
});

test('規則升級自動健檢：.alang 收緊限制後 revalidateActions 自動淘汰過期 Action 並改由新湧現接手', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-reval-'));
  const dbPath = join(tmpRoot, 'ledger.sqlite');
  const initialState = {
    ...DEFAULT_LEDGER_STATE,
    retentionPct: 18, // 在舊規則 <= 20% 下合法，但在新規則 <= 15% 下會過期
  };

  let newPack: AlangRulePack | undefined;
  try {
    const app1 = await createLedgerApprovalKernel(initialState, {
      dbPath,
      crystallizationThreshold: 2,
    });

    const addClaimCode = `(state, params) => {
      const amt = Number(params.claimedAmount);
      const retention = Math.floor(amt * state.retentionPct / 100);
      return {
        ...state,
        claims: [
          ...state.claims,
          {
            itemId: String(params.itemId),
            description: '期中估驗',
            claimedAmount: amt,
            approvedAmount: amt,
            retentionAmount: retention,
            netPayable: amt - retention,
          },
        ],
      };
    }`;

    try {
      for (let i = 1; i <= 2; i += 1) {
        const tx = await app1.kernel.evolveState({
          actor: EDITOR,
          goal: `第 ${i} 次追加請款`,
          transformCode: addClaimCode,
          params: { itemId: `EST-R-${i}`, claimedAmount: 100000 * i },
        });
        await app1.kernel.approveTransaction(tx.txId, APPROVER, '核准');
        await app1.kernel.commitTransaction(tx.txId, APPROVER);
      }

      const candidates = app1.kernel.listCrystallizationCandidates('tenant-alpha', 'pending');
      assert.equal(candidates.length, 1);
      await app1.kernel.approveCrystallization(candidates[0].candidateId, APPROVER, {
        name: 'append_claim_v1',
        description: '依專案保留款比例追加估驗款',
      });
      assert.equal(app1.kernel.listActions('tenant-alpha').length, 1);
    } finally {
      await app1.dispose();
    }

    // 2. 老闆把規範從 retention_pct <= 20 收緊到 <= 15，以相同 dbPath 重開並執行 revalidateActions
    const strictSpecPath = join(tmpRoot, 'ledger_rules_v2.alang');
    await writeFile(
      strictSpecPath,
      `
      (module "ledger_approval_rules_v2")
      (rule claim_bounds_rule
        (inputs
          (contract_limit (int 1 100000000))
          (claimed_amount (int 0 200000000))
          (retention_pct (int 0 50)))
        (require (<= claimed_amount contract_limit) "claim_exceeds_contract")
        (require (<= retention_pct 15) "retention_pct_too_high"))

      (transform compute_net_payable
        (inputs
          (approved_amount (int 0 100000000))
          (retention_amount (int 0 100000000)))
        (outputs
          (net_payable (int 0 100000000)))
        (require (<= retention_amount approved_amount) "retention_gt_approved")
        (emit net_payable (- approved_amount retention_amount)))
      `,
      'utf8',
    );

    const app2 = await createLedgerApprovalKernel(initialState, {
      dbPath,
      specPath: strictSpecPath,
      crystallizationThreshold: 2,
    });

    try {
      // 也可測試熱更新 updateRules + revalidateActions
      newPack = await AlangRulePack.compileFromFile(strictSpecPath);
      app2.kernel.updateRules([newPack], buildLedgerValidators(newPack));

      const report = await app2.kernel.revalidateActions(APPROVER);
      assert.equal(report.checkedCount, 1);
      assert.equal(report.keptActions.length, 0);
      assert.equal(report.invalidatedActions.length, 1);
      assert.equal(report.invalidatedActions[0].name, 'append_claim_v1');
      assert.ok(report.invalidatedActions[0].reason.includes('retention_pct_too_high'));

      // 現役清單與 AgentContext 都不會再出現過期 Action，且直接呼叫會被拒
      assert.equal(app2.kernel.listActions('tenant-alpha').length, 0);
      assert.equal(app2.kernel.listActions('tenant-alpha', true)[0].status, 'invalidated');
      const ctx = await app2.kernel.getAgentContext(EDITOR);
      assert.equal(ctx.availableActions.length, 0);
      await assert.rejects(
        app2.kernel.invokeAction({
          name: 'append_claim_v1',
          actor: EDITOR,
          params: { itemId: 'EST-X', claimedAmount: 50000 },
        }),
        /ACTION_INVALIDATED/,
      );

      // 透過 fulfill() 即使指明舊名稱，也會安全退回 Planner 依新版 <= 15% 規則產出合規方案
      const res = await app2.kernel.fulfill({
        actor: EDITOR,
        goal: '依新版規定追加估驗請款',
        preferredAction: 'append_claim_v1',
        params: { itemId: 'EST-V2', claimedAmount: 100000 },
        planner: async () => ({
          tokensUsed: 110,
          transformCode: `(state, params) => {
            const amt = Number(params.claimedAmount);
            const nextPct = Math.min(state.retentionPct, 15);
            const retention = Math.floor(amt * nextPct / 100);
            return {
              ...state,
              retentionPct: nextPct,
              claims: [
                ...state.claims,
                {
                  itemId: String(params.itemId),
                  description: '符合新版 15% 保留款估驗',
                  claimedAmount: amt,
                  approvedAmount: amt,
                  retentionAmount: retention,
                  netPayable: amt - retention,
                },
              ],
            };
          }`,
        }),
      });
      assert.equal(res.tx.status, 'staged');
      assert.equal(res.tx.afterState?.retentionPct, 15);
    } finally {
      if (newPack) await newPack.dispose();
      await app2.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
