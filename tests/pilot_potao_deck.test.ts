import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { StaleTransactionError } from '../src/index.ts';
import type { ActorContext, KernelPlanner } from '../src/index.ts';
import {
  createPotaoDeckKernel,
  loadPotaoSampleDeck,
} from '../examples/pilots/potao-deck/adapter.ts';
import type { PotaoStoryState } from '../examples/pilots/potao-deck/adapter.ts';

const HAS_POTAO_SIBLING = existsSync(
  resolve(import.meta.dirname, '../../potao-deck/src/index.mjs'),
);
const SKIP_IF_NO_SIBLING = !HAS_POTAO_SIBLING
  ? '選配外部鄰近專案 ../potao-deck 未安裝（於獨立公開倉自動略過）'
  : false;

const TENANT = 'tenant-potao';

const EDITOR_A: ActorContext = {
  userId: 'creator-a',
  tenantId: TENANT,
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:propose', 'state:commit', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

const EDITOR_B: ActorContext = {
  userId: 'creator-b',
  tenantId: TENANT,
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:propose', 'state:commit', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

const APPROVER: ActorContext = {
  userId: 'deck-reviewer',
  tenantId: TENANT,
  roles: ['approver'],
  permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

const UPDATE_SLIDE_TITLE_CODE = `(state, params) => {
  const idx = Number(params.pageIndex);
  const nextTitle = String(params.title);
  return {
    ...state,
    pages: state.pages.map((page, i) => (i === idx ? { ...page, title: nextTitle } : page)),
  };
}`;

test(
  'Potao Pilot 1：A-Lang + validateStory 雙層防線、fulfill() 自癒、Outbox 產出真實簡報與 Undo 補償還原',
  { skip: SKIP_IF_NO_SIBLING },
  async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-potao-t1-'));
  const outDir = join(tmpRoot, 'rendered');
  const dbPath = join(tmpRoot, 'pilot1.sqlite');

  try {
    const sampleV0 = await loadPotaoSampleDeck();
    const originalPage2Title = sampleV0.pages[1]?.title;
    assert.ok(originalPage2Title && originalPage2Title.length > 0);

    const app = await createPotaoDeckKernel(sampleV0, {
      governanceMode: 'direct_tx',
      crystallizationMode: 'auto',
      crystallizationThreshold: 5,
      dbPath,
      outDir,
      tenantId: TENANT,
    });

    try {
      const planner: KernelPlanner<PotaoStoryState> = async ({ attempt }) => {
        if (attempt === 1) {
          // 刻意超過非 Cover 頁面 12 字限制，驗證 A-Lang 與 potao validateStory 同時回報錯誤
          return {
            tokensUsed: 200,
            transformCode: `(state) => ({
              ...state,
              pages: state.pages.map((p, i) =>
                i === 1 ? { ...p, title: '這個測試標題明確超過十二個中文字元上限' } : p
              ),
            })`,
          };
        }
        return {
          tokensUsed: 150,
          transformCode: `(state) => ({
            ...state,
            pages: state.pages.map((p, i) =>
              i === 1 ? { ...p, title: '核對效率提升三倍' } : p
            ),
          })`,
        };
      };

      const healed = await app.kernel.fulfill({
        actor: EDITOR_A,
        goal: '調整第 2 頁標題並嚴守 12 字內邊界',
        planner,
        maxAttempts: 3,
      });

      assert.equal(healed.route, 'agent_emergent');
      assert.equal(healed.attempts, 2);
      assert.equal(healed.totalTokensUsed, 350);
      assert.equal(healed.previousErrors.length, 1);

      const firstIssues = healed.previousErrors[0].issues;
      assert.ok(
        firstIssues.some((i) => i.code === 'ALANG:slide_text_budget_rule:title_too_long'),
        '應包含 A-Lang slide_text_budget_rule:title_too_long 阻擋碼',
      );
      assert.ok(
        firstIssues.some((i) => i.code === 'POTAO_VALIDATE_STORY_ERROR'),
        '應同步包含 potao-deck 原生 validateStory 錯誤碼',
      );

      assert.equal(app.driver.getCurrentVersion(), 1);
      assert.equal(app.kernel.listOutboxEffects(TENANT, 'pending').length, 1);

      // 1. 派發 Outbox：真實產出 .pptx / manifest.json / story.json
      const d1 = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(d1.delivered.length, 1);

      const pptxPath = join(outDir, `${sampleV0.fileName}.pptx`);
      const pptxStat = await stat(pptxPath);
      assert.ok(pptxStat.size > 1024, '應產生真實且非空的 .pptx 檔案');

      const manifestV1 = await readFile(join(outDir, 'manifest.json'), 'utf8');
      assert.ok(manifestV1.includes('核對效率提升三倍'));

      const storyV1 = JSON.parse(await readFile(join(outDir, 'story.json'), 'utf8')) as PotaoStoryState;
      assert.equal(storyV1.pages[1]?.title, '核對效率提升三倍');

      // 2. 重複派發必須冪等（0 筆再執行）
      const d2 = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(d2.processed, 0);

      // 3. Undo 回 v0 後，Outbox 排入補償事件，派發後磁碟檔案同步還原為 v0 內容
      await app.kernel.undo(EDITOR_A, '還原至原始範例簡報 v0');
      assert.equal(app.driver.getCurrentVersion(), 0);

      const pendingComp = app.kernel.listOutboxEffects(TENANT, 'pending');
      assert.equal(pendingComp.length, 1);
      assert.equal(pendingComp[0]?.isCompensation, true);
      assert.equal(pendingComp[0]?.effectName, 'render_deck');

      const compDispatch = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(compDispatch.delivered.length, 1);

      const storyV0Restored = JSON.parse(
        await readFile(join(outDir, 'story.json'), 'utf8'),
      ) as PotaoStoryState;
      assert.equal(storyV0Restored.pages[1]?.title, originalPage2Title);

      const manifestV0Restored = await readFile(join(outDir, 'manifest.json'), 'utf8');
      assert.ok(!manifestV0Restored.includes('核對效率提升三倍'));
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test(
  'Potao Pilot 2：3 次重複模式自動結晶 + SQLite 跨重啟驗簽恢復 + 0-Token fulfill() 命中',
  { skip: SKIP_IF_NO_SIBLING },
  async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-potao-t2-'));
  const dbPath = join(tmpRoot, 'pilot2.sqlite');
  let crystallizedName = '';

  try {
    // 階段 1：累積 3 次相同參數化改標題模式，觸發 PatternObserver 自動結晶並寫入 SQLite
    const app1 = await createPotaoDeckKernel(undefined, {
      governanceMode: 'direct_tx',
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      dbPath,
      tenantId: TENANT,
    });

    try {
      const edits = [
        { pageIndex: 1, title: '痛點精煉一' },
        { pageIndex: 2, title: '流程精煉二' },
        { pageIndex: 3, title: '對照精煉三' },
      ];
      for (const edit of edits) {
        const tx = await app1.kernel.evolveState({
          actor: EDITOR_A,
          goal: `精煉第 ${edit.pageIndex + 1} 頁標題`,
          transformCode: UPDATE_SLIDE_TITLE_CODE,
          params: edit,
          tokensUsed: 180,
        });
        assert.equal(tx.status, 'committed');
      }

      const actions = app1.kernel.listActions(TENANT);
      assert.equal(actions.length, 1, '第 3 次提交後應自動結晶 1 個 Action');
      crystallizedName = actions[0].name;
    } finally {
      await app1.dispose();
    }

    // 階段 2：模擬重啟從 SQLite 恢復狀態與簽章保護的 Action，再用 fulfill() 達成 0-Token 執行
    const app2 = await createPotaoDeckKernel(undefined, {
      governanceMode: 'direct_tx',
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      dbPath,
      tenantId: TENANT,
    });

    try {
      assert.equal(app2.driver.getCurrentVersion(), 3);
      const restoredActions = app2.kernel.listActions(TENANT);
      assert.equal(restoredActions.length, 1);
      assert.equal(restoredActions[0]?.name, crystallizedName);

      let llmCalled = false;
      const failIfCalledPlanner: KernelPlanner<PotaoStoryState> = async () => {
        llmCalled = true;
        return { transformCode: '(s) => s', tokensUsed: 999 };
      };

      const res = await app2.kernel.fulfill({
        actor: EDITOR_A,
        goal: '將第 5 頁標題改為落地路線圖',
        preferredAction: crystallizedName,
        params: { pageIndex: 4, title: '落地路線圖' },
        planner: failIfCalledPlanner,
      });

      assert.equal(res.route, 'crystallized_action');
      assert.equal(res.totalTokensUsed, 0);
      assert.equal(llmCalled, false);
      assert.equal(app2.driver.getCurrentVersion(), 4);
      assert.equal(app2.driver.getFullState().pages[4]?.title, '落地路線圖');
    } finally {
      await app2.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test(
  'Potao Pilot 3：approval_gate 多人併發衝突 -> StaleTransactionError -> rebaseTransaction 清空舊簽核重算 -> Outbox 合併輸出',
  { skip: SKIP_IF_NO_SIBLING },
  async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-potao-t3-'));
  const outDir = join(tmpRoot, 'rendered-collab');
  const dbPath = join(tmpRoot, 'pilot3.sqlite');

  try {
    const app = await createPotaoDeckKernel(undefined, {
      governanceMode: 'approval_gate',
      crystallizationMode: 'suggest',
      crystallizationThreshold: 10,
      dbPath,
      outDir,
      tenantId: TENANT,
    });

    try {
      // 1. A 與 B 同時基於 v0 起草編輯不同頁面的提案
      const txA = await app.kernel.evolveState({
        actor: EDITOR_A,
        goal: 'A 修改第 2 頁痛點標題',
        transformCode: UPDATE_SLIDE_TITLE_CODE,
        params: { pageIndex: 1, title: '痛點重構總結' },
      });
      const txB = await app.kernel.evolveState({
        actor: EDITOR_B,
        goal: 'B 修改第 3 頁流程標題',
        transformCode: UPDATE_SLIDE_TITLE_CODE,
        params: { pageIndex: 2, title: '雙循環核心流程' },
      });

      assert.equal(txA.status, 'staged');
      assert.equal(txB.status, 'staged');
      assert.equal(txA.baseVersion, 0);
      assert.equal(txB.baseVersion, 0);

      // 2. 先核准 txA（附著於 v0），但先由 txB 搶先核准並 Commit 產生 v1
      await app.kernel.approveTransaction(txA.txId, APPROVER, '先核准 v0 版 txA');
      await app.kernel.approveTransaction(txB.txId, APPROVER, '核准並先放行 txB');
      const committedB = await app.kernel.commitTransaction(txB.txId, APPROVER);
      assert.equal(committedB.status, 'committed');
      assert.equal(app.driver.getCurrentVersion(), 1);

      // 3. 嘗試直接 Commit 基於過期 v0 的 txA -> 必須被樂觀鎖 StaleTransactionError 攔下
      await assert.rejects(
        app.kernel.commitTransaction(txA.txId, APPROVER),
        StaleTransactionError,
      );

      // 4. 對 txA 執行 rebaseTransaction：基於 v1 重算並清空過期核准
      const rebasedA = await app.kernel.rebaseTransaction(txA.txId, EDITOR_A);
      assert.equal(rebasedA.status, 'staged');
      assert.equal(rebasedA.baseVersion, 1);
      assert.equal(rebasedA.nextVersion, 2);
      assert.equal(rebasedA.approval, undefined, 'Rebase 後必須清空舊的核准簽章');
      assert.equal(rebasedA.afterState?.pages[1]?.title, '痛點重構總結');
      assert.equal(rebasedA.afterState?.pages[2]?.title, '雙循環核心流程');

      // 5. 未重新簽核前直接 Commit 必須被阻擋
      await assert.rejects(
        app.kernel.commitTransaction(txA.txId, APPROVER),
        /核准|approval/i,
      );

      // 6. 重新簽核後順利 Commit 至 v2，並透過 Outbox 算繪出同時包含 A 與 B 修改的實體簡報
      await app.kernel.approveTransaction(txA.txId, APPROVER, '對 Rebase 後版本重新核准');
      const committedA = await app.kernel.commitTransaction(txA.txId, APPROVER);
      assert.equal(committedA.status, 'committed');
      assert.equal(app.driver.getCurrentVersion(), 2);

      const dispatched = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(dispatched.delivered.length, 2);

      const finalStory = JSON.parse(
        await readFile(join(outDir, 'story.json'), 'utf8'),
      ) as PotaoStoryState;
      assert.equal(finalStory.pages[1]?.title, '痛點重構總結');
      assert.equal(finalStory.pages[2]?.title, '雙循環核心流程');
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
