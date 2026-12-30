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
  ? 'Optional sibling repo ../potao-deck not installed (auto-skipped in standalone public repo)'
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
  'Potao Pilot 1: A-Lang + validateStory dual defense, fulfill() self-healing, Outbox real deck generation, and Undo compensation restore',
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
          // Intentionally exceed the 12-char non-Cover page limit to verify both A-Lang and potao validateStory report errors
          return {
            tokensUsed: 200,
            transformCode: `(state) => ({
              ...state,
              pages: state.pages.map((p, i) =>
                i === 1 ? { ...p, title: 'This test title intentionally exceeds twelve chars' } : p
              ),
            })`,
          };
        }
        return {
          tokensUsed: 150,
          transformCode: `(state) => ({
            ...state,
            pages: state.pages.map((p, i) =>
              i === 1 ? { ...p, title: '3x Faster' } : p
            ),
          })`,
        };
      };

      const healed = await app.kernel.fulfill({
        actor: EDITOR_A,
        goal: 'Adjust page 2 title strictly within the 12-char limit',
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
        'Should include A-Lang slide_text_budget_rule:title_too_long blocking code',
      );
      assert.ok(
        firstIssues.some((i) => i.code === 'POTAO_VALIDATE_STORY_ERROR'),
        'Should also include native potao-deck validateStory error code',
      );

      assert.equal(app.driver.getCurrentVersion(), 1);
      assert.equal(app.kernel.listOutboxEffects(TENANT, 'pending').length, 1);

      // 1. Dispatch Outbox: generate real .pptx / manifest.json / story.json
      const d1 = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(d1.delivered.length, 1);

      const pptxPath = join(outDir, `${sampleV0.fileName}.pptx`);
      const pptxStat = await stat(pptxPath);
      assert.ok(pptxStat.size > 1024, 'Should generate a real non-empty .pptx file');

      const manifestV1 = await readFile(join(outDir, 'manifest.json'), 'utf8');
      assert.ok(manifestV1.includes('3x Faster'));

      const storyV1 = JSON.parse(await readFile(join(outDir, 'story.json'), 'utf8')) as PotaoStoryState;
      assert.equal(storyV1.pages[1]?.title, '3x Faster');

      // 2. Repeated dispatch must be idempotent (0 re-executions)
      const d2 = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(d2.processed, 0);

      // 3. After Undo back to v0, Outbox enqueues compensation and restores disk files to v0 content
      await app.kernel.undo(EDITOR_A, 'Restore original sample deck v0');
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
      assert.ok(!manifestV0Restored.includes('3x Faster'));
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test(
  'Potao Pilot 2: 3 repeated patterns auto-crystallize + SQLite signed recovery across restart + 0-Token fulfill() hit',
  { skip: SKIP_IF_NO_SIBLING },
  async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-potao-t2-'));
  const dbPath = join(tmpRoot, 'pilot2.sqlite');
  let crystallizedName = '';

  try {
    // Phase 1: accumulate 3 identical parameterized title-edit patterns to trigger PatternObserver auto-crystallization into SQLite
    const app1 = await createPotaoDeckKernel(undefined, {
      governanceMode: 'direct_tx',
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      dbPath,
      tenantId: TENANT,
    });

    try {
      const edits = [
        { pageIndex: 1, title: 'Pain Point 1' },
        { pageIndex: 2, title: 'Flow Step 2' },
        { pageIndex: 3, title: 'Compare 3' },
      ];
      for (const edit of edits) {
        const tx = await app1.kernel.evolveState({
          actor: EDITOR_A,
          goal: `Refine page ${edit.pageIndex + 1} title`,
          transformCode: UPDATE_SLIDE_TITLE_CODE,
          params: edit,
          tokensUsed: 180,
        });
        assert.equal(tx.status, 'committed');
      }

      const actions = app1.kernel.listActions(TENANT);
      assert.equal(actions.length, 1, 'Should auto-crystallize 1 Action after 3rd commit');
      crystallizedName = actions[0].name;
    } finally {
      await app1.dispose();
    }

    // Phase 2: simulate restart recovering state and signed Action from SQLite, then hit 0-Token execution via fulfill()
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
        goal: 'Change page 5 title to Roadmap v2',
        preferredAction: crystallizedName,
        params: { pageIndex: 4, title: 'Roadmap v2' },
        planner: failIfCalledPlanner,
      });

      assert.equal(res.route, 'crystallized_action');
      assert.equal(res.totalTokensUsed, 0);
      assert.equal(llmCalled, false);
      assert.equal(app2.driver.getCurrentVersion(), 4);
      assert.equal(app2.driver.getFullState().pages[4]?.title, 'Roadmap v2');
    } finally {
      await app2.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test(
  'Potao Pilot 3: approval_gate multi-user conflict -> StaleTransactionError -> rebaseTransaction clears stale approval & recomputes -> Outbox merged output',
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
      // 1. A and B simultaneously draft proposals editing different pages based on v0
      const txA = await app.kernel.evolveState({
        actor: EDITOR_A,
        goal: 'A edits page 2 pain-point title',
        transformCode: UPDATE_SLIDE_TITLE_CODE,
        params: { pageIndex: 1, title: 'Pain Summary' },
      });
      const txB = await app.kernel.evolveState({
        actor: EDITOR_B,
        goal: 'B edits page 3 flow title',
        transformCode: UPDATE_SLIDE_TITLE_CODE,
        params: { pageIndex: 2, title: 'Dual Loop' },
      });

      assert.equal(txA.status, 'staged');
      assert.equal(txB.status, 'staged');
      assert.equal(txA.baseVersion, 0);
      assert.equal(txB.baseVersion, 0);

      // 2. Approve txA first (based on v0), but approve and commit txB ahead of it to produce v1
      await app.kernel.approveTransaction(txA.txId, APPROVER, 'Approve v0 txA first');
      await app.kernel.approveTransaction(txB.txId, APPROVER, 'Approve and release txB first');
      const committedB = await app.kernel.commitTransaction(txB.txId, APPROVER);
      assert.equal(committedB.status, 'committed');
      assert.equal(app.driver.getCurrentVersion(), 1);

      // 3. Attempting to directly commit stale v0 txA -> blocked by optimistic lock StaleTransactionError
      await assert.rejects(
        app.kernel.commitTransaction(txA.txId, APPROVER),
        StaleTransactionError,
      );

      // 4. Rebase txA onto v1 and clear stale approval
      const rebasedA = await app.kernel.rebaseTransaction(txA.txId, EDITOR_A);
      assert.equal(rebasedA.status, 'staged');
      assert.equal(rebasedA.baseVersion, 1);
      assert.equal(rebasedA.nextVersion, 2);
      assert.equal(rebasedA.approval, undefined, 'Rebase must clear stale approval signature');
      assert.equal(rebasedA.afterState?.pages[1]?.title, 'Pain Summary');
      assert.equal(rebasedA.afterState?.pages[2]?.title, 'Dual Loop');

      // 5. Direct commit before re-approval must be blocked
      await assert.rejects(
        app.kernel.commitTransaction(txA.txId, APPROVER),
        /approv/i,
      );

      // 6. After re-approval, commit cleanly to v2 and render deck containing both A and B edits via Outbox
      await app.kernel.approveTransaction(txA.txId, APPROVER, 'Re-approve rebased version');
      const committedA = await app.kernel.commitTransaction(txA.txId, APPROVER);
      assert.equal(committedA.status, 'committed');
      assert.equal(app.driver.getCurrentVersion(), 2);

      const dispatched = await app.kernel.dispatchPendingEffects(TENANT);
      assert.equal(dispatched.delivered.length, 2);

      const finalStory = JSON.parse(
        await readFile(join(outDir, 'story.json'), 'utf8'),
      ) as PotaoStoryState;
      assert.equal(finalStory.pages[1]?.title, 'Pain Summary');
      assert.equal(finalStory.pages[2]?.title, 'Dual Loop');
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
