import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { ActorContext, KernelPlanner } from '../../../src/index.ts';
import type { PotaoStoryState } from './adapter.ts';
import { createPotaoDeckKernel } from './adapter.ts';

const UPDATE_SLIDE_TITLE_CODE = `(state, params) => {
  const idx = Number(params.pageIndex);
  const nextTitle = String(params.title);
  return {
    ...state,
    pages: state.pages.map((page, i) => (i === idx ? { ...page, title: nextTitle } : page)),
  };
}`;

function parseOutArg(argv: string[]): string | undefined {
  const idx = argv.indexOf('--out');
  if (idx >= 0 && argv[idx + 1]) {
    return resolve(argv[idx + 1]);
  }
  return undefined;
}

async function main(): Promise<void> {
  const customOutDir = parseOutArg(process.argv.slice(2));
  const workRoot = await mkdtemp(join(tmpdir(), 'state-loop-potao-pilot-'));
  const renderDir = customOutDir ?? join(workRoot, 'out');
  const dbPath = join(workRoot, 'potao-pilot.sqlite');

  const editor: ActorContext = {
    userId: 'wuhe-presenter',
    tenantId: 'tenant-potao',
    roles: ['editor'],
    permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'recipe:promote'],
    rlsScope: {},
  };

  console.log('=== [Potao Deck Real-World Pilot] Zero-Invasion StateKernel Integration ===');
  console.log(`  Output target directory: ${renderDir}`);

  try {
    const app = await createPotaoDeckKernel(undefined, {
      governanceMode: 'direct_tx',
      crystallizationMode: 'auto',
      crystallizationThreshold: 3,
      dbPath,
      outDir: renderDir,
      tenantId: editor.tenantId,
    });

    try {
      const ctx = await app.kernel.getAgentContext(editor);
      console.log(`  Attached A-Lang specs: ${ctx.rulesSource.map((r) => r.name).join(', ')} (${ctx.state.pages.length} slides)`);

      // 1. fulfill() self-healing demo: 1st attempt writes an overlong title rejected by dual-layer rules; 2nd attempt trims it within 12 chars
      const selfHealPlanner: KernelPlanner<PotaoStoryState> = async ({ attempt }) => {
        if (attempt === 1) {
          return {
            transformCode: UPDATE_SLIDE_TITLE_CODE,
            tokensUsed: 210,
          };
        }
        return {
          transformCode: UPDATE_SLIDE_TITLE_CODE,
          tokensUsed: 160,
        };
      };

      const healRes = await app.kernel.fulfill({
        actor: editor,
        goal: 'Shorten slide 2 title to a core pain point within 12 chars',
        params: { pageIndex: 1, title: 'This title intentionally exceeds twelve chars to test dual-layer rejection' },
        maxAttempts: 3,
        planner: async (planCtx) => {
          if (planCtx.attempt === 1) {
            // 1st attempt intentionally exceeds length limit to trigger both A-Lang and validateStory errors
            return {
              tokensUsed: 210,
              transformCode: `(state) => ({
                ...state,
                pages: state.pages.map((p, i) =>
                  i === 1 ? { ...p, title: 'This title intentionally exceeds twelve chars to test rejection' } : p
                ),
              })`,
            };
          }
          // 2nd attempt self-heals into a concise parameterized transform (also accumulating crystallization sample #1)
          return selfHealPlanner({
            ...planCtx,
            goal: 'Shorten slide 2 title',
            params: { pageIndex: 1, title: 'Fast Deck QA' },
          }).then(() => ({
            tokensUsed: 160,
            transformCode: `(state) => {
              const target = 1;
              return (${UPDATE_SLIDE_TITLE_CODE})(state, { pageIndex: target, title: 'Fast Deck QA' });
            }`,
          }));
        },
      });
      console.log(
        `  1) fulfill() self-heal complete: route=${healRes.route}, attempts=${healRes.attempts}, intercepted=${healRes.previousErrors.length}, tokens=${healRes.totalTokensUsed}, v${healRes.tx.nextVersion}`,
      );

      // 2. Run 3 identical parameterized transforms to auto-crystallize into a 0-Token Action
      const edits = [
        { pageIndex: 2, title: '3-Layer Loop' },
        { pageIndex: 3, title: 'Fix vs Patch' },
        { pageIndex: 4, title: '3-Week Plan' },
      ];
      for (const edit of edits) {
        await app.kernel.evolveState({
          actor: editor,
          goal: `Update slide ${edit.pageIndex + 1} title to "${edit.title}"`,
          transformCode: UPDATE_SLIDE_TITLE_CODE,
          params: edit,
          tokensUsed: 180,
        });
      }

      const actions = app.kernel.listActions(editor.tenantId);
      console.log(`  2) PatternObserver auto-crystallization done: actionCount=${actions.length} (${actions[0]?.name})`);

      // 3. Hit the 0-Token Action via fulfill()
      const fastRes = await app.kernel.fulfill({
        actor: editor,
        goal: 'Update slide 6 title',
        preferredAction: actions[0]?.name,
        params: { pageIndex: 5, title: 'Team Metrics' },
      });
      console.log(
        `  3) 0-Token Action hit: route=${fastRes.route}, tokens=${fastRes.totalTokensUsed}, v${fastRes.tx.nextVersion}`,
      );

      // 4. Dispatch Transactional Outbox to run real potao-deck buildStory() producing .pptx / manifest.json / story.json
      const dispatch1 = await app.kernel.dispatchPendingEffects(editor.tenantId);
      const pptxName = `${app.driver.getFullState().fileName}.pptx`;
      const pptxInfo = await stat(join(renderDir, pptxName));
      const manifestRaw = await readFile(join(renderDir, 'manifest.json'), 'utf8');
      console.log(
        `  4) Outbox disk render complete: delivered=${dispatch1.delivered.length}, ${pptxName}=${pptxInfo.size} bytes, manifest=${manifestRaw.length} chars`,
      );

      // 5. One-click Undo v5 -> v4 and dispatch Outbox compensation to rebuild disk files
      await app.kernel.undo(editor, 'Revert slide 6 title change and rebuild via compensation');
      const compDispatch = await app.kernel.dispatchPendingEffects(editor.tenantId);
      const storyAfterUndo = JSON.parse(await readFile(join(renderDir, 'story.json'), 'utf8')) as PotaoStoryState;
      console.log(
        `  5) Undo + compensation render complete: version=v${app.driver.getCurrentVersion()}, compDelivered=${compDispatch.delivered.length}, slide 6 title restored to "${storyAfterUndo.pages[5]?.title}"`,
      );
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(workRoot, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

await main();
