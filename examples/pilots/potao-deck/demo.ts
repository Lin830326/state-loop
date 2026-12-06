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

  console.log('=== [Potao Deck Real-World Pilot] 零侵入掛載 StateKernel ===');
  console.log(`  輸出目標目錄：${renderDir}`);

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
      console.log(`  已掛載 A-Lang 規格：${ctx.rulesSource.map((r) => r.name).join(', ')}（共 ${ctx.state.pages.length} 頁）`);

      // 1. fulfill() 自癒示範：第 1 次寫入過長標題被雙層規則攔下，第 2 次自動精簡至 12 字內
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
        goal: '精簡第 2 頁標題為 12 字內核心痛點',
        params: { pageIndex: 1, title: '這個標題故意超過十二個字看看會不會被雙層規格擋下' },
        maxAttempts: 3,
        planner: async ({ attempt }) => {
          if (attempt === 1) {
            // 第 1 次刻意使用超長字數觸發 A-Lang + validateStory 雙重報錯
            return {
              tokensUsed: 210,
              transformCode: `(state) => ({
                ...state,
                pages: state.pages.map((p, i) =>
                  i === 1 ? { ...p, title: '這個標題故意超過十二個字看看會不會被擋下' } : p
                ),
              })`,
            };
          }
          // 第 2 次根據回饋自動精簡成參數化轉換（同時累積自動結晶樣本 #1）
          return selfHealPlanner({
            actor: editor,
            goal: '精簡第 2 頁標題',
            attempt,
            state: app.driver.getFullState(),
            rulesSource: ctx.rulesSource,
            availableActions: [],
            previousErrors: [],
            params: { pageIndex: 1, title: '三分鐘完成簡報核校' },
          }).then(() => ({
            tokensUsed: 160,
            transformCode: `(state) => {
              const target = 1;
              return (${UPDATE_SLIDE_TITLE_CODE})(state, { pageIndex: target, title: '三分鐘完成簡報核校' });
            }`,
          }));
        },
      });
      console.log(
        `  1) fulfill() 自癒完成：route=${healRes.route}, attempts=${healRes.attempts}, 攔截次數=${healRes.previousErrors.length}, tokens=${healRes.totalTokensUsed}, v${healRes.tx.nextVersion}`,
      );

      // 2. 執行 3 次相同參數化轉換以自動結晶為 0-Token Action
      const edits = [
        { pageIndex: 2, title: '三層狀態閉環' },
        { pageIndex: 3, title: '人工修訂vs治本' },
        { pageIndex: 4, title: '三週落地路線圖' },
      ];
      for (const edit of edits) {
        await app.kernel.evolveState({
          actor: editor,
          goal: `更新第 ${edit.pageIndex + 1} 頁標題為「${edit.title}」`,
          transformCode: UPDATE_SLIDE_TITLE_CODE,
          params: edit,
          tokensUsed: 180,
        });
      }

      const actions = app.kernel.listActions(editor.tenantId);
      console.log(`  2) PatternObserver 自動結晶完成：Action 數量=${actions.length}（${actions[0]?.name}）`);

      // 3. 再次透過 fulfill() 命中 0-Token Action
      const fastRes = await app.kernel.fulfill({
        actor: editor,
        goal: '更新第 6 頁標題',
        preferredAction: actions[0]?.name,
        params: { pageIndex: 5, title: '團隊效率實測數據' },
      });
      console.log(
        `  3) 0-Token Action 命中：route=${fastRes.route}, tokens=${fastRes.totalTokensUsed}, v${fastRes.tx.nextVersion}`,
      );

      // 4. 派發 Transactional Outbox，呼叫真實 potao-deck buildStory() 產出 .pptx / manifest.json / story.json
      const dispatch1 = await app.kernel.dispatchPendingEffects(editor.tenantId);
      const pptxName = `${app.driver.getFullState().fileName}.pptx`;
      const pptxInfo = await stat(join(renderDir, pptxName));
      const manifestRaw = await readFile(join(renderDir, 'manifest.json'), 'utf8');
      console.log(
        `  4) Outbox 實體算繪完成：delivered=${dispatch1.delivered.length}, ${pptxName}=${pptxInfo.size} bytes, manifest=${manifestRaw.length} chars`,
      );

      // 5. 一鍵 Undo v5 -> v4，派發 Outbox 補償重建磁碟檔案
      await app.kernel.undo(editor, '撤回第 6 頁標題調整並補償重建');
      const compDispatch = await app.kernel.dispatchPendingEffects(editor.tenantId);
      const storyAfterUndo = JSON.parse(await readFile(join(renderDir, 'story.json'), 'utf8')) as PotaoStoryState;
      console.log(
        `  5) Undo + 補償算繪完成：version=v${app.driver.getCurrentVersion()}, compDelivered=${compDispatch.delivered.length}, 第 6 頁標題還原為「${storyAfterUndo.pages[5]?.title}」`,
      );
    } finally {
      await app.dispose();
    }
  } finally {
    await rm(workRoot, { recursive: true, force: true });
  }
}

await main();
