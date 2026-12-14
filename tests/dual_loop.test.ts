import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  LifecycleGateError,
  LiveSampleStore,
  NarrativeReportAdapter,
  RecipeRegistry,
  StateLoopEngine,
} from '../src/index.ts';
import type { ActorContext } from '../src/index.ts';

const VALID_REPORT_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snap = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, department, metrics } = snap.data;
const rows = metrics
  .map((m) => \`<tr><td>\${m.metricId}</td><td>\${m.label}</td><td>\${m.actual}\${m.unit}</td></tr>\`)
  .join('');
const html = \`<!doctype html>
<html data-state-loop-preview="sandboxed">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>\${period}</title>
</head>
<body>
  <h1>\${period} \${department}</h1>
  <table><tbody>\${rows}</tbody></table>
</body>
</html>\`;
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'report.html'), html, 'utf8');
`;

test('雙循環引擎：冷啟動零範本 -> Promote Sample/Recipe -> /context 投影與跨租戶隔離 -> 0-Token Replay', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-dual-'));
  try {
    const sampleStore = new LiveSampleStore(join(tmpRoot, 'samples'));
    const recipeRegistry = new RecipeRegistry(join(tmpRoot, 'recipes'));
    const engine = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      sampleStore,
      recipeRegistry,
    });
    const adapter = new NarrativeReportAdapter();

    const alphaUser: ActorContext = {
      userId: 'alpha-user',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
      permissions: [
        'snapshot:read',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction' },
    };

    const betaUser: ActorContext = {
      userId: 'beta-user',
      tenantId: 'tenant-beta',
      roles: ['editor'],
      permissions: [
        'snapshot:read',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction' },
    };

    // 1. 冷啟動檢查：/context/samples 與 /context/tools 不存在，只有極簡 SKILL.md
    let coldSamplesDirExists = true;
    let coldToolsDirExists = true;
    const run1 = await engine.runTask({
      adapter,
      actor: alphaUser,
      goal: '冷啟動產出 2026-Q4 報表',
      params: { period: '2026-Q4' },
      tokensUsed: 1500,
      executor: async ({ sandbox }) => {
        coldSamplesDirExists = existsSync(join(sandbox.contextDir, 'samples'));
        coldToolsDirExists = existsSync(join(sandbox.contextDir, 'tools'));
        const skill = await readFile(join(sandbox.contextDir, 'SKILL.md'), 'utf8');
        assert.ok(skill.includes('verify-output'));
        await writeFile(join(sandbox.workDir, 'generate.mjs'), VALID_REPORT_SCRIPT, 'utf8');
        await sandbox.runNodeScript(VALID_REPORT_SCRIPT, 'generate.mjs');
        const res = await sandbox.runCommand('verify-output');
        assert.equal(res.exitCode, 0);
      },
    });
    assert.equal(coldSamplesDirExists, false);
    assert.equal(coldToolsDirExists, false);
    assert.equal(run1.lifecycle.state, 'staged_draft');

    // 未 Commit 的 Draft 不能 Promote Sample / Recipe
    await assert.rejects(
      engine.promoteRunToSample(run1.runId, alphaUser, { title: '過早升格' }),
      LifecycleGateError,
    );
    await assert.rejects(
      engine.promoteRunToRecipe(run1.runId, alphaUser, {
        name: 'premature_recipe',
        description: 'not committed yet',
      }),
      LifecycleGateError,
    );

    // 2. Commit 後升格為活範本與 0-Token 配方
    await engine.commitRun(run1.runId, adapter, alphaUser);
    const sample = await engine.promoteRunToSample(run1.runId, alphaUser, {
      title: '標準工務季報',
      tags: ['construction', 'q4'],
    });
    const recipe = await engine.promoteRunToRecipe(run1.runId, alphaUser, {
      name: 'kpi_html_builder',
      description: '自動組裝工務部離線 HTML 報表',
      tags: ['html', 'kpi'],
    });

    // 3. tenant-alpha 的下一個任務應在 /context/samples 與 /context/tools 看到沉澱物
    let alphaSamplesCount = 0;
    let alphaToolsFiles: string[] = [];
    await engine.runTask({
      adapter,
      actor: alphaUser,
      goal: '確認活範本與工具箱已投影',
      params: { period: '2027-Q1' },
      executor: async ({ sandbox }) => {
        const samplesDir = join(sandbox.contextDir, 'samples');
        const toolsDir = join(sandbox.contextDir, 'tools');
        assert.equal(existsSync(join(samplesDir, sample.sampleId, 'report.html')), true);
        assert.equal(existsSync(join(toolsDir, recipe.toolFilename)), true);
        alphaSamplesCount = (await readdir(samplesDir)).length;
        alphaToolsFiles = await readdir(toolsDir);
        await writeFile(join(sandbox.workDir, 'generate.mjs'), VALID_REPORT_SCRIPT, 'utf8');
        await sandbox.runNodeScript(VALID_REPORT_SCRIPT, 'generate.mjs');
      },
    });
    assert.ok(alphaSamplesCount >= 2); // sampleId 目錄 + INDEX.md
    assert.ok(alphaToolsFiles.includes(recipe.toolFilename));

    // 4. tenant-beta（不同租戶）不可看到 tenant-alpha 的活範本或工具
    let betaSeesAlphaSamples = true;
    let betaSeesAlphaTools = true;
    await engine.runTask({
      adapter,
      actor: betaUser,
      goal: '檢查跨租戶隔離',
      params: { period: '2026-Q4' },
      executor: async ({ sandbox }) => {
        betaSeesAlphaSamples = existsSync(join(sandbox.contextDir, 'samples'));
        betaSeesAlphaTools = existsSync(join(sandbox.contextDir, 'tools'));
        await writeFile(join(sandbox.workDir, 'generate.mjs'), VALID_REPORT_SCRIPT, 'utf8');
        await sandbox.runNodeScript(VALID_REPORT_SCRIPT, 'generate.mjs');
      },
    });
    assert.equal(betaSeesAlphaSamples, false);
    assert.equal(betaSeesAlphaTools, false);

    // 5. 重建新的 Store / Engine 實例（模擬重啟落盤），進行 0-Token Recipe Replay
    const reloadedSampleStore = new LiveSampleStore(join(tmpRoot, 'samples'));
    const reloadedRegistry = new RecipeRegistry(join(tmpRoot, 'recipes'));
    const reloadedEngine = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      sampleStore: reloadedSampleStore,
      recipeRegistry: reloadedRegistry,
    });

    const replayRun = await reloadedEngine.replayRecipe({
      recipeId: recipe.recipeId,
      adapter,
      actor: alphaUser,
      params: { period: '2027-Q1' },
    });
    assert.equal(replayRun.mode, 'recipe_replay');
    assert.equal(replayRun.tokensUsed, 0);
    assert.equal(replayRun.lifecycle.state, 'staged_draft');
    assert.ok(replayRun.draft?.candidate.files['report.html'].includes('2027-Q1'));

    const updatedRecipe = await reloadedRegistry.getRecipe(recipe.recipeId, 'tenant-alpha');
    assert.equal(updatedRecipe?.usageCount, 1);
    assert.equal(updatedRecipe?.successCount, 1);
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
