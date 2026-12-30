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

test('dual-loop engine: cold start -> promote sample/recipe -> /context projection and cross-tenant isolation -> 0-token replay', async () => {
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

    // 1. Cold-start check: /context/samples and /context/tools do not exist; only minimal SKILL.md is present
    let coldSamplesDirExists = true;
    let coldToolsDirExists = true;
    const run1 = await engine.runTask({
      adapter,
      actor: alphaUser,
      goal: 'Cold-start generate 2026-Q4 report',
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

    // Uncommitted drafts cannot be promoted to Sample / Recipe
    await assert.rejects(
      engine.promoteRunToSample(run1.runId, alphaUser, { title: 'Premature promotion' }),
      LifecycleGateError,
    );
    await assert.rejects(
      engine.promoteRunToRecipe(run1.runId, alphaUser, {
        name: 'premature_recipe',
        description: 'not committed yet',
      }),
      LifecycleGateError,
    );

    // 2. After commit, promote to live sample and 0-token recipe
    await engine.commitRun(run1.runId, adapter, alphaUser);
    const sample = await engine.promoteRunToSample(run1.runId, alphaUser, {
      title: 'Standard Engineering Quarterly Report',
      tags: ['construction', 'q4'],
    });
    const recipe = await engine.promoteRunToRecipe(run1.runId, alphaUser, {
      name: 'kpi_html_builder',
      description: 'Auto-assemble offline HTML report for engineering dept',
      tags: ['html', 'kpi'],
    });

    // 3. tenant-alpha's next run should see promoted artifacts in /context/samples and /context/tools
    let alphaSamplesCount = 0;
    let alphaToolsFiles: string[] = [];
    await engine.runTask({
      adapter,
      actor: alphaUser,
      goal: 'Verify live samples and toolkits are projected',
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
    assert.ok(alphaSamplesCount >= 2); // sampleId directory + INDEX.md
    assert.ok(alphaToolsFiles.includes(recipe.toolFilename));

    // 4. tenant-beta (different tenant) must not see tenant-alpha's samples or tools
    let betaSeesAlphaSamples = true;
    let betaSeesAlphaTools = true;
    await engine.runTask({
      adapter,
      actor: betaUser,
      goal: 'Verify cross-tenant isolation',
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

    // 5. Recreate Store / Engine instances (simulating restart) and perform 0-token recipe replay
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
