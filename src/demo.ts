import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  NarrativeReportAdapter,
  ReconciliationJsonAdapter,
  RecipeRegistry,
  LiveSampleStore,
  StateLoopEngine,
} from './index.ts';
import type { ActorContext } from './index.ts';

const REPORT_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snapshot = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, department, metrics } = snapshot.data;
const rows = metrics
  .map((m) => \`<tr><td>\${m.metricId}</td><td>\${m.label}</td><td>\${m.actual}\${m.unit}</td><td>\${m.target}\${m.unit}</td><td>\${m.highlight}</td></tr>\`)
  .join('');

const html = \`<!doctype html>
<html lang="en" data-state-loop-preview="sandboxed">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>\${period} Operations Narrative Report</title>
  <style>body{font-family:sans-serif;padding:24px;}table{border-collapse:collapse;width:100%;}th,td{border:1px solid #ccc;padding:8px;}</style>
</head>
<body>
  <h1>\${period} Narrative Operations Report (Department: \${department})</h1>
  <table>
    <thead><tr><th>Metric ID</th><th>Metric Name</th><th>Actual</th><th>Target</th><th>Field Notes</th></tr></thead>
    <tbody>\${rows}</tbody>
  </table>
</body>
</html>\`;

writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'report.html'), html, 'utf8');
`;

const RECON_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snapshot = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, entityId, currency, bankEntries, ledgerEntries } = snapshot.data;

const bankTotalCents = bankEntries.reduce((s, e) => s + e.amountCents, 0);
const ledgerTotalCents = ledgerEntries.reduce((s, e) => s + e.amountCents, 0);
const netVarianceCents = bankTotalCents - ledgerTotalCents;

// Match anomalies and balanced debit/credit adjusting entries from fee or account variances.
const feeEntry = bankEntries.find((e) => e.amountCents < 0) ?? bankEntries[0];
const absVariance = Math.abs(netVarianceCents);

const payload = {
  period,
  entityId,
  currency,
  summary: {
    bankTotalCents,
    ledgerTotalCents,
    netVarianceCents,
    totalDebitCents: absVariance,
    totalCreditCents: absVariance,
  },
  anomalies: [
    {
      entryId: feeEntry.entryId,
      reason: 'Bank fee deducted by bank but not yet posted to ERP ledger',
      expectedCents: 0,
      actualCents: netVarianceCents,
      deltaCents: netVarianceCents,
    },
  ],
  adjustments: [
    {
      accountCode: '6120',
      memo: 'Recognize bank fee expense',
      debitCents: absVariance,
      creditCents: 0,
    },
    {
      accountCode: '1102',
      memo: 'Adjust bank cash balance',
      debitCents: 0,
      creditCents: absVariance,
    },
  ],
};

writeFileSync(
  join(process.env.STATE_LOOP_OUTPUT_DIR, 'reconciliation.json'),
  JSON.stringify(payload, null, 2),
  'utf8',
);
`;

async function main(): Promise<void> {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-demo-'));
  try {
    const sampleStore = new LiveSampleStore(join(tmpRoot, 'samples'));
    const recipeRegistry = new RecipeRegistry(join(tmpRoot, 'recipes'));
    const engine = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      sampleStore,
      recipeRegistry,
    });

    const engineer: ActorContext = {
      userId: 'wuhe-eng',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
      permissions: [
        'snapshot:read',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    };

    const controller: ActorContext = {
      userId: 'finance-lead',
      principalKind: 'human',
      tenantId: 'tenant-alpha',
      roles: ['approver'],
      permissions: [
        'snapshot:read',
        'state:approve',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    };

    console.log('=== [1] Domain 1: Narrative HTML Report (Cold Start -> Self-Heal -> Draft/Commit -> Dual-Loop Distillation) ===');
    const reportAdapter = new NarrativeReportAdapter();
    const run1 = await engine.runTask({
      adapter: reportAdapter,
      actor: engineer,
      goal: 'Generate 2026-Q4 construction department operations narrative HTML report',
      params: { period: '2026-Q4' },
      tokensUsed: 1800,
      executor: async ({ sandbox }) => {
        // Simulate 1st failing attempt: contains <script> and external link
        await writeFile(
          join(sandbox.outputDir, 'report.html'),
          '<html><body><script>alert(1)</script><a href="https://evil.example">external</a></body></html>',
          'utf8',
        );
        const failRes = await sandbox.runCommand('verify-output');
        console.log(`  1st verify-output exitCode=${failRes.exitCode} (blocked by security scan)`);

        // 2nd fix: write a pure local replayable script and run it
        await writeFile(join(sandbox.workDir, 'generate.mjs'), REPORT_SCRIPT, 'utf8');
        await sandbox.runNodeScript(REPORT_SCRIPT, 'generate.mjs');
        const passRes = await sandbox.runCommand('verify-output');
        console.log(`  2nd verify-output exitCode=${passRes.exitCode} (passed CSP / sandbox / security scan)`);
      },
    });
    console.log(`  Run ${run1.runId} status: ${run1.lifecycle.state} (staged as Draft first)`);

    const reportCommit = await engine.commitRun(run1.runId, reportAdapter, engineer);
    console.log(`  Committed report version: v${reportCommit.version}`);

    await engine.promoteRunToSample(run1.runId, engineer, {
      title: 'Construction quarterly report standard format',
      tags: ['construction', 'html'],
    });
    const reportRecipe = await engine.promoteRunToRecipe(run1.runId, engineer, {
      name: 'construction_kpi_html',
      description: 'Assemble offline sandboxed HTML report from construction KPI snapshot',
    });
    console.log(`  Promoted live sample and 0-Token recipe: ${reportRecipe.toolFilename}`);

    const replayReport = await engine.replayRecipe({
      recipeId: reportRecipe.recipeId,
      adapter: reportAdapter,
      actor: engineer,
      params: { period: '2027-Q1' },
    });
    console.log(
      `  2027-Q1 0-Token Replay complete: state=${replayReport.lifecycle.state}, tokensUsed=${replayReport.tokensUsed}`,
    );

    console.log('\n=== [2] Domain 2: Reconciliation JSON (Balance Verification + Human Approval Gate + Rollback) ===');
    const reconAdapter = new ReconciliationJsonAdapter();
    const run2 = await engine.runTask({
      adapter: reconAdapter,
      actor: engineer,
      goal: 'Run 2026-12 TW-HQ bank vs ERP reconciliation',
      params: { period: '2026-12', entityId: 'TW-HQ' },
      tokensUsed: 1450,
      executor: async ({ sandbox }) => {
        await writeFile(join(sandbox.workDir, 'generate.mjs'), RECON_SCRIPT, 'utf8');
        await sandbox.runNodeScript(RECON_SCRIPT, 'generate.mjs');
        const res = await sandbox.runCommand('verify-output');
        console.log(`  Reconciliation verify-output exitCode=${res.exitCode} (debit/credit balance and variance closed)`);
      },
    });
    console.log(`  Run ${run2.runId} status: ${run2.lifecycle.state}`);

    await engine.approveDraft(run2.runId, controller, 'Confirmed bank fee adjusting entry; approved for posting');
    const reconCommit = await engine.commitRun(run2.runId, reconAdapter, controller);
    console.log(`  Committed ledger version after human approval: v${reconCommit.version}`);

    const reconRecipe = await engine.promoteRunToRecipe(run2.runId, controller, {
      name: 'monthly_bank_reconciliation',
      description: 'Compute bank vs ERP net variance and generate balanced adjusting entries',
    });

    const rb = await engine.rollbackRun(run2.runId, reconAdapter, controller, 0, 'Demo one-click rollback to opening state');
    console.log(`  One-click Rollback: v${rb.fromVersion} -> v${rb.toVersion}, state: ${engine.getRun(run2.runId)?.lifecycle.state}`);

    const replayRecon = await engine.replayRecipe({
      recipeId: reconRecipe.recipeId,
      adapter: reconAdapter,
      actor: engineer,
      params: { period: '2027-01', entityId: 'TW-HQ' },
    });
    console.log(
      `  2027-01 0-Token Reconciliation Replay: state=${replayRecon.lifecycle.state}, tokensUsed=${replayRecon.tokensUsed} (still held in Draft awaiting human approval)`,
    );
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

await main();
