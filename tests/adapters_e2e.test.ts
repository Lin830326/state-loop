import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  LifecycleGateError,
  LiveSampleStore,
  NarrativeReportAdapter,
  PermissionDeniedError,
  RecipeRegistry,
  ReconciliationJsonAdapter,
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
  <title>\${period} \${department}</title>
</head>
<body>
  <h1>\${period} Operations Narrative Report</h1>
  <table><tbody>\${rows}</tbody></table>
</body>
</html>\`;
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'report.html'), html, 'utf8');
`;

const VALID_RECON_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snap = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, entityId, currency, bankEntries, ledgerEntries } = snap.data;

const bankTotalCents = bankEntries.reduce((s, e) => s + e.amountCents, 0);
const ledgerTotalCents = ledgerEntries.reduce((s, e) => s + e.amountCents, 0);
const netVarianceCents = bankTotalCents - ledgerTotalCents;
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
      reason: 'Bank fee not yet posted in ERP ledger',
      expectedCents: 0,
      actualCents: netVarianceCents,
      deltaCents: netVarianceCents,
    },
  ],
  adjustments: [
    {
      accountCode: '6120',
      memo: 'Recognize bank fee',
      debitCents: absVariance,
      creditCents: 0,
    },
    {
      accountCode: '1102',
      memo: 'Credit bank deposit',
      debitCents: 0,
      creditCents: absVariance,
    },
  ],
};
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'reconciliation.json'), JSON.stringify(payload, null, 2), 'utf8');
`;

test('Domain 1 E2E (narrative HTML report): RLS isolation + security scan loop + Draft/Commit v1/v2 + 1-click Rollback + 0-token Replay', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-e2e-report-'));
  try {
    const engine = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      sampleStore: new LiveSampleStore(join(tmpRoot, 'samples')),
      recipeRegistry: new RecipeRegistry(join(tmpRoot, 'recipes')),
    });
    const adapter = new NarrativeReportAdapter();

    const engActor: ActorContext = {
      userId: 'eng-1',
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

    // RLS check: construction user attempting to access finance snapshot must be rejected
    await assert.rejects(
      adapter.exportSnapshot(engActor, { period: '2026-Q4', department: 'finance' }),
      /RLS/i,
    );

    // Run 1: simulate first attempt failure (contains script and external link) -> second attempt fixes and passes with script
    const run1 = await engine.runTask({
      adapter,
      actor: engActor,
      goal: 'Generate 2026-Q4 narrative report',
      params: { period: '2026-Q4' },
      tokensUsed: 1200,
      executor: async ({ sandbox, snapshot }) => {
        // Verify RLS returns only construction and excludes tenant-beta data
        const data = snapshot.data as { metrics: Array<{ metricId: string; tenantId: string }> };
        assert.equal(data.metrics.every((m) => m.tenantId === 'tenant-alpha'), true);
        assert.equal(data.metrics.some((m) => m.metricId === 'KPI-FIN-01'), false);
        assert.equal(data.metrics.some((m) => m.metricId === 'KPI-BETA-99'), false);

        await writeFile(
          join(sandbox.outputDir, 'report.html'),
          '<html><body><script>alert(1)</script><img src="https://cdn.example/a.png"></body></html>',
          'utf8',
        );
        const badRes = await sandbox.runCommand('verify-output');
        assert.equal(badRes.exitCode, 1);
        const badReport = JSON.parse(badRes.stdout) as { ok: boolean; issues: Array<{ code: string }> };
        const codes = badReport.issues.map((i) => i.code);
        assert.ok(codes.includes('SEC_SCRIPT_FORBIDDEN'));
        assert.ok(codes.includes('SEC_EXTERNAL_LINK_FORBIDDEN'));
        assert.ok(codes.includes('PREVIEW_CSP_MISSING'));

        await writeFile(join(sandbox.workDir, 'generate.mjs'), VALID_REPORT_SCRIPT, 'utf8');
        await sandbox.runNodeScript(VALID_REPORT_SCRIPT, 'generate.mjs');
        const goodRes = await sandbox.runCommand('verify-output');
        assert.equal(goodRes.exitCode, 0);
      },
    });

    assert.equal(run1.lifecycle.state, 'staged_draft');
    assert.equal(run1.verifyAttempts, 2);
    assert.equal(adapter.getDraft(run1.draft!.draftId)?.metadata?.previewContract !== undefined, true);

    const c1 = await engine.commitRun(run1.runId, adapter, engActor);
    assert.equal(c1.version, 1);
    assert.ok(adapter.getActiveReport().html.includes('2026-Q4'));

    // Promote to recipe, run 0-token replay for 2027-Q1, commit v2, and 1-click rollback to v1
    const recipe = await engine.promoteRunToRecipe(run1.runId, engActor, {
      name: 'narrative_report_v1',
      description: 'Generate offline sandbox report with no external links',
    });

    const run2 = await engine.replayRecipe({
      recipeId: recipe.recipeId,
      adapter,
      actor: engActor,
      params: { period: '2027-Q1' },
    });
    assert.equal(run2.tokensUsed, 0);
    assert.equal(run2.lifecycle.state, 'staged_draft');

    const c2 = await engine.commitRun(run2.runId, adapter, engActor);
    assert.equal(c2.version, 2);
    assert.ok(adapter.getActiveReport().html.includes('2027-Q1'));

    const rb = await engine.rollbackRun(run2.runId, adapter, engActor, 1, 'Revert to 2026-Q4 version');
    assert.equal(rb.fromVersion, 2);
    assert.equal(rb.toVersion, 1);
    assert.equal(await adapter.getCurrentVersion(engActor), 1);
    assert.ok(adapter.getActiveReport().html.includes('2026-Q4'));
    assert.equal(engine.getRun(run2.runId)?.lifecycle.state, 'rolled_back');
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Domain 2 E2E (reconciliation JSON): balance check loop + mandatory human approval gate + RBAC block + Rollback + Replay', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-e2e-recon-'));
  try {
    const engine = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      sampleStore: new LiveSampleStore(join(tmpRoot, 'samples')),
      recipeRegistry: new RecipeRegistry(join(tmpRoot, 'recipes')),
    });
    const adapter = new ReconciliationJsonAdapter();

    const analyst: ActorContext = {
      userId: 'acct-analyst',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
      permissions: ['snapshot:read', 'state:commit', 'recipe:promote'],
      rlsScope: { entityId: 'TW-HQ' },
    };

    const viewer: ActorContext = {
      userId: 'auditor-viewer',
      tenantId: 'tenant-alpha',
      roles: ['viewer'],
      permissions: ['snapshot:read'],
      rlsScope: { entityId: 'TW-HQ' },
    };

    const approver: ActorContext = {
      userId: 'cfo-approver',
      principalKind: 'human',
      tenantId: 'tenant-alpha',
      roles: ['approver'],
      permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback'],
      rlsScope: { entityId: 'TW-HQ' },
    };

    // RLS check: TW-HQ analyst cannot access JP-SUB data
    await assert.rejects(
      adapter.exportSnapshot(analyst, { period: '2026-12', entityId: 'JP-SUB' }),
      /RLS/i,
    );

    // Run 1: first attempt submits unbalanced debit/credit JSON and is blocked; second attempt fixes and enters staged_draft
    const run1 = await engine.runTask({
      adapter,
      actor: analyst,
      goal: 'Reconcile 2026-12 TW-HQ',
      params: { period: '2026-12', entityId: 'TW-HQ' },
      tokensUsed: 980,
      executor: async ({ sandbox }) => {
        await writeFile(
          join(sandbox.outputDir, 'reconciliation.json'),
          JSON.stringify({
            period: '2026-12',
            entityId: 'TW-HQ',
            currency: 'TWD',
            summary: {
              bankTotalCents: 99500,
              ledgerTotalCents: 100000,
              netVarianceCents: -500,
              totalDebitCents: 500,
              totalCreditCents: 300,
            },
            anomalies: [],
            adjustments: [
              { accountCode: '6120', memo: 'err', debitCents: 500, creditCents: 0 },
              { accountCode: '1102', memo: 'err', debitCents: 0, creditCents: 300 },
            ],
          }),
          'utf8',
        );
        const failRes = await sandbox.runCommand('verify-output');
        assert.equal(failRes.exitCode, 1);
        const failReport = JSON.parse(failRes.stdout) as { issues: Array<{ code: string }> };
        assert.ok(failReport.issues.some((i) => i.code === 'REC_UNBALANCED_LEDGER'));

        await writeFile(join(sandbox.workDir, 'generate.mjs'), VALID_RECON_SCRIPT, 'utf8');
        await sandbox.runNodeScript(VALID_RECON_SCRIPT, 'generate.mjs');
        const passRes = await sandbox.runCommand('verify-output');
        assert.equal(passRes.exitCode, 0);
      },
    });

    assert.equal(run1.lifecycle.state, 'staged_draft');
    assert.equal(run1.draft?.requiresHumanApproval, true);

    // Direct commit without human approval must be blocked by alang state machine (human_approval_required)
    await assert.rejects(
      engine.commitRun(run1.runId, adapter, analyst),
      (err: unknown) =>
        err instanceof LifecycleGateError &&
        err.ruleErrors.includes('human_approval_required'),
    );
    assert.equal(engine.getRun(run1.runId)?.lifecycle.state, 'staged_draft');

    // viewer attempting to approve or commit must be blocked by RBAC
    await assert.rejects(
      engine.approveDraft(run1.runId, viewer, 'Unauthorized approval'),
      PermissionDeniedError,
    );
    await assert.rejects(
      engine.commitRun(run1.runId, adapter, viewer),
      (err: unknown) =>
        err instanceof LifecycleGateError && err.ruleErrors.includes('rbac_write_denied'),
    );

    // Commit succeeds (v1) only after finance manager approves
    await engine.approveDraft(run1.runId, approver, 'Amounts match, approved for posting');
    const commit1 = await engine.commitRun(run1.runId, adapter, approver);
    assert.equal(commit1.version, 1);
    assert.equal(adapter.getActiveLedgerState().postedAdjustments.length, 2);
    assert.equal(adapter.getActiveLedgerState().approvedBy, 'cfo-approver');

    // Promote to 0-token recipe, then 1-click rollback to v0
    const recipe = await engine.promoteRunToRecipe(run1.runId, analyst, {
      name: 'tw_hq_bank_recon',
      description: 'TW-HQ bank vs ERP variance auto-reconciliation recipe',
    });

    const rb = await engine.rollbackRun(run1.runId, adapter, approver, 0, 'Reverse and recalculate');
    assert.equal(rb.fromVersion, 1);
    assert.equal(rb.toVersion, 0);
    assert.equal(adapter.getActiveLedgerState().postedAdjustments.length, 0);

    // Re-run 2027-01 via 0-token replay: must still stop at staged_draft awaiting human approval
    const replayRun = await engine.replayRecipe({
      recipeId: recipe.recipeId,
      adapter,
      actor: analyst,
      params: { period: '2027-01', entityId: 'TW-HQ' },
    });
    assert.equal(replayRun.tokensUsed, 0);
    assert.equal(replayRun.lifecycle.state, 'staged_draft');
    await assert.rejects(
      engine.commitRun(replayRun.runId, adapter, analyst),
      (err: unknown) =>
        err instanceof LifecycleGateError &&
        err.ruleErrors.includes('human_approval_required'),
    );
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
