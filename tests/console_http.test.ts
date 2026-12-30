import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  LiveSampleStore,
  NarrativeReportAdapter,
  RecipeRegistry,
  ReconciliationJsonAdapter,
  StateLoopEngine,
} from '../src/index.ts';
import type { ActorContext, OpenSandboxInfo } from '../src/index.ts';
import { createReviewConsoleServer } from '../examples/devtools/console.ts';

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
      reason: 'Bank fee not posted',
      expectedCents: 0,
      actualCents: netVarianceCents,
      deltaCents: netVarianceCents,
    },
  ],
  adjustments: [
    { accountCode: '6120', memo: 'Bank fee', debitCents: absVariance, creditCents: 0 },
    { accountCode: '1102', memo: 'Bank deposit', debitCents: 0, creditCents: absVariance },
  ],
};
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'reconciliation.json'), JSON.stringify(payload, null, 2), 'utf8');
`;

test('ReviewConsoleServer: local HTTP review console full flow (open sandbox / CSP preview / RBAC / approval / Rollback / 0-token Replay)', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-console-http-'));
  const engine = new StateLoopEngine({
    workspaceDir: join(tmpRoot, 'sandboxes'),
    dbPath: join(tmpRoot, 'console.sqlite'),
    sampleStore: new LiveSampleStore(join(tmpRoot, 'samples')),
    recipeRegistry: new RecipeRegistry(join(tmpRoot, 'recipes')),
  });

  const actors: Record<string, ActorContext> = {
    editor: {
      userId: 'ed-1',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
      permissions: ['snapshot:read', 'state:commit', 'recipe:promote'],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    },
    approver: {
      userId: 'cfo-1',
      principalKind: 'human',
      tenantId: 'tenant-alpha',
      roles: ['approver'],
      permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback'],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    },
    viewer: {
      userId: 'vw-1',
      tenantId: 'tenant-alpha',
      roles: ['viewer'],
      permissions: ['snapshot:read'],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    },
    beta: {
      userId: 'beta-1',
      tenantId: 'tenant-beta',
      roles: ['approver'],
      permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback'],
      rlsScope: { department: 'construction', entityId: 'JP-SUB' },
    },
  };

  const consoleServer = createReviewConsoleServer({
    engine,
    adapters: [new NarrativeReportAdapter(), new ReconciliationJsonAdapter()],
    actors,
    defaultActorId: 'editor',
    port: 0,
  });

  try {
    await consoleServer.start();
    const base = consoleServer.url;

    // 1. Fetch homepage HTML and Overview
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    const htmlBody = await htmlRes.text();
    assert.ok(htmlBody.includes('State-Loop'));

    const ovRes = await fetch(`${base}/api/overview`, { headers: { 'x-actor-id': 'editor' } });
    assert.equal(ovRes.status, 200);
    const ovJson = (await ovRes.json()) as { domains: Array<{ domain: string }> };
    assert.equal(ovJson.domains.length, 2);

    // 2. Open external sandbox (reconciliation domain), write repeatable script, verify, and finalize into Draft
    const openRes = await fetch(`${base}/api/runs/open-sandbox`, {
      method: 'POST',
      headers: { 'x-actor-id': 'editor', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        domain: 'reconciliation-json',
        goal: 'HTTP console reconciliation test',
        params: { period: '2026-12', entityId: 'TW-HQ' },
      }),
    });
    assert.equal(openRes.status, 201);
    const openData = (await openRes.json()) as { sandbox: OpenSandboxInfo };
    const { runId, workDir, outputDir } = openData.sandbox;

    await writeFile(join(workDir, 'generate.mjs'), VALID_RECON_SCRIPT, 'utf8');
    // Simulate external execution writing reconciliation.json
    const tmpPayload = {
      period: '2026-12',
      entityId: 'TW-HQ',
      currency: 'TWD',
      summary: {
        bankTotalCents: 99500,
        ledgerTotalCents: 100000,
        netVarianceCents: -500,
        totalDebitCents: 500,
        totalCreditCents: 500,
      },
      anomalies: [
        {
          entryId: 'BNK-202612-02',
          reason: 'Bank fee not posted',
          expectedCents: 0,
          actualCents: -500,
          deltaCents: -500,
        },
      ],
      adjustments: [
        { accountCode: '6120', memo: 'Bank fee', debitCents: 500, creditCents: 0 },
        { accountCode: '1102', memo: 'Bank deposit', debitCents: 0, creditCents: 500 },
      ],
    };
    await writeFile(join(outputDir, 'reconciliation.json'), JSON.stringify(tmpPayload, null, 2), 'utf8');

    const verifyRes = await fetch(`${base}/api/runs/${runId}/verify`, {
      method: 'POST',
      headers: { 'x-actor-id': 'editor' },
    });
    assert.equal(verifyRes.status, 200);

    const finalizeRes = await fetch(`${base}/api/runs/${runId}/finalize`, {
      method: 'POST',
      headers: { 'x-actor-id': 'editor' },
    });
    assert.equal(finalizeRes.status, 200);
    const finalizedJson = (await finalizeRes.json()) as { run: { lifecycle: { state: string } } };
    assert.equal(finalizedJson.run.lifecycle.state, 'staged_draft');

    // 3. Verify strict CSP security headers on generic preview endpoint
    const previewRes = await fetch(`${base}/api/runs/${runId}/preview`, {
      headers: { 'x-actor-id': 'editor' },
    });
    assert.equal(previewRes.status, 200);
    assert.ok(previewRes.headers.get('content-security-policy')?.includes("default-src 'none'"));
    assert.equal(previewRes.headers.get('x-content-type-options'), 'nosniff');

    // 4. Cross-tenant query must return 404
    const crossTenantRes = await fetch(`${base}/api/runs/${runId}`, {
      headers: { 'x-actor-id': 'beta' },
    });
    assert.equal(crossTenantRes.status, 404);

    // 5. Direct commit without approval must return 409 and human_approval_required
    const unapprovedCommitRes = await fetch(`${base}/api/runs/${runId}/commit`, {
      method: 'POST',
      headers: { 'x-actor-id': 'editor' },
    });
    assert.equal(unapprovedCommitRes.status, 409);
    const unapprovedErr = (await unapprovedCommitRes.json()) as { ruleErrors: string[] };
    assert.ok(unapprovedErr.ruleErrors.includes('human_approval_required'));

    // 6. viewer attempting to approve must return 403
    const viewerApproveRes = await fetch(`${base}/api/runs/${runId}/approve`, {
      method: 'POST',
      headers: { 'x-actor-id': 'viewer', 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: 'Unauthorized approval' }),
    });
    assert.equal(viewerApproveRes.status, 403);

    // 7. approver approves and commits successfully
    const approveRes = await fetch(`${base}/api/runs/${runId}/approve`, {
      method: 'POST',
      headers: { 'x-actor-id': 'approver', 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: 'Approved for posting' }),
    });
    assert.equal(approveRes.status, 200);

    const commitRes = await fetch(`${base}/api/runs/${runId}/commit`, {
      method: 'POST',
      headers: { 'x-actor-id': 'approver' },
    });
    assert.equal(commitRes.status, 200);

    // 8. Promote to 0-token recipe, then run 0-token replay for 2027-01 and 1-click rollback
    const promoteRecipeRes = await fetch(`${base}/api/runs/${runId}/promote-recipe`, {
      method: 'POST',
      headers: { 'x-actor-id': 'editor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'http_recon_recipe', description: 'Reconciliation recipe' }),
    });
    assert.equal(promoteRecipeRes.status, 200);
    const { recipe } = (await promoteRecipeRes.json()) as { recipe: { recipeId: string } };

    const rbRes = await fetch(`${base}/api/runs/${runId}/rollback`, {
      method: 'POST',
      headers: { 'x-actor-id': 'approver', 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetVersion: 0, reason: 'HTTP 1-click rollback' }),
    });
    assert.equal(rbRes.status, 200);

    const replayRes = await fetch(`${base}/api/recipes/${recipe.recipeId}/replay`, {
      method: 'POST',
      headers: { 'x-actor-id': 'editor', 'Content-Type': 'application/json' },
      body: JSON.stringify({ params: { period: '2027-01', entityId: 'TW-HQ' } }),
    });
    assert.equal(replayRes.status, 200);
    const replayData = (await replayRes.json()) as {
      run: { tokensUsed: number; lifecycle: { state: string } };
    };
    assert.equal(replayData.run.tokensUsed, 0);
    assert.equal(replayData.run.lifecycle.state, 'staged_draft');

    // 9. Query Audit Trail
    const auditRes = await fetch(`${base}/api/audit?runId=${encodeURIComponent(runId)}`, {
      headers: { 'x-actor-id': 'viewer' },
    });
    assert.equal(auditRes.status, 200);
    const auditJson = (await auditRes.json()) as { events: Array<{ action: string }> };
    assert.ok(auditJson.events.length >= 6);
  } finally {
    await consoleServer.stop();
    await engine.close();
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
