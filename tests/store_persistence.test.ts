import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  LiveSampleStore,
  RecipeRegistry,
  ReconciliationJsonAdapter,
  StateLoopEngine,
} from '../src/index.ts';
import type { ActorContext, HostStateAdapter } from '../src/index.ts';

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
      reason: '銀行手續費尚未過帳',
      expectedCents: 0,
      actualCents: netVarianceCents,
      deltaCents: netVarianceCents,
    },
  ],
  adjustments: [
    { accountCode: '6120', memo: '補認手續費', debitCents: absVariance, creditCents: 0 },
    { accountCode: '1102', memo: '調減存款', debitCents: 0, creditCents: absVariance },
  ],
};
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'reconciliation.json'), JSON.stringify(payload, null, 2), 'utf8');
`;

test('SqliteRunStore 跨重啟持久化：重啟引擎後可續辦 Approve -> Commit -> Rollback 與查詢 Audit', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-sqlite-'));
  const dbPath = join(tmpRoot, 'state-loop.sqlite');
  let engine1: StateLoopEngine | undefined;
  let engine2: StateLoopEngine | undefined;

  try {
    const adapter = new ReconciliationJsonAdapter() as HostStateAdapter<any, any>;
    const approver: ActorContext = {
      userId: 'cfo-1',
      principalKind: 'human',
      tenantId: 'tenant-alpha',
      roles: ['approver'],
      permissions: ['snapshot:read', 'state:approve', 'state:commit', 'state:rollback'],
      rlsScope: { entityId: 'TW-HQ' },
    };

    engine1 = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      dbPath,
      sampleStore: new LiveSampleStore(join(tmpRoot, 'samples')),
      recipeRegistry: new RecipeRegistry(join(tmpRoot, 'recipes')),
    });

    const run1 = await engine1.runTask({
      adapter,
      actor: approver,
      goal: 'SQLite 持久化對帳測試',
      params: { period: '2026-12', entityId: 'TW-HQ' },
      tokensUsed: 640,
      executor: async ({ sandbox }) => {
        await writeFile(join(sandbox.workDir, 'generate.mjs'), VALID_RECON_SCRIPT, 'utf8');
        await sandbox.runNodeScript(VALID_RECON_SCRIPT, 'generate.mjs');
        const res = await sandbox.runCommand('verify-output');
        assert.equal(res.exitCode, 0);
      },
    });
    assert.equal(run1.lifecycle.state, 'staged_draft');

    // 關閉第一個引擎模擬程式重啟
    await engine1.close();
    engine1 = undefined;

    // 以相同 dbPath 啟動第二個引擎實例（記憶體 Map 為空）
    engine2 = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      dbPath,
      sampleStore: new LiveSampleStore(join(tmpRoot, 'samples')),
      recipeRegistry: new RecipeRegistry(join(tmpRoot, 'recipes')),
    });

    const restored = engine2.getRun(run1.runId);
    assert.ok(restored);
    assert.equal(restored.lifecycle.state, 'staged_draft');
    assert.equal(restored.tokensUsed, 640);

    // 跨租戶查詢必須回傳空陣列
    assert.equal(engine2.listRuns({ tenantId: 'tenant-beta' }).length, 0);
    assert.equal(engine2.listRuns({ tenantId: 'tenant-alpha' }).length, 1);

    // 在重啟後的引擎續辦核准、Commit 與 Rollback
    await engine2.approveDraft(run1.runId, approver, '重啟後核准');
    const commit = await engine2.commitRun(run1.runId, adapter, approver);
    assert.equal(commit.version, 1);

    const rb = await engine2.rollbackRun(run1.runId, adapter, approver, 0, '重啟後一鍵回滾');
    assert.equal(rb.toVersion, 0);
    assert.equal(engine2.getRun(run1.runId)?.lifecycle.state, 'rolled_back');

    const auditEvents = engine2.listAudit({ runId: run1.runId, tenantId: 'tenant-alpha' });
    const actions = auditEvents.map((e) => e.action);
    assert.deepEqual(actions, [
      'run_started',
      'verify_passed',
      'draft_staged',
      'draft_approved',
      'state_committed',
      'state_rolled_back',
    ]);

    await engine2.close();
    engine2 = undefined;
  } finally {
    if (engine1) await engine1.close();
    if (engine2) await engine2.close();
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
