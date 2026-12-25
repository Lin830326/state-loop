/**
 * alang 2.4.1 相容性與主體來源回歸：
 *   版本下限、flow 閘門主體只能來自宿主 ActorContext。需要 alang 執行檔的案例在 alang-compat-binary.test.ts。
 */
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AlangRulePack,
  LifecycleGateError,
  LiveSampleStore,
  RecipeRegistry,
  ReconciliationJsonAdapter,
  StateLoopEngine,
} from '../src/index.ts';
import type { ActorContext, HostStateAdapter } from '../src/index.ts';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SPEC_DIR = join(ROOT_DIR, 'examples', 'embedded-apps', 'specs');

const RECON_SCRIPT = `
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
      reason: '銀行手續費尚未於 ERP 帳簿入帳',
      expectedCents: 0,
      actualCents: netVarianceCents,
      deltaCents: netVarianceCents,
    },
  ],
  adjustments: [
    {
      accountCode: '6120',
      memo: '認列銀行手續費',
      debitCents: absVariance,
      creditCents: 0,
    },
    {
      accountCode: '1102',
      memo: '扣減銀行存款',
      debitCents: 0,
      creditCents: absVariance,
    },
  ],
};
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'reconciliation.json'), JSON.stringify(payload, null, 2), 'utf8');
`;

const AGENT: ActorContext = {
  userId: 'bot-1',
  tenantId: 'tenant-alpha',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:propose', 'state:approve', 'state:commit'],
  rlsScope: {},
};

test('alang 版本低於下限時給出含版本號與升級指引的錯誤', async () => {
  // node --version 不是 alang 版本字串，代表「版本無法辨識」同樣必須 fail-closed
  await assert.rejects(
    AlangRulePack.compileFromSource('old', '(module "old")', { alangBinary: process.execPath }),
    (err: Error & { code?: string }) =>
      err.code === 'E_ALANG_VERSION_UNSUPPORTED' && err.message.includes('2.4.1'),
  );
});

test('legacy Engine：需人工核准的草稿，不接受非 human 主體的核准', async () => {
  const root = await mkdtemp(join(tmpdir(), 'sl-compat-engine-'));
  try {
    const engine = new StateLoopEngine({
      workspaceDir: join(root, 'sandboxes'),
      sampleStore: new LiveSampleStore(join(root, 'samples')),
      recipeRegistry: new RecipeRegistry(join(root, 'recipes')),
    });
    const adapter = new ReconciliationJsonAdapter() as unknown as HostStateAdapter<unknown>;
    const actor: ActorContext = { ...AGENT, rlsScope: { entityId: 'TW-HQ' } };
    const run = await engine.runTask({
      adapter,
      actor,
      goal: '對帳 2026-12 TW-HQ',
      params: { period: '2026-12', entityId: 'TW-HQ' },
      executor: async ({ sandbox }) => {
        await writeFile(join(sandbox.workDir, 'generate.mjs'), RECON_SCRIPT, 'utf8');
        await sandbox.runNodeScript(RECON_SCRIPT, 'generate.mjs');
      },
    });
    assert.equal(run.lifecycle.state, 'staged_draft', run.error);
    assert.equal(run.draft?.requiresHumanApproval, true);

    await engine.approveDraft(run.runId, actor, 'agent 自己核准自己');
    await assert.rejects(
      engine.commitRun(run.runId, adapter, actor),
      (err: unknown) =>
        err instanceof LifecycleGateError &&
        err.message.includes('principal_forbidden:approval_gate:requires_human'),
    );

    await engine.approveDraft(run.runId, { ...actor, principalKind: 'human' }, '人工核准');
    const commit = await engine.commitRun(run.runId, adapter, actor);
    assert.equal(commit.version, 1);
  } finally {
    await removeTempDir(root);
  }
});
