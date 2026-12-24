/**
 * alang 2.4.1 相容性與主體來源回歸：
 *   版本下限、flow 閘門主體只能來自宿主 ActorContext 或已驗簽憑證、匯流排 join PoP。
 */
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AlangBusBridge,
  AlangBusError,
  AlangRulePack,
  FlowTransitionError,
  InMemoryStateDriver,
  LifecycleGateError,
  LiveSampleStore,
  RecipeRegistry,
  ReconciliationJsonAdapter,
  StateKernel,
  StateLoopEngine,
  generateEd25519KeyPairHex,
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

test('human 閘門：主體只認宿主 ActorContext.principalKind，agent 無法靠參數自稱 human', async () => {
  const flowPack = await AlangRulePack.compileFromFile(join(SPEC_DIR, 'multistage_approval.alang'));
  const kernel = new StateKernel<{ total: number }>({
    driver: new InMemoryStateDriver({ domain: 'principal', initialState: { total: 1 } }),
    governanceMode: 'alang_flow',
    flowPolicy: { pack: flowPack, flowName: 'three_stage_approval', commitEffect: 'commit_state' },
    runtimeLimits: { timeoutMs: 10_000 },
  });
  try {
    const tx = await kernel.evolveState({
      actor: AGENT,
      goal: 'staged',
      transformCode: '(s) => ({ total: s.total + 1 })',
    });
    await kernel.advanceTransaction(tx.txId, 'submit', AGENT);

    await assert.rejects(
      kernel.advanceTransaction(tx.txId, 'site_approve', AGENT, {
        principal: 'human',
        principalKind: 'human',
      }),
      (err: unknown) =>
        err instanceof FlowTransitionError &&
        err.flowError === 'principal_forbidden:site_ok:requires_human' &&
        err.message.includes('principalKind'),
    );

    const after = await kernel.advanceTransaction(tx.txId, 'site_approve', {
      ...AGENT,
      userId: 'site-lead',
      principalKind: 'human',
    });
    assert.equal(after.flowContext?.state, 'pm_pending');
  } finally {
    kernel.close();
    await flowPack.dispose();
  }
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

test('匯流排 joinSession 缺少私鑰時，錯誤訊息指出要傳 privKeyHex', async () => {
  const root = await mkdtemp(join(tmpdir(), 'sl-compat-bus-'));
  try {
    const bus = new AlangBusBridge({ storeDir: join(root, '.alang-cas') });
    const opened = await bus.openSession({
      specPath: join(SPEC_DIR, 'ledger_omega_rules.alang'),
      protocolName: 'supplier_settlement_protocol',
    });
    const { pubKeyHex, privKeyHex } = generateEd25519KeyPairHex();
    await assert.rejects(
      bus.joinSession({ sessionId: opened.session_id, role: 'buyer_kernel', pubKeyHex }),
      (err: unknown) =>
        err instanceof AlangBusError &&
        err.code === 'E_JOIN_POP_REQUIRED' &&
        err.message.includes('privKeyHex'),
    );
    const joined = await bus.joinSession({
      sessionId: opened.session_id,
      role: 'buyer_kernel',
      privKeyHex,
    });
    assert.equal(joined.pub_key_hex, pubKeyHex);
  } finally {
    await removeTempDir(root);
  }
});
