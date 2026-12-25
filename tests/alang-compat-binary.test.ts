/**
 * 需要本機 alang 執行檔的相容性回歸（列於 NEEDS_ALANG）：
 *   flow 閘門主體只認宿主、匯流排 join PoP。
 */
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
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
  StateKernel,
  generateEd25519KeyPairHex,
} from '../src/index.ts';
import type { ActorContext } from '../src/index.ts';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SPEC_DIR = join(ROOT_DIR, 'examples', 'embedded-apps', 'specs');

const AGENT: ActorContext = {
  userId: 'bot-1',
  tenantId: 'tenant-alpha',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:propose', 'state:approve', 'state:commit'],
  rlsScope: {},
};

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
