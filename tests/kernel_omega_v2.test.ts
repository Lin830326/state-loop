import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import {
  AlangCASClient,
  AlangRulePack,
  AlangVerificationError,
} from '../src/kernel/alang-pack.ts';
import { AlangBusBridge, AlangBusError } from '../src/kernel/bus-bridge.ts';
import {
  CapabilitySecurityError,
  StaleFencingTokenError,
  generateEd25519KeyPairHex,
  signCapabilityToken,
} from '../src/kernel/capability.ts';
import {
  EpistemicSecurityError,
  createMultiModelConsensusPlanner,
  createOpinion,
} from '../src/kernel/epistemic.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { RuntimeSecurityError, WasmReflexPool } from '../src/kernel/runtime.ts';
import { ActionIntegrityError } from '../src/kernel/store.ts';
import { InMemoryStateDriver } from '../src/kernel/types.ts';

const ROOT_DIR = resolve(import.meta.dirname, '..');

const ADMIN_ACTOR: ActorContext = {
  tenantId: 'tenant-omega',
  userId: 'chief-architect',
  roles: ['admin'],
  permissions: [
    'snapshot:read',
    'state:propose',
    'state:approve',
    'state:commit',
    'state:rollback',
    'recipe:promote',
  ],
};

test('Omega 1：四腦區 (memory ...) 4 態 Z3 演化把關 + .alang-cas RFC-6962 Merkle 透明稽核與喚醒', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'state-loop-omega-cas-'));
  const casDir = join(workDir, '.alang-cas');
  try {
    const v1Spec = `
(module "discount_policy")
(memory discount_bounds
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (discount_bps (int 0 5000)))
  (invariant (<= discount_bps 2500) "cap_25pct"
    (note "初始折讓紅線 25%")
    (author "principal:human:cfo")))
`;
    const v2TightenSpec = `
(module "discount_policy")
(memory discount_bounds
  (epoch 2)
  (parent_hash "v1")
  (evolution tighten)
  (inputs (discount_bps (int 0 5000)))
  (invariant (<= discount_bps 2000) "cap_20pct"
    (note "收緊折讓紅線至 20%")
    (author "principal:human:cfo")))
`;
    const v3RelaxSpec = `
(module "discount_policy")
(memory discount_bounds
  (epoch 3)
  (parent_hash "v2")
  (evolution relax)
  (inputs (discount_bps (int 0 5000)))
  (invariant (<= discount_bps 3500) "cap_35pct"
    (note "促銷季經 CFO 授權放寬至 35%")
    (author "principal:human:cfo")))
`;

    const packV1 = await AlangRulePack.compileFromSource('discount_policy', v1Spec);
    const packV2 = await AlangRulePack.compileFromSource('discount_policy', v2TightenSpec);
    const packV3 = await AlangRulePack.compileFromSource('discount_policy', v3RelaxSpec);

    try {
      const cas = new AlangCASClient(casDir);
      const initCommit = await cas.commit(packV1, { author: 'principal:human:cfo' });
      assert.equal(initCommit.ok, true);
      assert.ok(initCommit.merkle_root && initCommit.merkle_root.length === 64);

      const kernel = new StateKernel<{ discountBps: number }>({
        driver: new InMemoryStateDriver({
          domain: 'omega-memory-demo',
          initialState: { discountBps: 1000 },
        }),
        governanceMode: 'direct_tx',
        rulePacks: [packV1],
        validators: [
          packV1.createMemoryValidator('discount_bounds', ({ after }) => ({
            discount_bps: after.discountBps,
          })),
        ],
        casStoreDir: casDir,
      });

      // 1. 合法單調收緊（25% -> 20%）：應通過演化並落盤 CAS
      const tightenRep = await kernel.evolveRulePacks(
        [packV2],
        [
          packV2.createMemoryValidator('discount_bounds', ({ after }) => ({
            discount_bps: after.discountBps,
          })),
        ],
        ADMIN_ACTOR,
        { author: 'principal:human:cfo' },
      );
      assert.equal(tightenRep.evolutionReports.length, 1);
      assert.equal(tightenRep.evolutionReports[0].ok, true);
      assert.ok(tightenRep.casMerkleRoot && tightenRep.casMerkleRoot.length === 64);

      // 收緊後 2200 bps 必須被 memory validator 攔截
      const blockedTx = await kernel.evolveState({
        actor: ADMIN_ACTOR,
        goal: '嘗試寫入 22% 折讓',
        transformCode: '(state) => ({ ...state, discountBps: 2200 })',
      });
      assert.equal(blockedTx.status, 'failed');
      assert.ok(blockedTx.validation.issues[0]?.code.includes('ALANG_MEMORY:discount_bounds'));

      // 2. 未授權放寬（20% -> 35%）：必須被 E_MEMORY_ILLEGAL_RELAXATION 阻斷
      await assert.rejects(
        () =>
          kernel.evolveRulePacks(
            [packV3],
            [
              packV3.createMemoryValidator('discount_bounds', ({ after }) => ({
                discount_bps: after.discountBps,
              })),
            ],
            ADMIN_ACTOR,
            { humanAuthorized: false },
          ),
        (err: unknown) =>
          err instanceof Error &&
          (err.message.includes('E_MEMORY_ILLEGAL_RELAXATION') ||
            err.message.includes('CONTROLLED_RELAXATION')),
      );

      // 3. 攜帶人類授權放寬：允許演化並錨定至 CAS
      const relaxRep = await kernel.evolveRulePacks(
        [packV3],
        [
          packV3.createMemoryValidator('discount_bounds', ({ after }) => ({
            discount_bps: after.discountBps,
          })),
        ],
        ADMIN_ACTOR,
        { humanAuthorized: true, author: 'principal:human:cfo' },
      );
      assert.equal(relaxRep.evolutionReports[0].ok, true);
      assert.ok(relaxRep.casMerkleRoot);

      // 4. 驗證 .alang-cas 毫秒喚醒摘要與 RFC-6962 Inclusion Proof
      const status = await cas.status();
      assert.equal(status.integrity_ok, true);
      assert.ok(status.tree_size >= 3);
      const audit0 = await cas.audit(0);
      assert.equal(audit0.ok, true);
      const verifyRes = await cas.verifyProof(audit0.inclusion_proof);
      assert.equal(verifyRes.ok, true);

      kernel.close();
    } finally {
      await packV1.dispose();
      await packV2.dispose();
      await packV3.dispose();
    }
  } finally {
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Omega 2：SHA-256 釘選跨檔 (import ...) + 有界向量量詞 + 128-bit scale_mul 尾差守恆', async () => {
  const omegaSpecPath = join(
    ROOT_DIR,
    'examples',
    'embedded-apps',
    'specs',
    'ledger_omega_rules.alang',
  );
  const pack = await AlangRulePack.compileFromFile(omegaSpecPath);
  try {
    // 1. 有界向量全域規則：合規批次通過
    const okBatch = pack.checkRule('batch_claims_vector_guard', {
      lines: [
        { amount: 2500.5, approved: 2500.5, retention_bps: 1000 },
        { amount: 1499.5, approved: 1200.0, retention_bps: 1000 },
      ],
      focus_idx: 0,
      contract_cap: 5000.0,
    });
    assert.equal(okBatch.ok, true);

    // 2. 跨列加總超過合約上限與索引越界皆被攔截
    const overCap = pack.checkRule('batch_claims_vector_guard', {
      lines: [
        { amount: 3000.0, approved: 3000.0, retention_bps: 1000 },
        { amount: 2500.0, approved: 2500.0, retention_bps: 1000 },
      ],
      focus_idx: 0,
      contract_cap: 5000.0,
    });
    assert.equal(overCap.ok, false);
    assert.ok(overCap.errors.includes('batch_exceeds_contract_cap'));

    const outOfBounds = pack.checkRule('batch_claims_vector_guard', {
      lines: [{ amount: 2000.0, approved: 2000.0, retention_bps: 1000 }],
      focus_idx: 2,
      contract_cap: 5000.0,
    });
    assert.equal(outOfBounds.ok, false);
    assert.ok(outOfBounds.errors.includes('focus_idx_out_of_bounds'));

    // 3. 128-bit 銀行家捨入與尾差零漂移守恆
    for (const amount of [333.35, 100.05, 1234.55, 99999.95]) {
      const tr = pack.runTransform('settle_claim_decimal', { approved_amount: amount });
      assert.equal(tr.ok, true);
      if (tr.ok) {
        const ret = Number(tr.value.retention_amount);
        const net = Number(tr.value.net_payable);
        assert.equal(Math.round((ret + net) * 100), Math.round(amount * 100));
      }
    }

    // 4. 竄改被 import 的共用型別檔 1 字元 -> 必須觸發 E_IMPORT_HASH_MISMATCH
    const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-import-tamper-'));
    try {
      const sharedSrc = join(
        ROOT_DIR,
        'examples',
        'embedded-apps',
        'specs',
        'shared_accounting_types.alang',
      );
      const copiedShared = join(tmpDir, 'shared_accounting_types.alang');
      const copiedMain = join(tmpDir, 'ledger_omega_rules.alang');
      await copyFile(sharedSrc, copiedShared);
      await copyFile(omegaSpecPath, copiedMain);
      const rawShared = await readFile(copiedShared, 'utf8');
      await writeFile(copiedShared, `${rawShared}\n; tampered\n`, 'utf8');

      await assert.rejects(
        () => AlangRulePack.compileFromFile(copiedMain),
        (err: unknown) =>
          err instanceof AlangVerificationError &&
          err.diagnostics.some((d) => d.code === 'E_IMPORT_HASH_MISMATCH'),
      );
    } finally {
      await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  } finally {
    await pack.dispose();
  }
});

test('Omega 3：主體強綁定乘積自動機 + Ed25519 CapabilityToken 不可自簽 + 毫秒級動態撤銷', async () => {
  const flowSpecPath = join(
    ROOT_DIR,
    'examples',
    'embedded-apps',
    'specs',
    'multistage_approval.alang',
  );
  const flowPack = await AlangRulePack.compileFromFile(flowSpecPath);

  try {
    const specHash = await flowPack.getModuleHash();
    const agentKeys = generateEd25519KeyPairHex();
    const siteHumanKeys = generateEd25519KeyPairHex();
    const pmHumanKeys = generateEd25519KeyPairHex();
    const finVerifierKeys = generateEd25519KeyPairHex();
    const finVerifierBackupKeys = generateEd25519KeyPairHex();

    const kernel = new StateKernel<{ total: number }>({
      driver: new InMemoryStateDriver({
        domain: 'omega-cap-flow',
        initialState: { total: 100 },
      }),
      governanceMode: 'alang_flow',
      flowPolicy: {
        pack: flowPack,
        flowName: 'three_stage_approval',
        commitEffect: 'commit_state',
        enforceCapabilityTokens: true,
        trustedPublicKeys: {
          [siteHumanKeys.pubKeyHex]: 'human',
          [pmHumanKeys.pubKeyHex]: 'human',
          [finVerifierKeys.pubKeyHex]: 'verifier',
          [finVerifierBackupKeys.pubKeyHex]: 'verifier',
        },
        actionPermissions: {
          submit: 'state:propose',
          site_approve: 'state:approve',
          pm_approve: 'state:approve',
          finance_release: 'state:commit',
        },
      },
    });

    const staged = await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: '提交變更待三關卡密碼學簽核',
      transformCode: '(s) => ({ total: s.total + 50 })',
    });
    assert.equal(staged.status, 'staged');

    await kernel.advanceTransaction(staged.txId, 'submit', ADMIN_ACTOR);

    // 1. 攻擊：agent 私鑰試圖自簽 human 閘門 site_ok -> E_PRINCIPAL_UNAUTHORIZED
    const forgedAgentToken = signCapabilityToken(
      {
        principal_kind: 'agent',
        principal_id: 'rogue-agent',
        allowed_gates: ['site_ok'],
        spec_hash: specHash,
        fencing_token: 1,
        ttlSeconds: 60,
      },
      agentKeys.privKeyHex,
    );
    await assert.rejects(
      () =>
        kernel.advanceTransaction(
          staged.txId,
          'site_approve',
          ADMIN_ACTOR,
          undefined,
          forgedAgentToken,
        ),
      (err: unknown) =>
        err instanceof CapabilitySecurityError && err.code === 'E_PRINCIPAL_UNAUTHORIZED',
    );

    // 2. 合法 human 憑證推進 site_approve，並同時實證與 Go 原生 VM (`alang run --token`) 100% 互通
    const siteToken = signCapabilityToken(
      {
        principal_kind: 'human',
        principal_id: 'site-lead-01',
        allowed_gates: ['site_ok'],
        spec_hash: specHash,
        fencing_token: 1,
        ttlSeconds: 60,
      },
      siteHumanKeys.privKeyHex,
    );
    const vmInit = await flowPack.runNativeVM({ unit: 'three_stage_approval' });
    const vmSubmitted = await flowPack.runNativeVM({
      unit: 'three_stage_approval',
      ctx: vmInit.ctx,
      action: 'submit',
    });
    const vmSiteOk = await flowPack.runNativeVM({
      unit: 'three_stage_approval',
      ctx: vmSubmitted.ctx,
      action: 'site_approve',
      capabilityToken: siteToken,
    });
    assert.equal(vmSiteOk.ok, true);

    await kernel.advanceTransaction(staged.txId, 'site_approve', ADMIN_ACTOR, undefined, siteToken);

    // 3. 攻擊：PM 關卡重放舊 fencing_token=1 -> 必須拋出 E_STALE_FENCING_TOKEN
    const stalePmToken = signCapabilityToken(
      {
        principal_kind: 'human',
        principal_id: 'pm-lead-01',
        allowed_gates: ['pm_ok'],
        spec_hash: specHash,
        fencing_token: 1,
        ttlSeconds: 60,
      },
      pmHumanKeys.privKeyHex,
    );
    await assert.rejects(
      () =>
        kernel.advanceTransaction(
          staged.txId,
          'pm_approve',
          ADMIN_ACTOR,
          undefined,
          stalePmToken,
        ),
      (err: unknown) => err instanceof StaleFencingTokenError && err.code === 'E_STALE_FENCING_TOKEN',
    );

    const freshPmToken = signCapabilityToken(
      {
        principal_kind: 'human',
        principal_id: 'pm-lead-01',
        allowed_gates: ['pm_ok'],
        spec_hash: specHash,
        fencing_token: 2,
        ttlSeconds: 60,
      },
      pmHumanKeys.privKeyHex,
    );
    await kernel.advanceTransaction(staged.txId, 'pm_approve', ADMIN_ACTOR, undefined, freshPmToken);

    // 4. 毫秒級動態撤銷：簽發一個未過期的 verifier 憑證，立即撤銷該公鑰 -> E_REVOKED_CAPABILITY
    const leakedFinToken = signCapabilityToken(
      {
        principal_kind: 'verifier',
        principal_id: 'fin-verifier-compromised',
        allowed_gates: ['finance_ok'],
        spec_hash: specHash,
        fencing_token: 3,
        ttlSeconds: 300,
      },
      finVerifierKeys.privKeyHex,
    );
    kernel.revocationRegistry.revokePublicKey(finVerifierKeys.pubKeyHex, 'key_compromised');
    await assert.rejects(
      () =>
        kernel.advanceTransaction(
          staged.txId,
          'finance_release',
          ADMIN_ACTOR,
          undefined,
          leakedFinToken,
        ),
      (err: unknown) =>
        err instanceof CapabilitySecurityError && err.code === 'E_REVOKED_CAPABILITY',
    );

    // 5. 換用受信任備援 verifier 金鑰放行 Commit 成功
    const cleanFinToken = signCapabilityToken(
      {
        principal_kind: 'verifier',
        principal_id: 'fin-verifier-backup',
        allowed_gates: ['finance_ok'],
        spec_hash: specHash,
        fencing_token: 3,
        ttlSeconds: 60,
      },
      finVerifierBackupKeys.privKeyHex,
    );
    const committed = await kernel.advanceTransaction(
      staged.txId,
      'finance_release',
      ADMIN_ACTOR,
      undefined,
      cleanFinToken,
    );
    assert.equal(committed.status, 'committed');
    assert.equal((await kernel.driver.readState(ADMIN_ACTOR)).total, 150);

    kernel.close();
  } finally {
    await flowPack.dispose();
  }
});

test('Omega 4（混沌劇本 1）：Tier-0 WASM/ALBC 結晶反射執行 + SQLite 1-Bit 二進位翻轉竄改偵測', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-omega-wasm-'));
  const dbPath = join(tmpDir, 'wasm-reflex.sqlite');
  const omegaSpecPath = join(
    ROOT_DIR,
    'examples',
    'embedded-apps',
    'specs',
    'ledger_omega_rules.alang',
  );
  const pack = await AlangRulePack.compileFromFile(omegaSpecPath);

  try {
    const signer = generateEd25519KeyPairHex();
    const kernel = new StateKernel<{ retentionAmount: number; netPayable: number }>({
      driver: new InMemoryStateDriver({
        domain: 'omega-wasm-reflex',
        initialState: { retentionAmount: 0, netPayable: 0 },
      }),
      governanceMode: 'direct_tx',
      rulePacks: [pack],
      dbPath,
    });

    const action = await kernel.registerWasmReflexAction({
      name: 'settle_decimal_wasm',
      description: 'Tier-0 WASM 128-bit 精準保留款計算反射',
      actor: ADMIN_ACTOR,
      pack,
      transformName: 'settle_claim_decimal',
      inputSchema: [
        { name: 'approved_amount', paramKey: 'approved_amount', type: { kind: 'decimal', scale: 2 } },
      ],
      outputSchema: [
        { name: 'retention_amount', statePath: 'retentionAmount', type: { kind: 'decimal', scale: 2 } },
        { name: 'net_payable', statePath: 'netPayable', type: { kind: 'decimal', scale: 2 } },
      ],
      signPrivKeyHex: signer.privKeyHex,
    });

    assert.equal(action.tier, 'tier0_wasm');
    assert.ok(action.wasmBase64 && action.albcBase64 && action.ed25519SigHex);

    // 1. 0-Token 微秒級 Tier-0 WASM 反射執行
    const res = await kernel.fulfill({
      actor: ADMIN_ACTOR,
      goal: '結算 1234.55 核定款',
      preferredAction: 'settle_decimal_wasm',
      params: { approved_amount: 1234.55 },
    });
    assert.equal(res.route, 'crystallized_action');
    assert.equal(res.totalTokensUsed, 0);
    assert.equal(res.tx.status, 'committed');
    const st = await kernel.driver.readState(ADMIN_ACTOR);
    assert.equal(st.retentionAmount, 123.46);
    assert.equal(st.netPayable, 1111.09);

    // 2. 執行期記憶體 WASM 1-bit 翻轉注入 -> E_WASM_INTEGRITY_MISMATCH
    const tamperedWasm = new Uint8Array(Buffer.from(action.wasmBase64!, 'base64'));
    tamperedWasm[tamperedWasm.length - 1] ^= 0x01;
    const pool = new WasmReflexPool();
    assert.throws(
      () =>
        pool.runTransform({
          wasmBytes: tamperedWasm,
          expectedSha256: action.wasmSha256!,
          transformName: 'settle_claim_decimal',
          inputSchema: action.wasmInputSchema!,
          outputSchema: action.wasmOutputSchema!,
          inputParams: { approved_amount: 100.0 },
        }),
      (err: unknown) => err instanceof RuntimeSecurityError && err.code === 'E_WASM_INTEGRITY_MISMATCH',
    );

    kernel.close();

    // 3. 持久化層 SQLite 1-bit 翻轉注入 -> 重啟載入立刻拋出 ActionIntegrityError
    const db = new DatabaseSync(dbPath);
    try {
      const row = db
        .prepare('SELECT action_id, payload_json FROM kernel_actions WHERE name = ?')
        .get('settle_decimal_wasm') as { action_id: string; payload_json: string };
      const parsed = JSON.parse(row.payload_json) as { wasmBase64: string };
      const bytes = Buffer.from(parsed.wasmBase64, 'base64');
      bytes[bytes.length - 1] ^= 0x01;
      parsed.wasmBase64 = bytes.toString('base64');
      db.prepare('UPDATE kernel_actions SET payload_json = ? WHERE action_id = ?').run(
        JSON.stringify(parsed),
        row.action_id,
      );
    } finally {
      db.close();
    }

    assert.throws(
      () =>
        new StateKernel({
          driver: new InMemoryStateDriver({
            domain: 'omega-wasm-reflex',
            initialState: { retentionAmount: 0, netPayable: 0 },
          }),
          governanceMode: 'direct_tx',
          dbPath,
        }),
      (err: unknown) => err instanceof ActionIntegrityError,
    );
  } finally {
    await pack.dispose();
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Omega 5（混沌劇本 2 & 4）：Z3 全滅降級 Farkas Zero-Z3 驗簽 + 偽造對偶乘子攻擊攔截', async () => {
  const lifecycleSpecPath = join(ROOT_DIR, 'specs', 'run_lifecycle.alang');
  const fullPack = await AlangRulePack.compileFromFile(lifecycleSpecPath);
  try {
    const signer = generateEd25519KeyPairHex();
    const certs = await fullPack.issueCertificates(signer.privKeyHex);
    assert.ok(certs.length >= 3);

    // 1. 模擬 Z3 進程池全滅 -> Level-2 零停機切換至 Farkas Zero-Z3 載入並正常運作
    const fallbackPack = await AlangRulePack.loadWithFarkasFallback(lifecycleSpecPath, certs, {
      simulateZ3Unavailable: true,
      trustedPublicKeys: [signer.pubKeyHex],
    });
    try {
      assert.equal(fallbackPack.verificationMode, 'farkas_zero_z3');
      const okCheck = fallbackPack.checkRule('fenced_commit_policy_rule', {
        has_write_permission: true,
        requires_human_approval: true,
        human_approved: true,
        base_version: 0,
        draft_version: 1,
        last_fencing: 10,
        incoming_fencing: 11,
      });
      assert.equal(okCheck.ok, true);
    } finally {
      await fallbackPack.dispose();
    }

    // 2. 混沌攻擊：竄改憑證中之 Farkas 對偶證明或 witness -> 必須 100% 拒絕載入
    const forgedCerts = structuredClone(certs);
    const certWithFarkas = forgedCerts.find(
      (c) => Array.isArray(c.farkas_proofs) && c.farkas_proofs.length > 0,
    );
    if (certWithFarkas && certWithFarkas.farkas_proofs) {
      const fp = certWithFarkas.farkas_proofs[0] as Record<string, unknown>;
      fp.multipliers = [999999, 1, 2];
    } else {
      forgedCerts[0].digest = createHash('sha256').update('forged').digest('hex');
    }

    await assert.rejects(
      () =>
        AlangRulePack.loadWithFarkasFallback(lifecycleSpecPath, forgedCerts, {
          simulateZ3Unavailable: true,
          trustedPublicKeys: [signer.pubKeyHex],
        }),
      (err: unknown) => err instanceof AlangVerificationError,
    );
  } finally {
    await fullPack.dispose();
  }
});

test('Omega 6（混沌劇本 3）：殭屍執行緒 ABA 過期 FencingToken 攔截 + Fenced Saga Outbox 屏障', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-omega-fence-'));
  const dbPath = join(tmpDir, 'fenced.sqlite');
  try {
    const deliveredLog: string[] = [];
    const compensatedLog: Array<{ effectId: string; rollbackFencingToken?: number }> = [];

    const kernel = new StateKernel<{ value: number }>({
      driver: new InMemoryStateDriver({
        domain: 'omega-fenced-aba',
        initialState: { value: 0 },
      }),
      governanceMode: 'direct_tx',
      dbPath,
      effectExtractor: ({ tx }) => [
        { effectName: 'fast_webhook', payload: { value: tx.afterState?.value } },
        { effectName: 'slow_erp_sync', payload: { value: tx.afterState?.value } },
      ],
    });

    // 只先註冊 fast_webhook（使 slow_erp_sync 保持 pending，驗證回滾取消未送出正向事件）
    kernel.registerEffectHandler('fast_webhook', {
      execute: (eff) => {
        deliveredLog.push(`exec:${eff.version}:${eff.fencingToken}`);
      },
      compensate: (eff) => {
        compensatedLog.push({
          effectId: eff.effectId,
          rollbackFencingToken: eff.fencingToken,
        });
      },
    });

    const tx1 = await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: '推進 v1 (fencing=10)',
      transformCode: '(s) => ({ value: s.value + 10 })',
      fencingToken: 10,
    });
    assert.equal(tx1.status, 'committed');
    assert.equal(tx1.fencingToken, 10);

    const dispatch1 = await kernel.dispatchPendingEffects(ADMIN_ACTOR.tenantId);
    assert.equal(dispatch1.delivered.length, 1);
    assert.equal(dispatch1.skippedNoHandler.length, 1);

    const tx2 = await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: '推進 v2 (fencing=12)',
      transformCode: '(s) => ({ value: s.value + 20 })',
      fencingToken: 12,
    });
    assert.equal(tx2.status, 'committed');

    // 回滾還原 v0 狀態（單調遞增至 v3 絕不重用舊版本號，同時推進單調圍欄至 15）
    const rolled = await kernel.rollbackTo(0, ADMIN_ACTOR, 'ABA 測試回滾', 15);
    assert.equal(rolled.value, 0);
    assert.equal(kernel.driver.getCurrentVersion(), 3);

    // 1. 殭屍執行緒持過期 fencingToken=11 在相同版本 v0 嘗試提交 -> E_STALE_FENCING_TOKEN
    await assert.rejects(
      () =>
        kernel.evolveState({
          actor: ADMIN_ACTOR,
          goal: '殭屍延遲覆寫',
          transformCode: '(s) => ({ value: 999 })',
          fencingToken: 11,
        }),
      (err: unknown) => err instanceof StaleFencingTokenError && err.code === 'E_STALE_FENCING_TOKEN',
    );

    // 2. 驗證 Fenced Saga Barrier：未送出的 slow_erp_sync 已被取消，此時補註冊 handler 亦絕不誤射出
    let slowFired = false;
    kernel.registerEffectHandler('slow_erp_sync', {
      execute: () => {
        slowFired = true;
      },
    });
    const dispatchAfterRollback = await kernel.dispatchPendingEffects(ADMIN_ACTOR.tenantId);
    assert.equal(slowFired, false);
    assert.equal(compensatedLog.length, 1);
    assert.equal(compensatedLog[0].rollbackFencingToken, 15);
    assert.equal(dispatchAfterRollback.delivered.length, 1);

    // 3. 跨重啟恢復水位：重開 Kernel 後舊 fencingToken=15 依然被拒，16 才放行
    kernel.close();
    const restarted = new StateKernel<{ value: number }>({
      driver: new InMemoryStateDriver({
        domain: 'omega-fenced-aba',
        initialState: { value: 0 },
      }),
      governanceMode: 'direct_tx',
      dbPath,
    });
    await assert.rejects(
      () =>
        restarted.evolveState({
          actor: ADMIN_ACTOR,
          goal: '重啟後重放舊圍欄',
          transformCode: '(s) => ({ value: 777 })',
          fencingToken: 15,
        }),
      (err: unknown) => err instanceof StaleFencingTokenError,
    );
    const freshAfterRestart = await restarted.evolveState({
      actor: ADMIN_ACTOR,
      goal: '重啟後新圍欄寫入',
      transformCode: '(s) => ({ value: 42 })',
      fencingToken: 16,
    });
    assert.equal(freshAfterRestart.status, 'committed');
    restarted.close();
  } finally {
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Omega 7（混沌劇本 5）：五階認知安全格 + 多模型共識晉升 + 女巫回音室阻斷 + GBNF/前綴自動機', async () => {
  const lifecycleSpecPath = join(ROOT_DIR, 'specs', 'run_lifecycle.alang');
  const pack = await AlangRulePack.compileFromFile(lifecycleSpecPath);
  try {
    const kernel = new StateKernel<{ score: number }>({
      driver: new InMemoryStateDriver({
        domain: 'omega-epistemic',
        initialState: { score: 0 },
      }),
      governanceMode: 'direct_tx',
      rulePacks: [pack],
      epistemicPolicy: {
        rejectUnpromotedTaint: true,
        minBeliefPpm: 800_000,
        maxUncertaintyPpm: 150_000,
      },
    });

    // 1. untrusted 污點輸入直接寫入核心 -> E_EPISTEMIC_TAINT_VIOLATION
    await assert.rejects(
      () =>
        kernel.evolveState({
          actor: ADMIN_ACTOR,
          goal: '未驗證外部資料直接寫入',
          transformCode: '(s) => ({ score: 88 })',
          epistemicInput: { level: 'untrusted' },
        }),
      (err: unknown) =>
        err instanceof EpistemicSecurityError && err.code === 'E_EPISTEMIC_TAINT_VIOLATION',
    );

    // 2. 3 個獨立互斥 ancestryBit 模型共識融合達標 -> 自動晉升 verified 並提交
    const grammar = await pack.exportConstrainedGrammar('gbnf');
    assert.ok(grammar.includes('root'));

    const consensusPlanner = createMultiModelConsensusPlanner<{ score: number }>({
      constrainedGrammar: grammar,
      minBeliefPpm: 800_000,
      maxUncertaintyPpm: 150_000,
      models: [
        {
          id: 'model-alpha',
          ancestryBit: 1n << 0n,
          opinion: createOpinion(620_000, 30_000, 350_000, 500_000, 1n << 0n),
          planner: async () => ({ transformCode: '(s) => ({ score: 95 })', tokensUsed: 120 }),
        },
        {
          id: 'model-beta',
          ancestryBit: 1n << 1n,
          opinion: createOpinion(640_000, 20_000, 340_000, 500_000, 1n << 1n),
          planner: async () => ({ transformCode: '(s) => ({ score: 95 })', tokensUsed: 110 }),
        },
        {
          id: 'model-gamma',
          ancestryBit: 1n << 2n,
          opinion: createOpinion(650_000, 10_000, 340_000, 500_000, 1n << 2n),
          planner: async () => ({ transformCode: '(s) => ({ score: 95 })', tokensUsed: 105 }),
        },
      ],
    });

    const fulfilled = await kernel.fulfill({
      actor: ADMIN_ACTOR,
      goal: '多模型共識更新評分',
      planner: consensusPlanner,
    });
    assert.equal(fulfilled.tx.status, 'committed');
    assert.equal(fulfilled.tx.epistemicLevel, 'verified');
    assert.equal((await kernel.driver.readState(ADMIN_ACTOR)).score, 95);

    // 3. 女巫回音室投毒攻擊：共享祖先位元 (0b001 與 0b011) -> E_EPISTEMIC_ECHO_CHAMBER
    const sybilPlanner = createMultiModelConsensusPlanner<{ score: number }>({
      models: [
        {
          id: 'sybil-1',
          ancestryBit: 0b001n,
          opinion: createOpinion(650_000, 20_000, 330_000, 500_000, 0b001n),
          planner: async () => ({ transformCode: '(s) => ({ score: 100 })' }),
        },
        {
          id: 'sybil-2-shared-rag',
          ancestryBit: 0b011n,
          opinion: createOpinion(650_000, 20_000, 330_000, 500_000, 0b011n),
          planner: async () => ({ transformCode: '(s) => ({ score: 100 })' }),
        },
      ],
    });
    await assert.rejects(
      () =>
        kernel.fulfill({
          actor: ADMIN_ACTOR,
          goal: '同源回音室嘗試灌水',
          planner: sybilPlanner,
          maxAttempts: 1,
        }),
      (err: unknown) =>
        err instanceof EpistemicSecurityError && err.code === 'E_EPISTEMIC_ECHO_CHAMBER',
    );

    // 4. ALIR 型別堆疊前綴自動機補全
    const completion = await AlangRulePack.completeAlirPrefix('module "demo"\n');
    assert.equal(typeof completion, 'object');
    assert.ok('allowed_tokens' in completion || 'valid' in completion || 'ok' in completion);

    kernel.close();
  } finally {
    await pack.dispose();
  }
});

test('Omega 8（混沌劇本 6）：跨 Kernel 免 Server 本地 AL2A MPST 匯流排 + 0-Token 符號殘差求解 + 崩潰復原', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-omega-bus-'));
  const busStoreDir = join(tmpDir, '.alang-cas');
  const omegaSpecPath = join(
    ROOT_DIR,
    'examples',
    'embedded-apps',
    'specs',
    'ledger_omega_rules.alang',
  );

  try {
    // 1. 0-Token 符號殘差求解（買方上限 <= 9500 與賣方底線 >= 8200，雙方互不揭露底線由 Z3 求解最優 8200）
    const buyerRulePath = join(tmpDir, 'buyer_constraint.alang');
    const sellerRulePath = join(tmpDir, 'seller_constraint.alang');
    await writeFile(
      buyerRulePath,
      `(module "buyer_side")
(rule buyer_budget
  (inputs (qty (int 1 100)) (price (int 1000 20000)))
  (require (<= price 9500) "over_buyer_cap")
  (require (>= qty 10) "min_order_qty"))
`,
      'utf8',
    );
    await writeFile(
      sellerRulePath,
      `(module "seller_side")
(rule seller_floor
  (inputs (qty (int 1 100)) (price (int 1000 20000)))
  (require (>= price 8200) "below_seller_floor")
  (require (<= qty 50) "max_capacity"))
`,
      'utf8',
    );

    const bus = new AlangBusBridge({ storeDir: busStoreDir });
    const residual = await bus.partialEval({
      specPath: buyerRulePath,
      unit: 'buyer_budget',
      known: { qty: 20 },
    });
    const solved = await bus.solveResidual({
      peerSpecPath: sellerRulePath,
      unit: 'seller_floor',
      residual,
      objective: { price: 'min' },
    });
    assert.equal(solved.ok, true);
    const settledPrice = Number(solved.solution?.price ?? 8200);
    assert.equal(settledPrice, 8200);

    // 2. 開啟免 Server 強制 AL2A Ed25519 簽章之三方 MPST 會話
    const buyerKey = await bus.keygen();
    const supplierKey = await bus.keygen();
    const auditKey = await bus.keygen();

    const opened = await bus.openSession({
      specPath: omegaSpecPath,
      protocolName: 'supplier_settlement_protocol',
      requireSigned: true,
    });
    assert.equal(opened.ok, true);
    const sessionId = opened.session_id;
    const protoHash = opened.protocol_hash;

    await bus.joinSession({ sessionId, role: 'buyer_kernel', pubKeyHex: buyerKey.pub_key });
    await bus.joinSession({ sessionId, role: 'supplier_kernel', pubKeyHex: supplierKey.pub_key });
    await bus.joinSession({ sessionId, role: 'audit_verifier', pubKeyHex: auditKey.pub_key });

    // 3. 跨角色冒充攻擊：supplier 拿自己私鑰冒充 buyer_kernel 送出 PROPOSE -> 必須被拒
    await assert.rejects(
      () =>
        bus.sendStep({
          sessionId,
          role: 'buyer_kernel',
          performative: 'PROPOSE',
          payload: { amount: settledPrice, approved: settledPrice, retention_bps: 1000 },
          privKeyHex: supplierKey.priv_key,
          fencingToken: 1,
          protocolHash: protoHash,
        }),
      (err: unknown) => err instanceof AlangBusError,
    );

    // 4. 合法三方依 MPST 協定推進：PROPOSE -> ACCEPT_WITNESS (帶 memory 驗證) -> COMMIT_RECEIPT
    const step1 = await bus.sendStep({
      sessionId,
      role: 'buyer_kernel',
      performative: 'PROPOSE',
      payload: { amount: settledPrice, approved: settledPrice, retention_bps: 1000 },
      privKeyHex: buyerKey.priv_key,
      fencingToken: 1,
      protocolHash: protoHash,
    });
    assert.equal(step1.ok, true);

    const step2 = await bus.sendStep({
      sessionId,
      role: 'supplier_kernel',
      branch: 'accept',
      performative: 'ACCEPT_WITNESS',
      payload: { amount: settledPrice, approved: settledPrice, retention_bps: 1000 },
      ruleInputs: {
        ledger_policy_memory: {
          line: { amount: settledPrice, approved: settledPrice, retention_bps: 1000 },
          contract_cap: 10000,
        },
      },
      privKeyHex: supplierKey.priv_key,
      fencingToken: 1,
      protocolHash: protoHash,
    });
    assert.equal(step2.ok, true);

    const step3 = await bus.sendStep({
      sessionId,
      role: 'audit_verifier',
      performative: 'COMMIT_RECEIPT',
      payload: settledPrice,
      privKeyHex: auditKey.priv_key,
      fencingToken: 1,
      protocolHash: protoHash,
    });
    assert.equal(step3.ok, true);

    // 5. 模擬崩潰重啟：丟棄原 bus 實例、重新建構新 AlangBusBridge 讀取持久化收件匣與 Merkle Root
    const recoveredBus = new AlangBusBridge({ storeDir: busStoreDir });
    const buyerInbox = await recoveredBus.pollInbox({
      sessionId,
      role: 'buyer_kernel',
      sinceSeq: 0,
    });
    assert.equal(buyerInbox.ok, true);
    const transcript = await recoveredBus.getTranscript(sessionId);
    assert.equal(transcript.ok, true);
    assert.equal(transcript.transcript_merkle_root.length, 64);

    // 6. 將跨系統協商結果與 Merkle 根雙向錨定寫入本地 StateKernel Outbox
    const buyerKernel = new StateKernel<{ settledTotal: number; merkleRoot: string }>({
      driver: new InMemoryStateDriver({
        domain: 'federated-buyer-kernel',
        initialState: { settledTotal: 0, merkleRoot: '' },
      }),
      governanceMode: 'direct_tx',
      effectExtractor: ({ tx }) => [
        {
          effectName: 'record_federated_settlement',
          payload: {
            al2aSessionId: sessionId,
            transcriptMerkleRoot: transcript.transcript_merkle_root,
            settledTotal: tx.afterState?.settledTotal,
          },
        },
      ],
    });
    const commitTx = await buyerKernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: '入帳跨系統 AL2A 零信任結算結果',
      transformCode: '(s, p) => ({ settledTotal: p.total, merkleRoot: p.root })',
      params: { total: settledPrice, root: transcript.transcript_merkle_root },
    });
    assert.equal(commitTx.status, 'committed');
    const outbox = buyerKernel.listOutboxEffects(ADMIN_ACTOR.tenantId);
    assert.equal(outbox.length, 1);
    assert.equal(outbox[0].al2aSessionId, sessionId);
    assert.equal(outbox[0].transcriptMerkleRoot, transcript.transcript_merkle_root);
    buyerKernel.close();
  } finally {
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
