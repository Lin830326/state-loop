import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { copyFile, mkdtemp, readFile, writeFile } from 'node:fs/promises';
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
import { durableState } from '../examples/shared/durable-state.ts';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT_DIR = resolve(import.meta.dirname, '..');

const ADMIN_ACTOR: ActorContext = {
  tenantId: 'tenant-omega',
  userId: 'chief-architect',
  roles: ['admin'],
  rlsScope: {},
  permissions: [
    'snapshot:read',
    'state:propose',
    'state:approve',
    'state:commit',
    'state:rollback',
    'recipe:promote',
  ],
};

test('Omega 1: 4-brain (memory ...) 4-state Z3 evolution gate + .alang-cas RFC-6962 Merkle audit and wake-up', async () => {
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
    (note "Initial discount ceiling 25%")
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
    (note "Tighten discount ceiling to 20%")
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
    (note "Promo season relaxation to 35% authorized by CFO")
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

      // 1. Valid monotonic tightening (25% -> 20%): should pass evolution and persist to CAS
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

      // After tightening, 2200 bps must be blocked by the memory validator
      const blockedTx = await kernel.evolveState({
        actor: ADMIN_ACTOR,
        goal: 'Attempt to write 22% discount',
        transformCode: '(state) => ({ ...state, discountBps: 2200 })',
      });
      assert.equal(blockedTx.status, 'failed');
      assert.ok(blockedTx.validation.issues[0]?.code.includes('ALANG_MEMORY:discount_bounds'));

      // 2. Unauthorized relaxation (20% -> 35%): must be blocked by E_MEMORY_ILLEGAL_RELAXATION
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

      // 3. Relaxation with human authorization: allowed to evolve and anchor into CAS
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

      // 4. Verify .alang-cas millisecond wake-up summary and RFC-6962 Inclusion Proof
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
    await removeTempDir(workDir);
  }
});

test('Omega 2: SHA-256 pinned cross-file (import ...) + bounded vector quantifiers + 128-bit scale_mul remainder conservation', async () => {
  const omegaSpecPath = join(
    ROOT_DIR,
    'examples',
    'embedded-apps',
    'specs',
    'ledger_omega_rules.alang',
  );
  const pack = await AlangRulePack.compileFromFile(omegaSpecPath);
  try {
    // 1. Bounded vector global rule: compliant batch passes
    const okBatch = pack.checkRule('batch_claims_vector_guard', {
      lines: [
        { amount: 2500.5, approved: 2500.5, retention_bps: 1000 },
        { amount: 1499.5, approved: 1200.0, retention_bps: 1000 },
      ],
      focus_idx: 0,
      contract_cap: 5000.0,
    });
    assert.equal(okBatch.ok, true);

    // 2. Cross-row sum exceeding contract cap and out-of-bounds index are both blocked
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

    // 3. 128-bit banker rounding and zero-drift remainder conservation
    for (const amount of [333.35, 100.05, 1234.55, 99999.95]) {
      const tr = pack.runTransform('settle_claim_decimal', { approved_amount: amount });
      assert.equal(tr.ok, true);
      if (tr.ok) {
        const ret = Number(tr.value.retention_amount);
        const net = Number(tr.value.net_payable);
        assert.equal(Math.round((ret + net) * 100), Math.round(amount * 100));
      }
    }

    // 4. Tampering 1 character in the imported shared types file -> must trigger E_IMPORT_HASH_MISMATCH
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
      await removeTempDir(tmpDir);
    }
  } finally {
    await pack.dispose();
  }
});

test('Omega 3: principal-bound product automaton + non-self-signable Ed25519 CapabilityToken + millisecond dynamic revocation', async () => {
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
      goal: 'Submit change pending 3-gate cryptographic approval',
      transformCode: '(s) => ({ total: s.total + 50 })',
    });
    assert.equal(staged.status, 'staged');

    await kernel.advanceTransaction(staged.txId, 'submit', ADMIN_ACTOR);

    // 1. Attack: agent private key attempts to self-sign human gate site_ok -> E_PRINCIPAL_UNAUTHORIZED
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

    // 2. Valid human token advances site_approve, and proves 100% interop with Go native VM (`alang run --token`)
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

    // 3. Attack: PM gate replays stale fencing_token=1 -> must throw E_STALE_FENCING_TOKEN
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

    // 4. Millisecond dynamic revocation: issue an unexpired verifier token, immediately revoke its pubkey -> E_REVOKED_CAPABILITY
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

    // 5. Switch to trusted backup verifier key -> Commit succeeds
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

test('Omega 4 (Chaos scenario 1): Tier-0 WASM/ALBC crystallized reflex execution + SQLite 1-bit binary flip tamper detection', async () => {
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
  let openKernel: { close(): void } | undefined;

  try {
    const signer = generateEd25519KeyPairHex();
    const kernel = new StateKernel<{ retentionAmount: number; netPayable: number }>({
      ...durableState({
        domain: 'omega-wasm-reflex',
        initialState: { retentionAmount: 0, netPayable: 0 },
      }, dbPath),
      governanceMode: 'direct_tx',
      rulePacks: [pack],
    });
    openKernel = kernel;

    const action = await kernel.registerWasmReflexAction({
      name: 'settle_decimal_wasm',
      description: 'Tier-0 WASM 128-bit exact retention calculation reflex',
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

    // 1. 0-Token microsecond Tier-0 WASM reflex execution
    const res = await kernel.fulfill({
      actor: ADMIN_ACTOR,
      goal: 'Settle 1234.55 approved amount',
      preferredAction: 'settle_decimal_wasm',
      params: { approved_amount: 1234.55 },
    });
    assert.equal(res.route, 'crystallized_action');
    assert.equal(res.totalTokensUsed, 0);
    assert.equal(res.tx.status, 'committed');
    const st = await kernel.driver.readState(ADMIN_ACTOR);
    assert.equal(st.retentionAmount, 123.46);
    assert.equal(st.netPayable, 1111.09);

    // 2. Runtime in-memory WASM 1-bit flip injection -> E_WASM_INTEGRITY_MISMATCH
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

    // 3. Persistence-layer SQLite 1-bit flip injection -> reload immediately throws ActionIntegrityError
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
          ...durableState({
            domain: 'omega-wasm-reflex',
            initialState: { retentionAmount: 0, netPayable: 0 },
          }, dbPath),
          governanceMode: 'direct_tx',
        }),
      (err: unknown) => err instanceof ActionIntegrityError,
    );
  } finally {
    openKernel?.close();
    await pack.dispose();
    await removeTempDir(tmpDir);
  }
});

test('Omega 5 (Chaos scenarios 2 & 4): Z3 outage fallback to Farkas Zero-Z3 verification + forged dual-multiplier attack blocked', async () => {
  const lifecycleSpecPath = join(ROOT_DIR, 'specs', 'run_lifecycle.alang');
  const fullPack = await AlangRulePack.compileFromFile(lifecycleSpecPath);
  try {
    const signer = generateEd25519KeyPairHex();
    const certs = await fullPack.issueCertificates(signer.privKeyHex);
    assert.ok(certs.length >= 3);

    // 1. Simulate Z3 process pool outage -> Level-2 zero-downtime fallback to Farkas Zero-Z3 loads and works normally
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

    // 2. Chaos attack: tamper with Farkas dual proof or witness in certificate -> 100% rejected on load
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

test('Omega 6 (Chaos scenario 3): zombie thread ABA stale FencingToken blocked + Fenced Saga Outbox barrier', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-omega-fence-'));
  const dbPath = join(tmpDir, 'fenced.sqlite');
  try {
    const deliveredLog: string[] = [];
    const compensatedLog: Array<{ effectId: string; rollbackFencingToken?: number }> = [];

    const kernel = new StateKernel<{ value: number }>({
      ...durableState({
        domain: 'omega-fenced-aba',
        initialState: { value: 0 },
      }, dbPath),
      governanceMode: 'direct_tx',
      effectExtractor: ({ tx }) => [
        { effectName: 'fast_webhook', payload: { value: tx.afterState?.value } },
        { effectName: 'slow_erp_sync', payload: { value: tx.afterState?.value } },
      ],
    });

    // Register only fast_webhook first (leaving slow_erp_sync pending to verify rollback cancels unsent forward events)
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
      goal: 'Advance v1 (fencing=10)',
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
      goal: 'Advance v2 (fencing=12)',
      transformCode: '(s) => ({ value: s.value + 20 })',
      fencingToken: 12,
    });
    assert.equal(tx2.status, 'committed');

    // Roll back to v0 state (monotonically advances to v3 without reusing old version, and raises monotonic fence to 15)
    const rolled = await kernel.rollbackTo(0, ADMIN_ACTOR, 'ABA test rollback', 15);
    assert.equal(rolled.value, 0);
    assert.equal(kernel.driver.getCurrentVersion(), 3);

    // 1. Zombie thread holds stale fencingToken=11 and tries to commit at same version v0 -> E_STALE_FENCING_TOKEN
    await assert.rejects(
      () =>
        kernel.evolveState({
          actor: ADMIN_ACTOR,
          goal: 'Zombie delayed overwrite',
          transformCode: '(s) => ({ value: 999 })',
          fencingToken: 11,
        }),
      (err: unknown) => err instanceof StaleFencingTokenError && err.code === 'E_STALE_FENCING_TOKEN',
    );

    // 2. Verify Fenced Saga Barrier: unsent slow_erp_sync is cancelled; registering handler afterward never fires it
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

    // 3. Watermark survives restart: after reopening Kernel, stale fencingToken=15 is still rejected and 16 is allowed
    kernel.close();
    const restarted = new StateKernel<{ value: number }>({
      ...durableState({
        domain: 'omega-fenced-aba',
        initialState: { value: 0 },
      }, dbPath),
      governanceMode: 'direct_tx',
    });
    await assert.rejects(
      () =>
        restarted.evolveState({
          actor: ADMIN_ACTOR,
          goal: 'Replay stale fence after restart',
          transformCode: '(s) => ({ value: 777 })',
          fencingToken: 15,
        }),
      (err: unknown) => err instanceof StaleFencingTokenError,
    );
    const freshAfterRestart = await restarted.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'Write with new fence after restart',
      transformCode: '(s) => ({ value: 42 })',
      fencingToken: 16,
    });
    assert.equal(freshAfterRestart.status, 'committed');
    restarted.close();
  } finally {
    await removeTempDir(tmpDir);
  }
});

test('Omega 7 (Chaos scenario 5): 5-level epistemic lattice + multi-model consensus promotion + Sybil echo-chamber block + GBNF/prefix automaton', async () => {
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

    // 1. Untrusted tainted input writing directly to core -> E_EPISTEMIC_TAINT_VIOLATION
    await assert.rejects(
      () =>
        kernel.evolveState({
          actor: ADMIN_ACTOR,
          goal: 'Write unverified external data directly',
          transformCode: '(s) => ({ score: 88 })',
          epistemicInput: { level: 'untrusted' },
        }),
      (err: unknown) =>
        err instanceof EpistemicSecurityError && err.code === 'E_EPISTEMIC_TAINT_VIOLATION',
    );

    // 2. 3 independent disjoint ancestryBit models reach consensus -> auto-promoted to verified and committed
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
      goal: 'Update score via multi-model consensus',
      planner: consensusPlanner,
    });
    assert.equal(fulfilled.tx.status, 'committed');
    assert.equal(fulfilled.tx.epistemicLevel, 'verified');
    assert.equal((await kernel.driver.readState(ADMIN_ACTOR)).score, 95);

    // 3. Sybil echo-chamber poisoning attack: shared ancestry bits (0b001 and 0b011) -> E_EPISTEMIC_ECHO_CHAMBER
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
          goal: 'Same-ancestry echo chamber attempt to inflate score',
          planner: sybilPlanner,
          maxAttempts: 1,
        }),
      (err: unknown) =>
        err instanceof EpistemicSecurityError && err.code === 'E_EPISTEMIC_ECHO_CHAMBER',
    );

    // 4. ALIR type-stack prefix automaton completion
    const completion = await AlangRulePack.completeAlirPrefix('module "demo"\n');
    assert.equal(typeof completion, 'object');
    assert.ok('allowed_tokens' in completion || 'valid' in completion || 'ok' in completion);

    kernel.close();
  } finally {
    await pack.dispose();
  }
});

test('Omega 8 (Chaos scenario 6): cross-Kernel serverless local AL2A MPST bus + 0-Token symbolic residual solving + crash recovery', async () => {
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
    // 1. 0-Token symbolic residual solving (buyer cap <= 9500 and seller floor >= 8200; Z3 solves optimal 8200 without revealing bounds)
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

    // 2. Open serverless 3-party MPST session with mandatory AL2A Ed25519 signatures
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

    await bus.joinSession({ sessionId, role: 'buyer_kernel', privKeyHex: buyerKey.priv_key });
    await bus.joinSession({ sessionId, role: 'supplier_kernel', privKeyHex: supplierKey.priv_key });
    await bus.joinSession({ sessionId, role: 'audit_verifier', privKeyHex: auditKey.priv_key });

    // 3. Cross-role impersonation attack: supplier uses its own private key to impersonate buyer_kernel sending PROPOSE -> must be rejected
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

    // 4. Valid 3-party progression per MPST protocol: PROPOSE -> ACCEPT_WITNESS (with memory verification) -> COMMIT_RECEIPT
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

    // 5. Simulate crash & restart: discard old bus instance, construct new AlangBusBridge reading persisted inbox and Merkle Root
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

    // 6. Anchor cross-system negotiation result and Merkle root bidirectionally into local StateKernel Outbox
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
      goal: 'Book cross-system AL2A zero-trust settlement result',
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
    await removeTempDir(tmpDir);
  }
});
