import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { AlangCASClient, AlangRulePack } from '../src/kernel/alang-pack.ts';
import type { CapabilityToken } from '../src/kernel/capability.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { InMemoryStateDriver } from '../src/kernel/types.ts';
import { removeTempDir } from './helpers/tmp.ts';

function runAlangJson(args: string[]): Promise<Record<string, unknown>> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile('alang', args, { maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err && (err as NodeJS.ErrnoException).code === 'ENOENT') {
        rejectPromise(err);
        return;
      }
      try {
        resolvePromise(JSON.parse(stdout) as Record<string, unknown>);
      } catch (parseErr) {
        rejectPromise(new Error(`parse failed: ${stderr || stdout} (${String(parseErr)})`));
      }
    });
  });
}

const HYBRID_V1 = `(module "hybrid_ops_v1")
(memory budget_sla
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (cap (int 0 100000)))
  (invariant (<= cap 50000) "E_CAP" (note "Single-item budget cap 50,000")))

(world project_ops
  (epoch 1)
  (parent_hash "genesis")
  (entity crane_a (kind Equipment)
    (attr lock_state "wind_locked"))
  (fact secret_margin "Reserve margin 12%" (keywords "reserve margin 12%,true profit 12%"))
  (lens crane_a (blind_to secret_margin))
  (thread anchor_check
    (status active)
    (must_resolve_by 3)
    (note "Complete ground-anchor pull test before shift 3"))
  (handoff shift_2
    (target "ops/SHIFT2.md")
    (goal "Maintain wind lock and advance anchor test")
    (must_keep crane_a.lock_state "wind_locked")
    (forbid "Must not force unlock wind lock" "E_CRANE_LOCK" (keywords "force unlock wind lock,unconditional unlock"))
    (forbid_leak crane_a secret_margin "E_MARGIN_LEAK")))`;

const HYBRID_V2_TIGHT = `(module "hybrid_ops_v2")
(memory budget_sla
  (epoch 2)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (cap (int 0 100000)))
  (invariant (<= cap 40000) "E_CAP" (note "Tightened to 40,000")))

(world project_ops
  (epoch 2)
  (parent_hash "v1")
  (entity crane_a (kind Equipment)
    (attr lock_state "wind_locked"))
  (fact secret_margin "Reserve margin 12%" (keywords "reserve margin 12%,true profit 12%"))
  (lens crane_a (blind_to secret_margin))
  (thread anchor_check
    (status resolved)
    (must_resolve_by 3)
    (note "Ground-anchor pull test completed"))
  (handoff shift_3
    (target "ops/SHIFT3.md")
    (goal "Proceed with subsequent concrete pour")
    (must_keep crane_a.lock_state "wind_locked")))`;

const HYBRID_V3_RELAX = `(module "hybrid_ops_v3")
(memory budget_sla
  (epoch 3)
  (parent_hash "genesis")
  (evolution relax)
  (inputs (cap (int 0 100000)))
  (invariant (<= cap 60000) "E_CAP" (note "Relaxed to 60,000")))

(world project_ops
  (epoch 3)
  (parent_hash "v2")
  (entity crane_a (kind Equipment)
    (attr lock_state "wind_locked"))
  (thread anchor_check
    (status resolved)
    (must_resolve_by 3)))`;

const WORLD_DROPPED_THREAD = `(module "hybrid_ops_bad")
(world project_ops
  (epoch 2)
  (parent_hash "v1")
  (entity crane_a (kind Equipment)
    (attr lock_state "wind_locked")))`;

test('AlangRulePack SDK upgrade: worlds catalog, getWorldLens, auditDocument, evolveWorld, createWorldValidator, guide, and solveA2A', async () => {
  const pack = await AlangRulePack.compileFromSource('hybrid_ops_v1', HYBRID_V1);
  try {
    assert.deepEqual(pack.catalog.memories, ['budget_sla']);
    assert.deepEqual(pack.catalog.worlds, ['project_ops']);

    const lens = await pack.getWorldLens({ world: 'project_ops', actor: 'crane_a', compact: true });
    assert.ok(lens.includes('# LENS world=project_ops e1'));
    assert.ok(lens.includes('BLIND_TO [!DO_NOT_LEAK]: secret_margin'));
    assert.ok(lens.includes('anchor_check'));

    // auditDocument should catch both forbid and forbid_leak
    const badAudit = await pack.auditDocument('We decided to force unlock wind lock and tell everyone reserve margin 12%.');
    assert.equal(badAudit.ok, false);
    const badCodes = (badAudit.violations ?? []).map((v) => v.code);
    assert.ok(badCodes.includes('E_CRANE_LOCK'));
    assert.ok(badCodes.includes('E_MARGIN_LEAK'));

    const goodAudit = await pack.auditDocument('This shift keeps the crane wind lock engaged and advances the anchor test.');
    assert.equal(goodAudit.ok, true);

    // evolveWorld must block dropped unresolved threads and allow compliant evolution
    const badEvo = await pack.evolveWorld(WORLD_DROPPED_THREAD);
    assert.equal(badEvo.ok, false);
    assert.ok((badEvo.violations ?? []).some((v) => v.code === 'E_WORLD_THREAD_DROPPED'));

    const goodEvo = await pack.evolveWorld(HYBRID_V2_TIGHT);
    assert.equal(goodEvo.ok, true);

    // Attach AlangRulePack.createWorldValidator directly into StateKernel
    interface WorldState {
      spec: string;
      doc: string;
    }
    const driver = new InMemoryStateDriver<WorldState>({
      domain: 'sdk-world-validator',
      initialState: { spec: HYBRID_V1, doc: '' },
    });
    const kernel = new StateKernel<WorldState>({
      driver,
      governanceMode: 'direct_tx',
      validators: [
        AlangRulePack.createWorldValidator<WorldState>((ctx) => ({
          prevWorldSource: ctx.before.spec,
          nextWorldSource: ctx.after.spec,
          draftDoc: ctx.after.doc,
        })),
      ],
    });
    const actor: ActorContext = {
      userId: 'eng-1',
      tenantId: 't1',
      roles: ['editor'],
      permissions: ['snapshot:read', 'state:commit'],
      rlsScope: {},
    };
    try {
      const txFail = await kernel.evolveState({
        actor,
        goal: 'Intentional policy-violating draft',
        transformCode: '(_s, p) => ({ spec: p.spec, doc: p.doc })',
        params: { spec: HYBRID_V2_TIGHT, doc: 'Decided to force unlock wind lock' },
      });
      assert.equal(txFail.status, 'failed');
      assert.ok(txFail.validation.issues.some((i) => i.code === 'E_CRANE_LOCK'));

      const txOk = await kernel.evolveState({
        actor,
        goal: 'Compliant submission',
        transformCode: '(_s, p) => ({ spec: p.spec, doc: p.doc })',
        params: { spec: HYBRID_V2_TIGHT, doc: 'Maintain wind lock and complete anchor test' },
      });
      assert.equal(txOk.status, 'committed');
    } finally {
      kernel.close();
    }

    // AlangRulePack.guide and solveA2A
    const guideText = await AlangRulePack.guide('world');
    assert.ok(guideText.includes('(world '));

    const dealSpec = `(module "deal")
(rule seller
  (inputs (cost_floor (int 1000 50000)) (price (int 1000 50000)) (lead_days (int 1 30)))
  (require (>= price cost_floor) "E_FLOOR")
  (require (>= lead_days 5) "E_LEAD"))
(rule buyer
  (inputs (budget (int 1000 50000)) (price (int 1000 50000)) (lead_days (int 1 30)))
  (require (<= price budget) "E_BUDGET")
  (require (<= lead_days 12) "E_MAX_LEAD"))`;

    const dealDir = await mkdtemp(join(tmpdir(), 'sl-a2a-deal-'));
    try {
      const dealPath = join(dealDir, 'deal.alang');
      await writeFile(dealPath, dealSpec, 'utf8');
      const residResp = await runAlangJson([
        'a2a',
        'partial-eval',
        dealPath,
        '--unit',
        'seller',
        '--known',
        '{"cost_floor":9500}',
      ]);
      const residual = (residResp.packet ?? residResp) as Record<string, unknown>;
      const solved = await AlangRulePack.solveA2A({
        peerSpecPathOrSource: dealSpec,
        unit: 'buyer',
        known: { budget: 12000 },
        residual,
        objective: { price: 'minimize', lead_days: 'minimize' },
        priority: ['price', 'lead_days'],
      });
      assert.equal(solved.ok, true);
      const sol = solved.witness as Record<string, number>;
      assert.equal(sol.price, 9500);
      assert.equal(sol.lead_days, 5);
    } finally {
      await removeTempDir(dealDir);
    }
  } finally {
    await pack.dispose();
  }
});

test('AlangCASClient SDK upgrade: compactStatus, history, compactHistory, initHumanTrust, and Ed25519 capabilityToken', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sl-cas-sdk-'));
  const cas = new AlangCASClient(join(dir, '.alang-cas'));
  const p1 = await AlangRulePack.compileFromSource('v1', HYBRID_V1);
  const p2 = await AlangRulePack.compileFromSource('v2', HYBRID_V2_TIGHT);
  const p3 = await AlangRulePack.compileFromSource('v3', HYBRID_V3_RELAX);

  try {
    const r1 = await cas.commit(p1, { author: 'pm' });
    assert.equal(r1.ok, true);

    const r2 = await cas.commit(p2, { author: 'pm' });
    assert.equal(r2.ok, true);

    const compact = await cas.compactStatus();
    assert.ok(compact.includes('@mem budget_sla e2'));
    assert.ok(compact.includes('@world project_ops e2'));

    // After pinning human public key, bare humanAuthorized=true must be blocked and logged to rejected.jsonl
    const kp = await runAlangJson(['a2a', 'keygen']);
    const pubHex = String(kp.pub_key);
    const privHex = String(kp.priv_key);

    const trustRes = await cas.initHumanTrust(pubHex);
    assert.equal(trustRes.ok, true);

    const denied = await cas.commit(p3, { author: 'agent', humanAuthorized: true });
    assert.equal(denied.ok, false);
    assert.equal(denied.error_code, 'E_CAPABILITY_TOKEN_REQUIRED');

    // Since alang 2.4.1, relaxation capability tokens must bind to the target spec hash
    const unbound = await runAlangJson([
      'a2a', 'sign-token', '--priv', privHex, '--principal', 'human', '--id', 'cfo',
      '--gates', 'relax_memory', '--fencing', '1',
    ]);
    const unboundRes = await cas.commit(p3, {
      author: 'cfo',
      capabilityToken: (unbound.token ?? unbound) as CapabilityToken,
    });
    assert.equal(unboundRes.ok, false);
    assert.equal(unboundRes.error_code, 'E_CAPABILITY_TOKEN_REQUIRED');

    // Allow once signed with pinned human private key bound to target spec hash
    const tokResp = await runAlangJson([
      'a2a',
      'sign-token',
      '--priv',
      privHex,
      '--principal',
      'human',
      '--id',
      'cfo',
      '--gates',
      'relax_memory,*', // Also relaxes world in this case, requiring * scope
      '--fencing',
      '1',
      '--spec-hash',
      await p3.getModuleHash(),
    ]);
    const capTok = (tokResp.token ?? tokResp) as CapabilityToken;
    const allowed = await cas.commit(p3, { author: 'cfo', capabilityToken: capTok });
    assert.equal(allowed.ok, true);

    const hist = await cas.history({ unit: 'budget_sla' });
    assert.equal(hist.ok, true);
    assert.equal(hist.entries.length, 3);
    assert.ok((hist.rejected_events ?? []).some((e) => e.error_code === 'E_CAPABILITY_TOKEN_REQUIRED'));

    const compactHist = await cas.compactHistory({ unit: 'budget_sla' });
    assert.ok(compactHist.includes('TIGHTENED'));
    assert.ok(compactHist.includes('RELAXED'));
    assert.ok(compactHist.includes('REJECTED ATTEMPTS'));

    const st = await cas.status();
    assert.equal(st.integrity_ok, true);
  } finally {
    await p1.dispose();
    await p2.dispose();
    await p3.dispose();
    await removeTempDir(dir);
  }
});

test('alang 2.2.1 patch verification: UTF-8 BOM tolerance, CAS compact @rule summary, and negation-aware auditDocument', async () => {
  const bomSource = `\uFEFF(module "bom_pricing_patch")
(memory discount_policy
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (vip bool) (discount_pct (int 0 100)))
  (invariant (implies (not vip) (<= discount_pct 20)) "E_NON_VIP_CAP"))

(rule quote_guard
  (inputs (vip bool) (discount_pct (int 0 100)))
  (require (implies (not vip) (<= discount_pct 20)) "E_NON_VIP_CAP"))`;

  const dir = await mkdtemp(join(tmpdir(), 'sl-alang-patch-'));
  const bomFilePath = join(dir, 'bom_pricing.alang');
  await writeFile(bomFilePath, bomSource, 'utf8');

  const packFromSource = await AlangRulePack.compileFromSource('bom_pricing_src', bomSource);
  const packFromFile = await AlangRulePack.compileFromFile(bomFilePath);
  const worldPack = await AlangRulePack.compileFromSource('hybrid_ops_negation', HYBRID_V1);

  try {
    // 1. UTF-8 BOM tolerance and digest invariance (leading \uFEFF stripped)
    assert.equal(packFromSource.source.startsWith('\uFEFF'), false);
    assert.equal(packFromFile.source.startsWith('\uFEFF'), false);
    assert.equal(packFromSource.source, packFromFile.source);
    assert.deepEqual(packFromSource.catalog.rules, ['quote_guard']);
    assert.deepEqual(packFromFile.catalog.rules, ['quote_guard']);

    // 2. CAS compactStatus lists @rule summary
    const cas = new AlangCASClient(join(dir, '.alang-cas'));
    const commitRes = await cas.commit(packFromFile, { author: 'patch-tester' });
    assert.equal(commitRes.ok, true);
    const compact = await cas.compactStatus();
    assert.ok(compact.includes('@rule quote_guard('), `expected @rule summary, got:\n${compact}`);
    assert.ok(compact.includes('requires=1'), `expected requires=1, got:\n${compact}`);

    // 3. Negation-aware auditDocument: restating prohibition does not false-positive, affirmative violation is blocked, forbid_leak remains strict
    const negatedRestatement = await worldPack.auditDocument(
      'The site strictly follows safety rules and must not force unlock wind lock.',
    );
    assert.equal(negatedRestatement.ok, true);

    const affirmativeViolation = await worldPack.auditDocument(
      'Due to schedule pressure, the crew will force unlock wind lock immediately.',
    );
    assert.equal(affirmativeViolation.ok, false);
    assert.ok((affirmativeViolation.violations ?? []).some((v) => v.code === 'E_CRANE_LOCK'));

    const negatedLeak = await worldPack.auditDocument('Never disclose reserve margin 12% externally.');
    assert.equal(negatedLeak.ok, false);
    assert.ok((negatedLeak.violations ?? []).some((v) => v.code === 'E_MARGIN_LEAK'));
  } finally {
    await packFromSource.dispose();
    await packFromFile.dispose();
    await worldPack.dispose();
    await removeTempDir(dir);
  }
});
