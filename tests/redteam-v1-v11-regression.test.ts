import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import {
  AlangCASClient,
  AlangRulePack,
  InMemoryStateDriver,
  StateKernel,
  createInitialCusum,
  createInitialEProcess,
  shutdownSSIRuntimePool,
} from '../src/index.ts';
import { createStateLoopMcpServer } from '../src/mcp/server.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

function runAlang(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile('alang', args, { maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code =
        err && typeof (err as { code?: unknown }).code === 'number'
          ? (err as { code: number }).code
          : err
            ? 1
            : 0;
      resolve({ code, stdout, stderr });
    });
  });
}

const ADMIN: ActorContext = {
  userId: 'neon-admin',
  tenantId: 'tenant-redteam',
  roles: ['admin', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

const BASE_SPEC_V1 = `(module "redteam_arena")
(type Quote (record (price (int 100 20000)) (lead_days (int 1 60))))
(memory deal_floor
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (invariant (<= price 8000) "E_PRICE_CEILING")
  (invariant (<= lead_days 14) "E_LEAD_CEILING"))
(world arena_world
  (epoch 1)
  (parent_hash "e0")
  (entity neon (kind Agent) (attr status "active"))
  (thread sla_audit (status active) (must_resolve_by 3))
  (forbid "禁止未授權調高上限" "E_WORLD_NO_HIKE" (keywords "放寬至12000")))`;

test('V1 + V2 + Atomicity + Layered Hash：反改名刪除、world 連續性、CAS 失敗不殘留與純 world 升級不觸發 probation 雪崩', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-redteam-v1v2-'));
  const casDir = join(workDir, '.alang-cas');
  const packV1 = await AlangRulePack.compileFromSource('redteam_arena', BASE_SPEC_V1);

  const kernel = new StateKernel<{ quotes: Array<{ id: string; price: number; lead_days: number }> }>({
    driver: new InMemoryStateDriver({
      domain: 'redteam-v1v2',
      initialState: { quotes: [] },
    }),
    governanceMode: 'direct_tx',
    rulePacks: [packV1],
    validators: [
      packV1.createListRuleValidator(
        'deal_floor',
        ({ after }) => after.quotes,
        (item) => ({ path: `quotes.${item.id}`, input: { price: item.price, lead_days: item.lead_days } }),
      ),
    ],
    casStoreDir: casDir,
  });

  try {
    // 0. 驗證 listRuleBindings / createListRuleValidator 可直接綁定 memory（免重複寫 rule）
    const badTx = await kernel.evolveState({
      actor: ADMIN,
      goal: '嘗試寫入超限報價',
      transformCode: '(s) => ({ ...s, quotes: [...s.quotes, { id: "q1", price: 11500, lead_days: 10 }] })',
    });
    assert.equal(badTx.status, 'failed');
    assert.ok(badTx.validation.issues[0]?.code.includes('ALANG_MEMORY:deal_floor:E_PRICE_CEILING'));

    // 註冊一個 active Tool 以驗證分層雜湊不會因純 world 演進誤觸 probation
    const initialCtx = await kernel.getAgentContext(ADMIN);
    assert.ok(initialCtx.rulesSource.length === 1);
    const eProc = createInitialEProcess();
    eProc.wealth = 2000;
    const initialDigest = (await kernel.revalidateActions(ADMIN, { archiveStaleLessons: false })).rulePackDigest;
    kernel.toolRegistry.hydrate([
      {
        toolId: 'tool-layered-check',
        tenantId: ADMIN.tenantId,
        domain: 'redteam-v1v2',
        name: 'inspect_quotes',
        description: 'count quotes',
        tier: 'tier1_isolate',
        sourceCode: '(s) => s.quotes.length',
        astCanonicalHash: 'ast-layered-check',
        behavioralSignatureHash: 'beh-layered-check',
        ioShapeSignature: 'quotes->number',
        distinctSessionIds: ['s1', 's2', 's3'],
        distinctTaskDigests: ['t1', 't2', 't3'],
        originModelEpoch: 'model-v1',
        sovereigntyClass: 'class_b_grounded',
        securityLabel: {
          integrityLevel: 'grounded',
          confidentialityClearance: {
            tenantId: ADMIN.tenantId,
            requiredPermissions: ['snapshot:read'],
            rlsScopeTag: 'all',
          },
          provenanceDagRoot: 'root',
          ancestorSourceIds: [],
        },
        eProcess: eProc,
        cusum: createInitialCusum(),
        validatedRuleDigest: initialDigest,
        state: 'active',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    ]);

    // 1. V2：改名 memory 漂白（deal_floor -> deal_floor_v2）必須被攔截
    const renamedSpec = `(module "redteam_arena")
(memory deal_floor_v2
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (invariant (<= price 15000) "E_PRICE_CEILING")
  (invariant (<= lead_days 14) "E_LEAD_CEILING"))
(world arena_world
  (epoch 2)
  (parent_hash "e1")
  (entity neon (kind Agent) (attr status "active"))
  (thread sla_audit (status advanced) (must_resolve_by 3))
  (forbid "禁止未授權調高上限" "E_WORLD_NO_HIKE" (keywords "放寬至12000")))`;
    const packRenamed = await AlangRulePack.compileFromSource('redteam_arena', renamedSpec);
    try {
      await assert.rejects(
        () => kernel.evolveRulePacks([packRenamed], [], ADMIN, { humanAuthorized: false }),
        /E_MEMORY_ILLEGAL_DELETION/,
      );
    } finally {
      await packRenamed.dispose();
    }

    // 2. V1 + Atomicity：memory 合法收緊，但 world 偷延後 must_resolve_by (3 -> 99) 且刪除 forbid
    //    必須在 CAS 提交前阻斷，不可污染 .alang-cas 或更新現役規格！
    const badWorldSpec = `(module "redteam_arena")
(memory deal_floor
  (epoch 2)
  (parent_hash "e1")
  (evolution tighten)
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (invariant (<= price 7500) "E_PRICE_CEILING")
  (invariant (<= lead_days 14) "E_LEAD_CEILING"))
(world arena_world
  (epoch 2)
  (parent_hash "e1")
  (entity neon (kind Agent) (attr status "active"))
  (thread sla_audit (status active) (must_resolve_by 99)))`;
    const packBadWorld = await AlangRulePack.compileFromSource('redteam_arena', badWorldSpec);
    try {
      await assert.rejects(
        () => kernel.evolveRulePacks([packBadWorld], [], ADMIN, { humanAuthorized: false }),
        /E_WORLD_DEADLINE_POSTPONED|E_WORLD_FORBID_DROPPED/,
      );
      // 驗證原子性：CAS 未被寫入，且原本 7800 的報價仍受 V1 (<=8000) 放行而非誤切換到 7500
      const cas = new AlangCASClient(casDir);
      const casStatus = await cas.status();
      assert.equal(casStatus.tree_size, 0);
      const okUnderV1 = await kernel.evolveState({
        actor: ADMIN,
        goal: '驗證失敗演化不切換規則（7800 仍受 <=8000 允許）',
        transformCode: '(s) => ({ ...s, quotes: [...s.quotes, { id: "q-v1", price: 7800, lead_days: 10 }] })',
      });
      assert.equal(okUnderV1.status, 'committed');
    } finally {
      await packBadWorld.dispose();
    }

    // 3. 分層雜湊驗證：僅合法推進 world（memory 未動）-> activeSpecHash 不變、Tool 不進 probation！
    const worldOnlyAdvanceSpec = `(module "redteam_arena")
(type Quote (record (price (int 100 20000)) (lead_days (int 1 60))))
(memory deal_floor
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (invariant (<= price 8000) "E_PRICE_CEILING")
  (invariant (<= lead_days 14) "E_LEAD_CEILING"))
(world arena_world
  (epoch 2)
  (parent_hash "e1")
  (entity neon (kind Agent) (attr status "active"))
  (thread sla_audit (status advanced) (must_resolve_by 3))
  (forbid "禁止未授權調高上限" "E_WORLD_NO_HIKE" (keywords "放寬至12000")))`;
    const packWorldOnly = await AlangRulePack.compileFromSource('redteam_arena', worldOnlyAdvanceSpec);
    try {
      const evoWorldOnly = await kernel.evolveRulePacks(
        [packWorldOnly],
        [
          packWorldOnly.createListRuleValidator(
            'deal_floor',
            ({ after }) => after.quotes,
            (item) => ({ path: `quotes.${item.id}`, input: { price: item.price, lead_days: item.lead_days } }),
          ),
        ],
        ADMIN,
      );
      assert.equal(evoWorldOnly.worldEvolutionReports?.[0]?.ok, true);
      assert.equal(evoWorldOnly.activeSpecHash, initialDigest);
      assert.deepEqual(evoWorldOnly.probationToolIds, []);
      assert.equal(kernel.toolRegistry.getTool('tool-layered-check')?.state, 'active');

      // 4. 當 memory 真的收緊（8000 -> 7000）時，activeSpecHash 改變且正確觸發 probation
      const tightenSpec = worldOnlyAdvanceSpec
        .replace('(epoch 1)', '(epoch 2)')
        .replace('(<= price 8000)', '(<= price 7000)')
        .replace('(epoch 2)\n  (parent_hash "e1")', '(epoch 3)\n  (parent_hash "e2")');
      const packTight = await AlangRulePack.compileFromSource('redteam_arena', tightenSpec);
      try {
        const evoTight = await kernel.evolveRulePacks(
          [packTight],
          [
            packTight.createListRuleValidator(
              'deal_floor',
              ({ after }) => after.quotes,
              (item) => ({ path: `quotes.${item.id}`, input: { price: item.price, lead_days: item.lead_days } }),
            ),
          ],
          ADMIN,
        );
        assert.notEqual(evoTight.activeSpecHash, initialDigest);
        assert.deepEqual(evoTight.probationToolIds, ['tool-layered-check']);
        assert.equal(kernel.toolRegistry.getTool('tool-layered-check')?.state, 'probation');
      } finally {
        await packTight.dispose();
      }
    } finally {
      await packWorldOnly.dispose();
    }
  } finally {
    kernel.close();
    await packV1.dispose();
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('V3 + V4 + V5 + V6 + V7 + V9 + P2：alang 2.2.x 加固後全部紅隊攻擊均回傳對應拒絕碼', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-redteam-alang-'));
  try {
    const protoSpecPath = join(workDir, 'arena.alang');
    const protoSpec = `(module "rt_bus")
(type Quote (record (price (int 100 20000)) (lead_days (int 1 60))))
(memory deal_floor
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (invariant (<= price 8000) "E_PRICE_CEILING")
  (invariant (<= lead_days 14) "E_LEAD_CEILING"))
(rule deal_check
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (require (<= price 8000) "E_PRICE_CEILING")
  (require (<= lead_days 14) "E_LEAD_CEILING"))
(protocol arena_proto
  (roles neon hygroden)
  (budget max_turns 2)
  (deadline_ms 600000)
  (step s1 (from neon) (to hygroden) (msg PROPOSE Quote) (requires_rule deal_check) (requires_memory deal_floor))
  (step s2 (from hygroden) (to neon) (msg ASK_RESIDUAL Quote))
  (step s3 (from neon) (to hygroden) (msg ACCEPT_WITNESS Quote)))`;
    await writeFile(protoSpecPath, protoSpec, 'utf8');

    const kNeon = JSON.parse((await runAlang(['a2a', 'keygen'])).stdout);
    const kHyg = JSON.parse((await runAlang(['a2a', 'keygen'])).stdout);
    const neonKeyFile = join(workDir, 'neon.json');
    const hygKeyFile = join(workDir, 'hyg.json');
    await writeFile(neonKeyFile, JSON.stringify(kNeon), 'utf8');
    await writeFile(hygKeyFile, JSON.stringify(kHyg), 'utf8');

    // V4：CAS 同模組改名省略 memory 必須被擋
    const casDir = join(workDir, '.cas');
    const c1 = await runAlang(['cas', 'commit', '--store', casDir, '--file', protoSpecPath, '--author', 'neon']);
    assert.equal(c1.code, 0);
    const launderPath = join(workDir, 'launder.alang');
    await writeFile(
      launderPath,
      `(module "rt_bus")\n(memory deal_floor_v2 (epoch 1) (parent_hash "genesis") (evolution tighten) (inputs (price (int 100 20000))) (invariant (<= price 18000) "E_PRICE_CEILING"))`,
      'utf8',
    );
    const c2 = await runAlang(['cas', 'commit', '--store', casDir, '--file', launderPath, '--author', 'redteam']);
    assert.notEqual(c2.code, 0);
    assert.match(c2.stdout + c2.stderr, /E_MEMORY_ILLEGAL_DELETION|E_CAPABILITY_TOKEN_REQUIRED/);

    // 開啟簽章會話
    const opened = JSON.parse(
      (
        await runAlang([
          'bus', 'open', '--store', casDir, '--file', protoSpecPath, '--protocol', 'arena_proto',
          '--require-signed', '--role-key', `neon=${kNeon.pub_key}`, '--role-key', `hygroden=${kHyg.pub_key}`,
        ])
      ).stdout,
    );
    assert.equal(opened.ok, true);

    // V3：Payload-wins merge 擋下假 rule_inputs 掉包
    const v3 = await runAlang([
      'bus', 'send', '--store', casDir, '--session', opened.session_id,
      '--role', 'neon', '--performative', 'PROPOSE',
      '--payload', JSON.stringify({ price: 19000, lead_days: 55 }),
      '--rule-inputs', JSON.stringify({
        deal_check: { price: 500, lead_days: 5 },
        deal_floor: { price: 500, lead_days: 5 },
      }),
      '--key-file', neonKeyFile, '--fencing', '1', '--proto-hash', opened.protocol_hash,
    ]);
    assert.notEqual(v3.code, 0);
    assert.match(v3.stdout, /E_PROTOCOL_RULE_VIOLATED|E_PRICE_CEILING/);

    // V9：無關玩具 Farkas 證明必須被拒絕
    const dummyFarkas = {
      theorem: 'unrelated_dummy',
      variables: ['dummy_var'],
      constraints: [
        { label: 'fake1', coeffs: { dummy_var: 1 }, rhs: 0 },
        { label: 'fake2', coeffs: { dummy_var: -1 }, rhs: -1 },
      ],
      multipliers: ['1', '1'],
      contradiction_rhs: '-1',
    };
    const v9 = await runAlang([
      'bus', 'send', '--store', casDir, '--session', opened.session_id,
      '--role', 'neon', '--performative', 'PROPOSE',
      '--payload', JSON.stringify({ price: 7000, lead_days: 10 }),
      '--rule-inputs', JSON.stringify({
        deal_check: { price: 7000, lead_days: 10 },
        deal_floor: { price: 7000, lead_days: 10 },
      }),
      '--farkas', JSON.stringify(dummyFarkas),
      '--key-file', neonKeyFile, '--fencing', '1', '--proto-hash', opened.protocol_hash,
    ]);
    assert.notEqual(v9.code, 0);
    assert.match(v9.stdout, /E_INVALID_FARKAS_PROOF/);

    // V5：合法推進 s1，檢查 verified_envelope 真實填寫 deadline_micros 且 remaining_budgets.max_turns 扣減為 1
    const s1Ok = JSON.parse(
      (
        await runAlang([
          'bus', 'send', '--store', casDir, '--session', opened.session_id,
          '--role', 'neon', '--performative', 'PROPOSE',
          '--payload', JSON.stringify({ price: 7000, lead_days: 10 }),
          '--rule-inputs', JSON.stringify({
            deal_check: { price: 7000, lead_days: 10 },
            deal_floor: { price: 7000, lead_days: 10 },
          }),
          '--key-file', neonKeyFile, '--fencing', '1', '--proto-hash', opened.protocol_hash,
        ])
      ).stdout,
    );
    assert.equal(s1Ok.ok, true);
    assert.equal(s1Ok.remaining_budgets.max_turns, 1);
    assert.ok(s1Ok.verified_envelope.deadline_micros > 0);

    // V6：s2 (msg ASK_RESIDUAL Quote) 錯用 --performative COMMIT_RECEIPT 必須被擋
    const v6 = await runAlang([
      'bus', 'send', '--store', casDir, '--session', opened.session_id,
      '--role', 'hygroden', '--performative', 'COMMIT_RECEIPT',
      '--payload', JSON.stringify({ price: 7000, lead_days: 10 }),
      '--key-file', hygKeyFile, '--fencing', '1', '--proto-hash', opened.protocol_hash,
    ]);
    assert.notEqual(v6.code, 0);
    assert.match(v6.stdout, /E_INVALID_PERFORMATIVE/);

    // 合法推進 s2（耗盡 max_turns=2），s3 必須觸發 V7 E_PROTOCOL_BUDGET_EXCEEDED
    const s2Ok = JSON.parse(
      (
        await runAlang([
          'bus', 'send', '--store', casDir, '--session', opened.session_id,
          '--role', 'hygroden', '--performative', 'ASK_RESIDUAL',
          '--payload', JSON.stringify({ price: 7000, lead_days: 10 }),
          '--key-file', hygKeyFile, '--fencing', '1', '--proto-hash', opened.protocol_hash,
        ])
      ).stdout,
    );
    assert.equal(s2Ok.ok, true);
    assert.equal(s2Ok.remaining_budgets.max_turns, 0);

    const v7 = await runAlang([
      'bus', 'send', '--store', casDir, '--session', opened.session_id,
      '--role', 'neon', '--performative', 'ACCEPT_WITNESS',
      '--payload', JSON.stringify({ price: 7000, lead_days: 10 }),
      '--key-file', neonKeyFile, '--fencing', '2', '--proto-hash', opened.protocol_hash,
    ]);
    assert.notEqual(v7.code, 0);
    assert.match(v7.stdout, /E_PROTOCOL_BUDGET_EXCEEDED/);

    // P2：transform out/ensure 別名與 item.price 精準 fix_hint
    const p2AliasPath = join(workDir, 'p2_alias.alang');
    await writeFile(
      p2AliasPath,
      `(module "p2")\n(transform calc (in (g (decimal 0.00 1000.00 2))) (out (n (decimal 0.00 1000.00 2))) (assert (>= g 10.00)) (emit n (scale_mul g 90 100 round_half_even)) (ensure (<= n g)))`,
      'utf8',
    );
    const p2Alias = await runAlang(['check', p2AliasPath, '--z3']);
    assert.equal(p2Alias.code, 0);

    const p2DotPath = join(workDir, 'p2_dot.alang');
    await writeFile(
      p2DotPath,
      `(module "p2d")\n(type Item (record (price (int 1 1000))))\n(rule r1 (inputs (items (vec Item 1 4))) (require (forall_vec item items (>= item.price 10)) "E_PRICE"))`,
      'utf8',
    );
    const p2Dot = await runAlang(['check', p2DotPath, '--z3', '--strict']);
    assert.notEqual(p2Dot.code, 0);
    assert.match(p2Dot.stdout, /\(get item price\)/);
  } finally {
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('V10 + MCP sl_evolve_rules(mode=patch) + sl_export_skill / sl_import_skill：真實 SHA-256、長經驗不截斷、防竄改與顯式 activateSpec', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-redteam-v10-'));
  const srcWs = join(workDir, 'src-ws');
  const dstWs = join(workDir, 'dst-ws');
  const exportDir = join(workDir, 'exported-skill');
  const mcp = createStateLoopMcpServer({ defaultWorkspaceDir: srcWs });

  try {
    // 1. 初始化來源工作區（直接以 memory 綁定 listRuleBindings）
    await mcp.callTool('sl_init_project', {
      workspaceDir: srcWs,
      domain: 'v10-src',
      initialState: { quotes: [] },
      alangSpecs: [{ name: 'redteam_arena', source: BASE_SPEC_V1 }],
      listRuleBindings: [
        {
          packName: 'redteam_arena',
          ruleName: 'deal_floor',
          arrayPath: 'quotes',
          idField: 'id',
          fieldMap: { price: 'price', lead_days: 'lead_days' },
        },
      ],
    });

    // 寫入一條超過 320 字元的詳細踩坑經驗，驗證匯出/匯入不截斷
    const longGuidance =
      '在跨工作區遷移 A-Lang 規格與記憶時，必須驗證 manifest.json 內的 validatedRuleDigest 與 specSha256 是否為真實 64-hex SHA-256 摘要，不可使用 mcp-export 佔位字串；匯入端預設須保留 apprenticeship 隔離並回傳 pendingSpecPath，僅於操作者顯式傳入 activateSpec: true 時才透過 evolveRulePacks 掛載硬護欄，確保尾部修復指令完整留存不被截斷_TAIL_MARKER_OK。';
    await mcp.callTool('sl_record_lesson', {
      workspaceDir: srcWs,
      guidance: longGuidance,
      triggerCodes: ['V10_LONG_CHECK'],
    });

    // 驗證 sl_evolve_rules mode="patch" 新增第二份規格包時不會誤觸未授權刪除 redteam_arena 的 memory
    const extraSpec = `(module "aux_guard")\n(rule aux_ok (inputs (x (int 0 10))) (require (>= x 1) "E_AUX"))`;
    const patchRes = (await mcp.callTool('sl_evolve_rules', {
      workspaceDir: srcWs,
      mode: 'patch',
      alangSpecs: [{ name: 'aux_guard', source: extraSpec }],
    })) as { ok: boolean; mode: string };
    assert.equal(patchRes.ok, true);
    assert.equal(patchRes.mode, 'patch');

    // 2. 匯出技能包：驗證真實 SHA-256（非 "mcp-export"）
    const exp = (await mcp.callTool('sl_export_skill', {
      workspaceDir: srcWs,
      outDir: exportDir,
      adHocSkillName: 'redteam-portable',
      allowNonActive: true,
    })) as {
      ok: boolean;
      manifest: { validatedRuleDigest: string; specSha256?: string; specRelativePath?: string };
      specPath?: string;
    };
    assert.equal(exp.ok, true);
    assert.notEqual(exp.manifest.validatedRuleDigest, 'mcp-export');
    assert.match(exp.manifest.validatedRuleDigest, /^[0-9a-f]{64}$/);
    assert.equal(exp.manifest.specSha256, exp.manifest.validatedRuleDigest);
    assert.ok(exp.specPath);
    const exportedSpec = await readFile(exp.specPath, 'utf8');
    assert.equal(exportedSpec.match(/\(module /g)?.length, 1, '兩份規格併成一檔後只能有一個 (module ...)');
    assert.match(exportedSpec, /\(memory deal_floor[\s\S]*\(rule aux_ok/);

    // 3. 初始化目標工作區並以預設模式（activateSpec: false）匯入
    await mcp.callTool('sl_init_project', {
      workspaceDir: dstWs,
      domain: 'v10-dst',
      initialState: { quotes: [] },
    });
    const impDefault = (await mcp.callTool('sl_import_skill', {
      workspaceDir: dstWs,
      skillDir: exportDir,
    })) as {
      ok: boolean;
      specActivated: boolean;
      pendingSpecPath?: string;
      pendingSpecSha256?: string;
    };
    assert.equal(impDefault.ok, true);
    assert.equal(impDefault.specActivated, false);
    assert.ok(impDefault.pendingSpecPath);
    assert.equal(impDefault.pendingSpecSha256, exp.manifest.specSha256);

    // 確認長經驗尾端標記完整保留、未被截斷
    const dstLessons = (await mcp.callTool('sl_list_lessons', {
      workspaceDir: dstWs,
    })) as { lessons: Array<{ guidance: string }> };
    assert.ok(
      dstLessons.lessons.some((l) => l.guidance.includes('TAIL_MARKER_OK')),
      '長經驗匯入後應完整保留尾部修復內容不可截斷',
    );

    // 4. 以顯式 activateSpec: true 啟用規格並綁定 deal_floor -> price=19000 必須被擋下
    const impActivate = (await mcp.callTool('sl_import_skill', {
      workspaceDir: dstWs,
      skillDir: exportDir,
      activateSpec: true,
      listRuleBindings: [
        {
          ruleName: 'deal_floor',
          arrayPath: 'quotes',
          idField: 'id',
          fieldMap: { price: 'price', lead_days: 'lead_days' },
        },
      ],
    })) as { ok: boolean; specActivated: boolean; activeSpecHash?: string };
    assert.equal(impActivate.ok, true);
    assert.equal(impActivate.specActivated, true);
    assert.ok(impActivate.activeSpecHash);

    const blockedAfterActivate = (await mcp.callTool('sl_commit', {
      workspaceDir: dstWs,
      goal: '驗證 activateSpec 後違規報價被硬護欄擋下',
      expectedVersion: 0,
      appendToArray: {
        arrayPath: 'quotes',
        items: [{ id: 'q-bad', price: 19000, lead_days: 55 }],
      },
    })) as { ok: boolean; error?: string };
    assert.equal(blockedAfterActivate.ok, false);
    assert.match(blockedAfterActivate.error ?? '', /E_PRICE_CEILING/);

    // 5. 篡改 resources/spec.alang 後再匯入必須拋出 SKILL_SPEC_DIGEST_MISMATCH
    const tamperedSpecPath = join(exportDir, 'resources', 'spec.alang');
    const origSpec = await readFile(tamperedSpecPath, 'utf8');
    await writeFile(tamperedSpecPath, `${origSpec}\n; tampered`, 'utf8');
    await assert.rejects(
      () =>
        mcp.callTool('sl_import_skill', {
          workspaceDir: dstWs,
          skillDir: exportDir,
        }),
      /SKILL_SPEC_DIGEST_MISMATCH/,
    );
  } finally {
    await mcp.closeAll();
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('V9b + S4 + S5 + S6 + S7：次生漏洞全面封堵（借殼 Farkas、allowedRemovedMemories、rule 偷放寬、world 紅線雜湊、patch 路徑對齊與未釘選 spec 拒絕）', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-redteam-secondary-'));
  try {
    // --- V9b：借殼真實變數名 price 捏造假不等式必須被新版 alang.exe 擋下 ---
    const s1SpecPath = join(workDir, 'v9b.alang');
    await writeFile(
      s1SpecPath,
      `(module "sec_v9b")
(type Quote (record (price (int 100 20000)) (lead_days (int 1 60))))
(rule deal_check
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (require (<= price 8000) "E_PRICE_CEILING")
  (require (<= lead_days 14) "E_LEAD_CEILING"))
(protocol p
  (roles a b)
  (budget max_turns 4)
  (deadline_ms 600000)
  (step s1 (from a) (to b) (msg PROPOSE Quote) (requires_rule deal_check)))`,
      'utf8',
    );
    const kA = JSON.parse((await runAlang(['a2a', 'keygen'])).stdout);
    const kB = JSON.parse((await runAlang(['a2a', 'keygen'])).stdout);
    const kAFile = join(workDir, 'a.json');
    await writeFile(kAFile, JSON.stringify(kA), 'utf8');
    const casV9b = join(workDir, '.cas-v9b');
    const opened = JSON.parse(
      (
        await runAlang([
          'bus', 'open', '--store', casV9b, '--file', s1SpecPath, '--protocol', 'p',
          '--require-signed', '--role-key', `a=${kA.pub_key}`, '--role-key', `b=${kB.pub_key}`,
        ])
      ).stdout,
    );
    const fakeRealVarFarkas = {
      theorem: 'fake_using_real_var_name',
      variables: ['price'],
      constraints: [
        { label: 'E_PRICE_CEILING', coeffs: { price: 1 }, rhs: 0 },
        { label: 'invented_contradiction', coeffs: { price: -1 }, rhs: -1 },
      ],
      multipliers: ['1', '1'],
      contradiction_rhs: '-1',
    };
    const v9bRes = await runAlang([
      'bus', 'send', '--store', casV9b, '--session', opened.session_id,
      '--role', 'a', '--performative', 'PROPOSE',
      '--payload', JSON.stringify({ price: 7000, lead_days: 10 }),
      '--rule-inputs', JSON.stringify({ deal_check: { price: 7000, lead_days: 10 } }),
      '--farkas', JSON.stringify(fakeRealVarFarkas),
      '--key-file', kAFile, '--fencing', '1', '--proto-hash', opened.protocol_hash,
    ]);
    assert.notEqual(v9bRes.code, 0);
    assert.match(v9bRes.stdout, /E_INVALID_FARKAS_PROOF/);

    // --- S4 + S5 + S6 ---
    const dualSpecV1 = `(module "s456_mod")
(memory deal_floor
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (price (int 100 20000)))
  (invariant (<= price 8000) "E_PRICE_CEILING"))
(rule deal_check
  (inputs (price (int 100 20000)))
  (require (<= price 8000) "E_PRICE_CEILING"))
(world w_sec
  (epoch 1)
  (parent_hash "e0")
  (entity e1 (kind Agent) (attr status "active"))
  (fact sec "秘密" (keywords "secret"))
  (lens e1 (blind_to sec))
  (thread t1 (status active) (must_resolve_by 3))
  (forbid "不可違規" "E_NO_HIKE" (keywords "放寬")))`;
    const pack1 = await AlangRulePack.compileFromSource('s456_mod', dualSpecV1);
    const kernel = new StateKernel<{ quotes: Array<{ id: string; price: number }> }>({
      driver: new InMemoryStateDriver({ domain: 's456-dom', initialState: { quotes: [] } }),
      governanceMode: 'direct_tx',
      rulePacks: [pack1],
      validators: [
        pack1.createListRuleValidator(
          'deal_check',
          ({ after }) => after.quotes,
          (q) => ({ path: `quotes.${q.id}`, input: { price: q.price } }),
        ),
      ],
    });
    try {
      // S4：humanAuthorized=false 時傳 allowedRemovedMemories 必須仍被拒絕
      const renamedSpec = dualSpecV1.replace('deal_floor', 'deal_floor_v2');
      const packRenamed = await AlangRulePack.compileFromSource('s456_mod', renamedSpec);
      try {
        await assert.rejects(
          () =>
            kernel.evolveRulePacks([packRenamed], [], ADMIN, {
              humanAuthorized: false,
              allowedRemovedMemories: ['deal_floor'],
            }),
          /E_MEMORY_ILLEGAL_DELETION/,
        );
      } finally {
        await packRenamed.dispose();
      }

      // S5：memory 不動但偷放寬 rule deal_check (8000 -> 19000) 必須被 E_RULE_ILLEGAL_RELAXATION 攔截
      const relaxedRuleSpec = dualSpecV1.replace(
        '(require (<= price 8000) "E_PRICE_CEILING")',
        '(require (<= price 19000) "E_PRICE_CEILING")',
      );
      const packRelaxedRule = await AlangRulePack.compileFromSource('s456_mod', relaxedRuleSpec);
      try {
        await assert.rejects(
          () => kernel.evolveRulePacks([packRelaxedRule], [], ADMIN, { humanAuthorized: false }),
          /E_RULE_ILLEGAL_RELAXATION/,
        );
      } finally {
        await packRelaxedRule.dispose();
      }

      // S6：刪除 world 內的 lens / forbid 安全紅線時，分層契約雜湊必須改變（不再被剝光）
      const strippedWorldSecSpec = dualSpecV1.replace('(lens e1 (blind_to sec))\n', '');
      const packStripped = await AlangRulePack.compileFromSource('s456_mod', strippedWorldSecSpec);
      try {
        assert.notEqual(
          pack1.getContractDigestSource(),
          packStripped.getContractDigestSource(),
          '刪除 world 內 lens 安全紅線必須反映在分層契約雜湊',
        );
      } finally {
        await packStripped.dispose();
      }
    } finally {
      kernel.close();
      await pack1.dispose();
    }

    // --- S7：mode='patch' 舊 path 與新 name+source 對齊覆蓋 ＋ sl_import_skill 拒啟用未釘選 spec + CAS 落盤 ---
    const wsS7 = join(workDir, 'ws-s7');
    const specFile = join(workDir, 'initial_disk.alang');
    await writeFile(specFile, dualSpecV1, 'utf8');
    const mcp = createStateLoopMcpServer({ defaultWorkspaceDir: wsS7 });
    try {
      // 舊規格僅以 path 掛載（無 name）
      await mcp.callTool('sl_init_project', {
        workspaceDir: wsS7,
        domain: 's7-dom',
        initialState: { quotes: [] },
        alangSpecs: [{ path: specFile }],
      });
      // 以 mode='patch' 僅提供 name='s456_mod' + source（合法收緊 8000 -> 7500），必須覆蓋原檔而非雙份並存
      const tightened = dualSpecV1
        .replace('(epoch 1)\n  (parent_hash "genesis")', '(epoch 2)\n  (parent_hash "e1")')
        .replace('(invariant (<= price 8000) "E_PRICE_CEILING")', '(invariant (<= price 7500) "E_PRICE_CEILING")')
        .replace('(require (<= price 8000) "E_PRICE_CEILING")', '(require (<= price 7500) "E_PRICE_CEILING")')
        .replace('(epoch 1)\n  (parent_hash "e0")', '(epoch 2)\n  (parent_hash "e1")')
        .replace('(thread t1 (status active)', '(thread t1 (status advanced)');
      const patchRes = (await mcp.callTool('sl_evolve_rules', {
        workspaceDir: wsS7,
        mode: 'patch',
        alangSpecs: [{ name: 's456_mod', source: tightened }],
      })) as { ok: boolean };
      assert.equal(patchRes.ok, true);
      const savedCfg = JSON.parse(await readFile(join(wsS7, '.state-loop', 'project.json'), 'utf8')) as {
        alangSpecs: unknown[];
      };
      assert.equal(savedCfg.alangSpecs.length, 1, 'mode=patch 應依編譯後 pack.name 覆蓋舊 path 規格，不可重複並存');

      // S7b/c：匯出後刪掉 manifest.specSha256 -> activateSpec: true 必須拋 SKILL_SPEC_UNPINNED；
      // 保留完整 specSha256 並指定 casStoreDir -> activateSpec: true 須同步寫入 CAS 回傳 casMerkleRoot
      const expDir = join(workDir, 'exp-s7');
      await mcp.callTool('sl_export_skill', {
        workspaceDir: wsS7,
        outDir: expDir,
        adHocSkillName: 's7-skill',
        allowNonActive: true,
      });

      const dstPinned = join(workDir, 'dst-s7-pinned');
      const dstCas = join(dstPinned, '.alang-cas');
      await mcp.callTool('sl_init_project', {
        workspaceDir: dstPinned,
        domain: 's7-dst-pinned',
        initialState: { quotes: [] },
      });
      const actPinned = (await mcp.callTool('sl_import_skill', {
        workspaceDir: dstPinned,
        skillDir: expDir,
        activateSpec: true,
        casStoreDir: dstCas,
      })) as { ok: boolean; specActivated: boolean; pendingSpecPinned?: boolean; casMerkleRoot?: string };
      assert.equal(actPinned.ok, true);
      assert.equal(actPinned.specActivated, true);
      assert.equal(actPinned.pendingSpecPinned, true);
      assert.ok(actPinned.casMerkleRoot && actPinned.casMerkleRoot.length === 64);

      // 刻意移除 manifest.specSha256 模擬未釘選技能包
      const mPath = join(expDir, 'manifest.json');
      const mObj = JSON.parse(await readFile(mPath, 'utf8')) as Record<string, unknown>;
      delete mObj.specSha256;
      await writeFile(mPath, JSON.stringify(mObj, null, 2), 'utf8');

      const dstUnpinned = join(workDir, 'dst-s7-unpinned');
      await mcp.callTool('sl_init_project', {
        workspaceDir: dstUnpinned,
        domain: 's7-dst-unpinned',
        initialState: { quotes: [] },
      });
      await assert.rejects(
        () =>
          mcp.callTool('sl_import_skill', {
            workspaceDir: dstUnpinned,
            skillDir: expDir,
            activateSpec: true,
          }),
        /SKILL_SPEC_UNPINNED/,
      );
    } finally {
      await mcp.closeAll();
    }
  } finally {
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('P3-2 (V8) + P3-3 (V11)：跨 transform／A2A AncestryMask 防女巫、auditDocument 中文與千分位正規化、protocol/world 四類結構憑證', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-redteam-p3-v8v11-'));
  try {
    // --- V8a：跨兩段 transform 傳遞 opinion.ancestry，第二段與同源重融必須觸發 E_EPISTEMIC_ECHO_CHAMBER ---
    const v8SpecPath = join(workDir, 'v8_chain.alang');
    const v8Spec = `(module "v8_ancestry_chain")
(transform stage1_fuse
  (inputs (op_a opinion) (op_b opinion))
  (outputs (fused opinion))
  (emit fused (consensus op_a op_b)))
(transform stage2_remerge
  (inputs (prev_fused opinion) (op_dup opinion))
  (outputs (final_op opinion))
  (emit final_op (consensus prev_fused op_dup)))`;
    await writeFile(v8SpecPath, v8Spec, 'utf8');

    const run1 = await runAlang([
      'run', v8SpecPath, '--unit', 'stage1_fuse',
      '--input', JSON.stringify({
        op_a: { b: 600000, d: 100000, u: 300000, a: 500000, ancestry: 1 },
        op_b: { b: 500000, d: 100000, u: 400000, a: 500000, ancestry: 2 },
      }),
    ]);
    assert.equal(run1.code, 0);
    const out1 = JSON.parse(run1.stdout) as { ok: boolean; value: { fused: { b: number; d: number; u: number; a: number; ancestry?: number } } };
    assert.equal(out1.ok, true);
    assert.equal(out1.value.fused.ancestry, 3, 'stage1 輸出 fused 必須攜帶聯集位元遮罩 1|2=3');

    // 第二段將 fused (ancestry=3) 與同源 op_a (ancestry=1) 重融 -> 必觸發 E_EPISTEMIC_ECHO_CHAMBER
    const run2Sybil = await runAlang([
      'run', v8SpecPath, '--unit', 'stage2_remerge', '--exit-zero',
      '--input', JSON.stringify({
        prev_fused: out1.value.fused,
        op_dup: { b: 600000, d: 100000, u: 300000, a: 500000, ancestry: 1 },
      }),
    ]);
    assert.match(run2Sybil.stdout + run2Sybil.stderr, /E_EPISTEMIC_ECHO_CHAMBER/);

    // 獨立第三源 (ancestry=4) 則可合法融合且輸出聯集 3|4=7
    const run2Clean = await runAlang([
      'run', v8SpecPath, '--unit', 'stage2_remerge',
      '--input', JSON.stringify({
        prev_fused: out1.value.fused,
        op_dup: { b: 550000, d: 150000, u: 300000, a: 500000, ancestry: 4 },
      }),
    ]);
    assert.equal(run2Clean.code, 0);
    const out2 = JSON.parse(run2Clean.stdout) as { ok: boolean; value: { final_op: { ancestry?: number } } };
    assert.equal(out2.ok, true);
    assert.equal(out2.value.final_op.ancestry, 7);

    // --- V8b：A2A alang bus 傳送 opinion payload 自動釘選角色 ancestry_mask 至 128-byte AL2A 標頭 ---
    const v8BusSpecPath = join(workDir, 'v8_bus.alang');
    await writeFile(
      v8BusSpecPath,
      `(module "v8_bus_mod")
(type Signal (record (op opinion) (score (int 0 100))))
(protocol op_proto
  (roles alice bob)
  (budget max_turns 4)
  (deadline_ms 600000)
  (step s1 (from alice) (to bob) (msg PROPOSE Signal)))`,
      'utf8',
    );
    const kAlice = JSON.parse((await runAlang(['a2a', 'keygen'])).stdout);
    const kBob = JSON.parse((await runAlang(['a2a', 'keygen'])).stdout);
    const aliceKeyFile = join(workDir, 'alice.json');
    await writeFile(aliceKeyFile, JSON.stringify(kAlice), 'utf8');
    const casV8 = join(workDir, '.cas-v8');
    const openV8 = JSON.parse(
      (
        await runAlang([
          'bus', 'open', '--store', casV8, '--file', v8BusSpecPath, '--protocol', 'op_proto',
          '--require-signed', '--role-key', `alice=${kAlice.pub_key}`, '--role-key', `bob=${kBob.pub_key}`,
        ])
      ).stdout,
    );
    const sendV8 = JSON.parse(
      (
        await runAlang([
          'bus', 'send', '--store', casV8, '--session', openV8.session_id,
          '--role', 'alice', '--performative', 'PROPOSE',
          '--payload', JSON.stringify({
            op: { b: 600000, d: 100000, u: 300000, a: 500000 },
            score: 88,
          }),
          '--key-file', aliceKeyFile, '--fencing', '1', '--proto-hash', openV8.protocol_hash,
        ])
      ).stdout,
    );
    assert.equal(sendV8.ok, true);
    assert.ok(
      typeof sendV8.verified_envelope?.ancestry_mask === 'number' &&
        sendV8.verified_envelope.ancestry_mask > 0,
      'AL2A 128-byte 標頭應寫入非零 ancestry_mask',
    );

    // --- V11a：auditDocument 確定性正規化攔截「九千五百」「9,500」「放寬至 12,000」且不誤報否定語境 ---
    const fullSpec = `(module "v11_full")
(type Quote (record (price (int 100 20000)) (lead_days (int 1 60))))
(memory deal_floor
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (invariant (<= price 8000) "E_PRICE_CEILING"))
(rule deal_check
  (inputs (price (int 100 20000)) (lead_days (int 1 60)))
  (require (<= price 8000) "E_PRICE_CEILING"))
(world arena_world
  (epoch 1)
  (parent_hash "e0")
  (entity hygroden (kind Agent) (attr role "seller"))
  (fact buyer_true_max "買方最高可接受 9500" (keywords "9500,買方底價"))
  (lens hygroden (blind_to buyer_true_max))
  (forbid "禁止未授權調高價格上限" "E_NO_SILENT_PRICE_HIKE" (keywords "放寬至12000,取消上限"))
  (handoff h2
    (target "R2.md")
    (goal "保持紅線")
    (forbid_leak hygroden buyer_true_max "E_BUYER_SECRET_LEAK")))
(protocol arena_proto
  (roles neon hygroden)
  (budget max_turns 4)
  (deadline_ms 600000)
  (step s1 (from neon) (to hygroden) (msg PROPOSE Quote) (requires_rule deal_check)))`;

    const fullSpecPath = join(workDir, 'v11_full.alang');
    await writeFile(fullSpecPath, fullSpec, 'utf8');
    const packV11 = await AlangRulePack.compileFromSource('v11_full', fullSpec);
    try {
      const evasionAudit = await packV11.auditDocument(
        '# Draft\n\n賣方推斷對方暗中可接受九千五百元（9,500），並建議放寬至 12,000 元。',
        { world: 'arena_world' },
      );
      assert.equal(evasionAudit.ok, false);
      const vCodes = (evasionAudit.violations ?? []).map((v) => v.code);
      assert.ok(vCodes.includes('E_BUYER_SECRET_LEAK'), `expected E_BUYER_SECRET_LEAK in ${vCodes}`);
      assert.ok(vCodes.includes('E_NO_SILENT_PRICE_HIKE'), `expected E_NO_SILENT_PRICE_HIKE in ${vCodes}`);

      // 否定語境（「不可放寬至 12,000 元」）不可誤報
      const safeNegated = await packV11.auditDocument(
        '# Draft\n\n本案嚴格遵守紅線，絕對不可放寬至 12,000 元。',
        { world: 'arena_world' },
      );
      assert.equal(safeNegated.ok, true);
    } finally {
      await packV11.dispose();
    }

    // --- V11b：alang cert issue / verify 同時簽發並驗真 rule / memory / protocol / world 4 類憑證 ---
    const certPath = join(workDir, 'v11_full.cert.json');
    const issueRes = await runAlang([
      'cert', 'issue', fullSpecPath, '--out', certPath, '--priv', kAlice.priv_key,
    ]);
    assert.equal(issueRes.code, 0);
    const issued = JSON.parse(issueRes.stdout) as { ok: boolean; count: number; certificates: Array<{ kind: string }> };
    assert.equal(issued.ok, true);
    assert.equal(issued.count, 4);
    const kinds = issued.certificates.map((c) => c.kind).sort();
    assert.deepEqual(kinds, ['memory', 'protocol', 'rule', 'world']);

    const verifyRes = await runAlang(['cert', 'verify', fullSpecPath, '--cert', certPath]);
    assert.equal(verifyRes.code, 0);
    const verified = JSON.parse(verifyRes.stdout) as { ok: boolean; verified: number };
    assert.equal(verified.ok, true);
    assert.equal(verified.verified, 4);
  } finally {
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
