// 帳本裡核准過的那份才是規則：重啟、換出再載入、改 project.json 都不能讓沒核准的規則生效。
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { after, test } from 'node:test';
import { runRulesCommand } from '../src/cli/rules.ts';
import { shutdownSSIRuntimePool } from '../src/index.ts';
import { generateEd25519KeyPairHex, signCapabilityToken } from '../src/kernel/capability.ts';
import { SqliteKernelStore } from '../src/kernel/store.ts';
import { MCP_RULE_SCOPE } from '../src/mcp/approved-rules.ts';
import { createStateLoopMcpServer } from '../src/mcp/server.ts';
import type { StateLoopMcpServer, StateLoopMcpServerOptions } from '../src/mcp/server.ts';
import { removeTempDir } from './helpers/tmp.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

type Json = Record<string, any>;
const sha256Hex = (text: string): string => createHash('sha256').update(text).digest('hex');
const ruleSpec = (cap: number, module = 'm'): string =>
  `(module "${module}")\n(rule cap (inputs (q (int 0 1000))) (require (<= q ${cap}) "E_CAP"))\n`;
const bindCap = (over: Json = {}): Json => ({
  packName: 'm',
  ruleName: 'cap',
  arrayPath: 'items',
  idField: 'id',
  fieldMap: { q: 'q' },
  ...over,
});

class Workspace {
  readonly servers: StateLoopMcpServer[] = [];
  readonly root: string;
  mcp: StateLoopMcpServer;

  constructor(root: string) {
    this.root = root;
    this.mcp = this.open();
  }

  open(options: StateLoopMcpServerOptions = {}): StateLoopMcpServer {
    const mcp = createStateLoopMcpServer({ defaultWorkspaceDir: this.root, ...options });
    this.servers.push(mcp);
    return mcp;
  }

  async restart(): Promise<void> {
    await this.mcp.closeAll();
    this.mcp = this.open();
  }

  call(tool: string, args: Json = {}, mcp = this.mcp): Promise<Json> {
    return mcp.callTool(tool, { workspaceDir: this.root, ...args }) as Promise<Json>;
  }

  write(file: string, text: string): Promise<void> {
    return writeFile(join(this.root, file), text, 'utf8');
  }

  async editProject(change: (cfg: Json) => void): Promise<void> {
    const file = join(this.root, '.state-loop', 'project.json');
    const cfg = JSON.parse(await readFile(file, 'utf8')) as Json;
    change(cfg);
    await writeFile(file, JSON.stringify(cfg), 'utf8');
  }

  /** 加入一筆數量，回傳有沒有寫進去 */
  async add(q: number, mcp = this.mcp): Promise<boolean> {
    const { currentVersion } = await this.call('sl_get_context', { compact: true }, mcp);
    const res = await this.call(
      'sl_commit',
      {
        goal: `加入 ${q}`,
        expectedVersion: currentVersion,
        appendToArray: { arrayPath: 'items', items: [{ id: `q-${currentVersion}`, q, other: 1 }] },
      },
      mcp,
    );
    if (!res.ok) assert.match(String(res.error), /E_CAP/, '只能是被上限擋下，不能是別的原因');
    return res.ok as boolean;
  }

  approvals(): Json[] {
    const db = new DatabaseSync(join(this.root, '.state-loop', 'kernel.sqlite'));
    try {
      return db.prepare('SELECT * FROM kernel_rule_approvals ORDER BY seq').all() as Json[];
    } finally {
      db.close();
    }
  }
}

/** 上限 500 的工作區：cap.alang 綁在 items */
async function withWorkspace(fn: (ws: Workspace) => Promise<void>, init: Json = {}): Promise<void> {
  const ws = new Workspace(await mkdtemp(join(tmpdir(), 'sl-rule-approval-')));
  try {
    await ws.write('cap.alang', ruleSpec(500));
    await ws.call('sl_init_project', {
      domain: 'orders',
      initialState: { items: [] },
      alangSpecs: [{ name: 'm', path: 'cap.alang' }],
      listRuleBindings: [bindCap()],
      ...init,
    });
    await fn(ws);
  } finally {
    for (const mcp of ws.servers) await mcp.closeAll();
    await removeTempDir(ws.root);
  }
}

/** 假裝是終端機：看到確認碼就照 answer 回答 */
async function runApprove(root: string, answer: (code: string) => string): Promise<{ exit: number; text: string }> {
  const input = Object.assign(new PassThrough(), { isTTY: true });
  const output = Object.assign(new PassThrough(), { isTTY: true });
  output.on('data', (chunk: Buffer) => {
    const code = /輸入 (\d+) 核准/.exec(String(chunk))?.[1];
    if (code) setImmediate(() => input.write(`${answer(code)}\n`));
  });
  const lines: string[] = [];
  const log = console.log;
  console.log = (line: string) => void lines.push(line);
  try {
    const exit = await runRulesCommand({ approve: true, workspaceDir: root, approvedBy: 'alice', terminal: { input, output } });
    return { exit, text: lines.join('\n') };
  } finally {
    console.log = log;
  }
}

const BYPASSES: Array<{ name: string; run: (ws: Workspace) => Promise<void>; files: string[]; settings: string[] }> = [
  {
    name: '改規格檔後重啟',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      await ws.restart();
    },
    files: ['cap.alang'],
    settings: [],
  },
  {
    name: '改規格檔後重存 project.json',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      await ws.editProject((cfg) => (cfg.updatedAt = new Date().toISOString()));
    },
    files: ['cap.alang'],
    settings: [],
  },
  {
    name: '改規格檔後讓工作區被換出再載入',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      Object.assign(ws.mcp, { maxOpenWorkspaces: 1 });
      const other = await mkdtemp(join(tmpdir(), 'sl-rule-approval-other-'));
      try {
        await ws.mcp.callTool('sl_init_project', { workspaceDir: other });
      } finally {
        // 換回來時 other 會被換出並關閉帳本，之後才能刪除
        await ws.call('sl_get_context');
        await removeTempDir(other);
      }
    },
    files: ['cap.alang'],
    settings: [],
  },
  {
    name: '在 project.json 拿掉綁定後重啟',
    run: async (ws) => {
      await ws.editProject((cfg) => (cfg.listRuleBindings = []));
      await ws.restart();
    },
    files: [],
    settings: ['listRuleBindings'],
  },
  {
    name: '讓 project.json 指到另一份規格後重啟',
    run: async (ws) => {
      await ws.write('loose.alang', ruleSpec(900));
      await ws.editProject((cfg) => (cfg.alangSpecs[0].path = 'loose.alang'));
      await ws.restart();
    },
    files: [],
    settings: ['alangSpecs'],
  },
  {
    name: '改 dbPath 並拿掉記號，假裝是第一次啟動',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      await ws.editProject((cfg) => {
        cfg.dbPath = join(ws.root, '.state-loop', 'fresh.sqlite');
        delete cfg.ruleApproval;
      });
      await ws.restart();
    },
    files: ['cap.alang'],
    settings: ['dbPath'],
  },
  {
    name: '改 domain 並放寬保護設定後重啟',
    run: async (ws) => {
      await ws.editProject((cfg) => Object.assign(cfg, { domain: 'clean', autoDetectUntrusted: false, listRuleBindings: [] }));
      await ws.restart();
    },
    files: [],
    settings: ['autoDetectUntrusted', 'domain', 'listRuleBindings'],
  },
];

for (const bypass of BYPASSES) {
  test(`繞過：${bypass.name}，仍照核准過的規則執行，並回報差異`, async () => {
    await withWorkspace(async (ws) => {
      await bypass.run(ws);
      assert.equal(await ws.add(700), false);
      assert.equal(await ws.add(450), true);
      const ctx = await ws.call('sl_get_context', { compact: true });
      assert.equal(ctx.domain, 'orders');
      assert.equal(ctx.rulesApproval.seq, 1);
      assert.deepEqual(ctx.rulesDrift.changedFiles.map((f: Json) => f.path), bypass.files);
      assert.deepEqual(ctx.rulesDrift.changedSettings, bypass.settings);
    });
  });
}

test('檔案沒動、只差換行格式：不算有差異', async () => {
  await withWorkspace(async (ws) => {
    assert.equal((await ws.call('sl_get_context')).rulesDrift, undefined);
    await ws.write('cap.alang', ruleSpec(500).replaceAll('\n', '\r\n'));
    await ws.restart();
    assert.equal((await ws.call('sl_get_context')).rulesDrift, undefined);
  });
});

test('匯入檔也照核准過的內容載入；檔案整個不見了仍能啟動', async () => {
  const shared = `(module "shared")\n(rule cap (inputs (q (int 0 1000))) (require (<= q 500) "E_CAP"))\n`;
  const ws = new Workspace(await mkdtemp(join(tmpdir(), 'sl-rule-approval-')));
  try {
    await mkdir(join(ws.root, 'lib'));
    await ws.write('lib/shared.alang', shared);
    await ws.write(
      'main.alang',
      `(module "m")\n(import "lib/shared.alang" (sha256 "${sha256Hex(shared)}") (as shared))\n(rule floor (inputs (q (int 0 1000))) (require (>= q 1) "E_MIN"))\n`,
    );
    await ws.call('sl_init_project', {
      initialState: { items: [] },
      alangSpecs: [{ path: 'main.alang' }],
      listRuleBindings: [bindCap({ ruleName: 'shared.cap' })],
    });
    await rm(join(ws.root, 'lib'), { recursive: true });
    await ws.restart();
    assert.equal(await ws.add(700), false);
    assert.equal(await ws.add(400), true);
    assert.deepEqual((await ws.call('sl_get_context')).rulesDrift.changedFiles, [
      { path: 'lib/shared.alang', change: 'missing' },
    ]);
  } finally {
    for (const mcp of ws.servers) await mcp.closeAll();
    await removeTempDir(ws.root);
  }
});

test('直接寫在設定裡的規格（沒有檔案）重啟後照樣生效', async () => {
  await withWorkspace(
    async (ws) => {
      await ws.restart();
      assert.equal(await ws.add(700), false);
      assert.equal(await ws.add(450), true);
      assert.equal((await ws.call('sl_get_context')).rulesDrift, undefined);
    },
    { alangSpecs: [{ name: 'm', source: ruleSpec(500) }] },
  );
});

test('sl_evolve_rules 收緊：重啟後仍是新規則；patch 不會把別的檔案被改過的內容帶進來', async () => {
  const floor = (n: number): string => `(module "n")\n(rule floor (inputs (q (int 0 1000))) (require (>= q ${n}) "E_MIN"))\n`;
  await withWorkspace(
    async (ws) => {
      await ws.write('floor.alang', floor(1));
      await ws.write('cap.alang', ruleSpec(400));
      const res = await ws.call('sl_evolve_rules', {
        alangSpecs: [{ name: 'm', path: 'cap.alang' }, { name: 'n', path: 'floor.alang' }],
      });
      assert.deepEqual([res.rulesApproval.seq, res.rulesApproval.via, res.rulesDrift], [2, 'update', undefined]);
      await ws.restart();
      assert.equal(await ws.add(450), false);

      await ws.write('cap.alang', ruleSpec(900));
      await ws.write('floor.alang', floor(2));
      const patched = await ws.call('sl_evolve_rules', { mode: 'patch', alangSpecs: [{ name: 'n', path: 'floor.alang' }] });
      assert.deepEqual(patched.rulesDrift.changedFiles, [{ path: 'cap.alang', change: 'changed' }]);
      assert.equal(await ws.add(450), false);
      await ws.restart();
      assert.equal(await ws.add(450), false);
      assert.equal(await ws.add(399), true);
      assert.deepEqual(ws.approvals().map((a) => a.via), ['first_load', 'update', 'update']);
    },
    { alangSpecs: [{ name: 'm', path: 'cap.alang' }, { name: 'n', source: floor(1) }] },
  );
});

test('sl_evolve_rules 不能把綁定改成檢查別的欄位，或改接到另一個規格包的同名規則', async () => {
  const both = [{ name: 'm', path: 'cap.alang' }, { name: 'loose', source: ruleSpec(900, 'loose') }];
  await withWorkspace(
    async (ws) => {
      for (const binding of [
        bindCap({ fieldMap: { q: 'other' } }),
        bindCap({ fieldMap: undefined }),
        bindCap({ packName: 'loose' }),
        bindCap({ arrayPath: 'elsewhere' }),
      ]) {
        await assert.rejects(
          ws.call('sl_evolve_rules', { alangSpecs: both, listRuleBindings: [binding] }),
          /E_RULE_BINDING_ILLEGAL_REMOVAL/,
        );
      }
      assert.equal(await ws.add(700), false);
      assert.equal(ws.approvals().length, 1);
      const more = await ws.call('sl_evolve_rules', { alangSpecs: both, listRuleBindings: [bindCap(), bindCap({ arrayPath: 'more' })] });
      assert.equal(more.ok, true, '多加一個綁定不需要授權');
    },
    { alangSpecs: both },
  );
});

test('有簽章授權的放寬：記成人工核准，重啟後生效', async () => {
  await withWorkspace(async (ws) => {
    const { privKeyHex, pubKeyHex: pub } = generateEd25519KeyPairHex();
    const token = signCapabilityToken(
      { principal_kind: 'human', principal_id: 'cfo', allowed_gates: ['evolve_rules'], spec_hash: '', fencing_token: 1, ttlSeconds: 60 },
      privKeyHex,
    );
    ws.mcp = ws.open({ trustedHumanPublicKeys: [pub] });
    await ws.write('cap.alang', ruleSpec(900));
    const res = await ws.call('sl_evolve_rules', {
      alangSpecs: [{ name: 'm', path: 'cap.alang' }],
      humanAuthorized: true,
      capabilityToken: token,
    });
    assert.deepEqual([res.rulesApproval.via, res.rulesApproval.approvedBy], ['human', `ed25519:${pub}`]);
    await ws.restart();
    assert.equal(await ws.add(700), true);
  });
});

test('帳本被動過就拒絕載入：刪除、換成舊備份、改內容、換成別人的', async () => {
  await withWorkspace(async (ws) => {
    const ledger = join(ws.root, '.state-loop', 'kernel.sqlite');
    const reopen = async (change: () => Promise<void>, expected: RegExp): Promise<void> => {
      await ws.mcp.closeAll();
      await copyFile(ledger, `${ledger}.keep`);
      await change();
      ws.mcp = ws.open();
      await assert.rejects(ws.call('sl_get_context'), expected);
      await assert.rejects(ws.call('sl_init_project'), expected);
      await assert.rejects(ws.call('sl_evolve_rules', { alangSpecs: [{ name: 'm', path: 'cap.alang' }] }), expected);
      await ws.mcp.closeAll();
      for (const end of ['', '-wal', '-shm']) await rm(ledger + end, { force: true });
      await copyFile(`${ledger}.keep`, ledger);
      ws.mcp = ws.open();
    };
    await ws.mcp.closeAll();
    await copyFile(ledger, `${ledger}.old`);
    ws.mcp = ws.open();
    await ws.write('cap.alang', ruleSpec(400));
    await ws.call('sl_evolve_rules', { alangSpecs: [{ name: 'm', path: 'cap.alang' }] });

    await reopen(() => rm(ledger), /E_RULE_APPROVAL_MISSING/);
    await reopen(() => copyFile(`${ledger}.old`, ledger), /E_RULE_APPROVAL_OUTDATED/);
    const sql = (text: string) => async (): Promise<void> => {
      const db = new DatabaseSync(ledger);
      db.exec(`DROP TRIGGER kernel_rule_approvals_no_update; DROP TRIGGER kernel_rule_approvals_no_delete; ${text}`);
      db.close();
    };
    await reopen(sql(`UPDATE kernel_rule_approvals SET payload_json = replace(payload_json, '400', '900')`), /E_RULE_APPROVAL_CORRUPT/);
    await reopen(sql(`UPDATE kernel_rule_approvals SET payload_json = '{}', digest = '${sha256Hex('{}')}'`), /E_RULE_APPROVAL_MISMATCH/);
    assert.equal(await ws.add(450), false, '放回原本的帳本就恢復正常');
  });
});

test('核准紀錄只能新增：資料庫本身擋下修改和刪除，序號對不上也不寫入', async () => {
  await withWorkspace(async (ws) => {
    const file = join(ws.root, '.state-loop', 'kernel.sqlite');
    const db = new DatabaseSync(file);
    assert.throws(() => db.exec(`UPDATE kernel_rule_approvals SET payload_json = '{}'`), /append-only/);
    assert.throws(() => db.exec('DELETE FROM kernel_rule_approvals'), /append-only/);
    db.close();
    const store = new SqliteKernelStore(file);
    try {
      const record = store.loadLatestRuleApproval(MCP_RULE_SCOPE)!;
      assert.equal(store.appendRuleApproval({ ...record, seq: 2 }, 0), false);
      assert.equal(store.latestRuleApprovalSeq(MCP_RULE_SCOPE), 1);
      assert.equal(store.latestRuleApprovalSeq('another'), 0);
    } finally {
      store.close();
    }
  });
});

test('project.json 被刪掉：不能用重新初始化換掉規則，會照核准過的內容寫回去', async () => {
  await withWorkspace(async (ws) => {
    const file = join(ws.root, '.state-loop', 'project.json');
    await rm(file);
    await ws.restart();
    await assert.rejects(
      ws.call('sl_init_project', { alangSpecs: [], listRuleBindings: [] }),
      /WORKSPACE_ALREADY_INITIALIZED/,
    );
    const res = await ws.call('sl_init_project');
    assert.deepEqual([res.domain, res.loadedRulePacks, res.rulesDrift], ['orders', ['m'], undefined]);
    assert.equal(JSON.parse(await readFile(file, 'utf8')).ruleApproval.seq, 1);
    assert.equal(await ws.add(700), false);
  });
});

test('舊版留下的工作區（沒有核准紀錄和記號）：第一次載入收下目前的檔案', async () => {
  await withWorkspace(async (ws) => {
    await ws.mcp.closeAll();
    const db = new DatabaseSync(join(ws.root, '.state-loop', 'kernel.sqlite'));
    db.exec('DROP TABLE kernel_rule_approvals');
    db.close();
    await ws.editProject((cfg) => delete cfg.ruleApproval);
    ws.mcp = ws.open();
    // 兩個行程同時第一次載入，只會留下一筆
    const sibling = ws.open();
    await Promise.all([ws.call('sl_get_context'), ws.call('sl_get_context', {}, sibling)]);
    assert.deepEqual(ws.approvals().map((a) => [a.seq, a.via]), [[1, 'first_load']]);
    assert.equal(JSON.parse(await readFile(join(ws.root, '.state-loop', 'project.json'), 'utf8')).ruleApproval.seq, 1);
    assert.equal(await ws.add(700), false);
  });
});

test('兩個行程同時更新規則：核准紀錄不跳號、不重複，兩邊最後用同一份規則', async () => {
  await withWorkspace(async (ws) => {
    const sibling = ws.open();
    await ws.call('sl_get_context', {}, sibling);
    const evolve = (cap: number, mcp: StateLoopMcpServer): Promise<Json> =>
      ws.call('sl_evolve_rules', { alangSpecs: [{ name: 'm', source: ruleSpec(cap) }] }, mcp);
    const results = await Promise.allSettled([evolve(400, ws.mcp), evolve(300, sibling)]);
    for (const r of results) if (r.status === 'rejected') assert.match(String(r.reason), /E_RULE_APPROVAL_CONFLICT|RELAXATION/);
    const done = results.filter((r) => r.status === 'fulfilled').length;
    assert.ok(done >= 1);
    assert.deepEqual(ws.approvals().map((a) => a.seq), [1, 2, 3].slice(0, done + 1));
    const seen = async (mcp: StateLoopMcpServer): Promise<Json> => (await ws.call('sl_get_context', {}, mcp)).rulesApproval;
    assert.deepEqual(await seen(ws.mcp), await seen(sibling));
    assert.equal(await ws.add(450), false);
    assert.equal(await ws.add(450, sibling), false);
  });
});

test('rules approve：答錯不生效；人核准後執行中的伺服器直接改用新規則', async () => {
  await withWorkspace(async (ws) => {
    await ws.write('cap.alang', `${ruleSpec(900)}; \u001b[2J\u202e\n`);
    const cancelled = await runApprove(ws.root, () => 'yes');
    assert.equal(cancelled.exit, 1);
    assert.match(cancelled.text, /-.*<= q 500[\s\S]*\+.*<= q 900/);
    assert.ok(!/[\u001b\u202e]/.test(cancelled.text), '檔案裡的控制字元不可以原樣印出');
    assert.equal(await ws.add(700), false);

    const approved = await runApprove(ws.root, (code) => code);
    assert.equal(approved.exit, 0, approved.text);
    assert.equal(await ws.add(700), true);
    const ctx = await ws.call('sl_get_context');
    assert.deepEqual([ctx.rulesApproval.seq, ctx.rulesApproval.via, ctx.rulesApproval.approvedBy], [2, 'human', 'alice']);
    assert.equal(ctx.rulesDrift, undefined);
    assert.equal((await runApprove(ws.root, (code) => code)).exit, 0, '沒有差異就不用再核准');
    assert.equal(ws.approvals().length, 2);
  });
});

test('rules approve：核准的是看過的那一份；期間規則又更新過就要重看', async () => {
  await withWorkspace(async (ws) => {
    await ws.write('cap.alang', ruleSpec(900));
    const review = await ws.mcp.reviewRules(ws.root);
    await ws.write('cap.alang', ruleSpec(1000));
    await ws.mcp.approveRules(review, 'alice');
    assert.equal(await ws.add(900), true);
    assert.equal(await ws.add(950), false);
    await assert.rejects(ws.mcp.approveRules(review, 'alice'), /E_RULE_APPROVAL_CONFLICT/);

    await ws.write('cap.alang', '(module "m")\n(rule cap');
    const broken = await runApprove(ws.root, (code) => code);
    assert.equal(broken.exit, 1);
    assert.match(broken.text, /沒有通過檢查/);
  });
});

test('rules approve：帳本遺失後由人重新核准，序號接著往上', async () => {
  await withWorkspace(async (ws) => {
    await ws.mcp.closeAll();
    for (const end of ['', '-wal', '-shm']) await rm(join(ws.root, '.state-loop', `kernel.sqlite${end}`), { force: true });
    ws.mcp = ws.open();
    await assert.rejects(ws.call('sl_get_context'), /E_RULE_APPROVAL_MISSING/);
    const res = await runApprove(ws.root, (code) => code);
    assert.equal(res.exit, 0, res.text);
    assert.deepEqual(ws.approvals().map((a) => [a.seq, a.via]), [[2, 'human']]);
    assert.equal(await ws.add(700), false);
    assert.equal(await ws.add(450), true);
  });
});

test('核准不是 MCP 工具：代理用工具名稱呼叫不到', async () => {
  await withWorkspace(async (ws) => {
    const res = (await ws.mcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' })) as Json;
    assert.ok(!res.result.tools.some((t: Json) => /approve|review/i.test(t.name)));
    await assert.rejects(ws.call('approveRules'), /未知的 State-Loop MCP 工具/);
  });
});
