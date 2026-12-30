// Only the approved rules in the ledger take effect: restarting, evicting and reloading, or editing project.json cannot activate unapproved rules.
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

  /** Add a quantity item and return whether it was committed */
  async add(q: number, mcp = this.mcp): Promise<boolean> {
    const { currentVersion } = await this.call('sl_get_context', { compact: true }, mcp);
    const res = await this.call(
      'sl_commit',
      {
        goal: `Add ${q}`,
        expectedVersion: currentVersion,
        appendToArray: { arrayPath: 'items', items: [{ id: `q-${currentVersion}`, q, other: 1 }] },
      },
      mcp,
    );
    if (!res.ok) assert.match(String(res.error), /E_CAP/, 'must only be blocked by cap, not another reason');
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

/** Workspace with cap 500: cap.alang bound to items */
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

/** Mock terminal: replies with answer(code) upon seeing the confirmation prompt */
async function runApprove(root: string, answer: (code: string) => string): Promise<{ exit: number; text: string }> {
  const input = Object.assign(new PassThrough(), { isTTY: true });
  const output = Object.assign(new PassThrough(), { isTTY: true });
  output.on('data', (chunk: Buffer) => {
    const code = /Enter (\d+) to approve/.exec(String(chunk))?.[1];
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
    name: 'edit spec file then restart',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      await ws.restart();
    },
    files: ['cap.alang'],
    settings: [],
  },
  {
    name: 'edit spec file then re-save project.json',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      await ws.editProject((cfg) => (cfg.updatedAt = new Date().toISOString()));
    },
    files: ['cap.alang'],
    settings: [],
  },
  {
    name: 'edit spec file then evict and reload workspace',
    run: async (ws) => {
      await ws.write('cap.alang', ruleSpec(900));
      Object.assign(ws.mcp, { maxOpenWorkspaces: 1 });
      const other = await mkdtemp(join(tmpdir(), 'sl-rule-approval-other-'));
      try {
        await ws.mcp.callTool('sl_init_project', { workspaceDir: other });
      } finally {
        // Switching back evicts other and closes its ledger so it can be deleted afterwards
        await ws.call('sl_get_context');
        await removeTempDir(other);
      }
    },
    files: ['cap.alang'],
    settings: [],
  },
  {
    name: 'remove binding in project.json then restart',
    run: async (ws) => {
      await ws.editProject((cfg) => (cfg.listRuleBindings = []));
      await ws.restart();
    },
    files: [],
    settings: ['listRuleBindings'],
  },
  {
    name: 'point project.json to another spec then restart',
    run: async (ws) => {
      await ws.write('loose.alang', ruleSpec(900));
      await ws.editProject((cfg) => (cfg.alangSpecs[0].path = 'loose.alang'));
      await ws.restart();
    },
    files: [],
    settings: ['alangSpecs'],
  },
  {
    name: 'change dbPath and remove marker to mimic first boot',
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
    name: 'change domain and relax protection settings then restart',
    run: async (ws) => {
      await ws.editProject((cfg) => Object.assign(cfg, { domain: 'clean', autoDetectUntrusted: false, listRuleBindings: [] }));
      await ws.restart();
    },
    files: [],
    settings: ['autoDetectUntrusted', 'domain', 'listRuleBindings'],
  },
];

for (const bypass of BYPASSES) {
  test(`bypass: ${bypass.name} still enforces approved rules and reports drift`, async () => {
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

test('unchanged file differing only in line endings does not count as drift', async () => {
  await withWorkspace(async (ws) => {
    assert.equal((await ws.call('sl_get_context')).rulesDrift, undefined);
    await ws.write('cap.alang', ruleSpec(500).replaceAll('\n', '\r\n'));
    await ws.restart();
    assert.equal((await ws.call('sl_get_context')).rulesDrift, undefined);
  });
});

test('imported files also load from approved snapshot; startup still works if disk files are missing', async () => {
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

test('inline spec in config (no file) remains enforced after restart', async () => {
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

test('sl_evolve_rules tightening: persists after restart; patch does not pull in edits from other files', async () => {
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

test('sl_evolve_rules cannot retarget binding to another field or rebind to same-name rule in another pack', async () => {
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
      assert.equal(more.ok, true, 'adding an extra binding does not require authorization');
    },
    { alangSpecs: both },
  );
});

test('signed relaxation authorization is recorded as human approval and persists after restart', async () => {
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

test('refuses to load if ledger is tampered: deleted, replaced with old backup, modified, or swapped', async () => {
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
    assert.equal(await ws.add(450), false, 'restoring original ledger resumes normal enforcement');
  });
});

test('approval records are append-only: SQLite blocks update/delete and rejects mismatched sequence numbers', async () => {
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

test('deleted project.json: re-init cannot replace rules and restores approved config', async () => {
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

test('legacy workspace without approval records or marker adopts current files on first load', async () => {
  await withWorkspace(async (ws) => {
    await ws.mcp.closeAll();
    const db = new DatabaseSync(join(ws.root, '.state-loop', 'kernel.sqlite'));
    db.exec('DROP TABLE kernel_rule_approvals');
    db.close();
    await ws.editProject((cfg) => delete cfg.ruleApproval);
    ws.mcp = ws.open();
    // Two processes loading simultaneously for the first time record only one approval
    const sibling = ws.open();
    await Promise.all([ws.call('sl_get_context'), ws.call('sl_get_context', {}, sibling)]);
    assert.deepEqual(ws.approvals().map((a) => [a.seq, a.via]), [[1, 'first_load']]);
    assert.equal(JSON.parse(await readFile(join(ws.root, '.state-loop', 'project.json'), 'utf8')).ruleApproval.seq, 1);
    assert.equal(await ws.add(700), false);
  });
});

test('two processes updating rules concurrently keep contiguous non-duplicate approval seq and converge on same rules', async () => {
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

test('rules approve: wrong code makes no change; human approval immediately updates running server', async () => {
  await withWorkspace(async (ws) => {
    await ws.write('cap.alang', `${ruleSpec(900)}; \u001b[2J\u202e\n`);
    const cancelled = await runApprove(ws.root, () => 'yes');
    assert.equal(cancelled.exit, 1);
    assert.match(cancelled.text, /-.*<= q 500[\s\S]*\+.*<= q 900/);
    assert.ok(!/[\u001b\u202e]/.test(cancelled.text), 'control characters in files must not be printed raw');
    assert.equal(await ws.add(700), false);

    const approved = await runApprove(ws.root, (code) => code);
    assert.equal(approved.exit, 0, approved.text);
    assert.equal(await ws.add(700), true);
    const ctx = await ws.call('sl_get_context');
    assert.deepEqual([ctx.rulesApproval.seq, ctx.rulesApproval.via, ctx.rulesApproval.approvedBy], [2, 'human', 'alice']);
    assert.equal(ctx.rulesDrift, undefined);
    assert.equal((await runApprove(ws.root, (code) => code)).exit, 0, 'no approval needed when there is no drift');
    assert.equal(ws.approvals().length, 2);
  });
});

test('rules approve: approves only the reviewed snapshot; concurrent rule updates require re-review', async () => {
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
    assert.match(broken.text, /failed validation/i);
  });
});

test('rules approve: human re-approves after ledger loss and sequence continues upward', async () => {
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

test('approval is not an MCP tool: agent cannot invoke it by tool name', async () => {
  await withWorkspace(async (ws) => {
    const res = (await ws.mcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' })) as Json;
    assert.ok(!res.result.tools.some((t: Json) => /approve|review/i.test(t.name)));
    await assert.rejects(ws.call('approveRules'), /approveRules/);
  });
});
