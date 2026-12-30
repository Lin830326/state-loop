// Once a spec file is loaded, subsequent edits on disk must not alter comparison or commit; everything uses the loaded snapshot.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { AlangCASClient, AlangRulePack, AlangVerificationError } from '../src/kernel/alang-pack.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { shutdownSSIRuntimePool } from '../src/index.ts';
import { InMemoryStateDriver } from '../src/kernel/types.ts';
import { createStateLoopMcpServer } from '../src/mcp/server.ts';
import { removeTempDir } from './helpers/tmp.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

const ACTOR: ActorContext = {
  userId: 'spec-admin',
  tenantId: 'tenant-spec',
  roles: ['admin'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve'],
  rlsScope: {},
};

const sha256Hex = (text: string): string => createHash('sha256').update(text).digest('hex');

const memorySpec = (cap: number, epoch = 1): string =>
  `(module "m")\n(memory cap (epoch ${epoch}) (parent_hash "genesis") (evolution tighten) (inputs (q (int 0 1000))) (invariant (<= q ${cap}) "E_CAP"))\n`;
const ruleSpec = (cap: number): string =>
  `(module "m")\n(rule cap (inputs (q (int 0 1000))) (require (<= q ${cap}) "E_CAP"))\n`;
const worldSpec = (epoch: number, thread: string): string =>
  `(module "m")\n(world w (epoch ${epoch}) (parent_hash "e${epoch - 1}") (entity a (kind Policy) (attr s "x"))${thread})\n`;
const OPEN_THREAD = ' (thread t (status active) (must_resolve_by 9) (note "unresolved"))';

/** Entry file plus imported file; `lib` is the imported file path relative to entry */
const withImport = (lib: string, cap: number): Record<string, string> => {
  const shared = `(module "shared")\n(rule cap_guard (inputs (q (int 0 1000))) (require (<= q ${cap}) "E_CAP"))\n`;
  return {
    'app/main.alang': `(module "m")\n(import "${lib}" (sha256 "${sha256Hex(shared)}") (as shared))\n(rule main_guard (inputs (q (int 0 1000))) (require (>= q 1) "E_MIN"))\n`,
    [join('app', lib)]: shared,
  };
};
const single = (source: string): Record<string, string> => ({ 'app/main.alang': source });

async function withProject(fn: (root: string) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), 'sl-spec-snapshot-'));
  try {
    await fn(root);
  } finally {
    await removeTempDir(root);
  }
}

async function load(root: string, files: Record<string, string>): Promise<AlangRulePack> {
  await mkdir(root, { recursive: true });
  await writeFile(join(root, 'alang.root'), '');
  for (const [name, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, name)), { recursive: true });
    await writeFile(join(root, name), content, 'utf8');
  }
  return AlangRulePack.compileFromFile(join(root, 'app/main.alang'));
}

async function evolve(before: AlangRulePack, next: AlangRulePack): Promise<void> {
  const kernel = new StateKernel({
    driver: new InMemoryStateDriver({ domain: 'spec-snapshot', initialState: { q: 1 } }),
    governanceMode: 'direct_tx',
    rulePacks: [before],
  });
  try {
    await kernel.evolveRulePacks([next], [], ACTOR);
  } finally {
    kernel.close();
  }
}

const CASES: Array<{
  name: string;
  before: Record<string, string>;
  tighter: Record<string, string>;
  looser: Record<string, string>;
  rejected: RegExp;
}> = [
  {
    name: 'memory',
    before: single(memorySpec(500)),
    tighter: single(memorySpec(400, 2)),
    looser: single(memorySpec(900, 2)),
    rejected: /E_MEMORY_ILLEGAL_RELAXATION/,
  },
  {
    name: 'rule',
    before: single(ruleSpec(500)),
    tighter: single(ruleSpec(400)),
    looser: single(ruleSpec(900)),
    rejected: /E_RULE_ILLEGAL_RELAXATION/,
  },
  {
    name: 'world',
    before: single(worldSpec(1, OPEN_THREAD)),
    tighter: single(worldSpec(2, OPEN_THREAD.replace('active', 'resolved'))),
    looser: single(worldSpec(2, '')),
    rejected: /E_WORLD_THREAD_DROPPED/,
  },
  ...['./shared.alang', '../lib/shared.alang'].map((lib) => ({
    name: `imported file ${lib}`,
    before: withImport(lib, 500),
    tighter: withImport(lib, 400),
    looser: withImport(lib, 900),
    rejected: /E_RULE_ILLEGAL_RELAXATION.*shared\.cap_guard/,
  })),
];

for (const c of CASES) {
  test(`in-place edit: relaxing ${c.name} is blocked, tightening is allowed`, async () => {
    await withProject(async (root) => {
      const before = await load(root, c.before);
      try {
        const looser = await load(root, c.looser);
        try {
          await assert.rejects(evolve(before, looser), c.rejected);
        } finally {
          await looser.dispose();
        }
        const tighter = await load(root, c.tighter);
        try {
          await evolve(before, tighter);
        } finally {
          await tighter.dispose();
        }
      } finally {
        await before.dispose();
      }
    });
  });
}

test('when saved to another directory, parent-directory imported rules are still compared', async () => {
  await withProject(async (root) => {
    const before = await load(join(root, 'v1'), withImport('../lib/shared.alang', 500));
    const looser = await load(join(root, 'v2'), withImport('../lib/shared.alang', 900));
    try {
      await assert.rejects(evolve(before, looser), /E_RULE_ILLEGAL_RELAXATION.*shared\.cap_guard/);
    } finally {
      await before.dispose();
      await looser.dispose();
    }
  });
});

test('.alir rules cannot be expanded for diffing: identical content passes, modified content is blocked', async () => {
  await withProject(async (root) => {
    const loadAlir = async (dir: string, cap: number): Promise<AlangRulePack> => {
      await mkdir(join(root, dir), { recursive: true });
      const source = join(root, dir, 'src.alang');
      const target = join(root, dir, 'm.alir');
      await writeFile(source, ruleSpec(cap), 'utf8');
      const printed = execFileSync('alang', ['ir', source, '--to', 'alir'], { encoding: 'utf8', timeout: 20_000 });
      await writeFile(target, printed, 'utf8');
      return AlangRulePack.compileFromFile(target, { name: 'm' });
    };
    const before = await loadAlir('v1', 500);
    const same = await loadAlir('v2', 500);
    const looser = await loadAlir('v3', 900);
    try {
      assert.deepEqual(before.checkRule('cap', { q: 700 }).errors, ['E_CAP']);
      await evolve(before, same);
      await assert.rejects(evolve(before, looser), /E_RULE_EVOLUTION_DENIED/);
    } finally {
      for (const pack of [before, same, looser]) await pack.dispose();
    }
  });
});

test('.alir IMPORT syntax is preserved in snapshot so post-load subcommands can read it', async (t) => {
  await withProject(async (root) => {
    const mid = `ALIR 1.0\nMODULE "mid"\nIMPORT "./base.alang" SHA256 "${sha256Hex(ruleSpec(500))}"\n`;
    const pack = await load(root, {
      'app/base.alang': ruleSpec(500),
      'app/mid.alir': mid,
      'app/main.alang': `(module "n")\n(import "./mid.alir" (sha256 "${sha256Hex(mid)}") (as mid))\n(rule main_guard (inputs (q (int 0 9))) (require (>= q 1) "E_MIN"))\n`,
    }).catch((err: AlangVerificationError) => {
      if (err.diagnostics?.[0]?.code !== 'W_IMPORT_NO_NAMESPACE') throw err;
      return undefined;
    });
    // IMPORT cannot carry a namespace; A-Lang versions requiring namespaces reject it under --strict
    if (!pack) return t.skip('this A-Lang version rejects IMPORT without namespace');
    try {
      assert.match(await pack.getModuleHash(), /^[0-9a-f]{64}$/);
    } finally {
      await pack.dispose();
    }
  });
});

test('file edited after load: module hash and CAS commit still reflect loaded content', async () => {
  await withProject(async (root) => {
    const loaded = await load(join(root, 'edited'), withImport('../lib/shared.alang', 500));
    const untouched = await load(join(root, 'kept'), withImport('../lib/shared.alang', 500));
    for (const [name, content] of Object.entries(withImport('../lib/shared.alang', 900))) {
      await writeFile(join(root, 'edited', name), content, 'utf8');
    }
    try {
      assert.equal(await loaded.getModuleHash(), await untouched.getModuleHash());

      const fromEdited = await new AlangCASClient(join(root, 'cas-edited')).commit(loaded);
      const fromKept = await new AlangCASClient(join(root, 'cas-kept')).commit(untouched);
      assert.equal(fromEdited.ok, true);
      assert.equal(fromEdited.object_hash, fromKept.object_hash);
    } finally {
      await loaded.dispose();
      await untouched.dispose();
    }
  });
});

test('with fixed output dir, editing in place and reloading executes the new rules', async () => {
  await withProject(async (root) => {
    const file = join(root, 'main.alang');
    const outDir = join(root, 'out');
    await mkdir(outDir);
    for (const cap of [900, 500]) {
      await writeFile(file, ruleSpec(cap), 'utf8');
      const pack = await AlangRulePack.compileFromFile(file, { outDir });
      assert.equal(pack.checkRule('cap', { q: 700 }).ok, cap === 900);
      await pack.dispose();
    }
  });
});

test('file edited during load: either load is rejected or artifact matches retained snapshot', async () => {
  await withProject(async (root) => {
    await Promise.all(
      [0, 10, 25, 50, 80, 120].map(async (delayMs) => {
        const dir = join(root, `d${delayMs}`);
        await mkdir(dir, { recursive: true });
        const file = join(dir, 'main.alang');
        await writeFile(file, ruleSpec(500), 'utf8');
        const loading = AlangRulePack.compileFromFile(file);
        const writing = new Promise((done) => setTimeout(done, delayMs)).then(() => writeFile(file, ruleSpec(900), 'utf8'));
        const [result] = await Promise.allSettled([loading, writing]);
        if (result.status === 'rejected') {
          // A-Lang may also reject half-written files as syntax errors; as long as it does not load, that is fine
          assert.ok(result.reason instanceof AlangVerificationError, String(result.reason));
          return;
        }
        const pack = result.value;
        try {
          assert.equal(pack.checkRule('cap', { q: 700 }).ok, pack.source.includes('900'));
        } finally {
          await pack.dispose();
        }
      }),
    );
  });
});

test('MCP: agent relaxing spec file in place and calling sl_evolve_rules is blocked while old cap stays active', async () => {
  await withProject(async (root) => {
    const mcp = createStateLoopMcpServer({ defaultWorkspaceDir: root });
    const listRuleBindings = [
      { packName: 'm', ruleName: 'cap', arrayPath: 'items', idField: 'id', fieldMap: { q: 'q' } },
    ];
    const add = async (q: number) =>
      (await mcp.callTool('sl_commit', {
        workspaceDir: root,
        goal: `Add ${q}`,
        expectedVersion: 0,
        appendToArray: { arrayPath: 'items', items: [{ id: `q-${q}`, q }] },
      })) as { ok: boolean; error?: string };
    try {
      await writeFile(join(root, 'cap.alang'), memorySpec(500), 'utf8');
      await mcp.callTool('sl_init_project', {
        workspaceDir: root,
        domain: 'spec-in-place',
        initialState: { items: [] },
        alangSpecs: [{ name: 'm', path: 'cap.alang' }],
        listRuleBindings,
      });
      await writeFile(join(root, 'cap.alang'), memorySpec(900, 2), 'utf8');
      await assert.rejects(
        mcp.callTool('sl_evolve_rules', { workspaceDir: root, alangSpecs: [{ name: 'm', path: 'cap.alang' }] }),
        /E_MEMORY_ILLEGAL_RELAXATION/,
      );
      const blocked = await add(700);
      assert.equal(blocked.ok, false);
      assert.match(blocked.error ?? '', /E_CAP/);
      assert.equal((await add(450)).ok, true);
    } finally {
      await mcp.closeAll();
    }
  });
});
