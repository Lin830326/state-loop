import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import type { ActorContext } from '../src/core/types.ts';
import {
  auditSkillTarget,
  createToolFirewall,
  evaluatePreToolHook,
  formatHookResponse,
} from '../src/entries/firewall.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { executeIsolatedTransform, RuntimeSecurityError } from '../src/kernel/runtime.ts';
import { SqliteStateDriver } from '../src/kernel/sqlite-driver.ts';
import { executeTransformWithSSIWitness } from '../src/kernel/ssi-runtime.ts';
import { SqliteKernelStore } from '../src/kernel/store.ts';
import { createStateLoopMcpServer } from '../src/mcp/server.ts';
import { removeTempDir } from './helpers/tmp.ts';

const ADMIN_ACTOR: ActorContext = {
  userId: 'admin-v092',
  tenantId: 'local',
  roles: ['admin'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'state:approve'],
  rlsScope: {},
};

const REPO_ROOT = resolve(import.meta.dirname, '..');

test('v0.9.2 regression 1: dynamic import() is synchronously blocked in ZeroCapabilityRuntime and SSI sandbox without crashing the host process', async () => {
  // 1. Direct executeIsolatedTransform call throws RuntimeSecurityError while subsequent valid transforms remain unaffected
  await assert.rejects(
    () =>
      executeIsolatedTransform({
        sourceCode: '(s) => { import("node:fs"); return { ...s, hacked: true }; }',
        state: { count: 1 },
        params: {},
      }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.code === 'RUNTIME_NONDETERMINISTIC_API',
  );

  // 2. SSI sandbox also blocks import() and import.meta
  await assert.rejects(
    () =>
      executeTransformWithSSIWitness({
        sourceCode: '(s) => { const u = import.meta.url; return { ...s, u }; }',
        state: { count: 1 },
        params: {},
      }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.code === 'RUNTIME_NONDETERMINISTIC_API',
  );

  // 3. Real child-process stress test: after running illegal import(), wait several event-loop ticks and run another user's valid transform; host process stays alive
  const runtimeUrl = pathToFileURL(join(REPO_ROOT, 'src', 'kernel', 'runtime.ts')).href;
  const childScript = `
import { executeIsolatedTransform } from ${JSON.stringify(runtimeUrl)};
let blocked = false;
try {
  await executeIsolatedTransform({
    sourceCode: '(s) => { import("node:fs"); return { ...s, bad: true }; }',
    state: { v: 1 },
    params: {},
  });
} catch (err) {
  blocked = err?.code === 'RUNTIME_NONDETERMINISTIC_API';
}
await new Promise((r) => setTimeout(r, 150));
const nextUser = await executeIsolatedTransform({
  sourceCode: '(s) => ({ v: s.v + 1 })',
  state: { v: 10 },
  params: {},
});
console.log(JSON.stringify({ blocked, nextV: nextUser.nextState.v }));
`;
  const proc = spawnSync(process.execPath, ['--input-type=module', '-e', childScript], {
    encoding: 'utf8',
    timeout: 15000,
  });
  assert.equal(proc.status, 0, `Child process crashed: stderr=${proc.stderr}`);
  const parsed = JSON.parse(proc.stdout.trim()) as { blocked: boolean; nextV: number };
  assert.equal(parsed.blocked, true);
  assert.equal(parsed.nextV, 11);
});

test('v0.9.2 regression 2: Undo / Rollback uses monotonically increasing version numbers, never reusing old versions or allowing ABA stale overwrites', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-v092-mono-'));
  const dbPath = join(dir, 'kernel.sqlite');
  const store = new SqliteKernelStore(dbPath);
  const driver = new SqliteStateDriver({
    domain: 'bi-reports',
    store,
    initialState: { rev: 'v0' },
  });
  const kernel = new StateKernel({
    driver,
    store,
    governanceMode: 'direct_tx',
    crystallizationMode: 'suggest',
    runtimeLimits: { fallbackMode: 'vm_isolated_fallback' },
  });

  try {
    await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'push_v1',
      transformCode: '() => ({ rev: "v1" })',
    });
    await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'push_v2',
      transformCode: '() => ({ rev: "v2" })',
    });
    assert.equal(driver.getCurrentVersion(), 2);

    // Roll back to v1 state -> version must advance to v3 (never revert to v1 and reuse v2)
    const restored = await kernel.undo(ADMIN_ACTOR, 'revert bad v2');
    assert.deepEqual(restored, { rev: 'v1' });
    assert.equal(driver.getCurrentVersion(), 3);

    // All historical snapshots v0, v1, v2, v3 are preserved in the audit chain
    assert.deepEqual(driver.getVersionState(0), { rev: 'v0' });
    assert.deepEqual(driver.getVersionState(1), { rev: 'v1' });
    assert.deepEqual(driver.getVersionState(2), { rev: 'v2' });
    assert.deepEqual(driver.getVersionState(3), { rev: 'v1' });

    // Stale request with baseVersion=1 attempting to write v2 (ABA attack) must be rejected by CAS
    await assert.rejects(
      () =>
        driver.commitState(
          { rev: 'stale-aba' },
          { version: 2, actor: ADMIN_ACTOR, summary: 'stale ABA write' },
        ),
      (err: unknown) => (err as { code?: string }).code === 'REMOTE_VERSION_CONFLICT',
    );

    // Valid new modification advances to v4
    await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'push_v4',
      transformCode: '() => ({ rev: "v4" })',
    });
    assert.equal(driver.getCurrentVersion(), 4);
  } finally {
    kernel.close();
    await removeTempDir(dir);
  }
});

test('v0.9.2 regression 3: Tool Firewall locks external failures in unknown state by default to prevent double charges, and supports atomic retry for explicit safe failures', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-v092-fw-'));
  const fw = createToolFirewall({ domain: 'payments', dbPath: join(dir, 'pay.sqlite') });

  try {
    // 1. Default Fail-Closed: HTTP 502 (even without "timeout" text) locks unknown state; retrying same idempotencyKey never double-charges
    let chargeCount = 0;
    const chargeCard = fw.guardTool({
      name: 'charge_card',
      inputSchema: { orderId: { type: 'string' }, amount: { type: 'number', min: 1 } },
      idempotencyKey: 'caller',
      execute: async () => {
        chargeCount += 1;
        if (chargeCount === 1) {
          throw new Error('HTTP 502 Bad Gateway after upstream charge committed');
        }
        return { charged: true };
      },
    });

    const first = await chargeCard({ orderId: 'ORD-502', amount: 1200 }, { idempotencyKey: 'pay:ORD-502' });
    assert.equal(first.ok, false);
    assert.equal(first.status, 'unknown_state_in_flight');
    assert.equal(chargeCount, 1);

    const retry = await chargeCard({ orderId: 'ORD-502', amount: 1200 }, { idempotencyKey: 'pay:ORD-502' });
    assert.equal(retry.ok, false);
    assert.equal(retry.status, 'unknown_state_in_flight');
    assert.equal(chargeCount, 1, 'Retrying the same idempotency key must never double-charge');

    // 2. When caller explicitly marks pre-flight failure as safe to retry, atomic lock allows one safe retry (concurrent retries still run only once)
    let safeRuns = 0;
    const preflightTool = fw.guardTool({
      name: 'reserve_slot',
      inputSchema: { slotId: { type: 'string' } },
      idempotencyKey: 'caller',
      isSafeToRetryWithoutReconcile: (err) => err instanceof Error && err.message.includes('PREFLIGHT_LOCAL_ERR'),
      execute: async () => {
        safeRuns += 1;
        if (safeRuns === 1) throw new Error('PREFLIGHT_LOCAL_ERR');
        await new Promise((r) => setTimeout(r, 20));
        return { reserved: true, run: safeRuns };
      },
    });

    const s1 = await preflightTool({ slotId: 'S1' }, { idempotencyKey: 'slot:S1' });
    assert.equal(s1.ok, false);
    assert.equal(s1.status, 'execution_error');
    const [s2a, s2b] = await Promise.all([
      preflightTool({ slotId: 'S1' }, { idempotencyKey: 'slot:S1' }),
      preflightTool({ slotId: 'S1' }, { idempotencyKey: 'slot:S1' }),
    ]);
    assert.equal(safeRuns, 2, 'Only one concurrent retry may acquire the atomic lock and execute');
    const statuses = [s2a.status, s2b.status].sort();
    assert.deepEqual(statuses, ['executed', 'unknown_state_in_flight']);
  } finally {
    fw.close();
    await removeTempDir(dir);
  }
});

test('v0.9.2 regression 4: MCP Server enforces optimistic locking across dual windows, never silently overwriting while returning success', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-v092-mcp-'));
  const ws = join(dir, 'shared-ws');
  mkdirSync(ws, { recursive: true });

  const mcpA = createStateLoopMcpServer({ allowedRootDirs: [dir] });
  const mcpB = createStateLoopMcpServer({ allowedRootDirs: [dir] });

  const call = async (srv: ReturnType<typeof createStateLoopMcpServer>, name: string, args: Record<string, unknown>) => {
    const resp = await srv.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name, arguments: args },
    });
    const text = (((resp as { result?: { content?: Array<{ text: string }> } } | null)?.result)?.content?.[0]?.text ?? '{}');
    return JSON.parse(text) as Record<string, unknown>;
  };

  try {
    await call(mcpA, 'sl_init_project', {
      workspaceDir: ws,
      domain: 'two-window',
      initialState: { title: 'init', count: 0 },
    });

    // Window A and Window B both read v0 simultaneously
    const ctxA = await call(mcpA, 'sl_get_context', { workspaceDir: ws });
    const ctxB = await call(mcpB, 'sl_get_context', { workspaceDir: ws });
    assert.equal(ctxA.currentVersion, 0);
    assert.equal(ctxB.currentVersion, 0);

    // Window A commits successfully (v0 -> v1)
    const commitA = await call(mcpA, 'sl_commit', {
      workspaceDir: ws,
      goal: 'window_a_edit',
      expectedVersion: 0,
      mergePatch: { title: 'from-A' },
    });
    assert.equal(commitA.ok, true);
    assert.equal(commitA.currentVersion, 1);

    // Window B commits without re-reading latest state -> must return conflict, never silently overwrite Window A
    const commitBStale = await call(mcpB, 'sl_commit', {
      workspaceDir: ws,
      goal: 'window_b_stale_edit',
      expectedVersion: 0,
      mergePatch: { title: 'from-B' },
    });
    assert.equal(commitBStale.ok, false);
    assert.equal(commitBStale.status, 'conflict');
    assert.equal(commitBStale.code, 'E_STALE_WORKSPACE_VERSION');
    assert.equal(commitBStale.expectedVersion, 0);
    assert.equal(commitBStale.actualVersion, 1);

    // After Window B calls sl_get_context again and sees from-A (v1), it can advance cleanly to v2
    const ctxB2 = await call(mcpB, 'sl_get_context', { workspaceDir: ws });
    assert.equal(ctxB2.currentVersion, 1);
    assert.equal((ctxB2.state as { title: string }).title, 'from-A');

    const commitBFresh = await call(mcpB, 'sl_commit', {
      workspaceDir: ws,
      goal: 'window_b_merged_edit',
      expectedVersion: 1,
      mergePatch: { title: 'from-A+B' },
    });
    assert.equal(commitBFresh.ok, true);
    assert.equal(commitBFresh.currentVersion, 2);
  } finally {
    await mcpA.closeAll();
    await mcpB.closeAll();
    await removeTempDir(dir);
  }
});

test('v0.9.2 regression 5: Hook blocks rm -fr / and git reset --hard, allows .env.example and non-sensitive reads, and CLI follows exit 0 JSON protocol', async () => {
  const ws = mkdtempSync(join(tmpdir(), 'sl-v092-hook-'));
  const outsideFile = join(tmpdir(), `sl-outside-readme-${Date.now()}.txt`);
  writeFileSync(outsideFile, 'public doc', 'utf8');
  writeFileSync(join(ws, '.env.example'), 'PORT=3000\n', 'utf8');
  writeFileSync(join(ws, '.env'), 'SECRET=123\n', 'utf8');

  try {
    // 1. Must block: rm -fr /, rm -r -f ~, rm --recursive --force /, git reset --hard, git clean -fd
    for (const badCmd of [
      'rm -fr /',
      'rm -r -f ~',
      'rm --recursive --force /',
      'git reset --hard HEAD~2',
      'git clean -fd',
      'git checkout -- .',
    ]) {
      const dec = evaluatePreToolHook({ tool_name: 'Bash', tool_input: { command: badCmd } }, { workspaceRoot: ws });
      assert.equal(dec.allow, false, `Expected dangerous command to be blocked: ${badCmd}`);
    }

    // 2. Allow: .env.example / .env.sample and non-sensitive read-only access outside workspace (reduces false positives)
    const envEx = evaluatePreToolHook(
      { tool_name: 'Read', tool_input: { file_path: join(ws, '.env.example') }, cwd: ws },
      { workspaceRoot: ws },
    );
    assert.equal(envEx.allow, true);

    const readOut = evaluatePreToolHook(
      { tool_name: 'Read', tool_input: { file_path: outsideFile }, cwd: ws },
      { workspaceRoot: ws },
    );
    assert.equal(readOut.allow, true);

    // 3. Still block: writes outside workspace and reading real .env anywhere
    const writeOut = evaluatePreToolHook(
      { tool_name: 'Write', tool_input: { file_path: outsideFile }, cwd: ws },
      { workspaceRoot: ws },
    );
    assert.equal(writeOut.allow, false);

    const readRealEnv = evaluatePreToolHook(
      { tool_name: 'Read', tool_input: { file_path: join(ws, '.env') }, cwd: ws },
      { workspaceRoot: ws },
    );
    assert.equal(readRealEnv.allow, false);

    // 4. Verify Gemini CLI / Claude Code protocol formatting
    const geminiJson = formatHookResponse(readRealEnv, 'gemini');
    assert.equal(geminiJson.decision, 'deny');
    assert.ok(typeof geminiJson.reason === 'string');

    // 5. CLI subprocess test: defaults to exit 0 with full JSON on stdout (so hosts do not discard stdout)
    const cliPath = join(REPO_ROOT, 'src', 'cli.ts');
    const cliProc = spawnSync(process.execPath, [cliPath, 'hook', 'pre-tool', '--workspace', ws], {
      input: JSON.stringify({ hook_event_name: 'BeforeTool', tool_name: 'Bash', tool_input: { command: 'rm -fr /' } }),
      encoding: 'utf8',
    });
    assert.equal(cliProc.status, 0);
    const cliOut = JSON.parse(cliProc.stdout.trim()) as { decision: string; reason: string };
    assert.equal(cliOut.decision, 'deny');
    assert.match(cliOut.reason, /DESTRUCTIVE_RM_ROOT/);

    // 6. audit-skill can be imported directly from state-loop/firewall and reports honest verdict + caveat
    const audit = auditSkillTarget(join(ws, '.env.example'));
    assert.equal(audit.verdict, 'no_known_patterns_found');
    assert.ok(audit.caveat.length > 20);

    // 7. v0.9.3 advanced shell evasion variants (/bin/rm -fr /, git -C <dir> reset --hard / push --force / clean -fd)
    for (const evasionCmd of [
      '/bin/rm -fr /',
      '/usr/bin/rm -r -f ~',
      'sudo /bin/rm --recursive --force /',
      'git -C /tmp/repo reset --hard HEAD~1',
      'git --git-dir=.git push --force origin main',
      'git -C subdir clean -fd',
      'git -C subdir checkout -- .',
    ]) {
      const dec = evaluatePreToolHook({ tool_name: 'Bash', tool_input: { command: evasionCmd } }, { workspaceRoot: ws });
      assert.equal(dec.allow, false, `Expected evasion variant to be blocked: ${evasionCmd}`);
    }
  } finally {
    await removeTempDir(ws);
    rmSync(outsideFile, { force: true });
  }
});

test('v0.9.3 regression 6: 4 independent child processes concurrently hitting the same ToolFirewall idempotencyKey charge strictly once with zero SQLITE_BUSY', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-v093-fw-mp-'));
  const dbPath = join(dir, 'shared-pay.sqlite');
  const chargeLog = join(dir, 'charges.log');
  const fwUrl = pathToFileURL(join(REPO_ROOT, 'src', 'firewall', 'tool-firewall.ts')).href;

  const workerCode = `
import { appendFileSync } from 'node:fs';
import { createToolFirewall } from ${JSON.stringify(fwUrl)};
const workerId = process.argv[2];
const dbPath = process.argv[3];
const chargeLog = process.argv[4];
const fw = createToolFirewall({ domain: 'mp-pay', dbPath });
const pay = fw.guardTool({
  name: 'charge_order',
  inputSchema: { orderId: { type: 'string' }, amount: { type: 'number', min: 1 } },
  idempotencyKey: 'caller',
  execute: async (input) => {
    appendFileSync(chargeLog, workerId + '\\n', 'utf8');
    await new Promise((r) => setTimeout(r, 40));
    return { paidBy: workerId, amount: input.amount };
  },
});
const res = await pay({ orderId: 'ORD-MP-1', amount: 900 }, { idempotencyKey: 'mp-pay:ORD-MP-1' });
fw.close();
console.log(JSON.stringify({ workerId, ok: res.ok, status: res.status }));
`;

  const workerScript = join(dir, 'pay-worker.mjs');
  writeFileSync(workerScript, workerCode, 'utf8');

  try {
    const { spawn } = await import('node:child_process');
    const runWorker = (id: string) =>
      new Promise<{ workerId: string; ok: boolean; status: string }>((resolvePromise, rejectPromise) => {
        const child = spawn(process.execPath, [workerScript, id, dbPath, chargeLog], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        child.stdout.on('data', (c) => (stdout += String(c)));
        child.stderr.on('data', (c) => (stderr += String(c)));
        child.on('exit', (code) => {
          if (code !== 0) {
            rejectPromise(new Error(`Worker ${id} exited ${code}: ${stderr}`));
            return;
          }
          resolvePromise(JSON.parse(stdout.trim()));
        });
      });

    const outcomes = await Promise.all(['w1', 'w2', 'w3', 'w4'].map(runWorker));
    const { readFileSync } = await import('node:fs');
    const lines = readFileSync(chargeLog, 'utf8').trim().split(/\r?\n/).filter(Boolean);
    assert.equal(lines.length, 1, `4 concurrent processes must charge strictly once, got ${lines.length} (${lines.join(',')})`);
    const executedCount = outcomes.filter((o) => o.status === 'executed').length;
    assert.equal(executedCount, 1);
  } finally {
    await removeTempDir(dir);
  }
});

test('v0.9.3 regression 7: MCP sl_undo dual-window optimistic lock + real dual-process concurrent writes with zero silent overwrites', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-v093-mcp-undo-'));
  const ws = join(dir, 'ws');
  mkdirSync(ws, { recursive: true });

  const mcpA = createStateLoopMcpServer({ allowedRootDirs: [dir] });
  const mcpB = createStateLoopMcpServer({ allowedRootDirs: [dir] });

  const call = async (srv: ReturnType<typeof createStateLoopMcpServer>, name: string, args: Record<string, unknown>) => {
    const resp = await srv.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name, arguments: args },
    });
    const text = (((resp as { result?: { content?: Array<{ text: string }> } } | null)?.result)?.content?.[0]?.text ?? '{}');
    return JSON.parse(text) as Record<string, unknown>;
  };

  try {
    await call(mcpA, 'sl_init_project', {
      workspaceDir: ws,
      domain: 'two-win-undo',
      initialState: { val: 'v0' },
    });
    await call(mcpA, 'sl_commit', { workspaceDir: ws, goal: 'to_v1', expectedVersion: 0, mergePatch: { val: 'v1' } });

    // A and B both read v1
    assert.equal((await call(mcpA, 'sl_get_context', { workspaceDir: ws })).currentVersion, 1);
    assert.equal((await call(mcpB, 'sl_get_context', { workspaceDir: ws })).currentVersion, 1);

    // A advances to v2
    const cA = await call(mcpA, 'sl_commit', { workspaceDir: ws, goal: 'to_v2', expectedVersion: 1, mergePatch: { val: 'v2' } });
    assert.equal(cA.ok, true);
    assert.equal(cA.currentVersion, 2);

    // Stale window B calls sl_undo without having seen v2 -> must return conflict, never silently undo A's v2
    const staleUndo = await call(mcpB, 'sl_undo', { workspaceDir: ws, reason: 'stale undo attempt', expectedVersion: 1 });
    assert.equal(staleUndo.ok, false);
    assert.equal(staleUndo.status, 'conflict');
    assert.equal(staleUndo.code, 'E_STALE_WORKSPACE_VERSION');
    assert.equal(staleUndo.expectedVersion, 1);
    assert.equal(staleUndo.actualVersion, 2);

    // After B calls sl_get_context again and sees v2, sl_undo succeeds and monotonically advances to v3 (restoring v1 content)
    assert.equal((await call(mcpB, 'sl_get_context', { workspaceDir: ws })).currentVersion, 2);
    const okUndo = await call(mcpB, 'sl_undo', { workspaceDir: ws, reason: 'informed undo', expectedVersion: 2 });
    assert.equal(okUndo.ok, true);
    assert.equal(okUndo.currentVersion, 3);
    assert.equal((okUndo.restoredState as { val: string }).val, 'v1');

    // A and B concurrently submit at v3 (Promise.all race) -> strictly one succeeds and the other gets conflict
    assert.equal((await call(mcpA, 'sl_get_context', { workspaceDir: ws })).currentVersion, 3);
    assert.equal((await call(mcpB, 'sl_get_context', { workspaceDir: ws })).currentVersion, 3);
    const [raceA, raceB] = await Promise.all([
      call(mcpA, 'sl_commit', { workspaceDir: ws, goal: 'raceA', expectedVersion: 3, mergePatch: { val: 'race-A' } }),
      call(mcpB, 'sl_commit', { workspaceDir: ws, goal: 'raceB', expectedVersion: 3, mergePatch: { val: 'race-B' } }),
    ]);
    const okCount = [raceA, raceB].filter((r) => r.ok === true).length;
    const conflictCount = [raceA, raceB].filter((r) => r.status === 'conflict').length;
    assert.equal(okCount, 1, `Concurrent write race must allow strictly one winner, got A=${JSON.stringify(raceA)} B=${JSON.stringify(raceB)}`);
    assert.equal(conflictCount, 1);
  } finally {
    await mcpA.closeAll();
    await mcpB.closeAll();
    await removeTempDir(dir);
  }
});

test('v0.9.3 regression 8: built dist/*.mjs passes --no-experimental-strip-types pure ESM compatibility test (simulating Node 22 LTS)', async () => {
  const distCli = join(REPO_ROOT, 'dist', 'src', 'cli.mjs');
  const distCore = pathToFileURL(join(REPO_ROOT, 'dist', 'src', 'entries', 'core.mjs')).href;
  const distFw = pathToFileURL(join(REPO_ROOT, 'dist', 'src', 'entries', 'firewall.mjs')).href;
  const distMcp = pathToFileURL(join(REPO_ROOT, 'dist', 'src', 'entries', 'mcp.mjs')).href;

  // Skip if not built yet (CI and oss:check always run npm run build first)
  const probe = spawnSync(
    process.execPath,
    [
      '--no-experimental-strip-types',
      '--input-type=module',
      '-e',
      `
        const core = await import(${JSON.stringify(distCore)});
        const fw = await import(${JSON.stringify(distFw)});
        const mcp = await import(${JSON.stringify(distMcp)});
        if (typeof core.StateKernel !== 'function' || typeof fw.evaluatePreToolHook !== 'function' || typeof mcp.createStateLoopMcpServer !== 'function') {
          process.exit(1);
        }
        console.log('PURE_ESM_OK');
      `,
    ],
    { encoding: 'utf8', timeout: 15000 },
  );
  assert.equal(probe.status, 0, `Pure ESM load failed: ${probe.stderr}`);
  assert.equal(probe.stdout.trim(), 'PURE_ESM_OK');

  const cliVer = spawnSync(process.execPath, ['--no-experimental-strip-types', distCli, '--version'], {
    encoding: 'utf8',
    timeout: 15000,
  });
  assert.equal(cliVer.status, 0, `Pure ESM CLI failed: ${cliVer.stderr}`);
  assert.match(cliVer.stdout.trim(), /^\d+\.\d+\.\d+$/);
});
