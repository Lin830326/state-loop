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

const ADMIN_ACTOR: ActorContext = {
  userId: 'admin-v092',
  tenantId: 'local',
  roles: ['admin'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'state:approve'],
  rlsScope: {},
};

const REPO_ROOT = resolve(import.meta.dirname, '..');

test('v0.9.2 回歸 1：動態 import() 在 ZeroCapabilityRuntime 與 SSI 沙盒均被同步攔截且絕不拖垮主行程', async () => {
  // 1. 直接呼叫 executeIsolatedTransform 必拋 RuntimeSecurityError，後續正常轉換完全不受影響
  await assert.rejects(
    () =>
      executeIsolatedTransform({
        sourceCode: '(s) => { import("node:fs"); return { ...s, hacked: true }; }',
        state: { count: 1 },
        params: {},
      }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.code === 'RUNTIME_NONDETERMINISTIC_API',
  );

  // 2. SSI 沙盒同樣阻斷 import() 與 import.meta
  await assert.rejects(
    () =>
      executeTransformWithSSIWitness({
        sourceCode: '(s) => { const u = import.meta.url; return { ...s, u }; }',
        state: { count: 1 },
        params: {},
      }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.code === 'RUNTIME_NONDETERMINISTIC_API',
  );

  // 3. 真實獨立子行程壓測：執行完非法 import() 後等待事件迴圈多個 tick，並執行下一位使用者的合法轉換，主行程必存活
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

test('v0.9.2 回歸 2：復原（Undo / Rollback）採單調遞增版本號，絕不重用舊版號或允許 ABA 過期覆寫', async () => {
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

    // 復原回 v1 的狀態 → 版本必須推進至 v3（絕不退回 v1 重用 v2！）
    const restored = await kernel.undo(ADMIN_ACTOR, 'revert bad v2');
    assert.deepEqual(restored, { rev: 'v1' });
    assert.equal(driver.getCurrentVersion(), 3);

    // 所有歷史快照 v0, v1, v2, v3 皆完整留存於稽核鏈
    assert.deepEqual(driver.getVersionState(0), { rev: 'v0' });
    assert.deepEqual(driver.getVersionState(1), { rev: 'v1' });
    assert.deepEqual(driver.getVersionState(2), { rev: 'v2' });
    assert.deepEqual(driver.getVersionState(3), { rev: 'v1' });

    // 舊請求持 baseVersion=1 企圖寫入 v2（ABA 攻擊）必須被 CAS 拒絕
    await assert.rejects(
      () =>
        driver.commitState(
          { rev: 'stale-aba' },
          { version: 2, actor: ADMIN_ACTOR, summary: 'stale ABA write' },
        ),
      (err: unknown) => (err as { code?: string }).code === 'REMOTE_VERSION_CONFLICT',
    );

    // 合法新修改推進至 v4
    await kernel.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'push_v4',
      transformCode: '() => ({ rev: "v4" })',
    });
    assert.equal(driver.getCurrentVersion(), 4);
  } finally {
    kernel.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.9.2 回歸 3：Tool Firewall 外部失敗預設鎖未知態防重複扣款，並支援顯式安全失敗之原子搶鎖重試', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-v092-fw-'));
  const fw = createToolFirewall({ domain: 'payments', dbPath: join(dir, 'pay.sqlite') });

  try {
    // 1. 預設 Fail-Closed：HTTP 502（非 timeout 字串）仍鎖未知態，同 idempotencyKey 重試絕不二次扣款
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
    assert.equal(chargeCount, 1, '同冪等鍵重試絕對不可再次扣款！');

    // 2. 若呼叫端顯式標記 pre-flight 失敗為安全可重試，則原子搶鎖允許單次安全重試（併發重試仍只進一次）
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
    assert.equal(safeRuns, 2, '併發重試只能有一個搶到原子鎖並執行');
    const statuses = [s2a.status, s2b.status].sort();
    assert.deepEqual(statuses, ['executed', 'unknown_state_in_flight']);
  } finally {
    fw.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.9.2 回歸 4：MCP Server 雙視窗操作自動執行樂觀鎖，絕不靜默互相覆寫且皆回成功', async () => {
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
    const text = ((resp?.result as { content?: Array<{ text: string }> })?.content?.[0]?.text ?? '{}');
    return JSON.parse(text) as Record<string, unknown>;
  };

  try {
    await call(mcpA, 'sl_init_project', {
      workspaceDir: ws,
      domain: 'two-window',
      initialState: { title: 'init', count: 0 },
    });

    // 視窗 A 與視窗 B 同時間讀取 v0
    const ctxA = await call(mcpA, 'sl_get_context', { workspaceDir: ws });
    const ctxB = await call(mcpB, 'sl_get_context', { workspaceDir: ws });
    assert.equal(ctxA.currentVersion, 0);
    assert.equal(ctxB.currentVersion, 0);

    // 視窗 A 提交成功（v0 -> v1）
    const commitA = await call(mcpA, 'sl_commit', {
      workspaceDir: ws,
      goal: 'window_a_edit',
      expectedVersion: 0,
      mergePatch: { title: 'from-A' },
    });
    assert.equal(commitA.ok, true);
    assert.equal(commitA.currentVersion, 1);

    // 視窗 B 在未重讀最新狀態下直接提交 → 必須回傳 conflict，絕不可靜默蓋掉視窗 A！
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

    // 視窗 B 重新呼叫 sl_get_context 看到 from-A（v1）後，即可正常推進至 v2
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
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.9.2 回歸 5：Hook 封堵 rm -fr / 與 git reset --hard，放行 .env.example 與非機密唯讀，且 CLI 遵守 exit 0 JSON 協定', () => {
  const ws = mkdtempSync(join(tmpdir(), 'sl-v092-hook-'));
  const outsideFile = join(tmpdir(), `sl-outside-readme-${Date.now()}.txt`);
  writeFileSync(outsideFile, 'public doc', 'utf8');
  writeFileSync(join(ws, '.env.example'), 'PORT=3000\n', 'utf8');
  writeFileSync(join(ws, '.env'), 'SECRET=123\n', 'utf8');

  try {
    // 1. 必擋：rm -fr /、rm -r -f ~、rm --recursive --force /、git reset --hard、git clean -fd
    for (const badCmd of [
      'rm -fr /',
      'rm -r -f ~',
      'rm --recursive --force /',
      'git reset --hard HEAD~2',
      'git clean -fd',
      'git checkout -- .',
    ]) {
      const dec = evaluatePreToolHook({ tool_name: 'Bash', tool_input: { command: badCmd } }, { workspaceRoot: ws });
      assert.equal(dec.allow, false, `預期封鎖危險指令：${badCmd}`);
    }

    // 2. 放行：.env.example / .env.sample 與非敏感工作區外唯讀 Read（降低正常開發誤擋）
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

    // 3. 仍必擋：工作區外 Write 與任何位置之真實 .env 讀取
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

    // 4. Gemini CLI / Claude Code 協定格式化驗證
    const geminiJson = formatHookResponse(readRealEnv, 'gemini');
    assert.equal(geminiJson.decision, 'deny');
    assert.ok(typeof geminiJson.reason === 'string');

    // 5. CLI 子進程實測：預設以 exit 0 輸出完整 JSON 至 stdout（不讓宿主丟棄 stdout）
    const cliPath = join(REPO_ROOT, 'src', 'cli.ts');
    const cliProc = spawnSync(process.execPath, [cliPath, 'hook', 'pre-tool', '--workspace', ws], {
      input: JSON.stringify({ hook_event_name: 'BeforeTool', tool_name: 'Bash', tool_input: { command: 'rm -fr /' } }),
      encoding: 'utf8',
    });
    assert.equal(cliProc.status, 0);
    const cliOut = JSON.parse(cliProc.stdout.trim()) as { decision: string; reason: string };
    assert.equal(cliOut.decision, 'deny');
    assert.match(cliOut.reason, /DESTRUCTIVE_RM_ROOT/);

    // 6. audit-skill 可直接從 state-loop/firewall 匯入且回報誠實 verdict + caveat
    const audit = auditSkillTarget(join(ws, '.env.example'));
    assert.equal(audit.verdict, 'no_known_patterns_found');
    assert.ok(audit.caveat.length > 20);

    // 7. v0.9.3 高階 Shell 繞過變體（/bin/rm -fr /、git -C <dir> reset --hard / push --force / clean -fd）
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
      assert.equal(dec.allow, false, `預期攔截繞過變體：${evasionCmd}`);
    }
  } finally {
    rmSync(ws, { recursive: true, force: true });
    rmSync(outsideFile, { force: true });
  }
});

test('v0.9.3 回歸 6：4 個獨立子行程併發撞擊同一 ToolFirewall idempotencyKey，嚴格只扣款 1 次零 SQLITE_BUSY', async () => {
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
    assert.equal(lines.length, 1, `4 個併發進程只允許實際扣款 1 次，實測 ${lines.length} 次 (${lines.join(',')})`);
    const executedCount = outcomes.filter((o) => o.status === 'executed').length;
    assert.equal(executedCount, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.9.3 回歸 7：MCP sl_undo 雙視窗樂觀鎖＋真實雙子行程同時競寫零靜默覆寫', async () => {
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
    const text = ((resp?.result as { content?: Array<{ text: string }> })?.content?.[0]?.text ?? '{}');
    return JSON.parse(text) as Record<string, unknown>;
  };

  try {
    await call(mcpA, 'sl_init_project', {
      workspaceDir: ws,
      domain: 'two-win-undo',
      initialState: { val: 'v0' },
    });
    await call(mcpA, 'sl_commit', { workspaceDir: ws, goal: 'to_v1', expectedVersion: 0, mergePatch: { val: 'v1' } });

    // A 與 B 同讀 v1
    assert.equal((await call(mcpA, 'sl_get_context', { workspaceDir: ws })).currentVersion, 1);
    assert.equal((await call(mcpB, 'sl_get_context', { workspaceDir: ws })).currentVersion, 1);

    // A 推進至 v2
    const cA = await call(mcpA, 'sl_commit', { workspaceDir: ws, goal: 'to_v2', expectedVersion: 1, mergePatch: { val: 'v2' } });
    assert.equal(cA.ok, true);
    assert.equal(cA.currentVersion, 2);

    // 過期視窗 B 在沒看過 v2 的情況下呼叫 sl_undo → 必須回傳 conflict，絕不靜默撤銷 A 的 v2！
    const staleUndo = await call(mcpB, 'sl_undo', { workspaceDir: ws, reason: 'stale undo attempt', expectedVersion: 1 });
    assert.equal(staleUndo.ok, false);
    assert.equal(staleUndo.status, 'conflict');
    assert.equal(staleUndo.code, 'E_STALE_WORKSPACE_VERSION');
    assert.equal(staleUndo.expectedVersion, 1);
    assert.equal(staleUndo.actualVersion, 2);

    // B 重新 sl_get_context 看到 v2 後，再呼叫 sl_undo 即可單調遞增至 v3（內容還原 v1）
    assert.equal((await call(mcpB, 'sl_get_context', { workspaceDir: ws })).currentVersion, 2);
    const okUndo = await call(mcpB, 'sl_undo', { workspaceDir: ws, reason: 'informed undo', expectedVersion: 2 });
    assert.equal(okUndo.ok, true);
    assert.equal(okUndo.currentVersion, 3);
    assert.equal((okUndo.restoredState as { val: string }).val, 'v1');

    // A 與 B 同時在 v3 發起併發提交（Promise.all 毫秒級競寫）→ 嚴格只能有一方成功、另一方 conflict！
    assert.equal((await call(mcpA, 'sl_get_context', { workspaceDir: ws })).currentVersion, 3);
    assert.equal((await call(mcpB, 'sl_get_context', { workspaceDir: ws })).currentVersion, 3);
    const [raceA, raceB] = await Promise.all([
      call(mcpA, 'sl_commit', { workspaceDir: ws, goal: 'raceA', expectedVersion: 3, mergePatch: { val: 'race-A' } }),
      call(mcpB, 'sl_commit', { workspaceDir: ws, goal: 'raceB', expectedVersion: 3, mergePatch: { val: 'race-B' } }),
    ]);
    const okCount = [raceA, raceB].filter((r) => r.ok === true).length;
    const conflictCount = [raceA, raceB].filter((r) => r.status === 'conflict').length;
    assert.equal(okCount, 1, `併發競寫只允許一方成功，實得 A=${JSON.stringify(raceA)} B=${JSON.stringify(raceB)}`);
    assert.equal(conflictCount, 1);
  } finally {
    await mcpA.closeAll();
    await mcpB.closeAll();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.9.3 回歸 8：編譯產物 dist/*.mjs 通過 --no-experimental-strip-types 純 ESM 相容性壓測（模擬 Node 22 LTS）', () => {
  const distCli = join(REPO_ROOT, 'dist', 'src', 'cli.mjs');
  const distCore = pathToFileURL(join(REPO_ROOT, 'dist', 'src', 'entries', 'core.mjs')).href;
  const distFw = pathToFileURL(join(REPO_ROOT, 'dist', 'src', 'entries', 'firewall.mjs')).href;
  const distMcp = pathToFileURL(join(REPO_ROOT, 'dist', 'src', 'entries', 'mcp.mjs')).href;

  // 若尚未建置則略過（CI 與 oss:check 均會先執行 npm run build）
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
