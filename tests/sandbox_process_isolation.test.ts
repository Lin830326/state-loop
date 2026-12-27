/**
 * Worker 的 resourceLimits 擋不住內建操作（fill、陣列擴充、Map 重新雜湊…）一口氣用掉的 heap，V8 會直接中止整個行程。
 * 隔離 Worker 必須住在自己的子行程裡：被中止的是子行程，宿主與同一個 kernel 照常運作。
 * 每個案例都在另開的宿主行程中執行，失敗時才不會拖垮測試行程本身。
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

const ROOT = resolve(import.meta.dirname, '..');
const url = (file: string): string => JSON.stringify(pathToFileURL(resolve(ROOT, file)).href);

interface HostRun {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
}

function startHost(script: string, nodeArgs: string[] = [], env: Record<string, string> = {}) {
  const child = spawn(process.execPath, ['--no-warnings', ...nodeArgs, '--input-type=module', '-e', script], {
    cwd: ROOT,
    env: { ...process.env, SL_SANDBOX_FALLBACK: '', ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => (stdout += chunk));
  child.stderr.on('data', (chunk) => (stderr += chunk));
  const done = new Promise<HostRun>((resolvePromise) => {
    child.on('close', (code, signal) => resolvePromise({ code, signal, stdout, stderr }));
  });
  return { child, done, stdout: () => stdout };
}

async function runHost(script: string, nodeArgs?: string[], env?: Record<string, string>): Promise<string[]> {
  const run = await startHost(script, nodeArgs, env).done;
  assert.equal(run.code, 0, `宿主行程異常結束（${run.code ?? run.signal}）：${run.stderr.slice(0, 2000)}`);
  return run.stdout.trim().split(/\r?\n/);
}

const KERNEL = `
  const { SqliteKernelStore, SqliteStateDriver, StateKernel } = await import(${url('src/index.ts')});
  const store = new SqliteKernelStore(':memory:');
  const driver = new SqliteStateDriver({ domain: 'd', store, initialState: { n: 0 } });
  const kernel = new StateKernel({ driver, store, governanceMode: 'direct_tx', runtimeLimits: { timeoutMs: 20000 } });
  const actor = {
    userId: 'u', tenantId: 't', roles: ['editor'], rlsScope: {},
    permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
  };
  const evolve = (transformCode) =>
    kernel.evolveState({ actor, goal: 'g', transformCode, params: {} })
      .then((tx) => tx.status + ' ' + JSON.stringify(tx.afterState), (e) => 'rejected ' + e.code + ' ' + e.message);`;

/** 記錄宿主開出的每個子行程，用來檢查重用與殘留 */
const TRACK_SPAWN = `
  const cp = (await import('node:child_process')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const pids = [];
  const originalSpawn = cp.spawn;
  cp.spawn = (...args) => { const c = originalSpawn(...args); pids.push(c.pid); return c; };
  syncBuiltinESMExports();`;

// 每一項在修正前都會讓宿主行程以「JavaScript heap out of memory」中止
const ABORTING: Record<string, string> = {
  '一次性大塊 fill': '() => ({ n: new Array(2 ** 27).fill(0).length })',
  '先設 length 再 fill': '() => { const a = []; a.length = 2 ** 27; a.fill(1); return { n: a.length }; }',
  'Array.from 類陣列': '() => ({ n: Array.from({ length: 2 ** 27 }).length })',
  '展開 TypedArray': '() => ({ n: [...new Uint8Array(6e7)].length })',
  '逐一 push 觸發陣列擴充': '() => { const a = []; for (;;) a.push(0); }',
  'Map 重新雜湊': '() => { const m = new Map(); for (let i = 0; ; i++) m.set(i, i); }',
  '求值階段就配置': '(() => { new Array(2 ** 27).fill(0); return () => ({}); })()',
  '序列化時的 getter': '() => ({ get x() { return new Array(2 ** 27).fill(0).length; } })',
  '超大錯誤訊息': '() => { throw new Error("x".repeat(2 ** 28)); }',
};

// 這些變形由 Worker 上限、二進位預算或 V8 的長度檢查擋下，同樣不得影響宿主
const BOUNDED: Record<string, string> = {
  '字串倍增後切開': '() => { let s = "ab"; for (let i = 0; i < 26; i++) s += s; return { n: s.split("").length }; }',
  '字串長度超過 V8 上限': '() => { let s = "x"; for (;;) s += s; }',
  'TypedArray 一次配置': '() => ({ n: new Float64Array(2 ** 28).fill(1).length })',
  'TypedArray 累積': '() => { const k = []; for (;;) k.push(new Uint8Array(2 ** 24).fill(1)); }',
  '陣列倍增': '() => { let a = [0, 0, 0, 0]; for (;;) a = a.concat(a); }',
  '逐步累積': '() => { const a = []; for (;;) a.push(new Array(1000).fill("x")); }',
};

for (const [group, cases] of Object.entries({ 內建操作: ABORTING, 其他變形: BOUNDED })) {
  test(`記憶體爆量的轉換只會失敗，宿主與同一個 kernel 照常運作（${group}）`, { concurrency: true }, async (t) => {
    const entries = Object.entries(cases);
    const chunks = [0, 1, 2].map((i) => entries.filter((_, index) => index % 3 === i));
    await Promise.all(chunks.map((chunk) => t.test(chunk.map(([name]) => name).join('、'), async () => {
      const lines = await runHost(`${KERNEL}
        for (const code of ${JSON.stringify(chunk.map(([, code]) => code))}) {
          console.log((await evolve(code)).slice(0, 200));
          console.log(await evolve('(s) => ({ n: s.n + 1 })'));
        }
        kernel.close();`);
      assert.equal(lines.length, chunk.length * 2);
      chunk.forEach(([name], i) => {
        assert.match(lines[i * 2]!, group === '內建操作' ? /^rejected RUNTIME_MEMORY_LIMIT_EXCEEDED / : /^rejected RUNTIME_/, name);
        assert.equal(lines[i * 2 + 1], `committed {"n":${i + 1}}`, name);
      });
    })));
  });
}

test('SSI 轉換與唯讀工具的 Worker 池同樣不會中止宿主', async () => {
  const lines = await runHost(`
    const ssi = await import(${url('src/kernel/ssi-runtime.ts')});
    const limits = { timeoutMs: 20000 };
    for (const run of [ssi.executeTransformWithSSIWitness, ssi.executeReadOnlyToolWithWitness]) {
      const call = (sourceCode) => run({ sourceCode, state: { n: 1 }, params: {}, limits });
      console.log(await call('() => ({ n: new Array(2 ** 27).fill(0).length })').then(() => 'ok', (e) => e.code));
      console.log(JSON.stringify((await call('(s) => ({ n: s.n + 1 })')).output));
    }`);
  assert.deepEqual(lines, ['RUNTIME_MEMORY_LIMIT_EXCEEDED', '{"n":2}', 'RUNTIME_MEMORY_LIMIT_EXCEEDED', '{"n":2}']);
});

test('同時執行的其他轉換不受記憶體爆量的那一個影響', async () => {
  const lines = await runHost(`
    const { executeIsolatedTransform } = await import(${url('src/kernel/runtime.ts')});
    const run = (sourceCode) => executeIsolatedTransform({ sourceCode, state: { n: 1 }, params: {}, limits: { timeoutMs: 20000 } })
      .then((r) => JSON.stringify(r.nextState), (e) => e.code);
    const busy = '(s) => { let x = 0; for (let i = 0; i < 3e8; i++) x += i % 7; return { n: s.n + 1 }; }';
    console.log((await Promise.all([run(busy), run('() => { const a = []; for (;;) a.push(0); }'), run(busy)])).join(' '));`);
  assert.deepEqual(lines, ['{"n":2} RUNTIME_MEMORY_LIMIT_EXCEEDED {"n":2}']);
});

test('沙盒行程會重用；逾時與記憶體爆量後換新的，閒置的不會擋住宿主結束', async () => {
  const lines = await runHost(`${TRACK_SPAWN}
    const { executeIsolatedTransform } = await import(${url('src/kernel/runtime.ts')});
    const run = (sourceCode, timeoutMs = 20000) =>
      executeIsolatedTransform({ sourceCode, state: { n: 1 }, params: {}, limits: { timeoutMs } })
        .then((r) => r.nextState.n, (e) => e.code);
    const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
    for (let i = 0; i < 5; i++) await run('(s) => s');
    console.log(pids.length);
    console.log(await run('() => { for (;;) {} }', 200), alive(pids[0]));
    console.log(await run('(s) => s'), pids.length);
    console.log(await run('() => { const a = []; for (;;) a.push(0); }'), alive(pids[1]));
    console.log(await run('(s) => s'), pids.length);`);
  assert.deepEqual(lines, ['1', 'RUNTIME_TIMEOUT false', '1 2', 'RUNTIME_MEMORY_LIMIT_EXCEEDED false', '1 3']);
});

test('大量同時請求只開有限的沙盒行程，全部照常完成，結束後最多留 4 個閒置', async () => {
  const lines = await runHost(`${TRACK_SPAWN}
    const { availableParallelism } = await import('node:os');
    const { executeIsolatedTransform } = await import(${url('src/kernel/runtime.ts')});
    const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
    const max = Math.max(4, availableParallelism());
    const states = Array.from({ length: max * 2 }, (_, i) => ({ n: i }));
    const pending = states.map((state) => executeIsolatedTransform({ sourceCode: '(s) => ({ n: s.n + 1 })', state, params: {} }));
    for (const state of states) state.n = -1; // 排隊中的請求也要用呼叫當下的狀態
    const res = await Promise.all(pending);
    console.log(res.every((r, i) => r.nextState.n === i + 1), pids.length <= max);
    await new Promise((r) => setTimeout(r, 500));
    console.log(pids.filter(alive).length);`);
  assert.deepEqual(lines, ['true true', '4']);
});

test('無法開子行程時沿用同行程 Worker；資源不足只回錯誤，不退回沒有保護的路徑', async () => {
  const lines = await runHost(`
    const cp = (await import('node:child_process')).default;
    const { syncBuiltinESMExports } = await import('node:module');
    const { executeIsolatedTransform } = await import(${url('src/kernel/runtime.ts')});
    const original = cp.spawn;
    for (const fake of [
      () => { throw Object.assign(new Error('blocked'), { code: 'EPERM' }); },
      (file, ...rest) => original(file + '-missing', ...rest),
      () => { throw Object.assign(new Error('busy'), { code: 'EAGAIN' }); },
      (file, args, options) => original(file, ['-e', 'process.exit(3)'], options),
    ]) {
      cp.spawn = fake;
      syncBuiltinESMExports();
      console.log(await executeIsolatedTransform({ sourceCode: '(s) => ({ n: 1 })', state: {}, params: {}, limits: { maxMemoryMb: 16 + 16 * globalThis.i++ } })
        .then((r) => r.executionMode, (e) => e.code + ' ' + e.message));
    }`.replace('const original', 'globalThis.i = 0; const original'));
  assert.deepEqual(lines, [
    'worker_permission', 'worker_permission', 'EAGAIN busy', 'RUNTIME_WORKER_ERROR 沙盒行程啟動失敗（exitCode=3）',
  ]);
});

test('V8 的中止訊息和很長的堆疊一次送到時，也立刻終止，不等核心傾印', async () => {
  const lines = await runHost(`
    const cp = (await import('node:child_process')).default;
    const { syncBuiltinESMExports } = await import('node:module');
    const { startSandboxWorker } = await import(${url('src/kernel/sandbox-process.ts')});
    const original = cp.spawn;
    for (const message of ['FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory', '# Fatal JavaScript invalid size error 134217728']) {
      const dying = 'process.stderr.write(' + JSON.stringify(message + ' 1: 0xe16044 node'.repeat(100)) + '); setInterval(() => {}, 1000)';
      cp.spawn = (file, args, options) => original(file, ['-e', dying], options);
      syncBuiltinESMExports();
      console.log(await startSandboxWorker('', { execArgv: [] }).then(() => 'started', (e) => e.code));
    }`);
  assert.deepEqual(lines, ['ERR_WORKER_OUT_OF_MEMORY', 'ERR_WORKER_OUT_OF_MEMORY']);
});

async function assertGone(pids: number[]): Promise<void> {
  assert.ok(pids.length > 0, '沒有開出沙盒行程');
  const deadline = Date.now() + 5000;
  const alive = (pid: number): boolean => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  while (pids.some(alive) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(pids.filter(alive), [], '宿主結束後仍有殘留的沙盒行程');
}

// 時限 60 秒：沙盒行程若要等轉換自己逾時才會結束，下面的 5 秒期限一定不夠
const BUSY_HOST = `${TRACK_SPAWN}
  const { executeIsolatedTransform } = await import(${url('src/kernel/runtime.ts')});
  const limits = { timeoutMs: 60000 };
  await Promise.all([1, 2].map(() => executeIsolatedTransform({ sourceCode: '(s) => s', state: {}, params: {}, limits })));
  executeIsolatedTransform({ sourceCode: '() => { for (;;) {} }', state: {}, params: {}, limits }).catch(() => {});
  setTimeout(() => { console.log(JSON.stringify(pids)); END }, 300);`;

test('宿主在轉換執行中結束，不留下沙盒行程', { concurrency: true }, async (t) => {
  await Promise.all([
    t.test('process.exit()', async () => {
      const [pids] = await runHost(BUSY_HOST.replace('END', 'process.exit(0);'));
      await assertGone(JSON.parse(pids!) as number[]);
    }),
    t.test('被強制終止', async () => {
      const host = startHost(BUSY_HOST.replace('END', 'setInterval(() => {}, 1000);'));
      const deadline = Date.now() + 20_000;
      while (!host.stdout().includes(']') && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
      host.child.kill('SIGKILL');
      await host.done;
      await assertGone(JSON.parse(host.stdout()) as number[]);
    }),
  ]);
});

const PROBE_AND_RUN = `
  const { executeIsolatedTransform, probeSandboxCoexistence } = await import(${url('src/kernel/runtime.ts')});
  const probe = await probeSandboxCoexistence();
  const res = await executeIsolatedTransform({ sourceCode: '(s) => ({ n: s.n + 1 })', state: { n: 1 }, params: {} })
    .then((r) => r.executionMode + ' ' + r.nextState.n, (e) => e.code);
  console.log(JSON.stringify({ res, coexistence: probe.dualSandboxCoexistence, warns: /--allow-child-process/.test(probe.diagnostics.join()) }));`;

test('外層權限模型：能開子行程就用，不能時沿用同行程 Worker 並在探測報告說明，兩者皆禁才算衝突', { concurrency: true }, async (t) => {
  const outer = ['--permission', `--allow-fs-read=${ROOT}`];
  const ok = { res: 'worker_permission 2', coexistence: 'full_dual_isolation' };
  const blocked = { coexistence: 'outer_blocks_worker', warns: false };
  const cases: Array<[string, string[], Record<string, string>, Record<string, unknown>]> = [
    ['沒有外層限制', [], {}, { ...ok, warns: false }],
    ['允許子行程與 Worker', [...outer, '--allow-worker', '--allow-child-process'], {}, { ...ok, warns: false }],
    ['只允許子行程', [...outer, '--allow-child-process'], {}, { ...ok, warns: false }],
    ['只允許 Worker', [...outer, '--allow-worker'], {}, { ...ok, warns: true }],
    ['皆禁', outer, {}, { ...blocked, res: 'RUNTIME_OUTER_SANDBOX_CONFLICT' }],
    ['皆禁並開啟降級', outer, { SL_SANDBOX_FALLBACK: 'vm_isolated_fallback' }, { ...blocked, res: 'vm_isolated_fallback 2' }],
  ];
  await Promise.all(cases.map(([name, args, env, expected]) => t.test(name, async () => {
    const [line] = await runHost(PROBE_AND_RUN, args, env);
    assert.deepEqual(JSON.parse(line!), expected);
  })));
});

test('沙盒行程不受宿主的 NODE_OPTIONS 影響，且沿用語系與深遞迴能力', async () => {
  const script = `
    const { executeIsolatedTransform } = await import(${url('src/kernel/runtime.ts')});
    const res = await executeIsolatedTransform({
      sourceCode: '(s) => { const depth = (n) => (n === 0 ? 0 : 1 + depth(n - 1)); return { depth: depth(20000), locale: Intl.NumberFormat().resolvedOptions().locale }; }',
      state: {}, params: {} });
    console.log(JSON.stringify({ ...res.nextState, same: res.nextState.locale === Intl.NumberFormat().resolvedOptions().locale }));`;
  const [line] = await runHost(script, [], { NODE_OPTIONS: '--max-old-space-size=300 --require=node:os', LC_ALL: 'de_DE.UTF-8' });
  const out = JSON.parse(line!) as { depth: number; same: boolean };
  assert.equal(out.depth, 20000);
  assert.equal(out.same, true);
});
