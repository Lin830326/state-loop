import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  RuntimeSecurityError,
  executeIsolatedTransform,
  probeRuntimePermissionModel,
} from '../src/kernel/runtime.ts';

test('ZeroCapabilityRuntime：正常純轉換可以執行並回傳純 JSON 新狀態', async () => {
  const res = await executeIsolatedTransform<{ count: number; items: number[] }>({
    sourceCode: `(state, params) => ({
      ...state,
      count: state.count + Number(params.delta || 1),
      items: [...state.items, Number(params.delta || 1)],
    })`,
    state: { count: 10, items: [1] },
    params: { delta: 5 },
  });

  assert.deepEqual(res.nextState, { count: 15, items: [1, 5] });
});

test('ZeroCapabilityRuntime 防線 1：禁止存取 require / import / fs 讀取系統檔案', async () => {
  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => {
        const fs = require('node:fs');
        return { ...state, leak: fs.readFileSync('package.json', 'utf8') };
      }`,
      state: { ok: true },
      params: {},
    }),
    RuntimeSecurityError,
  );
});

test('ZeroCapabilityRuntime 防線 2：禁止讀取 process / process.env 機密環境變數', async () => {
  const res = await executeIsolatedTransform<{ hasProcess: boolean }>({
    sourceCode: `(state) => ({ ...state, hasProcess: typeof process !== 'undefined' })`,
    state: { hasProcess: true },
    params: {},
  });
  assert.equal(res.nextState.hasProcess, false);

  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => ({ ...state, env: process.env })`,
      state: {},
      params: {},
    }),
    RuntimeSecurityError,
  );
});

test('ZeroCapabilityRuntime 防線 3：禁止呼叫 fetch / 網路外連', async () => {
  const res = await executeIsolatedTransform<{ hasFetch: boolean }>({
    sourceCode: `(state) => ({ ...state, hasFetch: typeof fetch !== 'undefined' })`,
    state: { hasFetch: true },
    params: {},
  });
  assert.equal(res.nextState.hasFetch, false);

  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => { fetch('https://evil.example'); return state; }`,
      state: {},
      params: {},
    }),
    RuntimeSecurityError,
  );
});

test('ZeroCapabilityRuntime 防線 4：阻擋 eval / Function / 原型鏈逃逸', async () => {
  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => {
        const leak = ({}).constructor.constructor('return process')();
        return { ...state, leak };
      }`,
      state: {},
      params: {},
    }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.message.includes('EvalError'),
  );

  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => {
        const leak = state.constructor.constructor('return process')();
        return { ...state, leak };
      }`,
      state: { a: 1 },
      params: {},
    }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.message.includes('EvalError'),
  );
});

test('ZeroCapabilityRuntime 防線 5：無窮迴圈 DoS 必須在 timeoutMs 內強制終止且不卡死主程序', async () => {
  const started = Date.now();
  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => { while (true) {} return state; }`,
      state: { a: 1 },
      params: {},
      limits: { timeoutMs: 120 },
    }),
    (err: unknown) => err instanceof RuntimeSecurityError && err.code === 'RUNTIME_TIMEOUT',
  );
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 3000, `終止耗時過長 (${elapsed}ms)`);
});

test('ZeroCapabilityRuntime 防線 6：Worker --permission 權限模型確實生效且零 fs/child/worker 權限', async () => {
  const probe = await probeRuntimePermissionModel();
  assert.deepEqual(probe, {
    enforced: true,
    fsRead: false,
    fsWrite: false,
    child: false,
    worker: false,
  });
});

test('ZeroCapabilityRuntime 防線 7：輸出大小超過 maxOutputBytes 必須被攔截（含 UTF-8 位元組計量）', async () => {
  const okRes = await executeIsolatedTransform<{ text: string }>({
    sourceCode: `(state) => ({ text: 'ok' })`,
    state: { text: '' },
    params: {},
    limits: { maxOutputBytes: 64 },
  });
  assert.equal(okRes.nextState.text, 'ok');
  assert.ok(okRes.outputBytes > 0 && okRes.outputBytes <= 64);

  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => ({ blob: 'x'.repeat(2048) })`,
      state: {},
      params: {},
      limits: { maxOutputBytes: 512 },
    }),
    (err: unknown) =>
      err instanceof RuntimeSecurityError && err.code === 'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
  );

  // 中文 UTF-8 每字 3 bytes，確保以 byte 而非字元數計量
  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => ({ text: '永'.repeat(20) })`,
      state: {},
      params: {},
      limits: { maxOutputBytes: 50 },
    }),
    (err: unknown) =>
      err instanceof RuntimeSecurityError && err.code === 'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
  );
});

test('ZeroCapabilityRuntime 防線 8：記憶體上限 maxMemoryMb 觸發 OOM 時隔離終止且不拖垮主程序', async () => {
  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => {
        const chunks = [];
        for (let i = 0; i < 100000; i += 1) {
          const row = new Array(1024);
          for (let j = 0; j < 1024; j += 1) {
            row[j] = i + j * 0.5;
          }
          chunks.push(row);
        }
        return { count: chunks.length };
      }`,
      state: {},
      params: {},
      limits: { maxMemoryMb: 16, timeoutMs: 5000 },
    }),
    (err: unknown) =>
      err instanceof RuntimeSecurityError &&
      err.code === 'RUNTIME_MEMORY_LIMIT_EXCEEDED',
  );

  // 驗證主程序仍健康，後續合法轉換可正常完成
  const followUp = await executeIsolatedTransform<{ alive: boolean }>({
    sourceCode: `(state) => ({ alive: true })`,
    state: { alive: false },
    params: {},
  });
  assert.deepEqual(followUp.nextState, { alive: true });
});

test('ZeroCapabilityRuntime 防線 9：禁止非確定性 API（Math.random、Date.now、new Date、Date()），確保重跑與回歸 100% 確定', async () => {
  const nonDetCalls = [
    `(state) => ({ ...state, r: Math.random() })`,
    `(state) => ({ ...state, t: Date.now() })`,
    `(state) => ({ ...state, d: new Date().toISOString() })`,
    `(state) => ({ ...state, s: Date() })`,
  ];

  for (const sourceCode of nonDetCalls) {
    await assert.rejects(
      executeIsolatedTransform({
        sourceCode,
        state: { a: 1 },
        params: {},
      }),
      (err: unknown) =>
        err instanceof RuntimeSecurityError && err.code === 'RUNTIME_NONDETERMINISTIC_API',
    );
  }

  const deterministicCode = `(state, params) => ({ ...state, val: state.a + params.delta })`;
  const run1 = await executeIsolatedTransform({
    sourceCode: deterministicCode,
    state: { a: 10 },
    params: { delta: 5 },
  });
  const run2 = await executeIsolatedTransform({
    sourceCode: deterministicCode,
    state: { a: 10 },
    params: { delta: 5 },
  });
  assert.deepEqual(run1.nextState, run2.nextState);
});

test('ZeroCapabilityRuntime 防線 10：內建確定性 structuredClone 可用，且不可透過其 constructor.constructor 逃逸', async () => {
  const okRes = await executeIsolatedTransform<{
    items: Array<{ id: string; v: number }>;
    orig: number;
    hasCircularCopy: boolean;
  }>({
    sourceCode: `(state, params) => {
      const cloned = structuredClone(state);
      cloned.items[0].v += params.add;
      const a = { n: 1 };
      a.self = a;
      const b = structuredClone(a);
      return {
        items: cloned.items,
        orig: state.items[0].v,
        hasCircularCopy: b !== a && b.self === b && b.n === 1,
      };
    }`,
    state: { items: [{ id: 'x', v: 10 }], orig: 0, hasCircularCopy: false },
    params: { add: 5 },
  });
  assert.deepEqual(okRes.nextState, {
    items: [{ id: 'x', v: 15 }],
    orig: 10,
    hasCircularCopy: true,
  });

  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => ({ leak: structuredClone.constructor.constructor('return process')() })`,
      state: {},
      params: {},
    }),
    (err: unknown) => err instanceof RuntimeSecurityError,
  );
});
