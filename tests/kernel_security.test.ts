import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  RuntimeSecurityError,
  executeIsolatedTransform,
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
