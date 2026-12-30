import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  RuntimeSecurityError,
  executeIsolatedTransform,
  probeRuntimePermissionModel,
} from '../src/kernel/runtime.ts';

test('ZeroCapabilityRuntime: valid pure transform executes and returns pure JSON next state', async () => {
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

test('ZeroCapabilityRuntime defense 1: forbids require / import / fs access to system files', async () => {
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

test('ZeroCapabilityRuntime defense 2: forbids reading process / process.env secrets', async () => {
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

test('ZeroCapabilityRuntime defense 3: forbids fetch / outbound network calls', async () => {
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

test('ZeroCapabilityRuntime defense 4: blocks eval / Function / prototype-chain escape', async () => {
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

test('ZeroCapabilityRuntime defense 5: infinite-loop DoS terminates within timeoutMs without hanging host', async () => {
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
  assert.ok(elapsed < 3000, `termination took too long (${elapsed}ms)`);
});

test('ZeroCapabilityRuntime defense 6: Worker --permission model is active with zero fs/child/worker permissions', async () => {
  const probe = await probeRuntimePermissionModel();
  assert.deepEqual(probe, {
    enforced: true,
    fsRead: false,
    fsWrite: false,
    child: false,
    worker: false,
  });
});

test('ZeroCapabilityRuntime defense 7: output exceeding maxOutputBytes is blocked (including UTF-8 byte accounting)', async () => {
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

  // 3-byte UTF-8 character (U+2605) ensures byte-length rather than char-length accounting
  await assert.rejects(
    executeIsolatedTransform({
      sourceCode: `(state) => ({ text: '★'.repeat(20) })`,
      state: {},
      params: {},
      limits: { maxOutputBytes: 50 },
    }),
    (err: unknown) =>
      err instanceof RuntimeSecurityError && err.code === 'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
  );
});

test('ZeroCapabilityRuntime defense 8: maxMemoryMb OOM terminates in isolation without crashing host', async () => {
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

  // Verify host process remains healthy and subsequent valid transforms succeed
  const followUp = await executeIsolatedTransform<{ alive: boolean }>({
    sourceCode: `(state) => ({ alive: true })`,
    state: { alive: false },
    params: {},
  });
  assert.deepEqual(followUp.nextState, { alive: true });
});

test('ZeroCapabilityRuntime defense 9: forbids non-deterministic APIs (Math.random, Date.now, new Date, Date()) for 100% deterministic replay', async () => {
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

test('ZeroCapabilityRuntime defense 10: built-in deterministic structuredClone works and cannot escape via constructor.constructor', async () => {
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
