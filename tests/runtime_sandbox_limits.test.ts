import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RuntimeSecurityError, executeIsolatedTransform } from '../src/kernel/runtime.ts';

const MB = 1024 * 1024;
const MODES = ['worker', 'vm_fallback'] as const;

function run(mode: (typeof MODES)[number], sourceCode: string) {
  return executeIsolatedTransform<Record<string, unknown>>({
    sourceCode,
    state: {},
    params: {},
    limits: {
      timeoutMs: 5000,
      ...(mode === 'vm_fallback' ? { fallbackMode: 'vm_isolated_fallback' as const } : {}),
    },
    simulateOuterBlocksWorker: mode === 'vm_fallback',
  });
}

const hasCode = (code: string) => (err: unknown) =>
  err instanceof RuntimeSecurityError && err.code === code;

// 每一項都企圖在 128 MB 上限下取得遠超過上限的二進位記憶體
const OVERSIZED: Record<string, string> = {
  'typed array 1 GB': `new Uint8Array(1024 * ${MB}).fill(1)`,
  'ArrayBuffer 1 GB': `new ArrayBuffer(1024 * ${MB})`,
  'SharedArrayBuffer 1 GB': `new SharedArrayBuffer(1024 * ${MB})`,
  'Float64Array 1 GB': `new Float64Array(128 * ${MB})`,
  'cumulative 16 MB chunks': `{ const k = []; for (let i = 0; i < 64; i++) k.push(new Uint8Array(16 * ${MB})); }`,
  'from array-like': `Uint8Array.from({ length: 1024 * ${MB} })`,
  'construct from array-like': `new Uint8Array({ length: 1024 * ${MB} })`,
  'construct from infinite iterable': `new Float64Array({ [Symbol.iterator]: () => ({ next: () => ({ value: 1, done: false }) }) })`,
  'widening copy': `new Float64Array(new Uint8Array(32 * ${MB}))`,
  'typed slice loop': `{ const a = new Uint8Array(40 * ${MB}); const k = []; for (let i = 0; i < 20; i++) k.push(a.slice()); }`,
  'slice with constructor hidden': `{ const a = new Uint8Array(40 * ${MB}); a.constructor = undefined; const k = []; for (let i = 0; i < 20; i++) k.push(a.slice()); }`,
  'byteLength spoofed': `{ const a = new Uint8Array(40 * ${MB}); a.constructor = undefined; Object.defineProperty(a, 'length', { value: 0 }); const k = []; for (let i = 0; i < 20; i++) k.push(a.slice()); }`,
  'toReversed loop': `{ const a = new Uint8Array(40 * ${MB}); const k = []; for (let i = 0; i < 20; i++) k.push(a.toReversed()); }`,
  'buffer slice loop': `{ const a = new ArrayBuffer(40 * ${MB}); const k = []; for (let i = 0; i < 20; i++) k.push(a.slice(0)); }`,
  'transfer grows': `new ArrayBuffer(8).transfer(1024 * ${MB})`,
  'resizable grows': `new ArrayBuffer(8, { maxByteLength: 1024 * ${MB} }).resize(1024 * ${MB})`,
  'structuredClone loop': `{ const a = new Uint8Array(40 * ${MB}); const k = []; for (let i = 0; i < 20; i++) k.push(structuredClone(a)); }`,
  'prototype constructor': `new (Object.getPrototypeOf(new Uint8Array(1)).constructor)(1024 * ${MB})`,
  'subclass': `{ class Big extends Uint8Array {} new Big(1024 * ${MB}); }`,
  'WebAssembly.Memory': `new WebAssembly.Memory({ initial: 16384 })`,
};

for (const mode of MODES) {
  test(`二進位緩衝區超過 maxMemoryMb 必須被拒絕（${mode}）`, async () => {
    for (const [name, expr] of Object.entries(OVERSIZED)) {
      const body = expr.startsWith('{') ? expr : `{ ${expr}; }`;
      await assert.rejects(
        run(mode, `(state) => { ${body} return { done: true }; }`),
        hasCode('RUNTIME_MEMORY_LIMIT_EXCEEDED'),
        name,
      );
    }
  });

  test(`10 MB 與一般 typed array 用法照常運作（${mode}）`, async () => {
    const res = await run(
      mode,
      `() => {
        const a = new Uint8Array(10 * ${MB}).fill(1);
        const copy = a.slice();
        const f = Float64Array.from([1, 2, 3], (v) => v * 2);
        const g = new Int16Array(new Set([4, 5]));
        const view = new Uint8Array(new ArrayBuffer(8), 2, 4);
        class Named extends Uint8Array {}
        return {
          bytes: copy.length + copy[0],
          f: Array.from(f),
          g: Array.from(g),
          of: Array.from(BigInt64Array.of(7n), String),
          view: view.length,
          isInstance: a instanceof Uint8Array && a.constructor === Uint8Array,
          subclass: new Named(3) instanceof Named,
          clone: structuredClone(f)[2],
        };
      }`,
    );
    assert.deepEqual(res.nextState, {
      bytes: 10 * MB + 1,
      f: [2, 4, 6],
      g: [4, 5],
      of: ['7'],
      view: 4,
      isInstance: true,
      subclass: true,
      clone: 6,
    });
  });

  test(`名為 import 的方法是合法寫法（${mode}）`, async () => {
    for (const source of [
      `() => { const o = { import(x) { return x + 1; } }; return { n: o.import(1) }; }`,
      `() => { const o = { n: 1, import: (x) => x }; return { n: o?.import(1) + 1 }; }`,
      `() => { class C { static import(x) { return x + 1; } } return { n: C.import(1) }; }`,
      `() => { const o = { a: 0, /* c */ import /* d */ (x) { return x + 1; } }; return { n: o . import(1) }; }`,
    ]) {
      assert.deepEqual((await run(mode, source)).nextState, { n: 2 }, source);
    }
  });
}

test('動態 import() 與 import.meta 仍被拒絕，藏在註解、正則、HTML 註解後也一樣', async () => {
  for (const source of [
    `(s) => { import('node:fs'); return s; }`,
    `(s) => { import/**/('node:fs'); return s; }`,
    `(s) => { import\n// c\n('node:fs'); return s; }`,
    `(s) => { const r = /"/; import('node:fs'); return s; }`,
    `(s) => { if (s) /'/.test('a'); import('node:fs'); return s; }`,
    `(s) => { {} /\`/.test('a'); import('node:fs'); return s; }`,
    `(s) => { const a = 1; a\n<!-- '\nimport('node:fs'); return s; }`,
    `(s) => { a\n--> '\nimport('node:fs'); return s; }`,
    `(s) => { \`\${import('node:fs')}\`; return s; }`,
    `(s) => { const o = { import(x) { return x; } }; import('node:fs'); return s; }`,
    `(s) => { import('node:fs')\n{ } return s; }`,
    `(s) => ({ ...s, u: import.meta })`,
    `1); import('node:fs'); (1`,
    `(s) => { <!-- '\n const f = async () => 1; return s; }`,
  ]) {
    await assert.rejects(
      run('worker', source),
      hasCode('RUNTIME_NONDETERMINISTIC_API'),
      source,
    );
  }
});
