import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import vm from 'node:vm';
import { RuntimeSecurityError, executeIsolatedTransform } from '../src/kernel/runtime.ts';
import { executeTransformWithSSIWitness } from '../src/kernel/ssi-runtime.ts';
import { createTransformRunnerServer } from '../src/runner/server.ts';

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

// ---------------------------------------------------------------------------
// 輸入與輸出上限一致：收得下、寫得出的狀態，下一次轉換一定讀得到
// ---------------------------------------------------------------------------

type State = Record<string, unknown>;

function transform(
  sourceCode: string,
  state: unknown,
  extra: { params?: State; limits?: Record<string, unknown>; mode?: (typeof MODES)[number] } = {},
) {
  return executeIsolatedTransform<State>({
    sourceCode,
    state: state as State,
    params: extra.params ?? {},
    limits: {
      timeoutMs: 20_000,
      ...(extra.mode === 'vm_fallback' ? { fallbackMode: 'vm_isolated_fallback' as const } : {}),
      ...extra.limits,
    },
    simulateOuterBlocksWorker: extra.mode === 'vm_fallback',
  });
}

const MERGE = '(s, p) => ({ ...structuredClone(s), ...structuredClone(p.__patch) })';

test('寫得出的狀態下一次一定讀得到：9 MB ASCII 摻一個中文字', async () => {
  const first = await transform(`(s) => ({ ...s, blob: 'x'.repeat(${9 * MB}) })`, { rows: [], note: '中' });
  const patched = await transform(MERGE, first.nextState, { params: { __patch: { n: 1 } } });
  assert.equal(patched.nextState.n, 1);
  const shrunk = await transform(`(s) => ({ note: 'ok' })`, patched.nextState);
  assert.deepEqual(shrunk.nextState, { note: 'ok' });
});

test('長陣列不因索引鍵被多算：160 萬個數字（3.2 MB JSON）可寫可讀', async () => {
  for (const mode of MODES) {
    const made = await transform('() => ({ a: new Array(1600000).fill(0) })', {}, { mode });
    const again = await transform('(s) => ({ ...s, n: 1 })', made.nextState, { mode });
    assert.equal((again.nextState.a as number[]).length, 1_600_000);
  }
});

test('接近上限的狀態加上 params，以預設限制可以讀寫', async () => {
  const shapes: Record<string, unknown> = {
    ascii: 'x'.repeat(10 * MB - 64),
    cjk: '中'.repeat(Math.floor((10 * MB - 64) / 3)),
    zeros: new Array(5_200_000).fill(0),
    emptyObjects: Array.from({ length: 3_400_000 }, () => ({})),
    smallObjects: Array.from({ length: 1_300_000 }, () => ({ a: 1 })),
    uniqueKeys: Array.from({ length: 600_000 }, (_, i) => ({ [`p${i.toString(36)}`]: 1 })),
  };
  for (const [name, value] of Object.entries(shapes)) {
    const res = await transform(MERGE, { a: value }, { params: { __patch: { n: 1 } }, limits: { timeoutMs: 60_000 } });
    assert.equal(res.nextState.n, 1, name);
  }
});

test('記憶體吃重的狀態不會中止行程（子行程、maxMemoryMb 256）', async () => {
  const runtimeUrl = pathToFileURL(resolve(import.meta.dirname, '../src/kernel/runtime.ts')).href;
  const script = `
    const { executeIsolatedTransform } = await import(${JSON.stringify(runtimeUrl)});
    const state = { a: Array.from({ length: 3400000 }, () => ({})) };
    const res = await executeIsolatedTransform({
      sourceCode: '(s) => ({ ...structuredClone(s), n: 1 })',
      state, params: {}, limits: { maxMemoryMb: 256, timeoutMs: 60000 },
    });
    console.log('done', res.nextState.n);`;
  const { stdout } = await promisify(execFile)(process.execPath, ['--no-warnings', '--input-type=module', '-e', script]);
  assert.match(stdout, /done 1/);
});

test('重複的長鍵名、空字串與每次讀取都不同的屬性不會中止行程（子行程）', async () => {
  const url = (file: string): string => pathToFileURL(resolve(import.meta.dirname, '../src/kernel', file)).href;
  const script = `
    const { executeIsolatedTransform } = await import(${JSON.stringify(url('runtime.ts'))});
    const { executeTransformWithSSIWitness } = await import(${JSON.stringify(url('ssi-runtime.ts'))});
    for (const sourceCode of [
      "(s) => { const o = { ['k'.repeat(1000000)]: 1 }; return { a: new Array(500).fill(o) }; }",
      "(s) => { const a = new Array(3000).fill(''); return { a: new Array(30000).fill(a) }; }",
      "(s) => { let n = 0; return { get x() { n += 1; return n < 2 ? 'a' : 'a'.repeat(5e8); } }; }",
    ]) {
      const input = { sourceCode, state: { n: 0 }, params: {}, limits: { timeoutMs: 20000 } };
      const vmLimits = { ...input.limits, fallbackMode: 'vm_isolated_fallback' };
      for (const run of [
        () => executeIsolatedTransform(input),
        () => executeIsolatedTransform({ ...input, limits: vmLimits, simulateOuterBlocksWorker: true }),
        () => executeTransformWithSSIWitness(input),
      ]) console.log(await run().then((r) => JSON.stringify(r.nextState ?? r.output), (e) => e.code));
    }`;
  const { stdout } = await promisify(execFile)(process.execPath, ['--no-warnings', '--input-type=module', '-e', script]);
  assert.deepEqual(stdout.trim().split(/\r?\n/), [
    ...Array(6).fill('RUNTIME_OUTPUT_LIMIT_EXCEEDED'),
    ...Array(3).fill('{"x":"a"}'),
  ]);
});

test('跳脫後放大的字串只回錯誤，行程不中止', async () => {
  await assert.rejects(
    transform(`() => ({ b: '\\u0001'.repeat(${10 * MB - 100}) })`, {}),
    hasCode('RUNTIME_OUTPUT_LIMIT_EXCEEDED'),
  );
});

test('超過輸出上限的舊狀態：能縮小它的轉換照常執行，其他錯誤訊息指出出路', async () => {
  const state = { big: 'x'.repeat(12 * MB), keep: 1 };
  assert.deepEqual((await transform('(s) => ({ keep: s.keep })', state)).nextState, { keep: 1 });
  await assert.rejects(transform('(s) => ({ ...s, n: 1 })', state), (err: unknown) => {
    assert.ok(hasCode('RUNTIME_OUTPUT_LIMIT_EXCEEDED')(err));
    assert.match((err as Error).message, /sl_undo/);
    return true;
  });
  await assert.rejects(transform('(s) => ({})', { big: 'x'.repeat(41 * MB) }), (err: unknown) => {
    assert.ok(hasCode('RUNTIME_INPUT_LIMIT_EXCEEDED')(err));
    assert.match((err as Error).message, /sl_undo/);
    return true;
  });
});

test('輸出深度上限與輸入相同，不會寫出讀不回來的狀態', async () => {
  const nest = (levels: number) => `() => { let v = { leaf: 1 }; for (let i = 0; i < ${levels}; i++) v = { n: v }; return v; }`;
  for (const mode of MODES) {
    const ok = await transform(nest(128), {}, { mode });
    await transform('(s) => s', ok.nextState, { mode });
    await assert.rejects(transform(nest(129), {}, { mode }), hasCode('RUNTIME_OUTPUT_LIMIT_EXCEEDED'), mode);
  }
});

test('SSI 轉換用同一套上限：接近上限的狀態可讀寫', async () => {
  const res = await executeTransformWithSSIWitness<State>({
    sourceCode: '(s) => ({ ...s, n: 1 })',
    state: { note: '中', a: new Array(1_600_000).fill(0), blob: 'x'.repeat(6 * MB) },
    params: {},
    limits: { timeoutMs: 60_000 },
  });
  assert.equal(res.output.n, 1);
});

// 固定種子的隨機值：輸出預算不得高於真正的 JSON 長度
function randomLiteral(rand: () => number, depth: number): string {
  const pick = <T>(list: T[]): T => list[Math.floor(rand() * list.length)]!;
  const scalar = () => pick([
    '0', '7', '-1.5', 'NaN', 'true', 'null', "''", "'abc'", "'中文'", "'\\u0001\\n\"'", 'undefined',
    '(() => 1)', "Symbol('s')", "new String('boxed')", "({ toJSON() { return 'j'; } })", "({ toJSON() {} })", 'new Array(300).fill(0)', '({ omitted_property_with_a_long_name: undefined })',
  ]);
  if (depth <= 0 || rand() < 0.35) return scalar();
  const items = Array.from({ length: Math.floor(rand() * 6) }, () => randomLiteral(rand, depth - 1));
  if (rand() < 0.5) return `[${items.join(',')}${rand() < 0.2 ? ',,' : ''}]`;
  return `({${items.map((v, i) => `${pick(['', 'k', 'long_key_name_', '鍵'])}${i}: ${v}`).join(',')}})`;
}

test('特殊物件的輸出和 JSON.stringify 相同，原始 JSON 計入上限', async () => {
  for (const literal of [
    "({ a: Object.assign(() => 1, { toJSON: () => 5 }), b: 1 })",
    "({ a: JSON.rawJSON('12345678901234567890') })",
    '({ a: Object.create(String.prototype), b: 1 })',
    '({ a: String.prototype })',
    "({ a: new Proxy(new String('x'), {}) })",
    '({ a: Object.setPrototypeOf(new Number(3), Object.prototype) })',
    "({ a: Object.assign(Object.setPrototypeOf(new Number(3), Object.prototype), { [Symbol.toStringTag]: 'Object' }) })",
    "({ a: { x: 1, get [Symbol.toStringTag]() { throw new Error('tag'); } } })",
    '({ d: new Set(), a: [{ length: 2, w: 1 }, new String("ab")] })',
  ]) {
    if (literal.includes('rawJSON') && !('rawJSON' in JSON)) continue;
    const expected = JSON.stringify(JSON.parse(JSON.stringify(vm.runInNewContext(literal))));
    for (const mode of MODES) assert.equal(JSON.stringify((await transform(`() => ${literal}`, {}, { mode })).nextState), expected, literal);
  }
  const tampered = `() => {
    Object.defineProperty(Array.prototype, '0', { configurable: true, set() {}, get: () => 'inherited' });
    const x = [,]; Object.defineProperty(x, '0', { value: 1, enumerable: true }); return { a: x };
  }`;
  assert.deepEqual((await transform(tampered, {})).nextState, { a: [1] });
  if (!('rawJSON' in JSON)) return;
  await assert.rejects(
    transform(`() => { const r = JSON.rawJSON('"' + 'a'.repeat(1000000) + '"'); return { a: new Array(1000).fill(r) }; }`, {}),
    hasCode('RUNTIME_OUTPUT_LIMIT_EXCEEDED'),
  );
});

test('物件有 length 欄位時，序列化不會比其他欄位名稱慢很多', async () => {
  const objects = (key: string) => `() => ({ a: Array.from({ length: 150000 }, (_, i) => ({ ${key}: i, w: 1 })) })`;
  const best = async (key: string) => {
    let ms = Infinity;
    for (let i = 0; i < 3; i += 1) ms = Math.min(ms, (await transform(objects(key), {}, { limits: { timeoutMs: 10_000 } })).durationMs);
    return ms;
  };
  const [other, length] = [await best('size'), await best('length')];
  assert.ok(length < other * 3 + 50, `length ${length}ms，其他欄位 ${other}ms`);
});

test('輸出預算性質測試：上限等於實際 JSON 位元組數時一定通過', async () => {
  let seed = 20260101;
  const rand = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  for (let round = 0; round < 150; round += 1) {
    const items = Array.from({ length: 1 + Math.floor(rand() * 8) }, () => randomLiteral(rand, 4));
    const literal = `({ a: [${items.join(',')}], b: ${randomLiteral(rand, 3)}, pad: 0 })`;
    const expected = JSON.stringify(vm.runInNewContext(literal)) as string;
    const res = await transform(`() => ${literal}`, {}, {
      mode: round % 10 === 0 ? 'vm_fallback' : 'worker',
      limits: { maxOutputBytes: Buffer.byteLength(expected, 'utf8') },
    });
    assert.equal(JSON.stringify(res.nextState), expected, literal);
  }
});

test('Runner：回傳的狀態（深度 128、約 10 MB 且以 \\u 跳脫）可以原樣送回', async () => {
  const runner = createTransformRunnerServer({ maxTimeoutMs: 20_000 });
  await runner.start();
  try {
    let deep: unknown = { leaf: 1 };
    for (let i = 0; i < 127; i += 1) deep = { n: deep };
    const cjk = '中'.repeat(Math.floor((10 * MB - 4096) / 3));
    // Python 的 json.dumps 預設把非 ASCII 寫成 \uXXXX，請求體積約兩倍
    const body = JSON.stringify({
      sourceCode: '(s) => s', state: { deep, cjk }, params: {}, limits: { timeoutMs: 20_000 },
    }).replaceAll('中', '\\u4e2d');
    const res = await fetch(`${runner.address}/v1/execute`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
    });
    const data = (await res.json()) as { ok: boolean; error?: { code: string; message: string } };
    assert.equal(data.ok, true, JSON.stringify(data.error));
  } finally {
    await runner.stop();
  }
});
