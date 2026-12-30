/**
 * dist declarations come from two parts: interface / type are generated verbatim from source by scripts/dts-types.ts,
 * while class / function are hand-written strings in scripts/build-dist.ts. This test guards both with text checks (no compiler or prior build needed);
 * actual type assignability is checked in CI via `tsc -p typecheck` against typecheck/dist-parity.ts.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { exportedTypes, loadSources, renderTypesDts } from '../scripts/dts-types.ts';

const ROOT = resolve(import.meta.dirname, '..');

interface Declaration {
  kind: 'interface' | 'class';
  bases: string[];
  members: Set<string>;
  /** public data fields of a class (excluding methods) */
  fields: Set<string>;
}

function parse(code: string): Map<string, Declaration> {
  const out = new Map<string, Declaration>();
  const lines = code.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const head = /^(?:export\s+)?(?:declare\s+)?(?:abstract\s+)?(interface|class)\s+(\w+)/.exec(lines[i]!);
    if (!head) continue;
    let header = lines[i]!;
    while (!/\{\s*\}?\s*$/.test(header) && !/\{.*\}\s*$/.test(header)) header += `\n${lines[++i]}`;
    const body: string[] = [];
    const inline = /\{(.*)\}\s*$/.exec(header.split('\n').at(-1)!);
    if (inline) body.push(...inline[1]!.split(';').map((part) => `  ${part.trim()}`));
    else while (lines[i + 1] !== undefined && !lines[i + 1]!.startsWith('}')) body.push(lines[++i]!);
    const bases = [.../\bextends\s+(\w+)(?![^<]*>)/g[Symbol.matchAll](header.replace(/<[\s\S]*>/, ''))].map((m) => m[1]!);
    const members = new Set<string>();
    const fields = new Set<string>();
    for (const line of body) {
      const m = /^  (?! )((?:(?:public|private|protected|static|readonly|abstract|override|declare|async|get|set)\s+)*)\*?\s*([A-Za-z_$][\w$]*)\s*([?!]?)\s*([:(<=;]|$)/.exec(line);
      if (!m || /\b(private|protected|static)\b/.test(m[1]!) || m[2] === 'constructor') continue;
      members.add(m[2]!);
      if (m[4] !== '(' && m[4] !== '<') fields.add(m[2]!);
    }
    out.set(head[2]!, { kind: head[1] as Declaration['kind'], bases, members, fields });
  }
  return out;
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? sources(join(dir, entry.name)) : entry.name.endsWith('.ts') ? [join(dir, entry.name)] : [],
  );
}

function collect(codes: string[]): Map<string, Declaration> {
  const all = new Map<string, Declaration>();
  for (const code of codes) for (const [name, d] of parse(code)) all.set(name, d);
  return all;
}

function resolved(all: Map<string, Declaration>, name: string, key: 'members' | 'fields'): string[] {
  const d = all.get(name);
  if (!d) return [];
  return [...new Set([...d[key], ...d.bases.flatMap((base) => resolved(all, base, key))])].sort();
}

const buildScript = readFileSync(join(ROOT, 'scripts/build-dist.ts'), 'utf8');
const hand = collect([...buildScript.matchAll(/_DTS = `([\s\S]*?)(?<!\\)`;/g)].map((m) => m[1]!));
const real = collect([...sources(join(ROOT, 'src')), ...sources(join(ROOT, 'generated'))].map((f) => readFileSync(f, 'utf8')));

const sourceModules = loadSources(ROOT);
const typesDts = renderTypesDts(sourceModules, './index.js');
const fullExports = exportedTypes(sourceModules, 'src/index.ts');

test('parser reads declarations from both sides', () => {
  assert.ok(hand.size > 20, `hand-written declarations parsed only ${hand.size} entries`);
  assert.ok(resolved(real, 'GuardToolOptions', 'members').includes('reconcileTimeoutMs'));
  assert.ok(fullExports.size > 200, `source exported types parsed only ${fullExports.size} entries`);
});

test('hand-written declarations do not duplicate source interface/type definitions', () => {
  const declared = new Set([...sourceModules.values()].flatMap((m) => [...m.decls.keys()]));
  const duplicated = [...buildScript.matchAll(/^export (?:interface|type) (\w+)/gm)].map((m) => m[1]!)
    .filter((name) => declared.has(name));
  assert.deepEqual(duplicated, []);
});

test('generated type declarations include every exported type verbatim and do not depend on @types/node', () => {
  for (const name of fullExports.keys()) {
    assert.match(typesDts, new RegExp(`^export (?:interface|type) ${name}\\b`, 'm'), name);
  }
  const source = readFileSync(join(ROOT, 'src/kernel/types.ts'), 'utf8').replace(/\r\n/g, '\n');
  for (const name of ['EffectExtractor', 'AlangFlowPolicy']) {
    const text = fullExports.get(name)!.text;
    assert.ok(source.includes(text.slice(text.indexOf(name))), name);
    assert.ok(typesDts.includes(text.slice(text.indexOf(name))), name);
  }
  assert.doesNotMatch(typesDts, /from 'node:|import\(['"]/);
});

test('type parity file lists every exported option/result type and class', () => {
  const parity = readFileSync(join(ROOT, 'typecheck/dist-parity.ts'), 'utf8');
  const optionLike =
    /(Options|Result|Context|Policy|Request|Response|Report|Resolution|Limits|Config|Input|Decision|Receipt|Meta|Spec|Envelope|Handle|Bundle|Extractor)$|^KernelStore$/;
  const missing = [...fullExports.keys()].filter((n) => optionLike.test(n) && !parity.includes(`Diff<S.${n}`));
  const classes = [...sourceModules.values()].flatMap((m) => [...m.classes]).filter((n) => parity.includes(n) === false
    && new RegExp(`export (declare )?class ${n}\\b`).test(buildScript));
  assert.deepEqual([...missing, ...classes], []);
});

test('hand-written .d.ts classes declare no invented members and error classes include all fields', () => {
  const diffs: string[] = [];
  for (const [name, d] of hand) {
    if (d.kind !== 'class' || real.get(name)?.kind !== 'class') continue;
    const invented = resolved(hand, name, 'members').filter((m) => !resolved(real, name, 'members').includes(m));
    if (invented.length) diffs.push(`${name} extra[${invented}]`);
    if (!name.endsWith('Error')) continue;
    const missing = resolved(real, name, 'fields').filter((m) => !resolved(hand, name, 'members').includes(m));
    if (missing.length) diffs.push(`${name} missing[${missing}]`);
  }
  assert.deepEqual(diffs, []);
});
