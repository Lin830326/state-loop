/**
 * scripts/build-dist.ts 的 .d.ts 是手寫字串：以文字比對成員名稱，讓它跟不上原始碼時立刻失敗。
 *   - interface（選項／結果型別）：成員必須與原始碼完全一致
 *   - class：不得宣告原始碼沒有的成員；例外類別的公開欄位必須齊全
 * 依賴專案的兩空格縮排慣例，不需要 TypeScript 編譯器，也不需要先 build。
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';

const ROOT = resolve(import.meta.dirname, '..');

interface Declaration {
  kind: 'interface' | 'class';
  bases: string[];
  members: Set<string>;
  /** class 的公開資料欄位（不含方法） */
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

test('解析器確實讀到兩邊的宣告', () => {
  assert.ok(hand.size > 30, `手寫宣告只解析到 ${hand.size} 個`);
  assert.ok(resolved(real, 'GuardToolOptions', 'members').includes('reconcileTimeoutMs'));
  assert.ok(resolved(hand, 'GuardToolOptions', 'members').includes('name'));
});

test('手寫 .d.ts 的 interface 成員與原始碼一致', () => {
  const diffs: string[] = [];
  for (const [name, d] of hand) {
    if (d.kind !== 'interface' || real.get(name)?.kind !== 'interface') continue;
    const a = resolved(hand, name, 'members');
    const b = resolved(real, name, 'members');
    const missing = b.filter((m) => !a.includes(m));
    const invented = a.filter((m) => !b.includes(m));
    if (missing.length || invented.length) diffs.push(`${name} 缺少[${missing}] 多出[${invented}]`);
  }
  assert.deepEqual(diffs, []);
});

test('手寫 .d.ts 的 class 不宣告不存在的成員，例外類別的欄位齊全', () => {
  const diffs: string[] = [];
  for (const [name, d] of hand) {
    if (d.kind !== 'class' || real.get(name)?.kind !== 'class') continue;
    const invented = resolved(hand, name, 'members').filter((m) => !resolved(real, name, 'members').includes(m));
    if (invented.length) diffs.push(`${name} 多出[${invented}]`);
    if (!name.endsWith('Error')) continue;
    const missing = resolved(real, name, 'fields').filter((m) => !resolved(hand, name, 'members').includes(m));
    if (missing.length) diffs.push(`${name} 缺少[${missing}]`);
  }
  assert.deepEqual(diffs, []);
});
