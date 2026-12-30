/**
 * Copies interface/type declarations verbatim from source into dist/src/types.d.ts instead of maintaining a second hand-written copy.
 * Class, function, and const declarations remain hand-written in build-dist.ts.
 * Uses pure lexical scanning (zero dependencies): blanks strings/comments, balances brackets, and ends type aliases at top-level semicolons.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve } from 'node:path';

export interface SourceDeclaration {
  name: string;
  kind: 'interface' | 'type';
  file: string;
  exported: boolean;
  /** Without export/declare prefix; includes immediately preceding JSDoc. */
  text: string;
}

interface SourceModule {
  decls: Map<string, SourceDeclaration>;
  classes: Set<string>;
  /** Local name -> source module and original name; file is null for node: modules. */
  imports: Map<string, { file: string | null; name: string }>;
  reexports: Array<{ file: string; names: string[] | '*' }>;
}

/** Replace comment and string contents with spaces (preserving length) for safe bracket matching and keyword lookup. */
export function blankLiterals(code: string): string {
  return code.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`/g, (m) =>
    m.replace(/[^\n]/g, ' '),
  );
}

function declarationEnd(skeleton: string, from: number, kind: 'interface' | 'type'): number {
  let depth = 0;
  let angle = 0;
  let inBody = false;
  for (let i = from; i < skeleton.length; i += 1) {
    const ch = skeleton[i]!;
    if (ch === '<') angle += 1;
    else if (ch === '>' && skeleton[i - 1] !== '=') angle -= 1;
    else if (ch === '{' || ch === '(' || ch === '[') {
      if (kind === 'interface' && ch === '{' && depth === 0 && angle === 0) inBody = true;
      depth += 1;
    } else if (ch === '}' || ch === ')' || ch === ']') {
      depth -= 1;
      if (inBody && depth === 0) return i + 1;
    } else if (kind === 'type' && ch === ';' && depth === 0) return i + 1;
  }
  throw new Error(`Unable to determine end of ${kind} declaration (offset ${from})`);
}

export function parseModule(code: string, file: string, resolveSpecifier: (spec: string) => string | null): SourceModule {
  const mod: SourceModule = { decls: new Map(), classes: new Set(), imports: new Map(), reexports: [] };
  // Source files contain regex literals, so blanking the whole file can misalign; declarations start at line start, so blank only the slice after the declaration.
  for (const m of code.matchAll(/^(export\s+)?(?:declare\s+)?(interface|type)\s+([A-Za-z_$][\w$]*)\s*(?=[<={]|extends\b)/gm)) {
    const kind = m[2] as 'interface' | 'type';
    let start = m.index;
    const doc = /\/\*\*(?:(?!\*\/)[\s\S])*\*\/[ \t]*\r?\n$/.exec(code.slice(0, start));
    if (doc) start = doc.index;
    const end = m.index + declarationEnd(blankLiterals(code.slice(m.index)), 0, kind);
    const text = (code.slice(start, m.index) + code.slice(m.index + (m[1]?.length ?? 0), end))
      .replace(/\r\n/g, '\n')
      .replace(/^((?:\/\*\*[\s\S]*?\*\/\n)?)declare\s+/, '$1');
    mod.decls.set(m[3]!, { name: m[3]!, kind, file, exported: Boolean(m[1]), text });
  }
  for (const m of code.matchAll(/^(?:export\s+)?(?:declare\s+)?(?:abstract\s+)?class\s+(\w+)/gm)) mod.classes.add(m[1]!);
  // Module specifiers live inside string literals, so match against the raw source.
  for (const m of code.matchAll(/^(import|export)\s+(?:type\s+)?(\*(?:\s+as\s+\w+)?|\{[^}]*\})\s+from\s+['"]([^'"]+)['"]/gm)) {
    const target = resolveSpecifier(m[3]!);
    const names = m[2]!.startsWith('{')
      ? m[2]!.slice(1, -1).replace(/\/\/[^\n]*/g, '').split(',').map((n) => n.trim().replace(/^type\s+/, '')).filter(Boolean)
      : null;
    if (m[1] === 'export') {
      if (target) mod.reexports.push({ file: target, names: names ? names.map((n) => n.split(/\s+as\s+/)[0]!) : '*' });
    } else if (names) {
      for (const n of names) {
        const [original, local] = n.split(/\s+as\s+/);
        mod.imports.set(local ?? original!, { file: target, name: original! });
      }
    }
  }
  return mod;
}

export function loadSources(root: string, dirs: readonly string[] = ['src', 'generated']): Map<string, SourceModule> {
  const out = new Map<string, SourceModule>();
  const toKey = (abs: string): string => relative(root, abs).replaceAll('\\', '/');
  for (const dir of dirs) {
    if (!existsSync(join(root, dir))) continue;
    for (const entry of readdirSync(join(root, dir), { recursive: true, encoding: 'utf8' })) {
      if (!entry.endsWith('.ts') || entry.endsWith('.test.ts') || entry.endsWith('.d.ts')) continue;
      const abs = join(root, dir, entry);
      out.set(
        toKey(abs),
        parseModule(readFileSync(abs, 'utf8'), toKey(abs), (spec) =>
          spec.startsWith('.') ? toKey(resolve(dirname(abs), spec)) : null,
        ),
      );
    }
  }
  return out;
}

/** Interface/type names exported by a module (including re-exports). */
export function exportedTypes(
  sources: Map<string, SourceModule>,
  file: string,
  seen = new Set<string>(),
): Map<string, SourceDeclaration> {
  const out = new Map<string, SourceDeclaration>();
  const mod = sources.get(file);
  if (!mod || seen.has(file)) return out;
  seen.add(file);
  for (const d of mod.decls.values()) if (d.exported) out.set(d.name, d);
  for (const r of mod.reexports) {
    for (const [name, d] of exportedTypes(sources, r.file, new Set(seen))) {
      if (r.names === '*' || r.names.includes(name)) out.set(name, d);
    }
  }
  return out;
}

/**
 * Generate types.d.ts: all public types plus any unexported types they reference.
 * Referenced classes are imported from classHome.
 */
export function renderTypesDts(sources: Map<string, SourceModule>, classHome: string): string {
  const picked = new Map<string, SourceDeclaration>();
  const classes = new Set<string>();
  const nodeTypes = new Set<string>();
  const queue: SourceDeclaration[] = [];
  const pick = (d: SourceDeclaration): void => {
    const prev = picked.get(d.name);
    if (!prev) {
      picked.set(d.name, d);
      queue.push(d);
    } else if (prev.text !== d.text && prev.text.replace(/\/\*\*[\s\S]*?\*\//g, '') !== d.text.replace(/\/\*\*[\s\S]*?\*\//g, '')) {
      throw new Error(`Duplicate type "${d.name}" with differing definitions: ${prev.file}, ${d.file}`);
    }
  };
  for (const mod of sources.values()) for (const d of mod.decls.values()) if (d.exported) pick(d);

  const lookup = (file: string, name: string): void => {
    const mod = sources.get(file);
    if (!mod) return;
    const local = mod.decls.get(name);
    if (local) return pick(local);
    if (mod.classes.has(name)) return void classes.add(name);
    for (const r of mod.reexports) {
      if (r.names === '*' || r.names.includes(name)) lookup(r.file, name);
    }
  };
  const inline = /import\(\s*['"](\.{1,2}\/[^'"]+)\.ts['"]\s*\)\./g;
  while (queue.length > 0) {
    const d = queue.pop()!;
    const mod = sources.get(d.file)!;
    // Inline import('./x.ts').Name: all types live in the same file, so keep only the identifier.
    for (const m of d.text.matchAll(new RegExp(`${inline.source}(\\w+)`, 'g'))) {
      lookup(posix.join(posix.dirname(d.file), `${m[1]}.ts`), m[2]!);
    }
    for (const id of new Set(blankLiterals(d.text).match(/(?<![.\w$])[A-Z][\w$]*/g))) {
      if (id === d.name) continue;
      const imported = mod.imports.get(id);
      if (imported) {
        if (imported.file === null) nodeTypes.add(id);
        else lookup(imported.file, imported.name);
      } else lookup(d.file, id);
    }
  }

  const sorted = [...picked.values()].sort((a, b) => a.file.localeCompare(b.file));
  return [
    '// Auto-generated verbatim from source by scripts/dts-types.ts. Do not edit manually.',
    classes.size > 0 ? `import type { ${[...classes].sort().join(', ')} } from '${classHome}';` : '',
    // dist declarations do not depend on @types/node: Node types are aliased to unknown for callers to narrow as needed.
    ...[...nodeTypes].sort().map((n) => `type ${n} = unknown;`),
    ...sorted.map((d) => d.text.replace(inline, '').replace(/^((?:\/\*\*[\s\S]*?\*\/\n)?)/, '$1export ')),
    '',
  ].join('\n\n');
}

/** Prepend type imports and re-exports before hand-written declarations. */
export function withSourceTypes(
  handWritten: string,
  typeNames: readonly string[],
  publicNames: readonly string[],
  specifier: string,
): string {
  const skeleton = blankLiterals(handWritten);
  // Keep hand-written value re-exports intact; import only the types actually referenced.
  const used = typeNames.filter((n) => new RegExp(`(?<![.\\w$])${n}(?![\\w$])`).test(skeleton));
  return [
    used.length > 0 ? `import type { ${used.join(', ')} } from '${specifier}';` : '',
    publicNames.length > 0 ? `export type { ${[...publicNames].sort().join(', ')} } from '${specifier}';` : '',
    handWritten,
  ].filter(Boolean).join('\n');
}
