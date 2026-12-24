#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// ============================================================================
// State-Loop 零依賴 dist/*.mjs 建構腳本（Node >= 24 內建 stripTypeScriptTypes）
// 解決 Node.js 24 拒絕執行 node_modules/ 內 .ts 檔（ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING），
// 同時讓發佈至 npm 的純 .mjs 套件相容 Node >= 22.12 LTS 與 Node 24+，維持 devDependencies: {}。
// ============================================================================

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIR = join(ROOT_DIR, 'dist');
const SOURCE_DIRS = ['src', 'generated'];
const EXECUTABLE_ENTRIES = new Set([
  'src/cli.ts',
  'src/mcp/cli.ts',
  'src/runner/cli.ts',
]);
const BIN_SHEBANG_ENTRIES = new Set([
  'src/cli.ts',
  'src/mcp/cli.ts',
]);

function collectTsFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const results: string[] = [];
  const walk = (cur: string): void => {
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      const full = join(cur, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && ent.name.endsWith('.ts') && !ent.name.endsWith('.test.ts') && !ent.name.endsWith('.d.ts')) {
        results.push(full);
      }
    }
  };
  walk(dir);
  results.sort();
  return results;
}

/** 將相對路徑的 .ts 模組引用改寫為 .mjs（涵蓋 static import/export 與 dynamic import） */
function rewriteRelativeTsSpecifiers(jsCode: string): string {
  return jsCode
    .replace(/(from\s+['"])(\.\.?\/[^'"]+)\.ts(['"])/g, '$1$2.mjs$3')
    .replace(/(import\s*\(\s*['"])(\.\.?\/[^'"]+)\.ts(['"]\s*\))/g, '$1$2.mjs$3')
    .replace(/(export\s+\*\s+from\s+['"])(\.\.?\/[^'"]+)\.ts(['"])/g, '$1$2.mjs$3');
}

function build(): void {
  if (typeof stripTypeScriptTypes !== 'function') {
    throw new Error('建構 dist/*.mjs 需要 Node.js >= 24（內建 node:module stripTypeScriptTypes）');
  }

  rmSync(DIST_DIR, { recursive: true, force: true });
  mkdirSync(DIST_DIR, { recursive: true });

  const allFiles: string[] = [];
  for (const dirName of SOURCE_DIRS) {
    allFiles.push(...collectTsFiles(join(ROOT_DIR, dirName)));
  }

  let builtCount = 0;
  for (const absSrc of allFiles) {
    const relPosix = relative(ROOT_DIR, absSrc).replace(/\\/g, '/');
    const rawTs = readFileSync(absSrc, 'utf8');

    // 保留開頭 shebang 並一律正規化為 Unix LF（\n），避免在 Windows 打包後於 Linux/macOS 出現 env: 'node\r' 錯誤
    let shebang = '';
    let bodyTs = rawTs;
    if (bodyTs.startsWith('#!')) {
      const nl = bodyTs.indexOf('\n');
      shebang = (nl === -1 ? `${bodyTs}\n` : bodyTs.slice(0, nl + 1)).replace(/\r\n?/g, '\n');
      bodyTs = nl === -1 ? '' : bodyTs.slice(nl + 1);
    }

    const stripped = stripTypeScriptTypes(bodyTs, { mode: 'transform' });
    const rewritten = rewriteRelativeTsSpecifiers(stripped).replace(/\r\n?/g, '\n');
    const finalCode = `${shebang}${rewritten}`;

    if (BIN_SHEBANG_ENTRIES.has(relPosix) && !finalCode.startsWith('#!/usr/bin/env node\n')) {
      throw new Error(`CLI binary ${relPosix} must start with Unix LF shebang "#!/usr/bin/env node\\n"`);
    }

    const outRel = relPosix.replace(/\.ts$/, '.mjs');
    const outPath = join(DIST_DIR, outRel);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, finalCode, 'utf8');

    if (EXECUTABLE_ENTRIES.has(relPosix)) {
      try {
        chmodSync(outPath, 0o755);
      } catch {
        // Windows chmod is best-effort
      }
    }
    builtCount += 1;
  }

  // 輸出核心子切面輕量 TypeScript 宣告提示檔（零依賴支援 IDE 自動補全）
  const dtsEntries: Array<{ file: string; content: string }> = [
    {
      file: 'src/entries/core.d.ts',
      content: `export * from '../../../src/entries/core.ts';\n`,
    },
    {
      file: 'src/entries/firewall.d.ts',
      content: `export * from '../../../src/entries/firewall.ts';\n`,
    },
    {
      file: 'src/entries/mcp.d.ts',
      content: `export * from '../../../src/entries/mcp.ts';\n`,
    },
    {
      file: 'src/entries/alang.d.ts',
      content: `export * from '../../../src/entries/alang.ts';\n`,
    },
    {
      file: 'src/entries/evolution.d.ts',
      content: `export * from '../../../src/entries/evolution.ts';\n`,
    },
    {
      file: 'src/entries/runner.d.ts',
      content: `export * from '../../../src/entries/runner.ts';\n`,
    },
    {
      file: 'src/entries/legacy.d.ts',
      content: `export * from '../../../src/entries/legacy.ts';\n`,
    },
    {
      file: 'src/index.d.ts',
      content: `export * from '../../src/index.ts';\n`,
    },
  ];
  for (const item of dtsEntries) {
    const p = join(DIST_DIR, item.file);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, item.content, 'utf8');
  }

  console.log(`Built ${builtCount} zero-dependency ESM modules into dist/ (Node >= 22.12 compatible).`);
}

build();
