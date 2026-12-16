import { existsSync } from 'node:fs';
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// ============================================================================
// State-Loop Apache 2.0 公開倉發佈前清查與乾淨匯出腳本（零外部依賴）
// 用法：
//   npm run oss:check                           # 掃描即將公開檔案是否含私有標記／本機路徑／機密
//   npm run oss:export -- ../state-loop-public  # 通過掃描後，匯出無私有歷史污染之乾淨 Apache 2.0 公開目錄
// ============================================================================

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** 私有商業備忘與本機暫存目錄（永遠不匯出至公開倉） */
const EXCLUDED_DIRS = new Set([
  '.git',
  'node_modules',
  '.state-loop',
  '.state-loop-tmp',
  'docs/decks',
  '.alang-cas/bus',
  'sdks/python/.venv',
  'sdks/python/dist',
  'sdks/python/build',
  'sdks/python/.pytest_cache',
  '__pycache__',
]);

const EXCLUDED_FILES = new Set([
  'docs/open-core-boundary.md',
]);

const BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.ico',
  '.webp',
  '.pptx',
  '.wasm',
  '.albc',
  '.pyc',
  '.pdf',
  '.m4a',
  '.mp3',
]);

const FORBIDDEN_FILE_EXTS = new Set(['.sqlite', '.sqlite-shm', '.sqlite-wal', '.db', '.pem', '.key']);

const SENSITIVE_PATTERNS: Array<{ id: string; label: string; regex: RegExp }> = [
  { id: 'PRIVATE_MARKER', label: '私有倉標記 (PRIVATE-ONLY)', regex: /PRIVATE-ONLY/ },
  {
    id: 'WINDOWS_USER_PATH',
    label: '本機 Windows 個人目錄路徑',
    regex: /[A-Za-z]:\\Users\\[^\\\s`"']+/i,
  },
  {
    id: 'WINDOWS_DRIVE_LOCAL_PATH',
    label: '本機 Windows 磁碟絕對路徑 (D:\\ 等)',
    regex: /\b[D-Z]:\\[^\s`"')>]+/,
  },
  {
    id: 'UNIX_HOME_PATH',
    label: '本機 macOS/Linux 個人目錄路徑',
    regex: /(?:^|[\s`"'(])(\/Users\/[A-Za-z0-9_.-]+\/|\/home\/[A-Za-z0-9_.-]+\/)/,
  },
  {
    id: 'SECRET_KEY_PATTERN',
    label: '疑似 API Key 或私鑰外洩',
    regex: /(sk-proj-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|ghp_[0-9A-Za-z]{25,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/,
  },
];

function toPosix(relPath: string): string {
  return relPath.replace(/\\/g, '/');
}

function isExcludedPath(relPosix: string, isDir: boolean): boolean {
  if (EXCLUDED_FILES.has(relPosix)) return true;
  if (EXCLUDED_DIRS.has(relPosix)) return true;
  const segments = relPosix.split('/');
  if (segments.includes('__pycache__') || segments.includes('node_modules')) return true;
  if (relPosix.startsWith('examples/pilots/') && relPosix.endsWith('/output')) return true;
  if (relPosix.includes('/output/') && relPosix.startsWith('examples/pilots/')) return true;
  if (!isDir) {
    const base = segments[segments.length - 1] ?? '';
    if (base === '.env' || base.startsWith('.env.')) return true;
    if (base.endsWith('.log')) return true;
  }
  return false;
}

async function collectPublicFiles(dir: string, baseRoot: string): Promise<{
  publicFiles: string[];
  excludedItems: string[];
}> {
  const publicFiles: string[] = [];
  const excludedItems: string[] = [];

  const walk = async (cur: string): Promise<void> => {
    const entries = await readdir(cur, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(cur, entry.name);
      const rel = toPosix(relative(baseRoot, full));
      if (isExcludedPath(rel, entry.isDirectory())) {
        excludedItems.push(rel);
        continue;
      }
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        publicFiles.push(rel);
      }
    }
  };

  await walk(dir);
  publicFiles.sort();
  excludedItems.sort();
  return { publicFiles, excludedItems };
}

interface PreflightViolation {
  file: string;
  rule: string;
  detail: string;
}

async function runPreflight(): Promise<{
  ok: boolean;
  publicFiles: string[];
  excludedItems: string[];
  violations: PreflightViolation[];
}> {
  const violations: PreflightViolation[] = [];

  // 1. 必備開源合規檔案檢核
  for (const requiredFile of ['LICENSE', 'NOTICE', 'SECURITY.md', 'CONTRIBUTING.md', 'README.md', 'package.json']) {
    if (!existsSync(join(ROOT_DIR, requiredFile))) {
      violations.push({
        file: requiredFile,
        rule: 'MISSING_REQUIRED_FILE',
        detail: `缺少公開倉必備檔案 ${requiredFile}`,
      });
    }
  }

  if (existsSync(join(ROOT_DIR, 'LICENSE'))) {
    const licText = await readFile(join(ROOT_DIR, 'LICENSE'), 'utf8');
    if (!licText.includes('Apache License') || !licText.includes('Version 2.0')) {
      violations.push({
        file: 'LICENSE',
        rule: 'INVALID_LICENSE',
        detail: 'LICENSE 檔案未包含標準 Apache License Version 2.0 全文',
      });
    }
  }

  if (existsSync(join(ROOT_DIR, 'package.json'))) {
    const pkg = JSON.parse(await readFile(join(ROOT_DIR, 'package.json'), 'utf8')) as {
      license?: string;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      bin?: Record<string, string>;
    };
    if (pkg.license !== 'Apache-2.0') {
      violations.push({
        file: 'package.json',
        rule: 'PACKAGE_LICENSE_MISMATCH',
        detail: `package.json license 應為 "Apache-2.0"（目前：${String(pkg.license)}）`,
      });
    }
    if (Object.keys(pkg.dependencies ?? {}).length > 0 || Object.keys(pkg.devDependencies ?? {}).length > 0) {
      violations.push({
        file: 'package.json',
        rule: 'NON_ZERO_DEPS',
        detail: '違反零外部 npm 依賴紅線（dependencies 與 devDependencies 必須為空）',
      });
    }
    for (const [binName, binTarget] of Object.entries(pkg.bin ?? {})) {
      if (!existsSync(resolve(ROOT_DIR, binTarget))) {
        violations.push({
          file: 'package.json',
          rule: 'BROKEN_BIN_ENTRY',
          detail: `bin.${binName} 指向不存在的檔案：${binTarget}`,
        });
      }
    }
  }

  // 2. 掃描所有候選公開檔案
  const { publicFiles, excludedItems } = await collectPublicFiles(ROOT_DIR, ROOT_DIR);

  for (const rel of publicFiles) {
    const ext = extname(rel).toLowerCase();
    if (FORBIDDEN_FILE_EXTS.has(ext)) {
      violations.push({
        file: rel,
        rule: 'FORBIDDEN_ARTIFACT_EXT',
        detail: `不應出現在公開倉的資料庫或金鑰副檔名：${ext}`,
      });
      continue;
    }

    // 跳過二進位媒體檔與掃描器本身（掃描器原始碼含正規式規則字串）
    if (BINARY_EXTS.has(ext) || rel === 'scripts/oss-preflight.ts') continue;

    const full = join(ROOT_DIR, rel);
    const content = await readFile(full, 'utf8');
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      // 跳過架構測試中用來「禁止」敏感模式的正規表達式定義行本身
      if (rel === 'tests/architecture.test.ts' && /^\s*const\s+forbiddenPatterns\s*=/.test(line)) {
        continue;
      }
      for (const pat of SENSITIVE_PATTERNS) {
        if (pat.regex.test(line)) {
          violations.push({
            file: `${rel}:${i + 1}`,
            rule: pat.id,
            detail: `${pat.label} -> ${line.trim().slice(0, 120)}`,
          });
        }
      }
    }
  }

  return {
    ok: violations.length === 0,
    publicFiles,
    excludedItems,
    violations,
  };
}

function sanitizeExportedAgentsMd(raw: string): string {
  return raw
    .split(/\r?\n/)
    .filter((line) => !line.includes('docs/open-core-boundary.md'))
    .join('\n');
}

async function exportCleanOssDir(outDirRaw: string, publicFiles: string[]): Promise<void> {
  const outDir = resolve(outDirRaw);
  if (outDir === ROOT_DIR || outDir.startsWith(`${ROOT_DIR}${process.platform === 'win32' ? '\\' : '/'}`)) {
    throw new Error(`匯出目標目錄不可位於來源倉庫內部：${outDir}`);
  }
  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });

  for (const rel of publicFiles) {
    const src = join(ROOT_DIR, rel);
    const dest = join(outDir, rel);
    await mkdir(dirname(dest), { recursive: true });
    if (rel === 'AGENTS.md') {
      const cleaned = sanitizeExportedAgentsMd(await readFile(src, 'utf8'));
      await writeFile(dest, cleaned, 'utf8');
    } else {
      await copyFile(src, dest);
    }
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const exportIdx = args.indexOf('--export');
  const exportTarget = exportIdx >= 0 ? args[exportIdx + 1] : undefined;

  const result = await runPreflight();

  console.log(`=== State-Loop Apache-2.0 OSS Preflight Check ===`);
  console.log(`Candidate public files : ${result.publicFiles.length}`);
  console.log(`Excluded private/cache : ${result.excludedItems.length} (${result.excludedItems.join(', ')})`);

  if (!result.ok) {
    console.error(`\n[FAILED] 偵測到 ${result.violations.length} 項公開倉阻斷問題：`);
    for (const v of result.violations) {
      console.error(`  - [${v.rule}] ${v.file}: ${v.detail}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log(`[PASSED] 0 項違規 — 所有候選公開檔案均通過授權、零依賴與敏感資訊檢核。`);

  if (exportIdx >= 0) {
    if (!exportTarget) {
      console.error('使用 --export 時必須指定輸出目錄，例如：npm run oss:export -- ../state-loop-public');
      process.exitCode = 1;
      return;
    }
    await exportCleanOssDir(exportTarget, result.publicFiles);
    const resolvedOut = resolve(exportTarget);
    console.log(`\n[EXPORTED] 已產出 100% 乾淨無私有歷史污染之 Apache-2.0 公開目錄：`);
    console.log(`  ${resolvedOut}`);
    console.log(`\n下一步可於該目錄驗收並推送至全新 Public GitHub 倉：`);
    console.log(`  cd "${resolvedOut}"`);
    console.log(`  npm run test:core`);
    console.log(`  git init && git add -A && git commit -m "feat: initial Apache-2.0 open-source release (v0.7.0)"`);
  }
}

main().catch((err) => {
  console.error('[oss-preflight] 執行失敗：', err);
  process.exitCode = 1;
});
