import { existsSync } from 'node:fs';
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// ============================================================================
// State-Loop Apache-2.0 public release preflight audit & clean export script (zero external dependencies)
// Usage:
//   npm run oss:check                           # Scan candidate public files for private markers / local paths / secrets
//   npm run oss:export -- ../state-loop-public  # Export a clean Apache-2.0 public directory with no private history after passing checks
// ============================================================================

const ROOT_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** Private notes and local cache directories (never exported to the public repo). */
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
  { id: 'PRIVATE_MARKER', label: 'Private repo marker (PRIVATE-ONLY)', regex: /PRIVATE-ONLY/ },
  {
    id: 'WINDOWS_USER_PATH',
    label: 'Local Windows user directory path',
    regex: /[A-Za-z]:\\Users\\[^\\\s`"']+/i,
  },
  {
    id: 'WINDOWS_DRIVE_LOCAL_PATH',
    label: 'Local Windows absolute drive path (D:\\ etc.)',
    regex: /\b[D-Z]:\\[^\s`"')>]+/,
  },
  {
    id: 'UNIX_HOME_PATH',
    label: 'Local macOS/Linux home directory path',
    regex: /(?:^|[\s`"'(])(\/Users\/[A-Za-z0-9_.-]+\/|\/home\/[A-Za-z0-9_.-]+\/)/,
  },
  {
    id: 'SECRET_KEY_PATTERN',
    label: 'Suspected API key or private key leak',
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

  // 1. Required open-source compliance files check
  for (const requiredFile of ['LICENSE', 'NOTICE', 'SECURITY.md', 'CONTRIBUTING.md', 'README.md', 'package.json']) {
    if (!existsSync(join(ROOT_DIR, requiredFile))) {
      violations.push({
        file: requiredFile,
        rule: 'MISSING_REQUIRED_FILE',
        detail: `Missing required public repository file: ${requiredFile}`,
      });
    }
  }

  if (existsSync(join(ROOT_DIR, 'LICENSE'))) {
    const licText = await readFile(join(ROOT_DIR, 'LICENSE'), 'utf8');
    if (!licText.includes('Apache License') || !licText.includes('Version 2.0')) {
      violations.push({
        file: 'LICENSE',
        rule: 'INVALID_LICENSE',
        detail: 'LICENSE file does not contain the full Apache License Version 2.0 text',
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
        detail: `package.json license must be "Apache-2.0" (found: ${String(pkg.license)})`,
      });
    }
    if (Object.keys(pkg.dependencies ?? {}).length > 0 || Object.keys(pkg.devDependencies ?? {}).length > 0) {
      violations.push({
        file: 'package.json',
        rule: 'NON_ZERO_DEPS',
        detail: 'Violates zero external npm dependencies rule (dependencies and devDependencies must be empty)',
      });
    }
    for (const [binName, binTarget] of Object.entries(pkg.bin ?? {})) {
      if (!existsSync(resolve(ROOT_DIR, binTarget))) {
        violations.push({
          file: 'package.json',
          rule: 'BROKEN_BIN_ENTRY',
          detail: `bin.${binName} points to a non-existent file: ${binTarget}`,
        });
      }
    }
  }

  // 2. Scan all candidate public files
  const { publicFiles, excludedItems } = await collectPublicFiles(ROOT_DIR, ROOT_DIR);

  for (const rel of publicFiles) {
    const ext = extname(rel).toLowerCase();
    if (FORBIDDEN_FILE_EXTS.has(ext)) {
      violations.push({
        file: rel,
        rule: 'FORBIDDEN_ARTIFACT_EXT',
        detail: `Forbidden database or key file extension in public repository: ${ext}`,
      });
      continue;
    }

    // Skip binary media files and this scanner itself (its source contains regex pattern strings).
    if (BINARY_EXTS.has(ext) || rel === 'scripts/oss-preflight.ts') continue;

    const full = join(ROOT_DIR, rel);
    const content = await readFile(full, 'utf8');
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      // Skip the forbiddenPatterns regex definition line in architecture tests.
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
    throw new Error(`Export target directory must not be inside the source repository: ${outDir}`);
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
    console.error(`\n[FAILED] Detected ${result.violations.length} blocking issue(s) for public release:`);
    for (const v of result.violations) {
      console.error(`  - [${v.rule}] ${v.file}: ${v.detail}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log(`[PASSED] 0 violations -- all candidate public files passed license, zero-dependency, and sensitive-data checks.`);

  if (exportIdx >= 0) {
    if (!exportTarget) {
      console.error('An output directory is required with --export, e.g.: npm run oss:export -- ../state-loop-public');
      process.exitCode = 1;
      return;
    }
    await exportCleanOssDir(exportTarget, result.publicFiles);
    const resolvedOut = resolve(exportTarget);
    console.log(`\n[EXPORTED] Clean Apache-2.0 public directory written (no private history):`);
    console.log(`  ${resolvedOut}`);
    console.log(`\nNext steps to verify and push to a fresh public GitHub repository:`);
    console.log(`  cd "${resolvedOut}"`);
    console.log(`  npm run test:core`);
    console.log(`  git init && git add -A && git commit -m "feat: initial Apache-2.0 open-source release (v0.7.0)"`);
  }
}

main().catch((err) => {
  console.error('[oss-preflight] Execution failed:', err);
  process.exitCode = 1;
});
