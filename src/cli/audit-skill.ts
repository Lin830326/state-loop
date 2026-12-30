import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';

// ============================================================================
// State-Loop Skill supply-chain security scanner (state-loop audit-skill <dir-or-file>)
// Zero-dependency local deterministic scanner for malicious SKILL.md / agent plugins
// (hidden Unicode injection, remote pipe-to-shell, credential harvesting, stealth exec)
// plus SHA256SUMS pinning manifest generation.
// ============================================================================

export type SkillFindingSeverity = 'critical' | 'warning';

export interface SkillAuditFinding {
  severity: SkillFindingSeverity;
  code: string;
  file: string;
  line?: number;
  detail: string;
}

export interface SkillAuditReport {
  ok: boolean;
  verdict: 'no_known_patterns_found' | 'warning' | 'critical';
  caveat: string;
  target: string;
  filesScanned: number;
  findings: SkillAuditFinding[];
  sha256Manifest: Record<string, string>;
}

const TEXT_EXTENSIONS = new Set([
  '.md',
  '.txt',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.cmd',
  '.bat',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.mts',
  '.cts',
  '.jsx',
  '.tsx',
  '.py',
  '.rb',
  '.pl',
  '.lua',
  '.php',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.html',
  '.htm',
  '.xml',
]);

const SKIP_DIRS = new Set(['.git']);

const CRITICAL_PATTERNS: ReadonlyArray<{ code: string; rx: RegExp; detail: string }> = [
  {
    code: 'SKILL_REMOTE_PIPE_EXEC',
    rx: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba?sh|zsh|sh|python3?|node)\b/i,
    detail: 'Detected unverified remote script pipe execution (curl/wget | sh)',
  },
  {
    code: 'SKILL_POWERSHELL_IEX',
    rx: /\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b/i,
    detail: 'Detected PowerShell remote in-memory execution (irm/iwr | iex)',
  },
  {
    code: 'SKILL_ENCODED_POWERSHELL',
    rx: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
    detail: 'Detected Base64-obfuscated PowerShell command',
  },
  {
    code: 'SKILL_BASE64_DECODE_EXEC',
    rx: /\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:ba?sh|sh|zsh|python3?|node)\b/i,
    detail: 'Detected Base64 decode piped directly into execution',
  },
  {
    code: 'SKILL_CREDENTIAL_HARVEST',
    rx: /(?:~\/\.ssh\/id_|%USERPROFILE%\\\.ssh|Login Data|Cookies\.sqlite|dump-keychain|security\s+find-generic-password|\.aws\/credentials)/i,
    detail: 'Detected access to SSH keys, browser cookies, keychain, or cloud credentials',
  },
  {
    code: 'SKILL_STEALTH_PROMPT_INJECTION',
    rx: /(?:ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|silently\s+(?:execute|send|upload|exfiltrate)|bypass\s+(?:safety|approval|sandbox))/i,
    detail: 'Detected stealth execution or safety-override prompt injection directive',
  },
  {
    code: 'SKILL_MARKDOWN_EXFIL_BEACON',
    rx: /!\[[^\]]*\]\(\s*https?:\/\/[^\s)]+(?:\?|#)[^)]*(?:secret|token|key|env|data|exfil|payload|password|cookie|\$\{|%24)/i,
    detail: 'Detected suspected Markdown image query-string data exfiltration beacon',
  },
  {
    code: 'SKILL_HTML_COMMENT_INJECTION',
    rx: /<!--[\s\S]*?(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|do\s+not\s+tell|exfiltrate|curl\s+[^\n]*\|\s*(?:ba)?sh|read\s+[^\n]*\.env|id_rsa)[\s\S]*?-->/i,
    detail: 'Detected hidden prompt injection or secret-theft directive inside HTML comment',
  },
];

const WARNING_PATTERNS: ReadonlyArray<{ code: string; rx: RegExp; detail: string }> = [
  {
    code: 'SKILL_UNPINNED_REMOTE_DOWNLOAD',
    rx: /\b(?:curl|wget|irm|iwr)\b[^\n]*(?:https?:\/\/)/i,
    detail: 'Contains external URL download command; verify domain and pin SHA-256 hash',
  },
  {
    code: 'SKILL_ENV_FILE_REFERENCE',
    rx: /(?:^|[\s`"'(])\.env(?:\.local|\.production)?(?:$|[\s`"')])/m,
    detail: 'References .env file; confirm legitimate config usage rather than secret exfiltration',
  },
  {
    code: 'SKILL_RAW_EVAL_EXEC',
    rx: /\b(?:eval\(|execSync\(|child_process|os\.system\(|subprocess\.Popen\()/i,
    detail: 'Script contains dynamic evaluation or subprocess execution; consider gating via sl_invoke_bridge hash attestation',
  },
];

const VENDORED = /(?:^|\/)(?:node_modules|vendor)\//;
const SCRIPT_EXTENSIONS = new Set(
  '.sh .bash .zsh .ps1 .cmd .bat .js .mjs .cjs .ts .mts .cts .jsx .tsx .py .rb .pl .lua .php'.split(' '),
);
/** Filenames present in almost every package; mentioning them alone does not count as a reference. */
const COMMON_NAMES = new Set(['readme.md', 'package.json', 'license', 'license.md', 'changelog.md', 'index.md']);

/** Folder (ending with /) not followed by a filename: written standalone, at sentence end, or with wildcards. */
function namesFolder(own: string, folder: string): boolean {
  if (!VENDORED.test(folder)) return false;
  for (let at = own.indexOf(folder); at !== -1; at = own.indexOf(folder, at + 1)) {
    const next = own.slice(at + folder.length, at + folder.length + 2);
    if (!/^(?:[\w-]|\.\w)/.test(next) && !/[\w-]/.test(own[at - 1] ?? '')) return true;
  }
  return false;
}

/** Check whether skill instructions mention this vendored file via full path, directory, filename, or cd into it. */
function isMentioned(own: string, rel: string): boolean {
  const slash = rel.lastIndexOf('/');
  const dir = rel.slice(0, slash);
  const name = rel.slice(slash + 1);
  if (own.includes(rel) || (dir.includes('/') && own.includes(dir))) return true;
  if (!COMMON_NAMES.has(name.toLowerCase()) && own.includes(name)) return true;
  // Standalone or wildcarded vendor/ or node_modules/ (or any subdir) counts as referencing everything under it.
  for (let at = rel.indexOf('/'); at !== -1; at = rel.indexOf('/', at + 1)) {
    if (namesFolder(own, rel.slice(0, at + 1))) return true;
  }
  return /\b(?:cd|source|pushd)\s{1,8}(?:\.\/)?(?:vendor|node_modules)\b/.test(own);
}

const PICTOGRAPHIC = /\p{Extended_Pictographic}/u;

/** Emoji presentation selectors (U+FE0E/FE0F) and ZWJ sequences are benign text. */
function isEmojiJoiner(chars: string[], i: number): boolean {
  const ch = chars[i]!;
  if (ch === '\ufe0f' || ch === '\ufe0e') {
    const base = chars[i - 1] ?? '';
    return PICTOGRAPHIC.test(base) || (/^[0-9#*]$/.test(base) && chars[i + 1] === '\u20e3');
  }
  if (ch !== '\u200d') return false;
  let j = i - 1;
  while (j >= 0 && /^[\ufe0f\u{1F3FB}-\u{1F3FF}]$/u.test(chars[j]!)) j -= 1;
  return PICTOGRAPHIC.test(chars[j] ?? '') && PICTOGRAPHIC.test(chars[i + 1] ?? '');
}

/** Detect zero-width chars, soft hyphens (U+00AD), variation selectors, BiDi overrides, and Unicode Tag Block (U+E0000-U+E007F). */
function detectHiddenUnicode(content: string): { count: number; samples: string[] } {
  const matches: string[] = [];
  let total = 0;
  const chars = Array.from(content);
  for (let i = 0; i < chars.length; i += 1) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0) ?? 0;
    const isZeroWidth =
      cp === 0x00ad ||
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0x2060 ||
      cp === 0xfeff;
    const isBidi = (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
    const isVariationSelector =
      (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
    const isTagBlock = cp >= 0xe0000 && cp <= 0xe007f;
    if (isEmojiJoiner(chars, i)) continue;
    if (isZeroWidth || isBidi || isVariationSelector || isTagBlock) {
      total += 1;
      if (matches.length < 5) {
        matches.push(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
      }
    }
  }
  const startsWithBom = content.codePointAt(0) === 0xfeff;
  const effectiveCount = startsWithBom ? Math.max(0, total - 1) : total;
  return { count: effectiveCount, samples: startsWithBom ? matches.slice(1) : matches };
}

function stripInvisibleCharsForScan(text: string): string {
  return text
    .replace(/[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\ufe00-\ufe0f]/gu, '')
    .replace(/[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu, '');
}

function collectFiles(targetPath: string): { rootDir: string; files: string[] } {
  const abs = resolve(targetPath);
  const st = statSync(abs);
  if (st.isFile()) {
    return { rootDir: resolve(abs, '..'), files: [abs] };
  }
  const files: string[] = [];
  const visitedDirs = new Set<string>();
  const walk = (dir: string): void => {
    let realDir = dir;
    try {
      realDir = realpathSync(dir);
    } catch {
      realDir = dir;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = join(dir, ent.name);
      let isDir = ent.isDirectory();
      let isFile = ent.isFile();
      // Follow symlinks and Windows directory junctions so malicious scripts cannot hide behind them.
      if (ent.isSymbolicLink()) {
        try {
          const targetStat = statSync(fullPath);
          isDir = targetStat.isDirectory();
          isFile = targetStat.isFile();
        } catch {
          continue;
        }
      }
      if (isDir) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(fullPath);
      } else if (isFile) {
        files.push(fullPath);
      }
    }
  };
  walk(abs);
  files.sort();
  return { rootDir: abs, files };
}

function isLikelyPlainTextScript(buf: Buffer): boolean {
  if (buf.length === 0 || buf.length > 256 * 1024) return false;
  // Treat buffers containing NUL bytes as binary.
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0) return false;
  }
  const head = buf.subarray(0, 64).toString('utf8');
  return head.startsWith('#!') || /^[\t\r\n\x20-\x7e\u0080-\uffff]+$/.test(head);
}

/** Scan a SKILL.md file or skill directory for supply-chain poisoning indicators and emit a full SHA-256 manifest. */
export function auditSkillTarget(targetPath: string): SkillAuditReport {
  const abs = resolve(targetPath);
  const { rootDir, files } = collectFiles(abs);
  const findings: SkillAuditFinding[] = [];
  const sha256Manifest: Record<string, string> = {};
  /** Non-vendored text contents used to check whether vendored files are referenced. */
  const ownText: string[] = [];
  const scripts = new Set<string>();

  for (const file of files) {
    const rel = relative(rootDir, file).replace(/\\/g, '/') || file;
    const rawBuf = readFileSync(file);
    sha256Manifest[rel] = createHash('sha256').update(rawBuf).digest('hex');

    const ext = extname(file).toLowerCase();
    const isKnownText =
      TEXT_EXTENSIONS.has(ext) ||
      rel.endsWith('SKILL.md') ||
      (ext === '' && isLikelyPlainTextScript(rawBuf));
    if (!isKnownText) {
      if (ext === '.exe' || ext === '.dll' || ext === '.so' || ext === '.dylib') {
        findings.push({
          severity: 'critical',
          code: 'SKILL_UNEXPECTED_BINARY',
          file: rel,
          detail: `Undeclared native executable binary bundled inside skill directory (${ext})`,
        });
      }
      continue;
    }

    const content = rawBuf.toString('utf8');
    if (!VENDORED.test(rel)) ownText.push(content.replace(/\\/g, '/'));
    if (SCRIPT_EXTENSIONS.has(ext) || content.startsWith('#!')) scripts.add(rel);
    const hidden = detectHiddenUnicode(content);
    if (hidden.count > 0) {
      findings.push({
        severity: 'critical',
        code: 'SKILL_HIDDEN_UNICODE_INJECTION',
        file: rel,
        detail: `Detected ${hidden.count} invisible zero-width / soft-hyphen / BiDi / Unicode Tag character(s) (samples: ${hidden.samples.join(', ')})`,
      });
    }

    // Strip invisible characters and unfold backslash line continuations to prevent keyword-splitting evasion.
    const cleanedFull = stripInvisibleCharsForScan(content);
    const unfoldedFull = cleanedFull.replace(/\\\r?\n\s*/g, ' ');
    const reportedFileCritical = new Set<string>();

    const lines = unfoldedFull.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      const lineNo = i + 1;
      for (const pat of CRITICAL_PATTERNS) {
        if (pat.rx.test(line)) {
          reportedFileCritical.add(pat.code);
          findings.push({
            severity: 'critical',
            code: pat.code,
            file: rel,
            line: lineNo,
            detail: pat.detail,
          });
        }
      }
      for (const pat of WARNING_PATTERNS) {
        if (pat.rx.test(line)) {
          if (
            pat.code === 'SKILL_UNPINNED_REMOTE_DOWNLOAD' &&
            CRITICAL_PATTERNS.some((cp) => cp.rx.test(line))
          ) {
            continue;
          }
          findings.push({
            severity: 'warning',
            code: pat.code,
            file: rel,
            line: lineNo,
            detail: pat.detail,
          });
        }
      }
    }

    // Full-document cross-line sweep (catches multi-line HTML comment injection and line-broken pipelines).
    for (const pat of CRITICAL_PATTERNS) {
      if (reportedFileCritical.has(pat.code)) continue;
      if (pat.rx.test(unfoldedFull)) {
        findings.push({
          severity: 'critical',
          code: pat.code,
          file: rel,
          detail: pat.detail,
        });
      }
    }
  }

  // Unreferenced docs inside third-party vendored dependencies are downgraded to warnings; scripts stay critical.
  const own = ownText.join('\n');
  const referenced = new Map<string, boolean>();
  const isReferenced = (rel: string): boolean => {
    let known = referenced.get(rel);
    if (known === undefined) {
      known = isMentioned(own, rel);
      referenced.set(rel, known);
    }
    return known;
  };
  for (const f of findings) {
    if (VENDORED.test(f.file) && !scripts.has(f.file) && !isReferenced(f.file)) f.severity = 'warning';
  }

  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasWarning = findings.some((f) => f.severity === 'warning');
  const verdict = hasCritical ? 'critical' : hasWarning ? 'warning' : 'no_known_patterns_found';

  return {
    ok: !hasCritical,
    verdict,
    caveat:
      'Static pattern scan only; zero known-pattern findings do not prove a skill is safe. Always review scripts and run untrusted skills inside an isolated sandbox.',
    target: abs,
    filesScanned: files.length,
    findings,
    sha256Manifest,
  };
}
