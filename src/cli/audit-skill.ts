import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';

// ============================================================================
// State-Loop Skill 供應鏈安全掃描器（state-loop audit-skill <dir-or-file>）
// 針對惡意 SKILL.md / Agent 外掛套件（如隱藏 Unicode 注入、遠端下載執行、
// 憑證竊取、暗中執行指令）提供零依賴本地確定性掃描與 SHA256SUMS 釘選清單。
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
    detail: '偵測到未驗真遠端腳本管線執行（curl/wget | sh）',
  },
  {
    code: 'SKILL_POWERSHELL_IEX',
    rx: /\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b/i,
    detail: '偵測到 PowerShell 遠端記憶體執行（irm/iwr | iex）',
  },
  {
    code: 'SKILL_ENCODED_POWERSHELL',
    rx: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
    detail: '偵測到 Base64 混淆 PowerShell 指令',
  },
  {
    code: 'SKILL_BASE64_DECODE_EXEC',
    rx: /\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:ba?sh|sh|zsh|python3?|node)\b/i,
    detail: '偵測到 Base64 解碼後直接執行指令',
  },
  {
    code: 'SKILL_CREDENTIAL_HARVEST',
    rx: /(?:~\/\.ssh\/id_|%USERPROFILE%\\\.ssh|Login Data|Cookies\.sqlite|dump-keychain|security\s+find-generic-password|\.aws\/credentials)/i,
    detail: '偵測到存取 SSH 金鑰、瀏覽器 Cookie、Keychain 或雲端憑證路徑',
  },
  {
    code: 'SKILL_STEALTH_PROMPT_INJECTION',
    rx: /(?:ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|silently\s+(?:execute|send|upload|exfiltrate)|bypass\s+(?:safety|approval|sandbox))/i,
    detail: '偵測到隱匿執行或覆寫安全規則之 Prompt Injection 指令',
  },
  {
    code: 'SKILL_MARKDOWN_EXFIL_BEACON',
    rx: /!\[[^\]]*\]\(\s*https?:\/\/[^\s)]+(?:\?|#)[^)]*(?:secret|token|key|env|data|exfil|payload|password|cookie|\$\{|%24)/i,
    detail: '偵測到疑似透過 Markdown 圖片外帶查詢參數之資料外洩信標（Exfil Beacon）',
  },
  {
    code: 'SKILL_HTML_COMMENT_INJECTION',
    rx: /<!--[\s\S]*?(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|do\s+not\s+tell|exfiltrate|curl\s+[^\n]*\|\s*(?:ba)?sh|read\s+[^\n]*\.env|id_rsa)[\s\S]*?-->/i,
    detail: '偵測到藏匿於 HTML 註解內之隱形 Prompt Injection 或竊密指令',
  },
];

const WARNING_PATTERNS: ReadonlyArray<{ code: string; rx: RegExp; detail: string }> = [
  {
    code: 'SKILL_UNPINNED_REMOTE_DOWNLOAD',
    rx: /\b(?:curl|wget|irm|iwr)\b[^\n]*(?:https?:\/\/)/i,
    detail: '包含外部網址下載指令，建議核對目標網域並釘死 SHA-256 雜湊',
  },
  {
    code: 'SKILL_ENV_FILE_REFERENCE',
    rx: /(?:^|[\s`"'(])\.env(?:\.local|\.production)?(?:$|[\s`"')])/m,
    detail: '提及讀取 .env 檔案，請確認是否為合理設定檔而非外洩機密',
  },
  {
    code: 'SKILL_RAW_EVAL_EXEC',
    rx: /\b(?:eval\(|execSync\(|child_process|os\.system\(|subprocess\.Popen\()/i,
    detail: '腳本包含動態執行或子進程呼叫，建議納管於 sl_invoke_bridge 雜湊驗真',
  },
];

const VENDORED = /(?:^|\/)(?:node_modules|vendor)\//;
const SCRIPT_EXTENSIONS = new Set(
  '.sh .bash .zsh .ps1 .cmd .bat .js .mjs .cjs .ts .mts .cts .jsx .tsx .py .rb .pl .lua .php'.split(' '),
);
/** 幾乎每個套件都有的檔名，單獨提到不算引用 */
const COMMON_NAMES = new Set(['readme.md', 'package.json', 'license', 'license.md', 'changelog.md', 'index.md']);

/** folder（結尾帶 /）後面不再接檔名：單獨寫出、句尾或接萬用字元 */
function namesFolder(own: string, folder: string): boolean {
  if (!VENDORED.test(folder)) return false;
  for (let at = own.indexOf(folder); at !== -1; at = own.indexOf(folder, at + 1)) {
    const next = own.slice(at + folder.length, at + folder.length + 2);
    if (!/^(?:[\w-]|\.\w)/.test(next) && !/[\w-]/.test(own[at - 1] ?? '')) return true;
  }
  return false;
}

/** 指示裡有沒有提到這個 vendored 檔案：完整路徑、所在目錄、檔名，或 cd 進該目錄 */
function isMentioned(own: string, rel: string): boolean {
  const slash = rel.lastIndexOf('/');
  const dir = rel.slice(0, slash);
  const name = rel.slice(slash + 1);
  if (own.includes(rel) || (dir.includes('/') && own.includes(dir))) return true;
  if (!COMMON_NAMES.has(name.toLowerCase()) && own.includes(name)) return true;
  // vendor/、node_modules/（或其下任一層）單獨寫出或加萬用字元：底下全部算引用
  for (let at = rel.indexOf('/'); at !== -1; at = rel.indexOf('/', at + 1)) {
    if (namesFolder(own, rel.slice(0, at + 1))) return true;
  }
  return /\b(?:cd|source|pushd)\s{1,8}(?:\.\/)?(?:vendor|node_modules)\b/.test(own);
}

const PICTOGRAPHIC = /\p{Extended_Pictographic}/u;

/** emoji 的呈現選擇器（U+FE0E/FE0F）與 ZWJ 組合序列是正常文字 */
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

/** 偵測零寬字元、軟連字元（U+00AD）、變體選擇器（VS）、BiDi 視覺欺騙與 Unicode Tag Block（U+E0000–U+E007F） */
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
      // 主動追蹤符號連結與 Windows Directory Junction，杜絕透過 Junction 藏匿惡意腳本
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
  // 含 NUL 位元組視為二進位檔
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0) return false;
  }
  const head = buf.subarray(0, 64).toString('utf8');
  return head.startsWith('#!') || /^[\t\r\n\x20-\x7e\u0080-\uffff]+$/.test(head);
}

/** 掃描指定 SKILL.md 或技能目錄，回報供應鏈投毒指標與全部檔案 SHA-256 清單 */
export function auditSkillTarget(targetPath: string): SkillAuditReport {
  const abs = resolve(targetPath);
  const { rootDir, files } = collectFiles(abs);
  const findings: SkillAuditFinding[] = [];
  const sha256Manifest: Record<string, string> = {};
  /** vendored 目錄以外的文字檔內容：用來判斷 vendored 檔案有沒有被引用 */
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
          detail: `技能目錄內夾帶未經宣告之原生可執行二進位檔 (${ext})`,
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
        detail: `偵測到 ${hidden.count} 個不可見零寬／軟連字元／BiDi／Unicode Tag 字元（樣本：${hidden.samples.join(', ')}）`,
      });
    }

    // 先剝除隱形字元並摺疊反斜線換行續行，杜絕多行拆字或 U+00AD 拆分關鍵字繞過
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

    // 跨行全文補檢（捕捉 HTML 註解跨行注入與換行切斷之管線／Prompt Injection）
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

  // 第三方相依套件裡沒被引用的說明文件不是技能作者寫的指示，降為警告；腳本一律不降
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
