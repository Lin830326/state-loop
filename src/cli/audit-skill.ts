import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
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
  '.py',
  '.rb',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
]);

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv']);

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

/** 偵測零寬字元、BiDi 視覺欺騙控制碼與 Unicode Tag Block（U+E0000–U+E007F 隱形注入） */
function detectHiddenUnicode(content: string): { count: number; samples: string[] } {
  const matches: string[] = [];
  for (const ch of content) {
    const cp = ch.codePointAt(0) ?? 0;
    const isZeroWidth = cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0xfeff;
    const isBidi = (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
    const isTagBlock = cp >= 0xe0000 && cp <= 0xe007f;
    if (isZeroWidth || isBidi || isTagBlock) {
      if (matches.length < 5) {
        matches.push(`U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
      }
    }
  }
  // 忽略檔案開頭單一 UTF-8 BOM (U+FEFF)
  const startsWithBom = content.codePointAt(0) === 0xfeff;
  const effectiveCount = startsWithBom ? Math.max(0, matches.length - 1) : matches.length;
  return { count: effectiveCount, samples: startsWithBom ? matches.slice(1) : matches };
}

function collectFiles(targetPath: string): { rootDir: string; files: string[] } {
  const abs = resolve(targetPath);
  const st = statSync(abs);
  if (st.isFile()) {
    return { rootDir: resolve(abs, '..'), files: [abs] };
  }
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(join(dir, ent.name));
      } else if (ent.isFile()) {
        files.push(join(dir, ent.name));
      }
    }
  };
  walk(abs);
  files.sort();
  return { rootDir: abs, files };
}

/** 掃描指定 SKILL.md 或技能目錄，回報供應鏈投毒指標與全部檔案 SHA-256 清單 */
export function auditSkillTarget(targetPath: string): SkillAuditReport {
  const abs = resolve(targetPath);
  const { rootDir, files } = collectFiles(abs);
  const findings: SkillAuditFinding[] = [];
  const sha256Manifest: Record<string, string> = {};

  for (const file of files) {
    const rel = relative(rootDir, file).replace(/\\/g, '/') || file;
    const rawBuf = readFileSync(file);
    sha256Manifest[rel] = createHash('sha256').update(rawBuf).digest('hex');

    const ext = extname(file).toLowerCase();
    const isKnownText = TEXT_EXTENSIONS.has(ext) || rel.endsWith('SKILL.md');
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
    const hidden = detectHiddenUnicode(content);
    if (hidden.count > 0) {
      findings.push({
        severity: 'critical',
        code: 'SKILL_HIDDEN_UNICODE_INJECTION',
        file: rel,
        detail: `偵測到 ${hidden.count} 個不可見零寬／BiDi／Unicode Tag 字元（樣本：${hidden.samples.join(', ')}）`,
      });
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      const lineNo = i + 1;
      for (const pat of CRITICAL_PATTERNS) {
        if (pat.rx.test(line)) {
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
          // 避免與已命中的 critical 遠端執行重複告警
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
