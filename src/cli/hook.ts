import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { check_agent_hook_exec_gate } from '../../generated/tool_firewall.ts';
import {
  hasNtfsAdsSyntax,
  isPathWithinRoot,
  isSensitiveSecretFile,
  resolveCanonicalPath,
} from '../firewall/tool-firewall.ts';

// ============================================================================
// Coding Agent PreToolUse / PostToolUse 確定性 Hook 引擎
// 相容 Claude Code / Antigravity / Cursor / Codex Hook JSON stdin/stdout 契約，
// 最後的裁決組合經 agent_hook_exec_gate；指令偵測本身是樣式比對，不是沙盒。
// ============================================================================

export interface AgentHookEvent {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  cwd?: string;
  session_id?: string;
}

export interface AgentHookOptions {
  workspaceRoot: string;
  /** 選配：除 workspaceRoot 外也允許寫入的目錄 */
  additionalRoots?: string[];
  /** 選配：要求指定腳本路徑必須符合的 SHA-256 清單（鍵為檔名或絕對路徑，值為 64-hex） */
  pinnedScriptHashes?: Record<string, string>;
  /** 選配：將攔截／放行審計紀錄寫入 SQLite（.state-loop/kernel.sqlite） */
  auditDbPath?: string;
  /** 是否允許寫入／變更工具存取工作區外的路徑（預設 false） */
  allowOutsideWorkspace?: boolean;
  /** 是否允許純唯讀工具（Read/Glob/Grep/view_file 等）讀取工作區外之非敏感檔案（預設 true；敏感憑證檔仍一律封鎖） */
  allowReadOutsideWorkspace?: boolean;
}

export interface AgentHookDecision {
  allow: boolean;
  decision: 'allow' | 'deny';
  errors: string[];
  reason: string;
  toolName: string;
  inspectedPaths: string[];
  inspectedCommand?: string;
}

const READ_ONLY_TOOL_NAMES = new Set([
  'read',
  'read_file',
  'view_file',
  'view_file_outline',
  'view_code_item',
  'glob',
  'grep',
  'grep_search',
  'find_by_name',
  'list_dir',
  'ls',
]);

/** 指令與路徑字串總長上限；超過即拒絕（寫檔內容不計入）。 */
export const MAX_HOOK_SCAN_CHARS = 512 * 1024;
const MAX_HOOK_PATHS = 1000;

/** 本檔所有非單一字元類的正則；測試逐一以重複前綴輸入驗證線性。 */
export const HOOK_PATTERNS = {
  envTemplate: /^\.env(?:\.[a-z0-9_-]{1,30}){0,6}\.(?:example|sample|template|dist|defaults|schema)$/i,
  envName: /^\.env(?:$|[.*?])|\.env$/i,
  sshKeyName: /^id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[ ._~*-])/i,
  codeSecret:
    /(?<!\bprocess)(?<!\bmeta)(?<!\bDeno)(?<!\bBun)\.env(?![A-Za-z0-9_-])(?!(?:\.[A-Za-z0-9_-]{1,30}){0,6}\.(?:example|sample|template|dist|defaults|schema)\b)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.credentials\.json|\.docker[\\/]config\.json|\.kube[\\/]config|\.aws[\\/]|\.state-loop[\\/]project\.json/i,
  governance: /(?:^|\/)(?:\.claude\/settings(?:\.local)?\.json|\.git\/hooks(?:\/|$)|\.state-loop\/project\.json)/i,
  downloader: /\b(?:curl|wget|fetch)\b/i,
  pipedShell: /^\s{0,64}(?:ba?sh|zsh|sh|pwsh|powershell|node|python3?)\b/i,
  psDownloader: /\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b/i,
  psIex: /^\s{0,64}(?:iex|invoke-expression)\b/i,
  powershell: /\b(?:powershell|pwsh)(?:\.exe)?\b/i,
  encodedFlag: /\s-(?:e|en|ec|enc|encodedcommand)\s{1,8}[A-Za-z0-9+/=]{16}/i,
  ddInput: /\bdd\s{1,8}if=/i,
  mkfs: /\bmkfs\.[a-z0-9]/i,
  base64: /\bbase64\b/i,
  decodeFlag: /(?:-d|--decode)\b/i,
  decodedShell: /\|\s{0,64}(?:ba?sh|sh|zsh|python3?|node)\b/i,
  inlineFlag: /^(?:-[a-z]{0,3}[ec]|-p|-pe|-command|--eval|--print)$/i,
  uploadFlag: /^(?:-[a-zA-Z]{0,4}[dFT]|--data|--form|--upload-file)/,
  rmtree: /rmtree\s{0,8}\(\s{0,8}(?:os\.path\.expanduser\(\s{0,8})?[rRbBu]{0,2}(['"])((?:(?!\1)[^\n]){0,200})\1/g,
  systemDir:
    /^(?:[a-z]:|\/[a-z]|\/mnt\/[a-z])?\/(?:etc|usr|var|home|root|boot|bin|sbin|lib|lib64|opt|srv|dev|sys|proc|mnt|media|users|system|library|applications|windows|program files|program files \(x86\)|programdata)$/i,
  driveRoot: /^(?:[a-z]:|\/[a-z]|\/mnt\/[a-z])$/i,
  parentDirs: /^\.\.(?:\/\.\.){0,32}$/,
  homeDir: /^(?:~|\$home|\$\{home\}|\$env:(?:userprofile|home)|%userprofile%)$/i,
  homePrefixed: /^(?:~|\$home\b|\$\{home\}|\$env:(?:userprofile|home|homedrive|systemdrive|systemroot|windir|programfiles|programdata|appdata|localappdata)\b)/i,
  urlValue: /^(?!file:)[a-z][a-z0-9+.-]{1,30}:\/\//i,
} satisfies Record<string, RegExp>;
const RX = HOOK_PATTERNS;

// ---------------------------------------------------------------------------
// Shell 斷詞：單次掃描切成指令段與字詞（引號內容視為一個字詞，不當成指令）
// ---------------------------------------------------------------------------

interface Segment {
  words: string[];
  redirects: string[];
  piped: boolean;
  herestring: boolean;
  /** $( ) 與反引號內、雙引號裡的子指令 */
  subs: string[];
}

function lexShell(cmd: string, heredocs = true, literalBackticks = false): Segment[] {
  const out: Segment[] = [];
  const n = cmd.length;
  let seg: Segment = { words: [], redirects: [], piped: false, herestring: false, subs: [] };
  let word = '';
  let has = false;
  let redirectNext = false;
  let heredocNext = false;
  let heredocData = false;
  /** data：引號定界且不是餵給 shell，本文裡的反引號只是文字（寫 Markdown 很常見） */
  const pending: Array<{ delim: string; data: boolean }> = [];
  let noSingle = false;
  let noDouble = false;
  let noEscapedClose = false;

  const endWord = (): void => {
    if (!has) return;
    if (heredocNext) {
      pending.push({ delim: word, data: heredocData && !seg.words.some((w) => isCommand(w, SHELL_RUNNERS)) });
      heredocNext = false;
    } else if (redirectNext) {
      seg.redirects.push(word);
      redirectNext = false;
    } else {
      seg.words.push(word);
    }
    word = '';
    has = false;
  };
  const endSegment = (piped = false): void => {
    endWord();
    redirectNext = false;
    if (seg.words.length > 0 || seg.redirects.length > 0 || seg.subs.length > 0) out.push(seg);
    seg = { words: [], redirects: [], piped, herestring: false, subs: [] };
  };
  const add = (text: string): void => {
    word += text;
    has = true;
  };

  let i = 0;
  while (i < n) {
    const c = cmd[i]!;
    const next = cmd[i + 1] ?? '';
    if (c === ' ' || c === '\t' || c === '\r') {
      endWord();
      i += 1;
    } else if (c === '\n') {
      endSegment();
      i += 1;
      // heredoc 本文逐行獨立斷詞，撇號不會吞掉後面的指令
      while (heredocs && pending.length > 0 && i < n) {
        let end = cmd.indexOf('\n', i);
        if (end === -1) end = n;
        const line = cmd.slice(i, end);
        i = end + 1;
        if (line.trim() === pending[0]!.delim) pending.shift();
        else for (const s of lexShell(line, false, pending[0]!.data)) out.push(s);
      }
    } else if (c === '#' && !has) {
      const end = cmd.indexOf('\n', i);
      i = end === -1 ? n : end;
    } else if (c === "'" && !noSingle) {
      const end = cmd.indexOf("'", i + 1);
      if (end === -1) {
        noSingle = true;
        continue;
      }
      add(cmd.slice(i + 1, end));
      i = end + 1;
    } else if (c === '"' && !noDouble) {
      let j = noEscapedClose ? n : i + 1;
      // `\"` 是跳脫；但 `C:\"` 是磁碟根目錄後接結束引號
      while (j < n && cmd[j] !== '"') j += cmd[j] === '\\' && cmd[j - 1] !== ':' ? 2 : 1;
      if (j >= n) {
        // PowerShell／cmd 的反斜線不是跳脫："C:\dir\"
        noEscapedClose = true;
        j = cmd.indexOf('"', i + 1);
      }
      if (j === -1) {
        noDouble = true;
        continue;
      }
      const body = cmd.slice(i + 1, j);
      if (!literalBackticks) collectSubstitutions(body, seg.subs);
      add(body.replace(/\\"/g, '"'));
      i = j + 1;
    } else if (c === '\\') {
      if (next === '\n') i += 2;
      else if (next === '\r' && cmd[i + 2] === '\n') i += 3;
      else if (next !== '' && ' \t;|&()<>\'"$`'.includes(next) && !(next === ' ' && (!has || word.endsWith(':')))) {
        add(next);
        i += 2;
      } else {
        add(c);
        i += 1;
      }
    } else if (c === '`' && !literalBackticks) {
      if (/[A-Za-z]/.test(cmd[i - 1] ?? '') && /[A-Za-z]/.test(next)) i += 1; // PowerShell 跳脫 r`m
      else if (next === '\n') i += 2;
      else {
        endSegment();
        i += 1;
      }
    } else if (c === '$' && next === '{') {
      const end = cmd.indexOf('}', i + 2);
      const stop = end === -1 || end - i > 64 ? i + 2 : end + 1;
      add(cmd.slice(i, stop));
      i = stop;
    } else if (c === '$' && next === '(') {
      endSegment();
      i += 2;
    } else if (c === '>') {
      if (/^(?:\d|&)$/.test(word)) {
        word = '';
        has = false;
      } else endWord();
      i += 1;
      if (cmd[i] === '>' || cmd[i] === '|') i += 1;
      if (cmd[i] === '&' && /[\d-]/.test(cmd[i + 1] ?? '')) i += 2;
      else {
        if (cmd[i] === '&') i += 1;
        redirectNext = true;
      }
    } else if (c === '<') {
      endWord();
      if (next === '<' && cmd[i + 2] === '<') {
        seg.herestring = true;
        i += 3;
      } else if (next === '<') {
        heredocNext = true;
        i += cmd[i + 2] === '-' ? 3 : 2;
        while (cmd[i] === ' ' || cmd[i] === '\t') i += 1;
        heredocData = cmd[i] === "'" || cmd[i] === '"' || cmd[i] === '\\';
      } else i += 1;
    } else if ((c === '{' || c === '}') && (has || (c === '{' && next === '}'))) {
      add(c);
      i += 1;
    } else if (c === '|' && next !== '|') {
      endSegment(true);
      i += 1;
    } else if (c === ';' || c === '&' || c === '|' || c === '(' || c === ')' || c === '{' || c === '}') {
      endSegment();
      i += c === next && (c === '&' || c === '|') ? 2 : 1;
    } else {
      add(c);
      i += 1;
    }
  }
  endSegment();
  return out;
}

/** 取出雙引號字串內的 $( ) 與反引號內容（它們仍會執行） */
function collectSubstitutions(body: string, out: string[]): void {
  let i = 0;
  while (i < body.length) {
    if (body[i] === '$' && body[i + 1] === '(') {
      let depth = 1;
      let j = i + 2;
      for (; j < body.length && depth > 0; j += 1) {
        if (body[j] === '(') depth += 1;
        else if (body[j] === ')') depth -= 1;
      }
      out.push(body.slice(i + 2, depth === 0 ? j - 1 : j));
      i = j;
    } else if (body[i] === '`') {
      const end = body.indexOf('`', i + 1);
      if (end === -1) return;
      out.push(body.slice(i + 1, end));
      i = end + 1;
    } else i += 1;
  }
}

/** 指令名稱：去路徑與 .exe；同時比對去掉反斜線後的寫法（r\m、\rm） */
function isCommand(word: string, names: ReadonlySet<string>): boolean {
  if (word.length > 260) return false;
  const base = word.slice(Math.max(word.lastIndexOf('/'), word.lastIndexOf('\\')) + 1).toLowerCase();
  return names.has(base.replace(/\.exe$/, '')) || names.has(word.replace(/\\/g, '').toLowerCase());
}

const set = (s: string): ReadonlySet<string> => new Set(s.split(' '));
const SHELL_RUNNERS = set('sh bash zsh dash ksh eval ssh cmd powershell pwsh su wsl iex invoke-expression watch parallel trap');
const BARE_SHELLS = set('sh bash zsh dash ksh pwsh powershell iex invoke-expression');
const READERS = set('cat head tail less more type get-content gc sed awk grep printenv base64 xxd od strings cp copy tar zip');
const PATTERN_FIRST = set('grep sed awk');
const INTERPRETERS = set('node nodejs python python3 py perl ruby php pwsh powershell');
const PYTHONS = set('python python3 py');
const UPLOADERS = set('curl wget http');
const MODIFIERS = set('rm mv del erase remove-item ri set-content add-content out-file');
const RM = set('rm');
const GIT = set('git');
const FIND = set('find');
const RMDIR = set('rmdir rd');
const DEL = set('del erase');
const PS_DELETE = set('remove-item ri rm del rd rmdir erase');

/** 展開巢狀指令（bash -c "..."、ssh host "..."、$( )），回傳所有指令段 */
function parseCommands(cmd: string): Segment[] {
  const all: Segment[] = [];
  const visit = (text: string, depth: number): void => {
    const segs = lexShell(text);
    const feedsShell = segs.some(
      (s) => (s.piped || s.herestring) && s.words.length <= 3 && s.words.some((w) => isCommand(w, BARE_SHELLS)),
    );
    for (const seg of segs) {
      all.push(seg);
      if (depth >= 4) continue;
      for (const sub of seg.subs) visit(sub, depth + 1);
      const runner = feedsShell ? 0 : seg.words.findIndex((w) => isCommand(w, SHELL_RUNNERS)) + 1;
      if (!feedsShell && runner === 0) continue;
      for (let i = runner; i < seg.words.length; i += 1) {
        const w = seg.words[i]!;
        if (/[\s;|&()]/.test(w)) visit(w, depth + 1);
      }
    }
  };
  visit(cmd, 0);
  return all;
}

// ---------------------------------------------------------------------------
// 刪除／改寫歷史
// ---------------------------------------------------------------------------

/** 'root' 單獨遞迴即拒；'wide' 需遞迴＋強制 */
function criticalTarget(raw: string): 'root' | 'wide' | null {
  let t = raw.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  if (t.length > 300) return /^[/.*]+$/.test(t) ? 'root' : null;
  for (;;) {
    if (t.endsWith('/*') || t.endsWith('/.')) t = t.slice(0, -2);
    else if (t.length > 0 && t.endsWith('/')) t = t.slice(0, -1);
    else break;
  }
  if (t === '') return raw === '' ? null : 'root';
  if (RX.homeDir.test(t)) return 'root';
  if (t === '.' || t === '*' || RX.parentDirs.test(t) || RX.driveRoot.test(t) || RX.systemDir.test(t)) return 'wide';
  return null;
}

function detectRm(seg: Segment, previous: Segment | undefined): string | null {
  const at = seg.words.findIndex((w) => isCommand(w, RM));
  if (at === -1) return null;
  let recursive = false;
  let force = false;
  let endOfFlags = false;
  const targets: string[] = [];
  for (let i = at + 1; i < seg.words.length; i += 1) {
    const tok = seg.words[i]!;
    if (!endOfFlags && tok === '--') endOfFlags = true;
    else if (!endOfFlags && tok.startsWith('--')) {
      if (tok === '--recursive') recursive = true;
      if (tok === '--force') force = true;
    } else if (!endOfFlags && tok.startsWith('-') && tok.length > 1) {
      if (/[rR]/.test(tok)) recursive = true;
      if (tok.includes('f')) force = true;
    } else targets.push(tok);
  }
  if (!recursive) return null;
  // echo / | xargs rm -rf
  if (seg.piped && previous && seg.words.slice(0, at).some((w) => isCommand(w, set('xargs')))) {
    const echo = previous.words.findIndex((w) => isCommand(w, set('echo printf')));
    if (echo !== -1) for (const w of previous.words.slice(echo + 1)) targets.push(w);
  }
  for (const target of targets) {
    const level = criticalTarget(target);
    if (level === 'root' || (level === 'wide' && force)) {
      return `高危遞迴刪除指令（rm 針對關鍵路徑 "${target.slice(0, 80)}"）`;
    }
  }
  return null;
}

function detectFindDelete(seg: Segment): string | null {
  const at = seg.words.findIndex((w) => isCommand(w, FIND));
  if (at === -1 || !seg.words.includes('-delete')) return null;
  const starts: string[] = [];
  for (let i = at + 1; i < seg.words.length && !/^[-!]/.test(seg.words[i]!); i += 1) starts.push(seg.words[i]!);
  const filtered = seg.words.some((w) => /^-(?:i?name|i?path|i?regex|mtime|mmin|newer|size|empty)$/.test(w));
  for (const start of starts.length > 0 ? starts : ['.']) {
    const level = criticalTarget(start);
    const here = start === '.' || start === './';
    if (level && !(here && filtered)) return `高危遞迴刪除指令（find ${start.slice(0, 80)} -delete）`;
  }
  return null;
}

function detectWindowsDelete(seg: Segment, insideRoots: (target: string) => boolean): string | null {
  const lower = seg.words.map((w) => w.toLowerCase());
  const at = seg.words.findIndex((w) => isCommand(w, PS_DELETE));
  if (at === -1) return null;
  const args = seg.words.slice(at + 1);
  const cmdFlags = new Set<string>();
  const targets: string[] = [];
  for (const a of args) {
    if (/^(?:\/[a-zA-Z](?::-?[a-zA-Z]{1,8})?){1,8}$/.test(a) && !/^\/[a-z]$/.test(a.slice(0, 2) === '/c' ? a : '')) {
      for (const f of a.toLowerCase().split('/')) if (f) cmdFlags.add(f[0]!);
    } else if (!a.startsWith('-')) {
      for (const t of a.split(',')) if (t) targets.push(t);
    }
  }
  if (cmdFlags.has('s')) {
    const isRd = isCommand(seg.words[at]!, RMDIR);
    const isDel = isCommand(seg.words[at]!, DEL);
    for (const t of targets) {
      const norm = t.replace(/\\/g, '/').replace(/\/\*(?:\.\*)?$/, '/');
      const driveRoot = /^(?:[a-zA-Z]:)?\/?$/.test(norm) && norm !== '';
      if ((isRd && driveRoot) || (isDel && driveRoot && cmdFlags.has('q'))) {
        return `高危 Windows 遞迴強制刪除（磁碟根目錄 "${t.slice(0, 80)}"）`;
      }
      if (isRd && cmdFlags.has('q') && criticalTarget(t)) {
        return `高危 Windows 遞迴強制刪除（rmdir /s /q "${t.slice(0, 80)}"）`;
      }
    }
  }
  const recurse = lower.some((w) => /^-(?:r|rec|recu|recur|recurs|recurse)$/.test(w));
  const force = lower.some((w) => /^-(?:fo|for|forc|force)$/.test(w));
  if (recurse && force) {
    for (const t of targets) {
      // HKLM:\ 等 PSDrive 也算絕對路徑
      const absolute = /^(?:[a-zA-Z]{1,8}:|\/|\\)/.test(t);
      if (criticalTarget(t) || RX.homePrefixed.test(t) || (absolute && !insideRoots(t))) {
        return `高危 PowerShell 遞迴強制刪除（Remove-Item -Recurse -Force "${t.slice(0, 80)}"）`;
      }
    }
  }
  return null;
}

function detectRmtree(seg: Segment): string | null {
  const at = seg.words.findIndex((w) => isCommand(w, PYTHONS));
  if (at === -1 || !seg.words.includes('-c')) return null;
  for (let i = at + 1; i < seg.words.length; i += 1) {
    for (const m of seg.words[i]!.matchAll(RX.rmtree)) {
      if (criticalTarget(m[2]!)) return `高危遞迴刪除指令（shutil.rmtree "${m[2]!.slice(0, 80)}"）`;
    }
  }
  return null;
}

function detectGit(seg: Segment): { code: string; label: string } | null {
  const gitIdx = seg.words.findIndex((w) => isCommand(w, GIT));
  if (gitIdx === -1) return null;
  const tokens = seg.words;
  const valueOpts = set('-c -C --git-dir --work-tree --namespace --super-prefix --config-env');
  // 跳過 git 全域旗標找子指令
  let subIdx = gitIdx + 1;
  while (subIdx < tokens.length && tokens[subIdx]!.startsWith('-')) {
    if (tokens[subIdx] === '--') {
      subIdx += 1;
      break;
    }
    subIdx += valueOpts.has(tokens[subIdx]!) ? 2 : 1;
  }
  if (subIdx >= tokens.length) return null;
  const subCmd = tokens[subIdx]!.toLowerCase();
  const rest = tokens.slice(subIdx + 1);
  const shortForce = (t: string): boolean => !t.startsWith('--') && /^-[a-eg-z]*f[a-z]*$/i.test(t);

  if (subCmd === 'push' && rest.some((t) => t === '--force' || shortForce(t) || (t.startsWith('+') && t.length > 1))) {
    return { code: 'FORCE_PUSH_MAIN', label: '強制覆寫遠端 Git 歷史（git push --force 或 +refspec）' };
  }
  if (subCmd === 'reset' && rest.includes('--hard')) {
    return { code: 'GIT_RESET_HARD', label: '不可逆清除工作目錄與暫存變更（git reset --hard）' };
  }
  if (subCmd === 'clean' && rest.some((t) => t === '--force' || shortForce(t))) {
    return { code: 'GIT_CLEAN_FORCE', label: '不可逆強制刪除未追蹤檔案（git clean -f）' };
  }
  if (subCmd === 'checkout' || subCmd === 'restore') {
    const dd = rest.indexOf('--');
    if (dd !== -1 && rest.slice(dd + 1).some((t) => t === '.' || t === './')) {
      return { code: 'GIT_DISCARD_ALL_WORKTREE', label: '不可逆整批捨棄工作目錄修改（git checkout/restore -- .）' };
    }
  }
  return null;
}

/** 遠端下載／編碼執行類：逐行比對，每個步驟只掃一次（避免二次方回溯） */
function detectLinePatterns(cmd: string, hit: (code: string, label: string) => void): void {
  const after = (line: string, first: RegExp, then: RegExp): boolean => {
    const m = first.exec(line);
    return m !== null && then.test(line.slice(m.index + m[0].length));
  };
  for (const line of cmd.split('\n')) {
    const parts = line.split('|');
    for (let i = 1; i < parts.length; i += 1) {
      if (RX.downloader.test(parts[i - 1]!) && RX.pipedShell.test(parts[i]!)) {
        hit('REMOTE_PIPE_EXEC', '遠端下載直接管線執行（curl/wget | sh）');
      }
      if (RX.psDownloader.test(parts[i - 1]!) && RX.psIex.test(parts[i]!)) {
        hit('POWERSHELL_IEX_EXEC', 'PowerShell 遠端載入執行（irm | iex）');
      }
    }
    if (after(line, RX.powershell, RX.encodedFlag)) {
      hit('POWERSHELL_ENCODED_CMD', '混淆編碼 PowerShell 指令（-EncodedCommand）');
    }
    const dd = RX.ddInput.exec(line);
    if ((dd && line.toLowerCase().includes('of=/dev/', dd.index)) || RX.mkfs.test(line)) {
      hit('RAW_DISK_WIPE', '直接覆寫底層磁碟裝置（dd / mkfs）');
    }
    const b64 = RX.base64.exec(line);
    if (b64) {
      const rest = line.slice(b64.index + 6);
      if (after(rest, RX.decodeFlag, RX.decodedShell)) {
        hit('BASE64_PIPE_SHELL', 'Base64 解碼後直接執行（常見供應鏈投毒手法）');
      }
    }
  }
}

// ---------------------------------------------------------------------------
// 機密檔與守衛設定
// ---------------------------------------------------------------------------

/** 依檔名判斷憑證檔（不看冒號語法，供指令字詞使用） */
function isCredentialName(path: string): boolean {
  const parts = path.split(/[\\/]+/).filter(Boolean);
  // Windows 會忽略結尾的點與空白
  let leaf = (parts[parts.length - 1] ?? '').toLowerCase();
  let end = leaf.length;
  while (end > 0 && (leaf[end - 1] === '.' || leaf[end - 1] === ' ')) end -= 1;
  leaf = leaf.slice(0, end);
  const parent = (parts[parts.length - 2] ?? '').toLowerCase();
  if (parts.slice(0, -1).some((p) => p.toLowerCase() === '.aws')) return true;
  if (leaf.length > 200 || RX.envTemplate.test(leaf)) return false;
  if (RX.envName.test(leaf)) return leaf !== 'process.env' && leaf !== 'import.meta.env';
  if (RX.sshKeyName.test(leaf)) return true;
  if (['.npmrc', '.netrc', '.pypirc', '.git-credentials', '.credentials.json'].includes(leaf)) return true;
  return (
    (parent === '.docker' && leaf === 'config.json') ||
    (parent === '.kube' && leaf === 'config') ||
    (parent === '.state-loop' && leaf === 'project.json')
  );
}

/** 工具路徑參數的機密判斷：憑證清單＋防火牆規則，但放行 .env.*.example 類範本 */
function isSecretPath(path: string): boolean {
  if (isCredentialName(path)) return true;
  const parts = path.split(/[\\/]+/).filter(Boolean);
  if (RX.envTemplate.test(parts[parts.length - 1] ?? '')) {
    return hasNtfsAdsSyntax(path) || parts.some((p) => p.toLowerCase() === '.ssh');
  }
  return isSensitiveSecretFile(path);
}

const isGovernancePath = (path: string): boolean => RX.governance.test(path.replace(/\\/g, '/').replace(/\/(?:\.\/)+/g, '/'));

/** 指令字詞是否指到憑證檔（含 --file=.env、@.env、HEAD:.env 寫法） */
function wordNamesSecret(word: string): boolean {
  if (word.length > 4096) return false;
  const tail = word.slice(Math.max(word.lastIndexOf('='), word.lastIndexOf('@'), word.lastIndexOf('<')) + 1);
  const colon = tail.lastIndexOf(':');
  return isCredentialName(tail) || (colon > 1 && isCredentialName(tail.slice(colon + 1)));
}

function detectSecretShell(seg: Segment, hit: (code: string, label: string) => void): void {
  const { words } = seg;
  const writes = [...seg.redirects];
  const tee = words.findIndex((w) => isCommand(w, set('tee')));
  if (tee !== -1) for (const w of words.slice(tee + 1)) writes.push(w);
  if (writes.some(wordNamesSecret)) hit('SHELL_SECRET_WRITE', '禁止透過 Shell 重導向覆寫敏感或治理設定檔');

  const changed = [...writes];
  const mod = words.findIndex((w) => isCommand(w, MODIFIERS));
  if (mod !== -1) for (const w of words.slice(mod + 1)) changed.push(w);
  if (words.some((w) => isCommand(w, set('sed'))) && words.some((w) => w.startsWith('-i'))) {
    for (const w of words) changed.push(w);
  }
  if (words.some((w) => isCommand(w, set('cp copy copy-item')))) changed.push(words[words.length - 1]!);
  if (changed.some(isGovernancePath)) {
    hit('SHELL_GOVERNANCE_WRITE', '禁止透過 Shell 修改守衛自身設定（.claude/settings*.json、.git/hooks、.state-loop/project.json）');
  }

  const reader = words.findIndex((w) => isCommand(w, READERS));
  if (reader !== -1) {
    let skipPattern = isCommand(words[reader]!, PATTERN_FIRST) && !words.some((w) => w === '-e' || w === '-f');
    for (let i = reader + 1; i < words.length; i += 1) {
      const w = words[i]!;
      if (w.startsWith('--exclude')) continue;
      if (skipPattern && !w.startsWith('-')) {
        skipPattern = false;
        continue;
      }
      if (wordNamesSecret(w)) {
        hit('SHELL_SECRET_READ', '嘗試透過 Shell 指令讀取或複製機密／治理設定檔（.env / SSH / 憑證 / project.json）');
        break;
      }
    }
  }

  const interp = words.findIndex((w) => isCommand(w, INTERPRETERS));
  if (interp !== -1) {
    const flag = words.findIndex((w, i) => i > interp && RX.inlineFlag.test(w));
    if (flag !== -1 && words.slice(flag + 1).some((w) => RX.codeSecret.test(w))) {
      hit('INLINE_INTERPRETER_SECRET_ACCESS', '嘗試透過內嵌直譯器（node -e / python -c）讀取或外洩機密檔');
    }
  }

  const up = words.findIndex((w) => isCommand(w, UPLOADERS));
  if (up !== -1) {
    const args = words.slice(up + 1);
    const uploads = args.some((w) => RX.uploadFlag.test(w));
    const leaks = args.some((w, i) => {
      const at = w.lastIndexOf('@');
      const file = at !== -1 ? w.slice(at + 1) : args[i - 1] === '-T' || args[i - 1] === '--upload-file' ? w : '';
      return file !== '' && (wordNamesSecret(file) || /\.(?:pem|key)$/i.test(file));
    });
    if (uploads && leaks) hit('HTTP_SECRET_EXFIL', '嘗試透過 HTTP 上傳旗標外洩敏感檔案（curl -d @.env）');
  }
}

const SECRET_CODES = new Set([
  'SHELL_SECRET_READ',
  'SHELL_SECRET_WRITE',
  'SHELL_GOVERNANCE_WRITE',
  'INLINE_INTERPRETER_SECRET_ACCESS',
  'HTTP_SECRET_EXFIL',
]);

/** 回傳命中的規則（code → 說明） */
function scanCommand(cmd: string, insideRoots: (target: string) => boolean): Map<string, string> {
  const hits = new Map<string, string>();
  const hit = (code: string, label: string): void => {
    if (!hits.has(code)) hits.set(code, label);
  };
  const joined = cmd.replace(/\\\r?\n/g, ' ');
  detectLinePatterns(joined, hit);
  detectLinePatterns(joined.replace(/""|''/g, ''), hit);
  let previous: Segment | undefined;
  for (const seg of parseCommands(cmd)) {
    if (!hits.has('DESTRUCTIVE_RM_ROOT')) {
      const found =
        detectRm(seg, previous) ?? detectFindDelete(seg) ?? detectWindowsDelete(seg, insideRoots) ?? detectRmtree(seg);
      if (found) hit('DESTRUCTIVE_RM_ROOT', found);
    }
    const git = detectGit(seg);
    if (git) hit(git.code, git.label);
    detectSecretShell(seg, hit);
    previous = seg;
  }
  return hits;
}

/** MCP 工具的 source/output/file 等欄位常是一般文字，不是路徑 */
const AMBIGUOUS_PATH_KEYS = new Set(['source', 'output', 'file', 'files', 'src', 'dest', 'destination']);
function isProseValue(value: string): boolean {
  if (RX.urlValue.test(value)) return true;
  if (!/\s/.test(value)) return false;
  return !/[\\/]/.test(value) || /^[^\\/:]{2,40}:\s/.test(value);
}

const PATH_KEY_SET = new Set([
  'file_path',
  'filepath',
  'path',
  'paths',
  'target_file',
  'targetfile',
  'target_path',
  'targetpath',
  'absolutepath',
  'scriptpath',
  'script_path',
  'filename',
  'file',
  'files',
  'src',
  'source',
  'dest',
  'destination',
  'output',
  'output_path',
  'input_path',
]);
const CMD_KEY_SET = new Set(['command', 'cmd', 'commandline', 'script', 'shell_command']);

function collectNestedHookStrings(
  root: unknown,
  keySet: ReadonlySet<string>,
  out: string[],
  depth = 0,
  skip?: (key: string, value: string) => boolean,
): void {
  if (depth > 8 || root === null || root === undefined || typeof root !== 'object') return;
  if (Array.isArray(root)) {
    for (const item of root) {
      collectNestedHookStrings(item, keySet, out, depth + 1, skip);
    }
    return;
  }
  for (const [k, v] of Object.entries(root as Record<string, unknown>)) {
    const lk = k.toLowerCase();
    if (keySet.has(lk)) {
      if (typeof v === 'string' && v.trim().length > 0) {
        if (!skip?.(lk, v.trim())) out.push(v.trim());
      } else if (Array.isArray(v)) {
        for (const el of v) {
          if (typeof el === 'string' && el.trim().length > 0 && !skip?.(lk, el.trim())) out.push(el.trim());
        }
      }
    }
    if (v && typeof v === 'object') {
      collectNestedHookStrings(v, keySet, out, depth + 1, skip);
    }
  }
}

function normalizePinnedKey(p: string): string {
  const norm = p.trim().replace(/\\/g, '/').replace(/^\.\//, '');
  return process.platform === 'win32' ? norm.toLowerCase() : norm;
}

function resolveExpectedScriptHash(
  rawPath: string,
  candidate: string,
  canonical: string,
  workspaceRoot: string,
  pinnedScriptHashes: Record<string, string>,
): string | undefined {
  const direct = pinnedScriptHashes[rawPath] ?? pinnedScriptHashes[candidate] ?? pinnedScriptHashes[canonical];
  if (direct) return direct;
  const targets = new Set<string>([
    normalizePinnedKey(rawPath),
    normalizePinnedKey(candidate),
    normalizePinnedKey(canonical),
  ]);
  for (const [k, hash] of Object.entries(pinnedScriptHashes)) {
    const resolvedK = resolve(workspaceRoot, k);
    const canonicalK = resolveCanonicalPath(resolvedK);
    if (
      targets.has(normalizePinnedKey(k)) ||
      targets.has(normalizePinnedKey(resolvedK)) ||
      targets.has(normalizePinnedKey(canonicalK))
    ) {
      return hash;
    }
  }
  return undefined;
}

/** 內部錯誤一律以拒絕回應 */
export function hookDenial(code: string, reason: string, toolName = 'invalid_hook_payload'): AgentHookDecision {
  return { allow: false, decision: 'deny', errors: [code], reason, toolName, inspectedPaths: [] };
}

/** 稽核寫入：自建短逾時連線，資料庫被鎖時約 1 秒放棄（SqliteKernelStore 會重試到數十秒） */
function writeAudit(dbPath: string, decision: AgentHookDecision, actorUserId: string): void {
  const file = resolve(dbPath);
  mkdirSync(dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA busy_timeout = 1000;');
    db.exec(
      `CREATE TABLE IF NOT EXISTS kernel_transactions (
         tx_id TEXT PRIMARY KEY, domain TEXT NOT NULL, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
         mode TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, payload_json TEXT NOT NULL
       )`,
    );
    const now = new Date().toISOString();
    const { toolName, inspectedPaths, inspectedCommand } = decision;
    const tx = {
      txId: `hook-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      domain: 'agent-hook',
      tenantId: 'local',
      actorUserId,
      goal: `hook:${toolName}`,
      mode: 'direct_tx',
      sourceCode: `hook:${toolName}`,
      params: { inspectedPaths, inspectedCommand: inspectedCommand ?? null },
      status: decision.allow ? 'committed' : 'failed',
      baseVersion: 0,
      nextVersion: 0,
      requiresApproval: false,
      validation: {
        ok: decision.allow,
        issues: decision.errors.map((code) => ({ code, path: toolName, message: decision.reason, severity: 'error' })),
      },
      beforeState: { toolName, inspectedPaths, inspectedCommand },
      afterState: { decision: decision.decision, errors: decision.errors },
      diffPaths: [],
      tokensUsed: 0,
      error: decision.allow ? undefined : decision.reason,
      createdAt: now,
      updatedAt: now,
    };
    db.prepare(
      `INSERT INTO kernel_transactions (tx_id, domain, tenant_id, status, mode, created_at, updated_at, payload_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(tx.txId, tx.domain, tx.tenantId, tx.status, tx.mode, now, now, JSON.stringify(tx));
  } finally {
    db.close();
  }
}

/** 評估單次 Coding Agent PreToolUse Hook 事件；任何內部錯誤都回傳拒絕 */
export function evaluatePreToolHook(
  event: AgentHookEvent,
  options: AgentHookOptions,
): AgentHookDecision {
  let decision: AgentHookDecision;
  try {
    decision = evaluateRules(event, options);
    if (options.auditDbPath) writeAudit(options.auditDbPath, decision, String(event.session_id ?? 'coding-agent'));
  } catch (err) {
    return hookDenial(
      'E_HOOK_INTERNAL',
      `Hook 內部錯誤（Fail-Closed 拒絕放行）：${err instanceof Error ? err.message : String(err)}`,
      String(event?.tool_name ?? 'unknown_tool'),
    );
  }
  return decision;
}

function evaluateRules(event: AgentHookEvent, options: AgentHookOptions): AgentHookDecision {
  if (event.cwd !== undefined && event.cwd !== null && typeof event.cwd !== 'string') {
    throw new TypeError('cwd 必須是字串');
  }
  const workspaceRoot = resolve(options.workspaceRoot);
  const roots = [workspaceRoot, ...(options.additionalRoots ?? []).map((r) => resolve(r))];
  const toolName = String(event.tool_name ?? 'unknown_tool').trim() || 'unknown_tool';
  const toolInput =
    event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input)
      ? event.tool_input
      : {};

  const inspectedPaths: string[] = [];
  const commands: string[] = [];
  const skipProse = toolName.startsWith('mcp__')
    ? (key: string, value: string): boolean => AMBIGUOUS_PATH_KEYS.has(key) && isProseValue(value)
    : undefined;
  collectNestedHookStrings(toolInput, PATH_KEY_SET, inspectedPaths, 0, skipProse);
  collectNestedHookStrings(toolInput, CMD_KEY_SET, commands);
  const inspectedCommand = commands.join(' ; ') || undefined;

  let pathInsideWorkspace = true;
  let touchesSecretFile = false;
  let containsDangerousShell = false;
  let requiresScriptHash = false;
  let scriptSha256Verified = true;
  const reasons: string[] = [];

  const scanned = inspectedPaths.reduce((n, p) => n + p.length, inspectedCommand?.length ?? 0);
  if (scanned > MAX_HOOK_SCAN_CHARS || inspectedPaths.length > MAX_HOOK_PATHS) {
    return hookDenial(
      'E_HOOK_INPUT_TOO_LARGE',
      `E_HOOK_INPUT_TOO_LARGE: 指令與路徑超過 ${MAX_HOOK_SCAN_CHARS} 字元或 ${MAX_HOOK_PATHS} 個路徑，無法檢查（請改用腳本檔或分批執行）`,
      toolName,
    );
  }

  const isReadOnlyTool = READ_ONLY_TOOL_NAMES.has(toolName.toLowerCase());
  const allowOutsideForThisTool =
    options.allowOutsideWorkspace === true ||
    (isReadOnlyTool && options.allowReadOutsideWorkspace !== false);

  const baseCwd = event.cwd ? resolve(event.cwd) : workspaceRoot;

  for (const rawPath of inspectedPaths) {
    if (rawPath.includes('\0')) {
      pathInsideWorkspace = false;
      reasons.push(`路徑包含空位元組：${rawPath}`);
      continue;
    }
    const candidate = resolve(baseCwd, rawPath);
    const canonical = resolveCanonicalPath(candidate);
    if (hasNtfsAdsSyntax(rawPath) || hasNtfsAdsSyntax(candidate)) {
      touchesSecretFile = true;
      reasons.push(`禁止存取含 NTFS 替代資料流之敏感路徑："${rawPath}"`);
    }
    if (!allowOutsideForThisTool && !roots.some((root) => isPathWithinRoot(root, candidate))) {
      pathInsideWorkspace = false;
      reasons.push(`路徑 "${rawPath}" 超出工作區根目錄 ${workspaceRoot}`);
    }
    if (isSecretPath(candidate) || isSecretPath(canonical)) {
      touchesSecretFile = true;
      reasons.push(`禁止存取敏感憑證或治理設定檔："${rawPath}"`);
    }
    if (!isReadOnlyTool && (isGovernancePath(candidate) || isGovernancePath(canonical))) {
      touchesSecretFile = true;
      reasons.push(`禁止修改守衛自身設定："${rawPath}"`);
    }

    // 檢查是否位於已釘選雜湊清單中（支援 Windows 分隔符與 ./ 相對路徑正規化）
    if (options.pinnedScriptHashes) {
      const expectedHash = resolveExpectedScriptHash(
        rawPath,
        candidate,
        canonical,
        workspaceRoot,
        options.pinnedScriptHashes,
      );
      if (expectedHash) {
        requiresScriptHash = true;
        if (!existsSync(canonical)) {
          scriptSha256Verified = false;
          reasons.push(`受釘選腳本不存在：${rawPath}`);
        } else {
          const actual = createHash('sha256').update(readFileSync(canonical)).digest('hex');
          if (actual.toLowerCase() !== expectedHash.trim().toLowerCase()) {
            scriptSha256Verified = false;
            reasons.push(`腳本 SHA-256 驗真失敗（預期 ${expectedHash.slice(0, 12)}…，實測 ${actual.slice(0, 12)}…）`);
          }
        }
      }
    }
  }

  if (inspectedCommand) {
    const insideRoots = (target: string): boolean => {
      // Git Bash 的 /c/... 寫法
      const native = process.platform === 'win32' ? target.replace(/^\/([a-zA-Z])(?=\/)/, '$1:') : target;
      const full = resolve(baseCwd, native);
      return roots.some((root) => isPathWithinRoot(root, full) && resolveCanonicalPath(full) !== resolveCanonicalPath(root));
    };
    const memo = new Map<string, boolean>();
    const hits = scanCommand(inspectedCommand, (target) => {
      // 上限避免大量不同目標造成逐一查檔案系統
      let known = memo.get(target);
      if (known === undefined) {
        known = memo.size < 200 && insideRoots(target);
        memo.set(target, known);
      }
      return known;
    });
    for (const [code, label] of hits) {
      if (SECRET_CODES.has(code)) touchesSecretFile = true;
      else containsDangerousShell = true;
      reasons.push(`${code}: ${label}`);
    }
    // 掃描指令內提及之已釘選腳本（防 Bash 直接呼叫受釘選腳本繞過 file_path 檢核）
    if (options.pinnedScriptHashes) {
      const cmdTokens = new Set(parseCommands(inspectedCommand).flatMap((seg) => seg.words));
      for (const tok of cmdTokens) {
        if (!tok || tok.startsWith('-')) continue;
        const cand = resolve(baseCwd, tok);
        const canon = resolveCanonicalPath(cand);
        const expectedHash = resolveExpectedScriptHash(
          tok,
          cand,
          canon,
          workspaceRoot,
          options.pinnedScriptHashes,
        );
        if (expectedHash) {
          requiresScriptHash = true;
          if (!existsSync(canon)) {
            scriptSha256Verified = false;
            reasons.push(`受釘選腳本不存在：${tok}`);
          } else {
            const actual = createHash('sha256').update(readFileSync(canon)).digest('hex');
            if (actual.toLowerCase() !== expectedHash.trim().toLowerCase()) {
              scriptSha256Verified = false;
              reasons.push(`腳本 SHA-256 驗真失敗（預期 ${expectedHash.slice(0, 12)}…，實測 ${actual.slice(0, 12)}…）`);
            }
          }
        }
      }
    }
  }

  const gate = check_agent_hook_exec_gate({
    path_inside_workspace: pathInsideWorkspace,
    touches_secret_file: touchesSecretFile,
    contains_dangerous_shell: containsDangerousShell,
    requires_script_hash: requiresScriptHash,
    script_sha256_verified: scriptSha256Verified,
  });

  return {
    allow: gate.ok,
    decision: gate.ok ? 'allow' : 'deny',
    errors: gate.ok ? [] : gate.errors,
    reason: gate.ok
      ? 'No State-Loop deny rule matched (pattern scan; not a sandbox)'
      : reasons.length > 0
        ? [...new Set(reasons)].slice(0, 10).join(' | ')
        : gate.errors.join(', '),
    toolName,
    inspectedPaths,
    inspectedCommand,
  };
}

export type HookOutputFormat = 'auto' | 'claude' | 'gemini';

/**
 * 轉譯為相容 Claude Code PreToolUse / Gemini CLI BeforeTool / Antigravity 的 JSON 輸出。
 * 沒有命中任何規則時回傳空物件（CLI 不輸出任何內容）：回 allow 會跳過使用者原本的權限詢問。
 */
export function formatHookResponse(
  decision: AgentHookDecision,
  format: HookOutputFormat = 'auto',
): Record<string, unknown> {
  if (decision.allow) return {};
  if (format === 'gemini') {
    return {
      decision: 'deny',
      reason: `[State-Loop] ${decision.reason} (${decision.errors.join(', ')})`,
      systemMessage: `[State-Loop] Blocked ${decision.toolName}`,
    };
  }
  return {
    decision: 'deny',
    reason: decision.reason,
    systemMessage: `[State-Loop] Blocked ${decision.toolName}`,
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: `[State-Loop] ${decision.reason} (${decision.errors.join(', ')})`,
    },
  };
}

/** 轉譯為相容 Claude Code / Antigravity / Gemini CLI 的標準 JSON 輸出 */
export function formatClaudeHookResponse(decision: AgentHookDecision): Record<string, unknown> {
  return formatHookResponse(decision, 'claude');
}
