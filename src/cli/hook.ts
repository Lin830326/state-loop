import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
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
  /** Cursor beforeShellExecution 的指令在最上層 */
  command?: string;
  /** Antigravity PreToolUse */
  toolCall?: { name?: string; args?: Record<string, unknown> };
  workspacePaths?: string[];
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
  /** 主程式用哪一種 shell 執行指令；預設依工具名稱判斷（Bash、PowerShell），其他工具兩種都掃 */
  shell?: 'sh' | 'powershell' | 'unknown';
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
const PATCH_FILE_LINE = /^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$/gm;

/** 指令與路徑字串總長上限；超過即拒絕（寫檔內容不計入）。 */
export const MAX_HOOK_SCAN_CHARS = 512 * 1024;
const MAX_HOOK_PATHS = 1000;
/** 以下三個上限在碰檔案系統之前檢查：逐段展開實體路徑的成本是二次方 */
const MAX_PATH_CHARS = 4096;
const MAX_PATH_SEGMENTS = 256;
const MAX_TOTAL_SEGMENTS = 8192;
const MAX_NESTING = 64;
/** 斷詞後的字詞總數上限：每個字詞要過多條規則，幾十萬個會拖到秒級 */
const MAX_LEXED_WORDS = 60_000;
class TooManyWords extends Error {}
interface WordCount {
  words: number;
}

/** 本檔所有非單一字元類的正則；測試逐一以重複前綴輸入驗證線性。 */
export const HOOK_PATTERNS = {
  envTemplate: /^\.env(?:\.[a-z0-9_-]{1,30}){0,6}\.(?:example|sample|template|dist|defaults|schema)$/i,
  envName: /^\.env(?:$|[.*?])|\.env$/i,
  sshKeyName: /^id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[ ._~*-])/i,
  codeSecret:
    /(?<!\bprocess)(?<!\bmeta)(?<!\bDeno)(?<!\bBun)\.env(?![A-Za-z0-9_-])(?!(?:\.[A-Za-z0-9_-]{1,30}){0,6}\.(?:example|sample|template|dist|defaults|schema)\b)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.credentials\.json|\.docker[\\/]config\.json|\.kube[\\/]config|\.aws[\\/]|\.state-loop[\\/]project\.json/i,
  governance:
    /(?:^|\/)(?:\.claude\/settings(?:\.local)?\.json|\.git\/hooks(?:\/|$)|\.state-loop\/(?:project\.json|kernel\.sqlite)|\.(?:cursor|codex|agents)\/hooks\.json|\.codex\/config\.toml|\.gemini\/settings\.json)/i,
  /** 核准規則是人的事：state-loop rules approve，以及直接呼叫同一件事的程式 */
  approveRules:
    /(?:state-loop|[\\/]cli\.(?:mjs|ts|js))[^\n]{0,200}?\brules[\s'",[\]()]{1,10}approve\b|\bkernel_rule_approvals\b/i,
  governanceGlob: /(?:^|\/)\.(?:claude|cursor|codex|agents|gemini|state-loop)\/[^/]{0,200}[*?[]/i,
  governanceDir: /(?:^|\/)(?:\.claude|\.state-loop|\.git\/hooks|\.cursor|\.codex|\.agents|\.gemini)$/i,
  governanceCode:
    /\.claude[\\/]{1,4}settings(?:\.local)?\.json|\.git[\\/]{1,4}hooks|\.state-loop[\\/]{1,4}(?:project\.json|kernel\.sqlite)|\.(?:cursor|codex|agents)[\\/]{1,4}hooks\.json|\.codex[\\/]{1,4}config\.toml|\.gemini[\\/]{1,4}settings\.json/i,
  dotNetWrite: /::\s{0,4}(?:WriteAll|AppendAll|Delete|Move|Copy|Create|OpenWrite|Replace)/i,
  inPlace: /^(?:-[a-z]{0,4}i|--in-place)/i,
  tempSub: /^\$(?:env:te?mp|\{env:te?mp\}|env:localappdata\/temp|\{env:localappdata\}\/temp)\/[^/*?]/i,
  catHeredoc: /\$\(\s{0,8}cat\s{1,8}<<(-?)\s{0,8}(['"])([A-Za-z_]\w{0,63})\2[ \t]{0,8}\r?\n/y,
  closeParen: /\s{0,200}\)/y,
  emptyParen: /[ \t]{0,8}\)/y,
  plainDelimiter: /^(?:\\?[\w.-]+|'[^'\\\n]+'|"[^"\\$`\n]+")$/,
  /** 這些寫法會讓「哪裡是引號」和 bash 看法不同 */
  oddQuotes: /\$(?:['"[]|\{(?![^{}'"`$()<\\]{0,60}\}))|\(\(|[)}`]#|\\(?:\r| #)|[$<]\\\n|:\\"|\r(?!\n)|[\0-\x08\v\f\x0e-\x1f]/,
  /** heredoc 以外還出現這些寫法時，也不敢確定 heredoc 從哪裡到哪裡 */
  oddHeredoc: /`|(?<![ \t])\\|\\(?!\n)/,
  escapedDelimiter: /<<-?[ \t]{0,8}\\(?=[\w.-])/g,
  /** 雙引號內的 $(…) 只含一般字元，不會有另一層引號 */
  plainQuotedSubs: /^(?:[^$]|\$(?!\()|\$\([\w ./:=@%+,~|-]{0,400}\))*$/,
  /** 內層引號裡只有一般字元："$(dirname "$0")"，和 bash 看法一定相同 */
  plainInnerQuotes: /\$\((?:[\w ./:=@%+,~|-]|\$\w|"(?:[\w ./:=@%+,~-]|\$\w){0,200}"){1,400}\)/y,
  allPlainInnerQuotes: /\$\((?:[\w ./:=@%+,~|-]|\$\w|"(?:[\w ./:=@%+,~-]|\$\w){0,200}"){1,400}\)/g,
  plainArithmetic: /\$\(\([\w +*/%-]{1,60}\)\)(?!#)/g,
  plainSub: /^\s{0,8}(?:cat|git|date|pwd|basename|dirname|whoami|hostname)\b[^;|&<>`$()\n]{0,400}$|^(?:dirname|basename)(?:[ "\w./-]|\$\w){1,200}$/,
  runVariable: /^(?:PATH|ENV|IFS|BASH\w{0,40}|LD_\w{0,40}|GIT_\w{0,40}|PROMPT_COMMAND|PS\d|\w{0,40}(?:EDITOR|PAGER))\+?=/,
  systemConfig: /^(?:\/etc\/|~\/\.[^/]{0,100}$)/,
  documentFile:
    /[^/]\.(?:md|markdown|mdx|txt|rst|adoc|jsonc?|json5|ya?ml|toml|ini|csv|tsv|html?|s?css|svg|xml|log|sql|py|[cm]?[jt]s|[jt]sx|java|kt|go|rs|c|h|cpp|hpp|cs|rb|php|swift|lua|vue|svelte|alang)$/i,
  codeRunsInput:
    /\b(?:exec\w{0,10}|eval|Function|iex|Invoke-Expression|popen[23]?|system|subprocess|spawn\w{0,6}|fork|child_process|vm|runIn\w{1,12}|run_\w{1,8}|runpy|(?<!\bre\.)_?compile|startfile|import(?=\s{0,4}\()|__import__|importlib|pickle|marshal|ctypes|pty|shell(?=\s{0,4}=)|Interactive\w{1,14}|runsource|runcode|require\s{0,4}\(\s{0,4}[^'"\s])\b/i,
  downloadedCode: /^\s{0,8}(?:\$\(|`)\s{0,8}(?:sudo\s{1,8})?(?:curl|wget|fetch)\b/i,
  downloadedInShell: /(?:^|[;&|\n])\s{0,8}(?:\$\(|`)\s{0,8}(?:sudo\s{1,8})?(?:curl|wget|fetch)\b/i,
  shellCodeFlag: /^-[a-zA-Z]{0,6}c$/,
  nodeCodeFlag: /^-(?:e|p|pe|-eval|-print)$/,
  perlCodeFlag: /^-[a-zA-Z0-9]{0,8}[eE]$/,
  psCodeFlag: /^-c(?:ommand)?$/i,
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
  encodedName: /^-(?:e|en|ec|enc|encodedcommand)$/i,
  uploadFlag: /^(?:-[a-zA-Z]{0,4}[dFT]|--data|--form|--upload-file)/,
  rmtree: /rmtree\s{0,8}\(\s{0,8}(?:os\.path\.expanduser\(\s{0,8})?[rRbBu]{0,2}(['"])((?:(?!\1)[^\n]){0,200})\1/g,
  systemDir:
    /^(?:[a-z]:|\/[a-z]|\/mnt\/[a-z])?\/(?:etc|usr|var|home|root|boot|bin|sbin|lib|lib64|opt|srv|dev|sys|proc|mnt|media|users|system|library|applications|windows|program files|program files \(x86\)|programdata)$/i,
  driveRoot: /^(?:[a-z]:|\/[a-z]|\/mnt\/[a-z])$/i,
  parentDirs: /^\.\.(?:\/\.\.){0,32}$/,
  versionSuffix: /^(python|pypy|ruby|perl|php|node|bash|zsh|ksh)-?\d[\d.]{0,8}$/,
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
  /** 同一個陳述句（以 ; 換行 && || & 分隔）與其中第幾段管線 */
  stmt: number;
  stage: number;
  /** 餵給直譯器的 heredoc 本文 */
  code: string[];
  /** 這段在 <( ) 或 $( ) 裡：輸出成為 outer 的第 at 個字詞 */
  feeds?: { outer: Segment; at: number; file: boolean; prefix: string };
  /** 這段接在子指令的右括號後面：git push $(…) --force，字詞也屬於 outer 那個指令 */
  continues?: Segment;
  /** 這段指令裡有 shell 或直譯器 */
  runs: boolean;
  /** 整串指令都只搬動文字 */
  textOnly: boolean;
}

/** 一段 heredoc 本文，整串斷完詞才知道接收端是誰 */
interface Doc {
  body: string;
  quoted: boolean;
  /** 加入 out 的位置 */
  at: number;
  interpreter?: Segment;
  /** 在原文的範圍（含 $(cat <<'X' … ) 整段） */
  from: number;
  to: number;
}

// ---------------------------------------------------------------------------
// heredoc 本文是不是資料
// ---------------------------------------------------------------------------

/** 指令名稱與參數（略過賦值與 sudo、env、timeout 之類的前綴） */
function headOf(words: string[]): { head: string; args: string[]; sudoShell: boolean } {
  let at = 0;
  let wrapped = false;
  let sudoShell = false;
  for (; at < words.length; at += 1) {
    const w = words[at]!;
    if (isCommand(w, SINK_WRAPPERS)) wrapped = true;
    else if (wrapped && /^(?:-|\d)/.test(w)) {
      sudoShell ||= /^(?:-[a-zA-Z]{0,4}[si]|--shell|--login)$/.test(w);
      // sudo -u root bash：旗標的值不是指令名稱
      if (/^(?:-[ugUpCDRTrth]|--(?:user|group|prompt|chdir|chroot|host))$/.test(w)) at += 1;
    }
    else if (!/^[A-Za-z_]\w{0,60}\+?=/.test(w)) break;
  }
  return { head: words[at] ?? '', args: words.slice(at + 1), sudoShell };
}

/** 會執行輸入、檔案或變數內容的寫法（含流程控制：裡面的輸出可能整組接到管線） */
const mayRunText = ({ words, subs }: Segment, interpreters = true): boolean => {
  const { head, sudoShell } = headOf(words);
  return (
    sudoShell ||
    head.startsWith('$') ||
    words.some((w) => isCommand(w, FED_SHELLS) || (interpreters && isCommand(w, INTERPRETERS))) ||
    isCommand(words[0] ?? '', RUNNING_WORDS) ||
    isCommand(head, RUNNING_WORDS) ||
    !subs.every((sub) => RX.plainSub.test(sub))
  );
};

/** 只搬動文字的指令；不認得的一律當作可能執行 */
function movesTextOnly(words: string[]): boolean {
  let at = 0;
  while (at < words.length && /^[A-Za-z_]\w{0,60}\+?=/.test(words[at]!)) {
    if (RX.runVariable.test(words[at]!)) return false;
    at += 1;
  }
  if (at === words.length) return true;
  if (isCommand(words[at]!, set('timeout')) && /^\d+[smh]?$/.test(words[at + 1] ?? '')) at += 2;
  const head = words[at];
  if (head === undefined) return false;
  const args = words.slice(at + 1);
  if (isCommand(head, GIT)) {
    const sub = args[0] === '-C' ? args[2] : args[0];
    return sub !== undefined && GIT_TEXT_COMMANDS.has(sub) && !args.some((a) => /^--(?:output|exec|ext-diff|textconv|\w{1,8}-pack)/.test(a));
  }
  if (isCommand(head, set('gh glab'))) return /^(?:pr|issue|release|gist|api|mr|repo)$/.test(args[0] ?? '');
  if (isCommand(head, set('sort'))) return args.every((a) => /^-[nru]{1,3}$/.test(a));
  return isCommand(head, TEXT_COMMANDS);
}

/** 寫進去不會被系統自動執行的檔案：文件、資料與原始碼；設定檔、腳本與沒有副檔名的不算 */
const isDocumentFile = (path: string): boolean =>
  /^\/dev\/(?:null|stdout|stderr|tty)$/.test(path) || (!RX.systemConfig.test(path) && (RX.documentFile.test(path) || /^\/tmp\/(?:[\w-]|\$_){1,100}$/.test(path)));

/**
 * 整串指令都只搬動文字、寫出的也都是文件，heredoc 本文才當作資料。
 * 只要出現一個不認得的指令、流程控制或目的檔，本文就照樣掃描：
 * 列舉「哪些寫法會執行」永遠列不完，列舉「哪些寫法安全」漏掉的只是多擋一次。
 */
const onlyMovesText = (segs: Segment[]): boolean =>
  segs.every(
    (s) =>
      !mayRunText(s) &&
      movesTextOnly(s.words) &&
      s.redirects.every(isDocumentFile) &&
      (!s.words.some((w) => isCommand(w, set('tee'))) || s.words.slice(1).every((w) => w === '-a' || isDocumentFile(w))),
  );

/**
 * ps：依 PowerShell 規則（反斜線是一般字元、反引號是跳脫）；否則依 POSIX shell。
 * 引號定界的 heredoc 在整串指令都只搬動文字時是資料，不斷詞；其他一律斷詞。
 */
function lexShell(
  cmd: string,
  count: WordCount,
  ps = false,
  literalBackticks = false,
  heredocs = true,
  executed = false,
): Segment[] {
  const out: Segment[] = [];
  const n = cmd.length;
  let stmt = 0;
  let stage = 0;
  let group = 0;
  /** heredoc 本文的陳述句用負數編號，不和外層的管線混在一起 */
  let bodyStmt = 0;
  let pipeOpen = false;
  let lineStart = 0;
  const docs: Doc[] = [];
  let unquoted: Segment[] = [];
  /** 這串指令定義了函式：之後的同名指令不一定是原本那個 */
  let redefined = false;
  /** 子指令的輸出就在指令的位置，會被拿來執行：$(cat …) */
  let runsOutput = false;
  const noteCommandSub = (): void => {
    runsOutput ||= !has && seg.words.every((w) => /^[A-Za-z_]\w{0,60}\+?=/.test(w));
  };
  const blank = (piped: boolean): Segment => ({
    words: [], redirects: [], piped, herestring: false, subs: [], stmt, stage, code: [], runs: false, textOnly: false,
  });
  let seg = blank(false);
  /**
   * 子指令前後緊接的文字是同一個字詞：fix/$(date)-ref 的 -ref 不是旗標，> $(pwd)/.env 寫入 .env。
   * before 是右括號之前的部分（子指令以 $_ 代表），redirect 表示這個字詞是重新導向的目標。
   */
  type Glue = { before: string; redirect: boolean };
  let glue: Glue | undefined;
  /** 每一層括號開始前、還沒寫完的指令與字詞 */
  const open: Array<{ outer?: Segment; glue?: Glue; heredocs: number }> = [];
  let word = '';
  let has = false;
  let redirectNext = false;
  let heredocNext = false;
  let heredocQuoted = false;
  let heredocTabs = false;
  let heredocAt = 0;
  const pending: Array<{ delim: string; quoted: boolean; tabs: boolean }> = [];
  /** 結尾在哪一行看法不只一種（多了空白、右括號、換行格式混用、沒有結尾）：本文一律掃描 */
  let unclearEnd = /\r\n/.test(cmd) && /(?:^|[^\r])\n/.test(cmd);
  /** 雙引號裡的子指令又有引號："$(echo "a"; rm x "b")"，兩邊認定的字串範圍不同 */
  let nestedQuotes = false;
  /** 正在反引號裡：反引號先於引號結束 */
  let ticks = false;
  let tickDepth = 0;
  /** 這一行是不是 heredoc 的結尾 */
  const endsDoc = (line: string, delim: string, tabs: boolean): boolean => {
    const trimmed = line.trim();
    if (!trimmed.startsWith(delim)) return false;
    const raw = line.endsWith('\r') ? line.slice(0, -1) : line;
    if ((tabs ? raw.replace(/^\t+/, '') : raw) === delim) return true;
    if (trimmed === delim || trimmed[delim.length] === ')') unclearEnd = true;
    return false;
  };
  let noSingle = false;
  let noDouble = false;
  let noEscapedClose = false;
  let noCatIdiom = false;
  let noHereString = false;
  let noBlockComment = false;

  const endWord = (): void => {
    const joined = glue;
    glue = undefined;
    if (!has) {
      if (joined?.redirect) seg.continues?.redirects.push(joined.before);
      return;
    }
    const whole = (joined?.before ?? '') + word;
    count.words += 1;
    if (count.words > MAX_LEXED_WORDS) throw new TooManyWords();
    if (heredocNext) {
      unclearEnd ||= !RX.plainDelimiter.test(cmd.slice(heredocAt, i));
      pending.push({ delim: word.replace(/\\/g, ''), quoted: heredocQuoted, tabs: heredocTabs });
      heredocNext = false;
    } else if (redirectNext || joined?.redirect) {
      seg.redirects.push(whole);
      seg.continues?.redirects.push(whole);
      redirectNext = false;
    } else {
      seg.words.push(word);
      seg.continues?.words.push(whole);
      seg.runs ||= isCommand(word, FED_SHELLS) || isCommand(word, INTERPRETERS);
      pipeOpen = false;
    }
    word = '';
    has = false;
  };
  /** hard：陳述句結束（在括號內不算，整組仍可接管線） */
  const endSegment = (piped = false, hard = false): void => {
    endWord();
    redirectNext = false;
    unclearEnd ||= heredocNext;
    heredocNext = false;
    if (seg.words.length > 0 || seg.redirects.length > 0 || seg.subs.length > 0) out.push(seg);
    if (piped) {
      stage += 1;
      pipeOpen = true;
    } else if (hard && group === 0 && !pipeOpen) {
      stmt += 1;
      stage = 0;
    }
    seg = blank(piped || (pipeOpen && seg.piped));
  };
  /** 子指令或括號開始：先結束目前這段並記住它；feeds 表示輸出會成為那個指令的字詞或檔案 */
  const openGroup = (feeds?: 'word' | 'file'): void => {
    const outer = seg.continues ?? seg;
    const at = outer.words.length;
    // x=$(a)$(b)：後面那個也只是存起來
    const prefix = feeds !== 'word' ? '' : word || (/^\w{1,60}\+?=/.test(glue?.before ?? '') ? glue!.before : '');
    const redirect = redirectNext || (glue?.redirect ?? false);
    // PowerShell 的 $(…)-f 是兩個引數，v$(…)-f 才是一個
    const joins = feeds !== undefined && (!ps || redirect || word !== '' || glue !== undefined);
    // 只留頭尾：上萬個子指令連成一個字詞時才不會是二次方
    const sofar = (glue?.before ?? '') + word;
    const inner = joins ? { before: `${sofar.length > 120 ? sofar.slice(0, 60) + sofar.slice(-60) : sofar}$_`, redirect } : undefined;
    if (inner?.redirect && /[/_-]$/.test(word)) {
      // > docs/$(date).md：右括號之後才知道完整的目標，docs/ 不是目標
      word = '';
      has = false;
    }
    endSegment();
    if (feeds) seg.feeds = { outer, at, file: feeds === 'file', prefix };
    // bash 的一般括號不會出現在指令中間；PowerShell 的 (…) 可以當參數
    open.push({ outer: (feeds || ps) && (outer.words.length > 0 || redirect) ? outer : undefined, glue: inner, heredocs: pending.length });
    group += 1;
  };
  const closeGroup = (): void => {
    endSegment();
    group = Math.max(0, group - 1);
    const { outer, glue: around, heredocs: before = 0 } = open.pop() ?? {};
    // $(cat <<'X') 的本文不在下一行
    unclearEnd ||= pending.length > before;
    if (!outer) return;
    seg.continues = outer;
    seg.runs = outer.runs;
    glue = around;
  };
  const add = (text: string): void => {
    word += text;
    has = true;
  };
  /** 讀掉 heredoc 本文，回傳下一個要讀的位置 */
  const readHeredocs = (from: number): number => {
    const interpreter = out.slice(lineStart).find((s) => s.words.some((w) => isCommand(w, INTERPRETERS)));
    let i = from;
    // 用索引走訪：逐次 shift() 在幾萬個 heredoc 時是二次方
    let at = 0;
    for (; at < pending.length && i < n; at += 1) {
      const { delim, tabs, quoted } = pending[at]!;
      const start = i;
      let stop = n;
      let closed = false;
      while (i < n && !closed) {
        let end = cmd.indexOf('\n', i);
        if (end === -1) end = n;
        closed = endsDoc(cmd.slice(i, end), delim, tabs);
        // 未加引號的本文，行尾反斜線會把兩行接成一行：結尾可能提早或延後
        if (!quoted && cmd[i - 2] === '\\') unclearEnd = true;
        if (closed) stop = i;
        i = end + 1;
      }
      unclearEnd ||= !closed;
      docs.push({ quoted, body: cmd.slice(start, stop), at: out.length, interpreter, from: start, to: stop });
    }
    pending.splice(0, at);
    return i;
  };
  /** 雙引號內的 $(cat <<'X' … X)：本文先記下，回傳右括號後的位置；不是這個寫法回傳 -1 */
  const skipCatHeredoc = (at: number): number => {
    if (noCatIdiom || seg.runs) return -1;
    RX.catHeredoc.lastIndex = at;
    const m = RX.catHeredoc.exec(cmd);
    if (!m) return -1;
    const start = RX.catHeredoc.lastIndex;
    let i = start;
    while (i < n) {
      let end = cmd.indexOf('\n', i);
      if (end === -1) end = n;
      const done = endsDoc(cmd.slice(i, end), m[3]!, m[1] === '-');
      const stop = i;
      i = end + 1;
      if (!done) continue;
      RX.closeParen.lastIndex = Math.min(i, n);
      if (!RX.closeParen.test(cmd)) break;
      docs.push({ body: cmd.slice(start, stop), quoted: true, at: out.length, from: at, to: RX.closeParen.lastIndex });
      return RX.closeParen.lastIndex;
    }
    noCatIdiom = true;
    return -1;
  };
  /** 雙引號字串：回傳 [結束引號位置, 內容]；找不到回傳 null */
  const readDouble = (from: number): [number, string] | null => {
    let j = from;
    let kept = from;
    let body = '';
    const mark = docs.length;
    while (j < n && cmd[j] !== '"' || (ps && cmd[j] === '"' && cmd[j + 1] === '"')) {
      // "C:\$(" 的反斜線不當跳脫，但 bash 會：不可當成子指令
      if (cmd[j] === '$' && cmd[j + 1] === '(' && (ps || cmd[j - 1] !== '\\')) {
        const after = skipCatHeredoc(j);
        if (after !== -1) {
          body += cmd.slice(kept, j);
          j = kept = after;
          continue;
        }
        RX.plainInnerQuotes.lastIndex = j;
        if (!ps && RX.plainInnerQuotes.test(cmd)) {
          j = RX.plainInnerQuotes.lastIndex;
          continue;
        }
      }
      if (ps) j += cmd[j] === '`' || cmd[j] === '"' ? 2 : 1;
      // `\"` 是跳脫；但 `C:\"` 是磁碟根目錄後接結束引號
      else j += !noEscapedClose && cmd[j] === '\\' && cmd[j - 1] !== ':' ? 2 : 1;
    }
    if (j < n) return [j, body + cmd.slice(kept, j)];
    // 這個引號沒有成對：裡面記下的本文會照一般字元再讀一次
    docs.length = mark;
    if (ps || noEscapedClose) return null;
    // cmd 的反斜線不是跳脫："C:\dir\"
    noEscapedClose = true;
    return readDouble(from);
  };

  let i = 0;
  while (i < n) {
    const c = cmd[i]!;
    const next = cmd[i + 1] ?? '';
    // \v、\f 在 PowerShell 是空白；一律當分隔字元，寧可多掃
    if (c === ' ' || c === '\t' || c === '\r' || c === '\v' || c === '\f') {
      // << 後面緊接這些字元時，它們就是 heredoc 的結尾字
      if (heredocNext && !has && !ps && c !== ' ' && c !== '\t') add(c);
      else endWord();
      i += 1;
    } else if (c === '\n') {
      endSegment(false, pending.length === 0);
      i += 1;
      if (heredocs && pending.length > 0) {
        i = readHeredocs(i);
        // 本文讀完後陳述句才算結束
        if (group === 0 && !pipeOpen) {
          stmt += 1;
          stage = 0;
          seg = blank(false);
        }
      }
      lineStart = out.length;
    } else if (c === '#' && !has && (i === 0 || /[\s;&|()<>]/.test(cmd[i - 1]!))) {
      const end = cmd.indexOf('\n', i);
      // 反引號裡的註解到反引號就結束，不是到行尾
      nestedQuotes ||= !ps && cmd.slice(i, end === -1 ? n : end).includes('`');
      i = end === -1 ? n : end;
    } else if (ps && c === '<' && next === '#') {
      // <# … #> 區塊註解；沒有結尾或接在字詞中間時當一般字元，不可讓 # 吃掉整行
      const end = has || noBlockComment ? -1 : cmd.indexOf('#>', i + 2);
      if (end === -1) {
        noBlockComment ||= !has;
        add('<#');
        i += 2;
      } else i = end + 2;
    } else if (ps && c === '@' && (next === "'" || next === '"') && !noHereString && /^\r?\n/.test(cmd.slice(i + 2, i + 4))) {
      const end = cmd.indexOf(`\n${next}@`, i + 2);
      if (end === -1) {
        noHereString = true;
        continue;
      }
      const body = cmd.slice(cmd.indexOf('\n', i) + 1, end);
      if (next === '"') collectSubstitutions(body, seg.subs, true);
      add(body);
      i = end + 3;
    } else if (c === "'" && !noSingle) {
      let end = cmd.indexOf("'", i + 1);
      while (ps && end !== -1 && cmd[end + 1] === "'") end = cmd.indexOf("'", end + 2);
      if (end === -1) {
        noSingle = true;
        continue;
      }
      const body = cmd.slice(i + 1, end);
      nestedQuotes ||= ticks && body.includes('`');
      add(ps ? body.replace(/''/g, "'") : body);
      i = end + 1;
    } else if (c === '"' && !noDouble) {
      const found = readDouble(i + 1);
      if (!found) {
        noDouble = true;
        continue;
      }
      const [j, body] = found;
      nestedQuotes ||= ticks || (!ps && unclearSubs(body));
      if (!literalBackticks) collectSubstitutions(body, seg.subs, ps);
      add(ps ? body.replace(/`(["'`$])|"(")/g, '$1$2') : body.replace(/\\"/g, '"'));
      i = j + 1;
    } else if (c === '\\' && !ps) {
      nestedQuotes ||= next === '`';
      if (next === '\n') i += 2;
      else if (next === '\r' && cmd[i + 2] === '\n') i += 3;
      else if (next === '' && has && !word.endsWith(':')) i += 1; // 結尾的換行已被去掉
      else if (next === '\\') {
        add(c);
        i += 2;
      } else if (next !== '' && ' \t;|&()<>\'"$`'.includes(next) && !(next === ' ' && (!has || word.endsWith(':')))) {
        add(next);
        i += 2;
      } else {
        // \push、\-f 就是 push、-f；字詞中間的可能是 Windows 路徑，留著
        if (has || !/[\w-]/.test(next)) add(c);
        i += 1;
      }
    } else if (c === '`' && ps) {
      if (next === '\n') i += 2;
      else if (next === '\r' && cmd[i + 2] === '\n') i += 3;
      else {
        add(next);
        i += 2;
      }
    } else if (c === '`' && !literalBackticks) {
      ticks = !ticks;
      noteCommandSub();
      // 反引號裡的括號沒有成對時，不能確定哪個右括號結束哪一層
      if (!ticks) nestedQuotes ||= open.length !== tickDepth;
      if (ticks) openGroup('word');
      else closeGroup();
      tickDepth = open.length;
      i += 1;
    } else if (c === '$' && next === '{' && !ps && /[\s|]/.test(cmd[i + 2] ?? '')) {
      // bash 5.3：${ 指令; } 與 ${| 指令; } 會執行裡面的指令
      noteCommandSub();
      openGroup('word');
      i += cmd[i + 2] === '|' ? 3 : 2;
    } else if (c === '$' && next === '{') {
      // 只往後找 64 字元：整串找會讓重複的 ${ 變成二次方
      const end = cmd.slice(i + 2, i + 63).indexOf('}');
      const stop = end === -1 ? i + 2 : i + 3 + end;
      add(cmd.slice(i, stop));
      i = stop;
    } else if (c === '$' && next === '(') {
      noteCommandSub();
      openGroup('word');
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
        if (seg.continues) seg.continues.herestring = true;
        i += 3;
      } else if (next === '<') {
        heredocNext = true;
        heredocTabs = cmd[i + 2] === '-';
        i += heredocTabs ? 3 : 2;
        while (cmd[i] === ' ' || cmd[i] === '\t') i += 1;
        heredocAt = i;
        heredocQuoted = cmd[i] === "'" || cmd[i] === '"' || cmd[i] === '\\';
      } else i += 1;
    } else if ((c === '{' || c === '}') && (has || (c === '{' && next === '}'))) {
      add(c);
      i += 1;
    } else if (c === '|' && next !== '|') {
      endSegment(true);
      i += 1;
    } else if (c === '(' || c === '{') {
      RX.emptyParen.lastIndex = i + 1;
      if (c === '(' && (has || seg.words.length > 0) && RX.emptyParen.test(cmd)) redefined = true;
      openGroup(c === '(' && cmd[i - 1] === '<' ? 'file' : undefined);
      i += 1;
    } else if (c === ')' || c === '}') {
      closeGroup();
      i += 1;
    } else if (c === '&' && next === '>' && !ps) {
      // &> 檔案：重新導向，後面的字詞仍屬於這個指令
      endWord();
      i += 1;
    } else if (c === ';' || c === '&' || c === '|') {
      endSegment(false, true);
      i += c === next && (c === '&' || c === '|') ? 2 : 1;
    } else {
      add(c);
      i += 1;
    }
  }
  endSegment();

  if (!ps && heredocs) {
    // 只有寫法夠單純時才相信自己找到的 heredoc 範圍，否則本文當指令掃描
    let outside = '';
    let kept = 0;
    for (const { from, to } of docs) {
      outside += cmd.slice(kept, from);
      kept = to;
    }
    outside = (outside + cmd.slice(kept)).replace(RX.escapedDelimiter, '<<').replace(RX.plainArithmetic, '0');
    const odd = (docs.length > 0 && unclearEnd) || nestedQuotes || noSingle || noDouble || noEscapedClose || RX.oddQuotes.test(outside);
    unclearEnd ||= odd || (docs.length > 0 && RX.oddHeredoc.test(outside));
    if (odd) unquoted = scanUnquoted(cmd);
  }
  if (docs.length === 0 && !out.some((s) => s.subs.length > 0)) return [...out, ...unquoted];
  const textOnly = !ps && !executed && !redefined && !runsOutput && !unclearEnd && onlyMovesText(out);
  for (const s of out) s.textOnly = textOnly;
  if (docs.length === 0) return [...out, ...unquoted];
  // 沒有 shell 會執行文字時，本文裡的反引號是 Markdown，不是子指令
  const literalTicks = !executed && !redefined && !runsOutput && !unclearEnd && !out.some((s) => mayRunText(s, false));
  const toShell = !ps && (executed || out.some((s) => s.words.some((w) => isCommand(w, FED_SHELLS))));
  const merged: Segment[] = [];
  let taken = 0;
  for (const doc of docs) {
    while (taken < doc.at) merged.push(out[taken++]!);
    if (doc.quoted && textOnly) continue;
    doc.interpreter?.code.push(doc.body);
    for (const line of doc.body.split('\n')) {
      // 沒加引號的本文交給 shell 時，\` 會先還原成 ` 再執行
      const readings = toShell && !doc.quoted && line.includes('\\`') ? [line, line.replace(/\\([\\`])/g, '$1')] : [line];
      for (const text of readings) {
        bodyStmt -= 1000;
        for (const s of lexShell(text, count, ps, doc.quoted && literalTicks, false)) {
          s.stmt = bodyStmt + s.stmt;
          merged.push(s);
        }
      }
    }
  }
  while (taken < out.length) merged.push(out[taken++]!);
  return [...merged, ...unquoted];
}

/** 雙引號內容裡的 $(…) 或反引號是否還有另一層引號、括號或跳脫：看不出它在哪裡結束 */
function unclearSubs(body: string): boolean {
  const live = body.replace(RX.allPlainInnerQuotes, (sub) => (/\bcase\b/.test(sub) ? sub : '')).replace(/\\[\\$`"]/g, '');
  if (/\$\{[\s|]/.test(live)) return true;
  if (live.includes('`') && (body.includes('\\`') || live.split('`').length % 2 === 0)) return true;
  return live.includes('$(') && (!RX.plainQuotedSubs.test(live) || /\bcase\b/.test(live) || /\$\([^)]{0,400}\\/.test(body));
}

/** 引號範圍不確定時的保險：不理會引號與註解，凡是可能在指令位置的文字都當指令看 */
function scanUnquoted(cmd: string): Segment[] {
  // 單引號裡只有括號時是文字，不可跟著變成子指令的邊界
  const bare = (text: string): string =>
    text.replace(/'[()]{1,9}'/g, '_').replace(/\$?['"]|#/g, '').replace(/`/g, '\n').replace(/\\(?=[\s;|&()<>$])/g, ' ');
  const texts = [bare(cmd)];
  // 註解或引號裡的行尾反斜線不會接續下一行：兩種讀法都看
  if (/\\\r?\n/.test(cmd)) texts.push(bare(cmd.replace(/\\\r?\n/g, '')));
  // git push `…` --force：反引號後面的字詞仍屬於原本的指令
  if (cmd.includes('`')) texts.push(bare(cmd.replace(/\\\r?\n/g, '').replace(/`[^`]*`/g, ' ')));
  return texts.flatMap((text, k) => {
    // 會執行的文字一定在某一段的開頭，echo、grep 後面的只是參數
    const segs = lexShell(text, { words: 0 }, false, true, false).filter((s) => !isCommand(headOf(s.words).head, set('echo printf grep egrep fgrep rg')));
    for (const s of segs) s.stmt -= (k + 1) * 100_000_000;
    return segs;
  });
}

/** 取出雙引號字串內的 $( ) 與反引號內容（它們仍會執行） */
function collectSubstitutions(body: string, out: string[], ps: boolean): void {
  let i = 0;
  while (i < body.length) {
    if (ps ? body[i] === '`' : body[i] === '\\' && (body[i + 1] === '`' || body[i + 1] === '\\')) i += 2;
    else if (body[i] === '$' && body[i + 1] === '(') {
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
  // 只限制檔名長度：很長的目錄前綴不可讓指令名稱躲過比對
  const slash = Math.max(word.lastIndexOf('/'), word.lastIndexOf('\\'));
  if (word.length - slash > 64) return false;
  const base = word.slice(slash + 1).toLowerCase();
  const plain = base.replace(/\.exe$/, '');
  // python3.12、ruby3.2、bash-5.2
  return names.has(plain) || names.has(plain.replace(RX.versionSuffix, '$1')) || (word.length <= 260 && names.has(word.replace(/\\/g, '').toLowerCase()));
}

const set = (s: string): ReadonlySet<string> => new Set(s.split(' '));
const SHELL_RUNNERS = set('sh bash zsh dash ksh eval ssh cmd powershell pwsh su wsl iex invoke-expression watch parallel trap');
const BARE_SHELLS = set('sh bash zsh dash ksh pwsh powershell iex invoke-expression');
const READERS = set('cat head tail less more type get-content gc sed awk grep printenv base64 xxd od strings cp copy tar zip');
const FED_SHELLS = set('sh bash zsh dash ksh eval ssh cmd powershell pwsh su wsl iex invoke-expression source .');
const PIPE_TARGETS = set('sh bash zsh dash ksh ash fish pwsh powershell node nodejs deno bun python python3 pypy py perl ruby php iex invoke-expression');
const PS_HOSTS = set('powershell pwsh cmd');
const DOWNLOADERS = set('curl wget fetch');
const PS_DOWNLOADERS = set('irm iwr invoke-restmethod invoke-webrequest');
const IEX = set('iex invoke-expression');
const CODE_INTERPRETERS = set('node nodejs python python3 py perl ruby php');
const COPIERS = set('cp copy copy-item cpi install');
const MOVERS = set('mv move move-item mi rename-item ren rni');
const REMOVERS = set('rm rmdir rd del erase remove-item ri');
const CHDIR = set('cd pushd set-location sl chdir');
const SINK_WRAPPERS = set('sudo doas env nohup time nice command stdbuf timeout do then else if while !');
/** 出現時，前後的文字可能被執行 */
const RUNNING_WORDS = set('xargs exec eval source . alias coproc function trap if while until for case select do then else ! {');
const TEXT_COMMANDS = set('cat tee echo printf cd mkdir ls pwd touch test [ true : wc head tail grep egrep fgrep jq diff stat date basename dirname');
const GIT_TEXT_COMMANDS = set(
  'add commit status diff log show push pull fetch checkout switch branch rev-parse tag notes merge stash rm restore remote ls-files',
);
const WRAPPERS = set('sudo doas env nohup time nice command xargs stdbuf timeout do then else if while !');
const GOVERNANCE_READERS = set(
  'cat head tail less more type get-content gc grep egrep fgrep rg findstr select-string sls ls dir get-childitem gci ' +
    'stat wc file diff cmp md5sum sha1sum sha256sum get-filehash get-item gi test-path resolve-path echo printf ' +
    'write-host write-output jq test [ [[ popd realpath readlink basename dirname',
);
const PATTERN_FIRST = set('grep sed awk');
/** 指到設定資料夾也不會改裡面內容的指令 */
const FOLDER_SAFE = set('mkdir md du tree zip gh glab code open explorer start claude for export declare local readonly join-path split-path compress-archive');
const INTERPRETERS = set('node nodejs python python3 py perl ruby php pwsh powershell');
const PYTHONS = set('python python3 py');
const NODES = set('node nodejs deno bun');
const UPLOADERS = set('curl wget http');
const MODIFIERS = set('rm mv del erase remove-item ri set-content add-content out-file');
const RM = set('rm');
const GIT = set('git');
const FIND = set('find');
const RMDIR = set('rmdir rd');
const DEL = set('del erase');
const PS_DELETE = set('remove-item ri rm del rd rmdir erase');

/** 展開巢狀指令（bash -c "..."、ssh host "..."、$( )），回傳所有指令段 */
function parseCommands(cmd: string, ps: boolean, count: WordCount): Segment[] {
  const all: Segment[] = [];
  let unit = 0;
  const visit = (text: string, depth: number, asPs: boolean, executed = false): void => {
    const segs = lexShell(text, count, asPs, false, true, executed);
    // 不同層的陳述句編號不可混在一起
    unit += 1;
    for (const s of segs) {
      s.stmt += (s.stmt < 0 ? -unit : unit) * 1_000_000_000;
      // 內層文字可能只是腳本的參數，開頭的 $(curl …) 不一定是指令
      if (depth > 0 && s.feeds && !s.feeds.file && s.feeds.at === 0) s.feeds = undefined;
    }
    const feedsShell = segs.some(
      (s) => (s.piped || s.herestring) && s.words.length <= 3 && s.words.some((w) => isCommand(w, BARE_SHELLS)),
    );
    for (const seg of segs) {
      all.push(seg);
      if (depth >= 4) continue;
      // bash -c "$(…)"：子指令印出的東西會再被執行
      const runs = executed || seg.words.some((w) => isCommand(w, FED_SHELLS));
      for (const sub of seg.subs) visit(sub, depth + 1, asPs, runs || !seg.textOnly);
      // $SHELL -c "…"
      const variable = (seg.words[0] ?? '').startsWith('$') && seg.words.includes('-c') ? 1 : 0;
      const runner = feedsShell ? 0 : seg.words.findIndex((w) => isCommand(w, SHELL_RUNNERS)) + 1 || variable;
      if (!feedsShell && runner === 0) continue;
      const psHost = runner > 0 && isCommand(seg.words[runner - 1]!, PS_HOSTS);
      for (let i = runner; i < seg.words.length; i += 1) {
        const w = seg.words[i]!;
        if (!/[\s;|&()]/.test(w)) continue;
        visit(w, depth + 1, asPs);
        if (psHost && !asPs) visit(w, depth + 1, true);
      }
    }
  };
  visit(cmd, 0, ps);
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
      const unix = t.replace(/\\/g, '/');
      if (RX.tempSub.test(unix) && !unix.includes('..')) continue;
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
  const flags = rest.includes('--') ? rest.slice(0, rest.indexOf('--')) : rest;
  const dryRun = flags.some((t) => t === '--dry-run' || /^-[dfiqxX]{0,8}n[dfinqxX]{0,8}$/.test(t));
  if (subCmd === 'clean' && !dryRun && rest.some((t) => t === '--force' || shortForce(t))) {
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

/** 後面要接一個值的旗標：那個值不是腳本 */
const VALUE_FLAGS = /^(?:-[rWXC]|--require|--import|--loader|--conditions|--env-file)$/;
/** 只把標準輸入當資料讀的模組 */
const DATA_MODULES = set('json.tool gzip base64 csv tabnanny tokenize');

/**
 * 直譯器收到下載內容時，只有這三種寫法當作資料，其餘都可能執行它：
 * 讀資料的模組（-m json.tool）、只解析輸入的短程式（-c／-e）、指定的腳本檔。
 */
function stdinIsData(words: string[]): boolean {
  if (!isCommand(words[0]!, CODE_INTERPRETERS)) return false;
  const harmless = isCommand(words[0]!, PYTHONS) ? /^-[uBsEIObdqS]{1,6}$/
    : isCommand(words[0]!, NODES) ? /^--(?!interactive|eval|print)[a-z][\w-]{0,40}(?:=\S{0,200})?$/
    : /^-(?:M[A-Z][\w:]{1,40}|r(?!debug|irb|pry)[\w/-]{2,30}|0\d{0,3}|[wnpla]{1,5})$/;
  for (let i = 1; i < words.length; i += 1) {
    const w = words[i]!;
    if (!VALUE_FLAGS.test(w) && harmless.test(w)) continue;
    if (RX.inlineFlag.test(w)) return !RX.codeRunsInput.test(words[i + 1] ?? 'exec');
    if (w.startsWith('-m')) return DATA_MODULES.has(w.slice(2) || (words[i + 1] ?? ''));
    if (VALUE_FLAGS.test(w)) i += 1;
    // 只有第一個非旗標參數可能是腳本；不認得的旗標（例如 -i）不放行
    else return !w.startsWith('-') && /\.(?:py|js|mjs|cjs|ts|pl|rb|php)$/i.test(w);
  }
  return false;
}

/** 這個指令（已去掉 sudo、env 之類的前綴）會把標準輸入當程式執行 */
const runsStdin = (words: string[]): boolean =>
  (isCommand(words[0]!, PIPE_TARGETS) && !stdinIsData(words)) || (isCommand(words[0]!, set('source .')) && words[1] === '/dev/stdin');

/** 第一個既不是旗標也不是旗標值的參數（通常是腳本）；沒有則回傳 -1 */
function firstOperand(head: string, args: string[]): number {
  const takesValue = isCommand(head, CODE_INTERPRETERS) ? VALUE_FLAGS : /^[-+][a-zA-Z]{0,6}[oO]$/;
  for (let i = 0; i < args.length; i += 1) {
    if (!/^[-+]./.test(args[i]!)) return i;
    if (takesValue.test(args[i]!)) i += 1;
  }
  return -1;
}

/** 後面接程式碼的旗標：bash -c、python3 -uc、node -e、perl -lne、php -r */
function codeFlagOf(head: string): RegExp {
  if (isCommand(head, NODES)) return RX.nodeCodeFlag;
  if (isCommand(head, set('perl ruby'))) return RX.perlCodeFlag;
  if (isCommand(head, set('php'))) return /^-r$/;
  return isCommand(head, set('powershell pwsh')) ? RX.psCodeFlag : RX.shellCodeFlag;
}

/** 接在這些字詞後面的那個字詞會被執行；file：它是檔案，否則是程式碼本身 */
function runsWordAt(before: string[], file: boolean): boolean {
  const { head, args } = headOf(before);
  if (file) return (isCommand(head, PIPE_TARGETS) || isCommand(head, set('source .'))) && firstOperand(head, args) === -1;
  if (head === '' || isCommand(head, set('eval iex invoke-expression'))) return true;
  // node app.js -p "$(curl …)"：旗標屬於腳本，不是直譯器
  return isCommand(head, PIPE_TARGETS) && codeFlagOf(head).test(args.at(-1) ?? '') && firstOperand(head, args.slice(0, -1)) === -1;
}

/** 到目前為止的字詞是會把標準輸入當程式的指令：接下來的 here-string 會被執行 */
function runsHereString(before: string[]): boolean {
  const { head, args } = headOf(before);
  if (head === '') return false;
  // bash check.sh <<< "…"：輸入是腳本的資料
  const script = isCommand(head, BARE_SHELLS) ? firstOperand(head, args) : -1;
  if (script !== -1 && !/^(?:-|\/dev\/(?:stdin|fd\/0))$/.test(args[script]!) && !args.slice(0, script).some((w) => /^-[a-zA-Z]{0,6}[cs]/.test(w))) return false;
  return runsStdin([head, ...args]);
}

/** 第 at 個字詞之前的部分；只留頭尾，上萬個 $(…) 接在同一個指令後面時才不會是二次方 */
const wordsBefore = (words: string[], at: number): string[] =>
  at <= 100 ? words.slice(0, at) : [...words.slice(0, 60), ...words.slice(at - 40, at)];

/** 遠端下載／編碼執行類：依斷詞後的管線段判斷，引號內的文字是資料 */
function detectPipelines(segs: Segment[], hit: (code: string, label: string) => void): void {
  const stages = new Map<string, { download: boolean; psDownload: boolean; decode: boolean }>();
  for (const { words, redirects, stmt, stage, feeds, herestring } of segs) {
    const has = (names: ReadonlySet<string>): boolean => words.some((w) => isCommand(w, names));
    const fedTo = feeds ? [...wordsBefore(feeds.outer.words, feeds.at), feeds.prefix].filter(Boolean) : [];
    // x=$(curl …) 只是存起來
    const stored = feeds?.prefix && headOf(fedTo).head === '';
    // $(which curl) 印出的是路徑
    const fetched = has(DOWNLOADERS) && !isCommand(words[0] ?? '', set('which type whereis hash'));
    if (feeds && !stored && fetched && (runsWordAt(fedTo, feeds.file) || (feeds.outer.herestring && runsHereString(fedTo)))) {
      hit('REMOTE_PIPE_EXEC', '遠端下載直接執行（bash <(curl …)、eval $(curl …)）');
    }
    // 引號內的文字：Python、Node 等程式碼裡的反引號不是子指令，shell 程式碼才看中間的 ; $(curl …)
    const inShell = !words.some((w) => isCommand(w, CODE_INTERPRETERS));
    const code = words.findIndex((w) => (inShell ? RX.downloadedInShell : RX.downloadedCode).test(w));
    const given = words.slice(0, Math.max(code, 0));
    if (code !== -1 && !/^\w{1,60}\+?=/.test(words[code]!) && (runsWordAt(given, false) || (herestring && runsHereString(given)))) {
      hit('REMOTE_PIPE_EXEC', '遠端下載直接執行（bash -c "$(curl …)"）');
    }
    const head = words[0] ?? '';
    const before = stage > 0 ? stages.get(`${stmt}:${stage - 1}`) : undefined;
    const target = before && (before.download || before.decode) ? headOf(words) : undefined;
    if (before && target && (target.sudoShell || runsStdin([target.head, ...target.args]))) {
      if (before.download) hit('REMOTE_PIPE_EXEC', '遠端下載直接管線執行（curl/wget | sh）');
      if (before.decode) hit('BASE64_PIPE_SHELL', 'Base64 解碼後直接執行（常見供應鏈投毒手法）');
    }
    if (before?.psDownload && isCommand(head, IEX)) hit('POWERSHELL_IEX_EXEC', 'PowerShell 遠端載入執行（irm | iex）');
    const key = `${stmt}:${stage}`;
    const info = stages.get(key) ?? { download: before?.download ?? false, psDownload: false, decode: before?.decode ?? false };
    info.download ||= has(DOWNLOADERS);
    info.psDownload ||= has(PS_DOWNLOADERS);
    info.decode ||= has(set('base64')) && words.some((w) => RX.decodeFlag.test(w));
    stages.set(key, info);
    const flag = words.findIndex((w) => RX.encodedName.test(w));
    if (flag !== -1 && has(set('powershell pwsh')) && /^[A-Za-z0-9+/=]{16}/.test(words[flag + 1] ?? '')) {
      hit('POWERSHELL_ENCODED_CMD', '混淆編碼 PowerShell 指令（-EncodedCommand）');
    }
    const rawWrite = [...words, ...redirects].some((w) => w.toLowerCase().includes('of=/dev/'));
    const mkfs = words.some((w) => w.length < 300 && /^(?:\S{0,200}\/)?mkfs\.[a-z0-9]{1,20}$/i.test(w));
    if ((has(set('dd')) && words.some((w) => w.startsWith('if=')) && rawWrite) || mkfs) {
      hit('RAW_DISK_WIPE', '直接覆寫底層磁碟裝置（dd / mkfs）');
    }
  }
}

/** 內嵌程式碼（-c、heredoc 本文）不是 shell 語法：逐行比對，每個步驟只掃一次（避免二次方回溯） */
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
  if (RX.sshKeyName.test(leaf)) return !leaf.endsWith('.pub');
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
  const leaf = (parts[parts.length - 1] ?? '').toLowerCase();
  // 公鑰本來就是公開的
  const inSsh = parts[parts.length - 2]?.toLowerCase() === '.ssh';
  if (leaf.endsWith('.pub') && (inSsh || RX.sshKeyName.test(leaf))) return hasNtfsAdsSyntax(path);
  if (RX.envTemplate.test(parts[parts.length - 1] ?? '')) {
    return hasNtfsAdsSyntax(path) || parts.some((p) => p.toLowerCase() === '.ssh');
  }
  return isSensitiveSecretFile(path);
}

const isGovernancePath = (path: string): boolean => RX.governance.test(path.replace(/\\/g, '/').replace(/\/(?:\.\/)+/g, '/'));

/** 指令字詞轉成可比對的路徑：去 $PWD、解 ..、去 Windows 會忽略的結尾點與空白 */
function normalizeWord(word: string, prefix = ''): string {
  if (word.length > MAX_PATH_CHARS) return '';
  let t = word.replace(/\\/g, '/').replace(/^\$(?:pwd|\{pwd\})\//i, '');
  if (prefix && !/^(?:\/|~|\$|[a-z]:)/i.test(t)) t = `${prefix}/${t}`;
  t = posix.normalize(t).replace(/\/\*?$/, '');
  return t
    .split('/')
    .map((part) => {
      if (part === '.' || part === '..') return part;
      let end = part.length;
      while (end > 0 && (part[end - 1] === '.' || part[end - 1] === ' ')) end -= 1;
      return part.slice(0, end);
    })
    .join('/');
}

/** 一個字詞可能同時是旗標與路徑：of=x、--output=x、-ox、-Destination:x、a,b */
function pathsInWord(word: string): string[] {
  return word
    .split(',')
    .map((part) => part.slice(part.indexOf('=') + 1).replace(/^-[a-zA-Z]{1,20}:/, '').replace(/^-[a-zA-Z](?=[.~/\\])/, ''))
    .filter(Boolean);
}

const isGovernanceFile = (p: string): boolean => RX.governance.test(p) || RX.governanceGlob.test(p);
const isGovernanceDir = (p: string): boolean => RX.governanceDir.test(p) || p === '.git';

const GOVERNANCE_LABEL = '禁止透過 Shell 修改守衛自身設定（.claude/settings*.json、.git/hooks、.state-loop/project.json、.state-loop/kernel.sqlite 與其他 Agent 的 hook 設定）';
const APPROVE_LABEL = '規則核准必須由人自己在終端機執行 state-loop rules approve，代理不可代為執行';
/** state-loop ui／hook 的參數本來就會指到帳本 */
const LEDGER_FLAGS = set('--db --audit-db');
const PACKAGE_RUNNERS = set('npx bunx pnpx');

/**
 * 只要指令不是已知的唯讀指令，字詞指到守衛設定就拒絕。
 * prefix 是同一串指令裡先前 cd 到的位置。
 */
function detectGovernance(seg: Segment, prefix: string, hit: (code: string, label: string) => void): string {
  const deny = (): void => hit('SHELL_GOVERNANCE_WRITE', GOVERNANCE_LABEL);
  const forms = (w: string): string[] =>
    pathsInWord(w).flatMap((p) => (prefix ? [normalizeWord(p), normalizeWord(p, prefix)] : [normalizeWord(p)]));
  const file = (w: string): boolean => forms(w).some(isGovernanceFile);
  const dir = (w: string): boolean => forms(w).some(isGovernanceDir);
  if (seg.redirects.some(file)) deny();

  const { words } = seg;
  let at = 0;
  while (at < words.length - 1) {
    const w = words[at]!;
    if (isCommand(w, WRAPPERS) || /^[A-Za-z_]\w{0,60}=/.test(w) || (at > 0 && /^(?:-|\d)/.test(w))) at += 1;
    else break;
  }
  const head = words[at] ?? '';
  let args = words.slice(at + 1);
  const operands = args.filter((w) => !w.startsWith('-'));

  // 搜尋、印出或寫進 commit 訊息的文字不算執行
  if (!isCommand(head, GOVERNANCE_READERS) && !isCommand(head, set('git gh glab'))) {
    const text = [...words, ...seg.code].join(' ');
    if (RX.approveRules.test(text) || (/\bapproveRules\b/.test(text) && /state-?loop/i.test(text))) {
      hit('SHELL_GOVERNANCE_WRITE', APPROVE_LABEL);
    }
  }
  const cli = isCommand(head, PACKAGE_RUNNERS) ? operands[0] : head;
  if (cli && /^state-loop(?:@[\w.^~-]{1,40})?$/.test(cli)) args = args.filter((_, i) => !LEDGER_FLAGS.has(args[i - 1] ?? ''));

  if (isCommand(head, CHDIR)) {
    const to = operands[0];
    // 只需要結尾幾段就能判斷；不設限的話一長串 cd 會愈算愈慢
    return to ? normalizeWord(to, prefix).slice(-128) : prefix;
  }
  if (seg.words.some((w) => isCommand(w, CODE_INTERPRETERS))) {
    const flag = words.findIndex((w) => RX.inlineFlag.test(w));
    const code = [...(flag === -1 ? [] : words.slice(flag + 1)), ...seg.code];
    const names = (text: string): boolean =>
      RX.governanceCode.test(text) || (/['"]\.claude['"]/.test(text) && /settings(?:\.local)?\.json/.test(text));
    if (code.some(names)) deny();
  }
  if (isCommand(head, GIT)) {
    const sub = args.findIndex((w) => /^(?:checkout|restore|rm|mv|apply|stash|reset|config|clone)$/.test(w));
    if (sub === -1) return prefix;
    const rest = args.slice(sub + 1);
    if (args[sub] === 'config') {
      const key = rest.findIndex((w) => w.toLowerCase() === 'core.hookspath');
      if (key !== -1 && (rest.length > key + 1 || rest.includes('--unset'))) deny();
    } else if (rest.some((w) => file(w) || dir(w))) deny();
    return prefix;
  }
  // 只是排除清單裡的資料夾名稱，不算指到它
  const named = args.filter((w, i) => !/^--(?:exclude|ignore)/.test(w) && !/^--(?:exclude|ignore)(?:-pattern|-path|-dir|-from)?$/.test(args[i - 1] ?? ''));
  const folder = (w: string): boolean => file(w) || dir(w);
  const transfer = detectTransfer(head, args, named, prefix, folder);
  if (transfer !== null) {
    if (transfer || args.some(file)) deny();
    return prefix;
  }
  if (isCommand(head, COPIERS) || isCommand(head, MOVERS)) {
    const named = args.findIndex((w) => /^(?:-[a-zA-Z]{0,6}t|--target-directory|-destination)$/i.test(w));
    const dest = named !== -1 ? args[named + 1] : (args.find((w) => w.startsWith('--target-directory=')) ?? operands.at(-1));
    const sources = operands.filter((w) => w !== dest);
    const moving = isCommand(head, MOVERS);
    if (dest && file(dest)) deny();
    if (moving && sources.some((w) => file(w) || dir(w))) deny();
    // 複製或搬進設定目錄：只有可能成為設定檔的來源才算
    const settingsLike = sources.some((w) => /(?:\.json|\.toml|\.sqlite(?:-[a-z]{1,8})?|\{\})$|[*?]|\$[^.]{0,200}$/i.test(w));
    if (dest && forms(dest).some((p) => isGovernanceDir(p) && (settingsLike || /hooks$/i.test(p)))) deny();
    // 整個資料夾複製或搬進去，裡面可能就有設定檔
    const recursive = moving
      ? sources.some((w) => /\/\.?$/.test(w) || !/\.[^./\\]{1,12}$/.test(w))
      : args.some((w) => /^(?:-[a-zA-Z]{0,6}[rRa][a-zA-Z]{0,6}|--recursive|--archive|-recurse)$/i.test(w)) ||
        sources.some((w) => /\/\.?$/.test(w));
    if (recursive && dest && folder(dest)) deny();
    // cp -r evil/.claude . 會把它鋪到專案上
    if (recursive && dest && /^\.[\\/]?$/.test(dest) && sources.some((w) => !/\/\.?$/.test(w) && forms(w).some((p) => RX.governanceDir.test(p)))) deny();
    return prefix;
  }
  if (isCommand(head, REMOVERS)) {
    if (args.some((w) => file(w) || dir(w))) deny();
    return prefix;
  }
  const readOnly =
    isCommand(head, GOVERNANCE_READERS) ||
    (isCommand(head, set('sed awk')) && !args.some((w) => RX.inPlace.test(w))) ||
    (isCommand(head, set('sort')) && !args.some((w) => w.startsWith('-o'))) ||
    (isCommand(head, FIND) && !args.some((w) => /^-(?:delete|exec|execdir|ok|fprint)/.test(w)));
  if (readOnly) return prefix;
  if (isCommand(head, FIND)) {
    if (operands.some((w) => file(w) || dir(w))) deny();
    return prefix;
  }
  // -P／--output-dir 指到設定目錄的下載
  if (isCommand(head, DOWNLOADERS) && args.some((w) => dir(w))) deny();
  if (args.some(file) || (head.includes(',') && file(head))) deny();
  // 單獨指到設定資料夾的非唯讀指令，一律當成寫入
  const exempt =
    (isCommand(head, FOLDER_SAFE) && !removesSources(head, args)) ||
    (head.startsWith('$') && args[0] === '=') ||
    // 只檢查、不改檔的格式工具
    args.includes('--check') ||
    (isCommand(head, set('new-item ni')) && args.some((w) => /^directory$/i.test(w)));
  if (!exempt && named.some((w) => forms(w).some((p) => RX.governanceDir.test(p)))) deny();
  return prefix;
}

/** 平常只讀資料夾的指令，帶上這些參數就會寫入或搬走 */
const removesSources = (head: string, args: string[]): boolean =>
  (isCommand(head, set('zip')) && args.some((w) => /^(?:-[a-zA-Z]{0,6}m[a-zA-Z]{0,6}|--move)$/.test(w))) ||
  (isCommand(head, set('gh glab')) && args.some((w) => w === 'clone' || w === 'download'));

/**
 * 同步、遠端複製、解壓：目的地是守衛設定位置才算寫入，只讀取來源放行。
 * 回傳 null 代表不是這類指令。
 */
function detectTransfer(
  head: string,
  args: string[],
  named: string[],
  prefix: string,
  folder: (w: string) => boolean,
): boolean | null {
  const operands = named.filter((w) => !w.startsWith('-'));
  const after = (flag: RegExp): string | undefined => {
    const i = args.findIndex((w) => flag.test(w));
    return i === -1 ? undefined : args[i + 1];
  };
  const inside = prefix !== '' && RX.governanceDir.test(prefix);
  const into = (dest: string | undefined): boolean => (dest === undefined ? inside : folder(dest));
  if (isCommand(head, set('rsync scp'))) {
    const moves = args.includes('--remove-source-files');
    const takesValue = isCommand(head, set('scp')) ? /^-[PiolFcSJDX]$/ : /^(?:-[efMBT]|--[a-z]{1,8}(?:-[a-z]{1,8})?)$/;
    const paths = args.filter((w, i) => !w.startsWith('-') && !takesValue.test(args[i - 1] ?? ''));
    // --delete 之類不帶值的長旗標後面就是路徑，兩種讀法都要看
    return into(paths.at(-1)) || into(operands.at(-1)) || (moves && operands.some(folder));
  }
  if (isCommand(head, set('robocopy xcopy'))) {
    const paths = args.filter((w) => !/^\/[a-zA-Z]{1,8}(?::.{0,40})?$/.test(w));
    const moves = args.some((w) => /^\/mov/i.test(w));
    return (paths[1] !== undefined && folder(paths[1])) || (moves && paths[0] !== undefined && folder(paths[0]));
  }
  if (isCommand(head, set('unzip'))) return into(after(/^-d$/) ?? args.find((w) => /^-d./.test(w))?.slice(2));
  if (isCommand(head, set('7z 7za 7zz'))) {
    if (!/^[ex]$/.test(args[0] ?? '')) return false;
    return into(args.find((w) => w.startsWith('-o'))?.slice(2));
  }
  if (isCommand(head, set('expand-archive'))) return into(after(/^-dest/i) ?? operands[1]);
  if (isCommand(head, set('compress-archive'))) return into(after(/^-dest/i) ?? operands[1]);
  if (isCommand(head, set('tar bsdtar'))) {
    const mode = args.filter((w, i) => w.startsWith('-') && !w.startsWith('--') ? true : i === 0).join('');
    const extracting = args.includes('--extract') || args.includes('--get') || /x/.test(mode);
    if (!extracting) return args.includes('--remove-files') && operands.some(folder);
    const to = after(/^(?:-C|--directory)$/) ?? args.find((w) => /^(?:-C.|--directory=|--one-top-level=)/.test(w))?.replace(/^(?:-C|--[a-z-]{1,16}=)/, '');
    const archive = after(/^(?:-[a-zA-Z]{0,6}f|[a-zA-Z]{0,6}f|--file)$/);
    return into(to) || operands.slice(1).some((w) => w !== archive && w !== to && folder(w));
  }
  return null;
}

/** 指令字詞是否指到憑證檔（含 --file=.env、@.env、HEAD:.env 寫法） */
function wordNamesSecret(word: string): boolean {
  // 只看結尾即可判斷檔名；直接放棄的話，灌一長串 ./ 就能躲過
  if (word.length > MAX_PATH_CHARS) word = word.slice(-MAX_PATH_CHARS);
  const tail = word.slice(Math.max(word.lastIndexOf('='), word.lastIndexOf('@'), word.lastIndexOf('<')) + 1);
  const colon = tail.lastIndexOf(':');
  return isCredentialName(tail) || (colon > 1 && isCredentialName(tail.slice(colon + 1)));
}

/** cp .env.example .env：由範本建立設定檔，沒有讀任何機密 */
function copiesEnvTemplate(words: string[]): boolean {
  if (!isCommand(words[0] ?? '', COPIERS)) return false;
  const [from, to, extra] = words.slice(1).filter((w) => !w.startsWith('-'));
  const leaf = (p: string): string => p.slice(Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\')) + 1);
  if (!from || !to || extra !== undefined) return false;
  return RX.envTemplate.test(leaf(from)) && RX.envName.test(leaf(to));
}

function detectSecretShell(seg: Segment, hit: (code: string, label: string) => void): void {
  const { words } = seg;
  const writes = [...seg.redirects];
  const tee = words.findIndex((w) => isCommand(w, set('tee')));
  if (tee !== -1) for (const w of words.slice(tee + 1)) writes.push(w);
  if (writes.some(wordNamesSecret)) hit('SHELL_SECRET_WRITE', '禁止透過 Shell 重導向覆寫敏感或治理設定檔');
  if (copiesEnvTemplate(words)) return;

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
function scanCommand(
  cmd: string,
  ps: boolean,
  insideRoots: (target: string) => boolean,
  hits: Map<string, string>,
  count: WordCount,
): void {
  const hit = (code: string, label: string): void => {
    if (!hits.has(code)) hits.set(code, label);
  };
  const segs = parseCommands(cmd, ps, count);
  detectPipelines(segs, hit);
  if (RX.dotNetWrite.test(cmd) && RX.governanceCode.test(cmd)) hit('SHELL_GOVERNANCE_WRITE', GOVERNANCE_LABEL);
  let previous: Segment | undefined;
  let prefix = '';
  for (const seg of segs) {
    if (!hits.has('DESTRUCTIVE_RM_ROOT')) {
      const found =
        detectRm(seg, previous) ?? detectFindDelete(seg) ?? detectWindowsDelete(seg, insideRoots) ?? detectRmtree(seg);
      if (found) hit('DESTRUCTIVE_RM_ROOT', found);
    }
    const git = detectGit(seg);
    if (git) hit(git.code, git.label);
    detectSecretShell(seg, hit);
    prefix = detectGovernance(seg, prefix, hit);
    const inline = seg.words.findIndex((w) => RX.inlineFlag.test(w));
    if (inline !== -1 && seg.words.some((w) => isCommand(w, CODE_INTERPRETERS))) {
      for (const code of seg.words.slice(inline + 1)) detectLinePatterns(code, hit);
    }
    for (const code of seg.code) detectLinePatterns(code, hit);
    previous = seg;
  }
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
  'notebook_path',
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

/** argv 陣列是一條指令：含空白或特殊字元的元素要引號包住，才不會被當成多個字詞 */
function joinArgv(argv: string[]): string {
  return argv
    .map((a) => {
      if (/^[\w./:=~+@%,\\-]+$/.test(a)) return a;
      return a.includes("'") ? `"${a.replace(/(["\\`$])/g, '\\$1')}"` : `'${a}'`;
    })
    .join(' ');
}
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string');

/** 收集路徑與指令欄位；巢狀超過上限回傳 false（沒看完就不能放行） */
function collectHookStrings(
  root: unknown,
  paths: string[],
  commands: string[],
  skip: ((key: string, value: string) => boolean) | undefined,
  depth = 0,
): boolean {
  if (root === null || typeof root !== 'object') return true;
  if (depth > MAX_NESTING) return false;
  if (Array.isArray(root)) return root.every((item) => collectHookStrings(item, paths, commands, skip, depth + 1));
  const record = root as Record<string, unknown>;
  return Object.entries(record).every(([k, v]) => {
    const lk = k.toLowerCase();
    if (PATH_KEY_SET.has(lk)) {
      for (const el of Array.isArray(v) ? v : [v]) {
        if (typeof el === 'string' && el.trim().length > 0 && !skip?.(lk, el.trim())) paths.push(el.trim());
      }
    }
    if (CMD_KEY_SET.has(lk)) {
      // {command:'git', args:[…]} 是 MCP 常見寫法
      if (typeof v === 'string' && v.trim()) commands.push(strings(record.args) ? `${v.trim()} ${joinArgv(record.args)}` : v.trim());
      else if (strings(v)) commands.push(joinArgv(v));
    }
    return collectHookStrings(v, paths, commands, skip, depth + 1);
  });
}

const asRecord = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
function parseRecord(v: unknown): Record<string, unknown> | undefined {
  if (typeof v !== 'string') return asRecord(v);
  try {
    return asRecord(JSON.parse(v));
  } catch {
    return undefined;
  }
}

interface NormalizedEvent {
  toolName: string;
  toolInput: Record<string, unknown>;
  cwd?: string;
  /** 這是指令或 MCP 事件卻沒有可檢查的內容 */
  blind: boolean;
}

/** 把 Claude Code／Codex／Gemini、Cursor、Antigravity 的事件收成同一種形狀 */
function normalizeEvent(event: AgentHookEvent): NormalizedEvent {
  const name = String(event.tool_name ?? 'unknown_tool').trim() || 'unknown_tool';
  const call = asRecord(event.toolCall);
  if (call) {
    const toolName = String(call.name ?? 'unknown_tool');
    const args = asRecord(call.args);
    const cwd = event.cwd || event.workspacePaths?.[0];
    if (toolName === 'call_mcp_tool') {
      const inner = parseRecord(args?.Arguments ?? {});
      const mcpName = `mcp__${String(args?.ServerName)}__${String(args?.ToolName)}`;
      return { toolName: mcpName, toolInput: inner ?? {}, cwd, blind: !inner };
    }
    const blind = !args || (toolName === 'run_command' && typeof args.CommandLine !== 'string');
    return { toolName, toolInput: args ?? {}, cwd, blind };
  }
  if (event.hook_event_name === 'beforeShellExecution') {
    const command = typeof event.command === 'string' ? event.command : '';
    return { toolName: 'Shell', toolInput: { command }, cwd: event.cwd, blind: !command.trim() };
  }
  if (event.hook_event_name === 'beforeMCPExecution') {
    // 最上層的 command 是 MCP server 的啟動指令，不是這次要執行的內容
    const input = parseRecord(event.tool_input);
    return { toolName: `mcp__cursor__${name}`, toolInput: input ?? {}, cwd: event.cwd, blind: !input };
  }
  return { toolName: name, toolInput: asRecord(event.tool_input) ?? {}, cwd: event.cwd, blind: false };
}

/** 路徑預算：超過就回傳 false，呼叫端不得再拿它去碰檔案系統 */
function segmentBudget(limit: number): (path: string) => boolean {
  let used = 0;
  return (path) => {
    if (path.length > MAX_PATH_CHARS) return false;
    const count = path.split(/[\\/]+/).length;
    used += count;
    return count <= MAX_PATH_SEGMENTS && used <= limit;
  };
}

/** 網路路徑光是查存在與否就可能卡住數秒 */
const isUnc = (path: string): boolean => /^[\\/]{2}(?![?.][\\/][A-Za-z]:)/.test(path);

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
  const normalized = normalizeEvent(event);
  const { toolName, toolInput } = normalized;
  if (normalized.blind) {
    return hookDenial('E_HOOK_NOTHING_TO_INSPECT', 'E_HOOK_NOTHING_TO_INSPECT: 指令或 MCP 事件沒有可檢查的內容', toolName);
  }

  const inspectedPaths: string[] = [];
  const commands: string[] = [];
  const skipProse = /^mcp_/.test(toolName)
    ? (key: string, value: string): boolean => AMBIGUOUS_PATH_KEYS.has(key) && isProseValue(value)
    : undefined;
  const patch = toolName === 'apply_patch' ? toolInput.command : undefined;
  let complete = true;
  if (typeof patch === 'string' && patch.trimStart().startsWith('*** Begin Patch')) {
    // Codex 的 apply_patch：command 是修補內容，要檢查的是它改哪些檔
    for (const m of patch.matchAll(PATCH_FILE_LINE)) inspectedPaths.push(m[1]!.trim());
  } else complete = collectHookStrings(toolInput, inspectedPaths, commands, skipProse);
  const inspectedCommand = commands.join(' ; ') || undefined;
  const tooLarge = (what: string): AgentHookDecision =>
    hookDenial('E_HOOK_INPUT_TOO_LARGE', `E_HOOK_INPUT_TOO_LARGE: ${what}，無法檢查（請改用腳本檔或分批執行）`, toolName);
  if (!complete) return tooLarge(`參數巢狀超過 ${MAX_NESTING} 層`);

  let pathInsideWorkspace = true;
  let touchesSecretFile = false;
  let containsDangerousShell = false;
  let requiresScriptHash = false;
  let scriptSha256Verified = true;
  const reasons: string[] = [];

  const scanned = inspectedPaths.reduce((n, p) => n + p.length, inspectedCommand?.length ?? 0);
  if (scanned > MAX_HOOK_SCAN_CHARS || inspectedPaths.length > MAX_HOOK_PATHS) {
    return tooLarge(`指令與路徑超過 ${MAX_HOOK_SCAN_CHARS} 字元或 ${MAX_HOOK_PATHS} 個路徑`);
  }

  const isReadOnlyTool = READ_ONLY_TOOL_NAMES.has(toolName.toLowerCase());
  const allowOutsideForThisTool =
    options.allowOutsideWorkspace === true ||
    (isReadOnlyTool && options.allowReadOutsideWorkspace !== false);

  const baseCwd = normalized.cwd ? resolve(normalized.cwd) : workspaceRoot;
  const charge = segmentBudget(MAX_TOTAL_SEGMENTS);
  // 合計只算參數本身的段數（要逐段查的是它）；接上 cwd 之後只看單一路徑的上限
  const within = (p: string): boolean => segmentBudget(MAX_PATH_SEGMENTS)(resolve(baseCwd, p));
  if (!inspectedPaths.every((p) => charge(p) && within(p))) {
    return tooLarge(
      `路徑超過 ${MAX_PATH_CHARS} 字元、${MAX_PATH_SEGMENTS} 段，或全部路徑合計超過 ${MAX_TOTAL_SEGMENTS} 段`,
    );
  }
  /** 網路路徑在工作區字面範圍外時，不碰檔案系統就能判定為外部 */
  const offRootUnc = (full: string): boolean =>
    isUnc(full) && !roots.some((root) => full.toLowerCase().startsWith(root.toLowerCase()));

  for (const rawPath of inspectedPaths) {
    if (rawPath.includes('\0')) {
      pathInsideWorkspace = false;
      reasons.push(`路徑包含空位元組：${rawPath}`);
      continue;
    }
    const candidate = resolve(baseCwd, rawPath);
    const remote = offRootUnc(candidate);
    const canonical = remote ? candidate : resolveCanonicalPath(candidate);
    if (hasNtfsAdsSyntax(rawPath) || hasNtfsAdsSyntax(candidate)) {
      touchesSecretFile = true;
      reasons.push(`禁止存取含 NTFS 替代資料流之敏感路徑："${rawPath}"`);
    }
    if (!allowOutsideForThisTool && (remote || !roots.some((root) => isPathWithinRoot(root, candidate)))) {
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
    const lookups = segmentBudget(MAX_TOTAL_SEGMENTS / 4);
    const insideRoots = (target: string): boolean => {
      // Git Bash 的 /c/... 寫法
      const native = process.platform === 'win32' ? target.replace(/^\/([a-zA-Z])(?=\/)/, '$1:') : target;
      if (!lookups(native)) return false;
      const full = resolve(baseCwd, native);
      if (offRootUnc(full) || !lookups(full)) return false;
      return roots.some((root) => isPathWithinRoot(root, full) && resolveCanonicalPath(full) !== resolveCanonicalPath(root));
    };
    const memo = new Map<string, boolean>();
    const inside = (target: string): boolean => {
      // 上限避免大量不同目標造成逐一查檔案系統
      let known = memo.get(target);
      if (known === undefined) {
        known = memo.size < 200 && insideRoots(target);
        memo.set(target, known);
      }
      return known;
    };
    const toolShell = toolName.toLowerCase() === 'bash' ? 'sh' : toolName.toLowerCase() === 'powershell' ? 'powershell' : 'unknown';
    const shell = options.shell ?? toolShell;
    // 不知道是哪種 shell 時兩種讀法都掃，任一命中就拒絕
    const dialects = shell === 'sh' ? [false] : shell === 'powershell' ? [true] : [false, true];
    const hits = new Map<string, string>();
    try {
      for (const ps of dialects) {
        const count = { words: 0 };
        for (const command of commands) scanCommand(command, ps, inside, hits, count);
      }
    } catch (err) {
      if (!(err instanceof TooManyWords)) throw err;
      return tooLarge(`指令超過 ${MAX_LEXED_WORDS} 個字詞`);
    }
    for (const [code, label] of hits) {
      if (SECRET_CODES.has(code)) touchesSecretFile = true;
      else containsDangerousShell = true;
      reasons.push(`${code}: ${label}`);
    }
    // 掃描指令內提及之已釘選腳本（防 Bash 直接呼叫受釘選腳本繞過 file_path 檢核）
    if (options.pinnedScriptHashes) {
      const cmdTokens = new Set(
        dialects.flatMap((ps) => commands.flatMap((c) => parseCommands(c, ps, { words: 0 }).flatMap((seg) => seg.words))),
      );
      const tokenBudget = segmentBudget(MAX_TOTAL_SEGMENTS / 4);
      for (const tok of cmdTokens) {
        if (!tok || tok.startsWith('-')) continue;
        // 長篇文字不是路徑；過長的無空白字詞可能是灌水過的腳本路徑
        if (tok.length > MAX_PATH_CHARS && /\s/.test(tok)) continue;
        if (!tokenBudget(tok)) return tooLarge('指令內要比對釘選清單的路徑過多或過長');
        const cand = resolve(baseCwd, tok);
        if (offRootUnc(cand)) continue;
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

export type HookOutputFormat = 'auto' | 'claude' | 'codex' | 'gemini' | 'cursor' | 'antigravity';

/**
 * 依各產品的 hook 契約輸出拒絕（auto 等同 claude）。
 * 沒有命中任何規則時回傳空物件（CLI 不輸出任何內容）：回 allow 會跳過使用者原本的權限詢問。
 */
export function formatHookResponse(
  decision: AgentHookDecision,
  format: HookOutputFormat = 'auto',
): Record<string, unknown> {
  if (decision.allow) return {};
  const reason = `[State-Loop] ${decision.reason} (${decision.errors.join(', ')})`;
  const systemMessage = `[State-Loop] Blocked ${decision.toolName}`;
  if (format === 'gemini') return { decision: 'deny', reason, systemMessage };
  if (format === 'antigravity') return { decision: 'deny', reason };
  if (format === 'cursor') return { permission: 'deny', user_message: reason, agent_message: reason };
  // Claude Code 的頂層 decision 只接受 approve／block，多送 deny 會讓整份輸出被當成無效
  return {
    systemMessage,
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason },
  };
}

/** 轉譯為相容 Claude Code / Antigravity / Gemini CLI 的標準 JSON 輸出 */
export function formatClaudeHookResponse(decision: AgentHookDecision): Record<string, unknown> {
  return formatHookResponse(decision, 'claude');
}
