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
// Coding Agent PreToolUse / PostToolUse Deterministic Hook Engine
// Compatible with Claude Code / Antigravity / Cursor / Codex Hook JSON stdin/stdout contracts.
// Final decision composition passes through agent_hook_exec_gate; command detection itself is pattern matching, not a sandbox.
// ============================================================================

export interface AgentHookEvent {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  cwd?: string;
  session_id?: string;
  /** Cursor beforeShellExecution places the command at the top level */
  command?: string;
  /** Antigravity PreToolUse */
  toolCall?: { name?: string; args?: Record<string, unknown> };
  workspacePaths?: string[];
}

export interface AgentHookOptions {
  workspaceRoot: string;
  /** Optional: additional directories allowed for writes besides workspaceRoot */
  additionalRoots?: string[];
  /** Optional: required SHA-256 map for pinned script paths (key: filename or absolute path, value: 64-hex) */
  pinnedScriptHashes?: Record<string, string>;
  /** Optional: SQLite path (.state-loop/kernel.sqlite) for writing allow/deny audit records */
  auditDbPath?: string;
  /** Whether write/mutation tools may access paths outside the workspace (default: false) */
  allowOutsideWorkspace?: boolean;
  /** Whether pure read-only tools (Read/Glob/Grep/view_file, etc.) may read non-sensitive files outside the workspace (default: true; sensitive credential files are always blocked) */
  allowReadOutsideWorkspace?: boolean;
  /** Which shell dialect the host runs commands in; defaults to inferring from tool name (Bash, PowerShell), or scanning both for other tools */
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

/** Max combined character length for commands and paths; exceeding this is denied (file write bodies excluded). */
export const MAX_HOOK_SCAN_CHARS = 512 * 1024;
const MAX_HOOK_PATHS = 1000;
/** Checked before touching the filesystem: expanding real paths segment by segment is quadratic. */
const MAX_PATH_CHARS = 4096;
const MAX_PATH_SEGMENTS = 256;
const MAX_TOTAL_SEGMENTS = 8192;
const MAX_NESTING = 64;
/** Max total lexed words: each word is checked against multiple rules, so hundreds of thousands would take seconds. */
const MAX_LEXED_WORDS = 60_000;
class TooManyWords extends Error {}
interface WordCount {
  words: number;
}

/** All non-single-char-class regexes in this file; tests verify linearity on repeated-prefix inputs. */
export const HOOK_PATTERNS = {
  envTemplate: /^\.env(?:\.[a-z0-9_-]{1,30}){0,6}\.(?:example|sample|template|dist|defaults|schema)$/i,
  envName: /^\.env(?:$|[.*?])|\.env$/i,
  sshKeyName: /^id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[ ._~*-])/i,
  codeSecret:
    /(?<!\bprocess)(?<!\bmeta)(?<!\bDeno)(?<!\bBun)\.env(?![A-Za-z0-9_-])(?!(?:\.[A-Za-z0-9_-]{1,30}){0,6}\.(?:example|sample|template|dist|defaults|schema)\b)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.credentials\.json|\.docker[\\/]config\.json|\.kube[\\/]config|\.aws[\\/]|\.state-loop[\\/]project\.json/i,
  governance:
    /(?:^|\/)(?:\.claude\/settings(?:\.local)?\.json|\.git\/hooks(?:\/|$)|\.state-loop\/(?:project\.json|kernel\.sqlite)|\.(?:cursor|codex|agents)\/hooks\.json|\.codex\/config\.toml|\.gemini\/settings\.json)/i,
  /** Approving rules is a human-only action: `state-loop rules approve` and code that invokes it directly. */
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
  /** Constructs where quote boundaries can diverge from bash's interpretation */
  oddQuotes: /\$(?:['"[]|\{(?![^{}'"`$()<\\]{0,60}\}))|\(\(|[)}`]#|\\(?:\r| #)|[$<]\\\n|:\\"|\r(?!\n)|[\0-\x08\v\f\x0e-\x1f]/,
  /** Constructs outside a heredoc that make heredoc boundaries ambiguous */
  oddHeredoc: /`|(?<![ \t])\\|\\(?!\n)/,
  escapedDelimiter: /<<-?[ \t]{0,8}\\(?=[\w.-])/g,
  /** $(...) inside double quotes containing only plain characters, with no nested quotes */
  plainQuotedSubs: /^(?:[^$]|\$(?!\()|\$\([\w ./:=@%+,~|-]{0,400}\))*$/,
  /** Inner quotes containing only plain characters: "$(dirname "$0")", guaranteed to match bash */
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
// Shell lexer: single-pass tokenization into command segments and words
// (quoted strings are kept as a single word and not treated as commands)
// ---------------------------------------------------------------------------

interface Segment {
  words: string[];
  redirects: string[];
  piped: boolean;
  herestring: boolean;
  /** Subcommands inside $( ), backticks, and double quotes */
  subs: string[];
  /** Statement index (separated by ;, newline, &&, ||, &) and pipeline stage index */
  stmt: number;
  stage: number;
  /** Heredoc body fed to an interpreter */
  code: string[];
  /** This segment is inside <( ) or $( ): its output becomes word `at` of `outer` */
  feeds?: { outer: Segment; at: number; file: boolean; prefix: string };
  /** This segment follows a subcommand's closing paren: e.g. `git push $(...) --force`, words also belong to `outer` */
  continues?: Segment;
  /** Whether this segment invokes a shell or interpreter */
  runs: boolean;
  /** Whether the entire command chain only moves text */
  textOnly: boolean;
}

/** A heredoc body; its consumer is only known after lexing the full command */
interface Doc {
  body: string;
  quoted: boolean;
  /** Insertion index in `out` */
  at: number;
  interpreter?: Segment;
  /** Character span in the original string (including the full $(cat <<'X' ... ) form) */
  from: number;
  to: number;
}

// ---------------------------------------------------------------------------
// Determine whether a heredoc body is plain data
// ---------------------------------------------------------------------------

/** Extract command name and arguments (skipping env assignments and wrappers like sudo, env, timeout) */
function headOf(words: string[]): { head: string; args: string[]; sudoShell: boolean } {
  let at = 0;
  let wrapped = false;
  let sudoShell = false;
  for (; at < words.length; at += 1) {
    const w = words[at]!;
    if (isCommand(w, SINK_WRAPPERS)) wrapped = true;
    else if (wrapped && /^(?:-|\d)/.test(w)) {
      sudoShell ||= /^(?:-[a-zA-Z]{0,4}[si]|--shell|--login)$/.test(w);
      // e.g. `sudo -u root bash`: the flag value is not the command name
      if (/^(?:-[ugUpCDRTrth]|--(?:user|group|prompt|chdir|chroot|host))$/.test(w)) at += 1;
    }
    else if (!/^[A-Za-z_]\w{0,60}\+?=/.test(w)) break;
  }
  return { head: words[at] ?? '', args: words.slice(at + 1), sudoShell };
}

/** Forms that may execute input, files, or variable values (including control flow whose output may be piped) */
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

/** Commands that only move text; anything unrecognized is assumed capable of execution */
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

/** Files that will not be auto-executed by the OS: docs, data, and source code (not configs, scripts, or extensionless files) */
const isDocumentFile = (path: string): boolean =>
  /^\/dev\/(?:null|stdout|stderr|tty)$/.test(path) || (!RX.systemConfig.test(path) && (RX.documentFile.test(path) || /^\/tmp\/(?:[\w-]|\$_){1,100}$/.test(path)));

/**
 * Treat a heredoc body as data only when every segment in the command chain moves text
 * and writes only to document files. Any unrecognized command, control flow, or target
 * causes the body to be scanned as code (allowlisting safe forms fails closed).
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
 * When `ps` is true, follow PowerShell rules (backslash is literal, backtick escapes); otherwise POSIX shell.
 * Quoted heredocs are treated as data without lexing only when the whole command moves text; otherwise they are lexed.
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
  /** Heredoc body statements use negative IDs so they never mix with outer pipeline stages */
  let bodyStmt = 0;
  let pipeOpen = false;
  let lineStart = 0;
  const docs: Doc[] = [];
  let unquoted: Segment[] = [];
  /** This command defines a function: subsequent calls to that name may not be the original builtin/binary */
  let redefined = false;
  /** A subcommand's output sits in command position and will be executed: e.g. $(cat ...) */
  let runsOutput = false;
  const noteCommandSub = (): void => {
    runsOutput ||= !has && seg.words.every((w) => /^[A-Za-z_]\w{0,60}\+?=/.test(w));
  };
  const blank = (piped: boolean): Segment => ({
    words: [], redirects: [], piped, herestring: false, subs: [], stmt, stage, code: [], runs: false, textOnly: false,
  });
  let seg = blank(false);
  /**
   * Text immediately adjacent to a subcommand forms one word: `-ref` in `fix/$(date)-ref` is not a flag,
   * and `> $(pwd)/.env` writes to `.env`. `before` holds the prefix before the closing paren (subcommand represented by `$_`),
   * and `redirect` indicates this word is a redirection target.
   */
  type Glue = { before: string; redirect: boolean };
  let glue: Glue | undefined;
  /** In-progress command and word state saved before entering each parenthesis group */
  const open: Array<{ outer?: Segment; glue?: Glue; heredocs: number }> = [];
  let word = '';
  let has = false;
  let redirectNext = false;
  let heredocNext = false;
  let heredocQuoted = false;
  let heredocTabs = false;
  let heredocAt = 0;
  const pending: Array<{ delim: string; quoted: boolean; tabs: boolean }> = [];
  /** Ambiguous heredoc termination (extra whitespace, closing paren, mixed newlines, or unclosed): always scan body */
  let unclearEnd = /\r\n/.test(cmd) && /(?:^|[^\r])\n/.test(cmd);
  /** Subcommand inside double quotes has its own quotes: "$(echo "a"; rm x "b")", where parsers may disagree on string bounds */
  let nestedQuotes = false;
  /** Currently inside backticks: backticks terminate before quotes */
  let ticks = false;
  let tickDepth = 0;
  /** Check whether this line terminates a heredoc */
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
  /** `hard`: statement boundary (does not split inside parens, since the whole group can still pipe) */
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
  /** Start a subcommand or parenthesized group: finish and remember current segment; `feeds` marks output as a word or file for outer */
  const openGroup = (feeds?: 'word' | 'file'): void => {
    const outer = seg.continues ?? seg;
    const at = outer.words.length;
    // x=$(a)$(b): the second substitution is also just stored in the variable
    const prefix = feeds !== 'word' ? '' : word || (/^\w{1,60}\+?=/.test(glue?.before ?? '') ? glue!.before : '');
    const redirect = redirectNext || (glue?.redirect ?? false);
    // In PowerShell `$(...)-f` is two arguments, whereas `v$(...)-f` is one
    const joins = feeds !== undefined && (!ps || redirect || word !== '' || glue !== undefined);
    // Keep only head and tail to stay linear when thousands of subcommands are concatenated into one word
    const sofar = (glue?.before ?? '') + word;
    const inner = joins ? { before: `${sofar.length > 120 ? sofar.slice(0, 60) + sofar.slice(-60) : sofar}$_`, redirect } : undefined;
    if (inner?.redirect && /[/_-]$/.test(word)) {
      // > docs/$(date).md: full target is only known after closing paren; `docs/` alone is not the target
      word = '';
      has = false;
    }
    endSegment();
    if (feeds) seg.feeds = { outer, at, file: feeds === 'file', prefix };
    // Plain parens do not appear mid-command in bash, but PowerShell (...) can be an argument
    open.push({ outer: (feeds || ps) && (outer.words.length > 0 || redirect) ? outer : undefined, glue: inner, heredocs: pending.length });
    group += 1;
  };
  const closeGroup = (): void => {
    endSegment();
    group = Math.max(0, group - 1);
    const { outer, glue: around, heredocs: before = 0 } = open.pop() ?? {};
    // Body of $(cat <<'X') does not appear on the next line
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
  /** Consume heredoc bodies and return the next index to scan */
  const readHeredocs = (from: number): number => {
    const interpreter = out.slice(lineStart).find((s) => s.words.some((w) => isCommand(w, INTERPRETERS)));
    let i = from;
    // Index traversal avoids quadratic shift() when there are many heredocs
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
        // In an unquoted body, a trailing backslash joins lines, which can shift the delimiter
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
  /** `$(cat <<'X' ... X)` inside double quotes: record body and return index after closing paren, or -1 if not matched */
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
  /** Double-quoted string: returns [closing quote index, body], or null if unclosed */
  const readDouble = (from: number): [number, string] | null => {
    let j = from;
    let kept = from;
    let body = '';
    const mark = docs.length;
    while (j < n && cmd[j] !== '"' || (ps && cmd[j] === '"' && cmd[j + 1] === '"')) {
      // Backslash in "C:\$(" is not an escape in Windows, but bash treats it as one: do not parse as subcommand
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
      // `\"` is an escape, but `C:\"` is a drive root followed by a closing quote
      else j += !noEscapedClose && cmd[j] === '\\' && cmd[j - 1] !== ':' ? 2 : 1;
    }
    if (j < n) return [j, body + cmd.slice(kept, j)];
    // Unmatched quote: discard recorded heredoc bodies and rescan as plain characters
    docs.length = mark;
    if (ps || noEscapedClose) return null;
    // Backslash is not an escape in cmd.exe: "C:\dir\"
    noEscapedClose = true;
    return readDouble(from);
  };

  let i = 0;
  while (i < n) {
    const c = cmd[i]!;
    const next = cmd[i + 1] ?? '';
    // \v and \f are whitespace in PowerShell; always treat as separators (err on the side of scanning more)
    if (c === ' ' || c === '\t' || c === '\r' || c === '\v' || c === '\f') {
      // Immediately after <<, non-space/tab whitespace becomes the heredoc delimiter itself
      if (heredocNext && !has && !ps && c !== ' ' && c !== '\t') add(c);
      else endWord();
      i += 1;
    } else if (c === '\n') {
      endSegment(false, pending.length === 0);
      i += 1;
      if (heredocs && pending.length > 0) {
        i = readHeredocs(i);
        // Statement ends only after heredoc bodies are consumed
        if (group === 0 && !pipeOpen) {
          stmt += 1;
          stage = 0;
          seg = blank(false);
        }
      }
      lineStart = out.length;
    } else if (c === '#' && !has && (i === 0 || /[\s;&|()<>]/.test(cmd[i - 1]!))) {
      const end = cmd.indexOf('\n', i);
      // Comments inside backticks end at the closing backtick, not EOL
      nestedQuotes ||= !ps && cmd.slice(i, end === -1 ? n : end).includes('`');
      i = end === -1 ? n : end;
    } else if (ps && c === '<' && next === '#') {
      // <# ... #> block comment; treat as literal if unclosed or mid-word so # doesn't swallow the line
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
      else if (next === '' && has && !word.endsWith(':')) i += 1; // Trailing newline already stripped
      else if (next === '\\') {
        add(c);
        i += 2;
      } else if (next !== '' && ' \t;|&()<>\'"$`'.includes(next) && !(next === ' ' && (!has || word.endsWith(':')))) {
        add(next);
        i += 2;
      } else {
        // \push and \-f mean push and -f; backslashes mid-word may be Windows paths, so keep them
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
      // Unbalanced parens inside backticks make it ambiguous which closing paren ends which level
      if (!ticks) nestedQuotes ||= open.length !== tickDepth;
      if (ticks) openGroup('word');
      else closeGroup();
      tickDepth = open.length;
      i += 1;
    } else if (c === '$' && next === '{' && !ps && /[\s|]/.test(cmd[i + 2] ?? '')) {
      // bash 5.3: `${ cmd; }` and `${| cmd; }` execute the enclosed command
      noteCommandSub();
      openGroup('word');
      i += cmd[i + 2] === '|' ? 3 : 2;
    } else if (c === '$' && next === '{') {
      // Look ahead at most 64 chars so repeated `${` cannot become quadratic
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
      // `&> file`: redirection; following words still belong to this command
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
    // Only trust detected heredoc boundaries when surrounding syntax is simple; otherwise scan bodies as commands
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
  // When no shell will execute the text, backticks inside the body are Markdown, not subcommands
  const literalTicks = !executed && !redefined && !runsOutput && !unclearEnd && !out.some((s) => mayRunText(s, false));
  const toShell = !ps && (executed || out.some((s) => s.words.some((w) => isCommand(w, FED_SHELLS))));
  const merged: Segment[] = [];
  let taken = 0;
  for (const doc of docs) {
    while (taken < doc.at) merged.push(out[taken++]!);
    if (doc.quoted && textOnly) continue;
    doc.interpreter?.code.push(doc.body);
    for (const line of doc.body.split('\n')) {
      // In an unquoted heredoc passed to a shell, \` unescapes to ` before execution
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

/** Check whether $(...) or backticks inside double quotes contain nested quotes, parens, or escapes with unclear bounds */
function unclearSubs(body: string): boolean {
  const live = body.replace(RX.allPlainInnerQuotes, (sub) => (/\bcase\b/.test(sub) ? sub : '')).replace(/\\[\\$`"]/g, '');
  if (/\$\{[\s|]/.test(live)) return true;
  if (live.includes('`') && (body.includes('\\`') || live.split('`').length % 2 === 0)) return true;
  return live.includes('$(') && (!RX.plainQuotedSubs.test(live) || /\bcase\b/.test(live) || /\$\([^)]{0,400}\\/.test(body));
}

/** Fallback when quote boundaries are uncertain: ignore quotes and comments, scan everything in command position */
function scanUnquoted(cmd: string): Segment[] {
  // Parentheses alone inside single quotes are literal text, not subcommand delimiters
  const bare = (text: string): string =>
    text.replace(/'[()]{1,9}'/g, '_').replace(/\$?['"]|#/g, '').replace(/`/g, '\n').replace(/\\(?=[\s;|&()<>$])/g, ' ');
  const texts = [bare(cmd)];
  // Trailing backslash inside comments or quotes does not join lines: check both readings
  if (/\\\r?\n/.test(cmd)) texts.push(bare(cmd.replace(/\\\r?\n/g, '')));
  // git push `...` --force: words after backticks still belong to the outer command
  if (cmd.includes('`')) texts.push(bare(cmd.replace(/\\\r?\n/g, '').replace(/`[^`]*`/g, ' ')));
  return texts.flatMap((text, k) => {
    // Executed text must start a segment; arguments after echo/grep are just data
    const segs = lexShell(text, { words: 0 }, false, true, false).filter((s) => !isCommand(headOf(s.words).head, set('echo printf grep egrep fgrep rg')));
    for (const s of segs) s.stmt -= (k + 1) * 100_000_000;
    return segs;
  });
}

/** Extract $( ) and backtick substitutions inside double-quoted strings (they still execute) */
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

/** Match command name after stripping path and .exe; also match backslash-escaped forms (r\m, \rm) */
function isCommand(word: string, names: ReadonlySet<string>): boolean {
  // Bound basename length only so a very long directory prefix cannot bypass command matching
  const slash = Math.max(word.lastIndexOf('/'), word.lastIndexOf('\\'));
  if (word.length - slash > 64) return false;
  const base = word.slice(slash + 1).toLowerCase();
  const plain = base.replace(/\.exe$/, '');
  // python3.12, ruby3.2, bash-5.2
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
/** Words indicating surrounding text may be executed */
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
/** Commands that do not modify files inside a config folder even when given that folder as an argument */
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

/** Expand nested commands (bash -c "...", ssh host "...", $( )) and return all segments */
function parseCommands(cmd: string, ps: boolean, count: WordCount): Segment[] {
  const all: Segment[] = [];
  let unit = 0;
  const visit = (text: string, depth: number, asPs: boolean, executed = false): void => {
    const segs = lexShell(text, count, asPs, false, true, executed);
    // Keep statement IDs isolated across nesting levels
    unit += 1;
    for (const s of segs) {
      s.stmt += (s.stmt < 0 ? -unit : unit) * 1_000_000_000;
      // Inner text may just be a script argument; a leading $(curl ...) is not necessarily a command
      if (depth > 0 && s.feeds && !s.feeds.file && s.feeds.at === 0) s.feeds = undefined;
    }
    const feedsShell = segs.some(
      (s) => (s.piped || s.herestring) && s.words.length <= 3 && s.words.some((w) => isCommand(w, BARE_SHELLS)),
    );
    for (const seg of segs) {
      all.push(seg);
      if (depth >= 4) continue;
      // bash -c "$(...)": output of subcommand will be executed
      const runs = executed || seg.words.some((w) => isCommand(w, FED_SHELLS));
      for (const sub of seg.subs) visit(sub, depth + 1, asPs, runs || !seg.textOnly);
      // $SHELL -c "..."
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
// Destructive deletions and git history rewrites
// ---------------------------------------------------------------------------

/** 'root' is denied on recursive alone; 'wide' requires recursive + force */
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
      return `Dangerous recursive delete command (rm targeting critical path "${target.slice(0, 80)}")`;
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
    if (level && !(here && filtered)) return `Dangerous recursive delete command (find ${start.slice(0, 80)} -delete)`;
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
        return `Dangerous Windows recursive force delete (drive root "${t.slice(0, 80)}")`;
      }
      if (isRd && cmdFlags.has('q') && criticalTarget(t)) {
        return `Dangerous Windows recursive force delete (rmdir /s /q "${t.slice(0, 80)}")`;
      }
    }
  }
  const recurse = lower.some((w) => /^-(?:r|rec|recu|recur|recurs|recurse)$/.test(w));
  const force = lower.some((w) => /^-(?:fo|for|forc|force)$/.test(w));
  if (recurse && force) {
    for (const t of targets) {
      // PSDrives such as HKLM:\ also count as absolute paths
      const absolute = /^(?:[a-zA-Z]{1,8}:|\/|\\)/.test(t);
      const unix = t.replace(/\\/g, '/');
      if (RX.tempSub.test(unix) && !unix.includes('..')) continue;
      if (criticalTarget(t) || RX.homePrefixed.test(t) || (absolute && !insideRoots(t))) {
        return `Dangerous PowerShell recursive force delete (Remove-Item -Recurse -Force "${t.slice(0, 80)}")`;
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
      if (criticalTarget(m[2]!)) return `Dangerous recursive delete command (shutil.rmtree "${m[2]!.slice(0, 80)}")`;
    }
  }
  return null;
}

function detectGit(seg: Segment): { code: string; label: string } | null {
  const gitIdx = seg.words.findIndex((w) => isCommand(w, GIT));
  if (gitIdx === -1) return null;
  const tokens = seg.words;
  const valueOpts = set('-c -C --git-dir --work-tree --namespace --super-prefix --config-env');
  // Skip global git flags to find the subcommand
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
    return { code: 'FORCE_PUSH_MAIN', label: 'Force-overwriting remote Git history (git push --force or +refspec)' };
  }
  if (subCmd === 'reset' && rest.includes('--hard')) {
    return { code: 'GIT_RESET_HARD', label: 'Irreversibly discarding working tree and staged changes (git reset --hard)' };
  }
  const flags = rest.includes('--') ? rest.slice(0, rest.indexOf('--')) : rest;
  const dryRun = flags.some((t) => t === '--dry-run' || /^-[dfiqxX]{0,8}n[dfinqxX]{0,8}$/.test(t));
  if (subCmd === 'clean' && !dryRun && rest.some((t) => t === '--force' || shortForce(t))) {
    return { code: 'GIT_CLEAN_FORCE', label: 'Irreversibly force-deleting untracked files (git clean -f)' };
  }
  if (subCmd === 'checkout' || subCmd === 'restore') {
    const dd = rest.indexOf('--');
    if (dd !== -1 && rest.slice(dd + 1).some((t) => t === '.' || t === './')) {
      return { code: 'GIT_DISCARD_ALL_WORKTREE', label: 'Irreversibly discarding all working tree changes (git checkout/restore -- .)' };
    }
  }
  return null;
}

/** Flags that take a following value argument (so that value is not a script path) */
const VALUE_FLAGS = /^(?:-[rWXC]|--require|--import|--loader|--conditions|--env-file)$/;
/** Modules that only read stdin as data */
const DATA_MODULES = set('json.tool gzip base64 csv tabnanny tokenize');

/**
 * When an interpreter receives downloaded content on stdin, only three forms treat it as data;
 * everything else may execute it: a data-reading module (-m json.tool), an inline snippet (-c/-e)
 * that only parses input, or an explicit script file.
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
    // Only the first non-flag argument can be a script; unrecognized flags (e.g. -i) are not allowed
    else return !w.startsWith('-') && /\.(?:py|js|mjs|cjs|ts|pl|rb|php)$/i.test(w);
  }
  return false;
}

/** Whether this command (with sudo/env wrappers already stripped) executes stdin as code */
const runsStdin = (words: string[]): boolean =>
  (isCommand(words[0]!, PIPE_TARGETS) && !stdinIsData(words)) || (isCommand(words[0]!, set('source .')) && words[1] === '/dev/stdin');

/** Index of the first non-flag operand (usually a script); returns -1 if none */
function firstOperand(head: string, args: string[]): number {
  const takesValue = isCommand(head, CODE_INTERPRETERS) ? VALUE_FLAGS : /^[-+][a-zA-Z]{0,6}[oO]$/;
  for (let i = 0; i < args.length; i += 1) {
    if (!/^[-+]./.test(args[i]!)) return i;
    if (takesValue.test(args[i]!)) i += 1;
  }
  return -1;
}

/** Flag that takes inline code: bash -c, python3 -uc, node -e, perl -lne, php -r */
function codeFlagOf(head: string): RegExp {
  if (isCommand(head, NODES)) return RX.nodeCodeFlag;
  if (isCommand(head, set('perl ruby'))) return RX.perlCodeFlag;
  if (isCommand(head, set('php'))) return /^-r$/;
  return isCommand(head, set('powershell pwsh')) ? RX.psCodeFlag : RX.shellCodeFlag;
}

/** Whether the word following `before` will be executed; `file` means a file path, otherwise inline code */
function runsWordAt(before: string[], file: boolean): boolean {
  const { head, args } = headOf(before);
  if (file) return (isCommand(head, PIPE_TARGETS) || isCommand(head, set('source .'))) && firstOperand(head, args) === -1;
  if (head === '' || isCommand(head, set('eval iex invoke-expression'))) return true;
  // `node app.js -p "$(curl ...)"`: flag belongs to the script, not the interpreter
  return isCommand(head, PIPE_TARGETS) && codeFlagOf(head).test(args.at(-1) ?? '') && firstOperand(head, args.slice(0, -1)) === -1;
}

/** Whether the words so far form a command that executes stdin (so a following here-string will run) */
function runsHereString(before: string[]): boolean {
  const { head, args } = headOf(before);
  if (head === '') return false;
  // `bash check.sh <<< "..."`: stdin is data for the script
  const script = isCommand(head, BARE_SHELLS) ? firstOperand(head, args) : -1;
  if (script !== -1 && !/^(?:-|\/dev\/(?:stdin|fd\/0))$/.test(args[script]!) && !args.slice(0, script).some((w) => /^-[a-zA-Z]{0,6}[cs]/.test(w))) return false;
  return runsStdin([head, ...args]);
}

/** Slice of words before index `at`; keep head and tail to stay linear when many $(...) follow one command */
const wordsBefore = (words: string[], at: number): string[] =>
  at <= 100 ? words.slice(0, at) : [...words.slice(0, 60), ...words.slice(at - 40, at)];

/** Remote download / encoded execution detection based on lexed pipeline segments (quoted text is data) */
function detectPipelines(segs: Segment[], hit: (code: string, label: string) => void): void {
  const stages = new Map<string, { download: boolean; psDownload: boolean; decode: boolean }>();
  for (const { words, redirects, stmt, stage, feeds, herestring } of segs) {
    const has = (names: ReadonlySet<string>): boolean => words.some((w) => isCommand(w, names));
    const fedTo = feeds ? [...wordsBefore(feeds.outer.words, feeds.at), feeds.prefix].filter(Boolean) : [];
    // `x=$(curl ...)` only stores the output
    const stored = feeds?.prefix && headOf(fedTo).head === '';
    // `$(which curl)` only prints a path
    const fetched = has(DOWNLOADERS) && !isCommand(words[0] ?? '', set('which type whereis hash'));
    if (feeds && !stored && fetched && (runsWordAt(fedTo, feeds.file) || (feeds.outer.herestring && runsHereString(fedTo)))) {
      hit('REMOTE_PIPE_EXEC', 'Remote download executed directly (bash <(curl ...), eval $(curl ...))');
    }
    // Quoted strings: backticks in Python/Node code are not subcommands; only shell code checks mid-string `; $(curl ...)`
    const inShell = !words.some((w) => isCommand(w, CODE_INTERPRETERS));
    const code = words.findIndex((w) => (inShell ? RX.downloadedInShell : RX.downloadedCode).test(w));
    const given = words.slice(0, Math.max(code, 0));
    if (code !== -1 && !/^\w{1,60}\+?=/.test(words[code]!) && (runsWordAt(given, false) || (herestring && runsHereString(given)))) {
      hit('REMOTE_PIPE_EXEC', 'Remote download executed directly (bash -c "$(curl ...)")');
    }
    const head = words[0] ?? '';
    const before = stage > 0 ? stages.get(`${stmt}:${stage - 1}`) : undefined;
    const target = before && (before.download || before.decode) ? headOf(words) : undefined;
    if (before && target && (target.sudoShell || runsStdin([target.head, ...target.args]))) {
      if (before.download) hit('REMOTE_PIPE_EXEC', 'Remote download piped directly to shell (curl/wget | sh)');
      if (before.decode) hit('BASE64_PIPE_SHELL', 'Base64-decoded payload piped directly to shell (common supply-chain attack vector)');
    }
    if (before?.psDownload && isCommand(head, IEX)) hit('POWERSHELL_IEX_EXEC', 'PowerShell remote load and execute (irm | iex)');
    const key = `${stmt}:${stage}`;
    const info = stages.get(key) ?? { download: before?.download ?? false, psDownload: false, decode: before?.decode ?? false };
    info.download ||= has(DOWNLOADERS);
    info.psDownload ||= has(PS_DOWNLOADERS);
    info.decode ||= has(set('base64')) && words.some((w) => RX.decodeFlag.test(w));
    stages.set(key, info);
    const flag = words.findIndex((w) => RX.encodedName.test(w));
    if (flag !== -1 && has(set('powershell pwsh')) && /^[A-Za-z0-9+/=]{16}/.test(words[flag + 1] ?? '')) {
      hit('POWERSHELL_ENCODED_CMD', 'Obfuscated encoded PowerShell command (-EncodedCommand)');
    }
    const rawWrite = [...words, ...redirects].some((w) => w.toLowerCase().includes('of=/dev/'));
    const mkfs = words.some((w) => w.length < 300 && /^(?:\S{0,200}\/)?mkfs\.[a-z0-9]{1,20}$/i.test(w));
    if ((has(set('dd')) && words.some((w) => w.startsWith('if=')) && rawWrite) || mkfs) {
      hit('RAW_DISK_WIPE', 'Direct overwrite of raw disk device (dd / mkfs)');
    }
  }
}

/** Inline code (-c, heredoc body) is not shell syntax: match line by line, one pass per check (avoids quadratic backtracking) */
function detectLinePatterns(cmd: string, hit: (code: string, label: string) => void): void {
  const after = (line: string, first: RegExp, then: RegExp): boolean => {
    const m = first.exec(line);
    return m !== null && then.test(line.slice(m.index + m[0].length));
  };
  for (const line of cmd.split('\n')) {
    const parts = line.split('|');
    for (let i = 1; i < parts.length; i += 1) {
      if (RX.downloader.test(parts[i - 1]!) && RX.pipedShell.test(parts[i]!)) {
        hit('REMOTE_PIPE_EXEC', 'Remote download piped directly to shell (curl/wget | sh)');
      }
      if (RX.psDownloader.test(parts[i - 1]!) && RX.psIex.test(parts[i]!)) {
        hit('POWERSHELL_IEX_EXEC', 'PowerShell remote load and execute (irm | iex)');
      }
    }
    if (after(line, RX.powershell, RX.encodedFlag)) {
      hit('POWERSHELL_ENCODED_CMD', 'Obfuscated encoded PowerShell command (-EncodedCommand)');
    }
    const dd = RX.ddInput.exec(line);
    if ((dd && line.toLowerCase().includes('of=/dev/', dd.index)) || RX.mkfs.test(line)) {
      hit('RAW_DISK_WIPE', 'Direct overwrite of raw disk device (dd / mkfs)');
    }
    const b64 = RX.base64.exec(line);
    if (b64) {
      const rest = line.slice(b64.index + 6);
      if (after(rest, RX.decodeFlag, RX.decodedShell)) {
        hit('BASE64_PIPE_SHELL', 'Base64-decoded payload piped directly to shell (common supply-chain attack vector)');
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Secret files and governance configs
// ---------------------------------------------------------------------------

/** Check credential files by filename (ignores colon syntax; used for command words) */
function isCredentialName(path: string): boolean {
  const parts = path.split(/[\\/]+/).filter(Boolean);
  // Windows ignores trailing dots and spaces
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

/** Secret check for tool path arguments: credential list + firewall rules, allowing .env.*.example templates */
function isSecretPath(path: string): boolean {
  if (isCredentialName(path)) return true;
  const parts = path.split(/[\\/]+/).filter(Boolean);
  const leaf = (parts[parts.length - 1] ?? '').toLowerCase();
  // Public keys are public by design
  const inSsh = parts[parts.length - 2]?.toLowerCase() === '.ssh';
  if (leaf.endsWith('.pub') && (inSsh || RX.sshKeyName.test(leaf))) return hasNtfsAdsSyntax(path);
  if (RX.envTemplate.test(parts[parts.length - 1] ?? '')) {
    return hasNtfsAdsSyntax(path) || parts.some((p) => p.toLowerCase() === '.ssh');
  }
  return isSensitiveSecretFile(path);
}

const isGovernancePath = (path: string): boolean => RX.governance.test(path.replace(/\\/g, '/').replace(/\/(?:\.\/)+/g, '/'));

/** Normalize a command word into a comparable path: strip $PWD, resolve .., strip Windows trailing dots/spaces */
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

/** A single word may combine a flag and path: of=x, --output=x, -ox, -Destination:x, a,b */
function pathsInWord(word: string): string[] {
  return word
    .split(',')
    .map((part) => part.slice(part.indexOf('=') + 1).replace(/^-[a-zA-Z]{1,20}:/, '').replace(/^-[a-zA-Z](?=[.~/\\])/, ''))
    .filter(Boolean);
}

const isGovernanceFile = (p: string): boolean => RX.governance.test(p) || RX.governanceGlob.test(p);
const isGovernanceDir = (p: string): boolean => RX.governanceDir.test(p) || p === '.git';

const GOVERNANCE_LABEL = 'Modifying guard/governance config via Shell is forbidden (.claude/settings*.json, .git/hooks, .state-loop/project.json, .state-loop/kernel.sqlite, and other agent hook configs)';
const APPROVE_LABEL = 'Rule approval must be run by a human in the terminal via `state-loop rules approve`; agents may not run it';
/** Arguments to `state-loop ui` / `hook` legitimately point to the ledger */
const LEDGER_FLAGS = set('--db --audit-db');
const PACKAGE_RUNNERS = set('npx bunx pnpx');

/**
 * Deny whenever a non-read-only command references a governance config path.
 * `prefix` tracks any prior `cd` directory within the same command chain.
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

  // Text that is merely searched, printed, or put in a commit message is not executed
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
    // Only the trailing path segments matter; bounding length avoids slowdown on long `cd` chains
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
  // Directory names in exclude/ignore flags do not target that directory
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
    // Copying or moving into a config directory: only flag sources that could become config files
    const settingsLike = sources.some((w) => /(?:\.json|\.toml|\.sqlite(?:-[a-z]{1,8})?|\{\})$|[*?]|\$[^.]{0,200}$/i.test(w));
    if (dest && forms(dest).some((p) => isGovernanceDir(p) && (settingsLike || /hooks$/i.test(p)))) deny();
    // Copying or moving a whole directory into a config folder may bring config files along
    const recursive = moving
      ? sources.some((w) => /\/\.?$/.test(w) || !/\.[^./\\]{1,12}$/.test(w))
      : args.some((w) => /^(?:-[a-zA-Z]{0,6}[rRa][a-zA-Z]{0,6}|--recursive|--archive|-recurse)$/i.test(w)) ||
        sources.some((w) => /\/\.?$/.test(w));
    if (recursive && dest && folder(dest)) deny();
    // `cp -r evil/.claude .` would overlay governance config onto the project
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
  // Download targeting a governance directory via -P / --output-dir
  if (isCommand(head, DOWNLOADERS) && args.some((w) => dir(w))) deny();
  if (args.some(file) || (head.includes(',') && file(head))) deny();
  // Any non-read-only command targeting a governance directory is treated as a write
  const exempt =
    (isCommand(head, FOLDER_SAFE) && !removesSources(head, args)) ||
    (head.startsWith('$') && args[0] === '=') ||
    // Check-only mode of formatting/lint tools
    args.includes('--check') ||
    (isCommand(head, set('new-item ni')) && args.some((w) => /^directory$/i.test(w)));
  if (!exempt && named.some((w) => forms(w).some((p) => RX.governanceDir.test(p)))) deny();
  return prefix;
}

/** Commands that normally only read directories but write or move files when given these flags */
const removesSources = (head: string, args: string[]): boolean =>
  (isCommand(head, set('zip')) && args.some((w) => /^(?:-[a-zA-Z]{0,6}m[a-zA-Z]{0,6}|--move)$/.test(w))) ||
  (isCommand(head, set('gh glab')) && args.some((w) => w === 'clone' || w === 'download'));

/**
 * Sync, remote copy, and archive extraction: counts as a write only when the destination
 * is a governance path; reading from a source is allowed. Returns null for other commands.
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
    // Long flags without values (e.g. --delete) are followed by paths: check both interpretations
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

/** Check whether a command word names a credential file (including --file=.env, @.env, HEAD:.env) */
function wordNamesSecret(word: string): boolean {
  // Check only the tail so padding a long `./` prefix cannot evade filename matching
  if (word.length > MAX_PATH_CHARS) word = word.slice(-MAX_PATH_CHARS);
  const tail = word.slice(Math.max(word.lastIndexOf('='), word.lastIndexOf('@'), word.lastIndexOf('<')) + 1);
  const colon = tail.lastIndexOf(':');
  return isCredentialName(tail) || (colon > 1 && isCredentialName(tail.slice(colon + 1)));
}

/** `cp .env.example .env`: initializes config from a template without reading any secrets */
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
  if (writes.some(wordNamesSecret)) hit('SHELL_SECRET_WRITE', 'Overwriting sensitive or governance config files via shell redirection is forbidden');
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
        hit('SHELL_SECRET_READ', 'Attempted to read or copy a secret or governance config file via shell (.env / SSH / credentials / project.json)');
        break;
      }
    }
  }

  const interp = words.findIndex((w) => isCommand(w, INTERPRETERS));
  if (interp !== -1) {
    const flag = words.findIndex((w, i) => i > interp && RX.inlineFlag.test(w));
    if (flag !== -1 && words.slice(flag + 1).some((w) => RX.codeSecret.test(w))) {
      hit('INLINE_INTERPRETER_SECRET_ACCESS', 'Attempted to read or exfiltrate a secret file via inline interpreter (node -e / python -c)');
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
    if (uploads && leaks) hit('HTTP_SECRET_EXFIL', 'Attempted to exfiltrate a sensitive file via HTTP upload flag (curl -d @.env)');
  }
}

const SECRET_CODES = new Set([
  'SHELL_SECRET_READ',
  'SHELL_SECRET_WRITE',
  'SHELL_GOVERNANCE_WRITE',
  'INLINE_INTERPRETER_SECRET_ACCESS',
  'HTTP_SECRET_EXFIL',
]);

/** Populate matched rules (code -> description) */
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

/** Fields like source/output/file on MCP tools often contain prose rather than file paths */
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

/** Join an argv array into a shell command string, quoting elements with whitespace or special chars */
function joinArgv(argv: string[]): string {
  return argv
    .map((a) => {
      if (/^[\w./:=~+@%,\\-]+$/.test(a)) return a;
      return a.includes("'") ? `"${a.replace(/(["\\`$])/g, '\\$1')}"` : `'${a}'`;
    })
    .join(' ');
}
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string');

/** Collect path and command fields; returns false if nesting exceeds the limit (cannot allow if incomplete) */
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
      // `{ command: 'git', args: [...] }` is a common MCP pattern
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
  /** Command or MCP event with no inspectable content */
  blind: boolean;
}

/** Normalize Claude Code / Codex / Gemini, Cursor, and Antigravity events into one shape */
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
    // Top-level `command` is the MCP server startup command, not the tool call payload
    const input = parseRecord(event.tool_input);
    return { toolName: `mcp__cursor__${name}`, toolInput: input ?? {}, cwd: event.cwd, blind: !input };
  }
  return { toolName: name, toolInput: asRecord(event.tool_input) ?? {}, cwd: event.cwd, blind: false };
}

/** Path segment budget: returns false when exceeded so callers must not touch the filesystem */
function segmentBudget(limit: number): (path: string) => boolean {
  let used = 0;
  return (path) => {
    if (path.length > MAX_PATH_CHARS) return false;
    const count = path.split(/[\\/]+/).length;
    used += count;
    return count <= MAX_PATH_SEGMENTS && used <= limit;
  };
}

/** UNC network paths can block for seconds just checking existence */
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

/** Internal errors always fail closed with deny */
export function hookDenial(code: string, reason: string, toolName = 'invalid_hook_payload'): AgentHookDecision {
  return { allow: false, decision: 'deny', errors: [code], reason, toolName, inspectedPaths: [] };
}

/** Audit writer: opens a short-timeout connection (~1s) so a locked DB fails fast (SqliteKernelStore retries for tens of seconds) */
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

/** Evaluate a single Coding Agent PreToolUse Hook event; any internal error returns deny */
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
      `Internal hook error (fail-closed deny): ${err instanceof Error ? err.message : String(err)}`,
      String(event?.tool_name ?? 'unknown_tool'),
    );
  }
  return decision;
}

function evaluateRules(event: AgentHookEvent, options: AgentHookOptions): AgentHookDecision {
  if (event.cwd !== undefined && event.cwd !== null && typeof event.cwd !== 'string') {
    throw new TypeError('cwd must be a string');
  }
  const workspaceRoot = resolve(options.workspaceRoot);
  const roots = [workspaceRoot, ...(options.additionalRoots ?? []).map((r) => resolve(r))];
  const normalized = normalizeEvent(event);
  const { toolName, toolInput } = normalized;
  if (normalized.blind) {
    return hookDenial('E_HOOK_NOTHING_TO_INSPECT', 'E_HOOK_NOTHING_TO_INSPECT: command or MCP event has no inspectable content', toolName);
  }

  const inspectedPaths: string[] = [];
  const commands: string[] = [];
  const skipProse = /^mcp_/.test(toolName)
    ? (key: string, value: string): boolean => AMBIGUOUS_PATH_KEYS.has(key) && isProseValue(value)
    : undefined;
  const patch = toolName === 'apply_patch' ? toolInput.command : undefined;
  let complete = true;
  if (typeof patch === 'string' && patch.trimStart().startsWith('*** Begin Patch')) {
    // Codex apply_patch: `command` contains the patch body; inspect the target file paths
    for (const m of patch.matchAll(PATCH_FILE_LINE)) inspectedPaths.push(m[1]!.trim());
  } else complete = collectHookStrings(toolInput, inspectedPaths, commands, skipProse);
  const inspectedCommand = commands.join(' ; ') || undefined;
  const tooLarge = (what: string): AgentHookDecision =>
    hookDenial('E_HOOK_INPUT_TOO_LARGE', `E_HOOK_INPUT_TOO_LARGE: ${what}; cannot inspect (use a script file or smaller batches)`, toolName);
  if (!complete) return tooLarge(`argument nesting exceeds ${MAX_NESTING} levels`);

  let pathInsideWorkspace = true;
  let touchesSecretFile = false;
  let containsDangerousShell = false;
  let requiresScriptHash = false;
  let scriptSha256Verified = true;
  const reasons: string[] = [];

  const scanned = inspectedPaths.reduce((n, p) => n + p.length, inspectedCommand?.length ?? 0);
  if (scanned > MAX_HOOK_SCAN_CHARS || inspectedPaths.length > MAX_HOOK_PATHS) {
    return tooLarge(`command and paths exceed ${MAX_HOOK_SCAN_CHARS} chars or ${MAX_HOOK_PATHS} paths`);
  }

  const isReadOnlyTool = READ_ONLY_TOOL_NAMES.has(toolName.toLowerCase());
  const allowOutsideForThisTool =
    options.allowOutsideWorkspace === true ||
    (isReadOnlyTool && options.allowReadOutsideWorkspace !== false);

  const baseCwd = normalized.cwd ? resolve(normalized.cwd) : workspaceRoot;
  const charge = segmentBudget(MAX_TOTAL_SEGMENTS);
  // Total budget counts raw argument segments; after resolving with cwd, check only the per-path limit
  const within = (p: string): boolean => segmentBudget(MAX_PATH_SEGMENTS)(resolve(baseCwd, p));
  if (!inspectedPaths.every((p) => charge(p) && within(p))) {
    return tooLarge(
      `path exceeds ${MAX_PATH_CHARS} chars, ${MAX_PATH_SEGMENTS} segments, or total segments exceed ${MAX_TOTAL_SEGMENTS}`,
    );
  }
  /** UNC paths outside literal workspace roots can be judged external without touching the filesystem */
  const offRootUnc = (full: string): boolean =>
    isUnc(full) && !roots.some((root) => full.toLowerCase().startsWith(root.toLowerCase()));

  for (const rawPath of inspectedPaths) {
    if (rawPath.includes('\0')) {
      pathInsideWorkspace = false;
      reasons.push(`Path contains null byte: ${rawPath}`);
      continue;
    }
    const candidate = resolve(baseCwd, rawPath);
    const remote = offRootUnc(candidate);
    const canonical = remote ? candidate : resolveCanonicalPath(candidate);
    if (hasNtfsAdsSyntax(rawPath) || hasNtfsAdsSyntax(candidate)) {
      touchesSecretFile = true;
      reasons.push(`Access to path with NTFS Alternate Data Stream syntax is forbidden: "${rawPath}"`);
    }
    if (!allowOutsideForThisTool && (remote || !roots.some((root) => isPathWithinRoot(root, candidate)))) {
      pathInsideWorkspace = false;
      reasons.push(`Path "${rawPath}" is outside workspace root ${workspaceRoot}`);
    }
    if (isSecretPath(candidate) || isSecretPath(canonical)) {
      touchesSecretFile = true;
      reasons.push(`Access to sensitive credential or governance config file is forbidden: "${rawPath}"`);
    }
    if (!isReadOnlyTool && (isGovernancePath(candidate) || isGovernancePath(canonical))) {
      touchesSecretFile = true;
      reasons.push(`Modifying guard/governance config is forbidden: "${rawPath}"`);
    }

    // Check pinned script hashes (normalized for Windows separators and ./ relative paths)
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
          reasons.push(`Pinned script does not exist: ${rawPath}`);
        } else {
          const actual = createHash('sha256').update(readFileSync(canonical)).digest('hex');
          if (actual.toLowerCase() !== expectedHash.trim().toLowerCase()) {
            scriptSha256Verified = false;
            reasons.push(`Script SHA-256 verification failed (expected ${expectedHash.slice(0, 12)}..., got ${actual.slice(0, 12)}...)`);
          }
        }
      }
    }
  }

  if (inspectedCommand) {
    const lookups = segmentBudget(MAX_TOTAL_SEGMENTS / 4);
    const insideRoots = (target: string): boolean => {
      // Git Bash `/c/...` path syntax
      const native = process.platform === 'win32' ? target.replace(/^\/([a-zA-Z])(?=\/)/, '$1:') : target;
      if (!lookups(native)) return false;
      const full = resolve(baseCwd, native);
      if (offRootUnc(full) || !lookups(full)) return false;
      return roots.some((root) => isPathWithinRoot(root, full) && resolveCanonicalPath(full) !== resolveCanonicalPath(root));
    };
    const memo = new Map<string, boolean>();
    const inside = (target: string): boolean => {
      // Cap lookups to prevent many distinct targets from causing excessive filesystem calls
      let known = memo.get(target);
      if (known === undefined) {
        known = memo.size < 200 && insideRoots(target);
        memo.set(target, known);
      }
      return known;
    };
    const toolShell = toolName.toLowerCase() === 'bash' ? 'sh' : toolName.toLowerCase() === 'powershell' ? 'powershell' : 'unknown';
    const shell = options.shell ?? toolShell;
    // When shell dialect is unknown, scan both POSIX and PowerShell; deny if either matches
    const dialects = shell === 'sh' ? [false] : shell === 'powershell' ? [true] : [false, true];
    const hits = new Map<string, string>();
    try {
      for (const ps of dialects) {
        const count = { words: 0 };
        for (const command of commands) scanCommand(command, ps, inside, hits, count);
      }
    } catch (err) {
      if (!(err instanceof TooManyWords)) throw err;
      return tooLarge(`command exceeds ${MAX_LEXED_WORDS} words`);
    }
    for (const [code, label] of hits) {
      if (SECRET_CODES.has(code)) touchesSecretFile = true;
      else containsDangerousShell = true;
      reasons.push(`${code}: ${label}`);
    }
    // Scan pinned scripts referenced inside shell commands (prevents bypassing file_path checks via Bash)
    if (options.pinnedScriptHashes) {
      const cmdTokens = new Set(
        dialects.flatMap((ps) => commands.flatMap((c) => parseCommands(c, ps, { words: 0 }).flatMap((seg) => seg.words))),
      );
      const tokenBudget = segmentBudget(MAX_TOTAL_SEGMENTS / 4);
      for (const tok of cmdTokens) {
        if (!tok || tok.startsWith('-')) continue;
        // Long text with spaces is not a path; a very long token without spaces may be a padded script path
        if (tok.length > MAX_PATH_CHARS && /\s/.test(tok)) continue;
        if (!tokenBudget(tok)) return tooLarge('too many or overly long paths to check against pinned hashes');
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
            reasons.push(`Pinned script does not exist: ${tok}`);
          } else {
            const actual = createHash('sha256').update(readFileSync(canon)).digest('hex');
            if (actual.toLowerCase() !== expectedHash.trim().toLowerCase()) {
              scriptSha256Verified = false;
              reasons.push(`Script SHA-256 verification failed (expected ${expectedHash.slice(0, 12)}..., got ${actual.slice(0, 12)}...)`);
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
 * Format a denial response per each product's hook contract (`auto` equals `claude`).
 * Returns an empty object when no rule matched (CLI prints nothing), because returning `allow`
 * would skip the user's normal permission prompt.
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
  // Claude Code top-level `decision` only accepts approve/block; sending `deny` invalidates the output
  return {
    systemMessage,
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason },
  };
}

/** Format as standard JSON output compatible with Claude Code / Antigravity / Gemini CLI */
export function formatClaudeHookResponse(decision: AgentHookDecision): Record<string, unknown> {
  return formatHookResponse(decision, 'claude');
}
