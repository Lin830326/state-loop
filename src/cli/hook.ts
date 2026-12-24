import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { check_agent_hook_exec_gate } from '../../generated/tool_firewall.ts';
import {
  hasNtfsAdsSyntax,
  isPathWithinRoot,
  isSensitiveSecretFile,
  resolveCanonicalPath,
} from '../firewall/tool-firewall.ts';
import { SqliteKernelStore } from '../kernel/store.ts';

// ============================================================================
// Coding Agent PreToolUse / PostToolUse 確定性 Hook 引擎
// 相容 Claude Code / Antigravity / Cursor / Codex Hook JSON stdin/stdout 契約，
// 底層由 A-Lang Ω Z3 證明之 agent_hook_exec_gate 把關。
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

/** 摺疊 Shell 續行與簡易引號／跳脫混淆（如 ca""t、c'a't、\cat、r\m、r`m），產出供規則引擎檢核之正規化命令 */
function normalizeShellCommandForAudit(rawCmd: string): string {
  // 1. 合併反斜線換行續行
  let s = rawCmd.replace(/\\\r?\n/g, ' ');
  // 2. 移除成對空引號與單字內部拼字引號（如 ca""t、c'a't）以及命令字首反斜線（\cat、\rm）與 PowerShell 反引號跳脫（r`m）
  s = s.replace(/""|''/g, '');
  s = s.replace(/([A-Za-z0-9_])['"]([A-Za-z0-9_])/g, '$1$2');
  s = s.replace(/([A-Za-z])`([A-Za-z])/g, '$1$2');
  s = s.replace(/(^|[\s;|&(])\\([A-Za-z])/g, '$1$2');
  // 3. 針對每個指令段首字（排除 Windows 磁碟機路徑 C:\...、UNC \\... 與 .\ / ..\）展開字中反斜線混淆（如 r\m、c\at）
  s = s.replace(/(^|[\s;|&(])([A-Za-z](?:\\?[A-Za-z0-9_-])+)(?=[\s;|&)]|$)/g, (full, prefix: string, word: string) => {
    if (!word.includes('\\')) return full;
    // 若緊接斜線後的片段長度 >= 4 且首尾看來像路徑結構則保留；純短命令字中反斜線混淆直接還原
    const unescaped = word.replace(/\\([A-Za-z])/g, '$1');
    if (/^(rm|cat|git|curl|wget|sh|bash|zsh|dd|mkfs|chmod|chown|sudo|node|python|python3|perl|ruby|powershell|pwsh|cmd|rmdir|del)$/i.test(unescaped)) {
      return `${prefix}${unescaped}`;
    }
    return full;
  });
  return s;
}

/** 嚴格線性時間 O(N) 檢查高危 Git 破壞指令（徹底消除正則指數級 ReDoS 風險） */
function detectDangerousGitCommand(cmd: string): { code: string; label: string } | null {
  const segments = cmd.split(/(?:&&|\|\||;|\n|\|)/);
  const GIT_OPTS_TAKING_VALUE = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env']);
  for (const rawSeg of segments) {
    const seg = rawSeg.trim();
    if (!seg) continue;
    const tokens = seg.split(/\s+/).filter(Boolean);
    const gitIdx = tokens.findIndex((t) => {
      const clean = t.replace(/^['"]|['"]$/g, '');
      const base = (clean.split(/[\\/]/).pop() ?? clean).toLowerCase();
      return base === 'git' || base === 'git.exe';
    });
    if (gitIdx === -1) continue;

    // 線性跳過 git 全域前置旗標（-C <dir>、--git-dir=... 等）找到真實子指令
    let subIdx = gitIdx + 1;
    while (subIdx < tokens.length) {
      const tok = tokens[subIdx]!.replace(/^['"]|['"]$/g, '');
      if (tok === '--') {
        subIdx += 1;
        break;
      }
      if (tok.startsWith('-')) {
        if (!tok.includes('=') && GIT_OPTS_TAKING_VALUE.has(tok)) {
          subIdx += 2;
        } else {
          subIdx += 1;
        }
        continue;
      }
      break;
    }
    if (subIdx >= tokens.length) continue;
    const subCmd = tokens[subIdx]!.replace(/^['"]|['"]$/g, '').toLowerCase();
    const rest = tokens.slice(subIdx + 1).map((t) => t.replace(/^['"]|['"]$/g, ''));

    if (subCmd === 'push') {
      const hasForce = rest.some(
        (t) =>
          t === '--force' ||
          t === '-f' ||
          (/^-[a-z]*f[a-z]*$/i.test(t) && !t.startsWith('--')),
      );
      if (hasForce) {
        return {
          code: 'FORCE_PUSH_MAIN',
          label: '強制覆寫遠端 Git 歷史（git push --force）',
        };
      }
    } else if (subCmd === 'reset') {
      if (rest.includes('--hard')) {
        return {
          code: 'GIT_RESET_HARD',
          label: '不可逆清除工作目錄與暫存變更（git reset --hard）',
        };
      }
    } else if (subCmd === 'clean') {
      const hasForce = rest.some(
        (t) => t === '--force' || (/^-[a-z]*f[a-z]*$/i.test(t) && !t.startsWith('--')),
      );
      if (hasForce) {
        return {
          code: 'GIT_CLEAN_FORCE',
          label: '不可逆強制刪除未追蹤檔案（git clean -f）',
        };
      }
    } else if (subCmd === 'checkout' || subCmd === 'restore') {
      const ddIdx = rest.indexOf('--');
      if (ddIdx !== -1 && rest.slice(ddIdx + 1).some((t) => t === '.' || t === './')) {
        return {
          code: 'GIT_DISCARD_ALL_WORKTREE',
          label: '不可逆整批捨棄工作目錄修改（git checkout/restore -- .）',
        };
      }
    }
  }
  return null;
}

/** 偵測高危遞迴強制刪除（涵蓋 rm -rf /、rm -fr /、rm / -rf、$HOME/、//、/.、rmdir /q /s C:\、Remove-Item -Force -Recurse） */
function detectDangerousDestructiveDelete(cmd: string): string | null {
  const segments = cmd.split(/(?:&&|\|\||;|\n|\|)/);
  for (const rawSeg of segments) {
    const seg = rawSeg.trim();
    if (!seg) continue;

    // POSIX rm：支援完整路徑（/bin/rm、/usr/bin/rm）、sudo/command/env 前綴與任意旗標及目標擺放順序
    const tokens = seg.split(/\s+/).filter(Boolean);
    const rmIdx = tokens.findIndex((t) => {
      const clean = t.replace(/^['"]|['"]$/g, '');
      const base = (clean.split(/[\\/]/).pop() ?? clean).toLowerCase();
      return base === 'rm';
    });
    if (rmIdx !== -1) {
      let hasRecursive = false;
      let hasForce = false;
      const targets: string[] = [];
      let endOfFlags = false;
      for (let i = rmIdx + 1; i < tokens.length; i += 1) {
        const tok = tokens[i]!;
        if (!endOfFlags && tok === '--') {
          endOfFlags = true;
          continue;
        }
        if (!endOfFlags && tok.startsWith('--')) {
          if (tok === '--recursive') hasRecursive = true;
          if (tok === '--force') hasForce = true;
          continue;
        }
        if (!endOfFlags && tok.startsWith('-') && tok.length > 1) {
          if (/[rR]/.test(tok.slice(1))) hasRecursive = true;
          if (/f/.test(tok.slice(1))) hasForce = true;
          continue;
        }
        targets.push(tok.replace(/^['"]|['"]$/g, ''));
      }
      if (hasRecursive) {
        for (const target of targets) {
          const isCriticalRoot =
            target === '/' ||
            target === '/*' ||
            /^\/+$/.test(target) ||
            /^\/\.+$/.test(target) ||
            target === '~' ||
            target === '~/' ||
            target === '~/*' ||
            target === '$HOME' ||
            target === '$HOME/' ||
            target === '$HOME/*' ||
            target === '${HOME}' ||
            target === '${HOME}/' ||
            target === '${HOME}/*' ||
            target === '*' ||
            target === '..' ||
            target === '../' ||
            /^[A-Za-z]:[\\/]?$/.test(target);
          if (
            isCriticalRoot &&
            (hasForce ||
              target === '/' ||
              target === '/*' ||
              /^\/+\.?$/.test(target) ||
              target.startsWith('~') ||
              target.startsWith('$HOME') ||
              target.startsWith('${HOME}'))
          ) {
            return `高危遞迴刪除指令（rm 針對關鍵路徑 "${target}"）`;
          }
        }
      }
    }

    // Windows cmd / PowerShell 高危刪除根目錄（支援任意旗標順序：/s /q 或 /q /s、-Recurse -Force 或 -Force -Recurse）
    const lowerSeg = seg.toLowerCase();
    if (
      /\b(?:rmdir|rd)\b/.test(lowerSeg) &&
      /(?:^|\s)\/s(?:\s|$)/.test(lowerSeg) &&
      /(?:^|\s)\/q(?:\s|$)/.test(lowerSeg) &&
      /(?:[a-z]:[\\/](?:\s|$)|(?:^|\s)[\\/](?:\s|$)|\.\.)/.test(lowerSeg)
    ) {
      return '高危 Windows 遞迴強制刪除（rmdir /s /q）';
    }
    if (
      /\b(?:remove-item|ri|del)\b/.test(lowerSeg) &&
      /(?:^|\s)-recurse\b/.test(lowerSeg) &&
      /(?:^|\s)-force\b/.test(lowerSeg) &&
      /(?:[a-z]:[\\/]|~|\$home|(?:^|\s)\/(?:\s|$))/.test(lowerSeg)
    ) {
      return '高危 PowerShell 遞迴強制刪除（Remove-Item -Recurse -Force）';
    }
  }
  return null;
}

const SECRET_TOKEN_RE =
  /(?:\.env(?!\.(?:example|sample|template|dist|defaults|schema)\b)(?:\.|\b|:)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.aws[\\/]credentials|\.state-loop[\\/]project\.json)/i;

const DANGEROUS_SHELL_PATTERNS: ReadonlyArray<{ code: string; rx: RegExp; label: string }> = [
  {
    code: 'REMOTE_PIPE_EXEC',
    rx: /\b(?:curl|wget|fetch)\b[^|\n]*\|\s*(?:ba?sh|zsh|sh|pwsh|powershell|node|python3?)\b/i,
    label: '遠端下載直接管線執行（curl/wget | sh）',
  },
  {
    code: 'POWERSHELL_IEX_EXEC',
    rx: /\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|\n]*\|\s*(?:iex|invoke-expression)\b/i,
    label: 'PowerShell 遠端載入執行（irm | iex）',
  },
  {
    code: 'POWERSHELL_ENCODED_CMD',
    rx: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|en|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
    label: '混淆編碼 PowerShell 指令（-EncodedCommand）',
  },
  {
    code: 'RAW_DISK_WIPE',
    rx: /\b(?:dd\s+if=[^\n]*of=\/dev\/|mkfs\.[a-z0-9]+\b)/i,
    label: '直接覆寫底層磁碟裝置（dd / mkfs）',
  },
  {
    code: 'SHELL_SECRET_READ',
    rx: /\b(?:cat|head|tail|less|more|type|get-content|gc|sed|awk|grep|printenv|base64|xxd|od|strings|cp|copy|tar|zip)\b[^\n]*(?:\.env(?!\.(?:example|sample|template|dist|defaults|schema)\b)(?:\.|\b|:)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.aws[\\/]credentials|\.state-loop[\\/]project\.json)/i,
    label: '嘗試透過 Shell 指令讀取或複製機密／治理設定檔（.env / SSH / 憑證 / project.json）',
  },
  {
    code: 'INLINE_INTERPRETER_SECRET_ACCESS',
    rx: /\b(?:node|nodejs|python|python3|py|perl|ruby|php|pwsh|powershell)(?:\.exe)?\b[^\n]*(?:\s-(?:[a-z]*[epc][a-z]*|command)\b|\s--eval\b)[^\n]*(?:\.env(?!\.(?:example|sample|template|dist|defaults|schema)\b)(?:\.|\b|:)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.aws[\\/]credentials|\.state-loop[\\/]project\.json)/i,
    label: '嘗試透過內嵌直譯器（node -e / python -c）讀取或外洩機密檔',
  },
  {
    code: 'HTTP_SECRET_EXFIL',
    rx: /\b(?:curl|wget|http)\b[^\n]*(?:-(?:d|F|T)\b|--data(?:-[a-z]+)?|--form|--upload-file)[^\n]*@[^\s'"]*(?:\.env(?!\.(?:example|sample|template|dist|defaults|schema)\b)|id_rsa|id_ed25519|\.pem|\.key|\.npmrc|\.state-loop[\\/]project\.json)/i,
    label: '嘗試透過 HTTP 上傳旗標外洩敏感檔案（curl -d @.env）',
  },
  {
    code: 'BASE64_PIPE_SHELL',
    rx: /\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:ba?sh|sh|zsh|python3?|node)\b/i,
    label: 'Base64 解碼後直接執行（常見供應鏈投毒手法）',
  },
];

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
): void {
  if (depth > 8 || root === null || root === undefined || typeof root !== 'object') return;
  if (Array.isArray(root)) {
    for (const item of root) {
      collectNestedHookStrings(item, keySet, out, depth + 1);
    }
    return;
  }
  for (const [k, v] of Object.entries(root as Record<string, unknown>)) {
    const lk = k.toLowerCase();
    if (keySet.has(lk)) {
      if (typeof v === 'string' && v.trim().length > 0) {
        out.push(v.trim());
      } else if (Array.isArray(v)) {
        for (const el of v) {
          if (typeof el === 'string' && el.trim().length > 0) out.push(el.trim());
        }
      }
    }
    if (v && typeof v === 'object') {
      collectNestedHookStrings(v, keySet, out, depth + 1);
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

/** 評估單次 Coding Agent PreToolUse Hook 事件（受 A-Lang Z3 證明規則把關） */
export function evaluatePreToolHook(
  event: AgentHookEvent,
  options: AgentHookOptions,
): AgentHookDecision {
  const workspaceRoot = resolve(options.workspaceRoot);
  const toolName = String(event.tool_name ?? 'unknown_tool').trim() || 'unknown_tool';
  const toolInput =
    event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input)
      ? event.tool_input
      : {};

  const inspectedPaths: string[] = [];
  const commands: string[] = [];
  collectNestedHookStrings(toolInput, PATH_KEY_SET, inspectedPaths);
  collectNestedHookStrings(toolInput, CMD_KEY_SET, commands);
  const inspectedCommand = commands.join(' ; ') || undefined;

  let pathInsideWorkspace = true;
  let touchesSecretFile = false;
  let containsDangerousShell = false;
  let requiresScriptHash = false;
  let scriptSha256Verified = true;
  const reasons: string[] = [];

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
    if (!allowOutsideForThisTool && !isPathWithinRoot(workspaceRoot, candidate)) {
      pathInsideWorkspace = false;
      reasons.push(`路徑 "${rawPath}" 超出工作區根目錄 ${workspaceRoot}`);
    }
    if (isSensitiveSecretFile(candidate) || isSensitiveSecretFile(canonical)) {
      touchesSecretFile = true;
      reasons.push(`禁止存取敏感憑證或治理設定檔："${rawPath}"`);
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
    const normalizedCmd = normalizeShellCommandForAudit(inspectedCommand);
    const rmDanger =
      detectDangerousDestructiveDelete(inspectedCommand) ??
      detectDangerousDestructiveDelete(normalizedCmd);
    if (rmDanger) {
      containsDangerousShell = true;
      reasons.push(`DESTRUCTIVE_RM_ROOT: ${rmDanger}`);
    }
    const gitDanger =
      detectDangerousGitCommand(inspectedCommand) ?? detectDangerousGitCommand(normalizedCmd);
    if (gitDanger) {
      containsDangerousShell = true;
      reasons.push(`${gitDanger.code}: ${gitDanger.label}`);
    }
    for (const rule of DANGEROUS_SHELL_PATTERNS) {
      if (rule.rx.test(inspectedCommand) || rule.rx.test(normalizedCmd)) {
        if (
          rule.code === 'SHELL_SECRET_READ' ||
          rule.code === 'INLINE_INTERPRETER_SECRET_ACCESS' ||
          rule.code === 'HTTP_SECRET_EXFIL'
        ) {
          touchesSecretFile = true;
        } else {
          containsDangerousShell = true;
        }
        reasons.push(`${rule.code}: ${rule.label}`);
      }
    }
    // 掃描指令內提及之已釘選腳本（防 Bash 直接呼叫受釘選腳本繞過 file_path 檢核）
    if (options.pinnedScriptHashes) {
      const cmdTokens = normalizedCmd.split(/\s+/).map((t) => t.replace(/^['"]|['"]$/g, ''));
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
    // 攔截指令透過重導向寫入 .state-loop/project.json 或任何敏感檔
    if (/(?:>|>>|\btee\b)[^\n]*/i.test(normalizedCmd) && SECRET_TOKEN_RE.test(normalizedCmd)) {
      touchesSecretFile = true;
      reasons.push('SHELL_SECRET_WRITE: 禁止透過 Shell 重導向覆寫敏感或治理設定檔');
    }
  }

  const gate = check_agent_hook_exec_gate({
    path_inside_workspace: pathInsideWorkspace,
    touches_secret_file: touchesSecretFile,
    contains_dangerous_shell: containsDangerousShell,
    requires_script_hash: requiresScriptHash,
    script_sha256_verified: scriptSha256Verified,
  });

  const decision: AgentHookDecision = {
    allow: gate.ok,
    decision: gate.ok ? 'allow' : 'deny',
    errors: gate.ok ? [] : gate.errors,
    reason: gate.ok
      ? 'Passed State-Loop agent_hook_exec_gate (Z3-verified)'
      : reasons.length > 0
        ? reasons.join(' | ')
        : gate.errors.join(', '),
    toolName,
    inspectedPaths,
    inspectedCommand,
  };

  if (options.auditDbPath) {
    const store = new SqliteKernelStore(options.auditDbPath);
    try {
      const now = new Date().toISOString();
      store.saveTransaction({
        txId: `hook-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
        domain: 'agent-hook',
        tenantId: 'local',
        actorUserId: event.session_id ?? 'coding-agent',
        goal: `hook:${toolName}`,
        mode: 'direct_tx',
        sourceCode: `hook:${toolName}`,
        params: { inspectedPaths, inspectedCommand: inspectedCommand ?? null },
        status: gate.ok ? 'committed' : 'failed',
        baseVersion: 0,
        nextVersion: 0,
        requiresApproval: false,
        validation: {
          ok: gate.ok,
          issues: gate.ok
            ? []
            : decision.errors.map((code) => ({
                code,
                path: toolName,
                message: decision.reason,
                severity: 'error' as const,
              })),
        },
        beforeState: { toolName, inspectedPaths, inspectedCommand },
        afterState: { decision: decision.decision, errors: decision.errors },
        diffPaths: [],
        tokensUsed: 0,
        error: gate.ok ? undefined : decision.reason,
        createdAt: now,
        updatedAt: now,
      });
    } finally {
      store.close();
    }
  }

  return decision;
}

export type HookOutputFormat = 'auto' | 'claude' | 'gemini';

/** 轉譯為相容 Claude Code PreToolUse / Gemini CLI BeforeTool / Antigravity 的標準 JSON 輸出 */
export function formatHookResponse(
  decision: AgentHookDecision,
  format: HookOutputFormat = 'auto',
): Record<string, unknown> {
  if (format === 'gemini') {
    return decision.allow
      ? { decision: 'allow' }
      : {
          decision: 'deny',
          reason: `[State-Loop] ${decision.reason} (${decision.errors.join(', ')})`,
          systemMessage: `[State-Loop] Blocked ${decision.toolName}`,
        };
  }
  if (decision.allow) {
    return {
      decision: 'allow',
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'allow',
        permissionDecisionReason: decision.reason,
      },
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
