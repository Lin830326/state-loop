import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { check_agent_hook_exec_gate } from '../../generated/tool_firewall.ts';
import { isPathWithinRoot, isSensitiveSecretFile } from '../firewall/tool-firewall.ts';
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
  /** 是否允許存取工作區外的路徑（預設 false） */
  allowOutsideWorkspace?: boolean;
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
    rx: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i,
    label: '混淆編碼 PowerShell 指令（-EncodedCommand）',
  },
  {
    code: 'DESTRUCTIVE_RM_ROOT',
    rx: /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|~|\$HOME|\*|\.\.)(?:\s|$)/i,
    label: '高危遞迴強制刪除（rm -rf）',
  },
  {
    code: 'FORCE_PUSH_MAIN',
    rx: /\bgit\s+push\b[^\n]*(?:--force(?!-with-lease)|-f\b)/i,
    label: '強制覆寫遠端 Git 歷史（git push --force）',
  },
  {
    code: 'SHELL_SECRET_READ',
    rx: /\b(?:cat|head|tail|less|more|type|get-content|gc|sed|awk|grep|printenv)\b[^\n]*(?:\.env(?:\.|\b)|id_rsa|id_ed25519|\.npmrc|\.netrc|\.aws\/credentials)/i,
    label: '嘗試透過 Shell 指令讀取機密檔案（.env / SSH / 憑證）',
  },
  {
    code: 'BASE64_PIPE_SHELL',
    rx: /\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:ba?sh|sh|zsh|python3?|node)\b/i,
    label: 'Base64 解碼後直接執行（常見供應鏈投毒手法）',
  },
];

const PATH_KEYS = ['file_path', 'path', 'target_file', 'targetPath', 'AbsolutePath', 'Path', 'scriptPath', 'script_path'];
const CMD_KEYS = ['command', 'cmd', 'CommandLine', 'script'];

function extractStringValues(obj: Record<string, unknown>, keys: string[]): string[] {
  const out: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      out.push(val.trim());
    }
  }
  return out;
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

  const inspectedPaths = extractStringValues(toolInput, PATH_KEYS);
  const commands = extractStringValues(toolInput, CMD_KEYS);
  const inspectedCommand = commands.join(' ; ') || undefined;

  let pathInsideWorkspace = true;
  let touchesSecretFile = false;
  let containsDangerousShell = false;
  let requiresScriptHash = false;
  let scriptSha256Verified = true;
  const reasons: string[] = [];

  for (const rawPath of inspectedPaths) {
    if (rawPath.includes('\0')) {
      pathInsideWorkspace = false;
      reasons.push(`路徑包含空位元組：${rawPath}`);
      continue;
    }
    const baseCwd = event.cwd ? resolve(event.cwd) : workspaceRoot;
    const candidate = resolve(baseCwd, rawPath);
    if (options.allowOutsideWorkspace !== true && !isPathWithinRoot(workspaceRoot, candidate)) {
      pathInsideWorkspace = false;
      reasons.push(`路徑 "${rawPath}" 超出工作區根目錄 ${workspaceRoot}`);
    }
    if (isSensitiveSecretFile(candidate)) {
      touchesSecretFile = true;
      reasons.push(`禁止存取敏感憑證檔："${rawPath}"`);
    }

    // 檢查是否位於已釘選雜湊清單中
    if (options.pinnedScriptHashes) {
      const expectedHash =
        options.pinnedScriptHashes[rawPath] ?? options.pinnedScriptHashes[candidate];
      if (expectedHash) {
        requiresScriptHash = true;
        if (!existsSync(candidate)) {
          scriptSha256Verified = false;
          reasons.push(`受釘選腳本不存在：${rawPath}`);
        } else {
          const actual = createHash('sha256').update(readFileSync(candidate)).digest('hex');
          if (actual.toLowerCase() !== expectedHash.trim().toLowerCase()) {
            scriptSha256Verified = false;
            reasons.push(`腳本 SHA-256 驗真失敗（預期 ${expectedHash.slice(0, 12)}…，實測 ${actual.slice(0, 12)}…）`);
          }
        }
      }
    }
  }

  if (inspectedCommand) {
    for (const rule of DANGEROUS_SHELL_PATTERNS) {
      if (rule.rx.test(inspectedCommand)) {
        if (rule.code === 'SHELL_SECRET_READ') {
          touchesSecretFile = true;
        } else {
          containsDangerousShell = true;
        }
        reasons.push(`${rule.code}: ${rule.label}`);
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
        status: gate.ok ? 'committed' : 'failed',
        baseVersion: 0,
        beforeState: { toolName, inspectedPaths, inspectedCommand },
        afterState: { decision: decision.decision, errors: decision.errors },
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

/** 轉譯為相容 Claude Code / Antigravity PreToolUse Hook 的標準 JSON 輸出 */
export function formatClaudeHookResponse(decision: AgentHookDecision): Record<string, unknown> {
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
    decision: 'block',
    reason: decision.reason,
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: `[State-Loop] ${decision.reason} (${decision.errors.join(', ')})`,
    },
  };
}
