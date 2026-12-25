import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SqliteKernelStore } from '../kernel/store.ts';
import { STATE_LOOP_MCP_SERVER_VERSION, type PersistedMcpProjectConfig } from '../mcp/server.ts';

export type SupportedAgentClient = 'claude-code' | 'cursor' | 'antigravity' | 'codex' | 'gemini';

export interface InitWorkspaceOptions {
  workspaceDir: string;
  domain?: string;
  agent?: SupportedAgentClient;
  /** 除 workspaceDir 外也允許 hook 寫入的目錄 */
  addDirs?: string[];
}

export interface InitWorkspaceResult {
  workspaceDir: string;
  agent: SupportedAgentClient;
  projectJsonPath: string;
  dbPath: string;
  created: boolean;
  mcpConfigSnippet: Record<string, unknown>;
  hookConfigSnippet: Record<string, unknown>;
  /** hookConfigSnippet 要放進哪個檔案（相對於工作區） */
  hookConfigFile: string;
  /** 這個產品的已知限制，安裝前要知道 */
  notes: string[];
}

/** bash、PowerShell、cmd 對這些字元各有解讀，沒有一種跳脫三者都通用 */
function assertShellSafe(path: string): void {
  const unsafe = /[$`"%\r\n\u201c-\u201e]/.test(path) || (process.platform !== 'win32' && path.includes('\\'));
  if (unsafe) {
    throw new Error(
      `E_INIT_UNSAFE_PATH: 路徑含 $、反引號、引號、% 或換行，寫進 hook 指令後會被 shell 改寫：${path}（請改用不含這些字元的目錄）`,
    );
  }
}

/** 雙引號內的路徑；結尾反斜線會吃掉引號（C:\） */
const quoted = (path: string): string => `"${path.endsWith('\\') ? `${path}.` : path}"`;

/** 已安裝的 CLI 用絕對路徑；否則釘死版本，避免每次 hook 執行到不同的最新版 */
function hookRunner(): string {
  for (const rel of ['../cli.mjs', '../../dist/src/cli.mjs']) {
    const file = fileURLToPath(new URL(rel, import.meta.url));
    if (!existsSync(file)) continue;
    // 安裝位置本身不安全時改用釘版本的 npx
    if (/[$`"%]/.test(file)) break;
    return `node "${file.replace(/\\/g, '/')}"`;
  }
  return `npx -y state-loop@${STATE_LOOP_MCP_SERVER_VERSION}`;
}

/** 冪等初始化工作區的 .state-loop/project.json 與 kernel.sqlite，並產出對應 Agent 設定片段 */
export function initWorkspaceConfig(options: InitWorkspaceOptions): InitWorkspaceResult {
  const workspaceDir = resolve(options.workspaceDir);
  const stateDir = join(workspaceDir, '.state-loop');
  const projectJsonPath = join(stateDir, 'project.json');
  const dbPath = join(stateDir, 'kernel.sqlite');
  const domain =
    options.domain?.trim() ||
    basename(workspaceDir)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '') ||
    'workspace-state';

  const extraDirs = (options.addDirs ?? []).map((d) => resolve(d));
  // 在建立任何檔案之前檢查
  for (const dir of [workspaceDir, ...extraDirs]) assertShellSafe(dir);

  mkdirSync(stateDir, { recursive: true });

  let created = false;
  if (!existsSync(projectJsonPath)) {
    const now = new Date().toISOString();
    const cfg: PersistedMcpProjectConfig = {
      schemaVersion: 1,
      domain,
      tenantId: 'local',
      userId: 'desktop-user',
      dbPath,
      alangSpecs: [],
      listRuleBindings: [],
      initialState: {
        project: domain,
        notes: [],
        tasks: [],
      },
      crystallizationThreshold: 3,
      preset: 'strict_write_guard',
      autoDetectUntrusted: true,
      createdAt: now,
      updatedAt: now,
    };
    writeFileSync(projectJsonPath, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
    created = true;
  }

  const store = new SqliteKernelStore(dbPath);
  try {
    store.ensureInitialVersion(domain, { project: domain, notes: [], tasks: [] });
  } finally {
    store.close();
  }

  const agent: SupportedAgentClient = options.agent ?? 'claude-code';
  const addDirs = extraDirs.map((d) => ` --add-dir ${quoted(d)}`).join('');
  const hookCommand = `${hookRunner()} hook pre-tool --workspace ${quoted(workspaceDir)}${addDirs} --audit-db ${quoted(dbPath)}`;
  const mcpArgs = ['-y', `state-loop@${STATE_LOOP_MCP_SERVER_VERSION}`, 'mcp'];

  const mcpConfigSnippet: Record<string, unknown> =
    agent === 'codex'
      ? {
          mcp_servers: {
            'state-loop': {
              command: 'npx',
              args: mcpArgs,
              env: { SL_MCP_WORKSPACE: workspaceDir },
            },
          },
        }
      : {
          mcpServers: {
            'state-loop': {
              command: 'npx',
              args: mcpArgs,
              env: {
                SL_MCP_WORKSPACE: workspaceDir,
              },
            },
          },
        };

  // 各產品的格式依其公開文件撰寫；除 Claude Code 外沒有在實機上跑過
  const unverified = '依該產品公開文件撰寫，尚未在實機驗證；安裝後請先用一個應被拒絕的指令（例如 git reset --hard，在空目錄）確認有擋下';
  const hooks: Record<SupportedAgentClient, { file: string; snippet: Record<string, unknown>; notes: string[] }> = {
    'claude-code': {
      file: '.claude/settings.json',
      snippet: {
        hooks: {
          PreToolUse: [
            {
              matcher: '*',
              hooks: [
                {
                  type: 'command',
                  command: hookCommand,
                  timeout: 10,
                  // Claude Code 2.1.295+：hook 當掉或逾時也擋下（預設是放行）
                  onFailure: 'block',
                },
              ],
            },
          ],
        },
      },
      notes: ['Claude Code 2.1.295 以前的版本忽略 onFailure，hook 當掉或逾時時會放行'],
    },
    cursor: {
      file: '.cursor/hooks.json',
      snippet: {
        version: 1,
        hooks: {
          beforeShellExecution: [{ command: `${hookCommand} --format cursor`, timeout: 10 }],
          beforeMCPExecution: [{ command: `${hookCommand} --format cursor`, timeout: 10 }],
        },
      },
      notes: [
        unverified,
        '沒有設 failClosed：沒有問題時本 hook 不輸出任何內容，Cursor 會把它當成失敗而全部擋下；代價是 hook 當掉或逾時時會放行',
        '只涵蓋 shell 與 MCP 呼叫，不涵蓋 Cursor 內建的讀寫檔案工具',
      ],
    },
    antigravity: {
      file: '.agents/hooks.json',
      snippet: {
        'state-loop': {
          PreToolUse: [
            { matcher: '.*', hooks: [{ type: 'command', command: `${hookCommand} --format antigravity`, timeout: 10 }] },
          ],
        },
      },
      notes: [unverified, 'Antigravity 在 hook 當掉或逾時時會放行'],
    },
    gemini: {
      file: '.gemini/settings.json',
      snippet: {
        hooks: {
          BeforeTool: [
            { matcher: '*', hooks: [{ type: 'command', command: `${hookCommand} --format gemini`, timeout: 10000 }] },
          ],
        },
      },
      notes: [unverified, 'Gemini CLI 在 hook 當掉或逾時時會放行'],
    },
    codex: {
      file: '.codex/hooks.json',
      snippet: {
        hooks: {
          PreToolUse: [{ hooks: [{ type: 'command', command: `${hookCommand} --format codex`, timeout: 10 }] }],
        },
      },
      notes: [
        unverified,
        '要先在 Codex 用 /hooks 審核並信任這個 hook，否則不會執行；專案層級的設定另需信任該專案',
        'Codex 在 hook 當掉或逾時時會放行',
      ],
    },
  };
  const chosen = hooks[agent] ?? hooks['claude-code'];

  return {
    workspaceDir,
    agent,
    projectJsonPath,
    dbPath,
    created,
    mcpConfigSnippet,
    hookConfigSnippet: chosen.snippet,
    hookConfigFile: chosen.file,
    notes: chosen.notes,
  };
}
