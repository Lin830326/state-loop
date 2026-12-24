import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SqliteKernelStore } from '../kernel/store.ts';
import { STATE_LOOP_MCP_SERVER_VERSION, type PersistedMcpProjectConfig } from '../mcp/server.ts';

export type SupportedAgentClient = 'claude-code' | 'cursor' | 'antigravity' | 'codex';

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
}

/** 已安裝的 CLI 用絕對路徑；否則釘死版本，避免每次 hook 執行到不同的最新版 */
function hookRunner(): string {
  for (const rel of ['../cli.mjs', '../../dist/src/cli.mjs']) {
    const file = fileURLToPath(new URL(rel, import.meta.url));
    if (existsSync(file)) return `node "${file.replace(/\\/g, '/')}"`;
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
  const addDirs = (options.addDirs ?? []).map((d) => ` --add-dir "${resolve(d)}"`).join('');
  const hookCommand = `${hookRunner()} hook pre-tool --workspace "${workspaceDir}"${addDirs} --audit-db "${dbPath}"`;

  const mcpConfigSnippet: Record<string, unknown> =
    agent === 'codex'
      ? {
          mcp_servers: {
            'state-loop': {
              command: 'npx',
              args: ['-y', 'state-loop', 'mcp'],
              env: { SL_MCP_WORKSPACE: workspaceDir },
            },
          },
        }
      : {
          mcpServers: {
            'state-loop': {
              command: 'npx',
              args: ['-y', 'state-loop', 'mcp'],
              env: {
                SL_MCP_WORKSPACE: workspaceDir,
              },
            },
          },
        };

  const hookConfigSnippet: Record<string, unknown> =
    agent === 'antigravity'
      ? {
          hooks: {
            BeforeTool: [
              {
                matcher: '*',
                hooks: [
                  {
                    type: 'command',
                    command: `${hookCommand} --format gemini`,
                    timeout: 10000,
                  },
                ],
              },
            ],
          },
        }
      : agent === 'cursor'
        ? {
            version: 1,
            hooks: {
              beforeShellExecution: [{ command: hookCommand, timeout: 10 }],
              beforeMCPExecution: [{ command: hookCommand, timeout: 10 }],
            },
          }
        : agent === 'codex'
          ? {
              approval_policy: 'on-request',
              pre_tool_hook: hookCommand,
            }
          : {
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
            };

  return {
    workspaceDir,
    agent,
    projectJsonPath,
    dbPath,
    created,
    mcpConfigSnippet,
    hookConfigSnippet,
  };
}
