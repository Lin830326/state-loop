import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { SqliteKernelStore } from '../kernel/store.ts';
import type { PersistedMcpProjectConfig } from '../mcp/server.ts';

export type SupportedAgentClient = 'claude-code' | 'cursor' | 'antigravity' | 'codex';

export interface InitWorkspaceOptions {
  workspaceDir: string;
  domain?: string;
  agent?: SupportedAgentClient;
}

export interface InitWorkspaceResult {
  workspaceDir: string;
  projectJsonPath: string;
  dbPath: string;
  created: boolean;
  mcpConfigSnippet: Record<string, unknown>;
  hookConfigSnippet: Record<string, unknown>;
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

  const mcpConfigSnippet = {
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

  const hookConfigSnippet = {
    hooks: {
      PreToolUse: [
        {
          matcher: '*',
          hooks: [
            {
              type: 'command',
              command: `npx -y state-loop hook pre-tool --workspace "${workspaceDir}"`,
            },
          ],
        },
      ],
    },
  };

  return {
    workspaceDir,
    projectJsonPath,
    dbPath,
    created,
    mcpConfigSnippet,
    hookConfigSnippet,
  };
}
