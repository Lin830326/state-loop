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
  /** Additional directories (besides workspaceDir) allowed for hook writes. */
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
  /** Target file path (relative to workspace) for hookConfigSnippet. */
  hookConfigFile: string;
  /** Known limitations of this client integration to review before installing. */
  notes: string[];
}

/** bash, PowerShell, and cmd each interpret these characters differently with no universal escape. */
function assertShellSafe(path: string): void {
  const unsafe = /[$`"%\r\n\u201c-\u201e]/.test(path) || (process.platform !== 'win32' && path.includes('\\'));
  if (unsafe) {
    throw new Error(
      `E_INIT_UNSAFE_PATH: Path contains $, backticks, quotes, %, or newlines that shells will reinterpret in hook commands: ${path} (use a directory without these characters)`,
    );
  }
}

/** Double-quoted path; a trailing backslash (e.g. C:\) would escape the closing quote. */
const quoted = (path: string): string => `"${path.endsWith('\\') ? `${path}.` : path}"`;

/** Use absolute path to installed CLI; otherwise pin exact version so hooks do not drift on latest. */
function hookRunner(): string {
  for (const rel of ['../cli.mjs', '../../dist/src/cli.mjs']) {
    const file = fileURLToPath(new URL(rel, import.meta.url));
    if (!existsSync(file)) continue;
    // Fall back to version-pinned npx if the install path itself contains shell-unsafe characters.
    if (/[$`"%]/.test(file)) break;
    return `node "${file.replace(/\\/g, '/')}"`;
  }
  return `npx -y state-loop@${STATE_LOOP_MCP_SERVER_VERSION}`;
}

/** Idempotently initialize .state-loop/project.json and kernel.sqlite, and emit agent config snippets. */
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
  // Validate all directories before creating any files.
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

  // Client formats are derived from public docs; only Claude Code has been verified on a live client.
  const unverified = 'Written from public client documentation and not yet verified on a live client; after installing, test with a command that should be blocked (e.g. git reset --hard in an empty directory)';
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
                  // Claude Code 2.1.295+: block even when the hook crashes or times out (default is allow).
                  onFailure: 'block',
                },
              ],
            },
          ],
        },
      },
      notes: ['Claude Code versions before 2.1.295 ignore onFailure and allow tool calls if the hook crashes or times out'],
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
        'failClosed is not enabled: this hook emits no output on allow, which Cursor would treat as failure and block everything; trade-off is fail-open on crash or timeout',
        'Covers shell and MCP calls only, not Cursor built-in file read/write tools',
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
      notes: [unverified, 'Antigravity fails open if the hook crashes or times out'],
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
      notes: [unverified, 'Gemini CLI fails open if the hook crashes or times out'],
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
        'Review and trust this hook in Codex via /hooks before it will run; project-level configs also require trusting the project',
        'Codex fails open if the hook crashes or times out',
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
