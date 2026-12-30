// `init`: connect the engine to an AI agent. Must stay in sync with Python's connect.py.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { findEngine } from './index.mjs';

/** Per-agent project config file path and MCP server section key. */
const AGENTS = {
  claude: ['.mcp.json', 'mcpServers'],
  agy: ['.agents/mcp_config.json', 'mcpServers'],
  codex: ['.codex/config.toml', 'mcp_servers'],
  cursor: ['.cursor/mcp.json', 'mcpServers'],
  gemini: ['.gemini/settings.json', 'mcpServers'],
  vscode: ['.vscode/mcp.json', 'servers'],
};
export const AGENT_NAMES = Object.keys(AGENTS);

const firstConfig = (inChat) => ({
  policies: [{
    entity: 'order/*',
    execution: 'engine',
    rules: [{ name: 'limit', path: 'total', op: 'lte', value: 10000, message: 'Order total cannot exceed 10000' }],
    approval: { count: 1, unless: { path: 'total', op: 'lte', value: 1000 }, ...(inChat && { inChat }) },
    undo: { mode: 'restore' },
  }],
  ruleChanges: { mode: 'loosening' }, // Omitting tenant restricts rule-loosening approvals to local terminal humans
});

const json = (value) => `${JSON.stringify(value, null, 2)}\n`;

function write(path, text) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

/** Shell-quote an argument safely against untrusted directory names (PowerShell on Windows, sh elsewhere). */
function quoted(part) {
  const isWindows = process.platform === 'win32';
  const slash = isWindows ? '\\\\' : ''; // Backslash is an escape character in sh
  if (new RegExp(`^[\\w./:${slash}-]+$`).test(part)) return part;
  if (new RegExp(`^[\\p{L}\\p{N} _./:()+,@~${slash}-]+$`, 'u').test(part)) return `"${part}"`;
  // PowerShell also treats curly single quotes as single-quote delimiters
  return isWindows ? `'${part.replace(/['\u2018-\u201b]/g, '$&$&')}'` : `'${part.replaceAll("'", "'\\''")}'`;
}

/** Connect an agent and return next-step instructions. Throws without partial edits on failure. */
export function connect({ agent, dir = '.', id = agent, tenant = 'default', approver, name = 'ledger' }) {
  if (!/^[A-Za-z0-9_-]+$/.test(name)) throw new Error('--name may only contain ASCII letters, digits, _ and -');
  const engine = findEngine();
  const home = join(resolve(dir), '.state-loop');
  const [config, db] = [join(home, 'config.json'), join(home, 'ledger.db')];
  if (/\p{Cc}/u.test(home)) throw new Error('Directory path contains control characters; rename it and retry');
  const server = { command: engine, args: ['mcp', '--db', db, '--config', config, '--agent', id, '--tenant', tenant, ...(approver ? ['--approver', approver] : [])] };
  const [file, field] = AGENTS[agent];
  const path = join(resolve(dir), file);
  const { merged, byHand } = file.endsWith('.toml') ? withToml(path, field, name, server) : withJson(path, field, name, server);

  const fresh = !existsSync(config);
  if (fresh && existsSync(db)) throw new Error(`${home} contains a ledger without config.json; cannot determine active rules, so agent config was not modified. Restore config.json or move the ledger away and retry`);
  if (fresh) write(config, json(firstConfig(Boolean(approver))));
  if (!existsSync(join(home, '.gitignore'))) write(join(home, '.gitignore'), 'ledger.db*\n');
  const { tools, notice } = tryOut(server);
  if (merged) write(path, merged);

  const command = (...parts) => {
    const line = [engine, ...parts].map(quoted).join(' ');
    return `   ${process.platform === 'win32' && /^["']/.test(line) ? '& ' : ''}${line}`;
  };
  const tried = `Verified startup: agent will receive ${tools} tools.`;
  return [
    ...(byHand
      ? [`${path} uses a different syntax for ${field} and was not modified. Add '${name}' using that format with these two lines (skip if already added):`, ...byHand, tried]
      : [`${merged ? 'Connected' : 'Already connected'}: '${name}' in ${file}. ${tried}`]),
    ...(fresh ? [`Rules written to ${config} with an example order policy.`] : notice ? [] : [`Using existing rules in ${config}.`]),
    ...(notice ? [`Note from engine: ${notice}`, 'Inspect differences between active rules and config.json:', command('rules', '--db', db, '--config', config)] : []),
    'After editing rules, apply them with this command (replace the name at the end with yours):',
    command('rules', 'apply', '--db', db, '--config', config, '--as', 'human:amy'),
    'Rule relaxations require local human approval using the command at the bottom.',
    '',
    `1. Reopen ${agent} in this directory and allow trusting the folder and using '${name}' when prompted.`,
    ...(fresh ? [`2. Ask it: Use ${name} to create order/7 with total 5000`] : []),
    `${fresh ? '3. Totals over 1000 require approval. ' : '2. When changes await approval, '}Run in another terminal (replace the approver name at the end):`,
    command('approve', '--db', db, '--config', config, '--tenant', tenant, '--approver', 'amy'),
  ].join('\n');
}

/** Spawn the MCP server once to verify startup and collect tool count plus any stderr notice. */
function tryOut({ command, args }) {
  const send = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'init', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list' },
  ].map((message) => `${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`).join('');
  const { stdout, stderr, error } = spawnSync(command, args, { input: send, encoding: 'utf8', timeout: 30_000, windowsHide: true });
  try {
    const { result } = stdout.trim().split('\n').map((line) => JSON.parse(line)).find(({ id }) => id === 2);
    return { tools: result.tools.length, notice: stderr.trim().replace(/\p{Cc}+/gu, ' ') };
  } catch {
    throw new Error(`Engine failed to start; agent config was not modified: ${error?.message ?? stderr.trim()}`);
  }
}

/** Return `{ merged, byHand }`; `merged` is undefined if an identical entry already exists. */
function withJson(path, field, name, server) {
  let settings = {};
  if (existsSync(path)) {
    try {
      settings = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
    } catch (error) {
      throw new Error(`${path} is not valid JSON and was not modified: ${error.message}`);
    }
  }
  const old = settings[field]?.[name];
  if (old) {
    if (JSON.stringify([old.command, old.args]) === JSON.stringify([server.command, server.args])) return {};
    throw new Error(`${path} already has another '${name}' entry and was not modified. Use --name to pick a different name or remove the old entry`);
  }
  return { merged: json({ ...settings, [field]: { ...settings[field], [name]: server } }) };
}

function withToml(path, field, name, server) {
  const old = existsSync(path) ? readFileSync(path, 'utf8') : '';
  const lines = [`command = ${JSON.stringify(server.command)}`, `args = [${server.args.map((arg) => JSON.stringify(arg)).join(', ')}]`];
  const table = `[${field}.${name}]\n${lines.join('\n')}\n`;
  if (old.replaceAll('\r\n', '\n').includes(table)) return {};
  // Matches [mcp_servers.ledger] or ledger = {...} under [mcp_servers]
  if (new RegExp(`^\\s*(\\[\\s*["']?${field}["']?\\s*\\.\\s*["']?${name}["']?\\s*[\\].]|["']?${name}["']?\\s*[=.])`, 'm').test(old)) throw new Error(`${path} already has another '${name}' entry and was not modified. Use --name to pick a different name or remove the old entry`);
  // Appending a table after inline/dotted mcp_servers syntax would produce invalid TOML
  if (new RegExp(`^\\s*(\\[\\[\\s*)?["']?${field}["']?\\s*[=.\\]]`, 'm').test(old)) return { byHand: lines.map((line) => `   ${line}`) };
  return { merged: old ? `${old.trimEnd()}\n\n${table}` : table };
}
