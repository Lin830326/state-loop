import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import type { AgentExecutionContext, AgentExecutor, SandboxHandle } from './types.ts';

export type SandboxArea = 'input' | 'context' | 'work' | 'output';

/**
 * Resolve and confine a relative path inside the sandbox, blocking `..` or absolute path escapes.
 */
export function resolveSandboxSafePath(baseDir: string, relPath: string): string {
  const cleaned = relPath.trim();
  if (!cleaned || cleaned === '.' || cleaned === './') {
    return resolve(baseDir);
  }
  if (isAbsolute(cleaned) || /^[a-zA-Z]:/.test(cleaned)) {
    throw new Error(`Absolute paths are not allowed: ${relPath}`);
  }
  const absBase = resolve(baseDir);
  const target = resolve(absBase, cleaned);
  const rel = relative(absBase, target);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Path escapes allowed sandbox boundary: ${relPath}`);
  }
  return target;
}

function getAreaDir(sandbox: SandboxHandle, area: SandboxArea): string {
  switch (area) {
    case 'input':
      return sandbox.inputDir;
    case 'context':
      return sandbox.contextDir;
    case 'work':
      return sandbox.workDir;
    case 'output':
      return sandbox.outputDir;
  }
}

async function listRelativeFiles(baseDir: string): Promise<string[]> {
  if (!existsSync(baseDir)) return [];
  const results: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        results.push(relative(baseDir, full).replaceAll('\\', '/'));
      }
    }
  };
  await walk(baseDir);
  results.sort();
  return results;
}

export interface CliBridgeExecutorOptions {
  /** External command name or executable path to invoke. */
  command: string;
  /** Arguments passed to the external command; supports {{goal}} / {{runId}} / {{domain}} / {{inputDir}} / {{contextDir}} / {{workDir}} / {{outputDir}}. */
  args?: string[];
  timeoutMs?: number;
}

/**
 * External CLI Agent bridge executor (zero API keys).
 * Hands off the prepared sandbox (read-only `/input`, `/context`, and `verify-output`) to an external local CLI tool.
 */
export function createCliBridgeExecutor(options: CliBridgeExecutorOptions): AgentExecutor {
  return async (ctx: AgentExecutionContext): Promise<void> => {
    const vars: Record<string, string> = {
      goal: ctx.goal,
      runId: ctx.runId,
      domain: ctx.snapshot.domain,
      inputDir: ctx.sandbox.inputDir,
      contextDir: ctx.sandbox.contextDir,
      workDir: ctx.sandbox.workDir,
      outputDir: ctx.sandbox.outputDir,
    };

    const resolvedArgs = (options.args ?? []).map((arg) =>
      arg.replace(/\{\{(\w+)\}\}/g, (_, key: string) => vars[key] ?? ''),
    );

    const res = await ctx.sandbox.runCommand(options.command, resolvedArgs, {
      timeoutMs: options.timeoutMs ?? 120_000,
    });

    if (res.exitCode !== 0) {
      const stderrSummary = res.stderr.trim() || res.stdout.trim() || '(no output)';
      throw new Error(
        `External CLI failed (exitCode=${res.exitCode}): ${stderrSummary.slice(0, 600)}`,
      );
    }
  };
}

export interface OpenAICompatibleExecutorOptions {
  /** OpenAI-compatible `/v1/chat/completions` base URL (e.g. local Ollama `http://127.0.0.1:11434/v1`). */
  baseUrl: string;
  model: string;
  apiKey?: string;
  maxTurns?: number;
  temperature?: number;
  systemPrompt?: string;
  /** Injectable fetch implementation for testing; defaults to global fetch. */
  fetchImpl?: typeof fetch;
}

interface ChatToolCall {
  id: string;
  type: 'function';
  function: {
    name: string;
    arguments: string;
  };
}

interface ChatCompletionMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_calls?: ChatToolCall[];
  tool_call_id?: string;
  name?: string;
}

interface ChatCompletionResponse {
  choices?: Array<{
    message?: {
      role?: string;
      content?: string | null;
      tool_calls?: ChatToolCall[];
    };
  }>;
  usage?: {
    total_tokens?: number;
  };
}

const DEFAULT_TOOL_DEFINITIONS = [
  {
    type: 'function',
    function: {
      name: 'list_files',
      description: 'List files inside a sandbox area (input / context / work / output).',
      parameters: {
        type: 'object',
        properties: {
          area: { type: 'string', enum: ['input', 'context', 'work', 'output'] },
        },
        required: ['area'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_file',
      description: 'Read a file from a sandbox area.',
      parameters: {
        type: 'object',
        properties: {
          area: { type: 'string', enum: ['input', 'context', 'work', 'output'] },
          path: { type: 'string' },
        },
        required: ['area', 'path'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'write_file',
      description: 'Write content to a writable sandbox area (work or output only).',
      parameters: {
        type: 'object',
        properties: {
          area: { type: 'string', enum: ['work', 'output'] },
          path: { type: 'string' },
          content: { type: 'string' },
        },
        required: ['area', 'path', 'content'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'run_node',
      description: 'Run a Node.js script (.mjs or .js) located under /work.',
      parameters: {
        type: 'object',
        properties: {
          scriptPath: { type: 'string' },
        },
        required: ['scriptPath'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'verify_output',
      description: 'Run host deterministic verification and return the ValidationReport JSON.',
      parameters: {
        type: 'object',
        properties: {},
      },
    },
  },
];

async function executeSandboxTool(
  ctx: AgentExecutionContext,
  name: string,
  rawArgs: string,
): Promise<{ result: Record<string, unknown>; verifyPassed: boolean }> {
  let args: Record<string, unknown> = {};
  try {
    args = rawArgs ? (JSON.parse(rawArgs) as Record<string, unknown>) : {};
  } catch {
    return {
      result: { ok: false, error: 'INVALID_TOOL_ARGUMENTS', message: 'Tool arguments are not valid JSON' },
      verifyPassed: false,
    };
  }

  try {
    switch (name) {
      case 'list_files': {
        const area = args.area as SandboxArea;
        if (!['input', 'context', 'work', 'output'].includes(area)) {
          return { result: { ok: false, error: 'INVALID_AREA' }, verifyPassed: false };
        }
        const files = await listRelativeFiles(getAreaDir(ctx.sandbox, area));
        return { result: { ok: true, area, files }, verifyPassed: false };
      }

      case 'read_file': {
        const area = args.area as SandboxArea;
        if (!['input', 'context', 'work', 'output'].includes(area)) {
          return { result: { ok: false, error: 'INVALID_AREA' }, verifyPassed: false };
        }
        const rel = String(args.path ?? '');
        const fullPath = resolveSandboxSafePath(getAreaDir(ctx.sandbox, area), rel);
        const content = await readFile(fullPath, 'utf8');
        return { result: { ok: true, area, path: rel, content }, verifyPassed: false };
      }

      case 'write_file': {
        const area = String(args.area ?? '');
        if (area !== 'work' && area !== 'output') {
          return {
            result: {
              ok: false,
              error: 'READ_ONLY_AREA',
              message: `Writing to read-only area "${area}" is forbidden; only work or output is writable`,
            },
            verifyPassed: false,
          };
        }
        const rel = String(args.path ?? '');
        const content = String(args.content ?? '');
        const fullPath = resolveSandboxSafePath(getAreaDir(ctx.sandbox, area), rel);
        await mkdir(dirname(fullPath), { recursive: true });
        await writeFile(fullPath, content, 'utf8');
        return { result: { ok: true, area, path: rel }, verifyPassed: false };
      }

      case 'run_node': {
        const rel = String(args.scriptPath ?? '');
        const fullPath = resolveSandboxSafePath(ctx.sandbox.workDir, rel);
        if (!fullPath.endsWith('.mjs') && !fullPath.endsWith('.js')) {
          return {
            result: { ok: false, error: 'INVALID_SCRIPT_EXTENSION', message: 'Only .mjs or .js scripts are allowed' },
            verifyPassed: false,
          };
        }
        const [realInput, realContext, realWork, realOutput] = await Promise.all([
          realpath(ctx.sandbox.inputDir).catch(() => ctx.sandbox.inputDir),
          realpath(ctx.sandbox.contextDir).catch(() => ctx.sandbox.contextDir),
          realpath(ctx.sandbox.workDir).catch(() => ctx.sandbox.workDir),
          realpath(ctx.sandbox.outputDir).catch(() => ctx.sandbox.outputDir),
        ]);
        const cmdRes = await ctx.sandbox.runCommand(process.execPath, [
          '--permission',
          `--allow-fs-read=${realInput}`,
          `--allow-fs-read=${realContext}`,
          `--allow-fs-read=${realWork}`,
          `--allow-fs-read=${realOutput}`,
          `--allow-fs-write=${realWork}`,
          `--allow-fs-write=${realOutput}`,
          fullPath,
        ]);
        return {
          result: {
            ok: cmdRes.exitCode === 0,
            exitCode: cmdRes.exitCode,
            stdout: cmdRes.stdout,
            stderr: cmdRes.stderr,
          },
          verifyPassed: false,
        };
      }

      case 'verify_output': {
        const report = await ctx.sandbox.verifyOutput();
        return { result: report as unknown as Record<string, unknown>, verifyPassed: report.ok };
      }

      default:
        return {
          result: { ok: false, error: 'UNKNOWN_TOOL', message: `Unknown tool: ${name}` },
          verifyPassed: false,
        };
    }
  } catch (err) {
    return {
      result: {
        ok: false,
        error: 'TOOL_EXECUTION_ERROR',
        message: err instanceof Error ? err.message : String(err),
      },
      verifyPassed: false,
    };
  }
}

/**
 * Zero-dependency OpenAI-Compatible Tool-Calling executor.
 * Connects to local models (e.g. Ollama / LM Studio) or any standard `/v1/chat/completions` API.
 */
export function createOpenAICompatibleExecutor(
  options: OpenAICompatibleExecutorOptions,
): AgentExecutor {
  const fetchFn = options.fetchImpl ?? fetch;
  const maxTurns = options.maxTurns ?? 12;
  const endpoint = `${options.baseUrl.replace(/\/+$/, '')}/chat/completions`;

  return async (ctx: AgentExecutionContext): Promise<void> => {
    const skillText = await readFile(join(ctx.sandbox.contextDir, 'SKILL.md'), 'utf8');
    const messages: ChatCompletionMessage[] = [
      {
        role: 'system',
        content:
          options.systemPrompt ??
          `You are an engineering agent running inside a controlled State-Loop sandbox.\n\n${skillText}\n\nInspect /context and /input first, write a replayable script to /work/generate.mjs to produce the final output in /output, and call verify_output until ok=true.`,
      },
      {
        role: 'user',
        content: `Domain: ${ctx.snapshot.domain}\nGoal: ${ctx.goal}\nActor: ${ctx.actor.userId} (tenant: ${ctx.actor.tenantId})`,
      },
    ];

    let lastVerifyPassed = false;

    for (let turn = 0; turn < maxTurns; turn += 1) {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (options.apiKey) {
        headers.Authorization = `Bearer ${options.apiKey}`;
      }

      const response = await fetchFn(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: options.model,
          temperature: options.temperature ?? 0,
          messages,
          tools: DEFAULT_TOOL_DEFINITIONS,
        }),
      });

      if (!response.ok) {
        const text = await response.text();
        throw new Error(`Model endpoint request failed (HTTP ${response.status}): ${text.slice(0, 400)}`);
      }

      const data = (await response.json()) as ChatCompletionResponse;
      if (typeof data.usage?.total_tokens === 'number') {
        ctx.reportTokens(data.usage.total_tokens);
      }

      const msg = data.choices?.[0]?.message;
      if (!msg) {
        throw new Error('Model response is missing choices[0].message');
      }

      const toolCalls = msg.tool_calls ?? [];
      messages.push({
        role: 'assistant',
        content: msg.content ?? null,
        ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
      });

      if (toolCalls.length === 0) {
        if (lastVerifyPassed) return;
        // If the model stops before verification passes, remind it to run verify_output (bounded by maxTurns).
        messages.push({
          role: 'user',
          content: 'verify_output has not passed yet; inspect /output and call verify_output.',
        });
        continue;
      }

      for (const tc of toolCalls) {
        const outcome = await executeSandboxTool(ctx, tc.function.name, tc.function.arguments);
        if (tc.function.name === 'verify_output') {
          lastVerifyPassed = outcome.verifyPassed;
        }
        messages.push({
          role: 'tool',
          tool_call_id: tc.id,
          name: tc.function.name,
          content: JSON.stringify(outcome.result),
        });
      }
    }
  };
}
