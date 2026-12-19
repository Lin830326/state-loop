import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import type { AgentExecutionContext, AgentExecutor, SandboxHandle } from './types.ts';

export type SandboxArea = 'input' | 'context' | 'work' | 'output';

/**
 * 解析並鎖定沙盒內的相對路徑，防止 `..` 或絕對路徑跳脫目標資料夾。
 */
export function resolveSandboxSafePath(baseDir: string, relPath: string): string {
  const cleaned = relPath.trim();
  if (!cleaned || cleaned === '.' || cleaned === './') {
    return resolve(baseDir);
  }
  if (isAbsolute(cleaned) || /^[a-zA-Z]:/.test(cleaned)) {
    throw new Error(`不允許使用絕對路徑：${relPath}`);
  }
  const absBase = resolve(baseDir);
  const target = resolve(absBase, cleaned);
  const rel = relative(absBase, target);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`路徑超出允許的沙盒邊界：${relPath}`);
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
  /** 要呼叫的外部指令名稱或執行檔路徑 */
  command: string;
  /** 傳遞給外部指令的參數，支援 {{goal}} / {{runId}} / {{domain}} / {{inputDir}} / {{contextDir}} / {{workDir}} / {{outputDir}} */
  args?: string[];
  timeoutMs?: number;
}

/**
 * CLI 外部 Agent 橋接執行器（零 API Key）。
 * 將已準備好唯讀 `/input`、`/context` 與 `verify-output` 的沙盒交給外部本機 CLI 工具執行。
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
      const stderrSummary = res.stderr.trim() || res.stdout.trim() || '(無輸出)';
      throw new Error(
        `外部 CLI 執行失敗（exitCode=${res.exitCode}）：${stderrSummary.slice(0, 600)}`,
      );
    }
  };
}

export interface OpenAICompatibleExecutorOptions {
  /** 相容 OpenAI `/v1/chat/completions` 的端點基底 URL（例如本機 Ollama `http://127.0.0.1:11434/v1`） */
  baseUrl: string;
  model: string;
  apiKey?: string;
  maxTurns?: number;
  temperature?: number;
  systemPrompt?: string;
  /** 可注入測試用的 fetch 實作，預設為全域 fetch */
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
      description: '列出沙盒指定區域（input / context / work / output）內的檔案清單。',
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
      description: '讀取沙盒指定區域內的檔案內容。',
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
      description: '將內容寫入可讀寫區域（僅限 work 或 output）。',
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
      description: '執行位於 /work 內的 Node.js 腳本（.mjs 或 .js）。',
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
      description: '執行宿主確定性驗證並回傳 ValidationReport JSON。',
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
      result: { ok: false, error: 'INVALID_TOOL_ARGUMENTS', message: '工具參數不是合法 JSON' },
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
              message: `禁止寫入唯讀區域 "${area}"，僅允許寫入 work 或 output`,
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
            result: { ok: false, error: 'INVALID_SCRIPT_EXTENSION', message: '只允許執行 .mjs 或 .js' },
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
          result: { ok: false, error: 'UNKNOWN_TOOL', message: `未知工具：${name}` },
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
 * 零外部依賴的 OpenAI-Compatible Tool-Calling 執行器。
 * 可連接本機免費模型（如 Ollama / LM Studio），或未來任意標準 `/v1/chat/completions` API。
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
          `你是執行於 State-Loop 受控沙盒內的工程代理。\n\n${skillText}\n\n請先檢視 /context 與 /input，撰寫可重跑腳本至 /work/generate.mjs 並產出最終結果至 /output，最後務必呼叫 verify_output 直到 ok=true。`,
      },
      {
        role: 'user',
        content: `任務領域：${ctx.snapshot.domain}\n目標：${ctx.goal}\n操作者：${ctx.actor.userId}（租戶：${ctx.actor.tenantId}）`,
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
        throw new Error(`模型端點呼叫失敗（HTTP ${response.status}）：${text.slice(0, 400)}`);
      }

      const data = (await response.json()) as ChatCompletionResponse;
      if (typeof data.usage?.total_tokens === 'number') {
        ctx.reportTokens(data.usage.total_tokens);
      }

      const msg = data.choices?.[0]?.message;
      if (!msg) {
        throw new Error('模型回應缺少 choices[0].message');
      }

      const toolCalls = msg.tool_calls ?? [];
      messages.push({
        role: 'assistant',
        content: msg.content ?? null,
        ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
      });

      if (toolCalls.length === 0) {
        if (lastVerifyPassed) return;
        // 若尚未通過驗證就結束發言，提醒模型補跑驗證（最後仍受 maxTurns 上限保護）
        messages.push({
          role: 'user',
          content: '尚未完成 verify_output 通過確認，請檢查 /output 並呼叫 verify_output。',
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
