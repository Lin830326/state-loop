import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  NarrativeReportAdapter,
  StateLoopEngine,
  createCliBridgeExecutor,
  createOpenAICompatibleExecutor,
  resolveSandboxSafePath,
} from '../src/index.ts';
import type { ActorContext } from '../src/index.ts';

const VALID_REPORT_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snap = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, department, metrics } = snap.data;
const rows = metrics.map((m) => '<tr><td>' + m.metricId + '</td><td>' + m.label + '</td></tr>').join('');
const html = '<!doctype html><html data-state-loop-preview="sandboxed"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; style-src \\'unsafe-inline\\'"></head><body><h1>' + period + ' ' + department + '</h1><table>' + rows + '</table></body></html>';
writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'report.html'), html, 'utf8');
`;

const EDITOR_ACTOR: ActorContext = {
  userId: 'eng-exec',
  tenantId: 'tenant-alpha',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
  rlsScope: { department: 'construction' },
};

test('resolveSandboxSafePath：阻擋 .. 與絕對路徑跳脫沙盒', () => {
  const base = join(tmpdir(), 'sbx-path-guard');
  assert.ok(resolveSandboxSafePath(base, 'sub/file.txt').startsWith(base));
  assert.throws(() => resolveSandboxSafePath(base, '../escape.txt'));
  assert.throws(() => resolveSandboxSafePath(base, '/etc/passwd'));
});

test('開放沙盒接力模式（免 API Key）：openSandboxRun -> 外部寫檔 -> verifySandboxRun -> finalizeSandboxRun', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-open-sbx-'));
  const engine = new StateLoopEngine({
    workspaceDir: join(tmpRoot, 'sandboxes'),
    dbPath: join(tmpRoot, 'state.sqlite'),
  });
  const adapter = new NarrativeReportAdapter();

  try {
    const session = await engine.openSandboxRun({
      adapter,
      actor: EDITOR_ACTOR,
      goal: '外部 AI 接力產出報表',
      params: { period: '2026-Q4' },
    });

    assert.equal(session.run.lifecycle.state, 'running');
    assert.equal(engine.listOpenSandboxes('tenant-alpha').length, 1);

    // 外部第 1 次寫入不合規 HTML，呼叫 verify 應失敗並保留在 running
    await writeFile(join(session.info.outputDir, 'report.html'), '<html><body>bad</body></html>', 'utf8');
    const badReport = await session.verify();
    assert.equal(badReport.ok, false);
    assert.equal(engine.getRun(session.runId)?.lifecycle.state, 'running');

    // 外部寫入可重跑腳本並執行，產出正確 HTML 後收卷進 Draft
    await writeFile(join(session.info.workDir, 'generate.mjs'), VALID_REPORT_SCRIPT, 'utf8');
    await session.sandbox.runNodeScript(VALID_REPORT_SCRIPT, 'generate.mjs');

    const finalized = await session.finalize();
    assert.equal(finalized.lifecycle.state, 'staged_draft');
    assert.equal(engine.listOpenSandboxes('tenant-alpha').length, 0);
    assert.ok(finalized.scriptContent?.includes('STATE_LOOP_OUTPUT_DIR'));
  } finally {
    await engine.close();
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('createCliBridgeExecutor：呼叫外部 CLI 指令並整合 verify-output 閉環', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-cli-bridge-'));
  const externalToolPath = join(tmpRoot, 'external-cli.mjs');
  await writeFile(
    externalToolPath,
    `
    import { execSync } from 'node:child_process';
    ${VALID_REPORT_SCRIPT}
    writeFileSync(join(process.env.STATE_LOOP_WORK_DIR, 'generate.mjs'), ${JSON.stringify(VALID_REPORT_SCRIPT)}, 'utf8');
    execSync('verify-output', { stdio: 'inherit' });
    `,
    'utf8',
  );

  const engine = new StateLoopEngine({
    workspaceDir: join(tmpRoot, 'sandboxes'),
  });
  const adapter = new NarrativeReportAdapter();

  try {
    const run = await engine.runTask({
      adapter,
      actor: EDITOR_ACTOR,
      goal: '透過外部 CLI 執行產表',
      params: { period: '2026-Q4' },
      executor: createCliBridgeExecutor({
        command: process.execPath,
        args: [externalToolPath, '--goal={{goal}}', '--run={{runId}}'],
      }),
    });

    assert.equal(run.lifecycle.state, 'staged_draft');
    assert.equal(run.verifyAttempts, 1);
  } finally {
    await engine.close();
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('createOpenAICompatibleExecutor：模擬 Ollama/API tool-calling 迴圈、防路徑跳脫與 token 統計', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-oai-exec-'));
  const engine = new StateLoopEngine({
    workspaceDir: join(tmpRoot, 'sandboxes'),
  });
  const adapter = new NarrativeReportAdapter();

  let callIndex = 0;
  const capturedToolMessages: string[] = [];

  const mockFetch: typeof fetch = async (_url, init) => {
    callIndex += 1;
    const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
      messages: Array<{ role: string; content: string }>;
    };
    const lastMsg = reqBody.messages.at(-1);
    if (lastMsg?.role === 'tool') {
      capturedToolMessages.push(lastMsg.content);
    }

    if (callIndex === 1) {
      // 第 1 輪：試圖寫入唯讀 input 區（應被工具拒絕）＋ 寫入未合規 HTML 並呼叫 verify_output
      return new Response(
        JSON.stringify({
          usage: { total_tokens: 120 },
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'tc-1',
                    type: 'function',
                    function: {
                      name: 'write_file',
                      arguments: JSON.stringify({
                        area: 'input',
                        path: 'snapshot.json',
                        content: '{}',
                      }),
                    },
                  },
                  {
                    id: 'tc-2',
                    type: 'function',
                    function: {
                      name: 'write_file',
                      arguments: JSON.stringify({
                        area: 'output',
                        path: 'report.html',
                        content: '<html><body><script>bad()</script></body></html>',
                      }),
                    },
                  },
                  {
                    id: 'tc-3',
                    type: 'function',
                    function: {
                      name: 'verify_output',
                      arguments: '{}',
                    },
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (callIndex === 2) {
      // 第 2 輪：寫入 /work/generate.mjs、執行 run_node 並驗證通過
      return new Response(
        JSON.stringify({
          usage: { total_tokens: 230 },
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'tc-4',
                    type: 'function',
                    function: {
                      name: 'write_file',
                      arguments: JSON.stringify({
                        area: 'work',
                        path: 'generate.mjs',
                        content: VALID_REPORT_SCRIPT,
                      }),
                    },
                  },
                  {
                    id: 'tc-5',
                    type: 'function',
                    function: {
                      name: 'run_node',
                      arguments: JSON.stringify({ scriptPath: 'generate.mjs' }),
                    },
                  },
                  {
                    id: 'tc-6',
                    type: 'function',
                    function: {
                      name: 'verify_output',
                      arguments: '{}',
                    },
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    // 第 3 輪：模型回報完成
    return new Response(
      JSON.stringify({
        usage: { total_tokens: 50 },
        choices: [
          {
            message: {
              role: 'assistant',
              content: '已完成報表產出並通過 verify_output。',
            },
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  };

  try {
    const run = await engine.runTask({
      adapter,
      actor: EDITOR_ACTOR,
      goal: '模擬本機 Ollama tool-calling 產表',
      params: { period: '2026-Q4' },
      executor: createOpenAICompatibleExecutor({
        baseUrl: 'http://127.0.0.1:11434/v1',
        model: 'qwen2.5-coder:14b',
        fetchImpl: mockFetch,
      }),
    });

    assert.equal(run.lifecycle.state, 'staged_draft');
    assert.equal(run.tokensUsed, 400); // 120 + 230 + 50
    assert.equal(run.verifyAttempts, 2);
    assert.ok(capturedToolMessages.some((m) => m.includes('SEC_SCRIPT_FORBIDDEN')));
  } finally {
    await engine.close();
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
