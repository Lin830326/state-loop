import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { createStateLoopMcpServer, STATE_LOOP_MCP_TOOLS } from '../src/mcp/server.ts';

const ROOT_DIR = resolve(import.meta.dirname, '..');

const SAMPLE_POLICY_ALANG = `
(module "mcp_sample_policy")
(type Amount (int -10000 100000))
(rule item_amount_rule
  (inputs (amount Amount))
  (require (>= amount 0) "amount_must_be_non_negative")
  (require (<= amount 1000) "amount_exceeds_limit"))
`;

function parseToolText(res: { result?: unknown } | null): Record<string, unknown> {
  assert.ok(res && res.result && typeof res.result === 'object');
  const r = res.result as { content: Array<{ type: string; text: string }>; isError?: boolean };
  assert.equal(r.content[0]?.type, 'text');
  return JSON.parse(r.content[0].text) as Record<string, unknown>;
}

test('StateLoopMcpServer：全閉環（初始化、A-Lang 攔截、結晶、重啟持久、Undo、Bridge、Skill 遷移）', async () => {
  const workA = await mkdtemp(join(tmpdir(), 'sl-mcp-a-'));
  const workB = await mkdtemp(join(tmpdir(), 'sl-mcp-b-'));
  const server1 = createStateLoopMcpServer({ defaultWorkspaceDir: workA });

  try {
    // 1. MCP initialize & tools/list
    const initRes = await server1.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05' },
    });
    assert.equal((initRes?.result as { serverInfo: { name: string } }).serverInfo.name, 'state-loop');

    const notifRes = await server1.handleMessage({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    assert.equal(notifRes, null);

    const listRes = await server1.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = (listRes?.result as { tools: unknown[] }).tools;
    assert.equal(tools.length, STATE_LOOP_MCP_TOOLS.length);

    // 2. sl_init_project 掛載 A-Lang 規格與宣告式 listRuleBindings（免寫任何 TS）
    const projRes = parseToolText(
      await server1.handleMessage({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'sl_init_project',
          arguments: {
            workspaceDir: workA,
            domain: 'mcp-ledger-demo',
            initialState: { items: [] },
            alangSpecs: [{ name: 'mcp_sample_policy', source: SAMPLE_POLICY_ALANG }],
            listRuleBindings: [
              {
                ruleName: 'item_amount_rule',
                arrayPath: 'items',
                idField: 'id',
                fieldMap: { amount: 'amount' },
              },
            ],
            crystallizationThreshold: 2,
          },
        },
      }),
    );
    assert.equal(projRes.ok, true);
    assert.equal(projRes.currentVersion, 0);
    assert.deepEqual(projRes.loadedRulePacks, ['mcp_sample_policy']);

    // 3. 違規提交（amount = 5000 > 1000）必須被 A-Lang 閘門攔截
    const badCommit = parseToolText(
      await server1.handleMessage({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'sl_commit',
          arguments: {
            workspaceDir: workA,
            goal: '新增超額項目',
            appendToArray: { arrayPath: 'items', items: [{ id: 'X1', amount: 5000 }] },
          },
        },
      }),
    );
    assert.equal(badCommit.ok, false);
    assert.equal(badCommit.status, 'failed');
    assert.equal(badCommit.currentVersion, 0);
    assert.match(String(badCommit.error ?? ''), /amount_exceeds_limit/);

    // 4. 連續 2 次合規提交 → 推進版本至 v2 並觸發自動結晶
    const good1 = parseToolText(
      await server1.handleMessage({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'sl_commit',
          arguments: {
            workspaceDir: workA,
            goal: '新增項目 A',
            appendToArray: { arrayPath: 'items', items: [{ id: 'A1', amount: 300 }] },
          },
        },
      }),
    );
    assert.equal(good1.ok, true);
    assert.equal(good1.currentVersion, 1);

    const good2 = parseToolText(
      await server1.handleMessage({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: {
          name: 'sl_commit',
          arguments: {
            workspaceDir: workA,
            goal: '新增項目 B',
            appendToArray: { arrayPath: 'items', items: [{ id: 'A2', amount: 600 }] },
          },
        },
      }),
    );
    assert.equal(good2.ok, true);
    assert.equal(good2.currentVersion, 2);
    assert.ok((good2.crystallizedActions as string[]).length >= 1);

    // 5. 記錄持久化老員工經驗
    const lessonRes = parseToolText(
      await server1.handleMessage({
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: {
          name: 'sl_record_lesson',
          arguments: {
            workspaceDir: workA,
            guidance: '金額上限為 1000，新增項目前務必先拆單',
            triggerCodes: ['amount_exceeds_limit'],
          },
        },
      }),
    );
    assert.equal(lessonRes.ok, true);
    assert.equal(lessonRes.kind, 'manual_note');

    // 6. 模擬 AI Desktop 重啟：關閉 server1，啟動全新 server2 直接讀取 workA（顯式授權 process.execPath 供橋接測試）
    await server1.closeAll();
    const server2 = createStateLoopMcpServer({
      allowedBridgeExecutables: [process.execPath],
    });
    try {
      const ctxRes = parseToolText(
        await server2.handleMessage({
          jsonrpc: '2.0',
          id: 8,
          method: 'tools/call',
          params: {
            workspaceDir: workA,
            name: 'sl_get_context',
            arguments: { workspaceDir: workA, compact: true },
          },
        }),
      );
      assert.equal(ctxRes.currentVersion, 2);
      assert.equal((ctxRes.veteranLessons as unknown[]).length, 1);
      assert.ok((ctxRes.availableActions as unknown[]).length >= 1);

      // 7. sl_undo 一鍵回滾（單調遞增為 v3，狀態還原至 v1，永不重用 v2）
      const undoRes = parseToolText(
        await server2.handleMessage({
          jsonrpc: '2.0',
          id: 9,
          method: 'tools/call',
          params: {
            name: 'sl_undo',
            arguments: { workspaceDir: workA, reason: '測試回滾' },
          },
        }),
      );
      assert.equal(undoRes.ok, true);
      assert.equal(undoRes.currentVersion, 3);
      assert.equal(((undoRes.restoredState as { items: unknown[] }).items ?? []).length, 1);

      // 8. sl_invoke_bridge：計算 SHA-256、驗真執行、以及竄改攔截
      const scriptFile = join(workA, 'echo_bridge.mjs');
      await writeFile(
        scriptFile,
        `import { readFileSync } from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8') || '{}');
process.stdout.write(JSON.stringify({ doubled: Number(input.n ?? 0) * 2 }));\n`,
        'utf8',
      );
      const hashRes = parseToolText(
        await server2.handleMessage({
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: {
            name: 'sl_invoke_bridge',
            arguments: { action: 'hash', scriptPath: scriptFile },
          },
        }),
      );
      assert.equal(hashRes.ok, true);
      const sha256 = String(hashRes.sha256);
      assert.equal(sha256.length, 64);

      const runRes = parseToolText(
        await server2.handleMessage({
          jsonrpc: '2.0',
          id: 11,
          method: 'tools/call',
          params: {
            name: 'sl_invoke_bridge',
            arguments: {
              action: 'run',
              bridgeId: 'echo-double',
              executable: process.execPath,
              scriptPath: scriptFile,
              expectedScriptSha256: sha256,
              stdinPayload: { n: 21 },
            },
          },
        }),
      );
      assert.equal(runRes.ok, true);
      assert.deepEqual(runRes.stdoutJson, { doubled: 42 });

      // 竄改腳本後應被 BRIDGE_DIGEST_MISMATCH 拒絕
      await writeFile(scriptFile, 'process.stdout.write("{\\"tampered\\":true}");\n', 'utf8');
      const tamperedCall = await server2.handleMessage({
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'sl_invoke_bridge',
          arguments: {
            action: 'run',
            bridgeId: 'echo-double',
            executable: process.execPath,
            scriptPath: scriptFile,
            expectedScriptSha256: sha256,
            stdinPayload: { n: 21 },
          },
        },
      });
      assert.equal((tamperedCall?.result as { isError?: boolean }).isError, true);
      assert.match(String(parseToolText(tamperedCall).error), /BRIDGE_DIGEST_MISMATCH/);

      // 9. sl_export_skill → sl_import_skill 跨專案安全遷移
      const skillOut = join(workA, 'exported-skill');
      const expRes = parseToolText(
        await server2.handleMessage({
          jsonrpc: '2.0',
          id: 13,
          method: 'tools/call',
          params: {
            name: 'sl_export_skill',
            arguments: {
              workspaceDir: workA,
              outDir: skillOut,
              adHocSkillName: 'ledger-guard-skill',
              allowNonActive: true,
            },
          },
        }),
      );
      assert.equal(expRes.ok, true);
      assert.equal(existsSync(join(skillOut, 'SKILL.md')), true);

      await server2.handleMessage({
        jsonrpc: '2.0',
        id: 14,
        method: 'tools/call',
        params: {
          name: 'sl_init_project',
          arguments: { workspaceDir: workB, domain: 'new-target-domain', initialState: { items: [] } },
        },
      });
      const impRes = parseToolText(
        await server2.handleMessage({
          jsonrpc: '2.0',
          id: 15,
          method: 'tools/call',
          params: {
            name: 'sl_import_skill',
            arguments: { workspaceDir: workB, skillDir: skillOut },
          },
        }),
      );
      assert.equal(impRes.ok, true);
      assert.ok((impRes.importedLessonIds as string[]).length >= 1);
    } finally {
      await server2.closeAll();
    }
  } finally {
    await server1.closeAll();
    await rm(workA, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    await rm(workB, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('State-Loop MCP stdio CLI：真實子行程 JSON-RPC 2.0 雙向通訊測試', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-mcp-cli-'));
  try {
    const cliPath = join(ROOT_DIR, 'src', 'mcp', 'cli.ts');
    const child = spawn(process.execPath, [cliPath], {
      cwd: ROOT_DIR,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const responses: Array<Record<string, unknown>> = [];
    let stdoutBuf = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line) as Record<string, unknown>);
      }
    });

    const requests = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'sl_init_project',
          arguments: { workspaceDir: workDir, domain: 'cli-stdio-test', initialState: { step: 0 } },
        },
      },
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'sl_commit',
          arguments: {
            workspaceDir: workDir,
            goal: '推進步驟至 1',
            mergePatch: { step: 1 },
          },
        },
      },
    ];

    for (const r of requests) {
      child.stdin.write(`${JSON.stringify(r)}\n`);
    }
    child.stdin.end();

    const exitCode = await new Promise<number | null>((resolveExit, rejectExit) => {
      child.once('error', rejectExit);
      child.once('close', (code) => resolveExit(code));
    });

    assert.equal(exitCode, 0);
    assert.equal(responses.length, 4); // 4 requests with id; 1 notification produces no reply
    assert.equal(responses[0].id, 1);
    assert.equal(responses[1].id, 2);
    const commitPayload = parseToolText(responses[3]);
    assert.equal(commitPayload.ok, true);
    assert.equal(commitPayload.currentVersion, 1);
  } finally {
    await rm(workDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
