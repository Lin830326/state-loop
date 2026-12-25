#!/usr/bin/env node
import { createStateLoopMcpServer, type McpJsonRpcRequest } from './server.ts';

// ============================================================================
// State-Loop MCP stdio CLI 入口（支援換行分隔 JSON-RPC 與 Content-Length 幀）
// 注意：stdout 專供 MCP JSON-RPC 協議使用，禁止輸出任何雜訊日誌。
// ============================================================================

const allowedExecsEnv = process.env.SL_MCP_ALLOWED_EXECUTABLES?.trim();
const allowedBridgeExecutables = allowedExecsEnv
  ? allowedExecsEnv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  : undefined;

const allowedRootsEnv = process.env.SL_MCP_ALLOWED_ROOTS?.trim();
const allowedRootDirs = allowedRootsEnv
  ? allowedRootsEnv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  : undefined;

const trustedHumanKeysEnv = process.env.SL_MCP_TRUSTED_HUMAN_PUBKEYS?.trim();
const trustedHumanPublicKeys = trustedHumanKeysEnv
  ? trustedHumanKeysEnv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  : undefined;

const server = createStateLoopMcpServer({
  defaultWorkspaceDir: process.env.SL_MCP_WORKSPACE?.trim() || process.cwd(),
  allowedRootDirs,
  allowedBridgeExecutables,
  trustedHumanPublicKeys,
  defaultTenantId: process.env.SL_MCP_TENANT_ID?.trim() || 'local',
  defaultUserId: process.env.SL_MCP_USER_ID?.trim() || 'desktop-user',
});

let buffer = Buffer.alloc(0);
let chain: Promise<void> = Promise.resolve();

function writeResponse(payload: unknown): void {
  const line = `${JSON.stringify(payload)}\n`;
  process.stdout.write(line, 'utf8');
}

function enqueueMessage(rawJson: string): void {
  chain = chain
    .then(async () => {
      let parsed: McpJsonRpcRequest;
      try {
        parsed = JSON.parse(rawJson) as McpJsonRpcRequest;
      } catch (err) {
        writeResponse({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: `Parse error: ${err instanceof Error ? err.message : String(err)}`,
          },
        });
        return;
      }
      const res = await server.handleMessage(parsed);
      if (res !== null) {
        writeResponse(res);
      }
    })
    .catch((err) => {
      process.stderr.write(
        `[state-loop-mcp] unhandled error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`,
      );
    });
}

function drainBuffer(flushEof = false): void {
  while (buffer.length > 0) {
    // 跳過前導空白與空行
    let start = 0;
    while (
      start < buffer.length &&
      (buffer[start] === 0x0a || buffer[start] === 0x0d || buffer[start] === 0x20 || buffer[start] === 0x09)
    ) {
      start += 1;
    }
    if (start > 0) {
      buffer = buffer.subarray(start);
    }
    if (buffer.length === 0) return;

    // 支援 LSP/MCP 標頭框架：只有 Content-Length / Content-Type 行能開啟標頭區塊；
    // 區塊中途出現其他行（或其他 "word:" 雜訊行）一律走下方換行路徑回 parse error
    const peek = buffer.subarray(0, Math.min(64, buffer.length)).toString('ascii');
    if (/^content-(length|type)[ \t]*:/i.test(peek)) {
      let pos = 0;
      let len: number | undefined;
      let bodyStart = -1;
      let stray = false;
      for (let eol = buffer.indexOf(0x0a, pos); eol !== -1; eol = buffer.indexOf(0x0a, pos)) {
        const header = buffer.subarray(pos, eol).toString('ascii').trim();
        pos = eol + 1;
        if (!header) {
          bodyStart = pos;
          break;
        }
        const match = /^content-(length|type)[ \t]*:[ \t]*(.*)$/i.exec(header);
        if (!match) {
          stray = true;
          break;
        }
        if (match[1]!.toLowerCase() === 'length' && /^\d+$/.test(match[2]!)) len = Number(match[2]);
      }
      if (bodyStart !== -1) {
        if (len === undefined) {
          buffer = buffer.subarray(bodyStart);
          continue;
        }
        if (buffer.length < bodyStart + len) return;
        const body = buffer.subarray(bodyStart, bodyStart + len).toString('utf8');
        buffer = buffer.subarray(bodyStart + len);
        enqueueMessage(body);
        continue;
      }
      if (!stray && !flushEof) return;
    }

    // 標準 MCP stdio 換行分隔 JSON-RPC（EOF 時也 flush 無尾隨換行之完整訊息）
    const nl = buffer.indexOf(0x0a);
    if (nl === -1) {
      if (!flushEof) return;
      const tail = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (tail.length > 0) {
        enqueueMessage(tail);
      }
      return;
    }
    const line = buffer.subarray(0, nl).toString('utf8').trim();
    buffer = buffer.subarray(nl + 1);
    if (line.length > 0) {
      enqueueMessage(line);
    }
  }
}

process.stdin.on('data', (chunk: Buffer) => {
  buffer = Buffer.concat([buffer, chunk]);
  drainBuffer();
});

let shuttingDown = false;
async function shutdown(): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  await chain;
  await server.closeAll();
  process.exit(0);
}

process.stdin.on('end', () => {
  drainBuffer(true);
  void shutdown();
});
process.once('SIGINT', () => {
  void shutdown();
});
process.once('SIGTERM', () => {
  void shutdown();
});
