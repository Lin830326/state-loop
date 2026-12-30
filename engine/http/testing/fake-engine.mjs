#!/usr/bin/env node
// Shim that bridges stdio `mcp` invocations over HTTP so conformance/accept_mcp.py can test the HTTP gateway.
// Usage: python conformance/accept_mcp.py --engine "node http/testing/fake-engine.mjs"
// Non-mcp modes and invalid args are delegated to the real engine via STATE_LOOP_ENGINE.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { addKey, createAuth } from '../../auth/index.mjs';
import { findEngine } from '../../sdk/node/index.mjs';
import { createHttpEntry } from '../server.mjs';

const VERSION_KEY = 'io.modelcontextprotocol/protocolVersion';
const args = process.argv.slice(2);

function read([mode, ...rest]) {
  if (mode !== 'mcp' || rest.length % 2) return null;
  const options = {};
  for (let i = 0; i < rest.length; i += 2) options[rest[i].slice(2)] = rest[i + 1];
  const { db, config, agent, tenant, approver, roles, ...unknown } = options;
  const fine = db && config && agent && tenant && approver !== '' && !(roles && (!approver || roles.split(',').includes(''))) && !Object.keys(unknown).length;
  return fine && Object.keys(options).length * 2 === rest.length ? options : null;
}

async function bridge({ db, config, agent, tenant, approver, roles }) {
  const dir = mkdtempSync(join(tmpdir(), 'sl-http-'));
  const keys = join(dir, 'keys.json');
  const key = addKey(keys, { name: 'k', kind: 'agent', id: agent, tenant });
  const entry = createHttpEntry({ db, config, auth: createAuth({ keys }), approver, roles });
  const url = `${await entry.start()}/mcp`;
  let session, version;

  async function post(body, message) {
    const headers = { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' };
    const asked = message?.params?._meta?.[VERSION_KEY];
    if (asked !== undefined) {
      if (typeof asked === 'string') headers['MCP-Protocol-Version'] = asked;
      if (typeof message.method === 'string') headers['Mcp-Method'] = message.method;
      const name = message.params.name;
      if (message.method === 'tools/call' && typeof name === 'string') headers['Mcp-Name'] = /^[\x21-\x7e]+$/.test(name) ? name : `=?base64?${Buffer.from(name).toString('base64')}?=`;
    } else if (session && message?.method !== 'initialize') {
      headers['Mcp-Session-Id'] = session;
      if (version >= '2025-06-18') headers['MCP-Protocol-Version'] = version;
    }
    const response = await fetch(url, { method: 'POST', headers, body });
    if (response.headers.get('content-type')?.startsWith('text/event-stream')) {
      let text = '';
      for await (const chunk of response.body.pipeThrough(new TextDecoderStream())) {
        const data = /^data: (.*)\n\n/m.exec(text += chunk);
        if (data) return JSON.parse(data[1]); // Breaking closes the SSE connection and ends the subscription
      }
    }
    const text = await response.text();
    if (response.headers.has('mcp-session-id')) {
      session = response.headers.get('mcp-session-id');
      version = JSON.parse(text).result.protocolVersion;
    }
    return text ? JSON.parse(text) : undefined;
  }

  async function answer(line) {
    let message;
    try { message = JSON.parse(line.toString('utf8')); } catch {}
    if (!Array.isArray(message) || !message.length || version === '2025-03-26') return post(line, message);
    const replies = [];
    for (const one of message) replies.push(await post(JSON.stringify(one), one));
    const known = replies.filter((reply) => reply !== undefined);
    return known.length ? known : undefined;
  }

  let [rest, before] = [[], Promise.resolve()];
  process.stdin.on('data', (chunk) => {
    for (let at; (at = chunk.indexOf(10)) >= 0; chunk = chunk.subarray(at + 1)) {
      const line = Buffer.concat([...rest.splice(0), chunk.subarray(0, at)]);
      if (!line.toString().trim()) continue;
      before = before.then(async () => {
        const reply = await answer(line);
        if (reply !== undefined) process.stdout.write(`${JSON.stringify(reply)}\n`);
      });
    }
    rest.push(chunk);
  });
  process.stdin.on('end', async () => {
    await before.catch((error) => { console.error(error); process.exitCode = 1; });
    await entry.close();
    rmSync(dir, { recursive: true, force: true });
  });
}

const options = read(args);
if (options) await bridge(options);
else spawn(findEngine(), args, { stdio: 'inherit' }).on('exit', (code) => { process.exitCode = code; });
