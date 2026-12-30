// Shared HTTP test harness: fresh ledger and key file per test (engine via STATE_LOOP_ENGINE).
import childProcess from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { addKey, createAuth } from '../../auth/index.mjs';
import { createHttpEntry } from '../server.mjs';

export const CONFIG = { policies: [
  { entity: 'note/*', execution: 'engine', undo: { mode: 'restore' } },
  { entity: 'gate/*', execution: 'engine', approval: { count: 1, roles: ['finance'], inChat: true } },
  { entity: 'calc/*', execution: 'engine', allowCode: true },
] };
export const [MODERN, P] = ['2026-07-28', 'io.modelcontextprotocol/'];
export const META = { [`${P}protocolVersion`]: MODERN, [`${P}clientInfo`]: { name: 'test', version: '1' }, [`${P}clientCapabilities`]: {} };

/** Tracks spawned engine child processes to verify cleanup or simulate crashes. */
export const engines = [];
const { spawn } = childProcess;
childProcess.spawn = (...args) => { const child = spawn(...args); engines.push(child); return child; };
syncBuiltinESMExports();
export const running = () => engines.filter((child) => child.exitCode === null && child.signalCode === null);

export async function until(check, what = 'timed out waiting for condition', ms = 10_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(20)) {
    const found = await check();
    if (found) return found;
  }
  throw new Error(what);
}

/** Test-only enterprise login adapter reading the `X-User` header. */
const login = { async identify({ headers }) { return headers['x-user'] ? { kind: 'human', id: headers['x-user'], tenant: 't1', roles: ['finance'] } : null; } };

export async function start(options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'sl-http-'));
  const [db, config, keys] = ['ledger.db', 'config.json', 'keys.json'].map((name) => join(dir, name));
  writeFileSync(config, JSON.stringify(CONFIG));
  const [made, logs] = [{}, []];
  const key = (id, kind = 'agent', tenant = 't1') => (made[`${kind}:${id}@${tenant}`] ??= addKey(keys, { name: `${kind}-${id}-${tenant}`, kind, id, tenant }));
  key('bot');
  const entry = createHttpEntry({ db, config, auth: createAuth({ keys, login }), log: (line) => logs.push(line), ...options });
  const url = await entry.start();
  let count = 0;

  const send = (path, { method = 'POST', as = key('bot'), headers = {}, body, signal } = {}) =>
    fetch(url + path, { method, body, signal, headers: { ...(as && { Authorization: `Bearer ${as}` }), ...headers } });
  const call = async (op, input = {}, { id = `r${count += 1}`, ...options } = {}) =>
    (await send('/v1/call', { body: JSON.stringify({ v: 1, id, op, input }), ...options })).json();
  const propose = (entity, content, options) => call('change.propose', { entity, key: entity, baseVersion: '0', after: { inline: content } }, options);

  /** Sends a modern MCP request with spec headers (pass undefined in `headers` to omit a header). */
  const mcp = async (method, params = {}, { id = (count += 1), headers = {}, ...options } = {}) => {
    const given = { 'MCP-Protocol-Version': MODERN, 'Mcp-Method': method, ...(params.name && { 'Mcp-Name': params.name }), ...headers };
    const body = JSON.stringify({ jsonrpc: '2.0', id, method, params: { _meta: META, ...params } });
    return read(await send('/mcp', { body, headers: Object.fromEntries(Object.entries(given).filter(([, value]) => value !== undefined)), ...options }));
  };
  const raw = async (body, headers = {}, options = {}) => read(await send('/mcp', { body: typeof body === 'string' ? body : JSON.stringify(body), headers, ...options }));

  return {
    dir, db, config, keys, entry, url, logs, key, send, call, propose, mcp, raw,
    async close() {
      await entry.close();
      await rm(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 });
    },
  };
}

async function read(response) {
  const text = await response.text();
  return { status: response.status, headers: response.headers, text, body: text ? JSON.parse(text) : undefined, code: text ? JSON.parse(text).error?.code : undefined };
}

/** Minimal SSE client using `node:http` (supports headers restricted by `fetch`). */
export function listen(url, headers = {}, { method = 'GET', body } = {}) {
  const [found, waiting] = [[], []];
  let over = false;
  const give = (one) => (waiting.length ? waiting.shift()(one) : found.push(one));
  const request = httpRequest(url, { method, headers });
  const response = new Promise((done, fail) => { request.on('response', done).on('error', fail); });
  const finish = () => { over = true; for (const one of waiting.splice(0)) one(null); };
  response.then((stream) => {
    let rest = '';
    stream.setEncoding('utf8').on('data', (text) => {
      const parts = (rest + text).split('\n\n');
      rest = parts.pop();
      for (const part of parts) {
        const data = /^data: (.*)$/m.exec(part);
        if (data) give({ id: /^id: (.*)$/m.exec(part)?.[1], data: JSON.parse(data[1]) });
      }
    });
    stream.on('close', finish);
  }, finish);
  request.end(body);
  return {
    response,
    next: () => (found.length ? Promise.resolve(found.shift()) : over ? Promise.resolve(null) : new Promise((done) => waiting.push(done))),
    close: () => request.destroy(),
  };
}
