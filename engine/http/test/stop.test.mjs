// Timeouts and graceful shutdown: stalled engine processes exit and queued work is never dispatched.
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { Engine } from '../../sdk/node/index.mjs';
import { engines, running, start, until } from '../testing/helpers.mjs';

const loop = (n) => ({ entity: 'calc/1', key: `loop${n}`, baseVersion: '0', code: '() => { while (true) {} }' });
const tool = (n) => ({ name: 'change_propose', arguments: loop(n) });
const call = (input) => JSON.stringify({ v: 1, id: input.key, op: 'change.propose', input });

/** Holds a write lock on the SQLite ledger so engine writes block deterministically until ROLLBACK/close. */
async function hold(mine) {
  await mine.call('change.list');
  const ledger = new DatabaseSync(mine.db);
  ledger.exec('BEGIN IMMEDIATE');
  return ledger;
}

function counter(mine) {
  let count = 0;
  mine.entry.server.on('request', () => { count += 1; });
  return () => count;
}

test('timed-out engine process is replaced and subsequent requests succeed', async () => {
  const mine = await start({ timeout: 3000 });
  const ledger = await hold(mine);
  try {
    const first = await mine.raw({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-03-26' } });
    const session = { 'Mcp-Session-Id': first.headers.get('mcp-session-id') };
    const arrived = counter(mine);
    const batch = Array.from({ length: 20 }, (_, n) => ({ jsonrpc: '2.0', id: n, method: 'tools/call', params: tool(n) }));
    const late = [mine.raw(batch, session), mine.mcp('tools/call', tool('mcp')), mine.send('/v1/call', { body: call(loop('call')) })];
    await until(() => arrived() === 3 && running().length === 3);
    const busy = running();
    const waiting = [mine.raw({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, session), mine.mcp('tools/list'), mine.send('/v1/call', { body: '{"v":1,"id":"y","op":"change.list","input":{}}' })];
    assert.deepEqual((await Promise.all(late)).map(({ status }) => status), [504, 504, 504]);
    ledger.exec('ROLLBACK');
    assert.deepEqual((await Promise.all(waiting)).map(({ status }) => status), [404, 200, 200]); // Legacy session ends with its process
    await until(() => !busy.some((child) => running().includes(child)), 'timed-out process still running');
  } finally {
    ledger.close();
    await mine.close();
  }
});

test('queued requests during shutdown are rejected with 503 without spawning new engines', async () => {
  const mine = await start({ timeout: 3000 });
  const ledger = await hold(mine);
  const [started, arrived] = [engines.length, counter(mine)];
  const note = (n) => ({ entity: `note/${n}`, key: 'k', baseVersion: '0', after: { inline: n } });
  const send = (inputs, as) => [
    ...inputs.map((input) => mine.mcp('tools/call', { name: 'change_propose', arguments: input }, { as })),
    ...inputs.map((input, n) => mine.send('/v1/call', { as: mine.key(`${n}`), body: call(input) })),
  ];
  const watch = connect(new URL(mine.url).port, '127.0.0.1');
  let answer = '';
  watch.setEncoding('utf8').on('data', (text) => { answer += text; });
  watch.write(`GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${mine.key('bot')}\r\n`);
  const busy = send([loop(0)], mine.key('bot'));
  await until(() => arrived() === 2 && engines.length > started);
  const waiting = send([note(1), note(2), note(3)], mine.key('bot'));
  await until(() => arrived() === 8);
  const before = engines.length;
  const closed = mine.entry.close();
  watch.write('\r\n');
  const statuses = async (all) => (await Promise.all(all)).map(({ status }) => status);
  assert.deepEqual(await statuses(busy), [504, 504]);
  assert.deepEqual(new Set(await statuses(waiting)), new Set([503]));
  ledger.close();
  await closed;
  assert.match(answer, /^HTTP\/1\.1 503 /);
  assert.deepEqual([engines.length, running()], [before, []]);
  const after = new Engine(mine);
  assert.deepEqual((await after.service('erp', { tenant: 't1' }).call('state.list')).states, []);
  await after.close();
  await mine.close().catch(() => {});
});

test('shutdown beginning during queued auth re-check rejects request with 503', async () => {
  for (const path of ['/v1/call', '/mcp']) {
    let [sent, closed] = [Infinity, null];
    const auth = {
      handle: () => false,
      async identify({ headers }) {
        if (headers['x-last'] && performance.now() - sent > 300 && !closed) {
          closed = mine.entry.close();
          await sleep(50);
        }
        return { kind: 'agent', id: headers['x-id'] ?? 'bot', tenant: 't1', roles: [] };
      },
    };
    const mine = await start({ auth, recheck: 1 });
    const propose = (input, headers = {}) =>
      path === '/mcp' ? mine.mcp('tools/call', { name: 'change_propose', arguments: input }, { headers }) : mine.send(path, { headers, body: call(input) });
    const first = propose(loop(0), path === '/mcp' ? {} : { 'X-Id': 'other' });
    await sleep(100);
    sent = performance.now();
    const last = await propose({ entity: 'note/1', key: 'k', baseVersion: '0', after: { inline: 1 } }, { 'X-Last': '1' });
    assert.equal(last.status, 503, path);
    await Promise.all([first, closed]);
    const after = new Engine(mine);
    assert.deepEqual((await after.service('erp', { tenant: 't1' }).call('state.list')).states, [], path);
    await after.close();
    await mine.close().catch(() => {});
  }
});
