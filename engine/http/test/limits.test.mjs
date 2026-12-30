// Fair queuing, disconnect cancellation, and memory caps per identity.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect } from 'node:net';
import { afterEach, beforeEach, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { disableKey } from '../../auth/index.mjs';
import { engines, start, until } from '../testing/helpers.mjs';

let t, eve;
beforeEach(async () => { t = await start(); eve = t.key('eve', 'agent', 't2'); });
afterEach(() => t.close());

/** Infinite loop transform that occupies the engine for > 1 second. */
const LOOP = { entity: 'calc/1', key: 'loop', baseVersion: '0', code: '() => { while (true) {} }' };
const loop = (n, options) => t.call('change.propose', { ...LOOP, key: `loop${n}` }, options);
const NOTE = { entity: 'note/1', key: 'k', baseVersion: '0', after: { inline: 1 } };
const tool = (from, input, options) => from.mcp('tools/call', { name: 'change_propose', arguments: input }, options);
const LIST = JSON.stringify({ v: 1, id: 'list', op: 'change.list', input: { limit: 100 } });

/** Raw TCP HTTP helper for partial bodies, pipelining, and unread responses. */
function raw(as, body, { path = '/v1/call', length = body.length, times = 1, reads = true, from = t } = {}) {
  const socket = connect(new URL(from.url).port, '127.0.0.1');
  let answer = '';
  if (reads) socket.setEncoding('utf8').on('data', (text) => { answer += text; });
  socket.on('error', () => {});
  socket.write(`POST ${path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${as}\r\nContent-Length: ${length}\r\n\r\n${body}`.repeat(times));
  return { socket, status: () => until(() => Number(/^HTTP\/1\.1 (\d+)/.exec(answer)?.[1])), text: () => answer };
}

test('flooding infinite loops from one agent delays other callers by at most one turn', async () => {
  const stop = new AbortController();
  let done = 0;
  const loops = [0, 1, 2, 3, 4].map((n) => loop(n, { as: eve, signal: stop.signal }).then(() => { done += 1; }, () => {}));
  await sleep(100);
  assert.equal((await t.call('state.read', { entity: 'note/1' })).ok, true);
  assert.ok(done < 3, `waited for ${done} loops`);
  stop.abort();
  await Promise.all(loops);
});

test('requests that disconnect while queued are never executed', async () => {
  const stop = new AbortController();
  const busy = loop(0, { as: eve });
  await sleep(100);
  const left = [1, 2, 3, 4, 5].map((n) => t.propose(`note/${n}`, { n }, { as: eve, signal: stop.signal }).catch(({ name }) => name));
  const { socket } = raw(eve, JSON.stringify({ v: 1, id: 'x', op: 'change.propose', input: { ...NOTE, entity: 'note/6' } }), { times: 5 });
  await sleep(100);
  stop.abort();
  socket.destroy();
  assert.deepEqual(new Set(await Promise.all(left)), new Set(['AbortError']));
  await busy;
  assert.deepEqual((await t.call('change.list', {}, { as: eve })).result.changes, []);
});

test('requests disconnected while waiting behind another identity or in MCP queue are dropped', async () => {
  const stop = new AbortController();
  const busy = [loop(0, { as: eve }), tool(t, LOOP)];
  await sleep(100);
  const left = [t.call('change.propose', NOTE, { signal: stop.signal }), tool(t, NOTE, { signal: stop.signal })].map((one) => one.catch(({ name }) => name));
  await sleep(100);
  stop.abort();
  assert.deepEqual(await Promise.all(left), ['AbortError', 'AbortError']);
  await Promise.all([...busy, t.mcp('tools/list')]);
  assert.deepEqual((await t.call('change.list')).result.changes, []);
});

test('keys disabled while a request is queued are rejected with 401 before execution', async () => {
  const mine = await start({ recheck: 100 });
  try {
    const [as, erp] = [mine.key('eve'), mine.key('erp', 'service')];
    const busy = [mine.call('change.propose', LOOP), tool(mine, LOOP, { as })];
    await sleep(100);
    const late = [mine.send('/v1/call', { as, body: JSON.stringify({ v: 1, id: 'x', op: 'change.propose', input: NOTE }) }), tool(mine, NOTE, { as })];
    await sleep(100);
    disableKey(mine.keys, 'agent-eve-t1');
    assert.deepEqual((await Promise.all(late)).map(({ status }) => status), [401, 401]);
    await Promise.all(busy);
    assert.deepEqual((await mine.call('change.list', {}, { as: erp })).result.changes, []);
  } finally { await mine.close(); }
});

test('exceeding max concurrent requests returns 429 without affecting other callers', async () => {
  const open = Array.from({ length: 100 }, () => raw(eve, '{', { length: 2 }));
  const more = await until(async () => {
    const response = await t.send('/v1/call', { as: eve, body: LIST });
    return response.status === 429 && response;
  });
  const { error } = await more.json();
  assert.deepEqual([more.headers.get('retry-after'), error.code, error.retry], ['1', 'E_LIMIT', 'wait']);
  assert.equal((await t.mcp('tools/list', {}, { as: eve })).status, 429);
  assert.equal((await t.call('change.list')).ok, true);
  for (const { socket } of open.slice(0, 50)) socket.destroy();
  for (const { socket } of open.slice(50)) socket.write('}');
  assert.deepEqual(new Set(await Promise.all(open.slice(50).map((one) => one.status()))), new Set([200]));
  await until(async () => (await t.call('change.list', {}, { as: eve })).ok);
});

async function sent(count, body, length) {
  const sides = [];
  t.entry.server.on('connection', (side) => { sides.push(side); });
  const open = Array.from({ length: count }, () => raw(eve, body, { length }));
  const total = (sockets, name) => sockets.reduce((sum, socket) => sum + socket[name], 0);
  await until(() => total(sides, 'bytesRead') === total(open.map(({ socket }) => socket), 'bytesWritten'), 'body not received', 30_000);
  return open;
}

test('total buffered request bytes per identity are capped', async () => {
  const size = 4 * 1024 * 1024 - 1;
  const open = await sent(12, ' '.repeat(size), size + 1);
  for (const { socket } of open) socket.write(' ');
  const found = await Promise.all(open.map((one) => one.status()));
  const count = (status) => found.filter((one) => one === status).length;
  assert.ok(count(429) >= 4 && count(400) >= 1 && count(429) + count(400) === 12, found.join());
  assert.equal((await t.call('change.list')).ok, true);
  await until(async () => (await t.call('change.list', {}, { as: eve })).ok);
});

test('requests within the buffered byte cap all succeed', async () => {
  const body = LIST.padEnd(1.3 * 1024 * 1024);
  const open = await sent(24, body.slice(0, -1), body.length);
  for (const { socket } of open) socket.write(' ');
  assert.deepEqual(new Set(await Promise.all(open.map((one) => one.status()))), new Set([200]));
});

/** Sends 1-byte HTTP chunks. */
const crumbs = (as, from = t) => {
  const socket = connect(new URL(from.url).port, '127.0.0.1').on('error', () => {});
  socket.write(`POST /v1/call HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${as}\r\nTransfer-Encoding: chunked\r\n\r\n`);
  return { socket, send: (count) => socket.write('1\r\n \r\n'.repeat(count)) };
};

test('heavily fragmented chunked bodies do not starve the event loop', async () => {
  await t.call('change.list');
  const { socket, send } = crumbs(eve);
  const from = performance.now();
  let [last, longest] = [from, 0];
  const turn = () => { const now = performance.now(); longest = Math.max(longest, now - last); last = now; };
  const timer = setInterval(turn, 1);
  const done = once(socket, 'data');
  send(400_000);
  socket.write('0\r\n\r\n');
  assert.equal((await t.call('change.list')).ok, true);
  await done;
  clearInterval(timer);
  turn();
  assert.ok(longest < (last - from) / 2, `event loop blocked for ${Math.round(longest)}ms out of ${Math.round(last - from)}ms`);
  socket.destroy();
});

test('pipelining floods beyond max requests are disconnected', async () => {
  for (const as of [eve, 'x']) {
    const accepted = once(t.entry.server, 'connection');
    const { socket } = raw(as, '{}', { times: 5000 });
    const [side] = await accepted;
    await until(() => side.destroyed, 'connection was not closed');
    socket.destroy();
  }
  assert.equal(t.logs.length, 200);
  assert.equal((await t.call('change.list')).ok, true);
});

test('disconnecting a connection with many pipelined requests releases all slots', async () => {
  const { socket } = raw(eve, LIST, { times: 100 });
  await until(() => t.logs.length > 0);
  socket.destroy();
  await until(() => t.logs.length === 100, 'some slots were leaked');
  const open = Array.from({ length: 100 }, () => raw(eve, LIST));
  assert.deepEqual(new Set(await Promise.all(open.map((one) => one.status()))), new Set([200]));
});

setFlagsFromString('--expose-gc');
const collect = runInNewContext('gc');
async function used() {
  const measure = () => { collect(); const { heapUsed, external } = process.memoryUsage(); return (heapUsed + external) / 1e6; };
  let [last, now] = [Infinity, measure()];
  while (now < last - 1) { await sleep(50); [last, now] = [now, measure()]; }
  return Math.round(now);
}

test('fragmented 1-byte chunks do not amplify memory usage', async () => {
  const accepted = once(t.entry.server, 'connection');
  const { socket, send } = crumbs(eve);
  const [[side], before] = [await accepted, await used()];
  for (let n = 0; n < 16; n += 1) if (!send(32_768)) await once(socket, 'drain');
  await until(() => side.bytesRead === socket.bytesWritten);
  await sleep(100);
  const grown = await used() - before;
  assert.ok(grown < 20, `0.5 MB payload grew memory by ${grown} MB`);
  socket.destroy();
});

const fill = async () => { for (let n = 0; n < 50; n += 1) assert.equal((await t.propose(`note/${n}`, 'x'.repeat(65_000), { as: eve })).ok, true); };

test('disconnecting mid-execution releases byte accounting once finished', async () => {
  await fill();
  const { stdin } = engines.at(-1);
  const write = stdin.write;
  for (let n = 0; n < 12; n += 1) {
    const { socket } = raw(eve, LIST);
    stdin.write = (...args) => { socket.destroy(); stdin.write = write; return write.apply(stdin, args); };
    await once(socket, 'close');
    assert.equal((await t.send('/v1/call', { as: eve, body: LIST.replace('100', '1') })).status, 200, `iteration ${n + 1}`);
  }
});

test('unread responses count against the per-identity byte cap', async () => {
  await fill();
  const open = Array.from({ length: 6 }, () => raw(eve, LIST, { times: 6, reads: false }));
  await until(async () => (await t.send('/v1/call', { as: eve, body: LIST.replace('100', '1') })).status === 429);
  assert.equal((await t.call('change.list')).ok, true);
  for (const { socket } of open) socket.destroy();
  await until(async () => (await t.call('change.list', { limit: 1 }, { as: eve })).ok);
});

test('request bodies are released before waiting for unread responses', async () => {
  await fill();
  const small = LIST.replace('100', '1');
  const before = await used();
  const accepted = once(t.entry.server, 'connection');
  const { stdin } = engines.at(-1);
  const write = stdin.write;
  let go;
  stdin.write = (...args) => { stdin.write = write; go = () => write.apply(stdin, args); };
  const { socket } = raw(eve, LIST, { reads: false });
  for (const body of [LIST, ...Array(6).fill(small.padEnd(4 * 1024 * 1024 - 1000))]) {
    socket.write(`POST /v1/call HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${eve}\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
  }
  const [side] = await accepted;
  await until(() => go && side.bytesRead === socket.bytesWritten, 'body not received');
  assert.ok(await used() - before > 20);
  go();
  assert.equal((await t.send('/v1/call', { as: eve, body: small })).status, 200);
  const grown = await used() - before;
  assert.ok(grown < 15, `memory grew by ${grown} MB`);
  socket.destroy();
});

test('keys disabled mid-upload are rejected once the body finishes', async () => {
  const mine = await start({ recheck: 100 });
  try {
    const propose = { entity: 'note/1', key: 'k', baseVersion: '0', after: { inline: 1 } };
    const call = JSON.stringify({ v: 1, id: 'x', op: 'change.propose', input: propose });
    const tool = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25' } });
    const open = [['/v1/call', call], ['/mcp', tool]].map(([path, body]) => [raw(mine.key('bot'), body.slice(0, 5), { path, length: body.length, from: mine }), body]);
    await sleep(100);
    disableKey(mine.keys, 'agent-bot-t1');
    await sleep(100);
    for (const [{ socket }, body] of open) socket.write(body.slice(5));
    for (const [one] of open) {
      assert.equal(await one.status(), 401);
      assert.match(one.text(), /WWW-Authenticate: Bearer/i);
    }
    assert.deepEqual((await mine.call('change.list', {}, { as: mine.key('erp', 'service') })).result.changes, []);
  } finally { await mine.close(); }
});
