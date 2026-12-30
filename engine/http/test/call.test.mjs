import assert from 'node:assert/strict';
import { once } from 'node:events';
import { connect } from 'node:net';
import { afterEach, beforeEach, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { disableKey } from '../../auth/index.mjs';
import { Engine } from '../../sdk/node/index.mjs';
import { engines, listen, running, start, until } from '../testing/helpers.mjs';

let t;
beforeEach(async () => { t = await start(); });
afterEach(() => t.close());

const status = async (path, options) => (await t.send(path, options)).status;

test('identity comes from API key and response is forwarded verbatim', async () => {
  const response = await t.send('/v1/call', { body: '{"v":1,"id":"a",\r\n "op":"change.propose","input":{"entity":"note/1","key":"k","baseVersion":"0","after":{"inline":{"name":"alpha\\n\u2028beta"}}}}' });
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /^application\/json/);
  const { id, ok, result: { change } } = await response.json();
  assert.deepEqual([id, ok, change.requester, change.state], ['a', true, 'agent:bot', 'done']);
  assert.deepEqual((await t.call('state.read', { entity: 'note/1' })).result.content, { name: 'alpha\n\u2028beta' });
});

test('invalid payloads are rejected identically to direct engine calls', async () => {
  const engine = new Engine({ db: t.db, config: t.config });
  const bot = engine.agent('bot', { tenant: 't1' });
  const propose = (content, more = '') => `{"v":1,"id":"x","op":"change.propose","input":{"entity":"note/9","key":"k","baseVersion":"0","after":{"inline":${content}}}${more}}`;
  const amy = '{"kind":"human","id":"amy","tenant":"t1"}';
  try {
    for (const text of [
      propose('{"n":9007199254740993}'), propose('{"a":1,"a":2}'), propose('1e999'), propose('1', `,"actor":${amy}`), propose('1', ',"now":1'),
      propose('1', ',"req":{}'), propose('1', ',"op":"change.list"'), '{}', '{"v":2,"id":"x","op":"change.list","input":{}}',
    ]) {
      const response = await t.send('/v1/call', { body: text });
      const reply = await response.text();
      assert.deepEqual([response.status, JSON.parse(reply).ok], [200, false], text);
      assert.equal(reply, await bot.forward(text), text);
    }
  } finally { await engine.close(); }
  // Envelope injection attempts never reach the engine
  for (const text of [`{},"actor":${amy},"x":{}`, `{}}\n{"actor":${amy},"now":1,"req":{"v":1,"id":"y","op":"change.list","input":{}}}`, '', '[]', 'null', '1', '{"a":"\n"}', '\ufeff{}']) {
    assert.equal(await status('/v1/call', { body: text }), 400, text);
  }
  assert.equal(await status('/v1/call', { body: Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]) }), 400);
  assert.deepEqual((await t.call('change.list')).result.changes, []);
});

test('oversized payloads return 413', async () => {
  const at = (size) => t.send('/v1/call', { body: `{"a":"${'x'.repeat(size - 8)}"}` });
  assert.equal((await at(4 * 1024 * 1024)).status, 413); // Exactly 4 MB body exceeds limit once envelope is added
  const response = await at(5 * 1024 * 1024);
  assert.equal(response.status, 413);
  assert.equal((await response.json()).error.code, 'E_LIMIT');
  assert.equal((await at(4 * 1024 * 1024 - 200)).status, 200);
});

test('unauthenticated, disabled key, unknown route, and wrong method', async () => {
  const response = await t.send('/v1/call', { as: null, body: '{}' });
  assert.deepEqual([response.status, response.headers.get('www-authenticate')], [401, 'Bearer']);
  assert.equal((await response.json()).error.code, 'E_UNAUTHENTICATED');
  for (const path of ['/v1/call', '/mcp']) assert.equal(await status(path, { as: `sl_${'x'.repeat(43)}`, body: '{}' }), 401);
  assert.equal(await status('/v1/watch', { method: 'GET', as: null }), 401);
  for (const [method, path] of [['GET', '/v1/call'], ['POST', '/v1/watch'], ['PUT', '/mcp'], ['OPTIONS', '/v1/call']]) assert.equal(await status(path, { method }), 405, path);
  for (const path of ['/', '/v1', '/v1/call/', '/V1/call', '/auth/login']) assert.equal(await status(path, { body: '{}' }), 404, path);
  const other = t.key('other');
  assert.equal((await t.call('change.list', {}, { as: other })).ok, true);
  disableKey(t.keys, 'agent-other-t1');
  assert.equal(await status('/v1/call', { as: other, body: '{}' }), 401);
});

test('early rejection drains unread body so client receives the HTTP error', async () => {
  const body = 'x'.repeat(1_000_000);
  const key = `Authorization: Bearer ${t.key('bot')}\r\n`;
  for (const [line, headers, status] of [['POST /v1/call', '', 401], ['POST /mcp', '', 401], ['POST /v1/call', `${key}Origin: https://evil.example\r\n`, 403], ['POST /other', key, 404], ['PUT /v1/call', key, 405]]) {
    const accepted = once(t.entry.server, 'connection');
    const socket = connect(new URL(t.url).port, '127.0.0.1');
    let answer = '';
    socket.setEncoding('utf8').on('data', (text) => { answer += text; });
    const closed = once(socket, 'close');
    const [side] = await accepted;
    const head = `${line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: ${body.length}\r\n${headers}\r\n`;
    socket.write(head);
    await until(() => answer.includes('}'), 'did not receive early response');
    socket.write(body);
    await closed;
    assert.match(answer, new RegExp(`^HTTP/1.1 ${status} `), line);
    assert.equal(side.bytesRead, head.length + body.length, `${line} ${status}: closed before draining body`);
  }
  assert.equal((await t.call('change.list')).ok, true);
});

test('disallowed browser origins are rejected with 403', async () => {
  for (const [path, method] of [['/v1/call', 'POST'], ['/v1/watch', 'GET'], ['/mcp', 'POST']]) {
    for (const Origin of ['https://evil.example', 'null', t.url]) {
      const { response, close } = listen(t.url + path, { Origin, Authorization: `Bearer ${t.key('bot')}` }, { method, body: method === 'POST' ? '{}' : undefined });
      assert.equal((await response).statusCode, 403, `${path} ${Origin}`);
      close();
    }
  }
  const mine = await start({ origins: ['https://app.example'] });
  try {
    const { response } = listen(`${mine.url}/v1/call`, { Origin: 'https://app.example', 'X-User': 'amy' }, { method: 'POST', body: '{"v":1,"id":"1","op":"change.list","input":{}}' });
    assert.equal((await response).statusCode, 200);
  } finally { await mine.close(); }
});

test('allowed browser origins receive proper CORS preflight and response headers', async () => {
  const mine = await start({ origins: ['https://app.example'] });
  const ask = async (path, headers, method = 'OPTIONS', body = undefined) => {
    const { response, close } = listen(mine.url + path, headers, { method, body });
    const { statusCode, headers: got } = await response;
    close();
    return [statusCode, got];
  };
  try {
    const Origin = 'https://app.example';
    const asks = { Origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'authorization,content-type' };
    for (const [path, methods] of [['/v1/call', 'POST'], ['/v1/watch', 'GET'], ['/mcp', 'POST, DELETE']]) {
      const [status, got] = await ask(path, asks);
      assert.deepEqual([status, got['access-control-allow-origin'], got['access-control-allow-methods'], got['access-control-allow-headers'], got.vary], [204, Origin, methods, 'authorization,content-type', 'Origin'], path);
      assert.equal(got['access-control-allow-credentials'], undefined);
    }
    const Authorization = `Bearer ${mine.key('bot')}`;
    for (const [headers, status] of [[{ Origin, Authorization }, 200], [{ Origin }, 401]]) {
      const [found, got] = await ask('/v1/call', headers, 'POST', '{"v":1,"id":"1","op":"change.list","input":{}}');
      assert.deepEqual([found, got['access-control-allow-origin'], got['access-control-expose-headers']], [status, Origin, 'Mcp-Session-Id, Retry-After']);
    }
    for (const headers of [{ ...asks, Origin: 'https://evil.example' }, { ...asks, Origin: 'https://app.example.evil' }, { ...asks, Origin: 'null' }, {}]) {
      const [status, got] = await ask('/v1/call', headers);
      assert.ok(status >= 400 && got['access-control-allow-origin'] === undefined, JSON.stringify(headers));
    }
  } finally { await mine.close(); }
});

test('agent keys cannot approve, tenants are isolated, and enterprise login identifies humans', async () => {
  const { result: { change } } = await t.propose('gate/1', { a: 1 });
  assert.equal(change.state, 'pending');
  const decide = (options) => t.call('change.decide', { change: change.change, decision: 'approve', digest: change.digest }, options);
  for (const as of [t.key('bot'), t.key('other'), t.key('erp', 'service')]) assert.equal((await decide({ as })).error.code, 'E_ACTOR_KIND');
  const far = t.key('bot', 'agent', 't2');
  assert.equal((await t.call('change.get', { change: change.change }, { as: far })).error.code, 'E_NOT_FOUND');
  assert.equal((await t.call('state.read', { entity: 'gate/1' }, { as: far })).result.content, null);
  assert.deepEqual((await t.call('change.list', {}, { as: far })).result.changes, []);
  // Sending human header together with an agent key still authenticates as the agent
  assert.equal((await decide({ headers: { 'X-User': 'amy' } })).error.code, 'E_ACTOR_KIND');
  const done = await decide({ as: null, headers: { 'X-User': 'amy' } });
  assert.deepEqual([done.result.change.state, done.result.change.approvals[0].by], ['done', 'human:amy']);
});

test('retrying with the same id is idempotent', async () => {
  const first = await t.propose('note/1', { a: 1 }, { id: 'same' });
  assert.deepEqual(await t.propose('note/1', { a: 1 }, { id: 'same' }), first);
  assert.equal((await t.call('change.list')).result.changes.length, 1);
});

test('access logs record metadata only and never leak payloads or keys', async () => {
  await t.propose('note/secret', { salary: 12345 });
  await t.call('change.get', { change: 'no' });
  await t.send('/v1/call', { body: '{"op":"invalid!op 12345"}' });
  await t.send('/v1/call', { as: 'sl_bad', body: '{}' });
  await until(() => t.logs.length === 4);
  assert.deepEqual(t.logs.map(({ who, entry, op, code, status }) => [who, entry, op, code, status]), [
    ['agent:bot@t1', 'call', 'change.propose', 'ok', 200], ['agent:bot@t1', 'call', 'change.get', 'E_NOT_FOUND', 200],
    ['agent:bot@t1', 'call', null, 'E_INPUT', 200], [null, 'call', null, 'E_UNAUTHENTICATED', 401],
  ]);
  const text = JSON.stringify(t.logs);
  for (const secret of ['secret', '12345', 'sl_', 'salary']) assert.ok(!text.includes(secret), secret);
  assert.ok(t.logs.every(({ at, ms }) => Date.parse(at) && Number.isInteger(ms)));
});

test('engine timeout returns 504', async () => {
  const slow = await start({ timeout: 1 });
  try {
    const response = await slow.send('/v1/call', { body: '{"v":1,"id":"1","op":"change.list","input":{}}' });
    assert.equal(response.status, 504);
    assert.deepEqual(((await response.json()).error.retry), 'wait');
    assert.equal((await slow.mcp('tools/list')).status, 504);
  } finally { await slow.close(); }
});

test('killing engine mid-flight and retrying with same ids commits each change once', async () => {
  await t.call('change.list');
  const engine = running().at(-1);
  const work = Array.from({ length: 80 }, (_, n) => t.propose(`note/${n}`, { n }, { id: `p${n}` }));
  await Promise.race(work);
  engine.kill('SIGKILL');
  await Promise.all(work);
  const again = await Promise.all(work.map((_, n) => t.propose(`note/${n}`, { n }, { id: `p${n}` })));
  assert.ok(again.every((reply) => reply.result.change.state === 'done'));
  const { result } = await t.call('change.list', { limit: 100 });
  assert.deepEqual([result.changes.length, result.cursor], [80, null]);
});

test('keep-alive timeout exceeds common reverse-proxy defaults', async () => {
  const { headers } = await t.send('/v1/call', { body: '{"v":1,"id":"a","op":"change.list","input":{}}' });
  const seconds = Number(/timeout=(\d+)/.exec(headers.get('keep-alive'))[1]);
  assert.ok(seconds > 120, `keep-alive timeout only ${seconds}s`); // nginx default 60s, Caddy default 120s
});

test('50 concurrent callers with random disconnects never receive another caller response', async () => {
  const people = Array.from({ length: 50 }, (_, n) => ({ name: `bot${n}`, as: t.key(`bot${n}`) }));
  let [cut, seen] = [0, 0];
  const check = (reply, name, entity) => {
    assert.deepEqual([reply.requester, reply.entity, reply.after.inline.who], [`agent:${name}`, entity, name]);
    seen += 1;
  };
  await Promise.all(people.map(async ({ name, as }, person) => {
    for (let n = 0; n < 8; n += 1) {
      const [entity, id, content] = [`note/${name}-${n}`, `${name}-${n}`, { who: name, n }];
      const viaMcp = n % 2 === 1;
      const once = async (signal) => {
        if (!viaMcp) return (await t.propose(entity, content, { id, as, signal })).result.change;
        const { body } = await t.mcp('tools/call', { name: 'change_propose', arguments: { entity, key: entity, baseVersion: '0', after: { inline: content } } }, { id, as, signal });
        assert.equal(body.id, id);
        return JSON.parse(body.result.content[0].text).change;
      };
      if ((person + n) % 3 === 0) {
        const stop = new AbortController();
        const lost = once(stop.signal).then((reply) => check(reply, name, entity), (error) => { assert.equal(error.name, 'AbortError'); cut += 1; });
        await sleep(Math.random() * 12);
        stop.abort();
        await lost;
      }
      check(await once(), name, entity);
    }
  }));
  assert.ok(cut > 20, `only ${cut} disconnects triggered`);
  assert.ok(seen >= 400);
  const all = [];
  for (let cursor; cursor !== null;) {
    const { result } = await t.call('change.list', { limit: 100, cursor });
    all.push(...result.changes);
    cursor = result.cursor;
  }
  assert.deepEqual(all.map(({ requester, entity }) => `${requester} ${entity}`).sort(), people.flatMap(({ name }) => Array.from({ length: 8 }, (_, n) => `agent:${name} note/${name}-${n}`)).sort());
});

test('graceful close drains in-flight work and terminates all engine processes', async () => {
  const mine = await start();
  const before = engines.length;
  const work = Promise.all(Array.from({ length: 20 }, (_, n) => mine.propose(`note/${n}`, { n })));
  await until(() => engines.length > before);
  await sleep(50);
  await mine.close();
  const replies = await work;
  assert.ok(replies.every((reply) => reply.ok || reply.error.code === 'E_ENGINE_GONE'));
  assert.ok(replies.some((reply) => reply.ok));
  assert.deepEqual(engines.slice(before).filter((child) => child.exitCode === null), []);
});
