// HTTP transport conformance tests for `/mcp` (engine RPC behavior is covered by conformance/accept_mcp.py).
// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
import assert from 'node:assert/strict';
import { afterEach, beforeEach, test } from 'node:test';
import { engines, listen, META, MODERN, P, running, start, until } from '../testing/helpers.mjs';

let t;
beforeEach(async () => { t = await start(); });
afterEach(() => t.close());

const MISMATCH = -32020;
const LIST = { name: 'change_list', arguments: {} };
const initialize = (protocolVersion = '2025-11-25', options = {}) =>
  t.raw({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion, capabilities: {}, clientInfo: { name: 't', version: '1' } } }, {}, options);
const ping = { jsonrpc: '2.0', id: 2, method: 'ping' };
const list = { jsonrpc: '2.0', id: 3, method: 'tools/call', params: LIST };
const ended = { jsonrpc: '2.0', method: 'notifications/initialized' };

test('modern protocol: returns JSON without creating a session', async () => {
  const { status, headers, body } = await t.mcp('tools/list', {}, { headers: { 'Mcp-Session-Id': 'x', 'Last-Event-ID': '9' } });
  assert.deepEqual([status, headers.get('mcp-session-id'), body.result.resultType], [200, null, 'complete']);
  assert.match(headers.get('content-type'), /^application\/json/);
  assert.equal((await t.mcp('tools/call', LIST)).status, 200);
  assert.equal((await t.mcp('server/discover')).body.result.supportedVersions?.includes(MODERN) ?? true, true);
});

test('modern protocol: headers must match JSON-RPC body fields', async () => {
  for (const [headers, params = LIST, method = 'tools/call'] of [
    [{ 'MCP-Protocol-Version': undefined }], [{ 'MCP-Protocol-Version': '2025-11-25' }], [{ 'MCP-Protocol-Version': '2099-01-01' }],
    [{ 'Mcp-Method': undefined }], [{ 'Mcp-Method': 'tools/list' }], [{ 'Mcp-Method': 'Tools/Call' }],
    [{ 'Mcp-Name': undefined }], [{ 'Mcp-Name': 'state_read' }], [{ 'Mcp-Name': 'CHANGE_LIST' }], [{ 'Mcp-Name': '=?base64?eA==?=' }],
    [{ 'Mcp-Name': undefined }, { uri: 'a' }, 'resources/read'], [{ 'Mcp-Name': undefined }, { name: 'a' }, 'prompts/get'],
  ]) {
    const { status, body } = await t.mcp(method, params, { id: 'q', headers });
    assert.deepEqual([status, body.error?.code, body.id], [400, MISMATCH, 'q'], JSON.stringify(headers));
  }
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
  assert.equal((await t.raw(body, { 'MCP-Protocol-Version': MODERN, 'Mcp-Method': 'tools/list' })).code, MISMATCH);
  const encoded = `=?base64?${Buffer.from('change_list').toString('base64')}?=`;
  assert.equal((await t.mcp('tools/call', LIST, { headers: { 'Mcp-Name': encoded } })).status, 200);
  assert.equal((await t.mcp('tools/call', LIST, { headers: { 'Mcp-Name': undefined, 'MCP-NAME': 'change_list' } })).status, 200);
});

test('modern protocol: error HTTP status mapping', async () => {
  const old = await t.mcp('tools/list', { _meta: { ...META, [`${P}protocolVersion`]: '2099-01-01' } }, { headers: { 'MCP-Protocol-Version': '2099-01-01' } });
  assert.deepEqual([old.status, old.code, old.body.error.data.requested, old.body.error.data.supported.includes(MODERN)], [400, -32022, '2099-01-01', true]);
  const bare = await t.mcp('tools/list', { _meta: { [`${P}protocolVersion`]: MODERN } });
  assert.deepEqual([bare.status, bare.code], [400, -32602]);
  for (const method of ['nope', 'initialize', 'ping', 'resources/list']) {
    const { status, code } = await t.mcp(method);
    assert.deepEqual([status, code], [404, -32601], method);
  }
  const tool = await t.mcp('tools/call', { name: 'nope' });
  assert.deepEqual([tool.status, tool.code], [200, -32602]);
});

test('notifications return 202 with empty body without desyncing subsequent responses', async () => {
  const cancel = JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } });
  const work = Array.from({ length: 30 }, (_, n) => (n % 2 ? t.raw(cancel, { 'MCP-Protocol-Version': MODERN, 'Mcp-Method': 'notifications/cancelled' }) : t.mcp('tools/call', LIST, { id: n })));
  (await Promise.all(work)).forEach(({ status, text, body }, n) => assert.deepEqual(n % 2 ? [status, text] : [status, body.id], n % 2 ? [202, ''] : [200, n]));
  assert.equal((await t.raw({ jsonrpc: '2.0', id: 1, result: {} })).status, 202);
});

test('malformed payloads return appropriate JSON-RPC errors', async () => {
  for (const [body, code] of [['', -32700], ['{', -32700], [Buffer.from([0xff, 0xfe]), -32700], ['5', -32600], ['{}', -32600], ['[]', -32600], [`[${JSON.stringify(ping)}]`, -32600]]) {
    const answer = await t.raw(body instanceof Buffer ? '' : body, {}, body instanceof Buffer ? { body } : {});
    assert.deepEqual([answer.status, answer.code], [400, code], String(body));
  }
  const modern = { ...list, params: { ...LIST, _meta: META } };
  assert.equal((await t.raw([modern], { 'MCP-Protocol-Version': MODERN, 'Mcp-Method': 'tools/call' })).status, 400);
  assert.equal((await t.raw(`"${'x'.repeat(4 << 20)}"`)).status, 413);
  assert.equal((await t.raw(JSON.stringify(modern, null, 2), { 'MCP-Protocol-Version': MODERN, 'Mcp-Method': 'tools/call', 'Mcp-Name': 'change_list' })).status, 200);
});

test('method and actor restrictions on /mcp', async () => {
  for (const method of ['GET', 'DELETE']) {
    const response = await t.send('/mcp', { method });
    assert.equal(response.status, 405);
    assert.match(response.headers.get('allow'), /POST/);
  }
  for (const [as, headers] of [[t.key('erp', 'service')], [null, { 'X-User': 'amy' }]]) assert.equal((await t.raw(ping, headers, { as })).status, 403);
  assert.equal((await t.raw(ping, {}, { as: null })).status, 401);
});

test('modern protocol: subscriptions stay open as SSE and close on disconnect', async () => {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 's', method: 'subscriptions/listen', params: { _meta: META, notifications: {} } });
  const mine = listen(`${t.url}/mcp`, { Authorization: `Bearer ${t.key('bot')}`, 'MCP-Protocol-Version': MODERN, 'Mcp-Method': 'subscriptions/listen' }, { method: 'POST', body });
  const { statusCode, headers } = await mine.response;
  assert.deepEqual([statusCode, headers['content-type'], headers['x-accel-buffering']], [200, 'text/event-stream', 'no']);
  assert.equal((await mine.next()).data.method, 'notifications/subscriptions/acknowledged');
  assert.equal((await t.mcp('tools/list')).status, 200);
  assert.ok(!t.logs.some(({ op }) => op === 'subscriptions/listen'));
  mine.close();
  await until(() => t.logs.some(({ op }) => op === 'subscriptions/listen'));
});

test('legacy protocol: sessions are identity-bound and support DELETE', async () => {
  for (const version of ['2025-11-25', '2025-06-18', '2025-03-26']) {
    const hello = await initialize(version);
    const session = hello.headers.get('mcp-session-id');
    assert.deepEqual([hello.status, hello.body.result.protocolVersion], [200, version]);
    assert.match(session, /^[\x21-\x7e]{32,}$/);
    const headers = { 'Mcp-Session-Id': session, 'MCP-Protocol-Version': version };
    assert.deepEqual([(await t.raw(ended, headers)).status, (await t.raw(list, headers)).body.result.isError], [202, false]);
    assert.equal((await t.raw(list, { 'Mcp-Session-Id': session })).status, 200);
    for (const as of [t.key('other'), t.key('bot', 'agent', 't2')]) {
      assert.equal((await t.raw(list, headers, { as })).status, 404);
      assert.equal((await t.send('/mcp', { method: 'DELETE', headers, as })).status, 404);
    }
    assert.equal((await t.raw(list, { ...headers, 'MCP-Protocol-Version': 'x' })).status, 400);
    const batch = await t.raw([ping, ended, list], headers);
    assert.deepEqual(version === '2025-03-26' ? batch.body.map(({ id }) => id) : batch.status, version === '2025-03-26' ? [2, 3] : 400);
    assert.equal((await t.send('/mcp', { method: 'DELETE', headers })).status, 204);
    assert.equal((await t.raw(list, headers)).status, 404);
  }
});

test('legacy protocol: requires initialize first', async () => {
  assert.deepEqual([(await t.raw(list)).status, (await t.raw(list, { 'MCP-Protocol-Version': '2025-11-25' })).status], [400, 400]);
  assert.equal((await t.raw(list, { 'Mcp-Session-Id': 'nope' })).status, 404);
  assert.equal((await t.raw([{ ...ping, method: 'initialize' }, list])).status, 400);
  // Stray initialize calls must not switch the shared modern process into legacy mode
  await t.mcp('initialize');
  await t.raw({ jsonrpc: '2.0', method: 'initialize', params: {} });
  await t.raw('{"jsonrpc":"2.0","id":1,"method":"initialize","method":"tools/list"}');
  await t.raw('{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"ping"}');
  assert.equal((await t.raw(list)).status, 400);
});

test('legacy protocol: idle sweep and LRU eviction at session cap', async () => {
  const mine = await start({ idle: 400 });
  try {
    const before = engines.length;
    const hello = await mine.raw({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25' } });
    await mine.mcp('tools/list');
    assert.equal(engines.length, before + 2);
    await until(() => engines.slice(before).every((child) => child.exitCode !== null), 'processes still running');
    assert.equal((await mine.raw(list, { 'Mcp-Session-Id': hello.headers.get('mcp-session-id') })).status, 404);
    assert.equal((await mine.mcp('tools/list')).status, 200);
  } finally { await mine.close(); }
  const sessions = [];
  for (let n = 0; n < 21; n += 1) sessions.push((await initialize()).headers.get('mcp-session-id'));
  const use = async (id) => (await t.raw(list, { 'Mcp-Session-Id': id })).status;
  assert.deepEqual([await use(sessions[0]), await use(sessions[1]), await use(sessions[20])], [404, 200, 200]);
  assert.equal((await initialize('2025-11-25', { as: t.key('other') })).status, 200);
  assert.equal(await use(sessions[1]), 200);
});

test('engine crash returns 503 with unknown-outcome notice and recovers cleanly', async () => {
  const session = (await initialize()).headers.get('mcp-session-id');
  await t.mcp('tools/list');
  const work = [...Array.from({ length: 5 }, () => t.mcp('tools/call', LIST)), ...Array.from({ length: 5 }, () => t.raw(list, { 'Mcp-Session-Id': session }))];
  for (const child of running()) child.kill('SIGKILL');
  for (const { status, body } of await Promise.all(work)) assert.ok(status === 200 || (status === 503 && body.error.message.includes('Outcome is unknown')) || status === 404, status);
  await until(() => running().length <= 1);
  assert.equal((await t.mcp('tools/call', LIST)).status, 200);
  assert.equal((await t.raw(list, { 'Mcp-Session-Id': session })).status, 404);
});

test('agents cannot approve via HTTP MCP', async () => {
  assert.ok(!(await t.mcp('tools/list')).body.result.tools.some(({ name }) => /approv|decide/.test(name)));
  const { body } = await t.mcp('tools/call', { name: 'change_propose', arguments: { entity: 'gate/1', key: 'k', baseVersion: '0', after: { inline: 1 } }, _meta: { ...META, [`${P}clientCapabilities`]: { elicitation: {} } } });
  assert.deepEqual([body.result.resultType, JSON.parse(body.result.content[0].text).change.state], ['complete', 'pending']);
});
