import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { afterEach, beforeEach, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { disableKey } from '../../auth/index.mjs';
import { listen, running, start, until } from '../testing/helpers.mjs';

let t;
beforeEach(async () => { t = await start({ recheck: 100 }); });
afterEach(() => t.close());

const watch = (as, { path = '/v1/watch', ...headers } = {}) => listen(t.url + path, { ...(as && { Authorization: `Bearer ${as}` }), ...headers });
const amy = { as: null, headers: { 'X-User': 'amy' } };
const approve = ({ change, digest }) => t.call('change.decide', { change, decision: 'approve', digest }, amy);

test('notifies requester on outcome and resumes cleanly via Last-Event-ID or after', async () => {
  const mine = watch(t.key('bot'));
  const { headers, statusCode } = await mine.response;
  assert.deepEqual([statusCode, headers['content-type'], headers['x-accel-buffering']], [200, 'text/event-stream', 'no']);
  const far = watch(t.key('bot', 'agent', 't2'));
  await far.response;
  const [first, second] = [(await t.propose('gate/1', { a: 1 })).result.change, (await t.propose('gate/2', { a: 2 })).result.change];
  await approve(first);
  const news = await mine.next();
  assert.deepEqual([news.data.change.change, news.data.change.state, Number(news.id)], [first.change, 'done', news.data.event.seq]);
  mine.close();
  await approve(second);
  for (const again of [watch(t.key('bot'), { 'Last-Event-ID': news.id }), watch(t.key('bot'), { path: `/v1/watch?after=${news.id}` }), watch(t.key('bot'), { path: '/v1/watch?after=999999', 'Last-Event-ID': news.id })]) {
    assert.equal((await again.next()).data.change.change, second.change);
    again.close();
  }
  far.close();
  assert.equal(await far.next(), null);
});

test('humans receive approval-pending events and services receive all events', async () => {
  const [person, erp] = [watch(null, { 'X-User': 'amy' }), watch(t.key('erp', 'service'))];
  await Promise.all([person.response, erp.response]);
  const { change } = (await t.propose('gate/1', { a: 1 })).result.change;
  for (const { data } of [await person.next(), await erp.next()]) assert.deepEqual([data.change.change, data.waitingFor[0].kind], [change, 'approval']);
  person.close();
  erp.close();
});

test('disconnecting watch terminates the underlying engine process', async () => {
  const mine = watch(t.key('bot'));
  await mine.response;
  await until(() => running().length > 0);
  mine.close();
  await until(() => running().length === 0, 'engine process still running');
  await until(() => t.logs.some(({ entry }) => entry === 'watch'));
});

test('pipelined watch streams on one socket all terminate on disconnect', async () => {
  const socket = connect(new URL(t.url).port, '127.0.0.1');
  socket.write(`GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${t.key('bot')}\r\n\r\n`.repeat(3));
  await until(() => running().length === 3, 'not all streams started');
  socket.destroy();
  await until(() => running().length === 0, 'engine processes still running');
});

test('disabling a key closes active watch streams', async () => {
  const mine = watch(t.key('other'));
  await mine.response;
  await sleep(300);
  assert.equal(running().length, 1);
  disableKey(t.keys, 'agent-other-t1');
  assert.equal(await mine.next(), null);
  await until(() => running().length === 0, 'engine process still running');
});

test('invalid after parameter returns 400 and exceeding stream cap returns 429', async () => {
  for (const after of ['x', '-1', '1.5', '1 --as human:amy']) {
    const { response } = watch(t.key('bot'), { path: `/v1/watch?after=${encodeURIComponent(after)}` });
    assert.equal((await response).statusCode, 400, after);
  }
  const open = Array.from({ length: 10 }, () => watch(t.key('bot')));
  await Promise.all(open.map(({ response }) => response));
  assert.equal((await watch(t.key('bot')).response).statusCode, 429);
  const other = watch(t.key('other'));
  assert.equal((await other.response).statusCode, 200);
  open[0].close();
  await until(async () => { const one = watch(t.key('bot')); const { statusCode } = await one.response; one.close(); return statusCode === 200; });
  for (const one of [...open, other]) one.close();
});
