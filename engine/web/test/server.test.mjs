import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Engine } from '../../sdk/node/index.mjs';
import { createDevAuth } from '../auth-dev.mjs';
import { createApprovalServer } from '../server.mjs';

/** Retries directory removal on Windows where closed child processes may briefly hold file locks. */
const REMOVE = { recursive: true, force: true, maxRetries: 20, retryDelay: 50 };

const TEST_USERS = [
  { id: 'amy', tenant: 't1', roles: ['manager'] },
  { id: 'bob', tenant: 't1', roles: ['finance'] },
  { id: 'eve', tenant: 't1', roles: [] },
];

async function loginCookie(baseUrl, accountKey) {
  const res = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      Origin: baseUrl,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ account: accountKey, next: '/' }).toString(),
  });
  assert.equal(res.status, 303);
  const setCookie = res.headers.get('set-cookie') || '';
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);
  return setCookie.split(';')[0];
}

/** Sends an HTTP request with an explicit `Host` header via `node:http`. */
function sendAs(host, baseUrl, method, path, headers = {}, body = '') {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: '127.0.0.1', port: new URL(baseUrl).port, method, path, headers: { Host: host, Origin: `http://${host}`, ...headers } },
      (res) => {
        let text = '';
        res.setEncoding('utf8').on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode, cookie: res.headers['set-cookie'], text }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

test('dev auth refuses non-loopback host and production mode', () => {
  const devAuth = createDevAuth({ users: TEST_USERS });
  assert.throws(
    () => createApprovalServer({ db: 'x.db', config: 'c.json', auth: devAuth, host: '0.0.0.0', production: false }),
    /loopback/,
  );
  assert.throws(
    () => createApprovalServer({ db: 'x.db', config: 'c.json', auth: devAuth, host: '127.0.0.1', production: true }),
    /production/,
  );
});

test('security gates: unauthenticated, cross-origin, non-approver, self-approval, and stale digest', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-api-'));
  const db = join(dir, 'ledger.db');
  const config = join(dir, 'config.json');
  writeFileSync(
    config,
    JSON.stringify({
      policies: [
        { entity: 'order/*', execution: 'engine', approval: { people: ['amy', 'bob'] } },
        { entity: 'check/*', execution: 'engine', rules: [{ name: 'cap', path: 'n', op: 'lte', value: 100 }], approval: { count: 1 } },
      ],
    }),
  );

  const engine = new Engine({ db, config });
  const app = createApprovalServer({
    engine,
    auth: createDevAuth({ users: TEST_USERS }),
    host: '127.0.0.1',
    port: 0,
    production: false,
  });

  try {
    const { url } = await app.start();
    const bot = engine.agent('bot', { tenant: 't1' });
    const amyActor = engine.human('amy', { tenant: 't1', roles: ['manager'] });

    const c1 = (await bot.call('change.propose', {
      entity: 'order/1', key: 'k1', baseVersion: '0', after: { inline: { total: 500 } }, summary: 'Purchase',
    })).change;
    const cOwn = (await amyActor.call('change.propose', {
      entity: 'order/2', key: 'k2', baseVersion: '0', after: { inline: { total: 600 } }, summary: 'Self proposal',
    })).change;

    const unauth = await fetch(`${url}/api/pending`);
    assert.equal(unauth.status, 401);
    const homeRedirect = await fetch(`${url}/`, { redirect: 'manual' });
    assert.equal(homeRedirect.status, 302);
    assert.match(homeRedirect.headers.get('content-security-policy') || '', /script-src 'self'/);

    const amyCookie = await loginCookie(url, 't1:amy');
    const eveCookie = await loginCookie(url, 't1:eve');

    const csrf = await fetch(`${url}/api/changes/${c1.change}/decide`, {
      method: 'POST',
      headers: { Cookie: amyCookie, Origin: 'http://evil.example', 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve', digest: c1.digest }),
    });
    assert.equal(csrf.status, 403);

    const notApprover = await fetch(`${url}/api/changes/${c1.change}/decide`, {
      method: 'POST',
      headers: { Cookie: eveCookie, Origin: url, 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve', digest: c1.digest }),
    });
    assert.equal(notApprover.status, 403);
    assert.equal((await notApprover.json()).code, 'E_NOT_APPROVER');

    const selfApprove = await fetch(`${url}/api/changes/${cOwn.change}/decide`, {
      method: 'POST',
      headers: { Cookie: amyCookie, Origin: url, 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve', digest: cOwn.digest }),
    });
    assert.equal(selfApprove.status, 403);
    assert.equal((await selfApprove.json()).code, 'E_SELF_APPROVAL');

    const noReason = await fetch(`${url}/api/changes/${c1.change}/decide`, {
      method: 'POST',
      headers: { Cookie: amyCookie, Origin: url, 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'return', digest: c1.digest, reason: '   ' }),
    });
    assert.equal(noReason.status, 400);
    assert.equal((await noReason.json()).code, 'E_REASON_REQUIRED');

    // Revising the change invalidates the old digest and returns 409 with refreshed content
    await amyActor.call('change.decide', { change: c1.change, decision: 'return', digest: c1.digest, reason: 'add fields' });
    await bot.call('change.revise', { change: c1.change, baseVersion: '0', after: { inline: { total: 550 } } });
    const changed = await fetch(`${url}/api/changes/${c1.change}/decide`, {
      method: 'POST',
      headers: { Cookie: amyCookie, Origin: url, 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve', digest: c1.digest }),
    });
    assert.equal(changed.status, 409);
    const changedBody = await changed.json();
    assert.equal(changedBody.code, 'E_CONTENT_CHANGED');
    assert.equal(changedBody.refreshed.diffs[0].after, '550');
  } finally {
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});

test('dev auth rejects non-loopback Host headers to prevent DNS rebinding', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-host-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine', approval: { people: ['amy'] } }] }));
  const engine = new Engine({ db: join(dir, 'ledger.db'), config });
  const app = createApprovalServer({ engine, auth: createDevAuth({ users: TEST_USERS }), production: false });
  const form = { 'Content-Type': 'application/x-www-form-urlencoded' };
  const login = 'account=t1%3Aamy&next=%2F';

  try {
    const { url } = await app.start();
    const { port } = new URL(url);
    const bot = engine.agent('bot', { tenant: 't1' });
    const { change } = await bot.call('change.propose', { entity: 'order/1', key: 'k1', baseVersion: '0', after: { inline: { total: 1 } } });
    const cookie = await loginCookie(url, 't1:amy');
    const decision = JSON.stringify({ decision: 'approve', digest: change.digest });

    for (const name of ['evil.example', '127.0.0.1.evil.example', 'localhost.evil.example', '127.0.0.1@evil.example', '0.0.0.0', '192.168.1.20']) {
      const host = `${name}:${port}`;
      const tries = [
        await sendAs(host, url, 'GET', '/auth/login'),
        await sendAs(host, url, 'POST', '/auth/login', form, login),
        await sendAs(host, url, 'GET', '/', { Cookie: cookie }),
        await sendAs(host, url, 'GET', '/api/pending', { Cookie: cookie }),
        await sendAs(host, url, 'GET', '/api/lessons', { Cookie: cookie }),
        await sendAs(host, url, 'GET', `/api/changes/${change.change}`, { Cookie: cookie }),
        await sendAs(host, url, 'POST', `/api/changes/${change.change}/decide`, { Cookie: cookie, 'Content-Type': 'application/json' }, decision),
      ];
      for (const [index, res] of tries.entries()) {
        assert.equal(res.status, 403, `${name} request #${index + 1} should be rejected: ${res.status}`);
        assert.equal(JSON.parse(res.text).code, 'E_HOST');
        assert.equal(res.cookie, undefined);
        assert.ok(!res.text.includes(change.change), 'rejected response must not leak data');
      }
    }
    assert.equal((await bot.call('change.get', { change: change.change })).change.state, 'pending');

    for (const name of ['127.0.0.1', 'localhost', 'LOCALHOST', '[::1]']) {
      assert.equal((await sendAs(`${name}:${port}`, url, 'POST', '/auth/login', form, login)).status, 303, name);
    }
    const approved = await sendAs(`localhost:${port}`, url, 'POST', `/api/changes/${change.change}/decide`, { Cookie: cookie, 'Content-Type': 'application/json' }, decision);
    assert.equal(JSON.parse(approved.text).state, 'done');
  } finally {
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});

test('production auth accepts enterprise hostnames without dev Host restrictions', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-prod-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine' }] }));
  const auth = { identify: async () => ({ kind: 'human', id: 'amy', tenant: 't1', roles: [] }), handle: async () => false };
  const app = createApprovalServer({ db: join(dir, 'ledger.db'), config, auth, production: true, publicOrigin: 'https://approval.example' });
  try {
    const { url } = await app.start();
    const me = await sendAs('approval.example', url, 'GET', '/api/me');
    assert.equal(me.status, 200);
    assert.equal(JSON.parse(me.text).user.id, 'amy');
  } finally {
    await app.close();
    await rm(dir, REMOVE);
  }
});

test('keep-alive timeout exceeds common reverse-proxy defaults', async () => {
  const app = createApprovalServer({ db: 'x.db', config: 'c.json', auth: createDevAuth({ users: TEST_USERS }), production: false });
  try {
    const { url } = await app.start();
    const { headers } = await fetch(`${url}/auth/login`);
    const seconds = Number(/timeout=(\d+)/.exec(headers.get('keep-alive'))[1]);
    assert.ok(seconds > 120, `keep-alive timeout only ${seconds}s`);
  } finally {
    await app.close();
  }
});

async function openLessons() {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-lessons-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine' }] }));
  const engine = new Engine({ db: join(dir, 'ledger.db'), config });
  const users = [...TEST_USERS, { id: 'zoe', tenant: 't2', roles: [] }];
  const app = createApprovalServer({ engine, auth: createDevAuth({ users }), production: false });
  const { url } = await app.start();
  const cookies = { amy: await loginCookie(url, 't1:amy'), zoe: await loginCookie(url, 't2:zoe') };
  const bot = engine.agent('bot', { tenant: 't1' });
  return {
    url,
    bot,
    human: engine.human('bob', { tenant: 't1' }),
    read: async (who = 'amy') => (await (await fetch(`${url}/api/lessons`, { headers: { Cookie: cookies[who] } })).json()).board,
    async decide(id, body, { who = 'amy', origin = url } = {}) {
      const headers = { Origin: origin, 'Content-Type': 'application/json', ...(cookies[who] ? { Cookie: cookies[who] } : {}) };
      const res = await fetch(`${url}/api/lessons/${id}/decide`, { method: 'POST', headers, body: JSON.stringify(body) });
      return { status: res.status, ...(await res.json()) };
    },
    propose: async (text) => (await bot.call('lesson.record', { entity: 'order/1', text })).lesson.lesson,
    seen: async () => (await bot.call('state.context', { entity: 'order/1' })).lessons.map((lesson) => lesson.lesson),
    async close() {
      await app.close();
      await engine.close();
      await rm(dir, REMOVE);
    },
  };
}

test('lessons API enforces auth, origin, tenant isolation, and input validation', async () => {
  const at = await openLessons();
  try {
    const id = await at.propose('Rush orders can be submitted first');
    assert.equal((await fetch(`${at.url}/api/lessons`)).status, 401);
    const page = await fetch(`${at.url}/lessons`, { redirect: 'manual' });
    assert.deepEqual([page.status, page.headers.get('location')], [302, '/auth/login?next=%2Flessons']);

    const approve = { decision: 'approve', status: 'proposed' };
    assert.equal((await at.decide(id, approve, { who: 'nobody' })).status, 401);
    assert.equal((await at.decide(id, approve, { origin: 'http://evil.example' })).code, 'E_ORIGIN');
    const other = await at.decide(id, approve, { who: 'zoe' });
    assert.deepEqual([other.status, other.board.proposed, await at.read('zoe')], [409, [], other.board]);
    for (const bad of [{}, { decision: 'approve' }, { ...approve, decision: 'delete' }, { ...approve, status: 'archived' }, [approve]]) {
      assert.deepEqual([(await at.decide(id, bad)).code], ['E_INPUT'], JSON.stringify(bad));
    }
    assert.deepEqual([await at.seen(), (await at.read()).proposed.map((one) => one.lesson)], [[], [id]]);
  } finally {
    await at.close();
  }
});

test('lessons API: approving makes a lesson visible to agents and archiving hides it', async () => {
  const at = await openLessons();
  try {
    const id = await at.propose('Check inventory first');
    assert.deepEqual(await at.seen(), []);
    const approved = await at.decide(id, { decision: 'approve', status: 'proposed' });
    assert.deepEqual([approved.status, approved.outcome.tone, approved.board.proposed, await at.seen()], [200, 'success', [], [id]]);
    assert.equal((await at.decide(id, { decision: 'approve', status: 'proposed' })).status, 409);
    const archived = await at.decide(id, { decision: 'archive', status: 'active' });
    assert.deepEqual([archived.status, archived.board.policies, await at.seen()], [200, [], []]);
    assert.match(archived.outcome.message, /Archived/);
    assert.equal((await at.decide(id, { decision: 'archive', status: 'active' })).status, 409);
  } finally {
    await at.close();
  }
});

test('lessons API: archiving with stale proposed status does not overwrite another human approval', async () => {
  const at = await openLessons();
  try {
    const id = await at.propose('Check inventory first');
    await at.human.call('lesson.decide', { lesson: id, decision: 'approve' });
    const late = await at.decide(id, { decision: 'archive', status: 'proposed' });
    assert.deepEqual([late.status, late.code, late.outcome], [409, 'E_STATE', undefined]);
    assert.deepEqual([late.board.policies[0].lessons.map((one) => one.lesson), await at.seen()], [[id], [id]]);
  } finally {
    await at.close();
  }
});

test('lessons API: seen flags match engine state.context exactly and warn when full', async () => {
  const at = await openLessons();
  try {
    for (let i = 0; i < 20; i += 1) await at.human.call('lesson.record', { entity: 'order/1', text: `Lesson ${i}` });
    const id = await at.propose('Lesson 21');
    assert.equal((await at.read()).proposed[0].activeCount, 20);
    const full = await at.decide(id, { decision: 'approve', status: 'proposed' });
    assert.deepEqual([full.status, full.outcome.tone], [200, 'warning']);
    assert.match(full.outcome.message, /agents cannot see it yet/);
    const { lessons } = full.board.policies[0];
    assert.deepEqual([lessons.length, lessons.filter((one) => one.seen).map((one) => one.lesson)], [21, await at.seen()]);
    const freed = await at.decide(lessons[0].lesson, { decision: 'archive', status: 'active' });
    assert.ok(freed.board.policies[0].lessons.every((one) => one.seen));
    assert.ok((await at.seen()).includes(id));
  } finally {
    await at.close();
  }
});
