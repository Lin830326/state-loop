import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { startStateKernelInspector } from '../src/inspector/inspector-server.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { SqliteStateDriver } from '../src/kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../src/kernel/store.ts';

const ACTOR: ActorContext = {
  userId: 'tester',
  tenantId: 'local',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
  rlsScope: {},
};

function rawHttpRequest(opts: {
  port: number;
  path: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: opts.port,
        path: opts.path,
        method: opts.method ?? 'GET',
        headers: opts.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () =>
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );
    req.on('error', rejectPromise);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

test('StateKernel Inspector UI: Host DNS rebinding defense, CSRF protection, Overview Diff, and 1-second Undo', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-inspector-'));
  const dbPath = join(dir, 'kernel.sqlite');
  const store = new SqliteKernelStore(dbPath);
  const driver = new SqliteStateDriver({
    domain: 'inspector-demo',
    store,
    initialState: { budget: 1000, status: 'draft' },
  });
  const kernel = new StateKernel({
    driver,
    store,
    governanceMode: 'direct_tx',
    crystallizationMode: 'suggest',
    runtimeLimits: { fallbackMode: 'vm_isolated_fallback' },
  });

  await kernel.evolveState({
    actor: ACTOR,
    goal: 'raise_budget',
    transformCode: '(s) => ({ ...s, budget: 2500, status: "active" })',
  });
  kernel.recordLesson({
    actor: ACTOR,
    guidance: 'Always validate amount before commit.',
    triggerCodes: ['E_BUDGET'],
  });
  kernel.close();

  const inspector = await startStateKernelInspector({ dbPath, port: 0 });
  try {
    const cookie = await login(inspector);

    // 1. Spoofed Host header for DNS rebinding must return 403
    const rebind = await rawHttpRequest({
      port: inspector.port,
      path: '/api/overview',
      headers: { Host: 'evil-rebind.example:4320' },
    });
    assert.equal(rebind.statusCode, 403);

    // 2. HTML homepage loads cleanly
    const htmlRes = await fetch(`${inspector.url}/`, { headers: { cookie } });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('State-Loop Inspector'));
    assert.ok(html.includes('1-Second Undo'));

    // 3. /api/overview returns accurate version, Diff, transactions, and VeteranLessons
    const ovRes = await fetch(`${inspector.url}/api/overview`, { headers: { cookie } });
    assert.equal(ovRes.status, 200);
    const ov = (await ovRes.json()) as {
      ok: boolean;
      domain: string;
      currentVersion: number;
      latestState: { budget: number; status: string };
      latestDiff: Array<{ key: string; status: string }>;
      lessons: unknown[];
    };
    assert.equal(ov.ok, true);
    assert.equal(ov.domain, 'inspector-demo');
    assert.equal(ov.currentVersion, 1);
    assert.equal(ov.latestState.budget, 2500);
    assert.equal(ov.lessons.length, 1);
    assert.ok(ov.latestDiff.some((d) => d.key === 'budget' && d.status === 'changed'));

    // 4. Calling /api/undo with missing or invalid CSRF token must return 403
    const noCsrf = await fetch(`${inspector.url}/api/undo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', cookie },
      body: JSON.stringify({ domain: 'inspector-demo' }),
    });
    assert.equal(noCsrf.status, 403);

    // 5. Valid CSRF token executes 1-second Undo restoring v0 state
    const undoOk = await fetch(`${inspector.url}/api/undo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-SL-CSRF-Token': inspector.csrfToken,
        cookie,
      },
      body: JSON.stringify({ domain: 'inspector-demo', reason: 'test undo', expectedVersion: 1 }),
    });
    assert.equal(undoOk.status, 200);
    const undoData = (await undoOk.json()) as {
      ok: boolean;
      currentVersion: number;
      restoredState: { budget: number };
    };
    assert.equal(undoData.ok, true);
    // Monotonic rollback: restoring v0 from v1 advances to v2 (never reuses old version numbers)
    assert.equal(undoData.currentVersion, 2);
    assert.equal(undoData.restoredState.budget, 1000);
  } finally {
    await inspector.stop();
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

// ---------------------------------------------------------------------------
// 0.10.0: launch secret, approver identity, decision allowlist, Undo version lock, request body errors
// ---------------------------------------------------------------------------

type Handle = Awaited<ReturnType<typeof startStateKernelInspector>>;

/** Exchange launchUrl for session cookie (same as browser first load) */
async function login(inspector: Handle): Promise<string> {
  const res = await fetch(inspector.launchUrl ?? inspector.url, { redirect: 'manual' });
  await res.arrayBuffer();
  return (res.headers.get('set-cookie') ?? '').split(';')[0]!;
}

async function withInspector(
  options: { approverId?: string },
  run: (ctx: {
    inspector: Handle;
    dbPath: string;
    txId: string;
    cookie: string;
    post: (path: string, body: unknown) => Promise<{ status: number; data: Record<string, unknown>; text: string }>;
    staged: () => { status: string; approval?: { approvedBy: string } };
    decide: (body: Record<string, unknown>) => Promise<{ status: number; data: Record<string, unknown> }>;
    rebase: () => Promise<unknown>;
  }) => Promise<void>,
): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'sl-insp-'));
  const dbPath = join(dir, 'kernel.sqlite');
  const store = new SqliteKernelStore(dbPath);
  const driver = new SqliteStateDriver({ domain: 'gate', store, initialState: { n: 0 } });
  const direct = new StateKernel({ driver, store, governanceMode: 'direct_tx' });
  await direct.evolveState({ actor: ACTOR, goal: 'one', transformCode: '(s) => ({ n: 1 })' });
  const gated = new StateKernel({ driver, store, governanceMode: 'approval_gate' });
  const { txId } = await gated.evolveState({ actor: ACTOR, goal: 'two', transformCode: '(s) => ({ n: 2 })' });
  const inspector = await startStateKernelInspector({ dbPath, port: 0, ...options });
  try {
    const cookie = await login(inspector);
    const post = async (path: string, body: unknown) => {
      const res = await fetch(`${inspector.url}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-SL-CSRF-Token': inspector.csrfToken, cookie },
        body: typeof body === 'string' ? body : JSON.stringify(body),
      });
      const text = await res.text();
      return { status: res.status, data: JSON.parse(text) as Record<string, unknown>, text };
    };
    await run({
      inspector,
      dbPath,
      txId,
      cookie,
      staged: () => store.loadTransactionById(txId) as ReturnType<Parameters<typeof run>[0]['staged']>,
      post,
      // Same as page: read currently displayed version before approving
      async decide(body) {
        const overview = await (await fetch(`${inspector.url}/api/overview`, { headers: { cookie } })).json() as {
          transactions: Array<{ txId: string; revision?: string }>;
        };
        const expectedRevision = overview.transactions.find((t) => t.txId === txId)?.revision;
        return post('/api/approve', { txId, expectedRevision, ...body });
      },
      rebase: () => gated.rebaseTransaction(txId, ACTOR),
    });
  } finally {
    await inspector.stop();
    store.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

test('Inspector: local process without launch secret cannot read any data or CSRF token', async () => {
  await withInspector({ approverId: 'boss' }, async ({ inspector, cookie, txId }) => {
    const token = new URL(inspector.launchUrl ?? inspector.url).searchParams.get('token') ?? '';
    const wrong = `${cookie.split('=')[0]}=${'0'.repeat(48)}`;
    for (const headers of [{}, { cookie: wrong }] as Array<Record<string, string>>) {
      for (const [method, path] of [['GET', '/'], ['GET', '/api/overview'], ['GET', `/?token=${'0'.repeat(48)}`], ['GET', '/nope'], ['POST', '/api/undo'], ['POST', '/api/approve']]) {
        const res = await fetch(`${inspector.url}${path}`, {
          method,
          headers: { ...headers, 'X-SL-CSRF-Token': inspector.csrfToken },
          ...(method === 'POST' ? { body: JSON.stringify({ txId, decision: 'approve', expectedVersion: 1 }) } : {}),
          redirect: 'manual',
        });
        const text = await res.text();
        assert.equal(res.status, 401, `${method} ${path}`);
        assert.equal(text.includes(inspector.csrfToken), false);
        assert.equal(text.includes('gate'), false);
        assert.equal(res.headers.get('set-cookie'), null);
      }
    }
    assert.ok(token.length >= 32);
    assert.equal(inspector.url.includes(token), false);
    const first = await fetch(inspector.launchUrl, { redirect: 'manual' });
    assert.equal(first.status, 302);
    assert.equal(first.headers.get('location'), '/');
    const setCookie = first.headers.get('set-cookie') ?? '';
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);
    const page = await fetch(`${inspector.url}/`, { headers: { cookie } });
    assert.equal(page.status, 200);
    assert.ok((await page.text()).includes(inspector.csrfToken));
    assert.equal((await fetch(`${inspector.url}/api/overview`, { headers: { cookie } })).status, 200);
  });
});

test('Inspector /api/approve: decision accepts only approve/reject, and approver comes strictly from server config', async () => {
  await withInspector({ approverId: 'boss' }, async ({ decide, staged }) => {
    for (const decision of [undefined, 'rejekt', 'Approve', ' approve', 'deny', '', true, ['approve'], null]) {
      const res = await decide({ decision });
      assert.equal(res.status, 400, `decision=${JSON.stringify(decision)}`);
      assert.equal(staged().status, 'staged');
      assert.equal(staged().approval, undefined);
    }
    const ok = await decide({ decision: 'approve', approvedBy: 'someone-else' });
    assert.equal(ok.status, 200);
    assert.equal(staged().approval?.approvedBy, 'boss');
  });
  await withInspector({ approverId: 'boss' }, async ({ decide, staged }) => {
    assert.equal((await decide({ decision: 'reject' })).status, 200);
    assert.equal(staged().status, 'rejected');
  });
});

test('Inspector /api/approve: rejects when approver is unconfigured or matches initiator', async () => {
  for (const [options, code] of [[{}, 'E_APPROVER_NOT_CONFIGURED'], [{ approverId: 'tester' }, 'E_SELF_APPROVAL']] as const) {
    await withInspector(options, async ({ decide, staged }) => {
      for (const decision of ['approve', 'reject']) {
        const res = await decide({ decision, approvedBy: 'boss' });
        assert.equal(res.status, 403, JSON.stringify(res.data));
        assert.equal(res.data.error, code);
        assert.equal(staged().status, 'staged');
        assert.equal(staged().approval, undefined);
      }
    });
  }
});

test('Inspector /api/approve: requires displayed version; approving stale screen after rebase is rejected', async () => {
  await withInspector({ approverId: 'boss' }, async ({ inspector, cookie, post, txId, rebase, staged }) => {
    for (const expectedRevision of [undefined, '', 1, null]) {
      const res = await post('/api/approve', { txId, decision: 'approve', expectedRevision });
      assert.deepEqual([res.status, res.data.error], [400, 'E_EXPECTED_REVISION_REQUIRED']);
    }
    const page = await openPage(inspector, cookie);
    await rebase();
    await page.buttons('Approve')[0]!.listeners.get('click')!();
    assert.equal(staged().approval, undefined);
    assert.match(page.rows(), /changed after you opened it/);
    await page.buttons('Approve')[0]!.listeners.get('click')!();
    assert.equal(staged().approval?.approvedBy, 'boss', 'refreshed content can be approved');
  });
});

test('Inspector /api/undo: requires displayed version and returns 409 on version mismatch', async () => {
  await withInspector({}, async ({ post, inspector, cookie }) => {
    for (const bad of [{}, { expectedVersion: '1' }, { expectedVersion: 1.5 }, { expectedVersion: -1 }]) {
      const res = await post('/api/undo', { domain: 'gate', ...bad });
      assert.equal(res.status, 400, JSON.stringify(bad));
      assert.equal(res.data.error, 'E_EXPECTED_VERSION_REQUIRED');
    }
    const stale = await post('/api/undo', { domain: 'gate', expectedVersion: 0 });
    assert.equal(stale.status, 409);
    assert.equal(stale.data.error, 'E_STALE_WORKSPACE_VERSION');
    assert.equal(stale.data.currentVersion, 1);

    // Run page script in fake DOM to verify Undo button submits the displayed version
    const html = await (await fetch(`${inspector.url}/`, { headers: { cookie } })).text();
    const script = /<script>([\s\S]*)<\/script>/.exec(html)![1]!;
    const elements = new Map<string, Record<string, unknown>>();
    const listeners = new Map<string, () => Promise<void>>();
    const element = (id: string): Record<string, unknown> => {
      let el = elements.get(id);
      if (!el) {
        el = {
          style: {},
          children: [],
          appendChild() {},
          setAttribute() {},
          addEventListener: (_type: string, fn: () => Promise<void>) => listeners.set(id, fn),
        };
        elements.set(id, el);
      }
      return el;
    };
    const sent: Array<{ expectedVersion?: number; domain?: string }> = [];
    runInNewContext(script, {
      document: { getElementById: element, createElement: () => element(`new-${elements.size}`) },
      setTimeout,
      clearTimeout,
      fetch: async (path: string, init?: { body?: string }) => {
        if (init?.body) sent.push(JSON.parse(init.body) as { expectedVersion?: number });
        return fetch(`${inspector.url}${path}`, {
          ...(init ?? {}),
          headers: { ...((init as { headers?: Record<string, string> })?.headers ?? {}), cookie },
        });
      },
    });
    const end = Date.now() + 5000;
    while (element('kpiVersion').textContent !== 'v1' && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
    await listeners.get('undoBtn')!();
    assert.equal(sent[0]?.expectedVersion, 1);
    assert.equal(sent[0]?.domain, 'gate');
    assert.equal(element('kpiVersion').textContent, 'v2');
    assert.equal((await post('/api/undo', { domain: 'gate', expectedVersion: 1 })).status, 409);
  });
});

test('Inspector: returns 400 on malformed JSON and 413 on oversized body without echoing body', async () => {
  await withInspector({ approverId: 'boss' }, async ({ post }) => {
    for (const path of ['/api/approve', '/api/undo']) {
      for (const body of ['{"secret-marker', 'secret-marker', '["secret-marker"]']) {
        const res = await post(path, body);
        assert.equal(res.status, 400, `${path} ${body}`);
        assert.equal(res.text.includes('secret'), false);
      }
      const big = await post(path, JSON.stringify({ pad: 'secret-marker'.repeat(100000) }));
      assert.equal(big.status, 413);
      assert.equal(big.text.includes('secret'), false);
    }
  });
});

test('state-loop ui: prints launchUrl containing secret and supports --approver', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-insp-cli-'));
  const cli = join(import.meta.dirname, '..', 'src', 'cli.ts');
  const child = spawn(
    process.execPath,
    ['--no-warnings', cli, 'ui', '--db', join(dir, 'k.sqlite'), '--port', '0', '--approver', 'boss'],
    { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
  );
  const exited = new Promise<void>((done) => child.once('close', () => done()));
  try {
    let out = '';
    child.stdout.on('data', (c: Buffer) => (out += c.toString('utf8')));
    const end = Date.now() + 8000;
    while (!out.includes('Ctrl+C') && Date.now() < end) await new Promise((r) => setTimeout(r, 25));
    const url = /http:\/\/\S+/.exec(out)![0];
    assert.match(url, /\/\?token=[0-9a-f]{32,}$/);
    assert.match(out, /Approver: boss/);
    assert.equal((await fetch(url, { redirect: 'manual' })).status, 302);
  } finally {
    child.kill();
    await exited;
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

// ---------------------------------------------------------------------------
// In-page Approve / Reject
// ---------------------------------------------------------------------------

interface FakeElement {
  [key: string]: unknown;
  tag: string;
  children: FakeElement[];
  listeners: Map<string, () => unknown>;
  textContent: string;
  innerHTML: string;
  disabled?: boolean;
}

function fakeElement(tag: string): FakeElement {
  let html = '';
  const el: FakeElement = {
    tag,
    style: {},
    children: [],
    listeners: new Map(),
    textContent: '',
    get innerHTML() {
      return html;
    },
    set innerHTML(value: string) {
      html = value;
      el.children.length = 0;
    },
    appendChild(child: FakeElement) {
      el.children.push(child);
    },
    setAttribute() {},
    addEventListener(type: string, fn: () => unknown) {
      el.listeners.set(type, fn);
    },
  };
  return el;
}

const walk = (el: FakeElement): FakeElement[] => [el, ...el.children.flatMap(walk)];

async function until(check: () => boolean): Promise<void> {
  const end = Date.now() + 5000;
  while (!check()) {
    assert.ok(Date.now() < end, 'page did not reach expected state');
    await new Promise((r) => setTimeout(r, 10));
  }
}

/** Run Inspector page script in fake DOM; approveGate pauses the request mid-flight */
async function openPage(inspector: Handle, cookie: string) {
  const html = await (await fetch(`${inspector.url}/`, { headers: { cookie } })).text();
  const script = /<script>([\s\S]*)<\/script>/.exec(html)![1]!;
  const elements = new Map<string, FakeElement>();
  const byId = (id: string): FakeElement => {
    let el = elements.get(id);
    if (!el) elements.set(id, (el = fakeElement(id)));
    return el;
  };
  const page = {
    byId,
    sent: [] as Array<{ path: string; headers: Record<string, string>; body: string }>,
    confirms: [] as string[],
    answer: true,
    approveGate: undefined as Promise<void> | undefined,
    buttons: (label?: string) =>
      walk(byId('txList')).filter((el) => el.tag === 'button' && (label === undefined || el.textContent === label)),
    rows: () => walk(byId('txList')).map((el) => el.innerHTML + el.textContent).join('\n'),
  };
  runInNewContext(script, {
    document: { getElementById: byId, createElement: fakeElement },
    confirm: (message: string) => {
      page.confirms.push(message);
      return page.answer;
    },
    setTimeout,
    clearTimeout,
    fetch: async (path: string, init?: { body?: string; headers?: Record<string, string> }) => {
      if (init?.body) page.sent.push({ path, headers: { ...init.headers }, body: init.body });
      if (path === '/api/approve') await page.approveGate;
      return fetch(`${inspector.url}${path}`, { ...(init ?? {}), headers: { ...(init?.headers ?? {}), cookie } });
    },
  });
  await until(() => byId('kpiVersion').textContent === 'v1');
  return page;
}

test('Inspector page: shows goal and diff before approval, then submits txId, decision, and displayed version', async () => {
  await withInspector({ approverId: 'boss' }, async ({ inspector, cookie, txId, staged }) => {
    const page = await openPage(inspector, cookie);
    assert.match(page.rows(), /two/);
    assert.match(page.rows(), /n: 1 → 2/);
    assert.equal(page.buttons('Approve').length, 1);
    assert.equal(page.buttons('Reject').length, 1);

    page.answer = false;
    await page.buttons('Approve')[0]!.listeners.get('click')!();
    assert.equal(page.sent.length, 0);
    assert.match(page.confirms[0]!, /two/);

    page.answer = true;
    let release!: () => void;
    page.approveGate = new Promise<void>((done) => (release = done));
    const [approve, reject] = [page.buttons('Approve')[0]!, page.buttons('Reject')[0]!];
    const running = approve.listeners.get('click')!() as Promise<void>;
    assert.equal(approve.disabled, true);
    assert.equal(reject.disabled, true);
    await reject.listeners.get('click')!();
    release();
    await running;

    assert.equal(page.sent.length, 1);
    assert.equal(page.sent[0]!.path, '/api/approve');
    const { expectedRevision, ...sent } = JSON.parse(page.sent[0]!.body) as Record<string, unknown>;
    assert.deepEqual(sent, { txId, decision: 'approve' });
    assert.match(String(expectedRevision), /^[0-9a-f]{32}$/);
    assert.equal(page.sent[0]!.headers['X-SL-CSRF-Token'], inspector.csrfToken);
    assert.equal(staged().approval?.approvedBy, 'boss');
    await until(() => /Approved by boss/.test(page.rows()));
    assert.equal(page.buttons('Approve').length, 0);

    await page.buttons('Reject')[0]!.listeners.get('click')!();
    assert.equal((JSON.parse(page.sent[1]!.body) as { decision: string }).decision, 'reject');
    assert.equal(staged().status, 'rejected');
    assert.equal(page.buttons().length, 0);
  });
});

test('Inspector page: hides buttons when approver is unset; displays server rejection error', async () => {
  await withInspector({}, async ({ inspector, cookie }) => {
    const page = await openPage(inspector, cookie);
    assert.equal(page.buttons().length, 0);
    assert.match(page.rows(), /--approver/);
  });
  await withInspector({ approverId: 'tester' }, async ({ inspector, cookie, staged }) => {
    const page = await openPage(inspector, cookie);
    await page.buttons('Approve')[0]!.listeners.get('click')!();
    assert.match(page.byId('toast').textContent, /cannot decide on it/);
    assert.match(page.rows(), /cannot decide on it/);
    assert.equal(page.buttons('Approve')[0]!.disabled, false);
    assert.equal(staged().status, 'staged');
  });
});
