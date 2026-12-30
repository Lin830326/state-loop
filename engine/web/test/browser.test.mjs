// End-to-end headless browser tests using Node 22+ native WebSocket over Chrome DevTools Protocol (CDP).
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Engine } from '../../sdk/node/index.mjs';
import { createDevAuth } from '../auth-dev.mjs';
import { createApprovalServer } from '../server.mjs';

/** Retries directory removal on Windows where exited browser/engine processes briefly hold locks. */
const REMOVE = { recursive: true, force: true, maxRetries: 20, retryDelay: 50 };

function findBrowser() {
  const candidates = process.platform === 'win32'
    ? [
        'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
        'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      ]
    : process.platform === 'darwin'
      ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge']
      : ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge'];
  return candidates.find((p) => existsSync(p)) || null;
}

class CdpBrowser {
  constructor(child, userDataDir, ws) {
    this.child = child;
    this.userDataDir = userDataDir;
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
  }

  static async launch(executablePath, extraArgs = []) {
    const userDataDir = mkdtempSync(join(tmpdir(), 'sl-cdp-profile-'));
    const child = spawn(
      executablePath,
      [
        '--headless=new',
        '--disable-gpu',
        '--disable-crash-reporter',
        '--no-first-run',
        '--no-default-browser-check',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        ...extraArgs,
        'about:blank',
      ],
      { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true },
    );

    const wsUrl = await new Promise((resolve, reject) => {
      let errText = '';
      const timer = setTimeout(() => reject(new Error(`Browser launch timed out: ${errText}`)), 15_000);
      child.stderr.setEncoding('utf8').on('data', (chunk) => {
        errText += chunk;
        const match = errText.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (match) {
          clearTimeout(timer);
          resolve(match[1]);
        }
      });
      child.once('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Browser exited early (${code}): ${errText}`));
      });
    });

    const port = new URL(wsUrl).port;
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const pageTarget = targets.find((t) => t.type === 'page') ?? targets[0];
    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', reject, { once: true });
    });

    const browser = new CdpBrowser(child, userDataDir, ws);
    await browser.send('Page.enable');
    await browser.send('Runtime.enable');
    await browser.setViewport(1280, 800);
    return browser;
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async setViewport(width, height) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: width <= 480,
    });
  }

  async goto(url) {
    await this.send('Page.navigate', { url });
    await this.waitFor(() => `document.readyState === 'complete'`);
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression: `(async () => (${expression}))()`,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Page evaluation failed: ${res.exceptionDetails.text || res.exceptionDetails.exception?.description}`);
    }
    return res.result?.value;
  }

  async waitFor(predicateExpr, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    const expr = typeof predicateExpr === 'function' ? predicateExpr() : predicateExpr;
    while (Date.now() < deadline) {
      const ok = await this.eval(`Boolean(${expr})`);
      if (ok) return;
      await new Promise((r) => setTimeout(r, 40));
    }
    const diag = await this.eval(`({ href: window.location.href, ready: document.readyState, text: (document.body?.innerText || '').slice(0, 240) })`).catch(() => ({}));
    throw new Error(`Timed out waiting for: ${expr} (page: ${JSON.stringify(diag)})`);
  }

  async click(selector, clickCount = 1) {
    await this.waitFor(`Boolean(document.querySelector(${JSON.stringify(selector)}))`);
    const rect = await this.eval(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)});
      node.scrollIntoView({ block: 'center', inline: 'center' });
      const r = node.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2, disabled: Boolean(node.disabled) };
    })()`);
    assert.equal(rect.disabled, false, `Button is disabled: ${selector}`);
    for (const type of ['mousePressed', 'mouseReleased']) {
      await this.send('Input.dispatchMouseEvent', { type, x: rect.x, y: rect.y, button: 'left', clickCount });
    }
  }

  async fill(selector, text) {
    await this.eval(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)});
      node.focus();
      node.value = ${JSON.stringify(text)};
      node.dispatchEvent(new Event('input', { bubbles: true }));
      node.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
  }

  async pressKey(key, code, windowsVirtualKeyCode) {
    await this.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, windowsVirtualKeyCode });
    if (key === 'Enter') {
      await this.send('Input.dispatchKeyEvent', { type: 'char', text: '\r', unmodifiedText: '\r', key, code, windowsVirtualKeyCode });
    }
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode });
  }

  async close() {
    await Promise.race([
      this.send('Browser.close').catch(() => {}),
      new Promise((r) => setTimeout(r, 1000)),
    ]);
    try { this.ws.close(); } catch {}
    const exited = this.child.exitCode !== null
      ? Promise.resolve()
      : new Promise((r) => this.child.once('exit', r));
    await Promise.race([exited, new Promise((r) => setTimeout(r, 1500))]);
    if (this.child.exitCode === null) {
      if (process.platform === 'win32' && this.child.pid) {
        try { execFileSync('taskkill', ['/F', '/T', '/PID', String(this.child.pid)], { stdio: 'ignore' }); } catch {}
      } else {
        this.child.kill('SIGKILL');
      }
      await Promise.race([exited, new Promise((r) => setTimeout(r, 2000))]);
    }
    await rm(this.userDataDir, REMOVE);
  }
}

const BROWSER_PATH = findBrowser();

test('browser E2E: login, approve/return/reject, multi-stage, content conflict, stale, XSS, 4 source modes, 375px keyboard flow', { skip: !BROWSER_PATH && 'Chrome/Edge not found' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-e2e-'));
  const db = join(dir, 'ledger.db');
  const config = join(dir, 'config.json');
  writeFileSync(
    config,
    JSON.stringify({
      policies: [
        { entity: 'order/*', execution: 'engine', approval: { count: 1 } },
        {
          entity: 'staged/*',
          execution: 'engine',
          approval: {
            stages: [
              { name: 'Manager', people: ['amy'] },
              { name: 'Finance', roles: ['finance'] },
            ],
          },
        },
        { entity: 'ext/*', execution: 'worker', hostChecks: ['erp'], approval: { count: 1 }, undo: { mode: 'compensate', approval: { count: 1 } } },
        { entity: 'ext-none/*', execution: 'worker', approval: { count: 1 } },
      ],
    }),
  );

  const users = [
    { id: 'amy', tenant: 't1', roles: ['manager'] },
    { id: 'bob', tenant: 't1', roles: ['finance'] },
    { id: 'eve', tenant: 't1', roles: [] },
  ];

  const engine = new Engine({ db, config });
  const app = createApprovalServer({
    engine,
    auth: createDevAuth({ users }),
    host: '127.0.0.1',
    port: 0,
    production: false,
  });
  const browser = await CdpBrowser.launch(BROWSER_PATH);

  async function loginAs(url, accountKey) {
    await browser.goto(`${url}/auth/login`);
    await browser.waitFor(`Boolean(document.querySelector('#account'))`);
    await browser.fill('#account', accountKey);
    await browser.click('button[type="submit"]');
    await browser.waitFor(`window.location.pathname === '/' && document.querySelector('#user-badge')?.textContent !== 'Loading'`);
  }

  async function logout() {
    await browser.click('#logout-btn');
    await browser.waitFor(`window.location.pathname === '/auth/login'`);
  }

  try {
    const { url } = await app.start();
    const bot = engine.agent('bot', { tenant: 't1' });
    const svc = engine.service('erp-sync', { tenant: 't1' });
    const amy = engine.human('amy', { tenant: 't1', roles: ['manager'] });
    const bob = engine.human('bob', { tenant: 't1', roles: ['finance'] });

    // Scenario 1: approve, return, reject
    const cApprove = (await bot.call('change.propose', {
      entity: 'order/approve', key: 'k-app', baseVersion: '0', after: { inline: { total: 1200 } }, summary: 'Approve purchase',
    })).change;
    const cReturn = (await bot.call('change.propose', {
      entity: 'order/return', key: 'k-ret', baseVersion: '0', after: { inline: { total: 3400 } }, summary: 'Return this',
    })).change;
    const cReject = (await bot.call('change.propose', {
      entity: 'order/reject', key: 'k-rej', baseVersion: '0', after: { inline: { total: 9999 } }, summary: 'Reject this',
    })).change;

    await loginAs(url, 't1:amy');
    await browser.waitFor(`document.querySelectorAll('.queue-item').length === 3`);

    await browser.click(`.queue-item[data-change-id="${cApprove.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cApprove.change)}`);
    await browser.click('#btn-approve');
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Approved and committed')`);
    const readAfterApprove = await bot.call('state.read', { entity: 'order/approve' });
    assert.deepEqual(readAfterApprove.content, { total: 1200 });
    assert.equal(readAfterApprove.version, '1');

    await browser.click(`.queue-item[data-change-id="${cReturn.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cReturn.change)}`);
    await browser.click('#btn-return');
    await browser.waitFor(`document.querySelector('#decision-alert')?.textContent.includes('reason is required')`);
    await browser.fill('#decision-reason', 'Please add line item details');
    await browser.click('#btn-return');
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Returned for revision')`);
    assert.equal((await bot.call('change.get', { change: cReturn.change })).change.state, 'draft');

    await browser.click(`.queue-item[data-change-id="${cReject.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cReject.change)}`);
    await browser.fill('#decision-reason', 'Exceeds annual budget');
    await browser.click('#btn-reject');
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Rejected')`);
    assert.equal((await bot.call('change.get', { change: cReject.change })).change.state, 'rejected');

    // Scenario 2: two-stage approval (Manager amy -> Finance bob)
    const cStaged = (await bot.call('change.propose', {
      entity: 'staged/1', key: 'k-stage', baseVersion: '0', after: { inline: { amount: 50000 } }, summary: 'Two-stage review',
    })).change;

    await logout();
    await loginAs(url, 't1:bob');
    await browser.waitFor(`document.querySelector('#queue-empty')?.hidden === false`);
    assert.equal(await browser.eval(`document.querySelectorAll('.queue-item').length`), 0);

    await logout();
    await loginAs(url, 't1:amy');
    await browser.waitFor(`Boolean(document.querySelector('.queue-item[data-change-id="${cStaged.change}"]'))`);
    await browser.click(`.queue-item[data-change-id="${cStaged.change}"]`);
    await browser.waitFor(`document.querySelector('#detail-stage-badge')?.textContent.includes('Manager')`);
    await browser.click('#btn-approve');
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Finance')`);
    assert.equal(await browser.eval(`document.querySelectorAll('.queue-item').length`), 0);

    await logout();
    await loginAs(url, 't1:bob');
    await browser.waitFor(`Boolean(document.querySelector('.queue-item[data-change-id="${cStaged.change}"]'))`);
    await browser.click(`.queue-item[data-change-id="${cStaged.change}"]`);
    await browser.waitFor(`document.querySelector('#detail-approvals')?.textContent.includes('human:amy')`);
    await browser.click('#btn-approve');
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Approved and committed')`);
    assert.deepEqual((await bot.call('state.read', { entity: 'staged/1' })).content, { amount: 50000 });

    // Scenario 3: content changed after opening -> approval fails and screen refreshes to new content
    const cMut = (await bot.call('change.propose', {
      entity: 'order/mut', key: 'k-mut', baseVersion: '0', after: { inline: { total: 100 } },
    })).change;
    await browser.click('#refresh-btn');
    await browser.waitFor(`Boolean(document.querySelector('.queue-item[data-change-id="${cMut.change}"]'))`);
    await browser.click(`.queue-item[data-change-id="${cMut.change}"]`);
    await browser.waitFor(`document.querySelector('#diff-list')?.textContent.includes('100')`);

    await amy.call('change.decide', { change: cMut.change, decision: 'return', digest: cMut.digest, reason: 'update total' });
    await bot.call('change.revise', { change: cMut.change, baseVersion: '0', after: { inline: { total: 999 } } });

    await browser.click('#btn-approve');
    await browser.waitFor(`document.querySelector('#decision-alert')?.textContent.includes('modified after you opened it')`);
    await browser.waitFor(`document.querySelector('#diff-list')?.textContent.includes('999')`);
    assert.equal((await bot.call('state.read', { entity: 'order/mut' })).version, '0');
    await amy.call('change.cancel', { change: cMut.change, reason: 'cleanup' });

    // Scenario 4: stale state reports "Not applied" instead of success
    const cRace1 = (await bot.call('change.propose', {
      entity: 'order/stale', key: 'k-s1', baseVersion: '0', after: { inline: { v: 1 } },
    })).change;
    const cRace2 = (await bot.call('change.propose', {
      entity: 'order/stale', key: 'k-s2', baseVersion: '0', after: { inline: { v: 2 } },
    })).change;

    await browser.click('#refresh-btn');
    await browser.waitFor(`Boolean(document.querySelector('.queue-item[data-change-id="${cRace2.change}"]'))`);
    await browser.click(`.queue-item[data-change-id="${cRace2.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cRace2.change)}`);

    await amy.call('change.decide', { change: cRace1.change, decision: 'approve', digest: cRace1.digest });
    await browser.click('#btn-approve');
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Not applied')`);
    const feedbackText = await browser.eval(`document.querySelector('#global-feedback').textContent`);
    assert.doesNotMatch(feedbackText, /Approved and committed/);

    // Scenario 5: already-approved change disappears after refresh
    const cOther = (await bot.call('change.propose', {
      entity: 'order/other', key: 'k-oth', baseVersion: '0', after: { inline: { v: 7 } },
    })).change;
    await browser.click('#refresh-btn');
    await browser.waitFor(`Boolean(document.querySelector('.queue-item[data-change-id="${cOther.change}"]'))`);
    await amy.call('change.decide', { change: cOther.change, decision: 'approve', digest: cOther.digest });
    await browser.click('#refresh-btn');
    await browser.waitFor(`!document.querySelector('.queue-item[data-change-id="${cOther.change}"]')`);

    // Scenario 6: XSS and bidi override payloads render literally without execution
    const cXss = (await bot.call('change.propose', {
      entity: 'order/xss',
      key: 'k-xss',
      baseVersion: '0',
      after: { inline: { payload: '<script>window.__xss=1</script>\nline2\u202ereversed' } },
      summary: '<img src=x onerror="window.__xss=2">\u202esummary',
    })).change;
    await browser.click('#refresh-btn');
    await browser.waitFor(`Boolean(document.querySelector('.queue-item[data-change-id="${cXss.change}"]'))`);
    await browser.click(`.queue-item[data-change-id="${cXss.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cXss.change)}`);
    const xssCheck = await browser.eval(`({
      executed: window.__xss ?? null,
      diffText: document.querySelector('#diff-list').textContent,
      summaryText: document.querySelector('#detail-summary').textContent,
      scriptCount: document.querySelectorAll('script').length,
    })`);
    assert.equal(xssCheck.executed, null, 'injected script must never execute');
    assert.equal(xssCheck.scriptCount, 1, 'page should only contain app.js script');
    assert.ok(xssCheck.diffText.includes('<script>window.__xss=1</script>'), xssCheck.diffText);
    assert.ok(xssCheck.diffText.includes('\\u{202e}'), xssCheck.diffText);
    assert.ok(xssCheck.summaryText.includes('\\u{202e}'), xssCheck.summaryText);
    await amy.call('change.cancel', { change: cXss.change, reason: 'cleanup' });

    // Scenario 7: all four content-source modes
    const cEng = (await bot.call('change.propose', {
      entity: 'order/approve', key: 'k-eng2', baseVersion: '1', after: { inline: { total: 1500 } },
    })).change;
    const cExtUnknown = (await bot.call('change.propose', {
      entity: 'ext-none/1', key: 'k-ext-u', baseVersion: 'v1', after: { inline: { qty: 10 } },
    })).change;
    const cExtDone = (await bot.call('change.propose', {
      entity: 'ext/1', key: 'k-ext-1', baseVersion: 'v1', after: { inline: { price: 880 } },
    })).change;
    await svc.call('change.report', {
      change: cExtDone.change, check: 'erp', digest: cExtDone.digest,
      before: { version: 'v1', content: { price: 500 } },
    });
    await amy.call('change.decide', { change: cExtDone.change, decision: 'approve', digest: cExtDone.digest });
    await svc.call('change.begin', { change: cExtDone.change, currentVersion: 'v1', leaseMs: 60_000 });
    await svc.call('change.finish', { change: cExtDone.change, fence: 1, outcome: 'done', receipt: 'ERP-777', newVersion: 'v2' });
    const cExtUndo = (await bot.call('change.undo', { change: cExtDone.change, key: 'k-ext-undo', reason: 'wrong price' })).change;
    await svc.call('change.report', { change: cExtUndo.change, check: 'erp', digest: cExtUndo.digest });
    const sha = 'b'.repeat(64);
    const cExtRef = (await bot.call('change.propose', {
      entity: 'ext-none/ref', key: 'k-ext-ref', baseVersion: 'v1', after: { ref: 'https://files.example/report.pdf', sha256: sha },
    })).change;

    await browser.click('#refresh-btn');
    await browser.waitFor(`document.querySelectorAll('.queue-item').length === 4`);

    await browser.click(`.queue-item[data-change-id="${cEng.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cEng.change)}`);
    const txtEng = await browser.eval(`document.querySelector('#diff-list').textContent`);
    assert.ok(txtEng.includes('1200') && txtEng.includes('1500'), txtEng);

    await browser.click(`.queue-item[data-change-id="${cExtUnknown.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cExtUnknown.change)}`);
    assert.match(await browser.eval(`document.querySelector('#diff-title').textContent`), /current state unknown/);

    await browser.click(`.queue-item[data-change-id="${cExtUndo.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cExtUndo.change)}`);
    const txtUndoTitle = await browser.eval(`document.querySelector('#diff-title').textContent`);
    const txtUndoDiff = await browser.eval(`document.querySelector('#diff-list').textContent`);
    assert.ok(txtUndoTitle.includes('ERP-777'), txtUndoTitle);
    assert.ok(txtUndoDiff.includes('500') && txtUndoDiff.includes('880'), txtUndoDiff);

    await browser.click(`.queue-item[data-change-id="${cExtRef.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cExtRef.change)}`);
    assert.equal(await browser.eval(`document.querySelector('#ref-box').hidden`), false);
    assert.equal(await browser.eval(`document.querySelector('#ref-location').textContent`), 'https://files.example/report.pdf');
    assert.equal(await browser.eval(`document.querySelector('#ref-sha256').textContent`), sha);

    // Scenario 8: 375px mobile geometry and keyboard-only approval
    await browser.setViewport(375, 812);
    await browser.click(`.queue-item[data-change-id="${cEng.change}"]`);
    await browser.waitFor(`document.querySelector('#fact-id')?.textContent === ${JSON.stringify(cEng.change)}`);

    const layout375 = await browser.eval(`(() => {
      const overflow = document.documentElement.scrollWidth > window.innerWidth + 1;
      const controls = ['#refresh-btn', '#logout-btn', '#btn-approve', '#btn-return', '#btn-reject'];
      const clipped = [];
      const occluded = [];
      for (const sel of controls) {
        const node = document.querySelector(sel);
        node.scrollIntoView({ block: 'center' });
        const r = node.getBoundingClientRect();
        if (r.left < -1 || r.right > window.innerWidth + 1 || r.width < 20 || r.height < 20) {
          clipped.push({ sel, r });
        }
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        if (!hit || (hit !== node && !node.contains(hit))) {
          occluded.push({ sel, hit: hit?.tagName });
        }
      }
      return { overflow, scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth, clipped, occluded };
    })()`);
    assert.equal(layout375.overflow, false, `375px horizontal overflow: ${JSON.stringify(layout375)}`);
    assert.deepEqual(layout375.clipped, [], `375px clipped controls: ${JSON.stringify(layout375.clipped)}`);
    assert.deepEqual(layout375.occluded, [], `375px occluded controls: ${JSON.stringify(layout375.occluded)}`);

    await browser.eval(`document.querySelector('#detail-panel').focus()`);
    let focusedApprove = false;
    for (let i = 0; i < 15; i += 1) {
      await browser.pressKey('Tab', 'Tab', 9);
      const activeId = await browser.eval(`document.activeElement?.id || ''`);
      if (activeId === 'btn-approve') {
        focusedApprove = true;
        break;
      }
    }
    assert.equal(focusedApprove, true, 'should reach #btn-approve using Tab');
    await browser.pressKey('Enter', 'Enter', 13);
    await browser.waitFor(`document.querySelector('#global-feedback')?.textContent.includes('Approved and committed')`);
    assert.deepEqual((await bot.call('state.read', { entity: 'order/approve' })).content, { total: 1500 });
    assert.equal((await bot.call('state.read', { entity: 'order/approve' })).version, '2');
  } finally {
    await browser.close();
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});

test('browser E2E: DNS-rebound domain cannot sign in or approve under dev auth', { skip: !BROWSER_PATH && 'Chrome/Edge not found' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-rebind-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine', approval: { people: ['amy'] } }] }));
  const engine = new Engine({ db: join(dir, 'ledger.db'), config });
  const app = createApprovalServer({ engine, auth: createDevAuth(), production: false });
  let browser;
  try {
    browser = await CdpBrowser.launch(BROWSER_PATH, ['--host-resolver-rules=MAP rebind.example 127.0.0.1']);
    const { url } = await app.start();
    const bot = engine.agent('bot', { tenant: 't1' });
    const { change } = await bot.call('change.propose', { entity: 'order/1', key: 'k1', baseVersion: '0', after: { inline: { total: 1 } } });

    await browser.goto(`http://rebind.example:${new URL(url).port}/auth/login`);
    const attack = await browser.eval(`(async () => {
      const login = await fetch('/auth/login', { method: 'POST', body: new URLSearchParams({ account: 't1:amy', next: '/api/me' }) });
      const approve = await fetch('/api/changes/${change.change}/decide', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision: 'approve', digest: '${change.digest}' }),
      });
      return { host: location.hostname, login: login.status, approve: approve.status };
    })()`);
    assert.deepEqual(attack, { host: 'rebind.example', login: 403, approve: 403 });
    assert.equal((await bot.call('change.get', { change: change.change })).change.state, 'pending');
  } finally {
    await browser?.close();
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});

test('browser E2E: lessons page approve, archive, cancel, concurrent update, and 375px keyboard flow', { skip: !BROWSER_PATH && 'Chrome/Edge not found' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-lessons-e2e-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine' }] }));
  const engine = new Engine({ db: join(dir, 'ledger.db'), config });
  const app = createApprovalServer({ engine, auth: createDevAuth(), production: false });
  let browser;
  try {
    browser = await CdpBrowser.launch(BROWSER_PATH);
    const { url } = await app.start();
    const bot = engine.agent('bot', { tenant: 't1' });
    const bob = engine.human('bob', { tenant: 't1' });
    const record = async (who, text, checks = []) => (await who.call('lesson.record', { entity: 'order/1', text, checks })).lesson.lesson;
    const status = async (id) => (await Array.fromAsync(bob.list('lesson.list'))).find((one) => one.lesson === id).status;
    const text = (selector) => browser.eval(`document.querySelector(${JSON.stringify(selector)}).textContent`);
    const open = async (id) => {
      await browser.click(`.queue-item[data-lesson="${id}"]`);
      await browser.waitFor(`document.querySelector('#fact-id').textContent === '${id}'`);
    };
    const hears = (words) => browser.waitFor(`document.querySelector('#feedback').textContent.includes('${words}')`);
    const isOpen = () => browser.eval(`document.querySelector('#archive-dialog').open`);

    const evil = '<img src=x onerror="window.hacked=1">\u202eline1\nline2';
    const [first, second, third, fourth] = [await record(bot, evil), await record(bot, 'lesson 2'), await record(bot, 'lesson 3', ['<b>follow</b>', 'total']), await record(bot, 'lesson 4')];
    const active = await record(bob, 'active lesson');

    await browser.goto(`${url}/auth/login`);
    await browser.fill('#account', 't1:amy');
    await browser.click('button[type="submit"]');
    await browser.waitFor(`document.readyState === 'complete' && document.querySelector('#user-badge')?.textContent.includes('amy')`);
    await browser.click('.topnav a[href="/lessons"]');
    await browser.waitFor(`document.querySelectorAll('.queue-item').length === 5`);

    assert.equal(await text('#fact-id'), first);
    assert.equal(await text('#detail-text'), '<img src=x onerror="window.hacked=1">\\u{202e}line1\nline2');
    assert.equal(await browser.eval(`document.querySelectorAll('.workspace img').length + (window.hacked ?? 0)`), 0);
    assert.match(await text('#warn-agent'), /Written by an agent/);
    assert.equal(await browser.eval(`document.querySelector('#warn-agent').hidden`), false);

    // Approve advances to the next item; double-clicking does not approve the next unreviewed item
    await browser.click('#btn-approve');
    await hears('Approved');
    await browser.click('#btn-approve', 2);
    assert.equal(await browser.eval(`document.querySelector('#btn-approve').disabled`), false);
    assert.deepEqual([await status(first), await status(second), await text('#fact-id')], ['active', 'proposed', second]);

    // Archive requires confirmation; Esc and Cancel both abort
    await browser.click('#btn-archive');
    assert.deepEqual([await isOpen(), await browser.eval(`document.activeElement.id`)], [true, 'archive-cancel']);
    await browser.pressKey('Escape', 'Escape', 27);
    await browser.waitFor(`!document.querySelector('#archive-dialog').open`);
    await browser.click('#btn-archive');
    await browser.click('#archive-cancel');
    assert.deepEqual([await isOpen(), await status(second)], [false, 'proposed']);
    await browser.click('#btn-archive');
    await browser.click('#archive-confirm');
    await hears('Archived');
    assert.equal(await status(second), 'archived');
    await browser.click('#btn-archive');
    await browser.pressKey('Escape', 'Escape', 27);
    await browser.waitFor(`!document.querySelector('#archive-dialog').open`);
    const sixth = await record(bot, 'lesson 6');
    await browser.click('#refresh-btn');
    await open(sixth);
    await browser.eval(`(() => {
      const [archive, cancel, confirm] = ['btn-archive', 'archive-cancel', 'archive-confirm'].map((id) => document.getElementById(id));
      archive.click(); cancel.click(); archive.click(); confirm.click();
    })()`);
    await browser.waitFor(`!document.querySelector('.queue-item[data-lesson="${sixth}"]')`);
    assert.deepEqual([await status(sixth), await text('#fact-id')], ['archived', third]);

    // Active lessons cannot be approved again
    await open(active);
    assert.deepEqual(await browser.eval(`[document.querySelector('#btn-approve').hidden, document.querySelector('#warn-agent').hidden]`), [true, true]);

    // Concurrent approval while archive dialog is open must not archive the next item
    await open(third);
    assert.deepEqual(await browser.eval(`[...document.querySelectorAll('.summary-box .lesson-checks li')].map((item) => item.textContent)`), ['<b>follow</b>', 'total']);
    await browser.click('#btn-archive');
    await bob.call('lesson.decide', { lesson: third, decision: 'approve' });
    await browser.eval(`document.querySelector('#refresh-btn').click()`);
    await browser.waitFor(`document.querySelector('#fact-id').textContent === '${fourth}'`);
    await browser.click('#archive-confirm');
    await hears('already updated');
    assert.deepEqual([await status(third), await status(fourth)], ['active', 'proposed']);

    // Stale refresh completing after a decision must not revert the UI
    const fifth = await record(bot, 'lesson 5');
    await browser.goto(`${url}/lessons`);
    await open(fifth);
    await browser.eval(`(() => {
      const real = window.fetch;
      window.fetch = async (path, options) => {
        const reply = await real(path, options);
        if (!options.method) await new Promise((go) => { window.release = go; });
        return reply;
      };
      document.querySelector('#refresh-btn').click();
    })()`);
    await browser.waitFor(`window.release`);
    await browser.click('#btn-approve');
    await hears('Approved');
    await browser.eval(`window.release()`);
    await browser.eval(`new Promise((go) => setTimeout(go, 100))`);
    assert.deepEqual([await text('#proposed-count'), await status(third)], ['1', 'active']);

    // 375px mobile keyboard-only archive flow
    await browser.setViewport(375, 812);
    await browser.goto(`${url}/lessons`);
    await browser.waitFor(`document.querySelector('#fact-id').textContent === '${fourth}'`);
    assert.deepEqual(await browser.eval(`(() => ['#refresh-btn', '.topnav a[aria-current]', '#btn-approve', '#btn-archive'].filter((selector) => {
      const node = document.querySelector(selector);
      node.scrollIntoView({ block: 'center' });
      const box = node.getBoundingClientRect();
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      return box.left < 0 || box.right > innerWidth || !node.contains(hit);
    }).concat(document.documentElement.scrollWidth > innerWidth ? ['overflow'] : []))()`), []);
    const tabTo = async (id) => {
      for (let i = 0; i < 15; i += 1) {
        if (await browser.eval(`document.activeElement.id === '${id}'`)) return;
        await browser.pressKey('Tab', 'Tab', 9);
      }
      assert.fail(`Could not reach ${id} via Tab`);
    };
    await browser.setViewport(375, 560);
    await browser.eval(`document.querySelector('.queue-item[data-lesson="${first}"]').focus()`);
    await browser.pressKey('Enter', 'Enter', 13);
    await browser.waitFor(`document.querySelector('#fact-id').textContent === '${first}'`);
    assert.ok(await browser.eval(`document.querySelector('#detail').getBoundingClientRect().top < innerHeight - 100`));
    await tabTo('btn-archive');
    await browser.pressKey('Enter', 'Enter', 13);
    await tabTo('archive-confirm');
    await browser.pressKey('Enter', 'Enter', 13);
    await hears('Archived');
    assert.deepEqual([await status(first), await status(fourth)], ['archived', 'proposed']);
  } finally {
    await browser?.close();
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});

test('browser E2E: double-clicking Approve only approves the reviewed change', { skip: !BROWSER_PATH && 'Chrome/Edge not found' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-twice-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine', approval: { people: ['amy'] } }] }));
  const engine = new Engine({ db: join(dir, 'ledger.db'), config });
  const app = createApprovalServer({ engine, auth: createDevAuth(), production: false });
  let browser;
  try {
    browser = await CdpBrowser.launch(BROWSER_PATH);
    const { url } = await app.start();
    const bot = engine.agent('bot', { tenant: 't1' });
    const propose = async (n) => (await bot.call('change.propose', { entity: `order/${n}`, key: `k${n}`, baseVersion: '0', after: { inline: { total: n } } })).change.change;
    const [first, second] = [await propose(1), await propose(2)];
    const state = async (change) => (await bot.call('change.get', { change })).change.state;
    const shows = (change) => browser.waitFor(`document.querySelector('#fact-id')?.textContent === '${change}' && !document.querySelector('#btn-approve').disabled`);

    await browser.goto(`${url}/auth/login`);
    await browser.fill('#account', 't1:amy');
    await browser.click('button[type="submit"]');
    await shows(first);
    await browser.click('#btn-approve');
    await shows(second);
    await browser.click('#btn-approve', 2);
    assert.equal(await browser.eval(`document.querySelector('#btn-approve').disabled`), false, 'second click must not submit');
    assert.deepEqual([await state(first), await state(second)], ['done', 'pending']);

    await browser.click('#btn-approve');
    await browser.waitFor(`document.querySelectorAll('.queue-item').length === 0`);
    assert.equal(await state(second), 'done');
  } finally {
    await browser?.close();
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});

test('browser E2E: Refresh reloads the open change and RTL text preserves visual order', { skip: !BROWSER_PATH && 'Chrome/Edge not found' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'approval-web-again-'));
  const config = join(dir, 'config.json');
  writeFileSync(config, JSON.stringify({ policies: [{ entity: 'order/*', execution: 'engine', approval: { people: ['amy'] } }] }));
  const engine = new Engine({ db: join(dir, 'ledger.db'), config });
  const app = createApprovalServer({ engine, auth: createDevAuth(), production: false });
  let browser;
  try {
    browser = await CdpBrowser.launch(BROWSER_PATH);
    const { url } = await app.start();
    const [bot, amy] = [engine.agent('bot', { tenant: 't1' }), engine.human('amy', { tenant: 't1' })];
    const items = (value) => ({ inline: { items: Array(201).fill(value) } });
    const { change } = await bot.call('change.propose', { entity: 'order/1', key: 'k1', baseVersion: '0', after: { inline: { total: 1 } } });
    const text = (id) => browser.eval(`document.querySelector('#${id}').textContent`);
    const revise = async (after) => {
      const { digest } = (await bot.call('change.get', { change: change.change })).change;
      await amy.call('change.decide', { change: change.change, decision: 'return', digest, reason: 'revise' });
      await bot.call('change.revise', { change: change.change, baseVersion: '0', after });
    };
    const refresh = async () => {
      await browser.eval(`performance.clearResourceTimings()`);
      await browser.click('#refresh-btn');
      await browser.waitFor(`performance.getEntriesByType('resource').some((one) => one.name.includes('/api/changes/'))`);
    };

    await browser.goto(`${url}/auth/login`);
    await browser.fill('#account', 't1:amy');
    await browser.click('button[type="submit"]');
    await browser.waitFor(`document.querySelector('#diff-list')?.textContent.includes('1')`);
    await browser.fill('#decision-reason', 'draft reason');

    // Unchanged on refresh: preserve draft reason and show no alert
    await refresh();
    assert.deepEqual([await browser.eval(`document.querySelector('#decision-reason').value`), await text('decision-alert')], ['draft reason', '']);

    // Changed on refresh: show updated content and warning while keeping draft reason
    await revise(items(7));
    await refresh();
    await browser.waitFor(`document.querySelector('#diff-list').textContent.includes('7')`);
    assert.match(await text('decision-alert'), /updated just now/);
    assert.equal(await browser.eval(`document.querySelector('#decision-reason').value`), 'draft reason');

    const disabled = () => browser.eval(`document.querySelector('#btn-approve').disabled`);
    if (await disabled()) await browser.click('#expand-all-btn');
    await refresh();
    assert.equal(await disabled(), false);

    // RTL strings stay visually ordered with surrounding numbers
    await revise({ inline: { list: ['א', 1, 'ב', 200] } });
    await refresh();
    await browser.waitFor(`document.querySelector('#diff-list').textContent.includes('200')`);
    const order = await browser.eval(`(() => {
      const node = [...document.querySelectorAll('.diff-val')].find((one) => one.textContent.includes('200')).firstChild;
      return ['א', '1', 'ב', '2'].map((ch) => {
        const range = document.createRange();
        const at = node.data.indexOf(ch);
        range.setStart(node, at);
        range.setEnd(node, at + 1);
        return range.getBoundingClientRect().left;
      });
    })()`);
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
  } finally {
    await browser?.close();
    await app.close();
    await engine.close();
    await rm(dir, REMOVE);
  }
});
