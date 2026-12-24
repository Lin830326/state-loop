import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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

test('StateKernel Inspector UI：Host 防 DNS Rebinding、CSRF 保護、Overview Diff 與 1 秒 Undo', async () => {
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
    // 1. 偽造 Host 標頭防 DNS Rebinding 必回 403
    const rebind = await rawHttpRequest({
      port: inspector.port,
      path: '/api/overview',
      headers: { Host: 'evil-rebind.example:4320' },
    });
    assert.equal(rebind.statusCode, 403);

    // 2. HTML 主頁可正常載入
    const htmlRes = await fetch(`${inspector.url}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('State-Loop Inspector'));
    assert.ok(html.includes('1-Second Undo'));

    // 3. /api/overview 回傳正確版本、Diff、交易與 VeteranLessons
    const ovRes = await fetch(`${inspector.url}/api/overview`);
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

    // 4. 缺少或錯誤 CSRF Token 呼叫 /api/undo 必回 403
    const noCsrf = await fetch(`${inspector.url}/api/undo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'inspector-demo' }),
    });
    assert.equal(noCsrf.status, 403);

    // 5. 合法 CSRF Token 執行 1 秒 Undo 成功還原至 v0
    const undoOk = await fetch(`${inspector.url}/api/undo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-SL-CSRF-Token': inspector.csrfToken,
      },
      body: JSON.stringify({ domain: 'inspector-demo', reason: 'test undo' }),
    });
    assert.equal(undoOk.status, 200);
    const undoData = (await undoOk.json()) as {
      ok: boolean;
      currentVersion: number;
      restoredState: { budget: number };
    };
    assert.equal(undoData.ok, true);
    // 單調遞增回滾：v1 還原 v0 狀態後推進為 v2（絕不重用舊版本號）
    assert.equal(undoData.currentVersion, 2);
    assert.equal(undoData.restoredState.budget, 1000);
  } finally {
    await inspector.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
