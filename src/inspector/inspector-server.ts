import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import type { ActorContext } from '../core/types.ts';
import { StateKernel } from '../kernel/kernel.ts';
import { SqliteStateDriver } from '../kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../kernel/store.ts';

// ============================================================================
// State-Loop StateKernel 專屬本地 Inspector UI（零依賴 · 純 127.0.0.1）
// 遵守架構純淨度紅線（不建立 src/server、不污染 src/kernel），直接檢視與操作
// kernel.sqlite 內之版本鏈 Diff、交易與攔截紀錄、待人工簽核草稿、CaMeL 汙點、
// VeteranLessons、0-Token 結晶統計與 1 秒 Undo 回滾。
// 安全防線：強制綁定 127.0.0.1 + Host 白名單防 DNS Rebinding + 隨機 CSRF Token。
// ============================================================================

export interface StateKernelInspectorOptions {
  dbPath: string;
  /** 指定檢視之 domain；省略時自動偵測資料庫內最新版本所屬 domain */
  domain?: string;
  /** 僅允許迴環位址（預設 127.0.0.1） */
  host?: string;
  /** 監聽埠號（0 表示隨機埠；預設 4320） */
  port?: number;
  /** 選配：覆寫 CSRF Token（測試用） */
  csrfToken?: string;
}

export interface StateKernelInspectorServer {
  readonly server: Server;
  readonly url: string;
  readonly port: number;
  readonly csrfToken: string;
  stop(): Promise<void>;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

function isAllowedHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim().toLowerCase();
  // 拆出主機名（相容 [::1]:4320 或 127.0.0.1:4320）
  let hostPart = trimmed;
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end === -1) return false;
    hostPart = trimmed.slice(0, end + 1);
  } else {
    const colon = trimmed.indexOf(':');
    hostPart = colon === -1 ? trimmed : trimmed.slice(0, colon);
  }
  return LOOPBACK_HOSTS.has(hostPart);
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += b.length;
    if (bytes > 1024 * 1024) {
      throw new Error('REQUEST_BODY_TOO_LARGE');
    }
    chunks.push(b);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('INVALID_JSON_OBJECT');
  }
  return parsed as Record<string, unknown>;
}

function discoverDomains(dbPath: string): string[] {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const seen = new Set<string>();
    for (const sql of [
      'SELECT DISTINCT domain FROM kernel_versions',
      'SELECT DISTINCT domain FROM kernel_transactions',
      'SELECT DISTINCT domain FROM kernel_lessons',
    ]) {
      try {
        const rows = db.prepare(sql).all() as Array<{ domain: string }>;
        for (const r of rows) {
          if (r.domain) seen.add(r.domain);
        }
      } catch {
        // table may not exist yet
      }
    }
    return Array.from(seen).sort();
  } finally {
    db.close();
  }
}

function computeTopLevelDiff(
  beforeObj: unknown,
  afterObj: unknown,
): Array<{ key: string; status: 'added' | 'removed' | 'changed' }> {
  const b = beforeObj && typeof beforeObj === 'object' ? (beforeObj as Record<string, unknown>) : {};
  const a = afterObj && typeof afterObj === 'object' ? (afterObj as Record<string, unknown>) : {};
  const keys = Array.from(new Set([...Object.keys(b), ...Object.keys(a)])).sort();
  const diffs: Array<{ key: string; status: 'added' | 'removed' | 'changed' }> = [];
  for (const key of keys) {
    const hasB = Object.prototype.hasOwnProperty.call(b, key);
    const hasA = Object.prototype.hasOwnProperty.call(a, key);
    if (!hasB && hasA) diffs.push({ key, status: 'added' });
    else if (hasB && !hasA) diffs.push({ key, status: 'removed' });
    else if (JSON.stringify(b[key]) !== JSON.stringify(a[key])) diffs.push({ key, status: 'changed' });
  }
  return diffs;
}

function renderInspectorHtml(csrfToken: string, initialDomain: string): string {
  const safeToken = JSON.stringify(csrfToken);
  const safeDomain = JSON.stringify(initialDomain);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>State-Loop Inspector — Transactional AI Guard</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #182032;
      --border: #263148;
      --text: #e6edf7;
      --muted: #8fa0bc;
      --ok: #10b981;
      --warn: #f59e0b;
      --err: #ef4444;
      --accent: #38bdf8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding: 14px 24px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--ok); display: inline-block; }
    .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    select, button {
      font: inherit;
      font-size: 13px;
      padding: 7px 12px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      cursor: pointer;
    }
    button.danger { background: #7f1d1d; border-color: #b91c1c; color: #fee2e2; }
    button.danger:hover { background: #991b1b; }
    button.primary { background: #0c4a6e; border-color: #0284c7; color: #e0f2fe; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 12px;
      padding: 18px 24px 6px;
      max-width: 1440px;
      margin: 0 auto;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 16px;
    }
    .kpi .label { font-size: 12px; color: var(--muted); }
    .kpi .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    main {
      display: grid;
      grid-template-columns: 1.15fr 1fr;
      gap: 16px;
      padding: 12px 24px 28px;
      max-width: 1440px;
      margin: 0 auto;
    }
    @media (max-width: 960px) { main { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
      min-width: 0;
    }
    .card h2 {
      margin: 0;
      font-size: 14px;
      font-weight: 600;
      color: var(--text);
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
    }
    .list { display: flex; flex-direction: column; gap: 8px; max-height: 360px; overflow-y: auto; }
    .row-item {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 13px;
    }
    .row-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
    .badge {
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
    }
    .badge.committed { background: rgba(16,185,129,0.18); color: #6ee7b7; }
    .badge.failed, .badge.rejected, .badge.rolled_back { background: rgba(239,68,68,0.18); color: #fca5a5; }
    .badge.staged { background: rgba(245,158,11,0.2); color: #fcd34d; }
    .muted { color: var(--muted); font-size: 12px; }
    pre {
      margin: 0;
      background: #070a10;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      font-size: 12px;
      overflow: auto;
      max-height: 320px;
      color: #cbd5e1;
    }
    .toast {
      margin: 0 24px;
      padding: 10px 14px;
      border-radius: 8px;
      background: rgba(56,189,248,0.14);
      border: 1px solid rgba(56,189,248,0.4);
      font-size: 13px;
      display: none;
    }
    .toast.err { background: rgba(239,68,68,0.16); border-color: rgba(239,68,68,0.45); color: #fecaca; }
    .diff-chip {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 11px;
      margin: 2px 4px 2px 0;
      background: #1e293b;
      color: #93c5fd;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="dot"></span>
      <span>State-Loop Inspector</span>
      <span class="muted">Local 127.0.0.1 · Zero Dependencies</span>
    </div>
    <div class="controls">
      <label for="domainSelect" class="muted">Domain</label>
      <select id="domainSelect"></select>
      <button id="refreshBtn" class="primary">Refresh</button>
      <button id="undoBtn" class="danger">1-Second Undo</button>
    </div>
  </header>

  <div id="toast" class="toast" role="status"></div>

  <section class="kpi-strip">
    <div class="kpi"><div class="label">Current Version</div><div id="kpiVersion" class="val">v0</div></div>
    <div class="kpi"><div class="label">Transactions (Blocked)</div><div id="kpiTxs" class="val">0 (0)</div></div>
    <div class="kpi"><div class="label">0-Token Actions</div><div id="kpiActions" class="val">0</div></div>
    <div class="kpi"><div class="label">Veteran Lessons</div><div id="kpiLessons" class="val">0</div></div>
    <div class="kpi"><div class="label">Outbox Effects</div><div id="kpiOutbox" class="val">0</div></div>
  </section>

  <main>
    <section class="card">
      <h2><span>Transaction Timeline &amp; Gate Verdicts</span><span id="txCount" class="muted">0 records</span></h2>
      <div id="txList" class="list"></div>
    </section>

    <section class="card">
      <h2><span>Latest State &amp; Version Diff</span><span id="diffSummary" class="muted">—</span></h2>
      <div id="diffChips"></div>
      <pre id="stateJson">{}</pre>
    </section>

    <section class="card">
      <h2><span>Veteran Lessons (Cross-Session Memory)</span><span id="lessonCount" class="muted">0 active</span></h2>
      <div id="lessonList" class="list"></div>
    </section>

    <section class="card">
      <h2><span>Crystallized 0-Token Actions &amp; Outbox</span><span id="actionCount" class="muted">0 actions</span></h2>
      <div id="actionList" class="list"></div>
    </section>
  </main>

  <script>
    const CSRF = ${safeToken};
    let activeDomain = ${safeDomain};

    function showToast(msg, isErr) {
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.className = isErr ? 'toast err' : 'toast';
      el.style.display = 'block';
      setTimeout(() => { el.style.display = 'none'; }, 4000);
    }

    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    async function loadOverview() {
      const q = activeDomain ? '?domain=' + encodeURIComponent(activeDomain) : '';
      const res = await fetch('/api/overview' + q);
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Failed to load overview', true);
        return;
      }
      const sel = document.getElementById('domainSelect');
      sel.innerHTML = '';
      for (const d of (data.domains || [])) {
        const opt = document.createElement('option');
        opt.value = d;
        opt.textContent = d;
        if (d === data.domain) opt.selected = true;
        sel.appendChild(opt);
      }
      activeDomain = data.domain || '';

      const blockedCount = (data.transactions || []).filter((t) => t.status === 'failed' || t.status === 'rejected').length;
      document.getElementById('kpiVersion').textContent = 'v' + (data.currentVersion ?? 0);
      document.getElementById('kpiTxs').textContent = (data.transactions?.length || 0) + ' (' + blockedCount + ')';
      document.getElementById('kpiActions').textContent = String(data.actions?.length || 0);
      document.getElementById('kpiLessons').textContent = String(data.lessons?.length || 0);
      document.getElementById('kpiOutbox').textContent = String(data.outbox?.length || 0);
      document.getElementById('undoBtn').disabled = (data.currentVersion ?? 0) <= 0;

      document.getElementById('txCount').textContent = (data.transactions?.length || 0) + ' records';
      const txList = document.getElementById('txList');
      txList.innerHTML = '';
      for (const tx of (data.transactions || []).slice(-30).reverse()) {
        const div = document.createElement('div');
        div.className = 'row-item';
        const errHtml = tx.error ? '<div class="muted" style="color:#fca5a5;margin-top:4px;">' + escapeHtml(tx.error) + '</div>' : '';
        div.innerHTML =
          '<div class="row-top"><strong>' + escapeHtml(tx.goal || tx.txId) + '</strong>' +
          '<span class="badge ' + escapeHtml(tx.status) + '">' + escapeHtml(tx.status) + '</span></div>' +
          '<div class="muted">' + escapeHtml(tx.txId) + ' · v' + escapeHtml(tx.baseVersion ?? 0) + ' → ' + (tx.nextVersion != null ? 'v' + tx.nextVersion : '—') + ' · ' + escapeHtml(tx.updatedAt || '') + '</div>' +
          errHtml;
        txList.appendChild(div);
      }
      if (!txList.children.length) {
        txList.innerHTML = '<div class="muted">No transactions recorded for this domain yet.</div>';
      }

      document.getElementById('diffSummary').textContent = 'v' + Math.max(0, (data.currentVersion ?? 0) - 1) + ' → v' + (data.currentVersion ?? 0);
      const diffChips = document.getElementById('diffChips');
      diffChips.innerHTML = (data.latestDiff || [])
        .map((d) => '<span class="diff-chip">' + escapeHtml(d.status + ': ' + d.key) + '</span>')
        .join('') || '<span class="muted">Initial version or no top-level diff.</span>';
      document.getElementById('stateJson').textContent = JSON.stringify(data.latestState ?? {}, null, 2);

      document.getElementById('lessonCount').textContent = (data.lessons?.length || 0) + ' active';
      const lessonList = document.getElementById('lessonList');
      lessonList.innerHTML = '';
      for (const l of (data.lessons || []).slice(0, 20)) {
        const div = document.createElement('div');
        div.className = 'row-item';
        div.innerHTML =
          '<div class="row-top"><strong>' + escapeHtml((l.triggerCodes || []).join(', ') || l.lessonId) + '</strong>' +
          '<span class="muted">hits: ' + escapeHtml(l.hits ?? 1) + '</span></div>' +
          '<div style="margin-top:4px;">' + escapeHtml(l.guidance || '') + '</div>';
        lessonList.appendChild(div);
      }
      if (!lessonList.children.length) {
        lessonList.innerHTML = '<div class="muted">No VeteranLessons persisted yet.</div>';
      }

      document.getElementById('actionCount').textContent = (data.actions?.length || 0) + ' actions';
      const actionList = document.getElementById('actionList');
      actionList.innerHTML = '';
      for (const a of (data.actions || [])) {
        const div = document.createElement('div');
        div.className = 'row-item';
        div.innerHTML =
          '<div class="row-top"><strong>' + escapeHtml(a.name) + '</strong>' +
          '<span class="badge committed">' + escapeHtml(a.status || 'active') + '</span></div>' +
          '<div class="muted">SHA-256: ' + escapeHtml((a.codeDigest || '').slice(0, 16)) + '… · ' + escapeHtml(a.description || '') + '</div>';
        actionList.appendChild(div);
      }
      if (!actionList.children.length) {
        actionList.innerHTML = '<div class="muted">No crystallized 0-token actions yet.</div>';
      }
    }

    document.getElementById('domainSelect').addEventListener('change', (e) => {
      activeDomain = e.target.value;
      loadOverview();
    });
    document.getElementById('refreshBtn').addEventListener('click', () => loadOverview());
    document.getElementById('undoBtn').addEventListener('click', async () => {
      const res = await fetch('/api/undo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-SL-CSRF-Token': CSRF },
        body: JSON.stringify({ domain: activeDomain, reason: 'inspector_ui_1s_undo' }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Undo failed', true);
      } else {
        showToast('Rolled back to v' + data.currentVersion, false);
        loadOverview();
      }
    });

    loadOverview();
  </script>
</body>
</html>`;
}

/** 啟動 StateKernel 本地 Inspector UI（強制 127.0.0.1 + DNS Rebinding 防護 + CSRF Token） */
export async function startStateKernelInspector(
  options: StateKernelInspectorOptions,
): Promise<StateKernelInspectorServer> {
  const host = options.host ?? '127.0.0.1';
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(`E_INSPECTOR_LOOPBACK_ONLY: Inspector UI 僅允許監聽迴環位址，拒絕 "${host}"`);
  }
  const csrfToken = options.csrfToken ?? randomBytes(24).toString('hex');
  const store = new SqliteKernelStore(options.dbPath);

  const server = createServer(async (req, res) => {
    try {
      if (!isAllowedHostHeader(req.headers.host)) {
        sendJson(res, 403, { ok: false, error: 'FORBIDDEN_HOST_HEADER' });
        return;
      }

      const url = new URL(req.url ?? '/', `http://${req.headers.host}`);
      const method = req.method ?? 'GET';

      if (method === 'GET' && url.pathname === '/') {
        const domains = discoverDomains(options.dbPath);
        const initialDomain = options.domain ?? domains[0] ?? '';
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
        });
        res.end(renderInspectorHtml(csrfToken, initialDomain));
        return;
      }

      if (method === 'GET' && url.pathname === '/api/overview') {
        const domains = discoverDomains(options.dbPath);
        const domain = url.searchParams.get('domain') || options.domain || domains[0] || '';
        const latest = domain ? store.loadLatestVersion(domain) : undefined;
        const currentVersion = latest?.version ?? 0;
        const prevState =
          domain && currentVersion > 0 ? store.loadVersion(domain, currentVersion - 1) : undefined;
        const latestDiff =
          latest && prevState !== undefined ? computeTopLevelDiff(prevState, latest.state) : [];
        sendJson(res, 200, {
          ok: true,
          domains,
          domain,
          currentVersion,
          latestState: latest?.state ?? null,
          latestDiff,
          transactions: domain ? store.loadTransactions(domain) : [],
          actions: domain ? store.loadActions(domain) : [],
          lessons: domain ? (store.loadLessons?.(domain) ?? []) : [],
          outbox: domain ? store.loadOutboxEffects(domain) : [],
        });
        return;
      }

      if (method === 'POST' && url.pathname === '/api/undo') {
        const headerToken = String(req.headers['x-sl-csrf-token'] ?? '');
        if (!headerToken || !constantTimeEquals(headerToken, csrfToken)) {
          sendJson(res, 403, { ok: false, error: 'INVALID_CSRF_TOKEN' });
          return;
        }
        const body = await readJsonBody(req);
        const domains = discoverDomains(options.dbPath);
        const domain = String(body.domain || options.domain || domains[0] || '').trim();
        if (!domain) {
          sendJson(res, 400, { ok: false, error: 'DOMAIN_REQUIRED' });
          return;
        }
        const latest = store.loadLatestVersion(domain);
        if (!latest || latest.version <= 0) {
          sendJson(res, 400, { ok: false, error: 'ALREADY_AT_VERSION_ZERO' });
          return;
        }
        const driver = new SqliteStateDriver({
          domain,
          store,
          initialState: latest.state,
        });
        const kernel = new StateKernel({
          driver,
          store,
          governanceMode: 'direct_tx',
          crystallizationMode: 'suggest',
        });
        const actor: ActorContext = {
          userId: 'inspector-human',
          tenantId: 'local',
          roles: ['admin'],
          permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'state:approve'],
          rlsScope: {},
        };
        const restored = await kernel.undo(actor, String(body.reason ?? 'inspector_ui_undo'));
        sendJson(res, 200, {
          ok: true,
          domain,
          currentVersion: driver.getCurrentVersion(),
          restoredState: restored,
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: 'NOT_FOUND' });
    } catch (err) {
      sendJson(res, 500, {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(options.port ?? 4320, host, () => resolvePromise());
  });

  const addr = server.address() as AddressInfo;
  return {
    server,
    port: addr.port,
    url: `http://${host}:${addr.port}`,
    csrfToken,
    async stop() {
      await new Promise<void>((resolvePromise) => server.close(() => resolvePromise()));
      store.close();
    },
  };
}
