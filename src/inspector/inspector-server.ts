import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { ActorContext } from '../core/types.ts';
import { StaleTransactionError, StateKernel } from '../kernel/kernel.ts';
import { SqliteStateDriver } from '../kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../kernel/store.ts';
import { decisionRefusal, txRevision } from '../kernel/tx-engine.ts';
import { type KernelTransaction, RemoteVersionConflictError } from '../kernel/types.ts';

// ============================================================================
// State-Loop StateKernel Local Inspector UI (Zero Dependencies, 127.0.0.1 only)
// Preserves architecture purity (no src/server, no src/kernel pollution) while
// directly inspecting kernel.sqlite version diffs, transaction/gate logs, staged
// human approvals, CaMeL taint, VeteranLessons, 0-Token actions, and 1-second Undo.
// Security: loopback-only binding + Host allowlist (anti-DNS rebinding) + launch
// secret (only in launchUrl, exchanged for HttpOnly cookie) + random CSRF token.
// ============================================================================

export interface StateKernelInspectorOptions {
  dbPath: string;
  /** Target domain to inspect; auto-detects the latest domain in the database when omitted. */
  domain?: string;
  /** Loopback host only (default: 127.0.0.1). */
  host?: string;
  /** Listen port (0 for ephemeral port; default: 4320). */
  port?: number;
  /** Optional CSRF token override (for testing). */
  csrfToken?: string;
  /** Approver identity (CLI: --approver). When unset, /api/approve always denies; never read from request body. */
  approverId?: string;
}

export interface StateKernelInspectorServer {
  readonly server: Server;
  readonly url: string;
  /** URL containing the launch token; exchanged for an HttpOnly cookie on first load. Share only with the operator. */
  readonly launchUrl: string;
  readonly port: number;
  readonly csrfToken: string;
  stop(): Promise<void>;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

function isValidPortString(portStr: string): boolean {
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const p = Number(portStr);
  return p >= 1 && p <= 65535;
}

function isAllowedHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed || /[\s/@\\]/.test(trimmed)) return false;
  // Strict host + optional port parsing (blocks localhost:80@attacker.test, [::1].evil, or malformed ports causing 500).
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end <= 1) return false;
    const hostPart = trimmed.slice(0, end + 1);
    const rest = trimmed.slice(end + 1);
    if (rest.length > 0 && (!rest.startsWith(':') || !isValidPortString(rest.slice(1)))) {
      return false;
    }
    return LOOPBACK_HOSTS.has(hostPart);
  }
  const colon = trimmed.indexOf(':');
  if (colon !== -1) {
    if (trimmed.indexOf(':', colon + 1) !== -1) return false;
    if (!isValidPortString(trimmed.slice(colon + 1))) return false;
    return LOOPBACK_HOSTS.has(trimmed.slice(0, colon));
  }
  return LOOPBACK_HOSTS.has(trimmed);
}

/** Safe JSON serializer for inline HTML <script>, escaping </script> and line separators against Stored XSS. */
function safeInlineScriptJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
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

/** Request-level validation error: response carries only fixed code/message without echoing raw body. */
class RequestError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function readCookie(req: IncomingMessage, name: string): string {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq !== -1 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return '';
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += b.length;
    // Keep draining after exceeding the cap so the connection isn't reset before 413 is sent.
    if (bytes <= 1024 * 1024) chunks.push(b);
  }
  if (bytes > 1024 * 1024) {
    throw new RequestError(413, 'REQUEST_BODY_TOO_LARGE', 'Request body exceeds 1 MiB');
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new RequestError(400, 'INVALID_JSON', 'Request body is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new RequestError(400, 'INVALID_JSON_OBJECT', 'Request body must be a JSON object');
  }
  return parsed as Record<string, unknown>;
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

/** Revision tag of the transaction displayed on screen; sent back on approve/reject to detect concurrent edits. */
const revisionTag = (tx: KernelTransaction<unknown>): string =>
  createHash('sha256').update(txRevision(tx)).digest('hex').slice(0, 32);

function renderInspectorHtml(csrfToken: string, initialDomain: string): string {
  const safeToken = safeInlineScriptJson(csrfToken);
  const safeDomain = safeInlineScriptJson(initialDomain);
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
    .row-item { overflow-wrap: anywhere; }
    .row-item pre { margin-top: 6px; padding: 8px; max-height: 180px; white-space: pre-wrap; }
    .decide { display: flex; gap: 8px; margin-top: 8px; flex-wrap: wrap; }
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
      <button id="undoBtn" class="danger" disabled title="Checking state history...">1-Second Undo</button>
    </div>
  </header>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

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

    let toastTimer = null;
    // Currently displayed domain and version; Undo only reverts the exact version the operator is viewing.
    let shown = null;
    let deciding = false;
    // Last decision error per txId; preserved on that row across list re-renders.
    const decisionErrors = new Map();
    function showToast(msg, isErr) {
      const el = document.getElementById('toast');
      if (toastTimer) clearTimeout(toastTimer);
      el.setAttribute('role', isErr ? 'alert' : 'status');
      el.setAttribute('aria-live', isErr ? 'assertive' : 'polite');
      el.textContent = msg;
      el.className = isErr ? 'toast err' : 'toast';
      el.style.display = 'block';
      if (!isErr) {
        toastTimer = setTimeout(() => { el.style.display = 'none'; }, 5000);
      }
    }

    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    function describeChanges(tx) {
      const before = tx.beforeState || {};
      const after = tx.afterState || {};
      const show = (obj, key) => (Object.prototype.hasOwnProperty.call(obj, key) ? JSON.stringify(obj[key]) : '(none)');
      return Array.from(new Set(Object.keys(before).concat(Object.keys(after))))
        .sort()
        .filter((key) => show(before, key) !== show(after, key))
        .map((key) => key + ': ' + show(before, key) + ' → ' + show(after, key))
        .join('\\n') || '(no state change)';
    }

    function appendStagedDetails(row, tx, approver) {
      const changes = document.createElement('pre');
      changes.textContent = describeChanges(tx);
      row.appendChild(changes);
      const note = (text, isErr) => {
        const el = document.createElement('div');
        el.className = 'muted';
        if (isErr) el.style.color = '#fca5a5';
        el.textContent = text;
        row.appendChild(el);
      };
      if (tx.approval) {
        note('Approved by ' + tx.approval.approvedBy + ' at ' + tx.approval.approvedAt + '. The application still has to commit it.');
      }
      if (decisionErrors.has(tx.txId)) note('Error: ' + decisionErrors.get(tx.txId), true);
      if (!approver) {
        note('Approve / Reject need an approver: restart with state-loop ui --approver <id>.');
        return;
      }
      const bar = document.createElement('div');
      bar.className = 'decide';
      const buttons = [];
      for (const [decision, label, style] of [['approve', 'Approve', 'primary'], ['reject', 'Reject', 'danger']]) {
        if (decision === 'approve' && tx.approval) continue;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = style;
        btn.textContent = label;
        btn.disabled = deciding;
        btn.addEventListener('click', () => decide(tx, decision, label, buttons));
        buttons.push(btn);
        bar.appendChild(btn);
      }
      row.appendChild(bar);
    }

    async function decide(tx, decision, label, buttons) {
      if (deciding) return;
      if (!confirm(label + ' this transaction?\\n\\nGoal: ' + tx.goal + '\\n\\n' + describeChanges(tx).slice(0, 1500))) return;
      deciding = true;
      for (const b of buttons) b.disabled = true;
      decisionErrors.delete(tx.txId);
      try {
        const res = await fetch('/api/approve', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-SL-CSRF-Token': CSRF },
          body: JSON.stringify({ txId: tx.txId, decision, expectedRevision: tx.revision }),
        });
        const data = await res.json();
        if (!res.ok) {
          const message = data.message || data.error || (label + ' failed');
          decisionErrors.set(tx.txId, message);
          showToast('Error: ' + message, true);
        } else {
          showToast(label + ' recorded for ' + tx.txId, false);
        }
      } catch (err) {
        const message = err && err.message ? err.message : String(err);
        decisionErrors.set(tx.txId, message);
        showToast('Error: ' + label + ' request failed: ' + message, true);
      }
      deciding = false;
      await loadOverview();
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
      shown = { domain: activeDomain, version: data.currentVersion ?? 0 };

      const blockedCount = (data.transactions || []).filter((t) => t.status === 'failed' || t.status === 'rejected').length;
      document.getElementById('kpiVersion').textContent = 'v' + (data.currentVersion ?? 0);
      const undoBtnEl = document.getElementById('undoBtn');
      if (undoBtnEl) {
        const canUndo = data.canUndo !== false && (data.currentVersion ?? 0) > 0;
        undoBtnEl.disabled = !canUndo;
        undoBtnEl.title = canUndo
          ? 'Rollback to previous logical version'
          : 'Already at initial version (v0); nothing to undo';
      }
      document.getElementById('kpiTxs').textContent = (data.transactions?.length || 0) + ' (' + blockedCount + ')';
      document.getElementById('kpiActions').textContent = String(data.actions?.length || 0);
      document.getElementById('kpiLessons').textContent = String(data.lessons?.length || 0);
      document.getElementById('kpiOutbox').textContent = String(data.outbox?.length || 0);

      document.getElementById('txCount').textContent = (data.transactions?.length || 0) + ' records';
      const txList = document.getElementById('txList');
      txList.innerHTML = '';
      // Always show staged transactions pinned at the top, unrestricted by the 30-item limit.
      const all = (data.transactions || []).slice().reverse();
      const visible = all.filter((t) => t.status === 'staged').concat(all.filter((t) => t.status !== 'staged').slice(0, 30));
      for (const tx of visible) {
        const div = document.createElement('div');
        div.className = 'row-item';
        const errHtml = tx.error ? '<div class="muted" style="color:#fca5a5;margin-top:4px;">' + escapeHtml(tx.error) + '</div>' : '';
        div.innerHTML =
          '<div class="row-top"><strong>' + escapeHtml(tx.goal || tx.txId) + '</strong>' +
          '<span class="badge ' + escapeHtml(tx.status) + '">' + escapeHtml(tx.status) + '</span></div>' +
          '<div class="muted">' + escapeHtml(tx.txId) + ' · v' + escapeHtml(tx.baseVersion ?? 0) + ' → ' + (tx.nextVersion != null ? 'v' + tx.nextVersion : '—') + ' · ' + escapeHtml(tx.updatedAt || '') + '</div>' +
          errHtml;
        if (tx.status === 'staged') appendStagedDetails(div, tx, data.approver);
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
      const btn = document.getElementById('undoBtn');
      if (!shown) return;
      if (btn) btn.disabled = true;
      try {
        const res = await fetch('/api/undo', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-SL-CSRF-Token': CSRF },
          body: JSON.stringify({ domain: shown.domain, expectedVersion: shown.version, reason: 'inspector_ui_1s_undo' }),
        });
        const data = await res.json();
        if (!res.ok) {
          showToast('Error: ' + (data.message || data.error || 'Undo failed'), true);
          await loadOverview();
        } else {
          showToast('Rolled back to v' + data.currentVersion, false);
          await loadOverview();
        }
      } catch (err) {
        showToast('Error: Undo request failed: ' + (err && err.message ? err.message : String(err)), true);
        await loadOverview();
      }
    });

    loadOverview();
  </script>
</body>
</html>`;
}

/** Start the local StateKernel Inspector UI (loopback-only + DNS Rebinding protection + CSRF Token). */
export async function startStateKernelInspector(
  options: StateKernelInspectorOptions,
): Promise<StateKernelInspectorServer> {
  const host = options.host ?? '127.0.0.1';
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(`E_INSPECTOR_LOOPBACK_ONLY: Inspector UI only allows loopback hosts; rejected "${host}"`);
  }
  const csrfToken = options.csrfToken ?? randomBytes(24).toString('hex');
  const launchToken = randomBytes(24).toString('hex');
  const approverId = options.approverId?.trim() || undefined;
  const store = new SqliteKernelStore(options.dbPath);

  const server = createServer(async (req, res) => {
    try {
      if (!isAllowedHostHeader(req.headers.host)) {
        sendJson(res, 403, { ok: false, error: 'FORBIDDEN_HOST_HEADER' });
        return;
      }

      const url = new URL(req.url ?? '/', `http://${req.headers.host}`);
      const method = req.method ?? 'GET';

      // Scope cookie name by port so multiple Inspectors on 127.0.0.1 do not overwrite each other.
      const cookieName = `sl_inspector_${req.socket.localPort}`;
      const queryToken = url.searchParams.get('token');
      const fromQuery = queryToken !== null && constantTimeEquals(queryToken, launchToken);
      if (!fromQuery && !constantTimeEquals(readCookie(req, cookieName), launchToken)) {
        sendJson(res, 401, {
          ok: false,
          error: 'UNAUTHORIZED',
          message: 'Open the URL printed when the Inspector started (it carries the launch token).',
        });
        return;
      }
      if (fromQuery && method === 'GET') {
        url.searchParams.delete('token');
        res.writeHead(302, {
          Location: `${url.pathname.replace(/^\/+/, '/')}${url.search}`,
          'Set-Cookie': `${cookieName}=${launchToken}; HttpOnly; SameSite=Strict; Path=/`,
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
        });
        res.end();
        return;
      }

      if (method === 'GET' && url.pathname === '/') {
        const domains = store.listDomains();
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
        const domains = store.listDomains();
        const domain = url.searchParams.get('domain') || options.domain || domains[0] || '';
        const latest = domain ? store.loadLatestVersion(domain) : undefined;
        const currentVersion = latest?.version ?? 0;
        const prevState =
          domain && currentVersion > 0 ? store.loadVersion(domain, currentVersion - 1) : undefined;
        const latestDiff =
          latest && prevState !== undefined ? computeTopLevelDiff(prevState, latest.state) : [];
        const txs = domain ? store.loadTransactions(domain) : [];
        // Walk the append-only rollback chain to compute logicalVersion so the UI knows whether Undo is still possible.
        let logicalVersion = currentVersion;
        if (currentVersion > 0) {
          const rollbackByNextVer = new Map<number, number>();
          for (const t of txs) {
            if (t.mode === 'rollback' && t.status === 'committed') {
              const target =
                typeof t.params?.targetVersion === 'number' ? t.params.targetVersion : undefined;
              if (target !== undefined) {
                rollbackByNextVer.set(t.nextVersion, target);
              }
            }
          }
          const visited = new Set<number>();
          while (rollbackByNextVer.has(logicalVersion) && !visited.has(logicalVersion)) {
            visited.add(logicalVersion);
            logicalVersion = rollbackByNextVer.get(logicalVersion)!;
          }
        }
        sendJson(res, 200, {
          ok: true,
          domains,
          domain,
          currentVersion,
          logicalVersion,
          canUndo: logicalVersion > 0,
          // Used by the page only to decide whether to render approve/reject buttons; actual approver comes solely from server config.
          approver: approverId ?? null,
          latestState: latest?.state ?? null,
          latestDiff,
          transactions: txs.map((t) => (t.status === 'staged' ? { ...t, revision: revisionTag(t) } : t)),
          actions: domain ? store.loadActions(domain) : [],
          lessons: domain ? (store.loadLessons?.(domain) ?? []) : [],
          outbox: domain ? store.loadOutboxEffects(domain) : [],
        });
        return;
      }

      if (method === 'POST' && url.pathname === '/api/approve') {
        const headerToken = String(req.headers['x-sl-csrf-token'] ?? '');
        if (!headerToken || !constantTimeEquals(headerToken, csrfToken)) {
          sendJson(res, 403, { ok: false, error: 'INVALID_CSRF_TOKEN' });
          return;
        }
        const body = await readJsonBody(req);
        const txId = String(body.txId ?? '').trim();
        const decision = body.decision;
        if (decision !== 'approve' && decision !== 'reject') {
          sendJson(res, 400, {
            ok: false,
            error: 'INVALID_DECISION',
            message: "decision must be exactly 'approve' or 'reject'",
          });
          return;
        }
        if (!approverId) {
          sendJson(res, 403, {
            ok: false,
            error: 'E_APPROVER_NOT_CONFIGURED',
            message: 'No approver configured. Restart with --approver <id> (option approverId).',
          });
          return;
        }
        if (!txId) {
          sendJson(res, 400, { ok: false, error: 'TX_ID_REQUIRED' });
          return;
        }
        if (typeof body.expectedRevision !== 'string' || !body.expectedRevision) {
          sendJson(res, 400, {
            ok: false,
            error: 'E_EXPECTED_REVISION_REQUIRED',
            message: 'expectedRevision is required: send the revision of the transaction you are looking at (/api/overview).',
          });
          return;
        }
        const targetTx = store.loadTransactionById?.(txId);
        if (!targetTx) {
          sendJson(res, 404, { ok: false, error: 'TX_NOT_FOUND' });
          return;
        }
        if (targetTx.status !== 'staged') {
          sendJson(res, 409, { ok: false, error: `TX_NOT_STAGED (${targetTx.status})` });
          return;
        }
        if (approverId === targetTx.actorUserId) {
          sendJson(res, 403, {
            ok: false,
            error: 'E_SELF_APPROVAL',
            message: 'The configured approver created this transaction and cannot decide on it.',
          });
          return;
        }
        const changed = {
          ok: false,
          error: 'TX_CONCURRENT_UPDATE',
          message: 'The transaction changed after you opened it. Check the refreshed content, then decide again.',
        };
        if (revisionTag(targetTx) !== body.expectedRevision) {
          sendJson(res, 409, changed);
          return;
        }
        const now = new Date().toISOString();
        const nextTx =
          decision === 'reject'
            ? {
                ...targetTx,
                status: 'rejected' as const,
                error: String(body.reason ?? 'Rejected via Inspector UI'),
                updatedAt: now,
              }
            : {
                ...targetTx,
                approval: {
                  approvedBy: approverId,
                  approvedAt: now,
                  note: typeof body.note === 'string' ? body.note : 'Approved via Inspector UI',
                },
                updatedAt: now,
              };
        // Read, check, and write atomically: another process may decide on the same transaction concurrently.
        const refusal = store.runAtomic(() => {
          const current = store.loadTransactionById?.(txId) ?? targetTx;
          const no = decisionRefusal(current, decision);
          if (no) return { ok: false, error: no.code, message: no.message };
          if (current.commitClaim) {
            return {
              ok: false,
              error: 'TX_COMMIT_OUTCOME_UNKNOWN',
              message: 'A commit of this transaction started but left no result. Decide in the application, which can check the state.',
            };
          }
          if (txRevision(current) !== txRevision(targetTx)) return changed;
          store.saveTransaction(nextTx);
          return undefined;
        });
        if (refusal) {
          sendJson(res, 409, refusal);
          return;
        }
        sendJson(res, 200, {
          ok: true,
          txId,
          status: nextTx.status,
          approvedBy: nextTx.approval?.approvedBy,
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
        const domains = store.listDomains();
        const domain = String(body.domain || options.domain || domains[0] || '').trim();
        if (!domain) {
          sendJson(res, 400, { ok: false, error: 'DOMAIN_REQUIRED' });
          return;
        }
        const expectedVersion = body.expectedVersion;
        if (
          typeof expectedVersion !== 'number' ||
          !Number.isSafeInteger(expectedVersion) ||
          expectedVersion < 0
        ) {
          sendJson(res, 400, {
            ok: false,
            error: 'E_EXPECTED_VERSION_REQUIRED',
            message: 'expectedVersion (integer >= 0) is required: send the version you are looking at.',
          });
          return;
        }
        const latest = store.loadLatestVersion(domain);
        const conflict = (actualVersion: number) =>
          sendJson(res, 409, {
            ok: false,
            error: 'E_STALE_WORKSPACE_VERSION',
            message: `State moved to v${actualVersion} (you were looking at v${expectedVersion}). Refresh and check before undoing.`,
            expectedVersion,
            actualVersion,
            currentVersion: actualVersion,
          });
        if ((latest?.version ?? 0) !== expectedVersion) {
          conflict(latest?.version ?? 0);
          return;
        }
        if (!latest || latest.version <= 0) {
          sendJson(res, 400, { ok: false, error: 'ALREADY_AT_VERSION_ZERO' });
          return;
        }
        // Derive actual tenantId for this domain instead of hardcoding 'local' so pending outbox cancellation covers non-local tenants.
        const txs = store.loadTransactions(domain);
        const outboxes = store.loadOutboxEffects(domain);
        const latestCommittedTx = [...txs]
          .reverse()
          .find((t) => t.status === 'committed' && t.mode !== 'rollback');
        const resolvedTenantId =
          (typeof body.tenantId === 'string' && body.tenantId.trim()) ||
          latestCommittedTx?.tenantId ||
          outboxes[outboxes.length - 1]?.tenantId ||
          'local';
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
          tenantId: resolvedTenantId,
          roles: ['admin'],
          permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'state:approve'],
          rlsScope: {},
        };
        let restored: unknown;
        try {
          restored = await kernel.undo(actor, String(body.reason ?? 'inspector_ui_undo'), expectedVersion);
        } catch (undoErr) {
          if (undoErr instanceof StaleTransactionError || undoErr instanceof RemoteVersionConflictError) {
            conflict(driver.getCurrentVersion());
            return;
          }
          const msg = undoErr instanceof Error ? undoErr.message : String(undoErr);
          if (/\u6700\u521d\u7248\u672c|\u7121\u6cd5\u518d|\u6c92\u6709\u53ef|already.*0|no previous/i.test(msg)) {
            sendJson(res, 400, { ok: false, error: 'ALREADY_AT_VERSION_ZERO', message: msg });
            return;
          }
          throw undoErr;
        }
        sendJson(res, 200, {
          ok: true,
          domain,
          tenantId: resolvedTenantId,
          // A successful rollback always creates expectedVersion + 1 paired with restoredState.
          currentVersion: expectedVersion + 1,
          restoredState: restored,
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: 'NOT_FOUND' });
    } catch (err) {
      if (err instanceof RequestError) {
        sendJson(res, err.status, { ok: false, error: err.code, message: err.message });
        return;
      }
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
    launchUrl: `http://${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${addr.port}/?token=${launchToken}`,
    csrfToken,
    async stop() {
      await new Promise<void>((resolvePromise) => server.close(() => resolvePromise()));
      store.close();
    },
  };
}
