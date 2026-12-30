import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { PermissionDeniedError } from '../../src/core/adapter.ts';
import type { HostStateAdapter } from '../../src/core/adapter.ts';
import {
  LifecycleGateError,
  RunNotFoundError,
  StateLoopEngine,
  TenantIsolationError,
} from '../../src/core/engine.ts';
import type { ActorContext, RecipeRecord, RunRecord, SampleRecord } from '../../src/core/types.ts';

export interface ReviewConsoleOptions {
  engine: StateLoopEngine;
  adapters: HostStateAdapter[];
  actors: Record<string, ActorContext>;
  defaultActorId?: string;
  host?: string;
  port?: number;
}

export interface ReviewConsoleServer {
  readonly server: Server;
  readonly url: string;
  readonly port: number;
  start(): Promise<void>;
  stop(): Promise<void>;
}

class HttpRequestError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpRequestError(400, 'INVALID_JSON_OBJECT', 'Request body must be a JSON object');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof HttpRequestError) throw err;
    throw new HttpRequestError(400, 'INVALID_JSON', 'Failed to parse request JSON body');
  }
}

function renderConsoleHtml(defaultActorId: string): string {
  return `<!doctype html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>State-Loop Governance Review Console</title>
  <style>
    :root {
      --bg: #f6f7f9;
      --card: #ffffff;
      --line: #dfe3ea;
      --ink: #1f2937;
      --muted: #6b7280;
      --accent: #0f766e;
      --danger: #b91c1c;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--ink); }
    header { background: #111827; color: #f9fafb; padding: 12px 20px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    header h1 { margin: 0; font-size: 17px; font-weight: 600; }
    .actor-bar { display: flex; align-items: center; gap: 8px; font-size: 13px; }
    select, input, button { font: inherit; }
    select, input { padding: 6px 10px; border: 1px solid var(--line); border-radius: 6px; background: #fff; color: var(--ink); }
    button { padding: 6px 12px; border-radius: 6px; border: 1px solid var(--line); background: #fff; cursor: pointer; font-size: 13px; }
    button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
    button.danger { background: var(--danger); color: #fff; border-color: var(--danger); }
    main { display: grid; grid-template-columns: 360px 1fr; gap: 16px; padding: 16px; max-width: 1440px; margin: 0 auto; }
    @media (max-width: 960px) { main { grid-template-columns: 1fr; } }
    .panel { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 12px; }
    .panel h2 { margin: 0; font-size: 15px; border-bottom: 1px solid var(--line); padding-bottom: 8px; }
    .list { display: flex; flex-direction: column; gap: 8px; }
    .item { border: 1px solid var(--line); border-radius: 8px; padding: 10px; cursor: pointer; background: #fff; }
    .item.active { border-color: var(--accent); background: #f0fdfa; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; background: #e5e7eb; color: #374151; }
    .badge.staged_draft { background: #fef3c7; color: #92400e; }
    .badge.committed { background: #d1fae5; color: #065f46; }
    .badge.rolled_back, .badge.failed, .badge.rejected { background: #fee2e2; color: #991b1b; }
    .badge.running { background: #dbeafe; color: #1e40af; }
    .muted { color: var(--muted); font-size: 12px; }
    pre { margin: 0; background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow: auto; max-height: 360px; font-size: 12px; line-height: 1.5; }
    iframe.preview-frame { width: 100%; height: 380px; border: 1px solid var(--line); border-radius: 8px; background: #fff; }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; }
    .toast { padding: 8px 12px; border-radius: 6px; font-size: 13px; background: #eef2ff; border: 1px solid #c7d2fe; }
    .toast.err { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>State-Loop Governance Review Console</h1>
      <div class="muted" style="color:#9ca3af;">Optional Developer Inspection Tool (DevTools)</div>
    </div>
    <div class="actor-bar">
      <label for="actorSelect">Current Actor:</label>
      <select id="actorSelect"></select>
      <span id="actorMeta" class="muted" style="color:#d1d5db;"></span>
    </div>
  </header>

  <main>
    <section style="display:flex;flex-direction:column;gap:16px;">
      <div class="panel">
        <h2>1. Host Domains & External Sandbox Relay</h2>
        <div class="row">
          <select id="domainSelect" style="flex:1;"></select>
          <button id="openSandboxBtn" class="primary">Open Sandbox</button>
        </div>
        <input id="goalInput" type="text" placeholder="Enter task goal" value="Produce verified output artifacts">
        <div id="openSandboxList" class="list"></div>
      </div>

      <div class="panel">
        <h2>2. Crystallized 0-Token Recipes & Live Samples</h2>
        <div id="recipeList" class="list"></div>
        <div id="sampleList" class="list"></div>
      </div>

      <div class="panel">
        <h2>3. Run History (Runs)</h2>
        <div id="runList" class="list"></div>
      </div>
    </section>

    <section style="display:flex;flex-direction:column;gap:16px;">
      <div id="statusMsg" class="toast" style="display:none;"></div>
      <div class="panel" id="detailPanel">
        <h2>Run Details & Universal Preview</h2>
        <div id="detailContent" class="muted">Select a run from the left or open an external Agent sandbox.</div>
      </div>

      <div class="panel">
        <h2>Governance Audit Trail</h2>
        <div id="auditList" class="list"></div>
      </div>
    </section>
  </main>

  <script>
    const state = {
      actorId: ${JSON.stringify(defaultActorId)},
      selectedRunId: null,
      overview: null,
    };

    function showToast(msg, isError) {
      const el = document.getElementById('statusMsg');
      el.textContent = msg;
      el.className = isError ? 'toast err' : 'toast';
      el.style.display = 'block';
    }

    async function api(path, method = 'GET', body = undefined) {
      const res = await fetch(path, {
        method,
        headers: {
          'x-actor-id': state.actorId,
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const data = await res.json();
      if (!res.ok) {
        const extra = Array.isArray(data.ruleErrors) && data.ruleErrors.length > 0
          ? ' [' + data.ruleErrors.join(', ') + ']'
          : '';
        throw new Error((data.message || data.error || 'Request failed') + extra);
      }
      return data;
    }

    function escapeHtml(s) {
      return String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
    }

    async function refresh() {
      const ov = await api('/api/overview');
      state.overview = ov;

      const actorSelect = document.getElementById('actorSelect');
      actorSelect.innerHTML = ov.actors.map((a) =>
        '<option value="' + escapeHtml(a.id) + '"' + (a.id === ov.currentActor.id ? ' selected' : '') + '>' +
        escapeHtml(a.id + ' (' + a.roles.join(',') + ')') + '</option>'
      ).join('');
      document.getElementById('actorMeta').textContent = 'Tenant: ' + ov.currentActor.tenantId;

      const domainSelect = document.getElementById('domainSelect');
      const prevDomain = domainSelect.value;
      domainSelect.innerHTML = ov.domains.map((d) =>
        '<option value="' + escapeHtml(d.domain) + '">' + escapeHtml(d.domain + ' (v' + d.currentVersion + ')') + '</option>'
      ).join('');
      if (prevDomain && ov.domains.some((d) => d.domain === prevDomain)) {
        domainSelect.value = prevDomain;
      }

      document.getElementById('openSandboxList').innerHTML = ov.openSandboxes.length === 0
        ? '<div class="muted">No active external sandboxes</div>'
        : ov.openSandboxes.map((s) =>
            '<div class="item"><div class="row"><strong>' + escapeHtml(s.runId) + '</strong><span class="badge running">' + escapeHtml(s.domain) + '</span></div>' +
            '<div class="muted">output: ' + escapeHtml(s.outputDir) + '</div>' +
            '<div class="muted">verify: ' + escapeHtml(s.verifyCommand) + '</div></div>'
          ).join('');

      document.getElementById('recipeList').innerHTML = ov.recipes.length === 0
        ? '<div class="muted">No promoted 0-Token recipes yet (cold start)</div>'
        : ov.recipes.map((r) =>
            '<div class="item"><div class="row"><strong>' + escapeHtml(r.name) + '</strong>' +
            '<button onclick="replayRecipe(' + JSON.stringify(r.recipeId) + ')">0-Token Replay</button></div>' +
            '<div class="muted">' + escapeHtml(r.domain + ' · ' + r.usageCount + ' runs') + '</div></div>'
          ).join('');

      document.getElementById('sampleList').innerHTML = ov.samples.length === 0
        ? '<div class="muted">No promoted live samples yet</div>'
        : ov.samples.map((s) =>
            '<div class="item"><strong>Sample: ' + escapeHtml(s.title) + '</strong><div class="muted">' + escapeHtml(s.domain + ' · ' + s.primaryFile) + '</div></div>'
          ).join('');

      document.getElementById('runList').innerHTML = ov.runs.length === 0
        ? '<div class="muted">No runs recorded yet</div>'
        : ov.runs.map((r) =>
            '<div class="item ' + (r.runId === state.selectedRunId ? 'active' : '') + '" onclick="selectRun(' + JSON.stringify(r.runId) + ')">' +
            '<div class="row"><strong>' + escapeHtml(r.domain) + '</strong><span class="badge ' + escapeHtml(r.lifecycle.state) + '">' + escapeHtml(r.lifecycle.state) + '</span></div>' +
            '<div class="muted">' + escapeHtml(r.goal) + '</div>' +
            '<div class="muted">' + escapeHtml(r.runId + ' ・ tokens=' + r.tokensUsed) + '</div></div>'
          ).join('');

      document.getElementById('auditList').innerHTML = ov.audit.slice(-12).reverse().map((e) =>
        '<div class="item"><div class="row"><strong>' + escapeHtml(e.action) + '</strong><span class="muted">' + escapeHtml(e.occurredAt) + '</span></div>' +
        '<div class="muted">' + escapeHtml(e.domain + ' ・ ' + e.actorUserId + (e.toState ? ' → ' + e.toState : '')) + '</div></div>'
      ).join('');

      if (!state.selectedRunId && ov.runs.length > 0) {
        state.selectedRunId = ov.runs[0].runId;
      }
      if (state.selectedRunId) {
        await renderRunDetail(state.selectedRunId);
      }
    }

    async function renderRunDetail(runId) {
      try {
        const res = await api('/api/runs/' + encodeURIComponent(runId));
        const r = res.run;
        const primary = r.draft?.candidate?.primaryFile;
        const primaryContent = primary ? r.draft.candidate.files[primary] : null;
        const isHtml = primary && (primary.endsWith('.html') || primary.endsWith('.htm'));

        let previewHtml = '<div class="muted">No verified candidate artifacts yet</div>';
        if (primaryContent !== null && primaryContent !== undefined) {
          if (isHtml) {
            previewHtml = '<iframe class="preview-frame" sandbox="" src="/api/runs/' +
              encodeURIComponent(r.runId) + '/preview?actor=' + encodeURIComponent(state.actorId) + '"></iframe>';
          } else {
            let formatted = primaryContent;
            if (primary.endsWith('.json')) {
              try { formatted = JSON.stringify(JSON.parse(primaryContent), null, 2); } catch {}
            }
            previewHtml = '<pre>' + escapeHtml(formatted) + '</pre>';
          }
        }

        const issuesHtml = r.lastValidation && r.lastValidation.issues.length > 0
          ? '<pre>' + escapeHtml(JSON.stringify(r.lastValidation.issues, null, 2)) + '</pre>'
          : '<div class="muted">Deterministic verification errors: 0</div>';

        const st = r.lifecycle.state;
        const btns = [];
        if (st === 'running') {
          btns.push('<button onclick="runAction(' + JSON.stringify(r.runId) + ', \'verify\')">Trigger Verify</button>');
          btns.push('<button class="primary" onclick="runAction(' + JSON.stringify(r.runId) + ', \'finalize\')">Finalize to Draft</button>');
        }
        if (st === 'staged_draft') {
          if (r.draft?.requiresHumanApproval && !r.draft?.approval) {
            btns.push('<button class="primary" onclick="runAction(' + JSON.stringify(r.runId) + ', \'approve\')">Human Approve</button>');
          }
          btns.push('<button class="primary" onclick="runAction(' + JSON.stringify(r.runId) + ', \'commit\')">Commit</button>');
          btns.push('<button class="danger" onclick="runAction(' + JSON.stringify(r.runId) + ', \'reject\')">Reject Draft</button>');
        }
        if (st === 'committed') {
          btns.push('<button class="danger" onclick="rollbackRun(' + JSON.stringify(r.runId) + ', ' + Math.max(0, (r.commit?.previousVersion ?? 0)) + ')">One-Click Rollback to v' + Math.max(0, (r.commit?.previousVersion ?? 0)) + '</button>');
          btns.push('<button onclick="promoteSample(' + JSON.stringify(r.runId) + ')">Promote as Sample</button>');
          if (r.scriptContent) {
            btns.push('<button onclick="promoteRecipe(' + JSON.stringify(r.runId) + ')">Promote 0-Token Recipe</button>');
          }
        }

        document.getElementById('detailContent').innerHTML =
          '<div class="row"><strong>' + escapeHtml(r.runId) + '</strong><span class="badge ' + escapeHtml(st) + '">' + escapeHtml(st) + '</span></div>' +
          '<div class="muted">Domain: ' + escapeHtml(r.domain) + ' · Mode: ' + escapeHtml(r.mode) + ' · Tokens: ' + r.tokensUsed + '</div>' +
          (r.draft?.approval ? '<div class="muted">Approved by: ' + escapeHtml(r.draft.approval.approvedBy) + '</div>' : '') +
          (r.error ? '<div class="toast err">' + escapeHtml(r.error) + '</div>' : '') +
          '<div class="actions">' + btns.join('') + '</div>' +
          '<div><strong>Artifact Preview (' + escapeHtml(primary || 'none') + ')</strong></div>' +
          previewHtml +
          '<div><strong>Deterministic Verification Results</strong></div>' +
          issuesHtml;
      } catch (err) {
        document.getElementById('detailContent').innerHTML = '<div class="toast err">' + escapeHtml(err.message) + '</div>';
      }
    }

    window.selectRun = async (runId) => {
      state.selectedRunId = runId;
      await refresh();
    };

    window.runAction = async (runId, action) => {
      try {
        const body = action === 'reject' ? { reason: 'Rejected from console' } : action === 'approve' ? { note: 'Approved from console' } : {};
        await api('/api/runs/' + encodeURIComponent(runId) + '/' + action, 'POST', body);
        showToast('Action succeeded: ' + action, false);
        await refresh();
      } catch (err) {
        showToast(err.message, true);
      }
    };

    window.rollbackRun = async (runId, targetVersion) => {
      try {
        await api('/api/runs/' + encodeURIComponent(runId) + '/rollback', 'POST', { targetVersion, reason: 'Console one-click rollback' });
        showToast('Rolled back to v' + targetVersion, false);
        await refresh();
      } catch (err) {
        showToast(err.message, true);
      }
    };

    window.promoteSample = async (runId) => {
      try {
        await api('/api/runs/' + encodeURIComponent(runId) + '/promote-sample', 'POST', { title: 'Console promoted sample' });
        showToast('Promoted as live sample', false);
        await refresh();
      } catch (err) {
        showToast(err.message, true);
      }
    };

    window.promoteRecipe = async (runId) => {
      try {
        await api('/api/runs/' + encodeURIComponent(runId) + '/promote-recipe', 'POST', { name: 'console_recipe', description: '0-Token recipe promoted from console' });
        showToast('Promoted to 0-Token recipe', false);
        await refresh();
      } catch (err) {
        showToast(err.message, true);
      }
    };

    window.replayRecipe = async (recipeId) => {
      try {
        const res = await api('/api/recipes/' + encodeURIComponent(recipeId) + '/replay', 'POST', {});
        state.selectedRunId = res.run.runId;
        showToast('0-Token replay completed: ' + res.run.lifecycle.state, false);
        await refresh();
      } catch (err) {
        showToast(err.message, true);
      }
    };

    document.getElementById('actorSelect').addEventListener('change', async (e) => {
      state.actorId = e.target.value;
      state.selectedRunId = null;
      await refresh();
    });

    document.getElementById('openSandboxBtn').addEventListener('click', async () => {
      try {
        const domain = document.getElementById('domainSelect').value;
        const goal = document.getElementById('goalInput').value || 'External sandbox task';
        const res = await api('/api/runs/open-sandbox', 'POST', { domain, goal });
        state.selectedRunId = res.sandbox.runId;
        showToast('Opened external sandbox: ' + res.sandbox.outputDir, false);
        await refresh();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    refresh().catch((err) => showToast(err.message, true));
  </script>
</body>
</html>`;
}

/**
 * Optional developer inspection console (DevTools), located in examples/devtools outside the core framework.
 */
export function createReviewConsoleServer(
  options: ReviewConsoleOptions,
): ReviewConsoleServer {
  const { engine } = options;
  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 0;

  const adapterMap = new Map<string, HostStateAdapter>();
  for (const adapter of options.adapters) {
    adapterMap.set(adapter.domain, adapter);
  }

  const actorIds = Object.keys(options.actors);
  if (actorIds.length === 0) {
    throw new Error('createReviewConsoleServer requires at least one configured actor');
  }
  const defaultActorId = options.defaultActorId ?? actorIds[0];

  const resolveActor = (reqUrl: URL, req: IncomingMessage): ActorContext => {
    const headerId = req.headers['x-actor-id'];
    const queryId = reqUrl.searchParams.get('actor');
    const actorId =
      (typeof headerId === 'string' && headerId.trim()) ||
      (queryId && queryId.trim()) ||
      defaultActorId;
    const actor = options.actors[actorId];
    if (!actor) {
      throw new HttpRequestError(400, 'UNKNOWN_ACTOR', `Unknown actor ID: ${actorId}`);
    }
    return actor;
  };

  const requireAdapter = (domain: string): HostStateAdapter => {
    const adapter = adapterMap.get(domain);
    if (!adapter) {
      throw new HttpRequestError(400, 'UNKNOWN_DOMAIN', `Unregistered host domain: ${domain}`);
    }
    return adapter;
  };

  const requireTenantRun = (runId: string, actor: ActorContext): RunRecord => {
    const run = engine.getRun(runId);
    if (!run || run.actor.tenantId !== actor.tenantId) {
      throw new RunNotFoundError(runId);
    }
    return run;
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = req.method ?? 'GET';
    const reqUrl = new URL(req.url ?? '/', `http://${host}`);
    const pathname = reqUrl.pathname;

    if (method === 'GET' && pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(renderConsoleHtml(defaultActorId));
      return;
    }

    const actor = resolveActor(reqUrl, req);

    if (method === 'GET' && pathname === '/api/overview') {
      const domains = await Promise.all(
        Array.from(adapterMap.values()).map(async (adapter) => {
          let currentVersion = 0;
          try {
            currentVersion = await adapter.getCurrentVersion(actor);
          } catch {
            currentVersion = 0;
          }
          return {
            domain: adapter.domain,
            primaryOutputFile: adapter.primaryOutputFile,
            currentVersion,
          };
        }),
      );

      const recipes: RecipeRecord[] = [];
      const samples: SampleRecord[] = [];
      for (const adapter of adapterMap.values()) {
        recipes.push(
          ...(await engine.recipeRegistry.listRecipes(adapter.domain, actor.tenantId)),
        );
        samples.push(
          ...(await engine.sampleStore.listSamples(adapter.domain, actor.tenantId)),
        );
      }

      sendJson(res, 200, {
        ok: true,
        currentActor: {
          id: Object.entries(options.actors).find(([, v]) => v === actor)?.[0] ?? defaultActorId,
          ...actor,
        },
        actors: Object.entries(options.actors).map(([id, a]) => ({
          id,
          userId: a.userId,
          tenantId: a.tenantId,
          roles: a.roles,
        })),
        domains,
        openSandboxes: engine.listOpenSandboxes(actor.tenantId),
        runs: engine.listRuns({ tenantId: actor.tenantId }),
        recipes,
        samples,
        audit: engine.listAudit({ tenantId: actor.tenantId }),
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/audit') {
      const runId = reqUrl.searchParams.get('runId') ?? undefined;
      const domain = reqUrl.searchParams.get('domain') ?? undefined;
      sendJson(res, 200, {
        ok: true,
        events: engine.listAudit({ tenantId: actor.tenantId, runId, domain }),
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/runs/open-sandbox') {
      const body = await readJsonBody(req);
      const domain = String(body.domain ?? '');
      const goal = String(body.goal ?? 'External Agent sandbox task');
      const params =
        body.params && typeof body.params === 'object' && !Array.isArray(body.params)
          ? (body.params as Record<string, unknown>)
          : undefined;
      const adapter = requireAdapter(domain);
      const session = await engine.openSandboxRun({
        adapter,
        actor,
        goal,
        params,
      });
      sendJson(res, 201, {
        ok: true,
        sandbox: session.info,
        run: session.run,
      });
      return;
    }

    const replayMatch = /^\/api\/recipes\/([^/]+)\/replay$/.exec(pathname);
    if (method === 'POST' && replayMatch) {
      const recipeId = decodeURIComponent(replayMatch[1]);
      const recipe = await engine.recipeRegistry.getRecipe(recipeId, actor.tenantId);
      if (!recipe) {
        throw new HttpRequestError(404, 'RECIPE_NOT_FOUND', `Recipe not found: ${recipeId}`);
      }
      const adapter = requireAdapter(recipe.domain);
      const body = await readJsonBody(req);
      const params =
        body.params && typeof body.params === 'object' && !Array.isArray(body.params)
          ? (body.params as Record<string, unknown>)
          : undefined;
      const goal = typeof body.goal === 'string' ? body.goal : undefined;
      const run = await engine.replayRecipe({
        recipeId,
        adapter,
        actor,
        params,
        goal,
      });
      sendJson(res, 200, { ok: true, run });
      return;
    }

    const previewMatch = /^\/api\/runs\/([^/]+)\/preview$/.exec(pathname);
    if (method === 'GET' && previewMatch) {
      const runId = decodeURIComponent(previewMatch[1]);
      const run = requireTenantRun(runId, actor);
      if (!run.draft) {
        throw new HttpRequestError(404, 'DRAFT_NOT_FOUND', 'This run has no previewable draft artifacts yet');
      }
      const primary = run.draft.candidate.primaryFile;
      const content = run.draft.candidate.files[primary];
      if (content === undefined) {
        throw new HttpRequestError(404, 'PREVIEW_FILE_MISSING', `Primary artifact not found: ${primary}`);
      }
      const lower = primary.toLowerCase();
      const contentType =
        lower.endsWith('.html') || lower.endsWith('.htm')
          ? 'text/html; charset=utf-8'
          : lower.endsWith('.json')
            ? 'application/json; charset=utf-8'
            : 'text/plain; charset=utf-8';
      res.writeHead(200, {
        'Content-Type': contentType,
        'Content-Security-Policy':
          "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox",
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      });
      res.end(content);
      return;
    }

    const runGetMatch = /^\/api\/runs\/([^/]+)$/.exec(pathname);
    if (method === 'GET' && runGetMatch) {
      const runId = decodeURIComponent(runGetMatch[1]);
      const run = requireTenantRun(runId, actor);
      sendJson(res, 200, { ok: true, run });
      return;
    }

    const runActionMatch = /^\/api\/runs\/([^/]+)\/(verify|finalize|approve|reject|commit|rollback|promote-sample|promote-recipe)$/.exec(
      pathname,
    );
    if (method === 'POST' && runActionMatch) {
      const runId = decodeURIComponent(runActionMatch[1]);
      const action = runActionMatch[2];
      const run = requireTenantRun(runId, actor);
      const body = await readJsonBody(req);

      switch (action) {
        case 'verify': {
          const report = await engine.verifySandboxRun(runId, actor);
          sendJson(res, 200, { ok: true, report, run: engine.getRun(runId) });
          return;
        }
        case 'finalize': {
          const finalized = await engine.finalizeSandboxRun(runId, actor);
          sendJson(res, 200, { ok: true, run: finalized });
          return;
        }
        case 'approve': {
          const note = typeof body.note === 'string' ? body.note : undefined;
          const draft = await engine.approveDraft(runId, actor, note);
          sendJson(res, 200, { ok: true, draft, run: engine.getRun(runId) });
          return;
        }
        case 'reject': {
          const reason = String(body.reason ?? 'Review rejected');
          const updated = await engine.rejectDraft(runId, actor, reason);
          sendJson(res, 200, { ok: true, run: updated });
          return;
        }
        case 'commit': {
          const adapter = requireAdapter(run.domain);
          const commit = await engine.commitRun(runId, adapter, actor);
          sendJson(res, 200, { ok: true, commit, run: engine.getRun(runId) });
          return;
        }
        case 'rollback': {
          const adapter = requireAdapter(run.domain);
          const targetVersion = Number(body.targetVersion);
          if (!Number.isInteger(targetVersion) || targetVersion < 0) {
            throw new HttpRequestError(
              400,
              'INVALID_TARGET_VERSION',
              'targetVersion must be an integer >= 0',
            );
          }
          const reason = String(body.reason ?? 'Console one-click rollback');
          const rollback = await engine.rollbackRun(
            runId,
            adapter,
            actor,
            targetVersion,
            reason,
          );
          sendJson(res, 200, { ok: true, rollback, run: engine.getRun(runId) });
          return;
        }
        case 'promote-sample': {
          const title = String(body.title ?? `Live Sample (${run.domain})`);
          const tags = Array.isArray(body.tags) ? body.tags.map(String) : undefined;
          const note = typeof body.note === 'string' ? body.note : undefined;
          const sample = await engine.promoteRunToSample(runId, actor, {
            title,
            tags,
            note,
          });
          sendJson(res, 200, { ok: true, sample });
          return;
        }
        case 'promote-recipe': {
          const name = String(body.name ?? `${run.domain}_recipe`);
          const description = String(body.description ?? run.goal);
          const tags = Array.isArray(body.tags) ? body.tags.map(String) : undefined;
          const recipe = await engine.promoteRunToRecipe(runId, actor, {
            name,
            description,
            tags,
          });
          sendJson(res, 200, { ok: true, recipe });
          return;
        }
      }
    }

    throw new HttpRequestError(404, 'ROUTE_NOT_FOUND', `Route not found: ${method} ${pathname}`);
  };

  const server = createServer((req, res) => {
    void handleRequest(req, res).catch((err: unknown) => {
      if (err instanceof PermissionDeniedError) {
        sendJson(res, 403, {
          ok: false,
          code: err.code,
          message: err.message,
          requiredPermission: err.requiredPermission,
        });
        return;
      }
      if (err instanceof LifecycleGateError) {
        sendJson(res, 409, {
          ok: false,
          code: err.code,
          ruleErrors: err.ruleErrors,
          state: err.state,
          message: err.message,
        });
        return;
      }
      if (err instanceof RunNotFoundError || err instanceof TenantIsolationError) {
        sendJson(res, 404, {
          ok: false,
          code: err.code,
          message: err.message,
        });
        return;
      }
      if (err instanceof HttpRequestError) {
        sendJson(res, err.statusCode, {
          ok: false,
          code: err.code,
          message: err.message,
        });
        return;
      }
      sendJson(res, 500, {
        ok: false,
        code: 'INTERNAL_SERVER_ERROR',
        message: err instanceof Error ? err.message : String(err),
      });
    });
  });

  let activePort = requestedPort;
  let started = false;

  return {
    server,
    get port(): number {
      return activePort;
    },
    get url(): string {
      return `http://${host}:${activePort}`;
    },
    async start(): Promise<void> {
      if (started) return;
      await new Promise<void>((resolveStart, rejectStart) => {
        server.once('error', rejectStart);
        server.listen(requestedPort, host, () => {
          server.removeListener('error', rejectStart);
          const addr = server.address() as AddressInfo;
          activePort = addr.port;
          started = true;
          resolveStart();
        });
      });
    },
    async stop(): Promise<void> {
      if (!started) return;
      started = false;
      server.closeAllConnections?.();
      await new Promise<void>((resolveStop) => {
        server.close(() => resolveStop());
      });
    },
  };
}
