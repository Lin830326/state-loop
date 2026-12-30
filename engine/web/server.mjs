// State-Loop Approval Web UI server using only Node.js built-ins and the Node SDK.
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Engine, EngineError } from '../sdk/node/index.mjs';
import { decideLesson, readLessons } from './lessons.mjs';
import { listWaitingForMe } from './pending.mjs';
import { buildDetailView, buildListItem, describeOutcome, visible } from './present.mjs';

const PUBLIC_DIR = fileURLToPath(new URL('public', import.meta.url));
const MAX_JSON_BYTES = 64 * 1024;
/** Longer than common reverse-proxy idle timeouts (nginx 60s, Caddy 2m) so the proxy closes first. */
const KEEP_ALIVE = 180_000;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
const LOOPBACK_HOST_HEADER = /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
};

const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

export function isLoopbackHost(host) {
  return LOOPBACK_HOSTS.has(String(host || '').toLowerCase());
}

function setCommonHeaders(response) {
  response.setHeader('Content-Security-Policy', CSP);
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Referrer-Policy', 'same-origin');
  response.setHeader('X-Frame-Options', 'DENY');
}

function sendJson(response, status, body) {
  setCommonHeaders(response);
  response.setHeader('Cache-Control', 'no-store');
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(body));
}

function readJsonBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    request.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BYTES) {
        const err = new Error('Request body too large');
        err.status = 413;
        reject(err);
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('Request body must be a JSON object');
          err.status = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch {
        const err = new Error('Request body is not valid JSON');
        err.status = 400;
        reject(err);
      }
    });
    request.on('error', reject);
  });
}

function checkSameOrigin(request, expectedOrigin) {
  const origin = request.headers.origin;
  if (!origin) return false;
  return origin === expectedOrigin;
}

function loadStaticFiles() {
  const files = new Map();
  for (const name of ['index.html', 'lessons.html', 'styles.css', 'common.js', 'app.js', 'lessons.js']) {
    files.set(`/${name}`, {
      body: readFileSync(join(PUBLIC_DIR, name)),
      type: MIME[extname(name)],
    });
  }
  files.set('/', files.get('/index.html'));
  files.set('/lessons', files.get('/lessons.html'));
  return files;
}

/**
 * Creates the Approval Web UI server.
 *
 * - `auth` must implement `{ identify(request), handle(request, response) }` matching `engine/auth/`.
 * - When `auth.isDev === true`, `host` must be loopback (`127.0.0.1`, `localhost`, or `::1`) and `production` must be false.
 */
export function createApprovalServer({
  db,
  config,
  engine: existingEngine,
  enginePath,
  auth,
  host = '127.0.0.1',
  port = 0,
  production = process.env.NODE_ENV === 'production',
  publicOrigin = null,
  listPending = listWaitingForMe,
} = {}) {
  if (!auth || typeof auth.identify !== 'function' || typeof auth.handle !== 'function') {
    throw new Error('Missing auth adapter (must provide identify and handle functions)');
  }
  if (auth.isDev) {
    if (production) {
      throw new Error('Local dev auth is forbidden in production; configure an enterprise login module from engine/auth/');
    }
    if (!isLoopbackHost(host)) {
      throw new Error(`Local dev auth may only bind to loopback; refusing to listen on ${host}`);
    }
  }

  const ownsEngine = !existingEngine;
  const engine = existingEngine ?? new Engine({ db, config, ...(enginePath ? { engine: enginePath } : {}) });
  const staticFiles = loadStaticFiles();
  let boundPort = port;

  function expectedOrigin(request) {
    if (publicOrigin) return publicOrigin;
    const reqHost = request.headers.host || `${host}:${boundPort}`;
    return `http://${reqHost}`;
  }

  async function requireHuman(request, response) {
    const identity = await auth.identify(request);
    if (!identity || identity.kind !== 'human' || !identity.id || !identity.tenant) {
      sendJson(response, 401, { ok: false, code: 'E_UNAUTHENTICATED', message: 'Please sign in first' });
      return null;
    }
    const roles = Array.isArray(identity.roles) ? identity.roles.map(String) : [];
    return {
      identity: { kind: 'human', id: String(identity.id), tenant: String(identity.tenant), roles },
      actor: engine.human(String(identity.id), { tenant: String(identity.tenant), roles }),
    };
  }

  /** Validates same-origin, human session, and JSON object body for mutating endpoints. */
  async function readDecision(request, response) {
    if (!checkSameOrigin(request, expectedOrigin(request))) {
      sendJson(response, 403, { ok: false, code: 'E_ORIGIN', message: 'Cross-origin write request rejected' });
      return null;
    }
    const session = await requireHuman(request, response);
    if (!session) return null;
    try {
      return { session, body: await readJsonBody(request) };
    } catch (error) {
      sendJson(response, error.status || 400, { ok: false, code: 'E_INPUT', message: error.message });
      return null;
    }
  }

  async function loadDetail(actor, changeId) {
    const { change, waitingFor } = await actor.call('change.get', { change: changeId });
    const currentState = await actor.call('state.read', { entity: change.entity });
    let undoneOriginal = null;
    if (change.undoOf && currentState.version === null) {
      try {
        const orig = await actor.call('change.get', { change: change.undoOf });
        undoneOriginal = orig.change;
      } catch {
        undoneOriginal = null;
      }
    }
    return buildDetailView({ change, waitingFor, currentState, undoneOriginal, now: Date.now() });
  }

  async function onRequest(request, response) {
    try {
      // Mitigate DNS rebinding against passwordless dev auth by requiring a loopback Host header.
      if (auth.isDev && !LOOPBACK_HOST_HEADER.test(request.headers.host ?? '')) {
        sendJson(response, 403, { ok: false, code: 'E_HOST', message: 'Local dev login only accepts 127.0.0.1, localhost, or [::1] Host headers' });
        return;
      }

      if (await auth.handle(request, response)) return;

      const url = new URL(request.url || '/', 'http://127.0.0.1');
      const pathname = url.pathname;

      if (request.method === 'GET' && staticFiles.has(pathname)) {
        const asset = staticFiles.get(pathname);
        if (asset.type === MIME['.html']) {
          const identity = await auth.identify(request);
          if (!identity) {
            setCommonHeaders(response);
            response.writeHead(302, { Location: `/auth/login?next=${encodeURIComponent(pathname + url.search)}` });
            response.end();
            return;
          }
        }
        setCommonHeaders(response);
        response.setHeader('Cache-Control', 'no-store');
        response.writeHead(200, { 'Content-Type': asset.type });
        response.end(asset.body);
        return;
      }

      if (request.method === 'GET' && pathname === '/api/me') {
        const session = await requireHuman(request, response);
        if (!session) return;
        sendJson(response, 200, {
          ok: true,
          user: {
            id: visible(session.identity.id),
            tenant: visible(session.identity.tenant),
            roles: session.identity.roles.map((r) => visible(r)),
          },
        });
        return;
      }

      if (request.method === 'GET' && pathname === '/api/pending') {
        const session = await requireHuman(request, response);
        if (!session) return;
        const { changes, truncated } = await listPending(session.actor);
        const now = Date.now();
        sendJson(response, 200, {
          ok: true,
          items: changes.map((c) => buildListItem(c, now)),
          truncated,
        });
        return;
      }

      const detailMatch = pathname.match(/^\/api\/changes\/([^/]+)$/);
      if (request.method === 'GET' && detailMatch) {
        const session = await requireHuman(request, response);
        if (!session) return;
        const changeId = decodeURIComponent(detailMatch[1]);
        try {
          const detail = await loadDetail(session.actor, changeId);
          sendJson(response, 200, { ok: true, detail });
        } catch (error) {
          handleEngineError(response, error);
        }
        return;
      }

      const decideMatch = pathname.match(/^\/api\/changes\/([^/]+)\/decide$/);
      if (request.method === 'POST' && decideMatch) {
        const write = await readDecision(request, response);
        if (!write) return;
        const { session, body } = write;
        const changeId = decodeURIComponent(decideMatch[1]);
        const { decision, digest, reason } = body;
        if (!['approve', 'return', 'reject'].includes(decision)) {
          sendJson(response, 400, { ok: false, code: 'E_INPUT', message: 'decision must be approve, return, or reject' });
          return;
        }
        if (typeof digest !== 'string' || !digest) {
          sendJson(response, 400, { ok: false, code: 'E_INPUT', message: 'Missing screen digest' });
          return;
        }
        if ((decision === 'return' || decision === 'reject') && (typeof reason !== 'string' || !reason.trim())) {
          sendJson(response, 400, { ok: false, code: 'E_REASON_REQUIRED', message: 'A reason is required to return or reject a change' });
          return;
        }

        // Forward the client-supplied digest verbatim; never re-read and overwrite it server-side.
        const input = {
          change: changeId,
          decision,
          digest,
          via: 'web',
          ...(typeof reason === 'string' && reason.trim() ? { reason: reason.trim() } : {}),
        };
        try {
          const result = await session.actor.call('change.decide', input);
          const outcome = describeOutcome(result, decision);
          const detail = await loadDetail(session.actor, changeId).catch(() => null);
          sendJson(response, 200, { ok: true, outcome, state: result.change.state, detail });
        } catch (error) {
          if (error instanceof EngineError && (error.code === 'E_CONTENT_CHANGED' || error.code === 'E_STATE' || error.code === 'E_EXPIRED')) {
            // Return the latest snapshot for human re-review; never auto-retry on conflict.
            const refreshed = await loadDetail(session.actor, changeId).catch(() => null);
            const message =
              error.code === 'E_CONTENT_CHANGED'
                ? 'This change was modified after you opened it. Your decision was not applied; please review the updated content.'
                : error.code === 'E_EXPIRED'
                  ? 'This change has expired. Your decision was not applied.'
                  : error.details?.reason === 'policy_changed'
                    ? 'The policy for this entity changed and the engine re-validated the change. Your decision was not applied; please review the latest state.'
                    : 'This change state has already changed (possibly decided by someone else). Your decision was not applied; please review the latest state.';
            sendJson(response, 409, { ok: false, code: error.code, message, refreshed });
            return;
          }
          handleEngineError(response, error);
        }
        return;
      }

      if (request.method === 'GET' && pathname === '/api/lessons') {
        const session = await requireHuman(request, response);
        if (!session) return;
        try {
          sendJson(response, 200, { ok: true, board: await readLessons(session.actor) });
        } catch (error) {
          handleEngineError(response, error);
        }
        return;
      }

      const lessonMatch = pathname.match(/^\/api\/lessons\/([^/]+)\/decide$/);
      if (request.method === 'POST' && lessonMatch) {
        const write = await readDecision(request, response);
        if (!write) return;
        const { decision, status } = write.body;
        if (!['approve', 'archive'].includes(decision) || !['proposed', 'active'].includes(status)) {
          sendJson(response, 400, { ok: false, code: 'E_INPUT', message: 'decision must be approve or archive, and status must be proposed or active' });
          return;
        }
        try {
          const { outcome, board } = await decideLesson(write.session.actor, decodeURIComponent(lessonMatch[1]), { decision, status });
          if (outcome) sendJson(response, 200, { ok: true, outcome, board });
          else sendJson(response, 409, { ok: false, code: 'E_STATE', message: 'This lesson was already updated; your decision was not applied.', board });
        } catch (error) {
          handleEngineError(response, error);
        }
        return;
      }

      sendJson(response, 404, { ok: false, code: 'E_NOT_FOUND', message: 'Route not found' });
    } catch (error) {
      // Log error code/type only to avoid leaking sensitive payloads.
      console.error('approval-web error:', error?.code || error?.name || 'Error');
      if (!response.headersSent) {
        sendJson(response, 500, { ok: false, code: 'E_INTERNAL', message: 'Internal server error; refresh and check the latest state' });
      }
    }
  }

  function handleEngineError(response, error) {
    if (!(error instanceof EngineError)) {
      sendJson(response, 500, { ok: false, code: 'E_INTERNAL', message: 'Unable to process request; please try again' });
      return;
    }
    const statusMap = {
      E_NOT_FOUND: 404,
      E_SELF_APPROVAL: 403,
      E_NOT_APPROVER: 403,
      E_ALREADY_DECIDED: 409,
      E_ACTOR_KIND: 403,
      E_REASON_REQUIRED: 400,
      E_INPUT: 400,
      E_ENTITY_BUSY: 409,
    };
    const status = statusMap[error.code] ?? 400;
    sendJson(response, status, {
      ok: false,
      code: error.code,
      message: visible(error.reason),
      retry: error.retry,
    });
  }

  const server = createServer({ keepAliveTimeout: KEEP_ALIVE }, onRequest);

  return {
    server,
    engine,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          boundPort = typeof addr === 'object' && addr ? addr.port : port;
          resolve({ host, port: boundPort, url: `http://${host}:${boundPort}` });
        });
      });
    },
    async close() {
      const closed = new Promise((resolve) => server.close(() => resolve()));
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await closed;
      if (ownsEngine) await engine.close();
    },
  };
}
