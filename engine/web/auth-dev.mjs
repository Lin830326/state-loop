// Local development login adapter implementing the same `{ identify, handle }` interface as `engine/auth/`.
// Strictly restricted to loopback (127.0.0.1 / localhost / ::1); server.mjs refuses to start it in production.
import { randomBytes } from 'node:crypto';

const COOKIE_NAME = 'sl_approval_session';
const MAX_BODY_BYTES = 16 * 1024;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

export const DEFAULT_DEV_USERS = [
  { id: 'amy', tenant: 't1', roles: ['finance'], label: 'amy (finance)' },
  { id: 'bob', tenant: 't1', roles: ['manager'], label: 'bob (manager)' },
  { id: 'eve', tenant: 't1', roles: ['audit'], label: 'eve (audit)' },
];

/** Restricts redirect targets to same-origin relative paths to prevent open redirects. */
export function safeNext(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//')) return '/';
  if (/[\u0000-\u001f\u007f\\]/.test(raw)) return '/';
  return raw;
}

export function parseCookies(header = '') {
  const out = Object.create(null);
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(value);
  }
  return out;
}

function escapeHtml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function readFormBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    request.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('Request body too large'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => resolve(new URLSearchParams(Buffer.concat(chunks).toString('utf8'))));
    request.on('error', reject);
  });
}

function isSameOriginPost(request, expectedOrigin) {
  const origin = request.headers.origin;
  if (origin) return origin === expectedOrigin;
  const referer = request.headers.referer;
  if (referer) {
    try {
      return new URL(referer).origin === expectedOrigin;
    } catch {
      return false;
    }
  }
  return false;
}

function setSecurityHeaders(response) {
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Referrer-Policy', 'same-origin');
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  );
  response.setHeader('Cache-Control', 'no-store');
}

/**
 * Creates a local dev auth adapter backed by a fixed in-memory allowlist of test users.
 * Browser-submitted roles or arbitrary identities are never trusted.
 */
export function createDevAuth({ users = DEFAULT_DEV_USERS, expectedOrigin } = {}) {
  const userMap = new Map();
  for (const user of users) {
    const key = `${user.tenant}:${user.id}`;
    userMap.set(key, {
      kind: 'human',
      id: String(user.id),
      tenant: String(user.tenant),
      roles: Array.isArray(user.roles) ? user.roles.map(String) : [],
      label: user.label ? String(user.label) : `${user.id} (${user.tenant}${user.roles?.length ? ` / ${user.roles.join(', ')}` : ''})`,
    });
  }
  // Server-side opaque session map; browser only holds a random token cookie.
  const sessions = new Map();

  function getOrigin(request) {
    if (typeof expectedOrigin === 'function') return expectedOrigin(request);
    if (expectedOrigin) return expectedOrigin;
    return `http://${request.headers.host || '127.0.0.1'}`;
  }

  async function identify(request) {
    const token = parseCookies(request.headers.cookie)[COOKIE_NAME];
    if (!token) return null;
    const entry = sessions.get(token);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      sessions.delete(token);
      return null;
    }
    return { kind: 'human', id: entry.user.id, tenant: entry.user.tenant, roles: [...entry.user.roles] };
  }

  function renderLoginPage(next, errorMessage = '') {
    const options = [...userMap.entries()]
      .map(
        ([key, user]) =>
          `<option value="${escapeHtml(key)}">${escapeHtml(user.label)}</option>`,
      )
      .join('');
    const alertHtml = errorMessage
      ? `<p class="alert alert-error" role="alert">${escapeHtml(errorMessage)}</p>`
      : '';
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in · State-Loop Approval Desk</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="auth-body">
  <main class="auth-card" aria-labelledby="login-title">
    <p class="auth-env">Local dev login (127.0.0.1 only)</p>
    <h1 id="login-title">State-Loop Approval Desk</h1>
    <p class="auth-desc">Select a test account to review and approve changes waiting for you.</p>
    ${alertHtml}
    <form method="post" action="/auth/login" class="auth-form">
      <input type="hidden" name="next" value="${escapeHtml(next)}">
      <label class="field-label" for="account">Test account</label>
      <select id="account" name="account" class="field-select" required>${options}</select>
      <button type="submit" class="btn btn-primary btn-full">Sign in</button>
    </form>
  </main>
</body>
</html>`;
  }

  async function handle(request, response) {
    const url = new URL(request.url || '/', 'http://127.0.0.1');
    const pathname = url.pathname;
    if (pathname !== '/auth/login' && pathname !== '/auth/callback' && pathname !== '/auth/logout') {
      return false;
    }
    setSecurityHeaders(response);

    if (pathname === '/auth/login' && request.method === 'GET') {
      const next = safeNext(url.searchParams.get('next') || '/');
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      response.end(renderLoginPage(next));
      return true;
    }

    if (pathname === '/auth/login' && request.method === 'POST') {
      if (!isSameOriginPost(request, getOrigin(request))) {
        response.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        response.end('Cross-origin request rejected');
        return true;
      }
      const form = await readFormBody(request);
      const next = safeNext(form.get('next') || '/');
      const accountKey = form.get('account') || '';
      const user = userMap.get(accountKey);
      if (!user) {
        response.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        response.end(renderLoginPage(next, 'Unknown test account'));
        return true;
      }
      const token = randomBytes(32).toString('base64url');
      sessions.set(token, { user, expiresAt: Date.now() + SESSION_TTL_MS });
      response.writeHead(303, {
        Location: next,
        'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/`,
      });
      response.end();
      return true;
    }

    if (pathname === '/auth/callback') {
      const next = safeNext(url.searchParams.get('next') || '/');
      response.writeHead(303, { Location: `/auth/login?next=${encodeURIComponent(next)}` });
      response.end();
      return true;
    }

    if (pathname === '/auth/logout' && request.method === 'POST') {
      if (!isSameOriginPost(request, getOrigin(request))) {
        response.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        response.end('Cross-origin request rejected');
        return true;
      }
      const token = parseCookies(request.headers.cookie)[COOKIE_NAME];
      if (token) sessions.delete(token);
      response.writeHead(303, {
        Location: '/auth/login',
        'Set-Cookie': `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`,
      });
      response.end();
      return true;
    }

    response.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('Method not allowed');
    return true;
  }

  return { isDev: true, identify, handle };
}
