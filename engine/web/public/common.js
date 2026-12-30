// Shared browser helpers. Always use textContent (never innerHTML).

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function setAlert(node, tone, text) {
  node.className = `alert${tone ? ` alert-${tone}` : ''}`;
  node.textContent = text;
  node.hidden = !text;
}

function redirectToLogin() {
  const next = encodeURIComponent(window.location.pathname + window.location.search);
  window.location.assign(`/auth/login?next=${next}`);
}

export async function apiGet(path) {
  const res = await fetch(path, { credentials: 'same-origin', cache: 'no-store' });
  if (res.status === 401) {
    redirectToLogin();
    return null;
  }
  const data = await res.json().catch(() => ({ ok: false, message: 'Failed to parse server response' }));
  if (!res.ok || !data.ok) {
    const err = new Error(data.message || `Request failed (HTTP ${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export async function apiPost(path, payload) {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (res.status === 401) {
    redirectToLogin();
    return null;
  }
  const data = await res.json().catch(() => ({ ok: false, message: 'Failed to parse server response' }));
  return { status: res.status, ok: res.ok && Boolean(data.ok), data };
}

export async function showUser(badge) {
  const me = await apiGet('/api/me');
  if (!me) return null;
  const roleText = me.user.roles.length > 0 ? ` (${me.user.roles.join(', ')})` : '';
  badge.textContent = `${me.user.id}${roleText} · ${me.user.tenant}`;
  return me.user;
}
