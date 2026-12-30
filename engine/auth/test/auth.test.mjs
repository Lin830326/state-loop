import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { GATES, generate } from '../gates.build.mjs';
import { check_entry_gate, check_identity_gate, check_session_gate } from '../gates.mjs';
import { addKey, createAuth, disableKey, listKeys } from '../index.mjs';

const CLI = fileURLToPath(new URL('../cli.mjs', import.meta.url));
const BOT = { name: 'bot-1', kind: 'agent', id: 'bot', tenant: 't1' };
const has = (program) => spawnSync(program, ['--version']).status === 0;

let dir, file;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'sl-keys-')); file = join(dir, 'keys.json'); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const bearer = (key) => ({ headers: { authorization: `Bearer ${key}` } });
const write = (...keys) => writeFileSync(file, JSON.stringify({ keys }));
const entry = (key, extra) => ({ ...BOT, sha256: createHash('sha256').update(key).digest('hex'), ...extra });

test('API key determines identity and plaintext is never stored in file', async () => {
  const key = addKey(file, BOT);
  addKey(file, { name: 'erp', kind: 'service', id: 'erp', tenant: 't2', days: 1 });
  assert.match(key, /^sl_[\w-]{43}$/);
  assert.ok(!readFileSync(file, 'utf8').includes(key.slice(3)));
  const auth = createAuth({ keys: file });
  assert.deepEqual(await auth.identify(bearer(key)), { kind: 'agent', id: 'bot', tenant: 't1', roles: [] });
  assert.equal(await auth.handle({}, {}), false);
  for (const headers of [{}, { authorization: '' }, { authorization: key }, { authorization: `Basic ${key}` }, { authorization: `Bearer ${key}x` }, { authorization: `Bearer ${key}, ${key}` }, { authorization: `Bearer ${key.slice(0, -1)}` }, { authorization: 'Bearer sl_' }]) {
    assert.equal(await auth.identify({ headers }), null, JSON.stringify(headers));
  }
});

test('key rotation supports overlap and disabling takes effect immediately without restart', async () => {
  const old = addKey(file, BOT);
  const auth = createAuth({ keys: file });
  const fresh = addKey(file, { ...BOT, name: 'bot-2' });
  assert.deepEqual(await auth.identify(bearer(old)), await auth.identify(bearer(fresh)));
  disableKey(file, 'bot-1');
  assert.equal(await auth.identify(bearer(old)), null);
  assert.equal((await auth.identify(bearer(fresh))).id, 'bot');
  assert.deepEqual(listKeys(file).map(({ name, disabled }) => [name, disabled]), [['bot-1', true], ['bot-2', undefined]]);
  assert.throws(() => disableKey(file, 'x'), /No key named x/);
  assert.throws(() => addKey(file, BOT), /duplicated/);
  assert.ok(!existsSync(`${file}.new`));
});

test('expired keys are rejected', async () => {
  const key = `sl_${'a'.repeat(43)}`;
  const at = async (expires) => { write(entry(key, { expires })); return createAuth({ keys: file }).identify(bearer(key)); };
  assert.equal(await at('2020-01-01'), null);
  assert.equal((await at('2999-01-01')).id, 'bot');
});

test('API keys can never identify humans and malformed key files are rejected fail-closed', async () => {
  const key = `sl_${'a'.repeat(43)}`;
  for (const [extra, why] of [
    [{ kind: 'human' }, /invalid identity/], [{ kind: 'admin' }, /invalid identity/], [{ id: '' }, /invalid identity/], [{ tenant: undefined }, /invalid identity/],
    [{ disable: true }, /unknown field disable/], [{ roles: ['boss'] }, /unknown field roles/], [{ disabled: 'yes' }, /disabled/],
    [{ expires: 'soon' }, /expires/], [{ sha256: key }, /sha256/], [{ name: '' }, /name/],
  ]) {
    write(entry(key, extra));
    assert.throws(() => createAuth({ keys: file }), why);
  }
  assert.throws(() => addKey(file, { ...BOT, kind: 'human' }), /name/); // Existing file is already malformed
  rmSync(file);
  assert.throws(() => addKey(file, { ...BOT, kind: 'human' }), /invalid identity/);
  assert.ok(!existsSync(file));
});

test('corrupting the key file at runtime rejects all callers fail-closed', async () => {
  const key = addKey(file, BOT);
  const auth = createAuth({ keys: file });
  writeFileSync(file, '{');
  await assert.rejects(auth.identify(bearer(key)), /cannot be parsed/);
  await assert.rejects(auth.identify(bearer(key)), /cannot be parsed/); // Never falls back to stale cache
});

test('enterprise login only returns human identities and API keys take precedence', async () => {
  const key = addKey(file, BOT);
  let who, handled = 0;
  const auth = createAuth({ keys: file, login: { identify: async () => who, handle: async () => { handled += 1; return true; } } });
  who = { kind: 'human', id: 'amy', tenant: 't1', roles: ['finance'], extra: 1 };
  assert.deepEqual(await auth.identify({ headers: {} }), { kind: 'human', id: 'amy', tenant: 't1', roles: ['finance'] });
  assert.equal((await auth.identify({ headers: { authorization: 'Bearer company-token' } })).id, 'amy'); // Non-sl_ bearer token delegates to enterprise login
  assert.equal((await auth.identify(bearer(key))).id, 'bot');
  assert.equal(await auth.identify(bearer(`sl_${'x'.repeat(43)}`)), null);
  for (who of [null, undefined, {}, { ...who, kind: 'agent' }, { ...who, kind: 'service' }, { kind: 'human', id: '', tenant: 't1' }, { kind: 'human', id: 'a' }, { kind: 'human', id: 7, tenant: 't1' }, { kind: 'human', id: 'a', tenant: 't1', roles: 'boss' }, { kind: 'human', id: 'a', tenant: 't1', roles: [7] }]) {
    assert.equal(await auth.identify({ headers: {} }), null, JSON.stringify(who));
  }
  assert.equal(await auth.handle({}, {}), true);
  assert.equal(handled, 1);
});

test('CLI commands', () => {
  const run = (...args) => { const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' }); return [r.status, r.stdout, r.stderr]; };
  const [code, key] = run('new', '--keys', file, '--name', 'bot-1', '--kind', 'agent', '--id', 'bot', '--tenant', 't1', '--days', '30');
  assert.equal(code, 0);
  assert.match(key, /^sl_[\w-]{43}\n$/);
  assert.match(run('list', '--keys', file)[1], /^bot-1\tagent:bot\tt1\texpires 20/);
  assert.equal(run('disable', '--keys', file, '--name', 'bot-1')[0], 0);
  assert.match(run('list', '--keys', file)[1], /disabled/);
  const wrong = [[], ['new'], ['new', '--keys', file], ['list', '--keys', file, '--name', 'x'], ['oops', '--keys', file], ['list', '--key', file],
    ['new', '--keys', file, '--name', 'a', '--kind', 'human', '--id', 'amy', '--tenant', 't1'], ['new', '--keys', file, '--name', 'a', '--kind', 'agent', '--id', 'b', '--tenant', 't1', '--days', '0']];
  for (const args of wrong) assert.deepEqual(run(...args).slice(0, 2), [1, ''], args.join(' '));
  assert.equal(listKeys(file).length, 1);
});

test('gates.mjs matches specs/http_entry.alang', { skip: has('alang') && has('z3') ? false : 'alang or z3 not installed' }, () => {
  assert.equal(readFileSync(GATES, 'utf8').replaceAll('\r\n', '\n'), generate().replaceAll('\r\n', '\n'));
});

test('exhaustive rule truth table', () => {
  const two = [true, false];
  for (const source of ['key', 'login']) for (const kind of ['agent', 'human', 'service']) for (const has_id of two) for (const has_tenant of two) for (const expired of two) {
    assert.equal(check_identity_gate({ source, kind, has_id, has_tenant, expired }).ok, has_id && has_tenant && !expired && (source === 'login') === (kind === 'human'));
  }
  for (const entry of ['call', 'watch', 'mcp']) for (const kind of ['agent', 'human', 'service']) for (const authenticated of two) for (const has_origin of two) for (const origin_listed of two) {
    assert.equal(check_entry_gate({ entry, kind, authenticated, has_origin, origin_listed }).ok, authenticated && (!has_origin || origin_listed) && (entry !== 'mcp' || kind === 'agent'));
  }
  for (const exists of two) for (const same_identity of two) assert.equal(check_session_gate({ exists, same_identity }).ok, exists && same_identity);
});
