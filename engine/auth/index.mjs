// Identifies HTTP callers: services and agents use API keys; humans use enterprise login. Zero external dependencies.
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, openSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { check_identity_gate } from './gates.mjs';

const KEY = /^sl_[A-Za-z0-9_-]{43}$/;
const FIELDS = new Set(['name', 'kind', 'id', 'tenant', 'sha256', 'expires', 'disabled']);
const isText = (value) => typeof value === 'string' && value !== '';

const hash = (key) => createHash('sha256').update(key).digest('hex');

/** Enforces rules from specs/http_entry.alang. Returns error code on failure, null on pass. */
function refusal(source, who, expired = false) {
  const result = check_identity_gate({ source, kind: who.kind, has_id: isText(who.id), has_tenant: isText(who.tenant), expired });
  return result.ok ? null : result.errors[0];
}

/** Reads the key file fail-closed: any invalid entry rejects the entire file so a typo never silently bypasses revocation. */
function read(file) {
  const wrong = (why) => { throw new Error(`Key file ${file} ${why}`); };
  let keys;
  try { ({ keys } = JSON.parse(readFileSync(file, 'utf8'))); } catch (error) { wrong(`cannot be parsed: ${error.message}`); }
  if (!Array.isArray(keys)) wrong('must contain a keys array');
  const [names, found] = [new Set(), new Map()];
  for (const key of keys) {
    const name = isText(key?.name) ? key.name : wrong('has an entry without name');
    const unknown = Object.keys(key).find((field) => !FIELDS.has(field));
    if (unknown) wrong(`entry ${name} has unknown field ${unknown}`);
    if (!/^[0-9a-f]{64}$/.test(key.sha256)) wrong(`entry ${name} has invalid sha256`);
    if (key.disabled !== undefined && typeof key.disabled !== 'boolean') wrong(`entry ${name} disabled must be a boolean`);
    if (key.expires !== undefined && !(isText(key.expires) && Date.parse(key.expires))) wrong(`entry ${name} expires is not a valid timestamp`);
    if (refusal('key', key)) wrong(`entry ${name} has invalid identity: kind must be agent or service with non-empty id and tenant`);
    if (names.has(name) || found.has(key.sha256)) wrong(`entry ${name} is duplicated`);
    names.add(name);
    found.set(key.sha256, key);
  }
  return found;
}

/** Opens a key file with automatic hot-reload on modification. Throws on parse errors (fail-closed). */
export function openKeys(file) {
  let [stamp, keys] = [null, null];
  const current = () => {
    const { mtimeMs, size, ino } = statSync(file);
    const now = `${mtimeMs}-${size}-${ino}`;
    if (now !== stamp) [keys, stamp] = [read(file), now];
    return keys;
  };
  current();
  return {
    identify(key) {
      const found = KEY.test(key) && current().get(hash(key));
      if (!found) return null;
      const expired = found.disabled === true || (found.expires !== undefined && Date.parse(found.expires) <= Date.now());
      return refusal('key', found, expired) ? null : { kind: found.kind, id: found.id, tenant: found.tenant, roles: [] };
    },
  };
}

/**
 * Combines API key authentication and enterprise login into `{ identify, handle }`. Both are optional.
 * `login` is an enterprise adapter `{ identify, handle }` that may only return human identities.
 */
export function createAuth({ keys, login } = {}) {
  const store = keys ? openKeys(keys) : null;
  return {
    async identify(request) {
      const [, key] = /^Bearer +(sl_.*)$/i.exec(request.headers.authorization ?? '') ?? [];
      if (key !== undefined) return store?.identify(key) ?? null; // Never fall back to login on an invalid API key
      const who = await login?.identify(request);
      if (!who || refusal('login', who)) return null;
      const roles = who.roles ?? [];
      return Array.isArray(roles) && roles.every(isText) ? { kind: 'human', id: who.id, tenant: who.tenant, roles } : null;
    },
    async handle(request, response) {
      return (await login?.handle?.(request, response)) ?? false;
    },
  };
}

/** Atomically updates the key file using an exclusive lock file to prevent concurrent writes and partial writes. */
function change(file, edit) {
  const draft = `${file}.new`;
  let handle;
  try {
    handle = openSync(draft, 'wx', 0o600);
  } catch (error) {
    throw error.code === 'EEXIST' ? new Error(`Another process is modifying this file. If not, remove ${draft} and retry`) : error;
  }
  try {
    const keys = statSync(file, { throwIfNoEntry: false }) ? [...read(file).values()] : [];
    const result = edit(keys);
    writeFileSync(handle, `${JSON.stringify({ keys }, null, 2)}\n`);
    closeSync(handle);
    handle = undefined;
    read(draft);
    renameSync(draft, file);
    return result;
  } catch (error) {
    if (handle !== undefined) closeSync(handle);
    rmSync(draft, { force: true });
    throw error;
  }
}

/** Issues a new API key. Plaintext is returned once; only its SHA-256 hash is stored. */
export function addKey(file, { name, kind, id, tenant, days }) {
  const key = `sl_${randomBytes(32).toString('base64url')}`;
  const expires = days === undefined ? {} : { expires: new Date(Date.now() + days * 86_400_000).toISOString() };
  change(file, (keys) => keys.push({ name, kind, id, tenant, sha256: hash(key), ...expires }));
  return key;
}

/** Disables an API key in place, preserving its audit record. */
export function disableKey(file, name) {
  change(file, (keys) => {
    const found = keys.find((key) => key.name === name);
    if (!found) throw new Error(`No key named ${name}`);
    found.disabled = true;
  });
}

/** Lists all keys without their SHA-256 hashes. */
export function listKeys(file) {
  return [...read(file).values()].map(({ sha256, ...key }) => key);
}
