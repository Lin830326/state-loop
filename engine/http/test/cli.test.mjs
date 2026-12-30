import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { writeFileSync } from 'node:fs';
import { start } from '../testing/helpers.mjs';

const CLI = fileURLToPath(new URL('../cli.mjs', import.meta.url));

test('CLI: wires enterprise login and binds loopback by default', async () => {
  const t = await start();
  const login = join(t.dir, 'login-adapter.mjs');
  writeFileSync(login, "export const identify = async ({ headers }) => (headers['x-sso'] ? { kind: 'human', id: headers['x-sso'], tenant: 't1', roles: [] } : null);\nexport const handle = async (request, response) => { if (request.url !== '/auth/login') return false; response.end('hi'); return true; };\n");
  const child = spawn(process.execPath, [CLI, '--db', t.db, '--config', t.config, '--keys', t.keys, '--login', login, '--port', '0']);
  try {
    let [out, err] = ['', ''];
    child.stdout.on('data', (text) => { out += text; });
    const url = await new Promise((done, fail) => {
      child.stderr.on('data', (text) => { err += text; const found = /http:\/\/127\.0\.0\.1:\d+/.exec(err); if (found) done(found[0]); });
      child.on('exit', () => fail(new Error(err)));
    });
    const ask = async (headers) => (await fetch(`${url}/v1/call`, { method: 'POST', headers, body: '{"v":1,"id":"1","op":"change.list","input":{}}' })).status;
    assert.deepEqual([await ask({ 'X-SSO': 'amy' }), await ask({ Authorization: `Bearer ${t.key('bot')}` }), await ask({})], [200, 200, 401]);
    assert.equal(await (await fetch(`${url}/auth/login`)).text(), 'hi');
    assert.deepEqual(out.trim().split('\n').slice(0, 3).map((line) => JSON.parse(line).who), ['human:amy@t1', 'agent:bot@t1', null]);
    assert.ok(!err.includes('without TLS'));
  } finally {
    child.kill();
    await new Promise((done) => { child.exitCode === null && child.signalCode === null ? child.on('exit', done) : done(); });
    await t.close();
  }
});

test('CLI: rejects invalid arguments without starting', async () => {
  const t = await start();
  try {
    const good = ['--db', t.db, '--config', t.config, '--keys', t.keys];
    for (const [args, why] of [[[], 'Usage:'], [good.slice(0, 4), 'Usage:'], [[...good, '--oops'], 'Usage:'], [[...good, '--port', 'x'], '--port'], [[...good, '--origin', 'https://a.example/x'], '--origin'], [[...good.slice(0, 5), `${t.keys}x`], 'ENOENT']]) {
      const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 20_000 });
      assert.deepEqual([status, stdout], [1, ''], args.join(' '));
      assert.ok(stderr.includes(why), stderr);
    }
  } finally { await t.close(); }
});
