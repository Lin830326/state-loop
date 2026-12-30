// Built artifact smoke test (plain JavaScript, runnable on the lowest supported Node version):
// imports every package.json subpath, runs a zero-capability sandbox transform, CLI --version, and MCP initialize.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const pkg = createRequire(import.meta.url)('../package.json');

for (const subpath of Object.keys(pkg.exports)) {
  if (subpath === './package.json') continue;
  const specifier = pkg.name + subpath.slice(1);
  const mod = await import(specifier);
  assert.ok(Object.keys(mod).length > 0, `${specifier} has no exports`);
  console.log(`import ${specifier}: ok`);
}

const core = await import(pkg.name);
const result = await core.executeIsolatedTransform({
  sourceCode: '(state) => ({ n: state.n + 1 })',
  state: { n: 1 },
  params: {},
});
assert.deepEqual(result.nextState, { n: 2 });
assert.equal(result.executionMode, 'worker_permission');
console.log('sandbox transform: ok');

const workdir = mkdtempSync(join(tmpdir(), 'sl-smoke-'));
try {
  const run = (bin, args, input) =>
    execFileSync(process.execPath, [join(root, pkg.bin[bin]), ...args], {
      cwd: workdir,
      input,
      encoding: 'utf8',
      timeout: 30_000,
    });
  const version = run('state-loop', ['--version']);
  assert.ok(version.includes(pkg.version), `--version output does not include ${pkg.version}: ${version}`);
  console.log('cli --version: ok');

  const request = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke', version: '1' } },
  };
  const reply = JSON.parse(run('state-loop-mcp', [], `${JSON.stringify(request)}\n`).split('\n')[0]);
  assert.ok(reply.result?.serverInfo, `MCP initialize failed: ${JSON.stringify(reply)}`);
  console.log('mcp initialize: ok');
} finally {
  rmSync(workdir, { recursive: true, force: true });
}
console.log(`smoke ok: ${pkg.name}@${pkg.version} on ${process.version}`);
