/**
 * The sl-runner image copies only a minimal file set: compare the import closure against COPY entries so new dependencies are not missed.
 * Requires neither docker nor alang.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, posix, resolve } from 'node:path';
import { test } from 'node:test';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT = resolve(import.meta.dirname, '..');
const ENTRY = 'src/runner/cli.ts';

/** Runtime import closure (`import type` / `export type` are erased by type stripping and excluded) */
function importClosure(entry: string): string[] {
  const seen = new Set<string>();
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    const code = readFileSync(join(ROOT, file), 'utf8')
      .replace(/^\s*(import|export)\s+type\s[^;]*?from\s*['"][^'"]+['"];?/gm, '');
    for (const m of code.matchAll(/(?:\bfrom\s*|^\s*import\s*|\bimport\s*\(\s*)['"](\.\.?\/[^'"]+)['"]/gm)) {
      queue.push(posix.join(posix.dirname(file), m[1]!));
    }
  }
  return [...seen].sort();
}

/** COPY sources in Dockerfile.runner (excluding cross-stage copies) */
function copySources(): string[] {
  return readFileSync(join(ROOT, 'Dockerfile.runner'), 'utf8')
    .split(/\r?\n/)
    .filter((line) => /^COPY\s/.test(line))
    .flatMap((line) => line.split(/\s+/).slice(1).filter((arg) => !arg.startsWith('--')).slice(0, -1))
    .map((source) => source.replace(/^\.\//, ''));
}

test('Dockerfile.runner COPY list covers the entire import closure of the runner entrypoint', () => {
  const sources = copySources();
  for (const source of sources) assert.ok(existsSync(join(ROOT, source)), `COPY source does not exist: ${source}`);
  const covered = (file: string): boolean =>
    sources.some((source) => file === source || (source.endsWith('/') && file.startsWith(source)));
  const closure = importClosure(ENTRY);
  assert.ok(closure.includes('src/kernel/store.ts'), 'closure resolution failed');
  assert.deepEqual(closure.filter((file) => !covered(file)), []);
});

test('runner starts using only the files in the COPY list', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-image-'));
  try {
    for (const source of copySources()) {
      const from = join(ROOT, source);
      cpSync(from, join(dir, source), { recursive: statSync(from).isDirectory() });
    }
    // runner rejects port 0; borrow a free port from the OS first
    const probe = createServer();
    await new Promise<void>((done) => probe.listen(0, '127.0.0.1', done));
    const { port } = probe.address() as AddressInfo;
    await new Promise<void>((done) => probe.close(() => done()));
    const child = spawn(process.execPath, ['--no-warnings', ENTRY], {
      cwd: dir,
      env: { ...process.env, SL_RUNNER_HOST: '127.0.0.1', SL_RUNNER_PORT: String(port), SL_RUNNER_SOCKET_PATH: '' },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let out = '';
    child.stdout.on('data', (c: Buffer) => (out += c.toString('utf8')));
    child.stderr.on('data', (c: Buffer) => (out += c.toString('utf8')));
    const exited = new Promise<void>((done) => child.once('close', () => done()));
    const end = Date.now() + 10_000;
    while (!out.includes('sl_runner_started') && child.exitCode === null && Date.now() < end) {
      await new Promise((r) => setTimeout(r, 25));
    }
    child.kill();
    await exited;
    assert.match(out, /sl_runner_started/);
  } finally {
    await removeTempDir(dir);
  }
});
