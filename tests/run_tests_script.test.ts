import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { test } from 'node:test';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT = resolve(import.meta.dirname, '..');
const onDisk = ['generated', 'tests']
  .flatMap((dir) =>
    readdirSync(join(ROOT, dir))
      .filter((name) => name.endsWith('.test.ts'))
      .map((name) => `${dir}/${name}`),
  )
  .sort();

/** Compute the test files actually executed by a package.json script */
function filesRunBy(script: 'test' | 'test:node'): string[] {
  const { scripts } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
    scripts: Record<string, string>;
  };
  const [command, ...args] = scripts[script]!.split(' ');
  assert.equal(command, 'node');
  if (args[0] === '--test') return args.slice(1).sort();
  return execFileSync(process.execPath, [...args, '--list'], { cwd: ROOT, encoding: 'utf8' })
    .trim()
    .split('\n')
    .sort();
}

test('npm test runs every test file without editing package.json', () => {
  assert.deepEqual(filesRunBy('test'), onDisk);
});

test('npm run test:node skips only listed alang test files and fails when a listed file does not exist', async () => {
  const { NEEDS_ALANG, selectTests } = await import('../scripts/run-tests.ts');
  assert.deepEqual(
    filesRunBy('test:node'),
    onDisk.filter((file) => !NEEDS_ALANG.includes(file)),
  );
  assert.throws(() => selectTests(ROOT, true, ['tests/removed.test.ts']), /removed/);
});

test('test concurrency is capped unless explicitly specified', async () => {
  const { concurrencyArgs } = await import('../scripts/run-tests.ts');
  assert.deepEqual([1, 2, 4, 64].map((cpus) => concurrencyArgs([], cpus)[0]), [
    '--test-concurrency=1', '--test-concurrency=1', '--test-concurrency=3', '--test-concurrency=4',
  ]);
  assert.deepEqual(concurrencyArgs(['--test-concurrency=9'], 64), []);
});

test('test:node strips alang from PATH so misplaced alang tests fail locally', async () => {
  const { envWithoutAlang } = await import('../scripts/run-tests.ts');
  const root = mkdtempSync(join(tmpdir(), 'sl-path-'));
  try {
    const withAlang = join(root, 'with-alang');
    const plain = join(root, 'plain');
    mkdirSync(withAlang);
    mkdirSync(plain);
    writeFileSync(join(withAlang, process.platform === 'win32' ? 'alang.exe' : 'alang'), '');
    const env = envWithoutAlang({ Path: [withAlang, plain].join(delimiter), KEEP: '1' });
    assert.deepEqual(env, { Path: plain, KEEP: '1' });
  } finally {
    await removeTempDir(root);
  }
});
