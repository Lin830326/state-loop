import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';

const ROOT = resolve(import.meta.dirname, '..');
const onDisk = ['generated', 'tests']
  .flatMap((dir) =>
    readdirSync(join(ROOT, dir))
      .filter((name) => name.endsWith('.test.ts'))
      .map((name) => `${dir}/${name}`),
  )
  .sort();

/** 依 package.json 的指令內容，算出實際會執行的測試檔 */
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

test('npm test 執行每一個測試檔，新增檔案不需改 package.json', () => {
  assert.deepEqual(filesRunBy('test'), onDisk);
});

test('npm run test:node 只略過明列的 alang 測試檔，且清單中的檔案不存在時會失敗', async () => {
  const { NEEDS_ALANG, selectTests } = await import('../scripts/run-tests.ts');
  assert.deepEqual(
    filesRunBy('test:node'),
    onDisk.filter((file) => !NEEDS_ALANG.includes(file)),
  );
  assert.throws(() => selectTests(ROOT, true, ['tests/已移除.test.ts']), /不存在.*已移除/);
});
