import assert from 'node:assert/strict';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { SandboxIntegrityError, SandboxRunner } from '../src/core/sandbox.ts';
import type { SnapshotBundle, ValidationReport } from '../src/core/types.ts';

test('SandboxRunner：/input 與 /context 唯讀保護，並透過 verify-output 子行程形成閉環驗證', async () => {
  const baseDir = await mkdtemp(join(tmpdir(), 'state-loop-sbx-'));
  let sandbox: SandboxRunner | undefined;

  try {
    const snapshot: SnapshotBundle<{ value: number }> = {
      domain: 'test-domain',
      snapshotId: 'snap-1',
      baseVersion: 0,
      capturedAt: new Date().toISOString(),
      actorUserId: 'u1',
      tenantId: 't1',
      requiresHumanApproval: false,
      data: { value: 42 },
    };

    sandbox = await SandboxRunner.create({
      baseDir,
      runId: 'run-sbx-1',
      snapshot,
      skillMarkdown: '# Test SKILL\n',
      onVerify: async (): Promise<ValidationReport> => {
        if (!sandbox) {
          return { ok: false, issues: [{ code: 'NO_SBX', message: 'missing', severity: 'error' }] };
        }
        const collected = await sandbox.collectOutput('result.txt');
        const content = collected.files['result.txt'] ?? '';
        if (content.trim() === '42') {
          return { ok: true, issues: [] };
        }
        return {
          ok: false,
          issues: [
            {
              code: 'VALUE_MISMATCH',
              message: 'result.txt 必須等於 42',
              severity: 'error',
              hint: '請寫入 42',
            },
          ],
        };
      },
    });

    // 確認 /input 與 /context 已建立且內容正確
    const rawSnap = await readFile(join(sandbox.inputDir, 'snapshot.json'), 'utf8');
    assert.equal(JSON.parse(rawSnap).data.value, 42);
    const skillText = await readFile(join(sandbox.contextDir, 'SKILL.md'), 'utf8');
    assert.equal(skillText, '# Test SKILL\n');

    // 直接寫入唯讀檔應失敗（EACCES / EPERM）
    await assert.rejects(
      writeFile(join(sandbox.inputDir, 'snapshot.json'), '{}', 'utf8'),
      (err: NodeJS.ErrnoException) => err.code === 'EACCES' || err.code === 'EPERM',
    );

    // 1. 先在 /output 寫入錯誤產物並執行真實 verify-output CLI（應回傳 exitCode 1）
    await writeFile(join(sandbox.outputDir, 'result.txt'), '99', 'utf8');
    const firstVerify = await sandbox.runCommand('verify-output');
    assert.equal(firstVerify.exitCode, 1);
    const firstReport = JSON.parse(firstVerify.stdout) as ValidationReport;
    assert.equal(firstReport.ok, false);
    assert.equal(firstReport.issues[0]?.code, 'VALUE_MISMATCH');

    // 2. 在 /work 撰寫並執行腳本產出正確值後再跑 verify-output（應回傳 exitCode 0）
    const scriptRes = await sandbox.runNodeScript(`
      import { readFileSync, writeFileSync } from 'node:fs';
      import { join } from 'node:path';
      const snap = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
      writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'result.txt'), String(snap.data.value), 'utf8');
    `);
    assert.equal(scriptRes.exitCode, 0);

    const secondVerify = await sandbox.runCommand('verify-output');
    assert.equal(secondVerify.exitCode, 0);
    const secondReport = JSON.parse(secondVerify.stdout) as ValidationReport;
    assert.equal(secondReport.ok, true);

    // 3. 若惡意解除唯讀並竄改 /context/SKILL.md，assertReadOnlyIntegrity 必須抓到
    await chmod(join(sandbox.contextDir, 'SKILL.md'), 0o644);
    await writeFile(join(sandbox.contextDir, 'SKILL.md'), '# Tampered', 'utf8');
    await assert.rejects(sandbox.assertReadOnlyIntegrity(), SandboxIntegrityError);
  } finally {
    if (sandbox) {
      await sandbox.cleanup();
    }
    await rm(baseDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
