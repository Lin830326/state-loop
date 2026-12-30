import assert from 'node:assert/strict';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { SandboxIntegrityError, SandboxRunner } from '../src/core/sandbox.ts';
import type { SnapshotBundle, ValidationReport } from '../src/core/types.ts';

test('SandboxRunner: read-only /input and /context protection with verify-output subprocess loop', async () => {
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
              message: 'result.txt must equal 42',
              severity: 'error',
              hint: 'Write 42',
            },
          ],
        };
      },
    });

    // Verify /input and /context were created with expected contents
    const rawSnap = await readFile(join(sandbox.inputDir, 'snapshot.json'), 'utf8');
    assert.equal(JSON.parse(rawSnap).data.value, 42);
    const skillText = await readFile(join(sandbox.contextDir, 'SKILL.md'), 'utf8');
    assert.equal(skillText, '# Test SKILL\n');

    // Direct write to a read-only file must fail (EACCES / EPERM)
    await assert.rejects(
      writeFile(join(sandbox.inputDir, 'snapshot.json'), '{}', 'utf8'),
      (err: NodeJS.ErrnoException) => err.code === 'EACCES' || err.code === 'EPERM',
    );

    // 1. Write invalid output in /output and run real verify-output CLI (must return exitCode 1)
    await writeFile(join(sandbox.outputDir, 'result.txt'), '99', 'utf8');
    const firstVerify = await sandbox.runCommand('verify-output');
    assert.equal(firstVerify.exitCode, 1);
    const firstReport = JSON.parse(firstVerify.stdout) as ValidationReport;
    assert.equal(firstReport.ok, false);
    assert.equal(firstReport.issues[0]?.code, 'VALUE_MISMATCH');

    // 2. Write and run script in /work to produce valid value, then run verify-output (must return exitCode 0)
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

    // 3. If read-only mode is bypassed to tamper with /context/SKILL.md, assertReadOnlyIntegrity must catch it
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
