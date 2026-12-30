import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { StateKernel, StaleTransactionError } from '../src/kernel/kernel.ts';
import { SqliteStateDriver } from '../src/kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../src/kernel/store.ts';
import type { ActorContext } from '../src/core/types.ts';
import { removeTempDir } from './helpers/tmp.ts';

const ROOT_DIR = resolve(import.meta.dirname, '..');

const ADMIN_ACTOR: ActorContext = {
  userId: 'concurrency-tester',
  tenantId: 'tenant-main',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
  rlsScope: {},
};

function runChildWorker(dbPath: string, workerId: number, increments: number): Promise<void> {
  const script = `
    import { StateKernel, StaleTransactionError } from ${JSON.stringify(`file://${resolve(ROOT_DIR, 'src/kernel/kernel.ts').replace(/\\/g, '/')}`)};
    import { SqliteStateDriver } from ${JSON.stringify(`file://${resolve(ROOT_DIR, 'src/kernel/sqlite-driver.ts').replace(/\\/g, '/')}`)};
    import { SqliteKernelStore } from ${JSON.stringify(`file://${resolve(ROOT_DIR, 'src/kernel/store.ts').replace(/\\/g, '/')}`)};

    const dbPath = ${JSON.stringify(dbPath)};
    const workerId = ${workerId};
    const increments = ${increments};
    const actor = {
      userId: 'worker-' + workerId,
      tenantId: 'tenant-main',
      roles: ['editor'],
      permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
      rlsScope: {},
    };

    const store = new SqliteKernelStore(dbPath);
    const driver = new SqliteStateDriver({
      domain: 'multi-proc-counter',
      store,
      initialState: { count: 0, log: [] },
    });
    const kernel = new StateKernel({
      driver,
      store,
      governanceMode: 'direct_tx',
      crystallizationMode: 'suggest',
      runtimeLimits: { fallbackMode: 'vm_isolated_fallback', timeoutMs: 2000 },
    });

    try {
      for (let i = 0; i < increments; i++) {
        let committed = false;
        for (let retry = 0; retry < 40; retry++) {
          try {
            const res = await kernel.evolveState({
              actor,
              goal: 'increment_counter',
              params: { tag: 'w' + workerId + '-' + i },
              transformCode: '(s, p) => ({ count: s.count + 1, log: [...s.log, p.tag] })',
            });
            if (res.status === 'committed') {
              committed = true;
              break;
            }
            throw new Error('Unexpected status: ' + res.status + ' ' + (res.error ?? ''));
          } catch (err) {
            if (err instanceof StaleTransactionError || (err && err.code === 'TX_STALE_BASE_VERSION')) {
              await new Promise((r) => setTimeout(r, 2 + (retry % 7)));
              continue;
            }
            throw err;
          }
        }
        if (!committed) {
          throw new Error('Worker ' + workerId + ' failed to commit increment ' + i + ' after retries');
        }
      }
    } finally {
      kernel.close();
    }
  `;

  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
      cwd: ROOT_DIR,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stderr = '';
    child.stderr.on('data', (chunk) => {
      stderr += String(chunk);
    });
    child.on('error', rejectPromise);
    child.on('exit', (code) => {
      if (code === 0) resolvePromise();
      else rejectPromise(new Error(`Worker ${workerId} exited with ${code}: ${stderr}`));
    });
  });
}

test('SqliteStateDriver: cross-instance single-process SQLite sharing with zero split-brain and CAS conflict detection', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-sqlite-driver-'));
  const dbPath = join(dir, 'kernel.sqlite');
  const storeA = new SqliteKernelStore(dbPath);
  const storeB = new SqliteKernelStore(dbPath);
  try {
    const driverA = new SqliteStateDriver({
      domain: 'shared-doc',
      store: storeA,
      initialState: { count: 0 },
    });
    const driverB = new SqliteStateDriver({
      domain: 'shared-doc',
      store: storeB,
      initialState: { count: 0 },
    });

    const kernelA = new StateKernel({
      driver: driverA,
      store: storeA,
      governanceMode: 'direct_tx',
      crystallizationMode: 'suggest',
      runtimeLimits: { fallbackMode: 'vm_isolated_fallback' },
    });
    const kernelB = new StateKernel({
      driver: driverB,
      store: storeB,
      governanceMode: 'direct_tx',
      crystallizationMode: 'suggest',
      runtimeLimits: { fallbackMode: 'vm_isolated_fallback' },
    });

    // A advances to v1; B immediately sees v1 and does not overwrite A's commit
    const txA = await kernelA.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'inc_a',
      transformCode: '(s) => ({ count: s.count + 10 })',
    });
    assert.equal(txA.status, 'committed');
    assert.equal(driverB.getCurrentVersion(), 1);
    assert.deepEqual(await driverB.readState(ADMIN_ACTOR), { count: 10 });

    // B forcing commitState on stale v0 must trigger RemoteVersionConflictError
    await assert.rejects(
      () =>
        driverB.commitState(
          { count: 999 },
          { version: 1, actor: ADMIN_ACTOR, summary: 'stale write' },
        ),
      (err: unknown) =>
        err instanceof Error && (err as { code?: string }).code === 'REMOTE_VERSION_CONFLICT',
    );

    // B evolving normally through kernelB reads v1 and advances to v2
    const txB = await kernelB.evolveState({
      actor: ADMIN_ACTOR,
      goal: 'inc_b',
      transformCode: '(s) => ({ count: s.count + 5 })',
    });
    assert.equal(txB.status, 'committed');
    assert.equal(driverA.getCurrentVersion(), 2);
    assert.deepEqual(await driverA.readState(ADMIN_ACTOR), { count: 15 });

    // Monotonic Undo: restores v1 state as brand-new v3 (never reusing v2); both instances agree and reject stale ABA writes
    const rolled = await kernelA.undo(ADMIN_ACTOR, 'verify cross-handle undo');
    assert.deepEqual(rolled, { count: 10 });
    assert.equal(driverB.getCurrentVersion(), 3);
    assert.deepEqual(await driverB.readState(ADMIN_ACTOR), { count: 10 });
    await assert.rejects(
      () =>
        driverB.commitState(
          { count: 777 },
          { version: 2, actor: ADMIN_ACTOR, summary: 'stale ABA overwrite attempt' },
        ),
      (err: unknown) =>
        err instanceof Error && (err as { code?: string }).code === 'REMOTE_VERSION_CONFLICT',
    );

    kernelA.close();
    kernelB.close();
  } finally {
    storeA.close();
    storeB.close();
    await removeTempDir(dir);
  }
});

test('SqliteStateDriver: 4 real independent Node child processes concurrently writing same SQLite with zero loss and zero SQLITE_BUSY', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sl-multiproc-'));
  const dbPath = join(dir, 'kernel.sqlite');

  // Seed initial v0 state
  const seedStore = new SqliteKernelStore(dbPath);
  seedStore.ensureInitialVersion('multi-proc-counter', { count: 0, log: [] });
  seedStore.close();

  const workers = 4;
  const incrementsPerWorker = 15; // 60 total real cross-process concurrent commits
  try {
    await Promise.all(
      Array.from({ length: workers }, (_, idx) => runChildWorker(dbPath, idx + 1, incrementsPerWorker)),
    );

    const verifyStore = new SqliteKernelStore(dbPath);
    try {
      const latest = verifyStore.loadLatestVersion<{ count: number; log: string[] }>(
        'multi-proc-counter',
      );
      assert.ok(latest);
      assert.equal(latest.version, workers * incrementsPerWorker);
      assert.equal(latest.state.count, workers * incrementsPerWorker);
      assert.equal(new Set(latest.state.log).size, workers * incrementsPerWorker);
    } finally {
      verifyStore.close();
    }
  } finally {
    await removeTempDir(dir);
  }
});
