import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import {
  EpistemicSecurityError,
  ExternalBridgeError,
  InMemoryStateDriver,
  StateKernel,
  computeFileSha256,
  invokeAttestedBridge,
  shutdownSSIRuntimePool,
} from '../src/index.ts';
import { durableState } from '../examples/shared/durable-state.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

interface JobState {
  counter: number;
  items: Array<{ id: string; value: number }>;
}

const EDITOR: ActorContext = {
  userId: 'ops-1',
  tenantId: 'tenant-bridge',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

async function withTempDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'sl-bridge-test-'));
  try {
    await fn(dir);
  } finally {
    // On Windows, SQLite (WAL) files may briefly remain pending deletion after close, causing ENOTEMPTY on rmdir; retry like kernel_maturation.test.ts
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

test('PR2-1: tier2_attested_cli read-only tool verifies SHA-256 and returns JSON; tampering 1 byte triggers BRIDGE_DIGEST_MISMATCH', async () => {
  await withTempDir(async (dir) => {
    const scriptPath = join(dir, 'sum_inspector.mjs');
    const originalScript = `
      let buf = '';
      for await (const chunk of process.stdin) buf += chunk;
      const payload = JSON.parse(buf || '{}');
      const items = payload.state?.items ?? [];
      const scale = Number(payload.params?.scale ?? 1);
      const total = items.reduce((acc, it) => acc + Number(it.value ?? 0), 0) * scale;
      process.stdout.write(JSON.stringify({ total, count: items.length }));
    `;
    await writeFile(scriptPath, originalScript, 'utf8');
    const sha256 = await computeFileSha256(scriptPath);

    const dbPath = join(dir, 'bridge-tools.sqlite');
    const kernel = new StateKernel<JobState>({
      ...durableState<JobState>({
        domain: 'bridge-readonly',
        initialState: {
          counter: 0,
          items: [
            { id: 'a', value: 10 },
            { id: 'b', value: 25 },
          ],
        },
      }, dbPath),
      governanceMode: 'direct_tx',
      toolPromotionThreshold: { minDistinctSessions: 1, minDistinctTasks: 1 },
      allowedBridgeExecutables: [process.execPath],
    });

    try {
      const reg = kernel.registerAttestedExternalTool({
        actor: EDITOR,
        name: 'external_sum_inspector',
        description: 'External deterministic sum checker',
        taskGoalDigest: 'goal-1',
        sessionId: 'sess-1',
        externalBridge: {
          bridgeId: 'sum-inspector-v1',
          version: '1.0.0',
          executable: process.execPath,
          scriptPath,
          expectedScriptSha256: sha256,
          fixedArgs: [],
          capabilityMode: 'read_only_inspector',
          timeoutMs: 5000,
        },
      });
      assert.equal(reg.tool.tier, 'tier2_attested_cli');
      assert.equal(reg.tool.state, 'qualifying');

      kernel.registerHoldoutEpoch({
        epochId: 'ep-bridge-1',
        domain: 'bridge-readonly',
        minSampleTimestamp: '2026-01-01T00:00:00.000Z',
        maxSampleTimestamp: '2026-01-02T00:00:00.000Z',
        rhoBudgetTotal: 1000,
        rhoBudgetRemaining: 1000,
        sampleCount: 50,
        status: 'active',
      });
      const qualified = kernel.qualifyToolWithHoldout(reg.tool.toolId, {
        epochId: 'ep-bridge-1',
        trainScore: 0.96,
        holdoutScore: 0.95,
        threshold: 0.8,
        maxGap: 0.2,
        sigma: 0.02,
        noiseSeed: 42,
      });
      assert.equal(qualified.verdict.passed, true);
      assert.equal(qualified.tool.state, 'canary_active');

      // Execute normally and verify via invokeReadOnlyTool
      const env = await kernel.invokeReadOnlyTool<{ total: number; count: number }>({
        actor: EDITOR,
        toolIdOrName: 'external_sum_inspector',
        params: { scale: 2 },
      });
      assert.deepEqual(env.output, { total: 70, count: 2 });
      assert.equal(env.witness.pointReads[0].valueDigest, sha256);

      // Close and cold-restart SQLite to verify tier2_attested_cli and externalBridge persisted cleanly
      kernel.close();
      const restored = new StateKernel<JobState>({
        ...durableState<JobState>({
          domain: 'bridge-readonly',
          initialState: { counter: 0, items: [] },
        }, dbPath),
        governanceMode: 'direct_tx',
        allowedBridgeExecutables: [process.execPath],
      });
      try {
        const envAfterRestart = await restored.invokeReadOnlyTool<{ total: number; count: number }>({
          actor: EDITOR,
          toolIdOrName: 'external_sum_inspector',
          params: { scale: 3 },
        });
        assert.deepEqual(envAfterRestart.output, { total: 105, count: 2 });

        // Tampering 1 character in the script must immediately trigger BRIDGE_DIGEST_MISMATCH on next call
        await writeFile(scriptPath, `${originalScript} `, 'utf8');
        await assert.rejects(
          () =>
            restored.invokeReadOnlyTool({
              actor: EDITOR,
              toolIdOrName: 'external_sum_inspector',
              params: { scale: 2 },
            }),
          (err: unknown) =>
            err instanceof ExternalBridgeError && err.code === 'BRIDGE_DIGEST_MISMATCH',
        );
      } finally {
        restored.close();
      }
    } finally {
      kernel.close();
    }
  });
});

test('PR2-2: timed-out script terminates without zombie processes, with executable allowlist, maxOutputBytes, and CaMeL declassification gate', async () => {
  await withTempDir(async (dir) => {
    const slowScript = join(dir, 'slow_worker.mjs');
    await writeFile(
      slowScript,
      `setTimeout(() => { process.stdout.write(JSON.stringify({ done: true })); }, 15000);`,
      'utf8',
    );
    const slowSha = await computeFileSha256(slowScript);

    const started = Date.now();
    const timeoutRes = await invokeAttestedBridge(
      {
        bridgeId: 'slow-bridge',
        version: '1.0.0',
        executable: process.execPath,
        scriptPath: slowScript,
        expectedScriptSha256: slowSha,
        fixedArgs: [],
        capabilityMode: 'read_only_inspector',
        timeoutMs: 250,
      },
      { ping: true },
    );
    const elapsed = Date.now() - started;

    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.timedOut, true);
    assert.equal(timeoutRes.errorCode, 'BRIDGE_TIMEOUT');
    assert.ok(timeoutRes.stderr?.includes('BRIDGE_TIMEOUT'));
    assert.ok(elapsed < 4000, `timeout termination took too long: ${elapsed}ms`);

    // Test executable allowlist blocking
    await assert.rejects(
      () =>
        invokeAttestedBridge(
          {
            bridgeId: 'denied-exec',
            version: '1.0.0',
            executable: process.execPath,
            scriptPath: slowScript,
            expectedScriptSha256: slowSha,
            fixedArgs: [],
            capabilityMode: 'read_only_inspector',
            timeoutMs: 1000,
          },
          {},
          { allowedExecutables: ['non-existent-binary'] },
        ),
      (err: unknown) => err instanceof ExternalBridgeError && err.code === 'BRIDGE_EXECUTABLE_DENIED',
    );

    // Test output cap and CaMeL declassification gate
    const scalarScript = join(dir, 'scalar_out.mjs');
    await writeFile(
      scalarScript,
      `
        let buf = '';
        for await (const c of process.stdin) buf += c;
        const p = JSON.parse(buf || '{}');
        process.stdout.write(JSON.stringify(p.value));
      `,
      'utf8',
    );
    const scalarSha = await computeFileSha256(scalarScript);

    const okEnum = await invokeAttestedBridge(
      {
        bridgeId: 'enum-bridge',
        version: '1.0.0',
        executable: process.execPath,
        scriptPath: scalarScript,
        expectedScriptSha256: scalarSha,
        fixedArgs: [],
        capabilityMode: 'read_only_inspector',
        timeoutMs: 3000,
        outputDeclassifier: { kind: 'enum', allowedValues: ['LOW', 'HIGH'] },
      },
      { value: 'HIGH' },
    );
    assert.equal(okEnum.ok, true);
    assert.equal(okEnum.stdoutJson, 'HIGH');

    await assert.rejects(
      () =>
        invokeAttestedBridge(
          {
            bridgeId: 'enum-bridge',
            version: '1.0.0',
            executable: process.execPath,
            scriptPath: scalarScript,
            expectedScriptSha256: scalarSha,
            fixedArgs: [],
            capabilityMode: 'read_only_inspector',
            timeoutMs: 3000,
            outputDeclassifier: { kind: 'enum', allowedValues: ['LOW', 'HIGH'] },
          },
          { value: 'INJECTED_VALUE' },
        ),
      (err: unknown) => err instanceof EpistemicSecurityError && err.code === 'E_EPISTEMIC_TAINT_VIOLATION',
    );

    const bigRes = await invokeAttestedBridge(
      {
        bridgeId: 'big-out',
        version: '1.0.0',
        executable: process.execPath,
        scriptPath: scalarScript,
        expectedScriptSha256: scalarSha,
        fixedArgs: [],
        capabilityMode: 'read_only_inspector',
        timeoutMs: 3000,
        maxOutputBytes: 32,
      },
      { value: 'x'.repeat(256) },
    );
    assert.equal(bigRes.ok, false);
    assert.equal(bigRes.errorCode, 'BRIDGE_OUTPUT_TOO_LARGE');
  });
});

test('PR2-3: versioned Outbox Canary promotes v2 to active and marks v1 superseded via e-Process after 12 consecutive successes', async () => {
  let v1Calls = 0;
  let v2Calls = 0;

  const kernel = new StateKernel<JobState>({
    driver: new InMemoryStateDriver<JobState>({
      domain: 'outbox-promote',
      initialState: { counter: 0, items: [] },
    }),
    governanceMode: 'direct_tx',
    canaryTrafficRatio: 1,
    effectExtractor: ({ tx }) =>
      tx.afterState
        ? [{ effectName: 'sync_artifact', payload: { counter: tx.afterState.counter } }]
        : [],
  });

  try {
    kernel.registerVersionedEffectHandler('sync_artifact', {
      handlerId: 'sync-v1',
      version: '1.0.0',
      lifecycleState: 'active',
      execute: async () => {
        v1Calls += 1;
      },
    });
    kernel.registerVersionedEffectHandler('sync_artifact', {
      handlerId: 'sync-v2',
      version: '2.0.0',
      lifecycleState: 'canary_active',
      execute: async () => {
        v2Calls += 1;
      },
    });

    // Commit and dispatch 12 items: 1.8^12 ~= 1156.8 >= 1000 triggers auto-promotion
    let promotedEventSeen = false;
    for (let i = 1; i <= 12; i += 1) {
      const tx = await kernel.evolveState({
        actor: EDITOR,
        goal: `step-${i}`,
        transformCode: `(s) => ({ ...s, counter: s.counter + 1 })`,
      });
      assert.equal(tx.status, 'committed');
      const rep = await kernel.dispatchPendingEffects(EDITOR.tenantId);
      assert.equal(rep.delivered.length, 1);
      if (rep.handlerTransitions?.some((t) => t.handlerId === 'sync-v2' && t.transitionedTo === 'active')) {
        promotedEventSeen = true;
      }
    }

    assert.equal(promotedEventSeen, true);
    assert.equal(v1Calls, 0);
    assert.equal(v2Calls, 12);

    const statuses = kernel.getEffectHandlerStatus('sync_artifact');
    const v1 = statuses.find((s) => s.handlerId === 'sync-v1');
    const v2 = statuses.find((s) => s.handlerId === 'sync-v2');
    assert.equal(v1?.lifecycleState, 'superseded');
    assert.equal(v2?.lifecycleState, 'active');
    assert.ok((v2?.eProcess.wealth ?? 0) >= 1000);

    // 13th item routes directly to newly promoted active (v2)
    await kernel.evolveState({
      actor: EDITOR,
      goal: 'step-13',
      transformCode: `(s) => ({ ...s, counter: s.counter + 1 })`,
    });
    const rep13 = await kernel.dispatchPendingEffects(EDITOR.tenantId, { canaryTrafficRatio: 0 });
    assert.equal(rep13.delivered.length, 1);
    assert.equal(rep13.handlerRouting?.[0].handlerId, 'sync-v2');
    assert.equal(rep13.handlerRouting?.[0].route, 'active');
    assert.equal(v2Calls, 13);
  } finally {
    kernel.close();
  }
});

test('PR2-4: failing versioned Outbox Canary triggers CUSUM quarantine, retry falls back to active v1, and rollback compensation uses active v1', async () => {
  const deliveredBy: Array<{ handler: string; counter: number }> = [];
  const compensatedBy: Array<{ handler: string; counter: number }> = [];

  const kernel = new StateKernel<JobState>({
    driver: new InMemoryStateDriver<JobState>({
      domain: 'outbox-quarantine',
      initialState: { counter: 0, items: [] },
    }),
    governanceMode: 'direct_tx',
    canaryTrafficRatio: 1,
    effectExtractor: ({ tx }) =>
      tx.afterState
        ? [{ effectName: 'export_bundle', payload: { counter: tx.afterState.counter }, maxAttempts: 3 }]
        : [],
  });

  try {
    kernel.registerVersionedEffectHandler('export_bundle', {
      handlerId: 'export-v1',
      version: '1.0.0',
      lifecycleState: 'active',
      execute: async (eff) => {
        deliveredBy.push({ handler: 'v1', counter: Number(eff.payload.counter) });
      },
      compensate: async (eff) => {
        compensatedBy.push({ handler: 'v1', counter: Number(eff.payload.counter) });
      },
    });

    kernel.registerVersionedEffectHandler('export_bundle', {
      handlerId: 'export-v3',
      version: '3.0.0-canary',
      lifecycleState: 'canary_active',
      execute: async () => {
        throw new Error('CANARY_V3_BROKEN_OUTPUT');
      },
      compensate: async () => {
        throw new Error('CANARY_V3_BROKEN_COMPENSATE');
      },
    });

    // Write 1 event and dispatch repeatedly:
    // Attempt 1: v3 fails (CUSUM ~= 2.30), Outbox marked failed_retryable
    // Attempt 2: v3 fails again (CUSUM ~= 4.61 >= 4.6), v3 quarantined, Outbox stays failed_retryable
    // Attempt 3: automatically falls back to active v1 and delivers cleanly
    await kernel.evolveState({
      actor: EDITOR,
      goal: 'commit-1',
      transformCode: `(s) => ({ ...s, counter: 1 })`,
    });

    const round1 = await kernel.dispatchPendingEffects(EDITOR.tenantId);
    assert.equal(round1.delivered.length, 0);
    assert.equal(round1.retryable.length, 1);

    const round2 = await kernel.dispatchPendingEffects(EDITOR.tenantId);
    assert.equal(round2.delivered.length, 0);
    assert.equal(round2.retryable.length, 1);
    assert.ok(
      round2.handlerTransitions?.some(
        (t) => t.handlerId === 'export-v3' && t.transitionedTo === 'quarantined',
      ),
    );

    const v3Status = kernel
      .getEffectHandlerStatus('export_bundle')
      .find((s) => s.handlerId === 'export-v3');
    assert.equal(v3Status?.lifecycleState, 'quarantined');
    assert.equal(v3Status?.cusum.alarmed, true);

    const round3 = await kernel.dispatchPendingEffects(EDITOR.tenantId);
    assert.equal(round3.delivered.length, 1);
    assert.equal(round3.deadLettered.length, 0);
    assert.deepEqual(deliveredBy, [{ handler: 'v1', counter: 1 }]);

    // Verify rollback compensation is also handled by healthy active v1 (never quarantined v3)
    await kernel.undo(EDITOR, 'Test versioned compensation');
    const compReport = await kernel.dispatchPendingEffects(EDITOR.tenantId);
    assert.equal(compReport.delivered.length, 1);
    assert.deepEqual(compensatedBy, [{ handler: 'v1', counter: 1 }]);
  } finally {
    kernel.close();
  }
});

test('PR2-5: legacy registerEffectHandler() coexists with versioned handlers with full backward compatibility', async () => {
  const legacyDelivered: number[] = [];
  const versionedDelivered: number[] = [];

  const kernel = new StateKernel<JobState>({
    driver: new InMemoryStateDriver<JobState>({
      domain: 'outbox-compat',
      initialState: { counter: 0, items: [] },
    }),
    governanceMode: 'direct_tx',
    effectExtractor: ({ tx }) =>
      tx.afterState
        ? [
            { effectName: 'legacy_hook', payload: { c: tx.afterState.counter } },
            { effectName: 'versioned_hook', payload: { c: tx.afterState.counter } },
          ]
        : [],
  });

  try {
    kernel.registerEffectHandler('legacy_hook', {
      execute: async (eff) => {
        legacyDelivered.push(Number(eff.payload.c));
      },
    });
    kernel.registerVersionedEffectHandler('versioned_hook', {
      handlerId: 'vh-1',
      version: '1.0.0',
      lifecycleState: 'active',
      execute: async (eff) => {
        versionedDelivered.push(Number(eff.payload.c));
      },
    });

    await kernel.evolveState({
      actor: EDITOR,
      goal: 'compat-step',
      transformCode: `(s) => ({ ...s, counter: 42 })`,
    });
    const rep = await kernel.dispatchPendingEffects(EDITOR.tenantId);
    assert.equal(rep.delivered.length, 2);
    assert.deepEqual(legacyDelivered, [42]);
    assert.deepEqual(versionedDelivered, [42]);
  } finally {
    kernel.close();
  }
});

test('PR2-6: versioned Outbox evolution telemetry persists across SQLite cold restarts (6+6 e-Process promotion, quarantined stays quarantined)', async () => {
  await withTempDir(async (dir) => {
    const dbPath = join(dir, 'outbox-evolution.sqlite');

    const createKernel = () =>
      new StateKernel<JobState>({
        ...durableState<JobState>({
          domain: 'outbox-persist',
          initialState: { counter: 0, items: [] },
        }, dbPath),
        governanceMode: 'direct_tx',
        canaryTrafficRatio: 1,
        effectExtractor: ({ tx }) =>
          tx.afterState
            ? [{ effectName: 'publish_bundle', payload: { counter: tx.afterState.counter } }]
            : [],
      });

    // Phase 1: run 6 Canary successes then close (not yet at 1000 threshold)
    const k1 = createKernel();
    try {
      k1.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v1',
        version: '1.0.0',
        lifecycleState: 'active',
        execute: async () => {},
      });
      k1.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v2',
        version: '2.0.0',
        lifecycleState: 'canary_active',
        execute: async () => {},
      });

      for (let i = 1; i <= 6; i += 1) {
        await k1.evolveState({
          actor: EDITOR,
          goal: `phase1-${i}`,
          transformCode: `(s) => ({ ...s, counter: s.counter + 1 })`,
        });
        await k1.dispatchPendingEffects(EDITOR.tenantId);
      }

      const v2Mid = k1
        .getEffectHandlerStatus('publish_bundle')
        .find((s) => s.handlerId === 'pub-v2');
      assert.equal(v2Mid?.lifecycleState, 'canary_active');
      assert.equal(v2Mid?.eProcess.observations, 6);
    } finally {
      k1.close();
    }

    // Phase 2: cold-restart and re-register, continue with 6 more successes to reach 12 and auto-promote
    const k2 = createKernel();
    try {
      k2.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v1',
        version: '1.0.0',
        lifecycleState: 'active',
        execute: async () => {},
      });
      const restoredV2 = k2.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v2',
        version: '2.0.0',
        lifecycleState: 'canary_active',
        execute: async () => {},
      });
      assert.equal(restoredV2.eProcess.observations, 6);

      for (let i = 7; i <= 12; i += 1) {
        await k2.evolveState({
          actor: EDITOR,
          goal: `phase2-${i}`,
          transformCode: `(s) => ({ ...s, counter: s.counter + 1 })`,
        });
        await k2.dispatchPendingEffects(EDITOR.tenantId);
      }

      const statuses = k2.getEffectHandlerStatus('publish_bundle');
      assert.equal(statuses.find((s) => s.handlerId === 'pub-v1')?.lifecycleState, 'superseded');
      assert.equal(statuses.find((s) => s.handlerId === 'pub-v2')?.lifecycleState, 'active');

      // Attach a failing v3 canary to trigger CUSUM quarantine
      k2.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v3',
        version: '3.0.0-bad',
        lifecycleState: 'canary_active',
        execute: async () => {
          throw new Error('BAD_V3');
        },
      });
      await k2.evolveState({
        actor: EDITOR,
        goal: 'phase2-bad',
        transformCode: `(s) => ({ ...s, counter: s.counter + 1 })`,
      });
      await k2.dispatchPendingEffects(EDITOR.tenantId);
      await k2.dispatchPendingEffects(EDITOR.tenantId);
      assert.equal(
        k2.getEffectHandlerStatus('publish_bundle').find((s) => s.handlerId === 'pub-v3')
          ?.lifecycleState,
        'quarantined',
      );
    } finally {
      k2.close();
    }

    // Phase 3: cold-restart again and confirm v2 stays active, v1 stays superseded, and v3 stays quarantined
    const k3 = createKernel();
    try {
      const r1 = k3.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v1',
        version: '1.0.0',
        lifecycleState: 'active',
        execute: async () => {},
      });
      const r2 = k3.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v2',
        version: '2.0.0',
        lifecycleState: 'canary_active',
        execute: async () => {},
      });
      const r3 = k3.registerVersionedEffectHandler('publish_bundle', {
        handlerId: 'pub-v3',
        version: '3.0.0-bad',
        lifecycleState: 'canary_active',
        execute: async () => {
          throw new Error('BAD_V3');
        },
      });

      assert.equal(r1.lifecycleState, 'superseded');
      assert.equal(r2.lifecycleState, 'active');
      assert.equal(r3.lifecycleState, 'quarantined');
    } finally {
      k3.close();
    }
  });
});
