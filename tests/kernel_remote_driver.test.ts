import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import {
  AlangRulePack,
  HttpStateDriver,
  RemoteTransportError,
  StaleTransactionError,
  StateKernel,
  createRemoteDomainValidator,
} from '../src/index.ts';
import type { ActorContext } from '../src/index.ts';

interface WorkspaceNode {
  id: string;
  rate: number;
  label: string;
}

interface RemoteWorkspaceState {
  entityId: string;
  nodes: WorkspaceNode[];
}

interface EntityHistory {
  version: number;
  revisionTag: string;
  versions: Map<number, { state: RemoteWorkspaceState; revisionTag: string }>;
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

function writeJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    ...(extraHeaders ?? {}),
  });
  res.end(JSON.stringify(body));
}

function makeActor(entityId: string, tenantId = 'tenant-alpha', userId = 'eng-1'): ActorContext {
  return {
    userId,
    tenantId,
    roles: ['editor', 'approver'],
    permissions: [
      'snapshot:read',
      'state:propose',
      'state:commit',
      'state:approve',
      'state:rollback',
    ],
    rlsScope: { entityId },
  };
}

interface MockHostHandle {
  baseUrl: string;
  entities: Map<string, EntityHistory>;
  setValidatorMode(mode: 'normal' | 'http_500' | 'slow_timeout'): void;
  setForceNextCommitConflict(enabled: boolean): void;
  mutateExternally(entityId: string, mutator: (s: RemoteWorkspaceState) => RemoteWorkspaceState): void;
  close(): Promise<void>;
}

async function startMockRemoteHost(): Promise<MockHostHandle> {
  const entities = new Map<string, EntityHistory>();
  let validatorMode: 'normal' | 'http_500' | 'slow_timeout' = 'normal';
  let forceNextCommitConflict = false;

  const ensureEntity = (entityId: string): EntityHistory => {
    let record = entities.get(entityId);
    if (!record) {
      const initial: RemoteWorkspaceState = {
        entityId,
        nodes: [{ id: 'n1', rate: 100, label: 'main' }],
      };
      const versions = new Map<number, { state: RemoteWorkspaceState; revisionTag: string }>();
      versions.set(0, { state: initial, revisionTag: `${entityId}-rev-0` });
      record = {
        version: 0,
        revisionTag: `${entityId}-rev-0`,
        versions,
      };
      entities.set(entityId, record);
    }
    return record;
  };

  const server: Server = createServer(async (req, res) => {
    const method = req.method ?? 'GET';
    const url = (req.url ?? '/').split('?')[0];

    try {
      // GET /entities/:id/state (tests GET + ETag mode)
      const getMatch = /^\/entities\/([^/]+)\/state$/.exec(url);
      if (method === 'GET' && getMatch) {
        const entityId = decodeURIComponent(getMatch[1]);
        const rec = ensureEntity(entityId);
        const snap = rec.versions.get(rec.version)!;
        writeJson(
          res,
          200,
          { state: snap.state, version: rec.version },
          { ETag: snap.revisionTag },
        );
        return;
      }

      if (method === 'POST' && url === '/internal/sl/state') {
        const body = await readJson(req);
        const actor = (body.actor ?? {}) as ActorContext;
        const entityId = actor.rlsScope?.entityId ?? 'default';
        const rec = ensureEntity(entityId);
        const snap = rec.versions.get(rec.version)!;
        writeJson(res, 200, {
          state: snap.state,
          version: rec.version,
          revisionTag: snap.revisionTag,
        });
        return;
      }

      if (method === 'POST' && url === '/internal/sl/version') {
        const body = await readJson(req);
        const actor = (body.actor ?? {}) as ActorContext;
        const entityId = actor.rlsScope?.entityId ?? 'default';
        const rec = ensureEntity(entityId);
        writeJson(res, 200, {
          version: rec.version,
          revisionTag: rec.revisionTag,
        });
        return;
      }

      if (method === 'POST' && url === '/internal/sl/validate') {
        if (validatorMode === 'http_500') {
          writeJson(res, 500, { error: 'internal solver crash' });
          return;
        }
        if (validatorMode === 'slow_timeout') {
          await new Promise((r) => setTimeout(r, 250));
          writeJson(res, 200, { ok: true, issues: [] });
          return;
        }

        const body = await readJson(req);
        const after = body.after as RemoteWorkspaceState | undefined;
        const issues: Array<{
          code: string;
          message: string;
          severity: 'error' | 'warning';
          path?: string;
          hint?: string;
        }> = [];

        if (!after || !Array.isArray(after.nodes)) {
          issues.push({
            code: 'INVALID_SHAPE',
            message: 'state.nodes must be an array',
            severity: 'error',
            path: 'nodes',
          });
        } else {
          for (const node of after.nodes) {
            if (typeof node.rate !== 'number' || !Number.isFinite(node.rate) || node.rate < 0) {
              issues.push({
                code: 'RATE_NEGATIVE',
                message: `Node ${node.id} rate cannot be negative`,
                severity: 'error',
                path: `nodes.${node.id}.rate`,
                hint: 'Ensure rate >= 0',
              });
            }
            if (typeof node.rate === 'number' && node.rate > 1000) {
              issues.push({
                code: 'RATE_OVER_CAPACITY',
                message: `Node ${node.id} rate ${node.rate} exceeds device cap 1000`,
                severity: 'error',
                path: `nodes.${node.id}.rate`,
                hint: 'Keep rate within 0..1000',
              });
            }
          }
        }

        const totalRate = Array.isArray(after?.nodes)
          ? after.nodes.reduce((sum, n) => sum + Number(n.rate || 0), 0)
          : 0;

        if (issues.length > 0) {
          // Intentionally return HTTP 422 for deterministic validation failure report to test compatibility
          writeJson(res, 422, {
            ok: false,
            issues,
            summary: { totalRate, nodeCount: after?.nodes?.length ?? 0 },
          });
          return;
        }

        writeJson(res, 200, {
          ok: true,
          issues: [],
          summary: { totalRate, residual: 1e-10, nodeCount: after!.nodes.length },
        });
        return;
      }

      if (method === 'POST' && url === '/internal/sl/commit') {
        const body = await readJson(req);
        const actor = (body.actor ?? {}) as ActorContext;
        const entityId = actor.rlsScope?.entityId ?? 'default';
        const rec = ensureEntity(entityId);
        const expectedTag =
          typeof body.expectedRevisionTag === 'string'
            ? body.expectedRevisionTag
            : typeof req.headers['if-match'] === 'string'
              ? req.headers['if-match']
              : undefined;
        const requestedVersion = Number(body.version);

        if (
          forceNextCommitConflict ||
          requestedVersion !== rec.version + 1 ||
          (expectedTag && expectedTag !== rec.revisionTag)
        ) {
          forceNextCommitConflict = false;
          writeJson(res, 409, {
            message: `Remote revision tag conflict (expected ${expectedTag ?? 'none'}, actual ${rec.revisionTag})`,
            actualVersion: rec.version,
            actualRevisionTag: rec.revisionTag,
          });
          return;
        }

        const nextVersion = rec.version + 1;
        const nextRevisionTag = `${entityId}-rev-${nextVersion}`;
        rec.version = nextVersion;
        rec.revisionTag = nextRevisionTag;
        rec.versions.set(nextVersion, {
          state: structuredClone(body.nextState as RemoteWorkspaceState),
          revisionTag: nextRevisionTag,
        });
        writeJson(res, 200, {
          ok: true,
          version: nextVersion,
          revisionTag: nextRevisionTag,
        });
        return;
      }

      if (method === 'POST' && url === '/internal/sl/rollback') {
        const body = await readJson(req);
        const actor = (body.actor ?? {}) as ActorContext;
        const entityId = actor.rlsScope?.entityId ?? 'default';
        const targetVersion = Number(body.targetVersion);
        const rec = ensureEntity(entityId);
        const target = rec.versions.get(targetVersion);
        if (!target) {
          writeJson(res, 404, { error: `Version v${targetVersion} not found` });
          return;
        }
        rec.version = targetVersion;
        rec.revisionTag = target.revisionTag;
        writeJson(res, 200, {
          state: target.state,
          version: rec.version,
          revisionTag: rec.revisionTag,
        });
        return;
      }

      writeJson(res, 404, { error: `not found: ${method} ${url}` });
    } catch (err) {
      writeJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise<void>((resolvePromise) => {
    server.listen(0, '127.0.0.1', () => resolvePromise());
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    entities,
    setValidatorMode(mode) {
      validatorMode = mode;
    },
    setForceNextCommitConflict(enabled) {
      forceNextCommitConflict = enabled;
    },
    mutateExternally(entityId, mutator) {
      const rec = ensureEntity(entityId);
      const current = rec.versions.get(rec.version)!;
      const nextState = mutator(structuredClone(current.state));
      const nextVer = rec.version + 1;
      const nextTag = `${entityId}-rev-${nextVer}`;
      rec.version = nextVer;
      rec.revisionTag = nextTag;
      rec.versions.set(nextVer, { state: nextState, revisionTag: nextTag });
    },
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolvePromise, rejectPromise) => {
        server.close((err) => (err ? rejectPromise(err) : resolvePromise()));
      });
    },
  };
}

test('D1 closed loop: HttpStateDriver + RemoteDomainValidator self-healing preview, lesson distillation, approval commit, and 0-Token crystallization', async () => {
  const host = await startMockRemoteHost();
  const driver = new HttpStateDriver<RemoteWorkspaceState>({
    domain: 'remote-control-plane',
    baseUrl: host.baseUrl,
    endpoints: {
      readSnapshot: '/internal/sl/state',
      readVersion: '/internal/sl/version',
      commitState: '/internal/sl/commit',
      rollbackState: '/internal/sl/rollback',
    },
  });
  const remoteValidator = createRemoteDomainValidator<RemoteWorkspaceState>({
    name: 'external-engine',
    baseUrl: host.baseUrl,
    endpoint: '/internal/sl/validate',
  });

  const kernel = new StateKernel<RemoteWorkspaceState>({
    driver,
    governanceMode: 'approval_gate',
    validators: [remoteValidator],
    crystallizationMode: 'auto',
    crystallizationThreshold: 3,
    actionMatchStrategy: 'param_keys_unique',
  });

  try {
    const actor = makeActor('proj-alpha');
    let plannerCalls = 0;

    // 1. First request: intentionally exceed cap to hit remote validator (422), then self-heal on 2nd attempt into staged
    const res1 = await kernel.fulfill({
      actor,
      goal: 'Adjust node rate',
      params: { nodeId: 'n1', delta: 50 },
      planner: async (ctx) => {
        plannerCalls += 1;
        if (ctx.attempt === 1) {
          return {
            transformCode: `(s, p) => ({ ...s, nodes: s.nodes.map((n) => n.id === p.nodeId ? { ...n, rate: 5000 } : n) })`,
            tokensUsed: 90,
          };
        }
        assert.equal(ctx.previousErrors.length, 1);
        assert.equal(ctx.previousErrors[0].issues[0].code, 'RATE_OVER_CAPACITY');
        return {
          transformCode: `(s, p) => ({ ...s, nodes: s.nodes.map((n) => n.id === p.nodeId ? { ...n, rate: n.rate + Number(p.delta) } : n) })`,
          tokensUsed: 80,
        };
      },
    });

    assert.equal(res1.tx.status, 'staged');
    assert.equal(res1.attempts, 2);
    assert.equal(res1.tx.baseVersion, 0);
    assert.equal(res1.tx.baseRevisionTag, 'proj-alpha-rev-0');
    assert.equal(res1.tx.validation.summary?.residual, 1e-10);
    assert.ok(res1.distilledLesson, 'Should distill veteran lesson with 0 tokens during staged phase');
    assert.ok(res1.distilledLesson.triggerCodes.includes('RATE_OVER_CAPACITY'));

    // 2. Human approves and commits -> remote advances to v1 without duplicating kernel_versions
    await kernel.approveTransaction(res1.tx.txId, actor, 'Approve first adjustment');
    const committed1 = await kernel.commitTransaction(res1.tx.txId, actor);
    assert.equal(committed1.status, 'committed');
    assert.equal(committed1.nextVersion, 1);
    assert.equal(host.entities.get('proj-alpha')?.version, 1);
    assert.equal(driver.getVersionState(1), undefined);
    assert.equal(kernel.store.loadVersions('remote-control-plane').length, 0);

    // 3. Perform 2 more isomorphic operations to hit threshold 3 -> auto-crystallizes into 0-Token Action
    for (const delta of [20, 30]) {
      const r = await kernel.fulfill({
        actor,
        goal: 'Adjust node rate',
        params: { nodeId: 'n1', delta },
        planner: async () => ({
          transformCode: `(s, p) => ({ ...s, nodes: s.nodes.map((n) => n.id === p.nodeId ? { ...n, rate: n.rate + Number(p.delta) } : n) })`,
          tokensUsed: 60,
        }),
      });
      assert.equal(r.tx.status, 'staged');
      await kernel.approveTransaction(r.tx.txId, actor);
      await kernel.commitTransaction(r.tx.txId, actor);
    }

    assert.equal(kernel.listActions(actor.tenantId).length, 1);

    // 4. 4th call takes 0-Token crystallized fast path without invoking Planner
    const callsBefore = plannerCalls;
    const res4 = await kernel.fulfill({
      actor,
      goal: 'Increase primary node rate again',
      params: { nodeId: 'n1', delta: 25 },
      planner: async () => {
        plannerCalls += 1;
        throw new Error('Planner should not be called');
      },
    });
    assert.equal(res4.route, 'crystallized_action');
    assert.equal(res4.totalTokensUsed, 0);
    assert.equal(plannerCalls, callsBefore);
    assert.equal(res4.tx.status, 'staged');

    await kernel.approveTransaction(res4.tx.txId, actor);
    await kernel.commitTransaction(res4.tx.txId, actor);
    const snapAfter4 = await driver.readSnapshot(actor);
    assert.equal(snapAfter4.version, 4);
    assert.equal(snapAfter4.state.nodes[0].rate, 225);
  } finally {
    kernel.close();
    await host.close();
  }
});

test('D1 optimistic locking & Rebase: external mutation or remote 409 triggers StaleTransactionError and allows safe Rebase', async () => {
  const host = await startMockRemoteHost();
  const driver = new HttpStateDriver<RemoteWorkspaceState>({
    domain: 'remote-rebase',
    baseUrl: host.baseUrl,
    endpoints: {
      readSnapshot: '/internal/sl/state',
      readVersion: '/internal/sl/version',
      commitState: '/internal/sl/commit',
      rollbackState: '/internal/sl/rollback',
    },
  });
  const remoteValidator = createRemoteDomainValidator<RemoteWorkspaceState>({
    baseUrl: host.baseUrl,
    endpoint: '/internal/sl/validate',
  });
  const kernel = new StateKernel<RemoteWorkspaceState>({
    driver,
    governanceMode: 'approval_gate',
    validators: [remoteValidator],
  });

  try {
    const actor = makeActor('proj-conflict');

    // Create a pending proposal (+50) on v0
    const staged = await kernel.evolveState({
      actor,
      goal: 'Propose increasing by 50',
      transformCode: `(s, p) => ({ ...s, nodes: s.nodes.map((n) => n.id === 'n1' ? { ...n, rate: n.rate + Number(p.delta) } : n) })`,
      params: { delta: 50 },
    });
    assert.equal(staged.status, 'staged');
    assert.equal(staged.baseVersion, 0);
    assert.equal(staged.baseRevisionTag, 'proj-conflict-rev-0');

    // Scenario A: external system bypasses StateKernel and updates model directly to v1 (rate: 100 -> 200)
    host.mutateExternally('proj-conflict', (s) => ({
      ...s,
      nodes: s.nodes.map((n) => (n.id === 'n1' ? { ...n, rate: 200 } : n)),
    }));

    await kernel.approveTransaction(staged.txId, actor);
    await assert.rejects(
      () => kernel.commitTransaction(staged.txId, actor),
      (err: unknown) => err instanceof StaleTransactionError && err.actualVersion === 1,
    );

    // Execute Rebase: pull latest v1 (rate=200) and rerun transform -> rate=250 (clears prior approval, requires re-approval)
    const rebased = await kernel.rebaseTransaction(staged.txId, actor);
    assert.equal(rebased.baseVersion, 1);
    assert.equal(rebased.baseRevisionTag, 'proj-conflict-rev-1');
    assert.equal(rebased.afterState?.nodes[0].rate, 250);

    // Scenario B: simulate commit-time race (resolveVersion still sees v1, but /commit returns 409)
    await kernel.approveTransaction(staged.txId, actor);
    host.setForceNextCommitConflict(true);
    await assert.rejects(
      () => kernel.commitTransaction(staged.txId, actor),
      (err: unknown) => err instanceof StaleTransactionError,
    );

    // Retry commit (race cleared) -> advances cleanly to v2
    const committed = await kernel.commitTransaction(staged.txId, actor);
    assert.equal(committed.status, 'committed');
    assert.equal(committed.nextVersion, 2);
    assert.equal(host.entities.get('proj-conflict')?.versions.get(2)?.state.nodes[0].rate, 250);
  } finally {
    kernel.close();
    await host.close();
  }
});

test('D1 multi-entity scoped routing: single StateKernel isolates per-project versions while sharing VeteranLessons across projects', async () => {
  const host = await startMockRemoteHost();
  const driver = new HttpStateDriver<RemoteWorkspaceState>({
    domain: 'multi-entity-workspace',
    baseUrl: host.baseUrl,
    endpoints: {
      readSnapshot: '/internal/sl/state',
      commitState: '/internal/sl/commit',
      rollbackState: '/internal/sl/rollback',
    },
  });
  const remoteValidator = createRemoteDomainValidator<RemoteWorkspaceState>({
    baseUrl: host.baseUrl,
    endpoint: '/internal/sl/validate',
  });
  const kernel = new StateKernel<RemoteWorkspaceState>({
    driver,
    governanceMode: 'direct_tx',
    validators: [remoteValidator],
  });

  try {
    const actorA = makeActor('proj-a', 'plant-1', 'u1');
    const actorB = makeActor('proj-b', 'plant-1', 'u2');

    // proj-a hits a pitfall once (negative rate) and self-heals -> distills Lesson
    const resA = await kernel.fulfill({
      actor: actorA,
      goal: 'Set node rate',
      params: { rate: 300 },
      planner: async (ctx) => {
        if (ctx.attempt === 1) {
          return {
            transformCode: `(s) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: -10 })) })`,
            tokensUsed: 40,
          };
        }
        return {
          transformCode: `(s, p) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: Number(p.rate) })) })`,
          tokensUsed: 40,
        };
      },
    });
    assert.equal(resA.tx.status, 'committed');
    assert.ok(resA.distilledLesson);

    // proj-b reads context: state is completely isolated (still v0, rate=100), yet inherits proj-a's VeteranLesson
    const ctxB = await kernel.getAgentContext(actorB, {
      goal: 'Set node rate',
      params: { rate: 450 },
    });
    assert.equal(ctxB.state.entityId, 'proj-b');
    assert.equal(ctxB.state.nodes[0].rate, 100);
    assert.equal(ctxB.veteranLessons.length, 1);
    assert.ok(ctxB.veteranLessons[0].triggerCodes.includes('RATE_NEGATIVE'));

    // proj-b commits independently to its own v1 without affecting proj-a
    const resB = await kernel.evolveState({
      actor: actorB,
      goal: 'Set proj-b rate',
      transformCode: `(s, p) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: Number(p.rate) })) })`,
      params: { rate: 450 },
    });
    assert.equal(resB.status, 'committed');
    assert.equal(resB.nextVersion, 1);
    assert.equal(host.entities.get('proj-a')?.versions.get(1)?.state.nodes[0].rate, 300);
    assert.equal(host.entities.get('proj-b')?.versions.get(1)?.state.nodes[0].rate, 450);

    // One-click Undo on proj-b -> restores v0 (rate=100), while proj-a stays at v1 (rate=300)
    const restoredB = await kernel.undo(actorB, 'Undo proj-b adjustment');
    assert.equal(restoredB.nodes[0].rate, 100);
    assert.equal(host.entities.get('proj-b')?.version, 0);
    assert.equal(host.entities.get('proj-a')?.version, 1);
  } finally {
    kernel.close();
    await host.close();
  }
});

test('D1 full stack: A-Lang rule pack and RemoteDomainValidator guard in parallel, supporting GET+ETag and fail-closed', async () => {
  const host = await startMockRemoteHost();
  let pack: AlangRulePack | undefined;
  let kernel: StateKernel<RemoteWorkspaceState> | undefined;
  try {
    pack = await AlangRulePack.compileFromSource(
      'remote_policy_guard',
      `
(module "remote_policy_guard")
(type RateVal (int 0 100000))
(rule min_operating_rate
  (inputs
    (rate RateVal))
  (require (>= rate 50) "E_BELOW_MIN_RATE"))
`,
    );

    const alangValidator = pack.createListRuleValidator<RemoteWorkspaceState, WorkspaceNode>(
      'min_operating_rate',
      (ctx) => ctx.after.nodes,
      (node) => ({ path: `nodes.${node.id}.rate`, input: { rate: Math.trunc(node.rate) } }),
    );
    const remoteValidator = createRemoteDomainValidator<RemoteWorkspaceState>({
      name: 'external-engine',
      baseUrl: host.baseUrl,
      endpoint: '/internal/sl/validate',
      timeoutMs: 80,
    });
    const driver = new HttpStateDriver<RemoteWorkspaceState>({
      domain: 'alang-plus-remote',
      baseUrl: host.baseUrl,
      readMethod: 'GET',
      endpoints: {
        readSnapshot: (actor) => `/entities/${encodeURIComponent(actor.rlsScope.entityId)}/state`,
        commitState: '/internal/sl/commit',
        rollbackState: '/internal/sl/rollback',
      },
    });

    kernel = new StateKernel<RemoteWorkspaceState>({
      driver,
      governanceMode: 'direct_tx',
      rulePacks: [pack],
      validators: [alangValidator, remoteValidator],
    });

    const actor = makeActor('proj-alang');

    // 1. Verify GET + ETag parsing works properly
    const snap = await driver.readSnapshot(actor);
    assert.equal(snap.version, 0);
    assert.equal(snap.revisionTag, 'proj-alang-rev-0');

    // 2. Rate 20 passes remote (0..1000) but is blocked by A-Lang (>= 50)
    const blockedByAlang = await kernel.evolveState({
      actor,
      goal: 'Set below minimum bound',
      transformCode: `(s) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: 20 })) })`,
    });
    assert.equal(blockedByAlang.status, 'failed');
    assert.ok(
      blockedByAlang.validation.issues.some((i) => i.code === 'ALANG:min_operating_rate:E_BELOW_MIN_RATE'),
    );

    // 3. Rate 1500 passes A-Lang (>= 50) but is blocked by remote validator (<= 1000)
    const blockedByRemote = await kernel.evolveState({
      actor,
      goal: 'Set above maximum bound',
      transformCode: `(s) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: 1500 })) })`,
    });
    assert.equal(blockedByRemote.status, 'failed');
    assert.ok(blockedByRemote.validation.issues.some((i) => i.code === 'RATE_OVER_CAPACITY'));

    // 4. When remote validator returns HTTP 500 or times out, must fail-closed (never allow)
    host.setValidatorMode('http_500');
    const failed500 = await kernel.evolveState({
      actor,
      goal: 'Remote 500 test',
      transformCode: `(s) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: 200 })) })`,
    });
    assert.equal(failed500.status, 'failed');
    assert.ok(
      failed500.validation.issues.some((i) => i.code === 'REMOTE_VALIDATOR_HTTP_ERROR'),
    );

    host.setValidatorMode('slow_timeout');
    const failedTimeout = await kernel.evolveState({
      actor,
      goal: 'Remote timeout test',
      transformCode: `(s) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: 200 })) })`,
    });
    assert.equal(failedTimeout.status, 'failed');
    assert.ok(failedTimeout.validation.issues.some((i) => i.code === 'REMOTE_TIMEOUT'));

    // 5. throw mode throws RemoteTransportError directly
    const strictValidator = createRemoteDomainValidator<RemoteWorkspaceState>({
      baseUrl: host.baseUrl,
      endpoint: '/internal/sl/validate',
      timeoutMs: 80,
      onTransportError: 'throw',
    });
    await assert.rejects(
      async () =>
        strictValidator({
          before: snap.state,
          after: snap.state,
          params: {},
          actor,
        }),
      (err: unknown) => err instanceof RemoteTransportError && err.code === 'REMOTE_TIMEOUT',
    );

    // 6. After recovery, value satisfying both A-Lang (>= 50) and remote (<= 1000) commits cleanly
    host.setValidatorMode('normal');
    const okTx = await kernel.evolveState({
      actor,
      goal: 'Adjust into compliant range',
      transformCode: `(s) => ({ ...s, nodes: s.nodes.map((n) => ({ ...n, rate: 240 })) })`,
    });
    assert.equal(okTx.status, 'committed');
    assert.equal(okTx.nextVersion, 1);
  } finally {
    kernel?.close();
    if (pack) await pack.dispose();
    await host.close();
  }
});
