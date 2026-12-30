import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { normalizeTransformCode } from '../src/kernel/observer.ts';
import { computeCodeDigest } from '../src/kernel/store.ts';
import { createTransformRunnerServer } from '../src/runner/server.ts';

async function requestOverSocket(
  socketPath: string,
  method: 'GET' | 'POST',
  path: string,
  body?: unknown,
): Promise<{ status: number; data: Record<string, unknown> }> {
  const payload = body === undefined ? undefined : JSON.stringify(body);
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      {
        socketPath,
        method,
        path,
        headers:
          payload === undefined
            ? undefined
            : {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload, 'utf8'),
              },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolvePromise({
            status: res.statusCode ?? 0,
            data: JSON.parse(text) as Record<string, unknown>,
          });
        });
      },
    );
    req.on('error', rejectPromise);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

async function postJson(
  baseUrl: string,
  path: string,
  body: unknown,
): Promise<{ status: number; data: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const data = (await res.json()) as Record<string, unknown>;
  return { status: res.status, data };
}

test('sl-runner: GET /health returns permission-model probe and resource limits', async () => {
  const runner = createTransformRunnerServer({
    maxConcurrency: 2,
    maxTimeoutMs: 1500,
    maxMemoryMb: 64,
    maxOutputBytes: 4096,
  });
  await runner.start();
  try {
    const res = await fetch(`${runner.address}/health`);
    assert.equal(res.status, 200);
    const data = (await res.json()) as Record<string, unknown>;
    assert.equal(data.ok, true);
    assert.equal(data.service, 'state-loop-runner');
    assert.deepEqual(data.permissionModel, {
      enforced: true,
      fsRead: false,
      fsWrite: false,
      child: false,
      worker: false,
    });
    assert.equal(data.maxConcurrency, 2);
  } finally {
    await runner.stop();
  }
});

test('sl-runner: POST /v1/execute runs pure transform and returns hash and diff signature matching Kernel', async () => {
  const runner = createTransformRunnerServer();
  await runner.start();
  try {
    const sourceCode = `(state, params, actions) => {
      const bumped = actions.bump(state, { delta: params.delta });
      return { ...bumped, label: params.label };
    }`;
    const { status, data } = await postJson(runner.address, '/v1/execute', {
      sourceCode,
      state: { count: 10, items: [{ v: 1 }] },
      params: { delta: 5, label: 'updated' },
      availableActions: {
        bump: `(s, p) => ({ ...s, count: s.count + Number(p.delta || 0) })`,
      },
    });

    assert.equal(status, 200);
    assert.equal(data.ok, true);
    assert.deepEqual(data.nextState, { count: 15, items: [{ v: 1 }], label: 'updated' });
    assert.equal(data.codeDigest, computeCodeDigest(sourceCode));
    assert.equal(data.normalizedHash, normalizeTransformCode(sourceCode).normalizedHash);
    assert.deepEqual(data.diffPaths, ['count', 'label']);
    assert.equal(data.diffSignature, 'count|label');
    assert.ok(typeof data.outputBytes === 'number' && data.outputBytes > 0);
  } finally {
    await runner.stop();
  }
});

test('sl-runner: security violations (escape, timeout hard-cap clamping, output cap) return 422 structured error', async () => {
  const runner = createTransformRunnerServer({
    maxTimeoutMs: 150,
    maxOutputBytes: 256,
  });
  await runner.start();
  try {
    // 1. Prototype-chain escape
    const escapeRes = await postJson(runner.address, '/v1/execute', {
      sourceCode: `(state) => ({ leak: state.constructor.constructor('return process')() })`,
      state: { a: 1 },
      params: {},
    });
    assert.equal(escapeRes.status, 422);
    assert.equal(escapeRes.data.ok, false);

    // 2. Caller requesting timeoutMs=60000 must be clamped by server maxTimeoutMs=150
    const started = Date.now();
    const timeoutRes = await postJson(runner.address, '/v1/execute', {
      sourceCode: `(state) => { while (true) {} return state; }`,
      state: { a: 1 },
      params: {},
      limits: { timeoutMs: 60000 },
    });
    const elapsed = Date.now() - started;
    assert.equal(timeoutRes.status, 422);
    assert.equal((timeoutRes.data.error as { code: string }).code, 'RUNTIME_TIMEOUT');
    assert.ok(elapsed < 3000, `hard cap clamping failed, elapsed ${elapsed}ms`);
  } finally {
    await runner.stop();
  }

  // 3. Output size exceeds server maxOutputBytes=256 limit
  // Use a separate runner: the prior timeout kills the worker, and worker restart time counts toward maxTimeoutMs=150,
  // which under heavy load could hit RUNTIME_TIMEOUT instead of the RUNTIME_OUTPUT_LIMIT_EXCEEDED being tested.
  const outputRunner = createTransformRunnerServer({
    maxTimeoutMs: 2000,
    maxOutputBytes: 256,
  });
  await outputRunner.start();
  try {
    const outputRes = await postJson(outputRunner.address, '/v1/execute', {
      sourceCode: `(state) => ({ big: 'z'.repeat(1024) })`,
      state: {},
      params: {},
      limits: { maxOutputBytes: 999999 },
    });
    assert.equal(outputRes.status, 422);
    assert.equal((outputRes.data.error as { code: string }).code, 'RUNTIME_OUTPUT_LIMIT_EXCEEDED');
  } finally {
    await outputRunner.stop();
  }
});

test('sl-runner: body size limit (413), param validation (400), concurrency limit (429), and unknown route (404)', async () => {
  const runner = createTransformRunnerServer({
    maxBodyBytes: 512,
    maxConcurrency: 1,
    maxTimeoutMs: 400,
  });
  await runner.start();
  try {
    // 413 body exceeds limit
    const tooBig = await postJson(runner.address, '/v1/execute', {
      sourceCode: `(s) => s`,
      state: { pad: 'a'.repeat(1024) },
    });
    assert.equal(tooBig.status, 413);
    assert.equal((tooBig.data.error as { code: string }).code, 'RUNNER_BODY_TOO_LARGE');

    // 400 missing sourceCode
    const badReq = await postJson(runner.address, '/v1/execute', { state: {} });
    assert.equal(badReq.status, 400);
    assert.equal((badReq.data.error as { code: string }).code, 'RUNNER_INVALID_REQUEST');

    // 404 unknown path
    const notFound = await fetch(`${runner.address}/v1/unknown`);
    assert.equal(notFound.status, 404);

    // 429 concurrency saturation protection (maxConcurrency=1; one of two simultaneous requests gets 429)
    const slowReq = postJson(runner.address, '/v1/execute', {
      sourceCode: `(s) => { while (true) {} return s; }`,
      state: { ok: 1 },
      limits: { timeoutMs: 250 },
    });
    // Wait briefly for the first request to enter the execution slot
    await new Promise((r) => setTimeout(r, 50));
    const concurrentReq = await postJson(runner.address, '/v1/execute', {
      sourceCode: `(s) => s`,
      state: { ok: 2 },
    });
    const slowRes = await slowReq;

    assert.equal(slowRes.status, 422);
    assert.equal((slowRes.data.error as { code: string }).code, 'RUNTIME_TIMEOUT');
    assert.equal(concurrentReq.status, 429);
    assert.equal((concurrentReq.data.error as { code: string }).code, 'RUNNER_BUSY');
  } finally {
    await runner.stop();
  }
});

test('sl-runner: POST /v1/regress supports multi-sample regression, returns actual states, and catches mismatches', async () => {
  const runner = createTransformRunnerServer();
  await runner.start();
  try {
    const okRes = await postJson(runner.address, '/v1/regress', {
      sourceCode: `(state, params) => ({ total: state.total + params.add })`,
      includeActualStates: true,
      cases: [
        { caseId: 'obs-1', beforeState: { total: 10 }, params: { add: 5 }, expectedAfterState: { total: 15 } },
        { caseId: 'obs-2', beforeState: { total: 20 }, params: { add: 3 }, expectedAfterState: { total: 23 } },
      ],
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.data.ok, true);
    assert.equal(okRes.data.passedCount, 2);
    assert.equal(okRes.data.totalCount, 2);
    const results = okRes.data.results as Array<{ caseId: string; actualAfterState: unknown }>;
    assert.deepEqual(results[1].actualAfterState, { total: 23 });

    const mismatchRes = await postJson(runner.address, '/v1/regress', {
      sourceCode: `(state, params) => ({ total: state.total + params.add + 1 })`,
      cases: [
        { caseId: 'obs-1', beforeState: { total: 10 }, params: { add: 5 }, expectedAfterState: { total: 15 } },
      ],
    });
    assert.equal(mismatchRes.status, 200);
    assert.equal(mismatchRes.data.ok, false);
    assert.equal(mismatchRes.data.passedCount, 0);
    assert.equal(mismatchRes.data.failureCaseId, 'obs-1');
    assert.equal(mismatchRes.data.failureCode, 'REGRESSION_OUTPUT_MISMATCH');
  } finally {
    await runner.stop();
  }
});

test('sl-runner: supports socketPath (Linux UDS / Windows Named Pipe) for /health, /v1/execute, and security blocking', async () => {
  const socketPath =
    process.platform === 'win32'
      ? `\\\\.\\pipe\\sl-runner-test-${process.pid}-${Date.now()}`
      : join(tmpdir(), `sl-runner-test-${process.pid}-${Date.now()}.sock`);

  const runner = createTransformRunnerServer({ socketPath });
  await runner.start();
  try {
    assert.equal(runner.port, null);
    assert.equal(runner.socketPath, socketPath);
    assert.equal(runner.address, `unix://${socketPath}`);

    const health = await requestOverSocket(socketPath, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);
    assert.deepEqual(health.data.permissionModel, {
      enforced: true,
      fsRead: false,
      fsWrite: false,
      child: false,
      worker: false,
    });

    const execOk = await requestOverSocket(socketPath, 'POST', '/v1/execute', {
      sourceCode: `(state, params) => ({ ...state, count: state.count + params.delta })`,
      state: { count: 2 },
      params: { delta: 8 },
    });
    assert.equal(execOk.status, 200);
    assert.equal(execOk.data.ok, true);
    assert.deepEqual(execOk.data.nextState, { count: 10 });
    assert.deepEqual(execOk.data.diffPaths, ['count']);

    const execBlocked = await requestOverSocket(socketPath, 'POST', '/v1/execute', {
      sourceCode: `(state) => ({ leak: state.constructor.constructor('return process')() })`,
      state: { count: 2 },
      params: {},
    });
    assert.equal(execBlocked.status, 422);
    assert.equal(execBlocked.data.ok, false);
  } finally {
    await runner.stop();
  }
});

test('sl-runner: /v1/execute and /v1/regress natively support sandboxed structuredClone(state)', async () => {
  const runner = createTransformRunnerServer({ host: '127.0.0.1', port: 0 });
  await runner.start();
  try {
    const scaleCode = `(state, params) => {
      const next = structuredClone(state);
      next.nodes[0].capacity = next.nodes[0].capacity * params.factor;
      return next;
    }`;

    const execRes = await postJson(runner.address, '/v1/execute', {
      sourceCode: scaleCode,
      state: { nodes: [{ id: 'n1', capacity: 100 }] },
      params: { factor: 1.5 },
    });
    assert.equal(execRes.status, 200);
    assert.equal(execRes.data.ok, true);
    assert.deepEqual(execRes.data.nextState, { nodes: [{ id: 'n1', capacity: 150 }] });

    const regRes = await postJson(runner.address, '/v1/regress', {
      sourceCode: scaleCode,
      cases: [
        {
          caseId: 'clone-1',
          beforeState: { nodes: [{ id: 'n1', capacity: 100 }] },
          params: { factor: 1.5 },
          expectedAfterState: { nodes: [{ id: 'n1', capacity: 150 }] },
        },
        {
          caseId: 'clone-2',
          beforeState: { nodes: [{ id: 'n1', capacity: 200 }] },
          params: { factor: 2 },
          expectedAfterState: { nodes: [{ id: 'n1', capacity: 400 }] },
        },
      ],
    });
    assert.equal(regRes.status, 200);
    assert.equal(regRes.data.ok, true);
    assert.equal(regRes.data.passedCount, 2);
    assert.equal(regRes.data.totalCount, 2);
  } finally {
    await runner.stop();
  }
});

function healthWithHost(port: number, host: string): Promise<number> {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      { host: '127.0.0.1', port, path: '/health', headers: { Host: host } },
      (res) => {
        res.resume();
        resolvePromise(res.statusCode ?? 0);
      },
    );
    req.on('error', rejectPromise);
    req.end();
  });
}

test('sl-runner: allowedHosts accepts hostnames with underscores (docker compose service names)', async () => {
  const runner = createTransformRunnerServer({ allowedHosts: ['sl_runner'] });
  await runner.start();
  try {
    const port = Number(new URL(runner.address).port);
    assert.equal(await healthWithHost(port, `sl_runner:${port}`), 200);
    assert.equal(await healthWithHost(port, 'sl_runner'), 200);
    assert.notEqual(await healthWithHost(port, 'other_host'), 200);
  } finally {
    await runner.stop();
  }
});

test('sl-runner CLI: SL_RUNNER_ALLOWED_HOSTS configures allowed hosts via comma-separated list', async () => {
  const probe = createServer();
  await new Promise<void>((done) => probe.listen(0, '127.0.0.1', done));
  const port = (probe.address() as AddressInfo).port;
  await new Promise((done) => probe.close(done));

  const child = spawn(process.execPath, [join(import.meta.dirname, '..', 'src', 'runner', 'cli.ts')], {
    env: {
      ...process.env,
      SL_RUNNER_HOST: '127.0.0.1',
      SL_RUNNER_PORT: String(port),
      SL_RUNNER_SOCKET_PATH: '',
      SL_RUNNER_AUTH_TOKEN: '',
      SL_RUNNER_ALLOWED_HOSTS: ' sl_runner , runner.internal ',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  try {
    await once(child.stdout, 'data');
    assert.equal(await healthWithHost(port, `sl_runner:${port}`), 200);
    assert.equal(await healthWithHost(port, 'runner.internal'), 200);
    assert.equal(await healthWithHost(port, '127.0.0.1'), 200);
    assert.notEqual(await healthWithHost(port, 'other.internal'), 200);
  } finally {
    child.kill();
  }
});

test('Dockerfile.runner HEALTHCHECK still reports healthy when auth token is set', async () => {
  const dockerfile = await readFile(join(import.meta.dirname, '..', 'Dockerfile.runner'), 'utf8');
  const script = /CMD node -e "(.*)"\s*$/m.exec(dockerfile)?.[1];
  assert.ok(script, 'HEALTHCHECK instruction not found');
  const runner = createTransformRunnerServer({ authToken: 'health-probe-token' });
  await runner.start();
  try {
    const child = spawn(process.execPath, ['-e', script], {
      env: {
        ...process.env,
        SL_RUNNER_SOCKET_PATH: '',
        SL_RUNNER_PORT: new URL(runner.address).port,
        SL_RUNNER_AUTH_TOKEN: 'health-probe-token',
      },
      stdio: 'ignore',
    });
    const [exitCode] = await once(child, 'exit');
    assert.equal(exitCode, 0);
  } finally {
    await runner.stop();
  }
});
