import {
  DEFAULT_RUNNER_MAX_BODY_BYTES,
  DEFAULT_RUNNER_MAX_CONCURRENCY,
  DEFAULT_RUNNER_MAX_MEMORY_MB,
  DEFAULT_RUNNER_MAX_REGRESSION_CASES,
  DEFAULT_RUNNER_MAX_TIMEOUT_MS,
  createTransformRunnerServer,
} from './server.ts';
import { DEFAULT_MAX_OUTPUT_BYTES } from '../kernel/runtime.ts';

function readIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Environment variable ${name} must be a positive integer, got "${raw}"`);
  }
  return parsed;
}

const socketPath = process.env.SL_RUNNER_SOCKET_PATH?.trim() || undefined;
const host = process.env.SL_RUNNER_HOST?.trim() || '127.0.0.1';
const port = readIntEnv('SL_RUNNER_PORT', 8787);
const authToken = process.env.SL_RUNNER_AUTH_TOKEN?.trim() || undefined;
const allowInsecureNoAuth = process.env.SL_RUNNER_ALLOW_INSECURE_NO_AUTH === '1';
const extraHosts = (process.env.SL_RUNNER_ALLOWED_HOSTS ?? '')
  .split(',')
  .map((h) => h.trim())
  .filter(Boolean);
// Keep loopback hostnames so container HEALTHCHECK (Host: 127.0.0.1) is not blocked.
const allowedHosts = extraHosts.length
  ? [...extraHosts, 'localhost', '127.0.0.1', '::1']
  : undefined;

const runner = createTransformRunnerServer({
  host,
  port,
  socketPath,
  authToken,
  allowInsecureNoAuth,
  allowedHosts,
  maxBodyBytes: readIntEnv('SL_RUNNER_MAX_BODY_BYTES', DEFAULT_RUNNER_MAX_BODY_BYTES),
  maxConcurrency: readIntEnv('SL_RUNNER_MAX_CONCURRENCY', DEFAULT_RUNNER_MAX_CONCURRENCY),
  maxTimeoutMs: readIntEnv('SL_RUNNER_MAX_TIMEOUT_MS', DEFAULT_RUNNER_MAX_TIMEOUT_MS),
  maxMemoryMb: readIntEnv('SL_RUNNER_MAX_MEMORY_MB', DEFAULT_RUNNER_MAX_MEMORY_MB),
  maxOutputBytes: readIntEnv('SL_RUNNER_MAX_OUTPUT_BYTES', DEFAULT_MAX_OUTPUT_BYTES),
  maxRegressionCases: readIntEnv(
    'SL_RUNNER_MAX_REGRESSION_CASES',
    DEFAULT_RUNNER_MAX_REGRESSION_CASES,
  ),
});

await runner.start();
console.log(
  JSON.stringify({
    event: 'sl_runner_started',
    address: runner.address,
    nodeVersion: process.version,
  }),
);

let shuttingDown = false;
const shutdown = async (signal: string): Promise<void> => {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(JSON.stringify({ event: 'sl_runner_stopping', signal }));
  await runner.stop();
  process.exit(0);
};

process.once('SIGINT', () => {
  void shutdown('SIGINT');
});
process.once('SIGTERM', () => {
  void shutdown('SIGTERM');
});
