import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import type { Socket } from 'node:net';
import { availableParallelism } from 'node:os';
import { basename } from 'node:path';
import { Worker } from 'node:worker_threads';
import type { WorkerOptions } from 'node:worker_threads';

// ============================================================================
// Child-process host for isolated workers: each Worker lives in its own Node child process.
//   Worker resourceLimits are only a "request to stop": when heap fills up, Node grants 16 MB
//   extra and schedules an interrupt, but built-in operations (fill, array growth, Map rehash...)
//   do not check interrupts until done; exceeding that 16 MB causes V8 to abort the whole process.
//   There is no reliable in-process catch, so we isolate the abort to a single-worker child process.
// ============================================================================

/** Cold-start timeout: typically finishes in ~0.1s; guards against hung child processes. */
const START_TIMEOUT_MS = 10_000;

/** Child process only relays messages; main thread runs no guest code so it reacts immediately on host exit. */
const CHILD_SCRIPT = `
'use strict';
const { Worker } = require('node:worker_threads');
// Ctrl+C is delivered to the entire process group; let the host decide shutdown timing.
process.on('SIGINT', () => {});
// Host exit (including SIGKILL) drops IPC; process.exit() waits for the Worker, so kill immediately.
process.on('disconnect', () => process.kill(process.pid, 'SIGKILL'));
process.once('message', ({ script, options }) => {
  const worker = new Worker(script, options);
  process.on('message', (data) => worker.postMessage(data));
  worker.on('online', () => process.send({ type: 'online' }));
  worker.on('message', (data) => process.send({ type: 'message', data }));
  worker.on('error', (err) => process.send({ type: 'error', code: err?.code, message: String(err?.message ?? err) }));
  worker.on('exit', (exitCode) => process.send({ type: 'exit', exitCode }));
});
`;

type ChildMessage =
  | { type: 'online' }
  | { type: 'message'; data: unknown }
  | { type: 'error'; code?: string; message: string }
  | { type: 'exit'; exitCode: number };

/** Interface used by the worker pool; `Worker` itself also satisfies this. */
export interface SandboxWorker {
  on(event: string, listener: (...args: any[]) => void): unknown;
  once(event: string, listener: (...args: any[]) => void): unknown;
  off(event: string, listener: (...args: any[]) => void): unknown;
  postMessage(message: unknown): void;
  ref(): void;
  unref(): void;
  terminate(): Promise<number>;
}

function codedError(code: string | undefined, message: string): Error {
  return Object.assign(new Error(message), code === undefined ? {} : { code });
}

class SandboxProcess extends EventEmitter implements SandboxWorker {
  private readonly child: ChildProcess;
  private readonly exited: Promise<number>;

  constructor(execArgv: string[]) {
    super();
    // Strip NODE_OPTIONS/NODE_V8_COVERAGE (may carry preload or heap flags); keep other env vars (locale, library paths).
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^NODE_(OPTIONS|V8_COVERAGE)$/i.test(key)),
    );
    // One child hosts a single Worker, so 1 V8 background thread suffices (keeps container pids usage low).
    const child = spawn(process.execPath, [...execArgv, '--allow-worker', '--v8-pool-size=1', '-e', CHILD_SCRIPT], {
      env,
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
      serialization: 'advanced',
      windowsHide: true,
    });
    this.child = child;
    // Late errors can arrive before/after pool handoff; attach a no-op listener so unhandled 'error' never crashes host.
    this.on('error', () => {});
    this.exited = new Promise((resolvePromise) => {
      child.once('exit', (code) => resolvePromise(code ?? 1));
      child.once('error', () => {
        if (child.pid === undefined) resolvePromise(1);
      });
    });
    child.on('error', (err) => this.emit('error', err));
    // V8 prints a fatal message before aborting; terminate immediately instead of waiting for core dumps.
    let outOfMemory = false;
    let stderrTail = '';
    const stderr = child.stderr as Socket | null;
    stderr?.unref();
    stderr?.on('data', (chunk: Buffer) => {
      // A long stack trace often arrives in the same chunk; match before truncating the tail.
      const text = stderrTail + chunk.toString('latin1');
      stderrTail = text.slice(-256);
      if (outOfMemory || !/FATAL ERROR: .*out of memory|Fatal JavaScript invalid size error/.test(text)) return;
      outOfMemory = true;
      void this.terminate();
    });
    child.on('exit', (code, signal) => {
      // abort() exits with code 134 on Windows and SIGABRT on Unix.
      if (outOfMemory || code === 134 || signal === 'SIGABRT') {
        this.emit('error', codedError('ERR_WORKER_OUT_OF_MEMORY', 'V8 heap out of memory (sandbox process aborted)'));
      }
      this.emit('exit', code ?? signal);
    });
    child.on('message', (msg: ChildMessage) => {
      if (msg.type === 'message') {
        this.emit('message', msg.data);
      } else if (msg.type === 'error') {
        this.emit('error', codedError(msg.code, msg.message));
      } else if (msg.type === 'exit') {
        this.emit('exit', msg.exitCode);
        void this.terminate();
      } else {
        this.emit('online');
      }
    });
  }

  /** Wait until the Worker comes online so cold-start latency does not count against transform timeout. */
  async start(script: string, options: WorkerOptions): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    let settle: ((err?: Error) => void) | undefined;
    const onError = (err: Error): void => settle?.(err);
    const onExit = (code: unknown): void => settle?.(codedError('RUNTIME_WORKER_ERROR', `Sandbox process failed to start (exitCode=${String(code)})`));
    const onOnline = (): void => settle?.();
    this.on('error', onError);
    this.on('exit', onExit);
    this.on('online', onOnline);
    try {
      await new Promise<void>((resolvePromise, rejectPromise) => {
        settle = (err) => (err ? rejectPromise(err) : resolvePromise());
        timer = setTimeout(
          () => settle?.(codedError('RUNTIME_WORKER_ERROR', `Sandbox process startup timed out (exceeded ${START_TIMEOUT_MS}ms)`)),
          START_TIMEOUT_MS,
        );
        // When spawn fails there is no IPC channel; wait for the error event to report the cause.
        if (this.child.pid !== undefined) this.postMessage({ script, options });
      });
    } catch (err) {
      void this.terminate();
      throw err;
    } finally {
      clearTimeout(timer);
      this.off('error', onError);
      this.off('exit', onExit);
      this.off('online', onOnline);
    }
  }

  postMessage(message: unknown): void {
    this.child.send(message as object);
  }

  ref(): void {
    this.child.ref();
    this.child.channel?.ref();
  }

  unref(): void {
    this.child.unref();
    this.child.channel?.unref();
  }

  terminate(): Promise<number> {
    this.child.kill('SIGKILL');
    return this.exited;
  }
}

/** When execPath is not node (e.g. Electron or single-executable app), respawning would launch the whole app. */
const canRespawnNode = (): boolean => /^node(js)?[\d.]*(\.exe)?$/i.test(basename(process.execPath));

/** Codes where the environment disallows spawning child processes; transient pressure (EAGAIN/ENOMEM) is excluded. */
const PROCESS_BLOCKED_CODES = new Set(['ERR_ACCESS_DENIED', 'EPERM', 'EACCES', 'ENOENT']);

/**
 * Start an isolated Worker. Falls back to an in-process Worker when child spawning is blocked:
 * capability isolation is identical, though an OOM abort may affect the host process.
 */
export async function startSandboxWorker(
  script: string,
  options: { execArgv: string[]; resourceLimits?: WorkerOptions['resourceLimits'] },
): Promise<SandboxWorker> {
  const workerOptions: WorkerOptions = { eval: true, ...options };
  if (canRespawnNode()) {
    try {
      const sandbox = new SandboxProcess(options.execArgv);
      await sandbox.start(script, workerOptions);
      return sandbox;
    } catch (err) {
      if (!PROCESS_BLOCKED_CODES.has((err as { code?: string }).code ?? '')) throw err;
    }
  }
  return new Worker(script, workerOptions);
}

/** Concurrency cap for active sandboxes: transforms are CPU-bound, so exceeding core count only wastes processes and RAM. */
const MAX_ACTIVE_SANDBOXES = Math.max(4, availableParallelism());
let activeSandboxes = 0;
const waitingForSlot: Array<() => void> = [];

/** Wait for an execution slot and return a release callback. Queue time does not count against transform timeout. */
export async function takeSandboxSlot(): Promise<() => void> {
  if (activeSandboxes < MAX_ACTIVE_SANDBOXES) activeSandboxes += 1;
  else await new Promise<void>((resolvePromise) => waitingForSlot.push(resolvePromise));
  return () => {
    const next = waitingForSlot.shift();
    if (next) next();
    else activeSandboxes -= 1;
  };
}

/** Whether this Worker runs in its own OS process (so OOM cannot abort the host). */
export function hasOwnProcess(worker: SandboxWorker): boolean {
  return worker instanceof SandboxProcess;
}
