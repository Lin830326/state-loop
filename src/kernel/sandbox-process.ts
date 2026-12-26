import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import type { Socket } from 'node:net';
import { availableParallelism } from 'node:os';
import { basename } from 'node:path';
import { Worker } from 'node:worker_threads';
import type { WorkerOptions } from 'node:worker_threads';

// ============================================================================
// 隔離 Worker 的子行程載體：每個 Worker 住在自己的 Node 子行程
//   Worker 的 resourceLimits 只是「請求停止」：heap 用滿時 Node 多給 16 MB 並排定中斷，但內建操作
//   （fill、陣列擴充、Map 重新雜湊…）做完前不檢查中斷，期間再用超過 16 MB，V8 就中止整個行程。
//   同一行程內沒有可靠的攔法，所以讓被中止的是只裝著這一個 Worker 的子行程。
// ============================================================================

/** 冷啟動上限：一般 0.1 秒內完成，只防子行程卡住 */
const START_TIMEOUT_MS = 10_000;

/** 子行程內只做轉送；主執行緒不執行 guest 程式，所以 Worker 忙碌時仍能立刻反應宿主結束 */
const CHILD_SCRIPT = `
'use strict';
const { Worker } = require('node:worker_threads');
// Ctrl+C 會送到整個行程群組，何時結束由宿主決定
process.on('SIGINT', () => {});
// 宿主結束（含被強制終止）就會斷線；process.exit() 會等 Worker 停下，直接終止才不殘留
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

/** Worker 池用到的介面；`Worker` 本身也符合 */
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
    // NODE_OPTIONS 可能帶著預載模組或 heap 設定；其餘環境變數（語系、動態函式庫路徑）照舊沿用
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^NODE_(OPTIONS|V8_COVERAGE)$/i.test(key)),
    );
    // 一個子行程只跑一個 Worker，V8 背景執行緒一條就夠；容器的 pids 上限是算執行緒的
    const child = spawn(process.execPath, [...execArgv, '--allow-worker', '--v8-pool-size=1', '-e', CHILD_SCRIPT], {
      env,
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
      serialization: 'advanced',
      windowsHide: true,
    });
    this.child = child;
    // 池端接手前後都可能有遲到的錯誤；沒有監聽者的 error 事件會拖垮宿主
    this.on('error', () => {});
    this.exited = new Promise((resolvePromise) => {
      child.once('exit', (code) => resolvePromise(code ?? 1));
      child.once('error', () => {
        if (child.pid === undefined) resolvePromise(1);
      });
    });
    child.on('error', (err) => this.emit('error', err));
    // V8 先印出訊息才中止；這時就終止，不等核心傾印寫完。陣列超過 V8 的長度上限時訊息不同（Node 22 較常見）
    let outOfMemory = false;
    let stderrTail = '';
    const stderr = child.stderr as Socket | null;
    stderr?.unref();
    stderr?.on('data', (chunk: Buffer) => {
      // 訊息後面緊接很長的堆疊，常在同一段送到，所以先比對再截斷
      const text = stderrTail + chunk.toString('latin1');
      stderrTail = text.slice(-256);
      if (outOfMemory || !/FATAL ERROR: .*out of memory|Fatal JavaScript invalid size error/.test(text)) return;
      outOfMemory = true;
      void this.terminate();
    });
    child.on('exit', (code, signal) => {
      // abort() 在 Windows 是結束碼 134，其他平台是 SIGABRT
      if (outOfMemory || code === 134 || signal === 'SIGABRT') {
        this.emit('error', codedError('ERR_WORKER_OUT_OF_MEMORY', 'V8 heap out of memory（沙盒行程已中止）'));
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

  /** 等 Worker 上線才算就緒：冷啟動時間不能算進轉換的時限 */
  async start(script: string, options: WorkerOptions): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    let settle: ((err?: Error) => void) | undefined;
    const onError = (err: Error): void => settle?.(err);
    const onExit = (code: unknown): void => settle?.(codedError('RUNTIME_WORKER_ERROR', `沙盒行程啟動失敗（exitCode=${String(code)}）`));
    const onOnline = (): void => settle?.();
    this.on('error', onError);
    this.on('exit', onExit);
    this.on('online', onOnline);
    try {
      await new Promise<void>((resolvePromise, rejectPromise) => {
        settle = (err) => (err ? rejectPromise(err) : resolvePromise());
        timer = setTimeout(
          () => settle?.(codedError('RUNTIME_WORKER_ERROR', `沙盒行程啟動逾時（超過 ${START_TIMEOUT_MS}ms）`)),
          START_TIMEOUT_MS,
        );
        // 開行程失敗時沒有 IPC 可用，等 error 事件帶來原因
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

/** 執行檔不是 node（Electron、單一執行檔應用程式）時，重開它會啟動整個應用程式 */
const canRespawnNode = (): boolean => /^node(js)?[\d.]*(\.exe)?$/i.test(basename(process.execPath));

/** 環境不准或無法開子行程。資源暫時不足（EAGAIN、ENOMEM）不算，否則製造壓力就能退回沒有保護的路徑 */
const PROCESS_BLOCKED_CODES = new Set(['ERR_ACCESS_DENIED', 'EPERM', 'EACCES', 'ENOENT']);

/**
 * 啟動隔離 Worker。環境不准開子行程時沿用同行程的 Worker：能力隔離相同，但記憶體爆量可能中止宿主。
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

/** 同時執行的沙盒上限：轉換吃的是 CPU，超過核心數只會多占行程與記憶體 */
const MAX_ACTIVE_SANDBOXES = Math.max(4, availableParallelism());
let activeSandboxes = 0;
const waitingForSlot: Array<() => void> = [];

/** 等到執行名額，回傳歸還函式。排隊不算進轉換的時限；每個轉換都有時限，所以名額一定會釋出 */
export async function takeSandboxSlot(): Promise<() => void> {
  if (activeSandboxes < MAX_ACTIVE_SANDBOXES) activeSandboxes += 1;
  else await new Promise<void>((resolvePromise) => waitingForSlot.push(resolvePromise));
  return () => {
    const next = waitingForSlot.shift();
    if (next) next();
    else activeSandboxes -= 1;
  };
}

/** 這個 Worker 是否有自己的行程（記憶體爆量不會波及宿主） */
export function hasOwnProcess(worker: SandboxWorker): boolean {
  return worker instanceof SandboxProcess;
}
