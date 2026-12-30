// Node client for the State-Loop engine (Node built-in modules only).
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { statSync } from 'node:fs';
import { delimiter, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from './worker.mjs';

export { NotDone, Refused } from './worker.mjs';

/**
 * Thrown when the engine rejects a request. `retry` is one of: no, refresh, wait, human.
 *
 * `E_ENGINE_GONE` and `E_ENGINE_TIMEOUT` are raised by this SDK when the engine does not reply
 * and the outcome is unknown. Operations with a `key` can be safely retried with the same payload.
 */
export class EngineError extends Error {
  constructor(code, message, retry = 'no', details = {}) {
    super(`${code}: ${message}`);
    Object.assign(this, { name: 'EngineError', code, reason: message, retry, details });
  }
}

const isFile = (path) => statSync(path, { throwIfNoEntry: false })?.isFile() ?? false;

/** Search explicit folders then PATH. Avoids spawn's implicit lookup, which checks CWD first on Windows. */
export function findProgram(name, folders = []) {
  const file = process.platform === 'win32' ? `${name}.exe` : name;
  const paths = (process.env.PATH ?? '').split(delimiter).filter(isAbsolute);
  return [...folders, ...paths].map((folder) => join(folder, file)).find(isFile);
}

/** Locate the engine binary: explicit path, STATE_LOOP_ENGINE env var, bundled bin/, or PATH. */
export function findEngine(path = process.env.STATE_LOOP_ENGINE) {
  const platform = `${process.platform}-${process.arch}`;
  const found = path ? resolve(path) : findProgram('state-loop-engine', [fileURLToPath(new URL(`bin/${platform}`, import.meta.url))]);
  if (found && isFile(found)) return found;
  throw new Error(`Engine binary not found: ${found ?? `not bundled for ${platform}`}. Set STATE_LOOP_ENGINE or pass engine`);
}

/** Upper bound on a single reply line to prevent unbounded memory growth if a process misbehaves. */
const MAX_REPLY_CHARS = 128 * 1024 * 1024;

/** Line-oriented subprocess wrapper that retains recent stderr output for crash diagnostics. */
export class Lines {
  constructor(program, args, onLine) {
    // Detach from terminal Ctrl-C so the parent can shut down cleanly; closing stdin exits the engine.
    this.child = spawn(program, args, { stdio: 'pipe', windowsHide: true, detached: process.platform !== 'win32' });
    this.errors = '';
    this.held = true;
    this.child.stderr.setEncoding('utf8').on('data', (text) => { this.errors = (this.errors + text).slice(-4000); });
    this.child.stdin.on('error', () => {}); // Process exited; handled by ended promise
    let [parts, size, isOver] = [[], 0, false];
    // Split strictly on \n: node:readline also splits on U+2028, which is valid inside JSON strings.
    // Scan only newly received chunks to avoid O(n^2) rescanning on large lines.
    this.child.stdout.setEncoding('utf8').on('data', (text) => {
      if (isOver) return;
      for (let at; (at = text.indexOf('\n')) >= 0; text = text.slice(at + 1)) {
        parts.push(text.slice(0, at));
        const line = parts.join('');
        [parts, size] = [[], 0];
        onLine(line);
      }
      parts.push(text);
      size += text.length;
      if (size <= MAX_REPLY_CHARS) return;
      [parts, isOver] = [[], true];
      this.errors += 'Reply too large';
      this.child.kill('SIGKILL');
    });
    this.ended = new Promise((done) => {
      this.child.on('error', (error) => { this.errors += error.message; done(); });
      this.child.on('close', () => done());
    });
  }

  /** Keep the event loop alive only while requests are in flight. */
  hold(waiting) {
    if (waiting === this.held) return;
    this.held = waiting;
    for (const part of [this.child, this.child.stdin, this.child.stdout, this.child.stderr]) waiting ? part.ref?.() : part.unref?.();
  }

  async close() {
    this.hold(true);
    this.child.stdin.end();
    const timer = setTimeout(() => this.child.kill('SIGKILL'), 5000);
    await this.ended;
    clearTimeout(timer);
  }

  gone() {
    return new EngineError('E_ENGINE_GONE', `Engine exited: ${this.errors.trim() || `exit code ${this.child.exitCode}`}`, 'wait');
  }
}

/** Maximum single request line size accepted by the engine, including actor envelope and timestamp. */
const MAX_LINE_BYTES = 4 * 1024 * 1024;

// JSON.stringify silently turns NaN/Infinity into null, corrupting numeric payloads.
const onlyFinite = (key, value) => {
  if (typeof value === 'number' && !Number.isFinite(value)) throw new TypeError(`${key} is not a finite number and cannot be serialized to JSON`);
  return value;
};

/** Handle to an engine subprocess and its ledger. Starts lazily and restarts automatically on crash. */
export class Engine {
  #process = null;
  #waiting = [];
  #closed = false;

  constructor({ db, config, engine, timeout = 30_000 }) {
    this.files = ['--db', resolve(db), '--config', resolve(config)];
    this.program = findEngine(engine);
    this.timeout = timeout;
  }

  agent(id, { tenant }) { return new Actor(this, 'agent', id, tenant); }
  human(id, { tenant, roles }) { return new Actor(this, 'human', id, tenant, roles); }
  service(id, { tenant }) { return new Actor(this, 'service', id, tenant); }

  /** Create a Worker for host checks and external system execution. */
  worker(id, { tenant, ...options }) { return new Worker(this.service(id, { tenant }), options); }

  async close() {
    this.#closed = true;
    await this.#process?.close();
  }

  async request(actor, op, input) {
    const req = { v: 1, id: randomUUID(), op, input };
    const reply = JSON.parse(await this.#exchange(JSON.stringify({ actor, now: Date.now(), req }, onlyFinite)));
    if (reply.ok) return reply.result;
    throw new EngineError(reply.error.code, reply.error.message, reply.error.retry, reply.error.details);
  }

  /** See `Actor.forward`. */
  async forward(actor, text) {
    let req;
    try { req = JSON.parse(text); } catch {}
    // Must be a single JSON object so untrusted input like `{...},"actor":{...}` cannot inject envelope fields.
    if (typeof req !== 'object' || req === null || Array.isArray(req)) throw new EngineError('E_INPUT', 'Payload is not a JSON object');
    const line = `{"actor":${JSON.stringify(actor)},"now":${Date.now()},"req":${text.replace(/[\r\n]/g, ' ')}}`;
    if (Buffer.byteLength(line) > MAX_LINE_BYTES) throw new EngineError('E_LIMIT', `Request with actor envelope exceeds ${MAX_LINE_BYTES} bytes`);
    return this.#exchange(line);
  }

  /** Send one line and await one reply line; restart and resend once on crash (engine deduplicates by id). */
  async #exchange(line) {
    for (const last of [false, true]) {
      if (this.#closed) throw new EngineError('E_ENGINE_GONE', 'Engine is closed');
      const { reply, lines } = await this.#send(`${line}\n`);
      if (reply !== null) return reply;
      if (last || this.#closed) throw lines.gone();
    }
  }

  #send(line) {
    if (!this.#process) this.#start();
    const [lines, waiting] = [this.#process, this.#waiting];
    return new Promise((done, fail) => {
      const timer = setTimeout(() => fail(new EngineError('E_ENGINE_TIMEOUT', `Engine did not respond within ${this.timeout / 1000}s`, 'wait')), this.timeout);
      lines.hold(true);
      waiting.push((reply) => {
        clearTimeout(timer);
        if (!waiting.length) lines.hold(false);
        done({ reply, lines });
      });
      lines.child.stdin.write(line);
    });
  }

  #start() {
    const waiting = this.#waiting = [];
    // Replies arrive in FIFO request order. Do not match by id because malformed input replies have id=null.
    const lines = this.#process = new Lines(this.program, this.files, (line) => waiting.shift()(line));
    lines.ended.then(() => {
      if (this.#process === lines) this.#process = null;
      for (const answer of waiting.splice(0)) answer(null);
    });
  }
}

/** Identity handle for engine requests. Always construct from trusted host authentication, never user/agent input. */
export class Actor {
  constructor(engine, kind, id, tenant, roles = []) {
    this.engine = engine;
    this.name = `${kind}:${id}`;
    this.who = { kind, id, tenant, ...(roles.length && { roles }) };
  }

  /** Send an operation and return its `result`. Throws `EngineError` on rejection. */
  call(op, input = {}) {
    return this.engine.request(this.who, op, input);
  }

  /**
   * Forward a raw `req` JSON string verbatim and return the raw reply string without re-serialization.
   * Re-serializing would lose precision on large integers or collapse duplicate keys before the engine can reject them.
   * Engine rejections are returned as-is; non-object input throws `E_INPUT`, oversized input throws `E_LIMIT`.
   */
  forward(text) {
    return this.engine.forward(this.who, text);
  }

  /** Iterate through all pages of a list operation (e.g. `change.list`). */
  async *list(op, input = {}) {
    let cursor;
    do {
      const page = await this.call(op, { limit: 100, ...input, cursor });
      yield* Object.values(page).find(Array.isArray);
      cursor = page.cursor ?? undefined;
    } while (cursor);
  }

  /**
   * Stream notifications relevant to this actor. Throws `EngineError` if the engine exits unexpectedly.
   * Pass `after` to resume after a previously processed `event.seq`, and `signal` to stop cleanly.
   */
  async *watch({ after, signal } = {}) {
    const args = ['watch', ...this.engine.files, '--as', this.name, '--tenant', this.who.tenant];
    if (this.who.roles) args.push('--roles', this.who.roles.join(','));
    if (after !== undefined) args.push('--after', String(after));
    const news = [];
    let [wake, over] = [() => {}, false];
    const lines = new Lines(this.engine.program, args, (line) => { news.push(JSON.parse(line)); wake(); });
    lines.ended.then(() => { over = true; wake(); });
    const stop = () => { lines.close(); };
    signal?.addEventListener('abort', stop, { once: true });
    if (signal?.aborted) stop();
    try {
      while (true) {
        while (news.length && !signal?.aborted) yield news.shift();
        if (signal?.aborted) return;
        if (over) throw lines.gone();
        await new Promise((ready) => { wake = ready; });
      }
    } finally {
      signal?.removeEventListener('abort', stop);
      await lines.close();
    }
  }
}
