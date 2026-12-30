// State-Loop HTTP gateway using only Node.js built-ins and the Node SDK.
import { once } from 'node:events';
import { createServer } from 'node:http';
import { setImmediate as nextTurn, setTimeout as sleep } from 'node:timers/promises';
import { check_entry_gate } from '../auth/gates.mjs';
import { Engine, EngineError } from '../sdk/node/index.mjs';
import { INTERNAL, McpEntry, PARSE_ERROR, refuse } from './mcp.mjs';
import { Turns } from './turns.mjs';

const MAX_BODY_BYTES = 4 * 1024 * 1024;
/** Fixed-size slab for incoming request bodies to prevent memory amplification from tiny chunks. */
const BLOCK_BYTES = 16 * 1024;
/** Yield to the event loop after this many chunks to avoid starving other connections. */
const PIECES_A_TURN = 1000;
/** Max concurrent SSE watch streams per identity (each owns an engine process). */
const MAX_STREAMS = 10;
/** Per-identity concurrency and buffered byte limits; pipelined floods beyond MAX_REQUESTS are disconnected. */
const MAX_REQUESTS = 100;
const MAX_HELD_BYTES = 32 * 1024 * 1024;
/** Max concurrent `/mcp` requests per identity across legacy sessions. */
const MCP_AT_ONCE = 4;
const SENDING = 60_000;
const DRAIN = 5_000;
/** Longer than common reverse-proxy idle timeouts (nginx 60s, Caddy 2m) so the proxy closes first without racing new requests. */
const KEEP_ALIVE = 180_000;

/** Gateway-generated error formatted identically to engine errors (`retry` per SPEC.md section 3). */
class Refusal extends Error {
  constructor(status, code, message, retry = 'no') {
    super(message);
    Object.assign(this, { status, code, retry });
  }
}

/** HTTP status and safe message when the engine fails to reply (omits raw engine error to avoid leaking host paths). */
const NO_REPLY = {
  E_INPUT: [400, 'Request body must be a JSON object'],
  E_LIMIT: [413, 'Request body plus identity exceeds 4 MB'],
  E_ENGINE_TIMEOUT: [504, 'Engine timed out; outcome is unknown. Retry with the same id and content to stay idempotent'],
  E_ENGINE_GONE: [503, 'Engine exited unexpectedly; outcome is unknown. Retry with the same id and content to stay idempotent'],
};

const GATE_STATUS = {
  E_ORIGIN: [403, 'Origin is not allowed'],
  E_UNAUTHENTICATED: [401, 'Not authenticated or invalid API key'],
  E_ACTOR_KIND: [403, 'This endpoint is restricted to AI agents'],
};

const sameWho = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const methodsOf = (route) => Object.keys(route).filter((name) => name !== 'entry').join(', ');

/** Per-identity resource accounting and fair-queuing state. */
class Share {
  requests = 0;
  bytes = 0;
  call = new Turns(1); // Shared engine process: at most one queued `/v1/call` per identity
  mcp = new Turns(MCP_AT_ONCE);
}

/**
 * Creates the HTTP gateway server.
 * `auth` comes from `engine/auth/index.mjs`. `origins` is the allowlist for browser CORS (empty denies all cross-origin browser requests).
 * `idle` is the MCP process idle timeout (ms); `recheck` is the auth re-validation interval (ms).
 */
export function createHttpEntry({ db, config, engine: path, auth, host = '127.0.0.1', port = 0, origins = [], timeout = 30_000, idle = 3_600_000, recheck = 5_000, log = () => {}, approver, roles }) {
  const options = { db, config, engine: path, timeout };
  let [engine, retired, isClosing] = [new Engine(options), Promise.resolve(), false];
  const everyone = new Turns(1); // Serializes engine access so disconnected requests can be dropped before dispatch
  const mcp = new McpEntry({ program: engine.program, files: engine.files, approver, roles, idle, timeout });
  const streams = new Set();
  const shares = new Map();
  const routes = {
    '/v1/call': { entry: 'call', POST: call },
    '/v1/watch': { entry: 'watch', GET: watch },
    '/mcp': { entry: 'mcp', POST: mcpPost, DELETE: mcpEnd },
  };

  async function handle(request, response, note) {
    const route = routes[request.url.split('?')[0]];
    if (!route) {
      if (await auth.handle(request, response)) return;
      throw new Refusal(404, 'E_NOT_FOUND', 'Route not found');
    }
    note.entry = route.entry;
    const { origin } = request.headers;
    if (origins.length) response.setHeader('Vary', 'Origin');
    if (origins.includes(origin)) {
      response.setHeader('Access-Control-Allow-Origin', origin);
      response.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, Retry-After');
      if (request.method === 'OPTIONS') return preflight(request, response, route, note);
    }
    const who = await auth.identify(request);
    if (who) note.who = `${who.kind}:${who.id}@${who.tenant}`;
    const gate = check_entry_gate({ entry: route.entry, kind: who?.kind ?? 'agent', authenticated: Boolean(who), has_origin: origin !== undefined, origin_listed: origins.includes(origin) });
    if (!gate.ok) throw refused(gate.errors[0]);
    const act = route[request.method];
    if (!act) {
      response.setHeader('Allow', methodsOf(route));
      throw new Refusal(405, 'E_METHOD', 'Method not allowed for this route');
    }
    await act(request, response, who, note);
  }

  function preflight(request, response, route, note) {
    note.code = 'ok';
    const asked = request.headers['access-control-request-headers'];
    response.writeHead(204, { 'Access-Control-Allow-Methods': methodsOf(route), ...(asked && { 'Access-Control-Allow-Headers': asked }), 'Access-Control-Max-Age': '600' }).end();
  }

  const actorOf = ({ kind, id, tenant, roles }) => engine[kind](id, { tenant, roles });

  /** Dispatches to the shared engine process, replacing it on timeout so a stalled call never blocks others. */
  async function forward(who, text) {
    const used = engine;
    try {
      return await actorOf(who).forward(text);
    } catch (error) {
      if (error.code === 'E_ENGINE_TIMEOUT') {
        engine = new Engine(options);
        retired = Promise.all([retired, used.close()]);
      }
      throw error;
    }
  }

  /**
   * Reads the request body under per-identity memory and concurrency caps, then schedules `work` fairly.
   * Returns null if the client disconnects before execution.
   */
  async function inTurn(request, response, who, turnsOf, work) {
    if (response.destroyed) return null;
    const started = performance.now();
    const key = JSON.stringify([who.kind, who.id, who.tenant]);
    const share = shares.get(key) ?? new Share();
    shares.set(key, share);
    if (share.requests >= MAX_REQUESTS) throw new Refusal(429, 'E_LIMIT', `At most ${MAX_REQUESTS} concurrent requests per identity`, 'wait');
    const full = () => new Refusal(429, 'E_LIMIT', `Buffered requests and unread responses exceed ${MAX_HELD_BYTES >> 20} MB`, 'wait');
    let [held, isOver] = [0, false];
    const count = (bytes) => {
      if (isOver) return;
      share.bytes += bytes - held;
      held = bytes;
    };
    share.requests += 1;
    response.once('close', () => { share.requests -= 1; count(0); isOver = true; });
    let text = await readText(request, (bytes) => {
      if (bytes > held && share.bytes + bytes - held > MAX_HELD_BYTES) throw full();
      count(bytes);
    });
    async function inLine(turns, act) {
      if (!await turns.enter(response)) return null;
      try {
        // Re-verify credentials if the request waited in queue longer than `recheck`.
        if (!isClosing && performance.now() - started > recheck && !sameWho(await auth.identify(request), who)) throw refused('E_UNAUTHENTICATED');
        if (isClosing) throw closing();
        if (share.bytes > MAX_HELD_BYTES) throw full();
        return response.destroyed ? null : await act();
      } finally {
        turns.leave();
      }
    }
    const answer = await inLine(turnsOf(share), () => work(text, inLine));
    text = null; // Release request body memory before waiting for slow response drain
    count(Buffer.byteLength(answer?.text ?? ''));
    return answer;
  }

  async function call(request, response, who, note) {
    const answer = await inTurn(request, response, who, (share) => share.call, (text, inLine) => {
      note.op = nameIn(text, (req) => req.op);
      return inLine(everyone, async () => ({ text: await forward(who, text) }));
    });
    if (!answer) return;
    note.code = JSON.parse(answer.text).error?.code ?? 'ok';
    send(response, 200, answer.text);
  }

  async function watch(request, response, who, note) {
    const after = request.headers['last-event-id'] || new URL(request.url, 'http://x').searchParams.get('after') || undefined;
    if (after !== undefined && !/^\d{1,15}$/.test(after)) throw new Refusal(400, 'E_INPUT', 'after must be a non-negative event sequence integer');
    const stream = openStream(request, response, who);
    try {
      for await (const news of actorOf(who).watch({ after, signal: stream.signal })) {
        await stream.write(`id: ${news.event.seq}\ndata: ${JSON.stringify(news)}\n\n`);
      }
      note.code = 'ok';
    } finally {
      stream.end();
    }
  }

  async function mcpPost(request, response, who, note) {
    const answer = await inTurn(request, response, who, (share) => share.mcp, (text, inLine) => {
      note.op = nameIn(text, ({ method, params }) => (method === 'tools/call' ? `${method} ${params?.name}` : method));
      return mcp.post(who, request.headers, text, inLine);
    });
    if (!answer) return;
    note.code = answer.code ?? 'ok';
    if (answer.stream === undefined) return sendMcp(response, answer);
    const stream = openStream(request, response, who);
    await stream.write(`data: ${answer.stream}\n\n`);
    if (!stream.signal.aborted) await once(stream.signal, 'abort');
  }

  async function mcpEnd(request, response, who, note) {
    const id = request.headers['mcp-session-id'];
    if (id === undefined) {
      response.setHeader('Allow', 'POST');
      throw new Refusal(405, 'E_METHOD', 'Modern MCP has no session to terminate');
    }
    note.op = 'DELETE';
    const answer = mcp.end(who, id);
    note.code = answer.code ?? 'ok';
    sendMcp(response, answer);
  }

  /** Opens an SSE stream whose `signal` aborts on client disconnect, key revocation, or server shutdown. */
  function openStream(request, response, who) {
    if (isClosing) throw closing();
    if ([...streams].filter((stream) => sameWho({ ...stream.who, roles: [] }, { ...who, roles: [] })).length >= MAX_STREAMS) {
      throw new Refusal(429, 'E_LIMIT', `At most ${MAX_STREAMS} concurrent streams per identity`, 'wait');
    }
    const over = new AbortController();
    const { signal } = over;
    const stream = { who, end: () => over.abort() };
    streams.add(stream);
    const timer = setInterval(async () => {
      const now = await auth.identify(request).catch(() => null);
      if (sameWho(now, who)) response.write(':\n\n'); // Heartbeat comment keeps proxies from timing out idle SSE streams
      else stream.end();
    }, recheck);
    signal.addEventListener('abort', () => {
      clearInterval(timer);
      streams.delete(stream);
      response.end();
    });
    response.on('close', stream.end);
    response.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
    response.write('retry: 2000\n\n');
    if (response.destroyed) stream.end();
    return {
      signal,
      end: stream.end,
      async write(text) {
        if (!signal.aborted && !response.write(text)) await once(response, 'drain', { signal }).catch(() => {});
      },
    };
  }

  const arrived = new Map();
  const server = createServer({ keepAliveTimeout: KEEP_ALIVE, requestTimeout: SENDING }, (request, response) => {
    const { socket } = request;
    if (socket.destroyed) return;
    if (arrived.size === 0) setImmediate(() => arrived.clear());
    arrived.set(socket, (arrived.get(socket) ?? 0) + 1);
    if (arrived.get(socket) > MAX_REQUESTS) return socket.destroy(); // Drop abusive pipelined bursts
    const started = performance.now();
    const note = { who: null, entry: null, op: null, code: null };
    response.setHeader('X-Content-Type-Options', 'nosniff');
    // Propagate socket close to queued pipelined responses (Node 22 only emits close on the head response).
    const cut = () => { if (!response.destroyed) response.destroy().emit('close'); };
    socket.setMaxListeners(0).once('close', cut);
    response.once('close', () => socket.off('close', cut));
    response.once('close', () => {
      const status = response.headersSent ? response.statusCode : null;
      log({ at: new Date().toISOString(), ...note, code: note.code ?? 'E_DISCONNECTED', status, ms: Math.round(performance.now() - started) });
    });
    handle(request, response, note).catch((error) => {
      if (response.destroyed) return;
      let refusal = error;
      if (error instanceof EngineError && NO_REPLY[error.code]) {
        const [status, message] = NO_REPLY[error.code];
        refusal = new Refusal(status, error.code, message, error.retry);
      }
      if (!(refusal instanceof Refusal)) refusal = new Refusal(500, 'E_INTERNAL', 'Internal gateway error; check server stderr');
      if (refusal.status >= 500) console.error(error.message);
      note.code = refusal.code;
      if (response.headersSent) return response.end();
      if (refusal.status === 401) response.setHeader('WWW-Authenticate', 'Bearer');
      if (refusal.status === 429) response.setHeader('Retry-After', '1');
      if (note.entry === 'mcp') {
        const rpc = refusal.status >= 500 ? INTERNAL : refusal.code === 'E_INPUT' ? PARSE_ERROR : undefined;
        return sendMcp(response, refuse(refusal.status, refusal.message, rpc));
      }
      const { code, message, retry } = refusal;
      send(response, refusal.status, JSON.stringify({ v: 1, id: null, ok: false, error: { code, message, retry, details: {} } }));
    });
  });

  return {
    server,
    async start() {
      server.listen(port, host);
      await once(server, 'listening');
      const { address, port: bound, family } = server.address();
      return `http://${family === 'IPv6' ? `[${address}]` : address}:${bound}`;
    },
    /** Stops accepting new requests, drains in-flight work up to DRAIN ms, and shuts down engine processes. */
    async close() {
      isClosing = true;
      const closed = new Promise((done) => { server.close(done); });
      for (const stream of [...streams]) stream.end();
      const isBusy = () => [...shares.values()].some((share) => share.requests > 0);
      for (const end = Date.now() + DRAIN; isBusy() && Date.now() < end;) await sleep(20);
      await Promise.all([engine.close(), retired, mcp.close()]);
      const timer = setTimeout(() => server.closeAllConnections(), 1000);
      await closed;
      clearTimeout(timer);
    },
  };
}

function refused(code) {
  const [status, message] = GATE_STATUS[code];
  return new Refusal(status, code, message);
}

const closing = () => new Refusal(503, 'E_ENGINE_GONE', 'Gateway is shutting down; this request was not processed, retry shortly', 'wait');

/** Writes response immediately and drains any unread request body before closing so clients actually receive the error. */
function send(response, status, text) {
  const { req: request } = response;
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(text), 'Cache-Control': 'no-store' });
  if (request.complete) return response.end(text);
  response.write(text);
  request.resume().once('close', () => response.end());
}

function sendMcp(response, { status, text, session }) {
  if (session) response.setHeader('Mcp-Session-Id', session);
  if (text === null) response.writeHead(status).end();
  else send(response, status, text);
}

/** Reads the full request body while enforcing size/memory caps; drains rejected bodies before throwing so the client sees the response. */
async function readText(request, hold) {
  let [blocks, pieces, size, refusal] = [[], 0, 0, null];
  for await (const chunk of request) {
    pieces += 1;
    if (pieces % PIECES_A_TURN === 0) await nextTurn();
    const start = size;
    size += chunk.length;
    if (size > 8 * MAX_BODY_BYTES) request.destroy();
    if (refusal) continue;
    try {
      if (size > MAX_BODY_BYTES) throw new Refusal(413, 'E_LIMIT', 'Request body exceeds 4 MB');
      hold(size);
      for (let done = 0; done < chunk.length;) {
        const at = (start + done) % BLOCK_BYTES;
        if (at === 0) blocks.push(Buffer.allocUnsafeSlow(BLOCK_BYTES));
        done += chunk.copy(blocks.at(-1), at, done);
      }
    } catch (error) {
      [refusal, blocks] = [error, null];
      hold(0);
    }
  }
  if (refusal) throw refusal;
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.concat(blocks, size));
  } catch {
    throw new Refusal(400, 'E_INPUT', 'Request body is not valid UTF-8');
  }
}

/** Extracts a safe ASCII operation name for structured access logs, preventing log injection. */
function nameIn(text, pick) {
  try {
    const name = pick(JSON.parse(text));
    return typeof name === 'string' && /^[\w./ -]{1,80}$/.test(name) ? name : null;
  } catch {
    return null;
  }
}
