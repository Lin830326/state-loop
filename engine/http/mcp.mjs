// Bridges MCP Streamable HTTP requests to the engine's stdio `mcp` mode.
// Spec: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
import { randomUUID } from 'node:crypto';
import { check_session_gate } from '../auth/gates.mjs';
import { Lines } from '../sdk/node/index.mjs';
import { Turns } from './turns.mjs';

const MODERN = '2026-07-28';
/** Protocol versions requiring an explicit `initialize` handshake (2024-11-05 used a different HTTP transport). */
const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26'];
/** Only this protocol version permits JSON-RPC batch arrays. */
const BATCHES = '2025-03-26';
const VERSION_KEY = 'io.modelcontextprotocol/protocolVersion';
const CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';
/** Maps MCP methods to the `params` field that must match the `Mcp-Name` header. */
const NAMED = { 'tools/call': 'name', 'prompts/get': 'name', 'resources/read': 'uri' };
/** Maximum concurrent legacy sessions per agent; oldest idle session is evicted when exceeded. */
const MAX_SESSIONS = 20;

export const PARSE_ERROR = -32700;
export const INTERNAL = -32603;
const [INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, HEADER_MISMATCH] = [-32600, -32601, -32602, -32020];

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Constructs a gateway-level JSON-RPC error response, echoing `id` only if valid. */
export function refuse(status, message, code = INVALID_REQUEST, id = undefined) {
  const known = typeof id === 'string' || typeof id === 'number';
  return { status, code: String(code), text: JSON.stringify({ jsonrpc: '2.0', ...(known && { id }), error: { code, message } }) };
}

/** Single `mcp` child process bound to one agent identity, serialized via `turns`. */
class Talk {
  turns = new Turns(1);
  used = Date.now();
  #lines = null;
  #hear = () => {};
  #lose = () => {};

  constructor(program, args, { owner, timeout, onEnd = () => {} }) {
    Object.assign(this, { program, args, owner, timeout, onEnd });
  }

  /**
   * Sends one JSON-RPC message and returns `{ reply }` (null for notifications), `{ gone }`, or `{ late }`.
   * Appends a unique `ping` sentinel so notification responses (which produce no output) are reliably delimited.
   */
  async ask(text) {
    this.#lines ??= this.#start();
    const mark = randomUUID();
    let [reply, timer] = [null, null];
    const answer = new Promise((done) => {
      this.#hear = (line) => { if (line.includes(mark)) done({ reply }); else reply = line; };
      this.#lose = (gone) => done({ gone });
      timer = setTimeout(() => done({ late: true }), this.timeout);
    });
    this.#lines.child.stdin.write(`${text.replace(/[\r\n]/g, ' ')}\n{"jsonrpc":"2.0","id":"${mark}","method":"ping"}\n`);
    const result = await answer;
    clearTimeout(timer);
    if (result.late) this.#lines?.child.kill('SIGKILL'); // Kill stalled worker so it does not block subsequent calls
    if (result.late) this.#end();
    this.used = Date.now();
    return result;
  }

  close() { return this.#lines?.close(); }

  #start() {
    const lines = new Lines(this.program, this.args, (line) => { if (this.#lines === lines) this.#hear(line); });
    lines.ended.then(() => {
      if (this.#lines !== lines) return; // Already replaced
      this.#end();
      this.#lose(lines.gone().message);
    });
    return lines;
  }

  #end() {
    this.#lines = null;
    this.onEnd();
  }
}

export class McpEntry {
  /** Legacy sessions: one process per `Mcp-Session-Id`. */
  #sessions = new Map();
  /** Modern stateless protocol: one shared process per agent identity. */
  #shared = new Map();

  /** `approver` and `roles` are test-only options that allow an agent key to approve on behalf of a human. */
  constructor({ program, files, approver, roles, idle, timeout }) {
    Object.assign(this, { program, idle, timeout });
    this.args = ['mcp', ...files, ...(approver ? ['--approver', approver] : []), ...(roles ? ['--roles', roles] : [])];
    this.sweeper = setInterval(() => this.#sweep(), Math.min(idle / 2, 60_000)).unref();
  }

  /**
   * Handles an MCP POST request. Returns `{ status, code, text, session, stream }` (or null if disconnected while queued).
   */
  async post(who, headers, text, inLine) {
    let message;
    try { message = JSON.parse(text); } catch { return refuse(400, 'Request body is not valid JSON', PARSE_ERROR); }
    const version = message?.params?._meta?.[VERSION_KEY];
    const header = headers['mcp-protocol-version'];
    if (version !== undefined || (header !== undefined && !LEGACY.includes(header))) return this.#modern(who, headers, text, message, inLine);
    if (message?.method === 'initialize' && message.id !== undefined) return this.#open(who, text, message, inLine);
    if (headers['mcp-session-id'] !== undefined) return this.#continue(who, headers['mcp-session-id'], text, message, inLine);
    if (Array.isArray(message)) return refuse(400, 'Batch arrays are not supported for this request');
    // Unrecognized protocol version: let the uninitialized shared process report the missing handshake/fields.
    return this.#send(this.#sharedWith(who), text, message, inLine, (code) => (code === undefined ? 200 : 400));
  }

  end(who, id) {
    const talk = this.#find(who, id);
    if (!talk) return refuse(404, 'Session not found');
    this.#drop(talk);
    return { status: 204, text: null };
  }

  async close() {
    clearInterval(this.sweeper);
    await Promise.all([...this.#sessions.values(), ...this.#shared.values()].map((talk) => talk.close()));
  }

  #modern(who, headers, text, message, inLine) {
    if (!isObject(message)) return refuse(400, 'Only single JSON-RPC objects are accepted');
    const wrong = mismatch(message, headers);
    if (wrong) return refuse(400, `HeaderMismatch: ${wrong}`, HEADER_MISMATCH, message.id);
    const meta = message.params?._meta;
    const complete = meta?.[VERSION_KEY] === MODERN && isObject(meta[CAPABILITIES_KEY]);
    return this.#send(this.#sharedWith(who), text, message, inLine, (code) => {
      if (code === undefined) return 200;
      if (code === METHOD_NOT_FOUND) return 404;
      return code === INVALID_PARAMS && complete ? 200 : 400;
    });
  }

  /** Opens a new legacy session on `initialize`. */
  async #open(who, text, message, inLine) {
    const mine = [...this.#sessions.values()].filter((talk) => talk.owner === ownerOf(who));
    if (mine.length >= MAX_SESSIONS) {
      const quiet = mine.filter((talk) => !talk.turns.busy);
      if (!quiet.length) return refuse(429, 'Too many concurrent sessions; try again later', INTERNAL, message.id);
      this.#drop(quiet.reduce((a, b) => (a.used <= b.used ? a : b)));
    }
    const id = randomUUID();
    const talk = Object.assign(this.#start(who, () => this.#sessions.delete(id)), { id });
    this.#sessions.set(id, talk);
    const answer = await this.#send(talk, text, message, inLine, legacyStatus);
    talk.version = answer && answer.code === undefined ? JSON.parse(answer.text).result?.protocolVersion : undefined;
    if (talk.version) return { ...answer, session: talk.id };
    this.#drop(talk);
    return answer;
  }

  #continue(who, id, text, message, inLine) {
    const talk = this.#find(who, id);
    if (!talk) return lost(message);
    if (Array.isArray(message) && talk.version !== BATCHES) return refuse(400, 'Batch arrays are not supported by this protocol version');
    return this.#send(talk, text, message, inLine, legacyStatus);
  }

  /** Looks up a session belonging to `who`. Non-existent and foreign sessions return identical null. */
  #find(who, id) {
    const talk = this.#sessions.get(id);
    return check_session_gate({ exists: talk !== undefined, same_identity: talk?.owner === ownerOf(who) }).ok ? talk : null;
  }

  async #send(talk, text, message, inLine, statusOf) {
    // Legacy sessions are tied to their process and cannot silently restart on a fresh process.
    const answered = await inLine(talk.turns, () => (talk.id && !this.#sessions.has(talk.id) ? { refusal: lost(message) } : talk.ask(text)));
    if (!answered) return null;
    const { refusal, reply, gone, late } = answered;
    if (refusal) return refusal;
    const unknown = 'Outcome is unknown. For change proposals, retry with the same key and content to stay idempotent; for other calls, inspect state first';
    if (late) return refuse(504, `Engine timed out. ${unknown}`, INTERNAL, message?.id);
    if (gone) {
      console.error(gone);
      return refuse(503, `Engine exited unexpectedly. ${unknown}`, INTERNAL, message?.id);
    }
    if (reply === null) return { status: 202, text: null };
    const answer = JSON.parse(reply);
    const code = answer.error?.code;
    // Subscription responses emit a notification and keep the SSE stream open.
    if (answer.method !== undefined) return { status: 200, stream: reply };
    return { status: statusOf(code), code: code === undefined ? undefined : String(code), text: reply };
  }

  #sharedWith(who) {
    const owner = ownerOf(who);
    const talk = this.#shared.get(owner) ?? this.#start(who);
    this.#shared.set(owner, talk);
    return talk;
  }

  #start(who, onEnd) {
    return new Talk(this.program, [...this.args, '--agent', who.id, '--tenant', who.tenant], { owner: ownerOf(who), timeout: this.timeout, onEnd });
  }

  #drop(talk) {
    this.#sessions.delete(talk.id);
    talk.close();
  }

  /** Closes idle processes; modern sessions respawn on demand while legacy sessions require re-initialization. */
  #sweep() {
    for (const talks of [this.#sessions, this.#shared]) {
      for (const [key, talk] of talks) {
        if (talk.turns.busy || Date.now() - talk.used < this.idle) continue;
        talks.delete(key);
        talk.close();
      }
    }
  }
}

const ownerOf = ({ id, tenant }) => JSON.stringify([id, tenant]);

const lost = (message) => refuse(404, 'Session not found; please re-initialize', INVALID_REQUEST, message?.id);

const legacyStatus = (code) => (code === PARSE_ERROR || code === INVALID_REQUEST ? 400 : 200);

/** Verifies HTTP headers match JSON-RPC body fields so upstream proxies can enforce policy on headers alone. */
function mismatch(message, headers) {
  const { method, params } = message;
  const asks = message.id !== undefined && method !== undefined;
  const pairs = [['MCP-Protocol-Version', params?._meta?.[VERSION_KEY]], ['Mcp-Method', method]];
  if (Object.hasOwn(NAMED, method)) pairs.push(['Mcp-Name', params?.[NAMED[method]]]);
  for (const [name, value] of pairs) {
    const given = headers[name.toLowerCase()];
    if (value !== undefined && typeof value !== 'string') continue; // Malformed field; engine will reject
    if (given === undefined ? asks && value !== undefined : plain(given) !== value && (asks || value !== undefined)) {
      return given === undefined ? `missing ${name}` : `${name} does not match body`;
    }
  }
  return null;
}

/** Decodes RFC-style `=?base64?...?=` header values for non-ASCII names. */
function plain(value) {
  const [, encoded] = /^=\?base64\?(.*)\?=$/.exec(value) ?? [];
  return encoded === undefined ? value : Buffer.from(encoded, 'base64').toString('utf8');
}
