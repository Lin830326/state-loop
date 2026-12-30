export interface EngineOptions {
  /** Ledger database path (created if absent). Must reside on a local filesystem. */
  db: string;
  /** Config file path. */
  config: string;
  /** Engine binary path. Defaults to STATE_LOOP_ENGINE, bundled binary, or PATH. */
  engine?: string;
  /** Per-request timeout in milliseconds (default: 30000). */
  timeout?: number;
}

/** `retry`: no (do not retry unchanged), refresh (re-read and revise), wait (retry later), human (needs human). */
export class EngineError extends Error {
  readonly code: string;
  readonly reason: string;
  readonly retry: 'no' | 'refresh' | 'wait' | 'human';
  readonly details: Record<string, unknown>;
}

export class Engine {
  constructor(options: EngineOptions);
  agent(id: string, options: { tenant: string }): Actor;
  human(id: string, options: { tenant: string; roles?: string[] }): Actor;
  service(id: string, options: { tenant: string }): Actor;
  worker(id: string, options: { tenant: string; lease?: number; retry?: number; log?: Log }): Worker;
  close(): Promise<void>;
}

export type Log = (level: 'info' | 'warning' | 'error', ...what: unknown[]) => void;

/** Operation names and fields match SPEC section 6 or `call('engine.describe', { op })`. */
export interface Actor {
  readonly name: string;
  call(op: string, input?: Record<string, unknown>): Promise<any>;
  /** Forward a raw `req` JSON string verbatim and return the raw reply string. Does not throw on engine rejections. */
  forward(text: string): Promise<string>;
  list(op: string, input?: Record<string, unknown>): AsyncGenerator<any>;
  watch(options?: { after?: number; signal?: AbortSignal }): AsyncGenerator<News>;
}

export interface News {
  event: { seq: number; at: number; type: string; actor: string; data: Record<string, unknown> };
  change: Change;
  waitingFor: { kind: string; name?: string; remaining?: number; stage?: string }[];
  /** Ready-to-forward notification summary. */
  text: string;
}

/** Common change fields; see SPEC section 5 for the full schema. */
export interface Change {
  change: string;
  entity: string;
  state: 'draft' | 'pending' | 'approved' | 'executing' | 'uncertain' | 'stale' | 'done' | 'undone' | 'rejected' | 'failed' | 'voided';
  baseVersion: string;
  after: { inline: any } | { ref: string; sha256: string };
  digest: string;
  requester: string;
  summary: string;
  checks: Record<string, 'pending' | 'passed' | 'failed'>;
  issues: Issue[];
  before: Current | null;
  undoOf?: string | null;
  receipt?: string | null;
  [field: string]: any;
}

export interface Issue {
  severity: 'error' | 'warning';
  message: string;
  path?: string;
}

export interface Current {
  version: string | number;
  content: any;
}

export interface Written {
  receipt: string | number;
  version: string | number;
}

type Maybe<T> = T | null | undefined;

export interface System {
  /** Return `{ version: '0', content: null }` when the entity does not exist. */
  read(entity: string): Current | Promise<Current>;
  /** `content` is null for deletions. Throw `Refused` on permanent refusal, `NotDone` if definitely not applied; other errors are treated as unknown outcome. */
  write(change: Change, content: any): Written | Promise<Written>;
  /** Check whether this change was applied; return null if not. If omitted, uncertain changes await human resolution. */
  find?(change: Change, content: any): Maybe<Written> | Promise<Maybe<Written>>;
}

export type Check = (change: Change, content: any) => Maybe<(string | Issue)[]> | Promise<Maybe<(string | Issue)[]>>;

export interface Worker {
  check(name: string, run: Check): void;
  /** Dynamic check resolver consulted for any check not registered via `check()`. Return undefined if unhandled. */
  checks(find: (name: string) => Maybe<Check> | Promise<Maybe<Check>>): void;
  system(entity: string, system: System): void;
  run(options?: { signal?: AbortSignal }): Promise<void>;
  tick(): Promise<void>;
}

/** The external system permanently rejected the content. */
export class Refused extends Error {}
/** Definitely not applied; safe to retry later with the same payload. */
export class NotDone extends Error {}

export function findEngine(path?: string): string;
