// Worker loop for host checks, external system writes, and uncertain-outcome reconciliation.
const SWEEP = 60_000; // Fallback sweep interval in ms to catch anything missed by notifications

/** The external system permanently rejected the content; returned to the proposer for revision. */
export class Refused extends Error {}

/** Definitely not applied (e.g. unreachable); safe to retry later with the same payload. */
export class NotDone extends Error {}

const covers = (pattern, entity) => (pattern.endsWith('*') ? entity.startsWith(pattern.slice(0, -1)) : entity === pattern);
const text = (value) => (value == null ? undefined : String(value));

// Engine wire limits; truncate client-side so oversized reports are not rejected outright.
const [REASON, PATH, RECEIPT, MOST_ISSUES] = [4000, 1024, 512, 1000];
const ALL_ISSUES = 500_000; // Total character budget across all issues (engine line limit is 4 MB)

/** Cap strings to `most` code points (suffixing `...`) and replace lone surrogates with U+FFFD. */
function short(value, most) {
  if (typeof value !== 'string') return value;
  const letters = [...value.slice(0, 2 * most + 2).toWellFormed()];
  return letters.length > most ? `${letters.slice(0, most - 3).join('')}...` : letters.join('');
}

/** Trim issue list to engine limits, appending a summary entry if anything was omitted. */
export function fitting(issues) {
  let room = ALL_ISSUES;
  const cut = ({ message, path, ...rest }) => ({ ...rest, message: short(message, REASON), ...(path != null && { path: short(path, PATH) }) });
  const most = issues.length > MOST_ISSUES ? MOST_ISSUES - 1 : MOST_ISSUES;
  const kept = issues.slice(0, most).map(cut).filter((issue) => (room -= JSON.stringify(issue).length) >= 0);
  const left = issues.slice(kept.length);
  if (!left.length) return kept;
  const severity = left.some((issue) => issue.severity === 'error') ? 'error' : 'warning';
  return [...kept, { severity, message: `${left.length} more issues omitted` }];
}

/**
 * Create via `engine.worker(...)`, register checks and external systems, then call `run()`.
 *
 * Use a distinct ID per process. For slow writes, split checks and writes into separate processes
 * so agents receive check feedback immediately.
 */
export class Worker {
  #me;
  #lease;
  #wait;
  #log;
  #checks = new Map();
  #find;
  #systems = [];
  #retry = new Map();

  /** `lease`: lease duration in ms. `retry`: backoff in ms after NotDone or unknown outcomes. */
  constructor(service, { lease = 60_000, retry = 10_000, log = (level, ...what) => { if (level !== 'info') console.error(...what); } } = {}) {
    this.#me = service;
    this.#lease = lease;
    this.#wait = retry;
    this.#log = log;
  }

  /**
   * Register a host check matching a policy `hostChecks` entry.
   *
   * `run(change, content)` returns an array of strings or `{ severity: 'error' | 'warning', message, path }` objects.
   * `change.before` holds `{ version, content }` or null if unknown.
   */
  check(name, run) {
    this.#checks.set(name, run);
  }

  /**
   * Dynamic check resolver (e.g. for ledger-stored rules). Consulted for any check not registered via `check()`.
   * Return a check function or undefined if unhandled.
   */
  checks(find) {
    this.#find = find;
  }

  /**
   * Register an external system using the same entity pattern syntax as policies (e.g. `price/*`).
   *
   * - `read(entity)` -> `{ version, content }`, or `{ version: '0', content: null }` if absent.
   * - `write(change, content)` -> `{ receipt, version }`. `content` is null for deletions.
   *   Throw `Refused` on permanent refusal, `NotDone` if definitely not applied; other errors are treated as unknown outcome.
   * - `find(change, content)` -> `{ receipt, version }` if applied, else null.
   *   Requires persisting `change.change` during `write`; if omitted, uncertain changes await human resolution.
   */
  system(entity, { read, write, find }) {
    this.#systems.push({ entity, read, write, find });
    // Match engine policy precedence: exact match first, then longest prefix.
    this.#systems.sort((a, b) => a.entity.endsWith('*') - b.entity.endsWith('*') || b.entity.length - a.entity.length);
  }

  /** Run until `signal` is aborted. */
  async run({ signal } = {}) {
    await this.tick(); // Fail fast on invalid config before entering retry loop
    let [wake, watching, nextSweep] = [() => {}, false, Date.now() + SWEEP];
    const news = [];
    signal?.addEventListener('abort', () => wake(), { once: true });
    const listen = async () => {
      for await (const { change } of this.#me.watch({ signal })) {
        news.push(change);
        wake();
      }
    };
    while (!signal?.aborted) {
      if (!watching) {
        watching = true;
        listen().catch(async (error) => {
          this.#log('error', `Notification stream stopped, retrying in ${this.#wait / 1000}s: ${error.message}`);
          await this.#sleep(this.#wait, (ready) => signal?.addEventListener('abort', ready, { once: true }));
          [watching, nextSweep] = [false, 0];
          wake();
        });
      }
      const next = Math.min(nextSweep, ...this.#retry.values());
      if (!news.length && next > Date.now()) await this.#sleep(next - Date.now(), (ready) => { wake = ready; });
      while (news.length && !signal?.aborted) await this.#handle(news.shift());
      for (const [id, due] of [...this.#retry]) if (due <= Date.now()) await this.#handle({ change: id });
      if (nextSweep <= Date.now()) {
        nextSweep = Date.now() + SWEEP;
        await this.tick().catch((error) => this.#log('error', `Sweep failed, retrying in ${SWEEP / 1000}s: ${error.message}`));
      }
    }
  }

  /** Process all currently actionable changes once and return. Suitable for scheduled jobs. */
  async tick() {
    for (const state of ['draft', 'approved', 'uncertain']) {
      for await (const change of this.#me.list('change.list', { state })) {
        if ((this.#retry.get(change.change) ?? 0) <= Date.now()) await this.#handle(change);
      }
    }
  }

  #sleep(ms, onReady) {
    return new Promise((done) => {
      const timer = setTimeout(done, ms);
      onReady(() => { clearTimeout(timer); done(); });
    });
  }

  /** Advance a change until no further local step applies. */
  async #handle(change) {
    const id = change.change;
    this.#retry.delete(id);
    try {
      if (!change.state) ({ change } = await this.#me.call('change.get', { change: id }));
      while (change) change = await this.#step(change);
    } catch (error) {
      if (error instanceof NotDone || error.retry === 'wait') {
        this.#log('warning', `Retrying ${id} in ${this.#wait / 1000}s: ${error.message}`);
      } else if (error.retry === 'refresh') {
        return this.#log('info', `${id} no longer actionable: ${error.message}`);
      } else if (error.retry) {
        return this.#log('error', `${id} failed: ${error.message}`);
      } else {
        this.#log('error', `${id} raised an unexpected error, retrying in ${this.#wait / 1000}s`, error);
      }
      this.#retry.set(id, Date.now() + this.#wait);
    }
  }

  async #step(change) {
    const system = this.#systems.find(({ entity }) => covers(entity, change.entity));
    if (change.state === 'draft') {
      for (const [check, verdict] of Object.entries(change.checks)) {
        if (verdict !== 'pending' || !check.startsWith('host:')) continue;
        const name = check.slice(5);
        const run = this.#checks.get(name) ?? await this.#find?.(name);
        if (run) return this.#check(change, name, run, system);
      }
      return;
    }
    if (change.state === 'approved' && system) return this.#execute(change, system);
    if (change.state === 'uncertain' && system?.find) return this.#settle(change, system);
  }

  /** Target content for this change (or prior content for compensating undo; external ref if not inline). */
  async #content({ after, undoOf }) {
    if (!('inline' in after)) return after;
    if (!undoOf || !after.inline?.compensate) return after.inline;
    const { change } = await this.#me.call('change.get', { change: undoOf });
    if (!change.before) throw new Refused('Ledger has no recorded before-state for this change; cannot undo automatically');
    return change.before.content;
  }

  async #check(change, check, run, system) {
    if (system) {
      const { version, content } = await system.read(change.entity);
      change.before = { version: text(version), content };
    } else if (!change.before) {
      const { version, content } = await this.#me.call('state.read', { entity: change.entity });
      change.before = version ? { version, content } : null;
    }
    let issues;
    try {
      issues = (await run(change, await this.#content(change))) ?? [];
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      issues = [error.message];
    }
    issues = fitting(issues.map((issue) => (typeof issue === 'string' ? { severity: 'error', message: issue } : issue)));
    const report = { change: change.change, check, digest: change.digest, issues };
    if (system && 'inline' in change.after) {
      try {
        return this.#did(change, `check ${check}`, await this.#me.call('change.report', { ...report, before: change.before }));
      } catch (error) {
        if (error.code !== 'E_LIMIT') throw error; // Omit before-state if it exceeds the engine size limit
      }
    }
    return this.#did(change, `check ${check}`, await this.#me.call('change.report', report));
  }

  async #execute({ change: id, entity }, system) {
    const { version } = await system.read(entity);
    const { change } = await this.#me.call('change.begin', { change: id, currentVersion: text(version), leaseMs: this.#lease });
    const mine = { change: id, fence: change.fence };
    const renew = setInterval(() => {
      this.#me.call('change.renew', { ...mine, leaseMs: this.#lease }).catch((error) => this.#log('warning', `Failed to renew lease: ${error.message}`));
    }, this.#lease / 3);
    let outcome;
    try {
      const { receipt, version } = await system.write(change, await this.#content(change));
      outcome = { outcome: 'done', receipt: short(text(receipt), RECEIPT), newVersion: text(version) };
    } catch (error) {
      const reason = short(error?.message, REASON);
      // The engine also treats U+0085 (NEL) as whitespace.
      if (error instanceof Refused) outcome = { outcome: 'refused', reason: /[^\s\u0085]/.test(reason) ? reason : 'External system gave no reason' };
      else if (error instanceof NotDone) outcome = { outcome: 'not_done', reason };
      else {
        this.#log('error', `${entity} write outcome unknown`, error);
        outcome = { outcome: 'unknown' };
      }
    } finally {
      clearInterval(renew);
    }
    const next = this.#did(change, 'write', await this.#me.call('change.finish', { ...mine, ...outcome }));
    if (!['not_done', 'unknown'].includes(outcome.outcome)) return next;
    this.#retry.set(id, Date.now() + this.#wait);
  }

  async #settle(change, system) {
    const found = await system.find(change, await this.#content(change));
    const source = this.#me.name;
    const answer = found
      ? { outcome: 'done', evidence: { source, receipt: short(text(found.receipt), RECEIPT), newVersion: text(found.version) } }
      : { outcome: 'not_done', evidence: { source, note: 'Change not found in external system' } };
    return this.#did(change, 'reconcile', await this.#me.call('change.reconcile', { change: change.change, ...answer }));
  }

  #did({ entity }, what, { change }) {
    this.#log('info', `${entity} ${what}: ${change.state}`);
    return change;
  }
}
