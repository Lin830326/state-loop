// Validate changes using custom A-Lang rules. The engine is A-Lang-agnostic; this reports policy `hostChecks`.
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, isAbsolute, join, resolve } from 'node:path';
import { findProgram, Lines, NotDone, Refused } from './index.mjs';

const MOST_ISSUES = 20;
const ANSWER_WITHIN = 10_000;
const FIELDS = ['file', 'rule', 'input', 'before', 'default', 'allowDelete'];
export const WRONG = {
  not_integer: 'must be an integer', not_number: 'must be a number', bad_precision: 'too many decimal places', out_of_range: 'out of range',
  not_string: 'must be a string', bad_length: 'invalid length', not_boolean: 'must be true or false', not_in_enum: 'not an allowed value',
  bad_date: 'must be a date like 2026-01-31', not_vec: 'must be a list', not_record: 'must be an object',
};

export const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Load settings, verify and compile rules. Returns `{ checks, close }` where `checks` maps check names
 * to `worker.check` functions. Rules are frozen at load time; reload after editing. Pass `prove: false` to skip Z3.
 */
export async function loadAlang(settingsFile, { alang, prove = true } = {}) {
  const program = findAlang(alang);
  await checkVersion(program);
  const settings = JSON.parse(await readFile(settingsFile, 'utf8'));
  const folder = await mkdtemp(join(await realpath(tmpdir()), 'state-loop-alang-'));
  const machine = new Machine(program, folder);
  const close = async () => { await machine.close(); await rm(folder, { recursive: true, force: true }).catch(() => {}); };
  try {
    const compiled = new Map();
    const checks = {};
    for (const [name, given] of Object.entries(settings.checks ?? {})) {
      const wrong = (message) => { throw new Refused(`${settingsFile} (${name}): ${message}`); };
      const unknown = Object.keys(given).filter((field) => !FIELDS.includes(field));
      if (unknown.length) wrong(`unknown field(s): ${unknown.join(', ')}`);
      if (!given.file || !given.rule) wrong('must specify file and rule');
      const notObject = ['input', 'before', 'default'].find((field) => given[field] != null && !isObject(given[field]));
      if (notObject) wrong(`${notObject} must be an object`);
      const file = resolve(dirname(settingsFile), given.file);
      if (!compiled.has(file)) compiled.set(file, await compile(program, file, join(folder, `${compiled.size}.albc`), prove));
      const { path, units } = compiled.get(file);
      const unit = units.get(given.rule) ?? wrong(`${given.file} has no rule '${given.rule}'; available: ${[...units.keys()].join(', ')}`);
      checks[name] = check(plan(given, unit, wrong), (input) => machine.run(path, given.rule, input));
    }
    if (!Object.keys(checks).length) throw new Refused(`${settingsFile} has empty checks`);
    return { checks, close };
  } catch (error) {
    await close();
    throw error;
  }
}

export function findAlang(path = process.env.ALANG) {
  if (path) return resolve(path);
  // On Windows npm installs only place alang.cmd on PATH; the native binary lives under sibling node_modules.
  // Filter out empty/relative PATH entries to prevent CWD hijacking.
  const installed = (process.env.PATH ?? '').split(delimiter).filter(isAbsolute).map((folder) => join(folder, 'node_modules', 'alang', 'dist'));
  const found = findProgram('alang') ?? findProgram('alang', installed);
  if (!found) throw new Error('alang not found. Specify the binary path via --alang or ALANG env var');
  return found;
}

/** `alang eval` and `alang inspect` require >= 2.5.0; `alang diff` requires >= 2.6.0. Fail fast before proving. */
export const checkVersion = (program, least = 5) => new Promise((done, fail) => {
  execFile(program, ['version'], { timeout: 120_000, windowsHide: true }, (error, stdout) => {
    const [, major, minor] = /^alang (\d+)\.(\d+)/.exec(stdout) ?? [];
    if (major > 2 || (major === '2' && minor >= least)) done();
    else fail(error ?? new Error(`${program} is ${stdout.trim()}, requires >= 2.${least}.0`));
  });
});

export const alangJson = (program, args) => new Promise((done, fail) => {
  execFile(program, args, { timeout: 120_000, windowsHide: true, maxBuffer: 1 << 26 }, (error, stdout) => {
    try {
      done(JSON.parse(stdout));
    } catch {
      if (error?.killed) fail(new Refused(`alang ${args[0]} timed out after 2 minutes`));
      else fail(error ?? new Error(`Invalid JSON from alang: ${stdout.slice(0, 200)}`));
    }
  });
});

/** Verify rule consistency and compile to bytecode so later edits to source files do not affect running checks. */
async function compile(program, file, path, prove) {
  const checked = await alangJson(program, ['check', file, '--strict', ...(prove ? ['--z3'] : [])]);
  if (!checked.ok) {
    const why = (checked.diagnostics ?? []).filter((d) => d.severity === 'error').map((d) => `line ${d.line} ${d.code}: ${d.message}${d.fix_hint ? ` (${d.fix_hint})` : ''}`);
    throw new Refused(`${file} failed alang check\n${why.join('\n') || JSON.stringify(checked)}`);
  }
  const built = await alangJson(program, ['ir', file, '--to', 'albc', '--out', path]);
  if (!built.ok) throw new Refused(`${file} failed to compile: ${JSON.stringify(built)}`);
  const listed = await alangJson(program, ['inspect', '--json', path]);
  if (!listed.ok) throw new Refused(`${file} failed to inspect rule inputs: ${JSON.stringify(listed)}`);
  const usable = listed.units.filter(({ kind }) => kind === 'rule' || kind === 'memory');
  return { path: basename(path), units: new Map(usable.map(({ name, inputs }) => [name, { inputs: inputs.map((input) => input.name) }])) };
}

/** Build input extraction plan: `[{ name, path, before, fallback }]` plus optional wildcard list path. */
function plan(given, unit, wrong) {
  const now = given.input ?? Object.fromEntries(unit.inputs.filter((name) => !(name in (given.before ?? {}))).map((name) => [name, name]));
  const sources = [
    ...Object.entries(now).map(([name, path]) => ({ name, path, before: false })),
    ...Object.entries(given.before ?? {}).map(([name, path]) => ({ name, path, before: true })),
  ].map((source) => ({ ...source, fallback: given.default?.[source.name] }));
  const names = sources.map(({ name }) => name);
  const unknown = [...names, ...Object.keys(given.default ?? {})].filter((name) => !unit.inputs.includes(name));
  if (unknown.length) wrong(`rule has no input(s) ${unknown.join(', ')}; available: ${unit.inputs.join(', ')}`);
  const missing = unit.inputs.filter((name) => !names.includes(name));
  if (missing.length) wrong(`missing mapping for input(s): ${missing.join(', ')}`);
  const lists = new Set();
  for (const { name, path, before, fallback } of sources) {
    if (typeof path !== 'string' || !path || path.split('.').includes('')) wrong(`invalid path for ${name}`);
    const stars = path.split('.').filter((part) => part === '*').length;
    if (stars > 1 || (stars && before)) wrong(`${name} path may contain at most one '*', and 'before' paths may not contain '*'`);
    if (stars) lists.add(path.split('.').slice(0, path.split('.').indexOf('*')).join('.') || '$');
    if (before && fallback === undefined) wrong(`before input '${name}' requires a default value because creations have no previous content`);
  }
  if (lists.size > 1) wrong(`wildcard '*' paths must target the same list, found: ${[...lists].join(', ')}`);
  if (typeof (given.allowDelete ?? false) !== 'boolean') wrong('allowDelete must be true or false');
  return { sources, list: [...lists][0], allowDelete: given.allowDelete };
}

function at(value, path) {
  if (path === '$') return value;
  for (const key of path.split('.')) {
    if (value === null || typeof value !== 'object' || (Array.isArray(value) && !/^\d+$/.test(key)) || !Object.hasOwn(value, key)) return undefined;
    value = value[key];
  }
  return value;
}

function check({ sources, list, allowDelete }, run) {
  return async (change, content) => {
    if ('ref' in change.after) return ['Content is stored externally (ref) and cannot be inspected by A-Lang rules'];
    const isGone = content === null;
    if (isGone && (change.undoOf || allowDelete)) return [];
    if (sources.some(({ before }) => before) && !change.before) throw new NotDone('Before-state is not yet known; waiting for external worker report');
    const items = list ? at(content, list) : [null];
    if (!Array.isArray(items)) return [{ severity: 'error', message: `${list} must be a list`, path: list }];
    const issues = [];
    for (let index = 0; index < items.length && issues.length <= MOST_ISSUES; index++) {
      const values = sources.map(({ name, path, before, fallback }) => {
        const place = path.split('.').map((part) => (part === '*' ? index : part)).join('.');
        // Do not apply defaults to deleted content, otherwise rules with defaults on all inputs would miss deletions.
        const value = at(before ? change.before.content : content, place) ?? (isGone && !before ? undefined : fallback);
        return { name, place, before, value };
      });
      const errors = await run(Object.fromEntries(values.map(({ name, value }) => [name, value])));
      const here = list && (list === '$' ? `${index}` : `${list}.${index}`);
      issues.push(...errors.map((error) => ({ severity: 'error', ...explain(error, values, here) })));
    }
    if (issues.length > MOST_ISSUES) issues.splice(MOST_ISSUES - 1, Infinity, { severity: 'error', message: 'More issues found; fix the ones above first' });
    // Match engine-native rules: rollbacks are never blocked, only annotated with warnings for approvers.
    return change.undoOf ? issues.map((issue) => ({ ...issue, severity: 'warning' })) : issues;
  };
}

/** Format rule violations (`code` present) or input type errors for agents and human reviewers. */
function explain({ code, note, cause, path: where, reason }, values, here) {
  if (code) {
    const which = cause ? `${code}, evaluation failed: ${cause}` : code;
    return { message: note ? `${note} (${which})` : `Failed rule ${which}`, ...(here && { path: here }) };
  }
  const [name, ...inside] = where;
  const source = values.find((value) => value.name === name);
  const path = [source.place, ...inside].join('.');
  const wrong = WRONG[reason] ?? `invalid (${reason})`;
  const problem = inside.length || source.value != null ? wrong : wrong.startsWith('must ') ? `missing (${wrong})` : 'missing';
  return source.before ? { message: `previous ${path}: ${problem}` } : { message: `${path}: ${problem}`, path };
}

/** Long-lived `alang eval --stdio` process (~0.1ms per eval vs >100ms per cold spawn). */
class Machine {
  #lines = null;
  #waiting = [];
  #asked = 0;

  constructor(program, folder) {
    Object.assign(this, { program, folder });
  }

  #start() {
    const waiting = this.#waiting = [];
    const lines = this.#lines = new Lines(this.program, ['eval', '--stdio', '--allow-root', this.folder], (line) => waiting.shift()?.(line));
    lines.ended.then(() => {
      if (this.#lines === lines) this.#lines = null;
      for (const answer of waiting.splice(0)) answer(null);
    });
  }

  /** Return rule issues, or [] on pass. Throws on protocol/process failure (fail-closed). */
  async run(path, unit, input) {
    if (!this.#lines) this.#start();
    const [lines, waiting, id] = [this.#lines, this.#waiting, `${++this.#asked}`];
    const timer = setTimeout(() => { lines.child.kill('SIGKILL'); }, ANSWER_WITHIN);
    lines.hold(true);
    const line = await new Promise((answer) => {
      waiting.push(answer);
      lines.child.stdin.write(`${JSON.stringify({ v: 1, id, op: 'eval', input: { path, unit, input } })}\n`);
    });
    clearTimeout(timer);
    if (!waiting.length) lines.hold(false);
    if (line === null) throw new Error(`alang exited without a result: ${lines.errors.trim()}`);
    const reply = JSON.parse(line);
    if (reply.id === id && reply.ok === true) return [];
    if (reply.id === id && ['E_RULE', 'E_INPUT_TYPE'].includes(reply.error?.code) && reply.error.details?.issues?.length) return reply.error.details.issues;
    throw new Error(`Unexpected alang response: ${line.slice(0, 500)}`);
  }

  async close() {
    await this.#lines?.close();
  }
}
