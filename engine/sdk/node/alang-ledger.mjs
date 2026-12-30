// Store A-Lang rules in the ledger so rule updates follow the same propose/diff/approve/audit path as data changes.
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { alangJson, checkVersion, findAlang, isObject, loadAlang, WRONG } from './alang.mjs';
import { Refused } from './index.mjs';
import { fitting } from './worker.mjs';

const RULES = 'alang/rules';
const DIFF = 'alang-diff';
const POLICY = `{"entity": "${RULES}", "execution": "engine", "hostChecks": ["${DIFF}"], "approval": {"people": ["approver-id"], "unless": {"path": "needsApproval", "op": "eq", "value": false}}}`;

/**
 * Evaluate changes using ledger-approved A-Lang rules, reloading automatically on new versions.
 *
 * - `find`: pass to `worker.checks` to resolve checks by name.
 * - `diff`: pass to `worker.check('alang-diff', ...)` to detect rule loosenings on submissions.
 * - `load()`: returns current `{ version, checks }`, or null if no rules exist in the ledger yet.
 */
export async function approvedAlang(service, { alang, log = () => {} } = {}) {
  const program = findAlang(alang);
  await checkVersion(program, 6);
  let [now, turn] = [null, Promise.resolve()];

  const renew = async () => {
    const { version, content } = await service.call('state.read', { entity: RULES });
    if (content === null) return null;
    if (now?.version !== version) {
      if (!await isChecked(service, version)) throw new Error(`Rule version ${version} did not pass ${DIFF} and cannot be used. Configure the policy and resubmit via alang apply`);
      const next = await open(content, program, false); // Already Z3-verified at submission time
      await now?.close();
      now = { version, ...next };
      log('info', `Checking with ledger rule version ${version}: ${Object.keys(now.checks).join(', ')}`);
    }
    return now;
  };
  const load = () => (turn = turn.then(renew, renew)); // Serialize reloads so two copies are never loaded concurrently

  const find = async (name) => {
    const checks = (await load())?.checks ?? {};
    return Object.hasOwn(checks, name) ? checks[name] : undefined;
  };

  const diff = async (change, content) => {
    const wrong = problem(content);
    if (wrong) return [wrong];
    await (await open(content, program)).close(); // Throws Refused on invalid rules, which worker records as failed
    const found = await reasons(service, change.requester, change.before ?? {}, content, program);
    // Undo approval follows policy.undo rather than needsApproval, so loosening via undo must be blocked.
    if (content.needsApproval && !change.undoOf) return found.map(asWarning);
    return found.length ? [...found, change.undoOf ? 'Cannot use undo for this rule change; resubmit the old rule files via alang apply' : 'needsApproval must be true to require human approval'] : [];
  };

  return { find, diff, load, close: async () => { await turn.catch(() => {}); await now?.close(); } };
}

/** Return true if the ledger already has an approved, diff-checked rule bundle. */
export async function hasApproved(service) {
  const { version, content } = await service.call('state.read', { entity: RULES });
  return content !== null && isChecked(service, version);
}

/** Submit local A-Lang rules to the ledger and return human-readable status lines. */
export async function applyAlang(settingsFile, { who, service, note = '', alang }) {
  const program = findAlang(alang);
  await checkVersion(program, 6);
  const content = await pack(settingsFile);
  const wrong = problem({ ...content, needsApproval: true });
  if (wrong) throw new Error(wrong);
  await (await open(content, program)).close();

  const { version, content: now, policy, open: others } = await who.call('state.context', { entity: RULES });
  if (policy?.execution !== 'engine' || !policy.hostChecks.includes(DIFF) || !policy.approval.count) {
    throw new Error(`Config policies must include this entry (apply via \`rules apply\` and retry once active):\n${POLICY}`);
  }
  const isSame = (other) => isDeepStrictEqual([other?.files, other?.checks], [content.files, content.checks]);
  const said = [];
  const drop = async (reason, inUse) => {
    for (const { change } of others) {
      try {
        await who.call('change.cancel', { change, reason });
        said.push(`Pending change ${change} cancelled.`);
      } catch (error) {
        // Services cannot cancel pending changes; agents can only cancel their own.
        if (!['E_STATE', 'E_NOT_REQUESTER', 'E_ACTOR_KIND'].includes(error.code)) throw error;
        const { change: left } = await who.call('change.get', { change });
        if (left.state === 'pending' && left.baseVersion === inUse) said.push(`Pending change ${change} is still open and cannot be cancelled by this actor. Have an approver reject it if unwanted.`);
      }
    }
  };
  if (isSame(now) && await isChecked(service, version)) {
    await drop('Rule files reverted to active version', version);
    return [`Unchanged from active rules (version ${version}).`, ...said];
  }
  for (const { change: id, state } of others) {
    const { change } = await who.call('change.get', { change: id });
    if (state === 'pending' && change.baseVersion === version && isSame(change.after.inline)) return [`Identical rules are already pending approval (${id}); currently using version ${version}.`];
  }
  if (!note) {
    // Prevent CI pipelines from repeatedly re-prompting approvers for a recently rejected bundle.
    for await (const change of who.list('change.list', { entity: RULES, state: 'rejected' })) {
      if (change.baseVersion === version && isSame(change.after.inline)) throw new Error(`Identical rules were recently rejected (${change.change}). Pass --note with a reason to resubmit`);
    }
  }

  const found = await reasons(service, who.name, { version, content: now }, content, program);
  const inline = { ...content, needsApproval: found.length > 0 };
  let { change } = await who.call('change.propose', { entity: RULES, key: randomUUID(), baseVersion: version, summary: note, after: { inline } });
  try {
    ({ change } = await service.call('change.report', { change: change.change, check: DIFF, digest: change.digest, issues: fitting(found.map(asWarning)) }));
  } catch (error) {
    if (error.retry !== 'refresh') throw error;
    ({ change } = await who.call('change.get', { change: change.change })); // A running checker already reported it
  }
  await drop('Superseded by newer rule submission', change.newVersion ?? version);
  const until = version === '0' ? 'no rules active until then' : `currently using version ${version}`;
  const how = { done: `Active now at version ${change.newVersion}.`, pending: `Pending approval (${change.change}); ${until}.` };
  const why = change.state === 'pending' && !found.length ? ['No loosening detected, but policy requires approval on every change'] : found;
  return [how[change.state] ?? `Not yet active (${change.change}, ${change.state}); ${until}.`, ...why.map((one) => `  ${one}`), ...said];
}

const asWarning = (message) => ({ severity: 'warning', message });

/** Return reasons approval is required, or [] if auto-applicable. */
async function reasons(service, requester, { version, content: before }, after, program) {
  // Agents can propose ledger writes directly, and rule notes are shown to other agents (prompt-injection risk).
  const found = requester.startsWith('agent:') ? ['Rules submitted by AI agents always require human approval'] : [];
  if (version === '0') return found;
  if (!await isChecked(service, version)) return [...found, `Current rule version did not pass ${DIFF}; cannot check for loosening`];
  return [...found, ...await looser(before, after, program)];
}

/** Verify that `version` was committed with a passing `host:alang-diff` check. */
async function isChecked(service, version) {
  for await (const change of service.list('change.list', { entity: RULES, state: 'done' })) {
    if (change.newVersion === version) return change.checks[`host:${DIFF}`] === 'passed';
  }
  return false;
}

/** Read alang.json and all referenced/imported rule files, storing files as line arrays for readable diffs. */
async function pack(settingsFile) {
  const home = dirname(resolve(settingsFile));
  const checks = Object.entries(JSON.parse(await readFile(settingsFile, 'utf8')).checks ?? {});
  const texts = new Map();
  const add = async (file) => {
    if (texts.has(file)) return;
    texts.set(file, await readFile(file, 'utf8'));
    for (const name of imports(texts.get(file))) await add(resolve(dirname(file), name));
  };
  for (const [, given] of checks) if (typeof given?.file === 'string') await add(resolve(home, given.file));

  let root = home;
  const isInside = (file) => !isAbsolute(relative(root, file)) && relative(root, file).split(sep)[0] !== '..';
  while (![...texts.keys()].every(isInside)) {
    if (dirname(root) === root) throw new Error('Rule files must reside on the same drive');
    root = dirname(root);
  }
  const nameOf = (file) => relative(root, file).split(sep).join('/');
  // Normalize CRLF to LF for cross-OS consistency unless an import pins a sha256 digest (which hashes exact bytes).
  const isPinned = [...texts.values()].some((text) => /\bsha256\b/i.test(text));
  const linesOf = (text) => (isPinned ? text : text.replaceAll('\r\n', '\n')).split('\n');
  return {
    files: Object.fromEntries([...texts].map(([file, text]) => [nameOf(file), linesOf(text)])),
    checks: Object.fromEntries(checks.map(([name, given]) => [name, typeof given?.file === 'string' ? { ...given, file: nameOf(resolve(home, given.file)) } : given])),
  };
}

/** Extract imported file paths using alang's tokenization rules (any missed import will fail alang check). */
function imports(text) {
  const words = (text.match(/;[^\n]*|"(?:\\.|[^"\\])*"|[()]|[^\s()";'`,]+/gs) ?? []).filter((word) => word[0] !== ';');
  const paths = words.filter((word, i) => word[0] === '"' && words[i - 1]?.toLowerCase() === 'import');
  return paths.map((word) => word.slice(1, -1).replace(/\\(.)/gs, '$1'));
}

/** Validate untrusted rule bundle structure and filenames before writing to disk. */
function problem(content) {
  if (content === null) return 'Rules cannot be deleted';
  const { files, checks, needsApproval, ...others } = Object(content);
  if (!isObject(files) || !isObject(checks) || typeof needsApproval !== 'boolean' || Object.keys(others).length) return 'Content must contain exactly files, checks, and needsApproval';
  for (const [name, lines] of Object.entries(files)) {
    if (!isSafe(name)) return `Invalid filename ${JSON.stringify(name)}. Only letters, digits, spaces, and . _ - are allowed, ending with .alang or .alir, max 128 chars`;
    if (!Array.isArray(lines) || !lines.every((line) => typeof line === 'string' && !line.includes('\n'))) return `${name} must be a list of single-line strings`;
  }
  for (const [name, given] of Object.entries(checks)) {
    if (name === DIFF) return `Check name cannot be ${DIFF}`;
    if (typeof given?.file !== 'string' || !Object.hasOwn(files, given.file)) return `Check ${name} file must be an entry in files`;
  }
}

const isSafe = (name) => name.length <= 128 && /\.(alang|alir)$/.test(name) && !/\.(alang|alir)\//i.test(name)
  && name.split('/').every((part) => /^[\p{L}\p{N}_-]([\p{L}\p{N}_. -]*[\p{L}\p{N}_-])?$/u.test(part));

const open = (content, alang, prove = true) => unpacked([content], (folder) => loadAlang(join(folder, '0', 'alang.json'), { alang, prove }));

/** Materialize rule bundles under temp dirs `0/`, `1/` for alang CLI inspection, scrubbing host temp paths from errors. */
async function unpacked(contents, use) {
  const temp = await realpath(tmpdir());
  const top = await mkdtemp(join(temp, 'state-loop-rules-'));
  const parts = temp.split(sep).map((part) => part.replace(/[^\p{L}\p{N}]/gu, '\\$&'));
  const path = new RegExp(`${parts.join('[\\\\/]+')}[\\\\/]*state-loop-\\w+-\\w+(?:[\\\\/]+\\d(?=[\\\\/]))?[\\\\/]*`, 'gi');
  const hide = (text) => text.replace(path, '');
  try {
    for (const [i, { files, checks }] of contents.entries()) {
      const folder = join(top, `${i}`);
      await mkdir(folder);
      await writeFile(join(folder, 'alang.root'), ''); // Confines alang imports strictly inside this sandbox directory
      await writeFile(join(folder, 'alang.json'), JSON.stringify({ checks }));
      for (const [name, lines] of Object.entries(files)) {
        await mkdir(dirname(join(folder, name)), { recursive: true });
        await writeFile(join(folder, name), lines.join('\n'), { flag: 'wx' }).catch((error) => {
          throw error.code === 'EEXIST' ? new Refused(`${name} differs from another filename only by letter case`) : error;
        });
      }
    }
    return await use(top, hide);
  } catch (error) {
    error.message = hide(error.message);
    throw error;
  } finally {
    await rm(top, { recursive: true, force: true }).catch(() => {});
  }
}

/** Detect every way `after` is looser than `before`, treating unprovable cases as loosening (fail-closed). */
async function looser(before, after, program) {
  const wrong = problem(before);
  if (wrong) return [`Current ledger entry is not a valid rule bundle; cannot check for loosening: ${wrong}`];
  return unpacked([before, after], async (folder, hide) => {
    const [found, reports] = [new Set(), new Map()];
    for (const [name, old] of Object.entries(before.checks)) {
      const given = Object.hasOwn(after.checks, name) ? after.checks[name] : null;
      if (!given) {
        found.add(`Loosened: removed check ${name}`);
      } else if (!isDeepStrictEqual({ ...old, file: '' }, { ...given, file: '' })) {
        found.add(`Check ${name} config changed; cannot prove non-loosening`);
      } else {
        const files = [join(folder, '0', old.file), join(folder, '1', given.file)];
        if (!reports.has(files.join())) reports.set(files.join(), await alangJson(program, ['diff', ...files, '--json']));
        for (const place of looserIn(old.rule, reports.get(files.join()))) found.add(hide(place));
      }
    }
    return [...found];
  });
}

/** Interpret `alang diff --json` output for one rule; anything not explicitly non-loosening is flagged. */
function looserIn(rule, { units = [], message = 'no diff result' }) {
  // Aliased imports compile as lib__cap in bytecode but appear as lib.cap in alang diff.
  const { status, looser = [], unknown = [] } = units.find(({ kind, name }) => ['rule', 'memory'].includes(kind) && name.replaceAll('.', '__') === rule) ?? {};
  if (['same', 'tighter', 'not_looser'].includes(status)) return [];
  const places = looser.map(({ field, reason, note, code, example }) => {
    const what = field ? `${field} previously ${WRONG[reason] ?? `rejected (${reason})`}` : `"${note ?? code}"`;
    return `Loosened: ${rule}, ${what}, now accepts ${JSON.stringify(example)}`;
  });
  const unclear = looser.length || unknown.length ? unknown : [{ message }];
  return [...places, ...unclear.map((one) => `${rule} could not be proven non-loosening: ${one.message}`)];
}
