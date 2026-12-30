// Export, import, and undo flows using only public engine operations. Terminal interaction is injected via `person`.
import { randomUUID } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { check_adopt_gate, check_share_gate, check_withdraw_gate } from './gates.mjs';
import { build, healingText, OutsideError, parse, problem, readBytes, sha256 } from './file.mjs';
import { Log } from './log.mjs';
import { Card } from './show.mjs';

/** Placeholder emitted by the engine when masking quoted untrusted text for agents. */
const MASK = '[untrusted text]';
/** Read-only agent identity; also used to replace trailing `*` in a policy pattern when querying context. */
const NOBODY = 'lesson-exchange';
const NEEDED = ['state.context', 'lesson.list', 'lesson.record', 'lesson.decide'];

const WHY = {
  E_ACTOR_KIND: 'only a human may decide',
  E_NOT_ACTIVE: 'archived or modified just now',
  E_UNTRUSTED_TEXT: 'quotes untrusted text',
  E_FORMAT: 'invalid format',
  E_UNKNOWN_CHECK: 'check does not exist in this policy',
  E_ALREADY_THERE: 'already exists',
  E_LEARNED_HERE: 'already learned locally',
  E_FULL: 'policy already has 20 active lessons',
  E_NOT_CONFIRMED: 'declined',
};

/** Pre-prompt gate check: returns blocking error code, or null if only human confirmation is missing. */
function obstacle(gate, facts) {
  const { errors: [first] } = gate({ ...facts, confirmed: false });
  return first === 'E_NOT_CONFIRMED' ? null : first;
}

async function all(pages) {
  const found = [];
  for await (const one of pages) found.push(one);
  return found;
}

const sameChecks = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

/** Verifies the engine supports protocol v1 and all required lesson operations before starting. */
export async function checkEngine(engine, tenant) {
  const { version, engineVersion, ops } = await engine.agent(NOBODY, { tenant }).call('engine.describe');
  const need = 'This addon requires protocol v1 with lesson operations enabled';
  if (version !== 1) throw new Error(`${need}; current engine (${engineVersion}) reports protocol v${version}`);
  const lacking = NEEDED.filter((op) => !ops.includes(op));
  if (lacking.length) throw new Error(`${need}; current engine (${engineVersion}) is missing: ${lacking.join(', ')}`);
}

/** Resolves a literal config `entity` pattern to its policy and a concrete entity name for engine calls. */
async function findPolicy(actor, name) {
  const entity = name.replace(/\*$/, NOBODY);
  const { policy } = await actor.call('state.context', { entity });
  if (!policy) throw new Error(`Policy ${name} not found in config. Pass the literal entity pattern to --policy`);
  if (policy.entity !== name) throw new Error(`--policy ${name} resolves to policy ${policy.entity}. Pass the literal entity pattern from config`);
  return { entity, policy };
}

function warnAboutLog(broken, person) {
  if (broken) person.say(`Warning: skipped ${broken} malformed line(s) in the log file.`);
}

/** Truncated preview for a malformed lesson entry. */
function excerpt(value) {
  try {
    return [...JSON.stringify(value)].slice(0, 200).join('');
  } catch {
    return '(too deeply nested to display)';
  }
}

/** Matches an interrupted `adopt` log line against an active ledger note. */
const isSame = (line, lesson) => lesson.kind === 'note' && line.policy === lesson.policy && line.text === lesson.text && line.by === lesson.author && sameChecks(line.checks, lesson.checks);

// ── Export ───────────────────────────────────────────

/** Paths referenced by policy rules, including fields listed in `only_fields`. */
const rulePaths = (rules) => rules.flatMap(({ op, path, value }) => (op === 'only_fields' ? [path, ...value.map((field) => (path === '$' ? field : `${path}.${field}`))] : [path]));

/** Builds the shareable representation and gate facts for one ledger lesson. */
function shareable({ kind, checks, text, paths, status }) {
  // Engine aggregation may combine `$` with other paths; `$` already denotes the entire payload.
  const item = kind === 'note' ? { kind, checks, text } : { kind, checks, paths: paths.includes('$') ? ['$'] : paths };
  const wrong = problem(item);
  return { item, wrong, facts: { kind: 'human', active: status === 'active', quotes_hidden: JSON.stringify(item).includes(MASK), well_formed: wrong === null } };
}

/** Checks whether a lesson originated from an external import and returns a warning tuple if so. */
function originOf(lesson, lines) {
  const done = lines.find((line) => line.act === 'adopted' && line.lesson === lesson.lesson);
  if (done) return ['imported from another source', lines.find((line) => line.act === 'adopt' && line.id === done.id)?.source];
  // Previous import crashed between writing `adopt` and `adopted`.
  const finished = new Set(lines.filter((line) => line.act === 'adopted').map((line) => line.id));
  const cut = lines.find((line) => line.act === 'adopt' && !finished.has(line.id) && isSame(line, lesson));
  return cut ? ['possibly imported from another source', cut.source] : null;
}

/** Exports human-confirmed active lessons to a share file. Returns the count exported (0 if no file written). */
export async function exportLessons(engine, { db, tenant, policy: name, approver, source, out }, person) {
  if (existsSync(out)) throw new Error(`${out} already exists; refusing to overwrite`);
  if (!existsSync(dirname(out))) throw new Error(`Directory not found: ${dirname(out)}`);
  const [reader, human] = [engine.agent(NOBODY, { tenant }), engine.human(approver, { tenant })];
  const { entity, policy } = await findPolicy(human, name);
  const known = rulePaths(policy.rules);
  const isKnown = (path) => {
    const named = path.replace(/(^|\.)\*(\.\*)*$/, ''); // Engine replaces unseen field names with `*`
    return named === '' || named === '$' || known.some((rule) => rule === named || rule.startsWith(`${named}.`));
  };
  const log = new Log(db, { by: human.name, tenant });
  const { lines, broken } = log.read();
  warnAboutLog(broken, person);
  // Read as an agent so the engine masks any quoted untrusted text.
  const read = () => all(reader.list('lesson.list', { entity, status: 'active' }));

  const found = await read();
  person.say(`${name} has ${found.length} active lesson(s).`);
  const agreed = [];
  for (const [i, lesson] of found.entries()) {
    const { item, wrong, facts } = shareable(lesson);
    const isNote = item.kind === 'note';
    const byAgent = isNote && lesson.author.startsWith('agent:');
    const card = new Card(person).add(`\n[${i + 1}/${found.length}] ${isNote ? (byAgent ? 'Agent note' : 'Human note') : 'Auto-recorded self-heal'} (${lesson.lesson})`);
    const reason = obstacle(check_share_gate, facts);
    if (reason) {
      card.add(`  Cannot share: ${WHY[reason]}.`);
      if (reason === 'E_FORMAT') card.field('Reason', wrong);
      person.say(String(card));
      continue;
    }
    card.names('Checks', item.checks);
    if (isNote) card.text(item.text).add('  Note: verify there are no customer names, order numbers, or amounts.');
    else card.names('Paths', item.paths);
    if (byAgent) card.add('  Warning: written by an agent; the engine did not check it for quoted untrusted text.');
    const strange = isNote ? [] : item.paths.filter((path) => !isKnown(path));
    if (strange.length) card.names('Warning: path(s) not in rules (may be data keys such as customer IDs)', strange);
    const origin = originOf(lesson, lines);
    if (origin) card.field(`Warning: ${origin[0]}, source`, String(origin[1]));
    person.say(String(card));

    const answer = await person.ask('Share this lesson?');
    if (answer === 'q') {
      person.say('Aborted; no file written.');
      return 0;
    }
    if (answer === 'y') agreed.push({ lesson: lesson.lesson, item, facts });
  }

  // Re-read the ledger before writing in case any selected lesson changed during review.
  const now = new Map((agreed.length ? await read() : []).map((lesson) => [lesson.lesson, shareable(lesson)]));
  const chosen = agreed.filter(({ lesson, item, facts }) => {
    const fresh = now.get(lesson);
    const isUnchanged = fresh !== undefined && JSON.stringify(fresh.item) === JSON.stringify(item);
    const { ok, errors } = check_share_gate({ ...(fresh?.facts ?? facts), active: isUnchanged, confirmed: true });
    if (!ok) person.say(`${lesson} not shared: ${WHY[errors[0]]}.`);
    return ok;
  }).map(({ item }) => item);
  if (!chosen.length) {
    person.say('\nNothing selected; no file written.');
    return 0;
  }
  const bytes = build({ source, policy: name, lessons: chosen });
  log.add('share', { policy: name, source, sha256: sha256(bytes), count: chosen.length });
  writeFileSync(out, bytes, { flag: 'wx' });
  person.say(`\nWrote ${out} (${chosen.length} lesson(s)).`);
  person.say(`SHA-256: ${sha256(bytes)}`);
  person.say('Send this SHA-256 to the recipient over a separate channel so they can verify file integrity.');
  return chosen.length;
}

// ── Import ───────────────────────────────────────────

/** Set of all check names defined by a policy. */
const checksOf = ({ rules, hostChecks, execution }) => new Set([...rules.map((rule) => `rule:${rule.name}`), ...hostChecks.map((check) => `host:${check}`), ...(execution === 'worker' ? ['execute'] : [])]);

/** Reviews and imports lessons from a share file. Returns `{ adopted, skipped }`. */
export async function importLessons(engine, { db, tenant, policy: name, approver, file, rename = new Map() }, person) {
  const bytes = readBytes(file);
  const pack = parse(bytes);
  const hash = sha256(bytes);
  const human = engine.human(approver, { tenant });
  const { entity, policy } = await findPolicy(human, name);
  const here = checksOf(policy);
  const inFile = new Set(pack.lessons.filter((lesson) => !problem(lesson)).flatMap((lesson) => lesson.checks));
  for (const [from, to] of rename) {
    if (!inFile.has(from)) throw new OutsideError(`--check ${from}=${to}: ${from} not found in share file. Available:`, [...inFile].join(', '));
    if (!here.has(to)) throw new Error(`--check ${from}=${to}: ${name} has no check ${to}. Available: ${[...here].join(', ')}`);
  }
  const log = new Log(db, { by: human.name, tenant });

  // Print SHA-256 first before any untrusted file metadata.
  person.say(`File SHA-256: ${hash}`);
  person.say(String(new Card(person).field('Source (self-declared, unverified)', pack.source).field('Exported at', pack.exportedAt).field('Original policy', pack.policy).add(`  Target policy: ${name}`, `Total: ${pack.lessons.length} lesson(s).`)));

  /** Re-reads the ledger for each item because concurrent edits may have occurred. */
  async function look(lesson, checks, text) {
    const lessons = await all(human.list('lesson.list', { entity })); // Read as human so text is unmasked for exact comparison
    const twins = lessons.filter((one) => one.text === text && sameChecks(one.checks, checks));
    const facts = {
      kind: 'human',
      well_formed: text !== null,
      checks_known: checks.every((check) => here.has(check)),
      already_there: twins.some((one) => one.status !== 'archived'),
      learned_here: lesson?.kind === 'self_heal' && lessons.some((one) => one.kind === 'self_heal' && one.status === 'active' && sameChecks(one.checks, checks)),
      active_count: lessons.filter((one) => one.status === 'active').length,
    };
    return { facts, twins };
  }

  function explain(reason, { wrong, checks, twins }) {
    const card = new Card(person).add(`  Skipped: ${WHY[reason]}.`);
    if (reason === 'E_FORMAT') card.field('Reason', wrong);
    if (reason === 'E_UNKNOWN_CHECK') card.names('Missing', checks.filter((check) => !here.has(check))).names(`Available in ${name}`, [...here]).add('  Use --check old=new to remap check names.');
    if (reason === 'E_ALREADY_THERE' && twins.every((one) => one.status !== 'active')) card.add('  An agent already proposed an identical lesson awaiting approval.');
    if (reason === 'E_FULL') card.add('  The engine only sends 20 active lessons to agents. Archive unused ones first.');
    return String(card);
  }

  const [adopted, skipped] = [[], []];
  for (const [i, lesson] of pack.lessons.entries()) {
    const bad = problem(lesson);
    const checks = bad ? [] : [...new Set(lesson.checks.map((check) => rename.get(check) ?? check))].sort();
    const text = bad ? null : lesson.kind === 'note' ? lesson.text : healingText(checks, lesson.paths);
    const wrong = bad ?? (text === null ? 'formatted sentence exceeds 500 characters' : null);
    const card = new Card(person).add(`\n[${i + 1}/${pack.lessons.length}]`);
    if (bad) {
      card.text(excerpt(lesson));
    } else {
      const old = lesson.checks.filter((check) => rename.has(check));
      card.names('Checks', checks);
      if (old.length) card.names('Original names', old);
      if (lesson.paths) card.names('Paths', lesson.paths);
      if (text !== null) card.text(text);
    }
    let seen = await look(lesson, checks, text);
    let reason = obstacle(check_adopt_gate, seen.facts);
    if (!reason && seen.twins.length) card.add('  Note: an identical lesson was previously archived here.');
    person.say(String(card));
    if (!reason) {
      const answer = await person.ask('Adopt this lesson?');
      if (answer === 'q') {
        person.say(`Stopped here with ${pack.lessons.length - i} lesson(s) undecided. Re-run the same command to resume.`);
        break;
      }
      if (answer === 'y') seen = await look(lesson, checks, text); // Re-check after human review
      const { ok, errors } = check_adopt_gate({ ...seen.facts, confirmed: answer === 'y' });
      reason = ok ? null : errors[0];
    }
    if (reason) {
      skipped.push(reason);
      if (reason !== 'E_NOT_CONFIRMED') person.say(explain(reason, { wrong, checks, twins: seen.twins }));
      continue;
    }
    const id = randomUUID();
    log.add('adopt', { id, policy: name, source: pack.source, sha256: hash, checks, text });
    const { lesson: made } = await human.call('lesson.record', { entity, text, checks });
    log.add('adopted', { id, lesson: made.lesson });
    adopted.push(made.lesson);
    person.say(`  Adopted (${made.lesson}).`);
  }

  const counts = Object.entries(Object.groupBy(skipped, (reason) => reason)).map(([reason, list]) => `${WHY[reason]}: ${list.length}`);
  person.say(`\nAdopted ${adopted.length}${counts.length ? `, skipped ${skipped.length} (${counts.join(', ')})` : ''}.`);
  return { adopted, skipped };
}

// ── Undo ─────────────────────────────────────────────

/** Resolves a share file path or a raw 64-char SHA-256 hex digest. */
function hashOf(file) {
  return !existsSync(file) && /^[0-9a-f]{64}$/i.test(file) ? file.toLowerCase() : sha256(readBytes(file));
}

/** Archives all active lessons previously imported from the given share file. Returns archived lesson IDs. */
export async function undoImport(engine, { db, tenant, approver, file }, person) {
  const hash = hashOf(file);
  const human = engine.human(approver, { tenant });
  const log = new Log(db, { by: human.name, tenant });
  const { lines, broken } = log.read();
  warnAboutLog(broken, person);
  const adopts = lines.filter((line) => line.act === 'adopt' && line.sha256 === hash);
  if (!adopts.length) throw new Error(`No import record found for this share file (tenant: ${tenant}, SHA-256: ${hash})`);

  const lessonOf = new Map(lines.filter((line) => line.act === 'adopted').map((line) => [line.id, line.lesson]));
  const recorded = new Set(lessonOf.values());
  const active = () => all(human.list('lesson.list', { status: 'active' }));
  const archived = [];
  async function archive(lessons) {
    const still = new Set((await active()).map((one) => one.lesson));
    for (const { lesson } of lessons) {
      if (!check_withdraw_gate({ kind: 'human', from_this_file: true, active: still.has(lesson), confirmed: true }).ok) continue;
      await human.call('lesson.decide', { lesson, decision: 'archive' });
      log.add('withdraw', { lesson });
      archived.push(lesson);
    }
  }

  const now = await active();
  const mine = new Set(adopts.map((line) => lessonOf.get(line.id)));
  const certain = now.filter((one) => mine.has(one.lesson));
  let answer = 'n';
  if (certain.length) {
    const card = new Card(person).add(`${certain.length} active lesson(s) imported from this share file:`).field('Source', String(adopts[0].source));
    for (const one of certain) card.add('', `  ${one.policy} (${one.lesson})`).text(one.text);
    person.say(`${card}\n`);
    answer = await person.ask(`Archive all ${certain.length} lesson(s)? Archiving cannot be undone (you must re-import).`);
    if (answer === 'y') await archive(certain);
  }

  // Entries interrupted between `adopt` and `adopted` could be either imported or manually authored; ask per item.
  const cut = adopts.filter((line) => !lessonOf.has(line.id));
  const maybe = now.filter((one) => !recorded.has(one.lesson) && cut.some((line) => isSame(line, one)));
  for (const one of maybe) {
    if (answer === 'q') break;
    person.say(String(new Card(person).add('', 'A prior import was interrupted; uncertain whether this lesson came from that file:', `  ${one.policy} (${one.lesson})`).text(one.text)));
    answer = await person.ask('Did this come from that file and should it be archived?');
    if (answer === 'y') await archive([one]);
  }

  person.say(certain.length + maybe.length ? `\nArchived ${archived.length} lesson(s).` : 'All lessons from this share file are already archived; nothing to undo.');
  return archived;
}
