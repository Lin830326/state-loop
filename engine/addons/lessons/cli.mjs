#!/usr/bin/env node
// `state-loop-lessons`: share lessons across ledgers with per-item human confirmation in a terminal.
import { existsSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { Engine } from 'state-loop-client';
import { checkEngine, exportLessons, importLessons, undoImport } from './exchange.mjs';
import { isPlain, visible } from './file.mjs';
import { Card } from './show.mjs';

const HELP = `state-loop-lessons export --db <ledger> --config <config> --tenant <tenant> --policy <policy> --approver <your-id>
                          --source <source-name> --out <share-file>
  Select lessons to share and write them to a file.

state-loop-lessons import <share-file> --db <ledger> --config <config> --tenant <tenant> --policy <policy> --approver <your-id>
                          [--check <source-check>=<local-check>]...
  Review each lesson one by one and adopt only confirmed entries into the ledger.

state-loop-lessons undo <share-file-or-sha256> --db <ledger> --config <config> --tenant <tenant> --approver <your-id>
  Archive all active lessons previously imported from this share file.

<policy> is the literal entity pattern from config (e.g. 'order/*'); quote it in the shell.
Every command also accepts --engine <engine-binary>.`;

const COMMANDS = {
  export: { run: exportLessons, needs: ['policy', 'source', 'out'] },
  import: { run: importLessons, needs: ['policy'], takesFile: true },
  undo: { run: undoImport, needs: [], takesFile: true },
};

/** Invalid CLI usage (exit code 2). */
class Usage extends Error {}

function read([name, ...args]) {
  const command = Object.hasOwn(COMMANDS, name ?? '') ? COMMANDS[name] : null;
  if (!command) throw new Usage(HELP);
  const needs = ['db', 'config', 'tenant', 'approver', ...command.needs];
  const options = Object.fromEntries([...needs, 'engine'].map((option) => [option, { type: 'string' }]));
  if (name === 'import') options.check = { type: 'string', multiple: true };
  let given;
  try {
    given = parseArgs({ args, options, allowPositionals: true });
  } catch (error) {
    throw new Usage(error.message);
  }
  const { values, positionals } = given;
  const missing = needs.filter((option) => !values[option]);
  if (missing.length) throw new Usage(`Missing required option(s): ${missing.map((option) => `--${option}`).join(', ')}`);
  if (positionals.length !== (command.takesFile ? 1 : 0)) throw new Usage(command.takesFile ? 'Expected exactly one share file argument' : `Unexpected argument(s): ${positionals.join(' ')}. Make sure --policy is quoted`);
  if (values.source !== undefined && !isPlain(values.source, 80)) throw new Usage('--source must be 1-80 visible characters');
  return { run: command.run, options: { ...values, file: positionals[0], rename: renames(values.check ?? []) } };
}

function renames(list) {
  const found = new Map();
  for (const text of list) {
    // Rule names may contain '=', so split on the prefix of the target check name.
    const [, from, to] = /^(.+?)=((?:rule|host):.+|execute)$/su.exec(text) ?? [];
    if (!from) throw new Usage(`Invalid --check ${text}; expected format like rule:cap=rule:max-total`);
    if (found.has(from)) throw new Usage(`Duplicate --check mapping for ${from}`);
    found.set(from, to);
  }
  return found;
}

/** Interactive human at the terminal. EOF or Ctrl-C behaves like answering 'q' for clean shutdown. */
function person() {
  const lines = createInterface({ input: process.stdin, output: process.stdout, prompt: '', historySize: 0 });
  let [waiting, ended] = [null, false];
  const give = (line) => {
    const answer = waiting;
    waiting = null;
    answer?.(line);
  };
  const end = () => {
    if (ended) process.exit(1); // Second Ctrl-C exits immediately without waiting for the engine
    ended = true;
    give(null);
  };
  lines.on('line', give).on('SIGINT', end).on('close', () => ended || end());
  process.on('SIGINT', end);
  const say = (text) => console.log(text);

  async function ask(question) {
    while (!ended) {
      // Discard type-ahead input so buffered keystrokes cannot confirm unseen content.
      await sleep(50);
      if (ended) break;
      lines.write(null, { ctrl: true, name: 'e' });
      lines.write(null, { ctrl: true, name: 'u' });
      lines.setPrompt(`${question} (y=yes, Enter=no, q=quit): `);
      lines.prompt();
      const line = await new Promise((answer) => { waiting = answer; });
      lines.setPrompt('');
      if (line === null) break;
      const word = line.normalize('NFKC').trim().toLowerCase(); // Normalize full-width input characters
      if (word === 'y' || word === 'q') return word;
      if (word === '' || word === 'n') return 'n';
      say('Please answer y, n, or q.');
    }
    say('');
    return 'q';
  }

  return {
    say,
    ask,
    get width() { return process.stdout.columns || undefined; },
    get height() { return process.stdout.rows || undefined; },
    leave() {
      ended = true;
      lines.close();
    },
  };
}

async function main(args) {
  if (['help', '--help', '-h'].includes(args[0])) return console.log(HELP);
  const { run, options } = read(args);
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error('Must be run interactively by a human in a terminal, not by a script or AI agent');
  for (const name of ['db', 'config']) {
    // Guard against typos: the engine would otherwise create a blank database at a misspelled path.
    if (!existsSync(options[name])) throw new Error(`File not found for --${name}: ${options[name]}`);
  }
  const engine = new Engine(options);
  const someone = person();
  try {
    await checkEngine(engine, options.tenant);
    await run(engine, options, someone);
  } finally {
    someone.leave();
    await engine.close();
  }
}

main(process.argv.slice(2)).catch((error) => {
  console.error(error.message.split('\n').map(visible).join('\n'));
  if (error.outside) console.error(String(new Card({ width: process.stderr.columns || undefined }).text(error.outside)));
  process.exitCode = error instanceof Usage ? 2 : 1;
});
