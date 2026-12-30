#!/usr/bin/env node
// `state-loop-client`: setup, demo, A-Lang checker, approval web UI, HTTP gateway, and engine CLI pass-through.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { loadAlang } from './alang.mjs';
import { applyAlang, approvedAlang, hasApproved } from './alang-ledger.mjs';
import { AGENT_NAMES, connect } from './connect.mjs';
import { demo } from './demo.mjs';
import { Engine, findEngine } from './index.mjs';

const HELP = `state-loop-client demo
  Run an interactive demo with zero setup

state-loop-client init --agent <${AGENT_NAMES.join('|')}>
                       [--dir <dir>] [--id <agent-id>] [--tenant <tenant>] [--approver <name>] [--name <server-name>]
  Connect the engine to an AI agent

state-loop-client alang --db <ledger> --config <config> --tenant <tenant> [--rules <alang.json> [--no-proof]]
                        [--id <worker-id>] [--alang <binary>]
  Validate changes with custom A-Lang rules (long-running). Omit --rules to use ledger-approved rules

state-loop-client alang apply --db <ledger> --config <config> --tenant <tenant> --rules <alang.json>
                              --as <agent|human|service>:<id> [--note <note>] [--alang <binary>]
  Submit A-Lang rules to the ledger (relaxations require approval)

state-loop-client web ...
  Start the approval web UI for browser-based approvals

state-loop-client keys ...
state-loop-client http ...
  Manage API keys and start the HTTP gateway for remote systems and AI agents

  Run any of the three above without arguments to list their options

state-loop-client <approve|watch|rules|export|mcp|hook> ...
  Forwarded directly to the engine with the same arguments`;

/** Bundled sub-tools and their directories (inside package when packed, under engine/ in source). */
const PARTS = new Map([['web', 'web'], ['http', 'http'], ['keys', 'auth']]);
const HOME = new URL(existsSync(new URL('../pack.py', import.meta.url)) ? '../../' : './', import.meta.url);

const options = (names) => Object.fromEntries(names.map((name) => [name, { type: 'string' }]));

function read(args, required, optional, flags = []) {
  const { values } = parseArgs({ args, options: { ...options([...required, ...optional]), ...Object.fromEntries(flags.map((name) => [name, { type: 'boolean' }])) } });
  const missing = required.filter((name) => !values[name]);
  if (missing.length) throw new Error(`Missing required options: ${missing.map((name) => `--${name}`).join(', ')}`);
  return values;
}

async function alang(args) {
  const { rules, db, config, tenant, id = 'alang', alang: program, 'no-proof': unproven } = read(args, ['db', 'config', 'tenant'], ['rules', 'id', 'alang'], ['no-proof']);
  if (unproven && !rules) throw new Error('--no-proof requires --rules');
  const engine = new Engine({ db, config });
  const stop = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => stop.abort());
  const time = () => new Date().toLocaleTimeString('sv');
  const log = (level, ...what) => console[level === 'info' ? 'log' : 'error'](time(), ...what);
  const [service, worker, keeper] = [engine.service(id, { tenant }), engine.worker(id, { tenant, log }), engine.worker(id, { tenant, log })];
  let loaded;
  try {
    if (rules) {
      if (await hasApproved(service)) throw new Error('Ledger already has approved A-Lang rules; refusing to run from local files. Remove --rules and use `alang apply` to update rules');
      loaded = await loadAlang(rules, { alang: program, prove: !unproven });
      for (const [name, check] of Object.entries(loaded.checks)) worker.check(name, check);
      console.log(`Rules ${unproven ? 'syntax-checked without Z3 proof' : 'verified with Z3'}; watching checks: ${Object.keys(loaded.checks).join(', ')}`);
    } else {
      loaded = await approvedAlang(service, { alang: program, log });
      worker.checks(loaded.find);
      keeper.check('alang-diff', loaded.diff); // Separate worker so slow rule diffs do not block data changes
      if (!await loaded.load()) console.log('No A-Lang rules in the ledger yet. Submit them with `alang apply`; checking will start automatically without restarting');
    }
    await Promise.all([worker, ...(rules ? [] : [keeper])].map((one) => one.run({ signal: stop.signal })));
  } finally {
    stop.abort();
    await Promise.all([engine.close(), loaded?.close()]);
  }
}

async function applyRules(args) {
  const { rules, db, config, tenant, as, note, alang: program } = read(args, ['db', 'config', 'tenant', 'rules', 'as'], ['note', 'alang']);
  const [, kind, id] = /^(agent|human|service):(.+)$/.exec(as) ?? [];
  if (!kind) throw new Error('--as must be in the form human:amy, service:ci, or agent:bot');
  const engine = new Engine({ db, config });
  try {
    const said = await applyAlang(rules, { who: engine[kind](id, { tenant }), service: engine.service('alang', { tenant }), note, alang: program });
    // Escape control characters from rule files so they cannot overwrite or spoof terminal lines.
    for (const line of said) console.log(line.replace(/\p{C}/gu, (letter) => `\\u{${letter.codePointAt(0).toString(16)}}`));
  } finally {
    await engine.close();
  }
}

async function main([command, ...args]) {
  if (['approve', 'watch', 'rules', 'export', 'mcp', 'hook'].includes(command)) {
    // Let the engine handle Ctrl-C directly while we wait for it to exit.
    process.on('SIGINT', () => {});
    spawn(findEngine(), [command, ...args], { stdio: 'inherit' }).on('exit', (code) => { process.exitCode = code ?? 1; });
  } else if (PARTS.has(command)) {
    const program = new URL(`${PARTS.get(command)}/cli.mjs`, HOME);
    if (!existsSync(program)) throw new Error(`This package does not bundle '${command}'; build with engine/sdk/pack.py to include it`);
    process.argv.splice(2, 1); // Strip subcommand so the delegated CLI parses its own argv
    await import(program.href);
  } else if (command === 'demo') {
    await demo();
  } else if (command === 'alang') {
    await (args[0] === 'apply' ? applyRules(args.slice(1)) : alang(args));
  } else if (command === 'init') {
    const given = read(args, ['agent'], ['dir', 'id', 'tenant', 'approver', 'name']);
    if (!AGENT_NAMES.includes(given.agent)) throw new Error(`--agent must be one of: ${AGENT_NAMES.join(', ')}`);
    console.log(connect(given));
  } else if (['help', '--help', '-h'].includes(command)) {
    console.log(HELP);
  } else {
    throw new Error(HELP);
  }
}

main(process.argv.slice(2)).catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
