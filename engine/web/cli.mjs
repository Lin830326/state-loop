#!/usr/bin/env node
// Starts the State-Loop Approval Web UI (`state-loop-client web`).
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createDevAuth, DEFAULT_DEV_USERS } from './auth-dev.mjs';
import { createApprovalServer } from './server.mjs';

const USAGE = `Usage:
  state-loop-client web --db <sqlite-file> --config <config-file> --dev-auth [--port 3000] [--dev-users '<JSON>']
  state-loop-client web --db <sqlite-file> --config <config-file> --auth <login-module.mjs> [--host 127.0.0.1] [--port 3000] [--public-origin <https://...>]`;

function parseArgs(argv) {
  const opts = { host: '127.0.0.1', port: 3000, devAuth: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dev-auth') {
      opts.devAuth = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg.startsWith('--')) {
      const value = argv[++i];
      if (value === undefined) throw new Error(`Missing value for ${arg}`);
      if (arg === '--db') opts.db = value;
      else if (arg === '--config') opts.config = value;
      else if (arg === '--engine') opts.engine = value;
      else if (arg === '--host') opts.host = value;
      else if (arg === '--port') opts.port = Number(value);
      else if (arg === '--auth') opts.auth = value;
      else if (arg === '--public-origin') opts.publicOrigin = value;
      else if (arg === '--dev-users') opts.devUsers = JSON.parse(value);
      else throw new Error(`Unknown option: ${arg}`);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.db || !opts.config) {
    console.error(USAGE);
    process.exit(opts.help ? 0 : 1);
  }
  if (!Number.isInteger(opts.port) || opts.port < 0 || opts.port > 65535) {
    throw new Error('--port must be an integer between 0 and 65535');
  }
  if (opts.devAuth && opts.auth) {
    throw new Error('--dev-auth and --auth cannot be used together');
  }
  if (!opts.devAuth && !opts.auth) {
    throw new Error('Specify a production login module (--auth), or pass --dev-auth for local testing');
  }

  let auth;
  if (opts.devAuth) {
    auth = createDevAuth({ users: opts.devUsers ?? DEFAULT_DEV_USERS });
  } else {
    const loaded = await import(pathToFileURL(resolve(opts.auth)).href);
    auth = { identify: loaded.identify, handle: loaded.handle };
  }

  const app = createApprovalServer({
    db: opts.db,
    config: opts.config,
    enginePath: opts.engine,
    auth,
    host: opts.host,
    port: opts.port,
    publicOrigin: opts.publicOrigin ?? null,
  });

  const { url } = await app.start();
  console.log(`State-Loop Approval Desk listening on ${url}`);

  const shutdown = async () => {
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
