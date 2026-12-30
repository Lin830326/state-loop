#!/usr/bin/env node
// Starts the State-Loop HTTP gateway (`state-loop-client http`).
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createAuth } from '../auth/index.mjs';
import { createHttpEntry } from './server.mjs';

const USAGE = `Usage:
  state-loop-client http --db <sqlite-file> --config <config-file> --keys <key-file> [--login <login-module.mjs>]
      [--engine <engine-binary>] [--host 127.0.0.1] [--port 8080] [--origin <allowed-origin>]...`;

async function main() {
  const text = { type: 'string' };
  const { values } = parseArgs({ options: { db: text, config: text, keys: text, login: text, engine: text, host: text, port: { ...text, default: '8080' }, origin: { ...text, multiple: true } } });
  const { db, config, keys, login, engine, host, port, origin: origins } = values;
  if (!db || !config || !(keys || login)) throw new Error(USAGE);
  if (!/^\d{1,5}$/.test(port) || Number(port) > 65535) throw new Error('--port must be an integer between 0 and 65535');
  for (const origin of origins ?? []) {
    if (!URL.canParse(origin) || new URL(origin).origin !== origin) throw new Error(`--origin must be an origin without path (e.g. https://app.example): ${origin}`);
  }

  const auth = createAuth({ keys, login: login && await import(pathToFileURL(resolve(login)).href) });
  const entry = createHttpEntry({ db, config, engine, auth, host, port: Number(port), origins, log: (line) => console.log(JSON.stringify(line)) });
  const url = await entry.start();
  console.error(`HTTP gateway listening on ${url}`);
  if (!/^http:\/\/(127\.|\[::1\])/.test(url)) console.error('WARNING: Listening on a non-loopback address without TLS. Place an HTTPS reverse proxy in front to protect API keys.');
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => entry.close());
}

main().catch((error) => {
  console.error(error.code?.startsWith('ERR_PARSE_ARGS') ? USAGE : error.message);
  process.exitCode = 1;
});
