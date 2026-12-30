#!/usr/bin/env node
// Issue, list, and disable API keys (`state-loop-client keys`).
import { parseArgs } from 'node:util';
import { addKey, disableKey, listKeys } from './index.mjs';

const USAGE = `Usage:
  state-loop-client keys new --keys <key-file> --name <name> --kind <agent|service> --id <id> --tenant <tenant> [--days <days-until-expiry>]
  state-loop-client keys list --keys <key-file>
  state-loop-client keys disable --keys <key-file> --name <name>`;

const NEEDS = { new: ['keys', 'name', 'kind', 'id', 'tenant'], list: ['keys'], disable: ['keys', 'name'] };

function main() {
  const text = { type: 'string' };
  const { positionals, values } = parseArgs({ allowPositionals: true, options: { keys: text, name: text, kind: text, id: text, tenant: text, days: text } });
  const [command] = positionals;
  const allowed = NEEDS[command]?.concat(command === 'new' ? 'days' : []);
  if (positionals.length !== 1 || !allowed || NEEDS[command].some((name) => !values[name]) || Object.keys(values).some((name) => !allowed.includes(name))) throw new Error(USAGE);
  if (values.days !== undefined && !/^[1-9]\d{0,4}$/.test(values.days)) throw new Error('--days must be an integer between 1 and 99999');

  if (command === 'new') {
    console.log(addKey(values.keys, { ...values, days: values.days && Number(values.days) }));
    console.error('This key is shown only once. Deliver it securely; do not paste it in chat or commit it to source code.');
  } else if (command === 'disable') {
    disableKey(values.keys, values.name);
    console.error(`Disabled ${values.name}. No HTTP gateway restart required.`);
  } else {
    for (const key of listKeys(values.keys)) {
      const state = key.disabled ? 'disabled' : key.expires ? `${Date.parse(key.expires) <= Date.now() ? 'expired' : 'expires'} ${key.expires}` : 'never expires';
      console.log([key.name, `${key.kind}:${key.id}`, key.tenant, state].join('\t'));
    }
  }
}

try { main(); } catch (error) {
  console.error(error.code?.startsWith('ERR_PARSE_ARGS') ? USAGE : error.message);
  process.exitCode = 1;
}
