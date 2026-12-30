// alang --emit-tests emits plain string literals for forged context states and mutated enum inputs,
// which tsc widens to string instead of union literals; append `as const` after generation.
import { readFileSync, writeFileSync } from 'node:fs';

for (const file of process.argv.slice(2)) {
  const source = readFileSync(file, 'utf8');
  const fixed = source
    .replace(/(\bstate: "[A-Za-z0-9_]+")(?! as const)/g, '$1 as const')
    .replace(/^ *const bad = \{ \.\.\.\{.*$/gm, (line) => line.replace(/("\w+":"[^"\\]*")(?=[,}])/g, '$1 as const'));
  writeFileSync(file, fixed, 'utf8');
}
