// alang --emit-tests 把偽造 context 的 state 寫成一般字串，tsc 會推成 string 而非狀態聯集；產生後補上 as const。
import { readFileSync, writeFileSync } from 'node:fs';

for (const file of process.argv.slice(2)) {
  const source = readFileSync(file, 'utf8');
  writeFileSync(file, source.replace(/(\bstate: "[A-Za-z0-9_]+")(?! as const)/g, '$1 as const'), 'utf8');
}
