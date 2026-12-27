// alang --emit-tests 把偽造 context 的 state，以及展開後再改壞的輸入裡的列舉值寫成一般字串，
// tsc 會推成 string 而非聯集；產生後補上 as const。
import { readFileSync, writeFileSync } from 'node:fs';

for (const file of process.argv.slice(2)) {
  const source = readFileSync(file, 'utf8');
  const fixed = source
    .replace(/(\bstate: "[A-Za-z0-9_]+")(?! as const)/g, '$1 as const')
    .replace(/^ *const bad = \{ \.\.\.\{.*$/gm, (line) => line.replace(/("\w+":"[^"\\]*")(?=[,}])/g, '$1 as const'));
  writeFileSync(file, fixed, 'utf8');
}
