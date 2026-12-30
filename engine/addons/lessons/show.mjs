// Safely renders untrusted external text in a terminal so it cannot spoof trusted CLI prompts.
import { visible } from './file.mjs';

const MARK = '    | ';

/** Estimates terminal display width; non-ASCII defaults to 2 columns so wrapping happens early rather than by the terminal. */
const columns = (text) => [...text].reduce((sum, ch) => sum + (ch < '\x7f' ? 1 : 2), 0);

/** Wraps text explicitly so every rendered line carries the untrusted prefix and spaces cannot push fake prompts to column 0. */
function rows(text, width) {
  const found = [];
  for (const line of text.split('\n')) {
    let [row, used] = ['', 0];
    // Preserve emoji variation selector U+FE0F while escaping other hidden characters.
    for (const ch of line.split('\ufe0f').map(visible).join('\ufe0f')) {
      if (used + columns(ch) > width) {
        found.push(row);
        [row, used] = ['', 0];
      }
      row += ch;
      used += columns(ch);
    }
    found.push(row);
  }
  return found;
}

/** Collapses runs of 3+ blank lines so untrusted text cannot scroll earlier headers off-screen. */
function squeeze(lines) {
  const found = [];
  let blank = 0;
  for (const line of [...lines, null]) {
    if (line !== null && !line.trim()) {
      blank += 1;
      continue;
    }
    if (blank) found.push(blank > 2 ? `(${blank} blank lines)` : Array(blank).fill(''));
    blank = 0;
    if (line !== null) found.push(line);
  }
  return found.flat();
}

/** Formatted display card for one lesson, bounded by terminal `width` and `height`. */
export class Card {
  constructor({ width = 80, height = 24 } = {}) {
    this.width = Math.max(16, width);
    this.height = height;
    this.lines = [];
  }

  /** Appends trusted CLI output lines. */
  add(...lines) {
    this.lines.push(...lines);
    return this;
  }

  /** Appends untrusted external text with the visual marker on every wrapped line. */
  text(text) {
    return this.add(...squeeze(rows(text, this.width - columns(MARK) - 1)).map((row) => MARK + row));
  }

  /** Appends a labeled untrusted field inline if it fits on one line, otherwise as a marked block. */
  field(label, content) {
    const room = this.width - columns(`  ${label}: `) - 1;
    const [first, ...more] = rows(content, Math.max(room, 1));
    return more.length ? this.add(`  ${label}:`).text(content) : this.add(`  ${label}: ${first}`);
  }

  names(label, list) {
    return this.field(label, list.length ? list.join(', ') : 'none');
  }

  toString() {
    const { length } = this.lines;
    // Leave room at the bottom for warnings and the confirmation prompt.
    return [...this.lines, ...(length > this.height - 5 ? [`  Note: ${length} lines above; scroll up to review from the top before answering.`] : [])].join('\n');
  }
}
