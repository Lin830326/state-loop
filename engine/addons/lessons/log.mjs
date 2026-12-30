// Append-only sidecar provenance log (see SPEC.md section 7); the engine itself does not record lesson origin.
import { closeSync, existsSync, fstatSync, fsyncSync, openSync, readFileSync, readSync, statSync, writeFileSync } from 'node:fs';

export class Log {
  constructor(db, { by, tenant }) {
    this.db = db;
    this.path = `${db}.lessons.jsonl`;
    this.who = { by, tenant };
  }

  /** Appends one JSONL record and fsyncs to disk. Throws on failure so callers abort before mutating the ledger. */
  add(act, fields) {
    const line = `${JSON.stringify({ at: new Date().toISOString(), ...this.who, act, ...fields })}\n`;
    const file = openSync(this.path, 'a+', statSync(this.db).mode & 0o777);
    try {
      const { size } = fstatSync(file);
      const last = Buffer.alloc(1);
      if (size) readSync(file, last, 0, 1, size - 1);
      // Start on a fresh line if a prior write was truncated by power loss.
      writeFileSync(file, size && last[0] !== 0x0a ? `\n${line}` : line); // writeFileSync handles short writes
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
  }

  /** Returns all valid records for this tenant and the count of malformed lines skipped. */
  read() {
    const lines = [];
    let broken = 0;
    for (const text of existsSync(this.path) ? readFileSync(this.path, 'utf8').split('\n') : []) {
      if (!text) continue;
      try {
        const line = JSON.parse(text);
        if (line.tenant === this.who.tenant) lines.push(line);
      } catch {
        broken += 1;
      }
    }
    return { lines, broken };
  }
}
