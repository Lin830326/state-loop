// Share file format and validation (see SPEC.md section 5). All file contents are untrusted external input.
import { createHash } from 'node:crypto';
import { closeSync, existsSync, openSync, readSync } from 'node:fs';

const FORMAT = 'state-loop-lessons/1';
const MAX_BYTES = 1024 * 1024;
const MAX_LESSONS = 200;
const MAX_TEXT = 500;
const FIELDS = new Map([['self_heal', ['kind', 'checks', 'paths']], ['note', ['kind', 'checks', 'text']]]);

// Control, invisible, and bidi-override characters (matching web/present.mjs visible()), plus lone surrogates.
const HIDDEN = /[\0-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}\p{Surrogate}]/gu;

/** Escapes hidden/control characters into visible `\u{...}` notation before displaying untrusted text. */
export const visible = (text) => text.replace(HIDDEN, (ch) => `\\u{${ch.codePointAt(0).toString(16)}}`);

/** Character count in Unicode code points, matching the Rust engine. */
const length = (text) => [...text].length;

/** Error that separates trusted diagnostic text from untrusted external text so the UI can mark external lines. */
export class OutsideError extends Error {
  constructor(message, outside) {
    super(message);
    this.outside = outside;
  }
}

/** Safely quotes a short snippet of untrusted text without invoking arbitrary toString(). */
const quote = (value) => (typeof value === 'string' ? `"${visible([...value].slice(0, 100).join(''))}"` : '(not a string)');

/** Returns true if value is 1..max visible characters. */
export const isPlain = (value, max) => typeof value === 'string' && value !== '' && length(value) <= max && visible(value) === value;

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** Validates a single lesson entry. Returns a human-readable reason string, or null if valid. */
export function problem(lesson) {
  if (lesson === null || typeof lesson !== 'object' || Array.isArray(lesson)) return 'not a lesson object';
  const { kind, checks, paths, text } = lesson;
  const fields = FIELDS.get(kind);
  if (!fields) return 'kind must be self_heal or note';
  const [extra] = Object.keys(lesson).filter((name) => !fields.includes(name));
  if (extra !== undefined) return `unknown field ${quote(extra)}`;
  return checksProblem(checks, kind) ?? (kind === 'note' ? textProblem(text) : pathsProblem(paths));
}

function listProblem(list, name) {
  if (!Array.isArray(list) || list.length > 100) return `${name} must be an array of at most 100 items`;
  if (new Set(list).size !== list.length) return `${name} contains duplicates`;
  return null;
}

function checksProblem(checks, kind) {
  const wrong = listProblem(checks, 'checks');
  if (wrong) return wrong;
  if (kind === 'self_heal' && !checks.length) return 'checks must not be empty';
  const bad = checks.find((check) => !isPlain(check, 300) || !/^(execute|(rule|host):.+)$/u.test(check));
  return bad === undefined ? null : `invalid check name ${quote(bad)}; must be rule:<name>, host:<name>, or execute (max 300 visible chars)`;
}

function pathsProblem(paths) {
  const wrong = listProblem(paths, 'paths');
  if (wrong) return wrong;
  if (paths.length === 1 && paths[0] === '$') return null;
  const bad = paths.find((path) => !isPlain(path, 500) || !path.split('.').every((part) => /^(\*|[\p{L}\p{N}_-]{1,64})$/u.test(part)));
  return bad === undefined ? null : `invalid path ${quote(bad)}; each segment must be * or 1-64 letters, digits, _, or -`;
}

function textProblem(text) {
  if (typeof text !== 'string' || !text.trim() || length(text) > MAX_TEXT) return `text must be non-empty and at most ${MAX_TEXT} characters`;
  // Allow newlines and emoji variation selector U+FE0F.
  return visible(text.replace(/[\n\ufe0f]/g, '')) === text.replace(/[\n\ufe0f]/g, '') ? null : 'text contains hidden or control characters';
}

/** Formats a `self_heal` lesson as a note string for the target ledger, or returns null if it exceeds MAX_TEXT. */
export function healingText(checks, paths) {
  const write = (how) => `${checks.join(', ')} previously failed; passed after ${how}.`;
  const fits = (text) => length(text) <= MAX_TEXT;
  if (!paths.length || paths[0] === '$') {
    const text = write(paths.length ? 'replacing the entire content' : 'resubmitting unchanged');
    return fits(text) ? text : null;
  }
  for (let shown = paths.length; shown > 0; shown -= 1) {
    const rest = shown < paths.length ? ` (and ${paths.length - shown} more, ${paths.length} total)` : '';
    const text = write(`modifying ${paths.slice(0, shown).join(', ')}${rest}`);
    if (fits(text)) return text;
  }
  return null;
}

/** Reads up to MAX_BYTES + 1 bytes to reject oversized files without loading them into memory. */
export function readBytes(path) {
  if (!existsSync(path)) throw new Error(`Share file not found: ${path}`);
  const file = openSync(path, 'r');
  try {
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let size = 0;
    for (let read = -1; read !== 0 && size < buffer.length; size += read) read = readSync(file, buffer, size, buffer.length - size, null);
    if (size > MAX_BYTES) throw new Error('File exceeds 1 MB; not a valid share file');
    return buffer.subarray(0, size);
  } finally {
    closeSync(file);
  }
}

/** Parses and validates the outer envelope of a share file. Individual lessons are validated with `problem()`. */
export function parse(bytes) {
  let file;
  try {
    file = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new Error('Not a valid share file: expected UTF-8 JSON');
  }
  if (file === null || typeof file !== 'object' || file.format !== FORMAT) throw new Error(`Not a valid share file or unsupported version: format must be ${FORMAT}`);
  const names = ['format', 'source', 'exportedAt', 'policy', 'lessons'];
  const [extra] = Object.keys(file).filter((name) => !names.includes(name));
  if (extra !== undefined) throw new OutsideError('Share file has an unrecognized field (possibly from a newer version):', extra.slice(0, 200));
  if (!isPlain(file.source, 80)) throw new Error('Invalid share file source: must be 1-80 visible characters');
  if (!isPlain(file.policy, 256)) throw new Error('Invalid share file policy: must be 1-256 visible characters');
  if (!isTime(file.exportedAt)) throw new Error('Invalid share file exportedAt: expected ISO-8601 timestamp like 2026-12-27T08:00:00.000Z');
  if (!Array.isArray(file.lessons) || file.lessons.length > MAX_LESSONS) throw new Error(`Invalid share file lessons: must be an array of at most ${MAX_LESSONS} items`);
  return file;
}

function isTime(text) {
  const time = new Date(typeof text === 'string' ? text : NaN);
  return !Number.isNaN(time.getTime()) && time.toISOString() === text;
}

/** Serializes a share file and re-validates it with `parse()`. */
export function build({ source, policy, lessons }) {
  if (lessons.length > MAX_LESSONS) throw new Error(`Selected ${lessons.length} lessons; a share file holds at most ${MAX_LESSONS}. Split into multiple exports`);
  const bytes = Buffer.from(`${JSON.stringify({ format: FORMAT, source, exportedAt: new Date().toISOString(), policy, lessons }, null, 2)}\n`);
  if (bytes.length > MAX_BYTES) throw new Error('Selected lessons exceed 1 MB. Split into multiple exports');
  parse(bytes);
  return bytes;
}
