import { createHash } from 'node:crypto';
import { DEFAULT_MAX_JSON_DEPTH, assertMaxJsonDepth } from './runtime.ts';

export function canonicalJson(value: unknown, _depth = 0): string {
  if (_depth === 0) {
    assertMaxJsonDepth(value, DEFAULT_MAX_JSON_DEPTH, 'toolInput');
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v, _depth + 1)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k], _depth + 1)}`).join(',')}}`;
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

/** Used to check whether two operations have identical content; untrusted fields (e.g. email body) naturally vary and are excluded. */
export function comparableInput(input: unknown): string {
  const entries = Object.entries((input ?? {}) as Record<string, unknown>).filter(
    ([, v]) => (v as { __opaqueUntrustedRef?: unknown } | null)?.__opaqueUntrustedRef !== true,
  );
  return canonicalJson(JSON.parse(JSON.stringify(Object.fromEntries(entries))));
}

/** Legacy 0.9.x content-hash key automatically generated when a tool did not specify an idempotency key. */
export function legacyContentHashKey(toolName: string, input: unknown): string {
  return `${toolName}:${sha256Hex(canonicalJson(input)).slice(0, 24)}`;
}

interface LegacyField {
  type: string;
  /** Strings are always hashed so fields remain comparable even if toggled between trusted and untrusted. */
  token: string;
  untrusted: boolean;
}

export function legacyFields(input: unknown): Map<string, LegacyField> {
  const plain = JSON.parse(JSON.stringify(input ?? {})) as Record<string, unknown>;
  return new Map(
    Object.entries(plain).map(([name, v]): [string, LegacyField] => {
      const opaque = v as { __opaqueUntrustedRef?: unknown; sha256?: unknown } | null;
      if (opaque?.__opaqueUntrustedRef === true) {
        return [name, { type: 'string', token: String(opaque.sha256), untrusted: true }];
      }
      return [name, { type: typeof v, token: typeof v === 'string' ? sha256Hex(v) : canonicalJson(v), untrusted: false }];
    }),
  );
}

/**
 * Checks whether a legacy record without a request ID and a new request might be the same call.
 * Only verifiable differences mark them distinct; otherwise defer to human review.
 * Renamed, removed, or re-typed fields cannot be compared and do not count as differences.
 * Untrusted fields (e.g. email body) may be rewritten on retry and are only checked when no other fields are comparable.
 */
export function mayBeSameRequest(old: Map<string, LegacyField>, next: Map<string, LegacyField>): boolean {
  let trustedMatches = false;
  let untrustedDiffers = false;
  for (const [name, a] of old) {
    const b = next.get(name);
    if (!b || a.type !== b.type) continue;
    if (a.untrusted || b.untrusted) untrustedDiffers ||= a.token !== b.token;
    else if (a.token !== b.token) return false;
    else trustedMatches = true;
  }
  return trustedMatches || !untrustedDiffers;
}

/** Value for the ledger legacy_match column: starts with tool name followed by content hash. */
export function legacyMatchValue(toolName: string, input: unknown): string {
  return `${toolName}\n${sha256Hex(canonicalJson(JSON.parse(JSON.stringify(input ?? {}))))}`;
}
