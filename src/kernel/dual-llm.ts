import { createHash } from 'node:crypto';
import type {
  DeclassifierSchema,
  DualSecurityLabel,
  FieldLabelMap,
  OpaqueUntrustedRef,
  QuarantinedExtractionResult,
} from './aesa-types.ts';
import { EpistemicSecurityError } from './epistemic.ts';
import { computeCanonicalDigest, normalizePathForWildcard } from './ssi-runtime.ts';

/** Opaque untrusted placeholder injected into the P-LLM (privileged planner) state view. */
export interface OpaqueRefPlaceholder {
  __opaqueUntrustedRef: true;
  refId: string;
  fieldPath: string;
  digest: string;
  integrityLevel: 'untrusted';
}

interface VaultEntry {
  rawValue: unknown;
  ref: OpaqueUntrustedRef;
}

/**
 * Isolated vault for raw untrusted payloads (UntrustedPayloadVault):
 * Only read-only Q-LLM extractors may fetch raw bytes by `refId`; P-LLM never sees raw untrusted bytes.
 */
export class UntrustedPayloadVault {
  private readonly entries = new Map<string, VaultEntry>();
  private seq = 0;

  store(fieldPath: string, rawValue: unknown, label: DualSecurityLabel): OpaqueUntrustedRef {
    this.seq += 1;
    const digest = computeCanonicalDigest(rawValue);
    const refId = `uref-${this.seq}-${createHash('sha256')
      .update(`${fieldPath}\0${digest}`, 'utf8')
      .digest('hex')
      .slice(0, 12)}`;
    const ref: OpaqueUntrustedRef = {
      refId,
      fieldPath,
      digest,
      label: structuredClone(label),
    };
    this.entries.set(refId, {
      rawValue: structuredClone(rawValue),
      ref,
    });
    return structuredClone(ref);
  }

  getRaw(refId: string): { rawValue: unknown; ref: OpaqueUntrustedRef } | undefined {
    const entry = this.entries.get(refId);
    if (!entry) return undefined;
    return {
      rawValue: structuredClone(entry.rawValue),
      ref: structuredClone(entry.ref),
    };
  }

  getRef(refId: string): OpaqueUntrustedRef | undefined {
    const entry = this.entries.get(refId);
    return entry ? structuredClone(entry.ref) : undefined;
  }

  size(): number {
    return this.entries.size;
  }
}

function findMatchingUntrustedLabel(
  path: string,
  fieldLabels: FieldLabelMap,
): DualSecurityLabel | undefined {
  if (!path) return undefined;
  const direct = fieldLabels[path];
  if (direct && direct.integrityLevel === 'untrusted') return direct;
  const normalizedPath = normalizePathForWildcard(path);
  const wildcard = fieldLabels[normalizedPath];
  if (wildcard && wildcard.integrityLevel === 'untrusted') return wildcard;
  for (const [pattern, label] of Object.entries(fieldLabels)) {
    if (label.integrityLevel !== 'untrusted') continue;
    if (
      path.startsWith(`${pattern}.`) ||
      path.startsWith(`${pattern}[`) ||
      normalizedPath.startsWith(`${pattern}.`) ||
      normalizedPath.startsWith(`${pattern}[`)
    ) {
      return label;
    }
  }
  return undefined;
}

/**
 * CaMeL Privileged Planner (P-LLM) state sanitizer:
 * Recursively walks state, replaces all `untrusted`-labeled fields with `OpaqueRefPlaceholder`,
 * and stores raw values inside `UntrustedPayloadVault` to physically block indirect prompt injection.
 */
export function sanitizeStateForPrivilegedPlanner<TState>(
  state: TState,
  fieldLabels: FieldLabelMap,
): {
  sanitizedState: unknown;
  vault: UntrustedPayloadVault;
  redactedRefs: OpaqueUntrustedRef[];
} {
  const vault = new UntrustedPayloadVault();
  const redactedRefs: OpaqueUntrustedRef[] = [];

  const walk = (value: unknown, path: string): unknown => {
    const untrustedLabel = findMatchingUntrustedLabel(path, fieldLabels);
    if (untrustedLabel) {
      const ref = vault.store(path, value, untrustedLabel);
      redactedRefs.push(ref);
      const placeholder: OpaqueRefPlaceholder = {
        __opaqueUntrustedRef: true,
        refId: ref.refId,
        fieldPath: ref.fieldPath,
        digest: ref.digest,
        integrityLevel: 'untrusted',
      };
      return placeholder;
    }

    if (value === null || value === undefined || typeof value !== 'object') {
      return value;
    }

    if (Array.isArray(value)) {
      return value.map((item, idx) => walk(item, path ? `${path}[${idx}]` : `[${idx}]`));
    }

    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(obj)) {
      const nextPath = path ? `${path}.${key}` : key;
      out[key] = walk(obj[key], nextPath);
    }
    return out;
  };

  const sanitizedState = walk(state, '');
  return { sanitizedState, vault, redactedRefs };
}

/**
 * Deterministic Schema Declassifier:
 * The sole hard gate allowed to promote constrained structured Q-LLM extractions from `untrusted` to `grounded`.
 * Rejects any type mismatch, out-of-range value, non-allowlisted entry, or control-character/newline injection.
 */
export function declassifyExtractedValue<T = unknown>(input: {
  refId: string;
  rawExtraction: unknown;
  schema: DeclassifierSchema;
  verifiedBy: string;
  auditedAt?: string;
}): QuarantinedExtractionResult<T> {
  const { refId, rawExtraction, schema, verifiedBy } = input;
  const auditedAt = input.auditedAt ?? new Date().toISOString();

  if (schema.kind === 'enum') {
    if (typeof rawExtraction !== 'string' || !schema.allowedValues.includes(rawExtraction)) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Declassifier rejected ${refId}: output must be strictly within allowed enum [${schema.allowedValues.join(', ')}]`,
      );
    }
  } else if (schema.kind === 'int_range') {
    if (
      typeof rawExtraction !== 'number' ||
      !Number.isInteger(rawExtraction) ||
      rawExtraction < schema.min ||
      rawExtraction > schema.max
    ) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Declassifier rejected ${refId}: output must be an integer within [${schema.min}, ${schema.max}]`,
      );
    }
  } else if (schema.kind === 'regex_bounded') {
    if (typeof rawExtraction !== 'string') {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Declassifier rejected ${refId}: output must be a string`,
      );
    }
    if (rawExtraction.length > schema.maxLength) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Declassifier rejected ${refId}: output length (${rawExtraction.length}) exceeds maxLength (${schema.maxLength})`,
      );
    }
    if (
      /[\r\n\u0000-\u001f\u007f\u0085\u00ad\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/u.test(
        rawExtraction,
      ) ||
      /[\u{E0000}-\u{E007F}]/u.test(rawExtraction)
    ) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Declassifier rejected ${refId}: detected illegal control characters, newlines, or invisible Unicode injection`,
      );
    }
    // JS callers may pass a RegExp instance directly
    const pattern = schema.pattern as string | RegExp;
    const rawPattern = pattern instanceof RegExp ? pattern.source : String(pattern);
    const flags = pattern instanceof RegExp ? pattern.flags.replace(/[gy]/g, '') : '';
    const regex = new RegExp(`^(?:${rawPattern})$`, flags);
    if (!regex.test(rawExtraction)) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `Declassifier rejected ${refId}: output does not match regex constraint ${rawPattern}`,
      );
    }
  } else {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `Declassifier rejected ${refId}: unsupported schema kind`,
    );
  }

  return {
    refId,
    extracted: rawExtraction as T,
    declassifiedTo: 'grounded',
    verifiedBy,
    auditedAt,
  };
}

/**
 * Run a quarantined Q-LLM extraction and enforce the deterministic declassifier gate:
 * `qLlmExtractor` receives only `{ rawValue, schema }` with zero state-write or tool-call capabilities.
 */
export async function runQuarantinedExtraction<T = unknown>(input: {
  vault: UntrustedPayloadVault;
  refId: string;
  schema: DeclassifierSchema;
  verifiedBy: string;
  qLlmExtractor: (payload: {
    rawValue: unknown;
    schema: DeclassifierSchema;
  }) => Promise<unknown> | unknown;
  auditedAt?: string;
}): Promise<QuarantinedExtractionResult<T>> {
  const entry = input.vault.getRaw(input.refId);
  if (!entry) {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `Untrusted payload ref "${input.refId}" not found; quarantined extraction denied`,
    );
  }

  const rawExtraction = await input.qLlmExtractor({
    rawValue: entry.rawValue,
    schema: input.schema,
  });

  return declassifyExtractedValue<T>({
    refId: input.refId,
    rawExtraction,
    schema: input.schema,
    verifiedBy: input.verifiedBy,
    auditedAt: input.auditedAt,
  });
}
