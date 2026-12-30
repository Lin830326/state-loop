import { createHash } from 'node:crypto';
import type { ValidationIssue } from '../core/types.ts';
import type { FieldLabelMap } from './aesa-types.ts';
import type { AlangRulePack } from './alang-pack.ts';

// ============================================================================
// StateKernel internal security and rule-boundary engine (extracted from kernel.ts)
// Responsibilities: safe dot-path writes, layered spec digest, deterministic
//                   canary bucketing, CaMeL taint-laundering detection, and
//                   non-retryable input fast-fail checks.
// ============================================================================

export function setValueAtDotPath(root: unknown, dotPath: string, value: unknown): void {
  if (!root || typeof root !== 'object') {
    throw new Error('Tier-0 WASM output write-back target state must be an object');
  }
  const parts = dotPath.split('.').filter(Boolean);
  if (parts.length === 0) {
    throw new Error('Tier-0 WASM statePath must not be empty');
  }
  let cursor = root as Record<string, unknown>;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`Forbidden dangerous property path segment: ${key}`);
    }
    const next = cursor[key];
    if (!next || typeof next !== 'object') {
      cursor[key] = {};
    }
    cursor = cursor[key] as Record<string, unknown>;
  }
  const leaf = parts[parts.length - 1];
  if (leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') {
    throw new Error(`Forbidden dangerous property path leaf: ${leaf}`);
  }
  cursor[leaf] = value;
}

/**
 * Layered contract digest: hashes only normalized non-`(world ...)` numeric/flow/rule/memory contracts
 * so advancing narrative `world` state does not needlessly put crystallized tools/skills into probation.
 */
export function computeRulePacksDigest(rulePacks: AlangRulePack[]): string {
  const hash = createHash('sha256');
  for (const pack of rulePacks) {
    hash.update(pack.name).update('\0').update(pack.getContractDigestSource()).update('\0');
  }
  return hash.digest('hex');
}

/** Full specification digest (including `(world ...)` and all unit sources). */
export function computeFullRulePacksDigest(rulePacks: AlangRulePack[]): string {
  const hash = createHash('sha256');
  for (const pack of rulePacks) {
    hash.update(pack.name).update('\0').update(pack.source).update('\0');
  }
  return hash.digest('hex');
}

/** Deterministic canary traffic bucketing via hash (reproducible for a given seedKey and ratio, zero nondeterminism). */
export function shouldSampleCanary(seedKey: string, ratio: number): boolean {
  if (ratio <= 0) return false;
  if (ratio >= 1) return true;
  const digest = createHash('sha256').update(seedKey, 'utf8').digest();
  const bucket = digest.readUInt32BE(0) / 0xffffffff;
  return bucket < ratio;
}

export function isUntrustedPathPattern(path: string, fieldLabels: FieldLabelMap): boolean {
  const normalized = path.replace(/\[\d+\]/g, '[*]');
  const direct = fieldLabels[path] ?? fieldLabels[normalized];
  if (direct && direct.integrityLevel === 'untrusted') return true;
  for (const [pattern, label] of Object.entries(fieldLabels)) {
    if (label.integrityLevel !== 'untrusted') continue;
    if (pattern === path || pattern === normalized) return true;
    if (
      path.startsWith(`${pattern}.`) ||
      normalized.startsWith(`${pattern}.`) ||
      path.startsWith(`${pattern}[`) ||
      normalized.startsWith(`${pattern}[`)
    ) {
      return true;
    }
  }
  return false;
}

function extractTaintedFragments(raw: string): string[] {
  const out: string[] = [];
  const trimmed = raw.trim();
  if (trimmed.length >= 6) out.push(trimmed);
  // Extract high-salience entity fragments (email / URL / account or secret prefixes) to prevent substring laundering.
  const entityRx =
    /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/[^\s"'<>]+|\b(?:ACCT|IBAN|WIRE|INV|PO|KEY|TOK|SECRET)[-_][A-Za-z0-9_-]{3,}\b)/gi;
  for (const m of trimmed.matchAll(entityRx)) {
    if (m[0] && m[0].length >= 6) out.push(m[0]);
  }
  return out;
}

/**
 * Detect whether a transform function copied raw text from a CaMeL-protected `untrusted` field
 * in `beforeState` into a trusted (non-untrusted) field in `afterState` (taint laundering).
 */
export function detectUntrustedTaintLaundering(
  beforeState: unknown,
  afterState: unknown,
  fieldLabels: FieldLabelMap,
): string | null {
  const untrustedValues = new Set<string>();
  const beforeTrustedStrings = new Map<string, string>();

  const collectBefore = (node: unknown, path: string): void => {
    if (node === null || node === undefined) return;
    if (typeof node === 'string') {
      if (isUntrustedPathPattern(path, fieldLabels)) {
        for (const frag of extractTaintedFragments(node)) {
          untrustedValues.add(frag);
        }
      } else {
        beforeTrustedStrings.set(path, node);
      }
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        collectBefore(node[i], `${path}[${i}]`);
      }
      return;
    }
    if (typeof node === 'object') {
      const obj = node as Record<string, unknown>;
      for (const key of Object.keys(obj)) {
        collectBefore(obj[key], path ? `${path}.${key}` : key);
      }
    }
  };
  collectBefore(beforeState, '');
  if (untrustedValues.size === 0) return null;

  let leakedPath: string | null = null;
  const scanAfter = (node: unknown, path: string): void => {
    if (leakedPath || node === null || node === undefined) return;
    if (typeof node === 'string') {
      if (isUntrustedPathPattern(path, fieldLabels)) return;
      if (beforeTrustedStrings.get(path) === node) return;
      for (const secret of untrustedValues) {
        if (node.includes(secret)) {
          leakedPath = path || '$';
          return;
        }
      }
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        scanAfter(node[i], `${path}[${i}]`);
        if (leakedPath) return;
      }
      return;
    }
    if (typeof node === 'object') {
      const obj = node as Record<string, unknown>;
      for (const key of Object.keys(obj)) {
        scanAfter(obj[key], path ? `${path}.${key}` : key);
        if (leakedPath) return;
      }
    }
  };
  scanAfter(afterState, '');
  return leakedPath;
}

/**
 * Check whether validation failure consists 100% of non-retryable input-redline error codes.
 * Fast-Fail short-circuit is allowed only when there is at least one error-level issue and every error code is in nonRetryableSet.
 */
export function matchAllNonRetryableErrorCodes(
  issues: ValidationIssue[] | undefined,
  nonRetryableSet: ReadonlySet<string>,
): string[] | null {
  if (nonRetryableSet.size === 0 || !issues || issues.length === 0) return null;
  const errorCodes = issues
    .filter((issue) => issue.severity === 'error')
    .map((issue) => issue.code);
  if (errorCodes.length === 0) return null;
  if (errorCodes.every((code) => nonRetryableSet.has(code))) {
    return Array.from(new Set(errorCodes));
  }
  return null;
}
