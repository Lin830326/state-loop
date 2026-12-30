import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';

/** Principal security lattice classification (aligned with A-Lang Ω flow gate principal binding). */
export type PrincipalKind = 'human' | 'verifier' | 'agent' | 'any';

/**
 * Ed25519-signed Principal-Bound Capability Token.
 * Field names, ordering, and signing prefix ("alang-cap-v1:") are 100% byte-compatible with the Go A-Lang Ω runtime.
 */
export interface CapabilityToken {
  version: number;
  principal_kind: PrincipalKind;
  principal_id: string;
  allowed_gates: string[];
  spec_hash: string;
  fencing_token: number;
  ancestry_mask?: number;
  expires_unix_micro: number;
  pub_key: string;
  sig: string;
}

/** Unsigned capability token draft. */
export interface CapabilityTokenDraft {
  version?: number;
  principal_kind: PrincipalKind;
  principal_id: string;
  allowed_gates: string[];
  spec_hash?: string;
  fencing_token: number;
  ancestry_mask?: number;
  /** Absolute expiry (Unix microseconds), 0 means no expiry; ttlSeconds takes precedence if provided. */
  expires_unix_micro?: number;
  ttlSeconds?: number;
}

export type CapabilityErrorCode =
  | 'E_INVALID_CAPABILITY_SIG'
  | 'E_EXPIRED_CAPABILITY'
  | 'E_PRINCIPAL_UNAUTHORIZED'
  | 'E_REVOKED_CAPABILITY';

/** Structured security error thrown on capability verification failure or key revocation. */
export class CapabilitySecurityError extends Error {
  readonly code: CapabilityErrorCode;

  constructor(code: CapabilityErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'CapabilitySecurityError';
    this.code = code;
  }
}

/** Structured error thrown when a stale or replayed monotonic fencing token is detected. */
export class StaleFencingTokenError extends Error {
  readonly code = 'E_STALE_FENCING_TOKEN';
  readonly scope: string;
  readonly incomingToken: number;
  readonly lastSeenToken: number;

  constructor(scope: string, incomingToken: number, lastSeenToken: number) {
    super(
      `E_STALE_FENCING_TOKEN: Scope "${scope}" received stale fencing token ${incomingToken} (must be strictly greater than watermark ${lastSeenToken})`,
    );
    this.name = 'StaleFencingTokenError';
    this.scope = scope;
    this.incomingToken = incomingToken;
    this.lastSeenToken = lastSeenToken;
  }
}

const CAPABILITY_DOMAIN_PREFIX = 'alang-cap-v1:';
// RFC 8410 Ed25519 PKCS#8 (16-byte header + 32-byte seed) and SPKI (12-byte header + 32-byte pub)
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function parseHexBytes(hex: string, label: string): Buffer {
  const clean = hex.trim();
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new CapabilitySecurityError('E_INVALID_CAPABILITY_SIG', `Invalid hex format for ${label}`);
  }
  return Buffer.from(clean, 'hex');
}

function importEd25519PrivateKey(privHex: string): { privateKey: KeyObject; pubKeyHex: string } {
  const raw = parseHexBytes(privHex, 'Ed25519 private key');
  let seed: Buffer;
  if (raw.length === 32) {
    seed = raw;
  } else if (raw.length === 64) {
    // Go crypto/ed25519 64-byte private key format: seed(32B) || pub(32B)
    seed = raw.subarray(0, 32);
  } else {
    throw new CapabilitySecurityError(
      'E_INVALID_CAPABILITY_SIG',
      `Invalid Ed25519 private key length (expected 32 or 64 bytes, got ${raw.length} bytes)`,
    );
  }
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const pubRaw = spkiDer.subarray(spkiDer.length - 32);
  return { privateKey, pubKeyHex: pubRaw.toString('hex') };
}

function importEd25519PublicKey(pubHex: string): KeyObject {
  const raw = parseHexBytes(pubHex, 'Ed25519 public key');
  if (raw.length !== 32) {
    throw new CapabilitySecurityError(
      'E_INVALID_CAPABILITY_SIG',
      `Invalid Ed25519 public key length (expected 32 bytes, got ${raw.length} bytes)`,
    );
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
}

/**
 * Generate a new Ed25519 key pair (hex-encoded):
 *   - pubKeyHex: 64-hex (32-byte raw public key)
 *   - privKeyHex: 128-hex (64-byte seed || pub, compatible with Go `alang a2a keygen` / `bus send`)
 */
export function generateEd25519KeyPairHex(): { pubKeyHex: string; privKeyHex: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8Der = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pubRaw = spkiDer.subarray(spkiDer.length - 32);
  const seedRaw = pkcs8Der.subarray(pkcs8Der.length - 32);
  return {
    pubKeyHex: pubRaw.toString('hex'),
    privKeyHex: Buffer.concat([seedRaw, pubRaw]).toString('hex'),
  };
}

/** Build the canonical signing payload byte-identical to Go `capabilityPayloadBytes`. */
export function buildCapabilityPayloadBytes(tok: CapabilityToken): Buffer {
  const body: Record<string, unknown> = {
    version: tok.version,
    principal_kind: tok.principal_kind,
    principal_id: tok.principal_id,
    allowed_gates: Array.isArray(tok.allowed_gates) ? tok.allowed_gates : [],
    spec_hash: tok.spec_hash ?? '',
    fencing_token: tok.fencing_token,
  };
  if (typeof tok.ancestry_mask === 'number' && tok.ancestry_mask > 0) {
    body.ancestry_mask = tok.ancestry_mask;
  }
  body.expires_unix_micro = tok.expires_unix_micro ?? 0;
  body.pub_key = tok.pub_key;
  return Buffer.from(CAPABILITY_DOMAIN_PREFIX + JSON.stringify(body), 'utf8');
}

/** Sign a Principal-Bound Capability Token with an Ed25519 private key. */
export function signCapabilityToken(
  draft: CapabilityTokenDraft,
  privKeyHex: string,
): CapabilityToken {
  const { privateKey, pubKeyHex } = importEd25519PrivateKey(privKeyHex);
  const expiresMicro =
    typeof draft.ttlSeconds === 'number' && draft.ttlSeconds > 0
      ? Math.floor((Date.now() + draft.ttlSeconds * 1000) * 1000)
      : (draft.expires_unix_micro ?? 0);

  const token: CapabilityToken = {
    version: draft.version ?? 1,
    principal_kind: draft.principal_kind,
    principal_id: draft.principal_id,
    allowed_gates: [...(draft.allowed_gates ?? [])],
    spec_hash: draft.spec_hash ?? '',
    fencing_token: draft.fencing_token,
    ...(typeof draft.ancestry_mask === 'number' && draft.ancestry_mask > 0
      ? { ancestry_mask: draft.ancestry_mask }
      : {}),
    expires_unix_micro: expiresMicro,
    pub_key: pubKeyHex,
    sig: '',
  };

  const payload = buildCapabilityPayloadBytes(token);
  const sigBuf = cryptoSign(null, payload, privateKey);
  token.sig = sigBuf.toString('hex');
  return token;
}

export interface VerifyCapabilityOptions {
  requiredPrincipal?: PrincipalKind;
  requiredGate?: string;
  expectedSpecHash?: string;
  /** Optional custom current time (Unix microseconds); defaults to system clock. */
  nowUnixMicro?: number;
}

/** Verify capability token Ed25519 signature, expiration, spec hash, principal kind, and gate authorization. */
export function verifyCapabilityToken(
  token: CapabilityToken,
  options?: VerifyCapabilityOptions,
): void {
  const publicKey = importEd25519PublicKey(token.pub_key);
  const sigBuf = parseHexBytes(token.sig ?? '', 'Ed25519 signature');
  if (sigBuf.length !== 64) {
    throw new CapabilitySecurityError(
      'E_INVALID_CAPABILITY_SIG',
      `Invalid Ed25519 signature length (expected 64 bytes, got ${sigBuf.length} bytes)`,
    );
  }

  const payload = buildCapabilityPayloadBytes(token);
  if (!cryptoVerify(null, payload, publicKey, sigBuf)) {
    throw new CapabilitySecurityError('E_INVALID_CAPABILITY_SIG', 'Ed25519 signature verification failed');
  }

  const nowMicro = options?.nowUnixMicro ?? Date.now() * 1000;
  if (token.expires_unix_micro > 0 && nowMicro > token.expires_unix_micro) {
    throw new CapabilitySecurityError(
      'E_EXPIRED_CAPABILITY',
      `Capability token expired at ${token.expires_unix_micro}`,
    );
  }

  if (options?.expectedSpecHash && token.spec_hash !== options.expectedSpecHash) {
    throw new CapabilitySecurityError(
      'E_PRINCIPAL_UNAUTHORIZED',
      `Spec hash mismatch (token has "${token.spec_hash}", expected "${options.expectedSpecHash}")`,
    );
  }

  const reqPrincipal = options?.requiredPrincipal?.trim() as PrincipalKind | undefined;
  if (reqPrincipal && reqPrincipal !== 'any') {
    if (token.principal_kind !== reqPrincipal) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `Gate requires principal "${reqPrincipal}", but token principal is "${token.principal_kind}" (self-signing or privilege escalation forbidden)`,
      );
    }
  }

  const reqGate = options?.requiredGate?.trim();
  if (reqGate && !token.allowed_gates.includes(reqGate)) {
    throw new CapabilitySecurityError(
      'E_PRINCIPAL_UNAUTHORIZED',
      `Capability token is not authorized for gate "${reqGate}"`,
    );
  }
}

/** Attenuate a parent token to a narrower subset of gates and re-sign (privilege escalation forbidden). */
export function attenuateCapabilityToken(
  parent: CapabilityToken,
  narrowerGates: string[],
  privKeyHex: string,
): CapabilityToken {
  verifyCapabilityToken(parent);
  const deduped: string[] = [];
  for (const g of narrowerGates) {
    if (!parent.allowed_gates.includes(g)) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `Cannot attenuate with gate "${g}" not held by parent token`,
      );
    }
    if (!deduped.includes(g)) {
      deduped.push(g);
    }
  }
  return signCapabilityToken(
    {
      version: parent.version,
      principal_kind: parent.principal_kind,
      principal_id: parent.principal_id,
      allowed_gates: deduped,
      spec_hash: parent.spec_hash,
      fencing_token: parent.fencing_token,
      ancestry_mask: parent.ancestry_mask,
      expires_unix_micro: parent.expires_unix_micro,
    },
    privKeyHex,
  );
}

/** Create a detached Ed25519 signature over arbitrary binary or UTF-8 payload (for crystallized actions and artifacts). */
export function signDetachedEd25519(
  payload: Uint8Array | string,
  privKeyHex: string,
): { sigHex: string; pubKeyHex: string } {
  const { privateKey, pubKeyHex } = importEd25519PrivateKey(privKeyHex);
  const buf = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
  const sig = cryptoSign(null, buf, privateKey);
  return { sigHex: sig.toString('hex'), pubKeyHex };
}

/** Verify a detached Ed25519 signature. */
export function verifyDetachedEd25519(
  payload: Uint8Array | string,
  sigHex: string,
  pubKeyHex: string,
): boolean {
  try {
    const publicKey = importEd25519PublicKey(pubKeyHex);
    const sigBuf = parseHexBytes(sigHex, 'Ed25519 signature');
    if (sigBuf.length !== 64) return false;
    const buf = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
    return cryptoVerify(null, buf, publicKey, sigBuf);
  } catch {
    return false;
  }
}

export interface PersistedRevocationRecord {
  kind: 'pub_key' | 'sig';
  value: string;
  revokedAt: string;
  reason: string;
}

/**
 * Dynamic millisecond-latency Capability Revocation List (CRL):
 * Immediately blocks compromised public keys or specific token signatures, invalidating in-flight tokens.
 * Supports optional persistence hooks and hydrate() to survive cold restarts.
 */
export class CapabilityRevocationRegistry {
  private readonly revokedPubKeys = new Map<string, { revokedAt: string; reason: string }>();
  private readonly revokedSigs = new Map<string, { revokedAt: string; reason: string }>();
  private onPersist?: (record: PersistedRevocationRecord) => void;

  setPersistenceHook(hook: (record: PersistedRevocationRecord) => void): void {
    this.onPersist = hook;
  }

  hydrate(records: PersistedRevocationRecord[]): void {
    for (const rec of records) {
      const normalized = rec.value.trim().toLowerCase();
      if (!normalized) continue;
      if (rec.kind === 'pub_key') {
        this.revokedPubKeys.set(normalized, { revokedAt: rec.revokedAt, reason: rec.reason });
      } else if (rec.kind === 'sig') {
        this.revokedSigs.set(normalized, { revokedAt: rec.revokedAt, reason: rec.reason });
      }
    }
  }

  revokePublicKey(pubKeyHex: string, reason = 'manual_revocation'): void {
    const normalized = pubKeyHex.trim().toLowerCase();
    const revokedAt = new Date().toISOString();
    this.revokedPubKeys.set(normalized, { revokedAt, reason });
    this.onPersist?.({ kind: 'pub_key', value: normalized, revokedAt, reason });
  }

  revokeTokenSignature(sigHex: string, reason = 'manual_revocation'): void {
    const normalized = sigHex.trim().toLowerCase();
    const revokedAt = new Date().toISOString();
    this.revokedSigs.set(normalized, { revokedAt, reason });
    this.onPersist?.({ kind: 'sig', value: normalized, revokedAt, reason });
  }

  isRevoked(token: Pick<CapabilityToken, 'pub_key' | 'sig'>): boolean {
    const pub = (token.pub_key ?? '').trim().toLowerCase();
    const sig = (token.sig ?? '').trim().toLowerCase();
    return this.revokedPubKeys.has(pub) || this.revokedSigs.has(sig);
  }

  assertNotRevoked(token: Pick<CapabilityToken, 'pub_key' | 'sig'>): void {
    const pub = (token.pub_key ?? '').trim().toLowerCase();
    const pubEntry = this.revokedPubKeys.get(pub);
    if (pubEntry) {
      throw new CapabilitySecurityError(
        'E_REVOKED_CAPABILITY',
        `Principal public key has been revoked (reason: ${pubEntry.reason})`,
      );
    }
    const sig = (token.sig ?? '').trim().toLowerCase();
    const sigEntry = this.revokedSigs.get(sig);
    if (sigEntry) {
      throw new CapabilitySecurityError(
        'E_REVOKED_CAPABILITY',
        `Capability token signature has been revoked (reason: ${sigEntry.reason})`,
      );
    }
  }
}

/**
 * Strictly Monotonic Fencing Sequencer:
 * Guarantees fencing tokens per scope (e.g. `${domain}::${tenantId}`) only increase,
 * preventing zombie delayed writes, ABA version wraparound, and split-brain replay.
 */
export class MonotonicFencingSequencer {
  private readonly watermarks = new Map<string, number>();

  current(scope: string): number {
    return this.watermarks.get(scope) ?? 0;
  }

  /** Hydrate watermark from persistent storage (keeps the max to preserve monotonicity). */
  hydrateWatermark(scope: string, token: number): void {
    if (!Number.isSafeInteger(token) || token < 0) return;
    const prev = this.watermarks.get(scope) ?? 0;
    if (token > prev) {
      this.watermarks.set(scope, token);
    }
  }

  /** Issue the next strictly increasing fencing token. */
  issueNext(scope: string): number {
    const next = (this.watermarks.get(scope) ?? 0) + 1;
    this.watermarks.set(scope, next);
    return next;
  }

  /** Check that incomingToken is strictly greater than current watermark without advancing it. */
  assertFresh(scope: string, incomingToken: number): void {
    const lastSeen = this.watermarks.get(scope) ?? 0;
    if (!Number.isSafeInteger(incomingToken) || incomingToken <= lastSeen) {
      throw new StaleFencingTokenError(scope, incomingToken, lastSeen);
    }
  }

  /** Validate and atomically advance watermark; throws E_STALE_FENCING_TOKEN if incomingToken <= lastSeen. */
  validateAndAdvance(scope: string, incomingToken: number): number {
    this.assertFresh(scope, incomingToken);
    this.watermarks.set(scope, incomingToken);
    return incomingToken;
  }
}
