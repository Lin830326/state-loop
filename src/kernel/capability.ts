import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';

/** 主體安全格分類（與 A-Lang Ω flow 閘門主體綁定語意完全一致） */
export type PrincipalKind = 'human' | 'verifier' | 'agent' | 'any';

/**
 * 經 Ed25519 簽章之主體綁定能力憑證（Principal-Bound Capability Token）。
 * 欄位命名、順序與簽章前綴 ("alang-cap-v1:") 與 Go 版 A-Lang Ω 執行期 100% 位元組互通。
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

/** 尚未簽章之能力憑證草稿 */
export interface CapabilityTokenDraft {
  version?: number;
  principal_kind: PrincipalKind;
  principal_id: string;
  allowed_gates: string[];
  spec_hash?: string;
  fencing_token: number;
  ancestry_mask?: number;
  /** 絕對到期時間（Unix microseconds），0 表示不限期；若提供 ttlSeconds 則優先計算 */
  expires_unix_micro?: number;
  ttlSeconds?: number;
}

export type CapabilityErrorCode =
  | 'E_INVALID_CAPABILITY_SIG'
  | 'E_EXPIRED_CAPABILITY'
  | 'E_PRINCIPAL_UNAUTHORIZED'
  | 'E_REVOKED_CAPABILITY';

/** 主體能力憑證驗證失敗或金鑰撤銷時拋出的結構化安全錯誤 */
export class CapabilitySecurityError extends Error {
  readonly code: CapabilityErrorCode;

  constructor(code: CapabilityErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'CapabilitySecurityError';
    this.code = code;
  }
}

/** 偵測到過期或重放之單調圍欄權杖時拋出的結構化錯誤 */
export class StaleFencingTokenError extends Error {
  readonly code = 'E_STALE_FENCING_TOKEN';
  readonly scope: string;
  readonly incomingToken: number;
  readonly lastSeenToken: number;

  constructor(scope: string, incomingToken: number, lastSeenToken: number) {
    super(
      `E_STALE_FENCING_TOKEN: 作用域 "${scope}" 收到過期圍欄權杖 ${incomingToken}（必須嚴格大於目前水位 ${lastSeenToken}）`,
    );
    this.name = 'StaleFencingTokenError';
    this.scope = scope;
    this.incomingToken = incomingToken;
    this.lastSeenToken = lastSeenToken;
  }
}

const CAPABILITY_DOMAIN_PREFIX = 'alang-cap-v1:';
// RFC 8410 Ed25519 PKCS#8 (16-byte header + 32-byte seed) 與 SPKI (12-byte header + 32-byte pub)
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function parseHexBytes(hex: string, label: string): Buffer {
  const clean = hex.trim();
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new CapabilitySecurityError('E_INVALID_CAPABILITY_SIG', `無效的 ${label} 十六進位格式`);
  }
  return Buffer.from(clean, 'hex');
}

function importEd25519PrivateKey(privHex: string): { privateKey: KeyObject; pubKeyHex: string } {
  const raw = parseHexBytes(privHex, 'Ed25519 私鑰');
  let seed: Buffer;
  if (raw.length === 32) {
    seed = raw;
  } else if (raw.length === 64) {
    // Go crypto/ed25519 64-byte 私鑰格式為 seed(32B) || pub(32B)
    seed = raw.subarray(0, 32);
  } else {
    throw new CapabilitySecurityError(
      'E_INVALID_CAPABILITY_SIG',
      `Ed25519 私鑰長度無效（需為 32 或 64 bytes，實際 ${raw.length} bytes）`,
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
  const raw = parseHexBytes(pubHex, 'Ed25519 公鑰');
  if (raw.length !== 32) {
    throw new CapabilitySecurityError(
      'E_INVALID_CAPABILITY_SIG',
      `Ed25519 公鑰長度無效（需為 32 bytes，實際 ${raw.length} bytes）`,
    );
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
}

/**
 * 產生全新的 Ed25519 公私鑰對（十六進位編碼）：
 *   - pubKeyHex: 64-hex (32-byte raw public key)
 *   - privKeyHex: 128-hex (64-byte seed || pub，與 Go `alang a2a keygen` / `bus send` 完全互通)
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

/** 產生與 Go `capabilityPayloadBytes` 100% 位元組一致之規範簽章訊息 */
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

/** 以 Ed25519 私鑰簽發主體綁定能力憑證 */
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
  /** 選配自訂目前時間（Unix microseconds），預設取系統時鐘 */
  nowUnixMicro?: number;
}

/** 驗證能力憑證的 Ed25519 簽章、有效期、規格雜湊、主體類別與閘門授權 */
export function verifyCapabilityToken(
  token: CapabilityToken,
  options?: VerifyCapabilityOptions,
): void {
  const publicKey = importEd25519PublicKey(token.pub_key);
  const sigBuf = parseHexBytes(token.sig ?? '', 'Ed25519 簽章');
  if (sigBuf.length !== 64) {
    throw new CapabilitySecurityError(
      'E_INVALID_CAPABILITY_SIG',
      `Ed25519 簽章長度無效（需為 64 bytes，實際 ${sigBuf.length} bytes）`,
    );
  }

  const payload = buildCapabilityPayloadBytes(token);
  if (!cryptoVerify(null, payload, publicKey, sigBuf)) {
    throw new CapabilitySecurityError('E_INVALID_CAPABILITY_SIG', 'Ed25519 簽章驗證失敗');
  }

  const nowMicro = options?.nowUnixMicro ?? Date.now() * 1000;
  if (token.expires_unix_micro > 0 && nowMicro > token.expires_unix_micro) {
    throw new CapabilitySecurityError(
      'E_EXPIRED_CAPABILITY',
      `能力憑證已於 ${token.expires_unix_micro} 過期`,
    );
  }

  if (options?.expectedSpecHash && token.spec_hash !== options.expectedSpecHash) {
    throw new CapabilitySecurityError(
      'E_PRINCIPAL_UNAUTHORIZED',
      `規格雜湊不符（憑證為 "${token.spec_hash}"，預期為 "${options.expectedSpecHash}"）`,
    );
  }

  const reqPrincipal = options?.requiredPrincipal?.trim() as PrincipalKind | undefined;
  if (reqPrincipal && reqPrincipal !== 'any') {
    if (token.principal_kind !== reqPrincipal) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `此閘門要求主體 "${reqPrincipal}"，但憑證主體為 "${token.principal_kind}"（禁止自簽或越權）`,
      );
    }
  }

  const reqGate = options?.requiredGate?.trim();
  if (reqGate && !token.allowed_gates.includes(reqGate)) {
    throw new CapabilitySecurityError(
      'E_PRINCIPAL_UNAUTHORIZED',
      `能力憑證未授權通過閘門 "${reqGate}"`,
    );
  }
}

/** 將父憑證縮限至更窄的閘門子集合並重新簽章（嚴禁提權） */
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
        `無法以父憑證未持有之閘門 "${g}" 進行縮限提權`,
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

/** 對任意二進位或 UTF-8 負載執行分離式 Ed25519 簽章（供結晶 Action 與二進位產物防竄改使用） */
export function signDetachedEd25519(
  payload: Uint8Array | string,
  privKeyHex: string,
): { sigHex: string; pubKeyHex: string } {
  const { privateKey, pubKeyHex } = importEd25519PrivateKey(privKeyHex);
  const buf = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
  const sig = cryptoSign(null, buf, privateKey);
  return { sigHex: sig.toString('hex'), pubKeyHex };
}

/** 驗證分離式 Ed25519 簽章 */
export function verifyDetachedEd25519(
  payload: Uint8Array | string,
  sigHex: string,
  pubKeyHex: string,
): boolean {
  try {
    const publicKey = importEd25519PublicKey(pubKeyHex);
    const sigBuf = parseHexBytes(sigHex, 'Ed25519 簽章');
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
 * 動態能力憑證毫秒級撤銷清單（CRL）：
 * 支援即時封鎖外洩之主體公鑰或特定單一憑證簽章，立即阻斷飛行中尚未過期之 Token；
 * 支援選配持久化回呼與 hydrate() 防止冷重啟後撤銷清單歸零。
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
        `主體公鑰已被即時撤銷（原因：${pubEntry.reason}）`,
      );
    }
    const sig = (token.sig ?? '').trim().toLowerCase();
    const sigEntry = this.revokedSigs.get(sig);
    if (sigEntry) {
      throw new CapabilitySecurityError(
        'E_REVOKED_CAPABILITY',
        `該能力憑證簽章已被撤銷（原因：${sigEntry.reason}）`,
      );
    }
  }
}

/**
 * 嚴格單調遞增圍欄序號器（Monotonic Fencing Sequencer）：
 * 針對每個作用域（如 `${domain}::${tenantId}`）保證圍欄權杖只增不減，
 * 徹底根除殭屍執行緒延遲寫入、ABA 版本回繞與跨進程腦裂重放。
 */
export class MonotonicFencingSequencer {
  private readonly watermarks = new Map<string, number>();

  current(scope: string): number {
    return this.watermarks.get(scope) ?? 0;
  }

  /** 由持久化儲存還原水位（取較大值以保證單調不退化） */
  hydrateWatermark(scope: string, token: number): void {
    if (!Number.isSafeInteger(token) || token < 0) return;
    const prev = this.watermarks.get(scope) ?? 0;
    if (token > prev) {
      this.watermarks.set(scope, token);
    }
  }

  /** 核發下一個嚴格遞增的圍欄權杖 */
  issueNext(scope: string): number {
    const next = (this.watermarks.get(scope) ?? 0) + 1;
    this.watermarks.set(scope, next);
    return next;
  }

  /** 僅檢驗是否嚴格大於當前水位（不推進水位，用於提交前預檢） */
  assertFresh(scope: string, incomingToken: number): void {
    const lastSeen = this.watermarks.get(scope) ?? 0;
    if (!Number.isSafeInteger(incomingToken) || incomingToken <= lastSeen) {
      throw new StaleFencingTokenError(scope, incomingToken, lastSeen);
    }
  }

  /** 檢驗並原子推進水位；若 incomingToken <= lastSeen 立即拋出 E_STALE_FENCING_TOKEN */
  validateAndAdvance(scope: string, incomingToken: number): number {
    this.assertFresh(scope, incomingToken);
    this.watermarks.set(scope, incomingToken);
    return incomingToken;
  }
}
