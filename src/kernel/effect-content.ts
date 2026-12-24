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

/** 判斷兩次操作內容是否相同時使用：不可信欄位（信件內文等）本來就會變動，不列入 */
export function comparableInput(input: unknown): string {
  const entries = Object.entries((input ?? {}) as Record<string, unknown>).filter(
    ([, v]) => (v as { __opaqueUntrustedRef?: unknown } | null)?.__opaqueUntrustedRef !== true,
  );
  return canonicalJson(JSON.parse(JSON.stringify(Object.fromEntries(entries))));
}

/** 0.9.x 在工具沒有指定冪等鍵時，自動以輸入內容雜湊產生的鍵 */
export function legacyContentHashKey(toolName: string, input: unknown): string {
  return `${toolName}:${sha256Hex(canonicalJson(input)).slice(0, 24)}`;
}

interface LegacyField {
  type: string;
  /** 字串一律用雜湊，欄位改為不可信（或改回可信）後仍能比對 */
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
 * 沒有單號的舊紀錄與新請求是否可能是同一筆；只有查得到的差異才算不同，其餘交由人工判斷。
 * 改名、移除或改型別的欄位無從比較，不能當成差異；不可信欄位（信件內文等）重送時可能改寫，
 * 只有在沒有其他欄位可比時才看它。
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

/** 帳本 legacy_match 欄位的值：以工具名開頭，之後是內容雜湊 */
export function legacyMatchValue(toolName: string, input: unknown): string {
  return `${toolName}\n${sha256Hex(canonicalJson(JSON.parse(JSON.stringify(input ?? {}))))}`;
}
