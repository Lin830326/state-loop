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

/**
 * 比對 0.9.x 舊紀錄用的欄位值（欄位名 → 正規化內容）。
 * 不可信欄位（信件內文等）重送時可能改寫，有其他欄位可比時不列入，寧可多問也不要重付；
 * 只有不可信欄位時才比對其雜湊，否則任何新內容都會被當成同一筆。
 */
export function legacyFieldValues(input: unknown): Map<string, string> {
  const entries = Object.entries(JSON.parse(JSON.stringify(input ?? {})) as Record<string, unknown>);
  const isOpaque = (v: unknown): v is { sha256?: string } =>
    (v as { __opaqueUntrustedRef?: unknown } | null)?.__opaqueUntrustedRef === true;
  const trusted = entries.filter(([, v]) => !isOpaque(v));
  return new Map(
    (trusted.length > 0 ? trusted : entries)
      .map(([k, v]): [string, string] => [k, isOpaque(v) ? `sha256:${v.sha256}` : canonicalJson(v)])
      .sort(([a], [b]) => (a < b ? -1 : 1)),
  );
}

/** 帳本 legacy_match 欄位的值：以工具名開頭，之後是內容雜湊 */
export function legacyMatchValue(toolName: string, input: unknown): string {
  return `${toolName}\n${sha256Hex(JSON.stringify([...legacyFieldValues(input)]))}`;
}
