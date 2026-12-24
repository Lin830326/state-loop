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

/** 帳本 legacy_match 欄位的值：以工具名開頭，之後是內容雜湊 */
export function legacyMatchValue(toolName: string, input: unknown): string {
  return `${toolName}\n${sha256Hex(comparableInput(input))}`;
}
