import { createHash } from 'node:crypto';
import type { ValidationIssue } from '../core/types.ts';
import type { FieldLabelMap } from './aesa-types.ts';
import type { AlangRulePack } from './alang-pack.ts';

// ============================================================================
// StateKernel 內部安全與規則邊界引擎（自 kernel.ts 拆出之高內聚模組）
// 職責：安全路徑寫入、分層規格雜湊、確定性金絲雀分流、CaMeL 汙點搬運偵測、
//       以及不可自癒輸入紅線（Fast-Fail）判定。
// ============================================================================

export function setValueAtDotPath(root: unknown, dotPath: string, value: unknown): void {
  if (!root || typeof root !== 'object') {
    throw new Error('Tier-0 WASM 輸出寫回目標狀態必須為物件');
  }
  const parts = dotPath.split('.').filter(Boolean);
  if (parts.length === 0) {
    throw new Error('Tier-0 WASM statePath 不可為空');
  }
  let cursor = root as Record<string, unknown>;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`禁止存取危險屬性路徑：${key}`);
    }
    const next = cursor[key];
    if (!next || typeof next !== 'object') {
      cursor[key] = {};
    }
    cursor = cursor[key] as Record<string, unknown>;
  }
  const leaf = parts[parts.length - 1];
  if (leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') {
    throw new Error(`禁止寫入危險屬性路徑：${leaf}`);
  }
  cursor[leaf] = value;
}

/**
 * 分層契約雜湊：僅對非 `(world ...)` 的數值／狀態機／規則／記憶契約正規化求雜湊，
 * 避免單純推進 `world` 敘事與伏筆時把已結晶 Tool/Skill 全數打入 probation。
 */
export function computeRulePacksDigest(rulePacks: AlangRulePack[]): string {
  const hash = createHash('sha256');
  for (const pack of rulePacks) {
    hash.update(pack.name).update('\0').update(pack.getContractDigestSource()).update('\0');
  }
  return hash.digest('hex');
}

/** 完整規格雜湊（含 `(world ...)` 與所有單元原文） */
export function computeFullRulePacksDigest(rulePacks: AlangRulePack[]): string {
  const hash = createHash('sha256');
  for (const pack of rulePacks) {
    hash.update(pack.name).update('\0').update(pack.source).update('\0');
  }
  return hash.digest('hex');
}

/** 確定性金絲雀分流雜湊抽樣（同一 seedKey 與比例保證重現，零非確定性亂數） */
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
  // 擷取不可信文字中的高識別度實體片段（Email / URL / 帳戶或憑證前綴），防範子字串抽取洗白
  const entityRx =
    /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?:\/\/[^\s"'<>]+|\b(?:ACCT|IBAN|WIRE|INV|PO|KEY|TOK|SECRET)[-_][A-Za-z0-9_-]{3,}\b)/gi;
  for (const m of trimmed.matchAll(entityRx)) {
    if (m[0] && m[0].length >= 6) out.push(m[0]);
  }
  return out;
}

/**
 * 偵測轉換函式是否將 `beforeState` 中受 CaMeL Vault 保護之 `untrusted` 欄位原文
 * 複製到 `afterState` 的非 untrusted（可信）欄位中（防範汙點搬運洗白）。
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
 * 判斷驗證失敗是否「100% 由不可自癒的純輸入紅線錯誤碼構成」。
 * 唯有存在至少一筆 error 級 issue，且所有 error 級 code 皆落於 nonRetryableSet 時，才允許 Fast-Fail 短路。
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
