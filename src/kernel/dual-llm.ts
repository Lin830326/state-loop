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

/** 注入至 P-LLM（特權規劃器）狀態視圖的不透明未信任佔位符 */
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
 * 隔離未信任原始資料保險庫（UntrustedPayloadVault）：
 * 僅供無寫入權限之 Q-LLM 萃取器依 `refId` 讀取，P-LLM 永遠無法直接接觸原始 untrusted 位元組。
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
 * CaMeL 特權規劃器（P-LLM）狀態淨化器：
 * 遞迴走訪 State，將所有標記為 `untrusted` 的欄位替換為 `OpaqueRefPlaceholder`，
 * 並將原始內容隔離存入 `UntrustedPayloadVault`，從物理上下文徹底阻斷間接提示詞注入。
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
 * 確定性 Schema 去汙點閘口（Deterministic Schema Declassifier）：
 * 唯一允許將 Q-LLM 自 `untrusted` 萃取出的受限結構化結果升格為 `grounded` 的硬閘門。
 * 任何型別偏差、超出範圍、未在白名單或夾帶控制字元／換行的注入企圖均立即拒絕。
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
        `去汙點閘口拒絕 ${refId}：輸出必須嚴格屬於允許枚舉 [${schema.allowedValues.join(', ')}]`,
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
        `去汙點閘口拒絕 ${refId}：輸出必須為區間 [${schema.min}, ${schema.max}] 內之整數`,
      );
    }
  } else if (schema.kind === 'regex_bounded') {
    if (typeof rawExtraction !== 'string') {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `去汙點閘口拒絕 ${refId}：輸出必須為字串`,
      );
    }
    if (rawExtraction.length > schema.maxLength) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `去汙點閘口拒絕 ${refId}：輸出長度 (${rawExtraction.length}) 超過上限 (${schema.maxLength})`,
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
        `去汙點閘口拒絕 ${refId}：偵測到非法控制字元、換行或隱形 Unicode 注入`,
      );
    }
    // JS 呼叫端也可能直接傳 RegExp
    const pattern = schema.pattern as string | RegExp;
    const rawPattern = pattern instanceof RegExp ? pattern.source : String(pattern);
    const flags = pattern instanceof RegExp ? pattern.flags.replace(/[gy]/g, '') : '';
    const regex = new RegExp(`^(?:${rawPattern})$`, flags);
    if (!regex.test(rawExtraction)) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `去汙點閘口拒絕 ${refId}：輸出不符合正規語法限制 ${rawPattern}`,
      );
    }
  } else {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `去汙點閘口拒絕 ${refId}：不支援的 schema 類型`,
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
 * 執行隔離 Q-LLM 萃取並強制通過確定性去汙點閘口：
 * `qLlmExtractor` 僅能接收 `{ rawValue, schema }`，完全不具任何狀態寫入或工具呼叫能力。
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
      `找不到未信任資料控制碼 "${input.refId}"，拒絕執行隔離萃取`,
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
