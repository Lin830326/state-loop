import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type { StateValidator } from './types.ts';

// ============================================================================
// Class-B 實證批次驗收原語（Batch Grounded Contact-Sheet Verifier）
// 全領域無關、零外部依賴，透過可插拔拼盤器與審核器降低大規模多產物驗收成本。
// ============================================================================

/** 單一待實證驗收之產物標的 */
export interface GroundedAuditItem {
  itemId: string;
  label: string;
  artifactPath: string;
  metadata?: Record<string, unknown>;
}

/** 批次審核器針對單一標的回報之檢核結果 */
export interface BatchAuditFinding {
  itemId: string;
  passed: boolean;
  severity: 'error' | 'warning';
  code: string;
  message: string;
}

/** 外部拼盤器將一批標的合併為單張接觸表後的摘要 */
export interface BatchGroundedSheetResult {
  sheetPath: string;
  sheetSha256: string;
}

/** 全部批次審核通過後的總結報告（可銜接 capability.ts 簽發 verifier 憑證） */
export interface BatchGroundedPassSummary {
  validatorName: string;
  itemCount: number;
  batchCount: number;
  sheetDigests: string[];
  warningCount: number;
}

export interface BatchGroundedValidatorOptions<TState> {
  validatorName: string;
  /** 1. 從狀態前後差異萃取出本次需驗收的標的清單 */
  selectItems: (ctx: {
    before: TState;
    after: TState;
    params: Record<string, unknown>;
    actor: ActorContext;
  }) => GroundedAuditItem[];
  /** 2. 外部注入拼盤器（可呼叫任意本機 CLI／渲染器將 N 個標的合成 1 張接觸表） */
  composeBatchSheet: (items: GroundedAuditItem[]) => Promise<BatchGroundedSheetResult>;
  /** 3. 外部注入審核器（多模態 LLM、幾何檢查器或人工審核） */
  inspectBatchSheet: (input: {
    sheetPath: string;
    sheetSha256: string;
    items: GroundedAuditItem[];
  }) => Promise<BatchAuditFinding[]>;
  /** 每張接觸表上限（預設 12） */
  maxItemsPerSheet?: number;
  /** 若設為 true，批次內每個標的都必須在 findings 中有明確回報，遺漏視同 error（預設 true，fail-closed） */
  requireExplicitVerdictPerItem?: boolean;
  /** 若設為 true，強制接觸表檔案必須存在於磁碟且雜湊一致（預設 false，若檔案存在於磁碟仍會自動核對 SHA-256） */
  verifySheetOnDisk?: boolean;
  /** 選配：當所有批次皆無 error 時觸發（可銜接 capability.ts 簽發 verifier Ed25519 CapabilityToken） */
  onAllBatchesPassed?: (summary: BatchGroundedPassSummary) => Promise<void> | void;
}

function chunkItems<T>(items: T[], chunkSize: number): T[][] {
  const batches: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    batches.push(items.slice(i, i + chunkSize));
  }
  return batches;
}

function formatSheetTag(sheetSha256: string): string {
  const cleaned = sheetSha256.trim();
  return cleaned.length > 0 ? cleaned.slice(0, 8) : 'unknown';
}

/**
 * 建立領域無關的「批次接觸表實證驗收」狀態校驗器（對齊 VerificationSovereigntyClass = 'class_b_grounded'）：
 *   - 空變更自動跳過（0 次拼盤與審核呼叫）
 *   - 依 `maxItemsPerSheet` 自動切批，以極低 Token 完成大規模產物批次審核
 *   - `severity === 'error'` 阻斷提交並進入 `StateKernel.fulfill()` 自癒回饋與 `VeteranLesson` 沉澱
 *   - 僅有 `severity === 'warning'` 時放行提交，並於 `ValidationReport.issues` 完整保留告警與 `[sheet:<sha256前8碼>]` 追溯標記
 */
export function createBatchGroundedValidator<TState>(
  options: BatchGroundedValidatorOptions<TState>,
): StateValidator<TState> {
  const validatorName = options.validatorName.trim();
  if (!validatorName) {
    throw new Error('createBatchGroundedValidator 需要非空的 validatorName');
  }
  const maxItemsPerSheet = Math.max(1, Math.floor(options.maxItemsPerSheet ?? 12));
  const requireExplicitVerdictPerItem = options.requireExplicitVerdictPerItem ?? true;
  const verifySheetOnDisk = options.verifySheetOnDisk ?? false;

  return async (ctx): Promise<ValidationReport> => {
    const items = options.selectItems(ctx);
    if (items.length === 0) {
      return {
        ok: true,
        issues: [],
        summary: {
          [validatorName]: {
            sovereigntyClass: 'class_b_grounded',
            itemCount: 0,
            batchCount: 0,
            sheetDigests: [],
            warningCount: 0,
            errorCount: 0,
          },
        },
      };
    }

    const batches = chunkItems(items, maxItemsPerSheet);
    const issues: ValidationIssue[] = [];
    const sheetDigests: string[] = [];

    for (const batch of batches) {
      const sheet = await options.composeBatchSheet(batch);
      const rawDigest = typeof sheet.sheetSha256 === 'string' ? sheet.sheetSha256.trim().toLowerCase() : '';
      sheetDigests.push(rawDigest || sheet.sheetSha256);
      const sheetTag = formatSheetTag(rawDigest);

      if (!/^[a-f0-9]{64}$/.test(rawDigest)) {
        issues.push({
          code: `GROUNDED:${validatorName}:INVALID_SHEET_DIGEST`,
          severity: 'error',
          path: sheet.sheetPath || 'sheet',
          message: `接觸表 ${sheet.sheetPath} 缺乏合法的 64-hex SHA-256 摘要 [sheet:${sheetTag}]`,
        });
      } else if (sheet.sheetPath) {
        let onDiskExists = false;
        try {
          const st = await stat(sheet.sheetPath);
          onDiskExists = st.isFile();
        } catch {
          onDiskExists = false;
        }
        if (onDiskExists) {
          const fileBytes = await readFile(sheet.sheetPath);
          const actualSha = createHash('sha256').update(fileBytes).digest('hex');
          if (actualSha !== rawDigest) {
            issues.push({
              code: `GROUNDED:${validatorName}:SHEET_DIGEST_MISMATCH`,
              severity: 'error',
              path: sheet.sheetPath,
              message: `接觸表檔案磁碟 SHA-256 (${actualSha.slice(0, 8)}) 與宣告摘要 (${sheetTag}) 不符`,
            });
          }
        } else if (verifySheetOnDisk) {
          issues.push({
            code: `GROUNDED:${validatorName}:SHEET_FILE_MISSING`,
            severity: 'error',
            path: sheet.sheetPath,
            message: `找不到接觸表實體檔案 ${sheet.sheetPath} [sheet:${sheetTag}]`,
          });
        }
      }

      const findings = await options.inspectBatchSheet({
        sheetPath: sheet.sheetPath,
        sheetSha256: sheet.sheetSha256,
        items: batch,
      });

      const itemById = new Map<string, GroundedAuditItem>();
      for (const item of batch) {
        itemById.set(item.itemId, item);
      }
      const seenItemIds = new Set<string>();

      for (const finding of findings) {
        const targetItem = itemById.get(finding.itemId);
        if (!targetItem) {
          issues.push({
            code: `GROUNDED:${validatorName}:UNEXPECTED_ITEM_ID`,
            severity: 'error',
            path: finding.itemId || 'unknown',
            message: `批次審核結果回報了不屬於本批的標的 ID "${finding.itemId}" [sheet:${sheetTag}]`,
          });
          continue;
        }
        seenItemIds.add(finding.itemId);
        if (finding.passed) continue;

        const normalizedCode = finding.code.trim() || 'AUDIT_FAILED';
        issues.push({
          code: `GROUNDED:${validatorName}:${normalizedCode}`,
          severity: finding.severity,
          path: finding.itemId,
          message: `${finding.message} [sheet:${sheetTag}]`,
          hint: `檢視標的 "${targetItem.label}" (${targetItem.artifactPath}) 與批次接觸表 ${sheet.sheetPath}`,
        });
      }

      if (requireExplicitVerdictPerItem) {
        for (const item of batch) {
          if (!seenItemIds.has(item.itemId)) {
            issues.push({
              code: `GROUNDED:${validatorName}:MISSING_VERDICT`,
              severity: 'error',
              path: item.itemId,
              message: `標的 "${item.label}" (${item.itemId}) 未出現在批次審核結果中 [sheet:${sheetTag}]`,
              hint: `請確認審核器對批次接觸表 ${sheet.sheetPath} 內所有標的皆給出明確結論`,
            });
          }
        }
      }
    }

    const errorCount = issues.filter((i) => i.severity === 'error').length;
    const warningCount = issues.filter((i) => i.severity === 'warning').length;
    const ok = errorCount === 0;

    if (ok && options.onAllBatchesPassed) {
      await options.onAllBatchesPassed({
        validatorName,
        itemCount: items.length,
        batchCount: batches.length,
        sheetDigests: [...sheetDigests],
        warningCount,
      });
    }

    return {
      ok,
      issues,
      summary: {
        [validatorName]: {
          sovereigntyClass: 'class_b_grounded',
          itemCount: items.length,
          batchCount: batches.length,
          sheetDigests,
          warningCount,
          errorCount,
        },
      },
    };
  };
}
