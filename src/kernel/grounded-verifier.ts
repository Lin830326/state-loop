import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type { StateValidator } from './types.ts';

// ============================================================================
// Class-B Batch Grounded Contact-Sheet Verifier
// Domain-agnostic, zero-dependency verifier using pluggable sheet composers and
// inspectors to reduce multi-artifact verification cost at scale.
// ============================================================================

/** Single artifact target awaiting grounded verification. */
export interface GroundedAuditItem {
  itemId: string;
  label: string;
  artifactPath: string;
  metadata?: Record<string, unknown>;
}

/** Per-item finding reported by the batch inspector. */
export interface BatchAuditFinding {
  itemId: string;
  passed: boolean;
  severity: 'error' | 'warning';
  code: string;
  message: string;
}

/** Summary returned after an external composer merges items into one contact sheet. */
export interface BatchGroundedSheetResult {
  sheetPath: string;
  sheetSha256: string;
}

/** Summary report emitted after all batches pass (can feed into capability.ts verifier token signing). */
export interface BatchGroundedPassSummary {
  validatorName: string;
  itemCount: number;
  batchCount: number;
  sheetDigests: string[];
  warningCount: number;
}

export interface BatchGroundedValidatorOptions<TState> {
  validatorName: string;
  /** 1. Extract the list of items to verify from the before/after state diff. */
  selectItems: (ctx: {
    before: TState;
    after: TState;
    params: Record<string, unknown>;
    actor: ActorContext;
  }) => GroundedAuditItem[];
  /** 2. Externally injected composer (may invoke any local CLI/renderer to combine N items into 1 contact sheet). */
  composeBatchSheet: (items: GroundedAuditItem[]) => Promise<BatchGroundedSheetResult>;
  /** 3. Externally injected inspector (multimodal LLM, geometry checker, or human reviewer). */
  inspectBatchSheet: (input: {
    sheetPath: string;
    sheetSha256: string;
    items: GroundedAuditItem[];
  }) => Promise<BatchAuditFinding[]>;
  /** Maximum items per contact sheet (default 12). */
  maxItemsPerSheet?: number;
  /** If true, every item in a batch must have an explicit verdict in findings; omissions count as error (default true, fail-closed). */
  requireExplicitVerdictPerItem?: boolean;
  /** If true, require the contact sheet file to exist on disk with matching hash (default false; if present on disk, SHA-256 is still verified). */
  verifySheetOnDisk?: boolean;
  /** Optional: invoked when all batches complete with zero errors (e.g. to sign a verifier Ed25519 CapabilityToken). */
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
 * Create a domain-agnostic batch contact-sheet grounded state validator (aligned with VerificationSovereigntyClass = 'class_b_grounded'):
 *   - Skips empty diffs automatically (0 compose/inspect calls)
 *   - Chunks items by `maxItemsPerSheet` to audit large artifact sets at low token cost
 *   - `severity === 'error'` blocks commit and feeds into `StateKernel.fulfill()` self-healing & `VeteranLesson`
 *   - Warning-only findings allow commit while preserving `[sheet:<8-char sha256>]` traceability in `ValidationReport.issues`
 */
export function createBatchGroundedValidator<TState>(
  options: BatchGroundedValidatorOptions<TState>,
): StateValidator<TState> {
  const validatorName = options.validatorName.trim();
  if (!validatorName) {
    throw new Error('createBatchGroundedValidator requires a non-empty validatorName');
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
          message: `Contact sheet ${sheet.sheetPath} lacks a valid 64-hex SHA-256 digest [sheet:${sheetTag}]`,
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
              message: `Contact sheet on-disk SHA-256 (${actualSha.slice(0, 8)}) does not match declared digest (${sheetTag})`,
            });
          }
        } else if (verifySheetOnDisk) {
          issues.push({
            code: `GROUNDED:${validatorName}:SHEET_FILE_MISSING`,
            severity: 'error',
            path: sheet.sheetPath,
            message: `Contact sheet file not found on disk: ${sheet.sheetPath} [sheet:${sheetTag}]`,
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
            message: `Batch inspection reported item ID "${finding.itemId}" which is not in this batch [sheet:${sheetTag}]`,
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
          hint: `Inspect item "${targetItem.label}" (${targetItem.artifactPath}) and contact sheet ${sheet.sheetPath}`,
        });
      }

      if (requireExplicitVerdictPerItem) {
        for (const item of batch) {
          if (!seenItemIds.has(item.itemId)) {
            issues.push({
              code: `GROUNDED:${validatorName}:MISSING_VERDICT`,
              severity: 'error',
              path: item.itemId,
              message: `Item "${item.label}" (${item.itemId}) is missing a verdict in batch inspection results [sheet:${sheetTag}]`,
              hint: `Ensure the inspector emits an explicit verdict for every item in contact sheet ${sheet.sheetPath}`,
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
