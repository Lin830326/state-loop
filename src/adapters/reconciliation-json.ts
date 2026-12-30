import { assertPermission } from '../core/adapter.ts';
import type { HostStateAdapter } from '../core/adapter.ts';
import type {
  ActorContext,
  CandidateArtifact,
  CommitRecord,
  DraftRecord,
  RollbackRecord,
  SnapshotBundle,
  ValidationIssue,
  ValidationReport,
} from '../core/types.ts';

export interface ReconciliationEntry {
  entryId: string;
  tenantId: string;
  entityId: string;
  period: string;
  accountCode: string;
  description: string;
  /** Amount stored in integer cents to avoid floating-point rounding errors. */
  amountCents: number;
}

export interface ReconciliationSnapshot {
  period: string;
  entityId: string;
  currency: string;
  bankEntries: ReconciliationEntry[];
  ledgerEntries: ReconciliationEntry[];
}

export interface ReconciliationAnomaly {
  entryId: string;
  reason: string;
  expectedCents: number;
  actualCents: number;
  deltaCents: number;
}

export interface ReconciliationAdjustment {
  accountCode: string;
  memo: string;
  debitCents: number;
  creditCents: number;
}

export interface ReconciliationPayload {
  period: string;
  entityId: string;
  currency: string;
  summary: {
    bankTotalCents: number;
    ledgerTotalCents: number;
    netVarianceCents: number;
    totalDebitCents: number;
    totalCreditCents: number;
  };
  anomalies: ReconciliationAnomaly[];
  adjustments: ReconciliationAdjustment[];
}

// Use type instead of interface: interfaces lack implicit index signatures for CommitRecord<Record<string, unknown>>.
export type ReconciliationCommitMeta = {
  period: string;
  entityId: string;
  approvedBy: string;
  netVarianceCents: number;
  adjustmentCount: number;
};

export interface ReconciliationVersionState {
  version: number;
  postedAdjustments: ReconciliationAdjustment[];
  period: string;
  entityId: string;
  committedBy: string;
  approvedBy: string;
  committedAt: string;
  draftId: string;
}

const DEFAULT_BANK_ENTRIES: ReconciliationEntry[] = [
  {
    entryId: 'BNK-202612-01',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2026-12',
    accountCode: '1102',
    description: 'Bank statement: vendor wire receipt',
    amountCents: 100000,
  },
  {
    entryId: 'BNK-202612-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2026-12',
    accountCode: '6120',
    description: 'Bank auto-deducted wire transfer fee',
    amountCents: -500,
  },
  {
    entryId: 'BNK-202701-01',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '1102',
    description: 'Bank statement: Jan construction payment receipt',
    amountCents: 250000,
  },
  {
    entryId: 'BNK-202701-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '6120',
    description: 'Bank Jan interbank transfer fee',
    amountCents: -1200,
  },
  {
    entryId: 'BNK-BETA-01',
    tenantId: 'tenant-beta',
    entityId: 'JP-SUB',
    period: '2026-12',
    accountCode: '1102',
    description: 'Confidential external tenant bank deposit',
    amountCents: 888800,
  },
];

const DEFAULT_LEDGER_ENTRIES: ReconciliationEntry[] = [
  {
    entryId: 'LED-202612-01',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2026-12',
    accountCode: '1102',
    description: 'ERP ledger: accounts receivable clearing',
    amountCents: 100000,
  },
  {
    entryId: 'LED-202612-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2026-12',
    accountCode: '6120',
    description: 'ERP ledger: accrued bank fee (unposted)',
    amountCents: 0,
  },
  {
    entryId: 'LED-202701-01',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '1102',
    description: 'ERP ledger: Jan construction receivable',
    amountCents: 250000,
  },
  {
    entryId: 'LED-202701-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '6120',
    description: 'ERP ledger: Jan fee pending entry',
    amountCents: 0,
  },
  {
    entryId: 'LED-BETA-01',
    tenantId: 'tenant-beta',
    entityId: 'JP-SUB',
    period: '2026-12',
    accountCode: '1102',
    description: 'External tenant ERP ledger',
    amountCents: 888800,
  },
];

/**
 * Domain 2 reference host: Financial Reconciliation JSON System (ReconciliationJsonAdapter).
 * Verification highlights:
 *   - RBAC / RLS tenant and subsidiary isolation
 *   - Deterministic financial rules: safe integer cents, debit/credit balance, entry sum parity, closed anomaly variance
 *   - Mandatory human approval gate (requiresHumanApproval: true)
 *   - Versioned ledger posting and one-click Rollback
 */
export class ReconciliationJsonAdapter
  implements HostStateAdapter<ReconciliationSnapshot, ReconciliationCommitMeta>
{
  readonly domain = 'reconciliation-json';
  readonly primaryOutputFile = 'reconciliation.json';

  private readonly bankEntries: ReconciliationEntry[];
  private readonly ledgerEntries: ReconciliationEntry[];
  private readonly drafts = new Map<string, DraftRecord>();
  private readonly versions = new Map<number, ReconciliationVersionState>();
  private readonly rollbacks: RollbackRecord[] = [];
  private currentVersion = 0;

  constructor(
    bankEntries: ReconciliationEntry[] = DEFAULT_BANK_ENTRIES,
    ledgerEntries: ReconciliationEntry[] = DEFAULT_LEDGER_ENTRIES,
  ) {
    this.bankEntries = bankEntries.map((e) => ({ ...e }));
    this.ledgerEntries = ledgerEntries.map((e) => ({ ...e }));
    this.versions.set(0, {
      version: 0,
      postedAdjustments: [],
      period: 'init',
      entityId: 'TW-HQ',
      committedBy: 'system',
      approvedBy: 'system',
      committedAt: new Date(0).toISOString(),
      draftId: 'init',
    });
  }

  async getCurrentVersion(actor: ActorContext): Promise<number> {
    assertPermission(actor, 'snapshot:read');
    return this.currentVersion;
  }

  getActiveLedgerState(): ReconciliationVersionState {
    const state = this.versions.get(this.currentVersion);
    if (!state) throw new Error('Missing current ledger version state');
    return state;
  }

  getVersionSnapshot(version: number): ReconciliationVersionState | undefined {
    return this.versions.get(version);
  }

  getDraft(draftId: string): DraftRecord | undefined {
    return this.drafts.get(draftId);
  }

  getRollbackHistory(): RollbackRecord[] {
    return [...this.rollbacks];
  }

  async exportSnapshot(
    actor: ActorContext,
    params?: Record<string, unknown>,
  ): Promise<SnapshotBundle<ReconciliationSnapshot>> {
    assertPermission(actor, 'snapshot:read');
    const period = typeof params?.period === 'string' ? params.period : '2026-12';
    const isAdmin = actor.roles.includes('admin');
    const entityId =
      typeof params?.entityId === 'string'
        ? params.entityId
        : actor.rlsScope.entityId ?? 'TW-HQ';

    if (!isAdmin && actor.rlsScope.entityId && entityId !== actor.rlsScope.entityId) {
      throw new Error(
        `RLS access denied: user ${actor.userId} may only access entity ${actor.rlsScope.entityId}`,
      );
    }

    const filterRow = (row: ReconciliationEntry): boolean => {
      if (row.tenantId !== actor.tenantId) return false;
      if (row.period !== period) return false;
      if (row.entityId !== entityId) return false;
      return true;
    };

    return {
      domain: this.domain,
      snapshotId: `snap-recon-${actor.tenantId}-${entityId}-${period}-${Date.now()}`,
      baseVersion: this.currentVersion,
      capturedAt: new Date().toISOString(),
      actorUserId: actor.userId,
      tenantId: actor.tenantId,
      // Financial adjustments always require human approval
      requiresHumanApproval: true,
      hostNotes: [
        'Financial Reconciliation JSON Contract:',
        '1. Represent all amounts in integer cents.',
        '2. summary.totalDebitCents must equal summary.totalCreditCents (balanced ledger).',
        '3. Sum of adjustment debits/credits must match summary; anomaly deltaCents must close the bank-vs-ledger net variance.',
        '4. Staged drafts require human controller approval before posting (Commit).',
      ].join('\n'),
      data: {
        period,
        entityId,
        currency: 'TWD',
        bankEntries: this.bankEntries.filter(filterRow),
        ledgerEntries: this.ledgerEntries.filter(filterRow),
      },
    };
  }

  async validateCandidate(
    candidate: CandidateArtifact,
    snapshot: SnapshotBundle<ReconciliationSnapshot>,
    actor: ActorContext,
  ): Promise<ValidationReport> {
    assertPermission(actor, 'snapshot:read');
    const issues: ValidationIssue[] = [];
    const raw = candidate.files[this.primaryOutputFile];

    if (!raw || raw.trim().length === 0) {
      issues.push({
        code: 'REC_FILE_MISSING',
        message: `Output area is missing ${this.primaryOutputFile}`,
        severity: 'error',
        path: this.primaryOutputFile,
      });
      return { ok: false, issues, requiresHumanApproval: true };
    }

    let payload: ReconciliationPayload;
    try {
      payload = JSON.parse(raw) as ReconciliationPayload;
    } catch {
      issues.push({
        code: 'REC_INVALID_JSON',
        message: `${this.primaryOutputFile} is not valid JSON`,
        severity: 'error',
        path: this.primaryOutputFile,
      });
      return { ok: false, issues, requiresHumanApproval: true };
    }

    if (
      !payload ||
      typeof payload !== 'object' ||
      !payload.summary ||
      !Array.isArray(payload.anomalies) ||
      !Array.isArray(payload.adjustments)
    ) {
      issues.push({
        code: 'REC_SCHEMA_INVALID',
        message: 'Reconciliation JSON is missing required fields (summary / anomalies / adjustments)',
        severity: 'error',
        path: this.primaryOutputFile,
      });
      return { ok: false, issues, requiresHumanApproval: true };
    }

    if (payload.period !== snapshot.data.period || payload.entityId !== snapshot.data.entityId) {
      issues.push({
        code: 'REC_SCOPE_MISMATCH',
        message: `Period or entity mismatch (expected ${snapshot.data.period}/${snapshot.data.entityId}, got ${payload.period}/${payload.entityId})`,
        severity: 'error',
      });
    }

    // Verify all amounts are safe integers
    const summaryNums = [
      payload.summary.bankTotalCents,
      payload.summary.ledgerTotalCents,
      payload.summary.netVarianceCents,
      payload.summary.totalDebitCents,
      payload.summary.totalCreditCents,
    ];
    if (summaryNums.some((n) => !Number.isSafeInteger(n))) {
      issues.push({
        code: 'REC_NON_INTEGER_AMOUNT',
        message: 'All summary amount fields must be integer cents',
        severity: 'error',
      });
    }

    // Verify each adjustment line and totals
    let sumDebit = 0;
    let sumCredit = 0;
    for (let i = 0; i < payload.adjustments.length; i += 1) {
      const adj = payload.adjustments[i];
      if (!Number.isSafeInteger(adj.debitCents) || !Number.isSafeInteger(adj.creditCents)) {
        issues.push({
          code: 'REC_NON_INTEGER_AMOUNT',
          message: `Adjustment line #${i + 1} amounts must be integer cents`,
          severity: 'error',
        });
        continue;
      }
      const validLine =
        adj.debitCents >= 0 &&
        adj.creditCents >= 0 &&
        ((adj.debitCents > 0 && adj.creditCents === 0) ||
          (adj.creditCents > 0 && adj.debitCents === 0));
      if (!validLine) {
        issues.push({
          code: 'REC_INVALID_ADJUSTMENT_LINE',
          message: `Adjustment line #${i + 1} is invalid (must have exactly one side > 0 and the other 0)`,
          severity: 'error',
        });
      }
      sumDebit += adj.debitCents;
      sumCredit += adj.creditCents;
    }

    if (sumDebit !== payload.summary.totalDebitCents) {
      issues.push({
        code: 'REC_DEBIT_SUM_MISMATCH',
        message: `Debit sum (${sumDebit}) does not match summary.totalDebitCents (${payload.summary.totalDebitCents})`,
        severity: 'error',
      });
    }
    if (sumCredit !== payload.summary.totalCreditCents) {
      issues.push({
        code: 'REC_CREDIT_SUM_MISMATCH',
        message: `Credit sum (${sumCredit}) does not match summary.totalCreditCents (${payload.summary.totalCreditCents})`,
        severity: 'error',
      });
    }
    if (payload.summary.totalDebitCents !== payload.summary.totalCreditCents) {
      issues.push({
        code: 'REC_UNBALANCED_LEDGER',
        message: `Unbalanced ledger: debit ${payload.summary.totalDebitCents} != credit ${payload.summary.totalCreditCents}`,
        severity: 'error',
        hint: 'Add matching debit or credit adjusting entries so total debits equal total credits',
      });
    }

    // Verify anomaly details close the bank-vs-ledger variance
    const knownEntryIds = new Set<string>([
      ...snapshot.data.bankEntries.map((e) => e.entryId),
      ...snapshot.data.ledgerEntries.map((e) => e.entryId),
    ]);
    let sumAnomalyDelta = 0;
    for (const anomaly of payload.anomalies) {
      if (!knownEntryIds.has(anomaly.entryId)) {
        issues.push({
          code: 'REC_UNKNOWN_ENTRY_ID',
          message: `Anomaly entryId "${anomaly.entryId}" is not in the authorized snapshot`,
          severity: 'error',
        });
      }
      if (
        !Number.isSafeInteger(anomaly.expectedCents) ||
        !Number.isSafeInteger(anomaly.actualCents) ||
        !Number.isSafeInteger(anomaly.deltaCents)
      ) {
        issues.push({
          code: 'REC_NON_INTEGER_AMOUNT',
          message: `Anomaly ${anomaly.entryId} amounts must be integer cents`,
          severity: 'error',
        });
        continue;
      }
      if (anomaly.deltaCents !== anomaly.actualCents - anomaly.expectedCents) {
        issues.push({
          code: 'REC_ANOMALY_DELTA_MISMATCH',
          message: `Anomaly ${anomaly.entryId} delta mismatch: ${anomaly.deltaCents} != ${anomaly.actualCents} - ${anomaly.expectedCents}`,
          severity: 'error',
        });
      }
      sumAnomalyDelta += anomaly.deltaCents;
    }

    const expectedBankTotal = snapshot.data.bankEntries.reduce((acc, e) => acc + e.amountCents, 0);
    const expectedLedgerTotal = snapshot.data.ledgerEntries.reduce(
      (acc, e) => acc + e.amountCents,
      0,
    );
    const expectedVariance = expectedBankTotal - expectedLedgerTotal;

    if (
      payload.summary.bankTotalCents !== expectedBankTotal ||
      payload.summary.ledgerTotalCents !== expectedLedgerTotal ||
      payload.summary.netVarianceCents !== expectedVariance ||
      sumAnomalyDelta !== expectedVariance
    ) {
      issues.push({
        code: 'REC_VARIANCE_MISMATCH',
        message: `Reconciliation net variance does not close (expected ${expectedVariance}, summary=${payload.summary.netVarianceCents}, anomalySum=${sumAnomalyDelta})`,
        severity: 'error',
      });
    }

    return {
      ok: issues.length === 0,
      issues,
      requiresHumanApproval: true,
      summary: {
        period: payload.period,
        entityId: payload.entityId,
        netVarianceCents: payload.summary.netVarianceCents,
        totalDebitCents: payload.summary.totalDebitCents,
        totalCreditCents: payload.summary.totalCreditCents,
        anomalyCount: payload.anomalies.length,
        adjustmentCount: payload.adjustments.length,
      },
    };
  }

  async stageDraft(draft: DraftRecord, actor: ActorContext): Promise<DraftRecord> {
    assertPermission(actor, 'snapshot:read');
    this.drafts.set(draft.draftId, draft);
    return draft;
  }

  async commitDraft(
    draft: DraftRecord,
    actor: ActorContext,
  ): Promise<CommitRecord<ReconciliationCommitMeta>> {
    assertPermission(actor, 'state:commit');
    if (!draft.approval) {
      throw new Error('Financial reconciliation draft has not received human approval');
    }
    if (draft.baseVersion !== this.currentVersion) {
      throw new Error(
        `Version conflict: draft base version is v${draft.baseVersion}, current version is v${this.currentVersion}`,
      );
    }

    const raw = draft.candidate.files[this.primaryOutputFile];
    const payload = JSON.parse(raw) as ReconciliationPayload;
    const previousVersion = this.currentVersion;
    const nextVersion = draft.draftVersion;
    const committedAt = new Date().toISOString();

    this.versions.set(nextVersion, {
      version: nextVersion,
      postedAdjustments: payload.adjustments.map((a) => ({ ...a })),
      period: payload.period,
      entityId: payload.entityId,
      committedBy: actor.userId,
      approvedBy: draft.approval.approvedBy,
      committedAt,
      draftId: draft.draftId,
    });
    this.currentVersion = nextVersion;

    return {
      commitId: `commit-recon-v${nextVersion}-${Date.now()}`,
      runId: draft.runId,
      domain: this.domain,
      tenantId: actor.tenantId,
      version: nextVersion,
      previousVersion,
      draftId: draft.draftId,
      committedBy: actor.userId,
      committedAt,
      contentHash: draft.candidate.contentHash,
      metadata: {
        period: payload.period,
        entityId: payload.entityId,
        approvedBy: draft.approval.approvedBy,
        netVarianceCents: payload.summary.netVarianceCents,
        adjustmentCount: payload.adjustments.length,
      },
    };
  }

  async rollback(
    targetVersion: number,
    actor: ActorContext,
    reason: string,
  ): Promise<RollbackRecord> {
    assertPermission(actor, 'state:rollback');
    if (targetVersion >= this.currentVersion || !this.versions.has(targetVersion)) {
      throw new Error(`Invalid rollback target version: v${targetVersion}`);
    }

    const fromVersion = this.currentVersion;
    this.currentVersion = targetVersion;

    const record: RollbackRecord = {
      rollbackId: `rb-recon-${Date.now()}`,
      domain: this.domain,
      tenantId: actor.tenantId,
      fromVersion,
      toVersion: targetVersion,
      rolledBackBy: actor.userId,
      rolledBackAt: new Date().toISOString(),
      reason,
    };
    this.rollbacks.push(record);
    return record;
  }
}
