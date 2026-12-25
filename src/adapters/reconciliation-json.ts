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
  /** 金額以整數「分」儲存，避免浮點數誤差 */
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

// 用 type 而非 interface：interface 沒有隱含索引簽章，不能當 CommitRecord 的 Record<string, unknown>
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
    description: '銀行對帳單：廠商匯款實收',
    amountCents: 100000,
  },
  {
    entryId: 'BNK-202612-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2026-12',
    accountCode: '6120',
    description: '銀行自動扣繳匯款手續費',
    amountCents: -500,
  },
  {
    entryId: 'BNK-202701-01',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '1102',
    description: '銀行對帳單：一月工程款實收',
    amountCents: 250000,
  },
  {
    entryId: 'BNK-202701-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '6120',
    description: '銀行一月跨行匯費扣款',
    amountCents: -1200,
  },
  {
    entryId: 'BNK-BETA-01',
    tenantId: 'tenant-beta',
    entityId: 'JP-SUB',
    period: '2026-12',
    accountCode: '1102',
    description: '他社銀行機密入帳',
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
    description: 'ERP 帳簿：應收帳款沖銷',
    amountCents: 100000,
  },
  {
    entryId: 'LED-202612-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2026-12',
    accountCode: '6120',
    description: 'ERP 帳簿：暫估手續費（漏扣）',
    amountCents: 0,
  },
  {
    entryId: 'LED-202701-01',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '1102',
    description: 'ERP 帳簿：一月應收工程款',
    amountCents: 250000,
  },
  {
    entryId: 'LED-202701-02',
    tenantId: 'tenant-alpha',
    entityId: 'TW-HQ',
    period: '2027-01',
    accountCode: '6120',
    description: 'ERP 帳簿：一月手續費待補登',
    amountCents: 0,
  },
  {
    entryId: 'LED-BETA-01',
    tenantId: 'tenant-beta',
    entityId: 'JP-SUB',
    period: '2026-12',
    accountCode: '1102',
    description: '他社 ERP 帳簿',
    amountCents: 888800,
  },
];

/**
 * 領域 2 假宿主：異常數據對帳 JSON 系統（ReconciliationJsonAdapter）。
 * 驗證重點：
 *   - RBAC / RLS 租戶與子公司隔離
 *   - 確定性財務數值規則：安全整數分、借貸平衡、分錄加總一致、異常與淨差異閉環
 *   - 強制人工核准閘門（requiresHumanApproval: true）
 *   - 版本化過帳與一鍵 Rollback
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
    if (!state) throw new Error('遺失當前總帳版本狀態');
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
        `RLS 拒絕存取：使用者 ${actor.userId} 僅能存取子公司 ${actor.rlsScope.entityId}`,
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
      // 財務調整一律強制人工核准閘門
      requiresHumanApproval: true,
      hostNotes: [
        '財務異常對帳 JSON 契約：',
        '1. 所有金額一律以整數「分」（cents）表示。',
        '2. summary.totalDebitCents 必須等於 summary.totalCreditCents（借貸平衡）。',
        '3. 調整分錄借貸加總須分別吻合 summary；異常項目 deltaCents 須閉環吻合銀行與帳簿總差異。',
        '4. 產物進入 Draft 後必須經財務主管人工核准才能過帳（Commit）。',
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
        message: `交卷區缺少 ${this.primaryOutputFile}`,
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
        message: `${this.primaryOutputFile} 不是合法的 JSON 格式`,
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
        message: '對帳 JSON 缺少必要欄位（summary / anomalies / adjustments）',
        severity: 'error',
        path: this.primaryOutputFile,
      });
      return { ok: false, issues, requiresHumanApproval: true };
    }

    if (payload.period !== snapshot.data.period || payload.entityId !== snapshot.data.entityId) {
      issues.push({
        code: 'REC_SCOPE_MISMATCH',
        message: `期間或子公司不符（預期 ${snapshot.data.period}/${snapshot.data.entityId}，收到 ${payload.period}/${payload.entityId}）`,
        severity: 'error',
      });
    }

    // 檢查所有金額必須為安全整數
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
        message: 'summary 金額欄位必須皆為整數（分）',
        severity: 'error',
      });
    }

    // 驗證分錄每一列與加總
    let sumDebit = 0;
    let sumCredit = 0;
    for (let i = 0; i < payload.adjustments.length; i += 1) {
      const adj = payload.adjustments[i];
      if (!Number.isSafeInteger(adj.debitCents) || !Number.isSafeInteger(adj.creditCents)) {
        issues.push({
          code: 'REC_NON_INTEGER_AMOUNT',
          message: `第 ${i + 1} 筆調整分錄金額必須為整數（分）`,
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
          message: `第 ${i + 1} 筆調整分錄借貸不合法（須恰有一邊 > 0 且另一邊為 0）`,
          severity: 'error',
        });
      }
      sumDebit += adj.debitCents;
      sumCredit += adj.creditCents;
    }

    if (sumDebit !== payload.summary.totalDebitCents) {
      issues.push({
        code: 'REC_DEBIT_SUM_MISMATCH',
        message: `借方加總 (${sumDebit}) 與 summary.totalDebitCents (${payload.summary.totalDebitCents}) 不符`,
        severity: 'error',
      });
    }
    if (sumCredit !== payload.summary.totalCreditCents) {
      issues.push({
        code: 'REC_CREDIT_SUM_MISMATCH',
        message: `貸方加總 (${sumCredit}) 與 summary.totalCreditCents (${payload.summary.totalCreditCents}) 不符`,
        severity: 'error',
      });
    }
    if (payload.summary.totalDebitCents !== payload.summary.totalCreditCents) {
      issues.push({
        code: 'REC_UNBALANCED_LEDGER',
        message: `借貸不平衡：借方 ${payload.summary.totalDebitCents} ≠ 貸方 ${payload.summary.totalCreditCents}`,
        severity: 'error',
        hint: '請補齊對應的借方或貸方調整分錄，確保總借方等於總貸方',
      });
    }

    // 驗證異常明細與銀行/帳簿總差異閉環
    const knownEntryIds = new Set<string>([
      ...snapshot.data.bankEntries.map((e) => e.entryId),
      ...snapshot.data.ledgerEntries.map((e) => e.entryId),
    ]);
    let sumAnomalyDelta = 0;
    for (const anomaly of payload.anomalies) {
      if (!knownEntryIds.has(anomaly.entryId)) {
        issues.push({
          code: 'REC_UNKNOWN_ENTRY_ID',
          message: `異常項目 entryId "${anomaly.entryId}" 不在本次授權快照中`,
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
          message: `異常項目 ${anomaly.entryId} 金額必須為整數（分）`,
          severity: 'error',
        });
        continue;
      }
      if (anomaly.deltaCents !== anomaly.actualCents - anomaly.expectedCents) {
        issues.push({
          code: 'REC_ANOMALY_DELTA_MISMATCH',
          message: `異常項目 ${anomaly.entryId} 差額計算錯誤：${anomaly.deltaCents} ≠ ${anomaly.actualCents} - ${anomaly.expectedCents}`,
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
        message: `對帳淨差異未閉環（預期淨差異 ${expectedVariance}，summary=${payload.summary.netVarianceCents}，異常加總=${sumAnomalyDelta}）`,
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
      throw new Error('財務對帳草稿尚未取得人工核准憑證');
    }
    if (draft.baseVersion !== this.currentVersion) {
      throw new Error(
        `版本衝突：Draft 基底版本為 v${draft.baseVersion}，目前版本為 v${this.currentVersion}`,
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
      throw new Error(`無效的 Rollback 目標版本：v${targetVersion}`);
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
