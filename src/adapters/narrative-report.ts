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

export interface NarrativeMetricRow {
  tenantId: string;
  department: string;
  period: string;
  metricId: string;
  label: string;
  actual: number;
  target: number;
  unit: string;
  highlight: string;
}

export interface NarrativeReportSnapshot {
  period: string;
  department: string;
  metrics: NarrativeMetricRow[];
}

// 用 type 而非 interface：interface 沒有隱含索引簽章，不能當 CommitRecord 的 Record<string, unknown>
export type NarrativeReportCommitMeta = {
  period: string;
  department: string;
  title?: string;
  previewContract: {
    iframeSandbox: '';
    cspEnforced: true;
  };
};

export interface NarrativeReportVersionState {
  version: number;
  html: string;
  period: string;
  department: string;
  committedBy: string;
  committedAt: string;
  draftId: string;
}

const DEFAULT_NARRATIVE_METRICS: NarrativeMetricRow[] = [
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2026-Q4',
    metricId: 'KPI-ENG-01',
    label: '鋼構進度達成率',
    actual: 96,
    target: 95,
    unit: '%',
    highlight: 'A 棟吊裝進度超前 1 個工作天，工區無重大缺失',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2026-Q4',
    metricId: 'KPI-ENG-02',
    label: '自主品管一次合格率',
    actual: 98,
    target: 96,
    unit: '%',
    highlight: '混凝土抗壓與焊道 NDT 抽驗全數合格',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2027-Q1',
    metricId: 'KPI-ENG-01',
    label: '鋼構進度達成率',
    actual: 99,
    target: 95,
    unit: '%',
    highlight: 'B 棟主結構封頂完成，準備進入外牆帷幕施作',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2027-Q1',
    metricId: 'KPI-ENG-02',
    label: '自主品管一次合格率',
    actual: 99,
    target: 96,
    unit: '%',
    highlight: '連續兩季保持 98% 以上合格率',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'finance',
    period: '2026-Q4',
    metricId: 'KPI-FIN-01',
    label: '請款估驗準時率',
    actual: 100,
    target: 98,
    unit: '%',
    highlight: '本期估驗單據齊備，未發生退件重送',
  },
  {
    tenantId: 'tenant-beta',
    department: 'construction',
    period: '2026-Q4',
    metricId: 'KPI-BETA-99',
    label: '他社機密工區指標',
    actual: 72,
    target: 90,
    unit: '%',
    highlight: '僅限 tenant-beta 存取，不可外流至 tenant-alpha',
  },
];

/**
 * 領域 1 假宿主：敘事 HTML 報表系統（NarrativeReportAdapter）。
 * 驗證重點：
 *   - RBAC / RLS 租戶與部門隔離
 *   - 資安掃描（嚴禁 <script>、內聯事件、javascript: URI、外連 URL、危險內嵌標籤）
 *   - 沙盒預覽契約（強制 CSP `default-src 'none'` 與 `data-state-loop-preview="sandboxed"`）
 *   - 資料核對（必須包含本期所有授權 metricId） & 必須附帶無外連可重跑資料腳本
 */
export class NarrativeReportAdapter
  implements HostStateAdapter<NarrativeReportSnapshot, NarrativeReportCommitMeta>
{
  readonly domain = 'narrative-report';
  readonly primaryOutputFile = 'report.html';

  private readonly metrics: NarrativeMetricRow[];
  private readonly drafts = new Map<string, DraftRecord>();
  private readonly versions = new Map<number, NarrativeReportVersionState>();
  private readonly rollbacks: RollbackRecord[] = [];
  private currentVersion = 0;

  constructor(metrics: NarrativeMetricRow[] = DEFAULT_NARRATIVE_METRICS) {
    this.metrics = metrics.map((m) => ({ ...m }));
    this.versions.set(0, {
      version: 0,
      html: '<html data-state-loop-preview="sandboxed"><body><p>尚無已發布報表</p></body></html>',
      period: 'init',
      department: 'all',
      committedBy: 'system',
      committedAt: new Date(0).toISOString(),
      draftId: 'init',
    });
  }

  async getCurrentVersion(actor: ActorContext): Promise<number> {
    assertPermission(actor, 'snapshot:read');
    return this.currentVersion;
  }

  getActiveReport(): NarrativeReportVersionState {
    const state = this.versions.get(this.currentVersion);
    if (!state) throw new Error('遺失當前版本狀態');
    return state;
  }

  getVersionSnapshot(version: number): NarrativeReportVersionState | undefined {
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
  ): Promise<SnapshotBundle<NarrativeReportSnapshot>> {
    assertPermission(actor, 'snapshot:read');
    const period = typeof params?.period === 'string' ? params.period : '2026-Q4';
    const isAdmin = actor.roles.includes('admin');
    const scopedDepartment =
      typeof params?.department === 'string'
        ? params.department
        : actor.rlsScope.department ?? 'all';

    if (!isAdmin && actor.rlsScope.department && scopedDepartment !== actor.rlsScope.department) {
      throw new Error(
        `RLS 拒絕存取：使用者 ${actor.userId} 僅能存取部門 ${actor.rlsScope.department}`,
      );
    }

    const filtered = this.metrics.filter((row) => {
      if (row.tenantId !== actor.tenantId) return false;
      if (row.period !== period) return false;
      if (!isAdmin && actor.rlsScope.department && row.department !== actor.rlsScope.department) {
        return false;
      }
      if (scopedDepartment !== 'all' && row.department !== scopedDepartment) {
        return false;
      }
      return true;
    });

    return {
      domain: this.domain,
      snapshotId: `snap-report-${actor.tenantId}-${period}-${Date.now()}`,
      baseVersion: this.currentVersion,
      capturedAt: new Date().toISOString(),
      actorUserId: actor.userId,
      tenantId: actor.tenantId,
      requiresHumanApproval: Boolean(params?.requireApproval ?? false),
      hostNotes: [
        '敘事 HTML 報表預覽契約：',
        '1. 必須包含 <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">。',
        '2. <html> 或根節點必須標記 data-state-loop-preview="sandboxed"。',
        '3. 嚴禁任何 <script>、內聯事件屬性（onclick 等）與外部 URL（http/https）。',
        '4. 須將組裝報表的純本機腳本存於 /output/generate.mjs 或 /work/generate.mjs。',
      ].join('\n'),
      data: {
        period,
        department: scopedDepartment,
        metrics: filtered,
      },
    };
  }

  async validateCandidate(
    candidate: CandidateArtifact,
    snapshot: SnapshotBundle<NarrativeReportSnapshot>,
    actor: ActorContext,
  ): Promise<ValidationReport> {
    assertPermission(actor, 'snapshot:read');
    const issues: ValidationIssue[] = [];
    const html = candidate.files[this.primaryOutputFile];

    if (!html || html.trim().length === 0) {
      issues.push({
        code: 'REPORT_HTML_MISSING',
        message: `交卷區缺少主產物 ${this.primaryOutputFile}`,
        severity: 'error',
        path: this.primaryOutputFile,
        hint: `請將產出的靜態報表寫入 /output/${this.primaryOutputFile}`,
      });
      return { ok: false, issues };
    }

    const lowerHtml = html.toLowerCase();
    if (!lowerHtml.includes('<html') || !lowerHtml.includes('</html>') || !lowerHtml.includes('<body')) {
      issues.push({
        code: 'REPORT_HTML_MALFORMED',
        message: '報表必須為完整 HTML 文件（含 <html>、<body> 與 </html>）',
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }

    // 1. 資安掃描：禁止任何未授權腳本與事件處理器
    if (/<script\b/i.test(html)) {
      issues.push({
        code: 'SEC_SCRIPT_FORBIDDEN',
        message: '偵測到未授權 <script> 標籤，敘事報表禁止執行任何 JS',
        severity: 'error',
        path: this.primaryOutputFile,
        hint: '請移除所有 <script>...</script> 區塊',
      });
    }

    if (/\son[a-z]+\s*=/i.test(html)) {
      issues.push({
        code: 'SEC_INLINE_HANDLER_FORBIDDEN',
        message: '偵測到內聯 DOM 事件屬性（例如 onclick= / onerror=）',
        severity: 'error',
        path: this.primaryOutputFile,
        hint: '請移除所有 on* 事件屬性',
      });
    }

    if (/javascript\s*:|data\s*:\s*text\/html/i.test(html)) {
      issues.push({
        code: 'SEC_DANGEROUS_URI',
        message: '偵測到危險 URI scheme（javascript: 或 data:text/html）',
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }

    if (/<(iframe|object|embed|form)\b/i.test(html)) {
      issues.push({
        code: 'SEC_FORBIDDEN_TAG',
        message: '偵測到禁止內嵌標籤（iframe / object / embed / form）',
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }

    // 2. 資安掃描：嚴禁任何外連 URL
    const externalPatterns = [
      /(?:src|href|action|poster)\s*=\s*["']\s*(?:https?:|\/\/)/i,
      /url\(\s*["']?\s*(?:https?:|\/\/)/i,
      /@import\s+(?:url\()?["']?\s*(?:https?:|\/\/)/i,
    ];
    for (const pattern of externalPatterns) {
      if (pattern.test(html)) {
        issues.push({
          code: 'SEC_EXTERNAL_LINK_FORBIDDEN',
          message: '偵測到外部連線 URL（http/https 或協定相對路徑 //）',
          severity: 'error',
          path: this.primaryOutputFile,
          hint: '報表必須完全離線自給自足，請使用內聯 CSS 與本機文字',
        });
        break;
      }
    }

    // 3. 沙盒預覽契約檢查
    const hasCsp =
      /<meta\b[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*default-src\s+'none'/i.test(
        html,
      ) ||
      /<meta\b[^>]*default-src\s+'none'[^>]*http-equiv\s*=\s*["']Content-Security-Policy["']/i.test(
        html,
      );
    if (!hasCsp) {
      issues.push({
        code: 'PREVIEW_CSP_MISSING',
        message: "缺少沙盒預覽所需的 CSP meta 標籤（須包含 default-src 'none'）",
        severity: 'error',
        path: this.primaryOutputFile,
        hint: '在 <head> 加入 <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
      });
    }

    if (!/data-state-loop-preview\s*=\s*["']sandboxed["']/i.test(html)) {
      issues.push({
        code: 'PREVIEW_CONTRACT_MISSING',
        message: '缺少沙盒預覽契約標記 data-state-loop-preview="sandboxed"',
        severity: 'error',
        path: this.primaryOutputFile,
        hint: '請在 <html> 或主容器加上 data-state-loop-preview="sandboxed"',
      });
    }

    // 4. 資料核對：所有本期授權指標 ID 與期間必須有反映在報表中
    if (!html.includes(snapshot.data.period)) {
      issues.push({
        code: 'DATA_GROUNDING_MISSING',
        message: `報表內文未包含快照期間 ${snapshot.data.period}`,
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }
    for (const metric of snapshot.data.metrics) {
      if (!html.includes(metric.metricId)) {
        issues.push({
          code: 'DATA_GROUNDING_MISSING',
          message: `報表缺少授權指標 ${metric.metricId}（${metric.label}）`,
          severity: 'error',
          path: this.primaryOutputFile,
        });
      }
    }

    // 5. 可重跑資料腳本驗證
    const scriptContent = candidate.scriptContent ?? candidate.files['generate.mjs'];
    if (!scriptContent || scriptContent.trim().length === 0) {
      issues.push({
        code: 'SCRIPT_MISSING',
        message: '缺少可重跑資料腳本（請產出 /output/generate.mjs 或 /work/generate.mjs）',
        severity: 'error',
        hint: '寫一個讀取 STATE_LOOP_INPUT_DIR/snapshot.json 並輸出 report.html 的獨立 .mjs 腳本',
      });
    } else if (/\b(?:fetch\s*\(|http\.request|https\.request|net\.connect)\b/.test(scriptContent)) {
      issues.push({
        code: 'SCRIPT_NETWORK_FORBIDDEN',
        message: '可重跑腳本禁止包含網路連線呼叫（fetch / http / https / net）',
        severity: 'error',
      });
    }

    return {
      ok: issues.length === 0,
      issues,
      requiresHumanApproval: snapshot.requiresHumanApproval,
      summary: {
        period: snapshot.data.period,
        department: snapshot.data.department,
        metricCount: snapshot.data.metrics.length,
        hasScript: Boolean(scriptContent),
      },
    };
  }

  async stageDraft(draft: DraftRecord, actor: ActorContext): Promise<DraftRecord> {
    assertPermission(actor, 'snapshot:read');
    const enriched: DraftRecord = {
      ...draft,
      metadata: {
        ...draft.metadata,
        previewContract: {
          iframeSandbox: '',
          cspEnforced: true,
        },
      },
    };
    this.drafts.set(enriched.draftId, enriched);
    return enriched;
  }

  async commitDraft(
    draft: DraftRecord,
    actor: ActorContext,
  ): Promise<CommitRecord<NarrativeReportCommitMeta>> {
    assertPermission(actor, 'state:commit');
    if (draft.baseVersion !== this.currentVersion) {
      throw new Error(
        `版本衝突：Draft 基底版本為 v${draft.baseVersion}，目前版本為 v${this.currentVersion}`,
      );
    }
    const html = draft.candidate.files[this.primaryOutputFile];
    if (!html) {
      throw new Error(`Draft ${draft.draftId} 缺少 ${this.primaryOutputFile}`);
    }

    const previousVersion = this.currentVersion;
    const nextVersion = draft.draftVersion;
    const summary = (draft.validation.summary ?? {}) as {
      period?: string;
      department?: string;
    };
    const committedAt = new Date().toISOString();

    this.versions.set(nextVersion, {
      version: nextVersion,
      html,
      period: summary.period ?? 'unknown',
      department: summary.department ?? 'all',
      committedBy: actor.userId,
      committedAt,
      draftId: draft.draftId,
    });
    this.currentVersion = nextVersion;

    return {
      commitId: `commit-report-v${nextVersion}-${Date.now()}`,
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
        period: summary.period ?? 'unknown',
        department: summary.department ?? 'all',
        previewContract: {
          iframeSandbox: '',
          cspEnforced: true,
        },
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
      rollbackId: `rb-report-${Date.now()}`,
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
