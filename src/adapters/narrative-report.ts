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

// Use type instead of interface: interfaces lack implicit index signatures for CommitRecord<Record<string, unknown>>.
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
    label: 'Steel Structure Completion Rate',
    actual: 96,
    target: 95,
    unit: '%',
    highlight: 'Building A erection is 1 workday ahead of schedule with zero major defects',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2026-Q4',
    metricId: 'KPI-ENG-02',
    label: 'First-Pass QA Inspection Rate',
    actual: 98,
    target: 96,
    unit: '%',
    highlight: 'Concrete compression and weld NDT random inspections passed 100%',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2027-Q1',
    metricId: 'KPI-ENG-01',
    label: 'Steel Structure Completion Rate',
    actual: 99,
    target: 95,
    unit: '%',
    highlight: 'Building B main structure topped out, ready for curtain wall installation',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'construction',
    period: '2027-Q1',
    metricId: 'KPI-ENG-02',
    label: 'First-Pass QA Inspection Rate',
    actual: 99,
    target: 96,
    unit: '%',
    highlight: 'Maintained above 98% pass rate for two consecutive quarters',
  },
  {
    tenantId: 'tenant-alpha',
    department: 'finance',
    period: '2026-Q4',
    metricId: 'KPI-FIN-01',
    label: 'On-Time Billing Valuation Rate',
    actual: 100,
    target: 98,
    unit: '%',
    highlight: 'All billing documents complete this period with zero rejections',
  },
  {
    tenantId: 'tenant-beta',
    department: 'construction',
    period: '2026-Q4',
    metricId: 'KPI-BETA-99',
    label: 'Confidential External Site Metric',
    actual: 72,
    target: 90,
    unit: '%',
    highlight: 'Restricted to tenant-beta only; must never leak to tenant-alpha',
  },
];

/**
 * Domain 1 reference host: Narrative HTML Report System (NarrativeReportAdapter).
 * Verification highlights:
 *   - RBAC / RLS tenant and department isolation
 *   - Security scan (forbids <script>, inline handlers, javascript: URI, external URLs, dangerous embed tags)
 *   - Sandboxed preview contract (requires CSP `default-src 'none'` and `data-state-loop-preview="sandboxed"`)
 *   - Data grounding (must include all authorized metricIds for the period) and offline replayable script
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
      html: '<html data-state-loop-preview="sandboxed"><body><p>No published report yet</p></body></html>',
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
    if (!state) throw new Error('Missing current version state');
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
        `RLS access denied: user ${actor.userId} may only access department ${actor.rlsScope.department}`,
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
        'Narrative HTML Report Preview Contract:',
        '1. Must include <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">.',
        '2. <html> or root node must set data-state-loop-preview="sandboxed".',
        '3. Strictly forbid any <script>, inline event attributes (onclick, etc.), and external URLs (http/https).',
        '4. Save the pure local report-building script to /output/generate.mjs or /work/generate.mjs.',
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
        message: `Output area is missing primary artifact ${this.primaryOutputFile}`,
        severity: 'error',
        path: this.primaryOutputFile,
        hint: `Write the generated static report to /output/${this.primaryOutputFile}`,
      });
      return { ok: false, issues };
    }

    const lowerHtml = html.toLowerCase();
    if (!lowerHtml.includes('<html') || !lowerHtml.includes('</html>') || !lowerHtml.includes('<body')) {
      issues.push({
        code: 'REPORT_HTML_MALFORMED',
        message: 'Report must be a complete HTML document (including <html>, <body>, and </html>)',
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }

    // 1. Security scan: forbid any unauthorized scripts and inline event handlers
    if (/<script\b/i.test(html)) {
      issues.push({
        code: 'SEC_SCRIPT_FORBIDDEN',
        message: 'Detected unauthorized <script> tag; narrative reports forbid executing JS',
        severity: 'error',
        path: this.primaryOutputFile,
        hint: 'Remove all <script>...</script> blocks',
      });
    }

    if (/\son[a-z]+\s*=/i.test(html)) {
      issues.push({
        code: 'SEC_INLINE_HANDLER_FORBIDDEN',
        message: 'Detected inline DOM event attribute (e.g. onclick= / onerror=)',
        severity: 'error',
        path: this.primaryOutputFile,
        hint: 'Remove all on* event attributes',
      });
    }

    if (/javascript\s*:|data\s*:\s*text\/html/i.test(html)) {
      issues.push({
        code: 'SEC_DANGEROUS_URI',
        message: 'Detected dangerous URI scheme (javascript: or data:text/html)',
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }

    if (/<(iframe|object|embed|form)\b/i.test(html)) {
      issues.push({
        code: 'SEC_FORBIDDEN_TAG',
        message: 'Detected forbidden embedded tag (iframe / object / embed / form)',
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }

    // 2. Security scan: strictly forbid any external URLs
    const externalPatterns = [
      /(?:src|href|action|poster)\s*=\s*["']\s*(?:https?:|\/\/)/i,
      /url\(\s*["']?\s*(?:https?:|\/\/)/i,
      /@import\s+(?:url\()?["']?\s*(?:https?:|\/\/)/i,
    ];
    for (const pattern of externalPatterns) {
      if (pattern.test(html)) {
        issues.push({
          code: 'SEC_EXTERNAL_LINK_FORBIDDEN',
          message: 'Detected external URL (http/https or protocol-relative //)',
          severity: 'error',
          path: this.primaryOutputFile,
          hint: 'Report must be completely offline and self-contained; use inline CSS and local text',
        });
        break;
      }
    }

    // 3. Sandboxed preview contract checks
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
        message: "Missing sandboxed preview CSP meta tag (must include default-src 'none')",
        severity: 'error',
        path: this.primaryOutputFile,
        hint: 'Add <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"> in <head>',
      });
    }

    if (!/data-state-loop-preview\s*=\s*["']sandboxed["']/i.test(html)) {
      issues.push({
        code: 'PREVIEW_CONTRACT_MISSING',
        message: 'Missing sandboxed preview contract marker data-state-loop-preview="sandboxed"',
        severity: 'error',
        path: this.primaryOutputFile,
        hint: 'Add data-state-loop-preview="sandboxed" to <html> or the root container',
      });
    }

    // 4. Data grounding: all authorized metric IDs and snapshot period must appear in the report
    if (!html.includes(snapshot.data.period)) {
      issues.push({
        code: 'DATA_GROUNDING_MISSING',
        message: `Report body does not include snapshot period ${snapshot.data.period}`,
        severity: 'error',
        path: this.primaryOutputFile,
      });
    }
    for (const metric of snapshot.data.metrics) {
      if (!html.includes(metric.metricId)) {
        issues.push({
          code: 'DATA_GROUNDING_MISSING',
          message: `Report is missing authorized metric ${metric.metricId} (${metric.label})`,
          severity: 'error',
          path: this.primaryOutputFile,
        });
      }
    }

    // 5. Replayable data script verification
    const scriptContent = candidate.scriptContent ?? candidate.files['generate.mjs'];
    if (!scriptContent || scriptContent.trim().length === 0) {
      issues.push({
        code: 'SCRIPT_MISSING',
        message: 'Missing replayable data script (provide /output/generate.mjs or /work/generate.mjs)',
        severity: 'error',
        hint: 'Write a standalone .mjs script that reads STATE_LOOP_INPUT_DIR/snapshot.json and writes report.html',
      });
    } else if (/\b(?:fetch\s*\(|http\.request|https\.request|net\.connect)\b/.test(scriptContent)) {
      issues.push({
        code: 'SCRIPT_NETWORK_FORBIDDEN',
        message: 'Replayable script must not make network calls (fetch / http / https / net)',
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
        `Version conflict: draft base version is v${draft.baseVersion}, current version is v${this.currentVersion}`,
      );
    }
    const html = draft.candidate.files[this.primaryOutputFile];
    if (!html) {
      throw new Error(`Draft ${draft.draftId} is missing ${this.primaryOutputFile}`);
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
      throw new Error(`Invalid rollback target version: v${targetVersion}`);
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
