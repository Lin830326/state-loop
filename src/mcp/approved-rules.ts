import { relative, sep } from 'node:path';
import {
  check_approved_rules_load_gate,
  check_rule_approval_append_gate,
} from '../../generated/rule_approval.ts';
import { AlangRulePack } from '../kernel/alang-pack.ts';
import type { AlangSpecContent } from '../kernel/alang-pack.ts';
import { resolveCanonicalPath } from '../firewall/tool-firewall.ts';
import { canonicalJson, sha256Hex } from '../kernel/effect-content.ts';
import type { RuleApprovalRecord } from '../kernel/types.ts';
import type { PersistedMcpProjectConfig } from './server.ts';

/** Scope identifier for workspace rules in the ledger; one workspace has one rule set regardless of domain in project.json */
export const MCP_RULE_SCOPE = 'mcp-workspace';

/** Marker in project.json pointing to the expected approval entry in the ledger */
export interface RuleApprovalMarker {
  seq: number;
  digest: string;
}

/** Settings in project.json that affect rules and protection; dbPath is stored as a relative path so the workspace remains portable */
export type GovernanceConfig = Omit<
  PersistedMcpProjectConfig,
  'schemaVersion' | 'createdAt' | 'updatedAt' | 'ruleApproval'
>;

export interface ApprovedSpec {
  name: string;
  content: AlangSpecContent;
}

/** Complete approved content; specs correspond 1:1 with config.alangSpecs */
export interface ApprovedRules {
  config: GovernanceConfig;
  specs: ApprovedSpec[];
}

/** Differences between files on disk and the approved rules; when drift exists, the approved rules still take precedence */
export interface RulesDrift {
  changedFiles: Array<{ path: string; change: 'changed' | 'missing' | 'added' }>;
  changedSettings: string[];
  hint: string;
}

/** Summary shown to a human before approving rules */
export interface RulesReview {
  workspaceDir: string;
  /** Latest approval sequence number in the ledger, or 0 if none */
  latestSeq: number;
  markerSeq: number;
  approved?: { record: RuleApprovalRecord; rules: ApprovedRules };
  /** Reason why the ledger's approval record cannot be used */
  problem?: string;
  /** Current rules on disk; if A-Lang checks fail, proposedError is set instead */
  proposed?: ApprovedRules;
  proposedError?: string;
}

export class RuleApprovalError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = 'RuleApprovalError';
    this.code = code;
  }
}

const HUMAN_STEP = 'Have a human run `state-loop rules approve` in the terminal to review the diff and re-approve';

const LOAD_ERRORS: Record<string, string> = {
  E_RULE_APPROVAL_MISSING: 'project.json records that rules were approved, but no approval record exists in the ledger (kernel.sqlite may have been deleted or replaced)',
  E_RULE_APPROVAL_CORRUPT: 'The rule approval record in the ledger does not match its digest; its contents may have been tampered with',
  E_RULE_APPROVAL_OUTDATED: 'The rule approval record in the ledger is older than recorded in project.json (kernel.sqlite may have been replaced with an older backup)',
  E_RULE_APPROVAL_MISMATCH: 'The rule approval record in the ledger does not match the one recorded in project.json',
};

/** Reject if the ledger cannot produce the approval referenced by project.json, rather than falling back to trusting files on disk */
export function assertApprovedRulesLoadable(
  record: RuleApprovalRecord | undefined,
  marker: RuleApprovalMarker | undefined,
): void {
  const gate = check_approved_rules_load_gate({
    record_seq: record?.seq ?? 0,
    marker_seq: marker === undefined ? 0 : marker?.seq,
    record_intact: record === undefined || sha256Hex(record.payload) === record.digest,
    same_digest: record?.digest === marker?.digest,
  });
  if (gate.ok) return;
  const code = gate.errors.find((e) => e in LOAD_ERRORS);
  throw new RuleApprovalError(
    code ?? 'E_RULE_APPROVAL_MARKER_INVALID',
    `${code ? LOAD_ERRORS[code] : 'Invalid ruleApproval format in project.json'}. ${HUMAN_STEP}`,
  );
}

export function buildRuleApproval(input: {
  via: RuleApprovalRecord['via'];
  approvedBy: string;
  latestSeq: number;
  /** Sequence number from the project.json marker; when re-approving after ledger loss, the new seq must exceed this */
  markerSeq?: number;
  rules: ApprovedRules;
  comparedWithApproved?: boolean;
  confirmedByHuman?: boolean;
}): RuleApprovalRecord {
  const seq = Math.max(input.latestSeq, input.markerSeq ?? 0) + 1;
  const gate = check_rule_approval_append_gate({
    via: input.via,
    latest_seq: input.latestSeq,
    next_seq: seq,
    compared_with_approved: input.comparedWithApproved === true,
    confirmed_by_human: input.confirmedByHuman === true,
  });
  if (!gate.ok) throw new RuleApprovalError(gate.errors[0]!, 'Conditions for appending a rule approval were not met');
  const payload = JSON.stringify(input.rules);
  return {
    scope: MCP_RULE_SCOPE,
    seq,
    via: input.via,
    approvedBy: input.approvedBy,
    approvedAt: new Date().toISOString(),
    digest: sha256Hex(payload),
    payload,
  };
}

export function governanceOf(workspaceDir: string, cfg: PersistedMcpProjectConfig): GovernanceConfig {
  const { schemaVersion: _v, createdAt: _c, updatedAt: _u, ruleApproval: _r, ...rest } = cfg;
  const dbPath = relative(resolveCanonicalPath(workspaceDir), resolveCanonicalPath(cfg.dbPath));
  return JSON.parse(JSON.stringify({ ...rest, dbPath: dbPath.split(sep).join('/') })) as GovernanceConfig;
}

function changedSettings(approved: GovernanceConfig, current: GovernanceConfig): string[] {
  const a = approved as unknown as Record<string, unknown>;
  const b = current as unknown as Record<string, unknown>;
  const text = (v: unknown): string => (v === undefined ? '' : canonicalJson(v));
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => text(a[k]) !== text(b[k])).sort();
}

/** Differences only in line endings or leading BOM do not count as changes (git converts them across platforms) */
function comparable(file: AlangSpecContent['files'][number]): string {
  return 'text' in file ? file.text.replace(/^\uFEFF/, '').replaceAll('\r\n', '\n') : file.base64;
}

function changedFiles(approved: AlangSpecContent, current: AlangSpecContent | undefined): RulesDrift['changedFiles'] {
  if (!current) return [{ path: approved.main, change: 'missing' }];
  const now = new Map(current.files.map((f) => [f.path, comparable(f)]));
  const out: RulesDrift['changedFiles'] = [];
  for (const file of approved.files) {
    const text = now.get(file.path);
    if (text === undefined) out.push({ path: file.path, change: 'missing' });
    else if (text !== comparable(file)) out.push({ path: file.path, change: 'changed' });
    now.delete(file.path);
  }
  for (const path of now.keys()) out.push({ path, change: 'added' });
  return out;
}

/** Compare approved rules against the current files on disk; returns undefined if there is no drift */
export async function findRulesDrift(
  workspaceDir: string,
  approved: ApprovedRules,
  diskConfig: PersistedMcpProjectConfig | undefined,
): Promise<RulesDrift | undefined> {
  const settings = diskConfig ? changedSettings(approved.config, governanceOf(workspaceDir, diskConfig)) : ['project.json'];
  const files = new Map<string, RulesDrift['changedFiles'][number]>();
  for (const [i, spec] of approved.config.alangSpecs.entries()) {
    const path = spec.path?.trim();
    if (!path) continue;
    const content = approved.specs[i]!.content;
    const current = await AlangRulePack.readSpecContent(`${workspaceDir}/${content.main}`, workspaceDir).catch(() => undefined);
    for (const change of changedFiles(content, current)) files.set(change.path, change);
  }
  if (settings.length === 0 && files.size === 0) return undefined;
  return {
    changedFiles: [...files.values()],
    changedSettings: settings,
    hint: 'Rule files or project.json differ from the approved version; execution continues under the approved rules. Use sl_evolve_rules to tighten specs, or have a human run `state-loop rules approve` in the terminal to loosen specs or change other settings',
  };
}
