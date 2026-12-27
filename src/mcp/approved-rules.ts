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

/** 工作區規則在帳本裡的編號範圍；一個工作區只有一組規則，與 project.json 寫的 domain 無關 */
export const MCP_RULE_SCOPE = 'mcp-workspace';

/** project.json 裡的記號：指出帳本應該拿得出哪一次核准 */
export interface RuleApprovalMarker {
  seq: number;
  digest: string;
}

/** project.json 裡會影響規則與保護的設定；dbPath 改存相對路徑，工作區搬家後仍可用 */
export type GovernanceConfig = Omit<
  PersistedMcpProjectConfig,
  'schemaVersion' | 'createdAt' | 'updatedAt' | 'ruleApproval'
>;

export interface ApprovedSpec {
  name: string;
  content: AlangSpecContent;
}

/** 核准的完整內容；specs 與 config.alangSpecs 一一對應 */
export interface ApprovedRules {
  config: GovernanceConfig;
  specs: ApprovedSpec[];
}

/** 磁碟上的檔案和核准過的規則有哪些不同；有差異時仍以核准過的為準 */
export interface RulesDrift {
  changedFiles: Array<{ path: string; change: 'changed' | 'missing' | 'added' }>;
  changedSettings: string[];
  hint: string;
}

/** 給人核准前看的內容 */
export interface RulesReview {
  workspaceDir: string;
  /** 帳本最新的核准序號，沒有為 0 */
  latestSeq: number;
  markerSeq: number;
  approved?: { record: RuleApprovalRecord; rules: ApprovedRules };
  /** 帳本的核准紀錄不能用的原因 */
  problem?: string;
  /** 磁碟上目前的規則；沒有通過 A-Lang 檢查時改填 proposedError */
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

const HUMAN_STEP = '請由人在終端機執行 state-loop rules approve，看過差異後重新核准';

const LOAD_ERRORS: Record<string, string> = {
  E_RULE_APPROVAL_MISSING: 'project.json 記載規則已核准，帳本裡卻沒有核准紀錄（kernel.sqlite 可能被刪除或換掉）',
  E_RULE_APPROVAL_CORRUPT: '帳本裡的規則核准紀錄與指紋不符，內容可能被改過',
  E_RULE_APPROVAL_OUTDATED: '帳本裡的規則核准紀錄比 project.json 記載的舊（kernel.sqlite 可能被換成舊的備份）',
  E_RULE_APPROVAL_MISMATCH: '帳本裡的規則核准紀錄和 project.json 記載的不是同一份',
};

/** 帳本拿不出 project.json 所說的那次核准時拒絕，不退回去相信磁碟上的檔案 */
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
    `${code ? LOAD_ERRORS[code] : 'project.json 的 ruleApproval 格式不正確'}。${HUMAN_STEP}`,
  );
}

export function buildRuleApproval(input: {
  via: RuleApprovalRecord['via'];
  approvedBy: string;
  latestSeq: number;
  /** project.json 記號上的序號；帳本遺失後重新核准時，新的序號要比它大 */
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
  if (!gate.ok) throw new RuleApprovalError(gate.errors[0]!, '不符合新增規則核准的條件');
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

/** 只差在換行或檔頭 BOM 不算有改（git 在不同系統上會自動轉換） */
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

/** 比較核准過的規則和磁碟上目前的檔案；沒有差異回 undefined */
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
    hint: '規則檔或 project.json 和核准過的不同，目前仍照核准過的規則執行。收緊規格請用 sl_evolve_rules；放寬或改其他設定，請由人在終端機執行 state-loop rules approve',
  };
}
