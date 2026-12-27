import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, realpath, rename, rm, stat, writeFile } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { assertPermission } from '../core/adapter.ts';
import type { ActorContext } from '../core/types.ts';
import { resolveCanonicalPath } from '../firewall/tool-firewall.ts';
import { HIDDEN_DETAIL, redactedIssueSummary, redactReport } from '../kernel/agent-redaction.ts';
import type { ConsolidatedSkillPack } from '../kernel/aesa-types.ts';
import { AlangRulePack } from '../kernel/alang-pack.ts';
import {
  CapabilitySecurityError,
  verifyCapabilityToken,
  type CapabilityToken,
} from '../kernel/capability.ts';
import {
  computeFileSha256,
  ExternalBridgeError,
  invokeAttestedBridge,
  type AttestedExternalBridgeSpec,
} from '../kernel/external-bridge.ts';
import { StaleTransactionError, StateKernel } from '../kernel/kernel.ts';
import {
  createDeclarativeRuleValidator,
  inferFieldLabelsFromSampleState,
  type DeclarativeRuleSpec,
  type GuardPresetName,
} from '../kernel/presets.ts';
import {
  assertStateWithinLimits,
  probeSandboxCoexistence,
  RuntimeSecurityError,
  type SandboxFallbackMode,
} from '../kernel/runtime.ts';
import {
  distillLessonsToAlang,
  type DistilledHardeningCandidate,
} from '../kernel/lesson-distiller.ts';
import {
  exportActiveSkillPackToDir,
  importSkillDirAsApprenticeship,
} from '../kernel/skill-portability.ts';
import { SqliteStateDriver } from '../kernel/sqlite-driver.ts';
import { SqliteKernelStore } from '../kernel/store.ts';
import {
  RemoteVersionConflictError,
  type RuleApprovalRecord,
  type StateDriver,
  type StateValidator,
} from '../kernel/types.ts';
import {
  assertApprovedRulesLoadable,
  buildRuleApproval,
  findRulesDrift,
  governanceOf,
  MCP_RULE_SCOPE,
  RuleApprovalError,
} from './approved-rules.ts';
import type { ApprovedRules, ApprovedSpec, RuleApprovalMarker, RulesDrift, RulesReview } from './approved-rules.ts';

// ============================================================================
// State-Loop 零依賴標準 MCP Server（Model Context Protocol / JSON-RPC 2.0）
// 讓各大 AI Desktop（Antigravity / Claude Desktop / Cursor / Windsurf / Codex）
// 免寫任何膠水程式碼，直接透過 stdio MCP 掛載 StateKernel、A-Lang Z3 紅線、
// SQLite 狀態帳本、老員工經驗結晶、Tier-2 雜湊驗真外部橋接與 SKILL.md 遷移橋。
// ============================================================================

export const STATE_LOOP_MCP_SERVER_NAME = 'state-loop';
export const STATE_LOOP_MCP_SERVER_VERSION = '0.10.2';
export const DEFAULT_MCP_PROTOCOL_VERSION = '2024-11-05';
/** 本伺服器支援的協定版本（新到舊）；用戶端要求清單外版本時回覆第一項 */
const SUPPORTED_MCP_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', DEFAULT_MCP_PROTOCOL_VERSION];

export interface McpJsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface McpAlangSpecInput {
  /** 磁碟上 .alang 檔案路徑（與 source 二擇一） */
  path?: string;
  /** 內聯 A-Lang 規格名稱（當使用 source 時必填） */
  name?: string;
  /** 內聯 A-Lang 規格原始碼（與 path 二擇一） */
  source?: string;
}

export interface McpListRuleBinding {
  /** 對應的 A-Lang 模組名稱（若僅載入單一規格包可省略） */
  packName?: string;
  /** A-Lang 規則名稱 */
  ruleName: string;
  /** State 中陣列欄位路徑（支援點號巢狀，例如 "items" 或 "pipeline.records"） */
  arrayPath: string;
  /** 用於定位錯誤路徑之項目識別欄位（預設 "id"） */
  idField?: string;
  /** 選配：A-Lang 輸入鍵 -> 項目屬性名之對應表；省略時直接將整個物件欄位傳入規則 */
  fieldMap?: Record<string, string>;
}

export interface PersistedMcpProjectConfig {
  schemaVersion: 1;
  domain: string;
  tenantId: string;
  userId: string;
  dbPath: string;
  alangSpecs: McpAlangSpecInput[];
  listRuleBindings: McpListRuleBinding[];
  initialState: Record<string, unknown>;
  crystallizationThreshold: number;
  /** 選配：Zero-Config 預設策略 */
  preset?: GuardPresetName;
  /** 選配：是否自動掃描初始狀態推導外部不可信欄位 */
  autoDetectUntrusted?: boolean;
  /** 選配：顯式指定需隔離之不可信欄位路徑清單 */
  untrustedPaths?: string[];
  /** 選配：純 JSON 宣告式規則（免寫 .alang） */
  declarativeRules?: DeclarativeRuleSpec[];
  /** 選配：雙 Sandbox 共存降級策略 */
  sandboxFallbackMode?: SandboxFallbackMode;
  createdAt: string;
  updatedAt: string;
  /** 帳本裡目前生效的規則核准；由系統寫入 */
  ruleApproval?: RuleApprovalMarker;
}

interface LoadedWorkspaceHandle {
  workspaceDir: string;
  /** 核准過的設定，不一定等於磁碟上的 project.json */
  config: PersistedMcpProjectConfig;
  approvalStore: SqliteKernelStore;
  approval: RuleApprovalRecord;
  /** 與 config.alangSpecs 一一對應 */
  approvedSpecs: ApprovedSpec[];
  /** project.json 沒能同步時的說明；規則仍以帳本為準 */
  warning?: string;
  driver: StateDriver<Record<string, unknown>>;
  kernel: StateKernel<Record<string, unknown>>;
  packs: AlangRulePack[];
  detectedUntrustedPaths: string[];
}

export interface StateLoopMcpServerOptions {
  /** 預設工作區根目錄（當工具呼叫省略 workspaceDir 時使用） */
  defaultWorkspaceDir?: string;
  /** 選配：允許存取的根目錄白名單（含工作區、匯出目錄、腳本路徑邊界約束） */
  allowedRootDirs?: string[];
  /** 選配：宿主預註冊之受信任外部橋接器註冊表（鍵為 bridgeId，優先且鎖定參數，防止呼叫端竄改） */
  registeredBridges?: Record<string, AttestedExternalBridgeSpec>;
  /** 選配：Tier-2 外部橋接器允許的可執行檔白名單（未設或為空時預設 fail-closed 拒絕 ad-hoc 執行） */
  allowedBridgeExecutables?: string[];
  /** 選配：受信任之人類主體 Ed25519 公鑰（64-hex 清單），用於核驗放寬／刪除規則時之 CapabilityToken */
  trustedHumanPublicKeys?: string[];
  /** 選配：是否允許透過 sl_init_project 覆寫 sandboxFallbackMode（預設 false，僅由環境變數控制） */
  allowFallbackModeOverride?: boolean;
  /** 預設租戶 ID（預設 "local"） */
  defaultTenantId?: string;
  /** 預設使用者 ID（預設 "desktop-user"） */
  defaultUserId?: string;
}

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);
const DANGEROUS_BRIDGE_FLAGS = new Set([
  '-e',
  '--eval',
  '-p',
  '--print',
  '-c',
  '-r',
  '-m',
  '--require',
  '--import',
  '--loader',
  '--experimental-loader',
  '--input-type',
  '--env-file',
  '--env-file-if-exists',
  '--inspect',
  '--inspect-brk',
  '--inspect-port',
  '--experimental-permission',
  '--allow-fs-read',
  '--allow-fs-write',
  '--allow-child-process',
]);

function isDangerousBridgeFlag(rawArg: string): boolean {
  const lower = rawArg.trim().toLowerCase();
  if (!lower) return false;
  const flagName = lower.includes('=') ? lower.slice(0, lower.indexOf('=')) : lower;
  if (DANGEROUS_BRIDGE_FLAGS.has(flagName)) return true;
  if (flagName.startsWith('--inspect') || flagName.startsWith('--env-file')) return true;
  // 攔截 Node/Python 複合短旗標（如 -pe、-ep、-er、-pr、-ce 等含求值或預載字元之短旗標群組）
  if (/^-[a-z]{2,}$/.test(flagName) && /[eprc]/.test(flagName.slice(1))) {
    return true;
  }
  return false;
}

function isWithinDirectory(baseDir: string, targetPath: string): boolean {
  const realBase = resolveCanonicalPath(baseDir);
  const realTarget = resolveCanonicalPath(targetPath);
  const rel = relative(realBase, realTarget);
  if (rel === '') return true;
  if (isAbsolute(rel)) return false;
  if (rel === '..' || rel.startsWith(`..${sep}`) || rel.startsWith('../') || rel.startsWith('..\\')) {
    return false;
  }
  return true;
}

function getByDotPath(obj: unknown, dotPath: string): unknown {
  if (!dotPath) return obj;
  const parts = dotPath.split('.').filter(Boolean);
  let cur: unknown = obj;
  for (const part of parts) {
    if (FORBIDDEN_PATH_SEGMENTS.has(part)) return undefined;
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function defaultActorForConfig(cfg: PersistedMcpProjectConfig): ActorContext {
  if (cfg.preset === 'mcp_readonly_inspector') {
    return {
      userId: cfg.userId,
      tenantId: cfg.tenantId,
      roles: ['viewer'],
      permissions: ['snapshot:read'],
      rlsScope: {},
    };
  }
  return {
    userId: cfg.userId,
    tenantId: cfg.tenantId,
    roles: ['editor'],
    permissions: [
      'snapshot:read',
      'state:commit',
      'state:rollback',
      'recipe:promote',
    ],
    rlsScope: {},
  };
}

function evolutionActorForConfig(cfg: PersistedMcpProjectConfig): ActorContext {
  const base = defaultActorForConfig(cfg);
  assertPermission(base, 'state:commit');
  return {
    ...base,
    permissions: [...base.permissions, 'state:approve'],
  };
}

/** 取出要存進核准紀錄的規格內容；內聯規格沒有檔名，給固定的名稱 */
function approvedSpecsOf(workspaceDir: string, specs: McpAlangSpecInput[], packs: AlangRulePack[]): ApprovedSpec[] {
  return packs.map((pack, i) => {
    const content = pack.getLoadedSpec(workspaceDir);
    if (specs[i]!.path) return { name: pack.name, content };
    const main = `.state-loop-inline-${pack.name.replace(/[^a-zA-Z0-9_-]/g, '_')}.alang`;
    const files = content.files.map((f) => (f.path === content.main ? { ...f, path: main } : f));
    return { name: pack.name, content: { main, files } };
  });
}

function packOfBinding(packs: AlangRulePack[], binding: McpListRuleBinding): AlangRulePack | undefined {
  if (binding.packName) return packs.find((p) => p.name === binding.packName);
  return packs.length === 1 ? packs[0] : packs.find((p) => declaresRule(p, binding.ruleName));
}

const declaresRule = (pack: AlangRulePack, name: string): boolean =>
  pack.catalog.rules.includes(name) || pack.catalog.memories.includes(name);

/** 未授權時，既有綁定必須仍然檢查同一個陣列、同樣的欄位；可以多對應新的欄位 */
function keepsBinding(existing: McpListRuleBinding, next: McpListRuleBinding): boolean {
  if (next.ruleName !== existing.ruleName || next.arrayPath !== existing.arrayPath) return false;
  const fields = Object.entries(existing.fieldMap ?? {});
  const map = next.fieldMap ?? {};
  return fields.length === 0 ? Object.keys(map).length === 0 : fields.every(([key, field]) => map[key] === field);
}

/** 未授權時，既有綁定不可移除、改成檢查別的欄位，或改接到另一個規格包的同名規則 */
function assertBindingsKept(
  current: { packs: AlangRulePack[]; bindings: McpListRuleBinding[] },
  /** 還沒編譯時不給 packs，只比對綁定本身 */
  next: { packs?: AlangRulePack[]; bindings: McpListRuleBinding[] },
): void {
  for (const existing of current.bindings) {
    const from = packOfBinding(current.packs, existing);
    // 只有一個舊規格包有這條規則時，包名可以換：演化證明就是和它比對的
    const onlyOne = current.packs.filter((p) => declaresRule(p, existing.ruleName)).length <= 1;
    const isMemory = (p: AlangRulePack | undefined): boolean => !!p?.catalog.memories.includes(existing.ruleName);
    const kept = next.bindings.some((b) => {
      if (!keepsBinding(existing, b)) return false;
      if (!next.packs) return true;
      const to = packOfBinding(next.packs, b);
      return to?.name === from?.name || (onlyOne && isMemory(to) === isMemory(from));
    });
    if (!kept) {
      throw new Error(
        `E_RULE_BINDING_ILLEGAL_REMOVAL: 未經人類密碼學授權，禁止解綁既有規則 "${existing.ruleName}"（陣列路徑 "${existing.arrayPath}"），也不可改成檢查別的欄位或別的規格包`,
      );
    }
  }
}

const projectFileOf = (workspaceDir: string): string => join(workspaceDir, '.state-loop', 'project.json');
const approvalLedgerOf = (workspaceDir: string): string => join(workspaceDir, '.state-loop', 'kernel.sqlite');

/**
 * 更新 project.json 的部分欄位，其他欄位照舊。先寫暫存檔再換上，別的行程不會讀到寫一半的內容。
 * 生效的規則以帳本為準，所以寫不進去只回傳說明，不當成失敗。
 */
async function updateProjectFile(
  workspaceDir: string,
  change: Partial<PersistedMcpProjectConfig>,
): Promise<string | undefined> {
  let temp: string | undefined;
  try {
    const target = await realpath(projectFileOf(workspaceDir));
    const disk = JSON.parse(await readFile(target, 'utf8')) as PersistedMcpProjectConfig;
    const { mode } = await stat(target);
    temp = `${target}.${process.pid}-${randomBytes(4).toString('hex')}.tmp`;
    await writeFile(temp, JSON.stringify({ ...disk, ...change }, null, 2), { encoding: 'utf8', mode });
    for (let attempt = 0; ; attempt += 1) {
      try {
        await rename(temp, target);
        return undefined;
      } catch (err) {
        // Windows 上別的程式正在讀取時會暫時無法替換
        const code = (err as NodeJS.ErrnoException).code ?? '';
        if (attempt >= 20 || !['EPERM', 'EACCES', 'EBUSY'].includes(code)) throw err;
        await new Promise((r) => setTimeout(r, 25));
      }
    }
  } catch (err) {
    if (temp) await rm(temp, { force: true }).catch(() => undefined);
    return `規則已記進帳本，但 project.json 沒有更新成功：${err instanceof Error ? err.message : String(err)}`;
  }
}

/** approved 有內容的規格從核准紀錄載入，其餘讀取目前的檔案 */
async function compilePacksAndValidators(
  workspaceDir: string,
  specs: McpAlangSpecInput[],
  bindings: McpListRuleBinding[],
  approved: Array<ApprovedSpec | undefined> = [],
): Promise<{
  packs: AlangRulePack[];
  validators: StateValidator<Record<string, unknown>>[];
}> {
  const packs: AlangRulePack[] = [];
  for (const [i, spec] of specs.entries()) {
    const saved = approved[i];
    if (saved) {
      packs.push(await AlangRulePack.compileFromContent(saved.name, saved.content, { baseDir: workspaceDir }));
    } else if (spec.path) {
      const abs = resolve(workspaceDir, spec.path);
      packs.push(await AlangRulePack.compileFromFile(abs, { name: spec.name, baseDir: workspaceDir }));
    } else if (spec.source) {
      const packName = spec.name?.trim() || 'inline_policy';
      packs.push(
        await AlangRulePack.compileFromSource(packName, spec.source, { baseDir: workspaceDir }),
      );
    } else {
      throw new Error('alangSpecs 每一項必須提供 path 或 source');
    }
  }

  const validators: StateValidator<Record<string, unknown>>[] = [];
  for (const binding of bindings) {
    const targetPack = packOfBinding(packs, binding);
    if (!targetPack) {
      throw new Error(
        `找不到規則或結晶記憶 "${binding.ruleName}" 所屬之 A-Lang 規格包（packName=${binding.packName ?? 'auto'}）`,
      );
    }
    const idField = binding.idField ?? 'id';
    const validator = targetPack.createListRuleValidator<Record<string, unknown>, Record<string, unknown>>(
      binding.ruleName,
      (ctx) => {
        const list = getByDotPath(ctx.after, binding.arrayPath);
        return Array.isArray(list) ? (list as Record<string, unknown>[]) : [];
      },
      (item, index) => {
        const rawId = item && typeof item === 'object' ? item[idField] : undefined;
        const itemTag = rawId !== undefined && rawId !== null ? String(rawId) : String(index);
        let inputObj: Record<string, unknown>;
        if (binding.fieldMap && Object.keys(binding.fieldMap).length > 0) {
          inputObj = {};
          for (const [ruleKey, itemProp] of Object.entries(binding.fieldMap)) {
            inputObj[ruleKey] = getByDotPath(item, itemProp);
          }
        } else {
          inputObj = item && typeof item === 'object' ? { ...item } : {};
        }
        return {
          path: `${binding.arrayPath}.${itemTag}`,
          input: inputObj,
        };
      },
    );
    validators.push(validator);
  }

  return { packs, validators };
}

class ExpectedVersionError extends Error {
  readonly code = 'E_EXPECTED_VERSION_REQUIRED';
}

/** 寫入類工具一律由呼叫端帶入它讀到的版本；伺服器端不代猜 */
function requireExpectedVersion(tool: string, args: Record<string, unknown>): number {
  const v = args.expectedVersion;
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new ExpectedVersionError(
      `E_EXPECTED_VERSION_REQUIRED: ${tool} 必須提供整數 expectedVersion（>= 0）。請先呼叫 sl_get_context 讀取狀態，並帶入其回傳的 currentVersion。`,
    );
  }
  return v;
}

const EXPECTED_VERSION_SCHEMA = {
  type: 'integer',
  minimum: 0,
  description:
    '必填：呼叫端讀到的版本號（sl_get_context 或前一次寫入回傳的 currentVersion）；版本已前進則回傳 conflict',
};

function buildDeclarativeTransformCode(args: {
  transformCode?: string;
  mergePatch?: Record<string, unknown>;
  appendToArray?: { arrayPath: string; items: unknown[] };
}): { code: string; params: Record<string, unknown> } {
  if (typeof args.transformCode === 'string' && args.transformCode.trim().length > 0) {
    return { code: args.transformCode.trim(), params: {} };
  }
  if (args.appendToArray) {
    const pathKey = args.appendToArray.arrayPath.trim();
    if (
      !/^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)*$/.test(pathKey) ||
      pathKey.split('.').some((seg) => FORBIDDEN_PATH_SEGMENTS.has(seg))
    ) {
      throw new Error(`不合法的 arrayPath："${pathKey}"`);
    }
    return {
      code: `(s, p) => {
  const next = structuredClone(s);
  const parts = String(p.__arrayPath).split('.');
  let cur = next;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw new TypeError('禁止存取危險原型屬性：' + k);
    }
    if (!Object.prototype.hasOwnProperty.call(cur, k) || !cur[k] || typeof cur[k] !== 'object') cur[k] = {};
    cur = cur[k];
  }
  const leaf = parts[parts.length - 1];
  if (leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') {
    throw new TypeError('禁止存取危險原型屬性：' + leaf);
  }
  const prev = Object.prototype.hasOwnProperty.call(cur, leaf) && Array.isArray(cur[leaf]) ? cur[leaf] : [];
  cur[leaf] = [...prev, ...p.__items];
  return next;
}`,
      params: {
        __arrayPath: pathKey,
        __items: args.appendToArray.items,
      },
    };
  }
  if (args.mergePatch && typeof args.mergePatch === 'object' && !Array.isArray(args.mergePatch)) {
    return {
      code: `(s, p) => ({ ...structuredClone(s), ...structuredClone(p.__patch) })`,
      params: { __patch: args.mergePatch },
    };
  }
  throw new Error('sl_commit 必須提供 transformCode、mergePatch 或 appendToArray 三者之一');
}

export const STATE_LOOP_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'sl_init_project',
    description:
      '初始化或重新載入指定工作區的 State-Loop 治理帳本（.state-loop/project.json 與 kernel.sqlite），可掛載 A-Lang 規格檔與宣告式清單驗證規則，完全免寫 TypeScript 膠水程式。第一次載入時會把規則記成核准內容，之後改檔案不會生效，只在 rulesDrift 回報差異。',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string', description: '目標專案工作區絕對路徑（省略時使用預設目錄）' },
        domain: { type: 'string', description: '專案領域識別碼（例如 "research-curation"、"site-ops"）' },
        initialState: { type: 'object', description: '初始 JSON 狀態物件（僅在首次建立時生效）' },
        alangSpecs: {
          type: 'array',
          description: '選配：要掛載的 A-Lang 規格清單（支援磁碟 path 或內聯 source）',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              name: { type: 'string' },
              source: { type: 'string' },
            },
          },
        },
        listRuleBindings: {
          type: 'array',
          description: '選配：將 A-Lang rule 自動綁定至狀態陣列欄位之宣告式對應表',
          items: {
            type: 'object',
            required: ['ruleName', 'arrayPath'],
            properties: {
              packName: { type: 'string' },
              ruleName: { type: 'string' },
              arrayPath: { type: 'string' },
              idField: { type: 'string' },
              fieldMap: { type: 'object' },
            },
          },
        },
        crystallizationThreshold: {
          type: 'number',
          description: '自動結晶 0-Token Action 所需重複次數（預設 3）',
        },
        preset: {
          type: 'string',
          enum: ['strict_write_guard', 'fast_cache_workflow', 'mcp_readonly_inspector'],
          description: '選配：Zero-Config 預設策略原型（自動決定不可信欄位偵測與結晶參數）',
        },
        autoDetectUntrusted: {
          type: 'boolean',
          description: '選配：自動掃描 initialState 偵測外部不可信文字欄位並啟用雙域 Vault 隔離',
        },
        untrustedPaths: {
          type: 'array',
          items: { type: 'string' },
          description: '選配：顯式指定需鎖入 Vault 隔離之欄位路徑（支援 [*] 陣列萬用字元）',
        },
        declarativeRules: {
          type: 'array',
          description: '選配：純 JSON 宣告式規則清單（免手寫 .alang，可設範圍、唯一鍵、超額需簽核與累計上限）',
          items: { type: 'object' },
        },
        sandboxFallbackMode: {
          type: 'string',
          enum: ['fail_closed', 'vm_isolated_fallback'],
          description: '選配：外層容器/CLI 沙盒封鎖 Worker 時之處理模式（預設 fail_closed）',
        },
      },
    },
  },
  {
    name: 'sl_get_context',
    description:
      '極低 Token 喚醒當前工作區的 State-Loop 狀態、版本號、A-Lang 硬規則原文、現役老員工踩坑經驗（VeteranLessons）、已結晶 0-Token Actions 與現役技能包。',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string' },
        goal: { type: 'string', description: '選配：當前任務目標，用於排序最相關的經驗與技能' },
        params: { type: 'object', description: '選配：任務參數' },
        compact: {
          type: 'boolean',
          description: '若為 true，僅回傳精簡狀態摘要與統計計數以極度節省 Token（預設 false）',
        },
      },
    },
  },
  {
    name: 'sl_commit',
    description:
      '透過 StateKernel 提交受 A-Lang 規格把關的狀態變更。支援純函式 transformCode、淺層合併 mergePatch 或陣列追加 appendToArray；若違反 A-Lang 規則將拒絕入帳並回傳結構化診斷供即時自癒，重複模式將自動結晶為 0-Token Action。',
    inputSchema: {
      type: 'object',
      required: ['goal', 'expectedVersion'],
      properties: {
        workspaceDir: { type: 'string' },
        goal: { type: 'string', description: '本次狀態變更之業務目標說明' },
        params: { type: 'object', description: '傳遞給 transformCode 或已結晶 Action 的參數' },
        transformCode: {
          type: 'string',
          description: '純函式轉換程式碼，例如 "(s, p) => ({ ...s, count: s.count + 1 })"',
        },
        mergePatch: { type: 'object', description: '宣告式頂層合併物件（無須寫 JS）' },
        appendToArray: {
          type: 'object',
          description: '宣告式陣列追加（無須寫 JS）',
          required: ['arrayPath', 'items'],
          properties: {
            arrayPath: { type: 'string' },
            items: { type: 'array' },
          },
        },
        tokensUsed: { type: 'number', description: '選配：本次推論消耗之 Token 數' },
        expectedVersion: EXPECTED_VERSION_SCHEMA,
      },
    },
  },
  {
    name: 'sl_undo',
    description:
      '一鍵單調遞增回滾狀態至上一版本（或指定 targetVersion），不刪除歷史或重用版號；僅在現行版本等於 expectedVersion 時執行，防止誤撤銷他人之新提交。',
    inputSchema: {
      type: 'object',
      required: ['expectedVersion'],
      properties: {
        workspaceDir: { type: 'string' },
        targetVersion: { type: 'number', description: '選配：指定回滾版本號；省略時回滾至上一版' },
        reason: { type: 'string', description: '回滾原因說明' },
        expectedVersion: EXPECTED_VERSION_SCHEMA,
      },
    },
  },
  {
    name: 'sl_record_lesson',
    description:
      '將使用者回饋、視覺偏好或踩坑避雷規則記為持久化 VeteranLesson（manual_note），跨對話與重啟自動喚醒。',
    inputSchema: {
      type: 'object',
      required: ['guidance'],
      properties: {
        workspaceDir: { type: 'string' },
        guidance: { type: 'string', description: '具體可執行的避坑規則或使用者偏好' },
        triggerCodes: { type: 'array', items: { type: 'string' } },
        goalPattern: { type: 'string' },
        paramKeys: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'sl_list_lessons',
    description: '查詢工作區內持久化之老員工踩坑經驗（支援 compact 極簡文字格式）。',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string' },
        includeArchived: { type: 'boolean' },
        compact: { type: 'boolean' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'sl_evolve_rules',
    description:
      '熱升級工作區之 A-Lang 規格與清單驗證綁定，自動執行 Z3 四態演化證明（防止未授權放寬規則）、重驗舊結晶 Action 並歸檔過期自動筆記（保留 manual_note）。通過後記為新的核准內容；放寬規則或改其他設定，請由人在終端機執行 state-loop rules approve。',
    inputSchema: {
      type: 'object',
      required: ['alangSpecs'],
      properties: {
        workspaceDir: { type: 'string' },
        alangSpecs: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              name: { type: 'string' },
              source: { type: 'string' },
            },
          },
        },
        listRuleBindings: {
          type: 'array',
          items: {
            type: 'object',
            required: ['ruleName', 'arrayPath'],
            properties: {
              packName: { type: 'string' },
              ruleName: { type: 'string' },
              arrayPath: { type: 'string' },
              idField: { type: 'string' },
              fieldMap: { type: 'object' },
            },
          },
        },
        humanAuthorized: {
          type: 'boolean',
          description: '當規格涉及放寬（loosen）或移除既有 memory/world 時，須明確經人工授權為 true',
        },
        archiveStaleLessons: { type: 'boolean' },
        mode: {
          type: 'string',
          enum: ['replace', 'patch'],
          description: 'replace=全量替換（預設）；patch=僅覆蓋同名規格包並保留其餘規格包',
        },
        casStoreDir: {
          type: 'string',
          description: '選配：將通過驗證的規格原子寫入指定 .alang-cas 稽核樹目錄',
        },
        allowedRemovedMemories: {
          type: 'array',
          items: { type: 'string' },
          description: '選配：顯式允許重構移除的舊結晶記憶名稱清單',
        },
      },
    },
  },
  {
    name: 'sl_invoke_bridge',
    description:
      '安全呼叫經 SHA-256 雜湊驗真的外部確定性 CLI 腳本（零 Shell 注入、stdin JSON、逾時保護），或先計算腳本之 SHA-256 指紋供註冊防竄改。',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['hash', 'run'], description: 'hash=計算腳本SHA-256；run=驗真並執行' },
        scriptPath: { type: 'string' },
        bridgeId: { type: 'string' },
        version: { type: 'string' },
        executable: { type: 'string' },
        expectedScriptSha256: { type: 'string' },
        fixedArgs: { type: 'array', items: { type: 'string' } },
        capabilityMode: { type: 'string', enum: ['read_only_inspector', 'outbox_effect'] },
        timeoutMs: { type: 'number' },
        cwd: { type: 'string' },
        stdinPayload: { type: 'object' },
      },
    },
  },
  {
    name: 'sl_export_skill',
    description:
      '將已轉正之 ConsolidatedSkillPack（或附帶當前活躍經驗之指定技能包）匯出為跨專案可移植之標準 SKILL.md 目錄結構（含 manifest.json、references/lessons.md 與 resources/spec.alang）。',
    inputSchema: {
      type: 'object',
      required: ['outDir'],
      properties: {
        workspaceDir: { type: 'string' },
        outDir: { type: 'string', description: '輸出技能目錄路徑' },
        skillIdOrName: { type: 'string', description: '已存在於帳本內之技能包 ID 或名稱' },
        allowNonActive: { type: 'boolean', description: '是否允許匯出尚未達 active 之技能包（預設 false）' },
        adHocSkillName: {
          type: 'string',
          description: '選配：若尚無睡眠整理後之技能包，可直接以當前現役經驗與 SOP 合成可攜技能包（需搭配 allowNonActive: true）',
        },
        adHocSop: { type: 'array', items: { type: 'string' } },
        adHocKeywords: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'sl_import_skill',
    description:
      '將外部標準 SKILL.md 技能目錄安全匯入當前工作區之 StateKernel（經 CaMeL 防注入與零常數外洩掃描，降格為 apprenticeship 經驗與候選技能包）。',
    inputSchema: {
      type: 'object',
      required: ['skillDir'],
      properties: {
        workspaceDir: { type: 'string' },
        skillDir: { type: 'string', description: '外部 SKILL.md 技能目錄路徑' },
        skillPackName: { type: 'string' },
        sensitiveLiterals: { type: 'array', items: { type: 'string' } },
        activateSpec: {
          type: 'boolean',
          description: '選配：是否於 SHA-256 驗真通過後顯式啟用附帶的 resources/spec.alang 成為現役硬護欄（預設 false，僅回傳 pendingSpecPath）',
        },
        allowUnpinnedSpec: {
          type: 'boolean',
          description: '搭配 activateSpec: true 時，若 manifest.json 未釘選 specSha256 預設拒絕，設為 true 方放行',
        },
        casStoreDir: {
          type: 'string',
          description: '搭配 activateSpec: true 時選配指定 .alang-cas 稽核樹目錄（省略時若工作區已有 .alang-cas 則自動寫入）',
        },
        humanAuthorized: {
          type: 'boolean',
          description: '搭配 activateSpec: true 時，若涉及放寬／重構需明確人工授權',
        },
        listRuleBindings: {
          type: 'array',
          description: '搭配 activateSpec: true 時選配附加之陣列驗證綁定',
          items: {
            type: 'object',
            required: ['ruleName', 'arrayPath'],
            properties: {
              packName: { type: 'string' },
              ruleName: { type: 'string' },
              arrayPath: { type: 'string' },
              idField: { type: 'string' },
              fieldMap: { type: 'object' },
            },
          },
        },
      },
    },
  },
  {
    name: 'sl_probe_sandbox',
    description:
      '即時探測外層宿主環境（Docker / 桌面多 CLI 沙盒 / Node --permission）與 State-Loop 內建隔離 Worker 沙盒是否無衝突共存，並回傳建議降級設定。',
    inputSchema: {
      type: 'object',
      properties: {
        timeoutMs: { type: 'number', description: '探測逾時毫秒（預設 3000）' },
        fallbackMode: {
          type: 'string',
          enum: ['fail_closed', 'vm_isolated_fallback'],
          description: '選配：檢視目標降級模式',
        },
      },
    },
  },
  {
    name: 'sl_propose_hardening',
    description:
      '將工作區高命中率之 VeteranLesson 軟記憶確定性蒸餾為 .alang 硬契約（memory invariant / world forbid），先跑 Z3 編譯與四態演化預演（自動過濾 EQUIVALENT_NOOP 與攔截矛盾／放寬）；預設 dry-run（apply=false），僅於顯式 apply=true 時套用並可同步落盤 .alang-cas。',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string' },
        minHits: {
          type: 'number',
          description: '最低命中次數門檻（省略時 manual_note=1、其餘經驗=2）',
        },
        targetPackName: {
          type: 'string',
          description: '選配：指定要在其上收緊的既有規格包名稱（省略時自動取第一份現役規格包）',
        },
        targetMemoryName: {
          type: 'string',
          description: '選配：指定要收緊或新建的 memory 單元名稱',
        },
        targetWorldName: {
          type: 'string',
          description: '選配：指定要附加 forbid 或新建的 world 單元名稱',
        },
        syncRuleNames: {
          type: 'array',
          items: { type: 'string' },
          description: '選配：同步收緊指定名稱之 (rule ...)',
        },
        explicitCandidates: {
          type: 'array',
          description: '選配：額外提供結構化候選規則（numeric_bound / world_forbid）',
          items: { type: 'object' },
        },
        apply: {
          type: 'boolean',
          description: '是否實際套用通過 Z3 預演之推薦提案（預設 false 僅回傳預演草案）',
        },
        casStoreDir: {
          type: 'string',
          description: '搭配 apply=true 時寫入之 .alang-cas 稽核樹目錄（省略時若工作區已有 .alang-cas 則自動寫入）',
        },
      },
    },
  },
];

export class StateLoopMcpServer {
  private readonly handles = new Map<string, LoadedWorkspaceHandle>();
  private readonly mountingPromises = new Map<string, Promise<LoadedWorkspaceHandle>>();
  private readonly maxOpenWorkspaces = 64;
  private readonly defaultWorkspaceDir: string;
  private readonly allowedRootDirs?: string[];
  private readonly registeredBridges: Record<string, AttestedExternalBridgeSpec>;
  private readonly allowedBridgeExecutables?: string[];
  private readonly trustedHumanPublicKeys: Set<string>;
  private readonly allowFallbackModeOverride: boolean;
  private readonly defaultTenantId: string;
  private readonly defaultUserId: string;

  constructor(options: StateLoopMcpServerOptions = {}) {
    this.defaultWorkspaceDir = resolve(options.defaultWorkspaceDir ?? process.cwd());
    this.allowedRootDirs = options.allowedRootDirs
      ? options.allowedRootDirs.map((d) => resolve(d))
      : undefined;
    this.registeredBridges = options.registeredBridges
      ? structuredClone(options.registeredBridges)
      : {};
    this.allowedBridgeExecutables = options.allowedBridgeExecutables;
    this.trustedHumanPublicKeys = new Set(
      (options.trustedHumanPublicKeys ?? []).map((k) => k.trim().toLowerCase()).filter(Boolean),
    );
    this.allowFallbackModeOverride = options.allowFallbackModeOverride === true;
    this.defaultTenantId = options.defaultTenantId ?? 'local';
    this.defaultUserId = options.defaultUserId ?? 'desktop-user';
  }

  private assertPathAllowed(targetPath: string, label: string, extraAllowedRoots: string[] = []): void {
    const resolvedTarget = resolve(targetPath);
    if (!this.allowedRootDirs || this.allowedRootDirs.length === 0) return;
    const roots = [...this.allowedRootDirs, ...extraAllowedRoots.map((r) => resolve(r))];
    if (!roots.some((root) => isWithinDirectory(root, resolvedTarget))) {
      throw new Error(
        `PATH_OUTSIDE_ALLOWED_ROOTS: 路徑 "${label}" (${resolvedTarget}) 超出宿主允許之根目錄邊界`,
      );
    }
  }

  private async assertExistingRealPathAllowed(
    targetPath: string,
    label: string,
    extraAllowedRoots: string[] = [],
  ): Promise<string> {
    const abs = resolve(targetPath);
    this.assertPathAllowed(abs, label, extraAllowedRoots);
    const realTarget = await realpath(abs);
    if (this.allowedRootDirs && this.allowedRootDirs.length > 0) {
      const realRoots: string[] = [];
      for (const r of [...this.allowedRootDirs, ...extraAllowedRoots]) {
        try {
          realRoots.push(await realpath(resolve(r)));
        } catch {
          realRoots.push(resolve(r));
        }
      }
      if (!realRoots.some((root) => isWithinDirectory(root, realTarget))) {
        throw new Error(
          `PATH_OUTSIDE_ALLOWED_ROOTS: 實體路徑 "${label}" (${realTarget}) 透過符號連結超出允許之根目錄邊界`,
        );
      }
    }
    return realTarget;
  }

  private verifyMcpHumanAuthorization(
    args: Record<string, unknown>,
    handle: LoadedWorkspaceHandle,
    operation: string,
  ): boolean {
    if (args.humanAuthorized !== true) {
      return false;
    }
    const rawToken = args.capabilityToken as CapabilityToken | undefined;
    if (!rawToken || typeof rawToken !== 'object') {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `E_HUMAN_APPROVAL_REQUIRED: 操作 "${operation}" 要求人類授權（humanAuthorized=true）時必須提供經宿主釘選人類公鑰簽署之 Ed25519 capabilityToken，不可僅傳布林值自授權`,
      );
    }
    if (this.trustedHumanPublicKeys.size === 0) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `E_HUMAN_APPROVAL_REQUIRED: 宿主未設定 trustedHumanPublicKeys（SL_MCP_TRUSTED_HUMAN_PUBKEYS），拒絕未驗證之人類授權覆寫`,
      );
    }
    const pub = (rawToken.pub_key ?? '').trim().toLowerCase();
    if (!this.trustedHumanPublicKeys.has(pub)) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `capabilityToken 公鑰不在宿主 trustedHumanPublicKeys 清單內，拒絕操作 "${operation}"`,
      );
    }
    handle.kernel.revocationRegistry.assertNotRevoked(rawToken);
    const allowedGates = Array.isArray(rawToken.allowed_gates) ? rawToken.allowed_gates : [];
    const requiredGate = allowedGates.includes('evolve_rules')
      ? 'evolve_rules'
      : 'human_override';
    verifyCapabilityToken(rawToken, {
      requiredPrincipal: 'human',
      requiredGate,
    });
    return true;
  }

  private resolveWorkspaceDir(raw?: unknown): string {
    const rawResolved =
      typeof raw === 'string' && raw.trim().length > 0
        ? resolve(raw.trim())
        : this.defaultWorkspaceDir;
    // 先展開符號連結與 Windows Directory Junction 再驗證 allowedRootDirs，杜絕免特權 Junction 逃逸
    const canonical = resolveCanonicalPath(rawResolved);
    this.assertPathAllowed(rawResolved, 'workspaceDir');
    this.assertPathAllowed(canonical, 'workspaceDir');
    return canonical;
  }

  private syncSharedSqliteRegistries(handle: LoadedWorkspaceHandle): void {
    const domain = handle.config.domain;
    // 經驗每次變更都會即時落盤，帳本即權威；hydrate 會清空再載入，因此必須整批傳入
    const savedLessons = handle.kernel.store.loadLessons?.(domain);
    if (savedLessons) handle.kernel.lessonRegistry.hydrate(savedLessons);
    const savedActions = handle.kernel.store.loadActions(domain);
    if (savedActions.length > 0) {
      handle.kernel.actionRegistry.hydrate(savedActions);
    }
  }

  private async openOrLoadWorkspace(workspaceDir: string): Promise<LoadedWorkspaceHandle> {
    const existing = this.handles.get(workspaceDir);
    // 規則有沒有更新只看帳本的核准序號（別的行程或人工核准都會新增一筆），不看 project.json
    if (existing && existing.approvalStore.latestRuleApprovalSeq(MCP_RULE_SCOPE) === existing.approval.seq) {
      this.syncSharedSqliteRegistries(existing);
      return existing;
    }
    const inflight = this.mountingPromises.get(workspaceDir);
    if (inflight) return inflight;
    const mountPromise = this.mountWorkspace(workspaceDir).finally(() => {
      this.mountingPromises.delete(workspaceDir);
    });
    this.mountingPromises.set(workspaceDir, mountPromise);
    return mountPromise;
  }

  private async readProjectFile(workspaceDir: string): Promise<PersistedMcpProjectConfig> {
    const cfg = JSON.parse(await readFile(projectFileOf(workspaceDir), 'utf8')) as PersistedMcpProjectConfig;
    if (!isWithinDirectory(workspaceDir, cfg.dbPath)) {
      throw new Error(
        `PATH_OUTSIDE_ALLOWED_ROOTS: project.json 內的 dbPath (${cfg.dbPath}) 超出工作區目錄邊界`,
      );
    }
    return { ...cfg, alangSpecs: cfg.alangSpecs ?? [], listRuleBindings: cfg.listRuleBindings ?? [] };
  }

  /** 編譯磁碟上目前的規則，並取出要核准的完整內容 */
  private async compileRulesFromDisk(
    workspaceDir: string,
    cfg: PersistedMcpProjectConfig,
  ): Promise<{ rules: ApprovedRules; packs: AlangRulePack[]; validators: StateValidator<Record<string, unknown>>[] }> {
    for (const spec of cfg.alangSpecs) {
      if (spec.path?.trim()) {
        await this.assertExistingRealPathAllowed(
          resolve(workspaceDir, spec.path.trim()),
          'alangSpecs[].path',
          [workspaceDir],
        );
      }
    }
    const compiled = await compilePacksAndValidators(workspaceDir, cfg.alangSpecs, cfg.listRuleBindings);
    const specs = approvedSpecsOf(workspaceDir, cfg.alangSpecs, compiled.packs);
    return { ...compiled, rules: { config: governanceOf(workspaceDir, cfg), specs } };
  }

  /** 取得這個工作區生效的規則：帳本有核准紀錄就只用那一份，第一次載入才收下磁碟上的檔案 */
  private async loadApprovedRules(
    workspaceDir: string,
    approvalStore: SqliteKernelStore,
  ): Promise<{
    approval: RuleApprovalRecord;
    config: PersistedMcpProjectConfig;
    specs: ApprovedSpec[];
    packs: AlangRulePack[];
    validators: StateValidator<Record<string, unknown>>[];
    warning?: string;
  }> {
    const disk = await this.readProjectFile(workspaceDir);
    for (;;) {
      const saved = approvalStore.loadLatestRuleApproval(MCP_RULE_SCOPE);
      assertApprovedRulesLoadable(saved, disk.ruleApproval);
      let approval = saved;
      let loaded: Awaited<ReturnType<typeof this.compileRulesFromDisk>>;
      if (saved) {
        const rules = JSON.parse(saved.payload) as ApprovedRules;
        const { alangSpecs, listRuleBindings } = rules.config;
        const compiled = await compilePacksAndValidators(workspaceDir, alangSpecs, listRuleBindings, rules.specs);
        loaded = { ...compiled, rules };
      } else {
        loaded = await this.compileRulesFromDisk(workspaceDir, disk);
        approval = buildRuleApproval({
          via: 'first_load',
          approvedBy: disk.userId,
          latestSeq: 0,
          rules: loaded.rules,
        });
        if (!approvalStore.appendRuleApproval(approval, 0)) {
          // 別的行程剛好先收下了，改用那一份
          for (const p of loaded.packs) await p.dispose();
          continue;
        }
      }
      const marker = { seq: approval!.seq, digest: approval!.digest };
      const warning =
        disk.ruleApproval?.seq === marker.seq
          ? undefined
          : await updateProjectFile(workspaceDir, { ruleApproval: marker });
      const config: PersistedMcpProjectConfig = {
        schemaVersion: 1,
        createdAt: disk.createdAt,
        updatedAt: disk.updatedAt,
        ...loaded.rules.config,
        dbPath: resolve(workspaceDir, loaded.rules.config.dbPath),
        ruleApproval: marker,
      };
      return {
        approval: approval!,
        config,
        specs: loaded.rules.specs,
        packs: loaded.packs,
        validators: loaded.validators,
        warning,
      };
    }
  }

  private async mountWorkspace(workspaceDir: string): Promise<LoadedWorkspaceHandle> {
    if (!existsSync(projectFileOf(workspaceDir))) {
      throw new Error(
        `工作區 "${workspaceDir}" 尚未初始化 State-Loop，請先呼叫 sl_init_project`,
      );
    }
    // 核准紀錄固定放在這裡，不看 project.json 的 dbPath：否則改 dbPath 就等於換掉整份紀錄
    const approvalPath = approvalLedgerOf(workspaceDir);
    const approvalStore = new SqliteKernelStore(approvalPath);
    let loaded: Awaited<ReturnType<typeof this.loadApprovedRules>>;
    try {
      loaded = await this.loadApprovedRules(workspaceDir, approvalStore);
    } catch (err) {
      approvalStore.close();
      throw err;
    }
    const { approval, config: cfg, packs, validators } = loaded;

    const prev = this.handles.get(workspaceDir);
    if (prev) await this.closeWorkspace(prev);

    if (Array.isArray(cfg.declarativeRules) && cfg.declarativeRules.length > 0) {
      validators.push(createDeclarativeRuleValidator<Record<string, unknown>>(cfg.declarativeRules));
    }

    const shouldAutoDetect =
      cfg.autoDetectUntrusted ??
      (cfg.preset === 'strict_write_guard' || cfg.preset === 'mcp_readonly_inspector');
    const inferred = inferFieldLabelsFromSampleState(cfg.initialState ?? {}, {
      tenantId: cfg.tenantId,
      autoDetect: shouldAutoDetect,
      untrustedPaths: cfg.untrustedPaths,
    });
    const hasUntrusted = inferred.allProtectedPaths.length > 0;

    const sharedStore =
      resolveCanonicalPath(cfg.dbPath) === resolveCanonicalPath(approvalPath)
        ? approvalStore
        : new SqliteKernelStore(cfg.dbPath);
    const driver = new SqliteStateDriver<Record<string, unknown>>({
      domain: cfg.domain,
      store: sharedStore,
      initialState: structuredClone(cfg.initialState ?? {}),
    });
    const kernel = new StateKernel<Record<string, unknown>>({
      driver,
      store: sharedStore,
      governanceMode: 'direct_tx',
      rulePacks: packs,
      validators,
      crystallizationMode: 'auto',
      crystallizationThreshold:
        cfg.crystallizationThreshold ?? (cfg.preset === 'fast_cache_workflow' ? 2 : 3),
      actionMatchStrategy: 'param_keys_unique',
      autoTelemetry: true,
      allowedBridgeExecutables: this.allowedBridgeExecutables,
      fieldLabels: hasUntrusted ? inferred.fieldLabels : undefined,
      fieldLabelsResolver: shouldAutoDetect
        ? (liveState) => ({
            ...inferFieldLabelsFromSampleState(liveState, {
              tenantId: cfg.tenantId,
              autoDetect: true,
              untrustedPaths: cfg.untrustedPaths,
            }).fieldLabels,
            ...inferred.fieldLabels,
          })
        : undefined,
      sanitizeUntrustedInContext: hasUntrusted || shouldAutoDetect,
      runtimeLimits:
        cfg.sandboxFallbackMode &&
        (this.allowFallbackModeOverride ||
          process.env.SL_SANDBOX_FALLBACK?.trim().toLowerCase() === 'vm_isolated_fallback')
          ? { fallbackMode: cfg.sandboxFallbackMode }
          : undefined,
    });

    const handle: LoadedWorkspaceHandle = {
      workspaceDir,
      config: cfg,
      approvalStore,
      approval,
      approvedSpecs: loaded.specs,
      warning: loaded.warning,
      driver,
      kernel,
      packs,
      detectedUntrustedPaths: inferred.allProtectedPaths,
    };
    this.handles.set(workspaceDir, handle);
    while (this.handles.size > this.maxOpenWorkspaces) {
      const oldestKey = this.handles.keys().next().value;
      if (!oldestKey || oldestKey === workspaceDir) break;
      const oldest = this.handles.get(oldestKey);
      if (oldest) await this.closeWorkspace(oldest);
    }
    return handle;
  }

  private async closeWorkspace(handle: LoadedWorkspaceHandle): Promise<void> {
    if (this.handles.get(handle.workspaceDir) === handle) this.handles.delete(handle.workspaceDir);
    handle.kernel.close();
    handle.approvalStore.close();
    for (const p of handle.packs) await p.dispose();
  }

  /** 編譯期間別的行程可能已核准新規則，這時手上的比對基準就過期了 */
  private assertApprovalUnchanged(handle: LoadedWorkspaceHandle, baseSeq: number): void {
    if (handle.approvalStore.latestRuleApprovalSeq(MCP_RULE_SCOPE) === baseSeq) return;
    throw new RuleApprovalError(
      'E_RULE_APPROVAL_CONFLICT',
      '規則剛被另一個行程或人工核准更新過，這次更新沒有生效；請重新呼叫 sl_get_context 後再試',
    );
  }

  /** 內核比對通過後，把新規則記進帳本並換上；記不進去就整個重新載入，不留下只在記憶體生效的規則 */
  private async approveUpdate(
    handle: LoadedWorkspaceHandle,
    baseSeq: number,
    next: {
      alangSpecs: McpAlangSpecInput[];
      listRuleBindings: McpListRuleBinding[];
      packs: AlangRulePack[];
      /** 有簽章授權時，簽署人的公鑰 */
      signer?: string;
    },
  ): Promise<void> {
    const config: PersistedMcpProjectConfig = {
      ...handle.config,
      alangSpecs: next.alangSpecs,
      listRuleBindings: next.listRuleBindings,
      updatedAt: new Date().toISOString(),
    };
    const specs = approvedSpecsOf(handle.workspaceDir, next.alangSpecs, next.packs);
    let approval: RuleApprovalRecord;
    try {
      approval = buildRuleApproval({
        via: next.signer ? 'human' : 'update',
        approvedBy: next.signer ? `ed25519:${next.signer.trim().toLowerCase()}` : config.userId,
        latestSeq: baseSeq,
        rules: { config: governanceOf(handle.workspaceDir, config), specs },
        comparedWithApproved: true,
        confirmedByHuman: next.signer !== undefined,
      });
      if (!handle.approvalStore.appendRuleApproval(approval, baseSeq)) this.assertApprovalUnchanged(handle, baseSeq);
    } catch (err) {
      await this.closeWorkspace(handle);
      throw err;
    }
    const oldPacks = handle.packs;
    const ruleApproval = { seq: approval.seq, digest: approval.digest };
    Object.assign(handle, { packs: next.packs, config: { ...config, ruleApproval }, approval, approvedSpecs: specs });
    handle.warning = await updateProjectFile(handle.workspaceDir, {
      alangSpecs: config.alangSpecs,
      listRuleBindings: config.listRuleBindings,
      updatedAt: config.updatedAt,
      ruleApproval,
    });
    for (const p of oldPacks) await p.dispose();
  }

  /** 回報生效的是哪一次核准，以及磁碟上的檔案有沒有和它不同 */
  private async describeApproval(
    handle: LoadedWorkspaceHandle,
  ): Promise<{ rulesApproval: Record<string, unknown>; rulesDrift?: RulesDrift }> {
    const { seq, via, approvedBy, approvedAt } = handle.approval;
    const disk = await this.readProjectFile(handle.workspaceDir).catch(() => undefined);
    const approved = { config: governanceOf(handle.workspaceDir, handle.config), specs: handle.approvedSpecs };
    const drift = await findRulesDrift(handle.workspaceDir, approved, disk);
    return {
      rulesApproval: { seq, via, approvedBy, approvedAt, ...(handle.warning ? { warning: handle.warning } : {}) },
      ...(drift ? { rulesDrift: drift } : {}),
    };
  }

  /** project.json 不見了，但帳本有核准紀錄：照核准過的設定寫回去，不接受重新初始化成別的規則 */
  private async restoreProjectFile(workspaceDir: string): Promise<void> {
    const store = new SqliteKernelStore(approvalLedgerOf(workspaceDir));
    try {
      const saved = store.loadLatestRuleApproval(MCP_RULE_SCOPE);
      if (!saved) return;
      assertApprovedRulesLoadable(saved, undefined);
      const { config } = JSON.parse(saved.payload) as ApprovedRules;
      const restored: PersistedMcpProjectConfig = {
        schemaVersion: 1,
        ...config,
        dbPath: resolve(workspaceDir, config.dbPath),
        createdAt: saved.approvedAt,
        updatedAt: saved.approvedAt,
        ruleApproval: { seq: saved.seq, digest: saved.digest },
      };
      await writeFile(projectFileOf(workspaceDir), JSON.stringify(restored, null, 2), 'utf8');
    } finally {
      store.close();
    }
  }

  /**
   * 給人核准前看的：磁碟上目前的規則和核准過的差在哪裡。不會讓任何規則生效。
   * 這兩個方法只給宿主和終端機指令使用，不是 MCP 工具，代理呼叫不到。
   */
  async reviewRules(rawWorkspaceDir?: string): Promise<RulesReview> {
    const workspaceDir = this.resolveWorkspaceDir(rawWorkspaceDir);
    if (!existsSync(projectFileOf(workspaceDir))) {
      throw new Error(`工作區 "${workspaceDir}" 尚未初始化 State-Loop，請先執行 state-loop init`);
    }
    const disk = await this.readProjectFile(workspaceDir);
    const review: RulesReview = {
      workspaceDir,
      latestSeq: 0,
      markerSeq: Number.isSafeInteger(disk.ruleApproval?.seq) ? disk.ruleApproval!.seq : 0,
    };
    let saved: RuleApprovalRecord | undefined;
    if (existsSync(approvalLedgerOf(workspaceDir))) {
      const store = new SqliteKernelStore(approvalLedgerOf(workspaceDir));
      try {
        saved = store.loadLatestRuleApproval(MCP_RULE_SCOPE);
        review.latestSeq = saved?.seq ?? 0;
      } finally {
        store.close();
      }
    }
    try {
      assertApprovedRulesLoadable(saved, disk.ruleApproval);
      if (saved) {
        const rules = JSON.parse(saved.payload) as ApprovedRules;
        review.approved = { record: saved, rules };
      }
    } catch (err) {
      review.problem = err instanceof Error ? err.message : String(err);
    }
    try {
      const { rules, packs } = await this.compileRulesFromDisk(workspaceDir, disk);
      for (const p of packs) await p.dispose();
      review.proposed = rules;
    } catch (err) {
      review.proposedError = err instanceof Error ? err.message : String(err);
    }
    return review;
  }

  /** 核准 reviewRules() 給人看過的那一份內容；呼叫端必須確認操作的是人 */
  async approveRules(review: RulesReview, approvedBy: string): Promise<RuleApprovalRecord> {
    const { workspaceDir, proposed } = review;
    if (!proposed) throw new Error(`磁碟上的規則沒有通過檢查，不能核准：${review.proposedError ?? ''}`);
    const approval = buildRuleApproval({
      via: 'human',
      approvedBy,
      latestSeq: review.latestSeq,
      markerSeq: review.markerSeq,
      rules: proposed,
      confirmedByHuman: true,
    });
    const store = new SqliteKernelStore(approvalLedgerOf(workspaceDir));
    try {
      if (!store.appendRuleApproval(approval, review.latestSeq)) {
        throw new RuleApprovalError('E_RULE_APPROVAL_CONFLICT', '看差異的這段時間規則又更新過，請重新執行一次');
      }
    } finally {
      store.close();
    }
    const ruleApproval = { seq: approval.seq, digest: approval.digest };
    const warning = await updateProjectFile(workspaceDir, { ruleApproval });
    // 用新規則載入一次：確定能用，並讓舊的 Action 與自動筆記照新規則重新檢查
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    handle.warning ??= warning;
    const actor = defaultActorForConfig(handle.config);
    await handle.kernel.revalidateActions(
      { ...actor, permissions: [...actor.permissions, 'state:approve'] },
      { archiveStaleLessons: true },
    );
    return approval;
  }

  async closeAll(): Promise<void> {
    for (const handle of [...this.handles.values()]) await this.closeWorkspace(handle);
  }

  async callTool(name: string, args: Record<string, unknown> = {}): Promise<unknown> {
    switch (name) {
      case 'sl_init_project':
        return this.toolInitProject(args);
      case 'sl_get_context':
        return this.toolGetContext(args);
      case 'sl_commit':
        return this.toolCommit(args);
      case 'sl_undo':
        return this.toolUndo(args);
      case 'sl_record_lesson':
        return this.toolRecordLesson(args);
      case 'sl_list_lessons':
        return this.toolListLessons(args);
      case 'sl_evolve_rules':
        return this.toolEvolveRules(args);
      case 'sl_invoke_bridge':
        return this.toolInvokeBridge(args);
      case 'sl_export_skill':
        return this.toolExportSkill(args);
      case 'sl_import_skill':
        return this.toolImportSkill(args);
      case 'sl_probe_sandbox':
        return this.toolProbeSandbox(args);
      case 'sl_propose_hardening':
        return this.toolProposeHardening(args);
      default:
        throw new Error(`未知的 State-Loop MCP 工具：${name}`);
    }
  }

  private async toolInitProject(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const configPath = projectFileOf(workspaceDir);
    const dbPath = approvalLedgerOf(workspaceDir);
    await mkdir(join(workspaceDir, '.state-loop'), { recursive: true });
    if (!existsSync(configPath) && existsSync(dbPath)) await this.restoreProjectFile(workspaceDir);

    const now = new Date().toISOString();
    let reloadedExisting = false;

    if (existsSync(configPath)) {
      reloadedExisting = true;
      const forbiddenMutationKeys = [
        'domain',
        'initialState',
        'alangSpecs',
        'listRuleBindings',
        'declarativeRules',
        'preset',
        'autoDetectUntrusted',
        'untrustedPaths',
        'sandboxFallbackMode',
        'crystallizationThreshold',
      ].filter((k) => args[k] !== undefined);
      if (forbiddenMutationKeys.length > 0) {
        throw new Error(
          `WORKSPACE_ALREADY_INITIALIZED: 工作區 "${workspaceDir}" 已完成初始化，禁止透過 sl_init_project 直接覆寫治理規格或安全設定（試圖修改：${forbiddenMutationKeys.join(', ')}）；變更規則請改走受 Z3 與權限把關的 sl_evolve_rules`,
        );
      }
    } else {
      const requestedFallback =
        typeof args.sandboxFallbackMode === 'string'
          ? (args.sandboxFallbackMode as SandboxFallbackMode)
          : undefined;
      if (
        requestedFallback === 'vm_isolated_fallback' &&
        !this.allowFallbackModeOverride &&
        process.env.SL_SANDBOX_FALLBACK?.trim().toLowerCase() !== 'vm_isolated_fallback'
      ) {
        throw new Error(
          'SANDBOX_FALLBACK_FORBIDDEN: 禁止由 MCP 工具參數自行開啟 vm_isolated_fallback，必須由宿主環境變數 SL_SANDBOX_FALLBACK=vm_isolated_fallback 明確授權',
        );
      }
      const domain =
        typeof args.domain === 'string' && args.domain.trim()
          ? args.domain.trim()
          : 'workspace-project';
      const preset =
        typeof args.preset === 'string' ? (args.preset as GuardPresetName) : undefined;
      const cfg: PersistedMcpProjectConfig = {
        schemaVersion: 1,
        domain,
        tenantId: this.defaultTenantId,
        userId: this.defaultUserId,
        dbPath,
        alangSpecs: Array.isArray(args.alangSpecs) ? (args.alangSpecs as McpAlangSpecInput[]) : [],
        listRuleBindings: Array.isArray(args.listRuleBindings)
          ? (args.listRuleBindings as McpListRuleBinding[])
          : [],
        initialState:
          args.initialState && typeof args.initialState === 'object' && !Array.isArray(args.initialState)
            ? (args.initialState as Record<string, unknown>)
            : {},
        crystallizationThreshold:
          typeof args.crystallizationThreshold === 'number'
            ? args.crystallizationThreshold
            : preset === 'fast_cache_workflow'
              ? 2
              : 3,
        preset,
        autoDetectUntrusted:
          typeof args.autoDetectUntrusted === 'boolean' ? args.autoDetectUntrusted : undefined,
        untrustedPaths: Array.isArray(args.untrustedPaths)
          ? (args.untrustedPaths as string[])
          : undefined,
        declarativeRules: Array.isArray(args.declarativeRules)
          ? (args.declarativeRules as DeclarativeRuleSpec[])
          : undefined,
        sandboxFallbackMode: requestedFallback,
        createdAt: now,
        updatedAt: now,
      };
      // 先檢查再寫 project.json：收下讀不回來的初始狀態，工作區就無法再提交
      try {
        assertStateWithinLimits(cfg.initialState, {
          label: 'initialState',
          hint: '請縮小初始狀態，初始化後再分批提交',
        });
      } catch (err) {
        if (!(err instanceof RuntimeSecurityError)) throw err;
        throw new Error(`${err.code}: ${err.message}`);
      }
      try {
        await writeFile(configPath, JSON.stringify(cfg, null, 2), { encoding: 'utf8', flag: 'wx' });
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err;
        reloadedExisting = true;
      }
    }

    // 生效的是帳本裡核准過的規則，磁碟上的 project.json 被改過也不會因為重新初始化而生效
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const activeCfg = handle.config;
    const actor = defaultActorForConfig(activeCfg);
    return {
      ok: true,
      reloadedExisting,
      workspaceDir,
      domain: activeCfg.domain,
      dbPath: activeCfg.dbPath,
      preset: activeCfg.preset ?? null,
      currentVersion: handle.driver.getCurrentVersion(),
      loadedRulePacks: handle.packs.map((p) => p.name),
      ...(await this.describeApproval(handle)),
      declarativeRuleCount: (activeCfg.declarativeRules ?? []).length,
      detectedUntrustedPaths: handle.detectedUntrustedPaths,
      activeLessonCount: handle.kernel.listLessons(actor.tenantId).length,
      crystallizedActionCount: handle.kernel.listActions(actor.tenantId).length,
    };
  }

  private async toolProbeSandbox(args: Record<string, unknown>): Promise<unknown> {
    const report = await probeSandboxCoexistence({
      timeoutMs: typeof args.timeoutMs === 'number' ? args.timeoutMs : undefined,
      fallbackMode:
        typeof args.fallbackMode === 'string'
          ? (args.fallbackMode as SandboxFallbackMode)
          : undefined,
    });
    return {
      ok: report.dualSandboxCoexistence === 'full_dual_isolation',
      ...report,
    };
  }

  private async toolGetContext(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const ctx = await handle.kernel.getAgentContext(actor, {
      goal: typeof args.goal === 'string' ? args.goal : undefined,
      params:
        args.params && typeof args.params === 'object' && !Array.isArray(args.params)
          ? (args.params as Record<string, unknown>)
          : undefined,
    });
    const compact = args.compact === true;
    const stateObj = ctx.state ?? {};
    const stateSummary: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(stateObj)) {
      if (Array.isArray(v)) {
        stateSummary[k] = { type: 'array', length: v.length };
      } else if (v && typeof v === 'object') {
        stateSummary[k] = { type: 'object', keys: Object.keys(v as Record<string, unknown>) };
      } else {
        stateSummary[k] = v;
      }
    }

    return {
      workspaceDir,
      domain: ctx.domain,
      currentVersion: ctx.stateVersion,
      ...(await this.describeApproval(handle)),
      state: compact ? stateSummary : ctx.state,
      rulesSource: compact
        ? ctx.rulesSource.map((r) => ({ name: r.name, chars: r.source.length }))
        : ctx.rulesSource,
      availableActions: ctx.availableActions,
      veteranLessons: ctx.veteranLessons,
      activeSkills: ctx.activeSkills ?? [],
      availableReadOnlyTools: ctx.availableReadOnlyTools ?? [],
      untrustedRefs: ctx.untrustedRefs ?? [],
      recentObservationsCount: ctx.recentObservationsCount,
    };
  }

  private async toolCommit(args: Record<string, unknown>): Promise<unknown> {
    const expectedVersion = requireExpectedVersion('sl_commit', args);
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const goal = typeof args.goal === 'string' && args.goal.trim() ? args.goal.trim() : '';
    if (!goal) throw new Error('sl_commit 必須提供非空 goal');

    const built = buildDeclarativeTransformCode({
      transformCode: typeof args.transformCode === 'string' ? args.transformCode : undefined,
      mergePatch:
        args.mergePatch && typeof args.mergePatch === 'object' && !Array.isArray(args.mergePatch)
          ? (args.mergePatch as Record<string, unknown>)
          : undefined,
      appendToArray:
        args.appendToArray && typeof args.appendToArray === 'object'
          ? (args.appendToArray as { arrayPath: string; items: unknown[] })
          : undefined,
    });

    const userParams =
      args.params && typeof args.params === 'object' && !Array.isArray(args.params)
        ? (args.params as Record<string, unknown>)
        : {};
    const mergedParams = { ...userParams, ...built.params };
    const tokensUsed = typeof args.tokensUsed === 'number' ? args.tokensUsed : 0;

    const liveVersion = handle.driver.getCurrentVersion();
    if (liveVersion !== expectedVersion) {
      return {
        ok: false,
        status: 'conflict',
        code: 'E_STALE_WORKSPACE_VERSION',
        expectedVersion,
        actualVersion: liveVersion,
        currentVersion: liveVersion,
        error: `工作區版本衝突：expectedVersion 為 v${expectedVersion}，但其他視窗或進程已將狀態推進至 v${liveVersion}。請先呼叫 sl_get_context 讀取最新狀態後再提交。`,
      };
    }

    let res;
    const hasExplicitTransformCode =
      typeof args.transformCode === 'string' && args.transformCode.trim().length > 0;
    try {
      res = await handle.kernel.fulfill({
        actor,
        goal,
        params: mergedParams,
        maxAttempts: 1,
        skipActionFastPath: hasExplicitTransformCode,
        expectedBaseVersion: expectedVersion,
        planner: async () => ({
          transformCode: built.code,
          tokensUsed,
        }),
      });
    } catch (err) {
      if (err instanceof StaleTransactionError || err instanceof RemoteVersionConflictError) {
        const latestVer = handle.driver.getCurrentVersion();
        return {
          ok: false,
          status: 'conflict',
          code: 'E_STALE_WORKSPACE_VERSION',
          expectedVersion,
          actualVersion: latestVer,
          currentVersion: latestVer,
          error: `併發版本衝突：其他視窗或進程已搶先推進至 v${latestVer}（${err.message}）。請先呼叫 sl_get_context 後再重試。`,
        };
      }
      throw err;
    }

    // 回傳本次交易產生的版本；事後重讀可能讀到他人的新版本，讓呼叫端在沒看過的狀態上接著寫
    const afterVersion = res.tx.status === 'committed' ? res.tx.nextVersion : expectedVersion;

    return {
      ok: res.tx.status === 'committed',
      txId: res.tx.txId,
      status: res.tx.status,
      route: res.route,
      currentVersion: afterVersion,
      diffPaths: res.tx.diffPaths,
      ...(res.tx.status !== 'committed' && handle.kernel.hidesUntrustedDetail(res.tx.beforeState)
        ? {
            error: redactedIssueSummary(res.tx.validation.issues),
            validation: redactReport(res.tx.validation),
          }
        : { error: res.tx.error, validation: res.tx.validation }),
      crystallizedActions: handle.kernel.listActions(actor.tenantId).map((a) => a.name),
      distilledLesson: res.distilledLesson
        ? {
            lessonId: res.distilledLesson.lessonId,
            kind: res.distilledLesson.kind,
            guidance: res.distilledLesson.guidance,
          }
        : undefined,
    };
  }

  private async toolUndo(args: Record<string, unknown>): Promise<unknown> {
    const expectedVersion = requireExpectedVersion('sl_undo', args);
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const reason =
      typeof args.reason === 'string' && args.reason.trim() ? args.reason.trim() : 'MCP 一鍵回滾';
    const targetVersion = args.targetVersion ?? undefined;
    if (targetVersion !== undefined && !(Number.isSafeInteger(targetVersion) && (targetVersion as number) >= 0)) {
      return {
        ok: false,
        code: 'E_INVALID_TARGET_VERSION',
        error: 'targetVersion 必須是 0 以上的整數（數字型別）；省略則回滾一步。',
      };
    }

    const liveVersion = handle.driver.getCurrentVersion();
    if (liveVersion !== expectedVersion) {
      return {
        ok: false,
        status: 'conflict',
        code: 'E_STALE_WORKSPACE_VERSION',
        expectedVersion,
        actualVersion: liveVersion,
        currentVersion: liveVersion,
        error: `回滾版本衝突：expectedVersion 為 v${expectedVersion}，但其他視窗或進程已將狀態推進至 v${liveVersion}。請先呼叫 sl_get_context 確認最新狀態後再決定是否回滾。`,
      };
    }

    let restored: Record<string, unknown>;
    try {
      restored =
        targetVersion !== undefined
          ? await handle.kernel.rollbackTo(targetVersion as number, actor, reason, undefined, expectedVersion)
          : await handle.kernel.undo(actor, reason, expectedVersion);
    } catch (err) {
      if (err instanceof StaleTransactionError || err instanceof RemoteVersionConflictError) {
        const latestVer = handle.driver.getCurrentVersion();
        return {
          ok: false,
          status: 'conflict',
          code: 'E_STALE_WORKSPACE_VERSION',
          expectedVersion,
          actualVersion: latestVer,
          currentVersion: latestVer,
          error: `併發回滾衝突：其他視窗已推進至 v${latestVer}（${err.message}）。請先呼叫 sl_get_context 後再重試。`,
        };
      }
      throw err;
    }

    return {
      ok: true,
      // 回滾是 Append-Only：成功時版本必為 expectedVersion + 1，與 restoredState 成對
      currentVersion: expectedVersion + 1,
      reason,
      restoredState: handle.kernel.sanitizeStateForAgent(restored).state,
    };
  }

  private async toolRecordLesson(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const guidance = typeof args.guidance === 'string' ? args.guidance.trim() : '';
    if (!guidance) throw new Error('sl_record_lesson 必須提供非空 guidance');

    const lesson = handle.kernel.recordLesson({
      actor,
      guidance,
      triggerCodes: Array.isArray(args.triggerCodes) ? (args.triggerCodes as string[]) : undefined,
      goalPattern: typeof args.goalPattern === 'string' ? args.goalPattern : undefined,
      paramKeys: Array.isArray(args.paramKeys) ? (args.paramKeys as string[]) : undefined,
    });
    return {
      ok: true,
      lessonId: lesson.lessonId,
      fingerprint: lesson.fingerprint,
      kind: lesson.kind,
      guidance: lesson.guidance,
      hits: lesson.hits,
    };
  }

  private async toolListLessons(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    if (args.compact === true) {
      const limit = typeof args.limit === 'number' ? args.limit : 15;
      return {
        workspaceDir,
        compact: handle.kernel.exportLessonsCompact(actor.tenantId, limit),
      };
    }
    const lessons = handle.kernel.listLessons(actor.tenantId, args.includeArchived === true);
    return {
      workspaceDir,
      count: lessons.length,
      lessons,
    };
  }

  private async toolEvolveRules(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const baseSeq = handle.approval.seq;
    // 先驗權限、人類密碼學憑證與綁定完整性，再編譯外部 .alang 規格（防未授權輸入先觸發編譯）
    const actor = evolutionActorForConfig(handle.config);
    const verifiedHumanAuthorized = this.verifyMcpHumanAuthorization(
      args,
      handle,
      'sl_evolve_rules',
    );
    if (!Array.isArray(args.alangSpecs) || args.alangSpecs.length === 0) {
      throw new Error('sl_evolve_rules 必須提供非空 alangSpecs');
    }
    const mode = args.mode === 'patch' ? 'patch' : 'replace';
    const incomingSpecs = args.alangSpecs as McpAlangSpecInput[];

    for (const spec of incomingSpecs) {
      if (spec.path?.trim()) {
        await this.assertExistingRealPathAllowed(
          resolve(workspaceDir, spec.path.trim()),
          'alangSpecs[].path',
          [workspaceDir],
        );
      }
    }

    const nextBindings = Array.isArray(args.listRuleBindings)
      ? (args.listRuleBindings as McpListRuleBinding[])
      : handle.config.listRuleBindings;

    // 防解綁攻擊：未經人類密碼學授權，不可移除或改接既有綁定；換到別的規格包要等編譯後才看得出來
    const current = { packs: handle.packs, bindings: handle.config.listRuleBindings };
    if (!verifiedHumanAuthorized) assertBindingsKept(current, { bindings: nextBindings });

    const casStoreDir =
      typeof args.casStoreDir === 'string' && args.casStoreDir.trim()
        ? resolve(workspaceDir, args.casStoreDir.trim())
        : undefined;
    if (casStoreDir) {
      this.assertPathAllowed(casStoreDir, 'casStoreDir', [workspaceDir]);
    }
    const allowedRemovedMemories = Array.isArray(args.allowedRemovedMemories)
      ? (args.allowedRemovedMemories as string[])
      : undefined;
    const allowedRemovedRules = Array.isArray(args.allowedRemovedRules)
      ? (args.allowedRemovedRules as string[])
      : undefined;

    // S7a：在 patch 模式下同時比對「宣告 name / path」與「實際編譯後的 pack.name（來自 module 名稱）」，
    // 避免舊規格只填 path 而新規格只填 name+source 時產生雙份並存未覆蓋。
    // 沒被取代的規格沿用核准過的內容，不重讀磁碟：檔案可能已被改過
    let mergedSpecs = incomingSpecs;
    let keptSpecs: ApprovedSpec[] = [];
    if (mode === 'patch') {
      const incomingCompiled = await compilePacksAndValidators(workspaceDir, incomingSpecs, []);
      const incomingKeys = new Set<string>();
      for (let i = 0; i < incomingSpecs.length; i += 1) {
        const inc = incomingSpecs[i];
        if (inc.name?.trim()) incomingKeys.add(inc.name.trim());
        if (inc.path?.trim()) incomingKeys.add(resolve(workspaceDir, inc.path.trim()));
        if (incomingCompiled.packs[i]?.name) incomingKeys.add(incomingCompiled.packs[i].name);
      }
      for (const p of incomingCompiled.packs) await p.dispose();

      const isKept = (existing: McpAlangSpecInput, idx: number): boolean => {
        const exKeys: string[] = [];
        if (existing.name?.trim()) exKeys.push(existing.name.trim());
        if (existing.path?.trim()) exKeys.push(resolve(workspaceDir, existing.path.trim()));
        if (handle.packs[idx]?.name) exKeys.push(handle.packs[idx].name);
        return !exKeys.some((k) => incomingKeys.has(k));
      };
      const { alangSpecs } = handle.config;
      mergedSpecs = [...alangSpecs.filter(isKept), ...incomingSpecs];
      keptSpecs = handle.approvedSpecs.filter((_, idx) => isKept(alangSpecs[idx]!, idx));
    }

    const { packs: nextPacks, validators: nextValidators } = await compilePacksAndValidators(
      workspaceDir,
      mergedSpecs,
      nextBindings,
      keptSpecs,
    );
    // 熱升級後必須持續保留既有 JSON 宣告式規則（declarativeRules），不可在記憶體中靜默遺失
    if (Array.isArray(handle.config.declarativeRules) && handle.config.declarativeRules.length > 0) {
      nextValidators.push(
        createDeclarativeRuleValidator<Record<string, unknown>>(handle.config.declarativeRules),
      );
    }

    try {
      if (!verifiedHumanAuthorized) assertBindingsKept(current, { packs: nextPacks, bindings: nextBindings });
      this.assertApprovalUnchanged(handle, baseSeq);
      const report = await handle.kernel.evolveRulePacks(nextPacks, nextValidators, actor, {
        humanAuthorized: verifiedHumanAuthorized,
        archiveStaleLessons: args.archiveStaleLessons !== false,
        mode: 'replace',
        casStoreDir,
        allowedRemovedMemories,
        allowedRemovedRules,
      });

      await this.approveUpdate(handle, baseSeq, {
        alangSpecs: mergedSpecs,
        listRuleBindings: nextBindings,
        packs: nextPacks,
        signer: verifiedHumanAuthorized ? (args.capabilityToken as CapabilityToken).pub_key : undefined,
      });

      return {
        ok: true,
        mode,
        ...(await this.describeApproval(handle)),
        activeSpecHash: report.activeSpecHash,
        fullSpecHash: report.fullSpecHash,
        ...(report.casMerkleRoot ? { casMerkleRoot: report.casMerkleRoot } : {}),
        evolutionReports: report.evolutionReports,
        ...(report.worldEvolutionReports
          ? { worldEvolutionReports: report.worldEvolutionReports }
          : {}),
        // 回歸失敗原因可能含轉換例外原文
        revalidation:
          report.revalidation &&
          handle.kernel.hidesUntrustedDetail(handle.driver.cloneState((await handle.driver.readState(actor)) as Record<string, unknown>))
            ? {
                ...report.revalidation,
                invalidatedActions: report.revalidation.invalidatedActions.map((a) => ({ ...a, reason: HIDDEN_DETAIL })),
              }
            : report.revalidation,
        archivedLessonIds: report.archivedLessonIds ?? [],
        probationToolIds: report.probationToolIds ?? [],
        probationSkillIds: report.probationSkillIds ?? [],
      };
    } catch (err) {
      for (const p of nextPacks) await p.dispose();
      throw err;
    }
  }

  private async toolInvokeBridge(args: Record<string, unknown>): Promise<unknown> {
    const action = args.action;
    const mountedRoots = Array.from(this.handles.keys());
    const allowedBridgeRoots = [...mountedRoots, this.defaultWorkspaceDir];

    if (action === 'hash') {
      if (typeof args.scriptPath !== 'string' || !args.scriptPath.trim()) {
        throw new Error('sl_invoke_bridge (action="hash") 必須提供 scriptPath');
      }
      const realScriptPath = await this.assertExistingRealPathAllowed(
        args.scriptPath.trim(),
        'scriptPath',
        allowedBridgeRoots,
      );
      const sha256 = await computeFileSha256(realScriptPath);
      return { ok: true, scriptPath: realScriptPath, sha256 };
    }

    if (action === 'run') {
      const bridgeId =
        typeof args.bridgeId === 'string' && args.bridgeId.trim()
          ? args.bridgeId.trim()
          : 'mcp-bridge';
      const stdinPayload =
        args.stdinPayload && typeof args.stdinPayload === 'object' && !Array.isArray(args.stdinPayload)
          ? (args.stdinPayload as Record<string, unknown>)
          : {};

      // 優先使用宿主靜態預註冊之橋接器（鎖死 executable / fixedArgs / scriptPath / expectedScriptSha256）
      const registered = this.registeredBridges[bridgeId];
      if (registered) {
        return invokeAttestedBridge(structuredClone(registered), stdinPayload);
      }

      // Ad-hoc 呼叫預設 fail-closed：必須已配置非空 allowedBridgeExecutables、強制釘選腳本與雜湊、且禁止危險直譯器求值旗標
      if (!this.allowedBridgeExecutables || this.allowedBridgeExecutables.length === 0) {
        throw new ExternalBridgeError(
          'BRIDGE_EXECUTABLE_DENIED',
          bridgeId,
          '宿主未預註冊該 bridgeId 且未配置 allowedBridgeExecutables（SL_MCP_ALLOWED_EXECUTABLES），預設 fail-closed 拒絕執行外部程式',
        );
      }
      if (typeof args.executable !== 'string' || !args.executable.trim()) {
        throw new Error('sl_invoke_bridge (action="run") 必須提供 executable');
      }
      if (
        typeof args.scriptPath !== 'string' ||
        !args.scriptPath.trim() ||
        typeof args.expectedScriptSha256 !== 'string' ||
        !args.expectedScriptSha256.trim()
      ) {
        throw new ExternalBridgeError(
          'BRIDGE_DIGEST_MISMATCH',
          bridgeId,
          'MCP ad-hoc 橋接呼叫強制要求提供 scriptPath 與 expectedScriptSha256 進行雜湊釘選（禁止無腳本任意執行）',
        );
      }
      const fixedArgs = Array.isArray(args.fixedArgs)
        ? (args.fixedArgs as unknown[]).map((a) => String(a))
        : [];
      for (const flag of fixedArgs) {
        const trimmedFlag = flag.trim();
        if (isDangerousBridgeFlag(trimmedFlag)) {
          throw new ExternalBridgeError(
            'BRIDGE_EXECUTABLE_DENIED',
            bridgeId,
            `禁止於 ad-hoc 橋接參數中使用危險直譯器旗標："${flag}"`,
          );
        }
        if (trimmedFlag && !trimmedFlag.startsWith('-')) {
          throw new ExternalBridgeError(
            'BRIDGE_EXECUTABLE_DENIED',
            bridgeId,
            `禁止於 ad-hoc 橋接 fixedArgs 傳入非旗標位置參數 "${flag}"（請改透過 stdinPayload 傳遞）`,
          );
        }
      }
      const realScriptPath = await this.assertExistingRealPathAllowed(
        args.scriptPath.trim(),
        'scriptPath',
        allowedBridgeRoots,
      );
      const cwd =
        typeof args.cwd === 'string' && args.cwd.trim()
          ? await this.assertExistingRealPathAllowed(args.cwd.trim(), 'cwd', allowedBridgeRoots)
          : undefined;
      const spec: AttestedExternalBridgeSpec = {
        bridgeId,
        version: typeof args.version === 'string' && args.version.trim() ? args.version.trim() : '1.0.0',
        executable: args.executable.trim(),
        scriptPath: realScriptPath,
        expectedScriptSha256: args.expectedScriptSha256.trim(),
        fixedArgs,
        capabilityMode:
          args.capabilityMode === 'outbox_effect' ? 'outbox_effect' : 'read_only_inspector',
        timeoutMs: typeof args.timeoutMs === 'number' ? args.timeoutMs : 15000,
        cwd,
      };
      return invokeAttestedBridge(spec, stdinPayload, {
        allowedExecutables: this.allowedBridgeExecutables,
        requireAllowedExecutables: true,
        requireScriptPinning: true,
      });
    }

    throw new Error(`不支援的 sl_invoke_bridge action："${String(action)}"`);
  }

  private async toolExportSkill(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const outDir = typeof args.outDir === 'string' ? resolve(workspaceDir, args.outDir.trim()) : '';
    if (!outDir) throw new Error('sl_export_skill 必須提供 outDir');
    this.assertPathAllowed(outDir, 'outDir', [workspaceDir]);

    const skills = handle.kernel.listSkills(actor.tenantId);
    const lessons = handle.kernel.listLessons(actor.tenantId);
    const tools = handle.kernel.listTools(actor.tenantId);
    const allowNonActive = args.allowNonActive === true;

    let pack: ConsolidatedSkillPack | undefined;
    if (typeof args.skillIdOrName === 'string' && args.skillIdOrName.trim()) {
      const target = args.skillIdOrName.trim();
      pack = skills.find((s) => s.skillId === target || s.name === target);
    } else if (skills.length > 0) {
      pack = skills.find((s) => s.state === 'active') ?? skills[0];
    }

    // 多份規格併成一個檔時只留第一個 (module ...)：一個檔只能宣告一次
    const alangSpecSource =
      handle.packs.length > 0
        ? handle.packs
            .map((p, i) => (i === 0 ? p.source : p.source.replace(/^\s*\(\s*module\s+"[^"]*"\s*\)/m, '')))
            .join('\n\n')
        : undefined;

    if (!pack && typeof args.adHocSkillName === 'string' && args.adHocSkillName.trim()) {
      const now = new Date().toISOString();
      const computedRuleDigest = alangSpecSource
        ? createHash('sha256').update(alangSpecSource, 'utf8').digest('hex')
        : createHash('sha256')
            .update(`${handle.config.domain}:${lessons.map((l) => l.fingerprint).join(',')}`, 'utf8')
            .digest('hex');
      pack = {
        skillId: `adhoc_${Date.now()}`,
        tenantId: actor.tenantId,
        domain: handle.config.domain,
        name: args.adHocSkillName.trim(),
        sovereigntyClass: 'class_b_grounded',
        triggerSpec: {
          intentKeywords: Array.isArray(args.adHocKeywords)
            ? (args.adHocKeywords as string[])
            : [handle.config.domain],
          requiredStatePredicates: [],
          paramKeyPatterns: [],
        },
        boundActionIds: handle.kernel.listActions(actor.tenantId).map((a) => a.actionId),
        boundToolIds: tools.map((t) => t.toolId),
        boundLessonFingerprints: lessons.map((l) => l.fingerprint),
        canonicalSop: Array.isArray(args.adHocSop)
          ? (args.adHocSop as string[])
          : lessons.map((l) => l.guidance),
        mutuallyExclusiveWith: [],
        securityLabel: {
          integrityLevel: 'grounded',
          confidentialityClearance: {
            tenantId: actor.tenantId,
            requiredPermissions: ['snapshot:read'],
            rlsScopeTag: 'portable_skill',
          },
          provenanceDagRoot: `mcp:${handle.config.domain}`,
          ancestorSourceIds: [],
        },
        eProcess: { wealth: 1, observations: 0, promotionThreshold: 1000, alpha: 0.001 },
        cusum: {
          statistic: 0,
          alarmThreshold: 8,
          baselineRate: 0.95,
          degradedRate: 0.7,
          observations: 0,
          alarmed: false,
        },
        validatedRuleDigest: computedRuleDigest,
        state: 'candidate',
        createdAt: now,
        updatedAt: now,
      };
    }

    if (!pack) {
      throw new Error(
        '找不到可匯出之 ConsolidatedSkillPack；請先透過 consolidateSkills 產出技能包，或提供 adHocSkillName 與 allowNonActive: true',
      );
    }

    const exported = await exportActiveSkillPackToDir(pack, outDir, {
      allowNonActive,
      alangSpecSource,
      lessons,
      tools,
    });
    return { ok: true, ...exported };
  }

  private async toolImportSkill(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const baseSeq = handle.approval.seq;
    const actor = defaultActorForConfig(handle.config);
    if (typeof args.skillDir !== 'string' || !args.skillDir.trim()) {
      throw new Error('sl_import_skill 必須提供 skillDir');
    }
    const skillDir = await this.assertExistingRealPathAllowed(
      resolve(workspaceDir, args.skillDir.trim()),
      'skillDir',
      [workspaceDir],
    );
    const activateSpec = args.activateSpec === true;
    // 若要求啟用外部規格，先驗權限與人類密碼學憑證，再進入編譯流程
    const evoActor = activateSpec ? evolutionActorForConfig(handle.config) : undefined;
    const verifiedHumanAuthorized = activateSpec
      ? this.verifyMcpHumanAuthorization(args, handle, 'sl_import_skill:activateSpec')
      : false;

    const result = await importSkillDirAsApprenticeship(handle.kernel, actor, skillDir, {
      skillPackName: typeof args.skillPackName === 'string' ? args.skillPackName : undefined,
      sensitiveLiterals: Array.isArray(args.sensitiveLiterals)
        ? (args.sensitiveLiterals as string[])
        : undefined,
    });

    let specActivated = false;
    let activatedSpecHash: string | undefined;
    let casMerkleRoot: string | undefined;

    if (activateSpec && result.pendingSpecPath && evoActor) {
      if (result.pendingSpecPinned === false && args.allowUnpinnedSpec !== true) {
        throw new Error(
          'SKILL_SPEC_UNPINNED: manifest.json 未釘選 specSha256，拒絕未驗真啟用 resources/spec.alang（如需強制啟用請顯式設定 allowUnpinnedSpec: true）',
        );
      }
      const specSource = await readFile(result.pendingSpecPath, 'utf8');
      const importedPackName =
        typeof args.skillPackName === 'string' && args.skillPackName.trim()
          ? args.skillPackName.trim()
          : result.manifest?.name
            ? `imported_${result.manifest.name.replace(/[^a-zA-Z0-9_]+/g, '_')}`
            : 'imported_skill_spec';
      const incomingSpec: McpAlangSpecInput = { name: importedPackName, source: specSource };
      const { alangSpecs } = handle.config;
      const isKept = (s: McpAlangSpecInput): boolean => (s.name?.trim() || '') !== importedPackName;
      const mergedSpecs: McpAlangSpecInput[] = [...alangSpecs.filter(isKept), incomingSpec];
      const keptSpecs = handle.approvedSpecs.filter((_, idx) => isKept(alangSpecs[idx]!));
      const extraBindings = Array.isArray(args.listRuleBindings)
        ? (args.listRuleBindings as McpListRuleBinding[])
        : [];
      const mergedBindings = [...handle.config.listRuleBindings, ...extraBindings];
      const { packs: nextPacks, validators: nextValidators } = await compilePacksAndValidators(
        workspaceDir,
        mergedSpecs,
        mergedBindings,
        keptSpecs,
      );
      if (Array.isArray(handle.config.declarativeRules) && handle.config.declarativeRules.length > 0) {
        nextValidators.push(
          createDeclarativeRuleValidator<Record<string, unknown>>(handle.config.declarativeRules),
        );
      }
      const defaultCasDir = join(workspaceDir, '.alang-cas');
      const casStoreDir =
        typeof args.casStoreDir === 'string' && args.casStoreDir.trim()
          ? resolve(workspaceDir, args.casStoreDir.trim())
          : existsSync(defaultCasDir)
            ? defaultCasDir
            : undefined;
      if (casStoreDir) {
        this.assertPathAllowed(casStoreDir, 'casStoreDir', [workspaceDir]);
      }
      try {
        if (!verifiedHumanAuthorized) {
          assertBindingsKept(
            { packs: handle.packs, bindings: handle.config.listRuleBindings },
            { packs: nextPacks, bindings: mergedBindings },
          );
        }
        this.assertApprovalUnchanged(handle, baseSeq);
        const evo = await handle.kernel.evolveRulePacks(nextPacks, nextValidators, evoActor, {
          humanAuthorized: verifiedHumanAuthorized,
          archiveStaleLessons: false,
          casStoreDir,
        });
        await this.approveUpdate(handle, baseSeq, {
          alangSpecs: mergedSpecs,
          listRuleBindings: mergedBindings,
          packs: nextPacks,
          signer: verifiedHumanAuthorized ? (args.capabilityToken as CapabilityToken).pub_key : undefined,
        });
        specActivated = true;
        activatedSpecHash = evo.activeSpecHash;
        casMerkleRoot = evo.casMerkleRoot;
      } catch (err) {
        for (const p of nextPacks) await p.dispose();
        throw err;
      }
    }

    return {
      ok: true,
      ...result,
      specActivated,
      ...(activatedSpecHash ? { activeSpecHash: activatedSpecHash } : {}),
      ...(casMerkleRoot ? { casMerkleRoot } : {}),
    };
  }

  private async toolProposeHardening(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const lessons = handle.kernel.listLessons(actor.tenantId, false);

    const targetPackName =
      typeof args.targetPackName === 'string' && args.targetPackName.trim()
        ? args.targetPackName.trim()
        : undefined;
    const basePack = targetPackName
      ? handle.packs.find((p) => p.name === targetPackName)
      : handle.packs[0];

    const proposal = await distillLessonsToAlang({
      lessons,
      basePack,
      minHits: typeof args.minHits === 'number' ? args.minHits : undefined,
      targetMemoryName:
        typeof args.targetMemoryName === 'string' && args.targetMemoryName.trim()
          ? args.targetMemoryName.trim()
          : undefined,
      targetWorldName:
        typeof args.targetWorldName === 'string' && args.targetWorldName.trim()
          ? args.targetWorldName.trim()
          : undefined,
      moduleName: basePack?.name ?? `${handle.config.domain.replace(/[^a-zA-Z0-9_]+/g, '_')}_hardened`,
      syncRuleNames: Array.isArray(args.syncRuleNames)
        ? (args.syncRuleNames as string[])
        : undefined,
      explicitCandidates: Array.isArray(args.explicitCandidates)
        ? (args.explicitCandidates as DistilledHardeningCandidate[])
        : undefined,
    });

    const shouldApply = args.apply === true;
    if (!shouldApply || !proposal.recommended || !proposal.proposedAlangSource) {
      return {
        ...proposal,
        applied: false,
      };
    }

    const packName = basePack?.name ?? `${handle.config.domain.replace(/[^a-zA-Z0-9_]+/g, '_')}_hardened`;
    const defaultCasDir = join(workspaceDir, '.alang-cas');
    const casStoreDir =
      typeof args.casStoreDir === 'string' && args.casStoreDir.trim()
        ? resolve(workspaceDir, args.casStoreDir.trim())
        : existsSync(defaultCasDir)
          ? defaultCasDir
          : undefined;

    const evoRes = (await this.toolEvolveRules({
      workspaceDir,
      mode: 'patch',
      alangSpecs: [{ name: packName, source: proposal.proposedAlangSource }],
      humanAuthorized: false,
      archiveStaleLessons: false,
      ...(casStoreDir ? { casStoreDir } : {}),
    })) as Record<string, unknown>;

    return {
      ...proposal,
      applied: true,
      evolution: evoRes,
    };
  }

  /** 處理單筆或批次 MCP JSON-RPC 2.0 請求；若為 Notification（無 id）則回傳 null */
  async handleMessage(
    req: McpJsonRpcRequest | McpJsonRpcRequest[] | unknown,
  ): Promise<McpJsonRpcResponse | McpJsonRpcResponse[] | null> {
    if (Array.isArray(req)) {
      if (req.length === 0) {
        return {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Invalid Request: empty batch' },
        };
      }
      const batchOut: McpJsonRpcResponse[] = [];
      for (const item of req) {
        const single = await this.handleMessage(item);
        if (single && !Array.isArray(single)) {
          batchOut.push(single);
        }
      }
      return batchOut.length > 0 ? batchOut : null;
    }

    if (!req || typeof req !== 'object') {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request: payload must be a JSON object' },
      };
    }

    const r = req as Partial<McpJsonRpcRequest>;
    const hasId = r.id !== undefined && r.id !== null;
    const id = hasId ? r.id! : null;
    if (typeof r.method !== 'string' || !r.method.trim()) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request: method must be a non-empty string' },
      };
    }

    // Notifications require no response
    if (r.method === 'notifications/initialized' || (!hasId && r.method.startsWith('notifications/'))) {
      return null;
    }

    try {
      if (r.method === 'initialize') {
        const clientProto =
          typeof r.params?.protocolVersion === 'string'
            ? r.params.protocolVersion
            : DEFAULT_MCP_PROTOCOL_VERSION;
        const protocolVersion = SUPPORTED_MCP_PROTOCOL_VERSIONS.includes(clientProto)
          ? clientProto
          : SUPPORTED_MCP_PROTOCOL_VERSIONS[0];
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: STATE_LOOP_MCP_SERVER_NAME,
              version: STATE_LOOP_MCP_SERVER_VERSION,
            },
          },
        };
      }

      if (r.method === 'ping') {
        return { jsonrpc: '2.0', id, result: {} };
      }

      if (r.method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            tools: STATE_LOOP_MCP_TOOLS,
          },
        };
      }

      if (r.method === 'tools/call') {
        const toolName = typeof r.params?.name === 'string' ? r.params.name : '';
        const toolArgs =
          r.params?.arguments &&
          typeof r.params.arguments === 'object' &&
          !Array.isArray(r.params.arguments)
            ? (r.params.arguments as Record<string, unknown>)
            : {};
        try {
          const payload = await this.callTool(toolName, toolArgs);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
              isError: false,
            },
          };
        } catch (toolErr) {
          const message = toolErr instanceof Error ? toolErr.message : String(toolErr);
          const code = toolErr instanceof ExpectedVersionError ? toolErr.code : undefined;
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ ok: false, code, error: message }, null, 2) }],
              isError: true,
            },
          };
        }
      }

      if (!hasId) return null;
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32601,
          message: `Method not found: ${r.method}`,
        },
      };
    } catch (err) {
      if (!hasId) return null;
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32603,
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }
  }
}

export function createStateLoopMcpServer(options?: StateLoopMcpServerOptions): StateLoopMcpServer {
  return new StateLoopMcpServer(options);
}
