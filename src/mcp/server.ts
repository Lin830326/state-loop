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
// Zero-dependency standard State-Loop MCP Server (Model Context Protocol / JSON-RPC 2.0)
// Allows AI desktop clients (Antigravity / Claude Desktop / Cursor / Windsurf / Codex)
// to mount StateKernel, A-Lang Z3 redlines, SQLite state ledgers, veteran lessons,
// Tier-2 attested external bridges, and SKILL.md portability over stdio MCP with zero glue code.
// ============================================================================

export const STATE_LOOP_MCP_SERVER_NAME = 'state-loop';
export const STATE_LOOP_MCP_SERVER_VERSION = '0.10.2';
export const DEFAULT_MCP_PROTOCOL_VERSION = '2024-11-05';
/** Supported protocol versions (newest first); replies with the first entry if client requests an unsupported version */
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
  /** Path to an .alang file on disk (mutually exclusive with source) */
  path?: string;
  /** Inline A-Lang spec name (required when using source) */
  name?: string;
  /** Inline A-Lang spec source code (mutually exclusive with path) */
  source?: string;
}

export interface McpListRuleBinding {
  /** Target A-Lang module name (optional if only a single rule pack is loaded) */
  packName?: string;
  /** A-Lang rule name */
  ruleName: string;
  /** Dot-separated path to the array field in state (e.g. "items" or "pipeline.records") */
  arrayPath: string;
  /** Item identifier field used in error paths (default "id") */
  idField?: string;
  /** Optional mapping from A-Lang input key -> item property name; omits to pass the whole object */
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
  /** Optional Zero-Config policy preset */
  preset?: GuardPresetName;
  /** Optional: auto-scan initialState to infer untrusted external fields */
  autoDetectUntrusted?: boolean;
  /** Optional: explicit list of untrusted field paths to isolate */
  untrustedPaths?: string[];
  /** Optional: pure JSON declarative rules (no .alang required) */
  declarativeRules?: DeclarativeRuleSpec[];
  /** Optional: dual-sandbox coexistence fallback mode */
  sandboxFallbackMode?: SandboxFallbackMode;
  createdAt: string;
  updatedAt: string;
  /** Active rule approval marker in the ledger; written by the system */
  ruleApproval?: RuleApprovalMarker;
}

interface LoadedWorkspaceHandle {
  workspaceDir: string;
  /** Approved configuration; may differ from project.json on disk */
  config: PersistedMcpProjectConfig;
  approvalStore: SqliteKernelStore;
  approval: RuleApprovalRecord;
  /** Corresponds 1:1 with config.alangSpecs */
  approvedSpecs: ApprovedSpec[];
  /** Warning if project.json could not be synced; ledger rules still take precedence */
  warning?: string;
  driver: StateDriver<Record<string, unknown>>;
  kernel: StateKernel<Record<string, unknown>>;
  packs: AlangRulePack[];
  detectedUntrustedPaths: string[];
}

export interface StateLoopMcpServerOptions {
  /** Default workspace root directory (used when a tool call omits workspaceDir) */
  defaultWorkspaceDir?: string;
  /** Optional allowlist of root directories (bounds workspace, export dir, and script paths) */
  allowedRootDirs?: string[];
  /** Optional host-registered trusted external bridge specs (keyed by bridgeId; locks arguments against caller tampering) */
  registeredBridges?: Record<string, AttestedExternalBridgeSpec>;
  /** Optional allowlist of executables for Tier-2 external bridges (fail-closed for ad-hoc execution when unset/empty) */
  allowedBridgeExecutables?: string[];
  /** Optional trusted human Ed25519 public keys (64-hex list) for verifying CapabilityTokens on rule loosening/removal */
  trustedHumanPublicKeys?: string[];
  /** Optional: allow sl_init_project to override sandboxFallbackMode (default false; controlled via env var only) */
  allowFallbackModeOverride?: boolean;
  /** Default tenant ID (default "local") */
  defaultTenantId?: string;
  /** Default user ID (default "desktop-user") */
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
  // Block combined short flags for Node/Python (e.g. -pe, -ep, -er, -pr, -ce containing eval/preload letters)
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

/** Extracts spec snapshots to store in the approval record; inline specs get a deterministic synthetic filename */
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

/** Without authorization, existing bindings must keep checking the same array and fields; additional field mappings are allowed */
function keepsBinding(existing: McpListRuleBinding, next: McpListRuleBinding): boolean {
  if (next.ruleName !== existing.ruleName || next.arrayPath !== existing.arrayPath) return false;
  const fields = Object.entries(existing.fieldMap ?? {});
  const map = next.fieldMap ?? {};
  return fields.length === 0 ? Object.keys(map).length === 0 : fields.every(([key, field]) => map[key] === field);
}

/** Without authorization, existing bindings cannot be removed, retargeted to different fields, or rebound to another pack's rule */
function assertBindingsKept(
  current: { packs: AlangRulePack[]; bindings: McpListRuleBinding[] },
  /** Omit packs before compilation to compare binding definitions only */
  next: { packs?: AlangRulePack[]; bindings: McpListRuleBinding[] },
): void {
  for (const existing of current.bindings) {
    const from = packOfBinding(current.packs, existing);
    // When only one previous pack declared this rule, renaming the pack is allowed because evolution compares against it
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
        `E_RULE_BINDING_ILLEGAL_REMOVAL: Unbinding existing rule "${existing.ruleName}" (arrayPath "${existing.arrayPath}") or retargeting its fields/pack requires cryptographic human authorization`,
      );
    }
  }
}

const projectFileOf = (workspaceDir: string): string => join(workspaceDir, '.state-loop', 'project.json');
const approvalLedgerOf = (workspaceDir: string): string => join(workspaceDir, '.state-loop', 'kernel.sqlite');

/**
 * Atomically updates selected fields in project.json via temp file + rename so concurrent readers never see partial writes.
 * Since active rules are governed by the ledger, failure to sync project.json returns a warning rather than throwing.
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
        // On Windows, concurrent readers can temporarily block rename
        const code = (err as NodeJS.ErrnoException).code ?? '';
        if (attempt >= 20 || !['EPERM', 'EACCES', 'EBUSY'].includes(code)) throw err;
        await new Promise((r) => setTimeout(r, 25));
      }
    }
  } catch (err) {
    if (temp) await rm(temp, { force: true }).catch(() => undefined);
    return `Rules were recorded in the ledger, but project.json failed to update: ${err instanceof Error ? err.message : String(err)}`;
  }
}

/** Loads specs with approved content from the approval snapshot, and compiles remaining specs from current files */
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
      throw new Error('Each entry in alangSpecs must provide either path or source');
    }
  }

  const validators: StateValidator<Record<string, unknown>>[] = [];
  for (const binding of bindings) {
    const targetPack = packOfBinding(packs, binding);
    if (!targetPack) {
      throw new Error(
        `Could not find an A-Lang rule pack declaring rule or memory "${binding.ruleName}" (packName=${binding.packName ?? 'auto'})`,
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

/** Write tools always require the caller to supply the version it read; the server never guesses */
function requireExpectedVersion(tool: string, args: Record<string, unknown>): number {
  const v = args.expectedVersion;
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new ExpectedVersionError(
      `E_EXPECTED_VERSION_REQUIRED: ${tool} requires an integer expectedVersion (>= 0). Call sl_get_context first and pass its currentVersion.`,
    );
  }
  return v;
}

const EXPECTED_VERSION_SCHEMA = {
  type: 'integer',
  minimum: 0,
  description:
    'Required: version number previously read by the caller (currentVersion from sl_get_context or prior write); returns conflict if state has advanced',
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
      throw new Error(`Invalid arrayPath: "${pathKey}"`);
    }
    return {
      code: `(s, p) => {
  const next = structuredClone(s);
  const parts = String(p.__arrayPath).split('.');
  let cur = next;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw new TypeError('Access to dangerous prototype property is forbidden: ' + k);
    }
    if (!Object.prototype.hasOwnProperty.call(cur, k) || !cur[k] || typeof cur[k] !== 'object') cur[k] = {};
    cur = cur[k];
  }
  const leaf = parts[parts.length - 1];
  if (leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') {
    throw new TypeError('Access to dangerous prototype property is forbidden: ' + leaf);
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
  throw new Error('sl_commit requires one of transformCode, mergePatch, or appendToArray');
}

export const STATE_LOOP_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'sl_init_project',
    description:
      'Initialize or reload a State-Loop governance ledger (.state-loop/project.json and kernel.sqlite) for a workspace, optionally mounting A-Lang specs and declarative list validators without writing TypeScript glue code. On first load, rules are recorded as approved; subsequent edits on disk do not take effect and are reported under rulesDrift.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string', description: 'Absolute path to target workspace directory (defaults to server workspaceDir)' },
        domain: { type: 'string', description: 'Project domain identifier (e.g. "research-curation", "site-ops")' },
        initialState: { type: 'object', description: 'Initial JSON state object (only applied on first creation)' },
        alangSpecs: {
          type: 'array',
          description: 'Optional list of A-Lang specs to mount (disk path or inline source)',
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
          description: 'Optional declarative bindings mapping A-Lang rules to array fields in state',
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
          description: 'Repetition count required to auto-crystallize a 0-token Action (default 3)',
        },
        preset: {
          type: 'string',
          enum: ['strict_write_guard', 'fast_cache_workflow', 'mcp_readonly_inspector'],
          description: 'Optional Zero-Config policy preset (sets untrusted field detection and crystallization defaults)',
        },
        autoDetectUntrusted: {
          type: 'boolean',
          description: 'Optional: auto-scan initialState for untrusted text fields and enable dual-domain Vault isolation',
        },
        untrustedPaths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional: explicit field paths to isolate in the Vault (supports [*] array wildcards)',
        },
        declarativeRules: {
          type: 'array',
          description: 'Optional: pure JSON declarative rules (bounds, unique keys, approval flags, sum caps without writing .alang)',
          items: { type: 'object' },
        },
        sandboxFallbackMode: {
          type: 'string',
          enum: ['fail_closed', 'vm_isolated_fallback'],
          description: 'Optional: fallback mode when an outer container/CLI sandbox blocks Workers (default fail_closed)',
        },
      },
    },
  },
  {
    name: 'sl_get_context',
    description:
      'Low-token wakeup returning current workspace state, version, raw A-Lang rule sources, active VeteranLessons, crystallized 0-token Actions, and active skill packs.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string' },
        goal: { type: 'string', description: 'Optional current task goal used to rank relevant lessons and skills' },
        params: { type: 'object', description: 'Optional task parameters' },
        compact: {
          type: 'boolean',
          description: 'When true, returns a compact state summary and counts to minimize token usage (default false)',
        },
      },
    },
  },
  {
    name: 'sl_commit',
    description:
      'Commits a state transition governed by StateKernel and A-Lang rules. Supports pure transformCode, shallow mergePatch, or appendToArray; rejects rule violations with structured diagnostics for self-healing and auto-crystallizes repeated patterns into 0-token Actions.',
    inputSchema: {
      type: 'object',
      required: ['goal', 'expectedVersion'],
      properties: {
        workspaceDir: { type: 'string' },
        goal: { type: 'string', description: 'Business goal description for this state change' },
        params: { type: 'object', description: 'Parameters passed to transformCode or crystallized Action' },
        transformCode: {
          type: 'string',
          description: 'Pure transform function, e.g. "(s, p) => ({ ...s, count: s.count + 1 })"',
        },
        mergePatch: { type: 'object', description: 'Declarative top-level merge object (no JS required)' },
        appendToArray: {
          type: 'object',
          description: 'Declarative array append (no JS required)',
          required: ['arrayPath', 'items'],
          properties: {
            arrayPath: { type: 'string' },
            items: { type: 'array' },
          },
        },
        tokensUsed: { type: 'number', description: 'Optional token count consumed by planning' },
        expectedVersion: EXPECTED_VERSION_SCHEMA,
      },
    },
  },
  {
    name: 'sl_undo',
    description:
      'Monotonic append-only rollback to the previous version (or targetVersion) without deleting history or reusing version numbers; executes only when current version matches expectedVersion.',
    inputSchema: {
      type: 'object',
      required: ['expectedVersion'],
      properties: {
        workspaceDir: { type: 'string' },
        targetVersion: { type: 'number', description: 'Optional target version to roll back to; omits to undo one step' },
        reason: { type: 'string', description: 'Reason for rollback' },
        expectedVersion: EXPECTED_VERSION_SCHEMA,
      },
    },
  },
  {
    name: 'sl_record_lesson',
    description:
      'Records user feedback, style preferences, or pitfall-avoidance rules as a persistent VeteranLesson (manual_note) recalled across conversations and restarts.',
    inputSchema: {
      type: 'object',
      required: ['guidance'],
      properties: {
        workspaceDir: { type: 'string' },
        guidance: { type: 'string', description: 'Concrete, actionable guidance or user preference' },
        triggerCodes: { type: 'array', items: { type: 'string' } },
        goalPattern: { type: 'string' },
        paramKeys: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'sl_list_lessons',
    description: 'Lists persistent veteran lessons for the workspace (supports compact text format).',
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
      'Hot-upgrades workspace A-Lang specs and list rule bindings, running Z3 4-state evolution proofs (blocking unauthorized loosening), revalidating crystallized Actions, and archiving stale auto-lessons (preserving manual_note). Approved on pass; to loosen rules or change other settings, have a human run `state-loop rules approve` in the terminal.',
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
          description: 'Must be explicitly true with a valid capabilityToken when loosening or removing existing memory/world units',
        },
        archiveStaleLessons: { type: 'boolean' },
        mode: {
          type: 'string',
          enum: ['replace', 'patch'],
          description: 'replace = replace all packs (default); patch = overwrite matching packs and keep others',
        },
        casStoreDir: {
          type: 'string',
          description: 'Optional .alang-cas audit tree directory to commit verified specs atomically',
        },
        allowedRemovedMemories: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of crystallized memory names explicitly permitted to be removed during refactoring',
        },
      },
    },
  },
  {
    name: 'sl_invoke_bridge',
    description:
      'Safely invokes a SHA-256-attested external deterministic CLI script (zero shell injection, stdin JSON, timeout guard), or computes a script SHA-256 digest for pinning.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['hash', 'run'], description: 'hash = compute script SHA-256; run = attest and execute' },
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
      'Exports an active ConsolidatedSkillPack (or an ad-hoc pack synthesized from active lessons) to a portable SKILL.md directory structure (manifest.json, references/lessons.md, resources/spec.alang).',
    inputSchema: {
      type: 'object',
      required: ['outDir'],
      properties: {
        workspaceDir: { type: 'string' },
        outDir: { type: 'string', description: 'Output skill directory path' },
        skillIdOrName: { type: 'string', description: 'Existing skill pack ID or name in the ledger' },
        allowNonActive: { type: 'boolean', description: 'Allow exporting a skill pack that is not yet active (default false)' },
        adHocSkillName: {
          type: 'string',
          description: 'Optional: synthesize a portable skill pack from current active lessons and SOP if none exists yet (requires allowNonActive: true)',
        },
        adHocSop: { type: 'array', items: { type: 'string' } },
        adHocKeywords: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'sl_import_skill',
    description:
      'Safely imports an external SKILL.md directory into the workspace StateKernel (with CaMeL anti-injection and zero-memorization scans, demoted to apprenticeship lessons and a candidate skill pack).',
    inputSchema: {
      type: 'object',
      required: ['skillDir'],
      properties: {
        workspaceDir: { type: 'string' },
        skillDir: { type: 'string', description: 'External SKILL.md directory path' },
        skillPackName: { type: 'string' },
        sensitiveLiterals: { type: 'array', items: { type: 'string' } },
        activateSpec: {
          type: 'boolean',
          description: 'Optional: explicitly activate bundled resources/spec.alang after SHA-256 verification (default false; returns pendingSpecPath only)',
        },
        allowUnpinnedSpec: {
          type: 'boolean',
          description: 'When activateSpec is true, allow unpinned spec if manifest.json omits specSha256 (default false)',
        },
        casStoreDir: {
          type: 'string',
          description: 'Optional .alang-cas directory when activateSpec is true (defaults to workspace .alang-cas if present)',
        },
        humanAuthorized: {
          type: 'boolean',
          description: 'Required with capabilityToken when activateSpec involves loosening/refactoring',
        },
        listRuleBindings: {
          type: 'array',
          description: 'Optional additional array validator bindings when activateSpec is true',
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
      'Probes whether the outer host environment (Docker / desktop CLI sandbox / Node --permission) coexists cleanly with State-Loop isolated Workers and recommends a fallback mode.',
    inputSchema: {
      type: 'object',
      properties: {
        timeoutMs: { type: 'number', description: 'Probe timeout in ms (default 3000)' },
        fallbackMode: {
          type: 'string',
          enum: ['fail_closed', 'vm_isolated_fallback'],
          description: 'Optional target fallback mode to evaluate',
        },
      },
    },
  },
  {
    name: 'sl_propose_hardening',
    description:
      'Deterministically distills high-hit VeteranLessons into .alang hard contracts (memory invariants / world forbids), pre-testing with Z3 compilation and 4-state evolution (filtering EQUIVALENT_NOOP and blocking contradictions/relaxations); defaults to dry-run (apply=false), applying and optionally committing to .alang-cas only when apply=true.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceDir: { type: 'string' },
        minHits: {
          type: 'number',
          description: 'Minimum hit count threshold (defaults to 1 for manual_note, 2 for other lessons)',
        },
        targetPackName: {
          type: 'string',
          description: 'Optional existing rule pack name to tighten (defaults to the first active pack)',
        },
        targetMemoryName: {
          type: 'string',
          description: 'Optional memory unit name to tighten or create',
        },
        targetWorldName: {
          type: 'string',
          description: 'Optional world unit name to append forbids to or create',
        },
        syncRuleNames: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional (rule ...) names to tighten in sync',
        },
        explicitCandidates: {
          type: 'array',
          description: 'Optional additional structured hardening candidates (numeric_bound / world_forbid)',
          items: { type: 'object' },
        },
        apply: {
          type: 'boolean',
          description: 'Whether to apply the Z3-verified recommended proposal (default false, dry-run only)',
        },
        casStoreDir: {
          type: 'string',
          description: 'Optional .alang-cas directory when apply=true (defaults to workspace .alang-cas if present)',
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
        `PATH_OUTSIDE_ALLOWED_ROOTS: Path "${label}" (${resolvedTarget}) is outside allowed root boundaries`,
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
          `PATH_OUTSIDE_ALLOWED_ROOTS: Real path "${label}" (${realTarget}) escapes allowed root boundaries via symlink`,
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
        `E_HUMAN_APPROVAL_REQUIRED: Operation "${operation}" with humanAuthorized=true requires an Ed25519 capabilityToken signed by a host-pinned human public key; a bare boolean is not accepted`,
      );
    }
    if (this.trustedHumanPublicKeys.size === 0) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `E_HUMAN_APPROVAL_REQUIRED: Host has no trustedHumanPublicKeys configured (SL_MCP_TRUSTED_HUMAN_PUBKEYS); rejecting unverified human override`,
      );
    }
    const pub = (rawToken.pub_key ?? '').trim().toLowerCase();
    if (!this.trustedHumanPublicKeys.has(pub)) {
      throw new CapabilitySecurityError(
        'E_PRINCIPAL_UNAUTHORIZED',
        `capabilityToken public key is not in host trustedHumanPublicKeys; rejecting operation "${operation}"`,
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
    // Resolve symlinks and Windows Directory Junctions before checking allowedRootDirs to block unprivileged junction escapes
    const canonical = resolveCanonicalPath(rawResolved);
    this.assertPathAllowed(rawResolved, 'workspaceDir');
    this.assertPathAllowed(canonical, 'workspaceDir');
    return canonical;
  }

  private syncSharedSqliteRegistries(handle: LoadedWorkspaceHandle): void {
    const domain = handle.config.domain;
    // Every lesson mutation is persisted immediately, so the ledger is authoritative; hydrate clears and reloads the full list
    const savedLessons = handle.kernel.store.loadLessons?.(domain);
    if (savedLessons) handle.kernel.lessonRegistry.hydrate(savedLessons);
    const savedActions = handle.kernel.store.loadActions(domain);
    if (savedActions.length > 0) {
      handle.kernel.actionRegistry.hydrate(savedActions);
    }
  }

  private async openOrLoadWorkspace(workspaceDir: string): Promise<LoadedWorkspaceHandle> {
    const existing = this.handles.get(workspaceDir);
    // Detect rule updates solely via the ledger's approval sequence (incremented by any process or human approval), not project.json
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
        `PATH_OUTSIDE_ALLOWED_ROOTS: dbPath (${cfg.dbPath}) in project.json is outside the workspace boundary`,
      );
    }
    return { ...cfg, alangSpecs: cfg.alangSpecs ?? [], listRuleBindings: cfg.listRuleBindings ?? [] };
  }

  /** Compiles current rules from disk and captures the full snapshot to be approved */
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

  /** Loads active rules for this workspace: uses the ledger approval if present, or adopts disk files on first load */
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
          // Another process just recorded the first approval; reload and use that one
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
        `Workspace "${workspaceDir}" is not initialized for State-Loop; call sl_init_project first`,
      );
    }
    // Approval records always live at this fixed path rather than project.json's dbPath, so editing dbPath cannot swap out the ledger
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

  /** Rejects if another process or human approval updated the rules while compiling */
  private assertApprovalUnchanged(handle: LoadedWorkspaceHandle, baseSeq: number): void {
    if (handle.approvalStore.latestRuleApprovalSeq(MCP_RULE_SCOPE) === baseSeq) return;
    throw new RuleApprovalError(
      'E_RULE_APPROVAL_CONFLICT',
      'Rules were updated by another process or human approval; this update was not applied. Call sl_get_context and retry',
    );
  }

  /** Persists approved rules to the ledger and activates them; closes workspace on failure so memory never diverges from ledger */
  private async approveUpdate(
    handle: LoadedWorkspaceHandle,
    baseSeq: number,
    next: {
      alangSpecs: McpAlangSpecInput[];
      listRuleBindings: McpListRuleBinding[];
      packs: AlangRulePack[];
      /** Signer public key when authorized by a signed capability token */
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

  /** Reports which approval is active and whether files on disk have drifted from it */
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

  /** Restores project.json from the ledger's approved snapshot if deleted, preventing re-initialization with altered rules */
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
   * Produces a diff between disk rules and approved rules for human review without activating anything.
   * Exposed only to hosts and CLI commands, never as an MCP tool callable by agents.
   */
  async reviewRules(rawWorkspaceDir?: string): Promise<RulesReview> {
    const workspaceDir = this.resolveWorkspaceDir(rawWorkspaceDir);
    if (!existsSync(projectFileOf(workspaceDir))) {
      throw new Error(`Workspace "${workspaceDir}" is not initialized for State-Loop; run \`state-loop init\` first`);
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

  /** Approves the snapshot previously reviewed via reviewRules(); caller must ensure a human confirmed */
  async approveRules(review: RulesReview, approvedBy: string): Promise<RuleApprovalRecord> {
    const { workspaceDir, proposed } = review;
    if (!proposed) throw new Error(`Rules on disk failed verification and cannot be approved: ${review.proposedError ?? ''}`);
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
        throw new RuleApprovalError('E_RULE_APPROVAL_CONFLICT', 'Rules were updated while reviewing the diff; please run again');
      }
    } finally {
      store.close();
    }
    const ruleApproval = { seq: approval.seq, digest: approval.digest };
    const warning = await updateProjectFile(workspaceDir, { ruleApproval });
    // Reload with the new rules to verify usability and revalidate existing Actions and auto-lessons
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
        throw new Error(`Unknown State-Loop MCP tool: ${name}`);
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
          `WORKSPACE_ALREADY_INITIALIZED: Workspace "${workspaceDir}" is already initialized; overwriting governance specs or security settings via sl_init_project is forbidden (attempted: ${forbiddenMutationKeys.join(', ')}); use sl_evolve_rules for Z3-gated rule changes`,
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
          'SANDBOX_FALLBACK_FORBIDDEN: Enabling vm_isolated_fallback via MCP tool arguments is forbidden; it must be explicitly authorized via env SL_SANDBOX_FALLBACK=vm_isolated_fallback',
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
      // Validate before writing project.json: accepting an unreadable initialState would prevent future commits
      try {
        assertStateWithinLimits(cfg.initialState, {
          label: 'initialState',
          hint: 'Reduce initialState size and commit remaining data in batches after initialization',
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

    // Active rules come from the ledger approval; edits to project.json on disk do not take effect on reload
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
    if (!goal) throw new Error('sl_commit requires a non-empty goal');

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
        error: `Workspace version conflict: expectedVersion is v${expectedVersion}, but another window or process has advanced state to v${liveVersion}. Call sl_get_context to read the latest state before committing.`,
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
          error: `Concurrent version conflict: another window or process advanced state to v${latestVer} (${err.message}). Call sl_get_context and retry.`,
        };
      }
      throw err;
    }

    // Return the version produced by this transaction; re-reading afterward could pick up someone else's newer version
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
      typeof args.reason === 'string' && args.reason.trim() ? args.reason.trim() : 'MCP one-click rollback';
    const targetVersion = args.targetVersion ?? undefined;
    if (targetVersion !== undefined && !(Number.isSafeInteger(targetVersion) && (targetVersion as number) >= 0)) {
      return {
        ok: false,
        code: 'E_INVALID_TARGET_VERSION',
        error: 'targetVersion must be a non-negative integer; omit to roll back one step.',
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
        error: `Rollback version conflict: expectedVersion is v${expectedVersion}, but another window or process has advanced state to v${liveVersion}. Call sl_get_context to inspect the latest state before rolling back.`,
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
          error: `Concurrent rollback conflict: another window advanced state to v${latestVer} (${err.message}). Call sl_get_context and retry.`,
        };
      }
      throw err;
    }

    return {
      ok: true,
      // Rollback is append-only: on success the new version is always expectedVersion + 1, paired with restoredState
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
    if (!guidance) throw new Error('sl_record_lesson requires a non-empty guidance string');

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
    // Verify permissions, human cryptographic token, and binding integrity before compiling external .alang specs
    const actor = evolutionActorForConfig(handle.config);
    const verifiedHumanAuthorized = this.verifyMcpHumanAuthorization(
      args,
      handle,
      'sl_evolve_rules',
    );
    if (!Array.isArray(args.alangSpecs) || args.alangSpecs.length === 0) {
      throw new Error('sl_evolve_rules requires a non-empty alangSpecs array');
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

    // Guard against unbinding attacks: without human cryptographic authorization, existing bindings cannot be removed or retargeted; pack reassignment is verified post-compile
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

    // S7a: in patch mode, match both declared name/path and compiled pack.name (from module name)
    // so replacing a path-based spec with a name+source spec does not leave duplicates.
    // Unreplaced specs keep their approved snapshots rather than re-reading disk files.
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
    // Preserve existing JSON declarativeRules across hot-upgrades so they are never silently dropped in memory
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
        // Regression failure reasons may contain raw transform exception details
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
        throw new Error('sl_invoke_bridge (action="hash") requires scriptPath');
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

      // Prefer host-registered static bridges (locks executable / fixedArgs / scriptPath / expectedScriptSha256)
      const registered = this.registeredBridges[bridgeId];
      if (registered) {
        return invokeAttestedBridge(structuredClone(registered), stdinPayload);
      }

      // Ad-hoc invocations fail closed by default: require non-empty allowedBridgeExecutables, script+digest pinning, and no dangerous interpreter flags
      if (!this.allowedBridgeExecutables || this.allowedBridgeExecutables.length === 0) {
        throw new ExternalBridgeError(
          'BRIDGE_EXECUTABLE_DENIED',
          bridgeId,
          'Bridge ID is not pre-registered and allowedBridgeExecutables (SL_MCP_ALLOWED_EXECUTABLES) is not configured; refusing external execution (fail-closed)',
        );
      }
      if (typeof args.executable !== 'string' || !args.executable.trim()) {
        throw new Error('sl_invoke_bridge (action="run") requires executable');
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
          'MCP ad-hoc bridge invocation requires scriptPath and expectedScriptSha256 for digest pinning (arbitrary scriptless execution is forbidden)',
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
            `Dangerous interpreter flag is forbidden in ad-hoc bridge arguments: "${flag}"`,
          );
        }
        if (trimmedFlag && !trimmedFlag.startsWith('-')) {
          throw new ExternalBridgeError(
            'BRIDGE_EXECUTABLE_DENIED',
            bridgeId,
            `Positional non-flag argument "${flag}" is forbidden in ad-hoc bridge fixedArgs (pass via stdinPayload instead)`,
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

    throw new Error(`Unsupported sl_invoke_bridge action: "${String(action)}"`);
  }

  private async toolExportSkill(args: Record<string, unknown>): Promise<unknown> {
    const workspaceDir = this.resolveWorkspaceDir(args.workspaceDir);
    const handle = await this.openOrLoadWorkspace(workspaceDir);
    const actor = defaultActorForConfig(handle.config);
    const outDir = typeof args.outDir === 'string' ? resolve(workspaceDir, args.outDir.trim()) : '';
    if (!outDir) throw new Error('sl_export_skill requires outDir');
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

    // Keep only the first (module ...) declaration when concatenating multiple specs into one file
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
        'No exportable ConsolidatedSkillPack found; generate one via consolidateSkills or provide adHocSkillName with allowNonActive: true',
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
      throw new Error('sl_import_skill requires skillDir');
    }
    const skillDir = await this.assertExistingRealPathAllowed(
      resolve(workspaceDir, args.skillDir.trim()),
      'skillDir',
      [workspaceDir],
    );
    const activateSpec = args.activateSpec === true;
    // Verify permissions and human cryptographic token before compiling any external spec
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
          'SKILL_SPEC_UNPINNED: manifest.json does not pin specSha256; refusing to activate unverified resources/spec.alang (pass allowUnpinnedSpec: true to force)',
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

  /** Handles a single or batched MCP JSON-RPC 2.0 request; returns null for notifications (no id) */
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
