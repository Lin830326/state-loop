import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
import type { CapabilityToken, PrincipalKind } from './capability.ts';
import type { StateValidator } from './types.ts';

export type AlangRuleChecker = (input: Record<string, unknown>) =>
  | { ok: true }
  | { ok: false; errors: string[] };

export type AlangTransformRunner = (input: Record<string, unknown>) =>
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; errors: string[] };

export interface AlangDiagnostic {
  code?: string;
  unit?: string;
  message?: string;
  fix_hint?: string;
  counterexample?: unknown;
}

/** Structured error thrown when an A-Lang spec fails Z3 or Farkas proof verification */
export class AlangVerificationError extends Error {
  readonly code = 'ALANG_VERIFICATION_FAILED';
  readonly diagnostics: AlangDiagnostic[];

  constructor(fileOrName: string, diagnostics: AlangDiagnostic[], rawOutput?: string) {
    const summary =
      diagnostics.length > 0
        ? diagnostics.map((d) => `${d.code ?? 'ERR'}: ${d.message ?? ''}`).join('; ')
        : rawOutput ?? 'Unknown compilation error';
    super(`A-Lang spec "${fileOrName}" verification failed: ${summary}`);
    this.name = 'AlangVerificationError';
    this.diagnostics = diagnostics;
  }
}

export interface CompileAlangOptions {
  /** Custom alang binary name or path (defaults to "alang" on PATH) */
  alangBinary?: string;
  /** Output directory for compiled files (defaults to a system temp directory) */
  outDir?: string;
  /** Explicit rule pack name (when omitted, compileFromFile prefers the (module "...") name in the file, falling back to filename) */
  name?: string;
  /** Base directory for resolving relative (import "...") paths in compileFromSource */
  baseDir?: string;
  /** Simulate Z3 unavailability (for loadWithFarkasFallback failover tests) */
  simulateZ3Unavailable?: boolean;
  /** Pinned trusted ProofCertificate signing public keys (64-hex) for loadWithFarkasFallback; falls back to env SL_ALANG_TRUSTED_CERT_PUBKEYS */
  trustedPublicKeys?: string[];
  /** Whether to require an Ed25519 signature on ProofCertificates (defaults to true in loadWithFarkasFallback) */
  requireSignature?: boolean;
}

/** Portable zero-Z3 trust proof certificate (aligned with A-Lang Omega proof_cert.go) */
export interface AlangProofCertificate {
  version: string;
  module_hash: string;
  unit: string;
  kind: string;
  rlimit: number;
  proven_properties?: string[];
  witness?: Record<string, unknown>;
  counterexamples?: Record<string, Record<string, unknown>>;
  farkas_proofs?: Array<Record<string, unknown>>;
  digest: string;
  pub_key?: string;
  signature?: string;
}

export interface AlangCertVerifyResult {
  ok: boolean;
  file?: string;
  verified: number;
  results: Array<{
    unit: string;
    kind: string;
    farkas_proofs: number;
    ok: boolean;
    error?: string;
  }>;
}

export interface AlangMemoryEvolutionReport {
  ok: boolean;
  unit?: string;
  classification?: string;
  error_code?: string;
  message?: string;
  warnings?: Array<{ code?: string; message?: string }>;
  diagnostics?: AlangDiagnostic[];
  [key: string]: unknown;
}

export interface AlangWorldEvolutionViolation {
  code: string;
  message: string;
}

export interface AlangWorldEvolutionReport {
  ok: boolean;
  world: string;
  old_epoch: number;
  new_epoch: number;
  violations?: AlangWorldEvolutionViolation[];
  changes?: string[];
}

export interface AlangWorldDocViolation {
  code: string;
  kind: 'forbid' | 'forbid_leak' | string;
  matched: string;
  message: string;
}

export interface AlangWorldDocAuditReport {
  ok: boolean;
  world: string;
  epoch: number;
  violations?: AlangWorldDocViolation[];
}

export interface AlangFlowEdgeSpec {
  from: string;
  to: string;
  action: string;
  passes: string[];
}

/** Principal check for flow gates; must be populated by a trusted host, never taken from agent-supplied params */
export interface AlangFlowStepOptions {
  /** Current actor principal kind (defaults to agent when omitted) */
  principal?: string;
  authorizeGate?: (gate: string, requiredPrincipal: string) => boolean;
}

export interface AlangUnitCatalog {
  rules: string[];
  memories: string[];
  transforms: string[];
  flows: string[];
  protocols: string[];
  worlds: string[];
}

export type AlangVerificationMode = 'z3_strict' | 'farkas_zero_z3';

interface CliExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/** Minimum supported alang version (single source of truth across the repository) */
export const MIN_ALANG_VERSION = '2.4.1';

export class AlangVersionError extends Error {
  readonly code = 'E_ALANG_VERSION_UNSUPPORTED';

  constructor(alangBin: string, reported: string) {
    super(
      `E_ALANG_VERSION_UNSUPPORTED: State-Loop requires alang >= ${MIN_ALANG_VERSION}, ` +
        `but "${alangBin} --version" reported "${reported}". Upgrade alang or set alangBinary to a newer executable.`,
    );
    this.name = 'AlangVersionError';
  }
}

const checkedAlangBinaries = new Map<string, Promise<void>>();

/** Check each binary's version once; failures are not cached so upgrading allows immediate retry */
export function assertAlangVersion(alangBin: string): Promise<void> {
  let pending = checkedAlangBinaries.get(alangBin);
  if (!pending) {
    pending = runAlangBinary(alangBin, ['--version']).then((res) => {
      const found = /^alang\s+v?(\d+)\.(\d+)\.(\d+)/.exec(res.stdout.trim());
      const min = MIN_ALANG_VERSION.split('.').map(Number);
      const diff = found
        ? min.map((m, i) => Number(found[i + 1]) - m).find((d) => d !== 0) ?? 0
        : -1;
      if (diff < 0) {
        throw new AlangVersionError(alangBin, (res.stdout || res.stderr).trim().slice(0, 80));
      }
    });
    checkedAlangBinaries.set(alangBin, pending);
    pending.catch(() => checkedAlangBinaries.delete(alangBin));
  }
  return pending;
}

async function execAlangCli(alangBin: string, args: string[]): Promise<CliExecResult> {
  await assertAlangVersion(alangBin);
  return runAlangBinary(alangBin, args);
}

function runAlangBinary(alangBin: string, args: string[]): Promise<CliExecResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(alangBin, args, { maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (error && (error as NodeJS.ErrnoException).code === 'ENOENT') {
        rejectPromise(error);
        return;
      }
      const exitCode =
        error && typeof (error as { code?: unknown }).code === 'number'
          ? (error as { code: number }).code
          : error
            ? 1
            : 0;
      resolvePromise({ exitCode, stdout, stderr });
    });
  });
}

// ---------- Lightweight S-Expression parser (extracts top-level units and flow gate principal maps) ----------

type SExprNode = string | SExprNode[];

/** Strip leading UTF-8 BOM commonly added by Windows PowerShell (aligned with alang 2.2.1 parser.go) */
function stripUtf8Bom(text: string): string {
  return text.startsWith('\uFEFF') ? text.slice(1) : text;
}

function parseSExpressions(rawSource: string): SExprNode[] {
  const source = stripUtf8Bom(rawSource);
  const tokens: string[] = [];
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    if (ch === ';') {
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push(ch);
      i += 1;
      continue;
    }
    if (ch === '"') {
      let str = '"';
      i += 1;
      while (i < source.length) {
        const c = source[i];
        str += c;
        i += 1;
        if (c === '\\' && i < source.length) {
          str += source[i];
          i += 1;
        } else if (c === '"') {
          break;
        }
      }
      tokens.push(str);
      continue;
    }
    let atom = '';
    while (i < source.length && !/[\s();]/.test(source[i])) {
      atom += source[i];
      i += 1;
    }
    tokens.push(atom);
  }

  let idx = 0;
  function readNode(): SExprNode | undefined {
    if (idx >= tokens.length) return undefined;
    const tok = tokens[idx];
    idx += 1;
    if (tok === '(') {
      const list: SExprNode[] = [];
      while (idx < tokens.length && tokens[idx] !== ')') {
        const child = readNode();
        if (child !== undefined) list.push(child);
      }
      if (idx < tokens.length && tokens[idx] === ')') idx += 1;
      return list;
    }
    if (tok === ')') return undefined;
    return tok;
  }

  const forms: SExprNode[] = [];
  while (idx < tokens.length) {
    const node = readNode();
    if (node !== undefined) forms.push(node);
  }
  return forms;
}

function unquoteAtom(atom: SExprNode | undefined): string {
  if (typeof atom !== 'string') return '';
  if (atom.startsWith('"') && atom.endsWith('"')) {
    try {
      return JSON.parse(atom) as string;
    } catch {
      return atom.slice(1, -1);
    }
  }
  return atom;
}

function serializeSExprNode(node: SExprNode): string {
  if (typeof node === 'string') return node;
  return `(${node.map(serializeSExprNode).join(' ')})`;
}

/**
 * Extracts safety redline contract clauses from `(world ...)`:
 * strips pure narrative progress (`epoch`, `parent_hash` / legacy `parent`, `thread`, and `handoff` `target`/`goal`/`must_advance`),
 * while preserving `entity`, `fact`, `lens`, `forbid`, `forbid_leak`, and `must_keep` so advancing chapters/threads
 * does not trigger spurious probation, whereas editing blind spots or forbids changes the contract digest.
 */
function sanitizeWorldFormForContractDigest(worldForm: SExprNode[]): SExprNode[] | null {
  const kept: SExprNode[] = [worldForm[0], worldForm[1]];
  for (let i = 2; i < worldForm.length; i += 1) {
    const clause = worldForm[i];
    if (!Array.isArray(clause) || clause.length === 0 || typeof clause[0] !== 'string') continue;
    const head = clause[0];
    if (head === 'epoch' || head === 'parent_hash' || head === 'parent' || head === 'thread') continue;
    if (head === 'handoff') {
      const keptHandoff: SExprNode[] = [clause[0]];
      for (let j = 2; j < clause.length; j += 1) {
        const sub = clause[j];
        if (!Array.isArray(sub) || sub.length === 0 || typeof sub[0] !== 'string') continue;
        if (sub[0] === 'forbid' || sub[0] === 'forbid_leak' || sub[0] === 'must_keep') {
          keptHandoff.push(sub);
        }
      }
      if (keptHandoff.length > 1) kept.push(keptHandoff);
      continue;
    }
    kept.push(clause);
  }
  return kept.length > 2 ? kept : null;
}

/**
 * Layered digest normalization: strips `(module ...)` header and pure narrative clauses in `(world ...)`,
 * retaining all numeric rules/memories and world safety redlines (`lens`, `forbid`, `forbid_leak`, `must_keep`, etc.).
 */
export function extractContractSourceWithoutWorld(source: string): string {
  const forms = parseSExpressions(source);
  const contractForms: SExprNode[] = [];
  for (const form of forms) {
    if (!Array.isArray(form) || form.length === 0 || typeof form[0] !== 'string') {
      contractForms.push(form);
      continue;
    }
    if (form[0] === 'module') continue;
    if (form[0] === 'world') {
      const sanitized = sanitizeWorldFormForContractDigest(form);
      if (sanitized) contractForms.push(sanitized);
      continue;
    }
    contractForms.push(form);
  }
  if (contractForms.length === 0) {
    return forms.map(serializeSExprNode).join('\n');
  }
  return contractForms.map(serializeSExprNode).join('\n');
}

function hasUnsafeModuleControlChars(source: string): string | null {
  const forms = parseSExpressions(source);
  for (const form of forms) {
    if (!Array.isArray(form) || form.length < 2 || typeof form[0] !== 'string') continue;
    if (form[0] === 'module') {
      const modName = unquoteAtom(form[1]);
      if (/[\u0000-\u001f\u007f\u2028\u2029]/.test(modName)) {
        return modName;
      }
    }
  }
  return null;
}

function assertSafeAlangSourceBeforeBuild(name: string, source: string): void {
  const badModule = hasUnsafeModuleControlChars(source);
  if (badModule !== null) {
    throw new AlangVerificationError(name, [
      {
        code: 'E_BAD_IDENTIFIER',
        unit: 'module',
        message: 'Module name contains illegal newline or control characters; refusing to compile',
      },
    ]);
  }
}

function assertSafeEmittedTypeScriptBeforeImport(name: string, outPath: string, workDir: string, tsCode: string): void {
  const resolvedOut = resolve(outPath);
  const resolvedWork = resolve(workDir);
  const rel = relative(resolvedWork, resolvedOut);
  if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new AlangVerificationError(name, [
      { code: 'E_UNSAFE_EMIT_PATH', message: `Emitted path ${resolvedOut} escapes the safe temp directory` },
    ]);
  }
  const lines = tsCode.split(/\r?\n/);
  for (const line of lines) {
    if (line === '' || line.startsWith('//')) continue;
    if (
      line.startsWith('const codePoints =') ||
      line.startsWith('export ') ||
      line.startsWith('function ') ||
      line.startsWith('type ') ||
      line.startsWith('interface ')
    ) {
      break;
    }
    throw new AlangVerificationError(name, [
      {
        code: 'E_UNSAFE_EMITTED_HEADER',
        message: 'Unexpected non-comment statement in emitted file header; refusing to import in main process',
      },
    ]);
  }
}

/**
 * Snapshot of loaded spec contents: main file plus all imported files (keyed by absolute path).
 * All subsequent comparisons, commits, and subcommands use this snapshot so later disk edits have no effect.
 */
interface SpecSnapshot {
  mainPath: string;
  files: Map<string, Buffer>;
}

/** Serializable spec content: main file and all imports, paths relative to caller's baseDir using `/` */
export interface AlangSpecContent {
  main: string;
  /** Non-UTF-8 files (e.g. `.albc`) are stored as base64 */
  files: Array<{ path: string; text: string } | { path: string; base64: string }>;
}

function toSpecContent(snapshot: SpecSnapshot, baseDir: string): AlangSpecContent {
  const label = (file: string): string => relative(baseDir, file).split(sep).join('/');
  return {
    main: label(snapshot.mainPath),
    files: [...snapshot.files].map(([file, bytes]) => {
      const text = bytes.toString('utf8');
      return Buffer.from(text, 'utf8').equals(bytes)
        ? { path: label(file), text }
        : { path: label(file), base64: bytes.toString('base64') };
    }),
  };
}

function fromSpecContent(content: AlangSpecContent, baseDir: string): SpecSnapshot {
  return {
    mainPath: resolve(baseDir, content.main),
    files: new Map(
      content.files.map((f) => [
        resolve(baseDir, f.path),
        'text' in f ? Buffer.from(f.text, 'utf8') : Buffer.from(f.base64, 'base64'),
      ]),
    ),
  };
}

/** Resolves an import's absolute path; returns undefined for paths forbidden by A-Lang (absolute, drive letter, UNC) */
function resolveImportPath(fromFile: string, quotedPath: SExprNode): string | undefined {
  const target = unquoteAtom(quotedPath);
  if (!target || isAbsolute(target) || /^[\\/]|^[a-zA-Z]:|\0/.test(target)) return undefined;
  return resolve(dirname(fromFile), target);
}

function parseSpecBytes(bytes: Buffer): SExprNode[] {
  return parseSExpressions(stripUtf8Bom(bytes.toString('utf8')));
}

/** Handles both `.alang` `(import "...")` and `.alir` `IMPORT "..."` */
function listImportPaths(file: string, bytes: Buffer): string[] {
  const quoted: SExprNode[] = [...bytes.toString('utf8').matchAll(/^[ \t]*IMPORT[ \t]+("(?:[^"\\\r\n]|\\.)*")/gm)].map(
    (m) => m[1],
  );
  for (const form of parseSpecBytes(bytes)) {
    if (Array.isArray(form) && form[0] === 'import' && form.length >= 2) quoted.push(form[1]);
  }
  return quoted.map((q) => resolveImportPath(file, q)).filter((p) => p !== undefined);
}

async function readSpecSnapshot(mainPath: string): Promise<SpecSnapshot> {
  const files = new Map<string, Buffer>([[mainPath, await readFile(mainPath)]]);
  // Iterating a Map visits newly appended entries, so transitive imports are loaded automatically
  for (const [file, bytes] of files) {
    for (const target of listImportPaths(file, bytes)) {
      if (files.has(target)) continue;
      // Skip unreadable files; path validity and existence are enforced by alang build
      const content = await readFile(target).catch(() => undefined);
      if (content) files.set(target, content);
    }
  }
  return { mainPath, files };
}

/** Content digest independent of the main file's directory or filename */
function specSnapshotDigest(snapshot: SpecSnapshot): string {
  const base = dirname(snapshot.mainPath);
  const hash = createHash('sha256');
  for (const [file, bytes] of snapshot.files) {
    const label = file === snapshot.mainPath ? '' : relative(base, file);
    hash.update(`${label}\0${bytes.length}\0`).update(bytes);
  }
  return hash.digest('hex');
}

/** Materializes a snapshot into a temporary directory (preserving relative paths) for alang subcommands, cleaning up afterwards */
async function withSnapshotOnDisk<T>(
  snapshot: SpecSnapshot,
  fn: (specPath: string) => Promise<T>,
): Promise<T> {
  let root = dirname(snapshot.mainPath);
  const paths = [...snapshot.files.keys()];
  while (paths.some((file) => /^\.\.([\\/]|$)/.test(relative(root, file)))) root = dirname(root);
  const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-spec-'));
  try {
    // Marker file so alang recognizes the project root and resolves "../" imports within this snapshot
    await writeFile(join(tempDir, 'alang.root'), '');
    for (const [file, bytes] of snapshot.files) {
      const target = join(tempDir, relative(root, file));
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, bytes);
    }
    return await fn(join(tempDir, relative(root, snapshot.mainPath)));
  } finally {
    await rm(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 30 });
  }
}

/** Emitted unit identifier format: namespaced `shared.cap_guard` -> `shared__cap_guard` */
function toEmittedUnitName(unitName: string): string {
  return unitName.replaceAll('.', '__');
}

/** Extracts the namespace from `(import "./x.alang" ... (as shared))`, or undefined if none */
function importNamespace(form: SExprNode[]): string | undefined {
  const clause = form.find((c): c is SExprNode[] => Array.isArray(c) && c[0] === 'as');
  return typeof clause?.[1] === 'string' ? clause[1] : undefined;
}

function mapAtoms(node: SExprNode, fn: (atom: string) => string): SExprNode {
  return typeof node === 'string' ? fn(node) : node.map((child) => mapAtoms(child, fn));
}

/** Qualifies imported types and units under their namespace: `Quota` -> `shared__Quota` */
function qualifyForms(forms: SExprNode[], namespace: string): SExprNode[] {
  const typeNames = new Set(
    forms.filter((f) => Array.isArray(f) && f[0] === 'type').map((f) => f[1] as string),
  );
  return forms.map((form) => {
    const mapped = mapAtoms(form, (a) => (typeNames.has(a) ? `${namespace}__${a}` : a));
    if (Array.isArray(mapped) && mapped[0] !== 'type' && typeof mapped[1] === 'string') {
      mapped[1] = `${namespace}__${mapped[1]}`;
    }
    return mapped;
  });
}

function expandImportsForProjection(snapshot: SpecSnapshot): string {
  return expandImportForms(snapshot, snapshot.mainPath, new Set(), [])
    .map(serializeSExprNode)
    .join('\n');
}

function expandImportForms(
  snapshot: SpecSnapshot,
  file: string,
  visited: Set<string>,
  ancestors: string[],
): SExprNode[] {
  const parts: SExprNode[] = [];
  const namespaces = new Set<string>();
  for (const form of parseSpecBytes(snapshot.files.get(file) ?? Buffer.alloc(0))) {
    if (Array.isArray(form) && form[0] === 'import' && form.length >= 2) {
      const target = resolveImportPath(file, form[1]);
      const namespace = importNamespace(form);
      if (namespace) namespaces.add(namespace);
      // The same file may be expanded under distinct namespaces, but must not cycle back to an ancestor
      const seen = namespace ? new Set(ancestors) : visited;
      const visitKey = process.platform === 'win32' ? target?.toLowerCase() : target;
      if (!target || !visitKey || seen.has(visitKey)) continue;
      seen.add(visitKey);
      const sub = expandImportForms(snapshot, target, seen, [...ancestors, visitKey]);
      parts.push(...(namespace ? qualifyForms(sub, namespace) : sub));
      continue;
    }
    parts.push(
      mapAtoms(form, (a) => {
        const dot = a.indexOf('.');
        return dot > 0 && namespaces.has(a.slice(0, dot)) ? toEmittedUnitName(a) : a;
      }),
    );
  }
  return parts;
}

function mergeCatalogs(base: AlangUnitCatalog, extra?: Partial<AlangUnitCatalog>): AlangUnitCatalog {
  const uniq = (a: string[], b?: string[]): string[] => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const v of [...a, ...(b ?? [])]) {
      if (v && !seen.has(v)) {
        seen.add(v);
        out.push(v);
      }
    }
    return out;
  };
  return {
    rules: uniq(base.rules, extra?.rules),
    memories: uniq(base.memories, extra?.memories),
    transforms: uniq(base.transforms, extra?.transforms),
    flows: uniq(base.flows, extra?.flows),
    protocols: uniq(base.protocols, extra?.protocols),
    worlds: uniq(base.worlds, extra?.worlds),
  };
}

/** Projects a `(rule <unit> ...)` and module `(type ...)` forms into an equivalent `(memory ...)` for Z3 4-state anti-relaxation proof */
function projectRuleAsMemorySource(
  source: string,
  ruleName: string,
  epoch: number,
  parentHash: string,
  evolution: 'tighten' | 'relax',
): string | null {
  const forms = parseSExpressions(source);
  const typeForms: SExprNode[] = [];
  let targetRule: SExprNode[] | null = null;
  for (const form of forms) {
    if (!Array.isArray(form) || form.length < 2 || typeof form[0] !== 'string') continue;
    if (form[0] === 'type') {
      typeForms.push(form);
    } else if (form[0] === 'rule' && unquoteAtom(form[1]) === ruleName) {
      targetRule = form;
    }
  }
  if (!targetRule) return null;

  const memClauses: SExprNode[] = [
    'memory',
    ruleName,
    ['epoch', String(epoch)],
    ['parent_hash', JSON.stringify(parentHash)],
    ['evolution', evolution],
  ];
  for (let i = 2; i < targetRule.length; i += 1) {
    const clause = targetRule[i];
    if (!Array.isArray(clause) || clause.length === 0 || typeof clause[0] !== 'string') continue;
    const h = clause[0];
    if (h === 'inputs' || h === 'in') {
      memClauses.push(['inputs', ...clause.slice(1)]);
    } else if (h === 'require' || h === 'assert' || h === 'check') {
      memClauses.push(['invariant', ...clause.slice(1)]);
    }
  }
  const outForms: SExprNode[] = [
    ['module', JSON.stringify(`rule_evo_${ruleName}_e${epoch}`)],
    ...typeForms,
    memClauses,
  ];
  return outForms.map(serializeSExprNode).join('\n');
}

function extractSpecMetadata(source: string): {
  catalog: AlangUnitCatalog;
  flowGatePrincipals: Map<string, Record<string, PrincipalKind>>;
  flowEdges: Map<string, AlangFlowEdgeSpec[]>;
} {
  const catalog: AlangUnitCatalog = {
    rules: [],
    memories: [],
    transforms: [],
    flows: [],
    protocols: [],
    worlds: [],
  };
  const flowGatePrincipals = new Map<string, Record<string, PrincipalKind>>();
  const flowEdges = new Map<string, AlangFlowEdgeSpec[]>();

  const forms = parseSExpressions(source);
  for (const form of forms) {
    if (!Array.isArray(form) || form.length < 2 || typeof form[0] !== 'string') continue;
    const head = form[0];
    const unitName = unquoteAtom(form[1]);
    if (!unitName) continue;

    if (head === 'rule') catalog.rules.push(unitName);
    else if (head === 'memory') catalog.memories.push(unitName);
    else if (head === 'transform') catalog.transforms.push(unitName);
    else if (head === 'protocol') catalog.protocols.push(unitName);
    else if (head === 'world') catalog.worlds.push(unitName);
    else if (head === 'flow') {
      catalog.flows.push(unitName);
      const gates: Record<string, PrincipalKind> = {};
      const edges: AlangFlowEdgeSpec[] = [];

      for (let i = 2; i < form.length; i += 1) {
        const clause = form[i];
        if (!Array.isArray(clause) || clause.length < 2 || typeof clause[0] !== 'string') continue;
        if (clause[0] === 'gates') {
          for (let g = 1; g < clause.length; g += 1) {
            const entry = clause[g];
            if (typeof entry === 'string') {
              gates[entry] = 'any';
            } else if (Array.isArray(entry) && entry.length >= 2) {
              const gName = unquoteAtom(entry[0]);
              const pKind = unquoteAtom(entry[1]) as PrincipalKind;
              if (gName) {
                gates[gName] =
                  pKind === 'human' || pKind === 'verifier' || pKind === 'agent' ? pKind : 'any';
              }
            }
          }
        } else if (clause[0] === 'edge' && clause.length >= 4) {
          const from = unquoteAtom(clause[1]);
          const to = unquoteAtom(clause[2]);
          let action = '';
          const passes: string[] = [];
          for (let k = 3; k < clause.length; k += 1) {
            const sub = clause[k];
            if (!Array.isArray(sub) || sub.length < 2 || typeof sub[0] !== 'string') continue;
            if (sub[0] === 'action') {
              action = unquoteAtom(sub[1]);
            } else if (sub[0] === 'passes') {
              for (let p = 1; p < sub.length; p += 1) {
                const gn = unquoteAtom(sub[p]);
                if (gn) passes.push(gn);
              }
            }
          }
          if (from && to && action) {
            edges.push({ from, to, action, passes });
          }
        }
      }
      flowGatePrincipals.set(unitName, gates);
      flowEdges.set(unitName, edges);
    }
  }

  return { catalog, flowGatePrincipals, flowEdges };
}

/** Next spec helper: uses the pack's loaded snapshot if an AlangRulePack, or writes raw source to a temp file */
async function withNextSpec<T>(
  next: AlangRulePack | string,
  fn: (specPath: string) => Promise<T>,
): Promise<T> {
  if (next instanceof AlangRulePack) return next.withLoadedSpec(fn);
  const mainPath = resolve('next.alang');
  return withSnapshotOnDisk({ mainPath, files: new Map([[mainPath, Buffer.from(next, 'utf8')]]) }, fn);
}

/**
 * First-class A-Lang Omega rule and crystallized memory loader (AlangRulePack).
 * Supports:
 *   - `rule` / `memory` / `transform` / `flow` / `protocol` / `world` and cross-file SHA-256-pinned `(import ...)`
 *   - Z3 `--strict` verification and Level-2 zero-Z3 Farkas proof-certificate failover loading
 *   - 4-state memory evolution (`evolveMemory`), meet-semilattice merge (`mergeMemory`), and E-Graph synthesis (`synthesizeMemory`)
 *   - Tier-0 binary compilation (`.wasm` / `.albc`), constrained decoding grammar export (GBNF / Lark / JSON Schema), and native VM execution
 */
export class AlangRulePack {
  readonly name: string;
  readonly source: string;
  readonly proofs: unknown[];
  readonly compiledPath: string;
  readonly verificationMode: AlangVerificationMode;
  readonly catalog: AlangUnitCatalog;
  private readonly specPath: string;
  private readonly snapshot: SpecSnapshot;
  private readonly alangBinary: string;
  private readonly mod: Record<string, unknown>;
  private readonly tempDirToClean?: string;
  private readonly flowGatePrincipals: Map<string, Record<string, PrincipalKind>>;
  private readonly flowEdges: Map<string, AlangFlowEdgeSpec[]>;
  private cachedModuleHash?: string;

  private constructor(params: {
    name: string;
    source: string;
    proofs: unknown[];
    compiledPath: string;
    snapshot: SpecSnapshot;
    alangBinary: string;
    mod: Record<string, unknown>;
    verificationMode: AlangVerificationMode;
    tempDirToClean?: string;
    resolvedCatalog?: Partial<AlangUnitCatalog>;
  }) {
    this.name = params.name;
    this.source = stripUtf8Bom(params.source);
    this.proofs = params.proofs;
    this.compiledPath = params.compiledPath;
    this.specPath = params.snapshot.mainPath;
    this.snapshot = params.snapshot;
    this.alangBinary = params.alangBinary;
    this.mod = params.mod;
    this.verificationMode = params.verificationMode;
    this.tempDirToClean = params.tempDirToClean;

    const meta = extractSpecMetadata(this.source);
    this.catalog = mergeCatalogs(meta.catalog, params.resolvedCatalog);
    this.flowGatePrincipals = meta.flowGatePrincipals;
    this.flowEdges = meta.flowEdges;
  }

  /** Verify, compile, and load an `.alang` / `.alir` / `.albc` spec file from disk */
  static async compileFromFile(
    alFilePath: string,
    options?: CompileAlangOptions,
  ): Promise<AlangRulePack> {
    const absPath = resolve(alFilePath);
    const source = stripUtf8Bom(await readFile(absPath, 'utf8'));
    const moduleMatch = /\(\s*module\s+"([^"]+)"\s*\)/.exec(source);
    const name =
      options?.name?.trim() ||
      moduleMatch?.[1]?.trim() ||
      basename(absPath).replace(/\.(alang|al|alir|albc)$/, '');
    return AlangRulePack.compileInternal(name, absPath, source, options, false, true);
  }

  /** Verify, compile, and load from raw `.alang` source text (supports relative imports via options.baseDir) */
  static async compileFromSource(
    name: string,
    rawSource: string,
    options?: CompileAlangOptions,
  ): Promise<AlangRulePack> {
    const source = stripUtf8Bom(rawSource);
    const safeName = name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'spec';
    const hasImport = /\(\s*import\b/.test(source);
    if (options?.baseDir && hasImport) {
      const absBase = resolve(options.baseDir);
      const token = randomBytes(6).toString('hex');
      const inlineSpecPath = join(absBase, `.state-loop-inline-${safeName}-${token}.alang`);
      const outDir = options.outDir ?? (await mkdtemp(join(tmpdir(), 'state-loop-alang-')));
      await writeFile(inlineSpecPath, source, 'utf8');
      try {
        return await AlangRulePack.compileInternal(
          name,
          inlineSpecPath,
          source,
          { ...options, outDir },
          !options.outDir,
          true,
        );
      } finally {
        await rm(inlineSpecPath, { force: true });
      }
    }

    const workDir = await mkdtemp(join(tmpdir(), 'state-loop-alang-'));
    const specPath = join(workDir, `${safeName}.alang`);
    await writeFile(specPath, source, 'utf8');
    return AlangRulePack.compileInternal(
      name,
      specPath,
      source,
      { ...options, outDir: workDir },
      true,
      true,
    );
  }

  /** Read the current content of a spec file and all its imports without compiling */
  static async readSpecContent(specPath: string, baseDir: string): Promise<AlangSpecContent> {
    return toSpecContent(await readSpecSnapshot(resolve(specPath)), resolve(baseDir));
  }

  /** Verify, compile, and load from saved spec content without reading original files on disk */
  static async compileFromContent(
    name: string,
    content: AlangSpecContent,
    options: Omit<CompileAlangOptions, 'name' | 'outDir'> & { baseDir: string },
  ): Promise<AlangRulePack> {
    const snapshot = fromSpecContent(content, resolve(options.baseDir));
    const main = snapshot.files.get(snapshot.mainPath);
    if (!main) throw new Error(`Spec content is missing main file "${content.main}"`);
    return withSnapshotOnDisk(snapshot, (specPath) =>
      AlangRulePack.compileInternal(name, specPath, stripUtf8Bom(main.toString('utf8')), options, false, true, snapshot),
    );
  }

  /**
   * Level-2 zero-Z3 trust failover loader (Farkas Proof-Carrying Code Fallback):
   *   1. Attempts standard `alang build --z3 --strict` first
   *   2. If Z3 is unavailable (or `simulateZ3Unavailable: true`), falls back to zero-Z3 Farkas dual proof verification (`alang cert verify`)
   *   3. Forged or stale certificates throw AlangVerificationError with `E_INVALID_FARKAS_PROOF`; verified specs load with zero downtime
   */
  static async loadWithFarkasFallback(
    alFilePath: string,
    certificates: AlangProofCertificate[],
    options?: CompileAlangOptions,
  ): Promise<AlangRulePack> {
    const absPath = resolve(alFilePath);
    const source = stripUtf8Bom(await readFile(absPath, 'utf8'));
    const name = basename(absPath).replace(/\.(alang|al|alir|albc)$/, '');
    const alangBin = options?.alangBinary ?? 'alang';

    if (!options?.simulateZ3Unavailable) {
      try {
        return await AlangRulePack.compileInternal(name, absPath, source, options, false, true);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const isTimeoutOrVerificationFailure =
          msg.includes('E_Z3_TIMEOUT') ||
          msg.includes('E_RULE_CONTRADICTION') ||
          msg.includes('E_OUTPUT_OUT_OF_RANGE') ||
          msg.includes('E_POSTCONDITION_VIOLATED') ||
          msg.includes('E_UNPROVEN_PROMOTION_GATE') ||
          msg.includes('E_INDEX_OUT_OF_BOUNDS');
        const looksLikeZ3Unavailable =
          !isTimeoutOrVerificationFailure &&
          (msg.includes('E_Z3_UNAVAILABLE') ||
            msg.toLowerCase().includes('z3 executable not found') ||
            msg.includes('ENOENT'));
        if (!looksLikeZ3Unavailable) {
          throw err;
        }
      }
    }

    const envKeys = (process.env.SL_ALANG_TRUSTED_CERT_PUBKEYS ?? '')
      .split(',')
      .map((k: string) => k.trim())
      .filter(Boolean);
    const trustedPublicKeys = (
      options?.trustedPublicKeys && options.trustedPublicKeys.length > 0
        ? options.trustedPublicKeys
        : envKeys
    )
      .map((k: string) => k.trim())
      .filter(Boolean);
    if (trustedPublicKeys.length === 0) {
      throw new AlangVerificationError(name, [
        {
          code: 'E_UNTRUSTED_CERT_SIGNER',
          message:
            'Zero-Z3 failover requires trustedPublicKeys (or env SL_ALANG_TRUSTED_CERT_PUBKEYS); rejecting unpinned proof certificates',
        },
      ]);
    }

    // Zero-Z3 failover path: verify Farkas proof certificates (enforcing Ed25519 signature, pinned keys, and complete obligations)
    const certVerify = await AlangRulePack.verifyCertificatesForFile(absPath, certificates, alangBin, {
      requireSignature: options?.requireSignature ?? true,
      trustedPublicKeys,
      strictComplete: true,
    });
    if (!certVerify.ok) {
      const diags: AlangDiagnostic[] = certVerify.results
        .filter((r) => !r.ok)
        .map((r) => ({
          code:
            r.error && r.error.includes('E_UNTRUSTED_CERT_SIGNER')
              ? 'E_UNTRUSTED_CERT_SIGNER'
              : r.error && r.error.includes('E_INVALID_FARKAS_PROOF')
                ? 'E_INVALID_FARKAS_PROOF'
                : 'E_INVALID_PROOF_CERTIFICATE',
          unit: r.unit,
          message: r.error ?? 'Farkas proof certificate verification failed',
        }));
      throw new AlangVerificationError(
        name,
        diags.length > 0
          ? diags
          : [{ code: 'E_INVALID_PROOF_CERTIFICATE', message: 'Zero-Z3 Farkas certificate verification failed' }],
      );
    }

    // After mathematical proof verification passes, transpile deterministically without --z3 for zero-downtime hot load
    return AlangRulePack.compileInternal(name, absPath, source, options, false, false);
  }

  private static async verifyCertificatesForFile(
    specPath: string,
    certificates: AlangProofCertificate[],
    alangBin: string,
    verifyOptions?: {
      requireSignature?: boolean;
      trustedPublicKeys?: string[];
      strictComplete?: boolean;
    },
  ): Promise<AlangCertVerifyResult> {
    const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-cert-'));
    try {
      const certPath = join(tmpDir, 'certs.json');
      await writeFile(certPath, JSON.stringify(certificates, null, 2), 'utf8');
      const args = ['cert', 'verify', specPath, '--cert', certPath];
      if (verifyOptions?.requireSignature) args.push('--require-sig');
      if (verifyOptions?.strictComplete) args.push('--strict-complete');
      if (verifyOptions?.trustedPublicKeys && verifyOptions.trustedPublicKeys.length > 0) {
        args.push('--trust-pub', verifyOptions.trustedPublicKeys.join(','));
      }
      const res = await execAlangCli(alangBin, args);
      try {
        const parsed = JSON.parse(res.stdout) as AlangCertVerifyResult;
        return {
          ok: Boolean(parsed.ok) && res.exitCode === 0,
          file: parsed.file,
          verified: parsed.verified ?? 0,
          results: parsed.results ?? [],
        };
      } catch {
        return {
          ok: false,
          verified: 0,
          results: [
            {
              unit: '*',
              kind: 'certificate',
              farkas_proofs: 0,
              ok: false,
              error: res.stderr || res.stdout || 'cert verify failed',
            },
          ],
        };
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }

  private static async compileInternal(
    name: string,
    specPath: string,
    source: string,
    options: CompileAlangOptions | undefined,
    ownsTempDir: boolean,
    useZ3Strict: boolean,
    /** When loading from saved content, preserve the original paths instead of the temp build path */
    original?: SpecSnapshot,
  ): Promise<AlangRulePack> {
    assertSafeAlangSourceBeforeBuild(name, source);

    const alangBin = options?.alangBinary ?? 'alang';
    const workDir = options?.outDir ?? (await mkdtemp(join(tmpdir(), 'state-loop-alang-')));
    const shouldCleanDir = ownsTempDir || !options?.outDir;
    const outPath = join(workDir, `${name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'spec'}.ts`);

    const buildArgs = ['build', specPath, '--out', outPath, '--target', 'ts'];
    if (useZ3Strict) {
      buildArgs.push('--z3', '--strict');
    }

    const snapshot = await readSpecSnapshot(resolve(specPath));
    const buildRes = await execAlangCli(alangBin, buildArgs);

    let parsed: {
      ok?: boolean;
      diagnostics?: AlangDiagnostic[];
      proofs?: unknown[];
      catalog?: Partial<AlangUnitCatalog>;
    } = {};
    try {
      parsed = JSON.parse(buildRes.stdout) as {
        ok?: boolean;
        diagnostics?: AlangDiagnostic[];
        proofs?: unknown[];
        catalog?: Partial<AlangUnitCatalog>;
      };
    } catch {
      if (shouldCleanDir) {
        await rm(workDir, { recursive: true, force: true });
      }
      throw new AlangVerificationError(name, [], buildRes.stderr || buildRes.stdout);
    }

    if (buildRes.exitCode !== 0 || !parsed.ok) {
      if (shouldCleanDir) {
        await rm(workDir, { recursive: true, force: true });
      }
      throw new AlangVerificationError(name, parsed.diagnostics ?? [], buildRes.stderr);
    }

    // Reject if the spec files changed during compilation so the emitted code always matches the snapshot
    const digest = specSnapshotDigest(snapshot);
    const unchanged =
      stripUtf8Bom(snapshot.files.get(snapshot.mainPath)!.toString('utf8')) === source &&
      specSnapshotDigest(await readSpecSnapshot(snapshot.mainPath)) === digest;
    if (!unchanged) {
      if (shouldCleanDir) {
        await rm(workDir, { recursive: true, force: true });
      }
      throw new AlangVerificationError(name, [
        {
          code: 'E_SPEC_CHANGED_WHILE_LOADING',
          message: 'Spec file was modified while loading; verify contents and reload',
        },
      ]);
    }

    const emittedTs = await readFile(outPath, 'utf8');
    assertSafeEmittedTypeScriptBeforeImport(name, outPath, workDir, emittedTs);
    // Node caches ESM modules by URL; include the digest query so reloads in the same outDir pick up updated rules
    const mod = (await import(`${pathToFileURL(outPath).href}?spec=${digest}`)) as Record<string, unknown>;
    return new AlangRulePack({
      name,
      source,
      proofs: parsed.proofs ?? [],
      compiledPath: outPath,
      snapshot: original ?? snapshot,
      alangBinary: alangBin,
      mod,
      verificationMode: useZ3Strict ? 'z3_strict' : 'farkas_zero_z3',
      tempDirToClean: shouldCleanDir ? workDir : undefined,
      resolvedCatalog: parsed.catalog,
    });
  }

  /** Returns the loaded spec snapshot (including imports) for persistence and reloading via compileFromContent() */
  getLoadedSpec(baseDir: string): AlangSpecContent {
    return toSpecContent(this.snapshot, resolve(baseDir));
  }

  /** Runs an alang subcommand against the loaded spec snapshot (including imports) without reading disk files */
  withLoadedSpec<T>(fn: (specPath: string) => Promise<T>): Promise<T> {
    return withSnapshotOnDisk(this.snapshot, fn);
  }

  /** Returns the gate-to-principal binding table declared by the given flow (human / verifier / agent / any) */
  getFlowGatePrincipals(flowName: string): Record<string, PrincipalKind> {
    return { ...(this.flowGatePrincipals.get(flowName) ?? {}) };
  }

  /** Returns the gates crossed by the specified (fromState, action) edge in the given flow */
  getFlowEdgePassedGates(flowName: string, fromState: string, action: string): string[] {
    const edges = this.flowEdges.get(flowName) ?? [];
    const matched = edges.find((e) => e.from === fromState && e.action === action);
    return matched ? [...matched.passes] : [];
  }

  /** Returns the spec path at load time; disk contents may have changed, so prefer `source` or `withLoadedSpec()` */
  getSpecPath(): string {
    return this.specPath;
  }

  /** Returns the canonical ALIR module hash (64-hex, corresponding to CapabilityToken.spec_hash) */
  async getModuleHash(): Promise<string> {
    if (this.cachedModuleHash) return this.cachedModuleHash;
    const { canonicalHash } = await this.compileALBC();
    this.cachedModuleHash = canonicalHash;
    return canonicalHash;
  }

  /** Compiles to tri-isomorphic ALBC binary (44-byte header + SHA-256 + 16-byte SSA nodes) */
  async compileALBC(): Promise<{
    canonicalHash: string;
    albcHash: string;
    albcBytes: Uint8Array;
    stats: Record<string, unknown>;
  }> {
    return this.withLoadedSpec(async (specPath) => {
      const res = await execAlangCli(this.alangBinary, ['ir', specPath, '--to', 'albc', '--stats']);
      if (res.exitCode !== 0) {
        throw new AlangVerificationError(this.name, [], res.stderr || res.stdout);
      }
      const parsed = JSON.parse(res.stdout) as {
        ok: boolean;
        canonical_hash: string;
        albc_hash: string;
        albc_base64: string;
        stats?: Record<string, unknown>;
      };
      this.cachedModuleHash = parsed.canonical_hash;
      return {
        canonicalHash: parsed.canonical_hash,
        albcHash: parsed.albc_hash,
        albcBytes: new Uint8Array(Buffer.from(parsed.albc_base64, 'base64')),
        stats: parsed.stats ?? {},
      };
    });
  }

  /** Compiles pure numeric/fixed-point units to a zero-dependency W3C WebAssembly MVP (.wasm) binary */
  async compileWasm(): Promise<Uint8Array> {
    return this.withLoadedSpec(async (specPath) => {
      const tmpDir = await mkdtemp(join(tmpdir(), 'state-loop-wasm-'));
      try {
        const outWasm = join(tmpDir, `${this.name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'spec'}.wasm`);
        const assertOk = (res: CliExecResult): AlangDiagnostic[] => {
          let diags: AlangDiagnostic[] = [];
          try {
            const p = JSON.parse(res.stdout) as { diagnostics?: AlangDiagnostic[] };
            diags = p.diagnostics ?? [];
          } catch {
            // ignore
          }
          if (res.exitCode !== 0) {
            throw new AlangVerificationError(this.name, diags, res.stderr || res.stdout);
          }
          return diags;
        };
        // In alang 2.4.1, --strict treats "non-numeric unit skipped for wasm" warnings as errors:
        // run strict proof via check, and only allow W_WASM_UNSUPPORTED_UNIT during build
        assertOk(await execAlangCli(this.alangBinary, ['check', specPath, '--z3', '--strict']));
        const unexpected = assertOk(
          await execAlangCli(this.alangBinary, [
            'build',
            specPath,
            '--out',
            outWasm,
            '--target',
            'wasm',
            '--z3',
          ]),
        ).filter((d) => d.code !== 'W_WASM_UNSUPPORTED_UNIT');
        if (unexpected.length > 0) {
          throw new AlangVerificationError(this.name, unexpected);
        }
        const buf = await readFile(outWasm);
        return new Uint8Array(buf);
      } finally {
        await rm(tmpDir, { recursive: true, force: true });
      }
    });
  }

  /** Issues zero-Z3 trust certificates carrying Farkas lemma UNSAT dual proofs and optional Ed25519 signatures */
  async issueCertificates(privKeyHex?: string): Promise<AlangProofCertificate[]> {
    return this.withLoadedSpec(async (specPath) => {
      const args = ['cert', 'issue', specPath];
      if (privKeyHex) {
        args.push('--priv', privKeyHex);
      }
      const res = await execAlangCli(this.alangBinary, args);
      if (res.exitCode !== 0) {
        throw new AlangVerificationError(this.name, [], res.stderr || res.stdout);
      }
      const parsed = JSON.parse(res.stdout) as {
        ok: boolean;
        certificates?: AlangProofCertificate[];
      };
      if (!parsed.ok || !Array.isArray(parsed.certificates)) {
        throw new AlangVerificationError(this.name, [], res.stdout);
      }
      return parsed.certificates;
    });
  }

  /** Independently verifies ProofCertificates without Z3 (Farkas dual multipliers and Ed25519 signatures) */
  async verifyCertificates(certs: AlangProofCertificate[]): Promise<AlangCertVerifyResult> {
    return this.withLoadedSpec(async (specPath) =>
      AlangRulePack.verifyCertificatesForFile(specPath, certs, this.alangBinary),
    );
  }

  /** Runs Z3 4-state crystallized memory evolution check (SELF_UNSAT / EQUIVALENT / STRICT_TIGHTENING / CONTROLLED_RELAXATION) */
  async evolveMemory(
    nextPackOrSource: AlangRulePack | string,
    options?: {
      unit?: string;
      humanAuthorized?: boolean;
      capabilityToken?: CapabilityToken;
      trustPubKeyHex?: string;
    },
  ): Promise<AlangMemoryEvolutionReport> {
    return this.withLoadedSpec((oldSpecPath) =>
      withNextSpec(nextPackOrSource, async (newSpecPath) => {
        const args = ['memory', 'evolve', '--old', oldSpecPath, '--new', newSpecPath];
        if (options?.unit) args.push('--unit', options.unit);
        if (options?.humanAuthorized) args.push('--human-authorized');
        if (options?.trustPubKeyHex) args.push('--trust-pub', options.trustPubKeyHex);
        if (options?.capabilityToken) {
          const capPath = join(dirname(newSpecPath), 'cap_token.json');
          await writeFile(capPath, JSON.stringify(options.capabilityToken), 'utf8');
          args.push('--cap-token', `@${capPath}`);
        }

        const res = await execAlangCli(this.alangBinary, args);
        try {
          return JSON.parse(res.stdout) as AlangMemoryEvolutionReport;
        } catch {
          return {
            ok: false,
            error_code: 'E_EVOLVE_PARSE_FAILED',
            message: res.stderr || res.stdout,
          };
        }
      }),
    );
  }

  /** Fetches compact A-Lang syntax reference and minimal passing examples (for embedded Planners and blind wind tunnels) */
  static async guide(topic = 'all', alangBinary = 'alang'): Promise<string> {
    const res = await execAlangCli(alangBinary, ['guide', topic]);
    if (res.exitCode !== 0) {
      throw new Error(`alang guide ${topic} failed: ${res.stderr || res.stdout}`);
    }
    return res.stdout.trim();
  }

  /** Invokes the A2A multi-party negotiation solver (supports --known private params and --priority lexicographic objectives) */
  static async solveA2A(options: {
    peerSpecPathOrSource: string;
    unit?: string;
    known?: Record<string, unknown>;
    residual: Record<string, unknown> | string;
    objective?: Record<string, 'minimize' | 'maximize'>;
    priority?: string[];
    alangBinary?: string;
  }): Promise<Record<string, unknown>> {
    const alangBin = options.alangBinary ?? 'alang';
    const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-a2a-'));
    try {
      let peerPath = options.peerSpecPathOrSource;
      if (peerPath.includes('\n') || peerPath.trimStart().startsWith('(')) {
        peerPath = join(tempDir, 'peer.alang');
        await writeFile(peerPath, options.peerSpecPathOrSource, 'utf8');
      } else {
        peerPath = resolve(peerPath);
      }

      let residualPath: string;
      if (typeof options.residual === 'string') {
        const trimmed = options.residual.trim();
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
          residualPath = join(tempDir, 'residual.json');
          await writeFile(residualPath, trimmed, 'utf8');
        } else {
          residualPath = resolve(trimmed);
        }
      } else {
        residualPath = join(tempDir, 'residual.json');
        await writeFile(residualPath, JSON.stringify(options.residual), 'utf8');
      }

      const args = ['a2a', 'solve', '--peer', peerPath, '--residual', residualPath];
      if (options.unit) args.push('--unit', options.unit);
      if (options.known) {
        const knownPath = join(tempDir, 'known.json');
        await writeFile(knownPath, JSON.stringify(options.known), 'utf8');
        args.push('--known', knownPath);
      }
      if (options.objective) {
        args.push('--objective', JSON.stringify(options.objective));
      }
      if (options.priority && options.priority.length > 0) {
        args.push('--priority', options.priority.join(','));
      }

      const res = await execAlangCli(alangBin, args);
      return JSON.parse(res.stdout) as Record<string, unknown>;
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  }

  /** Emits a compact AI wakeup navigation card for a non-numeric `(world ...)` (blind spots / thread deadlines / handoff forbids) */
  async getWorldLens(options?: {
    world?: string;
    actor?: string;
    compact?: boolean;
  }): Promise<string> {
    return this.withLoadedSpec(async (specPath) => {
      const args = ['lens', specPath];
      if (options?.world) args.push('--world', options.world);
      if (options?.actor) args.push('--actor', options.actor);
      if (options?.compact ?? true) args.push('--compact');
      const res = await execAlangCli(this.alangBinary, args);
      if (res.exitCode !== 0) {
        throw new AlangVerificationError(this.name, [], res.stderr || res.stdout);
      }
      return res.stdout.trim();
    });
  }

  /**
   * Audits a `.md` draft against `(world ...)` handoff forbids and epistemic leaks (`forbid_leak`).
   * Supports alang 2.2.1 negation-aware auditing (restating a prohibition does not false-positive, while `forbid_leak` stays strict).
   */
  async auditDocument(
    docContent: string,
    options?: { world?: string },
  ): Promise<AlangWorldDocAuditReport> {
    return this.withLoadedSpec(async (specPath) => {
      const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-doc-audit-'));
      try {
        const draftPath = join(tempDir, 'draft.md');
        await writeFile(draftPath, docContent, 'utf8');
        const args = ['lens', specPath];
        if (options?.world) args.push('--world', options.world);
        args.push('--audit-doc', draftPath);
        const res = await execAlangCli(this.alangBinary, args);
        return JSON.parse(res.stdout) as AlangWorldDocAuditReport;
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
    });
  }

  /**
   * Runs Z3 4-state evolution verification for a same-named `(rule ...)` by projecting it to an equivalent `memory`
   * and calling `alang memory evolve`, closing the bypass where `memory` stays unchanged while `(rule ...)` is loosened (S5).
   */
  async evolveRule(
    nextPack: AlangRulePack,
    options: { unit: string; humanAuthorized?: boolean },
  ): Promise<AlangMemoryEvolutionReport> {
    const evolution = options.humanAuthorized ? 'relax' : 'tighten';
    const expandedOld = expandImportsForProjection(this.snapshot);
    const expandedNext = expandImportsForProjection(nextPack.snapshot);
    const unit = toEmittedUnitName(options.unit);
    const oldProj = projectRuleAsMemorySource(expandedOld, unit, 1, 'genesis', 'tighten');
    const nextProj = projectRuleAsMemorySource(expandedNext, unit, 2, 'e1', evolution);
    if (!oldProj || !nextProj) {
      if (!this.catalog.rules.includes(options.unit)) {
        return { ok: true, unit: options.unit, classification: 'SKIPPED_NON_RULE' };
      }
      // Rule exists but cannot be projected (e.g. .alir): allow only if identical, otherwise relaxation cannot be disproved
      if (specSnapshotDigest(this.snapshot) === specSnapshotDigest(nextPack.snapshot)) {
        return { ok: true, unit: options.unit, classification: 'EQUIVALENT' };
      }
      return {
        ok: false,
        unit: options.unit,
        error_code: 'E_RULE_EVOLUTION_DENIED',
        message: 'Unable to compare old and new rules; only .alang source is supported',
      };
    }
    const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-rule-evo-'));
    try {
      const oldPath = join(tempDir, 'old.alang');
      const newPath = join(tempDir, 'new.alang');
      await writeFile(oldPath, oldProj, 'utf8');
      await writeFile(newPath, nextProj, 'utf8');
      const args = ['memory', 'evolve', oldPath, newPath, '--unit', unit];
      if (options.humanAuthorized) args.push('--human-authorized');
      const res = await execAlangCli(this.alangBinary, args);
      if (res.stdout.trim()) {
        try {
          const parsed = JSON.parse(res.stdout) as AlangMemoryEvolutionReport;
          if (typeof parsed.ok === 'boolean') return parsed;
        } catch {
          // fall through to structured error
        }
      }
      return {
        ok: res.exitCode === 0,
        unit: options.unit,
        error_code: res.exitCode === 0 ? undefined : 'E_RULE_EVOLUTION_DENIED',
        message: (res.stdout || res.stderr || 'rule evolution check failed').trim(),
      };
    } finally {
      await rm(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 30 });
    }
  }

  /** Checks semantic continuity between adjacent `(world ...)` epochs (guards against dropped threads, retcons, and blind_to leaks) */
  async evolveWorld(
    nextPackOrSource: AlangRulePack | string,
    options?: { world?: string; humanAuthorized?: boolean },
  ): Promise<AlangWorldEvolutionReport> {
    return this.withLoadedSpec((oldSpecPath) =>
      withNextSpec(nextPackOrSource, async (newSpecPath) => {
        const args = ['lens', newSpecPath];
        if (options?.world) args.push('--world', options.world);
        args.push('--evolve-from', oldSpecPath);
        if (options?.humanAuthorized) args.push('--human-authorized');
        const res = await execAlangCli(this.alangBinary, args);
        return JSON.parse(res.stdout) as AlangWorldEvolutionReport;
      }),
    );
  }

  /**
   * Creates a StateKernel-native non-numeric world and cross-hop handover validator:
   * runs `alang check --z3 --strict` (including thread deadlines and hybrid numeric rules),
   * `alang lens --audit-doc` (audits `.md` drafts against retcons and epistemic leaks), and
   * `alang lens --evolve-from` (verifies cross-epoch world continuity) in one pass.
   */
  static createWorldValidator<TState>(
    extractor: (ctx: {
      before: TState;
      after: TState;
      params: Record<string, unknown>;
      actor: ActorContext;
    }) => {
      prevWorldSource?: string;
      nextWorldSource: string;
      draftDoc?: string;
      world?: string;
      humanAuthorized?: boolean;
    },
    options?: { alangBinary?: string },
  ): StateValidator<TState> {
    const alangBin = options?.alangBinary ?? 'alang';
    return async (ctx): Promise<ValidationReport> => {
      const spec = extractor(ctx);
      const issues: ValidationIssue[] = [];
      const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-world-val-'));
      try {
        const nextPath = join(tempDir, 'next.alang');
        const prevPath = join(tempDir, 'prev.alang');
        const draftPath = join(tempDir, 'draft.md');
        await writeFile(nextPath, spec.nextWorldSource ?? '', 'utf8');

        const prevSrc = spec.prevWorldSource?.trim() ?? '';
        const draftDoc = spec.draftDoc?.trim() ?? '';
        if (prevSrc !== '') {
          await writeFile(prevPath, spec.prevWorldSource as string, 'utf8');
        }
        if (draftDoc !== '') {
          await writeFile(draftPath, spec.draftDoc as string, 'utf8');
        }

        // 1. Strict static + Z3 check (covers hybrid memory/rule and world semantic constraints)
        let nextCompileFailed = false;
        const chk = await execAlangCli(alangBin, ['check', nextPath, '--z3', '--strict']);
        if (chk.exitCode !== 0) {
          nextCompileFailed = true;
          try {
            const parsed = JSON.parse(chk.stdout) as { diagnostics?: AlangDiagnostic[] };
            for (const d of parsed.diagnostics ?? []) {
              issues.push({
                code: d.code ?? 'E_ALANG_CHECK',
                message: d.message ?? 'alang check failed',
                severity: 'error',
                path: 'alangSource',
                hint: d.fix_hint,
              });
            }
          } catch {
            issues.push({
              code: 'E_ALANG_CHECK',
              message: chk.stdout || chk.stderr || 'alang check failed',
              severity: 'error',
              path: 'alangSource',
            });
          }
        }

        // 2. Audit this hop's `.md` draft against the previous hop's `.alang` handoff forbids and epistemic leaks
        if (prevSrc !== '' && draftDoc !== '') {
          const audArgs = ['lens', prevPath];
          if (spec.world) audArgs.push('--world', spec.world);
          audArgs.push('--audit-doc', draftPath);
          const aud = await execAlangCli(alangBin, audArgs);
          if (aud.exitCode !== 0) {
            try {
              const parsed = JSON.parse(aud.stdout) as AlangWorldDocAuditReport;
              for (const v of parsed.violations ?? []) {
                issues.push({
                  code: v.code || 'E_DOC_AUDIT',
                  message: v.message || 'draft violated handoff contract',
                  severity: 'error',
                  path: 'markdownDoc',
                });
              }
            } catch {
              issues.push({
                code: 'E_DOC_AUDIT',
                message: aud.stdout || aud.stderr || 'draft audit failed',
                severity: 'error',
                path: 'markdownDoc',
              });
            }
          }
        }

        // 3. Cross-chapter / cross-shift world continuity check (guards against dropped threads, retcons, and blind_to leaks)
        if (prevSrc !== '' && !nextCompileFailed) {
          const evoArgs = ['lens', nextPath];
          if (spec.world) evoArgs.push('--world', spec.world);
          evoArgs.push('--evolve-from', prevPath);
          if (spec.humanAuthorized) evoArgs.push('--human-authorized');
          const evo = await execAlangCli(alangBin, evoArgs);
          if (evo.exitCode !== 0) {
            try {
              const parsed = JSON.parse(evo.stdout) as AlangWorldEvolutionReport;
              for (const v of parsed.violations ?? []) {
                issues.push({
                  code: v.code || 'E_WORLD_EVOLVE',
                  message: v.message || 'world evolution rejected',
                  severity: 'error',
                  path: 'alangSource',
                });
              }
            } catch {
              issues.push({
                code: 'E_WORLD_EVOLVE',
                message: evo.stdout || evo.stderr || 'world evolution failed',
                severity: 'error',
                path: 'alangSource',
              });
            }
          }
        }
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
      return { ok: issues.length === 0, issues };
    };
  }

  /** Performs meet-semilattice merge and redundant invariant elimination */
  async mergeMemory(
    otherPackOrSource: AlangRulePack | string,
    options?: { unit?: string },
  ): Promise<Record<string, unknown>> {
    return this.withLoadedSpec(async (specPathA) => {
      const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-merge-'));
      try {
        const specPathB = join(tempDir, 'other.alang');
        const contentB =
          otherPackOrSource instanceof AlangRulePack ? otherPackOrSource.source : otherPackOrSource;
        await writeFile(specPathB, contentB, 'utf8');
        const args = ['memory', 'merge', '--a', specPathA, '--b', specPathB];
        if (options?.unit) args.push('--unit', options.unit);
        const res = await execAlangCli(this.alangBinary, args);
        return JSON.parse(res.stdout) as Record<string, unknown>;
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
    });
  }

  /** Queries applicable crystallized memory units in O(1) for a given observation */
  async queryMemory(observation: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.withLoadedSpec(async (specPath) => {
      const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-mquery-'));
      try {
        const obsPath = join(tempDir, 'obs.json');
        await writeFile(obsPath, JSON.stringify(observation), 'utf8');
        const res = await execAlangCli(this.alangBinary, [
          'memory',
          'query',
          specPath,
          '--obs',
          obsPath,
        ]);
        return JSON.parse(res.stdout) as Record<string, unknown>;
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
    });
  }

  /** Runs bounded E-Graph congruence closure compression and MDL cross-unit primitive synthesis */
  async synthesizeMemory(): Promise<Record<string, unknown>> {
    return this.withLoadedSpec(async (specPath) => {
      const res = await execAlangCli(this.alangBinary, ['memory', 'synthesize', specPath]);
      return JSON.parse(res.stdout) as Record<string, unknown>;
    });
  }

  /** Exports constrained decoding grammars specialized to this spec (GBNF / Lark CFG / JSON Schema) */
  async exportConstrainedGrammar(
    format: 'gbnf' | 'lark' | 'json_schema' = 'gbnf',
  ): Promise<string> {
    return this.withLoadedSpec(async (specPath) => {
      const res = await execAlangCli(this.alangBinary, [
        'grammar',
        '--format',
        format,
        '--spec',
        specPath,
      ]);
      if (res.exitCode !== 0) {
        throw new AlangVerificationError(this.name, [], res.stderr || res.stdout);
      }
      return res.stdout;
    });
  }

  /** Calls the .alir typed-stack prefix automaton to check prefix validity and strictly typed allowed_tokens */
  static async completeAlirPrefix(
    prefix: string,
    alangBinary = 'alang',
  ): Promise<Record<string, unknown>> {
    const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-complete-'));
    try {
      const prefixPath = join(tempDir, 'partial.alir');
      await writeFile(prefixPath, prefix, 'utf8');
      const res = await execAlangCli(alangBinary, ['complete', '--prefix', `@${prefixPath}`]);
      return JSON.parse(res.stdout) as Record<string, unknown>;
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  }

  /** Executes rule / memory / transform / flow directly in the native Go register VM without an LLM (supports Ed25519 CapabilityToken) */
  async runNativeVM(options: {
    unit: string;
    input?: Record<string, unknown>;
    action?: string;
    ctx?: unknown;
    ruleInputs?: Record<string, unknown>;
    capabilityToken?: CapabilityToken;
    exitZero?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.withLoadedSpec(async (specPath) => {
      const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-vm-'));
      try {
        const args = ['run', specPath, '--unit', options.unit];
        if (options.exitZero) {
          args.push('--exit-zero');
        }
        if (options.input !== undefined) {
          const p = join(tempDir, 'input.json');
          await writeFile(p, JSON.stringify(options.input), 'utf8');
          args.push('--input', p);
        }
        if (options.action !== undefined) {
          args.push('--action', options.action);
        }
        if (options.ctx !== undefined) {
          const p = join(tempDir, 'ctx.json');
          await writeFile(p, JSON.stringify(options.ctx), 'utf8');
          args.push('--ctx', p);
        }
        if (options.ruleInputs !== undefined) {
          const p = join(tempDir, 'rule_inputs.json');
          await writeFile(p, JSON.stringify(options.ruleInputs), 'utf8');
          args.push('--rule-inputs', p);
        }
        if (options.capabilityToken !== undefined) {
          const p = join(tempDir, 'cap_token.json');
          await writeFile(p, JSON.stringify(options.capabilityToken), 'utf8');
          args.push('--token', p);
        }
        const res = await execAlangCli(this.alangBinary, args);
        return JSON.parse(res.stdout) as Record<string, unknown>;
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
    });
  }

  /** Generates a human-readable Markdown specification report (with Z3 example tables and Mermaid flowcharts) */
  async explain(options?: { z3?: boolean; strict?: boolean }): Promise<string> {
    const useZ3 = options?.z3 ?? true;
    const useStrict = options?.strict ?? true;
    return this.withLoadedSpec(async (specPath) => {
      const args = ['explain', specPath];
      if (useZ3) args.push('--z3');
      if (useStrict) args.push('--strict');
      const res = await execAlangCli(this.alangBinary, args);
      if (res.exitCode !== 0) {
        let diags: AlangDiagnostic[] = [];
        try {
          const parsed = JSON.parse(res.stdout) as { diagnostics?: AlangDiagnostic[] };
          diags = parsed.diagnostics ?? [];
        } catch {
          // ignore
        }
        throw new AlangVerificationError(this.name, diags, res.stderr || res.stdout);
      }
      return res.stdout;
    });
  }

  /** Invokes the compiled checker for a `(rule ...)` unit */
  checkRule(ruleName: string, input: Record<string, unknown>): { ok: boolean; errors: string[] } {
    const fn = this.mod[`check_${toEmittedUnitName(ruleName)}`] as AlangRuleChecker | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`Rule "${ruleName}" not found in A-Lang spec "${this.name}"`);
    }
    const res = fn(input);
    return res.ok ? { ok: true, errors: [] } : { ok: false, errors: res.errors };
  }

  /** Invokes the compiled invariant checker for a `(memory ...)` unit */
  checkMemory(memoryName: string, input: Record<string, unknown>): { ok: boolean; errors: string[] } {
    const fn = this.mod[`check_${toEmittedUnitName(memoryName)}`] as AlangRuleChecker | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`Memory "${memoryName}" not found in A-Lang spec "${this.name}"`);
    }
    const res = fn(input);
    return res.ok ? { ok: true, errors: [] } : { ok: false, errors: res.errors };
  }

  /** Invokes the compiled runner for a `(transform ...)` unit */
  runTransform(
    transformName: string,
    input: Record<string, unknown>,
  ): { ok: true; value: Record<string, unknown> } | { ok: false; errors: string[] } {
    const fn = this.mod[`transform_${toEmittedUnitName(transformName)}`] as AlangTransformRunner | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`Transform "${transformName}" not found in A-Lang spec "${this.name}"`);
    }
    return fn(input);
  }

  /** Creates the initial state machine context for a `(flow ...)` unit */
  createFlow<TCtx = unknown>(flowName: string): TCtx {
    const fn = this.mod[`create_${toEmittedUnitName(flowName)}`] as (() => TCtx) | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`Flow "${flowName}" not found in A-Lang spec "${this.name}"`);
    }
    return fn();
  }

  /** Advances the state machine for a `(flow ...)` unit */
  stepFlow<TCtx = unknown>(
    flowName: string,
    ctx: TCtx,
    action: string,
    ruleInputs?: Record<string, unknown>,
    options?: AlangFlowStepOptions,
  ): { ok: true; ctx: TCtx; effects: string[] } | { ok: false; error: string; ruleErrors?: string[] } {
    const fn = this.mod[`step_${toEmittedUnitName(flowName)}`] as
      | ((c: TCtx, a: string, r?: Record<string, unknown>, o?: AlangFlowStepOptions) =>
          | { ok: true; ctx: TCtx; effects: string[] }
          | { ok: false; error: string; ruleErrors?: string[] })
      | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`Flow "${flowName}" not found in A-Lang spec "${this.name}"`);
    }
    return fn(ctx, action, ruleInputs, options);
  }

  /** Wraps a single `.alang` rule as a deterministic StateValidator for StateKernel */
  createRuleValidator<TState>(
    ruleName: string,
    extractor: (ctx: {
      before: TState;
      after: TState;
      params: Record<string, unknown>;
      actor: ActorContext;
    }) => Record<string, unknown>,
  ): StateValidator<TState> {
    return (ctx): ValidationReport => {
      const res = this.checkRule(ruleName, extractor(ctx));
      if (res.ok) {
        return { ok: true, issues: [] };
      }
      const issues: ValidationIssue[] = res.errors.map((errCode) => ({
        code: `ALANG:${ruleName}:${errCode}`,
        message: `Violated A-Lang spec (${this.name}/${ruleName}): ${errCode}`,
        severity: 'error',
      }));
      return { ok: false, issues };
    };
  }

  /** Wraps a single `.alang` memory unit as a deterministic StateValidator for StateKernel */
  createMemoryValidator<TState>(
    memoryName: string,
    extractor: (ctx: {
      before: TState;
      after: TState;
      params: Record<string, unknown>;
      actor: ActorContext;
    }) => Record<string, unknown>,
  ): StateValidator<TState> {
    return (ctx): ValidationReport => {
      const res = this.checkMemory(memoryName, extractor(ctx));
      if (res.ok) {
        return { ok: true, issues: [] };
      }
      const issues: ValidationIssue[] = res.errors.map((errCode) => ({
        code: `ALANG_MEMORY:${memoryName}:${errCode}`,
        message: `Violated A-Lang crystallized memory (${this.name}/${memoryName}): ${errCode}`,
        severity: 'error',
      }));
      return { ok: false, issues };
    };
  }

  /** Returns normalized spec source for layered contract digesting (ignores pure world narrative changes to avoid probation cascades) */
  getContractDigestSource(): string {
    return extractContractSourceWithoutWorld(this.source);
  }

  /** Checks either a rule or memory unit (prefers rule, falls back to memory to avoid duplicating rules) */
  checkRuleOrMemory(
    unitName: string,
    input: Record<string, unknown>,
  ): { ok: boolean; errors: string[] } {
    if (this.catalog.rules.includes(unitName)) {
      return this.checkRule(unitName, input);
    }
    if (this.catalog.memories.includes(unitName)) {
      return this.checkMemory(unitName, input);
    }
    return this.checkRule(unitName, input);
  }

  /** Applies an `.alang` rule or memory unit across an array collection in state */
  createListRuleValidator<TState, TItem>(
    ruleName: string,
    itemsExtractor: (ctx: {
      before: TState;
      after: TState;
      params: Record<string, unknown>;
      actor: ActorContext;
    }) => TItem[],
    itemMapper: (item: TItem, index: number) => {
      path?: string;
      input: Record<string, unknown>;
    },
  ): StateValidator<TState> {
    const isMemoryOnly =
      !this.catalog.rules.includes(ruleName) && this.catalog.memories.includes(ruleName);
    const codePrefix = isMemoryOnly ? 'ALANG_MEMORY' : 'ALANG';
    return (ctx): ValidationReport => {
      const items = itemsExtractor(ctx);
      const issues: ValidationIssue[] = [];
      for (let i = 0; i < items.length; i += 1) {
        const mapped = itemMapper(items[i], i);
        const res = this.checkRuleOrMemory(ruleName, mapped.input);
        if (!res.ok) {
          for (const errCode of res.errors) {
            issues.push({
              code: `${codePrefix}:${ruleName}:${errCode}`,
              message: `Item ${mapped.path ?? `#${i}`} violated A-Lang spec (${ruleName}): ${errCode}`,
              severity: 'error',
              path: mapped.path,
            });
          }
        }
      }
      return { ok: issues.length === 0, issues };
    };
  }

  /** Cleans up temporary build directory */
  async dispose(): Promise<void> {
    if (this.tempDirToClean) {
      await rm(this.tempDirToClean, {
        recursive: true,
        force: true,
        maxRetries: 10,
        retryDelay: 50,
      });
    }
  }
}

export interface CASCommitReceipt {
  ok: boolean;
  object_hash?: string;
  module?: string;
  audit_index?: number;
  merkle_root?: string;
  evolution_reports?: AlangMemoryEvolutionReport[];
  error_code?: string;
  message?: string;
}

export interface CASStatusReport {
  store_dir?: string;
  integrity_ok: boolean;
  merkle_root: string;
  tree_size: number;
  memories?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface CASRejectedEvent {
  timestamp_unix_micro: number;
  module?: string;
  unit?: string;
  author?: string;
  error_code: string;
  classification?: string;
  message: string;
}

export interface CASInvariantDiff {
  code: string;
  change: 'ADDED' | 'REMOVED' | 'TIGHTENED' | 'RELAXED' | 'MODIFIED' | string;
  old_expr?: string;
  new_expr?: string;
  note?: string;
}

export interface CASHistoryEntry {
  audit_index: number;
  timestamp_unix_micro: number;
  module: string;
  unit: string;
  epoch: number;
  object_hash: string;
  author: string;
  evolution_status: string;
  changes?: CASInvariantDiff[];
}

export interface CASHistoryReport {
  ok: boolean;
  store_dir: string;
  unit_filter?: string;
  entries: CASHistoryEntry[];
  rejected_events?: CASRejectedEvent[];
}

/**
 * Persistent CAS Merkle-DAG and RFC-6962 transparency audit store client (four-brain crystallized memory ledger):
 * supports millisecond compact wakeup (compactStatus / status), cross-epoch diffs and rejection logs (history),
 * human public-key pinning (initHumanTrust), Z3 + World evolution-gated atomic commits (commit), and inclusion proof verification (audit / verifyProof).
 */
export class AlangCASClient {
  readonly storeDir: string;
  private readonly alangBinary: string;

  constructor(storeDir = '.alang-cas', alangBinary = 'alang') {
    this.storeDir = resolve(storeDir);
    this.alangBinary = alangBinary;
  }

  async status(): Promise<CASStatusReport> {
    const res = await execAlangCli(this.alangBinary, ['cas', 'status', '--store', this.storeDir]);
    return JSON.parse(res.stdout) as CASStatusReport;
  }

  /** Ultra-compact low-token wakeup output (active @mem and @world summaries, smaller than Markdown tables) */
  async compactStatus(): Promise<string> {
    const res = await execAlangCli(this.alangBinary, [
      'cas',
      'status',
      '--store',
      this.storeDir,
      '--compact',
    ]);
    if (res.exitCode !== 0) {
      throw new Error(`alang cas status --compact failed: ${res.stderr || res.stdout}`);
    }
    return res.stdout.trim();
  }

  /** Queries cross-epoch memory change diffs and complete audit/rejected.jsonl rejection logs */
  async history(options?: { unit?: string }): Promise<CASHistoryReport> {
    const args = ['cas', 'history', '--store', this.storeDir];
    if (options?.unit) args.push('--unit', options.unit);
    const res = await execAlangCli(this.alangBinary, args);
    return JSON.parse(res.stdout) as CASHistoryReport;
  }

  /** Queries compact text summary of cross-epoch diffs and rejected attempts */
  async compactHistory(options?: { unit?: string }): Promise<string> {
    const args = ['cas', 'history', '--store', this.storeDir, '--compact'];
    if (options?.unit) args.push('--unit', options.unit);
    const res = await execAlangCli(this.alangBinary, args);
    if (res.exitCode !== 0) {
      throw new Error(`alang cas history --compact failed: ${res.stderr || res.stdout}`);
    }
    return res.stdout.trim();
  }

  /** Pins a human authorization Ed25519 public key to .alang-cas/trust/human.pub (relaxations require a CapabilityToken once pinned) */
  async initHumanTrust(pubKeyHex: string): Promise<{
    ok: boolean;
    store_dir: string;
    pinned_human_pub: string;
  }> {
    const res = await execAlangCli(this.alangBinary, [
      'cas',
      'init-trust',
      '--store',
      this.storeDir,
      '--pub',
      pubKeyHex,
    ]);
    return JSON.parse(res.stdout) as { ok: boolean; store_dir: string; pinned_human_pub: string };
  }

  async commit(
    specPathOrPack: string | AlangRulePack,
    options?: {
      author?: string;
      humanAuthorized?: boolean;
      privKeyHex?: string;
      capabilityToken?: CapabilityToken;
    },
  ): Promise<CASCommitReceipt> {
    if (specPathOrPack instanceof AlangRulePack) {
      return specPathOrPack.withLoadedSpec((specPath) => this.commitFile(specPath, options));
    }
    return this.commitFile(resolve(specPathOrPack), options);
  }

  private async commitFile(
    specPath: string,
    options?: {
      author?: string;
      humanAuthorized?: boolean;
      privKeyHex?: string;
      capabilityToken?: CapabilityToken;
    },
  ): Promise<CASCommitReceipt> {
    let tempDir: string | undefined;
    try {
      const args = ['cas', 'commit', '--store', this.storeDir, '--file', specPath];
      if (options?.author) args.push('--author', options.author);
      if (options?.humanAuthorized) args.push('--human-authorized');
      if (options?.privKeyHex) args.push('--priv', options.privKeyHex);
      if (options?.capabilityToken) {
        tempDir = await mkdtemp(join(tmpdir(), 'state-loop-cas-commit-'));
        const capPath = join(tempDir, 'cap_token.json');
        await writeFile(capPath, JSON.stringify(options.capabilityToken), 'utf8');
        args.push('--cap-token', `@${capPath}`);
      }

      const res = await execAlangCli(this.alangBinary, args);
      const parsed = JSON.parse(res.stdout) as CASCommitReceipt & { receipt?: CASCommitReceipt };
      if (parsed.receipt && typeof parsed.receipt.ok === 'boolean') {
        return parsed.receipt;
      }
      return parsed;
    } finally {
      if (tempDir) {
        await rm(tempDir, { recursive: true, force: true });
      }
    }
  }

  async audit(index?: number): Promise<Record<string, unknown>> {
    const args = ['cas', 'audit', '--store', this.storeDir];
    if (typeof index === 'number') {
      args.push('--index', String(index));
    }
    const res = await execAlangCli(this.alangBinary, args);
    return JSON.parse(res.stdout) as Record<string, unknown>;
  }

  async verifyProof(proof: unknown): Promise<{ ok: boolean; [key: string]: unknown }> {
    const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-cas-proof-'));
    try {
      const proofPath = join(tempDir, 'proof.json');
      await writeFile(proofPath, JSON.stringify(proof), 'utf8');
      const res = await execAlangCli(this.alangBinary, ['cas', 'verify-proof', '--proof', proofPath]);
      return JSON.parse(res.stdout) as { ok: boolean; [key: string]: unknown };
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  }

  static resolveRelativeSpecDir(filePath: string): string {
    return dirname(resolve(filePath));
  }
}
