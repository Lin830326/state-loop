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

/** A-Lang 規格未通過 Z3 或 Farkas 證明驗證時拋出的結構化錯誤 */
export class AlangVerificationError extends Error {
  readonly code = 'ALANG_VERIFICATION_FAILED';
  readonly diagnostics: AlangDiagnostic[];

  constructor(fileOrName: string, diagnostics: AlangDiagnostic[], rawOutput?: string) {
    const summary =
      diagnostics.length > 0
        ? diagnostics.map((d) => `${d.code ?? 'ERR'}: ${d.message ?? ''}`).join('; ')
        : rawOutput ?? '未知編譯錯誤';
    super(`A-Lang 規格 "${fileOrName}" 驗證失敗：${summary}`);
    this.name = 'AlangVerificationError';
    this.diagnostics = diagnostics;
  }
}

export interface CompileAlangOptions {
  /** 自訂 alang 執行檔名稱或路徑，預設為 PATH 中的 "alang" */
  alangBinary?: string;
  /** 指定產出檔案目錄（若省略則自動使用系統暫存目錄） */
  outDir?: string;
  /** 顯式指定規格包名稱（未設時 compileFromFile 會優先採用檔案內之 (module "...") 名稱，其次才退回檔名） */
  name?: string;
  /** 供 compileFromSource 解析相對路徑 (import "...") 的基準目錄 */
  baseDir?: string;
  /** 模擬或強制測試 Z3 不可用情境（供 loadWithFarkasFallback 容災驗證） */
  simulateZ3Unavailable?: boolean;
  /** loadWithFarkasFallback 釘選的可信 ProofCertificate 簽章公鑰清單（64-hex）；未提供時改讀環境變數 SL_ALANG_TRUSTED_CERT_PUBKEYS */
  trustedPublicKeys?: string[];
  /** 是否強制 ProofCertificate 必須攜帶 Ed25519 簽章（loadWithFarkasFallback 預設為 true） */
  requireSignature?: boolean;
}

/** 可攜式零 Z3 信任證明憑證（對齊 A-Lang Ω proof_cert.go） */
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

/** flow 閘門的主體檢查；只能由可信宿主填入，不可取自 agent 提供的參數 */
export interface AlangFlowStepOptions {
  /** 目前操作主體類別（未提供時視為 agent） */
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

/** 支援的最低 alang 版本（全專案唯一定義處） */
export const MIN_ALANG_VERSION = '2.4.1';

export class AlangVersionError extends Error {
  readonly code = 'E_ALANG_VERSION_UNSUPPORTED';

  constructor(alangBin: string, reported: string) {
    super(
      `E_ALANG_VERSION_UNSUPPORTED: State-Loop 需要 alang >= ${MIN_ALANG_VERSION}，` +
        `但 "${alangBin} --version" 回報 "${reported}"。請升級 alang，或以 alangBinary 指定新版執行檔。`,
    );
    this.name = 'AlangVersionError';
  }
}

const checkedAlangBinaries = new Map<string, Promise<void>>();

/** 每個執行檔只查一次版本；失敗不快取，升級後可直接重試 */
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

// ---------- 輕量 S-Expression 解析器（萃取頂層單元與 Flow 閘門主體映射） ----------

type SExprNode = string | SExprNode[];

/** 剝除 Windows PowerShell UTF-8 檔案常見之前置 BOM（對齊 alang 2.2.1 parser.go 補丁） */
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
 * 萃取 `(world ...)` 內的安全紅線契約子句：
 * 剝除純敘事進度（`epoch`、`parent_hash`（舊寫法 `parent`）、`thread`，以及 `handoff` 內的 `target`/`goal`/`must_advance`），
 * 完整保留 `entity`、`fact`、`lens`、`forbid`、`forbid_leak`、`must_keep` 等安全紅線，
 * 讓正常推進章節/伏筆不誤觸 probation，同時刪改視角盲區或禁令仍會改變契約雜湊。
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
 * 分層雜湊正規化：剝除 `(module ...)` 標頭與 `(world ...)` 中的純敘事進度子句，
 * 保留所有數值規則／記憶與 `world` 內的安全紅線（`lens`、`forbid`、`forbid_leak`、`must_keep` 等）。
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
        message: 'module 名稱包含非法換行或控制字元，拒絕編譯載入',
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
      { code: 'E_UNSAFE_EMIT_PATH', message: `產出路徑 ${resolvedOut} 超出安全暫存目錄` },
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
        message: '編譯產出檔頭出現未預期之非註解語句，拒絕於主程序匯入執行',
      },
    ]);
  }
}

/**
 * 載入當下的規格內容：主檔加上所有匯入檔（鍵為絕對路徑）。
 * 之後的比對、提交與子指令一律用這一份，磁碟上的檔案事後被改也不影響。
 */
interface SpecSnapshot {
  mainPath: string;
  files: Map<string, Buffer>;
}

/** 可存檔的規格內容：主檔與所有匯入檔，路徑相對於呼叫端指定的目錄，一律用 `/` */
export interface AlangSpecContent {
  main: string;
  /** 不是 UTF-8 的檔案（例如 `.albc`）改存 base64 */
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

/** 匯入指向的絕對路徑；A-Lang 禁止的寫法（絕對路徑、磁碟機、UNC）回 undefined */
function resolveImportPath(fromFile: string, quotedPath: SExprNode): string | undefined {
  const target = unquoteAtom(quotedPath);
  if (!target || isAbsolute(target) || /^[\\/]|^[a-zA-Z]:|\0/.test(target)) return undefined;
  return resolve(dirname(fromFile), target);
}

function parseSpecBytes(bytes: Buffer): SExprNode[] {
  return parseSExpressions(stripUtf8Bom(bytes.toString('utf8')));
}

/** `.alang` 的 `(import "…")` 與 `.alir` 的 `IMPORT "…"` 都算 */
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
  // Map 走訪時會接著走到新加入的項目，所以匯入檔的匯入也會讀到
  for (const [file, bytes] of files) {
    for (const target of listImportPaths(file, bytes)) {
      if (files.has(target)) continue;
      // 讀不到就略過：路徑是否合法、檔案是否存在由 alang build 判定
      const content = await readFile(target).catch(() => undefined);
      if (content) files.set(target, content);
    }
  }
  return { mainPath, files };
}

/** 規格內容的指紋：與主檔放在哪個目錄、叫什麼名字無關 */
function specSnapshotDigest(snapshot: SpecSnapshot): string {
  const base = dirname(snapshot.mainPath);
  const hash = createHash('sha256');
  for (const [file, bytes] of snapshot.files) {
    const label = file === snapshot.mainPath ? '' : relative(base, file);
    hash.update(`${label}\0${bytes.length}\0`).update(bytes);
  }
  return hash.digest('hex');
}

/** 把快照寫進暫存目錄（保留相對位置）供 alang 子指令讀取，用完即刪 */
async function withSnapshotOnDisk<T>(
  snapshot: SpecSnapshot,
  fn: (specPath: string) => Promise<T>,
): Promise<T> {
  let root = dirname(snapshot.mainPath);
  const paths = [...snapshot.files.keys()];
  while (paths.some((file) => /^\.\.([\\/]|$)/.test(relative(root, file)))) root = dirname(root);
  const tempDir = await mkdtemp(join(tmpdir(), 'state-loop-spec-'));
  try {
    // alang 以此標記認定專案根目錄，匯入 "../" 才找得到同一份快照裡的檔案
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

/** 單元名稱在編譯產物裡的寫法：命名空間 `shared.cap_guard` → `shared__cap_guard` */
function toEmittedUnitName(unitName: string): string {
  return unitName.replaceAll('.', '__');
}

/** 取出 `(import "./x.alang" ... (as shared))` 的命名空間；沒有就回 undefined */
function importNamespace(form: SExprNode[]): string | undefined {
  const clause = form.find((c): c is SExprNode[] => Array.isArray(c) && c[0] === 'as');
  return typeof clause?.[1] === 'string' ? clause[1] : undefined;
}

function mapAtoms(node: SExprNode, fn: (atom: string) => string): SExprNode {
  return typeof node === 'string' ? fn(node) : node.map((child) => mapAtoms(child, fn));
}

/** 被匯入檔的型別與單元改掛到命名空間底下：`Quota` → `shared__Quota` */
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
      // 同一檔可掛在不同命名空間下各展開一次，但不可繞回自己的上層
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

/** 將指定 `(rule <unit> ...)` 與同模組 `(type ...)` 投影為等價 `(memory ...)` 以供 Z3 四態反放寬證明 */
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

/** 新版規格：規則包用它載入當下的內容，純文字則寫成暫存檔 */
async function withNextSpec<T>(
  next: AlangRulePack | string,
  fn: (specPath: string) => Promise<T>,
): Promise<T> {
  if (next instanceof AlangRulePack) return next.withLoadedSpec(fn);
  const mainPath = resolve('next.alang');
  return withSnapshotOnDisk({ mainPath, files: new Map([[mainPath, Buffer.from(next, 'utf8')]]) }, fn);
}

/**
 * A-Lang Ω v2.2.0 一等公民規則與認知記憶掛載器（AlangRulePack）。
 * 完整支援：
 *   - `rule` / `memory` / `transform` / `flow` / `protocol` / `world` 與跨檔 SHA-256 釘選 `(import ...)`
 *   - Z3 `--strict` 證明與 Level-2 零 Z3 信任 Farkas 證明憑證容災降級載入
 *   - 4 態結晶記憶演化（`evolveMemory`）、半格合併（`mergeMemory`）、E-Graph 壓縮合成（`synthesizeMemory`）
 *   - Tier-0 二進位編譯（`.wasm` / `.albc`）、受約束解碼文法匯出（GBNF / Lark / JSON Schema）與原生 VM 執行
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

  /** 從磁碟 `.alang` / `.alir` / `.albc` 規格檔案驗證、編譯並載入 */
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

  /** 從純文字 `.alang` 規格字串驗證、編譯並載入（支援透過 options.baseDir 解析相對 import） */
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

  /** 讀出規格檔與所有匯入檔目前的內容，不編譯 */
  static async readSpecContent(specPath: string, baseDir: string): Promise<AlangSpecContent> {
    return toSpecContent(await readSpecSnapshot(resolve(specPath)), resolve(baseDir));
  }

  /** 從存下來的規格內容驗證、編譯並載入；不讀磁碟上的原檔 */
  static async compileFromContent(
    name: string,
    content: AlangSpecContent,
    options: Omit<CompileAlangOptions, 'name' | 'outDir'> & { baseDir: string },
  ): Promise<AlangRulePack> {
    const snapshot = fromSpecContent(content, resolve(options.baseDir));
    const main = snapshot.files.get(snapshot.mainPath);
    if (!main) throw new Error(`規格內容缺少主檔 "${content.main}"`);
    return withSnapshotOnDisk(snapshot, (specPath) =>
      AlangRulePack.compileInternal(name, specPath, stripUtf8Bom(main.toString('utf8')), options, false, true, snapshot),
    );
  }

  /**
   * Level-2 零 Z3 信任容災降級載入器（Farkas Proof-Carrying Code Fallback）：
   *   1. 優先嘗試標準 `alang build --z3 --strict`
   *   2. 若 Z3 不可用（或 `simulateZ3Unavailable: true`），立刻切換至零 Z3 Farkas 對偶證明驗簽（`alang cert verify`）
   *   3. 偽造或過期憑證將當場拋出含 `E_INVALID_FARKAS_PROOF` 之 AlangVerificationError；驗簽通過後零停機載入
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
            '零 Z3 容災降級必須提供 trustedPublicKeys（或環境變數 SL_ALANG_TRUSTED_CERT_PUBKEYS），拒絕接受未釘選來源之證明憑證',
        },
      ]);
    }

    // 零 Z3 容災路徑：先獨立驗證 Farkas 證明憑證（強制 Ed25519 簽章、釘選公鑰與完整義務覆蓋）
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
          message: r.error ?? 'Farkas 證明憑證驗證失敗',
        }));
      throw new AlangVerificationError(
        name,
        diags.length > 0
          ? diags
          : [{ code: 'E_INVALID_PROOF_CERTIFICATE', message: '零 Z3 Farkas 憑證驗證未通過' }],
      );
    }

    // 憑證數學驗簽通過後，以不帶 --z3 的確定性轉譯完成零停機熱載入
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
              error: res.stderr || res.stdout || 'cert verify 執行失敗',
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
    /** 內容取自存檔時，保留原本的路徑，而不是編譯用的暫存路徑 */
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

    // 編譯期間檔案若被改過，產物與留下的內容就不是同一份，拒絕載入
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
          message: '規格檔在載入期間被修改，請確認內容後重新載入',
        },
      ]);
    }

    const emittedTs = await readFile(outPath, 'utf8');
    assertSafeEmittedTypeScriptBeforeImport(name, outPath, workDir, emittedTs);
    // Node 以網址快取模組：同一個 outDir 重新載入時要帶指紋，否則拿到的是舊規則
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

  /** 取出載入當下的規格內容（含匯入檔），供存檔後用 compileFromContent() 重新載入 */
  getLoadedSpec(baseDir: string): AlangSpecContent {
    return toSpecContent(this.snapshot, resolve(baseDir));
  }

  /** 以載入當下的規格內容（含匯入檔）執行 alang 子指令；不讀磁碟上可能已被改過的原檔 */
  withLoadedSpec<T>(fn: (specPath: string) => Promise<T>): Promise<T> {
    return withSnapshotOnDisk(this.snapshot, fn);
  }

  /** 取得指定 flow 宣告的閘門主體綁定表（human / verifier / agent / any） */
  getFlowGatePrincipals(flowName: string): Record<string, PrincipalKind> {
    return { ...(this.flowGatePrincipals.get(flowName) ?? {}) };
  }

  /** 取得指定 flow 在特定 (fromState, action) 轉移邊上所跨越的閘門清單 */
  getFlowEdgePassedGates(flowName: string, fromState: string, action: string): string[] {
    const edges = this.flowEdges.get(flowName) ?? [];
    const matched = edges.find((e) => e.from === fromState && e.action === action);
    return matched ? [...matched.passes] : [];
  }

  /** 取得載入時的規格檔案路徑；檔案內容可能已被改過，要讀規格請用 `source` 或 `withLoadedSpec()` */
  getSpecPath(): string {
    return this.specPath;
  }

  /** 取得正規化 ALIR 模組雜湊（64-hex，與 CapabilityToken.spec_hash 對應） */
  async getModuleHash(): Promise<string> {
    if (this.cachedModuleHash) return this.cachedModuleHash;
    const { canonicalHash } = await this.compileALBC();
    this.cachedModuleHash = canonicalHash;
    return canonicalHash;
  }

  /** 編譯為三態同構 ALBC（44-byte header + SHA-256 + 16-byte SSA 節點二進位） */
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

  /** 編譯純數值／定點單元為零依賴 W3C WebAssembly MVP（.wasm）二進位 */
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
        // alang 2.4.1 的 --strict 會把「非數值單元不匯出 wasm」警告當失敗：
        // 嚴格證明交給 check，build 只容許這一種警告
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

  /** 簽發攜帶 Farkas 引理代數 UNSAT 對偶證明與 Ed25519 簽章之零 Z3 信任憑證 */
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

  /** 零 Z3 獨立重驗 ProofCertificate（含 Farkas 對偶乘子與 Ed25519 簽章） */
  async verifyCertificates(certs: AlangProofCertificate[]): Promise<AlangCertVerifyResult> {
    return this.withLoadedSpec(async (specPath) =>
      AlangRulePack.verifyCertificatesForFile(specPath, certs, this.alangBinary),
    );
  }

  /** 執行 Z3 4 態結晶記憶演化檢核（SELF_UNSAT / EQUIVALENT / STRICT_TIGHTENING / CONTROLLED_RELAXATION） */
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

  /** 取得精簡的 A-Lang 語法說明與最小可通過範例（供內嵌 Planner 與盲測風洞即時查閱） */
  static async guide(topic = 'all', alangBinary = 'alang'): Promise<string> {
    const res = await execAlangCli(alangBinary, ['guide', topic]);
    if (res.exitCode !== 0) {
      throw new Error(`alang guide ${topic} 失敗：${res.stderr || res.stdout}`);
    }
    return res.stdout.trim();
  }

  /** 呼叫 A2A 多方協商求解器（支援 --known 代入私密參數與 --priority 字典序多目標） */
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

  /** 輸出非數值 `(world ...)` 的極簡 AI 喚醒導航卡（視角盲區 / 伏筆期限 / 交接禁令） */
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
   * 掃描 `.md` 草稿是否觸犯 `(world ...)` 的交接禁令（forbid）或視角穿幫（forbid_leak）。
   * 支援 alang 2.2.1 否定語境感知稽核（重申禁令如「不可…」不誤報，但 `forbid_leak` 維持嚴格阻斷）。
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
   * 針對同名 `(rule ...)` 進行 Z3 四態演化驗證（投影為等價 `memory` 呼叫 `alang memory evolve`），
   * 封堵「`memory` 不變卻偷放寬 `(rule ...)`」的雙頭馬車繞過（S5）。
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
      // 是規則卻展不開（例如 .alir 檔）：內容完全相同才放行，否則無從證明沒有放寬
      if (specSnapshotDigest(this.snapshot) === specSnapshotDigest(nextPack.snapshot)) {
        return { ok: true, unit: options.unit, classification: 'EQUIVALENT' };
      }
      return {
        ok: false,
        unit: options.unit,
        error_code: 'E_RULE_EVOLUTION_DENIED',
        message: '無法比對新舊規則，只支援 .alang 原文',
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

  /** 檢查相鄰兩代 `(world ...)` 的語意連續性（防伏筆遺忘、屬性吃書、blind_to 洩漏） */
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
   * 建立 StateKernel 原生非數值世界與跨棒交接驗證器：
   * 一次執行 `alang check --z3 --strict`（含伏筆期限與混合數值規則）、
   * `alang lens --audit-doc`（掃描 `.md` 草稿防吃書與視角穿幫）與
   * `alang lens --evolve-from`（檢查跨代世界狀態連續性）。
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

        // 1. 嚴格靜態＋Z3 檢查（同時覆蓋混合 memory/rule 與 world 語意約束）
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

        // 2. 檢查本棒 `.md` 草稿是否觸犯上一棒 `.alang` 交接禁令或視角穿幫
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

        // 3. 跨章／跨班次世界狀態連續性檢查（防伏筆憑空消失、屬性吃書、blind_to 洩漏）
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

  /** 執行交集半格合併（Meet-Semilattice Merge）與冗餘不變量消去 */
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

  /** 依觀測條件 O(1) 查詢適用之結晶記憶單元 */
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

  /** 執行有界 E-Graph 同餘閉包壓縮與 MDL 跨單元原語合成 */
  async synthesizeMemory(): Promise<Record<string, unknown>> {
    return this.withLoadedSpec(async (specPath) => {
      const res = await execAlangCli(this.alangBinary, ['memory', 'synthesize', specPath]);
      return JSON.parse(res.stdout) as Record<string, unknown>;
    });
  }

  /** 匯出依本規格特化之受約束解碼文法（GBNF / Lark CFG / JSON Schema） */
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

  /** 呼叫 .alir 型別堆疊前綴自動機，取得部分前綴之合法性與嚴格型別過濾的 allowed_tokens */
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

  /** 直接呼叫原生 Go 暫存器 VM 零 LLM 執行 rule / memory / transform / flow（支援 Ed25519 CapabilityToken） */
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

  /** 產出人類可讀的繁體中文 Markdown 規格驗收說明書（含 Z3 實例對照表與 Mermaid 流程圖） */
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

  /** 呼叫指定 `(rule ...)` 的驗證函式 */
  checkRule(ruleName: string, input: Record<string, unknown>): { ok: boolean; errors: string[] } {
    const fn = this.mod[`check_${toEmittedUnitName(ruleName)}`] as AlangRuleChecker | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 rule "${ruleName}"`);
    }
    const res = fn(input);
    return res.ok ? { ok: true, errors: [] } : { ok: false, errors: res.errors };
  }

  /** 呼叫指定 `(memory ...)` 的結晶不變量驗證函式 */
  checkMemory(memoryName: string, input: Record<string, unknown>): { ok: boolean; errors: string[] } {
    const fn = this.mod[`check_${toEmittedUnitName(memoryName)}`] as AlangRuleChecker | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 memory "${memoryName}"`);
    }
    const res = fn(input);
    return res.ok ? { ok: true, errors: [] } : { ok: false, errors: res.errors };
  }

  /** 呼叫指定 `(transform ...)` 的轉換驗證函式 */
  runTransform(
    transformName: string,
    input: Record<string, unknown>,
  ): { ok: true; value: Record<string, unknown> } | { ok: false; errors: string[] } {
    const fn = this.mod[`transform_${toEmittedUnitName(transformName)}`] as AlangTransformRunner | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 transform "${transformName}"`);
    }
    return fn(input);
  }

  /** 建立指定 `(flow ...)` 的狀態機初始上下文 */
  createFlow<TCtx = unknown>(flowName: string): TCtx {
    const fn = this.mod[`create_${toEmittedUnitName(flowName)}`] as (() => TCtx) | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 flow "${flowName}"`);
    }
    return fn();
  }

  /** 推進指定 `(flow ...)` 的狀態機 */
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
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 flow "${flowName}"`);
    }
    return fn(ctx, action, ruleInputs, options);
  }

  /** 將單一 `.alang` rule 轉成 StateKernel 可直接掛載的確定性驗證器 */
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
        message: `違反 A-Lang 規格 (${this.name}/${ruleName})：${errCode}`,
        severity: 'error',
      }));
      return { ok: false, issues };
    };
  }

  /** 將單一 `.alang` memory 轉成 StateKernel 可直接掛載的結晶記憶不變量驗證器 */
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
        message: `違反 A-Lang 結晶記憶 (${this.name}/${memoryName})：${errCode}`,
        severity: 'error',
      }));
      return { ok: false, issues };
    };
  }

  /** 取得分層契約雜湊用之正規化規格字串（忽略純 world 敘事變動，避免 probation 雪崩） */
  getContractDigestSource(): string {
    return extractContractSourceWithoutWorld(this.source);
  }

  /** 執行 rule 或 memory 檢核（優先查 rule，其次查 memory，避免雙寫規則） */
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

  /** 將 `.alang` rule 或 memory 批次套用到狀態內的陣列集合 */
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
              message: `項目 ${mapped.path ?? `#${i}`} 違反 A-Lang 規格 (${ruleName})：${errCode}`,
              severity: 'error',
              path: mapped.path,
            });
          }
        }
      }
      return { ok: issues.length === 0, issues };
    };
  }

  /** 清理編譯產生的暫存目錄 */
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
 * 持久化 CAS Merkle-DAG 與 RFC-6962 透明稽核儲存庫客戶端（四腦區小腦結晶帳本）：
 * 支援毫秒級精簡喚醒（compactStatus / status）、跨 Epoch 差異與被拒嘗試稽核（history）、
 * 人類公鑰釘選（initHumanTrust）、受 Z3 與 World 演化把關的原子落盤（commit）與獨立包含證明驗證（audit / verifyProof）。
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

  /** 極簡低 Token 喚醒輸出（含現役 @mem 與 @world 摘要，體積比 Markdown 表更小） */
  async compactStatus(): Promise<string> {
    const res = await execAlangCli(this.alangBinary, [
      'cas',
      'status',
      '--store',
      this.storeDir,
      '--compact',
    ]);
    if (res.exitCode !== 0) {
      throw new Error(`alang cas status --compact 失敗：${res.stderr || res.stdout}`);
    }
    return res.stdout.trim();
  }

  /** 查詢跨 Epoch 記憶變更差異與 audit/rejected.jsonl 完整被拒嘗試紀錄 */
  async history(options?: { unit?: string }): Promise<CASHistoryReport> {
    const args = ['cas', 'history', '--store', this.storeDir];
    if (options?.unit) args.push('--unit', options.unit);
    const res = await execAlangCli(this.alangBinary, args);
    return JSON.parse(res.stdout) as CASHistoryReport;
  }

  /** 查詢精簡文字版跨 Epoch 差異與被拒嘗試摘要 */
  async compactHistory(options?: { unit?: string }): Promise<string> {
    const args = ['cas', 'history', '--store', this.storeDir, '--compact'];
    if (options?.unit) args.push('--unit', options.unit);
    const res = await execAlangCli(this.alangBinary, args);
    if (res.exitCode !== 0) {
      throw new Error(`alang cas history --compact 失敗：${res.stderr || res.stdout}`);
    }
    return res.stdout.trim();
  }

  /** 釘選人類授權 Ed25519 公鑰至 .alang-cas/trust/human.pub（啟用後放寬必驗 CapabilityToken） */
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
