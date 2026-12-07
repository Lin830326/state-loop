import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ActorContext, ValidationIssue, ValidationReport } from '../core/types.ts';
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

/** A-Lang 規格未通過 Z3 驗證時拋出的結構化錯誤 */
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
}

/**
 * A-Lang 一等公民規則掛載器（AlangRulePack）。
 * 讓每個內嵌軟體用各自專屬的 `.al` 規格定義業務規則、資料轉換或審批流：
 *   1. 載入時即透過 `alang build --z3 --strict` 完成形式化驗證（有矛盾/死規則/繞過就當場拒絕）
 *   2. 轉譯成零依賴 TypeScript 並直接掛入 StateKernel 的安全校驗邊界
 *   3. 同時把 `.al` 原始規格攤開給活在軟體裡的 Agent 閱讀，不需靠猜測 API
 */
export class AlangRulePack {
  readonly name: string;
  readonly source: string;
  readonly proofs: unknown[];
  readonly compiledPath: string;
  private readonly specPath: string;
  private readonly alangBinary: string;
  private readonly mod: Record<string, unknown>;
  private readonly tempDirToClean?: string;

  private constructor(params: {
    name: string;
    source: string;
    proofs: unknown[];
    compiledPath: string;
    specPath: string;
    alangBinary: string;
    mod: Record<string, unknown>;
    tempDirToClean?: string;
  }) {
    this.name = params.name;
    this.source = params.source;
    this.proofs = params.proofs;
    this.compiledPath = params.compiledPath;
    this.specPath = params.specPath;
    this.alangBinary = params.alangBinary;
    this.mod = params.mod;
    this.tempDirToClean = params.tempDirToClean;
  }

  /** 從磁碟 `.alang` / `.al` 規格檔案驗證、編譯並載入 */
  static async compileFromFile(
    alFilePath: string,
    options?: CompileAlangOptions,
  ): Promise<AlangRulePack> {
    const absPath = resolve(alFilePath);
    const source = await readFile(absPath, 'utf8');
    const name = basename(absPath).replace(/\.(alang|al)$/, '');
    return AlangRulePack.compileInternal(name, absPath, source, options, false);
  }

  /** 從純文字 `.alang` 規格字串驗證、編譯並載入 */
  static async compileFromSource(
    name: string,
    source: string,
    options?: CompileAlangOptions,
  ): Promise<AlangRulePack> {
    const workDir = await mkdtemp(join(tmpdir(), 'state-loop-alang-'));
    const safeName = name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'spec';
    const specPath = join(workDir, `${safeName}.alang`);
    await writeFile(specPath, source, 'utf8');
    return AlangRulePack.compileInternal(name, specPath, source, { ...options, outDir: workDir }, true);
  }

  private static async compileInternal(
    name: string,
    specPath: string,
    source: string,
    options: CompileAlangOptions | undefined,
    ownsTempDir: boolean,
  ): Promise<AlangRulePack> {
    const alangBin = options?.alangBinary ?? 'alang';
    const workDir = options?.outDir ?? (await mkdtemp(join(tmpdir(), 'state-loop-alang-')));
    const shouldCleanDir = ownsTempDir || !options?.outDir;
    const outPath = join(workDir, `${name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'spec'}.ts`);

    const buildRes = await new Promise<{ exitCode: number; stdout: string; stderr: string }>(
      (resolvePromise, rejectPromise) => {
        execFile(
          alangBin,
          ['build', specPath, '--out', outPath, '--target', 'ts', '--z3', '--strict'],
          { maxBuffer: 4 * 1024 * 1024 },
          (error, stdout, stderr) => {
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
          },
        );
      },
    );

    let parsed: { ok?: boolean; diagnostics?: AlangDiagnostic[]; proofs?: unknown[] } = {};
    try {
      parsed = JSON.parse(buildRes.stdout) as {
        ok?: boolean;
        diagnostics?: AlangDiagnostic[];
        proofs?: unknown[];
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

    const mod = (await import(pathToFileURL(outPath).href)) as Record<string, unknown>;
    return new AlangRulePack({
      name,
      source,
      proofs: parsed.proofs ?? [],
      compiledPath: outPath,
      specPath,
      alangBinary: alangBin,
      mod,
      tempDirToClean: shouldCleanDir ? workDir : undefined,
    });
  }

  /** 產出人類可讀的繁體中文 Markdown 規格驗收說明書（含 Z3 實例對照表與 Mermaid 流程圖） */
  async explain(options?: { z3?: boolean; strict?: boolean }): Promise<string> {
    const useZ3 = options?.z3 ?? true;
    const useStrict = options?.strict ?? true;
    const args = ['explain', this.specPath];
    if (useZ3) args.push('--z3');
    if (useStrict) args.push('--strict');

    let tempDir: string | undefined;
    try {
      try {
        await readFile(this.specPath, 'utf8');
      } catch {
        tempDir = await mkdtemp(join(tmpdir(), 'state-loop-explain-'));
        const tmpSpec = join(tempDir, `${this.name.replace(/[^a-zA-Z0-9_-]/g, '_') || 'spec'}.alang`);
        await writeFile(tmpSpec, this.source, 'utf8');
        args[1] = tmpSpec;
      }

      const res = await new Promise<{ exitCode: number; stdout: string; stderr: string }>(
        (resolvePromise, rejectPromise) => {
          execFile(this.alangBinary, args, { maxBuffer: 4 * 1024 * 1024 }, (error, stdout, stderr) => {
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
        },
      );
      if (res.exitCode !== 0) {
        let diags: AlangDiagnostic[] = [];
        try {
          const parsed = JSON.parse(res.stdout) as { diagnostics?: AlangDiagnostic[] };
          diags = parsed.diagnostics ?? [];
        } catch {
          // ignore parse error
        }
        throw new AlangVerificationError(this.name, diags, res.stderr || res.stdout);
      }
      return res.stdout;
    } finally {
      if (tempDir) {
        await rm(tempDir, { recursive: true, force: true });
      }
    }
  }

  /** 呼叫指定 `(rule ...)` 的驗證函式 */
  checkRule(ruleName: string, input: Record<string, unknown>): { ok: boolean; errors: string[] } {
    const fn = this.mod[`check_${ruleName}`] as AlangRuleChecker | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 rule "${ruleName}"`);
    }
    const res = fn(input);
    return res.ok ? { ok: true, errors: [] } : { ok: false, errors: res.errors };
  }

  /** 呼叫指定 `(transform ...)` 的轉換驗證函式 */
  runTransform(
    transformName: string,
    input: Record<string, unknown>,
  ): { ok: true; value: Record<string, unknown> } | { ok: false; errors: string[] } {
    const fn = this.mod[`transform_${transformName}`] as AlangTransformRunner | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 transform "${transformName}"`);
    }
    return fn(input);
  }

  /** 建立指定 `(flow ...)` 的狀態機初始上下文 */
  createFlow<TCtx = unknown>(flowName: string): TCtx {
    const fn = this.mod[`create_${flowName}`] as (() => TCtx) | undefined;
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
  ): { ok: true; ctx: TCtx; effects: string[] } | { ok: false; error: string; ruleErrors?: string[] } {
    const fn = this.mod[`step_${flowName}`] as
      | ((c: TCtx, a: string, r?: Record<string, unknown>) => {
          ok: true;
          ctx: TCtx;
          effects: string[];
        } | { ok: false; error: string; ruleErrors?: string[] })
      | undefined;
    if (typeof fn !== 'function') {
      throw new Error(`A-Lang 規格 "${this.name}" 中找不到 flow "${flowName}"`);
    }
    return fn(ctx, action, ruleInputs);
  }

  /**
   * 將單一 `.al` rule 轉成 StateKernel 可直接掛載的確定性驗證器。
   */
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

  /**
   * 將 `.al` rule 批次套用到狀態內的陣列集合（例如每筆軌道片段、每筆帳目列）。
   */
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
    return (ctx): ValidationReport => {
      const items = itemsExtractor(ctx);
      const issues: ValidationIssue[] = [];
      for (let i = 0; i < items.length; i += 1) {
        const mapped = itemMapper(items[i], i);
        const res = this.checkRule(ruleName, mapped.input);
        if (!res.ok) {
          for (const errCode of res.errors) {
            issues.push({
              code: `ALANG:${ruleName}:${errCode}`,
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
