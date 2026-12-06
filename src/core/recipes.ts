import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { ExecutionScriptRecord, RecipeRecord } from './types.ts';

export interface RecordExecutionInput {
  runId: string;
  domain: string;
  tenantId: string;
  scriptFilename: string;
  scriptContent: string;
}

export interface PromoteRecipeInput {
  domain: string;
  tenantId: string;
  name: string;
  description: string;
  sourceRunId: string;
  scriptContent: string;
  tags?: string[];
  promotedBy: string;
}

function sha256(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

function toSafeSlug(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned.length > 0 ? cleaned : 'recipe';
}

/**
 * 雙循環沉澱引擎（RecipeRegistry）。
 * - 內循環：記錄每次成功任務的可重跑腳本（ExecutionScriptRecord）
 * - 外循環：將穩定可復用的腳本升格為 0-Token 重跑配方（RecipeRecord），
 *   並同步投影至沙盒 `/context/tools/` 供後續任務直接調用。
 */
export class RecipeRegistry {
  private readonly storeDir?: string;
  private readonly traces = new Map<string, ExecutionScriptRecord>();
  private readonly recipes = new Map<string, RecipeRecord>();
  private loaded = false;
  private seq = 0;

  constructor(storeDir?: string) {
    this.storeDir = storeDir ? resolve(storeDir) : undefined;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    if (!this.storeDir) return;

    const tracesPath = join(this.storeDir, 'traces.json');
    if (existsSync(tracesPath)) {
      const items = JSON.parse(await readFile(tracesPath, 'utf8')) as ExecutionScriptRecord[];
      for (const item of items) {
        this.traces.set(item.runId, item);
      }
    }

    const registryPath = join(this.storeDir, 'registry.json');
    if (existsSync(registryPath)) {
      const items = JSON.parse(await readFile(registryPath, 'utf8')) as RecipeRecord[];
      for (const item of items) {
        this.recipes.set(item.recipeId, item);
      }
      this.seq = items.length;
    }
  }

  private async persist(): Promise<void> {
    if (!this.storeDir) return;
    await mkdir(this.storeDir, { recursive: true });
    await writeFile(
      join(this.storeDir, 'traces.json'),
      JSON.stringify(Array.from(this.traces.values()), null, 2),
      'utf8',
    );
    await writeFile(
      join(this.storeDir, 'registry.json'),
      JSON.stringify(Array.from(this.recipes.values()), null, 2),
      'utf8',
    );
  }

  /** 記錄單次成功任務的可重跑腳本 */
  async recordExecution(input: RecordExecutionInput): Promise<ExecutionScriptRecord> {
    await this.ensureLoaded();
    const record: ExecutionScriptRecord = {
      runId: input.runId,
      domain: input.domain,
      tenantId: input.tenantId,
      scriptFilename: input.scriptFilename,
      scriptContent: input.scriptContent,
      contentHash: sha256(input.scriptContent),
      recordedAt: new Date().toISOString(),
    };
    this.traces.set(input.runId, record);
    await this.persist();
    return record;
  }

  /** 查詢某次任務留存的腳本紀錄 */
  async getRecordedExecution(runId: string): Promise<ExecutionScriptRecord | null> {
    await this.ensureLoaded();
    return this.traces.get(runId) ?? null;
  }

  /** 將可重跑腳本升格為 0-Token 重跑配方 */
  async promoteToRecipe(input: PromoteRecipeInput): Promise<RecipeRecord> {
    await this.ensureLoaded();
    this.seq += 1;
    const recipeId = `recipe-${Date.now()}-${this.seq}`;
    const toolFilename = `${toSafeSlug(input.name)}_${this.seq}.mjs`;
    const record: RecipeRecord = {
      recipeId,
      domain: input.domain,
      tenantId: input.tenantId,
      name: input.name,
      description: input.description,
      toolFilename,
      sourceRunId: input.sourceRunId,
      scriptContent: input.scriptContent,
      contentHash: sha256(input.scriptContent),
      tags: input.tags ? [...input.tags] : [],
      promotedBy: input.promotedBy,
      promotedAt: new Date().toISOString(),
      usageCount: 0,
      successCount: 0,
    };
    this.recipes.set(recipeId, record);

    if (this.storeDir) {
      const domainDir = join(this.storeDir, input.domain);
      await mkdir(domainDir, { recursive: true });
      await writeFile(join(domainDir, `${recipeId}.mjs`), input.scriptContent, 'utf8');
      await this.persist();
    }

    return record;
  }

  /** 依領域與租戶查詢已升格的配方（嚴格隔離租戶） */
  async listRecipes(domain: string, tenantId: string): Promise<RecipeRecord[]> {
    await this.ensureLoaded();
    return Array.from(this.recipes.values()).filter(
      (r) => r.domain === domain && r.tenantId === tenantId,
    );
  }

  /** 取得單筆配方（若跨租戶則回傳 null） */
  async getRecipe(recipeId: string, tenantId: string): Promise<RecipeRecord | null> {
    await this.ensureLoaded();
    const rec = this.recipes.get(recipeId);
    if (!rec || rec.tenantId !== tenantId) return null;
    return rec;
  }

  /**
   * 將已升格的配方投影至沙盒的 `/context/tools/`，
   * 讓新任務可以直接看到並執行沉澱下來的工具腳本。
   */
  async projectToolsToContext(
    domain: string,
    tenantId: string,
    targetToolsDir: string,
  ): Promise<number> {
    const items = await this.listRecipes(domain, tenantId);
    if (items.length === 0) return 0;

    await mkdir(targetToolsDir, { recursive: true });
    const indexLines: string[] = [
      `# 已沉澱工具與 0-Token 配方清單（領域：${domain}）`,
      '',
    ];

    for (const item of items) {
      await writeFile(join(targetToolsDir, item.toolFilename), item.scriptContent, 'utf8');
      indexLines.push(
        `- **${item.name}**（\`${item.toolFilename}\`，ID: \`${item.recipeId}\`）：${item.description}`,
      );
    }

    await writeFile(join(targetToolsDir, 'INDEX.md'), indexLines.join('\n') + '\n', 'utf8');
    return items.length;
  }

  /** 更新 0-Token 重跑統計數據 */
  async markReplayResult(recipeId: string, ok: boolean): Promise<void> {
    await this.ensureLoaded();
    const rec = this.recipes.get(recipeId);
    if (!rec) return;
    rec.usageCount += 1;
    if (ok) rec.successCount += 1;
    rec.lastReplayedAt = new Date().toISOString();
    await this.persist();
  }
}
