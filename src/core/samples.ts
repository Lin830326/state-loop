import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { SampleRecord } from './types.ts';

export interface PromoteSampleInput {
  domain: string;
  tenantId: string;
  runId: string;
  commitId: string;
  title: string;
  tags?: string[];
  note?: string;
  primaryFile: string;
  files: Record<string, string>;
  promotedBy: string;
}

/**
 * 活範本儲存庫（LiveSampleStore）。
 * 冷啟動時完全為空，不預塞任何黃金範本；
 * 只有經使用者滿意並核准升格（Promote to Sample）的真實成品才會沉澱下來，
 * 並於後續同領域、同租戶任務投影至沙盒的 `/context/samples/`。
 */
export class LiveSampleStore {
  private readonly storeDir?: string;
  private readonly samples = new Map<string, SampleRecord>();
  private loaded = false;
  private seq = 0;

  constructor(storeDir?: string) {
    this.storeDir = storeDir ? resolve(storeDir) : undefined;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    if (!this.storeDir) return;
    const indexPath = join(this.storeDir, 'index.json');
    if (!existsSync(indexPath)) return;
    const raw = await readFile(indexPath, 'utf8');
    const records = JSON.parse(raw) as SampleRecord[];
    for (const rec of records) {
      this.samples.set(rec.sampleId, rec);
    }
    this.seq = records.length;
  }

  private async persist(): Promise<void> {
    if (!this.storeDir) return;
    await mkdir(this.storeDir, { recursive: true });
    const all = Array.from(this.samples.values());
    await writeFile(join(this.storeDir, 'index.json'), JSON.stringify(all, null, 2), 'utf8');
  }

  /** 將核准的真實成品升格為活範本 */
  async promoteSample(input: PromoteSampleInput): Promise<SampleRecord> {
    await this.ensureLoaded();
    this.seq += 1;
    const sampleId = `sample-${Date.now()}-${this.seq}`;
    const record: SampleRecord = {
      sampleId,
      domain: input.domain,
      tenantId: input.tenantId,
      runId: input.runId,
      commitId: input.commitId,
      title: input.title,
      tags: input.tags ? [...input.tags] : [],
      note: input.note,
      primaryFile: input.primaryFile,
      files: { ...input.files },
      promotedBy: input.promotedBy,
      promotedAt: new Date().toISOString(),
    };
    this.samples.set(sampleId, record);

    if (this.storeDir) {
      const sampleDir = join(this.storeDir, input.domain, sampleId);
      for (const [relPath, content] of Object.entries(input.files)) {
        const dest = join(sampleDir, relPath);
        await mkdir(dirname(dest), { recursive: true });
        await writeFile(dest, content, 'utf8');
      }
      await this.persist();
    }

    return record;
  }

  /** 依領域與租戶查詢活範本（確保租戶資料隔離） */
  async listSamples(domain: string, tenantId: string): Promise<SampleRecord[]> {
    await this.ensureLoaded();
    return Array.from(this.samples.values()).filter(
      (s) => s.domain === domain && s.tenantId === tenantId,
    );
  }

  /** 依 sampleId 取得單筆活範本（須吻合租戶） */
  async getSample(sampleId: string, tenantId: string): Promise<SampleRecord | null> {
    await this.ensureLoaded();
    const rec = this.samples.get(sampleId);
    if (!rec || rec.tenantId !== tenantId) return null;
    return rec;
  }

  /**
   * 將同領域、同租戶的活範本投影至沙盒的 `/context/samples/` 目錄。
   * 冷啟動無範本時不會寫入任何範本檔案。
   */
  async projectToContext(domain: string, tenantId: string, targetDir: string): Promise<number> {
    const items = await this.listSamples(domain, tenantId);
    if (items.length === 0) return 0;

    await mkdir(targetDir, { recursive: true });
    const indexLines: string[] = [
      `# 已沉澱活範本清單（領域：${domain}）`,
      '',
      '以下皆為真實任務核准後沉澱的參考成品，僅供參考風格與結構，請勿直接照抄數值：',
      '',
    ];

    for (const item of items) {
      const itemDir = join(targetDir, item.sampleId);
      await mkdir(itemDir, { recursive: true });
      await writeFile(
        join(itemDir, 'meta.json'),
        JSON.stringify(
          {
            sampleId: item.sampleId,
            title: item.title,
            tags: item.tags,
            note: item.note,
            primaryFile: item.primaryFile,
            promotedAt: item.promotedAt,
          },
          null,
          2,
        ),
        'utf8',
      );
      for (const [relPath, content] of Object.entries(item.files)) {
        const dest = join(itemDir, relPath);
        await mkdir(dirname(dest), { recursive: true });
        await writeFile(dest, content, 'utf8');
      }
      indexLines.push(`- **${item.title}**（\`${item.sampleId}/\`）：主檔案 \`${item.primaryFile}\``);
    }

    await writeFile(join(targetDir, 'INDEX.md'), indexLines.join('\n') + '\n', 'utf8');
    return items.length;
  }
}
