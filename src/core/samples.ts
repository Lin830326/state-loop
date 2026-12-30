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
 * Live sample repository (LiveSampleStore).
 * Starts completely empty on cold boot with no pre-seeded golden samples.
 * Only real outputs approved and promoted by users (Promote to Sample) are stored,
 * and projected into `/context/samples/` for subsequent same-domain, same-tenant tasks.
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

  /** Promote an approved real output into a live sample. */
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

  /** List live samples by domain and tenant (enforcing tenant isolation). */
  async listSamples(domain: string, tenantId: string): Promise<SampleRecord[]> {
    await this.ensureLoaded();
    return Array.from(this.samples.values()).filter(
      (s) => s.domain === domain && s.tenantId === tenantId,
    );
  }

  /** Get a single live sample by sampleId (must match tenant). */
  async getSample(sampleId: string, tenantId: string): Promise<SampleRecord | null> {
    await this.ensureLoaded();
    const rec = this.samples.get(sampleId);
    if (!rec || rec.tenantId !== tenantId) return null;
    return rec;
  }

  /**
   * Project same-domain, same-tenant live samples into the sandbox `/context/samples/` directory.
   * Writes nothing on cold boot when no samples exist.
   */
  async projectToContext(domain: string, tenantId: string, targetDir: string): Promise<number> {
    const items = await this.listSamples(domain, tenantId);
    if (items.length === 0) return 0;

    await mkdir(targetDir, { recursive: true });
    const indexLines: string[] = [
      `# Promoted Live Samples (Domain: ${domain})`,
      '',
      'The following are approved outputs from real tasks. Use them as style/structure references only; do not copy values verbatim:',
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
      indexLines.push(`- **${item.title}** (\`${item.sampleId}/\`): primary file \`${item.primaryFile}\``);
    }

    await writeFile(join(targetDir, 'INDEX.md'), indexLines.join('\n') + '\n', 'utf8');
    return items.length;
  }
}
