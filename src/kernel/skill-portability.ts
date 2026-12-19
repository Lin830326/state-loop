import { existsSync } from 'node:fs';
import { copyFile, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { basename, isAbsolute, join, relative, resolve } from 'node:path';
import type { ActorContext } from '../core/types.ts';
import type { CanonicalReadOnlyTool, ConsolidatedSkillPack } from './aesa-types.ts';
import type {
  ExemplarDeconstruction,
  ExemplarInput,
  RejectedExemplarRecord,
} from './apprenticeship.ts';
import { computeFileSha256, verifyBridgeScriptAttestation } from './external-bridge.ts';
import type { StateKernel } from './kernel.ts';
import type { VeteranLesson } from './types.ts';

// ============================================================================
// ConsolidatedSkillPack ⇄ 外部 SKILL.md 雙向遷移橋（Skill Portability Bridge）
// 純 Node 零外部依賴：
//   - 匯出閘門：預設僅允許 active（已通過 e-Process 實證）技能包匯出
//   - 匯入降格：強制走 kernel.learnFromExemplars()（CaMeL 隔離＋零常數外洩掃描），
//              產出 apprenticeship 經驗與 candidate 技能包（絕不直接寫成 active）
// ============================================================================

export type SkillPortabilityErrorCode =
  | 'SKILL_EXPORT_NOT_ACTIVE'
  | 'SKILL_MD_NOT_FOUND'
  | 'SKILL_MANIFEST_INVALID'
  | 'SKILL_SCRIPT_PATH_TRAVERSAL'
  | 'SKILL_SCRIPT_DIGEST_MISMATCH'
  | 'SKILL_SPEC_DIGEST_MISMATCH'
  | 'SKILL_SPEC_UNPINNED';

export class SkillPortabilityError extends Error {
  readonly code: SkillPortabilityErrorCode;

  constructor(code: SkillPortabilityErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'SkillPortabilityError';
    this.code = code;
  }
}

export interface ExportSkillPackOptions {
  /** 預設僅允許匯出已轉正之 active 技能包（防未驗證草稿外流） */
  allowNonActive?: boolean;
  /** 選配：同時匯出的 A-Lang 規格文字（寫入 resources/spec.alang） */
  alangSpecSource?: string;
  /** 選配：一併匯出關聯的老員工踩坑經驗清單（寫入 references/lessons.md） */
  lessons?: VeteranLesson[];
  /** 選配：一併匯出關聯的 tier2_attested_cli 外部工具腳本（寫入 scripts/ 並記錄 SHA-256） */
  tools?: CanonicalReadOnlyTool[];
}

export interface PortableSkillManifest {
  schemaVersion: 1;
  skillId: string;
  name: string;
  sourceDomain: string;
  exportedAt: string;
  eProcessWealth: number;
  validatedRuleDigest: string;
  boundLessonCount: number;
  /** 若附帶匯出 `.alang` 規格檔，記錄相對路徑與真實 SHA-256 摘要 */
  specRelativePath?: string;
  specSha256?: string;
  scripts: Array<{
    bridgeId: string;
    relativePath: string;
    sha256: string;
  }>;
}

export interface ExportSkillPackResult {
  skillMdPath: string;
  manifestPath: string;
  manifest: PortableSkillManifest;
  lessonsPath?: string;
  specPath?: string;
}

export interface ImportSkillDirOptions {
  allowedSourceMatcher?: (sourceId: string) => boolean;
  sensitiveLiterals?: string[];
  /** 選配：覆寫匯入後產出之候選技能包名稱 */
  skillPackName?: string;
}

export interface ImportSkillDirResult {
  importedLessonIds: string[];
  candidateSkillId?: string;
  manifest?: PortableSkillManifest;
  rejectedExemplars: RejectedExemplarRecord[];
  /** 若技能包附帶經 SHA-256 驗真之 `.alang` 規格檔，回傳待核准掛載路徑（絕不未經核准自動啟用） */
  pendingSpecPath?: string;
  pendingSpecSha256?: string;
  /** pendingSpecPath 是否已經過 manifest.specSha256 釘選驗真（false 代表 manifest 未釘選雜湊） */
  pendingSpecPinned?: boolean;
}

function escapeYamlDoubleQuoted(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/[\r\n]+/g, ' ')
    .trim();
}

function sanitizeFilenameSegment(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '');
  return cleaned || 'script';
}

function toSafePrincipleCode(raw: string, fallbackIdx: number): string {
  const upper = raw
    .toUpperCase()
    .replace(/[^A-Z0-9_:-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 56);
  if (upper.length >= 2) return upper;
  return `PORTED_SKILL_STEP_${fallbackIdx}`;
}

function isPathInsideDir(baseDir: string, candidatePath: string): boolean {
  if (isAbsolute(candidatePath)) return false;
  const resolvedBase = resolve(baseDir);
  const resolvedTarget = resolve(baseDir, candidatePath);
  const rel = relative(resolvedBase, resolvedTarget);
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
}

async function assertRealPathInsideDir(
  realBaseDir: string,
  absCandidatePath: string,
  label: string,
): Promise<string> {
  const realTarget = await realpath(absCandidatePath);
  const rel = relative(realBaseDir, realTarget);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    throw new SkillPortabilityError(
      'SKILL_SCRIPT_PATH_TRAVERSAL',
      `實體路徑 "${label}" 透過符號連結或相對路徑跳出技能目錄邊界`,
    );
  }
  return realTarget;
}

function formatLessonsMarkdown(packName: string, lessons: VeteranLesson[]): string {
  const lines: string[] = [
    `# Veteran Lessons — ${packName}`,
    '',
    `> Exported ${lessons.length} structured pitfall lesson(s) for cross-domain apprenticeship review.`,
    '',
  ];
  if (lessons.length === 0) {
    lines.push('_No attached lessons._', '');
    return lines.join('\n');
  }
  lessons.forEach((lesson, idx) => {
    const codes = lesson.triggerCodes.length > 0 ? lesson.triggerCodes.join(', ') : 'LESSON';
    const params = lesson.paramKeys.length > 0 ? lesson.paramKeys.join(', ') : 'none';
    lines.push(
      `${idx + 1}. [${codes}] (${lesson.kind}, hits=${lesson.hits}, params=${params}) ${lesson.guidance}`,
    );
  });
  lines.push('');
  return lines.join('\n');
}

/**
 * 將已轉正之 `ConsolidatedSkillPack` 匯出為標準 `SKILL.md` 套件目錄結構：
 *   - `SKILL.md`（合法 YAML frontmatter ＋ Trigger Specification ＋ Canonical SOP ＋ Bound Assets）
 *   - `manifest.json`（含 `eProcessWealth`、`validatedRuleDigest` 與附帶腳本 SHA-256 清單）
 *   - `references/lessons.md`（若提供 `options.lessons`）
 *   - `resources/spec.alang`（若提供 `options.alangSpecSource`）
 *   - `scripts/*`（若提供 `options.tools` 且含 `tier2_attested_cli` 外部腳本，匯出前強制驗真）
 */
export async function exportActiveSkillPackToDir(
  pack: ConsolidatedSkillPack,
  outDir: string,
  options?: ExportSkillPackOptions,
): Promise<ExportSkillPackResult> {
  if (pack.state !== 'active' && !options?.allowNonActive) {
    throw new SkillPortabilityError(
      'SKILL_EXPORT_NOT_ACTIVE',
      `僅允許匯出已轉正（active）之技能包 "${pack.name}" (${pack.skillId})，目前狀態為 "${pack.state}"`,
    );
  }

  const targetDir = resolve(outDir);
  await mkdir(targetDir, { recursive: true });

  const exportedScripts: PortableSkillManifest['scripts'] = [];
  if (options?.tools && options.tools.length > 0) {
    const scriptsDir = join(targetDir, 'scripts');
    const usedNames = new Set<string>();
    for (const tool of options.tools) {
      if (tool.tier !== 'tier2_attested_cli' || !tool.externalBridge?.scriptPath) continue;
      const verifiedSha = await verifyBridgeScriptAttestation(
        tool.externalBridge.bridgeId,
        tool.externalBridge.scriptPath,
        tool.externalBridge.expectedScriptSha256,
      );
      await mkdir(scriptsDir, { recursive: true });
      const base = sanitizeFilenameSegment(basename(tool.externalBridge.scriptPath));
      let destName = base;
      if (usedNames.has(destName)) {
        destName = `${sanitizeFilenameSegment(tool.externalBridge.bridgeId)}_${base}`;
      }
      usedNames.add(destName);
      const destPath = join(scriptsDir, destName);
      await copyFile(tool.externalBridge.scriptPath, destPath);
      const copiedSha = verifiedSha ?? (await computeFileSha256(destPath));
      exportedScripts.push({
        bridgeId: tool.externalBridge.bridgeId,
        relativePath: `scripts/${destName}`,
        sha256: copiedSha,
      });
    }
  }

  let lessonsPath: string | undefined;
  if (options?.lessons !== undefined) {
    const referencesDir = join(targetDir, 'references');
    await mkdir(referencesDir, { recursive: true });
    lessonsPath = join(referencesDir, 'lessons.md');
    await writeFile(lessonsPath, formatLessonsMarkdown(pack.name, options.lessons), 'utf8');
  }

  let specPath: string | undefined;
  let specSha256: string | undefined;
  if (options?.alangSpecSource !== undefined && options.alangSpecSource.trim().length > 0) {
    const resourcesDir = join(targetDir, 'resources');
    await mkdir(resourcesDir, { recursive: true });
    specPath = join(resourcesDir, 'spec.alang');
    await writeFile(specPath, options.alangSpecSource, 'utf8');
    specSha256 = await computeFileSha256(specPath);
  }

  const effectiveRuleDigest =
    specSha256 && (!pack.validatedRuleDigest || pack.validatedRuleDigest === 'mcp-export')
      ? specSha256
      : pack.validatedRuleDigest;

  const exportedAt = new Date().toISOString();
  const manifest: PortableSkillManifest = {
    schemaVersion: 1,
    skillId: pack.skillId,
    name: pack.name,
    sourceDomain: pack.domain,
    exportedAt,
    eProcessWealth: pack.eProcess.wealth,
    validatedRuleDigest: effectiveRuleDigest,
    boundLessonCount: Math.max(
      pack.boundLessonFingerprints.length,
      options?.lessons?.length ?? 0,
    ),
    ...(specPath && specSha256
      ? { specRelativePath: 'resources/spec.alang', specSha256 }
      : {}),
    scripts: exportedScripts,
  };

  const descriptionParts = [
    `Portable verified skill pack exported from domain "${pack.domain}"`,
    pack.triggerSpec.intentKeywords.length > 0
      ? `keywords: ${pack.triggerSpec.intentKeywords.join(', ')}`
      : '',
  ].filter(Boolean);

  const skillMdLines: string[] = [
    '---',
    `name: "${escapeYamlDoubleQuoted(pack.name)}"`,
    `description: "${escapeYamlDoubleQuoted(descriptionParts.join(' | '))}"`,
    `skill_id: "${escapeYamlDoubleQuoted(pack.skillId)}"`,
    `source_domain: "${escapeYamlDoubleQuoted(pack.domain)}"`,
    `sovereignty_class: "${escapeYamlDoubleQuoted(pack.sovereigntyClass)}"`,
    `validated_rule_digest: "${escapeYamlDoubleQuoted(effectiveRuleDigest)}"`,
    `e_process_wealth: ${Number(pack.eProcess.wealth.toFixed(4))}`,
    '---',
    '',
    `# ${pack.name}`,
    '',
    '## Trigger Specification',
    `- intent_keywords: ${pack.triggerSpec.intentKeywords.join(', ') || 'none'}`,
    `- param_key_patterns: ${pack.triggerSpec.paramKeyPatterns.join(', ') || 'none'}`,
    `- required_state_predicates: ${pack.triggerSpec.requiredStatePredicates.join(', ') || 'none'}`,
    '',
    '## Canonical SOP',
  ];

  if (pack.canonicalSop.length === 0) {
    skillMdLines.push('1. Follow validated domain invariants before committing state transitions.');
  } else {
    pack.canonicalSop.forEach((step, idx) => {
      const cleaned = step.replace(/^\s*\d+\.\s*/, '').trim();
      skillMdLines.push(`${idx + 1}. ${cleaned}`);
    });
  }

  skillMdLines.push(
    '',
    '## Bound Assets',
    `- bound_action_ids: ${pack.boundActionIds.join(', ') || 'none'}`,
    `- bound_tool_ids: ${pack.boundToolIds.join(', ') || 'none'}`,
    `- bound_lesson_fingerprints: ${pack.boundLessonFingerprints.join(', ') || 'none'}`,
  );

  const resourceLinks: string[] = [];
  if (lessonsPath) resourceLinks.push('- `references/lessons.md`');
  if (specPath) resourceLinks.push('- `resources/spec.alang`');
  for (const script of exportedScripts) {
    resourceLinks.push(`- \`${script.relativePath}\` (bridgeId=${script.bridgeId}, sha256=${script.sha256})`);
  }
  if (resourceLinks.length > 0) {
    skillMdLines.push('', '## Attached Resources', ...resourceLinks);
  }
  skillMdLines.push('');

  const skillMdPath = join(targetDir, 'SKILL.md');
  const manifestPath = join(targetDir, 'manifest.json');
  await writeFile(skillMdPath, skillMdLines.join('\n'), 'utf8');
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  return {
    skillMdPath,
    manifestPath,
    manifest,
    ...(lessonsPath ? { lessonsPath } : {}),
    ...(specPath ? { specPath } : {}),
  };
}

interface ParsedSkillMarkdown {
  frontmatter: Record<string, string>;
  intentKeywords: string[];
  paramKeys: string[];
  sopSteps: string[];
  extraBodyNotes: string[];
}

function stripOptionalQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  return trimmed;
}

function parseListLineValue(raw: string): string[] {
  const cleaned = raw.trim();
  if (!cleaned || cleaned.toLowerCase() === 'none') return [];
  return cleaned
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseSkillMarkdown(content: string): ParsedSkillMarkdown {
  const normalized = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const frontmatter: Record<string, string> = {};
  let body = normalized;

  const fmMatch = normalized.match(/^---\n([\s\S]*?)\n---\n?([\s\S]*)$/);
  if (fmMatch) {
    const fmBlock = fmMatch[1];
    body = fmMatch[2];
    for (const line of fmBlock.split('\n')) {
      const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (kv) {
        frontmatter[kv[1].trim()] = stripOptionalQuotes(kv[2]);
      }
    }
  }

  let intentKeywords: string[] = [];
  let paramKeys: string[] = [];
  const sopSteps: string[] = [];
  const extraBodyNotes: string[] = [];

  let currentSection = '';
  for (const rawLine of body.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;

    const headingMatch = line.match(/^##\s+(.+)$/);
    if (headingMatch) {
      currentSection = headingMatch[1].trim().toLowerCase();
      continue;
    }
    if (line.startsWith('# ')) continue;

    if (currentSection === 'trigger specification') {
      const kwMatch = line.match(/^-\s*intent_keywords\s*:\s*(.*)$/i);
      if (kwMatch) {
        intentKeywords = parseListLineValue(kwMatch[1]);
        continue;
      }
      const pkMatch = line.match(/^-\s*param_key_patterns\s*:\s*(.*)$/i);
      if (pkMatch) {
        paramKeys = parseListLineValue(pkMatch[1]);
        continue;
      }
    } else if (currentSection === 'canonical sop') {
      const stepMatch = line.match(/^(?:\d+\.|[-*])\s+(.+)$/);
      if (stepMatch) {
        sopSteps.push(stepMatch[1].trim());
      } else {
        sopSteps.push(line);
      }
    } else if (
      currentSection !== 'bound assets' &&
      currentSection !== 'attached resources'
    ) {
      const listMatch = line.match(/^(?:\d+\.|[-*])\s+(.+)$/);
      extraBodyNotes.push(listMatch ? listMatch[1].trim() : line);
    }
  }

  // 若為外部手寫 SKILL.md（沒有 Canonical SOP 標題），將正文項目視為待拆解 SOP 步驟
  if (sopSteps.length === 0 && extraBodyNotes.length > 0) {
    sopSteps.push(...extraBodyNotes.splice(0, extraBodyNotes.length));
  }

  return { frontmatter, intentKeywords, paramKeys, sopSteps, extraBodyNotes };
}

function parseLessonsMarkdown(content: string): string[] {
  const normalized = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const entries: string[] = [];
  for (const rawLine of normalized.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('>') || line.startsWith('_No attached')) {
      continue;
    }
    const match = line.match(/^(?:\d+\.|[-*])\s+(.+)$/);
    entries.push(match ? match[1].trim() : line);
  }
  return entries;
}

/**
 * 將外部 `SKILL.md` 目錄安全匯入新 `StateKernel`：
 *   1. 若存在 `manifest.json`，強制驗證所有附帶腳本之路徑安全與 SHA-256 防竄改
 *   2. 絕不直接寫成 `active`，而是透過 `kernel.learnFromExemplars()` 執行 CaMeL 汙點隔離、
 *      提示詞注入偵測與零常數外洩掃描（`sensitiveLiterals`）
 *   3. 通過安全防線的步驟沉澱為 `kind: 'apprenticeship'` 經驗教訓，並打包為初始狀態為 `candidate`
 *      之候選 `ConsolidatedSkillPack`，必須於新領域經 Holdout → Canary → e-Process 實證方可轉正
 */
export async function importSkillDirAsApprenticeship<TState>(
  kernel: StateKernel<TState>,
  actor: ActorContext,
  skillDir: string,
  options?: ImportSkillDirOptions,
): Promise<ImportSkillDirResult> {
  const resolvedDir = resolve(skillDir);
  const realBaseDir = await realpath(resolvedDir).catch(() => resolvedDir);
  const skillMdPath = join(resolvedDir, 'SKILL.md');
  if (!existsSync(skillMdPath)) {
    throw new SkillPortabilityError(
      'SKILL_MD_NOT_FOUND',
      `找不到技能說明檔：${skillMdPath}`,
    );
  }
  const realSkillMdPath = await assertRealPathInsideDir(realBaseDir, skillMdPath, 'SKILL.md');

  let manifest: PortableSkillManifest | undefined;
  const manifestPath = join(resolvedDir, 'manifest.json');
  if (existsSync(manifestPath)) {
    const realManifestPath = await assertRealPathInsideDir(
      realBaseDir,
      manifestPath,
      'manifest.json',
    );
    try {
      const rawManifest = await readFile(realManifestPath, 'utf8');
      const parsed = JSON.parse(rawManifest) as PortableSkillManifest;
      if (parsed.schemaVersion !== 1 || typeof parsed.name !== 'string') {
        throw new Error('schemaVersion 或 name 欄位不合法');
      }
      manifest = parsed;
    } catch (err) {
      throw new SkillPortabilityError(
        'SKILL_MANIFEST_INVALID',
        `manifest.json 解析失敗：${err instanceof Error ? err.message : String(err)}`,
      );
    }

    // 零信任防竄改：匯入前驗證 manifest 宣告之所有附帶腳本路徑（含實體 symlink 邊界）與 SHA-256
    for (const script of manifest.scripts ?? []) {
      if (!isPathInsideDir(resolvedDir, script.relativePath)) {
        throw new SkillPortabilityError(
          'SKILL_SCRIPT_PATH_TRAVERSAL',
          `腳本路徑 "${script.relativePath}" 嘗試跳出技能目錄邊界`,
        );
      }
      const absScriptPath = resolve(resolvedDir, script.relativePath);
      if (!existsSync(absScriptPath)) {
        throw new SkillPortabilityError(
          'SKILL_SCRIPT_DIGEST_MISMATCH',
          `manifest 宣告的腳本不存在：${script.relativePath}`,
        );
      }
      const realScriptPath = await assertRealPathInsideDir(
        realBaseDir,
        absScriptPath,
        script.relativePath,
      );
      const actualSha = await computeFileSha256(realScriptPath);
      if (actualSha !== script.sha256.trim().toLowerCase()) {
        throw new SkillPortabilityError(
          'SKILL_SCRIPT_DIGEST_MISMATCH',
          `腳本 "${script.relativePath}" SHA-256 驗真失敗（預期 ${script.sha256}，實際 ${actualSha}）`,
        );
      }
    }
  }

  const skillMdRaw = await readFile(realSkillMdPath, 'utf8');
  const parsedMd = parseSkillMarkdown(skillMdRaw);

  const skillName =
    manifest?.name ?? parsedMd.frontmatter.name ?? basename(resolvedDir);
  const sourceDomain =
    manifest?.sourceDomain ?? parsedMd.frontmatter.source_domain ?? 'external';
  const sourceId = `skill:${sourceDomain}/${skillName}`;
  const defaultKeywords =
    parsedMd.intentKeywords.length > 0
      ? parsedMd.intentKeywords
      : skillName
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter(Boolean);

  const exemplars: ExemplarInput[] = [];
  const rawSteps = [...parsedMd.sopSteps, ...parsedMd.extraBodyNotes];

  if (parsedMd.frontmatter.description) {
    // 確保 frontmatter 描述同樣接受 CaMeL 與敏感常數檢查
    if (rawSteps.length === 0) {
      rawSteps.push(parsedMd.frontmatter.description);
    }
  }

  rawSteps.forEach((stepText, idx) => {
    const codeMatch = stepText.match(/^\[([A-Z0-9_:-]{2,64})\]\s*(.*)$/);
    const principleCode = codeMatch
      ? codeMatch[1]
      : toSafePrincipleCode(`PORT_${skillName}_S${idx + 1}`, idx + 1);
    const bodyText = codeMatch ? codeMatch[2] || stepText : stepText;
    const contextPrefix =
      idx === 0 && parsedMd.frontmatter.description
        ? `${parsedMd.frontmatter.description} | `
        : '';

    exemplars.push({
      exemplarId: `skill-step-${idx + 1}`,
      source: sourceId,
      category: 'ported_skill_sop',
      rawArtifact: {
        kind: 'sop_step',
        skillName,
        sourceDomain,
        principleCode,
        pattern: `${skillName} step ${idx + 1}`,
        mechanism: `${contextPrefix}${bodyText}`,
        principle: bodyText,
        intentKeywords: defaultKeywords,
        paramKeys: parsedMd.paramKeys,
      },
    });
  });

  const lessonsMdPath = join(resolvedDir, 'references', 'lessons.md');
  if (existsSync(lessonsMdPath)) {
    const realLessonsPath = await assertRealPathInsideDir(
      realBaseDir,
      lessonsMdPath,
      'references/lessons.md',
    );
    const lessonsRaw = await readFile(realLessonsPath, 'utf8');
    const lessonEntries = parseLessonsMarkdown(lessonsRaw);
    lessonEntries.forEach((entryText, idx) => {
      const codeMatch = entryText.match(/^\[([A-Z0-9_:-]{2,64})(?:,[^\]]*)?\]\s*(.*)$/);
      const principleCode = codeMatch
        ? codeMatch[1]
        : toSafePrincipleCode(`PORT_${skillName}_L${idx + 1}`, idx + 1);
      const bodyText = codeMatch ? codeMatch[2] || entryText : entryText;

      exemplars.push({
        exemplarId: `skill-lesson-${idx + 1}`,
        source: sourceId,
        category: 'ported_skill_lesson',
        rawArtifact: {
          kind: 'lesson',
          skillName,
          sourceDomain,
          principleCode,
          pattern: `${skillName} pitfall guard ${idx + 1}`,
          mechanism: bodyText,
          principle: bodyText,
          intentKeywords: defaultKeywords,
          paramKeys: parsedMd.paramKeys,
        },
      });
    });
  }

  const deconstructor = ({
    rawArtifact,
    exemplarId,
  }: {
    exemplarId: string;
    source: string;
    category?: string;
    rawArtifact: unknown;
    refId: string;
  }): ExemplarDeconstruction => {
    const obj = rawArtifact as {
      principleCode?: string;
      pattern?: string;
      mechanism?: string;
      principle?: string;
      intentKeywords?: string[];
      paramKeys?: string[];
    };
    return {
      replicatedPattern: String(obj.pattern ?? `ported:${exemplarId}`),
      deconstructedMechanism: String(obj.mechanism ?? ''),
      distilledPrinciple: String(obj.principle ?? ''),
      principleCode: toSafePrincipleCode(String(obj.principleCode ?? exemplarId), 1),
      intentKeywords: Array.isArray(obj.intentKeywords) ? obj.intentKeywords : defaultKeywords,
      paramKeys: Array.isArray(obj.paramKeys) ? obj.paramKeys : parsedMd.paramKeys,
    };
  };

  const report = await kernel.learnFromExemplars({
    actor,
    exemplars,
    deconstructor,
    allowedSourceMatcher: options?.allowedSourceMatcher,
    sensitiveLiterals: options?.sensitiveLiterals,
    synthesizeSkillPack: true,
    skillPackName: options?.skillPackName ?? `imported_${sanitizeFilenameSegment(skillName)}`,
    goalPattern: defaultKeywords.join(' ') || skillName,
  });

  // 檢查附帶之 resources/spec.alang（驗證 SHA-256，但不未經核准自動寫入現役核心規則）
  let pendingSpecPath: string | undefined;
  let pendingSpecSha256: string | undefined;
  let pendingSpecPinned: boolean | undefined;
  const declaredSpecRel = manifest?.specRelativePath ?? 'resources/spec.alang';
  if (manifest?.specRelativePath && !isPathInsideDir(resolvedDir, declaredSpecRel)) {
    throw new SkillPortabilityError(
      'SKILL_SCRIPT_PATH_TRAVERSAL',
      `規格路徑 "${declaredSpecRel}" 嘗試跳出技能目錄邊界`,
    );
  }
  const candidateSpecPath = resolve(resolvedDir, declaredSpecRel);
  if (existsSync(candidateSpecPath)) {
    const realSpecPath = await assertRealPathInsideDir(
      realBaseDir,
      candidateSpecPath,
      declaredSpecRel,
    );
    const actualSpecSha = await computeFileSha256(realSpecPath);
    if (manifest?.specSha256) {
      if (actualSpecSha !== manifest.specSha256.trim().toLowerCase()) {
        throw new SkillPortabilityError(
          'SKILL_SPEC_DIGEST_MISMATCH',
          `規格檔 "${declaredSpecRel}" SHA-256 驗真失敗（預期 ${manifest.specSha256}，實際 ${actualSpecSha}）`,
        );
      }
      pendingSpecPinned = true;
    } else {
      pendingSpecPinned = false;
    }
    pendingSpecPath = realSpecPath;
    pendingSpecSha256 = actualSpecSha;
  } else if (manifest?.specSha256) {
    throw new SkillPortabilityError(
      'SKILL_SPEC_DIGEST_MISMATCH',
      `manifest 宣告的規格檔不存在：${declaredSpecRel}`,
    );
  }

  return {
    importedLessonIds: report.distilledLessons.map((l) => l.lessonId),
    ...(report.candidateSkillPack ? { candidateSkillId: report.candidateSkillPack.skillId } : {}),
    ...(manifest ? { manifest } : {}),
    rejectedExemplars: report.rejectedExemplars,
    ...(pendingSpecPath ? { pendingSpecPath, pendingSpecSha256, pendingSpecPinned } : {}),
  };
}
