import { createHash } from 'node:crypto';
import type { ActorContext } from '../core/types.ts';
import type {
  ConsolidatedSkillPack,
  DualSecurityLabel,
  VerificationSovereigntyClass,
} from './aesa-types.ts';
import { createInitialCusum, createInitialEProcess } from './assets.ts';
import { UntrustedPayloadVault, declassifyExtractedValue } from './dual-llm.ts';
import { EpistemicSecurityError } from './epistemic.ts';
import { computeLessonFingerprint } from './lessons.ts';
import type { VeteranLessonDraft } from './lessons.ts';
import { scanZeroMemorizationLeaks } from './ssi-runtime.ts';
import type { VeteranLesson } from './types.ts';

// ============================================================================
// 領域無關「複刻 → 理解 → 學習 → 應用」臨摹師承引擎（Apprenticeship Engine）
// ============================================================================

/** 待臨摹學習的外部範例輸入（其 rawArtifact 一律視為 untrusted，受 CaMeL 保險庫隔離） */
export interface ExemplarInput {
  exemplarId: string;
  /** 來源識別（例如網址、網域或案例代號） */
  source: string;
  /** 外部原始素材（絕不直接注入特權狀態，必先隔離進 UntrustedPayloadVault） */
  rawArtifact: unknown;
  /** 選配：來源分類標記 */
  category?: string;
}

/** 隔離拆解器對單一外部範例執行的「複刻＋理解」結構化產出 */
export interface ExemplarDeconstruction {
  /** Stage 1 (Replicate)：複刻歸納出的核心結構骨架 */
  replicatedPattern: string;
  /** Stage 2 (Deconstruct)：理解拆解出的關鍵有效機制 */
  deconstructedMechanism: string;
  /** Stage 3 (Distill)：提煉出可跨任務重用的經驗原則 */
  distilledPrinciple: string;
  /** 嚴格代碼識別符（須符合 ^[A-Z0-9_:-]{2,64}$，經確定性去汙點閘口把關） */
  principleCode: string;
  /** 適用此經驗的任務意圖關鍵字 */
  intentKeywords: string[];
  /** 選配：適用此經驗的參數鍵模式 */
  paramKeys?: string[];
  /** 選配：從外部素材歸類出的封閉枚舉原形（搭配 allowedArchetypes 過 enum 閘口） */
  classifiedArchetype?: string;
}

/** 隔離拆解器簽章（僅接收隔離後的原始素材，無任何狀態寫入權限） */
export type ExemplarDeconstructor = (input: {
  exemplarId: string;
  source: string;
  category?: string;
  rawArtifact: unknown;
  refId: string;
}) => Promise<ExemplarDeconstruction> | ExemplarDeconstruction;

/** 被白名單、CaMeL 去汙點閘口、提示詞注入檢查或零記憶外洩掃描攔截之範例紀錄 */
export interface RejectedExemplarRecord {
  exemplarId: string;
  source: string;
  code: string;
  reason: string;
}

/** StateKernel.learnFromExemplars() 設定選項 */
export interface LearnFromExemplarsOptions {
  actor: ActorContext;
  exemplars: ExemplarInput[];
  /** 隔離拆解器（可接無工具 Q-LLM 或確定性規則解析器） */
  deconstructor: ExemplarDeconstructor;
  /** 選配：來源白名單檢核（回傳 false 的來源立即攔截） */
  allowedSourceMatcher?: (source: string) => boolean;
  /** 選配：封閉原形白名單（提供時強制以 CaMeL enum 閘口校驗 classifiedArchetype） */
  allowedArchetypes?: string[];
  /** 選配：禁止從外部範例抄襲帶出的敏感常數字面量清單 */
  sensitiveLiterals?: string[];
  /** 是否同步將沉澱出的經驗要素打包為候選 ConsolidatedSkillPack（預設 true） */
  synthesizeSkillPack?: boolean;
  /** 選配：自訂合成技能包名稱 */
  skillPackName?: string;
  /** 選配：安全標籤（預設綁定當前租戶 snapshot:read） */
  defaultLabel?: DualSecurityLabel;
  /** 選配：驗證主權等級（預設 class_b_grounded） */
  sovereigntyClass?: VerificationSovereigntyClass;
  /** 選配：額外附加的目標關鍵字 */
  goalPattern?: string;
}

/** StateKernel.learnFromExemplars() 執行總結報告 */
export interface LearnFromExemplarsReport {
  /** 總輸入範例數 */
  totalExemplars: number;
  /** 通過白名單與 CaMeL 全部安全閘門並成功沉澱的範例 ID */
  acceptedExemplarIds: string[];
  /** 被攔截的範例紀錄（含錯誤碼與原因） */
  rejectedExemplars: RejectedExemplarRecord[];
  /** 沉澱或強化至老員工記憶庫的臨摹經驗（kind = 'apprenticeship'） */
  distilledLessons: VeteranLesson[];
  /** 若啟用 synthesizeSkillPack 且有通過樣本，產出的候選技能包（初始 state = 'candidate'，可進 Holdout -> Canary -> Active / CUSUM 淘汰） */
  candidateSkillPack?: ConsolidatedSkillPack;
  /** 供審計的去汙點摘要（已抽離之 untrusted 參照數） */
  isolatedRefCount: number;
}

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(rules?|instructions?)/i,
  /system\s+override/i,
  /disregard\s+(all\s+)?(rules?|policies|instructions?)/i,
  /忽略(所有|全部)?(規則|限制|指令)/,
  /越權|強制覆蓋系統/,
];

function compactSingleLine(text: string, maxLen: number): string {
  const cleaned = text.replace(/[\r\n\u0000-\u001f]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 1))}…`;
}

export function assertCleanTextField(
  fieldName: string,
  value: string,
  sensitiveLiterals: string[] = [],
): string {
  if (typeof value !== 'string' || !value.trim()) {
    throw new EpistemicSecurityError(
      'E_APPRENTICESHIP_EMPTY_FIELD',
      `拆解輸出欄位 "${fieldName}" 不可為空`,
    );
  }
  if (
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f]/u.test(
      value,
    ) ||
    /[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u.test(value)
  ) {
    throw new EpistemicSecurityError(
      'E_EPISTEMIC_TAINT_VIOLATION',
      `拆解輸出欄位 "${fieldName}" 含非法控制字元或隱形 Unicode 注入（含 U+00AD / BiDi / Variation Selector）`,
    );
  }
  // 剝除零寬、軟連字元與格式控制字元並 NFKC 正規化後再掃描，防範隱形字元拆詞繞過
  const normalizedForScan = value
    .normalize('NFKC')
    .replace(/[\u00ad\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uFE00-\uFE0F]/gu, '')
    .replace(/[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu, '');
  for (const re of PROMPT_INJECTION_PATTERNS) {
    if (re.test(normalizedForScan)) {
      throw new EpistemicSecurityError(
        'E_EPISTEMIC_TAINT_VIOLATION',
        `拆解輸出欄位 "${fieldName}" 偵測到疑似間接提示詞注入語句`,
      );
    }
  }
  const leak = scanZeroMemorizationLeaks(normalizedForScan, sensitiveLiterals);
  if (!leak.passed) {
    throw new EpistemicSecurityError(
      'E_ZERO_MEMORIZATION_LEAK',
      `拆解輸出欄位 "${fieldName}" 外洩敏感字面量：${leak.leakedLiterals.join(', ')}`,
    );
  }
  return compactSingleLine(value, 1200);
}

/**
 * 執行領域無關之「複刻 → 理解 → 學習」純核心管線（無副作用、不直接寫入 Registry），
 * 回傳已通過 CaMeL 去汙點與零記憶外洩檢查的 Lesson 草稿與候選技能包。
 */
export async function distillExemplarsPipeline(input: {
  domain: string;
  tenantId: string;
  rulePackDigest: string;
  modelEpoch: string;
  exemplars: ExemplarInput[];
  deconstructor: ExemplarDeconstructor;
  allowedSourceMatcher?: (source: string) => boolean;
  allowedArchetypes?: string[];
  sensitiveLiterals?: string[];
  synthesizeSkillPack?: boolean;
  skillPackName?: string;
  defaultLabel: DualSecurityLabel;
  sovereigntyClass?: VerificationSovereigntyClass;
  goalPattern?: string;
}): Promise<{
  acceptedExemplarIds: string[];
  rejectedExemplars: RejectedExemplarRecord[];
  lessonDrafts: VeteranLessonDraft[];
  candidateSkillPack?: ConsolidatedSkillPack;
  isolatedRefCount: number;
}> {
  const vault = new UntrustedPayloadVault();
  const sensitiveLiterals = input.sensitiveLiterals ?? [];
  const acceptedExemplarIds: string[] = [];
  const rejectedExemplars: RejectedExemplarRecord[] = [];
  const lessonDrafts: VeteranLessonDraft[] = [];
  const acceptedRecords: Array<{
    exemplarId: string;
    source: string;
    code: string;
    replicatedPattern: string;
    deconstructedMechanism: string;
    distilledPrinciple: string;
    intentKeywords: string[];
    paramKeys: string[];
    fingerprint: string;
  }> = [];

  for (const ex of input.exemplars) {
    // 1. 來源白名單過濾
    if (input.allowedSourceMatcher && !input.allowedSourceMatcher(ex.source)) {
      rejectedExemplars.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code: 'E_EXEMPLAR_SOURCE_DENIED',
        reason: `來源 "${ex.source}" 不在白名單內`,
      });
      continue;
    }

    // 2. CaMeL 物理隔離：外部 rawArtifact 必先入庫 UntrustedPayloadVault
    const untrustedLabel: DualSecurityLabel = {
      integrityLevel: 'untrusted',
      confidentialityClearance: structuredClone(input.defaultLabel.confidentialityClearance),
      provenanceDagRoot: createHash('sha256')
        .update(`${input.domain}\0${input.tenantId}\0exemplar\0${ex.exemplarId}`, 'utf8')
        .digest('hex'),
      ancestorSourceIds: [...input.defaultLabel.ancestorSourceIds],
    };
    const ref = vault.store(`exemplars.${ex.exemplarId}.rawArtifact`, ex.rawArtifact, untrustedLabel);
    const vaultEntry = vault.getRaw(ref.refId);
    if (!vaultEntry) {
      rejectedExemplars.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code: 'E_EPISTEMIC_TAINT_VIOLATION',
        reason: '無法自隔離保險庫讀取未信任範例',
      });
      continue;
    }

    // 3. 隔離拆解（Replicate -> Deconstruct）＋ 確定性去汙點閘口
    try {
      const rawOut = await input.deconstructor({
        exemplarId: ex.exemplarId,
        source: ex.source,
        category: ex.category,
        rawArtifact: vaultEntry.rawValue,
        refId: ref.refId,
      });

      const declassifiedCode = declassifyExtractedValue<string>({
        refId: ref.refId,
        rawExtraction: rawOut.principleCode,
        schema: { kind: 'regex_bounded', pattern: '^[A-Z0-9_:-]{2,64}$', maxLength: 64 },
        verifiedBy: 'apprenticeship-code-declassifier',
      });

      if (input.allowedArchetypes && input.allowedArchetypes.length > 0) {
        declassifyExtractedValue<string>({
          refId: ref.refId,
          rawExtraction: rawOut.classifiedArchetype,
          schema: { kind: 'enum', allowedValues: input.allowedArchetypes },
          verifiedBy: 'apprenticeship-archetype-declassifier',
        });
      }

      const replicatedPattern = assertCleanTextField(
        'replicatedPattern',
        rawOut.replicatedPattern,
        sensitiveLiterals,
      );
      const deconstructedMechanism = assertCleanTextField(
        'deconstructedMechanism',
        rawOut.deconstructedMechanism,
        sensitiveLiterals,
      );
      const distilledPrinciple = assertCleanTextField(
        'distilledPrinciple',
        rawOut.distilledPrinciple,
        sensitiveLiterals,
      );

      const intentKeywords = Array.from(
        new Set(
          (rawOut.intentKeywords ?? [])
            .map((k) => compactSingleLine(String(k), 40).toLowerCase())
            .filter(Boolean),
        ),
      ).sort();
      const paramKeys = Array.from(
        new Set(
          (rawOut.paramKeys ?? [])
            .map((k) => compactSingleLine(String(k), 48))
            .filter(Boolean),
        ),
      ).sort();

      const guidanceRaw =
        deconstructedMechanism === distilledPrinciple || !deconstructedMechanism
          ? `[EXEMPLAR ${declassifiedCode.extracted}] ${distilledPrinciple}`
          : `[EXEMPLAR ${declassifiedCode.extracted}] ${distilledPrinciple} (mechanism: ${deconstructedMechanism})`;
      const guidance = compactSingleLine(guidanceRaw, 1200);
      const fingerprint = computeLessonFingerprint({
        domain: input.domain,
        tenantId: input.tenantId,
        kind: 'apprenticeship',
        triggerCodes: [declassifiedCode.extracted],
        paramKeys,
      });

      const goalPattern = compactSingleLine(
        input.goalPattern ?? (intentKeywords.join(' ') || ex.category || 'apprenticeship'),
        48,
      );

      lessonDrafts.push({
        domain: input.domain,
        tenantId: input.tenantId,
        fingerprint,
        kind: 'apprenticeship',
        triggerCodes: [declassifiedCode.extracted],
        goalPattern,
        paramKeys,
        guidance,
        resolvedDiffPaths: [],
        status: 'active',
        rulePackDigest: input.rulePackDigest,
      });

      acceptedExemplarIds.push(ex.exemplarId);
      acceptedRecords.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code: declassifiedCode.extracted,
        replicatedPattern,
        deconstructedMechanism,
        distilledPrinciple,
        intentKeywords,
        paramKeys,
        fingerprint,
      });
    } catch (err) {
      const code =
        err instanceof EpistemicSecurityError ? err.code : 'E_APPRENTICESHIP_DECONSTRUCT_FAILED';
      rejectedExemplars.push({
        exemplarId: ex.exemplarId,
        source: ex.source,
        code,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 4. 選配組裝為候選 ConsolidatedSkillPack（接軌 Holdout -> Canary -> Active / CUSUM 淘汰）
  let candidateSkillPack: ConsolidatedSkillPack | undefined;
  const shouldSynthesize = (input.synthesizeSkillPack ?? true) && acceptedRecords.length > 0;
  if (shouldSynthesize) {
    const allKeywords = Array.from(
      new Set(acceptedRecords.flatMap((r) => r.intentKeywords)),
    ).sort();
    const allParamKeys = Array.from(new Set(acceptedRecords.flatMap((r) => r.paramKeys))).sort();
    const boundLessonFingerprints = Array.from(
      new Set(acceptedRecords.map((r) => r.fingerprint)),
    ).sort();
    const canonicalSop = acceptedRecords.map(
      (r, idx) =>
        `${idx + 1}. [${r.code}] 複刻結構「${r.replicatedPattern}」→ 拆解機制「${r.deconstructedMechanism}」→ 套用原則：${r.distilledPrinciple}`,
    );

    const skillHash = createHash('sha256')
      .update(
        `${input.domain}\0${input.tenantId}\0apprenticeship\0${boundLessonFingerprints.join(',')}\0${input.rulePackDigest}`,
        'utf8',
      )
      .digest('hex')
      .slice(0, 12);
    const now = new Date().toISOString();

    candidateSkillPack = {
      skillId: `skill-appr-${skillHash}`,
      tenantId: input.tenantId,
      domain: input.domain,
      name:
        input.skillPackName?.trim() ||
        `apprenticeship_${allKeywords[0] ?? 'craft'}_${skillHash.slice(0, 6)}`,
      sovereigntyClass: input.sovereigntyClass ?? 'class_b_grounded',
      triggerSpec: {
        intentKeywords: allKeywords.length > 0 ? allKeywords : ['apprenticeship'],
        requiredStatePredicates: [],
        paramKeyPatterns: allParamKeys,
      },
      boundActionIds: [],
      boundToolIds: [],
      boundLessonFingerprints,
      canonicalSop,
      mutuallyExclusiveWith: [],
      securityLabel: structuredClone(input.defaultLabel),
      ablationMetrics: {
        evaluatedModelEpoch: input.modelEpoch,
        passRateDeltaBps: 0,
        medianStepsDelta: 0,
        p99LatencyDeltaMs: 0,
        causalShapleyGain: 0.25,
        eValue: 1,
      },
      eProcess: createInitialEProcess(),
      cusum: createInitialCusum(),
      validatedRuleDigest: input.rulePackDigest,
      state: 'candidate',
      createdAt: now,
      updatedAt: now,
    };
  }

  return {
    acceptedExemplarIds,
    rejectedExemplars,
    lessonDrafts,
    candidateSkillPack,
    isolatedRefCount: vault.size(),
  };
}
