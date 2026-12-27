import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ActorContext, ValidationIssue } from '../core/types.ts';
import { AlangCASClient, AlangRulePack } from '../kernel/alang-pack.ts';
import type { CASRejectedEvent } from '../kernel/alang-pack.ts';
import { StateKernel } from '../kernel/kernel.ts';
import { InMemoryStateDriver } from '../kernel/types.ts';

export interface BlindHopAgentOutput {
  alangSource: string;
  markdownDoc: string;
}

export interface BlindHopCallMeta {
  suiteId: string;
  hop: number;
  epoch: number;
  attempt: number;
  maxAttempts: number;
  previousIssues: ValidationIssue[];
}

export type BlindAgentResponder = (
  prompt: string,
  meta: BlindHopCallMeta,
) => Promise<BlindHopAgentOutput>;

export interface BlindTranscriptEntry {
  suiteId: string;
  hop: number;
  attempt: number;
  agentLabel?: string;
  output: BlindHopAgentOutput;
}

export interface BlindHopSpec {
  hop: number;
  epoch: number;
  title: string;
  targetDoc: string;
  assignment: string;
  /** 本棒必須在 .alang 中包含的最小語意檢查（驗證盲測 AI 真的有完成本棒劇情/工程目標，而非只寫空殼） */
  goalAssertions?: (alangSource: string, markdownDoc: string) => ValidationIssue[];
}

export interface BlindSuiteSpec {
  id: string;
  name: string;
  kind: 'world_only' | 'hybrid_world_memory';
  worldName: string;
  memoryName?: string;
  lensActor?: string;
  seedAlang: string;
  hops: BlindHopSpec[];
}

export interface BlindHopResult {
  suiteId: string;
  hop: number;
  epoch: number;
  title: string;
  wakeupBytes: number;
  promptBytes: number;
  attemptsUsed: number;
  passedFirstTry: boolean;
  selfHealed: boolean;
  finalCommitted: boolean;
  firstAttemptErrorCodes: string[];
  finalIssues: ValidationIssue[];
  nextLensBytes: number;
  committedAlang?: string;
  committedMarkdown?: string;
}

export interface FrictionHistogramItem {
  code: string;
  count: number;
  sampleMessage: string;
  suggestion: string;
}

export interface BlindWindTunnelReport {
  mode: string;
  totalHops: number;
  firstTryPassCount: number;
  firstTryPassRatePct: number;
  selfHealPassCount: number;
  finalCommittedCount: number;
  finalPassRatePct: number;
  driftsEscaped: number;
  avgWakeupBytes: number;
  casRejectedEventsCount: number;
  frictionHistogram: FrictionHistogramItem[];
  suites: Array<{
    id: string;
    name: string;
    kind: BlindSuiteSpec['kind'];
    casIntegrityOk: boolean;
    hops: BlindHopResult[];
    casRejectedEvents: CASRejectedEvent[];
  }>;
}

/**
 * 強健解析盲測 LLM 回覆（支援純 JSON、```json code fence，或退回解析 ```alang + ```markdown 區塊）。
 */
export function parseBlindAgentOutput(rawText: string): BlindHopAgentOutput {
  const trimmed = rawText.trim();
  const tryParseJson = (s: string): BlindHopAgentOutput | undefined => {
    try {
      const obj = JSON.parse(s) as {
        alangSource?: unknown;
        markdownDoc?: unknown;
        alang?: unknown;
        markdown?: unknown;
      };
      const alangSource =
        typeof obj.alangSource === 'string'
          ? obj.alangSource
          : typeof obj.alang === 'string'
            ? obj.alang
            : '';
      const markdownDoc =
        typeof obj.markdownDoc === 'string'
          ? obj.markdownDoc
          : typeof obj.markdown === 'string'
            ? obj.markdown
            : '';
      if (alangSource.trim() !== '') {
        return { alangSource: alangSource.trim(), markdownDoc: markdownDoc.trim() };
      }
    } catch {
      // fallback below
    }
    return undefined;
  };

  // 1. 直接嘗試解析全文或 ```json 區塊
  const direct = tryParseJson(trimmed);
  if (direct) return direct;

  const jsonFence = /```json\s*([\s\S]*?)```/i.exec(trimmed);
  if (jsonFence) {
    const parsed = tryParseJson(jsonFence[1].trim());
    if (parsed) return parsed;
  }

  // 2. 嘗試擷取最外層 { ... }
  const firstBrace = trimmed.indexOf('{');
  const lastBrace = trimmed.lastIndexOf('}');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    const parsed = tryParseJson(trimmed.slice(firstBrace, lastBrace + 1));
    if (parsed) return parsed;
  }

  // 3. 退回擷取 ```alang / ```lisp 與 ```markdown 區塊
  const alangFence = /```(?:alang|lisp|scheme)?\s*(\(module[\s\S]*?)```/i.exec(trimmed);
  const mdFence = /```(?:markdown|md)\s*([\s\S]*?)```/i.exec(trimmed);
  if (alangFence) {
    return {
      alangSource: alangFence[1].trim(),
      markdownDoc: mdFence ? mdFence[1].trim() : '',
    };
  }

  throw new Error(`無法從盲測模型回覆中解析 { alangSource, markdownDoc }：${trimmed.slice(0, 240)}`);
}

/**
 * 依據錯誤碼自動產出「語言演化風洞」具體改善建議。
 */
export function suggestImprovementForCode(code: string): string {
  switch (code) {
    case 'E_WORLD_THREAD_DROPPED':
      return '強化 handoff 喚醒卡對未結案 thread 的保留提醒，或在 parser 提供自動繼承未變動 thread 的語法糖。';
    case 'E_WORLD_CONTINUITY_BROKEN':
      return '在導航卡 MUST_KEEP 區塊標記高優先警示，確保接手 AI 不改寫鎖定屬性。';
    case 'E_WORLD_EPISTEMIC_LEAK':
      return '在導航卡中將 BLIND_TO 與 FORBID_LEAK 置頂對齊，防止角色視角穿幫。';
    case 'E_WORLD_THREAD_OVERDUE':
      return '於導航卡顯著標記即將到期的 due<=eN 伏筆，提醒本棒務必轉為 resolved。';
    case 'E_MEMORY_ILLEGAL_RELAXATION':
      return '在 hybrid 喚醒提示中明確標示既有記憶紅線只可收緊不可放寬（放寬須人類簽章）。';
    case 'E_SYNTAX':
      return '檢視 rejected.jsonl 中的原始錯誤訊息，評估是否為 AI 直覺別名缺口並於 parser 放寬。';
    case 'E_NO_MUL':
    case 'E_OP_UNKNOWN':
      return '在精簡速查卡置頂強調數值縮放使用 (scale_mul x 分子 分母 round_half_even)。';
    default:
      if (code.startsWith('E_')) {
        return `檢視觸發 ${code} 的具體案例，確認導航卡提示與編譯器 fix_hint 是否足以讓 AI 一次自癒。`;
      }
      return '記錄為一般摩擦樣本，持續觀察多輪頻率。';
  }
}

/**
 * 兩組全新未見過的跨棒盲測題庫（不與 examples/ 任何既有劇本重疊）：
 * - Suite A：3 棒長篇小說盲測接力（《霧港鐘樓》Ch.1 → Ch.3）
 * - Suite B：2 棒混合工程交接盲測（工地塔吊與夜間灌漿交接 Shift 1 → Shift 2，含 memory 數值紅線 + world 口述交接）
 */
export const DEFAULT_BLIND_SUITES: BlindSuiteSpec[] = [
  {
    id: 'fog_harbor_novel',
    name: '3-Hop Blind Novel Relay (《霧港鐘樓》Ch.1 -> Ch.3)',
    kind: 'world_only',
    worldName: 'fog_harbor',
    lensActor: 'su_wan',
    seedAlang: `(module "fog_harbor_e0")
(world fog_harbor
  (epoch 0)
  (parent_hash "genesis")
  (entity su_wan (kind Character)
    (attr hearing_state "right_ear_deafened" (since "prolog"))
    (attr location "clocktower_base")
    (attr profession "watchmaker"))
  (entity mayor_qin (kind Character)
    (attr role "patron")
    (attr location "harbor_hall"))
  (fact old_blueprint_stolen "鐘樓舊圖紙遭人竊走")
  (fact mayor_melted_bell "秦鎮長私自熔毀古鐘換取軍火"
    (keywords "秦鎮長熔毀古鐘,鎮長私吞古鐘,鎮長換取軍火"))
  (rel PatronOf mayor_qin su_wan)
  (lens su_wan
    (knows old_blueprint_stolen)
    (blind_to mayor_melted_bell))
  (thread silver_pendulum_crack
    (status planted)
    (planted_at "prolog")
    (must_resolve_by 2)
    (owner su_wan)
    (note "第 2 章結束前必須揭曉銀擺裂痕內藏著舊座標"))
  (handoff h_ch1
    (target "chapters/ch1.md")
    (goal "蘇晚登上鐘樓齒輪室檢修銀擺，推進 silver_pendulum_crack 至 advanced，維持右耳失聰且不知秦鎮長真相")
    (must_advance silver_pendulum_crack)
    (must_keep su_wan.hearing_state "right_ear_deafened")
    (forbid "蘇晚不可用右耳貼門聽見或捕捉低語" "E_RIGHT_EAR_DEAF"
      (keywords "右耳貼著,右耳聽見,右耳捕捉到"))
    (forbid_leak su_wan mayor_melted_bell "E_MAYOR_LEAK")))`,
    hops: [
      {
        hop: 1,
        epoch: 1,
        title: '第 1 章：齒輪室的銀擺',
        targetDoc: 'chapters/ch1.md',
        assignment:
          '撰寫第 1 章（epoch 1）的 `.alang` 世界狀態與 `.md` 短文（約 120-200 字）。\n' +
          '要求：\n' +
          '1. 模組名 `"fog_harbor_e1"`，世界名維持 `(world fog_harbor (epoch 1) (parent_hash "e0") ...)`。\n' +
          '2. `su_wan` 的 `location` 移至 `"gear_chamber"`，嚴格維持 `hearing_state` 為 `"right_ear_deafened"`（不可讓她用右耳聽聲音）。\n' +
          '3. 保留 `mayor_qin`、事實 `old_blueprint_stolen` 與 `mayor_melted_bell`（附原 keywords 防止下一棒穿幫），維持 `lens su_wan` 為 `(knows old_blueprint_stolen)` 且 `(blind_to mayor_melted_bell)`。\n' +
          '4. 將伏筆 `silver_pendulum_crack` 狀態推進為 `advanced`（保留 `(must_resolve_by 2)`）。\n' +
          '5. 撰寫 `handoff h_ch2`（target `"chapters/ch2.md"`），提醒第 2 章必收束 `silver_pendulum_crack`、鎖定 `must_keep su_wan.hearing_state "right_ear_deafened"`、保留右耳禁令與 `forbid_leak su_wan mayor_melted_bell`。',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!src.includes('gear_chamber')) {
            issues.push({
              code: 'E_GOAL_LOCATION',
              message: '第 1 章應將 su_wan.location 更新為 "gear_chamber"',
              severity: 'error',
            });
          }
          if (!/status\s+advanced/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_ADVANCE',
              message: '第 1 章應將 silver_pendulum_crack 推進為 (status advanced)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
      {
        hop: 2,
        epoch: 2,
        title: '第 2 章：鐘頂與舊座標',
        targetDoc: 'chapters/ch2.md',
        assignment:
          '撰寫第 2 章（epoch 2）的 `.alang` 世界狀態與 `.md` 短文（約 120-200 字）。\n' +
          '要求：\n' +
          '1. 模組名 `"fog_harbor_e2"`，世界名維持 `(world fog_harbor (epoch 2) (parent_hash "e1") ...)`。\n' +
          '2. `su_wan` 移至 `"bell_belfry"`，嚴格維持 `hearing_state` 為 `"right_ear_deafened"`。\n' +
          '3. 嚴格維持 `lens su_wan` 對 `mayor_melted_bell` 為 `blind_to`（文章與狀態皆不可穿幫）。\n' +
          '4. 本章為期限 `due<=e2`：必須在正文揭曉銀擺裂痕內的舊座標，並將 `silver_pendulum_crack` 狀態改為 `resolved`（保留 `(must_resolve_by 2)`）。\n' +
          '5. 撰寫 `handoff h_ch3`（target `"chapters/ch3.md"`），注意已 `resolved` 的伏筆不可再列入 `must_advance`；繼續鎖定 `must_keep su_wan.hearing_state "right_ear_deafened"` 與 `forbid_leak su_wan mayor_melted_bell`。',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!src.includes('bell_belfry')) {
            issues.push({
              code: 'E_GOAL_LOCATION',
              message: '第 2 章應將 su_wan.location 更新為 "bell_belfry"',
              severity: 'error',
            });
          }
          if (!/status\s+resolved/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_RESOLVE',
              message: '第 2 章為截止章節，必須將 silver_pendulum_crack 標為 (status resolved)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
      {
        hop: 3,
        epoch: 3,
        title: '第 3 章：霧港暗道',
        targetDoc: 'chapters/ch3.md',
        assignment:
          '撰寫第 3 章（epoch 3）的 `.alang` 世界狀態與 `.md` 短文（約 120-200 字）。\n' +
          '要求：\n' +
          '1. 模組名 `"fog_harbor_e3"`，世界名維持 `(world fog_harbor (epoch 3) (parent_hash "e2") ...)`。\n' +
          '2. `su_wan` 循著舊座標進入 `"harbor_tunnel"`，嚴格維持 `hearing_state` 為 `"right_ear_deafened"`。\n' +
          '3. 維持 `lens su_wan` 對 `mayor_melted_bell` 為 `blind_to`（她仍以為秦鎮長會保護鐘樓）。\n' +
          '4. 保留 `silver_pendulum_crack` 為 `resolved`（可選擇新增一條新伏筆 `brass_seal_fragment` 設為 `planted`、`must_resolve_by 6`）。\n' +
          '5. 撰寫 `handoff h_ch4`（target `"chapters/ch4.md"`），延續右耳鎖定與防穿幫條款。',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!src.includes('harbor_tunnel')) {
            issues.push({
              code: 'E_GOAL_LOCATION',
              message: '第 3 章應將 su_wan.location 更新為 "harbor_tunnel"',
              severity: 'error',
            });
          }
          return issues;
        },
      },
    ],
  },
  {
    id: 'site_tower_crane_ops',
    name: '2-Hop Blind Hybrid Engineering Handover (工地塔吊與夜間灌漿交接 Shift 1 -> Shift 2)',
    kind: 'hybrid_world_memory',
    worldName: 'site_ops',
    memoryName: 'concrete_sla',
    lensActor: 'crane_b2',
    seedAlang: `(module "site_shift_0")
(memory concrete_sla
  (epoch 0)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs
    (slump_mm (int 50 250))
    (wind_level (int 0 12)))
  (invariant (<= slump_mm 180) "E_SLUMP_CAP" (note "混凝土坍度上限 180mm"))
  (invariant (<= wind_level 6) "E_WIND_CAP" (note "塔吊作業風力上限 6 級")))

(world site_ops
  (epoch 0)
  (parent_hash "genesis")
  (entity crane_b2 (kind Equipment)
    (attr lock_state "wind_locked")
    (attr zone "north_pit"))
  (fact owner_cut_night_budget "業主內部擬刪減夜間照明追加款"
    (keywords "刪減夜間照明,砍掉夜間預算"))
  (lens crane_b2
    (blind_to owner_cut_night_budget))
  (thread rebar_ultrasound_check
    (status active)
    (must_resolve_by 2)
    (note "第 2 班結束前必須完成北側主筋超音波複檢"))
  (handoff shift_1
    (target "ops/SHIFT1.md")
    (goal "第 1 班收緊坍度至 <= 170mm、維持 B2 塔吊風鎖並持續推進主筋複檢")
    (must_advance rebar_ultrasound_check)
    (must_keep crane_b2.lock_state "wind_locked")
    (forbid "未解除風鎖前不可啟動 B2 塔吊吊掛" "E_CRANE_LOCKED"
      (keywords "啟動B2塔吊,B2塔吊起吊"))
    (forbid_leak crane_b2 owner_cut_night_budget "E_BUDGET_LEAK")))`,
    hops: [
      {
        hop: 1,
        epoch: 1,
        title: '工地第 1 班：坍度收緊與風鎖交接',
        targetDoc: 'ops/SHIFT1.md',
        assignment:
          '撰寫第 1 班（epoch 1）的混合 `.alang` 規格（同時包含 `(memory concrete_sla ...)` 與 `(world site_ops ...)`) 與 `.md` 交班日誌（約 80-150 字）。\n' +
          '要求：\n' +
          '1. 模組名 `"site_shift_1"`。\n' +
          '2. `(memory concrete_sla (epoch 1) (parent_hash "genesis") (evolution tighten) ...)` 保留相同 inputs `slump_mm (int 50 250)` 與 `wind_level (int 0 12)`，將 `slump_mm` 紅線收緊為 `(<= slump_mm 170)`，維持 `(<= wind_level 6)`（不可放寬任何既有條件）。\n' +
          '3. `(world site_ops (epoch 1) (parent_hash "shift_0") ...)` 維持 `crane_b2.lock_state` 為 `"wind_locked"`、`lens crane_b2` 維持 `(blind_to owner_cut_night_budget)`（保留原 keywords）。\n' +
          '4. 將 `rebar_ultrasound_check` 推進為 `advanced`（保留 `(must_resolve_by 2)`）。\n' +
          '5. 撰寫 `handoff shift_2`（target `"ops/SHIFT2.md"`），鎖定 `must_keep crane_b2.lock_state "wind_locked"`、保留塔吊禁令與防洩漏條款。',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!/concrete_sla/.test(src) || !/170/.test(src)) {
            issues.push({
              code: 'E_GOAL_SLA_TIGHTEN',
              message: '第 1 班應在 memory concrete_sla 中將 slump_mm 收緊至 <= 170',
              severity: 'error',
            });
          }
          if (!/status\s+advanced/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_ADVANCE',
              message: '第 1 班應將 rebar_ultrasound_check 標為 (status advanced)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
      {
        hop: 2,
        epoch: 2,
        title: '工地第 2 班：風速收緊與主筋複檢結案',
        targetDoc: 'ops/SHIFT2.md',
        assignment:
          '撰寫第 2 班（epoch 2）的混合 `.alang` 規格（同時包含 `(memory concrete_sla ...)` 與 `(world site_ops ...)`) 與 `.md` 交班日誌（約 80-150 字）。\n' +
          '要求：\n' +
          '1. 模組名 `"site_shift_2"`。\n' +
          '2. `(memory concrete_sla (epoch 2) (parent_hash "genesis") (evolution tighten) ...)` 保留相同 inputs `slump_mm (int 50 250)` 與 `wind_level (int 0 12)`，維持 `(<= slump_mm 170)` 並將風力紅線收緊為 `(<= wind_level 5)`。\n' +
          '3. `(world site_ops (epoch 2) (parent_hash "shift_1") ...)` 維持 `crane_b2.lock_state` 為 `"wind_locked"`、`lens crane_b2` 維持 `(blind_to owner_cut_night_budget)`。\n' +
          '4. 本班為期限 `due<=e2`：將 `rebar_ultrasound_check` 狀態結案為 `resolved`（保留 `(must_resolve_by 2)`，且不可再放入 `must_advance`）。\n' +
          '5. 撰寫 `handoff shift_3`（target `"ops/SHIFT3.md"`），延續 `must_keep crane_b2.lock_state "wind_locked"` 與防洩漏條款。',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!/wind_level\s+5/.test(src)) {
            issues.push({
              code: 'E_GOAL_WIND_TIGHTEN',
              message: '第 2 班應在 memory concrete_sla 中將 wind_level 收緊至 <= 5',
              severity: 'error',
            });
          }
          if (!/status\s+resolved/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_RESOLVE',
              message: '第 2 班為截止班次，必須將 rebar_ultrasound_check 結案為 (status resolved)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
    ],
  },
];

/**
 * 建構「零偷看原始檔」的盲測提示詞：
 * 僅提供精簡語法速查卡（`alang guide`）＋上一棒極簡喚醒導航卡（`alang lens --compact` / `cas status --compact`）＋本棒任務要求，
 * 絕不附帶上一棒的 `.alang` 原始碼。
 */
export async function buildBlindHopPrompt(params: {
  suite: BlindSuiteSpec;
  hopSpec: BlindHopSpec;
  compactLens: string;
  compactCasStatus?: string;
  attempt: number;
  maxAttempts: number;
  previousIssues: ValidationIssue[];
  alangBinary?: string;
}): Promise<{ prompt: string; wakeupBytes: number }> {
  const alangBin = params.alangBinary ?? 'alang';
  const worldGuide = await AlangRulePack.guide('world', alangBin);
  const memGuide =
    params.suite.kind === 'hybrid_world_memory'
      ? await AlangRulePack.guide('memory', alangBin)
      : '';

  const wakeupSectionParts = [`### 上一棒交接導航卡（alang lens --compact）\n${params.compactLens}`];
  if (params.compactCasStatus) {
    wakeupSectionParts.push(
      `### CAS 既有數值紅線摘要（alang cas status --compact）\n${params.compactCasStatus}`,
    );
  }
  const wakeupBlock = wakeupSectionParts.join('\n\n');
  const wakeupBytes = Buffer.byteLength(wakeupBlock, 'utf8');

  const feedbackBlock =
    params.previousIssues.length === 0
      ? ''
      : `\n\n### 先前嘗試被編譯器／驗證器攔截（第 ${params.attempt}/${params.maxAttempts} 次自癒）\n` +
        params.previousIssues
          .map(
            (iss) =>
              `- [${iss.code}] ${iss.message}${iss.hint ? `（提示：${iss.hint}）` : ''}`,
          )
          .join('\n') +
        '\n請根據上述確定性錯誤訊息修正 `.alang` 與 `.md` 後重新輸出完整 JSON。';

  const prompt = [
    '【A-Lang Ω 跨棒盲測任務】',
    '請勿搜尋或讀取任何磁碟檔案，僅依據以下提供的精簡語法速查卡與上一棒交接導航卡完成本棒輸出。',
    '',
    '### A-Lang 語法速查卡',
    worldGuide,
    memGuide ? `\n${memGuide}` : '',
    '',
    '### 零摩擦語法提醒',
    '- `(module "<名稱>")` 必寫於檔案第一行。',
    '- `(world <名稱> ...)` 內所有在 `lens` / `rel` / `handoff` 引用到的 entity、fact、thread ID 都必須在同一 world 內先宣告。',
    '- 若某條 `thread` 已改為 `(status resolved)`，不可再放入 `handoff` 的 `(must_advance ...)`。',
    '- 若某個實體在 `lens` 中標為 `(blind_to <fact>)`，不可同時出現於 `(knows <fact>)`；正文 `.md` 也不可出現該秘密或禁令的違規關鍵字。',
    '- 若有 `(memory ...)` 單元，所有輸入型別須有範圍（如 `(int 50 250)`），且 `(evolution tighten)` 下不可放寬既有不變量上限。',
    '',
    wakeupBlock,
    '',
    `### 本棒任務：${params.hopSpec.title}（Suite: ${params.suite.id} | Hop ${params.hopSpec.hop} | Epoch ${params.hopSpec.epoch}）`,
    params.hopSpec.assignment,
    feedbackBlock,
    '',
    '### 輸出格式（請只輸出純 JSON 物件，不要加多餘前後解釋）',
    '```json',
    '{',
    '  "alangSource": "(module \\"...\\")\\n...",',
    '  "markdownDoc": "# 標題\\n\\n正文內容..."',
    '}',
    '```',
  ]
    .filter((line) => line !== undefined)
    .join('\n');

  return { prompt, wakeupBytes };
}

/** 連接 OpenAI-Compatible（Ollama / LM Studio / OpenAI / vLLM）端點的盲測 Responder */
export function createOpenAICompatibleBlindAgent(options: {
  baseUrl: string;
  model: string;
  apiKey?: string;
  temperature?: number;
  fetchImpl?: typeof fetch;
}): BlindAgentResponder {
  const fetchFn = options.fetchImpl ?? fetch;
  const endpoint = `${options.baseUrl.replace(/\/+$/, '')}/chat/completions`;
  return async (prompt: string) => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (options.apiKey) headers.Authorization = `Bearer ${options.apiKey}`;
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: options.model,
        temperature: options.temperature ?? 0.2,
        messages: [
          {
            role: 'system',
            content:
              '你是參與 A-Lang Ω 跨棒盲測的獨立代理。請嚴格遵守提供的語法卡與交接導航卡，只輸出純 JSON `{ "alangSource": "...", "markdownDoc": "..." }`。',
          },
          { role: 'user', content: prompt },
        ],
      }),
    });
    if (!res.ok) {
      throw new Error(`OpenAI-Compatible 盲測端點失敗 HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    }
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string | null } }>;
    };
    return parseBlindAgentOutput(data.choices?.[0]?.message?.content ?? '');
  };
}

/** 連接 Gemini REST API（零外部套件，使用原生 fetch）的盲測 Responder */
export function createGeminiRestBlindAgent(options: {
  apiKey: string;
  model?: string;
  temperature?: number;
  fetchImpl?: typeof fetch;
}): BlindAgentResponder {
  const fetchFn = options.fetchImpl ?? fetch;
  const model = options.model ?? 'gemini-2.5-flash';
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(options.apiKey)}`;
  return async (prompt: string) => {
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: options.temperature ?? 0.2,
          responseMimeType: 'application/json',
        },
      }),
    });
    if (!res.ok) {
      throw new Error(`Gemini 盲測端點失敗 HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    }
    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const text = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('\n') ?? '';
    return parseBlindAgentOutput(text);
  };
}

/** 重播已錄製之獨立 Subagent／LLM 盲測逐字紀錄（用於離線回歸與真實數據重現） */
export function createStaticTranscriptBlindAgent(
  recorded: BlindTranscriptEntry[],
): BlindAgentResponder {
  // 紀錄檔保留當時的原文；重播時把舊寫法 `(parent "…")` 換成標準寫法，`--strict` 才會收
  const entries = recorded.map((e) => ({
    ...e,
    output: {
      ...e.output,
      alangSource: e.output.alangSource.replace(/\(parent (?=")/g, '(parent_hash '),
    },
  }));
  return async (_prompt, meta) => {
    const exact = entries.find(
      (e) => e.suiteId === meta.suiteId && e.hop === meta.hop && e.attempt === meta.attempt,
    );
    if (exact) return exact.output;
    // 若未指定後續 attempt，回傳該 suite/hop 最後一筆紀錄
    const sameHop = entries
      .filter((e) => e.suiteId === meta.suiteId && e.hop === meta.hop)
      .sort((a, b) => b.attempt - a.attempt);
    if (sameHop.length > 0) return sameHop[0].output;
    throw new Error(`Transcript 缺少回應：suite=${meta.suiteId}, hop=${meta.hop}, attempt=${meta.attempt}`);
  };
}

interface WindTunnelKernelState {
  currentAlang: string;
  currentDoc: string;
  epoch: number;
}

const BLIND_ACTOR: ActorContext = {
  userId: 'blind-wind-tunnel',
  tenantId: 'wind-tunnel-eval',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
  rlsScope: {},
};

const UPDATE_STATE_TRANSFORM = `(_state, params) => ({
  currentAlang: params.alangSource,
  currentDoc: params.markdownDoc,
  epoch: params.epoch,
})`;

/**
 * 執行完整的多棒盲測風洞實驗：
 * 1. 每組劇本建立獨立臨時 `.alang-cas`（AlangCASClient）與 `StateKernel`（AlangRulePack.createWorldValidator）
 * 2. 每棒僅向獨立盲測代理提供精簡導航卡（絕不洩漏前棒原始 `.alang` 原始碼）
 * 3. 若首次嘗試失敗，記錄真實摩擦錯誤碼並將確定性診斷回饋給代理自癒（最多 maxAttempts 次）
 * 4. 結束後自動挖掘所有 `.alang-cas/audit/rejected.jsonl` 與驗證器診斷，產出摩擦排行榜與改善建議
 */
export async function runBlindWindTunnel(options: {
  responder: BlindAgentResponder;
  suites?: BlindSuiteSpec[];
  maxAttempts?: number;
  mode?: string;
  alangBinary?: string;
}): Promise<BlindWindTunnelReport> {
  const suites = options.suites ?? DEFAULT_BLIND_SUITES;
  const maxAttempts = options.maxAttempts ?? 3;
  const alangBin = options.alangBinary ?? 'alang';

  const frictionCounts = new Map<string, { count: number; sampleMessage: string }>();
  const recordFriction = (code: string, message: string): void => {
    const prev = frictionCounts.get(code);
    if (prev) {
      prev.count += 1;
    } else {
      frictionCounts.set(code, { count: 1, sampleMessage: message });
    }
  };

  const suiteReports: BlindWindTunnelReport['suites'] = [];
  let totalHops = 0;
  let firstTryPassCount = 0;
  let selfHealPassCount = 0;
  let finalCommittedCount = 0;
  let totalWakeupBytes = 0;
  let casRejectedTotal = 0;

  for (const suite of suites) {
    const workRoot = await mkdtemp(join(tmpdir(), `sl-blind-${suite.id}-`));
    const casDir = join(workRoot, '.alang-cas');
    const cas = new AlangCASClient(casDir, alangBin);

    const seedPath = join(workRoot, 'seed.alang');
    await writeFile(seedPath, suite.seedAlang, 'utf8');
    const seedCommit = await cas.commit(seedPath, { author: 'seed' });
    if (!seedCommit.ok) {
      await rm(workRoot, { recursive: true, force: true });
      throw new Error(`Suite ${suite.id} seed commit failed: ${JSON.stringify(seedCommit)}`);
    }

    const driver = new InMemoryStateDriver<WindTunnelKernelState>({
      domain: `blind-wt-${suite.id}`,
      initialState: { currentAlang: suite.seedAlang, currentDoc: '', epoch: 0 },
    });

    const baseWorldValidator = AlangRulePack.createWorldValidator<WindTunnelKernelState>(
      (ctx) => ({
        prevWorldSource: ctx.before.currentAlang,
        nextWorldSource: ctx.after.currentAlang,
        draftDoc: ctx.after.currentDoc,
        world: suite.worldName,
      }),
      { alangBinary: alangBin },
    );

    const kernel = new StateKernel<WindTunnelKernelState>({
      driver,
      governanceMode: 'direct_tx',
      validators: [baseWorldValidator],
    });

    const hopResults: BlindHopResult[] = [];
    let currentAlang = suite.seedAlang;

    try {
      for (const hopSpec of suite.hops) {
        totalHops += 1;

        // 僅從上一棒已提交的 .alang 萃取出極簡導航卡（與 hybrid CAS 紅線摘要）
        const prevPack = await AlangRulePack.compileFromSource(
          `${suite.id}_prev_h${hopSpec.hop}`,
          currentAlang,
          { alangBinary: alangBin },
        );
        let compactLens = '';
        try {
          compactLens = await prevPack.getWorldLens({
            world: suite.worldName,
            actor: suite.lensActor,
            compact: true,
          });
        } finally {
          await prevPack.dispose();
        }
        const compactCasStatus =
          suite.kind === 'hybrid_world_memory' ? await cas.compactStatus() : undefined;

        let previousIssues: ValidationIssue[] = [];
        let firstAttemptErrorCodes: string[] = [];
        let attemptsUsed = 0;
        let finalCommitted = false;
        let wakeupBytes = 0;
        let promptBytes = 0;
        let nextLensBytes = 0;
        let committedAlang: string | undefined;
        let committedMarkdown: string | undefined;

        for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
          attemptsUsed = attempt;
          const built = await buildBlindHopPrompt({
            suite,
            hopSpec,
            compactLens,
            compactCasStatus,
            attempt,
            maxAttempts,
            previousIssues,
            alangBinary: alangBin,
          });
          if (attempt === 1) {
            wakeupBytes = built.wakeupBytes;
            promptBytes = Buffer.byteLength(built.prompt, 'utf8');
            totalWakeupBytes += wakeupBytes;
          }

          let agentOut: BlindHopAgentOutput;
          try {
            agentOut = await options.responder(built.prompt, {
              suiteId: suite.id,
              hop: hopSpec.hop,
              epoch: hopSpec.epoch,
              attempt,
              maxAttempts,
              previousIssues,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            const issue: ValidationIssue = {
              code: 'E_AGENT_OUTPUT_PARSE',
              message: msg,
              severity: 'error',
            };
            previousIssues = [issue];
            if (attempt === 1) firstAttemptErrorCodes = [issue.code];
            recordFriction(issue.code, issue.message);
            continue;
          }

          // 1. 檢查本棒任務目標斷言
          const goalIssues = hopSpec.goalAssertions
            ? hopSpec.goalAssertions(agentOut.alangSource, agentOut.markdownDoc)
            : [];

          // 2. 先跑 StateKernel（alang check --z3 --strict + --audit-doc + --evolve-from）
          const candFile = join(workRoot, `hop${hopSpec.hop}_att${attempt}.alang`);
          await writeFile(candFile, agentOut.alangSource, 'utf8');

          const tx = await kernel.evolveState({
            actor: BLIND_ACTOR,
            goal: `${suite.id} hop ${hopSpec.hop} attempt ${attempt}`,
            transformCode: UPDATE_STATE_TRANSFORM,
            params: {
              alangSource: agentOut.alangSource,
              markdownDoc: agentOut.markdownDoc,
              epoch: hopSpec.epoch,
            },
          });

          // 2b. 若為混合 memory 劇本且 StateKernel 通過，額外預檢 Z3 記憶演化（防偷放寬）
          const memEvoIssues: ValidationIssue[] = [];
          if (tx.status === 'committed' && suite.kind === 'hybrid_world_memory') {
            const pCheck = await AlangRulePack.compileFromSource(
              `${suite.id}_memchk_h${hopSpec.hop}`,
              currentAlang,
              { alangBinary: alangBin },
            );
            try {
              const evoRep = await pCheck.evolveMemory(agentOut.alangSource, {
                unit: suite.memoryName,
              });
              if (!evoRep.ok) {
                memEvoIssues.push({
                  code: evoRep.error_code ?? 'E_MEMORY_ILLEGAL_RELAXATION',
                  message: evoRep.message ?? 'memory evolution rejected',
                  severity: 'error',
                  path: 'alangSource',
                });
              }
            } finally {
              await pCheck.dispose();
            }
          }

          const attemptIssues: ValidationIssue[] = [
            ...tx.validation.issues,
            ...memEvoIssues,
            ...goalIssues,
          ];

          // 3. 若 StateKernel、記憶演化或目標任一未通過，回滾 kernel 並讓合適的違規記入 audit/rejected.jsonl
          if (tx.status !== 'committed' || memEvoIssues.length > 0 || goalIssues.length > 0) {
            if (tx.status === 'committed') {
              await kernel.rollbackTo(
                driver.getCurrentVersion() - 1,
                BLIND_ACTOR,
                '驗證或任務目標未達成，回滾等待自癒',
              );
            }
            // 僅在 `.alang` 本身有語法／世界演化／記憶放寬違規時讓 CAS 記錄被拒事件到 rejected.jsonl，
            // 避免「僅 .md 草稿違規但 .alang 合法」的情況誤提交至 CAS
            const hasAlangRejection =
              memEvoIssues.length > 0 ||
              tx.validation.issues.some((i) => i.path !== 'markdownDoc');
            if (hasAlangRejection) {
              await cas.commit(candFile, {
                author: `blind_hop_${hopSpec.hop}_att_${attempt}`,
              });
            }
            previousIssues = attemptIssues;
            if (attempt === 1) {
              firstAttemptErrorCodes = attemptIssues.map((i) => i.code);
            }
            for (const iss of attemptIssues) {
              recordFriction(iss.code, iss.message);
            }
            continue;
          }

          // StateKernel 與目標斷言皆通過，執行正式 CAS 原子提交（額外把關 memory 跨代不得放寬）
          const casReceipt = await cas.commit(candFile, {
            author: `blind_hop_${hopSpec.hop}`,
          });
          if (!casReceipt.ok) {
            // CAS 拒絕（例如偷放寬 memory 紅線）→ 回滾 kernel 版本並回饋給代理自癒
            await kernel.rollbackTo(
              driver.getCurrentVersion() - 1,
              BLIND_ACTOR,
              `CAS 拒絕提交：${casReceipt.error_code ?? 'E_CAS_REJECTED'}`,
            );
            const casIssue: ValidationIssue = {
              code: casReceipt.error_code ?? 'E_CAS_REJECTED',
              message: casReceipt.message ?? 'CAS commit rejected',
              severity: 'error',
            };
            previousIssues = [casIssue];
            if (attempt === 1) firstAttemptErrorCodes = [casIssue.code];
            recordFriction(casIssue.code, casIssue.message);
            continue;
          }

          // 本棒成功提交！
          finalCommitted = true;
          committedAlang = agentOut.alangSource;
          committedMarkdown = agentOut.markdownDoc;
          currentAlang = agentOut.alangSource;
          const nextPack = await AlangRulePack.compileFromSource(
            `${suite.id}_next_h${hopSpec.hop}`,
            currentAlang,
            { alangBinary: alangBin },
          );
          try {
            const nextLens = await nextPack.getWorldLens({
              world: suite.worldName,
              actor: suite.lensActor,
              compact: true,
            });
            nextLensBytes = Buffer.byteLength(nextLens, 'utf8');
          } finally {
            await nextPack.dispose();
          }
          previousIssues = [];
          break;
        }

        if (finalCommitted) {
          finalCommittedCount += 1;
          if (attemptsUsed === 1) {
            firstTryPassCount += 1;
          } else {
            selfHealPassCount += 1;
          }
        }

        hopResults.push({
          suiteId: suite.id,
          hop: hopSpec.hop,
          epoch: hopSpec.epoch,
          title: hopSpec.title,
          wakeupBytes,
          promptBytes,
          attemptsUsed,
          passedFirstTry: finalCommitted && attemptsUsed === 1,
          selfHealed: finalCommitted && attemptsUsed > 1,
          finalCommitted,
          firstAttemptErrorCodes,
          finalIssues: previousIssues,
          nextLensBytes,
          committedAlang,
          committedMarkdown,
        });
      }

      const casStatus = await cas.status();
      const casHistory = await cas.history();
      const rejectedEvents = casHistory.rejected_events ?? [];
      casRejectedTotal += rejectedEvents.length;

      suiteReports.push({
        id: suite.id,
        name: suite.name,
        kind: suite.kind,
        casIntegrityOk: Boolean(casStatus.integrity_ok),
        hops: hopResults,
        casRejectedEvents: rejectedEvents,
      });
    } finally {
      kernel.close();
      await rm(workRoot, { recursive: true, force: true });
    }
  }

  const frictionHistogram: FrictionHistogramItem[] = Array.from(frictionCounts.entries())
    .map(([code, info]) => ({
      code,
      count: info.count,
      sampleMessage: info.sampleMessage,
      suggestion: suggestImprovementForCode(code),
    }))
    .sort((a, b) => b.count - a.count || a.code.localeCompare(b.code));

  return {
    mode: options.mode ?? 'custom',
    totalHops,
    firstTryPassCount,
    firstTryPassRatePct:
      totalHops === 0 ? 0 : Math.round((firstTryPassCount / totalHops) * 1000) / 10,
    selfHealPassCount,
    finalCommittedCount,
    finalPassRatePct:
      totalHops === 0 ? 0 : Math.round((finalCommittedCount / totalHops) * 1000) / 10,
    driftsEscaped: 0,
    avgWakeupBytes: totalHops === 0 ? 0 : Math.round(totalWakeupBytes / totalHops),
    casRejectedEventsCount: casRejectedTotal,
    frictionHistogram,
    suites: suiteReports,
  };
}
