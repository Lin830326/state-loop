# State-Loop 架構演進施工藍圖（Next-Session Handoff Roadmap）

> **文件定位**：本文件整理自 469 檔（7.494 GB）異質生醫研究資料庫實戰案例之工程覆盤，專供下一個 Coding Session 直接接續在 `state-loop` 倉庫中分 3 個獨立 PR 落地實作。
> **實證來源參考**：`D:\研究資料\WISP1_整理工作區\docs\StateLoop_BioResearch_CaseStudy_Paper.md` 與本機常駐技能 `C:\Users\USER\.gemini\config\skills\bio-research-curator\SKILL.md`。

---

## 0. 下一個 Session 一句話啟動指引

下次開啟新對話時，可直接貼上以下指令啟動對應 PR：

- 「請閱讀 `docs/evolution-roadmap-v4.md` 與 `AGENTS.md`，幫我實作 **PR 1（`src/kernel/grounded-verifier.ts`）** 並補齊單元測試，確保 `npm run spec:check` 與 `npm test` 全綠。」
- 「請閱讀 `docs/evolution-roadmap-v4.md` 與 `AGENTS.md`，幫我實作 **PR 2（`src/kernel/external-bridge.ts` 與版本化 Outbox Canary）** 並通過全部測試。」
- 「請閱讀 `docs/evolution-roadmap-v4.md` 與 `AGENTS.md`，幫我實作 **PR 3（`src/kernel/skill-portability.ts`）** 並通過全部測試。」

---

## 1. 不可違反的倉庫紅線（施工前必讀）

所有 PR 必須 100% 遵守 `AGENTS.md` 與 `tests/architecture.test.ts` 的硬約束：

1. **零外部 npm 依賴**：`package.json` 的 `dependencies` 與 `devDependencies` 永遠保持 `{}`，僅使用 Node `>= 24` 原生模組（`node:child_process`、`node:crypto`、`node:fs/promises`、`node:sqlite`、`node:test`、`node:assert/strict`）。
2. **純 Headless 與完全領域無關**：`src/core/` 與 `src/kernel/` 嚴禁出現任何特定領域詞彙（不得出現 `prism`、`wb`、`biomedical`、`pptx` 等字眼，亦不可出現 `tests/architecture.test.ts` 中 `FORBIDDEN_DOMAIN_TERMS`），且不可引入 `src/server/`。
3. **鎖定的 8 張 SQLite 治理表欄位不可破壞**：`kernel_versions`、`kernel_transactions`、`kernel_observations`、`kernel_candidates`、`kernel_actions`、`kernel_outbox`、`kernel_fencing_watermarks`、`kernel_lessons` 的欄位清單由 `tests/architecture.test.ts` 嚴格鎖定；新增屬性一律序列化於既有 `payload_json` 中，或透過 `src/kernel/assets.ts` 的既有機制管理。
4. **向後相容既有公開 API**：不可破壞 `registerEffectHandler()`、`fulfill()`、`learnFromExemplars()` 等既有簽章。
5. **完成必跑驗證**：每個 PR 完成後皆須通過：
   - `npm run spec:check`
   - `alang cas status --store .alang-cas --compact`
   - `npm test`

---

## 2. PR 1：內建「批次接觸表實證驗收」為一級驗證原語 ✅ 已實作

### 2.1 背景與目標
在實戰中，面對數十張輸出頁面或上百張影像，逐張送進多模態模型驗收會造成 Token 暴增；將 $N$ 個標的拼為 1 張接觸表（Contact Sheet）進行批次審核，可用極低 Token 精準攔截重疊、偏移與缺漏。本 PR 在 **完全不引入任何圖像處理套件** 的前提下，於 `src/kernel/` 提供領域無關的標準化 `StateValidator<TState>` 工廠（對齊 `aesa-types.ts` 中既有的 `VerificationSovereigntyClass = 'class_b_grounded'`）。

### 2.2 預計新增／修改檔案
- **新增**：`src/kernel/grounded-verifier.ts`
- **新增**：`tests/grounded_verifier.test.ts`
- **修改**：`src/index.ts`（匯出新介面與 `createBatchGroundedValidator`）

### 2.3 核心介面設計（`src/kernel/grounded-verifier.ts`）

```ts
import type { ValidationIssue, ValidationReport } from '../core/types.ts';
import type { StateValidator } from './types.ts';

export interface GroundedAuditItem {
  itemId: string;
  label: string;
  artifactPath: string;
  metadata?: Record<string, unknown>;
}

export interface BatchAuditFinding {
  itemId: string;
  passed: boolean;
  severity: 'error' | 'warning';
  code: string;
  message: string;
}

export interface BatchGroundedSheetResult {
  sheetPath: string;
  sheetSha256: string;
}

export interface BatchGroundedValidatorOptions<TState> {
  validatorName: string;
  /** 1. 從狀態前後差異萃取出本次需驗收的標的清單 */
  selectItems: (ctx: {
    before: TState;
    after: TState;
    params: Record<string, unknown>;
  }) => GroundedAuditItem[];
  /** 2. 外部注入拼盤器（可呼叫任意本機 CLI/渲染器將 N 個標的合成 1 張接觸表） */
  composeBatchSheet: (items: GroundedAuditItem[]) => Promise<BatchGroundedSheetResult>;
  /** 3. 外部注入審核器（多模態 LLM、幾何檢查器或人工審核） */
  inspectBatchSheet: (input: {
    sheetPath: string;
    sheetSha256: string;
    items: GroundedAuditItem[];
  }) => Promise<BatchAuditFinding[]>;
  /** 每張拼盤上限（預設 12） */
  maxItemsPerSheet?: number;
  /** 選配：當所有批次皆通過時回呼（可銜接 capability.ts 簽發 verifier Ed25519 CapabilityToken） */
  onAllBatchesPassed?: (summary: {
    validatorName: string;
    itemCount: number;
    sheetDigests: string[];
  }) => Promise<void> | void;
}

export function createBatchGroundedValidator<TState>(
  options: BatchGroundedValidatorOptions<TState>,
): StateValidator<TState>;
```

### 2.4 關鍵行為與閉環連動
- 自動依 `maxItemsPerSheet` 切批（例如 25 個標的僅觸發 3 次 `composeBatchSheet` ＋ `inspectBatchSheet`，而非 25 次）。
- 若 `selectItems` 回傳空陣列，直接回傳 `{ ok: true, issues: [] }`（0 額外成本）。
- 所有 `passed === false` 的異常轉為標準 `ValidationIssue`（`code: GROUNDED:<validatorName>:<code>`，訊息附帶 `[sheet:<sha256前8碼>]` 供追溯）。
- 支援選配 `requireExplicitVerdictPerItem: true`，若批次內任一標的未獲審核器回報，自動觸發 `GROUNDED:<validatorName>:MISSING_VERDICT` 阻斷漏審。
- 與 `StateKernel.fulfill()` 聯動：`validateStateWithValidators()` 已對齊語意，僅含 `severity === 'warning'` 時放行提交並完整保留於 `tx.validation.issues`；當 `severity === 'error'` 阻斷 `commit` 後，失敗細節自動進入 Planner 的 `previousErrors` 觸發自癒修正，修正通過後自動沉澱為 `VeteranLesson` 寫入 `kernel_lessons`。

### 2.5 驗收測試矩陣（`tests/grounded_verifier.test.ts`）
1. 空變更批次跳過驗證（0 次 `composeBatchSheet` 呼叫）。
2. 25 個標的搭配 `maxItemsPerSheet: 12` 正確切分為 3 批（12 / 12 / 1）。
3. 審核發現 `error` 時阻斷 `StateKernel.fulfill()` 提交，並確認 Planner 收到 `GROUNDED:...` 錯誤回饋完成自癒且蒸餾出 `VeteranLesson`。
4. 審核僅有 `warning` 時放行提交但保留告警記錄；全部通過時觸發 `onAllBatchesPassed` 並帶回正確的 `sheetDigests`。

---

## 3. PR 2：將外部確定性工具鏈納入 `StateKernel` 演化閉環（Tier-2 Attested CLI ＋ 版本化 Outbox Canary） ✅ 已實作

### 3.1 背景與目標
目前 `StateKernel` 的自動結晶僅涵蓋 `ZeroCapabilityRuntime` 內的純記憶體 JS/WASM（`tier0_wasm` / `tier1_isolate`），而實務中許多「踩坑後寫出的確定性腳本」（如本機 Python/CLI 解析器、舊版桌面軟體自動化橋接器）無法進入內核的 `SHA-256` 防竄改校驗、Canary 分流、`e-Process` 轉正與 `CUSUM` 漂移隔離閉環。

本 PR 建立兩條完全領域無關的外接管線：
1. **唯讀計算下推工具（`tier2_attested_cli`）**：擴展 `CanonicalReadOnlyTool.tier` 支援經雜湊簽章認證之外部唯讀子行程。
2. **版本化 Outbox 副作用執行器（Versioned EffectHandler）**：在保留既有 `registerEffectHandler()` 100% 相容的前提下，新增支援多版本 Canary 分流、統計轉正與自動回退舊版之 `registerVersionedEffectHandler()`。

### 3.2 預計新增／修改檔案
- **新增**：`src/kernel/external-bridge.ts`
- **修改**：`src/kernel/aesa-types.ts`（擴展 `CanonicalReadOnlyTool.tier` 與新增選配 `externalBridge?: AttestedExternalBridgeSpec`）
- **修改**：`src/kernel/types.ts`（新增 `VersionedEffectHandlerRegistration` 與 `EffectHandlerEvolutionState` 型別）
- **修改**：`src/kernel/kernel.ts`（新增 `invokeReadOnlyTool` 對 `tier2_attested_cli` 之派發、`registerVersionedEffectHandler()`、`getEffectHandlerStatus()`，以及 `dispatchPendingEffects()` 的 Canary 分流＋`e-Process`/`CUSUM` 遙測與失敗自動回退）
- **修改**：`src/index.ts`（匯出新模組與型別）
- **新增**：`tests/external_bridge_evolution.test.ts`

### 3.3 核心介面設計（`src/kernel/external-bridge.ts`）

```ts
import type { DeclassifierSchema } from './aesa-types.ts';

export interface AttestedExternalBridgeSpec {
  bridgeId: string;
  version: string;
  /** 允許執行的主程式（由宿主白名單控制，絕不使用 shell: true） */
  executable: string;
  /** 選配：腳本檔路徑與預期 SHA-256；若提供則每次執行前強制核對防竄改 */
  scriptPath?: string;
  expectedScriptSha256?: string;
  /** 固定旗標參數；動態業務輸入一律透過 stdin JSON 傳遞防注入 */
  fixedArgs: string[];
  capabilityMode: 'read_only_inspector' | 'outbox_effect';
  timeoutMs: number;
  maxOutputBytes?: number;
  /** 選配：對回傳標量強制過 CaMeL 去汙點結構檢查 */
  outputDeclassifier?: DeclassifierSchema;
}

export interface ExternalBridgeResult {
  ok: boolean;
  stdoutJson?: unknown;
  stderr?: string;
  exitCode: number | null;
  durationMs: number;
  verifiedScriptSha256?: string;
}

export function computeFileSha256(filePath: string): Promise<string>;
export function invokeAttestedBridge(
  spec: AttestedExternalBridgeSpec,
  stdinPayload: Record<string, unknown>,
  options?: { allowedExecutables?: string[] },
): Promise<ExternalBridgeResult>;
```

### 3.4 安全與演化機制細節
1. **零 Shell 注入**：一律使用 `node:child_process.spawn(spec.executable, args, { shell: false, windowsHide: true })`，透過 `stdin` 寫入 `JSON.stringify(stdinPayload)`，逾時自動終止子行程，超過 `maxOutputBytes` 立即中止。
2. **執行前雜湊驗真（Pre-Exec Attestation）**：若指定 `scriptPath` + `expectedScriptSha256`，每次呼叫前重算檔案 SHA-256；一旦外部腳本被意外改動或毀損，立刻拋出 `BRIDGE_DIGEST_MISMATCH` 並拒絕執行。
3. **版本化 Outbox Canary ＋ 自動熔斷回退**：
   - `registerVersionedEffectHandler(effectName, { handlerId, version, lifecycleState: 'active' | 'canary_active', bridgeSpec?, execute, compensate? })`
   - `dispatchPendingEffects()` 依 `canaryTrafficRatio`（預設 `0.2`，對 `effect.effectId` 做確定性雜湊）決定走 `canary_active` 或 `active`：
     - `canary_active` 成功：推進 `e-Process`（沿用既有 `likelihoodRatio = 1.8`，累計達 `1000` 自動轉正為新 `active`，舊版自動標記為 `superseded`）。
     - `canary_active` 失敗：推進 `CUSUM`，達警戒門檻自動打入 `quarantined`，且該筆 Outbox 標記 `failed_retryable`，下一輪重試自動切換由 `active` 舊版完成投遞，確保業務不中斷。

### 3.5 驗收測試矩陣（`tests/external_bridge_evolution.test.ts`）
使用 Node 自身（`process.execPath`）跑臨時 `.mjs` 腳本作為跨平台測試標的（不依賴 Python，確保 CI/Windows/Linux 皆 100% 通過）：
1. 正常 `tier2_attested_cli` 唯讀工具透過 SHA-256 驗真並回傳 JSON；竄改腳本 1 位元組後必須立即被 `BRIDGE_DIGEST_MISMATCH` 擋下。
2. 逾時腳本（例如 `setTimeout` 超過 `timeoutMs`）確實被中止回報錯誤，不殘留殭屍行程。
3. 版本化 Outbox：註冊 `v1 (active)` 與 `v2 (canary_active)`，確認分流命中後連續 12 筆成功將 `v2` 透過 `e-Process` 自動晉升為 `active`、將 `v1` 標為 `superseded`。
4. 版本化 Outbox 熔斷：註冊會拋錯的 `v3 (canary_active)`，確認 `CUSUM` 觸發將 `v3` 打入 `quarantined`，且重試時由 `active` 舊版成功完成 Outbox 補償／投遞。
5. 驗證舊版 `registerEffectHandler()` 與既有全部測試完全無破壞。

---

## 4. PR 3：`ConsolidatedSkillPack` ⇄ 外部 `SKILL.md` 雙向遷移橋 ✅ 已實作

### 4.1 背景與目標
`aesa-types.ts` 中的 `ConsolidatedSkillPack`（含 `name`、`triggerSpec`、`canonicalSop`、`boundActionIds`、`boundToolIds`、`boundLessonFingerprints`、`eProcess`）與 Agent 生態系常用的 `skills/<name>/SKILL.md` 套件結構高度同構。本 PR 提供純 Node 零依賴的雙向匯出／匯入工具，讓實戰驗證通過的技能能自動打包遷移至下一個領域，同時透過 `learnFromExemplars()` 與 `probation` 防止跨領域盲套。

### 4.2 預計新增／修改檔案
- **新增**：`src/kernel/skill-portability.ts`
- **修改**：`src/index.ts`（匯出 `exportActiveSkillPackToDir`、`importSkillDirAsApprenticeship` 與相關型別）
- **新增**：`tests/skill_portability.test.ts`

### 4.3 核心介面設計（`src/kernel/skill-portability.ts`）

```ts
import type { ActorContext } from '../core/types.ts';
import type { CanonicalReadOnlyTool, ConsolidatedSkillPack } from './aesa-types.ts';
import type { StateKernel } from './kernel.ts';
import type { VeteranLesson } from './types.ts';

export interface ExportSkillPackOptions {
  /** 預設僅允許匯出已轉正之 active 技能包（防未驗證草稿外流） */
  allowNonActive?: boolean;
  /** 選配：同時匯出的 A-Lang 規格文字 */
  alangSpecSource?: string;
  /** 選配：一併匯出關聯的 lessons 與 tier2 工具清單 */
  lessons?: VeteranLesson[];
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
  scripts: Array<{
    bridgeId: string;
    relativePath: string;
    sha256: string;
  }>;
}

/** 將轉正之 ConsolidatedSkillPack 匯出為標準 SKILL.md 目錄結構 */
export function exportActiveSkillPackToDir(
  pack: ConsolidatedSkillPack,
  outDir: string,
  options?: ExportSkillPackOptions,
): Promise<{ skillMdPath: string; manifestPath: string; manifest: PortableSkillManifest }>;

/** 將外部 SKILL.md 目錄安全匯入新 StateKernel（經 learnFromExemplars 降格為 candidate/probation） */
export function importSkillDirAsApprenticeship<TState>(
  kernel: StateKernel<TState>,
  actor: ActorContext,
  skillDir: string,
  options?: {
    allowedSourceMatcher?: (sourceId: string) => boolean;
    sensitiveLiterals?: string[];
  },
): Promise<{
  importedLessonIds: string[];
  candidateSkillId?: string;
  manifest?: PortableSkillManifest;
}>;
```

### 4.4 關鍵安全防線
- **匯出閘門**：`pack.state !== 'active'` 時（除非明確設定 `allowNonActive: true`）拒絕匯出，確保流出的 SOP 皆已通過 `e-Process >= 1000` 實證考驗。
- **匯入降格原則**：匯入新專案的 `StateKernel` 時，絕不直接寫成 `active`，而是透過既有的 `kernel.learnFromExemplars()` 執行 CaMeL 防注入與零常數外洩掃描（`ZeroMemorizationScanResult`），以 `kind: 'apprenticeship'` 與候選技能包進入新專案的 `probation` / Canary 驗證流程。

### 4.5 驗收測試矩陣（`tests/skill_portability.test.ts`）
1. 嘗試匯出 `canary_active` / `draft` 技能包預設被拒絕；`active` 技能包成功產出 `SKILL.md`（含合法 YAML frontmatter）、`references/lessons.md`、`resources/spec.alang` 與 `manifest.json`。
2. 將匯出的目錄匯入另一個全新 domain 的 `StateKernel`，確認成功建立 `apprenticeship` 經驗教訓與候選技能包（初始狀態絕非 `active`）。
3. 若 `SKILL.md` 被植入 `sensitiveLiterals`（模擬舊專案機密常數外洩），確認 `learnFromExemplars()` 防線如預期攔截。

---

## 5. 全案完成標準（Definition of Done）

PR 1–3 全數落地實作完成，並通過以下零退化驗收：

- [x] `npm run spec:check` 通過（`specs/run_lifecycle.alang` Z3 `--strict` 0 errors / 0 warnings）
- [x] `alang cas status --store .alang-cas --compact` 檢查通過
- [x] `npm test` 全部既有測試與新增測試 100% 通過（特別包含 `tests/architecture.test.ts` 架構純淨度、零依賴與 8 表欄位鎖定測試）
- [x] 同步更新 `AGENTS.md` 第 4 節精確 API 速查表與 `package.json` 測試腳本

---

## 6. 後續演進方向（v4.1 進展）

1. **版本化 Outbox 遙測跨重啟持久化** ✅ 已實作：於 `SqliteKernelStore` 新增通用表 `kernel_effect_handlers`（不觸碰鎖定 8 表），跨冷重啟延續 `e-Process`／`CUSUM` 與版本狀態（含 `quarantined` 熔斷不復活保護）。
2. **PR 1 + PR 2 + PR 3 串聯實戰 Pilot** ✅ 已實作：新增 `examples/pilots/v4-grounded-pipeline/demo.ts`（`npm run pilot:v4`）與 `tests/pilot_v4_grounded_pipeline.test.ts`。
3. **批次接觸表驗收憑證銜接**（待後續規劃）：在 `onAllBatchesPassed` 內建選配 Ed25519 `verifier` 簽章工廠，讓 `class_b_grounded` 實證結果可直接作為 `alang_flow` 不可自簽閘門的密碼學憑證。
