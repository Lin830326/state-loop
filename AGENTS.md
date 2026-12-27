# AGENTS.md — State-Loop Agent 整合與施工地圖

> 本文件為 **第一層軟導航地圖**（供 Coding Agent 與外部整合者在 30 秒內正確接入 State-Loop）。
> **第二層硬紅線** 由 `specs/run_lifecycle.alang`（Z3 證明）、`.alang-cas` 與 `tests/architecture.test.ts` 強制把關；任何對本倉庫的修改完成後，皆須通過 `npm run spec:check` 與 `npm test`。

---

## 1. 不可違反的專案紅線

- **零外部 npm 依賴**：`package.json` 的 `dependencies` 與 `devDependencies` 必須永遠為 `{}`，僅使用 Node `>= 24` 原生模組（`node:sqlite`、`node:crypto`、`node:worker_threads`、`node:vm`、`node:test`）。
- **核心純 Headless 與領域無關**：`src/core/` 與 `src/kernel/` 不得包含任何特定業務領域詞彙、不得引入 HTTP Server（`src/server` 禁止存在），且 SQLite 治理表欄位受 `tests/architecture.test.ts` 鎖定。
- **不改寫唯讀沙盒憲法**：`skills/SKILL.md` 僅供選配外部沙盒模式（`StateLoopEngine`）唯讀使用；內核演化資產一律結構化存於 SQLite（`kernel_actions` / `kernel_tools` / `kernel_skills` / `kernel_lessons`）。

---

## 2. 30 秒選型決策

| 場景 | 選用入口 | 說明 |
| :--- | :--- | :--- |
| **內嵌進 Node.js 應用狀態（首選）** | `StateKernel` (`src/kernel/kernel.ts`) | 直接治理任意 JSON State，支援 Draft/Verify/Commit/Rollback、0-Token 結晶、CaMeL 防注入、Outbox 補償與 SL-AESA v3 自主演化 |
| **異質語言控制面（Python / .NET / Java）** | `StateKernel` ＋ `HttpStateDriver` ＋ `createRemoteDomainValidator` (`src/kernel/remote.ts`) | Node 端跑滿血 `StateKernel` ＋ A-Lang，透過 HTTP/UDS 掛載既有異質系統之 System of Record 與專業計算驗證引擎 |
| **外部既有系統檔案橋接** | `StateLoopEngine` (`src/core/engine.ts`) | 透過唯讀 `/input`、`/context` 與 `/output` + `verify-output` 沙盒執行 |

---

## 3. 最小可跑通 `StateKernel` 接線骨架

```ts
import {
  AlangRulePack,
  SqliteKernelStore,
  SqliteStateDriver,
  StateKernel,
} from './src/index.ts';
import type { ActorContext } from './src/index.ts';

// 1. 載入 A-Lang 規格（compileFromFile 會自動採用檔案內 (module "...") 當名稱）
const pack = await AlangRulePack.compileFromFile('./specs/my_policy.alang');

// 2. 建立狀態驗證器（注意：itemMapper 第二參數是 index，不是 ctx）
const validator = pack.createListRuleValidator(
  'my_rule_name',
  (ctx) => ctx.after.items,
  (item, _index) => ({ path: `items.${item.id}`, input: { amount: item.amount } }),
);

// 3. 建立內核（開啟自動結晶、唯一參數鍵自動快路徑與自動遙測）
// 狀態與稽核紀錄共享同一個 store（多行程安全、跨重啟持久化）
const store = new SqliteKernelStore('./my-domain.sqlite');
const driver = new SqliteStateDriver({ domain: 'my-domain', store, initialState: { items: [] } });
const kernel = new StateKernel({
  driver,
  store,
  governanceMode: 'direct_tx',          // 或 'approval_gate' | 'alang_flow'
  rulePacks: [pack],
  validators: [validator],
  crystallizationMode: 'auto',
  crystallizationThreshold: 3,
  actionMatchStrategy: 'param_keys_unique',
  autoTelemetry: true,                  // 預設 true：自動寫 Trace 並驅動 e-Process / CUSUM
  canaryTrafficRatio: 0.2,              // 預設 0.2：對 canary_active 工具/技能確定性分流
});

// 4. 選配：註冊 Outbox 副作用與回滾補償（注意鍵名為 effectName，處理器傳 { execute, compensate? } 物件）
//    StateKernelOptions 內傳入：
//    effectExtractor: ({ tx }) => tx.afterState ? [{ effectName: 'sync_summary', payload: { version: tx.nextVersion } }] : [],
kernel.registerEffectHandler('sync_summary', {
  execute: async (effect) => { /* 提交後派發外部副作用 */ },
  compensate: async (effect) => { /* undo 後呼叫 dispatchPendingEffects() 會觸發補償 */ },
});

// 5. 執行業務目標（優先走已結晶 0-Token Action，未命中或撞邊界才進 Planner 自癒）
const actor: ActorContext = {
  userId: 'u1',
  tenantId: 't1',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'state:rollback'],
  rlsScope: {},
};

const res = await kernel.fulfill({
  actor,
  goal: '新增一筆資料',
  params: { id: 'A-1', amount: 500 },
  planner: async (ctx) => ({
    // 必須是純函式表達式 (state, params, actions) => nextState（禁止 fs/fetch/process/Date.now/Math.random）
    transformCode: `(s, p) => ({ ...s, items: [...s.items, { id: String(p.id), amount: Number(p.amount) }] })`,
    tokensUsed: 120,
  }),
});
// 注意：狀態在 res.tx.status（'committed' | 'staged' | 'failed'），不是 res.status

// 6. 若有註冊 effectExtractor + registerEffectHandler，提交或 undo 後派發 Outbox
await kernel.dispatchPendingEffects(actor.tenantId);

// 7. 結束時釋放資源
kernel.close();
await pack.dispose();
```

接線規則：

- 要落盤就用 `SqliteStateDriver` 並與 `StateKernel` 共享同一個 `SqliteKernelStore`，或直接用 `createGuardedKernel({ initialState, dbPath })`。
- `InMemoryStateDriver` 只用於純記憶體（不給 `dbPath`／`store`）。搭配持久化儲存會拋 `E_VOLATILE_STATE_WITH_PERSISTENT_STORE`；若確定只有單一行程、只需保存經驗／Action，才傳 `allowVolatileState: true`。
- 自訂驅動器（`HttpStateDriver`、宿主 adapter）不受此限制。

---

## 4. 最容易猜錯的精確 API 速查表

| 需求 | 正確簽章（請勿憑直覺改名） |
| :--- | :--- |
| 編譯 `.alang` 檔案 | `await AlangRulePack.compileFromFile(filePath, { name?, baseDir? })`（優先取 `(module "...")`） |
| 編譯 `.alang` 字串 | `await AlangRulePack.compileFromSource(name, source, { baseDir? })` |
| 陣列規則驗證器 | `pack.createListRuleValidator(ruleName, (ctx) => items, (item, index) => ({ path, input }))` |
| 取得 Agent 上下文 | `await kernel.getAgentContext(actor, { goal?, params?, sessionId? })` → `{ state, stateVersion, rulesSource, availableActions, veteranLessons, activeSkills?, untrustedRefs?, untrustedVault? }` |
| `fulfill()` 回傳形狀 | `{ tx: { status, error, beforeState, afterState }, route, attempts, totalTokensUsed, fastFailed?, fastFailCodes?, supersededAction?, distilledLesson?, telemetry? }`（可設 `nonRetryableErrorCodes` 啟用純輸入紅線 0-Token 秒拒、`actionMatchStrategy: 'intent_and_param_keys'` 啟用同參數鍵多動作意圖分流與反義動詞硬否決，以及 `autoSupersedeOnFallback: true` 啟用嚴格超集回歸熱升級） |
| Outbox 萃取與註冊 | `effectExtractor: ({ tx, actor, flowEffects }) => [{ effectName, payload, maxAttempts? }]` ＋ `kernel.registerEffectHandler(effectName, { execute, compensate? })` |
| 派發 Outbox 副作用 | `await kernel.dispatchPendingEffects(tenantId?)`（**不是** `dispatchOutbox`） |
| 一鍵回滾上一版 | `await kernel.undo(actor, reason, expectedCurrentVersion?)`（回傳還原後 `TState`；帶版本時，主狀態已前進會拋 `StaleTransactionError`） |
| MCP 寫入契約 | `sl_commit` / `sl_undo` 必帶 `expectedVersion`（= `sl_get_context` 或前一次寫入回傳的 `currentVersion`），缺少或非整數回 `E_EXPECTED_VERSION_REQUIRED`，過期回 `status: 'conflict'` |
| MCP 規則核准 | `state-loop mcp` 只載入 `.state-loop/kernel.sqlite` 裡核准過的規則；改 `.alang` 或 `project.json` 不會生效，只回報 `rulesDrift`。收緊用 `sl_evolve_rules`；放寬或改設定由人在終端機執行 `state-loop rules approve`（代理不可代為執行）。帳本缺少核准紀錄時拒絕載入（`E_RULE_APPROVAL_MISSING`） |
| Inspector UI | `startStateKernelInspector({ dbPath, approverId? })`：以 `launchUrl`（含啟動密鑰）開頁；`/api/approve` 的 `decision` 僅 `approve`/`reject`，簽核人只取自 `approverId`（CLI `--approver`）；`/api/undo` 必帶 `expectedVersion`，過期回 409 |
| CaMeL 隔離去汙點萃取 | `const { extracted, declassifiedTo } = await kernel.extractDeclassifiedField({ vault, refId, schema, verifiedBy, qLlmExtractor: ({ rawValue, schema }) => ... })` |
| 規格熱升級（Z3 演化） | `await kernel.evolveRulePacks(nextPacks, nextValidators, actor, { archiveStaleLessons?: true })`（回傳含 `archivedLessonIds`、`probationToolIds`、`probationSkillIds`） |
| 模型代際升級掃描 | `kernel.onModelEpochUpgraded(newModelEpoch)`（**不是** `upgradeModelEpoch`） |
| 臨摹外部範例學習（師承閉環） | `await kernel.learnFromExemplars({ actor, exemplars, deconstructor, allowedSourceMatcher?, allowedArchetypes?, sensitiveLiterals?, synthesizeSkillPack? })`（CaMeL 隔離防注入 → `VeteranLesson (kind: 'apprenticeship')` ＋候選 `ConsolidatedSkillPack`） |
| 離線因果睡眠整理技能 | `kernel.consolidateSkills({ actor, minCooccurrence, rulePackDigest: 'current', modelEpoch: 'current', maxTraceAgeMs })` |
| Probation 重考結案 | `kernel.listProbationAssets(tenantId)` / `kernel.resolveToolProbation(...)` / `kernel.resolveSkillProbation(..., { archiveBoundLessonsOnRetire?: true })` / `await kernel.runProbationAblation({ actor, assetKind, assetId, cases, toolProbeParams? })` |
| 遠端異質狀態驅動器（HTTP / UDS） | `new HttpStateDriver({ domain, entityId?, baseUrl?, socketPath?, endpoints?, readMethod?, headers?, getHeaders?, timeoutMs? })`（支援 `readSnapshot`、`expectedRevisionTag` 與 HTTP 409 → `StaleTransactionError`）。`entityId`：一個驅動器服務多份資料時填 `(actor) => 代號`，整個領域只有一份資料時填固定字串；分不清楚時還原會拋 `E_ROLLBACK_ENTITY_AMBIGUOUS` |
| 遠端領域確定性驗證器（HTTP / UDS） | `createRemoteDomainValidator({ name?, baseUrl?, socketPath?, endpoint?, headers?, timeoutMs?, onTransportError?: 'fail_closed' \| 'throw' })` |
| 批次接觸表實證驗收器（Class-B） | `createBatchGroundedValidator({ validatorName, selectItems, composeBatchSheet, inspectBatchSheet, maxItemsPerSheet?, requireExplicitVerdictPerItem?, onAllBatchesPassed? })`（純 `warning` 放行並保留於 `tx.validation.issues`） |
| Tier-2 雜湊驗真外部 CLI 橋接器 | `await invokeAttestedBridge(spec, stdinPayload, { allowedExecutables? })` / `kernel.registerAttestedExternalTool(...)` / `await kernel.invokeReadOnlyTool(...)`（防竄改 `BRIDGE_DIGEST_MISMATCH`＋零 Shell 注入） |
| 版本化 Outbox Canary 與熔斷 | `kernel.registerVersionedEffectHandler(effectName, { handlerId, version, lifecycleState, bridgeSpec?, execute, compensate? })` ＋ `kernel.getEffectHandlerStatus(effectName?)` ＋ `await kernel.dispatchPendingEffects(tenantId?, { canaryTrafficRatio? })` |
| 技能包 ⇄ `SKILL.md` 雙向遷移橋 | `await exportActiveSkillPackToDir(pack, outDir, { allowNonActive?, alangSpecSource?, lessons?, tools? })` / `await importSkillDirAsApprenticeship(kernel, actor, skillDir, { allowedSourceMatcher?, sensitiveLiterals?, skillPackName? })` |
| AI Desktop 標準 MCP Server（stdio） | `npm run mcp`（`src/mcp/cli.ts`）或 `createStateLoopMcpServer(options)`（`src/mcp/server.ts`，零外部依賴，提供 `sl_init_project`～`sl_probe_sandbox` 11 個通用工具） |
| Zero-Config 開箱保護工廠與自動推導 | `await createGuardedKernel({ preset, initialState, declarativeRules?, verifyRulesWithAlang?, sandboxFallbackMode? })` / `inferFieldLabelsFromSampleState(...)` / `createDeclarativeRuleValidator(...)` / `emitAlangSpecFromDeclarativeRule(...)`（`src/kernel/presets.ts`） |
| 雙 Sandbox 共存探測與降級策略 | `await probeSandboxCoexistence({ timeoutMs?, fallbackMode? })` ＋ `runtimeLimits: { fallbackMode: 'fail_closed' \| 'vm_isolated_fallback' }`（或環境變數 `SL_SANDBOX_FALLBACK=vm_isolated_fallback`）（`src/kernel/runtime.ts`） |

---

## 5. Top 6 實戰避坑備忘（Gotchas）

1. **沙盒禁止非確定性 API**：Planner 輸出的 `transformCode` 執行於 `ZeroCapabilityRuntime`，禁止 `Date.now()`、`new Date()`、`Math.random()`、`fs`、`fetch`、`process`、`eval`；深拷貝可用內建 `structuredClone(state)`。
2. **自然語言 `goal` 與同參數鍵多動作路由**：預設 `actionMatchStrategy` 為 `'exact_name'`；若 `goal` 為自然語言且單一參數形狀對應單一動作，設 `actionMatchStrategy: 'param_keys_unique'`；若同一組參數鍵對應多組對立動作（如 `add_dependency` vs `remove_dependency`、`grant_role` vs `revoke_role`），請設 `actionMatchStrategy: 'intent_and_param_keys'`（內建中英分詞、反義動詞硬否決與嚴格唯一最高分，遇平手絕不猜測）。若結晶後的 Action 遇到長尾新格式需升級為涵蓋舊＋新樣本的超集，可開啟 `autoSupersedeOnFallback: true`（須 100% 通過所有歷史觀測樣本與新樣本回歸才原地升級）。
3. **CaMeL 雙域汙點隔離預設開啟**：`fieldLabels` 為**路徑映射物件**（不是陣列），例如 `{ 'items[*].note': { integrityLevel: 'untrusted', confidentialityClearance: { tenantId, requiredPermissions: ['snapshot:read'], rlsScopeTag: 'note' }, provenanceDagRoot: 'root', ancestorSourceIds: [1] } }`。`getAgentContext()` 會自動將該欄位替換為 `{ __opaqueUntrustedRef: true, refId, ... }`，原始值存於 `ctx.untrustedVault`；萃取請走 `extractDeclassifiedField()`：
   - `schema` 判別鍵為 `kind`（`{ kind: 'enum', allowedValues: [...] }`、`{ kind: 'int_range', min, max }`、`{ kind: 'regex_bounded', pattern, maxLength }`）；
   - `qLlmExtractor` 入參為 `{ rawValue, schema }` 物件，回傳值在 `.extracted`（不是 `.value`）。
4. **`e-Process` 轉正門檻為 1000（$p < 0.001$）**：資產過 `BurnableHoldoutPool` 進入 `canary_active` 後，預設單次成功 `likelihoodRatio = 1.8`，需連續 **12 筆**線上成功樣本（$1.8^{12} \approx 1156.8 \ge 1000$）才會自動轉正為 `active`。
5. **Canary 遙測路徑差異**：`fulfill()` 走 0-Token Action 快路徑時不呼叫 `getAgentContext()`，因此 Canary 技能包的線上抽樣由慢路徑任務驅動；Canary 唯讀工具則可透過 `fulfill({ usedToolIds })` 或 Planner 回傳 `usedToolIds` 自動累計成敗。
6. **規則熱升級連動**：呼叫 `evolveRulePacks()` 會自動比對同名 `(memory ...)` 做 Z3 4 態證明（未授權放寬必拒）、預設歸檔舊規格自動筆記（保留 `manual_note`）、重驗舊 Action，並將舊工具與技能打入 `probation`；後續務必呼叫 `runProbationAblation()` 決定重返 `active`、淘汰為 `superseded` 或隔離為 `quarantined`。

---

## 6. 範例與驗證路標

- **完整全閉環實戰範本（推薦對照）**：`examples/pilots/site-change-order/app.ts`、`examples/pilots/site-change-order/demo.ts`（執行 `npm run pilot:site`）
- **臨摹師承 + 2.5D 行銷前端範本**：`examples/pilots/market-pulse-app/apprenticeship.ts`、`examples/pilots/market-pulse-app/app.ts`（執行 `npm run pilot:market`）
- **雙異質內嵌基礎範本**：`examples/embedded-apps/demo-kernel.ts`（執行 `npm run demo:kernel`）
- **SL-AESA v3 五大閉環與臨摹師承測試**：`tests/aesa_v3_closed_loop.test.ts`、`tests/apprenticeship_loop.test.ts`
- **接外部 OpenAI / Ollama LLM**：`createOpenAICompatiblePlanner()`（`src/kernel/planner.ts`）
- **開源授權**：全倉採 **Apache License 2.0**（見 `LICENSE` 與 `NOTICE`），所有核心安全防線（CaMeL 雙域隔離、多模型共識、Ed25519 委派吊銷）與 SL-AESA v3 自主演化引擎皆完整開源。
- **alang 版本**：需 `alang >= 2.4.1`（常數 `MIN_ALANG_VERSION`，舊版回 `E_ALANG_VERSION_UNSUPPORTED`）。
- **flow 閘門主體**：`human` / `verifier` 閘門只認宿主填入的 `ActorContext.principalKind`（預設 `'agent'`）或受信任公鑰簽發的 `CapabilityToken`；不可取自 agent 參數。
- **agent 不可自己核准**：宿主必須為 agent 填 `ActorContext.principalKind: 'agent'`，且不得授予 `state:approve`。`approveTransaction()` 只拒絕明確標為 `'agent'` 者（`E_AGENT_APPROVAL_FORBIDDEN`）；未填視為宿主自行把關。每筆事務只接受一次決策，改判須先 `rebaseTransaction()`。
- **必跑驗證指令**：
  - `npm run spec:check`（驗證 `specs/*.alang` Z3 `--strict`）
  - `alang cas status --store .alang-cas --compact`（檢視結晶記憶帳本紅線）
  - `npm test`（執行全部測試套件，含架構純淨度與零依賴檢查）
