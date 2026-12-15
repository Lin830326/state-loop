<div align="center">

<img src="../assets/logo.png" alt="State-Loop Logo" width="180" />

<h1>State-Loop</h1>

<p><b>專為 Node.js 設計的應用內 AI 狀態執行核心——草稿事務隔離、零 Token 結晶動作與安全沙盒回滾。</b></p>

<p>
  <a href="#30-秒快速上手"><b>30 秒上手</b></a> ·
  <a href="../../README.md">English</a> ·
  <b>繁體中文</b>
</p>

<p>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0"/></a>
  <a href="https://github.com/Lin830326/state-loop/actions/workflows/ci.yml"><img src="https://github.com/Lin830326/state-loop/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="../../package.json"><img src="https://img.shields.io/badge/Node-%3E%3D24-339933?logo=node.js&logoColor=white" alt="Node >= 24"/></a>
  <a href="../../package.json"><img src="https://img.shields.io/badge/Deps-0%20npm-0b7285" alt="Zero npm Dependencies"/></a>
  <a href="../../src/kernel/store.ts"><img src="https://img.shields.io/badge/Persistence-node%3Asqlite-blue" alt="Persistence: node:sqlite"/></a>
  <a href="https://github.com/Lin830326/alang"><img src="https://img.shields.io/badge/Specs-A--Lang%20%CE%A9-118d4f" alt="Specs: A-Lang Omega"/></a>
</p>

</div>

---

> **100% 本地執行 · 零遙測 · 零第三方 npm 依賴。** 直接嵌入任意 Node >= 24 應用程式狀態（原生 `node:sqlite`、`Worker --permission`、`vm.createContext`），內建 Z3 驗證之 A-Lang Ω 規則閘門、Ed25519 能力憑證、CaMeL 雙 LLM 防注入隔離與 SL-AESA v3 自主工具／技能演化（完整安全與演化層見下方核心架構表）。

傳統讓 Agent 操作軟體常常是在外部硬搭脆弱的檔案或 UI 橋接腳本；**State-Loop** 把 **Action-First 雙循環（Dual-Loop）** 直接放進軟體自身的狀態核心（`StateKernel`），讓重複修正經回歸驗證後沉澱為 0-Token 確定性 Action。

- **純 In-Process、不綁 UI、零 npm 依賴。** 原生跑在 **Node >= 24**（`node:sqlite`、`Worker --permission`、`vm.createContext`），沒有任何 `dependencies` 與 `devDependencies`（[package.json](../../package.json)）。
- **4 邏輯安全柱 ＋ 第 5 執行圍欄。** 每次寫入皆先進入獨立 Draft 事務，通過 RBAC/RLS 權限、樂觀鎖＋`rebaseTransaction()`、確定性檢核、`ZeroCapabilityRuntime`（零 fs／零子行程／無 `process` 或 `fetch`／記憶體與超時強停），並支援完整 `undo()` 與 `rollbackTo()`。
- **一等公民 A-Lang + Z3/World 治理、雙循環自癒與老員工踩坑記憶。** 業務規則、多關卡審批與非數值 `world` 交接契約寫成 `.alang` 經 `alang --z3 --strict` 嚴格證明（對齊 v2.2.1 UTF-8 BOM 容忍、CAS compact `@rule` 摘要與否定語境感知文稿稽核）；`fulfill()` 優先走已結晶的 0-Token Action，撞到新規則邊界才退回 Planner 自癒修正，並自動以 0-Token 提煉 `VeteranLesson` 存入 SQLite（`kernel_lessons`）。
- **SL-AESA v3 自主工具與職業技能沉澱。** 反覆出現的唯讀診斷工具會透過 Alpha-等價 AST ＋ 行為探針指紋自動歸併、經跨獨立 Session／Task 門檻與可銷毀 zCDP 保留集（`Thresholdout`）驗收，再透過 `e-Process` 線上轉正與歸零式 `CUSUM` 監控退化；離線因果睡眠整理器會對照成功／失敗軌跡剔除背景噪音工具，把高因果貢獻的 Action＋Tool＋Lesson 打包成無互斥衝突的 `ConsolidatedSkillPack`，並於規格升級或換用更強模型世代時自動將舊補丁降級淘汰。

> [!NOTE]
> **由 [`A-Lang`](https://github.com/Lin830326/alang) 提供形式化規則保證：** 核心生命週期不變量（[`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang)）與各範例規則在執行前皆通過 Z3 證明，從結構上杜絕繞過 Draft 驗證、跳關核准或無窮重試迴圈。

---

## 30 秒快速上手

僅需 **Node >= 24**（完全免 `npm install`）；若已安裝 [`alang`](https://github.com/Lin830326/alang) 可同步解鎖 Z3 數學級嚴格證明（`spec:check` / `spec:build`）。

```bash
# 1. 10 秒跑完 6 道 AI 資安紅隊攻防實測（零 API Key、純 Node 24 可跑）
npm run demo:security:node   # 若已安裝 alang 可直接跑 npm run demo:security

# 2. 執行純 Node 24 核心測試套件（免外部二進位）
npm run test:node

# 3. 執行完整 37 支測試套件（173 項測試）與 Z3 嚴格證明
npm run spec:check
alang cas status --store .alang-cas --compact
npm test

# 4. 啟動零依賴標準 stdio MCP Server（10 工具）或實戰範例
npm run mcp
npm run demo:kernel
npm run pilot:site
```

選配外部沙盒橋接與本機 DevTools 控制台：

```bash
npm run demo      # 選配唯讀 /input、/context 與 verify-output 沙盒橋接示範
npm run console   # 啟動選配本機 DevTools 檢視控制台
```

---

## 實際運作流程

在 [`StateKernel`](../../src/kernel/kernel.ts) 裡，每一次請求都會走標準的 **Action-First 雙循環**：

```text
  請求 ─▶ 快路徑：0-Token 已結晶 Action（SHA-256 驗簽）＋ 現役唯讀工具與職業技能包
            │
            ├─[命中且通過 AlangRulePack]──▶ Draft ─▶ 單關／多關卡 Flow ─▶ Commit + Outbox 派發
            │
            └─[未命中或撞到規則邊界]────▶ 慢路徑：CaMeL 雙 LLM / Planner 自癒（SSI 沙盒 ＋ 老員工記憶）
                                               │
                                               ▼
                               PatternObserver ＋ ToolRegistry ＋ LessonRegistry（SQLite）
                                               │
                                               ▼
                           可銷毀 zCDP 保留集 ＋ e-Process / CUSUM ＋ 因果歸因睡眠整理器
                                               │
                                               ▼
                         現役 0-Token Action、唯讀工具與無互斥技能包（隨規格／模型代際自動汰換）
```

[`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang) 守住的核心生命週期不變量：
- **所有寫入永遠先進 Draft**：一律先進入 `staged_draft`，無法繞過確定性驗證（`deterministic_validate`）。
- **嚴格把關 Commit**：必須同時通過 `verify_gate_rule`、`draft_staged` 閘門、條件式 `approval_gate` 與 `commit_policy_rule`（RBAC ＋ 人工核准 ＋ 單調遞增版本鎖）。
- **重試有界且可安全回滾**：驗證重試（`retry_verify`）與修訂（`revise_draft`）皆受嚴格次數上限保護；Commit 後可依 `rollback_policy_rule` 一鍵 `undo()` / `rollbackTo()` 並觸發 Outbox 自動補償。

---

## 核心架構（4 邏輯柱 ＋ 第 5 執行圍欄）

| 層級 | 核心模組 | 職責說明 |
| --- | --- | --- |
| **內嵌核心（In-Process Harness）** | [`StateKernel`](../../src/kernel/kernel.ts) / [`StateDriver`](../../src/kernel/types.ts) | 直接嵌入任意型態軟體 State（無固定 UI、無強制檔案橋），支援 `direct_tx`、`approval_gate` 與主體綁定多關卡 `alang_flow` |
| **零信任主體憑證與單調圍欄** | [`capability.ts`](../../src/kernel/capability.ts) / `kernel_fencing_watermarks` | Ed25519 `CapabilityToken`（`human`/`verifier`/`agent` 不可自簽）、毫秒級 CRL 公鑰撤銷與嚴格單調 `FencingToken` 水位鎖（防 ABA 與殭屍重放） |
| **五階認知防火牆與多模型共識** | [`epistemic.ts`](../../src/kernel/epistemic.ts) | `axiom < verified < grounded < claim < untrusted` 污點防線、Jøsang 主觀邏輯 `consensus` ＋ 64-bit `AncestryMask` 反女巫回音室與 `createMultiModelConsensusPlanner()` |
| **雙層執行安全圍欄** | [`WasmReflexPool` / `ZeroCapabilityWorkerPool`](../../src/kernel/runtime.ts) | Tier-0 零 I/O W3C WebAssembly 反射池（微秒級、SHA-256 防 1-bit 翻轉）＋ Tier-1 常駐預熱 `Worker --permission` 與鎖死 `vm.createContext` 池 |
| **SSI 唯讀沙盒與汙點追蹤引擎** | [`ssi-runtime.ts`](../../src/kernel/ssi-runtime.ts) / [`aesa-types.ts`](../../src/kernel/aesa-types.ts) | 唯讀突變硬屏障（`RUNTIME_READONLY_MUTATION_VIOLATION`）、完整 SSI `Read`/`Write`/`Absence`/`Keyset` 見證衝突檢查（攔截寫偏斜與插入／區間幻讀）、欄位級雙重安全格汙點推導與零常數記憶外洩掃描 |
| **自主工具與技能演化引擎** | [`assets.ts`](../../src/kernel/assets.ts) | Alpha-等價 AST ＋ 探針行為指紋語意歸併、跨獨立 Session／Task 晉升閘門、`BurnableHoldoutPool`（zCDP 隱私預算與因果輪換）、`e-Process` 轉正、歸零式 `CUSUM` 突變偵測與模型代際補丁自動淘汰 |
| **CaMeL 雙 LLM 防注入隔離** | [`dual-llm.ts`](../../src/kernel/dual-llm.ts) | 將特權規劃器（P-LLM，僅見 `OpaqueUntrustedRef` 佔位符）與隔離萃取器（Q-LLM）物理分離，強制通過確定性 Schema 去汙點閘口（`enum` / `int_range` / `regex_bounded`） |
| **因果歸因睡眠整理與技能路由** | [`causal-sleep.ts`](../../src/kernel/causal-sleep.ts) | 對照成功／失敗軌跡計算對數勝算比與 Shapley 增益以剔除背景噪音工具、建構 2×2 成對負向干擾互斥表，並依 RLS 權限選出無衝突 `ConsolidatedSkillPack` |
| **A-Lang Ω v2.2.1 與 CAS 記憶帳本** | [`AlangRulePack` / `AlangCASClient`](../../src/kernel/alang-pack.ts) | `(memory ...)` 4 態 Z3 演化、非數值 `(world ...)`／`lens --compact`／否定語境感知 `--audit-doc`／`createWorldValidator()`、UTF-8 BOM 容忍、SHA-256 釘選 `(import ...)`、有界向量量詞、128-bit `scale_mul`、RFC-6962 `.alang-cas`（`compactStatus` 含 `@rule` 摘要／`history`／`initHumanTrust`）、GBNF 文法與零 Z3 Farkas 憑證 |
| **老員工踩坑記憶閉環** | [`lessons.ts`](../../src/kernel/lessons.ts) / `kernel_lessons` | 自 `fulfill()` 撞牆自癒、Action 邊界退回與主管口述 `recordLesson()` 0-Token 提煉經驗，以 SHA-256 指紋去重防膨脹（`hits`）、嚴格多租戶隔離，並依相關性排序注入 `getAgentContext()` |
| **跨核心 AL2A MPST 聯邦匯流排** | [`AlangBusBridge`](../../src/kernel/bus-bridge.ts) | 免 Server 本地（`.alang-cas`）與遠端雙模 128-byte `"AL2A"` Ed25519 簽章會話、0-Token 符號殘差求解（`partial-eval`/`solve`）與 `transcript_merkle_root` Outbox 錨定 |
| **持久記憶與圍欄補償出站** | [`SqliteKernelStore`](../../src/kernel/store.ts) / Outbox | 12 張領域無關 `node:sqlite` 治理表：版本鏈、SHA-256 + Ed25519 驗簽 Action、SHA-256 防竄改 `kernel_tools`（`ToolIntegrityError`）、`kernel_skills`、`kernel_holdout_epochs`、`kernel_execution_traces`、`kernel_fencing_watermarks`、`kernel_lessons` 與 Fenced Saga `kernel_outbox` |
| **Action-First 自癒雙循環** | `fulfill()` · [`PatternObserver`](../../src/kernel/observer.ts) · [`planner.ts`](../../src/kernel/planner.ts) | 優先走 Tier-0 WASM 或 Tier-1 0-Token Action；撞到規則邊界退回多模型共識自癒並固化沉澱 |
| **選配橋接與檢視工具** | [`StateLoopEngine`](../../src/core/engine.ts) · [`examples/devtools`](../../examples/devtools/console.ts) | 供外部既有系統透過唯讀 `/input`、`/context` 與 `verify-output` 沙盒橋接，及選配本機 DevTools 控制台 |

---

## 雙異質內嵌範例與真實專案 Pilot

| 範例軟體 | 驗證重點 | 程式碼與規格 |
| --- | --- | --- |
| **軟體 A — 非線性時間軸剪輯器** | 採 `direct_tx` + `auto` 自動結晶＋一鍵 Undo，並示範 Agent 組合既有已結晶 `actions.*` 的湧現能力 | [`timeline-editor.ts`](../../examples/embedded-apps/timeline-editor.ts)、[`timeline_rules.alang`](../../examples/embedded-apps/specs/timeline_rules.alang) |
| **軟體 B — 工程估驗請款核銷** | 同時支援單關 `approval_gate` 與三關聯合簽核 `alang_flow` ＋ Outbox 補償 | [`ledger-approval.ts`](../../examples/embedded-apps/ledger-approval.ts)、[`ledger_rules.alang`](../../examples/embedded-apps/specs/ledger_rules.alang)、[`multistage_approval.alang`](../../examples/embedded-apps/specs/multistage_approval.alang) |
| **真實專案 Pilot — Potao Deck 簡報產生器** | 零修改直接掛載鄰近專案 `../potao-deck`，整合 `potao_deck_rules.alang` + 原生 `validateStory()`、`fulfill()` 自癒、自動結晶，並透過 Outbox 呼叫 `buildStory()` 產出實體 `.pptx` / `manifest.json` 與 Undo 補償重建 | [`adapter.ts`](../../examples/pilots/potao-deck/adapter.ts)、[`potao_deck_rules.alang`](../../examples/pilots/potao-deck/specs/potao_deck_rules.alang) |
| **多棒接力與真實 LLM 盲測風洞** | 5 棒小說寫作與跨班工程交接對照（`world`＋`memory`），以及可插拔真實 LLM 盲測風洞（5 隻獨立零工具 Subagent `5/5` 一次通過、零漂移）與 `rejected.jsonl` 自動摩擦挖掘 | [`alang-relay-sandbox.ts`](../../src/sandbox/alang-relay-sandbox.ts)、[`blind-wind-tunnel.ts`](../../src/sandbox/blind-wind-tunnel.ts)、[`blind-bench.ts`](../../examples/pilots/alang-relay-sandbox/blind-bench.ts) |

---

## 什麼時候特別適合導入 State-Loop？

| 開發情境 | State-Loop 如何解決 |
| --- | --- |
| 讓 AI 安全修改核心資料（排程、帳本、時間軸、設定） | 所有異動先進入 Draft 事務，受 RBAC、Z3 規則證明與版本回滾保護 |
| 壓低重複調整與微調操作的 Token 成本和延遲 | `fulfill()` 以 0 Token 直接跑通過 SHA-256 驗簽的結晶 Action，邊界例外才請 Planner 出馬 |
| 把「狀態提交」跟「外部副作用（寫檔、通知、產生 `.pptx`）」乾淨解耦 | 透過 `kernel_outbox` 確保冪等、重試、死信隔離與 Rollback 補償重建 |
| 在同一個行程內安全執行 AI 生成的轉換與診斷函式 | 交給 `ZeroCapabilityRuntime` 與 `ssi-runtime` 用 `--permission` Worker + 受限 VM 強制隔離資源與權限，並提供寫偏斜／幻讀 SSI 見證與欄位級汙點追蹤 |
| 讓 Agent 像人類專家一樣跨任務沉澱工具與職業技能 | SL-AESA v3 透過可銷毀 zCDP 保留集、因果 Shapley 睡眠整理與 CaMeL 雙 LLM 防注入，只晉升真正泛化的工具與技能包，並隨模型變強自動淘汰舊補丁 |

---

## 指令一覽與語言版本

| 指令 | 用途 |
| --- | --- |
| `npm run spec:check` | 檢查 [`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang)（含 Z3 證明） |
| `npm run spec:build` | 編譯 [`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang) 為 [`generated/run_lifecycle.ts`](../../generated/run_lifecycle.ts) 與測試 |
| `npm run test:node` | 執行純 Node 24 核心測試套件（零外部二進位依賴，對應 GitHub Actions CI） |
| `npm test` | 執行全部 37 支 `node:test` 測試套件（173 項測試，含 CaMeL 資安、SL-AESA v3 自主閉環、MCP Server、紅隊實測與所有 Pilot） |
| `npm run demo:security` | 執行 6 道 AI 資安紅隊攻防實測與 Ed25519 憑證驗簽（純 Node 24 可跑 `npm run demo:security:node`） |
| `npm run mcp` | 啟動零依賴標準 stdio MCP Server（10 個通用治理工具） |
| `npm run runner` | 啟動無狀態 `sl-runner` HTTP/UDS 容器隔離執行服務 |
| `npm run demo:kernel` | 執行時間軸剪輯器與工程請款內嵌示範 |
| `npm run pilot:site` | 執行工地變更單全閉環實戰示範 |
| `npm run demo` | 執行選配外部沙盒橋接示範 |
| `npm run console` | 啟動選配本機 DevTools HTTP 控制台 |

- **Runner HTTP/UDS 服務與 Python SDK**：詳見 [`docs/runner-api.md`](../../docs/runner-api.md) 與 [`sdks/python/README.md`](../../sdks/python/README.md)（`state-loop-runner` 同步 `SLRunnerClient` 與非同步 `AsyncSLRunnerClient`、沙盒內安全 `structuredClone` 與強化 `Dockerfile.runner`）
- **Agent Skill 規範**：[`skills/SKILL.md`](../../skills/SKILL.md) · **貢獻指南**：[`CONTRIBUTING.md`](../../CONTRIBUTING.md) · **資安通報政策**：[`SECURITY.md`](../../SECURITY.md)
- **Languages**：[English](../../README.md) | [繁體中文](README.zh-TW.md)

---

## 授權條款（License）

本專案（完整包含 CaMeL 雙域防注入安全核心、SL-AESA v3 自主演化引擎、MCP Server 與 Python SDK）**全量採用 [Apache License 2.0](../../LICENSE) 開源授權**，詳見 [`NOTICE`](../../NOTICE)。
