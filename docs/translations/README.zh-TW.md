<div align="center">

<h1>State-Loop</h1>

<p><b>讓 AI Agent 活在軟體裡面的純 Headless <i>State over Action ＋ 雙循環演化</i> Harness 框架。</b></p>

<div align="center">
<details><summary><b>切換語言 / Read this in other languages</b></summary>

<a href="../../README.md">English</a> | <a href="README.zh-TW.md">繁體中文</a>

</details>
</div>

<p>
  <a href="../../package.json"><img src="https://img.shields.io/badge/Node-%3E%3D24-339933?logo=node.js&logoColor=white" alt="Node >= 24"/></a>
  <a href="../../package.json"><img src="https://img.shields.io/badge/Deps-0%20npm-0b7285" alt="Zero npm Dependencies"/></a>
  <a href="../../src/kernel/store.ts"><img src="https://img.shields.io/badge/Persistence-node%3Asqlite-blue" alt="Persistence: node:sqlite"/></a>
  <a href="https://github.com/Lin830326/alang"><img src="https://img.shields.io/badge/Specs-A--Lang%20%2B%20Z3-118d4f" alt="Specs: A-Lang + Z3"/></a>
</p>

<p><b>不靠外掛脆弱腳本，讓軟體內部具備可證明的確定性 AI 狀態演化核心。</b><br/>
採 Node 24 + TypeScript 零第三方依賴實作，直接嵌入任意軟體 State——整合 RBAC 權限、Draft 事務隔離、<code>alang</code> + Z3 規則與多關卡流程、零權限 Worker/VM 沙盒、事務型 Outbox 與版本化一鍵回滾。</p>

</div>

---

傳統讓 Agent 操作軟體常常是在外部硬搭脆弱的檔案或 UI 橋接腳本；**State-Loop** 把 **Action-First 雙循環（Dual-Loop）** 直接放進軟體自身的狀態核心（`StateKernel`），讓重複修正經回歸驗證後沉澱為 0-Token 確定性 Action。

- **純 In-Process、不綁 UI、零 npm 依賴。** 原生跑在 **Node >= 24**（`node:sqlite`、`Worker --permission`、`vm.createContext`），沒有任何 `dependencies` 與 `devDependencies`（[package.json](../../package.json)）。
- **4 邏輯安全柱 ＋ 第 5 執行圍欄。** 每次寫入皆先進入獨立 Draft 事務，通過 RBAC/RLS 權限、樂觀鎖＋`rebaseTransaction()`、確定性檢核、`ZeroCapabilityRuntime`（零 fs／零子行程／無 `process` 或 `fetch`／記憶體與超時強停），並支援完整 `undo()` 與 `rollbackTo()`。
- **一等公民 A-Lang + Z3 治理與雙循環自癒。** 業務規則與多關卡審批寫成 `.alang` 經 `alang --z3 --strict` 嚴格證明；`fulfill()` 優先走已結晶的 0-Token Action，撞到新規則邊界才退回 Planner 自癒修正，並由 `PatternObserver` 沉澱成新 Action——規格升級時 `revalidateActions()` 也會自動淘汰過期 Action。

> [!NOTE]
> **由 [`A-Lang`](https://github.com/Lin830326/alang) 提供形式化規則保證：** 核心生命週期不變量（[`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang)）與各範例規則在執行前皆通過 Z3 證明，從結構上杜絕繞過 Draft 驗證、跳關核准或無窮重試迴圈。

---

## 30 秒快速上手

需求環境：**Node >= 24**（執行 `spec:check` / `spec:build` 時需已安裝 `alang`）。

```bash
# 1. 檢查 A-Lang 規格（含 Z3 形式化證明）
alang check specs/run_lifecycle.alang --z3 --strict
alang check examples/pilots/potao-deck/specs/potao_deck_rules.alang --z3 --strict

# 2. 執行全部 14 支測試套件（生命週期、沙盒、雙循環、併發 Rebase、多關卡 Flow、Outbox 補償、持久記憶驗簽與 Potao Pilot）
npm test

# 3. 執行雙異質內嵌軟體 StateKernel 示範與 Potao Deck 真實專案 Pilot
npm run demo:kernel
npm run pilot:potao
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
  請求 ─▶ 快路徑：0-Token 已結晶 Action（經 SHA-256 驗簽）
            │
            ├─[命中且通過 AlangRulePack]──▶ Draft ─▶ 單關／多關卡 Flow ─▶ Commit + Outbox 派發
            │
            └─[未命中或撞到規則邊界]────▶ 慢路徑：Planner 自癒修正（ZeroCapabilityRuntime 隔離）
                                               │
                                               ▼
                                    PatternObserver 收集樣本與回歸驗證
                                               │
                                               ▼
                                自動結晶為新 0-Token Action（規格升級時自動 revalidate 淘汰舊版）
```

[`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang) 守住的核心生命週期不變量：
- **所有寫入永遠先進 Draft**：一律先進入 `staged_draft`，無法繞過確定性驗證（`deterministic_validate`）。
- **嚴格把關 Commit**：必須同時通過 `verify_gate_rule`、`draft_staged` 閘門、條件式 `approval_gate` 與 `commit_policy_rule`（RBAC ＋ 人工核准 ＋ 單調遞增版本鎖）。
- **重試有界且可安全回滾**：驗證重試（`retry_verify`）與修訂（`revise_draft`）皆受嚴格次數上限保護；Commit 後可依 `rollback_policy_rule` 一鍵 `undo()` / `rollbackTo()` 並觸發 Outbox 自動補償。

---

## 核心架構（4 邏輯柱 ＋ 第 5 執行圍欄）

| 層級 | 核心模組 | 職責說明 |
| --- | --- | --- |
| **內嵌核心（In-Process Harness）** | [`StateKernel`](../../src/kernel/kernel.ts) / [`StateDriver`](../../src/kernel/types.ts) | 直接嵌入任意型態軟體 State（無固定 UI、無強制檔案橋），支援 `direct_tx`、`approval_gate` 與自訂多關卡 `alang_flow` |
| **邏輯安全 4 柱** | 權限 · 事務隔離 · 規則校驗 · 版本撤銷 | RBAC/RLS 權限隨人、Draft 事務隔離與樂觀鎖＋`rebaseTransaction()`、確定性校驗、版本化 `undo()` / `rollbackTo()` |
| **執行安全第 5 圍欄** | [`ZeroCapabilityRuntime`](../../src/kernel/runtime.ts) | `Worker --permission`（零 fs／零子行程）＋ `vm.createContext`（停用 `codeGeneration`、無 `process`/`fetch`）＋ 記憶體／超時強停，純 JSON 進出 |
| **一等公民規則與多關卡流** | [`AlangRulePack`](../../src/kernel/alang-pack.ts) / `AlangFlowPolicy` | 開發者以 `.alang` 宣告各自軟體的規則、公式或審批流，經 `alang + Z3` 嚴格證明；規格升級時 `revalidateActions()` 自動淘汰過期 Action |
| **持久記憶與安全出站** | [`SqliteKernelStore`](../../src/kernel/store.ts) / Outbox | 基於 `node:sqlite` 落盤版本鏈、觀察樣本、SHA-256 驗簽之 Action 與 `kernel_outbox`（冪等派發、失敗重試、死信隔離、Rollback 自動補償） |
| **Action-First 自癒雙循環** | `fulfill()` · [`PatternObserver`](../../src/kernel/observer.ts) · [`planner.ts`](../../src/kernel/planner.ts) | 優先走 0-Token Action；未命中或撞到規則邊界時，自動退回 Planner 自癒修正，並觀察重複模式回歸驗證後固化成新 Action |
| **選配橋接與檢視工具** | [`StateLoopEngine`](../../src/core/engine.ts) · [`examples/devtools`](../../examples/devtools/console.ts) | 供外部既有系統透過唯讀 `/input`、`/context` 與 `verify-output` 沙盒橋接，及選配本機 DevTools 控制台 |

---

## 雙異質內嵌範例與真實專案 Pilot

| 範例軟體 | 驗證重點 | 程式碼與規格 |
| --- | --- | --- |
| **軟體 A — 非線性時間軸剪輯器** | 採 `direct_tx` + `auto` 自動結晶＋一鍵 Undo，並示範 Agent 組合既有已結晶 `actions.*` 的湧現能力 | [`timeline-editor.ts`](../../examples/embedded-apps/timeline-editor.ts)、[`timeline_rules.alang`](../../examples/embedded-apps/specs/timeline_rules.alang) |
| **軟體 B — 工程估驗請款核銷** | 同時支援單關 `approval_gate` 與三關聯合簽核 `alang_flow` ＋ Outbox 補償 | [`ledger-approval.ts`](../../examples/embedded-apps/ledger-approval.ts)、[`ledger_rules.alang`](../../examples/embedded-apps/specs/ledger_rules.alang)、[`multistage_approval.alang`](../../examples/embedded-apps/specs/multistage_approval.alang) |
| **真實專案 Pilot — Potao Deck 簡報產生器** | 零修改直接掛載鄰近專案 `../potao-deck`，整合 `potao_deck_rules.alang` + 原生 `validateStory()`、`fulfill()` 自癒、自動結晶，並透過 Outbox 呼叫 `buildStory()` 產出實體 `.pptx` / `manifest.json` 與 Undo 補償重建 | [`adapter.ts`](../../examples/pilots/potao-deck/adapter.ts)、[`potao_deck_rules.alang`](../../examples/pilots/potao-deck/specs/potao_deck_rules.alang) |

---

## 什麼時候特別適合導入 State-Loop？

| 開發情境 | State-Loop 如何解決 |
| --- | --- |
| 讓 AI 安全修改核心資料（排程、帳本、時間軸、設定） | 所有異動先進入 Draft 事務，受 RBAC、Z3 規則證明與版本回滾保護 |
| 壓低重複調整與微調操作的 Token 成本和延遲 | `fulfill()` 以 0 Token 直接跑通過 SHA-256 驗簽的結晶 Action，邊界例外才請 Planner 出馬 |
| 把「狀態提交」跟「外部副作用（寫檔、通知、產生 `.pptx`）」乾淨解耦 | 透過 `kernel_outbox` 確保冪等、重試、死信隔離與 Rollback 補償重建 |
| 在同一個行程內安全執行 AI 生成的轉換函式 | 交給 `ZeroCapabilityRuntime` 用 `--permission` Worker + 受限 VM 強制隔離資源與權限 |

---

## 指令一覽與語言版本

| 指令 | 用途 |
| --- | --- |
| `npm run spec:check` | 檢查 [`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang)（含 Z3 證明） |
| `npm run spec:build` | 編譯 [`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang) 為 [`generated/run_lifecycle.ts`](../../generated/run_lifecycle.ts) 與測試 |
| `npm test` | 執行全部 14 支 `node:test` 測試套件 |
| `npm run demo:kernel` | 執行時間軸剪輯器與工程請款內嵌示範 |
| `npm run pilot:potao` | 執行 Potao Deck 外部專案 Pilot 示範 |
| `npm run demo` | 執行選配外部沙盒橋接示範 |
| `npm run console` | 啟動選配本機 DevTools HTTP 控制台 |

- Agent Skill 規範：[`skills/SKILL.md`](../../skills/SKILL.md)
- Languages: [English](../../README.md) | [繁體中文](README.zh-TW.md)
