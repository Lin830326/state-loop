# State-Loop

讓 Agent **活在軟體裡面**（而非在外部搭橋）的純 Headless **State over Action ＋ 雙循環演化** Harness 框架（Node 24 + TypeScript，核心零外掛依賴，並以 `alang` + Z3 驗證規則與狀態機）。

## 核心架構（4 邏輯柱 ＋ 1 執行安全圍欄 ＋ 準生產級多關卡與出站閘門）

| 層級 | 元件 | 職責 |
| --- | --- | --- |
| **內嵌核心（In-Process Harness）** | [`StateKernel`](src/kernel/kernel.ts) / [`StateDriver`](src/kernel/types.ts) | 直接嵌入任意型態的軟體 State（無固定 UI、無強制檔案橋），支援 `direct_tx`、`approval_gate` 與自訂多關卡 `alang_flow`。 |
| **邏輯安全 4 柱** | 權限・事務隔離・規則校驗・版本撤銷 | RBAC/RLS 權限隨人、Draft 事務隔離與樂觀鎖＋`rebaseTransaction()`、確定性校驗、版本化 `undo()` / `rollbackTo()`。 |
| **執行安全第 5 圍欄** | [`ZeroCapabilityRuntime`](src/kernel/runtime.ts) | `Worker --permission`（零 fs / 零子行程）＋ `vm.createContext`（停用 `codeGeneration`、無 `process`/`fetch`）＋ 記憶體／超時強制終止，純 JSON 進出。 |
| **一等公民規則與多關卡流** | [`AlangRulePack`](src/kernel/alang-pack.ts) / `AlangFlowPolicy` | 開發者以 `.al` 宣告各自軟體的規則、公式或審批流，經 `alang + Z3` 嚴格證明；規格升級時 `revalidateActions()` 自動淘汰過期 Action。 |
| **持久記憶與安全出站** | [`SqliteKernelStore`](src/kernel/store.ts) / Outbox | 基於 `node:sqlite` 落盤版本鏈、觀察樣本、SHA-256 驗簽之 Action 與 `kernel_outbox`（冪等派發、失敗重試、死信隔離、Rollback 自動補償）。 |
| **Action-First 自癒雙循環** | `fulfill()` / [`PatternObserver`](src/kernel/observer.ts) / [`planner.ts`](src/kernel/planner.ts) | 優先走 0-Token Action；未命中或撞到規則邊界時，自動退回 Planner 自癒修正，並觀察重複模式回歸驗證後固化成新 Action。 |
| **選配橋接與檢視工具** | [`StateLoopEngine`](src/core/engine.ts) / [`examples/devtools`](examples/devtools/console.ts) | 供外部既有系統透過唯讀 `/input`、`/context` 與 `verify-output` 沙盒橋接，及選配本機 DevTools 控制台。 |

## 雙異質內嵌軟體範例

- **軟體 A — 非線性時間軸剪輯器**（[`examples/embedded-apps/timeline-editor.ts`](examples/embedded-apps/timeline-editor.ts)）：
  - 掛載 [`timeline_rules.al`](examples/embedded-apps/specs/timeline_rules.al)、採 `direct_tx` + `auto` 自動結晶＋一鍵 Undo，並示範 Agent 組合既有已結晶 `actions.*` 的湧現能力。
- **軟體 B — 工程估驗請款核銷**（[`examples/embedded-apps/ledger-approval.ts`](examples/embedded-apps/ledger-approval.ts)）：
  - 掛載 [`ledger_rules.al`](examples/embedded-apps/specs/ledger_rules.al) 與 [`multistage_approval.al`](examples/embedded-apps/specs/multistage_approval.al)，支援單關 `approval_gate` 與三關聯合簽核 `alang_flow` ＋ Outbox 補償。
- **外部真實專案 Pilot — Potao Deck 簡報產生器**（[`examples/pilots/potao-deck/adapter.ts`](examples/pilots/potao-deck/adapter.ts)）：
  - 零修改直接掛載鄰近專案 `../potao-deck`，整合 [`potao_deck_rules.al`](examples/pilots/potao-deck/specs/potao_deck_rules.al) + 原生 `validateStory()`、`fulfill()` 自癒、自動結晶，並透過 Transactional Outbox 呼叫 `buildStory()` 產出實體 `.pptx` / `manifest.json` 與 Undo 補償重建。

## 常用指令

```bash
# 1. 檢查 A-Lang 規格（含 Z3 證明）
npm run spec:check
alang check examples/pilots/potao-deck/specs/potao_deck_rules.al --z3 --strict

# 2. 執行全部 14 支測試套件（含 Potao Deck Pilot、併發 Rebase、多關卡 Flow、Outbox 冪等補償、持久記憶驗簽、安全攻防與架構防線）
npm test

# 3. 執行雙異質內嵌軟體 StateKernel 示範與 Potao Deck Pilot 示範
npm run demo:kernel
npm run pilot:potao

# 4. 執行選配外部沙盒橋接示範 / 啟動選配 DevTools 控制台
npm run demo
npm run console
```
