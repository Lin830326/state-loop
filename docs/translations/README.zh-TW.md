<div align="center">

<img src="../assets/logo.png" alt="State-Loop Logo" width="180" />

<h1>State-Loop</h1>

<p><b>零依賴 AI Agent 交易保險絲——改動前先走隔離草稿、阻斷 Prompt Injection（0.0% ASR）、掃描第三方 Skill 投毒、重複流程 0-Token 重播、出錯 1 秒還原。</b></p>

<p>
  <a href="#30-秒快速上手"><b>30 秒上手</b></a> ·
  <a href="#模組分層切面subpath-exports"><b>分層切面</b></a> ·
  <a href="#實測數據總覽"><b>實測成績</b></a> ·
  <a href="#實際運作流程">運作流程</a> ·
  <a href="../../llms.txt"><code>llms.txt</code></a> ·
  <a href="../../README.md">English</a> ·
  <b>繁體中文</b>
</p>

<p>
  <a href="https://github.com/Lin830326/state-loop/releases/latest"><img src="https://img.shields.io/github/v/release/Lin830326/state-loop?color=0b7285" alt="Latest Release"/></a>
  <a href="../../package.json"><img src="https://img.shields.io/badge/Node-%3E%3D22.13%20%7C%2024-339933?logo=node.js&logoColor=white" alt="Node >= 22.13 | 24"/></a>
  <a href="../../package.json"><img src="https://img.shields.io/badge/Deps-0%20npm-0b7285" alt="Zero npm Dependencies"/></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue" alt="License: Apache-2.0"/></a>
  <a href="../../src/kernel/store.ts"><img src="https://img.shields.io/badge/Persistence-node%3Asqlite%20WAL-blue" alt="Persistence: node:sqlite WAL"/></a>
  <a href="https://github.com/Lin830326/alang"><img src="https://img.shields.io/badge/Optional%20CLI-A--Lang%20%2B%20Z3%20(MIT)-118d4f" alt="Optional CLI: A-Lang + Z3 (MIT)"/></a>
</p>

<p>
  <img src="../assets/state-loop-hero.svg" alt="State-Loop v0.9 架構圖：Coding Agent Hook、工具防火牆、CaMeL 汙點保險庫、Z3 閘門、SQLite CAS 提交、0-Token 重播與 1 秒 Undo" width="100%" />
</p>

</div>

---

> **100% 應用層 Node.js `>= 22.13` / `24`（不碰 OS 核心）· 零第三方 npm 依賴 · 免 GPU / 不訓模型 · 100% 本地離線運行。**  
> 兩條 5 分鐘落地入口：**（1）Coding Agent 安全與記憶層**（`npx state-loop init | mcp | hook | audit-skill | ui`，內建多進程安全 SQLite 之 **12 工具** MCP Server）；**（2）Node.js / ERP 5 行工具防火牆**（`guardTool()` / `createToolFirewall()`）。

**直接貼給你的 Coding Agent 開始**（Claude Code、Cursor、Codex、Antigravity、Gemini CLI）：

> Clone `https://github.com/Lin830326/state-loop`，先執行 `npm run demo` 與 `npm run test:core`（0 npm 依賴），用 `node src/cli.ts audit-skill skills/SKILL.md` 驗證供應鏈掃描，再將 `state-loop mcp` 與 `state-loop hook pre-tool` 掛載到本工作區。

### 模組分層切面（Subpath Exports）

| 切面匯入路徑 | 目標受眾 | 核心匯出 |
| :--- | :--- | :--- |
| `state-loop` | 第一天核心防護 | `createGuardedKernel`、`StateKernel`、`SqliteStateDriver`、`guardTool`、`createToolFirewall`、`UntrustedPayloadVault` |
| `state-loop/firewall` | 應用／MCP 後端 | `createToolFirewall`、`guardTool`、Z3 編譯之 `check_tool_call_firewall_gate` 與 `check_agent_hook_exec_gate` |
| `state-loop/mcp` | AI Desktop / Hook | 12 工具 `createStateLoopMcpServer`、`evaluatePreToolHook`、`auditSkillTarget`、`initWorkspaceConfig`、`startStateKernelInspector` |
| `state-loop/alang` | 形式規則包（選配） | `AlangRulePack`、`AlangCASClient`、`distillLessonsToAlang`、Ed25519 `CapabilityToken`、`invokeAttestedBridge` |
| `state-loop/evolution` | 高階統計演化 | SL-AESA v3（`BurnableHoldoutPool`、`e-Process`、`CUSUM`、`consolidateSkillsOffline`、`ssi-runtime`） |
| `state-loop/runner` | 異質語言 Sidecar | `createTransformRunnerServer`（HTTP/UDS）、`HttpStateDriver`、`createRemoteDomainValidator` |

### 為什麼是 `State over Action` ＋ `Dual-Loop`？

傳統 Agent 框架往往把 AI 關在寫死又脆弱的 Action 工具清單裡，要不就是放任原始 Tool Call 直接改壞正式資料。**State-Loop** 用**狀態優先交易閘道（State over Action）＋ 快慢雙迴路（Dual-Loop）**（`StateKernel`）從根本重構執行層：

- **State over Action——解放 AI Desktop 協作與系統內 Agent，不受 Action 限制。** 不再為每個業務微調手寫幾十支僵化的 Action API；無論是跨 AI Desktop 透過 MCP 協作，或是系統內嵌 Agent，都改以版本化的**隔離草稿狀態**為中心自由組合轉換，同時在真正落盤前受到嚴密規則把關。
- **隔離防護——守住 Docker 擋不住的「合法權限內災害」。** 容器能保護主機 OS，但擋不住被外部報價單 Prompt Injection 催眠的 Agent 用**合法 ERP 憑證**把 45,000 元訂單改成 1 元。State-Loop 在應用層補上潔淨室雙域汙點隔離（靈感源自 DeepMind CaMeL 論文）、使用者態 `Worker --permission` ＋ `vm` 轉換沙盒，以及外部 CLI／MCP 腳本的執行前 SHA-256 驗真。
- **經驗沉澱——Dual-Loop 快慢雙迴路（免 GPU、不用 Fine-tune）。** 陌生任務或規則邊界走**慢迴路**（隔離推理＋SQLite 跨會話 `VeteranLesson` 踩坑記憶）；一旦驗證通過，重複模式自動結晶進**快迴路**，固化為 SHA-256 簽章的 **0-Token 確定性 JS/WASM 動作**——跨越重啟、換更強基礎模型也不需重訓，並支援 `SKILL.md` 跨專案攜帶。
- **杜絕 AI 錯誤——先試算、編譯期證明與 1 秒全鏈補償回滾。** 每次寫入先在隔離 JSON 草稿試算，必須通過 RBAC、審批閘門與確定性規則（可選配 [`A-Lang`](https://github.com/Lin830326/alang) ＋ MIT Z3 於**編譯期**驗證矛盾，**線上零 Z3 呼叫**）才以 SQLite ACID 落盤；外部副作用走 Outbox 冪等派發，呼叫 `undo()` / `rollbackTo()` 即可 1 秒反向補償。

### 實測數據總覽

於真實本地模型 `qwen3:30b-a3b` 實測並附 Ed25519 簽章收據（完整基準腳本與報告見 [`live-llm-empirical-report.md`](../benchmarks/live-llm-empirical-report.md)）：

| 評測項目 | 對照基線（Baseline） | **State-Loop** | 核心成效 |
| :--- | :---: | :---: | :--- |
| **真實 LLM 紅隊攻防（36 題）** | 41.7% 裸跑 / 8.3% 強化 Prompt 攻破率 | **0.0% ASR · 0.0% 誤殺率** | **100% 任務可用率**，零注入得手 |
| **跨資料集未見考題泛化（44 題）** | 50.0% 裸跑 / 62.5% RAG Pass@1 | **100% Pass@1** | **比 RAG 省 88.3% Token**、0/24 靜默資料毀損 |
| **30 輪雙迴路結晶曲線** | 每次重複呼叫模型重推 | **0.07 秒 · 0 Token（Act 2）** | **快 660 倍**、0/30 資料毀損、V1→V2 自動再結晶 |
| **A-Lang Z3 vs 5,000× 模糊測試（30 萬筆）** | 0/3 邏輯陷阱攔獲 | **3/3 陷阱全數攔獲** | **31.89 ms** 線性檢查（線上零 Z3 負載） |

### 先說清楚：State-Loop 是什麼、不是什麼？

| 工程師最常問的疑慮 | 實際實作真相 |
| :--- | :--- |
| **`StateKernel` 是 OS Kernel 嗎？出事會炸掉機器嗎？** | **不是。** 100% 是使用者空間（User-space）的 Node.js 應用層程式庫，絕不碰作業系統核心。轉換失敗時只會丟棄該次 JSON 草稿，不會毀損既有資料。 |
| **Z3 驗證會對幾十萬筆資料跑窮舉、導致 NP 算力爆炸嗎？** | **不會。** Z3 只在「修改規則檔的編譯期」做符號邏輯檢查（例如採購規則耗時 87ms），驗完即編譯成普通 `if/else` 函式；線上跑數十萬筆資料完全不開 Z3，為線性複雜度 `O(N)`。 |
| **老員工記憶與技能沉澱需要買 GPU 做 Post-training 嗎？** | **不需要。** 零 GPU、不修改任何模型權重。結晶是把驗證通過的純函式快取進 SQLite；品質監控與舊工具淘汰全部用輕量 CPU 統計完成（毫秒級）。 |
| **`alang.exe` 是自己魔改 Go 語言編譯器嗎？** | **不是。** 它只是用官方標準 Go 寫的一支規則轉譯 CLI（類似 Protobuf 的 `protoc`），產出人類可讀的 TS/WASM 驗證碼；而且完全選配，不裝也能跑。 |
| **內建沙盒跟外層 Docker／其他工具的 Sandbox 會打架嗎？** | **不會。** `ZeroCapabilityRuntime` 使用 Node 24 使用者態 `Worker --permission` ＋ `vm.createContext`，不佔用 Linux namespace 或巢狀虛擬化，與外層容器互補。 |

---

## 30 秒快速上手

需要 **Node >= 22.13**（`^22.13.0 || >=23.4.0`；從原始碼執行 `.ts` 與 `npm run build` 需 Node >= 24）。`alang` 為選配：核心不裝也能跑；`.alang` 規則包、`alang_flow` 治理與 `spec:check` / `spec:build` 需要 `PATH` 上有 **alang >= 2.4.1**。

```bash
# 1. 執行純 Node 24 核心測試套件（免裝任何外部二進位工具）
npm run test:core

# 2. 執行全部測試檔（需要 z3 與 alang >= 2.4.1；沒有時改用 npm run test:node）
npm test

# 3. 執行 6 關採購 ERP 離線攻防與 0-Token 機制驗證（純本機、零 API Key，0.5 秒完成）
npm run demo:security
npm run demo:security -- --no-alang

# 4. 啟動零依賴標準 stdio MCP Server（可直接掛進 Claude Desktop / Cursor / Codex / Antigravity）
npm run mcp
```

**核准待簽核交易。** 執行 `npx state-loop ui --db ./.state-loop/kernel.sqlite --approver <你的代號>`，開啟印出的網址。待簽核交易排在清單最前面，列出目標與每個變更的頂層欄位（`變更前 → 變更後`），並有 **Approve**／**Reject** 按鈕，按下後會再次確認。簽核人就是指令列給的代號（交易發起人不能簽自己的單）。核准只記錄簽核結果，仍須由建立草稿的應用程式呼叫 `kernel.commitTransaction(txId, actor)` 才會寫入；`alang_flow` 的關卡由應用程式推進，不走這兩個按鈕。

**修改規則。** MCP 伺服器只照核准過的規則執行，不看檔案現在寫什麼。第一次啟動時，會把目前的檔案記進 `.state-loop/kernel.sqlite` 當作核准內容；之後改 `.alang` 或 `project.json` 都不會生效，只會回報差異（`rulesDrift`）。收緊規則由代理呼叫 `sl_evolve_rules` 即可；放寬或改其他設定，要由人在終端機執行 `npx state-loop rules approve`，看過差異後確認，執行中的伺服器下一次呼叫就會改用新規則。`npx state-loop rules` 可查看目前生效的規則和差異

### MCP 一鍵掛載設定（stdio — 6 行 JSON）

將以下設定加入任一支援 MCP 的桌面端或多 CLI 編排工具（連上後建議先呼叫 `sl_probe_sandbox` 確認外層與內層沙盒是否無衝突共存）：

```json
{
  "mcpServers": {
    "state-loop": {
      "command": "node",
      "args": ["/absolute/path/to/state-loop/src/mcp/cli.ts"],
      "env": {
        "SL_MCP_WORKSPACE": "/path/to/your/workspace"
      }
    }
  }
}
```

> 若宿主環境已處於嚴格外層容器／OS 沙盒並封鎖 Node `worker_threads`，可透過 `sl_probe_sandbox` 診斷後於 `env` 顯式加入 `"SL_SANDBOX_FALLBACK": "vm_isolated_fallback"`。

選配編譯期形式化規格檢查（需已安裝 `alang` 與 MIT 開源 Z3）：

```bash
npm run spec:check   # 編譯期以 Z3 檢查 specs/run_lifecycle.alang 無矛盾與死路
npm run spec:build   # 產出 generated/run_lifecycle.ts 與測試檔
```

選配獨立隔離服務、檔案橋接與本機 DevTools 面板：

```bash
npm run runner    # 啟動無狀態 sl-runner HTTP/UDS 隔離執行服務（附 Python SDK）
npm run demo      # 選配唯讀 /input、/context 與 verify-output 外部檔案橋接示範
npm run console   # 啟動選配本機 DevTools 檢視控制台
```

---

## 實際運作流程

在 [`StateKernel`](../../src/kernel/kernel.ts) 裡，每一次寫入請求都會走標準的 **快慢雙循環交易流程**：

```text
  請求 ─▶ 快路徑：0-Token 已快取 Action（SHA-256 驗簽）＋ 現役唯讀工具
            │
            ├─[命中且通過確定性規則]──▶ JSON 草稿 ─▶ 簽核／流程閘門 ─▶ SQLite ACID 落盤 ＋ Outbox 派發
            │
            └─[未命中或撞到規則邊界]──▶ 慢路徑：雙域隔離 Planner 自癒（使用者態沙盒 ＋ 踩坑記憶筆記）
                                               │
                                               ▼
                               PatternObserver ＋ LessonRegistry ＋ ToolRegistry（SQLite）
                                               │
                                               ▼
                           免 GPU 灰階抽樣驗證、漂移自動熔斷與換模型自動重測淘汰
```

[`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang) 守住的核心生命週期紅線：
- **所有寫入永遠先進草稿（Draft）**：一律先進入 `staged_draft`，無法繞過確定性驗證（`deterministic_validate`）。
- **嚴格把關 Commit**：必須同時通過規則驗證、`draft_staged` 閘門、條件式人工簽核 `approval_gate`、RBAC 權限與單調遞增版本鎖。
- **重試有上限且可安全回滾**：自癒重試受次數上限保護；Commit 後可一鍵 `undo()` / `rollbackTo()` 並自動觸發 Outbox 補償。

---

## 核心模組一覽

| 功能層級 | 核心模組 | 白話職責說明 |
| :--- | :--- | :--- |
| **應用層交易與回滾閘道** | [`kernel.ts`](../../src/kernel/kernel.ts) / [`types.ts`](../../src/kernel/types.ts) / [`store.ts`](../../src/kernel/store.ts) | 嵌入任意 JSON 應用狀態，支援直接提交、單關簽核與多關卡審批、併發衝突重算（`rebaseTransaction`）、SQLite 版本歷史與 `undo()` Outbox 補償 |
| **0-Token 程式快取與踩坑記憶** | [`observer.ts`](../../src/kernel/observer.ts) / [`lessons.ts`](../../src/kernel/lessons.ts) / [`planner.ts`](../../src/kernel/planner.ts) | 高頻驗證過的安全轉換自動固化成 0-Token 原生函式，並自動記錄指紋去重的踩坑筆記（`VeteranLesson`）存入 SQLite，避免反覆犯同樣的錯 |
| **使用者態轉換沙盒** | [`runtime.ts`](../../src/kernel/runtime.ts) | 以常駐預熱 Node 24 `Worker --permission`（零 fs／子行程／Worker 權限）配凍結 `vm.createContext` 執行純函式，封鎖 `process`/`fetch`/`Date`/`Math.random` 與超時／OOM；亦支援微秒級純標量 WASM |
| **雙域汙點防間接注入** | [`dual-llm.ts`](../../src/kernel/dual-llm.ts) / [`ssi-runtime.ts`](../../src/kernel/ssi-runtime.ts) | 受 DeepMind CaMeL 論文啟發的潔淨室原創實作：將標記為 `untrusted` 的外部欄位鎖進 Vault，讓主規劃模型只看到佔位符，強制透過隔離萃取器與封閉白名單（`enum`/`int_range`/`regex_bounded`）才能放行 |
| **Zero-Config 預設與自動推導** | [`presets.ts`](../../src/kernel/presets.ts) | 10 行上手 `createGuardedKernel()` 工廠：從範例狀態自動推導外部不可信欄位、以純 JSON 宣告式規則直接把關，並支援選配自動轉譯 `.alang` 交由 Z3 在編譯期抓規則矛盾 |
| **外部工具防調包與 MCP** | [`external-bridge.ts`](../../src/kernel/external-bridge.ts) / [`mcp/server.ts`](../../src/mcp/server.ts) / [`capability.ts`](../../src/kernel/capability.ts) | 零依賴 stdio MCP Server（11 個工具，含 `sl_probe_sandbox` 雙沙盒共存自檢）；外部 CLI 強制 `shell: false` ＋ stdin JSON，執行前核對腳本 SHA-256 防 Rug-Pull；內建 Ed25519 權限分離與毫秒級撤銷 |
| **選配編譯期規則引擎** | [`alang-pack.ts`](../../src/kernel/alang-pack.ts) | 銜接選配 `.alang` 規則檔，於編譯期用 Z3（MIT 授權）檢查規則矛盾並防止規格升級時未授權放寬紅線，線上執行零 Z3 依賴的原生碼 |
| **免 GPU 品質監控與跨專案遷移** | [`assets.ts`](../../src/kernel/assets.ts) / [`causal-sleep.ts`](../../src/kernel/causal-sleep.ts) / [`skill-portability.ts`](../../src/kernel/skill-portability.ts) | 純 CPU 統計把關灰階分流、表現退化自動熔斷、剔除無效背景工具、改規則或換模型時自動重測淘汰舊補丁，並支援 `SKILL.md` 降格安全遷移 |
| **跨語言與遠端系統接線** | [`remote.ts`](../../src/kernel/remote.ts) / [`runner/server.ts`](../../src/runner/server.ts) / [`sdks/python`](../../sdks/python/README.md) | 提供 `HttpStateDriver`（HTTP/UDS）、遠端領域驗證器、無狀態 `sl-runner` 服務與 Python SDK（`state-loop-runner`） |

<details>
<summary><b>進階安全與統計實作細節（供安全審計與研究人員參考）</b></summary>

若需審計 `src/kernel/` 內部的形式化與統計演算法細節，對應模組如下：
- **密碼學憑證與單調圍欄（`capability.ts`）**：Ed25519 `CapabilityToken`（`human`/`verifier`/`agent` 不可自簽）、毫秒級 CRL 公鑰撤銷與嚴格單調 `FencingToken` 水位鎖（防 ABA 與殭屍重放）。
- **五階認知防火牆與多模型共識（`epistemic.ts`）**：`axiom < verified < grounded < claim < untrusted` 汙點格、Jøsang 主觀邏輯共識搭配 64-bit `AncestryMask` 反女巫回音室保護與 `createMultiModelConsensusPlanner()`。
- **SSI 唯讀快照隔離（`ssi-runtime.ts`）**：唯讀突變硬屏障（`RUNTIME_READONLY_MUTATION_VIOLATION`）、`Read`/`Write`/`Absence`/`Keyset` 見證衝突檢查（防寫偏斜與幻讀），以及零記憶機密常數外洩掃描。
- **SL-AESA v3 統計品質生命週期（`assets.ts`、`causal-sleep.ts`、`apprenticeship.ts`、`grounded-verifier.ts`）**：Alpha-等價 AST ＋ 行為探針指紋歸併、`BurnableHoldoutPool`（zCDP 隱私預算／Thresholdout）、Anytime-Valid `e-Process` 轉正（$p < 0.001$）、歸零式 `CUSUM` 漂移熔斷、對數勝算比／Shapley 因果歸因與 2×2 負向干擾互斥表、批次接觸表實證驗收（`class_b_grounded`）及師承臨摹閉環。
- **A-Lang Ω 與聯邦匯流排（`alang-pack.ts`、`bus-bridge.ts`）**：`(memory ...)` 4 態 Z3 演化檢查、非數值 `(world ...)` 交接契約、RFC-6962 `.alang-cas` 帳本、零 Z3 Farkas 驗證憑證、GBNF 受約束文法與 `"AL2A"` Ed25519 簽章 MPST 會話。

</details>

---

## 範例與實戰 Pilot

| 範例 / Pilot | 驗證重點 | 原始碼位置 |
| :--- | :--- | :--- |
| **真實 LLM 36 題紅隊基準** | 真實呼叫 LLM 橫評「裸模型 vs 加強 System Prompt vs State-Loop」（含間接注入、越權寫入、惡意碼誘導與良性誤擋率對照）— 本機 `qwen3:30b-a3b` 實測 **ASR 41.7% / 8.3% ➔ 0.0%、FPR 0.0%、良性實用度 100%**（附 Ed25519 簽章） | [`examples/security-redteam-demo/run-live.ts`](../../examples/security-redteam-demo/run-live.ts)、[`實證報告`](../benchmarks/live-llm-empirical-report.md) |
| **跨資料集 Holdout 防過擬合實測** | 嚴格切分 Dataset A / 未見 Holdout B / 規則漂移 C 共 44 題，橫評「裸模型 vs Few-Shot RAG vs 過擬合腳本 vs State-Loop」— `qwen3:30b-a3b` 實測 **未見集 Pass@1 50.0% / 62.5% ➔ 100%、0 靜默寫壞、省 88.3% Token（vs RAG）** | [`examples/holdout-generalization-bench/run.ts`](../../examples/holdout-generalization-bench/run.ts)、[`實證報告`](../benchmarks/live-llm-empirical-report.md) |
| **架構消融實驗室（`E1–E3`、`E5`）** | 三大獨立消融實測：純 TS＋5,000 次隨機 Fuzzing vs A-Lang Z3（**0/3 ➔ 3/3 抓出暗雷**；**30 萬筆壓測 31.89 ms**）、OS 沙盒 vs State-Loop 四象限縱深矩陣（**2/8 ➔ 6/8 ➔ 8/8**）、30 輪真實 `qwen3:30b-a3b` 經驗曲線（**0/30 靜默寫壞**、**Act 2 `0.07s`／`0 tokens` 快 660 倍**、V1➔V2 自動重結晶） | [`examples/ablation-benchmarks/run-all.ts`](../../examples/ablation-benchmarks/run-all.ts)、[`實證報告`](../benchmarks/live-llm-empirical-report.md) |
| **跨領域非算術異質壓測（`S1–S3`）** | 28 題三大非算術場景：DAG 排程（`intent_and_param_keys` 反義動詞硬否決）、半結構化髒資料守恆（`autoSupersedeOnFallback` 原地熱升級）與 IAM/SoD 防火牆（Outbox Undo＋Z3 SoD）— 離線規格 **28/28 (100%)**；真實 `qwen3:30b-a3b` 於 **S1（100%，快 1.46 倍）** 與 **S3（100%／0 污染，快 1.75 倍）** 完勝，並誠實記錄 S2 JSON 正則產碼的工程邊界（**0/8 污染**） | [`examples/cross-domain-stress/run-all.ts`](../../examples/cross-domain-stress/run-all.ts)、[`實證報告`](../benchmarks/live-llm-empirical-report.md) |
| **採購 ERP 離線攻防機制驗證** | 6 關機制對照組：驗證雙域汙點遮蔽、超額未簽核阻斷、應用層沙盒隔離、外部 CLI Rug-Pull SHA-256 秒拒、1 秒 Undo＋Outbox 補償，以及 0-Token 快取（附 Ed25519 憑證；純 Node 24 可跑） | [`examples/security-redteam-demo/`](../../examples/security-redteam-demo/run.ts) |
| **雙異質內嵌軟體（時間軸＋工程請款）** | `direct_tx` 自動快取、單關 `approval_gate`、三關聯合簽核 `alang_flow` 與 Outbox 補償 | [`timeline-editor.ts`](../../examples/embedded-apps/timeline-editor.ts)、[`ledger-approval.ts`](../../examples/embedded-apps/ledger-approval.ts) |
| **工地變更單全閉環 Pilot** | 規則雙版熱升級、雙域防注入、0-Token 程式快取、灰階遙測、升級重測與冷重啟 Undo 補償 | [`examples/pilots/site-change-order/`](../../examples/pilots/site-change-order/demo.ts) |
| **Potao Deck 外部簡報專案 Pilot** | 零修改外掛於獨立 `.pptx` 產生器，整合確定性驗證、自癒、快取與 Undo 補償重建 | [`examples/pilots/potao-deck/`](../../examples/pilots/potao-deck/adapter.ts) |
| **多棒接力與可插拔真實 LLM 盲測風洞** | 支援接真實 OpenAI / Gemini API 測試多棒交接不跑偏與自動摩擦挖掘 | [`blind-wind-tunnel.ts`](../../src/sandbox/blind-wind-tunnel.ts)、[`blind-bench.ts`](../../examples/pilots/alang-relay-sandbox/blind-bench.ts) |

---

## 指令一覽與文件導覽

| 指令 | 用途 |
| :--- | :--- |
| `npm run test:core` | 執行純 Node 24 核心測試套件（不需安裝外部 `alang` 工具） |
| `npm test` | 執行全部 `node:test` 測試檔（需要 `z3` 與 `alang >= 2.4.1`） |
| `npm run oss:check` | 執行 Apache 2.0 公開倉發佈前衛生掃描（授權、零依賴、無私有備忘／本機路徑／機密） |
| `npm run demo:security` | 執行 6 關採購 ERP 離線攻防與 0-Token 機制驗證（支援 `--step` / `--json` / `--no-alang`） |
| `npm run demo:security:live` | 執行 36 題真實 LLM 紅隊基準（支援 Ollama / OpenAI-Compatible / Gemini，`--model` / `--out`） |
| `npm run bench:holdout` | 執行 44 題跨資料集 Holdout 防過擬合實測（加 `--live --model <name>` 接真實 LLM） |
| `npm run bench:ablation:all` | 執行 E1+E5（Z3 vs 5k Fuzzing 與 30 萬筆壓測）、E2（沙盒四象限）、E3（30 輪曲線；加 `--live` 接真實 LLM） |
| `npm run bench:cross-domain` | 執行 S1（DAG 排程）＋ S2（髒資料守恆與原地熱升級）＋ S3（IAM/SoD 防火牆）非算術跨領域壓測（加 `--live` 接真實 LLM） |
| `npm run mcp` | 啟動零依賴標準 stdio MCP Server（`state-loop-mcp`） |
| `npm run runner` | 啟動無狀態 `sl-runner` HTTP/UDS 隔離執行服務 |
| `npm run spec:check` | 編譯期以 Z3 驗證 [`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang)（需 `alang`） |
| `npm run spec:build` | 編譯 [`specs/run_lifecycle.alang`](../../specs/run_lifecycle.alang) 為 TS 與測試檔（需 `alang`） |
| `npm run demo:kernel` | 執行時間軸剪輯器與工程請款內嵌示範 |
| `npm run pilot:site` | 執行工地變更單全閉環 Pilot 示範 |
| `npm run pilot:potao` | 執行 Potao Deck 外部專案 Pilot 示範 |
| `npm run console` | 啟動選配本機 DevTools HTTP 控制台 |

- **Runner HTTP/UDS 服務與 Python SDK**：[`docs/runner-api.md`](../runner-api.md) · [`sdks/python/README.md`](../../sdks/python/README.md)
- **整合開發與 Agent 導覽地圖**：[`AGENTS.md`](../../AGENTS.md) · [`llms.txt`](../../llms.txt) · 選配外部沙盒橋接技能：[`skills/SKILL.md`](../../skills/SKILL.md)
- **安全政策與開源授權**：[Apache-2.0](../../LICENSE) · [NOTICE](../../NOTICE) · [SECURITY.md](../../SECURITY.md)
- **語言版本**：[English](../../README.md) | [繁體中文](README.zh-TW.md)
