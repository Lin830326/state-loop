# State-Loop 無狀態隔離執行器（`sl-runner`）API 契約與部署指南

`sl-runner` 是 State-Loop 原生提供的**無狀態、零依賴隔離執行面**，讓非 Node.js 宿主系統（Python / Go / Java / .NET）不必重寫 `ZeroCapabilityRuntime` 或雜湊／Diff 演算法，就能在獨立隔離容器中安全執行 AI 產生的狀態轉換函式與回歸驗證。

- **內層防護**：Node 24 `Worker`（`execArgv: ['--permission']`，零 fs / child_process / worker 權限 + fail-closed 啟動預檢）+ `vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } })` + JSON 跨 realm 邊界 + `timeoutMs` / `maxMemoryMb` / `maxOutputBytes`。
- **外層防護**：獨立硬化容器（`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`、無資料庫帳密、無 LLM API Key、無外網連線）。

---

## 1. 端點契約

### `GET /health`
回傳目前 Runner 健康狀態與 Node `--permission` 權限模型探測結果。若權限模型未生效，回傳 `503`（fail-closed）。

```json
{
  "ok": true,
  "service": "state-loop-runner",
  "nodeVersion": "v24.16.0",
  "permissionModel": {
    "enforced": true,
    "fsRead": false,
    "fsWrite": false,
    "child": false,
    "worker": false
  },
  "activeExecutions": 0,
  "maxConcurrency": 4,
  "limits": {
    "maxBodyBytes": 12582912,
    "maxTimeoutMs": 5000,
    "maxMemoryMb": 128,
    "maxOutputBytes": 10485760,
    "maxRegressionCases": 50
  }
}
```

### `POST /v1/execute`
在隔離 Worker 內執行 `(state, params, actions) => nextState`，並回傳與 TypeScript `StateKernel` 一致的 `codeDigest`、`normalizedHash`、`diffPaths` 與 `diffSignature`。

**Request**
```json
{
  "sourceCode": "(state, params, actions) => ({ ...state, count: state.count + params.delta })",
  "state": { "count": 10 },
  "params": { "delta": 5 },
  "availableActions": {
    "helper": "(s, p) => s"
  },
  "limits": {
    "timeoutMs": 1000,
    "maxMemoryMb": 64,
    "maxOutputBytes": 5242880
  }
}
```
> 伺服器會強制夾制 `limits`，呼叫端傳入的值絕不可超過環境變數設定的伺服器上限。

**Response (`200 OK`)**
```json
{
  "ok": true,
  "nextState": { "count": 15 },
  "durationMs": 11,
  "outputBytes": 12,
  "codeDigest": "<sha256>",
  "normalizedHash": "<sha256>",
  "diffPaths": ["count"],
  "diffSignature": "count"
}
```

### `POST /v1/regress`
針對多組歷史 `(beforeState, params, expectedAfterState)` 執行無狀態回歸驗證，供宿主系統進行結晶審查與規則升級後的 `revalidateActions`。

**Request**
```json
{
  "sourceCode": "(state, params) => ({ total: state.total + params.add })",
  "availableActions": {},
  "includeActualStates": false,
  "limits": { "timeoutMs": 1000, "maxMemoryMb": 64, "maxOutputBytes": 5242880 },
  "cases": [
    {
      "caseId": "obs-1",
      "beforeState": { "total": 10 },
      "params": { "add": 5 },
      "expectedAfterState": { "total": 15 }
    }
  ]
}
```
> 若宿主希望自行執行領域驗證器（如公式 AST 或守恆檢查），可將 `includeActualStates` 設為 `true` 取得每筆 `actualAfterState`。

### 錯誤碼對照

| HTTP Status | `error.code` | 意義與宿主建議處置 |
|---|---|---|
| `400` | `RUNNER_INVALID_REQUEST` / `RUNNER_INVALID_JSON` | 請求格式或型別錯誤 |
| `413` | `RUNNER_BODY_TOO_LARGE` | 請求本體超過 `SL_RUNNER_MAX_BODY_BYTES` |
| `422` | `RUNTIME_TIMEOUT` / `RUNTIME_MEMORY_LIMIT_EXCEEDED` / `RUNTIME_OUTPUT_LIMIT_EXCEEDED` / `RUNTIME_INPUT_LIMIT_EXCEEDED`（`state` 超過輸出上限的 4 倍、`params` 超過輸出上限，或物件數量多到解析需超過約 2.5 GB；見「狀態大小上限」）/ `RUNTIME_NONDETERMINISTIC_API` / `RUNTIME_EXECUTION_ERROR` | `ZeroCapabilityRuntime` 攔截到超時、OOM、超量輸出、非確定性 API（`Math.random`/`Date`）或非法存取；**宿主應記錄稽核並視需要發出安全警示** |
| `429` | `RUNNER_BUSY` | 併發執行數已達 `SL_RUNNER_MAX_CONCURRENCY` |

---

## 2. 硬化部署範例（Docker Compose）

### 建置映像檔
```bash
docker build -f Dockerfile.runner -t state-loop-runner:v0.3.0-runner .
```

### 模式 A：內部斷網橋接（`internal: true`，最易與既有 Compose 整合）
```yaml
services:
  host-api:
    networks: [backend, sl_sandbox]
    environment:
      SL_RUNNER_URL: http://sl-runner:8787
      SL_RUNNER_AUTH_TOKEN: ${SL_RUNNER_AUTH_TOKEN:?set a random token}

  sl-runner:
    image: state-loop-runner:v0.3.0-runner
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 64
    mem_limit: 2g
    cpus: "1.0"
    networks: [sl_sandbox]
    environment:
      # 映像監聽 0.0.0.0，沒有 Token 會拒絕啟動
      SL_RUNNER_AUTH_TOKEN: ${SL_RUNNER_AUTH_TOKEN:?set a random token}
    # 不開任何外部 ports、不掛資料 volume、不給任何 API Key

networks:
  backend: {}
  sl_sandbox:
    internal: true
```

### 模式 B：極致隔離（`network_mode: none` + Unix Domain Socket）
```yaml
services:
  host-api:
    volumes:
      - sl_sock:/run/sl-runner
    environment:
      SL_RUNNER_SOCKET_PATH: /run/sl-runner/runner.sock

  sl-runner:
    image: state-loop-runner:v0.3.0-runner
    network_mode: none
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 64
    mem_limit: 2g
    environment:
      SL_RUNNER_SOCKET_PATH: /run/sl-runner/runner.sock
    volumes:
      - sl_sock:/run/sl-runner

volumes:
  sl_sock:
    driver_opts:
      type: tmpfs
      device: tmpfs
```

---

## 3. 環境變數

| 變數 | 預設值 | 說明 |
|---|---|---|
| `SL_RUNNER_SOCKET_PATH` | （未設） | 設定時改監聽 Unix Domain Socket，優先於 TCP |
| `SL_RUNNER_HOST` | `127.0.0.1`（容器內 `0.0.0.0`） | TCP 監聽位址 |
| `SL_RUNNER_PORT` | `8787` | TCP 監聽埠 |
| `SL_RUNNER_ALLOWED_HOSTS` | （未設） | 以逗號分隔的額外允許 `Host` 主機名稱（例如 compose 服務名 `sl-runner`）；迴環名稱一律保留 |
| `SL_RUNNER_AUTH_TOKEN` | （未設） | Bearer Token；監聽非迴環位址時必填 |
| `SL_RUNNER_MAX_BODY_BYTES` | `25165824` (24 MiB) | 請求 Body 上限 |
| `SL_RUNNER_MAX_CONCURRENCY` | `4` | 同時執行隔離 Worker 數上限 |
| `SL_RUNNER_MAX_TIMEOUT_MS` | `5000` | 單次轉換硬超時上限（ms） |
| `SL_RUNNER_MAX_MEMORY_MB` | `128` | 單次 Worker 記憶體硬上限（MB） |
| `SL_RUNNER_MAX_OUTPUT_BYTES` | `10485760` (10 MiB) | 單次轉換輸出 JSON 大小上限（bytes） |
| `SL_RUNNER_MAX_REGRESSION_CASES` | `50` | `/v1/regress` 單次樣本上限 |

---

## 4. 沙盒內建工具與公式確定性規則

- **確定性禁止**：沙盒內禁用 `Math.random()` 與 `Date`（含 `Date.now()` / `new Date()` / `Date()`），呼叫會立即拋出 `RUNTIME_NONDETERMINISTIC_API`（HTTP 422）。
- **狀態大小上限**：輸入與輸出用同一套量法。輸出 `nextState` 受 `maxOutputBytes`（JSON 的 UTF-8 位元組數）、巢狀深度 128 與物件數量（估算解析記憶體 1.5 GB）限制，寫得出的狀態一定能當下一次的輸入。輸入 `state` 另放寬到輸出上限（至少 10 MiB）的 4 倍，讓超限的舊狀態能用縮小它的轉換處理；`params` 上限等於輸出上限（至少 10 MiB）。
- **記憶體**：`maxMemoryMb` 是轉換本身的額度；Worker 實際的 heap 上限另加上依輸入結構估算的量與輸出序列化所需（預設約多 60 MB，接近 10 MiB 的大量小物件狀態可到 1～2 GB），部署時容器記憶體需一併考慮。每個隔離 Worker 住在自己的子行程（閒置時約 70 MB），轉換用光記憶體時只有該子行程中止並回 `RUNTIME_MEMORY_LIMIT_EXCEEDED`，Runner 照常服務；環境不准開子行程時 Worker 會留在 Runner 行程內，這時仍可能中止整個行程，請搭配容器重啟策略。
- **二進位記憶體預算**：`ArrayBuffer`／TypedArray 配置依單次執行**累計**位元組計入 `maxMemoryMb`（釋放不退還、複製可能重複計算），超過即拋出 `RUNTIME_MEMORY_LIMIT_EXCEEDED`；`WebAssembly.Memory` 一律拒絕。
- **安全深拷貝（v0.3.0+）**：沙盒 `globalThis.structuredClone` 為鎖死 realm 內實作並凍結（支援循環參照、`Array`、`Map`、`Set`、`RegExp`、`ArrayBuffer` 與純資料物件），可直接在純轉換中使用 `structuredClone(state)`，且無法透過 `.constructor.constructor` 逃逸。

---

## 5. 官方 Python SDK

非 Node.js 宿主可使用 [`sdks/python/`](../sdks/python/README.md) 的 `state-loop-runner` 套件：
- 同步用戶端：`SLRunnerClient`（支援 `with SLRunnerClient(...) as client:` 與 Unix Domain Socket）
- 非同步用戶端：`AsyncSLRunnerClient`（支援 `async with AsyncSLRunnerClient(...) as client:` 與 Unix Domain Socket）
- 摘要工具：`compute_code_digest()`、`verify_code_digest()`
