# state-loop-runner Python SDK

`ZeroCapabilityRuntime` (`sl-runner`) 的官方 Python SDK，支援同步（`SLRunnerClient`）與非同步（`AsyncSLRunnerClient`）介面，並同時支援 TCP HTTP 與 Unix Domain Socket（UDS）傳輸。

## 安裝

```bash
pip install ./sdks/python
# 或開發模式：
uv pip install -e ./sdks/python[dev]
```

## 快速開始

### 同步用法

```python
from state_loop_runner import SLRunnerClient, SLRunnerConfig

with SLRunnerClient(SLRunnerConfig(base_url="http://127.0.0.1:8787")) as client:
    health = client.health()
    print("Permission model enforced:", health.permission_model_enforced)

    res = client.execute(
        source_code="(state, params) => { const next = structuredClone(state); next.count += params.delta; return next; }",
        state={"count": 1},
        params={"delta": 2},
    )
    print(res.next_state, res.code_digest)
```

### 驗證 Token

Runner 設有 `SL_RUNNER_AUTH_TOKEN` 時，傳入 `SLRunnerConfig(auth_token=...)`，或在用戶端行程設定同名環境變數。Token 不會出現在 `repr` 或 SDK 日誌中。

### 非同步用法

```python
from state_loop_runner import AsyncSLRunnerClient, SLRunnerConfig

async with AsyncSLRunnerClient(SLRunnerConfig(base_url="http://127.0.0.1:8787")) as client:
    res = await client.execute(
        source_code="(state, params) => ({ count: state.count + params.delta })",
        state={"count": 10},
        params={"delta": 5},
    )
```

### 摘要計算

```python
from state_loop_runner import compute_code_digest, verify_code_digest

digest = compute_code_digest(source_code)
assert verify_code_digest(source_code, digest)
```
