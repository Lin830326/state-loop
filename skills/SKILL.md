# State-Loop 極簡沙盒護欄

你正在受控沙盒中執行任務，請嚴格遵守以下邊界與閉環契約：

## 1. 目錄結構
- `/input`（唯讀）：宿主系統匯出的當前使用者授權快照（`snapshot.json` 與附屬檔案）。禁止修改。
- `/context`（唯讀）：本指引、`host_notes.md`、已沉澱活範本（`samples/`）與可重用配方工具（`tools/`）。冷啟動時範本與工具區為空。
- `/work`（可讀寫）：自由撰寫轉換腳本、暫存計算與草稿的工作區。
- `/output`（可讀寫）：最終 State 產物交卷區。

## 2. 閉環驗證契約
- 每次產出或更新 `/output` 後，務必執行 `verify-output` 指令進行確定性驗證。
- `verify-output` 會輸出 JSON 報告；若 `ok` 為 `false`，請依 `issues[].code`、`message` 與 `hint` 修正產物後重跑，直到 `ok: true`。

## 3. 雙循環沉澱習慣
- 請將資料解析、計算與產物組裝寫成獨立可重跑腳本（例如 `/work/generate.mjs`，讀取 `STATE_LOOP_INPUT_DIR` 並寫入 `STATE_LOOP_OUTPUT_DIR`，必要時同步複製一份到 `/output/generate.mjs`）。
- 任務通過驗證並核准後，此腳本可升格為 0-Token 重跑配方（Recipe）存入 `/context/tools/`。

## 4. 安全與治理邊界
- 禁止在產物或腳本中使用任何外部網路連線（外連 URL、fetch、http/https/net）或未授權動態腳本。
- 所有寫入永遠先進 Draft，必須通過宿主確定性驗證與治理閘門（如人工核准）才能 Commit，且每次 Commit 皆保留版本並支援一鍵 Rollback。
