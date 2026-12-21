# `google-research/harness2` 外部驗證伴侶範本（State-Loop + A-Lang Ω）

[English](README.md)

> **獨立開源社群伴侶範本**：相容於 [`google-research/harness2`](https://github.com/google-research/harness2) 的分領域經驗庫檔案格式（`INDEX.md`、`harnesses/<task>/EXPERIENCE.md` 與 `harness/` 目錄樹），與 Google Research 無官方隸屬或背書關係。

## 為什麼需要這個外部驗證層（呼應 `harness2` PR #289）

在 [`google-research/harness2`](https://github.com/google-research/harness2) 中，任務層遞迴（`Propose–Probe–Compose`）刻意不依賴 ground-truth 回饋，而經驗庫會將獲選的 Harness 與 `EXPERIENCE.md`（`cue / lesson / evidence` 三元組）存檔供後續任務沿用。

正如社群在 **[PR #289（`docs: external validation pattern for adopted lessons`）](https://github.com/google-research/harness2/pull/289)** 指出的核心缺口：若直接把「生成端選中」當成證據，容易引發**自我強化（self-reinforcement）**——例如某條過寬的觸發詞在開發集拿到 `4/4`，卻誤抓了相鄰任務（false captures），卻沒有獨立帳本能攔截或退場。

本零依賴範本**完全不改動 Harness² 核心**，將其保留為變異生成器，在外層接上 **State-Loop（Node.js >= 24 交易治理核心）＋ A-Lang Ω（Z3 編譯期證明）**：

1. **相容真實格式**：[`parser.ts`](parser.ts) 直接解析 `harness2/core/library.py` 產出的 `EXPERIENCE.md` 與 `harness/` 樹，計算防竄改 SHA-256 並檢查是否外洩 grader verdict。
2. **強制隔離泳道（Quarantine Lane）**：所有自生成條目只能透過 `<= 20%` 探索槽位試跑，絕不能直接成為主力選項。
3. **預註冊保留集＋誤抓一票否決**：驗證凍結的 held-out SHA-256 雜湊、執行 `BurnableHoldoutPool` zCDP 差分隱私 Thresholdout 防過擬合，只要 `neighborFalseCaptures > 0` 立即觸發 `E_FALSE_CAPTURE_REGRESSION` 拒絕晉升。
4. **獨立結果帳本＋1 秒回滾**：透過 SQLite `StateKernel` 記錄每次 `gain / regression / neutral`、計算衰減信用、Anytime-Valid `e-Process` 達標才通過 A-Lang `graduation_gate_rule` 轉正；上線後一旦觸發 `Resetting CUSUM` 漂移或退化，自動執行 **1 秒 `undo()`** 並退場。
5. **Z3 防偷偷放寬門檻**：`(memory lesson_validation_policy)` 以 Z3 四態演化鎖死 `>= 3` 次實跑、`>= 80%` 成功率、`0` 退化、`0` 誤抓，代理未經人類授權無法將門檻偷降為 `50%`。

## 30 秒開跑（零 npm 依賴）

```bash
# 完整模式（啟用本機 alang + Z3 編譯期證明與反放寬檢查）
npm run pilot:harness2

# 純 Node >= 24 降級模式（免裝外部執行檔）
npm run pilot:harness2:node

# 直接稽核既有 Harness² 領域經驗庫目錄（輸出 JSON）
node examples/pilots/harness2-external-validator/demo.ts --library /path/to/domain_library --json

# 透過零依賴 Python 3.12 橋接腳本掛入 Harness² scripts/ 槽位
python examples/pilots/harness2-external-validator/harness2_hook_snippet.py --library /path/to/domain_library --no-alang
```

## 執行回歸測試

```bash
node --test tests/pilot_harness2_external_validator.test.ts
```
