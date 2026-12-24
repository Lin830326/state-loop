import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  NarrativeReportAdapter,
  ReconciliationJsonAdapter,
  RecipeRegistry,
  LiveSampleStore,
  StateLoopEngine,
} from './index.ts';
import type { ActorContext } from './index.ts';

const REPORT_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snapshot = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, department, metrics } = snapshot.data;
const rows = metrics
  .map((m) => \`<tr><td>\${m.metricId}</td><td>\${m.label}</td><td>\${m.actual}\${m.unit}</td><td>\${m.target}\${m.unit}</td><td>\${m.highlight}</td></tr>\`)
  .join('');

const html = \`<!doctype html>
<html lang="zh-Hant" data-state-loop-preview="sandboxed">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>\${period} 營運敘事報表</title>
  <style>body{font-family:sans-serif;padding:24px;}table{border-collapse:collapse;width:100%;}th,td{border:1px solid #ccc;padding:8px;}</style>
</head>
<body>
  <h1>\${period} 敘事營運報表（部門：\${department}）</h1>
  <table>
    <thead><tr><th>指標代碼</th><th>指標名稱</th><th>實績</th><th>目標</th><th>現場備註</th></tr></thead>
    <tbody>\${rows}</tbody>
  </table>
</body>
</html>\`;

writeFileSync(join(process.env.STATE_LOOP_OUTPUT_DIR, 'report.html'), html, 'utf8');
`;

const RECON_SCRIPT = `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const snapshot = JSON.parse(readFileSync(join(process.env.STATE_LOOP_INPUT_DIR, 'snapshot.json'), 'utf8'));
const { period, entityId, currency, bankEntries, ledgerEntries } = snapshot.data;

const bankTotalCents = bankEntries.reduce((s, e) => s + e.amountCents, 0);
const ledgerTotalCents = ledgerEntries.reduce((s, e) => s + e.amountCents, 0);
const netVarianceCents = bankTotalCents - ledgerTotalCents;

// 以手續費或科目差異對應異常與借貸平衡調整分錄
const feeEntry = bankEntries.find((e) => e.amountCents < 0) ?? bankEntries[0];
const absVariance = Math.abs(netVarianceCents);

const payload = {
  period,
  entityId,
  currency,
  summary: {
    bankTotalCents,
    ledgerTotalCents,
    netVarianceCents,
    totalDebitCents: absVariance,
    totalCreditCents: absVariance,
  },
  anomalies: [
    {
      entryId: feeEntry.entryId,
      reason: '銀行已扣繳但 ERP 帳簿尚未過帳之手續費差異',
      expectedCents: 0,
      actualCents: netVarianceCents,
      deltaCents: netVarianceCents,
    },
  ],
  adjustments: [
    {
      accountCode: '6120',
      memo: '補認列銀行手續費支出',
      debitCents: absVariance,
      creditCents: 0,
    },
    {
      accountCode: '1102',
      memo: '調減銀行存款餘額',
      debitCents: 0,
      creditCents: absVariance,
    },
  ],
};

writeFileSync(
  join(process.env.STATE_LOOP_OUTPUT_DIR, 'reconciliation.json'),
  JSON.stringify(payload, null, 2),
  'utf8',
);
`;

async function main(): Promise<void> {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-demo-'));
  try {
    const sampleStore = new LiveSampleStore(join(tmpRoot, 'samples'));
    const recipeRegistry = new RecipeRegistry(join(tmpRoot, 'recipes'));
    const engine = new StateLoopEngine({
      workspaceDir: join(tmpRoot, 'sandboxes'),
      sampleStore,
      recipeRegistry,
    });

    const engineer: ActorContext = {
      userId: 'wuhe-eng',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
      permissions: [
        'snapshot:read',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    };

    const controller: ActorContext = {
      userId: 'finance-lead',
      principalKind: 'human',
      tenantId: 'tenant-alpha',
      roles: ['approver'],
      permissions: [
        'snapshot:read',
        'state:approve',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    };

    console.log('=== [1] 領域一：敘事 HTML 報表（冷啟動 → 閉環修正 → Draft/Commit → 雙循環沉澱）===');
    const reportAdapter = new NarrativeReportAdapter();
    const run1 = await engine.runTask({
      adapter: reportAdapter,
      actor: engineer,
      goal: '產出 2026-Q4 工務部營運敘事 HTML 報表',
      params: { period: '2026-Q4' },
      tokensUsed: 1800,
      executor: async ({ sandbox }) => {
        // 模擬第 1 次錯誤嘗試：含 <script> 與外連
        await writeFile(
          join(sandbox.outputDir, 'report.html'),
          '<html><body><script>alert(1)</script><a href="https://evil.example">外連</a></body></html>',
          'utf8',
        );
        const failRes = await sandbox.runCommand('verify-output');
        console.log(`  第 1 次 verify-output exitCode=${failRes.exitCode}（資安掃描已攔截）`);

        // 第 2 次修正：寫入純本機可重跑腳本並執行
        await writeFile(join(sandbox.workDir, 'generate.mjs'), REPORT_SCRIPT, 'utf8');
        await sandbox.runNodeScript(REPORT_SCRIPT, 'generate.mjs');
        const passRes = await sandbox.runCommand('verify-output');
        console.log(`  第 2 次 verify-output exitCode=${passRes.exitCode}（通過 CSP / 沙盒 / 資安掃描）`);
      },
    });
    console.log(`  Run ${run1.runId} 目前狀態：${run1.lifecycle.state}（強制先進 Draft）`);

    const reportCommit = await engine.commitRun(run1.runId, reportAdapter, engineer);
    console.log(`  已 Commit 報表版本：v${reportCommit.version}`);

    await engine.promoteRunToSample(run1.runId, engineer, {
      title: '工務部季度報表標準格式',
      tags: ['construction', 'html'],
    });
    const reportRecipe = await engine.promoteRunToRecipe(run1.runId, engineer, {
      name: 'construction_kpi_html',
      description: '依工務部 KPI 快照組裝離線沙盒 HTML 報表',
    });
    console.log(`  已沉澱活範本與 0-Token 配方：${reportRecipe.toolFilename}`);

    const replayReport = await engine.replayRecipe({
      recipeId: reportRecipe.recipeId,
      adapter: reportAdapter,
      actor: engineer,
      params: { period: '2027-Q1' },
    });
    console.log(
      `  2027-Q1 0-Token Replay 完成：state=${replayReport.lifecycle.state}, tokensUsed=${replayReport.tokensUsed}`,
    );

    console.log('\n=== [2] 領域二：異常數據對帳 JSON（數值平衡驗證 + 人工核准閘門 + Rollback）===');
    const reconAdapter = new ReconciliationJsonAdapter();
    const run2 = await engine.runTask({
      adapter: reconAdapter,
      actor: engineer,
      goal: '執行 2026-12 TW-HQ 銀行與 ERP 異常對帳',
      params: { period: '2026-12', entityId: 'TW-HQ' },
      tokensUsed: 1450,
      executor: async ({ sandbox }) => {
        await writeFile(join(sandbox.workDir, 'generate.mjs'), RECON_SCRIPT, 'utf8');
        await sandbox.runNodeScript(RECON_SCRIPT, 'generate.mjs');
        const res = await sandbox.runCommand('verify-output');
        console.log(`  對帳 verify-output exitCode=${res.exitCode}（借貸平衡與差異閉環通過）`);
      },
    });
    console.log(`  Run ${run2.runId} 目前狀態：${run2.lifecycle.state}`);

    await engine.approveDraft(run2.runId, controller, '確認手續費差異分錄無誤，准予過帳');
    const reconCommit = await engine.commitRun(run2.runId, reconAdapter, controller);
    console.log(`  人工核准後已 Commit 總帳版本：v${reconCommit.version}`);

    const reconRecipe = await engine.promoteRunToRecipe(run2.runId, controller, {
      name: 'monthly_bank_reconciliation',
      description: '自動計算銀行與 ERP 淨差異並產生借貸平衡調整分錄',
    });

    const rb = await engine.rollbackRun(run2.runId, reconAdapter, controller, 0, '示範一鍵回滾至期初');
    console.log(`  已一鍵 Rollback：v${rb.fromVersion} -> v${rb.toVersion}，狀態：${engine.getRun(run2.runId)?.lifecycle.state}`);

    const replayRecon = await engine.replayRecipe({
      recipeId: reconRecipe.recipeId,
      adapter: reconAdapter,
      actor: engineer,
      params: { period: '2027-01', entityId: 'TW-HQ' },
    });
    console.log(
      `  2027-01 0-Token 對帳 Replay：state=${replayRecon.lifecycle.state}, tokensUsed=${replayRecon.tokensUsed}（仍停在 Draft 等候人工核准）`,
    );
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

await main();
