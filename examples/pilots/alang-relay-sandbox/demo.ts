import { runLanguageEvolutionWindTunnel } from '../../../src/sandbox/alang-relay-sandbox.ts';

async function main(): Promise<void> {
  console.log('=== State-Loop × A-Lang 多棒接力與語言演化風洞實測 ===\n');
  const rep = await runLanguageEvolutionWindTunnel();

  console.log(`1. ${rep.novelRelay.scenario}`);
  console.log(
    `   - 純 Markdown 累積傳遞：漏放漂移 ${rep.novelRelay.mdOnlyDriftsEscaped} 次 | 第 5 棒交接載體 ${rep.novelRelay.finalMdCarryBytes} bytes`,
  );
  console.log(
    `   - StateKernel + .alang World：漏放漂移 ${rep.novelRelay.alangDriftsEscaped} 次（攔截並自我修復 ${rep.novelRelay.alangDriftsIntercepted}/${rep.novelRelay.alangSelfHealsSucceeded} 次）| 第 5 棒導航卡 ${rep.novelRelay.finalAlangLensBytes} bytes（精簡 ${rep.novelRelay.contextReductionPct}%）`,
  );
  console.log(
    `   - PatternObserver 結晶 0-Token Action：${rep.novelRelay.crystallizedActionsCount} 個 | 退步分支 rollbackTo() 驗證：${rep.novelRelay.rollbackVerified}`,
  );
  for (const h of rep.novelRelay.perHop) {
    const tag =
      h.alangDriftsIntercepted > 0
        ? `攔截 [${h.interceptedCodes.join(', ')}] -> 自癒提交`
        : '直接通過';
    console.log(
      `     Hop ${h.hop} (${h.title}): MD=${h.mdCarryBytes}B vs Lens=${h.alangCarryBytes}B | ${tag}`,
    );
  }

  console.log(`\n2. ${rep.engineeringShift.scenario}`);
  console.log(
    `   - 5 班次口述政策留存：${rep.engineeringShift.oralPoliciesRetained}/${rep.engineeringShift.oralPoliciesTotal} | 數值 SLA Z3 驗證：${rep.engineeringShift.numericRedlinesVerified} | 交接卡 ${rep.engineeringShift.finalLensBytes} bytes`,
  );

  console.log(
    `\n3. AI 直覺語法一次通過率（外迴圈摩擦探測）：${rep.naturalIdioms.passedFirstTry}/${rep.naturalIdioms.total} (${rep.naturalIdioms.passRatePct}%)`,
  );
  for (const p of rep.naturalIdioms.probes) {
    console.log(`   - ${p.name}: ${p.passedFirstTry ? 'PASS' : 'FAIL'} (${p.elapsedMs}ms)`);
  }
}

await main();
