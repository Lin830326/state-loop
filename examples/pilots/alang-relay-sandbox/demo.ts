import { runLanguageEvolutionWindTunnel } from '../../../src/sandbox/alang-relay-sandbox.ts';

async function main(): Promise<void> {
  console.log('=== State-Loop x A-Lang Multi-Hop Relay & Language Evolution Wind Tunnel ===\n');
  const rep = await runLanguageEvolutionWindTunnel();

  console.log(`1. ${rep.novelRelay.scenario}`);
  console.log(
    `   - Raw Markdown accumulation: drifts escaped=${rep.novelRelay.mdOnlyDriftsEscaped} | Hop 5 handoff carrier=${rep.novelRelay.finalMdCarryBytes} bytes`,
  );
  console.log(
    `   - StateKernel + .alang World: drifts escaped=${rep.novelRelay.alangDriftsEscaped} (intercepted & self-healed ${rep.novelRelay.alangDriftsIntercepted}/${rep.novelRelay.alangSelfHealsSucceeded}) | Hop 5 lens=${rep.novelRelay.finalAlangLensBytes} bytes (${rep.novelRelay.contextReductionPct}% reduction)`,
  );
  console.log(
    `   - PatternObserver crystallized 0-Token Actions: ${rep.novelRelay.crystallizedActionsCount} | Regressive branch rollbackTo() verified: ${rep.novelRelay.rollbackVerified}`,
  );
  for (const h of rep.novelRelay.perHop) {
    const tag =
      h.alangDriftsIntercepted > 0
        ? `intercepted [${h.interceptedCodes.join(', ')}] -> self-healed commit`
        : 'direct pass';
    console.log(
      `     Hop ${h.hop} (${h.title}): MD=${h.mdCarryBytes}B vs Lens=${h.alangCarryBytes}B | ${tag}`,
    );
  }

  console.log(`\n2. ${rep.engineeringShift.scenario}`);
  console.log(
    `   - 5-shift oral policies retained: ${rep.engineeringShift.oralPoliciesRetained}/${rep.engineeringShift.oralPoliciesTotal} | Numeric SLA Z3 verified: ${rep.engineeringShift.numericRedlinesVerified} | Handoff lens=${rep.engineeringShift.finalLensBytes} bytes`,
  );

  console.log(
    `\n3. AI intuitive syntax 1st-try pass rate (outer-loop friction probe): ${rep.naturalIdioms.passedFirstTry}/${rep.naturalIdioms.total} (${rep.naturalIdioms.passRatePct}%)`,
  );
  for (const p of rep.naturalIdioms.probes) {
    console.log(`   - ${p.name}: ${p.passedFirstTry ? 'PASS' : 'FAIL'} (${p.elapsedMs}ms)`);
  }
}

await main();
