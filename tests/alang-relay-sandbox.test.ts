import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runLanguageEvolutionWindTunnel } from '../src/sandbox/alang-relay-sandbox.ts';

test('State-Loop x A-Lang multi-relay writing, cross-shift handoff, and language evolution wind-tunnel sandbox', async () => {
  const rep = await runLanguageEvolutionWindTunnel();

  // 1. 5-relay book writing: plain MD missed 3 drifts; StateKernel + .alang world intercepted 100% and self-healed with 0 drift and fewer bytes
  assert.equal(rep.novelRelay.hops, 5);
  assert.equal(rep.novelRelay.mdOnlyDriftsEscaped, 3);
  assert.equal(rep.novelRelay.alangDriftsEscaped, 0);
  assert.equal(rep.novelRelay.alangDriftsIntercepted, 3);
  assert.equal(rep.novelRelay.alangSelfHealsSucceeded, 3);
  assert.ok(
    rep.novelRelay.contextReductionPct > 50,
    `expected >50% context reduction vs accumulated MD, got ${rep.novelRelay.contextReductionPct}%`,
  );
  assert.ok(
    rep.novelRelay.crystallizedActionsCount >= 1,
    `expected >=1 crystallized 0-token action, got ${rep.novelRelay.crystallizedActionsCount}`,
  );
  assert.equal(rep.novelRelay.rollbackVerified, true);

  // 2. 5-shift engineering handoff: hybrid world + memory preserved 100% of spoken policies and numeric guardrails
  assert.equal(rep.engineeringShift.shifts, 5);
  assert.equal(rep.engineeringShift.oralPoliciesRetained, rep.engineeringShift.oralPoliciesTotal);
  assert.equal(rep.engineeringShift.numericRedlinesVerified, true);

  // 3. Outer-loop syntax friction probe: 5 intuitive syntax patterns passed 100% on first attempt
  assert.equal(rep.naturalIdioms.passedFirstTry, rep.naturalIdioms.total);
  assert.equal(rep.naturalIdioms.passRatePct, 100);
});
