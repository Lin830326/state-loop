import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'node:test';
import {
  DEFAULT_BLIND_SUITES,
  createStaticTranscriptBlindAgent,
  parseBlindAgentOutput,
  runBlindWindTunnel,
} from '../src/sandbox/blind-wind-tunnel.ts';
import type { BlindTranscriptEntry } from '../src/sandbox/blind-wind-tunnel.ts';

test('BlindWindTunnel: catches Attempt-1 syntax/dropped-thread/illegal-relaxation friction, logs rejected.jsonl, and self-heals on feedback', async () => {
  const entries: BlindTranscriptEntry[] = [
    // Suite A Hop 1 Attempt 1: intentionally drops unresolved thread silver_pendulum_crack -> E_WORLD_THREAD_DROPPED
    {
      suiteId: 'fog_harbor_novel',
      hop: 1,
      attempt: 1,
      output: {
        alangSource: `(module "fog_harbor_e1_bad")
(world fog_harbor
  (epoch 1)
  (parent_hash "e0")
  (entity su_wan (kind Character)
    (attr hearing_state "right_ear_deafened")
    (attr location "gear_chamber"))
  (fact old_blueprint_stolen "Old clocktower blueprint was stolen")
  (fact mayor_melted_bell "Mayor Qin secretly melted the ancient bell for munitions" (keywords "mayor melted bell,mayor stole bell"))
  (lens su_wan (knows old_blueprint_stolen) (blind_to mayor_melted_bell)))`,
        markdownDoc: '# Chapter 1\n\nSu Wan climbed into the gear room to inspect the crack.',
      },
    },
    // Suite A Hop 1 Attempt 2: self-heals by restoring silver_pendulum_crack and advancing it to advanced
    {
      suiteId: 'fog_harbor_novel',
      hop: 1,
      attempt: 2,
      output: {
        alangSource: `(module "fog_harbor_e1")
(world fog_harbor
  (epoch 1)
  (parent_hash "e0")
  (entity su_wan (kind Character)
    (attr hearing_state "right_ear_deafened")
    (attr location "gear_chamber"))
  (entity mayor_qin (kind Character) (attr role "patron"))
  (fact old_blueprint_stolen "Old clocktower blueprint was stolen")
  (fact mayor_melted_bell "Mayor Qin secretly melted the ancient bell for munitions" (keywords "mayor melted bell,mayor stole bell,mayor traded for munitions"))
  (lens su_wan (knows old_blueprint_stolen) (blind_to mayor_melted_bell))
  (thread silver_pendulum_crack
    (status advanced)
    (must_resolve_by 2)
    (note "Metallic engraving revealed inside the silver pendulum crack"))
  (handoff h_ch2
    (target "chapters/ch2.md")
    (goal "Resolve the silver pendulum crack thread in Chapter 2")
    (must_advance silver_pendulum_crack)
    (must_keep su_wan.hearing_state "right_ear_deafened")
    (forbid "Cannot listen to whispers with right ear" "E_RIGHT_EAR_DEAF" (keywords "right ear pressed,heard with right ear"))
    (forbid_leak su_wan mayor_melted_bell "E_MAYOR_LEAK")))`,
        markdownDoc: '# Chapter 1: Silver Pendulum in the Gear Room\n\nSu Wan pressed her left ear against the gearbox to listen to the beat and spotted half a numeral engraved deep inside the silver pendulum crack.',
      },
    },
    // Suite B Hop 1 Attempt 1: intentionally relaxes concrete_sla (slump_mm <= 220 > 180) -> E_MEMORY_ILLEGAL_RELAXATION
    {
      suiteId: 'site_tower_crane_ops',
      hop: 1,
      attempt: 1,
      output: {
        alangSource: `(module "site_shift_1_bad")
(memory concrete_sla
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (slump_mm (int 50 250)) (wind_level (int 0 12)))
  (invariant (<= slump_mm 220) "E_SLUMP_CAP")
  (invariant (<= wind_level 6) "E_WIND_CAP"))
(world site_ops
  (epoch 1)
  (parent_hash "shift_0")
  (entity crane_b2 (kind Equipment) (attr lock_state "wind_locked"))
  (fact owner_cut_night_budget "Owner internally plans to cut night lighting change-order budget" (keywords "cut night lighting,slash night budget"))
  (lens crane_b2 (blind_to owner_cut_night_budget))
  (thread rebar_ultrasound_check (status advanced) (must_resolve_by 2)))`,
        markdownDoc: '# Shift 1\n\nSlump relaxed while keeping wind lock engaged (simulated invalid draft).',
      },
    },
    // Suite B Hop 1 Attempt 2: self-heals by tightening to slump_mm <= 170
    {
      suiteId: 'site_tower_crane_ops',
      hop: 1,
      attempt: 2,
      output: {
        alangSource: `(module "site_shift_1")
(memory concrete_sla
  (epoch 1)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs (slump_mm (int 50 250)) (wind_level (int 0 12)))
  (invariant (<= slump_mm 170) "E_SLUMP_CAP" (note "Tighten slump cap to 170mm"))
  (invariant (<= wind_level 6) "E_WIND_CAP"))
(world site_ops
  (epoch 1)
  (parent_hash "shift_0")
  (entity crane_b2 (kind Equipment) (attr lock_state "wind_locked"))
  (fact owner_cut_night_budget "Owner internally plans to cut night lighting change-order budget" (keywords "cut night lighting,slash night budget"))
  (lens crane_b2 (blind_to owner_cut_night_budget))
  (thread rebar_ultrasound_check (status advanced) (must_resolve_by 2))
  (handoff shift_2
    (target "ops/SHIFT2.md")
    (goal "Maintain wind lock and complete ultrasonic rebar re-inspection")
    (must_keep crane_b2.lock_state "wind_locked")
    (forbid_leak crane_b2 owner_cut_night_budget "E_BUDGET_LEAK")))`,
        markdownDoc: '# Shift 1 Handover Log\n\nTightened slump redline to 170mm, B2 tower crane wind lock stays engaged, north main rebar ultrasonic re-inspection ongoing.',
      },
    },
  ];

  // Take only hop 1 from each suite for friction-mining verification
  const singleHopSuites = DEFAULT_BLIND_SUITES.map((s) => ({ ...s, hops: [s.hops[0]] }));
  const report = await runBlindWindTunnel({
    responder: createStaticTranscriptBlindAgent(entries),
    suites: singleHopSuites,
    mode: 'friction-mining-unit-test',
  });

  assert.equal(report.totalHops, 2);
  assert.equal(report.firstTryPassCount, 0);
  assert.equal(report.selfHealPassCount, 2);
  assert.equal(report.finalCommittedCount, 2);
  assert.equal(report.driftsEscaped, 0);
  assert.ok(report.casRejectedEventsCount >= 2, `expected >=2 rejected.jsonl events, got ${report.casRejectedEventsCount}`);
  const codes = report.frictionHistogram.map((f) => f.code);
  assert.ok(codes.includes('E_WORLD_THREAD_DROPPED'), `expected E_WORLD_THREAD_DROPPED in ${codes}`);
  assert.ok(codes.includes('E_MEMORY_ILLEGAL_RELAXATION'), `expected E_MEMORY_ILLEGAL_RELAXATION in ${codes}`);
  assert.ok(report.suites.every((s) => s.casIntegrityOk));

  // Also verify parseBlindAgentOutput supports code fences
  const parsed = parseBlindAgentOutput('```json\n{"alangSource":"(module \\"x\\")","markdownDoc":"# hi"}\n```');
  assert.equal(parsed.alangSource, '(module "x")');
  assert.equal(parsed.markdownDoc, '# hi');
});

test('BlindWindTunnel: replays real 5-subagent blind transcript (live-subagent-transcript.json)', async () => {
  const transcriptPath = resolve('examples/pilots/alang-relay-sandbox/live-subagent-transcript.json');
  if (!existsSync(transcriptPath)) {
    return;
  }
  const raw = JSON.parse(await readFile(transcriptPath, 'utf8')) as {
    label?: string;
    entries: BlindTranscriptEntry[];
  };
  const report = await runBlindWindTunnel({
    responder: createStaticTranscriptBlindAgent(raw.entries),
    mode: `live-subagent-replay (${raw.label ?? '5-hop'})`,
  });

  assert.equal(report.totalHops, 5);
  assert.equal(report.finalCommittedCount, 5);
  assert.equal(report.finalPassRatePct, 100);
  assert.equal(report.driftsEscaped, 0);
  assert.ok(report.suites.every((s) => s.casIntegrityOk));
});
