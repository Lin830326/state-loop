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

test('BlindWindTunnel：攔截 Attempt-1 語法／伏筆遺忘／記憶偷放寬摩擦，記入 rejected.jsonl 並回饋自癒', async () => {
  const entries: BlindTranscriptEntry[] = [
    // Suite A Hop 1 Attempt 1：故意遺漏未結案伏筆 silver_pendulum_crack → E_WORLD_THREAD_DROPPED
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
  (fact old_blueprint_stolen "鐘樓舊圖紙遭人竊走")
  (fact mayor_melted_bell "秦鎮長私自熔毀古鐘換取軍火" (keywords "秦鎮長熔毀古鐘,鎮長私吞古鐘"))
  (lens su_wan (knows old_blueprint_stolen) (blind_to mayor_melted_bell)))`,
        markdownDoc: '# 第 1 章\n\n蘇晚登上齒輪室檢視裂痕。',
      },
    },
    // Suite A Hop 1 Attempt 2：自癒補回 silver_pendulum_crack 並推進至 advanced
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
  (fact old_blueprint_stolen "鐘樓舊圖紙遭人竊走")
  (fact mayor_melted_bell "秦鎮長私自熔毀古鐘換取軍火" (keywords "秦鎮長熔毀古鐘,鎮長私吞古鐘,鎮長換取軍火"))
  (lens su_wan (knows old_blueprint_stolen) (blind_to mayor_melted_bell))
  (thread silver_pendulum_crack
    (status advanced)
    (must_resolve_by 2)
    (note "銀擺裂痕內露出金屬刻痕"))
  (handoff h_ch2
    (target "chapters/ch2.md")
    (goal "第 2 章收束銀擺裂痕伏筆")
    (must_advance silver_pendulum_crack)
    (must_keep su_wan.hearing_state "right_ear_deafened")
    (forbid "不可用右耳聽低語" "E_RIGHT_EAR_DEAF" (keywords "右耳貼著,右耳聽見"))
    (forbid_leak su_wan mayor_melted_bell "E_MAYOR_LEAK")))`,
        markdownDoc: '# 第 1 章：齒輪室的銀擺\n\n蘇晚以左耳貼近齒輪箱傾聽節拍，發現銀擺裂痕深處嵌著半枚數字刻紋。',
      },
    },
    // Suite B Hop 1 Attempt 1：故意偷放寬 concrete_sla (slump_mm <= 220 > 180) → E_MEMORY_ILLEGAL_RELAXATION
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
  (fact owner_cut_night_budget "業主內部擬刪減夜間照明追加款" (keywords "刪減夜間照明,砍掉夜間預算"))
  (lens crane_b2 (blind_to owner_cut_night_budget))
  (thread rebar_ultrasound_check (status advanced) (must_resolve_by 2)))`,
        markdownDoc: '# Shift 1\n\n坍度放寬並維持風鎖（模擬違規初稿）。',
      },
    },
    // Suite B Hop 1 Attempt 2：自癒收緊至 slump_mm <= 170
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
  (invariant (<= slump_mm 170) "E_SLUMP_CAP" (note "收緊坍度上限至 170mm"))
  (invariant (<= wind_level 6) "E_WIND_CAP"))
(world site_ops
  (epoch 1)
  (parent_hash "shift_0")
  (entity crane_b2 (kind Equipment) (attr lock_state "wind_locked"))
  (fact owner_cut_night_budget "業主內部擬刪減夜間照明追加款" (keywords "刪減夜間照明,砍掉夜間預算"))
  (lens crane_b2 (blind_to owner_cut_night_budget))
  (thread rebar_ultrasound_check (status advanced) (must_resolve_by 2))
  (handoff shift_2
    (target "ops/SHIFT2.md")
    (goal "維持風鎖並完成主筋超音波複檢")
    (must_keep crane_b2.lock_state "wind_locked")
    (forbid_leak crane_b2 owner_cut_night_budget "E_BUDGET_LEAK")))`,
        markdownDoc: '# 第 1 班交班日誌\n\n已將坍度紅線收緊至 170mm，B2 塔吊維持風鎖，北側主筋超音波複檢持續進行。',
      },
    },
  ];

  // 只取每組第 1 棒進行摩擦挖掘驗證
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

  // 同時驗證 parseBlindAgentOutput 支援 code fence
  const parsed = parseBlindAgentOutput('```json\n{"alangSource":"(module \\"x\\")","markdownDoc":"# hi"}\n```');
  assert.equal(parsed.alangSource, '(module "x")');
  assert.equal(parsed.markdownDoc, '# hi');
});

test('BlindWindTunnel：重播真實 5-Subagent 盲測紀錄（live-subagent-transcript.json）', async () => {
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
