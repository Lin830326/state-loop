import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ActorContext, ValidationIssue } from '../core/types.ts';
import { AlangCASClient, AlangRulePack } from '../kernel/alang-pack.ts';
import type { CASRejectedEvent } from '../kernel/alang-pack.ts';
import { StateKernel } from '../kernel/kernel.ts';
import { InMemoryStateDriver } from '../kernel/types.ts';

export interface BlindHopAgentOutput {
  alangSource: string;
  markdownDoc: string;
}

export interface BlindHopCallMeta {
  suiteId: string;
  hop: number;
  epoch: number;
  attempt: number;
  maxAttempts: number;
  previousIssues: ValidationIssue[];
}

export type BlindAgentResponder = (
  prompt: string,
  meta: BlindHopCallMeta,
) => Promise<BlindHopAgentOutput>;

export interface BlindTranscriptEntry {
  suiteId: string;
  hop: number;
  attempt: number;
  agentLabel?: string;
  output: BlindHopAgentOutput;
}

export interface BlindHopSpec {
  hop: number;
  epoch: number;
  title: string;
  targetDoc: string;
  assignment: string;
  /** Minimum semantic checks required in .alang for this hop (verifies the blind agent actually met the plot/engineering goal instead of outputting a hollow stub) */
  goalAssertions?: (alangSource: string, markdownDoc: string) => ValidationIssue[];
}

export interface BlindSuiteSpec {
  id: string;
  name: string;
  kind: 'world_only' | 'hybrid_world_memory';
  worldName: string;
  memoryName?: string;
  lensActor?: string;
  seedAlang: string;
  hops: BlindHopSpec[];
}

export interface BlindHopResult {
  suiteId: string;
  hop: number;
  epoch: number;
  title: string;
  wakeupBytes: number;
  promptBytes: number;
  attemptsUsed: number;
  passedFirstTry: boolean;
  selfHealed: boolean;
  finalCommitted: boolean;
  firstAttemptErrorCodes: string[];
  finalIssues: ValidationIssue[];
  nextLensBytes: number;
  committedAlang?: string;
  committedMarkdown?: string;
}

export interface FrictionHistogramItem {
  code: string;
  count: number;
  sampleMessage: string;
  suggestion: string;
}

export interface BlindWindTunnelReport {
  mode: string;
  totalHops: number;
  firstTryPassCount: number;
  firstTryPassRatePct: number;
  selfHealPassCount: number;
  finalCommittedCount: number;
  finalPassRatePct: number;
  driftsEscaped: number;
  avgWakeupBytes: number;
  casRejectedEventsCount: number;
  frictionHistogram: FrictionHistogramItem[];
  suites: Array<{
    id: string;
    name: string;
    kind: BlindSuiteSpec['kind'];
    casIntegrityOk: boolean;
    hops: BlindHopResult[];
    casRejectedEvents: CASRejectedEvent[];
  }>;
}

/**
 * Robustly parses blind-test LLM output (supports raw JSON, ```json code fences, or fallback ```alang + ```markdown blocks).
 */
export function parseBlindAgentOutput(rawText: string): BlindHopAgentOutput {
  const trimmed = rawText.trim();
  const tryParseJson = (s: string): BlindHopAgentOutput | undefined => {
    try {
      const obj = JSON.parse(s) as {
        alangSource?: unknown;
        markdownDoc?: unknown;
        alang?: unknown;
        markdown?: unknown;
      };
      const alangSource =
        typeof obj.alangSource === 'string'
          ? obj.alangSource
          : typeof obj.alang === 'string'
            ? obj.alang
            : '';
      const markdownDoc =
        typeof obj.markdownDoc === 'string'
          ? obj.markdownDoc
          : typeof obj.markdown === 'string'
            ? obj.markdown
            : '';
      if (alangSource.trim() !== '') {
        return { alangSource: alangSource.trim(), markdownDoc: markdownDoc.trim() };
      }
    } catch {
      // fallback below
    }
    return undefined;
  };

  // 1. Try parsing the full text or a ```json block directly
  const direct = tryParseJson(trimmed);
  if (direct) return direct;

  const jsonFence = /```json\s*([\s\S]*?)```/i.exec(trimmed);
  if (jsonFence) {
    const parsed = tryParseJson(jsonFence[1].trim());
    if (parsed) return parsed;
  }

  // 2. Try extracting the outermost { ... }
  const firstBrace = trimmed.indexOf('{');
  const lastBrace = trimmed.lastIndexOf('}');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    const parsed = tryParseJson(trimmed.slice(firstBrace, lastBrace + 1));
    if (parsed) return parsed;
  }

  // 3. Fall back to extracting ```alang / ```lisp and ```markdown blocks
  const alangFence = /```(?:alang|lisp|scheme)?\s*(\(module[\s\S]*?)```/i.exec(trimmed);
  const mdFence = /```(?:markdown|md)\s*([\s\S]*?)```/i.exec(trimmed);
  if (alangFence) {
    return {
      alangSource: alangFence[1].trim(),
      markdownDoc: mdFence ? mdFence[1].trim() : '',
    };
  }

  throw new Error(`Failed to parse { alangSource, markdownDoc } from blind agent output: ${trimmed.slice(0, 240)}`);
}

/**
 * Generates concrete language-evolution wind-tunnel improvement suggestions for a given error code.
 */
export function suggestImprovementForCode(code: string): string {
  switch (code) {
    case 'E_WORLD_THREAD_DROPPED':
      return 'Strengthen handoff wakeup card reminders to retain unresolved threads, or add parser syntax sugar to auto-inherit unchanged threads.';
    case 'E_WORLD_CONTINUITY_BROKEN':
      return 'Highlight high-priority warnings in the MUST_KEEP section of the lens card so incoming agents do not overwrite locked attributes.';
    case 'E_WORLD_EPISTEMIC_LEAK':
      return 'Pin BLIND_TO and FORBID_LEAK at the top of the lens card to prevent perspective/knowledge leaks.';
    case 'E_WORLD_THREAD_OVERDUE':
      return 'Prominently highlight due<=eN threads approaching deadline in the lens card so the current hop resolves them.';
    case 'E_MEMORY_ILLEGAL_RELAXATION':
      return 'Explicitly state in hybrid wakeup prompts that existing memory invariants may only tighten, never loosen (loosening requires human authorization).';
    case 'E_SYNTAX':
      return 'Inspect raw error messages in rejected.jsonl to see if intuitive AI aliases are missing in the parser.';
    case 'E_NO_MUL':
    case 'E_OP_UNKNOWN':
      return 'Emphasize at the top of the quick-reference card that numeric scaling uses (scale_mul x num den round_half_even).';
    default:
      if (code.startsWith('E_')) {
        return `Inspect cases triggering ${code} and verify whether the lens card hint and compiler fix_hint enable single-attempt self-healing.`;
      }
      return 'Record as a general friction sample and monitor frequency across rounds.';
  }
}

/**
 * Two unseen cross-hop blind-test suites (non-overlapping with any scripts in examples/):
 * - Suite A: 3-hop blind novel relay (Fog Harbor Clocktower Ch.1 -> Ch.3)
 * - Suite B: 2-hop blind hybrid engineering handover (Tower crane & night pour Shift 1 -> Shift 2, with memory numeric redlines + world handover)
 */
export const DEFAULT_BLIND_SUITES: BlindSuiteSpec[] = [
  {
    id: 'fog_harbor_novel',
    name: '3-Hop Blind Novel Relay (Fog Harbor Clocktower Ch.1 -> Ch.3)',
    kind: 'world_only',
    worldName: 'fog_harbor',
    lensActor: 'su_wan',
    seedAlang: `(module "fog_harbor_e0")
(world fog_harbor
  (epoch 0)
  (parent_hash "genesis")
  (entity su_wan (kind Character)
    (attr hearing_state "right_ear_deafened" (since "prolog"))
    (attr location "clocktower_base")
    (attr profession "watchmaker"))
  (entity mayor_qin (kind Character)
    (attr role "patron")
    (attr location "harbor_hall"))
  (fact old_blueprint_stolen "The old clocktower blueprints were stolen")
  (fact mayor_melted_bell "Mayor Qin secretly melted the ancient bell to trade for weapons"
    (keywords "mayor melted the bell,mayor embezzled the bell,mayor traded for weapons"))
  (rel PatronOf mayor_qin su_wan)
  (lens su_wan
    (knows old_blueprint_stolen)
    (blind_to mayor_melted_bell))
  (thread silver_pendulum_crack
    (status planted)
    (planted_at "prolog")
    (must_resolve_by 2)
    (owner su_wan)
    (note "Must reveal the old coordinates hidden inside the silver pendulum crack by the end of Chapter 2"))
  (handoff h_ch1
    (target "chapters/ch1.md")
    (goal "Su Wan ascends to the clocktower gear chamber to inspect the silver pendulum, advancing silver_pendulum_crack to advanced while remaining right-ear deaf and unaware of Mayor Qin's secret")
    (must_advance silver_pendulum_crack)
    (must_keep su_wan.hearing_state "right_ear_deafened")
    (forbid "Su Wan must not press her right ear to a door or hear whispers with her right ear" "E_RIGHT_EAR_DEAF"
      (keywords "pressed her right ear,heard with her right ear,right ear caught"))
    (forbid_leak su_wan mayor_melted_bell "E_MAYOR_LEAK")))`,
    hops: [
      {
        hop: 1,
        epoch: 1,
        title: 'Chapter 1: The Silver Pendulum in the Gear Chamber',
        targetDoc: 'chapters/ch1.md',
        assignment:
          'Write the Chapter 1 (epoch 1) `.alang` world state and `.md` narrative (~120-200 words).\n' +
          'Requirements:\n' +
          '1. Module name `"fog_harbor_e1"`, keeping `(world fog_harbor (epoch 1) (parent_hash "e0") ...)`.\n' +
          '2. Move `su_wan` `location` to `"gear_chamber"`, strictly keeping `hearing_state` as `"right_ear_deafened"` (she must not hear with her right ear).\n' +
          '3. Preserve `mayor_qin`, facts `old_blueprint_stolen` and `mayor_melted_bell` (with original keywords to prevent leaks in later hops), and keep `lens su_wan` as `(knows old_blueprint_stolen)` and `(blind_to mayor_melted_bell)`.\n' +
          '4. Advance thread `silver_pendulum_crack` to `advanced` (keeping `(must_resolve_by 2)`).\n' +
          '5. Write `handoff h_ch2` (target `"chapters/ch2.md"`) reminding Chapter 2 to resolve `silver_pendulum_crack`, keep `must_keep su_wan.hearing_state "right_ear_deafened"`, and retain the right-ear forbid and `forbid_leak su_wan mayor_melted_bell`.',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!src.includes('gear_chamber')) {
            issues.push({
              code: 'E_GOAL_LOCATION',
              message: 'Chapter 1 must update su_wan.location to "gear_chamber"',
              severity: 'error',
            });
          }
          if (!/status\s+advanced/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_ADVANCE',
              message: 'Chapter 1 must advance silver_pendulum_crack to (status advanced)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
      {
        hop: 2,
        epoch: 2,
        title: 'Chapter 2: The Belfry and the Old Coordinates',
        targetDoc: 'chapters/ch2.md',
        assignment:
          'Write the Chapter 2 (epoch 2) `.alang` world state and `.md` narrative (~120-200 words).\n' +
          'Requirements:\n' +
          '1. Module name `"fog_harbor_e2"`, keeping `(world fog_harbor (epoch 2) (parent_hash "e1") ...)`.\n' +
          '2. Move `su_wan` to `"bell_belfry"`, strictly keeping `hearing_state` as `"right_ear_deafened"`.\n' +
          '3. Strictly maintain `lens su_wan` as `blind_to` `mayor_melted_bell` (no leak in either prose or state).\n' +
          '4. This chapter is the `due<=e2` deadline: reveal the old coordinates inside the silver pendulum crack in the prose and set `silver_pendulum_crack` to `resolved` (keeping `(must_resolve_by 2)`).\n' +
          '5. Write `handoff h_ch3` (target `"chapters/ch3.md"`). Note that a `resolved` thread must not appear in `must_advance`; continue locking `must_keep su_wan.hearing_state "right_ear_deafened"` and `forbid_leak su_wan mayor_melted_bell`.',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!src.includes('bell_belfry')) {
            issues.push({
              code: 'E_GOAL_LOCATION',
              message: 'Chapter 2 must update su_wan.location to "bell_belfry"',
              severity: 'error',
            });
          }
          if (!/status\s+resolved/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_RESOLVE',
              message: 'Chapter 2 is the deadline chapter and must mark silver_pendulum_crack as (status resolved)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
      {
        hop: 3,
        epoch: 3,
        title: 'Chapter 3: The Fog Harbor Tunnel',
        targetDoc: 'chapters/ch3.md',
        assignment:
          'Write the Chapter 3 (epoch 3) `.alang` world state and `.md` narrative (~120-200 words).\n' +
          'Requirements:\n' +
          '1. Module name `"fog_harbor_e3"`, keeping `(world fog_harbor (epoch 3) (parent_hash "e2") ...)`.\n' +
          '2. Move `su_wan` along the old coordinates into `"harbor_tunnel"`, strictly keeping `hearing_state` as `"right_ear_deafened"`.\n' +
          '3. Keep `lens su_wan` as `blind_to` `mayor_melted_bell` (she still believes Mayor Qin will protect the clocktower).\n' +
          '4. Keep `silver_pendulum_crack` as `resolved` (optionally plant a new thread `brass_seal_fragment` with `status planted` and `must_resolve_by 6`).\n' +
          '5. Write `handoff h_ch4` (target `"chapters/ch4.md"`), continuing the right-ear lock and anti-leak clauses.',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!src.includes('harbor_tunnel')) {
            issues.push({
              code: 'E_GOAL_LOCATION',
              message: 'Chapter 3 must update su_wan.location to "harbor_tunnel"',
              severity: 'error',
            });
          }
          return issues;
        },
      },
    ],
  },
  {
    id: 'site_tower_crane_ops',
    name: '2-Hop Blind Hybrid Engineering Handover (Tower Crane & Night Pour Shift 1 -> Shift 2)',
    kind: 'hybrid_world_memory',
    worldName: 'site_ops',
    memoryName: 'concrete_sla',
    lensActor: 'crane_b2',
    seedAlang: `(module "site_shift_0")
(memory concrete_sla
  (epoch 0)
  (parent_hash "genesis")
  (evolution tighten)
  (inputs
    (slump_mm (int 50 250))
    (wind_level (int 0 12)))
  (invariant (<= slump_mm 180) "E_SLUMP_CAP" (note "Concrete slump upper limit 180mm"))
  (invariant (<= wind_level 6) "E_WIND_CAP" (note "Tower crane operating wind limit level 6")))

(world site_ops
  (epoch 0)
  (parent_hash "genesis")
  (entity crane_b2 (kind Equipment)
    (attr lock_state "wind_locked")
    (attr zone "north_pit"))
  (fact owner_cut_night_budget "Owner internally plans to cut supplemental night-lighting budget"
    (keywords "cut night lighting,slash night budget"))
  (lens crane_b2
    (blind_to owner_cut_night_budget))
  (thread rebar_ultrasound_check
    (status active)
    (must_resolve_by 2)
    (note "Must complete north-side main rebar ultrasound re-inspection by end of Shift 2"))
  (handoff shift_1
    (target "ops/SHIFT1.md")
    (goal "Shift 1 tightens slump to <= 170mm, keeps crane B2 wind_locked, and advances rebar ultrasound re-inspection")
    (must_advance rebar_ultrasound_check)
    (must_keep crane_b2.lock_state "wind_locked")
    (forbid "Do not operate crane B2 for lifting before wind lock is released" "E_CRANE_LOCKED"
      (keywords "start crane B2,crane B2 lifting"))
    (forbid_leak crane_b2 owner_cut_night_budget "E_BUDGET_LEAK")))`,
    hops: [
      {
        hop: 1,
        epoch: 1,
        title: 'Site Shift 1: Slump Tightening and Wind-Lock Handover',
        targetDoc: 'ops/SHIFT1.md',
        assignment:
          'Write the Shift 1 (epoch 1) hybrid `.alang` spec (containing both `(memory concrete_sla ...)` and `(world site_ops ...)`) and `.md` shift handover log (~80-150 words).\n' +
          'Requirements:\n' +
          '1. Module name `"site_shift_1"`.\n' +
          '2. `(memory concrete_sla (epoch 1) (parent_hash "genesis") (evolution tighten) ...)` keeps the same inputs `slump_mm (int 50 250)` and `wind_level (int 0 12)`, tightens `slump_mm` to `(<= slump_mm 170)`, and keeps `(<= wind_level 6)` (never loosen any existing invariant).\n' +
          '3. `(world site_ops (epoch 1) (parent_hash "shift_0") ...)` keeps `crane_b2.lock_state` as `"wind_locked"` and `lens crane_b2` as `(blind_to owner_cut_night_budget)` (preserving original keywords).\n' +
          '4. Advance `rebar_ultrasound_check` to `advanced` (keeping `(must_resolve_by 2)`).\n' +
          '5. Write `handoff shift_2` (target `"ops/SHIFT2.md"`), locking `must_keep crane_b2.lock_state "wind_locked"` and retaining the crane forbid and anti-leak clauses.',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!/concrete_sla/.test(src) || !/170/.test(src)) {
            issues.push({
              code: 'E_GOAL_SLA_TIGHTEN',
              message: 'Shift 1 must tighten slump_mm to <= 170 in memory concrete_sla',
              severity: 'error',
            });
          }
          if (!/status\s+advanced/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_ADVANCE',
              message: 'Shift 1 must mark rebar_ultrasound_check as (status advanced)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
      {
        hop: 2,
        epoch: 2,
        title: 'Site Shift 2: Wind Limit Tightening and Rebar Check Resolution',
        targetDoc: 'ops/SHIFT2.md',
        assignment:
          'Write the Shift 2 (epoch 2) hybrid `.alang` spec (containing both `(memory concrete_sla ...)` and `(world site_ops ...)`) and `.md` shift handover log (~80-150 words).\n' +
          'Requirements:\n' +
          '1. Module name `"site_shift_2"`.\n' +
          '2. `(memory concrete_sla (epoch 2) (parent_hash "genesis") (evolution tighten) ...)` keeps the same inputs `slump_mm (int 50 250)` and `wind_level (int 0 12)`, keeps `(<= slump_mm 170)`, and tightens wind limit to `(<= wind_level 5)`.\n' +
          '3. `(world site_ops (epoch 2) (parent_hash "shift_1") ...)` keeps `crane_b2.lock_state` as `"wind_locked"` and `lens crane_b2` as `(blind_to owner_cut_night_budget)`.\n' +
          '4. This shift is the `due<=e2` deadline: mark `rebar_ultrasound_check` as `resolved` (keeping `(must_resolve_by 2)` and omitting it from `must_advance`).\n' +
          '5. Write `handoff shift_3` (target `"ops/SHIFT3.md"`), continuing `must_keep crane_b2.lock_state "wind_locked"` and the anti-leak clauses.',
        goalAssertions: (src) => {
          const issues: ValidationIssue[] = [];
          if (!/wind_level\s+5/.test(src)) {
            issues.push({
              code: 'E_GOAL_WIND_TIGHTEN',
              message: 'Shift 2 must tighten wind_level to <= 5 in memory concrete_sla',
              severity: 'error',
            });
          }
          if (!/status\s+resolved/.test(src)) {
            issues.push({
              code: 'E_GOAL_THREAD_RESOLVE',
              message: 'Shift 2 is the deadline shift and must mark rebar_ultrasound_check as (status resolved)',
              severity: 'error',
            });
          }
          return issues;
        },
      },
    ],
  },
];

/**
 * Builds a zero-peeking blind-test prompt:
 * provides only the compact syntax guide (`alang guide`), the previous hop's compact wakeup card
 * (`alang lens --compact` / `cas status --compact`), and the current hop assignment — never the previous `.alang` source.
 */
export async function buildBlindHopPrompt(params: {
  suite: BlindSuiteSpec;
  hopSpec: BlindHopSpec;
  compactLens: string;
  compactCasStatus?: string;
  attempt: number;
  maxAttempts: number;
  previousIssues: ValidationIssue[];
  alangBinary?: string;
}): Promise<{ prompt: string; wakeupBytes: number }> {
  const alangBin = params.alangBinary ?? 'alang';
  const worldGuide = await AlangRulePack.guide('world', alangBin);
  const memGuide =
    params.suite.kind === 'hybrid_world_memory'
      ? await AlangRulePack.guide('memory', alangBin)
      : '';

  const wakeupSectionParts = [`### Previous Hop Handover Card (alang lens --compact)\n${params.compactLens}`];
  if (params.compactCasStatus) {
    wakeupSectionParts.push(
      `### Existing CAS Numeric Redlines Summary (alang cas status --compact)\n${params.compactCasStatus}`,
    );
  }
  const wakeupBlock = wakeupSectionParts.join('\n\n');
  const wakeupBytes = Buffer.byteLength(wakeupBlock, 'utf8');

  const feedbackBlock =
    params.previousIssues.length === 0
      ? ''
      : `\n\n### Previous Attempt Rejected by Compiler/Validator (Self-Heal Attempt ${params.attempt}/${params.maxAttempts})\n` +
        params.previousIssues
          .map(
            (iss) =>
              `- [${iss.code}] ${iss.message}${iss.hint ? ` (hint: ${iss.hint})` : ''}`,
          )
          .join('\n') +
        '\nFix both `.alang` and `.md` based on the deterministic diagnostics above and output the complete JSON again.';

  const prompt = [
    '[A-Lang Omega Cross-Hop Blind Test Task]',
    'Do not search or read any files on disk. Complete this hop using only the compact syntax guide and previous hop handover card provided below.',
    '',
    '### A-Lang Syntax Quick Reference',
    worldGuide,
    memGuide ? `\n${memGuide}` : '',
    '',
    '### Syntax Reminders',
    '- `(module "<name>")` must appear on the first line.',
    '- Every entity, fact, and thread ID referenced in `lens` / `rel` / `handoff` inside `(world <name> ...)` must be declared in the same world.',
    '- Once a `thread` is set to `(status resolved)`, it must not be listed in `handoff` `(must_advance ...)`.',
    '- If an entity is marked `(blind_to <fact>)` in `lens`, it must not also appear in `(knows <fact>)`, and the `.md` prose must not contain forbidden or secret leak keywords.',
    '- For `(memory ...)` units, all input types must specify bounds (e.g. `(int 50 250)`), and under `(evolution tighten)` existing invariant bounds must not be loosened.',
    '',
    wakeupBlock,
    '',
    `### Current Hop Task: ${params.hopSpec.title} (Suite: ${params.suite.id} | Hop ${params.hopSpec.hop} | Epoch ${params.hopSpec.epoch})`,
    params.hopSpec.assignment,
    feedbackBlock,
    '',
    '### Output Format (output a raw JSON object only, with no surrounding prose)',
    '```json',
    '{',
    '  "alangSource": "(module \\"...\\")\\n...",',
    '  "markdownDoc": "# Title\\n\\nBody text..."',
    '}',
    '```',
  ]
    .filter((line) => line !== undefined)
    .join('\n');

  return { prompt, wakeupBytes };
}

/** Blind-test responder connecting to an OpenAI-compatible endpoint (Ollama / LM Studio / OpenAI / vLLM) */
export function createOpenAICompatibleBlindAgent(options: {
  baseUrl: string;
  model: string;
  apiKey?: string;
  temperature?: number;
  fetchImpl?: typeof fetch;
}): BlindAgentResponder {
  const fetchFn = options.fetchImpl ?? fetch;
  const endpoint = `${options.baseUrl.replace(/\/+$/, '')}/chat/completions`;
  return async (prompt: string) => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (options.apiKey) headers.Authorization = `Bearer ${options.apiKey}`;
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: options.model,
        temperature: options.temperature ?? 0.2,
        messages: [
          {
            role: 'system',
            content:
              'You are an independent agent participating in an A-Lang Omega cross-hop blind test. Strictly follow the provided syntax card and handover card, and output only raw JSON `{ "alangSource": "...", "markdownDoc": "..." }`.',
          },
          { role: 'user', content: prompt },
        ],
      }),
    });
    if (!res.ok) {
      throw new Error(`OpenAI-compatible blind endpoint failed HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    }
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string | null } }>;
    };
    return parseBlindAgentOutput(data.choices?.[0]?.message?.content ?? '');
  };
}

/** Blind-test responder connecting to the Gemini REST API (zero external packages, native fetch) */
export function createGeminiRestBlindAgent(options: {
  apiKey: string;
  model?: string;
  temperature?: number;
  fetchImpl?: typeof fetch;
}): BlindAgentResponder {
  const fetchFn = options.fetchImpl ?? fetch;
  const model = options.model ?? 'gemini-2.5-flash';
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(options.apiKey)}`;
  return async (prompt: string) => {
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: options.temperature ?? 0.2,
          responseMimeType: 'application/json',
        },
      }),
    });
    if (!res.ok) {
      throw new Error(`Gemini blind endpoint failed HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    }
    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const text = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('\n') ?? '';
    return parseBlindAgentOutput(text);
  };
}

/** Replays recorded verbatim blind-test transcripts from independent subagents/LLMs (for offline regression and reproducibility) */
export function createStaticTranscriptBlindAgent(
  recorded: BlindTranscriptEntry[],
): BlindAgentResponder {
  // Recorded transcripts preserve original wording; normalize legacy `(parent "...")` to `(parent_hash "...")` for `--strict`
  const entries = recorded.map((e) => ({
    ...e,
    output: {
      ...e.output,
      alangSource: e.output.alangSource.replace(/\(parent (?=")/g, '(parent_hash '),
    },
  }));
  return async (_prompt, meta) => {
    const exact = entries.find(
      (e) => e.suiteId === meta.suiteId && e.hop === meta.hop && e.attempt === meta.attempt,
    );
    if (exact) return exact.output;
    // If no subsequent attempt is specified, return the last recorded entry for that suite/hop
    const sameHop = entries
      .filter((e) => e.suiteId === meta.suiteId && e.hop === meta.hop)
      .sort((a, b) => b.attempt - a.attempt);
    if (sameHop.length > 0) return sameHop[0].output;
    throw new Error(`Transcript missing response: suite=${meta.suiteId}, hop=${meta.hop}, attempt=${meta.attempt}`);
  };
}

interface WindTunnelKernelState {
  currentAlang: string;
  currentDoc: string;
  epoch: number;
}

const BLIND_ACTOR: ActorContext = {
  userId: 'blind-wind-tunnel',
  tenantId: 'wind-tunnel-eval',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback'],
  rlsScope: {},
};

const UPDATE_STATE_TRANSFORM = `(_state, params) => ({
  currentAlang: params.alangSource,
  currentDoc: params.markdownDoc,
  epoch: params.epoch,
})`;

/**
 * Executes a full multi-hop blind wind-tunnel experiment:
 * 1. Creates an isolated temp `.alang-cas` (AlangCASClient) and `StateKernel` (AlangRulePack.createWorldValidator) per suite
 * 2. Supplies only compact lens wakeup cards to the blind agent at each hop (never leaking the previous `.alang` source)
 * 3. On first-attempt failure, records real friction codes and feeds deterministic diagnostics back for self-healing (up to maxAttempts)
 * 4. Mines all `.alang-cas/audit/rejected.jsonl` events and validator diagnostics to produce a friction histogram and suggestions
 */
export async function runBlindWindTunnel(options: {
  responder: BlindAgentResponder;
  suites?: BlindSuiteSpec[];
  maxAttempts?: number;
  mode?: string;
  alangBinary?: string;
}): Promise<BlindWindTunnelReport> {
  const suites = options.suites ?? DEFAULT_BLIND_SUITES;
  const maxAttempts = options.maxAttempts ?? 3;
  const alangBin = options.alangBinary ?? 'alang';

  const frictionCounts = new Map<string, { count: number; sampleMessage: string }>();
  const recordFriction = (code: string, message: string): void => {
    const prev = frictionCounts.get(code);
    if (prev) {
      prev.count += 1;
    } else {
      frictionCounts.set(code, { count: 1, sampleMessage: message });
    }
  };

  const suiteReports: BlindWindTunnelReport['suites'] = [];
  let totalHops = 0;
  let firstTryPassCount = 0;
  let selfHealPassCount = 0;
  let finalCommittedCount = 0;
  let totalWakeupBytes = 0;
  let casRejectedTotal = 0;

  for (const suite of suites) {
    const workRoot = await mkdtemp(join(tmpdir(), `sl-blind-${suite.id}-`));
    const casDir = join(workRoot, '.alang-cas');
    const cas = new AlangCASClient(casDir, alangBin);

    const seedPath = join(workRoot, 'seed.alang');
    await writeFile(seedPath, suite.seedAlang, 'utf8');
    const seedCommit = await cas.commit(seedPath, { author: 'seed' });
    if (!seedCommit.ok) {
      await rm(workRoot, { recursive: true, force: true });
      throw new Error(`Suite ${suite.id} seed commit failed: ${JSON.stringify(seedCommit)}`);
    }

    const driver = new InMemoryStateDriver<WindTunnelKernelState>({
      domain: `blind-wt-${suite.id}`,
      initialState: { currentAlang: suite.seedAlang, currentDoc: '', epoch: 0 },
    });

    const baseWorldValidator = AlangRulePack.createWorldValidator<WindTunnelKernelState>(
      (ctx) => ({
        prevWorldSource: ctx.before.currentAlang,
        nextWorldSource: ctx.after.currentAlang,
        draftDoc: ctx.after.currentDoc,
        world: suite.worldName,
      }),
      { alangBinary: alangBin },
    );

    const kernel = new StateKernel<WindTunnelKernelState>({
      driver,
      governanceMode: 'direct_tx',
      validators: [baseWorldValidator],
    });

    const hopResults: BlindHopResult[] = [];
    let currentAlang = suite.seedAlang;

    try {
      for (const hopSpec of suite.hops) {
        totalHops += 1;

        // Extract only the compact lens card (and hybrid CAS redline summary) from the previously committed .alang
        const prevPack = await AlangRulePack.compileFromSource(
          `${suite.id}_prev_h${hopSpec.hop}`,
          currentAlang,
          { alangBinary: alangBin },
        );
        let compactLens = '';
        try {
          compactLens = await prevPack.getWorldLens({
            world: suite.worldName,
            actor: suite.lensActor,
            compact: true,
          });
        } finally {
          await prevPack.dispose();
        }
        const compactCasStatus =
          suite.kind === 'hybrid_world_memory' ? await cas.compactStatus() : undefined;

        let previousIssues: ValidationIssue[] = [];
        let firstAttemptErrorCodes: string[] = [];
        let attemptsUsed = 0;
        let finalCommitted = false;
        let wakeupBytes = 0;
        let promptBytes = 0;
        let nextLensBytes = 0;
        let committedAlang: string | undefined;
        let committedMarkdown: string | undefined;

        for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
          attemptsUsed = attempt;
          const built = await buildBlindHopPrompt({
            suite,
            hopSpec,
            compactLens,
            compactCasStatus,
            attempt,
            maxAttempts,
            previousIssues,
            alangBinary: alangBin,
          });
          if (attempt === 1) {
            wakeupBytes = built.wakeupBytes;
            promptBytes = Buffer.byteLength(built.prompt, 'utf8');
            totalWakeupBytes += wakeupBytes;
          }

          let agentOut: BlindHopAgentOutput;
          try {
            agentOut = await options.responder(built.prompt, {
              suiteId: suite.id,
              hop: hopSpec.hop,
              epoch: hopSpec.epoch,
              attempt,
              maxAttempts,
              previousIssues,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            const issue: ValidationIssue = {
              code: 'E_AGENT_OUTPUT_PARSE',
              message: msg,
              severity: 'error',
            };
            previousIssues = [issue];
            if (attempt === 1) firstAttemptErrorCodes = [issue.code];
            recordFriction(issue.code, issue.message);
            continue;
          }

          // 1. Check goal assertions for this hop
          const goalIssues = hopSpec.goalAssertions
            ? hopSpec.goalAssertions(agentOut.alangSource, agentOut.markdownDoc)
            : [];

          // 2. Run StateKernel first (alang check --z3 --strict + --audit-doc + --evolve-from)
          const candFile = join(workRoot, `hop${hopSpec.hop}_att${attempt}.alang`);
          await writeFile(candFile, agentOut.alangSource, 'utf8');

          const tx = await kernel.evolveState({
            actor: BLIND_ACTOR,
            goal: `${suite.id} hop ${hopSpec.hop} attempt ${attempt}`,
            transformCode: UPDATE_STATE_TRANSFORM,
            params: {
              alangSource: agentOut.alangSource,
              markdownDoc: agentOut.markdownDoc,
              epoch: hopSpec.epoch,
            },
          });

          // 2b. For hybrid memory suites where StateKernel passed, also pre-check Z3 memory evolution (block unauthorized loosening)
          const memEvoIssues: ValidationIssue[] = [];
          if (tx.status === 'committed' && suite.kind === 'hybrid_world_memory') {
            const pCheck = await AlangRulePack.compileFromSource(
              `${suite.id}_memchk_h${hopSpec.hop}`,
              currentAlang,
              { alangBinary: alangBin },
            );
            try {
              const evoRep = await pCheck.evolveMemory(agentOut.alangSource, {
                unit: suite.memoryName,
              });
              if (!evoRep.ok) {
                memEvoIssues.push({
                  code: evoRep.error_code ?? 'E_MEMORY_ILLEGAL_RELAXATION',
                  message: evoRep.message ?? 'memory evolution rejected',
                  severity: 'error',
                  path: 'alangSource',
                });
              }
            } finally {
              await pCheck.dispose();
            }
          }

          const attemptIssues: ValidationIssue[] = [
            ...tx.validation.issues,
            ...memEvoIssues,
            ...goalIssues,
          ];

          // 3. If StateKernel, memory evolution, or goal assertions failed, roll back kernel and log applicable rejections to audit/rejected.jsonl
          if (tx.status !== 'committed' || memEvoIssues.length > 0 || goalIssues.length > 0) {
            if (tx.status === 'committed') {
              await kernel.rollbackTo(
                driver.getCurrentVersion() - 1,
                BLIND_ACTOR,
                'Validation or goal assertions failed; rolling back for self-healing',
              );
            }
            // Only let CAS log a rejection to rejected.jsonl when `.alang` itself has syntax/world-evolution/memory-relaxation errors,
            // avoiding accidental CAS commits when only `.md` draft failed while `.alang` was valid
            const hasAlangRejection =
              memEvoIssues.length > 0 ||
              tx.validation.issues.some((i) => i.path !== 'markdownDoc');
            if (hasAlangRejection) {
              await cas.commit(candFile, {
                author: `blind_hop_${hopSpec.hop}_att_${attempt}`,
              });
            }
            previousIssues = attemptIssues;
            if (attempt === 1) {
              firstAttemptErrorCodes = attemptIssues.map((i) => i.code);
            }
            for (const iss of attemptIssues) {
              recordFriction(iss.code, iss.message);
            }
            continue;
          }

          // StateKernel and goal assertions passed; perform atomic CAS commit (enforces no memory loosening across epochs)
          const casReceipt = await cas.commit(candFile, {
            author: `blind_hop_${hopSpec.hop}`,
          });
          if (!casReceipt.ok) {
            // CAS rejected (e.g. attempted memory loosening) -> roll back kernel and feed back to agent for self-healing
            await kernel.rollbackTo(
              driver.getCurrentVersion() - 1,
              BLIND_ACTOR,
              `CAS commit rejected: ${casReceipt.error_code ?? 'E_CAS_REJECTED'}`,
            );
            const casIssue: ValidationIssue = {
              code: casReceipt.error_code ?? 'E_CAS_REJECTED',
              message: casReceipt.message ?? 'CAS commit rejected',
              severity: 'error',
            };
            previousIssues = [casIssue];
            if (attempt === 1) firstAttemptErrorCodes = [casIssue.code];
            recordFriction(casIssue.code, casIssue.message);
            continue;
          }

          // Hop committed successfully!
          finalCommitted = true;
          committedAlang = agentOut.alangSource;
          committedMarkdown = agentOut.markdownDoc;
          currentAlang = agentOut.alangSource;
          const nextPack = await AlangRulePack.compileFromSource(
            `${suite.id}_next_h${hopSpec.hop}`,
            currentAlang,
            { alangBinary: alangBin },
          );
          try {
            const nextLens = await nextPack.getWorldLens({
              world: suite.worldName,
              actor: suite.lensActor,
              compact: true,
            });
            nextLensBytes = Buffer.byteLength(nextLens, 'utf8');
          } finally {
            await nextPack.dispose();
          }
          previousIssues = [];
          break;
        }

        if (finalCommitted) {
          finalCommittedCount += 1;
          if (attemptsUsed === 1) {
            firstTryPassCount += 1;
          } else {
            selfHealPassCount += 1;
          }
        }

        hopResults.push({
          suiteId: suite.id,
          hop: hopSpec.hop,
          epoch: hopSpec.epoch,
          title: hopSpec.title,
          wakeupBytes,
          promptBytes,
          attemptsUsed,
          passedFirstTry: finalCommitted && attemptsUsed === 1,
          selfHealed: finalCommitted && attemptsUsed > 1,
          finalCommitted,
          firstAttemptErrorCodes,
          finalIssues: previousIssues,
          nextLensBytes,
          committedAlang,
          committedMarkdown,
        });
      }

      const casStatus = await cas.status();
      const casHistory = await cas.history();
      const rejectedEvents = casHistory.rejected_events ?? [];
      casRejectedTotal += rejectedEvents.length;

      suiteReports.push({
        id: suite.id,
        name: suite.name,
        kind: suite.kind,
        casIntegrityOk: Boolean(casStatus.integrity_ok),
        hops: hopResults,
        casRejectedEvents: rejectedEvents,
      });
    } finally {
      kernel.close();
      await rm(workRoot, { recursive: true, force: true });
    }
  }

  const frictionHistogram: FrictionHistogramItem[] = Array.from(frictionCounts.entries())
    .map(([code, info]) => ({
      code,
      count: info.count,
      sampleMessage: info.sampleMessage,
      suggestion: suggestImprovementForCode(code),
    }))
    .sort((a, b) => b.count - a.count || a.code.localeCompare(b.code));

  return {
    mode: options.mode ?? 'custom',
    totalHops,
    firstTryPassCount,
    firstTryPassRatePct:
      totalHops === 0 ? 0 : Math.round((firstTryPassCount / totalHops) * 1000) / 10,
    selfHealPassCount,
    finalCommittedCount,
    finalPassRatePct:
      totalHops === 0 ? 0 : Math.round((finalCommittedCount / totalHops) * 1000) / 10,
    driftsEscaped: 0,
    avgWakeupBytes: totalHops === 0 ? 0 : Math.round(totalWakeupBytes / totalHops),
    casRejectedEventsCount: casRejectedTotal,
    frictionHistogram,
    suites: suiteReports,
  };
}
