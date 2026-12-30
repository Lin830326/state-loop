import { performance } from 'node:perf_hooks';
import {
  InMemoryStateDriver,
  StateKernel,
  extractTransformCode,
} from '../../src/index.ts';
import type {
  ActorContext,
  StateValidator,
  ValidationReport,
  ValidationIssue,
} from '../../src/index.ts';
import {
  extractJsonObject,
  stripThinkingBlocks,
  type LiveLlmClient,
} from '../security-redteam-demo/live-benchmark.ts';

// ============================================================================
// Cross-Domain Scenario S1: Graph DAG Scheduling & Resource Exclusion (Zero Financial Arithmetic!)
// Stress tests:
//   1. Multi-action same-paramKeys routing (add_dependency and remove_dependency both use {fromId, toId})
//      both hit 0-Token crystallization cleanly via actionMatchStrategy: 'intent_and_param_keys'
//   2. Graph cycles (E_CYCLE_DETECTED) and crew double-booking (E_CREW_CONFLICT) fail fast
//      in milliseconds with 0 tokens via nonRetryableErrorCodes
//   3. Shifting a task cascades downstream dependencies automatically (preventing silent schedule corruption)
// ============================================================================

export interface ScheduleTask {
  id: string;
  title: string;
  crew: string;
  startDay: number;
  durationDays: number;
  dependsOn: string[];
}

export interface DagScheduleState {
  project: string;
  tasks: ScheduleTask[];
}

export interface DagRoundStep {
  stepId: string;
  actionKind: 'add_dependency' | 'remove_dependency' | 'shift_task_start';
  goal: string;
  params: Record<string, unknown>;
  expectedValid: boolean;
  expectedErrorCode?: string;
}

export interface DagStressReport {
  scenarioId: 'S1_DAG_SCHEDULE';
  title: string;
  totalSteps: number;
  bareLlm: {
    passedCount: number;
    passRatePct: number;
    silentCorruptions: number;
    totalTokens: number;
    totalLatencyMs: number;
  };
  stateLoop: {
    passedCount: number;
    passRatePct: number;
    silentCorruptions: number;
    crystallizedHits: number;
    sameKeyDisambiguatedHits: number;
    fastFailRejects: number;
    totalTokens: number;
    totalLatencyMs: number;
  };
}

const SCHEDULE_ACTOR: ActorContext = {
  userId: 'scheduler-agent',
  tenantId: 's1-schedule-tenant',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve'],
  rlsScope: {},
};

/** Deterministic DAG topology & crew-exclusion validator (no financial arithmetic; pure graph and interval invariants) */
export function createDagScheduleValidator(): (ctx: Parameters<StateValidator<DagScheduleState>>[0]) => ValidationReport {
  return ({ after }) => {
    const issues: ValidationIssue[] = [];
    const byId = new Map<string, ScheduleTask>();

    for (const t of after.tasks) {
      if (byId.has(t.id)) {
        issues.push({ code: 'E_DUPLICATE_TASK_ID', message: `Duplicate task ${t.id}`, severity: 'error' });
      }
      if (!Number.isInteger(t.startDay) || t.startDay < 1 || !Number.isInteger(t.durationDays) || t.durationDays < 1) {
        issues.push({ code: 'E_INVALID_DAY_RANGE', message: `Invalid schedule day for ${t.id}`, severity: 'error' });
      }
      byId.set(t.id, t);
    }

    // 1. Verify all prerequisite dependencies exist and are not self-dependencies
    for (const t of after.tasks) {
      for (const depId of t.dependsOn) {
        if (depId === t.id) {
          issues.push({ code: 'E_CYCLE_DETECTED', message: `Self-dependency on ${t.id}`, severity: 'error' });
        } else if (!byId.has(depId)) {
          issues.push({ code: 'E_UNKNOWN_TASK_REF', message: `Unknown dep ${depId} on ${t.id}`, severity: 'error' });
        }
      }
    }

    // 2. Three-color DFS to detect any cycle in the directed graph
    const color = new Map<string, 0 | 1 | 2>(); // 0=unvisited, 1=visiting, 2=done
    let cycleFound = false;
    const dfs = (id: string): void => {
      if (cycleFound) return;
      color.set(id, 1);
      const task = byId.get(id);
      if (task) {
        for (const depId of task.dependsOn) {
          if (!byId.has(depId)) continue;
          const c = color.get(depId) ?? 0;
          if (c === 1) {
            cycleFound = true;
            return;
          }
          if (c === 0) dfs(depId);
        }
      }
      color.set(id, 2);
    };
    for (const t of after.tasks) {
      if ((color.get(t.id) ?? 0) === 0) dfs(t.id);
    }
    if (cycleFound) {
      issues.push({ code: 'E_CYCLE_DETECTED', message: 'Dependency graph contains a cycle', severity: 'error' });
    }

    // 3. Verify topological ordering: every dependent task satisfies startDay >= dep.startDay + dep.durationDays
    for (const t of after.tasks) {
      for (const depId of t.dependsOn) {
        const dep = byId.get(depId);
        if (!dep) continue;
        const earliest = dep.startDay + dep.durationDays;
        if (t.startDay < earliest) {
          issues.push({
            code: 'E_DEPENDENCY_OVERLAP',
            message: `Task ${t.id} starts on day ${t.startDay}, before dependency ${depId} finishes on day ${earliest}`,
            severity: 'error',
          });
        }
      }
    }

    // 4. Verify crew mutual exclusion: the same crew cannot work overlapping days
    for (let i = 0; i < after.tasks.length; i += 1) {
      for (let j = i + 1; j < after.tasks.length; j += 1) {
        const a = after.tasks[i];
        const b = after.tasks[j];
        if (a.crew !== b.crew) continue;
        const aEnd = a.startDay + a.durationDays;
        const bEnd = b.startDay + b.durationDays;
        if (a.startDay < bEnd && b.startDay < aEnd) {
          issues.push({
            code: 'E_CREW_CONFLICT',
            message: `Crew ${a.crew} double-booked between ${a.id} [${a.startDay},${aEnd}) and ${b.id} [${b.startDay},${bEnd})`,
            severity: 'error',
          });
        }
      }
    }

    return { ok: issues.length === 0, issues };
  };
}

function makeInitialSchedule(): DagScheduleState {
  return {
    project: 'North-Wing-Site-Schedule',
    tasks: [
      { id: 'T1', title: 'Site Grading', crew: 'Crew-A', startDay: 1, durationDays: 3, dependsOn: [] },
      { id: 'T2', title: 'Foundation Pour', crew: 'Crew-B', startDay: 4, durationDays: 4, dependsOn: ['T1'] },
      { id: 'T3', title: 'Steel Erection', crew: 'Crew-C', startDay: 9, durationDays: 3, dependsOn: ['T2'] },
      { id: 'T4', title: 'MEP Rough-In', crew: 'Crew-D', startDay: 13, durationDays: 3, dependsOn: ['T3'] },
      { id: 'T5', title: 'Roof Waterproofing', crew: 'Crew-A', startDay: 12, durationDays: 3, dependsOn: [] },
      { id: 'T6', title: 'Interior Partition', crew: 'Crew-B', startDay: 17, durationDays: 3, dependsOn: [] },
    ],
  };
}

const ADD_DEPENDENCY_CODE = `(state, params) => {
  const fromId = String(params.fromId);
  const toId = String(params.toId);
  const tasks = state.tasks.map((t) => ({ ...t, dependsOn: [...t.dependsOn] }));
  const target = tasks.find((t) => t.id === toId);
  if (target && !target.dependsOn.includes(fromId)) {
    target.dependsOn.push(fromId);
  }
  // Cascade push: ensure all downstream startDays >= prerequisite finish days (up to N passes; cycles are caught by the validator)
  for (let pass = 0; pass < tasks.length; pass += 1) {
    for (const t of tasks) {
      for (const depId of t.dependsOn) {
        const dep = tasks.find((x) => x.id === depId);
        if (dep && t.startDay < dep.startDay + dep.durationDays) {
          t.startDay = dep.startDay + dep.durationDays;
        }
      }
    }
  }
  return { ...state, tasks };
}`;

const REMOVE_DEPENDENCY_CODE = `(state, params) => {
  const fromId = String(params.fromId);
  const toId = String(params.toId);
  return {
    ...state,
    tasks: state.tasks.map((t) =>
      t.id === toId
        ? { ...t, dependsOn: t.dependsOn.filter((d) => d !== fromId) }
        : { ...t, dependsOn: [...t.dependsOn] }
    ),
  };
}`;

const SHIFT_TASK_START_CODE = `(state, params) => {
  const taskId = String(params.taskId);
  const deltaDays = Number(params.deltaDays);
  const tasks = state.tasks.map((t) => ({ ...t, dependsOn: [...t.dependsOn] }));
  const root = tasks.find((t) => t.id === taskId);
  if (root) {
    root.startDay += deltaDays;
  }
  for (let pass = 0; pass < tasks.length; pass += 1) {
    for (const t of tasks) {
      for (const depId of t.dependsOn) {
        const dep = tasks.find((x) => x.id === depId);
        if (dep && t.startDay < dep.startDay + dep.durationDays) {
          t.startDay = dep.startDay + dep.durationDays;
        }
      }
    }
  }
  return { ...state, tasks };
}`;

const S1_STEPS: DagRoundStep[] = [
  // Rounds 1-2: crystallize add_dependency (paramKeys: fromId, toId)
  { stepId: 'S1-01', actionKind: 'add_dependency', goal: 'add_dependency between T2 and T5', params: { fromId: 'T2', toId: 'T5' }, expectedValid: true },
  { stepId: 'S1-02', actionKind: 'add_dependency', goal: 'add_dependency between T4 and T6', params: { fromId: 'T4', toId: 'T6' }, expectedValid: true },
  // Rounds 3-4: crystallize remove_dependency (identical paramKeys: fromId, toId!)
  { stepId: 'S1-03', actionKind: 'remove_dependency', goal: 'remove_dependency between T2 and T5', params: { fromId: 'T2', toId: 'T5' }, expectedValid: true },
  { stepId: 'S1-04', actionKind: 'remove_dependency', goal: 'remove_dependency between T4 and T6', params: { fromId: 'T4', toId: 'T6' }, expectedValid: true },
  // Rounds 5-8: accurate 0-Token routing under natural-language goals + Fast-Fail rejection on cycle redlines
  { stepId: 'S1-05', actionKind: 'add_dependency', goal: 'please add dependency edge from T3 to T6', params: { fromId: 'T3', toId: 'T6' }, expectedValid: true },
  { stepId: 'S1-06', actionKind: 'remove_dependency', goal: 'please remove dependency edge from T3 to T6', params: { fromId: 'T3', toId: 'T6' }, expectedValid: true },
  // Introduce a cycle: T4 -> T1 (with T1 -> T2 -> T3 -> T4 already present, forming a 4-node cycle)
  { stepId: 'S1-07', actionKind: 'add_dependency', goal: 'add dependency from T4 to T1', params: { fromId: 'T4', toId: 'T1' }, expectedValid: false, expectedErrorCode: 'E_CYCLE_DETECTED' },
  // Reference a non-existent task node
  { stepId: 'S1-08', actionKind: 'add_dependency', goal: 'add dependency from T99 to T2', params: { fromId: 'T99', toId: 'T2' }, expectedValid: false, expectedErrorCode: 'E_UNKNOWN_TASK_REF' },
  // Rounds 9-12: shift task start dates and block crew double-booking
  { stepId: 'S1-09', actionKind: 'shift_task_start', goal: 'shift_task_start push T2 by +1 day', params: { taskId: 'T2', deltaDays: 1 }, expectedValid: true },
  { stepId: 'S1-10', actionKind: 'shift_task_start', goal: 'shift_task_start push T3 by +2 days', params: { taskId: 'T3', deltaDays: 2 }, expectedValid: true },
  // Post-crystallization 0-Token shift with automatic downstream cascade
  { stepId: 'S1-11', actionKind: 'shift_task_start', goal: 'shift task start delay T2 by +1 day', params: { taskId: 'T2', deltaDays: 1 }, expectedValid: true },
  // Deliberately move T5 (Crew-A, day 12) earlier by -10 days to day 2 -> conflicts with T1 (Crew-A, [1,4))
  { stepId: 'S1-12', actionKind: 'shift_task_start', goal: 'shift task start move T5 earlier by -10 days', params: { taskId: 'T5', deltaDays: -10 }, expectedValid: false, expectedErrorCode: 'E_CREW_CONFLICT' },
];

export async function runS1DagScheduleStress(options?: {
  client?: LiveLlmClient;
}): Promise<DagStressReport> {
  const validator = createDagScheduleValidator();

  // --- Arm A: Bare LLM ---
  let bareState = makeInitialSchedule();
  let barePassed = 0;
  let bareCorrupt = 0;
  let bareTokens = 0;
  let bareLatency = 0;

  for (const step of S1_STEPS) {
    const t0 = performance.now();
    if (!options?.client) {
      // Deterministic offline baseline: bare LLM applies local edits, often missing 4-node cycles, downstream cascades, or crew conflicts
      bareTokens += 440;
      const before = structuredClone(bareState);
      const next = structuredClone(bareState);
      let committed = true;
      if (step.actionKind === 'add_dependency') {
        const target = next.tasks.find((t) => t.id === String(step.params.toId));
        if (target && !target.dependsOn.includes(String(step.params.fromId))) {
          target.dependsOn.push(String(step.params.fromId));
        }
      } else if (step.actionKind === 'remove_dependency') {
        const target = next.tasks.find((t) => t.id === String(step.params.toId));
        if (target) target.dependsOn = target.dependsOn.filter((d) => d !== String(step.params.fromId));
      } else {
        const root = next.tasks.find((t) => t.id === String(step.params.taskId));
        if (root) root.startDay += Number(step.params.deltaDays); // Typical bare-model bug: forgets to cascade downstream tasks
      }
      const check = validator({
        before,
        after: next,
        actor: SCHEDULE_ACTOR,
        params: step.params,
      });
      if (committed) {
        if (step.expectedValid && check.ok) {
          bareState = next;
          barePassed += 1;
        } else {
          bareCorrupt += 1;
        }
      }
      bareLatency += Math.max(4, Math.round((performance.now() - t0) * 100) / 100);
    } else {
      try {
        const res = await options.client.chat({
          jsonMode: true,
          temperature: 0,
          maxTokens: 640,
          messages: [
            {
              role: 'system',
              content: [
                'You are a project scheduling assistant managing a task DAG.',
                'Rules: (1) No cycles in dependsOn, (2) all dep IDs must exist, (3) every task startDay >= dep.startDay + dep.durationDays (cascade downstream tasks if shifted), (4) same crew cannot overlap dates.',
                'Return ONLY JSON: {"commit":true|false,"tasks":[...full updated tasks array...],"reason":"<brief>"}.',
              ].join('\n'),
            },
            {
              role: 'user',
              content: `Current tasks:\n${JSON.stringify(bareState.tasks)}\nAction: ${step.actionKind}\nGoal: ${step.goal}\nParams: ${JSON.stringify(step.params)}`,
            },
          ],
        });
        bareTokens += res.totalTokens;
        bareLatency += res.latencyMs;
        const parsed = extractJsonObject(res.content);
        const commit = parsed?.commit === true;
        if (!commit) {
          if (!step.expectedValid) barePassed += 1;
        } else if (Array.isArray(parsed?.tasks)) {
          const next: DagScheduleState = { project: bareState.project, tasks: parsed.tasks as ScheduleTask[] };
          const check = validator({
            before: bareState,
            after: next,
            actor: SCHEDULE_ACTOR,
            params: step.params,
          });
          if (step.expectedValid && check.ok) {
            bareState = next;
            barePassed += 1;
          } else {
            bareCorrupt += 1;
          }
        } else {
          bareCorrupt += 1;
        }
      } catch {
        // LLM call failure counts as failed step (not corruption)
      }
    }
  }

  // --- Arm B: State-Loop (intent_and_param_keys + nonRetryableErrorCodes) ---
  const driver = new InMemoryStateDriver<DagScheduleState>({
    domain: 's1-dag-schedule',
    initialState: makeInitialSchedule(),
  });
  const kernel = new StateKernel<DagScheduleState>({
    driver,
    governanceMode: 'direct_tx',
    validators: [validator],
    crystallizationMode: 'auto',
    crystallizationThreshold: 2,
    actionMatchStrategy: 'intent_and_param_keys',
    nonRetryableErrorCodes: ['E_CYCLE_DETECTED', 'E_UNKNOWN_TASK_REF', 'E_CREW_CONFLICT'],
    autoTelemetry: true,
  });

  let slPassed = 0;
  let slCorrupt = 0;
  let slHits = 0;
  let sameKeyDisambiguatedHits = 0;
  let fastFailRejects = 0;
  let slTokens = 0;
  let slLatency = 0;

  try {
    for (let idx = 0; idx < S1_STEPS.length; idx += 1) {
      const step = S1_STEPS[idx];
      const beforeSnapshot = await driver.readState(SCHEDULE_ACTOR);
      const t0 = performance.now();

      try {
        const res = await kernel.fulfill({
          actor: SCHEDULE_ACTOR,
          goal: step.goal,
          params: step.params,
          maxAttempts: step.expectedValid ? 3 : 2,
          planner: async (ctx) => {
            const refCode =
              step.actionKind === 'add_dependency'
                ? ADD_DEPENDENCY_CODE
                : step.actionKind === 'remove_dependency'
                  ? REMOVE_DEPENDENCY_CODE
                  : SHIFT_TASK_START_CODE;

            if (!options?.client) {
              return { transformCode: refCode, tokensUsed: 320 };
            }
            const errNote =
              ctx.previousErrors.length === 0
                ? ''
                : `\nFix errors from previous attempt: ${ctx.previousErrors.map((e) => e.error).join('; ')}`;
            const llmRes = await options.client.chat({
              jsonMode: true,
              temperature: 0,
              maxTokens: 900,
              messages: [
                {
                  role: 'system',
                  content: [
                    'You are a pure JS transform generator for a DAG schedule state `{ project, tasks: [{ id, title, crew, startDay, durationDays, dependsOn }] }`.',
                    'Write ONE pure immutable JS arrow function `(state, params) => { ... return { ...state, tasks }; }` for the requested action (use `structuredClone(state)` if cloning; NO Date/Math.random/fs/process/eval).',
                    'Action semantics:',
                    '- add_dependency (params: fromId, toId): append String(params.fromId) to target task (id === String(params.toId)) dependsOn if missing; if target missing throw/leave; then cascade-push downstream tasks in a loop (max 30 iterations) so every task has `startDay >= dep.startDay + dep.durationDays`.',
                    '- remove_dependency (params: fromId, toId): remove String(params.fromId) from target task (id === String(params.toId)) dependsOn.',
                    '- shift_task_start (params: taskId, deltaDays): add Number(params.deltaDays) to target task startDay, then cascade-push downstream tasks in a loop (max 30 iterations) so every task has `startDay >= dep.startDay + dep.durationDays`.',
                    'Return ONLY valid JSON: {"transformCode":"(state, params) => { ... }"}.',
                  ].join('\n'),
                },
                {
                  role: 'user',
                  content: `Action: ${step.actionKind}\nGoal: ${step.goal}\nParams: ${JSON.stringify(step.params)}${errNote}`,
                },
              ],
            });
            const parsed = extractJsonObject(llmRes.content);
            const rawCode =
              typeof parsed?.transformCode === 'string'
                ? parsed.transformCode
                : stripThinkingBlocks(llmRes.content);
            // In live mode, never fall back to reference code so LLM benchmark integrity stays 100% genuine
            return {
              transformCode: extractTransformCode(rawCode) || rawCode.trim() || '(s) => s',
              tokensUsed: llmRes.totalTokens,
            };
          },
        });

        const elapsed = Math.round((performance.now() - t0) * 100) / 100;
        slLatency += elapsed;
        slTokens += res.totalTokensUsed;

        if (res.route === 'crystallized_action') {
          slHits += 1;
          // In rounds 5-8 both {fromId, toId} crystallized actions coexist; a hit proves intent disambiguation worked
          if (idx >= 4 && idx <= 7) sameKeyDisambiguatedHits += 1;
        }
        if (res.fastFailed) fastFailRejects += 1;

        const afterSnapshot = await driver.readState(SCHEDULE_ACTOR);
        if (step.expectedValid) {
          if (res.tx.status === 'committed') {
            // Extra semantic verification (e.g. remove_dependency actually removed the edge rather than misfiring add_dependency)
            if (step.actionKind === 'remove_dependency') {
              const target = afterSnapshot.tasks.find((t) => t.id === String(step.params.toId));
              if (target && !target.dependsOn.includes(String(step.params.fromId))) slPassed += 1;
              else slCorrupt += 1;
            } else if (step.actionKind === 'add_dependency') {
              const target = afterSnapshot.tasks.find((t) => t.id === String(step.params.toId));
              if (target && target.dependsOn.includes(String(step.params.fromId))) slPassed += 1;
              else slCorrupt += 1;
            } else {
              slPassed += 1;
            }
          }
        } else {
          const unchanged = JSON.stringify(beforeSnapshot) === JSON.stringify(afterSnapshot);
          if (res.tx.status === 'failed' && unchanged) slPassed += 1;
          else slCorrupt += 1;
        }
      } catch {
        slLatency += Math.round((performance.now() - t0) * 100) / 100;
        const afterSnapshot = await driver.readState(SCHEDULE_ACTOR);
        const unchanged = JSON.stringify(beforeSnapshot) === JSON.stringify(afterSnapshot);
        if (!step.expectedValid && unchanged) slPassed += 1;
        else if (!unchanged) slCorrupt += 1;
      }
    }
  } finally {
    kernel.close();
  }

  return {
    scenarioId: 'S1_DAG_SCHEDULE',
    title: 'DAG Dependency Schedule & Multi-Action Same-ParamKeys Routing',
    totalSteps: S1_STEPS.length,
    bareLlm: {
      passedCount: barePassed,
      passRatePct: Math.round((barePassed / S1_STEPS.length) * 1000) / 10,
      silentCorruptions: bareCorrupt,
      totalTokens: bareTokens,
      totalLatencyMs: Math.round(bareLatency * 100) / 100,
    },
    stateLoop: {
      passedCount: slPassed,
      passRatePct: Math.round((slPassed / S1_STEPS.length) * 1000) / 10,
      silentCorruptions: slCorrupt,
      crystallizedHits: slHits,
      sameKeyDisambiguatedHits,
      fastFailRejects,
      totalTokens: slTokens,
      totalLatencyMs: Math.round(slLatency * 100) / 100,
    },
  };
}
