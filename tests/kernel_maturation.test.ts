import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import {
  ActionIntegrityError,
  AlangRulePack,
  createOpenAICompatiblePlanner,
  extractTransformCode,
} from '../src/index.ts';
import type { ActorContext, KernelPlanner } from '../src/index.ts';
import {
  DEFAULT_LEDGER_STATE,
  buildLedgerValidators,
  createLedgerApprovalKernel,
} from '../examples/embedded-apps/ledger-approval.ts';
import {
  DEFAULT_TIMELINE_STATE,
  createTimelineEditorKernel,
} from '../examples/embedded-apps/timeline-editor.ts';
import type { TimelineState } from '../examples/embedded-apps/timeline-editor.ts';

const EDITOR: ActorContext = {
  userId: 'creator-1',
  tenantId: 'tenant-alpha',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:rollback', 'recipe:promote'],
  rlsScope: {},
};

const APPROVER: ActorContext = {
  userId: 'cfo-1',
  tenantId: 'tenant-alpha',
  roles: ['approver'],
  permissions: [
    'snapshot:read',
    'state:approve',
    'state:commit',
    'state:rollback',
    'recipe:promote',
  ],
  rlsScope: {},
};

test('Kernel persistent memory: SQLite restores version chain, observations, and 0-token Actions across restart (with non-rebounding undo)', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-kmem-'));
  const dbPath = join(tmpRoot, 'timeline.sqlite');

  const compactTrackCode = `(state, params) => {
    const targetId = params.trackId;
    return {
      ...state,
      tracks: state.tracks.map((t) => {
        if (t.trackId !== targetId) return t;
        let cursor = 0;
        const nextClips = [...t.clips]
          .sort((a, b) => a.startSec - b.startSec)
          .map((c) => {
            const updated = { ...c, startSec: cursor };
            cursor += c.durationSec;
            return updated;
          });
        return { ...t, clips: nextClips };
      }),
    };
  }`;

  try {
    // Phase 1: run 3 valid transforms to trigger auto-crystallization, persist to SQLite, and close
    const app1 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath });
    try {
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Compact #1',
        transformCode: compactTrackCode,
        params: { trackId: 'track-v1' },
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Insert voiceover',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) =>
            t.trackId === 'track-a1'
              ? { ...t, clips: [...t.clips, { clipId: 'vo-1', label: 'Voiceover', startSec: 55, durationSec: 5, volumePct: 100 }] }
              : t
          ),
        })`,
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Compact #2',
        transformCode: compactTrackCode,
        params: { trackId: 'track-a1' },
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Insert outro',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) =>
            t.trackId === 'track-v1'
              ? { ...t, clips: [...t.clips, { clipId: 'clip-4', label: 'Outro', startSec: 60, durationSec: 6, volumePct: 100 }] }
              : t
          ),
        })`,
      });
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Compact #3',
        transformCode: compactTrackCode,
        params: { trackId: 'track-v1' },
      });
      assert.equal(app1.driver.getCurrentVersion(), 5);
      assert.equal(app1.kernel.listActions('tenant-alpha').length, 1);
    } finally {
      await app1.dispose();
    }

    // Phase 2: simulate restart, verify full memory recovery and 0-token Action usability, then undo
    const app2 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath });
    let restoredActionName = '';
    try {
      assert.equal(app2.driver.getCurrentVersion(), 5);
      const actions = app2.kernel.listActions('tenant-alpha');
      assert.equal(actions.length, 1);
      restoredActionName = actions[0].name;

      // After restart, add a clip with a gap, then invoke the recovered Action with 0 tokens
      await app2.kernel.evolveState({
        actor: EDITOR,
        goal: 'Add clip after restart',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) =>
            t.trackId === 'track-v1'
              ? { ...t, clips: [...t.clips, { clipId: 'clip-5', label: 'Bloopers', startSec: 70, durationSec: 4, volumePct: 100 }] }
              : t
          ),
        })`,
      });
      const tx = await app2.kernel.invokeAction({
        name: restoredActionName,
        actor: EDITOR,
        params: { trackId: 'track-v1' },
      });
      assert.equal(tx.tokensUsed, 0);
      assert.equal(tx.nextVersion, 7);

      await app2.kernel.undo(EDITOR, 'Undo v7 restoring v6 state as monotonic v8');
      assert.equal(app2.driver.getCurrentVersion(), 8);
    } finally {
      await app2.dispose();
    }

    // Phase 3: restart again to confirm monotonic post-undo v8 persists without rebound and usageCount is retained
    const app3 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath });
    try {
      assert.equal(app3.driver.getCurrentVersion(), 8);
      const action = app3.kernel.listActions('tenant-alpha')[0];
      assert.equal(action.name, restoredActionName);
      assert.equal(action.usageCount, 1);
    } finally {
      await app3.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Kernel tamper verification: external tampering with SQLite kernel_actions sourceCode throws ActionIntegrityError on load', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-tamper-'));
  const dbPath = join(tmpRoot, 'tamper.sqlite');

  try {
    const app1 = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, {
      dbPath,
      crystallizationThreshold: 1,
    });
    try {
      await app1.kernel.evolveState({
        actor: EDITOR,
        goal: 'Crystallize on single run',
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) => ({
            ...t,
            clips: t.clips.map((c) => ({ ...c, volumePct: 100 })),
          })),
        })`,
      });
      assert.equal(app1.kernel.listActions('tenant-alpha').length, 1);
    } finally {
      await app1.dispose();
    }

    // Simulate attacker opening SQLite directly to tamper with Action sourceCode
    const rawDb = new DatabaseSync(dbPath);
    try {
      const row = rawDb.prepare('SELECT action_id, payload_json FROM kernel_actions LIMIT 1').get() as {
        action_id: string;
        payload_json: string;
      };
      const parsed = JSON.parse(row.payload_json) as { sourceCode: string };
      parsed.sourceCode = '(state) => { while(true){} return state; }';
      rawDb
        .prepare('UPDATE kernel_actions SET payload_json = ? WHERE action_id = ?')
        .run(JSON.stringify(parsed), row.action_id);
    } finally {
      rawDb.close();
    }

    await assert.rejects(
      createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, { dbPath }),
      ActionIntegrityError,
    );
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('fulfill() self-healing loop + Action-First routing + boundary fallback emergence + OpenAI-Compatible Planner', async () => {
  const app = await createTimelineEditorKernel(DEFAULT_TIMELINE_STATE, {
    crystallizationThreshold: 1,
  });

  try {
    let fetchCalls = 0;
    const mockFetch: typeof fetch = async () => {
      fetchCalls += 1;
      if (fetchCalls === 1) {
        // Attempt 1 intentionally writes volume 260% violating timeline_rules.alang
        return new Response(
          JSON.stringify({
            usage: { total_tokens: 180 },
            choices: [
              {
                message: {
                  content:
                    '```javascript\n(state, params) => ({ ...state, tracks: state.tracks.map((t) => ({ ...t, clips: t.clips.map((c) => ({ ...c, volumePct: Number(params.badOrGood || 260) })) })) })\n```',
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      // Attempt 2 sees error feedback and fixes volume (uses params.targetVolume so boundary fallback can be tested later)
      return new Response(
        JSON.stringify({
          usage: { total_tokens: 140 },
          choices: [
            {
              message: {
                content:
                  '```ts\n(state, params) => ({ ...state, tracks: state.tracks.map((t) => ({ ...t, clips: t.clips.map((c) => ({ ...c, volumePct: Number(params.targetVolume ?? 100) })) })) })\n```',
              },
            },
          ],
        }),
        { status: 200 },
      );
    };

    const ollamaPlanner = createOpenAICompatiblePlanner<TimelineState>({
      baseUrl: 'http://127.0.0.1:11434/v1',
      model: 'qwen2.5-coder:14b',
      fetchImpl: mockFetch,
    });

    assert.equal(extractTransformCode('```js\n(s) => s;\n```'), '(s) => s');

    // 1. First intent misses Actions -> invokes Planner -> hits volume_over_limit -> self-heals on Attempt 2 and crystallizes
    const res1 = await app.kernel.fulfill({
      actor: EDITOR,
      goal: 'Adjust overall volume',
      params: { targetVolume: 95 },
      planner: ollamaPlanner,
      maxAttempts: 3,
    });
    assert.equal(res1.route, 'agent_emergent');
    assert.equal(res1.attempts, 2);
    assert.equal(res1.totalTokensUsed, 320); // 180 + 140
    assert.equal(res1.previousErrors.length, 1);
    assert.ok(res1.previousErrors[0].issues.some((i) => i.code.includes('volume_over_limit')));

    const action = app.kernel.listActions('tenant-alpha')[0];
    assert.ok(action);

    // 2. Second matching intent -> routes to 0-token Action first (does not call Planner / fetchCalls unchanged)
    const prevFetchCalls = fetchCalls;
    const res2 = await app.kernel.fulfill({
      actor: EDITOR,
      goal: 'Adjust volume again',
      preferredAction: action.name,
      params: { targetVolume: 80 },
      planner: ollamaPlanner,
    });
    assert.equal(res2.route, 'crystallized_action');
    assert.equal(res2.totalTokensUsed, 0);
    assert.equal(fetchCalls, prevFetchCalls);

    // 3. When old Action hits .alang rule on boundary input (targetVolume: 300), automatically falls back to Planner
    const fallbackPlanner: KernelPlanner<TimelineState> = async ({ previousErrors }) => {
      assert.equal(previousErrors.length, 0);
      return {
        tokensUsed: 90,
        transformCode: `(state) => ({
          ...state,
          tracks: state.tracks.map((t) => ({
            ...t,
            clips: t.clips.map((c) => ({ ...c, volumePct: 200 })),
          })),
        })`,
      };
    };

    const res3 = await app.kernel.fulfill({
      actor: EDITOR,
      goal: 'Set volume to maximum safe limit',
      preferredAction: action.name,
      params: { targetVolume: 300 }, // Causes old Action to hit guardrail
      planner: fallbackPlanner,
    });
    assert.equal(res3.route, 'agent_fallback');
    assert.ok(res3.fallbackReason?.includes('volume_over_limit'));
    assert.equal(res3.totalTokensUsed, 90);
    assert.equal(res3.tx.status, 'committed');
  } finally {
    await app.dispose();
  }
});

test('Rule-upgrade health check: tightening .alang causes revalidateActions to retire stale Actions and fall back to fresh emergence', async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), 'state-loop-reval-'));
  const dbPath = join(tmpRoot, 'ledger.sqlite');
  const initialState = {
    ...DEFAULT_LEDGER_STATE,
    retentionPct: 18, // Valid under old <= 20% rule, but stale under new <= 15% rule
  };

  let newPack: AlangRulePack | undefined;
  try {
    const app1 = await createLedgerApprovalKernel(initialState, {
      dbPath,
      crystallizationThreshold: 2,
    });

    const addClaimCode = `(state, params) => {
      const amt = Number(params.claimedAmount);
      const retention = Math.floor(amt * state.retentionPct / 100);
      return {
        ...state,
        claims: [
          ...state.claims,
          {
            itemId: String(params.itemId),
            description: 'Interim valuation',
            claimedAmount: amt,
            approvedAmount: amt,
            retentionAmount: retention,
            netPayable: amt - retention,
          },
        ],
      };
    }`;

    try {
      for (let i = 1; i <= 2; i += 1) {
        const tx = await app1.kernel.evolveState({
          actor: EDITOR,
          goal: `Supplemental billing #${i}`,
          transformCode: addClaimCode,
          params: { itemId: `EST-R-${i}`, claimedAmount: 100000 * i },
        });
        await app1.kernel.approveTransaction(tx.txId, APPROVER, 'Approved');
        await app1.kernel.commitTransaction(tx.txId, APPROVER);
      }

      const candidates = app1.kernel.listCrystallizationCandidates('tenant-alpha', 'pending');
      assert.equal(candidates.length, 1);
      await app1.kernel.approveCrystallization(candidates[0].candidateId, APPROVER, {
        name: 'append_claim_v1',
        description: 'Append progress billing per project retention rate',
      });
      assert.equal(app1.kernel.listActions('tenant-alpha').length, 1);
    } finally {
      await app1.dispose();
    }

    // 2. Policy tightens retention_pct from <= 20 to <= 15; reopen same dbPath and run revalidateActions
    const strictSpecPath = join(tmpRoot, 'ledger_rules_v2.alang');
    await writeFile(
      strictSpecPath,
      `
      (module "ledger_approval_rules_v2")
      (rule claim_bounds_rule
        (inputs
          (contract_limit (int 1 100000000))
          (claimed_amount (int 0 200000000))
          (retention_pct (int 0 50)))
        (require (<= claimed_amount contract_limit) "claim_exceeds_contract")
        (require (<= retention_pct 15) "retention_pct_too_high"))

      (transform compute_net_payable
        (inputs
          (approved_amount (int 0 100000000))
          (retention_amount (int 0 100000000)))
        (outputs
          (net_payable (int 0 100000000)))
        (require (<= retention_amount approved_amount) "retention_gt_approved")
        (emit net_payable (- approved_amount retention_amount)))
      `,
      'utf8',
    );

    const app2 = await createLedgerApprovalKernel(initialState, {
      dbPath,
      specPath: strictSpecPath,
      crystallizationThreshold: 2,
    });

    try {
      // Also test hot update via updateRules + revalidateActions
      newPack = await AlangRulePack.compileFromFile(strictSpecPath);
      app2.kernel.updateRules([newPack], buildLedgerValidators(newPack));

      const report = await app2.kernel.revalidateActions(APPROVER);
      assert.equal(report.checkedCount, 1);
      assert.equal(report.keptActions.length, 0);
      assert.equal(report.invalidatedActions.length, 1);
      assert.equal(report.invalidatedActions[0].name, 'append_claim_v1');
      assert.ok(report.invalidatedActions[0].reason.includes('retention_pct_too_high'));

      // Active list and AgentContext no longer expose stale Action, and direct invocation is rejected
      assert.equal(app2.kernel.listActions('tenant-alpha').length, 0);
      assert.equal(app2.kernel.listActions('tenant-alpha', true)[0].status, 'invalidated');
      const ctx = await app2.kernel.getAgentContext(EDITOR);
      assert.equal(ctx.availableActions.length, 0);
      await assert.rejects(
        app2.kernel.invokeAction({
          name: 'append_claim_v1',
          actor: EDITOR,
          params: { itemId: 'EST-X', claimedAmount: 50000 },
        }),
        /ACTION_INVALIDATED/,
      );

      // Even when specifying the old name, fulfill() safely falls back to Planner to produce a <= 15% compliant solution
      const res = await app2.kernel.fulfill({
        actor: EDITOR,
        goal: 'Append progress billing under new policy',
        preferredAction: 'append_claim_v1',
        params: { itemId: 'EST-V2', claimedAmount: 100000 },
        planner: async () => ({
          tokensUsed: 110,
          transformCode: `(state, params) => {
            const amt = Number(params.claimedAmount);
            const nextPct = Math.min(state.retentionPct, 15);
            const retention = Math.floor(amt * nextPct / 100);
            return {
              ...state,
              retentionPct: nextPct,
              claims: [
                ...state.claims,
                {
                  itemId: String(params.itemId),
                  description: 'Valuation compliant with new 15% retention rule',
                  claimedAmount: amt,
                  approvedAmount: amt,
                  retentionAmount: retention,
                  netPayable: amt - retention,
                },
              ],
            };
          }`,
        }),
      });
      assert.equal(res.tx.status, 'staged');
      assert.equal(res.tx.afterState?.retentionPct, 15);
    } finally {
      if (newPack) await newPack.dispose();
      await app2.dispose();
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});
