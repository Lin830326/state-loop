import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import { AlangRulePack } from '../src/kernel/alang-pack.ts';
import { StateKernel } from '../src/kernel/kernel.ts';
import { createOpenAICompatiblePlanner } from '../src/kernel/planner.ts';
import { InMemoryStateDriver } from '../src/kernel/types.ts';
import { durableState } from '../examples/shared/durable-state.ts';

interface OrderQuoteState {
  orders: Array<{
    orderId: string;
    vip: boolean;
    orderTotal: number;
    discountPct: number;
    urgent?: boolean;
  }>;
}

const QUOTE_DISCOUNT_ALANG = `(module "quote_discount_policy")
(rule quote_discount_rule
  (inputs
    (vip bool)
    (order_total (int 0 1000000))
    (discount_pct (int 0 100)))
  (require (>= order_total 1000) "E_MIN_ORDER" (note "Order total cannot be below 1,000"))
  (require (implies (not vip) (<= discount_pct 20)) "E_NON_VIP_DISCOUNT_CAP" (note "Standard customer discount cap is 20%"))
  (require (<= discount_pct 40) "E_HARD_DISCOUNT_CAP" (note "Site-wide hard discount cap is 40%")))`;

const TENANT_A_EDITOR: ActorContext = {
  userId: 'editor-a',
  tenantId: 'tenant-alpha',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'recipe:promote'],
  rlsScope: {},
};

const TENANT_B_EDITOR: ActorContext = {
  userId: 'editor-b',
  tenantId: 'tenant-beta',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit'],
  rlsScope: {},
};

test('Veteran lesson closed loop: novice hits wall and self-heals -> SQLite persists across restart -> next startup passes on first attempt', async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), 'sl-veteran-sqlite-'));
  const dbPath = join(tmpDir, 'kernel.db');
  const pack = await AlangRulePack.compileFromSource('quote_discount_policy', QUOTE_DISCOUNT_ALANG);

  const validator = pack.createListRuleValidator<OrderQuoteState, OrderQuoteState['orders'][number]>(
    'quote_discount_rule',
    (ctx) => ctx.after.orders,
    (item) => ({
      path: `orders.${item.orderId}`,
      input: {
        vip: item.vip,
        order_total: item.orderTotal,
        discount_pct: item.discountPct,
      },
    }),
  );

  // Simulate a realistic LLM:
  // - Without veteran lessons or prior feedback, applies params.requestedDiscount directly (35% -> hits wall)
  // - Once prompt includes veteran lessons mentioning E_NON_VIP_DISCOUNT_CAP or Attempt 1 feedback, clamps non-VIP discount to <= 20%
  const receivedPrompts: string[] = [];
  const mockFetch: typeof fetch = async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as {
      messages?: Array<{ role: string; content: string }>;
    };
    const userPrompt = body.messages?.find((m) => m.role === 'user')?.content ?? '';
    receivedPrompts.push(userPrompt);

    const hasVeteranWarning =
      userPrompt.includes('Veteran lessons (avoid these known pitfalls') && userPrompt.includes('E_NON_VIP_DISCOUNT_CAP');
    const hasRetryFeedback = userPrompt.includes('E_NON_VIP_DISCOUNT_CAP') && userPrompt.includes('[Attempt 1]');

    const code =
      hasVeteranWarning || hasRetryFeedback
        ? `(state, params) => ({
            ...state,
            orders: [
              ...state.orders,
              {
                orderId: String(params.orderId),
                vip: Boolean(params.vip),
                orderTotal: Number(params.orderTotal),
                discountPct: params.vip
                  ? Math.min(Number(params.requestedDiscount), 40)
                  : Math.min(Number(params.requestedDiscount), 20),
              },
            ],
          })`
        : `(state, params) => ({
            ...state,
            orders: [
              ...state.orders,
              {
                orderId: String(params.orderId),
                vip: Boolean(params.vip),
                orderTotal: Number(params.orderTotal),
                discountPct: Number(params.requestedDiscount),
              },
            ],
          })`;

    return new Response(
      JSON.stringify({
        usage: { total_tokens: hasVeteranWarning ? 150 : 160 },
        choices: [{ message: { content: `\`\`\`js\n${code}\n\`\`\`` } }],
      }),
      { status: 200 },
    );
  };

  const planner = createOpenAICompatiblePlanner<OrderQuoteState>({
    baseUrl: 'http://127.0.0.1:11434/v1',
    model: 'mock-veteran-model',
    fetchImpl: mockFetch,
  });

  try {
    // Phase 1: novice run (hits wall on attempt 1, self-heals on attempt 2, automatically persists VeteranLesson to SQLite)
    const { driver: driver1, store: store1 } = durableState<OrderQuoteState>(
      { domain: 'quote-veteran-demo', initialState: { orders: [] } },
      dbPath,
    );
    const kernel1 = new StateKernel<OrderQuoteState>({
      driver: driver1,
      store: store1,
      governanceMode: 'direct_tx',
      rulePacks: [pack],
      validators: [validator],
      crystallizationThreshold: 5, // Focus on veteran lessons here without crystallizing Action first
    });

    try {
      const res1 = await kernel1.fulfill({
        actor: TENANT_A_EDITOR,
        goal: 'Create standard customer quote and apply discount',
        params: { orderId: 'ORD-001', vip: false, orderTotal: 5000, requestedDiscount: 35 },
        planner,
        maxAttempts: 3,
      });

      assert.equal(res1.tx.status, 'committed');
      assert.equal(res1.attempts, 2);
      assert.equal(res1.totalTokensUsed, 320); // 160 + 160
      assert.ok(res1.distilledLesson, 'Must automatically distill VeteranLesson after self-healing');
      assert.equal(res1.distilledLesson.kind, 'self_heal');
      assert.equal(res1.distilledLesson.hits, 1);
      assert.ok(
        res1.distilledLesson.triggerCodes.includes('ALANG:quote_discount_rule:E_NON_VIP_DISCOUNT_CAP'),
      );
      assert.equal(driver1.getFullState().orders[0].discountPct, 20);
    } finally {
      kernel1.close();
    }

    // Phase 2: restart process (reopen StateKernel on same SQLite file) and verify first-attempt pass after recovery
    const { driver: driver2, store: store2 } = durableState<OrderQuoteState>(
      { domain: 'quote-veteran-demo', initialState: { orders: [] } },
      dbPath,
    );
    const kernel2 = new StateKernel<OrderQuoteState>({
      driver: driver2,
      store: store2,
      governanceMode: 'direct_tx',
      rulePacks: [pack],
      validators: [validator],
      crystallizationThreshold: 5,
    });

    try {
      const restoredLessons = kernel2.listLessons(TENANT_A_EDITOR.tenantId);
      assert.equal(restoredLessons.length, 1);
      assert.equal(restoredLessons[0].hits, 1);

      const promptsBeforeRun2 = receivedPrompts.length;
      const res2 = await kernel2.fulfill({
        actor: TENANT_A_EDITOR,
        goal: 'Create quote and discount for new standard customer',
        params: { orderId: 'ORD-002', vip: false, orderTotal: 8000, requestedDiscount: 40 },
        planner,
        maxAttempts: 3,
      });

      assert.equal(res2.tx.status, 'committed');
      assert.equal(res2.attempts, 1, 'With veteran lesson loaded, must pass on Attempt 1 directly');
      assert.equal(res2.previousErrors.length, 0);
      assert.equal(res2.totalTokensUsed, 150);
      assert.equal(res2.distilledLesson, undefined, 'First-attempt pass should not distill a duplicate failure lesson');
      assert.equal(receivedPrompts.length, promptsBeforeRun2 + 1);
      assert.match(receivedPrompts[promptsBeforeRun2], /veteran|lesson/i);
      assert.ok(receivedPrompts[promptsBeforeRun2].includes('E_NON_VIP_DISCOUNT_CAP'));
      assert.equal(driver2.getFullState().orders.length, 2);
      assert.equal(driver2.getFullState().orders[1].discountPct, 20);
    } finally {
      kernel2.close();
    }
  } finally {
    await pack.dispose();
    await rm(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

test('Veteran lesson governance: fingerprint dedup hit counter, Action fallback distillation, manual_note priority, archiving, and multi-tenant isolation', async () => {
  const pack = await AlangRulePack.compileFromSource('quote_discount_policy', QUOTE_DISCOUNT_ALANG);
  const validator = pack.createListRuleValidator<OrderQuoteState, OrderQuoteState['orders'][number]>(
    'quote_discount_rule',
    (ctx) => ctx.after.orders,
    (item) => ({
      path: `orders.${item.orderId}`,
      input: {
        vip: item.vip,
        order_total: item.orderTotal,
        discount_pct: item.discountPct,
      },
    }),
  );

  const driver = new InMemoryStateDriver<OrderQuoteState>({
    domain: 'quote-governance-demo',
    initialState: { orders: [] },
  });
  const kernel = new StateKernel<OrderQuoteState>({
    driver,
    governanceMode: 'direct_tx',
    rulePacks: [pack],
    validators: [validator],
    crystallizationMode: 'auto',
    crystallizationThreshold: 1,
    maxLessonsInContext: 3,
  });

  try {
    // 1. Hitting the same rule error fingerprint twice -> must deduplicate in place (1 record with hits === 2)
    for (const orderId of ['ORD-A1', 'ORD-A2']) {
      const res = await kernel.fulfill({
        actor: TENANT_A_EDITOR,
        goal: 'Create quote',
        params: { orderId, vip: false, orderTotal: 3000, requestedDiscount: 30 },
        planner: async (ctx) => ({
          transformCode:
            ctx.attempt === 1
              ? `(s, p) => ({ ...s, orders: [...s.orders, { orderId: p.orderId, vip: false, orderTotal: p.orderTotal, discountPct: p.requestedDiscount }] })`
              : `(s, p) => ({ ...s, orders: [...s.orders, { orderId: p.orderId, vip: false, orderTotal: p.orderTotal, discountPct: 20 }] })`,
        }),
      });
      assert.equal(res.tx.status, 'committed');
      assert.equal(res.attempts, 2);
    }

    const afterDedup = kernel.listLessons(TENANT_A_EDITOR.tenantId);
    assert.equal(afterDedup.length, 1, 'Identical error fingerprint must deduplicate in place rather than duplicating');
    assert.equal(afterDedup[0].hits, 2);

    // 2. Crystallize an Action valid for compliant totals, then trigger Action fallback to Planner with boundary input (orderTotal: 500 < 1000)
    const txSeed = await kernel.evolveState({
      actor: TENANT_A_EDITOR,
      goal: 'Quick-apply standard discount',
      transformCode: `(s, p) => ({ ...s, orders: [...s.orders, { orderId: p.orderId, vip: false, orderTotal: Number(p.orderTotal), discountPct: 10 }] })`,
      params: { orderId: 'ORD-S1', orderTotal: 2000 },
    });
    assert.equal(txSeed.status, 'committed');
    const action = kernel
      .listActions(TENANT_A_EDITOR.tenantId)
      .find((a) => a.paramKeys.includes('orderTotal') && !a.paramKeys.includes('requestedDiscount'));
    assert.ok(action, 'Should have auto-crystallized standard discount Action');

    const fallbackRes = await kernel.fulfill({
      actor: TENANT_A_EDITOR,
      goal: 'Handle boundary order below minimum threshold',
      preferredAction: action.name,
      params: { orderId: 'ORD-S2', orderTotal: 500 },
      planner: async () => ({
        // Planner fallback automatically tops up orderTotal to minimum 1000
        transformCode: `(s, p) => ({ ...s, orders: [...s.orders, { orderId: p.orderId, vip: false, orderTotal: Math.max(Number(p.orderTotal), 1000), discountPct: 10 }] })`,
      }),
    });
    assert.equal(fallbackRes.route, 'agent_fallback');
    assert.equal(fallbackRes.tx.status, 'committed');
    assert.ok(fallbackRes.distilledLesson);
    assert.equal(fallbackRes.distilledLesson.kind, 'action_fallback');
    assert.ok(
      fallbackRes.distilledLesson.triggerCodes.includes('ALANG:quote_discount_rule:E_MIN_ORDER'),
    );

    // 3. Supervisor manual_note + multi-tenant isolation + maxLessonsInContext cap & ranking + archiving
    const oral1 = kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: 'Urgent quotes must reserve a 10% risk buffer and never max out margin',
      goalPattern: 'urgent quote',
      paramKeys: ['urgent'],
    });
    assert.equal(oral1.kind, 'manual_note');

    // Add 3 more lessons so total exceeds maxLessonsInContext=3
    kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: 'Always verify invoice header before month-end close',
      paramKeys: ['invoiceTitle'],
    });
    kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: 'FX quotes must include the reference exchange-rate date',
      paramKeys: ['currency'],
    });
    const toArchive = kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: 'Expired temporary promo rule (to be archived)',
      paramKeys: ['promo'],
    });

    // Archived lessons no longer appear in active list or context
    const archived = kernel.archiveLesson(toArchive.lessonId, TENANT_A_EDITOR);
    assert.equal(archived.status, 'archived');

    // Query tenant-alpha context (with urgent param): capped at maxLessonsInContext=3 with urgent manual_note ranked 1st
    const ctxA = await kernel.getAgentContext(TENANT_A_EDITOR, {
      goal: 'Issue urgent quote',
      params: { urgent: true },
    });
    assert.equal(ctxA.veteranLessons.length, 3);
    assert.equal(ctxA.veteranLessons[0].lessonId, oral1.lessonId);
    assert.ok(ctxA.veteranLessons.every((l) => l.lessonId !== toArchive.lessonId));

    // Strict multi-tenant isolation: tenant-beta never sees any lessons from tenant-alpha
    const ctxB = await kernel.getAgentContext(TENANT_B_EDITOR, {
      goal: 'Issue urgent quote',
      params: { urgent: true },
    });
    assert.equal(ctxB.veteranLessons.length, 0);

    // Verify compact wake-up output format
    const compact = kernel.exportLessonsCompact(TENANT_A_EDITOR.tenantId);
    assert.ok(compact.includes('# VETERAN_LESSONS domain=quote-governance-demo tenant=tenant-alpha'));
    assert.ok(compact.includes('Urgent quotes must reserve a 10% risk buffer'));
  } finally {
    kernel.close();
    await pack.dispose();
  }
});
