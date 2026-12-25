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
  (require (>= order_total 1000) "E_MIN_ORDER" (note "訂單金額不可低於 1,000"))
  (require (implies (not vip) (<= discount_pct 20)) "E_NON_VIP_DISCOUNT_CAP" (note "一般客戶折扣上限 20%"))
  (require (<= discount_pct 40) "E_HARD_DISCOUNT_CAP" (note "全站折扣硬上限 40%")))`;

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

test('老員工記憶閉環：菜鳥首次撞牆自癒 → SQLite 跨重啟持久化 → 下次啟動直接一次通過零撞牆', async () => {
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

  // 模擬真實 LLM：
  // - 沒看過老員工記憶也沒有先前回饋時，會直接照 params.requestedDiscount 套用（35% -> 撞牆）
  // - 一旦 Prompt 內出現「老員工踩坑記憶」提到 E_NON_VIP_DISCOUNT_CAP 或收到 Attempt 1 錯誤回饋，便會自動將非 VIP 折扣鎖在 <= 20%
  const receivedPrompts: string[] = [];
  const mockFetch: typeof fetch = async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as {
      messages?: Array<{ role: string; content: string }>;
    };
    const userPrompt = body.messages?.find((m) => m.role === 'user')?.content ?? '';
    receivedPrompts.push(userPrompt);

    const hasVeteranWarning =
      userPrompt.includes('老員工踩坑記憶') && userPrompt.includes('E_NON_VIP_DISCOUNT_CAP');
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
    // 階段 1：菜鳥時期（第 1 次撞牆，第 2 次自癒成功並自動沉澱 VeteranLesson 寫入 SQLite）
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
      crystallizationThreshold: 5, // 本測試專注測老員工記憶，不先結晶 Action
    });

    try {
      const res1 = await kernel1.fulfill({
        actor: TENANT_A_EDITOR,
        goal: '建立一般客戶報價單並套用折扣',
        params: { orderId: 'ORD-001', vip: false, orderTotal: 5000, requestedDiscount: 35 },
        planner,
        maxAttempts: 3,
      });

      assert.equal(res1.tx.status, 'committed');
      assert.equal(res1.attempts, 2);
      assert.equal(res1.totalTokensUsed, 320); // 160 + 160
      assert.ok(res1.distilledLesson, '撞牆自癒成功後必須自動提煉 VeteranLesson');
      assert.equal(res1.distilledLesson.kind, 'self_heal');
      assert.equal(res1.distilledLesson.hits, 1);
      assert.ok(
        res1.distilledLesson.triggerCodes.includes('ALANG:quote_discount_rule:E_NON_VIP_DISCOUNT_CAP'),
      );
      assert.equal(driver1.getFullState().orders[0].discountPct, 20);
    } finally {
      kernel1.close();
    }

    // 階段 2：重啟行程（以相同 SQLite 檔案重開 StateKernel），驗證跨重啟恢復後首次即一次通過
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
        goal: '為新一般客戶開立報價單與折扣',
        params: { orderId: 'ORD-002', vip: false, orderTotal: 8000, requestedDiscount: 40 },
        planner,
        maxAttempts: 3,
      });

      assert.equal(res2.tx.status, 'committed');
      assert.equal(res2.attempts, 1, '老員工讀到踩坑記憶後必須在 Attempt 1 直接一次通過');
      assert.equal(res2.previousErrors.length, 0);
      assert.equal(res2.totalTokensUsed, 150);
      assert.equal(res2.distilledLesson, undefined, '首次一次通過不應重複產生新失敗經驗');
      assert.equal(receivedPrompts.length, promptsBeforeRun2 + 1);
      assert.ok(receivedPrompts[promptsBeforeRun2].includes('老員工踩坑記憶'));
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

test('老員工記憶治理：指紋去重 hits 累加、Action 邊界退回提煉、口述筆記優先排序、封存與多租戶隔離', async () => {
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
    // 1. 兩次重複撞到同一規則錯誤碼指紋 -> 必須原地去重（維持 1 筆且 hits === 2）
    for (const orderId of ['ORD-A1', 'ORD-A2']) {
      const res = await kernel.fulfill({
        actor: TENANT_A_EDITOR,
        goal: '建立報價單',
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
    assert.equal(afterDedup.length, 1, '相同錯誤指紋不可重複新增，必須原地去重');
    assert.equal(afterDedup[0].hits, 2);

    // 2. 結晶一個只適用於合規金額的 Action，再用邊界輸入 (orderTotal: 500 < 1000) 觸發 Action 退回 Planner 補位
    const txSeed = await kernel.evolveState({
      actor: TENANT_A_EDITOR,
      goal: '快速套用標準折扣',
      transformCode: `(s, p) => ({ ...s, orders: [...s.orders, { orderId: p.orderId, vip: false, orderTotal: Number(p.orderTotal), discountPct: 10 }] })`,
      params: { orderId: 'ORD-S1', orderTotal: 2000 },
    });
    assert.equal(txSeed.status, 'committed');
    const action = kernel
      .listActions(TENANT_A_EDITOR.tenantId)
      .find((a) => a.paramKeys.includes('orderTotal') && !a.paramKeys.includes('requestedDiscount'));
    assert.ok(action, '應已自動結晶標準折扣 Action');

    const fallbackRes = await kernel.fulfill({
      actor: TENANT_A_EDITOR,
      goal: '處理低於門檻的邊界訂單',
      preferredAction: action.name,
      params: { orderId: 'ORD-S2', orderTotal: 500 },
      planner: async () => ({
        // Planner 補位自動補足最低訂單金額 1000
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

    // 3. 主管手動寫入口述筆記（manual_note）＋ 多租戶隔離 ＋ maxLessonsInContext 上限與排序 ＋ 封存
    const oral1 = kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: '急件報價務必保留 10% 風險預備金，不可把毛利打滿',
      goalPattern: '急件報價',
      paramKeys: ['urgent'],
    });
    assert.equal(oral1.kind, 'manual_note');

    // 再塞 3 條額外筆記，總計超過 maxLessonsInContext=3
    kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: '月底關帳前一律檢核發票抬頭',
      paramKeys: ['invoiceTitle'],
    });
    kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: '外幣報價須標註匯率基準日',
      paramKeys: ['currency'],
    });
    const toArchive = kernel.recordLesson({
      actor: TENANT_A_EDITOR,
      guidance: '過期臨時活動規則（稍後封存）',
      paramKeys: ['promo'],
    });

    // 封存後不再出現於現役清單與上下文
    const archived = kernel.archiveLesson(toArchive.lessonId, TENANT_A_EDITOR);
    assert.equal(archived.status, 'archived');

    // 查 tenant-alpha 上下文（帶 urgent 參數）：必受 maxLessonsInContext=3 上限約束，且急件口述筆記排第 1
    const ctxA = await kernel.getAgentContext(TENANT_A_EDITOR, {
      goal: '開立急件報價單',
      params: { urgent: true },
    });
    assert.equal(ctxA.veteranLessons.length, 3);
    assert.equal(ctxA.veteranLessons[0].lessonId, oral1.lessonId);
    assert.ok(ctxA.veteranLessons.every((l) => l.lessonId !== toArchive.lessonId));

    // 多租戶嚴格隔離：tenant-beta 絕對看不到 tenant-alpha 的任何經驗
    const ctxB = await kernel.getAgentContext(TENANT_B_EDITOR, {
      goal: '開立急件報價單',
      params: { urgent: true },
    });
    assert.equal(ctxB.veteranLessons.length, 0);

    // 驗證精簡喚醒輸出格式
    const compact = kernel.exportLessonsCompact(TENANT_A_EDITOR.tenantId);
    assert.ok(compact.includes('# VETERAN_LESSONS domain=quote-governance-demo tenant=tenant-alpha'));
    assert.ok(compact.includes('急件報價務必保留 10% 風險預備金'));
  } finally {
    kernel.close();
    await pack.dispose();
  }
});
