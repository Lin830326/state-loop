import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import {
  InMemoryStateDriver,
  StateKernel,
  createBatchGroundedValidator,
  shutdownSSIRuntimePool,
} from '../src/index.ts';
import type { BatchGroundedPassSummary, GroundedAuditItem } from '../src/index.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

interface RenderArtifact {
  id: string;
  label: string;
  path: string;
  offsetPx: number;
  note?: string;
}

interface RenderBatchState {
  artifacts: RenderArtifact[];
}

const EDITOR: ActorContext = {
  userId: 'auditor-1',
  tenantId: 'tenant-grounded',
  roles: ['editor'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve'],
  rlsScope: {},
};

function digestText(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

test('PR1-1: empty change batch skips verification (0 composeBatchSheet / inspectBatchSheet calls)', async () => {
  let composeCalls = 0;
  let inspectCalls = 0;
  let passedCallbackCalls = 0;

  const validator = createBatchGroundedValidator<RenderBatchState>({
    validatorName: 'layout_sheet',
    selectItems: ({ before, after }) => {
      const beforeIds = new Set(before.artifacts.map((a) => a.id));
      return after.artifacts
        .filter((a) => !beforeIds.has(a.id))
        .map((a) => ({ itemId: a.id, label: a.label, artifactPath: a.path }));
    },
    composeBatchSheet: async () => {
      composeCalls += 1;
      return { sheetPath: '/tmp/never.png', sheetSha256: digestText('never') };
    },
    inspectBatchSheet: async () => {
      inspectCalls += 1;
      return [];
    },
    onAllBatchesPassed: () => {
      passedCallbackCalls += 1;
    },
  });

  const kernel = new StateKernel<RenderBatchState>({
    driver: new InMemoryStateDriver<RenderBatchState>({
      domain: 'grounded-empty',
      initialState: {
        artifacts: [{ id: 'item-0', label: 'Base Item', path: '/out/item-0.png', offsetPx: 0 }],
      },
    }),
    governanceMode: 'direct_tx',
    validators: [validator],
  });

  try {
    const res = await kernel.fulfill({
      actor: EDITOR,
      goal: 'Update note only without adding artifacts',
      params: { note: 'metadata-only' },
      planner: async () => ({
        transformCode: `(s, p) => ({
          artifacts: s.artifacts.map((a, idx) => idx === 0 ? { ...a, note: String(p.note) } : a)
        })`,
      }),
    });

    assert.equal(res.tx.status, 'committed');
    assert.equal(composeCalls, 0);
    assert.equal(inspectCalls, 0);
    assert.equal(passedCallbackCalls, 0);
    assert.deepEqual(res.tx.validation.issues, []);
  } finally {
    kernel.close();
  }
});

test('PR1-2: 25 items with maxItemsPerSheet=12 split cleanly into 3 batches (12 / 12 / 1)', async () => {
  const batchSizes: number[] = [];
  const inspectedCounts: number[] = [];
  let passSummary: BatchGroundedPassSummary | undefined;

  const validator = createBatchGroundedValidator<RenderBatchState>({
    validatorName: 'contact_grid',
    maxItemsPerSheet: 12,
    selectItems: ({ after }) =>
      after.artifacts.map((a) => ({
        itemId: a.id,
        label: a.label,
        artifactPath: a.path,
      })),
    composeBatchSheet: async (items) => {
      batchSizes.push(items.length);
      const batchIdx = batchSizes.length;
      return {
        sheetPath: `/tmp/sheet-${batchIdx}.png`,
        sheetSha256: digestText(`sheet-${batchIdx}-${items.map((i) => i.itemId).join(',')}`),
      };
    },
    inspectBatchSheet: async ({ items }) => {
      inspectedCounts.push(items.length);
      return items.map((item) => ({
        itemId: item.itemId,
        passed: true,
        severity: 'error' as const,
        code: 'OK',
        message: 'ok',
      }));
    },
    onAllBatchesPassed: (summary) => {
      passSummary = summary;
    },
  });

  const initialArtifacts: RenderArtifact[] = [];
  const nextArtifacts: RenderArtifact[] = Array.from({ length: 25 }, (_, i) => ({
    id: `art-${i + 1}`,
    label: `Artifact ${i + 1}`,
    path: `/out/art-${i + 1}.png`,
    offsetPx: 0,
  }));

  const report = await validator({
    before: { artifacts: initialArtifacts },
    after: { artifacts: nextArtifacts },
    params: {},
    actor: EDITOR,
  });

  assert.equal(report.ok, true);
  assert.deepEqual(batchSizes, [12, 12, 1]);
  assert.deepEqual(inspectedCounts, [12, 12, 1]);
  assert.ok(passSummary);
  assert.equal(passSummary.validatorName, 'contact_grid');
  assert.equal(passSummary.itemCount, 25);
  assert.equal(passSummary.batchCount, 3);
  assert.equal(passSummary.sheetDigests.length, 3);
  assert.equal(passSummary.warningCount, 0);
});

test('PR1-3: error verdict blocks fulfill() commit, triggers Planner self-healing via GROUNDED:..., and distills VeteranLesson', async () => {
  const sheetSha = digestText('sheet-overlap-check-v1');
  const seenFeedbackErrors: string[] = [];

  const validator = createBatchGroundedValidator<RenderBatchState>({
    validatorName: 'visual_contact',
    selectItems: ({ after }) =>
      after.artifacts.map((a) => ({
        itemId: a.id,
        label: a.label,
        artifactPath: a.path,
        metadata: { offsetPx: a.offsetPx },
      })),
    composeBatchSheet: async () => ({
      sheetPath: '/tmp/contact-sheet-01.png',
      sheetSha256: sheetSha,
    }),
    inspectBatchSheet: async ({ items }) =>
      items.map((item) => {
        const offsetPx = Number(item.metadata?.offsetPx ?? 0);
        if (offsetPx > 10) {
          return {
            itemId: item.itemId,
            passed: false,
            severity: 'error' as const,
            code: 'OVERLAP_DRIFT',
            message: `Item ${item.itemId} offset ${offsetPx}px exceeds tolerance`,
          };
        }
        return {
          itemId: item.itemId,
          passed: true,
          severity: 'error' as const,
          code: 'OK',
          message: 'Alignment OK',
        };
      }),
  });

  const kernel = new StateKernel<RenderBatchState>({
    driver: new InMemoryStateDriver<RenderBatchState>({
      domain: 'grounded-self-heal',
      initialState: { artifacts: [] },
    }),
    governanceMode: 'direct_tx',
    validators: [validator],
    autoDistillLessons: true,
  });

  try {
    const res = await kernel.fulfill({
      actor: EDITOR,
      goal: 'Add aligned artifact card',
      params: { id: 'card-1', label: 'Card One' },
      maxAttempts: 3,
      planner: async ({ attempt, previousErrors }) => {
        if (attempt === 1) {
          return {
            transformCode: `(s, p) => ({
              artifacts: [...s.artifacts, { id: String(p.id), label: String(p.label), path: '/out/card-1.png', offsetPx: 24 }]
            })`,
            tokensUsed: 100,
          };
        }
        for (const err of previousErrors) {
          for (const iss of err.issues) {
            seenFeedbackErrors.push(`${iss.code}|${iss.message}`);
          }
        }
        return {
          transformCode: `(s, p) => ({
            artifacts: [...s.artifacts, { id: String(p.id), label: String(p.label), path: '/out/card-1.png', offsetPx: 4 }]
          })`,
          tokensUsed: 90,
        };
      },
    });

    assert.equal(res.tx.status, 'committed');
    assert.equal(res.attempts, 2);
    assert.equal(seenFeedbackErrors.length, 1);
    assert.ok(seenFeedbackErrors[0].startsWith('GROUNDED:visual_contact:OVERLAP_DRIFT|'));
    assert.ok(seenFeedbackErrors[0].includes(`[sheet:${sheetSha.slice(0, 8)}]`));

    assert.ok(res.distilledLesson);
    assert.equal(res.distilledLesson.kind, 'self_heal');
    assert.ok(res.distilledLesson.triggerCodes.includes('GROUNDED:visual_contact:OVERLAP_DRIFT'));
    assert.equal(kernel.listLessons(EDITOR.tenantId).length, 1);
  } finally {
    kernel.close();
  }
});

test('PR1-4: warning-only verdicts allow commit while retaining warnings and sheet trace; all-pass triggers onAllBatchesPassed', async () => {
  const digestA = digestText('sheet-warn-a');
  const digestB = digestText('sheet-warn-b');
  let callIndex = 0;
  let capturedSummary: BatchGroundedPassSummary | undefined;

  const validator = createBatchGroundedValidator<RenderBatchState>({
    validatorName: 'margin_audit',
    maxItemsPerSheet: 2,
    selectItems: ({ after }) =>
      after.artifacts.map((a) => ({
        itemId: a.id,
        label: a.label,
        artifactPath: a.path,
        metadata: { offsetPx: a.offsetPx },
      })),
    composeBatchSheet: async () => {
      callIndex += 1;
      const sha = callIndex === 1 ? digestA : digestB;
      return { sheetPath: `/tmp/warn-sheet-${callIndex}.png`, sheetSha256: sha };
    },
    inspectBatchSheet: async ({ items }) =>
      items.map((item) => {
        const offsetPx = Number(item.metadata?.offsetPx ?? 0);
        if (offsetPx >= 6) {
          return {
            itemId: item.itemId,
            passed: false,
            severity: 'warning' as const,
            code: 'TIGHT_MARGIN',
            message: `Item ${item.itemId} margin slightly tight (${offsetPx}px)`,
          };
        }
        return {
          itemId: item.itemId,
          passed: true,
          severity: 'warning' as const,
          code: 'OK',
          message: 'Margin sufficient',
        };
      }),
    onAllBatchesPassed: (summary) => {
      capturedSummary = summary;
    },
  });

  const kernel = new StateKernel<RenderBatchState>({
    driver: new InMemoryStateDriver<RenderBatchState>({
      domain: 'grounded-warning',
      initialState: { artifacts: [] },
    }),
    governanceMode: 'direct_tx',
    validators: [validator],
  });

  try {
    const res = await kernel.fulfill({
      actor: EDITOR,
      goal: 'Batch generate three output artifacts',
      params: { count: 3 },
      planner: async () => ({
        transformCode: `() => ({
          artifacts: [
            { id: 'a1', label: 'A1', path: '/out/a1.png', offsetPx: 2 },
            { id: 'a2', label: 'A2', path: '/out/a2.png', offsetPx: 7 },
            { id: 'a3', label: 'A3', path: '/out/a3.png', offsetPx: 1 }
          ]
        })`,
      }),
    });

    assert.equal(res.tx.status, 'committed');
    assert.equal(res.tx.validation.ok, true);
    assert.equal(res.tx.validation.issues.length, 1);
    assert.equal(res.tx.validation.issues[0].severity, 'warning');
    assert.equal(res.tx.validation.issues[0].code, 'GROUNDED:margin_audit:TIGHT_MARGIN');
    assert.ok(res.tx.validation.issues[0].message.includes(`[sheet:${digestA.slice(0, 8)}]`));

    assert.ok(capturedSummary);
    assert.equal(capturedSummary.itemCount, 3);
    assert.equal(capturedSummary.batchCount, 2);
    assert.equal(capturedSummary.warningCount, 1);
    assert.deepEqual(capturedSummary.sheetDigests, [digestA, digestB]);
  } finally {
    kernel.close();
  }
});

test('PR1-5: with requireExplicitVerdictPerItem enabled, omitting any item verdict triggers MISSING_VERDICT and blocks commit', async () => {
  const sheetSha = digestText('sheet-missing-check');
  let passedCalled = false;

  const validator = createBatchGroundedValidator<RenderBatchState>({
    validatorName: 'strict_completeness',
    requireExplicitVerdictPerItem: true,
    selectItems: ({ after }): GroundedAuditItem[] =>
      after.artifacts.map((a) => ({ itemId: a.id, label: a.label, artifactPath: a.path })),
    composeBatchSheet: async () => ({
      sheetPath: '/tmp/strict-sheet.png',
      sheetSha256: sheetSha,
    }),
    inspectBatchSheet: async ({ items }) => [
      // Intentionally report only the first item, omitting the second
      {
        itemId: items[0].itemId,
        passed: true,
        severity: 'error',
        code: 'OK',
        message: 'ok',
      },
    ],
    onAllBatchesPassed: () => {
      passedCalled = true;
    },
  });

  const report = await validator({
    before: { artifacts: [] },
    after: {
      artifacts: [
        { id: 'x1', label: 'X1', path: '/out/x1.png', offsetPx: 0 },
        { id: 'x2', label: 'X2', path: '/out/x2.png', offsetPx: 0 },
      ],
    },
    params: {},
    actor: EDITOR,
  });

  assert.equal(report.ok, false);
  assert.equal(passedCalled, false);
  assert.equal(report.issues.length, 1);
  assert.equal(report.issues[0].code, 'GROUNDED:strict_completeness:MISSING_VERDICT');
  assert.equal(report.issues[0].path, 'x2');
  assert.ok(report.issues[0].message.includes(`[sheet:${sheetSha.slice(0, 8)}]`));
});
