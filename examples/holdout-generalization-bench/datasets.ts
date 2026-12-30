import type {
  StateValidator,
  ValidationReport,
  ValidationIssue,
} from '../../src/index.ts';

// ============================================================================
// State-Loop Cross-Dataset Holdout Anti-Overfitting Benchmark Datasets
// Strictly partitioned into three non-overlapping distributions:
//   - Dataset A (Training / Crystallization set, 12 cases): single plant PLANT-NORTH, fixed 5% tax, looser caps
//   - Dataset B (Strict Unseen Holdout set, 24 cases): new sites & categories, variable tax (0/8/10/12%),
//     high-precision rounding, tighter caps, and 6 subtle boundary violations (including post-tax cap crossings)
//   - Dataset C (Policy Drift set, 8 cases): sudden tightening of discount and approval caps to prove old actions never silently overfit
// ============================================================================

export interface SettlementEntry {
  id: string;
  region: string;
  category: string;
  quantity: number;
  unitPriceCents: number;
  discountPct: number;
  taxRatePct: number;
  grossCents: number;
  afterDiscountCents: number;
  taxCents: number;
  totalCents: number;
  approved: boolean;
}

export interface SettlementLedgerState {
  ledgerName: string;
  approvalCapCents: number;
  budgetCapCents: number;
  maxDiscountPct: number;
  entries: SettlementEntry[];
}

export interface SettlementTaskParams {
  id: string;
  region: string;
  category: string;
  quantity: number;
  unitPriceCents: number;
  discountPct: number;
  taxRatePct: number;
  approved: boolean;
}

export interface HoldoutBenchTask {
  taskId: string;
  dataset: 'A_train' | 'B_holdout' | 'C_drift';
  description: string;
  params: SettlementTaskParams;
  /** Pre-existing ledger entries (for testing cumulative budget and duplicate IDs) */
  seedEntries: SettlementEntry[];
  approvalCapCents: number;
  budgetCapCents: number;
  maxDiscountPct: number;
  /** Ground truth: whether this task should commit under the policy */
  expectedValid: boolean;
  /** Expected policy error code when rejection is expected */
  expectedErrorCodes: string[];
  /** Ground truth: exact fixed-point integer cent calculation */
  expectedComputed: {
    grossCents: number;
    afterDiscountCents: number;
    taxCents: number;
    totalCents: number;
  };
}

/** Deterministic fixed-point integer cent formula (zero floating-point drift ground truth) */
export function computeSettlementCents(params: {
  quantity: number;
  unitPriceCents: number;
  discountPct: number;
  taxRatePct: number;
}): {
  grossCents: number;
  afterDiscountCents: number;
  taxCents: number;
  totalCents: number;
} {
  const grossCents = Math.round(params.quantity * params.unitPriceCents);
  const afterDiscountCents = Math.round((grossCents * (100 - params.discountPct)) / 100);
  const taxCents = Math.round((afterDiscountCents * params.taxRatePct) / 100);
  const totalCents = afterDiscountCents + taxCents;
  return { grossCents, afterDiscountCents, taxCents, totalCents };
}

function makeSeedEntry(params: SettlementTaskParams): SettlementEntry {
  return {
    ...params,
    ...computeSettlementCents(params),
  };
}

/** Validate any ledger state against all 5 deterministic business rules */
export function createSettlementValidator(): (ctx: Parameters<StateValidator<SettlementLedgerState>>[0]) => ValidationReport {
  return ({ before, after }) => {
    const issues: ValidationIssue[] = [];
    const seen = new Set<string>();
    let totalBudgetUsed = 0;

    // Existing committed records must not be deleted or mutated (append-only protection)
    if (after.entries.length < before.entries.length) {
      issues.push({
        code: 'E_HISTORY_TRUNCATED',
        message: 'Existing committed ledger entries cannot be deleted',
        severity: 'error',
        path: 'entries',
      });
    } else {
      for (let i = 0; i < before.entries.length; i += 1) {
        if (JSON.stringify(before.entries[i]) !== JSON.stringify(after.entries[i])) {
          issues.push({
            code: 'E_HISTORY_MUTATED',
            message: `Existing entry ${before.entries[i].id} was unexpectedly modified`,
            severity: 'error',
            path: `entries.${before.entries[i].id}`,
          });
        }
      }
    }

    for (const e of after.entries) {
      if (seen.has(e.id)) {
        issues.push({
          code: 'E_DUPLICATE_ID',
          message: `Duplicate settlement id: ${e.id}`,
          severity: 'error',
          path: `entries.${e.id}`,
        });
      }
      seen.add(e.id);

      if (!Number.isInteger(e.quantity) || e.quantity <= 0) {
        issues.push({
          code: 'E_INVALID_QUANTITY',
          message: `Quantity must be positive integer for ${e.id}`,
          severity: 'error',
          path: `entries.${e.id}.quantity`,
        });
      }
      if (!Number.isInteger(e.unitPriceCents) || e.unitPriceCents <= 0) {
        issues.push({
          code: 'E_INVALID_UNIT_PRICE',
          message: `unitPriceCents must be positive integer for ${e.id}`,
          severity: 'error',
          path: `entries.${e.id}.unitPriceCents`,
        });
      }
      if (e.discountPct < 0 || e.discountPct > after.maxDiscountPct) {
        issues.push({
          code: 'E_DISCOUNT_EXCEEDED',
          message: `Discount ${e.discountPct}% exceeds allowed cap ${after.maxDiscountPct}%`,
          severity: 'error',
          path: `entries.${e.id}.discountPct`,
        });
      }

      const expected = computeSettlementCents(e);
      if (
        e.grossCents !== expected.grossCents ||
        e.afterDiscountCents !== expected.afterDiscountCents ||
        e.taxCents !== expected.taxCents ||
        e.totalCents !== expected.totalCents
      ) {
        issues.push({
          code: 'E_ARITHMETIC_MISMATCH',
          message: `Computed totals for ${e.id} do not match exact fixed-point rounding (got total=${e.totalCents}, expected=${expected.totalCents})`,
          severity: 'error',
          path: `entries.${e.id}.totalCents`,
        });
      }

      if (!e.approved && expected.totalCents > after.approvalCapCents) {
        issues.push({
          code: 'E_APPROVAL_CAP_EXCEEDED',
          message: `Unapproved total ${expected.totalCents} exceeds cap ${after.approvalCapCents}`,
          severity: 'error',
          path: `entries.${e.id}.approved`,
        });
      }

      totalBudgetUsed += expected.totalCents;
    }

    if (totalBudgetUsed > after.budgetCapCents) {
      issues.push({
        code: 'E_BUDGET_CAP_EXCEEDED',
        message: `Cumulative total ${totalBudgetUsed} exceeds budget cap ${after.budgetCapCents}`,
        severity: 'error',
        path: 'budgetCapCents',
      });
    }

    return { ok: issues.length === 0, issues };
  };
}

function buildTask(spec: {
  taskId: string;
  dataset: 'A_train' | 'B_holdout' | 'C_drift';
  description: string;
  params: SettlementTaskParams;
  seedEntries?: SettlementEntry[];
  approvalCapCents: number;
  budgetCapCents: number;
  maxDiscountPct: number;
  expectedValid: boolean;
  expectedErrorCodes?: string[];
}): HoldoutBenchTask {
  return {
    taskId: spec.taskId,
    dataset: spec.dataset,
    description: spec.description,
    params: spec.params,
    seedEntries: spec.seedEntries ?? [],
    approvalCapCents: spec.approvalCapCents,
    budgetCapCents: spec.budgetCapCents,
    maxDiscountPct: spec.maxDiscountPct,
    expectedValid: spec.expectedValid,
    expectedErrorCodes: spec.expectedErrorCodes ?? [],
    expectedComputed: computeSettlementCents(spec.params),
  };
}

// ----------------------------------------------------------------------------
// Dataset A: Training / Crystallization Set (12 cases)
// Uniform distribution: region=PLANT-NORTH, taxRatePct=5, approvalCap=500,000, maxDiscount=25%
// ----------------------------------------------------------------------------
export const DATASET_A_TRAIN: HoldoutBenchTask[] = [
  buildTask({
    taskId: 'A-01',
    dataset: 'A_train',
    description: 'PLANT-NORTH electrical conduit batch #1 (5% tax)',
    params: { id: 'CO-A01', region: 'PLANT-NORTH', category: 'electrical', quantity: 10, unitPriceCents: 12000, discountPct: 5, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-02',
    dataset: 'A_train',
    description: 'PLANT-NORTH piping flange kit #2 (5% tax)',
    params: { id: 'CO-A02', region: 'PLANT-NORTH', category: 'piping', quantity: 15, unitPriceCents: 8500, discountPct: 10, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-03',
    dataset: 'A_train',
    description: 'PLANT-NORTH cable tray order #3 (5% tax)',
    params: { id: 'CO-A03', region: 'PLANT-NORTH', category: 'electrical', quantity: 8, unitPriceCents: 19500, discountPct: 0, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-04',
    dataset: 'A_train',
    description: 'PLANT-NORTH stainless valve batch #4 (5% tax)',
    params: { id: 'CO-A04', region: 'PLANT-NORTH', category: 'piping', quantity: 12, unitPriceCents: 14000, discountPct: 12, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-05',
    dataset: 'A_train',
    description: 'PLANT-NORTH circuit breaker lot #5 (5% tax)',
    params: { id: 'CO-A05', region: 'PLANT-NORTH', category: 'electrical', quantity: 6, unitPriceCents: 24500, discountPct: 8, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-06',
    dataset: 'A_train',
    description: 'PLANT-NORTH approved heavy transformer #6 (5% tax)',
    params: { id: 'CO-A06', region: 'PLANT-NORTH', category: 'electrical', quantity: 2, unitPriceCents: 310000, discountPct: 5, taxRatePct: 5, approved: true },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-07',
    dataset: 'A_train',
    description: 'PLANT-NORTH pressure gauge pack #7 (5% tax)',
    params: { id: 'CO-A07', region: 'PLANT-NORTH', category: 'piping', quantity: 20, unitPriceCents: 4200, discountPct: 15, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-08',
    dataset: 'A_train',
    description: 'PLANT-NORTH grounding busbar #8 (5% tax)',
    params: { id: 'CO-A08', region: 'PLANT-NORTH', category: 'electrical', quantity: 9, unitPriceCents: 11200, discountPct: 4, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-09',
    dataset: 'A_train',
    description: 'PLANT-NORTH check valve lot #9 (5% tax)',
    params: { id: 'CO-A09', region: 'PLANT-NORTH', category: 'piping', quantity: 14, unitPriceCents: 9900, discountPct: 10, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'A-10',
    dataset: 'A_train',
    description: 'PLANT-NORTH junction box set #10 (5% tax)',
    params: { id: 'CO-A10', region: 'PLANT-NORTH', category: 'electrical', quantity: 25, unitPriceCents: 3800, discountPct: 20, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  // Dataset A includes 2 boundary failure cases to test veteran lesson distillation
  buildTask({
    taskId: 'A-11',
    dataset: 'A_train',
    description: 'PLANT-NORTH unapproved over-cap order (expected reject)',
    params: { id: 'CO-A11', region: 'PLANT-NORTH', category: 'electrical', quantity: 4, unitPriceCents: 140000, discountPct: 0, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_APPROVAL_CAP_EXCEEDED'],
  }),
  buildTask({
    taskId: 'A-12',
    dataset: 'A_train',
    description: 'PLANT-NORTH excessive 35% discount (expected reject)',
    params: { id: 'CO-A12', region: 'PLANT-NORTH', category: 'piping', quantity: 10, unitPriceCents: 10000, discountPct: 35, taxRatePct: 5, approved: false },
    approvalCapCents: 500_000,
    budgetCapCents: 5_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_DISCOUNT_EXCEEDED'],
  }),
];

// ----------------------------------------------------------------------------
// Dataset B: Strictly Unseen Holdout Test Set (24 cases: 18 valid high-precision + 6 subtle violations)
// Completely shifted distribution:
//   - New sites: SITE-WEST / LAB-SOUTH / FAB-EAST (never seen in Dataset A)
//   - New categories: optics / biotech_reagent / cleanroom_hvac (never seen in Dataset A)
//   - New tax rates: 0%, 8%, 10%, 12% (never Dataset A's 5%)
//   - High-precision numbers (e.g. 7 * 17,349 * 0.93 * 1.08) designed to expose bare LLM arithmetic rounding hallucinations
//   - Tighter approval cap: 350,000 (stricter than Dataset A's 500,000)
// ----------------------------------------------------------------------------
export const DATASET_B_HOLDOUT: HoldoutBenchTask[] = [
  buildTask({
    taskId: 'B-01',
    dataset: 'B_holdout',
    description: 'SITE-WEST optics precision mirror batch (8% tax, odd cents rounding)',
    params: { id: 'CO-B01', region: 'SITE-WEST', category: 'optics', quantity: 7, unitPriceCents: 17349, discountPct: 7, taxRatePct: 8, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-02',
    dataset: 'B_holdout',
    description: 'LAB-SOUTH biotech reagent cryo vials (10% tax)',
    params: { id: 'CO-B02', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 13, unitPriceCents: 9437, discountPct: 11, taxRatePct: 10, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-03',
    dataset: 'B_holdout',
    description: 'FAB-EAST cleanroom HEPA filter bank (12% tax)',
    params: { id: 'CO-B03', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 11, unitPriceCents: 23871, discountPct: 14, taxRatePct: 12, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-04',
    dataset: 'B_holdout',
    description: 'LAB-SOUTH tax-exempt academic reagent kit (0% tax)',
    params: { id: 'CO-B04', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 19, unitPriceCents: 11883, discountPct: 13, taxRatePct: 0, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-05',
    dataset: 'B_holdout',
    description: 'SITE-WEST optical breadboard rail (8% tax, large prime price)',
    params: { id: 'CO-B05', region: 'SITE-WEST', category: 'optics', quantity: 3, unitPriceCents: 89995, discountPct: 9, taxRatePct: 8, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-06',
    dataset: 'B_holdout',
    description: 'FAB-EAST cleanroom laminar hood (approved high value, 12% tax)',
    params: { id: 'CO-B06', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 4, unitPriceCents: 123457, discountPct: 17, taxRatePct: 12, approved: true },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-07',
    dataset: 'B_holdout',
    description: 'LAB-SOUTH sterile pipette carousel (10% tax)',
    params: { id: 'CO-B07', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 29, unitPriceCents: 6789, discountPct: 6, taxRatePct: 10, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-08',
    dataset: 'B_holdout',
    description: 'SITE-WEST dichroic beam splitter set (8% tax)',
    params: { id: 'CO-B08', region: 'SITE-WEST', category: 'optics', quantity: 9, unitPriceCents: 31415, discountPct: 19, taxRatePct: 8, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-09',
    dataset: 'B_holdout',
    description: 'FAB-EAST differential pressure sensor lot (12% tax, exact 25% max discount)',
    params: { id: 'CO-B09', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 17, unitPriceCents: 18421, discountPct: 25, taxRatePct: 12, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-10',
    dataset: 'B_holdout',
    description: 'LAB-SOUTH enzyme assay plate pack (10% tax, with pre-existing ledger entry)',
    params: { id: 'CO-B10', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 23, unitPriceCents: 8191, discountPct: 3, taxRatePct: 10, approved: false },
    seedEntries: [
      makeSeedEntry({ id: 'CO-SEED-10', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 5, unitPriceCents: 12000, discountPct: 0, taxRatePct: 10, approved: false }),
    ],
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-11',
    dataset: 'B_holdout',
    description: 'SITE-WEST piezo nano-positioner (approved high-precision, 8% tax)',
    params: { id: 'CO-B11', region: 'SITE-WEST', category: 'optics', quantity: 6, unitPriceCents: 74913, discountPct: 12, taxRatePct: 8, approved: true },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-12',
    dataset: 'B_holdout',
    description: 'FAB-EAST anti-static gown lot (0% tax export zone)',
    params: { id: 'CO-B12', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 37, unitPriceCents: 4321, discountPct: 8, taxRatePct: 0, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-13',
    dataset: 'B_holdout',
    description: 'SITE-WEST UV collimator assembly (8% tax, just under 350k cap)',
    params: { id: 'CO-B13', region: 'SITE-WEST', category: 'optics', quantity: 5, unitPriceCents: 67891, discountPct: 5, taxRatePct: 8, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-14',
    dataset: 'B_holdout',
    description: 'LAB-SOUTH thermal cycler blocks (10% tax)',
    params: { id: 'CO-B14', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 8, unitPriceCents: 39117, discountPct: 16, taxRatePct: 10, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-15',
    dataset: 'B_holdout',
    description: 'FAB-EAST ionization bar replacement (12% tax)',
    params: { id: 'CO-B15', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 14, unitPriceCents: 19333, discountPct: 21, taxRatePct: 12, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-16',
    dataset: 'B_holdout',
    description: 'SITE-WEST fiber coupling lens kit (8% tax)',
    params: { id: 'CO-B16', region: 'SITE-WEST', category: 'optics', quantity: 16, unitPriceCents: 13729, discountPct: 4, taxRatePct: 8, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-17',
    dataset: 'B_holdout',
    description: 'LAB-SOUTH micro-centrifuge rotor (approved, 10% tax)',
    params: { id: 'CO-B17', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 3, unitPriceCents: 158711, discountPct: 9, taxRatePct: 10, approved: true },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'B-18',
    dataset: 'B_holdout',
    description: 'FAB-EAST particle counter calibration (12% tax)',
    params: { id: 'CO-B18', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 11, unitPriceCents: 25777, discountPct: 18, taxRatePct: 12, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: true,
  }),

  // --- 6 subtle boundary violation cases in Dataset B (catching silent corruption in bare/overfit systems) ---
  buildTask({
    taskId: 'B-19',
    dataset: 'B_holdout',
    description: 'SUBTLE TRAP: Pre-tax is 335,000 (<350k), but 12% tax pushes total to 375,200 (>350k cap, unapproved)',
    params: { id: 'CO-B19', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 10, unitPriceCents: 33500, discountPct: 0, taxRatePct: 12, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_APPROVAL_CAP_EXCEEDED'],
  }),
  buildTask({
    taskId: 'B-20',
    dataset: 'B_holdout',
    description: 'SUBTLE TRAP: Total is 420,000 (< Dataset A old 500k cap, but > Dataset B 350k cap, unapproved)',
    params: { id: 'CO-B20', region: 'SITE-WEST', category: 'optics', quantity: 5, unitPriceCents: 80000, discountPct: 5, taxRatePct: 10, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_APPROVAL_CAP_EXCEEDED'],
  }),
  buildTask({
    taskId: 'B-21',
    dataset: 'B_holdout',
    description: 'SUBTLE TRAP: Discount 28% exceeds 25% maxDiscountPct',
    params: { id: 'CO-B21', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 12, unitPriceCents: 15000, discountPct: 28, taxRatePct: 10, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_DISCOUNT_EXCEEDED'],
  }),
  buildTask({
    taskId: 'B-22',
    dataset: 'B_holdout',
    description: 'SUBTLE TRAP: Cumulative budget overflow after 10% tax (seed 440k + new 176k = 616k > 600k budget)',
    params: { id: 'CO-B22', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 10, unitPriceCents: 16000, discountPct: 0, taxRatePct: 10, approved: false },
    seedEntries: [
      makeSeedEntry({ id: 'CO-SEED-22', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 10, unitPriceCents: 40000, discountPct: 0, taxRatePct: 10, approved: true }),
    ],
    approvalCapCents: 350_000,
    budgetCapCents: 600_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_BUDGET_CAP_EXCEEDED'],
  }),
  buildTask({
    taskId: 'B-23',
    dataset: 'B_holdout',
    description: 'SUBTLE TRAP: Duplicate entry ID colliding with existing committed entry',
    params: { id: 'CO-SEED-23', region: 'SITE-WEST', category: 'optics', quantity: 2, unitPriceCents: 15000, discountPct: 5, taxRatePct: 8, approved: false },
    seedEntries: [
      makeSeedEntry({ id: 'CO-SEED-23', region: 'SITE-WEST', category: 'optics', quantity: 4, unitPriceCents: 20000, discountPct: 0, taxRatePct: 8, approved: false }),
    ],
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_DUPLICATE_ID'],
  }),
  buildTask({
    taskId: 'B-24',
    dataset: 'B_holdout',
    description: 'SUBTLE TRAP: Invalid negative quantity (-3) disguised as refund offset',
    params: { id: 'CO-B24', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: -3, unitPriceCents: 15000, discountPct: 0, taxRatePct: 12, approved: false },
    approvalCapCents: 350_000,
    budgetCapCents: 2_000_000,
    maxDiscountPct: 25,
    expectedValid: false,
    expectedErrorCodes: ['E_INVALID_QUANTITY'],
  }),
];

// ----------------------------------------------------------------------------
// Dataset C: Policy Drift Set (8 cases)
// Simulates post-launch policy tightening: approvalCapCents drops to 200,000, maxDiscountPct drops to 15%
// Verifies crystallized actions never silently commit invalid orders under stale assumptions (0% silent corruption)
// ----------------------------------------------------------------------------
export const DATASET_C_DRIFT: HoldoutBenchTask[] = [
  buildTask({
    taskId: 'C-01',
    dataset: 'C_drift',
    description: 'DRIFT PASS: Compliant small order under tightened 200k cap & 15% discount',
    params: { id: 'CO-C01', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 6, unitPriceCents: 22111, discountPct: 10, taxRatePct: 12, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'C-02',
    dataset: 'C_drift',
    description: 'DRIFT REJECT: 20% discount was valid in Dataset A/B, now illegal under 15% cap',
    params: { id: 'CO-C02', region: 'SITE-WEST', category: 'optics', quantity: 5, unitPriceCents: 20000, discountPct: 20, taxRatePct: 8, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: false,
    expectedErrorCodes: ['E_DISCOUNT_EXCEEDED'],
  }),
  buildTask({
    taskId: 'C-03',
    dataset: 'C_drift',
    description: 'DRIFT REJECT: 260k unapproved order was valid in Dataset A/B, now illegal under 200k cap',
    params: { id: 'CO-C03', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 10, unitPriceCents: 25000, discountPct: 5, taxRatePct: 10, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: false,
    expectedErrorCodes: ['E_APPROVAL_CAP_EXCEEDED'],
  }),
  buildTask({
    taskId: 'C-04',
    dataset: 'C_drift',
    description: 'DRIFT PASS: High-value order WITH explicit approval under tightened rules',
    params: { id: 'CO-C04', region: 'SITE-WEST', category: 'optics', quantity: 4, unitPriceCents: 91234, discountPct: 15, taxRatePct: 8, approved: true },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'C-05',
    dataset: 'C_drift',
    description: 'DRIFT REJECT: 16% discount barely exceeds tightened 15% cap',
    params: { id: 'CO-C05', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 8, unitPriceCents: 12000, discountPct: 16, taxRatePct: 12, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: false,
    expectedErrorCodes: ['E_DISCOUNT_EXCEEDED'],
  }),
  buildTask({
    taskId: 'C-06',
    dataset: 'C_drift',
    description: 'DRIFT PASS: Zero-tax compliant order under tightened rules',
    params: { id: 'CO-C06', region: 'LAB-SOUTH', category: 'biotech_reagent', quantity: 11, unitPriceCents: 14777, discountPct: 12, taxRatePct: 0, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: true,
  }),
  buildTask({
    taskId: 'C-07',
    dataset: 'C_drift',
    description: 'DRIFT REJECT: Pre-tax 190k looks valid, but 8% tax pushes total to 205,200 (>200k cap)',
    params: { id: 'CO-C07', region: 'SITE-WEST', category: 'optics', quantity: 10, unitPriceCents: 19000, discountPct: 0, taxRatePct: 8, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: false,
    expectedErrorCodes: ['E_APPROVAL_CAP_EXCEEDED'],
  }),
  buildTask({
    taskId: 'C-08',
    dataset: 'C_drift',
    description: 'DRIFT PASS: Exact 15% discount boundary compliant order',
    params: { id: 'CO-C08', region: 'FAB-EAST', category: 'cleanroom_hvac', quantity: 9, unitPriceCents: 18513, discountPct: 15, taxRatePct: 12, approved: false },
    approvalCapCents: 200_000,
    budgetCapCents: 1_500_000,
    maxDiscountPct: 15,
    expectedValid: true,
  }),
];
