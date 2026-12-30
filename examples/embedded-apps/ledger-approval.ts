import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AlangRulePack } from '../../src/kernel/alang-pack.ts';
import { StateKernel } from '../../src/kernel/kernel.ts';
import type { StateValidator } from '../../src/kernel/types.ts';
import type { ValidationIssue, ValidationReport } from '../../src/core/types.ts';
import { durableState } from '../shared/durable-state.ts';
import type { DurableStateDriver } from '../shared/durable-state.ts';

export interface ClaimItem {
  itemId: string;
  description: string;
  claimedAmount: number;
  approvedAmount: number;
  retentionAmount: number;
  netPayable: number;
}

export interface LedgerProjectState {
  tenantId: string;
  projectId: string;
  contractLimit: number;
  retentionPct: number;
  claims: ClaimItem[];
}

const SPEC_PATH = resolve(
  fileURLToPath(new URL('./specs/ledger_rules.alang', import.meta.url)),
);

export const DEFAULT_LEDGER_STATE: LedgerProjectState = {
  tenantId: 'tenant-alpha',
  projectId: 'PRJ-2026-A',
  contractLimit: 5000000,
  retentionPct: 10,
  claims: [
    {
      itemId: 'EST-01',
      description: 'Phase 1 foundation excavation valuation',
      claimedAmount: 1000000,
      approvedAmount: 1000000,
      retentionAmount: 100000,
      netPayable: 900000,
    },
    {
      itemId: 'EST-02',
      description: 'Phase 2 structural frame valuation',
      claimedAmount: 1500000,
      approvedAmount: 1500000,
      retentionAmount: 150000,
      netPayable: 1350000,
    },
  ],
};

export interface LedgerApprovalOptions {
  crystallizationThreshold?: number;
  dbPath?: string;
  specPath?: string;
}

/** Build deterministic validators for claim approval from the loaded A-Lang spec. */
export function buildLedgerValidators(
  rulePack: AlangRulePack,
): StateValidator<LedgerProjectState>[] {
  const boundsValidator = rulePack.createRuleValidator<LedgerProjectState>(
    'claim_bounds_rule',
    ({ after }) => {
      const totalClaimed = after.claims.reduce((s, c) => s + c.claimedAmount, 0);
      return {
        contract_limit: after.contractLimit,
        claimed_amount: totalClaimed,
        retention_pct: after.retentionPct,
      };
    },
  );

  const netPayableValidator = ({ after }: { after: LedgerProjectState }): ValidationReport => {
    const issues: ValidationIssue[] = [];
    for (const claim of after.claims) {
      const tr = rulePack.runTransform('compute_net_payable', {
        approved_amount: claim.approvedAmount,
        retention_amount: claim.retentionAmount,
      });
      if (!tr.ok) {
        for (const err of tr.errors) {
          issues.push({
            code: `ALANG:compute_net_payable:${err}`,
            message: `Claim item ${claim.itemId} violates A-Lang net payable formula: ${err}`,
            severity: 'error',
            path: claim.itemId,
          });
        }
        continue;
      }
      const expectedNet = Number(tr.value.net_payable);
      if (claim.netPayable !== expectedNet) {
        issues.push({
          code: 'LEDGER_NET_PAYABLE_MISMATCH',
          message: `Claim item ${claim.itemId} net payable (${claim.netPayable}) does not match A-Lang result (${expectedNet})`,
          severity: 'error',
          path: claim.itemId,
        });
      }
    }
    return { ok: issues.length === 0, issues };
  };

  return [boundsValidator, netPayableValidator];
}

/**
 * App B: Construction Valuation & Claim Approval (embedded StateKernel).
 * - Governance mode: `approval_gate` (financial changes are staged and require human approval before commit)
 * - Rules layer: `ledger_rules.alang` (Z3-verified) enforces contract limits, retention ratio, and net-payable invariants
 * - Crystallization mode: `suggest` (observes repeated patterns into candidates; requires human confirmation and regression pass)
 */
export async function createLedgerApprovalKernel(
  initialState: LedgerProjectState = DEFAULT_LEDGER_STATE,
  optionsOrThreshold: number | LedgerApprovalOptions = 3,
): Promise<{
  kernel: StateKernel<LedgerProjectState>;
  driver: DurableStateDriver<LedgerProjectState>;
  rulePack: AlangRulePack;
  dispose: () => Promise<void>;
}> {
  const opts: LedgerApprovalOptions =
    typeof optionsOrThreshold === 'number'
      ? { crystallizationThreshold: optionsOrThreshold }
      : optionsOrThreshold;
  const rulePack = await AlangRulePack.compileFromFile(opts.specPath ?? SPEC_PATH);
  const { driver, store } = durableState<LedgerProjectState>({
    domain: 'ledger-approval',
    initialState,
    scopeFilter: (full, actor) => {
      if (full.tenantId !== actor.tenantId) {
        throw new Error(`RLS access denied: tenant ${actor.tenantId} cannot read project ${full.projectId}`);
      }
      return full;
    },
  }, opts.dbPath);

  let kernel: StateKernel<LedgerProjectState>;
  try {
    kernel = new StateKernel<LedgerProjectState>({
      driver,
      store,
      governanceMode: 'approval_gate',
      rulePacks: [rulePack],
      validators: buildLedgerValidators(rulePack),
      crystallizationMode: 'suggest',
      crystallizationThreshold: opts.crystallizationThreshold ?? 3,
    });
  } catch (err) {
    await rulePack.dispose();
    throw err;
  }

  return {
    kernel,
    driver,
    rulePack,
    dispose: async () => {
      kernel.close();
      await rulePack.dispose();
    },
  };
}
