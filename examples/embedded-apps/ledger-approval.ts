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
      description: '第一期基礎開挖估驗',
      claimedAmount: 1000000,
      approvedAmount: 1000000,
      retentionAmount: 100000,
      netPayable: 900000,
    },
    {
      itemId: 'EST-02',
      description: '第二期結構體估驗',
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

/** 依掛載的 A-Lang 規格產生請款核銷的確定性校驗器清單 */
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
            message: `請款項目 ${claim.itemId} 違反 A-Lang 實付公式：${err}`,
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
          message: `請款項目 ${claim.itemId} 實付金額 (${claim.netPayable}) 與 A-Lang 計算結果 (${expectedNet}) 不符`,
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
 * 軟體 B：工程估驗請款核銷（內嵌 StateKernel）。
 * - 治理模式：`approval_gate`（財務變動強制先 staged，經主管人工核准才 Commit）
 * - 規則層：由 `ledger_rules.al`（Z3 驗證）把關合約上限、保留款比例與實付不變量
 * - 結晶模式：`suggest`（觀察重複模式產生候選，須人工確認並過回歸測試才固化）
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
        throw new Error(`RLS 拒絕存取：租戶 ${actor.tenantId} 無權讀取專案 ${full.projectId}`);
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
