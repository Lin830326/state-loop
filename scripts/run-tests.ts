// 測試清單由目錄自動產生，避免手寫檔名遺漏。
// 用法：node scripts/run-tests.ts [--node-only] [--list] [其他 node --test 參數]
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** 需要本機 alang（與 z3）才能通過的測試檔；test:node 略過它們 */
export const NEEDS_ALANG: readonly string[] = [
  'tests/aesa_v3_closed_loop.test.ts',
  'tests/aesa_v3_kernel_e2e.test.ts',
  'tests/alang-pack-world.test.ts',
  'tests/alang-relay-sandbox.test.ts',
  'tests/apprenticeship_loop.test.ts',
  'tests/blind-wind-tunnel.test.ts',
  'tests/cross_boundary_hardening_regression.test.ts',
  'tests/kernel_evolution.test.ts',
  'tests/kernel_maturation.test.ts',
  'tests/kernel_omega_v2.test.ts',
  'tests/kernel_production.test.ts',
  'tests/kernel_remote_driver.test.ts',
  'tests/lesson_distillation.test.ts',
  'tests/mcp_server.test.ts',
  'tests/pilot_aesthetic_frontend.test.ts',
  'tests/pilot_kigumi_tower.test.ts',
  'tests/pilot_market_pulse.test.ts',
  'tests/pilot_site_change_order.test.ts',
  'tests/pilot_v4_grounded_pipeline.test.ts',
  'tests/redteam-v1-v11-regression.test.ts',
  'tests/sandbox.test.ts',
  'tests/security_hardening_regression.test.ts',
  'tests/security_redteam_demo.test.ts',
  'tests/veteran_lessons.test.ts',
];

export function selectTests(
  root: string,
  nodeOnly: boolean,
  needsAlang: readonly string[] = NEEDS_ALANG,
): string[] {
  const missing = needsAlang.filter((file) => !existsSync(join(root, file)));
  if (missing.length > 0) {
    throw new Error(`NEEDS_ALANG 列出的測試檔不存在，請更新清單：${missing.join(', ')}`);
  }
  return ['generated', 'tests']
    .flatMap((dir) =>
      readdirSync(join(root, dir))
        .filter((name) => name.endsWith('.test.ts'))
        .sort()
        .map((name) => `${dir}/${name}`),
    )
    .filter((file) => !nodeOnly || !needsAlang.includes(file));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const args = process.argv.slice(2);
  const files = selectTests(root, args.includes('--node-only'));
  if (args.includes('--list')) {
    console.log(files.join('\n'));
  } else {
    const passThrough = args.filter((arg) => arg !== '--node-only');
    const result = spawnSync(process.execPath, ['--test', ...passThrough, ...files], {
      cwd: root,
      stdio: 'inherit',
    });
    process.exit(result.status ?? 1);
  }
}
