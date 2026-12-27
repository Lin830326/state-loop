// 測試清單由目錄自動產生，避免手寫檔名遺漏。
// 用法：node scripts/run-tests.ts [--node-only] [--list] [其他 node --test 參數]
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** 需要本機 alang（與 z3）才能通過的測試檔；test:node 略過它們 */
export const NEEDS_ALANG: readonly string[] = [
  'tests/aesa_v3_closed_loop.test.ts',
  'tests/aesa_v3_kernel_e2e.test.ts',
  'tests/alang-compat-binary.test.ts',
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
  'tests/rule_approval.test.ts',
  'tests/sandbox.test.ts',
  'tests/security_hardening_regression.test.ts',
  'tests/security_redteam_demo.test.ts',
  'tests/spec_snapshot_compare.test.ts',
  'tests/veteran_lessons.test.ts',
];

/**
 * --node-only 時把裝有 alang 的目錄移出 PATH：沒有 alang 的 CI 工作跑的就是這組，
 * 誤把需要 alang 的測試留在清單外，本機也會立刻失敗（spawn alang ENOENT）。
 */
export function envWithoutAlang(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const out = { ...env };
  for (const key of Object.keys(out)) {
    if (key.toUpperCase() !== 'PATH') continue;
    out[key] = (out[key] ?? '')
      .split(delimiter)
      .filter((dir) => !['alang', 'alang.exe'].some((name) => existsSync(join(dir, name))))
      .join(delimiter);
  }
  return out;
}

/** 每個測試檔都會再開沙箱執行緒與子行程：核心多的機器用 node 預設的並行數，會把沙箱 1 秒的時限擠爆 */
export function concurrencyArgs(args: readonly string[], cpus: number = availableParallelism()): string[] {
  if (args.some((arg) => arg.startsWith('--test-concurrency'))) return [];
  return [`--test-concurrency=${Math.max(1, Math.min(4, cpus - 1))}`];
}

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
    const result = spawnSync(process.execPath, ['--test', ...concurrencyArgs(passThrough), ...passThrough, ...files], {
      cwd: root,
      stdio: 'inherit',
      env: args.includes('--node-only') ? envWithoutAlang(process.env) : process.env,
    });
    process.exit(result.status ?? 1);
  }
}
