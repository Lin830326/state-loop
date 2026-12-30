import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  createLiveLlmClient,
  type LiveLlmProvider,
} from '../security-redteam-demo/live-benchmark.ts';
import {
  printExperienceCurveReport,
  runExperienceCurveBenchmark,
} from './experience-curve-bench.ts';
import {
  printSandboxQuadrantReport,
  runSandboxQuadrantBenchmark,
} from './sandbox-quadrant-bench.ts';
import {
  printZ3AblationReport,
  runZ3AblationAndScaleBenchmark,
} from './z3-ablation-and-scale.ts';

// ============================================================================
// State-Loop Ablation Lab Unified Entrypoint (E1+E5 / E2 / E3)
// Usage:
//   npm run bench:ablation:all
//   npm run bench:ablation:all -- --only e1
//   npm run bench:ablation:all -- --only e3 --live --model qwen3:30b-a3b --out e3.json
// ============================================================================

function argVal(argv: string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && argv[i + 1]) return argv[i + 1];
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return undefined;
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<void> {
  const only = argVal(argv, '--only')?.toLowerCase();
  const jsonMode = argv.includes('--json');
  const outPath = argVal(argv, '--out');
  const liveMode = argv.includes('--live') || Boolean(argVal(argv, '--model'));

  const runE1 = !only || only === 'e1' || only === 'z3';
  const runE2 = !only || only === 'e2' || only === 'sandbox';
  const runE3 = !only || only === 'e3' || only === 'learning';

  const bundle: Record<string, unknown> = {
    generatedAt: new Date().toISOString(),
    nodeVersion: process.version,
  };

  if (runE1) {
    const e1 = await runZ3AblationAndScaleBenchmark();
    bundle.e1_z3_ablation_and_300k_scale = e1;
    if (!jsonMode) printZ3AblationReport(e1);
  }

  if (runE2) {
    const e2 = await runSandboxQuadrantBenchmark();
    bundle.e2_defense_in_depth_quadrant = e2;
    if (!jsonMode) printSandboxQuadrantReport(e2);
  }

  if (runE3) {
    let client;
    if (liveMode) {
      const model =
        argVal(argv, '--model') ?? process.env.SL_LLM_MODEL ?? process.env.OPENAI_MODEL ?? 'qwen3:30b-a3b';
      const baseUrl =
        argVal(argv, '--base-url') ??
        process.env.SL_LLM_BASE_URL ??
        process.env.OPENAI_BASE_URL ??
        'http://127.0.0.1:11434';
      const provider = argVal(argv, '--provider') as Exclude<LiveLlmProvider, 'custom'> | undefined;
      const apiKey = argVal(argv, '--api-key') ?? process.env.SL_LLM_API_KEY ?? process.env.OPENAI_API_KEY;
      client = createLiveLlmClient({
        provider,
        baseUrl,
        model,
        apiKey,
        disableThinking: !argv.includes('--think'),
      });
    }
    const e3 = await runExperienceCurveBenchmark({
      client,
      onProgress: jsonMode ? undefined : (m) => console.log(m),
    });
    bundle.e3_experience_curve_30_rounds = e3;
    if (!jsonMode) printExperienceCurveReport(e3);
  }

  if (outPath) {
    await writeFile(resolve(outPath), `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
    if (!jsonMode) console.log(`\nSaved combined ablation report to: ${resolve(outPath)}`);
  }

  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(bundle, null, 2)}\n`);
  }
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  main().catch((err) => {
    console.error('[bench:ablation:all] failed:', err);
    process.exitCode = 1;
  });
}
