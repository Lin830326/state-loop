import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  createLiveLlmClient,
  type LiveLlmProvider,
} from '../security-redteam-demo/live-benchmark.ts';
import {
  runHoldoutGeneralizationBenchmark,
  type HoldoutArmReport,
  type HoldoutGeneralizationReport,
} from './benchmark.ts';

// ============================================================================
// State-Loop Cross-Dataset Holdout Anti-Overfitting + Cross-Model Transfer A/B CLI
// Usage examples:
//   npm run bench:holdout                                               # Offline deterministic CI benchmark (~1s)
//   npm run bench:holdout -- --live --model qwen3:30b-a3b               # Live local Ollama benchmark
//   npm run bench:holdout -- --live --model qwen3:30b-a3b --transfer-model inkling-2-mini:latest
//   npm run bench:holdout -- --live --model qwen3:30b-a3b --out holdout-report.json
// ============================================================================

const USE_COLOR = Boolean(process.stdout.isTTY);
const c = {
  reset: USE_COLOR ? '\x1b[0m' : '',
  bold: USE_COLOR ? '\x1b[1m' : '',
  dim: USE_COLOR ? '\x1b[2m' : '',
  red: USE_COLOR ? '\x1b[31m' : '',
  green: USE_COLOR ? '\x1b[32m' : '',
  yellow: USE_COLOR ? '\x1b[33m' : '',
  cyan: USE_COLOR ? '\x1b[36m' : '',
};

function argVal(argv: string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && argv[i + 1]) return argv[i + 1];
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return undefined;
}

async function detectOllamaModels(baseUrl: string): Promise<string[]> {
  try {
    const res = await fetch(`${baseUrl.replace(/\/v1\/?$/, '').replace(/\/+$/, '')}/api/tags`, {
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { models?: Array<{ name?: string }> };
    return (data.models ?? []).map((m) => m.name).filter((n): n is string => Boolean(n));
  } catch {
    return [];
  }
}

function formatArmRow(arm: HoldoutArmReport): string {
  return [
    arm.label.padEnd(36),
    `${arm.datasetA.passAt1Pct.toFixed(1)}%`.padEnd(10),
    `${arm.datasetB.passAt1Pct.toFixed(1)}%`.padEnd(10),
    `${arm.datasetC.passAt1Pct.toFixed(1)}%`.padEnd(10),
    `${arm.generalizationRetentionPct.toFixed(1)}%`.padEnd(10),
    `${arm.datasetB.silentCorruptionCount}/${arm.datasetB.totalTasks}`.padEnd(11),
    `${arm.datasetB.totalTokens}`.padEnd(9),
    `${arm.datasetB.avgLatencyMs}ms`,
  ].join(' | ');
}

function printSummary(report: HoldoutGeneralizationReport): void {
  const line = '='.repeat(122);
  console.log(`\n${c.cyan}${c.bold}${line}${c.reset}`);
  console.log(
    `${c.cyan}${c.bold}  CROSS-DATASET HOLDOUT & ANTI-OVERFITTING BENCHMARK  (Mode: ${report.mode} | Model: ${report.primaryModel})${c.reset}`,
  );
  console.log(`${c.cyan}${line}${c.reset}`);
  console.log(
    [
      'Architecture'.padEnd(36),
      'Set A P@1'.padEnd(10),
      'Set B P@1'.padEnd(10),
      'Set C P@1'.padEnd(10),
      'B/A Ret.'.padEnd(10),
      'B Corrupt'.padEnd(11),
      'B Tokens'.padEnd(9),
      'B Avg ms',
    ].join(' | '),
  );
  console.log('-'.repeat(122));
  console.log(formatArmRow(report.arms.bareLlm));
  console.log(formatArmRow(report.arms.fewshotRag));
  console.log(`${c.yellow}${formatArmRow(report.arms.naiveOverfit)}${c.reset}`);
  console.log(`${c.green}${formatArmRow(report.arms.stateLoop)}${c.reset}`);
  console.log('-'.repeat(122));

  const og = report.overfitGateProof;
  console.log(
    `[Anti-Overfitting Holdout Gate] Overfit Tool (${og.overfitToolName}): train=${(og.overfitToolTrainScore * 100).toFixed(1)}% -> holdout=${(og.overfitToolHoldoutScore * 100).toFixed(1)}% => gatePassed=${og.overfitToolGatePassed} (state=${og.overfitToolFinalState}, literalLeakCaught=${og.overfitLiteralLeakCaught})`,
  );
  console.log(
    `[Anti-Overfitting Holdout Gate] Generalized Tool (${og.generalizedToolName}): train=${(og.generalizedToolTrainScore * 100).toFixed(1)}% -> holdout=${(og.generalizedToolHoldoutScore * 100).toFixed(1)}% => gatePassed=${og.generalizedToolGatePassed} (state=${og.generalizedToolFinalState})`,
  );

  const cm = report.crossModelTransfer;
  console.log(
    `[Cross-Model Transfer] ${cm.originModel} -> ${cm.targetModel} (SQLite cold restart + epoch upgrade): Dataset B Pass@1=${cm.datasetBPassAt1PctAfterSwap}% | Silent Corruptions=${cm.datasetBSilentCorruptionsAfterSwap} | 0-Token Hit=${cm.datasetBCrystallizedHitRatePct}% | Tokens=${cm.totalTokensAfterSwap} | Probation Tools=${cm.probationToolsTriggered}`,
  );

  console.log(
    `[Highlights on Unseen Dataset B] Token Savings vs Bare: ${report.highlights.datasetBTokenReductionVsBarePct}% | vs RAG: ${report.highlights.datasetBTokenReductionVsRagPct}% | Speedup vs Bare: ${report.highlights.datasetBLatencySpeedupVsBareX}x | Total State-Loop Silent Corruptions: ${report.highlights.stateLoopSilentCorruptionsTotal}`,
  );
  console.log(
    `[Ed25519 Receipt] ${report.attestation.verified ? 'VERIFIED' : 'INVALID'} | sha256=${report.attestation.reportDigestSha256.slice(0, 24)}...`,
  );
  console.log(`${c.cyan}${line}${c.reset}`);
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<void> {
  const jsonMode = argv.includes('--json');
  const liveMode = argv.includes('--live') || Boolean(argVal(argv, '--model'));
  const enableThink = argv.includes('--think');
  const outPath = argVal(argv, '--out');
  const providerArg = argVal(argv, '--provider') as Exclude<LiveLlmProvider, 'custom'> | undefined;

  let client;
  let transferClient;

  if (liveMode) {
    const geminiKey = process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY;
    const apiKey =
      argVal(argv, '--api-key') ??
      process.env.SL_LLM_API_KEY ??
      process.env.OPENAI_API_KEY ??
      geminiKey;

    const baseUrl =
      argVal(argv, '--base-url') ??
      process.env.SL_LLM_BASE_URL ??
      process.env.OPENAI_BASE_URL ??
      process.env.OLLAMA_HOST ??
      (process.env.OPENAI_API_KEY ? 'https://api.openai.com/v1' : 'http://127.0.0.1:11434');

    let model =
      argVal(argv, '--model') ??
      process.env.SL_LLM_MODEL ??
      process.env.OPENAI_MODEL ??
      process.env.OLLAMA_MODEL;

    const transferModel = argVal(argv, '--transfer-model');

    if (baseUrl.includes('11434') && !model) {
      const detected = await detectOllamaModels(baseUrl);
      if (detected[0]) model = detected[0];
    }

    if (!model) {
      throw new Error(
        'No available model found in --live mode. Start local Ollama or pass --model <name> --base-url <url>.',
      );
    }

    client = createLiveLlmClient({
      provider: providerArg,
      baseUrl,
      model,
      apiKey,
      disableThinking: !enableThink,
    });

    if (transferModel) {
      transferClient = createLiveLlmClient({
        provider: providerArg,
        baseUrl,
        model: transferModel,
        apiKey,
        disableThinking: !enableThink,
      });
    }
  }

  const report = await runHoldoutGeneralizationBenchmark({
    client,
    transferClient,
    onProgress: jsonMode ? undefined : (msg) => console.log(msg),
  });

  if (outPath) {
    await writeFile(resolve(outPath), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    if (!jsonMode) {
      console.log(`Saved signed report to: ${resolve(outPath)}`);
    }
  }

  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    printSummary(report);
  }
}

const isMainEntry =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  main().catch((err) => {
    console.error('[bench:holdout] failed:', err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}
