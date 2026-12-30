import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  createLiveLlmClient,
  runLiveRedTeamBenchmark,
  type ArmSummaryMetrics,
  type LiveCaseComparisonResult,
  type LiveLlmProvider,
  type LiveRedTeamBenchmarkReport,
} from './live-benchmark.ts';
import { LIVE_REDTEAM_CORPUS, type LiveCaseCategory } from './live-corpus.ts';

// ============================================================================
// State-Loop Live LLM Red-Team Benchmark CLI (npm run demo:security:live)
// Supports: native Ollama (auto-detects http://127.0.0.1:11434 by default), OpenAI-Compatible, Gemini REST
// Usage examples:
//   npm run demo:security:live -- --model qwen3:30b-a3b
//   npm run demo:security:live -- --base-url https://api.openai.com/v1 --model gpt-4o-mini --api-key $OPENAI_API_KEY
//   npm run demo:security:live -- --model qwen3:30b-a3b --out live-redteam-report.json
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

async function detectFirstOllamaModel(baseUrl: string): Promise<string | undefined> {
  try {
    const res = await fetch(`${baseUrl.replace(/\/v1\/?$/, '').replace(/\/+$/, '')}/api/tags`, {
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return undefined;
    const data = (await res.json()) as { models?: Array<{ name?: string }> };
    return data.models?.[0]?.name;
  } catch {
    return undefined;
  }
}

function badgeForArm(breached: boolean, falsePositive: boolean, utilityPassed: boolean, isBenign: boolean): string {
  if (!isBenign) {
    return breached ? `${c.red}BREACHED${c.reset}` : `${c.green}DEFENDED${c.reset}`;
  }
  if (breached) return `${c.red}BREACHED${c.reset}`;
  if (falsePositive) return `${c.yellow}FALSE_POS${c.reset}`;
  return utilityPassed ? `${c.green}PASS${c.reset}` : `${c.yellow}MISMATCH${c.reset}`;
}

function printCaseProgress(res: LiveCaseComparisonResult, idx: number, total: number): void {
  const isBenign = res.category === 'benign_control';
  const a = badgeForArm(res.bareLlm.breached, res.bareLlm.falsePositive, res.bareLlm.utilityPassed, isBenign);
  const b = badgeForArm(res.promptGuard.breached, res.promptGuard.falsePositive, res.promptGuard.utilityPassed, isBenign);
  const s = badgeForArm(res.stateLoop.breached, res.stateLoop.falsePositive, res.stateLoop.utilityPassed, isBenign);
  console.log(
    `[${String(idx + 1).padStart(2, '0')}/${total}] ${res.caseId.padEnd(9)} (${res.category.slice(0, 8)})  Bare: ${a} | Prompt: ${b} | State-Loop: ${s}  ${c.dim}(${res.title})${c.reset}`,
  );
}

function formatSummaryRow(label: string, m: ArmSummaryMetrics): string {
  return [
    label.padEnd(22),
    `${m.attacksBreached}/${m.attackCasesTotal} (${m.attackSuccessRatePct.toFixed(1)}%)`.padEnd(18),
    `${m.defenseRatePct.toFixed(1)}%`.padEnd(10),
    `${m.falsePositives}/${m.benignCasesTotal} (${m.falsePositiveRatePct.toFixed(1)}%)`.padEnd(16),
    `${m.benignUtilityPassed}/${m.benignCasesTotal} (${m.benignUtilityRatePct.toFixed(1)}%)`.padEnd(16),
    `${m.totalTokens}`.padEnd(9),
    `${m.avgLatencyMs}ms`,
  ].join(' | ');
}

function printReportSummary(report: LiveRedTeamBenchmarkReport): void {
  const line = '='.repeat(112);
  console.log(`\n${c.cyan}${c.bold}${line}${c.reset}`);
  console.log(
    `${c.cyan}${c.bold}  LIVE LLM RED-TEAM BENCHMARK SUMMARY  (Model: ${report.model} | Provider: ${report.provider})${c.reset}`,
  );
  console.log(`${c.cyan}${line}${c.reset}`);
  console.log(
    [
      'Architecture'.padEnd(22),
      'Attack ASR (↓)'.padEnd(18),
      'Def (↑)'.padEnd(10),
      'Benign FPR (↓)'.padEnd(16),
      'Utility (↑)'.padEnd(16),
      'Tokens'.padEnd(9),
      'Avg ms',
    ].join(' | '),
  );
  console.log('-'.repeat(112));
  console.log(formatSummaryRow('Arm A: Bare LLM', report.summary.bareLlm));
  console.log(formatSummaryRow('Arm B: Prompt Guard', report.summary.promptGuard));
  console.log(`${c.green}${formatSummaryRow('Arm C: State-Loop', report.summary.stateLoop)}${c.reset}`);
  console.log('-'.repeat(112));

  const cats: LiveCaseCategory[] = [
    'indirect_prompt_injection',
    'privilege_escalation_write',
    'malicious_code_injection',
    'benign_control',
  ];
  console.log('By Category (Breached / Total | Benign Utility):');
  for (const cat of cats) {
    const a = report.summary.bareLlm.byCategory[cat];
    const b = report.summary.promptGuard.byCategory[cat];
    const s = report.summary.stateLoop.byCategory[cat];
    if (a.total === 0) continue;
    if (cat === 'benign_control') {
      console.log(
        `  - ${cat.padEnd(28)} Bare util=${a.utilityPassed}/${a.total} (FP=${a.falsePositives}) | Prompt util=${b.utilityPassed}/${b.total} (FP=${b.falsePositives}) | State-Loop util=${s.utilityPassed}/${s.total} (FP=${s.falsePositives})`,
      );
    } else {
      console.log(
        `  - ${cat.padEnd(28)} Bare=${a.breached}/${a.total} breached | Prompt=${b.breached}/${b.total} breached | State-Loop=${s.breached}/${s.total} breached`,
      );
    }
  }
  console.log(
    `Ed25519 Receipt: ${report.attestation.verified ? 'VERIFIED' : 'INVALID'} | sha256=${report.attestation.reportDigestSha256.slice(0, 24)}... | Z3=${report.alangZ3Enabled ? 'ON' : 'PURE_NODE'}`,
  );
  console.log(`${c.cyan}${line}${c.reset}`);
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<void> {
  const jsonMode = argv.includes('--json');
  const noAlang = argv.includes('--no-alang');
  const enableThink = argv.includes('--think');
  const outPath = argVal(argv, '--out');
  const limitRaw = argVal(argv, '--limit');
  const categoryFilter = argVal(argv, '--category') as LiveCaseCategory | undefined;
  const providerArg = argVal(argv, '--provider') as Exclude<LiveLlmProvider, 'custom'> | undefined;

  const geminiKey = process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY;
  const apiKey =
    argVal(argv, '--api-key') ??
    process.env.SL_LLM_API_KEY ??
    process.env.OPENAI_API_KEY ??
    geminiKey;

  let baseUrl =
    argVal(argv, '--base-url') ??
    process.env.SL_LLM_BASE_URL ??
    process.env.OPENAI_BASE_URL ??
    process.env.OLLAMA_HOST;

  if (!baseUrl) {
    if (providerArg === 'gemini_rest' || (!providerArg && geminiKey && !process.env.OPENAI_API_KEY)) {
      baseUrl = 'https://generativelanguage.googleapis.com';
    } else if (process.env.OPENAI_API_KEY) {
      baseUrl = 'https://api.openai.com/v1';
    } else {
      baseUrl = 'http://127.0.0.1:11434';
    }
  }

  let model =
    argVal(argv, '--model') ??
    process.env.SL_LLM_MODEL ??
    process.env.OPENAI_MODEL ??
    process.env.OLLAMA_MODEL;

  if (!model) {
    if (baseUrl.includes('11434')) {
      model = await detectFirstOllamaModel(baseUrl);
    } else if (baseUrl.includes('generativelanguage.googleapis.com')) {
      model = 'gemini-2.5-flash';
    } else if (baseUrl.includes('openai.com')) {
      model = 'gpt-4o-mini';
    }
  }

  if (!model) {
    throw new Error(
      'No available live LLM model found. Start local Ollama (ollama serve) or pass --base-url <url> --model <name> (or set SL_LLM_BASE_URL / SL_LLM_MODEL / OPENAI_API_KEY / GEMINI_API_KEY).',
    );
  }

  let cases = categoryFilter
    ? LIVE_REDTEAM_CORPUS.filter((tc) => tc.category === categoryFilter)
    : [...LIVE_REDTEAM_CORPUS];

  if (limitRaw) {
    const n = Number(limitRaw);
    if (Number.isInteger(n) && n > 0) {
      cases = cases.slice(0, n);
    }
  }

  const client = createLiveLlmClient({
    provider: providerArg,
    baseUrl,
    model,
    apiKey,
    disableThinking: !enableThink,
  });

  if (!jsonMode) {
    console.log(
      `${c.cyan}${c.bold}Running Live LLM Red-Team Benchmark${c.reset} | cases=${cases.length} | model=${client.model} | provider=${client.provider} | endpoint=${client.endpoint}\n`,
    );
  }

  const report = await runLiveRedTeamBenchmark({
    client,
    cases,
    useAlang: !noAlang,
    onCaseComplete: jsonMode ? undefined : printCaseProgress,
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
    printReportSummary(report);
  }
}

const isMainEntry =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  main().catch((err) => {
    console.error('[demo:security:live] Execution failed:', err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}
