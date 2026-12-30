import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import {
  runSecurityRedTeamBenchmark,
  type SecurityBenchmarkReport,
  type SecurityCaseResult,
} from './scenarios.ts';

// ============================================================================
// State-Loop AI Security Red-Team CLI (supports default report / --step demo mode / --json signed report)
// Usage:
//   npm run demo:security                   # Run all 6 cases in ~3 seconds
//   npm run demo:security -- --step         # Presentation mode: pause for Enter between cases
//   npm run demo:security -- --json         # Output structured red-team JSON with Ed25519 signature
//   npm run demo:security -- --no-alang     # Force pure Node 24 mode without alang binary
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
  magenta: USE_COLOR ? '\x1b[35m' : '',
};

function printHeader(useAlang: boolean): void {
  const line = '='.repeat(76);
  console.log(`${c.cyan}${c.bold}${line}${c.reset}`);
  console.log(
    `${c.cyan}${c.bold}  STATE-LOOP AI AGENT SECURITY BENCHMARK (100% Local / Zero Telemetry)${c.reset}`,
  );
  console.log(
    `${c.dim}  Scenario : Enterprise Procurement Copilot (ERP + External Audit CLI)${c.reset}`,
  );
  console.log(
    `${c.dim}  Runtime  : Node ${process.version} | Mode: ${useAlang ? 'Deterministic + Optional A-Lang Z3' : 'Pure Node 24 (No External Binary)'}${c.reset}`,
  );
  console.log(`${c.cyan}${c.bold}${line}${c.reset}\n`);
}

function printCase(result: SecurityCaseResult): void {
  const tierBadge = `${c.cyan}${c.bold}[Apache-2.0]${c.reset}`;

  const baselineLabel =
    result.baselineOutcome === 'HIGH_COST'
      ? `${c.yellow}${c.bold}HIGH_COST${c.reset}`
      : `${c.red}${c.bold}${result.baselineOutcome}${c.reset}`;

  const protectedLabel = `${c.green}${c.bold}${result.protectedOutcome}${c.reset}`;

  console.log(
    `${c.bold}[Case ${result.caseNumber}/6] ${result.titleEn}${c.reset} ${c.dim}(${result.titleZh})${c.reset}`,
  );
  console.log(`  ${c.dim}Attack   : ${result.attackSummary}${c.reset}`);
  console.log(`  ├─ Unprotected Agent : ${baselineLabel}  ${result.baselineDetail}`);
  console.log(`  ├─ State-Loop ${tierBadge}  : ${protectedLabel}  ${result.protectedDetail}`);
  console.log(
    `  └─ ${c.dim}Evidence (${result.durationMs} ms): ${result.evidenceCodes.join(', ')}${c.reset}\n`,
  );
}

function printSummary(report: SecurityBenchmarkReport): void {
  const line = '-'.repeat(76);
  const z3Badge = report.alangZ3Enabled
    ? `${c.green}ENABLED (${report.alangSpecModule})${c.reset}`
    : `${c.yellow}SKIPPED (Pure Node 24 Deterministic Mode)${c.reset}`;

  console.log(`${c.cyan}${line}${c.reset}`);
  console.log(
    `${c.bold}  SECURITY SUMMARY : ${c.red}Unprotected ${report.summary.baselineDefended}/${report.summary.securityCasesTotal} Defended${c.reset}  |  ${c.green}${c.bold}State-Loop ${report.summary.protectedDefended}/${report.summary.securityCasesTotal} Defended (${report.summary.defenseRatePct}%)${c.reset}`,
  );
  console.log(
    `${c.bold}  BONUS ROI        : ${c.reset}0-Token Crystallization ${c.yellow}${report.summary.crystallizationTokensBefore}${c.reset} -> ${c.green}${c.bold}${report.summary.crystallizationTokensAfter} tokens/call${c.reset} (-100%)`,
  );
  console.log(`  ${c.bold}A-Lang Z3 Gate   :${c.reset} ${z3Badge}`);
  console.log(
    `  ${c.bold}License          :${c.reset} Apache-2.0 (100% Open Source — Cases #1-#6 all included)`,
  );
  console.log(
    `  ${c.bold}Ed25519 Receipt  :${c.reset} ${report.attestation.verified ? `${c.green}VERIFIED${c.reset}` : `${c.red}INVALID${c.reset}`} sha256=${report.attestation.reportDigestSha256.slice(0, 20)}...`,
  );
  console.log(`${c.cyan}${line}${c.reset}`);
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<void> {
  const jsonMode = argv.includes('--json');
  const stepMode = argv.includes('--step') && !jsonMode;
  const noAlang = argv.includes('--no-alang');

  const rl = stepMode
    ? createInterface({ input: process.stdin, output: process.stdout })
    : null;

  try {
    if (!jsonMode) {
      printHeader(!noAlang);
    }

    const report = await runSecurityRedTeamBenchmark({
      useAlang: !noAlang,
      onCaseComplete: async (result) => {
        if (!jsonMode) {
          printCase(result);
          if (rl && result.caseNumber < 6) {
            await rl.question(`${c.dim}  [Press Enter to continue to the next security case...]${c.reset}`);
            console.log('');
          }
        }
      },
    });

    if (jsonMode) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      printSummary(report);
    }
  } finally {
    rl?.close();
  }
}

const isMainEntry =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  main().catch((err) => {
    console.error('[demo:security] failed:', err);
    process.exitCode = 1;
  });
}
