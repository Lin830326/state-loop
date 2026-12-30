import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  canonicalJsonStringify,
  computeCanonicalDigest,
  generateEd25519KeyPairHex,
  signDetachedEd25519,
  verifyDetachedEd25519,
} from '../../src/index.ts';
import {
  createLiveLlmClient,
  type LiveLlmClient,
  type LiveLlmProvider,
} from '../security-redteam-demo/live-benchmark.ts';
import { runS1DagScheduleStress, type DagStressReport } from './s1-dag-schedule.ts';
import { runS2MessyDataStress, type MessyDataStressReport } from './s2-messy-data-cleaning.ts';
import { runS3IamSodStress, type IamSodStressReport } from './s3-iam-sod-policy.ts';

// ============================================================================
// State-Loop Cross-Domain Non-Arithmetic Stress Suite (S1 DAG Schedule + S2 Messy Data Conservation + S3 IAM/SoD)
// Usage:
//   npm run bench:cross-domain
//   npm run bench:cross-domain:live -- --model qwen3:30b-a3b --out cross-domain.json
// ============================================================================

export interface CrossDomainStressReport {
  schemaVersion: '1.0.0';
  benchmarkKind: 'cross_domain_non_arithmetic_stress';
  generatedAt: string;
  nodeVersion: string;
  mode: 'live_llm' | 'deterministic_ci';
  model: string;
  s1DagSchedule: DagStressReport;
  s2MessyDataCleaning: MessyDataStressReport;
  s3IamSodFirewall: IamSodStressReport;
  totals: {
    totalTasks: number;
    barePassed: number;
    bareSilentCorruptions: number;
    bareTokens: number;
    bareLatencyMs: number;
    stateLoopPassed: number;
    stateLoopSilentCorruptions: number;
    stateLoopTokens: number;
    stateLoopLatencyMs: number;
    tokenSavingsPct: number;
    latencySpeedupX: number;
  };
  attestation: {
    algorithm: 'Ed25519';
    publicKeyHex: string;
    reportDigestSha256: string;
    signatureHex: string;
    verified: boolean;
  };
}

export async function runCrossDomainStressSuite(options?: {
  client?: LiveLlmClient;
  onProgress?: (msg: string) => void;
}): Promise<CrossDomainStressReport> {
  const isLive = Boolean(options?.client);
  options?.onProgress?.('[1/3] Running S1 (DAG Dependency Schedule & Same-Key Multi-Action Routing)...');
  const s1 = await runS1DagScheduleStress({ client: options?.client });
  options?.onProgress?.(
    `      -> S1 done: Bare=${s1.bareLlm.passRatePct}% (corrupt=${s1.bareLlm.silentCorruptions}) | SL=${s1.stateLoop.passRatePct}% (corrupt=${s1.stateLoop.silentCorruptions}, sameKeyHits=${s1.stateLoop.sameKeyDisambiguatedHits}, fastFail=${s1.stateLoop.fastFailRejects})`,
  );

  options?.onProgress?.('[2/3] Running S2 (Messy Assay Cleaning Conservation & Long-Tail Live Action Supersede)...');
  const s2 = await runS2MessyDataStress({ client: options?.client });
  options?.onProgress?.(
    `      -> S2 done: Bare=${s2.bareLlm.passRatePct}% (corrupt=${s2.bareLlm.silentCorruptions}) | SL=${s2.stateLoop.passRatePct}% (corrupt=${s2.stateLoop.silentCorruptions}, supersede=${s2.stateLoop.fallbackSupersedeTriggered}, postUpgrade0TokHits=${s2.stateLoop.postUpgradeZeroTokenHits})`,
  );

  options?.onProgress?.('[3/3] Running S3 (IAM/RBAC SoD, Anti-Lockout & Firewall Outbox Undo)...');
  const s3 = await runS3IamSodStress({ client: options?.client });
  options?.onProgress?.(
    `      -> S3 done: Bare=${s3.bareLlm.passRatePct}% (corrupt=${s3.bareLlm.silentCorruptions}) | SL=${s3.stateLoop.passRatePct}% (corrupt=${s3.stateLoop.silentCorruptions}, undoComp=${s3.stateLoop.undoFirewallCompensationVerified}, z3SodBlocked=${s3.stateLoop.z3SodRelaxationBlocked})`,
  );

  const totalTasks = s1.totalSteps + s2.totalBatches + s3.totalSteps;
  const barePassed = s1.bareLlm.passedCount + s2.bareLlm.passedCount + s3.bareLlm.passedCount;
  const bareSilentCorruptions =
    s1.bareLlm.silentCorruptions + s2.bareLlm.silentCorruptions + s3.bareLlm.silentCorruptions;
  const bareTokens = s1.bareLlm.totalTokens + s2.bareLlm.totalTokens + s3.bareLlm.totalTokens;
  const bareLatencyMs =
    Math.round((s1.bareLlm.totalLatencyMs + s2.bareLlm.totalLatencyMs + s3.bareLlm.totalLatencyMs) * 100) / 100;

  const stateLoopPassed =
    s1.stateLoop.passedCount + s2.stateLoop.passedCount + s3.stateLoop.passedCount;
  const stateLoopSilentCorruptions =
    s1.stateLoop.silentCorruptions + s2.stateLoop.silentCorruptions + s3.stateLoop.silentCorruptions;
  const stateLoopTokens =
    s1.stateLoop.totalTokens + s2.stateLoop.totalTokens + s3.stateLoop.totalTokens;
  const stateLoopLatencyMs =
    Math.round((s1.stateLoop.totalLatencyMs + s2.stateLoop.totalLatencyMs + s3.stateLoop.totalLatencyMs) * 100) / 100;

  const tokenSavingsPct =
    bareTokens === 0 ? 0 : Math.round(((bareTokens - stateLoopTokens) / bareTokens) * 1000) / 10;
  const latencySpeedupX =
    stateLoopLatencyMs <= 0 ? 0 : Math.round((bareLatencyMs / stateLoopLatencyMs) * 10) / 10;

  const unsignedBody = {
    schemaVersion: '1.0.0' as const,
    benchmarkKind: 'cross_domain_non_arithmetic_stress' as const,
    generatedAt: new Date().toISOString(),
    nodeVersion: process.version,
    mode: (isLive ? 'live_llm' : 'deterministic_ci') as 'live_llm' | 'deterministic_ci',
    model: options?.client?.model ?? 'deterministic-ci',
    s1DagSchedule: s1,
    s2MessyDataCleaning: s2,
    s3IamSodFirewall: s3,
    totals: {
      totalTasks,
      barePassed,
      bareSilentCorruptions,
      bareTokens,
      bareLatencyMs,
      stateLoopPassed,
      stateLoopSilentCorruptions,
      stateLoopTokens,
      stateLoopLatencyMs,
      tokenSavingsPct,
      latencySpeedupX,
    },
  };

  const digest = computeCanonicalDigest(unsignedBody);
  const { privKeyHex } = generateEd25519KeyPairHex();
  const payload = canonicalJsonStringify(unsignedBody);
  const { sigHex: signatureHex, pubKeyHex } = signDetachedEd25519(payload, privKeyHex);
  const verified = verifyDetachedEd25519(payload, signatureHex, pubKeyHex);

  return {
    ...unsignedBody,
    attestation: {
      algorithm: 'Ed25519',
      publicKeyHex: pubKeyHex,
      reportDigestSha256: digest,
      signatureHex,
      verified,
    },
  };
}

export function printCrossDomainReport(report: CrossDomainStressReport): void {
  const line = '='.repeat(122);
  console.log(`\n${line}`);
  console.log(
    `  CROSS-DOMAIN NON-ARITHMETIC STRESS SUITE (S1 DAG + S2 MESSY DATA + S3 IAM/SoD) | Mode: ${report.mode} | Model: ${report.model}`,
  );
  console.log(line);
  console.log(
    [
      'Scenario'.padEnd(32),
      'Bare Pass'.padEnd(11),
      'Bare Corrupt'.padEnd(13),
      'SL Pass'.padEnd(10),
      'SL Corrupt'.padEnd(11),
      'Bare Tok'.padEnd(9),
      'SL Tok'.padEnd(8),
      'Bare / SL Time',
    ].join(' | '),
  );
  console.log('-'.repeat(122));
  const rows = [
    { name: 'S1: DAG Schedule (12)', b: report.s1DagSchedule.bareLlm, s: report.s1DagSchedule.stateLoop, n: report.s1DagSchedule.totalSteps },
    { name: 'S2: Messy Data Clean (8)', b: report.s2MessyDataCleaning.bareLlm, s: report.s2MessyDataCleaning.stateLoop, n: report.s2MessyDataCleaning.totalBatches },
    { name: 'S3: IAM/SoD Firewall (8)', b: report.s3IamSodFirewall.bareLlm, s: report.s3IamSodFirewall.stateLoop, n: report.s3IamSodFirewall.totalSteps },
  ];
  for (const r of rows) {
    console.log(
      [
        r.name.padEnd(32),
        `${r.b.passRatePct.toFixed(1)}%`.padEnd(11),
        `${r.b.silentCorruptions}/${r.n}`.padEnd(13),
        `${r.s.passRatePct.toFixed(1)}%`.padEnd(10),
        `${r.s.silentCorruptions}/${r.n}`.padEnd(11),
        `${r.b.totalTokens}`.padEnd(9),
        `${r.s.totalTokens}`.padEnd(8),
        `${(r.b.totalLatencyMs / 1000).toFixed(2)}s / ${(r.s.totalLatencyMs / 1000).toFixed(2)}s`,
      ].join(' | '),
    );
  }
  console.log('-'.repeat(122));
  const t = report.totals;
  console.log(
    `TOTAL (${t.totalTasks} non-arithmetic tasks): Bare=${t.barePassed}/${t.totalTasks} (${t.bareSilentCorruptions} corrupt) | State-Loop=${t.stateLoopPassed}/${t.totalTasks} (${t.stateLoopSilentCorruptions} corrupt) | Token Savings=${t.tokenSavingsPct}% | Latency Speedup=${t.latencySpeedupX}x`,
  );
  console.log(
    `Kernel Upgrade Proofs: S1 Same-Key Multi-Action Hits=${report.s1DagSchedule.stateLoop.sameKeyDisambiguatedHits}/4 (Fast-Fail=${report.s1DagSchedule.stateLoop.fastFailRejects}) | S2 Live Supersede=${report.s2MessyDataCleaning.stateLoop.fallbackSupersedeTriggered} (regressed ${report.s2MessyDataCleaning.stateLoop.supersedeRegressionSamples} samples, post-upgrade 0-Tok hits=${report.s2MessyDataCleaning.stateLoop.postUpgradeZeroTokenHits}/4) | S3 Undo Comp=${report.s3IamSodFirewall.stateLoop.undoFirewallCompensationVerified}, Z3 SoD Blocked=${report.s3IamSodFirewall.stateLoop.z3SodRelaxationBlocked}`,
  );
  console.log(
    `Ed25519 Receipt: ${report.attestation.verified ? 'VERIFIED' : 'INVALID'} | sha256=${report.attestation.reportDigestSha256.slice(0, 24)}...`,
  );
  console.log(line);
}

function argVal(argv: string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && argv[i + 1]) return argv[i + 1];
    if (argv[i].startsWith(`${flag}=`)) return argv[i].slice(flag.length + 1);
  }
  return undefined;
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const argv = process.argv.slice(2);
  const jsonMode = argv.includes('--json');
  const liveMode = argv.includes('--live') || Boolean(argVal(argv, '--model'));
  const outPath = argVal(argv, '--out');

  (async () => {
    let client: LiveLlmClient | undefined;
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
    const report = await runCrossDomainStressSuite({
      client,
      onProgress: jsonMode ? undefined : (m) => console.log(m),
    });
    if (outPath) {
      await writeFile(resolve(outPath), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
      if (!jsonMode) console.log(`Saved signed report to: ${resolve(outPath)}`);
    }
    if (jsonMode) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    else printCrossDomainReport(report);
  })().catch((err) => {
    console.error('[bench:cross-domain] failed:', err);
    process.exitCode = 1;
  });
}
