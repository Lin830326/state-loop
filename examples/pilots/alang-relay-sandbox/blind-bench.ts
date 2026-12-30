import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_BLIND_SUITES,
  buildBlindHopPrompt,
  createGeminiRestBlindAgent,
  createOpenAICompatibleBlindAgent,
  createStaticTranscriptBlindAgent,
  runBlindWindTunnel,
} from '../../../src/sandbox/blind-wind-tunnel.ts';
import type { BlindAgentResponder, BlindTranscriptEntry } from '../../../src/sandbox/blind-wind-tunnel.ts';
import { AlangCASClient, AlangRulePack } from '../../../src/kernel/alang-pack.ts';

function argVal(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === flag && args[i + 1]) return args[i + 1];
    if (args[i].startsWith(`${flag}=`)) return args[i].slice(flag.length + 1);
  }
  return undefined;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const thisDir = dirname(fileURLToPath(import.meta.url));

  // Helper mode: export the standard blind-test prompt for a single hop (without prior .alang source)
  const exportPromptArg = argVal(args, '--export-prompt');
  if (exportPromptArg) {
    const [suiteId, hopStr] = exportPromptArg.split(':');
    const hopNum = Number(hopStr || '1');
    const suite = DEFAULT_BLIND_SUITES.find((s) => s.id === suiteId);
    if (!suite) throw new Error(`Unknown suite: ${suiteId}`);
    const hopSpec = suite.hops.find((h) => h.hop === hopNum);
    if (!hopSpec) throw new Error(`Unknown hop: ${hopNum}`);

    const prevAlangFile = argVal(args, '--prev-alang');
    const prevAlang = prevAlangFile ? await readFile(resolve(prevAlangFile), 'utf8') : suite.seedAlang;
    const prevPack = await AlangRulePack.compileFromSource('prev_seed', prevAlang);
    let compactLens = '';
    try {
      compactLens = await prevPack.getWorldLens({
        world: suite.worldName,
        actor: suite.lensActor,
        compact: true,
      });
    } finally {
      await prevPack.dispose();
    }
    let compactCasStatus: string | undefined;
    if (suite.kind === 'hybrid_world_memory') {
      const tmp = await mkdtemp(join(tmpdir(), 'sl-prompt-cas-'));
      try {
        const cas = new AlangCASClient(join(tmp, '.alang-cas'));
        const f = join(tmp, 'prev.alang');
        await writeFile(f, prevAlang, 'utf8');
        await cas.commit(f, { author: 'seed' });
        compactCasStatus = await cas.compactStatus();
      } finally {
        await rm(tmp, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
      }
    }
    const { prompt } = await buildBlindHopPrompt({
      suite,
      hopSpec,
      compactLens,
      compactCasStatus,
      attempt: 1,
      maxAttempts: 3,
      previousIssues: [],
    });
    console.log(prompt);
    return;
  }

  const providerArg = argVal(args, '--provider');
  const transcriptArg = argVal(args, '--transcript');
  const outArg = argVal(args, '--out');
  const defaultTranscript = join(thisDir, 'live-subagent-transcript.json');

  let responder: BlindAgentResponder;
  let modeLabel = '';

  const openaiBase = process.env.OPENAI_BASE_URL ?? process.env.OLLAMA_HOST;
  const geminiKey = process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY;

  if (providerArg === 'openai' || (!providerArg && !transcriptArg && openaiBase)) {
    const baseUrl = openaiBase ?? 'http://127.0.0.1:11434/v1';
    const model = process.env.OPENAI_MODEL ?? process.env.OLLAMA_MODEL ?? 'qwen2.5-coder:14b';
    modeLabel = `live-openai-compatible (${model} @ ${baseUrl})`;
    responder = createOpenAICompatibleBlindAgent({
      baseUrl,
      model,
      apiKey: process.env.OPENAI_API_KEY,
    });
  } else if (providerArg === 'gemini' || (!providerArg && !transcriptArg && geminiKey)) {
    if (!geminiKey) throw new Error('Using --provider gemini requires GEMINI_API_KEY or GOOGLE_API_KEY');
    const model = process.env.GEMINI_MODEL ?? 'gemini-2.5-flash';
    modeLabel = `live-gemini (${model})`;
    responder = createGeminiRestBlindAgent({ apiKey: geminiKey, model });
  } else {
    const tPath = resolve(transcriptArg ?? defaultTranscript);
    if (!existsSync(tPath)) {
      throw new Error(
        `Blind-test transcript file not found: ${tPath}. Provide --transcript <file.json>, or set OPENAI_BASE_URL / GEMINI_API_KEY for a live LLM.`,
      );
    }
    const raw = JSON.parse(await readFile(tPath, 'utf8')) as
      | BlindTranscriptEntry[]
      | { label?: string; entries: BlindTranscriptEntry[] };
    const entries = Array.isArray(raw) ? raw : raw.entries;
    const label = !Array.isArray(raw) && raw.label ? raw.label : 'recorded-live-subagents';
    modeLabel = `transcript-replay (${label})`;
    responder = createStaticTranscriptBlindAgent(entries);
  }

  const report = await runBlindWindTunnel({
    responder,
    mode: modeLabel,
  });

  if (outArg) {
    await writeFile(resolve(outArg), JSON.stringify(report, null, 2), 'utf8');
  }

  console.log('=== State-Loop x A-Lang Real Multi-Agent Blind Wind Tunnel Report ===');
  console.log(`Mode: ${report.mode}`);
  console.log(
    `Total hops: ${report.totalHops} | 1st-try pass: ${report.firstTryPassCount}/${report.totalHops} (${report.firstTryPassRatePct}%) | Self-healed: ${report.selfHealPassCount} | Final commit rate: ${report.finalCommittedCount}/${report.totalHops} (${report.finalPassRatePct}%)`,
  );
  console.log(
    `Drifts escaped: ${report.driftsEscaped} | Avg wakeup lens size: ${report.avgWakeupBytes} bytes | CAS rejected.jsonl blocks: ${report.casRejectedEventsCount}`,
  );

  for (const s of report.suites) {
    console.log(`\n[${s.id}] ${s.name} (CAS integrity_ok=${s.casIntegrityOk})`);
    for (const h of s.hops) {
      const statusTag = h.passedFirstTry
        ? '1st-try PASS'
        : h.selfHealed
          ? `Self-healed (attempts=${h.attemptsUsed}, att1=${h.firstAttemptErrorCodes.join(',')})`
          : `FAILED (${h.finalIssues.map((i) => i.code).join(',')})`;
      console.log(
        `  - Hop ${h.hop} (e${h.epoch} ${h.title}): wakeup=${h.wakeupBytes}B -> nextLens=${h.nextLensBytes}B | ${statusTag}`,
      );
    }
  }

  if (report.frictionHistogram.length > 0) {
    console.log('\n=== Syntax / Continuity Friction Histogram (Friction Mining) ===');
    for (const f of report.frictionHistogram) {
      console.log(`  - [${f.code}] x${f.count}: ${f.sampleMessage}`);
      console.log(`    Suggestion: ${f.suggestion}`);
    }
  } else {
    console.log('\n=== Syntax / Continuity Friction Histogram: 0 friction, all passed on 1st try! ===');
  }
}

await main();
