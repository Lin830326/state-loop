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

  // 輔助模式：輸出單一盲測題目的標準盲測提示詞（不含前棒 .alang 原始碼）
  const exportPromptArg = argVal(args, '--export-prompt');
  if (exportPromptArg) {
    const [suiteId, hopStr] = exportPromptArg.split(':');
    const hopNum = Number(hopStr || '1');
    const suite = DEFAULT_BLIND_SUITES.find((s) => s.id === suiteId);
    if (!suite) throw new Error(`未知 suite: ${suiteId}`);
    const hopSpec = suite.hops.find((h) => h.hop === hopNum);
    if (!hopSpec) throw new Error(`未知 hop: ${hopNum}`);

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
    if (!geminiKey) throw new Error('使用 --provider gemini 需要設定 GEMINI_API_KEY 或 GOOGLE_API_KEY');
    const model = process.env.GEMINI_MODEL ?? 'gemini-2.5-flash';
    modeLabel = `live-gemini (${model})`;
    responder = createGeminiRestBlindAgent({ apiKey: geminiKey, model });
  } else {
    const tPath = resolve(transcriptArg ?? defaultTranscript);
    if (!existsSync(tPath)) {
      throw new Error(
        `找不到盲測紀錄檔 ${tPath}；請提供 --transcript <file.json>，或設定 OPENAI_BASE_URL / GEMINI_API_KEY 連線即時 LLM。`,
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

  console.log('=== State-Loop × A-Lang 真實多代理盲測風洞報告 ===');
  console.log(`模式：${report.mode}`);
  console.log(
    `總棒次：${report.totalHops} | 一次通過率：${report.firstTryPassCount}/${report.totalHops} (${report.firstTryPassRatePct}%) | 撞牆自癒：${report.selfHealPassCount} | 最終提交率：${report.finalCommittedCount}/${report.totalHops} (${report.finalPassRatePct}%)`,
  );
  console.log(
    `漏放漂移：${report.driftsEscaped} | 平均喚醒導航卡體積：${report.avgWakeupBytes} bytes | CAS rejected.jsonl 攔截事件：${report.casRejectedEventsCount}`,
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
    console.log('\n=== 語法／連續性摩擦排行榜（Friction Mining） ===');
    for (const f of report.frictionHistogram) {
      console.log(`  - [${f.code}] x${f.count}：${f.sampleMessage}`);
      console.log(`    建議：${f.suggestion}`);
    }
  } else {
    console.log('\n=== 語法／連續性摩擦排行榜：0 摩擦，全數一次通過！ ===');
  }
}

await main();
