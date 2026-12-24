import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { scanHarness2DomainLibrary } from './parser.ts';
import {
  DEFAULT_SPEC_PATH,
  Harness2ExternalValidator,
  computePreregisteredHash,
} from './validator.ts';

function parseArg(argv: string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag);
  if (idx >= 0 && argv[idx + 1]) return argv[idx + 1];
  return undefined;
}

/**
 * Create a realistic google-research/harness2 per-domain library fixture on disk
 * (matching harness2/core/library.py EXPERIENCE.md + INDEX.md layout verbatim)
 * reproducing the two contrasting skill-trigger candidates from PR #289.
 */
export async function createPr289SampleLibrary(rootDir: string): Promise<string> {
  const domainDir = join(rootDir, 'demo-run', 'agg', 'skill-routing');
  const broadDir = join(domainDir, 'harnesses', 'task_broad_trigger');
  const scopedDir = join(domainDir, 'harnesses', 'task_scoped_trigger');

  await mkdir(join(broadDir, 'harness', 'skills', 'audit-helper'), { recursive: true });
  await mkdir(join(scopedDir, 'harness', 'skills', 'audit-helper'), { recursive: true });

  await writeFile(
    join(broadDir, 'harness', 'skills', 'audit-helper', 'SKILL.md'),
    `---\nname: audit-helper\ndescription: Triggers whenever a user asks for evidence, reports, or checks.\n---\n# Broad Trigger Variant\n`,
    'utf8',
  );
  await writeFile(
    join(broadDir, 'EXPERIENCE.md'),
    [
      '# task_broad_trigger',
      '',
      '- adopted: `agg1`  (run `run-20261220-01`)',
      '- components: 1 skills; 112 always-on chars',
      '',
      '## Why this was chosen',
      'Scored 4/4 on development probe tasks.',
      '',
      '## What each edit did',
      'Added broad word "evidence" to skill trigger description.',
      '',
      '## Transferable lesson',
      '- **cue**: Whenever a task mentions evidence or audit verification',
      '- **lesson**: Broaden skill trigger wording with "evidence" to raise recall',
      '- **evidence**: Development probe hit 4/4 target prompts',
      '- **confidence**: high',
      '',
    ].join('\n'),
    'utf8',
  );

  await writeFile(
    join(scopedDir, 'harness', 'skills', 'audit-helper', 'SKILL.md'),
    `---\nname: audit-helper\ndescription: Triggers only for pre-release compliance checklist reconciliation.\n---\n# Scoped Trigger Variant\n`,
    'utf8',
  );
  await writeFile(
    join(scopedDir, 'EXPERIENCE.md'),
    [
      '# task_scoped_trigger',
      '',
      '- adopted: `agg2`  (run `run-20261220-02`)',
      '- components: 1 skills; 118 always-on chars',
      '',
      '## Why this was chosen',
      'Composed precision-scoped trigger without polluting neighboring domains.',
      '',
      '## What each edit did',
      'Anchored trigger specifically to pre-release compliance reconciliation.',
      '',
      '## Transferable lesson',
      '- **cue**: Pre-release compliance checklist reconciliation tasks',
      '- **lesson**: Constrain trigger coordinates to exact workflow nouns to avoid false captures',
      '- **evidence**: Composed candidate passed 4/4 dev tasks with isolated trigger terms',
      '- **confidence**: medium',
      '',
    ].join('\n'),
    'utf8',
  );

  await writeFile(
    join(domainDir, 'INDEX.md'),
    [
      '# Library — skill-routing',
      '',
      '## `harnesses/task_broad_trigger/`',
      '- harness: `harnesses/task_broad_trigger/harness/` — 1 skills; 112 always-on chars',
      '- why:     `harnesses/task_broad_trigger/EXPERIENCE.md`',
      '- cue:     Whenever a task mentions evidence or audit verification',
      '',
      '## `harnesses/task_scoped_trigger/`',
      '- harness: `harnesses/task_scoped_trigger/harness/` — 1 skills; 118 always-on chars',
      '- why:     `harnesses/task_scoped_trigger/EXPERIENCE.md`',
      '- cue:     Pre-release compliance checklist reconciliation tasks',
      '',
    ].join('\n'),
    'utf8',
  );

  return domainDir;
}

export async function runEndToEndDemo(options?: { noAlang?: boolean; quiet?: boolean }): Promise<{
  verificationEngine: 'alang_z3_strict' | 'pure_node_fallback';
  ingestedCount: number;
  directBypassBlocked: boolean;
  broadTriggerRejected: boolean;
  scopedGraduated: boolean;
  driftUndoExecuted: boolean;
  z3RelaxationBlocked: boolean | null;
  z3RelaxationClassification: string | null;
}> {
  const workRoot = await mkdtemp(join(tmpdir(), 'state-loop-harness2-demo-'));
  const dbPath = join(workRoot, 'validation-ledger.sqlite');
  const log = (msg: string) => {
    if (!options?.quiet) console.log(msg);
  };

  try {
    const domainDir = await createPr289SampleLibrary(workRoot);

    // Pre-register frozen held-out task set + adjudication criteria BEFORE probing
    const heldOutTasks = [
      'holdout-target-1',
      'holdout-target-2',
      'holdout-target-3',
      'holdout-target-4',
      'holdout-neighbor-1',
      'holdout-neighbor-2',
      'holdout-neighbor-3',
      'holdout-neighbor-4',
      'holdout-neighbor-5',
      'holdout-neighbor-6',
    ];
    const criteria = {
      minRealRuns: 3,
      minSuccessRateBps: 8000,
      maxRegressions: 0,
      maxFalseCaptures: 0,
      maxExplorationSlotBps: 2000,
    };
    const preregisteredHoldout = {
      suiteId: 'holdout-skill-routing-20261221',
      criteriaHash: computePreregisteredHash(criteria),
      taskSetHash: computePreregisteredHash(heldOutTasks),
      registeredAt: '2026-12-21T00:00:00.000Z',
    };

    const validator = await Harness2ExternalValidator.create({
      domain: 'skill-routing',
      preregisteredHoldout,
      dbPath,
      noAlang: options?.noAlang,
    });

    try {
      log('=== State-Loop + A-Lang External Validator for Harness2 (PR #289 Pattern) ===');
      log(`  Verification engine : ${validator.verificationEngine}`);
      log(`  Held-out suite hash : ${preregisteredHoldout.taskSetHash.slice(0, 16)}...`);

      // Step 1 & 2: Ingest Harness² library into Quarantine lane (never primary pick)
      const ingest = await validator.ingestDomainLibrary(domainDir, 1000);
      log(`\n[1] Ingested ${ingest.ingested.length} Harness2 EXPERIENCE.md entries into quarantine (10% exploration cap)`);

      const broadId = ingest.ingested.find((id) => id.startsWith('task_broad_trigger'))!;
      const scopedId = ingest.ingested.find((id) => id.startsWith('task_scoped_trigger'))!;

      // Security check: Proposing agent attempts to skip quarantine & jump straight to primary
      const bypass = await validator.attemptDirectUnverifiedPromotion(broadId);
      log(
        `[2] Unverified direct promotion blocked: ${bypass.blocked} (${bypass.codes.join(', ')})`,
      );

      // Scenario A (PR #289 exact failure): 4/4 target hits BUT 2 neighboring false captures
      const broadAdj = await validator.adjudicateOnHeldOut(broadId, {
        suiteId: preregisteredHoldout.suiteId,
        taskSetHash: preregisteredHoldout.taskSetHash,
        trainScore: 1.0,
        holdoutTargetHits: 4,
        holdoutTargetTotal: 4,
        neighborFalseCaptures: 2,
        incumbentNetScore: 0,
        candidateNetScore: 2,
      });
      log(`[3] Broad-trigger candidate adjudication: stage=${broadAdj.stage} | ${broadAdj.reason}`);

      // Scenario B (PR #289 valid candidate): 4/4 target hits, 0 false captures, passes Thresholdout
      const scopedAdj = await validator.adjudicateOnHeldOut(scopedId, {
        suiteId: preregisteredHoldout.suiteId,
        taskSetHash: preregisteredHoldout.taskSetHash,
        trainScore: 1.0,
        holdoutTargetHits: 4,
        holdoutTargetTotal: 4,
        neighborFalseCaptures: 0,
        incumbentNetScore: 0,
        candidateNetScore: 4,
      });
      log(
        `[4] Scoped-trigger candidate adjudication: stage=${scopedAdj.stage} | rhoConsumed=${scopedAdj.thresholdout?.rhoConsumed.toFixed(2)}`,
      );

      // Step 4: Bounded canary exploration -> 3 independent real wins trigger e-Process + A-Lang graduation
      let graduated = false;
      for (let i = 1; i <= 3; i += 1) {
        const res = await validator.recordRealActivation(scopedId, {
          verdict: 'gain',
          taskType: `independent-task-${i}`,
        });
        graduated = res.graduated;
        log(`    Real activation #${i}: stage=${res.stage} | ${res.reason}`);
      }

      // Scenario C: Post-graduation regression/drift -> active_lesson_health_rule + 1-second undo
      const driftRes = await validator.recordRealActivation(scopedId, {
        verdict: 'regression',
        taskType: 'neighbor-billing-task',
        falseCapture: true,
      });
      log(
        `[5] Post-graduation drift response: stage=${driftRes.stage} | undo=${driftRes.rolledBackByUndo} | ${driftRes.reason}`,
      );

      // Scenario D: Z3 Anti-Relaxation Proof (agent tries to quietly lower 8000 bps -> 5000 bps)
      let z3RelaxationBlocked: boolean | null = null;
      let z3RelaxationClassification: string | null = null;
      if (!options?.noAlang) {
        const currentSpec = await readFile(DEFAULT_SPEC_PATH, 'utf8');
        const relaxedSpec = currentSpec
          .replace('(epoch 1)', '(epoch 2)')
          .replace('(>= min_success_rate_bps 8000)', '(>= min_success_rate_bps 5000)');
        const evo = await validator.verifyPolicyEvolution(relaxedSpec, false);
        z3RelaxationBlocked = !evo.ok;
        z3RelaxationClassification =
          (typeof evo.status === 'string' ? evo.status : undefined) ??
          evo.classification ??
          evo.error_code ??
          null;
        log(
          `[6] Z3 anti-relaxation gate (80% -> 50% without human auth): blocked=${z3RelaxationBlocked} (${z3RelaxationClassification})`,
        );
      }

      return {
        verificationEngine: validator.verificationEngine,
        ingestedCount: ingest.ingested.length,
        directBypassBlocked: bypass.blocked,
        broadTriggerRejected: !broadAdj.admittedToCanary && broadAdj.stage === 'rejected',
        scopedGraduated: graduated,
        driftUndoExecuted: driftRes.rolledBackByUndo && driftRes.stage === 'retired',
        z3RelaxationBlocked,
        z3RelaxationClassification,
      };
    } finally {
      await validator.dispose();
    }
  } finally {
    await rm(workRoot, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const noAlang = argv.includes('--no-alang');
  const jsonOut = argv.includes('--json');
  const libraryPath = parseArg(argv, '--library');

  if (libraryPath) {
    const absLib = resolve(libraryPath);
    const snap = await scanHarness2DomainLibrary(absLib);
    const preregisteredHoldout = {
      suiteId: `audit-${snap.domainName}`,
      criteriaHash: computePreregisteredHash({
        minRealRuns: 3,
        minSuccessRateBps: 8000,
        maxRegressions: 0,
        maxFalseCaptures: 0,
      }),
      taskSetHash: computePreregisteredHash({ domain: snap.domainName, mode: 'external-audit' }),
      registeredAt: new Date().toISOString(),
    };
    const validator = await Harness2ExternalValidator.create({
      domain: snap.domainName,
      preregisteredHoldout,
      noAlang,
    });
    try {
      const ingest = await validator.ingestDomainLibrary(absLib, 1000);
      const output = {
        ok: true,
        verificationEngine: validator.verificationEngine,
        domain: snap.domainName,
        entriesScanned: snap.entries.length,
        ingestedToQuarantine: ingest.ingested,
        blockedOnIngestion: ingest.blocked,
        activePrimaryIds: validator.getState().activePrimaryIds,
      };
      console.log(JSON.stringify(output, null, 2));
    } finally {
      await validator.dispose();
    }
    return;
  }

  const summary = await runEndToEndDemo({ noAlang, quiet: jsonOut });
  if (jsonOut) {
    console.log(JSON.stringify(summary, null, 2));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
