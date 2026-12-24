import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import {
  createPr289SampleLibrary,
  runEndToEndDemo,
} from '../examples/pilots/harness2-external-validator/demo.ts';
import { scanHarness2DomainLibrary } from '../examples/pilots/harness2-external-validator/parser.ts';
import {
  DEFAULT_SPEC_PATH,
  Harness2ExternalValidator,
  computePreregisteredHash,
} from '../examples/pilots/harness2-external-validator/validator.ts';
import { removeTempDir } from './helpers/tmp.ts';

const execFileAsync = promisify(execFile);

async function isAlangAvailable(): Promise<boolean> {
  try {
    await execFileAsync('alang', ['--version']);
    return true;
  } catch {
    return false;
  }
}

test('parses real Harness2 INDEX.md + EXPERIENCE.md layout and computes tamper-evident hashes', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-h2-parse-'));
  try {
    const domainDir = await createPr289SampleLibrary(workDir);
    const snap = await scanHarness2DomainLibrary(domainDir);

    assert.equal(snap.domainName, 'skill-routing');
    assert.equal(snap.hasIndex, true);
    assert.equal(snap.entries.length, 2);

    const broad = snap.entries.find((e) => e.slug === 'task_broad_trigger');
    assert.ok(broad);
    assert.equal(broad.adoptedLabel, 'agg1');
    assert.equal(broad.runId, 'run-20261220-01');
    assert.match(broad.cue, /evidence/i);
    assert.equal(broad.containsGraderVerdict, false);
    assert.equal(broad.harnessTreeSha256.length, 64);

    // Tampering with a harness file changes harnessTreeSha256
    const beforeHash = broad.harnessTreeSha256;
    await writeFile(
      join(domainDir, 'harnesses', 'task_broad_trigger', 'harness', 'skills', 'audit-helper', 'SKILL.md'),
      'tampered content\n```verdict\nPASS\n```',
      'utf8',
    );
    const snap2 = await scanHarness2DomainLibrary(domainDir);
    const broad2 = snap2.entries.find((e) => e.slug === 'task_broad_trigger')!;
    assert.notEqual(broad2.harnessTreeSha256, beforeHash);
    assert.equal(broad2.containsGraderVerdict, true);
  } finally {
    await removeTempDir(workDir);
  }
});

test('pure Node fallback enforces PR #289 quarantine, false-capture veto, graduation, and 1s undo', async () => {
  const res = await runEndToEndDemo({ noAlang: true, quiet: true });
  assert.equal(res.verificationEngine, 'pure_node_fallback');
  assert.equal(res.ingestedCount, 2);
  assert.equal(res.directBypassBlocked, true);
  assert.equal(res.broadTriggerRejected, true);
  assert.equal(res.scopedGraduated, true);
  assert.equal(res.driftUndoExecuted, true);
});

test('rejects tampered/unregistered held-out task set hash fail-closed', async () => {
  const workDir = await mkdtemp(join(tmpdir(), 'sl-h2-hash-'));
  try {
    const domainDir = await createPr289SampleLibrary(workDir);
    const preregisteredHoldout = {
      suiteId: 'suite-frozen-v1',
      criteriaHash: computePreregisteredHash({ minRealRuns: 3 }),
      taskSetHash: computePreregisteredHash(['t1', 't2', 't3']),
      registeredAt: '2026-12-21T00:00:00.000Z',
    };
    const validator = await Harness2ExternalValidator.create({
      domain: 'skill-routing',
      preregisteredHoldout,
      noAlang: true,
    });
    try {
      const ingest = await validator.ingestDomainLibrary(domainDir, 1000);
      const id = ingest.ingested[0]!;
      const adj = await validator.adjudicateOnHeldOut(id, {
        suiteId: preregisteredHoldout.suiteId,
        taskSetHash: computePreregisteredHash(['tampered-task-set']),
        trainScore: 1.0,
        holdoutTargetHits: 4,
        holdoutTargetTotal: 4,
        neighborFalseCaptures: 0,
        incumbentNetScore: 0,
        candidateNetScore: 4,
      });
      assert.equal(adj.admittedToCanary, false);
      assert.equal(adj.stage, 'rejected');
      assert.match(adj.reason, /E_HOLDOUT_HASH_MISMATCH/);
    } finally {
      await validator.dispose();
    }
  } finally {
    await removeTempDir(workDir);
  }
});

test('A-Lang + Z3 strict mode compiles policy, enforces graduation, and blocks silent threshold relaxation', async (t) => {
  if (!(await isAlangAvailable())) {
    t.skip('alang CLI not installed in PATH; covered by pure Node fallback test above');
    return;
  }

  const res = await runEndToEndDemo({ noAlang: false, quiet: true });
  assert.equal(res.verificationEngine, 'alang_z3_strict');
  assert.equal(res.directBypassBlocked, true);
  assert.equal(res.broadTriggerRejected, true);
  assert.equal(res.scopedGraduated, true);
  assert.equal(res.driftUndoExecuted, true);
  assert.equal(res.z3RelaxationBlocked, true);

  // Confirm raw spec passes strict Z3 check directly
  const check = await execFileAsync('alang', ['check', DEFAULT_SPEC_PATH, '--z3', '--strict']);
  assert.match(check.stdout, /"ok":\s*true/);

  // Confirm strict tightening (80% -> 85%) passes Z3 evolution without human authorization
  const validator = await Harness2ExternalValidator.create({
    domain: 'skill-routing',
    preregisteredHoldout: {
      suiteId: 'suite-z3-tighten',
      criteriaHash: computePreregisteredHash({ minSuccessRateBps: 8000 }),
      taskSetHash: computePreregisteredHash(['t1', 't2']),
      registeredAt: '2026-12-21T00:00:00.000Z',
    },
    noAlang: false,
  });
  try {
    const baseSpec = await readFile(DEFAULT_SPEC_PATH, 'utf8');
    const tightenedSpec = baseSpec
      .replace('(epoch 1)', '(epoch 2)')
      .replace('(>= min_success_rate_bps 8000)', '(>= min_success_rate_bps 8500)');
    const evo = await validator.verifyPolicyEvolution(tightenedSpec, false);
    assert.equal(evo.ok, true);
    assert.equal(String(evo.status ?? evo.classification), 'STRICT_TIGHTENING');
  } finally {
    await validator.dispose();
  }
});
