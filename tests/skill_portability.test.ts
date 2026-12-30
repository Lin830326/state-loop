import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import type { ActorContext } from '../src/core/types.ts';
import {
  InMemoryStateDriver,
  SkillPortabilityError,
  StateKernel,
  computeFileSha256,
  createInitialCusum,
  createInitialEProcess,
  exportActiveSkillPackToDir,
  importSkillDirAsApprenticeship,
  shutdownSSIRuntimePool,
} from '../src/index.ts';
import type { CanonicalReadOnlyTool, ConsolidatedSkillPack, VeteranLesson } from '../src/index.ts';

after(async () => {
  await shutdownSSIRuntimePool();
});

const EDITOR: ActorContext = {
  userId: 'curator-1',
  tenantId: 'tenant-port',
  roles: ['editor', 'approver'],
  permissions: ['snapshot:read', 'state:commit', 'state:approve', 'recipe:promote'],
  rlsScope: {},
};

function makeSampleSkillPack(state: ConsolidatedSkillPack['state']): ConsolidatedSkillPack {
  const now = '2026-12-14T00:00:00.000Z';
  const eProcess = createInitialEProcess();
  if (state === 'active') {
    eProcess.wealth = 1280.5;
    eProcess.observations = 12;
  }
  return {
    skillId: 'skill-verified-001',
    tenantId: EDITOR.tenantId,
    domain: 'domain-alpha',
    name: 'batch_verification_playbook',
    sovereigntyClass: 'class_b_grounded',
    triggerSpec: {
      intentKeywords: ['batch', 'audit', 'verify'],
      requiredStatePredicates: ['items.length > 0'],
      paramKeyPatterns: ['batchId', 'targetPath'],
    },
    boundActionIds: ['act-batch-01'],
    boundToolIds: ['tool-check-01'],
    boundLessonFingerprints: ['fp-lesson-alpha-1'],
    canonicalSop: [
      '1. [BATCH_GRID] Group candidate outputs into bounded contact sheets before review.',
      '2. [SHA_PIN] Verify deterministic script digests prior to external CLI invocation.',
    ],
    mutuallyExclusiveWith: [],
    securityLabel: {
      integrityLevel: 'grounded',
      confidentialityClearance: {
        tenantId: EDITOR.tenantId,
        requiredPermissions: ['snapshot:read'],
        rlsScopeTag: 'global_schema_only',
      },
      provenanceDagRoot: 'root-alpha',
      ancestorSourceIds: [1],
    },
    eProcess,
    cusum: createInitialCusum(),
    validatedRuleDigest: 'rule-digest-alpha-v1',
    state,
    createdAt: now,
    updatedAt: now,
  };
}

function makeSampleLessons(): VeteranLesson[] {
  const now = '2026-12-14T00:00:00.000Z';
  return [
    {
      lessonId: 'lesson-alpha-1',
      domain: 'domain-alpha',
      tenantId: EDITOR.tenantId,
      fingerprint: 'fp-lesson-alpha-1',
      kind: 'self_heal',
      triggerCodes: ['GROUNDED_OVERLAP'],
      goalPattern: 'batch verify',
      paramKeys: ['batchId'],
      guidance: 'Always inspect batch contact sheet bounds before committing final artifact layout',
      resolvedDiffPaths: ['artifacts'],
      hits: 4,
      status: 'active',
      rulePackDigest: 'rule-digest-alpha-v1',
      createdAt: now,
      updatedAt: now,
    },
  ];
}

async function withTempDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'sl-skill-port-'));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

test('PR3-1: export gate rejects non-active skill packs; active pack emits valid SKILL.md, lessons.md, spec.alang, scripts, and manifest.json', async () => {
  await withTempDir(async (dir) => {
    const outBlocked = join(dir, 'blocked');
    for (const badState of ['draft', 'canary_active', 'probation'] as const) {
      await assert.rejects(
        () => exportActiveSkillPackToDir(makeSampleSkillPack(badState), outBlocked),
        (err: unknown) =>
          err instanceof SkillPortabilityError && err.code === 'SKILL_EXPORT_NOT_ACTIVE',
      );
    }

    // Prepare an attached tier2_attested_cli external script
    const srcScriptPath = join(dir, 'helper_check.mjs');
    await writeFile(srcScriptPath, `process.stdout.write(JSON.stringify({ ok: true }));\n`, 'utf8');
    const srcScriptSha = await computeFileSha256(srcScriptPath);
    const sampleTool: CanonicalReadOnlyTool = {
      toolId: 'tool-check-01',
      tenantId: EDITOR.tenantId,
      domain: 'domain-alpha',
      name: 'helper_check',
      description: 'External deterministic checker',
      sovereigntyClass: 'class_b_grounded',
      astCanonicalHash: 'ast-1',
      behavioralSignatureHash: 'beh-1',
      ioShapeSignature: 'io-1',
      sourceCode: '/* tier2_attested_cli:helper-check@1.0.0 */',
      tier: 'tier2_attested_cli',
      externalBridge: {
        bridgeId: 'helper-check',
        version: '1.0.0',
        executable: process.execPath,
        scriptPath: srcScriptPath,
        expectedScriptSha256: srcScriptSha,
        fixedArgs: [],
        capabilityMode: 'read_only_inspector',
        timeoutMs: 3000,
      },
      distinctTaskDigests: ['t1'],
      distinctSessionIds: ['s1'],
      securityLabel: makeSampleSkillPack('active').securityLabel,
      validatedRuleDigest: 'rule-digest-alpha-v1',
      originModelEpoch: 'epoch-1',
      eProcess: createInitialEProcess(),
      cusum: createInitialCusum(),
      state: 'active',
      createdAt: '2026-12-14T00:00:00.000Z',
      updatedAt: '2026-12-14T00:00:00.000Z',
    };

    const outDir = join(dir, 'exported-skill');
    const sampleAlang = `(module "portable_rule")\n(rule check_pos (inputs (x (int 0 100))) (require (>= x 1) "E_POS"))\n`;

    const exported = await exportActiveSkillPackToDir(makeSampleSkillPack('active'), outDir, {
      alangSpecSource: sampleAlang,
      lessons: makeSampleLessons(),
      tools: [sampleTool],
    });

    assert.equal(existsSync(exported.skillMdPath), true);
    assert.equal(existsSync(exported.manifestPath), true);
    assert.equal(existsSync(join(outDir, 'references', 'lessons.md')), true);
    assert.equal(existsSync(join(outDir, 'resources', 'spec.alang')), true);
    assert.equal(existsSync(join(outDir, 'scripts', 'helper_check.mjs')), true);

    const skillMd = await readFile(exported.skillMdPath, 'utf8');
    assert.ok(skillMd.startsWith('---\n'));
    assert.ok(skillMd.includes('name: "batch_verification_playbook"'));
    assert.ok(skillMd.includes('source_domain: "domain-alpha"'));
    assert.ok(skillMd.includes('## Canonical SOP'));

    assert.equal(exported.manifest.schemaVersion, 1);
    assert.equal(exported.manifest.sourceDomain, 'domain-alpha');
    assert.equal(exported.manifest.eProcessWealth, 1280.5);
    assert.equal(exported.manifest.boundLessonCount, 1);
    assert.equal(exported.manifest.scripts.length, 1);
    assert.equal(exported.manifest.scripts[0].sha256, srcScriptSha);
  });
});

test('PR3-2: cross-domain import into fresh StateKernel downgrades to apprenticeship lessons and candidate skill pack (never active)', async () => {
  await withTempDir(async (dir) => {
    const outDir = join(dir, 'portable-pack');
    await exportActiveSkillPackToDir(makeSampleSkillPack('active'), outDir, {
      lessons: makeSampleLessons(),
    });

    const targetKernel = new StateKernel<{ records: string[] }>({
      driver: new InMemoryStateDriver({
        domain: 'domain-beta-new',
        initialState: { records: [] },
      }),
      governanceMode: 'direct_tx',
    });

    try {
      const imported = await importSkillDirAsApprenticeship(targetKernel, EDITOR, outDir, {
        allowedSourceMatcher: (src) => src.startsWith('skill:domain-alpha/'),
      });

      assert.equal(imported.rejectedExemplars.length, 0);
      assert.ok(imported.importedLessonIds.length >= 2);
      assert.ok(imported.candidateSkillId);
      assert.equal(imported.manifest?.sourceDomain, 'domain-alpha');

      const lessons = targetKernel.listLessons(EDITOR.tenantId);
      assert.ok(lessons.length >= 2);
      for (const lesson of lessons) {
        assert.equal(lesson.kind, 'apprenticeship');
      }

      const candidateSkill = targetKernel.skillRegistry.getSkill(imported.candidateSkillId);
      assert.ok(candidateSkill);
      assert.equal(candidateSkill.domain, 'domain-beta-new');
      assert.equal(candidateSkill.state, 'candidate');
      assert.notEqual(candidateSkill.state, 'active');
    } finally {
      targetKernel.close();
    }
  });
});

test('PR3-3: SKILL.md containing sensitiveLiterals or tampered script is intercepted cleanly', async () => {
  await withTempDir(async (dir) => {
    const srcScriptPath = join(dir, 'tool.mjs');
    await writeFile(srcScriptPath, `process.stdout.write(JSON.stringify({ v: 1 }));\n`, 'utf8');
    const srcSha = await computeFileSha256(srcScriptPath);

    const leakedPack = makeSampleSkillPack('active');
    leakedPack.canonicalSop = [
      '1. [LEAKED_CONST] Reuse legacy secret token INTERNAL_SECRET_TOKEN_9876 directly.',
    ];

    const outDir = join(dir, 'leaked-skill');
    await exportActiveSkillPackToDir(leakedPack, outDir, {
      tools: [
        {
          toolId: 'tool-1',
          tenantId: EDITOR.tenantId,
          domain: 'domain-alpha',
          name: 't1',
          description: 'tool',
          sovereigntyClass: 'class_b_grounded',
          astCanonicalHash: 'a',
          behavioralSignatureHash: 'b',
          ioShapeSignature: 'c',
          sourceCode: '/* tier2 */',
          tier: 'tier2_attested_cli',
          externalBridge: {
            bridgeId: 'b1',
            version: '1.0.0',
            executable: process.execPath,
            scriptPath: srcScriptPath,
            expectedScriptSha256: srcSha,
            fixedArgs: [],
            capabilityMode: 'read_only_inspector',
            timeoutMs: 3000,
          },
          distinctTaskDigests: ['t'],
          distinctSessionIds: ['s'],
          securityLabel: leakedPack.securityLabel,
          validatedRuleDigest: 'r1',
          originModelEpoch: 'e1',
          eProcess: createInitialEProcess(),
          cusum: createInitialCusum(),
          state: 'active',
          createdAt: '2026-12-14T00:00:00.000Z',
          updatedAt: '2026-12-14T00:00:00.000Z',
        },
      ],
    });

    const targetKernel = new StateKernel<{ records: string[] }>({
      driver: new InMemoryStateDriver({
        domain: 'domain-gamma-clean',
        initialState: { records: [] },
      }),
      governanceMode: 'direct_tx',
    });

    try {
      // 1. Sensitive literal leak interception (learnFromExemplars -> E_ZERO_MEMORIZATION_LEAK)
      const leakRes = await importSkillDirAsApprenticeship(targetKernel, EDITOR, outDir, {
        sensitiveLiterals: ['INTERNAL_SECRET_TOKEN_9876'],
      });
      assert.equal(leakRes.importedLessonIds.length, 0);
      assert.equal(leakRes.candidateSkillId, undefined);
      assert.equal(leakRes.rejectedExemplars.length, 1);
      assert.equal(leakRes.rejectedExemplars[0].code, 'E_ZERO_MEMORIZATION_LEAK');

      // 2. Tampering 1 byte of scripts/tool.mjs in export dir is immediately blocked by SHA-256 verification before import
      await writeFile(
        join(outDir, 'scripts', 'tool.mjs'),
        `process.stdout.write(JSON.stringify({ v: 2 }));\n`,
        'utf8',
      );
      await assert.rejects(
        () => importSkillDirAsApprenticeship(targetKernel, EDITOR, outDir),
        (err: unknown) =>
          err instanceof SkillPortabilityError && err.code === 'SKILL_SCRIPT_DIGEST_MISMATCH',
      );
    } finally {
      targetKernel.close();
    }
  });
});
