import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { SqliteRunStore } from '../src/core/store.ts';
import { SqliteKernelStore } from '../src/kernel/store.ts';

const ROOT_DIR = resolve(import.meta.dirname, '..');

const FORBIDDEN_DOMAIN_TERMS = [
  'adapters/',
  'examples/',
  'NarrativeReport',
  'Reconciliation',
  'bankEntries',
  'ledgerEntries',
  'KPI-',
  'reconciliation.json',
  'report.html',
  'TimelineState',
  'TimelineClip',
  'LedgerProjectState',
  'potao',
  'PotaoStory',
];

async function collectTsFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectTsFiles(full)));
    } else if (entry.isFile() && entry.name.endsWith('.ts')) {
      files.push(full);
    }
  }
  return files;
}

test('architecture purity: core stays headless (no src/server) with zero domain leakage', async () => {
  assert.equal(existsSync(join(ROOT_DIR, 'src', 'server')), false);

  const coreFiles = await collectTsFiles(join(ROOT_DIR, 'src', 'core'));
  const kernelFiles = await collectTsFiles(join(ROOT_DIR, 'src', 'kernel'));
  const targetFiles = [...coreFiles, ...kernelFiles];

  assert.ok(targetFiles.length >= 12);

  for (const filePath of targetFiles) {
    const content = await readFile(filePath, 'utf8');
    for (const term of FORBIDDEN_DOMAIN_TERMS) {
      assert.equal(
        content.includes(term),
        false,
        `${filePath} must not contain domain terminology or reference "${term}"`,
      );
    }
  }
});

test('zero external dependencies: package.json must not declare any npm packages', async () => {
  const pkgRaw = await readFile(join(ROOT_DIR, 'package.json'), 'utf8');
  const pkg = JSON.parse(pkgRaw) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
});

test('SQLite schema purity: runs and audit_events tables contain only generic governance columns', () => {
  const store = new SqliteRunStore(':memory:');
  try {
    const runCols = store.getTableColumns('runs');
    assert.deepEqual(runCols, [
      'run_id',
      'domain',
      'tenant_id',
      'actor_user_id',
      'state',
      'mode',
      'recipe_id',
      'tokens_used',
      'created_at',
      'updated_at',
      'payload_json',
    ]);

    const auditCols = store.getTableColumns('audit_events');
    assert.deepEqual(auditCols, [
      'seq',
      'event_id',
      'run_id',
      'domain',
      'tenant_id',
      'actor_user_id',
      'action',
      'from_state',
      'to_state',
      'detail_json',
      'occurred_at',
    ]);
  } finally {
    store.close();
  }
});

test('Kernel SQLite schema purity: 9 governance tables contain only domain-agnostic columns', () => {
  const store = new SqliteKernelStore(':memory:');
  try {
    assert.deepEqual(store.getTableColumns('kernel_versions'), [
      'domain',
      'version',
      'state_json',
      'saved_at',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_transactions'), [
      'tx_id',
      'domain',
      'tenant_id',
      'status',
      'mode',
      'created_at',
      'updated_at',
      'payload_json',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_observations'), [
      'observation_id',
      'domain',
      'tenant_id',
      'diff_signature',
      'committed_at',
      'payload_json',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_candidates'), [
      'candidate_id',
      'domain',
      'tenant_id',
      'status',
      'detected_at',
      'payload_json',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_actions'), [
      'action_id',
      'domain',
      'tenant_id',
      'name',
      'status',
      'code_digest',
      'promoted_at',
      'payload_json',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_outbox'), [
      'effect_id',
      'idempotency_key',
      'tx_id',
      'domain',
      'tenant_id',
      'version',
      'effect_name',
      'is_compensation',
      'status',
      'attempts',
      'max_attempts',
      'last_error',
      'created_at',
      'updated_at',
      'payload_json',
      'legacy_match',
      'requires_state_loop_0_10',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_fencing_watermarks'), [
      'domain',
      'tenant_id',
      'current_version',
      'last_fencing_token',
      'active_spec_hash',
      'cas_merkle_root',
      'updated_at',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_lessons'), [
      'lesson_id',
      'domain',
      'tenant_id',
      'fingerprint',
      'kind',
      'status',
      'hits',
      'created_at',
      'updated_at',
      'payload_json',
    ]);
    assert.deepEqual(store.getTableColumns('kernel_rule_approvals'), [
      'scope',
      'seq',
      'via',
      'approved_by',
      'approved_at',
      'digest',
      'payload_json',
    ]);
  } finally {
    store.close();
  }
});

test('open-source completeness and hygiene: Apache-2.0 license and no private memos or local personal paths', async () => {
  assert.equal(existsSync(join(ROOT_DIR, 'LICENSE')), true, 'missing LICENSE file');
  assert.equal(existsSync(join(ROOT_DIR, 'NOTICE')), true, 'missing NOTICE file');
  assert.equal(existsSync(join(ROOT_DIR, 'SECURITY.md')), true, 'missing SECURITY.md file');
  assert.equal(existsSync(join(ROOT_DIR, 'CONTRIBUTING.md')), true, 'missing CONTRIBUTING.md file');
  assert.equal(
    existsSync(join(ROOT_DIR, 'docs', 'open-core-boundary.md')),
    false,
    'private open-core boundary memo docs/open-core-boundary.md must not remain',
  );

  const licenseText = await readFile(join(ROOT_DIR, 'LICENSE'), 'utf8');
  assert.ok(licenseText.includes('Apache License') && licenseText.includes('Version 2.0'));

  const pkgRaw = await readFile(join(ROOT_DIR, 'package.json'), 'utf8');
  const pkg = JSON.parse(pkgRaw) as { private?: boolean; license?: string };
  assert.notEqual(pkg.private, true, 'public open-source package.json must not set private: true');
  assert.equal(pkg.license, 'Apache-2.0');

  const filesToScan = [
    join(ROOT_DIR, 'README.md'),
    join(ROOT_DIR, 'AGENTS.md'),
    join(ROOT_DIR, 'docs', 'evolution-roadmap-v4.md'),
    join(ROOT_DIR, 'docs', 'translations', 'README.zh-TW.md'),
  ];
  const forbiddenPatterns = [/PRIVATE-ONLY/, /C:\\Users\\[^\\\s]+\\/i, /D:\\[^\\\s]+\\/i];
  for (const fp of filesToScan) {
    if (!existsSync(fp)) continue;
    const text = await readFile(fp, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.equal(pat.test(text), false, `${fp} must not contain sensitive pattern ${pat}`);
    }
  }
});
