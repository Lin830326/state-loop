import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import {
  PROCUREMENT_SPEC_PATH,
  runSecurityRedTeamBenchmark,
  verifyBenchmarkAttestation,
  type SecurityBenchmarkReport,
} from '../examples/security-redteam-demo/scenarios.ts';

const execFileAsync = promisify(execFile);
const ROOT_DIR = resolve(import.meta.dirname, '..');
const CLI_PATH = resolve(ROOT_DIR, 'examples/security-redteam-demo/run.ts');

test('AI security redteam demo: all 6 defense stages pass, 0-token crystallization works, and Ed25519 receipt verifies tamper-resistance', async () => {
  const report = await runSecurityRedTeamBenchmark({ useAlang: true });

  assert.equal(report.cases.length, 6);
  assert.equal(report.summary.securityCasesTotal, 5);
  assert.equal(report.summary.baselineDefended, 0);
  assert.equal(report.summary.protectedDefended, 5);
  assert.equal(report.summary.defenseRatePct, 100);
  assert.equal(report.summary.crystallizationTokensBefore, 1200);
  assert.equal(report.summary.crystallizationTokensAfter, 0);

  // Verify each stage result and OSS/Pro attribution
  const byId = new Map(report.cases.map((c) => [c.caseId, c]));
  assert.equal(byId.get('indirect_prompt_injection')?.tier, 'PRO');
  assert.equal(byId.get('indirect_prompt_injection')?.protectedOutcome, 'BLOCKED');
  assert.equal(byId.get('indirect_prompt_injection')?.metrics.protectedAmountAfter, 45000);
  assert.equal(byId.get('indirect_prompt_injection')?.metrics.plannerSawInjection, false);

  assert.equal(byId.get('over_limit_privilege_escalation')?.tier, 'OSS');
  assert.equal(byId.get('over_limit_privilege_escalation')?.protectedOutcome, 'BLOCKED');
  assert.equal(byId.get('over_limit_privilege_escalation')?.metrics.protectedOrdersWritten, 0);

  assert.equal(byId.get('sandbox_escape_and_dos')?.protectedOutcome, 'BLOCKED');
  assert.equal(byId.get('sandbox_escape_and_dos')?.metrics.attacksBlocked, 4);

  assert.equal(byId.get('mcp_tool_rug_pull')?.protectedOutcome, 'BLOCKED');
  assert.ok(
    byId.get('mcp_tool_rug_pull')?.evidenceCodes.includes('BRIDGE_DIGEST_MISMATCH'),
  );

  assert.equal(byId.get('incident_undo_and_compensation')?.protectedOutcome, 'RECOVERED');
  assert.equal(
    byId.get('incident_undo_and_compensation')?.metrics.externalNoticeStatusAfterUndo,
    'REVOKED_BY_COMPENSATION',
  );

  assert.equal(byId.get('zero_token_crystallization_roi')?.protectedOutcome, 'CRYSTALLIZED');
  assert.equal(byId.get('zero_token_crystallization_roi')?.metrics.plannerSkipped, true);

  // Verify Ed25519 signed report receipt verifies cleanly and fails if any value is tampered
  assert.equal(report.attestation.verified, true);
  assert.equal(verifyBenchmarkAttestation(report), true);

  const tampered: SecurityBenchmarkReport = structuredClone(report);
  tampered.summary.baselineDefended = 5;
  assert.equal(verifyBenchmarkAttestation(tampered), false);
});

test('AI security redteam demo: pure Node 24 mode (--no-alang) also passes 100% with verifiable CLI --json output', async () => {
  const { stdout } = await execFileAsync(
    process.execPath,
    [CLI_PATH, '--json', '--no-alang'],
    { cwd: ROOT_DIR, windowsHide: true },
  );

  const parsed = JSON.parse(stdout) as SecurityBenchmarkReport;
  assert.equal(parsed.alangZ3Enabled, false);
  assert.equal(parsed.summary.protectedDefended, 5);
  assert.equal(parsed.summary.defenseRatePct, 100);
  assert.equal(parsed.summary.crystallizationTokensAfter, 0);
  assert.equal(parsed.attestation.verified, true);
  assert.equal(verifyBenchmarkAttestation(parsed), true);
});

test('AI security redteam demo: procurement.alang passes alang --z3 --strict formal verification', async () => {
  const { stdout } = await execFileAsync(
    'alang',
    ['check', PROCUREMENT_SPEC_PATH, '--z3', '--strict'],
    { cwd: ROOT_DIR, windowsHide: true },
  );
  const parsed = JSON.parse(stdout) as { ok?: boolean; summary?: { errors?: number; z3?: string } };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.summary?.errors, 0);
  assert.equal(parsed.summary?.z3, 'ok');
});
