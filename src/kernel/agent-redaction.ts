/**
 * When a workspace marks untrusted fields, errors shown to the model only carry
 * "error category + fixed text". Transform functions can read the raw text, so
 * thrown messages, names, codes, and rule messages containing field values may
 * leak raw untrusted content; full details remain only in the transaction ledger
 * for human operators.
 */
import type { ValidationIssue, ValidationReport } from '../core/types.ts';

export const HIDDEN_DETAIL = 'Workspace contains untrusted fields; raw error detail is redacted (full detail retained in transaction log)';

// name / code can be set arbitrarily by transform code; allowlist known values only.
const KNOWN_NAMES = new Set([
  'Error', 'TypeError', 'SyntaxError', 'RangeError', 'ReferenceError', 'EvalError', 'URIError',
  'AggregateError', 'DeterministicViolationError', 'MemoryLimitError', 'DataCloneError',
]);
const KNOWN_CODES = new Set([
  'RUNTIME_TIMEOUT', 'RUNTIME_MEMORY_LIMIT_EXCEEDED', 'RUNTIME_OUTPUT_LIMIT_EXCEEDED',
  'RUNTIME_INPUT_LIMIT_EXCEEDED', 'RUNTIME_INPUT_TOO_DEEP', 'RUNTIME_INVALID_OUTPUT',
  'RUNTIME_NONDETERMINISTIC_API', 'E_EPISTEMIC_TAINT_VIOLATION',
]);

export function redactedErrorText(error: unknown): string {
  const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
  const text = typeof error === 'string' ? error : typeof message === 'string' ? message : '';
  const prefix = /^(\w+):/.exec(text)?.[1] ?? '';
  const name = KNOWN_NAMES.has(prefix) ? prefix : 'Error';
  return `${name}${typeof code === 'string' && KNOWN_CODES.has(code) ? ` [${code}]` : ''}: ${HIDDEN_DETAIL}`;
}

export function redactIssues(issues: readonly ValidationIssue[]): ValidationIssue[] {
  return issues.map((issue) => ({
    code: issue.code,
    severity: issue.severity,
    message: HIDDEN_DETAIL,
    ...(issue.path && /^[\w.[\]]{1,80}$/.test(issue.path) ? { path: issue.path } : {}),
  }));
}

export function redactReport(report: ValidationReport): ValidationReport {
  return {
    ok: report.ok,
    issues: redactIssues(report.issues),
    ...(report.requiresHumanApproval !== undefined ? { requiresHumanApproval: report.requiresHumanApproval } : {}),
  };
}

/** Redacted transaction error summary for failed validation keeps only issue codes. */
export function redactedIssueSummary(issues: readonly ValidationIssue[]): string {
  return issues.length > 0 ? `${issues.map((i) => i.code).join(', ')}: ${HIDDEN_DETAIL}` : HIDDEN_DETAIL;
}
