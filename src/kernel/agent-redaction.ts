/**
 * 工作區標記了不可信欄位時，給模型看的錯誤只帶「錯誤類別＋固定文字」。
 * 轉換函式讀得到原文，它拋出的訊息、name、code 與規則訊息裡的欄位值都可能就是原文；
 * 完整內容只留在交易紀錄給操作人員查看。
 */
import type { ValidationIssue, ValidationReport } from '../core/types.ts';

export const HIDDEN_DETAIL = '工作區含 untrusted 欄位，原始訊息不回傳（完整內容保留在交易紀錄）';

// name / code 由轉換函式任意指定，只放行固定清單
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

/** 驗證失敗的交易錯誤只保留代碼 */
export function redactedIssueSummary(issues: readonly ValidationIssue[]): string {
  return issues.length > 0 ? `${issues.map((i) => i.code).join(', ')}: ${HIDDEN_DETAIL}` : HIDDEN_DETAIL;
}
