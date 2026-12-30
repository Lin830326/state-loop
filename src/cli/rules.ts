import { randomInt } from 'node:crypto';
import { userInfo } from 'node:os';
import { createInterface } from 'node:readline/promises';
import type { AlangSpecContent } from '../kernel/alang-pack.ts';
import type { ApprovedRules, RulesReview } from '../mcp/approved-rules.ts';
import { createStateLoopMcpServer } from '../mcp/server.ts';

const VIA_LABEL = { first_load: 'accepted on first load', update: 'updated after diff', human: 'human approved' } as const;

/** Spec files may be written by agents: escape control and bidi characters so displayed text matches actual content. */
export function visibleText(text: string): string {
  return text.replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
    (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`,
  );
}

/** Line-by-line diff keeping only changed hunks with 3 lines of context; returns empty array if identical. */
export function lineDiff(before: string, after: string): string[] {
  const a = before === '' ? [] : before.split('\n');
  const b = after === '' ? [] : after.split('\n');
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head += 1;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1;
  const x = a.slice(head, a.length - tail);
  const y = b.slice(head, b.length - tail);
  if (x.length === 0 && y.length === 0) return [];

  const marks: Array<[' ' | '-' | '+', string]> = a.slice(Math.max(0, head - 3), head).map((l) => [' ', l]);
  if (x.length * y.length > 4_000_000) {
    marks.push(...x.map((l): [' ' | '-' | '+', string] => ['-', l]), ...y.map((l): [' ' | '-' | '+', string] => ['+', l]));
  } else {
    // Longest common subsequence: same[i][j] is the number of common lines between x[i..] and y[j..].
    const width = y.length + 1;
    const same = new Uint32Array((x.length + 1) * width);
    for (let i = x.length - 1; i >= 0; i -= 1) {
      for (let j = y.length - 1; j >= 0; j -= 1) {
        same[i * width + j] =
          x[i] === y[j]
            ? same[(i + 1) * width + j + 1]! + 1
            : Math.max(same[(i + 1) * width + j]!, same[i * width + j + 1]!);
      }
    }
    let i = 0;
    let j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) {
        marks.push([' ', x[i]!]);
        i += 1;
        j += 1;
      } else if (j >= y.length || (i < x.length && same[(i + 1) * width + j]! >= same[i * width + j + 1]!)) {
        marks.push(['-', x[i]!]);
        i += 1;
      } else {
        marks.push(['+', y[j]!]);
        j += 1;
      }
    }
  }
  marks.push(...b.slice(b.length - tail, b.length - tail + 3).map((l): [' ' | '-' | '+', string] => [' ', l]));

  const out: string[] = [];
  let skipped = false;
  marks.forEach(([mark, line], at) => {
    const near = marks.slice(Math.max(0, at - 3), at + 4).some(([m]) => m !== ' ');
    if (near) {
      if (skipped) out.push('    …');
      out.push(`  ${mark} ${visibleText(line)}`);
    }
    skipped = !near;
  });
  return out;
}

const fileText = (file: AlangSpecContent['files'][number]): string =>
  'text' in file ? file.text.replaceAll('\r\n', '\n') : `(binary content, base64)\n${file.base64}`;

function filesOf(rules: ApprovedRules | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const [i, spec] of (rules?.specs ?? []).entries()) {
    for (const file of spec.content.files) {
      const text = fileText(file);
      // Two specs may reference the same filename with different contents; list both so nothing is hidden from review.
      const taken = out.has(file.path) && out.get(file.path) !== text;
      out.set(taken ? `${file.path} (spec #${i + 1} ${spec.name})` : file.path, text);
    }
  }
  return out;
}

function settingsOf(rules: ApprovedRules | undefined): Map<string, string> {
  if (!rules) return new Map();
  const alangSpecs = rules.config.alangSpecs.map((s) => (s.source ? { ...s, source: '(content shown in spec files)' } : s));
  return new Map(
    Object.entries({ ...rules.config, alangSpecs }).map(([key, value]) => [key, JSON.stringify(value, null, 2)]),
  );
}

/** Compute what would change when switching from approved rules to the rules on disk. */
export function describeRuleChanges(
  approved: ApprovedRules | undefined,
  proposed: ApprovedRules,
): Array<{ title: string; lines: string[] }> {
  const out: Array<{ title: string; lines: string[] }> = [];
  const compare = (kind: string, before: Map<string, string>, after: Map<string, string>): void => {
    for (const name of new Set([...before.keys(), ...after.keys()])) {
      const lines = lineDiff(before.get(name) ?? '', after.get(name) ?? '');
      if (lines.length === 0) continue;
      const state = !before.has(name) ? 'Added' : !after.has(name) ? 'Removed' : 'Modified';
      out.push({ title: `${state} ${kind} ${visibleText(name)}`, lines });
    }
  };
  compare('spec file', filesOf(approved), filesOf(proposed));
  compare('setting', settingsOf(approved), settingsOf(proposed));
  return out;
}

function printStatus(review: RulesReview): void {
  console.log(`Workspace: ${visibleText(review.workspaceDir)}`);
  if (review.approved) {
    const { seq, via, approvedBy, approvedAt } = review.approved.record;
    console.log(`Active: approval #${seq} (${VIA_LABEL[via]}), by ${visibleText(approvedBy)}, at ${approvedAt}`);
  } else if (!review.problem) {
    console.log('No approval record yet: MCP will accept the current files on first load.');
  }
  if (review.problem) console.log(`Unable to load: ${review.problem}`);
  if (review.proposedError) console.log(`On-disk rules failed validation: ${visibleText(review.proposedError)}`);
}

function defaultApprover(): string {
  try {
    return userInfo().username;
  } catch {
    return 'terminal-user';
  }
}

/** `state-loop rules` shows active rules and diff; `state-loop rules approve` lets a human approve in a TTY. Returns exit code. */
export async function runRulesCommand(options: {
  approve: boolean;
  workspaceDir: string;
  approvedBy?: string;
  /** For testing; defaults to the current terminal. */
  terminal?: { input: NodeJS.ReadableStream & { isTTY?: boolean }; output: NodeJS.WritableStream & { isTTY?: boolean } };
}): Promise<number> {
  const { input, output } = options.terminal ?? { input: process.stdin, output: process.stdout };
  if (options.approve && !(input.isTTY && output.isTTY)) {
    console.error('[State-Loop] rules approve must be run by a human in an interactive terminal (stdin/stdout cannot be redirected).');
    return 2;
  }
  const server = createStateLoopMcpServer({ defaultWorkspaceDir: options.workspaceDir });
  try {
    const review = await server.reviewRules(options.workspaceDir);
    printStatus(review);
    const changes = review.proposed ? describeRuleChanges(review.approved?.rules, review.proposed) : [];
    const titles = changes.map((c) => c.title);
    if (changes.length > 0) {
      const text = changes.map((c) => `${c.title}\n${c.lines.join('\n')}\n`).join('\n');
      console.log(`\nOn-disk rules ${review.approved ? 'diff vs approved' : 'content'}:\n\n${text}`);
    }
    if (changes.length === 0 && review.approved && review.proposed) console.log('On-disk rules match the approved rules.');

    if (!options.approve) {
      if (changes.length > 0 && review.approved) {
        console.log('Still running with previously approved rules. To adopt on-disk rules, run: state-loop rules approve');
      }
      return review.problem ? 1 : 0;
    }
    if (!review.proposed) return 1;
    if (changes.length === 0 && review.approved) return 0;

    // Re-list changed items right before the prompt in case a long diff scrolled off screen.
    console.log(`${titles.length} change(s): ${titles.join(', ')}\n`);
    const code = String(randomInt(1000, 10_000));
    const rl = createInterface({ input, output });
    const answer = await Promise.race([
      rl.question(`These changes will take effect once approved. Enter ${code} to approve, or press Enter to cancel: `),
      // question() never resolves on Ctrl+C or EOF
      new Promise<string>((done) => rl.once('close', () => done(''))),
    ]);
    rl.close();
    if (answer.trim() !== code) {
      console.log('Cancelled; rules unchanged.');
      return 1;
    }
    const approval = await server.approveRules(review, options.approvedBy?.trim() || defaultApprover());
    console.log(`Approved (#${approval.seq}). Running MCP servers will load the new rules on the next call.`);
    return 0;
  } finally {
    await server.closeAll();
  }
}
