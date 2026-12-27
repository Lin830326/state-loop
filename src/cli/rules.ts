import { randomInt } from 'node:crypto';
import { userInfo } from 'node:os';
import { createInterface } from 'node:readline/promises';
import type { AlangSpecContent } from '../kernel/alang-pack.ts';
import type { ApprovedRules, RulesReview } from '../mcp/approved-rules.ts';
import { createStateLoopMcpServer } from '../mcp/server.ts';

const VIA_LABEL = { first_load: '第一次載入時收下', update: '比對後更新', human: '人工核准' } as const;

/** 規格檔可能是代理寫的：控制字元與雙向文字會讓畫面顯示的和實際內容不同，一律印成代碼 */
export function visibleText(text: string): string {
  return text.replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
    (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`,
  );
}

/** 逐行比較，只留有改的地方和前後各 3 行；沒有不同回傳空陣列 */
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
    // 最長共同子序列：same[i][j] 是 x[i..] 與 y[j..] 的共同行數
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
  'text' in file ? file.text.replaceAll('\r\n', '\n') : `（二進位內容，base64）\n${file.base64}`;

function filesOf(rules: ApprovedRules | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const [i, spec] of (rules?.specs ?? []).entries()) {
    for (const file of spec.content.files) {
      const text = fileText(file);
      // 兩份規格可能用到同一個檔名而內容不同，漏列就等於沒給人看過
      const taken = out.has(file.path) && out.get(file.path) !== text;
      out.set(taken ? `${file.path}（第 ${i + 1} 份規格 ${spec.name}）` : file.path, text);
    }
  }
  return out;
}

function settingsOf(rules: ApprovedRules | undefined): Map<string, string> {
  if (!rules) return new Map();
  const alangSpecs = rules.config.alangSpecs.map((s) => (s.source ? { ...s, source: '（內容列在規格檔）' } : s));
  return new Map(
    Object.entries({ ...rules.config, alangSpecs }).map(([key, value]) => [key, JSON.stringify(value, null, 2)]),
  );
}

/** 核准過的規則改成磁碟上的規則，會改到哪些地方 */
export function describeRuleChanges(
  approved: ApprovedRules | undefined,
  proposed: ApprovedRules,
): Array<{ title: string; lines: string[] }> {
  const out: Array<{ title: string; lines: string[] }> = [];
  const compare = (kind: string, before: Map<string, string>, after: Map<string, string>): void => {
    for (const name of new Set([...before.keys(), ...after.keys()])) {
      const lines = lineDiff(before.get(name) ?? '', after.get(name) ?? '');
      if (lines.length === 0) continue;
      const state = !before.has(name) ? '新增' : !after.has(name) ? '移除' : '修改';
      out.push({ title: `${state}${kind} ${visibleText(name)}`, lines });
    }
  };
  compare('規格檔', filesOf(approved), filesOf(proposed));
  compare('設定', settingsOf(approved), settingsOf(proposed));
  return out;
}

function printStatus(review: RulesReview): void {
  console.log(`工作區：${visibleText(review.workspaceDir)}`);
  if (review.approved) {
    const { seq, via, approvedBy, approvedAt } = review.approved.record;
    console.log(`生效中：第 ${seq} 次核准（${VIA_LABEL[via]}），${visibleText(approvedBy)}，${approvedAt}`);
  } else if (!review.problem) {
    console.log('還沒有核准紀錄：MCP 第一次載入時會收下目前的檔案。');
  }
  if (review.problem) console.log(`無法載入：${review.problem}`);
  if (review.proposedError) console.log(`磁碟上的規則沒有通過檢查：${visibleText(review.proposedError)}`);
}

function defaultApprover(): string {
  try {
    return userInfo().username;
  } catch {
    return 'terminal-user';
  }
}

/** `state-loop rules` 看目前生效的規則和差異；`state-loop rules approve` 由人在終端機核准。回傳結束代碼 */
export async function runRulesCommand(options: {
  approve: boolean;
  workspaceDir: string;
  approvedBy?: string;
  /** 測試用；預設是目前的終端機 */
  terminal?: { input: NodeJS.ReadableStream & { isTTY?: boolean }; output: NodeJS.WritableStream & { isTTY?: boolean } };
}): Promise<number> {
  const { input, output } = options.terminal ?? { input: process.stdin, output: process.stdout };
  if (options.approve && !(input.isTTY && output.isTTY)) {
    console.error('[State-Loop] rules approve 只能由人在互動式終端機執行（輸入或輸出不可轉向）。');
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
      console.log(`\n磁碟上的規則${review.approved ? '和核准過的差異' : '內容'}：\n\n${text}`);
    }
    if (changes.length === 0 && review.approved && review.proposed) console.log('磁碟上的規則和核准過的相同。');

    if (!options.approve) {
      if (changes.length > 0 && review.approved) {
        console.log('目前仍照核准過的規則執行。要改用磁碟上的規則，請執行 state-loop rules approve');
      }
      return review.problem ? 1 : 0;
    }
    if (!review.proposed) return 1;
    if (changes.length === 0 && review.approved) return 0;

    // 內容很長時前面會捲出畫面，問之前再列一次改了哪些項目
    console.log(`共 ${titles.length} 項變更：${titles.join('、')}\n`);
    const code = String(randomInt(1000, 10_000));
    const rl = createInterface({ input, output });
    const answer = await Promise.race([
      rl.question(`核准後以上內容就會生效。輸入 ${code} 核准，直接按 Enter 取消：`),
      // Ctrl+C 或輸入結束時 question() 不會有結果
      new Promise<string>((done) => rl.once('close', () => done(''))),
    ]);
    rl.close();
    if (answer.trim() !== code) {
      console.log('已取消，規則沒有變更。');
      return 1;
    }
    const approval = await server.approveRules(review, options.approvedBy?.trim() || defaultApprover());
    console.log(`已核准（第 ${approval.seq} 次）。執行中的 MCP 伺服器下一次呼叫就會改用新規則。`);
    return 0;
  } finally {
    await server.closeAll();
  }
}
