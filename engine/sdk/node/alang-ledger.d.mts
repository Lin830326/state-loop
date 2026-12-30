import type { Actor, Change, Check, Issue, Log } from './index.mjs';

export interface ApprovedAlang {
  /** Pass to `worker.checks`. */
  find(name: string): Promise<Check | undefined>;
  /** Pass to `worker.check('alang-diff', ...)`. */
  diff(change: Change, content: any): Promise<(string | Issue)[]>;
  /** Current rule bundle, or null if none is stored in the ledger yet. */
  load(): Promise<{ version: string; checks: Record<string, Check> } | null>;
  close(): Promise<void>;
}

/** Validate changes using ledger-approved A-Lang rules, reloading automatically on updates. */
export function approvedAlang(service: Actor, options?: { alang?: string; log?: Log }): Promise<ApprovedAlang>;

/** Return true if the ledger already contains approved A-Lang rules. */
export function hasApproved(service: Actor): Promise<boolean>;

/** Submit rule files to the ledger and return status lines. `who` submits; `service` reports the diff check. */
export function applyAlang(settingsFile: string, options: { who: Actor; service: Actor; note?: string; alang?: string }): Promise<string[]>;
