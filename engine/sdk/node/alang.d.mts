import type { Check } from './index.mjs';

/** Load alang.json, verify and compile rules. Pass each entry of `checks` to `worker.check(name, fn)`. */
export function loadAlang(settingsFile: string, options?: { alang?: string; prove?: boolean }): Promise<{ checks: Record<string, Check>; close(): Promise<void> }>;
