import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AlangRulePack } from '../../src/kernel/alang-pack.ts';
import { StateKernel } from '../../src/kernel/kernel.ts';
import type { ValidationIssue, ValidationReport } from '../../src/core/types.ts';
import { durableState } from '../shared/durable-state.ts';
import type { DurableStateDriver } from '../shared/durable-state.ts';

export interface TimelineClip {
  clipId: string;
  label: string;
  startSec: number;
  durationSec: number;
  volumePct: number;
}

export interface TimelineTrack {
  trackId: string;
  kind: 'video' | 'audio';
  clips: TimelineClip[];
}

export interface TimelineState {
  projectId: string;
  maxDurationSec: number;
  tracks: TimelineTrack[];
}

const SPEC_PATH = resolve(
  fileURLToPath(new URL('./specs/timeline_rules.alang', import.meta.url)),
);

export const DEFAULT_TIMELINE_STATE: TimelineState = {
  projectId: 'proj-mv-01',
  maxDurationSec: 120,
  tracks: [
    {
      trackId: 'track-v1',
      kind: 'video',
      clips: [
        { clipId: 'clip-1', label: 'Site timelapse opener', startSec: 0, durationSec: 10, volumePct: 100 },
        { clipId: 'clip-2', label: 'Steel hoisting close-up', startSec: 15, durationSec: 12, volumePct: 140 },
        { clipId: 'clip-3', label: 'Closing credits', startSec: 32, durationSec: 8, volumePct: 90 },
      ],
    },
    {
      trackId: 'track-a1',
      kind: 'audio',
      clips: [
        { clipId: 'bgm-1', label: 'Background music', startSec: 0, durationSec: 40, volumePct: 85 },
      ],
    },
  ],
};

export interface TimelineEditorOptions {
  crystallizationThreshold?: number;
  dbPath?: string;
  specPath?: string;
}

/**
 * App A: Non-linear timeline editor (embedded StateKernel).
 * - Governance mode: `direct_tx` (live edits commit immediately with one-click Undo)
 * - Rules layer: `timeline_rules.alang` (Z3-verified) enforces per-clip bounds and total duration ceiling
 * - Crystallization mode: `auto` (detects repeated transforms and crystallizes into 0-Token Actions after regression checks)
 */
export async function createTimelineEditorKernel(
  initialState: TimelineState = DEFAULT_TIMELINE_STATE,
  optionsOrThreshold: number | TimelineEditorOptions = 3,
): Promise<{
  kernel: StateKernel<TimelineState>;
  driver: DurableStateDriver<TimelineState>;
  rulePack: AlangRulePack;
  dispose: () => Promise<void>;
}> {
  const opts: TimelineEditorOptions =
    typeof optionsOrThreshold === 'number'
      ? { crystallizationThreshold: optionsOrThreshold }
      : optionsOrThreshold;
  const rulePack = await AlangRulePack.compileFromFile(opts.specPath ?? SPEC_PATH);
  const { driver, store } = durableState<TimelineState>({
    domain: 'timeline-editor',
    initialState,
  }, opts.dbPath);

  // 1. Validate every clip on the timeline with A-Lang compiled clip_bounds_rule
  const clipValidator = rulePack.createListRuleValidator<
    TimelineState,
    { trackId: string; clip: TimelineClip; maxDurationSec: number }
  >(
    'clip_bounds_rule',
    ({ after }) => {
      const flat: Array<{ trackId: string; clip: TimelineClip; maxDurationSec: number }> = [];
      for (const track of after.tracks) {
        for (const clip of track.clips) {
          flat.push({
            trackId: track.trackId,
            clip,
            maxDurationSec: after.maxDurationSec,
          });
        }
      }
      return flat;
    },
    ({ trackId, clip, maxDurationSec }) => ({
      path: `${trackId}/${clip.clipId}`,
      input: {
        start_sec: clip.startSec,
        duration_sec: clip.durationSec,
        max_duration: maxDurationSec,
        volume_pct: clip.volumePct,
      },
    }),
  );

  // 2. Validate overall track duration with A-Lang compiled timeline_budget_rule
  const budgetValidator = rulePack.createRuleValidator<TimelineState>(
    'timeline_budget_rule',
    ({ after }) => {
      let clipCount = 0;
      let maxEnd = 0;
      for (const track of after.tracks) {
        for (const clip of track.clips) {
          clipCount += 1;
          maxEnd = Math.max(maxEnd, clip.startSec + clip.durationSec);
        }
      }
      return {
        clip_count: clipCount,
        total_duration: maxEnd,
        max_duration: after.maxDurationSec,
      };
    },
  );

  // 3. Check for overlapping clips on the same track
  const noOverlapValidator = ({ after }: { after: TimelineState }): ValidationReport => {
    const issues: ValidationIssue[] = [];
    for (const track of after.tracks) {
      const sorted = [...track.clips].sort((a, b) => a.startSec - b.startSec);
      for (let i = 1; i < sorted.length; i += 1) {
        const prev = sorted[i - 1];
        const curr = sorted[i];
        if (prev.startSec + prev.durationSec > curr.startSec) {
          issues.push({
            code: 'TIMELINE_CLIP_OVERLAP',
            message: `Clips ${prev.clipId} and ${curr.clipId} overlap on track ${track.trackId}`,
            severity: 'error',
            path: `${track.trackId}/${curr.clipId}`,
          });
        }
      }
    }
    return { ok: issues.length === 0, issues };
  };

  let kernel: StateKernel<TimelineState>;
  try {
    kernel = new StateKernel<TimelineState>({
      driver,
      store,
      governanceMode: 'direct_tx',
      rulePacks: [rulePack],
      validators: [clipValidator, budgetValidator, noOverlapValidator],
      crystallizationMode: 'auto',
      crystallizationThreshold: opts.crystallizationThreshold ?? 3,
    });
  } catch (err) {
    await rulePack.dispose();
    throw err;
  }

  return {
    kernel,
    driver,
    rulePack,
    dispose: async () => {
      kernel.close();
      await rulePack.dispose();
    },
  };
}
