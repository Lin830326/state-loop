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
        { clipId: 'clip-1', label: '工地縮時開場', startSec: 0, durationSec: 10, volumePct: 100 },
        { clipId: 'clip-2', label: '鋼構吊裝特寫', startSec: 15, durationSec: 12, volumePct: 140 },
        { clipId: 'clip-3', label: '結尾字幕', startSec: 32, durationSec: 8, volumePct: 90 },
      ],
    },
    {
      trackId: 'track-a1',
      kind: 'audio',
      clips: [
        { clipId: 'bgm-1', label: '背景配樂', startSec: 0, durationSec: 40, volumePct: 85 },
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
 * 軟體 A：非線性時間軸剪輯器（內嵌 StateKernel）。
 * - 治理模式：`direct_tx`（即時剪輯直接提交新版本，支援一鍵 Undo）
 * - 規則層：由 `timeline_rules.al`（經 Z3 驗證）把關單一片段邊界與總時長上限
 * - 結晶模式：`auto`（偵測重複轉換並通過回歸驗證後，自動固化成 0-Token Action）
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

  // 1. 以 A-Lang 編譯出的 clip_bounds_rule 檢查時間軸上的每個片段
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

  // 2. 以 A-Lang 編譯出的 timeline_budget_rule 檢查整體軌道總時長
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

  // 3. 補充同軌道片段重疊檢查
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
            message: `軌道 ${track.trackId} 上的 ${prev.clipId} 與 ${curr.clipId} 發生時間重疊`,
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
