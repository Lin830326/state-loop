export interface KigumiTierConfig {
  id: 'foundation' | 'hinoki_frame' | 'eaves_cantilever' | 'pagoda_crown';
  titleZh: string;
  subtitleJp: string;
  startFloor: number;
  craneSpeedX100: number;
  perfectTolerancePx: number;
  windGustX100: number;
  blockWidthPx: number;
  comboHealStreak: number;
  woodPalette: {
    top: string;
    front: string;
    side: string;
    accent: string;
  };
}

export interface KigumiFeelConfig {
  hitstopMs: number;
  particleBurstEnabled: boolean;
  synthAudioEnabled: boolean;
  neonSlopCount: number;
  hasVisualGuides: boolean;
  themeMode: 'rookie_slop' | 'jp_kigumi_craft';
}

export interface CoachingDialogueEntry {
  phase: 'act1_rookie' | 'act2_mentor_oral' | 'act2_mentor_exemplar' | 'act2_spec_evolve' | 'act3_veteran';
  speaker: 'mentor' | 'apprentice' | 'kernel_z3';
  headline: string;
  message: string;
  mechanism: string;
}

export interface KigumiGameSnapshot {
  label: string;
  tiers: KigumiTierConfig[];
  feel: KigumiFeelConfig;
}

export interface KigumiGameState {
  title: string;
  versionTag: string;
  stage: 'rookie_draft' | 'mentored_veteran';
  tiers: KigumiTierConfig[];
  feel: KigumiFeelConfig;
  /** Retain the rookie-phase v1 snapshot so players can toggle "Rookie vs. Mentored" side by side in the browser */
  rookieBaselineSnapshot?: KigumiGameSnapshot;
  /** Complete mentor-apprentice coaching dialogue log (shown in the side/bottom drawer for review) */
  coachingLog: CoachingDialogueEntry[];
  /** Internal evolution metrics (0-Token crystallization, e-Process promotion, CaMeL blocks, etc.) */
  evolutionStats: {
    z3RejectionsHealed: number;
    oralLessonsRecorded: number;
    exemplarsAccepted: number;
    exemplarsBlockedByCamel: number;
    crystallizedZeroTokenHits: number;
    skillLifecycleState: string;
  };
}

export function createInitialKigumiState(): KigumiGameState {
  return {
    title: 'KIGUMI TOWER',
    versionTag: 'v0.1-init',
    stage: 'rookie_draft',
    tiers: [
      {
        id: 'foundation',
        titleZh: 'Tier 1 - Stone Foundation',
        subtitleJp: 'Ishigaki Foundation',
        startFloor: 1,
        craneSpeedX100: 150,
        perfectTolerancePx: 8,
        windGustX100: 0,
        blockWidthPx: 160,
        comboHealStreak: 4,
        woodPalette: {
          top: '#d7cfc2',
          front: '#b9ae9d',
          side: '#8f8474',
          accent: '#c2412d',
        },
      },
      {
        id: 'hinoki_frame',
        titleZh: 'Tier 2 - Hinoki Frame',
        subtitleJp: 'Hinoki Joinery',
        startFloor: 6,
        craneSpeedX100: 175,
        perfectTolerancePx: 8,
        windGustX100: 25,
        blockWidthPx: 155,
        comboHealStreak: 4,
        woodPalette: {
          top: '#e7caa0',
          front: '#cfa36b',
          side: '#a17746',
          accent: '#c2412d',
        },
      },
      {
        id: 'eaves_cantilever',
        titleZh: 'Tier 3 - Cantilevered Eaves',
        subtitleJp: 'Nokisaki Eaves',
        startFloor: 12,
        craneSpeedX100: 205,
        perfectTolerancePx: 8,
        windGustX100: 50,
        blockWidthPx: 150,
        comboHealStreak: 4,
        woodPalette: {
          top: '#d9b08c',
          front: '#b57b52',
          side: '#805133',
          accent: '#d97706',
        },
      },
      {
        id: 'pagoda_crown',
        titleZh: 'Tier 4 - Golden Pagoda Crown',
        subtitleJp: 'Sorin Spire',
        startFloor: 19,
        craneSpeedX100: 230,
        perfectTolerancePx: 8,
        windGustX100: 70,
        blockWidthPx: 148,
        comboHealStreak: 4,
        woodPalette: {
          top: '#ecd28c',
          front: '#c9a148',
          side: '#916e27',
          accent: '#991b1b',
        },
      },
    ],
    feel: {
      hitstopMs: 0,
      particleBurstEnabled: false,
      synthAudioEnabled: false,
      neonSlopCount: 0,
      hasVisualGuides: false,
      themeMode: 'rookie_slop',
    },
    coachingLog: [],
    evolutionStats: {
      z3RejectionsHealed: 0,
      oralLessonsRecorded: 0,
      exemplarsAccepted: 0,
      exemplarsBlockedByCamel: 0,
      crystallizedZeroTokenHits: 0,
      skillLifecycleState: 'none',
    },
  };
}
