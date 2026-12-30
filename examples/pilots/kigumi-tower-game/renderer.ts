import type { KigumiGameState } from './types.ts';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');
}

/**
 * Renders the zero-dependency playable 2.5D Japanese timber-stacking game "KIGUMI TOWER":
 *   - One-click live toggle between "Mentor-Tuned (Veteran v2)" and "Rookie Baseline (Uncoached v1)"
 *   - Web Audio API pentatonic woodblock/joinery synth (zero audio assets, zero CDN)
 *   - 48ms hit-stop, sawdust/gold-leaf particles, tumbling offcuts, crosswind indicator, and vertical alignment guides
 *   - Right panel displays the full State-Loop mentorship log (Z3 verification, CaMeL anti-poisoning, e-Process promotion, 0-token crystallization)
 */
export function renderKigumiTowerHtml(state: KigumiGameState, version: number): string {
  const payload = safeJsonForScript({
    version,
    veteran: {
      label: 'Mentor-Tuned (Veteran v2)',
      tiers: state.tiers,
      feel: state.feel,
    },
    rookie: state.rookieBaselineSnapshot ?? {
      label: 'Rookie Baseline (Uncoached v1)',
      tiers: state.tiers.map((t) => ({
        ...t,
        craneSpeedX100: 295,
        perfectTolerancePx: 4,
        windGustX100: 80,
        blockWidthPx: 124,
        comboHealStreak: 8,
      })),
      feel: {
        hitstopMs: 0,
        particleBurstEnabled: false,
        synthAudioEnabled: false,
        neonSlopCount: 2,
        hasVisualGuides: false,
        themeMode: 'rookie_slop',
      },
    },
    coachingLog: state.coachingLog,
    evolutionStats: state.evolutionStats,
  });

  const stats = state.evolutionStats;
  const logCardsHtml = state.coachingLog
    .map((entry) => {
      const speakerLabel =
        entry.speaker === 'mentor'
          ? 'Mentor Guidance'
          : entry.speaker === 'apprentice'
            ? 'Apprentice Agent'
            : 'Z3 / Kernel Judge';
      return `<article class="log-card" data-speaker="${escapeHtml(entry.speaker)}" data-phase="${escapeHtml(entry.phase)}">
        <div class="log-meta">
          <span class="speaker-tag speaker-${escapeHtml(entry.speaker)}">${escapeHtml(speakerLabel)}</span>
          <span class="mech-tag">${escapeHtml(entry.mechanism)}</span>
        </div>
        <h4>${escapeHtml(entry.headline)}</h4>
        <p>${escapeHtml(entry.message)}</p>
      </article>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>KIGUMI TOWER — State-Loop Mentorship &amp; Evolution Playtest</title>
  <style>
    :root {
      --washi: #f6f1e7;
      --washi-card: #fbf8f1;
      --washi-line: #dfd5c3;
      --ink: #1f1b16;
      --ink-muted: #5d5347;
      --hinoki: #c9975b;
      --hanko: #c23b2b;
      --hanko-dark: #9c2b1e;
      --pine: #2f5d47;
      --gold: #b88424;
      --shadow: 0 14px 36px rgba(31, 27, 22, 0.08);
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      font-family: "Noto Serif TC", "PingFang TC", "Microsoft JhengHei", system-ui, sans-serif;
      background:
        radial-gradient(circle at 12% 8%, rgba(201, 151, 91, 0.14), transparent 36%),
        radial-gradient(circle at 88% 18%, rgba(194, 59, 43, 0.08), transparent 32%),
        var(--washi);
      color: var(--ink);
      line-height: 1.55;
      min-height: 100vh;
    }

    .page-shell {
      max-width: 1220px;
      margin: 0 auto;
      padding: 20px 18px 48px;
    }

    header.site-header {
      position: relative;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      padding-bottom: 18px;
      margin-bottom: 22px;
      border-bottom: 1px solid var(--washi-line);
    }

    .brand-block {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .hanko-seal {
      width: 44px;
      height: 44px;
      border: 2px solid var(--hanko);
      color: var(--hanko);
      border-radius: 6px;
      display: grid;
      place-items: center;
      font-weight: 800;
      font-size: 16px;
      letter-spacing: 1px;
      line-height: 1.05;
      background: rgba(194, 59, 43, 0.05);
      flex-shrink: 0;
    }

    .brand-text h1 {
      margin: 0;
      font-size: clamp(1.3rem, 2.4vw, 1.85rem);
      letter-spacing: 0.04em;
      font-weight: 800;
    }

    .brand-text p {
      margin: 2px 0 0;
      font-size: 0.88rem;
      color: var(--ink-muted);
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
    }

    .mode-switcher {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }

    .btn {
      appearance: none;
      border: 1px solid var(--washi-line);
      background: var(--washi-card);
      color: var(--ink);
      padding: 9px 14px;
      border-radius: 8px;
      font-size: 0.88rem;
      font-weight: 700;
      cursor: pointer;
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
      transition: transform 0.12s ease, background 0.15s ease, border-color 0.15s ease;
    }

    .btn:hover {
      border-color: var(--hinoki);
      transform: translateY(-1px);
    }

    .btn:active {
      transform: translateY(1px);
    }

    .btn-primary {
      background: var(--hanko);
      border-color: var(--hanko);
      color: #fffdf8;
    }

    .btn-primary:hover {
      background: var(--hanko-dark);
      border-color: var(--hanko-dark);
    }

    .btn-active {
      background: var(--ink);
      border-color: var(--ink);
      color: var(--washi);
    }

    .btn-active-rookie {
      background: #432b5e;
      border-color: #7c3aed;
      color: #f5f3ff;
    }

    .workspace-grid {
      display: grid;
      grid-template-columns: minmax(0, 1.15fr) minmax(320px, 0.85fr);
      gap: 22px;
      align-items: start;
    }

    @media (max-width: 920px) {
      .workspace-grid {
        grid-template-columns: 1fr;
      }
    }

    .stage-panel {
      background: var(--washi-card);
      border: 1px solid var(--washi-line);
      border-radius: 14px;
      padding: 16px;
      box-shadow: var(--shadow);
    }

    .hud-strip {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }

    @media (max-width: 520px) {
      .hud-strip {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    .hud-box {
      background: #f2eadc;
      border: 1px solid #e4d9c6;
      border-radius: 10px;
      padding: 8px 10px;
    }

    .hud-label {
      display: block;
      font-size: 0.72rem;
      color: var(--ink-muted);
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
    }

    .hud-value {
      display: block;
      font-size: 1.25rem;
      font-weight: 800;
      font-variant-numeric: tabular-nums;
      margin-top: 2px;
    }

    .canvas-frame {
      position: relative;
      border-radius: 12px;
      overflow: hidden;
      border: 1px solid #d8ccb8;
      background: #efe6d5;
    }

    canvas#kigumi-canvas {
      display: block;
      width: 100%;
      height: auto;
      aspect-ratio: 640 / 520;
      cursor: pointer;
      touch-action: manipulation;
    }

    .action-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-top: 12px;
    }

    .action-left {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }

    .status-banner {
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 10px;
      background: #f2eadc;
      border-left: 3px solid var(--hanko);
      font-size: 0.86rem;
      color: var(--ink);
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
    }

    .feel-compare-strip {
      margin-top: 12px;
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 8px;
    }

    .feel-pill {
      background: var(--washi);
      border: 1px solid var(--washi-line);
      border-radius: 8px;
      padding: 8px 10px;
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
      font-size: 0.78rem;
    }

    .feel-pill strong {
      display: block;
      font-size: 0.92rem;
      color: var(--ink);
      margin-top: 2px;
    }

    .mentor-panel {
      background: var(--washi-card);
      border: 1px solid var(--washi-line);
      border-radius: 14px;
      padding: 18px;
      box-shadow: var(--shadow);
    }

    .panel-title-row {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 12px;
    }

    .panel-title-row h2 {
      margin: 0;
      font-size: 1.12rem;
      font-weight: 800;
    }

    .version-chip {
      font-size: 0.76rem;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      padding: 3px 8px;
      border-radius: 999px;
      background: rgba(47, 93, 71, 0.12);
      color: var(--pine);
      font-weight: 700;
    }

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
      margin-bottom: 14px;
    }

    .stat-tile {
      background: var(--washi);
      border: 1px solid var(--washi-line);
      border-radius: 9px;
      padding: 9px 10px;
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
    }

    .stat-tile span {
      display: block;
      font-size: 0.74rem;
      color: var(--ink-muted);
    }

    .stat-tile strong {
      display: block;
      font-size: 1.02rem;
      margin-top: 2px;
      color: var(--ink);
    }

    .filter-row {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 12px;
    }

    .filter-btn {
      padding: 6px 10px;
      font-size: 0.78rem;
    }

    .log-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
      max-height: 470px;
      overflow-y: auto;
      padding-right: 4px;
    }

    .log-card {
      background: var(--washi);
      border: 1px solid var(--washi-line);
      border-radius: 10px;
      padding: 11px 12px;
      font-family: system-ui, -apple-system, "Microsoft JhengHei", sans-serif;
    }

    .log-card.is-hidden {
      display: none;
    }

    .log-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      margin-bottom: 5px;
    }

    .speaker-tag {
      font-size: 0.72rem;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 6px;
    }

    .speaker-mentor {
      background: rgba(194, 59, 43, 0.12);
      color: var(--hanko-dark);
    }

    .speaker-apprentice {
      background: rgba(47, 93, 71, 0.12);
      color: var(--pine);
    }

    .speaker-kernel_z3 {
      background: rgba(184, 132, 36, 0.14);
      color: #7c5612;
    }

    .mech-tag {
      font-size: 0.7rem;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      color: var(--ink-muted);
    }

    .log-card h4 {
      margin: 0 0 4px;
      font-size: 0.9rem;
    }

    .log-card p {
      margin: 0;
      font-size: 0.82rem;
      color: var(--ink-muted);
    }
  </style>
</head>
<body>
  <div class="page-shell">
    <header class="site-header">
      <div class="brand-block">
        <div class="hanko-seal" aria-hidden="true">KI<br />GU</div>
        <div class="brand-text">
          <h1>KIGUMI TOWER</h1>
          <p>State-Loop Mentorship Playtest: toggle between Uncoached Rookie v1 and Mentor-Tuned Veteran v2 to feel the difference</p>
        </div>
      </div>
      <div class="mode-switcher" role="group" aria-label="Game version comparison switch">
        <button id="btn-mode-veteran" type="button" class="btn btn-active">Mentor-Tuned (Veteran v2)</button>
        <button id="btn-mode-rookie" type="button" class="btn">Rookie Baseline (Uncoached v1)</button>
      </div>
    </header>

    <main class="workspace-grid">
      <section class="stage-panel" aria-label="Interactive tower stacking stage">
        <div class="hud-strip">
          <div class="hud-box">
            <span class="hud-label">Floors</span>
            <span id="hud-floor" class="hud-value">0 F</span>
          </div>
          <div class="hud-box">
            <span class="hud-label">Score</span>
            <span id="hud-score" class="hud-value">0</span>
          </div>
          <div class="hud-box">
            <span class="hud-label">Perfect Streak</span>
            <span id="hud-combo" class="hud-value">0 x</span>
          </div>
          <div class="hud-box">
            <span class="hud-label">Best Score</span>
            <span id="hud-best" class="hud-value">0</span>
          </div>
        </div>

        <div class="canvas-frame">
          <canvas id="kigumi-canvas" width="640" height="520" aria-label="Kigumi Tower game canvas"></canvas>
        </div>

        <div class="action-bar">
          <div class="action-left">
            <button id="btn-drop" type="button" class="btn btn-primary">Drop Beam [SPACE]</button>
            <button id="btn-restart" type="button" class="btn">Rebuild Tower</button>
            <button id="btn-audio" type="button" class="btn">Audio: ON</button>
          </div>
          <span id="tier-indicator" class="version-chip">Tier 1 · Stone Base</span>
        </div>

        <div id="status-banner" class="status-banner" role="status" aria-live="polite">
          Loaded [Mentor-Tuned v2]: press Space or click the canvas to drop the first beam. Land 4 PERFECTs in a row to restore beam width!
        </div>

        <div class="feel-compare-strip">
          <div class="feel-pill">
            Perfect Window
            <strong id="spec-tolerance">12 px</strong>
          </div>
          <div class="feel-pill">
            Hit-stop / Particles
            <strong id="spec-hitstop">48 ms / ON</strong>
          </div>
          <div class="feel-pill">
            Pentatonic Audio / Guides
            <strong id="spec-audio">ON / Visible</strong>
          </div>
        </div>
      </section>

      <aside class="mentor-panel" aria-label="State-Loop Mentorship Log">
        <div class="panel-title-row">
          <h2>Mentorship &amp; Kernel Evolution Log</h2>
          <span class="version-chip">StateKernel v${version}</span>
        </div>

        <div class="stats-grid">
          <div class="stat-tile">
            <span>Mentor Notes (manual_note)</span>
            <strong>${stats.oralLessonsRecorded} notes</strong>
          </div>
          <div class="stat-tile">
            <span>CaMeL Exemplars Accepted / Blocked</span>
            <strong>${stats.exemplarsAccepted} pass / ${stats.exemplarsBlockedByCamel} blocked</strong>
          </div>
          <div class="stat-tile">
            <span>Skill Pack Statistical Gate</span>
            <strong>${escapeHtml(stats.skillLifecycleState)}</strong>
          </div>
          <div class="stat-tile">
            <span>0-Token Crystallization Hits</span>
            <strong>${stats.crystallizedZeroTokenHits} hits (0 tok)</strong>
          </div>
        </div>

        <div class="filter-row" role="group" aria-label="Filter coaching log">
          <button type="button" class="btn filter-btn btn-active" data-filter="all">All Events</button>
          <button type="button" class="btn filter-btn" data-filter="mentor">Mentor Only</button>
          <button type="button" class="btn filter-btn" data-filter="apprentice">Apprentice Only</button>
          <button type="button" class="btn filter-btn" data-filter="kernel_z3">Z3 Judge Only</button>
        </div>

        <div id="coaching-log-list" class="log-list">
          ${logCardsHtml}
        </div>
      </aside>
    </main>
  </div>

  <script>
    const GAME_DATA = ${payload};

    const canvas = document.getElementById('kigumi-canvas');
    const ctx = canvas.getContext('2d');
    const W = canvas.width;
    const H = canvas.height;
    const BLOCK_H = 30;
    const BASE_Y = 445;

    const hudFloor = document.getElementById('hud-floor');
    const hudScore = document.getElementById('hud-score');
    const hudCombo = document.getElementById('hud-combo');
    const hudBest = document.getElementById('hud-best');
    const tierIndicator = document.getElementById('tier-indicator');
    const statusBanner = document.getElementById('status-banner');
    const specTolerance = document.getElementById('spec-tolerance');
    const specHitstop = document.getElementById('spec-hitstop');
    const specAudio = document.getElementById('spec-audio');
    const btnVeteran = document.getElementById('btn-mode-veteran');
    const btnRookie = document.getElementById('btn-mode-rookie');
    const btnDrop = document.getElementById('btn-drop');
    const btnRestart = document.getElementById('btn-restart');
    const btnAudio = document.getElementById('btn-audio');

    let activeMode = 'veteran';
    let userAudioEnabled = true;
    let audioCtx = null;

    let stack = [];
    let current = null;
    let offcuts = [];
    let particles = [];
    let floaters = [];
    let score = 0;
    let combo = 0;
    let gameOver = false;
    let hitstopRemainMs = 0;
    let cameraY = 0;
    let targetCameraY = 0;
    let shakePower = 0;
    let windPhase = 0;
    let lastTime = performance.now();

    function getActiveProfile() {
      return activeMode === 'veteran' ? GAME_DATA.veteran : GAME_DATA.rookie;
    }

    function getBestKey() {
      return activeMode === 'veteran' ? 'kigumi_best_veteran' : 'kigumi_best_rookie';
    }

    function loadBest() {
      try {
        return Number(localStorage.getItem(getBestKey()) || '0') || 0;
      } catch {
        return 0;
      }
    }

    function saveBest(val) {
      try {
        localStorage.setItem(getBestKey(), String(val));
      } catch {
        // ignore storage quota errors
      }
    }

    function getTierForFloor(floor) {
      const tiers = getActiveProfile().tiers;
      let picked = tiers[0];
      for (const t of tiers) {
        if (floor >= t.startFloor) picked = t;
      }
      return picked;
    }

    // Japanese pentatonic Web Audio synthesizer (zero external audio files)
    const PENTATONIC_HZ = [261.63, 293.66, 329.63, 392.0, 440.0, 523.25, 587.33, 659.25, 783.99];
    function playWoodSound(kind, streak) {
      const feel = getActiveProfile().feel;
      if (!userAudioEnabled || !feel.synthAudioEnabled) return;
      try {
        const AC = window.AudioContext || window.webkitAudioContext;
        if (!AC) return;
        if (!audioCtx) audioCtx = new AC();
        if (audioCtx.state === 'suspended') audioCtx.resume();
        const now = audioCtx.currentTime;

        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.connect(gain);
        gain.connect(audioCtx.destination);

        if (kind === 'perfect') {
          const hz = PENTATONIC_HZ[Math.min(PENTATONIC_HZ.length - 1, Math.max(0, streak - 1))];
          osc.type = 'triangle';
          osc.frequency.setValueAtTime(hz, now);
          osc.frequency.exponentialRampToValueAtTime(hz * 1.02, now + 0.16);
          gain.gain.setValueAtTime(0.18, now);
          gain.gain.exponentialRampToValueAtTime(0.001, now + 0.28);
          osc.start(now);
          osc.stop(now + 0.29);
        } else if (kind === 'land') {
          osc.type = 'sine';
          osc.frequency.setValueAtTime(190, now);
          osc.frequency.exponentialRampToValueAtTime(115, now + 0.09);
          gain.gain.setValueAtTime(0.14, now);
          gain.gain.exponentialRampToValueAtTime(0.001, now + 0.11);
          osc.start(now);
          osc.stop(now + 0.12);
        } else if (kind === 'fail') {
          osc.type = 'sawtooth';
          osc.frequency.setValueAtTime(160, now);
          osc.frequency.exponentialRampToValueAtTime(75, now + 0.24);
          gain.gain.setValueAtTime(0.11, now);
          gain.gain.exponentialRampToValueAtTime(0.001, now + 0.26);
          osc.start(now);
          osc.stop(now + 0.27);
        }
      } catch {
        // ignore audio policy errors
      }
    }

    function spawnParticles(cx, cy, width, isPerfect, palette) {
      if (!getActiveProfile().feel.particleBurstEnabled) return;
      const count = isPerfect ? 26 : 10;
      for (let i = 0; i < count; i += 1) {
        const angle = -Math.PI * Math.random();
        const speed = (isPerfect ? 90 : 45) + Math.random() * 140;
        particles.push({
          x: cx + (Math.random() - 0.5) * width,
          y: cy,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed - 35,
          size: isPerfect ? 3 + Math.random() * 3.5 : 2 + Math.random() * 2.5,
          color: isPerfect && i % 3 === 0 ? '#e5b94c' : i % 2 === 0 ? palette.top : palette.accent,
          life: 1,
          decay: 1.5 + Math.random() * 0.9,
        });
      }
    }

    function addFloater(text, x, y, color) {
      floaters.push({ text, x, y, color, life: 1 });
    }

    function updateSpecBadges() {
      const profile = getActiveProfile();
      const floor = Math.max(1, stack.length);
      const tier = getTierForFloor(floor);
      const feel = profile.feel;
      specTolerance.textContent = tier.perfectTolerancePx + ' px';
      specHitstop.textContent = feel.hitstopMs + ' ms / ' + (feel.particleBurstEnabled ? 'ON' : 'OFF');
      specAudio.textContent =
        (feel.synthAudioEnabled ? 'ON' : 'OFF') + ' / ' + (feel.hasVisualGuides ? 'Visible' : 'Hidden');
      tierIndicator.textContent = tier.titleZh + ' (' + tier.subtitleJp + ')';
    }

    function updateHud() {
      const floorsBuilt = Math.max(0, stack.length - 1);
      hudFloor.textContent = floorsBuilt + ' F';
      hudScore.textContent = String(score);
      hudCombo.textContent = combo + ' x';
      const best = Math.max(loadBest(), score);
      if (score > loadBest()) saveBest(score);
      hudBest.textContent = String(best);
      updateSpecBadges();
    }

    function spawnNextBlock() {
      const prev = stack[stack.length - 1];
      const nextFloor = stack.length;
      const tier = getTierForFloor(nextFloor);
      const dir = nextFloor % 2 === 1 ? 1 : -1;
      const startX = dir === 1 ? 48 : W - 48 - prev.w;
      const speedPx = (tier.craneSpeedX100 / 100) * 142;

      current = {
        x: startX,
        y: prev.y - BLOCK_H,
        w: prev.w,
        dir,
        speed: speedPx,
        tier,
      };
      targetCameraY = Math.max(0, (stack.length - 6) * BLOCK_H);
      updateHud();
    }

    function resetGame(customBanner) {
      const profile = getActiveProfile();
      const baseTier = profile.tiers[0];
      const baseW = baseTier.blockWidthPx;
      stack = [
        {
          x: (W - baseW) / 2,
          y: BASE_Y,
          w: baseW,
          tier: baseTier,
          perfect: false,
        },
      ];
      offcuts = [];
      particles = [];
      floaters = [];
      score = 0;
      combo = 0;
      gameOver = false;
      hitstopRemainMs = 0;
      cameraY = 0;
      targetCameraY = 0;
      shakePower = 0;
      spawnNextBlock();
      statusBanner.textContent =
        customBanner ||
        (activeMode === 'veteran'
          ? 'Loaded [Mentor-Tuned v2]: press Space or click the canvas to drop the first beam. Land 4 PERFECTs in a row to restore beam width!'
          : 'Loaded [Rookie Baseline v1]: no hit-stop, no audio or alignment guides, tight 4px tolerance, and fast crane speed — experience the uncoached baseline!');
    }

    function dropCurrentBlock() {
      if (gameOver) {
        resetGame('Fresh foundation! Try to build even higher.');
        return;
      }
      if (!current) return;

      const prev = stack[stack.length - 1];
      const feel = getActiveProfile().feel;
      const tier = current.tier;
      const delta = current.x - prev.x;
      const absDelta = Math.abs(delta);

      // Complete miss: collapse and game over
      if (absDelta >= prev.w) {
        offcuts.push({
          x: current.x,
          y: current.y,
          w: current.w,
          vx: delta > 0 ? 75 : -75,
          vy: 20,
          angle: 0,
          vAngle: delta > 0 ? 2.4 : -2.4,
          palette: tier.woodPalette,
        });
        current = null;
        gameOver = true;
        shakePower = 8;
        playWoodSound('fail', 0);
        statusBanner.textContent =
          'Beam missed the joint! Reached ' +
          (stack.length - 1) +
          ' floors with score ' +
          score +
          '. Press "Rebuild Tower" or Space to play again!';
        updateHud();
        return;
      }

      // PERFECT check (protected by .alang Z3 perfect_tolerance_px)
      if (absDelta <= tier.perfectTolerancePx) {
        combo += 1;
        let nextW = prev.w;
        let healed = false;
        if (combo > 0 && combo % tier.comboHealStreak === 0 && nextW < tier.blockWidthPx + 18) {
          nextW = Math.min(tier.blockWidthPx + 18, nextW + 14);
          healed = true;
        }
        const snappedX = prev.x - (nextW - prev.w) / 2;
        stack.push({
          x: snappedX,
          y: current.y,
          w: nextW,
          tier,
          perfect: true,
        });
        const bonus = 100 + combo * 25;
        score += bonus;
        hitstopRemainMs = feel.hitstopMs;
        shakePower = feel.hitstopMs > 0 ? 4.2 : 0;
        spawnParticles(snappedX + nextW / 2, current.y + BLOCK_H, nextW, true, tier.woodPalette);
        addFloater(
          healed ? 'PERFECT JOINT! Width +14px' : 'PERFECT +' + bonus,
          snappedX + nextW / 2,
          current.y - 8,
          '#c23b2b',
        );
        playWoodSound('perfect', combo);
        statusBanner.textContent = healed
          ? 'Combo x' + combo + '! Beam width restored by +14px — keep the rhythm!'
          : 'Clean mortise lock! Current streak: ' + combo + 'x (tolerance ' + tier.perfectTolerancePx + 'px).';
      } else {
        combo = 0;
        const overlapStart = Math.max(prev.x, current.x);
        const overlapEnd = Math.min(prev.x + prev.w, current.x + current.w);
        const overlapW = Math.max(12, overlapEnd - overlapStart);
        const cutW = current.w - overlapW;
        const cutX = delta > 0 ? overlapEnd : current.x;

        if (cutW > 2) {
          offcuts.push({
            x: cutX,
            y: current.y,
            w: cutW,
            vx: delta > 0 ? 68 : -68,
            vy: -30,
            angle: 0,
            vAngle: delta > 0 ? 2.2 : -2.2,
            palette: tier.woodPalette,
          });
        }

        stack.push({
          x: overlapStart,
          y: current.y,
          w: overlapW,
          tier,
          perfect: false,
        });
        const gained = 40;
        score += gained;
        spawnParticles(overlapStart + overlapW / 2, current.y + BLOCK_H, overlapW, false, tier.woodPalette);
        addFloater('Trim -' + Math.round(cutW) + 'px', overlapStart + overlapW / 2, current.y - 8, '#5d5347');
        playWoodSound('land', 0);
        statusBanner.textContent =
          'Beam trimmed by ' + Math.round(cutW) + 'px; remaining width: ' + Math.round(overlapW) + 'px.';
      }

      spawnNextBlock();
    }

    function drawTimberBlock(x, y, w, h, palette, isRookie, isPerfect) {
      const depth = 9;
      if (isRookie) {
        // Uncoached rookie mode: cold purple-black cyber blocks (AI Slop contrast)
        ctx.fillStyle = '#3b1d5e';
        ctx.fillRect(x, y, w, h);
        ctx.strokeStyle = '#a855f7';
        ctx.lineWidth = 2;
        ctx.strokeRect(x + 1, y + 1, w - 2, h - 2);
        return;
      }

      // 2.5D Japanese timber top bevel (perspective thickness)
      ctx.fillStyle = palette.top;
      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.lineTo(x + depth, y - depth * 0.55);
      ctx.lineTo(x + w + depth, y - depth * 0.55);
      ctx.lineTo(x + w, y);
      ctx.closePath();
      ctx.fill();

      // Right side depth face
      ctx.fillStyle = palette.side;
      ctx.beginPath();
      ctx.moveTo(x + w, y);
      ctx.lineTo(x + w + depth, y - depth * 0.55);
      ctx.lineTo(x + w + depth, y + h - depth * 0.55);
      ctx.lineTo(x + w, y + h);
      ctx.closePath();
      ctx.fill();

      // Front hinoki face
      ctx.fillStyle = palette.front;
      ctx.fillRect(x, y, w, h);

      // Subtle wood grain lines
      ctx.strokeStyle = 'rgba(72, 48, 24, 0.16)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x + 6, y + h * 0.34);
      ctx.lineTo(x + w - 6, y + h * 0.34);
      ctx.moveTo(x + 12, y + h * 0.68);
      ctx.lineTo(x + w - 10, y + h * 0.68);
      ctx.stroke();

      // Decorative mortise-and-tenon mark
      ctx.fillStyle = palette.accent;
      ctx.fillRect(x + w / 2 - 4, y + h / 2 - 3, 8, 6);

      if (isPerfect) {
        ctx.strokeStyle = 'rgba(229, 185, 76, 0.85)';
        ctx.lineWidth = 1.6;
        ctx.strokeRect(x + 0.8, y + 0.8, w - 1.6, h - 1.6);
      }
    }

    function renderFrame(now) {
      const rawDt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;

      if (hitstopRemainMs > 0) {
        hitstopRemainMs = Math.max(0, hitstopRemainMs - rawDt * 1000);
      } else {
        windPhase += rawDt * 1.9;
        cameraY += (targetCameraY - cameraY) * Math.min(1, rawDt * 7);
        shakePower *= Math.pow(0.02, rawDt);

        if (current && !gameOver) {
          const windPx = (current.tier.windGustX100 / 100) * Math.sin(windPhase) * 34;
          current.x += (current.dir * current.speed + windPx) * rawDt;
          if (current.x <= 26) {
            current.x = 26;
            current.dir = 1;
          } else if (current.x + current.w >= W - 26) {
            current.x = W - 26 - current.w;
            current.dir = -1;
          }
        }

        for (const cut of offcuts) {
          cut.x += cut.vx * rawDt;
          cut.y += cut.vy * rawDt;
          cut.vy += 580 * rawDt;
          cut.angle += cut.vAngle * rawDt;
        }
        offcuts = offcuts.filter((c) => c.y - cameraY < H + 120);

        for (const p of particles) {
          p.x += p.vx * rawDt;
          p.y += p.vy * rawDt;
          p.vy += 320 * rawDt;
          p.life -= p.decay * rawDt;
        }
        particles = particles.filter((p) => p.life > 0);

        for (const f of floaters) {
          f.y -= 36 * rawDt;
          f.life -= 1.05 * rawDt;
        }
        floaters = floaters.filter((f) => f.life > 0);
      }

      const profile = getActiveProfile();
      const feel = profile.feel;
      const isRookie = feel.themeMode === 'rookie_slop';

      // Background sky gradient shifts with altitude
      if (isRookie) {
        const g = ctx.createLinearGradient(0, 0, 0, H);
        g.addColorStop(0, '#130c24');
        g.addColorStop(1, '#23133d');
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, W, H);
      } else {
        const altitudeRatio = Math.min(1, (stack.length - 1) / 24);
        const g = ctx.createLinearGradient(0, 0, 0, H);
        g.addColorStop(0, altitudeRatio > 0.65 ? '#e4d5bc' : '#f4ecdc');
        g.addColorStop(1, '#e8dcc7');
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, W, H);

        // Washi architectural drafting grid
        ctx.strokeStyle = 'rgba(130, 112, 88, 0.11)';
        ctx.lineWidth = 1;
        for (let gx = 40; gx < W; gx += 40) {
          ctx.beginPath();
          ctx.moveTo(gx, 0);
          ctx.lineTo(gx, H);
          ctx.stroke();
        }
        for (let gy = (cameraY % 40); gy < H; gy += 40) {
          ctx.beginPath();
          ctx.moveTo(0, gy);
          ctx.lineTo(W, gy);
          ctx.stroke();
        }

        // Distant crimson sun motif
        ctx.fillStyle = 'rgba(194, 59, 43, 0.12)';
        ctx.beginPath();
        ctx.arc(W - 110, 108, 48, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.save();
      const sx = (Math.random() - 0.5) * shakePower;
      const sy = (Math.random() - 0.5) * shakePower;
      ctx.translate(sx, cameraY + sy);

      // Ground stone base
      ctx.fillStyle = isRookie ? '#2f1a4d' : '#c9bda8';
      ctx.fillRect(0, BASE_Y + BLOCK_H, W, 120);

      // Mentor redline: vertical hairline alignment guides
      if (feel.hasVisualGuides && stack.length > 0 && current && !gameOver) {
        const top = stack[stack.length - 1];
        ctx.save();
        ctx.setLineDash([4, 5]);
        ctx.strokeStyle = 'rgba(194, 59, 43, 0.35)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(top.x, top.y - 110);
        ctx.lineTo(top.x, top.y);
        ctx.moveTo(top.x + top.w, top.y - 110);
        ctx.lineTo(top.x + top.w, top.y);
        ctx.stroke();
        ctx.restore();
      }

      // Draw stacked timber tower
      for (const b of stack) {
        drawTimberBlock(b.x, b.y, b.w, BLOCK_H, b.tier.woodPalette, isRookie, b.perfect);
      }

      // Draw crane cable and swinging beam
      if (current && !gameOver) {
        const cx = current.x + current.w / 2;
        ctx.strokeStyle = isRookie ? '#c084fc' : '#5d5347';
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.moveTo(cx, -cameraY);
        ctx.lineTo(cx, current.y);
        ctx.stroke();
        drawTimberBlock(current.x, current.y, current.w, BLOCK_H, current.tier.woodPalette, isRookie, false);
      }

      // Tumbling offcut pieces
      for (const cut of offcuts) {
        ctx.save();
        ctx.translate(cut.x + cut.w / 2, cut.y + BLOCK_H / 2);
        ctx.rotate(cut.angle);
        drawTimberBlock(-cut.w / 2, -BLOCK_H / 2, cut.w, BLOCK_H, cut.palette, isRookie, false);
        ctx.restore();
      }

      // Sawdust and gold-leaf particles
      for (const p of particles) {
        ctx.globalAlpha = Math.max(0, p.life);
        ctx.fillStyle = p.color;
        ctx.fillRect(p.x, p.y, p.size, p.size);
      }
      ctx.globalAlpha = 1;

      // Floating judgment text
      ctx.font = '700 15px system-ui, sans-serif';
      ctx.textAlign = 'center';
      for (const f of floaters) {
        ctx.globalAlpha = Math.max(0, f.life);
        ctx.fillStyle = isRookie ? '#e9d5ff' : f.color;
        ctx.fillText(f.text, f.x, f.y);
      }
      ctx.globalAlpha = 1;

      ctx.restore();

      // Top-right crosswind indicator (shown when visual guides are enabled)
      if (feel.hasVisualGuides && current && current.tier.windGustX100 > 0) {
        const windVal = Math.sin(windPhase) * (current.tier.windGustX100 / 100);
        ctx.fillStyle = 'rgba(31, 27, 22, 0.78)';
        ctx.font = '600 12px system-ui, sans-serif';
        ctx.textAlign = 'right';
        ctx.fillText(
          'Crosswind ' + (windVal >= 0 ? '-> ' : '<- ') + Math.abs(windVal).toFixed(2) + 'x',
          W - 18,
          28,
        );
      }

      // Top-left mode watermark
      ctx.textAlign = 'left';
      ctx.font = '700 12px system-ui, sans-serif';
      ctx.fillStyle = isRookie ? '#d8b4fe' : '#5d5347';
      ctx.fillText(profile.label, 16, 28);

      requestAnimationFrame(renderFrame);
    }

    // Event bindings
    canvas.addEventListener('pointerdown', () => dropCurrentBlock());
    btnDrop.addEventListener('click', () => dropCurrentBlock());
    btnRestart.addEventListener('click', () => resetGame('Foundation reset. Drop whenever ready!'));
    btnAudio.addEventListener('click', () => {
      userAudioEnabled = !userAudioEnabled;
      btnAudio.textContent = userAudioEnabled ? 'Audio: ON' : 'Audio: Muted';
      statusBanner.textContent = userAudioEnabled
        ? 'Pentatonic woodblock audio enabled.'
        : 'Audio muted.';
    });

    btnVeteran.addEventListener('click', () => {
      activeMode = 'veteran';
      btnVeteran.className = 'btn btn-active';
      btnRookie.className = 'btn';
      resetGame('Switched to [Mentor-Tuned v2]: enjoy 48ms hit-stop, pentatonic audio, sawdust particles, and a forgiving 12px joinery window!');
    });

    btnRookie.addEventListener('click', () => {
      activeMode = 'rookie';
      btnRookie.className = 'btn btn-active-rookie';
      btnVeteran.className = 'btn';
      resetGame('Switched to [Rookie Baseline v1]: uncoached build with purple blocks, no audio, no hit-stop, and a harsh 4px window!');
    });

    window.addEventListener('keydown', (e) => {
      if (e.code === 'Space' || e.code === 'Enter') {
        if (document.activeElement && document.activeElement.tagName === 'BUTTON') return;
        e.preventDefault();
        dropCurrentBlock();
      }
    });

    // Mentorship log filter buttons
    const filterButtons = Array.from(document.querySelectorAll('.filter-btn'));
    const logCards = Array.from(document.querySelectorAll('.log-card'));
    for (const fb of filterButtons) {
      fb.addEventListener('click', () => {
        const target = fb.getAttribute('data-filter') || 'all';
        for (const b of filterButtons) b.classList.remove('btn-active');
        fb.classList.add('btn-active');
        let visibleCount = 0;
        for (const card of logCards) {
          const sp = card.getAttribute('data-speaker');
          const show = target === 'all' || sp === target;
          card.classList.toggle('is-hidden', !show);
          if (show) visibleCount += 1;
        }
        statusBanner.textContent =
          'Filtered mentorship log to "' + fb.textContent + '" (' + visibleCount + ' entries shown).';
      });
    }

    resetGame();
    requestAnimationFrame(renderFrame);
  </script>
</body>
</html>`;
}
