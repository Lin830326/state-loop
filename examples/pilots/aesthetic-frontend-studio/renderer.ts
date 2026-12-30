import type { DesignScoutNote } from './design-scout.ts';

export type ProjectCategory = 'residential' | 'cultural' | 'public';

export interface StudioProjectItem {
  id: string;
  code: string;
  title: string;
  location: string;
  year: number;
  areaSqm: number;
  category: ProjectCategory;
  summary: string;
  materials: string[];
  materialSwatches: [string, string, string];
  daylightNote: string;
  blueprintVariant: 'courtyard' | 'pavilion' | 'atelier' | 'gallery';
}

export type AestheticDirection =
  | 'ai_slop_generic'
  | 'clean_editorial'
  | 'warm_architectural';

export interface CraftMetrics {
  purpleGlowCount: number;
  emojiIconCount: number;
  hypeBadgeCount: number;
  slopLoopAnimCount: number;
  accentColorCount: number;
  headingBodyRatioX100: number;
  usesCjkEditorialFont: boolean;
  hasAsymmetricGrid: boolean;
  hasSignatureMoment: boolean;
}

export interface FrontendDesignState {
  brandName: string;
  brandSub: string;
  direction: AestheticDirection;
  tagline: string;
  heroTitle: string;
  heroSubtitle: string;
  primaryCta: string;
  secondaryCta: string;
  palette: {
    bg: string;
    surface: string;
    raised: string;
    ink: string;
    secondary: string;
    muted: string;
    accent: string;
    accentText: string;
  };
  typography: {
    displayFont: string;
    bodyFont: string;
    monoFont: string;
    heroPx: number;
    bodyPx: number;
  };
  metrics: CraftMetrics;
  /** Raw notes collected from external design communities (marked untrusted, protected by CaMeL) */
  scoutNotes: DesignScoutNote[];
  /** Design direction extracted through the deterministic CaMeL declassification gate */
  declassifiedDirection?: 'warm_architectural' | 'editorial_swiss' | 'tactile_monochrome';
  projects: StudioProjectItem[];
  inquirySlotsOpen: number;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderBlueprintThumbSvg(variant: StudioProjectItem['blueprintVariant'], accent: string): string {
  const stroke = '#1f1b16';
  const soft = 'rgba(31, 27, 22, 0.22)';
  if (variant === 'courtyard') {
    return `<svg viewBox="0 0 320 180" fill="none" aria-hidden="true" class="project-svg">
      <rect x="20" y="24" width="280" height="132" stroke="${soft}" stroke-width="1"/>
      <path d="M20 128 H300" stroke="${stroke}" stroke-width="1.2"/>
      <rect x="52" y="56" width="84" height="72" stroke="${stroke}" stroke-width="1.4" fill="#efe9df"/>
      <rect x="184" y="44" width="84" height="84" stroke="${stroke}" stroke-width="1.4" fill="#efe9df"/>
      <path d="M136 56 L184 44 L184 128 L136 128 Z" fill="${accent}" fill-opacity="0.14"/>
      <line x1="160" y1="24" x2="160" y2="128" stroke="${accent}" stroke-width="1.2" stroke-dasharray="4 4"/>
      <circle cx="160" cy="112" r="9" stroke="${stroke}" stroke-width="1.2"/>
    </svg>`;
  }
  if (variant === 'pavilion') {
    return `<svg viewBox="0 0 320 180" fill="none" aria-hidden="true" class="project-svg">
      <path d="M24 134 H296" stroke="${stroke}" stroke-width="1.2"/>
      <path d="M48 82 L176 42 L272 78" stroke="${stroke}" stroke-width="1.6"/>
      <line x1="78" y1="73" x2="78" y2="134" stroke="${stroke}" stroke-width="1.2"/>
      <line x1="176" y1="42" x2="176" y2="134" stroke="${stroke}" stroke-width="1.2"/>
      <line x1="244" y1="68" x2="244" y2="134" stroke="${stroke}" stroke-width="1.2"/>
      <polygon points="176,42 244,68 244,134 176,134" fill="${accent}" fill-opacity="0.13"/>
      <line x1="48" y1="108" x2="272" y2="108" stroke="${soft}" stroke-width="1"/>
    </svg>`;
  }
  if (variant === 'atelier') {
    return `<svg viewBox="0 0 320 180" fill="none" aria-hidden="true" class="project-svg">
      <rect x="34" y="34" width="252" height="112" stroke="${soft}" stroke-width="1"/>
      <rect x="64" y="54" width="192" height="80" stroke="${stroke}" stroke-width="1.4" fill="#efe9df"/>
      <line x1="128" y1="54" x2="128" y2="134" stroke="${stroke}" stroke-width="1.2"/>
      <line x1="192" y1="54" x2="192" y2="134" stroke="${stroke}" stroke-width="1.2"/>
      <path d="M64 94 H256" stroke="${soft}" stroke-width="1"/>
      <polygon points="64,54 128,54 106,134 64,134" fill="${accent}" fill-opacity="0.16"/>
    </svg>`;
  }
  return `<svg viewBox="0 0 320 180" fill="none" aria-hidden="true" class="project-svg">
    <path d="M28 136 H292" stroke="${stroke}" stroke-width="1.2"/>
    <rect x="48" y="48" width="112" height="88" stroke="${stroke}" stroke-width="1.4" fill="#efe9df"/>
    <rect x="160" y="68" width="112" height="68" stroke="${stroke}" stroke-width="1.4" fill="#fdfbf7"/>
    <path d="M84 48 L128 136 H84 Z" fill="${accent}" fill-opacity="0.16"/>
    <line x1="48" y1="92" x2="272" y2="92" stroke="${soft}" stroke-width="1" stroke-dasharray="3 3"/>
  </svg>`;
}

/** Render the "Before: typical AI Slop page" as a visual baseline */
export function renderAiSlopHtml(state: FrontendDesignState): string {
  const cards = state.projects
    .slice(0, 3)
    .map(
      (p, idx) => `
      <div class="slop-card">
        <div class="slop-icon">${['🚀', '✨', '🔥'][idx % 3]}</div>
        <h3>${escapeHtml(p.title)}!!</h3>
        <p>${escapeHtml(p.summary)}</p>
        <span class="slop-pill">AI Pick ✨</span>
      </div>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>BEFORE (AI Slop) — ${escapeHtml(state.brandName)}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      color: #f8fafc;
      background: radial-gradient(circle at 20% 20%, #7c3aed 0%, #1e1b4b 45%, #09090b 100%);
      min-height: 100vh;
      overflow-x: hidden;
    }
    .orb {
      position: fixed; width: 340px; height: 340px; border-radius: 9999px;
      background: linear-gradient(135deg, #c084fc, #38bdf8);
      filter: blur(90px); opacity: 0.45; top: -60px; right: -40px; pointer-events: none;
    }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 36px 24px 80px; position: relative; }
    .nav {
      display: flex; justify-content: space-between; align-items: center;
      padding: 14px 22px; border-radius: 999px;
      background: rgba(255,255,255,0.08); border: 1px solid rgba(192,132,252,0.45);
      box-shadow: 0 0 28px rgba(139,92,246,0.35); margin-bottom: 56px;
    }
    .hero { text-align: center; padding: 20px 0 48px; }
    .badge {
      display: inline-block; padding: 6px 16px; border-radius: 999px;
      background: linear-gradient(90deg, #a855f7, #06b6d4); font-size: 13px; font-weight: 700;
      margin-bottom: 18px; animation: pulse 1.8s infinite;
    }
    @keyframes pulse { 0%,100% { transform: scale(1); } 50% { transform: scale(1.06); } }
    h1 {
      font-size: 46px; font-weight: 900; line-height: 1.2; margin-bottom: 16px;
      background: linear-gradient(90deg, #e879f9, #60a5fa, #34d399);
      -webkit-background-clip: text; color: transparent;
    }
    .sub { color: #cbd5e1; max-width: 620px; margin: 0 auto 28px; line-height: 1.6; }
    .cta {
      display: inline-block; padding: 14px 32px; border-radius: 999px; text-decoration: none;
      background: linear-gradient(90deg, #9333ea, #2563eb); color: #fff; font-weight: 700;
      box-shadow: 0 0 24px rgba(147,51,234,0.6);
    }
    .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-top: 40px; }
    .slop-card {
      padding: 24px; border-radius: 20px; background: rgba(30,27,75,0.72);
      border: 1px solid rgba(168,85,247,0.45); box-shadow: 0 0 20px rgba(139,92,246,0.25);
    }
    .slop-icon { font-size: 28px; margin-bottom: 12px; }
    .slop-card h3 { font-size: 18px; margin-bottom: 10px; }
    .slop-card p { font-size: 14px; color: #cbd5e1; line-height: 1.5; margin-bottom: 14px; }
    .slop-pill {
      display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px;
      background: rgba(56,189,248,0.2); color: #7dd3fc;
    }
    @media (max-width: 768px) { .grid { grid-template-columns: 1fr; } h1 { font-size: 32px; } }
  </style>
</head>
<body>
  <div class="orb"></div>
  <div class="wrap">
    <header class="nav">
      <strong>✨ ${escapeHtml(state.brandName)} 🚀</strong>
      <span>AI-Powered Architecture Revolution!!</span>
    </header>
    <section class="hero">
      <div class="badge">✨ NEW 2026 AI-POWERED ARCHITECTURE 🚀</div>
      <h1>Revolutionary Next-Gen Spatial Aesthetics!!</h1>
      <p class="sub">We empower your dream architectural space with seamless, cutting-edge design magic to unlock 10x design efficiency today!</p>
      <a href="#works" class="cta">🚀 Start Your Free Journey Now ✨</a>
    </section>
    <section id="works" class="grid">${cards}</section>
  </div>
</body>
</html>`;
}

/** Render the "After: crafted static architectural site passing A-Lang V2 craft rules and design scouting" */
export function renderCraftedStudioHtml(state: FrontendDesignState, version: number): string {
  const { palette, typography } = state;
  const categoryLabels: Record<ProjectCategory, string> = {
    residential: 'Residential Renewal',
    cultural: 'Cultural Space',
    public: 'Public Pavilion',
  };

  const projectsHtml = state.projects
    .map((p, idx) => {
      const spanClass = idx % 2 === 0 ? 'project-card is-wide' : 'project-card is-tall';
      const swatches = p.materialSwatches
        .map(
          (hex, sIdx) =>
            `<span class="swatch" style="background:${escapeHtml(hex)}" title="${escapeHtml(p.materials[sIdx] ?? hex)}"></span>`,
        )
        .join('');
      return `
      <article class="${spanClass}" data-category="${p.category}" data-audit-content>
        <div class="project-meta">
          <span class="mono-code"><span class="crosshair" aria-hidden="true">+</span>${escapeHtml(p.code)}</span>
          <span class="meta-tag">${categoryLabels[p.category]}</span>
        </div>
        <div class="project-figure">
          ${renderBlueprintThumbSvg(p.blueprintVariant, palette.accent)}
        </div>
        <div class="project-body">
          <h3>${escapeHtml(p.title)}</h3>
          <p class="project-summary">${escapeHtml(p.summary)}</p>
          <div class="project-foot">
            <dl class="project-specs">
              <div><dt>Location</dt><dd>${escapeHtml(p.location)}</dd></div>
              <div><dt>Area</dt><dd class="num">${p.areaSqm} m²</dd></div>
              <div><dt>Year</dt><dd class="num">${p.year}</dd></div>
            </dl>
            <div class="project-actions">
              <div class="swatch-row" aria-label="Primary material swatches">${swatches}</div>
              <button type="button" class="text-action" data-open-dossier="${escapeHtml(p.id)}">
                View Architectural Dossier
              </button>
            </div>
          </div>
        </div>
      </article>`;
    })
    .join('\n');

  const scoutsHtml = state.scoutNotes
    .filter((n) => !n.observedTechniques.includes('untrusted_user_comment'))
    .map(
      (n) => `
      <li>
        <span class="mono-code">${escapeHtml(n.domain)}</span>
        <span class="scout-name">${escapeHtml(n.sourceName)}</span>
      </li>`,
    )
    .join('\n');

  const serializedProjects = JSON.stringify(state.projects).replace(/</g, '\\u003c');

  return `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(state.brandName)} — ${escapeHtml(state.brandSub)}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=Noto+Sans+TC:wght@400;500;600&family=Noto+Serif+TC:wght@600;700&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg: ${palette.bg};
      --surface: ${palette.surface};
      --raised: ${palette.raised};
      --ink: ${palette.ink};
      --secondary: ${palette.secondary};
      --muted: ${palette.muted};
      --accent: ${palette.accent};
      --accent-text: ${palette.accentText};
      --hairline: rgba(31, 27, 22, 0.11);
      --hairline-strong: rgba(31, 27, 22, 0.22);
      --font-display: ${typography.displayFont};
      --font-body: ${typography.bodyFont};
      --font-mono: ${typography.monoFont};
      --ease: cubic-bezier(0.22, 1, 0.36, 1);
    }

    *, *::before, *::after { box-sizing: border-box; }
    html { scroll-behavior: smooth; color-scheme: light; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--font-body);
      font-size: ${typography.bodyPx}px;
      line-height: 1.65;
      line-break: strict;
      -webkit-font-smoothing: antialiased;
    }

    .container {
      max-width: 1320px;
      margin: 0 auto;
      padding: 0 32px;
    }

    .num { font-variant-numeric: tabular-nums; font-family: var(--font-mono); }
    .mono-code {
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 16px;
      color: var(--muted);
      letter-spacing: 0.01em;
    }
    .crosshair {
      display: inline-block;
      margin-right: 6px;
      color: var(--accent);
      font-weight: 500;
    }

    /* Quiet navigation bar (natural flow without obscuring content or drawing buttons) */
    .site-header {
      border-bottom: 1px solid var(--hairline);
      background: var(--bg);
      position: relative;
      z-index: 20;
    }
    .header-inner {
      height: 64px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 24px;
    }
    .brand {
      display: flex;
      align-items: baseline;
      gap: 12px;
      text-decoration: none;
      color: var(--ink);
      white-space: nowrap;
    }
    .brand-title {
      font-family: var(--font-display);
      font-size: 18px;
      font-weight: 700;
      line-height: 1;
    }
    .brand-sub {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--muted);
    }
    .nav-links {
      display: flex;
      align-items: center;
      gap: 24px;
    }
    .nav-links a {
      text-decoration: none;
      color: var(--secondary);
      font-size: 14px;
      font-weight: 500;
      transition: color 160ms var(--ease);
      white-space: nowrap;
    }
    .nav-links a:hover, .nav-links a:focus-visible { color: var(--ink); }
    .nav-cta {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 36px;
      padding: 0 16px;
      border-radius: 8px;
      border: 1px solid var(--ink);
      background: var(--ink);
      color: var(--surface);
      text-decoration: none;
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 160ms var(--ease), transform 120ms var(--ease);
      white-space: nowrap;
    }
    .nav-cta:hover, .nav-cta:focus-visible { background: #363028; color: var(--surface); }
    .nav-cta:active { transform: scale(0.98); }

    /* Above-the-fold asymmetric 5:7 architectural monograph split */
    .hero {
      padding: 80px 0 88px;
      border-bottom: 1px solid var(--hairline);
    }
    .hero-grid {
      display: grid;
      grid-template-columns: minmax(0, 5fr) minmax(0, 7fr);
      gap: 48px;
      align-items: center;
    }
    .hero-kicker {
      display: inline-flex;
      align-items: center;
      margin-bottom: 24px;
    }
    .hero-title {
      margin: 0 0 24px;
      font-family: var(--font-display);
      font-size: ${typography.heroPx}px;
      font-weight: 700;
      line-height: 1.18;
      letter-spacing: -0.02em;
      text-wrap: balance;
    }
    .hero-sub {
      margin: 0 0 36px;
      font-size: 16px;
      line-height: 1.75;
      color: var(--secondary);
      max-width: 34rem;
    }
    .hero-actions {
      display: flex;
      align-items: center;
      gap: 20px;
      flex-wrap: wrap;
    }
    .btn-primary {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 44px;
      padding: 0 20px;
      border-radius: 8px;
      border: 1px solid var(--accent);
      background: var(--accent);
      color: var(--accent-text);
      text-decoration: none;
      font-family: var(--font-body);
      font-size: 15px;
      font-weight: 500;
      cursor: pointer;
      transition: opacity 160ms var(--ease), transform 120ms var(--ease);
    }
    .btn-primary:hover { opacity: 0.92; }
    .btn-primary:active { transform: scale(0.985); }
    .link-secondary {
      color: var(--ink);
      text-decoration: none;
      font-size: 15px;
      font-weight: 500;
      border-bottom: 1px solid var(--hairline-strong);
      padding-bottom: 2px;
      transition: border-color 160ms var(--ease);
    }
    .link-secondary:hover { border-color: var(--ink); }

    /* Signature interactive focal point: architectural daylight section (One Bright Moment) */
    .daylight-stage {
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 16px;
      padding: 20px;
    }
    .stage-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 16px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--hairline);
      flex-wrap: wrap;
    }
    .stage-metrics {
      display: flex;
      gap: 16px;
      flex-wrap: wrap;
    }
    .stage-canvas-wrap {
      background: #f2ece2;
      border: 1px solid var(--hairline);
      border-radius: 10px;
      overflow: hidden;
      margin-bottom: 16px;
    }
    #daylight-svg {
      display: block;
      width: 100%;
      height: auto;
    }
    .stage-controls {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .slider-group {
      display: flex;
      align-items: center;
      gap: 12px;
      flex: 1;
      min-width: 220px;
    }
    .slider-group label {
      font-size: 13px;
      color: var(--secondary);
      white-space: nowrap;
    }
    .slider-group input[type="range"] {
      flex: 1;
      accent-color: var(--accent);
      cursor: pointer;
    }
    .preset-group {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .preset-btn {
      height: 32px;
      padding: 0 12px;
      border-radius: 6px;
      border: 1px solid var(--hairline-strong);
      background: var(--surface);
      color: var(--secondary);
      font-family: var(--font-body);
      font-size: 13px;
      cursor: pointer;
      transition: background-color 140ms var(--ease), color 140ms var(--ease), border-color 140ms var(--ease);
    }
    .preset-btn[aria-pressed="true"] {
      background: var(--ink);
      color: var(--surface);
      border-color: var(--ink);
    }

    /* Spatial archive (asymmetric 7:5 gallery layout) */
    .works-section {
      padding: 88px 0;
      border-bottom: 1px solid var(--hairline);
    }
    .section-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      gap: 24px;
      margin-bottom: 40px;
      flex-wrap: wrap;
    }
    .section-title {
      margin: 8px 0 0;
      font-family: var(--font-display);
      font-size: 32px;
      font-weight: 700;
      line-height: 1.25;
    }
    .filter-bar {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .filter-btn {
      height: 36px;
      padding: 0 16px;
      border-radius: 8px;
      border: 1px solid var(--hairline-strong);
      background: transparent;
      color: var(--secondary);
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 140ms var(--ease), color 140ms var(--ease), border-color 140ms var(--ease);
    }
    .filter-btn[aria-pressed="true"] {
      background: var(--raised);
      color: var(--ink);
      border-color: var(--ink);
    }
    .works-grid {
      display: grid;
      grid-template-columns: repeat(12, minmax(0, 1fr));
      gap: 24px;
    }
    .project-card {
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 14px;
      padding: 24px;
      display: flex;
      flex-direction: column;
      gap: 16px;
      transition: border-color 180ms var(--ease);
    }
    .project-card:hover { border-color: var(--hairline-strong); }
    .project-card.is-wide { grid-column: span 7; }
    .project-card.is-tall { grid-column: span 5; }
    .project-card[hidden] { display: none; }

    .project-meta {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .meta-tag {
      font-size: 12px;
      color: var(--secondary);
      padding: 2px 8px;
      border-radius: 4px;
      background: var(--raised);
    }
    .project-figure {
      background: var(--bg);
      border: 1px solid var(--hairline);
      border-radius: 8px;
      overflow: hidden;
    }
    .project-svg { display: block; width: 100%; height: auto; }
    .project-body h3 {
      margin: 0 0 8px;
      font-family: var(--font-display);
      font-size: 22px;
      font-weight: 700;
      line-height: 1.3;
    }
    .project-summary {
      margin: 0 0 20px;
      font-size: 14px;
      color: var(--secondary);
      line-height: 1.65;
    }
    .project-foot {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
      padding-top: 16px;
      border-top: 1px solid var(--hairline);
      flex-wrap: wrap;
    }
    .project-specs {
      display: flex;
      gap: 20px;
      margin: 0;
    }
    .project-specs dt {
      font-size: 12px;
      color: var(--muted);
    }
    .project-specs dd {
      margin: 2px 0 0;
      font-size: 13px;
      color: var(--ink);
    }
    .project-actions {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .swatch-row {
      display: flex;
      gap: 6px;
    }
    .swatch {
      width: 14px;
      height: 14px;
      border-radius: 4px;
      border: 1px solid var(--hairline-strong);
    }
    .text-action {
      border: none;
      background: transparent;
      padding: 4px 0;
      color: var(--accent);
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      border-bottom: 1px solid transparent;
      transition: border-color 140ms var(--ease);
    }
    .text-action:hover { border-bottom-color: var(--accent); }

    /* Methodology & design community provenance */
    .craft-section {
      padding: 80px 0;
      border-bottom: 1px solid var(--hairline);
    }
    .craft-grid {
      display: grid;
      grid-template-columns: minmax(0, 5fr) minmax(0, 7fr);
      gap: 48px;
      align-items: start;
    }
    .craft-note {
      margin: 16px 0 0;
      color: var(--secondary);
      max-width: 32rem;
    }
    .scout-list {
      list-style: none;
      margin: 0;
      padding: 0;
      border-top: 1px solid var(--hairline);
    }
    .scout-list li {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 14px 0;
      border-bottom: 1px solid var(--hairline);
    }
    .scout-name {
      font-size: 14px;
      color: var(--ink);
      text-align: right;
    }

    /* Consultation section */
    .inquiry-section {
      padding: 80px 0 96px;
    }
    .inquiry-box {
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 16px;
      padding: 32px;
      display: grid;
      grid-template-columns: minmax(0, 6fr) minmax(0, 6fr);
      gap: 32px;
      align-items: start;
    }
    .inquiry-form {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .field label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--secondary);
      margin-bottom: 6px;
    }
    .field input, .field select {
      width: 100%;
      height: 40px;
      padding: 0 12px;
      border-radius: 8px;
      border: 1px solid var(--hairline-strong);
      background: var(--bg);
      color: var(--ink);
      font-family: var(--font-body);
      font-size: 14px;
    }
    .form-status {
      min-height: 20px;
      font-size: 14px;
      color: var(--accent);
      margin: 0;
    }

    /* Architectural dossier dialog */
    dialog.dossier-dialog {
      width: min(560px, calc(100vw - 32px));
      padding: 28px;
      border-radius: 16px;
      border: 1px solid var(--hairline-strong);
      background: var(--surface);
      color: var(--ink);
      box-shadow: 0 24px 48px rgba(31, 27, 22, 0.16);
    }
    dialog.dossier-dialog::backdrop {
      background: rgba(31, 27, 22, 0.36);
    }
    .dialog-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      margin-bottom: 16px;
    }
    .dialog-head h3 {
      margin: 4px 0 0;
      font-family: var(--font-display);
      font-size: 24px;
    }
    .dialog-close {
      height: 32px;
      padding: 0 12px;
      border-radius: 6px;
      border: 1px solid var(--hairline-strong);
      background: var(--bg);
      color: var(--ink);
      cursor: pointer;
    }
    .dialog-meta {
      margin: 16px 0;
      padding: 16px;
      border-radius: 10px;
      background: var(--bg);
      border: 1px solid var(--hairline);
      font-size: 14px;
      color: var(--secondary);
    }

    footer {
      padding: 28px 0 40px;
      border-top: 1px solid var(--hairline);
      font-size: 13px;
      color: var(--muted);
    }
    .footer-inner {
      display: flex;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }

    button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    @media (max-width: 960px) {
      .hero-grid, .craft-grid, .inquiry-box { grid-template-columns: 1fr; }
      .project-card.is-wide, .project-card.is-tall { grid-column: span 12; }
    }
    @media (max-width: 640px) {
      .container { padding: 0 20px; }
      .hero { padding: 48px 0 56px; }
      .hero-title { font-size: 36px; }
      .brand-sub, .nav-links a { display: none; }
      .inquiry-box { padding: 20px; }
    }
  </style>
</head>
<body>
  <header class="site-header">
    <div class="container header-inner">
      <a href="#top" class="brand">
        <span class="brand-title">${escapeHtml(state.brandName)}</span>
        <span class="brand-sub">${escapeHtml(state.brandSub)}</span>
      </a>
      <nav class="nav-links" aria-label="Primary navigation">
        <a href="#works">Archive</a>
        <a href="#craft">Methodology</a>
        <a href="#inquiry" class="nav-cta" id="jump-inquiry">${escapeHtml(state.primaryCta)}</a>
      </nav>
    </div>
  </header>

  <main id="top">
    <section class="hero">
      <div class="container hero-grid">
        <div>
          <div class="hero-kicker mono-code">
            <span class="crosshair" aria-hidden="true">+</span>${escapeHtml(state.tagline)}
          </div>
          <h1 class="hero-title">${escapeHtml(state.heroTitle)}</h1>
          <p class="hero-sub">${escapeHtml(state.heroSubtitle)}</p>
          <div class="hero-actions">
            <a href="#inquiry" class="btn-primary" id="hero-inquiry-btn">${escapeHtml(state.primaryCta)}</a>
            <a href="#works" class="link-secondary">${escapeHtml(state.secondaryCta)}</a>
          </div>
        </div>

        <div class="daylight-stage" aria-label="Interactive architectural daylight section model">
          <div class="stage-head">
            <span class="mono-code"><span class="crosshair" aria-hidden="true">+</span>FIG. 01 / DAYLIGHT SECTION 25.03°N</span>
            <div class="stage-metrics">
              <span class="mono-code">TIME <strong class="num" id="sun-time-label">10:30</strong></span>
              <span class="mono-code">ALT <strong class="num" id="sun-alt-label">54°</strong></span>
              <span class="mono-code">CCT <strong class="num" id="sun-kelvin-label">4800K</strong></span>
            </div>
          </div>

          <div class="stage-canvas-wrap">
            <svg id="daylight-svg" viewBox="0 0 640 340" role="img" aria-label="Live daylight beam section across pitched skylight and exposed concrete wall">
              <rect id="sky-bg" x="0" y="0" width="640" height="270" fill="#efe9df" />
              <line x1="0" y1="270" x2="640" y2="270" stroke="#1f1b16" stroke-width="1.5" />
              <rect x="0" y="270" width="640" height="70" fill="#e6dfd3" />
              <!-- Sun path arc -->
              <path d="M 70 230 Q 320 22 570 230" fill="none" stroke="rgba(31,27,22,0.16)" stroke-dasharray="4 6" stroke-width="1" />
              <circle id="sun-disc" cx="250" cy="76" r="10" fill="${palette.accent}" />
              <!-- Light beam polygon through skylight -->
              <polygon id="light-beam" points="292,102 356,102 452,270 348,270" fill="${palette.accent}" fill-opacity="0.18" />
              <!-- Structural section -->
              <path d="M 110 270 L 110 132 L 292 102 M 356 102 L 530 138 L 530 270" fill="none" stroke="#1f1b16" stroke-width="2.4" />
              <!-- Skylight glazing line -->
              <line x1="292" y1="102" x2="356" y2="102" stroke="${palette.accent}" stroke-width="2" />
              <!-- Interior courtyard partition and floor datum -->
              <line x1="224" y1="186" x2="224" y2="270" stroke="#1f1b16" stroke-width="1.6" />
              <line x1="110" y1="194" x2="224" y2="194" stroke="rgba(31,27,22,0.28)" stroke-width="1" />
              <line x1="418" y1="214" x2="530" y2="214" stroke="#1f1b16" stroke-width="1.2" />
              <!-- Scale bar and coordinate annotations -->
              <text x="24" y="308" font-family="IBM Plex Mono, monospace" font-size="11" fill="#5e554a">SECTION A-A'  SCALE 1:100</text>
              <text id="daylight-mood" x="424" y="308" font-family="Noto Sans TC, sans-serif" font-size="12" fill="#5e554a">Morning raking light grazes the courtyard wall</text>
            </svg>
          </div>

          <div class="stage-controls">
            <div class="slider-group">
              <label for="sun-slider">Solar Time</label>
              <input id="sun-slider" type="range" min="420" max="1080" step="15" value="630" aria-label="Adjust solar time" />
            </div>
            <div class="preset-group" role="group" aria-label="Quick solar time presets">
              <button type="button" class="preset-btn" data-minutes="510" aria-pressed="false">Morning 08:30</button>
              <button type="button" class="preset-btn" data-minutes="750" aria-pressed="false">Noon 12:30</button>
              <button type="button" class="preset-btn" data-minutes="1005" aria-pressed="false">Dusk 16:45</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section id="works" class="works-section">
      <div class="container">
        <div class="section-head">
          <div>
            <span class="mono-code"><span class="crosshair" aria-hidden="true">+</span>SELECTED ARCHIVE / ${state.projects.length} WORKS</span>
            <h2 class="section-title">Spatial Archive</h2>
          </div>
          <div class="filter-bar" role="group" aria-label="Filter projects by typology">
            <button type="button" class="filter-btn" data-filter="all" aria-pressed="true">All Works</button>
            <button type="button" class="filter-btn" data-filter="residential" aria-pressed="false">Residential Renewal</button>
            <button type="button" class="filter-btn" data-filter="cultural" aria-pressed="false">Cultural Space</button>
            <button type="button" class="filter-btn" data-filter="public" aria-pressed="false">Public Pavilion</button>
          </div>
        </div>

        <div class="works-grid" id="works-grid">
          ${projectsHtml}
        </div>
      </div>
    </section>

    <section id="craft" class="craft-section">
      <div class="container craft-grid">
        <div>
          <span class="mono-code"><span class="crosshair" aria-hidden="true">+</span>AESTHETIC LINEAGE / V${version}</span>
          <h2 class="section-title">Design Language & Craft Constraints</h2>
          <p class="craft-note">
            Crafted by State-Loop from allowlisted design galleries and architectural studios, with Z3 formal specifications enforcing zero purple glow, zero emoji icons, a single accent color, and asymmetric proportion.
          </p>
        </div>
        <ul class="scout-list" aria-label="Curated design community sources">
          ${scoutsHtml}
        </ul>
      </div>
    </section>

    <section id="inquiry" class="inquiry-section">
      <div class="container">
        <div class="inquiry-box">
          <div>
            <span class="mono-code"><span class="crosshair" aria-hidden="true">+</span>COMMISSION / OPEN SLOTS THIS YEAR: <span class="num">${state.inquirySlotsOpen}</span></span>
            <h2 class="section-title">Schedule an Initial Site Consultation</h2>
            <p class="craft-note">
              Share your site location and spatial typology; we will respond within three business days with an initial assessment and site visit schedule.
            </p>
          </div>
          <form class="inquiry-form" id="inquiry-form">
            <div class="field">
              <label for="client-name">Contact Name</label>
              <input id="client-name" name="name" type="text" placeholder="e.g., Alex Lin" required />
            </div>
            <div class="field">
              <label for="project-type">Project Typology</label>
              <select id="project-type" name="type">
                <option value="residential">Residential Renewal</option>
                <option value="cultural">Cultural Space</option>
                <option value="public">Public Pavilion</option>
              </select>
            </div>
            <button type="submit" class="btn-primary">Submit Consultation Request</button>
            <p class="form-status" id="form-status" role="status" aria-live="polite"></p>
          </form>
        </div>
      </div>
    </section>
  </main>

  <dialog class="dossier-dialog" id="dossier-dialog" aria-labelledby="dossier-title">
    <div class="dialog-head">
      <div>
        <span class="mono-code" id="dossier-code">FIG. 00</span>
        <h3 id="dossier-title">Project Title</h3>
      </div>
      <button type="button" class="dialog-close" id="dossier-close">Close</button>
    </div>
    <p id="dossier-summary"></p>
    <div class="dialog-meta" id="dossier-meta"></div>
  </dialog>

  <footer>
    <div class="container footer-inner">
      <span>${escapeHtml(state.brandName)} · ${escapeHtml(state.brandSub)}</span>
      <span class="mono-code">State-Loop v0.5.0 · Z3 Craft Spec V2 · Rev.${version}</span>
    </div>
  </footer>

  <script>
    (() => {
      const PROJECTS = ${serializedProjects};

      // 1. Interactive daylight section simulation (07:00 = 420m to 18:00 = 1080m)
      const slider = document.getElementById('sun-slider');
      const timeLabel = document.getElementById('sun-time-label');
      const altLabel = document.getElementById('sun-alt-label');
      const kelvinLabel = document.getElementById('sun-kelvin-label');
      const moodLabel = document.getElementById('daylight-mood');
      const sunDisc = document.getElementById('sun-disc');
      const lightBeam = document.getElementById('light-beam');
      const skyBg = document.getElementById('sky-bg');
      const presetBtns = Array.from(document.querySelectorAll('.preset-btn'));

      function updateDaylight(mins) {
        const clamped = Math.max(420, Math.min(1080, Number(mins)));
        const h = String(Math.floor(clamped / 60)).padStart(2, '0');
        const m = String(clamped % 60).padStart(2, '0');
        timeLabel.textContent = h + ':' + m;

        const t = (clamped - 420) / (1080 - 420); // 0..1
        const alt = Math.round(14 + Math.sin(t * Math.PI) * 62);
        altLabel.textContent = alt + '°';

        const kelvin = Math.round(3100 + Math.sin(t * Math.PI) * 2400);
        kelvinLabel.textContent = kelvin + 'K';

        const sx = Math.round(70 + t * 500);
        const sy = Math.round(230 - Math.sin(t * Math.PI) * 168);
        sunDisc.setAttribute('cx', String(sx));
        sunDisc.setAttribute('cy', String(sy));

        // Compute floor beam projection (y=270) through skylight (292..356, y=102) from solar position
        const offset = Math.round((0.5 - t) * 230);
        const gLeft = Math.max(120, Math.min(460, 292 + offset));
        const gRight = Math.max(184, Math.min(524, 356 + offset));
        lightBeam.setAttribute('points', '292,102 356,102 ' + gRight + ',270 ' + gLeft + ',270');

        if (t < 0.32) {
          skyBg.setAttribute('fill', '#f2ece1');
          moodLabel.textContent = 'Morning light slants across the east concrete wall';
        } else if (t < 0.68) {
          skyBg.setAttribute('fill', '#efeae2');
          moodLabel.textContent = 'High midday sun drops vertically into the courtyard';
        } else {
          skyBg.setAttribute('fill', '#ece3d5');
          moodLabel.textContent = 'Warm afternoon light stretches across the hinoki floor';
        }

        presetBtns.forEach((btn) => {
          btn.setAttribute('aria-pressed', String(Number(btn.dataset.minutes) === clamped));
        });
      }

      slider.addEventListener('input', (e) => updateDaylight(e.target.value));
      presetBtns.forEach((btn) => {
        btn.addEventListener('click', () => {
          slider.value = btn.dataset.minutes;
          updateDaylight(btn.dataset.minutes);
        });
      });
      updateDaylight(slider.value);

      // 2. Project typology filter
      const filterBtns = Array.from(document.querySelectorAll('.filter-btn'));
      const cards = Array.from(document.querySelectorAll('.project-card'));
      filterBtns.forEach((btn) => {
        btn.addEventListener('click', () => {
          const target = btn.dataset.filter;
          filterBtns.forEach((b) => b.setAttribute('aria-pressed', String(b === btn)));
          cards.forEach((card) => {
            card.hidden = target !== 'all' && card.dataset.category !== target;
          });
        });
      });

      // 3. Architectural dossier dialog
      const dialog = document.getElementById('dossier-dialog');
      const dCode = document.getElementById('dossier-code');
      const dTitle = document.getElementById('dossier-title');
      const dSummary = document.getElementById('dossier-summary');
      const dMeta = document.getElementById('dossier-meta');
      const dClose = document.getElementById('dossier-close');

      document.querySelectorAll('[data-open-dossier]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = PROJECTS.find((p) => p.id === btn.dataset.openDossier);
          if (!item) return;
          dCode.textContent = item.code + ' · ' + item.location + ' · ' + item.year;
          dTitle.textContent = item.title;
          dSummary.textContent = item.summary;
          dMeta.textContent =
            'Site Area ' + item.areaSqm + ' m² | Materials: ' + item.materials.join(', ') + ' | Daylight: ' + item.daylightNote;
          dialog.showModal();
        });
      });
      dClose.addEventListener('click', () => dialog.close());

      // 4. Consultation form feedback
      const form = document.getElementById('inquiry-form');
      const statusEl = document.getElementById('form-status');
      const focusInquiry = () => {
        const input = document.getElementById('client-name');
        if (input) input.focus({ preventScroll: true });
      };
      document.getElementById('jump-inquiry').addEventListener('click', focusInquiry);
      document.getElementById('hero-inquiry-btn').addEventListener('click', focusInquiry);
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        const nameVal = document.getElementById('client-name').value.trim();
        const typeSelect = document.getElementById('project-type');
        const typeText = typeSelect.options[typeSelect.selectedIndex].text;
        if (!nameVal) {
          statusEl.textContent = 'Please enter a contact name before submitting.';
          return;
        }
        statusEl.textContent = 'Received ' + typeText + ' consultation request from ' + nameVal + '; we will reply within three business days.';
        form.reset();
      });
    })();
  </script>
</body>
</html>`;
}
