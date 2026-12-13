import type { MarketPulseState } from './data.ts';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * 鮮價誌 FRESH LENS v2 — 日式精簡 2.5D 真實攝影行銷網站編譯器
 *
 * 經由「複刻 → 理解 → 學習 → 應用」臨摹循環吸收台灣知名企業行銷官網（Newscan）與日式極簡 2.5D 設計系統：
 * - 以 6 張統一自然窗光的真實日系生鮮攝影取代冰冷抽象 3D 幾何柱
 * - 採日式「間（Ma）」和紙留白 ＋ 縱排漢字視覺錨點 ＋ 2.5D 三層視差景深（底層攝影 × 中層準星引線 × 頂層浮空價格字卡）
 * - 結合 GSAP ScrollTrigger 滾動轉場、原生 View Transitions API 字卡平滑切換與可中斷打字機小白解讀
 */
export function renderMarketPulseHtml(state: MarketPulseState, revision: number): string {
  const safeDataJson = JSON.stringify({
    channels: state.channels,
    products: state.products.map((p) => ({
      ...p,
      // CaMeL 防護：絕不把 untrusted 外部爬蟲原始備註渲染進公開前端
      scrapedFeedNote: undefined,
    })),
    seasonalEvents: state.seasonalEvents,
    quizItems: state.quizItems,
  }).replace(/</g, '\\u003c');

  const channelTabsHtml = state.channels
    .map(
      (c, idx) =>
        `<button type="button" class="loc-btn" data-channel="${c.id}" aria-pressed="${idx === 1 ? 'true' : 'false'}">${escapeHtml(c.shortName)}</button>`,
    )
    .join('\n');

  const shelfItemsHtml = state.products
    .map(
      (p, idx) => `
      <button type="button" class="shelf-tile" data-product="${p.id}" aria-pressed="${idx === 0 ? 'true' : 'false'}">
        <span class="tile-thumb-wrap">
          <img src="${escapeHtml(p.imagePath)}" alt="${escapeHtml(p.name)}" class="tile-thumb" loading="lazy" />
        </span>
        <span class="tile-meta">
          <span class="tile-name">${escapeHtml(p.name)}</span>
          <span class="tile-cat">${escapeHtml(p.categoryLabel)}</span>
        </span>
      </button>`,
    )
    .join('\n');

  const channelCardsHtml = state.channels
    .map(
      (c, idx) => `
      <button type="button" class="channel-card reveal-card" data-channel-card="${c.id}" aria-pressed="${idx === 0 ? 'true' : 'false'}">
        <span class="mono-meta">CH. 0${idx + 1}</span>
        <h3>${escapeHtml(c.name)}</h3>
        <p class="channel-tag">${escapeHtml(c.tag)}</p>
        <span class="channel-spread">${escapeHtml(c.avgSpreadNote)}</span>
      </button>`,
    )
    .join('\n');

  const monthButtonsHtml = state.seasonalEvents
    .map(
      (ev, idx) => `
      <button type="button" class="month-chip" data-month="${ev.month}" aria-pressed="${idx === 7 ? 'true' : 'false'}">
        <span class="num">${String(ev.month).padStart(2, '0')}月</span>
        <span class="month-delta num ${ev.deltaYoYPct > 0 ? 'is-up' : 'is-down'}">${ev.deltaYoYPct > 0 ? '+' : ''}${ev.deltaYoYPct}%</span>
      </button>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(state.appName)} ${escapeHtml(state.appEnglish)} — 一拍就懂的五大通路買菜比價 App</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Noto+Sans+TC:wght@400;500;600&family=Noto+Serif+TC:wght@600;700&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg: #f6f3ec;
      --surface: #fdfcf9;
      --raised: #ede8dd;
      --deep: #161b17;
      --ink: #1a1f1b;
      --secondary: #4c554e;
      --muted: #707972;
      --hairline: rgba(26, 31, 27, 0.10);
      --hairline-strong: rgba(26, 31, 27, 0.22);
      --accent: #b85d19;
      --good: #1f7a4d;
      --good-bg: #e7f3ec;
      --warn: #c43d27;
      --warn-bg: #faeae7;
      --font-display: 'Noto Serif TC', Georgia, serif;
      --font-body: 'Noto Sans TC', -apple-system, sans-serif;
      --font-mono: 'IBM Plex Mono', ui-monospace, monospace;
      --ease: cubic-bezier(0.22, 1, 0.36, 1);
    }

    *, *::before, *::after { box-sizing: border-box; }
    html { scroll-behavior: smooth; color-scheme: light; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--font-body);
      font-size: 15px;
      line-height: 1.65;
      line-break: strict;
      -webkit-font-smoothing: antialiased;
    }

    .container {
      max-width: 1320px;
      margin: 0 auto;
      padding: 0 32px;
    }
    .num { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
    .mono-meta {
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 16px;
      color: var(--muted);
      letter-spacing: 0.02em;
    }

    /* 安靜的日式頂部導覽列（自然流，絕不遮擋內容） */
    .topbar {
      border-bottom: 1px solid var(--hairline);
      background: var(--bg);
    }
    .topbar-inner {
      min-height: 68px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      padding: 12px 0;
      flex-wrap: wrap;
    }
    .brand {
      display: flex;
      align-items: baseline;
      gap: 10px;
      text-decoration: none;
      color: var(--ink);
    }
    .brand-zh {
      font-family: var(--font-display);
      font-size: 21px;
      font-weight: 700;
      line-height: 1;
    }
    .brand-en {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--muted);
    }
    .nav-group {
      display: flex;
      align-items: center;
      gap: 22px;
      flex-wrap: wrap;
    }
    .nav-group a {
      text-decoration: none;
      color: var(--secondary);
      font-size: 14px;
      font-weight: 500;
      transition: color 150ms var(--ease);
    }
    .nav-group a:hover { color: var(--ink); }
    .nav-download {
      display: inline-flex;
      align-items: center;
      height: 36px;
      padding: 0 16px;
      border-radius: 8px;
      background: var(--ink);
      color: var(--surface) !important;
      font-size: 13px !important;
      transition: background-color 150ms var(--ease), transform 110ms var(--ease);
    }
    .nav-download:hover { background: #2f3831; }
    .savings-hud {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      height: 36px;
      padding: 0 14px;
      border-radius: 8px;
      background: var(--surface);
      border: 1px solid var(--hairline-strong);
      color: var(--secondary);
      font-size: 13px;
    }
    .savings-hud strong { color: var(--good); font-weight: 600; }

    /* ======================================================================
       Chapter 1：日式精簡首屏 — 大幅留白 ＋ 縱排漢字 ＋ 2.5D 真實攝影鏡頭舞台
       ====================================================================== */
    .hero-section {
      padding: 56px 0 88px;
      border-bottom: 1px solid var(--hairline);
    }
    .hero-banner {
      display: grid;
      grid-template-columns: minmax(0, 8fr) minmax(0, 4fr) auto;
      gap: 32px;
      align-items: end;
      margin-bottom: 36px;
    }
    .hero-kicker {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 16px;
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--accent);
    }
    .kicker-line {
      width: 24px;
      height: 1px;
      background: var(--accent);
    }
    h1.hero-title {
      margin: 0;
      font-family: var(--font-display);
      font-size: 54px;
      font-weight: 700;
      line-height: 1.18;
      letter-spacing: -0.02em;
      text-wrap: balance;
    }
    .hero-title .accent-word { color: var(--accent); }
    .hero-sub {
      margin: 0;
      color: var(--secondary);
      font-size: 15px;
      line-height: 1.8;
    }
    .vertical-stamp {
      writing-mode: vertical-rl;
      font-family: var(--font-display);
      font-size: 13px;
      letter-spacing: 0.36em;
      color: var(--muted);
      padding-left: 14px;
      border-left: 1px solid var(--hairline-strong);
      user-select: none;
    }

    /* 場景定位與對比基準控制列 */
    .control-ribbon {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 14px 20px;
      border-radius: 14px;
      background: var(--surface);
      border: 1px solid var(--hairline);
      margin-bottom: 24px;
      flex-wrap: wrap;
    }
    .ribbon-cluster {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .ribbon-label {
      font-size: 13px;
      font-weight: 500;
      color: var(--muted);
      margin-right: 4px;
    }
    .loc-btn, .basis-btn {
      height: 34px;
      padding: 0 14px;
      border-radius: 8px;
      border: 1px solid var(--hairline-strong);
      background: var(--bg);
      color: var(--secondary);
      font-family: var(--font-body);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 150ms var(--ease), color 150ms var(--ease), border-color 150ms var(--ease), transform 100ms var(--ease);
    }
    .loc-btn:active, .basis-btn:active { transform: scale(0.97); }
    .loc-btn[aria-pressed="true"] {
      background: var(--ink);
      color: var(--surface);
      border-color: var(--ink);
    }
    .basis-btn[aria-pressed="true"] {
      background: var(--accent);
      color: #fff;
      border-color: var(--accent);
    }

    /* 主互動舞台：左 7（日式 2.5D 真實食材攝影觀景窗）＋ 右 5（彈出式漲跌診斷字卡） */
    .scanner-grid {
      display: grid;
      grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
      gap: 28px;
      align-items: stretch;
    }
    .photo-lens-column {
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .stage-25d {
      position: relative;
      aspect-ratio: 16 / 10;
      border-radius: 18px;
      background: var(--raised);
      border: 1px solid var(--hairline-strong);
      overflow: hidden;
      perspective: 1100px;
      box-shadow: 0 18px 40px rgba(26, 31, 27, 0.08);
    }
    /* Layer 0：真實雜誌攝影（2.5D 底層視差） */
    .stage-photo-layer {
      position: absolute;
      inset: -4%;
      transition: transform 280ms var(--ease);
      will-change: transform;
    }
    .stage-photo {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
      transition: opacity 280ms var(--ease), transform 420ms var(--ease);
      view-transition-name: active-food-photo;
    }
    .stage-vignette {
      position: absolute;
      inset: 0;
      background: linear-gradient(
        180deg,
        rgba(22, 27, 23, 0.28) 0%,
        rgba(22, 27, 23, 0.0) 30%,
        rgba(22, 27, 23, 0.04) 68%,
        rgba(22, 27, 23, 0.42) 100%
      );
      pointer-events: none;
    }

    /* Layer 1：細緻鏡頭對焦框 ＋ 掃描線 ＋ 食材精準座標針 */
    .reticle-corner {
      position: absolute;
      width: 22px;
      height: 22px;
      border-color: rgba(255, 255, 255, 0.85);
      border-style: solid;
      pointer-events: none;
    }
    .rc-tl { top: 18px; left: 18px; border-width: 1.5px 0 0 1.5px; }
    .rc-tr { top: 18px; right: 18px; border-width: 1.5px 1.5px 0 0; }
    .rc-bl { bottom: 18px; left: 18px; border-width: 0 0 1.5px 1.5px; }
    .rc-br { bottom: 18px; right: 18px; border-width: 0 1.5px 1.5px 0; }

    .scan-beam {
      position: absolute;
      left: 0;
      right: 0;
      top: 0;
      height: 2px;
      background: rgba(255, 255, 255, 0.92);
      box-shadow: 0 0 12px rgba(255, 255, 255, 0.55);
      opacity: 0;
      pointer-events: none;
    }
    .lens-top-bar {
      position: absolute;
      top: 18px;
      left: 48px;
      right: 48px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-family: var(--font-mono);
      font-size: 11px;
      color: rgba(255, 255, 255, 0.92);
      pointer-events: none;
      text-shadow: 0 1px 4px rgba(0, 0, 0, 0.35);
    }

    /* Layer 2：2.5D 浮空景深標註（隨滑鼠錯層位移，產生立體書般的手感） */
    .stage-overlay-25d {
      position: absolute;
      inset: 0;
      pointer-events: none;
      transition: transform 220ms var(--ease);
      will-change: transform;
    }
    .hotspot-pin {
      position: absolute;
      left: 58%;
      top: 48%;
      transform: translate(-50%, -50%);
      display: flex;
      align-items: center;
      gap: 10px;
      transition: left 360ms var(--ease), top 360ms var(--ease);
    }
    .pin-dot {
      width: 12px;
      height: 12px;
      border-radius: 50%;
      background: #fff;
      border: 2.5px solid var(--accent);
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.25);
    }
    .pin-stem {
      width: 28px;
      height: 1px;
      background: rgba(255, 255, 255, 0.88);
    }
    .pin-tag {
      padding: 5px 10px;
      border-radius: 6px;
      background: rgba(253, 252, 249, 0.94);
      border: 1px solid rgba(26, 31, 27, 0.14);
      color: var(--ink);
      font-size: 12px;
      font-weight: 500;
      white-space: nowrap;
      box-shadow: 0 8px 20px rgba(22, 27, 23, 0.16);
    }

    /* 左下角浮空 2.5D 即時價格浮卡（模擬手機鏡頭 AR 疊層） */
    .floating-lens-card {
      position: absolute;
      left: 22px;
      bottom: 22px;
      padding: 12px 16px;
      border-radius: 12px;
      background: rgba(253, 252, 249, 0.94);
      backdrop-filter: blur(8px);
      border: 1px solid rgba(26, 31, 27, 0.12);
      box-shadow: 0 14px 28px rgba(22, 27, 23, 0.18);
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .flc-badge {
      padding: 4px 10px;
      border-radius: 6px;
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 600;
    }
    .flc-badge.is-good { background: var(--good-bg); color: var(--good); }
    .flc-badge.is-warn { background: var(--warn-bg); color: var(--warn); }
    .flc-copy {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .flc-title { font-size: 13px; font-weight: 600; color: var(--ink); }
    .flc-sub { font-size: 11px; color: var(--secondary); font-family: var(--font-mono); }

    /* 真實縮圖貨架選單 */
    .shelf-row-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 13px;
      color: var(--secondary);
    }
    .scan-next-btn {
      height: 32px;
      padding: 0 14px;
      border-radius: 8px;
      border: 1px solid var(--hairline-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: var(--font-body);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 140ms var(--ease), transform 100ms var(--ease);
    }
    .scan-next-btn:hover { background: var(--raised); }
    .scan-next-btn:active { transform: scale(0.97); }
    .shelf-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 10px;
    }
    .shelf-tile {
      text-align: left;
      padding: 8px;
      border-radius: 12px;
      border: 1px solid var(--hairline);
      background: var(--surface);
      color: var(--ink);
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 10px;
      transition: border-color 150ms var(--ease), background-color 150ms var(--ease), transform 110ms var(--ease);
    }
    .shelf-tile:hover { border-color: var(--hairline-strong); transform: translateY(-1px); }
    .shelf-tile:active { transform: scale(0.98); }
    .shelf-tile[aria-pressed="true"] {
      border-color: var(--ink);
      background: var(--raised);
    }
    .tile-thumb-wrap {
      width: 52px;
      height: 44px;
      border-radius: 7px;
      overflow: hidden;
      flex-shrink: 0;
      background: var(--raised);
    }
    .tile-thumb {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }
    .tile-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
    .tile-name { font-size: 13px; font-weight: 600; color: var(--ink); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .tile-cat { font-size: 11px; color: var(--muted); }

    /* 右側彈出式漲跌分析字卡（View Transitions + 打字機） */
    .price-card {
      background: var(--surface);
      border: 1px solid var(--hairline-strong);
      border-radius: 18px;
      padding: 26px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 18px;
      view-transition-name: active-price-card;
    }
    .card-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--hairline);
    }
    .card-title {
      margin: 4px 0 2px;
      font-family: var(--font-display);
      font-size: 28px;
      font-weight: 700;
      line-height: 1.2;
    }
    .verdict-pill {
      padding: 6px 12px;
      border-radius: 8px;
      font-family: var(--font-mono);
      font-size: 13px;
      font-weight: 600;
      white-space: nowrap;
    }
    .verdict-pill.is-good { background: var(--good-bg); color: var(--good); }
    .verdict-pill.is-warn { background: var(--warn-bg); color: var(--warn); }

    .price-hero-row {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .big-price {
      font-family: var(--font-mono);
      font-size: 46px;
      font-weight: 600;
      line-height: 1;
      letter-spacing: -0.02em;
    }
    .price-compare-meta {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      font-size: 13px;
      color: var(--secondary);
    }

    .typewriter-box {
      padding: 16px;
      border-radius: 12px;
      background: var(--bg);
      border: 1px solid var(--hairline);
      min-height: 114px;
    }
    .tw-label {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--accent);
      margin-bottom: 6px;
      display: block;
    }
    .tw-text { margin: 0; font-size: 14px; line-height: 1.75; color: var(--ink); }
    .tw-cursor {
      display: inline-block;
      width: 2px;
      height: 14px;
      background: var(--accent);
      vertical-align: -2px;
      margin-left: 3px;
    }
    .swap-strip {
      padding: 12px 14px;
      border-radius: 10px;
      background: var(--raised);
      font-size: 13px;
      color: var(--secondary);
    }
    .swap-strip strong { color: var(--ink); }

    .mini-bars { display: flex; flex-direction: column; gap: 8px; }
    .bar-row {
      display: grid;
      grid-template-columns: 76px minmax(0, 1fr) 64px;
      align-items: center;
      gap: 10px;
      font-size: 13px;
    }
    .bar-track { height: 7px; border-radius: 4px; background: var(--raised); overflow: hidden; }
    .bar-fill {
      height: 100%;
      border-radius: 4px;
      background: #8f968f;
      transition: width 360ms var(--ease), background-color 200ms var(--ease);
    }
    .bar-fill.is-best { background: var(--good); }
    .bar-fill.is-current { background: var(--accent); }
    .bar-price { text-align: right; font-weight: 500; }

    .card-actions { display: flex; gap: 10px; flex-wrap: wrap; }
    .btn-basket {
      flex: 1;
      height: 44px;
      padding: 0 18px;
      border-radius: 10px;
      border: 1px solid var(--good);
      background: var(--good);
      color: #fff;
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: opacity 150ms var(--ease), transform 100ms var(--ease);
    }
    .btn-basket:hover { opacity: 0.92; }
    .btn-basket:active { transform: scale(0.98); }
    .btn-detail {
      height: 44px;
      padding: 0 16px;
      border-radius: 10px;
      border: 1px solid var(--hairline-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 140ms var(--ease);
    }
    .btn-detail:hover { background: var(--raised); }
    .basket-toast { margin: 0; min-height: 20px; font-size: 13px; color: var(--good); font-weight: 500; }

    /* ======================================================================
       Chapter 2：2.5D 滾動視差行銷故事帶（為什麼一年差一萬八）
       ====================================================================== */
    .story-section {
      padding: 96px 0;
      border-bottom: 1px solid var(--hairline);
    }
    .story-banner {
      display: grid;
      grid-template-columns: minmax(0, 5fr) minmax(0, 7fr);
      gap: 40px;
      align-items: center;
      margin-bottom: 56px;
    }
    .stat-hook {
      font-family: var(--font-mono);
      font-size: 56px;
      font-weight: 600;
      line-height: 1.05;
      color: var(--accent);
      margin: 10px 0 14px;
    }
    .story-cards {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 24px;
    }
    .story-card {
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 16px;
      overflow: hidden;
      display: flex;
      flex-direction: column;
      transition: transform 240ms var(--ease), border-color 180ms var(--ease);
    }
    .story-card:hover { transform: translateY(-4px); border-color: var(--hairline-strong); }
    .story-img-wrap {
      position: relative;
      aspect-ratio: 16 / 10;
      overflow: hidden;
      background: var(--raised);
    }
    .story-img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }
    .story-float-chip {
      position: absolute;
      right: 12px;
      bottom: 12px;
      padding: 5px 10px;
      border-radius: 6px;
      background: rgba(253, 252, 249, 0.94);
      border: 1px solid var(--hairline);
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 600;
      color: var(--ink);
    }
    .story-body { padding: 22px; }
    .story-body h3 {
      margin: 6px 0 8px;
      font-family: var(--font-display);
      font-size: 20px;
      font-weight: 700;
    }
    .story-body p { margin: 0; font-size: 14px; color: var(--secondary); line-height: 1.7; }

    /* Chapter 3 & 4：五通路攻略與季節波動儀 */
    .chapter-section {
      padding: 88px 0;
      border-bottom: 1px solid var(--hairline);
    }
    .chapter-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      gap: 24px;
      margin-bottom: 36px;
      flex-wrap: wrap;
    }
    .chapter-title {
      margin: 6px 0 0;
      font-family: var(--font-display);
      font-size: 34px;
      font-weight: 700;
      line-height: 1.25;
    }
    .chapter-sub { margin: 0; max-width: 34rem; color: var(--secondary); font-size: 15px; }

    .channel-cards-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .channel-card {
      text-align: left;
      padding: 20px;
      border-radius: 14px;
      border: 1px solid var(--hairline);
      background: var(--surface);
      color: var(--ink);
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 8px;
      transition: border-color 180ms var(--ease), background-color 180ms var(--ease), transform 140ms var(--ease);
    }
    .channel-card:hover { border-color: var(--hairline-strong); transform: translateY(-2px); }
    .channel-card[aria-pressed="true"] { border-color: var(--ink); background: var(--raised); }
    .channel-card h3 { margin: 0; font-family: var(--font-display); font-size: 19px; font-weight: 700; }
    .channel-tag { margin: 0; font-size: 13px; color: var(--accent); font-weight: 500; }
    .channel-spread { font-size: 12px; color: var(--secondary); line-height: 1.5; }

    .channel-drawer {
      background: var(--surface);
      border: 1px solid var(--hairline-strong);
      border-radius: 16px;
      padding: 28px;
      display: grid;
      grid-template-columns: minmax(0, 4fr) minmax(0, 8fr);
      gap: 28px;
      view-transition-name: channel-detail-card;
    }
    .drawer-title { margin: 6px 0 10px; font-family: var(--font-display); font-size: 26px; }
    .drawer-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
    .drawer-cell {
      padding: 16px;
      border-radius: 12px;
      background: var(--bg);
      border: 1px solid var(--hairline);
    }
    .drawer-cell h4 { margin: 0 0 8px; font-size: 13px; color: var(--muted); font-weight: 500; }
    .drawer-cell p { margin: 0; font-size: 14px; color: var(--ink); line-height: 1.65; }

    .seasonal-layout {
      display: grid;
      grid-template-columns: minmax(0, 8fr) minmax(0, 4fr);
      gap: 24px;
      align-items: stretch;
    }
    .chart-box {
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 16px;
      padding: 24px;
      display: flex;
      flex-direction: column;
      gap: 18px;
    }
    #seasonal-svg { width: 100%; height: auto; display: block; }
    .month-strip { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; }
    .month-chip {
      padding: 8px 6px;
      border-radius: 8px;
      border: 1px solid var(--hairline);
      background: var(--bg);
      color: var(--ink);
      cursor: pointer;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 2px;
      font-size: 12px;
      transition: border-color 140ms var(--ease), background-color 140ms var(--ease);
    }
    .month-chip[aria-pressed="true"] { background: var(--ink); color: var(--surface); border-color: var(--ink); }
    .month-chip[aria-pressed="true"] .month-delta { color: #f6e7cb; }
    .month-delta.is-up { color: var(--warn); }
    .month-delta.is-down { color: var(--good); }

    .event-spotlight {
      background: var(--deep);
      color: #eff4ef;
      border-radius: 16px;
      padding: 28px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 20px;
      view-transition-name: seasonal-event-card;
    }
    .event-spotlight h3 { margin: 8px 0 12px; font-family: var(--font-display); font-size: 26px; color: #fff; }
    .event-index { font-family: var(--font-mono); font-size: 46px; font-weight: 600; line-height: 1; color: #7ae3aa; }
    .event-tip { margin: 0; font-size: 15px; line-height: 1.75; color: #d6e2d9; }

    /* Chapter 5：防盤子互動挑戰 ＋ 行銷下載轉換收口 */
    .quiz-section { padding: 88px 0 64px; border-bottom: 1px solid var(--hairline); }
    .quiz-stage {
      background: var(--surface);
      border: 1px solid var(--hairline-strong);
      border-radius: 18px;
      padding: 32px;
      display: grid;
      grid-template-columns: minmax(0, 5fr) minmax(0, 7fr);
      gap: 32px;
      align-items: center;
    }
    .quiz-progress { display: flex; gap: 8px; margin-bottom: 16px; }
    .quiz-pip { height: 6px; flex: 1; border-radius: 3px; background: var(--raised); transition: background-color 220ms var(--ease); }
    .quiz-pip.is-done { background: var(--good); }
    .quiz-pip.is-active { background: var(--accent); }
    .quiz-scenario { margin: 10px 0 20px; font-family: var(--font-display); font-size: 24px; font-weight: 700; line-height: 1.4; }
    .quiz-options { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
    .quiz-opt-btn {
      min-height: 48px;
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px solid var(--hairline-strong);
      background: var(--bg);
      color: var(--ink);
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 140ms var(--ease), border-color 140ms var(--ease), transform 100ms var(--ease);
    }
    .quiz-opt-btn:hover { border-color: var(--ink); background: var(--raised); }
    .quiz-opt-btn:active { transform: scale(0.98); }
    .quiz-feedback { padding: 18px; border-radius: 12px; background: var(--bg); border: 1px solid var(--hairline); min-height: 92px; }
    .quiz-feedback p { margin: 0; font-size: 14px; line-height: 1.7; }
    .quiz-nav-row { margin-top: 14px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }

    /* 行銷下載收口區 */
    .cta-section { padding: 72px 0 96px; }
    .cta-box {
      background: var(--deep);
      color: #f4f7f4;
      border-radius: 20px;
      padding: 40px;
      display: grid;
      grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
      gap: 32px;
      align-items: center;
    }
    .cta-box h2 {
      margin: 8px 0 12px;
      font-family: var(--font-display);
      font-size: 32px;
      color: #fff;
      line-height: 1.25;
    }
    .cta-box p { margin: 0; color: #c7d5cb; font-size: 15px; line-height: 1.75; }
    .waitlist-form {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .waitlist-row { display: flex; gap: 10px; flex-wrap: wrap; }
    .waitlist-input {
      flex: 1;
      min-width: 200px;
      height: 44px;
      padding: 0 14px;
      border-radius: 10px;
      border: 1px solid rgba(255, 255, 255, 0.22);
      background: rgba(255, 255, 255, 0.08);
      color: #fff;
      font-family: var(--font-body);
      font-size: 14px;
    }
    .waitlist-input::placeholder { color: #9ab0a0; }
    .waitlist-submit {
      height: 44px;
      padding: 0 22px;
      border-radius: 10px;
      border: 1px solid var(--accent);
      background: var(--accent);
      color: #fff;
      font-family: var(--font-body);
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
    }
    .waitlist-status { margin: 0; min-height: 20px; font-size: 13px; color: #7ae3aa; }

    /* 完整五通路比價 Dialog */
    dialog.compare-dialog {
      width: min(580px, calc(100vw - 32px));
      padding: 28px;
      border-radius: 16px;
      border: 1px solid var(--hairline-strong);
      background: var(--surface);
      color: var(--ink);
      box-shadow: 0 24px 56px rgba(23, 28, 24, 0.2);
    }
    dialog.compare-dialog::backdrop { background: rgba(18, 25, 21, 0.45); }
    .dialog-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 18px; }
    .dialog-top h3 { margin: 4px 0 0; font-family: var(--font-display); font-size: 24px; }
    .dialog-table { width: 100%; border-collapse: collapse; font-size: 14px; }
    .dialog-table th, .dialog-table td { padding: 11px 8px; border-bottom: 1px solid var(--hairline); text-align: left; }
    .dialog-table th:last-child, .dialog-table td:last-child { text-align: right; }

    footer { border-top: 1px solid var(--hairline); padding: 28px 0 40px; font-size: 13px; color: var(--muted); }
    .footer-inner { display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; }

    button:focus-visible, a:focus-visible, input:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

    @media (max-width: 1040px) {
      .hero-banner, .scanner-grid, .story-banner, .channel-drawer, .seasonal-layout, .quiz-stage, .cta-box { grid-template-columns: 1fr; }
      .vertical-stamp { display: none; }
      .story-cards { grid-template-columns: 1fr; }
      .channel-cards-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .drawer-grid { grid-template-columns: 1fr; }
    }
    @media (max-width: 640px) {
      .container { padding: 0 18px; }
      h1.hero-title { font-size: 36px; }
      .shelf-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .channel-cards-grid { grid-template-columns: 1fr; }
      .month-strip { grid-template-columns: repeat(4, minmax(0, 1fr)); }
      .quiz-options { grid-template-columns: 1fr; }
      .quiz-stage, .channel-drawer, .cta-box { padding: 20px; }
      .nav-group a:not(.nav-download) { display: none; }
      .floating-lens-card { left: 12px; right: 12px; bottom: 12px; padding: 10px 12px; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="container topbar-inner">
      <a href="#scanner" class="brand">
        <span class="brand-zh">${escapeHtml(state.appName)}</span>
        <span class="brand-en">${escapeHtml(state.appEnglish)}</span>
      </a>
      <nav class="nav-group" aria-label="主導覽">
        <a href="#scanner">實境試拍</a>
        <a href="#story">省錢原理</a>
        <a href="#channels">五大通路</a>
        <a href="#quiz">防盤子測驗</a>
        <div class="savings-hud" aria-live="polite">
          <span>試算已省下</span>
          <strong class="num" id="hud-savings">$0</strong>
        </div>
        <a href="#download" class="nav-download">免費領取 App</a>
      </nav>
    </div>
  </header>

  <main>
    <!-- Chapter 1：日式精簡首屏 ＋ 2.5D 真實攝影觀景窗 ＋ 彈出式漲跌字卡 -->
    <section id="scanner" class="hero-section">
      <div class="container">
        <div class="hero-banner">
          <div>
            <div class="hero-kicker">
              <span class="kicker-line" aria-hidden="true"></span>
              <span>${escapeHtml(state.versionLabel)} · 傳統市場 / 超市 / 大賣場 / COSTCO / 量販</span>
            </div>
            <h1 class="hero-title">買菜前對準一拍，<span class="accent-word">三秒看穿</span>貴了還是賺到</h1>
          </div>
          <p class="hero-sub">
            同一顆高麗菜、同一盒溫體五花肉，不同大門價差可達兩成以上。站在貨架前打開鏡頭，自動比對去年同期、上一季與五大通路即時行情，讓買菜小白一眼做出最划算決定。
          </p>
          <div class="vertical-stamp" aria-hidden="true">今日鮮價觀測</div>
        </div>

        <div class="control-ribbon">
          <div class="ribbon-cluster" role="group" aria-label="選擇目前所在賣場通路">
            <span class="ribbon-label">你現在人在</span>
            ${channelTabsHtml}
          </div>
          <div class="ribbon-cluster" role="group" aria-label="選擇歷史比較基準">
            <span class="ribbon-label">對比基準</span>
            <button type="button" class="basis-btn" data-basis="yoy" aria-pressed="true">同比去年同期</button>
            <button type="button" class="basis-btn" data-basis="qoq" aria-pressed="false">對比上季同期</button>
          </div>
        </div>

        <div class="scanner-grid">
          <div class="photo-lens-column">
            <div class="stage-25d" id="stage-25d">
              <div class="stage-photo-layer" id="photo-layer">
                <img
                  id="active-food-img"
                  class="stage-photo"
                  src="${escapeHtml(state.products[0].imagePath)}"
                  alt="${escapeHtml(state.products[0].name)}"
                />
              </div>
              <div class="stage-vignette" aria-hidden="true"></div>

              <span class="reticle-corner rc-tl" aria-hidden="true"></span>
              <span class="reticle-corner rc-tr" aria-hidden="true"></span>
              <span class="reticle-corner rc-bl" aria-hidden="true"></span>
              <span class="reticle-corner rc-br" aria-hidden="true"></span>
              <div class="scan-beam" id="scan-beam" aria-hidden="true"></div>

              <div class="lens-top-bar">
                <span id="lens-loc-readout">LENS LOCKED · 社區生鮮超市</span>
                <span id="lens-sku-caption">SKU VEG-014 · 2.5D 實境比價中</span>
              </div>

              <div class="stage-overlay-25d" id="overlay-layer">
                <div class="hotspot-pin" id="hotspot-pin">
                  <span class="pin-dot"></span>
                  <span class="pin-stem"></span>
                  <span class="pin-tag" id="hotspot-tag">${escapeHtml(state.products[0].hotspot.tag)}</span>
                </div>

                <div class="floating-lens-card" id="floating-lens-card">
                  <span class="flc-badge is-good" id="flc-badge">-21.9%</span>
                  <div class="flc-copy">
                    <span class="flc-title" id="flc-title">高山高麗菜 · 超市 $82</span>
                    <span class="flc-sub" id="flc-sub">比去年同期省 $23 · 全通路最低 $59</span>
                  </div>
                </div>
              </div>
            </div>

            <div class="shelf-row-head">
              <span>點選真實貨架食材，體驗開鏡頭即時抓價</span>
              <button type="button" class="scan-next-btn" id="scan-next-btn">掃描下一樣食材</button>
            </div>
            <div class="shelf-grid" role="group" aria-label="選擇貨架食材進行實境試拍">
              ${shelfItemsHtml}
            </div>
          </div>

          <article class="price-card" id="price-card" data-audit-content>
            <div>
              <div class="card-top">
                <div>
                  <span class="mono-meta" id="card-sku">VEG-014 · 當季葉菜</span>
                  <h2 class="card-title" id="card-name">高山高麗菜</h2>
                  <span class="mono-meta" id="card-unit">標準計價單位：每顆（約 1.2kg）</span>
                </div>
                <span class="verdict-pill is-good" id="card-delta-pill">-21.9%</span>
              </div>

              <div class="price-hero-row" style="margin-top:16px">
                <div class="big-price" id="card-price">$82</div>
                <div class="price-compare-meta">
                  <span id="card-baseline-label">去年同期均價 <strong class="num">$105</strong></span>
                  <span id="card-best-hint">全通路最低：量販批發 <strong class="num">$59</strong></span>
                </div>
              </div>

              <div class="typewriter-box" style="margin-top:16px">
                <span class="tw-label">LIVE BUYER VERDICT · 買菜小白一句話建議</span>
                <p class="tw-text"><span id="typewriter-output"></span><span class="tw-cursor" aria-hidden="true"></span></p>
              </div>

              <div class="swap-strip" style="margin-top:12px">
                <strong>聰明替代建議：</strong><span id="card-swap"></span>
              </div>
            </div>

            <div>
              <div class="mini-bars" id="mini-bars" aria-label="五大通路價格橫向對照"></div>
              <div class="card-actions" style="margin-top:18px">
                <button type="button" class="btn-basket" id="add-basket-btn">放進菜籃試算省多少</button>
                <button type="button" class="btn-detail" id="open-compare-btn">五通路明細</button>
              </div>
              <p class="basket-toast" id="basket-toast" role="status" aria-live="polite"></p>
            </div>
          </article>
        </div>
      </div>
    </section>

    <!-- Chapter 2：2.5D 滾動視差行銷故事帶 -->
    <section id="story" class="story-section">
      <div class="container">
        <div class="story-banner reveal-block">
          <div>
            <span class="mono-meta">WHY FRESH LENS · 為什麼買菜小白最容易多花冤枉錢</span>
            <div class="stat-hook num">NT$ 18,600</div>
            <p class="chapter-sub">
              雙人小家庭一年在肉品與生鮮上的通路價差與季節買高成本。不用背菜價表，把鏡頭打開交給鮮價誌就好。
            </p>
          </div>
          <div class="story-cards">
            <article class="story-card reveal-card" data-audit-content>
              <div class="story-img-wrap">
                <img src="./assets/hero-cabbage.jpg" alt="對準高麗菜掃描" class="story-img" loading="lazy" />
                <span class="story-float-chip">01 · 對準一拍</span>
              </div>
              <div class="story-body">
                <span class="mono-meta">STEP 01</span>
                <h3>鏡頭辨識自動換算單位</h3>
                <p>台斤、公克、大盒裝自動換算成同一基準，不再被賣場標價單位搞混。</p>
              </div>
            </article>

            <article class="story-card reveal-card" data-audit-content>
              <div class="story-img-wrap">
                <img src="./assets/item-salmon.jpg" alt="挪威鮭魚菲力紅綠燈警示" class="story-img" loading="lazy" />
                <span class="story-float-chip">02 · 紅綠燈對照</span>
              </div>
              <div class="story-body">
                <span class="mono-meta">STEP 02</span>
                <h3>秒看同比去年與上季漲跌</h3>
                <p>綠燈甜蜜點直接拿、紅燈短期偏貴立刻跳出高 CP 值替代食材。</p>
              </div>
            </article>

            <article class="story-card reveal-card" data-audit-content>
              <div class="story-img-wrap">
                <img src="./assets/item-beef.jpg" alt="美國無骨牛小排通路價差" class="story-img" loading="lazy" />
                <span class="story-float-chip">03 · 選對大門</span>
              </div>
              <div class="story-body">
                <span class="mono-meta">STEP 03</span>
                <h3>橫向對比五大通路地板價</h3>
                <p>一眼看清這塊牛小排該在超市買小盒，還是週末去 Costco 一次省近百元。</p>
              </div>
            </article>
          </div>
        </div>
      </div>
    </section>

    <!-- Chapter 3：五大通路攻略 -->
    <section id="channels" class="chapter-section">
      <div class="container">
        <div class="chapter-head reveal-block">
          <div>
            <span class="mono-meta">CHAPTER 03 · FIVE-CHANNEL PLAYBOOK</span>
            <h2 class="chapter-title">五大通路怎麼挑，點一張字卡馬上懂</h2>
          </div>
          <p class="chapter-sub">
            點擊任意通路卡片，平滑展開該通路最強品類、小白雷區與最佳採買時段。
          </p>
        </div>

        <div class="channel-cards-grid" role="group" aria-label="選擇通路檢視攻略">
          ${channelCardsHtml}
        </div>

        <div class="channel-drawer reveal-block" id="channel-drawer" data-audit-content>
          <div>
            <span class="mono-meta" id="drawer-code">CHANNEL PLAYBOOK</span>
            <h3 class="drawer-title" id="drawer-name">傳統早市</h3>
            <p class="chapter-sub" id="drawer-spread"></p>
          </div>
          <div class="drawer-grid">
            <div class="drawer-cell">
              <h4>最划算主場品類</h4>
              <p id="drawer-best"></p>
            </div>
            <div class="drawer-cell">
              <h4>小白常見雷區</h4>
              <p id="drawer-watch"></p>
            </div>
            <div class="drawer-cell">
              <h4>最佳採買時段</h4>
              <p id="drawer-time"></p>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Chapter 4：12 個月季節菜價波動儀 -->
    <section id="seasonal" class="chapter-section">
      <div class="container">
        <div class="chapter-head reveal-block">
          <div>
            <span class="mono-meta">CHAPTER 04 · 12-MONTH SEASONAL PULSE</span>
            <h2 class="chapter-title">摸透一年 12 個月菜價起伏，颱風季照樣省</h2>
          </div>
          <p class="chapter-sub">
            點擊下方任意月份節點，即時切換當月物價指數、同比去年漲跌與當季買菜求生策略。
          </p>
        </div>

        <div class="seasonal-layout reveal-block">
          <div class="chart-box">
            <svg id="seasonal-svg" viewBox="0 0 720 230" role="img" aria-label="全年 12 個月生鮮物價指數波動曲線"></svg>
            <div class="month-strip" role="group" aria-label="選擇月份檢視季節行情">
              ${monthButtonsHtml}
            </div>
          </div>

          <aside class="event-spotlight" id="event-spotlight" data-audit-content>
            <div>
              <span class="mono-meta" style="color:#9ab0a0" id="event-month-tag">MONTH 08 · 季節行情</span>
              <h3 id="event-headline">年度菜價最高峰</h3>
              <div class="event-index" id="event-index">138</div>
              <span class="mono-meta" style="color:#b7c8bc" id="event-yoy">菜價綜合指數（基準 100 · YoY +31%）</span>
            </div>
            <p class="event-tip" id="event-tip"></p>
          </aside>
        </div>
      </div>
    </section>

    <!-- Chapter 5：防盤子 30 秒挑戰小遊戲 -->
    <section id="quiz" class="quiz-section">
      <div class="container">
        <div class="quiz-stage reveal-block" data-audit-content>
          <div>
            <span class="mono-meta">CHAPTER 05 · INTERACTIVE CHALLENGE</span>
            <h2 class="chapter-title">30 秒防盤子實戰測驗</h2>
            <p class="chapter-sub" style="margin-top:12px">
              模擬你站在賣場貨架前打開鏡頭的那一秒——憑直覺做選擇，立刻揭曉去年同期價差與你的採買段位。
            </p>
            <p class="mono-meta" style="margin-top:20px">
              目前戰績：<strong class="num" style="color:var(--ink)" id="quiz-score-label">0 / 3 題答對</strong>
            </p>
          </div>

          <div>
            <div class="quiz-progress" aria-hidden="true">
              <div class="quiz-pip is-active" id="pip-0"></div>
              <div class="quiz-pip" id="pip-1"></div>
              <div class="quiz-pip" id="pip-2"></div>
            </div>
            <span class="mono-meta" id="quiz-counter">情境題 01 / 03 · 社區超市</span>
            <h3 class="quiz-scenario" id="quiz-scenario"></h3>

            <div class="quiz-options" role="group" aria-label="選擇你的採買判斷">
              <button type="button" class="quiz-opt-btn" data-answer="buy">立刻放進菜籃</button>
              <button type="button" class="quiz-opt-btn" data-answer="wait">太貴先忍住別買</button>
              <button type="button" class="quiz-opt-btn" data-answer="switch">換去別的通路買</button>
            </div>

            <div class="quiz-feedback" aria-live="polite">
              <p id="quiz-feedback-text">選擇一個判斷，鏡頭系統會立刻為你揭曉去年同期價差。</p>
            </div>

            <div class="quiz-nav-row">
              <span class="mono-meta" id="quiz-rank-text">完成三題即可解鎖採買段位</span>
              <button type="button" class="btn-detail" id="quiz-next-btn">下一題情境</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Chapter 6：行銷下載轉換區 -->
    <section id="download" class="cta-section">
      <div class="container">
        <div class="cta-box reveal-block">
          <div>
            <span class="mono-meta" style="color:#9ab0a0">EARLY ACCESS · iOS / ANDROID 免費搶先版</span>
            <h2>下次走進超市前，先把鏡頭準備好</h2>
            <p>
              留下 Email 立即領取鮮價誌搶先體驗下載連結，並免費取得《台灣五大通路四季省錢採買月曆》電子手冊。
            </p>
          </div>
          <form class="waitlist-form" id="waitlist-form">
            <div class="waitlist-row">
              <input
                type="email"
                id="waitlist-email"
                class="waitlist-input"
                placeholder="輸入你的 Email（例如：lin@example.com）"
                aria-label="輸入 Email 領取搶先體驗連結"
                required
              />
              <button type="submit" class="waitlist-submit">免費領取體驗</button>
            </div>
            <p class="waitlist-status" id="waitlist-status" role="status" aria-live="polite"></p>
          </form>
        </div>
      </div>
    </section>
  </main>

  <dialog class="compare-dialog" id="compare-dialog" aria-labelledby="dlg-title">
    <div class="dialog-top">
      <div>
        <span class="mono-meta" id="dlg-sku">SKU</span>
        <h3 id="dlg-title">五通路完整比價表</h3>
      </div>
      <button type="button" class="btn-detail" id="dlg-close" style="height:34px">關閉</button>
    </div>
    <table class="dialog-table">
      <thead>
        <tr>
          <th>通路名稱</th>
          <th>特性備註</th>
          <th>換算單價</th>
        </tr>
      </thead>
      <tbody id="dlg-tbody"></tbody>
    </table>
  </dialog>

  <footer>
    <div class="container footer-inner">
      <span>${escapeHtml(state.appName)} ${escapeHtml(state.appEnglish)} · 五大通路肉品菜價鏡頭分析 App</span>
      <span class="mono-meta">State-Loop v0.5.0 · Apprenticeship (Newscan / S5-Style / 2.5D Craft) · Rev.${revision}</span>
    </div>
  </footer>

  <script src="https://cdn.jsdelivr.net/npm/gsap@3.12.5/dist/gsap.min.js" defer></script>
  <script src="https://cdn.jsdelivr.net/npm/gsap@3.12.5/dist/ScrollTrigger.min.js" defer></script>

  <script>
    window.addEventListener('DOMContentLoaded', () => {
      const DATA = ${safeDataJson};
      let activeChannel = 'supermarket';
      let activeBasis = 'yoy';
      let activeProductId = DATA.products[0].id;
      let totalSaved = 0;
      let displayedPrice = DATA.products[0].channelPrices[activeChannel];
      let twTimer = null;

      function withViewTransition(fn) {
        if (typeof document.startViewTransition === 'function') {
          try {
            document.startViewTransition(() => fn());
            return;
          } catch (_) {
            // fallback
          }
        }
        fn();
      }

      function runTypewriter(el, fullText) {
        if (twTimer) {
          clearInterval(twTimer);
          twTimer = null;
        }
        el.textContent = '';
        let i = 0;
        twTimer = setInterval(() => {
          i += 2;
          el.textContent = fullText.slice(0, i);
          if (i >= fullText.length) {
            clearInterval(twTimer);
            twTimer = null;
          }
        }, 18);
      }

      // ----------------------------------------------------------------------
      // 日式 2.5D 多圖層視差景深互動（底層真實食材攝影 vs 頂層懸浮價格字卡錯層位移）
      // ----------------------------------------------------------------------
      const stage25d = document.getElementById('stage-25d');
      const photoLayer = document.getElementById('photo-layer');
      const overlayLayer = document.getElementById('overlay-layer');

      stage25d.addEventListener('pointermove', (e) => {
        const rect = stage25d.getBoundingClientRect();
        const nx = (e.clientX - rect.left) / rect.width - 0.5;
        const ny = (e.clientY - rect.top) / rect.height - 0.5;
        photoLayer.style.transform =
          'translate3d(' + (-nx * 14).toFixed(1) + 'px,' + (-ny * 10).toFixed(1) + 'px,0) scale(1.03)';
        overlayLayer.style.transform =
          'translate3d(' + (nx * 10).toFixed(1) + 'px,' + (ny * 8).toFixed(1) + 'px,0)';
      });
      stage25d.addEventListener('pointerleave', () => {
        photoLayer.style.transform = 'translate3d(0,0,0) scale(1)';
        overlayLayer.style.transform = 'translate3d(0,0,0)';
      });

      function playScanEffect() {
        const beam = document.getElementById('scan-beam');
        if (window.gsap) {
          window.gsap.fromTo(
            beam,
            { top: '0%', opacity: 0.95 },
            { top: '98%', opacity: 0, duration: 0.44, ease: 'power2.out' },
          );
          window.gsap.fromTo(
            '#floating-lens-card',
            { y: 12, opacity: 0.72 },
            { y: 0, opacity: 1, duration: 0.34, ease: 'power2.out' },
          );
          window.gsap.fromTo(
            '#price-card',
            { y: 8, opacity: 0.9 },
            { y: 0, opacity: 1, duration: 0.28, ease: 'power2.out' },
          );
        }
      }

      function renderActiveProduct(animateScan = true) {
        const prod = DATA.products.find((p) => p.id === activeProductId) || DATA.products[0];
        const chan = DATA.channels.find((c) => c.id === activeChannel) || DATA.channels[1];
        const currPrice = prod.channelPrices[activeChannel];
        const basePrice = activeBasis === 'yoy' ? prod.lastYearAvg : prod.lastQuarterAvg;
        const deltaPct = ((currPrice - basePrice) / basePrice) * 100;
        const diffDollar = basePrice - currPrice;

        const pricesArr = DATA.channels.map((c) => prod.channelPrices[c.id]);
        const maxP = Math.max(...pricesArr);
        const minP = Math.min(...pricesArr);
        const activeIdx = DATA.channels.findIndex((c) => c.id === activeChannel);
        const bestIdx = pricesArr.indexOf(minP);
        const bestChan = DATA.channels[bestIdx];

        // 更新 2.5D 真實攝影與浮空座標針
        const imgEl = document.getElementById('active-food-img');
        if (imgEl.getAttribute('src') !== prod.imagePath) {
          imgEl.setAttribute('src', prod.imagePath);
          imgEl.setAttribute('alt', prod.name);
        }
        const pin = document.getElementById('hotspot-pin');
        pin.style.left = prod.hotspot.xPct + '%';
        pin.style.top = prod.hotspot.yPct + '%';
        document.getElementById('hotspot-tag').textContent = prod.hotspot.tag;

        document.getElementById('lens-loc-readout').textContent = 'LENS LOCKED · ' + chan.name;
        document.getElementById('lens-sku-caption').textContent = 'SKU ' + prod.skuCode + ' · 2.5D 實境比價中';

        const isGood = deltaPct <= 3;
        const flcBadge = document.getElementById('flc-badge');
        flcBadge.className = 'flc-badge ' + (isGood ? 'is-good' : 'is-warn');
        flcBadge.textContent = (deltaPct > 0 ? '+' : '') + deltaPct.toFixed(1) + '%';
        document.getElementById('flc-title').textContent =
          prod.name + ' · ' + chan.shortName + ' $' + currPrice;
        document.getElementById('flc-sub').textContent =
          (diffDollar >= 0 ? '比基準省 $' + diffDollar : '比基準貴 $' + Math.abs(diffDollar)) +
          ' · 最低 ' + bestChan.shortName + ' $' + minP;

        // 更新右側漲跌分析字卡
        document.getElementById('card-sku').textContent = prod.skuCode + ' · ' + prod.categoryLabel;
        document.getElementById('card-name').textContent = prod.name;
        document.getElementById('card-unit').textContent = '標準計價單位：' + prod.unit;

        const pill = document.getElementById('card-delta-pill');
        pill.className = 'verdict-pill ' + (isGood ? 'is-good' : 'is-warn');
        pill.textContent = (deltaPct > 0 ? '+' : '') + deltaPct.toFixed(1) + '%';

        const priceEl = document.getElementById('card-price');
        if (window.gsap) {
          const counter = { val: displayedPrice };
          window.gsap.to(counter, {
            val: currPrice,
            duration: 0.34,
            ease: 'power2.out',
            onUpdate: () => {
              priceEl.textContent = '$' + Math.round(counter.val);
            },
          });
        } else {
          priceEl.textContent = '$' + currPrice;
        }
        displayedPrice = currPrice;

        document.getElementById('card-baseline-label').innerHTML =
          (activeBasis === 'yoy' ? '去年同期均價 ' : '上一季同期均價 ') +
          '<strong class="num">$' + basePrice + '</strong>';
        document.getElementById('card-best-hint').innerHTML =
          '全通路最低：' + bestChan.shortName + ' <strong class="num">$' + minP + '</strong>';

        runTypewriter(document.getElementById('typewriter-output'), prod.rookieVerdict);
        document.getElementById('card-swap').textContent = prod.smartSwap;

        document.getElementById('mini-bars').innerHTML = DATA.channels
          .map((c, idx) => {
            const p = prod.channelPrices[c.id];
            const pct = Math.round((p / maxP) * 100);
            const cls = idx === activeIdx ? 'is-current' : idx === bestIdx ? 'is-best' : '';
            return (
              '<div class="bar-row">' +
              '<span>' + c.shortName + '</span>' +
              '<div class="bar-track"><div class="bar-fill ' + cls + '" style="width:' + pct + '%"></div></div>' +
              '<span class="bar-price num">$' + p + '</span>' +
              '</div>'
            );
          })
          .join('');

        document.querySelectorAll('.shelf-tile').forEach((btn) => {
          btn.setAttribute('aria-pressed', String(btn.dataset.product === activeProductId));
        });
        document.querySelectorAll('.loc-btn').forEach((btn) => {
          btn.setAttribute('aria-pressed', String(btn.dataset.channel === activeChannel));
        });
        document.querySelectorAll('.basis-btn').forEach((btn) => {
          btn.setAttribute('aria-pressed', String(btn.dataset.basis === activeBasis));
        });

        if (animateScan) playScanEffect();
      }

      document.querySelectorAll('.shelf-tile').forEach((btn) => {
        btn.addEventListener('click', () => {
          activeProductId = btn.dataset.product;
          withViewTransition(() => renderActiveProduct(true));
        });
      });
      document.getElementById('scan-next-btn').addEventListener('click', () => {
        const idx = DATA.products.findIndex((p) => p.id === activeProductId);
        activeProductId = DATA.products[(idx + 1) % DATA.products.length].id;
        withViewTransition(() => renderActiveProduct(true));
      });
      document.querySelectorAll('.loc-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          activeChannel = btn.dataset.channel;
          withViewTransition(() => renderActiveProduct(true));
        });
      });
      document.querySelectorAll('.basis-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          activeBasis = btn.dataset.basis;
          withViewTransition(() => renderActiveProduct(false));
        });
      });

      document.getElementById('add-basket-btn').addEventListener('click', () => {
        const prod = DATA.products.find((p) => p.id === activeProductId);
        const prices = DATA.channels.map((c) => prod.channelPrices[c.id]);
        const saved = Math.max(10, Math.max(...prices) - Math.min(...prices));
        totalSaved += saved;
        document.getElementById('hud-savings').textContent = '$' + totalSaved;
        document.getElementById('basket-toast').textContent =
          '已加入「' + prod.name + '」菜籃試算，選對通路預估省下 $' + saved + '。';
      });

      const dlg = document.getElementById('compare-dialog');
      document.getElementById('open-compare-btn').addEventListener('click', () => {
        const prod = DATA.products.find((p) => p.id === activeProductId);
        document.getElementById('dlg-sku').textContent = prod.skuCode + ' · ' + prod.unit;
        document.getElementById('dlg-title').textContent = prod.name + ' — 五大通路即時比價';
        document.getElementById('dlg-tbody').innerHTML = DATA.channels
          .map((c) => {
            const p = prod.channelPrices[c.id];
            return '<tr><td><strong>' + c.name + '</strong></td><td>' + c.tag + '</td><td class="num">$' + p + '</td></tr>';
          })
          .join('');
        dlg.showModal();
      });
      document.getElementById('dlg-close').addEventListener('click', () => dlg.close());

      // Chapter 3：五大通路攻略字卡
      function renderChannelDrawer(channelId) {
        const ch = DATA.channels.find((c) => c.id === channelId) || DATA.channels[0];
        document.querySelectorAll('.channel-card').forEach((btn) => {
          btn.setAttribute('aria-pressed', String(btn.dataset.channelCard === ch.id));
        });
        document.getElementById('drawer-code').textContent = 'CHANNEL PLAYBOOK · ' + ch.shortName;
        document.getElementById('drawer-name').textContent = ch.name;
        document.getElementById('drawer-spread').textContent = ch.avgSpreadNote;
        document.getElementById('drawer-best').textContent = ch.bestFor;
        document.getElementById('drawer-watch').textContent = ch.watchOut;
        document.getElementById('drawer-time').textContent = ch.primeTime;
      }
      document.querySelectorAll('.channel-card').forEach((btn) => {
        btn.addEventListener('click', () => {
          withViewTransition(() => renderChannelDrawer(btn.dataset.channelCard));
        });
      });
      renderChannelDrawer('traditional');

      // Chapter 4：季節菜價曲線
      let selectedMonth = 8;
      function drawSeasonalChart() {
        const svg = document.getElementById('seasonal-svg');
        const events = DATA.seasonalEvents;
        const padX = 34;
        const padY = 26;
        const w = 720;
        const h = 230;
        const minV = 90;
        const maxV = 145;

        const pts = events.map((ev, i) => {
          const x = padX + (i / (events.length - 1)) * (w - padX * 2);
          const y = h - padY - ((ev.indexValue - minV) / (maxV - minV)) * (h - padY * 2);
          return { x: Math.round(x), y: Math.round(y), ev };
        });

        const pathD = pts.map((p, i) => (i === 0 ? 'M' : 'L') + p.x + ',' + p.y).join(' ');
        const baselineY = Math.round(h - padY - ((100 - minV) / (maxV - minV)) * (h - padY * 2));

        const dotsHtml = pts
          .map((p) => {
            const isSel = p.ev.month === selectedMonth;
            const fill = isSel ? '#b85d19' : p.ev.deltaYoYPct > 10 ? '#c43d27' : '#1f7a4d';
            return (
              '<circle cx="' + p.x + '" cy="' + p.y + '" r="' + (isSel ? 7 : 4.5) + '" fill="' + fill + '" stroke="#fdfcf9" stroke-width="2" />' +
              '<text x="' + p.x + '" y="' + (h - 6) + '" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="11" fill="#707972">' +
              String(p.ev.month).padStart(2, '0') +
              '</text>'
            );
          })
          .join('');

        svg.innerHTML =
          '<line x1="' + padX + '" y1="' + baselineY + '" x2="' + (w - padX) + '" y2="' + baselineY + '" stroke="rgba(26,31,27,0.18)" stroke-dasharray="4 4" />' +
          '<text x="' + padX + '" y="' + (baselineY - 6) + '" font-family="IBM Plex Mono, monospace" font-size="10" fill="#707972">基準線 100</text>' +
          '<path id="seasonal-line" d="' + pathD + '" fill="none" stroke="#1a1f1b" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round" />' +
          dotsHtml;

        const ev = events.find((e) => e.month === selectedMonth) || events[7];
        document.getElementById('event-month-tag').textContent = 'MONTH ' + String(ev.month).padStart(2, '0') + ' · 季節行情';
        document.getElementById('event-headline').textContent = ev.headline;
        document.getElementById('event-index').textContent = String(ev.indexValue);
        document.getElementById('event-yoy').textContent =
          '菜價綜合指數（基準 100 · 同比去年 ' + (ev.deltaYoYPct > 0 ? '+' : '') + ev.deltaYoYPct + '%）';
        document.getElementById('event-tip').textContent = ev.tip;

        document.querySelectorAll('.month-chip').forEach((btn) => {
          btn.setAttribute('aria-pressed', String(Number(btn.dataset.month) === selectedMonth));
        });
      }
      document.querySelectorAll('.month-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          selectedMonth = Number(btn.dataset.month);
          withViewTransition(() => drawSeasonalChart());
        });
      });
      drawSeasonalChart();

      // Chapter 5：防盤子 3 題互動測驗
      let quizIdx = 0;
      let quizCorrect = 0;
      let quizAnswered = false;
      function renderQuiz() {
        const item = DATA.quizItems[quizIdx];
        quizAnswered = false;
        document.getElementById('quiz-counter').textContent =
          '情境題 0' + (quizIdx + 1) + ' / 0' + DATA.quizItems.length + ' · ' + item.channelName;
        document.getElementById('quiz-scenario').textContent = item.scenario;
        document.getElementById('quiz-feedback-text').textContent =
          '選擇一個判斷，鏡頭系統會立刻為你揭曉去年同期價差。';
        document.getElementById('quiz-next-btn').textContent =
          quizIdx === DATA.quizItems.length - 1 ? '重新開始測驗' : '下一題情境';

        for (let i = 0; i < 3; i += 1) {
          const pip = document.getElementById('pip-' + i);
          pip.className = 'quiz-pip' + (i < quizIdx ? ' is-done' : i === quizIdx ? ' is-active' : '');
        }
      }
      document.querySelectorAll('.quiz-opt-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          if (quizAnswered) return;
          quizAnswered = true;
          const item = DATA.quizItems[quizIdx];
          const isRight = btn.dataset.answer === item.correctChoice;
          if (isRight) {
            quizCorrect += 1;
            totalSaved += 45;
            document.getElementById('hud-savings').textContent = '$' + totalSaved;
          }
          document.getElementById('quiz-score-label').textContent =
            quizCorrect + ' / ' + DATA.quizItems.length + ' 題答對';
          document.getElementById('quiz-feedback-text').textContent =
            (isRight ? '判斷正確！' : '差一點點！') + item.explanation;

          if (quizIdx === DATA.quizItems.length - 1) {
            const rank =
              quizCorrect === 3
                ? '段位解鎖：市場精算大師'
                : quizCorrect === 2
                  ? '段位解鎖：懂買精明主婦／主夫'
                  : '段位解鎖：買菜見習生（多開鏡頭少踩雷）';
            document.getElementById('quiz-rank-text').textContent = rank;
          }
        });
      });
      document.getElementById('quiz-next-btn').addEventListener('click', () => {
        if (quizIdx === DATA.quizItems.length - 1) {
          quizIdx = 0;
          quizCorrect = 0;
          document.getElementById('quiz-score-label').textContent = '0 / 3 題答對';
          document.getElementById('quiz-rank-text').textContent = '完成三題即可解鎖採買段位';
        } else {
          quizIdx += 1;
        }
        withViewTransition(() => renderQuiz());
      });
      renderQuiz();

      // Chapter 6：搶先下載表單回饋
      document.getElementById('waitlist-form').addEventListener('submit', (e) => {
        e.preventDefault();
        const input = document.getElementById('waitlist-email');
        const val = input.value.trim();
        if (!val) return;
        document.getElementById('waitlist-status').textContent =
          '已寄出搶先體驗邀請與四季採買月曆至 ' + val + '，期待陪你逛下一次市場。';
        input.value = '';
      });

      // GSAP ScrollTrigger 滾動視差轉場
      if (window.gsap && window.ScrollTrigger) {
        window.gsap.registerPlugin(window.ScrollTrigger);
        document.querySelectorAll('.reveal-block').forEach((el) => {
          window.gsap.from(el, {
            y: 28,
            opacity: 0,
            duration: 0.65,
            ease: 'power2.out',
            clearProps: 'transform,opacity',
            scrollTrigger: { trigger: el, start: 'top 86%', once: true },
          });
        });
        document.querySelectorAll('.reveal-card').forEach((el, idx) => {
          window.gsap.from(el, {
            y: 26,
            opacity: 0,
            duration: 0.55,
            delay: (idx % 3) * 0.06,
            ease: 'power2.out',
            clearProps: 'transform,opacity',
            scrollTrigger: { trigger: el, start: 'top 88%', once: true },
          });
        });
      }

      renderActiveProduct(false);
    });
  </script>
</body>
</html>`;
}
