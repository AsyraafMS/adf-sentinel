"""Single-page HTML + inline CSS for the ADF Sentinel trends dashboard.

All interactive logic lives in ``static/app.js`` so the page can enforce a strict
``script-src 'self'`` Content-Security-Policy with zero inline scripts or handlers.
"""

from __future__ import annotations

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ADF Sentinel — Trends Dashboard</title>
<style>
  :root {
    --bg: #0b101b;
    --bg-elev: #111827;
    --bg-card: #141c2c;
    --bg-hover: #1b2538;
    --border: #243045;
    --text: #e5ecf6;
    --text-dim: #94a3b8;
    --text-muted: #64748b;
    --accent: #38bdf8;
    --accent-dim: rgba(56, 189, 248, 0.16);
    --sev-critical: #ef4444;
    --sev-high: #f97316;
    --sev-medium: #eab308;
    --sev-low: #38bdf8;
    --sev-info: #64748b;
    --ok: #22c55e;
    --radius: 10px;
    --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }
  .shell {
    max-width: 1440px;
    margin: 0 auto;
    padding: 20px 24px 36px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding-bottom: 18px;
    margin-bottom: 20px;
    border-bottom: 1px solid var(--border);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand-mark {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--accent);
    box-shadow: 0 0 12px var(--accent);
    flex-shrink: 0;
  }
  h1 {
    margin: 0;
    font-size: 20px;
    font-weight: 650;
    letter-spacing: -0.01em;
  }
  .tag {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    padding: 3px 8px;
    border-radius: 999px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    color: var(--text-dim);
  }
  .tag-warn {
    background: rgba(239, 68, 68, 0.16);
    border-color: rgba(239, 68, 68, 0.45);
    color: #fca5a5;
  }
  .controls {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .seg {
    display: inline-flex;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 2px;
  }
  .seg button {
    border: 0;
    background: transparent;
    color: var(--text-dim);
    font: inherit;
    font-size: 12px;
    font-weight: 600;
    padding: 5px 12px;
    border-radius: 6px;
    cursor: pointer;
    transition: background 0.12s ease, color 0.12s ease;
  }
  .seg button:hover { color: var(--text); }
  .seg button.active {
    background: var(--accent-dim);
    color: var(--accent);
  }
  .btn {
    border: 1px solid var(--border);
    background: var(--bg-card);
    color: var(--text);
    font: inherit;
    font-size: 12px;
    font-weight: 600;
    padding: 6px 12px;
    border-radius: 8px;
    cursor: pointer;
  }
  .btn:hover { background: var(--bg-hover); }
  .btn:disabled { opacity: 0.55; cursor: default; }
  .meta-note {
    font-size: 12px;
    color: var(--text-dim);
    font-family: var(--font-mono);
  }
  .banner {
    background: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(239, 68, 68, 0.4);
    color: #fecaca;
    padding: 10px 14px;
    border-radius: var(--radius);
    margin-bottom: 16px;
    font-size: 13px;
  }
  .hidden { display: none !important; }
  .cards {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }
  .card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 15px 16px;
  }
  .card-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-dim);
    margin-bottom: 6px;
  }
  .card-val {
    font-size: 26px;
    font-weight: 700;
    font-family: var(--font-mono);
    letter-spacing: -0.02em;
    color: var(--text);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .card-val.val-time { font-size: 15px; line-height: 36px; }
  .card-val.val-danger { color: var(--sev-critical); }
  .card-sub {
    margin-top: 4px;
    font-size: 12px;
    color: var(--text-muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .grid-main {
    display: grid;
    grid-template-columns: minmax(0, 2fr) minmax(0, 1fr);
    gap: 16px;
    margin-bottom: 16px;
  }
  .grid-two {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin-bottom: 16px;
  }
  .panel {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px;
    margin-bottom: 16px;
  }
  .grid-main .panel, .grid-two .panel { margin-bottom: 0; }
  .panel-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .panel-title {
    margin: 0;
    font-size: 14px;
    font-weight: 650;
    color: var(--text);
  }
  .panel-sub {
    font-size: 12px;
    color: var(--text-muted);
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 11px;
    color: var(--text-dim);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { width: 9px; height: 9px; border-radius: 2px; display: inline-block; }
  .chart-wrap {
    position: relative;
    width: 100%;
    min-height: 190px;
  }
  .chart-wrap svg { display: block; width: 100%; height: auto; }
  .chart-tooltip {
    position: absolute;
    pointer-events: none;
    z-index: 20;
    background: #0b1220;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 12px;
    color: var(--text);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.55);
    min-width: 165px;
    max-width: 280px;
  }
  .tt-head { font-family: var(--font-mono); font-weight: 600; margin-bottom: 4px; color: var(--accent); }
  .tt-row { display: flex; justify-content: space-between; gap: 12px; color: var(--text-dim); }
  .tt-row strong { color: var(--text); font-family: var(--font-mono); font-weight: 600; }
  .bar-list { display: flex; flex-direction: column; gap: 8px; }
  .bar-row {
    display: grid;
    grid-template-columns: minmax(100px, 1.2fr) minmax(60px, 2fr) auto;
    align-items: center;
    gap: 10px;
    padding: 6px 8px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: inherit;
    font: inherit;
    text-align: left;
    width: 100%;
    cursor: pointer;
  }
  .bar-row:hover { background: var(--bg-hover); }
  .bar-row.selected {
    background: var(--accent-dim);
    border-color: rgba(56, 189, 248, 0.45);
  }
  .bar-name {
    font-family: var(--font-mono);
    font-size: 12px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .bar-track {
    height: 8px;
    background: #0d1422;
    border-radius: 999px;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    background: var(--accent);
    border-radius: 999px;
  }
  .bar-count {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text-dim);
    min-width: 32px;
    text-align: right;
  }
  .table-wrap { overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th {
    text-align: left;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  td {
    padding: 8px 10px;
    border-bottom: 1px solid rgba(36, 48, 69, 0.55);
    vertical-align: top;
  }
  tbody tr:hover { background: rgba(27, 37, 56, 0.55); }
  .mono { font-family: var(--font-mono); font-size: 12px; white-space: nowrap; }
  .num { font-family: var(--font-mono); font-size: 12px; text-align: right; white-space: nowrap; }
  .cell-title { min-width: 300px; max-width: 520px; word-break: break-word; }
  .cell-wrap { min-width: 150px; max-width: 240px; word-break: break-word; font-family: var(--font-mono); font-size: 12px; }
  .sev {
    display: inline-block;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    padding: 2px 7px;
    border-radius: 5px;
    white-space: nowrap;
  }
  .sev-critical { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
  .sev-high { background: rgba(249, 115, 22, 0.2); color: #fdba74; }
  .sev-medium { background: rgba(234, 179, 8, 0.18); color: #fde047; }
  .sev-low { background: rgba(56, 189, 248, 0.18); color: #7dd3fc; }
  .sev-info { background: rgba(100, 116, 139, 0.25); color: #cbd5e1; }
  .filter-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--accent-dim);
    border: 1px solid rgba(56, 189, 248, 0.45);
    color: var(--accent);
  }
  .chip button {
    border: 0;
    background: transparent;
    color: inherit;
    font-weight: 700;
    cursor: pointer;
    padding: 0 2px;
  }
  select {
    background: var(--bg-elev);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 5px 9px;
    font: inherit;
    font-size: 12px;
  }
  .empty {
    color: var(--text-muted);
    font-size: 13px;
    padding: 24px 8px;
    text-align: center;
  }
  .mini-bar-cell { width: 35%; min-width: 70px; }
  footer {
    margin-top: 8px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 10px;
    font-size: 12px;
    color: var(--text-muted);
    font-family: var(--font-mono);
  }
  @media (max-width: 1080px) {
    .cards { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .grid-main { grid-template-columns: 1fr; }
  }
  @media (max-width: 720px) {
    .shell { padding: 14px; }
    .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid-two { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="shell">
  <header>
    <div class="brand">
      <span class="brand-mark" aria-hidden="true"></span>
      <h1>ADF Sentinel</h1>
      <span class="tag">Trends · Read-Only</span>
      <span id="kill-switch-badge" class="tag tag-warn hidden">Kill Switch Active</span>
    </div>
    <div class="controls">
      <div class="seg" role="group" aria-label="Time range">
        <button type="button" data-range="24h">24h</button>
        <button type="button" data-range="7d">7d</button>
        <button type="button" data-range="all" class="active">all</button>
      </div>
      <button type="button" id="refresh-btn" class="btn">Refresh</button>
      <span id="last-refreshed" class="meta-note">Loading…</span>
      <span class="meta-note">Auto-refresh 30s</span>
    </div>
  </header>

  <div id="error-banner" class="banner hidden" role="alert"></div>

  <section class="cards" aria-label="Summary metrics">
    <div class="card">
      <div class="card-label">Total Alerts</div>
      <div id="card-total" class="card-val">—</div>
      <div id="card-total-sub" class="card-sub">In selected range</div>
    </div>
    <div class="card">
      <div class="card-label">Critical + High</div>
      <div id="card-crithigh" class="card-val">—</div>
      <div id="card-crithigh-sub" class="card-sub">—</div>
    </div>
    <div class="card">
      <div class="card-label">Suppressed</div>
      <div id="card-suppressed" class="card-val">—</div>
      <div id="card-suppressed-sub" class="card-sub">—</div>
    </div>
    <div class="card">
      <div class="card-label">Active Sources</div>
      <div id="card-sources" class="card-val">—</div>
      <div id="card-sources-sub" class="card-sub">Distinct source IPs</div>
    </div>
    <div class="card">
      <div class="card-label">Last Alert</div>
      <div id="card-last" class="card-val val-time">—</div>
      <div id="card-last-sub" class="card-sub">UTC</div>
    </div>
  </section>

  <div class="grid-main">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">Alerts over time</h2>
          <span id="ts-meta" class="panel-sub">—</span>
        </div>
        <div id="ts-legend" class="legend"></div>
      </div>
      <div id="ts-chart" class="chart-wrap"></div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">By category</h2>
          <span class="panel-sub">Click a category to filter alerts</span>
        </div>
      </div>
      <div id="cat-bars" class="bar-list"></div>
    </section>
  </div>

  <section class="panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">Campaigns</h2>
        <span id="campaign-meta" class="panel-sub">Confidence trend &amp; history</span>
      </div>
    </div>
    <div id="campaign-chart" class="chart-wrap"></div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time (UTC)</th>
            <th>Severity</th>
            <th>Confidence</th>
            <th>Variant</th>
            <th>Episodes</th>
            <th>Tools</th>
            <th>Stages</th>
            <th>Adaptation</th>
            <th>Source</th>
            <th>Asset</th>
          </tr>
        </thead>
        <tbody id="campaign-tbody"></tbody>
      </table>
    </div>
  </section>

  <div class="grid-two">
    <section class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Top sources</h2>
        <span class="panel-sub">Top 10</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Source</th><th>Share</th><th class="num">Alerts</th></tr></thead>
          <tbody id="top-sources-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Top assets</h2>
        <span class="panel-sub">Top 10</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Asset</th><th>Share</th><th class="num">Alerts</th></tr></thead>
          <tbody id="top-assets-tbody"></tbody>
        </table>
      </div>
    </section>
  </div>

  <section class="panel">
    <div class="panel-head">
      <div>
        <h2 class="panel-title">Recent alerts</h2>
        <span id="alerts-meta" class="panel-sub">Latest 50</span>
      </div>
      <div class="filter-bar">
        <span id="cat-chip" class="chip hidden">
          <span id="cat-chip-label"></span>
          <button type="button" id="cat-chip-clear" aria-label="Clear category filter">×</button>
        </span>
        <select id="sev-filter" aria-label="Filter by severity">
          <option value="">All severities</option>
          <option value="critical">critical</option>
          <option value="high">high</option>
          <option value="medium">medium</option>
          <option value="low">low</option>
          <option value="info">info</option>
        </select>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time (UTC)</th>
            <th>Severity</th>
            <th>Category</th>
            <th>Title</th>
            <th>Source</th>
            <th>Asset</th>
          </tr>
        </thead>
        <tbody id="alerts-tbody"></tbody>
      </table>
    </div>
  </section>

  <footer>
    <span id="files-footer">Files: —</span>
    <span id="engine-footer">Status: —</span>
  </footer>
</div>
<script src="/static/app.js" defer></script>
</body>
</html>
"""


def render_page() -> str:
    """Return the complete dashboard HTML document."""
    return HTML_PAGE
