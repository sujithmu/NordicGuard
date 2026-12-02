import fs from "node:fs";
import path from "node:path";

const bundleJs = fs.readFileSync(path.resolve("dist/bundle.js"), "utf8");

const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Nordic Aegis Security & GDPR Dashboard</title>
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 14px;
    background: var(--color-background-primary, #ffffff);
    color: var(--color-text-primary, #1f2328);
    font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
    font-size: 13px;
    line-height: 1.45;
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
    flex-wrap: wrap;
  }
  .brand { font-size: 16px; font-weight: 700; display: flex; align-items: center; gap: 6px; }
  .controls {
    display: grid;
    grid-template-columns: 1fr 1fr auto;
    gap: 8px;
    margin-bottom: 12px;
  }
  input {
    padding: 7px 10px;
    border-radius: 6px;
    border: 1px solid var(--color-border-primary, #d0d7de);
    background: var(--color-background-secondary, #f6f8fa);
    color: var(--color-text-primary, #1f2328);
    font-size: 12px;
    min-width: 0;
  }
  #run-btn {
    padding: 7px 14px;
    border-radius: 6px;
    border: none;
    background: #0969da;
    color: #fff;
    font-weight: 600;
    font-size: 12px;
    cursor: pointer;
  }
  #run-btn:disabled { opacity: 0.6; cursor: wait; }
  .stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 8px;
    margin-bottom: 12px;
  }
  .stat {
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--color-background-secondary, #f6f8fa);
    border: 1px solid var(--color-border-secondary, #e5e7eb);
    text-align: center;
  }
  .stat-val { font-size: 18px; font-weight: 700; }
  .stat-lbl { font-size: 11px; color: var(--color-text-secondary, #656d76); }
  .crit { color: #cf222e; }
  .high { color: #bc4c00; }
  .med { color: #9a6700; }
  .filters { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }
  .pill {
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--color-border-primary, #d0d7de);
    background: transparent;
    color: var(--color-text-secondary, #57606a);
    font-size: 11px;
    cursor: pointer;
  }
  .pill.active {
    background: #0969da;
    border-color: #0969da;
    color: #fff;
  }
  .card {
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--color-border-secondary, #e5e7eb);
    border-left: 4px solid #6e7781;
    background: var(--color-background-secondary, #f6f8fa);
    margin-bottom: 8px;
  }
  .card.sev-CRITICAL { border-left-color: #cf222e; }
  .card.sev-HIGH { border-left-color: #bc4c00; }
  .card.sev-MEDIUM { border-left-color: #9a6700; }
  .card-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 4px; }
  .badge {
    font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 4px; color: #fff;
  }
  .badge-CRITICAL { background: #cf222e; }
  .badge-HIGH { background: #bc4c00; }
  .badge-MEDIUM { background: #9a6700; }
  .badge-LOW { background: #0969da; }
  .rule-id { font-family: monospace; font-size: 11px; color: var(--color-text-secondary, #57606a); }
  .title { font-weight: 600; }
  .meta { display: flex; gap: 12px; flex-wrap: wrap; font-size: 11px; color: var(--color-text-secondary, #57606a); margin-bottom: 4px; }
  .evidence { font-size: 11px; margin-bottom: 4px; overflow-x: auto; }
  .evidence code { background: var(--color-background-tertiary, #eaeef2); padding: 2px 5px; border-radius: 4px; }
  .remediation { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 12px; flex-wrap: wrap; }
  .link-btn {
    background: none; border: none; padding: 0; color: #0969da; text-decoration: underline; cursor: pointer; font-size: 11px;
  }
  .fix-btn {
    padding: 4px 8px; border-radius: 5px; border: 1px solid #0969da; background: transparent; color: #0969da; font-size: 11px; cursor: pointer;
  }
  .empty { text-align: center; padding: 24px; color: var(--color-text-secondary, #656d76); }
  @media (max-width: 600px) {
    .controls { grid-template-columns: 1fr; }
    .stats { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>
  <div class="header">
    <div class="brand">Nordic Aegis — GDPR & AI Security Auditor</div>
  </div>

  <div class="controls">
    <input id="target-input" type="text" placeholder="Target folder path (optional)" />
    <input id="config-input" type="text" placeholder="MCP config path (optional)" />
    <button id="run-btn">Run Scan</button>
  </div>

  <div class="stats">
    <div class="stat"><div id="stat-critical" class="stat-val crit">0</div><div class="stat-lbl">Critical</div></div>
    <div class="stat"><div id="stat-high" class="stat-val high">0</div><div class="stat-lbl">High</div></div>
    <div class="stat"><div id="stat-medium" class="stat-val med">0</div><div class="stat-lbl">Medium</div></div>
    <div class="stat"><div id="stat-total" class="stat-val">0</div><div class="stat-lbl">Total Findings</div></div>
  </div>

  <div class="filters">
    <button class="pill active" data-filter="ALL">All</button>
    <button class="pill" data-filter="GDPR">GDPR & Secrets</button>
    <button class="pill" data-filter="SCHREMS">Schrems II</button>
    <button class="pill" data-filter="VECTOR">Vector DB</button>
    <button class="pill" data-filter="TOXIC">ToxicFlow</button>
  </div>

  <div id="findings-list"><div class="empty">Click "Run Scan" to audit your workspace.</div></div>

  <script>${bundleJs}</script>
</body>
</html>`;

const outPath = path.resolve("../src/nordic_aegis_mcp/dashboard.html");
fs.writeFileSync(outPath, html, "utf8");
console.log("Built single-file MCP App HTML:", outPath, `(${Buffer.byteLength(html)} bytes)`);
