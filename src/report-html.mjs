/**
 * Standalone interactive HTML report generator (zero external CDN links).
 * Includes:
 * - Security & Efficiency Score gauge (0-100)
 * - Multi-stage Layer Timeline SVG with cache-bust markers
 * - Interactive severity & file filterable findings table
 * - Side-by-side Original vs Hardened Dockerfile diff viewer
 */

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Render an inline SVG timeline of stages, layer sizes, and cache-bust lines.
 * @param {Array<any>} dockerfiles
 */
function buildLayerTimelineSvg(dockerfiles) {
  if (dockerfiles.length === 0) {
    return '<p class="muted">No Dockerfiles scanned (Compose-only scan).</p>';
  }

  const rows = [];
  for (const df of dockerfiles) {
    for (const stage of df.layers.stages) {
      rows.push({ file: df.file, stage });
    }
  }

  const rowH = 54;
  const topPad = 24;
  const leftPad = 210;
  const barAreaW = 680;
  const svgW = leftPad + barAreaW + 90;
  const svgH = topPad + rows.length * rowH + 20;
  const maxMb = Math.max(100, ...rows.map((r) => r.stage.estimatedTotalMb));

  const palette = {
    FROM: "#38bdf8",
    RUN: "#818cf8",
    COPY: "#34d399",
    ADD: "#fbbf24"
  };

  let body = "";
  rows.forEach((row, idx) => {
    const y = topPad + idx * rowH;
    const label = `${row.file} :: ${row.stage.name}${row.stage.isFinal ? " (final)" : ""}`;
    const shortLabel = label.length > 28 ? label.slice(0, 27) + "…" : label;
    body += `<text x="12" y="${y + 22}" fill="#e2e8f0" font-size="12" font-family="ui-monospace,monospace">${esc(shortLabel)}</text>`;
    body += `<text x="12" y="${y + 38}" fill="#94a3b8" font-size="10" font-family="ui-monospace,monospace">${esc(row.stage.baseImage.slice(0, 28))}</text>`;

    let x = leftPad;
    for (const layer of row.stage.layers) {
      const mb = Math.max(layer.estimatedMb, layer.instruction === "FROM" ? 8 : 3);
      const w = Math.max(8, (mb / maxMb) * barAreaW);
      const fill = layer.cacheBust ? "#ef4444" : (palette[layer.instruction] || "#64748b");
      const tip = `L${layer.line} ${layer.instruction} (~${layer.estimatedMb} MB)${layer.cacheBust ? " — CACHE BUST!" : ""}: ${layer.summary}`;
      body += `<rect x="${x.toFixed(1)}" y="${y + 8}" width="${Math.min(w, leftPad + barAreaW - x).toFixed(1)}" height="26" rx="4" fill="${fill}" opacity="0.9"><title>${esc(tip)}</title></rect>`;
      if (layer.cacheBust) {
        body += `<text x="${(x + 4).toFixed(1)}" y="${y + 6}" fill="#fca5a5" font-size="9" font-weight="700" font-family="ui-monospace,monospace">⚡CACHE BUST L${layer.line}</text>`;
      }
      x += Math.min(w, leftPad + barAreaW - x) + 2;
      if (x >= leftPad + barAreaW) break;
    }

    body += `<text x="${leftPad + barAreaW + 10}" y="${y + 25}" fill="#cbd5e1" font-size="11" font-family="ui-monospace,monospace">~${row.stage.estimatedTotalMb} MB</text>`;
  });

  return `<svg viewBox="0 0 ${svgW} ${svgH}" width="100%" role="img" aria-label="Multi-stage layer timeline" style="background:#0f172a;border-radius:10px;border:1px solid #1e293b">
    <g>${body}</g>
  </svg>`;
}

/**
 * Generate a standalone HTML report string.
 * @param {ReturnType<import("./scanner.mjs").scanPath>} result
 */
export function formatHtmlReport(result) {
  const dockerfiles = result.files.filter((f) => f.kind === "dockerfile");
  const svg = buildLayerTimelineSvg(dockerfiles);
  const { summary } = result;
  const scoreColor = summary.score >= 85 ? "#22c55e" : summary.score >= 60 ? "#eab308" : "#ef4444";

  const safeData = JSON.stringify({
    findings: result.findings,
    diffs: dockerfiles.map((df) => ({
      file: df.file,
      original: df.fix.original,
      hardened: df.fix.hardened,
      changes: df.fix.changes
    }))
  }).replace(/</g, "\\u003c");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>dockerfile-xray Report — ${esc(result.target)}</title>
<style>
  :root { --bg:#020617; --card:#0f172a; --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width:1200px; margin:0 auto; padding:28px 20px 60px; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; border-bottom:1px solid var(--border); padding-bottom:18px; margin-bottom:24px; }
  h1 { margin:0; font-size:1.5rem; letter-spacing:-0.02em; }
  h2 { font-size:1.1rem; margin:28px 0 12px; color:#f8fafc; }
  .muted { color:var(--muted); font-size:0.9rem; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:14px; margin-bottom:24px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .metric { font-size:1.9rem; font-weight:700; margin-top:4px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; text-transform:uppercase; }
  .sev-critical { background:#450a0a; color:#fca5a5; border:1px solid #991b1b; }
  .sev-high { background:#431407; color:#fdba74; border:1px solid #9a3412; }
  .sev-medium { background:#422006; color:#fde047; border:1px solid #854d0e; }
  .sev-low { background:#082f49; color:#7dd3fc; border:1px solid #075985; }
  .controls { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; align-items:center; }
  button.flt { background:var(--card); color:var(--text); border:1px solid var(--border); padding:6px 12px; border-radius:8px; cursor:pointer; font-size:0.85rem; }
  button.flt.active { background:#1e293b; border-color:var(--accent); color:#38bdf8; }
  input.search { background:var(--card); color:var(--text); border:1px solid var(--border); padding:6px 12px; border-radius:8px; font-size:0.85rem; min-width:220px; margin-left:auto; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:0.88rem; }
  th, td { padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }
  th { background:#1e293b; color:#cbd5e1; font-weight:600; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.82rem; background:#1e293b; padding:1px 5px; border-radius:4px; }
  .diff-grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
  @media (max-width:860px) { .diff-grid { grid-template-columns:1fr; } }
  pre.codebox { margin:0; background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:14px; overflow:auto; font-size:0.8rem; line-height:1.45; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; max-height:460px; }
  .legend { display:flex; gap:14px; flex-wrap:wrap; font-size:0.8rem; color:var(--muted); margin-top:8px; }
  .dot { display:inline-block; width:10px; height:10px; border-radius:3px; margin-right:5px; vertical-align:middle; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>dockerfile-xray Security &amp; Layer Report</h1>
      <div class="muted">Target: <code>${esc(result.target)}</code> &middot; Scanned ${esc(result.scannedAt)}</div>
    </div>
    <div style="text-align:right">
      <div class="muted">Security Score</div>
      <div style="font-size:2rem;font-weight:800;color:${scoreColor}">${summary.score}/100 (${esc(summary.grade)})</div>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="muted">Critical</div><div class="metric" style="color:#fca5a5">${summary.counts.critical}</div></div>
    <div class="card"><div class="muted">High</div><div class="metric" style="color:#fdba74">${summary.counts.high}</div></div>
    <div class="card"><div class="muted">Medium</div><div class="metric" style="color:#fde047">${summary.counts.medium}</div></div>
    <div class="card"><div class="muted">Low</div><div class="metric" style="color:#7dd3fc">${summary.counts.low}</div></div>
    <div class="card"><div class="muted">Est. Bloat Savings</div><div class="metric" style="color:#c084fc">~${summary.estimatedSavingsMb} MB</div></div>
  </div>

  <h2>Multi-Stage Layer Timeline</h2>
  ${svg}
  <div class="legend">
    <span><span class="dot" style="background:#38bdf8"></span>FROM (Base)</span>
    <span><span class="dot" style="background:#818cf8"></span>RUN</span>
    <span><span class="dot" style="background:#34d399"></span>COPY</span>
    <span><span class="dot" style="background:#fbbf24"></span>ADD</span>
    <span><span class="dot" style="background:#ef4444"></span>Cache-Busting Layer</span>
  </div>

  <h2>Findings (${summary.totalFindings})</h2>
  <div class="controls" id="filterBar">
    <button class="flt active" data-sev="all">All</button>
    <button class="flt" data-sev="critical">Critical</button>
    <button class="flt" data-sev="high">High</button>
    <button class="flt" data-sev="medium">Medium</button>
    <button class="flt" data-sev="low">Low</button>
    <input class="search" id="searchBox" type="search" placeholder="Filter by rule, file, or message...">
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Location</th><th>CIS</th><th>Details &amp; Remediation</th></tr>
    </thead>
    <tbody id="findingsBody"></tbody>
  </table>

  <h2>Side-by-Side Hardened Dockerfile Preview</h2>
  <div class="controls" id="diffTabs"></div>
  <div class="diff-grid">
    <div>
      <div class="muted" style="margin-bottom:6px">Original Dockerfile</div>
      <pre class="codebox" id="origBox"></pre>
    </div>
    <div>
      <div class="muted" style="margin-bottom:6px">Auto-Hardened Dockerfile <button class="flt" id="copyBtn" style="margin-left:8px;padding:2px 8px">Copy</button></div>
      <pre class="codebox" id="hardBox"></pre>
    </div>
  </div>
</div>

<script>
const REPORT_DATA = ${safeData};
let activeSev = "all";
let searchTerm = "";
let activeDiffIdx = 0;

function escHtml(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function renderFindings() {
  const tbody = document.getElementById("findingsBody");
  const rows = REPORT_DATA.findings.filter(function(f) {
    if (activeSev !== "all" && f.severity !== activeSev) return false;
    if (searchTerm) {
      const hay = (f.ruleId + " " + f.file + " " + f.message + " " + f.cis).toLowerCase();
      if (hay.indexOf(searchTerm) === -1) return false;
    }
    return true;
  });
  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">No matching findings.</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map(function(f) {
    return '<tr>' +
      '<td><span class="badge sev-' + escHtml(f.severity) + '">' + escHtml(f.severity) + '</span></td>' +
      '<td><code>' + escHtml(f.ruleId) + '</code></td>' +
      '<td><code>' + escHtml(f.file) + ':' + escHtml(f.line) + '</code></td>' +
      '<td>' + escHtml(f.cis) + '</td>' +
      '<td><strong>' + escHtml(f.message) + '</strong><div class="muted" style="margin-top:4px">Fix: ' + escHtml(f.remediation) + '</div></td>' +
      '</tr>';
  }).join("");
}

function renderDiff() {
  const tabs = document.getElementById("diffTabs");
  const orig = document.getElementById("origBox");
  const hard = document.getElementById("hardBox");
  if (!REPORT_DATA.diffs.length) {
    tabs.innerHTML = '<span class="muted">No Dockerfiles available for diff preview.</span>';
    orig.textContent = "";
    hard.textContent = "";
    return;
  }
  tabs.innerHTML = REPORT_DATA.diffs.map(function(d, idx) {
    return '<button class="flt' + (idx === activeDiffIdx ? ' active' : '') + '" data-didx="' + idx + '">' + escHtml(d.file) + ' (' + d.changes.length + ' fixes)</button>';
  }).join("");
  const current = REPORT_DATA.diffs[activeDiffIdx];
  orig.textContent = current.original;
  hard.textContent = current.hardened;
  tabs.querySelectorAll("button").forEach(function(btn) {
    btn.addEventListener("click", function() {
      activeDiffIdx = Number(btn.getAttribute("data-didx"));
      renderDiff();
    });
  });
}

document.querySelectorAll("#filterBar button[data-sev]").forEach(function(btn) {
  btn.addEventListener("click", function() {
    activeSev = btn.getAttribute("data-sev");
    document.querySelectorAll("#filterBar button[data-sev]").forEach(function(b) { b.classList.remove("active"); });
    btn.classList.add("active");
    renderFindings();
  });
});

document.getElementById("searchBox").addEventListener("input", function(ev) {
  searchTerm = ev.target.value.trim().toLowerCase();
  renderFindings();
});

document.getElementById("copyBtn").addEventListener("click", function() {
  const current = REPORT_DATA.diffs[activeDiffIdx];
  if (current && navigator.clipboard) {
    navigator.clipboard.writeText(current.hardened);
  }
});

renderFindings();
renderDiff();
</script>
</body>
</html>
`;
}
