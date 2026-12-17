DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure Operations Dashboard</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%276%27%20fill%3D%27%2317222e%27%2F%3E%3Cpath%20d%3D%27M7%2022l6-12%204%207%203-4%205%209z%27%20fill%3D%27%235fd3c4%27%2F%3E%3C%2Fsvg%3E">
<style>
:root { color-scheme: light; --ink:#17222e; --muted:#5c6b7a; --line:#d8e0e7; --bg:#f4f7f9; --card:#ffffff; --accent:#0f766e; --danger:#b91c1c; }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--ink); line-height: 1.45; }
[hidden] { display: none !important; }
header { padding: 20px 24px 12px; max-width: 1280px; margin: 0 auto; }
h1 { margin: 0 0 4px; font-size: 1.5rem; letter-spacing: -0.02em; }
.subtitle { margin: 0; color: var(--muted); font-size: 0.92rem; }
main { max-width: 1280px; margin: 0 auto; padding: 8px 24px 40px; display: grid; gap: 16px; }
.panel { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 16px; box-shadow: 0 1px 2px rgba(23,34,46,0.04); }
.controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; }
.field { display: grid; gap: 4px; flex: 1 1 240px; min-width: 0; }
label { font-size: 0.8rem; font-weight: 600; color: var(--muted); }
input, select, button { font: inherit; border-radius: 8px; min-height: 40px; }
input, select { border: 1px solid var(--line); padding: 6px 10px; background: #fff; color: var(--ink); min-width: 0; width: 100%; }
button { border: 1px solid transparent; padding: 6px 16px; cursor: pointer; font-weight: 600; }
button:focus-visible, input:focus-visible, select:focus-visible { outline: 3px solid #99d5cf; outline-offset: 2px; }
.primary { background: var(--accent); color: #fff; }
.secondary { background: #e8f0f2; color: var(--ink); border-color: var(--line); }
.error { border-color: #fecaca; background: #fef2f2; color: var(--danger); font-weight: 600; }
.summary-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; }
.stat { border: 1px solid var(--line); border-radius: 10px; padding: 12px; background: #fbfdfd; }
.stat .label { display: block; color: var(--muted); font-size: 0.78rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
.stat .value { display: block; font-size: 1.55rem; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 2px; }
.toolbar { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; justify-content: space-between; margin-bottom: 12px; }
.toolbar .field { max-width: 260px; }
.exposures { display: grid; gap: 8px; }
.exposure-row { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1.4fr) 90px 90px 110px; gap: 10px; align-items: center; border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; background: #fff; }
.exposure-row .cell-label { display: none; color: var(--muted); font-size: 0.72rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
.exposure-row .pkg { font-weight: 650; overflow-wrap: anywhere; }
.exposure-row .ver { overflow-wrap: anywhere; }
.state { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.8rem; font-weight: 700; text-align: center; }
.state-open { background: #e0f2fe; color: #075985; }
.state-overdue { background: #fef3c7; color: #92400e; }
.state-exploited { background: #fee2e2; color: #991b1b; }
.empty { color: var(--muted); padding: 10px 2px; }
@media (max-width: 760px) {
  header { padding: 16px 14px 8px; }
  main { padding: 8px 14px 28px; }
  .summary-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .exposure-row { grid-template-columns: 1fr; gap: 6px; }
  .exposure-row .cell-label { display: block; }
  .exposure-row .cell { display: grid; gap: 1px; }
  .toolbar { align-items: stretch; }
  .toolbar .field { max-width: none; }
}
</style>
</head>
<body>
<header>
  <h1>Exposure Operations</h1>
  <p class="subtitle">Token-scoped fleet summary and open exposures.</p>
</header>
<main>
  <section class="panel" aria-label="Connection controls">
    <div class="controls">
      <div class="field">
        <label for="ops-token">Operations token</label>
        <input id="ops-token" data-testid="dashboard-token" type="text" autocomplete="off" spellcheck="false" placeholder="Enter ops token">
      </div>
      <button type="button" class="primary" data-testid="dashboard-open">Open dashboard</button>
      <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    </div>
  </section>
  <section class="panel error" data-testid="dashboard-error" role="alert" hidden></section>
  <section id="fleet" hidden aria-live="polite">
    <div class="panel">
      <div class="summary-grid">
        <div class="stat"><span class="label">Day</span><span class="value" data-testid="summary-day">0</span></div>
        <div class="stat"><span class="label">Open exposures</span><span class="value" data-testid="summary-open-exposures">0</span></div>
        <div class="stat"><span class="label">Overdue</span><span class="value" data-testid="summary-overdue">0</span></div>
        <div class="stat"><span class="label">Exploited open</span><span class="value" data-testid="summary-exploited-open">0</span></div>
        <div class="stat"><span class="label">Risk</span><span class="value" data-testid="summary-risk">0</span></div>
      </div>
    </div>
    <div class="panel" style="margin-top:16px">
      <div class="toolbar">
        <div class="field">
          <label for="ecosystem-filter">Ecosystem</label>
          <select id="ecosystem-filter" data-testid="exposures-ecosystem">
            <option value="">All ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </div>
      </div>
      <div class="exposures" data-testid="exposures"></div>
      <div id="exposures-empty" class="empty" hidden>No open exposures for this ecosystem.</div>
    </div>
  </section>
</main>
<script>
(function () {
  "use strict";
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var errorBox = document.querySelector('[data-testid="dashboard-error"]');
  var fleet = document.getElementById("fleet");
  var ecosystemSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var exposuresBox = document.querySelector('[data-testid="exposures"]');
  var emptyNote = document.getElementById("exposures-empty");
  var seq = 0;
  var controller = null;
  var opened = false;

  function hideFleet() {
    fleet.hidden = true;
    exposuresBox.textContent = "";
    emptyNote.hidden = true;
  }

  function showError(message) {
    hideFleet();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.hidden = true;
  }

  function setSummary(data) {
    var ids = ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"];
    var keys = ["day", "open_exposures", "overdue", "exploited_open", "risk"];
    for (var i = 0; i < ids.length; i++) {
      var el = document.querySelector('[data-testid="' + ids[i] + '"]');
      el.textContent = String(data[keys[i]]);
    }
  }

  function stateOf(e) {
    if (e.exploited) { return "exploited"; }
    if (e.overdue) { return "overdue"; }
    return "open";
  }

  function makeCell(label, text, cls) {
    var cell = document.createElement("div");
    cell.className = "cell";
    var lab = document.createElement("span");
    lab.className = "cell-label";
    lab.textContent = label;
    var val = document.createElement("span");
    val.className = cls || "";
    val.textContent = text;
    cell.appendChild(lab);
    cell.appendChild(val);
    return cell;
  }

  function renderExposures(items) {
    exposuresBox.textContent = "";
    if (!items.length) {
      emptyNote.hidden = false;
      return;
    }
    emptyNote.hidden = true;
    for (var i = 0; i < items.length; i++) {
      var e = items[i];
      var base = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var row = document.createElement("div");
      row.className = "exposure-row";
      row.setAttribute("data-testid", base);

      var pkgCell = document.createElement("div");
      pkgCell.className = "cell";
      var pkgLabel = document.createElement("span");
      pkgLabel.className = "cell-label";
      pkgLabel.textContent = "Package";
      var pkgVal = document.createElement("span");
      pkgVal.className = "pkg";
      pkgVal.setAttribute("data-testid", base + "-package");
      pkgVal.textContent = e.ecosystem + " " + e.package;
      pkgCell.appendChild(pkgLabel);
      pkgCell.appendChild(pkgVal);

      var verCell = document.createElement("div");
      verCell.className = "cell";
      var verLabel = document.createElement("span");
      verLabel.className = "cell-label";
      verLabel.textContent = "Version";
      var verVal = document.createElement("span");
      verVal.className = "ver";
      verVal.setAttribute("data-testid", base + "-version");
      verVal.textContent = e.version;
      verCell.appendChild(verLabel);
      verCell.appendChild(verVal);

      var dueCell = document.createElement("div");
      dueCell.className = "cell";
      var dueLabel = document.createElement("span");
      dueLabel.className = "cell-label";
      dueLabel.textContent = "Due";
      var dueVal = document.createElement("span");
      dueVal.setAttribute("data-testid", base + "-due");
      dueVal.textContent = String(e.fix_by);
      dueCell.appendChild(dueLabel);
      dueCell.appendChild(dueVal);

      var stateCell = document.createElement("div");
      stateCell.className = "cell";
      var stateLabel = document.createElement("span");
      stateLabel.className = "cell-label";
      stateLabel.textContent = "State";
      var st = stateOf(e);
      var stateVal = document.createElement("span");
      stateVal.className = "state state-" + st;
      stateVal.setAttribute("data-testid", base + "-state");
      stateVal.textContent = st;
      stateCell.appendChild(stateLabel);
      stateCell.appendChild(stateVal);

      row.appendChild(pkgCell);
      row.appendChild(verCell);
      row.appendChild(dueCell);
      row.appendChild(stateCell);
      exposuresBox.appendChild(row);
    }
  }

  async function requestJson(path, token, signal) {
    var res = await fetch(path, {
      method: "GET",
      headers: { "Authorization": "Bearer " + token, "Accept": "application/json" },
      cache: "no-store",
      signal: signal
    });
    if (!res.ok) {
      var err = new Error("request failed");
      err.status = res.status;
      throw err;
    }
    return res.json();
  }

  async function loadFleet(requireOpen) {
    if (!opened && requireOpen) { return; }
    var token = tokenInput.value;
    var eco = ecosystemSelect.value;
    var mySeq = ++seq;
    if (controller) { controller.abort(); }
    controller = new AbortController();
    var signal = controller.signal;
    clearError();
    try {
      var summary = await requestJson("/summary", token, signal);
      var q = "?limit=50";
      if (eco) { q += "&ecosystem=" + encodeURIComponent(eco); }
      var exposureDoc = await requestJson("/exposures" + q, token, signal);
      if (mySeq !== seq) { return; }
      setSummary(summary);
      renderExposures(exposureDoc.exposures || []);
      fleet.hidden = false;
      opened = true;
    } catch (err) {
      if (mySeq !== seq) { return; }
      if (err && err.name === "AbortError") { return; }
      showError("Unable to load the fleet. Check the operations token and try again.");
    }
  }

  function openDashboard() {
    opened = true;
    loadFleet(true);
  }

  openBtn.addEventListener("click", openDashboard);
  refreshBtn.addEventListener("click", function () {
    if (!opened) {
      return;
    }
    loadFleet(false);
  });
  ecosystemSelect.addEventListener("change", function () {
    if (!opened) {
      return;
    }
    loadFleet(false);
  });
  tokenInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      ev.preventDefault();
      openDashboard();
    }
  });
})();
</script>
</body>
</html>
"""
