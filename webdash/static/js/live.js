/* Live Detection page: one continuous stream + Launch / Stop DDoS attack.
   Every number, colour and alert comes from the server's model predictions —
   the attack button only asks the server to inject controlled attack traffic. */
"use strict";

const L = {
  env: null, model: null, source: "synthetic", scenario: null, running: false, attack: false,
  timer: null, inFlight: false, schema: null, envs: {}, models: [], flows: [], pinned: null,
  metrics: null, liveCapture: false, pcapJobs: [],
};
const charts = {};
const SOURCE_LABEL = { synthetic: "Synthetic", live: "Live TShark", pcap: "PCAP replay" };

registerPage("live", {
  async init() {
    initCharts();
    wire();
    const [schema, envs, models, metrics] = await Promise.all([
      api("/api/schema"), api("/api/environments"), api("/api/models"), api("/api/metrics")]);
    L.schema = schema;
    $("featCount").textContent = `(${schema.n_features} features)`;
    renderFeatureList(schema);
    fillEnvironments(envs);
    fillModels(models);
    renderMetrics(metrics);
    await restore();
    renderIdle();
    L.freshInit = true;
  },
  async show() {
    // Models, versions and processed recordings may have changed on the other pages.
    if (!L.schema) return;
    if (L.freshInit) {
      L.freshInit = false;
      if (window.LIVE_PRESET) applyPreset(window.LIVE_PRESET);
      window.LIVE_PRESET = null;
      return;
    }
    const [models, metrics] = await Promise.all([api("/api/models"), api("/api/metrics")]);
    const keep = L.model;
    fillModels(models);
    if (L.models.some((m) => m.id === keep)) { L.model = keep; $("modelSelect").value = keep; }
    renderMetrics(metrics);
    if (window.LIVE_PRESET) applyPreset(window.LIVE_PRESET);
    window.LIVE_PRESET = null;
  },
});

function applyPreset(p) {
  if (p.source === "pcap" && L.pcapJobs.some((j) => j.id === p.job)) {
    $("pcapSelect").value = p.job;
    if (p.speed) $("speedSelect").value = p.speed;
    setSource("pcap");
    if (!L.running) toggleRun();
  }
}

/* ---------------------------------------------------------------- controls */
function wire() {
  $("runBtn").addEventListener("click", toggleRun);
  $("attackBtn").addEventListener("click", toggleAttack);
  $("resetBtn").addEventListener("click", reset);
  $("envSelect").addEventListener("change", (e) => { L.env = e.target.value; fillScenarios(); renderContextIdle(); });
  $("modelSelect").addEventListener("change", (e) => { L.model = e.target.value; highlightModel(); });
  $("scenarioSelect").addEventListener("change", (e) => { L.scenario = e.target.value; renderContextIdle(); });
  $("pcapSelect").addEventListener("change", renderContextIdle);
  $("ifaceInput").addEventListener("input", () => { L.ifaceEdited = true; });
  document.querySelectorAll("#sourceSeg button").forEach((b) =>
    b.addEventListener("click", () => { if (!b.disabled) setSource(b.dataset.source); }));
}

function fillEnvironments(r) {
  const sel = $("envSelect");
  sel.innerHTML = "";
  (r.environments || []).forEach((e) => {
    L.envs[e.id] = e;
    sel.insertAdjacentHTML("beforeend", `<option value="${esc(e.id)}">${esc(e.name)}</option>`);
  });
  L.env = r.default;
  sel.value = L.env;
  L.trafficSource = r.traffic_source;
  L.holdout = r.holdout;
  fillScenarios();
}

function fillScenarios() {
  const env = L.envs[L.env];
  const sel = $("scenarioSelect");
  const prev = L.scenario;
  sel.innerHTML = "";
  (env ? env.scenarios : []).forEach((s) => {
    const tag = s.trained ? "" : " — unseen";
    sel.insertAdjacentHTML("beforeend", `<option value="${esc(s.id)}">${esc(s.label)}${tag}</option>`);
  });
  const ids = env ? env.scenarios.map((s) => s.id) : [];
  L.scenario = ids.includes(prev) ? prev : ids[0];
  sel.value = L.scenario;
}

function fillModels(r) {
  const sel = $("modelSelect");
  sel.innerHTML = "";
  L.models = r.models || [];
  if (!L.models.length) {
    sel.innerHTML = "<option>No models — run make train-all</option>";
    $("runBtn").disabled = $("attackBtn").disabled = true;
    setStatus("no models", "error");
    return;
  }
  L.models.forEach((m) => {
    const f1 = m.f1 != null ? ` · F1 ${f3(m.f1)}` : "";
    sel.insertAdjacentHTML("beforeend", `<option value="${esc(m.id)}">${esc(m.label)}${f1}</option>`);
  });
  L.model = r.default;
  sel.value = L.model;
  L.liveCapture = !!r.live_capture;
  // Pre-fill the capture interface the server itself uses (eth0 in a Codespace, en0 on a Mac)
  // unless the user has typed one.
  L.defaultIface = r.default_interface || "";
  if (r.default_interface && !L.ifaceEdited) $("ifaceInput").value = r.default_interface;
  L.pcapJobs = r.pcap_jobs || [];
  const live = $("srcLive"), pcap = $("srcPcap");
  live.disabled = !L.liveCapture;
  live.title = L.liveCapture ? "Capture real packets with TShark" : "TShark is not installed on this server";
  pcap.disabled = !L.pcapJobs.length;
  pcap.title = L.pcapJobs.length ? "Replay a processed recording" : "Upload a recording on the PCAP Analysis page first";
  const prevJob = $("pcapSelect").value;
  $("pcapSelect").innerHTML = L.pcapJobs.map((j) =>
    `<option value="${esc(j.id)}">${esc(j.filename)} (${j.window_count} windows)</option>`).join("");
  if (L.pcapJobs.some((j) => j.id === prevJob)) $("pcapSelect").value = prevJob;
}

function setSource(src) {
  if (L.source === src) return;
  L.source = src;
  document.querySelectorAll("#sourceSeg button").forEach((b) => b.classList.toggle("active", b.dataset.source === src));
  $("ifaceCtl").hidden = src !== "live";
  $("pcapCtl").hidden = src !== "pcap";
  $("speedCtl").hidden = src !== "pcap";
  $("scenarioCtl").hidden = src === "pcap";
  if (src === "pcap" && L.attack) L.attack = false;   // recorded traffic is never altered
  restartClock();
  updateButtons();
  renderContextIdle();
}

function toggleRun() {
  L.running = !L.running;
  updateButtons();
  if (L.running) { restartClock(); loop(); }
  else { clearTimeout(L.timer); renderIdle(true); }
}

function toggleAttack() {
  if (L.source === "pcap") return;
  L.attack = !L.attack;
  if (L.attack && !L.running) { L.running = true; restartClock(); loop(); }
  updateButtons();
}

function updateButtons() {
  $("runBtn").textContent = L.running ? "⏸ Pause traffic" : "▶ Start traffic";
  const a = $("attackBtn");
  a.textContent = L.attack ? "■ Stop attack" : "⚡ Launch DDoS attack";
  a.classList.toggle("on", L.attack);
  a.disabled = L.source === "pcap" || !L.models.length;
  a.title = L.source === "pcap" ? "Recorded traffic is replayed unchanged" : "";
  if (!L.running) setStatus("stopped");
  else if (L.attack) setStatus("attack traffic injected (simulated)", "attack");
  else setStatus(L.source === "live" ? `live · ${ifaceValue()}` : "monitoring", "running");
}

const ifaceValue = () => ($("ifaceInput").value || L.defaultIface || "").trim();

/* Every graph on this page refreshes once a second: one tick, one request.
   Synthetic and Live (TShark) return one 1-second window per tick. PCAP replay
   advances as many recorded windows as the chosen speed covers in the real time
   since the previous tick (1 s windows at 1x = one window a tick), so a slow
   request is caught up on the next tick instead of slowing the replay down. */
const TICK_MS = 1000;
const MAX_REPLAY_WINDOWS = 10;                         // "max" speed, windows per tick

async function loop() {
  if (!L.running || L.inFlight) return;
  L.inFlight = true;
  const started = performance.now();
  try {
    const n = windowsThisTick(started);
    if (n > 0) await step(n);
  } finally { L.inFlight = false; }
  const took = performance.now() - started;
  if (L.running) L.timer = setTimeout(loop, Math.max(0, TICK_MS - took));
}

function restartClock() {
  L.lastTick = null;
  L.replayOwed = 0;
}

function windowsThisTick(now) {
  if (L.source !== "pcap") return 1;
  const first = L.lastTick == null;
  const elapsed = first ? TICK_MS : Math.min(now - L.lastTick, 5000);
  L.lastTick = now;
  const speed = $("speedSelect").value;
  if (speed === "max") return MAX_REPLAY_WINDOWS;
  const job = L.pcapJobs.find((j) => j.id === $("pcapSelect").value);
  const perSecond = Number(speed) / ((job && job.window_seconds) || 1);   // recorded windows per real second
  L.replayOwed = (L.replayOwed || 0) + (perSecond * elapsed) / 1000;
  if (first) L.replayOwed = Math.max(L.replayOwed, 1);                    // show a window straight away
  const n = Math.min(MAX_REPLAY_WINDOWS * 2, Math.floor(L.replayOwed + 0.05));
  L.replayOwed -= n;
  return n;
}

async function step(windows = 1) {
  const r = await postJSON("/api/step", {
    model: L.model, environment: L.env, source: L.source, scenario: L.scenario, attack: L.attack,
    interface: ifaceValue(), pcap_job: $("pcapSelect").value, windows,
  });
  if (!r || r.error) { showError(r ? r.error : "No response from the server"); return; }
  L.failStreak = 0;
  renderWindow(r);
  updateButtons();
}

async function reset() {
  L.running = false;
  L.attack = false;
  clearTimeout(L.timer);
  await postJSON("/api/reset");
  L.pinned = null;
  L.flows = [];
  Object.values(charts).forEach((c) => { if (c !== charts.metrics) { c.data.labels = []; c.data.datasets.forEach((d) => (d.data = [])); c.$attackLevels = []; c.update(); } });
  setGauge(0);
  ["kpiFlows", "kpiDdos", "kpiSusp", "kpiAttackers", "kpiTruth"].forEach((id) => ($(id).textContent = "—"));
  ["kpiDdosSub", "kpiSuspSub"].forEach((id) => ($(id).textContent = ""));
  $("kpiFlowsSub").textContent = "awaiting traffic";
  $("kpiTruthSub").textContent = "no attack injected";
  emptyRow("attackersTable", 5, "No attackers identified.");
  emptyRow("flowsTable", 7, "Press <b>Start traffic</b> to score flows.");
  emptyRow("alertsTable", 7, "No alerts yet — press <b>Launch DDoS attack</b>.");
  $("featurePanel").innerHTML = `<p class="muted">Select a flow to see the exact features the model received.</p>`;
  updateButtons();
  renderIdle();
}

async function restore() {
  const s = await api("/api/state");
  if (s && s.timeline && s.timeline.length) renderTimeline(s.timeline);
  if (s && s.alerts && s.alerts.length) renderAlerts(s.alerts);
}

/* ---------------------------------------------------------------- banner + context */
function setBanner(state, icon, title, detail) {
  const b = $("banner");
  b.className = `banner ${state}`;
  $("bannerIcon").textContent = icon;
  $("bannerTitle").textContent = title;
  $("bannerDetail").innerHTML = detail;
}

function chips(modelInfo) {
  const env = L.envs[L.env];
  const m = L.models.find((x) => x.id === L.model);
  const model = modelInfo ? `${modelInfo.label} ${modelInfo.version}` : (m ? `${m.label}` : "");
  $("bannerChips").innerHTML = [env ? env.short : "", model, SOURCE_LABEL[L.source]]
    .filter(Boolean).map((c) => `<span class="chip">${esc(c)}</span>`).join("");
}

function renderIdle(paused) {
  setBanner("idle", "⏸", paused ? "Traffic paused" : "Traffic stopped",
    paused ? "Press <b>Start traffic</b> to resume monitoring." : "Press <b>Start traffic</b> to begin monitoring.");
  chips();
  renderContextIdle();
}

function scenarioInfo() {
  const env = L.envs[L.env];
  return env ? env.scenarios.find((s) => s.id === L.scenario) : null;
}

function renderContextIdle() {
  if (L.running) return;
  const env = L.envs[L.env];
  const sc = scenarioInfo();
  const parts = [];
  if (env) parts.push(`<b>${esc(env.name)}</b> — ${esc(env.objective)}`);
  if (L.source === "synthetic") parts.push(L.holdout ? "Normal flows replay real hold-out flows the models never trained on" : "Normal flows replay dataset flows");
  if (L.source === "pcap") parts.push("Recorded traffic: model predictions only, no ground truth");
  if (sc && L.source !== "pcap") parts.push(`Attack: ${esc(sc.label)} — ${sc.trained ? "trained" : "<span class='unseen'>UNSEEN</span>"} (${esc(sc.source)})`);
  $("contextLine").innerHTML = parts.join(" · ");
}

/* A live window can fail for a moment: TShark is restarted (every 10 min, or when another
   tab switches the interface) or a second is empty. Keep the stream and the attack running
   and retry; give up only after MAX_FAIL_STREAK failures in a row (e.g. no capture rights). */
const MAX_FAIL_STREAK = 5;

function showError(msg) {
  L.failStreak = (L.failStreak || 0) + 1;
  const capture = /No packets captured|TShark capture failed|TShark stopped/i.test(msg);
  const transient = capture && L.failStreak < MAX_FAIL_STREAK;
  if (!transient) { L.running = false; L.attack = false; L.failStreak = 0; clearTimeout(L.timer); updateButtons(); }
  setBanner("idle", "⚠", transient ? `Capture hiccup — retrying (${L.failStreak}/${MAX_FAIL_STREAK - 1})` : "Could not score this window", esc(msg));
  setStatus(transient ? "retrying capture" : "error", transient ? "running" : "error");
}

/* ---------------------------------------------------------------- render a window */
function renderWindow(r) {
  const s = r.summary, t = r.truth, w = r.window;
  const icons = { ok: "✓", warn: "!", crit: "⚠", idle: "·" };
  setBanner(r.banner.state, icons[r.banner.state] || "·", r.banner.title, esc(r.banner.detail) +
    (r.attackers.length && r.banner.state === "crit" ? ` · ${r.attackers.length} attacker IPs, mitigation logged (dry-run)` : ""));
  chips(r.model);
  renderContext(r);

  $("kpiFlows").textContent = s.total;
  $("kpiFlowsSub").textContent = `window #${r.tick}` + (w.injected ? ` · ${w.injected} injected` : "");
  $("kpiDdos").textContent = s.ddos;
  $("kpiDdosSub").textContent = s.total ? `${Math.round((100 * s.ddos) / s.total)}% of window` : "";
  $("kpiSusp").textContent = s.suspicious;
  $("kpiSuspSub").textContent = s.suspicious ? "needs review" : "";
  $("kpiAttackers").textContent = r.attackers.length;
  $("kpiAttackersSub").textContent = r.attackers.length ? `${r.totals.mitigations} actions logged (dry-run)` : "dry-run mitigation";
  if (t.injected) {
    $("kpiTruth").textContent = `${t.injected_detected}/${t.injected}`;
    const flaggedOnly = t.injected_flagged - t.injected_detected;
    $("kpiTruthSub").textContent = `${pct(t.injected_detected / t.injected, 0)} as DDoS` +
      (flaggedOnly > 0 ? ` (+${flaggedOnly} suspicious)` : "") +
      ` · ${t.normal_flagged} of ${t.normal_known} normal flagged`;
  } else if (t.captured) {
    $("kpiTruth").textContent = "—";
    $("kpiTruthSub").textContent = `${t.captured_flagged} of ${t.captured} captured flows flagged (no ground truth)`;
  } else {
    $("kpiTruth").textContent = "—";
    $("kpiTruthSub").textContent = t.normal_known ? `${t.normal_flagged} of ${t.normal_known} normal flows flagged` : "no attack injected";
  }

  setGauge(s.mean_risk);
  charts.donut.data.datasets[0].data = [s.benign, s.suspicious, s.ddos];
  charts.donut.$total = s.total;
  charts.donut.update("none");
  renderTimeline(r.timeline);
  renderStacked(charts.proto, r.protocols, 6);
  renderStacked(charts.service, r.services, 8);
  renderScatter(r.flows);
  renderAttackers(r.attackers);
  L.flows = r.flows;
  renderFlows(r.flows, r.tick);
  renderAlerts(r.alerts);
}

function renderContext(r) {
  const w = r.window, env = L.envs[w.environment];
  const parts = [];
  if (w.source === "synthetic") {
    parts.push(`Simulated <b>${esc(env ? env.name : w.environment)}</b> traffic`);
    parts.push(L.holdout ? "normal flows replay real hold-out flows the models never trained on" : "normal flows replay dataset flows");
  } else if (w.source === "live") {
    parts.push(`Live capture on <b>${esc(w.interface)}</b>: ${w.captured_packets} packets → ${w.captured_flows} flows`);
    if (w.excluded_ports && w.excluded_ports.length)
      parts.push(`dashboard's own traffic (TCP port ${w.excluded_ports.join(", ")}) not captured`);
  } else {
    parts.push(`Replaying <b>${esc(w.pcap_file)}</b> — window ${w.pcap_window} of ${w.pcap_windows}` + (w.replay_loop > 1 ? ` (loop ${w.replay_loop})` : ""));
    parts.push("predictions only, no ground truth");
  }
  if (w.injected) {
    const sc = (env ? env.scenarios : []).find((x) => x.id === w.scenario);
    const label = sc ? sc.label : w.scenario;
    parts.push(`<span class="inj">Injecting ${w.injected} ${esc(label)} flows (attack level ${w.attack_level}/4)</span> — ` +
      (w.trained ? "trained attack" : "<span class='unseen'>UNSEEN: not in training data</span>"));
  } else if (w.attack_level === 0 && L.attack) {
    parts.push("attack starting…");
  }
  const m = r.model;
  if (m && m.missing_features && m.missing_features.length) parts.push(`${m.missing_features.length} features imputed`);
  $("contextLine").innerHTML = parts.join(" · ");
}

/* ---------------------------------------------------------------- charts */
const attackBands = {
  id: "attackBands",
  beforeDatasetsDraw(chart) {
    const levels = chart.$attackLevels || [];
    if (!levels.length) return;
    const { ctx, chartArea: a, scales: { x } } = chart;
    const n = levels.length;
    const stepPx = n > 1 ? x.getPixelForValue(1) - x.getPixelForValue(0) : a.right - a.left;
    ctx.save();
    levels.forEach((lv, i) => {
      if (lv <= 0) return;
      const cx = x.getPixelForValue(i);
      const x0 = Math.max(a.left, cx - stepPx / 2), x1 = Math.min(a.right, cx + stepPx / 2);
      ctx.fillStyle = `rgba(240,89,90,${0.05 + 0.04 * lv})`;
      ctx.fillRect(x0, a.top, x1 - x0, a.bottom - a.top);
    });
    ctx.restore();
  },
};

/* Total flows of the window, written in the middle of the class donut. */
const donutCenter = {
  id: "donutCenter",
  afterDraw(chart) {
    const meta = chart.getDatasetMeta(0);
    if (!meta.data.length || chart.$total == null) return;
    const { x, y } = meta.data[0];
    const { ctx } = chart;
    ctx.save();
    ctx.textAlign = "center";
    ctx.fillStyle = C.text;
    ctx.font = "600 22px " + Chart.defaults.font.family;
    ctx.textBaseline = "bottom";
    ctx.fillText(String(chart.$total), x, y + 4);
    ctx.fillStyle = C.muted;
    ctx.font = "11px " + Chart.defaults.font.family;
    ctx.textBaseline = "top";
    ctx.fillText(chart.$total === 1 ? "flow" : "flows", x, y + 6);
    ctx.restore();
  },
};

/* Whole flows only: a count axis never shows 0.5 or 2.5 flows. */
const countTicks = { color: C.muted, precision: 0 };

/* The three classes are stacked, so the top edge is the total flows in the window and
   a handful of normal flows stays visible under a 200-flow flood. Monotone curves never
   dip below zero between windows. */
const timelineSet = (label, color, fill) => Object.assign(areaSet(label, color), {
  fill, cubicInterpolationMode: "monotone", tension: 0, pointRadius: 0, pointHoverRadius: 5, borderWidth: 1.5,
});

function initCharts() {
  charts.timeline = new Chart($("timelineChart"), {
    type: "line",
    data: { labels: [], datasets: [timelineSet("Normal", C.good, "origin"),
      timelineSet("Suspicious", C.warn, "-1"), timelineSet("DDoS", C.crit, "-1")] },
    options: baseOpts("Window", "Flows", {
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { labels: { color: C.text, usePointStyle: true, boxWidth: 8, padding: 12 } },
        tooltip: { itemSort: (a, b) => b.datasetIndex - a.datasetIndex,
          callbacks: { title: (items) => `Window ${items[0].label}`,
            footer: (items) => `Total: ${items.reduce((n, i) => n + (i.raw || 0), 0)} flows` } },
      },
      scales: {
        x: axis("Window", { ticks: { color: C.muted, maxRotation: 0, autoSkip: true, autoSkipPadding: 16 } }),
        y: Object.assign(axis("Flows (stacked)"), { stacked: true, beginAtZero: true, ticks: countTicks }) } }),
    plugins: [attackBands],
  });
  charts.donut = new Chart($("classDonut"), {
    type: "doughnut",
    data: { labels: ["Normal", "Suspicious", "DDoS"], datasets: [{ data: [0, 0, 0],
      backgroundColor: [C.good, C.warn, C.crit], borderColor: C.surface, borderWidth: 3, hoverOffset: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: "62%",
      plugins: { legend: { position: "bottom", labels: { color: C.text, usePointStyle: true, boxWidth: 8, padding: 10 } } } },
    plugins: [donutCenter],
  });
  const stackedOpts = (horizontal) => baseOpts("", "", {
    indexAxis: horizontal ? "y" : "x",
    scales: { x: Object.assign(axis(horizontal ? "Flows" : ""), { stacked: true, beginAtZero: true },
        horizontal ? { ticks: countTicks } : {}),
      y: Object.assign(horizontal ? categoryAxis("") : axis("Flows"), { stacked: true, beginAtZero: true },
        horizontal ? {} : { ticks: countTicks }) },
  });
  const stackedSets = () => [barSet("Normal", C.good), barSet("Suspicious", C.warn), barSet("DDoS", C.crit)];
  charts.proto = new Chart($("protoChart"), { type: "bar", data: { labels: [], datasets: stackedSets() }, options: stackedOpts(false) });
  charts.service = new Chart($("serviceChart"), { type: "bar", data: { labels: [], datasets: stackedSets() }, options: stackedOpts(true) });
  charts.scatter = new Chart($("scatterChart"), {
    type: "scatter",
    data: { datasets: [pointSet("Normal", C.good), pointSet("Suspicious", C.warn), pointSet("DDoS", C.crit)]
      .map((d) => Object.assign(d, { pointRadius: 4, pointHoverRadius: 7, borderWidth: 1.5, clip: 8 })) },
    options: baseOpts("", "", { scales: {
      x: axis("Packets per second (log)", { type: "logarithmic",
        ticks: { color: C.muted, maxRotation: 0, autoSkip: true,
          callback: (v) => (Number.isInteger(Math.log10(v)) ? fmt(v) : "") } }),
      y: Object.assign(axis("Risk score"), { min: 0, max: 100 }) } }),
  });
  charts.metrics = new Chart($("metricsChart"), {
    type: "bar",
    data: { labels: [], datasets: [barSet("F1", C.aqua), barSet("Recall", C.blue), barSet("False-positive rate", C.orange)] },
    options: baseOpts("", "", { indexAxis: "y", scales: { x: Object.assign(axis("Score"), { min: 0, max: 1 }), y: axis("") } }),
  });
}

function renderTimeline(tl) {
  const c = charts.timeline;
  c.data.labels = tl.map((d) => d.t);
  c.data.datasets[0].data = tl.map((d) => d.benign);
  c.data.datasets[1].data = tl.map((d) => d.suspicious);
  c.data.datasets[2].data = tl.map((d) => d.ddos);
  c.$attackLevels = tl.map((d) => d.attack_level || 0);
  c.update("none");
}

function renderStacked(chart, rows, limit) {
  rows = rows.slice(0, limit);
  chart.data.labels = rows.map((r) => r.name);
  chart.data.datasets[0].data = rows.map((r) => r.flows - r.ddos - r.suspicious);
  chart.data.datasets[1].data = rows.map((r) => r.suspicious);
  chart.data.datasets[2].data = rows.map((r) => r.ddos);
  chart.update("none");
}

function renderScatter(flows) {
  const by = { BENIGN: [], SUSPICIOUS: [], DDoS: [] };
  flows.forEach((f) => (by[f.classification] || by.BENIGN).push({ x: Math.max(Number(f.flow_packets_per_s) || 0, 0.01), y: f.risk_score }));
  charts.scatter.data.datasets[0].data = by.BENIGN;
  charts.scatter.data.datasets[1].data = by.SUSPICIOUS;
  charts.scatter.data.datasets[2].data = by.DDoS;
  charts.scatter.update("none");
}

function setGauge(risk) {
  const v = Math.round(Math.max(0, Math.min(100, risk || 0)));
  const col = v >= 67 ? C.crit : v >= 34 ? C.warn : C.good;
  const g = $("riskGauge");
  g.style.setProperty("--val", v);
  g.style.setProperty("--gc", col);
  $("gaugeNum").textContent = v;
  $("gaugeNum").style.color = col;
}

/* ---------------------------------------------------------------- tables */
function originTag(f) {
  if (f.origin === "injected-attack") return `<span class="tag sim">simulated attack</span>` + (f.unseen ? ` <span class="tag unseen">unseen</span>` : "");
  if (f.origin === "synthetic-normal") return `<span class="tag">simulated normal</span>`;
  if (f.origin === "captured") return `<span class="tag live">captured</span>`;
  return `<span class="tag">${esc(f.origin)}</span>`;
}

function renderAttackers(rows) {
  if (!rows.length) { emptyRow("attackersTable", 5, "No attackers identified."); return; }
  $("attackersTable").querySelector("tbody").innerHTML = rows.map((a) => `
    <tr><td class="mono">${esc(a.ip)}${a.simulated ? ` <span class="tag sim">sim</span>` : ""}</td>
      <td>${a.flows}</td><td>${a.max_risk}</td><td>${esc(a.attack_type || "—")}</td><td>${actionTag(a.action)}</td></tr>`).join("");
}

function renderFlows(flows, tick) {
  const tb = $("flowsTable").querySelector("tbody");
  if (!flows.length) { emptyRow("flowsTable", 7, "No flows in this window."); return; }
  tb.innerHTML = flows.map((f, i) => `
    <tr data-i="${i}" class="${L.pinned && L.pinned.i === i && L.pinned.tick === tick ? "sel" : ""}">
      <td class="mono">${esc(f.src_ip)}</td>
      <td class="mono">${esc(f.dst_ip)}${f.dst_port ? ":" + f.dst_port : ""}</td>
      <td>${esc(f.service)}<span class="muted small"> · ${esc(f.protocol_name)}</span></td>
      <td>${pill(f.classification)}</td>
      <td>${f.risk_score}</td>
      <td>${esc(f.attack_type || "—")}</td>
      <td>${originTag(f)}</td>
    </tr>`).join("");
  tb.querySelectorAll("tr[data-i]").forEach((tr) => tr.addEventListener("click", () => {
    const i = Number(tr.dataset.i);
    L.pinned = { i, tick, flow: flows[i] };
    tb.querySelectorAll("tr.sel").forEach((x) => x.classList.remove("sel"));
    tr.classList.add("sel");
    renderFeatures(flows[i], tick, true);
  }));
  if (L.pinned) renderFeatures(L.pinned.flow, L.pinned.tick, true);
  else renderFeatures(flows[0], tick, false);
}

function renderFeatureList(schema) {
  $("featListCount").textContent = `(${schema.n_features} features in ${Object.keys(schema.groups).length} groups)`;
  $("featureListTable").querySelector("tbody").innerHTML = schema.features.map((x, i) => `
    <tr><td class="mono">${i + 1}</td><td>${esc(x.group)}</td><td><b>${esc(x.label)}</b><div class="muted small mono">${esc(x.name)}</div></td>
      <td class="mono">${esc(x.unit)}</td><td>${esc(x.description)}</td></tr>`).join("");
}

function renderFeatures(f, tick, pinned) {
  if (!f || !L.schema) return;
  const groups = L.schema.groups;
  const byName = Object.fromEntries(L.schema.features.map((x, i) => [x.name, { ...x, i }]));
  let html = `<div class="feat-head">
      <div><span class="mono">${esc(f.src_ip)} → ${esc(f.dst_ip)}${f.dst_port ? ":" + f.dst_port : ""}</span>
        <div class="muted small">${esc(f.service)} · ${esc(f.protocol_name)} · window #${tick}</div></div>
      <div>${pill(f.classification)} <span class="muted small">p = ${f3(f.probability)}</span></div>
    </div>
    <div class="feat-note">${pinned ? `Pinned flow · <a href="#" id="followBtn">follow highest risk</a>` : "Highest-risk flow in this window"}${f.attack_type ? ` · attack type: <b>${esc(f.attack_type)}</b>` : ""}</div>`;
  Object.entries(groups).forEach(([g, names]) => {
    html += `<div class="feat-group"><div class="feat-gname">${esc(g)}</div>`;
    names.forEach((n) => {
      const meta = byName[n];
      const v = f.features ? f.features[meta.i] : null;
      html += `<div class="feat-row" title="${esc(meta.description)}"><span>${esc(meta.label)}</span>
        <span class="mono">${v == null ? "—" : fmt(v)}<span class="unit"> ${esc(meta.unit)}</span></span></div>`;
    });
    html += `</div>`;
  });
  html += `<p class="muted small">These ${L.schema.n_features} values are the model input. IP addresses, ports, service names and the origin tag are display labels only.</p>`;
  $("featurePanel").innerHTML = html;
  const fb = $("followBtn");
  if (fb) fb.addEventListener("click", (e) => { e.preventDefault(); L.pinned = null; if (L.flows.length) renderFeatures(L.flows[0], tick, false); });
}

function renderAlerts(alerts) {
  if (!alerts.length) { emptyRow("alertsTable", 7, "No alerts yet — press <b>Launch DDoS attack</b>."); return; }
  $("alertsTable").querySelector("tbody").innerHTML = alerts.map((a) => `
    <tr title="${esc(a.command || "")}">
      <td>${esc((a.time || "").split("T")[1] || a.time)}</td>
      <td class="mono">${esc(a.src_ip)}${a.simulated ? ` <span class="tag sim">sim</span>` : ""}</td>
      <td>${esc(a.attack_type || "—")}</td><td>${a.flows ?? "—"}</td><td>${a.risk}</td>
      <td>${actionTag(a.action)}</td><td><span class="tag">${esc((a.mode || "").replace("_", "-").toLowerCase())}</span></td>
    </tr>`).join("");
}

/* ---------------------------------------------------------------- offline benchmark */

function renderMetrics(r) {
  L.metrics = r;
  const models = (r && r.models) || {};
  const names = Object.keys(models);
  if (!names.length) { emptyRow("metricsTable", 6, esc((r && r.note) || "No benchmark yet.")); return; }
  $("benchSub").textContent = `(offline benchmark · ${r.test_rows.toLocaleString()} hold-out flows never used for training)`;
  names.sort((a, b) => (a === "ThresholdBaseline") - (b === "ThresholdBaseline") || (models[b].f1 || 0) - (models[a].f1 || 0));
  $("metricsTable").querySelector("tbody").innerHTML = names.map((n) => {
    const m = models[n];
    return `<tr data-model="${esc(n)}"><td>${esc(modelName(n))}</td><td>${f4(m.f1)}</td><td>${f4(m.recall)}</td>
      <td>${pct(m.false_positive_rate, 2)}</td><td>${f3(m.roc_auc)}</td><td>${m.detection_latency_ms != null ? m.detection_latency_ms.toFixed(4) : "—"}</td></tr>`;
  }).join("");
  const c = charts.metrics;
  c.data.labels = names.map(modelName);
  c.data.datasets[0].data = names.map((n) => models[n].f1);
  c.data.datasets[1].data = names.map((n) => models[n].recall);
  c.data.datasets[2].data = names.map((n) => models[n].false_positive_rate);
  c.update();
  highlightModel();
}

function highlightModel() {
  const base = (L.model || "").split("@")[0];
  document.querySelectorAll("#metricsTable tbody tr").forEach((tr) => tr.classList.toggle("sel", tr.dataset.model === base));
  if (!L.running) chips();
}
