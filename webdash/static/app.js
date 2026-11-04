/* ML DDoS dashboard front-end. Talks to the Flask JSON API. */
"use strict";

const C = {
  good: "#19b519", warn: "#fab219", crit: "#f0595a",
  blue: "#3b8aef", violet: "#8b7cf0", orange: "#e0652f", aqua: "#1fb183",
  grid: "rgba(255,255,255,0.07)", text: "#c3c2bb", muted: "#8a8882", surface: "#161619",
};
const CLASS_COLOR = { BENIGN: C.good, SUSPICIOUS: C.warn, DDoS: C.crit };

let state = { phase: "normal", model: null, auto: false, autoTimer: null };
let timelineChart, scatterChart, metricsChart, classDonut, attackChart;

const $ = (id) => document.getElementById(id);

window.addEventListener("DOMContentLoaded", async () => {
  Chart.defaults.color = C.text;
  Chart.defaults.borderColor = C.grid;
  Chart.defaults.font.family = "system-ui, -apple-system, sans-serif";
  initCharts();
  wireControls();
  await loadModels();
  await loadMetrics();
  await restoreState();
});

function wireControls() {
  $("stepBtn").addEventListener("click", () => step());
  $("resetBtn").addEventListener("click", () => reset());
  $("autoBtn").addEventListener("click", toggleAuto);
  $("modelSelect").addEventListener("change", (e) => { state.model = e.target.value; loadMetrics(); });
  document.querySelectorAll("#phaseSeg button").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("#phaseSeg button").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.phase = b.dataset.phase;
    });
  });
}

async function loadModels() {
  const r = await fetch("/api/models").then((x) => x.json());
  const sel = $("modelSelect");
  sel.innerHTML = "";
  if (!r.models || !r.models.length) {
    sel.innerHTML = "<option>No models — run training</option>";
    setStatus("no models", false);
    return;
  }
  r.models.forEach((m) => {
    const o = document.createElement("option");
    o.value = m; o.textContent = m;
    if (m === r.default) o.selected = true;
    sel.appendChild(o);
  });
  state.model = r.default;
  $("footNote").textContent = r.live_capture ? "Live TShark capture available" : "Replay / simulation mode";
  // Reveal the live-capture control only when TShark is available on the host.
  if (r.live_capture) {
    $("liveCtl").hidden = false;
    $("liveToggle").addEventListener("change", (e) => {
      $("phaseSeg").classList.toggle("disabled", e.target.checked);
    });
  }
}

const liveOn = () => { const t = $("liveToggle"); return !!(t && t.checked); };
const ifaceVal = () => ($("ifaceInput") && $("ifaceInput").value.trim()) || "en0";

/* ---------- charts ---------- */
function initCharts() {
  timelineChart = new Chart($("timelineChart"), {
    type: "line",
    data: { labels: [], datasets: [area("Benign", C.good), area("Suspicious", C.warn), area("DDoS", C.crit)] },
    options: baseOpts({ x: "Capture window", y: "Flows" }),
  });

  scatterChart = new Chart($("scatterChart"), {
    type: "scatter",
    data: { datasets: [pts("Benign", C.good), pts("Suspicious", C.warn), pts("DDoS", C.crit)] },
    options: Object.assign(baseOpts({ x: "Packet rate (pkt/s)", y: "Risk score" }), {
      scales: { x: axis("Packet rate (pkt/s)", { type: "logarithmic" }), y: Object.assign(axis("Risk score"), { min: 0, max: 100 }) },
    }),
  });

  classDonut = new Chart($("classDonut"), {
    type: "doughnut",
    data: { labels: ["Benign", "Suspicious", "DDoS"], datasets: [{
      data: [0, 0, 0], backgroundColor: [C.good, C.warn, C.crit],
      borderColor: C.surface, borderWidth: 3, hoverOffset: 6,
    }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: "62%",
      plugins: { legend: { position: "bottom", labels: { color: C.text, usePointStyle: true, boxWidth: 8, padding: 12 } } } },
  });

  metricsChart = new Chart($("metricsChart"), {
    type: "bar",
    data: { labels: [], datasets: [bar("Precision", C.blue), bar("Recall", C.orange), bar("F1", C.aqua)] },
    options: Object.assign(baseOpts({ x: "", y: "Score" }), {
      scales: { x: axis(""), y: Object.assign(axis("Score"), { min: 0, max: 1 }) },
    }),
  });

  attackChart = new Chart($("attackChart"), {
    type: "bar",
    data: { labels: [], datasets: [bar("ML model", C.aqua), bar("Threshold baseline", C.crit)] },
    options: {
      indexAxis: "y", responsive: true, maintainAspectRatio: false,
      plugins: { legend: { labels: { color: C.text, usePointStyle: true, boxWidth: 8 } },
        tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${(c.raw * 100).toFixed(1)}% caught` } } },
      scales: { x: Object.assign(axis("Recall (fraction of attack flows caught)"), { min: 0, max: 1 }), y: axis("") },
    },
  });
}

const area = (label, color) => ({
  label, data: [], borderColor: color, backgroundColor: color + "22",
  fill: true, tension: 0.3, borderWidth: 2, pointRadius: 2.5, pointHoverRadius: 5,
});
const pts = (label, color) => ({ label, data: [], backgroundColor: color, borderColor: C.surface, borderWidth: 1, pointRadius: 5, pointHoverRadius: 7 });
const bar = (label, color) => ({ label, data: [], backgroundColor: color, borderRadius: 4, maxBarThickness: 26 });

function axis(title, extra) {
  return Object.assign({ title: { display: !!title, text: title, color: C.muted, font: { size: 11 } },
    grid: { color: C.grid }, ticks: { color: C.muted } }, extra || {});
}
function baseOpts(t) {
  return { responsive: true, maintainAspectRatio: false, interaction: { mode: "nearest", intersect: false },
    plugins: { legend: { labels: { color: C.text, usePointStyle: true, boxWidth: 8 } } },
    scales: { x: axis(t.x), y: axis(t.y) } };
}

/* ---------- actions ---------- */
async function step() {
  const live = liveOn();
  if (live) setStatus("capturing 5s…", true);
  try {
    const r = await fetch("/api/step", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phase: state.phase, model: state.model, live, interface: ifaceVal() }) }).then((x) => x.json());
    if (r.error) { setStatus(r.error.slice(0, 46), false); return; }
    render(r);
    if (r.source === "tshark") setStatus("live · " + ifaceVal(), true);
    else if (!state.auto) setStatus("idle", false);
  } catch (e) { setStatus("error", false); }
}

async function reset() {
  await fetch("/api/reset", { method: "POST" });
  timelineChart.data.labels = [];
  timelineChart.data.datasets.forEach((d) => (d.data = []));
  timelineChart.update();
  scatterChart.data.datasets.forEach((d) => (d.data = []));
  scatterChart.update();
  classDonut.data.datasets[0].data = [0, 0, 0]; classDonut.update();
  setGauge(0);
  ["kpiFlows", "kpiDdos", "kpiSusp", "kpiMit"].forEach((id) => ($(id).textContent = "—"));
  $("kpiDdosPct").textContent = "";
  emptyRow("alertsTable", 4, "No alerts yet — switch to <b>Surge</b> and press <b>Step</b>.");
  emptyRow("flowsTable", 8, "Press <b>Step</b> to capture and score a window.");
}

function toggleAuto() {
  state.auto = !state.auto;
  const btn = $("autoBtn");
  btn.classList.toggle("active-toggle", state.auto);
  btn.textContent = state.auto ? "⏸ Auto" : "Auto";
  setStatus(state.auto ? "running" : "idle", state.auto);
  if (state.auto) { step(); state.autoTimer = setInterval(step, 1500); }
  else clearInterval(state.autoTimer);
}

/* ---------- rendering ---------- */
function render(r) {
  const s = r.summary;
  $("kpiFlows").textContent = s.total;
  $("kpiFlowsSub").textContent = `window #${r.tick}`;
  $("kpiDdos").textContent = s.ddos;
  $("kpiDdosPct").textContent = s.total ? `${Math.round((100 * s.ddos) / s.total)}% of window` : "";
  $("kpiSusp").textContent = s.suspicious;
  const mit = r.flows.filter((f) => f.recommended_action !== "MONITOR").length;
  $("kpiMit").textContent = mit;

  setGauge(s.mean_risk);
  classDonut.data.datasets[0].data = [s.benign, s.suspicious, s.ddos];
  classDonut.update("none");

  timelineChart.data.labels = r.timeline.map((d) => d.t);
  timelineChart.data.datasets[0].data = r.timeline.map((d) => d.benign);
  timelineChart.data.datasets[1].data = r.timeline.map((d) => d.suspicious);
  timelineChart.data.datasets[2].data = r.timeline.map((d) => d.ddos);
  timelineChart.update("none");

  const byClass = { BENIGN: [], SUSPICIOUS: [], DDoS: [] };
  r.flows.forEach((f) => (byClass[f.classification] || byClass.BENIGN).push({ x: Math.max(f.packet_rate, 0.1), y: f.risk_score }));
  scatterChart.data.datasets[0].data = byClass.BENIGN;
  scatterChart.data.datasets[1].data = byClass.SUSPICIOUS;
  scatterChart.data.datasets[2].data = byClass.DDoS;
  scatterChart.update("none");

  renderAlerts(r.alerts);
  renderFlows(r.flows);
}

function setGauge(risk) {
  const v = Math.round(Math.max(0, Math.min(100, risk)));
  const g = $("riskGauge");
  const col = v >= 67 ? C.crit : v >= 34 ? C.warn : C.good;
  g.style.setProperty("--val", v);
  g.style.setProperty("--gc", col);
  $("gaugeNum").textContent = v;
  $("gaugeNum").style.color = col;
}

function renderAlerts(alerts) {
  const tb = $("alertsTable").querySelector("tbody");
  if (!alerts.length) { emptyRow("alertsTable", 4, "No alerts yet."); return; }
  tb.innerHTML = alerts.map((a) => {
    const cls = a.action === "BLOCK" ? "block" : "rate";
    return `<tr><td>${(a.time.split("T")[1] || a.time)}</td><td>${a.src_ip}</td>
      <td>${a.risk}</td><td><span class="tag ${cls}">${a.action}</span></td></tr>`;
  }).join("");
}

function renderFlows(flows) {
  const tb = $("flowsTable").querySelector("tbody");
  if (!flows.length) { emptyRow("flowsTable", 8, "No flows."); return; }
  tb.innerHTML = flows.map((f) => `
    <tr>
      <td>${f.src_ip}</td>
      <td><span class="pill ${f.classification}">${f.classification}</span></td>
      <td>${f.risk_score}</td>
      <td>${f.probability.toFixed(3)}</td>
      <td>${f.recommended_action}</td>
      <td>${fmt(f.packet_rate)}</td>
      <td>${fmt(f.byte_rate)}</td>
      <td>${f.syn_ack_ratio.toFixed(2)}</td>
    </tr>`).join("");
}

function emptyRow(id, cols, msg) {
  $(id).querySelector("tbody").innerHTML = `<tr class="empty"><td colspan="${cols}">${msg}</td></tr>`;
}

async function loadMetrics() {
  const r = await fetch("/api/metrics").then((x) => x.json());
  const models = r.models || {};
  const names = Object.keys(models);
  const tb = $("metricsTable").querySelector("tbody");
  if (!names.length) { emptyRow("metricsTable", 7, "Run <code>make evaluate</code>."); return; }

  const order = ["RandomForest", "XGBoost", "IsolationForest", "ThresholdBaseline"].filter((n) => names.includes(n));
  tb.innerHTML = order.map((n) => {
    const m = models[n];
    return `<tr><td>${n}</td><td>${f3(m.accuracy)}</td><td>${f3(m.precision)}</td>
      <td>${f3(m.recall)}</td><td>${f3(m.f1)}</td><td>${f3(m.false_positive_rate)}</td>
      <td>${m.detection_latency_ms.toFixed(4)}</td></tr>`;
  }).join("");

  metricsChart.data.labels = order;
  metricsChart.data.datasets[0].data = order.map((n) => models[n].precision);
  metricsChart.data.datasets[1].data = order.map((n) => models[n].recall);
  metricsChart.data.datasets[2].data = order.map((n) => models[n].f1);
  metricsChart.update();

  renderAttackChart(models);
}

function renderAttackChart(models) {
  const mlName = state.model && models[state.model] && state.model !== "ThresholdBaseline"
    ? state.model : (models.XGBoost ? "XGBoost" : null);
  const base = models.ThresholdBaseline;
  if (!mlName || !base) return;
  const ml = models[mlName];
  const mlR = ml.per_attack_recall || {};
  const baseR = base.per_attack_recall || {};
  const types = Object.keys(mlR).filter((t) => t in baseR);
  // Show the types where the baseline misses the most (biggest ML−baseline gap).
  types.sort((a, b) => (mlR[b] - baseR[b]) - (mlR[a] - baseR[a]));
  const top = types.slice(0, 9);
  attackChart.data.labels = top.map(pretty);
  attackChart.data.datasets[0].label = mlName;
  attackChart.data.datasets[0].data = top.map((t) => mlR[t]);
  attackChart.data.datasets[1].data = top.map((t) => baseR[t]);
  attackChart.update();
}

function pretty(t) {
  return t.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fmt(x) {
  x = Number(x);
  if (x >= 1e6) return (x / 1e6).toFixed(1) + "M";
  if (x >= 1e3) return (x / 1e3).toFixed(1) + "k";
  return Math.round(x);
}

async function restoreState() {
  const r = await fetch("/api/state").then((x) => x.json());
  if (r.timeline && r.timeline.length) {
    timelineChart.data.labels = r.timeline.map((d) => d.t);
    timelineChart.data.datasets[0].data = r.timeline.map((d) => d.benign);
    timelineChart.data.datasets[1].data = r.timeline.map((d) => d.suspicious);
    timelineChart.data.datasets[2].data = r.timeline.map((d) => d.ddos);
    timelineChart.update();
  }
  if (r.alerts && r.alerts.length) renderAlerts(r.alerts);
}

function setStatus(text, running) {
  $("statusText").textContent = text;
  $("statusPill").classList.toggle("running", !!running);
}
const f3 = (x) => (x == null ? "—" : Number(x).toFixed(3));
