/* ML DDoS dashboard front-end. Talks to the Flask JSON API. */
"use strict";

const C = {
  good: "#0ca30c", warn: "#fab219", crit: "#e66767",
  blue: "#3987e5", orange: "#d95926", aqua: "#199e70",
  grid: "#2c2c2a", text: "#c3c2b7", muted: "#898781",
};
const CLASS_COLOR = { BENIGN: C.good, SUSPICIOUS: C.warn, DDoS: C.crit };

let state = { phase: "normal", model: null, auto: false, autoTimer: null };
let timelineChart, scatterChart, metricsChart;

const $ = (id) => document.getElementById(id);

/* ---------- init ---------- */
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
  $("modelSelect").addEventListener("change", (e) => { state.model = e.target.value; });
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
  if (!r.models || r.models.length === 0) {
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
  $("footNote").textContent = r.live_capture ? "Live capture available" : "Simulation mode";
}

/* ---------- charts ---------- */
function initCharts() {
  timelineChart = new Chart($("timelineChart"), {
    type: "line",
    data: { labels: [], datasets: [
      ds("Benign", C.good), ds("Suspicious", C.warn), ds("DDoS", C.crit),
    ] },
    options: baseOpts({ x: "Capture window", y: "Flows" }),
  });

  scatterChart = new Chart($("scatterChart"), {
    type: "scatter",
    data: { datasets: [
      pts("Benign", C.good), pts("Suspicious", C.warn), pts("DDoS", C.crit),
    ] },
    options: Object.assign(baseOpts({ x: "Packet rate (pkt/s)", y: "Risk score" }), {
      scales: {
        x: axis("Packet rate (pkt/s)"),
        y: Object.assign(axis("Risk score"), { min: 0, max: 100 }),
      },
    }),
  });

  metricsChart = new Chart($("metricsChart"), {
    type: "bar",
    data: { labels: [], datasets: [
      bar("Precision", C.blue), bar("Recall", C.orange), bar("F1", C.aqua),
    ] },
    options: Object.assign(baseOpts({ x: "", y: "Score" }), {
      scales: { x: axis(""), y: Object.assign(axis("Score"), { min: 0, max: 1 }) },
    }),
  });
}

const ds = (label, color) => ({
  label, data: [], borderColor: color, backgroundColor: color,
  tension: 0.25, borderWidth: 2, pointRadius: 3, pointHoverRadius: 5,
});
const pts = (label, color) => ({
  label, data: [], backgroundColor: color, borderColor: "#1a1a19",
  borderWidth: 1, pointRadius: 5, pointHoverRadius: 7,
});
const bar = (label, color) => ({ label, data: [], backgroundColor: color });

function axis(title) {
  return {
    title: { display: !!title, text: title, color: C.muted },
    grid: { color: C.grid }, ticks: { color: C.muted },
  };
}
function baseOpts(titles) {
  return {
    responsive: true, maintainAspectRatio: false,
    interaction: { mode: "nearest", intersect: false },
    plugins: { legend: { labels: { color: C.text, usePointStyle: true, boxWidth: 8 } } },
    scales: { x: axis(titles.x), y: axis(titles.y) },
  };
}

/* ---------- actions ---------- */
async function step() {
  try {
    const r = await fetch("/api/step", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phase: state.phase, model: state.model }),
    }).then((x) => x.json());
    render(r);
  } catch (e) {
    setStatus("error: " + e.message, false);
  }
}

async function reset() {
  await fetch("/api/reset", { method: "POST" });
  timelineChart.data.labels = [];
  timelineChart.data.datasets.forEach((d) => (d.data = []));
  timelineChart.update();
  scatterChart.data.datasets.forEach((d) => (d.data = []));
  scatterChart.update();
  ["kpiFlows", "kpiDdos", "kpiSusp", "kpiRisk"].forEach((id) => ($(id).textContent = "—"));
  $("kpiDdosPct").textContent = "";
  emptyRow("alertsTable", 5, "No alerts yet — switch to <b>Surge</b> and press <b>Step</b>.");
  emptyRow("flowsTable", 7, "Press <b>Step</b> to capture and score a window.");
}

function toggleAuto() {
  state.auto = !state.auto;
  const btn = $("autoBtn");
  btn.classList.toggle("active-toggle", state.auto);
  btn.textContent = state.auto ? "⏸ Auto" : "Auto";
  setStatus(state.auto ? "running" : "idle", state.auto);
  if (state.auto) {
    step();
    state.autoTimer = setInterval(step, 1500);
  } else {
    clearInterval(state.autoTimer);
  }
}

/* ---------- rendering ---------- */
function render(r) {
  const s = r.summary;
  $("kpiFlows").textContent = s.total;
  $("kpiDdos").textContent = s.ddos;
  $("kpiSusp").textContent = s.suspicious;
  $("kpiRisk").textContent = Math.round(s.mean_risk) + "/100";
  $("kpiDdosPct").textContent = s.total ? `${Math.round((100 * s.ddos) / s.total)}% of window` : "";

  // timeline
  timelineChart.data.labels = r.timeline.map((d) => d.t);
  timelineChart.data.datasets[0].data = r.timeline.map((d) => d.benign);
  timelineChart.data.datasets[1].data = r.timeline.map((d) => d.suspicious);
  timelineChart.data.datasets[2].data = r.timeline.map((d) => d.ddos);
  timelineChart.update("none");

  // scatter (current window)
  const byClass = { BENIGN: [], SUSPICIOUS: [], DDoS: [] };
  r.flows.forEach((f) => {
    (byClass[f.classification] || byClass.BENIGN).push({ x: f.packet_rate, y: f.risk_score });
  });
  scatterChart.data.datasets[0].data = byClass.BENIGN;
  scatterChart.data.datasets[1].data = byClass.SUSPICIOUS;
  scatterChart.data.datasets[2].data = byClass.DDoS;
  scatterChart.update("none");

  renderAlerts(r.alerts);
  renderFlows(r.flows);
}

function renderAlerts(alerts) {
  const tb = $("alertsTable").querySelector("tbody");
  if (!alerts.length) { emptyRow("alertsTable", 5, "No alerts yet."); return; }
  tb.innerHTML = alerts.map((a) => `
    <tr><td>${a.time.split("T")[1] || a.time}</td><td>${a.src_ip}</td>
    <td>${a.risk}</td><td><b>${a.action}</b></td><td>${a.mode}</td></tr>`).join("");
}

function renderFlows(flows) {
  const tb = $("flowsTable").querySelector("tbody");
  if (!flows.length) { emptyRow("flowsTable", 7, "No flows."); return; }
  tb.innerHTML = flows.map((f) => `
    <tr>
      <td>${f.src_ip}</td>
      <td><span class="pill ${f.classification}">${f.classification}</span></td>
      <td>${f.risk_score}</td>
      <td>${f.probability.toFixed(3)}</td>
      <td>${f.recommended_action}</td>
      <td>${Math.round(f.packet_rate)}</td>
      <td>${f.syn_ack_ratio.toFixed(2)}</td>
    </tr>`).join("");
}

function emptyRow(tableId, cols, msg) {
  $(tableId).querySelector("tbody").innerHTML =
    `<tr class="empty"><td colspan="${cols}">${msg}</td></tr>`;
}

async function loadMetrics() {
  const r = await fetch("/api/metrics").then((x) => x.json());
  const models = r.models || {};
  const names = Object.keys(models);
  const tb = $("metricsTable").querySelector("tbody");
  if (!names.length) { emptyRow("metricsTable", 7, "Run <code>python -m ddos.evaluate</code>."); return; }

  const order = ["RandomForest", "XGBoost", "IsolationForest", "ThresholdBaseline"]
    .filter((n) => names.includes(n));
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
  const p = $("statusPill");
  p.textContent = text;
  p.classList.toggle("running", !!running);
}
const f3 = (x) => (x == null ? "—" : Number(x).toFixed(3));
