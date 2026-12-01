/* Shared helpers for every dashboard page (charts, formatting, API calls). */
"use strict";

// Status colours (normal / suspicious / DDoS) are reserved for those states. The six
// series colours were validated for the dark surface with the dataviz palette checker.
const C = {
  good: "#4ade80", warn: "#fbbf24", crit: "#f87171",
  blue: "#3a86f5", orange: "#e8601f", aqua: "#10a375", yellow: "#c98500", magenta: "#dc4a8c", violet: "#8b74ee",
  grid: "rgba(255,255,255,0.06)", text: "#b7c0cb", muted: "#838e9b", surface: "#13171c",
};
const CLASS_COLOR = { BENIGN: C.good, SUSPICIOUS: C.warn, DDoS: C.crit };

const $ = (id) => document.getElementById(id);

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function api(path, options) {
  const res = await fetch(path, options);
  let body = null;
  try { body = await res.json(); } catch (_) { body = { error: `HTTP ${res.status}` }; }
  if (!res.ok && body && !body.error) body.error = `HTTP ${res.status}`;
  return body;
}
const postJSON = (path, data) =>
  api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data || {}) });

function fmt(x) {
  x = Number(x);
  if (!isFinite(x)) return "—";
  const a = Math.abs(x);
  if (a >= 1e9) return (x / 1e9).toFixed(1) + "G";
  if (a >= 1e6) return (x / 1e6).toFixed(1) + "M";
  if (a >= 1e3) return (x / 1e3).toFixed(1) + "k";
  if (a >= 100 || x === Math.round(x)) return String(Math.round(x));
  if (a >= 1) return x.toFixed(2);
  if (a === 0) return "0";
  return x.toPrecision(2);
}
const f3 = (x) => (x == null ? "—" : Number(x).toFixed(3));
const f4 = (x) => (x == null ? "—" : Number(x).toFixed(4));
const pct = (x, d = 1) => (x == null ? "—" : (100 * Number(x)).toFixed(d) + "%");

function pill(cls) { return `<span class="pill ${esc(cls)}">${esc(cls)}</span>`; }
function actionTag(a) {
  const c = a === "BLOCK" ? "block" : a === "RATE_LIMIT" ? "rate" : "";
  return `<span class="tag ${c}">${esc(a)}</span>`;
}
function emptyRow(tableId, cols, html) {
  $(tableId).querySelector("tbody").innerHTML = `<tr class="empty"><td colspan="${cols}">${html}</td></tr>`;
}

function setStatus(text, mode) {
  $("statusText").textContent = text;
  const p = $("statusPill");
  p.classList.toggle("running", mode === "running");
  p.classList.toggle("attack", mode === "attack");
  p.classList.toggle("error", mode === "error");
}

/* ---- Chart.js helpers ---- */
function initChartDefaults() {
  Chart.defaults.color = C.text;
  Chart.defaults.borderColor = C.grid;
  Chart.defaults.font.family = "Archivo, -apple-system, 'Segoe UI', sans-serif";
  Chart.defaults.font.size = 12;
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: "#191e24", borderColor: "#303945", borderWidth: 1,
    titleColor: "#edf0f4", bodyColor: "#b7c0cb", padding: 10, cornerRadius: 8, boxPadding: 4,
    titleFont: { family: "JetBrains Mono, monospace", size: 11, weight: "600" },
  });
}
function axis(title, extra) {
  return Object.assign({ title: { display: !!title, text: title, color: C.muted, font: { size: 11 } },
    grid: { color: C.grid }, ticks: { color: C.muted } }, extra || {});
}
/* Category axis of a horizontal bar chart. Long names ("Hospital management
   portal") are shortened with "…" on narrow charts instead of being cut off at
   the canvas edge; the tooltip still shows the full name. */
function labelTick(value) {
  const label = String(this.getLabelForValue(value));
  const max = this.chart.width < 520 ? 16 : 36;
  return label.length > max ? label.slice(0, max - 1) + "…" : label;
}
function categoryAxis(title, extra) {
  const a = axis(title, extra);
  a.ticks = Object.assign({}, a.ticks, { callback: labelTick });
  return a;
}
function baseOpts(xTitle, yTitle, extra) {
  return Object.assign({
    responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
    interaction: { mode: "nearest", intersect: false },
    plugins: { legend: { labels: { color: C.text, usePointStyle: true, boxWidth: 8, padding: 12 } } },
    scales: { x: axis(xTitle), y: axis(yTitle) },
  }, extra || {});
}
// Area fill: the line colour fading to transparent towards the baseline.
function fade(color, top = "4d", bottom = "03") {
  return (ctx) => {
    const { chart } = ctx;
    if (!chart.chartArea) return color + "33";
    const g = chart.ctx.createLinearGradient(0, chart.chartArea.top, 0, chart.chartArea.bottom);
    g.addColorStop(0, color + top);
    g.addColorStop(1, color + bottom);
    return g;
  };
}
const areaSet = (label, color) => ({ label, data: [], borderColor: color, backgroundColor: fade(color),
  fill: true, tension: 0.35, borderWidth: 2, pointRadius: 2, pointHoverRadius: 6,
  pointBackgroundColor: color, pointBorderColor: C.surface, pointBorderWidth: 1.5 });
const barSet = (label, color, extra) => Object.assign({ label, data: [], backgroundColor: color,
  borderRadius: 4, maxBarThickness: 28 }, extra || {});
const pointSet = (label, color) => ({ label, data: [], backgroundColor: color, borderColor: C.surface,
  borderWidth: 2, pointRadius: 6, pointHoverRadius: 8 });

/* ---- page router (#live, #pcap, #datasets, #training, #compare, #reports) ---- */
const PAGES = {};
function registerPage(id, def) { PAGES[id] = Object.assign({ inited: false }, def); }

async function route() {
  const want = (location.hash || "#live").slice(1);
  const id = PAGES[want] ? want : "live";
  document.querySelectorAll("main.page").forEach((m) => (m.hidden = m.id !== `page-${id}`));
  document.querySelectorAll("#tabs a").forEach((a) => a.classList.toggle("active", a.getAttribute("href") === `#${id}`));
  const page = PAGES[id];
  window.scrollTo(0, 0);
  if (!page.inited) { page.inited = true; if (page.init) await page.init(); }
  if (page.show) page.show();
}
window.addEventListener("hashchange", route);
window.addEventListener("DOMContentLoaded", () => { initChartDefaults(); route(); });

/* ---- small UI helpers shared by the pages ---- */
function progress(barId, textId, frac, text) {
  const wrap = $(barId).closest(".progress");
  wrap.hidden = false;
  $(barId).style.width = `${Math.round(100 * Math.max(0, Math.min(1, frac)))}%`;
  $(textId).textContent = text;
}
async function pollJob(jobId, onTick, everyMs = 1000) {
  for (;;) {
    const j = await api(`/api/jobs/${jobId}`);
    onTick(j);
    if (!j || j.error && !j.status || j.status !== "running") return j;
    await new Promise((r) => setTimeout(r, everyMs));
  }
}
function fmtBytes(n) {
  n = Number(n) || 0;
  return n >= 1e9 ? (n / 1e9).toFixed(2) + " GB" : n >= 1e6 ? (n / 1e6).toFixed(1) + " MB" : (n / 1e3).toFixed(0) + " KB";
}
const MODEL_NAMES = { LogisticRegression: "Logistic Regression", NaiveBayes: "Naive Bayes", DecisionTree: "Decision Tree",
  RandomForest: "Random Forest", IsolationForest: "Isolation Forest", ThresholdBaseline: "Threshold rules",
  Ensemble: "Ensemble", AttackType: "Attack-type classifier" };
const modelName = (n) => MODEL_NAMES[n] || n;
// Validated categorical order — never cycled: at most six series per chart.
const SERIES = [C.blue, C.orange, C.aqua, C.yellow, C.magenta, C.violet];
