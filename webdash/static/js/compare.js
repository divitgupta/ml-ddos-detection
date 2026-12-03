/* Model Comparison: offline benchmark of the active models. */
"use strict";

// picked: model -> colour slot (0-5). A model keeps its colour while it stays picked.
const K = { b: null, charts: {}, picked: new Map(), scale: "log" };
const LOG_MIN = 1e-4;   // below 1 false alarm in the hold-out set: FPR 0 is drawn here on the log axis
const MAX_CURVES = SERIES.length;

function pickModel(name) {
  if (K.picked.has(name) || K.picked.size >= MAX_CURVES) return K.picked.has(name);
  const used = new Set(K.picked.values());
  K.picked.set(name, [...Array(MAX_CURVES).keys()].find((i) => !used.has(i)));
  return true;
}

registerPage("compare", {
  init() {
    const grouped = (title) => baseOpts("", "", { indexAxis: "y",
      scales: { x: Object.assign(axis(title), { min: 0 }), y: axis("", { ticks: { color: C.muted, autoSkip: false } }) } });
    K.charts.quality = new Chart($("cmpQuality"), { type: "bar",
      data: { labels: [], datasets: [barSet("Precision", C.blue), barSet("Recall", C.orange), barSet("F1", C.aqua)] },
      options: Object.assign(grouped("Score"), {}) });
    K.charts.errors = new Chart($("cmpErrors"), { type: "bar",
      data: { labels: [], datasets: [barSet("False-positive rate", C.orange), barSet("False-negative rate", C.violet)] },
      options: grouped("Rate") });
    K.charts.speed = new Chart($("cmpSpeed"), { type: "bar",
      data: { labels: [], datasets: [barSet("ms per flow", C.violet)] },
      options: baseOpts("", "", { indexAxis: "y", plugins: { legend: { display: false } },
        scales: { x: axis("Milliseconds per flow (log)", { type: "logarithmic",
          ticks: { color: C.muted, maxRotation: 0, callback: (v) => (Number.isInteger(Math.log10(v)) ? String(v) : "") } }),
          y: axis("", { ticks: { color: C.muted, autoSkip: false } }) } }) });
    const curveOpts = (kind) => ({
      responsive: true, maintainAspectRatio: false, animation: { duration: 250 }, parsing: false,
      interaction: { mode: "nearest", intersect: false, axis: "xy" },
      plugins: { legend: { display: false }, tooltip: { callbacks: { title: () => "", label: (c) => curveTooltip(kind, c) } } },
      elements: { point: { radius: 0, hitRadius: 6 }, line: { borderWidth: 2, tension: 0 } },
      layout: { padding: { top: 10, right: 8 } },
      datasets: { line: { clip: 10 }, scatter: { clip: 10 } },
      scales: {},
    });
    K.charts.roc = new Chart($("cmpRoc"), { type: "line", data: { datasets: [] }, options: curveOpts("roc") });
    K.charts.pr = new Chart($("cmpPr"), { type: "line", data: { datasets: [] }, options: curveOpts("pr") });
    document.querySelectorAll("#cmpScale button").forEach((b) => b.addEventListener("click", () => {
      K.scale = b.dataset.scale;
      document.querySelectorAll("#cmpScale button").forEach((x) => x.classList.toggle("active", x === b));
      renderCurves();
    }));
    $("cmpCmModel").addEventListener("change", renderConfusion);
  },
  async show() {
    K.b = await api("/api/benchmark");
    renderComparison();
  },
});

function rowsSorted() {
  const b = K.b;
  const rows = Object.entries(b.models || {}).map(([n, m]) => ({ name: n, ...m }));
  if (b.baseline) rows.push({ name: "ThresholdBaseline", version: "rules", method: "fixed rules", final_test: b.baseline.final_test, validation_cv: null });
  return rows.sort((a, c) => (a.name === "ThresholdBaseline") - (c.name === "ThresholdBaseline") || (c.final_test.f1 || 0) - (a.final_test.f1 || 0));
}

function renderComparison() {
  const b = K.b;
  if (!b || !b.models || !Object.keys(b.models).length) {
    emptyRow("cmpTable", 14, "No trained models yet — run training on the Model Training page.");
    return;
  }
  const d = b.data || {};
  $("cmpContext").innerHTML = d.run_id ? `Active models · latest activated run <b>${esc(d.run_id)}</b> · ${(d.rows || 0).toLocaleString()} flows from ` +
    `${esc((d.datasets || []).join(", "))} · ${d.n_features} features · ${(d.duplicates_dropped || 0).toLocaleString()} duplicates removed before splitting · ` +
    `<b>offline benchmark</b>, separate from live predictions` : "";
  const rows = rowsSorted();
  $("cmpTable").querySelector("tbody").innerHTML = rows.map((r) => {
    const f = r.final_test, cv = r.validation_cv && r.validation_cv.summary;
    const split = r.split === "cross_dataset" ? ` → ${esc(r.test_dataset)}` : r.test_size ? ` ${Math.round(100 - r.test_size * 100)}:${Math.round(r.test_size * 100)}` : "";
    return `<tr><td>${esc(modelName(r.name))}</td><td>${esc(r.version)}</td>
      <td class="small">${esc(r.method === "cv5" ? "5-fold CV" : r.method === "holdout" ? "hold-out" : r.method)}${esc(r.split && r.split !== "stratified" ? " · " + r.split : "")}${split}</td>
      <td>${f4(f.accuracy)}</td><td>${f4(f.precision)}</td><td>${f4(f.recall)}</td><td><b>${f4(f.f1)}</b></td>
      <td>${pct(f.false_positive_rate, 2)}</td><td>${pct(f.false_negative_rate, 2)}</td><td>${f4(f.roc_auc)}</td><td>${f4(f.pr_auc)}</td>
      <td>${f.detection_latency_ms != null ? f.detection_latency_ms.toFixed(5) : "—"}</td>
      <td>${f.throughput_flows_per_s != null ? Math.round(f.throughput_flows_per_s).toLocaleString() : "—"}</td>
      <td>${cv && cv.f1 ? `${f4(cv.f1.mean)} ± ${f4(cv.f1.std)}` : "—"}</td></tr>`;
  }).join("");

  const labels = rows.map((r) => modelName(r.name));
  const q = K.charts.quality;
  q.data.labels = labels;
  q.data.datasets[0].data = rows.map((r) => r.final_test.precision);
  q.data.datasets[1].data = rows.map((r) => r.final_test.recall);
  q.data.datasets[2].data = rows.map((r) => r.final_test.f1);
  q.options.scales.x.max = 1;
  q.update();
  const e = K.charts.errors;
  e.data.labels = labels;
  e.data.datasets[0].data = rows.map((r) => r.final_test.false_positive_rate);
  e.data.datasets[1].data = rows.map((r) => r.final_test.false_negative_rate);
  e.update();
  const sp = K.charts.speed;
  const timed = rows.filter((r) => r.final_test.detection_latency_ms);
  sp.data.labels = timed.map((r) => modelName(r.name));
  sp.data.datasets[0].data = timed.map((r) => r.final_test.detection_latency_ms);
  sp.update();

  if (!K.picked.size) {
    // the best model, the two that behave differently, and the rule baseline: a readable contrast
    const extra = ["IsolationForest", "NaiveBayes", "ThresholdBaseline"];
    rows.filter((r) => !extra.includes(r.name)).slice(0, 1).concat(rows.filter((r) => extra.includes(r.name)))
      .forEach((r) => pickModel(r.name));
  }
  $("cmpPick").innerHTML = rows.filter((r) => r.final_test.roc_curve).map((r) =>
    `<label class="check"><input type="checkbox" value="${esc(r.name)}" ${K.picked.has(r.name) ? "checked" : ""}/> ${esc(modelName(r.name))}</label>`).join("") +
    `<span class="muted small">up to ${MAX_CURVES} at once</span>`;
  $("cmpPick").querySelectorAll("input").forEach((cb) => cb.addEventListener("change", () => {
    if (cb.checked) cb.checked = pickModel(cb.value);
    else K.picked.delete(cb.value);
    renderCurves();
  }));
  renderCurves();

  $("cmpCmModel").innerHTML = rows.map((r) => `<option value="${esc(r.name)}">${esc(modelName(r.name))}</option>`).join("");
  renderConfusion();
  renderFamilies(rows);
  renderField(rows);
  renderAttackType();
}

/* Detection on the lab TEST floods and false alarms on benign / malware captures, read
   from packets exactly as Live mode does (ddos.field_eval). Higher is better for
   "caught", lower for "false alarms", so the colour scale flips between them. */
function renderField(rows) {
  const fc = K.b.field_check, t = $("cmpField");
  const head = t.querySelector("thead"), body = t.querySelector("tbody");
  if (!fc || !fc.available || !Object.keys(fc.models || {}).length) {
    head.innerHTML = "";
    body.innerHTML = `<tr class="empty"><td>${esc(fc && fc.reason ? fc.reason :
      "Not run for the active models yet: train again, or run python -m ddos.field_eval.")}</td></tr>`;
    $("cmpFieldNote").textContent = "";
    return;
  }
  const caps = fc.captures || [];
  const lab = caps.filter((c) => c.group === "lab");
  const benign = caps.filter((c) => c.group === "benign");
  const n = (list, k) => list.reduce((s, c) => s + (c[k] || 0), 0);
  $("cmpFieldNote").textContent = `${n(lab, "attack_flows").toLocaleString()} attack and ` +
    `${(n(lab, "flows") - n(lab, "attack_flows")).toLocaleString()} normal flows from the lab test recording ` +
    `(never trained on; labelled by testbed address) · ${n(benign, "flows").toLocaleString()} flows from ` +
    `${benign.length} benign and malware (not DDoS) captures · ${fc.window_seconds}-second windows, as in Live mode.`;
  const cell = (v, good) => {
    if (v == null) return "<td>—</td>";
    const score = good ? v : 1 - Math.min(v * 10, 1);         // 10% false alarms or more = red
    return `<td style="background:hsla(${Math.round(120 * score)},70%,40%,.28)">${pct(v, 1)}</td>`;
  };
  head.innerHTML = `<tr><th>Model</th>${lab.map((c) => `<th title="${c.attack_flows} attack flows">${esc(c.label)}<br><span class="muted small">caught</span></th>`).join("")}` +
    `<th>Lab normal<br><span class="muted small">false alarms</span></th><th>Benign + malware<br><span class="muted small">false alarms</span></th></tr>`;
  body.innerHTML = rows.filter((r) => fc.models[r.name]).map((r) => {
    const m = fc.models[r.name];
    return `<tr><td>${esc(modelName(r.name))}</td>${lab.map((c) => cell((m.lab[c.key] || {}).detection_rate, true)).join("")}` +
      `${cell(m.summary.lab_false_alarm_rate, false)}${cell(m.summary.benign_false_alarm_rate, false)}</tr>`;
  }).join("");
}

const pctTick = (v) => {
  const p = v * 100;
  return p >= 1 ? `${Math.round(p)}%` : `${+p.toPrecision(1)}%`;
};
const isDecade = (v) => Math.abs(Math.log10(v) - Math.round(Math.log10(v))) < 1e-9;

function curveScales(kind) {
  const ticks = (cb, extra) => Object.assign({ color: C.muted, maxRotation: 0, autoSkip: false, callback: cb }, extra || {});
  if (kind === "roc") {
    const log = K.scale === "log";
    return {
      x: Object.assign(axis(log ? "False alarms — share of normal flows flagged (log scale)" : "False alarms — share of normal flows flagged"),
        log ? { type: "logarithmic", min: LOG_MIN, max: 1, ticks: ticks((v) => (isDecade(v) ? pctTick(v) : "")) }
            : { type: "linear", min: 0, max: 1, ticks: ticks(pctTick, { stepSize: 0.2 }) }),
      y: Object.assign(axis("Attacks caught (recall)"), { min: 0, max: 1, ticks: ticks(pctTick, { stepSize: 0.2 }) }),
    };
  }
  return {   // precision cannot fall below the attack share of the test set: zoom to it
    x: Object.assign(axis("Attacks caught (recall)"), { type: "linear", min: 0, max: 1, ticks: ticks(pctTick, { stepSize: 0.2 }) }),
    y: Object.assign(axis("Precision — flagged flows that really are attacks"), { min: K.prMin, max: 1,
      ticks: ticks(pctTick, { stepSize: 0.05 }) }),
  };
}

function curveTooltip(kind, c) {
  const d = c.raw, name = c.dataset.model;
  if (c.dataset.reference) return `Random guess: ${pctTick(d.y)} caught at ${pctTick(d.x)} false alarms`;
  const at = c.dataset.operating ? " — operating point" : "";
  if (kind === "roc") return `${name}${at}: ${pct(d.y, 1)} caught at ${pct(Math.max(d.realX ?? d.x, 0), 2)} false alarms`;
  return `${name}${at}: ${pct(d.x, 1)} caught, ${pct(d.y, 1)} precision`;
}

function renderCurves() {
  const rows = rowsSorted().filter((r) => K.picked.has(r.name) && r.final_test.roc_curve);
  const all = rowsSorted();
  const cm = (all.find((r) => r.final_test.confusion_matrix) || {}).final_test?.confusion_matrix;
  const prevalence = cm ? (cm[1][0] + cm[1][1]) / (cm[0][0] + cm[0][1] + cm[1][0] + cm[1][1]) : 0.5;
  K.prMin = Math.max(0, Math.floor((prevalence - 0.03) * 20) / 20);
  const log = K.scale === "log";
  const fx = (x) => (log ? Math.max(x, LOG_MIN) : x);
  const roc = [], pr = [];
  // reference: a model that guesses at random
  const ref = log ? Array.from({ length: 41 }, (_, i) => 10 ** (-4 + i / 10)) : [0, 1];
  roc.push({ reference: true, data: ref.map((x) => ({ x, y: x })), borderColor: C.faint || "#5c6672",
    borderDash: [5, 5], borderWidth: 1.5, pointRadius: 0, order: 9 });
  rows.forEach((r) => {
    const color = SERIES[K.picked.get(r.name)], f = r.final_test, name = modelName(r.name);
    const isRules = r.name === "ThresholdBaseline";   // three score levels: no meaningful curve
    if (!isRules) {
      roc.push({ model: name, data: f.roc_curve.map(([x, y]) => ({ x: fx(x), y, realX: x })), borderColor: color, order: 2 });
      pr.push({ model: name, data: f.pr_curve.map(([x, y]) => ({ x, y })), borderColor: color, order: 2 });
    }
    const dot = (pt) => ({ model: name, operating: true, type: "scatter", data: [pt], backgroundColor: color, borderColor: C.surface,
      borderWidth: 2, pointRadius: isRules ? 7 : 6, pointHoverRadius: 8, pointStyle: isRules ? "rectRot" : "circle", order: 1 });
    roc.push(dot({ x: fx(f.false_positive_rate), y: f.recall, realX: f.false_positive_rate }));
    pr.push(dot({ x: f.recall, y: f.precision }));
  });
  K.charts.roc.data.datasets = roc;
  K.charts.pr.data.datasets = pr;
  K.charts.roc.options.scales = curveScales("roc");
  K.charts.pr.options.scales = curveScales("pr");
  K.charts.roc.update();
  K.charts.pr.update();

  $("cmpCurveLegend").innerHTML = rows.map((r) => {
    const f = r.final_test, isRules = r.name === "ThresholdBaseline";
    return `<div class="cl-item"><span class="cl-swatch ${isRules ? "diamond" : ""}" style="--c:${SERIES[K.picked.get(r.name)]}"></span>
      <div><b>${esc(modelName(r.name))}</b><span>${isRules ? "fixed rules — one operating point, no curve" :
        `ROC-AUC ${f3(f.roc_auc)} · PR-AUC ${f3(f.pr_auc)}`}</span>
      <span>catches ${pct(f.recall, 1)} at ${pct(f.false_positive_rate, 2)} false alarms</span></div></div>`;
  }).join("") + `<div class="cl-item"><span class="cl-swatch dashed"></span><div><b>Random guess</b><span>ROC reference line</span></div></div>`;
  $("cmpCurveNote").innerHTML = `Lines show every possible alarm threshold; the <b>dot</b> is where each model actually works (risk ≥ 50%). ` +
    (log ? "The log scale spreads out the low false-alarm zone, where the models really differ. " : "") +
    `Precision cannot fall below ${pct(prevalence, 1)}: that is the share of attack flows in the test set.`;
}

function renderConfusion() {
  const name = $("cmpCmModel").value;
  const r = rowsSorted().find((x) => x.name === name);
  if (!r || !r.final_test.confusion_matrix) { $("cmpCm").innerHTML = ""; return; }
  const [[tn, fp], [fn, tp]] = r.final_test.confusion_matrix;
  const neg = tn + fp || 1, pos = fn + tp || 1;
  const cell = (v, of, cls, label) => `<div class="cm-cell ${cls}"><b>${v.toLocaleString()}</b><span>${label}</span><span class="muted">${pct(v / of)}</span></div>`;
  $("cmpCm").innerHTML = `
    <div class="cm-head"></div><div class="cm-head">Predicted normal</div><div class="cm-head">Predicted attack</div>
    <div class="cm-side">Actual normal</div>${cell(tn, neg, "good", "true negative")}${cell(fp, neg, "bad", "false alarm")}
    <div class="cm-side">Actual attack</div>${cell(fn, pos, "bad", "missed attack")}${cell(tp, pos, "good", "true positive")}`;
}

function renderFamilies(rows) {
  const fams = new Set();
  rows.forEach((r) => Object.keys(r.final_test.recall_by_family || {}).forEach((f) => fams.add(f)));
  const list = [...fams].sort((a, b) => {
    const n = (f) => Math.max(...rows.map((r) => ((r.final_test.recall_by_family || {})[f] || {}).n || 0));
    return n(b) - n(a);
  });
  const t = $("cmpFamilies");
  if (!list.length) { t.querySelector("thead").innerHTML = ""; t.querySelector("tbody").innerHTML = ""; return; }
  const first = rows[0].final_test.recall_by_family || {};
  t.querySelector("thead").innerHTML = `<tr><th>Model</th>${list.map((f) => `<th title="${(first[f] || {}).n || ""} test flows">${esc(f)}</th>`).join("")}</tr>`;
  t.querySelector("tbody").innerHTML = rows.map((r) => `<tr><td>${esc(modelName(r.name))}</td>${list.map((f) => {
    const v = ((r.final_test.recall_by_family || {})[f] || {}).recall;
    if (v == null) return "<td>—</td>";
    const hue = Math.round(120 * v);
    return `<td style="background:hsla(${hue},70%,40%,.28)">${pct(v, 0)}</td>`;
  }).join("")}</tr>`).join("");
}

function renderAttackType() {
  const at = K.b.attack_type;
  const tb = $("cmpAttackType").querySelector("tbody");
  if (!at || !at.per_family) { tb.innerHTML = `<tr class="empty"><td colspan="3">No attack-type model.</td></tr>`; $("cmpAtSub").textContent = ""; return; }
  $("cmpAtSub").textContent = `(accuracy ${f3(at.accuracy)} · macro F1 ${f3(at.macro_f1)} · ${at.version})`;
  tb.innerHTML = Object.entries(at.per_family).sort((a, b) => b[1].n - a[1].n).map(([f, v]) =>
    `<tr><td>${esc(f)}</td><td>${v.recall == null ? "—" : pct(v.recall)}</td><td>${v.n.toLocaleString()}</td></tr>`).join("");
}

