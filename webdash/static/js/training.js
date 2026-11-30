/* Model Training: datasets, methodology per model, run, registry. */
"use strict";

const T = { opts: null, cfg: null, job: null };
const METHOD_LABEL = { holdout: "Hold-out only", cv5: "5-fold CV + hold-out" };
const SPLIT_LABEL = { stratified: "Stratified", grouped: "Grouped by IP", time: "Time-based", cross_dataset: "Cross-dataset" };

registerPage("training", {
  async init() {
    $("trSaveBtn").addEventListener("click", () => saveConfig(true));
    $("trRunBtn").addEventListener("click", startTraining);
    $("trEnforce").addEventListener("change", renderModelTable);
    ["trSplit", "trMethod", "trTestSize"].forEach((id) => $(id).addEventListener("change", () => { updateSplitUI(); renderModelTable(); }));
  },
  async show() {
    const [opts, cfg] = await Promise.all([api("/api/training/options"), api("/api/training/config")]);
    T.opts = opts;
    if (cfg && !cfg.error) T.cfg = cfg;
    fillForm();
    loadRegistry();
  },
});

function fillForm() {
  const o = T.opts, c = T.cfg;
  if (!o || !c) return;
  $("trDatasets").innerHTML = o.datasets.map((d) => {
    const disabled = !d.compatible;
    const why = !d.profiled ? "profile it on the Dataset Manager page first" : !d.compatible ? "incompatible schema" :
      `${(d.rows || 0).toLocaleString()} rows · ${esc(d.family || "")}${d.has_timestamp ? " · timestamps" : ""}${d.has_ip_addresses ? " · IPs" : ""}`;
    return `<label class="check ${disabled ? "disabled" : ""}"><input type="checkbox" value="${esc(d.id)}"
      ${c.datasets.includes(d.id) ? "checked" : ""} ${disabled ? "disabled" : ""}/> <b>${esc(d.name)}</b>
      <span class="muted small">${why}</span></label>`;
  }).join("") || `<p class="muted">No datasets in data/raw/.</p>`;
  $("trDatasets").querySelectorAll("input").forEach((cb) => cb.addEventListener("change", updateSplitUI));
  $("trStrategy").value = c.combine_strategy;
  $("trTarget").value = c.target;
  $("trMaxRows").value = c.max_rows_per_dataset || "";
  $("trMethod").value = c.default.method;
  $("trTestSize").value = String(c.default.test_size);
  $("trSplit").value = c.default.split;
  $("trEnforce").checked = c.enforce_identical;
  $("trActivate").checked = c.activate_new;
  updateSplitUI();
  renderModelTable();
}

function chosenDatasets() {
  return [...$("trDatasets").querySelectorAll("input:checked")].map((x) => x.value);
}

function splitAvailability() {
  const ds = T.opts.datasets.filter((d) => chosenDatasets().includes(d.id));
  return {
    stratified: null,
    grouped: ds.length && ds.every((d) => d.has_ip_addresses) ? null : "needs source IP columns in every selected dataset",
    time: ds.length && ds.every((d) => d.has_timestamp) ? null : "needs timestamps in every selected dataset",
    cross_dataset: ds.length >= 2 ? null : "needs at least two selected datasets",
  };
}

function updateSplitUI() {
  const avail = splitAvailability();
  [...$("trSplit").options].forEach((o) => {
    o.disabled = !!avail[o.value];
    o.textContent = `${SPLIT_LABEL[o.value] === "Stratified" ? "Stratified random" : SPLIT_LABEL[o.value]}${avail[o.value] ? " — unavailable" : ""}`;
  });
  if (avail[$("trSplit").value]) $("trSplit").value = "stratified";
  const cross = $("trSplit").value === "cross_dataset";
  $("trTestDatasetCtl").hidden = !cross;
  $("trTestSize").disabled = cross;
  const ds = chosenDatasets();
  const prevTest = $("trTestDataset").value || (T.cfg && T.cfg.default.test_dataset);
  $("trTestDataset").innerHTML = ds.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("");
  if (ds.includes(prevTest)) $("trTestDataset").value = prevTest;
  const notes = Object.entries(avail).filter(([, v]) => v).map(([k, v]) => `${SPLIT_LABEL[k]}: ${v}.`);
  $("trSplitNote").textContent = (cross ? "Cross-dataset: the model trains on the other dataset(s) and is tested on the chosen one. " : "") +
    (notes.length ? "Unavailable splits — " + notes.join(" ") : "");
}

function renderModelTable() {
  const c = T.cfg, enforce = $("trEnforce").checked;
  const def = { method: $("trMethod").value, test_size: Number($("trTestSize").value), split: $("trSplit").value };
  const avail = splitAvailability();
  $("trModels").querySelector("tbody").innerHTML = T.opts.models.map((m) => {
    const s = Object.assign({}, def, enforce ? {} : (c.per_model[m] || {}));
    const opt = (vals, cur, lbl) => vals.map((v) => `<option value="${v}" ${String(v) === String(cur) ? "selected" : ""} ${lbl === "split" && avail[v] ? "disabled" : ""}>${
      lbl === "method" ? METHOD_LABEL[v] : lbl === "split" ? SPLIT_LABEL[v] : `${Math.round(100 - v * 100)} : ${Math.round(v * 100)}`}</option>`).join("");
    const dis = enforce ? "disabled" : "";
    return `<tr data-model="${esc(m)}">
      <td><input type="checkbox" ${c.models.includes(m) ? "checked" : ""}/></td><td>${esc(modelName(m))}</td>
      <td><select data-f="method" ${dis}>${opt(T.opts.methods, s.method, "method")}</select></td>
      <td><select data-f="test_size" ${dis}>${opt(T.opts.test_sizes, s.test_size, "test")}</select></td>
      <td><select data-f="split" ${dis}>${opt(T.opts.splits, s.split, "split")}</select></td></tr>`;
  }).join("");
}

function collectConfig() {
  const c = JSON.parse(JSON.stringify(T.cfg));
  c.datasets = chosenDatasets();
  c.combine_strategy = $("trStrategy").value;
  c.target = $("trTarget").value;
  c.max_rows_per_dataset = Number($("trMaxRows").value) || null;
  c.enforce_identical = $("trEnforce").checked;
  c.activate_new = $("trActivate").checked;
  const split = $("trSplit").value;
  c.default = { method: $("trMethod").value, test_size: Number($("trTestSize").value), split,
    test_dataset: split === "cross_dataset" ? $("trTestDataset").value : null };
  c.models = [];
  const per = {};
  $("trModels").querySelectorAll("tbody tr").forEach((tr) => {
    const m = tr.dataset.model;
    if (tr.querySelector("input").checked) c.models.push(m);
    const s = {};
    tr.querySelectorAll("select").forEach((sel) => { s[sel.dataset.f] = sel.dataset.f === "test_size" ? Number(sel.value) : sel.value; });
    if (s.split === "cross_dataset") s.test_dataset = c.default.test_dataset;
    per[m] = s;
  });
  if (!c.enforce_identical) c.per_model = per;
  return c;
}

async function saveConfig(announce) {
  const c = collectConfig();
  if (!c.datasets.length) { showTrainMsg("Select at least one dataset.", true); return null; }
  if (!c.models.length) { showTrainMsg("Select at least one model.", true); return null; }
  const r = await api("/api/training/config", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(c) });
  if (!r || r.error) { showTrainMsg(r ? r.error : "Could not save.", true); return null; }
  T.cfg = r;
  if (announce) showTrainMsg("Configuration saved to config/training.yaml.");
  return r;
}

function showTrainMsg(msg, bad) {
  $("trResult").innerHTML = `<p class="${bad ? "unseen" : "muted"}">${esc(msg)}</p>`;
}

async function startTraining() {
  const c = await saveConfig(false);
  if (!c) return;
  $("trRunBtn").disabled = true;
  $("trResult").innerHTML = "";
  const job = await postJSON("/api/training/run", c);
  if (!job || job.error) { showTrainMsg(job ? job.error : "Could not start.", true); $("trRunBtn").disabled = false; return; }
  const log = $("trLog");
  log.hidden = false;
  const done = await pollJob(job.id, (j) => {
    progress("trBar", "trProgressText", j.progress, `${j.status} · ${j.elapsed}s · ${Math.round(100 * j.progress)}%`);
    log.textContent = j.log.join("\n");
    log.scrollTop = log.scrollHeight;
  }, 1000);
  $("trRunBtn").disabled = false;
  if (done.status !== "done") { showTrainMsg(`Training failed: ${done.error}`, true); return; }
  const r = done.result;
  const rows = Object.entries(r.models).sort((a, b) => b[1].f1 - a[1].f1).map(([n, m]) => `
    <tr><td>${esc(modelName(n))}</td><td>${esc(m.version)}</td><td>${esc(METHOD_LABEL[m.method])}</td>
      <td>${esc(SPLIT_LABEL[m.split])}${m.split === "cross_dataset" ? "" : ` · ${Math.round(100 - m.test_size * 100)}:${Math.round(m.test_size * 100)}`}</td>
      <td>${m.cv_f1 ? `${f4(m.cv_f1.mean)} ± ${f4(m.cv_f1.std)}` : "—"}</td>
      <td><b>${f4(m.f1)}</b></td><td>${f4(m.recall)}</td><td>${pct(m.false_positive_rate, 2)}</td><td>${m.seconds}s</td></tr>`).join("");
  $("trResult").innerHTML = `
    <h3>Run ${esc(r.run_id)} — ${r.rows.toLocaleString()} flows ${r.activated ? "· new versions are active" : "· saved, not activated"}</h3>
    <div class="table-wrap"><table><thead><tr><th>Model</th><th>Version</th><th>Method</th><th>Split</th>
      <th>Validation F1 (CV)</th><th>Final test F1</th><th>Recall</th><th>FPR</th><th>Time</th></tr></thead><tbody>${rows}</tbody></table></div>
    <p class="muted small">Threshold rules on the same hold-out: F1 ${f4(r.baseline_f1)}. Full comparison: <a href="#compare">Model Comparison</a>.</p>`;
  loadRegistry();
}

async function loadRegistry() {
  const r = await api("/api/registry");
  const tb = $("regTable").querySelector("tbody");
  if (!r || !r.models || !r.models.length) { emptyRow("regTable", 4, "No trained models yet."); return; }
  tb.innerHTML = r.models.map((m) => `
    <tr><td>${esc(modelName(m.name))}</td><td><span class="tag live">${esc(m.active)}</span></td>
      <td><select data-name="${esc(m.name)}">${m.versions.map((v) => `<option value="${esc(v.version)}" ${v.version === m.active ? "selected" : ""}>${
        esc(v.version)} · ${esc(v.method || "")} · ${v.f1 != null ? "F1 " + f4(v.f1) : "—"} · ${esc((v.created || "").slice(0, 10))}</option>`).join("")}</select></td>
      <td><button class="small-btn" data-activate="${esc(m.name)}">Activate</button></td></tr>`).join("");
  tb.querySelectorAll("button[data-activate]").forEach((b) => b.addEventListener("click", async () => {
    const name = b.dataset.activate;
    const version = tb.querySelector(`select[data-name="${name}"]`).value;
    const res = await postJSON(`/api/registry/${encodeURIComponent(name)}/activate`, { version });
    b.textContent = res && res.ok ? "✓ Active" : "Failed";
    setTimeout(loadRegistry, 700);
  }));
}
