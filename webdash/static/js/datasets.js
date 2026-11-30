/* Dataset Manager: import, inspect, map and combine datasets. */
"use strict";

const D = { list: [], selected: new Set(), detail: null, chart: null, schema: null };

registerPage("datasets", {
  async init() {
    $("dsUploadForm").addEventListener("submit", uploadDataset);
    $("dsRefreshBtn").addEventListener("click", loadDatasets);
    $("dsPlanBtn").addEventListener("click", checkPlan);
    $("dsExportBtn").addEventListener("click", exportCombined);
    D.chart = new Chart($("dsClassChart"), {
      type: "bar", data: { labels: [], datasets: [barSet("Rows", C.blue)] },
      options: baseOpts("", "", { plugins: { legend: { display: false } },
        scales: { x: axis(""), y: Object.assign(axis("Rows"), { beginAtZero: true }) } }),
    });
    D.schema = await api("/api/schema");
  },
  show: loadDatasets,
});

async function loadDatasets() {
  const r = await api("/api/datasets");
  D.list = r.datasets || [];
  $("dsUploadNote").firstChild.textContent = `Upload limit ${r.max_upload_mb} MB. Larger datasets (e.g. the CIC-IDS2017 day files): copy them into a folder under `;
  renderDatasetTable();
  D.list.filter((d) => d.profiling_job).forEach((d) => watchProfile(d.profiling_job));
  if (D.detail && D.list.some((d) => d.id === D.detail)) showDataset(D.detail);
  else if (!D.detail) {
    const first = D.list.find((d) => d.profiled && d.compatible);
    if (first) showDataset(first.id);
  }
}

function classSummary(cc) {
  if (!cc) return "—";
  return Object.entries(cc).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${esc(k)} ${v.toLocaleString()}`).join(" · ");
}

function renderDatasetTable() {
  const tb = $("dsTable").querySelector("tbody");
  if (!D.list.length) { emptyRow("dsTable", 9, "No CSV files in data/raw/ yet."); return; }
  tb.innerHTML = D.list.map((d) => {
    const status = d.profiling_job ? `<span class="tag">profiling…</span>`
      : !d.profiled ? `<span class="tag">not profiled</span>`
        : d.compatible ? `<span class="tag live">compatible</span>` : `<span class="tag block" title="${esc(d.error)}">incompatible</span>`;
    const unm = d.unmapped_labels && Object.keys(d.unmapped_labels).length ? ` <span class="tag rate" title="labels not in docs/labels.md">${Object.keys(d.unmapped_labels).length} unmapped labels</span>` : "";
    return `<tr data-id="${esc(d.id)}" class="${D.detail === d.id ? "sel" : ""}">
      <td><input type="checkbox" data-pick="${esc(d.id)}" ${D.selected.has(d.id) ? "checked" : ""} ${d.compatible ? "" : "disabled"} /></td>
      <td><b>${esc(d.name)}</b><div class="muted small">${d.files.length} file(s) · ${esc(d.id)}</div></td>
      <td>${esc(d.family_name || "—")}</td><td>${fmtBytes(d.size_bytes)}</td>
      <td>${d.rows != null ? d.rows.toLocaleString() : "—"}</td>
      <td class="small">${classSummary(d.class_counts)}${unm}</td>
      <td>${d.n_usable_features != null ? `${d.n_usable_features}/28` : "—"}</td>
      <td>${status}</td>
      <td><button class="small-btn" data-profile="${esc(d.id)}">${d.profiled ? "Re-profile" : "Profile"}</button></td></tr>`;
  }).join("");
  tb.querySelectorAll("tr[data-id]").forEach((tr) => tr.addEventListener("click", (e) => {
    if (e.target.closest("input,button")) return;
    showDataset(tr.dataset.id);
  }));
  tb.querySelectorAll("input[data-pick]").forEach((cb) => cb.addEventListener("change", () => {
    cb.checked ? D.selected.add(cb.dataset.pick) : D.selected.delete(cb.dataset.pick);
    renderSelection();
  }));
  tb.querySelectorAll("button[data-profile]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true;
    const job = await postJSON(`/api/datasets/${b.dataset.profile}/profile`);
    if (job && job.id) watchProfile(job.id);
  }));
  renderSelection();
}

function renderSelection() {
  const names = D.list.filter((d) => D.selected.has(d.id)).map((d) => d.name);
  $("dsSelected").textContent = names.length ? names.join(" + ") : "Tick datasets in the table above.";
}

const watching = new Set();
async function watchProfile(jobId) {
  if (watching.has(jobId)) return;
  watching.add(jobId);
  await pollJob(jobId, () => {}, 1000);
  watching.delete(jobId);
  loadDatasets();
}

async function uploadDataset(e) {
  e.preventDefault();
  const f = $("dsFile").files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append("file", f);
  $("dsUploadBtn").disabled = true;
  $("dsUploadBtn").textContent = `Uploading ${fmtBytes(f.size)}…`;
  const r = await api("/api/datasets/upload", { method: "POST", body: fd });
  $("dsUploadBtn").disabled = false;
  $("dsUploadBtn").textContent = "Upload";
  if (!r || r.error) { alert(r ? r.error : "Upload failed"); return; }
  $("dsFile").value = "";
  D.detail = r.id;
  await loadDatasets();
  watchProfile(r.job);
}

async function showDataset(id) {
  D.detail = id;
  document.querySelectorAll("#dsTable tbody tr").forEach((tr) => tr.classList.toggle("sel", tr.dataset.id === id));
  const p = await api(`/api/datasets/${id}`);
  const card = $("dsDetail");
  if (!p || p.error) { card.hidden = true; return; }
  card.hidden = false;
  $("dsDetailTitle").innerHTML = `${esc(p.name)} <span class="muted">${esc(p.family_name)}</span>`;
  const chip = (t) => `<span class="chip">${t}</span>`;
  $("dsChips").innerHTML = p.compatible ? [
    chip(`${p.rows.toLocaleString()} rows`), chip(`${p.n_columns} columns`), chip(`${p.n_usable_features}/28 canonical features`),
    chip(`benign ${pct(p.imbalance.benign_fraction)} · attack ${pct(p.imbalance.attack_fraction)}`),
    chip(p.has_timestamp ? "time-based split possible" : "no timestamps"),
    chip(p.has_ip_addresses ? "IP-grouped split possible" : "no IP columns"),
  ].join("") : `<span class="tag block">${esc(p.error)}</span>`;
  if (!p.compatible) {
    $("dsLabels").querySelector("tbody").innerHTML = "";
    $("dsAvail").innerHTML = "";
    $("dsQuality").innerHTML = "";
    $("dsColumns").innerHTML = `<div><span>Columns</span><span class="small">${esc((p.columns || []).join(", "))}</span></div>`;
    return;
  }
  $("dsLabels").querySelector("tbody").innerHTML = (p.label_mapping || []).map((l) =>
    `<tr><td>${esc(l.label)}</td><td>${l.rows.toLocaleString()}</td>
      <td>${l.class === "Unknown" ? `<span class="tag rate">Unknown — not merged</span>` : esc(l.class)}</td><td>${esc(l.family)}</td></tr>`).join("");
  const cc = Object.entries(p.class_counts).sort((a, b) => b[1] - a[1]);
  D.chart.data.labels = cc.map((x) => x[0]);
  D.chart.data.datasets[0].data = cc.map((x) => x[1]);
  D.chart.data.datasets[0].backgroundColor = cc.map((x) => (x[0] === "BENIGN" ? C.good : x[0] === "Unknown" ? C.muted : C.crit));
  D.chart.update();
  const meta = Object.fromEntries((D.schema ? D.schema.features : []).map((f) => [f.name, f]));
  const order = D.schema ? D.schema.features.map((x) => x.name) : Object.keys(p.availability);
  $("dsAvail").innerHTML = order.map((f) => [f, p.availability[f]]).map(([f, lvl]) => {
    const note = (p.notes || {})[f] || "";
    const src = (p.mapped_columns || {})[f];
    const label = meta[f] ? meta[f].label : f;
    return `<div class="av ${lvl}" title="${esc(label)}: ${esc(lvl)}${src ? " ← " + esc(src) : ""}${note ? " — " + esc(note) : ""}">${esc(label)}</div>`;
  }).join("");
  const kv = (k, v) => `<div><span>${k}</span><span>${v}</span></div>`;
  $("dsQuality").innerHTML = [
    kv("Duplicate rows", p.duplicate_rows.toLocaleString() + " (dropped before training)"),
    kv("Missing cells", p.missing_cells.toLocaleString()),
    kv("Infinite values", p.inf_cells.toLocaleString()),
    kv("Protocol values", esc(Object.entries(p.protocol_values).map(([k, v]) => `${k}: ${v.toLocaleString()}`).join(", "))),
    kv("Unmapped labels", Object.keys(p.unmapped_labels || {}).length ? esc(Object.keys(p.unmapped_labels).join(", ")) : "none"),
  ].join("");
  $("dsColumns").innerHTML = [
    kv("Mapped", `${Object.keys(p.mapped_columns).length} columns → canonical features`),
    kv("Not used", `<span class="small">${esc((p.unused_columns || []).join(", ") || "—")}</span>`),
  ].join("");
}

async function checkPlan() {
  const ids = [...D.selected];
  if (!ids.length) { $("dsPlan").innerHTML = `<p class="muted">Tick at least one compatible dataset.</p>`; return; }
  const r = await postJSON("/api/datasets/plan", { datasets: ids, strategy: $("dsStrategy").value });
  if (!r || r.error) { $("dsPlan").innerHTML = `<p class="unseen">${esc(r ? r.error : "failed")}</p>`; $("dsExportRow").hidden = true; return; }
  const p = r.plan;
  const dropped = Object.entries(p.dropped);
  $("dsPlan").innerHTML = `
    <p><b>${p.n_features} of 28</b> canonical features kept${p.indicators.length ? ` + ${p.indicators.length} missing-value indicators` : ""}
      from ${ids.length} dataset(s) (${Object.values(r.rows).reduce((a, b) => a + b, 0).toLocaleString()} rows in total).</p>
    ${p.warning ? `<p class="warn-box">⚠ ${esc(p.warning)}</p>` : ""}
    <div class="grid-2 inner">
      <div><h3>Kept</h3><div class="tags">${p.features.map((f) => `<span class="tag live">${esc(f)}</span>`).join(" ")}</div></div>
      <div><h3>Dropped</h3>${dropped.length ? `<div class="table-wrap"><table><thead><tr><th>Feature</th><th>Why</th></tr></thead><tbody>${
        dropped.map(([f, why]) => `<tr><td>${esc(f)}</td><td class="small">${esc(why)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">Nothing dropped.</p>`}</div>
    </div>`;
  $("dsExportRow").hidden = false;
}

async function exportCombined() {
  const ids = [...D.selected];
  const job = await postJSON("/api/datasets/export", { datasets: ids, strategy: $("dsStrategy").value,
    name: $("dsExportName").value, max_rows: Number($("dsExportRows").value) || 150000 });
  if (!job || job.error) { progress("dsExportBar", "dsExportText", 0, job ? job.error : "failed"); return; }
  $("dsExportBtn").disabled = true;
  const done = await pollJob(job.id, (j) => progress("dsExportBar", "dsExportText", j.progress,
    j.log.length ? j.log[j.log.length - 1] : "Starting…"));
  $("dsExportBtn").disabled = false;
  if (done.status === "done") {
    const links = done.result.files.map((f) => `<a href="/api/download/exports/${encodeURIComponent(f)}">${esc(f)}</a>`).join(" · ");
    $("dsExportText").innerHTML = `Exported ${done.result.rows.toLocaleString()} rows × ${done.result.features} features: ${links}`;
  } else {
    $("dsExportText").textContent = `Export failed: ${done.error}`;
  }
}
