/* PCAP Analysis: upload a recording, follow processing, inspect the predictions. */
"use strict";

const P = { jobs: [], selected: null, charts: {}, polling: false };

registerPage("pcap", {
  async init() {
    $("pcapForm").addEventListener("submit", uploadPcap);
    $("pcapSampleBtn").addEventListener("click", analyseSample);
    $("pcapReplayBtn").addEventListener("click", () => {
      if (!P.selected) return;
      window.LIVE_PRESET = { source: "pcap", job: P.selected, speed: $("pcapReplaySpeed").value };
      location.hash = "#live";
    });
    P.charts.timeline = new Chart($("pcapTimeline"), {
      type: "bar",
      data: { labels: [], datasets: [barSet("Normal", C.good), barSet("Suspicious", C.warn), barSet("DDoS", C.crit)] },
      options: baseOpts("Window", "Flows", { scales: { x: Object.assign(axis("Window", { ticks: { color: C.muted, maxRotation: 0, autoSkipPadding: 16 } }), { stacked: true }),
        y: Object.assign(axis("Flows"), { stacked: true, beginAtZero: true }) } }),
    });
    P.charts.proto = new Chart($("pcapProto"), {
      type: "doughnut",
      data: { labels: [], datasets: [{ data: [], backgroundColor: SERIES, borderColor: C.surface, borderWidth: 3 }] },
      options: { responsive: true, maintainAspectRatio: false, cutout: "58%",
        plugins: { legend: { position: "bottom", labels: { color: C.text, usePointStyle: true, boxWidth: 8 } } } },
    });
    const hbar = (canvas, color) => new Chart(canvas, {
      type: "bar", data: { labels: [], datasets: [barSet("Flows", color)] },
      options: baseOpts("", "", { indexAxis: "y", plugins: { legend: { display: false } },
        scales: { x: Object.assign(axis("Flows"), { beginAtZero: true }), y: categoryAxis("") } }),
    });
    P.charts.types = hbar($("pcapTypes"), C.orange);
    P.charts.services = hbar($("pcapServices"), C.blue);
  },
  async show() {
    const [jobs, models, samples] = await Promise.all([api("/api/pcap/jobs"), api("/api/models"), api("/api/pcap/samples")]);
    const list = (samples && samples.samples) || [];
    $("pcapSampleRow").hidden = !list.length;
    const prevSample = $("pcapSample").value;
    $("pcapSample").innerHTML = list.map((s) =>
      `<option value="${esc(s.path)}">${esc(s.path)} (${fmtBytes(s.size_bytes)})</option>`).join("");
    if (list.some((s) => s.path === prevSample)) $("pcapSample").value = prevSample;
    $("pcapSampleBtn").disabled = !jobs.tshark;
    $("pcapLimit").textContent = `(.pcap / .pcapng / .cap, up to ${jobs.max_mb} MB)`;
    const sel = $("pcapModel");
    const prev = sel.value;
    sel.innerHTML = (models.models || []).map((m) => `<option value="${esc(m.id)}">${esc(m.label)}</option>`).join("");
    sel.value = prev || models.default;
    $("pcapUploadBtn").disabled = !jobs.tshark;
    if (!jobs.tshark) $("pcapProgressText").textContent = "TShark is not installed on this server.";
    renderJobs(jobs.jobs);
    const running = jobs.jobs.find((j) => j.status === "processing" || j.status === "queued");
    if (running) follow(running.id);
    else if (!P.selected && jobs.jobs.some((j) => j.status === "done")) selectJob(jobs.jobs.find((j) => j.status === "done").id);
  },
});

async function uploadPcap(e) {
  e.preventDefault();
  const file = $("pcapFile").files[0];
  if (!file) { progress("pcapBar", "pcapProgressText", 0, "Choose a capture file first."); return; }
  const fd = new FormData();
  fd.append("file", file);
  fd.append("model", $("pcapModel").value);
  fd.append("window", $("pcapWindow").value);
  $("pcapUploadBtn").disabled = true;
  progress("pcapBar", "pcapProgressText", 0, `Uploading ${file.name} (${fmtBytes(file.size)})…`);
  const r = await api("/api/pcap/upload", { method: "POST", body: fd });
  $("pcapUploadBtn").disabled = false;
  if (!r || r.error) { progress("pcapBar", "pcapProgressText", 0, r ? r.error : "Upload failed"); return; }
  $("pcapFile").value = "";
  follow(r.id);
}

async function analyseSample() {
  const path = $("pcapSample").value;
  if (!path) return;
  $("pcapSampleBtn").disabled = true;
  progress("pcapBar", "pcapProgressText", 0, `Analysing ${path}…`);
  const r = await api("/api/pcap/samples/analyse", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path, model: $("pcapModel").value, window: $("pcapWindow").value }),
  });
  $("pcapSampleBtn").disabled = false;
  if (!r || r.error) { progress("pcapBar", "pcapProgressText", 0, r ? r.error : "Could not start the analysis"); return; }
  follow(r.id);
}

async function follow(id) {
  if (P.polling) return;
  P.polling = true;
  try {
    for (;;) {
      const j = await api(`/api/pcap/jobs/${id}`);
      if (!j || j.error && !j.status) break;
      const total = j.packets_total ? ` of ${j.packets_total.toLocaleString()}` : "";
      progress("pcapBar", "pcapProgressText", j.progress,
        j.status === "error" ? `Error: ${j.error}` :
          `${j.filename}: ${j.status} — ${j.packets_done.toLocaleString()}${total} packets, ${j.window_count} windows`);
      if (j.status === "done" || j.status === "error") {
        const list = await api("/api/pcap/jobs");
        renderJobs(list.jobs);
        if (j.status === "done") selectJob(id);
        break;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  } finally { P.polling = false; }
}

function renderJobs(jobs) {
  P.jobs = jobs || [];
  const tb = $("pcapJobsTable").querySelector("tbody");
  if (!P.jobs.length) { emptyRow("pcapJobsTable", 7, "No recordings yet."); return; }
  tb.innerHTML = P.jobs.map((j) => {
    const s = j.summary || {};
    const cls = s.classifications || {};
    const flagged = (cls.DDoS || 0) + (cls.SUSPICIOUS || 0);
    const status = j.status === "done" ? (j.warning ? `<span class="tag rate">done · warning</span>` : `<span class="tag live">done</span>`)
      : j.status === "error" ? `<span class="tag block" title="${esc(j.error)}">error</span>` : `<span class="tag">${esc(j.status)}</span>`;
    return `<tr data-id="${esc(j.id)}" class="${P.selected === j.id ? "sel" : ""}">
      <td>${esc(j.filename)}</td><td>${esc((j.created || "").replace("T", " ").replace("+00:00", " UTC"))}</td>
      <td>${status}</td><td>${s.packets != null ? s.packets.toLocaleString() : "—"}</td>
      <td>${s.flows != null ? s.flows.toLocaleString() : "—"}</td><td>${j.status === "done" ? flagged : "—"}</td>
      <td>${esc(j.model || "—")}</td></tr>`;
  }).join("");
  tb.querySelectorAll("tr[data-id]").forEach((tr) => tr.addEventListener("click", () => {
    const job = P.jobs.find((j) => j.id === tr.dataset.id);
    if (job && job.status === "done") selectJob(job.id);
  }));
}

async function selectJob(id) {
  P.selected = id;
  document.querySelectorAll("#pcapJobsTable tbody tr").forEach((tr) => tr.classList.toggle("sel", tr.dataset.id === id));
  const [job, wins] = await Promise.all([api(`/api/pcap/jobs/${id}`), api(`/api/pcap/jobs/${id}/windows?limit=500`)]);
  if (!job || job.error && !job.status) return;
  $("pcapResult").hidden = false;
  const s = job.summary || {};
  const cls = s.classifications || {};
  const ddos = cls.DDoS || 0, susp = cls.SUSPICIOUS || 0;
  const state = !s.flows ? "idle" : ddos >= 3 && ddos / s.flows >= 0.05 ? "crit" : ddos || susp ? "warn" : "ok";
  const icon = { idle: "·", ok: "✓", warn: "!", crit: "⚠" }[state];
  const title = !s.flows ? "No flows could be scored" :
    state === "crit" ? "DDoS traffic found in this recording" :
      state === "warn" ? "Suspicious traffic found" : "No attack traffic found";
  $("pcapBanner").className = `banner ${state}`;
  $("pcapBannerIcon").textContent = icon;
  $("pcapBannerTitle").textContent = title;
  $("pcapBannerDetail").innerHTML = `${esc(job.filename)} · scored by <b>${esc(job.model || "—")}</b> · ` +
    `${ddos} DDoS and ${susp} suspicious of ${(s.flows || 0).toLocaleString()} flows · <b>predictions only — no ground truth</b>`;
  $("pcapContext").innerHTML = [
    s.start ? `${esc(s.start.replace("T", " "))} → ${esc((s.end || "").replace("T", " "))} (${s.duration_s} s)` : "",
    `${job.window_seconds} s windows`,
    s.skipped_single_packet_flows ? `${s.skipped_single_packet_flows} single-packet flows not scored (as in training)` : "",
    job.warning ? `<span class="unseen">${esc(job.warning)}</span>` : "",
  ].filter(Boolean).join(" · ");
  $("pkPackets").textContent = (s.packets || 0).toLocaleString();
  $("pkPacketsSub").textContent = `${(s.ip_packets || 0).toLocaleString()} IP packets · ${fmtBytes(job.size)}`;
  $("pkFlows").textContent = (s.flows || 0).toLocaleString();
  $("pkFlowsSub").textContent = `${s.windows || 0} windows`;
  $("pkDdos").textContent = ddos;
  $("pkDdosSub").textContent = s.flows ? `${pct(ddos / s.flows)} of flows` : "";
  $("pkSusp").textContent = susp;
  $("pkSources").textContent = (s.flagged_sources || []).length;

  const w = (wins && wins.windows) || [];
  const tc = P.charts.timeline;
  tc.data.labels = w.map((x) => x.index + 1);
  tc.data.datasets[0].data = w.map((x) => x.classes.BENIGN || 0);
  tc.data.datasets[1].data = w.map((x) => x.classes.SUSPICIOUS || 0);
  tc.data.datasets[2].data = w.map((x) => x.classes.DDoS || 0);
  tc.update();
  const pp = Object.entries(s.protocol_packets || {}).sort((a, b) => b[1] - a[1]);
  P.charts.proto.data.labels = pp.map((x) => x[0]);
  P.charts.proto.data.datasets[0].data = pp.map((x) => x[1]);
  P.charts.proto.update();
  const types = Object.entries(s.attack_types || {}).slice(0, 8);
  P.charts.types.data.labels = types.length ? types.map((x) => x[0]) : ["(no flagged flows)"];
  P.charts.types.data.datasets[0].data = types.length ? types.map((x) => x[1]) : [0];
  P.charts.types.update();
  const svc = Object.entries(s.services || {}).slice(0, 8);
  P.charts.services.data.labels = svc.map((x) => x[0]);
  P.charts.services.data.datasets[0].data = svc.map((x) => x[1]);
  P.charts.services.update();

  const flagged = s.flagged_sources || [];
  $("pcapFlagged").querySelector("tbody").innerHTML = flagged.length ? flagged.map((f) =>
    `<tr><td class="mono">${esc(f.src_ip)}</td><td>${f.flows}</td><td>${f.max_risk}</td></tr>`).join("")
    : `<tr class="empty"><td colspan="3">No source was flagged.</td></tr>`;
  const recv = Object.fromEntries((s.top_destinations || []).map((d) => [d.ip, d.packets]));
  $("pcapTalkers").querySelector("tbody").innerHTML = (s.top_sources || []).map((t) =>
    `<tr><td class="mono">${esc(t.ip)}</td><td>${t.packets.toLocaleString()}</td><td>${fmtBytes(t.bytes)}</td><td>${(recv[t.ip] || 0).toLocaleString()}</td></tr>`).join("")
    || `<tr class="empty"><td colspan="4">—</td></tr>`;
}
