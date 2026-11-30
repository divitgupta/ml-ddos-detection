/* Reports: downloads, training runs and dataset exports. */
"use strict";

registerPage("reports", {
  async show() {
    const r = await api("/api/reports/runs");
    const tb = $("rpRuns").querySelector("tbody");
    const runs = (r && r.runs) || [];
    tb.innerHTML = runs.length ? runs.map((x) => `
      <tr><td class="mono">${esc(x.run_id)}</td><td>${esc((x.created || "").replace("T", " ").replace("+00:00", " UTC"))}</td>
        <td>${esc((x.datasets || []).join(", "))}</td><td>${(x.rows || 0).toLocaleString()}</td><td>${x.models}</td>
        <td>${esc((x.methods || []).map((m) => (m === "cv5" ? "5-fold CV" : "hold-out")).join(", "))}</td>
        <td>${x.activated ? `<span class="tag live">active run</span>` : `<span class="tag">kept</span>`}</td>
        <td><a href="/api/reports/runs/${encodeURIComponent(x.run_id)}.json">JSON</a></td></tr>`).join("")
      : `<tr class="empty"><td colspan="8">No training runs yet.</td></tr>`;
    const ex = (r && r.exports) || [];
    $("rpExports").innerHTML = ex.length
      ? ex.map((f) => `<a class="tag live" href="/api/download/exports/${encodeURIComponent(f)}">${esc(f)}</a>`).join(" ")
      : "None yet — use Dataset Manager → Export.";
  },
});
