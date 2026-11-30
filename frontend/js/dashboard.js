/* Command Overview View — KPIs, 4-stage pipeline health, Chart.js graphs, alerts table & inspector modal. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const { el, clear, tableEmpty, sevBadge } = root.dom;
  let alertsCache = [];
  let currentSeverity = "all";
  let selectedAlert = null;

  function setStageBadge(id, ready) {
    const node = document.getElementById(id);
    if (!node) return;
    node.textContent = ready ? "VERIFIED" : "OFFLINE";
    node.className = `stage-badge ${ready ? "is-ready" : "is-miss"}`;
  }

  function renderHealth(health, stats) {
    if (!health) return;
    const summary = document.getElementById("pipeline-health-summary");
    if (summary) summary.textContent = health.note || "Pipeline status loaded";

    const setText = (id, val) => {
      const n = document.getElementById(id);
      if (n) n.textContent = val;
    };
    setText("tag-clf-thresh", `clf_thresh: ${health.classifier_abstention_threshold ?? "—"}`);
    setText("tag-ae-thresh", `ae_thresh: ${health.autoencoder_threshold !== undefined && health.autoencoder_threshold !== null ? Number(health.autoencoder_threshold).toFixed(3) : "—"}`);
    setText("tag-zero-var", `zero_var: ${health.zero_variance_feature_count ?? "—"}`);

    const st = health.stages || {};
    setStageBadge("badge-stage-1", Boolean(st.normalizer));
    setStageBadge("badge-stage-2", Boolean(st.classifier));
    setStageBadge("badge-stage-3", Boolean(st.statistical_filter));
    setStageBadge("badge-stage-4", Boolean(st.autoencoder));

    setText("coverage-trained-list", (health.trained_classes || []).join(", ") || "none");
    setText("coverage-ood-list", (health.ood_only_classes || []).join(", ") || "none");

    if (stats && typeof stats.total_flows === "number") {
      setText("kpi-flows", root.util.fmtNum(stats.total_flows));
      setText("count-extract", `${root.util.fmtNum(stats.total_flows)} flows`);
      setText("count-classifier", `${root.util.fmtNum(stats.classifier_alerts || 0)} alerts`);
      setText("count-statistical", `${root.util.fmtNum(stats.human_reviews || 0)} reviews`);
      setText("count-autoencoder", `${root.util.fmtNum(stats.unknown_anomaly_reviews || 0)} unknown`);
      const meanLat = Number(stats.mean_latency_ms || 0);
      setText("kpi-throughput", meanLat > 0 ? `${meanLat.toFixed(2)} ms/row` : "ready");
    }
  }

  function renderAlertsTable() {
    const tbody = document.getElementById("alerts-body");
    if (!tbody) return;

    const filtered = currentSeverity === "all"
      ? alertsCache
      : alertsCache.filter((a) => String(a.severity || "none").toLowerCase() === currentSeverity);

    if (!filtered.length) {
      tableEmpty(tbody, 11, "No persisted alerts match this severity filter.");
      return;
    }

    clear(tbody);
    filtered.slice(0, 150).forEach((a) => {
      const tr = el("tr", { onclick: () => openAlertModal(a) });
      const endpoints = a.src_ip
        ? `${a.src_ip}${a.src_port ? ":" + a.src_port : ""} -> ${a.dst_ip || "?"}${a.dst_port ? ":" + a.dst_port : ""}`
        : (a.source_file || "—");
      const mitreText = Array.isArray(a.mitre_techniques) && a.mitre_techniques.length
        ? a.mitre_techniques.slice(0, 3).join(", ")
        : "none";

      tr.appendChild(el("td", { class: "mono tabular text-muted", text: root.util.fmtTime(a.created_at) }));
      tr.appendChild(el("td", {}, [sevBadge(a.severity)]));
      tr.appendChild(el("td", { class: "mono", text: a.type || "unknown" }));
      tr.appendChild(el("td", { class: "mono text-muted", text: a.route || "—" }));
      tr.appendChild(el("td", { class: "mono", text: a.stage || "—" }));
      tr.appendChild(el("td", { class: "mono text-muted", text: endpoints }));
      tr.appendChild(el("td", { class: "num", text: `${(Number(a.confidence || 0) * 100).toFixed(1)}%` }));
      tr.appendChild(el("td", { class: "num", text: Number(a.anomaly_score || 0).toFixed(3) }));
      tr.appendChild(el("td", { class: "mono", text: mitreText }));
      tr.appendChild(el("td", { class: "mono", text: a.executed_action || "none" }));
      tr.appendChild(el("td", { class: "num", text: `${Number(a.latency_ms || 0).toFixed(2)} ms` }));
      tbody.appendChild(tr);
    });
  }

  function openAlertModal(alert) {
    selectedAlert = alert;
    const modal = document.getElementById("alert-modal");
    const body = document.getElementById("alert-modal-body");
    const title = document.getElementById("alert-modal-title");
    if (!modal || !body) return;

    if (title) title.textContent = `Alert #${alert.id} — ${alert.type}`;
    clear(body);

    const grid = el("div", { class: "kv-grid" }, [
      el("div", {}, [el("span", { class: "kv-k", text: "Severity / Route" }), el("span", { class: "kv-v mono", text: `${alert.severity} / ${alert.route || "—"}` })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Stage / Confidence" }), el("span", { class: "kv-v mono tabular", text: `${alert.stage} · ${(Number(alert.confidence || 0) * 100).toFixed(1)}%` })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Anomaly Score" }), el("span", { class: "kv-v mono tabular", text: Number(alert.anomaly_score || 0).toFixed(4) })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Source File" }), el("span", { class: "kv-v mono", text: alert.source_file || "—" })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Candidate MITRE" }), el("span", { class: "kv-v mono", text: (alert.mitre_techniques || []).join(", ") || "none (heuristic hypothesis only)" })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Executed Action" }), el("span", { class: "kv-v mono", text: alert.executed_action || "none" })]),
    ]);
    body.appendChild(grid);

    const explainSection = el("div", { class: "detail-section" }, [
      el("h3", { text: "Advisory Explanation" }),
      el("pre", { id: "alert-modal-explanation", class: "code-panel mono", text: alert.explanation || "No cached explanation. Click 'Explain with Advisory LLM' below." }),
    ]);
    body.appendChild(explainSection);

    const evidenceSection = el("div", { class: "detail-section" }, [
      el("h3", { text: "Bounded Feature & Detector Evidence" }),
      el("pre", { class: "code-panel mono", text: JSON.stringify({ top_features: alert.top_features, evidence: alert.evidence }, null, 2) }),
    ]);
    body.appendChild(evidenceSection);

    modal.hidden = false;
  }

  async function refreshOverview() {
    try {
      const [health, stats, alerts, dist, fi] = await Promise.all([
        root.api.pipelineHealth(),
        root.api.pipelineStats().catch(() => null),
        root.api.alerts(null, 500),
        root.api.alertsDistribution().catch(() => ({ total_alerts: 0, distribution: [] })),
        root.api.featureImportance(10).catch(() => ({ feature_importance: [] })),
      ]);

      alertsCache = Array.isArray(alerts) ? alerts : [];
      renderHealth(health, stats);

      const classifierCount = alertsCache.filter((a) => a.stage === "classifier" && a.route !== "benign").length;
      const unknownCount = alertsCache.filter((a) => a.stage === "autoencoder" || String(a.type).includes("unknown")).length;

      const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = v; };
      if (!stats || typeof stats.total_flows !== "number" || stats.total_flows === 0) {
        setTxt("kpi-flows", root.util.fmtNum(dist.total_alerts || alertsCache.length));
      }
      setTxt("kpi-threats", root.util.fmtNum(classifierCount));
      setTxt("kpi-unknown", root.util.fmtNum(unknownCount));
      setTxt("chart-dist-total", `${dist.total_alerts ?? alertsCache.length} persisted`);

      root.charts?.renderDistribution(dist.distribution || []);
      root.charts?.renderTimeline(alertsCache);
      root.charts?.renderAnomalyHistogram(alertsCache);
      root.charts?.renderFeatureImportance(fi.feature_importance || []);
      renderAlertsTable();
    } catch (err) {
      root.toast(`Overview refresh error: ${err.message}`);
    }
  }

  function bindEvents() {
    document.getElementById("btn-overview-goto-ingest")?.addEventListener("click", () => root.navigate("ingest"));

    document.getElementById("btn-export-alerts")?.addEventListener("click", () => {
      if (root.api.mode === "live") {
        window.open("/api/detect/export", "_blank", "noopener");
      } else {
        root.toast("CSV export requires live FastAPI backend");
      }
    });

    document.getElementById("btn-clear-alerts")?.addEventListener("click", async () => {
      try {
        const res = await root.api.clearAlerts();
        root.toast(`Cleared ${res.deleted_count ?? 0} alerts`);
        await refreshOverview();
      } catch (err) {
        root.toast(`Clear alerts failed: ${err.message}`);
      }
    });

    document.querySelectorAll("#overview-sev-filters .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll("#overview-sev-filters .chip").forEach((c) => c.classList.remove("is-active"));
        chip.classList.add("is-active");
        currentSeverity = chip.dataset.sev || "all";
        renderAlertsTable();
      });
    });

    document.getElementById("alert-modal-close")?.addEventListener("click", () => {
      const m = document.getElementById("alert-modal");
      if (m) m.hidden = true;
    });
    document.getElementById("alert-modal")?.addEventListener("click", (e) => {
      if (e.target.id === "alert-modal") e.currentTarget.hidden = true;
    });

    document.getElementById("alert-modal-explain")?.addEventListener("click", async () => {
      if (!selectedAlert) return;
      const out = document.getElementById("alert-modal-explanation");
      if (out) out.textContent = "Requesting bounded advisory explanation…";
      try {
        const res = await root.api.explainAlert(selectedAlert.id);
        if (out) out.textContent = res.explanation || "No explanation returned.";
      } catch (err) {
        if (out) out.textContent = `Explanation failed: ${err.message}`;
      }
    });

    document.getElementById("alert-modal-cps")?.addEventListener("click", () => {
      if (!selectedAlert) return;
      const m = document.getElementById("alert-modal");
      if (m) m.hidden = true;
      root.cpsSelectedAlertId = selectedAlert.id;
      root.navigate("cps-safety");
    });
  }

  root.onView.overview = refreshOverview;
  root.refreshOverview = refreshOverview;
  document.addEventListener("DOMContentLoaded", bindEvents);
})(window.CG);
