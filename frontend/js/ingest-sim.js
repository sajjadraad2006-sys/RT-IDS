/* Flow Upload, Universal Document/Raw Ingest, 100-Attack Simulator & Doctoral H-ACD Benchmark. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const { el, clear, tableEmpty, sevBadge } = root.dom;
  let scenariosCache = [];

  /* ── 1. Flow Upload & Schema Validation ── */
  function renderUploadReport(report, isError = false) {
    const box = document.getElementById("upload-report");
    if (!box) return;
    clear(box);

    if (isError) {
      box.appendChild(el("div", { class: "result-box text-danger mono", text: report }));
      return;
    }

    const sv = report.schema_validation || {};
    const grid = el("div", { class: "kv-grid mt-sm" }, [
      el("div", {}, [el("span", { class: "kv-k", text: "Input File / Profile" }), el("span", { class: "kv-v mono", text: `${report.file} (${sv.detected_input_profile || "unknown"})` })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Feature Coverage" }), el("span", { class: "kv-v mono tabular", text: `${sv.feature_coverage_percentage ?? 0}% (${sv.feature_schema_version || "v1"})` })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Rows Parsed / Accepted / Rejected" }), el("span", { class: "kv-v mono tabular", text: `${report.total_parsed ?? 0} / ${report.accepted ?? 0} / ${report.rejected ?? 0}` })]),
      el("div", {}, [el("span", { class: "kv-k", text: "Alerts / Throughput" }), el("span", { class: "kv-v mono tabular", text: `${report.alerts_generated ?? 0} alerts · ${report.throughput_rps ?? 0} rps (${report.elapsed_seconds ?? 0}s)` })]),
    ]);
    box.appendChild(grid);

    const details = {
      route_counts: report.route_counts,
      stage_counts: report.stage_counts,
      recognized_aliases: sv.recognized_aliases,
      safely_derivable_features: sv.safely_derivable_features,
      missing_required_features: sv.missing_required_features,
      rejection_reasons: sv.rejection_reasons,
    };
    box.appendChild(el("pre", { class: "code-panel mono mt-sm", text: JSON.stringify(details, null, 2) }));
  }

  async function handleFlowUpload(file) {
    if (!file) return;
    const box = document.getElementById("upload-report");
    if (box) {
      clear(box);
      box.appendChild(el("p", { class: "mono text-accent", text: `Validating schema and running Pipeline v2 on ${file.name}…` }));
    }
    try {
      const res = await root.api.uploadFlow(file);
      renderUploadReport(res, false);
      root.toast(`Ingested ${res.accepted ?? 0} flows (${res.alerts_generated ?? 0} alerts)`);
      root.refreshOverview?.();
    } catch (err) {
      const msg = err.detail ? JSON.stringify(err.detail, null, 2) : err.message;
      renderUploadReport(`Upload rejected: ${msg}`, true);
      root.toast(`Flow upload rejected (${err.status || "error"})`);
    }
  }

  /* ── 2. 100-Attack Simulator & H-ACD Benchmark ── */
  async function loadSimulatorCatalog() {
    const catSelect = document.getElementById("sim-category-select");
    const tbody = document.getElementById("sim-scenarios-body");
    const countTag = document.getElementById("sim-catalog-count");
    if (!tbody || root.api.mode !== "live") {
      if (tbody) tableEmpty(tbody, 5, "Simulator requires live FastAPI backend.");
      return;
    }
    try {
      const [cats, scens] = await Promise.all([
        root.api.simulationCategories(),
        root.api.simulationScenarios("", 150),
      ]);
      if (catSelect) {
        const cur = catSelect.value;
        clear(catSelect);
        catSelect.appendChild(el("option", { value: "", text: `All Categories (${cats.total_scenarios || 100})` }));
        for (const c of cats.categories || []) {
          catSelect.appendChild(el("option", { value: c.name, text: `${c.name} (${c.count})` }));
        }
        catSelect.value = cur;
      }
      scenariosCache = scens.scenarios || [];
      if (countTag) countTag.textContent = `${scenariosCache.length} vectors`;
      renderScenarioTable(scenariosCache);
    } catch (err) {
      tableEmpty(tbody, 5, `Catalog error: ${err.message}`);
    }
  }

  function renderScenarioTable(list) {
    const tbody = document.getElementById("sim-scenarios-body");
    if (!tbody) return;
    if (!list.length) {
      tableEmpty(tbody, 5, "No matching scenarios.");
      return;
    }
    clear(tbody);
    for (const sc of list) {
      const btn = el("button", {
        class: "btn btn-sm btn-primary",
        type: "button",
        text: "Launch",
        onclick: () => launchOne(sc.id),
      });
      tbody.appendChild(el("tr", {}, [
        el("td", {}, [sevBadge(sc.severity)]),
        el("td", { text: sc.title }),
        el("td", { class: "mono text-accent", text: sc.technique_id || "—" }),
        el("td", { class: "mono text-muted", text: String(sc.d3fend_countermeasure || "").split(" ")[0] || "—" }),
        el("td", {}, [btn]),
      ]));
    }
  }

  function appendSimResultRow(item) {
    const tbody = document.getElementById("sim-results-body");
    if (!tbody) return;
    if (tbody.querySelector("td[colspan]")) clear(tbody);
    const tr = el("tr", {}, [
      el("td", { text: item.title || item.scenario_title || item.id }),
      el("td", { class: "mono", text: item.verdict || "—" }),
      el("td", { class: "num", text: `${(Number(item.confidence || 0) * 100).toFixed(1)}%` }),
      el("td", { class: "mono text-accent", text: item.action || item.executed_action || "none" }),
      el("td", { class: "num", text: Number(item.latency_ms ?? item.duration_ms ?? 0).toFixed(1) }),
    ]);
    tbody.insertBefore(tr, tbody.firstChild);
  }

  async function launchOne(scenarioId) {
    const enforceLive = Boolean(document.getElementById("sim-enforce-live")?.checked);
    const prog = document.getElementById("sim-progress-label");
    if (prog) prog.textContent = `running ${scenarioId}…`;
    try {
      const res = await root.api.launchSimulation({ scenario_id: scenarioId, enforce_live: enforceLive });
      const dec = res.ai_decision || {};
      appendSimResultRow({
        title: res.scenario_title,
        verdict: dec.verdict,
        confidence: dec.confidence,
        action: dec.executed_action,
        latency_ms: res.duration_ms,
      });
      if (prog) prog.textContent = `completed (${dec.verdict})`;
      root.toast(`Simulated ${res.scenario_title} -> ${dec.executed_action || dec.verdict}`);
    } catch (err) {
      if (prog) prog.textContent = `error`;
      root.toast(`Simulation launch failed: ${err.message}`);
    }
  }

  function updateSimSummary(summary) {
    if (!summary) return;
    const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
    setTxt("sim-kpi-tested", summary.total_attacks_tested ?? 0);
    setTxt("sim-kpi-threats", summary.threats_detected ?? 0);
    setTxt("sim-kpi-acc", summary.detection_accuracy_percent !== undefined ? `${summary.detection_accuracy_percent}%` : "—");
    setTxt("sim-kpi-lat", summary.mean_containment_latency_ms !== undefined ? `${summary.mean_containment_latency_ms} ms` : "—");
  }

  function bindEvents() {
    const flowInput = document.getElementById("upload-input");
    const dropzone = document.getElementById("flow-dropzone");
    document.getElementById("btn-upload-flow")?.addEventListener("click", () => flowInput?.click());
    flowInput?.addEventListener("change", () => {
      const f = flowInput.files?.[0];
      if (f) handleFlowUpload(f);
      flowInput.value = "";
    });
    if (dropzone) {
      dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("is-dragover"); });
      dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
      dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("is-dragover");
        const f = e.dataTransfer?.files?.[0];
        if (f) handleFlowUpload(f);
      });
    }

    document.getElementById("btn-univ-upload")?.addEventListener("click", async () => {
      const file = document.getElementById("univ-file-input")?.files?.[0];
      const out = document.getElementById("univ-result-output");
      if (!file || !out) return;
      const fd = new FormData();
      fd.append("file", file);
      fd.append("auto_triage", String(Boolean(document.getElementById("univ-auto-triage")?.checked)));
      fd.append("enforce_live", String(Boolean(document.getElementById("univ-enforce-live")?.checked)));
      out.textContent = `Parsing ${file.name} via UniversalDocumentParser…`;
      try {
        const res = await root.api.universalIngestFile(fd);
        out.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        out.textContent = `Universal ingest error: ${err.message}`;
      }
    });

    document.getElementById("btn-univ-raw-submit")?.addEventListener("click", async () => {
      const text = document.getElementById("univ-raw-text")?.value.trim();
      const out = document.getElementById("univ-result-output");
      if (!text || !out) return;
      out.textContent = "Analyzing raw telemetry indicators…";
      try {
        const res = await root.api.universalIngestRaw({
          raw_text: text,
          filename: "pasted_telemetry.json",
          auto_triage: Boolean(document.getElementById("univ-auto-triage")?.checked),
          enforce_live: Boolean(document.getElementById("univ-enforce-live")?.checked),
        });
        out.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        out.textContent = `Raw ingest error: ${err.message}`;
      }
    });

    document.getElementById("sim-category-select")?.addEventListener("change", (e) => {
      const cat = e.target.value;
      const filtered = cat ? scenariosCache.filter((s) => s.category === cat) : scenariosCache;
      renderScenarioTable(filtered);
    });

    document.getElementById("btn-sim-stream-batch")?.addEventListener("click", async () => {
      const tbody = document.getElementById("sim-results-body");
      if (tbody) clear(tbody);
      const prog = document.getElementById("sim-progress-label");
      const payload = {
        batch_size: Number(document.getElementById("sim-batch-size")?.value || 20),
        category: document.getElementById("sim-category-select")?.value || null,
        deep_reasoning: Boolean(document.getElementById("sim-deep-reasoning")?.checked),
        enforce_live: Boolean(document.getElementById("sim-enforce-live")?.checked),
      };
      if (prog) prog.textContent = "streaming batch…";
      await root.api.streamBatchBenchmark(
        payload,
        (ev) => {
          appendSimResultRow(ev.item);
          updateSimSummary(ev.summary_so_far);
          if (prog) prog.textContent = `${ev.index + 1}/${ev.total}`;
        },
        (done) => {
          updateSimSummary(done.benchmark_summary);
          if (prog) prog.textContent = `completed (${done.benchmark_summary?.engine || "done"})`;
          root.toast("Batch simulation benchmark complete");
        },
        (err) => {
          if (prog) prog.textContent = "failed";
          root.toast(`Stream benchmark failed: ${err.message}`);
        }
      );
    });

    document.getElementById("btn-doctoral-run")?.addEventListener("click", async () => {
      const st = document.getElementById("doctoral-status");
      const out = document.getElementById("doctoral-summary-json");
      if (st) st.textContent = "running 4-paradigm H-ACD…";
      try {
        const res = await root.api.runDoctoralBenchmark({
          max_scenarios: 40,
          benign_samples_count: 20,
          adversarial_samples_count: 15,
        });
        const bm = res.benchmark || {};
        root.charts?.renderDoctoralBenchmark(bm);
        if (out) out.textContent = JSON.stringify(bm, null, 2);
        if (st) st.textContent = "completed";
      } catch (err) {
        if (st) st.textContent = "error";
        if (out) out.textContent = `H-ACD benchmark error: ${err.message}`;
      }
    });
  }

  root.onView.simulator = loadSimulatorCatalog;
  document.addEventListener("DOMContentLoaded", bindEvents);
})(window.CG);
