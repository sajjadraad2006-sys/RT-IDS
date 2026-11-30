/* Local Chart.js rendering wrappers (offline /assets/vendor/chart.umd.min.js). */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const instances = new Map();

  function getChartLib() {
    return typeof window.Chart === "function" ? window.Chart : null;
  }

  function renderChart(canvasId, config) {
    const ChartLib = getChartLib();
    const canvas = document.getElementById(canvasId);
    if (!ChartLib || !canvas) return null;

    if (instances.has(canvasId)) {
      instances.get(canvasId).destroy();
      instances.delete(canvasId);
    }

    const chart = new ChartLib(canvas.getContext("2d"), config);
    instances.set(canvasId, chart);
    return chart;
  }

  const baseScaleOpts = {
    ticks: { color: "#9ba8ba", font: { family: "JetBrains Mono", size: 10.5 } },
    grid: { color: "rgba(35, 45, 61, 0.7)" },
    border: { color: "#232d3d" },
  };

  const palette = ["#38bdf8", "#ef4444", "#f59e0b", "#22c55e", "#a855f7", "#fb923c", "#64748b"];

  function renderDistribution(distRows) {
    const rows = Array.isArray(distRows) && distRows.length
      ? distRows.slice(0, 8)
      : [{ label: "No alerts", value: 0 }];
    const fullLabels = rows.map((r) => String(r.label || "unknown"));
    const shortLabels = fullLabels.map((l) => (l.length > 22 ? l.slice(0, 20) + "…" : l));
    renderChart("chart-distribution", {
      type: "bar",
      data: {
        labels: shortLabels,
        datasets: [{
          label: "Count",
          data: rows.map((r) => Number(r.value || 0)),
          backgroundColor: rows.map((_, i) => palette[i % palette.length]),
          borderRadius: 3,
          barThickness: 18,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => items.length ? fullLabels[items[0].dataIndex] : "",
            },
          },
        },
        scales: { x: { ...baseScaleOpts, beginAtZero: true }, y: baseScaleOpts },
      },
    });
  }

  function renderTimeline(alerts) {
    const buckets = new Map();
    const list = (alerts || []).slice(0, 200);
    for (const a of list) {
      const ts = Number(a.created_at || 0);
      if (!ts) continue;
      const d = new Date(ts * 1000);
      const key = `${String(d.getHours()).padStart(2, "0")}:${String(Math.floor(d.getMinutes() / 5) * 5).padStart(2, "0")}`;
      buckets.set(key, (buckets.get(key) || 0) + 1);
    }
    const entries = Array.from(buckets.entries()).slice(-14);
    const labels = entries.length ? entries.map((e) => e[0]) : ["00:00"];
    const counts = entries.length ? entries.map((e) => e[1]) : [0];
    renderChart("chart-timeline", {
      type: "line",
      data: {
        labels,
        datasets: [{
          label: "Alerts",
          data: counts,
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56, 189, 248, 0.14)",
          fill: true,
          tension: 0.25,
          pointRadius: 3,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: baseScaleOpts, y: { ...baseScaleOpts, beginAtZero: true } },
      },
    });
  }

  function renderAnomalyHistogram(alerts) {
    const bins = [
      { label: "0.0–0.5", min: 0, max: 0.5, count: 0 },
      { label: "0.5–1.0", min: 0.5, max: 1.0, count: 0 },
      { label: "1.0–2.0", min: 1.0, max: 2.0, count: 0 },
      { label: "2.0–4.0", min: 2.0, max: 4.0, count: 0 },
      { label: "4.0+", min: 4.0, max: Infinity, count: 0 },
    ];
    for (const a of alerts || []) {
      const score = Number(a.anomaly_score || 0);
      const bin = bins.find((b) => score >= b.min && score < b.max) || bins[bins.length - 1];
      bin.count += 1;
    }
    renderChart("chart-anomaly", {
      type: "bar",
      data: {
        labels: bins.map((b) => b.label),
        datasets: [{
          label: "Records",
          data: bins.map((b) => b.count),
          backgroundColor: ["#22c55e", "#38bdf8", "#f59e0b", "#fb923c", "#ef4444"],
          borderRadius: 3,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: baseScaleOpts, y: { ...baseScaleOpts, beginAtZero: true } },
      },
    });
  }

  function renderFeatureImportance(pairs) {
    const rows = (pairs || []).slice(0, 8);
    renderChart("chart-importance", {
      type: "bar",
      data: {
        labels: rows.map((p) => p[0]),
        datasets: [{
          label: "Weight",
          data: rows.map((p) => Number(p[1] || 0)),
          backgroundColor: "#38bdf8",
          borderRadius: 3,
          barThickness: 16,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ...baseScaleOpts, beginAtZero: true }, y: baseScaleOpts },
      },
    });
  }

  function renderDoctoralBenchmark(benchmark) {
    const paradigms = benchmark?.paradigm_comparisons || benchmark?.results || [];
    const labels = [];
    const acc = [];
    if (Array.isArray(paradigms)) {
      for (const item of paradigms) {
        labels.push(item.name || item.paradigm || "Model");
        acc.push(Number(item.f1_score ?? item.accuracy ?? item.detection_rate ?? 0));
      }
    } else if (paradigms && typeof paradigms === "object") {
      for (const [k, v] of Object.entries(paradigms)) {
        labels.push(k);
        acc.push(Number(v.f1_score ?? v.accuracy ?? v.detection_rate ?? 0));
      }
    }
    if (!labels.length) return;
    renderChart("chart-doctoral", {
      type: "bar",
      data: {
        labels,
        datasets: [{
          label: "Score",
          data: acc,
          backgroundColor: ["#64748b", "#f59e0b", "#38bdf8", "#22c55e"],
          borderRadius: 3,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: baseScaleOpts, y: { ...baseScaleOpts, beginAtZero: true } },
      },
    });
  }

  function renderTelemetryChart(telemetry) {
    const ramPct = Number(telemetry?.ram?.percent ?? 0);
    const gpuPct = Number(telemetry?.gpu?.percent ?? 0);
    const gpuUtil = Number(telemetry?.gpu?.utilization_percent ?? 0);
    renderChart("chart-telemetry", {
      type: "bar",
      data: {
        labels: ["Host RAM %", "GPU VRAM %", "GPU Compute %"],
        datasets: [{
          label: "Utilization %",
          data: [ramPct, gpuPct, gpuUtil],
          backgroundColor: ["#38bdf8", "#22c55e", "#f59e0b"],
          borderRadius: 3,
          barThickness: 22,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ...baseScaleOpts, min: 0, max: 100 }, y: baseScaleOpts },
      },
    });
  }

  root.charts = {
    renderDistribution,
    renderTimeline,
    renderAnomalyHistogram,
    renderFeatureImportance,
    renderDoctoralBenchmark,
    renderTelemetryChart,
  };
})(window.CG);
