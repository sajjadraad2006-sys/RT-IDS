/* CyberGuard API Client — wired to FastAPI v2 endpoints with honest offline demo fallback. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const API = { mode: "demo", base: "" };

  async function tryFetch(path, opts = {}, timeoutMs = 6000, retried = false) {
    const ctrl = new AbortController();
    const externalSignal = opts.signal;
    const fetchOptions = { ...opts };
    delete fetchOptions.signal;
    const onAbort = () => ctrl.abort();
    if (externalSignal) {
      if (externalSignal.aborted) ctrl.abort();
      else externalSignal.addEventListener("abort", onAbort, { once: true });
    }
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const headers = new Headers(opts.headers || {});
      const authToken = sessionStorage.getItem("cg-auth-token");
      if (authToken) headers.set("Authorization", `Bearer ${authToken}`);
      const apiToken = sessionStorage.getItem("cg-api-token");
      if (apiToken) headers.set("X-CyberGuard-Token", apiToken);

      const res = await fetch(API.base + path, { ...fetchOptions, headers, signal: ctrl.signal });
      clearTimeout(timer);
      if (res.status === 401 && !retried && path !== "/api/auth/login") {
        // Surface explicit auth error so operator can sign in via System & RBAC
        const err = new Error("HTTP 401 · Authentication required (sign in under System & RBAC)");
        err.status = 401;
        throw err;
      }
      if (!res.ok) {
        let detail = "";
        let structuredDetail = null;
        try {
          const body = await res.json();
          structuredDetail = body.detail ?? null;
          detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail || "");
        } catch { /* non-JSON error */ }
        const error = new Error(`HTTP ${res.status}${detail ? " · " + detail : ""}`);
        error.status = res.status;
        error.detail = structuredDetail;
        throw error;
      }
      const ctype = res.headers.get("content-type") || "";
      if (ctype.includes("application/json")) return await res.json();
      return await res.text();
    } catch (err) {
      clearTimeout(timer);
      throw err;
    } finally {
      externalSignal?.removeEventListener("abort", onAbort);
    }
  }

  API.init = async function () {
    try {
      await tryFetch("/api/settings", {}, 1500);
      API.mode = "live";
    } catch {
      API.mode = "demo";
    }
    return API.mode;
  };

  /* ── Minimal honest demo data when opened standalone ── */
  const DEMO_ALERTS = [
    {
      id: 1001, created_at: Date.now() / 1000 - 120, severity: "high",
      type: "DDoS", confidence: 0.942, anomaly_score: 0.14, stage: "classifier",
      route: "known_attack", mitre_techniques: ["T1498", "T1499"],
      latency_ms: 1.12, source_file: "demo-flow-records.csv",
      src_ip: "198.51.100.44", dst_ip: "10.10.2.15", src_port: 51422, dst_port: 502,
      proto: "TCP", executed_action: "none", rollback_token: null,
    },
    {
      id: 1002, created_at: Date.now() / 1000 - 45, severity: "high",
      type: "unknown-anomaly", confidence: 0.0, anomaly_score: 2.68, stage: "autoencoder",
      route: "unknown_anomaly_review", mitre_techniques: [],
      latency_ms: 1.48, source_file: "demo-flow-records.csv",
      src_ip: "10.10.4.88", dst_ip: "10.10.2.10", src_port: 49210, dst_port: 4840,
      proto: "TCP", executed_action: "none", rollback_token: null,
    },
  ];

  /* ── Detection Endpoints ── */
  API.pipelineHealth = () =>
    API.mode === "live"
      ? tryFetch("/api/detect/health")
      : Promise.resolve({
          ready: false, loaded: false, operational_mode: "demo",
          production_approved: false, integrity_verified: false,
          supported_classes: [], trained_classes: [], ood_only_classes: [],
          feature_schema_version: "demo-offline",
          stages: { normalizer: false, statistical_filter: false, classifier: false, autoencoder: false },
          note: "Demo offline mode — start uvicorn backend for live inference",
        });

  API.pipelineStats = () =>
    API.mode === "live" ? tryFetch("/api/detect/stats") : Promise.resolve({ status: "demo" });

  API.alerts = (severity = null, limit = 500) => {
    if (API.mode !== "live") return Promise.resolve(structuredClone(DEMO_ALERTS));
    const q = new URLSearchParams({ limit: String(limit) });
    if (severity && severity !== "all") q.set("severity", severity);
    return tryFetch(`/api/detect/alerts?${q.toString()}`);
  };

  API.alertsDistribution = () =>
    API.mode === "live"
      ? tryFetch("/api/detect/alerts/distribution")
      : Promise.resolve({ total_alerts: DEMO_ALERTS.length, distribution: [{ label: "DDoS", value: 1 }, { label: "unknown-anomaly", value: 1 }] });

  API.featureImportance = (top = 10) =>
    API.mode === "live"
      ? tryFetch(`/api/detect/feature-importance?top=${top}`)
      : Promise.resolve({ feature_importance: [["packets_per_sec", 0.54], ["syn_flag_count", 0.31], ["flow_duration", 0.11]] });

  API.clearAlerts = () => tryFetch("/api/detect/alerts/clear", { method: "DELETE" });

  API.explainAlert = (alertId) =>
    API.mode === "live"
      ? tryFetch(`/api/detect/explain/${alertId}`, { method: "POST" }, 60000)
      : Promise.resolve({ explanation: "Offline demo mode — start backend for LLM explanation.", degraded: true });

  API.uploadFlow = (file) => {
    const fd = new FormData();
    fd.append("file", file);
    return tryFetch("/api/detect/upload", { method: "POST", body: fd }, 1800000);
  };

  API.universalIngestFile = (formData) =>
    tryFetch("/api/detect/universal-ingest", { method: "POST", body: formData }, 90000);

  API.universalIngestRaw = (payload) =>
    tryFetch("/api/detect/universal-ingest/raw", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    }, 90000);

  /* ── Live Sniffer Endpoints ── */
  API.liveSnifferStart = (portFilter = null) => {
    const q = portFilter ? `?port_filter=${encodeURIComponent(portFilter)}` : "";
    return tryFetch(`/api/detect/live/start${q}`, { method: "POST" });
  };
  API.liveSnifferStop = () => tryFetch("/api/detect/live/stop", { method: "POST" });
  API.liveSnifferStatus = () => tryFetch("/api/detect/live/status");
  API.liveSnifferAlerts = (limit = 50) => tryFetch(`/api/detect/live/alerts?limit=${encodeURIComponent(limit)}`);

  /* ── Decision, Smart Log & CPS Z3 Safety Endpoints ── */
  API.smartLog = (alertId) => tryFetch(`/api/decision/smart-log/${alertId}`);
  API.decisionQueue = (limit = 200) =>
    API.mode === "live" ? tryFetch(`/api/decision/queue?limit=${limit}`) : Promise.resolve([]);
  API.decisionCase = (alertId) => tryFetch(`/api/decision/case/${alertId}`);
  API.evaluateDecision = (alertId, opts = {}) =>
    tryFetch(`/api/decision/evaluate/${alertId}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        refresh: Boolean(opts.refresh),
        autonomous_actuate: Boolean(opts.autonomous_actuate),
        execution_mode: opts.execution_mode || "simulation",
      }),
    }, 90000);

  API.simulateResponse = (alertId, payload) =>
    tryFetch(`/api/decision/simulate-response/${alertId}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });

  API.feedbackDecision = (alertId, verdict, notes) =>
    tryFetch(`/api/decision/feedback/${alertId}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ verdict, notes }),
    });

  API.actuateAlert = (alertId, payload) =>
    tryFetch(`/api/decision/actuate/${alertId}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });

  API.rollbackAction = (rollbackToken) =>
    tryFetch("/api/decision/rollback", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rollback_token: rollbackToken }),
    });

  API.activeBlocks = () =>
    API.mode === "live" ? tryFetch("/api/decision/active-blocks") : Promise.resolve([]);

  API.verifyAuditChain = () => tryFetch("/api/decision/audit/verify");

  /* ── Live Operations & Incidents ── */
  API.operationsSnapshot = ({ signal } = {}) => {
    if (API.mode !== "live") {
      return Promise.resolve({
        snapshot_version: "live-operations-v1-demo",
        sequence: { uploaded_flow_records: 0, suricata_eve: 0 },
        generated_at: Date.now() / 1000,
        refresh_mode: "bounded_polling",
        poll_interval_seconds: 4,
        operational_mode: "demo",
        evidence_by_source: {
          uploaded_flow_records: { status: "backend_unavailable", records: [] },
          suricata_eve: { status: "backend_unavailable", records: [] },
          demo_data: { status: "simulated_separate", records: structuredClone(DEMO_ALERTS) },
          future_adapters: { status: "not_configured", records: [] },
        },
        incidents: [],
        review_exceptions: 0,
        source_health: {},
        limitations: ["Demo data is simulated and separate from persisted evidence."],
        executed_action: "none",
      });
    }
    return tryFetch("/api/operations/refresh", { method: "POST", signal }, 10000);
  };

  API.queryVulnerability = (cve) => tryFetch(`/api/operations/vulnerabilities/${encodeURIComponent(cve)}`);
  API.queryOsv = (payload) =>
    tryFetch("/api/operations/osv/query", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
  API.resolveIncident = (incidentId, verdict, notes = "") =>
    tryFetch(`/api/operations/incidents/${encodeURIComponent(incidentId)}/resolve`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ verdict, notes }),
    });

  /* ── Suricata Evidence Bridge ── */
  API.uploadSuricataEve = (file, sensorId = "suricata-default") => {
    const fd = new FormData();
    fd.append("file", file);
    const q = sensorId ? `?sensor_id=${encodeURIComponent(sensorId)}` : "";
    return tryFetch(`/api/events/suricata/upload${q}`, { method: "POST", body: fd }, 120000);
  };
  API.listSuricataEvents = (params = {}) => {
    if (API.mode !== "live") return Promise.resolve({ total: 0, events: [] });
    const q = new URLSearchParams(params).toString();
    return tryFetch(`/api/events/suricata/events${q ? "?" + q : ""}`);
  };
  API.getSuricataEvent = (id) => tryFetch(`/api/events/suricata/events/${id}`);
  API.explainSuricataEvent = (id) => tryFetch(`/api/events/suricata/explain/${id}`, { method: "POST" }, 60000);
  API.suricataStats = () =>
    API.mode === "live"
      ? tryFetch("/api/events/suricata/stats")
      : Promise.resolve({ total_events: 0, counts_by_type: {}, unique_techniques_mapped: 0 });
  API.suricataAttackStatus = () =>
    API.mode === "live"
      ? tryFetch("/api/events/suricata/attack-status")
      : Promise.resolve({ available: false, version_status: "demo" });
  API.suricataStreamStatus = () => tryFetch("/api/events/suricata/stream/status");
  API.suricataStreamStart = (evePath = null, fromEnd = true) => {
    let q = `?from_end=${fromEnd ? "true" : "false"}`;
    if (evePath) q += `&eve_path=${encodeURIComponent(evePath)}`;
    return tryFetch(`/api/events/suricata/stream/start${q}`, { method: "POST" });
  };
  API.suricataStreamStop = () => tryFetch("/api/events/suricata/stream/stop", { method: "POST" });
  API.suricataStreamReplay = (flows = 5, alerts = 2) =>
    tryFetch(`/api/events/suricata/stream/replay?flows_count=${flows}&alerts_count=${alerts}`, { method: "POST" });

  /* ── Simulation & H-ACD Benchmark ── */
  API.simulationCategories = () => tryFetch("/api/simulation/categories");
  API.simulationScenarios = (category = "", limit = 150) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (category) q.set("category", category);
    return tryFetch(`/api/simulation/scenarios?${q.toString()}`);
  };
  API.launchSimulation = (payload) =>
    tryFetch("/api/simulation/launch", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    }, 90000);

  API.streamBatchBenchmark = async function (payload, onAttack, onCompleted, onError) {
    try {
      const headers = new Headers({ "Content-Type": "application/json" });
      const authToken = sessionStorage.getItem("cg-auth-token");
      if (authToken) headers.set("Authorization", `Bearer ${authToken}`);
      const apiToken = sessionStorage.getItem("cg-api-token");
      if (apiToken) headers.set("X-CyberGuard-Token", apiToken);
      const response = await fetch("/api/simulation/benchmark/stream", {
        method: "POST", headers, body: JSON.stringify(payload),
      });
      if (!response.ok) {
        let msg = `HTTP ${response.status}`;
        try {
          const body = await response.json();
          if (body.detail) msg += ` · ${body.detail}`;
        } catch { /* ignore */ }
        throw new Error(msg);
      }
      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const blocks = buffer.split("\n\n");
        buffer = blocks.pop() || "";
        for (const block of blocks) {
          const line = block.trim();
          if (!line.startsWith("data:")) continue;
          try {
            const data = JSON.parse(line.replace(/^data:\s*/, ""));
            if (data.type === "attack_result") onAttack?.(data);
            else if (data.type === "completed") onCompleted?.(data);
          } catch { /* ignore partial JSON */ }
        }
      }
    } catch (err) {
      if (onError) await onError(err);
      else throw err;
    }
  };

  API.runDoctoralBenchmark = (payload) =>
    tryFetch("/api/simulation/doctoral-benchmark/run", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    }, 120000);
  API.getDoctoralBenchmark = () => tryFetch("/api/simulation/doctoral-benchmark");

  /* ── MITRE ATT&CK / D3FEND ── */
  API.mitreTactics = () =>
    API.mode === "live"
      ? tryFetch("/api/mitre/tactics")
      : Promise.resolve(["reconnaissance", "initial-access", "execution", "discovery", "command-and-control", "exfiltration", "impact"]);
  API.mitreTechniques = (tactic, q) => {
    if (API.mode !== "live") return Promise.resolve([]);
    const params = new URLSearchParams({ limit: "400" });
    if (tactic) params.set("tactic", tactic);
    if (q) params.set("q", q);
    return tryFetch(`/api/mitre/techniques?${params.toString()}`);
  };
  API.mitreTechnique = (tid) => tryFetch(`/api/mitre/techniques/${encodeURIComponent(tid)}`);
  API.mitreSync = () => tryFetch("/api/mitre/sync", { method: "POST" }, 120000);
  API.d3fendStatus = () =>
    API.mode === "live" ? tryFetch("/api/mitre/d3fend/status") : Promise.resolve({ available: false });

  /* ── Chat & Settings & Auth ── */
  API.chat = (sessionId, message) =>
    tryFetch("/api/chat", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: sessionId, message }),
    }, 120000);
  API.chatHistory = (sessionId) =>
    API.mode === "live" ? tryFetch(`/api/chat/history/${encodeURIComponent(sessionId)}?limit=50`) : Promise.resolve([]);

  API.getSettings = () => tryFetch("/api/settings");
  API.updateSettings = (payload) =>
    tryFetch("/api/settings", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
  API.providerHealth = () =>
    API.mode === "live"
      ? tryFetch("/api/settings/provider/health")
      : Promise.resolve({ ok: false, provider: "demo", status: "offline" });
  API.systemTelemetry = () => tryFetch("/api/settings/system/telemetry");

  API.login = async (username, password) => {
    const res = await tryFetch("/api/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (res?.access_token) {
      sessionStorage.setItem("cg-auth-token", res.access_token);
      sessionStorage.setItem("cg-auth-user", JSON.stringify(res));
    }
    return res;
  };
  API.getMe = () => tryFetch("/api/auth/me");
  API.listUsers = () => tryFetch("/api/auth/users");
  API.logout = () => {
    sessionStorage.removeItem("cg-auth-token");
    sessionStorage.removeItem("cg-auth-user");
  };

  API.tryFetch = tryFetch;
  root.api = API;
})(window.CG);
