/* Bounded Live Operations polling controller, Live Operations view, Raw Sniffer & CVE/OSV Lookup.
   Zero innerHTML; Node-compatible CG.LiveOperationsPoller & CG.normalizeOperationsEvidence. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const SOURCE_KEYS = [
    "uploaded_flow_records", "suricata_eve", "demo_data", "future_adapters",
  ];

  function normalizeOperationsEvidence(snapshot) {
    const grouped = {};
    const sources = snapshot?.evidence_by_source || {};
    SOURCE_KEYS.forEach((source) => {
      const seen = new Set();
      grouped[source] = (sources[source]?.records || [])
        .filter((record) => {
          const key = String(record.event_ref ?? `${record.id}:${record.timestamp}`);
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        })
        .slice(0, 500)
        .sort((a, b) => Number(b.timestamp || 0) - Number(a.timestamp || 0)
          || String(a.event_ref || "").localeCompare(String(b.event_ref || "")));
    });
    return grouped;
  }

  class LiveOperationsPoller {
    constructor({
      fetchSnapshot,
      applySnapshot,
      onState = () => {},
      documentRef = document,
      intervalMs = 4000,
      setIntervalFn = (fn, ms) => setInterval(fn, ms),
      clearIntervalFn = (id) => clearInterval(id),
    }) {
      this.fetchSnapshot = fetchSnapshot;
      this.applySnapshot = applySnapshot;
      this.onState = onState;
      this.documentRef = documentRef;
      this.intervalMs = Math.max(3000, Math.min(Number(intervalMs) || 4000, 5000));
      this.setIntervalFn = setIntervalFn;
      this.clearIntervalFn = clearIntervalFn;
      this.inFlight = null;
      this.controller = null;
      this.requestSequence = 0;
      this.timer = null;
      this.paused = false;
      this.lastSuccess = null;
      this.lastError = null;
      this.visibilityHandler = () => {
        if (this.documentRef.hidden) {
          if (this.controller) this.controller.abort();
          this.onState({ status: "paused_hidden", lastSuccess: this.lastSuccess, lastError: this.lastError });
        } else if (!this.paused) {
          this.refresh({ supersede: true });
        }
      };
      this.documentRef.addEventListener("visibilitychange", this.visibilityHandler);
    }

    refresh({ supersede = false } = {}) {
      if (this.documentRef.hidden || this.paused) {
        this.onState({
          status: this.documentRef.hidden ? "paused_hidden" : "paused_manual",
          lastSuccess: this.lastSuccess,
          lastError: this.lastError,
        });
        return Promise.resolve(null);
      }
      if (this.inFlight && !supersede) return this.inFlight;
      if (this.inFlight && this.controller) this.controller.abort();

      const requestId = ++this.requestSequence;
      const controller = new AbortController();
      this.controller = controller;
      this.onState({ status: "connecting", lastSuccess: this.lastSuccess, lastError: this.lastError });
      let request;
      try {
        request = this.fetchSnapshot({ signal: controller.signal });
      } catch (error) {
        request = Promise.reject(error);
      }
      const promise = Promise.resolve(request)
        .then((snapshot) => {
          if (requestId !== this.requestSequence || controller.signal.aborted) return null;
          this.lastSuccess = Date.now() / 1000;
          this.lastError = null;
          this.applySnapshot(snapshot);
          this.onState({ status: "connected", lastSuccess: this.lastSuccess, lastError: null });
          return snapshot;
        })
        .catch((error) => {
          if (requestId !== this.requestSequence || error?.name === "AbortError") return null;
          this.lastError = String(error?.message || error);
          this.onState({
            status: this.lastSuccess ? "degraded" : "disconnected",
            lastSuccess: this.lastSuccess,
            lastError: this.lastError,
          });
          return null;
        })
        .finally(() => {
          if (requestId === this.requestSequence) {
            this.inFlight = null;
            this.controller = null;
          }
        });
      this.inFlight = promise;
      return promise;
    }

    tick() {
      return this.refresh({ supersede: false });
    }

    start() {
      const setTimer = this.setIntervalFn;
      if (!this.timer) this.timer = setTimer(() => this.tick(), this.intervalMs);
      return this.refresh({ supersede: false });
    }

    setPaused(paused) {
      this.paused = Boolean(paused);
      if (this.paused && this.inFlight) {
        if (this.controller) this.controller.abort();
        this.requestSequence += 1;
        this.inFlight = null;
        this.controller = null;
      }
      this.onState({
        status: this.paused ? "paused_manual" : "resuming",
        lastSuccess: this.lastSuccess,
        lastError: this.lastError,
      });
      if (!this.paused) this.refresh({ supersede: true });
    }

    stop() {
      this.suspend();
      this.documentRef.removeEventListener("visibilitychange", this.visibilityHandler);
    }

    suspend() {
      const clearTimer = this.clearIntervalFn;
      if (this.timer) clearTimer(this.timer);
      this.timer = null;
      if (this.controller) this.controller.abort();
      this.requestSequence += 1;
      this.inFlight = null;
    }
  }

  root.normalizeOperationsEvidence = normalizeOperationsEvidence;
  root.LiveOperationsPoller = LiveOperationsPoller;

  if (typeof document === "undefined") return;
  const view = document.getElementById("view-operations");
  if (!view || !root.dom) return;

  const { el, clear, tableEmpty, sevBadge } = root.dom;
  const statusEl = document.getElementById("operations-connection-state");
  const lastSuccessEl = document.getElementById("operations-last-success");
  const lastErrorEl = document.getElementById("operations-last-error");
  const pauseButton = document.getElementById("operations-pause");
  let paused = true;

  function paintState(state) {
    if (statusEl) {
      statusEl.textContent = state.status.replaceAll("_", " ");
      statusEl.dataset.status = state.status;
    }
    if (lastSuccessEl) {
      lastSuccessEl.textContent = state.lastSuccess
        ? new Date(state.lastSuccess * 1000).toLocaleTimeString()
        : "never";
    }
    if (lastErrorEl) {
      lastErrorEl.textContent = state.lastError || "none";
    }
  }

  function renderEvidenceRows(tbodyId, records, sourceLabel) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    if (!records.length) {
      tableEmpty(tbody, 5, `No ${sourceLabel} records persisted.`);
      return;
    }
    clear(tbody);
    records.slice(0, 50).forEach((item) => {
      tbody.appendChild(el("tr", {}, [
        el("td", { class: "mono tabular", text: root.util.fmtTime(item.timestamp) }),
        el("td", { text: sourceLabel }),
        el("td", { class: "mono", text: item.type || item.source_event_type || item.signature || "evidence" }),
        el("td", {}, [sevBadge(item.severity || "info")]),
        el("td", { class: "text-muted", text: item.triage?.state || item.mapping_semantics || "evidence only" }),
      ]));
    });
  }

  function renderIncidents(incidents) {
    const tbody = document.getElementById("operations-incidents-body");
    if (!tbody) return;
    if (!incidents || !incidents.length) {
      tableEmpty(tbody, 7, "No correlated incidents.");
      return;
    }
    clear(tbody);
    for (const inc of incidents) {
      const risk = inc.risk || {};
      const listItems = Object.entries(risk.components || {}).map(([name, comp]) =>
        el("li", {}, [
          el("strong", { text: `${name}: ` }),
          document.createTextNode(`${Number(comp.contribution || 0).toFixed(1)} · ${comp.evidence || "missing"}`),
          comp.warning ? el("span", { class: "text-warn", text: ` · ${comp.warning}` }) : null,
        ])
      );
      const details = el("details", {}, [
        el("summary", { class: "mono tabular", text: `${Number(risk.score || 0).toFixed(1)} · ${risk.formula_version || "unversioned"}` }),
        el("ul", {}, listItems),
        el("small", { class: "text-muted", text: (risk.limitations || []).join(" · ") }),
      ]);
      const resolveBtn = el("button", {
        class: "btn btn-sm",
        type: "button",
        text: "Resolve",
        onclick: async () => {
          try {
            await root.api.resolveIncident(inc.incident_id, "resolved", "Resolved via Live Operations console");
            root.toast(`Resolved incident ${inc.incident_id}`);
            poller.refresh({ supersede: true });
          } catch (err) {
            root.toast(`Resolve failed: ${err.message}`);
          }
        },
      });
      tbody.appendChild(el("tr", {}, [
        el("td", { class: "mono", text: inc.incident_id }),
        el("td", {}, [sevBadge(inc.severity)]),
        el("td", { class: "num", text: String(Number(inc.evidence_count || 0)) }),
        el("td", { class: "num", text: String(Number(inc.duplicate_count || 0)) }),
        el("td", {}, [details]),
        el("td", { class: "mono", text: inc.triage_state || "open" }),
        el("td", {}, [resolveBtn]),
      ]));
    }
  }

  function renderHealthMatrix(health) {
    const tbody = document.getElementById("operations-health-body");
    if (!tbody) return;
    const entries = Object.entries(health || {});
    if (!entries.length) {
      tableEmpty(tbody, 3, "No health status entries returned.");
      return;
    }
    clear(tbody);
    for (const [name, value] of entries) {
      const status = value.stale === true
        ? "stale"
        : (value.freshness_status || value.status || value.version_status || (value.available ? "available" : "unavailable"));
      const ref = value.source_date || value.active_version || value.version || value.freshest_event_at || value.indexed_at || "—";
      tbody.appendChild(el("tr", {}, [
        el("td", { class: "mono", text: name }),
        el("td", { class: "mono", text: String(status) }),
        el("td", { class: "mono text-muted", text: String(ref) }),
      ]));
    }
  }

  function paint(snapshot) {
    if (!snapshot) return;
    const grouped = normalizeOperationsEvidence(snapshot);
    const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
    setTxt("operations-mode", snapshot.operational_mode || "—");
    if (Array.isArray(snapshot.limitations) && snapshot.limitations.length) {
      setTxt("operations-limitations", snapshot.limitations.join(" · "));
    }
    setTxt("operations-uploaded-count", grouped.uploaded_flow_records.length);
    setTxt("operations-suricata-count", grouped.suricata_eve.length);
    setTxt("operations-incident-count", (snapshot.incidents || []).length);
    setTxt("operations-review-count", snapshot.review_exceptions ?? 0);

    renderEvidenceRows("operations-uploaded-body", grouped.uploaded_flow_records, "uploaded flow");
    renderEvidenceRows("operations-suricata-body", grouped.suricata_eve, "Suricata EVE");
    renderIncidents(snapshot.incidents || []);
    renderHealthMatrix(snapshot.source_health || {});
  }

  async function refreshSnifferStatus() {
    if (root.api.mode !== "live") return;
    try {
      const st = await root.api.liveSnifferStatus();
      const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
      const running = Boolean(st.running || st.is_running || st.capturing);
      const badge = document.getElementById("sniffer-state-badge");
      if (badge) {
        badge.textContent = running ? "capturing" : "stopped";
        badge.className = `tag mono ${running ? "is-ok" : ""}`;
      }
      setTxt("sniffer-pkts", st.packets_captured ?? 0);
      setTxt("sniffer-flows", st.flows_flushed ?? st.worker?.flows_processed ?? 0);
      setTxt("sniffer-alerts", st.worker?.total_alerts ?? 0);
      if (st.error || st.note) setTxt("sniffer-note", st.error || st.note);
    } catch { /* ignore when offline */ }
  }

  const poller = new LiveOperationsPoller({
    fetchSnapshot: ({ signal }) => root.api.operationsSnapshot({ signal }),
    applySnapshot: (snap) => { paint(snap); refreshSnifferStatus(); },
    onState: paintState,
  });
  poller.paused = true;

  async function refreshOnceNow() {
    const wasPaused = poller.paused;
    poller.paused = false;
    try {
      await poller.refresh({ supersede: true });
      await refreshSnifferStatus();
    } finally {
      if (wasPaused) {
        poller.paused = true;
        paintState({ status: "paused_manual", lastSuccess: poller.lastSuccess, lastError: poller.lastError });
      }
    }
  }

  document.getElementById("operations-refresh")?.addEventListener("click", () => {
    refreshOnceNow();
  });
  pauseButton?.addEventListener("click", () => {
    paused = !paused;
    poller.setPaused(paused);
    if (!paused) poller.start();
    pauseButton.textContent = paused ? "Auto-Poll: Off" : "Pause Auto-Poll";
    pauseButton.setAttribute("aria-pressed", String(paused));
  });

  document.getElementById("btn-sniffer-start")?.addEventListener("click", async () => {
    const portVal = document.getElementById("sniffer-port-filter")?.value.trim();
    try {
      const res = await root.api.liveSnifferStart(portVal ? Number(portVal) : null);
      root.toast(res.success ? "Live packet sniffer started" : "Sniffer failed to bind raw socket (needs Admin/root)");
      await refreshSnifferStatus();
    } catch (err) {
      root.toast(`Sniffer start error: ${err.message}`);
    }
  });

  document.getElementById("btn-sniffer-stop")?.addEventListener("click", async () => {
    try {
      await root.api.liveSnifferStop();
      root.toast("Live packet sniffer stopped");
      await refreshSnifferStatus();
    } catch (err) {
      root.toast(`Sniffer stop error: ${err.message}`);
    }
  });

  document.getElementById("btn-ops-cve-lookup")?.addEventListener("click", async () => {
    const cve = document.getElementById("ops-cve-input")?.value.trim();
    const out = document.getElementById("ops-vuln-output");
    if (!cve || !out) return;
    out.textContent = `Querying KEV/EPSS for ${cve}…`;
    try {
      const res = await root.api.queryVulnerability(cve);
      out.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      out.textContent = `Lookup error: ${err.message}`;
    }
  });

  document.getElementById("btn-ops-osv-lookup")?.addEventListener("click", async () => {
    const eco = document.getElementById("ops-osv-eco")?.value.trim();
    const name = document.getElementById("ops-osv-pkg")?.value.trim();
    const version = document.getElementById("ops-osv-ver")?.value.trim();
    const out = document.getElementById("ops-vuln-output");
    if (!name || !out) return;
    out.textContent = `Querying OSV for ${eco}:${name}@${version}…`;
    try {
      const res = await root.api.queryOsv({ ecosystem: eco, name, version });
      out.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      out.textContent = `OSV error: ${err.message}`;
    }
  });

  root.onView.operations = () => {
    if (paused) {
      refreshOnceNow();
    } else {
      poller.start();
      refreshSnifferStatus();
    }
  };
  root.onLeave.operations = () => poller.suspend();
})(window.CG);
