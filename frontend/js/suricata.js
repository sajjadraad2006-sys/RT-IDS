/* Suricata EVE Evidence Bridge UI.
   Strictly uses safe DOM APIs (textContent, createElement) with zero innerHTML and zero eval. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const { el, clear, tableEmpty, sevBadge } = root.dom;
  const state = {
    events: [],
    typeFilter: "all",
    selectedEventId: null,
    tailerActive: false,
  };

  async function loadStatsAndSnapshot() {
    try {
      const [stats, attack] = await Promise.all([
        root.api.suricataStats(),
        root.api.suricataAttackStatus(),
      ]);
      const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
      setTxt("kpi-suricata-total", stats.total_events || 0);
      setTxt("kpi-suricata-alerts", stats.counts_by_type?.alert || 0);
      const telem = (stats.counts_by_type?.flow || 0) + (stats.counts_by_type?.dns || 0) + (stats.counts_by_type?.tls || 0);
      setTxt("kpi-suricata-telemetry", telem);
      setTxt("kpi-suricata-techniques", stats.unique_techniques_mapped || 0);

      const attEl = document.getElementById("suricata-attack-status");
      if (attEl) {
        if (attack?.available && attack.version) {
          attEl.textContent = `${attack.version} (${attack.official_release_verified ? "verified" : "locally hashed"} · ${attack.technique_count || 0} techs)`;
        } else {
          attEl.textContent = `Snapshot unavailable (${attack?.version_status || "offline"})`;
        }
      }
    } catch { /* ignore */ }
  }

  async function loadStreamStatus() {
    if (root.api.mode !== "live") return;
    try {
      const data = await root.api.suricataStreamStatus();
      const tailer = data.tailer || {};
      state.tailerActive = Boolean(tailer.running || tailer.is_running);
      const stateTag = document.getElementById("suricata-tailer-state");
      if (stateTag) {
        stateTag.textContent = state.tailerActive ? "streaming" : "stopped";
        stateTag.className = `tag mono ${state.tailerActive ? "is-ok" : ""}`;
      }
      const toggleBtn = document.getElementById("btn-suricata-stream-toggle");
      if (toggleBtn) toggleBtn.textContent = state.tailerActive ? "Stop EVE Tailer" : "Start EVE Tailer";

      const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
      setTxt("suricata-tailer-path", tailer.eve_path || "default");
      setTxt("suricata-tailer-lines", tailer.lines_processed ?? 0);
      setTxt("suricata-tailer-flows", data.worker?.flows_processed ?? 0);
    } catch { /* ignore */ }
  }

  async function loadEvents() {
    const tbody = document.getElementById("suricata-table-body");
    if (!tbody) return;
    tableEmpty(tbody, 8, "Loading Suricata EVE events…");
    try {
      const params = { limit: 150 };
      if (state.typeFilter !== "all") params.event_type = state.typeFilter;
      const res = await root.api.listSuricataEvents(params);
      state.events = res.events || [];
      renderEventsTable();
    } catch (err) {
      tableEmpty(tbody, 8, `Error loading events: ${err.message}`);
    }
  }

  function renderEventsTable() {
    const tbody = document.getElementById("suricata-table-body");
    if (!tbody) return;
    if (!state.events.length) {
      tableEmpty(tbody, 8, "No Suricata events imported yet. Upload an EVE JSON/NDJSON file or Replay Synthetic EVE.");
      return;
    }
    clear(tbody);
    for (const ev of state.events) {
      const isSelected = ev.id === state.selectedEventId;
      const tr = el("tr", {
        class: isSelected ? "is-selected" : "",
        onclick: () => openEventInspector(ev.id),
      });
      const ts = ev.timestamp_iso ? ev.timestamp_iso.replace("T", " ").slice(0, 19) : root.util.fmtTime(ev.timestamp);
      const srcDst = `${ev.src_ip || "?"}${ev.src_port ? ":" + ev.src_port : ""} -> ${ev.dest_ip || "?"}${ev.dest_port ? ":" + ev.dest_port : ""}`;
      const info = ev.alert_signature || ev.app_proto || ev.source_event_type || "—";
      const techs = Array.isArray(ev.mitre_techniques)
        ? ev.mitre_techniques.map((t) => typeof t === "string" ? t : t.technique_id).filter(Boolean).join(", ")
        : "";

      tr.appendChild(el("td", { class: "mono tabular text-muted", text: ts }));
      tr.appendChild(el("td", {}, [el("span", { class: "tag mono", text: (ev.source_event_type || "eve").toUpperCase() })]));
      tr.appendChild(el("td", { class: "mono", text: ev.sensor_id || "—" }));
      tr.appendChild(el("td", { class: "mono text-muted", text: srcDst }));
      tr.appendChild(el("td", { class: "mono", text: ev.proto || "—" }));
      tr.appendChild(el("td", { text: info }));
      tr.appendChild(el("td", {}, [sevBadge(ev.alert_severity || "info")]));
      tr.appendChild(el("td", { class: "mono text-accent", text: techs || "none" }));
      tbody.appendChild(tr);
    }
  }

  async function openEventInspector(eventId) {
    state.selectedEventId = eventId;
    renderEventsTable();
    const detail = document.getElementById("suricata-detail-body");
    const explainBtn = document.getElementById("btn-suricata-explain");
    if (!detail) return;
    if (explainBtn) explainBtn.disabled = false;

    clear(detail);
    detail.appendChild(el("p", { class: "text-muted", text: `Loading event #${eventId}…` }));

    try {
      const ev = await root.api.getSuricataEvent(eventId);
      clear(detail);
      detail.appendChild(el("div", { class: "kv-grid" }, [
        el("div", {}, [el("span", { class: "kv-k", text: "Event Ref" }), el("span", { class: "kv-v mono", text: ev.event_ref || "—" })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Sensor / Flow" }), el("span", { class: "kv-v mono", text: `${ev.sensor_id} / ${ev.flow_id || "—"}` })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Signature" }), el("span", { class: "kv-v", text: ev.alert_signature || ev.source_event_type || "—" })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Executed Action" }), el("span", { class: "kv-v mono", text: ev.executed_action || "none (evidence only)" })]),
      ]));

      const techList = el("div", { class: "detail-section" }, [el("h3", { text: "Validated ATT&CK Candidate Mappings" })]);
      if (Array.isArray(ev.mitre_techniques) && ev.mitre_techniques.length) {
        const ul = el("ul");
        for (const t of ev.mitre_techniques) {
          ul.appendChild(el("li", { class: "mono", text: `${t.technique_id} (${t.validation_status}) — ${t.mapping_semantics}` }));
        }
        techList.appendChild(ul);
      } else {
        techList.appendChild(el("p", { class: "text-muted", text: "No ATT&CK technique mappings attached." }));
      }
      detail.appendChild(techList);

      detail.appendChild(el("div", { class: "detail-section" }, [
        el("h3", { text: "Advisory Explanation" }),
        el("pre", { id: "suricata-explanation-out", class: "code-panel mono", text: ev.explanation || "Click 'Explain Event' to run advisory analysis." }),
      ]));

      detail.appendChild(el("div", { class: "detail-section" }, [
        el("h3", { text: "Bounded Evidence Payload" }),
        el("pre", { class: "code-panel mono", text: JSON.stringify(ev.evidence || {}, null, 2) }),
      ]));
    } catch (err) {
      clear(detail);
      detail.appendChild(el("p", { class: "text-danger", text: `Failed to inspect event: ${err.message}` }));
    }
  }

  async function initSuricata() {
    await Promise.all([loadStatsAndSnapshot(), loadStreamStatus(), loadEvents()]);
  }

  function bindEvents() {
    const fileInput = document.getElementById("suricata-upload-input");
    document.getElementById("btn-suricata-upload")?.addEventListener("click", () => fileInput?.click());

    fileInput?.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      if (!file) return;
      const sensorId = document.getElementById("suricata-sensor-input")?.value.trim() || "suricata-default";
      const summary = document.getElementById("suricata-upload-summary");
      if (summary) summary.textContent = `Uploading ${file.name}…`;
      try {
        const report = await root.api.uploadSuricataEve(file, sensorId);
        if (summary) {
          summary.textContent = `${report.source_file}: accepted=${report.accepted}, persisted=${report.persisted}, rejected=${report.rejected_lines}`;
        }
        root.toast(`Suricata upload complete (${report.persisted} persisted)`);
        await initSuricata();
      } catch (err) {
        if (summary) summary.textContent = `Upload failed: ${err.message}`;
        root.toast(`Suricata upload error: ${err.message}`);
      } finally {
        fileInput.value = "";
      }
    });

    document.getElementById("btn-suricata-stream-toggle")?.addEventListener("click", async () => {
      try {
        if (state.tailerActive) {
          await root.api.suricataStreamStop();
          root.toast("Suricata EVE tailer stopped");
        } else {
          await root.api.suricataStreamStart();
          root.toast("Suricata EVE tailer started");
        }
        await loadStreamStatus();
      } catch (err) {
        root.toast(`Tailer toggle error: ${err.message}`);
      }
    });

    document.getElementById("btn-suricata-replay")?.addEventListener("click", async () => {
      try {
        const res = await root.api.suricataStreamReplay(5, 2);
        root.toast(`Replayed ${res.injected_count ?? 0} synthetic EVE events`);
        await initSuricata();
      } catch (err) {
        root.toast(`Replay error: ${err.message}`);
      }
    });

    document.querySelectorAll("#suricata-type-filters .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll("#suricata-type-filters .chip").forEach((c) => c.classList.remove("is-active"));
        chip.classList.add("is-active");
        state.typeFilter = chip.dataset.evtype || "all";
        loadEvents();
      });
    });

    document.getElementById("btn-suricata-explain")?.addEventListener("click", async () => {
      if (!state.selectedEventId) return;
      const out = document.getElementById("suricata-explanation-out");
      if (out) out.textContent = "Generating advisory Suricata explanation…";
      try {
        const res = await root.api.explainSuricataEvent(state.selectedEventId);
        if (out) out.textContent = res.explanation || "No explanation generated.";
      } catch (err) {
        if (out) out.textContent = `Explain failed: ${err.message}`;
      }
    });
  }

  root.onView.suricata = initSuricata;
  document.addEventListener("DOMContentLoaded", bindEvents);
})(window.CG);
