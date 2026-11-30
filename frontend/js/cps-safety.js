/* CPS / OT Physical Safety & Guarded Actuation (Invariant I_5) View.
   Exposes v4 46-feature telemetry, Z3 invariants I_1..I_5, Two-Person Rule, and HMAC rollback tokens. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const { el, clear, tableEmpty } = root.dom;

  const V4_EXTRA_FEATURES = [
    ["transport_proto_code", "L3/L2", "Canonical protocol code (1=TCP, 2=UDP, 3=ICMP, 4=ARP/L2)"],
    ["dst_port_category", "L4", "Port tier bucket (2 = ICS/OT registered protocol port)"],
    ["src_unique_dst_ports_win", "Temporal", "Distinct destination ports contacted by source in window"],
    ["src_unique_dst_ips_win", "Temporal", "Distinct destination hosts contacted by source in window"],
    ["host_pair_flow_rate_win", "Temporal", "Rolling flow arrival rate between (src, dst) pair"],
    ["zero_payload_pkt_ratio", "Payload", "Ratio of zero-payload control/SYN/ACK frames"],
    ["pkt_len_cv", "Distribution", "Coefficient of variation of packet sizes across flow"],
    ["iat_periodicity_score", "Timing", "Inter-arrival time periodicity (polling vs bursty flood)"],
    ["is_ics_ot_port", "CPS / OT", "Flag = 1.0 if port in {102, 502, 1883, 4840, 8883, 20000, 44818, 47808}"],
    ["l2_mac_ip_changes_win", "L2 / ARP", "Observed MAC-to-IP binding changes in window (MITM/ARP spoof)"],
    ["ics_write_vs_read_ratio", "CPS / OT", "Write/coil/setpoint commands vs read/telemetry ratio"],
    ["ics_func_code_novelty", "CPS / OT", "Novel ICS function code indicator relative to baseline"],
    ["physical_residual_score", "Physics / I5", "Physical process state residual (sensor vs expected dynamics)"],
    ["actuation_safety_conflict", "Physics / I5", "Conflict index [0..1] indicating hazardous link severing risk"],
  ];

  function renderV4SchemaTable() {
    const tbody = document.getElementById("cps-v4-features-body");
    if (!tbody) return;
    clear(tbody);
    for (const [name, domain, desc] of V4_EXTRA_FEATURES) {
      const isI5 = domain.includes("I5") || name === "is_ics_ot_port";
      tbody.appendChild(el("tr", {}, [
        el("td", { class: `mono ${isI5 ? "text-warn" : "text-accent"}`, text: name }),
        el("td", { class: "mono", text: domain }),
        el("td", { class: "text-muted", text: desc }),
      ]));
    }
  }

  async function loadAlertsDropdown() {
    const select = document.getElementById("cps-alert-select");
    if (!select) return;
    try {
      const alerts = await root.api.alerts(null, 100);
      clear(select);
      if (!alerts || !alerts.length) {
        select.appendChild(el("option", { value: "", text: "No alerts persisted (upload flows or simulate)" }));
        return;
      }
      for (const a of alerts) {
        const label = `#${a.id} · ${a.type} (${a.severity}) · ${a.src_ip || a.source_file || "flow"}`;
        select.appendChild(el("option", { value: String(a.id), text: label }));
      }
      if (root.cpsSelectedAlertId) {
        select.value = String(root.cpsSelectedAlertId);
        root.cpsSelectedAlertId = null;
      }
    } catch {
      clear(select);
      select.appendChild(el("option", { value: "", text: "Unable to load alerts" }));
    }
  }

  async function inspectSmartLog() {
    const select = document.getElementById("cps-alert-select");
    const out = document.getElementById("cps-smartlog-json");
    const idLabel = document.getElementById("cps-smartlog-id");
    const alertId = select?.value;
    if (!alertId || !out) return;

    out.textContent = `Loading Smart Log for alert #${alertId}…`;
    try {
      const sl = await root.api.smartLog(alertId);
      if (idLabel) idLabel.textContent = `${sl.event_id} (${sl.feature_schema_version})`;
      out.textContent = JSON.stringify(sl, null, 2);

      // Auto-populate target IP / port / CPS parameters if present in Smart Log
      const targetEl = document.getElementById("cps-target-input");
      if (targetEl && !targetEl.value && sl.source?.src_ip) {
        targetEl.value = sl.source.src_ip;
      }
      const feMap = new Map((sl.detection?.feature_evidence || []).map((f) => [f.name, f.observed_value]));
      if (feMap.has("physical_residual_score") && feMap.get("physical_residual_score") !== null) {
        document.getElementById("cps-residual-input").value = String(feMap.get("physical_residual_score"));
      }
      if (feMap.has("actuation_safety_conflict") && feMap.get("actuation_safety_conflict") !== null) {
        document.getElementById("cps-conflict-input").value = String(feMap.get("actuation_safety_conflict"));
      }
      if (feMap.has("is_ics_ot_port") && Number(feMap.get("is_ics_ot_port")) >= 0.5) {
        document.getElementById("cps-is-ics-port").checked = true;
      }
    } catch (err) {
      out.textContent = `Smart Log lookup error: ${err.message}`;
    }
  }

  async function refreshActiveBlocks() {
    const tbody = document.getElementById("cps-blocks-body");
    const countTag = document.getElementById("cps-blocks-count");
    if (!tbody) return;
    try {
      const blocks = await root.api.activeBlocks();
      const items = Array.isArray(blocks) ? blocks : [];
      if (countTag) countTag.textContent = `${items.length} active`;
      if (!items.length) {
        tableEmpty(tbody, 5, "No active or simulated containment rules.");
        return;
      }
      clear(tbody);
      for (const b of items) {
        const token = b.rollback_token || "";
        const btn = el("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Rollback",
          onclick: async () => {
            try {
              const res = await root.api.rollbackAction(token);
              root.toast(res.success ? `Rolled back ${token}` : `Rollback failed for ${token}`);
              await refreshActiveBlocks();
            } catch (err) {
              root.toast(`Rollback error: ${err.message}`);
            }
          },
        });
        tbody.appendChild(el("tr", {}, [
          el("td", { class: "mono", text: b.simulated ? "simulation" : "enforced" }),
          el("td", { class: "mono text-warn", text: b.action || "—" }),
          el("td", { class: "mono", text: b.target || "—" }),
          el("td", { class: "mono", text: token || "—" }),
          el("td", {}, token ? [btn] : []),
        ]));
      }
    } catch (err) {
      tableEmpty(tbody, 5, `Error loading blocks: ${err.message}`);
    }
  }

  async function verifyAuditChain() {
    const tag = document.getElementById("cps-audit-chain-status");
    try {
      const res = await root.api.verifyAuditChain();
      if (tag) {
        tag.textContent = res.valid
          ? `audit chain: VALID (${res.checked_events ?? 0} events)`
          : `audit chain: INVALID`;
        tag.className = `tag mono ${res.valid ? "is-ok" : "is-danger"}`;
      }
    } catch (err) {
      if (tag) {
        tag.textContent = `audit check error`;
        tag.className = "tag mono is-warn";
      }
      root.toast(`Audit verification error: ${err.message}`);
    }
  }

  function bindEvents() {
    renderV4SchemaTable();

    document.getElementById("btn-cps-load-smartlog")?.addEventListener("click", inspectSmartLog);
    document.getElementById("btn-refresh-cps")?.addEventListener("click", refreshActiveBlocks);
    document.getElementById("btn-verify-audit-chain")?.addEventListener("click", verifyAuditChain);

    document.getElementById("cps-exec-mode")?.addEventListener("change", (e) => {
      const tag = document.getElementById("cps-mode-tag");
      if (tag) tag.textContent = `mode: ${e.target.value}`;
    });

    document.getElementById("cps-actuate-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const alertId = document.getElementById("cps-alert-select")?.value;
      const out = document.getElementById("cps-actuate-output");
      if (!alertId) {
        if (out) out.textContent = "Select a valid Alert ID first.";
        return;
      }
      const action = document.getElementById("cps-action-select").value;
      const target = document.getElementById("cps-target-input").value.trim();
      const mode = document.getElementById("cps-exec-mode").value;
      const approverId = document.getElementById("cps-approver-id").value.trim() || null;
      const assetRole = document.getElementById("cps-asset-role").value;
      const portRaw = document.getElementById("cps-port-input").value.trim();
      const residual = Number(document.getElementById("cps-residual-input").value || 0);
      const conflict = Number(document.getElementById("cps-conflict-input").value || 0);
      const isIcs = document.getElementById("cps-is-ics-port").checked;
      const interlock = document.getElementById("cps-interlock").checked;
      const fallback = document.getElementById("cps-fallback-verified").checked;

      const params = {
        physical_residual_score: residual,
        actuation_safety_conflict: conflict,
        is_ics_ot_port: isIcs,
        is_cps_asset: Boolean(assetRole || isIcs),
        emergency_interlock_active: interlock,
        safe_fallback_verified: fallback,
        two_person_approved: Boolean(approverId),
      };
      if (assetRole) params.asset_role = assetRole;
      if (portRaw) params.port = Number(portRaw);

      if (out) out.textContent = "Evaluating formal Z3 invariants (I1..I5) and executing…";
      try {
        const res = await root.api.actuateAlert(alertId, {
          action,
          target,
          mode,
          approver_id: approverId,
          params,
        });
        if (out) out.textContent = JSON.stringify(res, null, 2);
        await refreshActiveBlocks();
      } catch (err) {
        if (out) out.textContent = `Rejected: ${err.message}`;
      }
    });
  }

  root.onView["cps-safety"] = async () => {
    await Promise.all([loadAlertsDropdown(), refreshActiveBlocks()]);
    if (document.getElementById("cps-alert-select")?.value) {
      await inspectSmartLog();
    }
  };
  document.addEventListener("DOMContentLoaded", bindEvents);
})(window.CG);
