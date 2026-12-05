/* CyberGuard Live PLC Lab Console — Model ON vs Model OFF comparison */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  function getPlcIp() {
    return ($("lab-plc-ip")?.value || "192.168.10.20").trim();
  }

  function getPlant() {
    return ($("lab-plant-select")?.value || "pickplace").trim();
  }

  function isDefenseOn() {
    return Boolean($("lab-defense-toggle")?.checked);
  }

  function updateDefenseBadge() {
    const on = isDefenseOn();
    const badge = $("lab-defense-badge");
    if (!badge) return;
    badge.textContent = on
      ? "DEFENSE ON: CyberGuard 12-Class + Z3 Gate"
      : "DEFENSE OFF: Unprotected PLC (No IDS)";
    badge.className = on ? "tag mono text-ok" : "tag mono text-danger";
  }

  async function refreshStatus() {
    const ip = getPlcIp();
    const plant = getPlant();
    try {
      const data = await window.CG.api.tryFetch(`/api/plc-lab/status?plc_ip=${encodeURIComponent(ip)}&plant=${encodeURIComponent(plant)}`, {}, 3500);
      const stEl = $("lab-plc-conn");
      if (stEl) {
        stEl.textContent = data.online ? `ONLINE (${ip})` : `REPLAY / OFFLINE (${ip})`;
        stEl.className = data.online ? "metric-value mono tabular text-ok" : "metric-value mono tabular text-warn";
      }
      if (data.state) {
        $("lab-plc-step").textContent = String(data.state.step);
        $("lab-plc-count").textContent = String(data.state.part_count);
        $("lab-plc-wait").textContent = String(data.state.min_wait_ms);
        const conf = $("lab-plc-conflict");
        conf.textContent = data.state.safety_conflict > 0 ? `CONFLICT (${data.state.safety_conflict})` : "SAFE (0)";
        conf.className = data.state.safety_conflict > 0 ? "metric-value mono tabular text-danger" : "metric-value mono tabular text-ok";
      }
    } catch (err) {
      if ($("lab-plc-conn")) $("lab-plc-conn").textContent = "API ERROR";
    }
  }

  async function runScenario(scenario) {
    const ip = getPlcIp();
    const plant = getPlant();
    const defOn = isDefenseOn();
    const body = $("lab-results-body");
    const statusTag = $("lab-run-status");
    if (statusTag) statusTag.textContent = `Running ${scenario} on ${plant} (${defOn ? "Model ON" : "Model OFF"})...`;

    try {
      const res = await window.CG.api.tryFetch(
        "/api/plc-lab/run-scenario",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scenario, defense_enabled: defOn, plc_ip: ip, plant }),
        },
        10000
      );
      if (body) {
        const tr = document.createElement("tr");
        const modeHtml = res.defense_enabled
          ? '<span class="tag mono text-ok">MODEL ON</span>'
          : '<span class="tag mono text-danger">MODEL OFF</span>';
        const verdictClass = res.detected ? "text-danger" : (res.defense_enabled ? "text-ok" : "text-warn");
        const confTxt = res.confidence ? `${(res.confidence * 100).toFixed(1)}%` : "—";
        const effectTxt = res.plc_effect?.blocked_inline
          ? "Blocked Inline (PLC Safe)"
          : (res.plc_effect?.executed_on_live_plc
            ? `Live PLC (${res.plc_effect.auto_restored ? "Auto-Restored" : "Impacted"})`
            : "Replay Flow");
        const verdictTxt = (res.defense_enabled && res.detected && res.predicted_class === "Benign")
          ? `Anomaly Blocked (${res.route})`
          : res.predicted_class;
        const mitreTxt = (res.defense_enabled && res.detected && res.mitre === "None")
          ? "Physical Twin / OOD"
          : res.mitre;
        tr.innerHTML = `
          <td class="mono">${new Date().toLocaleTimeString()}</td>
          <td>${modeHtml}</td>
          <td class="mono">${res.scenario}</td>
          <td class="mono ${verdictClass}">${verdictTxt}</td>
          <td class="mono tabular">${confTxt}</td>
          <td class="mono">${res.z3_gate}</td>
          <td class="mono">${mitreTxt}</td>
          <td class="mono tabular">${res.latency_ms} ms</td>
          <td class="mono">${effectTxt}</td>
        `;
        body.prepend(tr);
      }
      if (statusTag) statusTag.textContent = `Done: ${res.predicted_class} (${res.latency_ms} ms)`;
      await refreshStatus();
    } catch (err) {
      if (statusTag) statusTag.textContent = `Error: ${err.message}`;
    }
  }

  async function restorePlc() {
    const ip = getPlcIp();
    const plant = getPlant();
    try {
      const res = await window.CG.api.tryFetch(`/api/plc-lab/restore?plc_ip=${encodeURIComponent(ip)}&plant=${encodeURIComponent(plant)}`, { method: "POST" }, 4000);
      if ($("lab-run-status")) {
        $("lab-run-status").textContent = res.ok ? `PLC Restored (Step=${res.step}, MinWait=${res.min_wait_ms}ms)` : `Restore failed: ${res.error}`;
      }
      await refreshStatus();
    } catch (err) {
      if ($("lab-run-status")) $("lab-run-status").textContent = `Error: ${err.message}`;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const toggle = $("lab-defense-toggle");
    if (toggle) {
      toggle.addEventListener("change", updateDefenseBadge);
      updateDefenseBadge();
    }
    $("lab-plant-select")?.addEventListener("change", () => {
      const ipInput = $("lab-plc-ip");
      if (ipInput) ipInput.value = getPlant() === "levelcontrol" ? "192.168.10.1" : "192.168.10.20";
      refreshStatus();
    });
    $("btn-lab-refresh")?.addEventListener("click", refreshStatus);
    $("btn-lab-restore")?.addEventListener("click", restorePlc);
    document.querySelectorAll("[data-lab-scenario]").forEach((btn) => {
      btn.addEventListener("click", () => runScenario(btn.getAttribute("data-lab-scenario")));
    });
    window.CG = window.CG || {};
    window.CG.onView = window.CG.onView || {};
    window.CG.onView["plc-lab"] = refreshStatus;
    $("nav-plc-lab")?.addEventListener("click", refreshStatus);
  });
})();
