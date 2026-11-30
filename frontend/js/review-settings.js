/* Analyst Review Queue & System / Hardware / RBAC Settings Views. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const { el, clear, tableEmpty, sevBadge } = root.dom;
  let selectedCaseId = null;

  /* ── 1. Analyst Review Queue ── */
  async function loadReviewQueue() {
    const tbody = document.getElementById("review-queue-body");
    const countTag = document.getElementById("review-count-tag");
    const navCounter = document.getElementById("nav-review-count");
    if (!tbody) return;

    try {
      const items = await root.api.decisionQueue(200);
      const list = Array.isArray(items) ? items : [];
      if (countTag) countTag.textContent = `${list.length} cases`;
      if (navCounter) navCounter.textContent = String(list.length);

      if (!list.length) {
        tableEmpty(tbody, 4, "No ambiguous or unknown cases awaiting review.");
        return;
      }
      clear(tbody);
      for (const item of list) {
        const tr = el("tr", {
          class: item.alert_id === selectedCaseId ? "is-selected" : "",
          onclick: () => openReviewCase(item.alert_id),
        });
        const statusStr = item.reviewed_at ? "reviewed" : (item.decided ? "decision ready" : "pending");
        tr.appendChild(el("td", { class: "mono tabular text-muted", text: root.util.fmtTime(item.created_at) }));
        tr.appendChild(el("td", {}, [sevBadge(item.severity)]));
        tr.appendChild(el("td", {}, [
          el("strong", { text: item.type || "unknown" }),
          el("div", { class: "text-muted", text: item.review_reason || "" }),
        ]));
        tr.appendChild(el("td", { class: `mono ${item.reviewed_at ? "text-ok" : "text-warn"}`, text: statusStr }));
        tbody.appendChild(tr);
      }
    } catch (err) {
      tableEmpty(tbody, 4, `Queue error: ${err.message}`);
    }
  }

  async function openReviewCase(alertId) {
    selectedCaseId = alertId;
    const body = document.getElementById("review-detail-body");
    const idLabel = document.getElementById("review-case-id");
    if (!body) return;
    if (idLabel) idLabel.textContent = `Alert #${alertId}`;
    clear(body);
    body.appendChild(el("p", { class: "text-muted", text: `Loading Smart Log case #${alertId}…` }));

    try {
      let data = await root.api.decisionCase(alertId).catch(() => null);
      if (!data) {
        const evaluated = await root.api.evaluateDecision(alertId);
        data = { smart_log: evaluated.smart_log, decision: evaluated.decision, feedback: {}, audit: [] };
      }
      const sl = data.smart_log;
      const dec = data.decision;
      clear(body);

      body.appendChild(el("div", { class: "kv-grid" }, [
        el("div", {}, [el("span", { class: "kv-k", text: "Event / Schema" }), el("span", { class: "kv-v mono", text: `${sl.event_id} · ${sl.schema_version}` })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Detection / Stage" }), el("span", { class: "kv-v mono", text: `${sl.detection?.type} · ${sl.detection?.stage}` })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Operational Mode" }), el("span", { class: "kv-v mono", text: sl.operational_mode })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Fingerprint" }), el("span", { class: "kv-v mono", text: String(sl.evidence_fingerprint || "").slice(0, 24) + "…" })]),
      ]));

      const actionRow = el("div", { class: "field-actions mt-sm" }, [
        el("button", {
          class: "btn btn-primary",
          type: "button",
          text: dec ? "Re-evaluate Decision" : "Evaluate Decision",
          onclick: async () => {
            await root.api.evaluateDecision(alertId, { refresh: true });
            await openReviewCase(alertId);
          },
        }),
        el("button", {
          class: "btn",
          type: "button",
          text: "Dry-Run Simulate Response",
          onclick: async () => {
            try {
              const sim = await root.api.simulateResponse(alertId, {
                action: "escalate",
                asset_ref: "localhost-lab",
                ttl_seconds: 300,
                approvals: 0,
                idempotency_key: `ui-${alertId}-${Date.now()}`,
              });
              root.toast(`Dry-run simulated: ${sim.status} (executed=${sim.executed})`);
            } catch (err) {
              root.toast(`Simulation note: ${err.message}`);
            }
          },
        }),
      ]);
      body.appendChild(actionRow);

      if (dec) {
        body.appendChild(el("div", { class: "detail-section" }, [
          el("h3", { text: "Guarded Decision" }),
          el("pre", { class: "code-panel mono", text: JSON.stringify(dec, null, 2) }),
        ]));
      }

      const verdictSel = el("select", { id: "rev-verdict", class: "input mono" }, [
        el("option", { value: "malicious", text: "malicious" }),
        el("option", { value: "suspicious", text: "suspicious" }),
        el("option", { value: "benign", text: "benign" }),
        el("option", { value: "needs_human", text: "needs_human" }),
      ]);
      if (data.feedback?.verdict) verdictSel.value = data.feedback.verdict;
      const notesArea = el("textarea", { id: "rev-notes", class: "input", rows: "3", maxlength: "2000" });
      if (data.feedback?.notes) notesArea.value = data.feedback.notes;

      const form = el("form", {
        class: "detail-section stack",
        onsubmit: async (e) => {
          e.preventDefault();
          try {
            const res = await root.api.feedbackDecision(alertId, verdictSel.value, notesArea.value);
            root.toast(`Feedback recorded by ${res.reviewed_by}`);
            await loadReviewQueue();
            await openReviewCase(alertId);
          } catch (err) {
            root.toast(`Feedback failed: ${err.message}`);
          }
        },
      }, [
        el("h3", { text: "Analyst Feedback (never auto-retrains active model)" }),
        verdictSel,
        notesArea,
        el("button", { class: "btn btn-primary", type: "submit", text: "Record Analyst Verdict" }),
      ]);
      body.appendChild(form);
    } catch (err) {
      clear(body);
      body.appendChild(el("p", { class: "text-danger", text: `Case load error: ${err.message}` }));
    }
  }

  /* ── 2. System, Hardware Telemetry & RBAC Settings ── */
  async function loadSettingsAndTelemetry() {
    if (root.api.mode !== "live") return;
    try {
      const cfg = await root.api.getSettings();
      const setVal = (id, v) => { const n = document.getElementById(id); if (n && v !== undefined && v !== null) n.value = String(v); };
      setVal("set-llm-provider", cfg.llm_provider);
      setVal("set-local-model", cfg.local_model);
      setVal("set-llama-url", cfg.llama_url);
      setVal("set-api-url", cfg.api_base_url);
      setVal("set-api-model", cfg.api_model);
      setVal("set-defense-mode", cfg.active_defense_mode || "simulation");
      setVal("set-allowlist", cfg.allowlist_ips || "");
      const chk = document.getElementById("set-defense-enabled");
      if (chk) chk.checked = Boolean(cfg.active_defense_enabled);
    } catch { /* ignore */ }

    await refreshTelemetry();
    await loadAdminUsersIfAuthorized();
  }

  async function refreshTelemetry() {
    if (root.api.mode !== "live") return;
    try {
      const [tel, prov] = await Promise.all([
        root.api.systemTelemetry(),
        root.api.providerHealth().catch(() => ({ ok: false })),
      ]);
      const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
      const ram = tel.ram;
      setTxt("tel-ram", ram ? `${ram.used_gb} / ${ram.total_gb} GB (${ram.percent}%)` : "—");
      const gpu = tel.gpu;
      setTxt("tel-gpu", gpu?.available ? `${gpu.name}` : "CPU / No NVIDIA GPU probed");
      setTxt("tel-vram", gpu?.available ? `${gpu.used_mb} / ${gpu.total_mb} MB (${gpu.percent}%)` : "—");
      setTxt("tel-model", tel.inference?.model || tel.configured_model || "—");

      const provTag = document.getElementById("telemetry-provider-tag");
      const provBadge = document.getElementById("settings-provider-health");
      const ok = Boolean(prov?.ok);
      if (provTag) {
        provTag.textContent = ok ? `${prov.provider || "llm"} reachable` : "LLM unreachable";
        provTag.className = `tag mono ${ok ? "is-ok" : "is-warn"}`;
      }
      if (provBadge) {
        provBadge.textContent = ok ? "healthy" : (prov?.status || "degraded");
        provBadge.className = `tag mono ${ok ? "is-ok" : "is-warn"}`;
      }
      root.charts?.renderTelemetryChart(tel);
    } catch { /* ignore */ }
  }

  async function loadAdminUsersIfAuthorized() {
    const panel = document.getElementById("admin-users-panel");
    const tbody = document.getElementById("admin-users-body");
    if (!panel || !tbody) return;
    try {
      const users = await root.api.listUsers();
      panel.hidden = false;
      clear(tbody);
      for (const u of users || []) {
        tbody.appendChild(el("tr", {}, [
          el("td", { class: "mono", text: u.username }),
          el("td", { class: "mono text-accent", text: u.role }),
          el("td", { text: u.full_name || "—" }),
        ]));
      }
    } catch {
      panel.hidden = true;
    }
  }

  function bindEvents() {
    document.getElementById("btn-review-refresh")?.addEventListener("click", loadReviewQueue);
    document.getElementById("btn-review-export")?.addEventListener("click", () => {
      if (root.api.mode === "live") window.open("/api/decision/export-reviewed", "_blank", "noopener");
    });

    document.getElementById("btn-refresh-telemetry")?.addEventListener("click", refreshTelemetry);
    document.getElementById("btn-test-provider")?.addEventListener("click", async () => {
      await refreshTelemetry();
      root.refreshOperationalStatus?.();
      root.toast("Probed LLM provider health");
    });

    document.getElementById("auth-login-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const username = document.getElementById("auth-username")?.value.trim();
      const password = document.getElementById("auth-password")?.value || "";
      if (!username || !password) {
        root.toast("Enter username and password");
        return;
      }
      try {
        const res = await root.api.login(username, password);
        root.updateAuthChip?.();
        root.toast(`Signed in as ${res.username} (${res.role})`);
        await loadAdminUsersIfAuthorized();
      } catch (err) {
        root.toast(`Sign in failed: ${err.message}`);
      }
    });

    document.getElementById("btn-auth-save-token")?.addEventListener("click", () => {
      const tok = document.getElementById("auth-api-token")?.value.trim();
      if (tok) {
        sessionStorage.setItem("cg-api-token", tok);
        root.toast("Applied X-CyberGuard-Token for session");
      } else {
        sessionStorage.removeItem("cg-api-token");
        root.toast("Cleared X-CyberGuard-Token");
      }
      root.updateAuthChip?.();
      loadAdminUsersIfAuthorized();
    });

    document.getElementById("btn-auth-logout")?.addEventListener("click", () => {
      root.api.logout();
      sessionStorage.removeItem("cg-api-token");
      root.updateAuthChip?.();
      const panel = document.getElementById("admin-users-panel");
      if (panel) panel.hidden = true;
      root.toast("Signed out");
    });

    document.getElementById("settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        llm_provider: document.getElementById("set-llm-provider").value,
        local_model: document.getElementById("set-local-model").value,
        llama_url: document.getElementById("set-llama-url").value.trim(),
        api_base_url: document.getElementById("set-api-url").value.trim(),
        api_model: document.getElementById("set-api-model").value.trim(),
        active_defense_enabled: Boolean(document.getElementById("set-defense-enabled").checked),
        active_defense_mode: document.getElementById("set-defense-mode").value,
        allowlist_ips: document.getElementById("set-allowlist").value.trim(),
      };
      const apiKey = document.getElementById("set-api-key")?.value;
      if (apiKey) payload.api_key = apiKey;

      try {
        await root.api.updateSettings(payload);
        document.getElementById("set-api-key").value = "";
        root.toast("Configuration saved");
        await refreshTelemetry();
        root.refreshOperationalStatus?.();
      } catch (err) {
        root.toast(`Save failed: ${err.message}`);
      }
    });
  }

  root.onView.review = loadReviewQueue;
  root.onView.settings = loadSettingsAndTelemetry;
  document.addEventListener("DOMContentLoaded", bindEvents);
})(window.CG);
