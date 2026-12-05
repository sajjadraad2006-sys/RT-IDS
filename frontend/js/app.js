/* CyberGuard Console Shell — view routing, topbar operational status, auth badge, Lucide icons. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const VIEWS = [
    "overview",
    "cps-safety",
    "plc-lab",
    "operations",
    "suricata",
    "ingest",
    "simulator",
    "mitre",
    "chat",
    "review",
    "settings",
  ];

  root.onView = root.onView || {};
  root.onLeave = root.onLeave || {};

  let currentView = null;

  function route(view) {
    if (!VIEWS.includes(view)) view = "overview";
    if (currentView && currentView !== view) {
      root.onLeave[currentView]?.();
    }
    currentView = view;

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.view === view);
    });
    document.querySelectorAll(".view").forEach((section) => {
      section.classList.toggle("is-active", section.id === `view-${view}`);
    });
    if (location.hash !== `#${view}`) {
      history.replaceState(null, "", `#${view}`);
    }
    document.getElementById("sidebar")?.classList.remove("is-open");
    root.onView[view]?.();
  }

  function updateAuthChip() {
    const nameEl = document.getElementById("sidebar-user-name");
    const roleEl = document.getElementById("sidebar-user-role");
    const badgeEl = document.getElementById("settings-auth-badge");
    let user = null;
    try {
      const raw = sessionStorage.getItem("cg-auth-user");
      if (raw) user = JSON.parse(raw);
    } catch { user = null; }

    if (user && user.username) {
      if (nameEl) nameEl.textContent = user.username;
      if (roleEl) roleEl.textContent = user.role || "authenticated";
      if (badgeEl) {
        badgeEl.textContent = `${user.username} (${user.role})`;
        badgeEl.className = "tag mono is-ok";
      }
    } else if (sessionStorage.getItem("cg-api-token")) {
      if (nameEl) nameEl.textContent = "API Token";
      if (roleEl) roleEl.textContent = "admin-token";
      if (badgeEl) {
        badgeEl.textContent = "X-CyberGuard-Token active";
        badgeEl.className = "tag mono is-ok";
      }
    } else {
      if (nameEl) nameEl.textContent = "Local Session";
      if (roleEl) roleEl.textContent = "unauthenticated";
      if (badgeEl) {
        badgeEl.textContent = "not signed in";
        badgeEl.className = "tag mono";
      }
    }
  }

  async function refreshOperationalStatus() {
    const banner = document.getElementById("operational-banner");
    const modeLabel = document.getElementById("op-mode-label");
    const bundleLabel = document.getElementById("op-bundle-label");
    const schemaLabel = document.getElementById("op-schema-label");
    const defenseLabel = document.getElementById("op-defense-label");
    const pipeDot = document.getElementById("sidebar-pipeline-dot");
    const pipeText = document.getElementById("sidebar-pipeline-status");
    const llmDot = document.getElementById("sidebar-llm-dot");
    const llmText = document.getElementById("sidebar-llm-status");

    try {
      const health = await root.api.pipelineHealth();
      root.healthCache = health;
      if (modeLabel) {
        modeLabel.textContent = health.production_approved
          ? "production_approved"
          : (health.operational_mode || "evaluation_only");
      }
      if (banner) {
        banner.className = "op-pill " + (
          health.production_approved
            ? "op-prod"
            : health.operational_mode === "demo"
              ? "op-demo"
              : "op-eval"
        );
      }
      if (bundleLabel) {
        const rawPath = String(health.active_bundle || "none");
        const shortName = rawPath.split(/[\\/]/).pop() || "none";
        bundleLabel.textContent = `bundle: ${shortName}`;
      }
      if (schemaLabel) {
        const sv = String(health.feature_schema_version || "v1");
        const fc = health.feature_count ? `${health.feature_count}f` : (sv.includes("v4") ? "46f" : "32f");
        schemaLabel.textContent = `schema: ${sv.includes("v4") ? "v4" : "v1"} (${fc})`;
      }
      if (defenseLabel) {
        defenseLabel.textContent = `defense: ${health.active_defense_status || "simulation_only"}`;
      }
      if (pipeDot) pipeDot.className = `status-dot ${health.ready ? "is-ok" : "is-warn"}`;
      if (pipeText) pipeText.textContent = health.ready ? (health.production_approved ? "approved" : "eval-ready") : "unavailable";
    } catch {
      if (pipeDot) pipeDot.className = "status-dot is-danger";
      if (pipeText) pipeText.textContent = "offline";
    }

    try {
      const prov = await root.api.providerHealth();
      if (llmDot) llmDot.className = `status-dot ${prov.ok ? "is-ok" : "is-warn"}`;
      if (llmText) llmText.textContent = prov.ok ? `${prov.provider || "local"} ready` : "degraded/offline";
    } catch {
      if (llmDot) llmDot.className = "status-dot is-warn";
      if (llmText) llmText.textContent = "offline";
    }
  }

  function hydrateIcons() {
    if (window.lucide && typeof window.lucide.createIcons === "function") {
      window.lucide.createIcons();
    }
  }

  function bindShellEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => route(btn.dataset.view));
    });
    document.getElementById("sidebar-toggle")?.addEventListener("click", () => {
      document.getElementById("sidebar")?.classList.add("is-open");
    });
    document.getElementById("sidebar-close")?.addEventListener("click", () => {
      document.getElementById("sidebar")?.classList.remove("is-open");
    });
    document.getElementById("sidebar-auth-btn")?.addEventListener("click", () => route("settings"));
    document.getElementById("btn-global-refresh")?.addEventListener("click", () => {
      refreshOperationalStatus();
      if (currentView) root.onView[currentView]?.();
      root.toast("Refreshed active console telemetry");
    });
    window.addEventListener("hashchange", () => route(location.hash.slice(1)));
  }

  async function boot() {
    hydrateIcons();
    bindShellEvents();
    updateAuthChip();
    await root.api.init();
    await refreshOperationalStatus();
    const initial = location.hash ? location.hash.slice(1) : "overview";
    route(initial);
  }

  root.navigate = route;
  root.updateAuthChip = updateAuthChip;
  root.refreshOperationalStatus = refreshOperationalStatus;

  document.addEventListener("DOMContentLoaded", boot);
})(window.CG);
