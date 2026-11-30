/* MITRE ATT&CK / D3FEND Explorer & Bounded AI Security Analyst Chat. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  const { el, clear, tableEmpty, renderMarkdownSafe } = root.dom;
  let activeTactic = "";
  let chatSessionId = `cg-sess-${Date.now().toString(36)}`;

  /* ── 1. MITRE ATT&CK & D3FEND Explorer ── */
  async function loadTacticsAndStatus() {
    const chips = document.getElementById("mitre-tactic-chips");
    const d3Tag = document.getElementById("mitre-d3fend-status");
    try {
      const [tactics, d3] = await Promise.all([
        root.api.mitreTactics(),
        root.api.d3fendStatus().catch(() => ({ available: false })),
      ]);
      if (d3Tag) {
        d3Tag.textContent = d3?.available ? `D3FEND: ${d3.active_version || "indexed"}` : "D3FEND: offline";
        d3Tag.className = `tag mono ${d3?.available ? "is-ok" : "is-warn"}`;
      }
      if (chips) {
        clear(chips);
        const makeChip = (label, val) => el("button", {
          class: `chip ${activeTactic === val ? "is-active" : ""}`,
          type: "button",
          text: label,
          onclick: () => {
            activeTactic = val;
            loadTacticsAndStatus();
            loadTechniques();
          },
        });
        chips.appendChild(makeChip("All Tactics", ""));
        for (const t of tactics || []) {
          chips.appendChild(makeChip(t, t));
        }
      }
    } catch { /* ignore */ }
  }

  async function loadTechniques() {
    const tbody = document.getElementById("mitre-table-body");
    const countTag = document.getElementById("mitre-count-tag");
    const query = document.getElementById("mitre-search")?.value.trim() || "";
    if (!tbody) return;
    tableEmpty(tbody, 4, "Querying ATT&CK techniques…");
    try {
      const rows = await root.api.mitreTechniques(activeTactic, query);
      if (countTag) countTag.textContent = `${rows.length} techniques`;
      if (!rows.length) {
        tableEmpty(tbody, 4, "No ATT&CK techniques matched. Sync TAXII or clear filter.");
        return;
      }
      clear(tbody);
      for (const r of rows) {
        const tacticsStr = Array.isArray(r.tactics) ? r.tactics.join(", ") : "";
        const badge = r.candidate_mapping
          ? el("span", { class: "tag mono is-warn", text: `candidate (${r.candidate_mapping_count || 1})` })
          : el("span", { class: "text-muted mono", text: "—" });
        tbody.appendChild(el("tr", { onclick: () => openTechnique(r.id) }, [
          el("td", { class: "mono text-accent", text: r.id }),
          el("td", { text: r.name }),
          el("td", { class: "mono text-muted", text: tacticsStr }),
          el("td", {}, [badge]),
        ]));
      }
    } catch (err) {
      tableEmpty(tbody, 4, `Error loading techniques: ${err.message}`);
    }
  }

  async function openTechnique(tid) {
    const detail = document.getElementById("mitre-detail-body");
    if (!detail) return;
    clear(detail);
    detail.appendChild(el("p", { class: "text-muted", text: `Loading ${tid}…` }));
    try {
      const t = await root.api.mitreTechnique(tid);
      clear(detail);
      detail.appendChild(el("h3", { class: "mono text-accent", text: `${t.id} — ${t.name}` }));
      detail.appendChild(el("p", { text: t.description || "No description available." }));
      detail.appendChild(el("div", { class: "kv-grid" }, [
        el("div", {}, [el("span", { class: "kv-k", text: "Tactics" }), el("span", { class: "kv-v mono", text: (t.tactics || []).join(", ") || "—" })]),
        el("div", {}, [el("span", { class: "kv-k", text: "Mapping Semantics" }), el("span", { class: "kv-v mono", text: t.mapping_semantics || "candidate hypothesis" })]),
      ]));

      const d3Section = el("div", { class: "detail-section" }, [el("h3", { text: "Candidate D3FEND Defenses" })]);
      const candidates = t.d3fend?.candidates || [];
      if (candidates.length) {
        const ul = el("ul");
        for (const c of candidates) {
          ul.appendChild(el("li", { class: "mono", text: `${c.d3fend_id || c.id || "D3"} · ${c.name || c.label || ""} (${c.relation || "mitigates"})` }));
        }
        d3Section.appendChild(ul);
      } else {
        d3Section.appendChild(el("p", { class: "text-muted", text: t.d3fend?.operational_limitation || "No D3FEND candidate relationships indexed." }));
      }
      detail.appendChild(d3Section);
    } catch (err) {
      clear(detail);
      detail.appendChild(el("p", { class: "text-danger", text: `Failed to load ${tid}: ${err.message}` }));
    }
  }

  /* ── 2. AI Security Analyst Chat ── */
  function appendChatMessage(role, content) {
    const log = document.getElementById("chat-messages");
    if (!log) return;
    const msg = el("div", { class: `chat-msg ${role}` }, [
      el("div", { class: "chat-msg-role", text: role === "user" ? "Operator" : "CyberGuard Analyst" }),
    ]);
    const body = el("div", { class: "chat-msg-body" });
    if (role === "assistant") {
      renderMarkdownSafe(body, content);
    } else {
      body.appendChild(el("p", { text: content }));
    }
    msg.appendChild(body);
    log.appendChild(msg);
    log.scrollTop = log.scrollHeight;
  }

  async function sendChatMessage(text) {
    const clean = String(text || "").trim();
    if (!clean) return;
    appendChatMessage("user", clean);
    const sendBtn = document.getElementById("btn-chat-send");
    if (sendBtn) sendBtn.disabled = true;
    try {
      const res = await root.api.chat(chatSessionId, clean);
      appendChatMessage("assistant", res.answer || "(no response)");
    } catch (err) {
      appendChatMessage("assistant", `Provider unavailable (${err.message}).`);
    } finally {
      if (sendBtn) sendBtn.disabled = false;
    }
  }

  function bindEvents() {
    let searchTimer = 0;
    document.getElementById("mitre-search")?.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadTechniques, 220);
    });

    document.getElementById("btn-mitre-sync")?.addEventListener("click", async () => {
      root.toast("Syncing Enterprise ATT&CK TAXII bundle…");
      try {
        const res = await root.api.mitreSync();
        root.toast(`MITRE sync: ${res.status || "done"} (${res.indexed ?? 0} indexed)`);
        await loadTechniques();
      } catch (err) {
        root.toast(`MITRE sync failed: ${err.message}`);
      }
    });

    document.getElementById("chat-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("chat-input");
      if (!input) return;
      const val = input.value;
      input.value = "";
      await sendChatMessage(val);
    });

    document.querySelectorAll(".chat-prompts .chip").forEach((chip) => {
      chip.addEventListener("click", () => sendChatMessage(chip.dataset.prompt || chip.textContent));
    });

    document.getElementById("btn-chat-new-session")?.addEventListener("click", () => {
      chatSessionId = `cg-sess-${Date.now().toString(36)}`;
      const log = document.getElementById("chat-messages");
      if (log) clear(log);
      appendChatMessage("assistant", "Started a clean bounded session. Ask about unknown anomaly handling, MITRE mappings, or CPS Z3 safety checks.");
    });
  }

  root.onView.mitre = () => {
    loadTacticsAndStatus();
    loadTechniques();
  };
  root.onView.chat = async () => {
    const log = document.getElementById("chat-messages");
    if (log && !log.children.length) {
      try {
        const hist = await root.api.chatHistory(chatSessionId);
        if (Array.isArray(hist) && hist.length) {
          hist.forEach((m) => appendChatMessage(m.role, m.content));
          return;
        }
      } catch { /* ignore */ }
      appendChatMessage("assistant", "Session ready. Responses are grounded in local ATT&CK RAG and current operational state.");
    }
  };

  document.addEventListener("DOMContentLoaded", bindEvents);
})(window.CG);
