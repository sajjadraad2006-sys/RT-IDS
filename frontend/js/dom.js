/* Safe DOM builders, formatting utilities, modal & toast helpers.
   Zero innerHTML or eval anywhere in this console. */
window.CG = window.CG || {};

(function (root) {
  "use strict";

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    if (typeof attrs === "string") {
      if (attrs) node.className = attrs;
    } else if (attrs && typeof attrs === "object") {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k === "dataset" && typeof v === "object") {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
          }
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function clear(node) {
    if (!node) return null;
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  function tableEmpty(tbody, colspan, message) {
    clear(tbody);
    const td = el("td", { colspan: String(colspan), class: "text-muted", text: message });
    tbody.appendChild(el("tr", {}, [td]));
  }

  function sevBadge(sev) {
    const s = String(sev || "info").toLowerCase();
    const safe = ["critical", "high", "medium", "low", "none", "info"].includes(s) ? s : "info";
    return el("span", { class: `sev-pill sev-${safe}`, text: safe });
  }

  function appendInlineMarkdown(parent, line) {
    // Parse **bold** and `code` safely via textContent nodes
    const pattern = /(`[^`\n]+`|\*\*[^*\n]+\*\*)/g;
    let last = 0;
    let match;
    while ((match = pattern.exec(line)) !== null) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(line.slice(last, match.index)));
      }
      const token = match[0];
      if (token.startsWith("`")) {
        parent.appendChild(el("code", { text: token.slice(1, -1) }));
      } else {
        parent.appendChild(el("strong", { text: token.slice(2, -2) }));
      }
      last = pattern.lastIndex;
    }
    if (last < line.length) {
      parent.appendChild(document.createTextNode(line.slice(last)));
    }
  }

  function renderMarkdownSafe(container, text) {
    clear(container);
    const lines = String(text || "").split(/\r?\n/);
    let inFence = false;
    let fenceBuf = [];
    let listEl = null;

    const flushList = () => {
      if (listEl) {
        container.appendChild(listEl);
        listEl = null;
      }
    };

    for (const rawLine of lines) {
      if (rawLine.trim().startsWith("```")) {
        flushList();
        if (inFence) {
          container.appendChild(el("pre", {}, [el("code", { text: fenceBuf.join("\n") })]));
          fenceBuf = [];
          inFence = false;
        } else {
          inFence = true;
        }
        continue;
      }
      if (inFence) {
        fenceBuf.push(rawLine);
        continue;
      }
      const trimmed = rawLine.trim();
      if (!trimmed) {
        flushList();
        continue;
      }
      if (trimmed.startsWith("#### ") || trimmed.startsWith("### ")) {
        flushList();
        const headingText = trimmed.replace(/^#{3,4}\s+/, "");
        container.appendChild(el("h4", { text: headingText }));
        continue;
      }
      if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
        if (!listEl || listEl.tagName !== "UL") {
          flushList();
          listEl = el("ul");
        }
        const li = el("li");
        appendInlineMarkdown(li, trimmed.slice(2));
        listEl.appendChild(li);
        continue;
      }
      flushList();
      const p = el("p");
      appendInlineMarkdown(p, trimmed);
      container.appendChild(p);
    }
    if (inFence && fenceBuf.length) {
      container.appendChild(el("pre", {}, [el("code", { text: fenceBuf.join("\n") })]));
    }
    flushList();
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return "—";
    return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function fmtNum(n) {
    const val = Number(n || 0);
    if (val >= 1e6) return (val / 1e6).toFixed(2) + "M";
    if (val >= 1e3) return (val / 1e3).toFixed(1) + "k";
    return String(val);
  }

  let toastTimer = 0;
  function toast(msg, ms = 3600) {
    const t = document.getElementById("toast");
    if (!t) return;
    t.textContent = String(msg || "");
    t.classList.add("is-visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("is-visible"), ms);
  }

  root.dom = { el, clear, tableEmpty, sevBadge, renderMarkdownSafe };
  root.util = { fmtTime, fmtNum, toast };
  root.toast = toast;
})(window.CG);
