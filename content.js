// PhishNoMore — Content Script
// Injected into every page at document_idle.
// Collects DOM signals and sends them to the background service worker.

(function () {
  // Avoid running in iframes
  if (window.self !== window.top) return;

  function getVisibleText() {
    // Walk the DOM collecting visible text; skip scripts/styles
    const walker = document.createTreeWalker(
      document.body || document.documentElement,
      NodeFilter.SHOW_TEXT,
      {
        acceptNode(node) {
          const parent = node.parentElement;
          if (!parent) return NodeFilter.FILTER_REJECT;
          const tag = parent.tagName.toUpperCase();
          if (["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"].includes(tag)) {
            return NodeFilter.FILTER_REJECT;
          }
          const style = window.getComputedStyle(parent);
          if (style.display === "none" || style.visibility === "hidden") {
            return NodeFilter.FILTER_REJECT;
          }
          return NodeFilter.FILTER_ACCEPT;
        }
      }
    );

    const chunks = [];
    let node;
    while ((node = walker.nextNode())) {
      const t = node.textContent.trim();
      if (t.length > 2) chunks.push(t);
      if (chunks.join(" ").length > 4000) break; // cap to avoid huge messages
    }
    return chunks.join(" ").toLowerCase();
  }

  function getMetaText() {
    const metas = document.querySelectorAll("meta[name], meta[property]");
    return Array.from(metas)
      .map(m => m.getAttribute("content") || "")
      .join(" ")
      .toLowerCase();
  }

  function detectForms() {
    const inputs = document.querySelectorAll("input");
    let hasLogin = false;
    let hasPassword = false;

    for (const inp of inputs) {
      const type = (inp.type || "").toLowerCase();
      const name = (inp.name || inp.id || inp.placeholder || "").toLowerCase();

      if (type === "password") hasPassword = true;

      if (
        type === "email" ||
        name.includes("user") ||
        name.includes("email") ||
        name.includes("login") ||
        name.includes("username")
      ) {
        hasLogin = true;
      }
    }

    return { hasLogin, hasPassword };
  }

  const domData = {
    text:      getVisibleText(),
    metaText:  getMetaText(),
    title:     document.title.toLowerCase(),
    forms:     detectForms(),
    hostname:  window.location.hostname.toLowerCase()
  };

  chrome.runtime.sendMessage({ type: "DOM_DATA", payload: domData });
})();
