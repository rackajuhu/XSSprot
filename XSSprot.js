(function () {
  "use strict";

  /* ==============================
     1. HTML Escaping (Output)
     ============================== */

  const escapeHTML = (str) =>
    String(str).replace(/[&<>"'`=\/]/g, (s) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
      "`": "&#96;",
      "=": "&#61;",
      "/": "&#47;"
    }[s]));

  /* ==============================
     2. Safe text insertion
     ============================== */

  window.safeText = function (el, text) {
    if (!(el instanceof Element)) return;
    el.textContent = text ?? "";
  };

  /* ==============================
     3. HTML Sanitizer (DOM-based)
     ============================== */

  window.sanitizeHTML = function (dirtyHTML) {
    const template = document.createElement("template");
    template.innerHTML = dirtyHTML;

    const dangerousTags = new Set([
      "script", "iframe", "object", "embed",
      "link", "style", "svg", "math"
    ]);

    const walk = (node) => {
      [...node.children].forEach(child => {
        if (dangerousTags.has(child.tagName.toLowerCase())) {
          child.remove();
          return;
        }

        [...child.attributes].forEach(attr => {
          const name = attr.name.toLowerCase();
          const value = attr.value.toLowerCase();

          if (
            name.startsWith("on") ||
            value.includes("javascript:") ||
            value.includes("data:text/html")
          ) {
            child.removeAttribute(attr.name);
          }
        });

        walk(child);
      });
    };

    walk(template.content);
    return template.innerHTML;
  };

  /* ==============================
     4. Safe HTML insertion
     ============================== */

  window.safeHTML = function (el, html) {
    if (!(el instanceof Element)) return;
    el.innerHTML = sanitizeHTML(html);
  };

  /* ==============================
     5. URL Sanitization
     ============================== */

  window.safeURL = function (url) {
    try {
      const parsed = new URL(url, location.origin);
      if (!["http:", "https:"].includes(parsed.protocol)) {
        return "about:blank";
      }
      return parsed.href;
    } catch {
      return "about:blank";
    }
  };

  /* ==============================
     6. Block dangerous document.write
     ============================== */

  const originalWrite = document.write;
  document.write = function () {
    console.warn("document.write blocked for XSS protection");
  };

})();
