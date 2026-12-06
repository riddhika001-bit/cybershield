(() => {
  "use strict";
  const script = document.currentScript;
  const siteId = script && script.dataset ? script.dataset.site : "";
  const ingestKey = script && script.dataset ? script.dataset.key : "";
  const endpoint = script ? new URL("/api/sites/ingest", script.src).toString() : "/api/sites/ingest";

  function send(payload) {
    if (!siteId || !ingestKey) return Promise.resolve(null);
    return fetch(endpoint, {
      method: "POST",
      mode: "cors",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        siteId,
        ingestKey,
        username: String(payload.username || "unknown"),
        success: Boolean(payload.success),
        ip: payload.ip || ""
      })
    }).then(r => r.json()).catch(() => null);
  }

  window.CyberShield = {
    reportLogin: (username, success, ip) => send({ username, success, ip })
  };

  // Auto-hook any password form if data-auto="true" is set on the script tag
  if (script && script.dataset && script.dataset.auto === "true") {
    document.addEventListener("submit", (e) => {
      const form = e.target;
      if (!form || !form.querySelector || !form.querySelector('input[type="password"]')) return;
      const userField = form.querySelector('input[type="email"], input[name*="user"], input[name*="email"], input[type="text"]');
      const username = userField ? userField.value.trim() : "form-user";
      send({ username, success: false });
    }, true);
  }
})();
