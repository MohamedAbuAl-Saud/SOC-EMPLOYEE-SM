// SOC-EMPLOYEE-SM
// © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
(function () {
  var script = document.currentScript;
  if (!script) return;
  var key = script.getAttribute("data-site-key") || "";
  var endpoint = script.getAttribute("data-endpoint") || "/_monitor/report";
  if (!key) return;

  function send(payload) {
    payload.site_key = key;
    payload.url = payload.url || location.pathname;
    var body = JSON.stringify(payload);
    if (navigator.sendBeacon) {
      navigator.sendBeacon(endpoint, new Blob([body], { type: "application/json" }));
      return;
    }
    fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body,
      keepalive: true
    });
  }

  window.addEventListener("error", function (event) {
    if (!event) return;
    send({
      message: String(event.message || "script error"),
      source: String(event.filename || ""),
      stack: event.error && event.error.stack ? String(event.error.stack) : ""
    });
  });

  window.addEventListener("unhandledrejection", function (event) {
    var reason = event ? event.reason : null;
    send({
      message: "unhandled promise rejection: " + String((reason && reason.message) || reason || ""),
      source: "",
      stack: reason && reason.stack ? String(reason.stack) : ""
    });
  });

  var originalFetch = window.fetch;
  if (originalFetch) {
    window.fetch = function (input, init) {
      var target = "";
      try {
        target = typeof input === "string" ? input : String(input && input.url ? input.url : "");
      } catch (ignored) {
        target = "";
      }
      return originalFetch.call(this, input, init).then(function (response) {
        if (response && response.status >= 500) {
          send({ message: "fetch failed with status " + response.status, status: response.status, source: target });
        }
        return response;
      });
    };
  }
})();
