(function (root) {
  "use strict";

  const ns = (root.AppGate = root.AppGate || {});

  const DEFAULTS = {
    mode: "grant", // normalized per browser capability on load
    host: "192.168.1.1",
    altHost: "192.168.0.1",
    apiPort: 8080,
    socksPort: 1080,
    httpProxyPort: 3128,
    helperHttpPort: 8118,
    helperSocksPort: 1081,
    username: "appgate",
    password: "",
    helperUser: "appgate",
    helperPass: "",
    proxyDNS: true
  };

  const POC_DEFAULTS = {
    username: "appgate",
    password: "appgate123",
    helperUser: "appgate",
    helperPass: "appgate123"
  };

  const MODE_META = {
    off: {
      label: "Off (Direct)",
      badge: "OFF",
      color: "#6B7280",
      needsApAuth: false,
      needsHelperAuth: false
    },
    grant: {
      label: "Grant (4-tuple direct)",
      badge: "G",
      color: "#2FA86B",
      needsApAuth: true,
      needsHelperAuth: false
    },
    socks: {
      label: "AP Proxy (SOCKS5)",
      badge: "P",
      color: "#1E8FD5",
      needsApAuth: true,
      needsHelperAuth: false
    },
    "http-proxy": {
      label: "AP Proxy (HTTP CONNECT)",
      badge: "P",
      color: "#1E8FD5",
      needsApAuth: true,
      needsHelperAuth: false
    },
    "helper-http": {
      label: "5-Tuple Helper (HTTP CONNECT)",
      badge: "H",
      color: "#7C3AED",
      needsApAuth: false,
      needsHelperAuth: false // optional if helper uses --allow-noauth-loopback
    },
    "helper-socks": {
      label: "5-Tuple Helper (SOCKS5)",
      badge: "H",
      color: "#7C3AED",
      needsApAuth: false,
      needsHelperAuth: false
    }
  };

  const FIREFOX_MODES = ["grant", "socks", "http-proxy", "helper-http", "helper-socks", "off"];
  const CHROMIUM_MODES = ["http-proxy", "helper-http", "helper-socks", "off"];

  function supportedModes(isFirefox) {
    return isFirefox ? FIREFOX_MODES.slice() : CHROMIUM_MODES.slice();
  }

  function normalizeMode(mode, isFirefox) {
    const allowed = supportedModes(isFirefox);
    if (allowed.includes(mode)) return mode;
    if (!isFirefox && (mode === "grant" || mode === "socks")) {
      return "http-proxy";
    }
    return isFirefox ? "grant" : "http-proxy";
  }

  ns.constants = {
    DEFAULTS,
    POC_DEFAULTS,
    MODE_META,
    FIREFOX_MODES,
    CHROMIUM_MODES,
    PROTOS: ["tcp"],
    SKIP_TYPES: new Set(["beacon", "ping", "csp_report", "speculative"]),
    MAX_ATTEMPTS: 2,
    RETRY_BASE_MS: 250,
    PROBE_MS: 30000,
    PROBE_TIMEOUT_MS: 1500,
    LOG_LIMIT: 200,
    POPUP_LOG_LIMIT: 80,
    DEFAULT_TIMEOUT_SEC: 300,
    supportedModes,
    normalizeMode
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
