(function (root) {
  "use strict";

  const { compat, constants, logger, prober, grantClient, pac } = root.AppGate;
  const { DEFAULTS, MODE_META, PROTOS, SKIP_TYPES, PROBE_MS, normalizeMode, supportedModes } = constants;

  let settings = Object.assign({}, DEFAULTS);
  let loading = null;
  let grantAdded = false;
  let proxyAdded = false;
  let authAdded = false;
  const authAttempts = new Map(); // requestId -> { count, ts }

  function pruneAuthAttempts() {
    const cutoff = Date.now() - 30000;
    for (const [k, v] of authAttempts.entries()) {
      if (v.ts < cutoff) authAttempts.delete(k);
    }
  }

  async function updateBadge(authErrMsg) {
    const meta = MODE_META[settings.mode] || MODE_META.off;
    if (authErrMsg) {
      await compat.setBadge({
        text: "ERR",
        color: "#DC2626",
        title: `AppGate: ${authErrMsg}`
      });
    } else {
      await compat.setBadge({
        text: meta.badge,
        color: meta.color,
        title: `AppGate: ${meta.label} (${prober.getActiveHost()})`
      });
    }
  }

  async function resolveHost(hostname) {
    if (grantClient.isIPv4(hostname)) return [hostname];
    try {
      const result = await browser.dns.resolve(hostname, []);
      const addrs = (result.addresses || []).filter(grantClient.isIPv4);
      if (addrs.length === 0) logger.logEvent("dns-empty", { host: hostname });
      return addrs;
    } catch (e) {
      logger.logEvent("dns-fail", { host: hostname, error: String(e) });
      return [];
    }
  }

  async function grantRequest(details) {
    await ensureLoaded();
    if (settings.mode !== "grant") return {};

    let url;
    try {
      url = new URL(details.url);
    } catch (_) {
      return {};
    }
    if (!["http:", "https:", "ws:", "wss:"].includes(url.protocol)) return {};
    if (pac.isLocalHostname(url.hostname, settings, prober.getActiveHost())) return {};

    if (SKIP_TYPES.has(details.type)) {
      logger.logEvent("skip", { host: url.hostname, type: details.type });
      return { cancel: true };
    }

    if (!settings.password) {
      const msg = "AP password is empty";
      logger.setAuthError(msg);
      logger.logEvent("block", { host: url.hostname, port: grantClient.portFromUrl(url), reason: "no-password" });
      updateBadge(msg);
      return { cancel: true };
    }

    const port = grantClient.portFromUrl(url);
    const targets = await resolveHost(url.hostname);
    if (targets.length === 0) {
      logger.logEvent("block", { host: url.hostname, port, reason: "no-ipv4" });
      return { cancel: true };
    }

    let ok = 0;
    const activeHost = prober.getActiveHost();
    await Promise.all(
      PROTOS.map(async (proto) => {
        const need = targets.filter((ip) => !grantClient.cached(ip, port, proto));
        let grantedOne = need.length === 0;
        await Promise.all(
          need.map(async (ip) => {
            try {
              const result = await grantClient.grantOnce(
                activeHost,
                settings,
                ip,
                port,
                proto,
                url.hostname,
                () => {
                  const msg = "Auth failed (401) — verify username/password";
                  logger.setAuthError(msg);
                  updateBadge(msg);
                }
              );
              grantClient.remember(ip, port, proto, result && result.expires_in);
              grantedOne = true;
            } catch (_) {
              // fail closed below if nothing could be granted
            }
          })
        );
        if (grantedOne) ok++;
      })
    );

    if (ok === 0) {
      logger.logEvent("block", { host: url.hostname, port, reason: "no-grant", targets });
      return { cancel: true };
    }
    if (logger.getAuthError()) {
      logger.setAuthError("");
      updateBadge("");
    }
    logger.logEvent("allow", { host: url.hostname, port, targets });
    return {};
  }

  const grantListener = (details) => grantRequest(details);

  const proxyListener = (req) => {
    if (settings.mode === "off" || settings.mode === "grant") {
      return { type: "direct" };
    }
    let host = "";
    try {
      host = new URL(req.url).hostname;
    } catch (_) {
      return { type: "direct" };
    }
    const activeHost = prober.getActiveHost();
    if (pac.isLocalHostname(host, settings, activeHost)) {
      return { type: "direct" };
    }
    if (host) logger.logEvent("proxy", { host, mode: settings.mode });

    switch (settings.mode) {
      case "socks":
        return {
          type: "socks",
          host: activeHost,
          port: Number(settings.socksPort) || 1080,
          username: settings.username,
          password: settings.password,
          proxyDNS: !!settings.proxyDNS
        };
      case "http-proxy":
        return {
          type: "http",
          host: activeHost,
          port: Number(settings.httpProxyPort) || 3128
        };
      case "helper-http":
        return {
          type: "http",
          host: "127.0.0.1",
          port: Number(settings.helperHttpPort) || 8118
        };
      case "helper-socks": {
        const cfg = {
          type: "socks",
          host: "127.0.0.1",
          port: Number(settings.helperSocksPort) || 1081,
          proxyDNS: !!settings.proxyDNS
        };
        if (settings.helperUser && settings.helperPass) {
          cfg.username = settings.helperUser;
          cfg.password = settings.helperPass;
        }
        return cfg;
      }
      default:
        return { type: "direct" };
    }
  };

  async function authRequiredListener(details) {
    await ensureLoaded();
    if (!details.isProxy) return {};
    if (settings.mode !== "http-proxy" && settings.mode !== "helper-http") return {};

    pruneAuthAttempts();
    const chHost = details.challenger && details.challenger.host ? String(details.challenger.host).toLowerCase() : "";
    const activeHost = prober.getActiveHost().toLowerCase();

    let username = "";
    let password = "";
    if (settings.mode === "http-proxy") {
      const allowedHosts = [
        activeHost,
        (settings.host || "").trim().toLowerCase(),
        (settings.altHost || "").trim().toLowerCase()
      ].filter(Boolean);
      if (!allowedHosts.includes(chHost)) return {};
      username = settings.username;
      password = settings.password;
    } else {
      if (chHost !== "127.0.0.1" && chHost !== "localhost") return {};
      username = settings.helperUser;
      password = settings.helperPass;
    }

    if (!password) {
      const msg = "Proxy password is empty";
      logger.setAuthError(msg);
      logger.logEvent("proxy-auth-missing", { host: chHost });
      updateBadge(msg);
      return { cancel: true };
    }

    const prev = authAttempts.get(details.requestId);
    if (prev && prev.count >= 1) {
      const msg = "Auth failed (407) — verify username/password";
      logger.setAuthError(msg);
      logger.logEvent("proxy-auth-fail", { host: chHost });
      updateBadge(msg);
      return { cancel: true };
    }

    authAttempts.set(details.requestId, { count: 1, ts: Date.now() });
    logger.logEvent("proxy-auth", { host: chHost });
    if (logger.getAuthError()) logger.setAuthError("");
    updateBadge("");
    return { authCredentials: { username, password } };
  }

  function addGrant() {
    if (!grantAdded) {
      browser.webRequest.onBeforeRequest.addListener(grantListener, { urls: ["<all_urls>"] }, ["blocking"]);
      grantAdded = true;
    }
  }
  function removeGrant() {
    if (grantAdded) {
      browser.webRequest.onBeforeRequest.removeListener(grantListener);
      grantAdded = false;
    }
  }
  function addProxy() {
    if (!proxyAdded) {
      browser.proxy.onRequest.addListener(proxyListener, { urls: ["<all_urls>"] });
      proxyAdded = true;
    }
  }
  function removeProxy() {
    if (proxyAdded) {
      browser.proxy.onRequest.removeListener(proxyListener);
      proxyAdded = false;
      compat.proxySettingsClear({});
    }
  }
  function addAuth() {
    if (!authAdded) {
      browser.webRequest.onAuthRequired.addListener(authRequiredListener, { urls: ["<all_urls>"] }, ["blocking"]);
      authAdded = true;
    }
  }
  function removeAuth() {
    if (authAdded) {
      browser.webRequest.onAuthRequired.removeListener(authRequiredListener);
      authAdded = false;
    }
  }

  function applyMode() {
    logger.setAuthError("");
    authAttempts.clear();
    grantClient.clearCaches();

    if (settings.mode === "grant") {
      removeProxy();
      removeAuth();
      addGrant();
    } else if (settings.mode === "http-proxy" || settings.mode === "helper-http") {
      removeGrant();
      addProxy();
      addAuth();
    } else if (settings.mode === "socks" || settings.mode === "helper-socks") {
      removeGrant();
      removeAuth();
      addProxy();
    } else {
      removeGrant();
      removeProxy();
      removeAuth();
    }

    logger.logEvent("mode", { mode: settings.mode, host: prober.getActiveHost() });
    updateBadge("");
  }

  async function loadSettings() {
    await logger.init();
    const stored = await compat.storageLocalGet(DEFAULTS);
    settings = Object.assign({}, DEFAULTS, stored);
    settings.mode = normalizeMode(settings.mode, true);
    settings.apiPort = Number(settings.apiPort) || DEFAULTS.apiPort;
    settings.socksPort = Number(settings.socksPort) || DEFAULTS.socksPort;
    settings.httpProxyPort = Number(settings.httpProxyPort) || DEFAULTS.httpProxyPort;
    settings.helperHttpPort = Number(settings.helperHttpPort) || DEFAULTS.helperHttpPort;
    settings.helperSocksPort = Number(settings.helperSocksPort) || DEFAULTS.helperSocksPort;
    await prober.init(settings.host);
    applyMode();
    prober.probe(settings, () => updateBadge(logger.getAuthError()));
  }

  function ensureLoaded() {
    if (!loading) loading = loadSettings();
    return loading;
  }

  browser.storage.onChanged.addListener((changes, area) => {
    if (area === "local") {
      loading = loadSettings();
    }
  });

  browser.proxy.onError.addListener((e) => {
    logger.logEvent("proxy-error", { error: String((e && e.message) || e) });
    prober.probe(settings, () => updateBadge(logger.getAuthError()));
  });

  browser.runtime.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== "object") return undefined;
    if (msg.cmd === "getLog") {
      return ensureLoaded().then(() => ({
        isFirefox: true,
        supportedModes: supportedModes(true),
        mode: settings.mode,
        activeHost: prober.getActiveHost(),
        reachable: prober.isReachable(),
        authError: logger.getAuthError(),
        recent: logger.getRecent()
      }));
    }
    if (msg.cmd === "clearLog") {
      logger.clear();
      return Promise.resolve({ ok: true });
    }
    if (msg.cmd === "probeNow") {
      return ensureLoaded().then(() => prober.probe(settings, () => updateBadge(logger.getAuthError())));
    }
    return undefined;
  });

  setInterval(() => {
    ensureLoaded().then(() => prober.probe(settings, () => updateBadge(logger.getAuthError())));
  }, PROBE_MS);

  ensureLoaded();
})(typeof globalThis !== "undefined" ? globalThis : self);
