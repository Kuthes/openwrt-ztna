/* global importScripts */
importScripts(
  "shared/compat.js",
  "shared/constants.js",
  "shared/logger.js",
  "shared/prober.js",
  "shared/grant-client.js",
  "shared/pac.js"
);

(function (root) {
  "use strict";

  const { compat, constants, logger, prober, pac } = root.AppGate;
  const { DEFAULTS, MODE_META, normalizeMode, supportedModes } = constants;

  const PROBE_ALARM = "appgate-probe";
  let settings = Object.assign({}, DEFAULTS, { mode: "http-proxy" });
  let loading = null;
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

  async function applyProxyConfig() {
    if (settings.mode === "off") {
      await compat.proxySettingsClear({ scope: "regular" });
      await compat.clearNetworkPrediction();
      return;
    }
    const pacScript = pac.buildPacScript(settings, prober.getActiveHost());
    await compat.proxySettingsSet({
      value: {
        mode: "pac_script",
        pacScript: { data: pacScript }
      },
      scope: "regular"
    });
    await compat.setNetworkPrediction(false);
  }

  async function applyMode(logChange) {
    authAttempts.clear();
    await applyProxyConfig();
    if (logChange) {
      logger.setAuthError("");
      logger.logEvent("mode", { mode: settings.mode, host: prober.getActiveHost() });
    }
    await updateBadge(logger.getAuthError());
  }

  async function loadSettings(logChange) {
    await logger.init();
    const stored = await compat.storageLocalGet(DEFAULTS);
    settings = Object.assign({}, DEFAULTS, stored);
    settings.mode = normalizeMode(settings.mode, false);
    settings.apiPort = Number(settings.apiPort) || DEFAULTS.apiPort;
    settings.socksPort = Number(settings.socksPort) || DEFAULTS.socksPort;
    settings.httpProxyPort = Number(settings.httpProxyPort) || DEFAULTS.httpProxyPort;
    settings.helperHttpPort = Number(settings.helperHttpPort) || DEFAULTS.helperHttpPort;
    settings.helperSocksPort = Number(settings.helperSocksPort) || DEFAULTS.helperSocksPort;
    await prober.init(settings.host);
    await applyMode(!!logChange);
    return settings;
  }

  function ensureLoaded() {
    if (!loading) {
      loading = loadSettings(false).catch((e) => {
        loading = null;
        throw e;
      });
    }
    return loading;
  }

  async function runProbe() {
    await ensureLoaded();
    await prober.probe(settings, async () => {
      if (settings.mode === "http-proxy") {
        await applyProxyConfig();
      }
      await updateBadge(logger.getAuthError());
    });
    await updateBadge(logger.getAuthError());
  }

  // Register ALL MV3 Service Worker listeners synchronously at top level.

  chrome.webRequest.onAuthRequired.addListener(
    (details, asyncCallback) => {
      (async () => {
        await ensureLoaded();
        if (!details.isProxy) return {};
        if (settings.mode !== "http-proxy" && settings.mode !== "helper-http") {
          return {};
        }

        pruneAuthAttempts();
        const chHost =
          details.challenger && details.challenger.host
            ? String(details.challenger.host).toLowerCase()
            : "";
        const activeHost = prober.getActiveHost().toLowerCase();

        let username = "";
        let password = "";
        if (settings.mode === "http-proxy") {
          const allowed = [
            activeHost,
            (settings.host || "").trim().toLowerCase(),
            (settings.altHost || "").trim().toLowerCase()
          ].filter(Boolean);
          if (!allowed.includes(chHost)) return {};
          username = settings.username;
          password = settings.password;
        } else {
          if (chHost !== "127.0.0.1" && chHost !== "localhost") return {};
          username = settings.helperUser;
          password = settings.helperPass;
        }

        if (!password) {
          const msg = "Proxy password is empty — open popup to configure";
          logger.setAuthError(msg);
          logger.logEvent("proxy-auth-missing", { host: chHost });
          await updateBadge(msg);
          return { cancel: true };
        }

        const prev = authAttempts.get(details.requestId);
        if (prev && prev.count >= 1) {
          const msg = "Auth failed (407) — verify username/password";
          logger.setAuthError(msg);
          logger.logEvent("proxy-auth-fail", { host: chHost });
          await updateBadge(msg);
          return { cancel: true };
        }

        authAttempts.set(details.requestId, { count: 1, ts: Date.now() });
        logger.logEvent("proxy-auth", { host: chHost });
        if (logger.getAuthError()) {
          logger.setAuthError("");
          await updateBadge("");
        }
        return { authCredentials: { username, password } };
      })().then(asyncCallback, () => asyncCallback({}));
    },
    { urls: ["<all_urls>"] },
    ["asyncBlocking"]
  );

  // Read-only telemetry for the popup's Recent Decisions ring buffer.
  chrome.webRequest.onBeforeRequest.addListener(
    (details) => {
      if (settings.mode === "off") return;
      let host = "";
      try {
        host = new URL(details.url).hostname;
      } catch (_) {
        return;
      }
      if (!host || pac.isLocalHostname(host, settings, prober.getActiveHost())) return;
      if (details.type === "main_frame" || details.type === "xmlhttprequest" || details.type === "websocket") {
        logger.logEvent("proxy", { host, mode: settings.mode });
      }
    },
    { urls: ["<all_urls>"] }
  );

  chrome.webRequest.onErrorOccurred.addListener(
    (details) => {
      if (settings.mode === "off") return;
      let host = "";
      try {
        host = new URL(details.url).hostname;
      } catch (_) {
        return;
      }
      if (!host || pac.isLocalHostname(host, settings, prober.getActiveHost())) return;
      if (details.error && details.error !== "net::ERR_ABORTED") {
        logger.logEvent("proxy-req-error", { host, error: details.error });
      }
    },
    { urls: ["<all_urls>"] }
  );

  if (chrome.proxy && chrome.proxy.onProxyError) {
    chrome.proxy.onProxyError.addListener((e) => {
      logger.logEvent("proxy-error", { error: String((e && (e.details || e.error)) || e) });
      runProbe().catch(() => {});
    });
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local") {
      loading = loadSettings(true);
      loading.then(() => runProbe().catch(() => {})).catch(() => {});
    }
  });

  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === PROBE_ALARM) {
      runProbe().catch(() => {});
    }
  });

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;
    if (msg.cmd === "getLog") {
      ensureLoaded()
        .then(() => {
          sendResponse({
            isFirefox: false,
            supportedModes: supportedModes(false),
            mode: settings.mode,
            activeHost: prober.getActiveHost(),
            reachable: prober.isReachable(),
            authError: logger.getAuthError(),
            recent: logger.getRecent()
          });
        })
        .catch(() => sendResponse(null));
      return true;
    }
    if (msg.cmd === "clearLog") {
      ensureLoaded()
        .then(() => {
          logger.clear();
          sendResponse({ ok: true });
        })
        .catch(() => sendResponse({ ok: false }));
      return true;
    }
    if (msg.cmd === "probeNow") {
      runProbe()
        .then(() => sendResponse({ ok: true, activeHost: prober.getActiveHost(), reachable: prober.isReachable() }))
        .catch(() => sendResponse({ ok: false }));
      return true;
    }
    return false;
  });

  function ensureAlarm() {
    chrome.alarms.create(PROBE_ALARM, { periodInMinutes: 1 });
  }

  chrome.runtime.onInstalled.addListener(() => {
    ensureAlarm();
    runProbe().catch(() => {});
  });

  chrome.runtime.onStartup.addListener(() => {
    ensureAlarm();
    runProbe().catch(() => {});
  });

  ensureAlarm();
  ensureLoaded().then(() => runProbe()).catch(() => {});
})(typeof globalThis !== "undefined" ? globalThis : self);
