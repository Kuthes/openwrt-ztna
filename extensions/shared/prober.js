(function (root) {
  "use strict";

  const ns = (root.AppGate = root.AppGate || {});
  const SESSION_HOST_KEY = "appgate_active_host";

  let activeHost = "192.168.1.1";
  let lastLoggedHost = "";
  let reachable = null; // null | true | false

  function timeoutSignal(ms) {
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      return { signal: AbortSignal.timeout(ms), cleanup: () => {} };
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), ms);
    return { signal: ctrl.signal, cleanup: () => clearTimeout(timer) };
  }

  async function init(defaultHost) {
    if (defaultHost) activeHost = defaultHost;
    if (ns.compat && ns.compat.hasSessionStorage) {
      const stored = await ns.compat.storageSessionGet(SESSION_HOST_KEY);
      const data = stored && stored[SESSION_HOST_KEY];
      if (data && data.activeHost) {
        activeHost = data.activeHost;
        lastLoggedHost = data.activeHost;
        if (typeof data.reachable === "boolean") reachable = data.reachable;
      }
    }
  }

  function persist() {
    if (ns.compat && ns.compat.hasSessionStorage) {
      ns.compat.storageSessionSet({
        [SESSION_HOST_KEY]: { activeHost, reachable }
      });
    }
  }

  function setActiveHost(h, defaultHost) {
    const next = h || defaultHost || "192.168.1.1";
    const changed = next !== activeHost;
    if (changed || next !== lastLoggedHost) {
      activeHost = next;
      lastLoggedHost = next;
      if (ns.logger) ns.logger.logEvent("host", { host: next, reachable });
    }
    persist();
    return changed;
  }

  function candidateHosts(settings) {
    const seen = new Set();
    const list = [];
    for (const raw of [settings.host, settings.altHost]) {
      const h = raw ? String(raw).trim() : "";
      if (h && !seen.has(h)) {
        seen.add(h);
        list.push(h);
      }
    }
    return list;
  }

  async function probeHost(host, apiPort, timeoutMs) {
    const { signal, cleanup } = timeoutSignal(timeoutMs);
    try {
      await fetch(`http://${host}:${apiPort}/api/v1/health`, {
        mode: "no-cors",
        cache: "no-store",
        signal
      });
      return true;
    } catch (_) {
      return false;
    } finally {
      cleanup();
    }
  }

  async function probe(settings, onHostChange) {
    const timeoutMs = (ns.constants && ns.constants.PROBE_TIMEOUT_MS) || 1500;
    const apiPort = Number(settings.apiPort) || 8080;
    const hosts = candidateHosts(settings);

    for (const h of hosts) {
      const ok = await probeHost(h, apiPort, timeoutMs);
      if (ok) {
        reachable = true;
        const changed = setActiveHost(h, settings.host);
        if (changed && typeof onHostChange === "function") {
          await onHostChange(activeHost);
        }
        return { host: activeHost, reachable: true, changed };
      }
    }

    reachable = false;
    const fallback = hosts[0] || "192.168.1.1";
    const changed = setActiveHost(fallback, fallback);
    if (ns.logger) ns.logger.logEvent("probe-fail", { hosts });
    if (changed && typeof onHostChange === "function") {
      await onHostChange(activeHost);
    }
    return { host: activeHost, reachable: false, changed };
  }

  ns.prober = {
    init,
    probe,
    getActiveHost: () => activeHost,
    isReachable: () => reachable
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
