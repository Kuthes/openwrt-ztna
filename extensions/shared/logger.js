(function (root) {
  "use strict";

  const ns = (root.AppGate = root.AppGate || {});
  const SESSION_KEY = "appgate_session_state";

  const recent = [];
  let loaded = false;
  let lastAuthError = "";

  function getLimit() {
    return (ns.constants && ns.constants.LOG_LIMIT) || 200;
  }

  function persist() {
    if (!ns.compat || !ns.compat.hasSessionStorage) return;
    ns.compat.storageSessionSet({
      [SESSION_KEY]: {
        recent: recent.slice(-getLimit()),
        lastAuthError
      }
    });
  }

  async function init() {
    if (loaded) return;
    loaded = true;
    if (!ns.compat || !ns.compat.hasSessionStorage) return;
    const stored = await ns.compat.storageSessionGet(SESSION_KEY);
    const data = stored && stored[SESSION_KEY];
    if (data && Array.isArray(data.recent)) {
      const merged = data.recent.concat(recent);
      recent.length = 0;
      recent.push(...merged.slice(-getLimit()));
    }
    if (data && typeof data.lastAuthError === "string" && !lastAuthError) {
      lastAuthError = data.lastAuthError;
    }
  }

  function logEvent(kind, data) {
    const entry = Object.assign({}, data || {}, { t: Date.now(), kind });
    recent.push(entry);
    const limit = getLimit();
    if (recent.length > limit) {
      recent.splice(0, recent.length - limit);
    }
    persist();
    return entry;
  }

  function clear() {
    recent.length = 0;
    logEvent("log-cleared", {});
  }

  function getRecent(limit) {
    const n = limit || ((ns.constants && ns.constants.POPUP_LOG_LIMIT) || 80);
    return recent.slice(-n);
  }

  function setAuthError(msg) {
    lastAuthError = msg ? String(msg) : "";
    persist();
  }

  function getAuthError() {
    return lastAuthError;
  }

  ns.logger = {
    init,
    logEvent,
    clear,
    getRecent,
    setAuthError,
    getAuthError
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
