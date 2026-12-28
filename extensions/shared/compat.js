(function (root) {
  "use strict";

  const ns = (root.AppGate = root.AppGate || {});
  const raw = typeof browser !== "undefined" ? browser : (typeof chrome !== "undefined" ? chrome : null);

  function callApi(target, method, ...args) {
    if (!target || typeof target[method] !== "function") {
      return Promise.reject(new Error(`Missing browser API method: ${method}`));
    }
    if (typeof browser !== "undefined") {
      try {
        return Promise.resolve(target[method](...args));
      } catch (e) {
        return Promise.reject(e);
      }
    }
    return new Promise((resolve, reject) => {
      try {
        const maybePromise = target[method](...args, (result) => {
          const err = raw && raw.runtime && raw.runtime.lastError;
          if (err) {
            reject(new Error(err.message || String(err)));
          } else {
            resolve(result);
          }
        });
        if (maybePromise && typeof maybePromise.then === "function") {
          maybePromise.then(resolve, reject);
        }
      } catch (e) {
        reject(e);
      }
    });
  }

  const isFirefox = !!(raw && raw.proxy && raw.proxy.onRequest);
  const hasDnsResolve = !!(raw && raw.dns && typeof raw.dns.resolve === "function");
  const hasBlockingWebRequest = isFirefox && !!(raw && raw.webRequest && raw.webRequest.onBeforeRequest);
  const hasProxyOnRequest = !!(raw && raw.proxy && raw.proxy.onRequest);
  const hasProxySettings = !!(raw && raw.proxy && raw.proxy.settings);
  const hasProxyOnError = !!(raw && raw.proxy && raw.proxy.onError);
  const hasProxyOnProxyError = !!(raw && raw.proxy && raw.proxy.onProxyError);
  const hasAuthRequired = !!(raw && raw.webRequest && raw.webRequest.onAuthRequired);
  const hasSessionStorage = !!(raw && raw.storage && raw.storage.session);
  const hasAlarms = !!(raw && raw.alarms);
  const hasPrivacyNetwork = !!(
    raw &&
    raw.privacy &&
    raw.privacy.network &&
    raw.privacy.network.networkPredictionEnabled
  );

  function actionApi() {
    if (!raw) return null;
    return raw.action || raw.browserAction || null;
  }

  async function setBadge({ text, color, title }) {
    const act = actionApi();
    if (!act) return;
    const tasks = [];
    if (text !== undefined && act.setBadgeText) {
      tasks.push(callApi(act, "setBadgeText", { text: String(text) }).catch(() => {}));
    }
    if (color && act.setBadgeBackgroundColor) {
      tasks.push(callApi(act, "setBadgeBackgroundColor", { color }).catch(() => {}));
    }
    if (title !== undefined && act.setTitle) {
      tasks.push(callApi(act, "setTitle", { title }).catch(() => {}));
    }
    await Promise.all(tasks);
  }

  async function storageLocalGet(defaults) {
    if (!raw || !raw.storage || !raw.storage.local) return Object.assign({}, defaults);
    return callApi(raw.storage.local, "get", defaults);
  }

  async function storageLocalSet(items) {
    if (!raw || !raw.storage || !raw.storage.local) return;
    return callApi(raw.storage.local, "set", items);
  }

  async function storageSessionGet(keys) {
    if (!hasSessionStorage) return {};
    try {
      return await callApi(raw.storage.session, "get", keys);
    } catch (_) {
      return {};
    }
  }

  async function storageSessionSet(items) {
    if (!hasSessionStorage) return;
    try {
      await callApi(raw.storage.session, "set", items);
    } catch (_) {
      // session storage is best-effort
    }
  }

  async function proxySettingsSet(cfg) {
    if (!hasProxySettings) return;
    return callApi(raw.proxy.settings, "set", cfg);
  }

  async function proxySettingsClear(cfg) {
    if (!hasProxySettings) return;
    try {
      await callApi(raw.proxy.settings, "clear", cfg || {});
    } catch (_) {
      // ignore if extension lacks incognito permission or nothing set
    }
  }

  async function reloadActiveTab() {
    if (!raw || !raw.tabs) return;
    try {
      const tabs = await callApi(raw.tabs, "query", { active: true, currentWindow: true });
      if (tabs && tabs[0] && tabs[0].id !== undefined) {
        await callApi(raw.tabs, "reload", tabs[0].id);
      } else {
        await callApi(raw.tabs, "reload");
      }
    } catch (_) {
      // no reloadable active tab
    }
  }

  async function sendMessage(msg) {
    if (!raw || !raw.runtime) return null;
    return callApi(raw.runtime, "sendMessage", msg);
  }

  async function setNetworkPrediction(enabled) {
    if (!hasPrivacyNetwork) return;
    try {
      await callApi(raw.privacy.network.networkPredictionEnabled, "set", { value: !!enabled });
    } catch (_) {
      // ignore if user/policy controls this preference
    }
  }

  async function clearNetworkPrediction() {
    if (!hasPrivacyNetwork) return;
    try {
      await callApi(raw.privacy.network.networkPredictionEnabled, "clear", {});
    } catch (_) {
      // ignore
    }
  }

  ns.compat = {
    raw,
    callApi,
    isFirefox,
    hasDnsResolve,
    hasBlockingWebRequest,
    hasProxyOnRequest,
    hasProxySettings,
    hasProxyOnError,
    hasProxyOnProxyError,
    hasAuthRequired,
    hasSessionStorage,
    hasAlarms,
    hasPrivacyNetwork,
    setBadge,
    storageLocalGet,
    storageLocalSet,
    storageSessionGet,
    storageSessionSet,
    proxySettingsSet,
    proxySettingsClear,
    reloadActiveTab,
    sendMessage,
    setNetworkPrediction,
    clearNetworkPrediction
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
