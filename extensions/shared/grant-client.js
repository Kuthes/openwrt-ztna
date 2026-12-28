(function (root) {
  "use strict";

  const ns = (root.AppGate = root.AppGate || {});

  const granted = new Map(); // "ip:port:proto" -> expiryEpochMs
  const inflight = new Map(); // "ip:port:proto" -> Promise

  function isIPv4(h) {
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) return false;
    const parts = h.split(".");
    for (let i = 0; i < 4; i++) {
      const n = Number(parts[i]);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }

  function portFromUrl(url) {
    if (url.port) return parseInt(url.port, 10);
    return url.protocol === "https:" || url.protocol === "wss:" ? 443 : 80;
  }

  function authHeader(username, password) {
    return "Basic " + btoa((username || "") + ":" + (password || ""));
  }

  function cacheKey(ip, port, proto) {
    return `${ip}:${port}:${proto}`;
  }

  function cached(ip, port, proto) {
    const exp = granted.get(cacheKey(ip, port, proto));
    return exp !== undefined && exp > Date.now();
  }

  function remember(ip, port, proto, expiresInSec) {
    const defSec = (ns.constants && ns.constants.DEFAULT_TIMEOUT_SEC) || 300;
    const base = Number(expiresInSec) || defSec;
    const margin = Math.min(30, Math.max(2, Math.floor(base / 4)));
    const ttl = Math.max(1, Math.min(base - margin, defSec));
    if (ttl > 0) {
      granted.set(cacheKey(ip, port, proto), Date.now() + ttl * 1000);
    }
  }

  function clearCaches(reason) {
    granted.clear();
    inflight.clear();
    if (reason && ns.logger) {
      ns.logger.logEvent("cache-cleared", { reason });
    }
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function requestGrantOnce(activeHost, settings, ip, port, proto, hostname) {
    const url = `http://${activeHost}:${settings.apiPort}/cgi-bin/grant`;
    const started = typeof performance !== "undefined" ? performance.now() : Date.now();
    let resp;
    try {
      resp = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": authHeader(settings.username, settings.password)
        },
        body: JSON.stringify({ dst: ip, dport: port, proto })
      });
    } catch (e) {
      if (ns.logger) {
        ns.logger.logEvent("grant-fail", { hostname, ip, port, proto, error: String(e) });
      }
      const err = new Error(String(e));
      err.retriable = true;
      throw err;
    }

    const ms = Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) - started);
    const text = await resp.text();
    let body;
    try {
      body = JSON.parse(text);
    } catch (_) {
      body = text;
    }

    if (!resp.ok) {
      const err = new Error((body && body.error) || `HTTP ${resp.status}`);
      err.status = resp.status;
      err.authError = resp.status === 401;
      err.retriable = resp.status === 429 || resp.status >= 500;
      if (ns.logger) {
        ns.logger.logEvent(resp.status === 401 ? "grant-denied" : "grant-fail", {
          hostname,
          ip,
          port,
          proto,
          status: resp.status,
          ms,
          error: String(err)
        });
      }
      throw err;
    }

    if (ns.logger) {
      ns.logger.logEvent("grant-ok", {
        hostname,
        ip,
        port,
        proto,
        ms,
        expires_in: body && body.expires_in
      });
    }
    return body;
  }

  async function requestGrant(activeHost, settings, ip, port, proto, hostname, onAuthError) {
    const maxAttempts = (ns.constants && ns.constants.MAX_ATTEMPTS) || 2;
    const retryBaseMs = (ns.constants && ns.constants.RETRY_BASE_MS) || 250;
    let lastErr;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        return await requestGrantOnce(activeHost, settings, ip, port, proto, hostname);
      } catch (e) {
        lastErr = e;
        if (e.authError) {
          if (typeof onAuthError === "function") onAuthError(e);
          break;
        }
        if (attempt < maxAttempts && e.retriable !== false) {
          if (ns.logger) {
            ns.logger.logEvent("grant-retry", { hostname, ip, port, proto, attempt, error: String(e) });
          }
          await sleep(retryBaseMs + Math.floor(Math.random() * 250));
        } else {
          break;
        }
      }
    }
    throw lastErr;
  }

  function grantOnce(activeHost, settings, ip, port, proto, hostname, onAuthError) {
    const key = cacheKey(ip, port, proto);
    const pending = inflight.get(key);
    if (pending) return pending;
    const p = requestGrant(activeHost, settings, ip, port, proto, hostname, onAuthError)
      .finally(() => inflight.delete(key));
    inflight.set(key, p);
    return p;
  }

  async function testGrant(host, apiPort, username, password) {
    const url = `http://${host}:${apiPort}/cgi-bin/grant`;
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": authHeader(username, password)
      },
      body: JSON.stringify({ dst: "1.1.1.1", dport: 443, proto: "tcp" })
    });
    const text = await resp.text();
    let body = null;
    try {
      body = JSON.parse(text);
    } catch (_) {
      body = text;
    }
    return { ok: resp.ok, status: resp.status, body, text };
  }

  ns.grantClient = {
    isIPv4,
    portFromUrl,
    authHeader,
    cached,
    remember,
    clearCaches,
    grantOnce,
    testGrant
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
