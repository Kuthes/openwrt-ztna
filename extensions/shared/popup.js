(function (root) {
  "use strict";

  const { compat, constants, grantClient } = root.AppGate;
  const { DEFAULTS, POC_DEFAULTS, MODE_META, supportedModes, normalizeMode } = constants;

  const $ = (id) => document.getElementById(id);

  let isFirefox = compat.isFirefox;
  let allowedModes = supportedModes(isFirefox);
  let activeHost = DEFAULTS.host;

  function setStatus(kind, text) {
    const el = $("status");
    el.className = "status" + (kind ? " " + kind : "");
    el.textContent = text || "";
  }

  function updateModeAvailability(authError) {
    $("platformPill").textContent = isFirefox ? "Firefox MV2" : "Chromium MV3";
    $("mv3Note").classList.toggle("hidden", isFirefox);

    document.querySelectorAll('#modesBox label[data-mode]').forEach((lbl) => {
      const m = lbl.getAttribute("data-mode");
      const input = lbl.querySelector("input");
      const tag = $("tag-" + m);
      const ok = allowedModes.includes(m);
      input.disabled = !ok;
      lbl.classList.toggle("disabled", !ok);
      if (tag) tag.textContent = ok ? "" : "Firefox MV2 only";
    });

    const mode = selectedMode();
    const meta = MODE_META[mode] || MODE_META.off;
    const badge = $("modeBadge");
    badge.textContent = authError ? "ERR" : meta.badge;
    badge.style.background = authError ? "#DC2626" : meta.color;

    const alertEl = $("authAlert");
    const passVal = $("password").value;
    if (authError) {
      alertEl.textContent = authError;
      alertEl.classList.remove("hidden");
    } else if (meta.needsApAuth && !passVal) {
      alertEl.textContent = "AP password is empty. Enter your AP password or click 'Use PoC defaults'.";
      alertEl.classList.remove("hidden");
    } else {
      alertEl.textContent = "";
      alertEl.classList.add("hidden");
    }
  }

  function selectedMode() {
    const el = document.querySelector('input[name="mode"]:checked');
    const rawMode = el ? el.value : DEFAULTS.mode;
    return normalizeMode(rawMode, isFirefox);
  }

  function applyValuesToForm(s) {
    const mode = normalizeMode(s.mode, isFirefox);
    document.querySelectorAll('input[name="mode"]').forEach((el) => {
      el.checked = el.value === mode;
    });
    $("host").value = s.host || "";
    $("altHost").value = s.altHost || "";
    $("apiPort").value = s.apiPort || 8080;
    $("socksPort").value = s.socksPort || 1080;
    $("httpProxyPort").value = s.httpProxyPort || 3128;
    $("helperHttpPort").value = s.helperHttpPort || 8118;
    $("helperSocksPort").value = s.helperSocksPort || 1081;
    $("username").value = s.username || "";
    $("password").value = s.password || "";
    $("helperUser").value = s.helperUser || "";
    $("helperPass").value = s.helperPass || "";
    $("proxyDNS").checked = !!s.proxyDNS;
  }

  function readFormValues() {
    return {
      mode: selectedMode(),
      host: $("host").value.trim() || DEFAULTS.host,
      altHost: $("altHost").value.trim(),
      apiPort: Number($("apiPort").value) || DEFAULTS.apiPort,
      socksPort: Number($("socksPort").value) || DEFAULTS.socksPort,
      httpProxyPort: Number($("httpProxyPort").value) || DEFAULTS.httpProxyPort,
      helperHttpPort: Number($("helperHttpPort").value) || DEFAULTS.helperHttpPort,
      helperSocksPort: Number($("helperSocksPort").value) || DEFAULTS.helperSocksPort,
      username: $("username").value.trim(),
      password: $("password").value,
      helperUser: $("helperUser").value.trim(),
      helperPass: $("helperPass").value,
      proxyDNS: $("proxyDNS").checked
    };
  }

  function fmtDetail(e) {
    switch (e.kind) {
      case "mode":
        return `${e.mode || ""} @ ${e.host || ""}`;
      case "host":
        return `${e.host || ""}${e.reachable === false ? " (unreachable)" : ""}`;
      case "probe-fail":
        return Array.isArray(e.hosts) ? e.hosts.join(", ") : "";
      case "grant-ok":
        return `${e.ip}:${e.port} (${e.ms || 0}ms)`;
      case "grant-fail":
      case "grant-denied":
        return `${e.ip || ""}:${e.port || ""} ${e.status || e.error || ""}`.trim();
      case "grant-retry":
        return `${e.ip}:${e.port} attempt ${e.attempt}`;
      case "allow":
        return `${e.host}:${e.port}`;
      case "block":
        return `${e.host}:${e.port || ""} ${e.reason || ""}`.trim();
      case "skip":
        return `${e.host} (${e.type || ""})`;
      case "dns-fail":
        return `${e.host} ${e.error || ""}`.trim();
      case "dns-empty":
        return e.host || "";
      case "proxy":
      case "proxy-auth":
        return e.host || "";
      case "proxy-auth-fail":
      case "proxy-auth-missing":
      case "proxy-error":
      case "proxy-req-error":
        return `${e.host ? e.host + " " : ""}${e.error || e.reason || ""}`.trim();
      default:
        return "";
    }
  }

  function kindClass(kind) {
    if (kind && (kind.includes("fail") || kind.includes("denied") || kind === "block" || kind.includes("error"))) {
      return "k-err";
    }
    if (kind === "grant-ok" || kind === "allow") return "k-ok";
    return "k";
  }

  function renderLog(r) {
    if (typeof r.isFirefox === "boolean") {
      isFirefox = r.isFirefox;
      allowedModes = Array.isArray(r.supportedModes) ? r.supportedModes : supportedModes(isFirefox);
    }
    if (r.activeHost) activeHost = r.activeHost;
    $("modeNow").textContent = r.mode || "";

    const hp = $("hostPill");
    hp.textContent = activeHost + (r.reachable === true ? " ok" : (r.reachable === false ? " offline" : ""));
    hp.className = "pill" + (r.reachable === true ? " ok" : (r.reachable === false ? " warn" : ""));

    updateModeAvailability(r.authError || "");

    const box = $("log");
    box.textContent = "";
    const items = (r.recent || []).slice().reverse().slice(0, 80);
    if (items.length === 0) {
      box.textContent = "(no decisions yet)";
      return;
    }
    for (const e of items) {
      const row = document.createElement("div");
      const ts = new Date(e.t).toLocaleTimeString();
      const kind = document.createElement("span");
      kind.className = kindClass(e.kind);
      kind.textContent = e.kind;
      const detail = fmtDetail(e);
      row.appendChild(document.createTextNode(`${ts} `));
      row.appendChild(kind);
      if (detail) row.appendChild(document.createTextNode(` ${detail}`));
      row.title = row.textContent;
      box.appendChild(row);
    }
  }

  async function refresh() {
    try {
      const r = await compat.sendMessage({ cmd: "getLog" });
      if (r) renderLog(r);
    } catch (_) {
      // background may be waking
    }
  }

  async function load() {
    const stored = await compat.storageLocalGet(DEFAULTS);
    const s = Object.assign({}, DEFAULTS, stored);
    applyValuesToForm(s);
    updateModeAvailability("");
    await refresh();
  }

  async function saveAndReload() {
    const s = readFormValues();
    await compat.storageLocalSet(s);
    setStatus("ok", "Saved.");
    await compat.reloadActiveTab();
    setTimeout(() => setStatus("", ""), 1800);
    setTimeout(refresh, 250);
  }

  async function testAp() {
    const s = readFormValues();
    const targetHost = activeHost || s.host;
    if (!s.password) {
      setStatus("err", "Set AP Password first (or click 'Use PoC defaults').");
      return;
    }
    setStatus("info", `Probing & testing Grant API on ${targetHost}:${s.apiPort}...`);
    try {
      await compat.sendMessage({ cmd: "probeNow" }).catch(() => {});
      const res = await grantClient.testGrant(targetHost, s.apiPort, s.username, s.password);
      if (res.ok) {
        setStatus("ok", `AP OK (${targetHost}:${s.apiPort}): ${res.text.trim()}`);
      } else if (res.status === 401) {
        setStatus("err", "Auth failed (401): check username/password.");
      } else {
        setStatus("err", `HTTP ${res.status}: ${res.text.trim()}`);
      }
    } catch (e) {
      setStatus("err", `AP unreachable at ${targetHost}:${s.apiPort}: ${e}`);
    }
    refresh();
  }

  async function copyLog() {
    const text = $("log").textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      setStatus("ok", "Copied log to clipboard.");
    } catch (_) {
      setStatus("err", "Clipboard access blocked.");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    load().catch((e) => setStatus("err", String(e)));

    $("save").addEventListener("click", saveAndReload);
    $("test").addEventListener("click", testAp);
    $("reset").addEventListener("click", async () => {
      const def = Object.assign({}, DEFAULTS, { mode: normalizeMode(DEFAULTS.mode, isFirefox) });
      applyValuesToForm(def);
      await compat.storageLocalSet(def);
      setStatus("ok", "Restored defaults.");
      refresh();
    });
    $("pocCreds").addEventListener("click", () => {
      $("username").value = POC_DEFAULTS.username;
      $("password").value = POC_DEFAULTS.password;
      $("helperUser").value = POC_DEFAULTS.helperUser;
      $("helperPass").value = POC_DEFAULTS.helperPass;
      updateModeAvailability("");
      setStatus("info", "Filled PoC credentials. Click 'Save & reload tab' to apply.");
    });
    $("modesBox").addEventListener("change", () => updateModeAvailability(""));
    $("password").addEventListener("input", () => updateModeAvailability(""));
    $("refresh").addEventListener("click", refresh);
    $("copy").addEventListener("click", copyLog);
    $("clear").addEventListener("click", async () => {
      await compat.sendMessage({ cmd: "clearLog" }).catch(() => {});
      refresh();
    });

    setInterval(refresh, 1500);
  });
})(typeof globalThis !== "undefined" ? globalThis : self);
