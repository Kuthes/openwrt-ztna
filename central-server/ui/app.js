(() => {
  const state = {
    user: null,
    sites: [],
    siteId: null,
    site: null,
    aps: [],
    clients: [],
    profiles: [],
    webFilters: [],
    accounts: [],
    devices: [],
    events: [],
    timeseries: null,
    usage: [],
    tab: "overview",
    dashApView: "fleet",
    dashUserView: "users",
    dashUsageView: "device",
    secBlkView: "rules",
    timeWin: "all",
    trafficMode: "volume",
    entityView: "ap",
    appView: "apps",
    topoFilter: "all",
    selectedNodeId: null,
    lastTopoSignature: "",
    lastSuccessAt: 0,
    lastError: null,
    expandedDeviceKey: null,
  };

  let didInitialCountUp = false;

  let ecTraffic = null;
  let ecEntity = null;
  let ecSecDonut = null;
  let ecAppBar = null;
  let cyTopo = null;
  const chartObservers = new WeakMap();
  let topoObserver = null;

  const $ = (id) => document.getElementById(id);

  // Rust/UI-style lightweight hooks for vanilla JS
  function useDebounce(fn, delayMs = 150) {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), delayMs);
    };
  }

  async function useClipboard(text, successMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(successMsg || "Copied to clipboard");
    } catch {
      toast("Copy failed. Select and copy manually.", "error");
    }
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtTime(ts) {
    if (!ts) return "-";
    return new Date(ts * 1000).toLocaleString();
  }

  function splitList(text) {
    return String(text || "")
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  // Theme (NOC/SOC Dark default + Light toggle, persisted)
  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("appgate-theme", next);
    const btn = $("theme-btn");
    if (btn) btn.textContent = next === "dark" ? "Light" : "Dark";
    if (state.site) {
      renderNocCharts();
      renderTopology();
    }
  }
  applyTheme(localStorage.getItem("appgate-theme") || "dark");

  // Mobile sidebar drawer
  function setDrawerOpen(open) {
    $("sidebar").classList.toggle("open", open);
    $("sidebar-scrim").classList.toggle("open", open);
    $("mobile-menu-btn").setAttribute("aria-expanded", String(open));
  }

  let toastTimer = null;
  function toast(msg, kind = "ok") {
    const el = $("toast");
    el.textContent = msg;
    el.className = `toast ${kind}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3400);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { error: text };
    }
    if (!res.ok) {
      if (res.status === 401 && path !== "/api/v1/admin/login" && path !== "/api/v1/admin/me") {
        showLogin();
      }
      const err = new Error(data?.error || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function showLogin() {
    state.user = null;
    $("login-view").classList.remove("hidden");
    $("app-shell").classList.add("hidden");
  }

  function showApp() {
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    $("admin-label").textContent = state.user.username;
    $("admin-role").textContent = state.user.role;
  }

  let lastFocusedEl = null;
  function openModal(title, html, onMount) {
    lastFocusedEl = document.activeElement;
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = html;
    $("modal-backdrop").classList.remove("hidden");
    if (onMount) onMount($("modal-body"));
    const first = $("modal-body").querySelector("input, select, textarea, button");
    if (first) first.focus();
  }

  function closeModal() {
    $("modal-backdrop").classList.add("hidden");
    $("modal-body").innerHTML = "";
    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
      lastFocusedEl.focus();
      lastFocusedEl = null;
    }
  }

  async function bootstrap() {
    try {
      const me = await api("/api/v1/admin/me");
      state.user = me.user;
      showApp();
      await loadSites();
    } catch {
      showLogin();
    }
  }

  async function loadSites() {
    const data = await api("/api/v1/admin/sites");
    state.sites = data.sites || [];
    if (!state.sites.length) return;
    if (!state.siteId || !state.sites.some((s) => s.id === state.siteId)) {
      state.siteId = state.sites[0].id;
    }
    const sel = $("site-select");
    if (state.sites.length > 1) {
      sel.innerHTML = state.sites
        .map((s) => `<option value="${s.id}" ${s.id === state.siteId ? "selected" : ""}>${esc(s.name)}</option>`)
        .join("");
      sel.classList.remove("hidden");
    } else {
      sel.classList.add("hidden");
    }
    await refreshAll();
  }

  async function refreshAll() {
    if (!state.siteId) return;
    const refreshBtn = $("refresh-btn");
    if (refreshBtn) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Refreshing...";
    }
    try {
      const limit = Number($("events-limit")?.value || 100);
      const [site, aps, clients, profiles, webFilters, accounts, devices, events, timeseries, usage] = await Promise.all([
        api(`/api/v1/admin/sites/${state.siteId}`),
        api(`/api/v1/admin/sites/${state.siteId}/aps`),
        api(`/api/v1/admin/sites/${state.siteId}/clients`),
        api(`/api/v1/admin/sites/${state.siteId}/profiles`),
        api(`/api/v1/admin/web-filters`),
        api(`/api/v1/admin/sites/${state.siteId}/accounts`),
        api(`/api/v1/admin/sites/${state.siteId}/devices`),
        api(`/api/v1/admin/sites/${state.siteId}/events?limit=${limit}`),
        api(`/api/v1/admin/sites/${state.siteId}/events/timeseries?window=${encodeURIComponent(state.timeWin)}&buckets=12`),
        api(`/api/v1/admin/sites/${state.siteId}/usage`),
      ]);
      state.site = site;
      state.aps = aps.aps || [];
      state.clients = clients.clients || [];
      state.profiles = profiles.profiles || [];
      state.webFilters = webFilters.categories || [];
      state.accounts = accounts.accounts || [];
      state.devices = devices.devices || [];
      state.events = events.events || [];
      state.timeseries = timeseries || null;
      state.usage = usage.usage || [];
      state.lastSuccessAt = Date.now();
      state.lastError = null;
      renderAll();
    } catch (err) {
      state.lastError = err?.message || "API request failed";
      updateHealthBanner();
      throw err;
    } finally {
      if (refreshBtn) {
        refreshBtn.disabled = false;
        refreshBtn.textContent = "Refresh";
      }
    }
  }

  function stateBadge(active, onLabel, offLabel) {
    return active
      ? `<span class="badge badge-ok"><span class="state-dot"></span>${onLabel}</span>`
      : `<span class="badge badge-off"><span class="state-dot"></span>${offLabel}</span>`;
  }

  function syncBarHtml(applied, target) {
    const synced = target <= 0 || applied >= target;
    return synced
      ? `<span class="badge badge-ok">Synced</span>`
      : `<span class="badge badge-warn">Out of Sync</span>`;
  }

  let lastSyncAlertKey = "";

  function renderAll() {
    const onlineAps = state.aps.filter((a) => a.online).length;
    const connected = state.clients.filter((c) => c.status === "connected");
    const connectedClients = connected.length;
    const band5 = connected.filter((c) => String(c.band || "").includes("5")).length;
    const band24 = connected.filter((c) => String(c.band || "").includes("2.4")).length;
    const allowEv = state.events.filter((e) => e.kind === "allow").length;
    const blockEv = state.events.filter((e) => e.kind === "block" || e.kind === "drop").length;
    const totalTrafficEv = allowEv + blockEv;
    const dropPct = totalTrafficEv ? Math.round((blockEv / totalTrafficEv) * 100) : 0;
    const curVer = state.site?.config_version ?? 1;

    const ruleClients = new Set(state.devices.filter((d) => d.enabled).map((d) => String(d.client || "").toLowerCase()));
    const coveredCount = connected.filter((c) =>
      ruleClients.has(String(c.mac || "").toLowerCase()) || ruleClients.has(String(c.ip || "").toLowerCase())
    ).length;
    const covPct = connectedClients ? Math.round((coveredCount / connectedClients) * 100) : 0;

    let totalMb = 0;
    const seenMacs = new Set();
    for (const u of state.usage) {
      if (u.app_name === "Wi-Fi Total") {
        totalMb += toMb(Number(u.rx_bytes || 0) + Number(u.tx_bytes || 0));
        if (u.client_mac) seenMacs.add(u.client_mac);
      }
    }
    if (totalMb === 0) {
      for (const u of state.usage) totalMb += toMb(Number(u.rx_bytes || 0) + Number(u.tx_bytes || 0));
    }

    const outOfSync = state.aps.filter((a) => curVer > 0 && (a.applied_version || 0) < curVer);

    $("kpi-aps").textContent = `${onlineAps} / ${state.aps.length}`;
    const apsSub = $("kpi-aps-sub");
    if (apsSub) {
      if (!state.aps.length) {
        apsSub.textContent = "No APs enrolled";
        apsSub.className = "metric-sub kpi-trend kpi-trend-warn";
      } else if (onlineAps === 0) {
        apsSub.textContent = "All APs offline";
        apsSub.className = "metric-sub kpi-trend kpi-trend-danger";
      } else if (onlineAps < state.aps.length) {
        apsSub.textContent = `${state.aps.length - onlineAps} offline · 120s heartbeat`;
        apsSub.className = "metric-sub kpi-trend kpi-trend-warn";
      } else {
        apsSub.textContent = "All APs online · 120s heartbeat";
        apsSub.className = "metric-sub kpi-trend kpi-trend-ok";
      }
    }
    $("kpi-clients").textContent = `${connectedClients}`;
    $("kpi-clients-sub").textContent = connectedClients
      ? `${band5} on 5 GHz · ${band24} on 2.4 GHz`
      : "No active stations";
    $("kpi-coverage").textContent = `${covPct}%`;
    $("kpi-coverage-sub").textContent = `${coveredCount} / ${connectedClients} covered`;
    $("kpi-coverage-sub").className = `metric-sub kpi-trend ${covPct === 100 || !connectedClients ? "kpi-trend-ok" : "kpi-trend-warn"}`;

    const animateKpi = (el, endVal, suffix = "") => {
      if (!el) return;
      if (didInitialCountUp || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
        el.textContent = `${endVal}${suffix}`;
        return;
      }
      const start = performance.now();
      const dur = 320;
      const tick = (now) => {
        const p = Math.min(1, (now - start) / dur);
        el.textContent = `${Math.round(endVal * p)}${suffix}`;
        if (p < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    };

    animateKpi($("kpi-allow"), allowEv);
    $("kpi-allow-sub").textContent = `${totalMb.toFixed(2)} MB observed`;
    $("kpi-allow-sub").className = "metric-sub kpi-trend kpi-trend-ok";
    animateKpi($("kpi-block"), blockEv);
    $("kpi-block-sub").textContent = `${dropPct}% drop rate`;
    $("kpi-block-sub").className = `metric-sub kpi-trend ${dropPct >= 50 ? "kpi-trend-danger" : "kpi-trend-warn"}`;
    $("kpi-sync").textContent = outOfSync.length ? `${outOfSync.length} Pending` : "Synced";
    $("kpi-sync-sub").textContent = outOfSync.length ? `${outOfSync.map((a) => a.name).join(", ")}` : "All APs up to date";
    $("kpi-sync-sub").className = `metric-sub kpi-trend ${outOfSync.length ? "kpi-trend-warn" : "kpi-trend-ok"}`;
    didInitialCountUp = true;

    updateHealthBanner(onlineAps, outOfSync);

    $("nav-cnt-aps").textContent = state.aps.length;
    $("nav-cnt-clients").textContent = connectedClients;
    $("nav-cnt-devices").textContent = state.devices.length;
    $("nav-cnt-accounts").textContent = state.accounts.length;
    $("nav-cnt-profiles").textContent = state.profiles.length;
    $("nav-cnt-wf").textContent = state.webFilters.length;

    renderOverview();
    renderSecurityAnalytics();
    renderAps();
    renderClients();
    renderAccounts();
    renderDevices();
    renderProfiles();
    renderCategories();
    renderSettings();
    renderEvents();
  }

  function isBlockEvent(e) {
    return e.kind === "block" || e.kind === "drop";
  }

  function extractHostFromMsg(msg) {
    const text = String(msg || "");
    const hostMatch = text.match(/(?:host|domain|dst|target)=([^\s,;]+)/i);
    if (hostMatch) return hostMatch[1].replace(/^["']|["']$/g, "");
    const domMatch = text.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?\b/i);
    if (domMatch && !/^\d+\.\d+\.\d+\.\d+$/.test(domMatch[1])) return domMatch[1];
    return null;
  }

  function resolveUserLabel(e) {
    const msg = String(e.message || "");
    const msgLow = msg.toLowerCase();
    const userMatch = msg.match(/(?:user|account)=([^\s,;]+)/i);
    if (userMatch) return userMatch[1];

    for (const acc of state.accounts) {
      if (acc.username && msgLow.includes(acc.username.toLowerCase())) {
        return acc.username;
      }
    }
    for (const dev of state.devices) {
      const c = String(dev.client || "").toLowerCase();
      if (c && msgLow.includes(c)) return dev.name || dev.client;
    }
    for (const cl of state.clients) {
      const mac = String(cl.mac || "").toLowerCase();
      const ip = String(cl.ip || "").toLowerCase();
      if ((mac && msgLow.includes(mac)) || (ip && msgLow.includes(ip))) {
        return cl.hostname || cl.mac || cl.ip;
      }
    }
    const macMatch = msg.match(/\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b/i);
    if (macMatch) return macMatch[1].toLowerCase();
    return "Other / Unmapped";
  }

  function renderApWiseChart() {
    const root = $("ap-chart-body");
    const desc = $("ap-chart-desc");
    if (!root) return;
    if (!state.aps.length) {
      root.innerHTML = `<div class="dash-empty">No access points enrolled yet. Click <strong>Onboard AP</strong> to add your first OpenWrt AP.</div>`;
      return;
    }

    if (state.dashApView === "fleet") {
      if (desc) desc.textContent = "Connected clients and active grants per access point.";
      const rows = state.aps.map((ap) => {
        const clients = state.clients.filter((c) => c.status === "connected" && c.ap_name === ap.name).length;
        const grants = (ap.active_grants4 || 0) + (ap.active_grants5 || 0);
        return { ap, clients, grants, total: clients + grants };
      });
      const maxVal = Math.max(1, ...rows.map((r) => r.total));
      root.innerHTML = `
        <div class="chart-legend">
          <span class="legend-item"><span class="legend-swatch" style="background:var(--accent)"></span>Connected Clients</span>
          <span class="legend-item"><span class="legend-swatch" style="background:var(--ok)"></span>Active Grants (4t+5t)</span>
        </div>
        <div class="hbar-list">
          ${rows
            .map((r) => {
              const cPct = Math.round((r.clients / maxVal) * 100);
              const gPct = Math.round((r.grants / maxVal) * 100);
              const dotCls = r.ap.online ? "badge-ok" : "badge-off";
              return `<div class="hbar-row" title="${esc(r.ap.name)}: ${r.clients} clients, ${r.grants} active grants">
                <div class="hbar-meta">
                  <span class="hbar-label"><span class="badge ${dotCls}" style="padding:1px 5px"><span class="state-dot"></span></span><span class="hbar-label-text">${esc(r.ap.name)}</span></span>
                  <span class="hbar-nums">${r.clients} clients · ${r.grants} grants</span>
                </div>
                <div class="hbar-track">
                  <div class="hbar-fill-allow" style="width:${cPct}%"></div>
                  <div class="hbar-fill-ok" style="width:${gPct}%"></div>
                </div>
              </div>`;
            })
            .join("")}
        </div>`;
      return;
    }

    if (desc) desc.textContent = "Allowed vs blocked traffic events per access point.";
    const rows = state.aps.map((ap) => {
      const apEvents = state.events.filter((e) => e.ap_name === ap.name);
      const allow = apEvents.filter((e) => e.kind === "allow").length;
      const block = apEvents.filter(isBlockEvent).length;
      return { ap, allow, block, total: allow + block };
    });
    const maxVal = Math.max(1, ...rows.map((r) => r.total));
    root.innerHTML = `
      <div class="chart-legend">
        <span class="legend-item"><span class="legend-swatch" style="background:var(--ok)"></span>Allowed</span>
        <span class="legend-item"><span class="legend-swatch" style="background:var(--danger)"></span>Blocked / Dropped</span>
      </div>
      <div class="hbar-list">
        ${rows
          .map((r) => {
            const aPct = Math.round((r.allow / maxVal) * 100);
            const bPct = Math.round((r.block / maxVal) * 100);
            return `<div class="hbar-row" title="${esc(r.ap.name)}: ${r.allow} allowed, ${r.block} blocked">
              <div class="hbar-meta">
                <span class="hbar-label"><span class="hbar-label-text">${esc(r.ap.name)}</span></span>
                <span class="hbar-nums">${r.allow} allow · ${r.block} block</span>
              </div>
              <div class="hbar-track">
                <div class="hbar-fill-ok" style="width:${aPct}%"></div>
                <div class="hbar-fill-block" style="width:${bPct}%"></div>
              </div>
            </div>`;
          })
          .join("")}
      </div>`;
  }

  function renderUserWiseChart() {
    const root = $("user-chart-body");
    const desc = $("user-chart-desc");
    if (!root) return;

    if (state.dashUserView === "ssid") {
      if (desc) desc.textContent = "Connected stations grouped by Wi-Fi SSID and radio band.";
      const connected = state.clients.filter((c) => c.status === "connected");
      if (!connected.length) {
        root.innerHTML = `<div class="dash-empty">No wireless stations currently connected.</div>`;
        return;
      }
      const bySsid = new Map();
      for (const c of connected) {
        const ssid = c.ssid || "Unknown SSID";
        if (!bySsid.has(ssid)) bySsid.set(ssid, { ssid, b5: 0, b24: 0, other: 0 });
        const entry = bySsid.get(ssid);
        const band = String(c.band || "");
        if (band.includes("5")) entry.b5 += 1;
        else if (band.includes("2.4")) entry.b24 += 1;
        else entry.other += 1;
      }
      const rows = [...bySsid.values()].sort((a, b) => (b.b5 + b.b24 + b.other) - (a.b5 + a.b24 + a.other));
      const maxVal = Math.max(1, ...rows.map((r) => r.b5 + r.b24 + r.other));
      root.innerHTML = `
        <div class="chart-legend">
          <span class="legend-item"><span class="legend-swatch" style="background:var(--accent)"></span>5 GHz</span>
          <span class="legend-item"><span class="legend-swatch" style="background:var(--warn)"></span>2.4 GHz</span>
        </div>
        <div class="hbar-list">
          ${rows
            .map((r) => {
              const total = r.b5 + r.b24 + r.other;
              const p5 = Math.round((r.b5 / maxVal) * 100);
              const p24 = Math.round(((r.b24 + r.other) / maxVal) * 100);
              return `<div class="hbar-row">
                <div class="hbar-meta">
                  <span class="hbar-label"><span class="hbar-label-text">${esc(r.ssid)}</span></span>
                  <span class="hbar-nums">${total} total (${r.b5} 5G · ${r.b24} 2.4G)</span>
                </div>
                <div class="hbar-track">
                  <div class="hbar-fill-allow" style="width:${p5}%"></div>
                  <div class="hbar-fill-warn" style="width:${p24}%"></div>
                </div>
              </div>`;
            })
            .join("")}
        </div>`;
      return;
    }

    if (desc) desc.textContent = "Allowed vs blocked traffic events per user or device.";
    const trafficEvents = state.events.filter((e) => e.kind === "allow" || isBlockEvent(e));
    if (!trafficEvents.length) {
      if (!state.devices.length && !state.accounts.length) {
        root.innerHTML = `<div class="dash-empty">No user or device activity recorded yet.</div>`;
        return;
      }
      const entities = [
        ...state.devices.map((d) => ({
          name: d.name || d.client,
          policies: (d.profile_names && d.profile_names.length) ? d.profile_names.length : (d.profile_name ? 1 : 0),
          blocks: (d.blocked_categories || []).length,
          tag: "Device",
        })),
        ...state.accounts.map((a) => ({
          name: a.username,
          policies: a.profile_name ? 1 : 0,
          blocks: 0,
          tag: "User",
        })),
      ].slice(0, 6);
      const maxP = Math.max(1, ...entities.map((x) => x.policies + x.blocks));
      root.innerHTML = `
        <div class="chart-legend">
          <span class="legend-item"><span class="legend-swatch" style="background:var(--accent)"></span>Allowed Policies</span>
          <span class="legend-item"><span class="legend-swatch" style="background:var(--danger)"></span>Blocked Categories</span>
          <span class="muted small">(No allow/block logs yet; showing configured rules)</span>
        </div>
        <div class="hbar-list">
          ${entities
            .map((x) => {
              const pPct = Math.round((x.policies / maxP) * 100);
              const bPct = Math.round((x.blocks / maxP) * 100);
              return `<div class="hbar-row">
                <div class="hbar-meta">
                  <span class="hbar-label"><span class="badge badge-info">${x.tag}</span><span class="hbar-label-text">${esc(x.name)}</span></span>
                  <span class="hbar-nums">${x.policies} allow · ${x.blocks} block</span>
                </div>
                <div class="hbar-track">
                  <div class="hbar-fill-allow" style="width:${pPct}%"></div>
                  <div class="hbar-fill-block" style="width:${bPct}%"></div>
                </div>
              </div>`;
            })
            .join("")}
        </div>`;
      return;
    }

    const byUser = new Map();
    for (const e of trafficEvents) {
      const label = resolveUserLabel(e);
      if (!byUser.has(label)) byUser.set(label, { label, allow: 0, block: 0 });
      const row = byUser.get(label);
      if (e.kind === "allow") row.allow += 1;
      else row.block += 1;
    }
    const rows = [...byUser.values()]
      .sort((a, b) => (b.allow + b.block) - (a.allow + a.block))
      .slice(0, 7);
    const maxVal = Math.max(1, ...rows.map((r) => r.allow + r.block));
    root.innerHTML = `
      <div class="chart-legend">
        <span class="legend-item"><span class="legend-swatch" style="background:var(--ok)"></span>Allowed</span>
        <span class="legend-item"><span class="legend-swatch" style="background:var(--danger)"></span>Blocked / Dropped</span>
      </div>
      <div class="hbar-list">
        ${rows
          .map((r) => {
            const aPct = Math.round((r.allow / maxVal) * 100);
            const bPct = Math.round((r.block / maxVal) * 100);
            return `<div class="hbar-row" title="${esc(r.label)}: ${r.allow} allowed, ${r.block} blocked">
              <div class="hbar-meta">
                <span class="hbar-label"><span class="hbar-label-text">${esc(r.label)}</span></span>
                <span class="hbar-nums">${r.allow} allow · ${r.block} block</span>
              </div>
              <div class="hbar-track">
                <div class="hbar-fill-ok" style="width:${aPct}%"></div>
                <div class="hbar-fill-block" style="width:${bPct}%"></div>
              </div>
            </div>`;
          })
          .join("")}
      </div>`;
  }

  function renderTrafficPosture() {
    const root = $("traffic-posture-body");
    if (!root) return;
    const total = state.events.length;
    if (!total) {
      root.innerHTML = `<div class="dash-empty">No activity logs reported yet. Once clients browse through an AP, allow/block posture appears here.</div>`;
      return;
    }
    const allow = state.events.filter((e) => e.kind === "allow").length;
    const block = state.events.filter(isBlockEvent).length;
    const other = Math.max(0, total - allow - block);

    const r = 44;
    const circ = 2 * Math.PI * r;
    const allowLen = (allow / total) * circ;
    const blockLen = (block / total) * circ;
    const otherLen = (other / total) * circ;

    // 12 chronological buckets across the loaded window
    const sorted = [...state.events].sort((a, b) => (a.ts || 0) - (b.ts || 0));
    const minTs = sorted[0]?.ts || 0;
    const maxTs = sorted[sorted.length - 1]?.ts || minTs;
    const span = Math.max(1, maxTs - minTs);
    const buckets = Array.from({ length: 12 }, () => ({ allow: 0, block: 0, other: 0 }));
    for (const e of sorted) {
      const idx = span <= 1 ? 11 : Math.min(11, Math.floor((((e.ts || minTs) - minTs) / span) * 12));
      if (e.kind === "allow") buckets[idx].allow += 1;
      else if (isBlockEvent(e)) buckets[idx].block += 1;
      else buckets[idx].other += 1;
    }
    const maxB = Math.max(1, ...buckets.map((b) => b.allow + b.block + b.other));

    const minLabel = minTs ? new Date(minTs * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    const maxLabel = maxTs ? new Date(maxTs * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";

    const svgW = 360;
    const svgH = 92;
    const padY = 8;
    const plotH = svgH - padY * 2;
    const stepX = svgW / 11;
    const ptAllow = buckets.map((b, i) => [Number((i * stepX).toFixed(1)), Number((padY + plotH - (b.allow / maxB) * plotH).toFixed(1))]);
    const ptBlock = buckets.map((b, i) => [Number((i * stepX).toFixed(1)), Number((padY + plotH - (b.block / maxB) * plotH).toFixed(1))]);

    const smoothPath = (pts) => {
      if (!pts.length) return "";
      let d = `M ${pts[0][0]} ${pts[0][1]}`;
      for (let i = 1; i < pts.length; i++) {
        const [x0, y0] = pts[i - 1];
        const [x1, y1] = pts[i];
        const cx = Number(((x0 + x1) / 2).toFixed(1));
        d += ` C ${cx} ${y0}, ${cx} ${y1}, ${x1} ${y1}`;
      }
      return d;
    };
    const areaPath = (pts) => `${smoothPath(pts)} L ${svgW} ${svgH} L 0 ${svgH} Z`;
    const allowLine = smoothPath(ptAllow);
    const blockLine = smoothPath(ptBlock);

    root.innerHTML = `
      <div class="posture-layout">
        <div class="donut-wrap" aria-label="Event breakdown donut chart">
          <svg width="120" height="120" viewBox="0 0 120 120">
            <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--bg)" stroke-width="14" />
            <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--ok)" stroke-width="14"
              stroke-dasharray="${allowLen.toFixed(2)} ${circ.toFixed(2)}" transform="rotate(-90 60 60)" />
            <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--danger)" stroke-width="14"
              stroke-dasharray="${blockLen.toFixed(2)} ${circ.toFixed(2)}"
              stroke-dashoffset="${(-allowLen).toFixed(2)}" transform="rotate(-90 60 60)" />
            <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--border-strong)" stroke-width="14"
              stroke-dasharray="${otherLen.toFixed(2)} ${circ.toFixed(2)}"
              stroke-dashoffset="${(-(allowLen + blockLen)).toFixed(2)}" transform="rotate(-90 60 60)" />
          </svg>
          <div class="donut-center">
            <span class="donut-total">${total}</span>
            <span class="donut-caption">Events</span>
          </div>
        </div>
        <div class="hbar-list">
          <div class="hbar-row">
            <div class="hbar-meta"><span class="hbar-label"><span class="legend-swatch" style="background:var(--ok)"></span>Allowed</span><span class="hbar-nums">${allow} (${Math.round((allow / total) * 100)}%)</span></div>
            <div class="hbar-track"><div class="hbar-fill-ok" style="width:${Math.round((allow / total) * 100)}%"></div></div>
          </div>
          <div class="hbar-row">
            <div class="hbar-meta"><span class="hbar-label"><span class="legend-swatch" style="background:var(--danger)"></span>Blocked / Dropped</span><span class="hbar-nums">${block} (${Math.round((block / total) * 100)}%)</span></div>
            <div class="hbar-track"><div class="hbar-fill-block" style="width:${Math.round((block / total) * 100)}%"></div></div>
          </div>
          <div class="hbar-row">
            <div class="hbar-meta"><span class="hbar-label"><span class="legend-swatch" style="background:var(--border-strong)"></span>Sync &amp; System</span><span class="hbar-nums">${other} (${Math.round((other / total) * 100)}%)</span></div>
            <div class="hbar-track"><div class="hbar-fill-warn" style="background:var(--border-strong);width:${Math.round((other / total) * 100)}%"></div></div>
          </div>
        </div>
      </div>
      <div class="timeline-section">
        <div class="timeline-head">
          <span>Activity Area Chart (Allow vs Block)</span>
          <span class="num">${maxB} peak / bucket</span>
        </div>
        <div class="area-chart-wrap">
          <svg class="area-svg" viewBox="0 0 ${svgW} ${svgH}" preserveAspectRatio="none" aria-label="Allow vs block area chart">
            <defs>
              <linearGradient id="grad-allow" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="var(--ok)" stop-opacity="0.32" />
                <stop offset="100%" stop-color="var(--ok)" stop-opacity="0.02" />
              </linearGradient>
              <linearGradient id="grad-block" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="var(--danger)" stop-opacity="0.32" />
                <stop offset="100%" stop-color="var(--danger)" stop-opacity="0.02" />
              </linearGradient>
            </defs>
            <line class="area-grid-line" x1="0" y1="24" x2="${svgW}" y2="24" />
            <line class="area-grid-line" x1="0" y1="54" x2="${svgW}" y2="54" />
            <line class="area-grid-line" x1="0" y1="84" x2="${svgW}" y2="84" />
            <path d="${areaPath(ptBlock)}" fill="url(#grad-block)" />
            <path d="${blockLine}" fill="none" stroke="var(--danger)" stroke-width="2" />
            <path d="${areaPath(ptAllow)}" fill="url(#grad-allow)" />
            <path d="${allowLine}" fill="none" stroke="var(--ok)" stroke-width="2" />
          </svg>
          <div class="area-axis-row">
            <span>${esc(minLabel)}</span>
            <span>${esc(maxLabel)}</span>
          </div>
        </div>
      </div>`;
  }

  function renderTopDestinations() {
    const root = $("top-dest-body");
    if (!root) return;
    const blockCounts = new Map();
    const allowCounts = new Map();
    for (const e of state.events) {
      const host = extractHostFromMsg(e.message);
      if (!host) continue;
      if (isBlockEvent(e)) blockCounts.set(host, (blockCounts.get(host) || 0) + 1);
      else if (e.kind === "allow") allowCounts.set(host, (allowCounts.get(host) || 0) + 1);
    }
    const topBlocked = [...blockCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    const topAllowed = [...allowCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    const activeFilters = state.webFilters.filter((w) => w.action === "block").slice(0, 5);

    const blockListHtml = topBlocked.length
      ? topBlocked.map(([h, c]) => `<li class="dest-item"><span class="dest-host">${esc(h)}</span><span class="badge badge-off num">${c}</span></li>`).join("")
      : activeFilters.length
      ? activeFilters.map((f) => `<li class="dest-item"><span class="dest-host">${esc(f.name)}</span><span class="badge badge-off num">${f.domain_count || 0} domains</span></li>`).join("")
      : `<li class="dest-item"><span class="muted small">No blocked domains yet</span></li>`;

    const allowListHtml = topAllowed.length
      ? topAllowed.map(([h, c]) => `<li class="dest-item"><span class="dest-host">${esc(h)}</span><span class="badge badge-ok num">${c}</span></li>`).join("")
      : `<li class="dest-item"><span class="muted small">No allowed domains logged yet</span></li>`;

    root.innerHTML = `
      <div class="dest-split">
        <div class="dest-col">
          <h3>${topBlocked.length ? "Top Blocked Domains" : "Active Global Blocklists"}</h3>
          <ul class="dest-list">${blockListHtml}</ul>
        </div>
        <div class="dest-col">
          <h3>Top Allowed Domains</h3>
          <ul class="dest-list">${allowListHtml}</ul>
        </div>
      </div>`;
  }

  function toMb(bytes) {
    return Number(bytes || 0) / (1024 * 1024);
  }

  function fmtMb(bytes) {
    return `${toMb(bytes).toFixed(2)} MB`;
  }

  function exportUsage(format) {
    if (!state.usage.length) {
      toast("No data consumption records to export", "error");
      return;
    }
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const enriched = state.usage.map((u) => ({
      device_name: u.device_name,
      client_mac: u.client_mac,
      client_ip: u.client_ip,
      ap_name: u.ap_name,
      app_name: u.app_name,
      download_mb: Number(toMb(u.rx_bytes).toFixed(3)),
      upload_mb: Number(toMb(u.tx_bytes).toFixed(3)),
      total_mb: Number(toMb(u.rx_bytes + u.tx_bytes).toFixed(3)),
      updated_at: u.updated_at ? new Date(u.updated_at * 1000).toISOString() : "",
    }));
    if (format === "json") {
      downloadFile(`appgate-data-usage-${stamp}.json`, JSON.stringify({ usage: enriched }, null, 2), "application/json");
      toast(`Exported ${enriched.length} usage records as JSON`);
      return;
    }
    const header = ["Device", "MAC", "IP", "AP", "Application", "Download (MB)", "Upload (MB)", "Total (MB)", "Updated"];
    const lines = [
      header.map(csvCell).join(","),
      ...enriched.map((r) =>
        [r.device_name, r.client_mac, r.client_ip, r.ap_name, r.app_name, r.download_mb, r.upload_mb, r.total_mb, r.updated_at]
          .map(csvCell)
          .join(",")
      ),
    ];
    downloadFile(`appgate-data-usage-${stamp}.csv`, lines.join("\r\n"), "text/csv;charset=utf-8");
    toast(`Exported ${enriched.length} usage records as CSV`);
  }

  function parseEventDetail(msg) {
    const text = String(msg || "");
    const arrow = text.match(/->\s*([^\s]+)\s+([A-Z]+):(\d+)/i);
    if (arrow) {
      return {
        dest: arrow[1],
        proto: arrow[2].toUpperCase(),
        port: Number(arrow[3]),
      };
    }
    const host = extractHostFromMsg(text);
    return { dest: host || "-", proto: "-", port: null };
  }

  function formatProtoLabel(proto, port) {
    if (!proto || proto === "-") return "Other";
    const map = { 443: "HTTPS", 80: "HTTP", 53: "DNS", 853: "DoT", 123: "NTP", 5228: "FCM/Push" };
    const tag = port && map[port] ? ` (${map[port]})` : "";
    return port ? `${proto}/${port}${tag}` : proto;
  }

  function renderDeviceDrilldownHtml(r) {
    const mac = String(r.mac || "").toLowerCase();
    const ip = String(r.ip || "").toLowerCase();
    const appRows = state.usage.filter((u) => {
      if (u.app_name === "Wi-Fi Total") return false;
      const uMac = String(u.client_mac || "").toLowerCase();
      const uIp = String(u.client_ip || "").toLowerCase();
      return (mac && uMac === mac) || (ip && uIp === ip);
    });

    const devEvents = state.events.filter((e) => {
      const m = String(e.message || "").toLowerCase();
      return (mac && m.includes(mac)) || (ip && m.includes(ip));
    });

    const protoMap = new Map();
    const blockedMap = new Map();
    for (const e of devEvents) {
      const d = parseEventDetail(e.message);
      const pLabel = formatProtoLabel(d.proto, d.port);
      if (!protoMap.has(pLabel)) protoMap.set(pLabel, { label: pLabel, allow: 0, block: 0 });
      const pr = protoMap.get(pLabel);
      if (e.kind === "allow") pr.allow += 1;
      else if (isBlockEvent(e)) {
        pr.block += 1;
        if (d.dest && d.dest !== "-") {
          blockedMap.set(d.dest, (blockedMap.get(d.dest) || 0) + 1);
        }
      }
    }

    const topProtos = [...protoMap.values()].sort((a, b) => (b.allow + b.block) - (a.allow + a.block)).slice(0, 6);
    const topBlocked = [...blockedMap.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);

    const appHtml = appRows.length
      ? appRows
          .slice(0, 6)
          .map((a) => `<li class="detail-mini-row"><span class="dest-host">${esc(a.app_name)}</span><span class="mono num muted">${toMb(a.rx_bytes + a.tx_bytes).toFixed(2)} MB</span></li>`)
          .join("")
      : `<li class="detail-mini-row"><span class="muted small">No per-app breakdown yet (Wi-Fi Total: ${fmtMb(r.total)})</span></li>`;

    const protoHtml = topProtos.length
      ? topProtos
          .map((p) => `<li class="detail-mini-row"><span class="mono">${esc(p.label)}</span><span class="num muted">${p.allow} ok / ${p.block} blk</span></li>`)
          .join("")
      : `<li class="detail-mini-row"><span class="muted small">No protocol events logged yet</span></li>`;

    const blockedHtml = topBlocked.length
      ? topBlocked
          .map(([dest, cnt]) => `<li class="detail-mini-row"><span class="dest-host">${esc(dest)}</span><span class="badge badge-off num">${cnt}</span></li>`)
          .join("")
      : `<li class="detail-mini-row"><span class="muted small">No blocked destinations logged</span></li>`;

    const logsHtml = devEvents.length
      ? devEvents
          .slice(0, 20)
          .map((e) => {
            const d = parseEventDetail(e.message);
            const kCls = e.kind === "allow" ? "badge-ok" : isBlockEvent(e) ? "badge-off" : "badge-info";
            return `<tr>
              <td class="muted num">${fmtTime(e.ts)}</td>
              <td><span class="badge ${kCls}">${esc(e.kind)}</span></td>
              <td class="mono">${esc(formatProtoLabel(d.proto, d.port))}</td>
              <td class="mono">${esc(d.dest !== "-" ? d.dest : e.message)}</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="4" class="empty-cell">No activity logs recorded for this device yet.</td></tr>`;

    return `
      <div class="usage-device-detail">
        <div class="detail-grid">
          <div class="detail-box">
            <div class="detail-box-head">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>
              <span>Applications &amp; Websites (MB)</span>
            </div>
            <ul class="detail-mini-list">${appHtml}</ul>
          </div>
          <div class="detail-box">
            <div class="detail-box-head">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><path d="M4 17l6-6 4 4 6-6"/><path d="M14 7h6v6"/></svg>
              <span>Protocols &amp; Ports</span>
            </div>
            <ul class="detail-mini-list">${protoHtml}</ul>
          </div>
          <div class="detail-box">
            <div class="detail-box-head">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><path d="M12 3l7 3v6c0 5-3.5 8-7 9-3.5-1-7-4-7-9V6l7-3z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/></svg>
              <span>Blocked Destinations</span>
            </div>
            <ul class="detail-mini-list">${blockedHtml}</ul>
          </div>
        </div>
        <div class="detail-log-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Action</th>
                <th>Protocol</th>
                <th>Destination / Website</th>
              </tr>
            </thead>
            <tbody>${logsHtml}</tbody>
          </table>
        </div>
      </div>`;
  }

  function renderUsageReport() {
    const root = $("usage-report-body");
    const desc = $("usage-report-desc");
    if (!root) return;
    if (!state.usage.length) {
      root.innerHTML = `<div class="dash-empty">No data consumption telemetry reported yet. Once APs push station or proxy counters, per-device and per-application MB totals appear here.</div>`;
      return;
    }

    if (state.dashUsageView === "table") {
      if (desc) desc.textContent = "Detailed download, upload, and total consumption (MB) by device and application.";
      root.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Device</th>
                <th>MAC / IP</th>
                <th>Application</th>
                <th>Download (MB)</th>
                <th>Upload (MB)</th>
                <th>Total (MB)</th>
                <th>AP</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              ${state.usage
                .map((u) => {
                  const idStr = u.client_mac || u.client_ip || "-";
                  return `<tr>
                    <td><strong>${esc(u.device_name || idStr)}</strong></td>
                    <td class="mono muted">${esc(idStr)}</td>
                    <td><span class="badge badge-info">${esc(u.app_name)}</span></td>
                    <td class="mono num">${toMb(u.rx_bytes).toFixed(2)}</td>
                    <td class="mono num">${toMb(u.tx_bytes).toFixed(2)}</td>
                    <td class="mono num"><strong>${toMb(u.rx_bytes + u.tx_bytes).toFixed(2)}</strong></td>
                    <td class="muted">${esc(u.ap_name)}</td>
                    <td class="muted num">${fmtTime(u.updated_at)}</td>
                  </tr>`;
                })
                .join("")}
            </tbody>
          </table>
        </div>`;
      return;
    }

    const byKey = new Map();
    if (state.dashUsageView === "device") {
      if (desc) desc.textContent = "Total download and upload volume (MB) per device. Click a device to inspect apps, protocols, and blocked logs.";
      for (const u of state.usage) {
        const key = u.client_mac || u.client_ip || u.device_name || "unknown";
        if (!byKey.has(key)) {
          byKey.set(key, {
            key,
            label: u.device_name || key,
            mac: u.client_mac || "",
            ip: u.client_ip || "",
            wifiRx: 0,
            wifiTx: 0,
            appRx: 0,
            appTx: 0,
            apps: new Set(),
          });
        }
        const row = byKey.get(key);
        if (!row.mac && u.client_mac) row.mac = u.client_mac;
        if (!row.ip && u.client_ip) row.ip = u.client_ip;
        if (u.app_name === "Wi-Fi Total") {
          row.wifiRx += Number(u.rx_bytes || 0);
          row.wifiTx += Number(u.tx_bytes || 0);
        } else {
          row.appRx += Number(u.rx_bytes || 0);
          row.appTx += Number(u.tx_bytes || 0);
          row.apps.add(u.app_name);
        }
      }
      const rows = [...byKey.values()]
        .map((r) => {
          const rx = r.wifiRx > 0 ? r.wifiRx : r.appRx;
          const tx = r.wifiTx > 0 ? r.wifiTx : r.appTx;
          return { ...r, rx, tx, total: rx + tx, sub: r.apps.size ? `${r.apps.size} app${r.apps.size === 1 ? "" : "s"}` : "Wi-Fi total" };
        })
        .sort((a, b) => b.total - a.total)
        .slice(0, 8);
      const maxVal = Math.max(1, ...rows.map((r) => r.total));
      root.innerHTML = `
        <div class="chart-legend">
          <span class="legend-item"><span class="legend-swatch" style="background:var(--accent)"></span>Download (MB)</span>
          <span class="legend-item"><span class="legend-swatch" style="background:var(--warn)"></span>Upload (MB)</span>
        </div>
        <div class="hbar-list">
          ${rows
            .map((r) => {
              const dPct = Math.round((r.rx / maxVal) * 100);
              const uPct = Math.round((r.tx / maxVal) * 100);
              const isOpen = state.expandedDeviceKey === r.key;
              return `<div class="usage-device-item ${isOpen ? "open" : ""}">
                <button class="usage-device-trigger" type="button" data-device-key="${esc(r.key)}" aria-expanded="${isOpen}">
                  <div class="hbar-meta" style="width:100%">
                    <span class="hbar-label">
                      <svg class="usage-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>
                      <span class="hbar-label-text">${esc(r.label)}</span>
                      <span class="muted small">(${r.sub})</span>
                    </span>
                    <span class="hbar-nums">${toMb(r.rx).toFixed(2)} down · ${toMb(r.tx).toFixed(2)} up · <strong>${fmtMb(r.total)}</strong></span>
                  </div>
                  <div class="hbar-track">
                    <div class="hbar-fill-allow" style="width:${dPct}%"></div>
                    <div class="hbar-fill-warn" style="width:${uPct}%"></div>
                  </div>
                </button>
                ${isOpen ? renderDeviceDrilldownHtml(r) : ""}
              </div>`;
            })
            .join("")}
        </div>`;
      root.querySelectorAll(".usage-device-trigger").forEach((btn) => {
        btn.onclick = () => {
          const k = btn.dataset.deviceKey;
          state.expandedDeviceKey = state.expandedDeviceKey === k ? null : k;
          renderUsageReport();
        };
      });
      return;
    }

    if (desc) desc.textContent = "Total download and upload volume (MB) grouped by application.";
    const appRecords = state.usage.filter((u) => u.app_name !== "Wi-Fi Total");
    if (!appRecords.length) {
      root.innerHTML = `<div class="dash-empty">No per-application usage recorded yet. Per-app counters populate automatically from AP conntrack/DNS and proxy traffic.</div>`;
      return;
    }
    for (const u of appRecords) {
      const app = u.app_name || "Unknown";
      if (!byKey.has(app)) byKey.set(app, { label: app, rx: 0, tx: 0, devices: new Set() });
      const row = byKey.get(app);
      row.rx += Number(u.rx_bytes || 0);
      row.tx += Number(u.tx_bytes || 0);
      row.devices.add(u.client_mac || u.client_ip || u.device_name);
    }
    const rows = [...byKey.values()]
      .map((r) => ({ ...r, total: r.rx + r.tx }))
      .sort((a, b) => b.total - a.total)
      .slice(0, 8);
    const maxVal = Math.max(1, ...rows.map((r) => r.total));
    root.innerHTML = `
      <div class="chart-legend">
        <span class="legend-item"><span class="legend-swatch" style="background:var(--accent)"></span>Download (MB)</span>
        <span class="legend-item"><span class="legend-swatch" style="background:var(--warn)"></span>Upload (MB)</span>
      </div>
      <div class="hbar-list">
        ${rows
          .map((r) => {
            const dPct = Math.round((r.rx / maxVal) * 100);
            const uPct = Math.round((r.tx / maxVal) * 100);
            return `<div class="hbar-row" title="${esc(r.label)}: ${fmtMb(r.rx)} down, ${fmtMb(r.tx)} up">
              <div class="hbar-meta">
                <span class="hbar-label"><span class="hbar-label-text">${esc(r.label)}</span><span class="muted small">(${r.devices.size} device${r.devices.size === 1 ? "" : "s"})</span></span>
                <span class="hbar-nums">${toMb(r.rx).toFixed(2)} down · ${toMb(r.tx).toFixed(2)} up · <strong>${fmtMb(r.total)}</strong></span>
              </div>
              <div class="hbar-track">
                <div class="hbar-fill-allow" style="width:${dPct}%"></div>
                <div class="hbar-fill-warn" style="width:${uPct}%"></div>
              </div>
            </div>`;
          })
          .join("")}
      </div>`;
  }

  function computeSecurityAnalytics() {
    const blockedEvents = state.events.filter(isBlockEvent);
    const totalTraffic = state.events.filter((e) => e.kind === "allow" || isBlockEvent(e)).length;
    const blockPct = totalTraffic ? Math.round((blockedEvents.length / totalTraffic) * 100) : 0;

    // 1. Blocked Connection Analysis (by rule & port + targets)
    const ruleCounts = new Map([
      ["Default-Deny (appgate-drop)", 0],
      ["Device Blocklist (appgate-block-dev)", 0],
      ["Global Web Filter (appgate-block-web)", 0],
      ["Proxy / Auth Denied", 0],
    ]);
    const portCounts = new Map();
    const targetCounts = new Map();
    const sourceMap = new Map();

    for (const e of blockedEvents) {
      const msg = String(e.message || "");
      const mLow = msg.toLowerCase();
      if (mLow.includes("appgate-block-dev")) ruleCounts.set("Device Blocklist (appgate-block-dev)", ruleCounts.get("Device Blocklist (appgate-block-dev)") + 1);
      else if (mLow.includes("appgate-block-web")) ruleCounts.set("Global Web Filter (appgate-block-web)", ruleCounts.get("Global Web Filter (appgate-block-web)") + 1);
      else if (mLow.includes("proxy") || mLow.includes("403") || mLow.includes("407") || mLow.includes("auth")) ruleCounts.set("Proxy / Auth Denied", ruleCounts.get("Proxy / Auth Denied") + 1);
      else ruleCounts.set("Default-Deny (appgate-drop)", ruleCounts.get("Default-Deny (appgate-drop)") + 1);

      const d = parseEventDetail(msg);
      const pLabel = formatProtoLabel(d.proto, d.port);
      if (pLabel !== "Other") portCounts.set(pLabel, (portCounts.get(pLabel) || 0) + 1);
      if (d.dest && d.dest !== "-") targetCounts.set(d.dest, (targetCounts.get(d.dest) || 0) + 1);

      const macMatch = msg.match(/\(([0-9a-f]{2}(?::[0-9a-f]{2}){5})\)/i);
      const ipMatch = msg.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
      const srcKey = (macMatch ? macMatch[1].toLowerCase() : "") || (ipMatch ? ipMatch[1] : "") || resolveUserLabel(e);
      if (!sourceMap.has(srcKey)) {
        sourceMap.set(srcKey, {
          key: srcKey,
          ip: ipMatch ? ipMatch[1] : "-",
          mac: macMatch ? macMatch[1].toLowerCase() : "",
          device: resolveUserLabel(e),
          count: 0,
          ports: new Set(),
          lastTs: e.ts || 0,
        });
      }
      const s = sourceMap.get(srcKey);
      s.count += 1;
      if (d.port) s.ports.add(`${d.proto}/${d.port}`);
      if ((e.ts || 0) > s.lastTs) s.lastTs = e.ts || 0;
    }

    // 2. DNS & Protocol Anomaly Detection
    const anomalies = [];
    const seenAnom = new Set();
    const dohHosts = new Set(["dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com"]);
    for (const e of state.events) {
      const d = parseEventDetail(e.message);
      if (d.port === 853) {
        const k = `dot:${d.dest}`;
        if (!seenAnom.has(k)) {
          seenAnom.add(k);
          anomalies.push({ type: "DoT Bypass Probe", indicator: `${d.dest} (${d.proto}/853)`, severity: "high", detail: "Encrypted DNS over TLS attempt" });
        }
      } else if (d.proto === "UDP" && d.port === 443) {
        const k = `quic:${d.dest}`;
        if (!seenAnom.has(k)) {
          seenAnom.add(k);
          anomalies.push({ type: "QUIC / HTTP3 Probe", indicator: `${d.dest} (UDP/443)`, severity: "medium", detail: "QUIC bypasses TCP proxy inspection" });
        }
      }
    }
    for (const u of state.usage) {
      const app = String(u.app_name || "").toLowerCase();
      if (!app || app === "wi-fi total") continue;
      if (dohHosts.has(app)) {
        const k = `doh:${app}`;
        if (!seenAnom.has(k)) {
          seenAnom.add(k);
          anomalies.push({ type: "DoH Resolver Traffic", indicator: `${app} (${u.device_name})`, severity: "high", detail: "Known DNS-over-HTTPS provider" });
        }
      } else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(app)) {
        const k = `rawip:${app}`;
        if (!seenAnom.has(k)) {
          seenAnom.add(k);
          anomalies.push({ type: "Direct-to-IP Flow", indicator: `${app} (${u.device_name})`, severity: "medium", detail: "Connection bypassed DNS resolution" });
        }
      } else if (app.length > 32 || (app.split(".").length >= 5)) {
        const k = `entropy:${app}`;
        if (!seenAnom.has(k)) {
          seenAnom.add(k);
          anomalies.push({ type: "Long / High-Depth Domain", indicator: `${app} (${u.device_name})`, severity: "low", detail: "Unusually long or deeply nested hostname" });
        }
      }
    }

    // 3. Device Risk Scores (0-100)
    const ruleSet = new Set(state.devices.filter((d) => d.enabled).map((d) => String(d.client || "").toLowerCase()));
    const ipToMac = new Map();
    const devMap = new Map();
    const ensureDev = (key, label, mac, ip, covered) => {
      if (!devMap.has(key)) {
        devMap.set(key, { key, label, mac, ip, allow: 0, block: 0, dotOrQuic: 0, covered });
      }
      return devMap.get(key);
    };
    for (const c of state.clients) {
      const mac = String(c.mac || "").toLowerCase();
      const ip = String(c.ip || "").toLowerCase();
      if (ip && mac) ipToMac.set(ip, mac);
      const covered = ruleSet.has(mac) || ruleSet.has(ip);
      ensureDev(mac || ip, c.hostname || mac || ip, mac, ip, covered);
    }
    for (const e of state.events) {
      if (e.kind !== "allow" && !isBlockEvent(e)) continue;
      const msg = String(e.message || "");
      const macMatch = msg.match(/\(([0-9a-f]{2}(?::[0-9a-f]{2}){5})\)/i);
      const ipMatch = msg.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
      const ip = ipMatch ? ipMatch[1] : "";
      const mac = (macMatch ? macMatch[1].toLowerCase() : "") || (ip ? ipToMac.get(ip) || "" : "");
      const key = mac || ip || resolveUserLabel(e);
      const covered = ruleSet.has(mac) || ruleSet.has(ip);
      const row = ensureDev(key, resolveUserLabel(e), mac, ip, covered);
      if (e.kind === "allow") row.allow += 1;
      else row.block += 1;
      const d = parseEventDetail(msg);
      if (d.port === 853 || (d.proto === "UDP" && d.port === 443)) row.dotOrQuic += 1;
    }

    const riskRows = [...devMap.values()].map((d) => {
      const tot = d.allow + d.block;
      const bRate = tot ? d.block / tot : 0;
      let score = 0;
      const factors = [];
      if (d.block >= 50) { score += 35; factors.push(`${d.block} blocked flows`); }
      else if (d.block >= 10) { score += 20; factors.push(`${d.block} blocked flows`); }
      else if (d.block > 0) { score += 8; factors.push(`${d.block} blocked`); }
      if (bRate >= 0.8 && tot >= 5) { score += 25; factors.push(`${Math.round(bRate * 100)}% block rate`); }
      else if (bRate >= 0.4 && tot >= 5) { score += 12; factors.push(`${Math.round(bRate * 100)}% block rate`); }
      if (d.dotOrQuic > 0) { score += 20; factors.push(`${d.dotOrQuic} DoT/QUIC probe(s)`); }
      if (!d.covered) { score += 15; factors.push("No Device Rule"); }
      score = Math.min(100, score);
      const tier = score >= 65 ? "High" : score >= 30 ? "Medium" : "Low";
      return { ...d, total: tot, score, tier, factors: factors.length ? factors : ["Normal posture"] };
    }).sort((a, b) => b.score - a.score);

    // 4. Security Event Alerts
    const alerts = [];
    for (const r of riskRows) {
      if (r.score >= 65) {
        alerts.push({
          severity: "High",
          title: `High-risk device posture: ${r.label} (score ${r.score}/100)`,
          detail: `${r.factors.join(", ")}. Review Device Rules or inspect blocked targets.`,
        });
      } else if (r.block >= 20) {
        alerts.push({
          severity: "Medium",
          title: `Repeated blocked connections from ${r.label}`,
          detail: `${r.block} outbound connections dropped in the current log window.`,
        });
      }
    }
    for (const a of anomalies.slice(0, 4)) {
      alerts.push({
        severity: a.severity === "high" ? "High" : "Medium",
        title: `${a.type}: ${a.indicator}`,
        detail: a.detail,
      });
    }
    const curVer = state.site?.config_version ?? 1;
    const outSync = state.aps.filter((a) => curVer > 0 && (a.applied_version || 0) < curVer);
    if (outSync.length) {
      alerts.push({
        severity: "Medium",
        title: `Policy out of sync on ${outSync.map((a) => a.name).join(", ")}`,
        detail: "AP has not yet applied the latest compiled security policy.",
      });
    }

    return {
      blockedEvents,
      blockPct,
      ruleCounts,
      portCounts,
      targetCounts,
      sources: [...sourceMap.values()].sort((a, b) => b.count - a.count),
      anomalies,
      riskRows,
      alerts,
    };
  }

  function exportSecurityReport(format) {
    const data = computeSecurityAnalytics();
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    if (format === "json") {
      downloadFile(
        `appgate-security-report-${stamp}.json`,
        JSON.stringify({ alerts: data.alerts, device_risks: data.riskRows, dns_anomalies: data.anomalies, unauthorized_sources: data.sources }, null, 2),
        "application/json"
      );
      toast("Exported Security Analytics report as JSON");
      return;
    }
    const header = ["Device", "MAC", "IP", "Risk Score", "Tier", "Blocked", "Allowed", "Risk Factors"];
    const lines = [
      header.map(csvCell).join(","),
      ...data.riskRows.map((r) => [r.label, r.mac, r.ip, r.score, r.tier, r.block, r.allow, r.factors.join("; ")].map(csvCell).join(",")),
    ];
    downloadFile(`appgate-security-report-${stamp}.csv`, lines.join("\r\n"), "text/csv;charset=utf-8");
    toast("Exported Security Analytics report as CSV");
  }

  function renderSecurityAnalytics() {
    const bodyAlerts = $("sec-alerts-body");
    if (!bodyAlerts) return;
    const data = computeSecurityAnalytics();

    $("nav-cnt-sec").textContent = data.alerts.length;
    $("sec-kpi-blocked").textContent = data.blockedEvents.length;
    $("sec-kpi-blocked-sub").textContent = `${data.blockPct}% of recent traffic`;
    $("sec-kpi-unauth").textContent = data.blockedEvents.length;
    $("sec-kpi-unauth-sub").textContent = `Unique sources: ${data.sources.length}`;
    $("sec-kpi-dns").textContent = data.anomalies.length;
    $("sec-kpi-alerts").textContent = data.alerts.length;

    bodyAlerts.innerHTML = data.alerts.length
      ? `<div class="sec-alert-list">${data.alerts
          .map((a) => {
            const cls = a.severity === "High" ? "badge-off" : "badge-warn";
            return `<div class="sec-alert-row">
              <div class="sec-alert-main">
                <span class="sec-alert-title">${esc(a.title)}</span>
                <span class="sec-alert-desc">${esc(a.detail)}</span>
              </div>
              <span class="badge ${cls}">${esc(a.severity)}</span>
            </div>`;
          })
          .join("")}</div>`
      : `<div class="dash-empty">No active security alerts. All observed devices and DNS flows are within normal policy posture.</div>`;

    const blkRoot = $("sec-blocked-body");
    if (blkRoot) {
      if (!data.blockedEvents.length) {
        blkRoot.innerHTML = `<div class="dash-empty">No blocked connections recorded in the current window.</div>`;
      } else if (state.secBlkView === "targets") {
        const targets = [...data.targetCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 7);
        const maxT = Math.max(1, ...targets.map((x) => x[1]));
        blkRoot.innerHTML = `<div class="hbar-list">${targets
          .map(([t, c]) => `<div class="hbar-row">
            <div class="hbar-meta"><span class="hbar-label"><span class="dest-host">${esc(t)}</span></span><span class="hbar-nums">${c} blocked</span></div>
            <div class="hbar-track"><div class="hbar-fill-block" style="width:${Math.round((c / maxT) * 100)}%"></div></div>
          </div>`)
          .join("")}</div>`;
      } else {
        const rules = [...data.ruleCounts.entries()].filter((x) => x[1] > 0);
        const ports = [...data.portCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
        const maxR = Math.max(1, ...rules.map((x) => x[1]));
        blkRoot.innerHTML = `
          <div class="hbar-list">
            ${rules
              .map(([name, c]) => `<div class="hbar-row">
                <div class="hbar-meta"><span class="hbar-label"><span class="hbar-label-text">${esc(name)}</span></span><span class="hbar-nums">${c}</span></div>
                <div class="hbar-track"><div class="hbar-fill-block" style="width:${Math.round((c / maxR) * 100)}%"></div></div>
              </div>`)
              .join("")}
          </div>
          ${ports.length ? `<div class="timeline-section"><div class="timeline-head"><span>Top Blocked Ports</span></div><div class="tag-list">${ports.map(([p, c]) => `<span class="badge badge-off num">${esc(p)}: ${c}</span>`).join("")}</div></div>` : ""}`;
      }
    }

    const dnsRoot = $("sec-dns-body");
    if (dnsRoot) {
      dnsRoot.innerHTML = data.anomalies.length
        ? `<div class="sec-alert-list">${data.anomalies
            .slice(0, 6)
            .map((a) => {
              const cls = a.severity === "high" ? "badge-off" : a.severity === "medium" ? "badge-warn" : "badge-info";
              return `<div class="sec-alert-row">
                <div class="sec-alert-main">
                  <span class="sec-alert-title">${esc(a.type)}</span>
                  <span class="sec-alert-desc mono">${esc(a.indicator)}</span>
                </div>
                <span class="badge ${cls}">${esc(a.severity)}</span>
              </div>`;
            })
            .join("")}</div>`
        : `<div class="dash-empty">No DNS bypasses (DoT/DoH), raw-IP flows, or suspicious domain patterns detected.</div>`;
    }

    const riskBody = $("sec-risk-body");
    if (riskBody) {
      riskBody.innerHTML = data.riskRows.length
        ? data.riskRows
            .map((r) => {
              const fillCls = r.score >= 65 ? "risk-fill-high" : r.score >= 30 ? "risk-fill-med" : "risk-fill-low";
              const bCls = r.score >= 65 ? "badge-off" : r.score >= 30 ? "badge-warn" : "badge-ok";
              const idStr = r.mac || r.ip || "-";
              return `<tr>
                <td><strong>${esc(r.label)}</strong></td>
                <td class="mono muted">${esc(idStr)}</td>
                <td>
                  <div class="risk-cell">
                    <div class="risk-bar"><div class="${fillCls}" style="width:${r.score}%"></div></div>
                    <span class="badge ${bCls} num">${r.score} (${r.tier})</span>
                  </div>
                </td>
                <td class="mono num">${r.block} / ${r.total}</td>
                <td class="muted small">${esc(r.factors.join(", "))}</td>
                <td>${r.mac ? `<button class="btn btn-ghost btn-sm" type="button" data-allow-client-mac="${esc(r.mac)}" data-allow-client-name="${esc(r.label)}">Manage Rule</button>` : `<span class="muted small">-</span>`}</td>
              </tr>`;
            })
            .join("")
        : `<tr><td colspan="6" class="empty-cell">No devices observed yet.</td></tr>`;
    }

    const unauthBody = $("sec-unauth-body");
    if (unauthBody) {
      unauthBody.innerHTML = data.sources.length
        ? data.sources
            .slice(0, 12)
            .map((s) => `<tr>
              <td class="mono">${esc(s.ip)}${s.mac ? ` (${esc(s.mac)})` : ""}</td>
              <td><strong>${esc(s.device)}</strong></td>
              <td class="mono num"><span class="badge badge-off">${s.count}</span></td>
              <td class="mono muted">${esc([...s.ports].slice(0, 5).join(", ") || "-")}</td>
              <td class="muted num">${fmtTime(s.lastTs)}</td>
            </tr>`)
            .join("")
        : `<tr><td colspan="5" class="empty-cell">No unauthorized connection attempts recorded.</td></tr>`;
    }
  }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function updateHealthBanner(onlineApsArg, outOfSyncArg) {
    const alertBanner = $("sync-alert-banner");
    if (!alertBanner) return;
    const curVer = state.site?.config_version || 0;
    const onlineAps = onlineApsArg ?? state.aps.filter((a) => a.online).length;
    const outOfSync = outOfSyncArg ?? state.aps.filter((a) => curVer > 0 && (a.applied_version || 0) < curVer);
    const nowSec = Math.floor(Date.now() / 1000);
    const newestSeen = state.aps.reduce((m, a) => Math.max(m, a.last_seen_at || 0), 0);
    const isStale = state.aps.length > 0 && newestSeen > 0 && (nowSec - newestSeen) > 180;

    alertBanner.classList.remove("alert-warn", "alert-danger");
    if (state.lastError) {
      alertBanner.textContent = `API request failed: ${state.lastError}. Displayed telemetry may be stale.`;
      alertBanner.classList.add("alert-danger");
      alertBanner.classList.remove("hidden");
      return;
    }
    if (state.aps.length > 0 && onlineAps === 0) {
      alertBanner.textContent = `All ${state.aps.length} enrolled AP${state.aps.length === 1 ? "" : "s"} are offline. Check AP connectivity and appgate-sync.`;
      alertBanner.classList.add("alert-danger");
      alertBanner.classList.remove("hidden");
      return;
    }
    if (outOfSync.length) {
      const names = outOfSync.map((a) => a.name).join(", ");
      const msg = `Configuration out of sync on ${outOfSync.length} AP${outOfSync.length === 1 ? "" : "s"} (${names}). Waiting for AP sync poll.`;
      alertBanner.textContent = msg;
      alertBanner.classList.add("alert-warn");
      alertBanner.classList.remove("hidden");
      const key = `${curVer}:${names}`;
      if (lastSyncAlertKey !== key) {
        lastSyncAlertKey = key;
        toast(msg, "error");
      }
      return;
    }
    if (isStale) {
      alertBanner.textContent = "Telemetry is stale — no AP heartbeat received in the last 3 minutes.";
      alertBanner.classList.add("alert-warn");
      alertBanner.classList.remove("hidden");
      return;
    }
    alertBanner.classList.add("hidden");
    alertBanner.textContent = "";
    lastSyncAlertKey = "";
  }

  function ensureChart(elId, existing) {
    const el = $(elId);
    if (!el || typeof echarts === "undefined") return null;
    if (existing && !existing.isDisposed()) return existing;
    const chart = echarts.init(el);
    if (typeof ResizeObserver !== "undefined" && !chartObservers.has(el)) {
      const ro = new ResizeObserver(useDebounce(() => {
        if (!chart.isDisposed()) chart.resize();
      }, 100));
      ro.observe(el);
      chartObservers.set(el, ro);
    }
    return chart;
  }

  function getTimeFilteredEvents() {
    if (state.timeWin === "all") return state.events;
    const cutoffSec = state.timeWin === "1h" ? 3600 : 86400;
    const nowSec = state.timeseries?.server_now || Math.floor(Date.now() / 1000);
    return state.events.filter((e) => (e.ts || 0) >= nowSec - cutoffSec);
  }

  function renderNocCharts() {
    if (typeof echarts === "undefined") {
      for (const id of ["ec-traffic-area", "ec-entity-bar", "ec-sec-donut", "ec-app-bar"]) {
        const box = $(id);
        if (box) box.innerHTML = `<div class="chart-unavailable">Chart library unavailable.</div>`;
      }
      return;
    }
    const textMuted = cssVar("--muted") || "#8B9CAF";
    const textMain = cssVar("--text") || "#E6EDF5";
    const borderCol = cssVar("--border") || "#263342";
    const colAccent = cssVar("--accent") || "#19B6A0";
    const colOk = cssVar("--ok") || "#35C98A";
    const colWarn = cssVar("--warn") || "#E7A746";
    const colDanger = cssVar("--danger") || "#E15B65";
    const surfaceCol = cssVar("--surface") || "#111923";

    // 1. Network Traffic Analytics (Throughput/Volume MB OR Events Area Chart)
    ecTraffic = ensureChart("ec-traffic-area", ecTraffic);
    if (ecTraffic) {
      const tDesc = $("traffic-chart-desc");
      if (state.trafficMode === "volume") {
        if (tDesc) tDesc.textContent = "Actual download vs upload volume (MB) across top applications and devices.";
        const appMap = new Map();
        for (const u of state.usage) {
          if (u.app_name === "Wi-Fi Total") continue;
          if (!appMap.has(u.app_name)) appMap.set(u.app_name, { rx: 0, tx: 0 });
          const r = appMap.get(u.app_name);
          r.rx += toMb(u.rx_bytes);
          r.tx += toMb(u.tx_bytes);
        }
        let rows = [...appMap.entries()].sort((a, b) => (b[1].rx + b[1].tx) - (a[1].rx + a[1].tx)).slice(0, 7);
        if (!rows.length) {
          for (const u of state.usage) {
            const lbl = u.device_name || u.client_mac || "Device";
            if (!appMap.has(lbl)) appMap.set(lbl, { rx: 0, tx: 0 });
            const r = appMap.get(lbl);
            r.rx += toMb(u.rx_bytes);
            r.tx += toMb(u.tx_bytes);
          }
          rows = [...appMap.entries()].sort((a, b) => (b[1].rx + b[1].tx) - (a[1].rx + a[1].tx)).slice(0, 7);
        }
        const hasUsage = rows.length > 0;
        const xNames = hasUsage ? rows.map((x) => x[0]) : [];
        const dlVals = hasUsage ? rows.map((x) => Number(x[1].rx.toFixed(2))) : [];
        const ulVals = hasUsage ? rows.map((x) => Number(x[1].tx.toFixed(2))) : [];
        ecTraffic.setOption({
          backgroundColor: "transparent",
          animationDuration: 320,
          tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfaceCol, borderColor: borderCol, textStyle: { color: textMain, fontSize: 12 } },
          legend: { show: hasUsage, bottom: 0, textStyle: { color: textMuted, fontSize: 11 }, data: ["Download (MB)", "Upload (MB)"] },
          grid: { left: 46, right: 14, top: 14, bottom: 36 },
          xAxis: { type: "category", data: xNames, axisLabel: { color: textMuted, fontSize: 11 }, axisLine: { lineStyle: { color: borderCol } } },
          yAxis: { type: "value", name: "MB", nameTextStyle: { color: textMuted, fontSize: 11 }, splitLine: { lineStyle: { color: borderCol, type: "dashed" } }, axisLabel: { color: textMuted, fontSize: 11 } },
          graphic: hasUsage ? [] : [{ type: "text", left: "center", top: "middle", style: { text: "No traffic volume recorded yet", fill: textMuted, font: "12px 'IBM Plex Sans', sans-serif" } }],
          series: [
            { name: "Download (MB)", type: "bar", barMaxWidth: 26, data: dlVals, itemStyle: { color: colAccent, borderRadius: [3, 3, 0, 0] } },
            { name: "Upload (MB)", type: "bar", barMaxWidth: 26, data: ulVals, itemStyle: { color: colWarn, borderRadius: [3, 3, 0, 0] } },
          ],
        }, true);
      } else {
        const tsBuckets = state.timeseries?.window === state.timeWin ? (state.timeseries?.buckets || []) : null;
        if (tDesc) {
          tDesc.textContent = tsBuckets
            ? "Time-series allowed vs blocked activity events (server-aggregated)."
            : "Time-series allowed vs blocked activity events.";
        }
        let labels = [];
        let allowArr = [];
        let blockArr = [];
        let hasEvents = false;
        if (tsBuckets && tsBuckets.length > 0) {
          hasEvents = (state.timeseries.total_allow + state.timeseries.total_block) > 0;
          if (hasEvents) {
            labels = tsBuckets.map((b) => new Date(b.end_ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
            allowArr = tsBuckets.map((b) => b.allow);
            blockArr = tsBuckets.map((b) => b.block);
          }
        } else if (!tsBuckets) {
          const evs = [...getTimeFilteredEvents()].sort((a, b) => (a.ts || 0) - (b.ts || 0));
          hasEvents = evs.length > 0;
          const minTs = evs[0]?.ts || 0;
          const maxTs = evs[evs.length - 1]?.ts || minTs;
          const span = Math.max(1, maxTs - minTs);
          const nBuckets = 12;
          allowArr = new Array(nBuckets).fill(0);
          blockArr = new Array(nBuckets).fill(0);
          if (hasEvents) {
            for (let i = 0; i < nBuckets; i++) {
              const t = minTs + Math.round((span * i) / (nBuckets - 1));
              labels.push(t ? new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : `T${i + 1}`);
            }
            for (const e of evs) {
              const idx = span <= 1 ? nBuckets - 1 : Math.min(nBuckets - 1, Math.floor((((e.ts || minTs) - minTs) / span) * nBuckets));
              if (e.kind === "allow") allowArr[idx] += 1;
              else if (isBlockEvent(e)) blockArr[idx] += 1;
            }
          }
        }
        ecTraffic.setOption({
          backgroundColor: "transparent",
          animationDuration: 320,
          tooltip: { trigger: "axis", backgroundColor: surfaceCol, borderColor: borderCol, textStyle: { color: textMain, fontSize: 12 } },
          legend: { show: hasEvents, bottom: 0, textStyle: { color: textMuted, fontSize: 11 }, data: ["Allowed", "Blocked"] },
          grid: { left: 36, right: 14, top: 14, bottom: 34 },
          xAxis: { type: "category", boundaryGap: false, data: labels, axisLabel: { color: textMuted, fontSize: 11 }, axisLine: { lineStyle: { color: borderCol } } },
          yAxis: { type: "value", splitLine: { lineStyle: { color: borderCol, type: "dashed" } }, axisLabel: { color: textMuted, fontSize: 11 } },
          graphic: hasEvents ? [] : [{ type: "text", left: "center", top: "middle", style: { text: "No events in selected window", fill: textMuted, font: "12px 'IBM Plex Sans', sans-serif" } }],
          series: [
            {
              name: "Allowed",
              type: "line",
              smooth: true,
              symbol: "none",
              data: allowArr,
              lineStyle: { width: 2, color: colOk },
              itemStyle: { color: colOk },
              areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: "rgba(53,201,138,0.28)" }, { offset: 1, color: "rgba(53,201,138,0.02)" }]) },
            },
            {
              name: "Blocked",
              type: "line",
              smooth: true,
              symbol: "none",
              data: blockArr,
              lineStyle: { width: 2, color: colDanger },
              itemStyle: { color: colDanger },
              areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: "rgba(225,91,101,0.28)" }, { offset: 1, color: "rgba(225,91,101,0.02)" }]) },
            },
          ],
        }, true);
      }
    }

    // 2. AP-Wise & Client-Wise Stacked Bar Chart
    ecEntity = ensureChart("ec-entity-bar", ecEntity);
    if (ecEntity) {
      const desc = $("entity-chart-desc");
      let names = [];
      let allowData = [];
      let blockData = [];
      if (state.entityView === "ap") {
        if (desc) desc.textContent = "Allowed vs blocked events per access point.";
        for (const ap of state.aps) {
          const apEv = state.events.filter((e) => e.ap_name === ap.name);
          names.push(ap.name);
          allowData.push(apEv.filter((e) => e.kind === "allow").length);
          blockData.push(apEv.filter(isBlockEvent).length);
        }
      } else {
        if (desc) desc.textContent = "Allowed vs blocked events per connected client or device.";
        const map = new Map();
        for (const e of state.events) {
          if (e.kind !== "allow" && !isBlockEvent(e)) continue;
          const k = resolveUserLabel(e);
          if (!map.has(k)) map.set(k, { allow: 0, block: 0 });
          const row = map.get(k);
          if (e.kind === "allow") row.allow += 1;
          else row.block += 1;
        }
        const top = [...map.entries()].sort((a, b) => (b[1].allow + b[1].block) - (a[1].allow + a[1].block)).slice(0, 6);
        names = top.map((x) => x[0]);
        allowData = top.map((x) => x[1].allow);
        blockData = top.map((x) => x[1].block);
      }
      ecEntity.setOption({
        backgroundColor: "transparent",
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfaceCol, borderColor: borderCol, textStyle: { color: textMain, fontSize: 12 } },
        legend: { bottom: 0, textStyle: { color: textMuted, fontSize: 11 }, data: ["Allowed", "Blocked"] },
        grid: { left: 40, right: 14, top: 14, bottom: 34 },
        xAxis: { type: "category", data: names.length ? names : ["No Data"], axisLabel: { color: textMuted, fontSize: 11 }, axisLine: { lineStyle: { color: borderCol } } },
        yAxis: { type: "value", splitLine: { lineStyle: { color: borderCol, type: "dashed" } }, axisLabel: { color: textMuted, fontSize: 11 } },
        series: [
          { name: "Allowed", type: "bar", stack: "tot", barMaxWidth: 32, data: allowData.length ? allowData : [0], itemStyle: { color: colOk, borderRadius: [0, 0, 0, 0] } },
          { name: "Blocked", type: "bar", stack: "tot", barMaxWidth: 32, data: blockData.length ? blockData : [0], itemStyle: { color: colDanger, borderRadius: [3, 3, 0, 0] } },
        ],
      }, true);
    }

    // 3. Security Posture Donut Chart
    ecSecDonut = ensureChart("ec-sec-donut", ecSecDonut);
    if (ecSecDonut) {
      const allow = state.events.filter((e) => e.kind === "allow").length;
      const block = state.events.filter(isBlockEvent).length;
      const sync = Math.max(0, state.events.length - allow - block);
      ecSecDonut.setOption({
        backgroundColor: "transparent",
        tooltip: { trigger: "item", backgroundColor: surfaceCol, borderColor: borderCol, textStyle: { color: textMain, fontSize: 12 } },
        legend: { orient: "vertical", right: 8, top: "middle", textStyle: { color: textMuted, fontSize: 12 } },
        series: [
          {
            name: "Events",
            type: "pie",
            radius: ["54%", "78%"],
            center: ["34%", "50%"],
            label: { show: false },
            data: [
              { value: allow, name: `Allowed (${allow})`, itemStyle: { color: colOk } },
              { value: block, name: `Blocked (${block})`, itemStyle: { color: colDanger } },
              { value: sync, name: `Sync/Sys (${sync})`, itemStyle: { color: borderCol } },
            ],
          },
        ],
      }, true);
      const secData = computeSecurityAnalytics();
      const summaryEl = $("sec-posture-summary");
      if (summaryEl) {
        const highRisk = secData.riskRows.filter((r) => r.score >= 65).length;
        const uncovered = secData.riskRows.filter((r) => !r.covered).length;
        summaryEl.innerHTML = `
          <span class="badge badge-info">${secData.alerts.length} active alert${secData.alerts.length === 1 ? "" : "s"}</span>
          <span class="badge ${highRisk ? "badge-off" : "badge-ok"}">${highRisk} high-risk device${highRisk === 1 ? "" : "s"}</span>
          <span class="badge ${uncovered ? "badge-warn" : "badge-ok"}">${uncovered} uncovered client${uncovered === 1 ? "" : "s"}</span>`;
      }
    }

    // 4. Application & Protocol Analytics Bar Chart
    ecAppBar = ensureChart("ec-app-bar", ecAppBar);
    if (ecAppBar) {
      const appDesc = $("app-chart-desc");
      let labels = [];
      let vals = [];
      let unit = "MB";
      let barCol = colAccent;
      if (state.appView === "apps") {
        if (appDesc) appDesc.textContent = "Top applications by cumulative data volume (MB).";
        const map = new Map();
        for (const u of state.usage) {
          if (u.app_name === "Wi-Fi Total") continue;
          map.set(u.app_name, (map.get(u.app_name) || 0) + toMb(Number(u.rx_bytes || 0) + Number(u.tx_bytes || 0)));
        }
        const top = [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
        labels = top.map((x) => x[0]).reverse();
        vals = top.map((x) => Number(x[1].toFixed(2))).reverse();
      } else {
        if (appDesc) appDesc.textContent = "Observed traffic events grouped by protocol and port.";
        unit = "events";
        barCol = colWarn;
        const pMap = new Map();
        for (const e of state.events) {
          const d = parseEventDetail(e.message);
          const lbl = formatProtoLabel(d.proto, d.port);
          if (lbl !== "Other") pMap.set(lbl, (pMap.get(lbl) || 0) + 1);
        }
        const top = [...pMap.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
        labels = top.map((x) => x[0]).reverse();
        vals = top.map((x) => x[1]).reverse();
      }
      ecAppBar.setOption({
        backgroundColor: "transparent",
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, backgroundColor: surfaceCol, borderColor: borderCol, textStyle: { color: textMain, fontSize: 12 } },
        grid: { left: 105, right: 24, top: 10, bottom: 24 },
        xAxis: { type: "value", name: unit, nameTextStyle: { color: textMuted, fontSize: 11 }, splitLine: { lineStyle: { color: borderCol, type: "dashed" } }, axisLabel: { color: textMuted, fontSize: 11 } },
        yAxis: { type: "category", data: labels.length ? labels : ["No data"], axisLabel: { color: textMain, fontSize: 11 }, axisLine: { lineStyle: { color: borderCol } } },
        series: [{ type: "bar", barMaxWidth: 18, data: vals.length ? vals : [0], itemStyle: { color: barCol, borderRadius: [0, 3, 3, 0] } }],
      }, true);
    }
  }

  function showNodeInspector(data) {
    const layout = $("topology-layout");
    const panel = $("topology-inspector");
    if (!layout || !panel) return;
    layout.classList.add("with-inspector");
    panel.classList.remove("hidden");

    let rowsHtml = "";
    let actionHtml = "";
    if (data.kind === "central") {
      rowsHtml = `
        <div class="inspector-k">Role</div><div class="inspector-v">Central Controller</div>
        <div class="inspector-k">APs Online</div><div class="inspector-v num">${state.aps.filter((a) => a.online).length} / ${state.aps.length}</div>
        <div class="inspector-k">Policies</div><div class="inspector-v num">${state.profiles.length} profiles, ${state.devices.length} device rules</div>`;
    } else if (data.kind === "ap") {
      const ap = state.aps.find((a) => String(a.id) === String(data.apId));
      const apClients = state.clients.filter((c) => c.status === "connected" && c.ap_name === ap?.name).length;
      rowsHtml = `
        <div class="inspector-k">Status</div><div class="inspector-v">${stateBadge(ap?.online, "Online", "Offline")}</div>
        <div class="inspector-k">IP Address</div><div class="inspector-v mono">${esc(ap?.last_ip || "-")}</div>
        <div class="inspector-k">Clients</div><div class="inspector-v num">${apClients} connected</div>
        <div class="inspector-k">Active Grants</div><div class="inspector-v mono num">${ap?.active_grants4 || 0} (4t) / ${ap?.active_grants5 || 0} (5t)</div>
        <div class="inspector-k">Sync State</div><div class="inspector-v">${syncBarHtml(ap?.applied_version || 0, state.site?.config_version || 1)}</div>`;
      actionHtml = `<button class="btn btn-ghost btn-sm" type="button" id="insp-goto-aps">Open Access Points</button>`;
    } else if (data.kind === "client") {
      const c = state.clients.find((x) => x.mac === data.mac);
      const dev = state.devices.find((d) => String(d.client || "").toLowerCase() === String(c?.mac || "").toLowerCase() || String(d.client || "").toLowerCase() === String(c?.ip || "").toLowerCase());
      const pols = dev?.profile_names?.length ? dev.profile_names.join(", ") : (dev?.profile_name || "Default-Deny / Extension");
      rowsHtml = `
        <div class="inspector-k">IP / MAC</div><div class="inspector-v mono">${esc(c?.ip || "-")} / ${esc(c?.mac || "-")}</div>
        <div class="inspector-k">AP / Band</div><div class="inspector-v">${esc(c?.ap_name || "-")} (${esc(c?.band || "-")})</div>
        <div class="inspector-k">Vendor</div><div class="inspector-v">${esc(c?.manufacturer || "Unknown")}</div>
        <div class="inspector-k">Policy</div><div class="inspector-v">${esc(pols)}</div>`;
      actionHtml = `<button class="btn btn-primary btn-sm" type="button" data-allow-client-mac="${esc(c?.mac || "")}" data-allow-client-name="${esc(c?.hostname || c?.mac || "")}">Manage Rule</button>`;
    }

    panel.innerHTML = `
      <div class="inspector-head">
        <span class="inspector-title">${esc(data.label)}</span>
        <button class="btn btn-ghost btn-sm" type="button" id="insp-close-btn">Close</button>
      </div>
      <div class="inspector-kv">${rowsHtml}</div>
      ${actionHtml ? `<div class="toolbar">${actionHtml}</div>` : ""}`;

    state.selectedNodeId = data.id || null;
    $("insp-close-btn")?.addEventListener("click", () => {
      state.selectedNodeId = null;
      panel.classList.add("hidden");
      layout.classList.remove("with-inspector");
    });
    $("insp-goto-aps")?.addEventListener("click", () => goToTab("aps"));
  }

  function renderTopology() {
    const el = $("cy-topology");
    const emptyEl = $("topo-empty-state");
    if (!el) return;
    if (typeof cytoscape === "undefined") {
      if (emptyEl) {
        emptyEl.textContent = "Topology graph library unavailable.";
        emptyEl.classList.remove("hidden");
      }
      return;
    }
    const colAccent = cssVar("--accent") || "#19B6A0";
    const colOk = cssVar("--ok") || "#35C98A";
    const colWarn = cssVar("--warn") || "#E7A746";
    const colDanger = cssVar("--danger") || "#E15B65";
    const colText = cssVar("--text") || "#E6EDF5";
    const colBg = cssVar("--surface") || "#111923";

    const elements = [
      { data: { id: "central", label: "AppGate Central", kind: "central", color: colAccent } },
    ];

    const curVer = state.site?.config_version || 1;
    const ruleSet = new Set(state.devices.filter((d) => d.enabled).map((d) => String(d.client || "").toLowerCase()));
    const clientMb = new Map();
    for (const u of state.usage) {
      if (u.app_name === "Wi-Fi Total" && u.client_mac) {
        clientMb.set(u.client_mac.toLowerCase(), toMb(Number(u.rx_bytes || 0) + Number(u.tx_bytes || 0)));
      }
    }

    const connected = state.clients.filter((c) => c.status === "connected");
    const isClientCovered = (c) => {
      const mac = String(c.mac || "").toLowerCase();
      const ip = String(c.ip || "").toLowerCase();
      return ruleSet.has(mac) || ruleSet.has(ip);
    };

    const filter = state.topoFilter || "all";
    const visibleClients = connected.filter((c) => {
      if (filter === "offline") return false;
      if (filter === "uncovered") return !isClientCovered(c);
      return true;
    });

    const apByName = new Map();
    const apIncluded = new Set();
    for (const ap of state.aps) {
      const id = `ap_${ap.id}`;
      apByName.set(ap.name, id);
      const hasUncovered = visibleClients.some((c) => c.ap_name === ap.name);
      const showAp =
        filter === "all" ||
        (filter === "online" && ap.online) ||
        (filter === "offline" && !ap.online) ||
        (filter === "uncovered" && hasUncovered);
      if (!showAp) continue;
      apIncluded.add(id);
      const count = connected.filter((c) => c.ap_name === ap.name).length;
      const syncTag = !ap.online ? "Offline" : (ap.applied_version || 0) >= curVer ? "Synced" : "Out of Sync";
      elements.push({
        data: { id, apId: ap.id, label: `${ap.name} (${count})`, kind: "ap", color: ap.online ? colOk : colDanger },
      });
      elements.push({
        data: { id: `e_c_${id}`, source: "central", target: id, edgeLabel: syncTag, color: ap.online ? colOk : colDanger },
      });
    }

    for (const c of visibleClients) {
      const cid = `cl_${c.mac}`;
      const mac = String(c.mac || "").toLowerCase();
      const covered = isClientCovered(c);
      const mb = clientMb.get(mac) || 0;
      const edgeLbl = [c.band || "", mb > 0 ? `${mb.toFixed(0)} MB` : ""].filter(Boolean).join(" · ");
      const parentAp = apByName.get(c.ap_name);
      const targetParent = parentAp && apIncluded.has(parentAp) ? parentAp : "central";
      if (filter === "online" && parentAp && !apIncluded.has(parentAp)) continue;
      elements.push({
        data: { id: cid, mac: c.mac, label: c.hostname || c.ip || c.mac, kind: "client", color: covered ? colAccent : colWarn },
      });
      elements.push({
        data: { id: `e_${targetParent}_${cid}`, source: targetParent, target: cid, edgeLabel: edgeLbl, color: covered ? colAccent : colWarn },
      });
    }

    if (emptyEl) {
      let emptyMsg = "";
      if (!state.aps.length && !connected.length) {
        emptyMsg = "No APs enrolled or wireless clients connected yet.";
      } else if (elements.length <= 1) {
        if (filter === "online") emptyMsg = "No APs are currently online.";
        else if (filter === "offline") emptyMsg = "No offline APs.";
        else if (filter === "uncovered") emptyMsg = "All connected clients are covered by an active policy.";
      }
      if (emptyMsg) {
        emptyEl.textContent = emptyMsg;
        emptyEl.classList.remove("hidden");
      } else {
        emptyEl.classList.add("hidden");
      }
    }

    const signature = elements.map((e) => e.data.id).sort().join("|");

    if (!cyTopo) {
      cyTopo = cytoscape({
        container: el,
        elements,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              "border-color": colBg,
              "border-width": 2.5,
              label: "data(label)",
              color: colText,
              "font-family": "IBM Plex Sans, sans-serif",
              "font-size": 11,
              "text-valign": "bottom",
              "text-margin-y": 7,
              width: 30,
              height: 30,
            },
          },
          {
            selector: "node[kind='central']",
            style: { shape: "round-rectangle", width: 38, height: 38, "border-width": 3 },
          },
          {
            selector: "node[kind='ap']",
            style: { shape: "diamond", width: 34, height: 34 },
          },
          {
            selector: "edge",
            style: {
              width: 2,
              "line-color": "data(color)",
              "target-arrow-color": "data(color)",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              label: "data(edgeLabel)",
              color: colText,
              "font-size": 10,
              "text-background-color": colBg,
              "text-background-opacity": 0.85,
              "text-background-padding": 3,
              opacity: 0.86,
            },
          },
        ],
        layout: { name: "breadthfirst", directed: true, padding: 30, spacingFactor: 1.35 },
      });
      cyTopo.on("tap", "node", (evt) => showNodeInspector(evt.target.data()));
      state.lastTopoSignature = signature;
      if (typeof ResizeObserver !== "undefined" && !topoObserver) {
        topoObserver = new ResizeObserver(useDebounce(() => cyTopo?.resize(), 100));
        topoObserver.observe(el);
      }
    } else {
      const nextMap = new Map(elements.map((e) => [e.data.id, e]));
      cyTopo.batch(() => {
        cyTopo.elements().forEach((ele) => {
          const next = nextMap.get(ele.id());
          if (!next) ele.remove();
          else ele.data(next.data);
        });
        for (const e of elements) {
          if (cyTopo.getElementById(e.data.id).empty()) cyTopo.add(e);
        }
      });
      cyTopo.style()
        .selector("node")
        .style({ color: colText, "border-color": colBg })
        .selector("edge")
        .style({ color: colText, "text-background-color": colBg })
        .update();
      if (signature !== state.lastTopoSignature) {
        state.lastTopoSignature = signature;
        cyTopo.layout({ name: "breadthfirst", directed: true, padding: 30, spacingFactor: 1.35 }).run();
      }
      if (state.selectedNodeId) {
        const sel = cyTopo.getElementById(state.selectedNodeId);
        if (!sel.empty()) showNodeInspector(sel.data());
        else {
          state.selectedNodeId = null;
          $("topology-inspector")?.classList.add("hidden");
          $("topology-layout")?.classList.remove("with-inspector");
        }
      }
    }
  }

  function renderOverview() {
    const connected = state.clients.filter((c) => c.status === "connected");
    const ruleClients = new Set(state.devices.filter((d) => d.enabled).map((d) => String(d.client || "").toLowerCase()));
    const coveredCount = connected.filter((c) =>
      ruleClients.has(String(c.mac || "").toLowerCase()) || ruleClients.has(String(c.ip || "").toLowerCase())
    ).length;
    const covBadge = $("dash-coverage-badge");
    const covText = $("dash-coverage-text");
    if (covBadge) covBadge.textContent = `${coveredCount} / ${connected.length} clients covered`;
    if (covText) {
      covText.textContent = connected.length
        ? `${state.profiles.length} policies, ${state.accounts.length} user accounts, ${state.webFilters.filter((w) => w.action === "block").length} global blocklists active.`
        : "No wireless stations connected. Onboard an AP or assign Device Rules in advance.";
    }

    renderTopology();
    renderNocCharts();
    renderUsageReport();

    const apsBody = $("overview-aps-body");
    if (!state.aps.length) {
      apsBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No APs enrolled yet. Open Access Points to enroll your first OpenWrt AP.</td></tr>`;
    } else {
      apsBody.innerHTML = state.aps
        .map(
          (a) => `<tr>
            <td><strong>${esc(a.name)}</strong></td>
            <td>${stateBadge(a.online, "Online", "Offline")}</td>
            <td class="mono">${esc(a.last_ip || "-")}</td>
            <td>${syncBarHtml(a.applied_version, state.site.config_version)}</td>
            <td class="muted num">${fmtTime(a.last_seen_at)}</td>
          </tr>`
        )
        .join("");
    }

    const evBody = $("overview-events-body");
    const recent = state.events.slice(0, 8);
    if (!recent.length) {
      evBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No events reported yet.</td></tr>`;
    } else {
      evBody.innerHTML = recent
        .map((e) => {
          const d = parseEventDetail(e.message);
          const kCls = e.kind === "allow" ? "badge-ok" : isBlockEvent(e) ? "badge-off" : "badge-info";
          const client = resolveUserLabel(e);
          const proto = d.proto !== "-" ? formatProtoLabel(d.proto, d.port) : "-";
          const dest = d.dest !== "-" ? d.dest : e.message;
          return `<tr>
            <td class="muted num">${fmtTime(e.ts)}</td>
            <td>${esc(e.ap_name)}</td>
            <td>${esc(client)}</td>
            <td><span class="badge ${kCls}">${esc(e.kind)}</span></td>
            <td class="mono">${esc(proto !== "-" ? `${proto} -> ${dest}` : dest)}</td>
          </tr>`;
        })
        .join("");
    }
  }

  function renderAps() {
    const enrollBox = $("enroll-snippet");
    if (enrollBox && state.site) {
      const origin = window.location.origin;
      enrollBox.textContent = `CENTRAL_URL="${origin}"\nENROLL_KEY="${state.site.enroll_key || ""}"\nINTERVAL=15`;
    }
    const body = $("aps-body");
    if (!state.aps.length) {
      body.innerHTML = `<tr><td colspan="8" class="empty-cell">No APs enrolled yet. Click Enroll AP to generate a bearer token.</td></tr>`;
      return;
    }
    body.innerHTML = state.aps
      .map(
        (a) => `<tr>
          <td><strong>${esc(a.name)}</strong></td>
          <td class="mono muted">${esc(a.serial || "-")}</td>
          <td>${stateBadge(a.online, "Online", "Offline")}</td>
          <td class="mono">${esc(a.last_ip || "-")}</td>
          <td>${syncBarHtml(a.applied_version, state.site.config_version)}</td>
          <td class="mono num">${a.active_grants4} / ${a.active_grants5}</td>
          <td class="muted num">${fmtTime(a.last_seen_at)}</td>
          <td class="inline-actions">
            <button class="btn btn-ghost btn-sm" type="button" data-rotate-ap="${a.id}" data-ap-name="${esc(a.name)}">Rotate Token</button>
            <button class="btn btn-danger btn-sm" type="button" data-del-ap="${a.id}">Delete</button>
          </td>
        </tr>`
      )
      .join("");
  }

  function renderClients() {
    const body = $("clients-body");
    const badge = $("clients-count");
    if (!body) return;
    const q = ($("clients-search")?.value || "").trim().toLowerCase();
    const filtered = state.clients.filter((c) => {
      if (!q) return true;
      return [c.hostname, c.mac, c.ip, c.manufacturer, c.ssid, c.ap_name]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
    const connected = state.clients.filter((c) => c.status === "connected").length;
    if (badge) badge.textContent = `${connected} connected`;
    if (!filtered.length) {
      body.innerHTML = `<tr><td colspan="10" class="empty-cell">${state.clients.length ? "No clients match your filter." : "No client telemetry received yet. Ensure appgate-sync.sh is running on your AP."}</td></tr>`;
      return;
    }
    body.innerHTML = filtered
      .map((c) => {
        const isConn = c.status === "connected";
        return `<tr>
          <td>${stateBadge(isConn, "Connected", "Offline")}</td>
          <td><strong>${esc(c.hostname || "-")}</strong></td>
          <td class="mono">${esc(c.ip || "-")}</td>
          <td class="mono muted">${esc(c.mac)}</td>
          <td>${esc(c.manufacturer || "Unknown")}</td>
          <td>${esc(c.ssid || "-")}</td>
          <td class="mono muted">${esc(c.bssid || "-")}</td>
          <td class="num">${esc(c.band || "-")}</td>
          <td class="muted">${esc(c.ap_name)}</td>
          <td><button class="btn btn-ghost btn-sm" type="button" data-allow-client-mac="${esc(c.mac)}" data-allow-client-name="${esc(c.hostname || c.mac)}">Manage Rule</button></td>
        </tr>`;
      })
      .join("");
  }

  function renderDevices() {
    const body = $("devices-body");
    if (!body) return;
    if (!state.devices.length) {
      body.innerHTML = `<tr><td colspan="6" class="empty-cell">No device rules yet. Add one to grant transparent access without an extension or proxy.</td></tr>`;
      return;
    }
    body.innerHTML = state.devices
      .map((d) => {
        const list = d.profile_names && d.profile_names.length ? d.profile_names : (d.profile_name ? d.profile_name.split(",") : []);
        const badges = list.map((p) => `<span class="badge badge-info">${esc(p.trim())}</span>`).join("");
        const blkList = d.blocked_categories || [];
        const blkBadges = blkList.length
          ? blkList.map((b) => `<span class="badge badge-off">${esc(b)}</span>`).join("")
          : `<span class="muted small">None</span>`;
        return `<tr>
          <td><strong>${esc(d.name)}</strong></td>
          <td class="mono">${esc(d.client)}</td>
          <td><div class="tag-list">${badges || "-"}</div></td>
          <td><div class="tag-list">${blkBadges}</div></td>
          <td>${d.enabled ? `<span class="badge badge-ok">Enabled</span>` : `<span class="badge badge-off">Disabled</span>`}</td>
          <td class="inline-actions">
            <button class="btn btn-ghost btn-sm" type="button" data-edit-device="${d.id}">Edit</button>
            <button class="btn btn-danger btn-sm" type="button" data-del-device="${d.id}">Delete</button>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderAccounts() {
    const body = $("accounts-body");
    if (!state.accounts.length) {
      body.innerHTML = `<tr><td colspan="6" class="empty-cell">No user accounts configured. Add one if you use browser extensions or proxy authentication.</td></tr>`;
      return;
    }
    body.innerHTML = state.accounts
      .map(
        (u) => `<tr>
          <td><strong>${esc(u.name)}</strong></td>
          <td class="mono">${esc(u.username)}</td>
          <td><span class="badge badge-info">${esc(u.profile_name)}</span></td>
          <td class="mono muted">${u.bind_clients?.length ? esc(u.bind_clients.join(", ")) : "Any"}</td>
          <td>${u.enabled ? `<span class="badge badge-ok">Enabled</span>` : `<span class="badge badge-off">Disabled</span>`}</td>
          <td class="inline-actions">
            <button class="btn btn-ghost btn-sm" type="button" data-edit-account="${u.id}">Edit</button>
            <button class="btn btn-danger btn-sm" type="button" data-del-account="${u.id}">Delete</button>
          </td>
        </tr>`
      )
      .join("");
  }

  function renderProfiles() {
    const body = $("profiles-body");
    const q = ($("profiles-search")?.value || "").trim().toLowerCase();
    const filtered = state.profiles.filter((p) => {
      if (!q) return true;
      return [p.name, p.category].filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
    });
    if (!filtered.length) {
      body.innerHTML = `<tr><td colspan="9" class="empty-cell">No policies match your filter.</td></tr>`;
      return;
    }
    body.innerHTML = filtered
      .map((p) => {
        const modes = [
          p.allow_grant ? "G" : "",
          p.allow_socks5 ? "S" : "",
          p.allow_http_proxy ? "H" : "",
        ].filter(Boolean).join("/");
        const domText = p.allow_wildcard_all
          ? "All (*)"
          : esc((p.allowed_domains || []).slice(0, 3).join(", ") + ((p.allowed_domains || []).length > 3 ? ` +${p.allowed_domains.length - 3}` : "")) || "-";
        return `<tr>
          <td><strong>${esc(p.name)}</strong></td>
          <td><span class="badge">${esc(p.category || "Custom App")}</span></td>
          <td>${p.is_builtin ? `<span class="badge">Built-in</span>` : `<span class="badge badge-info">Custom</span>`}</td>
          <td class="mono muted">${domText}</td>
          <td class="mono muted">${esc((p.allowed_cidrs || []).join(", ")) || "-"}</td>
          <td class="mono muted">${esc((p.allowed_ports || []).join(", ")) || "All"}</td>
          <td class="mono muted">${esc((p.allowed_protos || []).join(", "))}</td>
          <td class="mono">${modes || "-"}</td>
          <td class="inline-actions">
            ${
              p.is_builtin
                ? `<span class="muted small">Read-only</span>`
                : `<button class="btn btn-ghost btn-sm" type="button" data-edit-profile="${p.id}">Edit</button>
                   <button class="btn btn-danger btn-sm" type="button" data-del-profile="${p.id}">Delete</button>`
            }
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderCategories() {
    const grid = $("app-categories-grid");
    const appCount = $("app-cat-count");
    if (grid) {
      if (appCount) appCount.textContent = `${state.profiles.length} apps`;
      const grouped = new Map();
      for (const p of state.profiles) {
        const cat = p.category || "Custom App";
        if (!grouped.has(cat)) grouped.set(cat, []);
        grouped.get(cat).push(p);
      }
      grid.innerHTML = Array.from(grouped.entries())
        .map(([cat, apps]) => {
          const items = apps
            .map((a) => {
              const r = a.risk_level || "Low";
              const rCls = r === "High" ? "badge-off" : r === "Medium" ? "badge-warn" : "badge-ok";
              const domCnt = a.allow_wildcard_all ? "*" : `${(a.allowed_domains || []).length}`;
              return `<div class="cat-row">
                <div><strong>${esc(a.name)}</strong> <span class="mono muted">(${domCnt})</span></div>
                <span class="badge ${rCls}">${esc(r)}</span>
              </div>`;
            })
            .join("");
          return `<div class="cat-card">
            <div class="cat-card-head">
              <strong>${esc(cat)}</strong>
              <span class="badge num">${apps.length}</span>
            </div>
            ${items}
          </div>`;
        })
        .join("");
    }

    const wfBody = $("web-filters-body");
    const wfBadge = $("wf-blocked-count");
    if (wfBody) {
      const blockedCount = state.webFilters.filter((c) => c.action === "block").length;
      if (wfBadge) wfBadge.textContent = `${blockedCount} global block${blockedCount === 1 ? "" : "s"}`;
      const q = ($("wf-search")?.value || "").trim().toLowerCase();
      const filtered = state.webFilters.filter((c) => {
        if (!q) return true;
        return [c.name, c.slug, c.kind, c.description].filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
      });
      if (!filtered.length) {
        wfBody.innerHTML = `<tr><td colspan="6" class="empty-cell">No categories match your filter.</td></tr>`;
        return;
      }
      wfBody.innerHTML = filtered
        .map((c) => {
          const isBlocked = c.action === "block";
          const kCls = c.kind === "security" ? "badge-warn" : c.kind === "content" ? "badge-info" : "badge-ok";
          return `<tr>
            <td><strong>${esc(c.name)}</strong></td>
            <td><span class="badge ${kCls}">${esc(c.kind)}</span></td>
            <td class="muted">${esc(c.description)}</td>
            <td class="mono num">${(c.domains || []).length}</td>
            <td>${isBlocked ? `<span class="badge badge-off">Blocked</span>` : `<span class="badge badge-ok">Allowed</span>`}</td>
            <td class="inline-actions">
              <button class="btn ${isBlocked ? "btn-ghost" : "btn-danger"} btn-sm" type="button" data-toggle-wf="${c.id}" data-wf-action="${isBlocked ? "allow" : "block"}">${isBlocked ? "Allow" : "Block"}</button>
              ${c.source_url ? `<button class="btn btn-ghost btn-sm" type="button" data-sync-wf="${c.id}" data-wf-name="${esc(c.name)}">Sync Feed</button>` : ""}
              <button class="btn btn-ghost btn-sm" type="button" data-edit-wf="${c.id}">Edit</button>
            </td>
          </tr>`;
        })
        .join("");
    }
  }

  function renderSettings() {
    const s = state.site;
    if (!s) return;
    $("set-name").value = s.name;
    $("set-tuple-mode").value = s.tuple_mode;
    $("set-ipv6-policy").value = s.ipv6_policy;
    $("set-grant-port").value = s.grant_port;
    $("set-grant-timeout").value = s.grant_timeout;
    $("set-grant-timeout-5").value = s.grant_timeout_5tuple;
    $("set-socks5-port").value = s.socks5_port;
    $("set-http-port").value = s.http_proxy_port;
    $("set-max-gps").value = s.max_grants_per_sec;
    $("set-max-burst").value = s.max_grant_burst;
    $("set-dns-ttl").value = s.dns_cache_ttl;

    $("set-enabled").checked = s.enabled;
    $("set-grant-enabled").checked = s.grant_enabled;
    $("set-socks5-enabled").checked = s.socks5_enabled;
    $("set-http-enabled").checked = s.http_proxy_enabled;
    $("set-http-tls").checked = s.http_proxy_tls;
    $("set-udp-4tuple").checked = s.allow_udp_4tuple;
    $("set-dns-learn").checked = s.dns_learn;
    $("set-block-quic").checked = s.block_quic;
    $("set-block-dot").checked = s.block_dot;
    $("set-allow-dns").checked = s.allow_dns;
    $("set-allow-ntp").checked = s.allow_ntp;
    $("set-allow-lan").checked = s.allow_lan;
    $("set-log-drops").checked = s.log_drops;
    $("set-log-proxy").checked = s.log_proxy;
    $("set-proxy-private").checked = s.proxy_allow_private;
  }

  function getFilteredEvents() {
    const kindFilter = $("events-kind")?.value || "all";
    const q = ($("events-search")?.value || "").trim().toLowerCase();
    return state.events.filter((e) => {
      if (kindFilter === "block" && e.kind !== "block" && e.kind !== "drop") return false;
      if (kindFilter === "allow" && e.kind !== "allow") return false;
      if (kindFilter === "sync" && e.kind !== "sync") return false;
      if (!q) return true;
      return [e.ap_name, e.level, e.kind, e.message]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function csvCell(val) {
    const s = String(val ?? "");
    return `"${s.replace(/"/g, '""')}"`;
  }

  function exportEvents(format) {
    const rows = getFilteredEvents();
    if (!rows.length) {
      toast("No activity logs to export", "error");
      return;
    }
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    if (format === "json") {
      const payload = rows.map((e) => ({
        timestamp: e.ts,
        iso_time: e.ts ? new Date(e.ts * 1000).toISOString() : null,
        ap: e.ap_name,
        level: e.level,
        kind: e.kind,
        message: e.message,
      }));
      downloadFile(
        `appgate-activity-logs-${stamp}.json`,
        JSON.stringify(payload, null, 2),
        "application/json;charset=utf-8"
      );
      toast(`Exported ${rows.length} log(s) to JSON`);
      return;
    }
    const header = ["Time", "AP", "Level", "Kind", "Message"].map(csvCell).join(",");
    const lines = rows.map((e) =>
      [fmtTime(e.ts), e.ap_name, e.level, e.kind, e.message].map(csvCell).join(",")
    );
    downloadFile(
      `appgate-activity-logs-${stamp}.csv`,
      [header, ...lines].join("\r\n"),
      "text/csv;charset=utf-8"
    );
    toast(`Exported ${rows.length} log(s) to CSV`);
  }

  function renderEvents() {
    const body = $("events-body");
    const filtered = getFilteredEvents();
    if (!filtered.length) {
      body.innerHTML = `<tr><td colspan="5" class="empty-cell">${state.events.length ? "No logs match your filter." : "No activity logs recorded yet."}</td></tr>`;
      return;
    }
    body.innerHTML = filtered
      .map((e) => {
        const kCls =
          e.kind === "allow" ? "badge-ok" : e.kind === "block" || e.kind === "drop" ? "badge-off" : "badge-info";
        const lvlClass = e.level === "error" ? "badge-off" : e.level === "warn" ? "badge-warn" : "badge-info";
        return `<tr>
          <td class="muted num">${fmtTime(e.ts)}</td>
          <td>${esc(e.ap_name)}</td>
          <td><span class="badge ${lvlClass}">${esc(e.level)}</span></td>
          <td><span class="badge ${kCls}">${esc(e.kind)}</span></td>
          <td class="mono">${esc(e.message)}</td>
        </tr>`;
      })
      .join("");
  }

  // ---------- Modals ----------
  function showApTokenModal(apName, token) {
    const origin = window.location.origin;
    const conf = `CENTRAL_URL="${origin}"\nAP_TOKEN="${token}"\nINTERVAL=15`;
    openModal(
      `AP Token: ${apName}`,
      `<p class="muted small" style="margin:0">Save this token now. The server stores only its SHA-256 hash and will not display it again.</p>
       <label class="field"><span>Bearer Token</span><input id="tok-val" class="mono" readonly value="${esc(token)}" /></label>
       <label class="field"><span>/etc/appgate-sync.conf</span><pre class="code-box">${esc(conf)}</pre></label>
       <div class="modal-actions">
         <button class="btn btn-primary btn-sm" type="button" id="copy-conf-btn">Copy Config</button>
         <button class="btn btn-ghost btn-sm" type="button" id="done-tok-btn">Done</button>
       </div>`,
      (root) => {
        root.querySelector("#copy-conf-btn").onclick = async () => {
          try {
            await navigator.clipboard.writeText(conf);
            toast("Copied /etc/appgate-sync.conf snippet");
          } catch {
            toast("Copy failed. Select the text and copy manually.", "error");
          }
        };
        root.querySelector("#done-tok-btn").onclick = closeModal;
      }
    );
  }

  function openEnrollApModal() {
    openModal(
      "Enroll Access Point",
      `<form id="ap-form" class="modal-body" style="padding:0">
         <label class="field"><span>AP Name</span><input name="name" required placeholder="lobby-ap-1" /></label>
         <label class="field"><span>Serial / MAC (optional)</span><input name="serial" class="mono" placeholder="aa:bb:cc:dd:ee:ff" /></label>
         <div class="modal-actions">
           <button type="button" class="btn btn-ghost btn-sm" id="cancel-ap">Cancel</button>
           <button type="submit" class="btn btn-primary btn-sm">Enroll</button>
         </div>
       </form>`,
      (root) => {
        root.querySelector("#cancel-ap").onclick = closeModal;
        root.querySelector("#ap-form").onsubmit = async (e) => {
          e.preventDefault();
          const fd = new FormData(e.target);
          try {
            const res = await api(`/api/v1/admin/sites/${state.siteId}/aps`, {
              method: "POST",
              body: JSON.stringify({
                name: fd.get("name"),
                serial: fd.get("serial") || null,
              }),
            });
            await refreshAll();
            showApTokenModal(res.ap.name, res.ap_token);
            toast(`Enrolled ${res.ap.name}`);
          } catch (err) {
            toast(err.message, "error");
          }
        };
      }
    );
  }

  function openAccountModal(existing = null) {
    const opts = state.profiles
      .map(
        (p) =>
          `<option value="${esc(p.name)}" ${existing?.profile_name === p.name ? "selected" : ""}>${esc(p.name)}${p.is_builtin ? " (built-in)" : ""}</option>`
      )
      .join("");
    openModal(
      existing ? `Edit User: ${existing.username}` : "Add User",
      `<form id="acc-form" class="modal-body" style="padding:0">
         <label class="field"><span>Display Name</span><input name="name" required value="${esc(existing?.name || "")}" placeholder="Alice" /></label>
         <label class="field"><span>Username</span><input name="username" class="mono" required value="${esc(existing?.username || "")}" placeholder="alice" /></label>
         <label class="field"><span>Password</span><input name="password" type="text" required value="${esc(existing?.password || "")}" placeholder="Enter password" /></label>
         <label class="field"><span>Policy</span><select name="profile_name">${opts}</select></label>
         <label class="field"><span>Bound Clients (optional IPs/MACs, one per line)</span><textarea name="bind_clients" placeholder="192.168.0.52">${esc((existing?.bind_clients || []).join("\n"))}</textarea></label>
         <label class="check"><input name="enabled" type="checkbox" ${existing ? (existing.enabled ? "checked" : "") : "checked"} /> <span>Enabled</span></label>
         <div class="modal-actions">
           <button type="button" class="btn btn-ghost btn-sm" id="cancel-acc">Cancel</button>
           <button type="submit" class="btn btn-primary btn-sm">${existing ? "Save" : "Create"}</button>
         </div>
       </form>`,
      (root) => {
        root.querySelector("#cancel-acc").onclick = closeModal;
        root.querySelector("#acc-form").onsubmit = async (e) => {
          e.preventDefault();
          const fd = new FormData(e.target);
          const payload = {
            name: fd.get("name"),
            username: fd.get("username"),
            password: fd.get("password"),
            profile_name: fd.get("profile_name"),
            bind_clients: splitList(fd.get("bind_clients")),
            enabled: fd.get("enabled") === "on",
          };
          try {
            if (existing) {
              await api(`/api/v1/admin/accounts/${existing.id}`, { method: "PUT", body: JSON.stringify(payload) });
              toast(`Updated user ${payload.username}`);
            } else {
              await api(`/api/v1/admin/sites/${state.siteId}/accounts`, { method: "POST", body: JSON.stringify(payload) });
              toast(`Created user ${payload.username}`);
            }
            closeModal();
            await refreshAll();
          } catch (err) {
            toast(err.message, "error");
          }
        };
      }
    );
  }

  function openDeviceModal(existing = null) {
    const selected = new Set(
      existing?.profile_names?.length
        ? existing.profile_names
        : existing?.profile_name
        ? existing.profile_name.split(",").map((s) => s.trim()).filter(Boolean)
        : []
    );
    const checks = state.profiles
      .map(
        (p) =>
          `<label class="check"><input type="checkbox" name="profile_names" value="${esc(p.name)}" ${selected.has(p.name) ? "checked" : ""} /> <span>${esc(p.name)}${p.is_builtin ? " <span class='muted small'>(built-in)</span>" : ""}</span></label>`
      )
      .join("");
    const selectedBlk = new Set(existing?.blocked_categories || []);
    const blkChecks = state.webFilters
      .map(
        (c) =>
          `<label class="check"><input type="checkbox" name="blocked_categories" value="${esc(c.slug)}" ${selectedBlk.has(c.slug) ? "checked" : ""} /> <span>${esc(c.name)}</span></label>`
      )
      .join("");
    openModal(
      existing && existing.id ? `Edit Device Rule: ${existing.name}` : "Add Device Rule",
      `<form id="dev-form" class="modal-body" style="padding:0">
         <label class="field"><span>Device Name</span><input name="name" required value="${esc(existing?.name || "")}" placeholder="Win Laptop" /></label>
         <label class="field"><span>Client IP, CIDR, or MAC</span><input name="client" class="mono" required value="${esc(existing?.client || "")}" placeholder="192.168.0.55 or aa:bb:cc:dd:ee:ff" /></label>
         <div class="field">
           <span>Allow App Policies (select one or more)</span>
           <div class="checkbox-grid checkbox-box">${checks}</div>
         </div>
         <div class="field">
           <span>Block Web Filter Categories (select one or more)</span>
           <div class="checkbox-grid checkbox-box">${blkChecks}</div>
         </div>
         <label class="check"><input name="enabled" type="checkbox" ${existing ? (existing.enabled ? "checked" : "") : "checked"} /> <span>Enabled</span></label>
         <div class="modal-actions">
           <button type="button" class="btn btn-ghost btn-sm" id="cancel-dev">Cancel</button>
           <button type="submit" class="btn btn-primary btn-sm">${existing && existing.id ? "Save" : "Create"}</button>
         </div>
       </form>`,
      (root) => {
        root.querySelector("#cancel-dev").onclick = closeModal;
        root.querySelector("#dev-form").onsubmit = async (e) => {
          e.preventDefault();
          const fd = new FormData(e.target);
          const profileNames = fd.getAll("profile_names").map((s) => String(s));
          const blockedCategories = fd.getAll("blocked_categories").map((s) => String(s));
          if (!profileNames.length) {
            toast("Select at least one policy", "error");
            return;
          }
          const payload = {
            name: fd.get("name"),
            client: fd.get("client"),
            profile_name: profileNames[0],
            profile_names: profileNames,
            blocked_categories: blockedCategories,
            enabled: fd.get("enabled") === "on",
          };
          try {
            if (existing && existing.id) {
              await api(`/api/v1/admin/devices/${existing.id}`, { method: "PUT", body: JSON.stringify(payload) });
              toast(`Updated device rule ${payload.name}`);
            } else {
              await api(`/api/v1/admin/sites/${state.siteId}/devices`, { method: "POST", body: JSON.stringify(payload) });
              toast(`Saved device rule ${payload.name}`);
            }
            closeModal();
            await refreshAll();
          } catch (err) {
            toast(err.message, "error");
          }
        };
      }
    );
  }

  function openImportAppIdModal() {
    const popular = ["netflix", "spotify", "discord", "tiktok", "reddit", "snapchat", "steam", "epicgames", "dropbox", "notion", "figma", "adobe", "salesforce", "paypal", "twitch", "pinterest", "uber", "airbnb"];
    const chips = popular
      .map((a) => `<button type="button" class="btn btn-ghost btn-sm" data-pick-appid="${a}">${a}</button>`)
      .join("");
    openModal(
      "Import App-ID (v2fly/domain-list-community)",
      `<form id="import-appid-form" class="modal-body" style="padding:0">
         <p class="muted small" style="margin:0">Fetch verified domain lists from <code>v2fly/domain-list-community</code> and save as a reusable policy.</p>
         <div class="chip-row">${chips}</div>
         <label class="field"><span>App-ID Name</span><input id="imp-appid" name="app_id" class="mono" required placeholder="netflix" /></label>
         <label class="field"><span>Policy Name (optional)</span><input name="name" placeholder="netflix" /></label>
         <label class="field"><span>Allowed Ports</span><input name="allowed_ports" class="mono" value="443, 80" /></label>
         <label class="field"><span>Allowed Protocols</span><input name="allowed_protos" class="mono" value="tcp" /></label>
         <div class="modal-actions">
           <button type="button" class="btn btn-ghost btn-sm" id="cancel-imp">Cancel</button>
           <button type="submit" class="btn btn-primary btn-sm" id="submit-imp">Import &amp; Create</button>
         </div>
       </form>`,
      (root) => {
        root.querySelectorAll("[data-pick-appid]").forEach((b) => {
          b.onclick = () => {
            root.querySelector("#imp-appid").value = b.dataset.pickAppid;
          };
        });
        root.querySelector("#cancel-imp").onclick = closeModal;
        root.querySelector("#import-appid-form").onsubmit = async (e) => {
          e.preventDefault();
          const btn = root.querySelector("#submit-imp");
          btn.disabled = true;
          btn.textContent = "Importing…";
          const fd = new FormData(e.target);
          try {
            const res = await api(`/api/v1/admin/sites/${state.siteId}/profiles/import-appid`, {
              method: "POST",
              body: JSON.stringify({
                app_id: String(fd.get("app_id") || "").trim().toLowerCase(),
                name: String(fd.get("name") || "").trim() || null,
                allowed_ports: splitList(fd.get("allowed_ports")),
                allowed_protos: splitList(fd.get("allowed_protos")),
              }),
            });
            closeModal();
            await refreshAll();
            toast(`Imported ${res.profile.name} (${res.imported} domains)`);
          } catch (err) {
            toast(err.message, "error");
            btn.disabled = false;
            btn.textContent = "Import & Create";
          }
        };
      }
    );
  }

  function openProfileModal(existing = null) {
    openModal(
      existing ? `Edit Policy: ${existing.name}` : "Add Custom Policy",
      `<form id="prof-form" class="modal-body" style="padding:0">
         <label class="field"><span>Policy Name</span><input name="name" class="mono" required value="${esc(existing?.name || "")}" placeholder="crm-only" /></label>
         <label class="field"><span>Allowed Domains (one per line or comma)</span><textarea name="allowed_domains" placeholder="*.example.com">${esc((existing?.allowed_domains || []).join("\n"))}</textarea></label>
         <label class="field"><span>Allowed CIDRs (optional)</span><textarea name="allowed_cidrs" placeholder="52.112.0.0/14">${esc((existing?.allowed_cidrs || []).join("\n"))}</textarea></label>
         <label class="field"><span>Allowed Ports (optional)</span><input name="allowed_ports" class="mono" value="${esc((existing?.allowed_ports || []).join(", "))}" placeholder="443, 80, 3478-3481" /></label>
         <label class="field"><span>Allowed Protocols</span><input name="allowed_protos" class="mono" value="${esc((existing?.allowed_protos || ["tcp"]).join(", "))}" placeholder="tcp, udp" /></label>
         <div class="checkbox-grid">
           <label class="check"><input name="allow_grant" type="checkbox" ${existing ? (existing.allow_grant ? "checked" : "") : "checked"} /> <span>Allow Grant</span></label>
           <label class="check"><input name="allow_socks5" type="checkbox" ${existing ? (existing.allow_socks5 ? "checked" : "") : "checked"} /> <span>Allow SOCKS5</span></label>
           <label class="check"><input name="allow_http_proxy" type="checkbox" ${existing ? (existing.allow_http_proxy ? "checked" : "") : "checked"} /> <span>Allow HTTP Proxy</span></label>
           <label class="check"><input name="allow_wildcard_all" type="checkbox" ${existing?.allow_wildcard_all ? "checked" : ""} /> <span>Allow All (*)</span></label>
         </div>
         <div class="modal-actions">
           <button type="button" class="btn btn-ghost btn-sm" id="cancel-prof">Cancel</button>
           <button type="submit" class="btn btn-primary btn-sm">${existing ? "Save" : "Create"}</button>
         </div>
       </form>`,
      (root) => {
        root.querySelector("#cancel-prof").onclick = closeModal;
        root.querySelector("#prof-form").onsubmit = async (e) => {
          e.preventDefault();
          const fd = new FormData(e.target);
          const payload = {
            name: fd.get("name"),
            allowed_domains: splitList(fd.get("allowed_domains")),
            allowed_cidrs: splitList(fd.get("allowed_cidrs")),
            allowed_ports: splitList(fd.get("allowed_ports")),
            allowed_protos: splitList(fd.get("allowed_protos")),
            allow_grant: fd.get("allow_grant") === "on",
            allow_socks5: fd.get("allow_socks5") === "on",
            allow_http_proxy: fd.get("allow_http_proxy") === "on",
            allow_wildcard_all: fd.get("allow_wildcard_all") === "on",
          };
          try {
            if (existing) {
              await api(`/api/v1/admin/profiles/${existing.id}`, { method: "PUT", body: JSON.stringify(payload) });
              toast(`Updated policy ${payload.name}`);
            } else {
              await api(`/api/v1/admin/sites/${state.siteId}/profiles`, { method: "POST", body: JSON.stringify(payload) });
              toast(`Created policy ${payload.name}`);
            }
            closeModal();
            await refreshAll();
          } catch (err) {
            toast(err.message, "error");
          }
        };
      }
    );
  }

  function openWebFilterModal(cat) {
    openModal(
      `Edit Web Filter: ${cat.name}`,
      `<form id="wf-form" class="modal-body" style="padding:0">
         <p class="muted small" style="margin:0">${esc(cat.description)}</p>
         <label class="field"><span>Global Action</span>
           <select name="action">
             <option value="allow" ${cat.action === "allow" ? "selected" : ""}>Allow</option>
             <option value="block" ${cat.action === "block" ? "selected" : ""}>Block (all devices)</option>
           </select>
         </label>
         <label class="field"><span>Domains (one per line or comma)</span><textarea name="domains" style="min-height:150px">${esc((cat.domains || []).join("\n"))}</textarea></label>
         <label class="field"><span>Upstream Feed URL</span><input name="source_url" class="mono" value="${esc(cat.source_url || "")}" placeholder="https://..." /></label>
         <div class="modal-actions">
           <button type="button" class="btn btn-ghost btn-sm" id="cancel-wf">Cancel</button>
           <button type="submit" class="btn btn-primary btn-sm">Save &amp; Sync</button>
         </div>
       </form>`,
      (root) => {
        root.querySelector("#cancel-wf").onclick = closeModal;
        root.querySelector("#wf-form").onsubmit = async (e) => {
          e.preventDefault();
          const fd = new FormData(e.target);
          try {
            await api(`/api/v1/admin/web-filters/${cat.id}`, {
              method: "PUT",
              body: JSON.stringify({
                action: fd.get("action"),
                domains: splitList(fd.get("domains")),
                source_url: fd.get("source_url") || "",
              }),
            });
            closeModal();
            await refreshAll();
            toast(`Updated ${cat.name}. APs will sync on next poll.`);
          } catch (err) {
            toast(err.message, "error");
          }
        };
      }
    );
  }

  // ---------- Wire Events ----------
  $("theme-btn").onclick = () => {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(cur === "dark" ? "light" : "dark");
  };

  $("mobile-menu-btn").onclick = () => setDrawerOpen(true);
  $("sidebar-scrim").onclick = () => setDrawerOpen(false);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!$("modal-backdrop").classList.contains("hidden")) closeModal();
      else setDrawerOpen(false);
    }
  });

  $("clients-search").oninput = useDebounce(renderClients, 120);
  $("profiles-search").oninput = useDebounce(renderProfiles, 120);
  $("wf-search").oninput = useDebounce(renderCategories, 120);
  $("events-search").oninput = useDebounce(renderEvents, 120);
  $("events-kind").onchange = renderEvents;
  $("events-export-csv").onclick = () => exportEvents("csv");
  $("events-export-json").onclick = () => exportEvents("json");

  $("login-form").onsubmit = async (e) => {
    e.preventDefault();
    $("login-error").classList.add("hidden");
    try {
      const data = await api("/api/v1/admin/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("login-username").value.trim(),
          password: $("login-password").value,
        }),
      });
      state.user = data.user;
      $("login-password").value = "";
      showApp();
      await loadSites();
    } catch (err) {
      $("login-error").textContent = err.message;
      $("login-error").classList.remove("hidden");
    }
  };

  $("logout-btn").onclick = async () => {
    try {
      await api("/api/v1/admin/logout", { method: "POST" });
    } catch {}
    showLogin();
  };

  $("refresh-btn").onclick = () => refreshAll().then(() => toast("Refreshed")).catch((e) => toast(e.message, "error"));
  $("events-refresh-btn").onclick = () => refreshAll().catch((e) => toast(e.message, "error"));
  $("events-limit").onchange = () => refreshAll().catch((e) => toast(e.message, "error"));

  $("site-select").onchange = (e) => {
    state.siteId = Number(e.target.value);
    refreshAll().catch((err) => toast(err.message, "error"));
  };

  function goToTab(tab) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      const match = b.dataset.tab === tab;
      b.classList.toggle("active", match);
      if (match) {
        b.setAttribute("aria-current", "page");
        $("page-title").textContent = b.querySelector(".nav-label")?.textContent || b.textContent;
      } else {
        b.removeAttribute("aria-current");
      }
    });
    state.tab = tab;
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    $(`tab-${tab}`)?.classList.remove("hidden");
    setDrawerOpen(false);
  }

  function openCommandPalette() {
    const items = [
      { label: "Dashboard", hint: "Monitor", run: () => goToTab("overview") },
      { label: "Access Points", hint: "Monitor", run: () => goToTab("aps") },
      { label: "Clients", hint: "Monitor", run: () => goToTab("clients") },
      { label: "Events", hint: "Monitor", run: () => goToTab("events") },
      { label: "Security Analytics", hint: "Monitor", run: () => goToTab("security") },
      { label: "Devices", hint: "Access Control", run: () => goToTab("devices") },
      { label: "Users", hint: "Access Control", run: () => goToTab("accounts") },
      { label: "Policies", hint: "Access Control", run: () => goToTab("profiles") },
      { label: "Categories", hint: "Access Control", run: () => goToTab("categories") },
      { label: "Settings", hint: "System", run: () => goToTab("settings") },
      { label: "Enroll AP", hint: "Action", run: () => { goToTab("aps"); openEnrollApModal(); } },
      { label: "Export Data Usage (CSV)", hint: "Action", run: () => exportUsage("csv") },
      { label: "Export Activity Logs (CSV)", hint: "Action", run: () => exportEvents("csv") },
      { label: "Toggle Dark / Light Theme", hint: "Preference", run: () => $("theme-btn")?.click() },
      { label: "Refresh All Telemetry", hint: "Action", run: () => $("refresh-btn")?.click() },
    ];
    openModal(
      "Quick Jump",
      `<label class="field">
        <span>Filter pages or actions</span>
        <input id="cmd-filter-input" type="search" placeholder="Type a page or action..." />
      </label>
      <div id="cmd-results" class="cmd-list"></div>`,
      (root) => {
        const input = root.querySelector("#cmd-filter-input");
        const listEl = root.querySelector("#cmd-results");
        const renderList = () => {
          const q = (input.value || "").trim().toLowerCase();
          const matched = items.filter((it) => !q || it.label.toLowerCase().includes(q) || it.hint.toLowerCase().includes(q));
          listEl.innerHTML = matched.length
            ? matched.map((it, idx) => `<button class="cmd-item" type="button" data-cmd-idx="${idx}"><span>${esc(it.label)}</span><span class="cmd-item-hint">${esc(it.hint)}</span></button>`).join("")
            : `<div class="dash-empty">No matching pages or actions.</div>`;
          listEl.querySelectorAll(".cmd-item").forEach((btn) => {
            btn.onclick = () => {
              const chosen = matched[Number(btn.dataset.cmdIdx)];
              closeModal();
              chosen?.run();
            };
          });
        };
        input.oninput = renderList;
        renderList();
      }
    );
  }

  $("cmd-palette-btn")?.addEventListener("click", openCommandPalette);
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (state.user) openCommandPalette();
    }
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => goToTab(btn.dataset.tab);
  });

  $("dash-onboard-ap")?.addEventListener("click", () => goToTab("aps"));
  $("dash-manage-clients")?.addEventListener("click", () => goToTab("clients"));
  $("dash-view-aps")?.addEventListener("click", () => goToTab("aps"));
  $("dash-view-recent-events")?.addEventListener("click", () => goToTab("events"));
  $("dash-view-security")?.addEventListener("click", () => goToTab("security"));
  $("topo-fit-btn")?.addEventListener("click", () => cyTopo?.fit(undefined, 24));
  $("dash-export-csv")?.addEventListener("click", () => exportEvents("csv"));
  $("dash-export-json")?.addEventListener("click", () => exportEvents("json"));

  document.querySelectorAll("[data-traffic-mode]").forEach((btn) => {
    btn.onclick = () => {
      state.trafficMode = btn.dataset.trafficMode;
      document.querySelectorAll("[data-traffic-mode]").forEach((b) => b.classList.toggle("active", b === btn));
      renderNocCharts();
    };
  });

  document.querySelectorAll("[data-topo-filter]").forEach((btn) => {
    btn.onclick = () => {
      state.topoFilter = btn.dataset.topoFilter;
      document.querySelectorAll("[data-topo-filter]").forEach((b) => b.classList.toggle("active", b === btn));
      renderTopology();
    };
  });

  document.querySelectorAll("[data-time-win]").forEach((btn) => {
    btn.onclick = async () => {
      state.timeWin = btn.dataset.timeWin;
      document.querySelectorAll("[data-time-win]").forEach((b) => b.classList.toggle("active", b === btn));
      if (state.siteId) {
        try {
          state.timeseries = await api(`/api/v1/admin/sites/${state.siteId}/events/timeseries?window=${encodeURIComponent(state.timeWin)}&buckets=12`);
        } catch {}
      }
      renderNocCharts();
    };
  });

  document.querySelectorAll("[data-entity-view]").forEach((btn) => {
    btn.onclick = () => {
      state.entityView = btn.dataset.entityView;
      document.querySelectorAll("[data-entity-view]").forEach((b) => b.classList.toggle("active", b === btn));
      renderNocCharts();
    };
  });

  document.querySelectorAll("[data-app-view]").forEach((btn) => {
    btn.onclick = () => {
      state.appView = btn.dataset.appView;
      document.querySelectorAll("[data-app-view]").forEach((b) => b.classList.toggle("active", b === btn));
      renderNocCharts();
    };
  });

  window.addEventListener("resize", useDebounce(() => {
    ecTraffic?.resize();
    ecEntity?.resize();
    ecSecDonut?.resize();
    ecAppBar?.resize();
    cyTopo?.resize();
  }, 150));

  document.querySelectorAll("[data-ap-view]").forEach((btn) => {
    btn.onclick = () => {
      state.dashApView = btn.dataset.apView;
      document.querySelectorAll("[data-ap-view]").forEach((b) => b.classList.toggle("active", b === btn));
      renderApWiseChart();
    };
  });

  document.querySelectorAll("[data-user-view]").forEach((btn) => {
    btn.onclick = () => {
      state.dashUserView = btn.dataset.userView;
      document.querySelectorAll("[data-user-view]").forEach((b) => b.classList.toggle("active", b === btn));
      renderUserWiseChart();
    };
  });

  document.querySelectorAll("[data-usage-view]").forEach((btn) => {
    btn.onclick = () => {
      state.dashUsageView = btn.dataset.usageView;
      document.querySelectorAll("[data-usage-view]").forEach((b) => b.classList.toggle("active", b === btn));
      renderUsageReport();
    };
  });

  $("usage-export-csv")?.addEventListener("click", () => exportUsage("csv"));
  $("usage-export-json")?.addEventListener("click", () => exportUsage("json"));
  $("sec-export-csv")?.addEventListener("click", () => exportSecurityReport("csv"));
  $("sec-export-json")?.addEventListener("click", () => exportSecurityReport("json"));

  document.querySelectorAll("[data-sec-blk]").forEach((btn) => {
    btn.onclick = () => {
      state.secBlkView = btn.dataset.secBlk;
      document.querySelectorAll("[data-sec-blk]").forEach((b) => b.classList.toggle("active", b === btn));
      renderSecurityAnalytics();
    };
  });

  $("modal-close").onclick = closeModal;
  $("modal-backdrop").onclick = (e) => {
    if (e.target === $("modal-backdrop")) closeModal();
  };

  $("add-ap-btn").onclick = openEnrollApModal;
  $("copy-enroll-btn").onclick = async () => {
    const txt = $("enroll-snippet")?.textContent || "";
    try {
      await navigator.clipboard.writeText(txt);
      toast("Copied zero-touch /etc/appgate-sync.conf snippet");
    } catch {
      toast("Copy failed. Select the text and copy manually.", "error");
    }
  };
  $("rotate-enroll-btn").onclick = async () => {
    if (!confirm("Rotate the site enrollment key? Existing APs keep working; new APs must use the new key.")) return;
    try {
      await api(`/api/v1/admin/sites/${state.siteId}/rotate-enroll-key`, { method: "POST" });
      await refreshAll();
      toast("Site enrollment key rotated");
    } catch (err) {
      toast(err.message, "error");
    }
  };
  $("add-account-btn").onclick = () => openAccountModal(null);
  $("add-device-btn").onclick = () => openDeviceModal(null);
  $("import-appid-btn").onclick = openImportAppIdModal;
  $("add-profile-btn").onclick = () => openProfileModal(null);

  $("aps-body").onclick = async (e) => {
    const rot = e.target.closest("[data-rotate-ap]");
    if (rot) {
      try {
        const res = await api(`/api/v1/admin/aps/${rot.dataset.rotateAp}/rotate-token`, { method: "POST" });
        showApTokenModal(rot.dataset.apName, res.ap_token);
        toast("Token rotated");
      } catch (err) {
        toast(err.message, "error");
      }
      return;
    }
    const del = e.target.closest("[data-del-ap]");
    if (del && confirm("Delete this AP? It will lose sync access immediately.")) {
      try {
        await api(`/api/v1/admin/aps/${del.dataset.delAp}`, { method: "DELETE" });
        await refreshAll();
        toast("AP deleted");
      } catch (err) {
        toast(err.message, "error");
      }
    }
  };

  $("clients-body").onclick = (e) => {
    const btn = e.target.closest("[data-allow-client-mac]");
    if (!btn) return;
    const mac = btn.dataset.allowClientMac.toLowerCase();
    const existing = state.devices.find((d) => String(d.client || "").toLowerCase() === mac);
    if (existing) {
      openDeviceModal(existing);
      return;
    }
    openDeviceModal({
      id: null,
      name: btn.dataset.allowClientName,
      client: btn.dataset.allowClientMac,
      profile_name: state.profiles[0]?.name || "full",
      profile_names: [],
      blocked_categories: [],
      enabled: true,
    });
  };

  $("devices-body").onclick = async (e) => {
    const edit = e.target.closest("[data-edit-device]");
    if (edit) {
      const dev = state.devices.find((d) => d.id === Number(edit.dataset.editDevice));
      if (dev) openDeviceModal(dev);
      return;
    }
    const del = e.target.closest("[data-del-device]");
    if (del && confirm("Delete this device rule?")) {
      try {
        await api(`/api/v1/admin/devices/${del.dataset.delDevice}`, { method: "DELETE" });
        await refreshAll();
        toast("Device rule deleted");
      } catch (err) {
        toast(err.message, "error");
      }
    }
  };

  $("accounts-body").onclick = async (e) => {
    const edit = e.target.closest("[data-edit-account]");
    if (edit) {
      const acc = state.accounts.find((u) => u.id === Number(edit.dataset.editAccount));
      if (acc) openAccountModal(acc);
      return;
    }
    const del = e.target.closest("[data-del-account]");
    if (del && confirm("Delete this user account?")) {
      try {
        await api(`/api/v1/admin/accounts/${del.dataset.delAccount}`, { method: "DELETE" });
        await refreshAll();
        toast("User deleted");
      } catch (err) {
        toast(err.message, "error");
      }
    }
  };

  $("profiles-body").onclick = async (e) => {
    const edit = e.target.closest("[data-edit-profile]");
    if (edit) {
      const p = state.profiles.find((x) => x.id === Number(edit.dataset.editProfile));
      if (p) openProfileModal(p);
      return;
    }
    const del = e.target.closest("[data-del-profile]");
    if (del && confirm("Delete this custom policy?")) {
      try {
        await api(`/api/v1/admin/profiles/${del.dataset.delProfile}`, { method: "DELETE" });
        await refreshAll();
        toast("Policy deleted");
      } catch (err) {
        toast(err.message, "error");
      }
    }
  };

  $("web-filters-body").onclick = async (e) => {
    const tog = e.target.closest("[data-toggle-wf]");
    if (tog) {
      try {
        await api(`/api/v1/admin/web-filters/${tog.dataset.toggleWf}`, {
          method: "PUT",
          body: JSON.stringify({ action: tog.dataset.wfAction }),
        });
        await refreshAll();
        toast(`Set ${tog.dataset.wfAction} for category. APs will sync.`);
      } catch (err) {
        toast(err.message, "error");
      }
      return;
    }
    const syn = e.target.closest("[data-sync-wf]");
    if (syn) {
      syn.disabled = true;
      syn.textContent = "Syncing…";
      try {
        const res = await api(`/api/v1/admin/web-filters/${syn.dataset.syncWf}/sync`, { method: "POST" });
        await refreshAll();
        toast(`Synced ${syn.dataset.wfName}: ${res.imported} of ${res.total_in_feed} domains`);
      } catch (err) {
        toast(err.message, "error");
        syn.disabled = false;
        syn.textContent = "Sync Feed";
      }
      return;
    }
    const edit = e.target.closest("[data-edit-wf]");
    if (edit) {
      const cat = state.webFilters.find((c) => c.id === Number(edit.dataset.editWf));
      if (cat) openWebFilterModal(cat);
    }
  };

  $("settings-form").onsubmit = async (e) => {
    e.preventDefault();
    const payload = {
      name: $("set-name").value.trim(),
      tuple_mode: $("set-tuple-mode").value,
      ipv6_policy: $("set-ipv6-policy").value,
      grant_port: Number($("set-grant-port").value),
      grant_timeout: Number($("set-grant-timeout").value),
      grant_timeout_5tuple: Number($("set-grant-timeout-5").value),
      socks5_port: Number($("set-socks5-port").value),
      http_proxy_port: Number($("set-http-port").value),
      max_grants_per_sec: Number($("set-max-gps").value),
      max_grant_burst: Number($("set-max-burst").value),
      dns_cache_ttl: Number($("set-dns-ttl").value),
      enabled: $("set-enabled").checked,
      grant_enabled: $("set-grant-enabled").checked,
      socks5_enabled: $("set-socks5-enabled").checked,
      http_proxy_enabled: $("set-http-enabled").checked,
      http_proxy_tls: $("set-http-tls").checked,
      allow_udp_4tuple: $("set-udp-4tuple").checked,
      dns_learn: $("set-dns-learn").checked,
      block_quic: $("set-block-quic").checked,
      block_dot: $("set-block-dot").checked,
      allow_dns: $("set-allow-dns").checked,
      allow_ntp: $("set-allow-ntp").checked,
      allow_lan: $("set-allow-lan").checked,
      log_drops: $("set-log-drops").checked,
      log_proxy: $("set-log-proxy").checked,
      proxy_allow_private: $("set-proxy-private").checked,
    };
    try {
      await api(`/api/v1/admin/sites/${state.siteId}`, { method: "PUT", body: JSON.stringify(payload) });
      await refreshAll();
      toast("Settings saved. APs will sync on next poll.");
    } catch (err) {
      toast(err.message, "error");
    }
  };

  $("preview-btn").onclick = async () => {
    try {
      const data = await api(`/api/v1/admin/sites/${state.siteId}/config-preview`);
      $("config-preview").textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  bootstrap();
})();
