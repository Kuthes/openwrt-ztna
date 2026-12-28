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
    tab: "overview",
  };

  const $ = (id) => document.getElementById(id);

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

  // Theme (Light default + Dark toggle, persisted)
  function applyTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("appgate-theme", next);
    const btn = $("theme-btn");
    if (btn) btn.textContent = next === "dark" ? "Light" : "Dark";
  }
  applyTheme(localStorage.getItem("appgate-theme") || "light");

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
    const pill = $("site-pill");
    if (state.sites.length > 1) {
      sel.innerHTML = state.sites
        .map((s) => `<option value="${s.id}" ${s.id === state.siteId ? "selected" : ""}>${esc(s.name)}</option>`)
        .join("");
      sel.classList.remove("hidden");
      pill.classList.add("hidden");
    } else {
      sel.classList.add("hidden");
      pill.textContent = state.sites[0].name;
      pill.classList.remove("hidden");
    }
    await refreshAll();
  }

  async function refreshAll() {
    if (!state.siteId) return;
    const limit = Number($("events-limit")?.value || 100);
    const [site, aps, clients, profiles, webFilters, accounts, devices, events] = await Promise.all([
      api(`/api/v1/admin/sites/${state.siteId}`),
      api(`/api/v1/admin/sites/${state.siteId}/aps`),
      api(`/api/v1/admin/sites/${state.siteId}/clients`),
      api(`/api/v1/admin/sites/${state.siteId}/profiles`),
      api(`/api/v1/admin/web-filters`),
      api(`/api/v1/admin/sites/${state.siteId}/accounts`),
      api(`/api/v1/admin/sites/${state.siteId}/devices`),
      api(`/api/v1/admin/sites/${state.siteId}/events?limit=${limit}`),
    ]);
    state.site = site;
    state.aps = aps.aps || [];
    state.clients = clients.clients || [];
    state.profiles = profiles.profiles || [];
    state.webFilters = webFilters.categories || [];
    state.accounts = accounts.accounts || [];
    state.devices = devices.devices || [];
    state.events = events.events || [];
    renderAll();
  }

  function stateBadge(active, onLabel, offLabel) {
    return active
      ? `<span class="badge badge-ok"><span class="state-dot"></span>${onLabel}</span>`
      : `<span class="badge badge-off"><span class="state-dot"></span>${offLabel}</span>`;
  }

  function syncBarHtml(applied, target) {
    const synced = target > 0 && applied >= target;
    const pct = target > 0 ? Math.min(100, Math.round((applied / target) * 100)) : 0;
    return `<div class="sync-cell">
      <div class="sync-bar"><div class="sync-fill ${synced ? "" : "lag"}" style="width:${pct}%"></div></div>
      <span>v${applied}/v${target}</span>
    </div>`;
  }

  function renderAll() {
    const onlineAps = state.aps.filter((a) => a.online).length;
    const connectedClients = state.clients.filter((c) => c.status === "connected").length;
    const blockedWf = state.webFilters.filter((w) => w.action === "block").length;
    const curVer = state.site?.config_version ?? 1;

    $("version-badge").textContent = `cfg v${curVer}`;
    $("kpi-aps").textContent = `${onlineAps} / ${state.aps.length}`;
    $("kpi-clients").textContent = `${connectedClients}`;
    $("kpi-rules").textContent = `${state.devices.length + state.accounts.length}`;
    $("kpi-rules-sub").textContent = `${state.devices.length} devices, ${state.accounts.length} users`;
    $("kpi-version").textContent = `v${curVer}`;
    $("kpi-wf-sub").textContent = `${blockedWf} global block${blockedWf === 1 ? "" : "s"}`;

    $("nav-cnt-aps").textContent = state.aps.length;
    $("nav-cnt-clients").textContent = connectedClients;
    $("nav-cnt-devices").textContent = state.devices.length;
    $("nav-cnt-accounts").textContent = state.accounts.length;
    $("nav-cnt-profiles").textContent = state.profiles.length;
    $("nav-cnt-wf").textContent = state.webFilters.length;

    renderOverview();
    renderAps();
    renderClients();
    renderAccounts();
    renderDevices();
    renderProfiles();
    renderCategories();
    renderSettings();
    renderEvents();
  }

  function renderOverview() {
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
      evBody.innerHTML = `<tr><td colspan="4" class="empty-cell">No events reported yet.</td></tr>`;
    } else {
      evBody.innerHTML = recent
        .map((e) => {
          const lvlClass = e.level === "error" ? "badge-off" : e.level === "warn" ? "badge-warn" : "badge-info";
          return `<tr>
            <td class="muted num">${fmtTime(e.ts)}</td>
            <td>${esc(e.ap_name)}</td>
            <td><span class="badge ${lvlClass}">${esc(e.level)}</span></td>
            <td>${esc(e.message)}</td>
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

  $("clients-search").oninput = renderClients;
  $("profiles-search").oninput = renderProfiles;
  $("wf-search").oninput = renderCategories;
  $("events-search").oninput = renderEvents;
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

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll(".nav-item").forEach((b) => {
        b.classList.remove("active");
        b.removeAttribute("aria-current");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-current", "page");
      const tab = btn.dataset.tab;
      state.tab = tab;
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
      $(`tab-${tab}`).classList.remove("hidden");
      $("page-title").textContent = btn.querySelector("span")?.textContent || btn.textContent;
      setDrawerOpen(false);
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
