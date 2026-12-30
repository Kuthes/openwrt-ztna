use crate::auth::SESSION_COOKIE_NAME;
use crate::compiler::compile_site_config;
use crate::db::{AccountInput, DeviceRuleInput, ProfileInput, SiteUpdate, WebFilterUpdate};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct CreateSiteRequest {
    pub name: String,
}

#[derive(Deserialize)]
pub struct CreateApRequest {
    pub name: String,
    pub serial: Option<String>,
}

#[derive(Deserialize)]
pub struct ImportAppIdRequest {
    pub app_id: String,
    pub name: Option<String>,
    pub allowed_ports: Option<Vec<String>>,
    pub allowed_protos: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct EventsQuery {
    pub limit: Option<i64>,
}

#[derive(Deserialize)]
pub struct TimeSeriesQuery {
    pub window: Option<String>,
    pub buckets: Option<i64>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn require_admin(jar: &CookieJar, state: &AppState) -> Result<crate::db::AdminUser, Response> {
    let cookie = jar
        .get(SESSION_COOKIE_NAME)
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    state
        .db
        .get_admin_by_session(cookie.value())
        .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "session expired"))
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> Response {
    let Some((user, token)) = state.db.verify_admin_login(&req.username, &req.password) else {
        return err_resp(StatusCode::UNAUTHORIZED, "invalid credentials");
    };
    let cookie = Cookie::build((SESSION_COOKIE_NAME, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(state.cfg.secure_cookies)
        .build();
    (jar.add(cookie), Json(json!({ "user": user }))).into_response()
}

pub async fn logout(State(state): State<AppState>, jar: CookieJar) -> Response {
    if let Some(c) = jar.get(SESSION_COOKIE_NAME) {
        state.db.delete_session(c.value());
    }
    let removal = Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .build();
    (jar.remove(removal), Json(json!({ "ok": true }))).into_response()
}

pub async fn me(State(state): State<AppState>, jar: CookieJar) -> Response {
    let user = match require_admin(&jar, &state) {
        Ok(u) => u,
        Err(r) => return r,
    };
    Json(json!({ "user": user })).into_response()
}

// --- Sites ---
pub async fn list_sites(State(state): State<AppState>, jar: CookieJar) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_sites() {
        Ok(sites) => Json(json!({ "sites": sites })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn create_site(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(req): Json<CreateSiteRequest>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.create_site(&req.name) {
        Ok(site) => (StatusCode::CREATED, Json(site)).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn get_site(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.get_site(site_id) {
        Ok(Some(site)) => Json(site).into_response(),
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "site not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn update_site(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Json(upd): Json<SiteUpdate>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.update_site(site_id, upd) {
        Ok(site) => Json(site).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn rotate_site_enroll_key(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.rotate_site_enroll_key(site_id) {
        Ok(key) => Json(json!({ "enroll_key": key })).into_response(),
        Err(e) => err_resp(StatusCode::NOT_FOUND, e),
    }
}

pub async fn config_preview(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    let site = match state.db.get_site(site_id) {
        Ok(Some(s)) => s,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "site not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let profiles = state.db.list_profiles(site_id).unwrap_or_default();
    let accounts = state.db.list_accounts(site_id).unwrap_or_default();
    let devices = state.db.list_device_rules(site_id).unwrap_or_default();
    let web_filters = state.db.list_web_filters().unwrap_or_default();
    let compiled = compile_site_config(&site, &profiles, &accounts, &devices, &web_filters);
    Json(json!({
        "config_version": site.config_version,
        "config": compiled,
    }))
    .into_response()
}

// --- APs ---
pub async fn list_aps(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_aps(site_id) {
        Ok(aps) => Json(json!({ "aps": aps })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn create_ap(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Json(req): Json<CreateApRequest>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.create_ap(site_id, &req.name, req.serial) {
        Ok((ap, token)) => (
            StatusCode::CREATED,
            Json(json!({ "ap": ap, "ap_token": token })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn rotate_ap_token(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(ap_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.rotate_ap_token(ap_id) {
        Ok(token) => Json(json!({ "ap_token": token })).into_response(),
        Err(e) => err_resp(StatusCode::NOT_FOUND, e),
    }
}

pub async fn delete_ap(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(ap_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.delete_ap(ap_id) {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => err_resp(StatusCode::NOT_FOUND, "AP not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// --- Profiles ---
pub async fn list_profiles(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_profiles(site_id) {
        Ok(profiles) => Json(json!({ "profiles": profiles })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn import_appid_profile(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Json(req): Json<ImportAppIdRequest>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    let app_id = req.app_id.trim().to_lowercase();
    if app_id.is_empty()
        || !app_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "app_id may only contain lowercase letters, numbers, '-' and '_'",
        );
    }

    let aid_fetch = app_id.clone();
    let body = match tokio::task::spawn_blocking(move || {
        let url = format!(
            "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/{}",
            aid_fetch
        );
        let out = std::process::Command::new("curl")
            .args(["-fsSL", "-m", "15", &url])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "app_id '{}' not found in v2fly/domain-list-community",
                aid_fetch
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    })
    .await
    {
        Ok(Ok(text)) => text,
        Ok(Err(e)) => return err_resp(StatusCode::BAD_GATEWAY, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let (domains, total_in_feed) = parse_blocklist_feed(&body, 500);
    if domains.is_empty() {
        return err_resp(
            StatusCode::BAD_GATEWAY,
            format!("app_id '{}' returned no domains", app_id),
        );
    }
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&app_id)
        .to_string();
    let ports = req
        .allowed_ports
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["443".into(), "80".into()]);
    let protos = req
        .allowed_protos
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["tcp".into()]);

    match state.db.create_profile(
        site_id,
        ProfileInput {
            name,
            allowed_domains: domains,
            allowed_cidrs: vec![],
            allowed_ports: ports,
            allowed_protos: protos,
            allow_grant: true,
            allow_socks5: true,
            allow_http_proxy: true,
            allow_wildcard_all: false,
        },
    ) {
        Ok(p) => (
            StatusCode::CREATED,
            Json(json!({
                "profile": p,
                "imported": p.allowed_domains.len(),
                "total_in_feed": total_in_feed,
            })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn create_profile(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Json(inp): Json<ProfileInput>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.create_profile(site_id, inp) {
        Ok(p) => (StatusCode::CREATED, Json(p)).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn update_profile(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(profile_id): Path<i64>,
    Json(inp): Json<ProfileInput>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.update_profile(profile_id, inp) {
        Ok(p) => Json(p).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn delete_profile(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(profile_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.delete_profile(profile_id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err((code, msg)) => err_resp(
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            msg,
        ),
    }
}

// --- Accounts ---
pub async fn list_accounts(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_accounts(site_id) {
        Ok(accounts) => Json(json!({ "accounts": accounts })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn create_account(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Json(inp): Json<AccountInput>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.create_account(site_id, inp) {
        Ok(a) => (StatusCode::CREATED, Json(a)).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn update_account(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(account_id): Path<i64>,
    Json(inp): Json<AccountInput>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.update_account(account_id, inp) {
        Ok(a) => Json(a).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn delete_account(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(account_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.delete_account(account_id) {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => err_resp(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// --- Device Rules ---
pub async fn list_devices(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_device_rules(site_id) {
        Ok(devices) => Json(json!({ "devices": devices })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn create_device(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Json(inp): Json<DeviceRuleInput>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.create_device_rule(site_id, inp) {
        Ok(d) => (StatusCode::CREATED, Json(d)).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn update_device(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(device_id): Path<i64>,
    Json(inp): Json<DeviceRuleInput>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.update_device_rule(device_id, inp) {
        Ok(d) => Json(d).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

pub async fn delete_device(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(device_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.delete_device_rule(device_id) {
        Ok(true) => Json(json!({ "ok": true })).into_response(),
        Ok(false) => err_resp(StatusCode::NOT_FOUND, "device rule not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// --- Connected Clients ---
pub async fn list_clients(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_clients(site_id) {
        Ok(clients) => Json(json!({ "clients": clients })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// --- Web Filter Categories ---
pub async fn list_web_filters(State(state): State<AppState>, jar: CookieJar) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_web_filters() {
        Ok(categories) => Json(json!({ "categories": categories })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn update_web_filter(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
    Json(upd): Json<WebFilterUpdate>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.update_web_filter(id, upd) {
        Ok(cat) => Json(cat).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

/// Parses raw HaGeZi / Pi-hole / hosts / domain-list text into normalized domains.
pub fn parse_blocklist_feed(body: &str, max_domains: usize) -> (Vec<String>, usize) {
    let mut all = Vec::new();
    let mut total_seen = 0usize;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with(';')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let first = match parts.next() {
            Some(x) => x,
            None => continue,
        };
        let candidate = if first == "0.0.0.0" || first == "127.0.0.1" || first == "::1" {
            match parts.next() {
                Some(h) => h,
                None => continue,
            }
        } else if first.starts_with("include:") || first.starts_with("regexp:") {
            continue;
        } else if let Some(rest) = first.strip_prefix("full:") {
            rest
        } else if let Some(rest) = first.strip_prefix("domain:") {
            rest
        } else {
            first
        };
        let clean = candidate.trim_end_matches('.').to_lowercase();
        if clean.is_empty()
            || clean == "localhost"
            || !clean.contains('.')
            || clean.contains('/')
            || clean.starts_with('|')
            || clean.starts_with("@@")
        {
            continue;
        }
        total_seen += 1;
        if all.len() < max_domains {
            let entry = if clean.starts_with("*.") {
                clean
            } else {
                format!("*.{}", clean)
            };
            all.push(entry);
        }
    }
    (all, total_seen)
}

pub async fn sync_web_filter_feed(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    let cat = match state
        .db
        .list_web_filters()
        .ok()
        .and_then(|list| list.into_iter().find(|c| c.id == id))
    {
        Some(c) => c,
        None => return err_resp(StatusCode::NOT_FOUND, "web filter category not found"),
    };
    let url = cat.source_url.trim().to_string();
    if url.is_empty() || (!url.starts_with("https://") && !url.starts_with("http://")) {
        return err_resp(StatusCode::BAD_REQUEST, "no valid source_url configured");
    }

    let body = match tokio::task::spawn_blocking(move || {
        let out = std::process::Command::new("curl")
            .args(["-fsSL", "-m", "30", &url])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "curl failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    })
    .await
    {
        Ok(Ok(text)) => text,
        Ok(Err(e)) => return err_resp(StatusCode::BAD_GATEWAY, e),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    // Cap to 5000 domains per category to keep OpenWrt AP config lightweight.
    let (domains, total_in_feed) = parse_blocklist_feed(&body, 5000);
    if domains.is_empty() {
        return err_resp(StatusCode::BAD_GATEWAY, "feed returned no valid domains");
    }
    let imported = domains.len();
    match state.db.update_web_filter(
        id,
        WebFilterUpdate {
            action: None,
            domains: Some(domains),
            source_url: None,
        },
    ) {
        Ok(updated) => Json(json!({
            "category": updated,
            "imported": imported,
            "total_in_feed": total_in_feed,
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// --- Events ---
pub async fn list_events(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_events(site_id, q.limit.unwrap_or(100)) {
        Ok(events) => Json(json!({ "events": events })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_events_timeseries(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
    Query(q): Query<TimeSeriesQuery>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    let window = q.window.as_deref().unwrap_or("all");
    let buckets = q.buckets.unwrap_or(12);
    match state.db.event_timeseries(site_id, window, buckets) {
        Ok(ts) => Json(ts).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn list_usage(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(site_id): Path<i64>,
) -> Response {
    if let Err(r) = require_admin(&jar, &state) {
        return r;
    }
    match state.db.list_traffic_usage(site_id) {
        Ok(usage) => Json(json!({ "usage": usage })).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
