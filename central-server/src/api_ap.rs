use crate::compiler::compile_site_config;
use crate::db::{IncomingClient, IncomingEvent};
use crate::AppState;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

#[derive(Deserialize)]
pub struct EnrollRequest {
    pub enroll_key: String,
    #[serde(default)]
    pub name: String,
    pub serial: String,
}

#[derive(Deserialize)]
pub struct HeartbeatRequest {
    pub applied_version: i64,
    pub appgated_ver: Option<String>,
    #[serde(default)]
    pub active_grants4: i64,
    #[serde(default)]
    pub active_grants5: i64,
    #[serde(default)]
    pub clients: Option<Vec<IncomingClient>>,
}

#[derive(Deserialize)]
pub struct EventsRequest {
    pub events: Vec<IncomingEvent>,
}

fn auth_ap(headers: &HeaderMap, state: &AppState) -> Result<(i64, i64, String), Response> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth
        .strip_prefix("Bearer ")
        .map(str::trim)
        .unwrap_or("");
    if token.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing bearer token" })),
        )
            .into_response());
    }
    state.db.auth_ap_token(token).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid AP token" })),
        )
            .into_response()
    })
}

pub async fn enroll_ap(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> Response {
    match state.db.enroll_ap_with_key(&req.enroll_key, &req.name, &req.serial) {
        Ok((ap, token)) => (
            StatusCode::CREATED,
            Json(json!({
                "ap_id": ap.id,
                "site_id": ap.site_id,
                "ap_name": ap.name,
                "ap_token": token,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

pub async fn get_ap_config(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (_ap_id, site_id, _ap_name) = match auth_ap(&headers, &state) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let site = match state.db.get_site(site_id) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "site not found" })),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };

    let etag = format!("\"{}\"", site.config_version);
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if inm.trim() == etag || inm.trim() == site.config_version.to_string() {
            return (
                StatusCode::NOT_MODIFIED,
                [(header::ETAG, etag)],
                "",
            )
                .into_response();
        }
    }

    let profiles = state.db.list_profiles(site_id).unwrap_or_default();
    let accounts = state.db.list_accounts(site_id).unwrap_or_default();
    let devices = state.db.list_device_rules(site_id).unwrap_or_default();
    let web_filters = state.db.list_web_filters().unwrap_or_default();
    let compiled = compile_site_config(&site, &profiles, &accounts, &devices, &web_filters);

    (
        StatusCode::OK,
        [(header::ETAG, etag)],
        Json(compiled),
    )
        .into_response()
}

pub async fn get_ap_binary(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (_ap_id, _site_id, _ap_name) = match auth_ap(&headers, &state) {
        Ok(x) => x,
        Err(r) => return r,
    };

    // Look for appgated-linux-arm64 in env override or standard workspace paths.
    let env_path = std::env::var("APPGATE_AP_BINARY").ok();
    let candidates: Vec<std::path::PathBuf> = [
        env_path.map(std::path::PathBuf::from),
        Some(std::path::PathBuf::from("open-source-community/ap/bin/appgated-linux-arm64")),
        Some(std::path::PathBuf::from("../ap/bin/appgated-linux-arm64")),
        Some(std::path::PathBuf::from("./appgated-linux-arm64")),
    ]
    .into_iter()
    .flatten()
    .collect();

    let Some(bin_path) = candidates.into_iter().find(|p| p.is_file()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "appgated-linux-arm64 binary not found on server" })),
        )
            .into_response();
    };

    let bytes = match tokio::task::spawn_blocking(move || std::fs::read(&bin_path)).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };

    let digest = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&bytes);
        hex::encode(h.finalize())
    };
    let etag = format!("\"{}\"", digest);

    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if inm.trim() == etag || inm.trim() == digest {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, etag),
                    (header::HeaderName::from_static("x-appgate-sha256"), digest),
                ],
                "",
            )
                .into_response();
        }
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::ETAG, etag),
            (header::HeaderName::from_static("x-appgate-sha256"), digest),
        ],
        bytes,
    )
        .into_response()
}

pub async fn post_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<HeartbeatRequest>,
) -> Response {
    let (ap_id, site_id, _ap_name) = match auth_ap(&headers, &state) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let ip = peer.ip().to_string();
    if let Err(e) = state.db.record_ap_heartbeat(
        ap_id,
        &ip,
        req.applied_version,
        req.appgated_ver.as_deref(),
        req.active_grants4,
        req.active_grants5,
    ) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    if let Some(clients) = req.clients {
        if let Ok((_count, unknown_ouis)) = state.db.upsert_ap_clients(ap_id, clients) {
            if !unknown_ouis.is_empty() {
                let db = state.db.clone();
                tokio::spawn(async move {
                    for prefix in unknown_ouis.into_iter().take(5) {
                        if db.get_cached_oui(&prefix).is_some() {
                            continue;
                        }
                        let formatted = format!(
                            "{}:{}:{}",
                            &prefix[0..2],
                            &prefix[2..4],
                            &prefix[4..6]
                        );
                        let p_clone = prefix.clone();
                        let vendor = tokio::task::spawn_blocking(move || {
                            let url = format!("https://api.macvendors.com/{}", formatted);
                            let out = std::process::Command::new("curl")
                                .args(["-fsS", "-m", "4", &url])
                                .output()
                                .ok()?;
                            if !out.status.success() {
                                return None;
                            }
                            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                            if text.is_empty() || text.starts_with('{') || text.len() > 80 {
                                return None;
                            }
                            Some(text)
                        })
                        .await
                        .ok()
                        .flatten();

                        if let Some(v) = vendor {
                            let _ = db.set_cached_oui_and_update_clients(&p_clone, &v);
                        }
                        // Respect macvendors.com free-tier rate limit (~1 req/sec).
                        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
                    }
                });
            }
        }
    }
    let current_ver = state
        .db
        .get_site(site_id)
        .ok()
        .flatten()
        .map(|s| s.config_version)
        .unwrap_or(0);
    Json(json!({ "ok": true, "config_version": current_ver })).into_response()
}

#[derive(Deserialize)]
pub struct UsageUploadRequest {
    #[serde(default)]
    pub usage: Vec<crate::db::TrafficUsageInput>,
}

pub async fn post_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UsageUploadRequest>,
) -> Response {
    let (ap_id, site_id, _ap_name) = match auth_ap(&headers, &state) {
        Ok(x) => x,
        Err(r) => return r,
    };
    match state.db.upsert_traffic_usage(site_id, ap_id, req.usage) {
        Ok(count) => Json(json!({ "ok": true, "accepted": count })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn post_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EventsRequest>,
) -> Response {
    let (ap_id, _site_id, _ap_name) = match auth_ap(&headers, &state) {
        Ok(x) => x,
        Err(r) => return r,
    };
    match state.db.insert_events(ap_id, req.events) {
        Ok(count) => Json(json!({ "ok": true, "accepted": count })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
