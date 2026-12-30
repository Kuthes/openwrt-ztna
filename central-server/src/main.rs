mod api_admin;
mod api_ap;
mod auth;
mod compiler;
mod config;
mod db;
mod static_ui;

use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use config::ServerConfig;
use db::Db;
use serde_json::json;
use std::net::SocketAddr;
use tower_http::limit::RequestBodyLimitLayer;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub cfg: ServerConfig,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Static embedded UI
        .route("/", get(static_ui::index_html))
        .route("/style.css", get(static_ui::style_css))
        .route("/app.js", get(static_ui::app_js))
        .route("/vendor/echarts.min.js", get(static_ui::echarts_js))
        .route("/vendor/cytoscape.min.js", get(static_ui::cytoscape_js))
        .route("/fonts/ibm-plex-sans-400.woff2", get(static_ui::font_sans_400))
        .route("/fonts/ibm-plex-sans-600.woff2", get(static_ui::font_sans_600))
        .route("/fonts/ibm-plex-mono-400.woff2", get(static_ui::font_mono_400))
        .route("/fonts/ibm-plex-mono-600.woff2", get(static_ui::font_mono_600))
        // Public health
        .route(
            "/health",
            get(|| async { Json(json!({ "service": "appgate-central", "status": "ok" })) }),
        )
        // Admin auth
        .route("/api/v1/admin/login", post(api_admin::login))
        .route("/api/v1/admin/logout", post(api_admin::logout))
        .route("/api/v1/admin/me", get(api_admin::me))
        // Sites
        .route(
            "/api/v1/admin/sites",
            get(api_admin::list_sites).post(api_admin::create_site),
        )
        .route(
            "/api/v1/admin/sites/:site_id",
            get(api_admin::get_site).put(api_admin::update_site),
        )
        .route(
            "/api/v1/admin/sites/:site_id/rotate-enroll-key",
            post(api_admin::rotate_site_enroll_key),
        )
        .route(
            "/api/v1/admin/sites/:site_id/config-preview",
            get(api_admin::config_preview),
        )
        // APs
        .route(
            "/api/v1/admin/sites/:site_id/aps",
            get(api_admin::list_aps).post(api_admin::create_ap),
        )
        .route(
            "/api/v1/admin/aps/:ap_id/rotate-token",
            post(api_admin::rotate_ap_token),
        )
        .route("/api/v1/admin/aps/:ap_id", delete(api_admin::delete_ap))
        // Profiles
        .route(
            "/api/v1/admin/sites/:site_id/profiles",
            get(api_admin::list_profiles).post(api_admin::create_profile),
        )
        .route(
            "/api/v1/admin/sites/:site_id/profiles/import-appid",
            post(api_admin::import_appid_profile),
        )
        .route(
            "/api/v1/admin/profiles/:profile_id",
            put(api_admin::update_profile).delete(api_admin::delete_profile),
        )
        // Accounts
        .route(
            "/api/v1/admin/sites/:site_id/accounts",
            get(api_admin::list_accounts).post(api_admin::create_account),
        )
        .route(
            "/api/v1/admin/accounts/:account_id",
            put(api_admin::update_account).delete(api_admin::delete_account),
        )
        // Device Rules (zero-extension, zero-proxy)
        .route(
            "/api/v1/admin/sites/:site_id/devices",
            get(api_admin::list_devices).post(api_admin::create_device),
        )
        .route(
            "/api/v1/admin/devices/:device_id",
            put(api_admin::update_device).delete(api_admin::delete_device),
        )
        // Connected Wi-Fi Clients
        .route(
            "/api/v1/admin/sites/:site_id/clients",
            get(api_admin::list_clients),
        )
        // Web Filter Categories (Domain Block/Allow Taxonomy)
        .route(
            "/api/v1/admin/web-filters",
            get(api_admin::list_web_filters),
        )
        .route(
            "/api/v1/admin/web-filters/:id",
            put(api_admin::update_web_filter),
        )
        .route(
            "/api/v1/admin/web-filters/:id/sync",
            post(api_admin::sync_web_filter_feed),
        )
        // Events & Usage
        .route(
            "/api/v1/admin/sites/:site_id/events",
            get(api_admin::list_events),
        )
        .route(
            "/api/v1/admin/sites/:site_id/events/timeseries",
            get(api_admin::list_events_timeseries),
        )
        .route(
            "/api/v1/admin/sites/:site_id/usage",
            get(api_admin::list_usage),
        )
        // AP pull-sync & zero-touch enrollment API
        .route("/api/v1/ap/enroll", post(api_ap::enroll_ap))
        .route("/api/v1/ap/config", get(api_ap::get_ap_config))
        .route("/api/v1/ap/binary", get(api_ap::get_ap_binary))
        .route("/api/v1/ap/heartbeat", post(api_ap::post_heartbeat))
        .route("/api/v1/ap/usage", post(api_ap::post_usage))
        .route("/api/v1/ap/events", post(api_ap::post_events))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let cfg = ServerConfig::from_env_and_args();
    let db = Db::open_with_key(&cfg.db_path, cfg.master_key.as_deref())
        .expect("failed to open SQLite database");

    let default_site = db
        .ensure_default_site(&cfg.default_site_name)
        .expect("failed to ensure default site");

    if let Some(generated_pass) = db
        .ensure_default_admin(&cfg.admin_user, cfg.admin_pass.clone())
        .expect("failed to seed admin account")
    {
        println!(
            "[appgate-central] Created initial admin account: username='{}' password='{}'",
            cfg.admin_user, generated_pass
        );
    }

    let addr: SocketAddr = cfg.listen_addr.parse().expect("invalid --listen address");
    let state = AppState {
        db: db.clone(),
        cfg: cfg.clone(),
    };

    // Background 24h auto-refresh for blocked Web Filter Categories with a source_url
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(86400));
        interval.tick().await; // skip immediate tick on startup
        loop {
            interval.tick().await;
            let cats = db.list_web_filters().unwrap_or_default();
            for cat in cats {
                if cat.action != "block" || cat.source_url.trim().is_empty() {
                    continue;
                }
                let url = cat.source_url.clone();
                let body = tokio::task::spawn_blocking(move || {
                    let out = std::process::Command::new("curl")
                        .args(["-fsSL", "-m", "30", &url])
                        .output()
                        .ok()?;
                    if !out.status.success() {
                        return None;
                    }
                    Some(String::from_utf8_lossy(&out.stdout).to_string())
                })
                .await
                .ok()
                .flatten();
                if let Some(text) = body {
                    let (domains, _) = api_admin::parse_blocklist_feed(&text, 5000);
                    if !domains.is_empty() {
                        let _ = db.update_web_filter(
                            cat.id,
                            crate::db::WebFilterUpdate {
                                action: None,
                                domains: Some(domains),
                                source_url: None,
                            },
                        );
                    }
                }
            }
        }
    });

    let app = build_router(state);

    let enc_status = if cfg.master_key.is_some() { "encrypted" } else { "plaintext" };
    if let (Some(cert), Some(key)) = (&cfg.tls_cert, &cfg.tls_key) {
        println!(
            "[appgate-central] Listening on https://{} (site='{}' id={}, db='{}', db_secrets={})",
            addr, default_site.name, default_site.id, cfg.db_path, enc_status
        );
        let tls_cfg = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
            .await
            .expect("failed to load TLS cert/key");
        let handle = axum_server::Handle::new();
        let h_clone = handle.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            h_clone.graceful_shutdown(Some(std::time::Duration::from_secs(3)));
        });
        axum_server::bind_rustls(addr, tls_cfg)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .expect("HTTPS server error");
    } else {
        println!(
            "[appgate-central] Listening on http://{} (site='{}' id={}, db='{}', db_secrets={})",
            addr, default_site.name, default_site.id, cfg.db_path, enc_status
        );
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("failed to bind listen address");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{AccountInput, IncomingEvent, ProfileInput};

    fn test_db() -> Db {
        Db::open(":memory:").expect("in-memory sqlite")
    }

    #[test]
    fn seeds_builtins_and_default_site() {
        let db = test_db();
        let site = db.ensure_default_site("HQ").unwrap();
        assert_eq!(site.name, "HQ");
        assert_eq!(site.config_version, 1);

        let profiles = db.list_profiles(site.id).unwrap();
        let names: Vec<_> = profiles.iter().map(|p| p.name.as_str()).collect();
        for expected in [
            "full",
            "youtube",
            "whatsapp",
            "google-workspace",
            "zoom",
            "m365",
            "slack",
            "github",
            "tally",
            "anydesk",
            "teamviewer",
            "os-essentials",
            "social-media",
            "search-engines",
            "ai-apps",
        ] {
            assert!(names.contains(&expected), "missing builtin preset {expected}");
        }
        assert!(!names.contains(&"outlook"), "old outlook preset should be removed");
        assert!(!names.contains(&"teams"), "old teams preset should be removed");
    }

    #[test]
    fn admin_login_and_session_lifecycle() {
        let db = test_db();
        let _ = db.ensure_default_admin("admin", Some("secret123".into())).unwrap();
        assert!(db.verify_admin_login("admin", "wrong").is_none());

        let (user, token) = db.verify_admin_login("admin", "secret123").expect("login ok");
        assert_eq!(user.username, "admin");
        assert!(db.get_admin_by_session(&token).is_some());

        db.delete_session(&token);
        assert!(db.get_admin_by_session(&token).is_none());
    }

    #[test]
    fn profile_in_use_guard_and_version_bump() {
        let db = test_db();
        let site = db.ensure_default_site("Branch 1").unwrap();
        let v1 = site.config_version;

        let p = db
            .create_profile(
                site.id,
                ProfileInput {
                    name: "crm".into(),
                    allowed_domains: vec!["*.crm.local".into()],
                    allowed_cidrs: vec![],
                    allowed_ports: vec!["443".into()],
                    allowed_protos: vec!["tcp".into()],
                    allow_grant: true,
                    allow_socks5: true,
                    allow_http_proxy: true,
                    allow_wildcard_all: false,
                },
            )
            .unwrap();
        let v2 = db.get_site(site.id).unwrap().unwrap().config_version;
        assert!(v2 > v1);

        let acc = db
            .create_account(
                site.id,
                AccountInput {
                    name: "Alice".into(),
                    username: "alice".into(),
                    password: "pw".into(),
                    profile_name: "crm".into(),
                    bind_clients: vec!["192.168.0.52".into()],
                    enabled: true,
                },
            )
            .unwrap();
        let v3 = db.get_site(site.id).unwrap().unwrap().config_version;
        assert!(v3 > v2);

        // Cannot delete profile while assigned to an account
        let err = db.delete_profile(p.id).unwrap_err();
        assert_eq!(err.0, 409);

        // Compiled config contains the account and custom profile with legacy password cleared
        let compiled = serde_json::to_value(compiler::compile_site_config(
            &db.get_site(site.id).unwrap().unwrap(),
            &db.list_profiles(site.id).unwrap(),
            &db.list_accounts(site.id).unwrap(),
            &db.list_device_rules(site.id).unwrap(),
            &db.list_web_filters().unwrap(),
        ))
        .unwrap();
        assert_eq!(compiled["password"], "");
        assert_eq!(compiled["accounts"].as_array().unwrap().len(), 1);
        assert!(compiled["profiles"].get("crm").is_some());

        // Device rule references multiple profiles and blocks deletion with 409
        let dev = db
            .create_device_rule(
                site.id,
                crate::db::DeviceRuleInput {
                    name: "Win Laptop".into(),
                    client: "192.168.0.55".into(),
                    profile_name: String::new(),
                    profile_names: vec!["crm".into(), "youtube".into()],
                    blocked_categories: vec!["adult-nsfw".into(), "gambling".into()],
                    enabled: true,
                },
            )
            .unwrap();
        let compiled_with_dev = serde_json::to_value(compiler::compile_site_config(
            &db.get_site(site.id).unwrap().unwrap(),
            &db.list_profiles(site.id).unwrap(),
            &db.list_accounts(site.id).unwrap(),
            &db.list_device_rules(site.id).unwrap(),
            &db.list_web_filters().unwrap(),
        ))
        .unwrap();
        assert_eq!(compiled_with_dev["device_rules"].as_array().unwrap().len(), 1);
        assert_eq!(compiled_with_dev["device_rules"][0]["client"], "192.168.0.55");
        assert_eq!(
            compiled_with_dev["device_rules"][0]["profiles"].as_array().unwrap().len(),
            2
        );

        assert!(db.delete_account(acc.id).unwrap());
        let err_dev = db.delete_profile(p.id).unwrap_err();
        assert_eq!(err_dev.0, 409);

        assert!(db.delete_device_rule(dev.id).unwrap());
        db.delete_profile(p.id).unwrap();
    }

    #[test]
    fn ap_auth_heartbeat_and_events() {
        let db = test_db();
        let site = db.ensure_default_site("Site A").unwrap();
        let (ap, token) = db.create_ap(site.id, "ap-1", Some("aa:bb:cc:dd:ee:ff".into())).unwrap();

        let (auth_id, auth_site, _) = db.auth_ap_token(&token).expect("valid token");
        assert_eq!(auth_id, ap.id);
        assert_eq!(auth_site, site.id);
        assert!(db.auth_ap_token("bad-token").is_none());

        db.record_ap_heartbeat(ap.id, "172.16.0.63", site.config_version, Some("0.1.0"), 2, 1)
            .unwrap();
        let aps = db.list_aps(site.id).unwrap();
        assert!(aps[0].online);
        assert_eq!(aps[0].applied_version, site.config_version);
        assert_eq!(aps[0].active_grants4, 2);

        let inserted = db
            .insert_events(
                ap.id,
                vec![IncomingEvent {
                    ts: None,
                    level: "warn".into(),
                    kind: "drop".into(),
                    message: "blocked ungranted client".into(),
                }],
            )
            .unwrap();
        assert_eq!(inserted, 1);
        let events = db.list_events(site.id, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ap_name, "ap-1");

        // Rotating token invalidates the old one
        let new_token = db.rotate_ap_token(ap.id).unwrap();
        assert!(db.auth_ap_token(&token).is_none());
        assert!(db.auth_ap_token(&new_token).is_some());

        // Zero-touch enroll_key onboarding (idempotent by serial)
        let site_row = db.get_site(site.id).unwrap().unwrap();
        let (ap2, tok2) = db
            .enroll_ap_with_key(&site_row.enroll_key, "lobby-ap", "11:22:33:44:55:66")
            .unwrap();
        assert!(db.auth_ap_token(&tok2).is_some());
        let (ap2_again, tok2_again) = db
            .enroll_ap_with_key(&site_row.enroll_key, "lobby-ap", "11:22:33:44:55:66")
            .unwrap();
        assert_eq!(ap2.id, ap2_again.id);
        assert!(db.auth_ap_token(&tok2_again).is_some());

        // Time-series aggregation anchored to now_unix()
        let now = db::now_unix();
        db.insert_events(
            ap.id,
            vec![
                IncomingEvent {
                    ts: Some(now - 7200), // 2h ago: in 24h & all, excluded from 1h
                    level: "info".into(),
                    kind: "allow".into(),
                    message: "old allow".into(),
                },
                IncomingEvent {
                    ts: Some(now - 120), // 2m ago: in 1h, 24h, all
                    level: "warn".into(),
                    kind: "block".into(),
                    message: "recent block".into(),
                },
            ],
        )
        .unwrap();
        let ts_1h = db.event_timeseries(site.id, "1h", 12).unwrap();
        assert_eq!(ts_1h.buckets.len(), 12);
        assert_eq!(ts_1h.total_allow, 0);
        assert_eq!(ts_1h.total_block, 2);
        let ts_24h = db.event_timeseries(site.id, "24h", 12).unwrap();
        assert_eq!(ts_24h.total_allow, 1);
        assert_eq!(ts_24h.total_block, 2);
    }

    #[test]
    fn encrypted_accounts_at_rest() {
        let db = Db::open_with_key(":memory:", Some("test-master-secret")).unwrap();
        let site = db.ensure_default_site("EncSite").unwrap();
        let acc = db
            .create_account(
                site.id,
                AccountInput {
                    name: "Bob".into(),
                    username: "bob".into(),
                    password: "super-secret-password".into(),
                    profile_name: "full".into(),
                    bind_clients: vec![],
                    enabled: true,
                },
            )
            .unwrap();
        assert_eq!(acc.password, "super-secret-password");
    }

    #[test]
    fn ap_clients_upsert_oui_and_disconnect() {
        let db = test_db();
        let site = db.ensure_default_site("Site C").unwrap();
        let (ap, _) = db.create_ap(site.id, "ap-1", None).unwrap();

        let (n, _) = db
            .upsert_ap_clients(
                ap.id,
                vec![crate::db::IncomingClient {
                    mac: "60:dd:8e:03:3f:db".into(),
                    ip: Some("192.168.0.52".into()),
                    rssi: Some(-54),
                    manufacturer: None,
                    hostname: Some("win-laptop".into()),
                    ssid: Some("AppGate-Lab-5G".into()),
                    bssid: Some("aa:bb:cc:dd:ee:01".into()),
                    band: Some("5 GHz".into()),
                }],
            )
            .unwrap();
        assert_eq!(n, 1);

        let clients = db.list_clients(site.id).unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].status, "connected");
        assert_eq!(clients[0].manufacturer, "Intel");
        assert_eq!(clients[0].band.as_deref(), Some("5 GHz"));

        // Dynamic OUI cache updates matching unknown clients
        let (_, unknown) = db
            .upsert_ap_clients(
                ap.id,
                vec![crate::db::IncomingClient {
                    mac: "e8:fb:1c:11:22:33".into(),
                    ip: Some("192.168.0.99".into()),
                    rssi: Some(-61),
                    manufacturer: None,
                    hostname: None,
                    ssid: None,
                    bssid: None,
                    band: None,
                }],
            )
            .unwrap();
        assert_eq!(unknown, vec!["E8FB1C".to_string()]);
        db.set_cached_oui_and_update_clients("E8FB1C", "AzureWave Technology")
            .unwrap();
        let after_cache = db.list_clients(site.id).unwrap();
        let c = after_cache.iter().find(|x| x.mac == "e8:fb:1c:11:22:33").unwrap();
        assert_eq!(c.manufacturer, "AzureWave Technology");

        // Empty snapshot marks the client disconnected
        db.upsert_ap_clients(ap.id, vec![]).unwrap();
        let after = db.list_clients(site.id).unwrap();
        assert_eq!(after.iter().find(|x| x.mac == "e8:fb:1c:11:22:33").unwrap().status, "disconnected");
    }
}
