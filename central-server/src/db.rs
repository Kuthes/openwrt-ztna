use crate::auth::{
    constant_time_eq, decrypt_secret, derive_aes_key, encrypt_secret, generate_token_hex,
    hash_password, sha256_hex,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    enc_key: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub site_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRow {
    pub id: i64,
    pub name: String,
    pub config_version: i64,
    pub enabled: bool,
    pub tuple_mode: String,
    pub grant_enabled: bool,
    pub grant_port: i64,
    pub grant_timeout: i64,
    pub grant_timeout_5tuple: i64,
    pub allow_udp_4tuple: bool,
    pub dns_learn: bool,
    pub socks5_enabled: bool,
    pub socks5_port: i64,
    pub http_proxy_enabled: bool,
    pub http_proxy_port: i64,
    pub http_proxy_tls: bool,
    pub ipv6_policy: String,
    pub block_quic: bool,
    pub block_dot: bool,
    pub allow_dns: bool,
    pub allow_ntp: bool,
    pub allow_lan: bool,
    pub log_drops: bool,
    pub log_proxy: bool,
    pub proxy_allow_private: bool,
    pub max_grants_per_sec: f64,
    pub max_grant_burst: i64,
    pub dns_cache_ttl: i64,
    pub enroll_key: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteUpdate {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub tuple_mode: Option<String>,
    pub grant_enabled: Option<bool>,
    pub grant_port: Option<i64>,
    pub grant_timeout: Option<i64>,
    pub grant_timeout_5tuple: Option<i64>,
    pub allow_udp_4tuple: Option<bool>,
    pub dns_learn: Option<bool>,
    pub socks5_enabled: Option<bool>,
    pub socks5_port: Option<i64>,
    pub http_proxy_enabled: Option<bool>,
    pub http_proxy_port: Option<i64>,
    pub http_proxy_tls: Option<bool>,
    pub ipv6_policy: Option<String>,
    pub block_quic: Option<bool>,
    pub block_dot: Option<bool>,
    pub allow_dns: Option<bool>,
    pub allow_ntp: Option<bool>,
    pub allow_lan: Option<bool>,
    pub log_drops: Option<bool>,
    pub log_proxy: Option<bool>,
    pub proxy_allow_private: Option<bool>,
    pub max_grants_per_sec: Option<f64>,
    pub max_grant_burst: Option<i64>,
    pub dns_cache_ttl: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApRow {
    pub id: i64,
    pub site_id: i64,
    pub name: String,
    pub serial: Option<String>,
    pub applied_version: i64,
    pub last_seen_at: Option<i64>,
    pub last_ip: Option<String>,
    pub appgated_ver: Option<String>,
    pub active_grants4: i64,
    pub active_grants5: i64,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileRow {
    pub id: i64,
    pub site_id: Option<i64>,
    pub name: String,
    pub is_builtin: bool,
    pub category: String,
    pub risk_level: String,
    pub allowed_domains: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub allowed_ports: Vec<String>,
    pub allowed_protos: Vec<String>,
    pub allow_grant: bool,
    pub allow_socks5: bool,
    pub allow_http_proxy: bool,
    pub allow_wildcard_all: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebFilterCategoryRow {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub action: String,
    pub domains: Vec<String>,
    pub source_url: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebFilterUpdate {
    pub action: Option<String>,
    pub domains: Option<Vec<String>>,
    pub source_url: Option<String>,
}

/// Maps built-in App-ID profiles to Palo Alto / FortiGuard / UniFi style categories and risk levels.
pub fn app_category_meta(name: &str) -> (&'static str, &'static str) {
    match name {
        "full" => ("General Access", "High"),
        "youtube" => ("Video & Streaming", "Low"),
        "whatsapp" => ("Messaging & Chat", "Medium"),
        "slack" => ("Messaging & Chat", "Low"),
        "social-media" => ("Social Media", "Medium"),
        "zoom" => ("Collaboration & Meetings", "Low"),
        "google-workspace" => ("Productivity & Cloud", "Low"),
        "m365" => ("Productivity & Cloud", "Low"),
        "ai-apps" => ("AI Assistants", "Medium"),
        "search-engines" => ("Search Engines", "Low"),
        "github" => ("Developer Tools", "Low"),
        "tally" => ("Business & ERP", "Low"),
        "anydesk" | "teamviewer" => ("Remote Access", "High"),
        "os-essentials" => ("OS & Push Essentials", "Low"),
        _ => ("Custom App", "Low"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileInput {
    pub name: String,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<String>,
    #[serde(default = "default_protos")]
    pub allowed_protos: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_grant: bool,
    #[serde(default = "default_true")]
    pub allow_socks5: bool,
    #[serde(default = "default_true")]
    pub allow_http_proxy: bool,
    #[serde(default)]
    pub allow_wildcard_all: bool,
}

fn default_protos() -> Vec<String> {
    vec!["tcp".to_string()]
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRow {
    pub id: i64,
    pub site_id: i64,
    pub name: String,
    pub username: String,
    pub password: String,
    pub profile_name: String,
    pub bind_clients: Vec<String>,
    pub enabled: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInput {
    pub name: String,
    pub username: String,
    pub password: String,
    pub profile_name: String,
    #[serde(default)]
    pub bind_clients: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRuleRow {
    pub id: i64,
    pub site_id: i64,
    pub name: String,
    pub client: String,
    pub profile_name: String,
    pub profile_names: Vec<String>,
    pub blocked_categories: Vec<String>,
    pub enabled: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRuleInput {
    pub name: String,
    pub client: String,
    #[serde(default)]
    pub profile_name: String,
    #[serde(default)]
    pub profile_names: Vec<String>,
    #[serde(default)]
    pub blocked_categories: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn parse_profile_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let s = part.trim();
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    out
}

fn normalize_device_profiles(inp: &DeviceRuleInput) -> Vec<String> {
    let mut out = Vec::new();
    for p in &inp.profile_names {
        let s = p.trim();
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    if out.is_empty() {
        out = parse_profile_list(&inp.profile_name);
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRow {
    pub id: i64,
    pub ap_id: i64,
    pub ap_name: String,
    pub mac: String,
    pub ip: Option<String>,
    pub rssi: Option<i64>,
    pub manufacturer: String,
    pub hostname: Option<String>,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub band: Option<String>,
    pub status: String,
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingClient {
    pub mac: String,
    pub ip: Option<String>,
    pub rssi: Option<i64>,
    pub manufacturer: Option<String>,
    pub hostname: Option<String>,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub band: Option<String>,
}

/// Returns the normalized 6-char uppercase hex OUI prefix (e.g. "60DD8E").
pub fn oui_prefix(mac: &str) -> Option<String> {
    let hex_only: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .flat_map(|c| c.to_uppercase())
        .collect();
    if hex_only.len() == 6 {
        Some(hex_only)
    } else {
        None
    }
}

/// Returns true if the MAC has the IEEE locally-administered bit set (randomized/private).
pub fn is_randomized_mac(mac: &str) -> bool {
    if let Some(p) = oui_prefix(mac) {
        if let Ok(first_byte) = u8::from_str_radix(&p[0..2], 16) {
            return (first_byte & 0x02) != 0;
        }
    }
    false
}

/// Lightweight built-in OUI prefix lookup (no external dependencies).
pub fn lookup_oui(mac: &str) -> &'static str {
    let hex_only: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .flat_map(|c| c.to_uppercase())
        .collect();
    if hex_only.len() < 6 {
        return "Unknown";
    }
    match hex_only.as_str() {
        // Apple
        "000393" | "001CB3" | "0025BC" | "040CCE" | "14109F" | "28CFE9" | "3C0630"
        | "40331A" | "5CF938" | "60F81D" | "705681" | "7831C1" | "843835" | "8C8590"
        | "A45E60" | "ACBC32" | "B8E856" | "C82A14" | "D02598" | "DC2B2A" | "F01898"
        | "F45C89" => "Apple",
        // Intel
        "001500" | "001B77" | "0024D6" | "08D40C" | "100BA9" | "3413E8" | "4851B7"
        | "5C514F" | "60DD8E" | "681729" | "78929C" | "8086F2" | "8C8D28" | "94E979"
        | "A0C589" | "B4B686" | "C85B76" | "D43D7E" | "E4A471" | "F48C50" => "Intel",
        // Samsung
        "001247" | "0015B9" | "002119" | "002454" | "10D542" | "18227E" | "28987B"
        | "3423BA" | "400E85" | "5001BB" | "5CA39D" | "781FDB" | "8425DB" | "94350A"
        | "AC3613" | "BC1485" | "CC07AB" | "D022BE" | "E458E7" | "F47B5E" => "Samsung",
        // Google
        "3C5AB4" | "546009" | "94EB2C" | "A47733" | "F4F5D8" | "F88FCA" => "Google",
        // Xiaomi
        "04CF8C" | "102AB3" | "286C07" | "34CE00" | "50642B" | "64CC2E" | "7811DC"
        | "8CFABE" | "98FAE3" | "ACF7F3" | "C40BCB" | "F8A45F" => "Xiaomi",
        // OnePlus
        "94652D" | "A45046" | "C0EEFB" => "OnePlus",
        // Realtek
        "00E04C" | "1C872C" | "485D60" | "54E1AD" | "74DA38" | "801F02" | "E84E06" => "Realtek",
        // Qualcomm / Atheros
        "00037F" | "001374" | "002401" | "18A6F7" | "647002" | "9C9726" => "Qualcomm",
        // MediaTek
        "000C43" | "0017A5" | "7C8BCA" | "D850E6" => "MediaTek",
        // Broadcom
        "001018" | "001BE9" | "B827EB" | "DC2C6E" => "Broadcom",
        // Espressif
        "240AC4" | "246F28" | "30AEA4" | "3C71BF" | "84CCA8" | "A4CF12" | "B4E62D"
        | "C44F33" | "ECFABC" => "Espressif",
        // Dell / HP / Lenovo
        "001422" | "001AA0" | "180373" | "34E6D7" | "54BF64" | "B8CA3A" => "Dell",
        "001CC4" | "00215A" | "101F74" | "3CD92B" | "705A0F" | "A0D3C1" => "HP",
        "0012FE" | "0021CC" | "28D244" | "507B9D" | "60D9C7" => "Lenovo",
        // TP-Link / Cisco / Ubiquiti
        "002719" | "14CC20" | "50C7BF" | "60E327" | "C025E9" => "TP-Link",
        "00000C" | "001BD5" | "58AC78" | "F02929" => "Cisco",
        "002722" | "24A43C" | "74ACB9" | "F09FC2" => "Ubiquiti",
        // Locally administered (randomized private MAC)
        _ => {
            if let Ok(first_byte) = u8::from_str_radix(&hex_only[0..2], 16) {
                if (first_byte & 0x02) != 0 {
                    return "Private/Randomized MAC";
                }
            }
            "Unknown"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRow {
    pub id: i64,
    pub ap_id: i64,
    pub ap_name: String,
    pub ts: i64,
    pub level: String,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventTimeSeriesBucket {
    pub start_ts: i64,
    pub end_ts: i64,
    pub allow: i64,
    pub block: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventTimeSeries {
    pub server_now: i64,
    pub window: String,
    pub total_allow: i64,
    pub total_block: i64,
    pub buckets: Vec<EventTimeSeriesBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingEvent {
    pub ts: Option<i64>,
    #[serde(default = "default_info")]
    pub level: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    pub message: String,
}

fn default_info() -> String {
    "info".to_string()
}
fn default_kind() -> String {
    "drop".to_string()
}

impl Db {
    pub fn open(path: &str) -> Result<Self, rusqlite::Error> {
        Self::open_with_key(path, None)
    }

    pub fn open_with_key(path: &str, master_key: Option<&str>) -> Result<Self, rusqlite::Error> {
        let conn = if path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;",
        )?;
        let enc_key = master_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(derive_aes_key);
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            enc_key,
        };
        db.migrate()?;
        db.seed_builtins()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS admins (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'owner',
                site_id       INTEGER REFERENCES sites(id) ON DELETE SET NULL,
                created_at    INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sites (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                name                 TEXT NOT NULL UNIQUE,
                config_version       INTEGER NOT NULL DEFAULT 1,
                enabled              INTEGER NOT NULL DEFAULT 1,
                tuple_mode           TEXT NOT NULL DEFAULT 'both',
                grant_enabled        INTEGER NOT NULL DEFAULT 1,
                grant_port           INTEGER NOT NULL DEFAULT 8080,
                grant_timeout        INTEGER NOT NULL DEFAULT 300,
                grant_timeout_5tuple INTEGER NOT NULL DEFAULT 30,
                allow_udp_4tuple     INTEGER NOT NULL DEFAULT 0,
                dns_learn            INTEGER NOT NULL DEFAULT 1,
                socks5_enabled       INTEGER NOT NULL DEFAULT 1,
                socks5_port          INTEGER NOT NULL DEFAULT 1080,
                http_proxy_enabled   INTEGER NOT NULL DEFAULT 1,
                http_proxy_port      INTEGER NOT NULL DEFAULT 3128,
                http_proxy_tls       INTEGER NOT NULL DEFAULT 0,
                ipv6_policy          TEXT NOT NULL DEFAULT 'reject',
                block_quic           INTEGER NOT NULL DEFAULT 1,
                block_dot            INTEGER NOT NULL DEFAULT 1,
                allow_dns            INTEGER NOT NULL DEFAULT 1,
                allow_ntp            INTEGER NOT NULL DEFAULT 1,
                allow_lan            INTEGER NOT NULL DEFAULT 1,
                log_drops            INTEGER NOT NULL DEFAULT 1,
                log_proxy            INTEGER NOT NULL DEFAULT 1,
                proxy_allow_private  INTEGER NOT NULL DEFAULT 0,
                max_grants_per_sec   REAL NOT NULL DEFAULT 50,
                max_grant_burst      INTEGER NOT NULL DEFAULT 100,
                dns_cache_ttl        INTEGER NOT NULL DEFAULT 30,
                enroll_key           TEXT NOT NULL DEFAULT '',
                updated_at           INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS aps (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id         INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
                name            TEXT NOT NULL,
                serial          TEXT UNIQUE,
                token_hash      TEXT NOT NULL,
                applied_version INTEGER NOT NULL DEFAULT 0,
                last_seen_at    INTEGER,
                last_ip         TEXT,
                appgated_ver    TEXT,
                active_grants4  INTEGER NOT NULL DEFAULT 0,
                active_grants5  INTEGER NOT NULL DEFAULT 0,
                UNIQUE(site_id, name)
            );

            CREATE TABLE IF NOT EXISTS profiles (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id            INTEGER REFERENCES sites(id) ON DELETE CASCADE,
                name               TEXT NOT NULL,
                is_builtin         INTEGER NOT NULL DEFAULT 0,
                allowed_domains    TEXT NOT NULL DEFAULT '[]',
                allowed_cidrs      TEXT NOT NULL DEFAULT '[]',
                allowed_ports      TEXT NOT NULL DEFAULT '[]',
                allowed_protos     TEXT NOT NULL DEFAULT '[\"tcp\"]',
                allow_grant        INTEGER NOT NULL DEFAULT 1,
                allow_socks5       INTEGER NOT NULL DEFAULT 1,
                allow_http_proxy   INTEGER NOT NULL DEFAULT 1,
                allow_wildcard_all INTEGER NOT NULL DEFAULT 0,
                updated_at         INTEGER NOT NULL,
                UNIQUE(site_id, name)
            );

            CREATE TABLE IF NOT EXISTS accounts (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id      INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
                name         TEXT NOT NULL,
                username     TEXT NOT NULL,
                password     TEXT NOT NULL,
                profile_name TEXT NOT NULL,
                bind_clients TEXT NOT NULL DEFAULT '[]',
                enabled      INTEGER NOT NULL DEFAULT 1,
                updated_at   INTEGER NOT NULL,
                UNIQUE(site_id, username)
            );

            CREATE TABLE IF NOT EXISTS device_rules (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id            INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
                name               TEXT NOT NULL,
                client             TEXT NOT NULL,
                profile_name       TEXT NOT NULL,
                blocked_categories TEXT NOT NULL DEFAULT '[]',
                enabled            INTEGER NOT NULL DEFAULT 1,
                updated_at         INTEGER NOT NULL,
                UNIQUE(site_id, client)
            );

            CREATE TABLE IF NOT EXISTS oui_cache (
                prefix     TEXT PRIMARY KEY,
                vendor     TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS web_filter_categories (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                slug        TEXT NOT NULL UNIQUE,
                name        TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                kind        TEXT NOT NULL DEFAULT 'security',
                action      TEXT NOT NULL DEFAULT 'allow',
                domains     TEXT NOT NULL DEFAULT '[]',
                source_url  TEXT NOT NULL DEFAULT '',
                updated_at  INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ap_clients (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ap_id        INTEGER NOT NULL REFERENCES aps(id) ON DELETE CASCADE,
                mac          TEXT NOT NULL,
                ip           TEXT,
                rssi         INTEGER,
                manufacturer TEXT,
                hostname     TEXT,
                ssid         TEXT,
                bssid        TEXT,
                band         TEXT,
                status       TEXT NOT NULL DEFAULT 'connected',
                last_seen_at INTEGER NOT NULL,
                UNIQUE(ap_id, mac)
            );

            CREATE TABLE IF NOT EXISTS ap_events (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                ap_id   INTEGER NOT NULL REFERENCES aps(id) ON DELETE CASCADE,
                ts      INTEGER NOT NULL,
                level   TEXT NOT NULL,
                kind    TEXT NOT NULL,
                message TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ap_events_ap_ts ON ap_events(ap_id, ts DESC);

            CREATE TABLE IF NOT EXISTS traffic_usage (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id         INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
                ap_id           INTEGER NOT NULL REFERENCES aps(id) ON DELETE CASCADE,
                client_mac      TEXT NOT NULL DEFAULT '',
                client_ip       TEXT NOT NULL DEFAULT '',
                app_name        TEXT NOT NULL,
                total_rx_bytes  INTEGER NOT NULL DEFAULT 0,
                total_tx_bytes  INTEGER NOT NULL DEFAULT 0,
                last_rx_bytes   INTEGER NOT NULL DEFAULT 0,
                last_tx_bytes   INTEGER NOT NULL DEFAULT 0,
                updated_at      INTEGER NOT NULL,
                UNIQUE(site_id, ap_id, client_mac, client_ip, app_name)
            );

            CREATE INDEX IF NOT EXISTS idx_traffic_usage_site ON traffic_usage(site_id, updated_at DESC);",
        )?;
        // Safe migration for existing DBs created before blocked_categories existed on device_rules.
        let _ = conn.execute(
            "ALTER TABLE device_rules ADD COLUMN blocked_categories TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE sites ADD COLUMN block_dot INTEGER NOT NULL DEFAULT 1",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE sites ADD COLUMN enroll_key TEXT NOT NULL DEFAULT ''",
            [],
        );
        // Backfill missing site enrollment keys
        let site_ids: Vec<i64> = {
            let mut stmt = conn.prepare("SELECT id FROM sites WHERE enroll_key = ''")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.filter_map(Result::ok).collect()
        };
        for sid in site_ids {
            let k = generate_token_hex(16);
            conn.execute("UPDATE sites SET enroll_key = ?1 WHERE id = ?2", params![k, sid])?;
        }
        Ok(())
    }

    fn seed_builtins(&self) -> Result<(), rusqlite::Error> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let builtins: Vec<(&str, &[&str], &[&str], &[&str], &[&str], bool)> = vec![
            ("full", &[], &[], &[], &["tcp", "udp"], true),
            (
                "youtube",
                &[
                    "youtube.com",
                    "*.youtube.com",
                    "youtu.be",
                    "youtube-nocookie.com",
                    "*.youtube-nocookie.com",
                    "*.googlevideo.com",
                    "*.gvt1.com",
                    "gvt1.com",
                    "*.ytimg.com",
                    "*.ggpht.com",
                    "*.googleusercontent.com",
                    "youtubei.googleapis.com",
                    "youtube.googleapis.com",
                    "apis.google.com",
                    "*.gstatic.com",
                    "accounts.google.com",
                    "www.google.com",
                ],
                &[],
                &["443", "80"],
                &["tcp"],
                false,
            ),
            (
                "whatsapp",
                &[
                    "*.whatsapp.net",
                    "*.whatsapp.com",
                    "wa.me",
                    "*.fbcdn.net",
                ],
                &[],
                &["443", "80", "3478", "4244", "5222", "5223", "5228", "5242"],
                &["tcp", "udp"],
                false,
            ),
            (
                "google-workspace",
                &[
                    "www.google.com",
                    "accounts.google.com",
                    "apis.google.com",
                    "*.googleapis.com",
                    "*.gstatic.com",
                    "*.googleusercontent.com",
                    "drive.google.com",
                    "*.drive.google.com",
                    "googledrive.com",
                    "docs.google.com",
                    "*.docs.google.com",
                    "*.c.docs.google.com",
                    "sheets.google.com",
                    "slides.google.com",
                    "drive.usercontent.google.com",
                    "script.google.com",
                    "meet.google.com",
                    "mail.google.com",
                    "crl.pki.goog",
                    "c.pki.goog",
                    "ocsp.pki.goog",
                ],
                &[],
                &["443", "80", "3478", "19302-19309"],
                &["tcp", "udp"],
                false,
            ),
            (
                "zoom",
                &[
                    "*.zoom.us",
                    "*.zoom.com",
                    "*.zoomonprem.com",
                    "gstatic.com",
                    "googleapis.com",
                    "*.hcaptcha.com",
                    "*.digicert.com",
                    "*.sectigo.com",
                    "ocsp.usertrust.com",
                    "ocsp.comodoca.com",
                ],
                &[],
                &["443", "80", "3478-3479", "8801-8810"],
                &["tcp", "udp"],
                false,
            ),
            (
                "m365",
                &[
                    "outlook.office365.com",
                    "outlook.office.com",
                    "*.outlook.com",
                    "*.office365.com",
                    "*.office.com",
                    "smtp.office365.com",
                    "login.microsoftonline.com",
                    "login.live.com",
                    "*.msauth.net",
                    "*.msftauth.net",
                    "autodiscover-s.outlook.com",
                    "*.protection.outlook.com",
                    "teams.microsoft.com",
                    "*.teams.microsoft.com",
                    "*.teams.cloud.microsoft",
                    "*.lync.com",
                    "*.skype.com",
                    "*.sfbassets.com",
                    "*.trafficmanager.net",
                    "graph.microsoft.com",
                    "*.msecnd.net",
                    "*.sharepoint.com",
                    "*.onedrive.com",
                    "*.live.com",
                ],
                &[
                    "52.112.0.0/14",
                    "52.120.0.0/14",
                    "52.122.0.0/15",
                    "13.107.64.0/18",
                ],
                &["443", "80", "587", "993", "3478-3481"],
                &["tcp", "udp"],
                false,
            ),
            (
                "slack",
                &[
                    "*.slack.com",
                    "slack-edge.com",
                    "*.slack-edge.com",
                    "wss-primary.slack.com",
                    "wss-backup.slack.com",
                    "wss-mobile.slack.com",
                ],
                &[],
                &["443", "3478"],
                &["tcp", "udp"],
                false,
            ),
            (
                "github",
                &[
                    "github.com",
                    "*.github.com",
                    "api.github.com",
                    "github.githubassets.com",
                    "avatars.githubusercontent.com",
                    "raw.githubusercontent.com",
                    "gist.github.com",
                ],
                &[],
                &["443", "80", "22"],
                &["tcp"],
                false,
            ),
            (
                "tally",
                &[
                    "tallysolutions.com",
                    "*.tallysolutions.com",
                    "*.tallyenterprise.com",
                ],
                &[],
                &["443", "80", "9000-9009", "9050", "9999"],
                &["tcp"],
                false,
            ),
            (
                "anydesk",
                &["*.net.anydesk.com"],
                &[],
                &["80", "443", "6568", "50001-50003"],
                &["tcp", "udp"],
                false,
            ),
            (
                "teamviewer",
                &["*.teamviewer.com"],
                &[],
                &["5938", "443", "80"],
                &["tcp", "udp"],
                false,
            ),
            (
                "os-essentials",
                &[
                    "*.push.apple.com",
                    "identity.apple.com",
                    "mtalk.google.com",
                    "mtalk4.google.com",
                    "alt1-mtalk.google.com",
                    "alt2-mtalk.google.com",
                    "alt3-mtalk.google.com",
                    "alt4-mtalk.google.com",
                    "alt5-mtalk.google.com",
                    "alt6-mtalk.google.com",
                    "alt7-mtalk.google.com",
                    "alt8-mtalk.google.com",
                    "fcm.googleapis.com",
                    "connectivitycheck.gstatic.com",
                    "connectivitycheck.android.com",
                    "clients3.google.com",
                    "play.googleapis.com",
                    "android.clients.google.com",
                    "www.msftconnecttest.com",
                    "www.msftncsi.com",
                    "dns.msftncsi.com",
                    "fedoraproject.org",
                    "connectivity-check.ubuntu.com",
                ],
                &["17.0.0.0/8"],
                &["80", "443", "5223", "5228-5230"],
                &["tcp"],
                false,
            ),
            (
                "social-media",
                &[
                    "facebook.com",
                    "*.facebook.com",
                    "instagram.com",
                    "*.instagram.com",
                    "*.cdninstagram.com",
                    "cdninstagram.com",
                    "*.igsonar.com",
                    "*.fbcdn.net",
                    "*.fbsbx.com",
                    "*.meta.com",
                    "twitter.com",
                    "*.twitter.com",
                    "x.com",
                    "*.x.com",
                    "*.twimg.com",
                    "t.co",
                    "linkedin.com",
                    "*.linkedin.com",
                    "*.licdn.com",
                    "lnkd.in",
                    "telegram.org",
                    "*.telegram.org",
                    "*.telegram.me",
                    "t.me",
                    "*.t.me",
                    "telegra.ph",
                ],
                &[],
                &["443", "80", "5222"],
                &["tcp"],
                false,
            ),
            (
                "search-engines",
                &[
                    "google.com",
                    "www.google.com",
                    "google.co.in",
                    "www.google.co.in",
                    "*.gstatic.com",
                    "*.googleusercontent.com",
                    "apis.google.com",
                    "bing.com",
                    "*.bing.com",
                    "*.bing.net",
                    "assets.msn.com",
                    "*.bingapis.com",
                    "duckduckgo.com",
                    "*.duckduckgo.com",
                ],
                &[],
                &["443", "80"],
                &["tcp"],
                false,
            ),
            (
                "ai-apps",
                &[
                    "*.chatgpt.com",
                    "*.openai.com",
                    "*.oaistatic.com",
                    "*.oaiusercontent.com",
                    "*.workos.com",
                    "challenges.cloudflare.com",
                    "claude.ai",
                    "*.claude.ai",
                    "*.anthropic.com",
                    "claude.com",
                    "gemini.google.com",
                    "ai.google.dev",
                    "generativelanguage.googleapis.com",
                    "accounts.google.com",
                    "*.gstatic.com",
                    "*.perplexity.ai",
                    "pplx.ai",
                ],
                &[],
                &["443", "80"],
                &["tcp"],
                false,
            ),
        ];

        // Remove superseded old built-in policies (leaves user custom policies untouched).
        conn.execute(
            "DELETE FROM profiles WHERE site_id IS NULL AND is_builtin = 1 AND name NOT IN ('full','youtube','whatsapp','google-workspace','zoom','m365','slack','github','tally','anydesk','teamviewer','os-essentials','social-media','search-engines','ai-apps')",
            [],
        )?;

        for (name, domains, cidrs, ports, protos, wildcard) in builtins {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM profiles WHERE site_id IS NULL AND name = ?1 AND is_builtin = 1",
                    params![name],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = exists {
                conn.execute(
                    "UPDATE profiles SET allowed_domains=?1, allowed_cidrs=?2, allowed_ports=?3, allowed_protos=?4, allow_wildcard_all=?5, updated_at=?6 WHERE id=?7",
                    params![
                        serde_json::to_string(domains).unwrap(),
                        serde_json::to_string(cidrs).unwrap(),
                        serde_json::to_string(ports).unwrap(),
                        serde_json::to_string(protos).unwrap(),
                        wildcard as i64,
                        now,
                        id,
                    ],
                )?;
            } else {
                conn.execute(
                    "INSERT INTO profiles (site_id, name, is_builtin, allowed_domains, allowed_cidrs, allowed_ports, allowed_protos, allow_grant, allow_socks5, allow_http_proxy, allow_wildcard_all, updated_at)
                     VALUES (NULL, ?1, 1, ?2, ?3, ?4, ?5, 1, 1, 1, ?6, ?7)",
                    params![
                        name,
                        serde_json::to_string(domains).unwrap(),
                        serde_json::to_string(cidrs).unwrap(),
                        serde_json::to_string(ports).unwrap(),
                        serde_json::to_string(protos).unwrap(),
                        wildcard as i64,
                        now,
                    ],
                )?;
            }
        }
        // Seed Web Filter Categories (UT1 / FortiGuard / Hagezi / OISD taxonomy).
        let wf_seeds: Vec<(&str, &str, &str, &str, &[&str], &str)> = vec![
            (
                "malware-phishing",
                "Malware & Phishing",
                "Known malicious, C2, scam, and phishing domains",
                "security",
                &[
                    "malware.testing.google.test",
                    "phishing.testing.google.test",
                    "*.eicar.org",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
            ),
            (
                "ads-trackers",
                "Ads & Trackers",
                "Advertising networks, telemetry, and cross-site trackers (HaGeZi Multi Light)",
                "security",
                &[
                    "*.doubleclick.net",
                    "*.googlesyndication.com",
                    "*.googleadservices.com",
                    "*.adservice.google.com",
                    "*.taboola.com",
                    "*.outbrain.com",
                    "*.scorecardresearch.com",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
            ),
            (
                "fake-scams",
                "Fake Sites & Scams",
                "Scams, traps, fake shops, and fraudulent sites (HaGeZi Fake)",
                "security",
                &[
                    "*.fake-shop-example.invalid",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",
            ),
            (
                "popup-ads",
                "Pop-Up Ads",
                "Annoying and malicious pop-up ad networks (HaGeZi Pop-Up Ads)",
                "security",
                &[
                    "*.popads.net",
                    "*.popcash.net",
                    "*.propellerads.com",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads-onlydomains.txt",
            ),
            (
                "adult-nsfw",
                "Adult / NSFW",
                "Explicit adult and mature content sites (HaGeZi NSFW)",
                "content",
                &[
                    "*.pornhub.com",
                    "*.xvideos.com",
                    "*.xnxx.com",
                    "*.xhamster.com",
                    "*.redtube.com",
                    "*.onlyfans.com",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
            ),
            (
                "gambling",
                "Gambling & Betting",
                "Online casinos, sports betting, and wagering platforms (HaGeZi Gambling)",
                "content",
                &[
                    "*.bet365.com",
                    "*.draftkings.com",
                    "*.fanduel.com",
                    "*.pokerstars.com",
                    "*.1xbet.com",
                    "*.betway.com",
                    "*.stake.com",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt",
            ),
            (
                "gaming",
                "Online Gaming",
                "Multiplayer gaming stores, launchers, and portals (v2fly games)",
                "content",
                &[
                    "*.steampowered.com",
                    "*.steamcommunity.com",
                    "*.epicgames.com",
                    "*.riotgames.com",
                    "*.roblox.com",
                    "*.twitch.tv",
                ],
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-game-platforms-download",
            ),
            (
                "proxy-vpn-bypass",
                "Proxy & VPN Avoidance",
                "DoH, VPN bypass, and public web proxy services (HaGeZi Bypass)",
                "security",
                &[
                    "*.hide.me",
                    "*.kproxy.com",
                    "*.proxysite.com",
                    "*.croxyproxy.com",
                    "*.hidemyass.com",
                ],
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
            ),
            (
                "crypto-mining",
                "Cryptomining",
                "Browser-based coin miners and mining pools (NoCoin hosts)",
                "security",
                &[
                    "*.coinhive.com",
                    "*.coin-hive.com",
                    "*.cryptoloot.pro",
                    "*.minergate.com",
                    "*.nicehash.com",
                ],
                "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
            ),
            (
                "shopping-ecommerce",
                "Shopping & E-Commerce",
                "Online retail marketplaces and shopping portals (v2fly ecommerce)",
                "content",
                &[
                    "*.amazon.in",
                    "*.amazon.com",
                    "*.flipkart.com",
                    "*.myntra.com",
                    "*.ebay.com",
                    "*.aliexpress.com",
                ],
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-ecommerce",
            ),
            (
                "news-media",
                "News & Reference",
                "News publications, encyclopedias, and media outlets (v2fly media)",
                "content",
                &[
                    "*.bbc.com",
                    "*.cnn.com",
                    "*.reuters.com",
                    "*.wikipedia.org",
                    "*.thehindu.com",
                    "*.timesofindia.indiatimes.com",
                ],
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-media",
            ),
            (
                "banking-finance",
                "Banking & Finance",
                "Banking, payments, and financial service portals (v2fly finance)",
                "productivity",
                &[
                    "*.onlinesbi.sbi",
                    "*.hdfcbank.com",
                    "*.icicibank.com",
                    "*.axisbank.com",
                    "*.paypal.com",
                    "*.stripe.com",
                ],
                "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-finance",
            ),
        ];

        for (slug, name, desc, kind, domains, source_url) in wf_seeds {
            conn.execute(
                "INSERT INTO web_filter_categories (slug, name, description, kind, action, domains, source_url, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'allow', ?5, ?6, ?7)
                 ON CONFLICT(slug) DO UPDATE SET
                   description = excluded.description,
                   source_url = CASE WHEN web_filter_categories.source_url = '' OR web_filter_categories.source_url LIKE '%oisd.nl%' OR web_filter_categories.source_url LIKE '%StevenBlack%' OR web_filter_categories.source_url LIKE '%hagezi/dns-blocklists/main/domains/%' THEN excluded.source_url ELSE web_filter_categories.source_url END",
                params![
                    slug,
                    name,
                    desc,
                    kind,
                    serde_json::to_string(domains).unwrap(),
                    source_url,
                    now,
                ],
            )?;
        }

        Ok(())
    }

    pub fn ensure_default_site(&self, name: &str) -> Result<SiteRow, String> {
        let existing = self.list_sites().map_err(|e| e.to_string())?;
        if let Some(first) = existing.into_iter().next() {
            return Ok(first);
        }
        self.create_site(name).map_err(|e| e.to_string())
    }

    pub fn ensure_default_admin(
        &self,
        username: &str,
        supplied_pass: Option<String>,
    ) -> Result<Option<String>, String> {
        let count: i64 = {
            let conn = self.conn.lock().unwrap();
            conn.query_row("SELECT COUNT(*) FROM admins", [], |r| r.get(0))
                .map_err(|e| e.to_string())?
        };
        if count > 0 {
            return Ok(None);
        }
        let plain = supplied_pass.unwrap_or_else(|| generate_token_hex(8));
        let hash = hash_password(&plain)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO admins (username, password_hash, role, site_id, created_at) VALUES (?1, ?2, 'owner', NULL, ?3)",
            params![username, hash, now_unix()],
        )
        .map_err(|e| e.to_string())?;
        Ok(Some(plain))
    }

    pub fn verify_admin_login(&self, username: &str, password: &str) -> Option<(AdminUser, String)> {
        let (user, hash): (AdminUser, String) = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT id, username, role, site_id, password_hash FROM admins WHERE username = ?1",
                params![username],
                |r| {
                    Ok((
                        AdminUser {
                            id: r.get(0)?,
                            username: r.get(1)?,
                            role: r.get(2)?,
                            site_id: r.get(3)?,
                        },
                        r.get(4)?,
                    ))
                },
            )
            .ok()?
        };
        if !crate::auth::verify_password(password, &hash) {
            return None;
        }
        let token = generate_token_hex(32);
        let token_hash = sha256_hex(&token);
        let expires = now_unix() + 86400;
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "DELETE FROM sessions WHERE expires_at < ?1",
            params![now_unix()],
        );
        conn.execute(
            "INSERT INTO sessions (token_hash, admin_id, expires_at) VALUES (?1, ?2, ?3)",
            params![token_hash, user.id, expires],
        )
        .ok()?;
        Some((user, token))
    }

    pub fn get_admin_by_session(&self, token: &str) -> Option<AdminUser> {
        let token_hash = sha256_hex(token);
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT a.id, a.username, a.role, a.site_id
             FROM sessions s JOIN admins a ON s.admin_id = a.id
             WHERE s.token_hash = ?1 AND s.expires_at >= ?2",
            params![token_hash, now_unix()],
            |r| {
                Ok(AdminUser {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    role: r.get(2)?,
                    site_id: r.get(3)?,
                })
            },
        )
        .ok()
    }

    pub fn delete_session(&self, token: &str) {
        let token_hash = sha256_hex(token);
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("DELETE FROM sessions WHERE token_hash = ?1", params![token_hash]);
    }

    pub fn create_site(&self, name: &str) -> Result<SiteRow, rusqlite::Error> {
        let now = now_unix();
        let enroll_key = generate_token_hex(16);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sites (name, enroll_key, updated_at) VALUES (?1, ?2, ?3)",
            params![name.trim(), enroll_key, now],
        )?;
        let id = conn.last_insert_rowid();
        drop(conn);
        self.get_site(id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
    }

    pub fn rotate_site_enroll_key(&self, site_id: i64) -> Result<String, String> {
        let key = generate_token_hex(16);
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "UPDATE sites SET enroll_key = ?1, updated_at = ?2 WHERE id = ?3",
                params![key, now_unix(), site_id],
            )
            .map_err(|e| e.to_string())?;
        if changed == 0 {
            return Err("site not found".into());
        }
        Ok(key)
    }

    fn map_site(r: &rusqlite::Row<'_>) -> Result<SiteRow, rusqlite::Error> {
        Ok(SiteRow {
            id: r.get(0)?,
            name: r.get(1)?,
            config_version: r.get(2)?,
            enabled: r.get::<_, i64>(3)? != 0,
            tuple_mode: r.get(4)?,
            grant_enabled: r.get::<_, i64>(5)? != 0,
            grant_port: r.get(6)?,
            grant_timeout: r.get(7)?,
            grant_timeout_5tuple: r.get(8)?,
            allow_udp_4tuple: r.get::<_, i64>(9)? != 0,
            dns_learn: r.get::<_, i64>(10)? != 0,
            socks5_enabled: r.get::<_, i64>(11)? != 0,
            socks5_port: r.get(12)?,
            http_proxy_enabled: r.get::<_, i64>(13)? != 0,
            http_proxy_port: r.get(14)?,
            http_proxy_tls: r.get::<_, i64>(15)? != 0,
            ipv6_policy: r.get(16)?,
            block_quic: r.get::<_, i64>(17)? != 0,
            block_dot: r.get::<_, i64>(18)? != 0,
            allow_dns: r.get::<_, i64>(19)? != 0,
            allow_ntp: r.get::<_, i64>(20)? != 0,
            allow_lan: r.get::<_, i64>(21)? != 0,
            log_drops: r.get::<_, i64>(22)? != 0,
            log_proxy: r.get::<_, i64>(23)? != 0,
            proxy_allow_private: r.get::<_, i64>(24)? != 0,
            max_grants_per_sec: r.get(25)?,
            max_grant_burst: r.get(26)?,
            dns_cache_ttl: r.get(27)?,
            enroll_key: r.get(28)?,
            updated_at: r.get(29)?,
        })
    }

    pub fn list_sites(&self) -> Result<Vec<SiteRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, config_version, enabled, tuple_mode, grant_enabled, grant_port, grant_timeout,
                    grant_timeout_5tuple, allow_udp_4tuple, dns_learn, socks5_enabled, socks5_port,
                    http_proxy_enabled, http_proxy_port, http_proxy_tls, ipv6_policy, block_quic, block_dot,
                    allow_dns, allow_ntp, allow_lan, log_drops, log_proxy, proxy_allow_private,
                    max_grants_per_sec, max_grant_burst, dns_cache_ttl, enroll_key, updated_at
             FROM sites ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], Self::map_site)?;
        rows.collect()
    }

    pub fn get_site(&self, id: i64) -> Result<Option<SiteRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, config_version, enabled, tuple_mode, grant_enabled, grant_port, grant_timeout,
                    grant_timeout_5tuple, allow_udp_4tuple, dns_learn, socks5_enabled, socks5_port,
                    http_proxy_enabled, http_proxy_port, http_proxy_tls, ipv6_policy, block_quic, block_dot,
                    allow_dns, allow_ntp, allow_lan, log_drops, log_proxy, proxy_allow_private,
                    max_grants_per_sec, max_grant_burst, dns_cache_ttl, enroll_key, updated_at
             FROM sites WHERE id = ?1",
            params![id],
            Self::map_site,
        )
        .optional()
    }

    pub fn update_site(&self, id: i64, upd: SiteUpdate) -> Result<SiteRow, String> {
        let mut site = self
            .get_site(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "site not found".to_string())?;
        if let Some(v) = upd.name {
            if !v.trim().is_empty() {
                site.name = v.trim().to_string();
            }
        }
        if let Some(v) = upd.enabled { site.enabled = v; }
        if let Some(v) = upd.tuple_mode {
            if !matches!(v.as_str(), "both" | "4tuple" | "5tuple") {
                return Err("tuple_mode must be both, 4tuple, or 5tuple".into());
            }
            site.tuple_mode = v;
        }
        if let Some(v) = upd.grant_enabled { site.grant_enabled = v; }
        if let Some(v) = upd.grant_port { site.grant_port = v.clamp(1, 65535); }
        if let Some(v) = upd.grant_timeout { site.grant_timeout = v.max(5); }
        if let Some(v) = upd.grant_timeout_5tuple { site.grant_timeout_5tuple = v.max(5); }
        if let Some(v) = upd.allow_udp_4tuple { site.allow_udp_4tuple = v; }
        if let Some(v) = upd.dns_learn { site.dns_learn = v; }
        if let Some(v) = upd.socks5_enabled { site.socks5_enabled = v; }
        if let Some(v) = upd.socks5_port { site.socks5_port = v.clamp(1, 65535); }
        if let Some(v) = upd.http_proxy_enabled { site.http_proxy_enabled = v; }
        if let Some(v) = upd.http_proxy_port { site.http_proxy_port = v.clamp(1, 65535); }
        if let Some(v) = upd.http_proxy_tls { site.http_proxy_tls = v; }
        if let Some(v) = upd.ipv6_policy {
            if !matches!(v.as_str(), "reject" | "drop" | "proxy_only" | "ignore") {
                return Err("ipv6_policy must be reject, drop, proxy_only, or ignore".into());
            }
            site.ipv6_policy = v;
        }
        if let Some(v) = upd.block_quic { site.block_quic = v; }
        if let Some(v) = upd.block_dot { site.block_dot = v; }
        if let Some(v) = upd.allow_dns { site.allow_dns = v; }
        if let Some(v) = upd.allow_ntp { site.allow_ntp = v; }
        if let Some(v) = upd.allow_lan { site.allow_lan = v; }
        if let Some(v) = upd.log_drops { site.log_drops = v; }
        if let Some(v) = upd.log_proxy { site.log_proxy = v; }
        if let Some(v) = upd.proxy_allow_private { site.proxy_allow_private = v; }
        if let Some(v) = upd.max_grants_per_sec { site.max_grants_per_sec = v.max(1.0); }
        if let Some(v) = upd.max_grant_burst { site.max_grant_burst = v.max(1); }
        if let Some(v) = upd.dns_cache_ttl { site.dns_cache_ttl = v.max(1); }

        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sites SET
                name=?1, config_version=config_version+1, enabled=?2, tuple_mode=?3,
                grant_enabled=?4, grant_port=?5, grant_timeout=?6, grant_timeout_5tuple=?7,
                allow_udp_4tuple=?8, dns_learn=?9, socks5_enabled=?10, socks5_port=?11,
                http_proxy_enabled=?12, http_proxy_port=?13, http_proxy_tls=?14,
                ipv6_policy=?15, block_quic=?16, block_dot=?17, allow_dns=?18, allow_ntp=?19, allow_lan=?20,
                log_drops=?21, log_proxy=?22, proxy_allow_private=?23,
                max_grants_per_sec=?24, max_grant_burst=?25, dns_cache_ttl=?26, updated_at=?27
             WHERE id=?28",
            params![
                site.name,
                site.enabled as i64,
                site.tuple_mode,
                site.grant_enabled as i64,
                site.grant_port,
                site.grant_timeout,
                site.grant_timeout_5tuple,
                site.allow_udp_4tuple as i64,
                site.dns_learn as i64,
                site.socks5_enabled as i64,
                site.socks5_port,
                site.http_proxy_enabled as i64,
                site.http_proxy_port,
                site.http_proxy_tls as i64,
                site.ipv6_policy,
                site.block_quic as i64,
                site.block_dot as i64,
                site.allow_dns as i64,
                site.allow_ntp as i64,
                site.allow_lan as i64,
                site.log_drops as i64,
                site.log_proxy as i64,
                site.proxy_allow_private as i64,
                site.max_grants_per_sec,
                site.max_grant_burst,
                site.dns_cache_ttl,
                now,
                id,
            ],
        )
        .map_err(|e| e.to_string())?;
        drop(conn);
        self.get_site(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "site not found".to_string())
    }

    fn bump_site_version_locked(conn: &Connection, site_id: i64) -> Result<(), rusqlite::Error> {
        conn.execute(
            "UPDATE sites SET config_version = config_version + 1, updated_at = ?1 WHERE id = ?2",
            params![now_unix(), site_id],
        )?;
        Ok(())
    }

    // --- APs ---
    pub fn list_aps(&self, site_id: i64) -> Result<Vec<ApRow>, rusqlite::Error> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, site_id, name, serial, applied_version, last_seen_at, last_ip, appgated_ver, active_grants4, active_grants5
             FROM aps WHERE site_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![site_id], |r| {
            let last_seen: Option<i64> = r.get(5)?;
            let online = last_seen.map(|ts| now - ts <= 120).unwrap_or(false);
            Ok(ApRow {
                id: r.get(0)?,
                site_id: r.get(1)?,
                name: r.get(2)?,
                serial: r.get(3)?,
                applied_version: r.get(4)?,
                last_seen_at: last_seen,
                last_ip: r.get(6)?,
                appgated_ver: r.get(7)?,
                active_grants4: r.get(8)?,
                active_grants5: r.get(9)?,
                online,
            })
        })?;
        rows.collect()
    }

    pub fn create_ap(&self, site_id: i64, name: &str, serial: Option<String>) -> Result<(ApRow, String), String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("AP name is required".into());
        }
        let token = generate_token_hex(32);
        let token_hash = sha256_hex(&token);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO aps (site_id, name, serial, token_hash) VALUES (?1, ?2, ?3, ?4)",
            params![site_id, clean_name, serial.filter(|s| !s.trim().is_empty()), token_hash],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        drop(conn);
        let ap = self
            .list_aps(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| "AP not found".to_string())?;
        Ok((ap, token))
    }

    pub fn rotate_ap_token(&self, ap_id: i64) -> Result<String, String> {
        let token = generate_token_hex(32);
        let token_hash = sha256_hex(&token);
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute("UPDATE aps SET token_hash = ?1 WHERE id = ?2", params![token_hash, ap_id])
            .map_err(|e| e.to_string())?;
        if changed == 0 {
            return Err("AP not found".into());
        }
        Ok(token)
    }

    /// Zero-touch enrollment using a reusable site enroll_key. Idempotent by serial/MAC.
    pub fn enroll_ap_with_key(
        &self,
        enroll_key: &str,
        name: &str,
        serial: &str,
    ) -> Result<(ApRow, String), String> {
        let key_clean = enroll_key.trim();
        if key_clean.is_empty() {
            return Err("enroll_key is required".into());
        }
        let clean_serial = serial.trim().to_lowercase();
        if clean_serial.is_empty() {
            return Err("serial/MAC is required".into());
        }
        let site_id: i64 = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT id, enroll_key FROM sites WHERE enroll_key != ''")
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
            let mut matched: Option<i64> = None;
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                let sid: i64 = r.get(0).map_err(|e| e.to_string())?;
                let ek: String = r.get(1).map_err(|e| e.to_string())?;
                if constant_time_eq(&ek, key_clean) {
                    matched = Some(sid);
                    break;
                }
            }
            matched.ok_or_else(|| "invalid enroll_key".to_string())?
        };

        let token = generate_token_hex(32);
        let token_hash = sha256_hex(&token);
        let base_name = if name.trim().is_empty() {
            format!("ap-{}", clean_serial.replace(':', ""))
        } else {
            name.trim().to_string()
        };

        let ap_id: i64 = {
            let conn = self.conn.lock().unwrap();
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT id FROM aps WHERE serial = ?1",
                    params![clean_serial],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(id) = existing {
                conn.execute(
                    "UPDATE aps SET site_id=?1, token_hash=?2 WHERE id=?3",
                    params![site_id, token_hash, id],
                )
                .map_err(|e| e.to_string())?;
                id
            } else {
                // Ensure unique name per site
                let suffix = clean_serial.replace(':', "");
                let short_sfx = if suffix.len() > 4 { &suffix[suffix.len()-4..] } else { &suffix };
                let candidate = format!("{}-{}", base_name, short_sfx);
                let final_name = {
                    let dup: Option<i64> = conn
                        .query_row(
                            "SELECT id FROM aps WHERE site_id=?1 AND name=?2",
                            params![site_id, base_name],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| e.to_string())?;
                    if dup.is_some() { candidate } else { base_name }
                };
                conn.execute(
                    "INSERT INTO aps (site_id, name, serial, token_hash) VALUES (?1, ?2, ?3, ?4)",
                    params![site_id, final_name, clean_serial, token_hash],
                )
                .map_err(|e| e.to_string())?;
                conn.last_insert_rowid()
            }
        };

        let ap = self
            .list_aps(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == ap_id)
            .ok_or_else(|| "AP not found".to_string())?;
        Ok((ap, token))
    }

    pub fn delete_ap(&self, ap_id: i64) -> Result<bool, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM aps WHERE id = ?1", params![ap_id])? > 0)
    }

    pub fn auth_ap_token(&self, token: &str) -> Option<(i64, i64, String)> {
        let target_hash = sha256_hex(token);
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, site_id, name, token_hash FROM aps").ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Some(r) = rows.next().ok()? {
            let id: i64 = r.get(0).ok()?;
            let site_id: i64 = r.get(1).ok()?;
            let name: String = r.get(2).ok()?;
            let hash: String = r.get(3).ok()?;
            if constant_time_eq(&hash, &target_hash) {
                return Some((id, site_id, name));
            }
        }
        None
    }

    pub fn record_ap_heartbeat(
        &self,
        ap_id: i64,
        last_ip: &str,
        applied_version: i64,
        appgated_ver: Option<&str>,
        active_grants4: i64,
        active_grants5: i64,
    ) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE aps SET last_seen_at=?1, last_ip=?2, applied_version=?3, appgated_ver=?4, active_grants4=?5, active_grants5=?6 WHERE id=?7",
            params![now_unix(), last_ip, applied_version, appgated_ver, active_grants4, active_grants5, ap_id],
        )?;
        Ok(())
    }

    // --- Profiles ---
    pub fn list_profiles(&self, site_id: i64) -> Result<Vec<ProfileRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, site_id, name, is_builtin, allowed_domains, allowed_cidrs, allowed_ports, allowed_protos,
                    allow_grant, allow_socks5, allow_http_proxy, allow_wildcard_all, updated_at
             FROM profiles WHERE site_id IS NULL OR site_id = ?1
             ORDER BY is_builtin DESC, name ASC",
        )?;
        let rows = stmt.query_map(params![site_id], |r| {
            let name: String = r.get(2)?;
            let dom: String = r.get(4)?;
            let cidr: String = r.get(5)?;
            let port: String = r.get(6)?;
            let proto: String = r.get(7)?;
            let (cat, risk) = app_category_meta(&name);
            Ok(ProfileRow {
                id: r.get(0)?,
                site_id: r.get(1)?,
                name,
                is_builtin: r.get::<_, i64>(3)? != 0,
                category: cat.to_string(),
                risk_level: risk.to_string(),
                allowed_domains: serde_json::from_str(&dom).unwrap_or_default(),
                allowed_cidrs: serde_json::from_str(&cidr).unwrap_or_default(),
                allowed_ports: serde_json::from_str(&port).unwrap_or_default(),
                allowed_protos: serde_json::from_str(&proto).unwrap_or_default(),
                allow_grant: r.get::<_, i64>(8)? != 0,
                allow_socks5: r.get::<_, i64>(9)? != 0,
                allow_http_proxy: r.get::<_, i64>(10)? != 0,
                allow_wildcard_all: r.get::<_, i64>(11)? != 0,
                updated_at: r.get(12)?,
            })
        })?;
        rows.collect()
    }

    pub fn create_profile(&self, site_id: i64, inp: ProfileInput) -> Result<ProfileRow, String> {
        let name = inp.name.trim();
        if name.is_empty() {
            return Err("profile name is required".into());
        }
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO profiles (site_id, name, is_builtin, allowed_domains, allowed_cidrs, allowed_ports, allowed_protos, allow_grant, allow_socks5, allow_http_proxy, allow_wildcard_all, updated_at)
             VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                site_id,
                name,
                serde_json::to_string(&inp.allowed_domains).unwrap(),
                serde_json::to_string(&inp.allowed_cidrs).unwrap(),
                serde_json::to_string(&inp.allowed_ports).unwrap(),
                serde_json::to_string(&inp.allowed_protos).unwrap(),
                inp.allow_grant as i64,
                inp.allow_socks5 as i64,
                inp.allow_http_proxy as i64,
                inp.allow_wildcard_all as i64,
                now,
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| e.to_string())?;
        drop(conn);
        self.list_profiles(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| "profile not found".to_string())
    }

    pub fn update_profile(&self, profile_id: i64, inp: ProfileInput) -> Result<ProfileRow, String> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(Option<i64>, i64)> = conn
            .query_row(
                "SELECT site_id, is_builtin FROM profiles WHERE id = ?1",
                params![profile_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let (site_id_opt, is_builtin) = row.ok_or_else(|| "profile not found".to_string())?;
        if is_builtin != 0 {
            return Err("built-in profiles cannot be modified".into());
        }
        let site_id = site_id_opt.ok_or_else(|| "invalid profile".to_string())?;
        conn.execute(
            "UPDATE profiles SET name=?1, allowed_domains=?2, allowed_cidrs=?3, allowed_ports=?4, allowed_protos=?5,
                allow_grant=?6, allow_socks5=?7, allow_http_proxy=?8, allow_wildcard_all=?9, updated_at=?10
             WHERE id=?11",
            params![
                inp.name.trim(),
                serde_json::to_string(&inp.allowed_domains).unwrap(),
                serde_json::to_string(&inp.allowed_cidrs).unwrap(),
                serde_json::to_string(&inp.allowed_ports).unwrap(),
                serde_json::to_string(&inp.allowed_protos).unwrap(),
                inp.allow_grant as i64,
                inp.allow_socks5 as i64,
                inp.allow_http_proxy as i64,
                inp.allow_wildcard_all as i64,
                now_unix(),
                profile_id,
            ],
        )
        .map_err(|e| e.to_string())?;
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| e.to_string())?;
        drop(conn);
        self.list_profiles(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| "profile not found".to_string())
    }

    pub fn delete_profile(&self, profile_id: i64) -> Result<(), (u16, String)> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(Option<i64>, String, i64)> = conn
            .query_row(
                "SELECT site_id, name, is_builtin FROM profiles WHERE id = ?1",
                params![profile_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| (500, e.to_string()))?;
        let (site_id_opt, name, is_builtin) = row.ok_or((404, "profile not found".to_string()))?;
        if is_builtin != 0 {
            return Err((400, "built-in profiles cannot be deleted".into()));
        }
        let site_id = site_id_opt.ok_or((400, "invalid profile".to_string()))?;
        let refs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE site_id = ?1 AND profile_name = ?2",
                params![site_id, name],
                |r| r.get(0),
            )
            .map_err(|e| (500, e.to_string()))?;
        let dev_refs: i64 = {
            let mut stmt = conn
                .prepare("SELECT profile_name FROM device_rules WHERE site_id = ?1")
                .map_err(|e| (500, e.to_string()))?;
            let rows = stmt
                .query_map(params![site_id], |r| r.get::<_, String>(0))
                .map_err(|e| (500, e.to_string()))?;
            let mut c = 0i64;
            for r in rows {
                if let Ok(raw) = r {
                    if parse_profile_list(&raw).iter().any(|p| p == &name) {
                        c += 1;
                    }
                }
            }
            c
        };
        if refs > 0 || dev_refs > 0 {
            return Err((
                409,
                format!(
                    "profile '{}' is used by {} account(s) and {} device rule(s)",
                    name, refs, dev_refs
                ),
            ));
        }
        conn.execute("DELETE FROM profiles WHERE id = ?1", params![profile_id])
            .map_err(|e| (500, e.to_string()))?;
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| (500, e.to_string()))?;
        Ok(())
    }

    // --- Accounts ---
    pub fn list_accounts(&self, site_id: i64) -> Result<Vec<AccountRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, site_id, name, username, password, profile_name, bind_clients, enabled, updated_at
             FROM accounts WHERE site_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![site_id], |r| {
            let binds: String = r.get(6)?;
            let raw_pw: String = r.get(4)?;
            Ok(AccountRow {
                id: r.get(0)?,
                site_id: r.get(1)?,
                name: r.get(2)?,
                username: r.get(3)?,
                password: decrypt_secret(self.enc_key.as_ref(), &raw_pw),
                profile_name: r.get(5)?,
                bind_clients: serde_json::from_str(&binds).unwrap_or_default(),
                enabled: r.get::<_, i64>(7)? != 0,
                updated_at: r.get(8)?,
            })
        })?;
        rows.collect()
    }

    pub fn create_account(&self, site_id: i64, inp: AccountInput) -> Result<AccountRow, String> {
        if inp.username.trim().is_empty() || inp.password.is_empty() {
            return Err("username and password are required".into());
        }
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let profile_exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM profiles WHERE (site_id IS NULL OR site_id = ?1) AND name = ?2",
                params![site_id, inp.profile_name.trim()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if profile_exists.is_none() {
            return Err(format!("profile '{}' does not exist", inp.profile_name));
        }
        let name = if inp.name.trim().is_empty() {
            inp.username.trim()
        } else {
            inp.name.trim()
        };
        let stored_pw = match &self.enc_key {
            Some(k) => encrypt_secret(k, &inp.password)?,
            None => inp.password.clone(),
        };
        conn.execute(
            "INSERT INTO accounts (site_id, name, username, password, profile_name, bind_clients, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                site_id,
                name,
                inp.username.trim(),
                stored_pw,
                inp.profile_name.trim(),
                serde_json::to_string(&inp.bind_clients).unwrap(),
                inp.enabled as i64,
                now,
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| e.to_string())?;
        drop(conn);
        self.list_accounts(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| "account not found".to_string())
    }

    pub fn update_account(&self, account_id: i64, inp: AccountInput) -> Result<AccountRow, String> {
        let conn = self.conn.lock().unwrap();
        let site_id: i64 = conn
            .query_row("SELECT site_id FROM accounts WHERE id = ?1", params![account_id], |r| r.get(0))
            .optional()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "account not found".to_string())?;
        let profile_exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM profiles WHERE (site_id IS NULL OR site_id = ?1) AND name = ?2",
                params![site_id, inp.profile_name.trim()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if profile_exists.is_none() {
            return Err(format!("profile '{}' does not exist", inp.profile_name));
        }
        let name = if inp.name.trim().is_empty() {
            inp.username.trim()
        } else {
            inp.name.trim()
        };
        let stored_pw = match &self.enc_key {
            Some(k) => encrypt_secret(k, &inp.password)?,
            None => inp.password.clone(),
        };
        conn.execute(
            "UPDATE accounts SET name=?1, username=?2, password=?3, profile_name=?4, bind_clients=?5, enabled=?6, updated_at=?7
             WHERE id=?8",
            params![
                name,
                inp.username.trim(),
                stored_pw,
                inp.profile_name.trim(),
                serde_json::to_string(&inp.bind_clients).unwrap(),
                inp.enabled as i64,
                now_unix(),
                account_id,
            ],
        )
        .map_err(|e| e.to_string())?;
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| e.to_string())?;
        drop(conn);
        self.list_accounts(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| "account not found".to_string())
    }

    pub fn delete_account(&self, account_id: i64) -> Result<bool, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let site_id: Option<i64> = conn
            .query_row("SELECT site_id FROM accounts WHERE id = ?1", params![account_id], |r| r.get(0))
            .optional()?;
        let Some(sid) = site_id else { return Ok(false); };
        let deleted = conn.execute("DELETE FROM accounts WHERE id = ?1", params![account_id])? > 0;
        if deleted {
            Self::bump_site_version_locked(&conn, sid)?;
        }
        Ok(deleted)
    }

    // --- Device Rules (zero-extension, zero-proxy MAC/IP -> one or more profiles + blocked categories) ---
    pub fn list_device_rules(&self, site_id: i64) -> Result<Vec<DeviceRuleRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, site_id, name, client, profile_name, blocked_categories, enabled, updated_at
             FROM device_rules WHERE site_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![site_id], |r| {
            let raw: String = r.get(4)?;
            let blk: String = r.get(5)?;
            let profile_names = parse_profile_list(&raw);
            let blocked_categories: Vec<String> = serde_json::from_str(&blk).unwrap_or_default();
            Ok(DeviceRuleRow {
                id: r.get(0)?,
                site_id: r.get(1)?,
                name: r.get(2)?,
                client: r.get(3)?,
                profile_name: raw,
                profile_names,
                blocked_categories,
                enabled: r.get::<_, i64>(6)? != 0,
                updated_at: r.get(7)?,
            })
        })?;
        rows.collect()
    }

    pub fn create_device_rule(
        &self,
        site_id: i64,
        inp: DeviceRuleInput,
    ) -> Result<DeviceRuleRow, String> {
        let client = inp.client.trim();
        if client.is_empty() {
            return Err("client IP, CIDR, or MAC is required".into());
        }
        let profiles = normalize_device_profiles(&inp);
        if profiles.is_empty() {
            return Err("select at least one policy".into());
        }
        let conn = self.conn.lock().unwrap();
        for pname in &profiles {
            let profile_exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM profiles WHERE (site_id IS NULL OR site_id = ?1) AND name = ?2",
                    params![site_id, pname],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if profile_exists.is_none() {
                return Err(format!("profile '{}' does not exist", pname));
            }
        }
        let joined = profiles.join(",");
        let blk_json = serde_json::to_string(&inp.blocked_categories).unwrap_or_else(|_| "[]".into());
        let name = if inp.name.trim().is_empty() {
            client
        } else {
            inp.name.trim()
        };
        conn.execute(
            "INSERT INTO device_rules (site_id, name, client, profile_name, blocked_categories, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(site_id, client) DO UPDATE SET
               name = excluded.name,
               profile_name = excluded.profile_name,
               blocked_categories = excluded.blocked_categories,
               enabled = excluded.enabled,
               updated_at = excluded.updated_at",
            params![site_id, name, client, joined, blk_json, inp.enabled as i64, now_unix()],
        )
        .map_err(|e| e.to_string())?;
        let id: i64 = conn
            .query_row(
                "SELECT id FROM device_rules WHERE site_id = ?1 AND client = ?2",
                params![site_id, client],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| e.to_string())?;
        drop(conn);
        self.list_device_rules(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(|| "device rule not found".to_string())
    }

    pub fn update_device_rule(
        &self,
        device_id: i64,
        inp: DeviceRuleInput,
    ) -> Result<DeviceRuleRow, String> {
        let client = inp.client.trim();
        if client.is_empty() {
            return Err("client IP, CIDR, or MAC is required".into());
        }
        let profiles = normalize_device_profiles(&inp);
        if profiles.is_empty() {
            return Err("select at least one policy".into());
        }
        let conn = self.conn.lock().unwrap();
        let site_id: i64 = conn
            .query_row(
                "SELECT site_id FROM device_rules WHERE id = ?1",
                params![device_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "device rule not found".to_string())?;
        for pname in &profiles {
            let profile_exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM profiles WHERE (site_id IS NULL OR site_id = ?1) AND name = ?2",
                    params![site_id, pname],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if profile_exists.is_none() {
                return Err(format!("profile '{}' does not exist", pname));
            }
        }
        let joined = profiles.join(",");
        let blk_json = serde_json::to_string(&inp.blocked_categories).unwrap_or_else(|_| "[]".into());
        let name = if inp.name.trim().is_empty() {
            client
        } else {
            inp.name.trim()
        };
        conn.execute(
            "UPDATE device_rules SET name=?1, client=?2, profile_name=?3, blocked_categories=?4, enabled=?5, updated_at=?6 WHERE id=?7",
            params![name, client, joined, blk_json, inp.enabled as i64, now_unix(), device_id],
        )
        .map_err(|e| e.to_string())?;
        Self::bump_site_version_locked(&conn, site_id).map_err(|e| e.to_string())?;
        drop(conn);
        self.list_device_rules(site_id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|d| d.id == device_id)
            .ok_or_else(|| "device rule not found".to_string())
    }

    pub fn delete_device_rule(&self, device_id: i64) -> Result<bool, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let site_id: Option<i64> = conn
            .query_row(
                "SELECT site_id FROM device_rules WHERE id = ?1",
                params![device_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(sid) = site_id else { return Ok(false); };
        let deleted = conn.execute("DELETE FROM device_rules WHERE id = ?1", params![device_id])? > 0;
        if deleted {
            Self::bump_site_version_locked(&conn, sid)?;
        }
        Ok(deleted)
    }

    // --- OUI Cache (dynamic online IEEE vendor lookup cache) ---
    pub fn get_cached_oui(&self, prefix: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT vendor FROM oui_cache WHERE prefix = ?1",
            params![prefix],
            |r| r.get(0),
        )
        .ok()
    }

    pub fn set_cached_oui_and_update_clients(
        &self,
        prefix: &str,
        vendor: &str,
    ) -> Result<(), rusqlite::Error> {
        let clean = vendor.trim();
        if prefix.len() != 6 || clean.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oui_cache (prefix, vendor, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(prefix) DO UPDATE SET vendor = excluded.vendor, updated_at = excluded.updated_at",
            params![prefix, clean, now_unix()],
        )?;
        let colon_prefix = format!(
            "{}:{}:{}%",
            prefix[0..2].to_lowercase(),
            prefix[2..4].to_lowercase(),
            prefix[4..6].to_lowercase()
        );
        conn.execute(
            "UPDATE ap_clients SET manufacturer = ?1 WHERE lower(mac) LIKE ?2",
            params![clean, colon_prefix],
        )?;
        Ok(())
    }

    // --- Connected Wi-Fi Clients ---
    /// Returns (upserted_count, unknown_oui_prefixes_to_lookup).
    pub fn upsert_ap_clients(
        &self,
        ap_id: i64,
        clients: Vec<IncomingClient>,
    ) -> Result<(usize, Vec<String>), rusqlite::Error> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        // Mark all existing clients for this AP as disconnected before applying the fresh snapshot.
        conn.execute(
            "UPDATE ap_clients SET status = 'disconnected' WHERE ap_id = ?1",
            params![ap_id],
        )?;
        let mut count = 0;
        let mut unknown_ouis: Vec<String> = Vec::new();
        for c in clients.into_iter().take(500) {
            let mac = c.mac.trim().to_lowercase();
            if mac.is_empty() {
                continue;
            }
            let mfr = if let Some(explicit) = c
                .manufacturer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                explicit.to_string()
            } else {
                let builtin = lookup_oui(&mac);
                if builtin != "Unknown" {
                    builtin.to_string()
                } else if let Some(prefix) = oui_prefix(&mac) {
                    let cached: Option<String> = conn
                        .query_row(
                            "SELECT vendor FROM oui_cache WHERE prefix = ?1",
                            params![prefix],
                            |r| r.get(0),
                        )
                        .ok();
                    if let Some(v) = cached {
                        v
                    } else {
                        if !is_randomized_mac(&mac) && !unknown_ouis.contains(&prefix) {
                            unknown_ouis.push(prefix);
                        }
                        "Unknown".to_string()
                    }
                } else {
                    "Unknown".to_string()
                }
            };
            conn.execute(
                "INSERT INTO ap_clients (ap_id, mac, ip, rssi, manufacturer, hostname, ssid, bssid, band, status, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'connected', ?10)
                 ON CONFLICT(ap_id, mac) DO UPDATE SET
                   ip = COALESCE(NULLIF(excluded.ip, ''), ap_clients.ip),
                   rssi = COALESCE(excluded.rssi, ap_clients.rssi),
                   manufacturer = CASE
                     WHEN excluded.manufacturer != 'Unknown' THEN excluded.manufacturer
                     ELSE ap_clients.manufacturer
                   END,
                   hostname = COALESCE(NULLIF(excluded.hostname, ''), ap_clients.hostname),
                   ssid = COALESCE(NULLIF(excluded.ssid, ''), ap_clients.ssid),
                   bssid = COALESCE(NULLIF(excluded.bssid, ''), ap_clients.bssid),
                   band = COALESCE(NULLIF(excluded.band, ''), ap_clients.band),
                   status = 'connected',
                   last_seen_at = excluded.last_seen_at",
                params![
                    ap_id,
                    mac,
                    c.ip.filter(|s| !s.trim().is_empty()),
                    c.rssi,
                    mfr,
                    c.hostname.filter(|s| !s.trim().is_empty()),
                    c.ssid.filter(|s| !s.trim().is_empty()),
                    c.bssid.filter(|s| !s.trim().is_empty()),
                    c.band.filter(|s| !s.trim().is_empty()),
                    now,
                ],
            )?;
            count += 1;
        }
        Ok((count, unknown_ouis))
    }

    pub fn list_clients(&self, site_id: i64) -> Result<Vec<ClientRow>, rusqlite::Error> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT c.id, c.ap_id, a.name, c.mac, c.ip, c.rssi, c.manufacturer, c.hostname, c.ssid, c.bssid, c.band, c.status, c.last_seen_at
             FROM ap_clients c JOIN aps a ON c.ap_id = a.id
             WHERE a.site_id = ?1
             ORDER BY (CASE WHEN c.status = 'connected' THEN 0 ELSE 1 END), c.last_seen_at DESC, c.mac ASC",
        )?;
        let rows = stmt.query_map(params![site_id], |r| {
            let last_seen: i64 = r.get(12)?;
            let raw_status: String = r.get(11)?;
            let status = if raw_status == "connected" && now - last_seen <= 180 {
                "connected".to_string()
            } else {
                "disconnected".to_string()
            };
            Ok(ClientRow {
                id: r.get(0)?,
                ap_id: r.get(1)?,
                ap_name: r.get(2)?,
                mac: r.get(3)?,
                ip: r.get(4)?,
                rssi: r.get(5)?,
                manufacturer: r.get::<_, Option<String>>(6)?.unwrap_or_else(|| "Unknown".to_string()),
                hostname: r.get(7)?,
                ssid: r.get(8)?,
                bssid: r.get(9)?,
                band: r.get(10)?,
                status,
                last_seen_at: last_seen,
            })
        })?;
        rows.collect()
    }

    // --- Web Filter Categories ---
    pub fn list_web_filters(&self) -> Result<Vec<WebFilterCategoryRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, slug, name, description, kind, action, domains, source_url, updated_at
             FROM web_filter_categories
             ORDER BY kind ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let dom: String = r.get(6)?;
            Ok(WebFilterCategoryRow {
                id: r.get(0)?,
                slug: r.get(1)?,
                name: r.get(2)?,
                description: r.get(3)?,
                kind: r.get(4)?,
                action: r.get(5)?,
                domains: serde_json::from_str(&dom).unwrap_or_default(),
                source_url: r.get(7)?,
                updated_at: r.get(8)?,
            })
        })?;
        rows.collect()
    }

    pub fn list_blocked_domains(&self) -> Result<Vec<String>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT domains FROM web_filter_categories WHERE action = 'block'",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(json_str) = r {
                if let Ok(list) = serde_json::from_str::<Vec<String>>(&json_str) {
                    for d in list {
                        let clean = d.trim().to_lowercase();
                        if !clean.is_empty() && !out.iter().any(|x| x == &clean) {
                            out.push(clean);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn update_web_filter(
        &self,
        id: i64,
        upd: WebFilterUpdate,
    ) -> Result<WebFilterCategoryRow, String> {
        let conn = self.conn.lock().unwrap();
        let current: Option<(String, String, String)> = conn
            .query_row(
                "SELECT action, domains, source_url FROM web_filter_categories WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let (cur_action, cur_doms, cur_src) =
            current.ok_or_else(|| "web filter category not found".to_string())?;

        let new_action = match upd.action {
            Some(a) => {
                if !matches!(a.as_str(), "allow" | "block") {
                    return Err("action must be allow or block".into());
                }
                a
            }
            None => cur_action,
        };
        let new_doms = match upd.domains {
            Some(d) => serde_json::to_string(&d).unwrap(),
            None => cur_doms,
        };
        let new_src = upd.source_url.unwrap_or(cur_src);

        conn.execute(
            "UPDATE web_filter_categories SET action=?1, domains=?2, source_url=?3, updated_at=?4 WHERE id=?5",
            params![new_action, new_doms, new_src, now_unix(), id],
        )
        .map_err(|e| e.to_string())?;
        // Bump all sites so APs pull the updated blocklist automatically.
        conn.execute(
            "UPDATE sites SET config_version = config_version + 1, updated_at = ?1",
            params![now_unix()],
        )
        .map_err(|e| e.to_string())?;
        drop(conn);

        self.list_web_filters()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| "web filter category not found".to_string())
    }

    // --- Events ---
    pub fn insert_events(&self, ap_id: i64, events: Vec<IncomingEvent>) -> Result<usize, rusqlite::Error> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let mut count = 0;
        for ev in events.into_iter().take(200) {
            let msg = ev.message.chars().take(512).collect::<String>();
            conn.execute(
                "INSERT INTO ap_events (ap_id, ts, level, kind, message) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![ap_id, ev.ts.unwrap_or(now), ev.level, ev.kind, msg],
            )?;
            count += 1;
        }
        // Keep last 5000 rows per AP
        conn.execute(
            "DELETE FROM ap_events WHERE ap_id = ?1 AND id NOT IN (SELECT id FROM ap_events WHERE ap_id = ?1 ORDER BY id DESC LIMIT 5000)",
            params![ap_id],
        )?;
        Ok(count)
    }

    pub fn list_events(&self, site_id: i64, limit: i64) -> Result<Vec<EventRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT e.id, e.ap_id, a.name, e.ts, e.level, e.kind, e.message
             FROM ap_events e JOIN aps a ON e.ap_id = a.id
             WHERE a.site_id = ?1
             ORDER BY e.ts DESC, e.id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![site_id, limit.clamp(1, 500)], |r| {
            Ok(EventRow {
                id: r.get(0)?,
                ap_id: r.get(1)?,
                ap_name: r.get(2)?,
                ts: r.get(3)?,
                level: r.get(4)?,
                kind: r.get(5)?,
                message: r.get(6)?,
            })
        })?;
        rows.collect()
    }

    /// Aggregates allow/block event counts into fixed time buckets anchored to `now_unix()`.
    pub fn event_timeseries(
        &self,
        site_id: i64,
        window: &str,
        buckets_count: i64,
    ) -> Result<EventTimeSeries, rusqlite::Error> {
        let server_now = now_unix();
        let n = buckets_count.clamp(2, 60) as usize;
        let norm_window = match window {
            "1h" => "1h",
            "24h" => "24h",
            _ => "all",
        };
        let conn = self.conn.lock().unwrap();
        let (start_ts, end_ts) = match norm_window {
            "1h" => (server_now - 3600, server_now),
            "24h" => (server_now - 86400, server_now),
            _ => {
                let min_ts: Option<i64> = conn
                    .query_row(
                        "SELECT MIN(e.ts) FROM ap_events e JOIN aps a ON e.ap_id = a.id WHERE a.site_id = ?1",
                        params![site_id],
                        |r| r.get(0),
                    )?;
                match min_ts {
                    Some(m) => (m.min(server_now - 60), server_now.max(m + 1)),
                    None => {
                        return Ok(EventTimeSeries {
                            server_now,
                            window: norm_window.to_string(),
                            total_allow: 0,
                            total_block: 0,
                            buckets: Vec::new(),
                        });
                    }
                }
            }
        };

        let span = (end_ts - start_ts).max(1);
        let mut buckets: Vec<EventTimeSeriesBucket> = (0..n)
            .map(|i| {
                let b_start = start_ts + ((span * (i as i64)) / (n as i64));
                let b_end = start_ts + ((span * ((i + 1) as i64)) / (n as i64));
                EventTimeSeriesBucket {
                    start_ts: b_start,
                    end_ts: b_end,
                    allow: 0,
                    block: 0,
                }
            })
            .collect();

        let mut stmt = conn.prepare(
            "SELECT
                MIN(?4 - 1, MAX(0, CAST(((e.ts - ?2) * ?4) / ?3 AS INTEGER))) AS idx,
                SUM(CASE WHEN e.kind = 'allow' THEN 1 ELSE 0 END) AS allow_cnt,
                SUM(CASE WHEN e.kind IN ('block', 'drop') THEN 1 ELSE 0 END) AS block_cnt
             FROM ap_events e
             JOIN aps a ON e.ap_id = a.id
             WHERE a.site_id = ?1 AND e.ts >= ?2 AND e.ts <= ?5
             GROUP BY idx",
        )?;
        let rows = stmt.query_map(
            params![site_id, start_ts, span, n as i64, end_ts],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
        )?;
        let mut total_allow = 0i64;
        let mut total_block = 0i64;
        for row in rows {
            let (idx, allow_cnt, block_cnt) = row?;
            if let Some(b) = buckets.get_mut(idx as usize) {
                b.allow = allow_cnt;
                b.block = block_cnt;
                total_allow += allow_cnt;
                total_block += block_cnt;
            }
        }
        Ok(EventTimeSeries {
            server_now,
            window: norm_window.to_string(),
            total_allow,
            total_block,
            buckets,
        })
    }

    pub fn upsert_traffic_usage(
        &self,
        site_id: i64,
        ap_id: i64,
        items: Vec<TrafficUsageInput>,
    ) -> Result<usize, rusqlite::Error> {
        let now = now_unix();
        let conn = self.conn.lock().unwrap();
        let mut count = 0usize;
        for item in items {
            let mut mac = item.client_mac.trim().to_lowercase();
            let ip = item.client_ip.trim().to_string();
            let app = item.app_name.trim().to_string();
            if app.is_empty() || (mac.is_empty() && ip.is_empty()) {
                continue;
            }
            if mac.is_empty() && !ip.is_empty() {
                mac = conn
                    .query_row(
                        "SELECT mac FROM ap_clients WHERE ap_id = ?1 AND ip = ?2 ORDER BY last_seen_at DESC LIMIT 1",
                        params![ap_id, ip],
                        |r| r.get::<_, String>(0),
                    )
                    .unwrap_or_default();
            }
            let new_rx = item.rx_bytes.max(0);
            let new_tx = item.tx_bytes.max(0);

            let existing: Option<(i64, i64, i64, i64, i64)> = conn
                .query_row(
                    "SELECT id, total_rx_bytes, total_tx_bytes, last_rx_bytes, last_tx_bytes
                     FROM traffic_usage
                     WHERE site_id = ?1 AND ap_id = ?2 AND client_mac = ?3 AND client_ip = ?4 AND app_name = ?5",
                    params![site_id, ap_id, mac, ip, app],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .ok();

            if let Some((row_id, mut total_rx, mut total_tx, last_rx, last_tx)) = existing {
                total_rx += if new_rx >= last_rx { new_rx - last_rx } else { new_rx };
                total_tx += if new_tx >= last_tx { new_tx - last_tx } else { new_tx };
                conn.execute(
                    "UPDATE traffic_usage
                     SET total_rx_bytes = ?1, total_tx_bytes = ?2, last_rx_bytes = ?3, last_tx_bytes = ?4, updated_at = ?5
                     WHERE id = ?6",
                    params![total_rx, total_tx, new_rx, new_tx, now, row_id],
                )?;
            } else {
                conn.execute(
                    "INSERT INTO traffic_usage
                     (site_id, ap_id, client_mac, client_ip, app_name, total_rx_bytes, total_tx_bytes, last_rx_bytes, last_tx_bytes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6, ?7, ?8)",
                    params![site_id, ap_id, mac, ip, app, new_rx, new_tx, now],
                )?;
            }
            count += 1;
        }
        Ok(count)
    }

    pub fn list_traffic_usage(&self, site_id: i64) -> Result<Vec<TrafficUsageRow>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT u.ap_id, a.name, u.client_mac, u.client_ip, u.app_name,
                    u.total_rx_bytes, u.total_tx_bytes, u.updated_at,
                    COALESCE(
                        NULLIF((SELECT d.name FROM device_rules d WHERE d.site_id = u.site_id AND (LOWER(d.client) = u.client_mac OR d.client = u.client_ip) LIMIT 1), ''),
                        NULLIF((SELECT c.hostname FROM ap_clients c WHERE c.ap_id = u.ap_id AND (c.mac = u.client_mac OR c.ip = u.client_ip) ORDER BY c.last_seen_at DESC LIMIT 1), ''),
                        NULLIF(u.client_mac, ''),
                        u.client_ip
                    ) AS device_name
             FROM traffic_usage u
             JOIN aps a ON u.ap_id = a.id
             WHERE u.site_id = ?1
             ORDER BY (u.total_rx_bytes + u.total_tx_bytes) DESC",
        )?;
        let rows = stmt.query_map(params![site_id], |r| {
            Ok(TrafficUsageRow {
                ap_id: r.get(0)?,
                ap_name: r.get(1)?,
                client_mac: r.get(2)?,
                client_ip: r.get(3)?,
                app_name: r.get(4)?,
                rx_bytes: r.get(5)?,
                tx_bytes: r.get(6)?,
                updated_at: r.get(7)?,
                device_name: r.get(8)?,
            })
        })?;
        rows.collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrafficUsageInput {
    #[serde(default)]
    pub client_mac: String,
    #[serde(default)]
    pub client_ip: String,
    pub app_name: String,
    #[serde(default)]
    pub rx_bytes: i64,
    #[serde(default)]
    pub tx_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficUsageRow {
    pub ap_id: i64,
    pub ap_name: String,
    pub client_mac: String,
    pub client_ip: String,
    pub device_name: String,
    pub app_name: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub updated_at: i64,
}
