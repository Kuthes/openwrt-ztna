use crate::db::{AccountRow, DeviceRuleRow, ProfileRow, SiteRow, WebFilterCategoryRow};
use serde::Serialize;
use std::collections::BTreeMap;

/// Exact JSON schema consumed by `open-source-community/ap` (`appgated`).
#[derive(Debug, Serialize)]
pub struct AppgatedConfig {
    pub enabled: bool,
    pub tuple_mode: String,
    pub grant_enabled: bool,
    pub grant_port: i64,
    pub grant_timeout: i64,
    pub grant_timeout_5tuple: i64,
    pub allow_udp_4tuple: bool,
    pub dns_learn: bool,
    pub dnsmasq_log_path: String,
    pub socks5_enabled: bool,
    pub socks5_port: i64,
    pub http_proxy_enabled: bool,
    pub http_proxy_port: i64,
    pub http_proxy_tls: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub http_proxy_cert: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub http_proxy_key: String,
    pub username: String,
    pub password: String,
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
    pub nft_table: String,
    pub nft_backend: String,
    pub extra_nft: String,
    pub apply_nft_on_start: bool,
    pub profiles: BTreeMap<String, AppgatedProfile>,
    pub accounts: Vec<AppgatedAccount>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub device_rules: Vec<AppgatedDeviceRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_domains: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AppgatedDeviceRule {
    pub name: String,
    pub enabled: bool,
    pub client: String,
    pub profile: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_domains: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AppgatedProfile {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_cidrs: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_ports: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_protos: Vec<String>,
    pub allow_grant: bool,
    pub allow_socks5: bool,
    pub allow_http_proxy: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_wildcard_all: bool,
}

#[derive(Debug, Serialize)]
pub struct AppgatedAccount {
    pub name: String,
    pub enabled: bool,
    pub username: String,
    pub password: String,
    pub profile: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bind_clients: Vec<String>,
}

pub fn compile_site_config(
    site: &SiteRow,
    profiles: &[ProfileRow],
    accounts: &[AccountRow],
    device_rules: &[DeviceRuleRow],
    web_filters: &[WebFilterCategoryRow],
) -> AppgatedConfig {
    let mut prof_map = BTreeMap::new();
    for p in profiles {
        if !p.is_builtin {
            prof_map.insert(
                p.name.clone(),
                AppgatedProfile {
                    allowed_domains: p.allowed_domains.clone(),
                    allowed_cidrs: p.allowed_cidrs.clone(),
                    allowed_ports: p.allowed_ports.clone(),
                    allowed_protos: p.allowed_protos.clone(),
                    allow_grant: p.allow_grant,
                    allow_socks5: p.allow_socks5,
                    allow_http_proxy: p.allow_http_proxy,
                    allow_wildcard_all: p.allow_wildcard_all,
                },
            );
        }
    }

    let acc_list = accounts
        .iter()
        .map(|a| AppgatedAccount {
            name: a.name.clone(),
            enabled: a.enabled,
            username: a.username.clone(),
            password: a.password.clone(),
            profile: a.profile_name.clone(),
            bind_clients: a.bind_clients.clone(),
        })
        .collect();

    let mut global_blocked: Vec<String> = Vec::new();
    let mut cat_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for wf in web_filters {
        cat_map.insert(wf.slug.clone(), wf.domains.clone());
        if wf.action == "block" {
            for d in &wf.domains {
                let clean = d.trim().to_lowercase();
                if !clean.is_empty() && !global_blocked.iter().any(|x| x == &clean) {
                    global_blocked.push(clean);
                }
            }
        }
    }

    let dev_list = device_rules
        .iter()
        .map(|d| {
            let mut blk: Vec<String> = Vec::new();
            for slug in &d.blocked_categories {
                if let Some(doms) = cat_map.get(slug) {
                    for dom in doms {
                        let clean = dom.trim().to_lowercase();
                        if !clean.is_empty() && !blk.iter().any(|x| x == &clean) {
                            blk.push(clean);
                        }
                    }
                }
            }
            AppgatedDeviceRule {
                name: d.name.clone(),
                enabled: d.enabled,
                client: d.client.clone(),
                profile: d.profile_names.first().cloned().unwrap_or_default(),
                profiles: d.profile_names.clone(),
                blocked_domains: blk,
            }
        })
        .collect();

    AppgatedConfig {
        enabled: site.enabled,
        tuple_mode: site.tuple_mode.clone(),
        grant_enabled: site.grant_enabled,
        grant_port: site.grant_port,
        grant_timeout: site.grant_timeout,
        grant_timeout_5tuple: site.grant_timeout_5tuple,
        allow_udp_4tuple: site.allow_udp_4tuple,
        dns_learn: site.dns_learn,
        dnsmasq_log_path: "/tmp/dnsmasq.log".to_string(),
        socks5_enabled: site.socks5_enabled,
        socks5_port: site.socks5_port,
        http_proxy_enabled: site.http_proxy_enabled,
        http_proxy_port: site.http_proxy_port,
        http_proxy_tls: site.http_proxy_tls,
        http_proxy_cert: if site.http_proxy_tls { "/etc/appgated/proxy.crt".into() } else { String::new() },
        http_proxy_key: if site.http_proxy_tls { "/etc/appgated/proxy.key".into() } else { String::new() },
        username: "appgate".to_string(),
        password: String::new(), // disable legacy fallback; use named accounts
        ipv6_policy: site.ipv6_policy.clone(),
        block_quic: site.block_quic,
        block_dot: site.block_dot,
        allow_dns: site.allow_dns,
        allow_ntp: site.allow_ntp,
        allow_lan: site.allow_lan,
        log_drops: site.log_drops,
        log_proxy: site.log_proxy,
        proxy_allow_private: site.proxy_allow_private,
        max_grants_per_sec: site.max_grants_per_sec,
        max_grant_burst: site.max_grant_burst,
        dns_cache_ttl: site.dns_cache_ttl,
        nft_table: "appgate".to_string(),
        nft_backend: "cli".to_string(),
        extra_nft: "/etc/appgate-allow.nft".to_string(),
        apply_nft_on_start: true,
        profiles: prof_map,
        accounts: acc_list,
        device_rules: dev_list,
        blocked_domains: global_blocked,
    }
}
