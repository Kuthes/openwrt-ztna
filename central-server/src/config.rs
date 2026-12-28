use std::env;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub db_path: String,
    pub admin_user: String,
    pub admin_pass: Option<String>,
    pub secure_cookies: bool,
    pub default_site_name: String,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub master_key: Option<String>,
}

impl ServerConfig {
    pub fn from_env_and_args() -> Self {
        let mut cfg = Self {
            listen_addr: env::var("APPGATE_LISTEN").unwrap_or_else(|_| "0.0.0.0:8443".to_string()),
            db_path: env::var("APPGATE_DB").unwrap_or_else(|_| "./appgate-central.db".to_string()),
            admin_user: env::var("APPGATE_ADMIN_USER").unwrap_or_else(|_| "admin".to_string()),
            admin_pass: env::var("APPGATE_ADMIN_PASS").ok().filter(|s| !s.is_empty()),
            secure_cookies: env::var("APPGATE_SECURE_COOKIES")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            default_site_name: env::var("APPGATE_SITE_NAME").unwrap_or_else(|_| "Default Site".to_string()),
            tls_cert: env::var("APPGATE_TLS_CERT").ok().filter(|s| !s.is_empty()),
            tls_key: env::var("APPGATE_TLS_KEY").ok().filter(|s| !s.is_empty()),
            master_key: env::var("APPGATE_MASTER_KEY").ok().filter(|s| !s.is_empty()),
        };

        let args: Vec<String> = env::args().collect();
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--listen" if i + 1 < args.len() => {
                    cfg.listen_addr = args[i + 1].clone();
                    i += 1;
                }
                "--db" if i + 1 < args.len() => {
                    cfg.db_path = args[i + 1].clone();
                    i += 1;
                }
                "--admin-user" if i + 1 < args.len() => {
                    cfg.admin_user = args[i + 1].clone();
                    i += 1;
                }
                "--admin-pass" if i + 1 < args.len() => {
                    cfg.admin_pass = Some(args[i + 1].clone());
                    i += 1;
                }
                "--site-name" if i + 1 < args.len() => {
                    cfg.default_site_name = args[i + 1].clone();
                    i += 1;
                }
                "--secure-cookies" => {
                    cfg.secure_cookies = true;
                }
                "--tls-cert" if i + 1 < args.len() => {
                    cfg.tls_cert = Some(args[i + 1].clone());
                    i += 1;
                }
                "--tls-key" if i + 1 < args.len() => {
                    cfg.tls_key = Some(args[i + 1].clone());
                    i += 1;
                }
                "--master-key" if i + 1 < args.len() => {
                    cfg.master_key = Some(args[i + 1].clone());
                    i += 1;
                }
                _ => {}
            }
            i += 1;
        }
        if cfg.tls_cert.is_some() && cfg.tls_key.is_some() {
            cfg.secure_cookies = true;
        }
        cfg
    }
}
