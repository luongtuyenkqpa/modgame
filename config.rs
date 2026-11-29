//! Cấu hình gốc (port từ server.js đầu file): env mặc định, constant bảo mật, API prefix động.
use once_cell::sync::Lazy;
use std::env;

fn env_bool(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => v != "false" && v != "0" && v != "",
        Err(_) => default,
    }
}
fn env_str(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}
fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub static DEFAULT_SECRET: &str = "a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7";
pub static DEFAULT_BOOT_KEY: &str = "b7f2c91a4e6d8f03c5b7a291e4d68c0af53b2d91c6e480a7f1d2c5b6a4e809137";
pub static DEFAULT_SHIELD_PASSPHRASE: &str =
    "7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6";

pub struct Config {
    pub secret: String,
    pub bootstrap_public_key: String,
    pub shield_passphrase: String,
    pub api_prefix: String,
    pub admin_path: String,

    pub shield_enabled: bool,
    pub shield_bypass_ips: Vec<String>,
    pub shield_bypass_key: Option<String>,

    pub block_vm_script: bool,
    pub hard_dc_ban: bool,
    pub auto_ban: bool,
    pub smart_ban: bool,
    pub req_sign: bool,
    pub dumper_guard: bool,

    pub admin_user: String,
    pub admin_pass: String,
    pub admin_pass_hash: Option<String>,

    pub kv_url: Option<String>,
    pub kv_token: Option<String>,

    pub session_ttl_secs: u64,
    pub key_ttl_secs: u64,

    pub cors_allow: Vec<String>,
}

pub static CFG: Lazy<Config> = Lazy::new(|| {
    let secret = env_str("GODMODE_SECRET", DEFAULT_SECRET);
    // computeApiPrefix(sec) = '/' + HMAC-SHA256(sec, 'godmode:api:prefix:v4').hex[0..12]
    let api_prefix = format!(
        "/{}",
        &crate::crypto::hmac_hex(secret.as_bytes(), b"godmode:api:prefix:v4")[..12]
    );
    Config {
        secret: secret.clone(),
        bootstrap_public_key: env_str("BOOTSTRAP_KEY", DEFAULT_BOOT_KEY),
        shield_passphrase: env_str("SHIELD_SECRET", DEFAULT_SHIELD_PASSPHRASE),
        api_prefix,
        admin_path: "/login/admin".to_string(),

        shield_enabled: env_bool("SHIELD_ENABLED", true),
        shield_bypass_ips: env_str("SHIELD_BYPASS_IPS", "")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        shield_bypass_key: env::var("SHIELD_BYPASS_KEY").ok(),

        block_vm_script: env_bool("BLOCK_VM_SCRIPT", true),
        hard_dc_ban: env_bool("HARD_DC_BAN", false),
        auto_ban: env_bool("AUTO_BAN", true),
        smart_ban: env_bool("SMART_BAN", true),
        req_sign: env_bool("REQ_SIGN", true),
        dumper_guard: env_bool("DUMPER_GUARD", false),

        admin_user: env_str("ADMIN_USERNAME", "admin"),
        admin_pass: env_str("ADMIN_PASS", "120510@"),
        admin_pass_hash: env::var("ADMIN_PASS_HASH").ok(),

        kv_url: env::var("KV_URL").or_else(|_| env::var("UPSTASH_REST_URL")).ok(),
        kv_token: env::var("KV_TOKEN").or_else(|_| env::var("UPSTASH_REST_TOKEN")).ok(),

        session_ttl_secs: env_u64("SESSION_TTL", 7200),
        key_ttl_secs: env_u64("KEY_TTL", 1800),

        cors_allow: env_str("CORS_ALLOW", "")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    }
});

/// Lấy IP thật của client (Vercel/Vercel proxy headers).
pub fn client_ip(headers: &http::HeaderMap) -> String {
    for h in ["x-real-ip", "cf-connecting-ip", "x-forwarded-for", "x-client-ip"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim().to_string();
            if !first.is_empty() {
                return first;
            }
        }
    }
    "0.0.0.0".to_string()
}

/// Secret runtime: đổi được qua panel /admin/set-secret, không cần redeploy.
pub static SECRET_RUNTIME: Lazy<std::sync::Mutex<String>> =
    Lazy::new(|| std::sync::Mutex::new(CFG.secret.clone()));
pub fn secret() -> String {
    SECRET_RUNTIME.lock().unwrap().clone()
}
pub fn set_secret(s: &str) {
    *SECRET_RUNTIME.lock().unwrap() = s.to_string();
}
