//! SHIELD middleware (port server.js dòng 37-223 + index.js hooks):
//! - chặn dò source, bot/emulator/desktop UA
//! - anti VPS/proxy/VPN/datacenter (geo 3 provider, cache)
//! - throttle trang admin

use crate::config::CFG;
use crate::crypto;
use crate::state::State;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static BOT_MARKERS: Lazy<Vec<&'static str>> = Lazy::new(|| {
    vec![
        "headlesschrome", "headless", "phantom", "puppeteer", "selenium", "webdriver", "playwright",
        "electron", "cef", "wkhtml", "lighthouse", "bot", "crawl", "spider", "scrapy", "curl",
        "wget", "python-requests", "python-httpx", "python-urllib", "aiohttp", "okhttp", "java/",
        "go-http-client", "libwww", "httpclient", "postman", "insomnia", "libcurl", "node-fetch",
        "undici", "deno", "bun/", "httpie", "guzzle", "reqwest", "php/", "ruby/", "k6", "jmeter",
        "axios", "scraper", "http-bench", "benchmark", "colly", "crawlee", "crawlers",
    ]
});
static EMU_MARKERS: Lazy<Vec<&'static str>> = Lazy::new(|| {
    vec![
        "emulator", "sdk built for", "genymotion", "bluestacks", "nox", "ldplayer", "memu",
        "memuplay", "andy", "droid4x", "ipadian", "windroy", "youwave", "leapdroid", "koplayer",
        "remix os", "phoenix os", "primeos", "virtualbox", "vmware", "qemu", "android_x86",
        "android sdk", "google_sdk", "sdk_gphone", "emulator64", "vbox86", "microvirt", "appplayer",
        "titandx", "vmos", "duos", "browserless", "mumu", "mi player", "xiangying", "redfinger",
        "noxplayer", "9fork",
    ]
});
static DESKTOP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox").unwrap()
});
static MOBILE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi|miui|coloros|oxygenos").unwrap()
});

static SNOOP_PUBLIC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)/(bootstrap\.js|kv-payload\.js|loader\.user\.js)(\?|$)").unwrap()
});
static SNOOP_PATH_RE: Lazy<Regex> = Lazy::new(|| Regex::new(
    r"(^|/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config|secret|shield|connector|payload)\.(js|mjs|cjs|ts|json|map)$|(^|/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.env(\.[a-z0-9]+)?|dockerfile|procfile|vercel\.json|\.gitignore|\.env\.local|\.env\.production|\.env\.example|\.vercelignore)(/|\?|$)|(^|/)(work|client_fix|attachments|backup|backups|data|tmp)(/|\?|$)|/node_modules/|/\.git/|\.(bak|orig|swp|sql|pem|key|crt|map|md)$|\.user\.js$|\.DS_Store$"
).unwrap());

pub struct UaProfile {
    pub block: Option<String>,
    pub reason: Option<String>,
    pub mobile: bool,
    pub unknown: bool,
}
pub fn ua_profile(ua_raw: &str) -> UaProfile {
    let ua = ua_raw.to_lowercase();
    if BOT_MARKERS.iter().any(|k| ua.contains(*k)) {
        return UaProfile { block: Some("bot".into()), reason: Some("bot_ua".into()), mobile: false, unknown: false };
    }
    if ua.is_empty() || ua.len() < 15 {
        return UaProfile { block: Some("bot".into()), reason: Some("ua_empty".into()), mobile: false, unknown: false };
    }
    if EMU_MARKERS.iter().any(|k| ua.contains(*k)) {
        return UaProfile { block: Some("emu".into()), reason: Some("emulator_ua".into()), mobile: false, unknown: false };
    }
    if MOBILE_RE.is_match(&ua) {
        return UaProfile { block: None, reason: None, mobile: true, unknown: false };
    }
    if DESKTOP_RE.is_match(&ua) {
        return UaProfile { block: Some("desktop".into()), reason: Some("desktop_os".into()), mobile: false, unknown: false };
    }
    UaProfile { block: None, reason: None, mobile: false, unknown: true }
}
pub fn ua_is_mobile(ua_raw: &str) -> bool {
    MOBILE_RE.is_match(&ua_raw.to_lowercase())
}

pub fn shield_is_snoop(p: &str) -> bool {
    if SNOOP_PUBLIC_RE.is_match(p) {
        return false;
    }
    SNOOP_PATH_RE.is_match(p)
}
pub fn is_loopback_ip(ip: &str) -> bool {
    ip.starts_with("127.") || ip == "::1" || ip.starts_with("0:0:0:0:0:0:0:1")
        || ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("172.16.")
}

// ---------- geo / proxy detection ----------
#[derive(Clone, Debug, Default)]
pub struct GeoInfo {
    pub is_vpn: bool,
    pub is_dc: bool,
    pub is_mobile: bool,
    pub carrier: String,
    pub org: String,
    pub risk: String,
    pub country: String,
}
pub async fn check_proxy_ip(ip: &str) -> Option<GeoInfo> {
    if is_loopback_ip(ip) || ip == "0.0.0.0" {
        return None;
    }
    if let Some(cached) = State::geo_get(ip) {
        return Some(cached);
    }
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(8)).build() {
        Ok(c) => c,
        Err(_) => return None,
    };
    // 1) ipapi.is
    if let Ok(v) = client.get(format!("https://api.ipapi.is/?q={}", ip)).send().await {
        if let Ok(j) = v.json::<Value>().await {
            let g = GeoInfo {
                is_vpn: j.get("is_vpn").and_then(|x| x.as_bool()).unwrap_or(false),
                is_dc: j.get("is_datacenter").and_then(|x| x.as_bool()).unwrap_or(false),
                is_mobile: j.get("is_mobile").and_then(|x| x.as_bool()).unwrap_or(false),
                carrier: j.get("carrier").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                org: j.get("organization").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                risk: j.get("risk").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                country: j.get("country").and_then(|x| x.get("code")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            };
            State::geo_put(ip, g.clone());
            return Some(g);
        }
    }
    // 2) ipwho.is
    if let Ok(v) = client
        .get(format!("https://ipwho.is/{}?fields=success,proxy,hosting,connection,type,country_code", ip))
        .send().await
    {
        if let Ok(j) = v.json::<Value>().await {
            if j.get("success").and_then(|x| x.as_bool()).unwrap_or(false) {
                let g = GeoInfo {
                    is_vpn: j.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_dc: j.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_mobile: j.get("type").and_then(|x| x.as_str()) == Some("mobile"),
                    carrier: j.pointer("/connection/isp").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    org: j.pointer("/connection/org").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    risk: String::new(),
                    country: j.get("country_code").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                };
                State::geo_put(ip, g.clone());
                return Some(g);
            }
        }
    }
    // 3) ip-api.com (http)
    if let Ok(v) = client
        .get(format!("http://ip-api.com/json/{}?fields=status,proxy,hosting,mobile,isp,org,as,countryCode", ip))
        .send().await
    {
        if let Ok(j) = v.json::<Value>().await {
            if j.get("status").and_then(|x| x.as_str()) == Some("success") {
                let g = GeoInfo {
                    is_vpn: j.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_dc: j.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_mobile: j.get("mobile").and_then(|x| x.as_bool()).unwrap_or(false),
                    carrier: j.get("isp").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    org: j.get("org").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    risk: j.get("as").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    country: j.get("countryCode").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                };
                State::geo_put(ip, g.clone());
                return Some(g);
            }
        }
    }
    None
}

// ---------- admin throttle ----------
static ADMIN_HITS: Lazy<Mutex<HashMap<String, (u32, Instant)>>> = Lazy::new(|| Mutex::new(HashMap::new()));
pub fn admin_throttle(ip: &str, window_secs: u64, limit: u32) -> bool {
    let mut map = ADMIN_HITS.lock().unwrap();
    let now = Instant::now();
    let entry = map.entry(ip.to_string()).or_insert((0, now));
    if now.duration_since(entry.1).as_secs() > window_secs {
        *entry = (0, now);
    }
    entry.0 += 1;
    entry.0 > limit
}

// ---------- seal block response body ----------
pub fn seal_block_body(status_code: u16, code: &str) -> Value {
    let extra = json!({ "status": status_code });
    crypto::seal_block_v3(code, &CFG.shield_passphrase, extra)
}
