//! Trạng thái server (port các Map/Set + vòng đời từ server.js):
//! bans, permaBans, bannedKeys, devices, answer bank, lockedScripts, olmBans, logs, announce,
//! sessions, throttle, geo cache. Lưu/best-effort qua KV.
use crate::crypto;
use crate::kv;
use crate::shield::GeoInfo;
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanKind {
    Ip,
    Ua,
    Network,
    Key,
    Device,
    Perma,
}
impl BanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BanKind::Ip => "ip",
            BanKind::Ua => "ua",
            BanKind::Network => "network",
            BanKind::Key => "key",
            BanKind::Device => "device",
            BanKind::Perma => "perma",
        }
    }
}

#[derive(Clone, Debug)]
pub struct BanRec {
    pub reason: String,
    pub at: u64,
    pub kind: BanKind,
    pub ua: String,
    pub risk: String,
    pub ttl: Option<u64>,
    pub permanent: bool,
}

pub struct AppState {
    pub bans: HashMap<String, BanRec>,
    pub perma_bans: HashSet<String>,
    pub banned_keys: HashSet<String>,
    pub banned_key_hwids: HashSet<String>,
    pub devices: HashMap<String, Value>,
    pub bank: HashMap<String, Value>,
    pub locked_scripts: HashMap<String, Value>,
    pub olm_bans: HashMap<String, Value>,
    pub logs: Vec<Value>,
    pub announce: Option<Value>,
    pub sessions: HashMap<String, Value>,
    pub admin_sessions: HashMap<String, Value>,
    pub key_fails: HashMap<String, (u32, u64)>,
    pub geo: HashMap<String, (GeoInfo, u64)>,
    pub toggles: Value,
    pub booted: bool,
    pub last_cleanup: u64,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            bans: HashMap::new(),
            perma_bans: HashSet::new(),
            banned_keys: HashSet::new(),
            banned_key_hwids: HashSet::new(),
            devices: HashMap::new(),
            bank: HashMap::new(),
            locked_scripts: HashMap::new(),
            olm_bans: HashMap::new(),
            logs: Vec::new(),
            announce: None,
            sessions: HashMap::new(),
            admin_sessions: HashMap::new(),
            key_fails: HashMap::new(),
            geo: HashMap::new(),
            toggles: json!({
                "shield": true,
                "scriptLock": false,
                "bankSync": true,
                "announce": true,
                "maintenance": false,
                "hardDcBan": false
            }),
            booted: false,
            last_cleanup: 0,
        }
    }
}

pub static STATE: Lazy<Mutex<AppState>> = Lazy::new(|| Mutex::new(AppState::default()));

/// Hash mật khẩu admin đổi qua panel (không lưu cứng trong code).
pub static ADMIN_HASH_OVERRIDE: Lazy<Mutex<Option<String>>> = Lazy::new(|| Mutex::new(None));
pub fn set_admin_hash(h: String) {
    *ADMIN_HASH_OVERRIDE.lock().unwrap() = Some(h);
}
pub fn admin_hash() -> Option<String> {
    ADMIN_HASH_OVERRIDE.lock().unwrap().clone()
}

pub struct State;

impl State {
    fn lock() -> std::sync::MutexGuard<'static, AppState> {
        STATE.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn lock_raw() -> std::sync::MutexGuard<'static, AppState> {
        Self::lock()
    }

    /// Gọi đầu mỗi request: nạp KV 1 lần, dọn định kỳ.
    pub async fn ensure_boot() {
        {
            let s = Self::lock();
            if s.booted {
                Self::cleanup_locked(s);
                return;
            }
        }
        if let Some(v) = kv::kv_load_state().await {
            let mut s = Self::lock();
            Self::merge_state(&mut s, &v);
            s.booted = true;
        } else {
            let mut s = Self::lock();
            s.booted = true;
        }
    }

    fn merge_state(s: &mut AppState, v: &Value) {
        if let Some(b) = v.get("bans").and_then(|x| x.as_object()) {
            for (k, r) in b {
                s.bans.insert(
                    k.clone(),
                    BanRec {
                        reason: r.get("reason").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        at: r.get("at").and_then(|x| x.as_u64()).unwrap_or(0),
                        kind: match r.get("kind").and_then(|x| x.as_str()).unwrap_or("ip") {
                            "ua" => BanKind::Ua,
                            "network" => BanKind::Network,
                            "key" => BanKind::Key,
                            "device" => BanKind::Device,
                            "perma" => BanKind::Perma,
                            _ => BanKind::Ip,
                        },
                        ua: r.get("ua").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        risk: r.get("risk").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        ttl: r.get("ttl").and_then(|x| x.as_u64()),
                        permanent: r.get("permanent").and_then(|x| x.as_bool()).unwrap_or(false),
                    },
                );
            }
        }
        if let Some(a) = v.get("permaBans").and_then(|x| x.as_array()) {
            for x in a {
                if let Some(k) = x.as_str() {
                    s.perma_bans.insert(k.to_string());
                }
            }
        }
        if let Some(k) = v.get("bannedKeys").and_then(|x| x.as_array()) {
            for x in k {
                if let Some(kv_) = x.as_str() {
                    s.banned_keys.insert(kv_.to_string());
                }
            }
        }
        if let Some(d) = v.get("devices").and_then(|x| x.as_object()) {
            for (k, val) in d {
                s.devices.insert(k.clone(), val.clone());
            }
        }
        if let Some(bank) = v.get("bank").and_then(|x| x.as_object()) {
            for (k, val) in bank {
                s.bank.insert(k.clone(), val.clone());
            }
        }
        if let Some(o) = v.get("olmBans").and_then(|x| x.as_object()) {
            for (k, val) in o {
                s.olm_bans.insert(k.clone(), val.clone());
            }
        }
        if let Some(t) = v.get("toggles") {
            s.toggles = t.clone();
        }
    }

    pub fn snapshot(s: &AppState) -> Value {
        let bans: Map<String, Value> = s
            .bans
            .iter()
            .map(|(k, r)| {
                (
                    k.clone(),
                    json!({
                        "reason": r.reason, "at": r.at, "kind": r.kind.as_str(),
                        "ua": r.ua, "risk": r.risk, "ttl": r.ttl, "permanent": r.permanent
                    }),
                )
            })
            .collect();
        json!({
            "bans": Value::Object(bans),
            "permaBans": Value::Array(s.perma_bans.iter().cloned().map(Value::from).collect()),
            "bannedKeys": Value::Array(s.banned_keys.iter().cloned().map(Value::from).collect()),
            "devices": Value::Object(s.devices.clone().into_iter().collect()),
            "bank": Value::Object(s.bank.clone().into_iter().collect()),
            "olmBans": Value::Object(s.olm_bans.clone().into_iter().collect()),
            "toggles": s.toggles,
            "savedAt": crypto::unix_secs(),
        })
    }

    pub async fn persist() {
        let snap = { Self::snapshot(&Self::lock()) };
        kv::kv_save_state(&snap).await;
    }

    fn cleanup_locked(mut s: std::sync::MutexGuard<'_, AppState>) {
        let now = crypto::unix_secs();
        if now.saturating_sub(s.last_cleanup) < 60 {
            return;
        }
        s.last_cleanup = now;
        s.bans.retain(|_, r| {
            r.permanent || r.ttl.map(|t| r.at + t > now).unwrap_or(true)
        });
        s.sessions.retain(|_, v| v.get("exp").and_then(|e| e.as_u64()).map(|e| e > now).unwrap_or(false));
        s.admin_sessions.retain(|_, v| v.get("exp").and_then(|e| e.as_u64()).map(|e| e > now).unwrap_or(false));
        s.geo.retain(|_, (_, ts)| now.saturating_sub(*ts) < 6 * 3600);
    }

    // ---------- logs ----------
    pub fn add_log(level: &str, msg: &str, data: Option<Value>) {
        let mut s = Self::lock();
        s.logs.push(json!({ "ts": crypto::unix_secs(), "level": level, "msg": msg, "data": data }));
        if s.logs.len() > 600 {
            let cut = s.logs.len() - 600;
            s.logs.drain(0..cut);
        }
    }
    pub fn logs() -> Vec<Value> {
        Self::lock().logs.clone()
    }

    // ---------- bans ----------
    pub fn ban_ip(ip: &str, kind: BanKind, reason: &str, ua: &str, risk: &str, ttl: Option<u64>, permanent: bool) {
        let mut s = Self::lock();
        s.bans.insert(
            ip.to_string(),
            BanRec {
                reason: reason.to_string(),
                at: crypto::unix_secs(),
                kind,
                ua: ua.to_string(),
                risk: risk.to_string(),
                ttl,
                permanent,
            },
        );
        if permanent {
            s.perma_bans.insert(ip.to_string());
        }
    }
    pub fn unban_ip(ip: &str) -> bool {
        let mut s = Self::lock();
        let existed = s.bans.remove(ip).is_some() || s.perma_bans.remove(ip);
        existed
    }
    pub fn is_ip_banned(ip: &str) -> Option<BanRec> {
        let s = Self::lock();
        s.bans.get(ip).cloned().or_else(|| {
            if s.perma_bans.contains(ip) {
                Some(BanRec {
                    reason: "permanent".into(), at: 0, kind: BanKind::Perma, ua: String::new(),
                    risk: String::new(), ttl: None, permanent: true,
                })
            } else {
                None
            }
        })
    }
    pub fn ban_key(key: &str, hwid: Option<&str>, reason: &str) {
        let mut s = Self::lock();
        s.banned_keys.insert(key.to_string());
        if let Some(h) = hwid {
            s.banned_key_hwids.insert(h.to_string());
        }
        Self::add_log("warn", &format!("key banned: {} ({})", key, reason), None);
    }
    pub fn is_key_banned(key: &str, hwid: &str) -> bool {
        let s = Self::lock();
        s.banned_keys.contains(key) || s.banned_key_hwids.contains(hwid)
    }
    pub fn unban_key(key: &str) -> bool {
        let mut s = Self::lock();
        s.banned_keys.remove(key)
    }

    // ---------- devices ----------
    pub fn record_device(data: Value) {
        let mut s = Self::lock();
        let hwid = data.get("hwid").and_then(|v| v.as_str()).unwrap_or("?").to_string();
        let prev = s.devices.get(&hwid).cloned().unwrap_or(json!({}));
        let merged = match (prev.as_object(), data.as_object()) {
            (Some(p), Some(d)) => {
                let mut m = p.clone();
                for (k, v) in d {
                    m.insert(k.clone(), v.clone());
                }
                Value::Object(m)
            }
            _ => data.clone(),
        };
        s.devices.insert(hwid, merged);
    }
    pub fn devices() -> Vec<Value> {
        Self::lock().devices.values().cloned().collect()
    }

    // ---------- bank ----------
    pub fn bank_upsert(key: &str, entry: Value) {
        Self::lock().bank.insert(key.to_string(), entry);
    }
    pub fn bank_get(key: &str) -> Option<Value> {
        Self::lock().bank.get(key).cloned()
    }
    pub fn bank_list() -> Vec<(String, Value)> {
        Self::lock().bank.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
    pub fn bank_delete(key: &str) -> bool {
        Self::lock().bank.remove(key).is_some()
    }
    pub fn bank_clear() {
        Self::lock().bank.clear();
    }

    // ---------- geo cache ----------
    pub fn geo_get(ip: &str) -> Option<GeoInfo> {
        Self::lock().geo.get(ip).and_then(|(g, ts)| {
            if crypto::unix_secs().saturating_sub(*ts) < 6 * 3600 {
                Some(g.clone())
            } else {
                None
            }
        })
    }
    pub fn geo_put(ip: &str, g: GeoInfo) {
        Self::lock().geo.insert(ip.to_string(), (g, crypto::unix_secs()));
    }

    // ---------- toggles ----------
    pub fn toggle(key: &str, value: bool) {
        let mut s = Self::lock();
        if let Some(obj) = s.toggles.as_object_mut() {
            obj.insert(key.to_string(), Value::Bool(value));
        }
    }
    pub fn toggles() -> Value {
        Self::lock().toggles.clone()
    }

    // ---------- sessions ----------
    pub fn put_session(token: &str, v: Value) {
        Self::lock().sessions.insert(token.to_string(), v);
    }
    pub fn get_session(token: &str) -> Option<Value> {
        Self::lock().sessions.get(token).cloned()
    }
    pub fn put_admin_session(token: &str, v: Value) {
        Self::lock().admin_sessions.insert(token.to_string(), v);
    }
    pub fn get_admin_session(token: &str) -> Option<Value> {
        Self::lock().admin_sessions.get(token).cloned()
    }
    pub fn remove_admin_session(token: &str) {
        Self::lock().admin_sessions.remove(token);
    }

    // ---------- olm bans ----------
    pub fn olm_ban(user: &str, reason: &str, permanent: bool) {
        Self::lock().olm_bans.insert(
            user.to_string(),
            json!({ "user": user, "reason": reason, "permanent": permanent, "at": crypto::unix_secs() }),
        );
    }
    pub fn olm_unban(user: &str) -> bool {
        Self::lock().olm_bans.remove(user).is_some()
    }
    pub fn olm_is_banned(user: &str) -> Option<Value> {
        Self::lock().olm_bans.get(user).cloned()
    }
    pub fn olm_bans() -> Vec<Value> {
        Self::lock().olm_bans.values().cloned().collect()
    }

    // ---------- announce ----------
    pub fn set_announce(v: Option<Value>) {
        Self::lock().announce = v;
    }
    pub fn announce() -> Option<Value> {
        Self::lock().announce.clone()
    }

    // ---------- locked scripts ----------
    pub fn lock_script(hwid: &str, rec: Value) {
        Self::lock().locked_scripts.insert(hwid.to_string(), rec);
    }
    pub fn unlock_script(hwid: &str) -> bool {
        Self::lock().locked_scripts.remove(hwid).is_some()
    }
    pub fn locked_scripts() -> Vec<Value> {
        Self::lock()
            .locked_scripts
            .iter()
            .map(|(hwid, v)| {
                let mut o = v.clone();
                if let Some(obj) = o.as_object_mut() {
                    obj.insert("hwid".into(), Value::from(hwid.clone()));
                }
                o
            })
            .collect()
    }
}
