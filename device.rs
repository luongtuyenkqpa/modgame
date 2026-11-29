//! validateDevice / dumper judge / share detection (port từ server.js 2596-2940).
use crate::shield;
use crate::state::State;
use serde_json::{json, Value};

const EMU_HINTS: &[&str] = &[
    "emulator", "genymotion", "bluestacks", "nox", "ldplayer", "memu", "mumu", "virtualbox",
    "vmware", "qemu", "sdk_gphone", "android_x86",
];

/// Trả bản ghi thiết bị hợp lệ, hoặc None nếu dữ liệu rác/giả mạo.
pub fn validate_device(payload: &Value, ip: &str, ua: &str) -> Option<Value> {
    let obj = payload.as_object()?;
    let hwid = obj.get("hwid").and_then(|v| v.as_str())?;
    if hwid.len() < 6 || hwid.len() > 128 {
        return None;
    }
    let model = obj.get("model").and_then(|v| v.as_str()).unwrap_or("");
    let os = obj.get("os").and_then(|v| v.as_str()).unwrap_or("");
    let blob = format!("{} {} {}", model, os, ua).to_lowercase();
    let emu_hit = EMU_HINTS.iter().any(|h| blob.contains(h));
    let record = json!({
        "hwid": hwid,
        "name": obj.get("deviceName").or_else(|| obj.get("name")).and_then(|v| v.as_str()).unwrap_or("Thiết bị"),
        "os": os,
        "model": model,
        "ip": ip,
        "ua": ua,
        "olm_user": obj.get("olm_user").and_then(|v| v.as_str()).unwrap_or(""),
        "emulatorHint": emu_hit,
        "firstSeen": crate::crypto::unix_secs(),
        "lastSeen": crate::crypto::unix_secs(),
        "count": 1,
    });
    State::record_device(record.clone());
    Some(record)
}

/// Phát hiện dumper/debug: devtools bật, nhiều phiên lỗi, UA công cụ.
pub fn judge_dumper(env: &Value, payload: &Value) -> bool {
    let devtools = env.get("devtools").and_then(|v| v.as_bool()).unwrap_or(false);
    let debug = env.get("debug").and_then(|v| v.as_bool()).unwrap_or(false);
    let prof = shield::ua_profile(payload.get("ua").and_then(|v| v.as_str()).unwrap_or(""));
    devtools || debug || prof.block == Some("bot".to_string()) || prof.block == Some("emu".to_string())
}

/// Tăng đếm fail cho key; True khi vượt ngưỡng nên ban key.
pub fn bump_key_fail(key: &str, hwid: &str) -> bool {
    // Ngưỡng 5 fail trong 10 phút -> cảnh báo; ban khi DUMPER_GUARD bật.
    let now = crate::crypto::unix_secs();
    let mut s = crate::state::State::lock_raw();
    let entry = s.key_fails.entry(key.to_string()).or_insert((0u32, now));
    if now.saturating_sub(entry.1) > 600 {
        *entry = (0, now);
    }
    entry.0 += 1;
    let fail = entry.0;
    drop(s);
    if crate::config::CFG.dumper_guard && fail >= 5 {
        State::ban_key(key, Some(hwid), "dumper_guard_fail_threshold");
        return true;
    }
    false
}
