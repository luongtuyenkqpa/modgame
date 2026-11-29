//! KV (Upstash REST) persistence + KeyVault proxy, port từ kvRequest/kvLoadState/kvSaveState/kvReportDevice.
//! Nếu không cấu hình KV_URL thì chạy in-memory (Vercel warm instance) và bỏ qua ghi.
use crate::config::CFG;
use crate::crypto;
use once_cell::sync::Lazy;
use reqwest::Client;
use serde_json::{json, Value};

static HTTP: Lazy<Client> = Lazy::new(|| {
    Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| Client::new())
});

fn auth_headers(mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    if let Some(token) = &CFG.kv_token {
        req = req.bearer_auth(token);
    }
    req
}

/// GET {KV_URL}/get/{key} → Option<Value> (Upstash trả result base64 JSON).
pub async fn kv_get(key: &str) -> Option<Value> {
    let url = CFG.kv_url.as_ref()?;
    let resp = auth_headers(HTTP.get(format!("{}/get/{}", url, key)))
        .send()
        .await
        .ok()?;
    let j: Value = resp.json().await.ok()?;
    let raw = j.get("result").and_then(|v| v.as_str())?;
    let bytes = crypto::b64dec(raw).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// SET {KV_URL}/set/{key}?value=<base64>
pub async fn kv_set(key: &str, value: &Value) -> bool {
    let Some(url) = CFG.kv_url.as_ref() else {
        return false;
    };
    let raw = serde_json::to_vec(value).unwrap_or_default();
    let b64 = crypto::b64enc(&raw);
    auth_headers(HTTP.post(format!("{}/set/{}", url, key)))
        .query(&[("value", b64.as_str())])
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

const STATE_KEY: &str = "godmode:state:v1";
const LOGS_KEY: &str = "godmode:logs:v1";

pub async fn kv_load_state() -> Option<Value> {
    kv_get(STATE_KEY).await
}
pub async fn kv_save_state(v: &Value) {
    let _ = kv_set(STATE_KEY, v).await;
}
#[allow(dead_code)]
pub async fn kv_save_logs(v: &Value) {
    let _ = kv_set(LOGS_KEY, v).await;
}

/// Ghi nhận thiết bị lên KeyVault/KV (kvReportDevice).
pub async fn kv_report_device(data: Value) {
    if CFG.kv_url.is_none() {
        return;
    }
    let key = format!("godmode:device:{}", data.get("hwid").and_then(|v| v.as_str()).unwrap_or("?"));
    let _ = kv_set(&key, &data).await;
}

/// Xác thực key qua KeyVault (verifyKV). Không có KeyVul → kiểm tra local.
pub async fn kv_verify_key(key: &str, hwid: &str, local_banned: bool) -> Value {
    if local_banned {
        return json!({ "valid": false, "revoked": true, "reason": "key_banned" });
    }
    if let Some(kv) = &CFG.kv_url {
        let payload = json!({ "key": key, "hwid": hwid, "ts": crypto::unix_secs() });
        if let Ok(resp) = auth_headers(HTTP.post(format!("{}/verify", kv)))
            .json(&payload)
            .send()
            .await
        {
            if let Ok(j) = resp.json::<Value>().await {
                return j;
            }
        }
    }
    json!({ "valid": true, "revoked": false })
}

/// Lấy danh sách IP bị ban trong KV (KeyVault banned-ips).
#[allow(dead_code)]
pub async fn kv_banned_ips() -> Vec<String> {
    if let Some(v) = kv_get("godmode:banned-ips").await {
        if let Some(arr) = v.as_array() {
            return arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        }
    }
    vec![]
}
