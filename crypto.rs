//! Port toàn bộ lớp mật mã từ server.js + index.js:
//! - shield seal v2 (aes-256-gcm, scrypt) và seal v3 (index.js: AES + HMAC, scrypt N=16384)
//! - bootstrap AES-GCM (PBKDF2 1000)
//! - encryptAnswers (PBKDF2 100000)
//! - session HMAC b64url, request sign HMAC, password scrypt hash

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use scrypt::{scrypt, Params};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

// ---------- base64 helpers ----------
pub fn b64enc(data: &[u8]) -> String {
    STANDARD.encode(data)
}
pub fn b64dec(s: &str) -> Result<Vec<u8>, String> {
    STANDARD.decode(s).map_err(|e| e.to_string())
}
pub fn b64url_enc(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}
pub fn b64url_dec(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())
}

// ---------- hashes / hmac ----------
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}
pub fn hmac_hex(key: &[u8], msg: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}
pub fn hmac_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

// ---------- KDF ----------
pub fn scrypt_key(pass: &[u8], salt: &[u8], log_n: u8, r: u32, p: u32, len: usize) -> Vec<u8> {
    let params = Params::new(log_n, r, p, len).expect("scrypt params");
    let mut out = vec![0u8; len];
    scrypt(pass, salt, &params, &mut out).expect("scrypt derive");
    out
}
pub fn pbkdf2_key(pass: &[u8], salt: &[u8], iter: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2_hmac::<Sha256>(pass, salt, iter, &mut out);
    out
}

// ---------- AES-256-GCM ----------
fn gcm(key: &[u8]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("aes key len 32")
}
/// Trả (iv, ciphertext||tag)
pub fn gcm_encrypt(key: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = gcm(key)
        .encrypt(Nonce::from_slice(&iv), plain)
        .map_err(|e| e.to_string())?;
    Ok((iv.to_vec(), ct))
}
/// Nhận (iv, ciphertext||tag)
pub fn gcm_decrypt(key: &[u8], iv: &[u8], ct_tag: &[u8]) -> Result<Vec<u8>, String> {
    gcm(key)
        .decrypt(Nonce::from_slice(iv), ct_tag)
        .map_err(|e| e.to_string())
}

// ---------- shield seal v2 (server.js inline) ----------
pub fn shield_v2_key(passphrase: &str) -> Vec<u8> {
    scrypt_key(
        passphrase.as_bytes(),
        b"tl-shield-aes256-gcm-v2",
        15,
        8,
        1,
        32,
    )
}
pub fn shield_v2_seal(obj: &Value, key: &[u8]) -> Result<Value, String> {
    let plain = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
    let (iv, ct_tag) = gcm_encrypt(key, &plain)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
    Ok(json!({
        "v": "a256gcm",
        "iv": b64enc(&iv),
        "tag": b64enc(tag),
        "d": b64enc(ct),
    }))
}
pub fn shield_v2_open(packet: &Value, key: &[u8]) -> Result<Value, String> {
    if packet.get("v").and_then(|v| v.as_str()) != Some("a256gcm") {
        return Err("shield: bad packet".into());
    }
    let iv = b64dec(packet["iv"].as_str().unwrap_or(""))?;
    let tag = b64dec(packet["tag"].as_str().unwrap_or(""))?;
    let ct = b64dec(packet["d"].as_str().unwrap_or(""))?;
    let mut ct_tag = ct;
    ct_tag.extend_from_slice(&tag);
    let out = gcm_decrypt(key, &iv, &ct_tag)?;
    serde_json::from_slice(&out).map_err(|e| e.to_string())
}

// ---------- shield seal v3 (index.js): AES + HMAC ----------
fn seal_v3_keys(passphrase: &str) -> (Vec<u8>, Vec<u8>) {
    (
        scrypt_key(passphrase.as_bytes(), b"tl-shield-aes256-gcm-salt-v3", 15, 8, 1, 32),
        scrypt_key(passphrase.as_bytes(), b"tl-shield-v3-hmac-salt", 15, 8, 1, 32),
    )
}
pub fn seal_v3(payload: &Value, passphrase: &str) -> Result<Value, String> {
    let (aes_key, hmac_key) = seal_v3_keys(passphrase);
    let plain = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let (iv, ct_tag) = gcm_encrypt(&aes_key, &plain)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
    let iv_b = b64enc(&iv);
    let tag_b = b64enc(tag);
    let d_b = b64enc(ct);
    let mut mac_msg = String::new();
    mac_msg.push_str("a256gcm3|");
    mac_msg.push_str(&iv_b);
    mac_msg.push('|');
    mac_msg.push_str(&tag_b);
    mac_msg.push('|');
    mac_msg.push_str(&d_b);
    let h = hex::encode(hmac_bytes(&hmac_key, mac_msg.as_bytes()));
    Ok(json!({ "v": "a256gcm3", "iv": iv_b, "tag": tag_b, "d": d_b, "h": h }))
}
/// Gói phản hồi chuẩn của shield: { shield:1, v:'a256gcm3', ts, data: seal_v3(...) }
pub fn seal_block_v3(code: &str, passphrase: &str, extra: Value) -> Value {
    let mut payload = json!({
        "code": code,
        "at": chrono_now_iso(),
        "k": "shield-v3",
    });
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            payload[k] = v.clone();
        }
    }
    let data = seal_v3(&payload, passphrase).unwrap_or(json!({}));
    json!({ "shield": 1, "v": "a256gcm3", "ts": unix_secs(), "data": data })
}

pub fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
pub fn chrono_now_iso() -> String {
    // ISO-8601 đơn giản tương đương new Date().toISOString()
    let secs = unix_secs();
    let (d, t) = seconds_to_utc(secs);
    format!("{}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", d.0, d.1, d.2, t.0, t.1, t.2)
}
fn seconds_to_utc(secs: u64) -> ((i32, u32, u32), (u32, u32, u32)) {
    let days = (secs / 86400) as i64;
    let rem = (secs % 86400) as u32;
    let (h, _m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Số ngày từ epoch 1970-01-01 (lịch Julius đếm ngày, đủ cho hiển thị log)
    let z = days + 719468;
    let era = if z >= 0 { z / 146097 } else { (z - 146096) / 146097 };
    let doe = (z - era * 146097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 36524 / 4) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (if m <= 2 { y + 1 } else { y }) as i32;
    ((year, m, d), (h, m, s))
}

// ---------- bootstrap (loader giải mã) ----------
pub fn bootstrap_encrypt(plain: &[u8], pub_key: &str) -> Result<Value, String> {
    let key = pbkdf2_key(pub_key.as_bytes(), b"tl-bootstrap-v8-salt", 1000, 32);
    let (iv, ct_tag) = gcm_encrypt(&key, plain)?;
    Ok(json!({ "iv": b64enc(&iv), "data": b64enc(&ct_tag) }))
}

// ---------- encryptAnswers (module payload / connector payload) ----------
pub fn derive_key(token: &str, secret: &str) -> Vec<u8> {
    let mut material = Vec::new();
    material.extend_from_slice(token.as_bytes());
    material.extend_from_slice(secret.as_bytes());
    pbkdf2_key(&material, b"godmode-v4-salt", 100_000, 32)
}
pub fn encrypt_answers(src: &str, version: i64, token: &str, secret: &str) -> Result<Value, String> {
    let key = derive_key(token, secret);
    let plain = src.as_bytes();
    let (iv, ct_tag) = gcm_encrypt(&key, plain)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
    Ok(json!({
        "k": version,
        "v": version,
        "iv": b64enc(&iv),
        "tag": b64enc(tag),
        "data": b64enc(ct),
    }))
}

// ---------- session token ----------
pub fn sign_session(payload: &Value, secret: &str) -> Result<String, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let body_b = b64url_enc(&body);
    let sig = b64url_enc(hmac_bytes(secret.as_bytes(), body_b.as_bytes()).as_slice());
    Ok(format!("{}.{}", body_b, sig))
}
pub fn verify_session(token: &str, secret: &str) -> Option<Value> {
    let (body_b, sig) = token.split_once('.')?;
    let expected = b64url_enc(hmac_bytes(secret.as_bytes(), body_b.as_bytes()).as_slice());
    if expected != sig {
        return None;
    }
    let body = b64url_dec(body_b).ok()?;
    let v: Value = serde_json::from_slice(&body).ok()?;
    let exp = v.get("exp").and_then(|e| e.as_u64()).unwrap_or(0);
    if exp > 0 && exp < unix_secs() {
        return None;
    }
    Some(v)
}

// ---------- request signature (REQ_SIGN) ----------
pub fn sign_request(secret: &str, ts: &str, nonce: &str, raw_body: &[u8], sess: &str) -> String {
    let mut msg = String::new();
    msg.push_str(ts);
    msg.push('|');
    msg.push_str(nonce);
    msg.push('|');
    msg.push_str(&sha256_hex(raw_body));
    msg.push('|');
    msg.push_str(sess);
    hmac_hex(secret.as_bytes(), msg.as_bytes())
}

// ---------- password ----------
pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let key = scrypt_key(pw.as_bytes(), salt_hex.as_bytes(), 15, 8, 1, 64);
    format!("{}:{}", salt_hex, hex::encode(key))
}
pub fn verify_password(pw: &str, stored: &str) -> bool {
    let (salt, hash) = match stored.split_once(':') {
        Some(x) => x,
        None => return false,
    };
    let expected = scrypt_key(pw.as_bytes(), salt.as_bytes(), 15, 8, 1, 64);
    let Ok(actual) = hex::decode(hash) else {
        return false;
    };
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual.iter())
            .all(|(a, b)| a ^ b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shield_v2_roundtrip() {
        let key = shield_v2_key("passphrase-test");
        let obj = json!({ "code": "bot_ua", "at": "2026-01-01T00:00:00Z" });
        let packet = shield_v2_seal(&obj, &key).unwrap();
        let opened = shield_v2_open(&packet, &key).unwrap();
        assert_eq!(opened["code"], "bot_ua");
    }

    #[test]
    fn bootstrap_roundtrip() {
        let plain = b"console.log('hello connector');";
        let packet = bootstrap_encrypt(plain, "bootstrap-public-key").unwrap();
        let key = pbkdf2_key(b"bootstrap-public-key", b"tl-bootstrap-v8-salt", 1000, 32);
        let iv = b64dec(packet["iv"].as_str().unwrap()).unwrap();
        let data = b64dec(packet["data"].as_str().unwrap()).unwrap();
        let out = gcm_decrypt(&key, &iv, &data).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn session_sign_and_verify() {
        let payload = json!({ "k": "KEY123", "h": "HW001", "exp": unix_secs() + 3600 });
        let token = sign_session(&payload, "secret-123").unwrap();
        let ok = verify_session(&token, "secret-123").unwrap();
        assert_eq!(ok["k"], "KEY123");
        assert!(verify_session(&token, "wrong-secret").is_none());
    }

    #[test]
    fn password_hash_and_check() {
        let h = hash_password("120510@");
        assert!(verify_password("120510@", &h));
        assert!(!verify_password("sai-mat-khau", &h));
    }

    #[test]
    fn hmac_deterministic() {
        assert_eq!(hmac_hex(b"k", b"m"), hmac_hex(b"k", b"m"));
    }
}
