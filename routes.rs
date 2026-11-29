//! Dispatcher + toàn bộ route (port server.js 3674-5760).
//! Middleware shield chạy trước; sau đó khớp method + path (API prefix động + legacy POST rewrite).
use crate::admin_pages::{self, DashStats};
use crate::assets;
use crate::bank;
use crate::config::{self, CFG};
use crate::crypto;
use crate::device;
use crate::fire;
use crate::kv;
use crate::shield;
use crate::state::{self, BanKind, State};
use http::header::{CONTENT_TYPE, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use hex;
use rand;
use serde_json::{json, Value};
use std::collections::HashMap;
use vercel_runtime::{ResponseBody as Body, Request, Response};

type R = Response<Body>;

// ---------- response helpers ----------
fn base(status: StatusCode) -> http::response::Builder {
    let mut b = Response::builder().status(status);
    b = b.header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .header("Referrer-Policy", "no-referrer")
        .header("Vary", "Origin");
    b
}
fn json(status: StatusCode, v: Value) -> R {
    let bytes = serde_json::to_vec(&v).unwrap_or_default();
    base(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn js(status: StatusCode, src: &str) -> R {
    base(status)
        .header(CONTENT_TYPE, "application/javascript; charset=utf-8")
        .body(Body::from(src.as_bytes().to_vec()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn html(status: StatusCode, s: String) -> R {
    base(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(s.into_bytes()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn redirect(location: &str) -> R {
    base(StatusCode::FOUND)
        .header("Location", location)
        .body(Body::from(()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn seal(status: StatusCode, code: &str) -> R {
    let v = shield::seal_block_body(status.as_u16(), code);
    base(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("X-Shield", "aes256gcm3")
        .body(Body::from(serde_json::to_vec(&v).unwrap_or_default()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn no_content() -> R {
    base(StatusCode::NO_CONTENT).body(Body::from(())).unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}

// ---------- request helpers ----------
async fn read_body(req: Request) -> (Vec<u8>, HeaderMap) {
    use http_body_util::BodyExt;
    let headers = req.headers().clone();
    let mut body = req.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Some(data) = f.data_ref() {
                    bytes.extend_from_slice(data);
                }
            }
            Err(_) => break,
        }
    }
    (bytes, headers)
}
fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}
fn parse_form(bytes: &[u8]) -> HashMap<String, String> {
    form_urlencoded::parse(bytes).into_owned().collect()
}
fn origin_of(headers: &HeaderMap) -> String {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:3000");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    format!("{}://{}", proto, host)
}
fn cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(c) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for part in c.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}
fn admin_session(headers: &HeaderMap) -> Option<Value> {
    let ck = cookies(headers);
    let tok = ck.get("tl_admin_sess")?;
    State::get_admin_session(tok)
}

fn shield_status() -> Value {
    json!({
      "ts": crypto::unix_secs(),
      "version": "v47-rust-shield",
      "shieldEnabled": CFG.shield_enabled,
      "selfTest": true,
      "modules": [
        {"id":"aes","name":"AES-256-GCM seal","on":true,"enforced":false},
        {"id":"snoop","name":"Chặn dò source","on":true,"enforced":CFG.shield_enabled},
        {"id":"net","name":"Anti VPS/Proxy/VPN/Datacenter","on":CFG.block_vm_script||CFG.hard_dc_ban,"enforced":true},
        {"id":"ua","name":"Anti emulator/bot/desktop","on":CFG.block_vm_script,"enforced":true},
        {"id":"autoban","name":"Auto-ban","on":CFG.auto_ban,"enforced":false},
        {"id":"smartban","name":"Smart-ban heuristic","on":CFG.smart_ban,"enforced":false},
        {"id":"harddc","name":"Hard ban IP datacenter","on":CFG.hard_dc_ban,"enforced":false}
      ]
    })
}

fn check_admin_password(user: &str, pass: &str) -> bool {
    if user != CFG.admin_user {
        return false;
    }
    match state::admin_hash() {
        Some(h) => crypto::verify_password(pass, &h),
        None => match &CFG.admin_pass_hash {
            Some(h) => crypto::verify_password(pass, h),
            None => pass == CFG.admin_pass,
        },
    }
}

// ================= DISPATCHER =================
pub async fn dispatch(req: Request) -> R {
    State::ensure_boot().await;
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == http::Method::OPTIONS {
        return json(StatusCode::OK, json!({ "ok": true, "cors": true }));
    }

    let (bytes, headers) = read_body(req).await;
    let ip = config::client_ip(&headers);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    let admin_zone = path.starts_with("/login")
        || path.starts_with("/dashboard")
        || path.starts_with("/devices")
        || path.starts_with("/answers")
        || path.starts_with("/locked")
        || path.starts_with("/admin")
        || path == "/logout";

    // ---- SHIELD middleware (không áp cho trang admin) ----
    if CFG.shield_enabled && !admin_zone {
        if let Some(k) = &CFG.shield_bypass_key {
            if headers.get("x-shield-bypass").and_then(|v| v.to_str().ok()) == Some(k.as_str()) {
                return route(&method, &path, &bytes, &headers, &ip, &ua).await;
            }
        }
        if CFG.shield_bypass_ips.iter().any(|x| x == &ip) {
            return route(&method, &path, &bytes, &headers, &ip, &ua).await;
        }
        if shield::shield_is_snoop(&path) {
            State::add_log("warn", "shield-snoop", Some(json!({ "ip": ip, "path": path })));
            return seal(StatusCode::NOT_FOUND, "source_snoop");
        }
        let prof = shield::ua_profile(&ua);
        let blocked_ua = prof.block.is_some()
            && (prof.block != Some("desktop".to_string()) || CFG.block_vm_script);
        if blocked_ua {
            State::add_log("warn", "shield-ua-block", Some(json!({ "ip": ip, "reason": prof.reason })));
            return seal(StatusCode::FORBIDDEN, prof.reason.unwrap_or_else(|| "blocked".into()).as_str());
        }
        if path.starts_with(&CFG.api_prefix) && !shield::is_loopback_ip(&ip) {
            if CFG.block_vm_script || CFG.hard_dc_ban {
                let g = shield::check_proxy_ip(&ip).await;
                let risk = g.as_ref().map(|g| g.is_vpn || (g.is_dc && !g.is_mobile && !g.carrier.is_empty())).unwrap_or(false);
                if risk && !shield::ua_is_mobile(&ua) {
                    State::add_log("warn", "shield-net-block", Some(json!({ "ip": ip, "org": g.as_ref().map(|x| x.org.clone()).unwrap_or_default() })));
                    return seal(StatusCode::FORBIDDEN, "network_risk");
                }
            }
        }
    }

    route(&method, &path, &bytes, &headers, &ip, &ua).await
}

// ---------- router ----------
async fn route(
    method: &http::Method,
    path: &str,
    bytes: &[u8],
    headers: &HeaderMap,
    ip: &str,
    ua: &str,
) -> R {
    let body = parse_json(bytes);
    let form = parse_form(bytes);
    let origin = origin_of(headers);
    let ap = CFG.api_prefix.clone();
    let admin_zone = path.starts_with("/login")
        || path.starts_with("/dashboard")
        || path.starts_with("/devices")
        || path.starts_with("/answers")
        || path.starts_with("/locked")
        || path.starts_with("/admin")
        || path == "/logout";

    // Legacy POST rewrite (không có prefix)
    let legacy = [
        "/verify", "/attest", "/process", "/fire", "/code", "/heartbeat", "/lock-report", "/lock-status", "/ping", "/ansfile/decode",
    ];
    let p = if method == http::Method::POST && !path.starts_with(&ap) && legacy.contains(&path) {
        format!("{}{}", ap, path)
    } else {
        path.to_string()
    };

    match (method.as_str(), p.as_str()) {
        // ---------- public ----------
        ("GET", "/") => return json(StatusCode::OK, json!({ "ok": true, "ts": crypto::unix_secs() })),
        ("GET", "/shield-status.json") => return json(StatusCode::OK, shield_status()),
        ("GET", "/console-report") | ("POST", "/console-report") => return no_content(),

        ("GET", "/ping") => {
            return json(StatusCode::OK, json!({ "ok": true, "pong": true, "shield": shield_status(), "ts": crypto::unix_secs() }));
        }
        ("GET", _) if p == format!("{}/ping", ap) => {
            return json(StatusCode::OK, json!({ "ok": true, "pong": true, "shield": shield_status(), "ts": crypto::unix_secs() }));
        }

        ("GET", _) if p == format!("{}/bootstrap.js", ap) => return h_bootstrap(&origin, ip, ua).await,
        ("GET", _) if p == format!("{}/kv-payload.js", ap) => return js(StatusCode::OK, &assets::build_kv_payload(&origin)),
        ("GET", _) if p == format!("{}/loader.user.js", ap) => return js(StatusCode::OK, &assets::build_loader(&origin)),

        ("POST", _) if p == format!("{}/olm-check", ap) => return h_olm_check(&body),
        ("POST", _) if p == format!("{}/verify", ap) => return h_verify(&body, ip, ua, &origin).await,
        ("POST", _) if p == format!("{}/attest", ap) => return h_attest(&body, ip, ua).await,
        ("POST", _) if p == format!("{}/process", ap) => return h_process(&body),
        ("POST", _) if p == format!("{}/ansfile/decode", ap) => return h_ansfile_decode(&body),
        ("POST", _) if p == format!("{}/fire", ap) => return h_fire(&body),
        ("POST", _) if p == format!("{}/answers/lookup", ap) => return h_lookup(&body),
        ("POST", _) if p == format!("{}/code", ap) => {
            return json(StatusCode::OK, json!({ "ok": false, "reason": "codes_disabled", "ts": crypto::unix_secs() }));
        }
        ("POST", _) if p == format!("{}/heartbeat", ap) => return h_heartbeat(&body),
        ("POST", _) if p == format!("{}/lock-report", ap) => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("?");
            State::lock_script(hwid, json!({ "reason": body.get("reason").and_then(|v| v.as_str()).unwrap_or("lock-report"), "at": crypto::unix_secs() }));
            return no_content();
        }
        ("POST", _) if p == format!("{}/lock-status", ap) => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
            let locked = State::locked_scripts().iter().any(|r| r.get("hwid").and_then(|v| v.as_str()) == Some(hwid));
            return json(StatusCode::OK, json!({ "locked": locked }));
        }

        // ---------- admin ----------
        ("GET", "/login/admin") => {
            if admin_session(headers).is_some() {
                return redirect("/dashboard");
            }
            return html(StatusCode::OK, admin_pages::login_html(""));
        }
        ("POST", "/login/login") => return h_login(&form, ip),
        ("GET", "/logout") => {
            let mut b = redirect("/login/admin");
            if let Some(h) = b.headers_mut().get_mut(SET_COOKIE) {
                *h = http::HeaderValue::from_static("tl_admin_sess=; Path=/; Max-Age=0");
            } else {
                b.headers_mut().insert(SET_COOKIE, http::HeaderValue::from_static("tl_admin_sess=; Path=/; Max-Age=0"));
            }
            return b;
        }
        ("GET", "/dashboard") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return h_dashboard();
        }
        ("GET", "/devices") | ("GET", "/api/devices") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            if p == "/api/devices" { return json(StatusCode::OK, json!({ "devices": State::devices() })); }
            let rows: String = State::devices().iter().map(admin_pages::device_row).collect();
            return html(StatusCode::OK, admin_pages::devices_html(&rows));
        }
        ("GET", "/answers") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return h_answers_page("");
        }
        ("GET", "/answers.json") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return json(StatusCode::OK, json!({ "items": bank::list() }));
        }
        ("GET", "/answers/export.json") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return json(StatusCode::OK, bank::export_json());
        }
        ("GET", "/answers/export.txt") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return base(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from(bank::export_text().into_bytes()))
                .unwrap_or_else(|_| Response::new(Body::from(Vec::new())));
        }
        ("POST", "/answers/delete") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let key = form.get("key").cloned().unwrap_or_default();
            let ok = bank::delete_key(&key);
            return redirect(&format!("/answers?msg={}", if ok { "deleted" } else { "missing" }));
        }
        ("POST", "/answers/exercise-delete") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            bank::delete(form.get("olm_user").unwrap_or(&String::new()), form.get("exercise_id").unwrap_or(&String::new()));
            return redirect("/answers?msg=deleted");
        }
        ("POST", "/answers/clear-all") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            bank::clear();
            return redirect("/answers?msg=cleared");
        }
        ("GET", "/locked") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            let rows: String = State::locked_scripts().iter().map(|r| format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><form class='inline' method='post' action='/admin/api/locked/unlock'><input type='hidden' name='hwid' value='{}'><button class='warn' type='submit'>Mở khoá</button></form></td></tr>",
                r.get("hwid").and_then(|v|v.as_str()).unwrap_or(""),
                r.get("reason").and_then(|v|v.as_str()).unwrap_or(""),
                r.get("at").and_then(|v|v.as_u64()).unwrap_or(0),
                r.get("hwid").and_then(|v|v.as_str()).unwrap_or("")
            )).collect();
            return html(StatusCode::OK, admin_pages::locked_html(&rows));
        }
        ("GET", "/admin/api/locked") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            return json(StatusCode::OK, json!({ "items": State::locked_scripts() }));
        }
        ("POST", "/admin/api/locked/unlock") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let hwid = form.get("hwid").cloned().unwrap_or_default();
            let ok = State::unlock_script(&hwid);
            return json(StatusCode::OK, json!({ "ok": ok, "hwid": hwid }));
        }
        ("POST", "/admin/change-password") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let pw = form.get("password").cloned().unwrap_or_default();
            if pw.len() < 6 { return json(StatusCode::BAD_REQUEST, json!({"ok":false,"reason":"weak"})); }
            state::set_admin_hash(crypto::hash_password(&pw));
            return redirect("/dashboard?msg=password_changed");
        }
        ("POST", "/admin/toggle") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let key = form.get("key").cloned().unwrap_or_default();
            let value = form.get("value").map(|v| v == "true").unwrap_or(false);
            State::toggle(&key, value);
            return redirect("/dashboard");
        }
        ("POST", "/admin/unban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let ip = form.get("ip").cloned().unwrap_or_default();
            let ok = State::unban_ip(&ip);
            return json(StatusCode::OK, json!({ "ok": ok, "ip": ip }));
        }
        ("POST", "/admin/ban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let ip = form.get("ip").cloned().unwrap_or_default();
            let reason = form.get("reason").cloned().unwrap_or_else(|| "manual".into());
            State::ban_ip(&ip, BanKind::Ip, &reason, "", "", None, true);
            let _ = State::persist().await;
            return json(StatusCode::OK, json!({ "ok": true, "ip": ip }));
        }
        ("POST", "/admin/ban-device") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let hwid = form.get("hwid").cloned().unwrap_or_default();
            let reason = form.get("reason").cloned().unwrap_or_else(|| "manual".into());
            State::lock_script(&hwid, json!({ "reason": reason, "at": crypto::unix_secs(), "manual": true }));
            return json(StatusCode::OK, json!({ "ok": true, "hwid": hwid }));
        }
        ("POST", "/admin/announce-save") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let text = form.get("text").cloned().unwrap_or_default();
            if text.trim().is_empty() { State::set_announce(None); } else {
                State::set_announce(Some(json!({ "text": text, "at": crypto::unix_secs() })));
            }
            return redirect("/dashboard");
        }
        ("POST", "/admin/announce-clear") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            State::set_announce(None);
            return redirect("/dashboard");
        }
        ("POST", "/admin/olm-ban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let user = form.get("user").cloned().unwrap_or_default();
            let reason = form.get("reason").cloned().unwrap_or_else(|| "manual".into());
            let permanent = form.get("permanent").map(|v| v == "true").unwrap_or(false);
            State::olm_ban(&user, &reason, permanent);
            return json(StatusCode::OK, json!({ "ok": true, "user": user }));
        }
        ("POST", "/admin/olm-unban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let user = form.get("user").cloned().unwrap_or_default();
            let ok = State::olm_unban(&user);
            return json(StatusCode::OK, json!({ "ok": ok, "user": user }));
        }
        ("GET", "/admin/olm-bans.json") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            return json(StatusCode::OK, json!({ "items": State::olm_bans() }));
        }
        ("POST", "/admin/set-secret") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let secret = form.get("secret").cloned().unwrap_or_default();
            if secret.len() >= 16 { config::set_secret(&secret); }
            return redirect("/dashboard?msg=secret_updated");
        }
        ("GET", "/admin/logs.json") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            return json(StatusCode::OK, json!({ "logs": State::logs() }));
        }

        _ => {}
    }

    if admin_zone {
        return html(StatusCode::NOT_FOUND, admin_pages::simple_page("404", "<div class='card'><h2>404 — trang không tồn tại</h2><a href='/dashboard'>Về dashboard</a></div>"));
    }
    seal(StatusCode::NOT_FOUND, "not_found")
}

// ---------- public handlers ----------
async fn h_bootstrap(origin: &str, ip: &str, ua: &str) -> R {
    if State::is_ip_banned(ip).is_some() {
        return json(StatusCode::FORBIDDEN, json!({ "revoked": true, "banned": true, "reason": "ip_banned" }));
    }
    if State::toggles().get("maintenance").and_then(|v| v.as_bool()).unwrap_or(false) {
        return js(StatusCode::SERVICE_UNAVAILABLE, assets::MAINTENANCE_SRC);
    }
    let prof = shield::ua_profile(ua);
    if prof.block.is_some() {
        return seal(StatusCode::FORBIDDEN, prof.reason.unwrap_or_default().as_str());
    }
    let body = assets::render_connector(origin);
    let payload = crypto::bootstrap_encrypt(body.as_bytes(), &CFG.bootstrap_public_key)
        .unwrap_or(json!({ "iv": "", "data": "" }));
    json(StatusCode::OK, json!({ "ok": true, "payload": payload, "v": "bootstrap-v8", "revoked": false, "ts": crypto::unix_secs() }))
}

fn h_olm_check(body: &Value) -> R {
    let user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
    if let Some(rec) = State::olm_is_banned(user) {
        return json(StatusCode::OK, json!({
            "banned": true,
            "permanent": rec.get("permanent").unwrap_or(&json!(false)),
            "reason": rec.get("reason").unwrap_or(&json!("")),
            "message": format!("Tài khoản OLM đã bị cấm{}", if rec.get("permanent").and_then(|v| v.as_bool()).unwrap_or(false) { " vĩnh viễn" } else { "" })
        }));
    }
    json(StatusCode::OK, json!({ "banned": false }))
}

async fn h_verify(body: &Value, ip: &str, ua: &str, _origin: &str) -> R {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if State::is_ip_banned(ip).is_some() {
        return json(StatusCode::FORBIDDEN, json!({ "revoked": true, "reason": "ip_banned" }));
    }
    if State::is_key_banned(&key, &hwid) {
        return json(StatusCode::UNAUTHORIZED, json!({ "valid": false, "revoked": true, "reason": "key_banned" }));
    }
    let local_banned = State::is_key_banned(&key, &hwid);
    let kv = kv::kv_verify_key(&key, &hwid, local_banned).await;
    if kv.get("valid").and_then(|v| v.as_bool()) == Some(false) {
        return json(StatusCode::UNAUTHORIZED, kv);
    }
    let device = device::validate_device(body, ip, ua).unwrap_or(json!({ "hwid": hwid }));
    let exp = crypto::unix_secs() + CFG.session_ttl_secs;
    let sess = json!({
        "k": key, "h": hwid, "ip": ip, "fp": body.get("fp"), "dev": device,
        "exp": exp, "seq": 1, "ua": ua, "fireReady": false, "admin": false,
        "u": body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("")
    });
    let token = crypto::sign_session(&sess, &config::secret()).unwrap_or_default();
    State::put_session(&token, sess.clone());
    let module = assets::build_module_payload(&token, &key, &hwid).unwrap_or(json!({}));
    kv::kv_report_device(json!({ "key": key, "hwid": hwid, "ip": ip, "ua": ua, "route": "verify" })).await;
    json(StatusCode::OK, json!({
        "ok": true, "token": token, "payload": module, "device": device,
        "shield": shield_status(), "ts": crypto::unix_secs()
    }))
}

async fn h_attest(body: &Value, ip: &str, ua: &str) -> R {
    let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    let Some(sess) = State::get_session(token) else {
        return json(StatusCode::UNAUTHORIZED, json!({ "ok": false, "reason": "session_expired" }));
    };
    let hwid = sess.get("h").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let key = sess.get("k").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let env = body.get("env").cloned().unwrap_or(json!({}));
    if device::judge_dumper(&env, body) && CFG.dumper_guard {
        State::ban_key(&key, Some(&hwid), "dumper_guard");
        return json(StatusCode::FORBIDDEN, json!({ "ok": false, "revoked": true, "reason": "dumper" }));
    }
    let _ = device::validate_device(body, ip, ua);
    let connector = assets::build_connector_payload(token).unwrap_or(json!({}));
    let module = assets::build_module_payload(token, &key, &hwid).unwrap_or(json!({}));
    json(StatusCode::OK, json!({
        "ok": true, "payload": connector, "module": module,
        "env": env, "announce": State::announce(), "ts": crypto::unix_secs()
    }))
}

fn h_process(body: &Value) -> R {
    let user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
    let ex = body.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("");
    let answers = body.get("answers").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    bank::upsert(user, ex, answers.clone(), body.clone());
    json(StatusCode::OK, json!({ "ok": true, "saved": answers.len(), "ts": crypto::unix_secs() }))
}

fn h_ansfile_decode(body: &Value) -> R {
    let raw = body.get("raw").and_then(|v| v.as_str()).unwrap_or("");
    let items = match fire::ansfile_decode(raw) {
        Ok(v) => v,
        Err(e) => return json(StatusCode::BAD_REQUEST, json!({ "ok": false, "reason": e })),
    };
    let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
    let extra = if html.is_empty() { vec![] } else { fire::extract_answers(html) };
    json(StatusCode::OK, json!({ "ok": true, "items": items, "extracted": extra }))
}

fn h_fire(body: &Value) -> R {
    let questions = body.get("questions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("practice");
    let target = body.get("target").and_then(|v| v.as_f64()).unwrap_or(10.0);
    let seconds = body.get("time").and_then(|v| v.as_u64()).unwrap_or(120);
    let meta = body.get("meta").cloned().unwrap_or(json!({}));
    let form = fire::build_fire_payload(&questions, mode, target, seconds, &meta);
    json(StatusCode::OK, json!({ "ok": true, "form": form, "count": questions.len(), "ts": crypto::unix_secs() }))
}

fn h_lookup(body: &Value) -> R {
    let user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
    let ex = body.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("");
    match bank::lookup(user, ex) {
        Some(entry) => json(StatusCode::OK, json!({ "found": true, "entry": entry })),
        None => json(StatusCode::OK, json!({ "found": false })),
    }
}

fn h_heartbeat(body: &Value) -> R {
    let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    let payload = if State::get_session(token).is_some() {
        assets::build_connector_payload(token).unwrap_or(json!({}))
    } else {
        json!({})
    };
    json(StatusCode::OK, json!({ "ok": true, "payload": payload, "announce": State::announce(), "ts": crypto::unix_secs() }))
}

// ---------- admin handlers ----------
fn h_login(form: &HashMap<String, String>, ip: &str) -> R {
    if shield::admin_throttle(ip, 600, 8) {
        return html(StatusCode::TOO_MANY_REQUESTS, admin_pages::login_html("Quá nhiều lần thử, thử lại sau 10 phút."));
    }
    let user = form.get("username").map(|s| s.as_str()).unwrap_or("");
    let pass = form.get("password").map(|s| s.as_str()).unwrap_or("");
    if !check_admin_password(user, pass) {
        State::add_log("warn", "admin-login-fail", Some(json!({ "ip": ip })));
        return html(StatusCode::UNAUTHORIZED, admin_pages::login_html("Sai tên đăng nhập hoặc mật khẩu."));
    }
    let token = hex::encode(rand::random::<[u8; 16]>());
    State::put_admin_session(&token, json!({ "user": user, "exp": crypto::unix_secs() + 3600, "ip": ip }));
    let mut b = redirect("/dashboard");
    if let Ok(v) = HeaderValue::from_str(&format!("tl_admin_sess={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600", token)) {
        b.headers_mut().insert(SET_COOKIE, v);
    }
    b
}

fn h_dashboard() -> R {
    let s = State::lock_raw();
    let stats = DashStats {
        bans: s.bans.len() + s.perma_bans.len(),
        keys: s.banned_keys.len() + s.banned_key_hwids.len(),
        devices: s.devices.len(),
        bank: s.bank.len(),
        locked: s.locked_scripts.len(),
        logs: s.logs.len(),
        toggles: s.toggles.clone(),
    };
    drop(s);
    html(StatusCode::OK, admin_pages::dashboard_html(stats))
}

fn h_answers_page(msg: &str) -> R {
    let mut rows = String::new();
    for item in bank::list() {
        let key = item.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let user = item.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
        let ex = item.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("");
        let n = item.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>
            <td><form class='inline' method='post' action='/answers/delete'><input type='hidden' name='key' value='{}'><button class='danger' type='submit'>Xoá</button></form></td></tr>",
            key, user, ex, n, item.get("updatedAt").and_then(|v| v.as_u64()).unwrap_or(0), key
        ));
    }
    html(StatusCode::OK, admin_pages::answers_html(&rows, msg))
}
