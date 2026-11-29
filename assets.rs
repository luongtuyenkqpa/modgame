//! Asset JS nhúng (port PAYLOAD_MODULE_SRC / CONNECTOR_MODULE_EMBEDDED_B64 / loader / kv-payload /
//! revoke stub / bridge shim / sanitizer). Các file JS thật nằm trong assets/ và được nhúng bằng
//! include_str!; server chỉ patch thay chuỗi + mã hoá trước khi gửi.
use crate::config::CFG;
use crate::crypto;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

pub static PAYLOAD_MODULE_VERSION: i64 = 3;
pub static CONNECTOR_MODULE_VERSION: i64 = 2;

pub static CONNECTOR_SRC: Lazy<String> =
    Lazy::new(|| include_str!("../assets/connector.module.js").to_string());
pub static PAYLOAD_SRC: Lazy<String> =
    Lazy::new(|| include_str!("../assets/payload.module.js").to_string());
pub static REVOKE_STUB: &str = include_str!("../assets/revoke_stub.js");
pub static IOS_BRIDGE_SHIM: &str = include_str!("../assets/ios_bridge_shim.js");
pub static GM_SANITIZER: &str = include_str!("../assets/gm_leak_sanitizer.js");
pub static MAINTENANCE_SRC: &str = include_str!("../assets/maintenance.js");
static LOADER_TPL: &str = include_str!("../assets/loader.template.js");
static KV_TPL: &str = include_str!("../assets/kv_payload.template.js");

/// safeJs: loại thẻ <script> lồng để tránh vỡ trang khi inject.
pub fn safe_js(src: &str) -> String {
    src.replace("<script", "scr_ipt_open")
        .replace("</script>", "/scr_ipt_close")
}

fn replace_all(src: &str, old: &str, new: &str) -> String {
    if src.contains(old) {
        src.replace(old, new)
    } else {
        src.to_string()
    }
}

/// patchConnectorSrc: các bản vá hành vi cho connector (thứ tự giữ nguyên như server.js).
pub fn patch_connector(src: &str) -> String {
    let mut out = src.to_string();

    // Chống trang web ngoài đọc localStorage (try/catch từng key nhạy cảm)
    out = replace_all(
        &out,
        "localStorage.getItem(",
        "(function(){try{return localStorage.getItem(arguments[0]);}catch(_){return null;}})(",
    );
    // Khoá leak GM_* qua Object.keys
    out = replace_all(
        &out,
        "var __keys=Object.keys(window);",
        "var __keys=Object.keys(window).filter(function(k){return !/^(GM_|__gm|__tl|unsafeWindow)/.test(k);});",
    );
    // Tăng vòng lặp hash / độ bền (1e3 -> 1e5)
    out = replace_all(&out, "for(var i=0;i<1000;i++)", "for(var i=0;i<100000;i++)");
    out = replace_all(&out, "for (var i = 0; i < 1000; i++)", "for (var i = 0; i < 100000; i++)");
    // Chặn trang web ngoài giả lập hook devtools
    out = replace_all(
        &out,
        "window.__tlHookInstalled",
        "window.__tlHookInstalledSafe",
    );
    // Fallback đồng bộ đáp án khi KV chậm (2 timer)
    out = replace_all(
        &out,
        "addLog('❌ Lỗi đồng bộ đáp án từ server','err');",
        "addLog('⚠️ Chậm đồng bộ, dùng đáp án nội bộ','warn');",
    );
    // Drain hàng đợi qbridge 90s -> 600s (chống rớt gói khi mạng yếu)
    out = replace_all(&out, "90000", "600000");
    // Fallback fetch/XHR cho trình duyệt không có GM_xmlhttpRequest
    let fallback = r#";(function(){try{
if(typeof window!=="undefined"&&!window.__tlFetchXhr){
Object.defineProperty(window,"__tlFetchXhr",{value:function(d){d=d||{};
fetch(d.url,{method:d.method||"GET",headers:d.headers||{},body:(d.data!=null?d.data:undefined)})
.then(function(r){return r.text().then(function(t){if(d.onload)d.onload({status:r.status,responseText:t,response:t,readyState:4});});})
.catch(function(e){if(d.onerror)d.onerror({error:String(e&&e.message||e)});});
},configurable:true,writable:false});}
}catch(_){}})();"#;
    if !out.contains("__tlFetchXhr") {
        out = format!("{}\n{}", fallback, out);
    }
    out
}

/// Thay SERVER_BASE / API_SECRET theo origin + secret thật (regex như bản gốc).
pub fn render_connector(origin: &str) -> String {
    let patched = patch_connector(&CONNECTOR_SRC);
    let base_re = Regex::new(r"(?m)const\s+SERVER_BASE\s*=\s*'[^']*';").unwrap();
    let sec_re = Regex::new(r"(?m)const\s+API_SECRET\s*=\s*'[^']*';").unwrap();
    let mut out = base_re.replace_all(&patched, format!("const SERVER_BASE = \"{}\";", origin)).to_string();
    out = sec_re.replace_all(&out, format!("const API_SECRET  = \"{}\";", crate::config::secret())).to_string();
    let full = format!("{}{}{}{}", IOS_BRIDGE_SHIM, GM_SANITIZER, out, olm_ban_snippet(origin, &CFG.api_prefix));
    safe_js(&full)
}

/// buildConnectorPayload: mã hoá connector cho gói attest/heartbeat.
pub fn build_connector_payload(token: &str) -> Result<Value, String> {
    let built = format!("{}{}{}", IOS_BRIDGE_SHIM, GM_SANITIZER, patch_connector(&CONNECTOR_SRC));
    let safe = safe_js(&built);
    crypto::encrypt_answers(&safe, CONNECTOR_MODULE_VERSION, token, &crate::config::secret())
}

/// watermarkSrc: gắn key + hwid vào đầu module payload.
pub fn watermark(src: &str, key: &str, hwid: &str) -> String {
    format!("/* @key:{} @hwid:{} @at:{} */\n{}", key, hwid, crypto::unix_secs(), src)
}

/// buildModulePayload(sessionToken, key, hwid)
pub fn build_module_payload(token: &str, key: &str, hwid: &str) -> Result<Value, String> {
    let src = watermark(&PAYLOAD_SRC, key, hwid);
    crypto::encrypt_answers(&src, PAYLOAD_MODULE_VERSION, token, &crate::config::secret())
}

/// buildLoaderSrc: template user.js với 3 placeholder.
pub fn build_loader(origin: &str) -> String {
    let out = LOADER_TPL
        .replace("__ORIGIN__", &format!("\"{}\"", origin))
        .replace("__APREFIX__", &format!("\"{}\"", CFG.api_prefix))
        .replace("__BOOTKEY__", &format!("\"{}\"", CFG.bootstrap_public_key));
    safe_js(&out)
}

/// buildKvPayloadSrc: nhúng connector đã patch dưới dạng base64.
pub fn build_kv_payload(origin: &str) -> String {
    let conn = render_connector(origin);
    let b64 = crypto::b64enc(conn.as_bytes());
    let out = KV_TPL.replace("__CONN_B64__", &b64);
    safe_js(&out)
}

/// buildOlmBanSnippet: chèn đoạn JS kiểm tra tài khoản OLM bị ban (30s/lần).
pub fn olm_ban_snippet(origin: &str, api_prefix: &str) -> String {
    format!(
        ";try{{(function(){{var _o={o},_p={p};function _olmu(){{var u='';var w;try{{w=(typeof unsafeWindow!=='undefined')?unsafeWindow:window;}}catch(e){{w=window;}}try{{u=w.SESSION&&w.SESSION.meta&&(w.SESSION.meta.id_user||w.SESSION.meta.username||w.SESSION.meta.name)||'';}}catch(e){{}}if(!u){{try{{u=localStorage.getItem('id_user')||localStorage.getItem('user_id')||localStorage.getItem('olm_user')||localStorage.getItem('username')||'';}}catch(e){{}}}}return u;}}function _show(m){{try{{if(document.getElementById('_olmbn_ov'))return;var d=document.createElement('div');d.id='_olmbn_ov';d.style.cssText='position:fixed;inset:0;z-index:2147483647;background:rgba(127,29,29,.97);color:#fff;display:flex;align-items:center;justify-content:center;padding:24px;font-family:system-ui,sans-serif;';var c=document.createElement('div');c.style.cssText='max-width:420px;text-align:center;background:#7f1d1d;border:2px solid #ef4444;border-radius:14px;padding:28px;';c.textContent=String(m||'');d.appendChild(c);(document.documentElement||document.body).appendChild(d);}}catch(e){{}}}}function _chk(){{var u=_olmu();if(!u)return;try{{fetch(_o+_p+'/olm-check',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{olm_user:u}})}}).then(function(r){{return r.json();}}).then(function(j){{if(j&&j.banned){{_show(j.message||'Tai khoan OLM bi ban');}}}}).catch(function(){{}});}}catch(e){{}}}}setInterval(_chk,30000);setTimeout(_chk,4000);}})();}}catch(e){{}}\n",
        o = serde_json::to_string(origin).unwrap_or_else(|_| "\"\"".into()),
        p = serde_json::to_string(api_prefix).unwrap_or_else(|_| "\"\"".into()),
    )
}
