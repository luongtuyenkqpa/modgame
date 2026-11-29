//! Trang admin (port các trang HTML trong server.js 4861-5760). Giao diện gọn, đủ chức năng.
use serde_json::Value;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

const CSS: &str = r#"
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0b1020;color:#e5e7eb;font:14px/1.5 system-ui,Segoe UI,Roboto,Arial,sans-serif}
a{color:#60a5fa;text-decoration:none}
header{display:flex;align-items:center;gap:14px;padding:14px 22px;background:#111834;border-bottom:1px solid #1f2a4a}
header b{font-size:16px}
nav a{margin-right:16px;color:#cbd5e1}
main{padding:22px;max-width:1100px;margin:0 auto}
.card{background:#121a33;border:1px solid #22305a;border-radius:12px;padding:16px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.stat{background:#0f1730;border:1px solid #1f2a4a;border-radius:10px;padding:14px}
.stat .n{font-size:26px;font-weight:800;color:#93c5fd}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:8px 10px;border-bottom:1px solid #1f2a4a;text-align:left;vertical-align:top}
th{color:#94a3b8;font-weight:600}
button,input,select{font:inherit}
button, .btn{display:inline-block;background:#2563eb;color:#fff;border:0;border-radius:8px;padding:8px 14px;cursor:pointer}
button.danger{background:#b91c1c} button.warn{background:#b45309} button.ghost{background:#1f2a4a}
input[type=text],input[type=password]{background:#0b1226;color:#e5e7eb;border:1px solid #2a3a6a;border-radius:8px;padding:8px 10px;width:100%}
form.inline{display:inline}
.msg{padding:10px 14px;border-radius:8px;margin:10px 0}
.msg.err{background:#3b1114;color:#fca5a5;border:1px solid #7f1d1d}
.msg.ok{background:#0f2e1c;color:#86efac;border:1px solid #14532d}
.badge{padding:2px 8px;border-radius:999px;font-size:12px}
.badge.on{background:#14532d;color:#86efac}.badge.off{background:#3f1d1d;color:#fca5a5}
"#;

fn shell(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · GOD MODE Admin</title><style>{css}</style></head><body>
<header><b>🛡 GOD MODE Control Panel</b><nav>
<a href="/dashboard">Tổng quan</a><a href="/devices">Thiết bị</a><a href="/answers">Ngân hàng đáp án</a>
<a href="/locked">Khoá script</a><a href="/admin/logs.json">Logs</a><a href="/logout">Đăng xuất</a>
</nav></header><main>{body}</main></body></html>"#,
        title = esc(title), css = CSS
    )
}

pub fn login_html(msg: &str) -> String {
    let msg_html = if msg.is_empty() {
        String::new()
    } else {
        format!("<div class='msg err'>{}</div>", esc(msg))
    };
    shell(
        "Đăng nhập",
        &format!(
            r#"<div class="card" style="max-width:380px;margin:60px auto">
<h2>Đăng nhập quản trị</h2>{msg_html}
<form method="post" action="/login/login">
<p>Tên đăng nhập<br><input type="text" name="username" autofocus></p>
<p>Mật khẩu<br><input type="password" name="password"></p>
<button type="submit">Đăng nhập</button>
</form></div>"#,
            msg_html = msg_html
        ),
    )
}

pub struct DashStats {
    pub bans: usize,
    pub keys: usize,
    pub devices: usize,
    pub bank: usize,
    pub locked: usize,
    pub logs: usize,
    pub toggles: Value,
}

fn toggle_row(key: &str, label: &str, on: bool) -> String {
    let badge = if on { "<span class='badge on'>ON</span>" } else { "<span class='badge off'>OFF</span>" };
    format!(
        "<tr><td>{}</td><td>{}</td><td><form class='inline' method='post' action='/admin/toggle'>
<input type='hidden' name='key' value='{}'><input type='hidden' name='value' value='{}'>
<button class='{}' type='submit'>{}</button></form></td></tr>",
        esc(label), badge, key, if on { "false" } else { "true" }, if on { "ghost" } else { "" }, if on { "Tắt" } else { "Bật" }
    )
}

pub fn dashboard_html(s: DashStats) -> String {
    let t = &s.toggles;
    let g = |k| t.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let body = format!(
        r#"<div class="grid">
<div class="stat"><div class="n">{bans}</div>IP / thiết bị bị khoá</div>
<div class="stat"><div class="n">{keys}</div>Key bị khoá</div>
<div class="stat"><div class="n">{devices}</div>Thiết bị đang biết</div>
<div class="stat"><div class="n">{bank}</div>Bài trong ngân hàng</div>
<div class="stat"><div class="n">{locked}</div>Script bị treo</div>
<div class="stat"><div class="n">{logs}</div>Dòng log</div>
</div>
<div class="card"><h3>Công cụ khoá / mở khoá</h3>
<p>Ban thủ công theo IP:
<form class="inline" method="post" action="/admin/ban"><input style="width:220px" name="ip" placeholder="IP" required>
<input style="width:260px" name="reason" placeholder="lý do"><button class="warn" type="submit">Ban IP</button></form></p>
<p>Unban 1 IP: <form class="inline" method="post" action="/admin/unban"><input style="width:220px" name="ip" placeholder="IP" required><button class="ghost" type="submit">Unban</button></form></p>
</div>
<div class="card"><h3>Bật / tắt modules</h3><table>
<tr><th>Module</th><th>Trạng thái</th><th>Thao tác</th></tr>
{toggle1}{toggle2}{toggle3}{toggle4}{toggle5}
</table></div>
<div class="card"><h3>Thông báo (announce)</h3>
<form method="post" action="/admin/announce-save">
<textarea name="text" style="width:100%;min-height:70px;background:#0b1226;color:#eee;border:1px solid #2a3a6a;border-radius:8px;padding:8px">{announce}</textarea>
<p><button type="submit">Lưu thông báo</button> <button class="ghost" formaction="/admin/announce-clear" type="submit">Xoá thông báo</button></p></form></div>
<div class="card"><h3>Bảo mật</h3>
<p>Đổi SECRET: <form class="inline" method="post" action="/admin/set-secret"><input style="width:340px" name="secret" placeholder="64 hex"><button class="warn" type="submit">Áp dụng</button></form></p>
<p>Đổi mật khẩu admin: <form class="inline" method="post" action="/admin/change-password"><input style="width:240px" type="password" name="password" placeholder="mật khẩu mới"><button type="submit">Đổi</button></form></p>
</div>"#,
        bans = s.bans, keys = s.keys, devices = s.devices, bank = s.bank, locked = s.locked, logs = s.logs,
        toggle1 = toggle_row("shield", "Shield tổng (chặn dò/bot/proxy)", g("shield")),
        toggle2 = toggle_row("scriptLock", "Khoá script toàn cục", g("scriptLock")),
        toggle3 = toggle_row("bankSync", "Đồng bộ ngân hàng đáp án", g("bankSync")),
        toggle4 = toggle_row("announce", "Bật thông báo", g("announce")),
        toggle5 = toggle_row("maintenance", "Chế độ bảo trì", g("maintenance")),
        announce = "",
    );
    shell("Tổng quan", &body)
}

pub fn devices_html(rows: &str) -> String {
    shell(
        "Thiết bị",
        &format!("<div class='card'><h2>Thiết bị đã thấy</h2><table><tr><th>HWID</th><th>Tên</th><th>OS / Máy</th><th>IP</th><th>OLM</th><th>Lần cuối</th></tr>{}</table></div>", rows),
    )
}

pub fn answers_html(rows: &str, msg: &str) -> String {
    let msg_html = if msg.is_empty() { String::new() } else { format!("<div class='msg ok'>{}</div>", esc(msg)) };
    shell(
        "Ngân hàng đáp án",
        &format!(
            r#"<div class="card"><h2>Ngân hàng đáp án</h2>{msg}
<p><a class="btn" href="/answers/export.json">Export JSON</a> <a class="btn" href="/answers/export.txt">Export TXT</a>
<form class="inline" method="post" action="/answers/clear-all" onsubmit="return confirm('Xoá toàn bộ ngân hàng?')"><button class="danger" type="submit">Xoá tất cả</button></form></p>
<table><tr><th>Key</th><th>User</th><th>Bài</th><th>Số đáp án</th><th>Cập nhật</th><th></th></tr>{rows}</table></div>"#,
            rows = rows, msg = msg_html
        ),
    )
}

pub fn locked_html(rows: &str) -> String {
    shell(
        "Khoá script",
        &format!("<div class='card'><h2>Thiết bị đang bị treo script</h2><table><tr><th>HWID</th><th>Lý do</th><th>Thời điểm</th><th></th></tr>{}</table></div>", rows),
    )
}

pub fn simple_page(title: &str, body: &str) -> String {
    shell(title, body)
}

pub fn device_row(d: &Value) -> String {
    let g = |k: &str| d.get(k).and_then(|v| v.as_str()).unwrap_or("");
    format!(
        "<tr><td>{}</td><td>{}</td><td>{} / {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        esc(g("hwid")), esc(g("name")), esc(g("os")), esc(g("model")), esc(g("ip")), esc(g("olm_user")),
        d.get("lastSeen").and_then(|v| v.as_u64()).map(|t| t.to_string()).unwrap_or_default()
    )
}
