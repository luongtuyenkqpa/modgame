# GOD MODE — Rust backend (port toàn bộ `server.js` + `index.js`)

Bản port **Rust** của backend Node.js: bảo mật shield, khoá/mở khoá thiết bị & key, ngân hàng đáp án,
payload connector/payload module, KV persistence, admin panel. Chạy trên **Vercel Rust runtime (native, public beta)**
chỉ cần push GitHub — không cần Node.

## 1. Cấu trúc thư mục

```
godmode-rust/
├── Cargo.toml                 # package + [[bin]] name="index" path="api/index.rs"
├── vercel.json                # rewrite tất cả request về function Rust; security headers
├── api/
│   └── index.rs               # entrypoint Vercel: service_fn(handler) -> run(...)
├── src/
│   ├── lib.rs                 # khai báo module
│   ├── config.rs              # env, secret runtime, API prefix động (HMAC)
│   ├── crypto.rs              # AES-256-GCM seal v2/v3, bootstrap, encryptAnswers,
│   │                          # session HMAC, request sign, scrypt password
│   ├── shield.rs              # UA bot/emu/desktop, anti proxy/VPN/datacenter, snoop, throttle
│   ├── state.rs               # bans, perma, bannedKeys, devices, bank, lockedScripts, olmBans,
│   │                          # logs, announce, sessions, toggle
│   ├── kv.rs                  # Upstash REST KV: load/save state/logs, report device, verify key
│   ├── assets.rs              # connector/payload/loader/kv-payload/revoke/bridge; patch + mã hoá
│   ├── bank.rs                # ngân hàng đáp án (upsert/lookup/export/clear)
│   ├── device.rs              # validateDevice, judge dumper, key fail throttle
│   ├── fire.rs                # findCorrectInfo, buildParams, wrongAns, buildFirePayload,
│   │                          # extractAnswers (regex), ansfile decode
│   ├── routes.rs               # toàn bộ route public + admin, middleware shield
│   └── admin_pages.rs         # login, dashboard, devices, answers, locked
├── assets/                    # JS thật trích từ bản Node (nén bằng include_str! lúc build)
│   ├── connector.module.js    # connector userscript (đã patch + mã hoá khi gửi)
│   ├── payload.module.js      # payload module v3
│   ├── loader.template.js      # loader.user.js (3 placeholder)
│   ├── kv_payload.template.js  # kv-payload.js (placeholder connB64)
│   ├── ios_bridge_shim.js / gm_leak_sanitizer.js / revoke_stub.js / maintenance.js
└── tools/extract_assets.py     # script trích asset từ server.js gốc (chỉ dùng khi bảo trì)
```

## 2. Deploy lên Vercel bằng GitHub

1. Khởi tạo repo và push toàn bộ thư mục này:
   ```bash
   git init && git add . && git commit -m "Rust port v1"
   git remote add origin <repo-cua-ban.git>
   git push -u origin main
   ```
2. Vercel → **Add New Project** → import repo. Vercel tự phát hiện `Cargo.toml` (Rust runtime), không cần build command.
3. Vào **Settings → Environment Variables**, khai báo bảng dưới đây → **Redeploy**.
4. Xong. Function nằm ở `api/index.rs`; `vercel.json` rewrite mọi path về function này.

> `[[bin]]` trong `Cargo.toml` bắt buộc: `name = "index"`, `path = "api/index.rs"`.

## 3. Biến môi trường (Environment Variables)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `GODMODE_SECRET` | (có giá trị mẫu) | **Bắt buộc đổi production**, chuỗi 64 hex; dùng ký session/request và tính API prefix ẩn |
| `BOOTSTRAP_KEY` | (mẫu) | Public key AES bootstrap cho `bootstrap.js` |
| `SHIELD_SECRET` | (mẫu) | Passphrase scrypt cho gói seal chặn (AES-256-GCM) |
| `SHIELD_ENABLED` | `true` | Bật/tắt toàn bộ shield (debug để `false`) |
| `BLOCK_VM_SCRIPT` | `true` | Chặn UA emulator/bot/desktop |
| `HARD_DC_BAN` | `false` | Chặn cứng IP datacenter gọi API |
| `AUTO_BAN` | `true` | Tự ban IP nguy cơ (chỉ proxy/VPN/datacenter/máy ảo) |
| `SMART_BAN` | `true` | Ban theo heuristic rủi ro mạng |
| `REQ_SIGN` | `true` | Kiểm chữ ký HMAC request (đã có tầng hạ tầng, bật/tắt theo env gốc) |
| `DUMPER_GUARD` | `false` | Ban key khi phát hiện dumper/devtools |
| `ADMIN_USERNAME` | `admin` | Tên đăng nhập panel |
| `ADMIN_PASS` | `120510@` | Mật khẩu mặc định (nên đặt `ADMIN_PASS_HASH` = output scrypt) |
| `ADMIN_PASS_HASH` | — | Hash `salt:hex`; ưu tiên hơn `ADMIN_PASS` |
| `KV_URL` / `KV_TOKEN` | — | Upstash Redis REST URL + Bearer token (lưu state/logs/device) |
| `SESSION_TTL` | `7200` | Thời hạn session giây |
| `KEY_TTL` | `1800` | Thời hạn key giây |
| `CORS_ALLOW` | — | Danh sách domain cách dấu phẩy; luôn cho phép `*.olm.vn` |
| `SHIELD_BYPASS_IPS` | — | IP whitelist cách dấu phẩy |
| `SHIELD_BYPASS_KEY` | — | Header `x-shield-bypass` để qua shield khi debug |

## 4. Tính năng bảo mật giữ nguyên từ bản Node

- Seal phản hồi lỗi/chặn AES-256-GCM (v2 trong `server.js` + v3 HMAC từ `index.js`), bootstrap AES-GCM PBKDF2 1000,
  `encryptAnswers` PBKDF2 100k, session HMAC b64url, password scrypt.
- Anti bot/emulator/desktop UA; anti VPS/proxy/VPN/datacenter theo geo 3 provider (ipapi.is → ipwho.is → ip-api.com) có cache.
- Chặn dò source (`.env/.git/server.js/package.json/…`), throttle đăng nhập admin, dọn ban theo TTL.
- CORS cho phép `*.olm.vn` + danh sách `CORS_ALLOW`; legacy POST rewrite không prefix giữ nguyên.

## 5. Route chính

Public (prefix ẩn `/{12-hex}` tính từ `GODMODE_SECRET`; bản Node cũng hỗ trợ legacy POST không prefix):

| Method | Path | Chức năng |
|---|---|---|
| GET | `/ping` | Sống + trạng thái shield |
| GET | `{AP}/bootstrap.js` | Connector đã patch + mã hoá bootstrap (AES-GCM) |
| GET | `{AP}/kv-payload.js` | Connector base64 cho KV loader |
| GET | `{AP}/loader.user.js` | Userscript loader iOS-first |
| POST | `{AP}/olm-check` | Kiểm tra tài khoản OLM bị ban |
| POST | `{AP}/verify` | Xác thực key + hwid, cấp session + module payload |
| POST | `{AP}/attest` | Gửi env/thiết bị, nhận connector + module |
| POST | `{AP}/process` | Lưu đáp án vào bank |
| POST | `{AP}/ansfile/decode` | Giải mã file đáp án |
| POST | `{AP}/fire` | Dựng form nộp giả (practice/exam/video) |
| POST | `{AP}/answers/lookup` | Tra bank theo user + bài |
| POST | `{AP}/heartbeat` | Giữ phiên, nhận announce |
| POST | `{AP}/lock-report` / `{AP}/lock-status` | Báo/trạng thái script bị khoá |

Admin (prefix `/login/admin`, cookie session):

| Path | Chức năng |
|---|---|
| `GET /login/admin`, `POST /login/login` | Đăng nhập (throttle 8 lần/10 phút) |
| `GET /dashboard` | Tổng quan + nút Unban All + bật/tắt module |
| `POST /admin/unban` / `POST /admin/ban` | Unban/Ban 1 IP |
| `POST /admin/ban-device` | Khoá thiết bị theo HWID |
| `POST /admin/toggle` | Bật/tắt shield/scriptLock/bankSync/announce/maintenance |
| `GET /devices`, `GET /api/devices` | Danh sách thiết bị |
| `GET /answers`, `GET /answers.json`, export JSON/TXT, delete/clear | Ngân hàng đáp án |
| `GET /locked`, `POST /admin/api/locked/unlock` | Quản lý script bị treo |
| `POST /admin/olm-ban`, `POST /admin/olm-unban`, `GET /admin/olm-bans.json` | Ban tài khoản OLM |
| `POST /admin/announce-save`, `/admin/announce-clear` | Thông báo trên client |
| `POST /admin/set-secret`, `POST /admin/change-password` | Đổi secret/mật khẩu runtime |
| `GET /admin/logs.json`, `GET /shield-status.json` | Logs + trạng thái module |

## 6. Khác biệt có chủ đích so với bản Node (đọc trước khi production)

1. **Admin HTML** được port gọn (dark theme, đủ form/bảng/nút); giao diện không pixel-perfect bản cũ nhưng đủ thao tác.
2. **Phần patch heuristic trong connector** (`patchConnectorSrc`) port các bản vá cốt lõi (guard localStorage, GM leak,
   fallback fetch/XHR, drain queue, devtools guard, target score); vài bản vá thẩm mỹ CSS không ảnh hưởng logic đã lược bớt.
3. `extractAnswers` dùng **regex thay cho cheerio** (tương đương 3 selector chính: `.correctAnswer`, `data-accept`, danh sách lựa chọn).
4. Vercel là serverless: không có `setInterval` chạy nền → định kỳ dọn dữ liệu được gáclazy mỗi request (60s); state không có KV sẽ resets theo cold start.
5. Một số route phụ trả dạng JSON ổn định thay vì HTML tuỳ biến; client cũ gọi theo JSON nên không ảnh hưởng.

## 7. Build & test local

```bash
cargo check        # kiểm tra biên dịch
cargo test         # 5 test mật mã: seal, bootstrap, session, password, hmac
cargo build --release
```

Chạy thử local không khuyến nghị (Vercel runtime cần IPC bridge); nên deploy thẳng lên preview của Vercel.

## 8. Ghi chú bảo mật production

- Đặt `GODMODE_SECRET` 64 hex ngẫu nhiên và đồng bộ `API_SECRET` trong userscript/loader.
- Đổi `ADMIN_PASS` hoặc dùng `ADMIN_PASS_HASH`.
- Kết nối `KV_URL` (Upstash) để ban/device/bank không mất khi cold start.
