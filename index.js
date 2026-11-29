// Vercel serverless entry — đặt file này TẠI GỐC repo (cùng thư mục với server.js)
// ⚠️ ĐỂ Ở GỐC, KHÔNG đặt trong thư mục api/ (khớp với vercel.json builds src=index.js)
//
// [SHIELD v1 — edge bảo mật] Bọc app server.js bằng middleware chạy TRƯỚC mọi route:
//  (1) AES-256-GCM: mọi phản hồi chặn/lỗi đều là gói mã hoá, không lộ lý do, không lộ stack/logic;
//  (2) chặn máy ảo/emulator, trình duyệt máy tính (desktop Windows/Mac/Linux/ChromeOS), bot/scraper,
//      proxy/VPN/Tor/datacenter trước khi chúng chạm tới link của server.js;
//  (3) chặn dò đường dẫn đọc trộm source (server.js / index.js / .env / package.json / .git / node_modules...);
//  (4) 100% giữ nguyên code server.js — file này KHÔNG sửa server.js.
// Kill-switch: đặt env SHIELD_ENABLED=false để tắt toàn bộ shield (debug).
// Bỏ qua cho IP ops: env SHIELD_BYPASS_IPS="1.2.3.4,5.6.7.8"; hoặc header x-shield-bypass = env SHIELD_BYPASS_KEY.
'use strict';

const express = require('express');
const crypto = require('crypto');
const http = require('http');
const https = require('https');

const app = require('./server.js');

// Tích hợp chặt: server.js phải export một Express app (module.exports = app).
// Nếu require trả về object rỗng/lỗi -> báo ngay lúc khởi động thay vì 500 im lặng trên server.
if (!app || typeof app.use !== 'function') {
  throw new Error('[shield] server.js phải export một Express app (module.exports = app); kiểm tra lại file server.js');
}
try { if (typeof app.disable === 'function') { app.disable('x-powered-by'); } } catch (_) {}

/* ================= AES-256-GCM (seal mọi phản hồi nhạy cảm) ================= */
const SHIELD_PASSPHRASE = process.env.SHIELD_SECRET ||
  '7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6';
const AES_KEY = crypto.scryptSync(String(SHIELD_PASSPHRASE), 'tl-shield-aes256-gcm-salt-v1', 32,
  { N: 16384, r: 8, p: 1 });

function seal(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', AES_KEY, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  return {
    v: 'a256gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    d: ct.toString('base64')
  };
}
function open(packet) {
  if (!packet || packet.v !== 'a256gcm') throw new Error('shield: bad packet');
  const decipher = crypto.createDecipheriv('aes-256-gcm', AES_KEY, Buffer.from(packet.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(packet.tag, 'base64'));
  const out = Buffer.concat([decipher.update(Buffer.from(packet.d, 'base64')), decipher.final()]);
  return JSON.parse(out.toString('utf8'));
}

/* ================= IP / mạng ================= */
const LOOP_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1', 'localhost', '0.0.0.0']);
const BYPASS_IPS = new Set(String(process.env.SHIELD_BYPASS_IPS || '')
  .split(',').map(s => s.trim()).filter(Boolean));

function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  let ip = req.ip || xff[0] || (req.socket && req.socket.remoteAddress) || '';
  ip = String(ip).replace(/^::ffff:/, '');
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) ip = '';
  return ip;
}

const geoCache = new Map();
const CARRIER_RE = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|hanoi telecom|sai gon|carrier|cellular|mobile|telecom/i;

// Trả về {risk:'high'|'low', mobile, dc, vpn, org}. Lỗi tra cứu -> fail-open low (không chặn nhầm user thật).
function geoRisk(ip) {
  return new Promise(resolve => {
    if (!ip || LOOP_IPS.has(ip) || BYPASS_IPS.has(ip)) return resolve({ risk: 'low', local: true });
    const hit = geoCache.get(ip);
    if (hit && hit.exp > Date.now()) return resolve(hit.info);
    const done = (info, ttl) => {
      geoCache.set(ip, { info, exp: Date.now() + (ttl || 3600e3) });
      if (geoCache.size > 8000) geoCache.delete(geoCache.keys().next().value);
      resolve(info);
    };
    const fail = () => done({ risk: 'low', degraded: true }, 60e3);

    function fallback() {
      const r2 = http.get('http://ip-api.com/json/' + encodeURIComponent(ip) +
        '?fields=status,country,isp,org,proxy,hosting,mobile', { timeout: 3000 }, r => {
        let raw = '';
        r.on('data', c => raw += c);
        r.on('end', () => {
          try {
            const j = JSON.parse(raw);
            if (!j || j.status !== 'success') return fail();
            const org = String(j.isp || j.org || '').toLowerCase();
            const mobile = !!(j.mobile || (CARRIER_RE.test(org) && !j.hosting));
            const dc = !!j.hosting;
            const vpn = !!j.proxy;
            done({ risk: (vpn || (dc && !mobile)) ? 'high' : 'low', mobile, dc, vpn, org });
          } catch (_) { fail(); }
        });
      });
      r2.on('error', fail);
      r2.on('timeout', () => { r2.destroy(); fail(); });
    }

    const r1 = https.get('https://api.ipapi.is/?q=' + encodeURIComponent(ip), { timeout: 3500 }, r => {
      let raw = '';
      r.on('data', c => raw += c);
      r.on('end', () => {
        try {
          const j = JSON.parse(raw);
          const org = String((j.asn && j.asn.org) || (j.company && j.company.name) || '').toLowerCase();
          const dc = !!(j.is_datacenter || (j.company && j.company.type === 'hosting'));
          const vpn = !!(j.is_vpn || j.is_proxy || j.is_tor || j.is_abuser);
          const carrier = CARRIER_RE.test(org);
          const mobile = !!(j.is_mobile || (carrier && !dc));
          done({ risk: (vpn || (dc && !mobile)) ? 'high' : 'low', mobile, dc, vpn, org });
        } catch (_) { fallback(); }
      });
    });
    r1.on('error', fallback);
    r1.on('timeout', () => { r1.destroy(); fallback(); });
  });
}

/* ================= Phân loại trình duyệt/thiết bị (UA) ================= */
const EMU_MARKERS = [
  'emulator', 'sdk built for', 'genymotion', 'bluestacks', 'nox', 'ldplayer', 'memu', 'memuplay',
  'andy', 'droid4x', 'ipadian', 'windroy', 'youwave', 'leapdroid', 'koplayer', 'remix os',
  'phoenix os', 'primeos', 'virtualbox', 'vmware', 'qemu', 'android_x86', 'android sdk',
  'google_sdk', 'sdk_gphone', 'emulator64', 'vbox86', 'microvirt', 'appplayer', 'titandx',
  'vmos', 'duos', 'browserless', 'mumu', 'mi player', 'xiangying'
];
const BOT_MARKERS = [
  'headlesschrome', 'headless', 'phantom', 'puppeteer', 'selenium', 'webdriver', 'playwright',
  'electron', 'cef', 'wkhtml', 'lighthouse', 'bot', 'crawl', 'spider', 'scrapy', 'curl', 'wget',
  'python-requests', 'python-httpx', 'python-urllib', 'aiohttp', 'okhttp', 'java/', 'go-http-client',
  'libwww', 'httpclient', 'postman', 'insomnia', 'libcurl', 'node-fetch', 'undici', 'deno', 'bun/',
  'httpie', 'guzzle', 'reqwest', 'php/', 'ruby/', 'k6', 'jmeter', 'axios', 'scraper', 'http-bench'
];
const MOBILE_RE = /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi|miui|coloros|oxygenos/i;
const DESKTOP_RE = /windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox/i;

function uaProfile(uaRaw) {
  const ua = String(uaRaw || '').toLowerCase();
  if (BOT_MARKERS.some(k => ua.includes(k))) return { block: true, reason: 'bot_ua' };
  if (!ua || ua.length < 15) return { block: true, reason: 'ua_empty' };
  if (EMU_MARKERS.some(k => ua.includes(k))) return { block: true, reason: 'emulator_ua' };
  if (MOBILE_RE.test(ua)) return { mobile: true };
  if (DESKTOP_RE.test(ua)) return { block: true, reason: 'desktop_os' };
  return { unknown: true };
}

/* ================= Chặn dò đọc trộm source ================= */
// File script công khai do chính server.js phát ra (connector/loader) được đi qua; mọi file source khác bị chặn.
const PUBLIC_SCRIPT_RE = /\/(bootstrap\.js|kv-payload\.js|loader\.user\.js)(\?|$)/i;
const SNOOP_RE = /(^|\/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config)\.(js|mjs|cjs|ts|json|map)$|(^|\/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.env(\.[a-z0-9]+)?|dockerfile|procfile|vercel\.json|\.git)(\/|\?|$)|\/node_modules\/|\/\.git\/|\.(bak|orig|swp|sql|env|pem|key|crt)$/i;

function isSnoop(pathname) {
  if (PUBLIC_SCRIPT_RE.test(pathname)) return false;
  return SNOOP_RE.test(pathname);
}

/* ================= Middleware shield ================= */
const ADMIN_PATH = process.env.ADMIN_PATH || '/login/admin';
const isAdminPath = p => p === ADMIN_PATH || p.startsWith(ADMIN_PATH + '/');

function sealBlock(res, status, code) {
  res.status(status);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Shield', 'aes256gcm');
  res.json({ shield: 1, v: 'a256gcm', ts: Date.now(), data: seal({ code, at: new Date().toISOString(), k: 'shield-v1' }) });
}

const shield = express();
shield.disable('x-powered-by');
shield.disable('etag');
shield.set('trust proxy', 1);

shield.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.removeHeader('X-Powered-By');
  res.setHeader('Server', 'cloudflare');

  // HSTS chỉ bật khi thật sự chạy qua HTTPS (Vercel/production); local http không gắn.
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https' || req.secure) {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  }

  if (process.env.SHIELD_ENABLED === 'false') return next();
  if (req.method === 'OPTIONS') return next();

  const ip = clientIp(req);
  const p = (req.path || '').split('?')[0] || '/';
  const local = LOOP_IPS.has(ip);

  // Trang admin (máy tính của admin) được đi qua; app server.js tự kiểm tra mật khẩu.
  if (isAdminPath(p)) return next();
  if (BYPASS_IPS.has(ip)) return next();
  if (process.env.SHIELD_BYPASS_KEY && req.headers['x-shield-bypass'] === process.env.SHIELD_BYPASS_KEY) return next();

  // 1) Dò source file -> 404 gói mã hoá (kể cả localhost test).
  if (isSnoop(p)) return sealBlock(res, 404, 'source_snoop');

  // 2) Máy ảo / desktop / bot -> 403 gói mã hoá (không lộ lý do thô; kể cả localhost test).
  const prof = uaProfile(req.headers['user-agent']);
  if (prof.block) return sealBlock(res, 403, prof.reason);

  // 3) Proxy / VPN / Tor / datacenter -> 403 gói mã hoá; di động nhà mạng (carrier) được qua.
  //    Localhost (test nội bộ) bỏ qua bước tra cứu mạng, vẫn áp dụng rule UA/snoop ở trên.
  if (local) return next();
  geoRisk(ip).then(g => {
    if (g && (g.vpn || (g.dc && !g.mobile))) return sealBlock(res, 403, 'network_risk');
    next();
  }).catch(() => next());
});

shield.use(app);

// Lỗi nội bộ -> gói mã hoá AES, không bao giờ trả stack HTML/JSON cho client.
shield.use((err, req, res, _next) => {
  try { console.error('[shield] internal:', err && err.message); } catch (_) {}
  res.status(500);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Shield', 'aes256gcm');
  res.json({ shield: 1, v: 'a256gcm', ts: Date.now(), data: seal({ code: 'internal', msg: 'server_error' }) });
});

module.exports = shield;

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  shield.listen(PORT, () => console.log('[shield] GOD MODE edge-shield (AES-256-GCM) listening on ' + PORT));
}
