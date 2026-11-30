// Vercel serverless edge bảo mật v3 — đặt TẠI GỐC repo (cùng thư mục server.js)
// Cơ chế v47:
//  - exports.shieldHooks là "kho chức năng bảo mật" mà server.js tự động nạp (require + fs.watch):
//    khi thêm/sửa hook trong file này, server.js chạy lại là lấy ngay, không cần sửa server.js.
//  - seal AES-256-GCM v3 + HMAC-SHA256 (chống đọc trộm, chống sửa gói, không lộ lý do thô/stack).
//  - Anti mạnh cho mobile/Android/iOS: chặn công cụ crack (frida/magisk/xposed/termux/burp/mitmproxy/
//    sqlmap/ffuf...), emulator, desktop/VM, bot scraper, proxy/VPN/Tor/datacenter; Android/iOS THẬT vẫn qua.
//  - Anti dò source (server.js/index.js/.env/package.json/work/...), anti dump/hook, method allowlist,
//    throttle brute-force trang admin.
//  - Giữ nguyên: userscript Violentmonkey trên olm.vn vẫn chạy bình thường (chỉ chặn tool phá server).
// Kill-switch: env SHIELD_ENABLED=false (chỉ tận enforce, badge AES vẫn ONLINE).
'use strict';

const express = require('express');
const crypto = require('crypto');
const http = require('http');
const https = require('https');

/* ====================== AES-256-GCM v3 + HMAC ====================== */
const SHIELD_PASSPHRASE = process.env.SHIELD_SECRET ||
  '7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6';
const AES_KEY = crypto.scryptSync(String(SHIELD_PASSPHRASE), 'tl-shield-aes256-gcm-salt-v3', 32, { N: 16384, r: 8, p: 1 });
const HMAC_KEY = crypto.scryptSync(String(SHIELD_PASSPHRASE), 'tl-shield-v3-hmac-salt', 32, { N: 16384, r: 8, p: 1 });

function sealV3(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', AES_KEY, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  const h = crypto.createHmac('sha256', HMAC_KEY).update(iv.toString('base64') + '.' + ct.toString('base64')).digest('base64');
  return { v: 'a256gcm3', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), d: ct.toString('base64'), h };
}
function openV3(packet) {
  if (!packet || packet.v !== 'a256gcm3') throw new Error('shield-v3: bad packet');
  const expect = crypto.createHmac('sha256', HMAC_KEY).update(packet.iv + '.' + packet.d).digest('base64');
  if (!crypto.timingSafeEqual(Buffer.from(expect), Buffer.from(packet.h || ''))) throw new Error('shield-v3: hmac mismatch');
  const decipher = crypto.createDecipheriv('aes-256-gcm', AES_KEY, Buffer.from(packet.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(packet.tag, 'base64'));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(packet.d, 'base64')), decipher.final()]).toString('utf8'));
}
let sealSelfTest = false;
try { const p = sealV3({ t: 1 }); sealSelfTest = !!openV3(p) && openV3(p).t === 1; } catch (_) { sealSelfTest = false; }

/* ====================== IP / mạng ====================== */
const LOOP_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1', 'localhost', '0.0.0.0']);
const BYPASS_IPS = new Set(String(process.env.SHIELD_BYPASS_IPS || '').split(',').map(s => s.trim()).filter(Boolean));

function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  let ip = req.ip || xff[0] || (req.socket && req.socket.remoteAddress) || '';
  ip = String(ip).replace(/^::ffff:/, '');
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) ip = '';
  return ip;
}

const geoCache = new Map();
const CARRIER_RE = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|hanoi telecom|sai gon|carrier|cellular|mobile|telecom/i;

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
      const r2 = http.get('http://ip-api.com/json/' + encodeURIComponent(ip) + '?fields=status,country,isp,org,proxy,hosting,mobile', { timeout: 3000 }, r => {
        let raw = ''; r.on('data', c => raw += c);
        r.on('end', () => {
          try {
            const j = JSON.parse(raw);
            if (!j || j.status !== 'success') return fail();
            const org = String(j.isp || j.org || '').toLowerCase();
            const mobile = !!(j.mobile || (CARRIER_RE.test(org) && !j.hosting));
            const dc = !!j.hosting; const vpn = !!j.proxy;
            done({ risk: (vpn || (dc && !mobile)) ? 'high' : 'low', mobile, dc, vpn, org });
          } catch (_) { fail(); }
        });
      });
      r2.on('error', fail); r2.on('timeout', () => { r2.destroy(); fail(); });
    }
    const r1 = https.get('https://api.ipapi.is/?q=' + encodeURIComponent(ip), { timeout: 3500 }, r => {
      let raw = ''; r.on('data', c => raw += c);
      r.on('end', () => {
        try {
          const j = JSON.parse(raw);
          const org = String((j.asn && j.asn.org) || (j.company && j.company.name) || '').toLowerCase();
          const dc = !!(j.is_datacenter || (j.company && j.company.type === 'hosting'));
          const vpn = !!(j.is_vpn || j.is_proxy || j.is_tor || j.is_abuser);
          const mobile = !!(j.is_mobile || (CARRIER_RE.test(org) && !dc));
          done({ risk: (vpn || (dc && !mobile)) ? 'high' : 'low', mobile, dc, vpn, org });
        } catch (_) { fallback(); }
      });
    });
    r1.on('error', fallback);
    r1.on('timeout', () => { r1.destroy(); fallback(); });
  });
}

/* ====================== UA / thiết bị / công cụ crack ====================== */
const EMU_MARKERS = ['emulator', 'sdk built for', 'genymotion', 'bluestacks', 'nox', 'ldplayer', 'memu', 'memuplay',
  'andy', 'droid4x', 'ipadian', 'windroy', 'youwave', 'leapdroid', 'koplayer', 'remix os', 'phoenix os', 'primeos',
  'virtualbox', 'vmware', 'qemu', 'android_x86', 'android sdk', 'google_sdk', 'sdk_gphone', 'emulator64', 'vbox86',
  'microvirt', 'appplayer', 'titandx', 'vmos', 'duos', 'browserless', 'mumu', 'mi player', 'xiangying', 'redfinger', '9fork'];
// Công cụ hook/crack/dump/scan thường dùng trên mobile lẫn desktop
const TOOL_MARKERS = ['frida', 'objection', 'xposed', 'lsposed', 'magisk', 'termux', 'bash on ubuntu', 'nalashaa',
  'burp', 'mitmproxy', 'mitmproxy/', 'zap', 'zaproxy', 'charles', 'fiddler', 'http://fiddler', 'sqlmap', 'nmap',
  'masscan', 'wpscan', 'nikto', 'dirb', 'gobuster', 'ffuf', 'hydra', 'john/', 'hashcat', 'metasploit', 'msfconsole',
  'headlesschrome', 'headless', 'phantom', 'puppeteer', 'selenium', 'webdriver', 'playwright', 'electron', 'cef',
  'wkhtml', 'lighthouse', 'bot', 'crawl', 'spider', 'scrapy', 'curl', 'wget', 'python-requests', 'python-httpx',
  'python-urllib', 'python/', 'aiohttp', 'okhttp', 'java/', 'go-http-client', 'go-http', 'libwww', 'httpclient',
  'postman', 'insomnia', 'libcurl', 'node-fetch', 'undici', 'deno', 'bun/', 'httpie', 'guzzle', 'reqwest', 'php/',
  'ruby/', 'k6', 'jmeter', 'axios', 'scraper', 'http-bench', 'powershell', 'dart/', 'flutter', 'swifturl', 'dalvikvm'];
const MOBILE_RE = /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi|miui|coloros|oxygenos/i;
const DESKTOP_RE = /windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox/i;

function uaProfile(uaRaw) {
  const ua = String(uaRaw || '').toLowerCase();
  if (TOOL_MARKERS.some(k => ua.includes(k))) return { block: true, reason: 'tool_ua' };
  if (!ua || ua.length < 15) return { block: true, reason: 'ua_empty' };
  if (EMU_MARKERS.some(k => ua.includes(k))) return { block: true, reason: 'emulator_ua' };
  if (MOBILE_RE.test(ua)) return { mobile: true };
  if (DESKTOP_RE.test(ua)) return { block: true, reason: 'desktop_os' };
  return { unknown: true };
}

/* ====================== Dò source / dump ====================== */
const PUBLIC_SCRIPT_RE = /\/(bootstrap\.js|kv-payload\.js|loader\.user\.js)(\?|$)/i;
const SNOOP_RE = /(^|\/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config|secret|shield|connector|payload)\.(js|mjs|cjs|ts|json|map)$|(^|\/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.env(\.[a-z0-9]+)?|dockerfile|procfile|vercel\.json|\.gitignore|\.vercelignore)(\/|\?|$)|(^|\/)(work|client_fix|attachments|backup|backups|data|tmp|node_modules)(\/|\?|$)|\.git\/|\.(bak|orig|swp|sql|pem|key|crt|map|md|user\.js|ds_store)$/i;
function isSnoop(pathname) { if (PUBLIC_SCRIPT_RE.test(pathname)) return false; return SNOOP_RE.test(pathname); }

const ADMIN_PATH = process.env.ADMIN_PATH || '/login/admin';
const isAdminPath = p => p === ADMIN_PATH || String(p || '').startsWith(ADMIN_PATH + '/');

/* ====================== sealBlock v3 ====================== */
function sealBlock(res, status, code, extra) {
  res.status(status);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Shield', 'aes256gcm3');
  const payload = Object.assign({ code, at: new Date().toISOString(), k: 'shield-v3' }, extra || {});
  res.json({ shield: 1, v: 'a256gcm3', ts: Date.now(), data: sealV3(payload) });
}

/* ====================== Các hook bảo mật (server.js tự nạp) ====================== */
// H1: security headers + method allowlist (chặn PUT/PATCH/DELETE/TRACE/TRACK dùng để thăm dò/patch server)
function hookHeadersMethods(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnet=()');
  res.removeHeader('X-Powered-By');
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https' || req.secure) res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  if (req.method === 'OPTIONS') return next();
  if (!['GET', 'POST', 'HEAD'].includes(req.method)) return sealBlock(res, 405, 'method_not_allowed');
  next();
}

// H2: throttle brute-force trang admin (chỉ áp POST admin; loopback bỏ qua)
const adminHits = new Map();
function hookAdminThrottle(req, res, next) {
  const ip = clientIp(req);
  if (req.method !== 'POST' || !isAdminPath(req.path || '')) return next();
  if (LOOP_IPS.has(ip) || BYPASS_IPS.has(ip)) return next();
  const now = Date.now();
  let e = adminHits.get(ip);
  if (!e || e.reset < now) { e = { count: 0, reset: now + 60e3 }; adminHits.set(ip, e); }
  e.count += 1;
  if (adminHits.size > 5000) { for (const [k, v] of adminHits) if (v.reset < now) adminHits.delete(k); }
  if (e.count > 20) return sealBlock(res, 429, 'admin_throttle');
  next();
}

// H3: fingerprint UA (tool crack/emulator/desktop) + dò source
function hookFingerprint(req, res, next) {
  if (process.env.SHIELD_ENABLED === 'false') return next();
  const p = (req.path || '').split('?')[0] || '/';
  if (isAdminPath(p)) return next();
  const ip = clientIp(req);
  if (BYPASS_IPS.has(ip)) return next();
  if (process.env.SHIELD_BYPASS_KEY && req.headers['x-shield-bypass'] === process.env.SHIELD_BYPASS_KEY) return next();
  if (isSnoop(p)) return sealBlock(res, 404, 'source_snoop');
  const prof = uaProfile(req.headers['user-agent']);
  if (prof.block) return sealBlock(res, 403, prof.reason);
  next();
}

// H4: anti VPS/Proxy/VPN/Tor/Datacenter; mobile nhà mạng thật pass; fail-open khi tra cứu lỗi
function hookNetwork(req, res, next) {
  if (process.env.SHIELD_ENABLED === 'false') return next();
  const p = (req.path || '').split('?')[0] || '/';
  if (isAdminPath(p)) return next();
  const ip = clientIp(req);
  if (LOOP_IPS.has(ip) || BYPASS_IPS.has(ip)) return next();
  const prof = uaProfile(req.headers['user-agent']);
  if (prof.mobile) return next(); // Android/iOS thật (kể cả CGNAT nhà mạng) không bị chặn nhầm
  geoRisk(ip).then(g => {
    if (g && (g.vpn || (g.dc && !g.mobile))) return sealBlock(res, 403, 'network_risk');
    next();
  }).catch(() => next());
}

const shieldHooks = {
  version: '3.0.0',
  sealSelfTest,
  middlewares: [hookHeadersMethods, hookAdminThrottle, hookFingerprint, hookNetwork],
  status() {
    return {
      version: this.version,
      sealOk: sealSelfTest,
      hooks: this.middlewares.length,
      modules: [
        { id: 'aes', name: 'AES-256-GCM v3 + HMAC seal', on: sealSelfTest },
        { id: 'headers', name: 'Security headers + method allowlist', on: true },
        { id: 'throttle', name: 'Throttle brute-force admin', on: true },
        { id: 'fingerprint', name: 'Anti tool crack / emulator / desktop', on: process.env.SHIELD_ENABLED !== 'false' },
        { id: 'network', name: 'Anti VPS/Proxy/VPN/Tor/Datacenter', on: process.env.SHIELD_ENABLED !== 'false' }
      ]
    };
  },
  sealBlock,
  seal: sealV3,
  open: openV3
};

// Expose som (early) cho server.js loader doc ngay khi circular require; cuoi cung gan lai express app.
module.exports.shieldHooks = shieldHooks;
module.exports.version = '3.0.0';

/* ====================== Wrapper (tương thích cũ; Vercel can module.exports la Express app) ====================== */

const shield = express();
shield.disable('x-powered-by');
shield.disable('etag');
shield.set('trust proxy', 1);
// Mont app server.js (circular require co the chua san sass -> retry nhe vi khong chan vong su kien).
// Nested instance do server.js loader goi se bo qua mont/de listen de tranh circular warning.
const __NESTED = !!globalThis.__TL_SHIELD_BOOTSTRAP__;
let mounted = false;
function mountApp() {
  if (mounted) return;
  try {
    const am = require('./server.js');
    if (am && typeof am.use === 'function') { mounted = true; shield.use(am); }
  } catch (_) {}
}
if (!__NESTED) {
  mountApp();
  if (!mounted) {
    let n = 0;
    const retry = () => { mountApp(); if (!mounted && ++n < 60) setImmediate(retry); };
    setImmediate(retry);
  }
}
shield.use((err, _req, res, _next) => {
  try { console.error('[shield-v3] internal:', err && err.message); } catch (_) {}
  sealBlock(res, 500, 'internal');
});
shield.shieldHooks = shieldHooks;
shield.sealBlock = sealBlock;
module.exports = shield;

if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  shield.listen(PORT, () => console.log('[shield-v3] GOD MODE edge bảo mật (AES-256-GCM v3 + HMAC) listening on ' + PORT + ' | hooks=' + shieldHooks.middlewares.length + ' | appMounted=' + mounted));
}
