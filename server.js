'use strict';
const express = require('express');
const cheerio = require('cheerio');
const cors = require('cors');
const https = require('https');
const http = require('http');
const kvKeepAgent = new https.Agent({ keepAlive: true, maxSockets: 12, keepAliveMsecs: 30000, timeout: 30000 });
const geoKeepAgent = new https.Agent({ keepAlive: true, maxSockets: 8, keepAliveMsecs: 30000, timeout: 12000 });
const geoHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 8, keepAliveMsecs: 30000, timeout: 12000 });
const crypto = require('crypto');
const os = require('os');
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
process.on('unhandledRejection', (err) => { try { console.error('[unhandledRejection]', err && err.message || err); } catch (_) {} });
const SHIELD_ENABLED = process.env.SHIELD_ENABLED !== 'false';
const SHIELD_PASSPHRASE = process.env.SHIELD_SECRET || '7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6';
function deriveShieldAesKey() {
  try {
    return crypto.scryptSync(String(SHIELD_PASSPHRASE), 'tl-shield-aes256-gcm-v2', 32, { N: 16384, r: 8, p: 1 });
  } catch (_) {
    return crypto.createHash('sha256').update('tl-shield-aes256-gcm-v2|' + String(SHIELD_PASSPHRASE)).digest();
  }
}
const SHIELD_AES_KEY = deriveShieldAesKey();
function shieldSeal(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', SHIELD_AES_KEY, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  return { v: 'a256gcm', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), d: ct.toString('base64') };
}
function shieldOpen(packet) {
  if (!packet || packet.v !== 'a256gcm') throw new Error('shield: bad packet');
  const decipher = crypto.createDecipheriv('aes-256-gcm', SHIELD_AES_KEY, Buffer.from(packet.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(packet.tag, 'base64'));
  const out = Buffer.concat([decipher.update(Buffer.from(packet.d, 'base64')), decipher.final()]);
  return JSON.parse(out.toString('utf8'));
}
let shieldSelfTestOk = false;
try {
  const __sample = shieldSeal({ t: 1, at: Date.now(), v: 'aes256gcm-self-test' });
  const __t = shieldOpen(__sample);
  shieldSelfTestOk = !!(__t && __t.t === 1);
} catch (_) {
  try {
    const __fb = crypto.createHash('sha256').update('tl-shield-aes256-gcm-v2|' + String(SHIELD_PASSPHRASE)).digest();
    const __iv = crypto.randomBytes(12);
    const __c = crypto.createCipheriv('aes-256-gcm', __fb, __iv);
    const __ct = Buffer.concat([__c.update('shield-self-test', 'utf8'), __c.final(), __c.getAuthTag()]);
    shieldSelfTestOk = __ct.length > 16;
  } catch (_) { shieldSelfTestOk = false; }
}
const SHIELD_BYPASS_IPS = new Set(String(process.env.SHIELD_BYPASS_IPS || '').split(',').map(x => x.trim()).filter(Boolean));
const SHIELD_SNOOP_PUBLIC_RE = /\/(bootstrap\.js|kv-payload\.js|loader\.user\.js|loader\.custom\.user\.js|loader\.min\.user\.js|loader\.payload\.js|loader\.session-key\.json)(\?|$)/i;
const SHIELD_SNOOP_PATH_RE = /(^|\/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config|secret|shield|connector|payload)\.(js|mjs|cjs|ts|json|map)$|(^|\/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.env(\.[a-z0-9]+)?|dockerfile|procfile|vercel\.json|\.gitignore|\.env\.local|\.env\.production|\.env\.example|\.vercelignore)(\/|\?|$)|(^|\/)(work|client_fix|attachments|backup|backups|data|tmp)(\/|\?|$)|\/node_modules\/|\/\.git\/|\.(bak|orig|swp|sql|pem|key|crt|map|md)$|\.user\.js$|\.DS_Store$/i;
function shieldIsSnoop(p) { if (SHIELD_SNOOP_PUBLIC_RE.test(p)) return false; return SHIELD_SNOOP_PATH_RE.test(p); }
const SHIELD_BOT_MARKERS = ['headlesschrome','headless','phantom','puppeteer','selenium','webdriver','playwright','electron','cef','wkhtml','lighthouse','bot','crawl','spider','scrapy','curl','wget','python-requests','python-httpx','python-urllib','aiohttp','okhttp','java/','go-http-client','libwww','httpclient','postman','insomnia','libcurl','node-fetch','undici','deno','bun/','httpie','guzzle','reqwest','php/','ruby/','k6','jmeter','axios','scraper','http-bench','benchmark','colly','crawlee','crawlers'];
const SHIELD_EMU_MARKERS = ['emulator','sdk built for','genymotion','bluestacks','nox','ldplayer','memu','memuplay','andy','droid4x','ipadian','windroy','youwave','leapdroid','koplayer','remix os','phoenix os','primeos','virtualbox','vmware','qemu','android_x86','android sdk','google_sdk','sdk_gphone','emulator64','vbox86','microvirt','appplayer','titandx','vmos','duos','browserless','mumu','mi player','xiangying','redfinger','noxplayer','9fork'];
const SHIELD_DESKTOP_RE = /windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox/i;
const SHIELD_MOBILE_RE = /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi|miui|coloros|oxygenos/i;
function shieldUaProfile(uaRaw) {
  const ua = String(uaRaw || '').toLowerCase();
  if (SHIELD_BOT_MARKERS.some(k => ua.includes(k))) return { block: 'bot', reason: 'bot_ua' };
  if (!ua || ua.length < 15) return { block: 'bot', reason: 'ua_empty' };
  if (SHIELD_EMU_MARKERS.some(k => ua.includes(k))) return { block: 'emu', reason: 'emulator_ua' };
  if (SHIELD_MOBILE_RE.test(ua)) return { mobile: true };
  if (SHIELD_DESKTOP_RE.test(ua)) return { block: 'desktop', reason: 'desktop_os' };
  return { unknown: true };
}

function isAllowedScriptBrowserUA(uaRaw) {
  const ua = String(uaRaw || '').toLowerCase();
  const mobileAndroid = /android/.test(ua);
  const iosMobile = /iphone|ipad|ipod/i.test(ua);
  const iosFirefox = iosMobile && /fxios/i.test(ua);
  const androidAutomation = /webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|ldplayer|memu|emulator|genymotion|sdk_gphone|emulator64/i.test(ua);
  const androidFirefoxBrowser = /firefox|fxandroid|focus/i.test(ua);
  const androidReal = mobileAndroid && androidFirefoxBrowser && !androidAutomation;
  return androidReal || iosFirefox;
}
function isLockedScriptPath(p) {
  p = String(p || '').split('?')[0].toLowerCase();
  if (p.startsWith(API_PREFIX)) return true;
  if (['/verify', '/attest', '/code', '/process', '/heartbeat', '/lock-report', '/lock-status', '/ansfile/decode', '/answers/lookup'].includes(p)) return true;
  return /(^|\/)(loader(\.user|\.custom\.user|\.min\.user)?\.js|loader\.payload\.js|loader\.session-key\.json|loader\.hooks\.js|bootstrap\.js|kv-payload\.js)(\?|$)/.test(p);
}

function shieldSealBlock(res, status, code) {
  try {
    res.status(status);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Shield', 'aes256gcm');
    res.json({ shield: 1, v: 'a256gcm', ts: Date.now(), data: shieldSeal({ code: code, at: new Date().toISOString(), k: 'shield-v2' }) });
  } catch (_) {}
}
function shieldIsAdminPath(p) { return p === ADMIN_PATH || String(p || '').startsWith(ADMIN_PATH + '/'); }
function shieldStatus() {
  const mod = (id, name, active, enforced) => ({
    id: id,
    name: name,
    on: !!active,
    status: active ? 'online' : 'offline',
    enforced: !!(SHIELD_ENABLED && enforced !== false)
  });
  return {
    ts: Date.now(),
    version: 'v47-shield-v2',
    shieldEnabled: SHIELD_ENABLED,
    selfTest: shieldSelfTestOk,
    external: {
      loaded: extShield.loaded,
      version: extShield.version,
      middlewareCount: extShield.middlewareCount,
      error: extShield.error
    },
    modules: [
      mod('aes', 'AES-256-GCM mã hoá gói chặn/lỗi', SHIELD_ENABLED && shieldSelfTestOk, false),
      mod('snoop', 'Chặn dò đọc trộm source (.env / .git / server.js…)', true, true),
      mod('net', 'Anti VPS / Proxy / VPN / Tor / Datacenter', BLOCK_VM_SCRIPT || HARD_DC_BAN, true),
      mod('ua', 'Anti máy ảo / emulator / bot / desktop', BLOCK_VM_SCRIPT, true),
      mod('devtools', 'Anti chế độ nhà phát triển (F12 / debugger / dump)', true, false),
      mod('sig', 'Chữ ký request HMAC (anti-fake)', REQ_SIGN, false),
      mod('autoban', 'Auto-ban máy ảo / proxy / datacenter', AUTO_BAN, false),
      mod('smartban', 'SMART_BAN heuristic (chỉ ban máy ảo/proxy)', SMART_BAN, false),
      mod('dumper', 'DUMPER_GUARD (dump → ban key + thiết bị)', DUMPER_GUARD, false),
      mod('harddc', 'HARD_DC_BAN IP datacenter gọi API', HARD_DC_BAN, false)
    ]
  };
}
const app = express();
const PORT = process.env.PORT || 3e3;
const __LARGE_BODY_ROUTES = ['/ansfile/decode', '/bank/import-questions', '/process', '/fire', '/answers/lookup'];
app.use((req, res, next) => {
  try {
    const __p = String(req.path || '').split('?')[0];
    if (req.method === 'POST' && __LARGE_BODY_ROUTES.some(r => __p === r || __p.endsWith(r))) {
      return express.json({ limit: '100mb', verify: (r2, _s2, buf2) => { r2.rawBody = buf2; } })(req, res, next);
    }
  } catch (_) {}
  next();
});
app.use(express.json({
  limit: '1mb',
  verify: (req, _res, buf) => {
    req.rawBody = buf;
  }
}));
app.use(express.urlencoded({
  extended: true,
  limit: '8mb'
}));
app.use((err, req, res, next) => {
  try {
    if (err && (err.status === 413 || err.type === 'entity.too.large')) {
      adminLog('body-too-large', { ip: getClientIp(req), path: String(req.path || '').slice(0, 80), bytes: err.limit || 0 });
      if (!res.headersSent) return res.status(413).json({ success: false, message: 'Dữ liệu quá lớn — chia nhỏ file rồi gửi lại.' });
    }
    if (err && (err.type === 'entity.parse.failed' || err.type === 'charset.unsupported' || err.type === 'encoding.unsupported' || (err instanceof SyntaxError && err.status === 400))) {
      adminLog('bad-json-body', { ip: getClientIp(req), path: String(req.path || '').slice(0, 80) });
      if (!res.headersSent) return res.status(400).json({ success: false, message: 'Dữ liệu JSON không hợp lệ — kiểm tra body rồi gửi lại.' });
    }
  } catch (_) {}
  next(err);
});
function __deepCleanProto(o) {
  if (!o || typeof o !== 'object') return o;
  if (Array.isArray(o)) { for (const v of o) __deepCleanProto(v); return o; }
  for (const k of Object.keys(o)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') { try { delete o[k]; } catch (_) {} }
    else __deepCleanProto(o[k]);
  }
  return o;
}
app.use((req, _res, next) => { try { __deepCleanProto(req.body); __deepCleanProto(req.query); } catch (_) {} next(); });
const extShield = { loaded: false, version: null, middlewareCount: 0, error: null, mtime: 0, middlewares: [] };
function loadExternalShield() {
  try {
    const idxFile = path.join(__dirname, 'index.js');
    if (!fs.existsSync(idxFile)) {
      extShield.error = 'optional_external_shield_unavailable';
      extShield.loaded = false;
      extShield.middlewares = [];
      extShield.middlewareCount = 0;
      return;
    }
    const idxPath = require.resolve(idxFile);
    delete require.cache[idxPath];
    globalThis.__TL_SHIELD_BOOTSTRAP__ = true;
    let mod;
    try { mod = require(idxPath); } finally { delete globalThis.__TL_SHIELD_BOOTSTRAP__; }
    const hooks = mod && (mod.shieldHooks || (mod.shield && mod.shield.shieldHooks));
    if (hooks && typeof hooks === 'object') {
      const fns = Array.isArray(hooks.middlewares) ? hooks.middlewares.filter(fn => typeof fn === 'function') : [];
      extShield.loaded = true;
      extShield.version = hooks.version || 'unknown';
      extShield.middlewares = fns;
      extShield.middlewareCount = fns.length;
      extShield.error = null;
      try { extShield.mtime = fs.statSync(path.join(__dirname, 'index.js')).mtimeMs; } catch (_) {}
      console.log('[v47] External shield tu index.js: loaded=' + extShield.loaded + ' version=' + extShield.version + ' hooks=' + fns.length);
    } else {
      extShield.error = 'index.js khong co exports.shieldHooks';
      extShield.middlewares = []; extShield.middlewareCount = 0; extShield.loaded = false;
    }
  } catch (e) {
    extShield.loaded = false;
    extShield.error = String(e && e.message || e);
    extShield.middlewares = []; extShield.middlewareCount = 0;
  }
}
loadExternalShield();
try { fs.watch(__dirname, { persistent: false }, (_ev, f) => { if (f && /index\.js$/.test(f)) loadExternalShield(); }); } catch (_) {}
app.disable('x-powered-by');
app.disable('etag');
app.use((req, res, next) => {
  if (req.method === 'TRACE' || req.method === 'CONNECT') {
    res.setHeader('Allow', 'GET, POST, OPTIONS, HEAD');
    return res.status(405).send('// method not allowed');
  }
  next();
});
app.set('trust proxy', parseInt(process.env.TRUST_PROXY || '1', 10) || 1);
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.removeHeader('X-Powered-By');
  res.setHeader('Server', 'cloudflare');
  res.setHeader('Vary', 'Origin');
  if (_req.path && _req.path.startsWith(ADMIN_PATH)) {
    res.setHeader('Content-Security-Policy', 'default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data:; frame-ancestors \'none\'; base-uri \'none\'');
  }
  next();
});
app.use((req, res, next) => {
  const hooks = extShield.middlewares;
  if (!hooks || !hooks.length) return next();
  let i = 0;
  const step = (err) => {
    if (err) return next(err);
    if (i >= hooks.length) return next();
    const fn = hooks[i++];
    try {
      fn(req, res, (e) => { if (e) return next(e); step(); });
    } catch (e) { next(e); }
  };
  step();
});
app.use(async (req, res, next) => {
  try {
    if (!SHIELD_ENABLED) return next();
    if (req.method === 'OPTIONS') return next();
    const p = (req.path || '').split('?')[0] || '/';
    if (shieldIsAdminPath(p)) return next();
    const ip = getClientIp(req);
    if (process.env.SHIELD_BYPASS_KEY && req.headers['x-shield-bypass'] === process.env.SHIELD_BYPASS_KEY) return next();
    if (SHIELD_BYPASS_IPS.has(ip)) return next();
    if (shieldIsSnoop(p)) {
      adminLog('shield-snoop', { ip: ip, path: p, ua: String(req.headers['user-agent'] || '').slice(0, 80) });
      return shieldSealBlock(res, 404, 'source_snoop');
    }
    const prof = shieldUaProfile(req.headers['user-agent']);
    if (isLockedScriptPath(p) && !isLoopbackIp(ip) && !(process.env.SHIELD_BYPASS_KEY && req.headers['x-shield-bypass'] === process.env.SHIELD_BYPASS_KEY) && !SHIELD_BYPASS_IPS.has(ip) && !isAllowedScriptBrowserUA(req.headers['user-agent'])) {
      adminLog('browser-lock', { ip: ip, path: p, ua: String(req.headers['user-agent'] || '').slice(0, 120) });
      return shieldSealBlock(res, 403, 'browser_not_allowed');
    }
    const __iosFirefox = /iphone|ipad|ipod/i.test(String(req.headers['user-agent'] || '').toLowerCase()) && /fxios/i.test(String(req.headers['user-agent'] || '').toLowerCase());
    if (!__iosFirefox && (prof.block === 'bot' || prof.block === 'emu' || (prof.block === 'desktop' && BLOCK_VM_SCRIPT))) {
      adminLog('shield-ua-block', { ip: ip, path: p, reason: prof.reason, ua: String(req.headers['user-agent'] || '').slice(0, 80) });
      return shieldSealBlock(res, 403, prof.reason);
    }
    if (p.startsWith(API_PREFIX)) {
      if (isLoopbackIp(ip)) return next();
      if (BLOCK_VM_SCRIPT || HARD_DC_BAN) {
        const g = await guardProxyInfo(ip);
        const netRisk = !!(g && (g.isVPN || (g.isDC && !trustedCarrierMobile(g))));
        if (netRisk && !trustedCarrierMobile(g)) {
          adminLog('shield-net-block', { ip: ip, path: p, org: g.org || '', risk: g.risk || '', mobile: uaIsMobile(req.headers['user-agent']) });
          return shieldSealBlock(res, 403, 'network_risk');
        }
      }
    }
    next();
  } catch (e) {
    try { adminLog('shield-error', { err: String(e && e.message || e) }); } catch (_) {}
    next();
  }
});
const CORS_ALLOWED_HOSTS = (process.env.CORS_ALLOW || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    const allowed = String(process.env.CORS_ALLOW || '').split(',').map(x => x.trim()).filter(Boolean);
    if (allowed.some(h => origin === 'https://' + h || origin === 'http://' + h || origin.endsWith('.' + h))) return cb(null, true);
    if (/^https?:\/\/([a-z0-9-]+\.)?olm\.vn(:\d+)?$/.test(origin)) return cb(null, true);
    return cb(null, false);
  },
  methods: [ 'GET', 'POST', 'OPTIONS' ],
  allowedHeaders: [ 'Content-Type', 'X-Session', 'X-Fp-Hash', 'X-Seq', 'X-HWID', 'X-Ts', 'X-Nonce', 'X-Sign', 'X-Enc-V', 'X-TL-Loader' ],
  credentials: false
}));
app.options(/.*/, cors());
app.use((req, res, next) => {
  if (req.method === 'OPTIONS') res.setHeader('Access-Control-Max-Age', '600');
  next();
});
app.use((req, res, next) => {
  try {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  } catch (_) {}
  next();
});
// v55: legacy public API paths are removed; only the HMAC-derived prefix is accepted.
const DEFAULT_SECRET = 'a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7';
let SECRET = process.env.GODMODE_SECRET || DEFAULT_SECRET;
const GODMODE_BUILD_LABEL = 'v55-tampermonkey-secure';
const BOOTSTRAP_PUBLIC_KEY = process.env.BOOTSTRAP_KEY || 'b7f2c91a4e6d8f03c5b7a291e4d68c0af53b2d91c6e480a7f1d2c5b6a4e809137';
const DEFAULT_LOADER_KEY_B64 = "Iwb8PVvhlRHAz5kLGuRTsdsreDYv8e5YZdd8l1rAq4A=";
const LOADER_KEY_B64 = (function () {
  const raw = process.env.LOADER_AES_KEY || DEFAULT_LOADER_KEY_B64;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) return Buffer.from(raw, 'hex').toString('base64');
  return raw;
})();
const LOADER_KEY_BUF = Buffer.from(LOADER_KEY_B64, 'base64');
if (LOADER_KEY_BUF.length !== 32) {
  console.error('[FATAL SECURITY] LOADER_AES_KEY phải là 32 bytes (hex 64 ký tự hoặc base64 32 bytes).');
  process.exit(1);
}
const USING_DEFAULT_LOADER_KEY = !process.env.LOADER_AES_KEY;
const __BOOT_SEAL_KEY = (function () {
  const s1 = Buffer.from('65393fd3f13262da', 'hex');
  const s2 = Buffer.from('d63c2c0a45fca99f', 'hex');
  const s3 = Buffer.from('8d07240107ff8d7003d0cc30023afcec', 'hex');
  return crypto.scryptSync(Buffer.concat([s1, s2, s3]), 'tl-boot-src-aes256-gcm-v96', 32, { N: 16384, r: 8, p: 1 });
})();
const LOADER_BOOT_SEAL = {"iv":"bkg8LnVEt0zkQNa4","tag":"jQg7/6p3twynTHPSSO3ZoQ==","d":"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"};
const LOADER_BOOT_SRC = (function () {
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', __BOOT_SEAL_KEY, Buffer.from(LOADER_BOOT_SEAL.iv, 'base64'));
    d.setAuthTag(Buffer.from(LOADER_BOOT_SEAL.tag, 'base64'));
    const out = Buffer.concat([d.update(Buffer.from(LOADER_BOOT_SEAL.d, 'base64')), d.final()]);
    const src = out.toString('utf8');
    if (src.indexOf('// ==UserScript==') !== 0) throw new Error('bad boot seal prefix');
    return src;
  } catch (e) {
    console.error('[v9.6][CRITICAL] Giai ma LOADER_BOOT_SRC that bai: ' + (e && e.message || e));
    process.exit(1);
  }
})();


const LOADER_BUNDLE = (function () {
  const FALLBACK = ';(function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#7f1d1d;color:#fff;display:flex;align-items:center;justify-content:center;padding:20px;font:14px/1.6 sans-serif;";d.textContent="Loader đang bảo trì, vui lòng thử lại sau.";(document.documentElement||document.body).appendChild(d);}catch(_){}})();';
  try {
    const m = /__CIPHER\s*=\s*\{"iv":"([^"]+)","data":"([^"]+)"\}/.exec(LOADER_BOOT_SRC);
    if (!m) return { ok: false, src: FALLBACK, error: "missing __CIPHER marker", bytes: 0 };
    const ct = Buffer.from(m[2], "base64");
    const tag = ct.slice(-16);
    const body = ct.slice(0, -16);
    const d = crypto.createDecipheriv('aes-256-gcm', LOADER_KEY_BUF, Buffer.from(m[1], 'base64'));
    d.setAuthTag(tag);
    const out = Buffer.concat([d.update(body), d.final()]);
    const src = out.toString("utf8");
    if (!src || src.length < 64) return { ok: false, src: FALLBACK, error: "decrypted payload too small", bytes: src.length };
    return { ok: true, src: src, error: null, bytes: src.length };
  } catch (e) {
    return { ok: false, src: FALLBACK, error: String(e && e.message || e), bytes: 0 };
  }
})();
if (LOADER_BUNDLE.ok) {
  console.log('[v9.5] Bundle loader đã được server giải mã AES-256-GCM trong RAM (' + LOADER_BUNDLE.bytes + ' bytes); khóa KHÔNG được công bố ra ngoài.');
} else {
  console.error('[v9.5][CRITICAL] Giải mã bundle loader thất bại: ' + LOADER_BUNDLE.error + ' — kiểm tra env LOADER_AES_KEY (phải khớp khóa đã mã hóa bundle).');
}
const LOADER_SEAL = (function () {
  try {
    if (!LOADER_BUNDLE.ok) return null;
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', LOADER_KEY_BUF, iv);
    const ct = Buffer.concat([c.update(LOADER_BUNDLE.src, 'utf8'), c.final(), c.getAuthTag()]);
    return { iv: iv.toString('base64'), d: ct.toString('base64') };
  } catch (e) {
    try { console.error('[v9.5.2][CRITICAL] Niêm phong bundle thất bại: ' + (e && e.message || e)); } catch (_) {}
    return null;
  }
})();
const HOOKS_EARLY_SRC_B64 = 'OyhmdW5jdGlvbiBfa3ZFYXJseUhvb2tzKCkgewogIHRyeSB7CiAgICB2YXIgX1VXID0gKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnKSA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgIHZhciBCVUYgPSBfVVcuX19rdl9xX2J1ZiB8fCAoX1VXLl9fa3ZfcV9idWYgPSBbXSk7IC8vIFt2NDFdIGdpdSBidWZmZXIgY3UsIGtob25nIHhvYSBjYXUgaG9pIE9MTSBkYSBiYXQgZHVvYwogICAgdmFyIFFfS0VZUyA9IFsnZ2V0LXF1ZXN0aW9uLW9mLWlkcycsICdnZXQtcXVlc3Rpb24nLCAnZ2V0LXRlc3QnXTsKICAgIGZ1bmN0aW9uIF9rdklzUSh1KSB7CiAgICAgIHZhciBzID0gU3RyaW5nKHUgfHwgIiIpOwogICAgICByZXR1cm4gUV9LRVlTLnNvbWUoZnVuY3Rpb24oaykgeyByZXR1cm4gcy5pbmRleE9mKGspID49IDA7IH0pOwogICAgfQogICAgdmFyIF9rWE8gPSBfVVcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICB2YXIgX2tYUyA9IF9VVy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgIF9VVy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbiA9IGZ1bmN0aW9uKG0sIHUpIHsKICAgICAgdGhpcy5fX2t2VSA9IFN0cmluZyh1IHx8ICIiKTsKICAgICAgcmV0dXJuIF9rWE8uYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgIH07CiAgICB0cnkgeyBfVVcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4uX19rdk93biA9IHRydWU7IH0gY2F0Y2goXykge30KICAgIF9VVy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKCkgewogICAgICBpZiAoX2t2SXNRKHRoaXMuX19rdlUpKSB7CiAgICAgICAgdmFyIF9zZWxmID0gdGhpczsKICAgICAgICB0aGlzLmFkZEV2ZW50TGlzdGVuZXIoJ2xvYWRlbmQnLCBmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGlmIChfc2VsZi5zdGF0dXMgPT09IDIwMCAmJiBfc2VsZi5yZXNwb25zZVRleHQpIHsKICAgICAgICAgICAgICB2YXIgaXRlbSA9IHsgdXJsOiBfc2VsZi5yZXNwb25zZVVSTCB8fCBfc2VsZi5fX2t2VSwgdGV4dDogX3NlbGYucmVzcG9uc2VUZXh0IH07CiAgICAgICAgICAgICAgQlVGLnB1c2goaXRlbSk7CiAgICAgICAgICAgICAgdHJ5IHsgX1VXLmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCdfX2t2X3FkYXRhJywgeyBkZXRhaWw6IGl0ZW0gfSkpOyB9IGNhdGNoKF8pIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2goZSkge30KICAgICAgICB9LCB7IG9uY2U6IHRydWUgfSk7CiAgICAgIH0KICAgICAgcmV0dXJuIF9rWFMuYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgIH07CiAgICB0cnkgeyBfVVcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQuX19rdk93biA9IHRydWU7IH0gY2F0Y2goXykge30KICAgIGlmIChfVVcuZmV0Y2gpIHsKICAgICAgdmFyIF9rRiA9IF9VVy5mZXRjaDsKICAgICAgX1VXLmZldGNoID0gYXN5bmMgZnVuY3Rpb24oKSB7CiAgICAgICAgdmFyIGFyZ3MgPSBhcmd1bWVudHM7CiAgICAgICAgdmFyIHJlcyA9IGF3YWl0IF9rRi5hcHBseSh0aGlzLCBhcmdzKTsKICAgICAgICB0cnkgewogICAgICAgICAgdmFyIHUgPSB0eXBlb2YgYXJnc1swXSA9PT0gJ3N0cmluZycgPyBhcmdzWzBdIDogKChhcmdzWzBdICYmIGFyZ3NbMF0udXJsKSB8fCAocmVzICYmIHJlcy51cmwpIHx8ICcnKTsKICAgICAgICAgIGlmIChfa3ZJc1EodSkpIHsKICAgICAgICAgICAgcmVzLmNsb25lKCkudGV4dCgpLnRoZW4oZnVuY3Rpb24odCkgewogICAgICAgICAgICAgIGlmICh0KSB7CiAgICAgICAgICAgICAgICB2YXIgaXRlbSA9IHsgdXJsOiB1LCB0ZXh0OiB0IH07CiAgICAgICAgICAgICAgICBCVUYucHVzaChpdGVtKTsKICAgICAgICAgICAgICAgIHRyeSB7IF9VVy5kaXNwYXRjaEV2ZW50KG5ldyBDdXN0b21FdmVudCgnX19rdl9xZGF0YScsIHsgZGV0YWlsOiBpdGVtIH0pKTsgfSBjYXRjaChfKSB7fQogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSkuY2F0Y2goZnVuY3Rpb24oKSB7fSk7CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaChlKSB7fQogICAgICAgIHJldHVybiByZXM7CiAgICAgIH07CiAgICAgIHRyeSB7IF9VVy5mZXRjaC5fX2t2T3duID0gdHJ1ZTsgfSBjYXRjaChfKSB7fQogICAgfQogIH0gY2F0Y2goZSkgeyAgIH0KfSkoKTs=';
const HOOKS_SRC = (function () {
  try { return Buffer.from(HOOKS_EARLY_SRC_B64 || '', 'base64').toString('utf8'); } catch (_) { return ''; }
})();
const HOOKS_SEAL = (function () {
  try {
    if (!HOOKS_SRC || !LOADER_BUNDLE.ok) return null;
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', LOADER_KEY_BUF, iv);
    const ct = Buffer.concat([c.update(HOOKS_SRC, 'utf8'), c.final(), c.getAuthTag()]);
    return { iv: iv.toString('base64'), d: ct.toString('base64') };
  } catch (e) {
    try { console.error('[v52][CRITICAL] Niêm phong early-hooks thất bại: ' + (e && e.message || e)); } catch (_) {}
    return null;
  }
})();
function hmacHex(s) {
  return crypto.createHmac('sha256', SECRET).update(s).digest('hex');
}
function computeApiPrefix(sec) {
  return '/' + crypto.createHmac('sha256', sec).update('godmode:api:prefix:v4').digest('hex').slice(0, 12);
}
let API_PREFIX = computeApiPrefix(SECRET);
app.use((req, res, next) => {
  try {
    if (req.path && req.path.indexOf(API_PREFIX) === 0) {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Referrer-Policy', 'no-referrer');
    }
  } catch (_) {}
  next();
});
if (SECRET === DEFAULT_SECRET) {
  console.error('[31m[SECURITY CRITICAL — v10] BAN DANG DUNG SECRET MAC DINH DA ROI ROI (co trong tat ca file dumper)! Dat env GODMODE_SECRET (64 hex ngau nhien) tren Vercel NGAY, va cap nhat API_SECRET trong loader Payload_v9.js cho khop.[0m');
  console.error('[31m[SECURITY] Key OLM-UPJO-GXYC-USLC-ER2O va HWID HW2334B90D da xuat hien trong dumper — xem xet revokle key do bang env BANNED_KEYS hoac admin panel.[0m');
}
if (process.env.NODE_ENV === 'production' && process.env.ADMIN_REQUIRE_SECURE === '1') {
  const problems = [];
  if (SECRET === DEFAULT_SECRET) problems.push('GODMODE_SECRET (đang mặc định)');
  if (!process.env.ADMIN_PASS_HASH && !process.env.ADMIN_PASS) problems.push('ADMIN_PASS / ADMIN_PASS_HASH (đang mặc định 120510@)');
  if (USING_DEFAULT_LOADER_KEY) problems.push('LOADER_AES_KEY (khóa loader mặc định, đã lộ trong bản dump cũ)');
  if (problems.length) {
    console.error('[FATAL SECURITY] Production thiếu: ' + problems.join(', ') + '. Từ chối khởi động.');
    process.exit(1);
  }
} else if (SECRET === DEFAULT_SECRET || !process.env.ADMIN_PASS_HASH && !process.env.ADMIN_PASS) {
  console.warn('[33m[SECURITY][v38.1] Đang dùng cấu hình mặc định (secret/admin pass). Đặt GODMODE_SECRET, ADMIN_PASS trước khi public.[0m');
}
const CONNECTOR_MODULE_EMBEDDED_B64 = 'Y29uc3QgU0VSVkVSX0JBU0UgPSAnaHR0cHM6Ly9tb2RnYW1lLnZlcmNlbC5hcHAnOwpjb25zdCBBUElfU0VDUkVUID0gJ2E3ZjNjOWUxYjJkNDg1MDZmYWUxYzdkM2I5ZjBlMmE0YzZkOGYxYTNiNWU3YzlkMGYyYTRjNmU4YjFkM2Y1YTcnOwpjb25zdCBSRVFVRVNUX0VOQ1JZUFRJT04gPSB0cnVlOwooZnVuY3Rpb24oKSB7CiAgJ3VzZSBzdHJpY3QnOwogIGNvbnN0IF9fdGxFbmMgPSBuZXcgVGV4dEVuY29kZXIoKSwgX190bERlYyA9IG5ldyBUZXh0RGVjb2RlcigpLCBfX2Nvbm5EZXJpdmVNZW1vID0geyBrOiAnJywgdjogbnVsbCB9OwogIGNvbnN0IElDT05TID0gewogICAgbGlnaHRuaW5nOiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMTMgMiAzIDE0aDlsLTEgOCAxMC0xMmgtOWwxLTh6Ii8+PC9zdmc+JywKICAgIHJvY2tldDogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHBhdGggZD0iTTQuNSAxNi41Yy0xLjUgMS4yNi0yIDUtMiA1czMuNzQtLjUgNS0yYy43MS0uODQuNy0yLjEzLS4wOS0yLjkxYTIuMTggMi4xOCAwIDAgMC0yLjkxLS4wOXoiLz48cGF0aCBkPSJtMTIgMTUtMy0zYTIyIDIyIDAgMCAxIDItMy45NUExMi44OCAxMi44OCAwIDAgMSAyMiAyYzAgMi43Mi0uNzggNy41LTYgMTFhMjIuMzUgMjIuMzUgMCAwIDEtNCAyeiIvPjxwYXRoIGQ9Ik05IDEySDRzLjU1LTMuMDMgMi00YzEuNjItMS4wOCA1IDAgNSAwIi8+PHBhdGggZD0iTTEyIDE1djVzMy4wMy0uNTUgNC0yYzEuMDgtMS42MiAwLTUgMC01Ii8+PC9zdmc+JywKICAgIGRpYW1vbmQ6ICc8c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwYXRoIGQ9Ik02IDNoMTJsNCA2LTEwIDEzTDIgOXoiLz48cGF0aCBkPSJNMTEgMyA4IDlsNCAxMyA0LTEzLTMtNiIvPjxwYXRoIGQ9Ik0yIDloMjAiLz48L3N2Zz4nLAogICAga2V5OiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48Y2lyY2xlIGN4PSI3LjUiIGN5PSIxNS41IiByPSI1LjUiLz48cGF0aCBkPSJtMjEgMi05LjYgOS42Ii8+PHBhdGggZD0ibTE1LjUgNy41IDMgM0wyMiA3bC0zLTMiLz48L3N2Zz4nLAogICAgZmxhbWU6ICc8c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwYXRoIGQ9Ik04LjUgMTQuNUEyLjUgMi41IDAgMCAwIDExIDEyYzAtMS4zOC0uNS0yLTEtMy0xLjA3Mi0yLjE0My0uMjI0LTQuMDU0IDItNiAuNSAyLjUgMiA0LjkgNCA2LjUgMiAxLjYgMyAzLjUgMyA1LjVhNyA3IDAgMSAxLTE0IDBjMC0xLjE1My40MzMtMi4yOTQgMS0zYTIuNSAyLjUgMCAwIDAgMi41IDIuNXoiLz48L3N2Zz4nLAogICAgZ2VhcjogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PGNpcmNsZSBjeD0iMTIiIGN5PSIxMiIgcj0iMyIvPjxwYXRoIGQ9Ik0xOS40IDE1YTEuNjUgMS42NSAwIDAgMCAuMzMgMS44MmwuMDYuMDZhMiAyIDAgMSAxLTIuODMgMi44M2wtLjA2LS4wNmExLjY1IDEuNjUgMCAwIDAtMS44Mi0uMzMgMS42NSAxLjY1IDAgMCAwLTEgMS41MVYyMWEyIDIgMCAwIDEtNCAwdi0uMDlBMS42NSAxLjY1IDAgMCAwIDkgMTkuNGExLjY1IDEuNjUgMCAwIDAtMS44Mi4zM2wtLjA2LjA2YTIgMiAwIDEgMS0yLjgzLTIuODNsLjA2LS4wNmExLjY1IDEuNjUgMCAwIDAgLjMzLTEuODIgMS42NSAxLjY1IDAgMCAwLTEuNTEtMUgzYTIgMiAwIDAgMSAwLTRoLjA5QTEuNjUgMS42NSAwIDAgMCA0LjYgOWExLjY1IDEuNjUgMCAwIDAtLjMzLTEuODJsLS4wNi0uMDZhMiAyIDAgMSAxIDIuODMtMi44M2wuMDYuMDZhMS42NSAxLjY1IDAgMCAwIDEuODIuMzNIOWExLjY1IDEuNjUgMCAwIDAgMS0xLjUxVjNhMiAyIDAgMCAxIDQgMHYuMDlhMS42NSAxLjY1IDAgMCAwIDEgMS41MSAxLjY1IDEuNjUgMCAwIDAgMS44Mi0uMzNsLjA2LS4wNmEyIDIgMCAxIDEgMi44MyAyLjgzbC0uMDYuMDZhMS42NSAxLjY1IDAgMCAwLS4zMyAxLjgyVjlhMS42NSAxLjY1IDAgMCAwIDEuNTEgMUgyMWEyIDIgMCAwIDEgMCA0aC0uMDlhMS42NSAxLjY1IDAgMCAwLTEuNTEgMXoiLz48L3N2Zz4nLAogICAgeDogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHBhdGggZD0iTTE4IDYgNiAxOCIvPjxwYXRoIGQ9Im02IDYgMTIgMTIiLz48L3N2Zz4nLAogICAgcmVmcmVzaDogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHBhdGggZD0iTTMgMTJhOSA5IDAgMCAxIDktOSA5Ljc1IDkuNzUgMCAwIDEgNi43NCAyLjc0TDIxIDgiLz48cGF0aCBkPSJNMjEgM3Y1aC01Ii8+PHBhdGggZD0iTTIxIDEyYTkgOSAwIDAgMS05IDkgOS43NSA5Ljc1IDAgMCAxLTYuNzQtMi43NEwzIDE2Ii8+PHBhdGggZD0iTTggMTZIM3Y1Ii8+PC9zdmc+JywKICAgIGNoZWNrOiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMjAgNiA5IDE3bC01LTUiLz48L3N2Zz4nLAogICAgc2VhcmNoOiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48Y2lyY2xlIGN4PSIxMSIgY3k9IjExIiByPSI4Ii8+PHBhdGggZD0ibTIxIDIxLTQuMy00LjMiLz48L3N2Zz4nLAogICAgbG9jazogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHJlY3Qgd2lkdGg9IjE4IiBoZWlnaHQ9IjExIiB4PSIzIiB5PSIxMSIgcng9IjIiIHJ5PSIyIi8+PHBhdGggZD0iTTcgMTFWN2E1IDUgMCAwIDEgMTAgMHY0Ii8+PC9zdmc+JywKICAgIGNsb2NrOiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48Y2lyY2xlIGN4PSIxMiIgY3k9IjEyIiByPSIxMCIvPjxwb2x5bGluZSBwb2ludHM9IjEyIDYgMTIgMTIgMTYgMTQiLz48L3N2Zz4nLAogICAgYWxhcm06ICc8c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTMiIHI9IjgiLz48cGF0aCBkPSJNMTIgOXY0bDIgMiIvPjxwYXRoIGQ9Ik01IDMgMiA2Ii8+PHBhdGggZD0ibTIyIDYtMy0zIi8+PC9zdmc+JywKICAgIHRhcmdldDogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PGNpcmNsZSBjeD0iMTIiIGN5PSIxMiIgcj0iMTAiLz48Y2lyY2xlIGN4PSIxMiIgY3k9IjEyIiByPSI2Ii8+PGNpcmNsZSBjeD0iMTIiIGN5PSIxMiIgcj0iMiIvPjwvc3ZnPicsCiAgICBzdGFyOiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cG9seWdvbiBwb2ludHM9IjEyIDIgMTUuMDkgOC4yNiAyMiA5LjI3IDE3IDE0LjE0IDE4LjE4IDIxLjAyIDEyIDE3Ljc3IDUuODIgMjEuMDIgNyAxNC4xNCAyIDkuMjcgOC45MSA4LjI2IDEyIDIiLz48L3N2Zz4nLAogICAgY2FwOiAnPHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMjIgMTAgMTIgNSAyIDEwbDEwIDUgMTAtNVoiLz48cGF0aCBkPSJNNiAxMnY1YzAgMSAyIDMgNiAzczYtMiA2LTN2LTUiLz48L3N2Zz4nLAogICAgcGxheTogJzxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHBvbHlnb24gcG9pbnRzPSI2IDMgMjAgMTIgNiAyMSA2IDMiLz48L3N2Zz4nCiAgfTsKCiAgZnVuY3Rpb24gX25hdGl2ZVhocihkKSB7CiAgICByZXR1cm4gbmV3IFByb21pc2UoZnVuY3Rpb24ocmVzb2x2ZSwgcmVqZWN0KSB7CiAgICAgIGQgPSBkIHx8IHt9OwogICAgICB2YXIgY3RybCA9IG51bGwsIHRtbyA9IG51bGw7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKHR5cGVvZiBBYm9ydENvbnRyb2xsZXIgIT09ICd1bmRlZmluZWQnKSBjdHJsID0gbmV3IEFib3J0Q29udHJvbGxlcigpOwogICAgICAgIGlmIChkLnRpbWVvdXQpIHRtbyA9IHNldFRpbWVvdXQoZnVuY3Rpb24oKSB7CiAgICAgICAgICB0cnkgeyBpZiAoY3RybCkgY3RybC5hYm9ydCgpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgaWYgKHR5cGVvZiBkLm9udGltZW91dCA9PT0gJ2Z1bmN0aW9uJykgeyB0cnkgeyBkLm9udGltZW91dCh7IGVycm9yOiAnVGltZW91dCcgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIHJlamVjdChuZXcgRXJyb3IoJ1RpbWVvdXQnKSk7CiAgICAgICAgfSwgZC50aW1lb3V0KTsKICAgICAgICB2YXIgb3B0cyA9IHsgbWV0aG9kOiBkLm1ldGhvZCB8fCAnR0VUJywgaGVhZGVyczogZC5oZWFkZXJzIHx8IHt9LCBjcmVkZW50aWFsczogJ29taXQnLCBjYWNoZTogJ25vLXN0b3JlJywgbW9kZTogJ2NvcnMnIH07CiAgICAgICAgaWYgKGN0cmwpIG9wdHMuc2lnbmFsID0gY3RybC5zaWduYWw7CiAgICAgICAgaWYgKGQuZGF0YSAhPT0gdW5kZWZpbmVkICYmIGQuZGF0YSAhPT0gbnVsbCkgb3B0cy5ib2R5ID0gZC5kYXRhOwogICAgICAgIGZldGNoKGQudXJsLCBvcHRzKS50aGVuKGZ1bmN0aW9uKHIpIHsKICAgICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgICAgcmV0dXJuIHIudGV4dCgpLnRoZW4oZnVuY3Rpb24odCkgewogICAgICAgICAgICB2YXIgb3V0ID0geyBzdGF0dXM6IHIuc3RhdHVzLCByZXNwb25zZVRleHQ6IHQsIHJlc3BvbnNlOiB0LCByZWFkeVN0YXRlOiA0LCBmaW5hbFVybDogci51cmwgfTsKICAgICAgICAgICAgaWYgKHR5cGVvZiBkLm9ubG9hZCA9PT0gJ2Z1bmN0aW9uJykgeyB0cnkgeyBkLm9ubG9hZChvdXQpOyB9IGNhdGNoIChfKSB7fSB9CiAgICAgICAgICAgIHJlc29sdmUob3V0KTsKICAgICAgICAgIH0pOwogICAgICAgIH0pLmNhdGNoKGZ1bmN0aW9uKGVycikgewogICAgICAgICAgaWYgKHRtbykgY2xlYXJUaW1lb3V0KHRtbyk7CiAgICAgICAgICBjb25zdCBtc2cgPSBTdHJpbmcoZXJyICYmIGVyci5tZXNzYWdlIHx8IGVycik7CiAgICAgICAgICBpZiAodHlwZW9mIGQub25lcnJvciA9PT0gJ2Z1bmN0aW9uJykgeyB0cnkgeyBkLm9uZXJyb3IoeyBlcnJvcjogbXNnIH0pOyB9IGNhdGNoIChfKSB7fSB9CiAgICAgICAgICByZWplY3QobmV3IEVycm9yKG1zZykpOwogICAgICAgIH0pOwogICAgICB9IGNhdGNoIChlcnIpIHsKICAgICAgICBpZiAodG1vKSBjbGVhclRpbWVvdXQodG1vKTsKICAgICAgICBjb25zdCBtc2cyID0gU3RyaW5nKGVyciAmJiBlcnIubWVzc2FnZSB8fCBlcnIpOwogICAgICAgIGlmICh0eXBlb2YgZC5vbmVycm9yID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25lcnJvcih7IGVycm9yOiBtc2cyIH0pOyB9IGNhdGNoIChfKSB7fSB9CiAgICAgICAgcmVqZWN0KG5ldyBFcnJvcihtc2cyKSk7CiAgICAgIH0KICAgIH0pOwogIH0KICBmdW5jdGlvbiBfcmVzb2x2ZVhocigpIHsKICAgIHRyeSB7IGlmICh0eXBlb2YgR01feG1saHR0cFJlcXVlc3QgPT09ICdmdW5jdGlvbicpIHJldHVybiBHTV94bWxodHRwUmVxdWVzdDsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGlmICh0eXBlb2YgR00gIT09ICd1bmRlZmluZWQnICYmIEdNICYmIHR5cGVvZiBHTS54bWxIdHRwUmVxdWVzdCA9PT0gJ2Z1bmN0aW9uJykgcmV0dXJuIGZ1bmN0aW9uKGQpIHsgcmV0dXJuIEdNLnhtbEh0dHBSZXF1ZXN0KGQpOyB9OyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgaWYgKHR5cGVvZiB3aW5kb3cgIT09ICd1bmRlZmluZWQnICYmIHR5cGVvZiB3aW5kb3cuX190bEZldGNoWGhyID09PSAnZnVuY3Rpb24nKSByZXR1cm4gd2luZG93Ll9fdGxGZXRjaFhocjsgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBfbmF0aXZlWGhyOwogIH0KICB2YXIgX3hockltcGwgPSBfcmVzb2x2ZVhocigpOwogIGZ1bmN0aW9uIF94aHJDYWxsKG9wdHMpIHsKICAgIHRyeSB7IHJldHVybiBfeGhySW1wbChvcHRzKTsgfSBjYXRjaCAoXykgeyByZXR1cm4gX25hdGl2ZVhocihvcHRzKTsgfQogIH0KICBjb25zdCBMU19LRVkgPSAnX3RsX2Nvbm5fa2V5JzsKICBjb25zdCBMU19UWVBFID0gJ190bF9jb25uX3R5cGUnOwogIGNvbnN0IExTX0VYUCA9ICdfdGxfY29ubl9leHAnOwogIGNvbnN0IExTX01BSU5fT0sgPSAnX3RsX21haW5fb2snOwogIGNvbnN0IExTX1RIRU1FX0tFWSA9ICdfdGllcF90aGVtZSc7CiAgY29uc3QgQ0FDSEVfU0NIRU1BID0gJ2dvZC12NTUnOwogIGZ1bmN0aW9uIF9taWdyYXRlQ29kZUNhY2hlcygpIHsKICAgIHRyeSB7CiAgICAgIGlmIChsb2NhbFN0b3JhZ2UuZ2V0SXRlbSgnX3RsX2NhY2hlX3NjaGVtYScpID09PSBDQUNIRV9TQ0hFTUEpIHJldHVybjsKICAgICAgWydfdGxfbWVudV9lbmNfdjEnLCAnX3RsX21lbnVfZW5jX3YyJywgJ190bF9tZW51X2VuY192MycsICdfdGxfbWVudV9lbmNfdjQnLCAnX3RsX2hvb2tfc3JjX3YxJywgJ190bF9ob29rX3NyY192MiddLmZvckVhY2goZnVuY3Rpb24gKGspIHsgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oayk7IH0gY2F0Y2ggKF8pIHt9IH0pOwogICAgICB0cnkgeyBsb2NhbFN0b3JhZ2Uuc2V0SXRlbSgnX3RsX2NhY2hlX3NjaGVtYScsIENBQ0hFX1NDSEVNQSk7IH0gY2F0Y2ggKF8pIHt9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfZXhwTXModikgewogICAgaWYgKCF2KSByZXR1cm4gMDsKICAgIGxldCBuID0gdHlwZW9mIHYgPT09ICdudW1iZXInID8gdiA6IERhdGUucGFyc2UoU3RyaW5nKHYpKTsKICAgIGlmIChpc05hTihuKSkgewogICAgICBjb25zdCBtID0gU3RyaW5nKHYpLnRyaW0oKS5tYXRjaCgvXihcZHsxLDJ9KVwvKFxkezEsMn0pXC8oXGR7NH0pKD86WyBdKFxkezEsMn0pOihcZHsxLDJ9KSg/OjooXGR7MSwyfSkpPyk/JC8pOwogICAgICBpZiAobSkgbiA9IG5ldyBEYXRlKCttWzNdLCArbVsyXSAtIDEsICttWzFdLCArKG1bNF0gfHwgMjMpLCArKG1bNV0gfHwgNTkpLCArKG1bNl0gfHwgNTkpKS5nZXRUaW1lKCk7CiAgICB9CiAgICBpZiAoaXNOYU4obikgfHwgbiA8PSAwKSByZXR1cm4gMDsKICAgIGlmIChuIDwgMWUxMCkgbiAqPSAxMDAwOwogICAgcmV0dXJuIG47CiAgfQogIGNvbnN0IFVJX1RIRU1FX0lEUyA9IFsgJ2RlZmF1bHQnIF07CiAgZnVuY3Rpb24gX3RsR2V0VGhlbWUoKSB7IHJldHVybiAnZGVmYXVsdCc7IH0KICBmdW5jdGlvbiBfdGxTZXRUaGVtZSgpIHsgdHJ5IHsgbG9jYWxTdG9yYWdlLnNldEl0ZW0oTFNfVEhFTUVfS0VZLCAnZGVmYXVsdCcpOyB9IGNhdGNoIChfKSB7fSB9CiAgbGV0IENVUlJFTlRfS0VZID0gbnVsbDsKICBsZXQgS0VZX1NUQVRVUyA9IHsKICAgIHZhbGlkOiBmYWxzZSwKICAgIHR5cGU6IG51bGwsCiAgICBleHBpcmVzX2F0OiBudWxsCiAgfTsKICBsZXQgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICBjb25zdCBTRVNTSU9OID0gewogICAgcmF3X3F1ZXN0aW9uczogW10sCiAgICBtZXRhOiB7CiAgICAgIGlkX3VzZXI6IG51bGwsCiAgICAgIGlkX2NhdGU6IG51bGwsCiAgICAgIGlkX2NvdXJzZXdhcmU6IG51bGwsCiAgICAgIGlkX3NjaG9vbDogbnVsbCwKICAgICAgaWRfZ3JvdXA6IG51bGwsCiAgICAgIGNzcmZfdG9rZW46IG51bGwsCiAgICAgIHN1YmplY3RfbmFtZTogbnVsbCwKICAgICAgZXhlcmNpc2VfdGl0bGU6IG51bGwsCiAgICAgIHN1YmplY3RfaWQ6IG51bGwKICAgIH0sCiAgICBhdXRvX21vZGU6ICdwcmFjdGljZScsCiAgICB2aWRlb19sZW5ndGg6IDkwMCwKICAgIGJhbmtBbnN3ZXJzOiBbXSwKICAgIGFuc0ZpbGVBbnN3ZXJzOiBbXSwKICAgIGNsaWVudERlY29kZTogdHJ1ZQogIH07CiAgbGV0IF9sYXN0T2xtVXNlciA9ICcnOwogIGxldCBfYW5uU2VlblRzID0gMDsgCiAgbGV0IF9sb2dvV2F0Y2hlck9uID0gZmFsc2U7CiAgbGV0IF9zdGF0V2F0Y2hlck9uID0gZmFsc2U7CiAgbGV0IF9hY2NvdW50V2F0Y2hlck9uID0gZmFsc2U7CiAgZnVuY3Rpb24gX3NldFFDb3VudChuKSB7CiAgICB0cnkgewogICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1xY291bnQnKTsKICAgICAgaWYgKGVsKSBlbC50ZXh0Q29udGVudCA9IFN0cmluZyhuIHx8IDApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3JlZnJlc2hRQ291bnQoKSB7CiAgICB0cnkgewogICAgICBjb25zdCByYXcgPSAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zIHx8IFtdKS5sZW5ndGg7CiAgICAgIGNvbnN0IGJhbmsgPSAoU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSkubGVuZ3RoOwogICAgICBjb25zdCBhbnNmID0gKFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgfHwgW10pLmxlbmd0aDsKICAgICAgX3NldFFDb3VudChyYXcgfHwgTWF0aC5tYXgoYmFuaywgYW5zZikgfHwgMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBzZXRJbnRlcnZhbChfcmVmcmVzaFFDb3VudCwgMjUwMCk7CiAgbGV0IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7CiAgbGV0IF9iYW5rUmV0cnkgPSAwOwogIGxldCBDVVJSRU5UX1RIRU1FID0gJ2RlZmF1bHQnOwogIGZ1bmN0aW9uIGlzUHJlbWl1bUtleSgpIHsKICAgIGNvbnN0IHQgPSAoS0VZX1NUQVRVUy50eXBlIHx8IF9zTFMuZ2V0KExTX1RZUEUpIHx8ICcnKS50b1N0cmluZygpLnRvVXBwZXJDYXNlKCk7CiAgICByZXR1cm4gdCA9PT0gJ1BSRU1JVU0nIHx8IHQgPT09ICdWSVAnIHx8IHQgPT09ICdVTkxJTUlURUQnOwogIH0KICBmdW5jdGlvbiBoYW5kbGVPbG1NaXNtYXRjaChzZXJ2ZXJPbG0sIGN1cnJlbnRPbG0pIHsKICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19UWVBFKTsKICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICB0cnkgeyBfc0xTLmRlbChMU19NQUlOX09LKTsgfSBjYXRjaCAoXykge30KICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgIHZhbGlkOiBmYWxzZSwKICAgICAgdHlwZTogbnVsbCwKICAgICAgZXhwaXJlc19hdDogbnVsbAogICAgfTsKICAgIF9zZWNTZXNzaW9uID0gewogICAgICB0b2tlbjogbnVsbCwKICAgICAgZXhwOiAwLAogICAgICBmcEhhc2g6IG51bGwsCiAgICAgIHNlcTogMQogICAgfTsKICAgIENVUlJFTlRfREVWSUNFID0gJyc7CiAgICB0cnkgeyBfcHVyZ2VNYWluVUkoKTsgfSBjYXRjaCAoXykge30KICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgIGljb246ICfwn5qrJywKICAgICAgdGl0bGU6ICdUw4BJIEtIT+G6ok4gT0xNIEtIw5RORyBLSOG7mlAhJywKICAgICAgbGluZXM6IFsgYEtleSDEkcaw4bujYyDEkcSDbmcga8O9IGNobyB0w6BpIGtob+G6o246IDxiPiR7c2VydmVyT2xtfTwvYj5gLCBgVMOgaSBraG/huqNuIE9MTSBoaeG7h24gdOG6oWk6IDxiPiR7Y3VycmVudE9sbX08L2I+YCwgYOKaoO+4jyBWdWkgbMOybmcgxJHEg25nIG5o4bqtcCDEkcO6bmcgdMOgaSBraG/huqNuIE9MTSDEkeG7gyBz4butIGThu6VuZyBrZXkgbsOgeSxgLCBgaG/hurdjIGxpw6puIGjhu4cgYWRtaW4gxJHhu4MgxJHGsOG7o2MgaOG7lyB0cuG7oyFgIF0sCiAgICAgIG9uT2s6ICgpID0+IGJ1aWxkTG9ja1NjcmVlbign4pqg77iPIFTDoGkga2hv4bqjbiBPTE0ga2jDtG5nIGto4bubcCB24bubaSBrZXkgxJHDoyDEkcSDbmcga8O9IScpCiAgICB9KTsKICB9CiAgZnVuY3Rpb24gZ2V0VGhlbWVDb2xvcnModGhlbWUpIHsKICAgIGNvbnN0IFQgPSB7CiAgICAgIGRlZmF1bHQ6IHsKICAgICAgICBjMTogJyM1YjRmZDYnLAogICAgICAgIGMyOiAnIzI1NjNlYicsCiAgICAgICAgYmdPdmVybGF5OiAncmdiYSgyMzgsMjQwLDI0OSwwLjg2KScsCiAgICAgICAgYmdQYW5lbDogJ3JnYmEoMjU1LDI1NSwyNTUsMC45ODUpJywKICAgICAgICBib3JkZXI6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMjgpJywKICAgICAgICBib3JkZXJTdHJvbmc6ICdyZ2JhKDEwOSw5MiwyMjQsMC41NSknLAogICAgICAgIGJvcmRlclN1YnRsZTogJ3JnYmEoMTI0LDEwOCwyNDAsMC4xNCknLAogICAgICAgIGhlYWRlckJnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjZjRmMmZmIDAlLCNlOWYxZmYgMTAwJSknLAogICAgICAgIGdsb3dDb2xvcjogJ3JnYmEoMTI0LDEwOCwyNDAsMC4yMCknLAogICAgICAgIGdsb3dTdHJvbmc6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuNDIpJywKICAgICAgICBnbG93TWlkOiAncmdiYSgxMjQsMTA4LDI0MCwwLjE0KScsCiAgICAgICAgZ2xvd1N1YnRsZTogJ3JnYmEoMTI0LDEwOCwyNDAsMC4wOCknLAogICAgICAgIGdsb3dQdWxzZTogJ3JnYmEoMTI0LDEwOCwyNDAsMC4zMiknLAogICAgICAgIGlucHV0Qm9yZGVyOiAncmdiYSgxMjQsMTA4LDI0MCwwLjQ1KScsCiAgICAgICAgaW5wdXRDb2xvcjogJyMzMzJmN2EnLAogICAgICAgIG9sbUxvZ0NvbG9yOiAnI2M3ZDlmZicsCiAgICAgICAgZmlyZVRleHQ6ICcjZmZmZmZmJywKICAgICAgICBmbG9hdEdyYWRpZW50OiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjN2M2Y2YwLCM0ZjgzZTgpJywKICAgICAgICBicmFuZEdyYWRpZW50OiAnbGluZWFyLWdyYWRpZW50KDkwZGVnLCM3YzZjZjAsIzRmODNlOCwjN2M2Y2YwKScsCiAgICAgICAgc3RhdHVzQm9yZGVyOiAncmdiYSgxMjQsMTA4LDI0MCwwLjIyKScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMDcpJywKICAgICAgICBwYW5lbEluc2V0OiAncmdiYSgxMjQsMTA4LDI0MCwwLjA2KScsCiAgICAgICAgc2VsZWN0Qm9yZGVyOiAncmdiYSgxMjQsMTA4LDI0MCwwLjI4KScsCiAgICAgICAgY29uc29sZUJvcmRlcjogJ3JnYmEoMTI0LDEwOCwyNDAsMC4yMiknLAogICAgICAgIGZ4Q1NTOiAnJywKICAgICAgICBwYW5lbEV4dHJhOiAnJywKICAgICAgICB0ZXh0OiAnIzIzMmE1MicsCiAgICAgICAgdGV4dFN0cm9uZzogJyMzMzJmN2EnLAogICAgICAgIHRleHRNdXRlZDogJyM1NjUwYTgnLAogICAgICAgIGlucHV0Qmc6ICcjZmZmZmZmJywKICAgICAgICBjb25zb2xlVGV4dDogJyNmMmY3ZmYnLAogICAgICAgIHRoZW1lTGFiZWw6ICfwn5S1IE9MTSBCbHVlIChTw6FuZyknLAogICAgICAgIHByZXZpZXdCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2ZmZmZmZiwjZGZlNmZmKScsCiAgICAgICAgcHJldmlld0JvcmRlcjogJ3JnYmEoMTA5LDkyLDIyNCwwLjU1KScsCiAgICAgICAgcHJldmlld1RleHQ6ICcjNWI0ZmQ2JwogICAgICB9LAogICAgfTsKICAgIHJldHVybiBUW3RoZW1lXSB8fCBULmRlZmF1bHQ7CiAgfQogIGZ1bmN0aW9uIGdldExvY2tTY3JlZW5TdHlsZXMoKSB7CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgcmV0dXJuIGAKICAgICAgICAgICAgQGltcG9ydCB1cmwoJ2h0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20vY3NzMj9mYW1pbHk9T3JiaXRyb246d2dodEA0MDA7NzAwOzkwMCZmYW1pbHk9U2hhcmUrVGVjaCtNb25vJmZhbWlseT1SYWpkaGFuaTp3Z2h0QDQwMDs2MDA7NzAwJmRpc3BsYXk9c3dhcCcpOwogICAgICAgICAgICAjdGwtY29ubi1vdmVybGF5IHsgcG9zaXRpb246Zml4ZWQ7dG9wOjA7bGVmdDowO3dpZHRoOjEwMHZ3O2hlaWdodDoxMDB2aDtiYWNrZ3JvdW5kOiR7dGMuYmdPdmVybGF5fTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigxNnB4KTt6LWluZGV4OjIxNDc0ODM2NDc7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjsgfQogICAgICAgICAgICAjdGwtY29ubi1wYW5lbCB7IHdpZHRoOjU0MHB4O21heC13aWR0aDo5NXZ3O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3Ryb25nfTtib3JkZXItcmFkaXVzOjE2cHg7Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOSksMCAwIDMwcHggJHt0Yy5nbG93Q29sb3J9O292ZXJmbG93OmhpZGRlbjthbmltYXRpb246dGxGYWRlSW4gMC4zcyBlYXNlO3Bvc2l0aW9uOnJlbGF0aXZlOyB9CiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxGYWRlSW4geyBmcm9te29wYWNpdHk6MDt0cmFuc2Zvcm06c2NhbGUoMC45NSl9dG97b3BhY2l0eToxO3RyYW5zZm9ybTpzY2FsZSgxKX0gfQogICAgICAgICAgICAudGwtbG9jay1oZWFkZXIgeyBwYWRkaW5nOjEzcHggMThweDtiYWNrZ3JvdW5kOiR7dGMuaGVhZGVyQmd9O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2dhcDoxMHB4OyB9CiAgICAgICAgICAgIC50bC1icmFuZC1uYW1lIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMXB4O2ZvbnQtd2VpZ2h0OjcwMDtiYWNrZ3JvdW5kOiR7dGMuYnJhbmRHcmFkaWVudH07YmFja2dyb3VuZC1zaXplOjIwMCU7LXdlYmtpdC1iYWNrZ3JvdW5kLWNsaXA6dGV4dDstd2Via2l0LXRleHQtZmlsbC1jb2xvcjp0cmFuc3BhcmVudDthbmltYXRpb246dGxTaGltbWVyIDNzIGxpbmVhciBpbmZpbml0ZTt3aGl0ZS1zcGFjZTpub3dyYXA7IH0KICAgICAgICAgICAgQGtleWZyYW1lcyB0bFNoaW1tZXIgeyAxMDAle2JhY2tncm91bmQtcG9zaXRpb246MjAwJSA1MCV9IH0KICAgICAgICAgICAgLnRsLWhlYWRlci10YWcgeyBmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjguNXB4O2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4yOCk7bGV0dGVyLXNwYWNpbmc6MS41cHg7d2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgICAgICAgICAgICN0bC1sb2NrLWJvZHkgeyBkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246cm93O21pbi1oZWlnaHQ6MjEycHg7IH0KICAgICAgICAgICAgLnRsLWxlZnQtY29sIHsgd2lkdGg6MTUwcHg7ZmxleC1zaHJpbms6MDtiYWNrZ3JvdW5kOiR7dGMucGFuZWxJbnNldH07Ym9yZGVyLXJpZ2h0OjFweCBzb2xpZCAke3RjLmJvcmRlcn07cGFkZGluZzoyMHB4IDE0cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtnYXA6MTBweDtib3gtc2l6aW5nOmJvcmRlci1ib3g7IH0KICAgICAgICAgICAgLnRsLWxvZ28geyBmb250LXNpemU6NDJweDtsaW5lLWhlaWdodDoxO2ZpbHRlcjpkcm9wLXNoYWRvdygwIDAgMTJweCAke3RjLmdsb3dNaWR9KTsgfQogICAgICAgICAgICAudGwtbGVmdC10aXRsZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6OXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTt0ZXh0LWFsaWduOmNlbnRlcjtsZXR0ZXItc3BhY2luZzoxLjJweDsgfQogICAgICAgICAgICAudGwtbGVmdC1zdWIgeyBmb250LXNpemU6OS41cHg7Y29sb3I6JHt0Yy50ZXh0TXV0ZWR9O3RleHQtYWxpZ246Y2VudGVyO2xpbmUtaGVpZ2h0OjEuNTU7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlOyB9CiAgICAgICAgICAgIC50bC1od2lkIHsgY29sb3I6JHt0Yy50ZXh0TXV0ZWR9O2ZvbnQtc2l6ZTo5cHg7d29yZC1icmVhazpicmVhay1hbGw7dGV4dC1hbGlnbjpjZW50ZXI7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2xpbmUtaGVpZ2h0OjEuNTsgfQogICAgICAgICAgICAudGwtcmlnaHQtY29sIHsgZmxleDoxO3BhZGRpbmc6MjBweCAxOHB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjEwcHg7anVzdGlmeS1jb250ZW50OmNlbnRlcjttaW4td2lkdGg6MDsgfQogICAgICAgICAgICAudGwtc3VidGl0bGUgeyBjb2xvcjoke3RjLmMxfTtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7bGV0dGVyLXNwYWNpbmc6MC40cHg7IH0KICAgICAgICAgICAgLnRsLXdhcm5pbmcgeyBjb2xvcjojZmJiZjI0O2ZvbnQtc2l6ZToxMS41cHg7YmFja2dyb3VuZDpyZ2JhKDI1MSwxOTEsMzYsMC4wOCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI1MSwxOTEsMzYsMC4yMik7cGFkZGluZzo3cHggMTBweDtib3JkZXItcmFkaXVzOjhweDtsaW5lLWhlaWdodDoxLjQ1O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTsgfQogICAgICAgICAgICAudGwtaW5wdXQgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTFweCAxNHB4O2JhY2tncm91bmQ6JHt0Yy5pbnB1dEJnfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuaW5wdXRCb3JkZXJ9O2JvcmRlci1yYWRpdXM6MTBweDtjb2xvcjoke3RjLmlucHV0Q29sb3J9O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6MTQuNXB4O3RleHQtYWxpZ246Y2VudGVyO3RyYW5zaXRpb246MC4ycztib3gtc2l6aW5nOmJvcmRlci1ib3g7b3V0bGluZTpub25lOyB9CiAgICAgICAgICAgIC50bC1pbnB1dDpmb2N1cyB7IGJvcmRlci1jb2xvcjoke3RjLmMxfTtib3gtc2hhZG93OjAgMCAwIDNweCAke3RjLmdsb3dNaWR9OyB9CiAgICAgICAgICAgIC50bC1idG4geyB3aWR0aDoxMDAlO3BhZGRpbmc6MTFweDtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjEwcHg7Y3Vyc29yOnBvaW50ZXI7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMnB4O2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzowLjNweDt0cmFuc2l0aW9uOjAuMnM7IH0KICAgICAgICAgICAgLnRsLWJ0bi11bmxvY2sgeyBiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Y29sb3I6I2ZmZjtib3gtc2hhZG93OjAgNHB4IDE2cHggJHt0Yy5nbG93Q29sb3J9OyB9CiAgICAgICAgICAgIC50bC1idG4tdW5sb2NrOmhvdmVyIHsgZmlsdGVyOmJyaWdodG5lc3MoMS4xMik7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTFweCk7Ym94LXNoYWRvdzowIDZweCAyMnB4ICR7dGMuZ2xvd1N0cm9uZ307IH0KICAgICAgICAgICAgLnRsLWJ0bi12aXAgeyBiYWNrZ3JvdW5kOnJnYmEoMTY4LDg1LDI0NywwLjA4KTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMTY4LDg1LDI0NywwLjM1KTtjb2xvcjojYzA4NGZjOyB9CiAgICAgICAgICAgIC50bC1idG4tdmlwOmhvdmVyIHsgYmFja2dyb3VuZDpyZ2JhKDE2OCw4NSwyNDcsMC4xOCk7Ym9yZGVyLWNvbG9yOnJnYmEoMTY4LDg1LDI0NywwLjYwKTsgfQogICAgICAgICAgICAjdGwtZXJyIHsgY29sb3I6I2Y4NzE3MTtmb250LXNpemU6MTEuNXB4O2Rpc3BsYXk6bm9uZTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7YmFja2dyb3VuZDpyZ2JhKDIzOSw2OCw2OCwwLjA4KTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjM5LDY4LDY4LDAuMjIpO3BhZGRpbmc6OHB4IDEwcHg7Ym9yZGVyLXJhZGl1czo4cHg7bGluZS1oZWlnaHQ6MS40NTsgfQogICAgICAgICAgICAudGwtZm9vdGVyIHsgZm9udC1zaXplOjlweDtjb2xvcjoke3RjLnRleHRNdXRlZH07Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2xpbmUtaGVpZ2h0OjEuNTt0ZXh0LWFsaWduOmNlbnRlcjsgfQogICAgICAgICAgICAke3RjLmZ4Q1NTfQogICAgICAgIGA7CiAgfQogIGZ1bmN0aW9uIGdldE1haW5VSVN0eWxlcygpIHsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICByZXR1cm4gYAogICAgICAgICAgICBAaW1wb3J0IHVybCgnaHR0cHM6Ly9mb250cy5nb29nbGVhcGlzLmNvbS9jc3MyP2ZhbWlseT1PcmJpdHJvbjp3Z2h0QDQwMDs3MDA7OTAwJmZhbWlseT1TaGFyZStUZWNoK01vbm8mZmFtaWx5PVJhamRoYW5pOndnaHRANDAwOzYwMDs3MDAmZGlzcGxheT1zd2FwJyk7CiAgICAgICAgICAgICN0bC1mbG9hdEJ0biB7IHBvc2l0aW9uOmZpeGVkO2JvdHRvbToyOHB4O3JpZ2h0OjI4cHg7d2lkdGg6NTRweDtoZWlnaHQ6NTRweDtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjUwJTtjdXJzb3I6cG9pbnRlcjt6LWluZGV4OjEwMDAwO2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtib3gtc2hhZG93OjAgMCAwIDAgJHt0Yy5nbG93U3Ryb25nfSwwIDAgMjBweCAke3RjLmdsb3dDb2xvcn0sMCA0cHggMjBweCByZ2JhKDAsMCwwLDAuNSk7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtc2l6ZToyMnB4O3RyYW5zaXRpb246dHJhbnNmb3JtIDAuMnMgZWFzZSxib3gtc2hhZG93IDAuMnMgZWFzZTthbmltYXRpb246cHVsc2VSaW5nIDIuNXMgZWFzZS1vdXQgaW5maW5pdGU7IH0KICAgICAgICAgICAgLnRsLWljbyB7IHdpZHRoOjFlbTtoZWlnaHQ6MWVtO2Rpc3BsYXk6aW5saW5lLWJsb2NrO3ZlcnRpY2FsLWFsaWduOi0wLjEyZW07ZmlsbDpub25lO3N0cm9rZTpjdXJyZW50Q29sb3I7c3Ryb2tlLXdpZHRoOjI7c3Ryb2tlLWxpbmVjYXA6cm91bmQ7c3Ryb2tlLWxpbmVqb2luOnJvdW5kO2ZsZXgtc2hyaW5rOjA7IH0KICAgICAgICAgICAgI3RsLWZsb2F0QnRuIC50bC1pY28geyB3aWR0aDoyNnB4O2hlaWdodDoyNnB4OyB9CiAgICAgICAgICAgIC50bC1icmFuZC1pY29uIC50bC1pY28geyB3aWR0aDoxOHB4O2hlaWdodDoxOHB4OyB9CiAgICAgICAgICAgICN0bC1zZXR0aW5nc0J0biAudGwtaWNvLCN0bC1jbG9zZUJ0biAudGwtaWNvLCN0bC1zb0Nsb3NlIC50bC1pY28geyB3aWR0aDoxNHB4O2hlaWdodDoxNHB4OyB9CiAgICAgICAgICAgIC50bC10YWIgLnRsLWljbyB7IHdpZHRoOjE2cHg7aGVpZ2h0OjE2cHg7IH0KICAgICAgICAgICAgLnNlY3QtdGl0bGUgLnRsLWljbyB7IHdpZHRoOjExcHg7aGVpZ2h0OjExcHg7dmVydGljYWwtYWxpZ246LTFweDsgfQogICAgICAgICAgICAuc3RhdHVzLXJvdyAudGwtaWNvIHsgd2lkdGg6MTNweDtoZWlnaHQ6MTNweDsgfQogICAgICAgICAgICAuY3RybC1sYWJlbCAudGwtaWNvIHsgd2lkdGg6MTFweDtoZWlnaHQ6MTFweDt2ZXJ0aWNhbC1hbGlnbjotMXB4OyB9CiAgICAgICAgICAgIC5jdHJsLXJvdy1pY29uIC50bC1pY28geyB3aWR0aDoxNnB4O2hlaWdodDoxNnB4OyB9CiAgICAgICAgICAgICN0bC1maXJlQnRuIC50bC1pY28geyB3aWR0aDoxNHB4O2hlaWdodDoxNHB4O3ZlcnRpY2FsLWFsaWduOi0ycHg7IH0KICAgICAgICAgICAgLnRsLWNoYW5nZS1rZXkgLnRsLWljbyB7IHdpZHRoOjEzcHg7aGVpZ2h0OjEzcHg7dmVydGljYWwtYWxpZ246LTJweDsgfQogICAgICAgICAgICAudGwtc28tdGl0bGUgLnRsLWljbyB7IHdpZHRoOjE0cHg7aGVpZ2h0OjE0cHg7dmVydGljYWwtYWxpZ246LTJweDsgfQogICAgICAgICAgICAudGwtc28tbGJsIC50bC1pY28geyB3aWR0aDoxM3B4O2hlaWdodDoxM3B4O3ZlcnRpY2FsLWFsaWduOi0ycHg7IH0KICAgICAgICAgICAgI3RsLWZsb2F0QnRuOmhvdmVyIHsgdHJhbnNmb3JtOnNjYWxlKDEuMSkgcm90YXRlKDEwZGVnKTsgfQogICAgICAgICAgICBAa2V5ZnJhbWVzIHB1bHNlUmluZyB7IDAle2JveC1zaGFkb3c6MCAwIDAgMCAke3RjLmdsb3dQdWxzZX0sMCAwIDIwcHggJHt0Yy5nbG93Q29sb3J9O30gNzAle2JveC1zaGFkb3c6MCAwIDAgMTZweCByZ2JhKDAsMCwwLDApLDAgMCAyMHB4ICR7dGMuZ2xvd0NvbG9yfTt9IDEwMCV7Ym94LXNoYWRvdzowIDAgMCAwIHJnYmEoMCwwLDAsMCksMCAwIDIwcHggJHt0Yy5nbG93Q29sb3J9O30gfQogICAgICAgICAgICBAa2V5ZnJhbWVzIGNvbm5CbGluayB7IDAlLDEwMCV7b3BhY2l0eToxfSA1MCV7b3BhY2l0eTowLjN9IH0KICAgICAgICAgICAgI3RsLXBhbmVsIHsgcG9zaXRpb246Zml4ZWQ7dG9wOjUwJTtsZWZ0OjUwJTt0cmFuc2Zvcm06dHJhbnNsYXRlKC01MCUsLTUwJSk7d2lkdGg6NDAwcHg7bWF4LXdpZHRoOjk3dnc7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JhY2tkcm9wLWZpbHRlcjpibHVyKDI0cHgpO2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJ9O2JvcmRlci1yYWRpdXM6MTZweDtib3gtc2hhZG93OjAgMjBweCA2MHB4IHJnYmEoMCwwLDAsMC44NSksaW5zZXQgMCAwIDAgMXB4ICR7dGMucGFuZWxJbnNldH07ei1pbmRleDo5OTk5O292ZXJmbG93OmhpZGRlbjtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH0KICAgICAgICAgICAgI3RsLXBhbmVsLmhpZGRlbiB7IGRpc3BsYXk6bm9uZTsgfQogICAgICAgICAgICAjdGwtcC1oZWFkZXIgeyBjdXJzb3I6bW92ZTtwYWRkaW5nOjEycHggMTVweDtiYWNrZ3JvdW5kOiR7dGMuaGVhZGVyQmd9O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO3VzZXItc2VsZWN0Om5vbmU7Z2FwOjhweDsgfQogICAgICAgICAgICAudGwtcC1icmFuZCB7IGRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjdweDttaW4td2lkdGg6MDsgfQogICAgICAgICAgICAudGwtYnJhbmQtaWNvbiB7IGRpc3BsYXk6aW5saW5lLWJsb2NrO2ZvbnQtc2l6ZToxNnB4O2xpbmUtaGVpZ2h0OjE7YW5pbWF0aW9uOnRsUm9ja2V0Qm9iIDIuNnMgZWFzZS1pbi1vdXQgaW5maW5pdGU7IH0KICAgICAgICAgICAgQGtleWZyYW1lcyB0bFJvY2tldEJvYiB7IDAlLDEwMCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoMCkgcm90YXRlKC02ZGVnKX0gNTAle3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0zcHgpIHJvdGF0ZSg2ZGVnKX0gfQogICAgICAgICAgICAudGwtcC1uYW1lIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMC41cHg7Zm9udC13ZWlnaHQ6NzAwO2JhY2tncm91bmQ6JHt0Yy5icmFuZEdyYWRpZW50fTtiYWNrZ3JvdW5kLXNpemU6MjAwJTstd2Via2l0LWJhY2tncm91bmQtY2xpcDp0ZXh0Oy13ZWJraXQtdGV4dC1maWxsLWNvbG9yOnRyYW5zcGFyZW50O2FuaW1hdGlvbjp0bFNoaW1tZXIgM3MgbGluZWFyIGluZmluaXRlO3doaXRlLXNwYWNlOm5vd3JhcDtvdmVyZmxvdzpoaWRkZW47dGV4dC1vdmVyZmxvdzplbGxpcHNpczsgfQogICAgICAgICAgICBAa2V5ZnJhbWVzIHRsU2hpbW1lciB7IDEwMCV7YmFja2dyb3VuZC1wb3NpdGlvbjoyMDAlIDUwJX0gfQogICAgICAgICAgICAudGwtYmFkZ2UgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjdweDtmb250LXdlaWdodDo5MDA7Y29sb3I6I2ZmZjtib3JkZXItcmFkaXVzOjRweDtwYWRkaW5nOjNweCA3cHg7YmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMTQpO3doaXRlLXNwYWNlOm5vd3JhcDsgfQogICAgICAgICAgICAudGwtYmFkZ2UudmlwIHsgYmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNhODU1ZjcsIzYzNjZmMSk7Ym94LXNoYWRvdzowIDAgMTBweCByZ2JhKDE2OCw4NSwyNDcsMC40KTsgfQogICAgICAgICAgICAudGwtYmFkZ2UudW5saW1pdGVkIHsgYmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNTllMGIsI2VmNDQ0NCk7Ym94LXNoYWRvdzowIDAgMTBweCByZ2JhKDI0NSwxNTgsMTEsMC40KTsgfQogICAgICAgICAgICAudGwtaGRyLXJpZ2h0IHsgZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4O2ZsZXgtc2hyaW5rOjA7IH0KICAgICAgICAgICAgLnRsLWRpdmlkZXIgeyB3aWR0aDoxcHg7aGVpZ2h0OjE2cHg7YmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMTApO2Rpc3BsYXk6aW5saW5lLWJsb2NrOyB9CiAgICAgICAgICAgICN0bC1jbG9zZUJ0biwjdGwtc2V0dGluZ3NCdG4geyB3aWR0aDoyOHB4O2hlaWdodDoyOHB4O2JvcmRlci1yYWRpdXM6NnB4O2JvcmRlcjoxcHggc29saWQgJHt0Yy5zZWxlY3RCb3JkZXJ9O2JhY2tncm91bmQ6JHt0Yy5wYW5lbEluc2V0fTtjb2xvcjoke3RjLnRleHRTdHJvbmd9O2N1cnNvcjpwb2ludGVyO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjt0cmFuc2l0aW9uOjAuMnM7Zm9udC1zaXplOjEycHg7IH0KICAgICAgICAgICAgI3RsLWNsb3NlQnRuOmhvdmVyIHsgYmFja2dyb3VuZDpyZ2JhKDIzOSw2OCw2OCwwLjE4KTtib3JkZXItY29sb3I6cmdiYSgyMzksNjgsNjgsMC40NSk7Y29sb3I6I2Y4NzE3MTsgfQogICAgICAgICAgICAjdGwtc2V0dGluZ3NCdG46aG92ZXIsI3RsLXNldHRpbmdzQnRuLmFjdGl2ZSB7IGJhY2tncm91bmQ6JHt0Yy5nbG93U3VidGxlfTtib3JkZXItY29sb3I6JHt0Yy5ib3JkZXJTdHJvbmd9O2NvbG9yOiR7dGMuYzF9OyB9CiAgICAgICAgICAgICN0bC1ib2R5IHsgZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOnJvdzsgfQogICAgICAgICAgICAucGFuZWwtbGVmdCB7IHdpZHRoOjU1JTtwYWRkaW5nOjExcHg7Ym9yZGVyLXJpZ2h0OjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6NXB4O21pbi1oZWlnaHQ6MTg1cHg7Ym94LXNpemluZzpib3JkZXItYm94O2NvbG9yOiR7dGMudGV4dH07IH0KICAgICAgICAgICAgLnBhbmVsLXJpZ2h0IHsgZmxleDoxO3BhZGRpbmc6MTFweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo5cHg7bWluLXdpZHRoOjA7Ym94LXNpemluZzpib3JkZXItYm94O2NvbG9yOiR7dGMudGV4dH07IH0KICAgICAgICAgICAgLnNlY3QtdGl0bGUgeyBmb250LXNpemU6OC41cHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMudGV4dFN0cm9uZ307dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtsZXR0ZXItc3BhY2luZzoxcHg7bWFyZ2luLWJvdHRvbTozcHg7IH0KICAgICAgICAgICAgLnN0YXR1cy1yb3cgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo1cHg7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZToxMC41cHg7Y29sb3I6JHt0Yy50ZXh0fTtsaW5lLWhlaWdodDoxLjY1O2ZsZXgtd3JhcDp3cmFwOyB9CiAgICAgICAgICAgICN0bC1sb2dib3guY29uc29sZS13cmFwIHsgZmxleDoxO21pbi1oZWlnaHQ6NjRweDttYXgtaGVpZ2h0Ojk4cHg7b3ZlcmZsb3cteTphdXRvO2JvcmRlcjoxcHggc29saWQgJHt0Yy5jb25zb2xlQm9yZGVyfTtib3JkZXItcmFkaXVzOjEwcHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLHJnYmEoMTAsMTQsMzgsMC45MikscmdiYSg4LDExLDMwLDAuODYpKTtwYWRkaW5nOjhweCA5cHg7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZToxMC41cHg7bGluZS1oZWlnaHQ6MS42Mjtjb2xvcjoke3RjLmNvbnNvbGVUZXh0fTttYXJnaW4tdG9wOjZweDt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7c2Nyb2xsYmFyLXdpZHRoOnRoaW47c2Nyb2xsYmFyLWNvbG9yOiR7dGMuZ2xvd01pZH0gdHJhbnNwYXJlbnQ7IH0KICAgICAgICAgICAgI3RsLWxvZ2JveC5jb25zb2xlLXdyYXA6Oi13ZWJraXQtc2Nyb2xsYmFyIHsgd2lkdGg6NXB4OyB9CiAgICAgICAgICAgICN0bC1sb2dib3guY29uc29sZS13cmFwOjotd2Via2l0LXNjcm9sbGJhci10aHVtYiB7IGJhY2tncm91bmQ6JHt0Yy5nbG93TWlkfTtib3JkZXItcmFkaXVzOjZweDsgfQogICAgICAgICAgICAudGwtbG9nIHsgbWFyZ2luLWJvdHRvbTozcHg7bGluZS1oZWlnaHQ6MS41O3dvcmQtYnJlYWs6YnJlYWstd29yZDtwYWRkaW5nLWxlZnQ6M3B4O2JvcmRlci1sZWZ0OjJweCBzb2xpZCB0cmFuc3BhcmVudDsgfQogICAgICAgICAgICAudGwtbG9nLm9rICAgeyBjb2xvcjojNGFkZTgwO3RleHQtc2hhZG93OjAgMCA2cHggcmdiYSg3NCwyMjIsMTI4LDAuMTYpOyB9CiAgICAgICAgICAgIC50bC1sb2cuYW5zICB7IGNvbG9yOiM3ZGQzZmM7IH0KICAgICAgICAgICAgLnRsLWxvZy5vbG0gIHsgY29sb3I6I2ZmZmZmZiAhaW1wb3J0YW50O2ZvbnQtd2VpZ2h0OjcwMDt0ZXh0LXNoYWRvdzowIDAgOHB4IHJnYmEoMjU1LDI1NSwyNTUsMC4yOCk7IH0KICAgICAgICAgICAgLnRsLWxvZy5lcnIgIHsgY29sb3I6I2ZjYTVhNTt0ZXh0LXNoYWRvdzowIDAgNnB4IHJnYmEoMjUyLDE2NSwxNjUsMC4xOCk7IH0KICAgICAgICAgICAgLnRsLWxvZy53YXJuIHsgY29sb3I6I2ZjZDM0ZDsgfQogICAgICAgICAgICAudGwtbG9nLmluZm8geyBjb2xvcjoke3RjLmMxfTsgfQogICAgICAgICAgICAuY3RybC1ncm91cCB7IGRpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjVweDsgfQogICAgICAgICAgICAuY3RybC1sYWJlbCB7IGZvbnQtc2l6ZTo4LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy50ZXh0U3Ryb25nfTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2xldHRlci1zcGFjaW5nOjAuOHB4OyB9CiAgICAgICAgICAgIC5jdHJsLXJvdyB7IGRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjhweDtiYWNrZ3JvdW5kOiR7dGMucGFuZWxJbnNldH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07Ym9yZGVyLXJhZGl1czo4cHg7cGFkZGluZzo4cHggMTBweDsgfQogICAgICAgICAgICAuY3RybC1yb3ctaWNvbiB7IGZvbnQtc2l6ZToxNHB4O2ZsZXgtc2hyaW5rOjA7d2lkdGg6MThweDt0ZXh0LWFsaWduOmNlbnRlcjsgfQogICAgICAgICAgICAjdGwtbW9kZVNlbGVjdCB7IGZsZXg6MTtiYWNrZ3JvdW5kOnRyYW5zcGFyZW50O2JvcmRlcjpub25lO2NvbG9yOiR7dGMuaW5wdXRDb2xvcn07Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxM3B4O2ZvbnQtd2VpZ2h0OjYwMDtvdXRsaW5lOm5vbmU7Y3Vyc29yOnBvaW50ZXI7cGFkZGluZzowO21pbi13aWR0aDowOyB9CiAgICAgICAgICAgICN0bC1tb2RlU2VsZWN0IG9wdGlvbiB7IGJhY2tncm91bmQ6IzBkMWEzZTtjb2xvcjojZmZmOyB9CiAgICAgICAgICAgICN0bC1nb2QtdGltZS5nb2QtaW5wdXQgeyBmbGV4OjE7YmFja2dyb3VuZDp0cmFuc3BhcmVudDtib3JkZXI6bm9uZTtjb2xvcjojZmJiZjI0O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6MTNweDtvdXRsaW5lOm5vbmU7cGFkZGluZzowO21pbi13aWR0aDowOyB9CiAgICAgICAgICAgICN0bC1nb2QtdGltZS5nb2QtaW5wdXQ6Oi13ZWJraXQtaW5uZXItc3Bpbi1idXR0b24sI3RsLWdvZC10aW1lLmdvZC1pbnB1dDo6LXdlYmtpdC1vdXRlci1zcGluLWJ1dHRvbiB7IC13ZWJraXQtYXBwZWFyYW5jZTpub25lOyB9CiAgICAgICAgICAgICN0bC1nb2QtdGFyZ2V0LXNjb3JlIHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6I2ZiYmYyNDtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEzcHg7Zm9udC13ZWlnaHQ6NjAwO291dGxpbmU6bm9uZTtjdXJzb3I6cG9pbnRlcjtwYWRkaW5nOjA7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgI3RsLWdvZC10YXJnZXQtc2NvcmUgb3B0aW9uIHsgYmFja2dyb3VuZDojMGQxYTNlO2NvbG9yOiNmZmY7IH0KICAgICAgICAgICAgI3RsLXRhYkJhciB7IGRpc3BsYXk6ZmxleDtnYXA6NnB4O3BhZGRpbmc6MTBweCAxMXB4IDA7IH0KICAgICAgICAgICAgLnRsLXRhYiB7IGZsZXg6MTtwYWRkaW5nOjhweCA2cHg7Ym9yZGVyLXJhZGl1czo4cHg7Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07YmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2NvbG9yOiR7dGMudGV4dH07Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZTo5LjVweDtmb250LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNpbmc6LjRweDtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOjAuMnM7IH0KICAgICAgICAgICAgLnRsLXRhYjpob3ZlciB7IGJvcmRlci1jb2xvcjoke3RjLmJvcmRlclN0cm9uZ307Y29sb3I6JHt0Yy5jMX07IH0KICAgICAgICAgICAgLnRsLXRhYi5hY3RpdmUgeyBiYWNrZ3JvdW5kOiR7dGMuZ2xvd1N1YnRsZX07Ym9yZGVyLWNvbG9yOiR7dGMuYm9yZGVyU3Ryb25nfTtjb2xvcjoke3RjLmMxfTsgfQogICAgICAgICAgICAudGwtcGFuZSB7IHBhZGRpbmc6MDsgfQogICAgICAgICAgICAudGwtcGFuZS5oaWRkZW4geyBkaXNwbGF5Om5vbmU7IH0KICAgICAgICAgICAgLnRsLXN1cC1jYXJkIHsgYmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5zZWxlY3RCb3JkZXJ9O2JvcmRlci1yYWRpdXM6MTBweDtwYWRkaW5nOjExcHg7bWFyZ2luOjEwcHggMTFweDsgfQogICAgICAgICAgICAudGwtc3VwLXJvdyB7IGRpc3BsYXk6ZmxleDtnYXA6OHB4O2FsaWduLWl0ZW1zOmNlbnRlcjttYXJnaW4tdG9wOjZweDsgfQogICAgICAgICAgICAudGwtc3VwLXJvdyBpbnB1dFt0eXBlPW51bWJlcl0geyBmbGV4OjE7bWluLXdpZHRoOjA7YmFja2dyb3VuZDoke3RjLmlucHV0Qmd9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5pbnB1dEJvcmRlcn07Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6JHt0Yy5pbnB1dENvbG9yfTtwYWRkaW5nOjlweCAxMHB4O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6MTNweDtvdXRsaW5lOm5vbmU7IH0KICAgICAgICAgICAgLnRsLXN1cC1zYXZlIHsgcGFkZGluZzo5cHggMTRweDtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjhweDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Y29sb3I6I2ZmZjtmb250LXdlaWdodDo3MDA7Zm9udC1zaXplOjExcHg7Y3Vyc29yOnBvaW50ZXI7d2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgICAgICAgICAgIC50bC1zdXAtdmFsIHsgZm9udC1zaXplOjExcHg7Y29sb3I6JHt0Yy5jMX07Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO21hcmdpbi10b3A6N3B4OyB9CiAgICAgICAgICAgIC50bC1lbXB0eSB7IHBhZGRpbmc6MjhweCAxNHB4O3RleHQtYWxpZ246Y2VudGVyO2NvbG9yOiR7dGMudGV4dE11dGVkfTtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEzcHg7bGluZS1oZWlnaHQ6MS44OyB9CiAgICAgICAgICAgIC5wYW5lbC1hY3Rpb24geyBwYWRkaW5nOjEwcHggMTFweDtib3JkZXItdG9wOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07IH0KICAgICAgICAgICAgI3RsLWZpcmVCdG4geyB3aWR0aDoxMDAlO3BhZGRpbmc6MTNweDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czoxMHB4O2NvbG9yOiR7dGMuZmlyZVRleHR9O2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXdlaWdodDo5MDA7Zm9udC1zaXplOjEzcHg7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTt0cmFuc2l0aW9uOjAuMnM7bGV0dGVyLXNwYWNpbmc6MC41cHg7dGV4dC1zaGFkb3c6MCAxcHggNHB4IHJnYmEoMCwwLDAsMC40Mik7IH0KICAgICAgICAgICAgI3RsLWZpcmVCdG46aG92ZXIgeyBmaWx0ZXI6YnJpZ2h0bmVzcygxLjEwKTt0cmFuc2Zvcm06dHJhbnNsYXRlWSgtMXB4KTtib3gtc2hhZG93OjAgNnB4IDI0cHggJHt0Yy5nbG93U3Ryb25nfTsgfQogICAgICAgICAgICAjdGwtZmlyZUJ0bjpkaXNhYmxlZCB7IG9wYWNpdHk6MC41O2N1cnNvcjpub3QtYWxsb3dlZDsgfQogICAgICAgICAgICAjdGwtcC1mb290ZXIuZm9vdGVyIHsgcGFkZGluZzo3cHggMTNweDtib3JkZXItdG9wOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2FsaWduLWl0ZW1zOmNlbnRlcjtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjlweDtjb2xvcjoke3RjLnRleHRNdXRlZH07Z2FwOjhweDsgfQogICAgICAgICAgICAjdGwtc28geyBwb3NpdGlvbjphYnNvbHV0ZTt0b3A6MDtsZWZ0OjA7cmlnaHQ6MDtib3R0b206MDtiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTJweCk7ei1pbmRleDoyMDtib3JkZXItcmFkaXVzOjE2cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtvdmVyZmxvdzpoaWRkZW47IH0KICAgICAgICAgICAgI3RsLXNvLmhpZGRlbiB7IGRpc3BsYXk6bm9uZTsgfQogICAgICAgICAgICAudGwtc28taGRyIHsgcGFkZGluZzoxM3B4IDE1cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtmbGV4LXNocmluazowOyB9CiAgICAgICAgICAgIC50bC1zby10aXRsZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTsgfQogICAgICAgICAgICAjdGwtc29DbG9zZSB7IHdpZHRoOjI2cHg7aGVpZ2h0OjI2cHg7Ym9yZGVyLXJhZGl1czo2cHg7Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlcn07YmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9O2NvbG9yOiR7dGMuYzF9O2N1cnNvcjpwb2ludGVyO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LXNpemU6MTJweDt0cmFuc2l0aW9uOjAuMnM7IH0KICAgICAgICAgICAgI3RsLXNvQ2xvc2U6aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjM5LDY4LDY4LDAuMTUpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwwLjUwKTtjb2xvcjojZjg3MTcxOyB9CiAgICAgICAgICAgIC50bC1zby1ib2R5IHsgcGFkZGluZzoxNHB4O2ZsZXg6MTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4O292ZXJmbG93LXk6YXV0bzsgfQogICAgICAgICAgICAudGwtc28tbGJsIHsgZm9udC1zaXplOjkuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLnRleHRNdXRlZH07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtsZXR0ZXItc3BhY2luZzoxLjJweDttYXJnaW4tYm90dG9tOjJweDsgfTtmb250LXNpemU6MTFweDtmb250LXdlaWdodDo5MDA7IH0KICAgICAgICAgICAgLnRsLXNvLWRpdmlkZXIgeyBoZWlnaHQ6MXB4O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LCR7dGMuYm9yZGVyfSx0cmFuc3BhcmVudCk7IH0KICAgICAgICAgICAgLnRsLWhpbnQgeyBmb250LXNpemU6MTBweDtjb2xvcjoke3RjLnRleHRNdXRlZH07Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO3RleHQtYWxpZ246Y2VudGVyO2xpbmUtaGVpZ2h0OjEuNjsgfQogICAgICAgICAgICAudGwtY2hhbmdlLWtleSB7IHdpZHRoOjEwMCU7cGFkZGluZzoxMHB4O2JhY2tncm91bmQ6cmdiYSgyMzksNjgsNjgsMC4wOCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDIzOSw2OCw2OCwwLjM1KTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZjg3MTcxO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOjAuMnM7bGV0dGVyLXNwYWNpbmc6MC41cHg7IH0KICAgICAgICAgICAgLnRsLWNoYW5nZS1rZXk6aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjM5LDY4LDY4LDAuMTgpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwwLjYwKTsgfQogICAgICAgICAgICAjdGllcC1tb2RhbC1vdmVybGF5IHsgcG9zaXRpb246Zml4ZWQ7dG9wOjA7bGVmdDowO3dpZHRoOjEwMHZ3O2hlaWdodDoxMDB2aDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC43Mik7ei1pbmRleDoyMTQ3NDgzNjQ2O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjsgfQogICAgICAgICAgICAudGllcC1tb2RhbC1ib3ggeyB3aWR0aDozMjBweDttYXgtd2lkdGg6OTB2dztiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlclN0cm9uZ307Ym9yZGVyLXJhZGl1czoxNnB4O3BhZGRpbmc6MjZweCAyMnB4IDIycHg7dGV4dC1hbGlnbjpjZW50ZXI7Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOSksaW5zZXQgMCAwIDAgMXB4ICR7dGMucGFuZWxJbnNldH07Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmOyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLWljb24geyBmb250LXNpemU6MzhweDttYXJnaW4tYm90dG9tOjhweDsgfQogICAgICAgICAgICAudGllcC1tb2RhbC10aXRsZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTJweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5jMX07bWFyZ2luLWJvdHRvbToxMnB4O2xpbmUtaGVpZ2h0OjEuNTsgfQogICAgICAgICAgICAudGllcC1tb2RhbC1saW5lcyB7IGNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43OCk7Zm9udC1zaXplOjEzcHg7bGluZS1oZWlnaHQ6MS42NTttYXJnaW4tYm90dG9tOjE4cHg7IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXMgYiB7IGNvbG9yOiNmZmY7IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2sgeyBwYWRkaW5nOjEwcHggMzZweDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2ZmZjtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjExLjVweDtmb250LXdlaWdodDo5MDA7Y3Vyc29yOnBvaW50ZXI7dHJhbnNpdGlvbjowLjJzO2JveC1zaGFkb3c6MCA0cHggMTZweCAke3RjLmdsb3dDb2xvcn07IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2s6aG92ZXIgeyB0cmFuc2Zvcm06c2NhbGUoMS4wNik7Ym94LXNoYWRvdzowIDAgMjRweCAke3RjLmdsb3dDb2xvcn07IH0KICAgICAgICAgICAgI3RsLXBhbmVsIHsgYm9yZGVyLXJhZGl1czoxOHB4OyB9CiAgICAgICAgICAgICN0bC1wLWhlYWRlciB7IGJveC1zaGFkb3c6aW5zZXQgMCAtMXB4IDAgJHt0Yy5ib3JkZXJTdWJ0bGV9OyB9CiAgICAgICAgICAgIC50bC10YWIgeyB0cmFuc2l0aW9uOmJhY2tncm91bmQgLjE4cyBlYXNlLGJvcmRlci1jb2xvciAuMThzIGVhc2UsY29sb3IgLjE4cyBlYXNlLHRyYW5zZm9ybSAuMThzIGVhc2U7IH0KICAgICAgICAgICAgLnRsLXRhYjpob3ZlciB7IHRyYW5zZm9ybTp0cmFuc2xhdGVZKC0xcHgpOyB9CiAgICAgICAgICAgIC50bC10YWIuYWN0aXZlIHsgYmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCR7dGMuZ2xvd1N1YnRsZX0sJHt0Yy5wYW5lbEluc2V0fSk7Ym94LXNoYWRvdzowIDAgMTJweCAke3RjLmdsb3dNaWR9OyB9CiAgICAgICAgICAgIC5jdHJsLXJvdyB7IHRyYW5zaXRpb246Ym9yZGVyLWNvbG9yIC4xOHMgZWFzZSxiYWNrZ3JvdW5kIC4xOHMgZWFzZTsgfQogICAgICAgICAgICAuY3RybC1yb3c6Zm9jdXMtd2l0aGluIHsgYm9yZGVyLWNvbG9yOiR7dGMuYm9yZGVyU3Ryb25nfTtiYWNrZ3JvdW5kOiR7dGMuZ2xvd1N1YnRsZX07IH0KICAgICAgICAgICAgI3RsLWZpcmVCdG4geyBiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07YmFja2dyb3VuZC1zaXplOjE4MCUgMTgwJTthbmltYXRpb246dGxCdG5HcmFkIDVzIGVhc2UgaW5maW5pdGU7Y29sb3I6JHt0Yy5maXJlVGV4dH07IH0KICAgICAgICAgICAgQGtleWZyYW1lcyB0bEJ0bkdyYWQgeyAwJSwxMDAle2JhY2tncm91bmQtcG9zaXRpb246MCUgNTAlfSA1MCV7YmFja2dyb3VuZC1wb3NpdGlvbjoxMDAlIDUwJX0gfQogICAgICAgICAgICAjdGwtcGFuZWwsI3RsLWZsb2F0QnRue3VzZXItc2VsZWN0Om5vbmU7LXdlYmtpdC11c2VyLXNlbGVjdDpub25lOy13ZWJraXQtdG91Y2gtY2FsbG91dDpub25lO30KICAgICAgICAgICAgI3RsLWxvZ2JveC5oYXMtYW5zIC50bC1sb2c6bm90KC5hbnMpe2Rpc3BsYXk6bm9uZSFpbXBvcnRhbnQ7fQogICAgICAgICAgICAjdGwtbG9nYm94IC50bC1sb2cuYW5ze2NvbG9yOiNlNWVkZmY7fQogICAgICAgICAgICAke3RjLmZ4Q1NTfQogICAgICAgIGA7CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVNb2RhbFN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJykpIHJldHVybjsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICBtcy5pZCA9ICd0aWVwLW1vZGFsLXN0eWxlJzsKICAgIG1zLnRleHRDb250ZW50ID0gYFxuICAgICAgICAgICAgQGtleWZyYW1lcyB0bE1vZGFsSW57ZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKDAuOTIpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06c2NhbGUoMSl9fVxuICAgICAgICAgICAgI3RpZXAtbW9kYWwtb3ZlcmxheXtwb3NpdGlvbjpmaXhlZCFpbXBvcnRhbnQ7dG9wOjAhaW1wb3J0YW50O2xlZnQ6MCFpbXBvcnRhbnQ7d2lkdGg6MTAwdnchaW1wb3J0YW50O2hlaWdodDoxMDB2aCFpbXBvcnRhbnQ7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNzUpIWltcG9ydGFudDt6LWluZGV4OjIxNDc0ODM2NDYhaW1wb3J0YW50O2Rpc3BsYXk6ZmxleCFpbXBvcnRhbnQ7YWxpZ24taXRlbXM6Y2VudGVyIWltcG9ydGFudDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyIWltcG9ydGFudDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1ib3h7d2lkdGg6MzIwcHg7bWF4LXdpZHRoOjkwdnc7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJTdHJvbmd9O2JvcmRlci1yYWRpdXM6MTZweDtwYWRkaW5nOjI2cHggMjJweCAyMnB4O3RleHQtYWxpZ246Y2VudGVyO2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjkpLGluc2V0IDAgMCAwIDFweCAke3RjLnBhbmVsSW5zZXR9O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjthbmltYXRpb246dGxNb2RhbEluIDAuMjJzIGVhc2U7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtaWNvbntmb250LXNpemU6MzhweDttYXJnaW4tYm90dG9tOjhweDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC10aXRsZXtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuYzF9O21hcmdpbi1ib3R0b206MTJweDtsaW5lLWhlaWdodDoxLjU7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXN7Y29sb3I6JHt0Yy50ZXh0fTtmb250LXNpemU6MTNweDtsaW5lLWhlaWdodDoxLjc7bWFyZ2luLWJvdHRvbToxOHB4O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIGJ7Y29sb3I6JHt0Yy50ZXh0U3Ryb25nfTt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1va3twYWRkaW5nOjEwcHggMzZweDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2ZmZjtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjExLjVweDtmb250LXdlaWdodDo5MDA7Y3Vyc29yOnBvaW50ZXI7dHJhbnNpdGlvbjowLjJzO2JveC1zaGFkb3c6MCA0cHggMTZweCAke3RjLmdsb3dDb2xvcn07fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2s6aG92ZXJ7dHJhbnNmb3JtOnNjYWxlKDEuMDYpO2JveC1zaGFkb3c6MCAwIDI0cHggJHt0Yy5nbG93Q29sb3J9O31cbiAgICAgICAgYDsKICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQobXMpOwogIH0KICBmdW5jdGlvbiBzaG93Q3VzdG9tTW9kYWwoe2ljb246IGljb24sIHRpdGxlOiB0aXRsZSwgbGluZXM6IGxpbmVzLCBvbk9rOiBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAobCA9PiBgPGRpdj4ke2x9PC9kaXY+YCkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4oS577iPJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdUaMO0bmcgYsOhbyd9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtbW9kYWwtb2stYnRuIj5PSzwvYnV0dG9uPlxuICAgICAgICAgICAgPC9kaXY+YDsKICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQob3ZlcmxheSk7CiAgICBjb25zdCBjbG9zZSA9ICgpID0+IHsKICAgICAgb3ZlcmxheS5yZW1vdmUoKTsKICAgICAgaWYgKG9uT2spIG9uT2soKTsKICAgIH07CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGllcC1tb2RhbC1vay1idG4nKS5vbmNsaWNrID0gY2xvc2U7CiAgICBvdmVybGF5Lm9uY2xpY2sgPSBlID0+IHsKICAgICAgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSBjbG9zZSgpOwogICAgfTsKICB9CiAgZnVuY3Rpb24gc2hvd0NvbmZpcm1Nb2RhbCh7aWNvbjogaWNvbiwgdGl0bGU6IHRpdGxlLCBsaW5lczogbGluZXMsIG9rVGV4dDogb2tUZXh0LCBjYW5jZWxUZXh0OiBjYW5jZWxUZXh0LCBvbk9rOiBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAobCA9PiBgPGRpdj4ke2x9PC9kaXY+YCkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4p2TJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdYw6FjIG5o4bqtbid9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7Ij5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtY29uZmlybS1jYW5jZWwtYnRuIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpO2JveC1zaGFkb3c6bm9uZTsiPiR7Y2FuY2VsVGV4dCB8fCAnSOG7plknfTwvYnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0aWVwLW1vZGFsLW9rIiBpZD0idGllcC1jb25maXJtLW9rLWJ0biI+JHtva1RleHQgfHwgJ1jDgUMgTkjhuqxOJ308L2J1dHRvbj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgY29uc3QgZGlzbWlzcyA9ICgpID0+IG92ZXJsYXkucmVtb3ZlKCk7CiAgICBjb25zdCBjb25maXJtID0gKCkgPT4gewogICAgICBvdmVybGF5LnJlbW92ZSgpOwogICAgICBpZiAob25Paykgb25PaygpOwogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLWNvbmZpcm0tY2FuY2VsLWJ0bicpLm9uY2xpY2sgPSBkaXNtaXNzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtY29uZmlybS1vay1idG4nKS5vbmNsaWNrID0gY29uZmlybTsKICAgIG92ZXJsYXkub25jbGljayA9IGUgPT4gewogICAgICBpZiAoZS50YXJnZXQgPT09IG92ZXJsYXkpIGRpc21pc3MoKTsKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGwtYW5ub3VuY2Utc3R5bGUnKSkgcmV0dXJuOwogICAgY29uc3Qgc3QgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgc3QuaWQgPSAnX3RsLWFubm91bmNlLXN0eWxlJzsKICAgIHN0LnRleHRDb250ZW50ID0gWwogICAgICAiQGtleWZyYW1lcyB0bEFubklue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDE4cHgpIHNjYWxlKC45Nil9dG97b3BhY2l0eToxO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDApIHNjYWxlKDEpfX0iLAogICAgICAiI190bF9hbm5vdW5jZV9vdmVybGF5e3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7ei1pbmRleDoyMTQ3NDgzNjQ1O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtwYWRkaW5nOjIycHg7YmFja2dyb3VuZDpyZ2JhKDYsMTAsMjAsLjcyKTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigxMHB4KTstd2Via2l0LWJhY2tkcm9wLWZpbHRlcjpibHVyKDEwcHgpfSIsCiAgICAgICIudGwtYW5uLWNhcmR7d2lkdGg6MzgwcHg7bWF4LXdpZHRoOjk0dnc7Ym9yZGVyLXJhZGl1czoyMnB4O3BhZGRpbmc6MjZweCAyNHB4IDIycHg7Y29sb3I6I2ZmZjtib3gtc2hhZG93OjAgMjRweCA4MHB4IHJnYmEoMCwwLDAsLjYpO2FuaW1hdGlvbjp0bEFubkluIC4yOHMgZWFzZTtvdmVyZmxvdzpoaWRkZW47cG9zaXRpb246cmVsYXRpdmV9IiwKICAgICAgIi50bC1hbm4tY2FyZDo6YmVmb3Jle2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcscmdiYSgyNTUsMjU1LDI1NSwuMTYpLHRyYW5zcGFyZW50IDU1JSk7cG9pbnRlci1ldmVudHM6bm9uZX0iLAogICAgICAiLnRsLWFubi1pY29ue2ZvbnQtc2l6ZTo0MHB4O2xpbmUtaGVpZ2h0OjE7bWFyZ2luLWJvdHRvbToxMnB4O3RleHQtYWxpZ246Y2VudGVyfSIsCiAgICAgICIudGwtYW5uLXRpdGxle2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXdlaWdodDo4MDA7Zm9udC1zaXplOjE1cHg7bGV0dGVyLXNwYWNpbmc6LjRweDt0ZXh0LWFsaWduOmNlbnRlcjttYXJnaW4tYm90dG9tOjEycHh9IiwKICAgICAgIi50bC1hbm4tbXNne2ZvbnQtc2l6ZToxMy41cHg7bGluZS1oZWlnaHQ6MS43O2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsLjkyKTt3aGl0ZS1zcGFjZTpwcmUtd3JhcDt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7dGV4dC1hbGlnbjpjZW50ZXI7bWF4LWhlaWdodDo0NnZoO292ZXJmbG93OmF1dG99IiwKICAgICAgIi50bC1hbm4tZm9vdHttYXJnaW4tdG9wOjE4cHg7ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpjZW50ZXJ9IiwKICAgICAgIi50bC1hbm4tYnRue2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjEwcHggMzBweDtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC13ZWlnaHQ6ODAwO2ZvbnQtc2l6ZToxMnB4O2NvbG9yOiMwYjEyMjA7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDhweCAyNHB4IHJnYmEoMCwwLDAsLjM1KX0iLAogICAgICAiLnRsLWFubi10YWd7cG9zaXRpb246YWJzb2x1dGU7dG9wOjEycHg7cmlnaHQ6MTRweDtmb250LXNpemU6OXB4O2xldHRlci1zcGFjaW5nOjEuNXB4O29wYWNpdHk6Ljc7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlfSIKICAgIF0uam9pbignXG4nKTsKICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQoc3QpOwogIH0KICBmdW5jdGlvbiBfc2hvd0Fubm91bmNlKGFubikgewogICAgdHJ5IHsKICAgICAgaWYgKCFhbm4gfHwgIWFubi5tZXNzYWdlKSB7CiAgICAgICAgdmFyIGdvbmUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Fubm91bmNlX292ZXJsYXknKTsKICAgICAgICBpZiAoZ29uZSkgZ29uZS5yZW1vdmUoKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgdmFyIF9hbm5UcyA9IGFubi50cyB8fCAwOwogICAgICBpZiAoX2FublRzICYmIF9hbm5UcyA8PSBfYW5uU2VlblRzKSByZXR1cm47CiAgICAgIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCk7CiAgICAgIGNvbnN0IG9sZCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYW5ub3VuY2Vfb3ZlcmxheScpOwogICAgICBpZiAob2xkKSBvbGQucmVtb3ZlKCk7CiAgICAgIGNvbnN0IGxldmVsID0gYW5uLmxldmVsIHx8ICdpbmZvJzsKICAgICAgY29uc3QgbWV0YSA9IHsKICAgICAgICBpbmZvOiAgICB7IGljb246ICfihLnvuI8nLCB0aXRsZTogYW5uLnRpdGxlIHx8ICdUaMO0bmcgYsOhbycsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0ZmFjZmUgMCUsIzAwZjJmZSAxMDAlKScsIGJ0bjogJ8SQw6MgaGnhu4N1JyB9LAogICAgICAgIHdhcm46ICAgIHsgaWNvbjogJ+KaoO+4jycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ0PhuqNuaCBiw6FvJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y2ZDM2NSAwJSwjZmRhMDg1IDEwMCUpJywgYnRuOiAnxJDDoyBoaeG7g3UnIH0sCiAgICAgICAgZXJyb3I6ICAgeyBpY29uOiAn4puUJywgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8gaOG7hyB0aOG7kW5nJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y1NTc2YyAwJSwjZjA5M2ZiIDEwMCUpJywgYnRuOiAnxJDDoyBoaeG7g3UnIH0sCiAgICAgICAgYmxvY2tlZDogeyBpY29uOiAn8J+aqycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvIGNo4bq3bicsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMyYjJkNDIgMCUsIzExMTMxZiAxMDAlKScsIGJ0bjogbnVsbCB9CiAgICAgIH1bbGV2ZWxdIHx8IHsgaWNvbjogJ+KEue+4jycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzRmYWNmZSwjMDBmMmZlKScsIGJ0bjogJ8SQw6MgaGnhu4N1JyB9OwogICAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIG92ZXJsYXkuaWQgPSAnX3RsX2Fubm91bmNlX292ZXJsYXknOwogICAgICBjb25zdCBjYXJkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGNhcmQuY2xhc3NOYW1lID0gJ3RsLWFubi1jYXJkJzsKICAgICAgY2FyZC5zdHlsZS5iYWNrZ3JvdW5kID0gbWV0YS5ncmFkOwogICAgICBjb25zdCB0YWcgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgdGFnLmNsYXNzTmFtZSA9ICd0bC1hbm4tdGFnJzsKICAgICAgdGFnLnRleHRDb250ZW50ID0gJ1NlcnZlciB0aMO0bmcgYsOhbyc7CiAgICAgIGNvbnN0IGljb24gPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgaWNvbi5jbGFzc05hbWUgPSAndGwtYW5uLWljb24nOwogICAgICBpY29uLnRleHRDb250ZW50ID0gbWV0YS5pY29uOwogICAgICBjb25zdCB0aXRsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICB0aXRsZS5jbGFzc05hbWUgPSAndGwtYW5uLXRpdGxlJzsKICAgICAgdGl0bGUudGV4dENvbnRlbnQgPSBtZXRhLnRpdGxlOwogICAgICBjb25zdCBtc2cgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgbXNnLmNsYXNzTmFtZSA9ICd0bC1hbm4tbXNnJzsKICAgICAgbXNnLnRleHRDb250ZW50ID0gU3RyaW5nKGFubi5tZXNzYWdlIHx8ICcnKTsKICAgICAgY2FyZC5hcHBlbmRDaGlsZCh0YWcpOyBjYXJkLmFwcGVuZENoaWxkKGljb24pOyBjYXJkLmFwcGVuZENoaWxkKHRpdGxlKTsgY2FyZC5hcHBlbmRDaGlsZChtc2cpOwogICAgICBpZiAobWV0YS5idG4pIHsKICAgICAgICBjb25zdCBmb290ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgZm9vdC5jbGFzc05hbWUgPSAndGwtYW5uLWZvb3QnOwogICAgICAgIGNvbnN0IGJ0biA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2J1dHRvbicpOwogICAgICAgIGJ0bi5jbGFzc05hbWUgPSAndGwtYW5uLWJ0bic7CiAgICAgICAgYnRuLnRleHRDb250ZW50ID0gbWV0YS5idG47CiAgICAgICAgYnRuLm9uY2xpY2sgPSBmdW5jdGlvbiAoKSB7IF9hbm5TZWVuVHMgPSBfYW5uVHMgfHwgRGF0ZS5ub3coKTsgb3ZlcmxheS5yZW1vdmUoKTsgfTsKICAgICAgICBmb290LmFwcGVuZENoaWxkKGJ0bik7CiAgICAgICAgY2FyZC5hcHBlbmRDaGlsZChmb290KTsKICAgICAgICBvdmVybGF5LmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgZnVuY3Rpb24gKGUpIHsgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSB7IF9hbm5TZWVuVHMgPSBfYW5uVHMgfHwgRGF0ZS5ub3coKTsgb3ZlcmxheS5yZW1vdmUoKTsgfSB9KTsKICAgICAgfQogICAgICBvdmVybGF5LmFwcGVuZENoaWxkKGNhcmQpOwogICAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3RlYXJkb3duTWFpblZpc3VhbEZvclRoZW1lKCkgewogICAgdHJ5IHsKICAgICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtYW5zLWJsb2NrJywgJ3RsLWNvbm4tZngtYmFyJywgJ3RsLWNvbm4tZngtcGV0YWxzJywgJ3RsLWNvbm4tZngtc2hpbmUnIF0uZm9yRWFjaChmdW5jdGlvbiAoaWQpIHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9KTsKICAgICAgY29uc3QgdWlTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC11aS1zdHlsZScpOwogICAgICBpZiAodWlTdHlsZSkgdWlTdHlsZS5yZW1vdmUoKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGFwcGx5VGhlbWVMaXZlKG5ld1RoZW1lLCBvcHRzKSB7CiAgICBDVVJSRU5UX1RIRU1FID0gJ2RlZmF1bHQnOwogICAgX3RsU2V0VGhlbWUoJ2RlZmF1bHQnKTsKICAgIGNvbnN0IGxvY2tTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2NrLXN0eWxlJyk7CiAgICBpZiAobG9ja1N0eWxlKSBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBfcmVmcmVzaFRoZW1lQ2FyZHMoJ2RlZmF1bHQnKTsKICB9CiAgY29uc3QgVUlfVEhFTUVfTElTVCA9IFVJX1RIRU1FX0lEUzsKICBmdW5jdGlvbiBfcG9zdFVpVGhlbWUodCkgewogICAgKGFzeW5jIGZ1bmN0aW9uICgpIHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBrID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKSB8fCAnJzsKICAgICAgICBpZiAoIWsgfHwgIXQpIHJldHVybjsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvdWktdGhlbWUnLCB7IGtleTogaywgaHdpZDogZ2V0SFdJRCgpLCB0aGVtZTogdCB9KTsKICAgICAgICBpZiAociAmJiByLnBheWxvYWQgJiYgX3NlY1Nlc3Npb24udG9rZW4pIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGRlYyA9IGF3YWl0IF9kZWNyeXB0QW5zd2VycyhyLnBheWxvYWQsIF9zZWNTZXNzaW9uLnRva2VuKTsKICAgICAgICAgICAgaWYgKGRlYyAmJiBkZWMuY29sb3JzKSB7IHdpbmRvdy5fX1RMX1RIRU1FX09WRVJSSURFID0gd2luZG93Ll9fVExfVEhFTUVfT1ZFUlJJREUgfHwge307IHdpbmRvdy5fX1RMX1RIRU1FX09WRVJSSURFW2RlYy50aGVtZV0gPSBkZWMuY29sb3JzOyB9CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0KICAgICAgfSBjYXRjaCAoXykge30KICAgIH0pKCk7CiAgfQogIGZ1bmN0aW9uIF9yZWZyZXNoVGhlbWVDYXJkcyh0KSB7CiAgICB0cnkgewogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtdGMnKS5mb3JFYWNoKGZ1bmN0aW9uIChjKSB7CiAgICAgICAgYy5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCBjLmRhdGFzZXQudCA9PT0gdCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2FwcGx5UmVtb3RlVGhlbWUodCkgewogICAgaWYgKCF0IHx8IFVJX1RIRU1FX0xJU1QuaW5kZXhPZih0KSA8IDApIHJldHVybjsKICAgIGlmICh0ID09PSBDVVJSRU5UX1RIRU1FKSB7IF9yZWZyZXNoVGhlbWVDYXJkcyh0KTsgcmV0dXJuOyB9CiAgICBfdGxTZXRUaGVtZSh0KTsKICAgIGFwcGx5VGhlbWVMaXZlKHQpOwogIH0KICB0cnkgewogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3RsOnRoZW1lJywgZnVuY3Rpb24gKGUpIHsKICAgICAgdHJ5IHsKICAgICAgICBpZiAoIWUgfHwgIWUuZGV0YWlsIHx8IGUuZGV0YWlsLnNvdXJjZSA9PT0gJ21haW4nKSByZXR1cm47CiAgICAgICAgaWYgKFVJX1RIRU1FX0lEUy5pbmRleE9mKGUuZGV0YWlsLnRoZW1lKSA+PSAwICYmIGUuZGV0YWlsLnRoZW1lICE9PSBDVVJSRU5UX1RIRU1FKSBhcHBseVRoZW1lTGl2ZShlLmRldGFpbC50aGVtZSk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9KTsKICB9IGNhdGNoIChfKSB7fQogIGxldCBfc2VjU2Vzc2lvbiA9IHsKICAgIHRva2VuOiBudWxsLAogICAgZXhwOiAwLAogICAgZnBIYXNoOiBudWxsLAogICAgc2VxOiAxCiAgfTsKICBsZXQgX2FwaVByZWZpeENhY2hlID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdEZhaWwgPSAwOwogIGxldCBfYW5zd2Vyc1Nob3duID0gZmFsc2U7CiAgbGV0IF9wcm9jZXNzSW5mbGlnaHQgPSBmYWxzZTsKICBsZXQgX3Byb2Nlc3NTdGFydGVkQXQgPSAwOwogIGNvbnN0IFBST0NFU1NfV0FJVF9CQU5LX01TID0gNjAwMDA7CiAgY29uc3QgX0VOQ19QRlggPSAnX0U1Xyc7CiAgZnVuY3Rpb24gX2xzWG9yKHZhbHVlKSB7CiAgICBpZiAoIXZhbHVlKSByZXR1cm4gJyc7CiAgICB0cnkgewogICAgICBjb25zdCBrID0gZ2V0SFdJRCgpICsgQVBJX1NFQ1JFVC5zbGljZSgwLCAxMCk7CiAgICAgIGxldCByID0gJyc7CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgdmFsdWUubGVuZ3RoOyBpKyspIHIgKz0gU3RyaW5nLmZyb21DaGFyQ29kZSh2YWx1ZS5jaGFyQ29kZUF0KGkpIF4gay5jaGFyQ29kZUF0KGkgJSBrLmxlbmd0aCkpOwogICAgICByZXR1cm4gX0VOQ19QRlggKyBidG9hKHVuZXNjYXBlKGVuY29kZVVSSUNvbXBvbmVudChyKSkpOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gdmFsdWU7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9sc1VueG9yKGVuY29kZWQpIHsKICAgIGlmICghZW5jb2RlZCkgcmV0dXJuIG51bGw7CiAgICBpZiAoIWVuY29kZWQuc3RhcnRzV2l0aChfRU5DX1BGWCkpIHJldHVybiBlbmNvZGVkOwogICAgdHJ5IHsKICAgICAgY29uc3QgdiA9IGRlY29kZVVSSUNvbXBvbmVudChlc2NhcGUoYXRvYihlbmNvZGVkLnNsaWNlKF9FTkNfUEZYLmxlbmd0aCkpKSk7CiAgICAgIGNvbnN0IGsgPSBnZXRIV0lEKCkgKyBBUElfU0VDUkVULnNsaWNlKDAsIDEwKTsKICAgICAgbGV0IHIgPSAnJzsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCB2Lmxlbmd0aDsgaSsrKSByICs9IFN0cmluZy5mcm9tQ2hhckNvZGUodi5jaGFyQ29kZUF0KGkpIF4gay5jaGFyQ29kZUF0KGkgJSBrLmxlbmd0aCkpOwogICAgICByZXR1cm4gcjsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIGVuY29kZWQ7CiAgICB9CiAgfQogIGNvbnN0IF9sc0ZhbGxiYWNrTWVtID0gbmV3IE1hcCgpOwogIGNvbnN0IF9zTFMgPSB7CiAgICBnZXQ6IGtleSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgdiA9IF9sc1VueG9yKGxvY2FsU3RvcmFnZS5nZXRJdGVtKGtleSkpOwogICAgICAgIGlmICh2ICE9PSBudWxsICYmIHYgIT09IHVuZGVmaW5lZCkgcmV0dXJuIHY7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgcmF3ID0gc2Vzc2lvblN0b3JhZ2UuZ2V0SXRlbShrZXkpOwogICAgICAgIGlmIChyYXcgIT09IG51bGwgJiYgcmF3ICE9PSB1bmRlZmluZWQpIHJldHVybiBfbHNVbnhvcihyYXcpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgICByZXR1cm4gX2xzRmFsbGJhY2tNZW0uaGFzKGtleSkgPyBfbHNGYWxsYmFja01lbS5nZXQoa2V5KSA6IG51bGw7CiAgICB9LAogICAgc2V0OiAoa2V5LCB2KSA9PiB7CiAgICAgIGNvbnN0IHZhbCA9IHYgPyBfbHNYb3IodikgOiAnJzsKICAgICAgdHJ5IHsgbG9jYWxTdG9yYWdlLnNldEl0ZW0oa2V5LCB2YWwpOyBfbHNGYWxsYmFja01lbS5kZWxldGUoa2V5KTsgcmV0dXJuOyB9IGNhdGNoIChfKSB7fQogICAgICB0cnkgeyBzZXNzaW9uU3RvcmFnZS5zZXRJdGVtKGtleSwgdmFsKTsgX2xzRmFsbGJhY2tNZW0uZGVsZXRlKGtleSk7IHJldHVybjsgfSBjYXRjaCAoXykge30KICAgICAgX2xzRmFsbGJhY2tNZW0uc2V0KGtleSwgdik7CiAgICB9LAogICAgZGVsOiBrZXkgPT4gewogICAgICB0cnkgeyBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShrZXkpOyB9IGNhdGNoIChfKSB7fQogICAgICB0cnkgeyBzZXNzaW9uU3RvcmFnZS5yZW1vdmVJdGVtKGtleSk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIF9sc0ZhbGxiYWNrTWVtLmRlbGV0ZShrZXkpOwogICAgfQogIH07CiAgYXN5bmMgZnVuY3Rpb24gX2VuY3J5cHRQYXlsb2FkKGRhdGEsIGhpbnQpIHsKICAgIGNvbnN0IGVuYyA9IF9fdGxFbmMsIGMgPSBfY3J5cHRvT2JqKCk7CiAgICBjb25zdCBpdiA9IGMuZ2V0UmFuZG9tVmFsdWVzKG5ldyBVaW50OEFycmF5KDEyKSk7CiAgICBjb25zdCB0cyA9IE1hdGguZmxvb3IoRGF0ZS5ub3coKSAvIDFlMyk7CiAgICBjb25zdCBub25jZSA9IEFycmF5LmZyb20oYy5nZXRSYW5kb21WYWx1ZXMobmV3IFVpbnQ4QXJyYXkoOCkpLCBiID0+IGIudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJykpLmpvaW4oJycpOwogICAgY29uc3QgcmF3S2V5ID0gZW5jLmVuY29kZShBUElfU0VDUkVUICsgKGhpbnQgfHwgJycpICsgKHRzID4+PiA3KS50b1N0cmluZygxNikpOwogICAgY29uc3QgYmFzZUtleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgcmF3S2V5LCAnUEJLREYyJywgZmFsc2UsIFsgJ2Rlcml2ZUJpdHMnIF0pOwogICAgY29uc3QgYml0cyA9IGF3YWl0IGMuc3VidGxlLmRlcml2ZUJpdHMoewogICAgICBuYW1lOiAnUEJLREYyJywKICAgICAgc2FsdDogZW5jLmVuY29kZSgndGw1cmVxJyArIG5vbmNlKSwKICAgICAgaXRlcmF0aW9uczogMTIwMCwKICAgICAgaGFzaDogJ1NIQS0yNTYnCiAgICB9LCBiYXNlS2V5LCAyNTYpOwogICAgY29uc3QgYWVzS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBiaXRzLCB7CiAgICAgIG5hbWU6ICdBRVMtR0NNJwogICAgfSwgZmFsc2UsIFsgJ2VuY3J5cHQnIF0pOwogICAgY29uc3QgY3QgPSBuZXcgVWludDhBcnJheShhd2FpdCBjLnN1YnRsZS5lbmNyeXB0KHsKICAgICAgbmFtZTogJ0FFUy1HQ00nLAogICAgICBpdjogaXYKICAgIH0sIGFlc0tleSwgZW5jLmVuY29kZShKU09OLnN0cmluZ2lmeShkYXRhKSkpKTsKICAgIGNvbnN0IGI2NCA9IGEgPT4gYnRvYShTdHJpbmcuZnJvbUNoYXJDb2RlKC4uLmEpKTsKICAgIHJldHVybiB7CiAgICAgIF9lOiA1LAogICAgICBpdjogYjY0KGl2KSwKICAgICAgZDogYjY0KGN0LnNsaWNlKDAsIC0xNikpLAogICAgICB0OiBiNjQoY3Quc2xpY2UoLTE2KSksCiAgICAgIHRzOiB0cywKICAgICAgbjogbm9uY2UKICAgIH07CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9kZWNyeXB0UGF5bG9hZChlbnYsIGhpbnQpIHsKICAgIGNvbnN0IGVuYyA9IF9fdGxFbmMsIGMgPSBfY3J5cHRvT2JqKCk7CiAgICBjb25zdCBpdiA9IF9iNjRUb0J5dGVzKGVudi5pdiksIGRhdGEgPSBfYjY0VG9CeXRlcyhlbnYuZCksIHRhZyA9IF9iNjRUb0J5dGVzKGVudi50KTsKICAgIGNvbnN0IGN0ID0gbmV3IFVpbnQ4QXJyYXkoZGF0YS5sZW5ndGggKyB0YWcubGVuZ3RoKTsKICAgIGN0LnNldChkYXRhKTsgY3Quc2V0KHRhZywgZGF0YS5sZW5ndGgpOwogICAgY29uc3QgdHMgPSBlbnYudHMsIG5vbmNlID0gZW52Lm47CiAgICBjb25zdCByYXdLZXkgPSBlbmMuZW5jb2RlKEFQSV9TRUNSRVQgKyAoaGludCB8fCAnJykgKyAodHMgPj4+IDcpLnRvU3RyaW5nKDE2KSk7CiAgICBjb25zdCBiYXNlS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCByYXdLZXksICdQQktERjInLCBmYWxzZSwgWyAnZGVyaXZlQml0cycgXSk7CiAgICBjb25zdCBiaXRzID0gYXdhaXQgYy5zdWJ0bGUuZGVyaXZlQml0cyh7IG5hbWU6ICdQQktERjInLCBzYWx0OiBlbmMuZW5jb2RlKCd0bDVyZXEnICsgbm9uY2UpLCBpdGVyYXRpb25zOiAxMjAwLCBoYXNoOiAnU0hBLTI1NicgfSwgYmFzZUtleSwgMjU2KTsKICAgIGNvbnN0IGFlc0tleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgYml0cywgeyBuYW1lOiAnQUVTLUdDTScgfSwgZmFsc2UsIFsgJ2RlY3J5cHQnIF0pOwogICAgY29uc3QgcHQgPSBhd2FpdCBjLnN1YnRsZS5kZWNyeXB0KHsgbmFtZTogJ0FFUy1HQ00nLCBpdjogaXYgfSwgYWVzS2V5LCBjdCk7CiAgICByZXR1cm4gSlNPTi5wYXJzZShuZXcgVGV4dERlY29kZXIoKS5kZWNvZGUocHQpKTsKICB9CiAgbGV0IF9ndWFyZEFjdGl2ZSA9IGZhbHNlOwogIGxldCBfZ3VhcmRUaW1lciA9IG51bGw7CiAgbGV0IF9ndWFyZEJDID0gbnVsbDsKICBsZXQgX3ByZVNjYW5Ib29rID0gbnVsbDsKICBsZXQgX2hvb2tTdHJpa2UgPSAwOwogIGNvbnN0IF9HVUFSRF9TVEFSVF9UUyA9IERhdGUubm93KCk7CiAgY29uc3QgX0dVQVJEX0xTID0gWyAnX3RsX2Nvbm5fa2V5JywgJ190bF9jb25uX3R5cGUnLCAnX3RsX2Nvbm5fZXhwJyBdOyAKICBjb25zdCBfR1VBUkRfVUkgPSBbICd0bC1jb25uLW92ZXJsYXknLCAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICd0aWVwLW1vZGFsLXN0eWxlJywgJ3RpZXAtbW9kYWwtb3ZlcmxheScgXTsKICBsZXQgX2R0U3RyaWtlcyA9IDA7CiAgZnVuY3Rpb24gX3dpcGVDb2RlQ2FjaGVzKCkgewogICAgWydfdGxfbWVudV9lbmNfdjEnLCAnX3RsX21lbnVfZW5jX3YyJywgJ190bF9tZW51X2VuY192MycsICdfdGxfbWVudV9lbmNfdjQnLCAnX3RsX2hvb2tfc3JjX3YxJywgJ190bF9ob29rX3NyY192MiddLmZvckVhY2goZnVuY3Rpb24gKGspIHsgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oayk7IH0gY2F0Y2ggKF8pIHt9IH0pOwogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTV9kZWxldGVWYWx1ZSA9PT0gJ2Z1bmN0aW9uJykgeyBHTV9kZWxldGVWYWx1ZSgnX3RsX21lbnVfZW5jX3YyJyk7IEdNX2RlbGV0ZVZhbHVlKCdfdGxfaG9va19zcmNfdjEnKTsgfSB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc2hvd0d1YXJkV2FybmluZyhyZWFzb24pIHsKICAgIHRyeSB7CiAgICAgIF9wdXJnZU1haW5VSSgpOwogICAgICBsZXQgdyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfZ3VhcmRfd2FybicpOwogICAgICBpZiAoIXcpIHsKICAgICAgICB3ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgdy5pZCA9ICdfdGxfZ3VhcmRfd2Fybic7CiAgICAgICAgdy5zdHlsZS5jc3NUZXh0ID0gJ3Bvc2l0aW9uOmZpeGVkO3RvcDo4cHg7bGVmdDo4cHg7cmlnaHQ6OHB4O3otaW5kZXg6MjE0NzQ4MzY0NjtiYWNrZ3JvdW5kOnJnYmEoNjAsMTAsMjAsLjk0KTtjb2xvcjojZmVjZGQzO2JvcmRlcjoxcHggc29saWQgI2Y0NzJiNjtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxMHB4IDE0cHg7Zm9udDoxMnB4LzEuNSBzeXN0ZW0tdWksc2Fucy1zZXJpZjtib3gtc2hhZG93OjAgMCAzMHB4IHJnYmEoMjQ0LDExNCwxODIsLjM1KSc7CiAgICAgICAgKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50KS5hcHBlbmRDaGlsZCh3KTsKICAgICAgfQogICAgICB3LnRleHRDb250ZW50ID0gJ/Cfm6AgJyArIChyZWFzb24gfHwgJ1Bow6F0IGhp4buHbiBjw7RuZyBj4bulIGtp4buDbSB0cmEg4oCUIMSRw6MgdOG6oW0geG/DoSBjb2RlIGNhY2hlIHbDoCDhuqluIGdpYW8gZGnhu4duLicpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3NlbGZEZXN0cnVjdChyZWFzb24pIHsKICAgIHRyeSB7CiAgICAgIF9kdFN0cmlrZXMgPSA5OTsKICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgX3B1cmdlTWFpblVJKCk7CiAgICAgIF93aXBlQ29kZUNhY2hlcygpOwogICAgICBfc2hvd0d1YXJkV2FybmluZyhyZWFzb24pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgbGV0IF9iYW5TdGF0ZSA9IHsKICAgIGFjdGl2ZTogZmFsc2UsCiAgICB0aW1lcjogbnVsbCwKICAgIHJlYXNvbjogJycKICB9OwogIGZ1bmN0aW9uIF9zaG93QmFuU2NyZWVuKHJlYXNvbikgewogICAgY29uc3QgcmVuZGVyID0gKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGV4ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fb3ZlcmxheScpOwogICAgICAgIGlmIChleCkgZXgucmVtb3ZlKCk7CiAgICAgICAgY29uc3QgbyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIG8uaWQgPSAnX3RsX2Jhbl9vdmVybGF5JzsKICAgICAgICBvLnN0eWxlLmNzc1RleHQgPSAncG9zaXRpb246Zml4ZWQhaW1wb3J0YW50O3RvcDowIWltcG9ydGFudDtsZWZ0OjAhaW1wb3J0YW50O3dpZHRoOjEwMHZ3IWltcG9ydGFudDtoZWlnaHQ6MTAwdmghaW1wb3J0YW50O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjk2KSFpbXBvcnRhbnQ7ei1pbmRleDoyMTQ3NDgzNjQ3IWltcG9ydGFudDtkaXNwbGF5OmZsZXghaW1wb3J0YW50O2FsaWduLWl0ZW1zOmNlbnRlciFpbXBvcnRhbnQ7anVzdGlmeS1jb250ZW50OmNlbnRlciFpbXBvcnRhbnQ7Zm9udC1mYW1pbHk6bW9ub3NwYWNlIWltcG9ydGFudDsnOwogICAgICAgIG8uaW5uZXJIVE1MID0gJzxkaXYgc3R5bGU9ImJhY2tncm91bmQ6IzBkMGQwZDtib3JkZXI6MnB4IHNvbGlkICNlZjIzM2M7Ym9yZGVyLXJhZGl1czoxNnB4O3BhZGRpbmc6MzZweCAzMnB4O21heC13aWR0aDo0MzBweDt0ZXh0LWFsaWduOmNlbnRlcjtib3gtc2hhZG93OjAgMCA4MHB4IHJnYmEoMjM5LDM1LDYwLDAuNiksMCAwIDE2MHB4IHJnYmEoMjM5LDM1LDYwLDAuMTUpOyI+JyArICc8ZGl2IHN0eWxlPSJmb250LXNpemU6NTJweDttYXJnaW4tYm90dG9tOjE0cHg7Ij7wn5qoPC9kaXY+JyArICc8c3R5bGU+QGtleWZyYW1lcyBfdGxCbGlua3s1MCV7b3BhY2l0eTowfX0jX3RsX2Jhbl9vdmVybGF5IC5nbGl0Y2h7YW5pbWF0aW9uOl90bEJsaW5rIDAuNzVzIHN0ZXAtZW5kIGluZmluaXRlO308L3N0eWxlPicgKyAnPGRpdiBjbGFzcz0iZ2xpdGNoIiBzdHlsZT0iZm9udC1mYW1pbHk6XCdDb3VyaWVyIE5ld1wnLG1vbm9zcGFjZTtmb250LXNpemU6MTZweDtmb250LXdlaWdodDo5MDA7Y29sb3I6I2VmMjMzYzt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6M3B4O21hcmdpbi1ib3R0b206MTRweDsiPuKaoCBUaGnhur90IGLhu4sgLyBJUCDEkcOjIGLhu4sga2hvw6E8L2Rpdj4nICsgJzxkaXYgc3R5bGU9ImNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43OCk7Zm9udC1zaXplOjEyLjVweDtsaW5lLWhlaWdodDoxLjk7bWFyZ2luLWJvdHRvbToxNHB4OyI+JyArIChyZWFzb24gfHwgJ1Bow6F0IGhp4buHbiBtw7RpIHRyxrDhu51uZyBraMO0bmcgaOG7o3AgbOG7hy4nKSArICc8YnI+TGnDqm4gaOG7hyBhZG1pbiDEkeG7gyDEkcaw4bujYyBt4bufIGtob8OhLjwvZGl2PicgKyAnPGRpdiBpZD0iX3RsX2Jhbl9zdGF0dXMiIHN0eWxlPSJjb2xvcjojZmZjMTA3O2ZvbnQtc2l6ZToxMS41cHg7bGluZS1oZWlnaHQ6MS44OyI+8J+UhCDEkGFuZyBraeG7g20gdHJhIG3hu5dpIDE1IGdpw6J5Li4uPGJyPkNo4buJIGtoaSA8YiBzdHlsZT0iY29sb3I6IzAwZTY3NjsiPmFkbWluIG3hu58ga2hvw6EgdHJvbmcgcGFuZWwgc2VydmVyPC9iPiBy4buTaSBGNSB0cmFuZyBt4bubaSBkw7luZyBs4bqhaSDEkcaw4bujYy48L2Rpdj4nICsgJzxkaXYgc3R5bGU9ImNvbG9yOnJnYmEoMjM5LDM1LDYwLDAuNDUpO2ZvbnQtc2l6ZTo5cHg7bGV0dGVyLXNwYWNpbmc6MnB4O2ZvbnQtZmFtaWx5OlwnQ291cmllciBOZXdcJyxtb25vc3BhY2U7bWFyZ2luLXRvcDoxNnB4OyI+VEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gQkFOIExPQ0sgdjcuMCAoQ0jhu4ggQURNSU4gTeG7nik8L2Rpdj4nICsgJzwvZGl2Pic7CiAgICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH07CiAgICBpZiAoZG9jdW1lbnQuYm9keSkgcmVuZGVyKCk7IGVsc2UgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsIHJlbmRlcik7CiAgfQogIGZ1bmN0aW9uIF9wdXJnZUNsaWVudFN0YXRlKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qga2lsbCA9IFtdOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IGxvY2FsU3RvcmFnZS5sZW5ndGg7IGkrKykgewogICAgICAgIGNvbnN0IGsgPSBsb2NhbFN0b3JhZ2Uua2V5KGkpOwogICAgICAgIGlmIChrICYmIChrLmluZGV4T2YoJ190bF8nKSA9PT0gMCB8fCBrLmluZGV4T2YoJ190aWVwXycpID09PSAwKSkga2lsbC5wdXNoKGspOwogICAgICB9CiAgICAgIGtpbGwuZm9yRWFjaChrID0+IHsgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oayk7IH0gY2F0Y2ggKF8pIHt9IH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWNvbm4tb3ZlcmxheScsICd0bC11aS1zdHlsZScsICd0bC1sb2NrLXN0eWxlJywgJ190bF9iYW5fb3ZlcmxheScsICd0aWVwLW1vZGFsLW92ZXJsYXknLCAndGllcC1tb2RhbC1zdHlsZScsICd0bC1hbnMtYmxvY2snLCAndGwtY29ubi1meC1iYXInLCAndGwtY29ubi1meC1wZXRhbHMnLCAnX3RsX2Fubm91bmNlX292ZXJsYXknLCAnX3RsLWFubm91bmNlLXN0eWxlJyBdLmZvckVhY2goaWQgPT4gewogICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogICAgICAgIGlmIChlbCkgZWwucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgICAgS0VZX1NUQVRVUyA9IHsgdmFsaWQ6IGZhbHNlLCB0eXBlOiBudWxsLCBleHBpcmVzX2F0OiBudWxsIH07CiAgICAgIF9zZWNTZXNzaW9uID0geyB0b2tlbjogbnVsbCwgZXhwOiAwLCBmcEhhc2g6IG51bGwsIHNlcTogMSB9OwogICAgICBDVVJSRU5UX0RFVklDRSA9ICcnOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3B1cmdlTWFpblVJKCkgewogICAgdHJ5IHsKICAgICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtYW5zLWJsb2NrJywgJ3RsLWNvbm4tZngtYmFyJywgJ3RsLWNvbm4tZngtcGV0YWxzJywgJ3RsLXVpLXN0eWxlJywgJ3RpZXAtbW9kYWwtb3ZlcmxheScsICd0aWVwLW1vZGFsLXN0eWxlJyBdLmZvckVhY2goZnVuY3Rpb24gKGlkKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgICAgICAgaWYgKGVsKSBlbC5yZW1vdmUoKTsKICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgeyBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsgfSB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgaWYgKHR5cGVvZiBTRVNTSU9OICE9PSAndW5kZWZpbmVkJykgewogICAgICAgIFNFU1NJT04ucmF3X3F1ZXN0aW9ucyA9IFtdOwogICAgICAgIFNFU1NJT04uYmFua0Fuc3dlcnMgPSBbXTsKICAgICAgICBTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzID0gW107CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIHRyeSB7CiAgICB3aW5kb3cuX190bFRlYXJkb3duTWFpbiA9IGZ1bmN0aW9uICgpIHsKICAgICAgdHJ5IHsgX3B1cmdlTWFpblVJKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICB9OwogIH0gY2F0Y2ggKF8pIHt9CiAgdHJ5IHsKICAgIHZhciBfX2Jsb2NrQ29weSA9IGZ1bmN0aW9uIChlKSB7IHRyeSB7IGUucHJldmVudERlZmF1bHQoKTsgZS5zdG9wUHJvcGFnYXRpb24oKTsgfSBjYXRjaCAoXykge30gfTsKICAgIFsnY29udGV4dG1lbnUnLCAnY29weScsICdjdXQnLCAnZHJhZ3N0YXJ0J10uZm9yRWFjaChmdW5jdGlvbiAoZXYpIHsKICAgICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcihldiwgZnVuY3Rpb24gKGUpIHsKICAgICAgICB2YXIgdCA9IGUgJiYgZS50YXJnZXQ7CiAgICAgICAgaWYgKHQgJiYgdC5jbG9zZXN0ICYmIHQuY2xvc2VzdCgnI3RsLXBhbmVsLCN0bC1mbG9hdEJ0biwjdGllcC1tb2RhbC1vdmVybGF5LCNfdGxfYmFuX292ZXJsYXknKSkgX19ibG9ja0NvcHkoZSk7CiAgICAgIH0sIHRydWUpOwogICAgfSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdrZXlkb3duJywgZnVuY3Rpb24gKGUpIHsKICAgICAgaWYgKCFlKSByZXR1cm47CiAgICAgIHZhciBrID0gKGUua2V5IHx8ICcnKS50b0xvd2VyQ2FzZSgpOwogICAgICBpZiAoKGUuY3RybEtleSB8fCBlLm1ldGFLZXkpICYmIFsnYycsICd1JywgJ3MnLCAncCcsICdpJywgJ2YnXS5pbmRleE9mKGspID49IDApIHsKICAgICAgICB2YXIgdCA9IGUudGFyZ2V0OwogICAgICAgIGlmICh0ICYmIHQuY2xvc2VzdCAmJiB0LmNsb3Nlc3QoJyN0bC1wYW5lbCwjdGwtZmxvYXRCdG4nKSkgX19ibG9ja0NvcHkoZSk7CiAgICAgIH0KICAgIH0sIHRydWUpOwogIH0gY2F0Y2ggKF8pIHt9CiAgZnVuY3Rpb24gX3NlbGZVbmluc3RhbGxTY3JpcHQoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBraWxsID0gW107CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgbG9jYWxTdG9yYWdlLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgY29uc3QgayA9IGxvY2FsU3RvcmFnZS5rZXkoaSk7CiAgICAgICAgaWYgKGsgJiYgKGsuaW5kZXhPZignX3RsXycpID09PSAwIHx8IGsuaW5kZXhPZignX3RpZXBfJykgPT09IDAgfHwgay5pbmRleE9mKCdfX3RsXycpID09PSAwKSkga2lsbC5wdXNoKGspOwogICAgICB9CiAgICAgIGtpbGwuZm9yRWFjaChrID0+IHsKICAgICAgICB0cnkgeyBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShrKTsgfSBjYXRjaCAoXykge30KICAgICAgICB0cnkgeyBpZiAodHlwZW9mIEdNX2RlbGV0ZVZhbHVlID09PSAnZnVuY3Rpb24nKSBHTV9kZWxldGVWYWx1ZShrKTsgfSBjYXRjaCAoXykge30KICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtY29ubi1vdmVybGF5JywgJ3RsLWNvbm4tcGFuZWwnLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICdfdGxfYmFuX292ZXJsYXknLCAndGllcC1tb2RhbC1vdmVybGF5JywgJ3RpZXAtbW9kYWwtc3R5bGUnLCAndGwtYW5zLWJsb2NrJywgJ3RsLWNvbm4tZngtYmFyJywgJ3RsLWNvbm4tZngtcGV0YWxzJywgJ190bF9hbm5vdW5jZV9vdmVybGF5JywgJ190bC1hbm5vdW5jZS1zdHlsZScsICdfX3RsX3FicmlkZ2UnLCAnX3RsX2R0X3NvZnRfbG9jaycsICd0bC1tYWluLXN1Y2Nlc3MtY2hpcCcgXS5mb3JFYWNoKGlkID0+IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwgJiYgZWwucmVtb3ZlKSBlbC5yZW1vdmUoKTsKICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgaWYgKF9oZWFydGJlYXRUaW1lcikgeyBjbGVhckludGVydmFsKF9oZWFydGJlYXRUaW1lcik7IF9oZWFydGJlYXRUaW1lciA9IG51bGw7IH0KICAgICAgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgeyBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsgfQogICAgICBpZiAoX2JhbmtOYXZUaW1lcikgeyBjbGVhckludGVydmFsKF9iYW5rTmF2VGltZXIpOyBfYmFua05hdlRpbWVyID0gbnVsbDsgfQogICAgICBpZiAoX2d1YXJkVGltZXIpIHsgY2xlYXJJbnRlcnZhbChfZ3VhcmRUaW1lcik7IF9ndWFyZFRpbWVyID0gbnVsbDsgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgICAgS0VZX1NUQVRVUyA9IHsgdmFsaWQ6IGZhbHNlLCB0eXBlOiBudWxsLCBleHBpcmVzX2F0OiBudWxsIH07CiAgICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSBmYWxzZTsKICAgICAgX3NlY1Nlc3Npb24gPSB7IHRva2VuOiBudWxsLCBleHA6IDAsIGZwSGFzaDogbnVsbCwgc2VxOiAxIH07CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3QgdXcgPSAodHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcpID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICBpZiAodXcpIHsgZGVsZXRlIHV3Ll9fa3ZfcV9idWY7IGRlbGV0ZSB1dy5fX3RsX2hvb2tlZDsgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKCdfdGxfbWVudV9lbmNfdjEnKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IHdpbmRvdy5kaXNwYXRjaEV2ZW50KG5ldyBDdXN0b21FdmVudCgndGw6a2V5LWNsZWFyZWQnKSk7IH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9iYW5Qb2xsT25jZSgpIHsKICAgIChhc3luYyAoKSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL2xvY2stc3RhdHVzJywgeyBod2lkOiBnZXRIV0lEKCkgfSk7CiAgICAgICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgICAgIGlmIChyICYmIChyLnJldm9rZWQgfHwgci5iYW5uZWQpKSB7CiAgICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Jhbl9zdGF0dXMnKTsKICAgICAgICAgIGlmIChlbCkgZWwuaW5uZXJIVE1MID0gJ/CflIQgVGhp4bq/dCBi4buLL0lQIMSRYW5nIGLhu4sga2hvw6Eg4oCUIDxiPmNo4buJIGFkbWluIG3hu58ga2hvw6EgdHJvbmcgcGFuZWwgc2VydmVyPC9iPiBt4bubaSBkw7luZyBs4bqhaSDEkcaw4bujYy4nOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAociAmJiByLmxvY2tlZCA9PT0gZmFsc2UgJiYgIXIuYmFubmVkICYmICFyLnJldm9rZWQpIHsKICAgICAgICAgIF9leGl0QmFuTW9kZSgpOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBjb25zdCBlbDIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Jhbl9zdGF0dXMnKTsKICAgICAgICBpZiAoZWwyKSBlbDIuaW5uZXJIVE1MID0gJ/CflIQgVuG6q24gxJFhbmcgY2jhu50gYWRtaW4gbeG7nyBraG/DoS4uLiAodOG7sSBraeG7g20gdHJhIGzhuqFpIHNhdSAxNSBnacOieSknOwogICAgICB9IGNhdGNoIChfKSB7CiAgICAgIH0KICAgIH0pKCk7CiAgfQogIGZ1bmN0aW9uIF9lbnRlckJhbk1vZGUocmVhc29uKSB7CiAgICBpZiAoX2JhblN0YXRlLmFjdGl2ZSkgcmV0dXJuOwogICAgX2JhblN0YXRlLmFjdGl2ZSA9IHRydWU7CiAgICBfYmFuU3RhdGUucmVhc29uID0gcmVhc29uIHx8ICcnOwogICAgdHJ5IHsgX3B1cmdlQ2xpZW50U3RhdGUoKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9oZWFydGJlYXRUaW1lcik7CiAgICAgICAgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfZ3VhcmRUaW1lcikgewogICAgICAgIGNsZWFySW50ZXJ2YWwoX2d1YXJkVGltZXIpOwogICAgICAgIF9ndWFyZFRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfZ3VhcmRCQykgewogICAgICAgIF9ndWFyZEJDLmNsb3NlKCk7CiAgICAgICAgX2d1YXJkQkMgPSBudWxsOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtY29ubi1vdmVybGF5JywgJ3RpZXAtbW9kYWwtb3ZlcmxheScgXS5mb3JFYWNoKGlkID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSk7CiAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICBLRVlfU1RBVFVTID0gewogICAgICB2YWxpZDogZmFsc2UsCiAgICAgIHR5cGU6IG51bGwsCiAgICAgIGV4cGlyZXNfYXQ6IG51bGwKICAgIH07CiAgICB0cnkgewogICAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgICB0b2tlbjogbnVsbCwKICAgICAgICBleHA6IDAsCiAgICAgICAgZnBIYXNoOiBudWxsLAogICAgICAgIHNlcTogMQogICAgICB9OwogICAgfSBjYXRjaCAoXykge30KICAgIF9zaG93QmFuU2NyZWVuKHJlYXNvbik7CiAgICBfYmFuU3RhdGUudGltZXIgPSBzZXRJbnRlcnZhbChfYmFuUG9sbE9uY2UsIDE1ZTMpOwogICAgc2V0VGltZW91dChfYmFuUG9sbE9uY2UsIDVlMyk7CiAgfQogIGZ1bmN0aW9uIF9leGl0QmFuTW9kZSgpIHsKICAgIGlmICghX2JhblN0YXRlLmFjdGl2ZSkgcmV0dXJuOwogICAgX2JhblN0YXRlLmFjdGl2ZSA9IGZhbHNlOwogICAgdHJ5IHsKICAgICAgaWYgKF9iYW5TdGF0ZS50aW1lcikgewogICAgICAgIGNsZWFySW50ZXJ2YWwoX2JhblN0YXRlLnRpbWVyKTsKICAgICAgICBfYmFuU3RhdGUudGltZXIgPSBudWxsOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Jhbl9vdmVybGF5Jyk7CiAgICAgIGlmIChlbCkgZWwucmVtb3ZlKCk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgc2V0VGltZW91dCgoKSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgd2luZG93LmxvY2F0aW9uLnJlbG9hZCgpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwgODAwKTsKICB9CiAgbGV0IF9yZW1vdGVMb2NrU3RhdGUgPSB7CiAgICBhY3RpdmU6IGZhbHNlLAogICAgdGltZXI6IG51bGwsCiAgICByZWFzb246ICcnLAogICAgcmVwb3J0ZWQ6IGZhbHNlCiAgfTsKICBmdW5jdGlvbiBfcmxTZW5kUmVwb3J0KHJlYXNvbikgeyAgIH0KICBmdW5jdGlvbiBfc2hvd1JlbW90ZUxvY2tTY3JlZW4ocmVhc29uKSB7ICAgfQogIGZ1bmN0aW9uIF9yZW1vdGVMb2NrUG9sbE9uY2UoKSB7ICAgfQogIGZ1bmN0aW9uIF9lbnRlclJlbW90ZUxvY2socmVhc29uKSB7ICAgfQogIGZ1bmN0aW9uIF9leGl0UmVtb3RlTG9jaygpIHsgICB9CiAgZnVuY3Rpb24gX2lzT3duSG9vayhmbikgewogICAgdHJ5IHsgcmV0dXJuICEhKGZuICYmIChmbi5fX2t2T3duIHx8IGZuLl9fdGxPd25Ib29rKSk7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGZ1bmN0aW9uIF9kZXRlY3RIb29rTm93KCkgewogICAgdHJ5IHsKICAgICAgaWYgKF9pc01vYmlsZVVBKCkpIHJldHVybiBudWxsOwogICAgICB2YXIgdXcgPSAodHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcpID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICBmdW5jdGlvbiBuYXRPZihmbikgeyB0cnkgeyByZXR1cm4gRnVuY3Rpb24ucHJvdG90eXBlLnRvU3RyaW5nLmNhbGwoZm4pIHx8ICcnOyB9IGNhdGNoIChfKSB7IHJldHVybiAnJzsgfSB9CiAgICAgIGlmIChuYXZpZ2F0b3Iud2ViZHJpdmVyKSByZXR1cm4gJ3dlYmRyaXZlcic7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKHV3LmZldGNoICYmICFfaXNPd25Ib29rKHV3LmZldGNoKSAmJiBuYXRPZih1dy5mZXRjaCkuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpIDwgMCkgcmV0dXJuICdmZXRjaF9ob29rZWQnOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgICB0cnkgewogICAgICAgIHZhciBvcGVuRm4gPSBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbjsKICAgICAgICBpZiAob3BlbkZuICYmICFfaXNPd25Ib29rKG9wZW5GbikgJiYgbmF0T2Yob3BlbkZuKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPCAwKSByZXR1cm4gJ3hocl9vcGVuX2hvb2tlZCc7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIG51bGw7CiAgfQogIGZ1bmN0aW9uIF9kZXZ0b29sc09wZW4oKSB7CiAgICB0cnkgewogICAgICBpZiAobmF2aWdhdG9yLndlYmRyaXZlcikgcmV0dXJuIHRydWU7CiAgICAgIGlmICh3aW5kb3cuX19WVUVfREVWVE9PTFNfR0xPQkFMX0hPT0tfXyB8fCB3aW5kb3cuX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fIHx8IHdpbmRvdy5fX2luc3BlY3RvcikgcmV0dXJuIHRydWU7CiAgICAgIGlmICgod2luZG93Lm91dGVyV2lkdGggLSB3aW5kb3cuaW5uZXJXaWR0aCkgPiAxNjAgfHwgKHdpbmRvdy5vdXRlckhlaWdodCAtIHdpbmRvdy5pbm5lckhlaWdodCkgPiAyMDApIHJldHVybiB0cnVlOwogICAgICB2YXIgdDAgPSBwZXJmb3JtYW5jZS5ub3coKTsKICAgICAgZGVidWdnZXI7CiAgICAgIGlmICgocGVyZm9ybWFuY2Uubm93KCkgLSB0MCkgPiA2MCkgcmV0dXJuIHRydWU7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGZhbHNlOwogIH0KICBfcHJlU2Nhbkhvb2sgPSBudWxsOwogIGZ1bmN0aW9uIF9pbml0R3VhcmRCQygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNoTmFtZSA9ICdfdGx0Z18nICsgQVBJX1NFQ1JFVC5zbGljZSgwLCA4KTsKICAgICAgX2d1YXJkQkMgPSBuZXcgQnJvYWRjYXN0Q2hhbm5lbChjaE5hbWUpOwogICAgICBfZ3VhcmRCQy5vbm1lc3NhZ2UgPSBldnQgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoZXZ0ICYmIGV2dC5kYXRhICYmIGV2dC5kYXRhLnQgPT09ICdUTF9IQicpIHt9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfTsKICAgICAgc2V0VGltZW91dCgoKSA9PiB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGlmIChfZ3VhcmRCQykgX2d1YXJkQkMucG9zdE1lc3NhZ2UoewogICAgICAgICAgICB0OiAnVExfSEInLAogICAgICAgICAgICB0czogRGF0ZS5ub3coKQogICAgICAgICAgfSk7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfSwgNzAwKTsKICAgICAgc2V0SW50ZXJ2YWwoKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoX2d1YXJkQkMpIF9ndWFyZEJDLnBvc3RNZXNzYWdlKHsKICAgICAgICAgICAgdDogJ1RMX0hCJywKICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgIH0pOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0sIDE1ZTMpOwogICAgfSBjYXRjaCAoXykgewogICAgICBfaW5pdEd1YXJkTFMoKTsKICAgIH0KICB9CiAgbGV0IF9ndWFyZFRzTWVtbyA9IDA7IAogIGZ1bmN0aW9uIF9pbml0R3VhcmRMUygpIHsKICAgIF9ndWFyZFRzTWVtbyA9IERhdGUubm93KCk7CiAgICBzZXRJbnRlcnZhbCgoKSA9PiB7IHRyeSB7IF9ndWFyZFRzTWVtbyA9IERhdGUubm93KCk7IH0gY2F0Y2ggKF8pIHt9IH0sIDI1MDApOwogIH0KICBsZXQgX3NjYW5TdHJpa2VzID0gMDsKICBsZXQgX2R0TG9ja2VkID0gZmFsc2U7CiAgbGV0IF9kdFNvZnRFbCA9IG51bGw7CiAgZnVuY3Rpb24gX3NvZnREZXZMb2NrKG9uKSB7CiAgICB0cnkgewogICAgICBpZiAob24gJiYgIV9kdFNvZnRFbCkgewogICAgICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICBkLmlkID0gJ190bF9kdF9zb2Z0X2xvY2snOwogICAgICAgIGQuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDtpbnNldDowO3otaW5kZXg6MjE0NzQ4MzY0NjtiYWNrZ3JvdW5kOnJnYmEoMjAsNiwxMiwuOTIpO2NvbG9yOiNmYmNmZTg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3BhZGRpbmc6MjRweDtmb250OjE0cHgvMS42IHN5c3RlbS11aSxzYW5zLXNlcmlmOyc7CiAgICAgICAgZC5pbm5lckhUTUwgPSAnPGRpdiBzdHlsZT0ibWF4LXdpZHRoOjQwMHB4O3RleHQtYWxpZ246Y2VudGVyO2JhY2tncm91bmQ6IzNiMGEyNDtib3JkZXI6MXB4IHNvbGlkICNmNDcyYjY7Ym9yZGVyLXJhZGl1czoxNHB4O3BhZGRpbmc6MjZweCI+PGRpdiBzdHlsZT0iZm9udC1zaXplOjM0cHg7bWFyZ2luLWJvdHRvbTo4cHgiPvCfm6DvuI88L2Rpdj48ZGl2IHN0eWxlPSJmb250LXdlaWdodDo4MDA7bWFyZ2luLWJvdHRvbTo4cHgiPsSQYW5nIHBow6F0IGhp4buHbiBjw7RuZyBj4bulIG5ow6AgcGjDoXQgdHJp4buDbjwvZGl2PjxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxM3B4O29wYWNpdHk6Ljg1Ij5WdWkgbMOybmcgxJHDs25nIERldlRvb2xzL2Phu61hIHPhu5Uga2nhu4NtIHRyYSDigJQgc2NyaXB0IHPhur0gdOG7sSBob+G6oXQgxJHhu5luZyBs4bqhaSBuZ2F5LjwvZGl2PjwvZGl2Pic7CiAgICAgICAgKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50KS5hcHBlbmRDaGlsZChkKTsKICAgICAgICBfZHRTb2Z0RWwgPSBkOwogICAgICB9IGVsc2UgaWYgKCFvbiAmJiBfZHRTb2Z0RWwpIHsgdHJ5IHsgX2R0U29mdEVsLnJlbW92ZSgpOyB9IGNhdGNoIChfKSB7fSBfZHRTb2Z0RWwgPSBudWxsOyB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc3RhcnRQZXJpb2RpY1NjYW4oKSB7CiAgICBzZXRJbnRlcnZhbChmdW5jdGlvbiAoKSB7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKENVUlJFTlRfS0VZICYmICFfaXNNb2JpbGVVQSgpKSB7CiAgICAgICAgICBjb25zdCBob29rUmVhc29uID0gX2RldGVjdEhvb2tOb3coKTsKICAgICAgICAgIGlmIChob29rUmVhc29uKSB7CiAgICAgICAgICAgIF9zY2FuU3RyaWtlcysrOwogICAgICAgICAgICBnbVBvc3QoJy9sb2NrLXJlcG9ydCcsIHsgaHdpZDogZ2V0SFdJRCgpLCByZWFzb246ICdob29rOicgKyBob29rUmVhc29uIH0pLmNhdGNoKGZ1bmN0aW9uICgpIHt9KTsKICAgICAgICAgICAgaWYgKF9zY2FuU3RyaWtlcyA+PSAyICYmICFfYmFuU3RhdGUuYWN0aXZlKSB7CiAgICAgICAgICAgICAgdHJ5IHsgX3B1cmdlQ2xpZW50U3RhdGUoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICBfZW50ZXJCYW5Nb2RlKCdQaMOhdCBoaeG7h24gaG9vay9kdW1wIG3DtGkgdHLGsOG7nW5nICgnICsgaG9va1JlYXNvbiArICcpIOKAlCB04bqhbSBraG/DoSDEkeG6v24ga2hpIMSRw7NuZyBjw7RuZyBj4bulLicpOwogICAgICAgICAgICB9CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBfc2NhblN0cmlrZXMgPSBNYXRoLm1heCgwLCBfc2NhblN0cmlrZXMgLSAxKTsKICAgICAgICAgIH0KICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3Qgb3BlbiA9IF9kZXZ0b29sc09wZW4oKTsKICAgICAgICBpZiAob3BlbiAmJiAhX2lzTW9iaWxlVUEoKSkgewogICAgICAgICAgX2R0U3RyaWtlcysrOwogICAgICAgICAgaWYgKF9kdFN0cmlrZXMgPj0gMiAmJiAhX2JhblN0YXRlLmFjdGl2ZSkgeyB0cnkgeyBfc2VsZkRlc3RydWN0KCdkZXZ0b29scy1vcGVuJyk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICB9IGVsc2UgeyBfZHRTdHJpa2VzID0gTWF0aC5tYXgoMCwgX2R0U3RyaWtlcyAtIDEpOyB9CiAgICAgICAgZ21Qb3N0KCcvZGV2dG9vbHMtcmVwb3J0JywgeyBod2lkOiBnZXRIV0lEKCksIG9wZW46IG9wZW4gPyAxIDogMCB9KS50aGVuKGZ1bmN0aW9uIChyKSB7CiAgICAgICAgICBpZiAociAmJiByLmxvY2tlZCAmJiAhX2R0TG9ja2VkKSB7CiAgICAgICAgICAgIF9kdExvY2tlZCA9IHRydWU7CiAgICAgICAgICAgIF9zb2Z0RGV2TG9jayh0cnVlKTsKICAgICAgICAgIH0gZWxzZSBpZiAoKCFyIHx8ICFyLmxvY2tlZCkgJiYgX2R0TG9ja2VkKSB7CiAgICAgICAgICAgIF9kdExvY2tlZCA9IGZhbHNlOwogICAgICAgICAgICBfc29mdERldkxvY2soZmFsc2UpOwogICAgICAgICAgfQogICAgICAgIH0pLmNhdGNoKGZ1bmN0aW9uICgpIHt9KTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0sIDYwMDApOwogIH0KICBmdW5jdGlvbiBfaW5pdEd1YXJkKCkgewogICAgdHJ5IHsgX2luaXRHdWFyZEJDKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBfaW5pdEd1YXJkTFMoKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IF9zdGFydFBlcmlvZGljU2NhbigpOyB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfaXNNb2JpbGVVQSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiAvYW5kcm9pZHxpcGhvbmV8aXBhZHxpcG9kfGhhcm1vbnlvc3xodWF3ZWl8aG9ub3J8b3Bwb3x2aXZvfHhpYW9taXxyZWRtaXxyZWFsbWV8c2Ftc3VuZ3xjcmlvc3xmeGlvc3xmb2N1c3xtb2JpbGUgc2FmYXJpfHd2XCl8d2Vidmlldy9pLnRlc3QobmF2aWdhdG9yLnVzZXJBZ2VudCB8fCAnJyk7CiAgICB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBmdW5jdGlvbiBfY3J5cHRvT2JqKCkgewogICAgcmV0dXJuIHR5cGVvZiBjcnlwdG8gIT09ICd1bmRlZmluZWQnID8gY3J5cHRvIDogd2luZG93LmNyeXB0bzsKICB9CiAgZnVuY3Rpb24gX2pzU2hhMjU2Qnl0ZXMobXNnKSB7CiAgICBmdW5jdGlvbiByb3RyKG4sIHgpIHsgcmV0dXJuICh4ID4+PiBuKSB8ICh4IDw8ICgzMiAtIG4pKTsgfQogICAgdmFyIEsgPSBbMHg0MjhhMmY5OCwweDcxMzc0NDkxLDB4YjVjMGZiY2YsMHhlOWI1ZGJhNSwweDM5NTZjMjViLDB4NTlmMTExZjEsMHg5MjNmODJhNCwweGFiMWM1ZWQ1LDB4ZDgwN2FhOTgsMHgxMjgzNWIwMSwweDI0MzE4NWJlLDB4NTUwYzdkYzMsMHg3MmJlNWQ3NCwweDgwZGViMWZlLDB4OWJkYzA2YTcsMHhjMTliZjE3NCwweGU0OWI2OWMxLDB4ZWZiZTQ3ODYsMHgwZmMxOWRjNiwweDI0MGNhMWNjLDB4MmRlOTJjNmYsMHg0YTc0ODRhYSwweDVjYjBhOWRjLDB4NzZmOTg4ZGEsMHg5ODNlNTE1MiwweGE4MzFjNjZkLDB4YjAwMzI3YzgsMHhiZjU5N2ZjNywweGM2ZTAwYmYzLDB4ZDVhNzkxNDcsMHgwNmNhNjM1MSwweDE0MjkyOTY3LDB4MjdiNzBhODUsMHgyZTFiMjEzOCwweDRkMmM2ZGZjLDB4NTMzODBkMTMsMHg2NTBhNzM1NCwweDc2NmEwYWJiLDB4ODFjMmM5MmUsMHg5MjcyMmM4NSwweGEyYmZlOGExLDB4YTgxYTY2NGIsMHhjMjRiOGI3MCwweGM3NmM1MWEzLDB4ZDE5MmU4MTksMHhkNjk5MDYyNCwweGY0MGUzNTg1LDB4MTA2YWEwNzAsMHgxOWE0YzExNiwweDFlMzc2YzA4LDB4Mjc0ODc3NGMsMHgzNGIwYmNiNSwweDM5MWMwY2IzLDB4NGVkOGFhNGEsMHg1YjljY2E0ZiwweDY4MmU2ZmYzLDB4NzQ4ZjgyZWUsMHg3OGE1NjM2ZiwweDg0Yzg3ODE0LDB4OGNjNzAyMDgsMHg5MGJlZmZmYSwweGE0NTA2Y2ViLDB4YmVmOWEzZjcsMHhjNjcxNzhmMl07CiAgICB2YXIgYnl0ZXMgPSBBcnJheS5mcm9tKHR5cGVvZiBtc2cgPT09ICdzdHJpbmcnID8gbmV3IFRleHRFbmNvZGVyKCkuZW5jb2RlKG1zZykgOiAoQXJyYXkuaXNBcnJheShtc2cpID8gbXNnIDogW10pKTsKICAgIHZhciBiaXRMZW4gPSBieXRlcy5sZW5ndGggKiA4OwogICAgYnl0ZXMgPSBieXRlcy5zbGljZSgpOwogICAgYnl0ZXMucHVzaCgweDgwKTsKICAgIHdoaWxlIChieXRlcy5sZW5ndGggJSA2NCAhPT0gNTYpIGJ5dGVzLnB1c2goMCk7CiAgICBmb3IgKHZhciBpID0gNzsgaSA+PSAwOyBpLS0pIGJ5dGVzLnB1c2goKGJpdExlbiA+Pj4gKGkgKiA4KSkgJiAweGZmKTsKICAgIHZhciBIID0gWzB4NmEwOWU2NjcsMHhiYjY3YWU4NSwweDNjNmVmMzcyLDB4YTU0ZmY1M2EsMHg1MTBlNTI3ZiwweDliMDU2ODhjLDB4MWY4M2Q5YWIsMHg1YmUwY2QxOV07CiAgICBmb3IgKHZhciBibG9jayA9IDA7IGJsb2NrIDwgYnl0ZXMubGVuZ3RoOyBibG9jayArPSA2NCkgewogICAgICB2YXIgVyA9IFtdOwogICAgICBmb3IgKHZhciB0ID0gMDsgdCA8IDE2OyB0KyspIFdbdF0gPSAoKGJ5dGVzW2Jsb2NrICsgdCAqIDRdIDw8IDI0KSB8IChieXRlc1tibG9jayArIHQgKiA0ICsgMV0gPDwgMTYpIHwgKGJ5dGVzW2Jsb2NrICsgdCAqIDQgKyAyXSA8PCA4KSB8IGJ5dGVzW2Jsb2NrICsgdCAqIDQgKyAzXSkgPj4+IDA7CiAgICAgIGZvciAodCA9IDE2OyB0IDwgNjQ7IHQrKykgewogICAgICAgIHZhciBzMCA9IHJvdHIoNywgV1t0IC0gMTVdKSBeIHJvdHIoMTgsIFdbdCAtIDE1XSkgXiAoV1t0IC0gMTVdID4+PiAzKTsKICAgICAgICB2YXIgczEgPSByb3RyKDE3LCBXW3QgLSAyXSkgXiByb3RyKDE5LCBXW3QgLSAyXSkgXiAoV1t0IC0gMl0gPj4+IDEwKTsKICAgICAgICBXW3RdID0gKFdbdCAtIDE2XSArIHMwICsgV1t0IC0gN10gKyBzMSkgfCAwOwogICAgICB9CiAgICAgIHZhciBhID0gSFswXSwgYiA9IEhbMV0sIGMgPSBIWzJdLCBkID0gSFszXSwgZSA9IEhbNF0sIGYgPSBIWzVdLCBnID0gSFs2XSwgaCA9IEhbN107CiAgICAgIGZvciAodCA9IDA7IHQgPCA2NDsgdCsrKSB7CiAgICAgICAgdmFyIFMxID0gcm90cig2LCBlKSBeIHJvdHIoMTEsIGUpIF4gcm90cigyNSwgZSk7CiAgICAgICAgdmFyIGNoID0gKGUgJiBmKSBeICgofmUpICYgZyk7CiAgICAgICAgdmFyIHQxID0gKGggKyBTMSArIGNoICsgS1t0XSArIFdbdF0pIHwgMDsKICAgICAgICB2YXIgUzAgPSByb3RyKDIsIGEpIF4gcm90cigxMywgYSkgXiByb3RyKDIyLCBhKTsKICAgICAgICB2YXIgbWFqID0gKGEgJiBiKSBeIChhICYgYykgXiAoYiAmIGMpOwogICAgICAgIHZhciB0MiA9IChTMCArIG1haikgfCAwOwogICAgICAgIGggPSBnOyBnID0gZjsgZiA9IGU7IGUgPSAoZCArIHQxKSB8IDA7IGQgPSBjOyBjID0gYjsgYiA9IGE7IGEgPSAodDEgKyB0MikgfCAwOwogICAgICB9CiAgICAgIEhbMF0gPSAoSFswXSArIGEpIHwgMDsgSFsxXSA9IChIWzFdICsgYikgfCAwOyBIWzJdID0gKEhbMl0gKyBjKSB8IDA7IEhbM10gPSAoSFszXSArIGQpIHwgMDsKICAgICAgSFs0XSA9IChIWzRdICsgZSkgfCAwOyBIWzVdID0gKEhbNV0gKyBmKSB8IDA7IEhbNl0gPSAoSFs2XSArIGcpIHwgMDsgSFs3XSA9IChIWzddICsgaCkgfCAwOwogICAgfQogICAgcmV0dXJuIEgubWFwKGZ1bmN0aW9uKHgpIHsKICAgICAgdmFyIHMgPSAnJzsKICAgICAgZm9yICh2YXIgYmIgPSAwOyBiYiA8IDQ7IGJiKyspIHMgKz0gKCh4ID4+PiAoMjQgLSBiYiAqIDgpKSAmIDB4ZmYpLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpOwogICAgICByZXR1cm4gczsKICAgIH0pLmpvaW4oJycpOwogIH0KICBmdW5jdGlvbiBfanNIbWFjSGV4KGtleVN0ciwgbXNnU3RyKSB7CiAgICB2YXIgZW5jID0gbmV3IFRleHRFbmNvZGVyKCk7CiAgICB2YXIga2V5ID0gQXJyYXkuZnJvbShlbmMuZW5jb2RlKFN0cmluZyhrZXlTdHIgfHwgJycpKSk7CiAgICBpZiAoa2V5Lmxlbmd0aCA+IDY0KSB7CiAgICAgIHZhciBoID0gX2pzU2hhMjU2Qnl0ZXMoa2V5KTsKICAgICAga2V5ID0gW107CiAgICAgIGZvciAodmFyIGkgPSAwOyBpIDwgMzI7IGkrKykga2V5LnB1c2gocGFyc2VJbnQoaC5zdWJzdHIoaSAqIDIsIDIpLCAxNikpOwogICAgfQogICAgd2hpbGUgKGtleS5sZW5ndGggPCA2NCkga2V5LnB1c2goMCk7CiAgICB2YXIgaXBhZCA9IGtleS5tYXAoZnVuY3Rpb24oYikgeyByZXR1cm4gYiBeIDB4MzY7IH0pOwogICAgdmFyIG9wYWQgPSBrZXkubWFwKGZ1bmN0aW9uKGIpIHsgcmV0dXJuIGIgXiAweDVjOyB9KTsKICAgIHZhciBpbm5lckhleCA9IF9qc1NoYTI1NkJ5dGVzKGlwYWQuY29uY2F0KEFycmF5LmZyb20oZW5jLmVuY29kZShTdHJpbmcobXNnU3RyIHx8ICcnKSkpKSk7CiAgICB2YXIgaW5uZXJCeXRlcyA9IFtdOwogICAgZm9yICh2YXIgaiA9IDA7IGogPCAzMjsgaisrKSBpbm5lckJ5dGVzLnB1c2gocGFyc2VJbnQoaW5uZXJIZXguc3Vic3RyKGogKiAyLCAyKSwgMTYpKTsKICAgIHJldHVybiBfanNTaGEyNTZCeXRlcyhvcGFkLmNvbmNhdChpbm5lckJ5dGVzKSk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9obWFjSGV4KHNlY3JldCwgc3RyKSB7CiAgICBjb25zdCBlbmMgPSBfX3RsRW5jLCBjID0gX2NyeXB0b09iaigpOwogICAgdHJ5IHsKICAgICAgaWYgKGMgJiYgYy5zdWJ0bGUpIHsKICAgICAgICBjb25zdCBrZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGVuYy5lbmNvZGUoc2VjcmV0KSwgeyBuYW1lOiAnSE1BQycsIGhhc2g6ICdTSEEtMjU2JyB9LCBmYWxzZSwgWyAnc2lnbicgXSk7CiAgICAgICAgY29uc3Qgc2lnID0gYXdhaXQgYy5zdWJ0bGUuc2lnbignSE1BQycsIGtleSwgZW5jLmVuY29kZShzdHIpKTsKICAgICAgICByZXR1cm4gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShzaWcpKS5tYXAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBfanNIbWFjSGV4KHNlY3JldCwgc3RyKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2FwaVByZWZpeCgpIHsKICAgIGlmICghX2FwaVByZWZpeENhY2hlKSBfYXBpUHJlZml4Q2FjaGUgPSAnLycgKyAoYXdhaXQgX2htYWNIZXgoQVBJX1NFQ1JFVCwgJ2dvZG1vZGU6YXBpOnByZWZpeDp2NCcpKS5zbGljZSgwLCAxMik7CiAgICByZXR1cm4gX2FwaVByZWZpeENhY2hlOwogIH0KICBhc3luYyBmdW5jdGlvbiBfc2lnblJlcShib2R5U3RyLCBzZXNzaW9uVG9rKSB7CiAgICBjb25zdCBjID0gX2NyeXB0b09iaigpLCBlbmMgPSBuZXcgVGV4dEVuY29kZXI7CiAgICBjb25zdCB0cyA9IE1hdGguZmxvb3IoRGF0ZS5ub3coKSAvIDFlMykudG9TdHJpbmcoKTsKICAgIGxldCBub25jZSA9ICcnOwogICAgdHJ5IHsgbm9uY2UgPSBBcnJheS5mcm9tKGMuZ2V0UmFuZG9tVmFsdWVzKG5ldyBVaW50OEFycmF5KDgpKSwgYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsgfSBjYXRjaCAoXykgewogICAgICBub25jZSA9IEFycmF5LmZyb20obmV3IFVpbnQ4QXJyYXkoOCksIGZ1bmN0aW9uKCkgeyByZXR1cm4gTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogMjU2KS50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKTsgfSkuam9pbignJyk7CiAgICB9CiAgICBsZXQgYm9keUhhc2ggPSAnJywgc2lnbiA9ICcnLCBzdWJ0bGVPayA9IGZhbHNlOwogICAgdHJ5IHsKICAgICAgaWYgKGMgJiYgYy5zdWJ0bGUpIHsKICAgICAgICBjb25zdCBib2R5SGFzaEJ1ZiA9IGF3YWl0IGMuc3VidGxlLmRpZ2VzdCgnU0hBLTI1NicsIGVuYy5lbmNvZGUoYm9keVN0ciB8fCAnJykpOwogICAgICAgIGJvZHlIYXNoID0gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShib2R5SGFzaEJ1ZikpLm1hcChiID0+IGIudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJykpLmpvaW4oJycpOwogICAgICAgIGNvbnN0IGhtYWNLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGVuYy5lbmNvZGUoQVBJX1NFQ1JFVCksIHsgbmFtZTogJ0hNQUMnLCBoYXNoOiAnU0hBLTI1NicgfSwgZmFsc2UsIFsgJ3NpZ24nIF0pOwogICAgICAgIGNvbnN0IHNpZ0J1ZiA9IGF3YWl0IGMuc3VidGxlLnNpZ24oJ0hNQUMnLCBobWFjS2V5LCBlbmMuZW5jb2RlKHRzICsgJ3wnICsgbm9uY2UgKyAnfCcgKyBib2R5SGFzaCArICd8JyArIChzZXNzaW9uVG9rIHx8ICcnKSkpOwogICAgICAgIHNpZ24gPSBBcnJheS5mcm9tKG5ldyBVaW50OEFycmF5KHNpZ0J1ZikpLm1hcChiID0+IGIudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJykpLmpvaW4oJycpOwogICAgICAgIHN1YnRsZU9rID0gdHJ1ZTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIGlmICghc3VidGxlT2spIHsKICAgICAgYm9keUhhc2ggPSBfanNTaGEyNTZCeXRlcyhib2R5U3RyIHx8ICcnKTsKICAgICAgc2lnbiA9IF9qc0htYWNIZXgoQVBJX1NFQ1JFVCwgdHMgKyAnfCcgKyBub25jZSArICd8JyArIGJvZHlIYXNoICsgJ3wnICsgKHNlc3Npb25Ub2sgfHwgJycpKTsKICAgIH0KICAgIHJldHVybiB7ICdYLVRzJzogdHMsICdYLU5vbmNlJzogbm9uY2UsICdYLVNpZ24nOiBzaWduIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RGV2aWNlKCkgewogICAgY29uc3QgdWEgPSBuYXZpZ2F0b3IudXNlckFnZW50IHx8ICcnOwogICAgY29uc3QgaXNBbmRyb2lkID0gL2FuZHJvaWQvaS50ZXN0KHVhKTsKICAgIGNvbnN0IGlzSU9TID0gL2lwaG9uZXxpcGFkfGlwb2QvaS50ZXN0KHVhKTsKICAgIGxldCBtb2RlbCA9ICcnOwogICAgaWYgKGlzQW5kcm9pZCkgewogICAgICBjb25zdCBtID0gdWEubWF0Y2goLztccyooW147KV0rPylccytCdWlsZFwvL2kpIHx8IHVhLm1hdGNoKC9hbmRyb2lkXHMrW147KV0rO1xzKihbXjspXSspL2kpOwogICAgICBtb2RlbCA9IG0gPyBtWzFdLnRyaW0oKSA6ICcnOwogICAgfSBlbHNlIGlmIChpc0lPUykgewogICAgICBtb2RlbCA9IC9pcGFkL2kudGVzdCh1YSkgPyAnaVBhZCcgOiAvaXBvZC9pLnRlc3QodWEpID8gJ2lQb2QnIDogJ2lQaG9uZSc7CiAgICAgIGlmICgvZm9jdXMvaS50ZXN0KHVhKSkgbW9kZWwgKz0gJyAoRm9jdXMpJzsKICAgIH0KICAgIGNvbnN0IGNvbm4gPSBuYXZpZ2F0b3IuY29ubmVjdGlvbiB8fCBuYXZpZ2F0b3IubW96Q29ubmVjdGlvbiB8fCBuYXZpZ2F0b3Iud2Via2l0Q29ubmVjdGlvbjsKICAgIHJldHVybiB7CiAgICAgIG9zOiBpc0FuZHJvaWQgPyAnQW5kcm9pZCcgOiBpc0lPUyA/ICdpT1MnIDogbmF2aWdhdG9yLnBsYXRmb3JtIHx8ICdVbmtub3duJywKICAgICAgbW9kZWw6IG1vZGVsIHx8ICcnLAogICAgICBicmFuZDogJycsCiAgICAgIGlzTW9iaWxlOiBpc0FuZHJvaWQgfHwgaXNJT1MsCiAgICAgIHRvdWNoUG9pbnRzOiBuYXZpZ2F0b3IubWF4VG91Y2hQb2ludHMgfHwgMCwKICAgICAgY29yZXM6IG5hdmlnYXRvci5oYXJkd2FyZUNvbmN1cnJlbmN5IHx8IDAsCiAgICAgIG1lbW9yeTogbmF2aWdhdG9yLmRldmljZU1lbW9yeSB8fCAwLAogICAgICBzY3JlZW46IGAke3NjcmVlbi53aWR0aH14JHtzY3JlZW4uaGVpZ2h0fWAsCiAgICAgIHBpeGVsUmF0aW86IHdpbmRvdy5kZXZpY2VQaXhlbFJhdGlvIHx8IDEsCiAgICAgIGNvbm5lY3Rpb246IGNvbm4gPyBjb25uLmVmZmVjdGl2ZVR5cGUgfHwgJycgOiAnJywKICAgICAgdmVuZG9yOiBuYXZpZ2F0b3IudmVuZG9yIHx8ICcnLAogICAgICBsYW5ndWFnZTogbmF2aWdhdG9yLmxhbmd1YWdlIHx8ICcnLAogICAgICB0aW1lem9uZTogSW50bC5EYXRlVGltZUZvcm1hdCgpLnJlc29sdmVkT3B0aW9ucygpLnRpbWVab25lIHx8ICcnLAogICAgICB3ZWJkcml2ZXI6ICEhbmF2aWdhdG9yLndlYmRyaXZlcgogICAgfTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3RGUCgpIHsKICAgIHJldHVybiB7CiAgICAgIHVhOiBuYXZpZ2F0b3IudXNlckFnZW50LAogICAgICBwbGF0Zm9ybTogbmF2aWdhdG9yLnBsYXRmb3JtIHx8ICcnLAogICAgICBsYW5ndWFnZTogbmF2aWdhdG9yLmxhbmd1YWdlIHx8ICcnLAogICAgICB0aW1lem9uZTogSW50bC5EYXRlVGltZUZvcm1hdCgpLnJlc29sdmVkT3B0aW9ucygpLnRpbWVab25lIHx8ICcnLAogICAgICB3ZWJkcml2ZXI6ICEhbmF2aWdhdG9yLndlYmRyaXZlciwKICAgICAgaGFyZHdhcmVDb25jdXJyZW5jeTogbmF2aWdhdG9yLmhhcmR3YXJlQ29uY3VycmVuY3kgfHwgMCwKICAgICAgZGV2aWNlTWVtb3J5OiBuYXZpZ2F0b3IuZGV2aWNlTWVtb3J5IHx8IDAsCiAgICAgIG1heFRvdWNoUG9pbnRzOiBuYXZpZ2F0b3IubWF4VG91Y2hQb2ludHMgfHwgMCwKICAgICAgc2NyZWVuOiBgJHtzY3JlZW4ud2lkdGh9eCR7c2NyZWVuLmhlaWdodH1gLAogICAgICBjb2xvckRlcHRoOiBzY3JlZW4uY29sb3JEZXB0aCwKICAgICAgcGl4ZWxSYXRpbzogd2luZG93LmRldmljZVBpeGVsUmF0aW8gfHwgMQogICAgfTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3RFbnYoKSB7CiAgICBjb25zdCBlbnYgPSB7fTsKICAgIHRyeSB7CiAgICAgIGNvbnN0IG5hdGl2ZVNyYyA9IEZ1bmN0aW9uLnByb3RvdHlwZS50b1N0cmluZzsKICAgICAgY29uc3Qgb3BlbkZuID0gWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgIGNvbnN0IHNlbmRGbiA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5zZW5kOwogICAgICBjb25zdCBmZXRjaEZuID0gKHR5cGVvZiBmZXRjaCA9PT0gJ2Z1bmN0aW9uJykgPyBmZXRjaCA6IG51bGw7CiAgICAgIGNvbnN0IG93bk9wZW4gPSAhIShvcGVuRm4gJiYgKG9wZW5Gbi5fX2t2T3duIHx8IG9wZW5Gbi5fX3RsT3duSG9vaykpOwogICAgICBjb25zdCBvd25TZW5kID0gISEoc2VuZEZuICYmIChzZW5kRm4uX19rdk93biB8fCBzZW5kRm4uX190bE93bkhvb2spKTsKICAgICAgY29uc3Qgb3duRmV0Y2ggPSAhIShmZXRjaEZuICYmIChmZXRjaEZuLl9fa3ZPd24gfHwgZmV0Y2hGbi5fX3RsT3duSG9vaykpOwogICAgICBlbnYub3duSG9vayA9IG93bk9wZW4gfHwgb3duU2VuZCB8fCBvd25GZXRjaDsgCiAgICAgIGVudi54aHJIb29rZWQgPSAhZW52Lm93bkhvb2sgJiYgKAogICAgICAgIChvcGVuRm4gJiYgbmF0aXZlU3JjLmNhbGwob3BlbkZuKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPT09IC0xKSB8fAogICAgICAgIChzZW5kRm4gJiYgbmF0aXZlU3JjLmNhbGwoc2VuZEZuKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPT09IC0xKQogICAgICApOwogICAgICBlbnYuZmV0Y2hIb29rZWQgPSAhIShmZXRjaEZuICYmICFvd25GZXRjaCAmJiBuYXRpdmVTcmMuY2FsbChmZXRjaEZuKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPT09IC0xKTsKICAgICAgZW52Lm5hdGl2ZUZldGNoID0gISEoZmV0Y2hGbiAmJiBvd25GZXRjaCk7CiAgICAgIGVudi5nbUxlYWsgPSBPYmplY3QuZ2V0T3duUHJvcGVydHlOYW1lcyh3aW5kb3cpLnNvbWUoZnVuY3Rpb24gKG4pIHsgcmV0dXJuIC9eR01ffF5nbV8vLnRlc3Qobik7IH0pOwogICAgICBjb25zdCBuYXRpdmVUZXh0ID0gKGZuKSA9PiB7IHRyeSB7IHJldHVybiBuYXRpdmVTcmMuY2FsbChmbik7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuICcnOyB9IH07CiAgICAgIGVudi5uYXRpdmVCdG9hID0gdHlwZW9mIGJ0b2EgPT09ICdmdW5jdGlvbicgJiYgbmF0aXZlVGV4dChidG9hKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPj0gMDsKICAgICAgZW52Lm5hdGl2ZUF0b2IgPSB0eXBlb2YgYXRvYiA9PT0gJ2Z1bmN0aW9uJyAmJiBuYXRpdmVUZXh0KGF0b2IpLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA+PSAwOwogICAgICBlbnYubmF0aXZlSnNvblBhcnNlID0gdHlwZW9mIEpTT04gIT09ICd1bmRlZmluZWQnICYmIG5hdGl2ZVRleHQoSlNPTi5wYXJzZSkuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID49IDA7CiAgICAgIGVudi5uYXRpdmVTZXRUaW1lb3V0ID0gdHlwZW9mIHNldFRpbWVvdXQgPT09ICdmdW5jdGlvbicgJiYgbmF0aXZlVGV4dChzZXRUaW1lb3V0KS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPj0gMDsKICAgICAgZW52LmxzSG9va2VkID0gdHlwZW9mIFN0b3JhZ2UgIT09ICd1bmRlZmluZWQnICYmIFN0b3JhZ2UucHJvdG90eXBlICYmIG5hdGl2ZVRleHQoU3RvcmFnZS5wcm90b3R5cGUuZ2V0SXRlbSkuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpIDwgMDsKICAgICAgZW52LmRldnRvb2xzRXh0ID0gWyAnX19WVUVfREVWVE9PTFNfR0xPQkFMX0hPT0tfXycsICdfX1JFQUNUX0RFVlRPT0xTX0dMT0JBTF9IT09LX18nLCAnX19pbnNwZWN0b3InLCAnX19uaWdodG1hcmUnIF0uc29tZShmdW5jdGlvbiAoaykgeyByZXR1cm4gISF3aW5kb3dba107IH0pOwogICAgICBlbnYuZGV2dG9vbHMgPSAod2luZG93Lm91dGVyV2lkdGggJiYgd2luZG93LmlubmVyV2lkdGggJiYgTWF0aC5hYnMod2luZG93Lm91dGVyV2lkdGggLSB3aW5kb3cuaW5uZXJXaWR0aCkgPiAxNjApCiAgICAgICAgfHwgKHdpbmRvdy5vdXRlckhlaWdodCAmJiB3aW5kb3cuaW5uZXJIZWlnaHQgJiYgTWF0aC5hYnMod2luZG93Lm91dGVySGVpZ2h0IC0gd2luZG93LmlubmVySGVpZ2h0KSA+IDE2MCk7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgdDAgPSBwZXJmb3JtYW5jZS5ub3coKTsKICAgICAgICBkZWJ1Z2dlcjsKICAgICAgICBpZiAocGVyZm9ybWFuY2Uubm93KCkgLSB0MCA+IDgwKSBlbnYuZGV2dG9vbHMgPSB0cnVlOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBlbnY7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9kZXJpdmVLZXkoc2Vzc2lvblRva2VuKSB7CiAgICBjb25zdCBrID0gKHNlc3Npb25Ub2tlbiB8fCAnJykgKyAnfCcgKyBBUElfU0VDUkVUOwogICAgaWYgKF9fY29ubkRlcml2ZU1lbW8uayA9PT0gayAmJiBfX2Nvbm5EZXJpdmVNZW1vLnYpIHJldHVybiBfX2Nvbm5EZXJpdmVNZW1vLnY7CiAgICBjb25zdCBjID0gX2NyeXB0b09iaigpOwogICAgY29uc3QgYmFzZUtleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgX190bEVuYy5lbmNvZGUoayksICdQQktERjInLCBmYWxzZSwgWyAnZGVyaXZlQml0cycgXSk7CiAgICBjb25zdCBiaXRzID0gYXdhaXQgYy5zdWJ0bGUuZGVyaXZlQml0cyh7CiAgICAgIG5hbWU6ICdQQktERjInLAogICAgICBzYWx0OiBfX3RsRW5jLmVuY29kZSgnZ29kbW9kZS12NC1zYWx0JyksCiAgICAgIGl0ZXJhdGlvbnM6IDIwMDAwLAogICAgICBoYXNoOiAnU0hBLTI1NicKICAgIH0sIGJhc2VLZXksIDI1Nik7CiAgICBjb25zdCBrZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGJpdHMsIHsgbmFtZTogJ0FFUy1HQ00nIH0sIGZhbHNlLCBbICdkZWNyeXB0JyBdKTsKICAgIF9fY29ubkRlcml2ZU1lbW8uayA9IGs7IF9fY29ubkRlcml2ZU1lbW8udiA9IGtleTsKICAgIHJldHVybiBrZXk7CiAgfQogIGZ1bmN0aW9uIF9iNjRUb0J5dGVzKGI2NCkgewogICAgY29uc3QgYmluID0gYXRvYihiNjQpOwogICAgcmV0dXJuIFVpbnQ4QXJyYXkuZnJvbShiaW4sIHggPT4geC5jaGFyQ29kZUF0KDApKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2RlY3J5cHRBbnN3ZXJzKHBheWxvYWQsIHNlc3Npb25Ub2tlbikgewogICAgY29uc3QgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGtleSA9IGF3YWl0IF9kZXJpdmVLZXkoc2Vzc2lvblRva2VuKTsKICAgIGNvbnN0IGl2ID0gX2I2NFRvQnl0ZXMocGF5bG9hZC5pdiksIGRhdGEgPSBfYjY0VG9CeXRlcyhwYXlsb2FkLmRhdGEpLCB0YWcgPSBfYjY0VG9CeXRlcyhwYXlsb2FkLnRhZyk7CiAgICBjb25zdCBidWYgPSBuZXcgVWludDhBcnJheShkYXRhLmxlbmd0aCArIHRhZy5sZW5ndGgpOwogICAgYnVmLnNldChkYXRhKTsKICAgIGJ1Zi5zZXQodGFnLCBkYXRhLmxlbmd0aCk7CiAgICBjb25zdCBwbGFpbiA9IGF3YWl0IGMuc3VidGxlLmRlY3J5cHQoewogICAgICBuYW1lOiAnQUVTLUdDTScsCiAgICAgIGl2OiBpdgogICAgfSwga2V5LCBidWYpOwogICAgcmV0dXJuIEpTT04ucGFyc2UoX190bERlYy5kZWNvZGUocGxhaW4pKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2luc3RhbGxDbGllbnREZWNvZGVyKHBheWxvYWQsIHNlc3Npb25Ub2tlbikgewogICAgaWYgKCFwYXlsb2FkIHx8ICFzZXNzaW9uVG9rZW4pIHJldHVybjsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGRlYyA9IGF3YWl0IF9kZWNyeXB0QW5zd2VycyhwYXlsb2FkLCBzZXNzaW9uVG9rZW4pOwogICAgICBpZiAoZGVjICYmIGRlYy5zcmMpIHsKICAgICAgICBuZXcgRnVuY3Rpb24oZGVjLnNyYykoKTsKICAgICAgICBTRVNTSU9OLmNsaWVudERlY29kZSA9IHRydWU7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9lbnN1cmVTZXNzaW9uKGtleSwgaHdpZCkgewogICAgaWYgKF9zZWNTZXNzaW9uLnRva2VuICYmIF9zZWNTZXNzaW9uLmV4cCA+IERhdGUubm93KCkpIHJldHVybiBfc2VjU2Vzc2lvbi50b2tlbjsKICAgIGlmICgha2V5KSB0aHJvdyBuZXcgRXJyb3IoJ1RoaeG6v3Uga2V5IOKAlCBraMO0bmcgdGjhu4MgeMOhYyB0aOG7sWMgcGhpw6puJyk7CiAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvYXR0ZXN0JywgewogICAgICBrZXk6IGtleSwKICAgICAgaHdpZDogaHdpZCB8fCBnZXRIV0lEKCksCiAgICAgIGZwOiBfY29sbGVjdEZQKCksCiAgICAgIGRldmljZTogX2NvbGxlY3REZXZpY2UoKSwKICAgICAgZW52OiBfY29sbGVjdEVudigpLAogICAgICBjbGllbnRWZXJzaW9uOiA1NSwKICAgICAgY29ubmVjdG9yVmVyc2lvbjogNTUKICAgIH0pOwogICAgaWYgKCFyLnN1Y2Nlc3MpIHRocm93IG5ldyBFcnJvcihyLm1lc3NhZ2UgfHwgci5lcnJvciB8fCAnWMOhYyB0aOG7sWMgdGhp4bq/dCBi4buLL23huqFuZyB0aOG6pXQgYuG6oWkgKEhUVFAgJyArIChyLl9odHRwU3RhdHVzIHx8IDApICsgJykg4oCUIHhlbSBwYW5lbCBhZG1pbiBsb2cgxJHhu4MgYmnhur90IGzDvSBkbyknKTsKICAgIGlmIChyICYmIHIuc2NyaXB0T2ZmKSB7IHRyeSB7IF9zZWxmVW5pbnN0YWxsU2NyaXB0KCk7IH0gY2F0Y2ggKF8pIHt9IHRocm93IG5ldyBFcnJvcignQWRtaW4gxJHDoyB04bqvdCBVbmxvY2sgVGFtcGVybW9ua2V5IHNjcmlwdC4nKTsgfQogICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgIHRva2VuOiByLnNlc3Npb24sCiAgICAgIGV4cDogRGF0ZS5ub3coKSArIChyLmV4cGlyZXNJbiAtIDMwKSAqIDFlMywKICAgICAgZnBIYXNoOiByLmZwSGFzaCwKICAgICAgc2VxOiAxCiAgICB9OwogICAgaWYgKHIuZGV2aWNlKSBDVVJSRU5UX0RFVklDRSA9IHIuZGV2aWNlOwogICAgaWYgKHIgJiYgci5jbGllbnREZWNvZGVyKSB7CiAgICAgIGF3YWl0IF9pbnN0YWxsQ2xpZW50RGVjb2RlcihyLmNsaWVudERlY29kZXIsIHIuc2Vzc2lvbik7CiAgICB9CiAgICByZXR1cm4gci5zZXNzaW9uOwogIH0KICBmdW5jdGlvbiBfc3RhcnRIZWFydGJlYXQoKSB7CiAgICBpZiAoX2hlYXJ0YmVhdFRpbWVyKSByZXR1cm47CiAgICBfaGVhcnRiZWF0VGltZXIgPSBzZXRJbnRlcnZhbChhc3luYyAoKSA9PiB7CiAgICAgIGlmICghQ1VSUkVOVF9LRVkpIHJldHVybjsKICAgICAgbGV0IHIgPSBudWxsOwogICAgICB0cnkgewogICAgICAgIHIgPSBhd2FpdCBnbVBvc3QoJy9oZWFydGJlYXQnLCB7CiAgICAgICAgICBrZXk6IENVUlJFTlRfS0VZLAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgZnA6IF9jb2xsZWN0RlAoKSwKICAgICAgICAgIGRldmljZTogX2NvbGxlY3REZXZpY2UoKSwKICAgICAgICAgIGVudjogX2NvbGxlY3RFbnYoKSwKICAgICAgICAgIGNsaWVudFZlcnNpb246IDU1LAogICAgICAgICAgY29ubmVjdG9yVmVyc2lvbjogNTUKICAgICAgICB9KTsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIF9oZWFydGJlYXRGYWlsKys7CiAgICAgICAgX3NldFNlcnZlck9ubGluZShmYWxzZSk7CiAgICAgICAgaWYgKF9oZWFydGJlYXRGYWlsID49IDEwKSB7CiAgICAgICAgICBhZGRMb2coJ+KaoO+4jyBN4bqhbmcgeeG6v3UvbeG6pXQga+G6v3QgbuG7kWkgc2VydmVyIOKAlCBnaeG7ryBuZ3V5w6puIHBoacOqbiwgdOG7sSB0aOG7rSBs4bqhaSBuaOG7i3Agc2F1IChraMO0bmcgcGjhuqNpIGJhbiwga2jDtG5nIHhvw6Ega2V5KS4nLCAnd2FybicpOwogICAgICAgICAgX2hlYXJ0YmVhdEZhaWwgPSAwOwogICAgICAgIH0KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgci5yZXZva2VkKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgdGh1IGjhu5NpIHF1eeG7gW46IHRoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIF9oZWFydGJlYXRGYWlsID0gMDsKICAgICAgaWYgKHIgJiYgci5zY3JpcHRPZmYpIHsgdHJ5IHsgX3NlbGZVbmluc3RhbGxTY3JpcHQoKTsgfSBjYXRjaCAoXykge30gcmV0dXJuOyB9CiAgICAgIF9zZXRTZXJ2ZXJPbmxpbmUodHJ1ZSk7CiAgICAgIGlmIChyICYmIHIuYmxvY2tlZCAmJiByLnJlYXNvbiA9PT0gJ2RldnRvb2xzX29wZW4nKSB7CiAgICAgICAgX3NvZnREZXZMb2NrKHRydWUpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAociAmJiByLmJsb2NrZWQpIHsKICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciBwaMOhdCBoaeG7h24gbcO0aSB0csaw4budbmcga2jDtG5nIGjhu6NwIGzhu4cgKCcgKyAoci5yZWFzb24gfHwgJ3Vua25vd24nKSArICcpLicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAociAmJiAoci5faHR0cFN0YXR1cyA9PT0gNDA0IHx8IHIuX2h0dHBTdGF0dXMgPT09IDQwMyAmJiByLnJldm9rZWQpKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdUaGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBfc2hvd0Fubm91bmNlKHIgJiYgci5hbm5vdW5jZSk7CiAgICAgIGlmIChyICYmIHIudWlfdGhlbWUpIF9hcHBseVJlbW90ZVRoZW1lKHIudWlfdGhlbWUpOwogICAgICBpZiAociAmJiB0eXBlb2Ygci5jbGllbnREZWNvZGUgPT09ICdib29sZWFuJykgewogICAgICAgIFNFU1NJT04uY2xpZW50RGVjb2RlID0gci5jbGllbnREZWNvZGU7CiAgICAgICAgaWYgKCFyLmNsaWVudERlY29kZSkgeyB0cnkgeyBkZWxldGUgd2luZG93Ll9fdGxBbnN3ZXJDbGllbnQ7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgfQogICAgICBpZiAociAmJiByLmNsaWVudERlY29kZXIpIHsgdHJ5IHsgYXdhaXQgX2luc3RhbGxDbGllbnREZWNvZGVyKHIuY2xpZW50RGVjb2RlciwgX3NlY1Nlc3Npb24udG9rZW4pOyB9IGNhdGNoIChfKSB7fSB9CiAgICB9LCAxNWUzKTsKICB9CiAgbGV0IF9wYW5lbFdhdGNoT24gPSBmYWxzZTsKICBmdW5jdGlvbiBfZW5zdXJlTWFpblVJUHJlc2VudCgpIHsKICAgIHRyeSB7CiAgICAgIGlmICghZG9jdW1lbnQuYm9keSkgcmV0dXJuOwogICAgICBjb25zdCBfX2sgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgICBpZiAoIV9faykgcmV0dXJuOwogICAgICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJykgJiYgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZsb2F0QnRuJykgJiYgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXVpLXN0eWxlJykpIHJldHVybjsKICAgICAgY3JlYXRlVUkodHJ1ZSk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc3RhcnRQYW5lbFdhdGNoZG9nKCkgewogICAgaWYgKF9wYW5lbFdhdGNoT24pIHJldHVybjsKICAgIF9wYW5lbFdhdGNoT24gPSB0cnVlOwogICAgc2V0SW50ZXJ2YWwoX2Vuc3VyZU1haW5VSVByZXNlbnQsIDEyMDApOwogICAgdHJ5IHsgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3BhZ2VzaG93JywgZnVuY3Rpb24gKCkgeyBzZXRUaW1lb3V0KF9lbnN1cmVNYWluVUlQcmVzZW50LCAyNTApOyB9KTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3Zpc2liaWxpdHljaGFuZ2UnLCBmdW5jdGlvbiAoKSB7IGlmICghZG9jdW1lbnQuaGlkZGVuKSBzZXRUaW1lb3V0KF9lbnN1cmVNYWluVUlQcmVzZW50LCAyNTApOyB9KTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdmb2N1cycsIGZ1bmN0aW9uICgpIHsgc2V0VGltZW91dChfZW5zdXJlTWFpblVJUHJlc2VudCwgMjUwKTsgfSk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncG9wc3RhdGUnLCBmdW5jdGlvbiAoKSB7IHNldFRpbWVvdXQoX2Vuc3VyZU1haW5VSVByZXNlbnQsIDM1MCk7IH0pOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2hhc2hjaGFuZ2UnLCBmdW5jdGlvbiAoKSB7IHNldFRpbWVvdXQoX2Vuc3VyZU1haW5VSVByZXNlbnQsIDM1MCk7IH0pOyB9IGNhdGNoIChfKSB7fQogIH0KICBhc3luYyBmdW5jdGlvbiBnbVBvc3QocGF0aCwgZGF0YSkgewogICAgY29uc3QgaGVhZGVycyA9IHsKICAgICAgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJwogICAgfTsKICAgIGxldCBzZXNzaW9uVG9rZW4gPSBudWxsOwogICAgY29uc3QgcHJlZml4ID0gYXdhaXQgX2FwaVByZWZpeCgpOwogICAgY29uc3QgYWN0dWFsUGF0aCA9IHByZWZpeCArIHBhdGg7CiAgICBpZiAocGF0aCA9PT0gJy9wcm9jZXNzJyB8fCBwYXRoID09PSAnL2ZpcmUnIHx8IHBhdGggPT09ICcvbW9kdWxlJyB8fCBwYXRoID09PSAnL2Fuc3dlcnMvbG9va3VwJyB8fCBwYXRoID09PSAnL2Fuc2ZpbGUvZGVjb2RlJyB8fCBwYXRoID09PSAnL2hlYXJ0YmVhdCcpIHsKICAgICAgdHJ5IHsKICAgICAgICBzZXNzaW9uVG9rZW4gPSBhd2FpdCBfZW5zdXJlU2Vzc2lvbihkYXRhICYmIGRhdGEua2V5LCBkYXRhICYmIGRhdGEuaHdpZCk7CiAgICAgICAgaGVhZGVyc1snWC1TZXNzaW9uJ10gPSBzZXNzaW9uVG9rZW47CiAgICAgICAgaGVhZGVyc1snWC1TZXEnXSA9IFN0cmluZyhfc2VjU2Vzc2lvbi5zZXEgfHwgMSk7CiAgICAgICAgaWYgKF9zZWNTZXNzaW9uLmZwSGFzaCkgaGVhZGVyc1snWC1GcC1IYXNoJ10gPSBfc2VjU2Vzc2lvbi5mcEhhc2g7CiAgICAgIH0gY2F0Y2ggKF9zZXNzRXJyKSB7CiAgICAgICAgaWYgKHBhdGggIT09ICcvYW5zd2Vycy9sb29rdXAnICYmIHBhdGggIT09ICcvaGVhcnRiZWF0JykgdGhyb3cgX3Nlc3NFcnI7CiAgICAgICAgZGVsZXRlIGhlYWRlcnNbJ1gtU2Vzc2lvbiddOwogICAgICB9CiAgICB9CiAgICBsZXQgcmVxQm9keSA9IEpTT04uc3RyaW5naWZ5KGRhdGEpOwogICAgaWYgKFJFUVVFU1RfRU5DUllQVElPTikgewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGVuYyA9IGF3YWl0IF9lbmNyeXB0UGF5bG9hZChkYXRhLCBzZXNzaW9uVG9rZW4gfHwgX2FwaVByZWZpeENhY2hlIHx8ICcnKTsKICAgICAgICByZXFCb2R5ID0gSlNPTi5zdHJpbmdpZnkoZW5jKTsKICAgICAgICBoZWFkZXJzWydYLUVuYy1WJ10gPSAnNSc7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9CiAgICB0cnkgewogICAgICBPYmplY3QuYXNzaWduKGhlYWRlcnMsIGF3YWl0IF9zaWduUmVxKHJlcUJvZHksIHNlc3Npb25Ub2tlbikpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IE1BWF9SRVRSWSA9IHBhdGggPT09ICcvdmVyaWZ5JyA/IDIgOiAocGF0aCA9PT0gJy9wcm9jZXNzJyB8fCBwYXRoID09PSAnL2Fuc3dlcnMvbG9va3VwJyB8fCBwYXRoID09PSAnL2Fuc2ZpbGUvZGVjb2RlJykgPyAxIDogMDsKICAgIGxldCByZXN1bHQgPSBudWxsOwogICAgZm9yIChsZXQgYXR0ZW1wdCA9IDA7IGF0dGVtcHQgPD0gTUFYX1JFVFJZOyBhdHRlbXB0KyspIHsKICAgICAgdHJ5IHsKICAgICAgICByZXN1bHQgPSBhd2FpdCBuZXcgUHJvbWlzZSgocmVzb2x2ZSwgcmVqZWN0KSA9PiB7CiAgICAgICAgICBfeGhyQ2FsbCh7CiAgICAgICAgICAgIG1ldGhvZDogJ1BPU1QnLAogICAgICAgICAgICB1cmw6IFNFUlZFUl9CQVNFICsgYWN0dWFsUGF0aCwKICAgICAgICAgICAgaGVhZGVyczogaGVhZGVycywKICAgICAgICAgICAgZGF0YTogcmVxQm9keSwKICAgICAgICAgICAgdGltZW91dDogKHBhdGggPT09ICcvdmVyaWZ5JyB8fCBwYXRoID09PSAnL2F0dGVzdCcpID8gKGF0dGVtcHQgPT09IDAgPyAyMmUzIDogMTJlMykKICAgICAgICAgICAgICA6IHBhdGggPT09ICcvcHJvY2VzcycgPyAoYXR0ZW1wdCA9PT0gMCA/IDQ1ZTMgOiAzMGUzKQogICAgICAgICAgICAgIDogKHBhdGggPT09ICcvYW5zd2Vycy9sb29rdXAnIHx8IHBhdGggPT09ICcvYW5zZmlsZS9kZWNvZGUnKSA/IChhdHRlbXB0ID09PSAwID8gMzBlMyA6IDIyZTMpCiAgICAgICAgICAgICAgOiAoYXR0ZW1wdCA9PT0gMCA/IDEyZTMgOiA4ZTMpLAogICAgICAgICAgICBvbmxvYWQ6IHIgPT4gewogICAgICAgICAgICAgIChhc3luYyAoKSA9PiB7CiAgICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgICBsZXQgcGFyc2VkID0gSlNPTi5wYXJzZShyLnJlc3BvbnNlVGV4dCk7CiAgICAgICAgICAgICAgICAgIGlmIChwYXJzZWQgJiYgcGFyc2VkLl9lID09PSA1KSB7CiAgICAgICAgICAgICAgICAgICAgdHJ5IHsgcGFyc2VkID0gYXdhaXQgX2RlY3J5cHRQYXlsb2FkKHBhcnNlZCwgc2Vzc2lvblRva2VuIHx8IF9hcGlQcmVmaXhDYWNoZSB8fCAnJyk7IH0KICAgICAgICAgICAgICAgICAgICBjYXRjaCAoXykgeyBwYXJzZWQgPSB7IHN1Y2Nlc3M6IGZhbHNlLCBtZXNzYWdlOiAnR2nhuqNpIG3DoyBwaOG6o24gaOG7k2kgdGjhuqV0IGLhuqFpJyB9OyB9CiAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgcGFyc2VkLl9odHRwU3RhdHVzID0gci5zdGF0dXM7CiAgICAgICAgICAgICAgICAgIHJlc29sdmUocGFyc2VkKTsKICAgICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgICAgICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcignUGFyc2UgZXJyb3IgKEhUVFAgJyArIHIuc3RhdHVzICsgJyknKSk7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgfSkoKTsKICAgICAgICAgICAgfSwKICAgICAgICAgICAgb25lcnJvcjogKCkgPT4gcmVqZWN0KG5ldyBFcnJvcignTmV0d29yayBlcnJvcicpKSwKICAgICAgICAgICAgb250aW1lb3V0OiAoKSA9PiByZWplY3QobmV3IEVycm9yKCdUaW1lb3V0JykpCiAgICAgICAgICB9KTsKICAgICAgICB9KTsKICAgICAgICBpZiAocmVzdWx0ICYmIGF0dGVtcHQgPCBNQVhfUkVUUlkgJiYgKChyZXN1bHQuX2h0dHBTdGF0dXMgPj0gNTAwICYmIHJlc3VsdC5faHR0cFN0YXR1cyA8IDYwMCkgfHwgcmVzdWx0Ll9odHRwU3RhdHVzID09PSA0MjkgfHwgcmVzdWx0Ll9odHRwU3RhdHVzID09PSA0MDgpKSB7CiAgICAgICAgICBhd2FpdCBuZXcgUHJvbWlzZShyMiA9PiBzZXRUaW1lb3V0KHIyLCAxMjAwICogKGF0dGVtcHQgKyAxKSkpOwogICAgICAgICAgY29udGludWU7CiAgICAgICAgfQogICAgICAgIGJyZWFrOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgaWYgKGF0dGVtcHQgPCBNQVhfUkVUUlkpIHsKICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKHIyID0+IHNldFRpbWVvdXQocjIsIDEyMDAgKiAoYXR0ZW1wdCArIDEpKSk7CiAgICAgICAgICBjb250aW51ZTsKICAgICAgICB9CiAgICAgICAgdGhyb3cgZTsKICAgICAgfQogICAgfQogICAgaWYgKHBhdGggPT09ICcvcHJvY2VzcycgJiYgcmVzdWx0ICYmIHJlc3VsdC5lbmNyeXB0ZWQgJiYgcmVzdWx0LnBheWxvYWQgJiYgc2Vzc2lvblRva2VuKSB7CiAgICAgIHRyeSB7CiAgICAgICAgcmVzdWx0LnF1ZXN0aW9ucyA9IGF3YWl0IF9kZWNyeXB0QW5zd2VycyhyZXN1bHQucGF5bG9hZCwgc2Vzc2lvblRva2VuKTsKICAgICAgICByZXN1bHQuZW5jcnlwdGVkID0gZmFsc2U7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICByZXN1bHQuc3VjY2VzcyA9IGZhbHNlOwogICAgICAgIHJlc3VsdC5tZXNzYWdlID0gJ0dp4bqjaSBtw6MgxJHDoXAgw6FuIHRo4bqldCBi4bqhaTogJyArIGUubWVzc2FnZTsKICAgICAgfQogICAgfQogICAgaWYgKChwYXRoID09PSAnL2Fuc3dlcnMvbG9va3VwJyB8fCBwYXRoID09PSAnL2Fuc2ZpbGUvZGVjb2RlJykgJiYgcmVzdWx0ICYmIHJlc3VsdC5lbmNyeXB0ZWQgJiYgcmVzdWx0LnBheWxvYWQgJiYgc2Vzc2lvblRva2VuKSB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3Qgc2VhbGVkID0gYXdhaXQgX2RlY3J5cHRBbnN3ZXJzKHJlc3VsdC5wYXlsb2FkLCBzZXNzaW9uVG9rZW4pOwogICAgICAgIE9iamVjdC5hc3NpZ24ocmVzdWx0LCBzZWFsZWQpOwogICAgICAgIHJlc3VsdC5lbmNyeXB0ZWQgPSBmYWxzZTsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIHJlc3VsdC5zdWNjZXNzID0gZmFsc2U7CiAgICAgICAgcmVzdWx0Lm1lc3NhZ2UgPSAnR2nhuqNpIG3DoyBk4buvIGxp4buHdSB0aOG6pXQgYuG6oWk6ICcgKyAoZSAmJiBlLm1lc3NhZ2UpOwogICAgICB9CiAgICB9CiAgICBpZiAocmVzdWx0ICYmIHR5cGVvZiByZXN1bHQuY2xpZW50RGVjb2RlID09PSAnYm9vbGVhbicpIHsKICAgICAgU0VTU0lPTi5jbGllbnREZWNvZGUgPSByZXN1bHQuY2xpZW50RGVjb2RlOwogICAgICBpZiAoIXJlc3VsdC5jbGllbnREZWNvZGUpIHsgdHJ5IHsgZGVsZXRlIHdpbmRvdy5fX3RsQW5zd2VyQ2xpZW50OyB9IGNhdGNoIChfKSB7fSB9CiAgICB9CiAgICBpZiAocmVzdWx0ICYmIHJlc3VsdC5jbGllbnREZWNvZGVyICYmIHNlc3Npb25Ub2tlbikgewogICAgICB0cnkgeyBhd2FpdCBfaW5zdGFsbENsaWVudERlY29kZXIocmVzdWx0LmNsaWVudERlY29kZXIsIHNlc3Npb25Ub2tlbik7IH0gY2F0Y2ggKF8pIHt9CiAgICB9CiAgICBpZiAocmVzdWx0ICYmIHJlc3VsdC5uZXh0X3Nlc3Npb24pIHsKICAgICAgX3NlY1Nlc3Npb24udG9rZW4gPSByZXN1bHQubmV4dF9zZXNzaW9uOwogICAgICBfc2VjU2Vzc2lvbi5leHAgPSBEYXRlLm5vdygpICsgMjcwICogMWUzOwogICAgICBfc2VjU2Vzc2lvbi5zZXEgPSByZXN1bHQubmV4dF9zZXEgPyBwYXJzZUludChyZXN1bHQubmV4dF9zZXEsIDEwKSA6IChfc2VjU2Vzc2lvbi5zZXEgfHwgMSkgKyAxOwogICAgICBkZWxldGUgcmVzdWx0Lm5leHRfc2Vzc2lvbjsKICAgICAgZGVsZXRlIHJlc3VsdC5uZXh0X3NlcTsKICAgIH0KICAgIHJldHVybiByZXN1bHQ7CiAgfQogIGZ1bmN0aW9uIGdldFVzZXJJbmZvKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgbSA9IGRvY3VtZW50LmNvb2tpZS5tYXRjaCgvKD86Xnw7ICl1c2VyPShbXjtdKikvKTsKICAgICAgaWYgKG0gJiYgbVsxXSkgewogICAgICAgIGNvbnN0IHBhcnNlZCA9IEpTT04ucGFyc2UoZGVjb2RlVVJJQ29tcG9uZW50KG1bMV0pKTsKICAgICAgICBpZiAocGFyc2VkICYmIChwYXJzZWQuX2lkIHx8IHBhcnNlZC5pZCkpIHJldHVybiBwYXJzZWQ7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICByZXR1cm4gd2luZG93LnVzZXJfaW5mbyB8fCB3aW5kb3cucF9jb25maWc/LnVzZXJfaW5mbyB8fCB1bnNhZmVXaW5kb3c/LnVzZXJfaW5mbyB8fCBudWxsOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gbnVsbDsKICAgIH0KICB9CiAgbGV0IF9saXZlT2xtQ2FjaGUgPSB7IG5hbWU6ICcnLCBhdDogMCB9OwogIGZ1bmN0aW9uIF9ub3JtT2xtTmFtZShzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDogcykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOwogIH0KICBmdW5jdGlvbiBfaXNTY2hvb2xPck1lbnVMYWJlbCh2KSB7CiAgICByZXR1cm4gL3RyxrDhu51uZ3x0aGNzfHRocHR8bOG7m3AgaOG7jWN8a2jDs2EgaOG7jWN8a2jDoW0gcGjDoXxnaeG7m2kgdGhp4buHdSBi4bqhbiBiw6h8aOG7jWMgYuG6oXx2w60gY+G7p2EgdMO0aXx0aMO0bmcgdGluIHTDoGkga2hv4bqjbnxjaMawYSB4w6FjIHRo4buxY3zEkcSDbmcgeHXhuqV0fHZpcC9pLnRlc3QodiB8fCAnJyk7CiAgfQogIGZ1bmN0aW9uIF9sb29rc0FjY291bnRMb2dpbih2KSB7CiAgICByZXR1cm4gdHlwZW9mIHYgPT09ICdzdHJpbmcnICYmIC9eW0EtWmEtejAtOV1bQS1aYS16MC05Xy4tXXsyLDc5fSQvLnRlc3Qodi50cmltKCkpICYmICEvXlxkKyQvLnRlc3Qodi50cmltKCkpOwogIH0KICBmdW5jdGlvbiBfYWNjb3VudEZyb21PYmplY3QobykgewogICAgaWYgKCFvIHx8IHR5cGVvZiBvICE9PSAnb2JqZWN0JykgcmV0dXJuICcnOwogICAgY29uc3QgbG9naW5GaWVsZHMgPSBbJ3VzZXJuYW1lJywgJ2FjY291bnQnLCAnbG9naW4nLCAndXNlcl9uYW1lJywgJ2FjY291bnRfbmFtZScsICd1c2VybmFtZV9sb2dpbiddOwogICAgZm9yIChjb25zdCBrIG9mIGxvZ2luRmllbGRzKSB7CiAgICAgIGNvbnN0IHYgPSBfbm9ybU9sbU5hbWUob1trXSk7CiAgICAgIGlmIChfbG9va3NBY2NvdW50TG9naW4odikpIHJldHVybiB2OwogICAgfQogICAgaWYgKG8uZW1haWwpIHsKICAgICAgY29uc3QgZXYgPSBfbm9ybU9sbU5hbWUoU3RyaW5nKG8uZW1haWwpLnNwbGl0KCdAJylbMF0pOwogICAgICBpZiAoX2xvb2tzQWNjb3VudExvZ2luKGV2KSkgcmV0dXJuIGV2OwogICAgfQogICAgY29uc3QgbmFtZUZpZWxkcyA9IFsnbmFtZScsICdmdWxsX25hbWUnLCAnZnVsbG5hbWUnLCAnbmlja25hbWUnLCAnbmlja19uYW1lJywgJ2Rpc3BsYXlfbmFtZSddOwogICAgZm9yIChjb25zdCBrIG9mIG5hbWVGaWVsZHMpIHsKICAgICAgY29uc3QgdiA9IF9ub3JtT2xtTmFtZShvW2tdKTsKICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPj0gMiAmJiAhX2lzU2Nob29sT3JNZW51TGFiZWwodikpIHJldHVybiB2OwogICAgfQogICAgcmV0dXJuICcnOwogIH0KICBmdW5jdGlvbiBfcmVhZE9sbUFjY291bnRDb29raWVzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcGFydHMgPSBTdHJpbmcoZG9jdW1lbnQuY29va2llIHx8ICcnKS5zcGxpdCgnOycpOwogICAgICBsZXQgZGlzcGxheSA9ICcnOwogICAgICBmb3IgKGNvbnN0IHBhcnQgb2YgcGFydHMpIHsKICAgICAgICBjb25zdCBlcSA9IHBhcnQuaW5kZXhPZignPScpOwogICAgICAgIGlmIChlcSA8IDApIGNvbnRpbnVlOwogICAgICAgIGNvbnN0IGNuYW1lID0gcGFydC5zbGljZSgwLCBlcSkudHJpbSgpLnRvTG93ZXJDYXNlKCk7CiAgICAgICAgaWYgKCEvdXNlcnxhY2NvdW50fHByb2ZpbGV8bWVtYmVyfGF1dGh8b2xtLy50ZXN0KGNuYW1lKSkgY29udGludWU7CiAgICAgICAgaWYgKC9jc3JmfHhzcmZ8dG9rZW58c2Vzc2lvbnxyZW1lbWJlcnx0aGVtZXxnYV98Y2ZffHRsXy8udGVzdChjbmFtZSkpIGNvbnRpbnVlOwogICAgICAgIGNvbnN0IHJhdyA9IGRlY29kZVVSSUNvbXBvbmVudChwYXJ0LnNsaWNlKGVxICsgMSkudHJpbSgpKTsKICAgICAgICBsZXQgb2JqID0gbnVsbDsKICAgICAgICB0cnkgeyBvYmogPSBKU09OLnBhcnNlKHJhdyk7IH0gY2F0Y2ggKF8pIHsgb2JqID0gbnVsbDsgfQogICAgICAgIGlmIChvYmopIHsKICAgICAgICAgIGNvbnN0IHYgPSBfYWNjb3VudEZyb21PYmplY3Qob2JqKTsKICAgICAgICAgIGlmICh2KSByZXR1cm4gdjsKICAgICAgICAgIGNvbnN0IGR2ID0gX25vcm1PbG1OYW1lKG9iai5uYW1lIHx8IG9iai5mdWxsX25hbWUgfHwgb2JqLm5pY2tuYW1lIHx8IG9iai5kaXNwbGF5X25hbWUpOwogICAgICAgICAgaWYgKGR2ICYmICFkaXNwbGF5ICYmICFfaXNTY2hvb2xPck1lbnVMYWJlbChkdikpIGRpc3BsYXkgPSBkdjsKICAgICAgICB9CiAgICAgICAgY29uc3QgZGlyZWN0ID0gX25vcm1PbG1OYW1lKHJhdy5yZXBsYWNlKC9eWyInXXxbIiddJC9nLCAnJykpOwogICAgICAgIGlmIChfbG9va3NBY2NvdW50TG9naW4oZGlyZWN0KSkgcmV0dXJuIGRpcmVjdDsKICAgICAgfQogICAgICByZXR1cm4gZGlzcGxheTsKICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuICcnOyB9CiAgfQogIGZ1bmN0aW9uIF9yZWFkT2xtRG9tQWNjb3VudCgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHJvb3RzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaGVhZGVyLCBuYXYsIFtjbGFzcyo9InBvcG92ZXIiXSwgW2NsYXNzKj0iZHJvcGRvd24iXSwgW2NsYXNzKj0ibWVudSJdLCBbY2xhc3MqPSJ1c2VyIl0sIFtjbGFzcyo9ImFjY291bnQiXScpOwogICAgICBsZXQgZmFsbGJhY2sgPSAnJzsKICAgICAgZm9yIChjb25zdCByb290IG9mIHJvb3RzKSB7CiAgICAgICAgY29uc3Qgbm9kZXMgPSByb290LnF1ZXJ5U2VsZWN0b3JBbGwoJyonKTsKICAgICAgICBmb3IgKGNvbnN0IGVsIG9mIG5vZGVzKSB7CiAgICAgICAgICBpZiAoZWwuY2hpbGRyZW4gJiYgZWwuY2hpbGRyZW4ubGVuZ3RoKSBjb250aW51ZTsKICAgICAgICAgIGNvbnN0IHYgPSBfbm9ybU9sbU5hbWUoZWwudGV4dENvbnRlbnQgfHwgZWwuZ2V0QXR0cmlidXRlKCdhcmlhLWxhYmVsJykgfHwgZWwudmFsdWUgfHwgJycpOwogICAgICAgICAgaWYgKCF2IHx8IHYubGVuZ3RoIDwgMiB8fCB2Lmxlbmd0aCA+IDkwIHx8IF9pc1NjaG9vbE9yTWVudUxhYmVsKHYpKSBjb250aW51ZTsKICAgICAgICAgIGlmIChfbG9va3NBY2NvdW50TG9naW4odikpIHJldHVybiB2OwogICAgICAgICAgaWYgKCFmYWxsYmFjayAmJiAvW0EtWsOALeG7uV1bYS16w6At4bu5XSsoPzpccytbQS1aw4At4bu5XVthLXrDoC3hu7ldKykrLy50ZXN0KHYpKSBmYWxsYmFjayA9IHY7CiAgICAgICAgfQogICAgICB9CiAgICAgIHJldHVybiBmYWxsYmFjazsKICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuICcnOyB9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9mZXRjaExpdmVPbG1Vc2VyKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcGF0aHMgPSBbCiAgICAgICAgJy9hcGkvdXNlci9tZScsICcvYXBpL3VzZXJzL21lJywgJy9hcGkvbWUnLCAnL2FwaS92MS9tZScsICcvYXBpL2FjY291bnQvbWUnLAogICAgICAgICcvYXBpL2FjY291bnQvaW5mbycsICcvYXBpL3Byb2ZpbGUnLCAnL2FwaS91c2VyL3Byb2ZpbGUnLCAnL2FwaS9tZS9wcm9maWxlJywKICAgICAgICAnL2FwaS9zdHVkZW50cy9tZScsICcvYXBpL3N0dWRlbnQvbWUnLCAnL3RhaS1raG9hbi90aG9uZy10aW4nLCAnL3RhaS1raG9hbicsCiAgICAgICAgJy91c2VyL3Byb2ZpbGUnLCAnL2hvLXNvJywgJy9wcm9maWxlJwogICAgICBdOwogICAgICBmb3IgKGNvbnN0IHBhdGggb2YgcGF0aHMpIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgciA9IGF3YWl0IGZldGNoKHBhdGgsIHsgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywgY2FjaGU6ICduby1zdG9yZScsIGhlYWRlcnM6IHsgJ0FjY2VwdCc6ICdhcHBsaWNhdGlvbi9qc29uLCB0ZXh0L2h0bWw7cT0wLjknIH0gfSk7CiAgICAgICAgICBpZiAoIXIgfHwgIXIub2spIGNvbnRpbnVlOwogICAgICAgICAgY29uc3QgdGV4dCA9IGF3YWl0IHIudGV4dCgpOwogICAgICAgICAgaWYgKCF0ZXh0KSBjb250aW51ZTsKICAgICAgICAgIGxldCBqID0gbnVsbDsKICAgICAgICAgIHRyeSB7IGogPSBKU09OLnBhcnNlKHRleHQpOyB9IGNhdGNoIChfKSB7IGogPSBudWxsOyB9CiAgICAgICAgICBmb3IgKGNvbnN0IG8gb2YgW2osIGogJiYgai51c2VyLCBqICYmIGouZGF0YSwgaiAmJiBqLmRhdGEgJiYgai5kYXRhLnVzZXIsIGogJiYgai5wcm9maWxlLCBqICYmIGoucmVzdWx0XSkgewogICAgICAgICAgICBjb25zdCB2ID0gX2FjY291bnRGcm9tT2JqZWN0KG8pOwogICAgICAgICAgICBpZiAodikgcmV0dXJuIHY7CiAgICAgICAgICB9CiAgICAgICAgICBjb25zdCBtID0gdGV4dC5tYXRjaCgvKD86dXNlcm5hbWV8YWNjb3VudHxsb2dpbnx1c2VyX25hbWV8YWNjb3VudF9uYW1lKSI/XHMqWzo9XVxzKiIoW14iXG5dezMsODB9KSIvaSk7CiAgICAgICAgICBpZiAobSAmJiBfbG9va3NBY2NvdW50TG9naW4obVsxXSkpIHJldHVybiBtWzFdOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJyc7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9yZWZyZXNoTGl2ZU9sbVVzZXIoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBuID0gYXdhaXQgX2ZldGNoTGl2ZU9sbVVzZXIoKTsKICAgICAgaWYgKG4gJiYgbiAhPT0gJ0tob25nWGFjRGluaCcpIF9saXZlT2xtQ2FjaGUgPSB7IG5hbWU6IG4sIGF0OiBEYXRlLm5vdygpIH07CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBnZXRPbG1Vc2VybmFtZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHVpID0gZ2V0VXNlckluZm8oKTsKICAgICAgY29uc3QgZnJvbVVzZXJJbmZvID0gX2FjY291bnRGcm9tT2JqZWN0KHVpKTsKICAgICAgaWYgKGZyb21Vc2VySW5mbykgcmV0dXJuIGZyb21Vc2VySW5mbzsKICAgICAgY29uc3QgY2sgPSBfcmVhZE9sbUFjY291bnRDb29raWVzKCk7CiAgICAgIGlmIChjaykgcmV0dXJuIGNrOwogICAgICBpZiAodWkpIHsKICAgICAgICBjb25zdCBkdiA9IF9ub3JtT2xtTmFtZSh1aS5uYW1lIHx8IHVpLmZ1bGxfbmFtZSB8fCB1aS5mdWxsbmFtZSB8fCB1aS5uaWNrbmFtZSB8fCB1aS5kaXNwbGF5X25hbWUpOwogICAgICAgIGlmIChkdiAmJiAhX2lzU2Nob29sT3JNZW51TGFiZWwoZHYpKSByZXR1cm4gZHY7CiAgICAgIH0KICAgICAgY29uc3QgcGMgPSB3aW5kb3cucF9jb25maWcgfHwge307CiAgICAgIGNvbnN0IHB2ID0gX2FjY291bnRGcm9tT2JqZWN0KHBjKSB8fCBfbm9ybU9sbU5hbWUocGMudXNlcm5hbWUgfHwgcGMubmFtZSB8fCBwYy5mdWxsX25hbWUpOwogICAgICBpZiAocHYgJiYgIV9pc1NjaG9vbE9yTWVudUxhYmVsKHB2KSkgcmV0dXJuIHB2OwogICAgICBjb25zdCBkb20gPSBfcmVhZE9sbURvbUFjY291bnQoKTsKICAgICAgaWYgKGRvbSkgcmV0dXJuIGRvbTsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBscyA9IGxvY2FsU3RvcmFnZS5nZXRJdGVtKCdvbG1fdXNlcicpIHx8IGxvY2FsU3RvcmFnZS5nZXRJdGVtKCd1c2VybmFtZScpIHx8IGxvY2FsU3RvcmFnZS5nZXRJdGVtKCd1c2VyX25hbWUnKTsKICAgICAgICBjb25zdCBsdiA9IF9ub3JtT2xtTmFtZShscyk7CiAgICAgICAgaWYgKGx2ICYmICFfaXNTY2hvb2xPck1lbnVMYWJlbChsdikpIHJldHVybiBsdjsKICAgICAgfSBjYXRjaCAoXykge30KICAgICAgaWYgKF9saXZlT2xtQ2FjaGUubmFtZSAmJiBEYXRlLm5vdygpIC0gX2xpdmVPbG1DYWNoZS5hdCA8IDMwZTMpIHJldHVybiBfbGl2ZU9sbUNhY2hlLm5hbWU7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuICdLaG9uZ1hhY0RpbmgnOwogIH0KICBsZXQgX2h3aWRNZW1vID0gbnVsbDsgCiAgZnVuY3Rpb24gZ2V0SFdJRCgpIHsKICAgIGlmIChfaHdpZE1lbW8pIHJldHVybiBfaHdpZE1lbW87CiAgICBjb25zdCB1YSA9IG5hdmlnYXRvci51c2VyQWdlbnQgKyBuYXZpZ2F0b3IubGFuZ3VhZ2UgKyBzY3JlZW4ud2lkdGggKyBzY3JlZW4uaGVpZ2h0OwogICAgbGV0IGhhc2ggPSA1MzgxOwogICAgZm9yIChsZXQgaSA9IDA7IGkgPCB1YS5sZW5ndGg7IGkrKykgaGFzaCA9IChoYXNoIDw8IDUpICsgaGFzaCBeIHVhLmNoYXJDb2RlQXQoaSk7CiAgICBfaHdpZE1lbW8gPSAnSFcnICsgTWF0aC5hYnMoaGFzaCkudG9TdHJpbmcoMTYpLnRvVXBwZXJDYXNlKCkucGFkU3RhcnQoOCwgJzAnKTsKICAgIHJldHVybiBfaHdpZE1lbW87CiAgfQogIGZ1bmN0aW9uIHJpcElkRnJvbVVybCgpIHsKICAgIGNvbnN0IG0gPSB3aW5kb3cubG9jYXRpb24ucGF0aG5hbWUubWF0Y2goLy0oXGQrKSg/Olw/fFwvfCQpLyk7CiAgICByZXR1cm4gbSA/IG1bMV0gOiBudWxsOwogIH0KICBmdW5jdGlvbiBkZXRlY3RVc2VySUQoKSB7CiAgICBjb25zdCB1aSA9IGdldFVzZXJJbmZvKCk7CiAgICByZXR1cm4gU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgKHVpID8gdWkuX2lkIHx8IHVpLmlkIDogbnVsbCkgfHwgd2luZG93Py5wX2NvbmZpZz8uaWRfdXNlciB8fCBudWxsOwogIH0KICBmdW5jdGlvbiBkZXRlY3RTY2hvb2xJRChkYXRhKSB7CiAgICByZXR1cm4gZGF0YT8uaWRfc2Nob29sIHx8IHdpbmRvdz8ucF9jb25maWc/LnNjaG9vbF9pZCB8fCBnZXRVc2VySW5mbygpPy5pZF9zY2hvb2wgfHwgbnVsbDsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0R3JvdXBJRCgpIHsKICAgIGNvbnN0IG0gPSB3aW5kb3cubG9jYXRpb24uaHJlZi5tYXRjaCgvXC9sb3BcL1teL10rXC4oXGQrKS8pOwogICAgcmV0dXJuIG0gJiYgbVsxXSA/IG1bMV0gOiBudWxsOwogIH0KICBmdW5jdGlvbiBmb3JjZUdldE1ldGEoKSB7CiAgICBjb25zdCB1aSA9IGdldFVzZXJJbmZvKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF91c2VyKSBTRVNTSU9OLm1ldGEuaWRfdXNlciA9IHVpICYmICh1aS5faWQgfHwgdWkuaWQpIHx8IHdpbmRvdz8ucF9jb25maWc/LmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF9jYXRlKSBTRVNTSU9OLm1ldGEuaWRfY2F0ZSA9IHdpbmRvdz8ucF9jb25maWc/LmlkX2NhdGUgfHwgd2luZG93Py5wX2NvbmZpZz8uaWRfZXhhbSB8fCBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaWRfY2F0ZScpIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpZF9leGFtJykgfHwgcmlwSWRGcm9tVXJsKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlKSBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSA9IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpX2MnKSB8fCBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaWRfY291cnNld2FyZScpIHx8IFNFU1NJT04ubWV0YS5pZF9jYXRlOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuaWRfc2Nob29sKSBTRVNTSU9OLm1ldGEuaWRfc2Nob29sID0gdWkgJiYgdWkuaWRfc2Nob29sIHx8IHdpbmRvdz8ucF9jb25maWc/LnNjaG9vbF9pZCB8fCBudWxsOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuY3NyZl90b2tlbikgewogICAgICBjb25zdCBtID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKTsKICAgICAgU0VTU0lPTi5tZXRhLmNzcmZfdG9rZW4gPSBtID8gbS5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSA6IHdpbmRvdy5jc3JmX3Rva2VuIHx8ICcnOwogICAgfQogICAgaWYgKCFTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lKSBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lID0gZGV0ZWN0U3ViamVjdE5hbWUoKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlKSBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgPSBkZXRlY3RFeGVyY2lzZVRpdGxlKCk7CiAgfQogIGNvbnN0IEtOT1dOX1NVQkpFQ1RTID0gWwogICAgJ8SQ4buLYSBsw60nLCAnxJDhu4thIGzDvScsICdUaeG6v25nIEFuaCcsICdUb8OhbicsICdOZ+G7ryB2xINuJywgJ1bEg24nLCAnVuG6rXQgbMOtJywgJ1bhuq10IGzDvScsCiAgICAnSMOzYSBo4buNYycsICdIb8OhIGjhu41jJywgJ1NpbmggaOG7jWMnLCAnTOG7i2NoIHPhu60nLCAnR2nDoW8gZOG7pWMgY8O0bmcgZMOibicsICdHRENEJywKICAgICdUaW4gaOG7jWMnLCAnQ8O0bmcgbmdo4buHJywgJ8OCbSBuaOG6oWMnLCAnTeG7uSB0aHXhuq10JywgJ1Ro4buDIGThu6VjJywgJ0tob2EgaOG7jWMgdOG7sSBuaGnDqm4nLAogICAgJ1Rp4bq/bmcgVmnhu4d0JywgJ1Thu7Egbmhpw6puIHbDoCB4w6MgaOG7mWknLCAnTOG7i2NoIHPhu60gdsOgIMSQ4buLYSBsw60nLCAnxJDhuqFvIMSR4bupYycsCiAgICAnUGjDsm5nIHRo4bunIHbDoCBhbiBuaW5oIHF14buRYyBwaMOybmcnCiAgXTsKICBmdW5jdGlvbiBfbm9ybVRleHQocykgewogICAgcmV0dXJuIFN0cmluZyhzIHx8ICcnKS50b0xvd2VyQ2FzZSgpCiAgICAgIC5ub3JtYWxpemUoJ05GRCcpLnJlcGxhY2UoL1tcdTAzMDAtXHUwMzZmXS9nLCAnJykKICAgICAgLnJlcGxhY2UoL8SRL2csICdkJykucmVwbGFjZSgvW15hLXowLTlcc10vZywgJyAnKS5yZXBsYWNlKC9ccysvZywgJyAnKS50cmltKCk7CiAgfQogIGZ1bmN0aW9uIGRldGVjdFN1YmplY3ROYW1lKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcGMgPSB3aW5kb3cucF9jb25maWcgfHwge307CiAgICAgIGNvbnN0IGNhbmQgPSBbcGMuc3ViamVjdF9uYW1lLCBwYy5zdWJqZWN0LCBwYy5jYXRlX25hbWUsIHBjLmNhdGVfdGl0bGUsIHBjLnN1YmplY3RfY29kZSwgcGMubmFtZV07CiAgICAgIGZvciAoY29uc3QgYyBvZiBjYW5kKSB7CiAgICAgICAgY29uc3QgdiA9IChjID09IG51bGwgPyAnJyA6IFN0cmluZyhjKSkudHJpbSgpOwogICAgICAgIGlmICh2ICYmIHYubGVuZ3RoIDw9IDgwKSByZXR1cm4gdjsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IHNlbCA9IFsnW2NsYXNzKj0ic3ViamVjdC1uYW1lIl0nLCAnW2NsYXNzKj0ic3ViamVjdE5hbWUiXScsICdbY2xhc3MqPSJjYXRlLW5hbWUiXScsICdbY2xhc3MqPSJjYXRlTmFtZSJdJywgJy5iYWRnZS1zdWJqZWN0JywgJy50YWctc3ViamVjdCcsICdbY2xhc3MqPSJiYWRnZS1jYXRlIl0nLCAnW2NsYXNzKj0icGlsbC1zdWJqZWN0Il0nLCAnW2NsYXNzKj0idGFnLWNhdGUiXSddOwogICAgICBmb3IgKGNvbnN0IHMgb2Ygc2VsKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKHMpOwogICAgICAgIGlmIChlbCkgewogICAgICAgICAgY29uc3QgdiA9IChlbC50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOwogICAgICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPD0gNjApIHJldHVybiB2OwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG5vZGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaDEsaDIsaDMsaDQsLnRpdGxlLC5leGFtLXRpdGxlLC5wcmFjdGljZS10aXRsZSwuZXhlcmNpc2UtdGl0bGUsLmxlc3Nvbi10aXRsZSxbY2xhc3MqPSJiYWRnZSJdLFtjbGFzcyo9ImNoaXAiXSxbY2xhc3MqPSJ0YWciXScpOwogICAgICBjb25zdCBoYXkgPSBbXTsKICAgICAgbm9kZXMuZm9yRWFjaChuID0+IHsgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7IGlmICh0ICYmIHQubGVuZ3RoIDwgMTIwKSBoYXkucHVzaCh0KTsgfSk7CiAgICAgIGhheS5wdXNoKGRvY3VtZW50LnRpdGxlIHx8ICcnKTsKICAgICAgZm9yIChjb25zdCBzdWJqIG9mIEtOT1dOX1NVQkpFQ1RTKSB7CiAgICAgICAgY29uc3QgayA9IF9ub3JtVGV4dChzdWJqKTsKICAgICAgICBpZiAoIWspIGNvbnRpbnVlOwogICAgICAgIGZvciAoY29uc3QgdCBvZiBoYXkpIHsgaWYgKF9ub3JtVGV4dCh0KS5pbmNsdWRlcyhrKSkgcmV0dXJuIHN1Ymo7IH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnJzsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0RXhlcmNpc2VUaXRsZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHBjID0gd2luZG93LnBfY29uZmlnIHx8IHt9OwogICAgICBjb25zdCBjYW5kID0gW3BjLnRpdGxlLCBwYy5leGVyY2lzZV90aXRsZSwgcGMuZXhhbV9uYW1lLCBwYy5leGVyY2lzZV9uYW1lLCBwYy50ZXN0X3RpdGxlLCBwYy5jb3Vyc2V3YXJlX3RpdGxlLCBwYy5uYW1lXTsKICAgICAgZm9yIChjb25zdCBjIG9mIGNhbmQpIHsKICAgICAgICBjb25zdCB2ID0gKGMgPT0gbnVsbCA/ICcnIDogU3RyaW5nKGMpKS50cmltKCk7CiAgICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPD0gMzAwKSByZXR1cm4gdjsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG5vZGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaDEsLmV4YW0tdGl0bGUsLnByYWN0aWNlLXRpdGxlLC5leGVyY2lzZS10aXRsZSwubGVzc29uLXRpdGxlLC5jYXJkLXRpdGxlLFtjbGFzcyo9InRpdGxlLW1haW4iXSxbY2xhc3MqPSJsZXNzb24tbmFtZSJdJyk7CiAgICAgIGxldCBiZXN0ID0gJyc7CiAgICAgIG5vZGVzLmZvckVhY2gobiA9PiB7IGNvbnN0IHQgPSAobi50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOyBpZiAodCAmJiB0Lmxlbmd0aCA+IGJlc3QubGVuZ3RoICYmIHQubGVuZ3RoIDw9IDMwMCkgYmVzdCA9IHQ7IH0pOwogICAgICBpZiAoYmVzdCkgcmV0dXJuIGJlc3Q7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgbGV0IGxhc3QgPSAnJzsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnW2NsYXNzKj0iYnJlYWRjcnVtYiJdIGEsW2NsYXNzKj0iY3J1bWIiXSBhLC5icmVhZGNydW1iIGEsbmF2IGEnKS5mb3JFYWNoKGEgPT4geyBjb25zdCB0ID0gKGEudGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKTsgaWYgKHQpIGxhc3QgPSB0OyB9KTsKICAgICAgaWYgKGxhc3QgJiYgbGFzdC5sZW5ndGggPD0gMzAwKSByZXR1cm4gbGFzdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBsZXQgdCA9IChkb2N1bWVudC50aXRsZSB8fCAnJykucmVwbGFjZSgvWy184oCTXVxzKihPTE18b2xtKShcLlZOfFwudm4pPy4qJC9pLCAnJykucmVwbGFjZSgvXlxzKsSQxINuZyBuaOG6rXAuKiQvaSwgJycpLnRyaW0oKTsKICAgICAgaWYgKHQgJiYgdC5sZW5ndGggPD0gMzAwKSByZXR1cm4gdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJyc7CiAgfQogIGZ1bmN0aW9uIGlzRXhlcmNpc2VQYWdlKCkgewogICAgdHJ5IHsKICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucyAmJiBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgcmV0dXJuIHRydWU7CiAgICAgIGNvbnN0IHAgPSBsb2NhdGlvbi5wYXRobmFtZSB8fCAnJzsKICAgICAgY29uc3QgcSA9IGxvY2F0aW9uLnNlYXJjaCB8fCAnJzsKICAgICAgaWYgKC9eXC8oaG9jLWJhaXxiYWktdGFwLWR1b2MtZ2lhb3xsb3AtaG9jLWN1YS10b2l8aG9tZXxkYXNoYm9hcmR8cHJvZmlsZXxjYS1uaGFufGtob2EtaG9jfGJhaS10YXApKFwvfFw/fCQpL2kudGVzdChwKSkgcmV0dXJuIGZhbHNlOwogICAgICBpZiAoL2lkX2V4YW09fGlkX2V4ZXJjaXNlPXxpZF9jb3Vyc2V3YXJlPS9pLnRlc3QocSkpIHJldHVybiB0cnVlOwogICAgICBpZiAoL1wvKGV4ZXJjaXNlfGx1eWVuLXRhcHxraWVtLXRyYXxxdWl6fGxlc3Nvbnxjb3Vyc2V3YXJlfGhvbWV3b3JrfGJhaS1sYW18bGFtLWJhaXxsYW0tYmFpLXRhcHxub3AtYmFpKShcL3xcP3wkKS9pLnRlc3QocCkpIHJldHVybiB0cnVlOwogICAgICBpZiAoZG9jdW1lbnQucXVlcnlTZWxlY3RvcigndGV4dGFyZWFbZGF0YS1hY2NlcHRdLC50aW1lLWNvdW50ZG93biwjc3VibWl0LXRlc3QsW2RhdGEtcXVlc3Rpb24taWRdLFtjbGFzcyo9InF1ZXN0aW9uLWl0ZW0iXSwucXVlc3Rpb24tbGlzdCAucS1pdGVtLFtjbGFzcyo9ImV4YW0tYm9keSJdLFtjbGFzcyo9InF1ZXN0aW9uLWNvbnRlbnQiXScpKSByZXR1cm4gdHJ1ZTsKICAgICAgcmV0dXJuIGZhbHNlOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gcmVmcmVzaFN1YmplY3RUaXRsZVVJKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgc2UgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3ViamVjdC1uYW1lJyk7CiAgICAgIGNvbnN0IHRlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWV4ZXJjaXNlLXRpdGxlJyk7CiAgICAgIGlmIChzZSkgc2UudGV4dENvbnRlbnQgPSBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICfigJQnOwogICAgICBpZiAodGUpIHRlLnRleHRDb250ZW50ID0gU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICfigJQnOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgY29uc3QgX3RsTG9nU2VlbkFyciA9IFtdOwogIGNvbnN0IF90bExvZ1NlZW5TZXQgPSBuZXcgU2V0KCk7CiAgZnVuY3Rpb24gX3RsTG9nQWxsb3dlZChtc2csIHR5cGUpIHsKICAgIGNvbnN0IG0gPSBTdHJpbmcobXNnID09IG51bGwgPyAnJyA6IG1zZyk7CiAgICBjb25zdCBsb3cgPSBtLnRvTG93ZXJDYXNlKCk7CiAgICBpZiAodHlwZSA9PT0gJ3dhcm4nKSByZXR1cm4gZmFsc2U7CiAgICBpZiAodHlwZSA9PT0gJ2VycicpIHJldHVybiAvc2VydmVyfGdp4bqjaSBtw6N8Z2lhaSBtYXxkZWNvZGV8dOG7qyBjaOG7kWl8dHUgY2hvaXxodHRwfGvhur90IG7hu5FpfGtldCBub2l8beG6oW5nIHnhur91fG1hbmcgeWV1fGzhu5dpIGvhur90L2kudGVzdChsb3cpOwogICAgaWYgKHR5cGUgPT09ICdvaycpIHsKICAgICAgaWYgKC9rZXkgcHJlbWl1bXxt4bufIGtob8OhfG1vIGtob2F8dOG6pXQgY+G6oyB0w61uaCBuxINuZy9pLnRlc3QobG93KSkgcmV0dXJuIHRydWU7CiAgICAgIGlmICgvxJHDoXAgw6FufGRhcCBhbnxjw6J1IGjhu49pfGNhdSBob2l8Z2nhuqNpIG3Do3xnaWFpIG1hfHNlcnZlciDEkcOjIGdp4bqjaXxraG8gc2VydmVyfGThu7FuZyAuKmPDonUvaS50ZXN0KGxvdykpIHJldHVybiB0cnVlOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgICBpZiAodHlwZSA9PT0gJ2luZm8nKSB7CiAgICAgIHJldHVybiAvxJHDoXAgw6FufGRhcCBhbnxjw6J1fGNhdXxnaeG6o2kgbcOjfGdpYWkgbWF8c2VydmVyIMSRw6MgZ2nhuqNpfGtobyBzZXJ2ZXIvaS50ZXN0KGxvdyk7CiAgICB9CiAgICByZXR1cm4gZmFsc2U7CiAgfQogIGZ1bmN0aW9uIGFkZExvZyhtc2csIHR5cGUpIHsKICAgIHR5cGUgPSB0eXBlIHx8ICcnOwogICAgaWYgKCFfdGxMb2dBbGxvd2VkKG1zZywgdHlwZSkpIHJldHVybjsKICAgIGNvbnN0IGJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2dib3gnKTsKICAgIGlmICghYm94KSByZXR1cm47CiAgICBsZXQgY2xzID0gdHlwZTsKICAgIGlmICgoY2xzID09PSAnb2snIHx8IGNscyA9PT0gJ2luZm8nKSAmJiAvxJHDoXAgw6FufGRhcCBhbnxjw6J1fGNhdXxnaeG6o2l8Z2lhaS9pLnRlc3QoU3RyaW5nKG1zZyB8fCAnJykudG9Mb3dlckNhc2UoKSkpIGNscyA9ICdhbnMnOwogICAgdHJ5IHsKICAgICAgY29uc3QgX2xvZ0tleSA9IGNscyArICd8JyArIFN0cmluZyhtc2cgPT0gbnVsbCA/ICcnIDogbXNnKTsKICAgICAgaWYgKF90bExvZ1NlZW5TZXQuaGFzKF9sb2dLZXkpKSByZXR1cm47CiAgICAgIF90bExvZ1NlZW5TZXQuYWRkKF9sb2dLZXkpOwogICAgICBfdGxMb2dTZWVuQXJyLnB1c2goX2xvZ0tleSk7CiAgICAgIGlmIChfdGxMb2dTZWVuQXJyLmxlbmd0aCA+IDEyMCkgX3RsTG9nU2VlblNldC5kZWxldGUoX3RsTG9nU2VlbkFyci5zaGlmdCgpKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBkLmNsYXNzTmFtZSA9ICd0bC1sb2cgJyArIGNsczsKICAgIGNvbnN0IHRpbWUgPSAobmV3IERhdGUpLnRvTG9jYWxlVGltZVN0cmluZygndmktVk4nLCB7IGhvdXI6ICcyLWRpZ2l0JywgbWludXRlOiAnMi1kaWdpdCcsIHNlY29uZDogJzItZGlnaXQnIH0pOwogICAgZC50ZXh0Q29udGVudCA9ICdbJyArIHRpbWUgKyAnXSAnICsgU3RyaW5nKG1zZyA9PSBudWxsID8gJycgOiBtc2cpOwogICAgYm94LmFwcGVuZENoaWxkKGQpOwogICAgdHJ5IHsKICAgICAgY29uc3Qgbm9kZXMgPSBib3gucXVlcnlTZWxlY3RvckFsbCgnLnRsLWxvZycpOwogICAgICBpZiAobm9kZXMubGVuZ3RoID4gNjApIGZvciAobGV0IGsgPSAwOyBrIDwgbm9kZXMubGVuZ3RoIC0gNjA7IGsrKykgbm9kZXNba10ucmVtb3ZlKCk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgYm94LnNjcm9sbFRvcCA9IGJveC5zY3JvbGxIZWlnaHQ7CiAgfQogIHdpbmRvdy5hZGRMb2cgPSBhZGRMb2c7CiAgZnVuY3Rpb24gc2hvd05vdGlmeUNhcmQodGl0bGUsIGxpbmVzKSB7CiAgICB0cnkgewogICAgICB2YXIgb2xkID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW5vdGlmeS1jYXJkJyk7CiAgICAgIGlmIChvbGQpIG9sZC5yZW1vdmUoKTsKICAgICAgdmFyIGNhcmQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgY2FyZC5pZCA9ICd0bC1ub3RpZnktY2FyZCc7CiAgICAgIGNhcmQuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDt0b3A6MTRweDtyaWdodDoxMnB4O3otaW5kZXg6MjE0NzQ4MzY0NzttYXgtd2lkdGg6MzAwcHg7YmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuOTcpO2JvcmRlcjoxcHggc29saWQgcmdiYSgxMjQsMTA4LDI0MCwwLjM1KTtib3JkZXItcmFkaXVzOjE0cHg7Ym94LXNoYWRvdzowIDEycHggNDBweCByZ2JhKDgwLDcwLDE4MCwwLjI1KTtwYWRkaW5nOjEycHggMTRweDtmb250LWZhbWlseTpSYWpkaGFuaSxzeXN0ZW0tdWksc2Fucy1zZXJpZjsnOwogICAgICB2YXIgaGVhZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBoZWFkLnN0eWxlLmNzc1RleHQgPSAnZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6OHB4O21hcmdpbi1ib3R0b206NnB4Oyc7CiAgICAgIHZhciBkb3QgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzcGFuJyk7IGRvdC50ZXh0Q29udGVudCA9ICfinIUnOwogICAgICB2YXIgdCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2InKTsKICAgICAgdC50ZXh0Q29udGVudCA9IHRpdGxlIHx8ICdTdWNjZXNzJzsKICAgICAgdC5zdHlsZS5jc3NUZXh0ID0gJ2ZvbnQtc2l6ZToxM3B4O2NvbG9yOiM2ZDVjZTA7bGV0dGVyLXNwYWNpbmc6LjNweDsnOwogICAgICB2YXIgY2xvc2UgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzcGFuJyk7CiAgICAgIGNsb3NlLnRleHRDb250ZW50ID0gJ+KclSc7CiAgICAgIGNsb3NlLnN0eWxlLmNzc1RleHQgPSAnbWFyZ2luLWxlZnQ6YXV0bztjdXJzb3I6cG9pbnRlcjtjb2xvcjojOWFhMGM4O2ZvbnQtc2l6ZToxM3B4O3BhZGRpbmc6MCA0cHg7JzsKICAgICAgY2xvc2Uub25jbGljayA9IGZ1bmN0aW9uICgpIHsgY2FyZC5yZW1vdmUoKTsgfTsKICAgICAgaGVhZC5hcHBlbmRDaGlsZChkb3QpOyBoZWFkLmFwcGVuZENoaWxkKHQpOyBoZWFkLmFwcGVuZENoaWxkKGNsb3NlKTsKICAgICAgY2FyZC5hcHBlbmRDaGlsZChoZWFkKTsKICAgICAgKGxpbmVzIHx8IFtdKS5mb3JFYWNoKGZ1bmN0aW9uIChsbiwgaWR4KSB7CiAgICAgICAgdmFyIHJvdyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIHJvdy5zdHlsZS5jc3NUZXh0ID0gJ2ZvbnQtc2l6ZToxMS41cHg7Y29sb3I6IzRhNGY3ODtsaW5lLWhlaWdodDoxLjU1O21hcmdpbi10b3A6MnB4Oyc7CiAgICAgICAgcm93LnRleHRDb250ZW50ID0gKGlkeCArIDEpICsgJy4gJyArIGxuOwogICAgICAgIGNhcmQuYXBwZW5kQ2hpbGQocm93KTsKICAgICAgfSk7CiAgICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQoY2FyZCk7CiAgICAgIHNldFRpbWVvdXQoZnVuY3Rpb24gKCkgeyBpZiAoY2FyZC5wYXJlbnROb2RlKSBjYXJkLnJlbW92ZSgpOyB9LCA3MDAwKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGxldCBfbWFpblN1Y2Nlc3NTaG93biA9IGZhbHNlOwogIGZ1bmN0aW9uIHNob3dNYWluU3VjY2Vzc09uY2UoKSB7CiAgICB0cnkgewogICAgICBpZiAoX21haW5TdWNjZXNzU2hvd24gfHwgX3NMUy5nZXQoTFNfTUFJTl9PSykpIHJldHVybjsKICAgICAgX21haW5TdWNjZXNzU2hvd24gPSB0cnVlOwogICAgICB0cnkgeyBfc0xTLnNldChMU19NQUlOX09LLCAnMScpOyB9IGNhdGNoIChfKSB7fQogICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uICgpIHsKICAgICAgICB0cnkgeyBjb25zdCBsb2FkaW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXNoZWxsLWNoaXAnKTsgaWYgKGxvYWRpbmcpIGxvYWRpbmcucmVtb3ZlKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgY29uc3Qgb2xkID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1haW4tc3VjY2Vzcy1jaGlwJyk7CiAgICAgICAgaWYgKG9sZCkgb2xkLnJlbW92ZSgpOwogICAgICAgIGNvbnN0IGNoaXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICBjaGlwLmlkID0gJ3RsLW1haW4tc3VjY2Vzcy1jaGlwJzsKICAgICAgICBjaGlwLnRleHRDb250ZW50ID0gJ01haW4gU3VjY2Vzcyc7CiAgICAgICAgY2hpcC5zdHlsZS5jc3NUZXh0ID0gJ3Bvc2l0aW9uOmZpeGVkO2JvdHRvbToxNHB4O2xlZnQ6NTAlO3RyYW5zZm9ybTp0cmFuc2xhdGVYKC01MCUpO3otaW5kZXg6MjE0NzQ4MzY0NTtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC45NSk7Y29sb3I6IzZkNWNlMDtmb250LXNpemU6MTJweDtmb250LXdlaWdodDo2MDA7cGFkZGluZzo4cHggMTRweDtib3JkZXItcmFkaXVzOjIwcHg7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDEyNCwxMDgsMjQwLDAuMzUpO2JveC1zaGFkb3c6MCA2cHggMjBweCByZ2JhKDEwOSw5MiwyMjQsMC4xOCk7bWF4LXdpZHRoOjkwdnc7dGV4dC1hbGlnbjpjZW50ZXI7JzsKICAgICAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKGNoaXApOwogICAgICAgIHNldFRpbWVvdXQoZnVuY3Rpb24gKCkgeyBpZiAoY2hpcC5wYXJlbnROb2RlKSBjaGlwLnJlbW92ZSgpOyB9LCA1MDAwKTsKICAgICAgfSwgMzUwKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGxldCBfbG9nb01lbW8gPSBudWxsOyAKICBmdW5jdGlvbiBfbHNMb2dvQ2FjaGUoKSB7IHJldHVybiBfbG9nb01lbW87IH0KICBmdW5jdGlvbiBfbHNMb2dvQ2FjaGVTZXQob2JqKSB7IF9sb2dvTWVtbyA9IG9iajsgfQogIGZ1bmN0aW9uIF9sc0xvZ29DYWNoZURlbCgpIHsgX2xvZ29NZW1vID0gbnVsbDsgfQogIGFzeW5jIGZ1bmN0aW9uIF9sb2dvQWVzS2V5KCkgewogICAgY29uc3QgZCA9IGF3YWl0IGNyeXB0by5zdWJ0bGUuZGlnZXN0KCdTSEEtMjU2JywgbmV3IFRleHRFbmNvZGVyKCkuZW5jb2RlKFN0cmluZyhBUElfU0VDUkVUIHx8ICcnKSArICc6Z29kbW9kZTpsb2dvOnYxJykpOwogICAgcmV0dXJuIGNyeXB0by5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBkLCB7IG5hbWU6ICdBRVMtR0NNJyB9LCBmYWxzZSwgWydkZWNyeXB0J10pOwogIH0KICBmdW5jdGlvbiBfYjY0dXJsQnl0ZXMoeCkgewogICAgY29uc3QgYmluID0gYXRvYihTdHJpbmcoeCB8fCAnJykucmVwbGFjZSgvLS9nLCAnKycpLnJlcGxhY2UoL18vZywgJy8nKSk7CiAgICBjb25zdCBhID0gbmV3IFVpbnQ4QXJyYXkoYmluLmxlbmd0aCk7CiAgICBmb3IgKHZhciBpID0gMDsgaSA8IGJpbi5sZW5ndGg7IGkrKykgYVtpXSA9IGJpbi5jaGFyQ29kZUF0KGkpOwogICAgcmV0dXJuIGE7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9sb2dvRGVjKGopIHsKICAgIGNvbnN0IGtleSA9IGF3YWl0IF9sb2dvQWVzS2V5KCk7CiAgICBjb25zdCBpdiA9IF9iNjR1cmxCeXRlcyhqLml2KTsKICAgIGNvbnN0IGN0ID0gX2I2NHVybEJ5dGVzKGouY3QpOwogICAgY29uc3QgdGFnID0gX2I2NHVybEJ5dGVzKGoudGFnKTsKICAgIGNvbnN0IGNvbWJpbmVkID0gbmV3IFVpbnQ4QXJyYXkoY3QubGVuZ3RoICsgdGFnLmxlbmd0aCk7CiAgICBjb21iaW5lZC5zZXQoY3QpOyBjb21iaW5lZC5zZXQodGFnLCBjdC5sZW5ndGgpOwogICAgY29uc3QgcHQgPSBhd2FpdCBjcnlwdG8uc3VidGxlLmRlY3J5cHQoeyBuYW1lOiAnQUVTLUdDTScsIGl2OiBpdiB9LCBrZXksIGNvbWJpbmVkKTsKICAgIHJldHVybiBuZXcgVGV4dERlY29kZXIoKS5kZWNvZGUocHQpOwogIH0KICBmdW5jdGlvbiBfYXBwbHlMb2dvVG9CdG4oZGF0YVVybCkgewogICAgY29uc3QgZmIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGlmICghZmIgfHwgIWRhdGFVcmwpIHJldHVybjsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRJbWFnZSA9ICd1cmwoIicgKyBkYXRhVXJsICsgJyIpJzsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRTaXplID0gJzc0JSA3NCUnOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZFBvc2l0aW9uID0gJ2NlbnRlcic7CiAgICBmYi5zdHlsZS5iYWNrZ3JvdW5kUmVwZWF0ID0gJ25vLXJlcGVhdCc7CiAgICBmYi5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSAnI2ZmZmZmZic7CiAgICBmYi5zdHlsZS5jb2xvciA9ICd0cmFuc3BhcmVudCc7CiAgICBmYi50ZXh0Q29udGVudCA9ICcnOwogIH0KICBmdW5jdGlvbiBfcmVzdG9yZURlZmF1bHRMb2dvQnRuKCkgewogICAgY29uc3QgZmIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGlmICghZmIpIHJldHVybjsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRJbWFnZSA9ICcnOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZFNpemUgPSAnJzsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICcnOwogICAgZmIuc3R5bGUuY29sb3IgPSAnJzsKICAgIGZiLnRleHRDb250ZW50ID0gJ+KaoSc7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9sb2FkRmxvYXRMb2dvKCkgewogICAgbGV0IGJhZFRyYW5zcG9ydCA9IGZhbHNlOwogICAgdHJ5IHsKICAgICAgY29uc3QgcHJlZml4ID0gYXdhaXQgX2FwaVByZWZpeCgpOwogICAgICBjb25zdCByID0gYXdhaXQgZmV0Y2goU0VSVkVSX0JBU0UgKyBwcmVmaXggKyAnL2xvZ28nLCB7IGNyZWRlbnRpYWxzOiAnb21pdCcsIGNhY2hlOiAnbm8tc3RvcmUnIH0pOwogICAgICBpZiAoIXIgfHwgIXIub2spIHRocm93IG5ldyBFcnJvcignSFRUUCAnICsgKHIgJiYgci5zdGF0dXMpKTsKICAgICAgY29uc3QgaiA9IGF3YWl0IHIuanNvbigpOwogICAgICBpZiAoaiAmJiBqLnN1Y2Nlc3MgJiYgai5pdiAmJiBqLmN0ICYmIGoudGFnKSB7CiAgICAgICAgbGV0IGRhdGFVcmwgPSAnJzsKICAgICAgICB0cnkgeyBkYXRhVXJsID0gYXdhaXQgX2xvZ29EZWMoaik7IH0gY2F0Y2ggKF8pIHsgYmFkVHJhbnNwb3J0ID0gdHJ1ZTsgfQogICAgICAgIGlmIChiYWRUcmFuc3BvcnQgfHwgIS9eZGF0YTppbWFnZVwvLy50ZXN0KGRhdGFVcmwpKSB7CiAgICAgICAgICBjb25zdCBlID0gbmV3IEVycm9yKCdiYWRfbG9nb190cmFuc3BvcnQnKTsgZS5iYWRUcmFuc3BvcnQgPSB0cnVlOyB0aHJvdyBlOwogICAgICAgIH0KICAgICAgICBjb25zdCBvbGQgPSBfbHNMb2dvQ2FjaGUoKTsKICAgICAgICBpZiAoIW9sZCB8fCBvbGQudXBkYXRlZEF0ICE9PSAoai51cGRhdGVkQXQgfHwgMCkgfHwgb2xkLmRhdGFVcmwgIT09IGRhdGFVcmwpIHsKICAgICAgICAgIF9sc0xvZ29DYWNoZVNldCh7IGRhdGFVcmw6IGRhdGFVcmwsIHVwZGF0ZWRBdDogai51cGRhdGVkQXQgfHwgRGF0ZS5ub3coKSwgbWltZTogai5taW1lIHx8ICcnLCB0czogai50cyB8fCAwIH0pOwogICAgICAgIH0KICAgICAgICBfYXBwbHlMb2dvVG9CdG4oZGF0YVVybCk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIHRocm93IG5ldyBFcnJvcignc2VydmVyX2xvZ29fZW1wdHknKTsKICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgaWYgKGUgJiYgZS5iYWRUcmFuc3BvcnQpIHsgX2xzTG9nb0NhY2hlRGVsKCk7IHJldHVybjsgfQogICAgICBjb25zdCBjYWNoZWQgPSBfbHNMb2dvQ2FjaGUoKTsKICAgICAgaWYgKGNhY2hlZCAmJiBjYWNoZWQuZGF0YVVybCkgX2FwcGx5TG9nb1RvQnRuKGNhY2hlZC5kYXRhVXJsKTsKICAgIH0KICB9CiAgZnVuY3Rpb24gX3N0YXJ0TG9nb1dhdGNoZXIoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBjYWNoZWQgPSBfbHNMb2dvQ2FjaGUoKTsKICAgICAgY29uc3QgYXBwbHlDYWNoZWQgPSBmdW5jdGlvbiAoKSB7CiAgICAgICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpKSB7CiAgICAgICAgICBpZiAoY2FjaGVkICYmIGNhY2hlZC5kYXRhVXJsKSBfYXBwbHlMb2dvVG9CdG4oY2FjaGVkLmRhdGFVcmwpOwogICAgICAgIH0gZWxzZSBpZiAoIV9sb2dvV2F0Y2hlck9uKSB7CiAgICAgICAgICBzZXRUaW1lb3V0KGFwcGx5Q2FjaGVkLCAzMDApOwogICAgICAgIH0KICAgICAgfTsKICAgICAgYXBwbHlDYWNoZWQoKTsKICAgICAgaWYgKF9sb2dvV2F0Y2hlck9uKSByZXR1cm47CiAgICAgIF9sb2dvV2F0Y2hlck9uID0gdHJ1ZTsKICAgICAgX2xvYWRGbG9hdExvZ28oKTsKICAgICAgc2V0SW50ZXJ2YWwoZnVuY3Rpb24gKCkgeyBfbG9hZEZsb2F0TG9nbygpOyB9LCA0NTAwMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBsZXQgX3N1cENhY2hlID0geyBzdGFyczogbnVsbCwgY29pbnM6IG51bGwgfTsKICBhc3luYyBmdW5jdGlvbiBfc3VwcG9ydEJhc2UoKSB7CiAgICByZXR1cm4gewogICAgICBrZXk6IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSkgfHwgJycsCiAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgb2xtX3VzZXI6ICh0eXBlb2YgZ2V0T2xtVXNlcm5hbWUgPT09ICdmdW5jdGlvbicgPyBnZXRPbG1Vc2VybmFtZSgpIDogJycpIHx8ICcnCiAgICB9OwogIH0KICBhc3luYyBmdW5jdGlvbiBfbG9hZFN1cHBvcnRTdGF0cygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGIgPSBhd2FpdCBfc3VwcG9ydEJhc2UoKTsKICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3N1cHBvcnQvc3RhdHMnLCBPYmplY3QuYXNzaWduKHt9LCBiLCB7IGFjdGlvbjogJ2dldCcgfSkpOwogICAgICBpZiAociAmJiByLnN1Y2Nlc3MpIHsKICAgICAgICBfc3VwQ2FjaGUgPSB7IHN0YXJzOiAoci5zdGFycyA9PSBudWxsID8gbnVsbCA6IHIuc3RhcnMpLCBjb2luczogKHIuY29pbnMgPT0gbnVsbCA/IG51bGwgOiByLmNvaW5zKSB9OwogICAgICAgIGNvbnN0IHNWYWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3VwLXN0YXJzLXZhbCcpOwogICAgICAgIGNvbnN0IGNWYWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3VwLWNvaW5zLXZhbCcpOwogICAgICAgIGlmIChzVmFsKSBzVmFsLnRleHRDb250ZW50ID0gJ+KtkCBIaeG7h24gdOG6oWk6ICcgKyAoci5zdGFycyA9PSBudWxsID8gJ+KAlCcgOiByLnN0YXJzKSArICcgc2FvJzsKICAgICAgICBpZiAoY1ZhbCkgY1ZhbC50ZXh0Q29udGVudCA9ICfwn6qZIEhp4buHbiB04bqhaTogJyArIChyLmNvaW5zID09IG51bGwgPyAn4oCUJyA6IHIuY29pbnMpICsgJyB4dSc7CiAgICAgICAgY29uc3Qgc2kgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3VwLXN0YXJzJyk7CiAgICAgICAgY29uc3QgY2kgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3VwLWNvaW5zJyk7CiAgICAgICAgaWYgKHNpICYmIHIuc3RhcnMgIT0gbnVsbCkgc2kudmFsdWUgPSByLnN0YXJzOwogICAgICAgIGlmIChjaSAmJiByLmNvaW5zICE9IG51bGwpIGNpLnZhbHVlID0gci5jb2luczsKICAgICAgfQogICAgfSBjYXRjaCAoZSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBLaMO0bmcgdOG6o2kgxJHGsOG7o2MgU2FvL1h1OiAnICsgKGUgJiYgZS5tZXNzYWdlIHx8ICcnKSwgJ3dhcm4nKTsKICAgIH0KICB9CiAgY29uc3QgX292TWVtbyA9IHsgc3RhcnM6IG51bGwsIGNvaW5zOiBudWxsIH07IAogIGxldCBfb3ZPYnNlcnZlciA9IG51bGw7CiAgZnVuY3Rpb24gX292TnVtKHYpIHsgY29uc3QgbiA9IHBhcnNlSW50KHYsIDEwKTsgcmV0dXJuIGlzRmluaXRlKG4pICYmIG4gPj0gMCA/IG4gOiBudWxsOyB9CiAgZnVuY3Rpb24gX3BhdGNoQmFyZU51bWJlcihpY29uUmUsIHZhbCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgaG9zdHMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdbY2xhc3MqPSJzdGFyIiBpXSxbY2xhc3MqPSJzYW8iIGldLFtjbGFzcyo9ImNvaW4iIGldLFtjbGFzcyo9Inh1IiBpXSxbY2xhc3MqPSJwb2ludCIgaV0sW2NsYXNzKj0iZ2VtIiBpXSxbY2xhc3MqPSJyZXdhcmQiIGldJyk7CiAgICAgIGhvc3RzLmZvckVhY2goZnVuY3Rpb24gKGhvc3QpIHsKICAgICAgICBjb25zdCBzY29wZSA9IGhvc3QucGFyZW50RWxlbWVudCB8fCBob3N0OwogICAgICAgIHNjb3BlLnF1ZXJ5U2VsZWN0b3JBbGwoJ3NwYW4sZGl2LHN0cm9uZyxiLGVtLHAnKS5mb3JFYWNoKGZ1bmN0aW9uIChlbCkgewogICAgICAgICAgaWYgKGVsLmNoaWxkcmVuICYmIGVsLmNoaWxkcmVuLmxlbmd0aCkgcmV0dXJuOwogICAgICAgICAgY29uc3QgdCA9IChlbC50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpOwogICAgICAgICAgaWYgKC9eW1xkXVtcZC4sXHNdKiQvLnRlc3QodCkpIGVsLnRleHRDb250ZW50ID0gdmFsLnRvTG9jYWxlU3RyaW5nKCd2aS1WTicpOwogICAgICAgIH0pOwogICAgICB9KTsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnc3BhbixkaXYsc3Ryb25nLGIsZW0nKS5mb3JFYWNoKGZ1bmN0aW9uIChlbCkgewogICAgICAgIGlmIChlbC5jaGlsZHJlbiAmJiBlbC5jaGlsZHJlbi5sZW5ndGgpIHJldHVybjsKICAgICAgICBpZiAoIWljb25SZS50ZXN0KGVsLnRleHRDb250ZW50IHx8ICcnKSkgcmV0dXJuOwogICAgICAgIGNvbnN0IHNjb3BlID0gZWwucGFyZW50RWxlbWVudCB8fCBlbDsKICAgICAgICBzY29wZS5xdWVyeVNlbGVjdG9yQWxsKCdzcGFuLGRpdixzdHJvbmcsYixlbScpLmZvckVhY2goZnVuY3Rpb24gKG4pIHsKICAgICAgICAgIGlmIChuID09PSBlbCkgcmV0dXJuOwogICAgICAgICAgaWYgKG4uY2hpbGRyZW4gJiYgbi5jaGlsZHJlbi5sZW5ndGgpIHJldHVybjsKICAgICAgICAgIGNvbnN0IHQgPSAobi50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpOwogICAgICAgICAgaWYgKC9eW1xkXVtcZC4sXHNdKiQvLnRlc3QodCkpIG4udGV4dENvbnRlbnQgPSB2YWwudG9Mb2NhbGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3NjYW5PbG1TdGF0cygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHN0YXJzID0gX292TnVtKF9vdk1lbW8uc3RhcnMpOwogICAgICBjb25zdCBjb2lucyA9IF9vdk51bShfb3ZNZW1vLmNvaW5zKTsKICAgICAgaWYgKHN0YXJzID09IG51bGwgJiYgY29pbnMgPT0gbnVsbCkgcmV0dXJuOwogICAgICBjb25zdCByZVh1ID0gLyhefFxzKShbXGRdW1xkLixcc10qKVxzKih4dXxjb2lufGNvaW5zKVxzKigkfFsuLCE6KV0pL2k7CiAgICAgIGNvbnN0IHJlU3RhciA9IC8oXnxccykoW1xkXVtcZC4sXHNdKilccyooc2FvfHN0YXJ8c3RhcnN84q2QfOKYhSlccyooJHxbLiwhOildKS9pOwogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdzcGFuLCBkaXYsIHAsIHN0cm9uZywgZW0sIGIsIGxpJykuZm9yRWFjaChmdW5jdGlvbiAoZWwpIHsKICAgICAgICBpZiAoZWwuY2hpbGRyZW4gJiYgZWwuY2hpbGRyZW4ubGVuZ3RoKSByZXR1cm47CiAgICAgICAgY29uc3QgdHh0ID0gKGVsLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7CiAgICAgICAgaWYgKCF0eHQgfHwgdHh0Lmxlbmd0aCA+IDI2KSByZXR1cm47CiAgICAgICAgaWYgKGNvaW5zICE9IG51bGwgJiYgcmVYdS50ZXN0KHR4dCkpIHsKICAgICAgICAgIGVsLnRleHRDb250ZW50ID0gdHh0LnJlcGxhY2UocmVYdSwgZnVuY3Rpb24gKG0sIHByZSwgbnVtLCB1bml0KSB7IHJldHVybiBwcmUgKyBjb2lucy50b0xvY2FsZVN0cmluZygndmktVk4nKSArICcgJyArIHVuaXQ7IH0pOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAoc3RhcnMgIT0gbnVsbCAmJiByZVN0YXIudGVzdCh0eHQpKSB7CiAgICAgICAgICBlbC50ZXh0Q29udGVudCA9IHR4dC5yZXBsYWNlKHJlU3RhciwgZnVuY3Rpb24gKG0sIHByZSwgbnVtLCB1bml0KSB7IHJldHVybiBwcmUgKyBzdGFycy50b0xvY2FsZVN0cmluZygndmktVk4nKSArICcgJyArIHVuaXQ7IH0pOwogICAgICAgIH0KICAgICAgfSk7CiAgICAgIGlmIChzdGFycyAhPSBudWxsKSBfcGF0Y2hCYXJlTnVtYmVyKC9zdGFyfHNhb3zirZB84piFL2ksIHN0YXJzKTsKICAgICAgaWYgKGNvaW5zICE9IG51bGwpIF9wYXRjaEJhcmVOdW1iZXIoL1xieHVcYnxjb2lufPCfqpl88J+SsC9pLCBjb2lucyk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc3RhcnRPbG1TdGF0T2JzZXJ2ZXIoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBoYXMgPSBfb3ZOdW0oX292TWVtby5zdGFycykgIT0gbnVsbCB8fCBfb3ZOdW0oX292TWVtby5jb2lucykgIT0gbnVsbDsKICAgICAgaWYgKCFoYXMgfHwgX3N0YXRXYXRjaGVyT24pIHJldHVybjsKICAgICAgX3N0YXRXYXRjaGVyT24gPSB0cnVlOwogICAgICBfb3ZPYnNlcnZlciA9IG5ldyBNdXRhdGlvbk9ic2VydmVyKGZ1bmN0aW9uICgpIHsgc2V0VGltZW91dChfc2Nhbk9sbVN0YXRzLCA2MDApOyB9KTsKICAgICAgX292T2JzZXJ2ZXIub2JzZXJ2ZShkb2N1bWVudC5ib2R5IHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCwgeyBjaGlsZExpc3Q6IHRydWUsIHN1YnRyZWU6IHRydWUsIGNoYXJhY3RlckRhdGE6IHRydWUgfSk7CiAgICAgIF9zY2FuT2xtU3RhdHMoKTsKICAgICAgc2V0SW50ZXJ2YWwoX3NjYW5PbG1TdGF0cywgMTUwMDApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2FwcGx5T2xtU3RhdE92ZXJyaWRlKGtpbmQsIHZhbCkgewogICAgdHJ5IHsKICAgICAgaWYgKGtpbmQgPT09ICdzdGFycycpIHsgX292TWVtby5zdGFycyA9IHZhbCA9PSBudWxsID8gbnVsbCA6IFN0cmluZyh2YWwpOyB9CiAgICAgIGlmIChraW5kID09PSAnY29pbnMnKSB7IF9vdk1lbW8uY29pbnMgPSB2YWwgPT0gbnVsbCA/IG51bGwgOiBTdHJpbmcodmFsKTsgfQogICAgICBpZiAodmFsID09IG51bGwpIHsgX3NjYW5PbG1TdGF0cygpOyByZXR1cm47IH0KICAgICAgX3N0YXJ0T2xtU3RhdE9ic2VydmVyKCk7CiAgICAgIF9zY2FuT2xtU3RhdHMoKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9zYXZlU3VwcG9ydChraW5kKSB7CiAgICBjb25zdCBpbnAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChraW5kID09PSAnc3RhcnMnID8gJ3RsLXN1cC1zdGFycycgOiAndGwtc3VwLWNvaW5zJyk7CiAgICBjb25zdCB2YWwgPSBpbnAgPyBwYXJzZUludChpbnAudmFsdWUsIDEwKSA6IE5hTjsKICAgIGlmICghaXNGaW5pdGUodmFsKSB8fCB2YWwgPCAwKSB7IGFkZExvZygn4pqg77iPIE5o4bqtcCBz4buRICcgKyAoa2luZCA9PT0gJ3N0YXJzJyA/ICdzYW8nIDogJ3h1JykgKyAnIGjhu6NwIGzhu4cgKOKJpSAwKS4nLCAnd2FybicpOyByZXR1cm47IH0KICAgIHRyeSB7CiAgICAgIGNvbnN0IGIgPSBhd2FpdCBfc3VwcG9ydEJhc2UoKTsKICAgICAgY29uc3QgcGF5bG9hZCA9IE9iamVjdC5hc3NpZ24oe30sIGIsIHsgYWN0aW9uOiAnc2V0JyB9KTsKICAgICAgcGF5bG9hZFtraW5kXSA9IHZhbDsKICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3N1cHBvcnQvc3RhdHMnLCBwYXlsb2FkKTsKICAgICAgaWYgKHIgJiYgci5zdWNjZXNzKSB7CiAgICAgICAgYWRkTG9nKCfinIUgxJDDoyBsxrB1ICcgKyAoa2luZCA9PT0gJ3N0YXJzJyA/ICdTYW8nIDogJ1h1JykgKyAnOiAnICsgdmFsLCAnb2snKTsKICAgICAgICBfYXBwbHlPbG1TdGF0T3ZlcnJpZGUoa2luZCwgdmFsKTsKICAgICAgICBhZGRMb2coJ/CfkYHvuI8gxJDDoyBoaeG7g24gdGjhu4sg4bqjbyAnICsgKGtpbmQgPT09ICdzdGFycycgPyAnU2FvJyA6ICdYdScpICsgJyA9ICcgKyB2YWwgKyAnIHRyw6puIGdpYW8gZGnhu4duIE9MTSAoY2jhu4kgxJHhu5VpIGhp4buDbiB0aOG7iywga2jDtG5nIMSR4buVaSBk4buvIGxp4buHdSB0aOG6rXQpLicsICdpbmZvJyk7CiAgICAgICAgX2xvYWRTdXBwb3J0U3RhdHMoKTsKICAgICAgfQogICAgICBlbHNlIGFkZExvZygn4p2MICcgKyAoKHIgJiYgci5tZXNzYWdlKSB8fCAnTMawdSB0aOG6pXQgYuG6oWknKSwgJ2VycicpOwogICAgfSBjYXRjaCAoZSkgeyBhZGRMb2coJ+KdjCBM4buXaSBt4bqhbmc6ICcgKyAoZSAmJiBlLm1lc3NhZ2UgfHwgJycpLCAnZXJyJyk7IH0KICB9CgogIGZ1bmN0aW9uIF9pc0NsYXNzTGlzdFBhZ2UoKSB7CiAgICB0cnkgewogICAgICByZXR1cm4gU3RyaW5nKGxvY2F0aW9uLmhyZWYgfHwgJycpLmluZGV4T2YoJ2xvcC1ob2MtY3VhLXRvaScpICE9PSAtMTsKICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGZ1bmN0aW9uIF9pc0hvbWV3b3JrTGlzdFBhZ2UoKSB7CiAgICB0cnkgewogICAgICByZXR1cm4gU3RyaW5nKGxvY2F0aW9uLnBhdGhuYW1lIHx8ICcnKSA9PT0gJy9iYWktdGFwLWR1b2MtZ2lhbycgfHwKICAgICAgICAgICAgIFN0cmluZyhsb2NhdGlvbi5ocmVmIHx8ICcnKS5pbmRleE9mKCdiYWktdGFwLWR1b2MtZ2lhbycpICE9PSAtMTsKICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGZ1bmN0aW9uIF9hY2NvdW50UGFnZSgpIHsKICAgIHRyeSB7IHJldHVybiBfaXNDbGFzc0xpc3RQYWdlKCkgfHwgX2lzSG9tZXdvcmtMaXN0UGFnZSgpOyB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBmdW5jdGlvbiBfcmVtb3ZlT2xtTG9nUm93cygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2dib3gnKTsKICAgICAgaWYgKCFib3gpIHJldHVybjsKICAgICAgYm94LnF1ZXJ5U2VsZWN0b3JBbGwoJy50bC1sb2cnKS5mb3JFYWNoKG4gPT4gewogICAgICAgIGlmIChuLmdldEF0dHJpYnV0ZSAmJiBuLmdldEF0dHJpYnV0ZSgnZGF0YS1vbG0tcm93JykgPT09ICcxJykgeyBuLnJlbW92ZSgpOyByZXR1cm47IH0KICAgICAgICBpZiAoL1TDoGkga2hv4bqjbiBPTE0vaS50ZXN0KG4udGV4dENvbnRlbnQgfHwgJycpKSBuLnJlbW92ZSgpOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVPbG1Mb2codSkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvZ2JveCcpOwogICAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgICBib3gucXVlcnlTZWxlY3RvckFsbCgnLnRsLWxvZ1tkYXRhLW9sbS1yb3c9IjEiXScpLmZvckVhY2gobiA9PiBuLnJlbW92ZSgpKTsKICAgICAgaWYgKCF1IHx8IHUgPT09ICdLaG9uZ1hhY0RpbmgnKSByZXR1cm47CiAgICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgZC5jbGFzc05hbWUgPSAndGwtbG9nIG9sbSc7CiAgICAgIGQuc2V0QXR0cmlidXRlKCdkYXRhLW9sbS1yb3cnLCAnMScpOwogICAgICBjb25zdCB0aW1lID0gKG5ldyBEYXRlKS50b0xvY2FsZVRpbWVTdHJpbmcoJ3ZpLVZOJywgeyBob3VyOiAnMi1kaWdpdCcsIG1pbnV0ZTogJzItZGlnaXQnLCBzZWNvbmQ6ICcyLWRpZ2l0JyB9KTsKICAgICAgZC50ZXh0Q29udGVudCA9ICdbJyArIHRpbWUgKyAnXSDwn5GkIFTDoGkga2hv4bqjbiBPTE06ICcgKyBTdHJpbmcodSA9PSBudWxsID8gJycgOiB1KTsKICAgICAgYm94LmFwcGVuZENoaWxkKGQpOwogICAgICBib3guc2Nyb2xsVG9wID0gYm94LnNjcm9sbEhlaWdodDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9yZWZyZXNoT2xtQWNjb3VudChmb3JjZSkgewogICAgdHJ5IHsKICAgICAgX3JlZnJlc2hMaXZlT2xtVXNlcigpLnRoZW4oZnVuY3Rpb24gKCkgeyB0cnkgeyBpZiAoZ2V0T2xtVXNlcm5hbWUoKSAhPT0gX2xhc3RPbG1Vc2VyKSBfcmVmcmVzaE9sbUFjY291bnQodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9IH0pLmNhdGNoKGZ1bmN0aW9uICgpIHt9KTsKICAgICAgbGV0IHUgPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICBpZiAodSA9PT0gJ0tob25nWGFjRGluaCcpIHUgPSAnJzsKICAgICAgaWYgKHUgPT09IF9sYXN0T2xtVXNlciAmJiAhZm9yY2UpIHJldHVybjsKICAgICAgX2xhc3RPbG1Vc2VyID0gdTsKICAgICAgaWYgKHUpIHsgdHJ5IHsgU0VTU0lPTi5tZXRhLnVzZXJuYW1lID0gdTsgfSBjYXRjaCAoXykge30gfQogICAgICBpZiAoX2FjY291bnRQYWdlKCkpIF9lbnN1cmVPbG1Mb2codSk7IGVsc2UgX3JlbW92ZU9sbUxvZ1Jvd3MoKTsKICAgICAgaWYgKHUgJiYgQ1VSUkVOVF9LRVkpIHsKICAgICAgICBnbVBvc3QoJy92ZXJpZnknLCB7IGtleTogQ1VSUkVOVF9LRVksIGh3aWQ6IGdldEhXSUQoKSwgb2xtX3VzZXI6IHUgfSkudGhlbihyID0+IHsKICAgICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IChyICYmIChyLm9sbV91c2VyIHx8IHIub2xtX2FjY291bnQpKSB8fCAnJzsKICAgICAgICAgIGlmIChzZXJ2ZXJPbG0gJiYgdSAmJiBTdHJpbmcoc2VydmVyT2xtKS50b0xvd2VyQ2FzZSgpICE9PSBTdHJpbmcodSkudG9Mb3dlckNhc2UoKSkgaGFuZGxlT2xtTWlzbWF0Y2goc2VydmVyT2xtLCB1KTsKICAgICAgICB9KS5jYXRjaCgoKSA9PiB7fSk7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIC8qID09PT09IEtFWSBVSTogbWVudSBkYW5nIG5oYXAgKyBoaWV1IHVuZyBsb2FkaW5nICh0aGVvIE9sbS1nb2Rtb2RlLmpzKSA9PT09PSAqLwogIGNvbnN0IEtHX0NGRyA9IHsKICAgIHRpdGxlOiAnVEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gR09EIE1PREUgdjMuOCcsCiAgICBicmFuZDogJ09MTSBHT0QgTU9ERScsCiAgICBidXlVcmw6ICdodHRwczovL3QubWUvbHVvbmd0dXllbjIwJwogIH07CiAgY29uc3QgS0dfRk9PVCA9ICfwn5SSIEtleSDEkcaw4bujYyBraeG7g20gdHJhIMSR4buLbmgga+G7syDCtyBC4bqjb1xubeG6rXQgdGhlbyBIV0lEJzsKICBjb25zdCBLR19QTEFDRUhPTERFUiA9ICdOaOG6rXAga2V5IGLhuqNuIHF1eeG7gW4uLic7CiAgY29uc3QgS0dfQ1NTID0gIiAgOmhvc3R7YWxsOmluaXRpYWx9XG4gICp7Ym94LXNpemluZzpib3JkZXItYm94O21hcmdpbjowO3BhZGRpbmc6MDstd2Via2l0LXRhcC1oaWdobGlnaHQtY29sb3I6dHJhbnNwYXJlbnR9XG4gIC5yb290ey0tbzonT3JiaXRyb24nLHN5c3RlbS11aSxzYW5zLXNlcmlmOy0tbTonU2hhcmUgVGVjaCBNb25vJyx1aS1tb25vc3BhY2UsbW9ub3NwYWNlO3Bvc2l0aW9uOmZpeGVkO2xlZnQ6MDt0b3A6MDt3aWR0aDoxMDB2dztoZWlnaHQ6MTAwdmg7ei1pbmRleDoyMTQ3NDgzNjQ3O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtvdmVyZmxvdzpoaWRkZW47Zm9udC1mYW1pbHk6dmFyKC0tbSk7LXdlYmtpdC11c2VyLXNlbGVjdDpub25lO3VzZXItc2VsZWN0Om5vbmV9XG4gIC5yb290Lm9mZnthbmltYXRpb246ZmFkZU91dCAuNDVzIGVhc2UgZm9yd2FyZHN9XG4gIC5iZ3twb3NpdGlvbjphYnNvbHV0ZTtpbnNldDowO3RvdWNoLWFjdGlvbjpub25lO2JhY2tncm91bmQ6cmFkaWFsLWdyYWRpZW50KGNpcmNsZSBhdCA1MCUgMzAlLHJnYmEoMjU1LDI1NSwyNTUsLjcyKSxyZ2JhKDIyNCwyMzMsMjQ1LC43NCkpO2JhY2tkcm9wLWZpbHRlcjpibHVyKDE0cHgpOy13ZWJraXQtYmFja2Ryb3AtZmlsdGVyOmJsdXIoMTRweCk7YW5pbWF0aW9uOmZhZGUgLjVzIGJvdGh9XG4gIGNhbnZhc3twb3NpdGlvbjphYnNvbHV0ZTtpbnNldDowO3dpZHRoOjEwMCU7aGVpZ2h0OjEwMCU7cG9pbnRlci1ldmVudHM6bm9uZX1cblxuICAvKiBtw6BuIGjDrG5oIGNo4bqhbSDEkeG7gyBi4bqtdCDDom0gdGhhbmggKi9cbiAgLmdhdGV7cG9zaXRpb246YWJzb2x1dGU7bGVmdDowO3RvcDowO3dpZHRoOjEwMCU7aGVpZ2h0OjEwMCU7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtnYXA6MzBweDtib3JkZXI6MDtiYWNrZ3JvdW5kOm5vbmU7Y3Vyc29yOnBvaW50ZXJ9XG4gIC5jb3Jle3Bvc2l0aW9uOnJlbGF0aXZlO3dpZHRoOjEwOHB4O2hlaWdodDoxMDhweDtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyO2JvcmRlci1yYWRpdXM6NTAlO2JhY2tncm91bmQ6I2ZmZjtmb250LXNpemU6NDhweDtib3gtc2hhZG93OjAgMTBweCAzNnB4IHJnYmEoMTEwLDEwMCwyMzAsLjQpfVxuICAuY29yZTo6YmVmb3JlLC5jb3JlOjphZnRlcntjb250ZW50OicnO3Bvc2l0aW9uOmFic29sdXRlO2luc2V0OjA7Ym9yZGVyLXJhZGl1czo1MCU7Ym9yZGVyOjJweCBzb2xpZCAjN2I2YmYwO2FuaW1hdGlvbjpyYWRhciAxLjhzIGVhc2Utb3V0IGluZmluaXRlfVxuICAuY29yZTo6YWZ0ZXJ7YW5pbWF0aW9uLWRlbGF5Oi45c31cbiAgLmdhdGUgcHtmb250OjcwMCAxM3B4IHZhcigtLW8pO2xldHRlci1zcGFjaW5nOjJweDtjb2xvcjojNWY1NWQ2O2FuaW1hdGlvbjpibGluayAxLjVzIGVhc2UtaW4tb3V0IGluZmluaXRlfVxuXG4gIC8qIG3DoG4gaMOsbmggYm9vdCAqL1xuICAuYm9vdHtwb3NpdGlvbjphYnNvbHV0ZTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6MTNweDthbmltYXRpb246cG9wIC40NXMgY3ViaWMtYmV6aWVyKC4yLDEuNCwuNCwxKSBib3RofVxuICAuYm9vdC5vdXR7YW5pbWF0aW9uOmJvb3RPdXQgLjI4cyBlYXNlLWluIGZvcndhcmRzfVxuICAucmVhY3Rvcntwb3NpdGlvbjpyZWxhdGl2ZTt3aWR0aDoxMzZweDtoZWlnaHQ6MTM2cHg7ZGlzcGxheTpncmlkO3BsYWNlLWl0ZW1zOmNlbnRlcjtmb250LXNpemU6NDhweH1cbiAgLnJlYWN0b3IgaXtwb3NpdGlvbjphYnNvbHV0ZTtib3JkZXItcmFkaXVzOjUwJTtib3JkZXI6M3B4IHNvbGlkIHRyYW5zcGFyZW50fVxuICAucmVhY3RvciBpOm50aC1vZi10eXBlKDEpe2luc2V0OjA7Ym9yZGVyLXRvcC1jb2xvcjojN2I2YmYwO2JvcmRlci1ib3R0b20tY29sb3I6IzdiNmJmMDthbmltYXRpb246c3BpbiAxLjNzIGxpbmVhciBpbmZpbml0ZX1cbiAgLnJlYWN0b3IgaTpudGgtb2YtdHlwZSgyKXtpbnNldDoxM3B4O2JvcmRlci1sZWZ0LWNvbG9yOiM0ZmMzZjc7Ym9yZGVyLXJpZ2h0LWNvbG9yOiM0ZjgzZTg7YW5pbWF0aW9uOnNwaW4gLjlzIGxpbmVhciBpbmZpbml0ZSByZXZlcnNlfVxuICAucmVhY3RvciBpOm50aC1vZi10eXBlKDMpe2luc2V0OjI2cHg7Ym9yZGVyOjJweCBkYXNoZWQgcmdiYSgxMjMsMTA3LDI0MCwuNTUpO2FuaW1hdGlvbjpzcGluIDVzIGxpbmVhciBpbmZpbml0ZX1cbiAgLnJlYWN0b3IgYntmb250LXdlaWdodDo0MDA7YW5pbWF0aW9uOmZsb2F0IDEuNnMgZWFzZS1pbi1vdXQgaW5maW5pdGV9XG4gIC5wY3R7Zm9udDo4MDAgMzBweCB2YXIoLS1vKTtjb2xvcjojNWY2M2Q4O3RleHQtc2hhZG93OjAgMCAxOHB4IHJnYmEoMTIzLDEwNywyNDAsLjU1KX1cbiAgLmJhcnt3aWR0aDoyMzBweDtoZWlnaHQ6NnB4O2JvcmRlci1yYWRpdXM6OXB4O292ZXJmbG93OmhpZGRlbjtiYWNrZ3JvdW5kOnJnYmEoMTIzLDEwNywyNDAsLjE4KX1cbiAgLmJhciBzcGFue2Rpc3BsYXk6YmxvY2s7d2lkdGg6MDtoZWlnaHQ6MTAwJTtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZywjN2I2YmYwLCM0ZmMzZjcpO2JveC1zaGFkb3c6MCAwIDEwcHggIzdiNmJmMH1cbiAgLmxvZ3ttaW4taGVpZ2h0OjE2cHg7Zm9udC1zaXplOjEycHg7bGV0dGVyLXNwYWNpbmc6LjVweDtjb2xvcjojNTY1NThlfVxuXG4gIC8qIGtodW5nIG1lbnUgKHRoaeG6v3Qga+G6vyDhu58gYuG7gSBuZ2FuZyAzNzJweCBy4buTaSBjbyBnacOjbiB0aGVvIG3DoG4gaMOsbmgpICovXG4gIC53cmFwey0tczoxO3Bvc2l0aW9uOmFic29sdXRlO3dpZHRoOjM3MnB4O3Zpc2liaWxpdHk6aGlkZGVuO3RyYW5zZm9ybTpzY2FsZSh2YXIoLS1zKSl9XG4gIC53cmFwLm9ue3Zpc2liaWxpdHk6dmlzaWJsZTthbmltYXRpb246cG93ZXJPbiAuOHMgY3ViaWMtYmV6aWVyKC4yLC44LC4yLDEpIGJvdGh9XG4gIC53cmFwLm9mZnt2aXNpYmlsaXR5OnZpc2libGU7YW5pbWF0aW9uOnBvd2VyT2ZmIC41NXMgY3ViaWMtYmV6aWVyKC42LDAsLjgsLjQpIGZvcndhcmRzfVxuICAuZ2xvd3twb3NpdGlvbjphYnNvbHV0ZTtpbnNldDowO2JvcmRlci1yYWRpdXM6MTVweDtib3gtc2hhZG93OjAgMCAzNHB4IDVweCByZ2JhKDEyMywxMDcsMjQwLC41KTthbmltYXRpb246YnJlYXRoZSAzcyBlYXNlLWluLW91dCBpbmZpbml0ZX1cbiAgLnJpbmd7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6LTJweDtib3JkZXItcmFkaXVzOjE3cHg7b3ZlcmZsb3c6aGlkZGVufVxuICAucmluZzo6YmVmb3Jle2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7bGVmdDo1MCU7dG9wOjUwJTt3aWR0aDo1MjBweDtoZWlnaHQ6NTIwcHg7bWFyZ2luOi0yNjBweDtiYWNrZ3JvdW5kOmNvbmljLWdyYWRpZW50KHRyYW5zcGFyZW50IDAgMjAlLCM0ZmQ4ZmYgMjclLHRyYW5zcGFyZW50IDM0JSA2OCUsIzdiNmJmMCA3NyUsdHJhbnNwYXJlbnQgODQlKTthbmltYXRpb246c3BpbiA0cyBsaW5lYXIgaW5maW5pdGV9XG4gIC5jYXJke3Bvc2l0aW9uOnJlbGF0aXZlO292ZXJmbG93OmhpZGRlbjtib3JkZXItcmFkaXVzOjE1cHg7Ym9yZGVyOjFweCBzb2xpZCAjYzFiZGUwO2JhY2tncm91bmQ6I2ZlZmVmZTtib3gtc2hhZG93OjAgMTRweCA2MHB4IHJnYmEoMjIsMjAsNDgsLjU1KSwwIDAgMTZweCByZ2JhKDIyLDIwLDQ4LC4yKTt0cmFuc2l0aW9uOmJvcmRlci1jb2xvciAuMnN9XG4gIC5jYXJkOjphZnRlcntjb250ZW50OicnO3Bvc2l0aW9uOmFic29sdXRlO3RvcDowO2JvdHRvbTowO2xlZnQ6LTYwJTt3aWR0aDo0NSU7dHJhbnNmb3JtOnNrZXdYKC0xOGRlZyk7cG9pbnRlci1ldmVudHM6bm9uZTtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx0cmFuc3BhcmVudCxyZ2JhKDE1MCwxNDAsMjU1LC4zMiksdHJhbnNwYXJlbnQpfVxuICAud3JhcC5vbiAuY2FyZDo6YWZ0ZXJ7YW5pbWF0aW9uOnN3ZWVwIC45cyBlYXNlIC42NXMgMX1cbiAgLmNhcmQuc2hha2V7YW5pbWF0aW9uOnNoYWtlIC40NXMgZWFzZX1cbiAgLmNhcmQuYmFke2JvcmRlci1jb2xvcjojZmY1ZDdhfVxuICAuZmxhc2h7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDt6LWluZGV4OjM7b3BhY2l0eTowO3BvaW50ZXItZXZlbnRzOm5vbmU7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTE1ZGVnLCM3YjZiZjAsIzRmYzNmNyl9XG4gIC53cmFwLm9uIC5mbGFzaHthbmltYXRpb246Zmxhc2ggLjhzIGVhc2UgYm90aH1cbiAgLndyYXAub2ZmIC5mbGFzaHthbmltYXRpb246ZmFkZSAuNHMgZWFzZSBmb3J3YXJkcztvcGFjaXR5OjF9XG5cbiAgLmhlYWR7cG9zaXRpb246cmVsYXRpdmU7aGVpZ2h0OjQzcHg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtnYXA6OHB4O3BhZGRpbmc6MCAxOXB4O292ZXJmbG93OmhpZGRlbjtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZywjZjJmMWZmLCNlYmYxZmYpO2JvcmRlci1ib3R0b206MXB4IHNvbGlkICNkNWQ3ZjB9XG4gIC5oZWFkOjpiZWZvcmV7Y29udGVudDonJztwb3NpdGlvbjphYnNvbHV0ZTtib3R0b206MDtsZWZ0Oi00MCU7d2lkdGg6NDAlO2hlaWdodDoycHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoOTBkZWcsdHJhbnNwYXJlbnQsIzdiNmJmMCwjNGZjM2Y3LHRyYW5zcGFyZW50KTthbmltYXRpb246c2NhbiAyLjhzIGxpbmVhciBpbmZpbml0ZX1cbiAgLm5hbWV7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4O21pbi13aWR0aDowO2ZvbnQ6NzAwIDExcHggdmFyKC0tbyk7d2hpdGUtc3BhY2U6bm93cmFwfVxuICAubmFtZSBlbXtmb250LXN0eWxlOm5vcm1hbDthbmltYXRpb246cm9ja2V0IDJzIGVhc2UtaW4tb3V0IGluZmluaXRlfVxuICAudHRse21pbi13aWR0aDowO292ZXJmbG93OmhpZGRlbjtsaW5lLWhlaWdodDoyO2NvbG9yOnRyYW5zcGFyZW50O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLCM3YTZhZTgsIzRmODRkYywjN2E2YWU4KSAwIDAvMjAwJSAxMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7YmFja2dyb3VuZC1jbGlwOnRleHQ7YW5pbWF0aW9uOmZsb3cgNHMgbGluZWFyIGluZmluaXRlfVxuICAuc2Vje2ZsZXg6bm9uZTtmb250LXNpemU6OC41cHg7bGV0dGVyLXNwYWNpbmc6MS42cHg7Y29sb3I6IzU2NTU4ZTthbmltYXRpb246YmxpbmsgMi40cyBlYXNlLWluLW91dCBpbmZpbml0ZX1cblxuICAubWFpbntkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjE0OXB4IDFmcjttaW4taGVpZ2h0OjI4MXB4fVxuICAubGVmdHtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2FsaWduLWl0ZW1zOmNlbnRlcjt0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nLXRvcDo2NHB4O2JhY2tncm91bmQ6I2Y3ZjZmYztib3JkZXItcmlnaHQ6MXB4IHNvbGlkICNkY2RhZjJ9XG4gIC5jYXBib3h7cG9zaXRpb246cmVsYXRpdmU7d2lkdGg6NjRweDtoZWlnaHQ6NjRweDtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyfVxuICAuY2FwYm94OjpiZWZvcmV7Y29udGVudDonJztwb3NpdGlvbjphYnNvbHV0ZTtpbnNldDotMTJweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnJhZGlhbC1ncmFkaWVudChjaXJjbGUscmdiYSgxMjMsMTA3LDI0MCwuMTgpLHRyYW5zcGFyZW50IDY4JSk7YW5pbWF0aW9uOnB1bHNlIDIuNHMgZWFzZS1pbi1vdXQgaW5maW5pdGV9XG4gIC5jYXBib3ggaXtwb3NpdGlvbjphYnNvbHV0ZTtpbnNldDozcHg7Ym9yZGVyLXJhZGl1czo1MCU7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDEyMywxMDcsMjQwLC4xNik7YW5pbWF0aW9uOnNwaW4gNXMgbGluZWFyIGluZmluaXRlfVxuICAuY2FwYm94IGk6OmFmdGVye2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7dG9wOi0zcHg7bGVmdDo1MCU7d2lkdGg6NXB4O2hlaWdodDo1cHg7Ym9yZGVyLXJhZGl1czo1MCU7YmFja2dyb3VuZDojN2I2YmYwO2JveC1zaGFkb3c6MCAwIDhweCAycHggcmdiYSgxMjMsMTA3LDI0MCwuNyl9XG4gIC5jYXB7cG9zaXRpb246cmVsYXRpdmU7Zm9udC1zaXplOjQ0cHg7bGluZS1oZWlnaHQ6MTthbmltYXRpb246ZmxvYXQgM3MgZWFzZS1pbi1vdXQgaW5maW5pdGV9XG4gIC5icmFuZHttYXJnaW4tdG9wOjFweDtmb250OjcwMCAxMC41cHgvMTRweCB2YXIoLS1vKTtsZXR0ZXItc3BhY2luZzoxcHg7Y29sb3I6IzdkNzJkMn1cbiAgLmRlc2N7bWFyZ2luLXRvcDo5cHg7Zm9udC1zaXplOjlweDtsaW5lLWhlaWdodDoxNC41cHg7bGV0dGVyLXNwYWNpbmc6LjM1cHg7Y29sb3I6IzUxNTM2Y31cbiAgLmh3aWR7bWFyZ2luLXRvcDoxMHB4O2JvcmRlcjowO2JhY2tncm91bmQ6bm9uZTtjdXJzb3I6cG9pbnRlcjtmb250OjguNXB4LzEzcHggdmFyKC0tbSk7bGV0dGVyLXNwYWNpbmc6LjI1cHg7Y29sb3I6IzcxNmU5ZH1cblxuICAucmlnaHR7cGFkZGluZzoyMXB4IDE4cHggMTZweH1cbiAgLmh7Zm9udDo3MDAgMTFweC8xNS42cHggdmFyKC0tbyk7Y29sb3I6IzdjNzBkNH1cbiAgaW5wdXR7ZGlzcGxheTpibG9jazt3aWR0aDoxMDAlO2hlaWdodDo0NHB4O21hcmdpbi10b3A6MTBweDtwYWRkaW5nOjAgNnB4IDAgMTRweDtib3JkZXI6MXB4IHNvbGlkICM3ZDc2YmE7Ym9yZGVyLXJhZGl1czoxMHB4O291dGxpbmU6bm9uZTtiYWNrZ3JvdW5kOiNmZmY7Y29sb3I6IzM2MzQ1Yztmb250OjEyLjVweCB2YXIoLS1tKTtsZXR0ZXItc3BhY2luZzouNnB4O2JveC1zaGFkb3c6MCAwIDAgM3B4ICNlYWU4ZmQ7dHJhbnNpdGlvbjpib3gtc2hhZG93IC4yNXMsYm9yZGVyLWNvbG9yIC4yNXM7LXdlYmtpdC11c2VyLXNlbGVjdDp0ZXh0O3VzZXItc2VsZWN0OnRleHR9XG4gIGlucHV0OjpwbGFjZWhvbGRlcntjb2xvcjojOWVhMmFiO29wYWNpdHk6MX1cbiAgaW5wdXQ6Zm9jdXN7Ym9yZGVyLWNvbG9yOiM3YjZiZjA7Ym94LXNoYWRvdzowIDAgMCAzcHggcmdiYSgxMjMsMTA3LDI0MCwuMjgpLDAgMCAxOHB4IHJnYmEoMTIzLDEwNywyNDAsLjQ1KX1cbiAgLmNhcmQuYmFkIGlucHV0e2JvcmRlci1jb2xvcjojZmY1ZDdhO2JveC1zaGFkb3c6MCAwIDAgM3B4IHJnYmEoMjU1LDkzLDEyMiwuMjQpfVxuICAuYnRue3Bvc2l0aW9uOnJlbGF0aXZlO2Rpc3BsYXk6YmxvY2s7d2lkdGg6MTAwJTttYXJnaW4tdG9wOjEwcHg7b3ZlcmZsb3c6aGlkZGVuO2JvcmRlci1yYWRpdXM6MTBweDtjdXJzb3I6cG9pbnRlcjtmb250OjcwMCAxMS41cHgvMThweCB2YXIoLS1vKTtsZXR0ZXItc3BhY2luZzouM3B4O3RyYW5zaXRpb246dHJhbnNmb3JtIC4xMnN9XG4gIC5idG46YWN0aXZle3RyYW5zZm9ybTpzY2FsZSguOTYpfVxuICAuYnRuOmZvY3VzLXZpc2libGUsLmh3aWQ6Zm9jdXMtdmlzaWJsZXtvdXRsaW5lOjJweCBzb2xpZCAjNGY4M2U4O291dGxpbmUtb2Zmc2V0OjJweH1cbiAgLmdve2hlaWdodDo0MHB4O2JvcmRlcjowO2NvbG9yOiMzOTM1ODk7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTE1ZGVnLCM3YjZiZjAsIzRmODNlOCk7Ym94LXNoYWRvdzowIDZweCAxNnB4IHJnYmEoMTA1LDExMCwyMzUsLjMyKX1cbiAgLmdvOjphZnRlcntjb250ZW50OicnO3Bvc2l0aW9uOmFic29sdXRlO3RvcDowO2JvdHRvbTowO2xlZnQ6LTUwJTt3aWR0aDozNCU7dHJhbnNmb3JtOnNrZXdYKC0yMGRlZyk7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoOTBkZWcsdHJhbnNwYXJlbnQscmdiYSgyNTUsMjU1LDI1NSwuNTUpLHRyYW5zcGFyZW50KTthbmltYXRpb246c2hpbmUgMi42cyBlYXNlLWluLW91dCBpbmZpbml0ZX1cbiAgLmdvLmJ1c3k6OmJlZm9yZXtjb250ZW50OicnO2Rpc3BsYXk6aW5saW5lLWJsb2NrO3dpZHRoOjEycHg7aGVpZ2h0OjEycHg7bWFyZ2luLXJpZ2h0OjhweDt2ZXJ0aWNhbC1hbGlnbjotMnB4O2JvcmRlci1yYWRpdXM6NTAlO2JvcmRlcjoycHggc29saWQgcmdiYSgyNTUsMjU1LDI1NSwuNSk7Ym9yZGVyLXRvcC1jb2xvcjojZmZmO2FuaW1hdGlvbjpzcGluIC43cyBsaW5lYXIgaW5maW5pdGV9XG4gIC5nby5kb25le2NvbG9yOiMwNjNiMzI7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTE1ZGVnLCMzNGQzOTksIzIyYjhjZil9XG4gIC5idXl7aGVpZ2h0OjU5cHg7Ym9yZGVyOjFweCBzb2xpZCAjYzdjMWVmO2NvbG9yOiM2ZTYyYzQ7YmFja2dyb3VuZDojZjRmMmZkfVxuICAucmlwcGxle3Bvc2l0aW9uOmFic29sdXRlO3dpZHRoOjE2cHg7aGVpZ2h0OjE2cHg7bWFyZ2luOi04cHg7Ym9yZGVyLXJhZGl1czo1MCU7cG9pbnRlci1ldmVudHM6bm9uZTtiYWNrZ3JvdW5kOnJnYmEoMTIzLDEwNywyNDAsLjQpO2FuaW1hdGlvbjpyaXBwbGUgLjZzIGVhc2Utb3V0IGZvcndhcmRzfVxuICAuZ28gLnJpcHBsZXtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsLjY1KX1cbiAgLmZvb3R7bWFyZ2luLXRvcDo5cHg7bWluLWhlaWdodDoyOHB4O3doaXRlLXNwYWNlOnByZS1saW5lO3RleHQtYWxpZ246Y2VudGVyO2ZvbnQtc2l6ZTo4LjVweDtsaW5lLWhlaWdodDoxNHB4O2xldHRlci1zcGFjaW5nOi4yNXB4O2NvbG9yOiM1YzVhOGJ9XG4gIC5mb290LmVycntjb2xvcjojZTAzMjVhfVxuICAuZm9vdC5nb29ke2NvbG9yOiMwYjhhNjZ9XG4gIC53cmFwLm9uIC5pbnthbmltYXRpb246aXRlbUluIC40NXMgY3ViaWMtYmV6aWVyKC4yLC44LC4yLDEpIGNhbGMoLjQ1cyArIHZhcigtLWQpICogODBtcykgYmFja3dhcmRzfVxuXG4gIC5iaXR7cG9zaXRpb246YWJzb2x1dGU7bGVmdDo1MCU7dG9wOjUwJTt6LWluZGV4OjQ7d2lkdGg6N3B4O2hlaWdodDoxMXB4O2JvcmRlci1yYWRpdXM6MnB4O3BvaW50ZXItZXZlbnRzOm5vbmU7dGV4dC1kZWNvcmF0aW9uOm5vbmU7YW5pbWF0aW9uOmJpdCAxcyBjdWJpYy1iZXppZXIoLjEsLjgsLjMsMSkgZm9yd2FyZHMsYml0RmFkZSAxcyBlYXNlLWluIGZvcndhcmRzfVxuXG5cbiAgLyogbG9hZGluZyBuw6JuZyBj4bqlcCAqL1xuICAucmVhY3RvcntmaWx0ZXI6ZHJvcC1zaGFkb3coMCAwIDE4cHggcmdiYSgxMjMsMTA3LDI0MCwuNDUpKX1cbiAgLnJlYWN0b3IgYnthbmltYXRpb246cm9ja2V0Qm9iIDEuNHMgZWFzZS1pbi1vdXQgaW5maW5pdGV9XG4gIC5iYXJ7cG9zaXRpb246cmVsYXRpdmV9XG4gIC5iYXIgc3Bhbntwb3NpdGlvbjpyZWxhdGl2ZTt6LWluZGV4OjF9XG4gIC5iYXI6OmFmdGVye2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7dG9wOjA7Ym90dG9tOjA7d2lkdGg6MzglO2xlZnQ6LTQ1JTtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx0cmFuc3BhcmVudCxyZ2JhKDI1NSwyNTUsMjU1LC44NSksdHJhbnNwYXJlbnQpO2FuaW1hdGlvbjpiYXJTd2VlcCAxLjFzIGxpbmVhciBpbmZpbml0ZX1cbiAgLnBjdHthbmltYXRpb246dGlja0dsb3cgMS40cyBlYXNlLWluLW91dCBpbmZpbml0ZX1cbiAgLmxvZ3t0ZXh0LXNoYWRvdzowIDAgMTBweCByZ2JhKDEyMywxMDcsMjQwLC4zNSl9XG4gIEBrZXlmcmFtZXMgcm9ja2V0Qm9iezUwJXt0cmFuc2Zvcm06dHJhbnNsYXRlWSgtNXB4KSByb3RhdGUoLThkZWcpfX1cbiAgQGtleWZyYW1lcyB0aWNrR2xvd3s1MCV7dGV4dC1zaGFkb3c6MCAwIDI0cHggcmdiYSgxMjMsMTA3LDI0MCwuODUpfX1cbiAgQGtleWZyYW1lcyBiYXJTd2VlcHt0b3tsZWZ0OjExMiV9fVxuXG4gIEBrZXlmcmFtZXMgZmFkZXtmcm9te29wYWNpdHk6MH19XG4gIEBrZXlmcmFtZXMgZmFkZU91dHt0b3tvcGFjaXR5OjB9fVxuICBAa2V5ZnJhbWVzIHNwaW57dG97dHJhbnNmb3JtOnJvdGF0ZSgzNjBkZWcpfX1cbiAgQGtleWZyYW1lcyBmbG9hdHs1MCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTVweCl9fVxuICBAa2V5ZnJhbWVzIHB1bHNlezUwJXt0cmFuc2Zvcm06c2NhbGUoMS4yNSk7b3BhY2l0eTouNTV9fVxuICBAa2V5ZnJhbWVzIGJyZWF0aGV7NTAle29wYWNpdHk6LjN9fVxuICBAa2V5ZnJhbWVzIGJsaW5rezUwJXtvcGFjaXR5Oi40fX1cbiAgQGtleWZyYW1lcyByYWRhcntmcm9te3RyYW5zZm9ybTpzY2FsZSgxKTtvcGFjaXR5Oi44fXRve3RyYW5zZm9ybTpzY2FsZSgxLjkpO29wYWNpdHk6MH19XG4gIEBrZXlmcmFtZXMgcG9we2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTpzY2FsZSguNil9fVxuICBAa2V5ZnJhbWVzIGJvb3RPdXR7dG97b3BhY2l0eTowO3RyYW5zZm9ybTpzY2FsZSgxLjYsLjAyKX19XG4gIEBrZXlmcmFtZXMgcG93ZXJPbntcbiAgICAwJXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKHZhcigtLXMpKSBzY2FsZSguMDUsLjAwNyl9XG4gICAgMTAle29wYWNpdHk6MX1cbiAgICAzNiV7dHJhbnNmb3JtOnNjYWxlKHZhcigtLXMpKSBzY2FsZSgxLjA0LC4wMDkpfVxuICAgIDczJXt0cmFuc2Zvcm06c2NhbGUodmFyKC0tcykpIHNjYWxlKC45ODUsMS4wMzUpfVxuICAgIDEwMCV7dHJhbnNmb3JtOnNjYWxlKHZhcigtLXMpKX19XG4gIEBrZXlmcmFtZXMgcG93ZXJPZmZ7XG4gICAgMCV7b3BhY2l0eToxO3RyYW5zZm9ybTpzY2FsZSh2YXIoLS1zKSl9XG4gICAgNTUle29wYWNpdHk6MTt0cmFuc2Zvcm06c2NhbGUodmFyKC0tcykpIHNjYWxlKDEuMDUsLjAwOSl9XG4gICAgMTAwJXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKHZhcigtLXMpKSBzY2FsZSgwLC4wMDYpfX1cbiAgQGtleWZyYW1lcyBmbGFzaHswJSw0MCV7b3BhY2l0eToxfTEwMCV7b3BhY2l0eTowfX1cbiAgQGtleWZyYW1lcyBzd2VlcHt0b3tsZWZ0OjEzMCV9fVxuICBAa2V5ZnJhbWVzIHNjYW57dG97bGVmdDoxMDAlfX1cbiAgQGtleWZyYW1lcyBzaGluZXswJSwzNSV7bGVmdDotNTAlfTc1JSwxMDAle2xlZnQ6MTMwJX19XG4gIEBrZXlmcmFtZXMgc2hha2V7MjAlLDYwJXt0cmFuc2Zvcm06dHJhbnNsYXRlWCgtOXB4KX00MCUsODAle3RyYW5zZm9ybTp0cmFuc2xhdGVYKDlweCl9fVxuICBAa2V5ZnJhbWVzIGl0ZW1Jbntmcm9te29wYWNpdHk6MDt0cmFuc2Zvcm06dHJhbnNsYXRlWSgxMXB4KSBzY2FsZSguOTMpO2ZpbHRlcjpibHVyKDRweCl9fVxuICBAa2V5ZnJhbWVzIHJpcHBsZXt0b3t0cmFuc2Zvcm06c2NhbGUoMTgpO29wYWNpdHk6MH19XG4gIEBrZXlmcmFtZXMgZmxvd3t0b3tiYWNrZ3JvdW5kLXBvc2l0aW9uOi0yMDAlIDB9fVxuICBAa2V5ZnJhbWVzIHJvY2tldHs1MCV7dHJhbnNmb3JtOnRyYW5zbGF0ZSgycHgsLTJweCl9fVxuICBAa2V5ZnJhbWVzIGJpdHt0b3t0cmFuc2Zvcm06dHJhbnNsYXRlKHZhcigtLXgpLHZhcigtLXkpKSByb3RhdGUodmFyKC0tcikpfX1cbiAgQGtleWZyYW1lcyBiaXRGYWRle3Rve29wYWNpdHk6MH19XG4gIEBtZWRpYSAocHJlZmVycy1yZWR1Y2VkLW1vdGlvbjpyZWR1Y2Upe1xuICAgIGNhbnZhc3tkaXNwbGF5Om5vbmV9XG4gICAgLnJpbmc6OmJlZm9yZSwuaGVhZDo6YmVmb3JlLC5nbzo6YWZ0ZXIsLmNhcCwuY2FwYm94OjpiZWZvcmUsLmNhcGJveCBpLC50dGwsLnNlYywubmFtZSBlbXthbmltYXRpb246bm9uZX19IjsKICBjb25zdCBLR19IVE1MID0gIiAgPGRpdiBjbGFzcz1cInJvb3RcIj5cbiAgICA8ZGl2IGNsYXNzPVwiYmdcIj48L2Rpdj5cbiAgICA8Y2FudmFzPjwvY2FudmFzPlxuICAgIDxkaXYgY2xhc3M9XCJ3cmFwXCI+XG4gICAgICA8ZGl2IGNsYXNzPVwiZ2xvd1wiPjwvZGl2PlxuICAgICAgPGRpdiBjbGFzcz1cInJpbmdcIj48L2Rpdj5cbiAgICAgIDxkaXYgY2xhc3M9XCJjYXJkXCI+XG4gICAgICAgIDxkaXYgY2xhc3M9XCJoZWFkXCI+XG4gICAgICAgICAgPGRpdiBjbGFzcz1cIm5hbWVcIj48ZW0+8J+agDwvZW0+PHNwYW4gY2xhc3M9XCJ0dGxcIj48L3NwYW4+PC9kaXY+XG4gICAgICAgICAgPHNwYW4gY2xhc3M9XCJzZWNcIj5NQVggU0VDVVJFPC9zcGFuPlxuICAgICAgICA8L2Rpdj5cbiAgICAgICAgPGRpdiBjbGFzcz1cIm1haW5cIj5cbiAgICAgICAgICA8ZGl2IGNsYXNzPVwibGVmdFwiPlxuICAgICAgICAgICAgPGRpdiBjbGFzcz1cImNhcGJveCBpblwiIGRhdGEtZD1cIjBcIj48aT48L2k+PHNwYW4gY2xhc3M9XCJjYXBcIj7wn46TPC9zcGFuPjwvZGl2PlxuICAgICAgICAgICAgPGRpdiBjbGFzcz1cImJyYW5kIGluXCIgZGF0YS1kPVwiMVwiPjwvZGl2PlxuICAgICAgICAgICAgPGRpdiBjbGFzcz1cImRlc2MgaW5cIiBkYXRhLWQ9XCIyXCI+SOG7hyB0aOG7kW5nIGvDrWNoIGhv4bqhdDxicj5i4bqjbiBxdXnhu4FuIHRoZW8gSFdJRDwvZGl2PlxuICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz1cImh3aWQgaW5cIiBkYXRhLWQ9XCIzXCIgdHlwZT1cImJ1dHRvblwiPjwvYnV0dG9uPlxuICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgIDxkaXYgY2xhc3M9XCJyaWdodFwiPlxuICAgICAgICAgICAgPGRpdiBjbGFzcz1cImggaW5cIiBkYXRhLWQ9XCIxXCI+8J+UkCBOSOG6rFAgTElDRU5TRSBLRVkgxJDhu4I8YnI+S8ONQ0ggSE/huqBUPC9kaXY+XG4gICAgICAgICAgICA8ZGl2IGNsYXNzPVwiaW5cIiBkYXRhLWQ9XCIyXCI+PGlucHV0IHR5cGU9XCJ0ZXh0XCIgYXJpYS1sYWJlbD1cIkxpY2Vuc2Uga2V5XCIgYXV0b2NvbXBsZXRlPVwib2ZmXCIgYXV0b2NhcGl0YWxpemU9XCJvZmZcIiBhdXRvY29ycmVjdD1cIm9mZlwiIHNwZWxsY2hlY2s9XCJmYWxzZVwiIGVudGVya2V5aGludD1cImdvXCI+PC9kaXY+XG4gICAgICAgICAgICA8YnV0dG9uIGNsYXNzPVwiYnRuIGdvIGluXCIgZGF0YS1kPVwiM1wiIHR5cGU9XCJidXR0b25cIj7wn5SSIEvDjUNIIEhP4bqgVCBOR0FZPC9idXR0b24+XG4gICAgICAgICAgICA8YnV0dG9uIGNsYXNzPVwiYnRuIGJ1eSBpblwiIGRhdGEtZD1cIjRcIiB0eXBlPVwiYnV0dG9uXCI+8J+SjiBNVUEgS0VZIChMScOKTiBI4buGPGJyPkFETUlOKTwvYnV0dG9uPlxuICAgICAgICAgICAgPGRpdiBjbGFzcz1cImZvb3QgaW5cIiBkYXRhLWQ9XCI1XCI+PC9kaXY+XG4gICAgICAgICAgPC9kaXY+XG4gICAgICAgIDwvZGl2PlxuICAgICAgICA8ZGl2IGNsYXNzPVwiZmxhc2hcIj48L2Rpdj5cbiAgICAgIDwvZGl2PlxuICAgIDwvZGl2PiI7CiAgY29uc3QgX2tnU2Z4ID0gKCgpID0+IHsKICAgIGxldCBjdHgsIG91dDsKICAgIGNvbnN0IHJlYWR5ID0gKCkgPT4gY3R4ICYmIGN0eC5zdGF0ZSA9PT0gJ3J1bm5pbmcnOwoKICAgIGZ1bmN0aW9uIHVubG9jaygpIHsKICAgICAgcmV0dXJuIG5ldyBQcm9taXNlKGZ1bmN0aW9uKHJlc29sdmUpewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBBQyA9IHdpbmRvdy5BdWRpb0NvbnRleHQgfHwgd2luZG93LndlYmtpdEF1ZGlvQ29udGV4dDsKICAgICAgICAgIGlmICghQUMpIHJldHVybiByZXNvbHZlKGZhbHNlKTsKICAgICAgICAgIGlmICghY3R4KSB7CiAgICAgICAgICAgIGN0eCA9IG5ldyBBQygpOwogICAgICAgICAgICBvdXQgPSBjdHguY3JlYXRlR2FpbigpOwogICAgICAgICAgICBvdXQuZ2Fpbi52YWx1ZSA9IDAuNjsKICAgICAgICAgICAgb3V0LmNvbm5lY3QoY3R4LmRlc3RpbmF0aW9uKTsKICAgICAgICAgIH0KICAgICAgICAgIGlmIChjdHguc3RhdGUgPT09ICdydW5uaW5nJykgcmV0dXJuIHJlc29sdmUodHJ1ZSk7CiAgICAgICAgICB0cnkgeyBjdHgucmVzdW1lKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7IHJlc29sdmUoY3R4LnN0YXRlID09PSAncnVubmluZycpOyB9LCAxNjApOwogICAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICAgIHJlc29sdmUoZmFsc2UpOwogICAgICAgIH0KICAgICAgfSk7CiAgICB9CgogICAgZnVuY3Rpb24gdG9uZShmLCBvcHRzKSB7CiAgICAgIG9wdHMgPSBvcHRzIHx8IHt9OwogICAgICBjb25zdCB0byA9IG9wdHMudG8gfHwgZiwgZCA9IG9wdHMuZCB8fCAwLjEsIGF0ID0gb3B0cy5hdCB8fCAwLCB0eXBlID0gb3B0cy50eXBlIHx8ICdzaW5lJywgdiA9IG9wdHMudiB8fCAwLjI7CiAgICAgIGlmICghcmVhZHkoKSkgcmV0dXJuOwogICAgICBjb25zdCB0ID0gY3R4LmN1cnJlbnRUaW1lICsgYXQ7CiAgICAgIGNvbnN0IG8gPSBjdHguY3JlYXRlT3NjaWxsYXRvcigpOwogICAgICBjb25zdCBnID0gY3R4LmNyZWF0ZUdhaW4oKTsKICAgICAgby50eXBlID0gdHlwZTsKICAgICAgby5mcmVxdWVuY3kuc2V0VmFsdWVBdFRpbWUoZiwgdCk7CiAgICAgIG8uZnJlcXVlbmN5LmV4cG9uZW50aWFsUmFtcFRvVmFsdWVBdFRpbWUodG8sIHQgKyBkKTsKICAgICAgZy5nYWluLnNldFZhbHVlQXRUaW1lKDAuMDAwMSwgdCk7CiAgICAgIGcuZ2Fpbi5leHBvbmVudGlhbFJhbXBUb1ZhbHVlQXRUaW1lKHYsIHQgKyAwLjAxMik7CiAgICAgIGcuZ2Fpbi5leHBvbmVudGlhbFJhbXBUb1ZhbHVlQXRUaW1lKDAuMDAwMSwgdCArIGQpOwogICAgICBvLmNvbm5lY3QoZyk7CiAgICAgIGcuY29ubmVjdChvdXQpOwogICAgICBvLnN0YXJ0KHQpOwogICAgICBvLnN0b3AodCArIGQgKyAwLjAzKTsKICAgIH0KCiAgICBmdW5jdGlvbiBzd29vc2goZCwgZnJvbSwgdG8sIHYpIHsKICAgICAgaWYgKCFyZWFkeSgpKSByZXR1cm47CiAgICAgIGNvbnN0IHQgPSBjdHguY3VycmVudFRpbWU7CiAgICAgIGNvbnN0IGJ1ZiA9IGN0eC5jcmVhdGVCdWZmZXIoMSwgTWF0aC5jZWlsKGN0eC5zYW1wbGVSYXRlICogZCksIGN0eC5zYW1wbGVSYXRlKTsKICAgICAgY29uc3QgZGF0YSA9IGJ1Zi5nZXRDaGFubmVsRGF0YSgwKTsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCBkYXRhLmxlbmd0aDsgaSsrKSBkYXRhW2ldID0gTWF0aC5yYW5kb20oKSAqIDIgLSAxOwogICAgICBjb25zdCBzcmMgPSBjdHguY3JlYXRlQnVmZmVyU291cmNlKCk7CiAgICAgIGNvbnN0IGJwID0gY3R4LmNyZWF0ZUJpcXVhZEZpbHRlcigpOwogICAgICBjb25zdCBnID0gY3R4LmNyZWF0ZUdhaW4oKTsKICAgICAgc3JjLmJ1ZmZlciA9IGJ1ZjsKICAgICAgYnAudHlwZSA9ICdiYW5kcGFzcyc7CiAgICAgIGJwLlEudmFsdWUgPSAxLjQ7CiAgICAgIGJwLmZyZXF1ZW5jeS5zZXRWYWx1ZUF0VGltZShmcm9tLCB0KTsKICAgICAgYnAuZnJlcXVlbmN5LmV4cG9uZW50aWFsUmFtcFRvVmFsdWVBdFRpbWUodG8sIHQgKyBkKTsKICAgICAgZy5nYWluLnNldFZhbHVlQXRUaW1lKDAuMDAwMSwgdCk7CiAgICAgIGcuZ2Fpbi5leHBvbmVudGlhbFJhbXBUb1ZhbHVlQXRUaW1lKHYsIHQgKyBkICogMC40KTsKICAgICAgZy5nYWluLmV4cG9uZW50aWFsUmFtcFRvVmFsdWVBdFRpbWUoMC4wMDAxLCB0ICsgZCk7CiAgICAgIHNyYy5jb25uZWN0KGJwKTsKICAgICAgYnAuY29ubmVjdChnKTsKICAgICAgZy5jb25uZWN0KG91dCk7CiAgICAgIHNyYy5zdGFydCh0KTsKICAgIH0KCiAgICBjb25zdCBzb3VuZHMgPSB7CiAgICAgIGJvb3QoKSB7CiAgICAgICAgdG9uZSg2NSwgeyB0bzogMjYwLCBkOiAyLjIsIHR5cGU6ICdzYXd0b290aCcsIHY6IDAuMDUgfSk7CiAgICAgICAgdG9uZSgxMzAsIHsgdG86IDUyMCwgZDogMi4yLCB2OiAwLjA5IH0pOwogICAgICB9LAogICAgICB0aWNrKGkpIHsgdG9uZSg3MDAgKyBpICogMTgwLCB7IGQ6IDAuMDcsIHR5cGU6ICdzcXVhcmUnLCB2OiAwLjA2IH0pOyB9LAogICAgICBvcGVuKCkgewogICAgICAgIHN3b29zaCgwLjY1LCAyNTAsIDU1MDAsIDAuNCk7CiAgICAgICAgdG9uZSgxODAsIHsgdG86IDkwMCwgZDogMC40LCB0eXBlOiAndHJpYW5nbGUnLCB2OiAwLjE4IH0pOwogICAgICAgIHRvbmUoMTMyMCwgeyBkOiAwLjUsIGF0OiAwLjQsIHY6IDAuMSB9KTsKICAgICAgfSwKICAgICAgaXRlbShpKSB7IHRvbmUoODgwICsgaSAqIDExMCwgeyBkOiAwLjA2LCB2OiAwLjA2IH0pOyB9LAogICAgICBjbGljaygpIHsgdG9uZSg3MjAsIHsgdG86IDM2MCwgZDogMC4wOSwgdHlwZTogJ3RyaWFuZ2xlJywgdjogMC4yNSB9KTsgfSwKICAgICAga2V5KCkgeyB0b25lKDE1MDAgKyBNYXRoLnJhbmRvbSgpICogNTAwLCB7IGQ6IDAuMDMsIHR5cGU6ICdzcXVhcmUnLCB2OiAwLjA0IH0pOyB9LAogICAgICBjb3B5KCkgewogICAgICAgIHRvbmUoMTIwMCwgeyBkOiAwLjA3LCB2OiAwLjE1IH0pOwogICAgICAgIHRvbmUoMTgwMCwgeyBkOiAwLjEsIGF0OiAwLjA3LCB2OiAwLjE1IH0pOwogICAgICB9LAogICAgICBlcnJvcigpIHsKICAgICAgICB0b25lKDIyMCwgeyB0bzogMTUwLCBkOiAwLjE4LCB0eXBlOiAnc2F3dG9vdGgnLCB2OiAwLjE4IH0pOwogICAgICAgIHRvbmUoMTgwLCB7IHRvOiA5MCwgZDogMC4zLCBhdDogMC4xNywgdHlwZTogJ3Nhd3Rvb3RoJywgdjogMC4xOCB9KTsKICAgICAgfSwKICAgICAgc3VjY2VzcygpIHsKICAgICAgICBbNTIzLCA2NTksIDc4NCwgMTA0N10uZm9yRWFjaCgoZiwgaSkgPT4gdG9uZShmLCB7IGQ6IDAuMzUsIGF0OiBpICogMC4wOSwgdHlwZTogJ3RyaWFuZ2xlJywgdjogMC4yMiB9KSk7CiAgICAgICAgdG9uZSgyMDkzLCB7IGQ6IDAuNywgYXQ6IDAuMzYsIHY6IDAuMDggfSk7CiAgICAgIH0sCiAgICAgIGNsb3NlKCkgeyBzd29vc2goMC40NSwgNTAwMCwgMjAwLCAwLjMpOyB9CiAgICB9OwoKICAgIGNvbnN0IGFwaSA9IHsgdW5sb2NrIH07CiAgICBPYmplY3Qua2V5cyhzb3VuZHMpLmZvckVhY2gobmFtZSA9PiB7CiAgICAgIGFwaVtuYW1lXSA9IGFyZyA9PiB7IHRyeSB7IHNvdW5kc1tuYW1lXShhcmcpOyB9IGNhdGNoIChlKSB7IC8qIGltIGxvaSBhbSB0aGFuaCBraG9uZyBsYW0gaG9uZyBnaWFvIGRpZW4gKi8gfSB9OwogICAgfSk7CiAgICByZXR1cm4gYXBpOwogIH0pKCk7CgogIGZ1bmN0aW9uIF9rZ0xvYWRGb250cygpIHsKICAgIHRyeSB7CiAgICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgna2ctZm9udHMnKSkgcmV0dXJuOwogICAgICBjb25zdCBsaW5rID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnbGluaycpOwogICAgICBsaW5rLmlkID0gJ2tnLWZvbnRzJzsKICAgICAgbGluay5yZWwgPSAnc3R5bGVzaGVldCc7CiAgICAgIGxpbmsuaHJlZiA9ICdodHRwczovL2ZvbnRzLmdvb2dsZWFwaXMuY29tL2NzczI/ZmFtaWx5PU9yYml0cm9uOndnaHRANzAwOzgwMCZmYW1pbHk9U2hhcmUrVGVjaCtNb25vJmRpc3BsYXk9c3dhcCc7CiAgICAgIChkb2N1bWVudC5oZWFkIHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQobGluayk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBsZXQgX2tnTGFzdFRvYXN0ID0gbnVsbDsKICBmdW5jdGlvbiBfa2dUb2FzdChtZXNzYWdlKSB7CiAgICBpZiAoX2tnTGFzdFRvYXN0KSBfa2dMYXN0VG9hc3QucmVtb3ZlKCk7CiAgICBjb25zdCBob3N0ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBjb25zdCBzaGFkb3cgPSBob3N0LmF0dGFjaFNoYWRvdyh7IG1vZGU6ICdvcGVuJyB9KTsKICAgIGNvbnN0IHN0eWxlID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3R5bGUnKTsKICAgIHN0eWxlLnRleHRDb250ZW50ID0gJ2Rpdntwb3NpdGlvbjpmaXhlZDtsZWZ0OjUwJTtib3R0b206NTJweDt0cmFuc2Zvcm06dHJhbnNsYXRlWCgtNTAlKTt6LWluZGV4OjIxNDc0ODM2NDc7cGFkZGluZzoxMXB4IDE4cHg7Ym9yZGVyLXJhZGl1czo5OXB4O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDExNWRlZywjN2I2YmYwLCM0ZjgzZTgpO2NvbG9yOiNmZmY7Zm9udDo2MDAgMTNweCBzeXN0ZW0tdWksc2Fucy1zZXJpZjt3aGl0ZS1zcGFjZTpub3dyYXA7Ym94LXNoYWRvdzowIDhweCAyNHB4IHJnYmEoNDAsMzAsMTIwLC4zNSk7cG9pbnRlci1ldmVudHM6bm9uZTthbmltYXRpb246dCAyLjRzIGVhc2UgYm90aH1Aa2V5ZnJhbWVzIHR7MCUsMTAwJXtvcGFjaXR5OjA7dHJhbnNsYXRlOjAgMTZweH0xMiUsODUle29wYWNpdHk6MTt0cmFuc2xhdGU6MCAwfX0nOwogICAgY29uc3QgYm94ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBib3gudGV4dENvbnRlbnQgPSBtZXNzYWdlOwogICAgc2hhZG93LmFwcGVuZChzdHlsZSwgYm94KTsKICAgIGRvY3VtZW50LmRvY3VtZW50RWxlbWVudC5hcHBlbmRDaGlsZChob3N0KTsKICAgIF9rZ0xhc3RUb2FzdCA9IGhvc3Q7CiAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7IGhvc3QucmVtb3ZlKCk7IH0sIDI1MDApOwogIH0KICBmdW5jdGlvbiBfa2dQYXJ0aWNsZXMoY2FudmFzKSB7CiAgICBjb25zdCBnID0gY2FudmFzLmdldENvbnRleHQoJzJkJyk7CiAgICBjb25zdCBkb3RzID0gQXJyYXkuZnJvbSh7IGxlbmd0aDogMzYgfSwgZnVuY3Rpb24oKXsgcmV0dXJuIHsKICAgICAgeDogTWF0aC5yYW5kb20oKSwgeTogTWF0aC5yYW5kb20oKSwKICAgICAgcjogMC44ICsgTWF0aC5yYW5kb20oKSAqIDIsIHY6IDAuMDAwNCArIE1hdGgucmFuZG9tKCkgKiAwLjAwMSwgcDogTWF0aC5yYW5kb20oKSAqIDcKICAgIH07IH0pOwogICAgbGV0IHJhZjsKICAgIGZ1bmN0aW9uIGRyYXcodCkgewogICAgICBjb25zdCB3ID0gY2FudmFzLmNsaWVudFdpZHRoLCBoID0gY2FudmFzLmNsaWVudEhlaWdodDsKICAgICAgaWYgKGNhbnZhcy53aWR0aCAhPT0gdyB8fCBjYW52YXMuaGVpZ2h0ICE9PSBoKSB7IGNhbnZhcy53aWR0aCA9IHc7IGNhbnZhcy5oZWlnaHQgPSBoOyB9CiAgICAgIGcuY2xlYXJSZWN0KDAsIDAsIHcsIGgpOwogICAgICBmb3IgKGNvbnN0IGQgb2YgZG90cykgewogICAgICAgIGQueSA9IChkLnkgLSBkLnYgKyAxKSAlIDE7CiAgICAgICAgZy5nbG9iYWxBbHBoYSA9IDAuMzUgKyAwLjI1ICogTWF0aC5zaW4odCAvIDQyMCArIGQucCk7CiAgICAgICAgZy5maWxsU3R5bGUgPSBkLnIgPiAxLjkgPyAnIzRmODNlOCcgOiAnIzdiNmJmMCc7CiAgICAgICAgZy5iZWdpblBhdGgoKTsKICAgICAgICBnLmFyYyhkLnggKiB3ICsgTWF0aC5zaW4odCAvIDkwMCArIGQucCkgKiAxMCwgZC55ICogaCwgZC5yLCAwLCA2LjI5KTsKICAgICAgICBnLmZpbGwoKTsKICAgICAgfQogICAgICByYWYgPSByZXF1ZXN0QW5pbWF0aW9uRnJhbWUoZHJhdyk7CiAgICB9CiAgICByYWYgPSByZXF1ZXN0QW5pbWF0aW9uRnJhbWUoZHJhdyk7CiAgICByZXR1cm4gZnVuY3Rpb24oKXsgY2FuY2VsQW5pbWF0aW9uRnJhbWUocmFmKTsgfTsKICB9CiAgZnVuY3Rpb24gX2tnQ29weVRleHQodGV4dCkgewogICAgdHJ5IHsKICAgICAgaWYgKG5hdmlnYXRvci5jbGlwYm9hcmQgJiYgbmF2aWdhdG9yLmNsaXBib2FyZC53cml0ZVRleHQpIHsKICAgICAgICBuYXZpZ2F0b3IuY2xpcGJvYXJkLndyaXRlVGV4dChTdHJpbmcodGV4dCkpLmNhdGNoKGZ1bmN0aW9uKCl7fSk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3QgdGEgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCd0ZXh0YXJlYScpOwogICAgICB0YS52YWx1ZSA9IFN0cmluZyh0ZXh0KTsKICAgICAgdGEuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDtsZWZ0Oi05OTk5cHg7dG9wOi05OTk5cHg7b3BhY2l0eTowJzsKICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZCh0YSk7CiAgICAgIHRhLmZvY3VzKCk7CiAgICAgIHRhLnNlbGVjdCgpOwogICAgICBkb2N1bWVudC5leGVjQ29tbWFuZCgnY29weScpOwogICAgICB0YS5yZW1vdmUoKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGJ1aWxkTG9ja1NjcmVlbihyZWFzb24pIHsKICAgIHRyeSB7CiAgICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSBmYWxzZTsKICAgICAgaWYgKF9oZWFydGJlYXRUaW1lcikgeyBjbGVhckludGVydmFsKF9oZWFydGJlYXRUaW1lcik7IF9oZWFydGJlYXRUaW1lciA9IG51bGw7IH0KICAgICAgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgeyBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsgfQogICAgfSBjYXRjaCAoXykge30KICAgIGlmICghZG9jdW1lbnQuYm9keSkgeyBzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7IGJ1aWxkTG9ja1NjcmVlbihyZWFzb24pOyB9LCAxODApOyByZXR1cm47IH0KICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtY29ubi1vdmVybGF5JykpIHJldHVybjsKCiAgICBjb25zdCBod2lkID0gZ2V0SFdJRCgpOwogICAgY29uc3QgaG9zdCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgaG9zdC5pZCA9ICd0bC1jb25uLW92ZXJsYXknOwogICAgY29uc3Qgc2hhZG93ID0gaG9zdC5hdHRhY2hTaGFkb3coeyBtb2RlOiAnb3BlbicgfSk7CiAgICBfa2dMb2FkRm9udHMoKTsKICAgIHNoYWRvdy5pbm5lckhUTUwgPSAnPHN0eWxlPicgKyBLR19DU1MgKyAnPC9zdHlsZT4nICsgS0dfSFRNTDsKICAgIGRvY3VtZW50LmRvY3VtZW50RWxlbWVudC5hcHBlbmRDaGlsZChob3N0KTsKCiAgICBjb25zdCAkID0gZnVuY3Rpb24ocyl7IHJldHVybiBzaGFkb3cucXVlcnlTZWxlY3RvcihzKTsgfTsKICAgIGNvbnN0IHJvb3QgPSAkKCcucm9vdCcpLCB3cmFwID0gJCgnLndyYXAnKSwgY2FyZCA9ICQoJy5jYXJkJyksIHR0bCA9ICQoJy50dGwnKTsKICAgIGNvbnN0IGlucHV0ID0gJCgnaW5wdXQnKSwgZ28gPSAkKCcuZ28nKSwgYnV5ID0gJCgnLmJ1eScpLCBmb290ID0gJCgnLmZvb3QnKTsKCiAgICB0dGwudGV4dENvbnRlbnQgPSBLR19DRkcudGl0bGU7CiAgICAkKCcuYnJhbmQnKS50ZXh0Q29udGVudCA9IEtHX0NGRy5icmFuZDsKICAgICQoJy5od2lkJykudGV4dENvbnRlbnQgPSAn8J+UkSBIV0lEOiAnICsgaHdpZDsKICAgIGZvb3QudGV4dENvbnRlbnQgPSBLR19GT09UOwogICAgaW5wdXQudmFsdWUgPSBfc0xTLmdldChMU19LRVksICcnKSB8fCAnJzsKICAgIGlucHV0LnBsYWNlaG9sZGVyID0gS0dfUExBQ0VIT0xERVI7CiAgICBzaGFkb3cucXVlcnlTZWxlY3RvckFsbCgnLmluJykuZm9yRWFjaChmdW5jdGlvbihlbCl7IGVsLnN0eWxlLnNldFByb3BlcnR5KCctLWQnLCBlbC5kYXRhc2V0LmQpOyB9KTsKCiAgICBbJ2tleWRvd24nLCAna2V5dXAnLCAna2V5cHJlc3MnXS5mb3JFYWNoKGZ1bmN0aW9uKHR5cGUpewogICAgICBob3N0LmFkZEV2ZW50TGlzdGVuZXIodHlwZSwgZnVuY3Rpb24oZSl7IGUuc3RvcFByb3BhZ2F0aW9uKCk7IH0pOwogICAgfSk7CgogICAgY29uc3QgdnYgPSB3aW5kb3cudmlzdWFsVmlld3BvcnQ7CiAgICBjb25zdCBmaXQgPSBmdW5jdGlvbigpewogICAgICBjb25zdCB3ID0gdnYgPyB2di53aWR0aCA6IHdpbmRvdy5pbm5lcldpZHRoOwogICAgICBjb25zdCBoID0gdnYgPyB2di5oZWlnaHQgOiB3aW5kb3cuaW5uZXJIZWlnaHQ7CiAgICAgIHJvb3Quc3R5bGUubGVmdCA9ICh2diA/IHZ2Lm9mZnNldExlZnQgOiAwKSArICdweCc7CiAgICAgIHJvb3Quc3R5bGUudG9wID0gKHZ2ID8gdnYub2Zmc2V0VG9wIDogMCkgKyAncHgnOwogICAgICByb290LnN0eWxlLndpZHRoID0gdyArICdweCc7CiAgICAgIHJvb3Quc3R5bGUuaGVpZ2h0ID0gaCArICdweCc7CiAgICAgIHdyYXAuc3R5bGUuc2V0UHJvcGVydHkoJy0tcycsIE1hdGgubWluKHcgKiAwLjk1MiAvIDM3MiwgaCAqIDAuOTQgLyBjYXJkLm9mZnNldEhlaWdodCwgMS41KSk7CiAgICB9OwogICAgZml0KCk7CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncmVzaXplJywgZml0KTsKICAgIGlmICh2dikgeyB2di5hZGRFdmVudExpc3RlbmVyKCdyZXNpemUnLCBmaXQpOyB2di5hZGRFdmVudExpc3RlbmVyKCdzY3JvbGwnLCBmaXQpOyB9CgogICAgbGV0IHN0b3BQYXJ0aWNsZXMgPSBmdW5jdGlvbigpe307CiAgICB0cnkgeyBzdG9wUGFydGljbGVzID0gX2tnUGFydGljbGVzKCQoJ2NhbnZhcycpKTsgfSBjYXRjaCAoXykge30KICAgIGxldCBkZXN0cm95ZWQgPSBmYWxzZTsKICAgIGNvbnN0IGRlc3Ryb3kgPSBmdW5jdGlvbigpewogICAgICBpZiAoZGVzdHJveWVkKSByZXR1cm47CiAgICAgIGRlc3Ryb3llZCA9IHRydWU7CiAgICAgIHRyeSB7IHN0b3BQYXJ0aWNsZXMoKTsgfSBjYXRjaCAoXykge30KICAgICAgd2luZG93LnJlbW92ZUV2ZW50TGlzdGVuZXIoJ3Jlc2l6ZScsIGZpdCk7CiAgICAgIGlmICh2dikgeyB2di5yZW1vdmVFdmVudExpc3RlbmVyKCdyZXNpemUnLCBmaXQpOyB2di5yZW1vdmVFdmVudExpc3RlbmVyKCdzY3JvbGwnLCBmaXQpOyB9CiAgICAgIGhvc3QucmVtb3ZlKCk7CiAgICB9OwoKICAgIGNvbnN0IGZpdFRpdGxlID0gZnVuY3Rpb24oKXsKICAgICAgbGV0IHNpemUgPSAxMTsKICAgICAgdHRsLnN0eWxlLmZvbnRTaXplID0gc2l6ZSArICdweCc7CiAgICAgIHdoaWxlIChzaXplID4gOCAmJiB0dGwuc2Nyb2xsV2lkdGggPiB0dGwuY2xpZW50V2lkdGgpIHsgc2l6ZSAtPSAwLjI1OyB0dGwuc3R5bGUuZm9udFNpemUgPSBzaXplICsgJ3B4JzsgfQogICAgfTsKICAgIGZ1bmN0aW9uIGRlY29kZVRpdGxlKG1zKSB7CiAgICAgIG1zID0gbXMgfHwgODAwOwogICAgICBjb25zdCBnbHlwaHMgPSAnQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5Izw+L18nOwogICAgICBjb25zdCBzdGFydCA9IHBlcmZvcm1hbmNlLm5vdygpOwogICAgICBmdW5jdGlvbiBzdGVwKCkgewogICAgICAgIGNvbnN0IHAgPSBNYXRoLm1pbigxLCAocGVyZm9ybWFuY2Uubm93KCkgLSBzdGFydCkgLyBtcyk7CiAgICAgICAgY29uc3QgbiA9IE1hdGguZmxvb3IoS0dfQ0ZHLnRpdGxlLmxlbmd0aCAqIHApOwogICAgICAgIGxldCB0YWlsID0gS0dfQ0ZHLnRpdGxlLnNsaWNlKG4pLnJlcGxhY2UoL1teIF0vZywgZnVuY3Rpb24oKXsgcmV0dXJuIGdseXBoc1tNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkgKiBnbHlwaHMubGVuZ3RoKV07IH0pOwogICAgICAgIHR0bC50ZXh0Q29udGVudCA9IEtHX0NGRy50aXRsZS5zbGljZSgwLCBuKSArIHRhaWw7CiAgICAgICAgaWYgKHAgPCAxKSByZXF1ZXN0QW5pbWF0aW9uRnJhbWUoc3RlcCk7IGVsc2UgZml0VGl0bGUoKTsKICAgICAgfQogICAgICBzdGVwKCk7CiAgICB9CiAgICBmdW5jdGlvbiB0eXBlUGxhY2Vob2xkZXIoKSB7CiAgICAgIGxldCBpID0gMDsKICAgICAgaW5wdXQucGxhY2Vob2xkZXIgPSAnJzsKICAgICAgY29uc3QgdGltZXIgPSBzZXRJbnRlcnZhbChmdW5jdGlvbigpewogICAgICAgIGlucHV0LnBsYWNlaG9sZGVyID0gS0dfUExBQ0VIT0xERVIuc2xpY2UoMCwgKytpKTsKICAgICAgICBpZiAoaSA+PSBLR19QTEFDRUhPTERFUi5sZW5ndGgpIGNsZWFySW50ZXJ2YWwodGltZXIpOwogICAgICB9LCA0NSk7CiAgICB9CiAgICBmdW5jdGlvbiBjb25mZXR0aSgpIHsKICAgICAgY29uc3QgY29sb3JzID0gWycjN2I2YmYwJywgJyM0ZjgzZTgnLCAnIzRmZDhmZicsICcjMzRkMzk5JywgJyNmZmM1M2QnLCAnI2ZmNmJiNSddOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IDQ4OyBpKyspIHsKICAgICAgICBjb25zdCBiaXQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzJyk7CiAgICAgICAgY29uc3QgYW5nbGUgPSBNYXRoLnJhbmRvbSgpICogNi4yODM7CiAgICAgICAgY29uc3QgZGlzdCA9IDkwICsgTWF0aC5yYW5kb20oKSAqIDIwMDsKICAgICAgICBiaXQuY2xhc3NOYW1lID0gJ2JpdCc7CiAgICAgICAgYml0LnN0eWxlLmJhY2tncm91bmQgPSBjb2xvcnNbaSAlIGNvbG9ycy5sZW5ndGhdOwogICAgICAgIGJpdC5zdHlsZS5zZXRQcm9wZXJ0eSgnLS14JywgTWF0aC5jb3MoYW5nbGUpICogZGlzdCArICdweCcpOwogICAgICAgIGJpdC5zdHlsZS5zZXRQcm9wZXJ0eSgnLS15JywgTWF0aC5zaW4oYW5nbGUpICogZGlzdCArICdweCcpOwogICAgICAgIGJpdC5zdHlsZS5zZXRQcm9wZXJ0eSgnLS1yJywgTWF0aC5yYW5kb20oKSAqIDcyMCAtIDM2MCArICdkZWcnKTsKICAgICAgICByb290LmFwcGVuZENoaWxkKGJpdCk7CiAgICAgICAgc2V0VGltZW91dChmdW5jdGlvbigpeyBiaXQucmVtb3ZlKCk7IH0sIDExMDApOwogICAgICB9CiAgICB9CiAgICBmdW5jdGlvbiBnYXRlKCkgewogICAgICByZXR1cm4gbmV3IFByb21pc2UoZnVuY3Rpb24ocmVzb2x2ZSl7CiAgICAgICAgY29uc3QgYnRuID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYnV0dG9uJyk7CiAgICAgICAgYnRuLnR5cGUgPSAnYnV0dG9uJzsKICAgICAgICBidG4uY2xhc3NOYW1lID0gJ2dhdGUnOwogICAgICAgIGJ0bi5pbm5lckhUTUwgPSAnPHNwYW4gY2xhc3M9ImNvcmUiPvCfjpM8L3NwYW4+PHA+Q0jhuqBNIMSQ4buCIEtI4bueSSDEkOG7mE5HPC9wPic7CiAgICAgICAgYnRuLmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgYXN5bmMgZnVuY3Rpb24oKXsKICAgICAgICAgIGF3YWl0IF9rZ1NmeC51bmxvY2soKTsKICAgICAgICAgIF9rZ1NmeC5jbGljaygpOwogICAgICAgICAgYnRuLnJlbW92ZSgpOwogICAgICAgICAgcmVzb2x2ZSgpOwogICAgICAgIH0sIHsgb25jZTogdHJ1ZSB9KTsKICAgICAgICByb290LmFwcGVuZENoaWxkKGJ0bik7CiAgICAgIH0pOwogICAgfQogICAgYXN5bmMgZnVuY3Rpb24gYm9vdCgpIHsKICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgZWwuY2xhc3NOYW1lID0gJ2Jvb3QnOwogICAgICBlbC5pbm5lckhUTUwgPSAnPGRpdiBjbGFzcz0icmVhY3RvciI+PGk+PC9pPjxpPjwvaT48aT48L2k+PGI+8J+OkzwvYj48L2Rpdj48ZGl2IGNsYXNzPSJwY3QiPjAlPC9kaXY+PGRpdiBjbGFzcz0iYmFyIj48c3Bhbj48L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0ibG9nIj48L2Rpdj4nOwogICAgICByb290LmFwcGVuZENoaWxkKGVsKTsKICAgICAgY29uc3QgcGN0ID0gZWwucXVlcnlTZWxlY3RvcignLnBjdCcpOwogICAgICBjb25zdCBmaWxsID0gZWwucXVlcnlTZWxlY3RvcignLmJhciBzcGFuJyk7CiAgICAgIGNvbnN0IGxvZyA9IGVsLnF1ZXJ5U2VsZWN0b3IoJy5sb2cnKTsKICAgICAgY29uc3Qgc3RlcHMgPSBbJ0to4bufaSDEkeG7mW5nIGjhu4cgdGjhu5FuZ+KApicsICfEkOG7jWMgSFdJRDogJyArIGh3aWQsICdO4bqhcCAnICsgS0dfQ0ZHLmJyYW5kICsgJ+KApicsICdE4buxbmcgZ2lhbyBkaeG7h27igKYnLCAnU+G6tW4gc8OgbmchJ107CiAgICAgIF9rZ1NmeC5ib290KCk7CiAgICAgIGF3YWl0IG5ldyBQcm9taXNlKGZ1bmN0aW9uKGRvbmUpewogICAgICAgIGNvbnN0IHN0YXJ0ID0gcGVyZm9ybWFuY2Uubm93KCk7CiAgICAgICAgbGV0IGxhc3QgPSAtMTsKICAgICAgICBmdW5jdGlvbiBmcmFtZSgpIHsKICAgICAgICAgIGNvbnN0IHAgPSBNYXRoLm1pbigxLCAocGVyZm9ybWFuY2Uubm93KCkgLSBzdGFydCkgLyAyMjAwKTsKICAgICAgICAgIGNvbnN0IGVhc2VkID0gcCAqIHAgKiAoMyAtIDIgKiBwKTsKICAgICAgICAgIHBjdC50ZXh0Q29udGVudCA9IE1hdGgucm91bmQoZWFzZWQgKiAxMDApICsgJyUnOwogICAgICAgICAgZmlsbC5zdHlsZS53aWR0aCA9IGVhc2VkICogMTAwICsgJyUnOwogICAgICAgICAgY29uc3QgaSA9IE1hdGgubWluKHN0ZXBzLmxlbmd0aCAtIDEsIE1hdGguZmxvb3IoZWFzZWQgKiBzdGVwcy5sZW5ndGgpKTsKICAgICAgICAgIGlmIChpICE9PSBsYXN0KSB7IGxhc3QgPSBpOyBsb2cudGV4dENvbnRlbnQgPSBzdGVwc1tpXTsgX2tnU2Z4LnRpY2soaSk7IH0KICAgICAgICAgIGlmIChwIDwgMSkgcmVxdWVzdEFuaW1hdGlvbkZyYW1lKGZyYW1lKTsgZWxzZSBkb25lKCk7CiAgICAgICAgfQogICAgICAgIGZyYW1lKCk7CiAgICAgIH0pOwogICAgICBhd2FpdCBuZXcgUHJvbWlzZShmdW5jdGlvbihyKXsgc2V0VGltZW91dChyLCAyMjApOyB9KTsKICAgICAgZWwuY2xhc3NMaXN0LmFkZCgnb3V0Jyk7CiAgICAgIGF3YWl0IG5ldyBQcm9taXNlKGZ1bmN0aW9uKHIpeyBzZXRUaW1lb3V0KHIsIDI2MCk7IH0pOwogICAgICBlbC5yZW1vdmUoKTsKICAgIH0KICAgIGZ1bmN0aW9uIHJldmVhbCgpIHsKICAgICAgZml0KCk7CiAgICAgIHdyYXAuY2xhc3NMaXN0LmFkZCgnb24nKTsKICAgICAgX2tnU2Z4Lm9wZW4oKTsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCA2OyBpKyspIHNldFRpbWVvdXQoZnVuY3Rpb24oKXsgX2tnU2Z4Lml0ZW0oaSk7IH0sIDUwMCArIGkgKiA4MCk7CiAgICAgIHNldFRpbWVvdXQoZGVjb2RlVGl0bGUsIDQ1MCk7CiAgICAgIHNldFRpbWVvdXQodHlwZVBsYWNlaG9sZGVyLCA4MDApOwogICAgICBzZXRUaW1lb3V0KGZpdFRpdGxlLCAyMDAwKTsKICAgICAgaWYgKHJlYXNvbikgc2V0VGltZW91dChmdW5jdGlvbigpeyBzYXkoJ+KaoO+4jyAnICsgcmVhc29uLCAnZXJyJyk7IH0sIDEyMDApOwogICAgfQoKICAgIGxldCBidXN5ID0gZmFsc2U7CiAgICBsZXQgZm9vdFRpbWVyID0gbnVsbDsKICAgIGNvbnN0IHNheSA9IGZ1bmN0aW9uKHRleHQsIHR5cGUpIHsKICAgICAgY2xlYXJUaW1lb3V0KGZvb3RUaW1lcik7CiAgICAgIGZvb3QudGV4dENvbnRlbnQgPSB0ZXh0OwogICAgICBmb290LmNsYXNzTGlzdC5yZW1vdmUoJ2VycicsICdnb29kJyk7CiAgICAgIGlmICh0eXBlKSBmb290LmNsYXNzTGlzdC5hZGQodHlwZSk7CiAgICB9OwogICAgZnVuY3Rpb24gZmFpbChtZXNzYWdlKSB7CiAgICAgIF9rZ1NmeC5lcnJvcigpOwogICAgICBzYXkoJ+KaoO+4jyAnICsgbWVzc2FnZSwgJ2VycicpOwogICAgICBjYXJkLmNsYXNzTGlzdC5yZW1vdmUoJ3NoYWtlJyk7CiAgICAgIHZvaWQgY2FyZC5vZmZzZXRXaWR0aDsKICAgICAgY2FyZC5jbGFzc0xpc3QuYWRkKCdzaGFrZScsICdiYWQnKTsKICAgICAgaWYgKG5hdmlnYXRvci52aWJyYXRlKSBuYXZpZ2F0b3IudmlicmF0ZSgxMjApOwogICAgICBmb290VGltZXIgPSBzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7IGNhcmQuY2xhc3NMaXN0LnJlbW92ZSgnYmFkJyk7IHNheShLR19GT09UKTsgfSwgMzIwMCk7CiAgICB9CiAgICBmdW5jdGlvbiBfa2dPcGVuU3VjY2Vzc01vZGFsKHJlc3VsdCkgewogICAgICBjb25zdCBrZXlUeXBlTGFiZWwgPSAocmVzdWx0LnR5cGUgfHwgcmVzdWx0LnBsYW4gfHwgJ1RIVU9ORycpLnRvVXBwZXJDYXNlKCk7CiAgICAgIGNvbnN0IGlzUHJlbWl1bSA9IFsnUFJFTUlVTScsICdWSVAnLCAnVU5MSU1JVEVEJ10uaW5kZXhPZihrZXlUeXBlTGFiZWwpID49IDA7CiAgICAgIGxldCBleHBpcnlMaW5lID0gJyc7CiAgICAgIGNvbnN0IGV4UmF3ID0gcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cCB8fCAnJzsKICAgICAgaWYgKGV4UmF3KSB7CiAgICAgICAgY29uc3QgZXhwRGF0ZSA9IG5ldyBEYXRlKGV4UmF3KTsKICAgICAgICBjb25zdCBkYXlzTGVmdCA9IE1hdGguY2VpbCgoZXhwRGF0ZSAtIG5ldyBEYXRlKCkpIC8gKDFlMyAqIDYwICogNjAgKiAyNCkpOwogICAgICAgIGNvbnN0IGV4cFN0ciA9IGV4cERhdGUudG9Mb2NhbGVEYXRlU3RyaW5nKCd2aS1WTicpOwogICAgICAgIGlmIChkYXlzTGVmdCA+IDApIGV4cGlyeUxpbmUgPSAn8J+ThSBI4bq/dCBo4bqhbjogPGI+JyArIGV4cFN0ciArICc8L2I+IChjw7JuIDxiPicgKyBkYXlzTGVmdCArICc8L2I+IG5nw6B5KSc7CiAgICAgICAgZWxzZSBpZiAoZGF5c0xlZnQgPT09IDApIGV4cGlyeUxpbmUgPSAn8J+ThSBI4bq/dCBo4bqhbjogPGI+SMO0bSBuYXk8L2I+ICgnICsgZXhwU3RyICsgJyknOwogICAgICAgIGVsc2UgZXhwaXJ5TGluZSA9ICfwn5OFIEjhur90IGjhuqFuOiA8Yj4nICsgZXhwU3RyICsgJzwvYj4gPHNwYW4gc3R5bGU9ImNvbG9yOiNmZjQ0NDQ7Ij4oxJHDoyBo4bq/dCBo4bqhbik8L3NwYW4+JzsKICAgICAgfQogICAgICBpZiAoIWlzUHJlbWl1bSkgewogICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICBpY29uOiAn4pyFJywKICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgbGluZXM6IFsgJ0xv4bqhaSBrZXk6IDxiPicgKyBrZXlUeXBlTGFiZWwgKyAnPC9iPicgXS5jb25jYXQoZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIFsgJzxzcGFuIHN0eWxlPSJjb2xvcjojZmZjMTA3OyI+4pqg77iPIEtleSB0aMaw4budbmc6IENo4bupYyBuxINuZyAiQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk0iIGLhu4sgdsO0IGhp4buHdSBob8OhLjwvc3Bhbj4nLCAn8J+SjiBOw6JuZyBj4bqlcCBsw6puIFBSRU1JVU0gxJHhu4MgZMO5bmcgxJHhuqd5IMSR4bunIHTDrW5oIG7Eg25nIScgXSksCiAgICAgICAgICBvbk9rOiBmdW5jdGlvbigpeyBjcmVhdGVVSSh0cnVlKTsgfQogICAgICAgIH0pOwogICAgICB9IGVsc2UgewogICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICBpY29uOiAn8J+SjicsCiAgICAgICAgICB0aXRsZTogJ0vDjUNIIEhP4bqgVCBUSMOATkggQ8OUTkchJywKICAgICAgICAgIGxpbmVzOiBbICdMb+G6oWkga2V5OiA8Yj4nICsga2V5VHlwZUxhYmVsICsgJzwvYj4g8J+SjicgXS5jb25jYXQoZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIFsgJ/CflJMgVOG6pXQgY+G6oyB0w61uaCBuxINuZyDEkcOjIMSRxrDhu6NjIG3hu58ga2hvw6EhJyBdKSwKICAgICAgICAgIG9uT2s6IGZ1bmN0aW9uKCl7IGNyZWF0ZVVJKHRydWUpOyB9CiAgICAgICAgfSk7CiAgICAgIH0KICAgIH0KICAgIGFzeW5jIGZ1bmN0aW9uIGFjdGl2YXRlKCkgewogICAgICBpZiAoYnVzeSkgcmV0dXJuOwogICAgICBjb25zdCBrZXkgPSAoaW5wdXQudmFsdWUgfHwgJycpLnRyaW0oKS50b1VwcGVyQ2FzZSgpOwogICAgICBpZiAoIWtleSkgeyBfa2dTZnguZXJyb3IoKTsgZmFpbCgnQuG6oW4gY2jGsGEgbmjhuq1wIGtleScpOyByZXR1cm47IH0KCiAgICAgIGJ1c3kgPSB0cnVlOwogICAgICBjYXJkLmNsYXNzTGlzdC5yZW1vdmUoJ2JhZCcpOwogICAgICBzYXkoS0dfRk9PVCk7CiAgICAgIGdvLmNsYXNzTGlzdC5hZGQoJ2J1c3knKTsKICAgICAgZ28udGV4dENvbnRlbnQgPSAnxJBBTkcgS0nhu4JNIFRSQSc7CgogICAgICBsZXQgcmVzID0gbnVsbCwgbmV0RXJyID0gbnVsbDsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgICAgY29uc3QgcGluZ09rID0gYXdhaXQgbmV3IFByb21pc2UoZnVuY3Rpb24ocmVzb2x2ZSl7CiAgICAgICAgICBfeGhyQ2FsbCh7CiAgICAgICAgICAgIG1ldGhvZDogJ0dFVCcsCiAgICAgICAgICAgIHVybDogU0VSVkVSX0JBU0UgKyBwcmVmaXggKyAnL3BpbmcnLAogICAgICAgICAgICB0aW1lb3V0OiA4ZTMsCiAgICAgICAgICAgIG9ubG9hZDogZnVuY3Rpb24ocil7IHJlc29sdmUoci5zdGF0dXMgPT09IDIwMCk7IH0sCiAgICAgICAgICAgIG9uZXJyb3I6IGZ1bmN0aW9uKCl7IHJlc29sdmUoZmFsc2UpOyB9LAogICAgICAgICAgICBvbnRpbWVvdXQ6IGZ1bmN0aW9uKCl7IHJlc29sdmUoZmFsc2UpOyB9CiAgICAgICAgICB9KTsKICAgICAgICB9KTsKICAgICAgICBpZiAoIXBpbmdPaykgdGhyb3cgbmV3IEVycm9yKCdM4buXaSBr4bq/dCBzZXJ2ZXIgdnVpIGzDsm5nIGvDrWNoIGhv4bqhdCBs4bqhaSBrZXkg4bufIG1lbnUgxJHEg25nIG5o4bqtcCBrZXkuIEtp4buDbSB0cmE6IDEpIFVSTCBTRVJWRVJfQkFTRSwgMikgQVBJX1NFQ1JFVCBraOG7m3AgR09ETU9ERV9TRUNSRVQgdHLDqm4gc2VydmVyLCAzKSDEkcOjIGRlcGxveS9yZWRlcGxveS4nKTsKICAgICAgICBjb25zdCBjdXJyZW50T2xtID0gZ2V0T2xtVXNlcm5hbWUoKTsKICAgICAgICBjb25zdCByZXN1bHQgPSBhd2FpdCBnbVBvc3QoJy92ZXJpZnknLCB7CiAgICAgICAgICBrZXk6IGtleSwKICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgIG9sbV91c2VyOiBjdXJyZW50T2xtCiAgICAgICAgfSk7CiAgICAgICAgcmVzID0geyByZXN1bHQ6IHJlc3VsdCwgY3VycmVudE9sbTogY3VycmVudE9sbSB9OwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgbmV0RXJyID0gZTsKICAgICAgfQogICAgICBnby5jbGFzc0xpc3QucmVtb3ZlKCdidXN5Jyk7CgogICAgICBpZiAobmV0RXJyIHx8ICFyZXMgfHwgIShyZXMucmVzdWx0LnN1Y2Nlc3MgfHwgcmVzLnJlc3VsdC52YWxpZCkpIHsKICAgICAgICBidXN5ID0gZmFsc2U7CiAgICAgICAgZ28uY2xhc3NMaXN0LnJlbW92ZSgnZG9uZScpOwogICAgICAgIGdvLnRleHRDb250ZW50ID0gJ/CflJIgS8ONQ0ggSE/huqBUIE5HQVknOwogICAgICAgIGxldCBtc2c7CiAgICAgICAgaWYgKG5ldEVycikgewogICAgICAgICAgbXNnID0gbmV0RXJyLm1lc3NhZ2UgfHwgJ0tow7RuZyBr4bq/dCBu4buRaSDEkcaw4bujYyBtw6F5IGNo4bunLCB0aOG7rSBs4bqhaSBzYXUnOwogICAgICAgICAgdHJ5IHsgX3B1cmdlTWFpblVJKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IHIgPSByZXMgPyByZXMucmVzdWx0IDoge307CiAgICAgICAgICBjb25zdCBzdGF0dXMgPSByLl9odHRwU3RhdHVzOwogICAgICAgICAgbXNnID0gci5tZXNzYWdlIHx8IHIucmVhc29uIHx8IHIuZXJyb3IgfHwgJyc7CiAgICAgICAgICBpZiAoc3RhdHVzID09PSA0MDQgfHwgci5lcnJvciA9PT0gJ05vdCBmb3VuZCcpIHsKICAgICAgICAgICAgbXNnID0gJ1RoaeG6v3QgYuG7iy9JUCBjw7MgdGjhu4MgxJHDoyBi4buLIGtob8OhIGhv4bq3YyBzYWkgxJHGsOG7nW5nIGThuqtuIEFQSS4gS2nhu4NtIHRyYSBBUElfU0VDUkVUIGto4bubcCBzZXJ2ZXIuJzsKICAgICAgICAgIH0gZWxzZSBpZiAoc3RhdHVzID09PSA0MDMpIHsKICAgICAgICAgICAgbXNnID0gbXNnIHx8ICdUaGnhur90IGLhu4svbeG6oW5nIGtow7RuZyBo4bujcCBs4buHIChtw6F5IOG6o28vcHJveHkvVlBOL3Ryw6xuaCBkdXnhu4d0IGdp4bqjKSDigJQgY8OzIHRo4buDIMSRw6MgYuG7iyBraG/DoSB2xKluaCB2aeG7hW4sIGxpw6puIGjhu4cgYWRtaW4uJzsKICAgICAgICAgIH0gZWxzZSBpZiAoIW1zZykgewogICAgICAgICAgICBtc2cgPSAnS2V5IGtow7RuZyBo4bujcCBs4buHISAoS2V5VmF1bHQgdOG7qyBjaOG7kWkpJzsKICAgICAgICAgIH0KICAgICAgICAgIHRyeSB7IF9wdXJnZU1haW5VSSgpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIH0KICAgICAgICBmYWlsKG1zZyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CgogICAgICBjb25zdCByZXN1bHQgPSByZXMucmVzdWx0OwogICAgICBjb25zdCBjdXJyZW50T2xtID0gcmVzLmN1cnJlbnRPbG07CiAgICAgIGNvbnN0IHNlcnZlck9sbSA9IHJlc3VsdC5vbG1fdXNlciB8fCByZXN1bHQub2xtX2FjY291bnQgfHwgJyc7CiAgICAgIGlmIChzZXJ2ZXJPbG0gJiYgY3VycmVudE9sbSAmJiBjdXJyZW50T2xtICE9PSAnS2hvbmdYYWNEaW5oJyAmJiBzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgYnVzeSA9IGZhbHNlOwogICAgICAgIGdvLmNsYXNzTGlzdC5yZW1vdmUoJ2RvbmUnLCAnYnVzeScpOwogICAgICAgIGdvLnRleHRDb250ZW50ID0gJ/CflJIgS8ONQ0ggSE/huqBUIE5HQVknOwogICAgICAgIGZhaWwoJ1TDoGkga2hv4bqjbiBPTE0ga2jDtG5nIGto4bubcCEgS2V5IGTDoG5oIGNobzogJyArIHNlcnZlck9sbSArICcg4oCUIGhp4buHbiB04bqhaTogJyArIGN1cnJlbnRPbG0gKyAnLiBWdWkgbMOybmcgxJHEg25nIG5o4bqtcCDEkcO6bmcgdMOgaSBraG/huqNuIE9MTSEnKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KCiAgICAgIF9zTFMuc2V0KExTX0tFWSwga2V5KTsKICAgICAgX3NMUy5zZXQoTFNfVFlQRSwgcmVzdWx0LnR5cGUgfHwgcmVzdWx0LnBsYW4gfHwgJ1RIVU9ORycpOwogICAgICBfc0xTLnNldChMU19FWFAsIHJlc3VsdC5leHBpcmVzX2F0IHx8ICcnKTsKICAgICAgQ1VSUkVOVF9LRVkgPSBrZXk7CiAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgdmFsaWQ6IHRydWUsCiAgICAgICAgdHlwZTogcmVzdWx0LnR5cGUgfHwgcmVzdWx0LnBsYW4sCiAgICAgICAgZXhwaXJlc19hdDogcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cAogICAgICB9OwogICAgICBpZiAocmVzdWx0LnVpX3RoZW1lKSBfYXBwbHlSZW1vdGVUaGVtZShyZXN1bHQudWlfdGhlbWUpOwogICAgICBpZiAodHlwZW9mIHJlc3VsdC5jbGllbnREZWNvZGUgPT09ICdib29sZWFuJykgewogICAgICAgIFNFU1NJT04uY2xpZW50RGVjb2RlID0gcmVzdWx0LmNsaWVudERlY29kZTsKICAgICAgICBpZiAoIXJlc3VsdC5jbGllbnREZWNvZGUpIHsgdHJ5IHsgZGVsZXRlIHdpbmRvdy5fX3RsQW5zd2VyQ2xpZW50OyB9IGNhdGNoIChfKSB7fSB9CiAgICAgIH0KCiAgICAgIGJ1c3kgPSBmYWxzZTsKICAgICAgY2FyZC5jbGFzc0xpc3QucmVtb3ZlKCdiYWQnKTsKICAgICAgZ28uY2xhc3NMaXN0LnJlbW92ZSgnYnVzeScpOwogICAgICBnby5jbGFzc0xpc3QuYWRkKCdkb25lJyk7CiAgICAgIGdvLnRleHRDb250ZW50ID0gJ+KchSDEkMODIEvDjUNIIEhP4bqgVCc7CiAgICAgIHNheSgnQ2jDoG8gbeG7q25nIGLhuqFuIMSR4bq/biB24bubaVxuJyArIEtHX0NGRy5icmFuZCwgJ2dvb2QnKTsKICAgICAgaW5wdXQuYmx1cigpOwogICAgICBfa2dTZnguc3VjY2VzcygpOwogICAgICBjb25mZXR0aSgpOwogICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7IHdyYXAuY2xhc3NMaXN0LnJlbW92ZSgnb24nKTsgd3JhcC5jbGFzc0xpc3QuYWRkKCdvZmYnKTsgX2tnU2Z4LmNsb3NlKCk7IH0sIDEzMDApOwogICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7CiAgICAgICAgZGVzdHJveSgpOwogICAgICAgIF9rZ09wZW5TdWNjZXNzTW9kYWwocmVzdWx0KTsKICAgICAgICBfa2dUb2FzdCgn8J+agCBHb2QgTW9kZSDEkcOjIHPhurVuIHPDoG5nJyk7CiAgICAgIH0sIDIxNTApOwogICAgfQoKICAgIFtnbywgYnV5XS5mb3JFYWNoKGZ1bmN0aW9uKGJ0bil7CiAgICAgIGJ0bi5hZGRFdmVudExpc3RlbmVyKCdwb2ludGVyZG93bicsIGZ1bmN0aW9uKGUpewogICAgICAgIGNvbnN0IHJlY3QgPSBidG4uZ2V0Qm91bmRpbmdDbGllbnRSZWN0KCk7CiAgICAgICAgY29uc3Qgc2NhbGUgPSByZWN0LndpZHRoIC8gYnRuLm9mZnNldFdpZHRoIHx8IDE7CiAgICAgICAgY29uc3QgZG90ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3BhbicpOwogICAgICAgIGRvdC5jbGFzc05hbWUgPSAncmlwcGxlJzsKICAgICAgICBkb3Quc3R5bGUubGVmdCA9IChlLmNsaWVudFggLSByZWN0LmxlZnQpIC8gc2NhbGUgKyAncHgnOwogICAgICAgIGRvdC5zdHlsZS50b3AgPSAoZS5jbGllbnRZIC0gcmVjdC50b3ApIC8gc2NhbGUgKyAncHgnOwogICAgICAgIGJ0bi5hcHBlbmRDaGlsZChkb3QpOwogICAgICAgIHNldFRpbWVvdXQoZnVuY3Rpb24oKXsgZG90LnJlbW92ZSgpOyB9LCA2NTApOwogICAgICB9KTsKICAgIH0pOwogICAgZ28uYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBmdW5jdGlvbigpeyBfa2dTZnguY2xpY2soKTsgYWN0aXZhdGUoKTsgfSk7CiAgICBpbnB1dC5hZGRFdmVudExpc3RlbmVyKCdpbnB1dCcsIGZ1bmN0aW9uKCl7IF9rZ1NmeC5rZXkoKTsgfSk7CiAgICBpbnB1dC5hZGRFdmVudExpc3RlbmVyKCdrZXlkb3duJywgZnVuY3Rpb24oZSl7IGlmIChlLmtleSA9PT0gJ0VudGVyJykgYWN0aXZhdGUoKTsgfSk7CiAgICBidXkuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBmdW5jdGlvbigpeyBfa2dTZnguY2xpY2soKTsgd2luZG93Lm9wZW4oS0dfQ0ZHLmJ1eVVybCwgJ19ibGFuaycsICdub29wZW5lcicpOyB9KTsKICAgICQoJy5od2lkJykuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBmdW5jdGlvbigpewogICAgICBfa2dTZnguY29weSgpOwogICAgICBfa2dDb3B5VGV4dChod2lkKTsKICAgICAgX2tnVG9hc3QoJ/Cfk4sgxJDDoyBzYW8gY2jDqXAgSFdJRCcpOwogICAgfSk7CgogICAgKGFzeW5jIGZ1bmN0aW9uKCl7CiAgICAgIGxldCBhdWRpYmxlID0gZmFsc2U7CiAgICAgIHRyeSB7IGF1ZGlibGUgPSBhd2FpdCBfa2dTZngudW5sb2NrKCk7IH0gY2F0Y2ggKF8pIHsgYXVkaWJsZSA9IGZhbHNlOyB9CiAgICAgIGlmICghYXVkaWJsZSkgYXdhaXQgZ2F0ZSgpOwogICAgICBhd2FpdCBib290KCk7CiAgICAgIHJldmVhbCgpOwogICAgfSkoKTsKICB9CgogIGZ1bmN0aW9uIF9zZXRTZXJ2ZXJPbmxpbmUob24pIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHdyYXAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3ZyV3JhcCcpOwogICAgICBjb25zdCBzdGF0dXMgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3ZyU3RhdHVzJyk7CiAgICAgIGlmICghd3JhcCkgcmV0dXJuOwogICAgICB3cmFwLnN0eWxlLmRpc3BsYXkgPSBvbiA/ICdmbGV4JyA6ICdub25lJzsKICAgICAgaWYgKHN0YXR1cykgc3RhdHVzLnRleHRDb250ZW50ID0gb24gPyAnT25saW5lJyA6ICcnOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgbGV0IF92ZXJpZnlSZXRyeVRpbWVyID0gbnVsbDsKICBsZXQgX3ZlcmlmeVJldHJ5TiA9IDA7CiAgZnVuY3Rpb24gX3NjaGVkdWxlVmVyaWZ5UmV0cnkoKSB7CiAgICBpZiAoX3ZlcmlmeVJldHJ5VGltZXIgfHwgIUNVUlJFTlRfS0VZKSByZXR1cm47CiAgICBjb25zdCBkZWxheXMgPSBbNDAwMCwgMTIwMDAsIDMwMDAwXTsKICAgIGNvbnN0IHJ1biA9IGFzeW5jICgpID0+IHsKICAgICAgaWYgKCFDVVJSRU5UX0tFWSkgeyBfdmVyaWZ5UmV0cnlUaW1lciA9IG51bGw7IHJldHVybjsgfQogICAgICB0cnkgewogICAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy92ZXJpZnknLCB7IGtleTogQ1VSUkVOVF9LRVksIGh3aWQ6IGdldEhXSUQoKSwgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCkgfSk7CiAgICAgICAgaWYgKHIgJiYgKHIuc3VjY2VzcyB8fCByLnZhbGlkKSkgewogICAgICAgICAgX3ZlcmlmeVJldHJ5TiA9IDA7CiAgICAgICAgICBfdmVyaWZ5UmV0cnlUaW1lciA9IG51bGw7CiAgICAgICAgICBfc2V0U2VydmVyT25saW5lKHRydWUpOwogICAgICAgICAgS0VZX1NUQVRVUyA9IHsgdmFsaWQ6IHRydWUsIHR5cGU6IHIudHlwZSwgZXhwaXJlc19hdDogci5leHBpcmVzX2F0IH07CiAgICAgICAgICBfc0xTLnNldChMU19UWVBFLCByLnR5cGUgfHwgJ1RIVU9ORycpOwogICAgICAgICAgX3NMUy5zZXQoTFNfRVhQLCByLmV4cGlyZXNfYXQgfHwgJycpOwogICAgICAgICAgaWYgKHR5cGVvZiByLmNsaWVudERlY29kZSA9PT0gJ2Jvb2xlYW4nKSB7CiAgICAgICAgICAgIFNFU1NJT04uY2xpZW50RGVjb2RlID0gci5jbGllbnREZWNvZGU7CiAgICAgICAgICAgIGlmICghci5jbGllbnREZWNvZGUpIHsgdHJ5IHsgZGVsZXRlIHdpbmRvdy5fX3RsQW5zd2VyQ2xpZW50OyB9IGNhdGNoIChfKSB7fSB9CiAgICAgICAgICB9CiAgICAgICAgICBpZiAoci5jbGllbnREZWNvZGVyKSB7IHRyeSB7IGF3YWl0IF9pbnN0YWxsQ2xpZW50RGVjb2RlcihyLmNsaWVudERlY29kZXIsIHIuc2Vzc2lvbik7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKHIgJiYgci5pbmZyYUVycm9yICYmIF92ZXJpZnlSZXRyeU4gPCBkZWxheXMubGVuZ3RoKSB7CiAgICAgICAgICBjb25zdCBkID0gZGVsYXlzW192ZXJpZnlSZXRyeU4rK107CiAgICAgICAgICBfdmVyaWZ5UmV0cnlUaW1lciA9IHNldFRpbWVvdXQocnVuLCBkKTsKICAgICAgICB9IGVsc2UgeyBfdmVyaWZ5UmV0cnlUaW1lciA9IG51bGw7IH0KICAgICAgfSBjYXRjaCAoXykgewogICAgICAgIGlmIChfdmVyaWZ5UmV0cnlOIDwgZGVsYXlzLmxlbmd0aCkgewogICAgICAgICAgY29uc3QgZCA9IGRlbGF5c1tfdmVyaWZ5UmV0cnlOKytdOwogICAgICAgICAgX3ZlcmlmeVJldHJ5VGltZXIgPSBzZXRUaW1lb3V0KHJ1biwgZCk7CiAgICAgICAgfSBlbHNlIF92ZXJpZnlSZXRyeVRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfTsKICAgIF92ZXJpZnlSZXRyeVRpbWVyID0gc2V0VGltZW91dChydW4sIDI1MDApOwogIH0KICBmdW5jdGlvbiBjcmVhdGVVSShzaG93Tm93KSB7CiAgICB0cnkgewogICAgICBjb25zdCBzdGFsZVBhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICAgIGlmIChzdGFsZVBhbmVsKSB7CiAgICAgICAgY29uc3QgaG9zdCA9IHN0YWxlUGFuZWwucGFyZW50RWxlbWVudDsKICAgICAgICBzdGFsZVBhbmVsLnJlbW92ZSgpOwogICAgICAgIGlmIChob3N0ICYmIGhvc3QgIT09IHN0YWxlUGFuZWwgJiYgIWhvc3QuY2hpbGRyZW4ubGVuZ3RoKSBob3N0LnJlbW92ZSgpOwogICAgICB9CiAgICAgIGNvbnN0IHN0YWxlRmxvYXQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgICAgaWYgKHN0YWxlRmxvYXQpIHsKICAgICAgICBjb25zdCBob3N0MiA9IHN0YWxlRmxvYXQucGFyZW50RWxlbWVudDsKICAgICAgICBzdGFsZUZsb2F0LnJlbW92ZSgpOwogICAgICAgIGlmIChob3N0MiAmJiBob3N0MiAhPT0gc3RhbGVGbG9hdCAmJiAhaG9zdDIuY2hpbGRyZW4ubGVuZ3RoKSBob3N0Mi5yZW1vdmUoKTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIGlmICghZG9jdW1lbnQuYm9keSkgeyBzZXRUaW1lb3V0KCgpID0+IGNyZWF0ZVVJKHNob3dOb3cpLCAxODApOyByZXR1cm47IH0KICAgIGxldCB1aVN0eWxlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXVpLXN0eWxlJyk7CiAgICBpZiAoIXVpU3R5bGUpIHsKICAgICAgdWlTdHlsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICAgIHVpU3R5bGUuaWQgPSAndGwtdWktc3R5bGUnOwogICAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKHVpU3R5bGUpOwogICAgfQogICAgdWlTdHlsZS50ZXh0Q29udGVudCA9IGdldE1haW5VSVN0eWxlcygpOwogICAgY29uc3Qga2V5VHlwZSA9IEtFWV9TVEFUVVMudHlwZSB8fCBfc0xTLmdldChMU19UWVBFKSB8fCAnVEhVT05HJzsKICAgIGNvbnN0IGtleVR5cGVVcCA9IGtleVR5cGUudG9VcHBlckNhc2UoKTsKICAgIGNvbnN0IGJhZGdlQ2xhc3MgPSBrZXlUeXBlVXAgPT09ICdVTkxJTUlURUQnID8gJ3RsLWJhZGdlIHVubGltaXRlZCcgOiBrZXlUeXBlVXAgPT09ICdQUkVNSVVNJyB8fCBrZXlUeXBlVXAgPT09ICdWSVAnID8gJ3RsLWJhZGdlIHZpcCcgOiAndGwtYmFkZ2UnOwogICAgY29uc3QgYmFkZ2VJY29uID0ga2V5VHlwZVVwID09PSAnVU5MSU1JVEVEJyA/ICfwn5SlIFVOTElNSVRFRCcgOiBrZXlUeXBlVXAgPT09ICdQUkVNSVVNJyB8fCBrZXlUeXBlVXAgPT09ICdWSVAnID8gJ/Cfko4gUFJFTUlVTScgOiAn8J+UkSBUSMav4bucTkcnOwogICAgY29uc3QgZXhwU3RyID0gKCgpID0+IHsKICAgICAgY29uc3QgZSA9IF9zTFMuZ2V0KExTX0VYUCk7CiAgICAgIGlmICghZSkgcmV0dXJuICcnOwogICAgICBjb25zdCBkID0gbmV3IERhdGUoZSk7CiAgICAgIHJldHVybiBpc05hTihkKSA/ICcnIDogYCAoZXhwOiAke2QudG9Mb2NhbGVEYXRlU3RyaW5nKCd2aS1WTicpfSlgOwogICAgfSkoKTsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICBjb25zdCB3cmFwID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICB3cmFwLmlubmVySFRNTCA9IGAKICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtZmxvYXRCdG4iIGFyaWEtbGFiZWw9IkdPRCBNT0RFIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwYXRoIGQ9Ik0xMyAyIDMgMTRoOWwtMSA4IDEwLTEyaC05bDEtOHoiLz48L3N2Zz48L2J1dHRvbj4KICAgICAgICAgICAgPGRpdiBpZD0idGwtcGFuZWwiIGNsYXNzPSJoaWRkZW4iPgogICAgICAgICAgICAgICAgJHt0Yy5wYW5lbEV4dHJhIHx8ICcnfQogICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtcC1oZWFkZXIiPgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXAtYnJhbmQiPgogICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0idGwtYnJhbmQtaWNvbiI+8J+agDwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXAtbmFtZSI+VEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gR09EIE1PREU8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSIke2JhZGdlQ2xhc3N9Ij4ke2JhZGdlSWNvbn08L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtaGRyLXJpZ2h0Ij4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtc2V0dGluZ3NCdG4iIHRpdGxlPSJRdeG6o24gbMO9IGtleSIgYXJpYS1sYWJlbD0iUXXhuqNuIGzDvSBrZXkiPjxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PGNpcmNsZSBjeD0iMTIiIGN5PSIxMiIgcj0iMyIvPjxwYXRoIGQ9Ik0xOS40IDE1YTEuNjUgMS42NSAwIDAgMCAuMzMgMS44MmwuMDYuMDZhMiAyIDAgMSAxLTIuODMgMi44M2wtLjA2LS4wNmExLjY1IDEuNjUgMCAwIDAtMS44Mi0uMzMgMS42NSAxLjY1IDAgMCAwLTEgMS41MVYyMWEyIDIgMCAwIDEtNCAwdi0uMDlBMS42NSAxLjY1IDAgMCAwIDkgMTkuNGExLjY1IDEuNjUgMCAwIDAtMS44Mi4zM2wtLjA2LjA2YTIgMiAwIDEgMS0yLjgzLTIuODNsLjA2LS4wNmExLjY1IDEuNjUgMCAwIDAgLjMzLTEuODIgMS42NSAxLjY1IDAgMCAwLTEuNTEtMUgzYTIgMiAwIDAgMSAwLTRoLjA5QTEuNjUgMS42NSAwIDAgMCA0LjYgOWExLjY1IDEuNjUgMCAwIDAtLjMzLTEuODJsLS4wNi0uMDZhMiAyIDAgMSAxIDIuODMtMi44M2wuMDYuMDZhMS42NSAxLjY1IDAgMCAwIDEuODIuMzNIOWExLjY1IDEuNjUgMCAwIDAgMS0xLjUxVjNhMiAyIDAgMCAxIDQgMHYuMDlhMS42NSAxLjY1IDAgMCAwIDEgMS41MSAxLjY1IDEuNjUgMCAwIDAgMS44Mi0uMzNsLjA2LS4wNmEyIDIgMCAxIDEgMi44MyAyLjgzbC0uMDYuMDZhMS42NSAxLjY1IDAgMCAwLS4zMyAxLjgyVjlhMS42NSAxLjY1IDAgMCAwIDEuNTEgMUgyMWEyIDIgMCAwIDEgMCA0aC0uMDlhMS42NSAxLjY1IDAgMCAwLTEuNTEgMXoiLz48L3N2Zz48L2J1dHRvbj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWRpdmlkZXIiPjwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtY2xvc2VCdG4iIGFyaWEtbGFiZWw9IsSQw7NuZyI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMTggNiA2IDE4Ii8+PHBhdGggZD0ibTYgNiAxMiAxMiIvPjwvc3ZnPjwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1zbyIgY2xhc3M9ImhpZGRlbiI+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28taGRyIj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXNvLXRpdGxlIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxjaXJjbGUgY3g9IjcuNSIgY3k9IjE1LjUiIHI9IjUuNSIvPjxwYXRoIGQ9Im0yMSAyLTkuNiA5LjYiLz48cGF0aCBkPSJtMTUuNSA3LjUgMyAzTDIyIDdsLTMtMyIvPjwvc3ZnPiBRVeG6ok4gTMOdIEtFWTwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtc29DbG9zZSIgYXJpYS1sYWJlbD0ixJDDs25nIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwYXRoIGQ9Ik0xOCA2IDYgMTgiLz48cGF0aCBkPSJtNiA2IDEyIDEyIi8+PC9zdmc+PC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tYm9keSI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWxibCI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48Y2lyY2xlIGN4PSI3LjUiIGN5PSIxNS41IiByPSI1LjUiLz48cGF0aCBkPSJtMjEgMi05LjYgOS42Ii8+PHBhdGggZD0ibTE1LjUgNy41IDMgM0wyMiA3bC0zLTMiLz48L3N2Zz4gUXXhuqNuIGzDvSBrZXk8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtY2hhbmdlLWtleSIgaWQ9InRsLWNoYW5nZUtleSI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMyAxMmE5IDkgMCAwIDEgOS05IDkuNzUgOS43NSAwIDAgMSA2Ljc0IDIuNzRMMjEgOCIvPjxwYXRoIGQ9Ik0yMSAzdjVoLTUiLz48cGF0aCBkPSJNMjEgMTJhOSA5IDAgMCAxLTkgOSA5Ljc1IDkuNzUgMCAwIDEtNi43NC0yLjc0TDMgMTYiLz48cGF0aCBkPSJNOCAxNkgzdjUiLz48L3N2Zz4gxJDhu5RJIEtFWTwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1oaW50IiBzdHlsZT0ibWFyZ2luLXRvcDo0cHg7Ij5Yb8OhIGtleSBoaeG7h24gdOG6oWkgdsOgIHF1YXkgduG7gSBtw6BuIGjDrG5oIMSRxINuZyBuaOG6rXA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtdGFiQmFyIj4KICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0bC10YWIgYWN0aXZlIiBkYXRhLXBhbmU9ImZ1bmMiIHRpdGxlPSJDaOG7qWMgbsSDbmciIGFyaWEtbGFiZWw9IkNo4bupYyBuxINuZyI+PC9idXR0b24+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXBhbmUiIGlkPSJ0bC1wYW5lLWZ1bmMiPgogICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtYm9keSI+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0icGFuZWwtbGVmdCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InNlY3QtdGl0bGUiPjxzdmcgY2xhc3M9InRsLWljbyIgdmlld0JveD0iMCAwIDI0IDI0IiBhcmlhLWhpZGRlbj0idHJ1ZSI+PHBhdGggZD0iTTEzIDIgMyAxNGg5bC0xIDggMTAtMTJoLTlsMS04eiIvPjwvc3ZnPiBUcuG6oW5nIHRow6FpIGjhu4cgdGjhu5FuZzwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0dXMtcm93Ij48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwYXRoIGQ9Ik0yMCA2IDkgMTdsLTUtNSIvPjwvc3ZnPiBO4bqhcCBk4buvIGxp4buHdTombmJzcDs8c3BhbiBpZD0idGwtcWNvdW50IiBzdHlsZT0iY29sb3I6IzM0ZDM5OTtmb250LXdlaWdodDo3MDA7Ij4wPC9zcGFuPiZuYnNwO2PDonU8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic3RhdHVzLXJvdyI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48Y2lyY2xlIGN4PSIxMSIgY3k9IjExIiByPSI4Ii8+PHBhdGggZD0ibTIxIDIxLTQuMy00LjMiLz48L3N2Zz4gQ2jhur8gxJHhu5k6Jm5ic3A7PHNwYW4gaWQ9InRsLW1vZGUtZGV0ZWN0ZWQiIHN0eWxlPSJjb2xvcjoke3RjLmMxfTtmb250LXdlaWdodDo3MDA7Ij5QUkFDVElDRTwvc3Bhbj48L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic3RhdHVzLXJvdyI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cmVjdCB3aWR0aD0iMTgiIGhlaWdodD0iMTEiIHg9IjMiIHk9IjExIiByeD0iMiIgcnk9IjIiLz48cGF0aCBkPSJNNyAxMVY3YTUgNSAwIDAgMSAxMCAwdjQiLz48L3N2Zz4gS2V5OiZuYnNwOzxzcGFuIHN0eWxlPSJjb2xvcjojZmJiZjI0OyI+JHtrZXlUeXBlfTwvc3Bhbj4ke2V4cFN0cn08L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY29uc29sZS13cmFwIiBpZD0idGwtbG9nYm94Ij48L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJwYW5lbC1yaWdodCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtZ3JvdXAiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1sYWJlbCI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48Y2lyY2xlIGN4PSIxMiIgY3k9IjEyIiByPSIzIi8+PHBhdGggZD0iTTE5LjQgMTVhMS42NSAxLjY1IDAgMCAwIC4zMyAxLjgybC4wNi4wNmEyIDIgMCAxIDEtMi44MyAyLjgzbC0uMDYtLjA2YTEuNjUgMS42NSAwIDAgMC0xLjgyLS4zMyAxLjY1IDEuNjUgMCAwIDAtMSAxLjUxVjIxYTIgMiAwIDAgMS00IDB2LS4wOUExLjY1IDEuNjUgMCAwIDAgOSAxOS40YTEuNjUgMS42NSAwIDAgMC0xLjgyLjMzbC0uMDYuMDZhMiAyIDAgMSAxLTIuODMtMi44M2wuMDYtLjA2YTEuNjUgMS42NSAwIDAgMCAuMzMtMS44MiAxLjY1IDEuNjUgMCAwIDAtMS41MS0xSDNhMiAyIDAgMCAxIDAtNGguMDlBMS42NSAxLjY1IDAgMCAwIDQuNiA5YTEuNjUgMS42NSAwIDAgMC0uMzMtMS44MmwtLjA2LS4wNmEyIDIgMCAxIDEgMi44My0yLjgzbC4wNi4wNmExLjY1IDEuNjUgMCAwIDAgMS44Mi4zM0g5YTEuNjUgMS42NSAwIDAgMCAxLTEuNTFWM2EyIDIgMCAwIDEgNCAwdi4wOWExLjY1IDEuNjUgMCAwIDAgMSAxLjUxIDEuNjUgMS42NSAwIDAgMCAxLjgyLS4zM2wuMDYtLjA2YTIgMiAwIDEgMSAyLjgzIDIuODNsLS4wNi4wNmExLjY1IDEuNjUgMCAwIDAtLjMzIDEuODJWOWExLjY1IDEuNjUgMCAwIDAgMS41MSAxSDIxYTIgMiAwIDAgMSAwIDRoLS4wOWExLjY1IDEuNjUgMCAwIDAtMS41MSAxeiIvPjwvc3ZnPiBDaOG6vyDEkeG7mSB2xrDhu6N0IHLDoG88L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtcm93Ij4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0iY3RybC1yb3ctaWNvbiI+PHN2ZyBjbGFzcz0idGwtaWNvIiB2aWV3Qm94PSIwIDAgMjQgMjQiIGFyaWEtaGlkZGVuPSJ0cnVlIj48cGF0aCBkPSJNMjIgMTAgMTIgNSAyIDEwbDEwIDUgMTAtNVoiLz48cGF0aCBkPSJNNiAxMnY1YzAgMSAyIDMgNiAzczYtMiA2LTN2LTUiLz48L3N2Zz48L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPHNlbGVjdCBpZD0idGwtbW9kZVNlbGVjdCI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9InByYWN0aWNlIj5MdXnhu4duIFThuq1wPC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9ImV4YW0iIHNlbGVjdGVkPktp4buDbSBUcmE8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0idmlkZW8iPlZpZGVvIFF1aXo8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L3NlbGVjdD4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1ncm91cCI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWxhYmVsIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTIiIHI9IjEwIi8+PHBvbHlsaW5lIHBvaW50cz0iMTIgNiAxMiAxMiAxNiAxNCIvPjwvc3ZnPiBUaOG7nWkgZ2lhbiBsw6BtIGLDoGkgKHBow7p0KTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJjdHJsLXJvdy1pY29uIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTMiIHI9IjgiLz48cGF0aCBkPSJNMTIgOXY0bDIgMiIvPjxwYXRoIGQ9Ik01IDMgMiA2Ii8+PHBhdGggZD0ibTIyIDYtMy0zIi8+PC9zdmc+PC9zcGFuPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJudW1iZXIiIHN0ZXA9IjAuMDEiIGNsYXNzPSJnb2QtaW5wdXQiIGlkPSJ0bC1nb2QtdGltZSIKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgcGxhY2Vob2xkZXI9IlThu7EgcmFuZG9tIDEw4oCTMzAgcGjDunQga2hpIGNoxrBhIG5o4bqtcCDCtyBuaOG6rXAgdGF5IMSR4buDIHTDuXkgY2jhu4luaCAodmQgMjUuMzAgPSAyNXAzMHMpIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1ncm91cCI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWxhYmVsIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTIiIHI9IjEwIi8+PGNpcmNsZSBjeD0iMTIiIGN5PSIxMiIgcj0iNiIvPjxjaXJjbGUgY3g9IjEyIiBjeT0iMTIiIHI9IjIiLz48L3N2Zz4gxJBp4buDbSBt4bulYyB0acOqdTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJjdHJsLXJvdy1pY29uIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwb2x5Z29uIHBvaW50cz0iMTIgMiAxNS4wOSA4LjI2IDIyIDkuMjcgMTcgMTQuMTQgMTguMTggMjEuMDIgMTIgMTcuNzcgNS44MiAyMS4wMiA3IDE0LjE0IDIgOS4yNyA4LjkxIDguMjYgMTIgMiIvPjwvc3ZnPjwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8c2VsZWN0IGlkPSJ0bC1nb2QtdGFyZ2V0LXNjb3JlIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iNyI+N8SRPC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IjgiPjjEkTwvb3B0aW9uPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSI5Ij45xJE8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iMTAiIHNlbGVjdGVkPjEwxJE8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L3NlbGVjdD4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0icGFuZWwtYWN0aW9uIj4KICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1maXJlQnRuIj48c3ZnIGNsYXNzPSJ0bC1pY28iIHZpZXdCb3g9IjAgMCAyNCAyNCIgYXJpYS1oaWRkZW49InRydWUiPjxwb2x5Z29uIHBvaW50cz0iNiAzIDIwIDEyIDYgMjEgNiAzIi8+PC9zdmc+IENIVeG6qE4gQuG7iiAxMCDEkEnhu4JNPC9idXR0b24+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtcC1mb290ZXIiIGNsYXNzPSJmb290ZXIiPgogICAgICAgICAgICAgICAgICAgIDxzcGFuPkdPRCBNT0RFIC8vIE1BWCBTRUNVUkU8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtc3ZyV3JhcCIgc3R5bGU9ImRpc3BsYXk6bm9uZTthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjVweDsiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1zdnJEb3QiIHN0eWxlPSJ3aWR0aDo3cHg7aGVpZ2h0OjdweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOiMzOGJkZjg7Ym94LXNoYWRvdzowIDAgOXB4IHJnYmEoNTYsMTg5LDI0OCwwLjg1KTthbmltYXRpb246Y29ubkJsaW5rIDEuNHMgZWFzZS1pbi1vdXQgaW5maW5pdGU7Ij48L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gaWQ9InRsLXN2clN0YXR1cyIgc3R5bGU9ImNvbG9yOiMzOGJkZjg7Zm9udC13ZWlnaHQ6NjAwOyI+T25saW5lPC9zcGFuPgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKHdyYXApOwogICAgdHJ5IHsgX3N0YXJ0TG9nb1dhdGNoZXIoKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IF9zdGFydE9sbVN0YXRPYnNlcnZlcigpOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgX3NjaGVkdWxlQW5zRmlsZVJlc2N1ZSgpOyB9IGNhdGNoIChfKSB7fQogICAgY29uc3QgZmxvYXRCdG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGNvbnN0IHBhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICB0cnkgeyBmbG9hdEJ0bi5zdHlsZS5jb2xvciA9IChnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKS5maXJlVGV4dCkgfHwgJyNmZmZmZmYnOyB9IGNhdGNoIChfKSB7fQogICAgZmxvYXRCdG4ub25jbGljayA9ICgpID0+IHsgaWYgKF9mYk1vdmVkKSB7IF9mYk1vdmVkID0gZmFsc2U7IHJldHVybjsgfSB0cnkgeyBfbG9hZEZsb2F0TG9nbygpOyB9IGNhdGNoIChfKSB7fSBwYW5lbC5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nKTsgfTsKICAgIGxldCBfZmJEcmFnID0gbnVsbCwgX2ZiTW92ZWQgPSBmYWxzZTsKICAgIGZsb2F0QnRuLmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNlZG93bicsIGZ1bmN0aW9uIChlKSB7CiAgICAgIF9mYkRyYWcgPSB7IHg6IGUuY2xpZW50WCwgeTogZS5jbGllbnRZLCBsOiBmbG9hdEJ0bi5vZmZzZXRMZWZ0LCB0OiBmbG9hdEJ0bi5vZmZzZXRUb3AsIG1vdmVkOiBmYWxzZSB9OwogICAgfSk7CiAgICBmbG9hdEJ0bi5hZGRFdmVudExpc3RlbmVyKCd0b3VjaHN0YXJ0JywgZnVuY3Rpb24gKGUpIHsKICAgICAgY29uc3QgdCA9IGUudG91Y2hlcyAmJiBlLnRvdWNoZXNbMF07IGlmICghdCkgcmV0dXJuOwogICAgICBfZmJEcmFnID0geyB4OiB0LmNsaWVudFgsIHk6IHQuY2xpZW50WSwgbDogZmxvYXRCdG4ub2Zmc2V0TGVmdCwgdDogZmxvYXRCdG4ub2Zmc2V0VG9wLCBtb3ZlZDogZmFsc2UgfTsKICAgIH0sIHsgcGFzc2l2ZTogdHJ1ZSB9KTsKICAgIGZ1bmN0aW9uIF9mYk1vdmUoZSkgewogICAgICBpZiAoIV9mYkRyYWcpIHJldHVybjsKICAgICAgY29uc3QgcHQgPSBlLnRvdWNoZXMgPyBlLnRvdWNoZXNbMF0gOiBlOwogICAgICBjb25zdCBkeCA9IHB0LmNsaWVudFggLSBfZmJEcmFnLngsIGR5ID0gcHQuY2xpZW50WSAtIF9mYkRyYWcueTsKICAgICAgaWYgKE1hdGguYWJzKGR4KSArIE1hdGguYWJzKGR5KSA+IDUpIHsgX2ZiRHJhZy5tb3ZlZCA9IHRydWU7IF9mYk1vdmVkID0gdHJ1ZTsgfQogICAgICBpZiAoIV9mYkRyYWcubW92ZWQpIHJldHVybjsKICAgICAgZmxvYXRCdG4uc3R5bGUucmlnaHQgPSAnYXV0byc7CiAgICAgIGZsb2F0QnRuLnN0eWxlLmJvdHRvbSA9ICdhdXRvJzsKICAgICAgZmxvYXRCdG4uc3R5bGUubGVmdCA9IE1hdGgubWF4KDYsIE1hdGgubWluKHdpbmRvdy5pbm5lcldpZHRoIC0gNjIsIF9mYkRyYWcubCArIGR4KSkgKyAncHgnOwogICAgICBmbG9hdEJ0bi5zdHlsZS50b3AgPSBNYXRoLm1heCg2LCBNYXRoLm1pbih3aW5kb3cuaW5uZXJIZWlnaHQgLSA2MiwgX2ZiRHJhZy50ICsgZHkpKSArICdweCc7CiAgICAgIGlmIChlLmNhbmNlbGFibGUgJiYgZS50eXBlID09PSAndG91Y2htb3ZlJykgZS5wcmV2ZW50RGVmYXVsdCgpOwogICAgfQogICAgZnVuY3Rpb24gX2ZiRW5kKCkgeyBfZmJEcmFnID0gbnVsbDsgfQogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vtb3ZlJywgX2ZiTW92ZSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCd0b3VjaG1vdmUnLCBfZmJNb3ZlLCB7IHBhc3NpdmU6IGZhbHNlIH0pOwogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2V1cCcsIF9mYkVuZCk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCd0b3VjaGVuZCcsIF9mYkVuZCk7CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtY2xvc2VCdG4nKS5vbmNsaWNrID0gKCkgPT4gewogICAgICBwYW5lbC5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgY29uc3Qgc28gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc28nKTsKICAgICAgaWYgKHNvKSBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgIH07CiAgICBjb25zdCB0YWJCdG5zID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnRsLXRhYicpOwogICAgdGFiQnRucy5mb3JFYWNoKGZ1bmN0aW9uIChiKSB7CiAgICAgIGIuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCBmdW5jdGlvbiAoKSB7CiAgICAgICAgdGFiQnRucy5mb3JFYWNoKGZ1bmN0aW9uICh4KSB7IHguY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgeCA9PT0gYik7IH0pOwogICAgICAgIFsnZnVuYyddLmZvckVhY2goZnVuY3Rpb24gKHApIHsKICAgICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmUtJyArIHApOwogICAgICAgICAgaWYgKGVsKSBlbC5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nLCBwICE9PSBiLmRhdGFzZXQucGFuZSk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgfSk7CiAgICBjb25zdCBoZHIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcC1oZWFkZXInKTsKICAgIGxldCBpc0RyYWdnaW5nID0gZmFsc2UsIHN0YXJ0WCA9IDAsIHN0YXJ0WSA9IDAsIGluaXRMZWZ0ID0gMCwgaW5pdFRvcCA9IDA7CiAgICBpZiAoaGRyKSB7CiAgICAgIGhkci5hZGRFdmVudExpc3RlbmVyKCdtb3VzZWRvd24nLCBlID0+IHsKICAgICAgICBpZiAoZS50YXJnZXQuaWQgPT09ICd0bC1jbG9zZUJ0bicgfHwgZS50YXJnZXQuaWQgPT09ICd0bC1zZXR0aW5nc0J0bicpIHJldHVybjsKICAgICAgICBpc0RyYWdnaW5nID0gdHJ1ZTsKICAgICAgICBzdGFydFggPSBlLmNsaWVudFg7CiAgICAgICAgc3RhcnRZID0gZS5jbGllbnRZOwogICAgICAgIGNvbnN0IHIgPSBwYW5lbC5nZXRCb3VuZGluZ0NsaWVudFJlY3QoKTsKICAgICAgICBpbml0TGVmdCA9IHIubGVmdDsKICAgICAgICBpbml0VG9wID0gci50b3A7CiAgICAgIH0pOwogICAgICBoZHIuYWRkRXZlbnRMaXN0ZW5lcigndG91Y2hzdGFydCcsIGUgPT4gewogICAgICAgIGNvbnN0IHQgPSBlLnRvdWNoZXMgJiYgZS50b3VjaGVzWzBdOwogICAgICAgIGlmICghdCB8fCBlLnRhcmdldC5pZCA9PT0gJ3RsLWNsb3NlQnRuJyB8fCBlLnRhcmdldC5pZCA9PT0gJ3RsLXNldHRpbmdzQnRuJykgcmV0dXJuOwogICAgICAgIGlzRHJhZ2dpbmcgPSB0cnVlOwogICAgICAgIHN0YXJ0WCA9IHQuY2xpZW50WDsKICAgICAgICBzdGFydFkgPSB0LmNsaWVudFk7CiAgICAgICAgY29uc3QgciA9IHBhbmVsLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgICAgIGluaXRMZWZ0ID0gci5sZWZ0OwogICAgICAgIGluaXRUb3AgPSByLnRvcDsKICAgICAgfSwgeyBwYXNzaXZlOiB0cnVlIH0pOwogICAgfQogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcigndG91Y2htb3ZlJywgZSA9PiB7CiAgICAgIGlmICghaXNEcmFnZ2luZykgcmV0dXJuOwogICAgICBjb25zdCB0ID0gZS50b3VjaGVzICYmIGUudG91Y2hlc1swXTsKICAgICAgaWYgKCF0KSByZXR1cm47CiAgICAgIHBhbmVsLnN0eWxlLmxlZnQgPSBpbml0TGVmdCArIHQuY2xpZW50WCAtIHN0YXJ0WCArICdweCc7CiAgICAgIHBhbmVsLnN0eWxlLnRvcCA9IGluaXRUb3AgKyB0LmNsaWVudFkgLSBzdGFydFkgKyAncHgnOwogICAgICBwYW5lbC5zdHlsZS50cmFuc2Zvcm0gPSAnbm9uZSc7CiAgICB9LCB7IHBhc3NpdmU6IHRydWUgfSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCd0b3VjaGVuZCcsICgpID0+IHsgaXNEcmFnZ2luZyA9IGZhbHNlOyB9KTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNlbW92ZScsIGUgPT4gewogICAgICBpZiAoIWlzRHJhZ2dpbmcpIHJldHVybjsKICAgICAgcGFuZWwuc3R5bGUubGVmdCA9IGluaXRMZWZ0ICsgZS5jbGllbnRYIC0gc3RhcnRYICsgJ3B4JzsKICAgICAgcGFuZWwuc3R5bGUudG9wID0gaW5pdFRvcCArIGUuY2xpZW50WSAtIHN0YXJ0WSArICdweCc7CiAgICAgIHBhbmVsLnN0eWxlLnRyYW5zZm9ybSA9ICdub25lJzsKICAgIH0pOwogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2V1cCcsICgpID0+IHsKICAgICAgaXNEcmFnZ2luZyA9IGZhbHNlOwogICAgfSk7CiAgICBjb25zdCBzbyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zbycpOwogICAgY29uc3Qgc2V0dGluZ3NCdG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc2V0dGluZ3NCdG4nKTsKICAgIGNvbnN0IHNvQ2xvc2UgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc29DbG9zZScpOwogICAgaWYgKHNldHRpbmdzQnRuICYmIHNvKSB7CiAgICAgIHNldHRpbmdzQnRuLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgICAgY29uc3QgaXNPcGVuID0gIXNvLmNsYXNzTGlzdC5jb250YWlucygnaGlkZGVuJyk7CiAgICAgICAgc28uY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZGVuJyk7CiAgICAgICAgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgIWlzT3Blbik7CiAgICAgIH07CiAgICB9CiAgICBpZiAoc29DbG9zZSkgewogICAgICBzb0Nsb3NlLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgICAgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgICAgaWYgKHNldHRpbmdzQnRuKSBzZXR0aW5nc0J0bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICAgICAgfTsKICAgIH0KICAgIGNvbnN0IG1vZGVTZWxlY3QgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZVNlbGVjdCcpOwogICAgY29uc3QgZGV0ZWN0ZWRNb2RlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGUtZGV0ZWN0ZWQnKTsKICAgIGlmIChtb2RlU2VsZWN0KSB7CiAgICAgIG1vZGVTZWxlY3QuYWRkRXZlbnRMaXN0ZW5lcignY2hhbmdlJywgZnVuY3Rpb24oKSB7CiAgICAgICAgaWYgKGRldGVjdGVkTW9kZSkgZGV0ZWN0ZWRNb2RlLnRleHRDb250ZW50ID0gdGhpcy52YWx1ZS50b1VwcGVyQ2FzZSgpOwogICAgICB9KTsKICAgIH0KICAgIHZhciBfZ29kVGltZUN1c3RvbSA9IGZhbHNlOwogICAgZnVuY3Rpb24gX3JhbmRFeGFtVGltZSgpIHsgdmFyIG0gPSAxMCArIE1hdGguZmxvb3IoTWF0aC5yYW5kb20oKSAqIDIxKTsgdmFyIHNlYyA9IE1hdGguZmxvb3IoTWF0aC5yYW5kb20oKSAqIDYwKTsgcmV0dXJuIG0gKyAnLicgKyBTdHJpbmcoc2VjKS5wYWRTdGFydCgyLCAnMCcpOyB9IAogICAgZnVuY3Rpb24gX3N5bmNHb2RUaW1lQXV0bygpIHsKICAgICAgdmFyIGlucCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGltZScpOwogICAgICBpZiAoIWlucCB8fCBfZ29kVGltZUN1c3RvbSkgcmV0dXJuOwogICAgICBpbnAudmFsdWUgPSBfcmFuZEV4YW1UaW1lKCk7CiAgICAgIHRyeSB7IHdpbmRvdy5fX3RsR29kVGltZUN1c3RvbSA9IGZhbHNlOyB9IGNhdGNoIChfKSB7fQogICAgfQogICAgdmFyIF9nb2RUaW1lRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRpbWUnKTsKICAgIGlmIChfZ29kVGltZUVsKSB7CiAgICAgIFsnaW5wdXQnLCAnY2hhbmdlJywgJ2JsdXInLCAncGFzdGUnLCAna2V5ZG93biddLmZvckVhY2goZnVuY3Rpb24oZXYpIHsKICAgICAgICBfZ29kVGltZUVsLmFkZEV2ZW50TGlzdGVuZXIoZXYsIGZ1bmN0aW9uKCkgewogICAgICAgICAgX2dvZFRpbWVDdXN0b20gPSB0cnVlOwogICAgICAgICAgdHJ5IHsgd2luZG93Ll9fdGxHb2RUaW1lQ3VzdG9tID0gdHJ1ZTsgfSBjYXRjaCAoXykge30KICAgICAgICB9KTsKICAgICAgfSk7CiAgICAgIF9zeW5jR29kVGltZUF1dG8oKTsKICAgIH0KICAgIGFzeW5jIGZ1bmN0aW9uIGZvcmNlRmV0Y2hRdWVzdGlvbnMoKSB7CiAgICAgIHRyeSB7CiAgICAgICAgZm9yY2VHZXRNZXRhKCk7CiAgICAgICAgY29uc3QgVVcgPSB0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJyA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgIGlmIChBcnJheS5pc0FycmF5KGJ1ZikpIHsKICAgICAgICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCBidWYubGVuZ3RoOyBpKyspIHsKICAgICAgICAgICAgICBjb25zdCBpdCA9IGJ1ZltpXTsKICAgICAgICAgICAgICBpZiAoaXQgJiYgaXQudXJsICYmIGl0LnRleHQpIHsKICAgICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKGl0LnVybCwgaXQudGV4dCk7CiAgICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSB7IHRyeSB7IHJlc2N1ZUFuc0ZpbGVSZXF1ZXN0KCk7IH0gY2F0Y2ggKF8pIHt9IHJldHVybiB0cnVlOyB9CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IHJlc0xpc3QgPSAodHlwZW9mIHBlcmZvcm1hbmNlICE9PSAndW5kZWZpbmVkJyAmJiBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlKSA/IHBlcmZvcm1hbmNlLmdldEVudHJpZXNCeVR5cGUoJ3Jlc291cmNlJykgOiBbXTsKICAgICAgICAgIGZvciAobGV0IHJpID0gMDsgcmkgPCByZXNMaXN0Lmxlbmd0aDsgcmkrKykgewogICAgICAgICAgICBjb25zdCB1ID0gcmVzTGlzdFtyaV0ubmFtZSB8fCAnJzsKICAgICAgICAgICAgaWYgKCF1IHx8IHUuaW5kZXhPZihTRVJWRVJfQkFTRSkgIT09IC0xKSBjb250aW51ZTsKICAgICAgICAgICAgaWYgKCEodS5pbmRleE9mKCdnZXQtcXVlc3Rpb24nKSAhPT0gLTEgfHwgdS5pbmRleE9mKCdnZXQtdGVzdCcpICE9PSAtMSB8fCBBUElfS0VZV09SRFMuc29tZShrID0+IHUuaW5kZXhPZihrKSAhPT0gLTEpKSkgY29udGludWU7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgY29uc3QgcjIgPSBhd2FpdCBmZXRjaCh1LCB7IGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsIGNhY2hlOiAnbm8tY2FjaGUnIH0pOwogICAgICAgICAgICAgIGlmIChyMiAmJiByMi5vaykgewogICAgICAgICAgICAgICAgY29uc3QgdDIgPSBhd2FpdCByMi50ZXh0KCk7CiAgICAgICAgICAgICAgICB0cnkgeyBoYW5kbGVSYXdSZXNwb25zZSh1LCB0Mik7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHsgdHJ5IHsgcmVzY3VlQW5zRmlsZVJlcXVlc3QoKTsgfSBjYXRjaCAoXykge30gcmV0dXJuIHRydWU7IH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIGNvbnN0IGxhc3QgPSBVVy5fX3RsX2xhc3RfcXJlcTsKICAgICAgICBpZiAobGFzdCAmJiBsYXN0LnVybCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgY29uc3QgZm9wdHMgPSB7CiAgICAgICAgICAgICAgbWV0aG9kOiBsYXN0Lm1ldGhvZCB8fCAnR0VUJywKICAgICAgICAgICAgICBjcmVkZW50aWFsczogJ2luY2x1ZGUnLAogICAgICAgICAgICAgIGNhY2hlOiAnbm8tY2FjaGUnCiAgICAgICAgICAgIH07CiAgICAgICAgICAgIGlmIChsYXN0LmJvZHkgJiYgKGxhc3QubWV0aG9kIHx8ICdHRVQnKS50b1VwcGVyQ2FzZSgpICE9PSAnR0VUJykgewogICAgICAgICAgICAgIGZvcHRzLmhlYWRlcnMgPSB7CiAgICAgICAgICAgICAgICAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZDsgY2hhcnNldD1VVEYtOCcsCiAgICAgICAgICAgICAgICAnWC1SZXF1ZXN0ZWQtV2l0aCc6ICdYTUxIdHRwUmVxdWVzdCcKICAgICAgICAgICAgICB9OwogICAgICAgICAgICAgIGZvcHRzLmJvZHkgPSBsYXN0LmJvZHk7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgY29uc3QgcmVzID0gYXdhaXQgZmV0Y2gobGFzdC51cmwsIGZvcHRzKTsKICAgICAgICAgICAgaWYgKHJlcy5vaykgewogICAgICAgICAgICAgIGNvbnN0IHR4dCA9IGF3YWl0IHJlcy50ZXh0KCk7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKGxhc3QudXJsLCB0eHQpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICAgICAgY29uc29sZS53YXJuKCdbVExdIHJlcGxheSBmYWlsJywgZSk7CiAgICAgICAgICB9CiAgICAgICAgfQogICAgICAgIHJldHVybiBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMDsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIHJldHVybiBmYWxzZTsKICAgICAgfQogICAgfQogICAgZnVuY3Rpb24gX2FwcGx5RXhhbVRpbWUoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBpbnAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgidGwtZ29kLXRpbWUiKTsKICAgICAgaWYgKCFpbnApIHJldHVybjsKICAgICAgY29uc3QgbW9kZUVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLW1vZGVTZWxlY3QiKTsKICAgICAgY29uc3QgbW9kZSA9IG1vZGVFbCA/IG1vZGVFbC52YWx1ZSA6ICJleGFtIjsKICAgICAgaWYgKCFfZ29kVGltZUN1c3RvbSAmJiAhU3RyaW5nKGlucC52YWx1ZSB8fCAiIikudHJpbSgpKSBfc3luY0dvZFRpbWVBdXRvKCk7CiAgICAgIGNvbnN0IHMgPSBTdHJpbmcoaW5wLnZhbHVlIHx8ICIiKS50cmltKCkgfHwgIjEwLjAwIjsKICAgICAgY29uc3QgcGFydHMgPSBzLnNwbGl0KC9bLjpdLyk7CiAgICAgIGNvbnN0IG1pbnMgPSBwYXJzZUludChwYXJ0c1swXSkgfHwgMDsKICAgICAgbGV0IHNlY3MgPSBwYXJzZUludChwYXJ0c1sxXSB8fCAiMCIpOyBpZiAoaXNOYU4oc2VjcykpIHNlY3MgPSAwOwogICAgICBjb25zdCB0b3RhbCA9IE1hdGgubWF4KDMwLCBtaW5zICogNjAgKyBzZWNzKTsKICAgICAgdHJ5IHsgd2luZG93LnRvdGFsX3RpbWUgPSB0b3RhbDsgfSBjYXRjaCAoXykge30KICAgICAgY29uc3QgbW0gPSBTdHJpbmcoTWF0aC5mbG9vcih0b3RhbCAvIDYwKSkucGFkU3RhcnQoMiwgIjAiKTsKICAgICAgY29uc3Qgc3MgPSBTdHJpbmcodG90YWwgJSA2MCkucGFkU3RhcnQoMiwgIjAiKTsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgiLnRpbWUtY291bnRkb3duLFtjbGFzcyo9Y291bnRkb3duXSxbaWQqPWNvdW50ZG93bl0sW2NsYXNzKj10aW1lcl0sI3RpbWUtbGVmdCwjZXhhbS10aW1lciIpLmZvckVhY2goZnVuY3Rpb24oZWwpIHsKICAgICAgICBpZiAoZWwgJiYgZWwudGV4dENvbnRlbnQgJiYgL1xkezEsMn06XGR7Mn0vLnRlc3QoZWwudGV4dENvbnRlbnQpKSBlbC50ZXh0Q29udGVudCA9IG1tICsgIjoiICsgc3M7CiAgICAgIH0pOwogICAgICBhZGRMb2coIuKPse+4jyDEkOG6t3QgdGjhu51pIGdpYW4gbMOgbSBiw6BpOiAiICsgbWlucyArICIgcGjDunQgIiArIHNlY3MgKyAiIGdpw6J5ICgiICsgbW0gKyAiOiIgKyBzcyArICIpLiIsICJpbmZvIik7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBjb25zdCBmaXJlQnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZpcmVCdG4nKTsKICAgIGZ1bmN0aW9uIF90Z3RTY29yZVZhbCgpewogICAgICB0cnkgewogICAgICAgIHZhciBfZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRhcmdldC1zY29yZScpOwogICAgICAgIHZhciBfdiA9IF9lbCA/IHBhcnNlRmxvYXQoX2VsLnZhbHVlKSA6IDEwOwogICAgICAgIGlmICghaXNGaW5pdGUoX3YpKSBfdiA9IDEwOwogICAgICAgIHJldHVybiBNYXRoLm1pbigxMCwgTWF0aC5tYXgoNywgX3YpKTsKICAgICAgfSBjYXRjaCAoXykgeyByZXR1cm4gMTA7IH0KICAgIH0KICAgIGZ1bmN0aW9uIHVwZGF0ZUZpcmVMYWJlbCgpewogICAgICBpZiAoIWZpcmVCdG4pIHJldHVybjsKICAgICAgdHJ5IHsgZmlyZUJ0bi5zdHlsZS5jb2xvciA9IChnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKS5maXJlVGV4dCkgfHwgJyNmZmZmZmYnOyBmaXJlQnRuLnN0eWxlLnRleHRTaGFkb3cgPSAnMCAxcHggNHB4IHJnYmEoMCwwLDAsMC40MiknOyB9IGNhdGNoIChfKSB7fQogICAgICB2YXIgX3YgPSBfdGd0U2NvcmVWYWwoKTsKICAgICAgaWYgKCFpc1ByZW1pdW1LZXkoKSkgewogICAgICAgIGZpcmVCdG4uaW5uZXJIVE1MID0gJ/CflJIgQ0hV4bqoTiBC4buKOEkgJyArIF92ICsgJyDEkEnhu4JNIChDSOG7jiBQUkVNSVVNKSc7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmICghZmlyZUJ0bi5kaXNhYmxlZCkgZmlyZUJ0bi50ZXh0Q29udGVudCA9ICfwn5KlIENIVeG6qE4gQuG7ijhJICcgKyBfdiArICcgxJBJ4buCTSc7CiAgICB9CiAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICBmaXJlQnRuLnN0eWxlLmJhY2tncm91bmQgPSAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjNDQ0LCM2NjYpJzsKICAgICAgZmlyZUJ0bi5zdHlsZS5jdXJzb3IgPSAnbm90LWFsbG93ZWQnOwogICAgICBmaXJlQnRuLnN0eWxlLm9wYWNpdHkgPSAnMC42JzsKICAgICAgZmlyZUJ0bi50aXRsZSA9ICdDaOG7qWMgbsSDbmcgbsOgeSBjaOG7iSBkw6BuaCBjaG8ga2V5IFBSRU1JVU0uIExpw6puIGjhu4cgxJHhu4MgbsOibmcgY+G6pXAhJzsKICAgICAgZmlyZUJ0bi5vbmNsaWNrID0gZSA9PiB7CiAgICAgICAgZS5wcmV2ZW50RGVmYXVsdCgpOwogICAgICAgIGFkZExvZygn8J+UkiBDaOG7qWMgbsSDbmcgbsOgeSB5w6p1IGPhuqd1IGtleSBQUkVNSVVNIScsICdlcnInKTsKICAgICAgICBhZGRMb2coJ/Cfko4gTGnDqm4gaOG7hyBhZG1pbiDEkeG7gyBuw6JuZyBj4bqlcCBrZXkgUFJFTUlVTS4nLCAnd2FybicpOwogICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICBpY29uOiAn8J+UkicsCiAgICAgICAgICB0aXRsZTogJ1nDilUgQ+G6plUgS0VZIFBSRU1JVU0nLAogICAgICAgICAgbGluZXM6IFsgJ0No4bupYyBuxINuZyA8Yj4iQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk0iPC9iPiBjaOG7iSBkw6BuaCBjaG8ga2V5IFBSRU1JVU0hJywgYEtleSBj4bunYSBi4bqhbiBsw6Aga2V5IDxiPiR7KEtFWV9TVEFUVVMudHlwZSB8fCAnVEjGr+G7nE5HJykudG9VcHBlckNhc2UoKX08L2I+LmAsICfwn5KOIExpw6puIGjhu4cgYWRtaW4gxJHhu4MgbsOibmcgY+G6pXAgbMOqbiBQUkVNSVVNIScgXQogICAgICAgIH0pOwogICAgICB9OwogICAgfSBlbHNlIHsKICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgIGZpcmVCdG4ub25jbGljayA9IGFzeW5jICgpID0+IHsKICAgICAgICBhZGRMb2coJ/CflI0gxJDhu5NuZyBi4buZIGThu68gbGnhu4d1IHRow7QgdOG7qyBPTE0uLi4nLCAnaW5mbycpOwogICAgICAgIGF3YWl0IGZvcmNlRmV0Y2hRdWVzdGlvbnMoKTsKICAgICAgICBmb3JjZUdldE1ldGEoKTsKICAgICAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF91c2VyIHx8ICFTRVNTSU9OLm1ldGEuaWRfY2F0ZSkgewogICAgICAgICAgYWRkTG9nKCfinYwgQ2jGsGEgY8OzIElEIHVzZXIvY2F0ZSAodXNlcj0nICsgKFNFU1NJT04ubWV0YS5pZF91c2VyIHx8ICc/JykgKyAnLCBjYXRlPScgKyAoU0VTU0lPTi5tZXRhLmlkX2NhdGUgfHwgJz8nKSArICcpLiBIw6N5IEY1IGhv4bq3YyBjaOG7nSB04bqjaSB4b25nIGPDonUgaOG7j2kuJywgJ2VycicpOwogICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgaWNvbjogJ+KaoO+4jycsCiAgICAgICAgICAgIHRpdGxlOiAnVEhJ4bq+VSBE4buuIExJ4buGVScsCiAgICAgICAgICAgIGxpbmVzOiBbICdDaMawYSBuaOG6rW4gxJHGsOG7o2MgSUQgdMOgaSBraG/huqNuIC8gYsOgaSB04bqtcCB04burIHRyYW5nIE9MTS48YnI+VnVpIGzDsm5nIEY1IHRyYW5nLCDEkeG7o2kgZGFuaCBzw6FjaCBjw6J1IGjhu49pIG7huqFwIHhvbmcgcuG7k2kgYuG6pW0gbOG6oWkuJyBdCiAgICAgICAgICB9KTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPT09IDApIHsKICAgICAgICAgIGlmICghX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2VycyhmYWxzZSkpIHsKICAgICAgICAgICAgYWRkTG9nKCfinYwgQ2jGsGEgbuG6oXAgxJHGsOG7o2MgY8OidSBo4buPaS4gSMOjeSBGNSB0cmFuZyBob+G6t2MgbMOgbSBt4bubaSBiw6BpIHThuq1wLicsICdlcnInKTsKICAgICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn8J+TrScsCiAgICAgICAgICAgICAgdGl0bGU6ICdDSMavQSBDw5MgQ8OCVSBI4buOSScsCiAgICAgICAgICAgICAgbGluZXM6IFsgJ0Rhbmggc8OhY2ggY8OidSBo4buPaSDEkWFuZyB0cuG7kW5nLiBGNSB0cmFuZyBiw6BpIHThuq1wIHLhu5NpIGLhuqVtIGzhuqFpLicgXQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgYWRkTG9nKCfinIUgRMO5bmcgJyArIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggKyAnIGPDonUgZOG7sW5nIHThu6sgxJHDoXAgw6FuIGtoby9zZXJ2ZXIgxJHhu4MgbuG7mXAuJywgJ29rJyk7CiAgICAgICAgfQogICAgICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICAgICAgY29uc3QgbW9kZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tb2RlU2VsZWN0JykudmFsdWU7CiAgICAgICAgX3N5bmNHb2RUaW1lQXV0bygpOyAKICAgICAgICBjb25zdCB0aW1lX3N0ciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGltZScpLnZhbHVlOwogICAgICAgIF9hcHBseUV4YW1UaW1lKCk7CiAgICAgICAgZmlyZUJ0bi5kaXNhYmxlZCA9IHRydWU7CiAgICAgICAgZmlyZUJ0bi50ZXh0Q29udGVudCA9ICfij7MgxJBBTkcgWOG7rCBMw50gVFLDik4gU0VSVkVSLi4uJzsKICAgICAgICBhZGRMb2coJ/CfmoAgR+G7rWkgZOG7ryBsaeG7h3UgdGjDtCBsw6puIHNlcnZlciAobW9kZTogJyArIG1vZGUgKyAnKS4uLicsICd3YXJuJyk7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGxldCByZXN1bHQgPSBudWxsOwogICAgICAgICAgZm9yIChsZXQgX2ZhID0gMDsgX2ZhIDwgMTsgX2ZhKyspIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICByZXN1bHQgPSBhd2FpdCBnbVBvc3QoJy9maXJlJywgewogICAgICAgICAgICAgICAga2V5OiBrZXksCiAgICAgICAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICAgICAgICBzZXNzaW9uOiB7CiAgICAgICAgICAgICAgICAgIHJhd19xdWVzdGlvbnM6IFNFU1NJT04ucmF3X3F1ZXN0aW9ucywKICAgICAgICAgICAgICAgICAgYW5zd2VyczogW10uY29uY2F0KFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgfHwgW10sIFNFU1NJT04uYmFua0Fuc3dlcnMgfHwgW10pLAogICAgICAgICAgICAgICAgICBtZXRhOiBTRVNTSU9OLm1ldGEsCiAgICAgICAgICAgICAgICAgIHZpZGVvX2xlbmd0aDogU0VTU0lPTi52aWRlb19sZW5ndGgKICAgICAgICAgICAgICAgIH0sCiAgICAgICAgICAgICAgICBtb2RlOiBtb2RlLAogICAgICAgICAgICAgICAgdGltZV9zdHI6IHRpbWVfc3RyLAogICAgICAgICAgICAgICAgZ3JhZGU6IHdpbmRvdy5ncmFkZSB8fCB3aW5kb3cuaWRfZ3JhZGUgfHwgJzEwJywKICAgICAgICAgICAgICAgIHRhcmdldF9zY29yZTogU3RyaW5nKF90Z3RTY29yZVZhbCgpKSwKICAgICAgICAgICAgICAgIG9sbV91c2VyOiAoZ2V0T2xtVXNlcm5hbWUoKSB8fCAnJykKICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgICBicmVhazsKICAgICAgICAgICAgfSBjYXRjaCAoX2ZlKSB7CiAgICAgICAgICAgICAgdGhyb3cgX2ZlOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBpZiAocmVzdWx0ICYmIHJlc3VsdC5yZXZva2VkKSB7CiAgICAgICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgaWYgKCEocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSkgewogICAgICAgICAgICBjb25zdCBzdCA9IHJlc3VsdC5faHR0cFN0YXR1czsKICAgICAgICAgICAgY29uc3QgbXNnID0gcmVzdWx0Lm1lc3NhZ2UgfHwgJ0zhu5dpIGtow7RuZyB4w6FjIMSR4buLbmggdOG7qyBzZXJ2ZXInOwogICAgICAgICAgICBhZGRMb2coJ+KdjCBTZXJ2ZXIgdOG7qyBjaOG7kWk6ICcgKyBtc2csICdlcnInKTsKICAgICAgICAgICAgaWYgKHN0ID09PSA0MDEpIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ/CflJInLAogICAgICAgICAgICAgIHRpdGxlOiAnS0VZIEtIw5RORyBI4buiUCBM4buGJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2csICdWdWkgbMOybmcgbmjhuq1wIGtleSBo4bujcCBs4buHIGhv4bq3YyBsacOqbiBo4buHIGFkbWluLicgXQogICAgICAgICAgICB9KTsgZWxzZSBpZiAoc3QgPT09IDQwMykgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn8J+SjicsCiAgICAgICAgICAgICAgdGl0bGU6ICdD4bqmTiBLRVkgUFJFTUlVTScsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnIF0KICAgICAgICAgICAgfSk7IGVsc2UgaWYgKHN0ID09PSA0MjkpIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KPsycsCiAgICAgICAgICAgICAgdGl0bGU6ICdRVcOBIFThuqZOIFNV4bqkVCcsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnLCAnVnVpIGzDsm5nIGNo4budIHbDoGkgcGjDunQgcuG7k2kgdGjhu60gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOyBlbHNlIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KaoO+4jycsCiAgICAgICAgICAgICAgdGl0bGU6ICdLSMOUTkcgTuG7mFAgxJDGr+G7okMnLAogICAgICAgICAgICAgIGxpbmVzOiBbIG1zZyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICBmaXJlQnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBhZGRMb2coJ/Cfk6QgU2VydmVyIMSRw6MgZOG7sW5nIHhvbmcgYsOgaSDigJQgxJFhbmcgZ+G7rWkgbMOqbiBPTE0uLi4nLCAnaW5mbycpOwogICAgICAgICAgX2FwcGx5RXhhbVRpbWUoKTsKICAgICAgICAgIGlmIChyZXN1bHQuc3VtbWFyeSAmJiBBcnJheS5pc0FycmF5KHJlc3VsdC5zdW1tYXJ5Lml0ZW1zKSAmJiByZXN1bHQuc3VtbWFyeS5pdGVtcy5sZW5ndGgpIHsKICAgICAgICAgICAgYWRkTG9nKCfwn6euIFNlcnZlciDEkcOjIGdp4bqjaSAnICsgKHJlc3VsdC5zdW1tYXJ5LmNvdW50IHx8IHJlc3VsdC5zdW1tYXJ5Lml0ZW1zLmxlbmd0aCkgKyAnIGPDonUgKG1vZGU6ICcgKyAocmVzdWx0LnN1bW1hcnkubW9kZSB8fCBtb2RlKSArICcpLicsICdpbmZvJyk7CiAgICAgICAgICB9CiAgICAgICAgICBjb25zdCBjc3JmID0gU0VTU0lPTi5tZXRhLmNzcmZfdG9rZW4gfHwgZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKT8uZ2V0QXR0cmlidXRlKCdjb250ZW50JykgfHwgJyc7CiAgICAgICAgICBsZXQgcmVzcG9uc2UgPSBudWxsOwogICAgICAgICAgZm9yIChsZXQgX3NhID0gMDsgX3NhIDwgMTsgX3NhKyspIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICByZXNwb25zZSA9IGF3YWl0IGZldGNoKHJlc3VsdC5lbmRwb2ludCB8fCAnL2NvdXJzZS90ZWFjaGVyLXN0YXRpYycsIHsKICAgICAgICAgICAgICAgIG1ldGhvZDogJ1BPU1QnLAogICAgICAgICAgICAgICAgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywKICAgICAgICAgICAgICAgIGhlYWRlcnM6IHsKICAgICAgICAgICAgICAgICAgJ2NvbnRlbnQtdHlwZSc6ICdhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQ7IGNoYXJzZXQ9VVRGLTgnLAogICAgICAgICAgICAgICAgICAneC1jc3JmLXRva2VuJzogY3NyZiwKICAgICAgICAgICAgICAgICAgJ3gtcmVxdWVzdGVkLXdpdGgnOiAnWE1MSHR0cFJlcXVlc3QnCiAgICAgICAgICAgICAgICB9LAogICAgICAgICAgICAgICAgYm9keTogcmVzdWx0LnBhcmFtc19zdHIKICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgICBpZiAocmVzcG9uc2Uub2spIGJyZWFrOwogICAgICAgICAgICB9IGNhdGNoIChfc2UpIHsKICAgICAgICAgICAgICB0aHJvdyBfc2U7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIGlmIChyZXNwb25zZS5vaykgewogICAgICAgICAgICBhZGRMb2coJ+KchSBO4buZcCBiw6BpIHRow6BuaCBjw7RuZyEgS2nhu4NtIHRyYSDEkWnhu4NtIE9MTS4nLCAnb2snKTsKICAgICAgICAgICAgZmlyZUJ0bi50ZXh0Q29udGVudCA9ICfinIUgVEjDgE5IIEPDlE5HISc7CiAgICAgICAgICAgIGZpcmVCdG4uc3R5bGUuYmFja2dyb3VuZCA9ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMwMGIwOWIsIzAwZTY3NiknOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinIUnLAogICAgICAgICAgICAgIHRpdGxlOiAnTuG7mFAgQsOASSBUSMOATkggQ8OUTkcnLAogICAgICAgICAgICAgIGxpbmVzOiBbICdTZXJ2ZXIgxJHDoyB44butIGzDvSA8Yj4nICsgKHJlc3VsdC5zdW1tYXJ5ID8gcmVzdWx0LnN1bW1hcnkuY291bnQgfHwgMCA6IFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGgpICsgJzwvYj4gY8OidSB2w6AgZ+G7rWkgbMOqbiBPTE0uJywgJ1RyYW5nIHPhur0gdOG7sSB04bqjaSBs4bqhaSBzYXUgdsOgaSBnacOieS4nIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIHNldFRpbWVvdXQoKCkgPT4gd2luZG93LmxvY2F0aW9uLnJlbG9hZCgpLCAyNTAwKTsKICAgICAgICAgIH0gZWxzZSB7CiAgICAgICAgICAgIGFkZExvZygn4p2MIE9MTSB0cuG6oyB24buBIGzhu5dpIEhUVFAgJyArIHJlc3BvbnNlLnN0YXR1cywgJ2VycicpOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinYwnLAogICAgICAgICAgICAgIHRpdGxlOiAnTuG7mFAgQsOASSBUSOG6pFQgQuG6oEknLAogICAgICAgICAgICAgIGxpbmVzOiBbICdNw6F5IGNo4bunIE9MTSB0cuG6oyBs4buXaSBIVFRQICcgKyByZXNwb25zZS5zdGF0dXMgKyAnLjxicj5UaOG7rSBGNSB0cmFuZyBy4buTaSBi4bqlbSBs4bqhaS4nIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgICAgYWRkTG9nKCfinYwgTOG7l2k6ICcgKyBlLm1lc3NhZ2UsICdlcnInKTsKICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgIGljb246ICfwn4yQJywKICAgICAgICAgICAgdGl0bGU6ICdM4buWSSBL4bq+VCBO4buQSScsCiAgICAgICAgICAgIGxpbmVzOiBbICdLaMO0bmcga+G6v3QgbuG7kWkgxJHGsOG7o2Mgc2VydmVyL09MTTogPGI+JyArIChlLm1lc3NhZ2UgfHwgJycpICsgJzwvYj4nIF0KICAgICAgICAgIH0pOwogICAgICAgICAgZmlyZUJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgICAgfQogICAgICB9OwogICAgfQogICAgdmFyIF90Z3RTZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRhcmdldC1zY29yZScpOwogICAgaWYgKF90Z3RTZWwpIHsKICAgICAgX3RndFNlbC5hZGRFdmVudExpc3RlbmVyKCdjaGFuZ2UnLCB1cGRhdGVGaXJlTGFiZWwpOwogICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgIH0KICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1jaGFuZ2VLZXknKS5vbmNsaWNrID0gKCkgPT4gewogICAgICBzaG93Q29uZmlybU1vZGFsKHsKICAgICAgICBpY29uOiAn8J+UhCcsCiAgICAgICAgdGl0bGU6ICfEkOG7lEkgS0VZPycsCiAgICAgICAgbGluZXM6IFsgJ0tleSBoaeG7h24gdOG6oWkgc+G6vSBi4buLIDxiPnhvw6EgaG/DoG4gdG/DoG48L2I+LicsICdC4bqhbiBz4bq9IMSRxrDhu6NjIMSRxrBhIHbhu4EgbcOgbiBow6xuaCDEkcSDbmcgbmjhuq1wLicgXSwKICAgICAgICBva1RleHQ6ICfwn5SEIMSQ4buUSSBLRVknLAogICAgICAgIGNhbmNlbFRleHQ6ICdI4bumWScsCiAgICAgICAgb25PazogKCkgPT4gewogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX1RZUEUpOwogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfRVhQKTsKICAgICAgICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgICAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgICAgIHZhbGlkOiBmYWxzZSwKICAgICAgICAgICAgdHlwZTogbnVsbCwKICAgICAgICAgICAgZXhwaXJlc19hdDogbnVsbAogICAgICAgICAgfTsKICAgICAgICAgIF9zZWNTZXNzaW9uID0gewogICAgICAgICAgICB0b2tlbjogbnVsbCwKICAgICAgICAgICAgZXhwOiAwLAogICAgICAgICAgICBmcEhhc2g6IG51bGwsCiAgICAgICAgICAgIHNlcTogMQogICAgICAgICAgfTsKICAgICAgICAgIENVUlJFTlRfREVWSUNFID0gJyc7CiAgICAgICAgICB0cnkgeyBfc2VsZlVuaW5zdGFsbFNjcmlwdCgpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgcGFuZWwucmVtb3ZlKCk7CiAgICAgICAgICBmbG9hdEJ0bi5yZW1vdmUoKTsKICAgICAgICAgIGJ1aWxkTG9ja1NjcmVlbigpOwogICAgICAgIH0KICAgICAgfSk7CiAgICB9OwogICAgaWYgKHNob3dOb3cgIT09IGZhbHNlKSB7CiAgICAgIGNvbnN0IF9fbWFpblBhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICAgIGlmIChfX21haW5QYW5lbCkgX19tYWluUGFuZWwuY2xhc3NMaXN0LnJlbW92ZSgnaGlkZGVuJyk7CiAgICB9CiAgICBzaG93TWFpblN1Y2Nlc3NPbmNlKCk7CiAgICBfc2V0U2VydmVyT25saW5lKHRydWUpOwogICAgdHJ5IHsKICAgICAgY29uc3QgX3UwID0gZ2V0T2xtVXNlcm5hbWUoKTsKICAgICAgX2xhc3RPbG1Vc2VyID0gKF91MCAmJiBfdTAgIT09ICdLaG9uZ1hhY0RpbmgnKSA/IF91MCA6ICcnOwogICAgICBpZiAoX2FjY291bnRQYWdlKCkpIF9lbnN1cmVPbG1Mb2coX2xhc3RPbG1Vc2VyKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBpZiAoIV9hY2NvdW50V2F0Y2hlck9uKSB7CiAgICAgIF9hY2NvdW50V2F0Y2hlck9uID0gdHJ1ZTsKICAgICAgc2V0SW50ZXJ2YWwoKCkgPT4gX3JlZnJlc2hPbG1BY2NvdW50KGZhbHNlKSwgMjAwMCk7CiAgICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdmb2N1cycsICgpID0+IF9yZWZyZXNoT2xtQWNjb3VudCh0cnVlKSk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwYWdlc2hvdycsICgpID0+IF9yZWZyZXNoT2xtQWNjb3VudCh0cnVlKSk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIHNldEludGVydmFsKCgpID0+IHsKICAgICAgICB0cnkgewogICAgICAgICAgaWYgKF9hY2NvdW50UGFnZSgpKSBfZW5zdXJlT2xtTG9nKF9sYXN0T2xtVXNlcik7CiAgICAgICAgICBlbHNlIF9yZW1vdmVPbG1Mb2dSb3dzKCk7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfSwgNjAwMCk7CiAgICB9CiAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgIGFkZExvZygn4pqg77iPIEtleSB0aMaw4budbmc6IENo4bupYyBuxINuZyAiQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk0iIGLhu4sga2hvw6EhJywgJ3dhcm4nKTsKICAgICAgYWRkTG9nKCfwn5KOIE7Dom5nIGPhuqVwIFBSRU1JVU0gxJHhu4MgbeG7nyBraG/DoSB0b8OgbiBi4buZIHTDrW5oIG7Eg25nLicsICd3YXJuJyk7CiAgICB9IGVsc2UgewogICAgICBhZGRMb2coJ/Cfko4gS2V5IFBSRU1JVU06IFThuqV0IGPhuqMgdMOtbmggbsSDbmcgxJHDoyDEkcaw4bujYyBt4bufIGtob8OhIScsICdvaycpOwogICAgfQogICAgdHJ5IHsgX3N0YXJ0SGVhcnRiZWF0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICBmb3JjZUdldE1ldGEoKTsKICAgIHJlZnJlc2hTdWJqZWN0VGl0bGVVSSgpOwogICAgX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCk7CiAgfQogIGZ1bmN0aW9uIF9jYW5jZWxCYW5rRmFsbGJhY2soKSB7CiAgICBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSB7IGNsZWFyVGltZW91dChfYmFua0ZhbGxiYWNrVGltZXIpOyBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOyB9CiAgICBfYmFua1JldHJ5ID0gMDsKICB9CiAgbGV0IF9iYW5rTmF2VGltZXIgPSBudWxsOwogIGZ1bmN0aW9uIF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpIHsKICAgIHRyeSB7CiAgICAgIGlmICghaXNFeGVyY2lzZVBhZ2UoKSkgewogICAgICAgIF9jYW5jZWxCYW5rRmFsbGJhY2soKTsKICAgICAgICBpZiAoIV9iYW5rTmF2VGltZXIpIHsKICAgICAgICAgIF9iYW5rTmF2VGltZXIgPSBzZXRJbnRlcnZhbCgoKSA9PiB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgaWYgKGlzRXhlcmNpc2VQYWdlKCkpIHsKICAgICAgICAgICAgICAgIGlmIChfYmFua05hdlRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7IF9iYW5rTmF2VGltZXIgPSBudWxsOyB9CiAgICAgICAgICAgICAgICBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKTsKICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICB9LCAyMDAwKTsKICAgICAgICB9CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmIChfYmFua05hdlRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7IF9iYW5rTmF2VGltZXIgPSBudWxsOyB9CiAgICAgIF9jYW5jZWxCYW5rRmFsbGJhY2soKTsKICAgICAgX2JhbmtSZXRyeSA9IDA7CiAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCBQUk9DRVNTX1dBSVRfQkFOS19NUyk7IAogICAgfSBjYXRjaCAoXykge30KICB9CiAgdHJ5IHsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdoYXNoY2hhbmdlJywgKCkgPT4gX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCkpOwogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3BvcHN0YXRlJywgKCkgPT4gX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCkpOwogIH0gY2F0Y2ggKF8pIHt9CiAgZnVuY3Rpb24gX2VzY0JhbmsocykgewogICAgcmV0dXJuIFN0cmluZyhzID09IG51bGwgPyAnJyA6IHMpLnJlcGxhY2UoLyYvZywgJyZhbXA7JykucmVwbGFjZSgvPC9nLCAnJmx0OycpLnJlcGxhY2UoLz4vZywgJyZndDsnKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKGZvcmNlKSB7CiAgICBpZiAoIWZvcmNlICYmICFpc0V4ZXJjaXNlUGFnZSgpKSByZXR1cm47CiAgICBpZiAoIWZvcmNlICYmIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSByZXR1cm47CiAgICBpZiAoX3Byb2Nlc3NJbmZsaWdodCAmJiAoRGF0ZS5ub3coKSAtIF9wcm9jZXNzU3RhcnRlZEF0KSA8IFBST0NFU1NfV0FJVF9CQU5LX01TKSB7CiAgICAgIGNvbnN0IF9fcmVtYWluID0gUFJPQ0VTU19XQUlUX0JBTktfTVMgLSAoRGF0ZS5ub3coKSAtIF9wcm9jZXNzU3RhcnRlZEF0KTsKICAgICAgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7CiAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoZnVuY3Rpb24gKCkgeyB0cnkgeyBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2sodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9IH0sIF9fcmVtYWluKTsKICAgICAgcmV0dXJuOwogICAgfQogICAgaWYgKCEoQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKSkpIHJldHVybjsKICAgIGlmICghaXNFeGVyY2lzZVBhZ2UoKSAmJiBmb3JjZSkgZm9yY2VHZXRNZXRhKCk7CiAgICBmb3JjZUdldE1ldGEoKTsKICAgIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPSBkZXRlY3RTdWJqZWN0TmFtZSgpIHx8IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJyc7CiAgICBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgPSBkZXRlY3RFeGVyY2lzZVRpdGxlKCkgfHwgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLmlkX2NhdGUgPSBTRVNTSU9OLm1ldGEuaWRfY2F0ZSB8fCByaXBJZEZyb21VcmwoKTsKICAgIHJlZnJlc2hTdWJqZWN0VGl0bGVVSSgpOwogICAgY29uc3QgY2F0ZSA9IFNFU1NJT04ubWV0YS5pZF9jYXRlOwogICAgaWYgKCFjYXRlICYmICFTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lKSB7IGFkZExvZygn4oS577iPIENoxrBhIHjDoWMgxJHhu4tuaCBtw6MgbcO0biAoaWRfY2F0ZSkgLyB0w6puIG3DtG4gxJHhu4MgdHJhIGtobyDEkcOhcCDDoW4uJywgJ3dhcm4nKTsgcmV0dXJuOyB9CiAgICBhZGRMb2coJ/CflI4gVHJhIGtobyDEkcOhcCDDoW4gc2VydmVyIChs4bqnbiB0aOG7rSAnICsgKF9iYW5rUmV0cnkgKyAxKSArICcpOiAnICsgKFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPyAnbcO0biAnICsgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA6ICdtw7RuICcgKyBjYXRlKSArICcuLi4nLCAnaW5mbycpOwogICAgdHJ5IHsKICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL2Fuc3dlcnMvbG9va3VwJywgewogICAgICAgIGtleTogQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKSwKICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgY2F0ZTogY2F0ZSB8fCAnJywKICAgICAgICBzdWJqZWN0OiBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnLAogICAgICAgIGV4ZXJjaXNlX3RpdGxlOiBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJycsCiAgICAgICAgY291cnNld2FyZTogU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUgfHwgJycsCiAgICAgICAgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCkKICAgICAgfSk7CiAgICAgIGlmIChyICYmIHIuZm91bmQpIHsKICAgICAgICBsZXQgc2NvcGVkID0gW107CiAgICAgICAgbGV0IG1hdGNoZWRFeCA9IG51bGw7CiAgICAgICAgaWYgKHIubWF0Y2hlZF9leGVyY2lzZSAmJiBBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGgpIHsKICAgICAgICAgIG1hdGNoZWRFeCA9IHIuZXhlcmNpc2VzLmZpbmQoZXggPT4gZXgua2V5ID09PSByLm1hdGNoZWRfZXhlcmNpc2Uua2V5KQogICAgICAgICAgICB8fCByLmV4ZXJjaXNlcy5maW5kKGV4ID0+IGV4LnRpdGxlID09PSByLm1hdGNoZWRfZXhlcmNpc2UudGl0bGUpCiAgICAgICAgICAgIHx8IG51bGw7CiAgICAgICAgfQogICAgICAgIGlmIChtYXRjaGVkRXggJiYgKG1hdGNoZWRFeC5pdGVtcyB8fCBbXSkubGVuZ3RoKSBzY29wZWQgPSBtYXRjaGVkRXguaXRlbXM7CiAgICAgICAgZWxzZSBpZiAoQXJyYXkuaXNBcnJheShyLmV4ZXJjaXNlcykgJiYgci5leGVyY2lzZXMubGVuZ3RoID09PSAxICYmIChyLmV4ZXJjaXNlc1swXS5pdGVtcyB8fCBbXSkubGVuZ3RoKSBzY29wZWQgPSByLmV4ZXJjaXNlc1swXS5pdGVtczsKICAgICAgICBlbHNlIHNjb3BlZCA9IHIuaXRlbXMgfHwgW107CiAgICAgICAgaWYgKCFzY29wZWQubGVuZ3RoKSB7CiAgICAgICAgICBhZGRMb2coJ+KEue+4jyBLaG8gY2jGsGEgY8OzIMSRw6FwIMOhbiBraOG7m3AgYsOgaSB04bqtcCBuw6B5ICjEkWFuZyBjaOG7nSBwaOG6o24gaOG7k2kgdGhlbyBkw7VpIG3DtG4pLi4uJywgJ3dhcm4nKTsKICAgICAgICAgIF9iYW5rUmV0cnkrKzsKICAgICAgICAgIGNvbnN0IF9fbGFkZGVyID0gWzIwMDAwLCA0NTAwMCwgOTAwMDAsIDEyMDAwMCwgMTgwMDAwLCAyNDAwMDBdOwogICAgICAgICAgaWYgKF9iYW5rUmV0cnkgPD0gNjApIHsKICAgICAgICAgICAgY29uc3Qgd2FpdE1zID0gX19sYWRkZXJbTWF0aC5taW4oX2JhbmtSZXRyeSAtIDEsIF9fbGFkZGVyLmxlbmd0aCAtIDEpXTsKICAgICAgICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2ssIHdhaXRNcyk7CiAgICAgICAgICB9CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGlmIChfYW5zd2Vyc1Nob3duKSByZXR1cm47CiAgICAgICAgU0VTU0lPTi5iYW5rQW5zd2VycyA9IHNjb3BlZDsKICAgICAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgICAgIF9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnModHJ1ZSk7CiAgICAgICAgcmVuZGVyQW5zd2Vyc0Jsb2NrKHNjb3BlZCwgIvCfk5ogS2hvIHNlcnZlcjogIiArIChyLnN1YmplY3QgfHwgIk3DtG4iKSArIChtYXRjaGVkRXggPyAoIiDCtyAiICsgKG1hdGNoZWRFeC50aXRsZSB8fCAiQsOgaSB04bqtcCIpKSA6ICIiKSArICIg4oCUICIgKyBzY29wZWQubGVuZ3RoICsgIiBjw6J1LCDEkeG6qXkgeHXhu5FuZyBsb2chIik7CiAgICAgICAgYWRkTG9nKCfinIUgS2hvIHNlcnZlciBjw7MgJyArIHNjb3BlZC5sZW5ndGggKyAnIMSRw6FwIMOhbiBjaG8gYsOgaSB04bqtcCDEkWFuZyBt4bufIOKAlCDEkcOjIGhp4buDbiB0aOG7iyB4deG7kW5nIGTGsOG7m2khJywgJ29rJyk7CiAgICAgIH0gZWxzZSB7CiAgICAgICAgYWRkTG9nKCfihLnvuI8gS2hvIHNlcnZlciBjaMawYSBjw7MgxJHDoXAgw6FuIGNobyAnICsgKFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgKCdtw7RuICcgKyAoY2F0ZSB8fCAnPycpKSkgKyAnIGLDoGkgdOG6rXAgbsOgeS4nLCAnd2FybicpOwogICAgICAgIF9iYW5rUmV0cnkrKzsKICAgICAgICBjb25zdCBfX2xhZGRlciA9IFsyMDAwMCwgNDUwMDAsIDkwMDAwLCAxMjAwMDAsIDE4MDAwMCwgMjQwMDAwXTsKICAgICAgICBpZiAoX2JhbmtSZXRyeSA8PSA2MCkgewogICAgICAgICAgY29uc3Qgd2FpdE1zID0gX19sYWRkZXJbTWF0aC5taW4oX2JhbmtSZXRyeSAtIDEsIF9fbGFkZGVyLmxlbmd0aCAtIDEpXTsgCiAgICAgICAgICBfYmFua0ZhbGxiYWNrVGltZXIgPSBzZXRUaW1lb3V0KF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjaywgd2FpdE1zKTsKICAgICAgICB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gVHJhIGtobyDEkcOhcCDDoW4gbOG7l2k6ICcgKyAoKGUgJiYgZS5tZXNzYWdlKSB8fCBlKSwgJ2VycicpOwogICAgICBfYmFua1JldHJ5Kys7CiAgICAgIGNvbnN0IF9fbGFkZGVyID0gWzIwMDAwLCA0NTAwMCwgOTAwMDAsIDEyMDAwMCwgMTgwMDAwLCAyNDAwMDBdOwogICAgICBpZiAoX2JhbmtSZXRyeSA8PSA2MCkgewogICAgICAgIGNvbnN0IHdhaXRNcyA9IF9fbGFkZGVyW01hdGgubWluKF9iYW5rUmV0cnkgLSAxLCBfX2xhZGRlci5sZW5ndGggLSAxKV07CiAgICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2ssIHdhaXRNcyk7CiAgICAgIH0KICAgIH0KICB9CiAgbGV0IF9sYXN0QW5zRmlsZUtleSA9ICcnOwogIGxldCBfcGVuZGluZ0Fuc0ZpbGUgPSBudWxsOwogIGxldCBfYW5zRmlsZVJlc2N1ZWQgPSBmYWxzZTsKICBsZXQgX3Jlc2N1ZVNjaGVkdWxlZCA9IGZhbHNlOwogIGZ1bmN0aW9uIF9leHRyYWN0QW5zRmlsZVJhdyh0ZXh0KSB7CiAgICBpZiAodGV4dCA9PSBudWxsKSByZXR1cm4gJyc7CiAgICBjb25zdCB0ID0gU3RyaW5nKHRleHQpLnRyaW0oKTsKICAgIGlmICghdCkgcmV0dXJuICcnOwogICAgdHJ5IHsKICAgICAgY29uc3QgaiA9IEpTT04ucGFyc2UodCk7CiAgICAgIGlmIChqICYmIHR5cGVvZiBqID09PSAnb2JqZWN0JykgewogICAgICAgIGlmIChqLmZjIHx8IGouZmYgfHwgai50ZiB8fCBqLmRnIHx8IGoubnJxIHx8IGoucm5xKSByZXR1cm4gdDsKICAgICAgICBmb3IgKGNvbnN0IGsgb2YgWyAnZGF0YScsICdjb250ZW50JywgJ2Fuc3dlcl9maWxlJywgJ2ZpbGUnLCAncGF5bG9hZCcsICdhbnMnLCAnYW5zd2VycycsICdyZXN1bHQnLCAnYm9keScgXSkgewogICAgICAgICAgaWYgKHR5cGVvZiBqW2tdID09PSAnc3RyaW5nJyAmJiBqW2tdLnRyaW0oKSkgcmV0dXJuIGpba107CiAgICAgICAgICBpZiAoaltrXSAmJiB0eXBlb2YgaltrXSA9PT0gJ29iamVjdCcpIHJldHVybiBKU09OLnN0cmluZ2lmeShqW2tdKTsKICAgICAgICB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBtID0gdC5tYXRjaCgvW0EtWmEtejAtOSsvPV8tXXs0MCx9L2cpOwogICAgICBpZiAobSAmJiBtLmxlbmd0aCkgcmV0dXJuIG0uc29ydCgoYSwgYikgPT4gYi5sZW5ndGggLSBhLmxlbmd0aClbMF07CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIHQ7CiAgfQogIGZ1bmN0aW9uIF9hbnNTaWcocmF3KSB7CiAgICByZXR1cm4gcmF3Lmxlbmd0aCArICd8JyArIHJhdy5zbGljZSgwLCAxMjApICsgJ3wnICsgcmF3LnNsaWNlKC0xMjApOwogIH0KICBmdW5jdGlvbiBfYWRvcHRBbnNJdGVtcyhpdGVtcywgc291cmNlTGFiZWwpIHsKICAgIGlmICghQXJyYXkuaXNBcnJheShpdGVtcykgfHwgIWl0ZW1zLmxlbmd0aCkgcmV0dXJuIGZhbHNlOwogICAgU0VTU0lPTi5hbnNGaWxlQW5zd2VycyA9IGl0ZW1zOwogICAgdHJ5IHsgU0VTU0lPTi5fYW5zRmlsZVNpZyA9IChTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSB8fCAnJykgKyAnfCcgKyAoU0VTU0lPTi5tZXRhLmlkX2NhdGUgfHwgJycpICsgJ3wnICsgKFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJyk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBzZWVuID0gbmV3IFNldCgoU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSkubWFwKGIgPT4gYiAmJiBiLnFpZCkpOwogICAgICAoaXRlbXMgfHwgW10pLmZvckVhY2goaXQgPT4geyBpZiAoaXQgJiYgaXQucWlkICYmICFzZWVuLmhhcyhpdC5xaWQpKSBTRVNTSU9OLmJhbmtBbnN3ZXJzLnB1c2goaXQpOyB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZW5kZXJBbnN3ZXJzQmxvY2soaXRlbXMsIChzb3VyY2VMYWJlbCB8fCAn8J+Xgu+4jycpICsgJzogJyArIGl0ZW1zLmxlbmd0aCArICcgxJHDoXAgw6FuIOKAlCBoaeG7g24gdGjhu4sgeHXhu5FuZyBkxrDhu5tpIScpOwogICAgYWRkTG9nKCfinIUgR2nhuqNpIG3DoyB0aMOgbmggY8O0bmcgJyArIGl0ZW1zLmxlbmd0aCArICcgxJHDoXAgw6FuJyArIChzb3VyY2VMYWJlbCA/ICcgKCcgKyBzb3VyY2VMYWJlbCArICcpJyA6ICcnKSArICcgdHLDqm4gdHLDrG5oIGR1eeG7h3QuJywgJ29rJyk7CiAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2Vycyh0cnVlKTsKICAgIHJldHVybiB0cnVlOwogIH0KICBhc3luYyBmdW5jdGlvbiBfc3VibWl0QW5zRmlsZSh1cmwsIHJhdywga2V5U2lnKSB7CiAgICBmb3JjZUdldE1ldGEoKTsKICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgcmV0dXJuIGZhbHNlOwogICAgX2xhc3RBbnNGaWxlS2V5ID0ga2V5U2lnOwogICAgYWRkTG9nKCfwn5ed77iPIFBow6F0IGhp4buHbiBmaWxlIMSRw6FwIMOhbiBnZXQtY3J0LWFucy1maWxlIOKAlCBn4butaSBzZXJ2ZXIgZ2nhuqNpIG3Doy4uLicsICd3YXJuJyk7CiAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvYW5zZmlsZS9kZWNvZGUnLCB7CiAgICAgIGtleToga2V5LAogICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgIHBheWxvYWQ6IHJhdywKICAgICAgdXJsOiB1cmwsCiAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpLAogICAgICBtZXRhOiB7CiAgICAgICAgaWRfdXNlcjogU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCksCiAgICAgICAgaWRfY2F0ZTogU0VTU0lPTi5tZXRhLmlkX2NhdGUsCiAgICAgICAgaWRfY291cnNld2FyZTogU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUsCiAgICAgICAgc3ViamVjdF9uYW1lOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8IGRldGVjdFN1YmplY3ROYW1lKCkgfHwgJycsCiAgICAgICAgZXhlcmNpc2VfdGl0bGU6IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCBkZXRlY3RFeGVyY2lzZVRpdGxlKCkgfHwgJycsCiAgICAgICAgc3ViamVjdF9pZDogU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgfHwgbnVsbCwKICAgICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKQogICAgICB9CiAgICB9KTsKICAgIGlmICghKHIuc3VjY2VzcyB8fCByLnZhbGlkKSkgewogICAgICBhZGRMb2coJ+KdjCBTZXJ2ZXIgZ2nhuqNpIG3DoyBmaWxlIMSRw6FwIMOhbiBs4buXaTogJyArIChyLm1lc3NhZ2UgfHwgJ2tow7RuZyByw7UnKSwgJ2VycicpOwogICAgICBfbGFzdEFuc0ZpbGVLZXkgPSAnJzsKICAgICAgcmV0dXJuIGZhbHNlOwogICAgfQogICAgY29uc3QgaXRlbXMgPSByLnF1ZXN0aW9ucyB8fCByLml0ZW1zIHx8IFtdOwogICAgaWYgKCFpdGVtcy5sZW5ndGgpIHsgYWRkTG9nKCfihLnvuI8gRmlsZSDEkcOhcCDDoW4ga2jDtG5nIGPDsyBjw6J1IGjhu6NwIGzhu4cuJywgJ3dhcm4nKTsgcmV0dXJuIGZhbHNlOyB9CiAgICBjb25zdCBzZWMgPSByLmRlY29kZWRfc2VjdGlvbnMgfHwgci5zZWN0aW9ucyB8fCB7fTsKICAgIGNvbnN0IHNlY0xhYmVsID0gT2JqZWN0LmtleXMoc2VjKS5maWx0ZXIoayA9PiBzZWNba10pLm1hcChrID0+IGsudG9VcHBlckNhc2UoKSArICc9JyArIHNlY1trXSkuam9pbignIMK3ICcpOwogICAgaWYgKCFfYWRvcHRBbnNJdGVtcyhpdGVtcywgJ/Cfl4LvuI8gZ2V0LWNydC1hbnMtZmlsZScgKyAoc2VjTGFiZWwgPyAnICgnICsgc2VjTGFiZWwgKyAnKScgOiAnJykpKSByZXR1cm4gZmFsc2U7CiAgICBhZGRMb2coJ+KchSDEkMOjIG5o4bqtbiAnICsgaXRlbXMubGVuZ3RoICsgJyDEkcOhcCDDoW4gdOG7qyBnZXQtY3J0LWFucy1maWxlJyArIChzZWNMYWJlbCA/ICcgWycgKyBzZWNMYWJlbCArICddJyA6ICcnKSArICcg4oCUIHNlcnZlciBnaeG6o2kgbcOjIHhvbmcuJywgJ29rJyk7CiAgICByZXR1cm4gdHJ1ZTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gaGFuZGxlQW5zRmlsZVJlc3BvbnNlKHVybCwgdGV4dCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcmF3ID0gX2V4dHJhY3RBbnNGaWxlUmF3KHRleHQpOwogICAgICBpZiAoIXJhdyB8fCByYXcubGVuZ3RoIDwgMTYpIHJldHVybjsKICAgICAgY29uc3Qga2V5U2lnID0gX2Fuc1NpZyhyYXcpOwogICAgICBpZiAoa2V5U2lnID09PSBfbGFzdEFuc0ZpbGVLZXkpIHJldHVybjsKICAgICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgICAgaWYgKCFrZXkpIHsKICAgICAgICBfcGVuZGluZ0Fuc0ZpbGUgPSB7IHVybDogdXJsLCByYXc6IHJhdywgdHM6IERhdGUubm93KCkgfTsKICAgICAgICBhZGRMb2coJ+KPsyDEkMOjIGLhuq90IGZpbGUgxJHDoXAgw6FuIGdldC1jcnQtYW5zLWZpbGUgKGNoxrBhIGPDsyBrZXkpIOKAlCBz4bq9IGdp4bqjaSBtw6MgbmdheSBzYXUga2hpIGvDrWNoIGhv4bqhdC4nLCAnd2FybicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAoU0VTU0lPTi5jbGllbnREZWNvZGUgIT09IGZhbHNlKSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGRjID0gKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93KS5fX3RsQW5zd2VyQ2xpZW50IHx8IHdpbmRvdy5fX3RsQW5zd2VyQ2xpZW50OwogICAgICAgICAgaWYgKGRjICYmIGRjLmRlY29kZUFuc0ZpbGUpIHsKICAgICAgICAgICAgY29uc3QgZGVjb2RlZCA9IGRjLmRlY29kZUFuc0ZpbGUocmF3KTsKICAgICAgICAgICAgY29uc3QgbG9jYWxJdGVtcyA9IGRlY29kZWQgPyBkYy5idWlsZEl0ZW1zKGRlY29kZWQpIDogW107CiAgICAgICAgICAgIGlmIChsb2NhbEl0ZW1zLmxlbmd0aCkgeyBfYWRvcHRBbnNJdGVtcyhsb2NhbEl0ZW1zLCAn8J+Xgu+4jyBnZXQtY3J0LWFucy1maWxlIChnaeG6o2kgbcOjIHRyw6puIHRyw6xuaCBkdXnhu4d0KScpOyByZXR1cm47IH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIGF3YWl0IF9zdWJtaXRBbnNGaWxlKHVybCwgcmF3LCBrZXlTaWcpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBY4butIGzDvSBmaWxlIMSRw6FwIMOhbiBs4buXaTogJyArIChlICYmIGUubWVzc2FnZSB8fCBlKSwgJ3dhcm4nKTsKICAgIH0KICB9CiAgYXN5bmMgZnVuY3Rpb24gZmx1c2hQZW5kaW5nQW5zRmlsZSgpIHsKICAgIGlmICghX3BlbmRpbmdBbnNGaWxlKSByZXR1cm47CiAgICBjb25zdCBwID0gX3BlbmRpbmdBbnNGaWxlOwogICAgY29uc3Qgc2lnID0gX2Fuc1NpZyhwLnJhdyk7CiAgICBpZiAoc2lnID09PSBfbGFzdEFuc0ZpbGVLZXkpIHsgX3BlbmRpbmdBbnNGaWxlID0gbnVsbDsgcmV0dXJuOyB9CiAgICB0cnkgewogICAgICBpZiAoYXdhaXQgX3N1Ym1pdEFuc0ZpbGUocC51cmwsIHAucmF3LCBzaWcpKSBfcGVuZGluZ0Fuc0ZpbGUgPSBudWxsOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgYXN5bmMgZnVuY3Rpb24gcmVzY3VlQW5zRmlsZVJlcXVlc3QoKSB7CiAgICBpZiAoX2Fuc0ZpbGVSZXNjdWVkKSByZXR1cm4gdHJ1ZTsKICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgcmV0dXJuIGZhbHNlOwogICAgdHJ5IHsKICAgICAgY29uc3QgcmVzTGlzdCA9ICh0eXBlb2YgcGVyZm9ybWFuY2UgIT09ICd1bmRlZmluZWQnICYmIHBlcmZvcm1hbmNlLmdldEVudHJpZXNCeVR5cGUpID8gcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSgncmVzb3VyY2UnKSA6IFtdOwogICAgICBmb3IgKGxldCByaSA9IDA7IHJpIDwgcmVzTGlzdC5sZW5ndGg7IHJpKyspIHsKICAgICAgICBjb25zdCB1ID0gcmVzTGlzdFtyaV0ubmFtZSB8fCAnJzsKICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgPT09IC0xKSBjb250aW51ZTsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcjIgPSBhd2FpdCBmZXRjaCh1LCB7IGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsIGNhY2hlOiAnbm8tY2FjaGUnIH0pOwogICAgICAgICAgaWYgKHIyICYmIHIyLm9rKSB7CiAgICAgICAgICAgIGNvbnN0IHQyID0gYXdhaXQgcjIudGV4dCgpOwogICAgICAgICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodDIpOwogICAgICAgICAgICBpZiAocmF3ICYmIHJhdy5sZW5ndGggPj0gMTYpIHsKICAgICAgICAgICAgICBpZiAoYXdhaXQgX3N1Ym1pdEFuc0ZpbGUodSwgcmF3LCBfYW5zU2lnKHJhdykpKSB7IF9hbnNGaWxlUmVzY3VlZCA9IHRydWU7IHJldHVybiB0cnVlOyB9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIGNvbnN0IFVXID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgIGNvbnN0IGxhc3QgPSBVVy5fX3RsX2xhc3RfYW5zcmVxOwogICAgICBpZiAobGFzdCAmJiBsYXN0LnVybCkgewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBmb3B0cyA9IHsgbWV0aG9kOiBsYXN0Lm1ldGhvZCB8fCAnR0VUJywgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywgY2FjaGU6ICduby1jYWNoZScgfTsKICAgICAgICAgIGlmIChsYXN0LmJvZHkgJiYgKGxhc3QubWV0aG9kIHx8ICdHRVQnKS50b1VwcGVyQ2FzZSgpICE9PSAnR0VUJykgewogICAgICAgICAgICBmb3B0cy5oZWFkZXJzID0geyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZDsgY2hhcnNldD1VVEYtOCcsICdYLVJlcXVlc3RlZC1XaXRoJzogJ1hNTEh0dHBSZXF1ZXN0JyB9OwogICAgICAgICAgICBmb3B0cy5ib2R5ID0gbGFzdC5ib2R5OwogICAgICAgICAgfQogICAgICAgICAgY29uc3QgcjMgPSBhd2FpdCBmZXRjaChsYXN0LnVybCwgZm9wdHMpOwogICAgICAgICAgaWYgKHIzICYmIHIzLm9rKSB7CiAgICAgICAgICAgIGNvbnN0IHQzID0gYXdhaXQgcjMudGV4dCgpOwogICAgICAgICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodDMpOwogICAgICAgICAgICBpZiAocmF3ICYmIHJhdy5sZW5ndGggPj0gMTYpIHsKICAgICAgICAgICAgICBpZiAoYXdhaXQgX3N1Ym1pdEFuc0ZpbGUobGFzdC51cmwsIHJhdywgX2Fuc1NpZyhyYXcpKSkgeyBfYW5zRmlsZVJlc2N1ZWQgPSB0cnVlOyByZXR1cm4gdHJ1ZTsgfQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBmYWxzZTsKICB9CiAgZnVuY3Rpb24gX3NjaGVkdWxlQW5zRmlsZVJlc2N1ZSgpIHsKICAgIGlmIChfcmVzY3VlU2NoZWR1bGVkKSByZXR1cm47CiAgICBfcmVzY3VlU2NoZWR1bGVkID0gdHJ1ZTsKICAgIGNvbnN0IHRpY2sgPSBhc3luYyAoKSA9PiB7CiAgICAgIGF3YWl0IGZsdXNoUGVuZGluZ0Fuc0ZpbGUoKTsKICAgICAgYXdhaXQgcmVzY3VlQW5zRmlsZVJlcXVlc3QoKTsKICAgIH07CiAgICB0aWNrKCk7CiAgICBsZXQgbG9vcHMgPSAwOwogICAgY29uc3QgaXYgPSBzZXRJbnRlcnZhbChhc3luYyAoKSA9PiB7CiAgICAgIGlmIChfYW5zRmlsZVJlc2N1ZWQgfHwgKytsb29wcyA+IDkpIHsgY2xlYXJJbnRlcnZhbChpdik7IHJldHVybjsgfQogICAgICBhd2FpdCB0aWNrKCk7CiAgICB9LCAyMDAwMCk7CiAgICBjb25zdCBvblJvdXRlID0gKCkgPT4geyBfYW5zRmlsZVJlc2N1ZWQgPSBmYWxzZTsgdGljaygpOyB9OwogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3BvcHN0YXRlJywgb25Sb3V0ZSk7CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcignaGFzaGNoYW5nZScsIG9uUm91dGUpOwogIH0KICBmdW5jdGlvbiBfY29sbGVjdERvbVF1ZXN0aW9uSWRzKCkgewogICAgY29uc3QgaWRzID0gW107CiAgICB0cnkgewogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdbZGF0YS1xdWVzdGlvbi1pZF0sW2RhdGEtcWlkXSxbZGF0YS1xdWVzdGlvbl0sW2RhdGEtaWQtcV0sW2lkXj0icXVlc3Rpb24tIl0sW2lkXj0icWlkLSJdLC5xdWVzdGlvbi1pdGVtLFtjbGFzcyo9InF1ZXN0aW9uLWl0ZW0iXSxbY2xhc3MqPSJxLWl0ZW0iXScpLmZvckVhY2goZnVuY3Rpb24gKGVsKSB7CiAgICAgICAgZm9yIChjb25zdCBhIG9mIFsgJ2RhdGEtcXVlc3Rpb24taWQnLCAnZGF0YS1xaWQnLCAnZGF0YS1xdWVzdGlvbicsICdkYXRhLWlkLXEnIF0pIHsKICAgICAgICAgIGNvbnN0IHYgPSBlbC5nZXRBdHRyaWJ1dGUgJiYgZWwuZ2V0QXR0cmlidXRlKGEpOwogICAgICAgICAgaWYgKHYgJiYgL15cZHszLH0kLy50ZXN0KHYpKSB7IGlkcy5wdXNoKHYpOyByZXR1cm47IH0KICAgICAgICB9CiAgICAgICAgY29uc3QgbSA9IChlbC5pZCB8fCAnJykubWF0Y2goLyhcZHszLH0pLyk7CiAgICAgICAgaWYgKG0gJiYgaWRzLmluZGV4T2YobVsxXSkgPT09IC0xKSBpZHMucHVzaChtWzFdKTsKICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGlkczsKICB9CiAgZnVuY3Rpb24gX2JhbmtJdGVtVG9SYXcoaXQpIHsKICAgIGNvbnN0IGFucyA9IEFycmF5LmlzQXJyYXkoaXQgJiYgaXQuYW5zd2VycykgPyBpdC5hbnN3ZXJzLm1hcChTdHJpbmcpIDogW107CiAgICBpZiAoIWFucy5sZW5ndGgpIHJldHVybiBudWxsOwogICAgY29uc3QgbGV0dGVycyA9IGFucy5tYXAoYSA9PiBhLnRyaW0oKS50b1VwcGVyQ2FzZSgpKS5maWx0ZXIoYSA9PiAvXltBLUddJC8udGVzdChhKSk7CiAgICBpZiAobGV0dGVycy5sZW5ndGggJiYgbGV0dGVycy5sZW5ndGggPT09IGFucy5sZW5ndGgpIHsKICAgICAgcmV0dXJuIHsgdHlwZTogMSwgYW5zOiBsZXR0ZXJzLm1hcChsID0+IFN0cmluZygnQUJDREVGRycuaW5kZXhPZihsKSkpLCBjb3VudDogNCwgc2NvcmU6IDEgfTsKICAgIH0KICAgIGNvbnN0IHRmID0gYW5zLm1hcChhID0+ICgvxJHDum5nL2kudGVzdChhKSA/ICcxJyA6ICgvc2FpL2kudGVzdChhKSA/ICcwJyA6IG51bGwpKSkuZmlsdGVyKHYgPT4gdiAhPT0gbnVsbCk7CiAgICBpZiAodGYubGVuZ3RoICYmIHRmLmxlbmd0aCA9PT0gYW5zLmxlbmd0aCkgcmV0dXJuIHsgdHlwZTogMTMsIGFuczogdGYsIGNvdW50OiB0Zi5sZW5ndGgsIHNjb3JlOiAxIH07CiAgICByZXR1cm4geyB0eXBlOiA0LCBhbnM6IGFucywgY291bnQ6IGFucy5sZW5ndGgsIHNjb3JlOiAxLCBpc1RleHQ6IHRydWUgfTsKICB9CiAgZnVuY3Rpb24gX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2VycyhhdXRvKSB7CiAgICB0cnkgewogICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zICYmIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSByZXR1cm4gdHJ1ZTsKICAgICAgY29uc3Qgc291cmNlcyA9IFtdLmNvbmNhdChTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzIHx8IFtdLCBTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKTsKICAgICAgaWYgKCFzb3VyY2VzLmxlbmd0aCkgcmV0dXJuIGZhbHNlOwogICAgICBjb25zdCBkb21JZHMgPSBfY29sbGVjdERvbVF1ZXN0aW9uSWRzKCk7CiAgICAgIGNvbnN0IHN5bnRoID0gW107CiAgICAgIHNvdXJjZXMuZm9yRWFjaChmdW5jdGlvbiAoaXQsIGlkeCkgewogICAgICAgIGNvbnN0IHJhdyA9IGl0LnJhdyB8fCBfYmFua0l0ZW1Ub1JhdyhpdCk7CiAgICAgICAgaWYgKCFyYXcpIHJldHVybjsKICAgICAgICBjb25zdCBpZCA9IGRvbUlkc1tpZHhdIHx8IGl0LnFpZCB8fCBpdC5pZCB8fCAoJ3N5bl8nICsgKGlkeCArIDEpKTsKICAgICAgICBjb25zdCBzY29yZSA9ICh0eXBlb2YgcmF3LnNjb3JlID09PSAnbnVtYmVyJykgPyByYXcuc2NvcmUgOiAxOwogICAgICAgIGNvbnN0IHEgPSB7IGlkOiBTdHJpbmcoaWQpLCBzY29yZTogc2NvcmUgfTsKICAgICAgICBpZiAocmF3LnR5cGUgPT09IDEzKSB7CiAgICAgICAgICBxLnFfdHlwZSA9IDEzOwogICAgICAgICAgcS5qc29uX2NvbnRlbnQgPSBKU09OLnN0cmluZ2lmeSh7IHR5cGU6ICdvbG0tbGlzdCcsIG5hbWU6ICd0cnVlLWZhbHNlJywgY2hpbGRyZW46IChyYXcuYW5zIHx8IFtdKS5tYXAodiA9PiAoeyBjb3JyZWN0OiB2ID09PSAnMScgfHwgdiA9PT0gMSB8fCB2ID09PSB0cnVlIH0pKSB9KTsKICAgICAgICB9IGVsc2UgaWYgKHJhdy50eXBlID09PSA2KSB7CiAgICAgICAgICBjb25zdCBuID0gTWF0aC5tYXgoMiwgcmF3LmNvdW50IHx8IChyYXcuYW5zIHx8IFtdKS5sZW5ndGggfHwgMik7CiAgICAgICAgICBxLnFfdHlwZSA9IDY7CiAgICAgICAgICBxLmpzb25fY29udGVudCA9IEpTT04uc3RyaW5naWZ5KHsgdHlwZTogJ29sbS1saXN0JywgbmFtZTogJ2xpbmstbGlzdCcsIGxpc3RUeXBlOiAnbWF0Y2hpbmcnLCBjaGlsZHJlbjogQXJyYXkuZnJvbSh7IGxlbmd0aDogbiB9LCBmdW5jdGlvbiAoXywgb2kpIHsgcmV0dXJuIHsgaWR4OiBvaSB9OyB9KSB9KTsKICAgICAgICB9IGVsc2UgaWYgKHJhdy50eXBlID09PSA0KSB7CiAgICAgICAgICBxLnFfdHlwZSA9IDExOwogICAgICAgICAgcS50eXBlID0gJ2ZpbGxtZS1pbnB1dCc7CiAgICAgICAgICBxLmNvbnRlbnQgPSBTdHJpbmcoKHJhdy5hbnMgJiYgcmF3LmFuc1swXSkgfHwgJycpOwogICAgICAgIH0gZWxzZSB7CiAgICAgICAgICBjb25zdCBjb3VudCA9IE1hdGgubWF4KDQsIHJhdy5jb3VudCB8fCA0KTsKICAgICAgICAgIGNvbnN0IGNob3NlbiA9IG5ldyBTZXQoKHJhdy5hbnMgfHwgW10pLm1hcChhID0+IHBhcnNlSW50KGEsIDEwKSkuZmlsdGVyKG4gPT4gTnVtYmVyLmlzRmluaXRlKG4pKSk7CiAgICAgICAgICBxLnFfdHlwZSA9IDE7CiAgICAgICAgICBxLmpzb25fY29udGVudCA9IEpTT04uc3RyaW5naWZ5KHsgdHlwZTogJ29sbS1saXN0JywgbmFtZTogJ2Nob2ljZScsIGNoaWxkcmVuOiBBcnJheS5mcm9tKHsgbGVuZ3RoOiBjb3VudCB9LCBmdW5jdGlvbiAoXywgb2kpIHsgcmV0dXJuIHsgY29ycmVjdDogY2hvc2VuLmhhcyhvaSkgfTsgfSkgfSk7CiAgICAgICAgfQogICAgICAgIHN5bnRoLnB1c2gocSk7CiAgICAgIH0pOwogICAgICBpZiAoIXN5bnRoLmxlbmd0aCkgcmV0dXJuIGZhbHNlOwogICAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBzeW50aDsKICAgICAgaWYgKCFhdXRvKSBhZGRMb2coJ/Cfp6wgROG7sW5nICcgKyBzeW50aC5sZW5ndGggKyAnIGPDonUgdOG7qyDEkcOhcCDDoW4ga2hvL3NlcnZlciDEkeG7gyBz4bq1biBzw6BuZyBu4buZcC4nLCAnb2snKTsKICAgICAgX3JlZnJlc2hRQ291bnQoKTsKICAgICAgcmV0dXJuIHRydWU7CiAgICB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBjb25zdCBBUElfS0VZV09SRFMgPSBbICdnZXQtcXVlc3Rpb24tb2YtaWRzJywgJ2dldC1xdWVzdGlvbj9iZWxvbmdzPTEnLCAnZ2V0LXF1ZXN0aW9uJywgJ2dldC10ZXN0JywgJ2dldC1jcnQtYW5zLWZpbGUnIF07CiAgZnVuY3Rpb24gcmVuZGVyQW5zd2Vyc0Jsb2NrKGxpc3QsIGhlYWRlck1zZykgewogICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWxvZ2JveCIpOwogICAgaWYgKCFib3gpIHJldHVybjsKICAgIGxldCBibG9jayA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1hbnMtYmxvY2siKTsKICAgIGlmICghYmxvY2spIHsKICAgICAgYmxvY2sgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKTsKICAgICAgYmxvY2suaWQgPSAidGwtYW5zLWJsb2NrIjsKICAgICAgYmxvY2suc3R5bGUuY3NzVGV4dCA9ICJib3JkZXItdG9wOjFweCBkYXNoZWQgcmdiYSgyNTUsMTkzLDcsLjM1KTttYXJnaW4tdG9wOjRweDtwYWRkaW5nLXRvcDo0cHgiOwogICAgICBib3guYXBwZW5kQ2hpbGQoYmxvY2spOwogICAgfQogICAgYmxvY2suaW5uZXJIVE1MID0gIiI7CiAgICB0cnkgeyBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSB7IGNsZWFyVGltZW91dChfYmFua0ZhbGxiYWNrVGltZXIpOyBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOyB9IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBjb25zdCBfX2J4ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWxvZ2JveCIpOyBpZiAoX19ieCkgX19ieC5jbGFzc0xpc3QuYWRkKCJoYXMtYW5zIik7IH0gY2F0Y2ggKF8pIHt9CiAgICBfYW5zd2Vyc1Nob3duID0gdHJ1ZTsKICAgIGlmIChoZWFkZXJNc2cpIGFkZExvZyhoZWFkZXJNc2csICJvayIpOwogICAgY29uc3QgaXRlbXMgPSBBcnJheS5pc0FycmF5KGxpc3QpID8gbGlzdCA6IFtdOwogICAgbGV0IGkgPSAwOwogICAgZnVuY3Rpb24gY2h1bmsoKSB7CiAgICAgIGNvbnN0IGZyYWcgPSBkb2N1bWVudC5jcmVhdGVEb2N1bWVudEZyYWdtZW50KCk7CiAgICAgIGZvciAobGV0IG4gPSAwOyBuIDwgMjUgJiYgaSA8IGl0ZW1zLmxlbmd0aDsgbisrLCBpKyspIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcSA9IGl0ZW1zW2ldOwogICAgICAgICAgY29uc3QgZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoImRpdiIpOwogICAgICAgICAgZC5jbGFzc05hbWUgPSAidGwtbG9nIGFucyI7CiAgICAgICAgICBjb25zdCBhbnMgPSAocS5hbnN3ZXJzIHx8IFtdKS5qb2luKCIgfCAiKTsKICAgICAgICAgIGQuaW5uZXJIVE1MID0gIjxiPlEiICsgKHEuaW5kZXggfHwgKGkgKyAxKSkgKyAiOjwvYj4gIiArIF9lc2NCYW5rKFN0cmluZyhxLnRpdGxlIHx8ICIiKS5zdWJzdHJpbmcoMCwgNjApKSArICcg4oaSIDxzcGFuIHN0eWxlPSJjb2xvcjojZmZjMTA3O2ZvbnQtd2VpZ2h0OjcwMDsiPicgKyBfZXNjQmFuayhhbnMpICsgIjwvc3Bhbj4iOwogICAgICAgICAgZnJhZy5hcHBlbmRDaGlsZChkKTsKICAgICAgICB9IGNhdGNoIChfKSB7ICAgfQogICAgICB9CiAgICAgIGJsb2NrLmFwcGVuZENoaWxkKGZyYWcpOwogICAgICBib3guc2Nyb2xsVG9wID0gYm94LnNjcm9sbEhlaWdodDsKICAgICAgaWYgKGkgPCBpdGVtcy5sZW5ndGgpIHNldFRpbWVvdXQoY2h1bmssIDgpOwogICAgICBlbHNlIGFkZExvZygi4pyFIMSQw6MgaGnhu4NuIHRo4buLICIgKyBpdGVtcy5sZW5ndGggKyAiIMSRw6FwIMOhbiIsICJhbnMiKTsKICAgIH0KICAgIGNodW5rKCk7CiAgfQogIGZ1bmN0aW9uIGhhbmRsZVJhd1Jlc3BvbnNlKHVybCwgdGV4dCkgewogICAgaWYgKCF1cmwgfHwgIXRleHQpIHJldHVybjsKICAgIGlmICh1cmwuaW5kZXhPZignZ2V0LWNydC1hbnMtZmlsZScpICE9PSAtMSkgeyB0cnkgeyBoYW5kbGVBbnNGaWxlUmVzcG9uc2UodXJsLCB0ZXh0KTsgfSBjYXRjaCAoXykge30gcmV0dXJuOyB9CiAgICBjb25zdCBpc1FBcGkgPSBBUElfS0VZV09SRFMuc29tZShrID0+IHVybC5pbmNsdWRlcyhrKSk7CiAgICBjb25zdCBpc0xlZyA9IHVybC5pbmNsdWRlcygnZ2V0LXF1ZXN0aW9uJykgfHwgdXJsLmluY2x1ZGVzKCdnZXQtdGVzdCcpIHx8IHRleHQuaW5jbHVkZXMoJ2pzb25fY29udGVudCcpIHx8IHRleHQuaW5jbHVkZXMoJyJxdWVzdGlvbnMiJyk7CiAgICBpZiAoIWlzUUFwaSAmJiAhaXNMZWcpIHJldHVybjsKICAgIGxldCBkYXRhOwogICAgdHJ5IHsKICAgICAgZGF0YSA9IEpTT04ucGFyc2UodGV4dCk7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybjsKICAgIH0KICAgIGxldCBxTGlzdCA9IGRhdGEucXVlc3Rpb25zIHx8IGRhdGEuZGF0YSB8fCBkYXRhLmFuc3dlcnMgfHwgKEFycmF5LmlzQXJyYXkoZGF0YSkgPyBkYXRhIDogbnVsbCk7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIHFMaXN0ICYmIHFMaXN0LnF1ZXN0aW9ucykgcUxpc3QgPSBxTGlzdC5xdWVzdGlvbnM7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIGRhdGEuZGF0YSAmJiBBcnJheS5pc0FycmF5KGRhdGEuZGF0YS5xdWVzdGlvbnMpKSBxTGlzdCA9IGRhdGEuZGF0YS5xdWVzdGlvbnM7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIGRhdGEucmVzdWx0ICYmIGRhdGEucmVzdWx0LnF1ZXN0aW9ucykgcUxpc3QgPSBkYXRhLnJlc3VsdC5xdWVzdGlvbnM7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIEFycmF5LmlzQXJyYXkoZGF0YS5pdGVtcykpIHFMaXN0ID0gZGF0YS5pdGVtczsKICAgIGlmICghQXJyYXkuaXNBcnJheShxTGlzdCkgfHwgcUxpc3QubGVuZ3RoID09PSAwKSByZXR1cm47CiAgICB0cnkgeyBjb25zdCBfX2J4MCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1sb2dib3giKTsgaWYgKF9fYngwKSBfX2J4MC5jbGFzc0xpc3QucmVtb3ZlKCJoYXMtYW5zIik7IH0gY2F0Y2ggKF8pIHt9CiAgICBfYW5zd2Vyc1Nob3duID0gZmFsc2U7CiAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBxTGlzdDsKICAgIGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0KICAgIF9iYW5rUmV0cnkgPSAwOwogICAgU0VTU0lPTi5tZXRhLmlkX3VzZXIgPSBxTGlzdFswXT8uaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKTsKICAgIFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlID0gZGF0YS5pZF9jb3Vyc2V3YXJlIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpX2MnKTsKICAgIFNFU1NJT04ubWV0YS5pZF9jYXRlID0gZGF0YS5pZF9jYXRlIHx8IGRhdGEuaWRfZXhhbSB8fCByaXBJZEZyb21VcmwoKTsKICAgIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPSBkYXRhLnN1YmplY3RfbmFtZSB8fCBkYXRhLnN1YmplY3QgfHwgZGF0YS5jYXRlX25hbWUgfHwgZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID0gZGF0YS50aXRsZSB8fCBkYXRhLm5hbWUgfHwgZGF0YS5leGVyY2lzZV90aXRsZSB8fCBkZXRlY3RFeGVyY2lzZVRpdGxlKCkgfHwgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgPSBkYXRhLnN1YmplY3RfaWQgfHwgZGF0YS5jYXRlX2lkIHx8IFNFU1NJT04ubWV0YS5zdWJqZWN0X2lkIHx8IG51bGw7CiAgICByZWZyZXNoU3ViamVjdFRpdGxlVUkoKTsKICAgIFNFU1NJT04ubWV0YS5pZF9zY2hvb2wgPSBkZXRlY3RTY2hvb2xJRChkYXRhKTsKICAgIFNFU1NJT04ubWV0YS5pZF9ncm91cCA9IGRldGVjdEdyb3VwSUQoKTsKICAgIGNvbnN0IG10ID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKTsKICAgIFNFU1NJT04ubWV0YS5jc3JmX3Rva2VuID0gbXQgPyBtdC5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSA6IHdpbmRvdy5jc3JmX3Rva2VuIHx8ICcnOwogICAgaWYgKHdpbmRvdy50b3RhbF90aW1lKSBTRVNTSU9OLnZpZGVvX2xlbmd0aCA9IE1hdGguY2VpbCh3aW5kb3cudG90YWxfdGltZSk7IGVsc2UgaWYgKGRhdGEudG90YWxfdGltZSkgU0VTU0lPTi52aWRlb19sZW5ndGggPSBNYXRoLmNlaWwoZGF0YS50b3RhbF90aW1lKTsKICAgIGlmIChkYXRhLnR5cGUgPT0gNSB8fCB3aW5kb3cubG9jYXRpb24uaHJlZi5pbmNsdWRlcygndmlkZW8nKSB8fCBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCd2aWRlbyxpZnJhbWVbc3JjKj0ieW91dHViZSJdJykpIFNFU1NJT04uYXV0b19tb2RlID0gJ3ZpZGVvJzsgZWxzZSBpZiAoZGF0YS50eXBlX2V4YW0gPT0gMSB8fCBkYXRhLmlzX2V4YW0gPT0gMSB8fCB3aW5kb3cuaXNfZXhhbSA9PSAxIHx8IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJy50aW1lLWNvdW50ZG93biwjc3VibWl0LXRlc3QnKSkgU0VTU0lPTi5hdXRvX21vZGUgPSAnZXhhbSc7IGVsc2UgU0VTU0lPTi5hdXRvX21vZGUgPSAncHJhY3RpY2UnOwogICAgY29uc3QgcWNFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1xY291bnQnKTsKICAgIGNvbnN0IG1kRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZS1kZXRlY3RlZCcpOwogICAgaWYgKHFjRWwpIHFjRWwudGV4dENvbnRlbnQgPSBxTGlzdC5sZW5ndGg7CiAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgaWYgKG1kRWwpIHsKICAgICAgbWRFbC50ZXh0Q29udGVudCA9IFNFU1NJT04uYXV0b19tb2RlLnRvVXBwZXJDYXNlKCk7CiAgICAgIGNvbnN0IG1zID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKTsKICAgICAgaWYgKG1zKSBtcy52YWx1ZSA9IFNFU1NJT04uYXV0b19tb2RlOwogICAgfQogICAgLy8gW3Y1NF0g4bqobiBsb2cgdGjDtG5nIGLDoW8gIvCfk6UgW23DtG4gP10gwrcgPGLDoGk+IOKAlCBu4bqhcCBOIGPDonUgaOG7j2kgKG1vZGUpLi4uIiB0aGVvIHnDqnUgY+G6p3U6IGdp4buvIGNo4bupYyBuxINuZywga2jDtG5nIGdoaSBsb2cgaW5mbyBuw6B5LgogICAgaWYgKFNFU1NJT04uY2xpZW50RGVjb2RlICE9PSBmYWxzZSkgewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGRjUSA9ICh0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJyA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdykuX190bEFuc3dlckNsaWVudCB8fCB3aW5kb3cuX190bEFuc3dlckNsaWVudDsKICAgICAgICBpZiAoZGNRICYmIGRjUS5kZWNvZGVJdGVtKSB7CiAgICAgICAgICBsZXQgbG9jYWxEZWNvZGVkID0gMDsKICAgICAgICAgIHFMaXN0ID0gcUxpc3QubWFwKGZ1bmN0aW9uIChxKSB7CiAgICAgICAgICAgIHRyeSB7IGNvbnN0IGQgPSBkY1EuZGVjb2RlSXRlbShxKTsgaWYgKGQgJiYgZCAhPT0gcSkgbG9jYWxEZWNvZGVkICs9IDE7IHJldHVybiBkOyB9IGNhdGNoIChfKSB7IHJldHVybiBxOyB9CiAgICAgICAgICB9KTsKICAgICAgICAgIGlmIChsb2NhbERlY29kZWQpIGFkZExvZygn8J+UkyDEkMOjIGdp4bqjaSBtw6MgY+G7pWMgYuG7mSAnICsgbG9jYWxEZWNvZGVkICsgJyBjw6J1IGjhu49pIGLhuq90IHThu6sgQVBJIE9MTSB0csaw4bubYyBraGkgZ+G7rWkgc2VydmVyLicsICdvaycpOwogICAgICAgIH0KICAgICAgfSBjYXRjaCAoXykge30KICAgIH0KICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgewogICAgICByZXR1cm47CiAgICB9CiAgICBjb25zdCBfX2Fuc1NpZyA9IChTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSB8fCAnJykgKyAnfCcgKyAoU0VTU0lPTi5tZXRhLmlkX2NhdGUgfHwgJycpICsgJ3wnICsgKFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJyk7CiAgICBpZiAoU0VTU0lPTi5jbGllbnREZWNvZGUgIT09IGZhbHNlICYmIEFycmF5LmlzQXJyYXkoU0VTU0lPTi5hbnNGaWxlQW5zd2VycykgJiYgU0VTU0lPTi5hbnNGaWxlQW5zd2Vycy5sZW5ndGggPiAwICYmIFNFU1NJT04uX2Fuc0ZpbGVTaWcgPT09IF9fYW5zU2lnKSB7CiAgICAgIGNvbnN0IGxvY2FsTiA9IFNFU1NJT04uYW5zRmlsZUFuc3dlcnMubGVuZ3RoOwogICAgICBhZGRMb2coJ+KchSBHaeG6o2kgbcOjIHRow6BuaCBjw7RuZyAnICsgbG9jYWxOICsgJyDEkcOhcCDDoW4gbmdheSB0csOqbiB0csOsbmggZHV54buHdCDigJQga2jDtG5nIGfhu61pIHnDqnUgY+G6p3UgZ2nhuqNpIG3DoyB04bubaSBzZXJ2ZXIuJywgJ29rJyk7CiAgICAgIHRyeSB7IF9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnModHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIHJldHVybjsKICAgIH0KICAgIC8vIFt2NTRdIOG6qG4gbG9nICLwn5SEIFNlcnZlciDEkWFuZyBnaeG6o2kgTiBjw6J1Li4uIiB0aGVvIHnDqnUgY+G6p3U7IHRp4bq/biB0csOsbmggZ+G7rWkgL3Byb2Nlc3MgduG6q24gY2jhuqF5IGLDrG5oIHRoxrDhu51uZy4KICAgIF9wcm9jZXNzSW5mbGlnaHQgPSB0cnVlOwogICAgX3Byb2Nlc3NTdGFydGVkQXQgPSBEYXRlLm5vdygpOwogICAgZ21Qb3N0KCcvcHJvY2VzcycsIHsKICAgICAga2V5OiBrZXksCiAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgcXVlc3Rpb25zOiBxTGlzdCwKICAgICAgbWV0YTogewogICAgICAgIGlkX3VzZXI6IFNFU1NJT04ubWV0YS5pZF91c2VyIHx8IGRldGVjdFVzZXJJRCgpLAogICAgICAgIGlkX2NhdGU6IFNFU1NJT04ubWV0YS5pZF9jYXRlLAogICAgICAgIGlkX2NvdXJzZXdhcmU6IFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlLAogICAgICAgIHN1YmplY3RfbmFtZTogU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJywKICAgICAgICBleGVyY2lzZV90aXRsZTogU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnLAogICAgICAgIHN1YmplY3RfaWQ6IFNFU1NJT04ubWV0YS5zdWJqZWN0X2lkIHx8IG51bGwsCiAgICAgICAgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCkKICAgICAgfQogICAgfSkudGhlbihyZXN1bHQgPT4gewogICAgICBfcHJvY2Vzc0luZmxpZ2h0ID0gZmFsc2U7CiAgICAgIGlmICghKHJlc3VsdC5zdWNjZXNzIHx8IHJlc3VsdC52YWxpZCkpIHsKICAgICAgICBhZGRMb2coJ+KdjCBTZXJ2ZXI6ICcgKyAocmVzdWx0Lm1lc3NhZ2UgfHwgJ0zhu5dpIGdp4bqjaSBtw6MnKSwgJ2VycicpOwogICAgICAgIHRyeSB7IF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjayh0cnVlKTsgfSBjYXRjaCAoXykge30KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKCFBcnJheS5pc0FycmF5KHJlc3VsdC5xdWVzdGlvbnMpIHx8ICFyZXN1bHQucXVlc3Rpb25zLmxlbmd0aCkgewogICAgICAgIGFkZExvZygn4oS577iPIFNlcnZlciBjaMawYSBjw7MgxJHDoXAgw6FuIOKAlCB04buxIHRyYSBraG8gxJHDoXAgw6FuLicsICd3YXJuJyk7CiAgICAgICAgdHJ5IHsgX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKHRydWUpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBjb25zdCBfX3ZhbGlkQW5zID0gKHJlc3VsdC5xdWVzdGlvbnMgfHwgW10pLnNvbWUocSA9PiBBcnJheS5pc0FycmF5KHEuYW5zd2VycykgJiYgcS5hbnN3ZXJzLnNvbWUoYSA9PiBhICYmIGEgIT09ICdLaMO0bmcgdOG7sSDEkeG7mW5nIHRyw61jaCB4deG6pXQgxJHGsOG7o2MuJyAmJiBhICE9PSAnTOG7l2kgZ2nhuqNpIG3DoycgJiYgYS5pbmRleE9mKCdxdcOhIGzhu5tuJykgPT09IC0xKSk7CiAgICAgIGlmICghX192YWxpZEFucykgewogICAgICAgIGFkZExvZygn4pqg77iPIMSQw6FwIMOhbiBzZXJ2ZXIgY2jGsGEgaOG7o3AgbOG7hyDigJQgdOG7sSB0cmEga2hvIMSRw6FwIMOhbi4nLCAnd2FybicpOwogICAgICAgIHRyeSB7IF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjayh0cnVlKTsgfSBjYXRjaCAoXykge30KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgcmVuZGVyQW5zd2Vyc0Jsb2NrKHJlc3VsdC5xdWVzdGlvbnMsICIiKTsKICAgIH0pLmNhdGNoKGUgPT4gewogICAgICBfcHJvY2Vzc0luZmxpZ2h0ID0gZmFsc2U7CiAgICAgIGFkZExvZygn4p2MIEzhu5dpIGvhur90IG7hu5FpIHNlcnZlcjogJyArIGUubWVzc2FnZSwgJ2VycicpOwogICAgICB0cnkgeyBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2sodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9CiAgICB9KTsKICAgIHRyeSB7IHNldFRpbWVvdXQoZnVuY3Rpb24gKCkgeyBpZiAoIV9hbnN3ZXJzU2hvd24gJiYgIV9wcm9jZXNzSW5mbGlnaHQpIHsgdHJ5IHsgX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKHRydWUpOyB9IGNhdGNoIChfKSB7fSB9IH0sIFBST0NFU1NfV0FJVF9CQU5LX01TKTsgfSBjYXRjaCAoXykge30KICB9CiAgKGZ1bmN0aW9uIGluamVjdFBhZ2VIb29rKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgY29kZSA9ICcoJyArIGZ1bmN0aW9uKCkgewogICAgICAgIGlmICh3aW5kb3cuX190bF9ob29rZWQpIHJldHVybjsKICAgICAgICB3aW5kb3cuX190bF9ob29rZWQgPSB0cnVlOwogICAgICAgIHdpbmRvdy5fX2t2X3FfYnVmID0gd2luZG93Ll9fa3ZfcV9idWYgfHwgW107CiAgICAgICAgZnVuY3Rpb24gX190bF9icmlkZ2VFbCgpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHZhciBiID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ19fdGxfcWJyaWRnZScpOwogICAgICAgICAgICBpZiAoIWIpIHsKICAgICAgICAgICAgICBiID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgICAgICAgYi5pZCA9ICdfX3RsX3FicmlkZ2UnOwogICAgICAgICAgICAgIGIuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgICAgICAgICAoZG9jdW1lbnQuYm9keSB8fCBkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQpLmFwcGVuZENoaWxkKGIpOwogICAgICAgICAgICB9CiAgICAgICAgICAgIHJldHVybiBiOwogICAgICAgICAgfSBjYXRjaCAoZSkgeyByZXR1cm4gbnVsbDsgfQogICAgICAgIH0KICAgICAgICBmdW5jdGlvbiBfX3RsX3B1c2godXJsLCB0ZXh0KSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB3aW5kb3cuX19rdl9xX2J1Zi5wdXNoKHsKICAgICAgICAgICAgICB1cmw6IHVybCwKICAgICAgICAgICAgICB0ZXh0OiB0ZXh0LAogICAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICB0cnkgeyBpZiAod2luZG93LnBhcmVudCAmJiB3aW5kb3cucGFyZW50ICE9PSB3aW5kb3cgJiYgQXJyYXkuaXNBcnJheSh3aW5kb3cucGFyZW50Ll9fa3ZfcV9idWYpKSB3aW5kb3cucGFyZW50Ll9fa3ZfcV9idWYucHVzaCh7IHVybDogdXJsLCB0ZXh0OiB0ZXh0LCB0czogRGF0ZS5ub3coKSB9KTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgdmFyIGIgPSBfX3RsX2JyaWRnZUVsKCk7CiAgICAgICAgICAgIGlmIChiKSB7CiAgICAgICAgICAgICAgdHJ5IHsgYi5zZXRBdHRyaWJ1dGUoJ2RhdGEtbGF0ZXN0JywgSlNPTi5zdHJpbmdpZnkoeyB1cmw6IHVybCwgdGV4dDogdGV4dCB9KSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgICAgdHJ5IHsgYi5kaXNwYXRjaEV2ZW50KG5ldyBDdXN0b21FdmVudCgnX190bF9xYnJpZGdlJywgeyBkZXRhaWw6IHsgdXJsOiB1cmwsIHRleHQ6IHRleHQgfSB9KSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgICAgdHJ5IHsgZG9jdW1lbnQuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ19fa3ZfcWRhdGEnLCB7IGRldGFpbDogeyB1cmw6IHVybCwgdGV4dDogdGV4dCB9IH0pKTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgd2luZG93LmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCdfX2t2X3FkYXRhJywgewogICAgICAgICAgICAgIGRldGFpbDogewogICAgICAgICAgICAgICAgdXJsOiB1cmwsCiAgICAgICAgICAgICAgICB0ZXh0OiB0ZXh0CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9KSk7CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICBmdW5jdGlvbiBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIG1ldGhvZCwgYm9keSkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIHUgPSAodXJsIHx8ICcnKS50b0xvd2VyQ2FzZSgpOwogICAgICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgIT09IC0xKSB7CiAgICAgICAgICAgICAgd2luZG93Ll9fdGxfbGFzdF9hbnNyZXEgPSB7IHVybDogdXJsLCBtZXRob2Q6IG1ldGhvZCB8fCAnR0VUJywgYm9keTogYm9keSB8fCBudWxsLCB0czogRGF0ZS5ub3coKSB9OwogICAgICAgICAgICB9CiAgICAgICAgICAgIGlmICh1LmluZGV4T2YoJ2dldC1xdWVzdGlvbicpICE9PSAtMSB8fCB1LmluZGV4T2YoJ2dldC10ZXN0JykgIT09IC0xKSB7CiAgICAgICAgICAgICAgd2luZG93Ll9fdGxfbGFzdF9xcmVxID0gewogICAgICAgICAgICAgICAgdXJsOiB1cmwsCiAgICAgICAgICAgICAgICBtZXRob2Q6IG1ldGhvZCB8fCAnR0VUJywKICAgICAgICAgICAgICAgIGJvZHk6IGJvZHkgfHwgbnVsbCwKICAgICAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgdmFyIF9fbyA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuOwogICAgICAgIHZhciBfX3MgPSBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgICAgICBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbiA9IGZ1bmN0aW9uKG0sIHUpIHsKICAgICAgICAgIHRoaXMuX190bF91cmwgPSB1OwogICAgICAgICAgcmV0dXJuIF9fby5hcHBseSh0aGlzLCBhcmd1bWVudHMpOwogICAgICAgIH07CiAgICAgICAgdHJ5IHsgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4uX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQgPSBmdW5jdGlvbihib2R5KSB7CiAgICAgICAgICB2YXIgc2VsZiA9IHRoaXM7CiAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcShzZWxmLl9fdGxfdXJsIHx8ICcnLCAnUE9TVCcsIGJvZHkgfHwgbnVsbCk7CiAgICAgICAgICB0aGlzLmFkZEV2ZW50TGlzdGVuZXIoJ2xvYWQnLCBmdW5jdGlvbigpIHsKICAgICAgICAgICAgaWYgKHNlbGYuc3RhdHVzID09PSAyMDApIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0pOwogICAgICAgICAgcmV0dXJuIF9fcy5hcHBseSh0aGlzLCBhcmd1bWVudHMpOwogICAgICAgIH07CiAgICAgICAgdHJ5IHsgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQuX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgdmFyIF9fZiA9IHdpbmRvdy5mZXRjaDsKICAgICAgICB3aW5kb3cuZmV0Y2ggPSBmdW5jdGlvbigpIHsKICAgICAgICAgIHZhciBhcmdzID0gYXJndW1lbnRzOwogICAgICAgICAgdmFyIHVybCA9IHR5cGVvZiBhcmdzWzBdID09PSAnc3RyaW5nJyA/IGFyZ3NbMF0gOiBhcmdzWzBdICYmIGFyZ3NbMF0udXJsID8gYXJnc1swXS51cmwgOiAnJzsKICAgICAgICAgIHZhciBvcHRzID0gYXJnc1sxXSB8fCAodHlwZW9mIGFyZ3NbMF0gPT09ICdvYmplY3QnID8gYXJnc1swXSA6IG51bGwpOwogICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEodXJsLCBvcHRzICYmIG9wdHMubWV0aG9kIHx8ICdHRVQnLCBvcHRzICYmIG9wdHMuYm9keSB8fCBudWxsKTsKICAgICAgICAgIHJldHVybiBfX2YuYXBwbHkodGhpcywgYXJncykudGhlbihmdW5jdGlvbihyZXMpIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICB2YXIgY2wgPSByZXMuY2xvbmUoKTsKICAgICAgICAgICAgICBjbC50ZXh0KCkudGhlbihmdW5jdGlvbih0KSB7CiAgICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgICBfX3RsX3B1c2godXJsIHx8IHJlcy51cmwgfHwgJycsIHQpOwogICAgICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgcmV0dXJuIHJlczsKICAgICAgICAgIH0pOwogICAgICAgIH07CiAgICAgICAgdHJ5IHsgd2luZG93LmZldGNoLl9fa3ZPd24gPSB0cnVlOyB9IGNhdGNoIChlKSB7fQogICAgICAgIGZ1bmN0aW9uIF9fdGxfaG9va0ZyYW1lKHcpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGlmICghdyB8fCB3Ll9fdGxfaG9va2VkX2ZyYW1lKSByZXR1cm47CiAgICAgICAgICAgIHcuX190bF9ob29rZWRfZnJhbWUgPSB0cnVlOwogICAgICAgICAgICB3Ll9fa3ZfcV9idWYgPSB3Ll9fa3ZfcV9idWYgfHwgW107CiAgICAgICAgICAgIHZhciBveCA9IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgICAgICAgIHZhciBvcyA9IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQ7CiAgICAgICAgICAgIHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4gPSBmdW5jdGlvbihtLCB1KSB7IHRoaXMuX190bF91cmwgPSB1OyByZXR1cm4gb3guYXBwbHkodGhpcywgYXJndW1lbnRzKTsgfTsKICAgICAgICAgICAgdHJ5IHsgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3Blbi5fX2t2T3duID0gdHJ1ZTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKGJvZHkpIHsKICAgICAgICAgICAgICB2YXIgc2VsZiA9IHRoaXM7CiAgICAgICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEoc2VsZi5fX3RsX3VybCB8fCAnJywgJ1BPU1QnLCBib2R5IHx8IG51bGwpOwogICAgICAgICAgICAgIHNlbGYuYWRkRXZlbnRMaXN0ZW5lcignbG9hZCcsIGZ1bmN0aW9uKCkgewogICAgICAgICAgICAgICAgaWYgKHNlbGYuc3RhdHVzID09PSAyMDApIHsgdHJ5IHsgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOyB9IGNhdGNoIChlKSB7fSB9CiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgcmV0dXJuIG9zLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7CiAgICAgICAgICAgIH07CiAgICAgICAgICAgIHRyeSB7IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQuX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIHZhciBvZiA9IHcuZmV0Y2g7CiAgICAgICAgICAgIHcuZmV0Y2ggPSBmdW5jdGlvbigpIHsKICAgICAgICAgICAgICB2YXIgYXJncyA9IGFyZ3VtZW50czsKICAgICAgICAgICAgICB2YXIgdXJsID0gdHlwZW9mIGFyZ3NbMF0gPT09ICdzdHJpbmcnID8gYXJnc1swXSA6IChhcmdzWzBdICYmIGFyZ3NbMF0udXJsKSB8fCAnJzsKICAgICAgICAgICAgICB2YXIgb3B0cyA9IGFyZ3NbMV0gfHwgKHR5cGVvZiBhcmdzWzBdID09PSAnb2JqZWN0JyA/IGFyZ3NbMF0gOiBudWxsKTsKICAgICAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIChvcHRzICYmIG9wdHMubWV0aG9kKSB8fCAnR0VUJywgKG9wdHMgJiYgb3B0cy5ib2R5KSB8fCBudWxsKTsKICAgICAgICAgICAgICByZXR1cm4gb2YuYXBwbHkodGhpcywgYXJncykudGhlbihmdW5jdGlvbihyZXMpIHsKICAgICAgICAgICAgICAgIHRyeSB7IHJlcy5jbG9uZSgpLnRleHQoKS50aGVuKGZ1bmN0aW9uKHQpIHsgX190bF9wdXNoKHVybCB8fCByZXMudXJsIHx8ICcnLCB0KTsgfSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgICAgICByZXR1cm4gcmVzOwogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICB9OwogICAgICAgICAgICB0cnkgeyB3LmZldGNoLl9fa3ZPd24gPSB0cnVlOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgZnVuY3Rpb24gX190bF9ob29rRnJhbWVzKCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGZyYW1lcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2lmcmFtZSxmcmFtZScpOwogICAgICAgICAgICBmb3IgKHZhciBpID0gMDsgaSA8IGZyYW1lcy5sZW5ndGg7IGkrKykgewogICAgICAgICAgICAgIHRyeSB7IF9fdGxfaG9va0ZyYW1lKGZyYW1lc1tpXS5jb250ZW50V2luZG93KTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgX190bF9ob29rRnJhbWVzKCk7CiAgICAgICAgdmFyIF9fZnJhbWVJdiA9IHNldEludGVydmFsKF9fdGxfaG9va0ZyYW1lcywgMTUwMCk7CiAgICAgICAgc2V0VGltZW91dChmdW5jdGlvbigpIHsgdHJ5IHsgY2xlYXJJbnRlcnZhbChfX2ZyYW1lSXYpOyB9IGNhdGNoIChlKSB7fSB9LCAxMjAwMDApOwogICAgICB9ICsgJykoKTsnOwogICAgICBsZXQgX19pbmpUcmllcyA9IDA7CiAgICAgIGZ1bmN0aW9uIF9faW5qZWN0SG9vaygpewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBzRWwgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzY3JpcHQnKTsKICAgICAgICAgIHNFbC50ZXh0Q29udGVudCA9IGNvZGU7CiAgICAgICAgICAoZG9jdW1lbnQuaGVhZCB8fCBkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQpLmFwcGVuZENoaWxkKHNFbCk7CiAgICAgICAgICBzRWwucmVtb3ZlKCk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICBpZiAoKytfX2lualRyaWVzIDwgMTUpIHNldFRpbWVvdXQoX19pbmplY3RIb29rLCA2MDApOyAKICAgICAgfQogICAgICBfX2luamVjdEhvb2soKTsKICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgY29uc29sZS53YXJuKCdbVExdIGluamVjdCBmYWlsJywgZSk7CiAgICB9CiAgfSkoKTsKICBmdW5jdGlvbiBzZXR1cEtWQnVmUmVhZGVyKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgVVcgPSB0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJyA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgICAgbGV0IHByb2Nlc3NlZCA9IDA7CiAgICAgIGZ1bmN0aW9uIGRyYWluKCkgewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgaWYgKCFBcnJheS5pc0FycmF5KGJ1ZikgfHwgYnVmLmxlbmd0aCA8PSBwcm9jZXNzZWQpIHJldHVybjsKICAgICAgICAgIGZvciAobGV0IGkgPSBwcm9jZXNzZWQ7IGkgPCBidWYubGVuZ3RoOyBpKyspIHsKICAgICAgICAgICAgY29uc3QgaXQgPSBidWZbaV07CiAgICAgICAgICAgIGlmIChpdCAmJiBpdC51cmwgJiYgaXQudGV4dCkgewogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShpdC51cmwsIGl0LnRleHQpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIHByb2Nlc3NlZCA9IGJ1Zi5sZW5ndGg7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfQogICAgICB0cnkgewogICAgICAgIFVXLmFkZEV2ZW50TGlzdGVuZXIoJ19fa3ZfcWRhdGEnLCBmdW5jdGlvbihldnQpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGQgPSBldnQgJiYgZXZ0LmRldGFpbDsKICAgICAgICAgICAgaWYgKGQgJiYgZC51cmwgJiYgZC50ZXh0KSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKGQudXJsLCBkLnRleHQpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYnVmKSkgcHJvY2Vzc2VkID0gYnVmLmxlbmd0aDsKICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfSk7CiAgICAgICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignX19rdl9xZGF0YScsIGZ1bmN0aW9uKGV2dCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgY29uc3QgZCA9IGV2dCAmJiBldnQuZGV0YWlsOwogICAgICAgICAgICBpZiAoZCAmJiBkLnVybCAmJiBkLnRleHQpIHsKICAgICAgICAgICAgICB0cnkgeyBoYW5kbGVSYXdSZXNwb25zZShkLnVybCwgZC50ZXh0KTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgICAgIGlmIChBcnJheS5pc0FycmF5KGJ1ZikpIHByb2Nlc3NlZCA9IGJ1Zi5sZW5ndGg7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfSk7CiAgICAgICAgdmFyIGJyaWRnZUVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ19fdGxfcWJyaWRnZScpOwogICAgICAgIGlmIChicmlkZ2VFbCkgewogICAgICAgICAgYnJpZGdlRWwuYWRkRXZlbnRMaXN0ZW5lcignX190bF9xYnJpZGdlJywgZnVuY3Rpb24oZXZ0KSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgY29uc3QgZCA9IGV2dCAmJiBldnQuZGV0YWlsOwogICAgICAgICAgICAgIGlmIChkICYmIGQudXJsICYmIGQudGV4dCkgewogICAgICAgICAgICAgICAgdHJ5IHsgaGFuZGxlUmF3UmVzcG9uc2UoZC51cmwsIGQudGV4dCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYnVmKSkgcHJvY2Vzc2VkID0gYnVmLmxlbmd0aDsKICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICB9KTsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHZhciBsYXRlc3QgPSBicmlkZ2VFbC5nZXRBdHRyaWJ1dGUoJ2RhdGEtbGF0ZXN0Jyk7CiAgICAgICAgICAgIGlmIChsYXRlc3QpIHsKICAgICAgICAgICAgICB2YXIgcCA9IEpTT04ucGFyc2UobGF0ZXN0KTsKICAgICAgICAgICAgICBpZiAocCAmJiBwLnVybCAmJiBwLnRleHQpIGhhbmRsZVJhd1Jlc3BvbnNlKHAudXJsLCBwLnRleHQpOwogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0KICAgICAgfSBjYXRjaCAoXykge30KICAgICAgZHJhaW4oKTsKICAgICAgaWYgKGRvY3VtZW50LnJlYWR5U3RhdGUgPT09ICdsb2FkaW5nJykgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsIGRyYWluKTsgZWxzZSBzZXRUaW1lb3V0KGRyYWluLCA4MDApOwogICAgICBjb25zdCBpdiA9IHNldEludGVydmFsKGRyYWluLCAxNTApOwogICAgICBzZXRUaW1lb3V0KCgpID0+IGNsZWFySW50ZXJ2YWwoaXYpLCA5MGUzKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIHNldHVwS1ZCdWZSZWFkZXIoKTsKICBhc3luYyBmdW5jdGlvbiBzdGFydHVwKCkgewogICAgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oJ190bF9yZW1vdGVfbG9ja2VkJyk7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKCdfdGxfcG9pc29uZWQnKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IF9taWdyYXRlQ29kZUNhY2hlcygpOyB9IGNhdGNoIChfKSB7fQogICAgY29uc3Qgc3RvcmVkS2V5ID0gX3NMUy5nZXQoTFNfS0VZKTsKICAgIGNvbnN0IHN0b3JlZEV4cCA9IF9zTFMuZ2V0KExTX0VYUCk7CiAgICBpZiAoc3RvcmVkS2V5KSB7CiAgICAgIGlmIChzdG9yZWRFeHApIHsKICAgICAgICBjb25zdCBleHBNcyA9IF9leHBNcyhzdG9yZWRFeHApOwogICAgICAgIGlmIChleHBNcyAmJiBleHBNcyA8IERhdGUubm93KCkpIHsKICAgICAgICAgIHRyeSB7IF9zZWxmVW5pbnN0YWxsU2NyaXB0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBidWlsZExvY2tTY3JlZW4oJ+KPsCBLZXkgxJHDoyBo4bq/dCBo4bqhbiEgVnVpIGzDsm5nIG5o4bqtcCBrZXkgbeG7m2kuJyk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICB9CiAgICAgIHRyeSB7CiAgICAgICAgQ1VSUkVOVF9LRVkgPSBzdG9yZWRLZXk7CiAgICAgICAgS0VZX1NUQVRVUyA9IHsgdmFsaWQ6IHRydWUsIHR5cGU6IF9zTFMuZ2V0KExTX1RZUEUpIHx8ICdUSFVPTkcnLCBleHBpcmVzX2F0OiBzdG9yZWRFeHAgfHwgJycgfTsKICAgICAgICBjcmVhdGVVSSh0cnVlKTsKICAgICAgICB0cnkgeyBfc3RhcnRQYW5lbFdhdGNoZG9nKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgY29uc3QgY3VycmVudE9sbSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsKICAgICAgICAgIGtleTogc3RvcmVkS2V5LAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgb2xtX3VzZXI6IGN1cnJlbnRPbG0KICAgICAgICB9KTsKICAgICAgICBpZiAoci5zdWNjZXNzIHx8IHIudmFsaWQpIHsKICAgICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IHIub2xtX3VzZXIgfHwgci5vbG1fYWNjb3VudCB8fCAnJzsKICAgICAgICAgIGlmIChzZXJ2ZXJPbG0gJiYgY3VycmVudE9sbSAmJiBjdXJyZW50T2xtICE9PSAnS2hvbmdYYWNEaW5oJykgewogICAgICAgICAgICBpZiAoc2VydmVyT2xtLnRvTG93ZXJDYXNlKCkgIT09IGN1cnJlbnRPbG0udG9Mb3dlckNhc2UoKSkgewogICAgICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICAgICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfVFlQRSk7CiAgICAgICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfRVhQKTsKICAgICAgICAgICAgICBoYW5kbGVPbG1NaXNtYXRjaChzZXJ2ZXJPbG0sIGN1cnJlbnRPbG0pOwogICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgS0VZX1NUQVRVUyA9IHsgdmFsaWQ6IHRydWUsIHR5cGU6IHIudHlwZSwgZXhwaXJlc19hdDogci5leHBpcmVzX2F0IH07CiAgICAgICAgICBfc0xTLnNldChMU19UWVBFLCByLnR5cGUgfHwgJ1RIVU9ORycpOwogICAgICAgICAgX3NMUy5zZXQoTFNfRVhQLCByLmV4cGlyZXNfYXQgfHwgJycpOwogICAgICAgICAgaWYgKHIudWlfdGhlbWUpIF9hcHBseVJlbW90ZVRoZW1lKHIudWlfdGhlbWUpOwogICAgICAgICAgaWYgKHR5cGVvZiByLmNsaWVudERlY29kZSA9PT0gJ2Jvb2xlYW4nKSB7CiAgICAgICAgICAgIFNFU1NJT04uY2xpZW50RGVjb2RlID0gci5jbGllbnREZWNvZGU7CiAgICAgICAgICAgIGlmICghci5jbGllbnREZWNvZGUpIHsgdHJ5IHsgZGVsZXRlIHdpbmRvdy5fX3RsQW5zd2VyQ2xpZW50OyB9IGNhdGNoIChfKSB7fSB9CiAgICAgICAgICB9CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IF9fdHJhbnNpZW50VmVyaWZ5ID0gISEociAmJiAoci5pbmZyYUVycm9yIHx8IHIudGVtcG9yYXJ5IHx8IHIuX2h0dHBTdGF0dXMgPT09IDQyOSB8fCByLl9odHRwU3RhdHVzID09PSA0MDggfHwgIXIuX2h0dHBTdGF0dXMgfHwgKHIuX2h0dHBTdGF0dXMgPj0gNTAwICYmIHIuX2h0dHBTdGF0dXMgPCA2MDApIHx8IC904bqhbXxt4bqhbmd8dGltZW91dHxs4buXaSBzZXJ2ZXJ8dW5hdmFpbGFibGV8cmV0cnl8a3YvaS50ZXN0KFN0cmluZyhyLm1lc3NhZ2UgfHwgJycpKSkpOwogICAgICAgICAgaWYgKF9fdHJhbnNpZW50VmVyaWZ5KSB7CiAgICAgICAgICAgIF9zY2hlZHVsZVZlcmlmeVJldHJ5KCk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGlmIChyICYmIChyLl9odHRwU3RhdHVzID09PSA0MDMgfHwgci5yZXZva2VkIHx8IHIuYmFubmVkIHx8IHIuYmxvY2tlZCkpIHsKICAgICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHRodSBo4buTaSBxdXnhu4FuOiB0aGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBpZiAociAmJiByLl9odHRwU3RhdHVzID09PSA0MDEpIHsKICAgICAgICAgICAgdHJ5IHsgX3NlbGZVbmluc3RhbGxTY3JpcHQoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgYnVpbGRMb2NrU2NyZWVuKHIubWVzc2FnZSB8fCAnS2V5IGtow7RuZyBjw7JuIGjhu6NwIGzhu4cgaG/hurdjIGtow7RuZyB04buTbiB04bqhaSEnKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgX3NjaGVkdWxlVmVyaWZ5UmV0cnkoKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKG5ldEVycikgewogICAgICAgIF9zY2hlZHVsZVZlcmlmeVJldHJ5KCk7CiAgICAgIH0KICAgIH0gZWxzZSB7CiAgICAgIGJ1aWxkTG9ja1NjcmVlbigpOwogICAgfQogICAgc2V0SW50ZXJ2YWwoYXN5bmMgKCkgPT4gewogICAgICBpZiAoIUNVUlJFTlRfS0VZKSByZXR1cm47CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgY3VycmVudE9sbSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsKICAgICAgICAgIGtleTogQ1VSUkVOVF9LRVksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBvbG1fdXNlcjogY3VycmVudE9sbQogICAgICAgIH0pOwogICAgICAgIGlmIChyICYmIHIucmV2b2tlZCkgewogICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKHIgJiYgKHIuaW5mcmFFcnJvciB8fCByLnRlbXBvcmFyeSB8fCByLl9odHRwU3RhdHVzID09PSA0MjkgfHwgci5faHR0cFN0YXR1cyA9PT0gNDA4IHx8ICFyLl9odHRwU3RhdHVzIHx8IChyLl9odHRwU3RhdHVzID49IDUwMCAmJiByLl9odHRwU3RhdHVzIDwgNjAwKSB8fCAvdOG6oW18beG6oW5nfHRpbWVvdXR8bOG7l2kgc2VydmVyfHVuYXZhaWxhYmxlfHJldHJ5fGt2L2kudGVzdChTdHJpbmcoci5tZXNzYWdlIHx8ICcnKSkpKSByZXR1cm47CiAgICAgICAgaWYgKCEoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgICAgICBpZiAociAmJiAoci5faHR0cFN0YXR1cyA9PT0gNDAzIHx8IHIucmV2b2tlZCB8fCByLmJhbm5lZCB8fCByLmJsb2NrZWQpKSB7CiAgICAgICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgaWYgKHIgJiYgci5faHR0cFN0YXR1cyA9PT0gNDAxKSB7CiAgICAgICAgICAgIHRyeSB7IF9zZWxmVW5pbnN0YWxsU2NyaXB0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgICAgICAgICAgX3NlY1Nlc3Npb24gPSB7IHRva2VuOiBudWxsLCBleHA6IDAsIGZwSGFzaDogbnVsbCwgc2VxOiAxIH07CiAgICAgICAgICAgIENVUlJFTlRfREVWSUNFID0gJyc7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KaoO+4jycsCiAgICAgICAgICAgICAgdGl0bGU6ICdLRVkgxJDDgyBC4buKIEtIw5NBIScsCiAgICAgICAgICAgICAgbGluZXM6IFsgci5tZXNzYWdlIHx8ICdLZXkgxJHDoyBi4buLIHbDtCBoaeG7h3UgaG/DoSEnIF0sCiAgICAgICAgICAgICAgb25PazogKCkgPT4gYnVpbGRMb2NrU2NyZWVuKHIubWVzc2FnZSB8fCAnS2V5IMSRw6MgYuG7iyB2w7QgaGnhu4d1IGhvw6EhJykKICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIF9zY2hlZHVsZVZlcmlmeVJldHJ5KCk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IHIub2xtX3VzZXIgfHwgci5vbG1fYWNjb3VudCB8fCAnJzsKICAgICAgICAgIGlmIChzZXJ2ZXJPbG0gJiYgY3VycmVudE9sbSAmJiBjdXJyZW50T2xtICE9PSAnS2hvbmdYYWNEaW5oJykgewogICAgICAgICAgICBpZiAoc2VydmVyT2xtLnRvTG93ZXJDYXNlKCkgIT09IGN1cnJlbnRPbG0udG9Mb3dlckNhc2UoKSkgewogICAgICAgICAgICAgIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSk7CiAgICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwgNSAqIDYwICogMWUzKTsKICB9CiAgdHJ5IHsgX2luaXRHdWFyZCgpOyB9IGNhdGNoIChfKSB7fQogIGlmIChkb2N1bWVudC5yZWFkeVN0YXRlID09PSAnbG9hZGluZycpIHsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ0RPTUNvbnRlbnRMb2FkZWQnLCBzdGFydHVwKTsKICB9IGVsc2UgewogICAgc3RhcnR1cCgpOwogIH0KfSkoKTsK';
const CONNECTOR_MODULE_VERSION = parseInt(process.env.CONNECTOR_MODULE_VERSION || '55', 10);
let CONNECTOR_MODULE_SRC = process.env.CONNECTOR_MODULE_SRC || "";

if (!CONNECTOR_MODULE_SRC) {
  try {
    const candidates = [
      process.env.CONNECTOR_MODULE_PATH,
      path.join(__dirname, "connector.module.js"),
      path.join(process.cwd(), "connector.module.js"),
      "./connector.module.js"
    ].filter(Boolean);
    let loaded = false;
    for (const p of candidates) {
      try {
        const src = fs.readFileSync(p, "utf8");
        if (src && src.length > 500) {
          CONNECTOR_MODULE_SRC = src;
          console.log("[v8] Đã nạp connector module từ file " + p + " (" + CONNECTOR_MODULE_SRC.length + " bytes)");
          loaded = true;
          break;
        }
      } catch (_) {}
    }
    if (!loaded) throw new Error("Không tìm thấy connector module ở các đường dẫn đã dò");
  } catch (e) {
    try {
      CONNECTOR_MODULE_SRC = Buffer.from(CONNECTOR_MODULE_EMBEDDED_B64, "base64").toString("utf8");
      console.log("[v8] Đã nạp connector module từ EMBEDDED base64 (" + CONNECTOR_MODULE_SRC.length + " bytes) — self-contained.");
    } catch (e2) {
      console.warn("[v8] Lỗi giải mã embedded connector. Loader sẽ nhận code rỗng.");
      CONNECTOR_MODULE_SRC = "console.warn(\"[loader] Connector module lỗi trên server.\");";
    }
  }
}

(function validateConnectorAtBoot() {
  try {
    const patched = patchConnectorSrc(CONNECTOR_MODULE_SRC);
    const chk = compileCheckJs(patched, "connector-boot");
    if (chk.ok) {
      console.log("[HARDEN] Connector syntax OK (" + CONNECTOR_MODULE_SRC.length + " bytes, patched " + patched.length + " bytes).");
      return;
    }
    console.error("[HARDEN] Connector module loi syntax: " + chk.error);
    try {
      const embedded = Buffer.from(CONNECTOR_MODULE_EMBEDDED_B64, "base64").toString("utf8");
      const embChk = compileCheckJs(patchConnectorSrc(embedded), "connector-embedded-boot");
      if (embChk.ok) {
        CONNECTOR_MODULE_SRC = embedded;
        console.warn("[HARDEN] Rollback connector sang EMBEDDED base64 thanh cong.");
      }
    } catch (e2) {
      console.error("[HARDEN] Rollback embedded that bai: " + (e2 && e2.message || e2));
    }
  } catch (_) {}
})();

const SAFE_MAINTENANCE_SRC = ';(function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#0d1117;color:#ff6b6b;display:flex;align-items:center;justify-content:center;font-family:monospace;font-size:14px;padding:20px;text-align:center;";d.textContent="[HARDEN] Loader: server dang cap nhat, vui long tai lai sau vai phut.";(document.documentElement||document.body).appendChild(d);}catch(_){}})();\n';
function compileCheckJs(src, label) {
  try {
    new vm.Script(String(src == null ? "" : src), {
      filename: (label || "payload") + ".js"
    });
    return { ok: true, error: null };
  } catch (e) {
    return {
      ok: false,
      error: (e && e.name ? e.name + ": " : "") + (e && e.message ? e.message : String(e))
    };
  }
}
function safeJs(src, label) {
  const chk = compileCheckJs(src, label);
  if (chk.ok) return { src, ok: true, error: null };
  try {
    adminLog('js-syntax-invalid', { label: label, error: chk.error, bytes: String(src || '').length });
  } catch (_) {}
  console.error('[HARDEN] Payload JS loi syntax (' + label + '): ' + chk.error + ' — dung payload bao tri.');
  return { src: SAFE_MAINTENANCE_SRC, ok: false, error: chk.error };
}

function deRetryLoader(src) {
  try {
    let out = String(src == null ? "" : src);
    out = out.replace(/bgRetries\s*<\s*6/g, "bgRetries < 2");
    out = out.replace(/bgRetries\s*<\s*4/g, "bgRetries < 2");
    return out;
  } catch (_) {
    return src;
  }
}


const CONNECTOR_SHELL_SRC = ";(function(){\n'use strict';\nvar __enc = new TextEncoder(), __dec = new TextDecoder(), __deriveMemo = { k: \"\", v: null }, __menuKeyMemo = { p: \"\", v: null };\nfunction __tlBrowserAllowed(){\n  var ua = String((typeof navigator !== 'undefined' && navigator.userAgent) || '').toLowerCase();\n  var mobileAndroid = /android/.test(ua);\n  var iosMobile = /iphone|ipad|ipod/i.test(ua);\n  var iosFirefox = iosMobile && /fxios/i.test(ua);\n  var androidAutomation = /webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|ldplayer|memu|emulator|genymotion|sdk_gphone|emulator64/i.test(ua);\n  var androidReal = mobileAndroid && !androidAutomation;\n  return androidReal || iosFirefox;\n}\nif (!__tlBrowserAllowed()) { try { console.info('[TL] Chỉ hỗ trợ Android thật và Firefox trên iOS.'); } catch (_) {} return; }\nvar SERVER_BASE = \"__TL_SERVER_BASE__\";\nvar API_SECRET = \"__TL_API_SECRET__\";\nvar LS_KEY = '_tl_conn_key';\nvar LS_TYPE = '_tl_conn_type';\nvar LS_EXP = '_tl_conn_exp';\nvar SERVER_OFFLINE_MSG = ''; \nvar MENU_CACHE_KEY = '_tl_menu_enc_v4';\nfunction _menuHash(s){ var h=0; for (var i=0;i<s.length;i++){ h=((h<<5)-h)+s.charCodeAt(i); h|=0; } return String(h); }\nfunction parseExpMs(e){ if(!e) return 0; var s=String(e).trim(); var n=typeof e==='number'?e:Date.parse(s); if(isNaN(n)){ var m=s.match(/^(\\d{1,2})\\/(\\d{1,2})\\/(\\d{4})(?:[ ](\\d{1,2}):(\\d{1,2})(?::(\\d{1,2}))?)?$/); if(m){ n=new Date(+m[3], +m[2]-1, +m[1], +(m[4]||23), +(m[5]||59), +(m[6]||59)).getTime(); } } if(isNaN(n)||n<=0) return 0; if(n<1e10) n*=1000; return n; }\nfunction _b64Buf(buf){ var b=''; for (var i=0;i<buf.length;i++) b+=String.fromCharCode(buf[i]); return btoa(b); }\nfunction _unb64Buf(s){ var b=atob(s); var a=new Uint8Array(b.length); for (var i=0;i<b.length;i++) a[i]=b.charCodeAt(i); return a; }\nasync function _menuAesKey(){ if(!crypto||!crypto.subtle||!crypto.subtle.importKey) throw new Error('crypto.subtle không khả dụng (iOS)'); var p=(lsGet(LS_KEY)||'')+'|'+API_SECRET; if (__menuKeyMemo.p === p && __menuKeyMemo.v) return __menuKeyMemo.v; var base=await crypto.subtle.importKey('raw',__enc.encode(p),'PBKDF2',false,['deriveBits']); var bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:__enc.encode('godmode-menu-salt'),iterations:20000,hash:'SHA-256'},base,256); var v=await crypto.subtle.importKey('raw',bits,{name:'AES-GCM'},false,['encrypt','decrypt']); __menuKeyMemo.p=p; __menuKeyMemo.v=v; return v; }\nasync function saveMenuCache(src, expMs){ try{ if(!src||src.length<200) return; var key=await _menuAesKey(); var iv=crypto.getRandomValues(new Uint8Array(12)); var pt=__enc.encode(src); var ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,pt); var blob={v:1,k:_menuHash(lsGet(LS_KEY)||''),iv:_b64Buf(iv),data:_b64Buf(new Uint8Array(ct)),exp:(expMs&&expMs>Date.now())?expMs:(Date.now()+10*60e3), fp:_menuFP()}; lsSet(MENU_CACHE_KEY,JSON.stringify(blob)); }catch(_){} }\nasync function readMenuCache(){ try{ var raw=lsGet(MENU_CACHE_KEY); if(!raw) return null; var b=JSON.parse(raw); if(!b||!b.data||!b.iv) return null; if(b.fp && b.fp !== _menuFP()){ lsDel(MENU_CACHE_KEY); return null; } if(b.k!==_menuHash(lsGet(LS_KEY)||'')){ lsDel(MENU_CACHE_KEY); return null; } if(b.exp<=Date.now()){ lsDel(MENU_CACHE_KEY); return null; } var key=await _menuAesKey(); var pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:_unb64Buf(b.iv)},key,_unb64Buf(b.data)); return __dec.decode(pt); }catch(_){ try{ lsDel(MENU_CACHE_KEY); }catch(__){} return null; } }\nfunction clearMenuCache(){ lsDel(MENU_CACHE_KEY); }\nfunction _menuFP(){ try{ var s=getHWID()+'|'+(navigator.userAgent||'')+'|'+(screen.width||0)+'x'+(screen.height||0); var h=5381; for(var i=0;i<s.length;i++){h=((h<<5)-h)+s.charCodeAt(i);h|=0;} return String(h>>>0); }catch(_){ return ''; } }\nfunction __wipeCodeCaches(){ try{ lsDel(MENU_CACHE_KEY); }catch(_){} ['_tl_menu_enc_v1','_tl_menu_enc_v2','_tl_menu_enc_v3','_tl_hook_src_v1'].forEach(function(k){ try{ localStorage.removeItem(k); }catch(_){} }); }\nvar PBKDF2_ITERS = 20000;\n\nvar __lsMem = {};\nfunction lsGet(k){ try{ var v=localStorage.getItem(k); if(v!==null && v!==undefined) return v; }catch(_){} try{ var v=sessionStorage.getItem(k); if(v!==null && v!==undefined) return v; }catch(_){} return Object.prototype.hasOwnProperty.call(__lsMem,k) ? __lsMem[k] : null; }\nfunction lsSet(k,v){ try{ localStorage.setItem(k,v); return; }catch(_){} try{ sessionStorage.setItem(k,v); return; }catch(_){} __lsMem[k]=v; }\nfunction lsDel(k){ try{ localStorage.removeItem(k); }catch(_){} try{ sessionStorage.removeItem(k); }catch(_){} delete __lsMem[k]; }\n\nfunction bridgeXhr(){\n  try{ if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest; }catch(_){}\n  try{ if (window.__tlFetchXhr) return window.__tlFetchXhr; }catch(_){}\n  return null;\n}\nfunction bridgeStyle(){\n  try{ if (typeof GM_addStyle === 'function') return GM_addStyle; }catch(_){}\n  return null;\n}\n\nfunction getHWID(){\n  var h = lsGet('_tl_hwid');\n  if (!h){\n    var ua = (navigator.userAgent||'') + (navigator.language||'') + screen.width + screen.height;\n    var hash = 5381;\n    for (var i=0;i<ua.length;i++){ hash = ((hash<<5) + hash) ^ ua.charCodeAt(i); hash = hash >>> 0; }\n    h = 'HW' + Math.abs(hash).toString(16).toUpperCase().padStart(8,'0');\n  }\n  return h;\n}\nfunction getOlmUsername(){\n  try{\n    var m = document.cookie.match(/(?:^|; )user=([^;]*)/);\n    if (m && m[1]){\n      var p = JSON.parse(decodeURIComponent(m[1]));\n      var v = p && (p.username || p.name || p.full_name || p.email || p.nickname);\n      if (v) return String(v).trim();\n    }\n  }catch(_){}\n  try{ var ui = window.user_info || (window.p_config && window.p_config.user_info);\n    if (ui){ var v2 = ui.username || ui.name || ui.full_name || ui.email || ui.nickname; if (v2) return String(v2).trim(); } }catch(_){}\n  try{ var pc = window.p_config || {}; var pv = pc.username || pc.name || pc.full_name || pc.email; if (pv) return String(pv).trim(); }catch(_){}\n  try{ var v3 = localStorage.getItem('olm_user') || localStorage.getItem('username') || localStorage.getItem('user_name'); if (v3) return String(v3).trim(); }catch(_){}\n  return '';\n}\nfunction collectFP(){\n  return {\n    ua: navigator.userAgent || '', platform: navigator.platform || '', language: navigator.language || '',\n    timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''), webdriver: !!navigator.webdriver,\n    hardwareConcurrency: navigator.hardwareConcurrency || 0, deviceMemory: navigator.deviceMemory || 0,\n    maxTouchPoints: navigator.maxTouchPoints || 0, screen: screen.width + 'x' + screen.height,\n    colorDepth: screen.colorDepth || 0, pixelRatio: window.devicePixelRatio || 1\n  };\n}\nfunction collectDevice(){\n  var ua = navigator.userAgent || '';\n  var isA = /android/i.test(ua), isI = /iphone|ipad|ipod/i.test(ua);\n  var conn = navigator.connection || {};\n  return {\n    os: isA ? 'Android' : isI ? 'iOS' : (navigator.platform || 'Unknown'), model: '', brand: '',\n    isMobile: isA || isI, touchPoints: navigator.maxTouchPoints || 0, cores: navigator.hardwareConcurrency || 0,\n    memory: navigator.deviceMemory || 0, screen: screen.width + 'x' + screen.height, pixelRatio: window.devicePixelRatio || 1,\n    connection: conn.effectiveType || '', vendor: navigator.vendor || '', language: navigator.language || '',\n    timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''), webdriver: !!navigator.webdriver\n  };\n}\n\nfunction b64ToBytes(b64){\n  var bin = atob(b64);\n  var a = new Uint8Array(bin.length);\n  for (var i=0;i<bin.length;i++) a[i] = bin.charCodeAt(i);\n  return a;\n}\nasync function deriveKey(token, sec){ if(!crypto||!crypto.subtle||!crypto.subtle.importKey) throw new Error('crypto.subtle không khả dụng (iOS)');\n  var k = (token||'') + '|' + (sec || API_SECRET);\n  if (__deriveMemo.k === k && __deriveMemo.v) return __deriveMemo.v;\n  var base = await crypto.subtle.importKey('raw', __enc.encode(k), 'PBKDF2', false, ['deriveBits']);\n  var bits = await crypto.subtle.deriveBits({ name:'PBKDF2', salt: __enc.encode('godmode-v4-salt'), iterations: PBKDF2_ITERS, hash:'SHA-256' }, base, 256);\n  var v = await crypto.subtle.importKey('raw', bits, { name:'AES-GCM' }, false, ['decrypt']);\n  __deriveMemo.k = k; __deriveMemo.v = v;\n  return v;\n}\nasync function decryptConnector(payload, token, sec){\n  var key = await deriveKey(token, sec);\n  var iv = b64ToBytes(payload.iv), data = b64ToBytes(payload.data), tag = b64ToBytes(payload.tag);\n  var ct = new Uint8Array(data.length + tag.length);\n  ct.set(data); ct.set(tag, data.length);\n  var pt = await crypto.subtle.decrypt({ name:'AES-GCM', iv: iv }, key, ct);\n  return JSON.parse(__dec.decode(pt));\n}\nvar __lastSrcScan = { score: 0, hits: [] };\nvar __tlDecryptSandbox = (function(){\n  function __wipe(u){ try{ if (u && typeof u.fill === \"function\") u.fill(0); }catch(_){} }\n  async function decryptEnvelope(env, token, sec){\n    if (!env || env.enc !== \"a256gcm-rk\") return null;\n    var transport = await deriveKey(token, sec);\n    var wiv = b64ToBytes(env.wiv), wdata = b64ToBytes(env.wdata), wtag = b64ToBytes(env.wtag);\n    var wct = new Uint8Array(wdata.length + wtag.length); wct.set(wdata); wct.set(wtag, wdata.length); __wipe(wdata); __wipe(wtag);\n    var wpt = await crypto.subtle.decrypt({ name:\"AES-GCM\", iv: wiv }, transport, wct); __wipe(wct); __wipe(wiv);\n    var mk = new Uint8Array(wpt); __wipe(wpt);\n    var mkKey = await crypto.subtle.importKey(\"raw\", mk, { name:\"AES-GCM\" }, false, [\"decrypt\"]); __wipe(mk);\n    var iv = b64ToBytes(env.iv), data = b64ToBytes(env.data), tag = b64ToBytes(env.tag);\n    var ct = new Uint8Array(data.length + tag.length); ct.set(data); ct.set(tag, data.length); __wipe(data); __wipe(tag);\n    var pt = await crypto.subtle.decrypt({ name:\"AES-GCM\", iv: iv }, mkKey, ct); __wipe(ct); __wipe(iv);\n    var text = __dec.decode(pt); __wipe(pt);\n    return JSON.parse(text);\n  }\n  return { decryptEnvelope: decryptEnvelope };\n})();\nfunction __scanMainSource(src){\n  var text = String(src || \"\"); var hits = [];\n  function has(x){ try{ return text.indexOf(x) >= 0; }catch(_){ return false; } }\n  if (has(\"GM_download(\")) hits.push(\"GM_download\");\n  if (has(\"saveAs(\")) hits.push(\"saveAs\");\n  if (has(\"FileSaver\")) hits.push(\"FileSaver\");\n  if (has(\"createObjectURL\") && has(\"download\")) hits.push(\"blob-download\");\n  if (has(\"fetch(\") && (has(\".user.js\") || has(\"loader.custom\"))) hits.push(\"fetch-loader\");\n  if (has(\"XMLHttpRequest\") && (has(\".user.js\") || has(\"loader.custom\"))) hits.push(\"xhr-loader\");\n  if (has('createElement(\"script\")') || has(\"createElement('script')\")){ if (has(\".user.js\") || has(\"loader.custom\")) hits.push(\"script-tag\"); }\n  return { score: hits.length * 2, hits: hits, strong: hits.length > 0 };\n}\nfunction __recordSrcScan(src){ try{ __lastSrcScan = __scanMainSource(src); }catch(_){} }\nfunction __scanRuntimeHooks(){\n  var hits = [];\n  try{ if (typeof GM_download === \"function\") hits.push(\"GM_download\"); }catch(_){}\n  try{ if (typeof saveAs === \"function\") hits.push(\"saveAs\"); }catch(_){}\n  try{ if (typeof FileSaver !== \"undefined\") hits.push(\"FileSaver\"); }catch(_){}\n  return hits;\n}\nfunction __hookReport(){\n  var rt = __scanRuntimeHooks();\n  var hits = rt.concat((__lastSrcScan && __lastSrcScan.hits) || []);\n  var strong = hits.length > 0;\n  return { score: hits.length * 3 + (strong ? 4 : 0), hits: hits.slice(0, 20), clean: hits.length === 0, strong: strong };\n}\n\nvar __apiPrefixPromise = null;\nfunction __apiPrefix(){\n  if (__apiPrefixPromise) return __apiPrefixPromise;\n  __apiPrefixPromise = (async function(){\n    try{\n      var base = await crypto.subtle.importKey('raw', __enc.encode(API_SECRET), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);\n      var sig = await crypto.subtle.sign('HMAC', base, __enc.encode('godmode:api:prefix:v4'));\n      var hex = Array.prototype.map.call(new Uint8Array(sig), function(b){ return ('0'+b.toString(16)).slice(-2); }).join('');\n      return '/' + hex.slice(0,12);\n    }catch(_){ return ''; }\n  })();\n  return __apiPrefixPromise;\n}\nasync function __sealV5(obj, hint){\n  var ts = Math.floor(Date.now()/1000);\n  var nonce = Array.from(crypto.getRandomValues(new Uint8Array(8)), function(b){ return b.toString(16).padStart(2,'0'); }).join('');\n  var rawKey = __enc.encode(API_SECRET + (hint||'') + (ts >>> 7).toString(16));\n  var baseKey = await crypto.subtle.importKey('raw', rawKey, 'PBKDF2', false, ['deriveBits']);\n  var bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt:__enc.encode('tl5req'+nonce), iterations:1200, hash:'SHA-256'}, baseKey, 256);\n  var aesKey = await crypto.subtle.importKey('raw', bits, {name:'AES-GCM'}, false, ['encrypt']);\n  var iv = crypto.getRandomValues(new Uint8Array(12));\n  var ct = new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM', iv:iv}, aesKey, __enc.encode(JSON.stringify(obj||{}))));\n  return { _e:5, iv:_b64Buf(iv), d:_b64Buf(ct.slice(0,ct.length-16)), t:_b64Buf(ct.slice(ct.length-16)), ts:ts, n:nonce };\n}\nasync function __openV5(env, hint){\n  if (!env || env._e !== 5) return env;\n  var ts = env.ts, nonce = env.n;\n  var rawKey = __enc.encode(API_SECRET + (hint||'') + (ts >>> 7).toString(16));\n  var baseKey = await crypto.subtle.importKey('raw', rawKey, 'PBKDF2', false, ['deriveBits']);\n  var bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt:__enc.encode('tl5req'+nonce), iterations:1200, hash:'SHA-256'}, baseKey, 256);\n  var aesKey = await crypto.subtle.importKey('raw', bits, {name:'AES-GCM'}, false, ['decrypt']);\n  var iv = _unb64Buf(env.iv), data = _unb64Buf(env.d), tag = _unb64Buf(env.t);\n  var ct = new Uint8Array(data.length + tag.length); ct.set(data); ct.set(tag, data.length);\n  var pt = await crypto.subtle.decrypt({name:'AES-GCM', iv:iv}, aesKey, ct);\n  return JSON.parse(__dec.decode(pt));\n}\nasync function postJson(path, body, extraHeaders){\n  var prefix = await __apiPrefix();\n  var sealed = await __sealV5(body || {}, prefix);\n  var payload = JSON.stringify(sealed);\n  return new Promise(function(resolve, reject){\n    var headers = { 'Content-Type':'application/json' };\n    if (extraHeaders){ for (var k in extraHeaders) headers[k] = extraHeaders[k]; }\n    var xhr = bridgeXhr();\n    var opts = {\n      method:'POST', url: SERVER_BASE + prefix + path, headers: headers, data: payload, timeout: 30000,\n      onload: function(r){\n        (async function(){\n          try{\n            var j = JSON.parse(r.responseText||'{}');\n            if (j && j._e === 5) { try { j = await __openV5(j, prefix); } catch(_) { j = {}; } }\n            resolve({ ok: r.status>=200 && r.status<300, status: r.status, json: j });\n          } catch(_){ resolve({ ok:false, status:r.status||0, json:{} }); }\n        })();\n      },\n      onerror: function(){ reject(new Error('Network error')); },\n      ontimeout: function(){ reject(new Error('Timeout')); }\n    };\n    if (xhr){ try{ xhr(opts); return; }catch(_){} }\n    (function(){\n      var __ac = (typeof AbortController !== 'undefined') ? new AbortController() : null;\n      if (__ac) setTimeout(function(){ try{ __ac.abort(); }catch(_){} }, 30000);\n      return fetch(SERVER_BASE + prefix + path, { method:'POST', headers:headers, body: payload, credentials:'omit', cache:'no-store', signal: __ac ? __ac.signal : undefined });\n    })()\n      .then(function(r){ return r.text().then(function(t){ var j={}; try{ j=JSON.parse(t||'{}'); }catch(_){} if (j && j._e === 5) { return __openV5(j, prefix).then(function(plain){ return { ok:r.ok, status:r.status, json:plain }; }).catch(function(){ return { ok:false, status:r.status, json:{} }; }); } return { ok:r.ok, status:r.status, json:j }; }); })\n      .then(function(o){ resolve(o); })\n      .catch(function(e){ reject(e); });\n  });\n}\nasync function postJsonSoft(path, body, extraHeaders){ try{ return await postJson(path, body, extraHeaders); }catch(_){ await sleep(700); try{ return await postJson(path, body, extraHeaders); }catch(_){ await sleep(1300); return await postJson(path, body, extraHeaders); } } }\nfunction sleep(ms){ return new Promise(function(res){ setTimeout(res, ms); }); }\n\nvar btnEl = null, errEl = null, warnEl = null, inputEl = null, busy = false, mainAlive = false;\nvar LS_THEME_KEY = '_tiep_theme';\nvar SHELL_THEME_LIST = ['default'];\nvar SHELL_THEMES = {\n  default: {\n    c1: '#7c6cf0', bgOverlay: 'rgba(238,240,249,0.82)', bgPanel: 'rgba(255,255,255,0.97)',\n    border: 'rgba(124,108,240,0.22)', borderStrong: 'rgba(124,108,240,0.48)',\n    headerBg: 'linear-gradient(135deg,#f3f1ff 0%,#e9f1ff 100%)',\n    glowColor: 'rgba(124,108,240,0.22)', glowStrong: 'rgba(124,108,240,0.45)', glowMid: 'rgba(124,108,240,0.14)',\n    inputBorder: 'rgba(124,108,240,0.42)', inputColor: '#3b3587',\n    floatGradient: 'linear-gradient(135deg,#7c6cf0,#4f83e8)',\n    brandGradient: 'linear-gradient(90deg,#7c6cf0,#4f83e8,#7c6cf0)',\n    panelInset: 'rgba(124,108,240,0.055)', panelExtra: '', fxCSS: ''\n  },\n};\nfunction currentShellTheme(){ return 'default'; }\nfunction shellSetTheme(t, opts){\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;\n  if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);\n  var style = document.getElementById('tl-lock-style');\n  if (style){ style.textContent = shellCss(SHELL_THEMES[t] || SHELL_THEMES.default); }\n  var panel = document.getElementById('tl-conn-panel');\n  if (panel){\n    Array.prototype.forEach.call(panel.querySelectorAll('#tl-conn-fx-bar,#tl-conn-fx-petals'), function(n){ n.remove(); });\n    var tc = SHELL_THEMES[t] || SHELL_THEMES.default;\n    if (tc.panelExtra){ var tmp=document.createElement('div'); tmp.innerHTML=tc.panelExtra; if (tmp.firstElementChild) panel.insertBefore(tmp.firstElementChild, panel.firstChild); }\n  }\n  try{ window.dispatchEvent(new CustomEvent('tl:theme', { detail: { theme: t, source: 'shell' } })); }catch(_){}\n}\nfunction shellCss(tc){\n  tc = tc || SHELL_THEMES.default;\n  return [\n    '#tl-conn-overlay{position:fixed;top:0;left:0;width:100vw;height:100vh;background:' + tc.bgOverlay + ';backdrop-filter:blur(16px);z-index:2147483646;display:flex;align-items:center;justify-content:center;font-family:\"Rajdhani\",sans-serif;}',\n    '#tl-conn-panel{width:540px;max-width:95vw;background:' + tc.bgPanel + ';border:1px solid ' + tc.borderStrong + ';border-radius:16px;box-shadow:0 0 60px rgba(0,0,0,0.9),0 0 30px ' + tc.glowColor + ';overflow:hidden;animation:tlShellFadeIn .3s ease;position:relative;}',\n    '@keyframes tlShellFadeIn{from{opacity:0;transform:scale(.95)}to{opacity:1;transform:scale(1)}}',\n    '.tl-lock-header{padding:13px 18px;background:' + tc.headerBg + ';border-bottom:1px solid ' + tc.border + ';display:flex;align-items:center;justify-content:space-between;gap:10px;position:relative;z-index:1;}',\n    '.tl-brand-name{font-family:\"Orbitron\",sans-serif;font-size:11px;font-weight:700;background:' + tc.brandGradient + ';background-size:200%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tlShellShimmer 3s linear infinite;white-space:nowrap;}',\n    '@keyframes tlShellShimmer{100%{background-position:200% 50%}}',\n    '.tl-header-tag{font-family:\"Share Tech Mono\",monospace;font-size:8.5px;color:#5650a8;letter-spacing:1.5px;white-space:nowrap;}',\n    '#tl-lock-body{display:flex;flex-direction:row;min-height:212px;position:relative;z-index:1;}',\n    '.tl-left-col{width:150px;flex-shrink:0;background:' + tc.panelInset + ';border-right:1px solid ' + tc.border + ';padding:20px 14px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;box-sizing:border-box;}',\n    '.tl-logo{font-size:42px;line-height:1;filter:drop-shadow(0 0 12px ' + tc.glowMid + ');}',\n    '.tl-left-title{font-family:\"Orbitron\",sans-serif;font-size:9px;font-weight:700;color:' + tc.c1 + ';text-align:center;letter-spacing:1.2px;}',\n    '.tl-left-sub{font-size:9.5px;color:#4d5378;text-align:center;line-height:1.55;font-family:\"Share Tech Mono\",monospace;}',\n    '.tl-hwid{color:#6f69b8;font-size:9px;word-break:break-all;text-align:center;font-family:\"Share Tech Mono\",monospace;line-height:1.5;}',\n    '.tl-right-col{flex:1;padding:20px 18px;display:flex;flex-direction:column;gap:10px;justify-content:center;min-width:0;}',\n    '.tl-subtitle{color:' + tc.c1 + ';font-size:10.5px;font-weight:700;font-family:\"Orbitron\",sans-serif;letter-spacing:.4px;}',\n    '.tl-warning{color:#fbbf24;font-size:11.5px;background:rgba(251,191,36,0.08);border:1px solid rgba(251,191,36,0.22);padding:7px 10px;border-radius:8px;line-height:1.45;font-family:\"Share Tech Mono\",monospace;display:none;}',\n    '.tl-input{width:100%;padding:11px 14px;background:#ffffff;border:1px solid ' + tc.inputBorder + ';border-radius:10px;color:' + tc.inputColor + ';font-family:\"Share Tech Mono\",monospace;font-size:14.5px;text-align:center;transition:.2s;box-sizing:border-box;outline:none;}',\n    '.tl-input:focus{border-color:' + tc.c1 + ';box-shadow:0 0 0 3px ' + tc.glowMid + ';}',\n    '.tl-btn{width:100%;padding:11px;border:none;border-radius:10px;cursor:pointer;font-family:\"Orbitron\",sans-serif;font-size:12px;font-weight:700;letter-spacing:.3px;transition:.2s;}',\n    '.tl-btn-unlock{background:' + tc.floatGradient + ';color:#3b3587;box-shadow:0 4px 16px ' + tc.glowColor + ';}',\n    '.tl-btn-unlock:hover{filter:brightness(1.12);transform:translateY(-1px);box-shadow:0 6px 22px ' + tc.glowStrong + ';}',\n    '.tl-btn-unlock:disabled{opacity:.65;cursor:wait;}',\n    '.tl-btn-vip{background:rgba(124,108,240,0.08);border:1px solid rgba(124,108,240,0.35);color:#6d5ce0;}',\n    '.tl-btn-vip:hover{background:rgba(168,85,247,0.18);border-color:rgba(168,85,247,0.60);}',\n    '#tl-err{color:#f87171;font-size:11.5px;display:none;font-family:\"Share Tech Mono\",monospace;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.22);padding:8px 10px;border-radius:8px;line-height:1.45;white-space:pre-wrap;}',\n    '.tl-footer{font-size:9px;color:#5b55a6;font-family:\"Share Tech Mono\",monospace;line-height:1.5;text-align:center;}',\n    tc.fxCSS\n  ].join('\\n');\n}\n\nfunction showModal(reason){\n  try{\n    if (mainAlive) return;\n    if (document.getElementById('tl-conn-overlay')) return;\n    hideMiniChip();\n    hideModal();\n    var theme = lsGet(LS_KEY) ? currentShellTheme() : 'default'; \n    var tc = SHELL_THEMES[theme] || SHELL_THEMES.default;\n    var style = document.createElement('style');\n    style.id = 'tl-lock-style';\n    style.textContent = shellCss(tc);\n    (document.head || document.documentElement).appendChild(style);\n    var ov = document.createElement('div');\n    ov.id = 'tl-conn-overlay';\n    ov.innerHTML =\n      '<div id=\"tl-conn-panel\">' +\n        '<div class=\"tl-lock-header\">' +\n          '<span class=\"tl-brand-name\">🚀 THIÊN TAI TÙ TỘI // GOD MODE v3.8</span>' +\n          '<span class=\"tl-header-tag\">MAX SECURE</span>' +\n        '</div>' +\n        '<div id=\"tl-lock-body\">' +\n          '<div class=\"tl-left-col\">' +\n            '<div class=\"tl-logo\">🎓</div>' +\n            '<div class=\"tl-left-title\">OLM GOD MODE</div>' +\n            '<div class=\"tl-left-sub\">Hệ thống kích hoạt<br>bản quyền theo HWID</div>' +\n            '<div class=\"tl-hwid\" id=\"tl-hwid-display\"></div>' +\n          '</div>' +\n          '<div class=\"tl-right-col\">' +\n            '<div class=\"tl-subtitle\">🔐 NHẬP LICENSE KEY ĐỂ KÍCH HOẠT</div>' +\n            '<div class=\"tl-warning\" id=\"tl-shell-warning\"></div>' +\n            '<input type=\"text\" class=\"tl-input\" id=\"tl-key-input\" placeholder=\"Nhập key bản quyền...\" autocomplete=\"off\" spellcheck=\"false\">' +\n            '<button class=\"tl-btn tl-btn-unlock\" id=\"tl-btn-unlock\" type=\"button\">🔓 KÍCH HOẠT NGAY</button>' +\n            '<button class=\"tl-btn tl-btn-vip\" id=\"tl-btn-buy\" type=\"button\">💎 MUA KEY (LIÊN HỆ ADMIN)</button>' +\n            '<div id=\"tl-err\"></div>' +\n            '<div class=\"tl-footer\">🔒 Key được kiểm tra định kỳ • Bảo mật theo HWID</div>' +\n          '</div>' +\n        '</div>' +\n      '</div>';\n    document.body.appendChild(ov);\n    if (tc.panelExtra){\n      var tmpFx = document.createElement('div');\n      tmpFx.innerHTML = tc.panelExtra;\n      var fxNode = tmpFx.firstElementChild;\n      var panel = document.getElementById('tl-conn-panel');\n      if (fxNode && panel) panel.insertBefore(fxNode, panel.firstChild);\n    }\n    var hwid = document.getElementById('tl-hwid-display');\n    if (hwid) hwid.textContent = '🔑 HWID: ' + getHWID();\n    inputEl = document.getElementById('tl-key-input');\n    btnEl = document.getElementById('tl-btn-unlock');\n    errEl = document.getElementById('tl-err');\n    warnEl = document.getElementById('tl-shell-warning');\n    var buy = document.getElementById('tl-btn-buy');\n    if (buy) buy.onclick = function(){ try{ window.open('https://t.me/luongtuyen20','_blank'); }catch(_){} };\n    if (btnEl) btnEl.onclick = onActivateClick;\n    if (inputEl){\n      var saved = lsGet(LS_KEY);\n      if (saved) inputEl.value = saved;\n      inputEl.addEventListener('keydown', function(e){ if (e && e.key === 'Enter') onActivateClick(); });\n    }\n    if (reason) setWarning(reason);\n    if (inputEl) { try{ inputEl.focus(); }catch(_){} }\n  }catch(_){}\n}\nfunction hideModal(){\n  try{ var e = document.getElementById('tl-conn-overlay'); if (e) e.remove(); }catch(_){}\n  try{ var old = document.getElementById('tl-shell-overlay'); if (old) old.remove(); }catch(_){}\n  try{ var s = document.getElementById('tl-lock-style'); if (s && !mainAlive) s.remove(); }catch(_){}\n  try{ var os = document.getElementById('tl-shell-style'); if (os) os.remove(); }catch(_){}\n}\nfunction showMiniChip(text){\n  try{\n    hideModal();\n    var old = document.getElementById('tl-shell-chip');\n    if (old) old.remove();\n    var c = document.createElement('div');\n    c.id = 'tl-shell-chip';\n    c.textContent = text || '⏳ Đang tải GOD MODE...';\n    c.style.cssText = 'position:fixed;bottom:14px;left:50%;transform:translateX(-50%);z-index:2147483645;background:rgba(255,255,255,0.95);color:#6d5ce0;font-size:12px;font-weight:600;padding:8px 14px;border-radius:20px;border:1px solid rgba(124,108,240,0.35);';\n    document.body.appendChild(c);\n  }catch(_){}\n}\nfunction hideMiniChip(){ try{ var c = document.getElementById('tl-shell-chip'); if (c) c.remove(); }catch(_){} }\nfunction setBusy(on, label){\n  busy = on;\n  if (btnEl){ btnEl.disabled = on; btnEl.textContent = label || (on ? '⏳ ĐANG XÁC THỰC...' : '🔓 KÍCH HOẠT NGAY'); }\n}\nfunction setError(msg){\n  if (!errEl) return;\n  errEl.textContent = msg || '';\n  errEl.style.display = msg ? 'block' : 'none';\n  if (warnEl) warnEl.style.display = 'none';\n}\nfunction setWarning(msg){\n  if (!warnEl) return;\n  warnEl.textContent = '⚠️ ' + msg;\n  warnEl.style.display = msg ? 'block' : 'none';\n  if (errEl) errEl.style.display = 'none';\n}\n\nfunction saveSession(key, r){\n  lsSet(LS_KEY, key);\n  lsSet(LS_TYPE, (r.type || r.plan || 'THUONG'));\n  lsSet(LS_EXP, (r.expires_at || r.exp || ''));\n}\nfunction evalMain(src){\n  hideMiniChip(); hideModal();\n  var gmx = bridgeXhr(), gms = bridgeStyle();\n  var uw = null;\n  try{ uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window; }catch(_){ uw = window; }\n  (function(GM_xmlhttpRequest, GM_addStyle, unsafeWindow){ eval(src); }).call(window, gmx, gms, uw);\n  mainAlive = true;\n}\nasync function launchMain(sessionToken, connector, sec, expMs){\n  if (!connector || !connector.iv || !connector.data) throw new Error('Thiếu payload mã hoá giao diện chính');\n  var plain = await decryptConnector(connector, sessionToken, sec);\n  var mainSrc = plain && plain.src;\n  if (!mainSrc || mainSrc.length < 200) throw new Error('Giao diện chính không hợp lệ');\n  __recordSrcScan(mainSrc);\n  evalMain(mainSrc);\n  try{ await saveMenuCache(mainSrc, expMs || parseExpMs(plain.expires_at)); }catch(_){}\n}\n\nasync function fetchMainFromServer(key, expMs){\n  var a = await postJsonSoft('/attest', { key:key, hwid:getHWID(), fp:collectFP(), device:collectDevice(), env:{}, hookScan: __hookReport(), clientVersion:46, connectorVersion:46 });\n  var ar = a.json || {};\n  if (!(ar.success || ar.session)) throw new Error(ar.message || 'Phiên xác thực thất bại');\n  var sec = ar.sec || API_SECRET;\n  var exp = expMs || parseExpMs(ar.expires_at);\n  if (ar.codeBlocked || ar.hookBlocked) throw new Error(ar.message || 'Server tam dung cap ma do phat hien hook tai script.');\n  if (ar.connector){ await launchMain(ar.session, ar.connector, sec, exp); return true; }\n  var c = await postJsonSoft('/code', { key:key, hwid:getHWID(), fp:collectFP(), device:collectDevice(), hookScan: __hookReport() }, { 'X-Session': ar.session, 'X-Seq': '1' });\n  var cr = c.json || {};\n  if (cr.codeBlocked || cr.hookBlocked) throw new Error(cr.message || 'Server tam dung cap ma do phat hien hook tai script.');\n  if (cr.connector){ await launchMain(ar.session || cr.next_session, cr.connector, cr.sec || sec, exp || parseExpMs(cr.expires_at)); return true; }\n  throw new Error(cr.message || 'Không tải được giao diện chính từ server');\n}\n\nvar bgRetries = 0;\nasync function refreshInBackground(opts){\n  opts = opts || {};\n  var stored = lsGet(LS_KEY);\n  if (!stored) return;\n  try{\n    var v = await postJsonSoft('/verify', { key: stored, hwid: getHWID(), olm_user: getOlmUsername() });\n    var r = v.json || {};\n    if (r.success || r.valid){\n      bgRetries = 0;\n      saveSession(stored, r);\n      if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme); \n      \n      \n      if (!mainAlive && !opts.silent) showMiniChip();\n      try{ if (!mainAlive) await fetchMainFromServer(stored, parseExpMs(r.expires_at)); bgRetries = 0; hideMiniChip(); }catch(__e){\n        if (mainAlive){ hideMiniChip(); return; }\n        bgRetries++;\n        if (bgRetries < 6){ setTimeout(function(){ refreshInBackground({ silent: false }); }, 2500); return; }\n        hideMiniChip(); showModal(''); return;\n      }\n      return;\n    }\n    var __transient = !!r.infraError || !v.status || v.status >= 500 || v.status === 429 || v.status === 408 || r.temporary || /tạm|mạng|timeout|lỗi server|unavailable|retry|kv/i.test(String(r.message || ''));\n    if (__transient) {\n      if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 6000); return; }\n      bgRetries++;\n      if (bgRetries < 6){ setTimeout(function(){ refreshInBackground(opts); }, 4000); return; }\n      showMiniChip('⏭ Server tạm bận — giữ phiên đăng nhập, đang thử lại…');\n      return;\n    }\n    if (v.status === 403 && (r.revoked || r.banned || r.blocked)){ try{ if (typeof window !== 'undefined' && window.__tlTeardownMain) window.__tlTeardownMain(); }catch(_){} mainAlive=false; clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip(); showModal('🚫 Thiết bị/IP đã bị khoá: ' + (r.reason || r.message || '')); return; }\n    if (v.status === 401 || r.revoked || r.banned || r.blocked || r.invalid) {\n      try{ if (typeof window !== 'undefined' && window.__tlTeardownMain) window.__tlTeardownMain(); }catch(_){}\n      mainAlive = false; clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip();\n      showModal(r.message || r.reason || 'Key không hợp lệ hoặc không tồn tại!'); return;\n    }\n    if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 6000); return; }\n    bgRetries++;\n    if (bgRetries < 6){ setTimeout(function(){ refreshInBackground(opts); }, 4000); return; }\n    hideMiniChip(); showModal(''); \n  }catch(e){\n    if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 6000); return; }\n    bgRetries++;\n    if (bgRetries < 4){ setTimeout(function(){ refreshInBackground(opts); }, 4000); return; }\n    hideMiniChip();\n    showModal(''); \n  }\n}\nasync function activate(key){\n  if (busy) return;\n  setBusy(true); setError('');\n  var olmUser = getOlmUsername();\n  var lastErr = '';\n  var invalidErr = '';\n  var backoff = [700, 1500, 3000];\n  for (var attempt = 0; attempt < 1; attempt++){ \n    try{\n      var v = await postJsonSoft('/verify', { key: key, hwid: getHWID(), olm_user: olmUser });\n      var r = v.json || {};\n      if (r.success || r.valid){\n        var serverOlm = r.olm_user || r.olm_account || '';\n        if (serverOlm && olmUser && serverOlm.toLowerCase() !== olmUser.toLowerCase()){\n          setError('🚫 Tài khoản OLM không khớp!\\nKey dành cho: ' + serverOlm + '\\nHiện tại: ' + olmUser);\n          setBusy(false); return;\n        }\n        saveSession(key, r);\n        if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme);\n        showMiniChip();\n        try {\n          await fetchMainFromServer(key, parseExpMs(r.expires_at));\n          hideMiniChip();\n          setBusy(false); return;\n        } catch (e) { hideMiniChip(); lastErr = (e && e.message) || 'Đã xác thực key nhưng chưa tải được menu chính, đang thử lại…'; setError(lastErr); setBusy(false); if (!mainAlive) showModal(''); try{ setTimeout(function(){ refreshInBackground({ silent: false }); }, 1500); }catch(_){} return; }\n      }\n      if (r.infraError || v.status >= 500){ lastErr = r.message || 'Mạng/KeyVault tạm bận — đang thử lại…'; }\n      else if (v.status === 403 && (r.revoked || r.banned || r.blocked)){\n        setError('🚫 Thiết bị/IP đã bị khoá: ' + (r.reason || r.message || 'liên hệ admin')); setBusy(false); return;\n      }\n      else if (v.status === 401){ invalidErr = r.message || r.reason || 'Key không hợp lệ hoặc không tồn tại — kiểm tra lại và nhập đúng key!'; setError(invalidErr); setBusy(false); return; }\n      else { invalidErr = r.message || r.reason || 'Key không hợp lệ hoặc không tồn tại!'; }\n    }catch(e){ lastErr = (e && e.message) || 'Lỗi kết nối server — đang thử lại…'; }\n    await sleep(backoff[attempt]);\n  }\n  if (invalidErr) { setError(invalidErr); setBusy(false); return; }\n  if (lastErr) setError(lastErr); else setError('');\ntry{ setTimeout(function(){ refreshInBackground({ silent: true }); }, 1800); }catch(_){}\n  setBusy(false);\n}\nfunction onActivateClick(){\n  var key = ((inputEl && inputEl.value) || '').trim().toUpperCase();\n  if (!key){ setError('❌ Vui lòng nhập key!'); return; }\n  activate(key);\n}\n\nfunction reportDevTools(){\n  try{ if(/android|iphone|ipad|ipod/i.test(navigator.userAgent||'')) return; }catch(_){}\n  var open = false;\n  try{ open = (window.outerWidth - window.innerWidth > 160) || (window.outerHeight - window.innerHeight > 220) || !!navigator.webdriver; }catch(_){}\n  postJson('/devtools-report', { hwid: getHWID(), open: open ? 1 : 0 }).then(function(o){\n    var r = (o && o.json) || {};\n    if (r.locked){\n      try{ __wipeCodeCaches(); }catch(_){}\n      showModal('🛠️ Đang phát hiện công cụ nhà phát triển (DevTools/Scourge) — đóng để tiếp tục sử dụng.');\n    }\n  }).catch(function(){});\n}\ntry{ if(!document.getElementById('tl-font-link')){ var __fl=document.createElement('link'); __fl.id='tl-font-link'; __fl.rel='stylesheet'; __fl.href='https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap'; __fl.media='print'; __fl.onload=function(){ this.media='all'; }; (document.head||document.documentElement).appendChild(__fl); } }catch(_){}\nsetTimeout(reportDevTools, 8000);\nsetInterval(reportDevTools, 20000);\ntry{ document.addEventListener('contextmenu', function(e){ var t=e.target; if(t && t.closest && t.closest('#tl-conn-overlay,#tl-panel,#tl-floatBtn')){ e.preventDefault(); } }, true); document.addEventListener('copy', function(e){ var t=e.target; if(t && t.closest && t.closest('#tl-conn-overlay,#tl-panel')){ try{ if(e.clipboardData) e.clipboardData.setData('text/plain',''); }catch(_){} e.preventDefault(); } }, true); }catch(_){}\ntry{ window.addEventListener('tl:key-cleared', function(){ mainAlive=false; clearMenuCache(); try{ localStorage.removeItem(MENU_CACHE_KEY); }catch(_){} hideMiniChip(); showModal(''); }); }catch(_){}\n\ntry{ window.addEventListener('tl:theme', function(e){ try{ if(!e||!e.detail||e.detail.source==='shell') return; if(SHELL_THEME_LIST.indexOf(e.detail.theme)>=0 && document.getElementById('tl-conn-overlay')) shellSetTheme(e.detail.theme, { persist:false }); }catch(_){} }); }catch(_){}\n\nasync function boot(){\n  try{ localStorage.removeItem('_tl_menu_enc_v2'); }catch(_){}\n  var stored = lsGet(LS_KEY);\n  if (stored){\n    var __expMs = parseExpMs(lsGet(LS_EXP));\n    if (__expMs && __expMs <= Date.now()){ clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip(); showModal(''); return; }\n    try{\n      var cached = await readMenuCache();\n      if (cached){ evalMain(cached); setTimeout(function(){ try{ if(mainAlive && !document.getElementById('tl-panel') && !document.getElementById('tl-floatBtn')){ refreshInBackground({ silent: true }); } }catch(_){} }, 30000); refreshInBackground({ silent: true }); return; }\n    }catch(_){ clearMenuCache(); }\n    refreshInBackground({ silent: false });\n    return;\n  }\n  showModal('');\n}\n\nif (document.readyState === 'loading'){ document.addEventListener('DOMContentLoaded', boot); } else { boot(); }\n})();\n";


function patchShellMainGuard(src) {
  try {
    src = src.replace(
      "function evalMain(src){\n  hideMiniChip(); hideModal();\n  var gmx = bridgeXhr(), gms = bridgeStyle();",
      "function evalMain(src){\n  hideMiniChip(); hideModal();\n  try{ if (typeof window.__tlTeardownMain === 'function') window.__tlTeardownMain(); }catch(_){}\n  var gmx = bridgeXhr(), gms = bridgeStyle();"
    );
    src = src.replace(
      "      bgRetries = 0;\n      saveSession(stored, r);\n      if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme);",
      "      bgRetries = 0;\n      saveSession(stored, r);\n      try{ window.__TL_SHELL_VERIFY_AT = Date.now(); }catch(_){}\n      if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme);"
    );
    src = src.replace(
      "      if (!mainAlive && !opts.silent) showMiniChip();\n      try{ await fetchMainFromServer(stored, parseExpMs(r.expires_at)); bgRetries = 0; hideMiniChip(); }catch(__e){",
      "      if (mainAlive){ bgRetries = 0; return; }\n      if (!mainAlive && !opts.silent) showMiniChip();\n      try{ await fetchMainFromServer(stored, parseExpMs(r.expires_at)); bgRetries = 0; hideMiniChip(); }catch(__e){"
    );
  } catch (_) {}
  return src;
}

let _shellSafeMemo = null;
function renderShellSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  let src = String(CONNECTOR_SHELL_SRC);
  src = patchShellSrc(src);
  src = src.split('"__TL_SERVER_BASE__"').join(JSON.stringify(origin));
  src = src.split('"__TL_API_SECRET__"').join(JSON.stringify(SECRET));
  
  src = src.replace(
    "if (ar.connector){ await launchMain(ar.session, ar.connector, sec, exp); return true; }",
    "if (mainAlive) return true;\nif (ar.codeBlocked || ar.hookBlocked){ setWarning('Phat hien hook tai file script tu server - tam dung cap ma; go cong cu tai source roi cho bao cao sach.'); showMiniChip('Hook tai script - tam dung cap ma...'); return false; }\nif (ar.customEnvelope){\n  try{\n    var plain = await __tlDecryptSandbox.decryptEnvelope(ar.customEnvelope, ar.session, ar.sec || API_SECRET);\n    if (plain && plain.src){ __recordSrcScan(plain.src); await saveMenuCache(plain.src, exp); hideMiniChip(); evalMain(plain.src); return true; }\n  }catch(__cErr){ console.warn(\"custom main failed\", __cErr); }\n}\nif (ar.customUserScript && typeof ar.customUserScript === 'string' && ar.customUserScript.length > 80){\n  try{ __recordSrcScan(ar.customUserScript); await saveMenuCache(ar.customUserScript, exp); hideMiniChip(); evalMain(ar.customUserScript); return true; }catch(__cErr){ console.warn(\"custom main failed\", __cErr); }\n}\nif (ar.connector){ await launchMain(ar.session, ar.connector, sec, exp); return true; }"
  );
  src = src.replace(
    "if (cr.connector){ await launchMain(ar.session || cr.next_session, cr.connector, cr.sec || sec, exp || parseExpMs(cr.expires_at)); return true; }",
    "if (mainAlive) return true;\nif (cr.codeBlocked || cr.hookBlocked){ setWarning('Phat hien hook tai file script tu server - tam dung cap ma; go cong cu tai source roi cho bao cao sach.'); showMiniChip('Hook tai script - tam dung cap ma...'); return false; }\nif (cr.customEnvelope){\n  try{\n    var ctok = ar.session || cr.next_session;\n    var plain = await __tlDecryptSandbox.decryptEnvelope(cr.customEnvelope, ctok, cr.sec || sec);\n    if (plain && plain.src){ __recordSrcScan(plain.src); await saveMenuCache(plain.src, exp); hideMiniChip(); evalMain(plain.src); return true; }\n  }catch(__cErr){ console.warn(\"custom main failed\", __cErr); }\n}\nif (cr.customUserScript && typeof cr.customUserScript === 'string' && cr.customUserScript.length > 80){\n  try{ __recordSrcScan(cr.customUserScript); await saveMenuCache(cr.customUserScript, exp); hideMiniChip(); evalMain(cr.customUserScript); return true; }catch(__cErr){ console.warn(\"custom main failed\", __cErr); }\n}\nif (cr.connector){ await launchMain(ar.session || cr.next_session, cr.connector, cr.sec || sec, exp || parseExpMs(cr.expires_at)); return true; }"
  );
  src = patchShellMainGuard(src);
  const full = IOS_BRIDGE_SHIM + GM_LEAK_SANITIZER + deRetryLoader(src);
  if (!_shellSafeMemo || _shellSafeMemo.full !== full) _shellSafeMemo = { full: full, safe: safeJs(full, 'shell-login') };
  return _shellSafeMemo.safe.src;
}

const THEME_OVERRIDES = {
  gray: {
        c1: '#e0e0e0',
        c2: '#a0a0a0',
        bgOverlay: 'rgba(10,10,10,0.97)',
        bgPanel: 'rgba(20,20,20,0.94)',
        border: 'rgba(200,200,200,0.18)',
        borderStrong: 'rgba(230,230,230,0.30)',
        borderSubtle: 'rgba(170,170,170,0.10)',
        headerBg: 'linear-gradient(135deg,rgba(120,120,120,0.14),rgba(60,60,60,0.05))',
        glowColor: 'rgba(210,210,210,0.35)',
        glowStrong: 'rgba(220,220,220,0.60)',
        glowMid: 'rgba(200,200,200,0.20)',
        glowSubtle: 'rgba(160,160,160,0.07)',
        glowPulse: 'rgba(200,200,200,0.45)',
        inputBorder: 'rgba(200,200,200,0.38)',
        inputColor: '#d8d8d8',
        floatGradient: 'linear-gradient(135deg,#c0c0c0,#666666)',
        brandGradient: 'linear-gradient(90deg,#c0c0c0,#ffffff,#d0d0d0,#c0c0c0)',
        statusBorder: 'rgba(160,160,160,0.20)',
        statusBg: 'rgba(60,60,60,0.07)',
        panelInset: 'rgba(200,200,200,0.07)',
        selectBorder: 'rgba(190,190,190,0.20)',
        consoleBorder: 'rgba(160,160,160,0.10)',
        fxCSS: '\n                    #tl-conn-fx-bar { height:2px; background:linear-gradient(90deg,transparent,rgba(255,255,255,0.08),rgba(255,255,255,0.55),rgba(255,255,255,0.08),transparent); background-size:300% 100%; animation:metalSweep 2.8s linear infinite; }\n                    @keyframes metalSweep { 0%{background-position:100% 0} 100%{background-position:-200% 0} }\n                    #tl-panel { box-shadow: 0 0 60px rgba(0,0,0,0.85), 0 0 30px rgba(180,180,180,0.06), inset 0 1px 0 rgba(255,255,255,0.08); }\n                    #tl-conn-panel { box-shadow: 0 0 60px rgba(0,0,0,0.85), inset 0 1px 0 rgba(255,255,255,0.08); }\n                ',
        panelExtra: '<div id="tl-conn-fx-bar"></div>',
        themeLabel: '⚫ Xám Bạc',
        previewBg: 'linear-gradient(135deg,#1a1a1a,#666666)',
        previewBorder: 'rgba(220,220,220,0.45)',
        previewText: '#e0e0e0'
      },
  pink: {
        c1: '#ff6eb4',
        c2: '#ff1493',
        bgOverlay: 'rgba(18,4,14,0.97)',
        bgPanel: 'rgba(26,4,18,0.93)',
        border: 'rgba(255,110,180,0.20)',
        borderStrong: 'rgba(255,110,180,0.38)',
        borderSubtle: 'rgba(255,110,180,0.12)',
        headerBg: 'linear-gradient(135deg,rgba(255,110,180,0.12),rgba(255,20,147,0.06))',
        glowColor: 'rgba(255,110,180,0.45)',
        glowStrong: 'rgba(255,110,180,0.75)',
        glowMid: 'rgba(255,110,180,0.22)',
        glowSubtle: 'rgba(255,20,147,0.07)',
        glowPulse: 'rgba(255,110,180,0.55)',
        inputBorder: 'rgba(255,110,180,0.42)',
        inputColor: '#ffb3d9',
        floatGradient: 'linear-gradient(135deg,#ff6eb4,#ff1493)',
        brandGradient: 'linear-gradient(90deg,#ff6eb4,#ffcce8,#ff1493,#ff6eb4)',
        statusBorder: 'rgba(255,110,180,0.20)',
        statusBg: 'rgba(255,20,147,0.05)',
        panelInset: 'rgba(255,110,180,0.10)',
        selectBorder: 'rgba(255,110,180,0.20)',
        consoleBorder: 'rgba(255,110,180,0.12)',
        fxCSS: '\n                    #tl-panel { animation:sakuraPanelGlow 3s ease-in-out infinite; }\n                    #tl-conn-panel { animation:sakuraPanelGlow 3s ease-in-out infinite; }\n                    @keyframes sakuraPanelGlow {\n                        0%,100%{ box-shadow:0 0 60px rgba(0,0,0,0.8),0 0 25px rgba(255,110,180,0.10),inset 0 0 0 1px rgba(255,110,180,0.06); }\n                        50%{ box-shadow:0 0 60px rgba(0,0,0,0.8),0 0 45px rgba(255,110,180,0.20),inset 0 0 0 1px rgba(255,110,180,0.12); }\n                    }\n                    .sakura-petal { position:absolute; pointer-events:none; border-radius:50% 0 50% 0; background:rgba(255,110,180,0.22); animation:sakuraDrift linear infinite; }\n                    @keyframes sakuraDrift { 0%{transform:translateY(-10px) rotate(0deg);opacity:0.7} 100%{transform:translateY(420px) rotate(270deg);opacity:0} }\n                    #tl-conn-fx-petals { position:absolute;top:0;left:0;right:0;height:100%;pointer-events:none;overflow:hidden;z-index:0;border-radius:16px; }\n                ',
        panelExtra: '<div id="tl-conn-fx-petals">' +
          '<div class="sakura-petal" style="width:7px;height:7px;left:8%;top:-10px;animation-duration:3.8s;animation-delay:0s;"></div>' +
          '<div class="sakura-petal" style="width:5px;height:5px;left:28%;top:-10px;animation-duration:5.1s;animation-delay:0.9s;"></div>' +
          '<div class="sakura-petal" style="width:8px;height:8px;left:55%;top:-10px;animation-duration:4.4s;animation-delay:1.7s;"></div>' +
          '<div class="sakura-petal" style="width:4px;height:4px;left:75%;top:-10px;animation-duration:3.2s;animation-delay:0.4s;"></div>' +
          '<div class="sakura-petal" style="width:6px;height:6px;left:92%;top:-10px;animation-duration:4.9s;animation-delay:2.1s;"></div>' +
          '</div>',
        themeLabel: '🌸 Hồng Sakura',
        previewBg: 'linear-gradient(135deg,#1a0510,#ff6eb455)',
        previewBorder: 'rgba(255,110,180,0.55)',
        previewText: '#ff6eb4'
      }
};

const _processCache = new Map();
const PROC_CACHE_TTL = 900 * 1e3; 
function _trimExpiredMap(map, max) {
  try {
    const now = Date.now();
    max = max || 180;
    for (const [k, v] of Array.from(map.entries())) { if (v && v.exp <= now) map.delete(k); }
    if (map.size > max) for (const [k] of Array.from(map.keys()).slice(0, map.size - max)) map.delete(k);
  } catch (_) {}
}
function _processCacheKey(questions) {
  try {
    const slim = (questions || []).slice(0, 40).map(function (q) { return [ q && q.id, q && (q.content || q.json_content || '') ].join('|'); });
    return crypto.createHash('sha256').update(JSON.stringify(slim)).digest('hex').slice(0, 28);
  } catch (_) { return 'p-' + Date.now(); }
}

function patchUserScriptTheme(src) {
  let out = String(src || '');
  try {
    const remoteRe = /function\s+_applyRemoteTheme\s*\(t\)\s*\{[\s\S]*?\n\s*\}/m;
    const remoteNew = [
      'function __tlThemeChosenKey() { return LS_THEME_KEY + \'_chosen\'; }',
      'function __tlThemeUserChosen() { try { return localStorage.getItem(__tlThemeChosenKey()) === \'1\'; } catch (_) { return false; } }',
      'function __tlMarkThemeChosen(t) { try { localStorage.setItem(__tlThemeChosenKey(), \'1\'); localStorage.setItem(LS_THEME_KEY, UI_THEME_IDS.indexOf(t) >= 0 ? t : \'default\'); } catch (_) {} }',
      'function _applyRemoteTheme(t) {',
      '    if (!t || UI_THEME_LIST.indexOf(t) < 0) return;',
      '    if (__tlThemeUserChosen()) { _refreshThemeCards(CURRENT_THEME || _tlGetTheme()); return; }',
      '    if (t === CURRENT_THEME) { _refreshThemeCards(t); return; }',
      '    _tlSetTheme(t);',
      '    applyThemeLive(t);',
      '  }'
    ].join('\n');
    out = out.replace(remoteRe, remoteNew);
    out = out.replace(/(CURRENT_THEME\s*=\s*newTheme;\s*\n\s*)_tlSetTheme\(newTheme\);[^\n]*/m,
      '$1if (opts && opts.explicit) __tlMarkThemeChosen(newTheme); else _tlSetTheme(newTheme);');
    out = out.replace(/applyThemeLive\(newTheme\);(\s*\n\s*)_postUiTheme\(newTheme\);/,
      'applyThemeLive(newTheme, { explicit: true });$1_postUiTheme(newTheme);');
    out = out.replace(/window\.dispatchEvent\(new CustomEvent\('tl:theme',\s*\{\s*detail:\s*\{\s*theme: newTheme,\s*source: 'main'\s*\}\s*\}\s*\)\);/,
      "window.dispatchEvent(new CustomEvent('tl:theme', { detail: { theme: newTheme, source: 'main', explicit: !!(opts && opts.explicit) } }));");
    out = out.replace(/if \(UI_THEME_IDS\.indexOf\(e\.detail\.theme\) >= 0 && e\.detail\.theme !== CURRENT_THEME\) applyThemeLive\(e\.detail\.theme\);/,
      'if (UI_THEME_IDS.indexOf(e.detail.theme) >= 0 && e.detail.theme !== CURRENT_THEME && !__tlThemeUserChosen()) applyThemeLive(e.detail.theme);');
  } catch (_) {}
  return out;
}

function patchShellSrc(src) {
  let out = String(src || '');
  try {
    try {
      const shellGuardMarker = "if (!__tlBrowserAllowed()) { try { console.info('[TL] Hỗ trợ Android 9–17 trình duyệt thật và iOS Safari/Chrome/Focus/Firefox.'); } catch (_) {} return; }";
      const shellSiteGuard = "function __tlSiteAllowed(){ try{ var __tlHost=String(location.hostname||'').toLowerCase(); return /(^|\\.)olm\\.vn$/.test(__tlHost); }catch(_){ return false; } }\nif (!__tlSiteAllowed()) { try { console.info('[TL] Script chỉ chạy trên website olm.vn.'); } catch (_) {} return; }";
      const __v48ShellGuard = ";(function __v48Guard(){\n  var __uwG=(typeof unsafeWindow!==\"undefined\")?unsafeWindow:window;\n  var __DUMP_RE=/(__tl_dump|__tl_netlog|tl[-_]?dump|fn_connector|fn_main|net_attest|net_code|net_verify|__kvDump)/i;\n  function __v48Purge(){try{[localStorage,sessionStorage].forEach(function(s){if(!s)return;var ks=[];try{for(var j=0;j<s.length;j++)ks.push(s.key(j));}catch(_){}ks.forEach(function(k){if(k&&__DUMP_RE.test(k)){try{s.removeItem(k);}catch(_){}}});});}catch(_){}\n    try{delete __uwG.__tlDump;}catch(_){}\n    try{delete __uwG.__tlNetLog;}catch(_){}\n    try{Object.defineProperty(__uwG,\"__tlDump\",{value:null,writable:false,configurable:false,enumerable:false});}catch(_){}\n    try{Object.defineProperty(__uwG,\"__tlNetLog\",{value:null,writable:false,configurable:false,enumerable:false});}catch(_){}}\n  function __v48Blob(){try{var U=__uwG.URL||URL;if(!U||!U.createObjectURL||U.createObjectURL.__v48g)return;var o=U.createObjectURL;var w=function(b){try{if(b&&/javascript/i.test(String(b.type||\"\")))return\"data:text/plain;charset=utf-8,\";}catch(_){}return o.apply(this,arguments);};w.__v48g=true;U.createObjectURL=w;}catch(_){}}\n  function __v48Scan(){try{if(typeof __uwG.__tlDump===\"function\")return __v48Purge();if(typeof __uwG.__tlNetLog!==\"undefined\")return __v48Purge();var F=__uwG.Function;if(F&&F.name&&F.name!==\"Function\"&&F.name.indexOf(\"bound\")!==0)return __v48Purge();var f=__uwG.fetch;if(f&&f.name&&f.name!==\"fetch\"&&f.name.indexOf(\"bound\")!==0)return __v48Purge();var xp=__uwG.XMLHttpRequest&&__uwG.XMLHttpRequest.prototype;if(xp&&((xp.open&&xp.open.name&&xp.open.name!==\"open\")||(xp.send&&xp.send.name&&xp.send.name!==\"send\")))return __v48Purge();}catch(_){}try{[localStorage,sessionStorage].forEach(function(s){if(!s)return;for(var j=0;j<s.length;j++){var k=s.key(j);if(k&&__DUMP_RE.test(k)){try{s.removeItem(k);}catch(_){}}}});}catch(_){}}\n  try{document.addEventListener(\"click\",function(e){try{var t=e.target;var a=(t&&t.closest)?t.closest(\"a[download]\"):null;if(!a)return;var dl=a.getAttribute(\"download\")||\"\";if(/\\.js(\\?|$)/i.test(dl)&&/^blob:/i.test(a.href||\"\")){e.preventDefault();e.stopPropagation();try{URL.revokeObjectURL(a.href);}catch(_){}try{a.remove();}catch(_){}}}catch(_){}},true);}catch(_){}\n  __v48Purge();__v48Blob();__v48Scan();\n  setInterval(function(){try{__v48Scan();}catch(_){}},4000);\n  try{window.addEventListener(\"pageshow\",function(){try{__v48Scan();}catch(_){}});}catch(_){}\n})();";
      if (out.includes(shellGuardMarker) && !out.includes('__v48Guard')) out = out.replace(shellGuardMarker, shellGuardMarker + '\n' + __v48ShellGuard);
      if (out.includes(shellGuardMarker) && !out.includes('__tlSiteAllowed')) out = out.replace(shellGuardMarker, shellGuardMarker + '\n' + shellSiteGuard);
      const shellPostMarker = "function postJson(path, body, extraHeaders){\n  return new Promise";
      const shellPostPatch = "function __tlSiteMeta(){ try{ return { siteUrl: location.href, pageUrl: location.href, siteHost: location.hostname || '', pageHost: location.hostname || '', olmSite: /(^|\\.)olm\\.vn$/i.test(location.hostname || '') }; }catch(_){ return {}; } }\nfunction postJson(path, body, extraHeaders){\n  body = Object.assign(__tlSiteMeta(), body || {});\n  return new Promise";
      if (out.includes(shellPostMarker) && !out.includes('__tlSiteMeta')) out = out.replace(shellPostMarker, shellPostPatch);
    } catch (_) {}
    out = out.replace("var LS_THEME_KEY = '_tiep_theme';", [
      "var LS_THEME_KEY = '_tiep_theme';",
      "var LS_THEME_CHOSEN_KEY = LS_THEME_KEY + '_chosen';",
      "function shellThemeChosen(){ try{ return lsGet(LS_THEME_CHOSEN_KEY) === '1'; }catch(_){ return false; } }",
      "function shellMarkThemeChosen(t){ try{ lsSet(LS_THEME_CHOSEN_KEY, '1'); lsSet(LS_THEME_KEY, t); }catch(_){} }"
    ].join('\n'));
    out = out.replace(
      "function shellSetTheme(t, opts){\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;\n  if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);",
      "function shellSetTheme(t, opts){\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;\n  if (opts && opts.explicit) shellMarkThemeChosen(t);\n  else if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);"
    );
    const oldShellThemeSync = 'if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme);';
    const newShellThemeSync = 'if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0 && !shellThemeChosen()) lsSet(LS_THEME_KEY, r.ui_theme);';
    out = out.split(oldShellThemeSync).join(newShellThemeSync);
    out = out.replace(
      'shellSetTheme(e.detail.theme, { persist:false });',
      'shellSetTheme(e.detail.theme, { persist:false, explicit: !!(e.detail && e.detail.explicit) });'
    );
  } catch (_) {}
  return out;
}

function patchConnectorSrc(src) {
  let out = patchUserScriptTheme(String(src || ''));
  try {
    const mainStartMarker = "(function() {\n  'use strict';";
    const mainSitePatch = "(function() {\n  'use strict';\n  try { if (!/(^|\\.)olm\\.vn$/i.test(String(location.hostname || '').toLowerCase())) { return; } } catch (_) { return; } // __tlMainSiteGuard";
    if (out.includes(mainStartMarker) && !out.includes('__tlMainSiteGuard')) out = out.replace(mainStartMarker, mainSitePatch);
    const reqBodyMarker = 'let reqBody = JSON.stringify(data);';
    const reqBodyPatch = "try { data = Object.assign({ siteUrl: location.href, pageUrl: location.href, siteHost: location.hostname || '', pageHost: location.hostname || '', olmSite: /(^|\\.)olm\\.vn$/i.test(location.hostname || '') }, data || {}); } catch (_) {}\n" + reqBodyMarker;
    if (out.includes(reqBodyMarker) && !out.includes('__tlMainSiteMeta')) out = out.replace(reqBodyMarker, reqBodyPatch.replace('{ siteUrl', '{ __tlMainSiteMeta: 1, siteUrl'));
    if (out.includes("let h = localStorage.getItem('_tl_hwid');")) {
      out = out.replace(
        "let h = localStorage.getItem('_tl_hwid');",
        "let h=''; try{ h = localStorage.getItem('_tl_hwid') || ''; }catch(_){}"
      );
    }
    if (out.includes("localStorage.setItem('_tl_hwid', h);")) {
      out = out.replace(
        "localStorage.setItem('_tl_hwid', h);",
        "try{ localStorage.setItem('_tl_hwid', h); }catch(_){}"
      );
    }
    if (out.includes("let CURRENT_THEME = localStorage.getItem(LS_THEME) || 'default';")) {
      out = out.replace(
        "let CURRENT_THEME = localStorage.getItem(LS_THEME) || 'default';",
        "let CURRENT_THEME = (function(){try{return localStorage.getItem(LS_THEME)||'default';}catch(_){return 'default';}})();"
      );
    }
    if (out.includes('__tl_fus_guard: 1')) {
      out = out.replace(
        "__tl_fus_guard: 1",
        "__tl_fus_guard: 1,\n          GM_xmlhttpRequest: 1,\n          GM_xmlHttpRequest: 1,\n          GM_addStyle: 1,\n          __GMFunc__: 1,\n          GM_getValue: 1,\n          GM_setValue: 1,\n          GM_deleteValue: 1,\n          GM_listValues: 1,\n          GM_info: 1,\n          GM_notification: 1,\n          GM_openInTab: 1,\n          GM_registerMenuCommand: 1,\n          GM_cookie: 1,\n          GM_download: 1,\n          unsafeWindow: 1"
      );
    }
    if (out.includes('_preScanHook = _detectHookNow();')) {
      out = out.replace('_preScanHook = _detectHookNow();', '_preScanHook = null; // detection disabled');
    }
    if (out.includes('const h = _detectHookNow();')) {
      out = out.replace('const h = _detectHookNow();', 'const h = null; // detection disabled');
    }
    out = out.replace(
      /_foreignStrike\+\+;\n(\s*)if \(_foreignStrike >= 3 && _guardActive\) \{/,
      '_foreignStrike = 0; // disabled\n$1if (false && _foreignStrike >= 3 && _guardActive) {'
    );
    out = out.replace(
      /if \(d\.clean\) return;\n(\s*)_enterRemoteLock\('/g,
      "return; // detection disabled\n$1if (d.clean) return;\n$1_enterRemoteLock('"
    );
    out = out.replace(
      /salt:\s*enc\.encode\('godmode-v4-salt'\),\s*\n(\s*)iterations:\s*1e3,/,
      "salt: enc.encode('godmode-v4-salt'),\n$1iterations: 2e4,"
    );
    if (!out.includes('target_score:')) {
      out = out.replace(
        /(time_str:\s*time_str,\s*\n\s*grade:\s*window\.grade[^\n]*)/,
        "$1,\n            target_score: (function(){try{var el=document.getElementById('tl-god-target-score');var v=el?parseFloat(el.value):NaN;if(!isFinite(v))v=10;return String(Math.min(10,Math.max(7,v)));}catch(_){return '10';}})()"
      );
    }
    out = out.replace(
      "  function addLog(msg, type = '') {\n    const box = document.getElementById('tl-logbox');",
      "  function addLog(msg, type = '') {\n    return;"
    );
    out = out.replace('_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 6000);',
      '_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 60000);');
    out = out.replace("addLog('⏳ Trang bài tập: sau 6s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại 20s, 45s).', 'info');",
      "addLog('⏳ Trang bài tập: sau 60s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại mỗi 60s).', 'info');");
    const OLD_C7 = [
      '        _bankRetry++;',
      '        if (_bankRetry <= 2) {',
      '          const waitMs = _bankRetry === 1 ? 14000 : 25000;',
      '          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);',
      '        }'
    ].join('\n');
    const NEW_C7 = [
      '        _bankRetry++;',
      '        if (_bankRetry <= 60) {',
      '          const waitMs = 60000;',
      '          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);',
      '        }'
    ].join('\n');
    out = out.replace(OLD_C7, NEW_C7);
  
  try {
    
    out = out.replace(
      "(function() {\n  'use strict';\n",
      "(function() {\n  'use strict';\n" + [
        "  (function __tlMainGuard(){",
        "    try { if (typeof window.__tlTeardownMain === 'function') { window.__tlTeardownMain(); } } catch (_) {}",
        "    var __timers = [];",
        "    var __nativeSetInterval = window.setInterval.bind(window);",
        "    var __nativeSetTimeout = window.setTimeout.bind(window);",
        "    window.setInterval = function(fn, ms){ var id = __nativeSetInterval(fn, ms); __timers.push(id); return id; };",
        "    window.setTimeout  = function(fn, ms){ var id = __nativeSetTimeout(fn, ms); __timers.push(id); return id; };",
        "    window.__tlTeardownMain = function(){",
        "      try { __timers.forEach(function(id){ try{ clearInterval(id); clearTimeout(id); }catch(_){} }); } catch (_) {}",
        "      ['tl-panel','tl-floatBtn','tl-ui-style','tl-ans-block','tl-conn-fx-bar','tl-conn-fx-petals','tl-conn-panel','tl-conn-overlay','tl-shell-chip','tl-lock-style'].forEach(function(id){ try{ var el = document.getElementById(id); if (el) el.remove(); }catch(_){} });",
        "      window.setInterval = __nativeSetInterval; window.setTimeout = __nativeSetTimeout;",
        "    };",
        "  })();"
      ].join("\n") + "\n"
    );

    
    out = out.replace(
      "if (_liveOlmCache.name && Date.now() - _liveOlmCache.at < 30e3) return _liveOlmCache.name;",
      "if (_liveOlmCache.name && Date.now() - _liveOlmCache.at < 60e3) return _liveOlmCache.name;"
    );

    
    out = out.replace(
`  async function _refreshLiveOlmUser() {
    try {
      const n = await _fetchLiveOlmUser();`,
`  async function _refreshLiveOlmUser() {
    try {
      if (_liveOlmCache.name && Date.now() - _liveOlmCache.at < 60000) return;
      const n = await _fetchLiveOlmUser();`
    );

    
    out = out.replace(
`  function _refreshOlmAccount(force) {
    try {
      _refreshLiveOlmUser().then(function () { try { if (getOlmUsername() !== _lastOlmUser) _refreshOlmAccount(true); } catch (_) {} }).catch(function () {});
      let u = getOlmUsername();
      if (u === 'KhongXacDinh') u = '';
      if (u === _lastOlmUser && !force) return;
      _lastOlmUser = u;
      if (u) { try { SESSION.meta.username = u; } catch (_) {} }
      if (_accountPage()) _ensureOlmLog(u); else _removeOlmLogRows();
      if (u && CURRENT_KEY) {
        gmPost('/verify', { key: CURRENT_KEY, hwid: getHWID(), olm_user: u }).then(r => {
          const serverOlm = (r && (r.olm_user || r.olm_account)) || '';
          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);
        }).catch(() => {});
      }
    } catch (_) {}
  }`,
`  let _lastWatcherVerifyAt = 0;
  function _refreshOlmAccount(force) {
    try {
      _refreshLiveOlmUser().then(function () { try { if (getOlmUsername() !== _lastOlmUser) _refreshOlmAccount(true); } catch (_) {} }).catch(function () {});
      let u = getOlmUsername();
      if (u === 'KhongXacDinh') u = '';
      if (u === _lastOlmUser && !force) return;
      _lastOlmUser = u;
      if (u) { try { SESSION.meta.username = u; } catch (_) {} }
      if (_accountPage()) _ensureOlmLog(u); else _removeOlmLogRows();
      var __nowV = Date.now();
      if (u && CURRENT_KEY && (__nowV - _lastWatcherVerifyAt > 25000)) {
        _lastWatcherVerifyAt = __nowV;
        gmPost('/verify', { key: CURRENT_KEY, hwid: getHWID(), olm_user: u }).then(r => {
          const serverOlm = (r && (r.olm_user || r.olm_account)) || '';
          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);
        }).catch(() => {});
      }
    } catch (_) {}
  }`
    );

    
    out = out.replace(
      "try { window.addEventListener('pageshow', () => _refreshOlmAccount(true)); } catch (_) {}",
      "try { window.addEventListener('pageshow', function(e){ if (e && e.persisted) _refreshOlmAccount(true); }); } catch (_) {}"
    );

    
    out = out.replace("setInterval(() => _refreshOlmAccount(false), 2000);", "setInterval(() => _refreshOlmAccount(false), 12000);");

    
    out = out.replace(
`        const currentOlm = getOlmUsername();
        const r = await gmPost('/verify', {
          key: storedKey,
          hwid: getHWID(),
          olm_user: currentOlm
        });`,
`        const currentOlm = getOlmUsername();
        let r = null;
        const __shellVAt = (typeof window !== 'undefined' && window.__TL_SHELL_VERIFY_AT) || 0;
        if (Date.now() - __shellVAt < 45000) {
          r = { success: true, valid: true, type: KEY_STATUS.type || 'THUONG', expires_at: KEY_STATUS.expires_at || '', olm_user: '' };
        } else {
          r = await gmPost('/verify', {
            key: storedKey,
            hwid: getHWID(),
            olm_user: currentOlm
          });
        }`
    );
  } catch (_) {}
  } catch (_) {}
    try {
      out = out.replace(
        /function drain\(\) \{\s*try \{\s*const buf = UW\.__kv_q_buf;/,
        function () {
          return [
            'function drain() {',
            '        try {',
            '          try{var __be=document.getElementById("__tl_qbridge");if(__be){var __lt=__be.getAttribute("data-latest");if(__lt){try{var __lp=JSON.parse(__lt);if(__lp&&__lp.url&&__lp.text)handleRawResponse(__lp.url,__lp.text);}catch(_){}}}}catch(_){}',
            '          const buf = UW.__kv_q_buf;'
          ].join('\n');
        }
      );
      out = out.replace(
        /var bridgeEl = document\.getElementById\('__tl_qbridge'\);[\s\S]*?\n        \}\n(?=      \} catch \(_\) \{\})/,
        function () {
          return [
            '        function __tlAttachBridge(el){',
            '          if(!el || el.__tlAttached) return;',
            '          el.__tlAttached = 1;',
            '          el.addEventListener("__tl_qbridge", function(evt) {',
            '            try {',
            '              const d = evt && evt.detail;',
            '              if (d && d.url && d.text) {',
            '                try { handleRawResponse(d.url, d.text); } catch (_) {}',
            '                const buf = UW.__kv_q_buf;',
            '                if (Array.isArray(buf)) processed = buf.length;',
            '              }',
            '            } catch (_) {}',
            '          });',
            '          try {',
            '            var latest = el.getAttribute("data-latest");',
            '            if (latest) {',
            '              var p = JSON.parse(latest);',
            '              if (p && p.url && p.text) handleRawResponse(p.url, p.text);',
            '            }',
            '          } catch (_) {}',
            '        }',
            '        var bridgeEl = document.getElementById("__tl_qbridge");',
            '        __tlAttachBridge(bridgeEl);',
            '        var __bridgeTries = 0;',
            '        var __bridgeIv = setInterval(function(){',
            '          try {',
            '            var el2 = document.getElementById("__tl_qbridge");',
            '            if (el2) {',
            '              __tlAttachBridge(el2);',
            '              var latest2 = el2.getAttribute("data-latest");',
            '              if (latest2) { var p2 = JSON.parse(latest2); if (p2 && p2.url && p2.text) handleRawResponse(p2.url, p2.text); }',
            '            }',
            '          } catch (_) {}',
            '          if (++__bridgeTries > 80) clearInterval(__bridgeIv);',
            '        }, 250);'
          ].join('\n');
        }
      );
    } catch (_) {}
  try {
    if (out.includes('  setupKVBufReader();\n  async function startup() {')) {
      out = out.replace(
        '  setupKVBufReader();\n  async function startup() {',
        [
          '  setupKVBufReader();',
          '  (function __kvGateAutoReplay(){',
          '    try {',
          '      var __arTries = 0, __arDone = false;',
          '      function __arTick(){',
          '        try {',
          '          if (SESSION.raw_questions && SESSION.raw_questions.length) { __arDone = true; return; }',
          '          if (typeof forceFetchQuestions === "function") {',
          '            var __p = forceFetchQuestions();',
          '            if (__p && typeof __p.then === "function") __p.then(function(){}).catch(function(){});',
          '          }',
          '        } catch (_) {}',
          '        __arTries++;',
          '        if (!__arDone && __arTries < 24) setTimeout(__arTick, 2500);',
          '      }',
          '      setTimeout(__arTick, 1500);',
          '      function __arAgain(){ __arTries = 0; __arDone = false; setTimeout(__arTick, 1200); }',
          '      try { window.addEventListener("popstate", __arAgain); } catch (_) {}',
          '      try { window.addEventListener("hashchange", __arAgain); } catch (_) {}',
          '      try { document.addEventListener("__kv_qdata", function(){ setTimeout(function(){ try{ if (typeof forceFetchQuestions === "function") forceFetchQuestions(); }catch(_){} }, 300); }); } catch (_) {}',
          '    } catch (_) {}',
          '  })();',
          '  async function startup() {'
        ].join('\n')
      );
    }
    if (out.includes('const buf = UW.__kv_q_buf;\n          if (!Array.isArray(buf) || buf.length <= processed) return;')) {
      out = out.replace(
        'const buf = UW.__kv_q_buf;\n          if (!Array.isArray(buf) || buf.length <= processed) return;',
        [
          'const buf = UW.__kv_q_buf;',
          '          try {',
          '            var __kvSources = [];',
          '            try { if (UW.parent && UW.parent !== UW && Array.isArray(UW.parent.__kv_q_buf)) __kvSources.push(UW.parent.__kv_q_buf); } catch (_) {}',
          '            try { var __ifr = (document.querySelectorAll ? document.querySelectorAll("iframe,frame") : []); for (var fi = 0; fi < __ifr.length; fi++) { try { if (__ifr[fi].contentWindow && Array.isArray(__ifr[fi].contentWindow.__kv_q_buf)) __kvSources.push(__ifr[fi].contentWindow.__kv_q_buf); } catch (_) {} } } catch (_) {}',
          '            for (var si = 0; si < __kvSources.length; si++) {',
          '              var sb = __kvSources[si];',
          '              for (var sj = 0; sj < sb.length; sj++) { var sit = sb[sj]; if (sit && sit.url && sit.text) { try { handleRawResponse(sit.url, sit.text); } catch (_) {} } }',
          '            }',
          '          } catch (_) {}',
          '          if (!Array.isArray(buf) || buf.length <= processed) return;'
        ].join('\n')
      );
    }
    out = out.replace(
      'setTimeout(() => clearInterval(iv), 90e3);',
      'setTimeout(() => clearInterval(iv), 600e3);'
    );
    if (out.includes('const qList = data.questions || data.data || (Array.isArray(data) ? data : null);')) {
      out = out.replace(
        'const qList = data.questions || data.data || (Array.isArray(data) ? data : null);',
        [
          'let qList = data.questions || data.data || data.answers || (Array.isArray(data) ? data : null);',
          'if (!Array.isArray(qList) && qList && qList.questions) qList = qList.questions;',
          'if (!Array.isArray(qList) && data.data && Array.isArray(data.data.questions)) qList = data.data.questions;',
          'if (!Array.isArray(qList) && Array.isArray(data.items)) qList = data.items;'
        ].join('\n')
      );
    }
  } catch (_) {}
  try {
    out = out.replace('<option value="exam" selected>🔥 Kiểm Tra</option>', '<option value="exam">🔥 Kiểm Tra</option>');
    out = out.replace(
      "if (detectedMode) detectedMode.textContent = this.value.toUpperCase();",
      "if (detectedMode) { window.__tlUserPickedMode = true; window.__tlUserModeVal = this.value; detectedMode.textContent = this.value.toUpperCase(); }"
    );
    out = out.replace(
      "mdEl.textContent = SESSION.auto_mode.toUpperCase();",
      "mdEl.textContent = ((window.__tlUserPickedMode && window.__tlUserModeVal) ? window.__tlUserModeVal : SESSION.auto_mode).toUpperCase();"
    );
    out = out.replace(
      "if (ms) ms.value = SESSION.auto_mode;",
      "if (ms) ms.value = (window.__tlUserPickedMode && window.__tlUserModeVal) ? window.__tlUserModeVal : SESSION.auto_mode;"
    );
    out = out.replace(/overlay\.addEventListener\('click',[\s\S]*?overlay\.remove\(\);\s*\}\s*\}\);/, "// [v42] chi dong khi bam nut Da hieu; khong dong khi cham nen.");
    out = out.replace(".tl-ann-card{width:380px;max-width:94vw;border-radius:22px;padding:26px 24px 22px;", ".tl-ann-card{width:440px;max-width:94vw;border-radius:26px;padding:36px 32px 30px;");
    out = out.replace(".tl-ann-icon{font-size:40px;line-height:1;margin-bottom:12px;text-align:center}", ".tl-ann-icon{font-size:56px;line-height:1;margin-bottom:16px;text-align:center}");
    out = out.replace(".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:15px;letter-spacing:.4px;text-align:center;margin-bottom:12px}", ".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:19px;letter-spacing:.4px;text-align:center;margin-bottom:16px}");
    out = out.replace(".tl-ann-msg{font-size:13.5px;line-height:1.7;color:rgba(255,255,255,.92);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:46vh;overflow:auto}", ".tl-ann-msg{font-size:15.5px;line-height:1.75;color:rgba(255,255,255,.94);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:58vh;overflow:auto}");
    out = out.replace(".tl-ann-btn{border:none;border-radius:12px;padding:10px 30px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:12px;color:#0b1220;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35)}", ".tl-ann-btn{border:none;border-radius:14px;padding:14px 44px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:14px;color:#0b1220;cursor:pointer;box-shadow:0 10px 28px rgba(0,0,0,.4)}");
    
  } catch (_) {}
  try {
    out = out.replace("fireBtn.innerHTML = '🔒 CHUẨN BỊ8I ' + _v + ' ĐIỂM (CHỎ PREMIUM)';",
                      "fireBtn.innerHTML = '🔒 CHUẨN BỊ ' + _v + ' ĐIỂM (CHỈ PREMIUM)';");
    out = out.replace("if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ8I ' + _v + ' ĐIỂM';",
                      "if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ ' + _v + ' ĐIỂM';");

    var __oldFireSetup = '    if (!isPremiumKey()) {\n      updateFireLabel();\n      fireBtn.style.background = \'linear-gradient(135deg,#444,#666)\';';
    if (out.indexOf(__oldFireSetup) !== -1) {
      var __tierHelpers = [
        '    function _refreshTierUI() {',
        '      try {',
        '        var __t = (KEY_STATUS.type || _sLS.get(LS_TYPE) || \'THUONG\').toString().toUpperCase();',
        '        var __badge = document.querySelector(\'#tl-p-header .tl-badge\');',
        '        if (__badge) {',
        '          __badge.className = __t === \'UNLIMITED\' ? \'tl-badge unlimited\' : (__t === \'PREMIUM\' || __t === \'VIP\') ? \'tl-badge vip\' : \'tl-badge\';',
        '          __badge.textContent = __t === \'UNLIMITED\' ? \'🔥 UNLIMITED\' : (__t === \'PREMIUM\' || __t === \'VIP\') ? \'💎 PREMIUM\' : \'🔑 THƯỜNG\';',
        '        }',
        '        var __rows = document.querySelectorAll(\'#tl-panel .tl-statrow\');',
        '        for (var __ri = 0; __ri < __rows.length; __ri++) {',
        '          if ((__rows[__ri].textContent || \'\').indexOf(\'Key:\') === -1) continue;',
        '          var __sp = __rows[__ri].querySelector(\'span\');',
        '          if (__sp) __sp.textContent = __t;',
        '        }',
        '        if (typeof updateFireLabel === \'function\') updateFireLabel();',
        '      } catch (_) {}',
        '    }',
        '    function _syncKeyTierFromVerify(r) {',
        '      try {',
        '        if (!r) return;',
        '        var __prev = isPremiumKey();',
        '        if (r.type || r.plan) {',
        '          KEY_STATUS.valid = true;',
        '          KEY_STATUS.type = r.type || r.plan;',
        '          KEY_STATUS.expires_at = r.expires_at || r.exp || KEY_STATUS.expires_at;',
        '          _sLS.set(LS_TYPE, r.type || r.plan || \'THUONG\');',
        '          if (r.expires_at || r.exp) _sLS.set(LS_EXP, r.expires_at || r.exp || \'\');',
        '        }',
        '        var __next = isPremiumKey();',
        '        _refreshTierUI();',
        '        if (__prev !== __next) {',
        '          if (typeof setupFireBtn === \'function\') setupFireBtn();',
        '          if (__next) {',
        '',
        '            try { _startHeartbeat(); } catch (_) {}',
        '          }',
        '        }',
        '      } catch (_) {}',
        '    }',
        '    window.__tlSyncKeyTier = _syncKeyTierFromVerify;',
        '    function setupFireBtn() {'
      ].join('\n');
      out = out.replace(__oldFireSetup, __tierHelpers + '\n' + __oldFireSetup);
    }
    var __oldFireEnd = '      };\n    }\n    var _tgtSel = document.getElementById(\'tl-god-target-score\');';
    if (out.indexOf(__oldFireEnd) !== -1) {
      out = out.replace(__oldFireEnd,
        '      };\n    }\n    }\n    setupFireBtn();\n    var _tgtSel = document.getElementById(\'tl-god-target-score\');');
    }

    var __oldPoll = [
      '        } else {',
      '          const serverOlm = r.olm_user || r.olm_account || \'\';',
      '          if (serverOlm && currentOlm && currentOlm !== \'KhongXacDinh\') {',
      '            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {',
      '              handleOlmMismatch(serverOlm, currentOlm);',
      '              return;',
      '            }',
      '          }',
      '        }',
      '      } catch (_) {}',
      '    }, 5 * 60 * 1e3);'
    ].join('\n');
    var __newPoll = [
      '        } else {',
      '          const serverOlm = r.olm_user || r.olm_account || \'\';',
      '          if (serverOlm && currentOlm && currentOlm !== \'KhongXacDinh\') {',
      '            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {',
      '              handleOlmMismatch(serverOlm, currentOlm);',
      '              return;',
      '            }',
      '          }',
      '          try { if (window && window.__tlSyncKeyTier) window.__tlSyncKeyTier(r); } catch (_) {}',
      '        }',
      '      } catch (_) {}',
      '    }, 60e3);'
    ].join('\n');
    if (out.indexOf(__oldPoll) !== -1) out = out.replace(__oldPoll, __newPoll);

    var __oldSilent = '          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n        }).catch(() => {});';
    var __newSilent = '          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n          try { if (window && window.__tlSyncKeyTier) window.__tlSyncKeyTier(r); } catch (_) {}\n        }).catch(() => {});';
    if (out.indexOf(__oldSilent) !== -1) out = out.replace(__oldSilent, __newSilent);
  } catch (_) {}
  try {
    var __dtGuard = ';(function(){try{'
      + 'if(typeof window===\"undefined\")return;'
      + 'var __ua=String(navigator.userAgent||\"\") .toLowerCase();'
      + 'function __blk(e){try{e=e||window.event;if(!e)return true;var k=e.keyCode||e.which||0;var c=e.ctrlKey||e.metaKey||false;'
      + 'if(k===123){e.preventDefault();if(e.stopPropagation)e.stopPropagation();return false;}'
      + 'if(c&&(k===73||k===74||k===67||k===85||k===83||k===120||k===117)){e.preventDefault();if(e.stopPropagation)e.stopPropagation();return false;}'
      + '}catch(_){}return true;}'
      + 'try{document.addEventListener(\"keydown\",__blk,true);document.addEventListener(\"keyup\",__blk,true);window.addEventListener(\"keydown\",__blk,true);}catch(_){}'
      + 'try{document.addEventListener(\"contextmenu\",function(e){try{e.preventDefault();if(e.stopPropagation)e.stopPropagation();}catch(_){}return false;},true);}catch(_){}'
      + 'window.__tlDevtoolsOpen=false;'
      + 'function __dtReport(){try{window.__tlDevtoolsOpen=true;}catch(_){}}'
      + 'setInterval(function(){try{var wd=Math.abs((window.outerWidth||0)-(window.innerWidth||0));var hd=Math.abs((window.outerHeight||0)-(window.innerHeight||0));'
      + 'if(wd>160||hd>200){if(!window.__tlDevtoolsOpen)__dtReport();}else{window.__tlDevtoolsOpen=false;}}catch(_){}},4000);'
      + 'setInterval(function(){try{var t0=performance.now();debugger;if(performance.now()-t0>80){if(!window.__tlDevtoolsOpen)__dtReport();}}catch(_){}},18000);'
      + '}catch(_){}})();';
    if (out.indexOf('window.__tlDevtoolsOpen') === -1) out = __dtGuard + '\n' + out;
    out = out.replace(
      "        if (performance.now() - t0 > 80) env.devtools = true;\n      } catch (_) {}",
      "        if (performance.now() - t0 > 80) env.devtools = true;\n        try { env.devtools = env.devtools || !!window.__tlDevtoolsOpen; } catch (_) {}\n      } catch (_) {}"
    );
  } catch (_) {}

  try {
    out = out.replace('    return T[theme] || T.default;',
      '    if (window.__TL_THEME_OVERRIDE && window.__TL_THEME_OVERRIDE[theme]) return window.__TL_THEME_OVERRIDE[theme];\n    return T[theme] || T.default;');
    var __oldPostTheme = [
      '  function _postUiTheme(t) {',
      '    try {',
      "      const k = CURRENT_KEY || _sLS.get(LS_KEY) || '';",
      '      if (!k || !t) return;',
      "      gmPost('/ui-theme', { key: k, hwid: getHWID(), theme: t }).catch(function () {});",
      '    } catch (_) {}',
      '  }'
    ].join('\n');
    var __newPostTheme = [
      '  function _postUiTheme(t) {',
      '    (async function () {',
      '      try {',
      "        const k = CURRENT_KEY || _sLS.get(LS_KEY) || '';",
      '        if (!k || !t) return;',
      "        const r = await gmPost('/ui-theme', { key: k, hwid: getHWID(), theme: t });",
      '        if (r && r.payload && _secSession.token) {',
      '          try {',
      "            const dec = await _decryptAnswers(r.payload, _secSession.token);",
      "            if (dec && dec.colors) { window.__TL_THEME_OVERRIDE = window.__TL_THEME_OVERRIDE || {}; window.__TL_THEME_OVERRIDE[dec.theme] = dec.colors; }",
      '          } catch (_) {}',
      '        }',
      '        applyThemeLive(t);',
      '        _refreshThemeCards(t);',
      '      } catch (_) {}',
      '    })();',
      '  }'
    ].join('\n');
    if (out.indexOf(__oldPostTheme) !== -1) out = out.replace(__oldPostTheme, __newPostTheme);
    out = out.replace(
      "    window.addEventListener('hashchange', () => _scheduleBankFallback());",
      "    window.addEventListener('hashchange', () => _scheduleBankFallback());\n" +
      "    try { window.addEventListener('popstate', function(){ try { _refreshOlmAccount(true); } catch(_){} }); } catch(_) {}\n" +
      "    try { window.addEventListener('hashchange', function(){ try { _refreshOlmAccount(true); } catch(_){} }); } catch(_) {}");
    try {
      var __o71 = "      try {\n        const currentOlm = getOlmUsername();\n        const r = await gmPost('/verify', {\n          key: storedKey,\n          hwid: getHWID(),\n          olm_user: currentOlm\n        });\n        if (r.success || r.valid) {\n          const serverOlm = r.olm_user || r.olm_account || '';\n          if (serverOlm && currentOlm && currentOlm !== 'KhongXacDinh') {\n            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {\n              localStorage.removeItem(LS_KEY);\n              localStorage.removeItem(LS_TYPE);\n              localStorage.removeItem(LS_EXP);\n              handleOlmMismatch(serverOlm, currentOlm);\n              return;\n            }\n          }\n          CURRENT_KEY = storedKey;\n          KEY_STATUS = {\n            valid: true,\n            type: r.type,\n            expires_at: r.expires_at\n          };\n          _sLS.set(LS_TYPE, r.type || 'THUONG');\n          _sLS.set(LS_EXP, r.expires_at || '');\n          if (r.ui_theme) _applyRemoteTheme(r.ui_theme);\n          createUI();\n        } else {\n          if (r && r.infraError) {\n            buildLockScreen('⚠️ Mạng yếu/chưa kết nối được server (KeyVault tạm bận) — giữ key, đang thử lại sau 8s. Chỉ dùng được khi server xác thực hợp lệ.');\n            /* thread3: automatic startup retry removed; single attempt only */\n            return;\n          }\n          if (r && r._httpStatus === 404) {\n            _enterBanMode('Thiết bị/IP đã bị admin khoá.');\n            return;\n          }\n          try { _purgeMainUI(); } catch (_) {}\n          localStorage.removeItem(LS_KEY);\n          buildLockScreen(r.message || 'Key không còn hợp lệ!');\n        }\n      } catch (netErr) {\n        addLog('⚠️ Chưa kết nối được server (mạng yếu) — đang thử lại, chưa cấp chức năng.', 'warn');\n        buildLockScreen('⚠️ Mạng yếu/chưa kết nối được server — đang tự thử lại. Chỉ hoạt động khi server xác thực key hợp lệ.');\n        /* thread3: automatic startup retry removed; single attempt only */\n        return;\n      }";
      var __n71 = "      try {\n        CURRENT_KEY = storedKey;\n        KEY_STATUS = { valid: true, type: _sLS.get(LS_TYPE) || 'THUONG', expires_at: storedExp || '' };\n        createUI();\n        (async function backgroundVerify() {\n          try {\n            const currentOlm = getOlmUsername();\n            const r = await gmPost('/verify', { key: storedKey, hwid: getHWID(), olm_user: currentOlm });\n            if (r.success || r.valid) {\n              const serverOlm = r.olm_user || r.olm_account || '';\n              if (serverOlm && currentOlm && currentOlm !== 'KhongXacDinh' && serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {\n                handleOlmMismatch(serverOlm, currentOlm);\n                return;\n              }\n              KEY_STATUS = { valid: true, type: r.type, expires_at: r.expires_at };\n              _sLS.set(LS_TYPE, r.type || 'THUONG');\n              _sLS.set(LS_EXP, r.expires_at || '');\n              if (r.ui_theme) _applyRemoteTheme(r.ui_theme);\n            } else if (r && r.revoked) {\n              _purgeClientState();\n              _enterBanMode('Server thu hồi quyền: thiết bị/IP đã bị admin khoá.');\n              return;\n            } else if (r && r._httpStatus === 404) {\n              _enterBanMode('Thiết bị/IP đã bị admin khoá.');\n              return;\n            } else if (r && r.infraError) {\n              return; // thread3 single-attempt: no background retry\n            } else {\n              try { _purgeMainUI(); } catch (_) {}\n              localStorage.removeItem(LS_KEY);\n              localStorage.removeItem(LS_TYPE);\n              localStorage.removeItem(LS_EXP);\n              CURRENT_KEY = null;\n              if (!document.getElementById('tl-conn-overlay')) {\n                buildLockScreen(r.message || 'Key không còn hợp lệ!');\n              }\n            }\n          } catch (_) {\n            return; // thread3 single-attempt: no background retry\n          }\n        })();\n      } catch (_) {}";
      if (out.indexOf(__o71) !== -1) out = out.replace(__o71, __n71);
    } catch (_) {}
  } catch (_) {}

  try {
    out = out.replace(/default:\s*\{[^{}]*c1:[^{}]*\}/s,
      'default: {\n        c1: \'#7c6cf0\',\n        c2: \'#4f83e8\',\n        bgOverlay: \'rgba(238,240,249,0.78)\',\n        bgPanel: \'rgba(255,255,255,0.97)\',\n        border: \'rgba(124,108,240,0.22)\',\n        borderStrong: \'rgba(124,108,240,0.48)\',\n        borderSubtle: \'rgba(124,108,240,0.12)\',\n        headerBg: \'linear-gradient(135deg,#f3f1ff 0%,#e9f1ff 100%)\',\n        glowColor: \'rgba(124,108,240,0.22)\',\n        glowStrong: \'rgba(124,108,240,0.45)\',\n        glowMid: \'rgba(124,108,240,0.14)\',\n        glowSubtle: \'rgba(124,108,240,0.07)\',\n        glowPulse: \'rgba(124,108,240,0.35)\',\n        inputBorder: \'rgba(124,108,240,0.42)\',\n        inputColor: \'#3b3587\',\n        floatGradient: \'linear-gradient(135deg,#7c6cf0,#4f83e8)\',\n        brandGradient: \'linear-gradient(90deg,#7c6cf0,#4f83e8,#7c6cf0)\',\n        statusBorder: \'rgba(124,108,240,0.18)\',\n        statusBg: \'rgba(124,108,240,0.06)\',\n        panelInset: \'rgba(124,108,240,0.055)\',\n        selectBorder: \'rgba(124,108,240,0.22)\',\n        consoleBorder: \'rgba(124,108,240,0.16)\',\n        fxCSS: \'\',\n        panelExtra: \'\',\n        themeLabel: \'🟣 OLM Sáng\',\n        previewBg: \'linear-gradient(135deg,#ffffff,#dcd6ff 55%,#cfe3ff)\',\n        previewBorder: \'rgba(124,108,240,0.55)\',\n        previewText: \'#6d5ce0\'\n      }');
    var __lightHelper = [
      '  function __tlLightCss(css, kind) {',
      '    try { if (CURRENT_THEME !== \'default\') return css; } catch (_) { return css; }',
      '    var MAP = JSON.parse(atob("W1siY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjI4KSIsImNvbG9yOiM4YTg2YzIiXSxbImNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4zMCkiLCJjb2xvcjojNmQ3Mzk2Il0sWyJjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMTYpIiwiY29sb3I6I2E1YTBkOCJdLFsiY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjE0KSIsImNvbG9yOiNhNWEwZDgiXSxbImNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43MikiLCJjb2xvcjojM2Y0NzY2Il0sWyJjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNDUpIiwiY29sb3I6IzVjNjY4NSJdLFsiY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjY1KSIsImNvbG9yOiM0YTUxNzAiXSxbImNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC42MCkiLCJjb2xvcjojNWM2Njg1Il0sWyJjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNzgpIiwiY29sb3I6IzRhNTE3MCJdLFsiY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjIwKSIsImNvbG9yOiM5MzliYjYiXSxbImJhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjQyKSIsImJhY2tncm91bmQ6I2ZmZmZmZiJdLFsiYmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNTApIiwiYmFja2dyb3VuZDojZjVmNmZjIl0sWyJiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC4zMCkiLCJiYWNrZ3JvdW5kOiNmNmY3ZmMiXSxbImJhY2tncm91bmQ6IzBkMWEzZTtjb2xvcjojZmZmOyIsImJhY2tncm91bmQ6I2ZmZmZmZjtjb2xvcjojM2IzNTg3OyJdLFsiYmFja2dyb3VuZDojMGQxYTNlOyIsImJhY2tncm91bmQ6I2ZmZmZmZjsiXSxbIiN0bC1tb2RlU2VsZWN0IHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6I2ZmZjsiLCIjdGwtbW9kZVNlbGVjdCB7IGZsZXg6MTtiYWNrZ3JvdW5kOnRyYW5zcGFyZW50O2JvcmRlcjpub25lO2NvbG9yOiMzYjM1ODc7Il0sWyIjdGwtZ29kLXRpbWUuZ29kLWlucHV0IHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6I2ZiYmYyNDsiLCIjdGwtZ29kLXRpbWUuZ29kLWlucHV0IHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6I2I0NTMwOTsiXSxbIiN0bC1nb2QtdGFyZ2V0LXNjb3JlIHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6I2ZiYmYyNDsiLCIjdGwtZ29kLXRhcmdldC1zY29yZSB7IGZsZXg6MTtiYWNrZ3JvdW5kOnRyYW5zcGFyZW50O2JvcmRlcjpub25lO2NvbG9yOiNiNDUzMDk7Il0sWyIudGwtZGl2aWRlciB7IHdpZHRoOjFweDtoZWlnaHQ6MTZweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4xMCk7IiwiLnRsLWRpdmlkZXIgeyB3aWR0aDoxcHg7aGVpZ2h0OjE2cHg7YmFja2dyb3VuZDpyZ2JhKDEyNCwxMDgsMjQwLDAuMTgpOyJdLFsiI3RsLWNsb3NlQnRuLCN0bC1zZXR0aW5nc0J0biB7IHdpZHRoOjI4cHg7aGVpZ2h0OjI4cHg7Ym9yZGVyLXJhZGl1czo2cHg7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMTIpO2JhY2tncm91bmQ6cmdiYSgyNTUsMjU1LDI1NSwwLjA3KTtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNjUpOyIsIiN0bC1jbG9zZUJ0biwjdGwtc2V0dGluZ3NCdG4geyB3aWR0aDoyOHB4O2hlaWdodDoyOHB4O2JvcmRlci1yYWRpdXM6NnB4O2JvcmRlcjoxcHggc29saWQgcmdiYSgxMjQsMTA4LDI0MCwwLjIyKTtiYWNrZ3JvdW5kOiNmMWYwZmY7Y29sb3I6IzRhNTE3MDsiXSxbIi50bC1iYWRnZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6N3B4O2ZvbnQtd2VpZ2h0OjkwMDtjb2xvcjojZmZmO2JvcmRlci1yYWRpdXM6NHB4O3BhZGRpbmc6M3B4IDdweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4xNCk7IiwiLnRsLWJhZGdlIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZTo3cHg7Zm9udC13ZWlnaHQ6OTAwO2NvbG9yOiMzYjM1ODc7Ym9yZGVyLXJhZGl1czo0cHg7cGFkZGluZzozcHggN3B4O2JhY2tncm91bmQ6cmdiYSgxMjQsMTA4LDI0MCwwLjEyKTsiXSxbIi50bC1sb2cud2FybiB7IGNvbG9yOiNmYmJmMjQ7IH0iLCIudGwtbG9nLndhcm4geyBjb2xvcjojYjQ1MzA5OyB9Il0sWyIudGwtdGMgeyBmbGV4OjE7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyLXJhZGl1czoxMHB4O2JvcmRlcjoycHggc29saWQgcmdiYSgyNTUsMjU1LDI1NSwwLjA3KTtwYWRkaW5nOjhweCA2cHg7IiwiLnRsLXRjIHsgZmxleDoxO2N1cnNvcjpwb2ludGVyO2JvcmRlci1yYWRpdXM6MTBweDtib3JkZXI6MnB4IHNvbGlkIHJnYmEoMTI0LDEwOCwyNDAsMC4xOCk7cGFkZGluZzo4cHggNnB4OyJdLFsiLnRsLXRjOmhvdmVyIHsgdHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTJweCk7Ym9yZGVyLWNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4xOCk7IH0iLCIudGwtdGM6aG92ZXIgeyB0cmFuc2Zvcm06dHJhbnNsYXRlWSgtMnB4KTtib3JkZXItY29sb3I6cmdiYSgxMjQsMTA4LDI0MCwwLjM1KTsgfSJdLFsiLnRpZXAtbW9kYWwtbGluZXMgeyBjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNzgpOyIsIi50aWVwLW1vZGFsLWxpbmVzIHsgY29sb3I6IzRhNTE3MDsiXSxbIi50aWVwLW1vZGFsLWxpbmVzIGIgeyBjb2xvcjojZmZmOyB9IiwiLnRpZXAtbW9kYWwtbGluZXMgYiB7IGNvbG9yOiMzMzNiNTU7IH0iXV0="));',
      '    for (var i = 0; i < MAP.length; i++) { css = css.split(MAP[i][0]).join(MAP[i][1]); }',
      '    return css;',
      '  }'
    ].join('\n');
    if (out.indexOf('function __tlLightCss(') === -1) out = out.replace('  function getLockScreenStyles() {', __lightHelper + '\n  function getLockScreenStyles() {');
    out = out.replace('function getLockScreenStyles() {\n    const tc = getThemeColors(CURRENT_THEME);\n    return `',
      'function getLockScreenStyles() {\n    const tc = getThemeColors(CURRENT_THEME);\n    const __css = `');
    out = out.replace('            ${tc.fxCSS}\n        `;\n  }\n  function getMainUIStyles() {',
      '            ${tc.fxCSS}\n        `;\n    return __tlLightCss(__css, \'lock\');\n  }\n  function getMainUIStyles() {');
    out = out.replace('function getMainUIStyles() {\n    const tc = getThemeColors(CURRENT_THEME);\n    return `',
      'function getMainUIStyles() {\n    const tc = getThemeColors(CURRENT_THEME);\n    const __css = `');
    out = out.replace('            ${tc.fxCSS}\n        `;\n  }\n  function _ensureModalStyle() {',
      '            ${tc.fxCSS}\n        `;\n    return __tlLightCss(__css, \'main\');\n  }\n  function _ensureModalStyle() {');
  } catch (_) {}

  const fallback = [
    ';(function(){try{',
    'if(typeof window!=="undefined"&&!window.__tlFetchXhr){',
    'Object.defineProperty(window,"__tlFetchXhr",{value:function(d){d=d||{};',
    'fetch(d.url,{method:d.method||"GET",headers:d.headers||{},body:(d.data!=null?d.data:undefined)})',
    '.then(function(r){return r.text().then(function(t){if(d.onload)d.onload({status:r.status,responseText:t,response:t,readyState:4});});})',
    '.catch(function(e){if(d.onerror)d.onerror({error:String(e&&e.message||e)});});',
    '},configurable:true,writable:false});}',
    '}catch(_){}})();',
    'try{if(!document.getElementById("tl-main-font-link")){var __mf=document.createElement("link");__mf.id="tl-main-font-link";__mf.rel="stylesheet";__mf.href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap";__mf.media="print";__mf.onload=function(){this.media="all";};(document.head||document.documentElement).appendChild(__mf);}}catch(_){}',
    ''
  ].join('\n');
  out = out.replace(/@import url\("https:\/\/fonts\.googleapis\.com[^"\/]*"\);?/g, '');
  return fallback + out;
}
const _menuPayloadCache = new Map();
function parseKeyExpMs(e) {
  if (e == null || e === '') return 0;
  let n = typeof e === 'number' ? e : Date.parse(String(e));
  if (isNaN(n) || n <= 0) return 0;
  if (n < 1e10) n = n * 1000;
  return n;
}
function menuCacheGet(key, hwid) {
  const en = key + '|' + (hwid || '');
  const e = _menuPayloadCache.get(en);
  if (!e) return null;
  if (e.exp <= Date.now()) { _menuPayloadCache.delete(en); return null; }
  return e.payload;
}
function menuCachePut(key, hwid, payload, expiresAt) {
  const en = key + '|' + (hwid || '');
  const exp = parseKeyExpMs(expiresAt) || (Date.now() + 10 * 60e3);
  _menuPayloadCache.set(en, { payload: payload, exp: exp });
  if (_menuPayloadCache.size > 128) {
    for (const [k, v] of _menuPayloadCache) { if (v.exp <= Date.now()) _menuPayloadCache.delete(k); }
    if (_menuPayloadCache.size > 128) _menuPayloadCache.clear();
  }
}

function currentMainHash() {
  try {
    if (CUSTOM_USER_SCRIPT) return crypto.createHash('sha256').update(CUSTOM_USER_SCRIPT, 'utf8').digest('hex');
    const built = IOS_BRIDGE_SHIM + GM_LEAK_SANITIZER + patchConnectorSrc(CONNECTOR_MODULE_SRC || '');
    return crypto.createHash('sha256').update(built, 'utf8').digest('hex');
  } catch (_) { return ''; }
}
let _connectorBuiltSrc = null;
function buildConnectorPayload(sessionToken) {
  if (!_connectorBuiltSrc) {
    const built = IOS_BRIDGE_SHIM + GM_LEAK_SANITIZER + patchConnectorSrc(CONNECTOR_MODULE_SRC);
    _connectorBuiltSrc = safeJs(built, 'connector-payload').src;
  }
  return encryptAnswers({
    src: _connectorBuiltSrc,
    v: CONNECTOR_MODULE_VERSION
  }, sessionToken);
}
const BOOTSTRAP_SALT = 'tl-bootstrap-v8-salt';
const BOOTSTRAP_ITER = 1e3;
function bootstrapDeriveKey() {
  return crypto.pbkdf2Sync(BOOTSTRAP_PUBLIC_KEY, BOOTSTRAP_SALT, BOOTSTRAP_ITER, 32, 'sha256');
}
function bootstrapEncrypt(plaintext) {
  const key = bootstrapDeriveKey();
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([ c.update(plaintext, 'utf8'), c.final(), c.getAuthTag() ]);
  return {
    iv: iv.toString('base64'),
    data: enc.toString('base64')
  };
}
const GM_LEAK_SANITIZER = ';(function(){try{var _wn=Object.getOwnPropertyNames(window);for(var _i=0;_i<_wn.length;_i++){var _n=_wn[_i];if(_n==="GM_info"||_n==="unsafeWindow"||/^(GM_|__gm|__u(ser)?script)/i.test(_n)){try{delete window[_n];}catch(_){try{window[_n]=undefined;}catch(_){}}}}}catch(_){}})();\n';
const IOS_BRIDGE_SHIM = `;try{
(function(){
  function __tlXhr(d){ d=d||{}; var done=false;
    function fin(ok,a){ if(done)return; done=true; try{ if(ok&&typeof d.onload==='function')d.onload(a); else if(!ok&&typeof d.onerror==='function')d.onerror(a); }catch(_){} }
    try{
      var ctrl=(typeof AbortController!=='undefined')?new AbortController():null;
      var tmo=setTimeout(function(){try{if(ctrl)ctrl.abort();}catch(_){} fin(false,{error:'Timeout'});}, d.timeout||20000);
      var opts={method:d.method||'GET',headers:d.headers||{}};
      if(ctrl)opts.signal=ctrl.signal;
      if(d.data!==undefined&&d.data!==null){ if(typeof d.data==='string'){opts.body=d.data;} else { try{opts.body=JSON.stringify(d.data);}catch(_){opts.body=String(d.data);} } }
      fetch(d.url,opts).then(function(r){clearTimeout(tmo);return r.text().then(function(t){fin(true,{status:r.status,responseText:t,response:t,readyState:4,finalUrl:r.url});});}).catch(function(e){clearTimeout(tmo);fin(false,{error:String(e&&e.message||e)});});
    }catch(e){fin(false,{error:String(e&&e.message||e)});}
  }
  function __tlStyle(css){ try{ var st=document.createElement('style'); st.textContent=css; (document.head||document.documentElement).appendChild(st); }catch(_){} }
  try{ if(typeof window!=='undefined' && !window.__tlFetchXhr){ Object.defineProperty(window,'__tlFetchXhr',{value:__tlXhr,configurable:true,writable:false}); } }catch(_){}
  try{ if(typeof window!=='undefined' && !window.__tlFetchStyle){ Object.defineProperty(window,'__tlFetchStyle',{value:__tlStyle,configurable:true,writable:false}); } }catch(_){}
})();
}catch(_){}
`;
function buildOlmBanSnippet(origin, apiPrefix) {
  var O = JSON.stringify(origin), P = JSON.stringify(apiPrefix);
  var parts = [ ';try{(function(){', 'var _o=', O, ',_p=', P, ';', 'function _olmu(){var u=\'\';var w;try{w=(typeof unsafeWindow!==\'undefined\')?unsafeWindow:window;}catch(e){w=window;}try{u=w.SESSION&&w.SESSION.meta&&(w.SESSION.meta.id_user||w.SESSION.meta.username||w.SESSION.meta.name)||\'\';}catch(e){}if(!u){try{u=localStorage.getItem(\'id_user\')||localStorage.getItem(\'user_id\')||localStorage.getItem(\'olm_user\')||localStorage.getItem(\'username\')||\'\';}catch(e){}}if(!u){try{var el=document.querySelector(\'.user-name,.username,.account-name,[class*=user-name],[class*=username]\');if(el)u=(el.textContent||\'\').trim();}catch(e){}}return u;}', 'function _show(m){try{if(document.getElementById(\'_olmbn_ov\'))return;var d=document.createElement(\'div\');d.id=\'_olmbn_ov\';d.style.cssText=\'position:fixed;inset:0;z-index:2147483647;background:rgba(127,29,29,.97);color:#fff;display:flex;align-items:center;justify-content:center;padding:24px;font-family:system-ui,sans-serif;\';var c=document.createElement(\'div\');c.style.cssText=\'max-width:420px;text-align:center;background:#7f1d1d;border:2px solid #ef4444;border-radius:14px;padding:28px;box-shadow:0 10px 40px rgba(0,0,0,.5);\';var t1=document.createElement(\'div\');t1.textContent=\'🚫\';t1.style.cssText=\'font-size:42px;margin-bottom:12px\';var t2=document.createElement(\'div\');t2.textContent=\'TÀI KHOẢN OLM ĐÃ BỊ CẤM\';t2.style.cssText=\'font-size:18px;font-weight:800;margin-bottom:10px;color:#fca5a5\';var t3=document.createElement(\'div\');t3.textContent=String(m||\'\');t3.style.cssText=\'font-size:13px;line-height:1.7;color:#fecaca\';c.appendChild(t1);c.appendChild(t2);c.appendChild(t3);d.appendChild(c);(document.documentElement||document.body).appendChild(d);}catch(e){}}', 'function _chk(){var u=_olmu();if(!u)return;try{fetch(_o+_p+\'/olm-check\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({olm_user:u})}).then(function(r){return r.json();}).then(function(j){if(j&&j.banned){_show(j.message||(\'Tai khoan OLM bi ban\'+(j.permanent?\' vinh vien\':\'\')+\'. Ly do: \'+(j.reason||\'\')));}}).catch(function(){});}catch(e){}}', 'setInterval(_chk,30000);setTimeout(_chk,4000);', '})();}catch(e){}\n' ];
  return parts.join('');
}
function renderConnectorSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  let src = patchConnectorSrc(CONNECTOR_MODULE_SRC);
  src = src.replace(/const SERVER_BASE\s*=\s*'[^']*';/, 'const SERVER_BASE = ' + JSON.stringify(origin) + ';');
  src = src.replace(/const API_SECRET\s*=\s*'[^']*';/, 'const API_SECRET  = ' + JSON.stringify(SECRET) + ';');
  const full = IOS_BRIDGE_SHIM + GM_LEAK_SANITIZER + src + buildOlmBanSnippet(origin, API_PREFIX);
  const safe = safeJs(full, 'bootstrap-connector');
  return safe.src;
}
function wrapConnectorWithBridge(src) {
  return src;
}
const LOADER_BLOCK_STUB_SRC = '/* GOD MODE v6.8: moi truong khong duoc phep (may tinh/may ao/emulator/proxy/VPN/IP datacenter). Chi chay tren Android/iOS that, trinh duyet that, mang nha mang/Wi-Fi nha o that. */\n';
const SCRIPT_OFF_STUB_SRC = ';(function(){try{var keys=["_tl_conn_key","_tl_conn_type","_tl_conn_exp","_tl_hwid","_tiep_theme","_tl_main_ok","__tl_last_ansreq","__tl_last_qreq"];for(var i=0;i<keys.length;i++){try{localStorage.removeItem(keys[i]);}catch(_){}try{if(typeof GM_deleteValue==="function")GM_deleteValue(keys[i]);}catch(_){}}["tl-panel","tl-floatBtn","tl-conn-overlay","tl-conn-panel","tl-ui-style","tl-lock-style","_tl_ban_overlay","tiep-modal-overlay","tiep-modal-style","tl-ans-block","tl-conn-fx-bar","tl-conn-fx-petals","_tl_announce_overlay","_tl-announce-style","__tl_qbridge","_tl_dt_soft_lock","tl-main-success-chip"].forEach(function(id){var el=document.getElementById(id);if(el&&el.remove)el.remove();});window.__tl_script_off=Date.now();}catch(_){}})();\n';
const REVOKE_STUB_SRC = `;(function(){
  try{
    var KEYS=['_tl_conn_key','_tl_conn_type','_tl_conn_exp','_tl_hwid','_tiep_theme','_tl_poisoned','_tl_remote_locked','_tl_boot_cache_v10','__tl_last_ansreq','__tl_last_qreq'];
    for(var i=0;i<KEYS.length;i++){ try{localStorage.removeItem(KEYS[i]);}catch(_){} try{if(typeof GM_deleteValue==='function')GM_deleteValue(KEYS[i]);}catch(_){} }
    ['tl-panel','tl-floatBtn','tl-conn-overlay','tl-lock-style','tl-ui-style','_olmbn_ov'].forEach(function(id){ try{var e=document.getElementById(id); if(e)e.remove();}catch(_){} });
    try{ if(typeof unsafeWindow!=='undefined'){ unsafeWindow.__TL_REVOKED__=true; } window.__TL_REVOKED__=true; }catch(_){}
    try{
      var d=document.createElement('div');
      d.style.cssText='position:fixed;inset:0;z-index:2147483647;background:rgba(69,10,10,.97);color:#fecaca;display:flex;align-items:center;justify-content:center;padding:24px;font:14px/1.6 system-ui,sans-serif;';
      d.innerHTML='<div style="max-width:420px;text-align:center;background:#7f1d1d;border:2px solid #ef4444;border-radius:14px;padding:28px"><div style="font-size:38px;margin-bottom:10px">🚫</div><div style="font-weight:800;font-size:17px;margin-bottom:10px;color:#fca5a5">THIẾT BỊ/IP ĐÃ BỊ KHOÁ</div><div style="font-size:13px">Toàn bộ chức năng script đã bị server thu dọn từ xa.<br>Chỉ admin mở khoá trong panel mới dùng lại được.</div></div>';
      (document.documentElement||document.body).appendChild(d);
    }catch(_){}
  }catch(_){}
})();
`;
const DETECTOR_USERSCRIPT_SRC = `// ==UserScript==
;(function(){
  var URLS=['https://modgame.vercel.app__API_PREFIX__/devtools-report','https://YOUR_SERVER_DOMAIN__API_PREFIX__/devtools-report'];
  var LAST=null;
  function openDetected(){
    try{
      if(navigator.webdriver) return true;
      if((window.outerWidth-window.innerWidth)>160) return true;
      if((window.outerHeight-window.innerHeight)>220) return true;
    }catch(_){}
    return false;
  }
  function post(open){
    var body=JSON.stringify({open:open?1:0,hwid:'DET:'+((navigator.userAgent||'').length)});
    for(var i=0;i<URLS.length;i++){
      try{
        if(typeof GM_xmlhttpRequest==='function'){
          GM_xmlhttpRequest({method:'POST',url:URLS[i],headers:{'Content-Type':'application/json'},data:body,timeout:8000});
          return;
        }
        fetch(URLS[i],{method:'POST',headers:{'Content-Type':'application/json'},body:body,credentials:'omit',cache:'no-store'}).catch(function(){});
        return;
      }catch(_){}
    }
  }
  setInterval(function(){
    var o=openDetected();
    if(o===LAST) return;
    LAST=o;
    try{ post(o?1:0); }catch(_){}
  },3000);
  window.addEventListener('beforeunload',function(){ try{ post(0); }catch(_){} });
})();
`;
function buildKvPayloadSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  const connSrc = renderShellSrc(req);
  const connB64 = Buffer.from(connSrc, 'utf8').toString('base64');
  return `\n;(function(){\n  if (window.__tl_kv_payload_v82) return;\n  window.__tl_kv_payload_v82 = 1;\n  function __tlFail(msg){\n    console.error('[TL-KV]', msg);\n    try {\n      var d=document.createElement('div');\n      d.style.cssText='position:fixed;top:8px;left:8px;z-index:2147483647;background:#7f1d1d;color:#fff;padding:8px 12px;border-radius:8px;font:12px/1.4 monospace;max-width:85%;box-shadow:0 4px 12px rgba(0,0,0,.4)';\n      d.textContent='Tool loi: '+(msg||'');\n      (document.documentElement||document.body).appendChild(d);\n      setTimeout(function(){ try{d.remove();}catch(_){} }, 7000);\n    } catch(_){}\n  }\n  try {\n    \n    var __uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window;\n    var __gmStyle = (typeof GM_addStyle !== 'undefined') ? GM_addStyle : function(css){ try { var s=document.createElement('style'); s.textContent=css; (document.head||document.documentElement).appendChild(s); } catch(_){} };\n    var __gmXhr = (typeof GM_xmlhttpRequest !== 'undefined') ? GM_xmlhttpRequest : function(d){\n      d = d || {};\n      try {\n        var ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;\n        var tmo = setTimeout(function(){ if (ctrl) try{ ctrl.abort(); }catch(_){} }, d.timeout || 20000);\n        var opts = { method: d.method || 'GET', headers: d.headers || {} };\n        if (ctrl) opts.signal = ctrl.signal;\n        if (d.data !== undefined && d.data !== null) opts.body = d.data;\n        fetch(d.url, opts).then(function(r){\n          clearTimeout(tmo);\n          return r.text().then(function(t){ return { s: r.status, t: t }; });\n        }).then(function(o){\n          if (d.onload) d.onload({ status: o.s, responseText: o.t, response: o.t, readyState: 4 });\n        }).catch(function(e){\n          clearTimeout(tmo);\n          if (d.onerror) d.onerror({ error: String(e && e.message || e) });\n        });\n      } catch(e){ if (d.onerror) d.onerror({ error: String(e && e.message || e) }); }\n    };\n    var __gmGet = (typeof GM_getValue !== 'undefined') ? GM_getValue : function(k, d) { try { var v = localStorage.getItem('tlv.' + k); return (v == null || v === '') ? d : v; } catch (_) { return d; } };
    var __gmSet = (typeof GM_setValue !== 'undefined') ? GM_setValue : function(k, v) { try { localStorage.setItem('tlv.' + k, (v == null ? '' : String(v))); } catch (_) {} };
    try { if (!window.__tlFetchXhr) Object.defineProperty(window, '__tlFetchXhr', { value: __gmXhr, configurable: true, writable: true }); } catch (_) {}
    var __b64 = "${connB64}";\n    var bin = atob(__b64);\n    var bytes = new Uint8Array(bin.length);\n    for (var i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);\n    var __src = new TextDecoder('utf-8').decode(bytes);\n    \n    
    (function(GM_addStyle, GM_getValue, GM_setValue, GM_xmlhttpRequest, unsafeWindow){ eval(__src); }).call(window, __gmStyle, __gmGet, __gmSet, __gmXhr, __uw);\n  } catch(e) {\n    __tlFail(e && e.message ? e.message : String(e));\n  }\n})();\n`;
}
const keyFail = new Map;
function recordKeyFail(ip) {
  if (!ip) return;
  const now = Date.now();
  const e = keyFail.get(ip);
  if (!e || now - e.first > 10 * 60 * 1e3) {
    keyFail.set(ip, {
      count: 1,
      first: now
    });
    return false;
  }
  e.count++;
  if (e.count >= 10) {
    keyFail.delete(ip);
    return true;
  }
  return false;
}
function resetKeyFail(ip) {
  if (ip) keyFail.delete(ip);
}
function isPremiumType(t) {
  return [ 'PREMIUM', 'VIP', 'UNLIMITED' ].includes(String(t || '').toUpperCase());
}
function keyAct(key) {
  if (!key) return {
    processCount: 0,
    fireCount: 0,
    hbZeroCount: 0,
    dumpScore: 0,
    firstAttestAt: 0,
  };
  let r = keyActivity.get(key);
  if (!r) {
    r = {
      firstAttestAt: 0,
      processCount: 0,
      fireCount: 0,
      hbZeroCount: 0,
      dumpScore: 0
    };
    keyActivity.set(key, r);
  }
  return r;
}
const permaDevices = new Set();
function knownIpsOfHwid(hwid) {
  const out = new Set();
  try {
    const d = devices.get(hwid);
    if (d && d.ip) out.add(d.ip);
    const a = deviceActivity.get(hwid);
    if (a && a.ip) out.add(a.ip);
  } catch (_) {}
  return [...out].filter(validIpFmt);
}
function banDevicePerma(hwid, reason, deviceName) {
  if (!hwid || !validHwid(hwid)) return false;
  const id = String(hwid);
  permaDevices.add(id);
  const name = deviceName || (devices.get(id) || {}).name || '';
  addBan(null, id, reason || 'ban toàn diện thiết bị (admin)', name, 'admin');
  knownIpsOfHwid(id).forEach(ip => {
    try { addBan(ip, id, reason || 'ban toàn diện theo thiết bị (admin)', name, 'admin'); } catch (_) {}
  });
  kvSaveState();
  adminLog('ban-device-perma', { hwid: id, reason: reason || '', ips: knownIpsOfHwid(id), device: name });
  return true;
}
function enforcePermaDevice(req, res, ip, hwid) {
  if (!hwid || !permaDevices.has(String(hwid))) return false;
  const hid = String(hwid);
  const name = (devices.get(hid) || {}).name || '';
  const newIp = !!(ip && validIpFmt(ip) && !banned.has('ip:' + ip));
  if (newIp) {
    try { addBan(ip, hid, 'thiết bị vĩnh viễn bị khoá (mọi IP)', name, 'admin'); } catch (_) {}
    adminLog('perma-device-block', { ip: ip, hwid: hid, device: name, note: 'ghi nhận IP mới của thiết bị perma' });
  }
  res.status(403).json({
    success: false,
    blocked: true,
    revoked: true,
    permanent: true,
    reason: 'device_perma_banned',
    announce: getAnnouncePayload(),
    message: 'Thiết bị này đã bị khoá vĩnh viễn — mọi mạng/IP đều không sử dụng được script.'
  });
  return true;
}
function hookEnvBlock(req, res) {
  const env = req.body && req.body.env;
  if (!env || typeof env !== 'object') return false;
  if (env.ownHook) {
    try { adminLog('hook-own-ignored', { ip: getClientIp(req), hwid: req.body && req.body.hwid, env: env, note: 'override do script chinh minh, khong chan' }); } catch (_) {}
    return false;
  }
  const suspicious = !!(env.xhrHooked || env.fetchHooked || env.gmLeak || env.devtools);
  if (!suspicious) return false;
  const hwid = req.body && req.body.hwid;
  if (realMobileReq(req, hwid)) {
    adminLog('hook-soft-mobile', { ip: getClientIp(req), hwid: hwid, env: env, note: 'mobile that -> chi log, khong chan' });
    return false;
  }
  const ip = getClientIp(req);
  const already = !!(ip && banned.has('ip:' + ip)) || !!(hwid && banned.has('dev:' + String(hwid)));
  if (!already) {
    addBan(ip, hwid, 'phát hiện hook/gỡ lỗi môi trường (anti-hook)', deviceNameOf(hwid), 'auto');
    adminLog('hook-block', { ip: ip, hwid: hwid, env: env });
  }
  res.status(403).json({
    success: false,
    blocked: true,
    reason: 'hook_env',
    announce: getAnnouncePayload(),
    message: 'Phát hiện công cụ hook/gỡ lỗi trang — môi trường không được phép sử dụng script.'
  });
  return true;
}
function strictClientGate(req, res, kind) {
  try {
    if (siteGateBlock(req, res, kind)) return true;
    const ip = getClientIp(req);
    if (isLoopbackIp(ip)) return false;
    const b = req.body || {};
    const hwid = b.hwid;
    if (hwid && !validHwid(hwid)) {
      adminLog('strict-hwid-bad', { ip: ip, hwid: String(hwid).slice(0, 32), kind: kind });
      res.status(403).json({ success: false, blocked: true, reason: 'bad_hwid', message: 'Thiếu/sai định dạng thiết bị (hwid) — môi trường không hợp lệ.' });
      return true;
    }
    const ua = String(req.headers['user-agent'] || '');
    if (BLOCK_VM_SCRIPT && !reqBypass(req, hwid) && !uaIsMobile(ua) && !realMobileReq(req, hwid)) {
      adminLog('strict-desktop-block', { ip: ip, kind: kind, ua: ua.slice(0, 80) });
      res.status(403).json({ success: false, blocked: true, reason: 'desktop_blocked', announce: getAnnouncePayload(), message: 'Môi trường desktop/máy ảo bị chặn — chỉ Android/iOS thật được sử dụng.' });
      return true;
    }
    if (kind === 'fire') {
      if (!b.session || typeof b.session !== 'object') {
        res.status(400).json({ success: false, message: 'Thiếu dữ liệu phiên bài làm (session).' });
        return true;
      }
      const rq = b.session.raw_questions;
      if (Array.isArray(rq) && rq.length && rq.some(q => !q || typeof q !== 'object')) {
        adminLog('strict-fire-payload', { ip: ip, hwid: hwid });
        res.status(400).json({ success: false, message: 'Dữ liệu câu hỏi không hợp lệ (payload bị sửa/thủ công).' });
        return true;
      }
    }
    if (kind === 'process') {
      if (Array.isArray(b.questions) && b.questions.some(q => !q || typeof q !== 'object')) {
        adminLog('strict-process-payload', { ip: ip, hwid: hwid });
        res.status(400).json({ success: false, message: 'Câu hỏi gửi lên không hợp lệ (payload bị sửa/thủ công).' });
        return true;
      }
    }
  } catch (_) {}
  return false;
}
function siteHostFromValue(v) {
  try {
    const raw = String(v == null ? '' : v).trim();
    if (!raw) return '';
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
      try { return new URL(raw).hostname.toLowerCase(); } catch (_) { return ''; }
    }
    return raw.replace(/^www\./i, '').split('/')[0].split(':')[0].toLowerCase();
  } catch (_) { return ""; }
}
function olmSiteAllowed(req) {
  try {
    const ip = getClientIp(req);
    if (isLoopbackIp(ip)) return true;
    const hwid = req.body && req.body.hwid;
    if (reqBypass(req, hwid)) return true;
    const b = req.body || {};
    const values = [b.siteUrl, b.pageUrl, b.siteHost, b.pageHost, b.olmHost, b.referrerUrl, req.headers && req.headers.origin, req.headers && req.headers.referer];
    let evidence = false;
    let external = false;
    for (const raw of values) {
      const host = siteHostFromValue(raw);
      if (!host) continue;
      evidence = true;
      if (/(^|\.)olm\.vn$/i.test(host)) return true;
      external = true;
    }
    if (!evidence) return true; // GM_xhr/client cũ không gửi Origin/Referer/metadata: không chặn nhầm
    return !external;
  } catch (_) {}
  return false;
}
function siteGateBlock(req, res, label) {
  try {
    if (olmSiteAllowed(req)) return false;
    const ip = getClientIp(req);
    adminLog('site-not-allowed', {
      ip: ip, label: label, path: String(req.path || ""),
      site: String((req.body && (req.body.siteUrl || req.body.siteHost)) || (req.headers && req.headers.referer) || '').slice(0, 180),
      ua: String((req.headers && req.headers['user-agent']) || '').slice(0, 100)
    });
    res.status(403).json({ success: false, blocked: true, reason: 'site_not_allowed', message: 'Chỉ chạy trên website olm.vn — hãy mở OLM rồi kích hoạt script.' });
    return true;
  } catch (_) { return false; }
}
function enforceDumpPermanent(req, res, key, hwid, ip, reason, deviceName) {
  if (realMobileReq(req, hwid)) {
    adminLog('dump-soft-mobile', { key: maskKey(key), hwid: hwid, ip: ip, reason: reason });
    return false;
  }
  addKeyBan(key, reason, ip, hwid, deviceName);
  banDevicePerma(hwid, reason, deviceName);
  res.status(403).json({
    success: false,
    blocked: true,
    revoked: true,
    reason: 'dumper',
    announce: getAnnouncePayload(),
    message: 'Phát hiện hành vi dump/tải file cấu hình — thiết bị và key đã bị khoá vĩnh viễn.'
  });
  return true;
}
function isKeyBanned(key) {
  return key ? BANNED_KEYS.has(String(key).trim().toUpperCase()) : false;
}
function addKeyBan(key, reason, ip, hwid, deviceName) {
  if (!key) return false;
  const k = String(key).trim().toUpperCase();
  if (BANNED_KEYS.has(k)) return false;
  if (SMART_BAN && isRealMobileDevice(ip, hwid, recentUaByIp.get(ip) || '')) {
    adminLog('key-ban-blocked-real', {
      key: maskKey(key),
      reason: reason,
      ip: ip,
      hwid: hwid,
      device: deviceName || '',
      note: 'SMART_BAN: thiet bi di dong that, khong revokle key'
    });
    return false;
  }
  if (!SMART_BAN && SAFE_MODE) {
    adminLog('key-ban-soft', {
      key: maskKey(key),
      reason: reason,
      ip: ip,
      hwid: hwid,
      device: deviceName || '',
      note: 'SAFE_MODE: khong revokle key, chi log'
    });
    return false;
  }
  BANNED_KEYS.add(k);
  kvSaveState();
  addBan(ip, hwid, reason + ' — key bi revokle', deviceName);
  adminLog('key-ban', {
    key: maskKey(key),
    reason: reason,
    ip: ip,
    hwid: hwid,
    device: deviceName || ''
  });
  return true;
}
function dumperJudge(key, hwid, ip, deviceName, event) {
  if (!DUMPER_GUARD || !key) return null;
  const r = keyAct(key);
  const now = Date.now();
  if (event === 'attest') {
    if (!r.firstAttestAt) r.firstAttestAt = now;
    return null;
  }
  if (event === 'process') {
    r.processCount++;
    if (r.dumpScore > 0) r.dumpScore = Math.max(0, r.dumpScore - 2);
    return null;
  }
  if (event === 'fire') {
    r.fireCount++;
    r.dumpScore = 0;
    return null;
  }
  if (event === 'heartbeat-zero') {
    if (r.processCount === 0 && r.fireCount === 0) {
      r.hbZeroCount++;
      r.dumpScore += 1;
      if (r.hbZeroCount >= 5) return 'heartbeat zero-version >=5 lan va KHONG co hoat dong process/fire — chi co dumper';
    }
    return null;
  }
  if (event === 'code') {
    r.codeCount = (r.codeCount || 0) + 1;
    if (r.processCount === 0 && r.fireCount === 0 && r.codeCount >= 2) return 'lay connector/code nhieu ma khong co process/fire thuc — dump script';
    return null;
  }
  if (event === 'ansfile') {
    r.ansCount = (r.ansCount || 0) + 1;
    if (r.ansCount >= 15) return 'tai/giai file dap an bat thuong >=15 lan — dump kho du lieu';
    return null;
  }
  return null;
}
const ADMIN_PATH = process.env.ADMIN_PATH || '/login/admin';
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}
function signSession(payload) {
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac('sha256', SECRET).update('sess:' + body).digest());
  return body + '.' + sig;
}
function verifySession(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = b64url(crypto.createHmac('sha256', SECRET).update('sess:' + body).digest());
  try {
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const p = JSON.parse(b64urlDecode(body).toString());
    if (!p.exp || p.exp < Date.now()) return null;
    return p;
  } catch (_) {
    return null;
  }
}
const SESSION_TTL = 5 * 60 * 1e3;
let ANNOUNCE = { enabled: false, level: 'info', title: '', message: '', updatedAt: 0, by: '' };
function getAnnouncePayload() {
  if (!ANNOUNCE || !ANNOUNCE.enabled || !String(ANNOUNCE.message || '').trim()) return null;
  return {
    level: ANNOUNCE.level || 'info',
    title: ANNOUNCE.title || 'Thông báo',
    message: String(ANNOUNCE.message || ''),
    ts: ANNOUNCE.updatedAt || 0,
    dismissible: ANNOUNCE.level !== 'blocked'
  };
}
const banned = new Map;
const devices = new Map;
let AUTO_BAN = process.env.AUTO_BAN !== 'false';
let MOBILE_ONLY = process.env.MOBILE_ONLY !== 'false';
let BAN_DESKTOP = process.env.BAN_DESKTOP !== 'false';
let BLOCK_VM_SCRIPT = process.env.BLOCK_VM_SCRIPT !== 'false';
let HARD_DC_BAN = process.env.HARD_DC_BAN !== 'false';
let SAFE_MODE = process.env.SAFE_MODE !== 'false';
let SMART_BAN = process.env.SMART_BAN !== 'false';
let STRONG_GUARD = process.env.STRONG_GUARD !== 'false';
const realDevices = new Map;
const realIps = new Set;
const recentUaByIp = new Map;
let DUMPER_GUARD = process.env.DUMPER_GUARD !== 'false';
let SCRIPT_UNLOCK = process.env.SCRIPT_UNLOCK !== 'false';


const BANNED_KEYS = new Set((process.env.BANNED_KEYS || '').split(',').map(s => String(s).trim().toUpperCase()).filter(Boolean));
const keyActivity = new Map;
const deviceActivity = new Map;
function trackDevice(hwid, data) {
  if (!hwid) return;
  const ex = deviceActivity.get(hwid) || {};
  deviceActivity.set(hwid, Object.assign(ex, data, {
    lastSeen: Date.now()
  }));
  persistDevicesSoon();
}
const olmBans = new Map;
const answerBank = new Map;
const _lookupCache = new Map();
const LOOKUP_CACHE_TTL = 600e3; 
const BANK_LIMIT_ITEMS = 2500;
const BANK_LIMIT_ENTRIES = 2000;
const bankTombstones = new Map();
const BANK_TOMB_TTL = 30 * 24 * 3600 * 1e3;
function tombMark(scope, id) { if (id == null || id === '') return; bankTombstones.set(scope + '::' + String(id), Date.now()); }
function tombHas(scope, id) { if (id == null || id === '') return false; const t = bankTombstones.get(scope + '::' + String(id)); return !!t && (Date.now() - t < BANK_TOMB_TTL); }
function applyBankTombstones() {
  try {
    const now = Date.now();
    for (const [k, t] of bankTombstones) if (now - t > BANK_TOMB_TTL) bankTombstones.delete(k);
    if (bankTombstones.has('subject::*')) { answerBank.clear(); return; }
    for (const [key, e] of [...answerBank.entries()]) {
      if (!e) continue;
      if (tombHas('subject', key) || (e.cate && tombHas('subject', 'cate::' + e.cate)) || (e.canon && tombHas('subject', 'canon::' + e.canon))) { answerBank.delete(key); continue; }
      if (Array.isArray(e.exercises)) {
        const before = e.exercises.length;
        e.exercises = e.exercises.filter(ex => ex && !tombHas('exercise', ex.key));
        if (e.exercises.length !== before) migrateBankEntry(e);
        if (!e.exercises.length && !(e.items || []).length) answerBank.delete(key);
      }
    }
  } catch (_) {}
}
function bankCateKey(meta) {
  return String((meta && meta.id_cate) || (meta && meta.subject_name) || 'none');
}
function normBankText(s) {
  return String(s == null ? '' : s).toLowerCase()
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd').replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
}
function numHits(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(Math.floor(n), 1e7);
}
function sanitizeBankHits() {
  try {
    for (const e of answerBank.values()) {
      if (!e) continue;
      e.hits = numHits(e.hits);
      if (Array.isArray(e.exercises)) e.exercises.forEach(ex => { if (ex) ex.hits = numHits(ex.hits); });
    }
  } catch (_) {}
}
const SUBJECT_RULES = [
  { key: 'dia-ly',    label: 'Địa lý',                                     words: ['dia ly', 'dia li', 'địa lý', 'địa lí', 'vi tri dia ly', 'khu vuc dong nam a'] },
  { key: 'ngu-van',   label: 'Ngữ văn',                                     words: ['ngu van', 'ngữ văn', 'loi tien dan', 'tien dan'] },
  { key: 'toan',      label: 'Toán',                                       words: ['toan hoc', 'toan', 'dai so', 'hinh hoc'] },
  { key: 'tieng-anh', label: 'Tiếng Anh',                                  words: ['tieng anh', 'tiếng anh', 'english', 'pronunciation', 'practice pronunciation'] },
  { key: 'gd-kpl',    label: 'Kinh tế Pháp luật (Giáo dục kinh tế và pháp luật)',       words: ['kinh doanh', 'phap luat', 'pháp luật', 'kinh te', 'giao duc kinh te', 'co hoi kinh doanh', 'y tuong kinh doanh', 'nang luc can thiet cua nguoi kinh doanh', 'nang luc nguoi kinh doanh', 'nang luc', 'nguoi kinh doanh', 'y tuong', 'khoi nghiep'] },
  { key: 'lich-su',   label: 'Lịch sử',                                     words: ['lich su', 'lịch sử', 'su thoi dai'] },
  { key: 'sinh-hoc',  label: 'Sinh học',                                   words: ['sinh hoc', 'sinh học', 'sinh vat', 'di truyen'] },
  { key: 'vat-ly',    label: 'Vật lý',                                     words: ['vat ly', 'vat li', 'vật lý', 'vật lí', 'dòng điện', 'nhiet hoc'] },
  { key: 'hoa-hoc',   label: 'Hóa học',                                    words: ['hoa hoc', 'hóa học', 'phan ung hoa hoc'] },
  { key: 'cong-nghe', label: 'Công nghệ',                                  words: ['cong nghe', 'công nghệ', 'ky thuat', 'kỹ thuật', 'cong nghiep', 'công nghiệp', 'che tao', 'chế tạo', 'may moc', 'máy móc', 'dien tu', 'điện tử', 'nong nghiep', 'nông nghiệp'] },
  { key: 'the-duc',   label: 'Thể dục',                                     words: ['the duc', 'thể dục', 'the chat'] },
  { key: 'my-thuat',  label: 'Mỹ thuật',                                    words: ['my thuat', 'mỹ thuật', 'my hoa'] },
  { key: 'ngoai-ngu', label: 'Ngoại ngữ',                                   words: ['ngoai ngu', 'ngoại ngữ', 'tieng nhat', 'tieng han', 'tieng phap', 'tieng trung'] },
  { key: 'tin-hoc',   label: 'Tin học',                                     words: ['tin hoc', 'tin học', 'lap trinh'] },
  { key: 'dia-phuong', label: 'Địa phương',                                 words: ['dia phuong', 'địa phương'] }
];
const CANON_PRIORITY_KEYS = ['cong-nghe','vat-ly','hoa-hoc','sinh-hoc','tin-hoc','ngoai-ngu','toan','tieng-anh','ngu-van','lich-su','dia-ly','gd-kpl','the-duc','my-thuat','dia-phuong'];
function canonSubject(rawName, rawHint) {
  const nameFlat = normBankText(rawName);
  const scanRule = (flat, words) => words.some(w => { const wf = normBankText(w); return wf && (flat === wf || flat.indexOf(wf) !== -1); });
  const _hintEarly = normBankText(rawHint);
  if (
    _hintEarly.indexOf('nang luc can thiet cua nguoi kinh doanh') !== -1 ||
    (_hintEarly.indexOf('co hoi kinh doanh') !== -1 && _hintEarly.indexOf('y tuong') !== -1)
  ) {
    return { key: 'gd-kpl', label: ruleLabelByKey('gd-kpl') };
  }
  if (nameFlat.trim()) {
    for (const r of SUBJECT_RULES) { if (scanRule(nameFlat, r.words)) return { key: r.key, label: r.label }; }
  }
  let hintFlat = normBankText(rawHint);
  const DROP_IN_HINT = ['kinh te'];
  for (const w of DROP_IN_HINT) { const wf = normBankText(w); if (wf) hintFlat = hintFlat.split(wf).join(' '); }
  hintFlat = normBankText(hintFlat);
  if (hintFlat.trim()) {
    for (const key of CANON_PRIORITY_KEYS) {
      const r = SUBJECT_RULES.find(x => x.key === key);
      if (r && scanRule(hintFlat, r.words)) return { key: r.key, label: r.label };
    }
  }
  if (nameFlat.trim()) return { key: 'raw::' + nameFlat.slice(0, 60), label: String(rawName || '').trim() };
  return { key: '', label: '' };
}
function ruleLabelByKey(key) {
  const r = SUBJECT_RULES.find(x => x.key === key);
  return r ? r.label : '';
}
function entryCanon(e) {
  if (e && e.canon) return String(e.canon);
  if (e && e.subject) return canonSubject(e.subject, '').key || '';
  return '';
}
function bankSubjectDisplay(entry) {
  if (entry && entry.canon) { const lab = ruleLabelByKey(entry.canon); if (lab) return lab; }
  if (entry && entry.subject) return String(entry.subject);
  if (entry && entry.cate) return 'Môn ' + String(entry.cate);
  return 'Chưa rõ môn';
}
function rebuildFlatItems(entry) {
  const all = [];
  const _seen = new Set();
  (entry.exercises || []).forEach(ex => { (ex.items || []).forEach(it => {
    if (!it) return;
    const q = String(it.qid || ('idx_' + it.index));
    if (_seen.has(q)) return;
    _seen.add(q);
    all.push(it);
  }); });
  entry.items = all.slice(0, BANK_LIMIT_ITEMS);
  entry.count = entry.items.length;
}
function migrateBankEntry(entry) {
  if (!entry || typeof entry !== 'object') return;
  if (!Array.isArray(entry.exercises)) {
    const oldItems = Array.isArray(entry.items) ? entry.items.slice() : [];
    entry.exercises = [{
      key: 'legacy::' + (entry.cate || entry.key || 'x'),
      title: 'Bài tập cũ (chưa rõ tên)',
      cate: entry.cate || null,
      courseware: entry.courseware || null,
      items: oldItems,
      count: oldItems.length,
      hits: numHits(entry.hits),
      created_at: entry.created_at || Date.now(),
      updated_at: entry.updated_at || Date.now()
    }];
  }
  entry.exercises.forEach(ex => { if (!Array.isArray(ex.items)) ex.items = []; ex.count = ex.items.length; ex.hits = numHits(ex.hits); });
  rebuildFlatItems(entry);
  if (typeof entry.subject !== 'string') entry.subject = '';
}
function mergeBankEntries(dst, src) {
  if (!dst || !src || dst === src) return dst;
  migrateBankEntry(dst);
  migrateBankEntry(src);
  (src.exercises || []).forEach(ex => {
    if (!ex) return;
    let old = (dst.exercises || []).find(x => x && x.key === ex.key);
    if (!old && ex.courseware) old = (dst.exercises || []).find(x => x && x.courseware && String(x.courseware) === String(ex.courseware));
    if (!old) { if ((ex.items || []).length) dst.exercises.push(ex); return; }
    const byQ = new Map((old.items || []).map(it => [String(it.qid || ('idx_' + it.index)), it]));
    (ex.items || []).forEach(it => { if (it) byQ.set(String(it.qid || ('idx_' + it.index)), it); });
    old.items = Array.from(byQ.values());
    old.count = old.items.length;
    old.updated_at = Math.max(old.updated_at || 0, ex.updated_at || 0);
    old.hits = numHits(old.hits) + numHits(ex.hits);
    if ((ex.title || '').length > (old.title || '').length) old.title = ex.title;
    if (ex.courseware && !old.courseware) old.courseware = ex.courseware;
    if (ex.cate && !old.cate) old.cate = ex.cate;
  });
  const byQFlat = new Map((dst.items || []).map(it => [String(it.qid || ('idx_' + it.index)), it]));
  (src.items || []).forEach(it => { if (it && it.qid) byQFlat.set(String(it.qid), it); });
  dst.items = Array.from(byQFlat.values());
  rebuildFlatItems(dst);
  if (src.subject && (!dst.subject || String(src.subject).length > String(dst.subject).length)) dst.subject = src.subject;
  if (src.canon && !dst.canon) dst.canon = src.canon;
  if (dst.canon && ruleLabelByKey(dst.canon)) dst.subject = ruleLabelByKey(dst.canon);
  dst.cate = dst.cate || src.cate || null;
  dst.hits = numHits(dst.hits) + numHits(src.hits);
  dst.updated_at = Math.max(dst.updated_at || 0, src.updated_at || 0);
  if (src.olm_user && !dst.olm_user) dst.olm_user = src.olm_user;
  (src.sources || []).forEach(s => { if (dst.sources.indexOf(s) === -1) dst.sources.push(s); });
  return dst;
}
function dedupeExerciseList(exList) {
  const out = [];
  const byKey = new Map();
  (exList || []).forEach(ex => {
    if (!ex) return;
    const cw = ex.courseware ? String(ex.courseware) : '';
    const normTitle = normBankText(ex.title);
    const dkey = cw ? ('cw::' + cw) : (ex.key ? ('ex::' + ex.key) : ('t::' + normTitle));
    const old = byKey.get(dkey);
    if (!old) { byKey.set(dkey, ex); out.push(ex); return; }
    const byQ = new Map((old.items || []).map(it => [String(it.qid || ('idx_' + it.index)), it]));
    (ex.items || []).forEach(it => { if (it) byQ.set(String(it.qid || ('idx_' + it.index)), it); });
    old.items = Array.from(byQ.values());
    old.count = old.items.length;
    old.hits = numHits(old.hits) + numHits(ex.hits);
    old.updated_at = Math.max(old.updated_at || 0, ex.updated_at || 0);
    if ((ex.title || '').length > (old.title || '').length) old.title = ex.title;
    if (ex.courseware && !old.courseware) old.courseware = ex.courseware;
    if (ex.cate && !old.cate) old.cate = ex.cate;
  });
  return out;
}
function _coalesceMap(mp) {
  try {
    const groups = new Map();
    for (const [key, e] of mp) {
      if (!e) continue;
      migrateBankEntry(e);
      const ck = entryCanon(e);
      const sn = ck || normBankText(e.subject);
      if (!sn) continue;
      if (!groups.has(sn)) groups.set(sn, []);
      groups.get(sn).push(key);
    }
    for (const [, keys] of groups) {
      if (keys.length < 2) continue;
      keys.sort((a, b) => {
        const sa = mp.get(a), sb = mp.get(b);
        const score = e => (e && e.cate ? 2 : 0) + ((e && e.exercises) || []).length;
        return score(sb) - score(sa);
      });
      const dst = mp.get(keys[0]);
      keys.slice(1).forEach(k => {
        mergeBankEntries(dst, mp.get(k));
        mp.delete(k);
      });
      rebuildFlatItems(dst);
    }
  } catch (_) {}
}
function coalesceBankSubjects() { _coalesceMap(answerBank); }
function reclassifyBank() {
  try {
    const CN_RE = /(cong nghe|cong nghiep|ky thuat|che tao|may moc|dien tu|nong nghiep)/;
    for (const e of answerBank.values()) {
      if (!e) continue;
      if (e.canon === 'gd-kpl') continue;
      const titles = (e.exercises || []).map(ex => ex.title || '').join(' ') + ' ' + (e.subject || '');
      const flatTitles = normBankText(titles);
      if (!CN_RE.test(flatTitles)) continue;
      if (flatTitles.indexOf('co hoi kinh doanh') !== -1 || flatTitles.indexOf('nang luc can thiet cua nguoi kinh doanh') !== -1) continue;
      const c = canonSubject('', titles);
      if (c.key === 'cong-nghe') {
        e.canon = 'cong-nghe';
        e.subject = ruleLabelByKey('cong-nghe') || 'Công nghệ';
      }
    }
  } catch (_) {}
}
function exerciseKeyOf(meta, title) {
  const subj = normBankText((meta && meta.subject_name) || (meta && meta.id_cate) || 'mon') || 'mon';
  const t = normBankText(title) || 'bai-tap-chua-ro-ten';
  return subj.slice(0, 40) + '::' + t.slice(0, 140);
}
function bankUpsert(meta, processed, sourceKey, olmUser) {
  try {
    meta = meta || {};
    let key = bankCateKey(meta);
    let createdNew = false;
    const subjectName = safeStr(meta.subject_name, 120);
    const exerciseTitle = safeStr(meta.exercise_title, 300);
    const hintText = exerciseTitle + ' ' + (processed || []).slice(0, 15).map(p => p.stem || p.title || '').join(' ');
    const _can = canonSubject(subjectName, hintText);
    if ((!key || key === 'none') && _can.key) key = 'canon::' + _can.key;
    const subjNorm = normBankText(_can.label || subjectName);
    let entry = answerBank.get(key) || null;
    if (!entry && _can.key) entry = [...answerBank.values()].find(e => e && entryCanon(e) === _can.key) || null;
    if (!entry && subjNorm) entry = [...answerBank.values()].find(e => e && normBankText(e.subject) === subjNorm) || null;
    if (!entry) {
      if (tombHas('subject', key) || (meta.id_cate && tombHas('subject', 'cate::' + meta.id_cate)) || (_can.key && tombHas('subject', 'canon::' + _can.key))) return;
      if (answerBank.size >= BANK_LIMIT_ENTRIES) {
        let lruKey = null, lruAt = Infinity;
        for (const [k, v] of answerBank) { const empty = (!v || !(v.items || []).length && !(v.exercises || []).length); if (!empty) continue; const u = (v && v.updated_at) || 0; if (u < lruAt) { lruAt = u; lruKey = k; } }
        if (lruKey) answerBank.delete(lruKey);
      }
      entry = { key: key, cate: meta.id_cate || null, courseware: meta.id_courseware || null, canon: _can.key || '', subject: _can.label || subjectName, exercises: [], items: [], count: 0, hits: 0, sources: [], created_at: Date.now(), updated_at: Date.now() };
      answerBank.set(key, entry);
      createdNew = true;
    }
    migrateBankEntry(entry);
    if (_can.key) entry.canon = entry.canon || _can.key;
    const _dispLabel = (_can.key && ruleLabelByKey(_can.key)) || _can.label || subjectName;
    if (_dispLabel && (!entry.subject || entry.subject.length < _dispLabel.length)) entry.subject = _dispLabel;
    const valid = (processed || []).filter(p => Array.isArray(p.answers) && p.answers.some(a => a && a !== 'Lỗi giải mã' && a !== 'Không tự động trích xuất được.' && a !== 'Dữ liệu câu hỏi quá lớn — bỏ qua'));
    if (!valid.length) {
      if (createdNew) { answerBank.delete(key); }
      return;
    }
    const exKey = exerciseKeyOf(meta, exerciseTitle);
    let ex = (entry.exercises || []).find(x => x && x.key === exKey);
    if (!ex && meta.id_courseware) ex = (entry.exercises || []).find(x => x && x.courseware && String(x.courseware) === String(meta.id_courseware)) || null;
    if (!ex) {
      if (tombHas('exercise', exKey)) return;
      ex = { key: exKey, title: exerciseTitle || 'Bài tập chưa rõ tên', cate: meta.id_cate || null, courseware: meta.id_courseware || null, items: [], count: 0, hits: 0, created_at: Date.now(), updated_at: Date.now() };
      entry.exercises.push(ex);
    } else if (ex.key !== exKey) {
      ex.key = exKey;
    }
    if (exerciseTitle) ex.title = exerciseTitle;
    if (meta.id_courseware) ex.courseware = meta.id_courseware;
    if (meta.id_cate) ex.cate = meta.id_cate;
    const byQid = new Map((ex.items || []).map(it => [String(it.qid || ('idx_' + it.index)), it]));
    valid.forEach(p => {
      const qid = String(p.id || ('idx_' + p.index));
      const clean = (p.answers || []).map(a => safeStr(a, 300)).filter(x => x && x !== 'Lỗi giải mã' && x !== 'Không tự động trích xuất được.').slice(0, 8);
      if (!clean.length) return;
      const stem = safeStr(p.stem || '', 600);
      const title = safeStr(p.title, 300) || stem || ('Câu ' + p.index);
      byQid.set(qid, { qid: qid, index: p.index, title: title, stem: stem, answers: clean });
    });
    ex.items = Array.from(byQid.values()).slice(0, BANK_LIMIT_ITEMS);
    ex.count = ex.items.length;
    ex.updated_at = Date.now();
    rebuildFlatItems(entry);
    if (createdNew && entry.items.length === 0 && (entry.exercises || []).length === 0) { answerBank.delete(key); return; }
    if (olmUser) entry.olm_user = String(olmUser).slice(0, 80);
    if (meta.id_cate) entry.cate = meta.id_cate;
    if (meta.id_courseware) entry.courseware = meta.id_courseware;
    coalesceBankSubjects();
    reclassifyBank();
    coalesceBankSubjects();
    _lookupCache.clear();
    entry.updated_at = Date.now();
    if (sourceKey && entry.sources.indexOf(maskKey(sourceKey)) === -1) entry.sources.push(maskKey(sourceKey));
  } catch (_) {}
}
const SEED_GDKPL_EXERCISE = {
  key: 'gd-kpl::y-tuong-co-hoi-kinh-doanh-va-nang-luc-can-thiet-cua-nguoi-kinh-doanh',
  title: 'Bài 6: Ý tưởng, cơ hội kinh doanh và các năng lực cần thiết của người kinh doanh',
  cate: '3846568215',
  courseware: '119409073446'
};
const SEED_GDKPL_ITEMS = [
  { index: 1, qid: 'seed-gdkpl-1', title: 'Khái niệm ý tưởng kinh doanh', stem: 'Khái niệm trong lĩnh vực kinh doanh chỉ loại ý tưởng có tính sáng tạo, khả thi mang đến lợi nhuận trong hoạt động kinh doanh là ý tưởng kinh doanh, cơ hội kinh doanh, lợi nhuận kinh doanh, cổ tức kinh doanh.', answers: ['ý tưởng kinh doanh'] },
  { index: 2, qid: 'seed-gdkpl-2', title: 'Yếu tố lợi thế nội tại', stem: 'Ý tưởng kinh doanh xuất phát từ đam mê, hiểu biết, khả năng huy động các nguồn lực sẵn có (thời gian, tiền bạc, kinh nghiệm, mối quan hệ) của chủ thể kinh doanh được gọi là lợi thế nội tại.', answers: ['lợi thế nội tại'] },
  { index: 3, qid: 'seed-gdkpl-3', title: 'Cơ hội bên ngoài', stem: 'Ý tưởng kinh doanh bắt nguồn từ một nhu cầu mới chưa được đáp ứng hoặc lợi thế cạnh tranh, thuận lợi về vị trí triển khai hay thuận lợi từ một chính sách vĩ mô được gọi là cơ hội bên ngoài.', answers: ['cơ hội bên ngoài'] },
  { index: 4, qid: 'seed-gdkpl-4', title: 'Anh A đam mê giày da', stem: 'Anh A đam mê giày da, hiểu biết các hãng giày lớn, quyết định mở cửa hàng giày da ở quê hương. Ý tưởng kinh doanh của anh A xuất phát từ lợi thế nội tại.', answers: ['lợi thế nội tại'] },
  { index: 5, qid: 'seed-gdkpl-5', title: 'Chị D mở cửa hàng rau sạch', stem: 'Chị D nhận thấy nhiều khách hàng có nhu cầu mua đồ ăn sạch, rau an toàn, chị quyết định mở cửa hàng rau sạch, thực phẩm sạch. Ý tưởng kinh doanh của chị D xuất phát từ cơ hội bên ngoài.', answers: ['cơ hội bên ngoài'] }
];
function seedGdKplBank() {
  try {
    if (tombHas('subject', 'canon::gd-kpl')) return;
    let entry = answerBank.get('canon::gd-kpl')
      || [...answerBank.values()].find(e => e && entryCanon(e) === 'gd-kpl') || null;
    if (!entry) {
      entry = { key: 'canon::gd-kpl', cate: null, courseware: null, canon: 'gd-kpl', subject: ruleLabelByKey('gd-kpl'), exercises: [], items: [], count: 0, hits: 0, sources: ['seed-v31'], created_at: Date.now(), updated_at: Date.now() };
      answerBank.set('canon::gd-kpl', entry);
    }
    migrateBankEntry(entry);
    entry.canon = 'gd-kpl';
    entry.subject = ruleLabelByKey('gd-kpl');
    const s = SEED_GDKPL_EXERCISE;
    if (tombHas('exercise', s.key)) return;
    let ex = entry.exercises.find(x => x && x.key === s.key)
      || entry.exercises.find(x => x && normBankText(x.title).indexOf('co hoi kinh doanh') !== -1) || null;
    if (!ex) {
      ex = { key: s.key, title: s.title, cate: s.cate, courseware: s.courseware, items: [], count: 0, hits: 0, created_at: Date.now(), updated_at: Date.now() };
      entry.exercises.push(ex);
    }
    if (s.title) ex.title = s.title;
    if (s.cate && !ex.cate) ex.cate = s.cate;
    if (s.courseware && !ex.courseware) ex.courseware = s.courseware;
    const byQid = new Map((ex.items || []).map(it => [String(it.qid), it]));
    SEED_GDKPL_ITEMS.forEach(p => {
      if (!byQid.has(p.qid)) byQid.set(p.qid, { qid: p.qid, index: p.index, title: p.title, stem: p.stem, answers: p.answers.slice(0, 8) });
    });
    ex.items = Array.from(byQid.values());
    ex.count = ex.items.length;
    ex.updated_at = Date.now();
    rebuildFlatItems(entry);
    coalesceBankSubjects();
  } catch (_) {}
}
const HAMLET_SEED_META = { subject_name: 'Ngữ văn', exercise_title: 'Văn bản "Sống, hay không sống – đó là vấn đề" (Hăm-lét – W. Sếch-xpia)', subject_id: 21 };
const HAMLET_SEED_ITEMS = [
  {
    "index": 1,
    "id": "hamlet-1",
    "title": "tác giả",
    "stem": "tác giả. Tác giả của văn bản \"Sống, hay không sống − đó là vấn đề\" là Uy-li-am Sếch-xpia.",
    "answers": [
      "Uy-li-am Sếch-xpia."
    ]
  },
  {
    "index": 2,
    "id": "hamlet-2",
    "title": "thông tin tác giả",
    "stem": "thông tin tác giả. Những nhận định đúng về tác giả Uy-li-am Sếch-xpia:− Ông là nhà soạn kịch, nhà thơ nổi tiếng nhất của nước Anh. − Tác phẩm bi kịch của ông chứa đựng tinh thần nhân văn sâu sắc.",
    "answers": [
      "Ông là nhà soạn kịch, nhà thơ nổi tiếng nhất của nước Anh.",
      "Tác phẩm bi kịch của ông chứa đựng tinh thần nhân văn sâu sắc."
    ]
  },
  {
    "index": 3,
    "id": "hamlet-3",
    "title": "tác phẩm",
    "stem": "tác phẩm. \"Ơ-đíp làm vua\" là tác phẩm của Xô-phốc-lơ.",
    "answers": [
      "\"Ơ-đíp làm vua\"."
    ]
  },
  {
    "index": 4,
    "id": "hamlet-4",
    "title": "dựa trên cốt truyện",
    "stem": "dựa trên cốt truyện. Vở kịch \"Hăm-lét\" được sáng tác dựa trên cốt truyện hoàng tử Hăm-lét xứ Đan Mạch giả điên để trả thù cho cha.",
    "answers": [
      "giả điên để trả thù cho cha."
    ]
  },
  {
    "index": 5,
    "id": "hamlet-5",
    "title": "xuất xứ",
    "stem": "xuất xứ. Văn bản \"Sống, hay không sống – đó là vấn đề\" được trích từ vở kịch \"Hăm-lét\".",
    "answers": [
      "\"Hăm-lét\"."
    ]
  },
  {
    "index": 6,
    "id": "hamlet-6",
    "title": "thể loại",
    "stem": "thể loại. Vở kịch \"Hăm-lét\" thuộc thể loại bi kịch.",
    "answers": [
      "Bi kịch."
    ]
  },
  {
    "index": 7,
    "id": "hamlet-7",
    "title": "vị trí",
    "stem": "vị trí. Đoạn trích \"Sống, hay không sống − đó là vấn đề\" thuộc cảnh 1, hồi III của vở kịch \"Hăm-lét\".",
    "answers": [
      "Cảnh 1, hồi III."
    ]
  },
  {
    "index": 8,
    "id": "hamlet-8",
    "title": "sự việc",
    "stem": "sự việc. Trình tự các sự việc trong đoạn trích \"Sống, hay không sống – đó là vấn đề\":– Rô-den-cran và Ghin-đơn-xtơn báo cáo với vua và hoàng hậu về việc thăm dò Hăm-lét. – Vua và Pô-lô-ni-út sắp đặt cuộc gặp gỡ giữa Hăm-lét và Ô-phê-li-a để theo dõi chàng. – Ô-phê-li-a trả lại kỉ vật cho Hăm-lét. – Hăm-lét phủ nhận kỉ vật cũng như tình yêu với Ô-phê-li-a và mỉa mai nàng.",
    "answers": [
      "Rô-den-cran và Ghin-đơn-xtơn báo cáo với vua và hoàng hậu về việc thăm dò Hăm-lét.",
      "Vua và Pô-lô-ni-út sắp đặt cuộc gặp gỡ giữa Hăm-lét và Ô-phê-li-a để theo dõi chàng.",
      "Ô-phê-li-a trả lại kỉ vật cho Hăm-lét.",
      "Hăm-lét phủ nhận kỉ vật cũng như tình yêu với Ô-phê-li-a và mỉa mai nàng."
    ]
  },
  {
    "index": 9,
    "id": "hamlet-9",
    "title": "xung đột kịch",
    "stem": "xung đột kịch. Trong đoạn trích, tồn tại 2 xung đột:− Hăm-lét phải đối mặt với một thực tại mục ruỗng: Hăm-lét cô độc giữa một triều đình đầy dối trá và tội ác, một xã hội mà chính nghĩa bị chôn vùi. Chàng buộc phải giả điên để che giấu ý đồ báo thù. Xung đột này cho thấy bi kịch của con người chính trực khi phải sống giữa bóng tối tội lỗi.− Xung đột nội tâm của Hăm-lét về \"sống hay không sống\": Đây là cuộc đấu tranh gay gắt trong tâm hồn Hăm-lét giữa ý muốn từ bỏ cuộc sống đầy đau khổ bằng cái chết và khát vọng tiếp tục sống để hoàn thành trách nhiệm báo thù. Chàng sợ hãi trước cái chết – điều chưa ai biết rõ – nhưng cũng chán ghét cuộc đời giả trá. Sự giằng co ấy thể hiện bi kịch của một con người thông minh, nhạy cảm, luôn khát khao lẽ sống cao đẹp.",
    "answers": [
      "Nội tâm của nhân vật Hăm-lét về vấn đề sống hay không sống.",
      "Hăm-lét với hoàn cảnh bên ngoài − một thực tại đầy tội ác, giả dối."
    ]
  },
  {
    "index": 10,
    "id": "hamlet-10",
    "title": "nội dung lời độc thoại",
    "stem": "nội dung lời độc thoại. Nội dung chính của từng phần trong lời độc thoại của Hăm-lét:− Phần 1 (Từ đầu đến \"đằng nào cao quý hơn?\"): Đặt ra vấn đề bằng một câu hỏi tu từ.− Phần 2 (Tiếp theo đến \"ta chưa hề biết tới?\"): Định nghĩa khái niệm cái chết và những suy ngẫm về cuộc đời.− Phần 3 (Còn lại): Nội tâm giằng xé, đấu tranh kịch liệt của Hăm-lét trong hoàn cảnh éo le của chính mình.",
    "answers": [
      "Phần 1 (Từ đầu đến \"đằng nào cao quý hơn?\") ➔ Đặt ra vấn đề bằng một câu hỏi tu từ",
      "Phần 2 (Tiếp theo đến \"ta chưa hề biết tới?\") ➔ Định nghĩa khái niệm cái chết và những suy ngẫm về cuộc đời",
      "Phần 3 (Còn lại) ➔ Nội tâm giằng xé, đấu tranh kịch liệt của Hăm-lét trong hoàn cảnh éo le của chính mình"
    ]
  },
  {
    "index": 11,
    "id": "hamlet-11",
    "title": "nhân vật Pô-lô-ni-út",
    "stem": "nhân vật Pô-lô-ni-út. Pô-lô-ni-út dặn Ô-phê-li-a cầm sách đọc để tạo vẻ tình cờ, tự nhiên khi gặp Hăm-lét. Hành động này cho thấy âm mưu dàn dựng và sự giả dối của ông trong việc lợi dụng con gái để thăm dò Hăm-lét.",
    "answers": [
      "Cho thấy sự giả tạo, sự sắp đặt đầy toan tính của ông ta để thăm dò Hăm-lét."
    ]
  },
  {
    "index": 12,
    "id": "hamlet-12",
    "title": "mục đích của vua",
    "stem": "mục đích của vua. Vua và hoàng hậu lợi dụng mối quan hệ của Rô-den-cran với Ghin-đơn-xtơn với Hăm-lét để mời hai người này đến thăm dò Hăm-lét. Họ muốn xác định xem Hăm-lét có điên loạn thật hay không và nguyên nhân khiến chàng điên loạn.",
    "answers": [
      "Muốn kiểm chứng bệnh tâm thần của Hăm-lét và tìm ra nguyên nhân."
    ]
  },
  {
    "index": 13,
    "id": "hamlet-13",
    "title": "nhân vật Ô-phê-li-a",
    "stem": "nhân vật Ô-phê-li-a. Ô-phê-li-a là cô gái hiền lành, vâng lời cha cha và nhà vua, luôn giữ chuẩn mực của một tiểu thư khuê các. Tuy nhiên, nàng cũng chính là cô gái thiếu chủ động, dễ bị chi phối và trở thành công cụ trong âm mưu của người khác.",
    "answers": [
      "Dịu dàng, ngoan ngoãn nhưng bị động."
    ]
  },
  {
    "index": 14,
    "id": "hamlet-14",
    "title": "phủ nhận kỉ vật",
    "stem": "phủ nhận kỉ vật. Chi tiết Hăm-lét phủ nhận kỉ vật giữa chàng và Ô-phê-li-a có những mục đích:− Thử lòng Ô-phê-li-a và đánh lạc hướng những kẻ đang theo dõi. − Khẳng định rằng tình yêu không còn phù hợp với hoàn cảnh của chàng: Sau cái chết của cha, Hăm-lét đang mang trong mình nỗi đau và sứ mệnh trả thù nên chàng cảm thấy tình yêu là thứ xa xỉ, thậm chí là trở ngại.",
    "answers": [
      "Thử lòng Ô-phê-li-a và đánh lạc hướng những kẻ đang theo dõi.",
      "Khẳng định rằng tình yêu không còn phù hợp với hoàn cảnh của chàng."
    ]
  },
  {
    "index": 15,
    "id": "hamlet-15",
    "title": "hoàn cảnh của Hăm-lét",
    "stem": "hoàn cảnh của Hăm-lét. Rô-den-cran và Ghin-đơn-xtơn là bạn của Hăm-lét nhưng nay lại trở thành công cụ để vua và hoàng hậu thăm dò chàng. Chi tiết này cho thấy Hăm-lét đang ở trong hoàn cảnh bị bao vây bởi sự nghi ngờ và giám sát ngay cả từ những người chàng coi là bạn.",
    "answers": [
      "Đang bị theo dõi, nghi ngờ và chịu sự kiểm soát từ những người thân cận nhất."
    ]
  },
  {
    "index": 16,
    "id": "hamlet-16",
    "title": "đánh giá về Hăm-lét",
    "stem": "đánh giá về Hăm-lét. Rô-den-cran và Ghin-đơn-xtơn nhìn nhận Hăm-lét như người có dấu hiệu điên loạn nhưng vẫn giữ phong thái quý tộc, lịch thiệp.",
    "answers": [
      "Rối loạn tâm thần, điên dữ dội nhưng vẫn rất lịch thiệp."
    ]
  }
];
function seedHamletBank() {
  try {
    if (!Array.isArray(HAMLET_SEED_ITEMS) || !HAMLET_SEED_ITEMS.length) return;
    bankUpsert(HAMLET_SEED_META, HAMLET_SEED_ITEMS, 'seed-hamlet', '');
    scheduleBankSave();
  } catch (_) {}
}
const lockedScripts = new Map;
const uiThemeStore = new Map();
const UI_THEME_LIST = [ 'default', 'gray', 'pink' ];
try {
  (process.env.BANNED_LIST || '').split(',').map(s => s.trim()).filter(Boolean).forEach(k => {
    const key = k.includes(':') ? k : 'ip:' + k;
    banned.set(key, {
      reason: 'seed-env',
      device: '',
      t: Date.now(),
      by: 'env'
    });
  });
} catch (_) {}
const KV_URL = process.env.KV_REST_API_URL;
const KV_TOKEN = process.env.KV_REST_API_TOKEN;
const KV_ENABLED = !!(KV_URL && KV_TOKEN);
const KV_KEY = 'godmode_v4_state';
const KV_LOG_KEY = 'godmode_v4_logs';
function kvRequest(path) {
  return new Promise(resolve => {
    if (!KV_ENABLED) return resolve(null);
    const url = KV_URL.replace(/\/$/, '') + path;
    const u = new URL(url);
    const req = https.get({
      hostname: u.hostname,
      port: u.port || 443,
      path: u.pathname + u.search,
      headers: {
        Authorization: 'Bearer ' + KV_TOKEN
      },
      timeout: 3e3
    }, r => {
      let raw = '';
      r.on('data', c => raw += c);
      r.on('end', () => {
        try {
          resolve(JSON.parse(raw));
        } catch (_) {
          resolve(null);
        }
      });
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => {
      req.destroy();
      resolve(null);
    });
  });
}
async function kvLoadState() {
  if (!KV_ENABLED) return;
  try {
    const r = await kvRequest('/get/' + KV_KEY);
    if (r && r.result) {
      const st = JSON.parse(Buffer.from(r.result, 'base64').toString());
      if (st && st.bans) for (const [k, v] of Object.entries(st.bans)) banned.set(k, v);
      if (st && st.devices) for (const [k, v] of Object.entries(st.devices)) devices.set(k, v);
      if (st && typeof st.autoBan === 'boolean') AUTO_BAN = st.autoBan;
      if (st && typeof st.mobileOnly === 'boolean') MOBILE_ONLY = st.mobileOnly;
      if (st && typeof st.banDesktop === 'boolean') BAN_DESKTOP = st.banDesktop;
      if (st && st.adminHash) ADMIN_HASH = st.adminHash;
      if (st && st.adminUser) ADMIN_USER = st.adminUser;
      if (st && st.secret) {
        SECRET = st.secret;
        API_PREFIX = computeApiPrefix(SECRET);
      }
      if (st && st.lockedScripts) for (const [k, v] of Object.entries(st.lockedScripts)) lockedScripts.set(k, v);
      if (st && typeof st.blockVmScript === 'boolean') BLOCK_VM_SCRIPT = st.blockVmScript;
      if (st && typeof st.hardDcBan === 'boolean') HARD_DC_BAN = st.hardDcBan;
      if (st && typeof st.safeMode === 'boolean') SAFE_MODE = st.safeMode;
      if (st && typeof st.smartBan === 'boolean') SMART_BAN = st.smartBan;
      if (st && st.aiMonitor) {
        const _a = st.aiMonitor;
        if (typeof _a.enabled === 'boolean') AI_MONITOR.enabled = _a.enabled;
        if (typeof _a.autoBan === 'boolean') AI_MONITOR.autoBan = _a.autoBan;
        if (typeof _a.geminiKey === 'string' && _a.geminiKey.trim()) AI_MONITOR.geminiKey = _a.geminiKey.trim();
        if (typeof _a.model === 'string' && _a.model.trim()) AI_MONITOR.model = _a.model.trim();
      }
      if (st && st.realDevices) for (const [_k, _v] of Object.entries(st.realDevices)) realDevices.set(_k, _v);
      if (st && Array.isArray(st.realIps)) st.realIps.forEach(x => realIps.add(x));
      if (st && typeof st.dumperGuard === 'boolean') DUMPER_GUARD = st.dumperGuard;
  if (st && typeof st.scriptUnlock === 'boolean') SCRIPT_UNLOCK = st.scriptUnlock;
      if (st && st.v43SecurityOn !== true) {
        AUTO_BAN = true; MOBILE_ONLY = true; BAN_DESKTOP = true;
        BLOCK_VM_SCRIPT = true; HARD_DC_BAN = true;
        SAFE_MODE = true; SMART_BAN = true; DUMPER_GUARD = true;
        st.v43SecurityOn = true;
      }
      if (st && Array.isArray(st.bannedKeys)) st.bannedKeys.forEach(k => BANNED_KEYS.add(String(k).toUpperCase()));
      if (st && Array.isArray(st.permaDevices)) st.permaDevices.forEach(k => permaDevices.add(String(k)));
      if (st && st.announce && typeof st.announce === 'object') ANNOUNCE = Object.assign({ enabled:false, level:'info', title:'', message:'', updatedAt:0, by:'' }, st.announce);
      if (st && st.olmBans) for (const [k, v] of Object.entries(st.olmBans)) olmBans.set(String(k).toLowerCase(), v);
      if (st && st.bankTombstones) for (const [k, t] of Object.entries(st.bankTombstones)) bankTombstones.set(k, Number(t) || Date.now());
      if (st && st.answers) {
        for (const [k, v] of Object.entries(st.answers)) {
          if (!v || typeof v !== 'object') continue;
          migrateBankEntry(v);
          v.hits = numHits(v.hits);
          if (Array.isArray(v.exercises)) v.exercises.forEach(ex => { if (ex) ex.hits = numHits(ex.hits); });
          const normKey = String(v.cate || String(k).split('::')[0] || 'none');
          const existing = answerBank.get(normKey);
          if (!existing) { v.key = normKey; answerBank.set(normKey, v); continue; }
          migrateBankEntry(existing);
          (v.exercises || []).forEach(ex => {
            const old = existing.exercises.find(x => x.key === ex.key);
            if (!old) { existing.exercises.push(ex); return; }
            const byQ = new Map((old.items || []).map(it => [String(it.qid || ('idx_' + it.index)), it]));
            (ex.items || []).forEach(it => { if (it) byQ.set(String(it.qid || ('idx_' + it.index)), it); });
            old.items = Array.from(byQ.values());
            old.count = old.items.length;
            old.updated_at = Math.max(old.updated_at || 0, ex.updated_at || 0);
            old.hits = numHits(old.hits) + numHits(ex.hits);
          });
          const byQFlat = new Map((existing.items || []).map(it => [String(it.qid || ('idx_' + it.index)), it]));
          (v.items || []).forEach(it => { if (it && it.qid) byQFlat.set(String(it.qid), it); });
          existing.items = Array.from(byQFlat.values());
          existing.count = existing.items.length;
          if (v.subject && (!existing.subject || existing.subject.length < v.subject.length)) existing.subject = v.subject;
          existing.updated_at = Math.max(existing.updated_at || 0, v.updated_at || 0);
          rebuildFlatItems(existing);
        }
        for (const e of answerBank.values()) { if (!e.canon) { const c = canonSubject(e.subject, ''); e.canon = c.key || ''; } }
        applyBankTombstones();
        coalesceBankSubjects();
        reclassifyBank();
        coalesceBankSubjects();
        seedGdKplBank(); seedHamletBank(); loadHamletTextSeed();
        scheduleBankSave();
      }
    }
  } catch (_) {}
}
let _bankSaveTimer = null;
function scheduleBankSave() {
  if (_bankSaveTimer) clearTimeout(_bankSaveTimer);
  _bankSaveTimer = setTimeout(() => {
    _bankSaveTimer = null;
    if (KV_ENABLED) { kvSaveState().catch(() => {}); kvSaveUserScript().catch(() => {}); }
    else { bankFileSave(); saveSettingsFile(); saveDevicesFile(); }
  }, 3500);
}
async function kvSaveState() {
  if (!KV_ENABLED) { bankFileSave(); saveSettingsFile(); saveDevicesFile(); return; }
  try {
    let remote = null;
    try { const r = await kvRequest('/get/' + KV_KEY); if (r && r.result) remote = JSON.parse(Buffer.from(r.result, 'base64').toString()); } catch (_) {}
    const merged = new Map();
    const ingest = (obj) => {
      for (const [k, v] of Object.entries(obj || {})) {
        if (!v || typeof v !== 'object') continue;
        migrateBankEntry(v); v.key = k;
    v.hits = numHits(v.hits);
    if (Array.isArray(v.exercises)) v.exercises.forEach(ex => { if (ex) ex.hits = numHits(ex.hits); });
        const old = merged.get(k);
        if (!old) merged.set(k, v); else mergeBankEntries(old, v);
      }
    };
    if (remote && remote.answers) ingest(remote.answers);
    ingest(Object.fromEntries(answerBank));
    for (const [k, t] of bankTombstones) if (Date.now() - t > BANK_TOMB_TTL) bankTombstones.delete(k);
    if (bankTombstones.has('subject::*')) merged.clear();
    for (const [key, e] of [...merged.entries()]) {
      if (!e) continue;
      if (bankTombstones.has('subject::*')) break;
      if (tombHas('subject', key) || (e.cate && tombHas('subject', 'cate::' + e.cate)) || (e.canon && tombHas('subject', 'canon::' + e.canon))) { merged.delete(key); continue; }
      if (Array.isArray(e.exercises)) {
        e.exercises = e.exercises.filter(ex => ex && !tombHas('exercise', ex.key));
        migrateBankEntry(e);
        if (!e.exercises.length && !(e.items || []).length) merged.delete(key);
      }
    }
    _coalesceMap(merged);
    const st = {
      bans: Object.fromEntries(banned),
      devices: Object.fromEntries(devices),
      lockedScripts: Object.fromEntries(lockedScripts),
      autoBan: AUTO_BAN,
      mobileOnly: MOBILE_ONLY,
      banDesktop: BAN_DESKTOP,
      blockVmScript: BLOCK_VM_SCRIPT,
      hardDcBan: HARD_DC_BAN,
      dumperGuard: DUMPER_GUARD,
    scriptUnlock: SCRIPT_UNLOCK,
      v43SecurityOn: true,
      safeMode: SAFE_MODE,
      smartBan: SMART_BAN,
      aiMonitor: aiSettingsSnapshot(),
      realDevices: Object.fromEntries(realDevices),
      realIps: Array.from(realIps),
      bannedKeys: Array.from(BANNED_KEYS),
      permaDevices: Array.from(permaDevices),
      announce: ANNOUNCE,
      olmBans: Object.fromEntries(olmBans),
      answers: Object.fromEntries(merged),
      bankTombstones: Object.fromEntries(bankTombstones),
      adminHash: ADMIN_HASH,
      adminUser: ADMIN_USER,
      secret: SECRET,
      t: Date.now()
    };
    const val = Buffer.from(JSON.stringify(st)).toString('base64');
    await kvRequest('/set/' + KV_KEY + '/' + encodeURIComponent(val));
    try { saveSettingsFile(); saveDevicesFile(); } catch (_) {}
    kvSaveLogs().catch(() => {});
  } catch (_) {}
}
const BANK_FILE = process.env.BANK_FILE || path.join(__dirname, 'godmode_bank.json');
const DEVICE_FILE = process.env.DEVICE_FILE || path.join(path.dirname(BANK_FILE), 'godmode_devices.json');
let BANK_FILE_OK = false;
function ingestBankObject(obj, target) {
  for (const [k, v] of Object.entries(obj || {})) {
    if (!v || typeof v !== 'object') continue;
    migrateBankEntry(v); v.key = k;
    v.hits = numHits(v.hits);
    if (Array.isArray(v.exercises)) v.exercises.forEach(ex => { if (ex) ex.hits = numHits(ex.hits); });
    const old = target.get(k);
    if (!old) { target.set(k, v); continue; }
    migrateBankEntry(old);
    mergeBankEntries(old, v);
  }
}
function filterBankByTombstones(mp) {
  for (const [key, e] of [...mp.entries()]) {
    if (!e) continue;
    if (tombHas('subject', key) || (e.cate && tombHas('subject', 'cate::' + e.cate)) || (e.canon && tombHas('subject', 'canon::' + e.canon))) { mp.delete(key); continue; }
    if (Array.isArray(e.exercises)) {
      e.exercises = e.exercises.filter(ex => ex && !tombHas('exercise', ex.key));
      migrateBankEntry(e);
      if (!e.exercises.length && !(e.items || []).length) mp.delete(key);
    }
  }
}
function bankFileLoad() {
  if (KV_ENABLED) return;
  try {
    if (!fs.existsSync(BANK_FILE)) return;
    const st = JSON.parse(fs.readFileSync(BANK_FILE, 'utf8'));
    if (st && st.bankTombstones) for (const [k, t] of Object.entries(st.bankTombstones)) bankTombstones.set(k, Number(t) || Date.now());
    if (st && st.answers) {
      ingestBankObject(st.answers, answerBank);
      for (const e of answerBank.values()) { if (!e.canon) { const c = canonSubject(e.subject, ''); e.canon = c.key || ''; } }
      applyBankTombstones();
      coalesceBankSubjects();
      reclassifyBank();
      coalesceBankSubjects();
      seedGdKplBank(); seedHamletBank(); loadHamletTextSeed();
      scheduleBankSave();
    }
    BANK_FILE_OK = true;
  } catch (_) { BANK_FILE_OK = false; }
}
let DEVICE_FILE_OK = false;
const SETTINGS_FILE = process.env.SETTINGS_FILE || path.join(path.dirname(DEVICE_FILE), 'godmode_settings.json');
let SETTINGS_FILE_OK = false;
let deviceSaveTimer = null;
function aiSettingsSnapshot() {
  return {
    enabled: AI_MONITOR.enabled,
    autoBan: AI_MONITOR.autoBan,
    geminiKey: AI_MONITOR.geminiKey,
    model: AI_MONITOR.model
  };
}
function settingsSnapshot() {
  return {
    t: Date.now(),
    flags: {
      autoBan: AUTO_BAN, mobileOnly: MOBILE_ONLY, banDesktop: BAN_DESKTOP,
      blockVmScript: BLOCK_VM_SCRIPT, hardDcBan: HARD_DC_BAN, safeMode: SAFE_MODE,
      smartBan: SMART_BAN, strongGuard: STRONG_GUARD, dumperGuard: DUMPER_GUARD,
      scriptUnlock: SCRIPT_UNLOCK
    },
    aiMonitor: aiSettingsSnapshot(),
    bannedKeys: Array.from(BANNED_KEYS),
    permaDevices: Array.from(permaDevices),
    realDevices: Object.fromEntries(realDevices),
    realIps: Array.from(realIps)
  };
}
function saveSettingsFile() {
  try {
    const tmp = SETTINGS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(settingsSnapshot()));
    fs.renameSync(tmp, SETTINGS_FILE);
    SETTINGS_FILE_OK = true;
  } catch (_) { SETTINGS_FILE_OK = false; }
}
function applySettingsSnapshot(st) {
  if (!st || typeof st !== 'object') return;
  const f = st.flags || {};
  if (typeof f.autoBan === 'boolean') AUTO_BAN = f.autoBan;
  if (typeof f.mobileOnly === 'boolean') MOBILE_ONLY = f.mobileOnly;
  if (typeof f.banDesktop === 'boolean') BAN_DESKTOP = f.banDesktop;
  if (typeof f.blockVmScript === 'boolean') BLOCK_VM_SCRIPT = f.blockVmScript;
  if (typeof f.hardDcBan === 'boolean') HARD_DC_BAN = f.hardDcBan;
  if (typeof f.safeMode === 'boolean') SAFE_MODE = f.safeMode;
  if (typeof f.smartBan === 'boolean') SMART_BAN = f.smartBan;
  if (typeof f.strongGuard === 'boolean') STRONG_GUARD = f.strongGuard;
  if (typeof f.dumperGuard === 'boolean') DUMPER_GUARD = f.dumperGuard;
  if (typeof f.scriptUnlock === 'boolean') SCRIPT_UNLOCK = f.scriptUnlock;
  const a = st.aiMonitor || {};
  if (typeof a.enabled === 'boolean') AI_MONITOR.enabled = a.enabled;
  if (typeof a.autoBan === 'boolean') AI_MONITOR.autoBan = a.autoBan;
  if (typeof a.geminiKey === 'string' && a.geminiKey.trim()) AI_MONITOR.geminiKey = a.geminiKey.trim();
  if (typeof a.model === 'string' && a.model.trim()) AI_MONITOR.model = a.model.trim();
  if (Array.isArray(st.bannedKeys)) st.bannedKeys.forEach(k => BANNED_KEYS.add(String(k).toUpperCase()));
  if (Array.isArray(st.permaDevices)) st.permaDevices.forEach(k => permaDevices.add(String(k)));
  if (st.realDevices) for (const [k, v] of Object.entries(st.realDevices)) realDevices.set(k, v);
  if (Array.isArray(st.realIps)) st.realIps.forEach(x => realIps.add(String(x)));
}
function loadSettingsFile() {
  try {
    if (!fs.existsSync(SETTINGS_FILE)) return;
    const st = JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8') || '{}');
    applySettingsSnapshot(st);
    SETTINGS_FILE_OK = true;
  } catch (_) { SETTINGS_FILE_OK = false; }
}
function persistDevicesSoon() {
  try {
    if (deviceSaveTimer) clearTimeout(deviceSaveTimer);
    deviceSaveTimer = setTimeout(saveDevicesFile, 350);
    if (deviceSaveTimer.unref) deviceSaveTimer.unref();
  } catch (_) {}
}
function deviceSnapshotForFile() {
  return {
    t: Date.now(),
    devices: Object.fromEntries(devices),
    activity: Object.fromEntries(deviceActivity),
    realDevices: Object.fromEntries(realDevices),
    realIps: Array.from(realIps),
    permaDevices: Array.from(permaDevices)
  };
}
function saveDevicesFile() {
  try {
    const tmp = DEVICE_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(deviceSnapshotForFile()));
    fs.renameSync(tmp, DEVICE_FILE);
    DEVICE_FILE_OK = true;
  } catch (_) { DEVICE_FILE_OK = false; }
}
function loadDevicesFile() {
  try {
    if (!fs.existsSync(DEVICE_FILE)) return;
    const st = JSON.parse(fs.readFileSync(DEVICE_FILE, 'utf8') || '{}');
    for (const [hwid, rec] of Object.entries(st.devices || {})) {
      if (hwid && rec && typeof rec === 'object') devices.set(hwid, rec);
    }
    for (const [hwid, rec] of Object.entries(st.activity || {})) {
      if (hwid && rec && typeof rec === 'object') deviceActivity.set(hwid, rec);
    }
    if (st.realDevices && typeof st.realDevices === 'object') {
      for (const [hwid, rec] of Object.entries(st.realDevices)) if (hwid && rec && typeof rec === 'object') realDevices.set(hwid, rec);
    }
    if (Array.isArray(st.realIps)) st.realIps.forEach(x => realIps.add(String(x)));
    if (Array.isArray(st.permaDevices)) st.permaDevices.forEach(x => permaDevices.add(String(x)));
    DEVICE_FILE_OK = true;
  } catch (_) { DEVICE_FILE_OK = false; }
}
const LOGO_FILE = process.env.LOGO_FILE || path.join(path.dirname(BANK_FILE), 'godmode_logo.json');
const LOGO_KV_KEY = 'godmode_logo_v1';
const LOGO_DEFAULT = { dataUrl: '', mime: 'image/png', updatedAt: 0, name: '' };
let adminLogo = Object.assign({}, LOGO_DEFAULT);
function _logoAesKey() {
  return crypto.createHash('sha256').update(String(SECRET || '') + ':godmode:logo:v1').digest();
}
function _logoEnc(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', _logoAesKey(), iv);
  const ct = Buffer.concat([cipher.update(String(plain || ''), 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('base64url'),
    ct: ct.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url')
  };
}
function saveAdminLogo() {
  try { fs.writeFileSync(LOGO_FILE, JSON.stringify(adminLogo)); } catch (_) {}
  kvSaveLogo().catch(() => {});
}
function loadAdminLogo() {
  try {
    if (!fs.existsSync(LOGO_FILE)) return;
    adminLogo = Object.assign({}, LOGO_DEFAULT, JSON.parse(fs.readFileSync(LOGO_FILE, 'utf8') || '{}'));
  } catch (_) {}
}
async function kvSaveLogo() {
  if (!KV_ENABLED) return;
  try {
    const val = Buffer.from(JSON.stringify(adminLogo)).toString('base64');
    await kvRequest('/set/' + LOGO_KV_KEY + '/' + encodeURIComponent(val));
  } catch (_) {}
}
async function kvLoadLogo() {
  if (!KV_ENABLED) return;
  try {
    const r = await kvRequest('/get/' + LOGO_KV_KEY);
    if (r && r.result) {
      const obj = JSON.parse(Buffer.from(r.result, 'base64').toString());
      if (obj && typeof obj === 'object') adminLogo = Object.assign({}, LOGO_DEFAULT, obj);
    }
  } catch (_) {}
}
const SUPPORT_FILE = process.env.SUPPORT_FILE || path.join(path.dirname(BANK_FILE), 'godmode_support.json');
const supportStats = new Map();
function saveSupportStats() {
  try { fs.writeFileSync(SUPPORT_FILE, JSON.stringify(Object.fromEntries(supportStats))); } catch (_) {}
}
function loadSupportStats() {
  try {
    if (!fs.existsSync(SUPPORT_FILE)) return;
    const o = JSON.parse(fs.readFileSync(SUPPORT_FILE, 'utf8') || '{}');
    for (const [k, v] of Object.entries(o || {})) if (k && v) supportStats.set(String(k).toLowerCase(), v);
  } catch (_) {}
}


const USER_SCRIPT_FILE = process.env.USER_SCRIPT_FILE || path.join(path.dirname(BANK_FILE), 'godmode_userscript.user.js');
let CUSTOM_USER_SCRIPT = '';
let CUSTOM_SCRIPT_META = { bytes: 0, updatedAt: 0, fileName: '' };
function loadCustomUserScript() {
  try {
    if (!fs.existsSync(USER_SCRIPT_FILE)) return;
    const raw = fs.readFileSync(USER_SCRIPT_FILE, 'utf8');
    if (raw && raw.trim().length >= 20) {
      const syntaxCheck = compileCheckJs(raw, 'boot-custom-userscript');
      if (!syntaxCheck.ok) {
        try { adminLog('userscript-boot-invalid', { error: syntaxCheck.error, bytes: raw.length }); } catch (_) {}
        CUSTOM_USER_SCRIPT = '';
        CUSTOM_SCRIPT_META = { bytes: 0, updatedAt: 0, fileName: '' };
        return;
      }
      const patched = patchUserScriptTheme(raw);
      CUSTOM_USER_SCRIPT = patched;
      CUSTOM_SCRIPT_META = { bytes: patched.length, updatedAt: (fs.statSync(USER_SCRIPT_FILE).mtimeMs || Date.now()), fileName: '' };
    }
  } catch (_) {}
}
function saveCustomUserScript(code, fileName) {
  const clean = String(code == null ? '' : code);
  if (clean.trim().length < 20) throw new Error('Script quá ngắn (tối thiểu 20 ký tự).');
  const syntaxCheck = compileCheckJs(clean, 'admin-custom-userscript');
  if (!syntaxCheck.ok) throw new Error('Lỗi cú pháp JS: ' + syntaxCheck.error);
  
  const patched = patchUserScriptTheme(clean);
  CUSTOM_USER_SCRIPT = patched;
  CUSTOM_SCRIPT_META = { bytes: patched.length, updatedAt: Date.now(), fileName: String(fileName || '').slice(0, 160) };
  try {
    fs.mkdirSync(path.dirname(USER_SCRIPT_FILE), { recursive: true });
    const tmp = USER_SCRIPT_FILE + '.tmp';
    fs.writeFileSync(tmp, patched, 'utf8');
    fs.renameSync(tmp, USER_SCRIPT_FILE);
  } catch (fileErr) {
    try { adminLog('userscript-file-warn', { error: String(fileErr && fileErr.message || fileErr), bytes: patched.length }); } catch (_) {}
  }
  kvSaveUserScript().catch(function () {}); 
  return CUSTOM_SCRIPT_META;
}
function clearCustomUserScript() {
  try { if (fs.existsSync(USER_SCRIPT_FILE)) fs.unlinkSync(USER_SCRIPT_FILE); } catch (_) {}
  CUSTOM_USER_SCRIPT = '';
  CUSTOM_SCRIPT_META = { bytes: 0, updatedAt: 0, fileName: '' };
  kvRequest('/del/' + USER_SCRIPT_KV_KEY).catch(function () {}); 
}

const USER_SCRIPT_KV_KEY = (process.env.KV_KEY || 'godmode_v4_state') + ':userscript-v1';
async function kvSaveUserScript() {
  if (!KV_ENABLED) return;
  try {
    if (!CUSTOM_USER_SCRIPT) { await kvRequest('/del/' + USER_SCRIPT_KV_KEY); return; }
    const payload = { code: CUSTOM_USER_SCRIPT, meta: CUSTOM_SCRIPT_META, t: Date.now() };
    await kvRequest('/set/' + USER_SCRIPT_KV_KEY + '/' + encodeURIComponent(Buffer.from(JSON.stringify(payload)).toString('base64')));
  } catch (_) {}
}
async function kvLoadUserScript() {
  if (!KV_ENABLED) return;
  try {
    const r = await kvRequest('/get/' + USER_SCRIPT_KV_KEY);
    if (!r || !r.result) return;
    const payload = JSON.parse(Buffer.from(r.result, 'base64').toString());
    if (!payload || typeof payload.code !== 'string' || payload.code.trim().length < 20) return;
    const chk = compileCheckJs(payload.code, 'kv-userscript-restore');
    if (!chk.ok) { adminLog('userscript-kv-invalid', { error: chk.error }); return; }
    CUSTOM_USER_SCRIPT = patchUserScriptTheme(payload.code);
    CUSTOM_SCRIPT_META = Object.assign({ bytes: 0, updatedAt: Date.now(), fileName: 'kv-restore' }, payload.meta || {});
    CUSTOM_SCRIPT_META.bytes = CUSTOM_USER_SCRIPT.length;
    adminLog('userscript-kv-restore', { bytes: CUSTOM_USER_SCRIPT.length });
  } catch (_) {}
}
function bankFileSave() {
  if (KV_ENABLED) return;
  try {
    const merged = new Map();
    ingestBankObject(Object.fromEntries(answerBank), merged);
    for (const [k, t] of bankTombstones) if (Date.now() - t > BANK_TOMB_TTL) bankTombstones.delete(k);
    if (bankTombstones.has('subject::*')) merged.clear(); else filterBankByTombstones(merged);
    _coalesceMap(merged);
    const st = { answers: Object.fromEntries(merged), bankTombstones: Object.fromEntries(bankTombstones), t: Date.now() };
    const tmp = BANK_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(st));
    fs.renameSync(tmp, BANK_FILE);
    BANK_FILE_OK = true;
  } catch (_) { BANK_FILE_OK = false; }
}
let kvLoaded = false;
let kvLoadPromise = null;
function ensureKvLoaded() {
  if (!KV_ENABLED) return Promise.resolve();
  if (kvLoaded) return Promise.resolve();
  if (!kvLoadPromise) {
    kvLoadPromise = kvLoadState().then(async () => {
      kvLoaded = true;
      await kvLoadLogo();
      await kvLoadUserScript(); 
    });
  }
  return kvLoadPromise;
}
ensureKvLoaded();
bankFileLoad();
loadDevicesFile();
loadAdminLogo();
loadSupportStats();
loadCustomUserScript();
seedGdKplBank(); seedHamletBank(); loadHamletTextSeed();
function loadHamletTextSeed() {
  try {
    const seedPath = path.join(__dirname, 'godmode_hamlet_seed.json');
    if (!fs.existsSync(seedPath)) return;
    const j = JSON.parse(fs.readFileSync(seedPath, 'utf8'));
    const items = Array.isArray(j.items) ? j.items : [];
    if (!items.length) return;
    const meta = {
      subject_name: j.subject_name || 'Ngữ văn',
      exercise_title: j.exercise_title || 'Sống, hay không sống – đó là vấn đề',
      subject_id: j.subject_id || 21
    };
    const processed = items.map((it, i) => ({
      index: it.index || i + 1,
      id: it.qid || it.id || ('hamlet-text-' + (i + 1)),
      title: it.title || it.stem || ('Câu ' + (i + 1)),
      stem: it.stem || '',
      answers: Array.isArray(it.answers) ? it.answers : []
    }));
    bankUpsert(meta, processed, 'seed-text-txt', '');
    scheduleBankSave();
    adminLog('hamlet-text-seed', { count: processed.length, subject: meta.subject_name });
  } catch (e) { console.warn('[seed] godmode_hamlet_seed.json: ' + (e && e.message || e)); }
}
sanitizeBankHits();
function getBanRecord(ip, hwid) {
  if (ip && validIpFmt(ip) && banned.has('ip:' + ip)) return banned.get('ip:' + ip);
  if (hwid && validHwid(hwid) && banned.has('dev:' + String(hwid))) return banned.get('dev:' + String(hwid));
  return null;
}
function isBanned(ip, hwid) {
  return getBanRecord(ip, hwid);
}
function isAdminBan(rec) {
  return !!(rec && rec.by === 'admin');
}
function isRealMobileDevice(ip, hwid, uaHeader) {
  if (!SMART_BAN) return false;
  const ua = String(uaHeader || '').toLowerCase();
  if (/android|iphone|ipad|ipod|crios|fxios|focus|userscripts|harmonyos|webview|wv\)/.test(ua)) return true;
  if (hwid && realDevices.has(String(hwid))) return true;
  if (ip && realIps.has(ip)) return true;
  if (ip) {
    for (const v of realDevices.values()) if (v.ip === ip) return true;
  }
  return false;
}
function uaIsMobile(uaHeader) {
  return /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|mobile safari|wv\)|webview|mobi/i.test(String(uaHeader || '').toLowerCase());
}
function isIosUa(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  if (!ua) return false;
  // Yêu cầu mới: phía iOS bỏ kiểm tra trình duyệt/marker automation; UA iOS được qua trực tiếp.
  return /iphone|ipad|ipod|crios|fxios|focus|userscripts|wkbrowser|mobile\/\d|applecoremedia/i.test(ua);
}
function isIosReq(req) { return !!(req && req.headers && isIosUa(req.headers['user-agent'])); }
function realMobileReq(req, hwid) {
  const ua = req && req.headers ? req.headers['user-agent'] : '';
  if (isIosUa(ua) || uaIsMobile(ua) || isMobileUA(ua)) return true;
  if (hwid && realDevices.has(String(hwid))) return true;
  const ip = req ? getClientIp(req) : '';
  if (ip && realIps.has(ip)) return true;
  return false;
}
function reqBypass(req, hwid) {
  try {
    if (isIosReq(req)) return true;
    if (realMobileReq(req, hwid)) return true;
  } catch (_) {}
  return false;
}
function trustedCarrierMobile(p) {
  return !!(p && (p.carrier || p.isMobile) && !p.isVPN && !p.isDC);
}
async function guardProxyInfo(ip) {
  if (!ip || ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1') return { risk: 'low' };
  try { if (typeof ALLOW_LIST !== 'undefined' && ALLOW_LIST.includes(ip)) return { risk: 'low' }; } catch (_) {}
  try { return await checkProxyIp(ip); } catch (_) { return { risk: 'low' }; }
}
function guardBanned(req, res, ip, hwid, label) {
  if (enforcePermaDevice(req, res, ip, hwid)) return true;
  if (devBlocked(ip, hwid)) {
    adminLog('devtools-route-block', { ip: ip, hwid: hwid, label: label });
    return res.status(403).json({ success: false, blocked: true, revoked: true, reason: 'devtools_open', message: 'Phát hiện công cụ nhà phát triển đang mở — tạm khoá đến khi đóng.' });
  }
  const b = getBanRecord(ip, hwid);
  if (!b) return false;
  adminLog('ban-blocked-request', {
    ip: ip,
    hwid: hwid,
    label: label,
    reason: b.reason || '',
    by: b.by || 'auto'
  });
  res.status(403).json({
    success: false,
    blocked: true,
    revoked: true,
    banned: true,
    permanent: true,
    message: 'Thiết bị/IP đang bị khoá (' + (b.reason || label) + ') — chỉ admin mở khoá trong panel mới dùng lại được.',
    reason: b.reason || ''
  });
  return true;
}
function keyBlocked(req, res, key, ip, hwid, deviceName, label) {
  if (!isKeyBanned(key)) return false;
  adminLog('key-blocked', {
    key: maskKey(key),
    ip: ip,
    hwid: hwid,
    label: label
  });
  const botUa = !realMobileReq(req, hwid) && isBadUA(req.headers['user-agent']);
  if (botUa) {
    res.status(404).json({ error: 'Not found' });
    return true;
  }
  res.status(401).json({
    success: false,
    revoked: true,
    reason: 'key_revoked',
    message: 'Key đã bị thu hồi (dump/rò rỉ) — liên hệ admin để cấp key mới.'
  });
  return true;
}
function banIpOnly(ip, reason, deviceName) {
  if (!ip || !validIpFmt(ip)) return;
  const now = Date.now();
  if (!isAdminBan(banned.get('ip:' + ip))) {
    banned.set('ip:' + ip, { reason: reason, device: deviceName || '', t: now, by: 'auto', revokedAt: now });
  }
  adminLog('proxy-ip-only', { ip: ip, reason: reason, device: deviceName || '' });
  kvSaveState();
}
function addBan(ip, hwid, reason, deviceName, origin) {
  const by = origin === 'admin' ? 'admin' : 'auto';
  const __strongHard = STRONG_GUARD && /desktop|máy ảo|emulator|proxy|vpn|datacenter|trình duyệt giả|bot|automation|virtual/i.test(String(reason || ''));
  if (by === 'auto') {
    if (!__strongHard && SMART_BAN && isRealMobileDevice(ip, hwid, recentUaByIp.get(ip) || '')) {
      adminLog('ban-skip-real-device', {
        ip: ip,
        hwid: hwid,
        reason: reason,
        device: deviceName || '',
        note: 'SMART_BAN: thiet bi di dong that, KHONG auto-ban'
      });
      return;
    }
    if (!__strongHard && !SMART_BAN && SAFE_MODE) {
      adminLog('ban-soft', {
        ip: ip,
        hwid: hwid,
        reason: reason,
        device: deviceName || '',
        note: 'SAFE_MODE: auto-ban chi log, KHONG khoa'
      });
      return;
    }
  }
  const now = Date.now();
  if (ip && !(by === 'auto' && isAdminBan(banned.get('ip:' + ip)))) {
    banned.set('ip:' + ip, {
      reason: reason,
      device: deviceName || '',
      t: now,
      by: by,
      revokedAt: now
    });
  }
  if (hwid && !(by === 'auto' && isAdminBan(banned.get('dev:' + String(hwid))))) {
    banned.set('dev:' + String(hwid), {
      reason: reason,
      device: deviceName || '',
      t: now,
      by: by,
      ip: ip || '',
      revokedAt: now
    });
  }
  kvSaveState();
  adminLog('ban', {
    ip: ip,
    hwid: hwid,
    reason: reason,
    device: deviceName || '',
    by: by
  });
}
function removeBan(key) {
  banned.delete(key);
  kvSaveState();
}
function androidFirefoxClientCheck(req) {
  try {
    const ua = String((req.headers && req.headers['user-agent']) || '').toLowerCase();
    if (!/android/.test(ua)) return { blocked: false };
    if (!/(firefox|fxandroid|focus)/.test(ua)) return { blocked: true, reason: 'android_firefox_required', message: 'Android chỉ chấp nhận Firefox/Focus thật; Chrome/CocCoc/WebView/trình duyệt giả không được phép.' };
    if (EMU_MARKERS.some(k => ua.includes(k))) return { blocked: true, reason: "android_emulator_blocked", message: "Android đang chạy máy ảo/giả lập; hãy dùng điện thoại Android thật." };
    const b = req.body || {};
    const fp = b.fp, device = b.device;
    const fingerprintSent = Object.prototype.hasOwnProperty.call(b, "fp") || Object.prototype.hasOwnProperty.call(b, "device");
    if (fingerprintSent && (!fp || typeof fp !== "object" || !device || typeof device !== "object")) return { blocked: true, reason: "android_signature_missing", message: "Thiếu chữ ký/fingerprint thiết bị Android." };
    if (fingerprintSent) {
      const required = ['ua', 'platform', 'language', 'timezone', 'webdriver', 'hardwareConcurrency', 'maxTouchPoints', 'screen'];
      const missing = required.filter(k => !(fp && Object.prototype.hasOwnProperty.call(fp, k)));
      if (missing.length) return { blocked: true, reason: 'android_signature_incomplete', message: 'Chữ ký Android chưa đủ: ' + missing.join(', ') + '.' };
      if (fp.webdriver === true) return { blocked: true, reason: "android_automation", message: "Phát hiện automation trên Android." };
      const platform = String(fp.platform || device.platform || '').toLowerCase();
      if (platform && !/android|arm|aarch|linux/.test(platform)) return { blocked: true, reason: 'android_platform_mismatch', message: 'Nền tảng không khớp Android thật.' };
      const os = String(device.os || '').toLowerCase();
      if (os && !/android/.test(os)) return { blocked: true, reason: 'android_os_mismatch', message: 'Hệ điều hành không khớp Android thật.' };
    }
    return { blocked: false };
  } catch (_) { return { blocked: false }; }
}
async function strongDeviceGate(req, res, label, opts) {
  opts = opts || {};
  const ip = getClientIp(req);
  const hwid = (req.body && req.body.hwid) || req.headers['x-hwid'] || null;
  if (isLoopbackIp(ip)) return false;
  const androidSec = androidFirefoxClientCheck(req);
  if (androidSec.blocked) {
    adminLog('android-security-block', { ip: ip, hwid: hwid, label: label, reason: androidSec.reason, ua: String(req.headers['user-agent'] || '').slice(0, 100) });
    if (opts && opts.js) return sendJs(403);
    return sendJson(403, androidSec.reason, androidSec.message);
  }
  const sendJs = (code) => {
    res.status(code || 403);
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(LOADER_BLOCK_STUB_SRC);
  };
  const sendJson = (code, reason, message) => res.status(code).json({ success: false, blocked: true, reason: reason, message: message, announce: getAnnouncePayload() });
  const rec = getBanRecord(ip, hwid);
  if (rec) {
    adminLog('strong-ban', { ip: ip, hwid: hwid, label: label, reason: rec.reason || '' });
    if (opts.js) return sendJs(200);
    return sendJson(403, rec.reason || 'banned', 'Thiết bị/IP đang bị khoá — chỉ admin mở khoá trong panel mới dùng lại được.');
  }
  const ua = String(req.headers['user-agent'] || '');
  if (isBadUA(ua)) {
    adminLog('strong-bot-ua', { ip: ip, hwid: hwid, label: label, ua: ua.slice(0, 80) });
    if (STRONG_GUARD) addBan(ip, hwid, 'trình duyệt giả/bot/automation (STRONG_GUARD)', deviceNameOf(hwid), 'auto');
    if (opts.js) return sendJs(403);
    return sendJson(403, 'bot_ua', 'Trình duyệt tự động/bị chặn — chỉ trình duyệt thật trên Android/iOS.');
  }
  const uaLow = ua.toLowerCase();
  const desktopRe = /windows nt|macintosh|mac os x|x11|linux x86_64|linux i686|ubuntu|debian|fedora|centos|freebsd|openbsd/i;
  if ((MOBILE_ONLY || BAN_DESKTOP || STRONG_GUARD) && desktopRe.test(uaLow) && !uaIsMobile(ua) && !isIosUa(ua)) {
    adminLog('strong-desktop', { ip: ip, hwid: hwid, label: label, ua: ua.slice(0, 80) });
    if (STRONG_GUARD || BAN_DESKTOP) addBan(ip, hwid, 'máy tính desktop bị chặn cứng — chỉ Android/iOS thật (STRONG_GUARD)', deviceNameOf(hwid), 'auto');
    if (opts.js) return sendJs(403);
    return sendJson(403, 'desktop_blocked', 'Máy tính desktop/máy ảo bị chặn — chỉ điện thoại Android/iOS thật với trình duyệt thật.');
  }
  if (EMU_MARKERS.some(k => uaLow.includes(k))) {
    adminLog('strong-emulator', { ip: ip, hwid: hwid, label: label, ua: ua.slice(0, 80) });
    if (STRONG_GUARD) addBan(ip, hwid, 'máy ảo/emulator giả lập bị chặn cứng (STRONG_GUARD)', deviceNameOf(hwid), 'auto');
    if (opts.js) return sendJs(403);
    return sendJson(403, 'emulator_blocked', 'Máy ảo/emulator (BlueStacks/Nox/LDPlayer/MEmu/VirtualBox/VMware/QEMU…) bị chặn cứng.');
  }
  if (STRONG_GUARD || HARD_DC_BAN || BLOCK_VM_SCRIPT) {
    const p = await guardProxyInfo(ip);
    const risky = !!(p && p.risk === 'high' && (p.isDC || p.isVPN) && !trustedCarrierMobile(p));
    if (risky) {
      adminLog('strong-network', { ip: ip, hwid: hwid, label: label, org: p.org || '', country: p.country || '', isDC: !!p.isDC, isVPN: !!p.isVPN });
      const mobileLike = uaIsMobile(ua) || realMobileReq(req, hwid);
      if (mobileLike) {
        // Thiết bị di động thật: chặn IP mạng ảo, KHÔNG khoá HWID để không ban nhầm máy thật.
        banIpOnly(ip, 'proxy/VPN/datacenter: chặn IP mạng ảo, giữ thiết bị thật — ' + (p.org || ''), deviceNameOf(hwid));
      } else {
        addBan(ip, hwid, 'IP proxy/VPN/datacenter/máy ảo bị chặn cứng vĩnh viễn (STRONG_GUARD) — ' + (p.org || ''), deviceNameOf(hwid), 'auto');
      }
      if (opts.js) return sendJs(403);
      return sendJson(403, 'network_proxy_vpn', 'Mạng proxy/VPN/IP datacenter bị chặn — dùng 4G/5G hoặc Wi-Fi nhà ở thật, tắt VPN/proxy.');
    }
  }
  return false;
}
function normOlm(u) {
  return String(u || '').trim().toLowerCase();
}
function addOlmBan(olm, minutes, reason, by) {
  const k = normOlm(olm);
  if (!k) return false;
  const mins = Number(minutes);
  const until = minutes === -1 || minutes === '-1' || minutes === 'permanent' || isNaN(mins) || mins <= 0 ? null : Date.now() + Math.floor(mins) * 60 * 1e3;
  olmBans.set(k, {
    reason: String(reason || 'vi pham').slice(0, 200),
    until: until,
    t: Date.now(),
    by: by || 'admin'
  });
  kvSaveState();
  return true;
}
function removeOlmBan(olm) {
  const k = normOlm(olm);
  const had = olmBans.has(k);
  olmBans.delete(k);
  if (had) kvSaveState();
  return had;
}
function checkOlmBan(olm) {
  const k = normOlm(olm);
  if (!k) return null;
  const b = olmBans.get(k);
  if (!b) return null;
  if (b.until && b.until < Date.now()) {
    olmBans.delete(k);
    kvSaveState();
    return null;
  }
  let remain = '';
  if (b.until) {
    const ms = Math.max(0, b.until - Date.now());
    const d = Math.floor(ms / 864e5), h = Math.floor(ms % 864e5 / 36e5), m = Math.max(0, Math.floor(ms % 36e5 / 6e4));
    remain = (d ? d + ' ngay ' : '') + (h ? h + 'h ' : '') + m + 'p';
  }
  return {
    banned: true,
    reason: b.reason,
    until: b.until,
    permanent: !b.until,
    remain: remain,
    t: b.t,
    by: b.by
  };
}
function fmtOlmRemain(b) {
  if (!b) return '';
  return b.permanent ? 'VINH VIEN' : b.remain || 'con hieu luc';
}
function recordLockReport({hwid: hwid, ip: ip, device: device, reason: reason, keyMasked: keyMasked, olm_user: olm_user}) {
  return;
}
function hashPass(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(String(pw), salt, 64).toString('hex');
  return salt + ':' + h;
}
function verifyPass(pw, stored) {
  try {
    const [salt, h] = String(stored).split(':');
    const chk = crypto.scryptSync(String(pw), salt, 64);
    return crypto.timingSafeEqual(Buffer.from(h, 'hex'), chk);
  } catch (_) {
    return false;
  }
}
let ADMIN_USER = process.env.ADMIN_USER || 'Adminn';
let ADMIN_HASH = process.env.ADMIN_PASS_HASH || hashPass(process.env.ADMIN_PASS || '120510@');
const adminLogins = new Map;
const adminSessions = new Map;
setInterval(() => {
  const now = Date.now();
  for (const [t, s] of adminSessions) if (s.exp < now) adminSessions.delete(t);
}, 6e4).unref();
const ADMIN_LOCK_TIER_MIN = [10, 20, 30, 45, 60];
const adminLockMap = new Map();
const adminUserFails = new Map();
function adminLockActive(ip) {
  const e = adminLockMap.get(ip);
  if (!e || !e.lockedUntil || e.lockedUntil <= Date.now()) return null;
  return e;
}
function adminLockRemainingText(e) {
  const remainMin = Math.max(1, Math.ceil((e.lockedUntil - Date.now()) / 60000));
  const tierMin = ADMIN_LOCK_TIER_MIN[Math.min((e.tier || 1) - 1, ADMIN_LOCK_TIER_MIN.length - 1)];
  return `🔒 Đăng nhập admin tạm khoá: còn khoảng ${remainMin} phút (bậc ${e.tier} = ${tierMin} phút/lần). Lần sai tiếp theo sau khi hết khoá sẽ bị tăng thời gian khóa.`;
}
setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of adminLockMap) {
    if (e && e.lockedUntil && e.lockedUntil < now - 30 * 60 * 1e3) adminLockMap.delete(ip);
  }
}, 5 * 6e4).unref();
const ADMIN_LOG = [];
const ADMIN_LOG_MAX = 35;

const AI_MONITOR = {
  enabled: process.env.AI_MONITOR !== 'false',
  autoBan: process.env.AI_AUTO_BAN !== 'false',
  geminiKey: process.env.GEMINI_API_KEY || '',
  model: process.env.GEMINI_MODEL || 'gemini-2.0-flash',
  signals: new Map(),
  candidates: new Map(),
  decisions: [],
  lastGeminiAt: 0,
  lastGeminiError: ''
};
loadSettingsFile();
const AI_BOT_MARKERS = ['webdriver','headless','puppeteer','playwright','selenium','electron','phantomjs','node-fetch','undici','curl','python-requests','python-httpx','python-urllib','aiohttp','okhttp','java/','go-http-client','scrapy','bot/','crawler','emulator','bluestacks','noxplayer','ldplayer','memu','genymotion','vmos','redfinger','virtualbox','vmware','qemu'];
function aiKeyOf(ip, hwid) { return String(hwid || 'unknown') + '|' + String(ip || 'unknown'); }
function aiText(v) { return String(v == null ? '' : v).toLowerCase(); }
function aiEntryKey(e) { return aiKeyOf(e && e.ip, e && e.hwid); }
function aiObserveLog(entry) {
  if (!AI_MONITOR.enabled || !entry) return;
  try {
    const type = String(entry.type || '');
    const securityTypes = [
      'strong-emulator', 'strong-bot-ua', 'strong-desktop', 'strong-network',
      'dc-ban', 'proxy-ban', 'shield-net-block', 'vm-smart-block', 'badua-block',
      'main-tamper', 'proto-spoof-block', 'fire-answer-spoof', 'share-detect'
    ];
    const uaHasBot = AI_BOT_MARKERS.some(m => aiText(entry.ua).includes(m));
    if (!securityTypes.includes(type) && !uaHasBot && !['verify','premium','attest','heartbeat','kv-ipsync','hook-block','hook-own-ignored'].includes(type)) return;

    const key = aiEntryKey(entry);
    const now = Date.now();
    const sig = AI_MONITOR.signals.get(key) || { ip: entry.ip || '', hwid: entry.hwid || '', device: entry.device || '', olm_user: entry.olm_user || '', ua: String(entry.ua || '').slice(0, 180), types: {}, count: 0, first: now, last: now, score: 0, reasons: [] };
    sig.ip = entry.ip || sig.ip; sig.hwid = entry.hwid || sig.hwid; sig.device = entry.device || sig.device;
    sig.olm_user = entry.olm_user || sig.olm_user; sig.ua = String(entry.ua || sig.ua).slice(0, 180);
    sig.count += 1; sig.last = now; sig.types[type] = (sig.types[type] || 0) + 1;

    let score = 0;
    const reasons = [];
    const ua = aiText(entry.ua);
    const hitBot = AI_BOT_MARKERS.filter(m => ua.includes(m));
    if (hitBot.length) {
      score += 38;
      reasons.push('UA automation/emulator: ' + hitBot.slice(0, 3).join(', '));
    }
    if (type === 'strong-emulator' || type === 'main-tamper') {
      score += 46; reasons.push('Dấu hiệu máy ảo/tamper mạnh');
    }
    if (type === 'strong-bot-ua' || type === 'badua-block') {
      score += 34; reasons.push('Trình duyệt/UA giả hoặc automation');
    }
    if (type === 'dc-ban' || type === 'proxy-ban' || type === 'strong-network' || type === 'shield-net-block') {
      score += 36; reasons.push('IP proxy/VPN/datacenter/mạng ảo');
    } else if (type === 'proxy-warn') {
      score += 12; reasons.push('Cảnh báo mạng chưa đủ độ tin cậy');
    }
    if (type === 'strong-desktop' || type === 'vm-smart-block' || type === 'strict-desktop-block') {
      score += 24; reasons.push('Máy tính/VM bị chặn theo chính sách');
    }
    if (type === 'fake-req') { score += 28; reasons.push('chữ ký request giả sai lặp lại'); }
    if (type === 'browser-lock') { score += 16; reasons.push('trình duyệt không nằm trong tập hỗ trợ'); }
    if (type === 'hook-own-ignored' && sig.count >= 5) { score += 14; reasons.push('hook môi trường bất thường lặp lại'); }
    if (sig.count >= 8) { score += 16; reasons.push('mật độ request bất thường (' + sig.count + ' bản ghi)'); }
    if (sig.count >= 18) { score += 16; reasons.push('tần số cao, nghi tự động hoá'); }

    sig.score = Math.max(sig.score || 0, Math.min(99, score));
    sig.reasons = reasons;
    AI_MONITOR.signals.set(key, sig);
    if (sig.score >= 58 && !AI_MONITOR.candidates.has(key)) {
      AI_MONITOR.candidates.set(key, { sig: sig, status: 'pending', dueAt: now + 1400, score: sig.score, checkedAt: 0, gemini: null });
    }
  } catch (_) {}
}
function aiRecentFor(key) {
  const sig = AI_MONITOR.signals.get(key) || {};
  const now = Date.now();
  return ADMIN_LOG.filter(e => e && (aiKeyOf(e.ip, e.hwid) === key || e.hwid === sig.hwid || e.ip === sig.ip)).slice(0, 40);
}
async function aiGeminiAssess(snapshot) {
  if (!AI_MONITOR.geminiKey) return { disabled: true, malicious: false, confidence: 0, reasons: ['Chưa cấu hình GEMINI_API_KEY — dùng heuristic nội bộ'] };
  const model = AI_MONITOR.model || 'gemini-2.0-flash';
  const url = 'https://generativelanguage.googleapis.com/v1beta/models/' + encodeURIComponent(model) + ':generateContent?key=' + encodeURIComponent(AI_MONITOR.geminiKey);
  const prompt = [
    'Bạn là bộ phân tích chống gian lận học tập, thận trọng cao. Chỉ trả JSON, không giải thích thừa.',
    'Quy tắc: học sinh thật trên Android/iOS Firefox/Safari/Chrome/Cốc Cốc, dùng 3G/4G/Wi-Fi nhà mạng CGNAT, có thể đổi IP, KHÔNG được kết luận là giả.',
    'Chỉ malicious=true khi có bằng chứng rõ: automation/webdriver/headless, emulator thật, datacenter/proxy liên tục, hoặc nhiều dấu hiệu kỹ thuật bất thường phối hợp.',
    'Trường hợp không đủ bằng chứng: malicious=false. Trả về: {"malicious":boolean,"confidence":0-100,"reasons":string[]}.',
    'Dữ liệu (không chứa key thô):', JSON.stringify(snapshot)
  ].join('\n');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  try {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: controller.signal, body: JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.05, maxOutputTokens: 260, responseMimeType: 'application/json' }
    }) });
    AI_MONITOR.lastGeminiAt = Date.now();
    if (!res.ok) { AI_MONITOR.lastGeminiError = 'Gemini HTTP ' + res.status; return { disabled: false, malicious: false, confidence: 0, reasons: ['Gemini lỗi HTTP ' + res.status + ' — tạm dùng heuristic'] }; }
    const j = await res.json();
    const text = String((j.candidates && j.candidates[0] && j.candidates[0].content && j.candidates[0].content.parts || []).map(p => p.text || '').join('') || '{}');
    const parsed = JSON.parse(text);
    return { disabled: false, malicious: !!parsed.malicious, confidence: Number(parsed.confidence) || 0, reasons: Array.isArray(parsed.reasons) ? parsed.reasons.slice(0, 6) : [] };
  } catch (e) {
    AI_MONITOR.lastGeminiError = String(e && e.message || e);
    return { disabled: false, malicious: false, confidence: 0, reasons: ['Gemini không phản hồi: ' + AI_MONITOR.lastGeminiError + ' — tạm dùng heuristic'] };
  } finally { clearTimeout(timer); }
}
function aiDirectBan(sig, reasons, source) {
  const now = Date.now();
  const reason = 'AI giám sát: ' + reasons.slice(0, 3).join('; ');
  if (sig.ip && !banned.has('ip:' + sig.ip)) banned.set('ip:' + sig.ip, { reason: reason, device: sig.device || '', t: now, by: 'auto', revokedAt: now });
  if (sig.hwid && sig.hwid !== 'unknown' && !banned.has('dev:' + sig.hwid)) banned.set('dev:' + sig.hwid, { reason: reason, device: sig.device || '', t: now, by: 'auto', ip: sig.ip || '', revokedAt: now });
  adminLog('ai-auto-ban', { ip: sig.ip, hwid: sig.hwid, device: sig.device, score: sig.score, reasons: reasons.join('|'), source: source });
  AI_MONITOR.decisions.unshift({ t: now, ip: sig.ip, hwid: sig.hwid, device: sig.device, score: sig.score, reasons, action: 'auto-ban', source: source });
  if (AI_MONITOR.decisions.length > 120) AI_MONITOR.decisions.length = 120;
  if (typeof kvSaveState === 'function') kvSaveState().catch(() => {});
}
async function aiRecheckCandidate(key) {
  const cand = AI_MONITOR.candidates.get(key);
  if (!cand) return;
  const sig = cand.sig || AI_MONITOR.signals.get(key);
  if (!sig) { AI_MONITOR.candidates.delete(key); return; }
  cand.checkedAt = Date.now();
  const recent = aiRecentFor(key);
  const realMobile = realMobileReq({ headers: { 'user-agent': sig.ua || '' } }, sig.hwid) ||
    (uaIsMobile(sig.ua) && !EMU_MARKERS.some(m => aiText(sig.ua).includes(m)) && !/windows nt|macintosh|mac os x|linux x86_64|ubuntu|debian/i.test(aiText(sig.ua)));
  if (realMobile) {
    cand.status = 'protected-real-mobile'; cand.score = sig.score;
    cand.reasons = ['Thiết bị di động/điện thoại thật — không tự ban, chỉ quan sát'];
    AI_MONITOR.signals.set(key, sig);
    return;
  }
  const snapshot = { hwid: sig.hwid, ip: sig.ip, device: sig.device, ua: sig.ua, count: sig.count, types: sig.types, reasons: sig.reasons, recentLogTypes: recent.map(e => e.type).slice(0, 20) };
  const gemini = await aiGeminiAssess(snapshot);
  cand.gemini = gemini;
  const reasons = [].concat(sig.reasons || [], gemini.reasons || []).filter(Boolean).slice(0, 6);
  const vmHits = (sig.types['strong-emulator'] || 0) + (sig.types['strong-bot-ua'] || 0) + (sig.types['main-tamper'] || 0);
  const netHits = (sig.types['dc-ban'] || 0) + (sig.types['proxy-ban'] || 0) + (sig.types['strong-network'] || 0) + (sig.types['shield-net-block'] || 0);
  const localStrong = (vmHits >= 1 && sig.score >= 58) || (netHits >= 2 && sig.score >= 58) || sig.score >= 86;
  const aiStrong = gemini.disabled
    ? sig.score >= 90
    : (gemini.malicious && gemini.confidence >= 65 && (sig.score >= 66 || vmHits >= 1 || netHits >= 2));
  if (AI_MONITOR.autoBan && (localStrong || aiStrong)) {
    cand.status = 'banned';
    aiDirectBan(sig, reasons, gemini.disabled ? 'heuristic' : 'gemini+heuristic');
  } else if (sig.score >= 62) {
    cand.status = 'monitoring';
  } else {
    cand.status = 'cleared';
  }
  cand.score = sig.score; cand.reasons = reasons;
  AI_MONITOR.candidates.set(key, cand);
}
setInterval(async () => {
  const now = Date.now();
  for (const [key, cand] of AI_MONITOR.candidates) {
    if (cand.status === 'pending' && cand.dueAt <= now) {
      try { await aiRecheckCandidate(key); } catch (_) {}
    }
  }
}, 2200).unref();

function adminLog(type, data) {
  try {
    const clean = {};
    for (const [k, v] of Object.entries(data || {})) {
      clean[k] = typeof v === 'string' ? v.slice(0, LIMITS.reason) : typeof v === 'number' || typeof v === 'boolean' ? v : v == null ? '' : String(v).slice(0, LIMITS.reason);
    }
    const entry = Object.assign({
      t: (new Date).toISOString(),
      type: type
    }, clean);
    ADMIN_LOG.unshift(entry);
    if (ADMIN_LOG.length > ADMIN_LOG_MAX) ADMIN_LOG.length = ADMIN_LOG_MAX;
    try { aiObserveLog(entry); } catch (_) {}
    kvScheduleLogsFlush();
  } catch (_) {}
}
let logsLoaded = false;
let logSaving = false;
let logFlushTimer = null;
let lastLogSaveAt = 0;
function logEntryId(e) {
  return [
    e && e.t || '',
    e && e.type || '',
    e && e.ip || '',
    e && e.hwid || '',
    e && e.device || '',
    e && e.message || e.reason || e.questions || e.action || ''
  ].join('|');
}
function mergeLogEntries(base, extra) {
  const seen = new Set();
  const out = [];
  for (const e of base.concat(extra || [])) {
    if (!e || typeof e !== 'object') continue;
    const id = logEntryId(e);
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(e);
  }
  out.sort((a, b) => new Date(b.t || 0) - new Date(a.t || 0));
  return out.slice(0, ADMIN_LOG_MAX);
}
async function kvLoadLogs(force) {
  if (!KV_ENABLED) return;
  if (logsLoaded && !force) return;
  try {
    const r = await kvRequest('/get/' + KV_LOG_KEY);
    if (r && r.result) {
      const arr = JSON.parse(Buffer.from(r.result, 'base64').toString());
      if (Array.isArray(arr)) {
        const merged = mergeLogEntries(ADMIN_LOG, arr);
        ADMIN_LOG.length = 0;
        ADMIN_LOG.push.apply(ADMIN_LOG, merged);
      }
    }
  } catch (_) {}
  logsLoaded = true;
}
async function kvSaveLogs() {
  if (!KV_ENABLED || logSaving) return;
  logSaving = true;
  try {
    let remote = [];
    const r = await kvRequest('/get/' + KV_LOG_KEY);
    if (r && r.result) {
      try { remote = JSON.parse(Buffer.from(r.result, 'base64').toString()) || []; } catch (_) { remote = []; }
    }
    const merged = mergeLogEntries(remote, ADMIN_LOG);
    ADMIN_LOG.length = 0;
    ADMIN_LOG.push.apply(ADMIN_LOG, merged);
    const val = Buffer.from(JSON.stringify(merged)).toString('base64');
    await kvRequest('/set/' + KV_LOG_KEY + '/' + encodeURIComponent(val));
  } catch (_) {} finally {
    logSaving = false;
  }
}
function kvScheduleLogsFlush() {
  if (!KV_ENABLED) return;
  const now = Date.now();
  if (now - lastLogSaveAt > 4000) {
    lastLogSaveAt = now;
    kvSaveLogs().catch(() => {});
  }
  if (logFlushTimer) clearTimeout(logFlushTimer);
  logFlushTimer = setTimeout(() => {
    logFlushTimer = null;
    lastLogSaveAt = 0;
    kvSaveLogs().catch(() => {});
  }, 2500);
  if (logFlushTimer && typeof logFlushTimer.unref === 'function') logFlushTimer.unref();
}
async function ensureKvLogsLoaded() {
  if (!KV_ENABLED) return;
  if (logsLoaded) return;
  try { await kvLoadLogs(); } catch (_) {}
}
function maskKey(k) {
  if (!k) return '';
  const s = String(k);
  return s.length <= 4 ? '****' : s.slice(0, 3) + '***' + s.slice(-2);
}
const LIMITS = {
  key: 80,
  hwid: 128,
  user: 80,
  reason: 200,
  questions: 300,
  itemText: 2e5,
  fpJson: 8192,
  rawPayload: 100 * 1024 * 1024,
  ansItems: 4000
};
function safeStr(v, max) {
  v = v == null ? '' : String(v);
  return v.slice(0, max || LIMITS.reason);
}
function validKey(k) {
  return typeof k === 'string' && k.trim().length >= 4 && k.trim().length <= LIMITS.key && /^[A-Za-z0-9_-]+$/.test(k.trim());
}
function validHwid(h) {
  return typeof h === 'string' && h.trim().length >= 4 && h.trim().length <= LIMITS.hwid && /^[A-Za-z0-9:._-]+$/.test(h.trim());
}
function validIpFmt(ip) {
  return typeof ip === 'string' && /^[0-9a-fA-F:.]{3,45}$/.test(ip);
}
function validMode(m) {
  return [ 'practice', 'exam', 'video', 'test', 'custom', 'tl', 'review' ].includes(m) ? m : 'practice';
}
function validTimeStr(t) {
  t = String(t || '').trim();
  const _tm = t.match(/^(\d{1,3})([.:](\d{1,2}))?$/);
  if (_tm) {
    const _mins = parseInt(_tm[1], 10);
    const _secs = parseInt(_tm[3] || '0', 10);
    if (_mins <= 60 && _secs <= 59 && (_mins > 0 || _secs > 0)) return _mins + '.' + String(_secs).padStart(2, '0');
  }
  const rm = 10 + Math.floor(Math.random() * 21);
  const rs = Math.floor(Math.random() * 60);
  return rm + '.' + String(rs).padStart(2, '0');
}
function validGrade(g) {
  g = String(g == null ? '10' : g).trim();
  return /^\d{1,2}$/.test(g) ? g : '10';
}
function objSize(o) {
  try {
    return Buffer.byteLength(JSON.stringify(o || {}), 'utf8');
  } catch (_) {
    return 1e9;
  }
}
function deviceNameOf(hwid) {
  const d = hwid && devices.get(hwid);
  return d ? d.name : '';
}
function getClientIp(req) {
  const fwdAll = (req.headers['x-forwarded-for'] || '').split(',').map(x => x.trim()).filter(Boolean);
  let ip = '';
  if (req.ip && req.ip !== '::' && req.ip !== '::ffff:0.0.0.0') ip = req.ip; else if (fwdAll.length) ip = fwdAll[0]; else ip = req.socket && req.socket.remoteAddress || '';
  ip = String(ip).replace(/^::ffff:/, '');
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) ip = '';
  return ip;
}
function isLoopbackIp(ip) {
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}
const rateBuckets = new Map;
const RATE_BUCKETS_MAX = 50000;
function sendAdminJson(req, res, obj) {
  try {
    const body = Buffer.from(JSON.stringify(obj), 'utf8');
    const etag = '"a' + crypto.createHash('sha1').update(body).digest('hex').slice(0, 18) + '"';
    res.setHeader('ETag', etag);
    res.setHeader('Cache-Control', 'private, max-age=2');
    if (req.headers['if-none-match'] === etag) { res.status(304); return res.end(); }
    const accept = String(req.headers['accept-encoding'] || '');
    if (accept.includes('gzip') && body.length >= 800) {
      res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Vary', 'Accept-Encoding');
      return zlib.gzip(body, { level: 6 }, (err, buf) => {
        if (err) { res.removeHeader('Content-Encoding'); return res.json(obj); }
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(buf);
      });
    }
    res.json(obj);
  } catch (_) { res.json(obj); }
}
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  if (!rateBuckets.has(key) && rateBuckets.size >= RATE_BUCKETS_MAX) {
    const firstKey = rateBuckets.keys().next().value;
    rateBuckets.delete(firstKey);
  }
  const arr = (rateBuckets.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) {
    rateBuckets.set(key, arr);
    return false;
  }
  arr.push(now);
  rateBuckets.set(key, arr);
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, arr] of rateBuckets) {
    const f = arr.filter(t => now - t < 12e4);
    if (f.length === 0) rateBuckets.delete(k); else rateBuckets.set(k, f);
  }
}, 6e4).unref();
const recentUaAt = new Map;
setInterval(() => {
  const now = Date.now();
  for (const [k, arr] of fireUsage) {
    const f = arr.filter(t => now - t < 3600 * 1e3);
    if (f.length) fireUsage.set(k, f); else fireUsage.delete(k);
  }
  for (const [k, v] of keyUsage) if (now - v.t > 2 * 3600 * 1e3) keyUsage.delete(k);
  for (const [ip, e] of keyFail) if (now - (e.first || 0) > 10 * 60 * 1e3) keyFail.delete(ip);
  for (const [hwid, v] of realDevices) if (now - (v.lastSeen || 0) > 30 * 86400 * 1e3) realDevices.delete(hwid);
  for (const ip of [...realIps]) {
    let hit = false;
    for (const v of realDevices.values()) if (v.ip === ip) { hit = true; break; }
    if (!hit) realIps.delete(ip);
  }
  for (const [k, v] of keyActivity) {
    const last = v.firstAttestAt || 0;
    if (now - last > 24 * 3600 * 1e3 && !v.processCount && !v.fireCount) keyActivity.delete(k);
  }
  for (const [ip, t] of recentUaAt) if (now - t > 3600 * 1e3) {
    recentUaAt.delete(ip);
    recentUaByIp.delete(ip);
  }
  for (const [ip, arr] of adminLogins) {
    const f = arr.filter(t => now - t < 10 * 60 * 1e3);
    if (f.length) adminLogins.set(ip, f); else adminLogins.delete(ip);
  }
  for (const [ip, h] of ipCache) if (h.expire <= now) ipCache.delete(ip);
  let dropped = 0;
  for (const [hwid, r] of lockedScripts) {
    if (r.status === 'unlocked' && now - (r.lastSeen || 0) > 7 * 86400 * 1e3) {
      lockedScripts.delete(hwid);
      dropped++;
    }
  }
  if (lockedScripts.size > 2e3) {
    const old = [ ...lockedScripts.entries() ].sort((a, b) => (a[1].lastSeen || 0) - (b[1].lastSeen || 0));
    for (let i = 0; i < lockedScripts.size - 2e3; i++) lockedScripts.delete(old[i][0]);
  }
}, 6e4).unref();
const HONEYPOT_PATHS = [
  '/api', '/.env', '/.env.local', '/.env.production', '/.env.backup',
  '/wp-admin', '/phpmyadmin', '/.git', '/.git/config', '/.git/HEAD',
  '/config', '/server.js', '/backup', '/source', '/install',
  '/console', '/debug', '/shell', '/etc', '/etc/passwd',
  '/admin/login.php', '/xmlrpc.php', '/.htaccess', '/wp-login.php',
  '/actuator', '/actuator/env', '/actuator/health',
  '/manager/html', '/solr', '/jmx-console',
  '/cgi-bin', '/cgi-bin/luci', '/boaform',
  '/setup.php', '/info.php', '/test.php', '/phpinfo.php',
  '/_profiler', '/telescope', '/horizon',
  '/vendor', '/node_modules', '/package.json', '/package-lock.json',
  '/yarn.lock', '/composer.json', '/Dockerfile', '/docker-compose.yml',
  '/.DS_Store', '/thumbs.db',
  '/admin.php', '/login.php',
  '/autodiscover/autodiscover.xml', '/owa', '/ecp',
  '/remote/login', '/dana-na', '/pulse/web/login',
  '/index.php?s=/Index/\\think\\app/invokefunction',
  '/.well-known/security.txt'
];
app.use((req, res, next) => {
  try {
  Promise.resolve(ensureKvLoaded()).catch(() => {});
  Promise.resolve(ensureKvLogsLoaded()).catch(() => {});
  } catch (_) {}
  try {
  const ip = getClientIp(req);
  if (ip && req.headers['user-agent']) {
    recentUaByIp.set(ip, String(req.headers['user-agent']));
    recentUaAt.set(ip, Date.now());
  }
  const hwidMw = req.headers['x-hwid'] || null;
  const hwidBodyMw = (req.body && req.body.hwid) || null;
  if (enforcePermaDevice(req, res, ip, hwidMw || hwidBodyMw)) return;
  const isLoopback = ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
  if (getBanRecord(ip, hwidMw)) {
    return res.status(403).json({
      success: false,
      blocked: true,
      banned: true,
      revoked: true,
      permanent: true,
      message: 'Thiết bị/IP đang bị khoá — chỉ admin mở khoá trong panel mới dùng lại được.',
      reason: 'banned_by_admin'
    });
  }
  const p = req.path;
  if (HONEYPOT_PATHS.some(h => p === h || p.startsWith(h + '/'))) {
    const hwidHoneypot = req.headers['x-hwid'] || null;
    if (!isLoopback && AUTO_BAN && !reqBypass(req, hwidHoneypot)) addBan(ip, hwidHoneypot, 'honeypot-scan:' + p, '');
    else if (reqBypass(req, hwidHoneypot)) adminLog('honeypot-skip-real', { ip: ip, path: p });
    return res.status(404).json({
      error: 'Not found'
    });
  }
  } catch (err) { return next(err); }
  next();
});
const REQ_SIGN = process.env.REQ_SIGN !== 'false';
const usedNonces = new Map;
setInterval(() => {
  const now = Date.now();
  for (const [n, exp] of usedNonces) if (exp < now) usedNonces.delete(n);
}, 6e4).unref();
function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}
const CONNECTOR_SRC_SHA256 = sha256Hex(Buffer.from(CONNECTOR_MODULE_SRC || '', 'utf8')).slice(0, 32);
const _fireReplayMap = new Map();
function canonSigValue(v) {
  if (v == null) return '';
  if (Array.isArray(v)) return v.map(canonSigValue).join(',');
  if (typeof v === 'object') return Object.keys(v).sort().map(k => k + '=' + canonSigValue(v[k])).join(';');
  return String(v);
}
function dataSig(v) {
  try { return crypto.createHmac('sha256', SECRET).update('godmode:data-sig:v48:' + canonSigValue(v)).digest('hex').slice(0, 24); } catch (_) { return ''; }
}
function verifyReqSig(req) {
  if (!REQ_SIGN) return true;
  const ts = req.headers['x-ts'], nonce = req.headers['x-nonce'], sign = req.headers['x-sign'];
  if (!ts || !nonce || !sign) {
    adminLog('sig-missing', {
      ip: getClientIp(req),
      path: req.path,
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    return false;
  }
  const tsNum = parseInt(ts, 10);
  if (isNaN(tsNum) || Math.abs(Math.floor(Date.now() / 1e3) - tsNum) > 15) return false;
  const nonceKey = ts + ':' + nonce;
  if (usedNonces.has(nonceKey)) return false;
  const bodyHash = sha256Hex(req.rawBody || Buffer.from(''));
  const sessTok = req.headers['x-session'] || '';
  const expected = crypto.createHmac('sha256', SECRET).update(ts + '|' + nonce + '|' + bodyHash + '|' + sessTok).digest('hex');
  try {
    const ok = crypto.timingSafeEqual(Buffer.from(String(sign)), Buffer.from(expected));
    if (ok) usedNonces.set(nonceKey, Date.now() + 6e4);
    return ok;
  } catch (_) {
    return false;
  }
}
let FAKE_REQ_COUNT = 0;
app.use((req, res, next) => {
  if (req.path && req.path.startsWith(API_PREFIX)) {
    const _kvIp = getClientIp(req);
    if (!isLoopbackIp(_kvIp) && ALLOW_LIST.indexOf(_kvIp) < 0 && kvBlockedIps.has(_kvIp)) {
      adminLog('kv-ip-ban-block', { ip: _kvIp, path: req.path });
      return res.status(403).json({ success: false, blocked: true, revoked: true, reason: 'kv_ip_ban', announce: getAnnouncePayload(), message: 'IP đã bị khoá trên hệ thống quản lý key — không thể sử dụng script.' });
    }
  }
  next();
});
app.use((req, res, next) => {
  if (req.method === 'POST' && req.path.startsWith(API_PREFIX)) {
    if (!verifyReqSig(req)) {
      FAKE_REQ_COUNT++;
      const ip = getClientIp(req);
      const ua = String(req.headers['user-agent'] || '');
      const hwid = req.headers['x-hwid'] || null;
      if (isIosReq(req) || uaIsMobile(ua) || reqBypass(req, hwid)) {
        adminLog('nosign-mobile-soft', { ip: ip, path: req.path, ua: ua.slice(0, 80) });
        FAKE_REQ_COUNT--;
        return next();
      }
      adminLog('fake-req', {
        ip: ip,
        path: req.path,
        ua: ua.slice(0, 80)
      });
      if (AUTO_BAN && !isLoopbackIp(ip) && !rateLimit('fakereq:' + ip, 5, 6e4)) {
        addBan(ip, null, 'fake-req spam (>5 bad sigs/min)', '', 'auto');
      }
      return res.status(403).json({
        success: false,
        message: 'Chữ ký request không hợp lệ (anti-fake)'
      });
    }
  }
  next();
});

function deriveV5Key(secret, hint, ts, nonce) {
  const rawKey = secret + hint + (Number(ts) >>> 7).toString(16);
  return crypto.pbkdf2Sync(rawKey, 'tl5req' + nonce, 1200, 32, 'sha256');
}
function decryptV5Body(body, sessionTok) {
  if (!body || body._e !== 5) return body;
  const ts = Number(body.ts) || 0;
  const nonce = String(body.n || '');
  const hint = sessionTok || API_PREFIX;
  const key = deriveV5Key(SECRET, hint, ts, nonce);
  const iv = Buffer.from(body.iv, 'base64');
  const data = Buffer.from(body.d, 'base64');
  const tag = Buffer.from(body.t, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  const pt = Buffer.concat([d.update(data), d.final()]).toString('utf8');
  return JSON.parse(pt);
}
function encryptV5Body(obj, sessionTok) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomBytes(8).toString('hex');
  const hint = sessionTok || API_PREFIX;
  const key = deriveV5Key(SECRET, hint, ts, nonce);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const pt = Buffer.from(JSON.stringify(obj), 'utf8');
  const ct = Buffer.concat([c.update(pt), c.final()]);
  const tag = c.getAuthTag();
  return { _e: 5, iv: iv.toString('base64'), d: ct.toString('base64'), t: tag.toString('base64'), ts: ts, n: nonce };
}
app.use((req, res, next) => {
  if (req.method === 'POST' && req.path && req.path.startsWith(API_PREFIX) && req.body && req.body._e === 5) {
    try {
      const sess = req.headers['x-session'] || '';
      req.body = decryptV5Body(req.body, sess);
      req._tlV5 = { sess: sess };
      const oldJson = res.json.bind(res);
      res.json = function (obj) {
        try { return oldJson(encryptV5Body(obj, req._tlV5.sess)); }
        catch (_) { return oldJson({ success: false, message: 'encrypt error' }); }
      };
    } catch (_) {
      return res.status(400).json({ success: false, message: 'invalid encrypted payload' });
    }
  }
  next();
});

app.use((req, res, next) => {
  try {
    if (req.method === 'POST' && req.path && req.path.startsWith(API_PREFIX) && req.body && typeof req.body === 'object' && !Array.isArray(req.body)) {
      let tainted = false;
      const scan = (o, depth) => {
        if (!o || typeof o !== 'object' || depth > 6) return;
        if (Array.isArray(o)) { for (const x of o) scan(x, depth + 1); return; }
        for (const k of Object.keys(o)) {
          if (k === '__proto__') { delete o[k]; tainted = true; continue; }
          scan(o[k], depth + 1);
        }
      };
      scan(req.body, 0);
      if (tainted) {
        adminLog('proto-spoof-block', { ip: getClientIp(req), path: req.path, hwid: req.body.hwid || null });
        if (!reqBypass(req, req.body.hwid)) return res.status(403).json({ success: false, message: 'Du lieu khong hop le (anti-spoof)' });
      }
    }
  } catch (_) {}
  next();
});
app.use((req, res, next) => {
  const ip = getClientIp(req);
  if (isLoopbackIp(ip) || ALLOW_LIST.includes(ip)) return next();
  const hwidRl = req.headers['x-hwid'] || null;
  const mobile = reqBypass(req, hwidRl);
  if (mobile) {
    if (!rateLimit('g:' + ip, 600, 6e4)) return res.status(429).json({ error: 'Too many requests' });
    if (!rateLimit('burst:' + ip, 60, 2e3)) return res.status(429).json({ error: 'Too many requests' });
    return next();
  }
  if (!rateLimit('g:' + ip, 90, 6e4)) {
    adminLog('ratelimit-global', {
      ip: ip,
      path: req.path,
      ua: String(req.headers['user-agent'] || '').slice(0, 50)
    });
    if (AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, null, 'rate-limit-global (>90/min)', '', 'auto');
    return res.status(429).json({
      error: 'Too many requests'
    });
  }
  if (!rateLimit('burst:' + ip, 10, 2e3)) {
    adminLog('ratelimit-burst', {
      ip: ip,
      path: req.path,
      ua: String(req.headers['user-agent'] || '').slice(0, 50)
    });
    if (AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, null, 'burst-flood (>10 req/2s)', '', 'auto');
    return res.status(429).json({
      error: 'Too many requests'
    });
  }
  next();
});
app.use(async (req, res, next) => {
  if (!HARD_DC_BAN || !req.path.startsWith(API_PREFIX)) return next();
  const ip = getClientIp(req);
  if (isLoopbackIp(ip) || ALLOW_LIST.includes(ip)) return next();
  const hit = ipCache.get(ip);
  if (hit && hit.expire > Date.now() && hit.info && hit.info.risk === 'high' && hit.info.isDC && hit.info.isVPN) {
    if (trustedCarrierMobile(hit.info)) {
      adminLog('dc-skip-carrier', {
        ip: ip,
        org: hit.info.org || ''
      });
      return next();
    }
    addBan(ip, null, 'IP datacenter/proxy goi API (HARD_DC_BAN) — ' + (hit.info.org || ''), '', 'auto');
    adminLog('dc-ban', {
      ip: ip,
      org: hit.info.org || '',
      country: hit.info.country || ''
    });
    return res.status(403).json({
      success: false,
      error: 'Not found',
      message: 'Mạng datacenter/proxy bị chặn.'
    });
  }
  next();
});
const ipCache = new Map;
const DC_KEYWORDS = [ 'amazon', 'ec2', 'google cloud', 'gcp', 'google compute', 'microsoft azure', 'azure microsoft', 'digitalocean', 'ovh', 'ovhcloud', 'soyoustart', 'kimsufi', 'hetzner', 'linode', 'akamai', 'vultr', 'choopa', 'leaseweb', 'colocrossing', 'data center', 'datacenter', 'hosting', 'hosted', 'proxy', 'vpn', 'shadowsocks', 'v2ray', 'trojan', 'wireguard', 'openvpn', 'outline', 'shadowrocket', 'contabo', 'buyvm', 'frantech', 'racknerd', 'greencloud', 'alibaba', 'alibaba cloud', 'tencent cloud', 'tencent', 'huawei cloud', 'ucloud', 'baidu cloud', 'oracle cloud', 'oracle corporation', 'ibm cloud', 'scaleway', 'online.net', 'dedibox', 'cloudflare', 'fastly', 'bunnycdn', 'bunny.net', 'gcore', 'cdn77', 'stackpath', 'maxcdn', 'keycdn', 'cloudfront', 'rackspace', 'liquid web', 'servercentral', 'internap', 'm247', 'psychz', 'quadranet', 'nocix', 'datapacket', 'sharktech', 'limestone', 'hosthatch', 'virmach', 'cloudcone', 'rackrd', 'dacentec', 'mythost', 'ionos', '1&1', 'datashack', 'bandwagon', 'bandwagonhost', 'vps', 'virtual private server', 'dedicated server', 'game server', 'seedbox', 'tor exit', 'socks5', 'socks proxy', 'http proxy', 'public proxy', 'abuse', 'spamhaus', 'datacamp', 'skyway', 'quantil', 'shivom', 'servercheap', 'cpanel', 'plesk' ];
const ALLOW_LIST = (process.env.PROXY_ALLOW_LIST || '').split(',').map(x => x.trim()).filter(Boolean);
function checkProxyIp(ip) {
  return new Promise(resolve => {
    if (!validIpFmt(ip) || ALLOW_LIST.includes(ip)) return resolve({
      risk: 'low'
    });
    const hit = ipCache.get(ip);
    if (hit && hit.expire > Date.now()) return resolve(hit.info);
    const done = (info, ttlMs) => {
      ipCache.set(ip, {
        info: info,
        expire: Date.now() + (ttlMs || 36e5)
      });
      resolve(info);
    };
    const finishFail = note => done({
      risk: 'low',
      degraded: true,
      note: note
    }, 6e4);
    function fallbackIpWho() {
      const r0 = https.get('https://ipwho.is/' + encodeURIComponent(ip) + '?fields=success,type,country,connection,security', { agent: geoKeepAgent, timeout: 2200 }, r3 => {
        let raw = '';
        r3.on('data', c => raw += c);
        r3.on('end', () => {
          try {
            const j = JSON.parse(raw);
            if (!j || j.success === false) return fallbackIpApi();
            const org = String((j.connection && (j.connection.org || j.connection.isp || j.connection.domain)) || '').toLowerCase();
            const sec = j.security || {};
            const dc = !!(sec.hosting || j.type === 'hosting' || DC_KEYWORDS.some(k => org.includes(k)));
            const vpn = !!(sec.proxy || sec.vpn || sec.tor || sec.relay || sec.anonymous);
            const mobile = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|carrier|cellular|mobile|telecom/i.test(org) && !dc;
            done({ risk: (vpn || (dc && !mobile)) ? 'high' : 'low', isDC: dc, isVPN: vpn, isMobile: mobile, carrier: mobile, country: j.country || '', org: org });
          } catch (_) { fallbackIpApi(); }
        });
      });
      r0.on('error', () => fallbackIpApi());
      r0.on('timeout', () => { r0.destroy(); fallbackIpApi(); });
    }

    const parseIpApiIs = raw => {
      try {
        const j = JSON.parse(raw);
        const org = String(j.asn && j.asn.org || j.company && j.company.name || '').toLowerCase();
        const isDC = !!(j.is_datacenter || j.company && j.company.type === 'hosting');
        const isVPN = !!(j.is_vpn || j.is_proxy || j.is_tor || j.is_abuser);
        const kw = DC_KEYWORDS.some(k => org.includes(k));
        const CARRIER_RE = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|vietnam postal|hanoi telecom|sai gon|carrier|cellular|mobile network|telecom/i;
        if (CARRIER_RE.test(org)) {
          return {
            risk: 'low',
            carrier: true,
            isMobile: true,
            isDC: isDC,
            isVPN: isVPN,
            country: j.location && j.location.country_code || '',
            org: org
          };
        }
        return {
          risk: isDC && (isVPN || kw) ? 'high' : 'low',
          isDC: isDC,
          isVPN: isVPN,
          country: j.location && j.location.country_code || '',
          org: org
        };
      } catch (_) {
        return null;
      }
    };
    const fallbackIpApi = () => {
      const r2 = http.get(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,org,isp,proxy,hosting,mobile`, {
        agent: geoHttpAgent,
        timeout: 2e3
      }, resp => {
        let raw = '';
        resp.on('data', c => raw += c);
        resp.on('end', () => {
          try {
            const j = JSON.parse(raw);
            if (j && j.status === 'success') {
              const org = String(j.isp || j.org || '').toLowerCase();
              const isDC = !!j.hosting;
              const isVPN = !!j.proxy;
              const isMobile = !!j.mobile;
              const kw = DC_KEYWORDS.some(k => org.includes(k));
              const CARRIER_RE2 = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|vietnam postal|hanoi telecom|sai gon|carrier|cellular|mobile|telecom/i;
              if (isMobile || CARRIER_RE2.test(org)) {
                done({
                  risk: 'low',
                  isMobile: true,
                  carrier: true,
                  isDC: isDC,
                  isVPN: isVPN,
                  country: j.country || '',
                  org: org
                });
                return;
              }
              done({
                risk: isDC && (isVPN || kw) ? 'high' : 'low',
                isDC: isDC,
                isVPN: isVPN,
                country: j.country || '',
                org: org
              });
            } else {
              finishFail('fallback-fail');
            }
          } catch (_) {
            finishFail('fallback-parse');
          }
        });
      });
      r2.on('error', () => finishFail('fallback-error'));
      r2.on('timeout', () => {
        r2.destroy();
        finishFail('fallback-timeout');
      });
    };
    const req = https.get(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`, {
      agent: geoKeepAgent,
      timeout: 2800
    }, r => {
      let raw = '';
      r.on('data', c => raw += c);
      r.on('end', () => {
        const info = parseIpApiIs(raw);
        if (info) done(info); else fallbackIpWho();
      });
    });
    req.on('error', () => fallback());
    req.on('timeout', () => {
      req.destroy();
      fallback();
    });
  });
}
const EMU_MARKERS = [ 'emulator', 'sdk built for', 'genymotion', 'bluestacks', 'blue stacks', 'nox', 'noxplayer', 'ldplayer', 'ldplayer9', 'memu', 'memuplay', 'mumu', 'mumuplayer', 'andy', 'droid4x', 'ipadian', 'windroy', 'youwave', 'leapdroid', 'koplayer', 'remix os', 'phoenixos', 'primeos', 'waydroid', 'virtualbox', 'vmware', 'qemu', 'android_x86', 'x86_64; rv', 'android sdk', 'google_sdk', 'sdk_gphone', 'emulator64', 'vbox86', 'andvm', 'duos', 'appplayer', 'microvirt', 'titandx', 'vmos', 'redfinger', 'parallel space', 'virtual android', 'vphone', 'virtualxposed', 'xprivacy', 'xposed', 'browserless', 'phantomjs', 'slimerjs', 'nightmare', 'cypress', 'testcafe', 'headless' ];
const BAD_UA = [ 'headlesschrome', 'phantom', 'puppeteer', 'selenium', 'webdriver', 'playwright', 'electron', 'cef', 'wkhtml', 'chrome-lighthouse', 'bot', 'crawl', 'spider', 'scrapy', 'curl', 'wget', 'python-requests', 'axios', 'okhttp', 'java/', 'go-http-client', 'libwww', 'httpclient', 'postman', 'insomnia', 'libcurl', 'node-fetch', 'undici', 'deno', 'bun/', 'httpie', 'python-urllib', 'python-httpx', 'aiohttp', 'guzzle', 'reqwest', 'rust', 'php/', 'ruby/', 'k6', 'jmeter', 'loadrunner', 'headless' ];
function isBadUA(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  if (!ua || ua.length < 20) return true;
  if (/iphone|ipad|ipod|crios|fxios|focus\//.test(ua)) {
    if (BAD_UA.some(k => ua.includes(k))) return true;
    return false;
  }
  if (BAD_UA.some(k => ua.includes(k))) return true;
  if (EMU_MARKERS.some(k => ua.includes(k))) return true;
  return false;
}
function isMobileUA(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  return /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile\/|wv\)|webview|mobi/.test(ua);
}


function parseClientDevice(uaHeader, dev) {
  dev = dev || {};
  const uaRaw = String(uaHeader || '');
  const ua = uaRaw.toLowerCase();
  let osName = '', osVersion = '', browser = '', model = '', name = '';
  const cleanModel = s2 => String(s2 || '').replace(/applewebkit.*/i, '').replace(/build\/.*/i, '').replace(/\s+/g, ' ').trim();
  if (/iphone|ipad|ipod/.test(ua)) {
    osName = /ipad/.test(ua) ? 'iPadOS' : 'iOS';
    const mv = uaRaw.match(/(?:iPhone|iPad|iPod) OS (\d+)(?:_(\d+))?(?:_(\d+))?/i);
    if (mv) osVersion = [mv[1], mv[2], mv[3]].filter(Boolean).join('.');
    model = /ipad/i.test(uaRaw) ? 'iPad' : /ipod/i.test(uaRaw) ? 'iPod' : 'iPhone';
    if (dev.model) model = String(dev.model).trim();
    if (/edgios|edg\//.test(ua)) browser = 'Edge iOS';
    else if (/fxios|firefox/.test(ua)) browser = (/focus/.test(ua) ? 'Firefox Focus iOS' : 'Firefox iOS');
    else if (/crios|chrome/.test(ua)) browser = 'Chrome iOS';
    else if (/focus/.test(ua)) browser = 'Firefox Focus iOS';
    else browser = 'Safari iOS';
    name = model + (osVersion ? ' · iOS ' + osVersion : '');
  } else if (/android/.test(ua)) {
    osName = 'Android';
    const av = uaRaw.match(/Android\s+([0-9]+(?:\.[0-9]+)*)/i);
    if (av) osVersion = av[1];
    let m = uaRaw.match(/;\s*([^;()\/]+?)\s+Build\//i);
    if (!m) {
      const seg = uaRaw.match(/Android\s+[0-9.]+(?:\.\d+)*;\s*([^;()]+)/i);
      if (seg && !/^mobile|mobi$/i.test(seg[1].trim())) m = seg;
    }
    model = m ? cleanModel(m[1]) : (dev.model ? String(dev.model).trim() : '');
    if (!model) model = dev.brand || 'Android Device';
    let bv = uaRaw.match(/Focus\/([0-9]+(?:\.[0-9]+)*)/i);
    if (bv) browser = 'Firefox Focus ' + bv[1];
    else if (/firefox|fxandroid/.test(ua)) { bv = uaRaw.match(/Firefox\/([0-9]+(?:\.[0-9]+)*)/i); browser = 'Firefox ' + (bv ? bv[1] : ''); }
    else if (/samsungbrowser/.test(ua)) { bv = uaRaw.match(/SamsungBrowser\/([0-9.]+)/i); browser = 'Samsung Internet ' + (bv ? bv[1] : ''); }
    else if (/edga\//.test(ua)) { bv = uaRaw.match(/EdgA\/([0-9.]+)/i); browser = 'Edge ' + (bv ? bv[1] : ''); }
    else if (/opr\//.test(ua)) { bv = uaRaw.match(/OPR\/([0-9.]+)/i); browser = 'Opera ' + (bv ? bv[1] : ''); }
    else if (/chrome|crios|chromium/.test(ua) && !/wv\)/.test(ua)) { bv = uaRaw.match(/Chrome\/([0-9.]+)/i); browser = 'Chrome Mobile ' + (bv ? bv[1] : ''); }
    else if (/wv\)/.test(ua)) browser = 'WebView';
    else browser = 'Trình duyệt web';
    name = model;
  } else {
    osName = String(dev.os || dev.platform || 'Desktop');
    model = String(dev.model || '');
    browser = /edg(e|a|ios)\//.test(ua) ? 'Edge' : /firefox|fxios/.test(ua) ? 'Firefox' : /chrome|crios/.test(ua) ? 'Chrome' : 'Desktop browser';
    name = model || osName;
  }
  const osLabel = (osName === 'Android' ? 'Android ' + (osVersion || '?') : osName + (osVersion ? ' ' + osVersion : '')) + (browser ? ' · ' + browser : '');
  return { name, osName, osVersion, browser, model, osLabel };
}
function hardRejectDevice(v, ua) {
  return !!(v && v.ban && /emulator|máy ảo|trình duyệt giả|webdriver|automation|bot|desktop/i.test(String((v && v.reason) || '')));
}
function validateDevice(fp, device, uaHeader) {
  const ua = String(fp && fp.ua || uaHeader || '').toLowerCase();
  const dev = device || {};
  const platform = String(fp && fp.platform || dev && dev.platform || '').toLowerCase();
  const vendor = String(fp && fp.vendor || dev && dev.vendor || '').toLowerCase();
  let score = 0;
  let softReason = '';
  if (!fp || typeof fp !== 'object') {
    score += 3;
    softReason = softReason || 'khong gui fingerprint';
  }
  if (!device || typeof device !== 'object') {
    score += 2;
    softReason = softReason || 'khong gui thong tin thiet bi';
  }
  const uaMobile = /android|iphone|ipad|ipod|harmonyos|focus/i.test(ua);
  const HARD_AUTO_RE = /webdriver|headlesschrome|puppeteer|playwright|selenium|phantomjs|electron/i;
  const __iosSoftPass = /iphone|ipad|ipod|crios|fxios/i.test(ua);
  if (__iosSoftPass) {
    if (HARD_AUTO_RE.test(ua) || (fp && fp.webdriver === true) || BAD_UA.some(k => ua.includes(k) && !/crios|fxios|focus|firefox|safari|apple/i.test(k))) {
      return { ok: false, ban: true, reason: 'trình duyệt tự động/bot trên iOS', deviceName: '', score: 99 };
    }
    const __iosPd = parseClientDevice(uaHeader || (fp && fp.ua) || '', dev);
    return {
      ok: true,
      ban: false,
      reason: '',
      deviceName: (__iosPd && __iosPd.name) || 'iOS Device',
      score: 0,
      softScore: true,
      iosBypassed: false
    };
  }
  if (BAD_UA.some(k => ua.includes(k))) {
    if (!(uaMobile && !HARD_AUTO_RE.test(ua))) return {
      ok: false,
      ban: true,
      reason: 'trình duyệt giả/bot (UA)',
      deviceName: '',
      score: 99
    };
    score += 1;
    softReason = softReason || 'dau hieu UA soft tren mobile (v17 mien ban)';
  }
  if (fp && fp.webdriver === true) return {
    ok: false,
    ban: true,
    reason: 'webdriver/automation',
    deviceName: '',
    score: 99
  };
  if (!ua || ua.length < 20) {
    if (!uaMobile) return {
      ok: false,
      ban: true,
      reason: 'UA không hợp lệ',
      deviceName: '',
      score: 99
    };
    softReason = softReason || 'thieu UA header tren mobile (v17 soft)';
  }
  if (EMU_MARKERS.some(k => ua.includes(k))) {
    const STRONG_EMU_RE = /sdk_gphone|emulator|genymotion|bluestacks|nox|ldplayer|memu|vbox|qemu|virtualbox|vmware/i;
    if (!(uaMobile && !STRONG_EMU_RE.test(ua))) return {
      ok: false,
      ban: true,
      reason: 'máy ảo/emulator (UA marker)',
      deviceName: '',
      score: 99
    };
    score += 1;
    softReason = softReason || 'emu marker soft tren mobile (v17)';
  }
  const isAndroid = /android/i.test(ua);
  const _touchPts = dev.touchPoints != null ? dev.touchPoints : (fp && fp.maxTouchPoints) || 0;
  const isIOS = /iphone|ipad|ipod/i.test(ua) || (/macintosh|mac os x/i.test(ua) && _touchPts > 0);
  if (isIOS && /^win/i.test(platform)) {
    score += 1;
    softReason = softReason || 'platform iOS khai báo Windows — bất thường';
  }
  if (isAndroid && /win|mac|linux/.test(platform) && !/android/.test(platform)) {
    score += 1;
    softReason = softReason || 'platform không khớp Android (thường là Linux armv8l)';
  }
  if (false && isIOS && vendor && vendor.length > 0 && !vendor.includes('apple')) {
    score += 1;
    softReason = softReason || 'vendor không khớp iOS (soft)';
  }
  const __pd = parseClientDevice(uaHeader || (fp && fp.ua) || '', dev);
  let deviceName = __pd.name || (dev.model || navigator_platform_fallback(fp) || 'Thiet bi');
  const __devOsLabel = __pd.osLabel;
  const __devOsVersion = __pd.osVersion;
  const __devBrowser = __pd.browser;
  if (MOBILE_ONLY && !isAndroid && !isIOS) {
    if (_touchPts > 0) {
      return {
        ok: true,
        ban: false,
        reason: '',
        deviceName: deviceName,
        score: 1,
        softScore: true
      };
    }
    return {
      ok: false,
      ban: BAN_DESKTOP,
      reason: 'không phải máy Android/iOS thật',
      deviceName: deviceName,
      score: 1
    };
  }
  const touch = dev.touchPoints != null ? dev.touchPoints : fp && fp.maxTouchPoints;
  if (isAndroid && (touch == null || touch < 1)) {
    score += 1;
    softReason = softReason || 'thiếu cảm ứng';
  }
  const cores = dev.cores || fp && fp.hardwareConcurrency || 0;
  if (cores && cores < 2 && !isIOS) {
    score += 1;
    softReason = softReason || 'CPU bất thường';
  }
  const scr = dev.screen || fp && fp.screen || '';
  const sm = String(scr).match(/(\d+)x(\d+)/);
  const w = sm ? parseInt(sm[1], 10) : 0;
  const maxW = isIOS ? 3200 : 1400;
  if (w && (w < 320 || (isAndroid || isIOS) && w > maxW)) {
    score += 1;
    softReason = softReason || 'màn hình bất thường';
  }
  const mem = dev.memory || fp && fp.deviceMemory || 0;
  if (mem && mem < 1) {
    score += 1;
    softReason = softReason || 'RAM bất thường';
  }
  const coresC = dev.cores || fp && fp.hardwareConcurrency || 0;
  const memC = dev.memory || fp && fp.deviceMemory || 0;
  if (coresC && memC && coresC > 8 && memC < 2) {
    score += 2;
    softReason = softReason || 'CPU/RAM mau thuan (cores>8 nhung RAM<2)';
  }
  const touchC = dev.touchPoints != null ? dev.touchPoints : fp && fp.maxTouchPoints;
  if (touchC && touchC >= 5 && w && w < 320) {
    score += 2;
    softReason = softReason || 'touch nhieu nhung man hinh qua nho';
  }
  if (isAndroid && vendor && !/google/.test(vendor)) {
    score += 1;
    softReason = softReason || 'vendor Android khong phai Google';
  }
  const suspicious = score >= 2;
  if (score >= 5 && !isAndroid && !isIOS) return {
    ok: false,
    ban: true,
    reason: 'đa dấu hiệu thiết bị giả (' + softReason + ')',
    deviceName: deviceName,
    score: score,
    suspicious: true
  };
  if (score >= 5) return {
    ok: true,
    ban: false,
    reason: '',
    deviceName: deviceName,
    score: score,
    suspicious: true,
    softScore: true
  };
  return {
    ok: true,
    ban: false,
    reason: '',
    deviceName: deviceName,
    score: score,
    suspicious: suspicious
  };
}
function navigator_platform_fallback(fp) {
  return fp && fp.platform || 'Unknown';
}
const _aesKeyCache = new Map();
const AES_KEY_TTL = 10 * 60e3;
function deriveKey(sessionToken) {
  const k = String(sessionToken || '') + '|' + SECRET;
  const now = Date.now();
  const hit = _aesKeyCache.get(k);
  if (hit && hit.exp > now) return hit.key;
  const key = crypto.pbkdf2Sync(k, 'godmode-v4-salt', 20000, 32, 'sha256');
  if (_aesKeyCache.size > 400) {
    for (const [ek, ev] of _aesKeyCache) { if (ev.exp <= now) _aesKeyCache.delete(ek); }
    if (_aesKeyCache.size > 400) _aesKeyCache.clear();
  }
  _aesKeyCache.set(k, { key: key, exp: now + AES_KEY_TTL });
  return key;
}
function encryptAnswers(questions, sessionToken) {
  const key = deriveKey(sessionToken);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  let enc = c.update(JSON.stringify(questions), 'utf8', 'base64');
  enc += c.final('base64');
  return {
    iv: iv.toString('base64'),
    tag: c.getAuthTag().toString('base64'),
    data: enc
  };
}

// [v6.6.0] Goi payload code script Tampermonkey: khoa du lieu AES-256-GCM ngau nhien moi goi,
// IV ngau nhien; khoa du lieu duoc boc (wrap) bang khoa phien deriveKey(sessionToken).
// Loader chi giai ma trong RAM sandbox, khong ghi plaintext ra bo nho vinh vien.
function randomCodeEnvelope(plainObj, sessionToken) {
  const mk = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', mk, iv);
  const body = Buffer.concat([ c.update(JSON.stringify(plainObj), 'utf8'), c.final() ]);
  const tag = c.getAuthTag();
  const wrapKey = deriveKey(sessionToken);
  const wIv = crypto.randomBytes(12);
  const wc = crypto.createCipheriv('aes-256-gcm', wrapKey, wIv);
  const wrapped = Buffer.concat([ wc.update(mk), wc.final() ]);
  const wTag = wc.getAuthTag();
  try { mk.fill(0); } catch (_) {}
  return {
    enc: 'a256gcm-rk',
    iv: iv.toString('base64'),
    data: body.toString('base64'),
    tag: tag.toString('base64'),
    wiv: wIv.toString('base64'),
    wdata: wrapped.toString('base64'),
    wtag: wTag.toString('base64')
  };
}

// [v6.6.0] Quan ly co bao hook tai file script tu may loader: chan cap code den khi sach.
const hookFlags = new Map();
function evaluateHookReport(hwid, ip, report) {
  const id = String(hwid || 'unknown-device');
  let e = hookFlags.get(id);
  if (!e) { e = { score: 0, hits: [], blocked: false, cleanStreak: 0, t: 0, ip: ip || '' }; hookFlags.set(id, e); }
  if (!report || typeof report !== 'object') {
    return { blocked: !!e.blocked, score: e.score || 0, hits: e.hits || [] };
  }
  const score = Math.max(0, Number(report.score) || 0);
  const hits = Array.isArray(report.hits) ? report.hits.slice(0, 24).map(String) : [];
  const strong = !!report.strong || hits.some(function (h) {
    return /GM_download|saveAs|FileSaver|blob-download|fetch-loader|xhr-loader|script-tag/i.test(h);
  });
  if (strong) {
    e.blocked = true; e.score = score; e.hits = hits; e.cleanStreak = 0; e.t = Date.now(); e.ip = ip || e.ip;
    hookFlags.set(id, e);
    return { blocked: true, score: score, hits: hits };
  }
  if (e.blocked) {
    e.cleanStreak = (e.cleanStreak || 0) + 1; e.hits = hits; e.score = score; e.t = Date.now();
    if (e.cleanStreak >= 3) {
      e.blocked = false; e.score = 0; e.hits = []; e.cleanStreak = 0;
      hookFlags.set(id, e);
      adminLog('hook-code-resume', { hwid: id, ip: ip || '' });
    } else {
      hookFlags.set(id, e);
    }
    return { blocked: true, score: score, cleanStreak: e.cleanStreak, resumeIn: Math.max(0, 3 - e.cleanStreak) };
  }
  e.score = score; e.hits = hits; e.t = Date.now();
  hookFlags.set(id, e);
  return { blocked: false, score: score, hits: hits };
}

// [v6.6.0] Quet tinh nguoc userscript custom khi luu: phat hien chuc nang tai/lay source ve may.
function wrapLoaderKey(ua) {
  const mat = crypto.pbkdf2Sync(String(LOADER_CLIENT_TOKEN || '') + '|' + String(ua || '').slice(0, 160), 'tl-loader-key-wrap-v1', 16384, 32, 'sha256');
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', mat, iv);
  const ct = Buffer.concat([ c.update(LOADER_KEY_BUF), c.final() ]);
  return { v: 'kseal', iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), d: ct.toString('base64') };
}
function sealedLookupBody(body, sess) {
  try { if (body && typeof body === 'object') body._sig = dataSig(body); } catch (_) {}
  
  if (!sess) return Object.assign({ success: true, encrypted: false, clientDecode: false, reason: 'legacy_session_allowed' }, body, {
    found: !!body.found,
    matched: !!body.matched,
    count: body.count || 0
  });
  return { success: true, encrypted: true, clientDecode: false, payload: encryptAnswers(body, sess), count: body.count || 0, found: !!body.found, matched: !!body.matched };
}
function fpHash(fp) {
  return crypto.createHmac('sha256', SECRET).update(JSON.stringify(fp || {}).slice(0, 800)).digest('hex').slice(0, 16);
}
const keyUsage = new Map;
const devBlock = new Map();
function devBlocked(ip, hwid) {
  try {
    const keys = [(hwid || '') + '|' + ip, 'ip:' + ip];
    for (const k of keys) {
      const e = devBlock.get(k);
      if (e && e.open && (e.hits || 0) >= 2 && Date.now() - e.t < 120e3) return true;
    }
  } catch (_) {}
  return false;
}
let SHARE_DETECT_COUNT = 0;
const ANTI_SHARE = process.env.ANTI_SHARE !== 'false';
function checkKeyShare(key, hwid, ip) {
  if (!ANTI_SHARE || !key) return {
    shared: false
  };
  const now = Date.now();
  const prev = keyUsage.get(key);
  keyUsage.set(key, {
    hwid: hwid || '',
    ip: ip || '',
    t: now
  });
  if (prev && prev.hwid && hwid && prev.hwid !== hwid && now - prev.t < 2 * 3600 * 1e3) {
    SHARE_DETECT_COUNT++;
    adminLog('share-detect', {
      key: maskKey(key),
      hwid: hwid,
      ip: ip,
      prevHwid: prev.hwid,
      prevIp: prev.ip
    });
    return {
      shared: true
    };
  }
  return {
    shared: false
  };
}
const fireUsage = new Map;
let FIRE_ATTACK_COUNT = 0;
function fireRateOk(key) {
  const now = Date.now();
  const arr = (fireUsage.get(key) || []).filter(t => now - t < 3600 * 1e3);
  if (arr.length >= 100) {
    FIRE_ATTACK_COUNT++;
    return false;
  }
  arr.push(now);
  fireUsage.set(key, arr);
  return true;
}
function requireSession(req, res, opts) {
  const token = req.headers['x-session'];
  if (!token) {
    if (opts && opts.legacyLookup && String(req.path || '').endsWith('/answers/lookup')) {
      adminLog('legacy-lookup-no-session', {
        path: req.path,
        ip: getClientIp(req)
      });
      req._sess = null;
      req._token = null;
      return true;
    }
    adminLog('missing-session', {
      path: req.path,
      ip: getClientIp(req)
    });
    res.status(403).json({
      success: false,
      message: 'Thiếu phiên xác thực (F5 trang và nhập lại key) — server không cấp quyền khi chưa có phiên.'
    });
    return false;
  }
  const sess = verifySession(token);
  if (!sess) {
    res.status(403).json({
      success: false,
      message: 'Phiên không hợp lệ hoặc hết hạn'
    });
    return false;
  }
  const {key: key, hwid: hwid} = req.body || {};
  if (sess.k !== key) {
    res.status(403).json({
      success: false,
      message: 'Phiên không khớp key'
    });
    return false;
  }
  if (sess.h !== (hwid || '')) {
    res.status(403).json({
      success: false,
      message: 'Phiên không khớp thiết bị'
    });
    return false;
  }
  if (sess.ip && sess.ip !== getClientIp(req)) {
    adminLog('ip-rotated-soft', {
      oldIp: sess.ip,
      newIp: getClientIp(req),
      path: req.path
    });
  }
  const fph = req.headers['x-fp-hash'];
  if (fph && sess.fp && fph !== sess.fp) {
    adminLog('fp-changed-soft', {
      path: req.path,
      ip: getClientIp(req)
    });
  }
  if (String(req.headers['x-seq'] || '') !== String(sess.seq || '1')) {
    adminLog('seq-mismatch', {
      got: String(req.headers['x-seq'] || ''),
      expect: String(sess.seq || '1'),
      ip: getClientIp(req)
    });
  }
  if (sess.ua && sha256Hex(req.headers['user-agent'] || '').slice(0, 16) !== sess.ua) {
    if (uaIsMobile(req.headers['user-agent'])) {
      adminLog('ua-soft-mobile', {
        path: req.path,
        ip: getClientIp(req)
      });
    } else {
      res.status(403).json({
        success: false,
        message: 'Trình duyệt không khớp phiên (anti-share token)'
      });
      return false;
    }
  }
  req._sess = sess;
  req._token = token;
  return true;
}
function rotateSession(req, payload) {
  if (!req._sess) return payload;
  const old = req._sess;
  const nextSeq = (old.seq || 1) + 1;
  const newTok = signSession(Object.assign({}, old, {
    exp: Date.now() + SESSION_TTL,
    seq: nextSeq
  }));
  payload.next_session = newTok;
  payload.next_seq = nextSeq;
  try { if (payload && typeof payload === 'object') payload._sig = dataSig(payload); } catch (_) {}
  return payload;
}
const SECRET_KEY = process.env.OLM_SECRET_KEY || '1047823200';
const APP_ID = process.env.APP_ID || 'tiep_god_mode_v3';
const _decryptOLMCache = new Map();
function decryptOLM(base64Str) {
  if (!base64Str) return null;
  const ck = crypto.createHash('sha1').update(String(base64Str)).digest('hex').slice(0, 20);
  const hit = _decryptOLMCache.get(ck);
  if (hit !== undefined) return hit;
  const rawBuf = Buffer.from(base64Str, 'base64');
  const candidates = [process.env.OLM_SECRET_KEY, '1047823200'].filter(v => typeof v === 'string' && v.length > 0);
  let lastOut = null;
  for (const candidateKey of candidates) {
    try {
      const keyBuf = Buffer.from(candidateKey, 'utf8');
      const outBuf = Buffer.allocUnsafe(rawBuf.length);
      for (let i = 0; i < rawBuf.length; i++) outBuf[i] = rawBuf[i] ^ keyBuf[i % keyBuf.length];
      const out = outBuf.toString('utf8');
      lastOut = out;
      if (_looksOlmDecoded(out)) break;
    } catch (e) { console.error('[decryptOLM]', e.message); }
  }
  if (_decryptOLMCache.size > 300) _decryptOLMCache.clear();
  _decryptOLMCache.set(ck, lastOut);
  return lastOut;
}
function decryptQuestionItem(item) {
  if (!item || typeof item !== 'object') return item || {};
  const out = Array.isArray(item) ? item.slice() : Object.assign({}, item);
  for (const f of ['content', 'json_content', 'title', 'content_text', 'question', 'stem']) {
    const v = out[f];
    if (typeof v !== 'string' || v.trim().length < 12) continue;
    try {
      const dec = decryptOLM(v);
      if (_looksOlmDecoded(dec)) out[f] = dec;
    } catch (_) {}
  }
  try {
    const opts = out.options || out.choices;
    if (Array.isArray(opts)) opts.forEach(o => {
      if (!o || typeof o !== 'object') return;
      for (const k of ['text', 'content', 'label', 'html', 'answer_text']) {
        if (typeof o[k] === 'string' && o[k].trim().length >= 12) {
          const d = decryptOLM(o[k]);
          if (d && _looksOlmDecoded(d)) o[k] = d;
        }
      }
    });
  } catch (_) {}
  return out;
}
function parseLooseOlmExport(text) {
  if (typeof text !== 'string' || !text.trim()) return [];
  try {
    const j = JSON.parse(text);
    if (Array.isArray(j)) return j;
    if (j && Array.isArray(j.questions)) return j.questions;
  } catch (_) {}
  const field = (name) => {
    const re = new RegExp('"' + name + '"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"', 'g');
    const out = [];
    let m;
    while ((m = re.exec(text))) {
      out.push(m[1]
        .replace(/\\\//g, '/')
        .replace(/\\n/g, '')
        .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, '\\'));
    }
    return out;
  };
  const ids = field('_id'), titles = field('title'), types = field('qType_label'), contents = field('content'), subs = field('subject');
  return contents.map((c, i) => ({ _id: ids[i] || '', title: titles[i] || '', qType_label: types[i] || '', subject: subs[i] || '', content: c }));
}

const _extractCache = new Map();
function extractAnswers(htmlContent) {
  if (typeof htmlContent !== 'string') return [];
  const k = crypto.createHash('sha1').update(htmlContent.slice(0, 60000)).digest('hex').slice(0, 20);
  const hit = _extractCache.get(k);
  if (hit) return hit.slice();
  const r = extractAnswersRaw(htmlContent);
  if (_extractCache.size > 256) _extractCache.clear();
  _extractCache.set(k, r);
  return r.slice();
}
function extractAnswersRaw(htmlContent) {
  if (typeof htmlContent !== 'string' || htmlContent.length > LIMITS.itemText) return [ 'Dữ liệu câu hỏi quá lớn — bỏ qua' ];
  const $ = cheerio.load(htmlContent.slice(0, LIMITS.itemText));
  let answers = [];
  const correctNodes = $('.correctAnswer, li[data-correct="1"], li[data-correct="true"], li[correct="1"]');
  if (correctNodes.length > 0) {
    correctNodes.each((_, el) => {
      const txt = $(el).text().split('||').map(s => s.trim()).filter(Boolean).join(' ➔ ');
      if (txt) answers.push(txt);
    });
    if (answers.length) return answers;
  }
  const fillInNodes = $('input[data-accept], textarea[data-accept], [data-answer], [data-correct="1"], [data-correct="true"]');
  if (fillInNodes.length > 0) {
    fillInNodes.each((_, el) => {
      const v = $(el).attr('data-accept') || $(el).attr('data-answer') || $(el).attr('data-correct') || $(el).text().trim();
      if (v && answers.indexOf(v) === -1) answers.push(v);
    });
    if (answers.length) return answers;
  }
  const dragNodes = $('[class*="dragtext"], [class*="selecttext"]');
  if (dragNodes.length > 0) {
    dragNodes.each((_, el) => {
      const raw = $(el).text().trim();
      const first = raw.split('||').map(s => s.trim()).filter(Boolean)[0];
      if (first && answers.indexOf(first) === -1) answers.push(first);
    });
    if (answers.length) return answers;
  }
  const sortLists = $('ol[class*="sort-list"], ol.sort-list');
  if (sortLists.length > 0) {
    sortLists.each((_, ol) => {
      $(ol).find('li').each((_, li) => {
        const txt = $(li).text().replace(/\s+/g, ' ').trim();
        if (txt && answers.indexOf(txt) === -1) answers.push(txt);
      });
    });
    if (answers.length) return answers;
  }
  let isMatching = false;
  $('li').each((_, li) => {
    const text = $(li).text().trim();
    if (text.includes('||')) {
      isMatching = true;
      const pair = text.split('||').map(s => s.trim()).filter(s => s).join(' ➔ ');
      if (pair && answers.indexOf(pair) === -1) answers.push(pair);
    }
  });
  if (isMatching) return answers;
  return [ 'Không tự động trích xuất được.' ];
}
function _looksOlmDecoded(t) {
  if (!t || t.length < 4) return false;
  if (/<(p|div|ol|ul|li|span|img|b|strong|em|i|h[1-6]|table|input|option|select|br)\b/i.test(t)) return true;
  const st = t.trim();
  return st.startsWith('{') || st.startsWith('[');
}
function decodeOlmRawContent(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return '';
  const s = raw.trim();
  if (s.startsWith('{') || s.startsWith('[')) return s;
  try {
    const x = decryptOLM(s);
    if (_looksOlmDecoded(x)) return x;
  } catch (_) {}
  try {
    const txt = Buffer.from(s, 'base64').toString('utf8');
    if (_looksOlmDecoded(txt)) return txt;
  } catch (_) {}
  return s;
}
function extractJsonContentAnswers(jsonStr) {
  const out = { answers: [], stem: '' };
  if (jsonStr == null) return out;
  let root = null;
  try {
    const j = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
    root = (j && j.root) || j;
  } catch (_) { return out; }
  if (!root || typeof root !== 'object') return out;
  const textOf = (node) => {
    if (!node) return '';
    if (Array.isArray(node.children)) return node.children.map(c => (c && (c.text || c.content || (c.attrs && c.attrs.text))) || '').join(' ');
    return node.text || node.content || (node.attrs && node.attrs.text) || '';
  };
  const looksCorrect = (n) => {
    if (!n || typeof n !== 'object') return false;
    if ([true, 'true', 1].includes(n.correct)) return true;
    if (n.is_correct === true || n.isCorrect === true || n.is_answer === true || n.isAnswer === true || n.answer === true || n.selected === true) return true;
    if (n.attrs && ([true, 'true', 1].includes(n.attrs.correct) || n.attrs.is_correct === true || n.attrs.answer === true)) return true;
    if (Array.isArray(n.marks)) return n.marks.some(m => m && (m.type === 'correct' || m.type === 'answer' || m.type === 'selected' || (m.attrs && ([true, 'true', 1].includes(m.attrs.correct)))));
    return false;
  };
  const listTypes = ['olm-list','quiz-list','singlechoice','multiplechoice','choice','single-choice','multiple-choice','true-false','tf','matching','link-list','fill','fillme','nrq'];
  const walk = (n, d) => {
    if (!n || d > 12 || typeof n !== 'object') return;
    if (n.type === 'paragraph' || n.type === 'heading') {
      const t = String(textOf(n) || '').replace(/\s+/g, ' ').trim();
      if (!out.stem && t.length >= 6 && t.length <= 800) out.stem = t;
    }
    const isList = Array.isArray(n.children) && n.children.length && (listTypes.indexOf(n.type) >= 0 || listTypes.indexOf(n.name) >= 0 || listTypes.indexOf(n.listType) >= 0);
    if (isList) {
      n.children.forEach(li => {
        if (!li) return;
        if (looksCorrect(li)) {
          const t = String(textOf(li) || '').replace(/\s+/g, ' ').trim();
          if (t && out.answers.indexOf(t) === -1) out.answers.push(t);
        }
        if (Array.isArray(li.answer)) li.answer.forEach(a => { if (a != null && String(a).trim() && out.answers.indexOf(String(a)) === -1) out.answers.push(String(a)); });
      });
    }
    if (looksCorrect(n) && !Array.isArray(n.children)) {
      const t = String(textOf(n) || '').replace(/\s+/g, ' ').trim();
      if (t && out.answers.indexOf(t) === -1) out.answers.push(t);
    }
    for (const k of ['children','questions','items','list','answers','options','choices','root','data']) {
      const v = n[k];
      if (Array.isArray(v)) v.forEach(c => walk(c, d + 1));
      else if (v && typeof v === 'object') walk(v, d + 1);
    }
  };
  walk(root, 0);
  out.answers = out.answers.filter(Boolean).slice(0, 12);
  return out;
}
function _stripText(s) { return stripHtmlTags(s == null ? '' : String(s)); }
function _optionText(o) {
  if (o == null) return '';
  if (typeof o === 'string') return _stripText(o);
  if (typeof o === 'object') {
    for (const k of ['text', 'content', 'answer_text', 'label', 'title', 'value', 'html', 'option_text']) {
      if (typeof o[k] === 'string' && o[k].trim()) return _stripText(o[k]);
    }
  }
  return '';
}
function _isCorrectOption(o) {
  return !!(o && typeof o === 'object' && (o.correct === true || o.correct === 'true' || o.correct === 1 || o.is_correct === true || o.isCorrect === true || o.is_answer === true || o.isAnswer === true || o.answer === true || o.selected === true || o.correct_answer === true || o.is_correct === 'true'));
}
function _letterIdx(v) {
  if (typeof v === 'string' && /^[A-Za-z]$/.test(v.trim())) return v.trim().toUpperCase().charCodeAt(0) - 65;
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^\d+$/.test(v.trim())) return parseInt(v.trim(), 10);
  return -1;
}
function extractStructuredAnswers(item) {
  const out = { answers: [], stem: '' };
  if (!item || typeof item !== 'object') return out;
  for (const k of ['stem', 'question', 'question_text', 'content_text', 'title']) {
    if (typeof item[k] === 'string' && item[k].trim().length >= 6) { out.stem = _stripText(item[k]); break; }
  }
  let opts = null;
  for (const k of ['options', 'choices', 'variants', 'selections', 'items', 'list']) {
    if (Array.isArray(item[k]) && item[k].length) { opts = item[k]; break; }
  }
  if (opts) {
    const correct = opts.filter(_isCorrectOption);
    if (correct.length) out.answers = correct.map(_optionText).filter(Boolean);
    if (!out.answers.length) {
      for (const k of ['answer', 'correct', 'correct_answer', 'answer_index', 'correctIndex', 'answer_key', 'right_answer']) {
        const v = item[k];
        if (v == null || v === '') continue;
        if (Array.isArray(v)) {
          const texts = v.map(x => {
            if (typeof x === 'string' && /^[A-Za-z]$/.test(x.trim())) { const i = _letterIdx(x); return (opts[i] ? _optionText(opts[i]) : x.trim()); }
            return _optionText(x);
          }).filter(Boolean);
          if (texts.length) { out.answers = texts; break; }
        } else {
          const idx = _letterIdx(v);
          if (idx >= 0 && idx < opts.length) {
            const t = _optionText(opts[idx]);
            out.answers.push(t || (String.fromCharCode(65 + idx) + '.'));
          } else if (typeof v === 'string' && v.trim()) out.answers.push(_stripText(v));
          break;
        }
      }
    }
  }
  if (!out.answers.length && Array.isArray(item.answers)) {
    const direct = item.answers.map(_optionText).filter(t => t && t !== 'Không tự động trích xuất được.');
    if (direct.length) out.answers = direct;
  }
  return out;
}
function tryParseJsonText(raw) {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s) return null;
  if (s.startsWith('{') || s.startsWith('[')) { try { return JSON.parse(s); } catch (_) {} }
  try { const x = decryptOLM(s); if (x && (x.trim().startsWith('{') || x.trim().startsWith('['))) { try { return JSON.parse(x); } catch (_) {} } } catch (_) {}
  try { const b = Buffer.from(s, 'base64').toString('utf8'); if (b && (b.trim().startsWith('{') || b.trim().startsWith('['))) { try { return JSON.parse(b); } catch (_) {} } } catch (_) {}
  return null;
}
function _answerLooksBad(a) { return !a || a === 'Không tự động trích xuất được.' || a === 'Lỗi giải mã' || a.indexOf('quá lớn') !== -1; }
function _bankCandidateItems(meta) {
  try {
    meta = meta || {};
    const can = canonSubject(meta.subject_name, (meta.exercise_title || '') + ' ' + (meta.id_cate || ''));
    const entries = [];
    if (meta.id_cate && answerBank.get(String(meta.id_cate))) entries.push(answerBank.get(String(meta.id_cate)));
    for (const e of answerBank.values()) {
      if (!e) continue;
      if (can.key && entryCanon(e) === can.key) entries.push(e);
      else if (meta.subject_name && normBankText(e.subject) === normBankText(meta.subject_name)) entries.push(e);
    }
    const items = [], seen = new Set();
    const pushItem = (it, fromExercise) => {
      if (!it || !Array.isArray(it.answers) || !it.answers.some(a => a && !_answerLooksBad(a))) return;
      const k = String(it.qid || it.stem || it.title || '');
      if (!k || seen.has(k)) return;
      it.__fromExercise = !!fromExercise;
      seen.add(k); items.push(it);
    };
    for (const e of entries) {
      const mt = normBankText(meta.exercise_title || '');
      for (const ex of (e.exercises || [])) {
        const et = normBankText(ex.title || '');
        if (!mt || !et || et.includes(mt) || mt.includes(et)) (ex.items || []).forEach(p => pushItem(p, true));
      }
      (e.items || []).forEach(p => pushItem(p, false));
    }
    return items;
  } catch (_) { return []; }
}
function _fillBadAnswersFromBank(meta, processed) {
  try {
    const items = _bankCandidateItems(meta);
    if (!items.length) return false;
    let filled = 0;
    for (const p of processed || []) {
      const alreadyGood = Array.isArray(p.answers) && p.answers.some(a => !_answerLooksBad(a));
      if (alreadyGood) continue;
      const qn = normBankText(p.stem || p.title || '');
      let best = null, bestScore = 0;
      for (const it of items) {
        const tn = normBankText(it.stem || it.title || '');
        if (!tn || !qn) continue;
        const toks = qn.split(/[^\p{L}\p{N}]+/u).filter(x => x.length >= 3);
        let sc = 0;
        toks.forEach(x => { if (tn.includes(x)) sc++; });
        sc = sc / Math.max(1, toks.length);
        if (sc > bestScore) { bestScore = sc; best = it; }
      }
      const _subject = String(meta && meta.subject_name || '').toLowerCase();
      const threshold = /văn|ngữ văn|literature/.test(_subject) ? 0.10 : 0.18;
      if (best && bestScore >= threshold) {
        const ans = (best.answers || []).filter(a => !_answerLooksBad(a)).slice(0, 8);
        if (ans.length) { p.answers = ans; filled++; }
      }
    }
    return filled > 0;
  } catch (_) { return false; }
}
function _fillByIndexFromBank(meta, processed) {
  try {
    const allItems = _bankCandidateItems(meta).filter(it => Array.isArray(it.answers) && it.answers.some(a => !_answerLooksBad(a)));
    const exerciseItems = allItems.filter(it => it.__fromExercise);
    const items = exerciseItems.length ? exerciseItems : allItems;
    if (!items.length || !Array.isArray(processed) || !processed.length) return false;
    if (processed.length < items.length * 0.6) return false;
    const sorted = items.slice().sort((a, b) => Number(a.index || 0) - Number(b.index || 0));
    let filled = 0;
    processed.forEach((p, i) => {
      const alreadyGood = Array.isArray(p.answers) && p.answers.some(a => !_answerLooksBad(a));
      if (alreadyGood) return;
      const bank = sorted[i] || sorted[sorted.length - 1];
      if (!bank || !Array.isArray(bank.answers)) return;
      if (i > sorted.length - 1 && bank.index != null && Math.abs(Number(bank.index) - (i + 1)) > 1) return;
      const ans = bank.answers.filter(a => !_answerLooksBad(a)).slice(0, 8);
      if (ans.length) { p.answers = ans; filled++; }
    });
    return filled > 0;
  } catch (_) { return false; }
}
function _bankAnswersForMeta(meta, wantedCount) {
  try {
    const all = _bankCandidateItems(meta).filter(it => Array.isArray(it.answers) && it.answers.some(a => !_answerLooksBad(a)));
    const exercise = all.filter(it => it.__fromExercise);
    const pool = exercise.length ? exercise : all;
    if (!pool.length) return [];
    const sorted = pool.slice().sort((a, b) => Number(a.index || 0) - Number(b.index || 0));
    const n = Math.max(1, Math.min(Number(wantedCount) || sorted.length, sorted.length));
    return Array.from({ length: n }, (_, i) => {
      const it = sorted[i];
      return {
        index: i + 1,
        qid: it.qid || it.id || null,
        title: it.title || '',
        stem: it.stem || '',
        answers: (it.answers || []).filter(a => !_answerLooksBad(a)).slice(0, 8)
      };
    }).filter(p => p.answers.length);
  } catch (_) { return []; }
}
function _fillLargeBatchFromBank(meta, processed) {
  try {
    if (!Array.isArray(processed) || processed.length < 25) return 0;
    const items = _bankCandidateItems(meta).filter(it => Array.isArray(it.answers) && it.answers.some(a => !_answerLooksBad(a)));
    if (!items.length) return 0;
    const sorted = items.slice().sort((a, b) => Number(a.index || 0) - Number(b.index || 0));
    let filled = 0;
    processed.forEach((p, i) => {
      const good = Array.isArray(p.answers) && p.answers.some(a => !_answerLooksBad(a));
      if (good) return;
      const bank = sorted[i] || sorted[sorted.length - 1];
      if (!bank || !Array.isArray(bank.answers)) return;
      const ans = bank.answers.filter(a => !_answerLooksBad(a)).slice(0, 8);
      if (ans.length) { p.answers = ans; filled += 1; }
    });
    return filled;
  } catch (_) { return 0; }
}
function _fillFuzzyStemFromBank(meta, processed) {
  try {
    if (!Array.isArray(processed) || !processed.length) return 0;
    const pool = [];
    const pushPool = (it) => { if (it && Array.isArray(it.answers) && it.answers.some(a => !_answerLooksBad(a))) pool.push(it); };
    for (const entry of answerBank.values()) {
      (entry && entry.items || []).forEach(pushPool);
      ((entry && entry.exercises) || []).forEach(ex => ((ex && ex.items) || []).forEach(pushPool));
    }
    if (!pool.length) return 0;
    const subject = String((meta && meta.subject_name) || '').toLowerCase();
    const threshold = /văn|ngữ văn|literature|sử|địa|sinh|hóa|lý|toán/.test(subject) ? 0.12 : 0.22;
    let filled = 0;
    for (const p of processed) {
      if (Array.isArray(p.answers) && p.answers.some(a => !_answerLooksBad(a))) continue;
      const qn = normBankText(p.stem || p.title || '');
      if (qn.length < 6) continue;
      const toks = qn.split(/[^\p{L}\p{N}]+/u).filter(x => x.length >= 3);
      if (!toks.length) continue;
      let best = null, bestScore = 0;
      for (const it of pool) {
        const tn = normBankText(it.stem || it.title || '');
        if (!tn) continue;
        let sc = 0;
        for (const x of toks) if (tn.includes(x)) sc++;
        sc = sc / toks.length;
        if (sc > bestScore) { bestScore = sc; best = it; }
      }
      if (best && bestScore >= threshold) {
        const ans = best.answers.filter(a => !_answerLooksBad(a)).slice(0, 8);
        if (ans.length) { p.answers = ans; filled++; }
      }
    }
    return filled;
  } catch (_) { return 0; }
}
function extractAnswersFromItem(item) {
  const out = { answers: [], stem: '' };
  if (!item || typeof item !== 'object') return out;
  let jr = null;
  if (typeof item.json_content === 'string') jr = extractJsonContentAnswers(item.json_content);
  else if (item.json_content && typeof item.json_content === 'object') jr = extractJsonContentAnswers(JSON.stringify(item.json_content));
  if (!jr || !jr.answers.length) {
    const j = tryParseJsonText(typeof item.json_content === 'string' ? item.json_content : '');
    if (j) { jr = extractJsonContentAnswers(JSON.stringify(j)); }
  }
  if (jr && jr.answers.length) { out.answers = jr.answers; out.stem = jr.stem; }
  if (!out.answers.length) {
    const st = extractStructuredAnswers(item);
    if (st.answers.length) { out.answers = st.answers; if (!out.stem) out.stem = st.stem; }
  }
  const rawContent = typeof item.content === 'string' ? item.content : (item.content && typeof item.content === 'object' ? JSON.stringify(item.content) : '');
  if (rawContent && !out.answers.length) {
    const htmlB64 = decodeOlmRawContent(rawContent);
    let ha = extractAnswers(htmlB64);
    if (!ha.some(_answerLooksBad) && ha.length) { out.answers = ha; }
    else {
      const x = decryptOLM(rawContent);
      if (x) {
        const hx = extractAnswers(x);
        if (!hx.some(_answerLooksBad) && hx.length) out.answers = hx;
      }
    }
  }
  if (!out.stem && rawContent) {
    const rawHtml = decodeOlmRawContent(rawContent);
    out.stem = extractQuestionStem(item, rawHtml);
  }
  if (!out.answers.length) {
    try {
      for (const field of ['json_content', 'content']) {
        const cand = item && typeof item[field] === 'string' ? item[field] : '';
        if (!cand.trim()) continue;
        const dec = decryptOLM(cand);
        if (!dec) continue;
        const hx = extractAnswers(dec);
        if (!hx.some(_answerLooksBad) && hx.length) { out.answers = hx; break; }
      }
    } catch (_) {}
  }
  if (!out.answers.length) {
    try {
      const infos = findCorrectInfo(item);
      const opts = Array.isArray(item.options) ? item.options : (Array.isArray(item.choices) ? item.choices : null);
      (infos || []).forEach(info => {
        if (!info) return;
        if (info.isText && Array.isArray(info.ans)) { out.answers = out.answers.concat(info.ans.map(_stripText)); return; }
        if (info.type === 13 && Array.isArray(info.ans)) { out.answers.push(info.ans.map(a => (a === '1' || a === 1 || a === true) ? 'Đúng' : 'Sai').join(' / ')); return; }
        if (Array.isArray(info.ans)) info.ans.forEach(a => {
          const idx = _letterIdx(a);
          if (opts && idx >= 0 && idx < opts.length) { const t = _optionText(opts[idx]); if (t) out.answers.push(t); else out.answers.push(String.fromCharCode(65 + idx) + '.'); }
          else if (a != null && String(a).trim()) out.answers.push(String(a));
        });
      });
    } catch (_) {}
  }
  return out;
}
function stripHtmlTags(s) {
  try {
    return String(s == null ? '' : s)
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/gi, ' ')
      .replace(/&amp;/gi, '&')
      .replace(/&quot;/gi, '"')
      .replace(/&#\d+;/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  } catch (_) { return String(s || ''); }
}
function extractQuestionStem(item, htmlContent) {
  try {
    if (item) {
      for (const k of ['stem', 'question', 'question_text', 'content_text', 'title']) {
        if (typeof item[k] === 'string' && item[k].trim().length >= 6) return safeStr(stripHtmlTags(item[k]), 600);
      }
      if (item.json_content) {
        const jc = typeof item.json_content === 'string' ? item.json_content : JSON.stringify(item.json_content);
        if (jc.trim().startsWith('{') || jc.trim().startsWith('[')) {
          try {
            const j = JSON.parse(jc);
            let best = '';
            const walkJ = (n, d) => {
              if (!n || d > 5 || typeof n !== 'object') return;
              for (const k of ['title', 'question', 'question_text', 'stem', 'content_text', 'text']) {
                const v = n[k];
                if (typeof v === 'string') { const clean = stripHtmlTags(v); if (clean.length > best.length && clean.length >= 6 && clean.length <= 800) best = clean; }
              }
              for (const k of ['content', 'json_content', 'children', 'questions', 'items', 'root']) {
                if (Array.isArray(n[k])) n[k].forEach(c => walkJ(c, d + 1));
                else if (n[k] && typeof n[k] === 'object') walkJ(n[k], d + 1);
              }
            };
            walkJ(j, 0);
            if (best) return safeStr(best, 600);
          } catch (_) {}
        }
      }
    }
    if (typeof htmlContent !== 'string' || !htmlContent.trim()) return '';
    const raw = htmlContent.slice(0, LIMITS.itemText);
    const t0 = raw.trim();
    if (t0.startsWith('{') || t0.startsWith('[')) {
      try {
        const j = JSON.parse(t0);
        let best = '';
        const walk = (n, d) => {
          if (!n || d > 4 || typeof n !== 'object') return;
          for (const k of ['title', 'question', 'question_text', 'stem', 'content_text', 'text', 'name', 'content']) {
            const v = n[k];
            if (typeof v === 'string') {
              const clean = stripHtmlTags(v);
              if (clean.length > best.length && clean.length <= 800 && !/^(data-accept|true|false)$/i.test(clean)) best = clean;
            }
          }
          for (const k of ['content', 'json_content', 'children', 'questions', 'items', 'data', 'list', 'root']) {
            if (Array.isArray(n[k])) n[k].forEach(c => walk(c, d + 1));
            else if (n[k] && typeof n[k] === 'object') walk(n[k], d + 1);
          }
        };
        walk(j, 0);
        if (best) return safeStr(best, 600);
      } catch (_) {}
    }
    const $ = cheerio.load(raw);
    let best = '';
    $('[class*="question-content"],[class*="q-content"],[class*="stem"],[class*="question__content"],.question-text,.content-main,[class*="exam-question"]').each((_, el) => {
      const t = stripHtmlTags($(el).text());
      if (t.length > best.length && t.length <= 800) best = t;
    });
    if (best) return safeStr(best, 600);
    const parts = [];
    $('p, li, .quiz-content, .q-title, .title').each((_, el) => {
      const t = stripHtmlTags($(el).text());
      if (t.length >= 8 && t.length <= 500) parts.push(t);
    });
    if (parts.length) return safeStr(parts.join(' '), 600);
  } catch (_) {}
  return '';
}
const ANSFILE_SECTIONS = [ 'fc', 'tf', 'dg', 'nrq' ];
const ANSFILE_SECTION_ALIAS = { fc: 'fc', ff: 'fc', tf: 'tf', dg: 'dg', nrq: 'nrq', rnq: 'nrq' };
function normalizeAnsFile(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
  const out = {};
  let any = false;
  for (const rawKey of Object.keys(o)) {
    const canon = ANSFILE_SECTION_ALIAS[String(rawKey).toLowerCase()];
    const v = o[rawKey];
    if (canon && v && typeof v === 'object' && !Array.isArray(v)) { out[canon] = v; any = true; }
  }
  return any ? out : null;
}
function _ansfileLooksGood(o) {
  return !!normalizeAnsFile(o);
}
function decodeAnsFilePayload(raw) {
  if (raw == null) return null;
  let str = typeof raw === 'string' ? raw : JSON.stringify(raw);
  str = String(str).trim();
  if (!str) return null;
  const tryParse = (s) => { try { return JSON.parse(s); } catch (_) { return null; } };
  const accept = (v) => normalizeAnsFile(v);
  let obj = tryParse(str);
  if (accept(obj)) return normalizeAnsFile(obj);
  if (obj && typeof obj === 'object') {
    for (const k of [ 'data', 'content', 'answer_file', 'file', 'payload', 'ans', 'answers', 'result', 'body', 'sections', 'sections_data', 'groups', 'exercise', 'quiz' ]) {
      const v = obj[k];
      if (typeof v === 'string' && v.trim()) { const inner = decodeAnsFilePayload(v); if (inner) return inner; }
      else if (v && typeof v === 'object') { const inner = decodeAnsFilePayload(JSON.stringify(v)); if (inner) return inner; }
    }
  }
  const xorRaw = decryptOLM(str);
  if (xorRaw) { const jx = tryParse(xorRaw); if (accept(jx)) return normalizeAnsFile(jx); }
  try {
    const b64dec = Buffer.from(str, 'base64').toString('utf8');
    const j2 = tryParse(b64dec);
    if (accept(j2)) return normalizeAnsFile(j2);
    const xorB64 = decryptOLM(b64dec);
    if (xorB64) { const j3 = tryParse(xorB64); if (accept(j3)) return normalizeAnsFile(j3); }
  } catch (_) {}
  try {
    const tokens = str.match(/[A-Za-z0-9+/=_-]{40,}/g) || [];
    for (const tk of tokens.sort((a, b) => b.length - a.length)) {
      const inner = decodeAnsFilePayload(tk);
      if (inner) return inner;
    }
  } catch (_) {}
  return null;
}
function sectionCountsOf(decoded) {
  const out = {};
  ANSFILE_SECTIONS.forEach(k => { out[k] = decoded && decoded[k] && typeof decoded[k] === 'object' ? Object.keys(decoded[k]).length : 0; });
  return out;
}
function buildAnsFileItems(decoded) {
  const items = [];
  const LETTERS = [ 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H' ];
  let seq = 0;
  const pushEntry = (section, key, entry) => {
    if (!entry || typeof entry !== 'object') return;
    const ans = Array.isArray(entry.answer) ? entry.answer : [];
    const score = typeof entry.score === 'number' ? entry.score : (ans.length ? 1 : 0);
    seq += 1;
    const base = {
      index: seq,
      qid: String(section) + '_' + String(key),
      id: String(key),
      section: section,
      title: 'Câu ' + key,
      stem: '',
      score: score
    };
    if (section === 'fc') {
      const idxs = ans.map(v => parseInt(v, 10)).filter(n => Number.isFinite(n));
      const count = Math.max(4, ...idxs.map(n => n + 1));
      const labels = idxs.map(n => LETTERS[n] || ('#' + (n + 1)));
      items.push(Object.assign({}, base, { answers: labels, raw: { type: 1, ans: idxs.map(String), count: count, score: score, label: labels } }));
    } else if (section === 'tf') {
      const flags = ans.map(v => (v === 1 || v === '1' || v === true) ? '1' : '0');
      items.push(Object.assign({}, base, { answers: flags.map(f => f === '1' ? 'Đúng' : 'Sai'), raw: { type: 13, ans: flags, count: flags.length, score: score } }));
    } else if (section === 'dg') {
      items.push(Object.assign({}, base, { answers: ans.map(v => String(v)), raw: { type: 6, ans: ans.map((_, i) => String(i)), count: Math.max(2, ans.length), score: score, given: ans.map(v => String(v)) } }));
    } else if (section === 'nrq') {
      items.push(Object.assign({}, base, { answers: ans.map(v => String(v)), raw: { type: 4, ans: ans.map((_, i) => String(i)), count: ans.length || 1, score: score, isText: true } }));
    }
  };
  ANSFILE_SECTIONS.forEach(sec => {
    const map = decoded[sec];
    if (map && typeof map === 'object') {
      Object.keys(map).sort((a, b) => (parseInt(a, 10) || 0) - (parseInt(b, 10) || 0)).forEach(k => pushEntry(sec, k, map[k]));
    }
  });
  return items;
}
function synthesizeQuestionsFromAnswers(items) {
  const out = [];
  (items || []).forEach((it, idx) => {
    const raw = it && it.raw;
    if (!raw) return;
    const id = it.qid || it.id || ('syn_' + (idx + 1));
    const score = typeof raw.score === 'number' ? raw.score : 1;
    const base = { id: String(id), score: score };
    if (raw.type === 13) {
      base.q_type = 13;
      base.json_content = JSON.stringify({ type: 'olm-list', name: 'true-false', children: (raw.ans || []).map(v => ({ correct: v === '1' || v === 1 || v === true })) });
    } else if (raw.type === 6) {
      const n = Math.max(2, raw.count || (raw.ans || []).length || 2);
      base.q_type = 6;
      base.json_content = JSON.stringify({ type: 'olm-list', name: 'link-list', listType: 'matching', children: Array.from({ length: n }, (_, oi) => ({ idx: oi })) });
    } else if (raw.type === 4) {
      base.q_type = 11;
      base.type = 'fillme-input';
      base.content = String((raw.ans && raw.ans[0]) || '');
    } else {
      const count = Math.max(4, raw.count || 4);
      const chosen = new Set((raw.ans || []).map(a => parseInt(a, 10)).filter(n => Number.isFinite(n)));
      base.q_type = 1;
      base.json_content = JSON.stringify({ type: 'olm-list', name: 'choice', children: Array.from({ length: count }, (_, oi) => ({ correct: chosen.has(oi) })) });
    }
    out.push(base);
  });
  return out;
}
function _bankAnswerList(items) {
  const out = [];
  (items || []).forEach((it, idx) => {
    if (!it || typeof it !== 'object') return;
    const ansRaw = Array.isArray(it.ans) ? it.ans : (Array.isArray(it.answers) ? it.answers : []);
    const ans = ansRaw.map(a => (a && typeof a === 'object' && a.text != null) ? a.text : a)
      .map(String).filter(a => a && a !== 'Không tự động trích xuất được.' && a !== 'Lỗi giải mã' && a !== 'Dữ liệu câu hỏi quá lớn — bỏ qua');
    if (!ans.length) return;
    out.push({
      idx: (it.i != null ? it.i : it.index != null ? it.index : it.order != null ? it.order : idx),
      qid: it.qid || it.id || null,
      type: it.type || (it.raw && it.raw.type) || 0,
      count: it.count || (it.raw && it.raw.count) || 0,
      ans: ans,
      title: it.title || '',
      stem: it.stem || '',
      raw: it.raw || null
    });
  });
  return out;
}
function buildParams(sq) {
  const count = sq.count || 4;
  if (sq.type === 6) {
    const orderArr = Array.from(Array(Math.max(count, 15)), (_, k) => k);
    return {
      js: '',
      order_l: orderArr,
      order_r: orderArr
    };
  }
  return {
    js: '',
    order: Array.from(Array(count), (_, k) => k)
  };
}
function findCorrectInfo(node) {
  const results = [];
  function traverse(n, depth) {
    depth = depth || 0;
    if (!n || depth > 30) return;
    const subQ_ID = n.id || n._id || (n.props ? n.props.id : null);
    const _contentIsText = typeof n.content === 'string';
    if ((n.type === 'fillme-input' && n.content) || (_contentIsText && n.content.includes('data-accept='))) {
      if (_contentIsText && n.content.includes('data-accept=')) {
        const regex = /data-accept="([^"]+)"/g;
        let match;
        while ((match = regex.exec(n.content)) !== null) results.push({
          type: 4,
          ans: [ match[1] ],
          count: 1,
          skill: n.id_skill,
          subId: subQ_ID || 'raw_' + Math.random(),
          isText: true
        });
      } else if (_contentIsText) {
        results.push({
          type: 4,
          ans: [ n.content ],
          count: 1,
          skill: n.id_skill,
          subId: subQ_ID,
          isText: true
        });
      }
      return;
    }
    if (n.type === 'olm-list' || Array.isArray(n.children) && n.children.length > 0) {
      const options = Array.isArray(n.children) ? n.children : null;
      if (options && (n.name === 'true-false' || n.listType === 'true-false')) {
        results.push({
          type: 13,
          ans: options.map(o => o.correct == true || o.correct === 'true' || o.correct == 1 ? '1' : '0'),
          count: options.length,
          skill: n.id_skill,
          subId: subQ_ID
        });
        return;
      }
      if (options && (n.name === 'link-list' || n.listType === 'matching')) {
        results.push({
          type: 6,
          ans: options.map((_, idx) => idx.toString()),
          count: options.length,
          skill: n.id_skill,
          subId: subQ_ID
        });
        return;
      }
      if (options && options.some(c => c.correct !== undefined)) {
        const trueIndex = options.findIndex(o => o.correct == true || o.correct === 'true' || o.correct == 1);
        results.push({
          type: 1,
          ans: [ (trueIndex === -1 ? 0 : trueIndex).toString() ],
          count: options.length,
          skill: n.id_skill,
          subId: subQ_ID
        });
        return;
      }
    }
    if (Array.isArray(n.children)) n.children.forEach(c => traverse(c, depth + 1)); else if (Array.isArray(n.questions)) n.questions.forEach(c => traverse(c, depth + 1)); else if (Array.isArray(n.items)) n.items.forEach(c => traverse(c, depth + 1)); else if (Array.isArray(n.list)) n.list.forEach(c => traverse(c, depth + 1)); else if (n.root) traverse(n.root, depth + 1);
  }
  let contentToParse = node.json_content || node.content;
  if (typeof contentToParse === 'string' && !contentToParse.trim().startsWith('{') && !contentToParse.trim().startsWith('[')) {
    const decoded = decryptOLM(contentToParse);
    if (decoded) contentToParse = decoded;
  }
  try {
    traverse(typeof contentToParse === 'string' ? JSON.parse(contentToParse) : contentToParse);
  } catch (_) {
    traverse(node);
  }
  if (results.length === 0 && node._bankCorrect && Array.isArray(node._bankCorrect.ans) && node._bankCorrect.ans.length) {
    const b = node._bankCorrect;
    const bSub = node.id || node._id || 'bank';
    const letters = b.ans.map(a => String(a).trim().toUpperCase()).filter(a => /^[A-H]$/.test(a));
    const nums = b.ans.map(a => parseInt(a, 10)).filter(n => Number.isFinite(n));
    if (b.type === 13) {
      results.push({ type: 13, ans: b.ans.map(a => /đúng|true|^1$/i.test(String(a)) ? '1' : '0'), count: b.ans.length, skill: node.id_skill, subId: bSub });
    } else if (b.type === 6) {
      results.push({ type: 6, ans: nums.map(String), count: Math.max(2, nums.length || 2), skill: node.id_skill, subId: bSub });
    } else if (letters.length) {
      results.push({ type: 1, ans: letters.map(l => String('ABCDEFGH'.indexOf(l))), count: b.count || 4, skill: node.id_skill, subId: bSub });
    } else if (b.type === 1 && nums.length) {
      results.push({ type: 1, ans: nums.map(String), count: b.count || 4, skill: node.id_skill, subId: bSub });
    } else {
      results.push({ type: 4, ans: b.ans.map(String), count: b.ans.length, skill: node.id_skill, subId: bSub, isText: true });
    }
  }
  if (results.length === 0) results.push({
    type: 1,
    ans: [ '0' ],
    count: 4,
    skill: null,
    subId: null
  });
  return results;
}
function _wrongAnsForFire(sq) {
  const t = sq && sq.type;
  if (t === 4) return [ '' ];
  if (t === 13) return (sq.ans || []).map(a => (a === '1' || a === 1 || a === true) ? '0' : '1');
  if (t === 6) {
    const n = Math.max(sq.count || (sq.ans || []).length || 2, 2);
    return (sq.ans || []).map((_, idx) => String((idx + 1) % n));
  }
  const c = parseInt(sq.ans && sq.ans[0], 10);
  const n2 = Math.max(sq.count || 4, 2);
  return [ String((isNaN(c) ? 0 : c + 1) % n2) ];
}
function buildFirePayload({raw_questions: raw_questions, meta: meta, video_length: video_length}, mode, timeStr, grade, targetScore) {
  const timeParts = (timeStr || '10.00').split('.');
  const userMins = parseInt(timeParts[0]) || 0;
  let userSecsStr = timeParts[1] || '0';
  if (userSecsStr.length === 1) userSecsStr += '0';
  const userSecs = parseInt(userSecsStr.substring(0, 2)) || 0;
  let calcSeconds = Math.max(30, Math.min(3600, (userMins * 60) + userSecs));
  if (calcSeconds < 30) calcSeconds = 120;
  const totalPackages = raw_questions.length;
  const tgtScore = Math.min(10, Math.max(7, parseFloat(targetScore) || 10));
  const tgtRatio = tgtScore / 10;
  const tgtCorrectCount = Math.round(totalPackages * tgtRatio);
  const wrongSet = new Set();
  for (let wi = tgtCorrectCount; wi < totalPackages; wi++) wrongSet.add(wi);
  const isExam = mode === 'exam', isVideo = mode === 'video';
  const now = Math.floor(Date.now() / 1e3);
  let totalSeconds, timeInit;
  totalSeconds = calcSeconds;
  timeInit = now - totalSeconds;
  const params = new URLSearchParams;
  const fakeLog = [];
  let max_tn_score = 0, tn_score_calc = 0, tl_max_calc = 0;
  raw_questions.forEach((q, i) => {
    const subQuestions = findCorrectInfo(q);
    const sub_count = subQuestions.length;
    const is_tl = q.q_type == 18 || q.type == 18 || q.q_type == 11;
    let final_score = sub_count;
    if (q.score !== undefined && q.score !== null && q.score !== '') final_score = parseFloat(q.score); else if (q.point !== undefined && q.point !== null && q.point !== '') final_score = parseFloat(q.point);
    const makeWrong = tgtScore < 10 && wrongSet.has(i);
    const _isEssayQ = q.q_type == 18 || q.type == 18 || q.q_type == 11;
    if (!isVideo) {
      params.append('quiz_list[]', q.id || q._id);
      params.append(`score_list[${q.id || q._id}]`, (makeWrong && !_isEssayQ) ? '0' : final_score);
    }
    let skillIDs = [ ...new Set(subQuestions.map(sq => sq.skill).filter(s => s != null)) ];
    if (!isVideo) skillIDs.forEach(s => params.append('correct_skill[]', s));
    if (isVideo || isExam) {
      if (is_tl && isExam) {
        tl_max_calc += final_score;
        fakeLog.push({
          answer: JSON.stringify([ 'Học sinh đã làm phần tự luận trên máy.' ]),
          label: [ '' ],
          params: '{"js":"","order":[0]}',
          correct_skill: [],
          wrong_skill: [],
          type: [ 18 ],
          result: [ 0 ],
          idq: parseInt(q.id || q._id),
          score: final_score,
          chk: 0
        });
      } else {
        max_tn_score += final_score;
        if (!makeWrong) tn_score_calc += final_score;
        const ans_list = [], type_list = [], prs_list = [], resArr = [], mresult = [], listIdq = [], lbl_list = [];
        for (let j = 0; j < sub_count; j++) {
          const sq = subQuestions[j];
          if (makeWrong) {
            if (sq.type === 4) ans_list.push(JSON.stringify([ '' ]));
            else if (sq.type === 13) ans_list.push(JSON.stringify(sq.ans.map(a => a === '1' ? '0' : '1')));
            else if (sq.type === 6) ans_list.push(JSON.stringify(sq.ans.map((_, idx) => ((idx + 1) % Math.max(sq.count, 1)).toString())));
            else ans_list.push(JSON.stringify(((parseInt(sq.ans[0] || '0') + 1) % (sq.count || 4)).toString()));
          } else {
            if (sq.type === 4 || sq.type === 13 || sq.type === 6) ans_list.push(JSON.stringify(sq.ans)); else ans_list.push(JSON.stringify(sq.ans[0] || '0'));
          }
          type_list.push(sq.type || 1);
          prs_list.push(JSON.stringify(buildParams(sq)));
          resArr.push(makeWrong ? 0 : 1);
          mresult.push(makeWrong ? [ 0 ] : [ 1 ]);
          listIdq.push(sq.subId && sq.subId.toString().length > 5 ? sq.subId : `q${j}`);
          let lbl = '';
          if (!makeWrong && sq.ans.length === 1 && !isNaN(sq.ans[0]) && sq.type !== 4 && sq.type !== 13) lbl = [ 'A', 'B', 'C', 'D', 'E' ][parseInt(sq.ans[0])] || '';
          lbl_list.push(lbl);
        }
        const logItem = {
          answer: JSON.stringify(ans_list),
          label: sub_count === 1 ? lbl_list : [],
          labels: lbl_list,
          params: sub_count === 1 ? prs_list[0] : JSON.stringify({
            js: '',
            prs: prs_list,
            order: Array.from(Array(sub_count).keys())
          }),
          correct_skill: makeWrong ? [] : skillIDs,
          wrong_skill: makeWrong ? skillIDs : [],
          type: type_list,
          result: resArr,
          mresult: mresult,
          idq: parseInt(q.id || q._id),
          score: makeWrong ? 0 : final_score
        };
        if (isExam) {
          logItem.chk = makeWrong ? 0 : 1;
          if (sub_count > 1) logItem.list_idq = listIdq;
        }
        if (isVideo) {
          logItem.marker = q.marker || i + 1;
          logItem.id = (q.id || q._id).toString();
        }
        fakeLog.push(logItem);
      }
    } else {
      const q_params_arr = [], a_params_arr = [];
      subQuestions.forEach(sq => {
        q_params_arr.push(JSON.stringify(buildParams(sq)));
        a_params_arr.push(JSON.stringify(makeWrong ? _wrongAnsForFire(sq) : sq.ans));
      });
      fakeLog.push({
        q_params: JSON.stringify(q_params_arr),
        a_params: JSON.stringify(a_params_arr),
        result: makeWrong ? 0 : 1,
        correct: makeWrong ? 0 : 1,
        wrong: makeWrong ? 1 : 0,
        a_index: i,
        time_spent: Math.max(5, Math.round((totalSeconds / Math.max(1, totalPackages)) * (0.55 + Math.random() * 0.8)))
      });
    }
  });
  params.append('id_cate', meta.id_cate);
  params.append('id_courseware', meta.id_courseware || meta.id_cate);
  params.append('id_user', meta.id_user);
  params.append('id_grade', grade || meta.id_grade || '10');
  if (meta.id_school) params.append('id_school', meta.id_school);
  if (meta.id_group) params.append('id_group', meta.id_group);
  params.append('type_vip', '530');
  params.append('time_stored', '0');
  params.append('date_end', now);
  params.append('data_log', JSON.stringify(fakeLog));
  if (isVideo) {
    const vl = video_length || 900;
    params.append('type', '5');
    params.append('type_exam', '0');
    params.append('total_time', vl);
    params.append('current_time', vl);
    params.append('time_spent', totalSeconds + 2);
    params.append('score_10', tgtScore.toString());
    params.append('totalq', totalPackages);
    params.append('score', tn_score_calc);
    params.append('max_score', max_tn_score);
    params.append('answered', totalPackages);
    params.append('correct', tgtCorrectCount);
    params.append('count_problems', totalPackages);
    params.append('percent', Math.round(tgtScore * 10).toString());
    params.append('pscore', tgtScore.toString());
    params.append('score_status', tgtScore.toString());
    const vLog = {
      [timeInit]: 'start',
      [timeInit + 1]: 'start',
      [timeInit + 10]: 'reload'
    };
    params.append('log', JSON.stringify(vLog));
  } else if (isExam) {
    params.append('time_init', timeInit);
    params.append('time_spent', totalSeconds);
    params.append('total_time', totalSeconds);
    params.append('current_time', totalSeconds);
    params.append('score', tn_score_calc);
    params.append('max_score', max_tn_score + tl_max_calc);
    params.append('tn_score', tn_score_calc);
    params.append('type_exam', '1');
    params.append('correct', tn_score_calc);
    params.append('wrong', max_tn_score - tn_score_calc);
    params.append('name_user', '');
    params.append('tl_score', '0');
    params.append('times', '0');
    params.append('iframe', 'false');
    let curT = timeInit + Math.floor(totalSeconds * .1);
    const totalQs = raw_questions.length;
    const usableTime = Math.max(10, totalSeconds - Math.floor(totalSeconds * .1) - 10);
    const baseInterval = usableTime / (totalQs || 1);
    for (let c = 0; c < totalQs; c++) {
      curT += Math.floor(baseInterval * (.7 + Math.random() * .6));
      if (curT >= timeInit + totalSeconds) curT = timeInit + totalSeconds - 2;
      params.append(`choose_log[${c}][ind]`, c);
      params.append(`choose_log[${c}][t]`, Math.floor(curT));
      params.append(`choose_log[${c}][l]`, c + 1);
    }
  } else {
    params.append('time_init', timeInit);
    params.append('time_spent', totalSeconds);
    params.append('time_elapsed', totalSeconds);
    params.append('total_time', totalSeconds);
    params.append('current_time', totalSeconds);
    params.append('score', Math.round(tgtScore * 10).toString());
    params.append('score_10', tgtScore.toString());
    params.append('star', Math.round(tgtScore * 2).toString());
    params.append('theta', '0');
    params.append('max_score', '100');
    params.append('answered', totalPackages);
    params.append('correct', tgtCorrectCount);
    params.append('wrong', totalPackages - tgtCorrectCount);
    params.append('missed', '0');
    params.append('count_problems', totalPackages);
    params.append('type', '3');
    params.append('type_exam', '0');
    const pLog = {
      [timeInit]: 'start',
      [timeInit + 1]: 'start'
    };
    params.append('log', JSON.stringify(pLog));
  }
  params.append('count_redo', '0');
  params.append('ended', '1');
  params.append('save_star', '1');
  return params.toString();
}
function buildFireSummary(rawQuestions, mode) {
  const items = (rawQuestions || []).map((q, i) => {
    let answers = [];
    try {
      const subs = findCorrectInfo(q);
      answers = subs.flatMap(sq => {
        if (sq.type === 1) {
          const lbl = [ 'A', 'B', 'C', 'D', 'E' ][parseInt(sq.ans && sq.ans[0], 10)];
          return lbl ? [ lbl ] : [];
        }
        return (sq.ans || []).map(String);
      });
    } catch (_) {}
    return {
      i: i + 1,
      id: q.id || q._id || null,
      answers: answers
    };
  });
  return {
    count: (rawQuestions || []).length,
    mode: mode || 'practice',
    items: items
  };
}
const _kvVerifyCache = new Map();
const KV_OK_TTL = 120e3;
const KV_FAIL_TTL = 15e3;
const KV_GRACE_TTL = 10 * 60e3;
function proxyVerify(key, hwid, olmUser, meta) {
  const ck = String(key || '') + '|' + String(hwid || '') + '|' + String(olmUser || '');
  const now = Date.now();
  const hit = _kvVerifyCache.get(ck);
  const _fresh = !!(meta && meta.fresh); 
  if (!_fresh && hit && hit.exp > now && hit.res && hit.res.success) return Promise.resolve(hit.res);
  return _proxyVerifyRaw(key, hwid, olmUser, meta).then(res => {
    try {
      if (res && res.success) {
        _kvVerifyCache.set(ck, { res: res, exp: now + KV_OK_TTL, savedAt: now });
      } else if (res && res.infraError) {
        if (hit && hit.res && hit.res.success && now - (hit.savedAt || 0) < KV_GRACE_TTL) return hit.res;
        const ttl = KV_FAIL_TTL;
        _kvVerifyCache.set(ck, { res: res, exp: now + ttl, savedAt: hit ? hit.savedAt : now });
      } else {
        _kvVerifyCache.set(ck, { res: res, exp: now + KV_FAIL_TTL, savedAt: now });
      }
    } catch (_) {}
    return res;
  });
}
function kvExpired(kv) {
  if (!kv) return false;
  const e = kv.expires_at;
  if (e == null || e === '') return false;
  let n = typeof e === 'number' ? e : Date.parse(String(e));
  if (isNaN(n) || n <= 0) return false;
  if (n < 1e12) n = n * 1000;
  return n < Date.now();
}
function rejectExpired(req, res, kv, label) {
  adminLog('key-expired', { ip: getClientIp(req), hwid: req.body && req.body.hwid, key: maskKey(req.body && req.body.key), label: label });
  res.status(401).json({ success: false, expired: true, revoked: true, reason: 'key_expired', message: 'Key đã hết hạn — liên hệ admin để cấp/gia hạn key mới.', announce: getAnnouncePayload() });
  return true;
}
function infraSoft(res, kv, route) {
  adminLog('kv-infra-soft-' + route, { message: (kv && kv.message) || '' });
  res.json({
    success: false,
    infraError: true,
    message: (kv && kv.message) || 'Mạng/KeyVault tạm bận — tự thử lại sau (không phải sai key, không phải ban).'
  });
  return true;
}
function _kvVerifyOnce(postData, timeoutMs) {
  return new Promise(resolve => {
    const opts = {
      hostname: 'keyvault-vn.onrender.com',
      port: 443,
      path: '/api/verify',
      method: 'POST',
      agent: kvKeepAgent,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData)
      },
      timeout: timeoutMs
    };
    const req = https.request(opts, res => {
      let raw = '';
      res.on('data', c => raw += c);
      res.on('end', () => {
        if (res.statusCode !== 200) return resolve({
          success: false,
          infraError: res.statusCode === 502 || res.statusCode === 503 || res.statusCode === 504,
          rateLimited: res.statusCode === 429,
          httpStatus: res.statusCode,
          _retryable: res.statusCode === 502 || res.statusCode === 503 || res.statusCode === 504,
          message: `KeyVault lỗi HTTP ${res.statusCode}: ${raw.slice(0, 120) || 'không phản hồi'}`
        });
        try {
          const kv = JSON.parse(raw);
          resolve({
            success: kv.success !== undefined ? !!kv.success : !!kv.valid,
            infraError: false,
            message: kv.message || kv.reason || (kv.valid === false ? 'Key không hợp lệ (KeyVault từ chối)' : ''),
            type: kv.type || kv.plan || kv.level || '',
            expires_at: kv.expires_at || kv.exp || kv.expire || ''
          });
        } catch (_) {
          resolve({ success: false, infraError: true, _retryable: true, message: `KeyVault trả về không phải JSON (có thể đang khởi động): ${raw.slice(0, 80)}` });
        }
      });
    });
    req.on('error', e => resolve({ success: false, infraError: true, _retryable: true, message: 'Lỗi kết nối KeyVault: ' + e.message }));
    req.on('timeout', () => { req.destroy(); resolve({ success: false, infraError: true, _retryable: true, message: 'KeyVault timeout (server đang ngủ — thử lại)' }); });
    req.write(postData);
    req.end();
  });
}
function _proxyVerifyRaw(key, hwid, olmUser, meta) {
  const postData = JSON.stringify(Object.assign({
    key: key,
    app: APP_ID,
    device: hwid || 'unknown',
    olm_user: olmUser || ''
  }, meta || {}));
  return _kvVerifyOnce(postData, 4500).then(r1 => {
    if (r1 && r1._retryable) return _kvVerifyOnce(postData, 3500).then(r2 => r2 || r1);
    return r1;
  });
}
const kvBlockedIps = new Set();
let kvIpsCacheUntil = 0;
function kvPostJson(path, payload, cb) {
  try {
    const body = JSON.stringify(payload || {});
    const r = https.request({ hostname: 'keyvault-vn.onrender.com', port: 443, path: path, method: 'POST', agent: kvKeepAgent, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }, timeout: 5e3 }, function (res) {
      let raw = '';
      res.on('data', function (c) { raw += c; });
      res.on('end', function () { try { cb && cb(null, { status: res.statusCode }); } catch (_) {} });
    });
    r.on('error', function (e) { try { cb && cb(e); } catch (_) {} });
    r.on('timeout', function () { r.destroy(); try { cb && cb(new Error('timeout')); } catch (_) {} });
    r.write(body);
    r.end();
  } catch (_) {}
}
function kvReportDevice(data) {
  try { kvPostJson('/api/device-report', Object.assign({ app: APP_ID, ts: Date.now() }, data || {}), function () {}); } catch (_) {}
}
function kvSyncBannedIps() {
  if (Date.now() < kvIpsCacheUntil) return;
  kvIpsCacheUntil = Date.now() + 60e3;
  const paths = [ '/api/banned-ips', '/api/blocked-ips', '/api/kv/blocked-ips' ];
  let idx = 0;
  function tryNext() {
    if (idx >= paths.length) return;
    const path = paths[idx++];
    const r = https.request({ hostname: 'keyvault-vn.onrender.com', port: 443, path: path, method: 'GET', agent: kvKeepAgent, timeout: 3500 }, function (res) {
      let raw = '';
      res.on('data', function (c) { raw += c; });
      res.on('end', function () {
        try {
          const j = JSON.parse(raw);
          const arr = Array.isArray(j) ? j : (j.ips || j.bannedIps || j.blocked || j.list || (j.data && j.data.ips) || []);
          if (Array.isArray(arr)) {
            kvBlockedIps.clear();
            arr.forEach(function (x) { const ip = String(x && (x.ip || x) || '').trim(); if (validIpFmt(ip)) kvBlockedIps.add(ip); });
            adminLog('kv-ipsync', { count: kvBlockedIps.size });
          }
        } catch (_) {}
      });
    });
    r.on('error', function () { tryNext(); });
    r.on('timeout', function () { r.destroy(); tryNext(); });
    r.end();
  }
  tryNext();
}
setInterval(kvSyncBannedIps, 60e3).unref();
try { kvSyncBannedIps(); } catch (_) {}
app.get('/', (_req, res) => res.json({
  ok: true,
  t: Date.now()
}));
app.get(API_PREFIX + '/ping', (req, res) => {
  const ip = getClientIp(req);
  if (!isLoopbackIp(ip) && !rateLimit('ping:' + ip, 20, 6e4)) {
    return res.status(429).json({ error: 'Too many requests' });
  }
  const bPing = getBanRecord(ip, req.headers['x-hwid'] || null);
  if (bPing) {
    return res.status(403).json({
      ok: false,
      banned: true,
      revoked: true,
      blocked: true,
      reason: bPing.reason || '',
      t: Date.now()
    });
  }
  res.json({ ok: true, t: Date.now(), announce: getAnnouncePayload() });
});
app.get('/loader-key.json', (req, res) => {
  try { adminLog('legacy-loader-key-probe', { ip: getClientIp(req), ua: String(req.headers['user-agent'] || '').slice(0, 80) }); } catch (_) {}
  res.status(404).json({ ok: false, error: 'Not found' });
});
const LOADER_CLIENT_TOKEN = (function () { return "8974dc5c" + "2a2e39e91499106d5b13de730fc79242" + "0c9abfd4"; })();
function loaderClientBlockReason(req) {
  const mode = String(req.headers['sec-fetch-mode'] || '').toLowerCase();
  const dest = String(req.headers['sec-fetch-dest'] || '').toLowerCase();
  const accept = String(req.headers['accept'] || '').toLowerCase();
  if (mode === 'navigate') return 'browser_navigate';
  if (dest === 'document') return 'browser_document';
  if (accept.includes('text/html') && !accept.includes('application/json')) return 'browser_html_accept';
  const uaOk = isLegitLoaderUA(req.headers['user-agent']) && !isBadUA(req.headers['user-agent']);
  const tok = String(req.headers['x-tl-loader'] || '');
  if (tok.length !== LOADER_CLIENT_TOKEN.length) return uaOk ? null : 'loader_token_len';
  if (!crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(LOADER_CLIENT_TOKEN))) return uaOk ? null : 'loader_token_bad';
  return null;
}
function isLegitLoaderUA(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  if (!ua) return false;
  if (/webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|sdk_gphone|emulator|genymotion|bluestacks|noxplayer|ldplayer|memuplayer|mumuplayer/i.test(ua)) return false;
  // Android: mọi trình duyệt di động thật; JS fetch/Gm_xhr vẫn nhận seal mã hoá.
  const androidMobile = /android/.test(ua) && /mobile|firefox|focus|fxios|chrome|safari|wv|webview/i.test(ua);
  // iOS: iPhone/iPad/iPod thật; Focus/Firefox/CriOS và Safari thường đều qua được.
  const iosMobile = /iphone|ipad|ipod/.test(ua) && !/(xamarin|flutter|node-fetch|undici|axios|python)/.test(ua) && !ua.includes('java/');
  return androidMobile || iosMobile;
}
const __loaderProbeMap = new Map();
function __loaderProbePrune() {
  try { const now = Date.now(); for (const [k, e] of __loaderProbeMap) if (!e || now - e.last > 30 * 60e3) __loaderProbeMap.delete(k); } catch (_) {}
}
function loaderProbeHit(req, label) {
  try {
    const ip = getClientIp(req); if (isLoopbackIp(ip)) return null;
    const uaHash = crypto.createHash('sha1').update(String(req.headers['user-agent'] || '').slice(0, 200)).digest('hex').slice(0, 12);
    const key = ip + '|' + uaHash; const now = Date.now();
    let e = __loaderProbeMap.get(key);
    if (!e) { e = { first: now, last: now, hits: [], labels: new Set() }; __loaderProbeMap.set(key, e); }
    e.last = now; e.hits.push(now); e.labels.add(label);
    while (e.hits.length && now - e.hits[0] > 10 * 6e4) e.hits.shift();
    if (__loaderProbeMap.size > 5000) __loaderProbePrune();
    if (label === 'hooks') return 'analyzer-dump-v3: goi /loader.hooks.js ngoai loader hop le';
    const recent = e.hits.filter(t => now - t < 90e3).length;
    if (recent >= 3 && e.labels.has('hooks')) return 'analyzer-dump-v3: quet payload/key/hooks don dap';
    return null;
  } catch (_) { return null; }
}
function loaderAnalyzerBlock(req, res, label, jsonMode) {
  const ip = getClientIp(req);
  try { addBan(ip, null, 'Phat hien dumper TL Loader Analyzer Dump v3 — ' + label, '', 'auto'); } catch (_) {}
  adminLog('loader-analyzer-ban', { ip: ip, label: label, ua: String(req.headers['user-agent'] || '').slice(0, 80) });
  if (jsonMode) return res.status(404).json({ ok: false, error: 'Not found' });
  return res.status(404).send('// not found');
}
function __v48LoaderTokenOk(req) {
  try {
    const tok = String(req.headers['x-tl-loader'] || '');
    if (tok.length !== LOADER_CLIENT_TOKEN.length) return false;
    return crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(LOADER_CLIENT_TOKEN));
  } catch (_) { return false; }
}
function __v48CrossSiteFetch(req) {
  try {
    if (__v48LoaderTokenOk(req)) return false;
    if (isLegitLoaderUA(req.headers['user-agent']) && !isBadUA(req.headers['user-agent'])) return false;
    const sfSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    const sfMode = String(req.headers['sec-fetch-mode'] || '').toLowerCase();
    if (sfSite === 'cross-site' && ['cors', 'no-cors', 'navigate'].indexOf(sfMode) >= 0) return true;
  } catch (_) {}
  return false;
}
function __v48CrossSiteBlock(req, res, label, jsonMode) {
  const ip = getClientIp(req);
  adminLog('loader-crosssite-fetch', { ip: ip, label: label, sfSite: String(req.headers['sec-fetch-site'] || ''), sfMode: String(req.headers['sec-fetch-mode'] || '') });
  try { addBan(ip, null, 'analyzer-dump-v3: page fetch doc seal endpoint ' + label, '', 'auto'); } catch (_) {}
  if (jsonMode) return res.status(404).json({ ok: false, error: 'Not found' });
  return res.status(404).send('// not found');
}
function loaderGate404(res, req, label, jsonMode) {
  try { adminLog('loader-gate-404', { ip: getClientIp(req), path: label, reason: loaderClientBlockReason(req), ua: String(req.headers['user-agent'] || '').slice(0, 60) }); } catch (_) {}
  if (jsonMode) return res.status(404).json({ ok: false, error: 'Not found' });
  return res.status(404).send('// not found');
}
async function serveLoaderPayload(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.payload.js', false);
    if (!isLegitLoaderUA(req.headers['user-agent'])) return loaderGate404(res, req, 'loader.payload.js', false);
    const __probe = loaderProbeHit(req, 'payload');
    if (__probe) return loaderAnalyzerBlock(req, res, 'loader.payload.js', false);
    if (__v48CrossSiteFetch(req)) return __v48CrossSiteBlock(req, res, 'payload', false);
  }
  const ip = getClientIp(req);
  const _hw = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hw)) {
    try { adminLog('payload-denied-banned', { ip: ip, hwid: _hw }); } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldrpl:' + ip, 30, 6e4)) return res.status(429).send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) {
    try { adminLog('badua-block', { ip: ip, path: 'loader.payload.js', ua: String(req.headers['user-agent'] || '').slice(0, 60) }); } catch (_) {}
    return res.status(404).send('// not found');
  }
  const p = await guardProxyInfo(ip);
  if (HARD_DC_BAN && p.risk === 'high' && p.isDC && p.isVPN && !trustedCarrierMobile(p)) {
    try { addBan(ip, null, 'IP datacenter/proxy kéo loader.payload.js (HARD_DC_BAN v11)', '', 'auto'); } catch (_) {}
    try { adminLog('dc-ban', { ip: ip, path: 'loader.payload.js', org: p.org || '' }); } catch (_) {}
    return res.status(404).send('// not found');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hw)) {
    try { adminLog('vm-smart-block', { ip: ip, path: 'loader.payload.js', ua: String(req.headers['user-agent'] || '').slice(0, 60) }); } catch (_) {}
    return res.status(404).send('// not found');
  }
  if (!SCRIPT_UNLOCK) {
    try { adminLog('script-off-payload', { ip: ip }); } catch (_) {}
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({ ok: false, scriptOff: true, reason: 'disabled_by_admin' });
  }
  if (!LOADER_SEAL) {
    try { adminLog('payload-maintenance', { ip: ip }); } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  try { adminLog('loader-seal-served', { ip: ip, sealB64: LOADER_SEAL.d.length }); } catch (_) {}
  const __plEtag = '"p' + crypto.createHash('sha1').update(String(LOADER_SEAL.d || '')).digest('hex').slice(0, 18) + '"';
  res.setHeader('ETag', __plEtag);
  if (req.headers['if-none-match'] === __plEtag) { res.status(304); return res.end(); }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,Content-Type,Accept');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.json({ ok: true, v: 'a256gcm', seal: { iv: LOADER_SEAL.iv, d: LOADER_SEAL.d } });
}
async function serveLoaderSessionKey(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.session-key.json', true);
    if (!isLegitLoaderUA(req.headers['user-agent'])) return loaderGate404(res, req, 'loader.session-key.json', true);
    const __probe = loaderProbeHit(req, 'key');
    if (__probe) return loaderAnalyzerBlock(req, res, 'loader.session-key.json', true);
    if (__v48CrossSiteFetch(req)) return __v48CrossSiteBlock(req, res, 'key', true);
  }
  const ip = getClientIp(req);
  const _hw = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hw)) {
    try { adminLog('session-key-denied-banned', { ip: ip, hwid: _hw }); } catch (_) {}
    return res.status(403).json({ ok: false, reason: 'banned' });
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldrk:' + ip, 20, 6e4)) return res.status(429).json({ ok: false, error: 'rate_limited' });
  if (isBadUA(req.headers['user-agent'])) {
    try { adminLog('badua-block', { ip: ip, path: 'loader.session-key.json', ua: String(req.headers['user-agent'] || '').slice(0, 60) }); } catch (_) {}
    return res.status(404).json({ error: 'Not found' });
  }
  const p = await guardProxyInfo(ip);
  if (HARD_DC_BAN && p.risk === 'high' && p.isDC && p.isVPN && !trustedCarrierMobile(p)) {
    try { addBan(ip, null, 'IP datacenter/proxy kéo loader.session-key.json (HARD_DC_BAN v11)', '', 'auto'); } catch (_) {}
    try { adminLog('dc-ban', { ip: ip, path: 'loader.session-key.json', org: p.org || '' }); } catch (_) {}
    return res.status(404).json({ error: 'Not found' });
  }
  if (!SCRIPT_UNLOCK) {
    try { adminLog('script-off-session-key', { ip: ip }); } catch (_) {}
    res.setHeader('Cache-Control', 'no-store');
    return res.status(404).json({ ok: false, scriptOff: true, reason: 'disabled_by_admin' });
  }
  try { adminLog('loader-session-key-served', { ip: ip }); } catch (_) {}
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*'); 
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,Content-Type,Accept');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.json({ ok: true, seal: wrapLoaderKey(req.headers['user-agent'] || ''), t: Date.now() });
}
async function serveLoaderHooks(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.hooks.js', true);
    if (!isLegitLoaderUA(req.headers['user-agent'])) return loaderGate404(res, req, 'loader.hooks.js', true);
    const __hooksLegitProbe = __v48LoaderTokenOk(req) || (isLegitLoaderUA(req.headers['user-agent']) && !isBadUA(req.headers['user-agent']));
    const __probe = __hooksLegitProbe ? null : loaderProbeHit(req, 'hooks');
    if (__probe) return loaderAnalyzerBlock(req, res, 'loader.hooks.js', true);
    if (__v48CrossSiteFetch(req)) return __v48CrossSiteBlock(req, res, 'hooks', true);
  }
  const ip = getClientIp(req);
  const _hw = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hw)) {
    try { adminLog('hooks-denied-banned', { ip: ip, hwid: _hw }); } catch (_) {}
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({ ok: false, error: 'revoked' });
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldrhk:' + ip, 30, 6e4)) return res.status(429).json({ ok: false, error: 'rate_limited' });
  if (isBadUA(req.headers['user-agent'])) {
    try { adminLog('badua-block', { ip: ip, path: 'loader.hooks.js', ua: String(req.headers['user-agent'] || '').slice(0, 60) }); } catch (_) {}
    return res.status(404).json({ ok: false, error: 'Not found' });
  }
  const p = await guardProxyInfo(ip);
  if (HARD_DC_BAN && p.risk === 'high' && p.isDC && p.isVPN && !trustedCarrierMobile(p)) {
    try { addBan(ip, null, 'IP datacenter/proxy kéo loader.hooks.js (HARD_DC_BAN v11)', '', 'auto'); } catch (_) {}
    try { adminLog('dc-ban', { ip: ip, path: 'loader.hooks.js', org: p.org || '' }); } catch (_) {}
    return res.status(404).json({ ok: false, error: 'Not found' });
  }
  if (!SCRIPT_UNLOCK) return res.status(200).json({ ok: false, scriptOff: true, error: 'disabled_by_admin' });
  if (!isLoopbackIp(ip)) {
    const __hooksLegit = __v48LoaderTokenOk(req) || (isLegitLoaderUA(req.headers['user-agent']) && !isBadUA(req.headers['user-agent']));
    if (!__hooksLegit) {
      try { adminLog('hooks-blocked-external', { ip: ip, ua: String(req.headers['user-agent'] || '').slice(0, 80) }); } catch (_) {}
      return res.status(404).json({ ok: false, error: 'Not found' });
    }
    try { adminLog('hooks-external-legit', { ip: ip, ua: String(req.headers['user-agent'] || '').slice(0, 80) }); } catch (_) {}
  }
  if (!HOOKS_SEAL) {
    try { adminLog('hooks-maintenance', { ip: ip }); } catch (_) {}
    return res.status(200).json({ ok: false, error: 'maintenance' });
  }
  try { adminLog('loader-hooks-served', { ip: ip, sealB64: HOOKS_SEAL.d.length }); } catch (_) {}
  const __hkEtag = '"h' + crypto.createHash('sha1').update(String(HOOKS_SEAL.d || '')).digest('hex').slice(0, 18) + '"';
  res.setHeader('ETag', __hkEtag);
  if (req.headers['if-none-match'] === __hkEtag) { res.status(304); return res.end(); }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,Content-Type,Accept');
  res.json({ ok: true, v: 'a256gcm', seal: { iv: HOOKS_SEAL.iv, d: HOOKS_SEAL.d } });
}
app.get('/loader.payload.js', serveLoaderPayload);
app.get(API_PREFIX + '/loader.payload.js', serveLoaderPayload);
app.get('/loader.session-key.json', serveLoaderSessionKey);
app.get(API_PREFIX + '/loader.session-key.json', serveLoaderSessionKey);
app.get('/loader.hooks.js', serveLoaderHooks);
app.get(API_PREFIX + '/loader.hooks.js', serveLoaderHooks);
app.get([API_PREFIX + '/bootstrap.js', '/bootstrap.js'], async (req, res) => {
  const ip = getClientIp(req);
  const _hwBoot = req.headers['x-hwid'] || null;
  const banRec = getBanRecord(ip, _hwBoot);
  if (banRec) {
    adminLog('bootstrap-denied-banned', { ip: ip, hwid: _hwBoot, reason: banRec.reason || '' });
    res.status(403).json({
      ok: false,
      revoked: true,
      banned: true,
      blocked: true,
      permanent: true,
      reason: banRec.reason || 'banned',
      message: 'Thiết bị/IP đang bị admin khoá — server ngừng giao script và đã xoá dữ liệu chức năng trên máy. Chỉ admin mở khoá trong panel mới dùng lại được.'
    });
    return;
  }
  if (!isLoopbackIp(ip) && !rateLimit('boot:' + ip, 60, 6e4)) return res.status(429).json({
    error: 'Too many requests'
  });
  if (isBadUA(req.headers['user-agent'])) {
    adminLog('badua-block', {
      ip: ip,
      path: 'bootstrap.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    return res.status(404).json({
      error: 'Not found'
    });
  }
  const pBoot = await guardProxyInfo(ip);
  if (HARD_DC_BAN && pBoot.risk === 'high' && pBoot.isDC && pBoot.isVPN && !trustedCarrierMobile(pBoot)) {
    addBan(ip, null, 'IP datacenter/proxy keo bootstrap.js (HARD_DC_BAN v11) — ' + (pBoot.org || ''), '');
    adminLog('dc-ban', {
      ip: ip,
      path: 'bootstrap.js',
      org: pBoot.org || ''
    });
    return res.status(404).json({
      error: 'Not found'
    });
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hwBoot)) {
    adminLog('vm-smart-block', {
      ip: ip,
      path: 'bootstrap.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      isDC: !!pBoot.isDC
    });
    return res.status(404).json({
      error: 'Not found'
    });
  }
  if (!SCRIPT_UNLOCK) {
    adminLog('script-off-bootstrap', { ip: ip, ua: String(req.headers['user-agent'] || '').slice(0, 60) });
    return res.json({ ok: false, scriptOff: true, v: CONNECTOR_MODULE_VERSION, payload: null, reason: 'disabled_by_admin' });
  }
  try {
    const src = renderShellSrc(req);
    const bootChk = compileCheckJs(src, 'shell-bootstrap');
    if (!bootChk.ok) {
      adminLog('bootstrap-invalid', { error: bootChk.error, bytes: src.length });
      return res.status(503).json({ ok: false, error: 'maintenance' });
    }
    const payload = bootstrapEncrypt(src);
    adminLog('bootstrap', {
      ip: ip,
      ua: String(req.headers['user-agent'] || '').slice(0, 80),
      bytes: src.length
    });
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      v: CONNECTOR_MODULE_VERSION,
      payload: payload
    });
  } catch (err) {
    console.error('[/bootstrap.js]', err);
    res.status(500).json({
      ok: false,
      error: 'Server error'
    });
  }
});
app.get(API_PREFIX + '/kv-payload.js', async (req, res) => {
  const ip = getClientIp(req);
  const _hwKvp = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hwKvp)) {
    adminLog('kvp-denied-banned', { ip: ip, hwid: _hwKvp });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('kvp:' + ip, 40, 6e4)) return res.status(429).send('/* too many requests */');
  if (isBadUA(req.headers['user-agent'])) {
    adminLog('badua-block', {
      ip: ip,
      path: 'kv-payload.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    return res.status(404).send('/* not found */');
  }
  const pKvp = await guardProxyInfo(ip);
  if (HARD_DC_BAN && pKvp.risk === 'high' && pKvp.isDC && pKvp.isVPN && !trustedCarrierMobile(pKvp)) {
    addBan(ip, null, 'IP datacenter/proxy keo kv-payload.js (HARD_DC_BAN v11) — ' + (pKvp.org || ''), '', 'auto');
    adminLog('dc-ban', {
      ip: ip,
      path: 'kv-payload.js',
      org: pKvp.org || ''
    });
    return res.status(404).send('/* not found */');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hwKvp)) {
    adminLog('vm-smart-block', {
      ip: ip,
      path: 'kv-payload.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      isDC: !!pKvp.isDC
    });
    return res.status(404).send('/* not found */');
  }
  if (!SCRIPT_UNLOCK) {
    try { adminLog('script-off-kv-payload', { ip: ip }); } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(SCRIPT_OFF_STUB_SRC);
  }
  try {
    adminLog('kv-payload-served', {
      ip: ip,
      ua: String(req.headers['user-agent'] || '').slice(0, 80)
    });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(buildKvPayloadSrc(req));
  } catch (err) {
    console.error('[/kv-payload.js]', err);
    res.status(500).send('/* server error */');
  }
});
app.get(API_PREFIX + '/logo', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  try { Promise.resolve(ensureKvLoaded()).catch(() => {}); } catch (_) {}
  if (adminLogo && adminLogo.dataUrl) {
    const ts = Math.floor(Date.now() / 1000);
    const pkg = _logoEnc(adminLogo.dataUrl);
    return res.json({ success: true, iv: pkg.iv, ct: pkg.ct, tag: pkg.tag, mime: adminLogo.mime || 'image/png', updatedAt: adminLogo.updatedAt || 0, name: adminLogo.name || '', ts: ts });
  }
  res.status(404).json({ success: false, message: 'no_logo', ts: Math.floor(Date.now() / 1000) });
});
app.get([API_PREFIX + '/loader.user.js', '/loader.user.js'], async (req, res) => {
  const ip = getClientIp(req);
  const _hwLdr = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hwLdr)) {
    adminLog('loader-denied-banned', { ip: ip, hwid: _hwLdr });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldr:' + ip, 30, 6e4)) return res.status(429).send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) {
    adminLog('badua-block', {
      ip: ip,
      path: 'loader.user.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    return res.status(404).send('// not found');
  }
  const pLdr = await guardProxyInfo(ip);
  if (HARD_DC_BAN && pLdr.risk === 'high' && pLdr.isDC && pLdr.isVPN && !trustedCarrierMobile(pLdr)) {
    addBan(ip, null, 'IP datacenter/proxy keo loader.user.js (HARD_DC_BAN v11) — ' + (pLdr.org || ''), '', 'auto');
    adminLog('dc-ban', {
      ip: ip,
      path: 'loader.user.js',
      org: pLdr.org || ''
    });
    return res.status(404).send('// not found');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hwLdr)) {
    adminLog('vm-smart-block', {
      ip: ip,
      path: 'loader.user.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      isDC: !!pLdr.isDC
    });
    return res.status(404).send('// not found');
  }
  if (!SCRIPT_UNLOCK) {
    try { adminLog('script-off-loader-user', { ip: ip, ua: String(req.headers['user-agent'] || '').slice(0, 60) }); } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(SCRIPT_OFF_STUB_SRC);
  }
  try {
    adminLog('loader-served', {
      ip: ip,
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      source: CUSTOM_USER_SCRIPT ? 'custom-uploaded' : 'boot-loader'
    });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    
    
    if (CUSTOM_USER_SCRIPT) {
      res.setHeader('X-Custom-Script', '1');
      res.setHeader('X-Custom-Bytes', String(CUSTOM_SCRIPT_META.bytes || CUSTOM_USER_SCRIPT.length));
      return res.send(CUSTOM_USER_SCRIPT);
    }
    res.send(LOADER_BOOT_SRC);
  } catch (err) {
    console.error('[/loader.user.js]', err);
    res.status(500).send('// server error');
  }
});

app.get('/loader.custom.user.js', (req, res) => {
  const ipC = getClientIp(req);
  if (getBanRecord(ipC, req.headers['x-hwid'] || null)) return res.status(200).send(REVOKE_STUB_SRC);
  if (!isLoopbackIp(ipC) && !rateLimit('custjs:' + ipC, 40, 6e4)) return res.status(429).send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) return res.status(404).send('// not found');
  if (!SCRIPT_UNLOCK) return res.status(200).send(SCRIPT_OFF_STUB_SRC);
  if (!CUSTOM_USER_SCRIPT) return res.status(404).send('// custom userscript not uploaded yet');
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('X-Custom-Script', '1');
  res.send(CUSTOM_USER_SCRIPT);
});
app.post(API_PREFIX + '/olm-check', (req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('olmc:' + ip, 30, 6e4)) return res.status(429).json({
    banned: false
  });
  const olm_user = safeStr(req.body && req.body.olm_user || '', LIMITS.user);
  const ob = checkOlmBan(olm_user);
  if (ob) {
    adminLog('olm-ban-check', {
      olm_user: normOlm(olm_user),
      ip: ip,
      reason: ob.reason
    });
    return res.json({
      banned: true,
      permanent: ob.permanent,
      remain: ob.remain || '',
      reason: ob.reason,
      message: 'Tai khoan OLM ' + String(olm_user || '') + ' da bi BAN' + (ob.permanent ? ' VINH VIEN' : ' (con ' + ob.remain + ')') + '. Ly do: ' + ob.reason
    });
  }
  res.json({
    banned: false
  });
});
app.post(API_PREFIX + '/ui-theme', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'ui-theme')) return;
  try {
  const { key: key, hwid: hwid, theme: theme } = req.body || {};
  if (!key || !hwid) return res.status(400).json({ success: false, message: 'Thiếu key/hwid' });
  if (!validKey(key)) return res.status(400).json({ success: false, message: "Định dạng key không hợp lệ" });
  if (!validHwid(hwid)) return res.status(400).json({ success: false, message: "Định dạng thiết bị (hwid) không hợp lệ" });
  const themeStr = safeStr(theme, 40);
  if (!UI_THEME_LIST.includes(themeStr)) return res.status(400).json({ success: false, message: 'Màu giao diện không hợp lệ' });
  if (!rateLimit('uitheme:' + ip + '|' + hwid, 30, 6e4)) return res.status(429).json({ success: false, message: 'Quá nhiều yêu cầu' });
  const kvT = await proxyVerify(key, hwid);
  if (!kvT.success) {
    if (kvT.infraError) return infraSoft(res, kvT, 'ui-theme');
    return res.status(401).json({ success: false, message: 'Key không hợp lệ' });
  }
  if (uiThemeStore.size > 500) {
    const oldHwid = uiThemeStore.keys().next().value;
    if (oldHwid) uiThemeStore.delete(oldHwid);
  }
  uiThemeStore.set(String(hwid), themeStr);
  adminLog('ui-theme', { hwid: hwid, theme: themeStr, ip: ip, success: true });
  let payload = null;
  const sessTok = req.headers['x-session'];
  if (sessTok) {
    const sv = verifySession(sessTok);
    if (sv && sv.k === key && sv.h === (hwid || '')) {
      payload = encryptAnswers({ theme: themeStr, colors: THEME_OVERRIDES[themeStr] || null }, sessTok);
    }
  }
  const out = { success: true, ui_theme: themeStr };
  if (payload) out.payload = payload;
  res.json(out);
  } catch (err) {
    console.error('[/ui-theme]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
app.post(API_PREFIX + '/support/stats', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'support-stats')) return;
  try {
  const b = req.body || {};
  const key = String(b.key || '').trim();
  const hwid = String(b.hwid || '').trim();
  if (!validKey(key) || !validHwid(hwid)) return res.status(400).json({ success: false, message: 'Thiếu key/hwid hợp lệ' });
  if (!rateLimit('sup:' + ip + '|' + hwid, 30, 6e4)) return res.status(429).json({ success: false, message: 'Quá nhiều yêu cầu' });
  const kv = await proxyVerify(key, hwid, String(b.olm_user || ''));
  if (!kv.success) return res.status(401).json({ success: false, message: 'Key không hợp lệ' });
  const olmKey = String(b.olm_user || '').trim().toLowerCase() || ('hw:' + hwid);
  let rec = supportStats.get(olmKey) || { stars: null, coins: null, updatedAt: 0 };
  if (String(b.action || '') === 'set') {
    if (b.stars !== undefined && b.stars !== null && b.stars !== '') {
      const n = Math.max(0, Math.min(999999, parseInt(b.stars, 10) || 0));
      rec.stars = n;
    }
    if (b.coins !== undefined && b.coins !== null && b.coins !== '') {
      const n2 = Math.max(0, Math.min(999999, parseInt(b.coins, 10) || 0));
      rec.coins = n2;
    }
    rec.updatedAt = Date.now();
    supportStats.set(olmKey, rec);
    saveSupportStats();
    adminLog('support-stats', { olm: olmKey, stars: rec.stars, coins: rec.coins, ip: ip });
  }
  res.json({ success: true, stars: rec.stars, coins: rec.coins, updatedAt: rec.updatedAt, olm: olmKey });
  } catch (err) {
    console.error('[/support/stats]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
app.post(API_PREFIX + '/verify', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'verify')) return;
  if (siteGateBlock(req, res, 'verify')) return;
  try {
  if (await strongDeviceGate(req, res, 'verify')) return;
  if (!rateLimit('verify:' + ip + '|' + (req.body && req.body.hwid || ''), 20, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu'
  });
  let {key: key, hwid: hwid, olm_user: olm_user} = req.body || {};
  if (!key) return res.status(400).json({
    success: false,
    message: 'Missing key'
  });
  if (!validKey(key)) return res.status(400).json({
    success: false,
    message: 'Định dạng key không hợp lệ'
  });
  if (hwid && !validHwid(hwid)) return res.status(400).json({
    success: false,
    message: 'Định dạng thiết bị (hwid) không hợp lệ'
  });
  key = String(key).trim();
  olm_user = safeStr(olm_user, LIMITS.user);
  const _obV = checkOlmBan(olm_user);
  if (_obV) {
    adminLog('olm-ban-verify', {
      olm_user: normOlm(olm_user),
      hwid: hwid,
      ip: ip,
      reason: _obV.reason,
      permanent: _obV.permanent
    });
    return res.status(403).json({
      success: false,
      olmBanned: true,
      permanent: _obV.permanent,
      remain: _obV.remain || '',
      message: 'Tai khoan OLM ' + String(olm_user || '') + ' da bi BAN' + (_obV.permanent ? ' VINH VIEN' : ' (con ' + _obV.remain + ')') + '. Ly do: ' + _obV.reason
    });
  }
  const shV = checkKeyShare(key, hwid, ip);
  if (shV.shared) {
    if (realMobileReq(req, hwid)) adminLog('share-soft-mobile', {
      key: maskKey(key),
      hwid: hwid,
      ip: ip,
      route: 'verify'
    }); else return res.status(403).json({
      success: false,
      message: 'Key đang được dùng trên nhiều thiết bị (anti-share)'
    });
  }
  const result = await proxyVerify(key, hwid, olm_user, { ip: ip, ua: String(req.headers['user-agent'] || ''), device_name: deviceNameOf(hwid), route: 'verify' });
  if (!result.success) {
    if (result.infraError) {
      adminLog('kv-infra-soft', { key: maskKey(key), hwid: hwid, ip: ip, message: result.message || '' });
    } else if (realMobileReq(req, hwid)) {
      adminLog('verify-fail-mobile-soft', { key: maskKey(key), hwid: hwid, ip: ip, message: result.message || '' });
    } else if (recordKeyFail(ip) && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, null, 'brute-force key (>=10 sai/10 phut)', '', 'auto');
  } else resetKeyFail(ip);
  if (result.success && keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'verify')) return;
  if (result.success && kvExpired(result)) return rejectExpired(req, res, result, 'verify');
  adminLog('verify', {
    key: maskKey(key),
    hwid: hwid,
    device: deviceNameOf(hwid),
    olm_user: olm_user,
    ip: ip,
    success: !!result.success,
    type: result.type || '',
    message: result.message || ''
  });
  trackDevice(hwid, {
    olm_user: normOlm(olm_user),
    ip: ip
  });
  kvReportDevice({ key: key, hwid: hwid, olm_user: olm_user, ip: ip, ua: String(req.headers['user-agent'] || ''), route: 'verify' });
  if (result && typeof result === 'object') {
    result.announce = getAnnouncePayload();
    result.ui_theme = uiThemeStore.get(hwid) || '';
    result.clientDecode = false;
    result.conn_sha = CONNECTOR_SRC_SHA256;
    result.build = 'v48-secure';
  }
  res.json(result);
  } catch (err) {
    console.error('[/verify]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
app.post(API_PREFIX + '/attest', async (req, res) => {
  const ip = getClientIp(req);
  const {key: key, hwid: hwid, fp: fp, device: device} = req.body || {};
  if (guardBanned(req, res, ip, hwid, 'attest')) return;
  try {
  if (hookEnvBlock(req, res)) return;
  if (siteGateBlock(req, res, 'attest')) return;
  if (await strongDeviceGate(req, res, 'attest')) return;
  if (!key) return res.status(400).json({
    success: false,
    message: 'Thiếu key'
  });
  if (!validKey(key)) return res.status(400).json({
    success: false,
    message: 'Định dạng key không hợp lệ'
  });
  if (hwid && !validHwid(hwid)) return res.status(400).json({
    success: false,
    message: 'Định dạng thiết bị (hwid) không hợp lệ'
  });
  if (objSize(fp) > LIMITS.fpJson || objSize(device) > LIMITS.fpJson) return res.status(413).json({
    success: false,
    message: 'Dữ liệu fingerprint/thiết bị quá lớn'
  });
  const shA = checkKeyShare(key, hwid, ip);
  if (shA.shared) {
    if (realMobileReq(req, hwid)) adminLog('share-soft-mobile', {
      key: maskKey(key),
      hwid: hwid,
      ip: ip,
      route: 'attest'
    }); else return res.status(403).json({
      success: false,
      message: 'Key đang được dùng trên nhiều thiết bị (anti-share)'
    });
  }
  if (!reqBypass(req, hwid) && !rateLimit('attest:' + ip + '|' + (hwid || ''), 30, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều lần xác thực'
  });
  const v = validateDevice(fp, device, req.headers['user-agent']);
  const __pdA = parseClientDevice(req.headers['user-agent'] || '', device);
  if (__pdA.name) v.deviceName = __pdA.name;
  v.osLabel = __pdA.osLabel; v.osVersion = __pdA.osVersion; v.browser = __pdA.browser; v.model = __pdA.model;
  if (!v.ok) {
    const __hardReject = hardRejectDevice(v, req.headers['user-agent']);
    if (!__hardReject && (isIosReq(req) || realMobileReq(req, hwid))) {
      adminLog('reject-soft-mobile', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        reason: v.reason
      });
    } else {
      if (v.ban && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, hwid, v.reason, v.deviceName, 'auto');
      adminLog('reject', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        reason: v.reason,
        banned: !!(v.ban && AUTO_BAN),
        hardReject: __hardReject
      });
      return res.status(403).json({
        success: false,
        message: v.ban ? 'Máy ảo/emulator/trình duyệt giả hoặc mạng ảo bị chặn vĩnh viễn — liên hệ admin' : 'Chỉ hỗ trợ trên máy Android/iOS thật với trình duyệt thật'
      });
    }
  }
  if (SMART_BAN && /android|iphone|ipad|ipod/i.test(String(req.headers['user-agent'] || ''))) {
    const _rd = realDevices.get(hwid) || {};
    realDevices.set(hwid, {
      ip: ip,
      deviceName: v.deviceName,
      firstSeen: _rd.firstSeen || Date.now(),
      lastSeen: Date.now()
    });
  }
  const p = reqBypass(req, hwid) ? { risk: 'low' } : await checkProxyIp(ip);
  if (p.risk === 'high') {
    if (!reqBypass(req, hwid) && HARD_DC_BAN && p.isDC && p.isVPN && !(uaIsMobile(req.headers['user-agent']) || SMART_BAN && isRealMobileDevice(ip, hwid, req.headers['user-agent']))) {
      if (reqBypass(req, hwid)) { adminLog('proxy-warn-real', { ip: ip, hwid: hwid, device: v.deviceName, note: 'thiet bi that bo qua proxy-ban v33' }); } else addBan(ip, hwid, 'proxy/VPN/datacenter + IP datacenter (HARD_DC_BAN)', v.deviceName, 'auto');
      adminLog('proxy-ban', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        org: p.org || '',
        country: p.country || '',
        isDC: !!p.isDC,
        suspicious: !!v.suspicious
      });
      return res.status(403).json({
        success: false,
        message: 'Mạng không hợp lệ (proxy/VPN/datacenter) — đã khoá vĩnh viễn, liên hệ admin'
      });
    }
    adminLog('proxy-warn', {
      ip: ip,
      hwid: hwid,
      device: v.deviceName,
      reason: 'proxy/VPN (soft, co the la nha mang di dong CGNAT)',
      org: p.org || '',
      country: p.country || ''
    });
  }
  if (keyBlocked(req, res, key, ip, hwid, v.deviceName, 'attest')) return;
  dumperJudge(key, hwid, ip, v.deviceName, 'attest');
  const kv = await proxyVerify(key, hwid, null, { ip: ip, ua: String(req.headers['user-agent'] || ''), device_name: v.deviceName, os: (device && device.os) || '', model: (device && device.model) || '' });
  if (!kv.success) {
    if (kv.infraError) return infraSoft(res, kv, 'attest');
    if (realMobileReq(req, hwid)) adminLog('attest-fail-mobile-soft', { key: maskKey(key), hwid: hwid, ip: ip });
    else if (recordKeyFail(ip) && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, hwid, 'brute-force key (10 lần sai)', v.deviceName, 'auto');
    return res.status(401).json({
      success: false,
      message: kv.message || 'Key không hợp lệ'
    });
  }
  resetKeyFail(ip);
  devices.set(hwid || 'unknown', {
    name: v.deviceName,
    model: v.model || (device && device.model) || '',
    os: v.osLabel || (device && device.os) || '',
    osName: v.osLabel ? (v.osVersion ? (v.osLabel.split(' · ')[0] || '') : v.osLabel) : (device && device.os) || '',
    osVersion: v.osVersion || '',
    browser: v.browser || '',
    osLabel: v.osLabel || '',
    ip: ip,
    ua: String(req.headers['user-agent'] || '').slice(0, 220),
    lastSeen: Date.now()
  });
  kvSaveState();
  persistDevicesSoon();
  kvReportDevice({ key: key, hwid: hwid, name: v.deviceName, os: v.osLabel || (device && device.os) || '', model: v.model || (device && device.model) || '', browser: v.browser || '', ip: ip, ua: String(req.headers['user-agent'] || ''), route: 'attest' });
  const fph = fpHash(fp);
  const token = signSession({
    k: key,
    h: hwid || '',
    ip: ip,
    fp: fph,
    dev: v.deviceName,
    exp: Date.now() + SESSION_TTL,
    seq: 1,
    ua: sha256Hex(req.headers['user-agent'] || '').slice(0, 16),
    fireReady: false
  });
  const resp = {
    success: true,
    session: token,
    expiresIn: 300,
    fpHash: fph,
    device: v.deviceName,
    message: 'Thiết bị & mạng hợp lệ — phiên đã cấp',
    connectorVersion: CONNECTOR_MODULE_VERSION,
    clientDecode: false, 
    announce: getAnnouncePayload(),
    mainHash: currentMainHash()
  };
  trackDevice(hwid, {
    device: v.deviceName,
    osLabel: v.osLabel || '',
    browser: v.browser || '',
    osVersion: v.osVersion || '',
    ip: ip
  });
  const __attestHook = evaluateHookReport(hwid, ip, (req.body && req.body.hookScan) || null);
  if (__attestHook.blocked) {
    resp.codeBlocked = true;
    resp.hookBlocked = true;
    resp.blockReason = 'hook_loader_detected';
    resp.message = 'Phát hiện hook/tải file script từ server — tạm dừng cấp mã cho tới khi báo cáo sạch.';
    resp.connector = null;
    resp.customEnvelope = null;
    resp.customUserScript = null;
    adminLog('attest-hook-block', { hwid: hwid, ip: ip, score: __attestHook.score, hits: __attestHook.hits });
    return res.json(resp);
  }
  if (CUSTOM_USER_SCRIPT) {
    resp.customEnvelope = randomCodeEnvelope({ src: CUSTOM_USER_SCRIPT }, token);
    resp.customEnvelopeBytes = CUSTOM_USER_SCRIPT.length;
    resp.customUserScriptEnc = true;
    resp.scriptSource = 'custom-uploaded';
    resp.connector = null;
  } else if (SCRIPT_UNLOCK) {
    try {
      const mc = buildConnectorPayload(token);
      menuCachePut(key, hwid, mc, kv.expires_at);
      resp.connector = mc;
    } catch (mcErr) {
      console.error('[/attest] connector build', mcErr);
      resp.connector = null;
    }
  } else {
    resp.scriptOff = true;
    resp.connector = null;
  }
  resp.expires_at = kv.expires_at || '';
  adminLog('attest', {
    key: maskKey(key),
    hwid: hwid,
    device: v.deviceName,
    ip: ip,
    success: true,
    premium: isPremiumType(kv.type)
  });
  res.json(resp);
  } catch (err) {
    console.error('[/attest]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
async function mapChunks(items, size, worker) {
  const out = new Array(items.length);
  for (let s0 = 0; s0 < items.length; s0 += size) {
    const jobs = [];
    for (let i = s0; i < Math.min(s0 + size, items.length); i++) jobs.push(Promise.resolve().then(() => worker(items[i], i)));
    const settled = await Promise.all(jobs);
    for (let i = 0; i < settled.length; i++) out[s0 + i] = settled[i];
    if (s0 + size < items.length) await new Promise(r => setImmediate(r));
  }
  return out;
}
app.post(API_PREFIX + '/process', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'process')) return;
  if (!requireSession(req, res)) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('ip:' + ip + '|' + (req.body && req.body.hwid || ''), 90, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu (IP)'
  });
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'process')) return;
  const {key: key, hwid: hwid, questions: questions} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  if (!Array.isArray(questions) || questions.length === 0) return res.status(400).json({
    success: false,
    message: 'No questions'
  });
  if (questions.length > LIMITS.questions) return res.status(413).json({
    success: false,
    message: 'Quá nhiều câu hỏi (tối đa ' + LIMITS.questions + ')'
  });
  const _bmeta = (req.body && req.body.meta) || {};
  if (req.body && req.body.olm_user && !_bmeta.olm_user) _bmeta.olm_user = req.body.olm_user;
  const _pcKey = _processCacheKey(questions);
  const __pcHasValid = (arr) => Array.isArray(arr) && arr.some(p => p && Array.isArray(p.answers) && p.answers.some(a => a && !_answerLooksBad(a)));
  const __pcFresh = _processCache.get(_pcKey);
  if (__pcFresh && __pcFresh.exp > Date.now() && !__pcHasValid(__pcFresh.processed)) { try { _processCache.delete(_pcKey); } catch (_) {} }
  if (__pcFresh && __pcFresh.exp > Date.now() && __pcHasValid(__pcFresh.processed)) {
    const __pcP0 = { success: true, encrypted: true, count: __pcFresh.count, payload: encryptAnswers(__pcFresh.processed, req.headers['x-session']) };
    return res.json(rotateSession(req, __pcP0));
  }
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    const __pcHit0 = _processCache.get(_pcKey);
    if (kv.infraError && __pcHit0 && __pcHit0.exp > Date.now() && __pcHasValid(__pcHit0.processed)) {
      const __pcP = { success: true, encrypted: true, count: __pcHit0.count, payload: encryptAnswers(__pcHit0.processed, req.headers['x-session']) };
      return res.json(rotateSession(req, __pcP));
    }
    if (kv.infraError) {
      try {
        const bankFb = _bankAnswersForMeta(_bmeta, Array.isArray(questions) ? questions.length : 0);
        if (bankFb.length) {
          const fbPayload = { success: true, encrypted: true, count: bankFb.length, clientDecode: false, payload: encryptAnswers(bankFb, req.headers['x-session']) };
          if (__pcHasValid(bankFb)) { try { _processCache.set(_pcKey, { processed: bankFb, count: bankFb.length, exp: Date.now() + PROC_CACHE_TTL }); _trimExpiredMap(_processCache, 180); } catch (_) {} }
          return res.json(rotateSession(req, fbPayload));
        }
      } catch (_) {}
      return infraSoft(res, kv, 'process');
    }
    return res.status(401).json({
      success: false,
      message: kv.message || 'Invalid key'
    });
  }
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'process');
  dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'process');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'core')) return;
  adminLog('process', {
    key: maskKey(key),
    hwid: hwid,
    device: deviceNameOf(hwid),
    ip: ip,
    questions: questions.length,
    subject: (req.body && req.body.meta && req.body.meta.subject_name) || '',
    exercise: (req.body && req.body.meta && req.body.meta.exercise_title) || '',
    type: kv.type || ''
  });
  const _pcHit = _processCache.get(_pcKey); 
  if (_pcHit && _pcHit.exp > Date.now() && !__pcHasValid(_pcHit.processed)) { try { _processCache.delete(_pcKey); } catch (_) {} }
  if (_pcHit && _pcHit.exp > Date.now() && __pcHasValid(_pcHit.processed)) {
    const _pcPayload = { success: true, encrypted: true, count: _pcHit.count, payload: encryptAnswers(_pcHit.processed, req.headers['x-session']) };
    return res.json(rotateSession(req, _pcPayload));
  }
  try {
    const __fastBank = _bankAnswersForMeta(_bmeta, Array.isArray(questions) ? questions.length : 0);
    const __fastSubject = String(_bmeta.subject_name || '').toLowerCase();
    const __fastTitle = String(_bmeta.exercise_title || '').toLowerCase();
    const __fastHamlet = /văn/.test(__fastSubject) && (/sống|hăm|sếch|shakespeare/.test(__fastTitle));
    if (__fastHamlet && __fastBank.length >= Math.max(10, Math.floor(questions.length * 0.5)) && __pcHasValid(__fastBank)) {
      try { _processCache.set(_pcKey, { processed: __fastBank, count: __fastBank.length, exp: Date.now() + PROC_CACHE_TTL }); _trimExpiredMap(_processCache, 180); } catch (_) {}
      const __fbPayload = { success: true, encrypted: true, count: __fastBank.length, clientDecode: false, payload: encryptAnswers(__fastBank, req.headers['x-session']) };
      return res.json(rotateSession(req, __fbPayload));
    }
  } catch (_) {}
  try {
  const processed = await mapChunks(questions.slice(0, LIMITS.questions), 16, (rawItem, index) => {
    try {
      const item = decryptQuestionItem(rawItem);
      const ex = extractAnswersFromItem(item);
      let answers = ex.answers.filter(a => !_answerLooksBad(a));
      if (!answers.length) {
        const exFb = extractAnswersFromItem(rawItem);
        answers = exFb.answers.filter(a => !_answerLooksBad(a));
        if (!ex.stem && exFb.stem) ex.stem = exFb.stem;
      }
      let stem = ex.stem || '';
      if (!stem) stem = extractQuestionStem(item, item && typeof item.content === 'string' ? decodeOlmRawContent(item.content) : '');
      if (!answers.length) answers = [ 'Không tự động trích xuất được.' ];
      return {
        index: index + 1,
        id: item ? safeStr(item.id, 80) : null,
        title: item ? safeStr(item.title, 200) || stem || `Câu ${index + 1}` : stem || `Câu ${index + 1}`,
        stem: stem,
        answers: answers
      };
    } catch (itemErr) {
      const fb = extractAnswersFromItem(rawItem);
      const fbAnswers = (fb.answers || []).filter(a => !_answerLooksBad(a));
      return {
        index: index + 1,
        id: safeStr(rawItem && (rawItem.id || rawItem.qid), 80) || null,
        title: safeStr(rawItem && (rawItem.title || rawItem.stem), 200) || `Câu ${index + 1}`,
        stem: safeStr(rawItem && (rawItem.stem || rawItem.title), 600),
        answers: fbAnswers.length ? fbAnswers.slice(0, 8) : [ 'Không tự động trích xuất được.' ]
      };
    }
  });
  try { _fillBadAnswersFromBank(_bmeta, processed); } catch (_) {}
  try { _fillByIndexFromBank(_bmeta, processed); } catch (_) {}
  try { const _lf = _fillLargeBatchFromBank(_bmeta, processed); if (_lf) adminLog('process-large-bank-fill', { filled: _lf, total: processed.length }); } catch (_) {}
  try { const _fz = _fillFuzzyStemFromBank(_bmeta, processed); if (_fz) adminLog('process-fuzzy-fill', { filled: _fz, total: processed.length }); } catch (_) {}
  try { const _bad = processed.filter(p => !(Array.isArray(p.answers) && p.answers.some(a => !_answerLooksBad(a)))).length; if (_bad) adminLog('process-unsolved', { unsolved: _bad, total: processed.length }); } catch (_) {}
  if (req._sess) req._sess.fireReady = true;
  try { proxyVerify(key, hwid, null, {}).catch(function () {}); } catch (_) {}
  try {
    bankUpsert(_bmeta, processed, key, (req.body && req.body.olm_user) || '');
    scheduleBankSave();
  } catch (_) {}
  const payload = {
    success: true,
    encrypted: true,
    count: processed.length,
    clientDecode: false, 
    payload: encryptAnswers(processed, req.headers['x-session'])
  };
  if (__pcHasValid(processed)) { try { _processCache.set(_pcKey, { processed: processed, count: processed.length, exp: Date.now() + PROC_CACHE_TTL }); _trimExpiredMap(_processCache, 180); } catch (_) {} }
  res.json(rotateSession(req, payload));
  } catch (err) {
    console.error('[/process]', err);
    res.status(500).json({
      success: false,
      message: 'Server error'
    });
  }
});
app.post(API_PREFIX + '/ansfile/decode', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'ansfile')) return;
  try {
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'ansfile')) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('ansf:' + ip + '|' + (req.body && req.body.hwid || ''), 40, 6e4))
    return res.status(429).json({ success: false, message: 'Quá nhiều yêu cầu (IP)' });
  const { key: key, hwid: hwid, payload: payload, url: url, meta: meta } = req.body || {};
  if (!key) return res.status(401).json({ success: false, message: 'Missing key' });
  const _body0 = req.body || {};
  const rawPayload = typeof payload === 'string' && payload.trim()
    ? payload
    : (payload != null ? JSON.stringify(payload) : (_body0.file || _body0.content || _body0.answer_file || _body0.ans || ''));
  if (!rawPayload || !String(rawPayload).trim()) return res.status(400).json({ success: false, message: 'Thiếu dữ liệu file đáp án' });
  if (typeof rawPayload === 'string' && rawPayload.length > LIMITS.rawPayload) return res.status(413).json({ success: false, message: 'File đáp án vượt 100 MB — chia nhỏ rồi gửi lại.' });
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    if (kv.infraError) return infraSoft(res, kv, 'ansfile');
    return res.status(401).json({ success: false, message: kv.message || 'Invalid key' });
  }
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'ansfile');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'ansfile')) return;
  const djAns = dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'ansfile');
  if (djAns) { if (enforceDumpPermanent(req, res, key, hwid, ip, djAns, deviceNameOf(hwid))) return; }
  const decoded = decodeAnsFilePayload(rawPayload);
  if (!decoded) return res.status(400).json({ success: false, message: 'Không giải mã được file đáp án (sai định dạng)' });
  const items = buildAnsFileItems(decoded);
  if (items.length > LIMITS.ansItems) items.length = LIMITS.ansItems;
  if (req._sess) req._sess.fireReady = true;
  try {
    const bmeta = Object.assign({}, meta || {}, { olm_user: (req.body && req.body.olm_user) || (meta && meta.olm_user) || '' });
    if (items.length) {
      bankUpsert(bmeta, items, key, bmeta.olm_user || '');
      scheduleBankSave();
    }
  } catch (_) {}
  adminLog('ansfile-decode', { ip: ip, hwid: hwid, key: maskKey(key), count: items.length, sections: sectionCountsOf(decoded), url: String(url || '').slice(0, 160) });
  const _ansSess = req.headers['x-session'] || '';
  const _ansSections = sectionCountsOf(decoded);
  const _ansMeta = { success: true, source: 'ansfile', count: items.length, questions: items, items: items, sections: _ansSections, decoded_sections: _ansSections };
  if (_ansSess) {
    return res.json(rotateSession(req, { success: true, encrypted: true, payload: encryptAnswers(_ansMeta, _ansSess), count: items.length }));
  }
  res.json(rotateSession(req, { success: true, count: items.length, encrypted: false, sections: _ansSections, reason: 'session_required' }));
  } catch (err) {
    console.error('[/ansfile/decode]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
app.post(API_PREFIX + '/bank/import-questions', async (req, res) => {
  const ip = getClientIp(req);
  const hwid0 = req.body && req.body.hwid;
  if (guardBanned(req, res, ip, hwid0, 'bank-import')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'bank-import')) return;
  if (!reqBypass(req, hwid0) && !rateLimit('bimp:' + ip + '|' + (hwid0 || ''), 20, 6e4))
    return res.status(429).json({ success: false, message: 'Quá nhiều yêu cầu' });
  const { key: key, hwid: hwid } = req.body || {};
  if (!key) return res.status(401).json({ success: false, message: 'Missing key' });
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    if (kv.infraError) return infraSoft(res, kv, 'bank-import');
    return res.status(401).json({ success: false, message: kv.message || 'Invalid key' });
  }
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'bank-import');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'bank-import')) return;
  const meta = Object.assign({}, (req.body && req.body.meta) || {});
  if (!meta.subject_name) meta.subject_name = 'Ngữ văn';
  if (!meta.exercise_title) meta.exercise_title = 'Bài tập OLM (server tự giải mã đáp án)';
  const rawItems = Array.isArray(req.body && req.body.questions)
    ? req.body.questions
    : parseLooseOlmExport((req.body && (req.body.raw_text || req.body.text || req.body.content)) || '');
  if (!rawItems.length) return res.status(400).json({ success: false, message: 'Không có câu hỏi hợp lệ để nhập kho' });
  const processed = [];
  rawItems.slice(0, LIMITS.questions).forEach((raw, i) => {
    const item = decryptQuestionItem(raw);
    const ex = extractAnswersFromItem(item);
    let answers = ex.answers.filter(a => !_answerLooksBad(a));
    if (!answers.length) {
      const exFb = extractAnswersFromItem(raw);
      answers = exFb.answers.filter(a => !_answerLooksBad(a));
      if (!ex.stem && exFb.stem) ex.stem = exFb.stem;
    }
    let stem = ex.stem || extractQuestionStem(item, typeof item.content === 'string' ? decodeOlmRawContent(item.content) : '');
    if (!answers.length) answers = ['Không tự động trích xuất được.'];
    processed.push({
      index: i + 1,
      id: (item && safeStr(item._id || item.id, 80)) || ('imp-' + (i + 1)),
      title: (item && safeStr(item.title, 200)) || stem || ('Câu ' + (i + 1)),
      stem: stem,
      answers: answers
    });
  });
  bankUpsert(meta, processed, key, (req.body && req.body.olm_user) || '');
  scheduleBankSave();
  adminLog('bank-import', { ip: ip, hwid: hwid, key: maskKey(key), count: processed.length, subject: meta.subject_name, exercise: meta.exercise_title });
  res.json(rotateSession(req, {
    success: true,
    count: processed.length,
    imported: processed.filter(p => p.answers.some(a => !_answerLooksBad(a))).length,
    items: processed.map(p => ({ index: p.index, title: p.title, answers: p.answers }))
  }));
});
app.post(API_PREFIX + '/fire', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'fire')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'fire')) return;
  const {key: key, hwid: hwid, session: session, mode: mode, time_str: time_str, grade: grade, target_score: target_score} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  if (!req._sess || !req._sess.fireReady) {
    adminLog('fire-noready', {
      ip: ip,
      hwid: hwid,
      key: maskKey(key)
    });
  }
  dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'fire');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'core')) return;
  const kvFire = await proxyVerify(key, hwid, null, { fresh: true, route: 'fire' }); 
  if (!kvFire.success) {
    if (kvFire.infraError) return infraSoft(res, kvFire, 'fire');
    return res.status(401).json({
      success: false,
      blocked: true,
      revoked: true,
      message: kvFire.message || 'Key không hợp lệ hoặc đã bị thu hồi.'
    });
  }
  if (kvExpired(kvFire)) return rejectExpired(req, res, kvFire, 'fire');
  if (!fireRateOk(key) && !realMobileReq(req, hwid)) {
    adminLog('fire-ratelimit', {
      ip: ip,
      hwid: hwid,
      key: maskKey(key)
    });
    return res.status(429).json({
      success: false,
      message: 'Quá nhiều lần nộp bài (tối đa 100 lần/giờ)'
    });
  }
  if (!session || typeof session !== 'object') return res.status(400).json({
    success: false,
    message: 'Session dữ liệu không hợp lệ'
  });
  const hasAnswers = Array.isArray(session.answers) && session.answers.length > 0;
  if ((!Array.isArray(session.raw_questions) || session.raw_questions.length === 0) && !hasAnswers) return res.status(400).json({
    success: false,
    message: 'raw_questions rỗng!'
  });
  if ((session.raw_questions || []).length > LIMITS.questions) return res.status(413).json({
    success: false,
    message: 'Quá nhiều câu hỏi (tối đa ' + LIMITS.questions + ')'
  });
  if (!session.meta || typeof session.meta !== 'object') return res.status(400).json({
    success: false,
    message: 'Thiếu meta (id_user / id_cate)'
  });
  const safeMode = validMode(mode);
  const safeTime = validTimeStr(time_str);
  const safeGrade = validGrade(grade);
  const safeTargetScore = Math.min(10, Math.max(7, parseFloat(target_score) || 10));
  const safeSession = {
    raw_questions: (session.raw_questions || []).filter(q => q && typeof q === 'object').slice(0, LIMITS.questions),
    meta: {
      id_user: safeStr(session.meta.id_user, 80),
      id_cate: safeStr(session.meta.id_cate, 80),
      id_courseware: safeStr(session.meta.id_courseware || session.meta.id_cate, 80),
      id_school: safeStr(session.meta.id_school, 80),
      id_group: safeStr(session.meta.id_group, 80),
      csrf_token: safeStr(session.meta.csrf_token, 200),
      subject_name: safeStr(session.meta.subject_name, 120),
      exercise_title: safeStr(session.meta.exercise_title, 300)
    },
    video_length: Number.isFinite(+session.video_length) ? Math.min(86400, Math.max(0, Math.floor(+session.video_length))) : 0
  };
  try {
    const _rawAns = Array.isArray(session.answers) ? session.answers : [];
    let _badAns = 0;
    const _cleanAns = [];
    for (const a of _rawAns) {
      if (a == null) continue;
      let t = '';
      if (typeof a === 'string') t = a.trim();
      else if (typeof a === 'object' && a) t = String(a.text || a.answer || a.label || '').trim();
      if (!t || t.length > 400) { _badAns++; continue; }
      _cleanAns.push(t);
    }
    if (_badAns > 0) adminLog('fire-answer-spoof', { ip: ip, hwid: hwid, bad: _badAns, total: _rawAns.length });
    if (_badAns >= 3 && !realMobileReq(req, hwid) && _badAns >= Math.ceil(_rawAns.length * 0.3)) {
      return res.status(400).json({ success: false, message: 'Du lieu dap an khong hop le (anti-spoof)' });
    }
    session.answers = _cleanAns;
  } catch (_) {}
  if (!safeSession.raw_questions.length && hasAnswers) {
    safeSession.raw_questions = synthesizeQuestionsFromAnswers(session.answers);
  }
  try {
    const bankList = _bankAnswerList(session.answers);
    if (bankList.length) {
      safeSession.raw_questions.forEach((q, i) => {
        if (!q || typeof q !== 'object' || q._bankCorrect) return;
        const byQid = bankList.find(b => b.qid && String(b.qid) === String(q.id || q._id || ''));
        const b = byQid || bankList.find(x => Number(x.idx) === i);
        if (b) q._bankCorrect = b;
      });
    }
  } catch (_) {}
  if (!safeSession.raw_questions.length) return res.status(400).json({
    success: false,
    message: 'Không dựng được câu hỏi từ đáp án kho.'
  });
  let kv = (kvFire && kvFire.success) ? kvFire : await proxyVerify(key, hwid, null, {});
  if (!kv.success) {
    try {
      const __kvFireGrace = _kvVerifyCache.get(String(key || '') + '|' + String(hwid || '') + '|');
      if (kv.infraError && __kvFireGrace && __kvFireGrace.res && __kvFireGrace.res.success) kv = __kvFireGrace.res;
    } catch (_) {}
  }
  if (!kv.success) {
    if (kv.infraError) return infraSoft(res, kv, 'fire');
    return res.status(401).json({
      success: false,
      message: kv.message || 'Invalid key'
    });
  }
  adminLog('fire', {
    key: maskKey(key),
    hwid: hwid,
    device: deviceNameOf(hwid),
    ip: ip,
    mode: mode || '',
    target_score: safeTargetScore,
    type: kv.type || ''
  });
  const keyType = (kv.type || '').toUpperCase();
  if (![ 'PREMIUM', 'VIP', 'UNLIMITED' ].includes(keyType)) return res.status(403).json({
    success: false,
    message: 'Chức năng này yêu cầu key PREMIUM/VIP!'
  });
  if (!safeSession.meta.id_user || !safeSession.meta.id_cate) return res.status(400).json({
    success: false,
    message: 'Thiếu meta (id_user / id_cate)'
  });
  try {
    const _rpKey = crypto.createHash('sha1').update(String(key || '') + '|' + String(hwid || '') + '|' + safeSession.meta.id_user + '|' + safeSession.meta.id_cate + '|' + safeMode + '|' + safeTargetScore).digest('hex').slice(0, 16);
    const _nowRp = Date.now();
    for (const [k, v] of _fireReplayMap) if (v < _nowRp) _fireReplayMap.delete(k);
    const _prev = _fireReplayMap.get(_rpKey);
    if (_prev && _prev > _nowRp && !realMobileReq(req, hwid)) {
      adminLog('fire-replay-block', { ip: ip, hwid: hwid, key: maskKey(key) });
      return res.status(429).json({ success: false, message: 'Yeu cau nop trung lap (anti-replay)' });
    }
    _fireReplayMap.set(_rpKey, _nowRp + 90e3);
  } catch (_) {}
  trackDevice(hwid, {
    id_cate: safeSession.meta.id_cate,
    id_user: safeSession.meta.id_user,
    subject_name: safeSession.meta.subject_name,
    exercise_title: safeSession.meta.exercise_title,
    mode: safeMode,
    ip: ip
  });
  try {
    const paramsStr = buildFirePayload(safeSession, safeMode, safeTime, safeGrade, safeTargetScore);
    const summary = {
      count: safeSession.raw_questions.length,
      mode: safeMode,
      target_score: safeTargetScore
    };
    res.json(rotateSession(req, {
      success: true,
      params_str: paramsStr,
      endpoint: '/course/teacher-static',
      summary: summary,
      summary_mode: safeMode
    }));
  } catch (err) {
    console.error('[/fire]', err);
    res.status(500).json({
      success: false,
      message: 'Server error'
    });
  }
});
app.post(API_PREFIX + '/answers/lookup', async (req, res) => {
  const ip = getClientIp(req);
  const hwid0 = req.body && req.body.hwid;
  if (guardBanned(req, res, ip, hwid0, 'lookup')) return;
  try {
  if (!requireSession(req, res, { legacyLookup: true })) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'lookup')) return;
  if (!reqBypass(req, hwid0) && !rateLimit('bank:' + ip + '|' + (hwid0 || ''), 30, 6e4)) return res.status(429).json({ success: false, message: 'Quá nhiều yêu cầu tra kho (IP)' });
  const { key: key, hwid: hwid, cate: cate, courseware: courseware, olm_user: olm_user, subject: subject, exercise_title: exercise_title } = req.body || {};
  if (!key) return res.status(401).json({ success: false, message: 'Missing key' });
  const _lkC = safeStr(cate, 80), _lkSubj = safeStr(subject, 120), _lkCw = safeStr(courseware, 80), _lkTitle = safeStr(exercise_title, 300);
  const _lkKey0 = [_lkC, _lkSubj, _lkCw, _lkTitle].join('|');
  const __lkHit0 = _lookupCache.get(_lkKey0);
  if (__lkHit0 && __lkHit0.exp > Date.now()) return res.json(rotateSession(req, sealedLookupBody(__lkHit0.body, req.headers['x-session'])));
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    if (kv.infraError && __lkHit0 && __lkHit0.exp > Date.now()) return res.json(rotateSession(req, sealedLookupBody(__lkHit0.body, req.headers['x-session'])));
    if (kv.infraError) return infraSoft(res, kv, 'lookup');
    return res.status(401).json({ success: false, message: kv.message || 'Invalid key' });
  }
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'lookup');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'lookup')) return;
  const c = safeStr(cate, 80);
  const cw = safeStr(courseware, 80);
  const subj = safeStr(subject, 120);
  const exTitle = safeStr(exercise_title, 300);
  const _lkKey = [c, subj, cw, exTitle].join('|');
  const _lkHit = _lookupCache.get(_lkKey);
  if (_lkHit && _lkHit.exp > Date.now()) return res.json(rotateSession(req, sealedLookupBody(_lkHit.body, req.headers['x-session'])));
  let entry = null;
  if (c) entry = answerBank.get(c) || null;
  if (!entry && c) entry = [...answerBank.values()].find(e => String(e.cate || '') === c || (e.exercises || []).some(ex => String(ex.cate || '') === c)) || null;
  if (!entry && subj) {
    const sc = canonSubject(subj, '');
    entry = [...answerBank.values()].find(e => sc.key && entryCanon(e) === sc.key)
         || [...answerBank.values()].find(e => normBankText(e.subject) === normBankText(subj)) || null;
  }
  if (!entry) {
    const _emptyBody = { success: true, found: false, cate: c || null, subject: subj || null, count: 0, items: [], exercises: [] };
    _lookupCache.set(_lkKey, { body: _emptyBody, exp: Date.now() + LOOKUP_CACHE_TTL }); _trimExpiredMap(_lookupCache, 180);
    return res.json(rotateSession(req, sealedLookupBody(_emptyBody, req.headers['x-session'])));
  }
  migrateBankEntry(entry);
  entry.exercises = dedupeExerciseList(entry.exercises || []);
  entry.hits = numHits(entry.hits) + 1;
  entry.last_lookup_at = Date.now();
  let targetEx = null;
  if (c) targetEx = (entry.exercises || []).find(ex => String(ex.cate || '') === c) || null;
  if (!targetEx && cw) targetEx = (entry.exercises || []).find(ex => String(ex.courseware || '') === cw) || null;
  if (exTitle) {
    const tn = normBankText(exTitle);
    if (!targetEx) targetEx = (entry.exercises || []).find(ex => {
      const en = normBankText(ex.title);
      return en === tn || (tn && en && (en.includes(tn) || tn.includes(en)));
    }) || null;
    if (!targetEx && tn) {
      const tTok = tn.split(/[^a-z0-9\u0080-\u1eff]+/).filter(x => x.length > 2);
      targetEx = (entry.exercises || []).map(ex => {
        const en = normBankText(ex.title);
        const eTok = en.split(/[^a-z0-9\u0080-\u1eff]+/).filter(x => x.length > 2);
        const overlap = tTok.filter(x => eTok.includes(x)).length;
        return { ex, score: overlap / Math.max(1, tTok.length) };
      }).filter(o => o.score >= 0.34)
        .sort((a, b) => b.score - a.score)[0]?.ex || null;
    }
  }
  if (targetEx) { targetEx.hits = numHits(targetEx.hits) + 1; targetEx.last_lookup_at = Date.now(); }
  const scopedSource = (targetEx && targetEx.items && targetEx.items.length) ? targetEx.items : (entry.items || []);
  const allowFlatItems = !targetEx && (entry.exercises || []).length <= 1 && (entry.items || []).length > 0;
  adminLog('bank-lookup', { ip: ip, hwid: hwid, cate: c, subject: subj, exercise: exTitle, matched: !!targetEx, matchedTitle: targetEx ? (targetEx.title || '') : '', count: scopedSource.length });
  const items = ((targetEx && scopedSource.length) || allowFlatItems)
    ? scopedSource.map((it, i) => ({ index: i + 1, qid: it.qid || it.id, title: it.title, stem: it.stem || '', answers: it.answers || [] }))
    : []; 
  const exercises = (entry.exercises || []).map(ex => {
    const keepItems = (targetEx && ex.key === targetEx.key) || (!targetEx && (entry.exercises || []).length === 1);
    return {
      key: ex.key,
      title: ex.title || '',
      cate: ex.cate || null,
      courseware: ex.courseware || null,
      count: ex.count || (ex.items || []).length,
      hits: ex.hits || 0,
      items: keepItems
        ? (ex.items || []).map((it, i) => ({ index: i + 1, qid: it.qid, title: it.title, stem: it.stem || '', answers: it.answers || [] }))
        : []
    };
  });
  const matchedExercise = targetEx ? {
    key: targetEx.key || null,
    title: targetEx.title || '',
    cate: targetEx.cate || null,
    courseware: targetEx.courseware || null,
    count: (targetEx.items || []).length
  } : null;
  const body = {
    success: true,
    found: true,
    matched: !!targetEx,
    matched_exercise: matchedExercise,
    cate: entry.cate || c,
    subject: entry.subject || (entry.canon && ruleLabelByKey(entry.canon)) || subj || null,
    exercise_title: targetEx ? targetEx.title : exTitle || null,
    courseware: targetEx ? (targetEx.courseware || cw) : (entry.courseware || cw),
    count: items.length,
    items: items,
    exercises: exercises
  };
  _lookupCache.set(_lkKey, { body: body, exp: Date.now() + LOOKUP_CACHE_TTL }); _trimExpiredMap(_lookupCache, 180);
  res.json(rotateSession(req, sealedLookupBody(body, req.headers['x-session'])));
  } catch (err) {
    console.error('[/answers/lookup]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
app.post(API_PREFIX + '/code', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'code')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'code')) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('code:' + ip + '|' + (req.body && req.body.hwid || ''), 40, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu'
  });
  const {key: key, hwid: hwid} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  if (hwid && !validHwid(hwid)) return res.status(400).json({ success: false, message: 'Định dạng thiết bị (hwid) không hợp lệ' });
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    if (kv.infraError) return infraSoft(res, kv, 'code');
    return res.status(401).json({
      success: false,
      message: kv.message || 'Invalid key'
    });
  }
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'code');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'code')) return;
  const fpCode = (req.body && req.body.fp) || null;
  const deviceCode = (req.body && req.body.device) || null;
  if (objSize(fpCode) > LIMITS.fpJson || objSize(deviceCode) > LIMITS.fpJson) return res.status(413).json({
    success: false,
    message: 'Dữ liệu fingerprint/thiết bị quá lớn'
  });
  const vc = validateDevice(fpCode, deviceCode, req.headers['user-agent']);
  const __pdC = parseClientDevice(req.headers['user-agent'] || '', deviceCode);
  if (__pdC.name) vc.deviceName = __pdC.name;
  vc.osLabel = __pdC.osLabel; vc.osVersion = __pdC.osVersion; vc.browser = __pdC.browser; vc.model = __pdC.model;
  if (!vc.ok) {
    const __hardRejectC = hardRejectDevice(vc, req.headers['user-agent']);
    if (!__hardRejectC && (isIosReq(req) || realMobileReq(req, hwid))) {
      adminLog('code-device-soft-mobile', { ip: ip, hwid: hwid, reason: vc.reason, device: vc.deviceName });
    } else {
      if (vc.ban && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, hwid, 'code: ' + vc.reason, vc.deviceName, 'auto');
      adminLog('code-device-reject', { ip: ip, hwid: hwid, reason: vc.reason, device: vc.deviceName, banned: !!(vc.ban && AUTO_BAN) });
      return res.status(403).json({
        success: false,
        blocked: true,
        reason: vc.reason,
        message: vc.ban ? 'Máy ảo/emulator/trình duyệt giả hoặc mạng ảo bị chặn vĩnh viễn — liên hệ admin' : 'Chỉ hỗ trợ trên máy Android/iOS thật với trình duyệt thật'
      });
    }
  }
  const pCode = reqBypass(req, hwid) ? { risk: 'low' } : await checkProxyIp(ip);
  if (pCode.risk === 'high') {
    if (!reqBypass(req, hwid) && HARD_DC_BAN && pCode.isDC && pCode.isVPN && !(uaIsMobile(req.headers['user-agent']) || (SMART_BAN && isRealMobileDevice(ip, hwid, req.headers['user-agent'])))) {
      addBan(ip, hwid, 'code: proxy/VPN/datacenter (HARD_DC_BAN)', vc.deviceName, 'auto');
      adminLog('code-proxy-ban', { ip: ip, hwid: hwid, org: pCode.org || '', country: pCode.country || '', isDC: !!pCode.isDC });
      return res.status(403).json({ blocked: true, reason: 'proxy', message: 'Mạng không hợp lệ (proxy/VPN/datacenter) — đã khoá vĩnh viễn, liên hệ admin' });
    }
    adminLog('code-proxy-warn', { ip: ip, hwid: hwid, org: pCode.org || '', reason: 'proxy/VPN soft co the la nha mang di dong' });
  }
  if (!req._sess || !req._sess.k) return res.status(401).json({ success: false, message: 'Missing session' });
  if (!SCRIPT_UNLOCK) return res.status(403).json({ success: false, scriptOff: true, message: 'Admin đã tắt Unlock Tampermonkey script.' });
  res.setHeader('X-Code-Gated', 'key+session+hwid');
  const djCode = dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'code');
  if (djCode) { if (enforceDumpPermanent(req, res, key, hwid, ip, djCode, deviceNameOf(hwid))) return; }
  adminLog('code', {
    key: maskKey(key),
    hwid: hwid,
    device: deviceNameOf(hwid),
    ip: ip,
    connectorVersion: CONNECTOR_MODULE_VERSION
  });
  const __codeHook = evaluateHookReport(hwid, ip, (req.body && req.body.hookScan) || null);
  if (__codeHook.blocked) {
    adminLog('code-hook-block', { hwid: hwid, ip: ip, score: __codeHook.score, hits: __codeHook.hits });
    return res.json(rotateSession(req, {
      success: true,
      codeBlocked: true,
      hookBlocked: true,
      blocked: true,
      blockReason: 'hook_loader_detected',
      message: 'Phát hiện hook/tải file script từ server — server tạm dừng cấp mã.',
      expires_at: kv.expires_at || ''
    }));
  }
  try {
  const payload = {
    success: true,
    encrypted: true,
    connectorVersion: CONNECTOR_MODULE_VERSION,
    connector: null,
    expires_at: kv.expires_at || '',
    mainHash: currentMainHash()
  };
  if (CUSTOM_USER_SCRIPT) {
    payload.customEnvelope = randomCodeEnvelope({ src: CUSTOM_USER_SCRIPT }, req._token);
    payload.customEnvelopeBytes = CUSTOM_USER_SCRIPT.length;
    payload.customUserScriptEnc = true;
    payload.scriptSource = 'custom-uploaded';
  } else {
    const mc = buildConnectorPayload(req._token);
    menuCachePut(key, hwid, mc, kv.expires_at);
    payload.connector = mc;
  }
  res.json(rotateSession(req, payload));
  } catch (err) {
    console.error('[/code]', err);
    res.status(500).json({
      success: false,
      message: 'Server error'
    });
  }
});
app.post(API_PREFIX + '/heartbeat', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'heartbeat')) return;
  if (hookEnvBlock(req, res)) return;
  if (siteGateBlock(req, res, 'heartbeat')) return;
  try {
  const _hbHwid = req.body && req.body.hwid || null;
  if (!reqBypass(req, _hbHwid) && !rateLimit('hb:' + ip + '|' + _hbHwid, 30, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu'
  });
  const {key: key, hwid: hwid, fp: fp, device: device, clientVersion: clientVersion} = req.body || {};
  const connectorVersion = parseInt(req.body && req.body.connectorVersion, 10) || 0;
  if (!key) return res.status(400).json({
    success: false,
    message: 'Thiếu key'
  });
  if (hwid && !validHwid(hwid)) return res.status(400).json({
    success: false,
    message: 'Định dạng thiết bị (hwid) không hợp lệ'
  });
  if (objSize(fp) > LIMITS.fpJson || objSize(device) > LIMITS.fpJson) return res.status(413).json({
    success: false,
    message: 'Dữ liệu fingerprint/thiết bị quá lớn'
  });
  const shH = checkKeyShare(key, hwid, ip);
  if (shH.shared) {
    if (realMobileReq(req, hwid)) adminLog('share-soft-mobile', {
      key: maskKey(key),
      hwid: hwid,
      ip: ip,
      route: 'heartbeat'
    }); else return res.status(403).json({
      blocked: true,
      reason: 'share',
      message: 'Key đang được dùng trên nhiều thiết bị (anti-share)'
    });
  }
  const v = validateDevice(fp, device, req.headers['user-agent']);
  const __pdH = parseClientDevice(req.headers['user-agent'] || '', device);
  if (__pdH.name) v.deviceName = __pdH.name;
  v.osLabel = __pdH.osLabel; v.osVersion = __pdH.osVersion; v.browser = __pdH.browser;
  if (!v.ok) {
    const __hardReject = hardRejectDevice(v, req.headers['user-agent']);
    if (!__hardReject && (isIosReq(req) || realMobileReq(req, hwid))) {
      adminLog('heartbeat-soft-mobile', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        reason: v.reason
      });
    } else {
      if (v.ban && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, hwid, 'heartbeat: ' + v.reason, v.deviceName, 'auto');
      adminLog('heartbeat-block', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        reason: v.reason,
        banned: !!(v.ban && AUTO_BAN),
        hardReject: __hardReject
      });
      return res.status(403).json({
        blocked: true,
        reason: v.reason,
        message: 'Máy ảo/emulator/trình duyệt giả hoặc mạng ảo bị chặn'
      });
    }
  }
  if (SMART_BAN && /android|iphone|ipad|ipod/i.test(String(req.headers['user-agent'] || ''))) {
    const _rdh = realDevices.get(hwid) || {};
    realDevices.set(hwid, {
      ip: ip,
      deviceName: v.deviceName,
      firstSeen: _rdh.firstSeen || Date.now(),
      lastSeen: Date.now()
    });
  }
  const p = reqBypass(req, hwid) ? { risk: 'low' } : await checkProxyIp(ip);
  if (p.risk === 'high') {
    if (!reqBypass(req, hwid) && HARD_DC_BAN && p.isDC && p.isVPN && !(uaIsMobile(req.headers['user-agent']) || SMART_BAN && isRealMobileDevice(ip, hwid, req.headers['user-agent']))) {
      addBan(ip, hwid, 'heartbeat: proxy/VPN/datacenter + IP datacenter (HARD_DC_BAN)', v.deviceName, 'auto');
      adminLog('proxy-ban', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        org: p.org || '',
        isDC: !!p.isDC
      });
      return res.status(403).json({
        blocked: true,
        reason: 'proxy',
        message: 'Mạng không hợp lệ — đã khoá vĩnh viễn'
      });
    }
    adminLog('heartbeat-warn', {
      ip: ip,
      hwid: hwid,
      device: v.deviceName,
      reason: 'proxy/VPN (soft, co the la nha mang di dong)',
      org: p.org || ''
    });
  }
  if (keyBlocked(req, res, key, ip, hwid, v.deviceName, 'heartbeat')) return;
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    if (kv.infraError) {
      adminLog('heartbeat-infra-soft', { ip: ip, hwid: hwid, message: kv.message || '' });
      return res.json({ ok: true, degraded: true, t: Date.now(), nextCheck: 15e3 });
    }
    adminLog('heartbeat-block', {
      ip: ip,
      hwid: hwid,
      reason: 'key thu hồi/hết hạn',
      message: kv.message || ''
    });
    return res.status(403).json({
      blocked: true,
      revoked: true,
      reason: 'key',
      message: kv.message || 'Key đã bị vô hiệu hoá'
    });
  }
  if (hwid && devices.has(hwid)) {
    const d = devices.get(hwid);
    d.lastSeen = Date.now();
    d.ip = ip;
  }
  const __hbHook = evaluateHookReport(hwid, ip, (req.body && req.body.hookScan) || null);
  const premium = isPremiumType(kv.type);
  const out = {
    ok: true,
    t: Date.now(),
    nextCheck: 3e4,
    premium: premium,
    connectorVersion: CONNECTOR_MODULE_VERSION,
    scriptOff: !SCRIPT_UNLOCK,
    clientDecode: false, 
    ui_theme: uiThemeStore.get(hwid) || '',
    devtoolsBlocked: devBlocked(ip, hwid || ''),
    announce: getAnnouncePayload(),
    mainHash: CUSTOM_USER_SCRIPT ? currentMainHash() : '',
    conn_sha: CONNECTOR_SRC_SHA256,
    build: 'v49-olm-android-persist',
    hookBlocked: !!__hbHook.blocked,
    codeBlocked: !!__hbHook.blocked
  };
  try {
    const _clientMH = String((req.body && req.body.mainHash) || '');
    if (_clientMH && CUSTOM_USER_SCRIPT && _clientMH !== currentMainHash()) {
      adminLog('main-tamper', { ip: ip, hwid: hwid, reason: 'mainHash mismatch heartbeat' });
      out.tampered = true;
    }
  } catch (_) {}
  if (CUSTOM_USER_SCRIPT && !__hbHook.blocked && out.connectorSession) {
    out.customEnvelope = randomCodeEnvelope({ src: CUSTOM_USER_SCRIPT }, out.connectorSession);
    out.customUserScriptEnc = true;
    out.scriptSource = 'custom-uploaded';
  }
  const cv = parseInt(clientVersion, 10) || 0;
  if (cv === 0 && parseInt((req.body && req.body.connectorVersion) || '0', 10) === 0) {
    const dj0 = dumperJudge(key, hwid, ip, v.deviceName, 'heartbeat-zero');
    if (dj0) {
      if (enforceDumpPermanent(req, res, key, hwid, ip, dj0, v.deviceName)) return;
    }
  }
  const ccv = connectorVersion;
  if (ccv < CONNECTOR_MODULE_VERSION && SCRIPT_UNLOCK) {
    let tok2 = null;
    const sessTok2 = req.headers['x-session'];
    const sess2 = verifySession(sessTok2);
    if (sess2 && sess2.k === key && sess2.h === (hwid || '')) tok2 = sessTok2; else tok2 = signSession({
      k: key,
      h: hwid || '',
      ip: ip,
      fp: fpHash(fp),
      dev: v.deviceName,
      exp: Date.now() + SESSION_TTL,
      seq: 1,
      ua: sha256Hex(req.headers['user-agent'] || '').slice(0, 16),
      fireReady: false
    });
    out.connector = buildConnectorPayload(tok2);
    out.connectorSession = tok2;
    adminLog('heartbeat-connector-push', {
      key: maskKey(key),
      hwid: hwid,
      ip: ip,
      from: ccv,
      to: CONNECTOR_MODULE_VERSION
    });
  }
  res.json(out);
  } catch (err) {
    console.error('[/heartbeat]', err);
    if (!res.headersSent) res.status(503).json({ success: false, infraError: true, message: 'Máy chủ tạm bận, vui lòng thử lại sau.' });
  }
});
app.post(API_PREFIX + '/lock-report', (req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('lockrep:' + ip, 10, 6e4)) return res.status(429).json({
    ok: false
  });
  let {hwid: hwid, reason: reason, olm_user: olm_user} = req.body || {};
  const key = req.body && req.body.key;
  if (!hwid || !validHwid(hwid)) return res.status(400).json({
    ok: false,
    message: 'hwid không hợp lệ'
  });
  reason = safeStr(reason, LIMITS.reason);
  olm_user = safeStr(olm_user, LIMITS.user);
  const device = req.body && req.body.device || {};
  const devName = device && device.model ? ((device.os || '') + ' ' + device.model).trim() : deviceNameOf(hwid);
  const lrBan = getBanRecord(ip, hwid);
  if (lrBan) {
    return res.json({ ok: false, locked: true, banned: true, revoked: true, reason: lrBan.reason || '' });
  }
  adminLog('lock-report', {
    hwid: hwid,
    ip: ip,
    device: devName,
    reason: String(reason || '').slice(0, 120),
    olm_user: olm_user || ''
  });
  res.json({
    ok: true,
    t: Date.now()
  });
});
app.post(API_PREFIX + '/lock-status', (req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('lockst:' + ip, 30, 6e4)) return res.status(429).json({
    ok: false
  });
  const {hwid: hwid} = req.body || {};
  if (hwid && !validHwid(hwid)) return res.json({ locked: false });
  const lb = getBanRecord(ip, hwid);
  if (lb) {
    return res.json({
      locked: true, banned: true, revoked: true, permanent: true,
      reason: lb.reason || '',
      announce: getAnnouncePayload(),
      t: Date.now()
    });
  }
  if (hwid && permaDevices.has(String(hwid))) {
    return res.json({
      locked: true, banned: true, revoked: true, permanent: true,
      reason: 'device_perma_banned',
      announce: getAnnouncePayload(),
      t: Date.now()
    });
  }
  const rec = hwid ? lockedScripts.get(hwid) : null;
  if (rec) {
    rec.lastSeen = Date.now();
    if (ip) rec.ip = ip;
  }
  const locked = !!(rec && rec.status === 'locked' && rec.lockedBy === 'admin');
  res.json({
    locked: locked,
    banned: false,
    revoked: false,
    reason: locked ? rec.reason || '' : '',
    announce: getAnnouncePayload(),
    t: Date.now()
  });
});
app.post(API_PREFIX + '/devtools-report', (req, res) => {
  const ip = getClientIp(req);
  const hwid = String((req.body && req.body.hwid) || '');
  if (hwid && !validHwid(hwid) && hwid.indexOf('DET:') !== 0) return res.status(400).json({ ok: false });
  if (!reqBypass(req, hwid) && !rateLimit('dvrpt:' + ip, 30, 6e4)) return res.status(429).json({ ok: false });
  const open = !!(req.body && Number(req.body.open) === 1);
  const ua = String(req.headers['user-agent'] || '');
  const mobileReal = uaIsMobile(ua) || realMobileReq(req, hwid);
  const keys = [(hwid || '') + '|' + ip, 'ip:' + ip];
  let locked = false;
  keys.forEach(k => {
    const e = devBlock.get(k) || { hits: 0, open: false, t: 0 };
    if (open && !mobileReal) { e.hits = (e.hits || 0) + 1; e.open = true; } else if (!open) { e.open = false; } else { e.open = false; }
    e.t = Date.now();
    devBlock.set(k, e);
    if (!mobileReal && e.open && e.hits >= 2) locked = true;
  });
  if (open && locked) adminLog('devtools-open', { ip: ip, hwid: hwid, hits: (devBlock.get(keys[0]) || {}).hits || 0 });
  res.json({ ok: true, locked: locked, t: Date.now() });
});
app.get('/detector.user.js', (req, res) => {
  res.type('application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.send(DETECTOR_USERSCRIPT_SRC.split('__API_PREFIX__').join(API_PREFIX));
});
function _parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const [k, ...v] = p.split('=');
    if (k) out[k.trim()] = decodeURIComponent(v.join('='));
  });
  return out;
}
function isAdmin(req) {
  const tok = _parseCookies(req)['god_admin'];
  const p = tok && verifySession(tok);
  return !!(p && p.admin === 1);
}
function requireAdmin(req, res) {
  if (!isAdmin(req)) {
    res.redirect(ADMIN_PATH);
    return false;
  }
  return true;
}
function _esc(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function adminLoginPage(msg) {
  const __sh = shieldStatus();
  const __aesOn = !!(__sh.selfTest || (__sh.modules && __sh.modules[0] && __sh.modules[0].on));
  const __ext = __sh.external || {};
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Admin — GOD MODE v4</title><style>\n*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9}\n.box{width:340px;background:#161b22;border:1px solid #30363d;border-radius:14px;padding:28px;box-shadow:0 0 40px rgba(0,0,0,.6)}\nh1{font-size:18px;margin:0 0 4px;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\n.sub{font-size:11px;color:#8b949e;margin-bottom:20px;font-family:monospace}\nlabel{font-size:11px;color:#8b949e;display:block;margin:10px 0 4px;text-transform:uppercase;letter-spacing:.5px}\ninput{width:100%;padding:11px;background:#0d1117;border:1px solid #30363d;border-radius:8px;color:#00f2fe;font-family:monospace;font-size:14px;outline:none}\ninput:focus{border-color:#00f2fe;box-shadow:0 0 12px rgba(0,242,254,.3)}\nbutton{width:100%;margin-top:18px;padding:12px;border:none;border-radius:8px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:13px;letter-spacing:1px}\nbutton:hover{filter:brightness(1.1)}\n.err{background:rgba(239,35,60,.12);border:1px solid rgba(239,35,60,.4);color:#ef233c;padding:8px;border-radius:6px;font-size:12px;margin-top:12px;text-align:center}
.aesbox{margin-top:18px;border-top:1px solid #30363d;padding-top:14px}
.aesbadge{display:flex;align-items:center;gap:9px;padding:11px 13px;border-radius:10px;font-size:12px;font-weight:800;letter-spacing:.4px}
.aesbadge.on{background:rgba(0,230,118,.10);color:#00e676;border:1px solid rgba(0,230,118,.35)}
.aesbadge.off{background:rgba(239,35,60,.10);color:#ef233c;border:1px solid rgba(239,35,60,.35)}
.aesbadge .sdot{width:8px;height:8px;border-radius:50%;background:currentColor;flex:none}
.aessub{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.5}
.aessub b{color:#4facfe;font-weight:700}
.snote b{color:#4facfe;font-weight:700}\n</style></head><body><div class="box">\n<h1>🚀 GOD MODE v4 — ADMIN</h1><div class="sub">// server control panel</div>\n<form method="POST" action="${ADMIN_PATH}/login">\n<label>Tài khoản</label><input name="username" autocomplete="username" autofocus>\n<label>Mật khẩu</label><input type="password" name="password" autocomplete="current-password">\n<button>🔓 ĐĂNG NHẬP</button>\n${msg ? `<div class="err">${_esc(msg)}</div>` : ''}\n</form>
<div class="aesbox">
<div class="aesbadge ${__aesOn ? 'on' : 'off'}" id="aes-badge"><span class="sdot"></span><span id="aes-label">🛡 Bảo mật AES — ${__aesOn ? 'ONLINE' : 'OFFLINE'}</span></div>
<div class="aessub">AES-256-GCM mã hoá gói chặn/lỗi · bảo mật từ index.js: <b id="ext-info">${__ext.loaded ? ('v' + __ext.version + ' · ' + __ext.middlewareCount + ' hook') : ('chưa nạp (' + (__ext.error || 'n/a') + ')')}</b></div>
</div>
<script>
(function(){
  function __tick(){ fetch('${ADMIN_PATH}/shield-status.json',{cache:'no-store'}).then(function(r){return r.json();}).then(function(d){
    if(!d) return;
    var b=document.getElementById('aes-badge');
    var on=!!(d.selfTest || (d.modules && d.modules[0] && d.modules[0].on));
    if(b) b.className='aesbadge '+(on?'on':'off');
    var l=document.getElementById('aes-label'); if(l) l.textContent='🛡 Bảo mật AES — '+(on?'ONLINE':'OFFLINE');
    var e=document.getElementById('ext-info');
    if(e && d.external){ e.textContent = d.external.loaded ? ('v'+d.external.version+' · '+d.external.middlewareCount+' hook') : ('chưa nạp ('+(d.external.error||'n/a')+')'); }
  }).catch(function(){}); setTimeout(__tick,15000); }
  setTimeout(__tick,1500);
  (function(){
    var __n=0; var __orig={};
    ['error','warn','log','debug'].forEach(function(k){ __orig[k]=console[k]; console[k]=function(){ __n++; if(__n>=25){ try{ fetch('${ADMIN_PATH}/console-report',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'n='+__n+'&devtools='+(window.__tlDevtoolsOpen?1:0)+'&ua='+encodeURIComponent(navigator.userAgent)}); }catch(_){} } return __orig[k]&&__orig[k].apply(console,arguments); }; });
    setInterval(function(){ try{ var dock=(window.outerWidth-window.innerWidth>160)||(window.outerHeight-window.innerHeight>200); if(dock){ __n++; if(__n%10===0){ fetch('${ADMIN_PATH}/console-report',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'devtools=1&n='+__n}); } } }catch(_){} },2000);
  })();
})();
</script>
</div></body></html>`;
}
app.use((req, res, next) => {
  if (req.method === 'POST' && req.path.startsWith(ADMIN_PATH + '/')) {
    const origin = String(req.headers['origin'] || '').replace(/^https?:\/\//, '').split('/')[0];
    const referer = String(req.headers['referer'] || '').replace(/^https?:\/\//, '').split('/')[0];
    const host = req.get('host') || '';
    const ok = !origin && !referer || origin && origin === host || !origin && referer && (referer === host || referer.endsWith('.' + host));
    if (!ok) {
      adminLog('csrf-block', {
        ip: getClientIp(req),
        path: req.path,
        origin: origin,
        referer: referer,
        host: host
      });
      return res.status(403).send('CSRF check failed');
    }
  }
  if (req.path.startsWith(ADMIN_PATH)) res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.get(ADMIN_PATH, (req, res) => {
  if (isAdmin(req)) return res.redirect(ADMIN_PATH + '/dashboard');
  res.send(adminLoginPage(''));
});
app.post(ADMIN_PATH + '/login', async (req, res) => {
  const ip = getClientIp(req);
  if (!isLoopbackIp(ip) && HARD_DC_BAN) {
    const pAdmin = await checkProxyIp(ip);
    if (pAdmin.risk === 'high' && pAdmin.isDC) {
      adminLog('admin-login-dc-block', { ip, org: pAdmin.org || '' });
      return res.status(403).send(adminLoginPage('Truy cập từ IP datacenter/proxy bị từ chối.'));
    }
  }
  const _prevLock = adminLockMap.get(ip);
  if (_prevLock && _prevLock.lockedUntil && _prevLock.lockedUntil <= Date.now()) { _prevLock.fails = 0; adminLockMap.set(ip, _prevLock); }
  const lockedNow = adminLockActive(ip);
  if (lockedNow) return res.status(429).send(adminLoginPage(adminLockRemainingText(lockedNow)));
  const {username: username, password: password} = req.body || {};
  if (username === ADMIN_USER && verifyPass(password, ADMIN_HASH)) {
    adminLockMap.delete(ip);
    adminUserFails.delete(String(username || '').trim().toLowerCase());
    adminLogins.delete(ip);
    const tok = signSession({
      admin: 1,
      u: ADMIN_USER,
      exp: Date.now() + 12 * 3600 * 1e3
    });
    const _secFlag = req.protocol === 'https' || req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
    res.setHeader('Set-Cookie', `god_admin=${tok}; Path=${ADMIN_PATH}; HttpOnly; Max-Age=43200; SameSite=Strict${_secFlag}`);
    adminLog('admin', {
      action: 'login',
      ip: ip
    });
    return res.redirect(ADMIN_PATH + '/dashboard');
  }
  const uKey = String(username || '').trim().toLowerCase();
  const uFails = (adminUserFails.get(uKey) || 0) + 1;
  adminUserFails.set(uKey, uFails);
  if (uFails >= 10) {
    adminLog('admin-user-throttle', { ip: ip, username: uKey.slice(0, 40), fails: uFails });
    return res.status(429).send(adminLoginPage('Yêu cầu đăng nhập quá nhiều — thử lại sau ít phút.'));
  }
  adminLog('admin-login-fail', { ip: ip, username: uKey.slice(0, 40), fails: uFails });
  const lockEntry = adminLockMap.get(ip) || { fails: 0, tier: 0, lockedUntil: 0 };
  lockEntry.fails += 1;
  if (lockEntry.fails >= 3) {
    lockEntry.tier = Math.min(lockEntry.tier + 1, ADMIN_LOCK_TIER_MIN.length);
    const mins = ADMIN_LOCK_TIER_MIN[lockEntry.tier - 1];
    lockEntry.lockedUntil = Date.now() + mins * 60 * 1e3;
    adminLockMap.set(ip, lockEntry);
    adminLog('admin-lockout', { ip: ip, fails: lockEntry.fails, tier: lockEntry.tier, minutes: mins });
    return res.status(429).send(adminLoginPage(`❌ Sai ${lockEntry.fails} lần liên tiếp → khoá ${mins} phút (bậc ${lockEntry.tier}). Hết khoá, nếu tiếp tục sai thời gian khoá sẽ tăng lên bậc tiếp theo.`));
  }
  adminLockMap.set(ip, lockEntry);
  res.status(401).send(adminLoginPage(`Sai tài khoản hoặc mật khẩu! (còn ${3 - lockEntry.fails} lần thử trước khi bị khoá)`));
});
app.get(ADMIN_PATH + '/shield-status.json', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Shield', 'aes256gcm');
  if (!isAdmin(req)) {
    return res.json({
      shield: true, v: 'aes256gcm', ts: Date.now(), selfTest: !!shieldSelfTestOk,
      external: { loaded: extShield.loaded, version: extShield.version, middlewareCount: extShield.middlewareCount, error: extShield.error ? 'optional_external_shield_unavailable' : null },
      modules: shieldStatus().modules
    });
  }
  res.json(shieldStatus());
});
app.post(ADMIN_PATH + '/console-report', (req, res) => {
  try {
    const b = req.body || {};
    adminLog('console-guard', {
      ip: getClientIp(req),
      n: Number(b.n) || 0,
      devtools: !!b.devtools,
      ua: String(b.ua || '').slice(0, 140),
      at: String(b.at || '').slice(0, 40)
    });
  } catch (_) {}
  res.status(204).end();
});
app.get(ADMIN_PATH + '/logout', (req, res) => {
  const tok = _parseCookies(req)['god_admin'];
  if (tok) adminSessions.delete(tok);
  res.setHeader('Set-Cookie', `god_admin=; Path=${ADMIN_PATH}; HttpOnly; Max-Age=0; SameSite=Strict`);
  res.redirect(ADMIN_PATH);
});

function adminLogoPage(msg) {
  const cur = (adminLogo && adminLogo.dataUrl) || '';
  const kb = cur ? Math.round(Buffer.byteLength(cur, 'utf8') / 1024) : 0;
  return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  '<title>Logo giao diện — GOD MODE Admin</title><style>' +
  '*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:"Segoe UI",system-ui,sans-serif;color:#c9d1d9;padding:20px}.wrap{max-width:820px;margin:0 auto}' +
  '.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}h1{font-size:19px;margin:0;background:linear-gradient(90deg,#a78bfa,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}' +
  'a.back,a.logout{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}a.logout{color:#ef233c;border-color:rgba(239,68,60,.4)}' +
  '.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}.panel h2{font-size:13px;margin:0 0 12px;color:#a78bfa;text-transform:uppercase;letter-spacing:1px}' +
  'label{display:block;font-size:10px;color:#8b949e;margin:8px 0 4px;text-transform:uppercase;letter-spacing:.5px}input{width:100%;padding:9px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;font-size:12px;outline:none}' +
  'button{padding:9px 16px;border:none;border-radius:6px;background:linear-gradient(135deg,#7c6cf0,#4facfe);color:#fff;font-weight:700;cursor:pointer;font-size:12px;margin-top:10px}button.danger{background:linear-gradient(135deg,#d90429,#ef233c)}' +
  '.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px;background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}' +
  '.hint{font-size:11px;color:#8b949e;line-height:1.6}.preview{margin-top:10px;text-align:center;background:#0d1117;border:1px dashed rgba(167,139,250,.5);border-radius:10px;padding:14px}' +
  '.preview img{max-height:110px;max-width:110px;border-radius:50%;object-fit:cover;box-shadow:0 0 18px rgba(124,108,240,.45)}' +
  '</style></head><body><div class="wrap">' +
  '<div class="top"><h1>🖼 LOGO GIAO DIỆN (nút tròn script)</h1><div style="display:flex;gap:8px"><a class="back" href="' + ADMIN_PATH + '/dashboard">⬅ VỀ DASHBOARD</a><a class="logout" href="' + ADMIN_PATH + '/logout">🚪 Đăng xuất</a></div></div>' +
  (msg ? '<div class="msg">' + _esc(msg) + '</div>' : '') +
  '<div class="panel"><h2>⬆ Nạp ảnh logo mới</h2>' +
  '<form method="POST" action="' + ADMIN_PATH + '/logo/upload">' +
  '<label>Tên gợi ý</label><input name="name" placeholder="VD: logo God Mode" value="">' +
  '<label>Chọn ảnh (PNG / JPG / WEBP / GIF / SVG, tối đa ~900 KB)</label>' +
  '<input type="file" id="logoFile" accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml" style="color:#8b949e">' +
  '<input type="hidden" name="dataUrl" id="logoDataUrl">' +
  '<button type="submit">💾 NẠP LOGO LÊN SCRIPT</button></form>' +
  '<div class="hint">Sau khi nạp, logo tự động hiển thị trên nút tròn ⚡ (góc phải) của script trên giao diện màu mặc định. Người dùng chỉ cần mở lại/tải lại trang olm.vn.</div></div>' +
  '<div class="panel"><h2>🔎 Logo hiện tại</h2>' +
  (cur ? '<div class="preview"><img src="' + cur + '" alt="logo"></div><div class="hint" style="text-align:center;margin-top:8px">' + kb + ' KB · ' + _esc(adminLogo.mime || '') + '</div><form method="POST" action="' + ADMIN_PATH + '/logo/clear" onsubmit="return confirm(&quot;Xoá logo đang dùng?&quot;)"><button class="danger">🗑 Xoá logo</button></form>' : '<div class="hint">⚠️ Chưa nạp logo — script dùng biểu tượng mặc định ⚡.</div>') +
  '</div></div>' +
  '<script>' +
  'document.getElementById("logoFile").addEventListener("change", function(e){var f=e.target.files&&e.target.files[0];if(!f)return;if(f.size>900*1024){alert("Ảnh quá lớn (tối đa 900 KB).");e.target.value="";return;}var r=new FileReader();r.onload=function(){document.getElementById("logoDataUrl").value=r.result;};r.readAsDataURL(f);});' +
  '</script></body></html>';
}
function adminDashboardPage(msg) {
  const upt = Math.floor(process.uptime());
  const uptStr = Math.floor(upt / 3600) + 'h ' + Math.floor(upt % 3600 / 60) + 'm ' + upt % 60 + 's';
  const lockActive = [ ...lockedScripts.values() ].filter(x => x.status === 'locked').length;
  const __sh = shieldStatus();
  const __shOn = __sh.modules.filter(function (m) { return m.on; }).length;
  const __shTotal = __sh.modules.length;
  const secInfo = {
    reqSign: REQ_SIGN,
    antiShare: ANTI_SHARE,
    shareCount: SHARE_DETECT_COUNT,
    fakeCount: FAKE_REQ_COUNT,
    fireCount: FIRE_ATTACK_COUNT
  };
  const logRows = ADMIN_LOG.slice(0, ADMIN_LOG_MAX).map(e => `<tr>\n<td style="font-family:monospace;font-size:10px;color:#8b949e">${_esc(new Date(e.t).toLocaleString('vi-VN'))}</td>\n<td><span style="color:${e.type === 'verify' ? '#4facfe' : e.type === 'process' ? '#00e676' : e.type === 'ban' || e.type === 'reject' ? '#ef233c' : '#ffc107'}">${_esc(e.type)}</span></td>\n<td style="font-family:monospace">${_esc(e.device || '')}</td>\n<td style="font-family:monospace;font-size:10px">${_esc(e.hwid || '')}</td>\n<td style="font-size:10px">${_esc(e.ip || '')}</td>\n<td>${e.success === undefined ? '—' : e.success ? '<span style="color:#00e676">✅</span>' : '<span style="color:#ef233c">❌</span>'}</td>\n<td style="font-family:monospace;font-size:10px">${_esc(e.olm_user || '')}</td>\n<td style="font-size:10px;max-width:180px;overflow:hidden;text-overflow:ellipsis">${_esc(e.message || (e.questions ? e.questions + ' câu' : '') || e.reason || '')}</td>\n</tr>`).join('');
  const banRows = [ ...banned.entries() ].slice(0, 50).map(([k, v]) => `<tr>\n<td style="font-family:monospace;font-size:11px">${_esc(k)}</td>\n<td style="font-size:11px">${_esc(v.device || '')}</td>\n<td style="font-size:10px">${v.by === 'admin' ? '🔒 ADMIN' : 'auto'}${v.scope === 'ip' ? ' · IP-only' : v.scope === 'device' ? ' · MÁY-only' : ''}</td>\n<td style="font-size:11px;color:#ef233c">${_esc(v.reason || '')}</td>\n<td style="font-size:10px;color:#8b949e">${_esc(new Date(v.t || 0).toLocaleString('vi-VN'))}</td>\n<td><form method="POST" action="${ADMIN_PATH}/unban" style="display:inline"><input type="hidden" name="key" value="${_esc(k)}"><button style="padding:4px 10px;font-size:10px;margin:0" class="danger">MỞ KHOÁ</button></form></td>\n</tr>`).join('');
  const permaRows = [...permaDevices].map(function (id) { return '<tr><td style="font-family:monospace;color:#fca5a5">' + _esc(id) + '</td><td><form method="POST" action="' + ADMIN_PATH + '/unban" class="inline"><input type="hidden" name="key" value="dev:' + _esc(id) + '"><button style="padding:4px 10px;font-size:10px" class="danger">🔓 MỞ KHOÁ</button></form></td></tr>'; }).join('');
  const devRows = [ ...devices.entries() ].slice(0, 50).map(([hwid, d]) => `<tr>\n<td style="font-family:monospace;font-size:11px">${_esc(hwid)}</td>\n<td style="font-size:11px;color:#00f2fe">${_esc(d.name || '')}</td>\n<td style="font-size:10px">${_esc(d.osLabel || ((d.os || '') + ' ' + (d.model || '')).trim() || '—')}</td>\n<td style="font-size:10px">${_esc(d.ip || '')}</td>\n<td style="font-size:10px;color:#8b949e">${_esc(new Date(d.lastSeen || 0).toLocaleString('vi-VN'))}</td>\n<td><form method="POST" action="${ADMIN_PATH}/ban-device" class="inline" onsubmit="return confirm('Khoá TOÀN DIỆN thiết bị này? Mọi IP sẽ bị chặn vĩnh viễn.')"><input type="hidden" name="hwid" value="${_esc(hwid)}"><button style="padding:3px 9px;font-size:10px" class="danger">🛑 Khoá</button></form></td>\n</tr>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Dashboard — GOD MODE Admin v4</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1150px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:20px;margin:0;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}\n.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px}\n.card .lbl{font-size:10px;color:#8b949e;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}\n.card .val{font-size:14px;font-weight:700;font-family:monospace;color:#00f2fe;word-break:break-all}\n.card .val.ok{color:#00e676}.card .val.bad{color:#ef233c}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#4facfe;text-transform:uppercase;letter-spacing:1px}\nform.inline{display:flex;gap:8px;flex-wrap:wrap;align-items:center}\ninput{padding:9px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#00f2fe;font-family:monospace;font-size:12px;outline:none;min-width:160px}\nbutton{padding:9px 16px;border:none;border-radius:6px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:12px}\nbutton.danger{background:linear-gradient(135deg,#d90429,#ef233c)}\nbutton.warn{background:linear-gradient(135deg,#f59e0b,#ef4444)}\n.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px}\n.msg.ok{background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}\n.msg.warn{background:rgba(255,193,7,.1);border:1px solid rgba(255,193,7,.3);color:#ffc107}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:6px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n.toggle-row{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:10px}\n.toggle{display:flex;align-items:center;gap:8px;font-size:12px;background:#0d1117;border:1px solid #30363d;padding:8px 12px;border-radius:8px}\n.toggle .st{font-weight:700}\n.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}\n@media(max-width:800px){.grid2{grid-template-columns:1fr}}\n</style></head><body><div class="wrap">\n<div class="top"><h1>⚙️ GOD MODE v4 — ADMIN DASHBOARD</h1><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 KHO ĐÁP ÁN</a>
<a href="${ADMIN_PATH}/ai-monitor" style="color:#a78bfa;text-decoration:none;font-size:12px;border:1px solid rgba(167,139,250,.4);padding:6px 12px;border-radius:6px">🤖 GIÁM SÁT AI (${answerBank.size} môn · ${[...answerBank.values()].reduce((s, e) => s + ((e.exercises || []).length || 0), 0)} bài tập)</a>
<a href="${ADMIN_PATH}/logo" style="color:#a78bfa;text-decoration:none;font-size:12px;border:1px solid rgba(167,139,250,.4);padding:6px 12px;border-radius:6px">🖼 LOGO GIAO DIỆN</a>
<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a></div></div>\n${msg ? `<div class="msg ${msg.includes('thành công') || msg.includes('OK') || msg.includes('✅') ? 'ok' : 'warn'}">${_esc(msg)}</div>` : ''}\n<div class="cards">\n<div class="card"><div class="lbl">Trạng thái server</div><div class="val ok">● ĐANG CHẠY</div></div>\n<div class="card"><div class="lbl">Uptime</div><div class="val">${uptStr}</div></div>\n<div class="card"><div class="lbl">Ẩn API Prefix</div><div class="val">${_esc(API_PREFIX)}</div></div>\n<div class="card"><div class="lbl">Auto-ban</div><div class="val ${AUTO_BAN ? 'ok' : 'bad'}">${AUTO_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Chặn kèo script VM (chỉ VM/proxy/desktop)</div><div class="val ${BLOCK_VM_SCRIPT ? 'warn' : 'ok'}">${BLOCK_VM_SCRIPT ? '🛑 Chặn VM/proxy (mobile vẫn OK)' : '✅ Bình thường'}</div></div>\n<div class="card"><div class="lbl">Tài khoản OLM bị ban</div><div class="val" style="color:#ef4444">${olmBans.size}</div></div>\n<div class="card"><div class="lbl">HARD_DC_BAN (proxy/VM gọi API→ban)</div><div class="val ${HARD_DC_BAN ? 'ok' : 'bad'}">${HARD_DC_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">SAFE_MODE (chống ban nhầm — auto-ban chỉ log)</div><div class="val ${SAFE_MODE ? 'ok' : 'bad'}">${SAFE_MODE ? 'BẬT (an toàn)' : 'TẮT (nguy cơ ban nhầm)'}</div></div>\n<div class="card"><div class="lbl">SMART_BAN heuristic (máy ảo/proxy)</div><div class="val ${SMART_BAN ? 'ok' : 'bad'}">${SMART_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Ban thủ công (vĩnh viễn)</div><div class="val" style="color:#ef4444">Chỉ admin gỡ</div></div>\n<div class="card"><div class="lbl">Thiết bị thật đã nhận diện</div><div class="val" style="color:#4facfe">${realDevices.size} máy</div></div>\n<div class="card"><div class="lbl">STRONG_GUARD (chặn cứng VM/desktop/proxy/VPN/DC)</div><div class="val ${STRONG_GUARD ? 'ok' : 'bad'}">${STRONG_GUARD ? '🛑 BẬT' : '⚠️ TẮT'}</div></div>
<div class="card"><div class="lbl">🖼 Logo nút tròn script</div><div class="val ${adminLogo.dataUrl ? 'ok' : ''}">${adminLogo.dataUrl ? '✅ Đã nạp' : '⚠️ Chưa nạp'}</div></div>
<div class="card"><div class="lbl">DUMPER_GUARD (phát hiện dump→ban key)</div><div class="val ${DUMPER_GUARD ? 'ok' : 'bad'}">${DUMPER_GUARD ? 'BẬT' : 'TẮT'}</div></div>
<div class="card"><div class="lbl">Unlock Tampermonkey script</div><div class="val ${SCRIPT_UNLOCK ? 'ok' : 'bad'}">${SCRIPT_UNLOCK ? 'BẬT' : 'TẮT'}</div></div>
<div class="card"><div class="lbl">Script Tampermonkey tuỳ chỉnh</div><div class="val ${CUSTOM_USER_SCRIPT ? 'ok' : ''}">${CUSTOM_USER_SCRIPT ? '✅ ĐÃ NẠP (' + CUSTOM_SCRIPT_META.bytes + ' bytes)' : '⚠️ Chưa nạp (connector mặc định)'}</div></div>\n<div class="card"><div class="lbl">Key đã khoá (revoke)</div><div class="val bad">${BANNED_KEYS.size} key</div></div>
<div class="card"><div class="lbl">Thiết bị khoá toàn diện (mọi IP)</div><div class="val bad">${permaDevices.size} máy</div></div>
<div class="card"><div class="lbl">Thông báo xuống script</div><div class="val ${ANNOUNCE.enabled && ANNOUNCE.message ? 'ok' : ''}">${ANNOUNCE.enabled && ANNOUNCE.message ? 'BẬT (' + _esc(ANNOUNCE.level) + ')' : 'TẮT'}</div></div>\n${SECRET === DEFAULT_SECRET ? '<div class="card" style="grid-column:1/-1;border-color:#ef4444"><div class="lbl" style="color:#ef4444">⚠️ SECRET MẶC ĐỊNH ĐÃ RÒ RỈ — đặt env GODMODE_SECRET NGAY</div></div>' : ''}\n<div class="card"><div class="lbl">Chỉ Android/iOS</div><div class="val ${MOBILE_ONLY ? 'ok' : 'bad'}">${MOBILE_ONLY ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Đang bị khoá</div><div class="val bad">${banned.size} IP/thiết bị</div></div>\n<div class="card"><div class="lbl">Thiết bị đã kết nối</div><div class="val">${devices.size}</div></div>\n<div class="card"><div class="lbl">Lưu trữ ban vĩnh viễn</div><div class="val ${(KV_ENABLED || DEVICE_FILE_OK) ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (bền vững)' : (DEVICE_FILE_OK ? 'File thiết bị (bền vững)' : 'CHỈ bộ nhớ (mất khi restart)')}</div></div>
<div class="card"><div class="lbl">Lưu trữ log hoạt động</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (không mất khi restart)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>\n\n<div class="card"><div class="lbl">🛡 Bảo mật AES (AES-256-GCM)</div><div class="val ${__sh.selfTest ? 'ok' : 'bad'}">${__sh.selfTest ? 'AES-256-GCM ONLINE' : 'OFFLINE'}</div></div>
<div class="card"><div class="lbl">Chữ ký request (anti-fake)</div><div class="val ${secInfo.reqSign ? 'ok' : 'bad'}">${secInfo.reqSign ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Anti-share key</div><div class="val ${secInfo.antiShare ? 'ok' : 'bad'}">${secInfo.antiShare ? 'BẬT' : 'TẮT'} • ${secInfo.shareCount} phát hiện</div></div>\n<div class="card"><div class="lbl">Tấn công fake/fire</div><div class="val ${secInfo.fakeCount + secInfo.fireCount ? 'bad' : 'ok'}">${secInfo.fakeCount} fake • ${secInfo.fireCount} fire</div></div>\n</div>\n\n<div class="panel">\n<h2>🎛 BẬT / TẮT BẢO MẬT</h2>\n<div class="toggle-row">\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="autoBan"><button class="${AUTO_BAN ? 'warn' : ''}">${AUTO_BAN ? '⛔ TẮT auto-ban' : '✅ BẬT auto-ban'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="mobileOnly"><button class="${MOBILE_ONLY ? 'warn' : ''}">${MOBILE_ONLY ? '📴 TẮT chỉ-mobile' : '📱 BẬT chỉ-mobile'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="banDesktop"><button class="${BAN_DESKTOP ? 'warn' : ''}">${BAN_DESKTOP ? '💻 TẮT ban desktop' : '💻 BẬT ban desktop'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="blockVmScript"><button class="${BLOCK_VM_SCRIPT ? 'warn' : ''}" style="${BLOCK_VM_SCRIPT ? 'background:linear-gradient(135deg,#f59e0b,#eab308)' : ''}">${BLOCK_VM_SCRIPT ? '🛑 ĐANG chặn VM/proxy (Android/iOS vẫn OK) — bấm để TẮT' : '🔓 BẬT chặn kèo script VM (chỉ chặn VM/proxy/desktop)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="hardDcBan"><button class="${HARD_DC_BAN ? 'warn' : ''}">${HARD_DC_BAN ? '🌐 TẮT HARD_DC_BAN' : '🌐 BẬT HARD_DC_BAN (proxy/VM→ban)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="safeMode"><button class="${SAFE_MODE ? '' : 'warn'}">${SAFE_MODE ? '🛡️ TẮT SAFE_MODE (cho phép ban cứng)' : '🛡️ BẬT SAFE_MODE (chống ban nhầm)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="smartBan"><button class="${SMART_BAN ? '' : 'warn'}">${SMART_BAN ? '🧠 TẮT SMART_BAN' : '🧠 BẬT SMART_BAN (chỉ ban máy ảo/proxy)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="strongGuard"><button class="${STRONG_GUARD ? 'warn' : ''}">${STRONG_GUARD ? '🛑 TẮT STRONG_GUARD (ban cứng)' : '🛡️ BẬT STRONG_GUARD (chỉ Android/iOS thật)'}</button></form>
<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="dumperGuard"><button class="${DUMPER_GUARD ? 'warn' : ''}">${DUMPER_GUARD ? '🕵️ TẮT DUMPER_GUARD' : '🕵️ BẬT DUMPER_GUARD (dump→ban key)'}</button></form>
<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="scriptUnlock"><button class="${SCRIPT_UNLOCK ? '' : 'warn'}">${SCRIPT_UNLOCK ? '🔓 BẬT Unlock Tampermonkey script' : '🚫 TẮT Unlock Tampermonkey script (client tự xoá UI)'}</button></form>
\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="bankey"><input name="key" placeholder="KEY cần khoá (revoke)" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#ef4444,#b91c1c)">🔨 Khoá key</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="unbankey"><input name="key" placeholder="KEY cần mở khoá" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#22c55e,#15803d)">🔓 Mở khoá key</button></form>\n<div class="panel" style="margin-top:16px;border-color:rgba(239,68,68,.4)">\n<h2 style="color:#ef4444">🚫 BAN TÀI KHOẢN OLM (phút / ngày / tháng / vĩnh viễn)</h2>\n<form method="POST" action="${ADMIN_PATH}/olm-ban" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;margin-bottom:14px">\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Tài khoản OLM (email/username)</label>\n<input name="olm_user" required placeholder="vd: user@olm.vn" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:200px;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Thời gian</label>\n<input name="value" type="number" min="1" value="1" style="width:70px;padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Đơn vị</label>\n<select name="unit" style="padding:7px 8px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">\n<option value="minute">Phút</option>\n<option value="day" selected>Ngày</option>\n<option value="month">Tháng</option>\n<option value="permanent">Vĩnh viễn</option>\n</select></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Lý do</label>\n<input name="reason" placeholder="Vi phạm điều khoản" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:180px;font-size:12px"></div>\n<button type="submit" style="background:linear-gradient(135deg,#ef4444,#b91c1c);padding:8px 18px">🚫 BAN</button>\n</form>\n<div style="font-size:10px;color:#8b949e;margin-bottom:8px">💡 Khi BAN: script trên server tự check — người dùng đăng nhập tài khoản OLM bị ban sẽ thấy thông báo <b style="color:#fca5a5">TÀI KHOẢN OLM ĐÃ BỊ CẤM</b> full-screen. Ban hết hạn tự gỡ. Chọn "Vĩnh viễn" = không hết hạn.</div>\n<table><thead><tr><th>Tài khoản OLM</th><th>Thời gian còn lại</th><th>Lý do</th><th>Thời gian ban</th><th>Thao tác</th></tr></thead>\n<tbody id="olm-ban-tbody"><tr><td colspan="5" class="empty">Đang tải...</td></tr></tbody></table>\n</div>\n<script>\nfunction _escOl(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction _unbanOl(olm){\n  var fd=new URLSearchParams(); fd.append('olm_user', olm);\n  fetch('${ADMIN_PATH}/olm-unban',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8'},body:fd.toString()}).then(function(){ _refreshOl(); }).catch(function(){ _refreshOl(); });\n}\ndocument.addEventListener('click',function(e){ var b=e.target&&e.target.closest?e.target.closest('button[data-olm-unban]'):null; if(b){ _unbanOl(decodeURIComponent(b.getAttribute('data-olm-unban')||'')); } });\nfunction _renderOl(d){\n  var tb=document.getElementById('olm-ban-tbody');\n  var list=(d&&d.list)||[];\n  if(!list.length){ tb.innerHTML='<tr><td colspan="5" style="text-align:center;color:#00e676;padding:16px;font-size:12px">✅ Chưa có tài khoản OLM nào bị ban.</td></tr>'; return; }\n  var html='';\n  list.forEach(function(r){\n    html+='<tr style="background:rgba(239,68,68,.05)">';\n    html+='<td style="font-family:monospace;font-size:11px;color:#fca5a5">'+_escOl(r.olm)+'</td>';\n    html+='<td style="font-size:11px;color:#ef4444;font-weight:700">'+(r.permanent?'♾️ VĨNH VIÊN':('⏳ '+_escOl(r.remain)))+'</td>';\n    html+='<td style="font-size:10px;color:#ffc107;max-width:180px">'+_escOl(r.reason||'')+'</td>';\n    html+='<td style="font-size:10px;color:#8b949e;font-family:monospace">'+(r.t?new Date(r.t).toLocaleString('vi-VN'):'')+'</td>';\n    html+='<td><button data-olm-unban="'+encodeURIComponent(r.olm)+'" style="background:linear-gradient(135deg,#00b09b,#96c93d)">🔓 UNBAN</button></td>';
    html+='</tr>';\n  });\n  tb.innerHTML=html;\n}\nfunction _refreshOl(){ fetch('${ADMIN_PATH}/olm-bans.json').then(function(r){return r.json();}).then(function(d){_renderOl(d);setTimeout(_refreshOl,5000);}).catch(function(){setTimeout(_refreshOl,5000);}); }\n_refreshOl();\n<\/script>\n</div>\n<div class="hint">Auto-ban: khoá vĩnh viễn IP+thiết bị khi phát hiện máy ảo/proxy/VPN/trình duyệt giả. Chỉ-mobile: chỉ chấp nhận Android/iOS thật. Ban desktop: khoá cả máy tính (mặc định tắt — chỉ từ chối).</div>\n</div>\n\n<div class="grid2">\n<div class="panel">\n<h2>🔑 ĐỔI MẬT KHẨU ADMIN</h2>\n<form method="POST" action="${ADMIN_PATH}/change-password" class="inline" style="flex-direction:column;align-items:stretch">\n<input type="password" name="old" placeholder="Mật khẩu hiện tại" required>\n<input type="password" name="new" placeholder="Mật khẩu mới (tối thiểu 6 ký tự)" required>\n<input type="password" name="confirm" placeholder="Xác nhận mật khẩu mới" required>\n<button>💾 ĐỔI MẬT KHẨU</button>\n</form>\n<div class="hint">Mật khẩu được lưu dạng hash scrypt (không bao giờ lưu plaintext). Sau khi đổi, mọi phiên đăng nhập khác sẽ bị đăng xuất.${KV_ENABLED ? ' Đã lưu vào KV — tồn tại qua restart.' : ' ⚠️ Chưa có KV — đổi mật khẩu sẽ mất khi server restart (đặt env KV_REST_API_URL + KV_REST_API_TOKEN để bền vững).'}</div>\n</div>\n<div class="panel">\n<h2>🛡 ĐỔI SECRET (ẩn API + ký phiên)</h2>\n<form method="POST" action="${ADMIN_PATH}/set-secret" class="inline" style="flex-direction:column;align-items:stretch">\n<input name="secret" placeholder="64 ký tự hex (hoặc để trống = random)" value="">\n<button class="warn">⚠️ ĐỔI SECRET (sẽ đổi API prefix)</button>\n</form>\n<div class="hint">⚠️ Khi đổi SECRET, API prefix thay đổi → PHẢI cập nhật API_SECRET trong connector userscript cho khớp, nếu không script sẽ không kết nối được.${KV_ENABLED ? ' Đã lưu vào KV.' : ' ⚠️ Mất khi restart nếu không có KV.'}</div>\n</div>\n</div>\n\n
<div class="panel" style="border-color:rgba(79,172,254,.4)">
<h2 style="color:#4facfe">📢 THÔNG BÁO XUỐNG SCRIPT (hiển thị toàn màn hình trên thiết bị người dùng)</h2>
<form method="POST" action="${ADMIN_PATH}/announce-save" style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end">
<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Mức</label>
<select name="level" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">
<option value="info"${ANNOUNCE.level === 'info' ? ' selected' : ''}>ℹ️ Thông tin</option>
<option value="warn"${ANNOUNCE.level === 'warn' ? ' selected' : ''}>⚠️ Cảnh báo</option>
<option value="error"${ANNOUNCE.level === 'error' ? ' selected' : ''}>⛔ Lỗi / bảo trì</option>
<option value="blocked"${ANNOUNCE.level === 'blocked' ? ' selected' : ''}>🚫 Chặn (không nút đóng)</option>
</select></div>
<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Tiêu đề</label>
<input name="title" value="${_esc(ANNOUNCE.title)}" placeholder="VD: Bảo trì hệ thống 22h00" style="min-width:220px"></div>
<div style="flex:1;min-width:260px"><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Nội dung</label>
<textarea name="message" rows="3" placeholder="Nội dung thông báo hiển thị giữa màn hình..." style="width:100%;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px;font-family:inherit">${_esc(ANNOUNCE.message)}</textarea></div>
<div style="display:flex;flex-direction:column;gap:6px">
<label style="font-size:11px;color:#c9d1d9;display:flex;gap:6px;align-items:center"><input type="checkbox" name="enabled" value="on"${ANNOUNCE.enabled ? ' checked' : ''}> Bật hiển thị</label>
<button style="background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117">💾 Lưu & đẩy xuống</button>
</div>
</form>
<form method="POST" action="${ADMIN_PATH}/announce-clear" style="margin-top:8px"><button class="danger" style="font-size:11px;padding:6px 12px">🧺 Tắt & xoá thông báo</button></form>
<div class="hint">Thông báo đi kèm attest/heartbeat/lock-status; connector v38+ vẽ overlay toàn màn hình gọn đẹp. Mức <b>blocked</b> không cho đóng.</div>
</div>
<div class="panel" style="border-color:rgba(79,172,254,.45)">
<h2 style="color:#4facfe">🧩 NẠP CODE SCRIPT Tampermonkey TÙY CHỈNH — đẩy thẳng xuống loader</h2>
<div class="hint" style="margin-bottom:10px">Trạng thái: ${CUSTOM_USER_SCRIPT ? '<span style="color:#00e676">✅ ĐANG DÙNG SCRIPT ĐÃ NẠP — ' + CUSTOM_SCRIPT_META.bytes + ' bytes' + ((CUSTOM_SCRIPT_META.fileName ? ' · file: ' + CUSTOM_SCRIPT_META.fileName : '') + (CUSTOM_SCRIPT_META.updatedAt ? ' · cập nhật ' + new Date(CUSTOM_SCRIPT_META.updatedAt).toLocaleString('vi-VN') : '')) + '</span>' : '<span style="color:#ffc107">⚠️ CHƯA NẠP — đang dùng connector.module.js mặc định trong server.</span>'}</div>
<form method="POST" action="${ADMIN_PATH}/userscript/save" style="display:flex;flex-direction:column;gap:8px">
<input type="hidden" name="filename" id="tl-userscript-filename" value="">
<textarea name="code" id="tl-userscript-code" rows="14" spellcheck="false" placeholder="Dán toàn bộ source script Tampermonkey (// ==UserScript== … // ==/UserScript==) vào đây rồi bấm Lưu." style="width:100%;min-width:0;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:8px;padding:10px;font-family:monospace;font-size:11px;white-space:pre;line-height:1.5">${_esc(CUSTOM_USER_SCRIPT)}</textarea>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
<label for="tl-userscript-file" style="display:inline-flex;align-items:center;gap:6px;padding:9px 14px;border-radius:6px;background:linear-gradient(135deg,#a78bfa,#4facfe);color:#0d1117;font-weight:700;cursor:pointer;font-size:12px">📂 Chọn file .js / .user.js</label>
<input id="tl-userscript-file" type="file" accept=".js,.user.js,.txt,text/javascript,text/plain" hidden>
<span id="tl-userscript-file-info" style="font-size:10px;color:#8b949e">Chưa chọn file — có thể dán source trực tiếp vào ô mã.</span>
<button style="background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117">💾 Lưu & đẩy script xuống loader</button>
<span style="font-size:10px;color:#8b949e">Sau khi lưu: attest / code / loader.user.js / loader.custom.user.js ưu tiên trả script này; server KHÔNG đẩy code connector.module.js nhúng trong server nữa.</span>
</div>
</form>
<script>
(function(){
  var fi = document.getElementById('tl-userscript-file');
  var ta = document.getElementById('tl-userscript-code');
  var fn = document.getElementById('tl-userscript-filename');
  var info = document.getElementById('tl-userscript-file-info');
  if (!fi || !ta || !fn || !info) return;
  fi.addEventListener('change', function(){
    var f = fi.files && fi.files[0];
    if (!f) return;
    if (f.size > 2 * 1024 * 1024) {
      info.textContent = '⚠️ File quá lớn (tối đa 2 MB).';
      fi.value = '';
      return;
    }
    var r = new FileReader();
    r.onload = function(){
      ta.value = String(r.result || '');
      fn.value = f.name || '';
      info.textContent = '✅ Đã đọc ' + (f.name || 'file') + ' — ' + f.size + ' bytes; bấm "Lưu & đẩy script xuống loader".';
    };
    r.onerror = function(){ info.textContent = '⚠️ Không đọc được file, thử file .js/.user.js khác.'; };
    r.readAsText(f);
  });
})();
</script>
<form method="POST" action="${ADMIN_PATH}/userscript/clear" style="margin-top:8px" onsubmit="return confirm('Xoá script tuỳ chỉnh và quay lại connector mặc định?')">
<button class="danger" style="font-size:11px;padding:6px 12px">🗑 Xoá script đã nạp (khôi phục connector mặc định)</button>
</form>
<div class="hint">Endpoint công khai để trình Tampermonkey kéo: <code>/loader.custom.user.js</code>. File lưu cục bộ cạnh kho đáp án (<code>godmode_userscript.user.js</code>); không gửi qua mã hoá connector để giữ đúng source admin dán.</div>
</div>
<div class="panel" style="border-color:rgba(239,68,68,.45)">
<h2 style="color:#ef4444">🛑 KHOÁ TOÀN DIỆN THIẾT BỊ (HWID) — MỌI IP ĐỀU VĨNH VIỄN</h2>
<form method="POST" action="${ADMIN_PATH}/ban-device" class="inline">
<input name="hwid" placeholder="HWID thiết bị (vd: HW2334B90D)" required>
<input name="reason" placeholder="Lý do" value="vi phạm">
<button class="danger">🚫 KHOÁ TOÀN DIỆN</button>
</form>
<div class="hint">Khi khoá: HWID + mọi IP thiết bị từng dùng và IP sau này đều bị chặn; script thu dọn dữ liệu và chặn chạy. Chỉ admin mở khoá thủ công trong danh sách bên dưới.</div>
${permaDevices.size ? '<table style="margin-top:10px"><thead><tr><th>HWID vĩnh viễn</th><th>Thao tác</th></tr></thead><tbody>' + permaRows + '</tbody></table>' : '<div style="font-size:12px;color:#8b949e;padding:6px">Chưa có thiết bị nào bị khoá toàn diện.</div>'}
</div>
<div class="panel">\n<h2>🚫 DANH SÁCH BỊ KHOÁ VĨNH VIỄN (IP + THIẾT BỊ)</h2>\n<form method="POST" action="${ADMIN_PATH}/unban-all" style="margin-bottom:10px" onsubmit="return confirm('Mở khoá TẤT CẢ IP/thiết bị bị khoá + xóa cache IP? Các thiết bị bị khoá nhầm sẽ hoạt động lại ngay.')"><button type="submit" style="background:linear-gradient(135deg,#00b09b,#96c93d);padding:10px 20px;font-size:13px;font-weight:bold">🔓 MỞ KHOÁ TẤT CẢ (reset thiết bị bị khoá)</button></form>\n${banned.size === 0 ? '<div style="font-size:12px;color:#8b949e;padding:8px">Chưa có thiết bị/IP nào bị khoá.</div>' : `<table><thead><tr><th>Đối tượng</th><th>Tên máy</th><th>Nguồn</th><th>Lý do</th><th>Thời gian</th><th></th></tr></thead><tbody>${banRows}</tbody></table>`}\n<h2 style="margin-top:16px">➕ KHOÁ THỦ CÔNG</h2>\n<form method="POST" action="${ADMIN_PATH}/ban" class="inline" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">\n<input name="target" placeholder="IP hoặc HWID (vd: 1.2.3.4 hoặc HW1234ABCD)" required>\n<input name="reason" placeholder="Lý do" value="manual">\n<select name="scope" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">\n<option value="auto">Tự động: IP → chỉ IP; HWID → chỉ máy</option>\n<option value="device">Chỉ khoá đúng thiết bị (HWID)</option>\n<option value="ip">Chỉ khoá đúng IP</option>\n<option value="global">Toàn diện thiết bị (mọi IP — cảnh báo)</option>\n</select>\n<button class="danger">🚫 KHOÁ</button>\n</form>\n<div style="font-size:10px;color:#8b949e;margin-top:6px">🔒 Khoá thủ công chỉ chặn đúng đối tượng đã chọn: IP khác / thiết bị khác vẫn đăng nhập và dùng bình thường. Chọn "Toàn diện thiết bị" mới khoá mọi IP của máy đó.</div>\n</div>\n\n<div class="panel">\n<h2>📱 THIẾT BỊ ĐÃ KẾT NỐI (tên máy)</h2>\n <a href="${ADMIN_PATH}/devices" style="color:#4facfe;text-decoration:none;font-size:11px;border:1px solid rgba(79,172,254,.4);padding:4px 10px;border-radius:6px;margin-left:10px">📱 Xem tab Thiết bị & OLM & Môn →</a>\n${devices.size === 0 ? '<div style="font-size:12px;color:#8b949e;padding:8px">Chưa có thiết bị nào xác thực thành công.</div>' : `<table><thead><tr><th>HWID</th><th>Tên máy</th><th>Hệ điều hành</th><th>IP cuối</th><th>Lần cuối</th><th></th></tr></thead><tbody>${devRows}</tbody></table>`}\n</div>\n\n<div class="panel">\n<h2>📜 LOG GẦN NHẤT (có tên máy gửi lên server) — ${ADMIN_LOG.length} bản ghi${KV_ENABLED ? ' · 💾 KV bền vững' : ''}</h2>\n<table><thead><tr><th>Thời gian</th><th>Loại</th><th>Tên máy</th><th>HWID</th><th>IP</th><th>OK</th><th>OLM User</th><th>Chi tiết</th></tr></thead>\n<tbody>${logRows || '<tr><td colspan="7" style="text-align:center;color:#8b949e">Chưa có request nào.</td></tr>'}</tbody></table>\n<div class="hint">verify = nhập key • attest = xác thực thiết bị/mạng • process = giải mã đáp án • fire = nộp bài • ban/reject = bị khoá/từ chối${KV_ENABLED ? ' • 💾 Log được lưu vào KV bền vững — không mất khi restart/cold start.' : ' • ⚠️ Chưa có KV — log mất khi restart; đặt KV_REST_API_URL + KV_REST_API_TOKEN để bền vững.'}</div>\n</div>\n</div></body></html>`;
}
app.get(ADMIN_PATH + '/logo', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  try { Promise.resolve(ensureKvLoaded()).catch(() => {}); } catch (_) {}
  res.send(adminLogoPage(req.query.msg || ''));
});
app.post(ADMIN_PATH + '/logo/upload', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const dataUrl = String((req.body && req.body.dataUrl) || '').trim();
  const m = dataUrl.match(/^data:(image\/(?:png|jpe?g|webp|gif|svg\+xml));base64,([A-Za-z0-9+/=\s]+)$/);
  if (!m) return res.redirect(ADMIN_PATH + '/logo?msg=' + encodeURIComponent('❌ Chưa chọn ảnh hợp lệ (PNG/JPG/WEBP/GIF/SVG).'));
  const b64 = m[2].replace(/\s+/g, '');
  const buf = Buffer.from(b64, 'base64');
  if (buf.length > 900 * 1024) return res.redirect(ADMIN_PATH + '/logo?msg=' + encodeURIComponent('❌ Ảnh quá lớn (tối đa ~900 KB).'));
  adminLogo = { dataUrl: 'data:' + m[1] + ';base64,' + b64, mime: m[1], updatedAt: Date.now(), name: safeStr((req.body && req.body.name) || 'logo', 80) };
  saveAdminLogo();
  try { await kvSaveLogo(); } catch (_) {}
  adminLog('logo-upload', { bytes: buf.length, name: adminLogo.name, ip: getClientIp(req) });
  res.redirect(ADMIN_PATH + '/logo?msg=' + encodeURIComponent('✅ Đã nạp logo lên script (' + Math.round(buf.length / 1024) + ' KB).'));
});
app.post(ADMIN_PATH + '/logo/clear', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  adminLogo = { dataUrl: '', mime: 'image/png', updatedAt: 0, name: '' };
  saveAdminLogo();
  try { await kvSaveLogo(); } catch (_) {}
  adminLog('logo-clear', { ip: getClientIp(req) });
  res.redirect(ADMIN_PATH + '/logo?msg=' + encodeURIComponent('🗑 Đã xoá logo, script giữ cache trình duyệt cho tới khi có ảnh mới từ server.'));
});
app.get(ADMIN_PATH + '/dashboard', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  try { await kvSaveLogs(); await ensureKvLogsLoaded(); } catch (_) {}
  res.send(adminDashboardPage(req.query.msg || ''));
});
function adminLockedPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>🔒 Khoá Script Lạ — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1200px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#ef233c,#ffc107);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#ffc107;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.bad .n{color:#ef233c}.stat.ok .n{color:#00e676}.stat.info .n{color:#4facfe}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:#161b22}\ntr.locked-row{background:rgba(239,35,60,.05)}\n.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace}\n.badge.locked{background:rgba(239,35,60,.15);color:#ef233c;border:1px solid rgba(239,35,60,.4)}\n.badge.unlocked{background:rgba(0,230,118,.12);color:#00e676;border:1px solid rgba(0,230,118,.4)}\nbutton{padding:5px 10px;border:none;border-radius:5px;color:#fff;font-weight:700;cursor:pointer;font-size:10px;margin-right:4px;margin-bottom:3px}\nbutton.unlock{background:linear-gradient(135deg,#00b09b,#96c93d)}\nbutton.relock{background:linear-gradient(135deg,#f59e0b,#ef4444)}\nbutton.del{background:rgba(139,148,158,.2);color:#8b949e;border:1px solid #30363d}\nbutton:hover{filter:brightness(1.15)}\n.empty{text-align:center;color:#8b949e;padding:24px;font-size:12px}\n.mono{font-family:monospace;font-size:10px;word-break:break-all}\n.reason{color:#ffc107;font-size:10px;max-width:200px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n#refresh-ind{font-size:10px;color:#00e676;font-family:monospace}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>🔒 THIẾT BỊ BỊ KHOÁ DO PHÁT HIỆN SCRIPT LẠ</h1>\n<div style="display:flex;gap:8px;align-items:center">\n<span id="refresh-ind">● tự động refresh mỗi 5s</span>\n<a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>
<a href="${ADMIN_PATH}/ai-monitor" style="color:#a78bfa;text-decoration:none;font-size:12px;border:1px solid rgba(167,139,250,.4);padding:6px 12px;border-radius:6px">🤖 Giám sát AI</a>\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n<div class="stats">\n<div class="stat bad"><div class="n" id="st-locked">—</div><div>Đang bị khoá</div></div>\n<div class="stat ok"><div class="n" id="st-unlocked">—</div><div>Đã mở khoá</div></div>\n<div class="stat info"><div class="n" id="st-total">—</div><div>Tổng lượt báo cáo</div></div>\n</div>\n<div class="panel">\n<h2>📋 DANH SÁCH (tự động cập nhật khi có thiết bị bị khoá)</h2>\n<table><thead><tr>\n<th>Trạng thái</th><th>Thời gian khoá</th><th>Tên máy / Thiết bị</th><th>HWID</th><th>IP</th><th>Key</th><th>OLM User</th><th>Lý do</th><th>Lần check cuối</th><th>Thao tác</th>\n</tr></thead><tbody id="tbody"><tr><td colspan="10" class="empty">Đang tải...</td></tr></tbody></table>\n<div class="hint">💡 Khi bấm <b style="color:#00e676">MỞ KHOÁ</b>: thiết bị đó sẽ tự động hoạt động lại trong vòng ~20s (script polling server), key được giữ nguyên — người dùng KHÔNG cần nhập lại key. Bấm <b style="color:#ffc107">KHOÁ LẠI</b> để khoá lại thiết bị đã mở. <b>XOÁ</b> = xoá bản ghi (cũng có tác dụng mở khoá).</div>\n</div>\n</div>\n<script>\nfunction fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}\nfunction esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction act(hwid, action){\n  fetch('${ADMIN_PATH}/api/locked/'+action, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({hwid:hwid})})\n    .then(function(){ refresh(); })\n    .catch(function(){});\n}\nfunction render(d){\n  document.getElementById('st-locked').textContent = d.lockedActive||0;\n  document.getElementById('st-total').textContent = d.count||0;\n  document.getElementById('st-unlocked').textContent = (d.count||0)-(d.lockedActive||0);\n  var tb = document.getElementById('tbody');\n  var list = d.locked||[];\n  if(!list.length){ tb.innerHTML = '<tr><td colspan="10" class="empty">✅ Chưa có thiết bị nào bị khoá do script lạ.</td></tr>'; return; }\n  var html = '';\n  list.forEach(function(r){\n    var isLocked = r.status==='locked';\n    html += '<tr class="'+(isLocked?'locked-row':'')+'">';\n    html += '<td><span class="badge '+(isLocked?'locked':'unlocked')+'">'+(isLocked?'🔒 ĐANG KHOÁ':'✅ ĐÃ MỞ')+'</span></td>';\n    html += '<td class="mono">'+fmt(r.t)+'</td>';\n    html += '<td style="color:#00f2fe">'+esc(r.device||'')+'</td>';\n    html += '<td class="mono">'+esc(r.hwid||'')+'</td>';\n    html += '<td class="mono" style="color:#ffc107">'+esc(r.ip||'')+'</td>';\n    html += '<td class="mono">'+esc(r.keyMasked||'')+'</td>';\n    html += '<td class="mono">'+esc(r.olm_user||'')+'</td>';\n    html += '<td class="reason">'+esc(r.reason||'')+'</td>';\n    html += '<td class="mono">'+fmt(r.lastSeen)+'</td>';
    html += '<td><button style="padding:4px 8px;border-radius:6px;border:1px solid rgba(239,68,68,.45);background:rgba(239,68,68,.12);color:#fca5a5;font-size:10px;cursor:pointer" onclick="delDevice(\''+esc(r.hwid)+'\')">🗑 XOÁ</button></td>';\n    html += '<td>';\n    if(isLocked){ html += '<button class="unlock" onclick="act(\\''+esc(r.hwid)+'\\',\\'unlock\\')">🔓 MỞ KHOÁ</button>'; }\n    else { html += '<button class="relock" onclick="act(\\''+esc(r.hwid)+'\\',\\'lock\\')">🔒 KHOÁ LẠI</button>'; }\n    html += '<button class="del" onclick="act(\\''+esc(r.hwid)+'\\',\\'delete\\')">🗑 XOÁ</button>';\n    html += '</td></tr>';\n  });\n  tb.innerHTML = html;\n}\nfunction refresh(){\n  fetch('${ADMIN_PATH}/api/locked')\n    .then(function(r){return r.json();})\n    .then(function(d){ render(d); setTimeout(refresh, 5000); })\n    .catch(function(){ setTimeout(refresh, 5000); });\n}\nrefresh();\n<\/script>\n</body></html>`;
}
function adminAnswersPage(msg, query) {
  query = query || {};
  const all = [...answerBank.values()].sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
  all.forEach(e => migrateBankEntry(e));
  const qText = String(query.q || '').trim();
  const fSubject = String(query.subject || '').trim();
  const qNorm = normBankText(qText);
  let entries = all.slice();
  if (fSubject) entries = entries.filter(e => entryCanon(e) === fSubject || normBankText(e.subject) === normBankText(fSubject) || String(e.cate || '') === fSubject);
  if (qNorm) entries = entries.filter(e => {
    if (normBankText(bankSubjectDisplay(e)).includes(qNorm)) return true;
    return (e.exercises || []).some(ex => normBankText(ex.title).includes(qNorm) || (ex.items || []).some(it => normBankText(it.title || '').includes(qNorm)));
  });
  const groups = new Map();
  entries.forEach(e => {
    const key = entryCanon(e) || normBankText(e.subject) || ('cate::' + (e.cate || e.key));
    if (!groups.has(key)) groups.set(key, { label: bankSubjectDisplay(e), entries: [] });
    const g = groups.get(key);
    const lab = bankSubjectDisplay(e);
    if (lab && (!g.label || /^Môn /.test(g.label) || lab.length > String(g.label).length)) g.label = lab;
    g.entries.push(e);
  });
  let _bankAllEx = [];
  entries.forEach(e => { _bankAllEx = _bankAllEx.concat(e.exercises || []); });
  _bankAllEx = dedupeExerciseList(_bankAllEx);
  const totalEx = _bankAllEx.length;
  const totalQ = _bankAllEx.reduce((s, ex) => s + (ex.count || (ex.items || []).length || 0), 0);
  const totalHits = entries.reduce((s, e) => s + numHits(e.hits), 0);
  const subjectOpts = [];
  const seenS = new Set();
  all.forEach(e => {
    const lab = bankSubjectDisplay(e);
    const k = entryCanon(e) || normBankText(lab);
    if (k && !seenS.has(k)) { seenS.add(k); subjectOpts.push({ k: k, lab: lab }); }
  });
  const groupCards = [...groups.entries()].map(([gk, g]) => {
    let _gExList = [];
    g.entries.forEach(e => { _gExList = _gExList.concat(e.exercises || []); });
    _gExList = dedupeExerciseList(_gExList);
    const gEx = _gExList.length;
    const gQ = _gExList.reduce((s, ex) => s + (ex.count || (ex.items || []).length || 0), 0);
    let exHtml = '';
    _gExList.forEach(ex => {
      const owner = g.entries.find(e => (e.exercises || []).some(x => x === ex)) || g.entries[0];
      const qa = (ex.items || []).map((it, i) => '<div class="qa"><span class="qn">Câu ' + (i + 1) + '</span> ' + _esc(it.stem || it.title || '') + ' <span class="ans">→ ' + _esc((it.answers || []).join(' | ')) + '</span></div>').join('');
      const ownerKey = owner ? owner.key : '';
      exHtml += '<details class="ex"><summary><span class="ex-t">📝 ' + _esc(ex.title || 'Bài tập chưa rõ tên') + '</span><span class="ex-meta">' + (ex.count || 0) + ' câu · ' + (ex.hits || 0) + ' lượt' + (ex.courseware ? ' · cw ' + _esc(ex.courseware) : '') + '</span></summary><div class="qa-wrap">' + (qa || '<div class="empty-mini">Chưa có đáp án.</div>') + '<form method="POST" action="' + ADMIN_PATH + '/answers/exercise-delete" class="ex-del"><input type="hidden" name="key" value="' + _esc(ownerKey) + '"><input type="hidden" name="exKey" value="' + _esc(ex.key) + '"><button class="danger sm">🗑 Xoá bài tập này</button></form></div></details>';
    });
    const allCates = [...new Set(g.entries.flatMap(e => [e.cate, ...(e.exercises || []).map(ex => ex.cate)]).filter(Boolean).map(String))];
    const actHtml = g.entries.map(e =>
      '<div class="entry-row">' + allCates.map(c => '<span class="chip">cate: ' + _esc(c) + '</span>').join('')
      + (e.olm_user ? '<span class="chip user">' + _esc(e.olm_user) + '</span>' : '')
      + '<a href="' + ADMIN_PATH + '/answers/item-export?key=' + encodeURIComponent(e.key) + '&format=txt" download class="btn mini blue">📄 TXT</a>'
      + '<a href="' + ADMIN_PATH + '/answers/item-export?key=' + encodeURIComponent(e.key) + '&format=json" download class="btn mini green">⬇️ JSON</a>'
      + '<form method="POST" action="' + ADMIN_PATH + '/answers/delete" class="inline"><input type="hidden" name="key" value="' + _esc(e.key) + '"><button class="danger sm">🗑 Xoá môn này</button></form></div>'
    ).join('');
    return '<div class="subj-card"><div class="subj-head"><div class="subj-name">📚 ' + _esc(g.label) + '</div><div class="subj-counts">' + gEx + ' bài tập · ' + gQ + ' câu</div></div><div class="ex-list">' + (exHtml || '<div class="empty-mini">Chưa có bài tập.</div>') + '</div><div class="subj-actions">' + actHtml + '</div></div>';
  }).join('');
  const subjectOptsHtml = subjectOpts.map(o => '<option value="' + _esc(o.k) + '"' + (fSubject === o.k ? ' selected' : '') + '>' + _esc(o.lab) + '</option>').join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>📚 Kho Đáp Án Theo Môn — GOD MODE Admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}
.wrap{max-width:1280px;margin:0 auto}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}
h1{font-size:18px;margin:0;background:linear-gradient(90deg,#00e676,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
a.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}
a.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}
.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}
.panel h2{font-size:13px;margin:0 0 12px;color:#00e676;text-transform:uppercase;letter-spacing:1px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}
.stat .n{font-size:20px;font-weight:900;font-family:monospace}
.stat.ok .n{color:#00e676}.stat.info .n{color:#4facfe}
.filter-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.filter-bar select,.filter-bar input{padding:8px 10px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;font-size:12px;outline:none}
.filter-bar input{min-width:260px}
button{padding:6px 12px;border:none;border-radius:6px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:11px}
button.danger{background:linear-gradient(135deg,#d90429,#ef233c)}
button.sm{padding:4px 10px;font-size:10px}
.btn{display:inline-block;text-decoration:none;padding:4px 10px;font-size:10px;font-weight:700;border-radius:5px}
.btn.mini.blue{background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117}
.btn.mini.green{background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff}
.btn.reset{color:#8b949e;border:1px solid #30363d;padding:6px 12px;border-radius:6px;font-size:11px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:14px}
.subj-card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px}
.subj-head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;border-bottom:1px solid #21262d;padding-bottom:8px}
.subj-name{font-size:14px;font-weight:800;color:#00e676}
.subj-counts{font-size:10px;color:#4facfe;font-family:monospace}
.chip{display:inline-block;background:#0d1117;border:1px solid #30363d;border-radius:4px;padding:2px 7px;font-size:9.5px;color:#8b949e;font-family:monospace}
.chip.user{color:#fca5a5;border-color:rgba(239,68,68,.35)}
.ex-list{display:flex;flex-direction:column;gap:8px;max-height:520px;overflow-y:auto;padding-right:2px}
details.ex{background:#0d1117;border:1px solid #21262d;border-radius:8px;padding:8px}
details.ex summary{cursor:pointer;display:flex;flex-direction:column;gap:3px}
.ex-t{font-size:12px;font-weight:700;color:#c9d1d9}
.ex-meta{font-size:10px;color:#8b949e}
.qa-wrap{margin-top:8px;display:flex;flex-direction:column;gap:4px}
.qa{font-size:11px;color:#c9d1d9;line-height:1.5;border-left:2px solid rgba(79,172,254,.35);padding-left:8px}
.qa .qn{color:#4facfe;font-weight:700;font-family:monospace}
.qa .ans{color:#ffd166;font-weight:700}
.ex-del{margin-top:8px}
.subj-actions{display:flex;gap:6px;flex-wrap:wrap;align-items:center;border-top:1px solid #21262d;padding-top:8px}
.entry-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.inline{display:inline;margin:0}
.empty-mini{font-size:11px;color:#8b949e;padding:6px}
.empty{text-align:center;color:#8b949e;padding:30px;font-size:13px;grid-column:1/-1}
.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px;background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}
.hint{font-size:10px;color:#8b949e;margin-top:14px;line-height:1.7}
.promo-banner{margin:12px 0;padding:12px 16px;border-radius:10px;background:linear-gradient(135deg,rgba(255,193,7,.14),rgba(239,68,68,.14));border:1px solid rgba(255,193,7,.45);color:#ffd166;font-weight:700;font-size:12.5px;text-align:center;letter-spacing:.3px}
</style></head><body><div class="wrap">
<div class="top">
<h1>📚 KHO ĐÁP ÁN THEO MÔN — BÀI TẬP → CÂU HỎI / ĐÁP ÁN</h1>
<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>
<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>
</div>
</div>
${msg ? `<div class="msg">${_esc(msg)}</div>` : ''}
<div class="stats">
<div class="stat info"><div class="n">${groups.size}</div><div>Môn (cột)</div></div>
<div class="stat info"><div class="n">${totalEx}</div><div>Bài tập</div></div>
<div class="stat ok"><div class="n">${totalQ}</div><div>Tổng câu trả lời</div></div>
<div class="stat info"><div class="n">${totalHits.toLocaleString('vi-VN')}</div><div>Lượt tra cứu</div></div>
<div class="stat ${(KV_ENABLED || BANK_FILE_OK) ? 'ok' : ''}"><div class="n">${KV_ENABLED ? 'KV' : (BANK_FILE_OK ? 'FILE' : 'MEMORY')}</div><div>${KV_ENABLED ? 'Lưu bền vững qua restart' : (BANK_FILE_OK ? 'Lưu file cục bộ, bền vững qua restart' : 'Chưa có lưu trữ bền vững — mất khi restart')}</div></div>
</div>
<div class="promo-banner">📢 THUÊ KEY — IB TÁO GIÁ HẠT RẺ &nbsp;·&nbsp; ✍️ by THIÊN TAI TÙ TỘI</div>
<div class="panel">
<h2>🔍 LỌC MÔN HỌC / TÌM BÀI TẬP</h2>
<form method="GET" action="${ADMIN_PATH}/answers" class="filter-bar">
<select name="subject"><option value="">— Tất cả môn —</option>${subjectOptsHtml}</select>
<input name="q" value="${_esc(qText)}" placeholder="Tìm theo tên bài tập / nội dung câu hỏi...">
<button type="submit">🔎 Lọc / Tìm</button>
<a class="btn reset" href="${ADMIN_PATH}/answers">↺ Xoá lọc</a>
</form>
<div class="toolbar">
<a href="${ADMIN_PATH}/answers/export.json" download style="background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;text-decoration:none;padding:8px 14px;border-radius:6px;font-size:11px;font-weight:700">⬇️ Toàn bộ — JSON</a>
<a href="${ADMIN_PATH}/answers/export.txt" download style="background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117;text-decoration:none;padding:8px 14px;border-radius:6px;font-size:11px;font-weight:700">⬇️ Toàn bộ — TXT</a>
<span style="font-size:10px;color:#8b949e">📥 TXT đọc được ngay; JSON để sao lưu/khôi phục cấu trúc môn → bài tập → câu hỏi.</span>
<form method="POST" action="${ADMIN_PATH}/answers/clear-all" class="inline" onsubmit="return confirm('Xoá TOÀN BỘ kho đáp án? Không thể hoàn tác.')">
<button class="danger">🧹 Xoá toàn bộ kho đáp án</button>
</form>
</div>
<div class="hint">💡 Mỗi môn học là một <b>cột/thẻ riêng</b>; bên trong liệt kê từng <b>bài tập</b> (tên bài tập được script tự lấy), mở từng bài tập để xem <b>câu hỏi + đáp án</b>. Kho tự lưu mỗi lần máy user giải đáp án (route /process). Script chờ 6s (thử lại 20s, 45s) rồi tra kho khi đang ở <b>trang bài tập</b>; trang danh sách/lớp học sẽ không tra kho.</div>
</div>
<div class="grid">${groupCards || '<div class="empty">✅ Chưa có dữ liệu. Khi script giải đáp án trên trang bài tập, môn → bài tập → đáp án sẽ tự hiển thị ở đây.</div>'}</div>
<div class="hint">🗑 <b>Xoá môn này</b> = xoá toàn bộ bài tập thuộc dòng môn (cate) đó; <b>Xoá bài tập này</b> = xoá đúng một bài tập. Thẻ môn hiển thị cả tài khoản nguồn (nếu có) và link tải TXT/JSON riêng.</div>
</div></body></html>`;
}
function adminAiMonitorPage(msg) {
  const stats = {
    enabled: AI_MONITOR.enabled,
    autoBan: AI_MONITOR.autoBan,
    model: AI_MONITOR.model,
    geminiConfigured: !!AI_MONITOR.geminiKey,
    candidates: AI_MONITOR.candidates.size,
    decisions: AI_MONITOR.decisions.length,
    signals: AI_MONITOR.signals.size,
    lastGeminiAt: AI_MONITOR.lastGeminiAt,
    lastGeminiError: AI_MONITOR.lastGeminiError
  };
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>🤖 Giám sát AI — GOD MODE Admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}.wrap{max-width:1180px;margin:0 auto}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}h1{font-size:19px;margin:0;background:linear-gradient(90deg,#a78bfa,#22d3ee);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.nav{display:flex;gap:8px;flex-wrap:wrap}.nav a{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}.nav .danger{color:#ef233c;border-color:rgba(239,68,68,.4)}
.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}.panel h2{font-size:13px;margin:0 0 12px;color:#a78bfa;text-transform:uppercase;letter-spacing:1px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}.card{background:#0d1117;border:1px solid #30363d;border-radius:10px;padding:12px}.card .l{font-size:10px;color:#8b949e;text-transform:uppercase}.card .v{font-size:22px;font-weight:900;color:#22d3ee;font-family:monospace;margin-top:6px}
.row{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:820px){.row{grid-template-columns:1fr}}label{display:block;font-size:11px;color:#8b949e;margin:8px 0 4px}input,select{width:100%;padding:9px;border-radius:7px;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;font-size:12px;outline:none}button{padding:9px 14px;border:none;border-radius:7px;background:linear-gradient(135deg,#7c6cf0,#22d3ee);color:#fff;font-weight:700;cursor:pointer;font-size:12px;margin-top:10px}.btn.danger{background:linear-gradient(135deg,#d90429,#ef4444)}table{width:100%;border-collapse:collapse;font-size:11px}th,td{padding:7px 8px;border-bottom:1px solid #21262d;text-align:left;vertical-align:top}th{color:#8b949e;font-size:10px;text-transform:uppercase}.mono{font-family:monospace;font-size:10px;word-break:break-all}.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700}.bad{background:rgba(239,68,68,.13);color:#fca5a5}.warn{background:rgba(251,191,36,.13);color:#fbbf24}.ok{background:rgba(0,230,118,.12);color:#00e676}.hint{font-size:11px;color:#8b949e;line-height:1.6}.msg{padding:8px 12px;border-radius:7px;font-size:12px;margin-bottom:12px;background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}
</style></head><body><div class="wrap">
<div class="top"><h1>🤖 GIÁM SÁT AI — PHÁT HIỆN NGƯỜI DÙNG GIẢ LẬP</h1><div class="nav"><a href="${ADMIN_PATH}/dashboard">⚙ Dashboard</a><a href="${ADMIN_PATH}/devices">📱 Thiết bị</a><a href="${ADMIN_PATH}/answers">📚 Kho đáp án</a><a class="danger" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a></div></div>
${msg ? `<div class="msg">${_esc(msg)}</div>` : ''}
<div class="cards">
<div class="card"><div class="l">Trạng thái AI</div><div class="v">${stats.enabled ? 'BẬT' : 'TẮT'}</div></div>
<div class="card"><div class="l">Auto-ban</div><div class="v">${stats.autoBan ? 'BẬT' : 'TẤT'}</div></div>
<div class="card"><div class="l">Ứng viên đang theo dõi</div><div class="v">${stats.candidates}</div></div>
<div class="card"><div class="l">Quyết định gần nhất</div><div class="v">${stats.decisions}</div></div>
<div class="card"><div class="l">Gemini</div><div class="v">${stats.geminiConfigured ? 'ĐÃ CẤU HÌNH' : 'CHƯA KEY'}</div></div>
</div>
<div class="panel"><h2>⚙ Cấu hình Gemini Google & ngưỡng tự xử lý</h2><div class="row">
<form method="POST" action="${ADMIN_PATH}/api/ai/settings">
<label>API Key Gemini (để trống nếu giữ key env)</label><input name="geminiKey" type="password" placeholder="AIza...">
<label>Mô hình</label><input name="model" value="${_esc(stats.model)}" placeholder="gemini-2.0-flash">
<label><input type="checkbox" name="enabled" value="1" ${stats.enabled ? 'checked' : ''} style="width:auto"> Bật giám sát AI</label>
<label><input type="checkbox" name="autoBan" value="1" ${stats.autoBan ? 'checked' : ''} style="width:auto"> Chỉ auto-ban khi tái kiểm tra đủ độ tin cậy (không ban thiết bị di động thật)</label>
<button type="submit">💾 Lưu cấu hình</button>
</form>
<div><label>Nguyên tắc an toàn</label><div class="hint">
1) AI chấm điểm từ tín hiệu server (UA, proxy/datacenter, mật độ request, hook bất thường, log bảo mật).<br>
2) Ứng viên nghi ngờ được giữ lại ~3 giây rồi <b>check lại lần thứ hai</b> trước khi xử lý.<br>
3) Thiết bị Android/iOS thật được SMART_BAN bảo vệ, không tự ban.<br>
4) Gemini chỉ hỗ trợ xác nhận; không có kết luận mạnh thì để trạng thái theo dõi.<br>
5) ${stats.geminiConfigured ? 'Đang dùng Gemini: ' + _esc(stats.model) : 'Chưa có Gemini key — hệ thống chạy heuristic thận trọng.'}<br>
${stats.lastGeminiError ? '<br><span class="badge warn">Lỗi Gemini: ' + _esc(stats.lastGeminiError) + '</span>' : ''}
</div></div>
</div></div>
<div class="panel"><h2>🧪 ỨNG VIÊN THEO DÕI</h2><table><thead><tr><th>Thời gian</th><th>HWID</th><th>IP</th><th>Máy</th><th>Điểm</th><th>Trạng thái</th><th>Lý do / Gemini</th><th>Thao tác</th></tr></thead><tbody id="cand"><tr><td colspan="8" class="hint">Đang tải...</td></tr></tbody></table></div>
<div class="panel"><h2>🛡 QUYẾT ĐỊNH GẦN NHẤT</h2><table><thead><tr><th>Thời gian</th><th>HWID</th><th>IP</th><th>Điểm</th><th>Hành động</th><th>Lý do</th></tr></thead><tbody id="dec"><tr><td colspan="6" class="hint">Chưa có quyết định nào.</td></tr></tbody></table></div>
</div>
<script>
function fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function bad(key,action){fetch('${ADMIN_PATH}/api/ai/ban',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:key,action:action})}).then(function(){load();}).catch(function(){});}
function rows(c){return (c.reasons||[]).join('; ')+(c.gemini&&c.gemini.reasons?' | Gemini: '+c.gemini.reasons.join('; '):'');}
function load(){fetch('${ADMIN_PATH}/api/ai/status').then(function(r){return r.json();}).then(function(d){
 var c=document.getElementById('cand');var list=d.candidates||[];
 c.innerHTML=list.length?'': '<tr><td colspan="8" class="hint">Không có ứng viên nào.</td></tr>';
 list.forEach(function(x){var tr=document.createElement('tr');tr.innerHTML='<td class="mono">'+fmt(x.checkedAt||x.sig&&x.sig.last)+'</td><td class="mono">'+esc(x.hwid)+'</td><td class="mono">'+esc(x.ip)+'</td><td>'+esc(x.device)+'</td><td><span class="badge '+(x.score>=80?'bad':x.score>=60?'warn':'ok')+'">'+Math.round(x.score||0)+'</span></td><td><span class="badge '+(x.status==='banned'?'bad':x.status==='protected-real-mobile'?'ok':'warn')+'">'+esc(x.status)+'</span></td><td class="hint">'+esc(rows(x))+'</td><td>'+(x.status!=='banned'?'<button onclick="bad(\''+esc(x.key)+'\',\'ban\')">🛑 Ban</button>':'')+'</td>';c.appendChild(tr);});
 var d=document.getElementById('dec');var ds=d.decisions||[];d.innerHTML='';ds.forEach(function(x){var tr=document.createElement('tr');tr.innerHTML='<td class="mono">'+fmt(x.t)+'</td><td class="mono">'+esc(x.hwid)+'</td><td class="mono">'+esc(x.ip)+'</td><td><span class="badge warn">'+Math.round(x.score||0)+'</span></td><td><span class="badge bad">'+esc(x.action)+'</span></td><td class="hint">'+esc((x.reasons||[]).join('; '))+'</td>';d.appendChild(tr);});
}).catch(function(){});setTimeout(load,5000);}
load();
</script></body></html>`;
}

function adminDevicesPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>📱 Thiết bị & OLM — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1200px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#00f2fe;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.info .n{color:#4facfe}.stat.ok .n{color:#00e676}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:#161b22}\n.mono{font-family:monospace;font-size:10px;word-break:break-all}\n.empty{text-align:center;color:#8b949e;padding:24px;font-size:12px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n#refresh-ind{font-size:10px;color:#00e676;font-family:monospace}\n.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace;background:rgba(79,172,254,.15);color:#4facfe;border:1px solid rgba(79,172,254,.4)}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>📱 THIẾT BỊ & TÀI KHOẢN OLM & MÔN ĐANG LÀM</h1>\n<div style="display:flex;gap:8px;align-items:center">\n<span id="refresh-ind">● tự động refresh mỗi 5s</span>\n<a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>
<a href="${ADMIN_PATH}/ai-monitor" style="color:#a78bfa;text-decoration:none;font-size:12px;border:1px solid rgba(167,139,250,.4);padding:6px 12px;border-radius:6px">🤖 Giám sát AI</a>\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n<div class="stats">\n<div class="stat info"><div class="n" id="st-dev">—</div><div>Thiết bị hoạt động</div></div>\n<div class="stat ok"><div class="n" id="st-olm">—</div><div>Có tài khoản OLM</div></div>\n</div>\n<div class="panel">\n<h2>📋 DANH SÁCH (tự động cập nhật)</h2>\n<table><thead><tr>\n<th>Tên máy</th><th>HWID</th><th>Hệ điều hành · trình duyệt</th><th>IP</th><th>Tài khoản OLM</th><th>Môn (id_cate)</th><th>Chế độ làm bài</th><th>Lần hoạt động cuối</th><th>Thao tác</th>\n</tr></thead><tbody id="tbody"><tr><td colspan="9" class="empty">Đang tải...</td></tr></tbody></table>\n<div class="hint">💡 Cột <b>Tài khoản OLM</b> được ghi nhận khi user đăng nhập key (gửi kèm olm_user). Cột <b>Môn (id_cate)</b> + <b>Chế độ</b> được ghi nhận khi user nộp bài (/fire) — id_cate là mã môn của OLM. Thiết bị được lưu bền vững trên server sau khi attest; chỉ nút <b>🗑 XOÁ</b> của admin mới làm bản ghi biến mất.</div>\n</div>\n</div>\n<script>\nfunction fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}\nfunction esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction modeLabel(m){ if(!m) return '—'; if(m==='exam') return '📝 Kiểm tra (exam)'; if(m==='video') return '🎬 Video'; return '✏️ Luyện tập (practice)'; }\nfunction render(d){\n  document.getElementById('st-dev').textContent = d.count||0;\n  document.getElementById('st-olm').textContent = d.withOlm||0;\n  var tb = document.getElementById('tbody');\n  var list = d.list||[];\n  if(!list.length){ tb.innerHTML = '<tr><td colspan="9" class="empty">✅ Chưa có thiết bị nào hoạt động. Khi user đăng nhập key & nộp bài sẽ hiện ở đây.</td></tr>'; return; }\n  var html = '';\n  list.forEach(function(r){\n    html += '<tr>';\n    html += '<td style="color:#00f2fe">'+esc(r.device||'')+'</td>';\n    html += '<td class="mono">'+esc(r.hwid||'')+'</td>';\n    html += '<td style="font-size:10px;color:#8b949e">'+esc(r.osLabel||(r.osVersion?(' · '+r.osVersion):''))+'</td>';\n    html += '<td class="mono" style="color:#ffc107">'+esc(r.ip||'')+'</td>';\n    html += '<td class="mono" style="color:#fca5a5;font-weight:700">'+(r.olm_user?esc(r.olm_user):'<span style="color:#8b949e">— chưa gửi</span>')+'</td>';\n    html += '<td class="mono">'+(r.id_cate?('<span class="badge">'+esc(r.id_cate)+'</span>'):'<span style="color:#8b949e">—</span>')+'</td>';\n    html += '<td style="font-size:10px">'+modeLabel(r.mode)+'</td>';\n    html += '<td class="mono">'+fmt(r.lastSeen)+'</td>';\n    html += '</tr>';\n  });\n  tb.innerHTML = html;\n}\nfunction delDevice(hwid){
  if(!hwid || !confirm('Xoá vĩnh viễn bản ghi thiết bị này?')) return;
  fetch('${ADMIN_PATH}/devices/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({hwid:hwid})})
    .then(function(){ refresh(); }).catch(function(){});
}
function refresh(){
  fetch('${ADMIN_PATH}/api/devices')\n    .then(function(r){return r.json();})\n    .then(function(d){ render(d); setTimeout(refresh, 5000); })\n    .catch(function(){ setTimeout(refresh, 5000); });\n}\nrefresh();\n<\/script>\n</body></html>`;
}
app.get(ADMIN_PATH + '/devices', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminDevicesPage());
});
app.post(ADMIN_PATH + '/devices/delete', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String((req.body && req.body.hwid) || '').trim();
  if (hwid) {
    const oldRec = devices.get(hwid) || deviceActivity.get(hwid) || {};
    devices.delete(hwid);
    deviceActivity.delete(hwid);
    realDevices.delete(hwid);
    if (oldRec && oldRec.ip) realIps.delete(String(oldRec.ip));
    saveDevicesFile();
    saveSettingsFile();
    if (typeof kvSaveState === 'function') kvSaveState().catch(() => {});
    adminLog('device-admin-delete', { hwid: hwid, ip: getClientIp(req), removedRealDevice: true });
  }
  sendAdminJson(req, res, { success: true, deleted: !!hwid });
});
app.get(ADMIN_PATH + '/api/devices', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [];
  let withOlm = 0;
  const all = new Set;
  deviceActivity.forEach((v, k) => all.add(k));
  devices.forEach((v, k) => all.add(k));
  all.forEach(hwid => {
    const act = deviceActivity.get(hwid) || {};
    const dev = devices.get(hwid) || {};
    const lastSeen = act.lastSeen || dev.lastSeen || 0;
    if (act.olm_user) withOlm++;
    list.push({
      hwid: hwid,
      device: act.device || dev.name || '',
      osLabel: act.osLabel || dev.osLabel || '',
      browser: act.browser || dev.browser || '',
      osVersion: act.osVersion || dev.osVersion || '',
      model: dev.model || '',
      ip: act.ip || dev.ip || '',
      olm_user: act.olm_user || '',
      id_cate: act.id_cate || '',
      mode: act.mode || '',
      id_user: act.id_user || '',
      lastSeen: lastSeen,
      persistent: true
    });
  });
  list.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  sendAdminJson(req, res, {
    list: list.slice(0, 500),
    count: list.length,
    withOlm: withOlm,
    persistent: true
  });
});

app.get(ADMIN_PATH + '/ai-monitor', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminAiMonitorPage(req.query.msg || ''));
});
app.get(ADMIN_PATH + '/api/ai/status', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const candidates = [...AI_MONITOR.candidates.entries()].map(([key, c]) => ({
    key: key,
    status: c.status,
    score: c.score || (c.sig && c.sig.score) || 0,
    checkedAt: c.checkedAt,
    hwid: (c.sig && c.sig.hwid) || '',
    ip: (c.sig && c.sig.ip) || '',
    device: (c.sig && c.sig.device) || '',
    reasons: c.reasons || (c.sig && c.sig.reasons) || [],
    gemini: c.gemini || null
  })).sort((a, b) => (b.checkedAt || 0) - (a.checkedAt || 0));
  sendAdminJson(req, res, {
    enabled: AI_MONITOR.enabled,
    autoBan: AI_MONITOR.autoBan,
    model: AI_MONITOR.model,
    geminiConfigured: !!AI_MONITOR.geminiKey,
    candidates: candidates,
    decisions: AI_MONITOR.decisions.slice(0, 80),
    signalCount: AI_MONITOR.signals.size,
    lastGeminiAt: AI_MONITOR.lastGeminiAt,
    lastGeminiError: AI_MONITOR.lastGeminiError
  });
});
app.post(ADMIN_PATH + '/api/ai/settings', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const b = req.body || {};
  AI_MONITOR.enabled = b.enabled === '1' || b.enabled === true;
  AI_MONITOR.autoBan = b.autoBan === '1' || b.autoBan === true;
  if (typeof b.geminiKey === 'string' && b.geminiKey.trim()) AI_MONITOR.geminiKey = b.geminiKey.trim();
  if (typeof b.model === 'string' && b.model.trim()) AI_MONITOR.model = b.model.trim();
  adminLog('ai-settings', { ip: getClientIp(req), enabled: AI_MONITOR.enabled, autoBan: AI_MONITOR.autoBan, model: AI_MONITOR.model });
  saveSettingsFile();
  kvSaveState().catch(() => {});
  res.redirect(ADMIN_PATH + '/ai-monitor?msg=' + encodeURIComponent('Đã lưu cấu hình Giám sát AI và khóa API bền vững.'));
});
app.post(ADMIN_PATH + '/api/ai/ban', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const key = String((req.body && req.body.key) || '');
  const cand = AI_MONITOR.candidates.get(key);
  const sig = (cand && cand.sig) || AI_MONITOR.signals.get(key);
  if (sig && !isBanned(sig.ip, sig.hwid)) aiDirectBan(sig, ['Admin từ trang Giám sát AI'], 'manual-admin');
  sendAdminJson(req, res, { success: !!sig });
});
app.post(ADMIN_PATH + '/api/ai/clear', (req, res) => {
  if (!requireAdmin(req, res)) return;
  AI_MONITOR.candidates.clear();
  AI_MONITOR.decisions.length = 0;
  sendAdminJson(req, res, { success: true });
});

app.get(ADMIN_PATH + '/answers', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminAnswersPage(req.query.msg || '', req.query));
});
app.get(ADMIN_PATH + '/answers.json', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [...answerBank.values()].sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
  list.forEach(e => migrateBankEntry(e));
  sanitizeBankHits();
  sendAdminJson(req, res, { list: list });
});
app.post(ADMIN_PATH + '/answers/delete', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const k = String((req.body && req.body.key) || '');
  const _e = answerBank.get(k);
  if (_e) {
    tombMark('subject', k);
    if (_e.cate) tombMark('subject', 'cate::' + _e.cate);
    if (_e.canon) tombMark('subject', 'canon::' + _e.canon);
    (_e.exercises || []).forEach(ex => ex && tombMark('exercise', ex.key));
    answerBank.delete(k);
    kvSaveState();
    adminLog('bank-delete', { key: k });
  }
  res.redirect(ADMIN_PATH + '/answers?msg=' + encodeURIComponent('Đã xoá kho môn: ' + k));
});
app.post(ADMIN_PATH + '/answers/exercise-delete', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const k = String((req.body && req.body.key) || '');
  const exKey = String((req.body && req.body.exKey) || '');
  const entry = answerBank.get(k);
  if (entry && Array.isArray(entry.exercises)) {
    tombMark('exercise', exKey);
    entry.exercises = entry.exercises.filter(ex => ex && ex.key !== exKey);
    migrateBankEntry(entry);
    if (!entry.exercises.length) answerBank.delete(k);
    kvSaveState();
    adminLog('bank-exercise-delete', { key: k, exKey: exKey });
  }
  res.redirect(ADMIN_PATH + '/answers?msg=' + encodeURIComponent('Đã xoá bài tập khỏi kho.'));
});
app.post(ADMIN_PATH + '/answers/clear-all', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const n = answerBank.size;
  bankTombstones.set('subject::*', Date.now());
  answerBank.clear();
  kvSaveState();
  adminLog('bank-clear', { entries: n });
  res.redirect(ADMIN_PATH + '/answers?msg=' + encodeURIComponent('Đã xoá toàn bộ kho đáp án (' + n + ' môn).'));
});
function answersExportPayload() {
  const list = [...answerBank.values()].sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
  list.forEach(e => migrateBankEntry(e));
  const subjects = list.map(e => ({
    key: e.key,
    subject: e.subject || '',
    subject_label: bankSubjectDisplay(e),
    cate: e.cate || null,
    courseware: e.courseware || null,
    olm_user: e.olm_user || '',
    sources: e.sources || [],
    count: dedupeExerciseList(e.exercises || []).reduce((s2, ex) => s2 + (ex.count || (ex.items || []).length || 0), 0),
    hits: numHits(e.hits),
    created_at: e.created_at || 0,
    updated_at: e.updated_at || 0,
    exercises: dedupeExerciseList(e.exercises || []).map(ex => ({
      key: ex.key,
      title: ex.title || '',
      cate: ex.cate || null,
      courseware: ex.courseware || null,
      count: ex.count || (ex.items || []).length || 0,
      hits: numHits(ex.hits),
      updated_at: ex.updated_at || 0,
      items: (ex.items || []).map(it => ({
        index: it.index,
        qid: it.qid || null,
        title: it.title || '',
        stem: it.stem || '',
        answers: it.answers || []
      }))
    })),
    items: (e.items || []).map(it => ({
      index: it.index,
      qid: it.qid || null,
      title: it.title || '',
      stem: it.stem || '',
      answers: it.answers || []
    }))
  }));
  return {
    exported_at: new Date().toISOString(),
    total_subjects: subjects.length,
    total_exercises: subjects.reduce((s, x) => s + (x.exercises || []).length, 0),
    total_questions: subjects.reduce((s, x) => s + x.count, 0),
    subjects: subjects
  };
}
function answersToText(payload) {
  const L = [];
  const bar = "═══════════════════════════════════════════════════";
  L.push(bar);
  L.push("  📚 KHO ĐÁP ÁN THEO MÔN — GOD MODE ADMIN");
  L.push("  Xuất lúc: " + new Date().toLocaleString("vi-VN"));
  L.push("  Tổng môn: " + payload.total_subjects + " | Tổng bài tập: " + (payload.total_exercises || 0) + " | Tổng câu: " + payload.total_questions);
  L.push(bar);
  (payload.subjects || []).forEach((s, si) => {
    L.push("");
    L.push("╔════════ MÔN " + (si + 1) + ": " + (s.subject_label || s.subject || s.cate || s.key) + " ════════╗");
    if (s.cate) L.push("  🆔 ID_CATE (môn): " + s.cate);
    if (s.courseware) L.push("  🆔 ID_COURSEWARE: " + s.courseware);
    if (s.olm_user) L.push("  👤 Tài khoản nguồn: " + s.olm_user);
    L.push("  📊 Bài tập: " + (s.exercises || []).length + " · Câu: " + s.count + " · Lượt tra: " + s.hits);
    if (s.updated_at) L.push("  🔄 Cập nhật: " + new Date(s.updated_at).toLocaleString("vi-VN"));
    const exList = (s.exercises && s.exercises.length) ? s.exercises : [{ title: "Bài tập", items: s.items || [] }];
    exList.forEach((ex, ei) => {
      L.push("");
      L.push("  📝 Bài tập " + (ei + 1) + ": " + (ex.title || "Chưa rõ tên") + " (" + (ex.count || (ex.items || []).length) + " câu)");
      L.push("  " + "─".repeat(44));
      (ex.items || []).forEach((it, i) => {
        const stem = String(it.stem || it.title || "");
        const answers = (it.answers || []).filter(a => a && a !== "Không tự động trích xuất được." && a !== "Lỗi giải mã" && a !== "Dữ liệu câu hỏi quá lớn — bỏ qua");
        L.push("  ❓ Câu " + (i + 1) + (it.qid ? " [qid:" + it.qid + "]" : ""));
        if (stem) L.push("     Câu hỏi: " + stem);
        const ansText = answers.length ? answers.join("  |  ") : "(Chưa có đáp án)";
        L.push("  ✅ **ĐÁP ÁN: " + ansText + "**");
      });
    });
  });
  L.push("");
  L.push(bar);
  L.push("  📢 THUÊ KEY — IB TÁO GIÁ HẠT RẺ");
  L.push("  ✍️  by THIÊN TAI TÙ TỘI");
  L.push(bar);
  return L.join("\n") + "\n";
}
function exportStamp() {
  return new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
}
app.get(ADMIN_PATH + '/answers/export.json', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const payload = answersExportPayload();
  adminLog('bank-export', { scope: 'all', format: 'json', subjects: payload.total_subjects, questions: payload.total_questions, ip: getClientIp(req) });
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="kho-dap-an-' + exportStamp() + '.json"');
  res.send(Buffer.from(JSON.stringify(payload, null, 2), 'utf8'));
});
app.get(ADMIN_PATH + '/answers/export.txt', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const payload = answersExportPayload();
  adminLog('bank-export', { scope: 'all', format: 'txt', subjects: payload.total_subjects, questions: payload.total_questions, ip: getClientIp(req) });
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="kho-dap-an-' + exportStamp() + '.txt"');
  res.send(Buffer.from(answersToText(payload), 'utf8'));
});
app.get(ADMIN_PATH + '/answers/item-export', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const key = safeStr(req.query && req.query.key || '', 80);
  const fmt = String((req.query && req.query.format) || 'txt').toLowerCase();
  let entry = answerBank.get(key) || null;
  if (!entry) entry = [...answerBank.values()].find(e => String(e.cate || '') === key || entryCanon(e) === key || normBankText(e.subject) === normBankText(key) || (e.exercises || []).some(ex => String(ex.cate || '') === key)) || null;
  if (!entry) return res.status(404).send('Khong tim thay mon: ' + key);
  const payload = answersExportPayload();
  const subj = payload.subjects.find(s => s.key === entry.key) || payload.subjects[0];
  const safeKey = String(key).replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 60) || 'mon';
  adminLog('bank-export', { scope: 'item', format: fmt, key: key, questions: subj.count, ip: getClientIp(req) });
  if (fmt === 'json') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="dap-an-mon-' + safeKey + '-' + exportStamp() + '.json"');
    res.send(Buffer.from(JSON.stringify(subj, null, 2), 'utf8'));
  } else {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="dap-an-mon-' + safeKey + '-' + exportStamp() + '.txt"');
    res.send(Buffer.from(answersToText({ total_subjects: 1, total_exercises: (subj.exercises || []).length, total_questions: subj.count, subjects: [subj] }), 'utf8'));
  }
});
app.get(ADMIN_PATH + '/locked', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.redirect(ADMIN_PATH + '/dashboard');
});
app.post(ADMIN_PATH + '/change-password', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const {old: old, new: npass, confirm: confirm} = req.body || {};
  if (!verifyPass(old, ADMIN_HASH)) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Sai mật khẩu hiện tại!'));
  if (!npass || npass.length < 6) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Mật khẩu mới tối thiểu 6 ký tự!'));
  if (npass !== confirm) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Xác nhận mật khẩu không khớp!'));
  ADMIN_HASH = hashPass(npass);
  adminSessions.clear();
  kvSaveState();
  adminLog('admin', {
    action: 'change-password',
    ip: getClientIp(req)
  });
  res.setHeader('Set-Cookie', 'god_admin=; Path=/; Max-Age=0');
  res.redirect(ADMIN_PATH + '?msg=' + encodeURIComponent('✅ Đổi mật khẩu thành công! Đăng nhập lại bằng mật khẩu mới.'));
});
app.post(ADMIN_PATH + '/toggle', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const flag = req.body && req.body.flag || '';
  let msg = '✅ Đã cập nhật.';
  if (flag === 'autoBan') {
    AUTO_BAN = !AUTO_BAN;
    msg = AUTO_BAN ? '✅ Đã BẬT auto-ban.' : '⚠️ Đã TẮT auto-ban.';
  } else if (flag === 'mobileOnly') {
    MOBILE_ONLY = !MOBILE_ONLY;
    msg = MOBILE_ONLY ? '✅ Đã BẬT chỉ chấp nhận Android/iOS.' : '⚠️ Đã TẮT chỉ-mobile (cho phép desktop).';
  } else if (flag === 'banDesktop') {
    BAN_DESKTOP = !BAN_DESKTOP;
    msg = BAN_DESKTOP ? '✅ Đã BẬT ban desktop.' : '⚠️ Đã TẮT ban desktop (desktop chỉ bị từ chối, không khoá).';
  } else if (flag === 'blockVmScript') {
    BLOCK_VM_SCRIPT = !BLOCK_VM_SCRIPT;
    msg = BLOCK_VM_SCRIPT ? '✅ Đã BẬT SMART_VM_BLOCK: chỉ chặn VM/proxy/datacenter/desktop; Android/iOS thật vẫn kéo code bình thường.' : '⚠️ Đã TẮT chặn (mọi người đều kéo code được, HARD_DC_BAN vẫn tự chặn datacenter).';
  } else if (flag === 'hardDcBan') {
    HARD_DC_BAN = !HARD_DC_BAN;
    msg = HARD_DC_BAN ? '✅ Đã BẬT HARD_DC_BAN (IP datacenter/proxy gọi API → BAN NGAY).' : '⚠️ Đã TẮT HARD_DC_BAN.';
  } else if (flag === 'safeMode') {
    SAFE_MODE = !SAFE_MODE;
    msg = SAFE_MODE ? '✅ Đã BẬT SAFE_MODE: auto-ban chỉ log + từ chối, KHÔNG khoá vĩnh viễn (an toàn, tránh ban nhầm).' : '⚠️ Đã TẮT SAFE_MODE — auto-ban sẽ khoá vĩnh viễn IP/thiết bị (dễ ban nhầm nhà mạng CGNAT).';
  } else if (flag === 'smartBan') {
    SMART_BAN = !SMART_BAN;
    msg = SMART_BAN ? '✅ Đã BẬT SMART_BAN: heuristic chỉ nhắm máy ảo/proxy; máy thật Android/iOS không bị auto-ban. LƯU Ý: ban do admin vẫn tuyệt đối, không tự mở.' : '⚠️ Đã TẮT SMART_BAN — heuristic bám chặt hơn (dễ ban nhầm nhà mạng CGNAT).';
  } else if (flag === 'strongGuard') {
    STRONG_GUARD = !STRONG_GUARD;
    msg = STRONG_GUARD ? '✅ Đã BẬT STRONG_GUARD: máy tính/máy ảo/emulator/proxy/VPN/IP datacenter tự động ban cứng; chỉ Android/iOS thật, trình duyệt thật được dùng.' : '⚠️ Đã TẮT STRONG_GUARD: các dấu hiệu độc hại chỉ ghi log/từ chối, không ban cứng.';
  } else if (flag === 'dumperGuard') {
    DUMPER_GUARD = !DUMPER_GUARD;
    msg = DUMPER_GUARD ? '✅ Đã BẬT DUMPER_GUARD (phát hiện dump → ban key+hwid+ip).' : '⚠️ Đã TẮT DUMPER_GUARD.';
  } else if (flag === 'scriptUnlock') {
    SCRIPT_UNLOCK = !SCRIPT_UNLOCK;
    msg = SCRIPT_UNLOCK ? '✅ BẬT Unlock Tampermonkey script: server tiếp tục tự gửi script xuống loader.' : '🚫 TẮT Unlock Tampermonkey script: server ngừng gửi script; client đang chạy sẽ tự xoá toàn bộ UI/dữ liệu trên trang.';
    try { adminLog('scriptUnlock', { on: SCRIPT_UNLOCK, ip: getClientIp(req) }); } catch (_) {}
  } else if (flag === 'bankey') {
    const kk = String((req.body && req.body.key) || '').trim().toUpperCase();
    if (kk) {
      BANNED_KEYS.add(kk);
      kvSaveState();
      msg = '🔨 Đã KHOÁ key ' + maskKey(kk) + ' — mọi chức năng dùng key này bị server từ chối (revoke) và client tự xoá dữ liệu.';
    } else msg = 'Thiếu key để khoá.';
  } else if (flag === 'unbankey') {
    const uk = String((req.body && req.body.key) || '').trim().toUpperCase();
    if (uk && BANNED_KEYS.delete(uk)) {
      kvSaveState();
      msg = '🔓 Đã MỞ KHOÁ key ' + maskKey(uk) + '.';
    } else msg = 'Không tìm thấy key để mở khoá.';
  }
  kvSaveState();
  adminLog('admin', {
    action: 'toggle:' + flag,
    value: flag === 'autoBan' ? AUTO_BAN : flag === 'mobileOnly' ? MOBILE_ONLY : flag === 'banDesktop' ? BAN_DESKTOP : flag === 'blockVmScript' ? BLOCK_VM_SCRIPT : flag === 'hardDcBan' ? HARD_DC_BAN : flag === 'safeMode' ? SAFE_MODE : flag === 'smartBan' ? SMART_BAN : flag === 'strongGuard' ? STRONG_GUARD : flag === 'dumperGuard' ? DUMPER_GUARD : flag === 'scriptUnlock' ? SCRIPT_UNLOCK : (req.body && req.body.key) || '',
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent(msg));
});
app.post(ADMIN_PATH + '/unban', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const key = String(req.body && req.body.key || '').trim();
  if (key) {
    removeBan(key);
    if (key.indexOf('dev:') === 0) permaDevices.delete(String(key.slice(4)).trim());
    adminLog('admin', {
      action: 'unban',
      target: key,
      ip: getClientIp(req)
    });
  }
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã mở khoá: ' + key));
});
app.post(ADMIN_PATH + '/unban-all', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const n = banned.size;
  banned.clear();
  permaDevices.clear();
  ipCache.clear();
  keyActivity.clear();
  lockedScripts.clear();
  kvSaveState();
  adminLog('admin', {
    action: 'unban-all',
    cleared: n,
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã MỞ KHOÁ TẤT CẢ (' + n + ' IP/thiết bị). Cache IP đã xóa — mọi thiết bị bị khoá nhầm đã hoạt động lại.'));
});
app.post(ADMIN_PATH + '/ban', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const target = String(req.body && req.body.target || '').trim();
  const reason = String(req.body && req.body.reason || 'manual').trim();
  const scope = String(req.body && req.body.scope || 'auto').trim().toLowerCase();
  if (!target) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Thiếu đối tượng khoá!'));
  const ipLike = /^\d+\.\d+\.\d+\.\d+$/.test(target);
  
  if (ipLike || (scope === 'ip' && validIpFmt(target))) {
    banned.set('ip:' + target, { reason: reason, device: '', t: Date.now(), by: 'admin', scope: 'ip', ip: target, revokedAt: Date.now() });
    kvSaveState();
    adminLog('admin', { action: 'ban-ip-only', target: target, reason: reason, ip: getClientIp(req) });
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('🔒 Đã khoá ĐÚNG IP ' + target + ' — IP khác / thiết bị khác vẫn dùng bình thường.'));
  }
  if (validHwid(target)) {
    if (scope === 'global') {
      banDevicePerma(target, reason, deviceNameOf(target));
      adminLog('admin', { action: 'ban-device-global', target: target, reason: reason, ip: getClientIp(req) });
      return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('🚫 Đã KHOÁ TOÀN DIỆN thiết bị ' + target + ' (mọi IP của máy này bị chặn vĩnh viễn).'));
    }
    banned.set('dev:' + target, { reason: reason, device: deviceNameOf(target) || target, t: Date.now(), by: 'admin', scope: 'device', hwid: target, revokedAt: Date.now() });
    kvSaveState();
    adminLog('admin', { action: 'ban-device-only', target: target, reason: reason, ip: getClientIp(req) });
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('🔒 Đã khoá ĐÚNG thiết bị ' + target + ' — IP khác / máy khác vẫn dùng bình thường.'));
  }
  return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Sai định dạng IP/HWID (vd: 1.2.3.4 hoặc HW1234ABCD).'));
});
app.post(ADMIN_PATH + '/ban-device', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && (req.body.hwid || req.body.target) || '').trim();
  const reason = String(req.body && req.body.reason || 'admin-ban-device').trim();
  const wantsJson = (req.headers.accept || '').includes('application/json') || (req.body && req.body.json === '1');
  if (!hwid) {
    if (wantsJson) return res.json({ ok: false, message: 'Thieu HWID' });
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('Thieu HWID thiet bi!'));
  }
  banDevicePerma(hwid, reason, deviceNameOf(hwid));
  if (wantsJson) return res.json({ ok: true, hwid: hwid, ips: knownIpsOfHwid(hwid) });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('Da khoa toan dien thiet bi ' + hwid + ' (moi IP).'));
});
app.post(ADMIN_PATH + '/announce-save', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const enabled = String(req.body && req.body.enabled || '') === 'on' || String(req.body && req.body.enabled || '') === '1';
  const level = ['info','warn','error','blocked'].includes(String(req.body && req.body.level || '')) ? String(req.body.level) : 'info';
  const title = safeStr(req.body && req.body.title, 120).slice(0, 120);
  const message = safeStr(req.body && req.body.message, 2000).slice(0, 2000);
  ANNOUNCE = { enabled: enabled, level: level, title: title, message: message, updatedAt: Date.now(), by: getClientIp(req) };
  kvSaveState();
  adminLog('admin', { action: 'announce-save', enabled: enabled, level: level, title: title });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent(enabled ? 'Da bat thong bao xuong script (' + level + ').' : 'Da luu (tat hien thi).'));
});
app.post(ADMIN_PATH + '/announce-clear', (req, res) => {
  if (!requireAdmin(req, res)) return;
  ANNOUNCE.enabled = false;
  ANNOUNCE.message = '';
  kvSaveState();
  adminLog('admin', { action: 'announce-clear' });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('Da tat/xoa thong bao.'));
});

app.post(ADMIN_PATH + '/userscript/save', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const code = String((req.body && req.body.code) || '');
  try {
    if (code.trim().length < 20) throw new Error('Script quá ngắn (tối thiểu 20 ký tự).');
    const meta = saveCustomUserScript(code, req.body && req.body.filename);
    adminLog('userscript-save', { bytes: meta.bytes, fileName: meta.fileName, ip: getClientIp(req) });
    res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã nạp script Tampermonkey (' + meta.bytes + ' bytes' + (meta.fileName ? ' · ' + meta.fileName : '') + ') — server đẩy thẳng xuống loader, ngừng đẩy connector module.'));
  } catch (e) {
    adminLog('userscript-save-fail', { error: String(e && e.message || ''), ip: getClientIp(req) });
    res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('⚠️ Lưu script thất bại: ' + (e.message || 'unknown error')));
  }
});
app.post(ADMIN_PATH + '/userscript/clear', (req, res) => {
  if (!requireAdmin(req, res)) return;
  clearCustomUserScript();
  adminLog('userscript-clear', { ip: getClientIp(req) });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('🗑 Đã xoá script tuỳ chỉnh — trở lại connector module mặc định.'));
});
app.post(ADMIN_PATH + '/olm-ban', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const olm = String(req.body && req.body.olm_user || '').trim();
  const unit = String(req.body && req.body.unit || 'day');
  const rawVal = parseFloat(req.body && req.body.value || '1');
  const val = (isNaN(rawVal) || rawVal <= 0) ? 1 : rawVal;
  const reason = String(req.body && req.body.reason || 'vi pham dieu khoan').trim();
  if (!olm) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Thiếu tài khoản OLM!'));
  let minutes;
  if (unit === 'permanent') minutes = -1; else if (unit === 'minute') minutes = Math.max(1, val); else if (unit === 'month') minutes = Math.max(1, val) * 30 * 24 * 60; else minutes = Math.max(1, val) * 24 * 60;
  addOlmBan(olm, minutes, reason, 'admin');
  const unitLabel = unit === 'permanent' ? 'vinh vien' : unit === 'minute' ? 'phut' : unit === 'month' ? 'thang' : 'ngay';
  adminLog('admin', {
    action: 'olm-ban',
    olm: normOlm(olm),
    unit: unit,
    value: val,
    minutes: minutes,
    reason: reason,
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã BAN tài khoản OLM: ' + olm + ' (' + (unit === 'permanent' ? 'VĨNH VIỄN' : val + ' ' + unitLabel) + ')'));
});
app.post(ADMIN_PATH + '/olm-unban', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const olm = String((req.body && (req.body.olm_user || req.body.olm)) || req.query.olm_user || '').trim();
  const wantsJson = (req.headers.accept || '').includes('application/json') || (req.headers['x-requested-with'] === 'XMLHttpRequest');
  if (!olm) {
    if (wantsJson) return res.status(400).json({
      ok: false,
      message: 'Thiếu tài khoản OLM!'
    });
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Thiếu tài khoản OLM!'));
  }
  const had = removeOlmBan(olm);
  adminLog('admin', {
    action: 'olm-unban',
    olm: normOlm(olm),
    had: had,
    ip: getClientIp(req)
  });
  if (wantsJson) return res.json({
    ok: had,
    olm: normOlm(olm)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent(had ? '✅ Đã UNBAN tài khoản OLM: ' + olm : '⚠️ Không tìm thấy tài khoản: ' + olm));
});
app.get(ADMIN_PATH + '/olm-bans.json', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [ ...olmBans.entries() ].map(([k, v]) => {
    const ob = checkOlmBan(k);
    return {
      olm: k,
      reason: v.reason,
      until: v.until,
      permanent: !v.until,
      t: v.t,
      by: v.by,
      remain: ob ? ob.remain : 'đã hết hạn'
    };
  }).filter(x => x.remain !== 'đã hết hạn');
  sendAdminJson(req, res, { list: list, count: list.length });
});
app.post(ADMIN_PATH + '/set-secret', (req, res) => {
  if (!requireAdmin(req, res)) return;
  let secret = String(req.body && req.body.secret || '').trim();
  if (!secret) secret = crypto.randomBytes(32).toString('hex');
  if (secret.length < 16 || !/^[A-Za-z0-9+/=._\-]{16,128}$/.test(secret)) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ SECRET cần tối thiểu 16 ký tự (chữ, số và ._+-) hoặc bấm để server tự sinh!'));
  SECRET = secret;
  API_PREFIX = computeApiPrefix(SECRET);
  kvSaveState();
  adminLog('admin', {
    action: 'set-secret',
    newLength: secret.length,
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã đổi SECRET. API prefix mới: ' + API_PREFIX + ' — CẬP NHẬT API_SECRET trong connector!'));
});
app.get(ADMIN_PATH + '/logs.json', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  try { await kvSaveLogs(); await kvLoadLogs(true); } catch (_) {}
  sendAdminJson(req, res, {
    logs: ADMIN_LOG.slice(0, ADMIN_LOG_MAX),
    count: ADMIN_LOG.length,
    persistent: !!KV_ENABLED
  });
});
app.get(ADMIN_PATH + '/api/locked', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.status(404).json({ error: 'feature_disabled', message: 'Tab Khoá Script Lạ đã được gỡ khỏi admin.' });
});
app.post(ADMIN_PATH + '/api/locked/unlock', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.status(404).json({ error: 'feature_disabled', message: 'Tab Khoá Script Lạ đã được gỡ khỏi admin.' });
});
app.post(ADMIN_PATH + '/api/locked/lock', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.status(404).json({ error: 'feature_disabled', message: 'Tab Khoá Script Lạ đã được gỡ khỏi admin.' });
});
app.post(ADMIN_PATH + '/api/locked/delete', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.status(404).json({ error: 'feature_disabled', message: 'Tab Khoá Script Lạ đã được gỡ khỏi admin.' });
});
app.use((_req, res) => {
  if (SHIELD_ENABLED) return shieldSealBlock(res, 404, 'not_found');
  res.status(404).json({
    success: false,
    error: 'Not found',
    message: 'Endpoint không tồn tại hoặc yêu cầu bị từ chối.'
  });
});
app.use((err, _req, res, _next) => {
  console.error('[server-error]', err && err.message ? err.message : err);
  if (SHIELD_ENABLED) return shieldSealBlock(res, 500, 'internal');
  res.status(500).json({
    success: false,
    error: 'Internal server error',
    message: 'Lỗi máy chủ tạm thời — thử lại sau.'
  });
});
process.on('unhandledRejection', (err) => {
  try {
    console.error('[unhandledRejection]', err && err.message ? err.message : err);
    adminLog('unhandled-rejection', {
      error: String(err && err.message || err || '').slice(0, LIMITS.reason)
    });
  } catch (_) {}
});
process.on('uncaughtException', (err) => {
  try {
    console.error('[uncaughtException]', err && err.stack || err);
  } catch (_) {}
});
if (require.main === module) {
  const __godHttpServer = app.listen(PORT, () => {
    console.log(`\n🚀 GOD MODE Server v55.0 (Tampermonkey secure, AES-256-GCM transport, API prefix ẩn) running → http://localhost:${PORT}`);
    console.log(`   Admin path: ${ADMIN_PATH} (credentials nạp từ env, không lộ trên console/client)`);
    if (USING_DEFAULT_LOADER_KEY) console.warn('\x1b[31m[v9.5][CRITICAL] LOADER_AES_KEY đang mặc định (đã lộ trong bản dump cũ) — đặt env LOADER_AES_KEY (hex 64) và mã hoá lại bundle NGAY; từ v9.5 khóa không còn được công bố qua /loader-key.json.\x1b[0m');
    console.log(`   Lưu trữ bền vững (KV): ${KV_ENABLED ? 'CÓ' : 'KHÔNG — đặt env KV_REST_API_URL + KV_REST_API_TOKEN để ban/mật khẩu tồn tại qua restart'}`);
    if (!KV_ENABLED) console.log(`   Kho đáp án (file dự phòng): ${BANK_FILE_OK ? 'ĐANG DÙNG ' + BANK_FILE : 'không ghi được file (' + BANK_FILE + ') — kho chỉ còn trong RAM, sẽ mất khi restart'}`);
    if (SAFE_MODE) console.log('[32m[v13 SAFE_MODE ĐANG BẬT] Auto-ban chỉ log + từ chối, KHÔNG khoá vĩnh viễn — không còn ban nhầm IP thật. Tắt: env SAFE_MODE=false hoặc panel admin.[0m'); else console.log('[33m[v13] CẢNH BÁO: SAFE_MODE đang TẮT — auto-ban sẽ khoá vĩnh viễn, dễ ban nhầm IP nhà mạng di động (CGNAT).[0m');
    if (!HARD_DC_BAN) console.log('[33m[v13] HARD_DC_BAN đang TẮT (kill-switch). Bật trong panel admin nếu muốn chặn cứng IP datacenter.[0m');
    if (SMART_BAN) console.log('[32m[v14 SMART_BAN ĐANG BẬT] Chi ban may ao/emulator/proxy xac nhan; Android/iOS thật không bị auto-ban; ban admin là tuyệt đối, không tự mở.[0m'); else console.log('[33m[v14] SMART_BAN dang TAT — de ban thong minh, bat lai trong panel admin.[0m');
    if (STRONG_GUARD) console.log('   [SECURITY v6.8] STRONG_GUARD BAT: desktop/VM/emulator/bot-UA/proxy/VPN/IP datacenter -> auto-ban cung; chi Android/iOS that + trinh duyet that.');
    if (!BLOCK_VM_SCRIPT) console.warn('[33m   [SECURITY v12] SMART_VM_BLOCK dang TAT — vao admin panel BAT de chi cho Android/iOS that keo code (chan VM/proxy/desktop, KHONG anh huong user that).[0m');
    if (BLOCK_VM_SCRIPT) console.log('[32m   [SECURITY v12] SMART_VM_BLOCK dang BAT: chi chan VM/proxy/datacenter/desktop, Android/iOS that van hoat dong binh thuong.[0m');
    console.log((SHIELD_ENABLED && shieldSelfTestOk)
  ? '\x1b[32m[v47 SHIELD v2] AES-256-GCM self-test OK (ONLINE); seal chan/loi + anti VPS/proxy/VPN + anti devtools san sang.\x1b[0m'
  : '\x1b[33m[v47 SHIELD v2] selfTest=' + shieldSelfTestOk + ' shieldEnabled=' + SHIELD_ENABLED + ' (dat env SHIELD_ENABLED=false de tat chan).\x1b[0m');
console.log('[v47] External shield (index.js): loaded=' + extShield.loaded + ' version=' + extShield.version + ' hooks=' + extShield.middlewareCount + (extShield.error ? (' err=' + extShield.error) : ''));
if (SECRET === DEFAULT_SECRET) console.warn('[31m   [SECURITY] SECRET MAC DINH DA ROI ROI — dat env GODMODE_SECRET (64 hex) NGAY.[0m');
  });
  try {
    __godHttpServer.keepAliveTimeout = 75000;
    __godHttpServer.headersTimeout = 80000;
    __godHttpServer.requestTimeout = 30000;
  } catch (_) {}
}
module.exports = app;
