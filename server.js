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
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const SHIELD_ENABLED = process.env.SHIELD_ENABLED !== 'false';
const SHIELD_PASSPHRASE = process.env.SHIELD_SECRET || '7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6';
const SHIELD_AES_KEY = crypto.scryptSync(String(SHIELD_PASSPHRASE), 'tl-shield-aes256-gcm-v2', 32, { N: 16384, r: 8, p: 1 });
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
try { const __t = shieldOpen(shieldSeal({ t: 1, at: Date.now() })); shieldSelfTestOk = !!(__t && __t.t === 1); } catch (_) { shieldSelfTestOk = false; }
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
      mod('aes', 'AES-256-GCM mã hoá gói chặn/lỗi', shieldSelfTestOk, false),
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
app.use(express.json({
  limit: '1mb',
  verify: (req, _res, buf) => {
    req.rawBody = buf;
  }
}));
app.use(express.urlencoded({
  extended: true,
  limit: '2mb'
}));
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
    const idxPath = require.resolve(path.join(__dirname, 'index.js'));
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
    if (prof.block === 'bot' || prof.block === 'emu' || (prof.block === 'desktop' && BLOCK_VM_SCRIPT)) {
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
  try {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
  } catch (_) {}
  next();
});
app.use((req, res, next) => {
  if (req.method === 'POST' && !req.path.startsWith(API_PREFIX)) {
    const LEGACY = [ '/verify', '/attest', '/process', '/fire', '/code', '/heartbeat', '/lock-report', '/lock-status', '/ping', '/ansfile/decode' ];
    if (LEGACY.includes(req.path)) {
      adminLog('legacy-rewrite', {
        path: req.path,
        ip: getClientIp(req)
      });
      req.url = API_PREFIX + req.path;
    }
  }
  next();
});
const DEFAULT_SECRET = 'a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7';
let SECRET = process.env.GODMODE_SECRET || DEFAULT_SECRET;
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
const LOADER_BOOT_SEAL = {"iv":"fdakOgCC6udzLfkR","tag":"/5cLuUUafis0LG/v5920kw==","d":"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"};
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
console.log('[SECURITY] Ẩn API prefix: ' + API_PREFIX + ' (client tự tính từ SECRET)');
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
const CONNECTOR_MODULE_EMBEDDED_B64 = 'Y29uc3QgU0VSVkVSX0JBU0UgPSAnaHR0cHM6Ly9tb2RnYW1lLnZlcmNlbC5hcHAnOwpjb25zdCBBUElfU0VDUkVUID0gJ2E3ZjNjOWUxYjJkNDg1MDZmYWUxYzdkM2I5ZjBlMmE0YzZkOGYxYTNiNWU3YzlkMGYyYTRjNmU4YjFkM2Y1YTcnOwpjb25zdCBSRVFVRVNUX0VOQ1JZUFRJT04gPSBmYWxzZTsKKGZ1bmN0aW9uKCkgewogICd1c2Ugc3RyaWN0JzsKICBmdW5jdGlvbiBfbmF0aXZlWGhyKGQpIHsKICAgIHJldHVybiBuZXcgUHJvbWlzZShmdW5jdGlvbihyZXNvbHZlLCByZWplY3QpIHsKICAgICAgZCA9IGQgfHwge307CiAgICAgIHZhciBjdHJsID0gbnVsbCwgdG1vID0gbnVsbDsKICAgICAgdHJ5IHsKICAgICAgICBpZiAodHlwZW9mIEFib3J0Q29udHJvbGxlciAhPT0gJ3VuZGVmaW5lZCcpIGN0cmwgPSBuZXcgQWJvcnRDb250cm9sbGVyKCk7CiAgICAgICAgaWYgKGQudGltZW91dCkgdG1vID0gc2V0VGltZW91dChmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7IGlmIChjdHJsKSBjdHJsLmFib3J0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBpZiAodHlwZW9mIGQub250aW1lb3V0ID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub250aW1lb3V0KHsgZXJyb3I6ICdUaW1lb3V0JyB9KTsgfSBjYXRjaCAoXykge30gfQogICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcignVGltZW91dCcpKTsKICAgICAgICB9LCBkLnRpbWVvdXQpOwogICAgICAgIHZhciBvcHRzID0geyBtZXRob2Q6IGQubWV0aG9kIHx8ICdHRVQnLCBoZWFkZXJzOiBkLmhlYWRlcnMgfHwge30sIGNyZWRlbnRpYWxzOiAnb21pdCcsIGNhY2hlOiAnbm8tc3RvcmUnLCBtb2RlOiAnY29ycycgfTsKICAgICAgICBpZiAoY3RybCkgb3B0cy5zaWduYWwgPSBjdHJsLnNpZ25hbDsKICAgICAgICBpZiAoZC5kYXRhICE9PSB1bmRlZmluZWQgJiYgZC5kYXRhICE9PSBudWxsKSBvcHRzLmJvZHkgPSBkLmRhdGE7CiAgICAgICAgZmV0Y2goZC51cmwsIG9wdHMpLnRoZW4oZnVuY3Rpb24ocikgewogICAgICAgICAgaWYgKHRtbykgY2xlYXJUaW1lb3V0KHRtbyk7CiAgICAgICAgICByZXR1cm4gci50ZXh0KCkudGhlbihmdW5jdGlvbih0KSB7CiAgICAgICAgICAgIHZhciBvdXQgPSB7IHN0YXR1czogci5zdGF0dXMsIHJlc3BvbnNlVGV4dDogdCwgcmVzcG9uc2U6IHQsIHJlYWR5U3RhdGU6IDQsIGZpbmFsVXJsOiByLnVybCB9OwogICAgICAgICAgICBpZiAodHlwZW9mIGQub25sb2FkID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25sb2FkKG91dCk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgICAgcmVzb2x2ZShvdXQpOwogICAgICAgICAgfSk7CiAgICAgICAgfSkuY2F0Y2goZnVuY3Rpb24oZXJyKSB7CiAgICAgICAgICBpZiAodG1vKSBjbGVhclRpbWVvdXQodG1vKTsKICAgICAgICAgIGNvbnN0IG1zZyA9IFN0cmluZyhlcnIgJiYgZXJyLm1lc3NhZ2UgfHwgZXJyKTsKICAgICAgICAgIGlmICh0eXBlb2YgZC5vbmVycm9yID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25lcnJvcih7IGVycm9yOiBtc2cgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIHJlamVjdChuZXcgRXJyb3IobXNnKSk7CiAgICAgICAgfSk7CiAgICAgIH0gY2F0Y2ggKGVycikgewogICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgIGNvbnN0IG1zZzIgPSBTdHJpbmcoZXJyICYmIGVyci5tZXNzYWdlIHx8IGVycik7CiAgICAgICAgaWYgKHR5cGVvZiBkLm9uZXJyb3IgPT09ICdmdW5jdGlvbicpIHsgdHJ5IHsgZC5vbmVycm9yKHsgZXJyb3I6IG1zZzIgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICByZWplY3QobmV3IEVycm9yKG1zZzIpKTsKICAgICAgfQogICAgfSk7CiAgfQogIGZ1bmN0aW9uIF9yZXNvbHZlWGhyKCkgewogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTV94bWxodHRwUmVxdWVzdCA9PT0gJ2Z1bmN0aW9uJykgcmV0dXJuIEdNX3htbGh0dHBSZXF1ZXN0OyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTSAhPT0gJ3VuZGVmaW5lZCcgJiYgR00gJiYgdHlwZW9mIEdNLnhtbEh0dHBSZXF1ZXN0ID09PSAnZnVuY3Rpb24nKSByZXR1cm4gZnVuY3Rpb24oZCkgeyByZXR1cm4gR00ueG1sSHR0cFJlcXVlc3QoZCk7IH07IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBpZiAodHlwZW9mIHdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgJiYgdHlwZW9mIHdpbmRvdy5fX3RsRmV0Y2hYaHIgPT09ICdmdW5jdGlvbicpIHJldHVybiB3aW5kb3cuX190bEZldGNoWGhyOyB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIF9uYXRpdmVYaHI7CiAgfQogIHZhciBfeGhySW1wbCA9IF9yZXNvbHZlWGhyKCk7CiAgZnVuY3Rpb24gX3hockNhbGwob3B0cykgewogICAgdHJ5IHsgcmV0dXJuIF94aHJJbXBsKG9wdHMpOyB9IGNhdGNoIChfKSB7IHJldHVybiBfbmF0aXZlWGhyKG9wdHMpOyB9CiAgfQogIGNvbnN0IExTX0tFWSA9ICdfdGxfY29ubl9rZXknOwogIGNvbnN0IExTX1RZUEUgPSAnX3RsX2Nvbm5fdHlwZSc7CiAgY29uc3QgTFNfRVhQID0gJ190bF9jb25uX2V4cCc7CiAgY29uc3QgTFNfTUFJTl9PSyA9ICdfdGxfbWFpbl9vayc7CiAgY29uc3QgTFNfVEhFTUVfS0VZID0gJ190aWVwX3RoZW1lJzsKICBjb25zdCBVSV9USEVNRV9JRFMgPSBbICdkZWZhdWx0JywgJ2dyYXknLCAncGluaycgXTsKICBmdW5jdGlvbiBfdGxHZXRUaGVtZSgpIHsKICAgIHRyeSB7CiAgICAgIHZhciB2ID0gKGxvY2FsU3RvcmFnZS5nZXRJdGVtKExTX1RIRU1FX0tFWSkgfHwgJycpLnRvU3RyaW5nKCkudHJpbSgpLnRvTG93ZXJDYXNlKCk7CiAgICAgIGlmIChVSV9USEVNRV9JRFMuaW5kZXhPZih2KSA+PSAwKSByZXR1cm4gdjsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJ2RlZmF1bHQnOwogIH0KICBmdW5jdGlvbiBfdGxTZXRUaGVtZSh0KSB7CiAgICB0cnkgeyBsb2NhbFN0b3JhZ2Uuc2V0SXRlbShMU19USEVNRV9LRVksIFVJX1RIRU1FX0lEUy5pbmRleE9mKHQpID49IDAgPyB0IDogJ2RlZmF1bHQnKTsgfSBjYXRjaCAoXykge30KICB9CiAgbGV0IENVUlJFTlRfS0VZID0gbnVsbDsKICBsZXQgS0VZX1NUQVRVUyA9IHsKICAgIHZhbGlkOiBmYWxzZSwKICAgIHR5cGU6IG51bGwsCiAgICBleHBpcmVzX2F0OiBudWxsCiAgfTsKICBsZXQgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICBjb25zdCBTRVNTSU9OID0gewogICAgcmF3X3F1ZXN0aW9uczogW10sCiAgICBtZXRhOiB7CiAgICAgIGlkX3VzZXI6IG51bGwsCiAgICAgIGlkX2NhdGU6IG51bGwsCiAgICAgIGlkX2NvdXJzZXdhcmU6IG51bGwsCiAgICAgIGlkX3NjaG9vbDogbnVsbCwKICAgICAgaWRfZ3JvdXA6IG51bGwsCiAgICAgIGNzcmZfdG9rZW46IG51bGwsCiAgICAgIHN1YmplY3RfbmFtZTogbnVsbCwKICAgICAgZXhlcmNpc2VfdGl0bGU6IG51bGwsCiAgICAgIHN1YmplY3RfaWQ6IG51bGwKICAgIH0sCiAgICBhdXRvX21vZGU6ICdwcmFjdGljZScsCiAgICB2aWRlb19sZW5ndGg6IDkwMCwKICAgIGJhbmtBbnN3ZXJzOiBbXSwKICAgIGFuc0ZpbGVBbnN3ZXJzOiBbXQogIH07CiAgbGV0IF9sYXN0T2xtVXNlciA9ICcnOwogIGxldCBfYW5uU2VlblRzID0gMDsgLy8gW25vLWNhY2hlXSB0aOG7nWkgxJFp4buDbSB0aMO0bmcgYsOhbyBzZXJ2ZXIgY2jhu4kgdHJvbmcgUkFNCiAgbGV0IF9sb2dvV2F0Y2hlck9uID0gZmFsc2U7CiAgbGV0IF9zdGF0V2F0Y2hlck9uID0gZmFsc2U7CiAgbGV0IF9hY2NvdW50V2F0Y2hlck9uID0gZmFsc2U7CiAgZnVuY3Rpb24gX3NldFFDb3VudChuKSB7CiAgICB0cnkgewogICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1xY291bnQnKTsKICAgICAgaWYgKGVsKSBlbC50ZXh0Q29udGVudCA9IFN0cmluZyhuIHx8IDApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3JlZnJlc2hRQ291bnQoKSB7CiAgICB0cnkgewogICAgICBjb25zdCByYXcgPSAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zIHx8IFtdKS5sZW5ndGg7CiAgICAgIGNvbnN0IGJhbmsgPSAoU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSkubGVuZ3RoOwogICAgICBjb25zdCBhbnNmID0gKFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgfHwgW10pLmxlbmd0aDsKICAgICAgX3NldFFDb3VudChyYXcgfHwgTWF0aC5tYXgoYmFuaywgYW5zZikgfHwgMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBzZXRJbnRlcnZhbChfcmVmcmVzaFFDb3VudCwgMjUwMCk7CiAgbGV0IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7CiAgbGV0IF9iYW5rUmV0cnkgPSAwOwogIGxldCBDVVJSRU5UX1RIRU1FID0gX3RsR2V0VGhlbWUoKTsgLy8gW3Y3MV0gbuG6oXAgdGhlbWUgxJHDoyBsxrB1IHRyxrDhu5tjIGtoaSBk4buxbmcgVUksIHRyw6FuaCBuaOG6o3kgbcOgdSBraGkgcmVsb2FkCiAgZnVuY3Rpb24gaXNQcmVtaXVtS2V5KCkgewogICAgY29uc3QgdCA9IChLRVlfU1RBVFVTLnR5cGUgfHwgX3NMUy5nZXQoTFNfVFlQRSkgfHwgJycpLnRvU3RyaW5nKCkudG9VcHBlckNhc2UoKTsKICAgIHJldHVybiB0ID09PSAnUFJFTUlVTScgfHwgdCA9PT0gJ1ZJUCcgfHwgdCA9PT0gJ1VOTElNSVRFRCc7CiAgfQogIGZ1bmN0aW9uIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSkgewogICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX1RZUEUpOwogICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfRVhQKTsKICAgIHRyeSB7IF9zTFMuZGVsKExTX01BSU5fT0spOyB9IGNhdGNoIChfKSB7fQogICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgS0VZX1NUQVRVUyA9IHsKICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICB0eXBlOiBudWxsLAogICAgICBleHBpcmVzX2F0OiBudWxsCiAgICB9OwogICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgIHRva2VuOiBudWxsLAogICAgICBleHA6IDAsCiAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgc2VxOiAxCiAgICB9OwogICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgIHRyeSB7IF9wdXJnZU1haW5VSSgpOyB9IGNhdGNoIChfKSB7fQogICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgaWNvbjogJ/CfmqsnLAogICAgICB0aXRsZTogJ1TDgEkgS0hP4bqiTiBPTE0gS0jDlE5HIEtI4buaUCEnLAogICAgICBsaW5lczogWyBgS2V5IMSRxrDhu6NjIMSRxINuZyBrw70gY2hvIHTDoGkga2hv4bqjbjogPGI+JHtzZXJ2ZXJPbG19PC9iPmAsIGBUw6BpIGtob+G6o24gT0xNIGhp4buHbiB04bqhaTogPGI+JHtjdXJyZW50T2xtfTwvYj5gLCBg4pqg77iPIFZ1aSBsw7JuZyDEkcSDbmcgbmjhuq1wIMSRw7puZyB0w6BpIGtob+G6o24gT0xNIMSR4buDIHPhu60gZOG7pW5nIGtleSBuw6B5LGAsIGBob+G6t2MgbGnDqm4gaOG7hyBhZG1pbiDEkeG7gyDEkcaw4bujYyBo4buXIHRy4bujIWAgXSwKICAgICAgb25PazogKCkgPT4gYnVpbGRMb2NrU2NyZWVuKCfimqDvuI8gVMOgaSBraG/huqNuIE9MTSBraMO0bmcga2jhu5twIHbhu5tpIGtleSDEkcOjIMSRxINuZyBrw70hJykKICAgIH0pOwogIH0KICBmdW5jdGlvbiBnZXRUaGVtZUNvbG9ycyh0aGVtZSkgewogICAgY29uc3QgVCA9IHsKICAgICAgZGVmYXVsdDogewogICAgICAgIGMxOiAnIzViNGZkNicsCiAgICAgICAgYzI6ICcjMjU2M2ViJywKICAgICAgICBiZ092ZXJsYXk6ICdyZ2JhKDIzOCwyNDAsMjQ5LDAuODYpJywKICAgICAgICBiZ1BhbmVsOiAncmdiYSgyNTUsMjU1LDI1NSwwLjk4NSknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMTI0LDEwOCwyNDAsMC4yOCknLAogICAgICAgIGJvcmRlclN0cm9uZzogJ3JnYmEoMTA5LDkyLDIyNCwwLjU1KScsCiAgICAgICAgYm9yZGVyU3VidGxlOiAncmdiYSgxMjQsMTA4LDI0MCwwLjE0KScsCiAgICAgICAgaGVhZGVyQmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNGYyZmYgMCUsI2U5ZjFmZiAxMDAlKScsCiAgICAgICAgZ2xvd0NvbG9yOiAncmdiYSgxMjQsMTA4LDI0MCwwLjIwKScsCiAgICAgICAgZ2xvd1N0cm9uZzogJ3JnYmEoMTI0LDEwOCwyNDAsMC40MiknLAogICAgICAgIGdsb3dNaWQ6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMTQpJywKICAgICAgICBnbG93U3VidGxlOiAncmdiYSgxMjQsMTA4LDI0MCwwLjA4KScsCiAgICAgICAgZ2xvd1B1bHNlOiAncmdiYSgxMjQsMTA4LDI0MCwwLjMyKScsCiAgICAgICAgaW5wdXRCb3JkZXI6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuNDUpJywKICAgICAgICBpbnB1dENvbG9yOiAnIzMzMmY3YScsCiAgICAgICAgZmxvYXRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzdjNmNmMCwjNGY4M2U4KScsCiAgICAgICAgYnJhbmRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCg5MGRlZywjN2M2Y2YwLCM0ZjgzZTgsIzdjNmNmMCknLAogICAgICAgIHN0YXR1c0JvcmRlcjogJ3JnYmEoMTI0LDEwOCwyNDAsMC4yMiknLAogICAgICAgIHN0YXR1c0JnOiAncmdiYSgxMjQsMTA4LDI0MCwwLjA3KScsCiAgICAgICAgcGFuZWxJbnNldDogJ3JnYmEoMTI0LDEwOCwyNDAsMC4wNiknLAogICAgICAgIHNlbGVjdEJvcmRlcjogJ3JnYmEoMTI0LDEwOCwyNDAsMC4yOCknLAogICAgICAgIGNvbnNvbGVCb3JkZXI6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMjIpJywKICAgICAgICBmeENTUzogJycsCiAgICAgICAgcGFuZWxFeHRyYTogJycsCiAgICAgICAgdGV4dDogJyMyMzJhNTInLAogICAgICAgIHRleHRTdHJvbmc6ICcjMzMyZjdhJywKICAgICAgICB0ZXh0TXV0ZWQ6ICcjNTY1MGE4JywKICAgICAgICBpbnB1dEJnOiAnI2ZmZmZmZicsCiAgICAgICAgY29uc29sZVRleHQ6ICcjZjJmN2ZmJywKICAgICAgICB0aGVtZUxhYmVsOiAn8J+UtSBPTE0gQmx1ZSAoU8OhbmcpJywKICAgICAgICBwcmV2aWV3Qmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmZmZmZmYsI2RmZTZmZiknLAogICAgICAgIHByZXZpZXdCb3JkZXI6ICdyZ2JhKDEwOSw5MiwyMjQsMC41NSknLAogICAgICAgIHByZXZpZXdUZXh0OiAnIzViNGZkNicKICAgICAgfSwKICAgICAgZ3JheTogewogICAgICAgIGMxOiAnI2UwZTBlMCcsCiAgICAgICAgYzI6ICcjYTBhMGEwJywKICAgICAgICBiZ092ZXJsYXk6ICdyZ2JhKDEwLDEwLDEwLDAuOTcpJywKICAgICAgICBiZ1BhbmVsOiAncmdiYSgyMCwyMCwyMCwwLjk0KScsCiAgICAgICAgYm9yZGVyOiAncmdiYSgyMDAsMjAwLDIwMCwwLjE4KScsCiAgICAgICAgYm9yZGVyU3Ryb25nOiAncmdiYSgyMzAsMjMwLDIzMCwwLjMwKScsCiAgICAgICAgYm9yZGVyU3VidGxlOiAncmdiYSgxNzAsMTcwLDE3MCwwLjEwKScsCiAgICAgICAgaGVhZGVyQmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMTIwLDEyMCwxMjAsMC4xNCkscmdiYSg2MCw2MCw2MCwwLjA1KSknLAogICAgICAgIGdsb3dDb2xvcjogJ3JnYmEoMjEwLDIxMCwyMTAsMC4zNSknLAogICAgICAgIGdsb3dTdHJvbmc6ICdyZ2JhKDIyMCwyMjAsMjIwLDAuNjApJywKICAgICAgICBnbG93TWlkOiAncmdiYSgyMDAsMjAwLDIwMCwwLjIwKScsCiAgICAgICAgZ2xvd1N1YnRsZTogJ3JnYmEoMTYwLDE2MCwxNjAsMC4wNyknLAogICAgICAgIGdsb3dQdWxzZTogJ3JnYmEoMjAwLDIwMCwyMDAsMC40NSknLAogICAgICAgIGlucHV0Qm9yZGVyOiAncmdiYSgyMDAsMjAwLDIwMCwwLjM4KScsCiAgICAgICAgaW5wdXRDb2xvcjogJyNkOGQ4ZDgnLAogICAgICAgIHRleHQ6ICcjZThmMGZmJywgdGV4dFN0cm9uZzogJyNmM2Y0ZjYnLCB0ZXh0TXV0ZWQ6ICcjYzljZWQ2JywgaW5wdXRCZzogJ3JnYmEoMCwwLDAsMC40MiknLCBjb25zb2xlVGV4dDogJyNmMmY3ZmYnLAogICAgICAgIGZsb2F0R3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNjMGMwYzAsIzY2NjY2NiknLAogICAgICAgIGJyYW5kR3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoOTBkZWcsI2MwYzBjMCwjZmZmZmZmLCNkMGQwZDAsI2MwYzBjMCknLAogICAgICAgIHN0YXR1c0JvcmRlcjogJ3JnYmEoMTYwLDE2MCwxNjAsMC4yMCknLAogICAgICAgIHN0YXR1c0JnOiAncmdiYSg2MCw2MCw2MCwwLjA3KScsCiAgICAgICAgcGFuZWxJbnNldDogJ3JnYmEoMjAwLDIwMCwyMDAsMC4wNyknLAogICAgICAgIHNlbGVjdEJvcmRlcjogJ3JnYmEoMTkwLDE5MCwxOTAsMC4yMCknLAogICAgICAgIGNvbnNvbGVCb3JkZXI6ICdyZ2JhKDE2MCwxNjAsMTYwLDAuMTApJywKICAgICAgICBmeENTUzogJ1xuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1meC1iYXIgeyBoZWlnaHQ6MnB4OyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx0cmFuc3BhcmVudCxyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpLHJnYmEoMjU1LDI1NSwyNTUsMC41NSkscmdiYSgyNTUsMjU1LDI1NSwwLjA4KSx0cmFuc3BhcmVudCk7IGJhY2tncm91bmQtc2l6ZTozMDAlIDEwMCU7IGFuaW1hdGlvbjptZXRhbFN3ZWVwIDIuOHMgbGluZWFyIGluZmluaXRlOyB9XG4gICAgICAgICAgICAgICAgICAgIEBrZXlmcmFtZXMgbWV0YWxTd2VlcCB7IDAle2JhY2tncm91bmQtcG9zaXRpb246MTAwJSAwfSAxMDAle2JhY2tncm91bmQtcG9zaXRpb246LTIwMCUgMH0gfVxuICAgICAgICAgICAgICAgICAgICAjdGwtcGFuZWwgeyBib3gtc2hhZG93OiAwIDAgNjBweCByZ2JhKDAsMCwwLDAuODUpLCAwIDAgMzBweCByZ2JhKDE4MCwxODAsMTgwLDAuMDYpLCBpbnNldCAwIDFweCAwIHJnYmEoMjU1LDI1NSwyNTUsMC4wOCk7IH1cbiAgICAgICAgICAgICAgICAgICAgI3RsLWNvbm4tcGFuZWwgeyBib3gtc2hhZG93OiAwIDAgNjBweCByZ2JhKDAsMCwwLDAuODUpLCBpbnNldCAwIDFweCAwIHJnYmEoMjU1LDI1NSwyNTUsMC4wOCk7IH1cbiAgICAgICAgICAgICAgICAnLAogICAgICAgIHBhbmVsRXh0cmE6ICc8ZGl2IGlkPSJ0bC1jb25uLWZ4LWJhciI+PC9kaXY+JywKICAgICAgICB0aGVtZUxhYmVsOiAn4pqrIFjDoW0gQuG6oWMnLAogICAgICAgIHByZXZpZXdCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzFhMWExYSwjNjY2NjY2KScsCiAgICAgICAgcHJldmlld0JvcmRlcjogJ3JnYmEoMjIwLDIyMCwyMjAsMC40NSknLAogICAgICAgIHByZXZpZXdUZXh0OiAnI2UwZTBlMCcKICAgICAgfSwKICAgICAgcGluazogewogICAgICAgIGMxOiAnI2ZmNmViNCcsCiAgICAgICAgYzI6ICcjZmYxNDkzJywKICAgICAgICBiZ092ZXJsYXk6ICdyZ2JhKDE4LDQsMTQsMC45NyknLAogICAgICAgIGJnUGFuZWw6ICdyZ2JhKDI2LDQsMTgsMC45MyknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC4yMCknLAogICAgICAgIGJvcmRlclN0cm9uZzogJ3JnYmEoMjU1LDExMCwxODAsMC4zOCknLAogICAgICAgIGJvcmRlclN1YnRsZTogJ3JnYmEoMjU1LDExMCwxODAsMC4xMiknLAogICAgICAgIGhlYWRlckJnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZyxyZ2JhKDI1NSwxMTAsMTgwLDAuMTIpLHJnYmEoMjU1LDIwLDE0NywwLjA2KSknLAogICAgICAgIGdsb3dDb2xvcjogJ3JnYmEoMjU1LDExMCwxODAsMC40NSknLAogICAgICAgIGdsb3dTdHJvbmc6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNzUpJywKICAgICAgICBnbG93TWlkOiAncmdiYSgyNTUsMTEwLDE4MCwwLjIyKScsCiAgICAgICAgZ2xvd1N1YnRsZTogJ3JnYmEoMjU1LDIwLDE0NywwLjA3KScsCiAgICAgICAgZ2xvd1B1bHNlOiAncmdiYSgyNTUsMTEwLDE4MCwwLjU1KScsCiAgICAgICAgaW5wdXRCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNDIpJywKICAgICAgICBpbnB1dENvbG9yOiAnI2ZmYjNkOScsCiAgICAgICAgdGV4dDogJyNmZmU0ZjEnLCB0ZXh0U3Ryb25nOiAnI2ZmZjBmNycsIHRleHRNdXRlZDogJyNmOWI4ZDQnLCBpbnB1dEJnOiAncmdiYSgwLDAsMCwwLjQyKScsIGNvbnNvbGVUZXh0OiAnI2YyZjdmZicsCiAgICAgICAgZmxvYXRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2ZmNmViNCwjZmYxNDkzKScsCiAgICAgICAgYnJhbmRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCg5MGRlZywjZmY2ZWI0LCNmZmNjZTgsI2ZmMTQ5MywjZmY2ZWI0KScsCiAgICAgICAgc3RhdHVzQm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjIwKScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDI1NSwyMCwxNDcsMC4wNSknLAogICAgICAgIHBhbmVsSW5zZXQ6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMTApJywKICAgICAgICBzZWxlY3RCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMjApJywKICAgICAgICBjb25zb2xlQm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjEyKScsCiAgICAgICAgZnhDU1M6ICdcbiAgICAgICAgICAgICAgICAgICAgI3RsLXBhbmVsIHsgYW5pbWF0aW9uOnNha3VyYVBhbmVsR2xvdyAzcyBlYXNlLWluLW91dCBpbmZpbml0ZTsgfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1wYW5lbCB7IGFuaW1hdGlvbjpzYWt1cmFQYW5lbEdsb3cgM3MgZWFzZS1pbi1vdXQgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBzYWt1cmFQYW5lbEdsb3cge1xuICAgICAgICAgICAgICAgICAgICAgICAgMCUsMTAwJXsgYm94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOCksMCAwIDI1cHggcmdiYSgyNTUsMTEwLDE4MCwwLjEwKSxpbnNldCAwIDAgMCAxcHggcmdiYSgyNTUsMTEwLDE4MCwwLjA2KTsgfVxuICAgICAgICAgICAgICAgICAgICAgICAgNTAleyBib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC44KSwwIDAgNDVweCByZ2JhKDI1NSwxMTAsMTgwLDAuMjApLGluc2V0IDAgMCAwIDFweCByZ2JhKDI1NSwxMTAsMTgwLDAuMTIpOyB9XG4gICAgICAgICAgICAgICAgICAgIH1cbiAgICAgICAgICAgICAgICAgICAgLnNha3VyYS1wZXRhbCB7IHBvc2l0aW9uOmFic29sdXRlOyBwb2ludGVyLWV2ZW50czpub25lOyBib3JkZXItcmFkaXVzOjUwJSAwIDUwJSAwOyBiYWNrZ3JvdW5kOnJnYmEoMjU1LDExMCwxODAsMC4yMik7IGFuaW1hdGlvbjpzYWt1cmFEcmlmdCBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBzYWt1cmFEcmlmdCB7IDAle3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0xMHB4KSByb3RhdGUoMGRlZyk7b3BhY2l0eTowLjd9IDEwMCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoNDIwcHgpIHJvdGF0ZSgyNzBkZWcpO29wYWNpdHk6MH0gfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1meC1wZXRhbHMgeyBwb3NpdGlvbjphYnNvbHV0ZTt0b3A6MDtsZWZ0OjA7cmlnaHQ6MDtoZWlnaHQ6MTAwJTtwb2ludGVyLWV2ZW50czpub25lO292ZXJmbG93OmhpZGRlbjt6LWluZGV4OjA7Ym9yZGVyLXJhZGl1czoxNnB4OyB9XG4gICAgICAgICAgICAgICAgJywKICAgICAgICBwYW5lbEV4dHJhOiAnPGRpdiBpZD0idGwtY29ubi1meC1wZXRhbHMiPicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjdweDtoZWlnaHQ6N3B4O2xlZnQ6OCU7dG9wOi0xMHB4O2FuaW1hdGlvbi1kdXJhdGlvbjozLjhzO2FuaW1hdGlvbi1kZWxheTowczsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjVweDtoZWlnaHQ6NXB4O2xlZnQ6MjglO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NS4xczthbmltYXRpb24tZGVsYXk6MC45czsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjhweDtoZWlnaHQ6OHB4O2xlZnQ6NTUlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NC40czthbmltYXRpb24tZGVsYXk6MS43czsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjRweDtoZWlnaHQ6NHB4O2xlZnQ6NzUlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246My4yczthbmltYXRpb24tZGVsYXk6MC40czsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjZweDtoZWlnaHQ6NnB4O2xlZnQ6OTIlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NC45czthbmltYXRpb24tZGVsYXk6Mi4xczsiPjwvZGl2PicgKwogICAgICAgICAgJzwvZGl2PicsCiAgICAgICAgdGhlbWVMYWJlbDogJ/CfjLggSOG7k25nIFNha3VyYScsCiAgICAgICAgcHJldmlld0JnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMWEwNTEwLCNmZjZlYjQ1NSknLAogICAgICAgIHByZXZpZXdCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNTUpJywKICAgICAgICBwcmV2aWV3VGV4dDogJyNmZjZlYjQnCiAgICAgIH0KICAgIH07CiAgICByZXR1cm4gVFt0aGVtZV0gfHwgVC5kZWZhdWx0OwogIH0KICBmdW5jdGlvbiBnZXRMb2NrU2NyZWVuU3R5bGVzKCkgewogICAgY29uc3QgdGMgPSBnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKTsKICAgIHJldHVybiBgCiAgICAgICAgICAgIEBpbXBvcnQgdXJsKCdodHRwczovL2ZvbnRzLmdvb2dsZWFwaXMuY29tL2NzczI/ZmFtaWx5PU9yYml0cm9uOndnaHRANDAwOzcwMDs5MDAmZmFtaWx5PVNoYXJlK1RlY2grTW9ubyZmYW1pbHk9UmFqZGhhbmk6d2dodEA0MDA7NjAwOzcwMCZkaXNwbGF5PXN3YXAnKTsKICAgICAgICAgICAgI3RsLWNvbm4tb3ZlcmxheSB7IHBvc2l0aW9uOmZpeGVkO3RvcDowO2xlZnQ6MDt3aWR0aDoxMDB2dztoZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDoke3RjLmJnT3ZlcmxheX07YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTZweCk7ei1pbmRleDoyMTQ3NDgzNjQ3O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH0KICAgICAgICAgICAgI3RsLWNvbm4tcGFuZWwgeyB3aWR0aDo1NDBweDttYXgtd2lkdGg6OTV2dztiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlclN0cm9uZ307Ym9yZGVyLXJhZGl1czoxNnB4O2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjkpLDAgMCAzMHB4ICR7dGMuZ2xvd0NvbG9yfTtvdmVyZmxvdzpoaWRkZW47YW5pbWF0aW9uOnRsRmFkZUluIDAuM3MgZWFzZTtwb3NpdGlvbjpyZWxhdGl2ZTsgfQogICAgICAgICAgICBAa2V5ZnJhbWVzIHRsRmFkZUluIHsgZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKDAuOTUpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06c2NhbGUoMSl9IH0KICAgICAgICAgICAgLnRsLWxvY2staGVhZGVyIHsgcGFkZGluZzoxM3B4IDE4cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlcn07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtnYXA6MTBweDsgfQogICAgICAgICAgICAudGwtYnJhbmQtbmFtZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTFweDtmb250LXdlaWdodDo3MDA7YmFja2dyb3VuZDoke3RjLmJyYW5kR3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToyMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtpdC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YW5pbWF0aW9uOnRsU2hpbW1lciAzcyBsaW5lYXIgaW5maW5pdGU7d2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxTaGltbWVyIHsgMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjIwMCUgNTAlfSB9CiAgICAgICAgICAgIC50bC1oZWFkZXItdGFnIHsgZm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZTo4LjVweDtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMjgpO2xldHRlci1zcGFjaW5nOjEuNXB4O3doaXRlLXNwYWNlOm5vd3JhcDsgfQogICAgICAgICAgICAjdGwtbG9jay1ib2R5IHsgZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOnJvdzttaW4taGVpZ2h0OjIxMnB4OyB9CiAgICAgICAgICAgIC50bC1sZWZ0LWNvbCB7IHdpZHRoOjE1MHB4O2ZsZXgtc2hyaW5rOjA7YmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2JvcmRlci1yaWdodDoxcHggc29saWQgJHt0Yy5ib3JkZXJ9O3BhZGRpbmc6MjBweCAxNHB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Z2FwOjEwcHg7Ym94LXNpemluZzpib3JkZXItYm94OyB9CiAgICAgICAgICAgIC50bC1sb2dvIHsgZm9udC1zaXplOjQycHg7bGluZS1oZWlnaHQ6MTtmaWx0ZXI6ZHJvcC1zaGFkb3coMCAwIDEycHggJHt0Yy5nbG93TWlkfSk7IH0KICAgICAgICAgICAgLnRsLWxlZnQtdGl0bGUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjlweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5jMX07dGV4dC1hbGlnbjpjZW50ZXI7bGV0dGVyLXNwYWNpbmc6MS4ycHg7IH0KICAgICAgICAgICAgLnRsLWxlZnQtc3ViIHsgZm9udC1zaXplOjkuNXB4O2NvbG9yOiR7dGMudGV4dE11dGVkfTt0ZXh0LWFsaWduOmNlbnRlcjtsaW5lLWhlaWdodDoxLjU1O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTsgfQogICAgICAgICAgICAudGwtaHdpZCB7IGNvbG9yOiR7dGMudGV4dE11dGVkfTtmb250LXNpemU6OXB4O3dvcmQtYnJlYWs6YnJlYWstYWxsO3RleHQtYWxpZ246Y2VudGVyO2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtsaW5lLWhlaWdodDoxLjU7IH0KICAgICAgICAgICAgLnRsLXJpZ2h0LWNvbCB7IGZsZXg6MTtwYWRkaW5nOjIwcHggMThweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgLnRsLXN1YnRpdGxlIHsgY29sb3I6JHt0Yy5jMX07Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo3MDA7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2xldHRlci1zcGFjaW5nOjAuNHB4OyB9CiAgICAgICAgICAgIC50bC13YXJuaW5nIHsgY29sb3I6I2ZiYmYyNDtmb250LXNpemU6MTEuNXB4O2JhY2tncm91bmQ6cmdiYSgyNTEsMTkxLDM2LDAuMDgpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyNTEsMTkxLDM2LDAuMjIpO3BhZGRpbmc6N3B4IDEwcHg7Ym9yZGVyLXJhZGl1czo4cHg7bGluZS1oZWlnaHQ6MS40NTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7IH0KICAgICAgICAgICAgLnRsLWlucHV0IHsgd2lkdGg6MTAwJTtwYWRkaW5nOjExcHggMTRweDtiYWNrZ3JvdW5kOiR7dGMuaW5wdXRCZ307Ym9yZGVyOjFweCBzb2xpZCAke3RjLmlucHV0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjEwcHg7Y29sb3I6JHt0Yy5pbnB1dENvbG9yfTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjE0LjVweDt0ZXh0LWFsaWduOmNlbnRlcjt0cmFuc2l0aW9uOjAuMnM7Ym94LXNpemluZzpib3JkZXItYm94O291dGxpbmU6bm9uZTsgfQogICAgICAgICAgICAudGwtaW5wdXQ6Zm9jdXMgeyBib3JkZXItY29sb3I6JHt0Yy5jMX07Ym94LXNoYWRvdzowIDAgMCAzcHggJHt0Yy5nbG93TWlkfTsgfQogICAgICAgICAgICAudGwtYnRuIHsgd2lkdGg6MTAwJTtwYWRkaW5nOjExcHg7Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czoxMHB4O2N1cnNvcjpwb2ludGVyO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTJweDtmb250LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNpbmc6MC4zcHg7dHJhbnNpdGlvbjowLjJzOyB9CiAgICAgICAgICAgIC50bC1idG4tdW5sb2NrIHsgYmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2NvbG9yOiNmZmY7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTsgfQogICAgICAgICAgICAudGwtYnRuLXVubG9jazpob3ZlciB7IGZpbHRlcjpicmlnaHRuZXNzKDEuMTIpO3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0xcHgpO2JveC1zaGFkb3c6MCA2cHggMjJweCAke3RjLmdsb3dTdHJvbmd9OyB9CiAgICAgICAgICAgIC50bC1idG4tdmlwIHsgYmFja2dyb3VuZDpyZ2JhKDE2OCw4NSwyNDcsMC4wOCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDE2OCw4NSwyNDcsMC4zNSk7Y29sb3I6I2MwODRmYzsgfQogICAgICAgICAgICAudGwtYnRuLXZpcDpob3ZlciB7IGJhY2tncm91bmQ6cmdiYSgxNjgsODUsMjQ3LDAuMTgpO2JvcmRlci1jb2xvcjpyZ2JhKDE2OCw4NSwyNDcsMC42MCk7IH0KICAgICAgICAgICAgI3RsLWVyciB7IGNvbG9yOiNmODcxNzE7Zm9udC1zaXplOjExLjVweDtkaXNwbGF5Om5vbmU7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2JhY2tncm91bmQ6cmdiYSgyMzksNjgsNjgsMC4wOCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDIzOSw2OCw2OCwwLjIyKTtwYWRkaW5nOjhweCAxMHB4O2JvcmRlci1yYWRpdXM6OHB4O2xpbmUtaGVpZ2h0OjEuNDU7IH0KICAgICAgICAgICAgLnRsLWZvb3RlciB7IGZvbnQtc2l6ZTo5cHg7Y29sb3I6JHt0Yy50ZXh0TXV0ZWR9O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtsaW5lLWhlaWdodDoxLjU7dGV4dC1hbGlnbjpjZW50ZXI7IH0KICAgICAgICAgICAgJHt0Yy5meENTU30KICAgICAgICBgOwogIH0KICBmdW5jdGlvbiBnZXRNYWluVUlTdHlsZXMoKSB7CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgcmV0dXJuIGAKICAgICAgICAgICAgQGltcG9ydCB1cmwoJ2h0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20vY3NzMj9mYW1pbHk9T3JiaXRyb246d2dodEA0MDA7NzAwOzkwMCZmYW1pbHk9U2hhcmUrVGVjaCtNb25vJmZhbWlseT1SYWpkaGFuaTp3Z2h0QDQwMDs2MDA7NzAwJmRpc3BsYXk9c3dhcCcpOwogICAgICAgICAgICAjdGwtZmxvYXRCdG4geyBwb3NpdGlvbjpmaXhlZDtib3R0b206MjhweDtyaWdodDoyOHB4O3dpZHRoOjU0cHg7aGVpZ2h0OjU0cHg7Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo1MCU7Y3Vyc29yOnBvaW50ZXI7ei1pbmRleDoxMDAwMDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym94LXNoYWRvdzowIDAgMCAwICR7dGMuZ2xvd1N0cm9uZ30sMCAwIDIwcHggJHt0Yy5nbG93Q29sb3J9LDAgNHB4IDIwcHggcmdiYSgwLDAsMCwwLjUpO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LXNpemU6MjJweDt0cmFuc2l0aW9uOnRyYW5zZm9ybSAwLjJzIGVhc2UsYm94LXNoYWRvdyAwLjJzIGVhc2U7YW5pbWF0aW9uOnB1bHNlUmluZyAyLjVzIGVhc2Utb3V0IGluZmluaXRlOyB9CiAgICAgICAgICAgICN0bC1mbG9hdEJ0bjpob3ZlciB7IHRyYW5zZm9ybTpzY2FsZSgxLjEpIHJvdGF0ZSgxMGRlZyk7IH0KICAgICAgICAgICAgQGtleWZyYW1lcyBwdWxzZVJpbmcgeyAwJXtib3gtc2hhZG93OjAgMCAwIDAgJHt0Yy5nbG93UHVsc2V9LDAgMCAyMHB4ICR7dGMuZ2xvd0NvbG9yfTt9IDcwJXtib3gtc2hhZG93OjAgMCAwIDE2cHggcmdiYSgwLDAsMCwwKSwwIDAgMjBweCAke3RjLmdsb3dDb2xvcn07fSAxMDAle2JveC1zaGFkb3c6MCAwIDAgMCByZ2JhKDAsMCwwLDApLDAgMCAyMHB4ICR7dGMuZ2xvd0NvbG9yfTt9IH0KICAgICAgICAgICAgQGtleWZyYW1lcyBjb25uQmxpbmsgeyAwJSwxMDAle29wYWNpdHk6MX0gNTAle29wYWNpdHk6MC4zfSB9CiAgICAgICAgICAgICN0bC1wYW5lbCB7IHBvc2l0aW9uOmZpeGVkO3RvcDo1MCU7bGVmdDo1MCU7dHJhbnNmb3JtOnRyYW5zbGF0ZSgtNTAlLC01MCUpO3dpZHRoOjQwMHB4O21heC13aWR0aDo5N3Z3O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigyNHB4KTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtib3JkZXItcmFkaXVzOjE2cHg7Ym94LXNoYWRvdzowIDIwcHggNjBweCByZ2JhKDAsMCwwLDAuODUpLGluc2V0IDAgMCAwIDFweCAke3RjLnBhbmVsSW5zZXR9O3otaW5kZXg6OTk5OTtvdmVyZmxvdzpoaWRkZW47Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmOyB9CiAgICAgICAgICAgICN0bC1wYW5lbC5oaWRkZW4geyBkaXNwbGF5Om5vbmU7IH0KICAgICAgICAgICAgI3RsLXAtaGVhZGVyIHsgY3Vyc29yOm1vdmU7cGFkZGluZzoxMnB4IDE1cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlcn07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbjt1c2VyLXNlbGVjdDpub25lO2dhcDo4cHg7IH0KICAgICAgICAgICAgLnRsLXAtYnJhbmQgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo3cHg7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgLnRsLWJyYW5kLWljb24geyBkaXNwbGF5OmlubGluZS1ibG9jazthbmltYXRpb246dGxSb2NrZXRCb2IgMi42cyBlYXNlLWluLW91dCBpbmZpbml0ZTsgfQogICAgICAgICAgICBAa2V5ZnJhbWVzIHRsUm9ja2V0Qm9iIHsgMCUsMTAwJXt0cmFuc2Zvcm06dHJhbnNsYXRlWSgwKSByb3RhdGUoLTZkZWcpfSA1MCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTNweCkgcm90YXRlKDZkZWcpfSB9CiAgICAgICAgICAgIC50bC1wLW5hbWUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo3MDA7YmFja2dyb3VuZDoke3RjLmJyYW5kR3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToyMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtpdC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YW5pbWF0aW9uOnRsU2hpbW1lciAzcyBsaW5lYXIgaW5maW5pdGU7d2hpdGUtc3BhY2U6bm93cmFwO292ZXJmbG93OmhpZGRlbjt0ZXh0LW92ZXJmbG93OmVsbGlwc2lzOyB9CiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxTaGltbWVyIHsgMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjIwMCUgNTAlfSB9CiAgICAgICAgICAgIC50bC1iYWRnZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6N3B4O2ZvbnQtd2VpZ2h0OjkwMDtjb2xvcjojZmZmO2JvcmRlci1yYWRpdXM6NHB4O3BhZGRpbmc6M3B4IDdweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4xNCk7d2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgICAgICAgICAgIC50bC1iYWRnZS52aXAgeyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2E4NTVmNywjNjM2NmYxKTtib3gtc2hhZG93OjAgMCAxMHB4IHJnYmEoMTY4LDg1LDI0NywwLjQpOyB9CiAgICAgICAgICAgIC50bC1iYWRnZS51bmxpbWl0ZWQgeyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y1OWUwYiwjZWY0NDQ0KTtib3gtc2hhZG93OjAgMCAxMHB4IHJnYmEoMjQ1LDE1OCwxMSwwLjQpOyB9CiAgICAgICAgICAgIC50bC1oZHItcmlnaHQgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo2cHg7ZmxleC1zaHJpbms6MDsgfQogICAgICAgICAgICAudGwtZGl2aWRlciB7IHdpZHRoOjFweDtoZWlnaHQ6MTZweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4xMCk7ZGlzcGxheTppbmxpbmUtYmxvY2s7IH0KICAgICAgICAgICAgI3RsLWNsb3NlQnRuLCN0bC1zZXR0aW5nc0J0biB7IHdpZHRoOjI4cHg7aGVpZ2h0OjI4cHg7Ym9yZGVyLXJhZGl1czo2cHg7Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07YmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2NvbG9yOiR7dGMudGV4dFN0cm9uZ307Y3Vyc29yOnBvaW50ZXI7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3RyYW5zaXRpb246MC4ycztmb250LXNpemU6MTJweDsgfQogICAgICAgICAgICAjdGwtY2xvc2VCdG46aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjM5LDY4LDY4LDAuMTgpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwwLjQ1KTtjb2xvcjojZjg3MTcxOyB9CiAgICAgICAgICAgICN0bC1zZXR0aW5nc0J0bjpob3ZlciwjdGwtc2V0dGluZ3NCdG4uYWN0aXZlIHsgYmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9O2JvcmRlci1jb2xvcjoke3RjLmJvcmRlclN0cm9uZ307Y29sb3I6JHt0Yy5jMX07IH0KICAgICAgICAgICAgI3RsLWJvZHkgeyBkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246cm93OyB9CiAgICAgICAgICAgIC5wYW5lbC1sZWZ0IHsgd2lkdGg6NTUlO3BhZGRpbmc6MTFweDtib3JkZXItcmlnaHQ6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo1cHg7bWluLWhlaWdodDoxODVweDtib3gtc2l6aW5nOmJvcmRlci1ib3g7Y29sb3I6JHt0Yy50ZXh0fTsgfQogICAgICAgICAgICAucGFuZWwtcmlnaHQgeyBmbGV4OjE7cGFkZGluZzoxMXB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjlweDttaW4td2lkdGg6MDtib3gtc2l6aW5nOmJvcmRlci1ib3g7Y29sb3I6JHt0Yy50ZXh0fTsgfQogICAgICAgICAgICAuc2VjdC10aXRsZSB7IGZvbnQtc2l6ZTo4LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy50ZXh0U3Ryb25nfTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2xldHRlci1zcGFjaW5nOjFweDttYXJnaW4tYm90dG9tOjNweDsgfQogICAgICAgICAgICAuc3RhdHVzLXJvdyB7IGRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjVweDtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjEwLjVweDtjb2xvcjoke3RjLnRleHR9O2xpbmUtaGVpZ2h0OjEuNjU7ZmxleC13cmFwOndyYXA7IH0KICAgICAgICAgICAgI3RsLWxvZ2JveC5jb25zb2xlLXdyYXAgeyBmbGV4OjE7bWluLWhlaWdodDo2MHB4O21heC1oZWlnaHQ6OTJweDtvdmVyZmxvdy15OmF1dG87Ym9yZGVyOjFweCBzb2xpZCAke3RjLmNvbnNvbGVCb3JkZXJ9O2JvcmRlci1yYWRpdXM6OHB4O2JhY2tncm91bmQ6cmdiYSg4LDEyLDMyLDAuODYpO3BhZGRpbmc6N3B4O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6MTAuNXB4O2xpbmUtaGVpZ2h0OjEuNjtjb2xvcjoke3RjLmNvbnNvbGVUZXh0fTttYXJnaW4tdG9wOjVweDt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7IH0KICAgICAgICAgICAgLnRsLWxvZyB7IG1hcmdpbi1ib3R0b206MnB4O2xpbmUtaGVpZ2h0OjEuNTt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7IH0KICAgICAgICAgICAgLnRsLWxvZy5vayAgIHsgY29sb3I6IzRhZGU4MDsgfQogICAgICAgICAgICAudGwtbG9nLmVyciAgeyBjb2xvcjojZmNhNWE1OyB9CiAgICAgICAgICAgIC50bC1sb2cud2FybiB7IGNvbG9yOiNmY2QzNGQ7IH0KICAgICAgICAgICAgLnRsLWxvZy5pbmZvIHsgY29sb3I6JHt0Yy5jMX07IH0KICAgICAgICAgICAgLmN0cmwtZ3JvdXAgeyBkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo1cHg7IH0KICAgICAgICAgICAgLmN0cmwtbGFiZWwgeyBmb250LXNpemU6OC41cHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMudGV4dFN0cm9uZ307dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtsZXR0ZXItc3BhY2luZzowLjhweDsgfQogICAgICAgICAgICAuY3RybC1yb3cgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7YmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5zZWxlY3RCb3JkZXJ9O2JvcmRlci1yYWRpdXM6OHB4O3BhZGRpbmc6OHB4IDEwcHg7IH0KICAgICAgICAgICAgLmN0cmwtcm93LWljb24geyBmb250LXNpemU6MTRweDtmbGV4LXNocmluazowO3dpZHRoOjE4cHg7dGV4dC1hbGlnbjpjZW50ZXI7IH0KICAgICAgICAgICAgI3RsLW1vZGVTZWxlY3QgeyBmbGV4OjE7YmFja2dyb3VuZDp0cmFuc3BhcmVudDtib3JkZXI6bm9uZTtjb2xvcjoke3RjLmlucHV0Q29sb3J9O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTNweDtmb250LXdlaWdodDo2MDA7b3V0bGluZTpub25lO2N1cnNvcjpwb2ludGVyO3BhZGRpbmc6MDttaW4td2lkdGg6MDsgfQogICAgICAgICAgICAjdGwtbW9kZVNlbGVjdCBvcHRpb24geyBiYWNrZ3JvdW5kOiMwZDFhM2U7Y29sb3I6I2ZmZjsgfQogICAgICAgICAgICAjdGwtZ29kLXRpbWUuZ29kLWlucHV0IHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6I2ZiYmYyNDtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjEzcHg7b3V0bGluZTpub25lO3BhZGRpbmc6MDttaW4td2lkdGg6MDsgfQogICAgICAgICAgICAjdGwtZ29kLXRpbWUuZ29kLWlucHV0Ojotd2Via2l0LWlubmVyLXNwaW4tYnV0dG9uLCN0bC1nb2QtdGltZS5nb2QtaW5wdXQ6Oi13ZWJraXQtb3V0ZXItc3Bpbi1idXR0b24geyAtd2Via2l0LWFwcGVhcmFuY2U6bm9uZTsgfQogICAgICAgICAgICAjdGwtZ29kLXRhcmdldC1zY29yZSB7IGZsZXg6MTtiYWNrZ3JvdW5kOnRyYW5zcGFyZW50O2JvcmRlcjpub25lO2NvbG9yOiNmYmJmMjQ7Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxM3B4O2ZvbnQtd2VpZ2h0OjYwMDtvdXRsaW5lOm5vbmU7Y3Vyc29yOnBvaW50ZXI7cGFkZGluZzowO21pbi13aWR0aDowOyB9CiAgICAgICAgICAgICN0bC1nb2QtdGFyZ2V0LXNjb3JlIG9wdGlvbiB7IGJhY2tncm91bmQ6IzBkMWEzZTtjb2xvcjojZmZmOyB9CiAgICAgICAgICAgICN0bC10YWJCYXIgeyBkaXNwbGF5OmZsZXg7Z2FwOjZweDtwYWRkaW5nOjEwcHggMTFweCAwOyB9CiAgICAgICAgICAgIC50bC10YWIgeyBmbGV4OjE7cGFkZGluZzo4cHggNnB4O2JvcmRlci1yYWRpdXM6OHB4O2JvcmRlcjoxcHggc29saWQgJHt0Yy5zZWxlY3RCb3JkZXJ9O2JhY2tncm91bmQ6JHt0Yy5wYW5lbEluc2V0fTtjb2xvcjoke3RjLnRleHR9O2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6OS41cHg7Zm9udC13ZWlnaHQ6NzAwO2xldHRlci1zcGFjaW5nOi40cHg7Y3Vyc29yOnBvaW50ZXI7dHJhbnNpdGlvbjowLjJzOyB9CiAgICAgICAgICAgIC50bC10YWI6aG92ZXIgeyBib3JkZXItY29sb3I6JHt0Yy5ib3JkZXJTdHJvbmd9O2NvbG9yOiR7dGMuYzF9OyB9CiAgICAgICAgICAgIC50bC10YWIuYWN0aXZlIHsgYmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9O2JvcmRlci1jb2xvcjoke3RjLmJvcmRlclN0cm9uZ307Y29sb3I6JHt0Yy5jMX07IH0KICAgICAgICAgICAgLnRsLXBhbmUgeyBwYWRkaW5nOjA7IH0KICAgICAgICAgICAgLnRsLXBhbmUuaGlkZGVuIHsgZGlzcGxheTpub25lOyB9CiAgICAgICAgICAgIC50bC1zdXAtY2FyZCB7IGJhY2tncm91bmQ6JHt0Yy5wYW5lbEluc2V0fTtib3JkZXI6MXB4IHNvbGlkICR7dGMuc2VsZWN0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4O21hcmdpbjoxMHB4IDExcHg7IH0KICAgICAgICAgICAgLnRsLXN1cC1yb3cgeyBkaXNwbGF5OmZsZXg7Z2FwOjhweDthbGlnbi1pdGVtczpjZW50ZXI7bWFyZ2luLXRvcDo2cHg7IH0KICAgICAgICAgICAgLnRsLXN1cC1yb3cgaW5wdXRbdHlwZT1udW1iZXJdIHsgZmxleDoxO21pbi13aWR0aDowO2JhY2tncm91bmQ6JHt0Yy5pbnB1dEJnfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuaW5wdXRCb3JkZXJ9O2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiR7dGMuaW5wdXRDb2xvcn07cGFkZGluZzo5cHggMTBweDtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjEzcHg7b3V0bGluZTpub25lOyB9CiAgICAgICAgICAgIC50bC1zdXAtc2F2ZSB7IHBhZGRpbmc6OXB4IDE0cHg7Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo4cHg7YmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2NvbG9yOiNmZmY7Zm9udC13ZWlnaHQ6NzAwO2ZvbnQtc2l6ZToxMXB4O2N1cnNvcjpwb2ludGVyO3doaXRlLXNwYWNlOm5vd3JhcDsgfQogICAgICAgICAgICAudGwtc3VwLXZhbCB7IGZvbnQtc2l6ZToxMXB4O2NvbG9yOiR7dGMuYzF9O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTttYXJnaW4tdG9wOjdweDsgfQogICAgICAgICAgICAudGwtZW1wdHkgeyBwYWRkaW5nOjI4cHggMTRweDt0ZXh0LWFsaWduOmNlbnRlcjtjb2xvcjoke3RjLnRleHRNdXRlZH07Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxM3B4O2xpbmUtaGVpZ2h0OjEuODsgfQogICAgICAgICAgICAucGFuZWwtYWN0aW9uIHsgcGFkZGluZzoxMHB4IDExcHg7Ym9yZGVyLXRvcDoxcHggc29saWQgJHt0Yy5ib3JkZXJTdWJ0bGV9OyB9CiAgICAgICAgICAgICN0bC1maXJlQnRuIHsgd2lkdGg6MTAwJTtwYWRkaW5nOjEzcHg7YmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6MTBweDtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXdlaWdodDo5MDA7Zm9udC1zaXplOjEzcHg7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTt0cmFuc2l0aW9uOjAuMnM7bGV0dGVyLXNwYWNpbmc6MC41cHg7IH0KICAgICAgICAgICAgI3RsLWZpcmVCdG46aG92ZXIgeyBmaWx0ZXI6YnJpZ2h0bmVzcygxLjEwKTt0cmFuc2Zvcm06dHJhbnNsYXRlWSgtMXB4KTtib3gtc2hhZG93OjAgNnB4IDI0cHggJHt0Yy5nbG93U3Ryb25nfTsgfQogICAgICAgICAgICAjdGwtZmlyZUJ0bjpkaXNhYmxlZCB7IG9wYWNpdHk6MC41O2N1cnNvcjpub3QtYWxsb3dlZDsgfQogICAgICAgICAgICAjdGwtcC1mb290ZXIuZm9vdGVyIHsgcGFkZGluZzo3cHggMTNweDtib3JkZXItdG9wOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2FsaWduLWl0ZW1zOmNlbnRlcjtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjlweDtjb2xvcjoke3RjLnRleHRNdXRlZH07Z2FwOjhweDsgfQogICAgICAgICAgICAjdGwtc28geyBwb3NpdGlvbjphYnNvbHV0ZTt0b3A6MDtsZWZ0OjA7cmlnaHQ6MDtib3R0b206MDtiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTJweCk7ei1pbmRleDoyMDtib3JkZXItcmFkaXVzOjE2cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtvdmVyZmxvdzpoaWRkZW47IH0KICAgICAgICAgICAgI3RsLXNvLmhpZGRlbiB7IGRpc3BsYXk6bm9uZTsgfQogICAgICAgICAgICAudGwtc28taGRyIHsgcGFkZGluZzoxM3B4IDE1cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtmbGV4LXNocmluazowOyB9CiAgICAgICAgICAgIC50bC1zby10aXRsZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTsgfQogICAgICAgICAgICAjdGwtc29DbG9zZSB7IHdpZHRoOjI2cHg7aGVpZ2h0OjI2cHg7Ym9yZGVyLXJhZGl1czo2cHg7Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlcn07YmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9O2NvbG9yOiR7dGMuYzF9O2N1cnNvcjpwb2ludGVyO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LXNpemU6MTJweDt0cmFuc2l0aW9uOjAuMnM7IH0KICAgICAgICAgICAgI3RsLXNvQ2xvc2U6aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjM5LDY4LDY4LDAuMTUpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwwLjUwKTtjb2xvcjojZjg3MTcxOyB9CiAgICAgICAgICAgIC50bC1zby1ib2R5IHsgcGFkZGluZzoxNHB4O2ZsZXg6MTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4O292ZXJmbG93LXk6YXV0bzsgfQogICAgICAgICAgICAudGwtc28tbGJsIHsgZm9udC1zaXplOjkuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLnRleHRNdXRlZH07dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtsZXR0ZXItc3BhY2luZzoxLjJweDttYXJnaW4tYm90dG9tOjJweDsgfQogICAgICAgICAgICAudGwtdGhlbWUtY2FyZHMgeyBkaXNwbGF5OmZsZXg7Z2FwOjhweDsgfQogICAgICAgICAgICAudGwtdGMgeyBmbGV4OjE7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyLXJhZGl1czoxMHB4O2JvcmRlcjoycHggc29saWQgJHt0Yy5zZWxlY3RCb3JkZXJ9O3BhZGRpbmc6OHB4IDZweDt0ZXh0LWFsaWduOmNlbnRlcjt0cmFuc2l0aW9uOmFsbCAwLjIycztiYWNrZ3JvdW5kOiR7dGMucGFuZWxJbnNldH07cG9zaXRpb246cmVsYXRpdmU7IH0KICAgICAgICAgICAgLnRsLXRjOmhvdmVyIHsgdHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTJweCk7Ym9yZGVyLWNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4xOCk7IH0KICAgICAgICAgICAgLnRsLXRjLmFjdGl2ZSB7IGJvcmRlci1jb2xvcjoke3RjLmMxfTtib3gtc2hhZG93OjAgMCAxNHB4ICR7dGMuZ2xvd01pZH07IH0KICAgICAgICAgICAgLnRsLXRjLXByZXYgeyB3aWR0aDoxMDAlO2hlaWdodDozOHB4O2JvcmRlci1yYWRpdXM6N3B4O21hcmdpbi1ib3R0b206N3B4O292ZXJmbG93OmhpZGRlbjtwb3NpdGlvbjpyZWxhdGl2ZTsgfQogICAgICAgICAgICAudGwtdGMtcHJldi1pbm5lciB7IHBvc2l0aW9uOmFic29sdXRlO2luc2V0OjA7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyOyB9CiAgICAgICAgICAgIC50bC10Yy1wcmV2LXRleHQgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjdweDtmb250LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNpbmc6MXB4O29wYWNpdHk6MC45OyB9CiAgICAgICAgICAgIC50bC10Yy1sYmwgeyBmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo2MDA7Y29sb3I6JHt0Yy50ZXh0fTsgfQogICAgICAgICAgICAudGwtdGMuYWN0aXZlIC50bC10Yy1sYmwgeyBjb2xvcjoke3RjLmMxfTtmb250LXdlaWdodDo3MDA7IH0KICAgICAgICAgICAgLnRsLXRjLmFjdGl2ZTo6YWZ0ZXIgeyBjb250ZW50OifinJMnO3Bvc2l0aW9uOmFic29sdXRlO3RvcDo1cHg7cmlnaHQ6N3B4O2NvbG9yOiR7dGMuYzF9O2ZvbnQtc2l6ZToxMXB4O2ZvbnQtd2VpZ2h0OjkwMDsgfQogICAgICAgICAgICAudGwtc28tZGl2aWRlciB7IGhlaWdodDoxcHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoOTBkZWcsdHJhbnNwYXJlbnQsJHt0Yy5ib3JkZXJ9LHRyYW5zcGFyZW50KTsgfQogICAgICAgICAgICAudGwtaGludCB7IGZvbnQtc2l6ZToxMHB4O2NvbG9yOiR7dGMudGV4dE11dGVkfTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7dGV4dC1hbGlnbjpjZW50ZXI7bGluZS1oZWlnaHQ6MS42OyB9CiAgICAgICAgICAgIC50bC1jaGFuZ2Uta2V5IHsgd2lkdGg6MTAwJTtwYWRkaW5nOjEwcHg7YmFja2dyb3VuZDpyZ2JhKDIzOSw2OCw2OCwwLjA4KTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjM5LDY4LDY4LDAuMzUpO2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiNmODcxNzE7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMC41cHg7Zm9udC13ZWlnaHQ6NzAwO2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246MC4ycztsZXR0ZXItc3BhY2luZzowLjVweDsgfQogICAgICAgICAgICAudGwtY2hhbmdlLWtleTpob3ZlciB7IGJhY2tncm91bmQ6cmdiYSgyMzksNjgsNjgsMC4xOCk7Ym9yZGVyLWNvbG9yOnJnYmEoMjM5LDY4LDY4LDAuNjApOyB9CiAgICAgICAgICAgICN0aWVwLW1vZGFsLW92ZXJsYXkgeyBwb3NpdGlvbjpmaXhlZDt0b3A6MDtsZWZ0OjA7d2lkdGg6MTAwdnc7aGVpZ2h0OjEwMHZoO2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjcyKTt6LWluZGV4OjIxNDc0ODM2NDY7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyOyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLWJveCB7IHdpZHRoOjMyMHB4O21heC13aWR0aDo5MHZ3O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3Ryb25nfTtib3JkZXItcmFkaXVzOjE2cHg7cGFkZGluZzoyNnB4IDIycHggMjJweDt0ZXh0LWFsaWduOmNlbnRlcjtib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC45KSxpbnNldCAwIDAgMCAxcHggJHt0Yy5wYW5lbEluc2V0fTtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtaWNvbiB7IGZvbnQtc2l6ZTozOHB4O21hcmdpbi1ib3R0b206OHB4OyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLXRpdGxlIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMnB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTttYXJnaW4tYm90dG9tOjEycHg7bGluZS1oZWlnaHQ6MS41OyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIHsgY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjc4KTtmb250LXNpemU6MTNweDtsaW5lLWhlaWdodDoxLjY1O21hcmdpbi1ib3R0b206MThweDsgfQogICAgICAgICAgICAudGllcC1tb2RhbC1saW5lcyBiIHsgY29sb3I6I2ZmZjsgfQogICAgICAgICAgICAudGllcC1tb2RhbC1vayB7IHBhZGRpbmc6MTBweCAzNnB4O2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTEuNXB4O2ZvbnQtd2VpZ2h0OjkwMDtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOjAuMnM7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTsgfQogICAgICAgICAgICAudGllcC1tb2RhbC1vazpob3ZlciB7IHRyYW5zZm9ybTpzY2FsZSgxLjA2KTtib3gtc2hhZG93OjAgMCAyNHB4ICR7dGMuZ2xvd0NvbG9yfTsgfQogICAgICAgICAgICAke3RjLmZ4Q1NTfQogICAgICAgIGA7CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVNb2RhbFN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJykpIHJldHVybjsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICBtcy5pZCA9ICd0aWVwLW1vZGFsLXN0eWxlJzsKICAgIG1zLnRleHRDb250ZW50ID0gYFxuICAgICAgICAgICAgQGtleWZyYW1lcyB0bE1vZGFsSW57ZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKDAuOTIpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06c2NhbGUoMSl9fVxuICAgICAgICAgICAgI3RpZXAtbW9kYWwtb3ZlcmxheXtwb3NpdGlvbjpmaXhlZCFpbXBvcnRhbnQ7dG9wOjAhaW1wb3J0YW50O2xlZnQ6MCFpbXBvcnRhbnQ7d2lkdGg6MTAwdnchaW1wb3J0YW50O2hlaWdodDoxMDB2aCFpbXBvcnRhbnQ7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNzUpIWltcG9ydGFudDt6LWluZGV4OjIxNDc0ODM2NDYhaW1wb3J0YW50O2Rpc3BsYXk6ZmxleCFpbXBvcnRhbnQ7YWxpZ24taXRlbXM6Y2VudGVyIWltcG9ydGFudDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyIWltcG9ydGFudDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1ib3h7d2lkdGg6MzIwcHg7bWF4LXdpZHRoOjkwdnc7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJTdHJvbmd9O2JvcmRlci1yYWRpdXM6MTZweDtwYWRkaW5nOjI2cHggMjJweCAyMnB4O3RleHQtYWxpZ246Y2VudGVyO2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjkpLGluc2V0IDAgMCAwIDFweCAke3RjLnBhbmVsSW5zZXR9O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjthbmltYXRpb246dGxNb2RhbEluIDAuMjJzIGVhc2U7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtaWNvbntmb250LXNpemU6MzhweDttYXJnaW4tYm90dG9tOjhweDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC10aXRsZXtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuYzF9O21hcmdpbi1ib3R0b206MTJweDtsaW5lLWhlaWdodDoxLjU7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXN7Y29sb3I6JHt0Yy50ZXh0fTtmb250LXNpemU6MTNweDtsaW5lLWhlaWdodDoxLjc7bWFyZ2luLWJvdHRvbToxOHB4O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIGJ7Y29sb3I6JHt0Yy50ZXh0U3Ryb25nfTt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1va3twYWRkaW5nOjEwcHggMzZweDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2ZmZjtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjExLjVweDtmb250LXdlaWdodDo5MDA7Y3Vyc29yOnBvaW50ZXI7dHJhbnNpdGlvbjowLjJzO2JveC1zaGFkb3c6MCA0cHggMTZweCAke3RjLmdsb3dDb2xvcn07fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2s6aG92ZXJ7dHJhbnNmb3JtOnNjYWxlKDEuMDYpO2JveC1zaGFkb3c6MCAwIDI0cHggJHt0Yy5nbG93Q29sb3J9O31cbiAgICAgICAgYDsKICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQobXMpOwogIH0KICBmdW5jdGlvbiBzaG93Q3VzdG9tTW9kYWwoe2ljb246IGljb24sIHRpdGxlOiB0aXRsZSwgbGluZXM6IGxpbmVzLCBvbk9rOiBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAobCA9PiBgPGRpdj4ke2x9PC9kaXY+YCkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4oS577iPJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdUaMO0bmcgYsOhbyd9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtbW9kYWwtb2stYnRuIj5PSzwvYnV0dG9uPlxuICAgICAgICAgICAgPC9kaXY+YDsKICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQob3ZlcmxheSk7CiAgICBjb25zdCBjbG9zZSA9ICgpID0+IHsKICAgICAgb3ZlcmxheS5yZW1vdmUoKTsKICAgICAgaWYgKG9uT2spIG9uT2soKTsKICAgIH07CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGllcC1tb2RhbC1vay1idG4nKS5vbmNsaWNrID0gY2xvc2U7CiAgICBvdmVybGF5Lm9uY2xpY2sgPSBlID0+IHsKICAgICAgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSBjbG9zZSgpOwogICAgfTsKICB9CiAgZnVuY3Rpb24gc2hvd0NvbmZpcm1Nb2RhbCh7aWNvbjogaWNvbiwgdGl0bGU6IHRpdGxlLCBsaW5lczogbGluZXMsIG9rVGV4dDogb2tUZXh0LCBjYW5jZWxUZXh0OiBjYW5jZWxUZXh0LCBvbk9rOiBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAobCA9PiBgPGRpdj4ke2x9PC9kaXY+YCkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4p2TJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdYw6FjIG5o4bqtbid9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7Ij5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtY29uZmlybS1jYW5jZWwtYnRuIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpO2JveC1zaGFkb3c6bm9uZTsiPiR7Y2FuY2VsVGV4dCB8fCAnSOG7plknfTwvYnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0aWVwLW1vZGFsLW9rIiBpZD0idGllcC1jb25maXJtLW9rLWJ0biI+JHtva1RleHQgfHwgJ1jDgUMgTkjhuqxOJ308L2J1dHRvbj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgY29uc3QgZGlzbWlzcyA9ICgpID0+IG92ZXJsYXkucmVtb3ZlKCk7CiAgICBjb25zdCBjb25maXJtID0gKCkgPT4gewogICAgICBvdmVybGF5LnJlbW92ZSgpOwogICAgICBpZiAob25Paykgb25PaygpOwogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLWNvbmZpcm0tY2FuY2VsLWJ0bicpLm9uY2xpY2sgPSBkaXNtaXNzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtY29uZmlybS1vay1idG4nKS5vbmNsaWNrID0gY29uZmlybTsKICAgIG92ZXJsYXkub25jbGljayA9IGUgPT4gewogICAgICBpZiAoZS50YXJnZXQgPT09IG92ZXJsYXkpIGRpc21pc3MoKTsKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGwtYW5ub3VuY2Utc3R5bGUnKSkgcmV0dXJuOwogICAgY29uc3Qgc3QgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgc3QuaWQgPSAnX3RsLWFubm91bmNlLXN0eWxlJzsKICAgIHN0LnRleHRDb250ZW50ID0gWwogICAgICAiQGtleWZyYW1lcyB0bEFubklue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDE4cHgpIHNjYWxlKC45Nil9dG97b3BhY2l0eToxO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDApIHNjYWxlKDEpfX0iLAogICAgICAiI190bF9hbm5vdW5jZV9vdmVybGF5e3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7ei1pbmRleDoyMTQ3NDgzNjQ1O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtwYWRkaW5nOjIycHg7YmFja2dyb3VuZDpyZ2JhKDYsMTAsMjAsLjcyKTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigxMHB4KTstd2Via2l0LWJhY2tkcm9wLWZpbHRlcjpibHVyKDEwcHgpfSIsCiAgICAgICIudGwtYW5uLWNhcmR7d2lkdGg6MzgwcHg7bWF4LXdpZHRoOjk0dnc7Ym9yZGVyLXJhZGl1czoyMnB4O3BhZGRpbmc6MjZweCAyNHB4IDIycHg7Y29sb3I6I2ZmZjtib3gtc2hhZG93OjAgMjRweCA4MHB4IHJnYmEoMCwwLDAsLjYpO2FuaW1hdGlvbjp0bEFubkluIC4yOHMgZWFzZTtvdmVyZmxvdzpoaWRkZW47cG9zaXRpb246cmVsYXRpdmV9IiwKICAgICAgIi50bC1hbm4tY2FyZDo6YmVmb3Jle2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcscmdiYSgyNTUsMjU1LDI1NSwuMTYpLHRyYW5zcGFyZW50IDU1JSk7cG9pbnRlci1ldmVudHM6bm9uZX0iLAogICAgICAiLnRsLWFubi1pY29ue2ZvbnQtc2l6ZTo0MHB4O2xpbmUtaGVpZ2h0OjE7bWFyZ2luLWJvdHRvbToxMnB4O3RleHQtYWxpZ246Y2VudGVyfSIsCiAgICAgICIudGwtYW5uLXRpdGxle2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXdlaWdodDo4MDA7Zm9udC1zaXplOjE1cHg7bGV0dGVyLXNwYWNpbmc6LjRweDt0ZXh0LWFsaWduOmNlbnRlcjttYXJnaW4tYm90dG9tOjEycHh9IiwKICAgICAgIi50bC1hbm4tbXNne2ZvbnQtc2l6ZToxMy41cHg7bGluZS1oZWlnaHQ6MS43O2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsLjkyKTt3aGl0ZS1zcGFjZTpwcmUtd3JhcDt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7dGV4dC1hbGlnbjpjZW50ZXI7bWF4LWhlaWdodDo0NnZoO292ZXJmbG93OmF1dG99IiwKICAgICAgIi50bC1hbm4tZm9vdHttYXJnaW4tdG9wOjE4cHg7ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpjZW50ZXJ9IiwKICAgICAgIi50bC1hbm4tYnRue2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjEwcHggMzBweDtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC13ZWlnaHQ6ODAwO2ZvbnQtc2l6ZToxMnB4O2NvbG9yOiMwYjEyMjA7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDhweCAyNHB4IHJnYmEoMCwwLDAsLjM1KX0iLAogICAgICAiLnRsLWFubi10YWd7cG9zaXRpb246YWJzb2x1dGU7dG9wOjEycHg7cmlnaHQ6MTRweDtmb250LXNpemU6OXB4O2xldHRlci1zcGFjaW5nOjEuNXB4O29wYWNpdHk6Ljc7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlfSIKICAgIF0uam9pbignXG4nKTsKICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQoc3QpOwogIH0KICBmdW5jdGlvbiBfc2hvd0Fubm91bmNlKGFubikgewogICAgdHJ5IHsKICAgICAgaWYgKCFhbm4gfHwgIWFubi5tZXNzYWdlKSB7CiAgICAgICAgdmFyIGdvbmUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Fubm91bmNlX292ZXJsYXknKTsKICAgICAgICBpZiAoZ29uZSkgZ29uZS5yZW1vdmUoKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgdmFyIF9hbm5UcyA9IGFubi50cyB8fCAwOwogICAgICBpZiAoX2FublRzICYmIF9hbm5UcyA8PSBfYW5uU2VlblRzKSByZXR1cm47CiAgICAgIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCk7CiAgICAgIGNvbnN0IG9sZCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYW5ub3VuY2Vfb3ZlcmxheScpOwogICAgICBpZiAob2xkKSBvbGQucmVtb3ZlKCk7CiAgICAgIGNvbnN0IGxldmVsID0gYW5uLmxldmVsIHx8ICdpbmZvJzsKICAgICAgY29uc3QgbWV0YSA9IHsKICAgICAgICBpbmZvOiAgICB7IGljb246ICfihLnvuI8nLCB0aXRsZTogYW5uLnRpdGxlIHx8ICdUaMO0bmcgYsOhbycsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0ZmFjZmUgMCUsIzAwZjJmZSAxMDAlKScsIGJ0bjogJ8SQw6MgaGnhu4N1JyB9LAogICAgICAgIHdhcm46ICAgIHsgaWNvbjogJ+KaoO+4jycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ0PhuqNuaCBiw6FvJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y2ZDM2NSAwJSwjZmRhMDg1IDEwMCUpJywgYnRuOiAnxJDDoyBoaeG7g3UnIH0sCiAgICAgICAgZXJyb3I6ICAgeyBpY29uOiAn4puUJywgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8gaOG7hyB0aOG7kW5nJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y1NTc2YyAwJSwjZjA5M2ZiIDEwMCUpJywgYnRuOiAnxJDDoyBoaeG7g3UnIH0sCiAgICAgICAgYmxvY2tlZDogeyBpY29uOiAn8J+aqycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvIGNo4bq3bicsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMyYjJkNDIgMCUsIzExMTMxZiAxMDAlKScsIGJ0bjogbnVsbCB9CiAgICAgIH1bbGV2ZWxdIHx8IHsgaWNvbjogJ+KEue+4jycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzRmYWNmZSwjMDBmMmZlKScsIGJ0bjogJ8SQw6MgaGnhu4N1JyB9OwogICAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIG92ZXJsYXkuaWQgPSAnX3RsX2Fubm91bmNlX292ZXJsYXknOwogICAgICBjb25zdCBjYXJkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGNhcmQuY2xhc3NOYW1lID0gJ3RsLWFubi1jYXJkJzsKICAgICAgY2FyZC5zdHlsZS5iYWNrZ3JvdW5kID0gbWV0YS5ncmFkOwogICAgICBjb25zdCB0YWcgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgdGFnLmNsYXNzTmFtZSA9ICd0bC1hbm4tdGFnJzsKICAgICAgdGFnLnRleHRDb250ZW50ID0gJ1NlcnZlciB0aMO0bmcgYsOhbyc7CiAgICAgIGNvbnN0IGljb24gPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgaWNvbi5jbGFzc05hbWUgPSAndGwtYW5uLWljb24nOwogICAgICBpY29uLnRleHRDb250ZW50ID0gbWV0YS5pY29uOwogICAgICBjb25zdCB0aXRsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICB0aXRsZS5jbGFzc05hbWUgPSAndGwtYW5uLXRpdGxlJzsKICAgICAgdGl0bGUudGV4dENvbnRlbnQgPSBtZXRhLnRpdGxlOwogICAgICBjb25zdCBtc2cgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgbXNnLmNsYXNzTmFtZSA9ICd0bC1hbm4tbXNnJzsKICAgICAgbXNnLnRleHRDb250ZW50ID0gU3RyaW5nKGFubi5tZXNzYWdlIHx8ICcnKTsKICAgICAgY2FyZC5hcHBlbmRDaGlsZCh0YWcpOyBjYXJkLmFwcGVuZENoaWxkKGljb24pOyBjYXJkLmFwcGVuZENoaWxkKHRpdGxlKTsgY2FyZC5hcHBlbmRDaGlsZChtc2cpOwogICAgICBpZiAobWV0YS5idG4pIHsKICAgICAgICBjb25zdCBmb290ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgZm9vdC5jbGFzc05hbWUgPSAndGwtYW5uLWZvb3QnOwogICAgICAgIGNvbnN0IGJ0biA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2J1dHRvbicpOwogICAgICAgIGJ0bi5jbGFzc05hbWUgPSAndGwtYW5uLWJ0bic7CiAgICAgICAgYnRuLnRleHRDb250ZW50ID0gbWV0YS5idG47CiAgICAgICAgYnRuLm9uY2xpY2sgPSBmdW5jdGlvbiAoKSB7IF9hbm5TZWVuVHMgPSBfYW5uVHMgfHwgRGF0ZS5ub3coKTsgb3ZlcmxheS5yZW1vdmUoKTsgfTsKICAgICAgICBmb290LmFwcGVuZENoaWxkKGJ0bik7CiAgICAgICAgY2FyZC5hcHBlbmRDaGlsZChmb290KTsKICAgICAgICBvdmVybGF5LmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgZnVuY3Rpb24gKGUpIHsgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSB7IF9hbm5TZWVuVHMgPSBfYW5uVHMgfHwgRGF0ZS5ub3coKTsgb3ZlcmxheS5yZW1vdmUoKTsgfSB9KTsKICAgICAgfQogICAgICBvdmVybGF5LmFwcGVuZENoaWxkKGNhcmQpOwogICAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3RlYXJkb3duTWFpblZpc3VhbEZvclRoZW1lKCkgewogICAgdHJ5IHsKICAgICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtYW5zLWJsb2NrJywgJ3RsLWNvbm4tZngtYmFyJywgJ3RsLWNvbm4tZngtcGV0YWxzJywgJ3RsLWNvbm4tZngtc2hpbmUnIF0uZm9yRWFjaChmdW5jdGlvbiAoaWQpIHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9KTsKICAgICAgY29uc3QgdWlTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC11aS1zdHlsZScpOwogICAgICBpZiAodWlTdHlsZSkgdWlTdHlsZS5yZW1vdmUoKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGFwcGx5VGhlbWVMaXZlKG5ld1RoZW1lLCBvcHRzKSB7CiAgICBpZiAoVUlfVEhFTUVfSURTLmluZGV4T2YobmV3VGhlbWUpIDwgMCkgcmV0dXJuOwogICAgaWYgKG5ld1RoZW1lID09PSBDVVJSRU5UX1RIRU1FICYmICEob3B0cyAmJiBvcHRzLmZvcmNlKSkgewogICAgICBfcmVmcmVzaFRoZW1lQ2FyZHMobmV3VGhlbWUpOwogICAgICByZXR1cm47CiAgICB9CiAgICBDVVJSRU5UX1RIRU1FID0gbmV3VGhlbWU7CiAgICBfdGxTZXRUaGVtZShuZXdUaGVtZSk7IC8vIFt2NzFdIGzGsHUgY2h1bmcga2V5IHbhu5tpIHNoZWxsIGxvY2sgc2NyZWVuIMSR4buDIHJlbG9hZCBraMO0bmcgbmjhuqN5IG3DoHUKICAgIGNvbnN0IGxvY2tTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2NrLXN0eWxlJyk7CiAgICBpZiAobG9ja1N0eWxlKSBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJyk7CiAgICBpZiAobXMpIG1zLnJlbW92ZSgpOwogICAgY29uc3QgbG9ja1BhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNvbm4tcGFuZWwnKTsKICAgIGlmIChsb2NrUGFuZWwpIHsKICAgICAgbG9ja1BhbmVsLnF1ZXJ5U2VsZWN0b3JBbGwoJyN0bC1jb25uLWZ4LWJhciwjdGwtY29ubi1meC1wZXRhbHMsI3RsLWNvbm4tZngtc2hpbmUsLnRsLXNwYXJrbGUnKS5mb3JFYWNoKGZ1bmN0aW9uIChuKSB7IG4ucmVtb3ZlKCk7IH0pOwogICAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKTsKICAgICAgaWYgKHRjLnBhbmVsRXh0cmEpIHsKICAgICAgICBjb25zdCB0bXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICB0bXAuaW5uZXJIVE1MID0gdGMucGFuZWxFeHRyYTsKICAgICAgICBpZiAodG1wLmZpcnN0RWxlbWVudENoaWxkKSBsb2NrUGFuZWwuaW5zZXJ0QmVmb3JlKHRtcC5maXJzdEVsZW1lbnRDaGlsZCwgbG9ja1BhbmVsLmZpcnN0Q2hpbGQpOwogICAgICB9CiAgICB9CiAgICBjb25zdCBoYWRNYWluID0gISEoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJykgfHwgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZsb2F0QnRuJykpOwogICAgX3RlYXJkb3duTWFpblZpc3VhbEZvclRoZW1lKCk7CiAgICBpZiAoaGFkTWFpbikgewogICAgICBjcmVhdGVVSShmYWxzZSk7CiAgICAgIHNob3dOb3RpZnlDYXJkKCdNZW51IE5ldyBTdWNjZXNzJywgWwogICAgICAgICfEkMOjIGNodXnhu4NuIGdpYW8gZGnhu4duOiAnICsgKGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKS50aGVtZUxhYmVsIHx8IG5ld1RoZW1lKQogICAgICBdKTsKICAgIH0KICAgIF9yZWZyZXNoVGhlbWVDYXJkcyhuZXdUaGVtZSk7CiAgICB0cnkgeyB3aW5kb3cuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ3RsOnRoZW1lJywgeyBkZXRhaWw6IHsgdGhlbWU6IG5ld1RoZW1lLCBzb3VyY2U6ICdtYWluJyB9IH0pKTsgfSBjYXRjaCAoXykge30KICB9CiAgY29uc3QgVUlfVEhFTUVfTElTVCA9IFVJX1RIRU1FX0lEUzsKICBmdW5jdGlvbiBfcG9zdFVpVGhlbWUodCkgewogICAgKGFzeW5jIGZ1bmN0aW9uICgpIHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBrID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKSB8fCAnJzsKICAgICAgICBpZiAoIWsgfHwgIXQpIHJldHVybjsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvdWktdGhlbWUnLCB7IGtleTogaywgaHdpZDogZ2V0SFdJRCgpLCB0aGVtZTogdCB9KTsKICAgICAgICBpZiAociAmJiByLnBheWxvYWQgJiYgX3NlY1Nlc3Npb24udG9rZW4pIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGRlYyA9IGF3YWl0IF9kZWNyeXB0QW5zd2VycyhyLnBheWxvYWQsIF9zZWNTZXNzaW9uLnRva2VuKTsKICAgICAgICAgICAgaWYgKGRlYyAmJiBkZWMuY29sb3JzKSB7IHdpbmRvdy5fX1RMX1RIRU1FX09WRVJSSURFID0gd2luZG93Ll9fVExfVEhFTUVfT1ZFUlJJREUgfHwge307IHdpbmRvdy5fX1RMX1RIRU1FX09WRVJSSURFW2RlYy50aGVtZV0gPSBkZWMuY29sb3JzOyB9CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0KICAgICAgfSBjYXRjaCAoXykge30KICAgIH0pKCk7CiAgfQogIGZ1bmN0aW9uIF9yZWZyZXNoVGhlbWVDYXJkcyh0KSB7CiAgICB0cnkgewogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtdGMnKS5mb3JFYWNoKGZ1bmN0aW9uIChjKSB7CiAgICAgICAgYy5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCBjLmRhdGFzZXQudCA9PT0gdCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2FwcGx5UmVtb3RlVGhlbWUodCkgewogICAgaWYgKCF0IHx8IFVJX1RIRU1FX0xJU1QuaW5kZXhPZih0KSA8IDApIHJldHVybjsKICAgIGlmICh0ID09PSBDVVJSRU5UX1RIRU1FKSB7IF9yZWZyZXNoVGhlbWVDYXJkcyh0KTsgcmV0dXJuOyB9CiAgICBfdGxTZXRUaGVtZSh0KTsKICAgIGFwcGx5VGhlbWVMaXZlKHQpOwogIH0KICB0cnkgewogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3RsOnRoZW1lJywgZnVuY3Rpb24gKGUpIHsKICAgICAgdHJ5IHsKICAgICAgICBpZiAoIWUgfHwgIWUuZGV0YWlsIHx8IGUuZGV0YWlsLnNvdXJjZSA9PT0gJ21haW4nKSByZXR1cm47CiAgICAgICAgaWYgKFVJX1RIRU1FX0lEUy5pbmRleE9mKGUuZGV0YWlsLnRoZW1lKSA+PSAwICYmIGUuZGV0YWlsLnRoZW1lICE9PSBDVVJSRU5UX1RIRU1FKSBhcHBseVRoZW1lTGl2ZShlLmRldGFpbC50aGVtZSk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9KTsKICB9IGNhdGNoIChfKSB7fQogIGxldCBfc2VjU2Vzc2lvbiA9IHsKICAgIHRva2VuOiBudWxsLAogICAgZXhwOiAwLAogICAgZnBIYXNoOiBudWxsLAogICAgc2VxOiAxCiAgfTsKICBsZXQgX2FwaVByZWZpeENhY2hlID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdEZhaWwgPSAwOwogIGNvbnN0IF9FTkNfUEZYID0gJ19FNV8nOwogIGZ1bmN0aW9uIF9sc1hvcih2YWx1ZSkgewogICAgaWYgKCF2YWx1ZSkgcmV0dXJuICcnOwogICAgdHJ5IHsKICAgICAgY29uc3QgayA9IGdldEhXSUQoKSArIEFQSV9TRUNSRVQuc2xpY2UoMCwgMTApOwogICAgICBsZXQgciA9ICcnOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHZhbHVlLmxlbmd0aDsgaSsrKSByICs9IFN0cmluZy5mcm9tQ2hhckNvZGUodmFsdWUuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIF9FTkNfUEZYICsgYnRvYSh1bmVzY2FwZShlbmNvZGVVUklDb21wb25lbnQocikpKTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIHZhbHVlOwogICAgfQogIH0KICBmdW5jdGlvbiBfbHNVbnhvcihlbmNvZGVkKSB7CiAgICBpZiAoIWVuY29kZWQpIHJldHVybiBudWxsOwogICAgaWYgKCFlbmNvZGVkLnN0YXJ0c1dpdGgoX0VOQ19QRlgpKSByZXR1cm4gZW5jb2RlZDsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHYgPSBkZWNvZGVVUklDb21wb25lbnQoZXNjYXBlKGF0b2IoZW5jb2RlZC5zbGljZShfRU5DX1BGWC5sZW5ndGgpKSkpOwogICAgICBjb25zdCBrID0gZ2V0SFdJRCgpICsgQVBJX1NFQ1JFVC5zbGljZSgwLCAxMCk7CiAgICAgIGxldCByID0gJyc7CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgdi5sZW5ndGg7IGkrKykgciArPSBTdHJpbmcuZnJvbUNoYXJDb2RlKHYuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIHI7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiBlbmNvZGVkOwogICAgfQogIH0KICBjb25zdCBfc0xTID0gewogICAgZ2V0OiBrZXkgPT4gewogICAgICB0cnkgewogICAgICAgIHJldHVybiBfbHNVbnhvcihsb2NhbFN0b3JhZ2UuZ2V0SXRlbShrZXkpKTsKICAgICAgfSBjYXRjaCAoXykgewogICAgICAgIHJldHVybiBudWxsOwogICAgICB9CiAgICB9LAogICAgc2V0OiAoa2V5LCB2KSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oa2V5LCB2ID8gX2xzWG9yKHYpIDogJycpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwKICAgIGRlbDoga2V5ID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShrZXkpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfQogIH07CiAgYXN5bmMgZnVuY3Rpb24gX2VuY3J5cHRQYXlsb2FkKGRhdGEsIGhpbnQpIHsKICAgIGNvbnN0IGVuYyA9IG5ldyBUZXh0RW5jb2RlciwgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGl2ID0gYy5nZXRSYW5kb21WYWx1ZXMobmV3IFVpbnQ4QXJyYXkoMTIpKTsKICAgIGNvbnN0IHRzID0gTWF0aC5mbG9vcihEYXRlLm5vdygpIC8gMWUzKTsKICAgIGNvbnN0IG5vbmNlID0gQXJyYXkuZnJvbShjLmdldFJhbmRvbVZhbHVlcyhuZXcgVWludDhBcnJheSg4KSksIGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkuam9pbignJyk7CiAgICBjb25zdCByYXdLZXkgPSBlbmMuZW5jb2RlKEFQSV9TRUNSRVQgKyAoaGludCB8fCAnJykgKyAodHMgPj4+IDcpLnRvU3RyaW5nKDE2KSk7CiAgICBjb25zdCBiYXNlS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCByYXdLZXksICdQQktERjInLCBmYWxzZSwgWyAnZGVyaXZlQml0cycgXSk7CiAgICBjb25zdCBiaXRzID0gYXdhaXQgYy5zdWJ0bGUuZGVyaXZlQml0cyh7CiAgICAgIG5hbWU6ICdQQktERjInLAogICAgICBzYWx0OiBlbmMuZW5jb2RlKCd0bDVyZXEnICsgbm9uY2UpLAogICAgICBpdGVyYXRpb25zOiAxMjAwLAogICAgICBoYXNoOiAnU0hBLTI1NicKICAgIH0sIGJhc2VLZXksIDI1Nik7CiAgICBjb25zdCBhZXNLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGJpdHMsIHsKICAgICAgbmFtZTogJ0FFUy1HQ00nCiAgICB9LCBmYWxzZSwgWyAnZW5jcnlwdCcgXSk7CiAgICBjb25zdCBjdCA9IG5ldyBVaW50OEFycmF5KGF3YWl0IGMuc3VidGxlLmVuY3J5cHQoewogICAgICBuYW1lOiAnQUVTLUdDTScsCiAgICAgIGl2OiBpdgogICAgfSwgYWVzS2V5LCBlbmMuZW5jb2RlKEpTT04uc3RyaW5naWZ5KGRhdGEpKSkpOwogICAgY29uc3QgYjY0ID0gYSA9PiBidG9hKFN0cmluZy5mcm9tQ2hhckNvZGUoLi4uYSkpOwogICAgcmV0dXJuIHsKICAgICAgX2U6IDUsCiAgICAgIGl2OiBiNjQoaXYpLAogICAgICBkOiBiNjQoY3Quc2xpY2UoMCwgLTE2KSksCiAgICAgIHQ6IGI2NChjdC5zbGljZSgtMTYpKSwKICAgICAgdHM6IHRzLAogICAgICBuOiBub25jZQogICAgfTsKICB9CiAgbGV0IF9ndWFyZEFjdGl2ZSA9IGZhbHNlOwogIGxldCBfZ3VhcmRUaW1lciA9IG51bGw7CiAgbGV0IF9ndWFyZEJDID0gbnVsbDsKICBsZXQgX3ByZVNjYW5Ib29rID0gbnVsbDsKICBsZXQgX2hvb2tTdHJpa2UgPSAwOwogIGNvbnN0IF9HVUFSRF9TVEFSVF9UUyA9IERhdGUubm93KCk7CiAgY29uc3QgX0dVQVJEX0xTID0gWyAnX3RsX2Nvbm5fa2V5JywgJ190bF9jb25uX3R5cGUnLCAnX3RsX2Nvbm5fZXhwJyBdOyAvLyBbbm8tY2FjaGVdIGNo4buJIGdp4buvIGtleSDEkcSDbmcgbmjhuq1wCiAgY29uc3QgX0dVQVJEX1VJID0gWyAndGwtY29ubi1vdmVybGF5JywgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLXVpLXN0eWxlJywgJ3RsLWxvY2stc3R5bGUnLCAndGllcC1tb2RhbC1zdHlsZScsICd0aWVwLW1vZGFsLW92ZXJsYXknIF07CiAgZnVuY3Rpb24gX3Nob3dHdWFyZFdhcm5pbmcocmVhc29uKSB7ICAgfQogIGZ1bmN0aW9uIF9zZWxmRGVzdHJ1Y3QocmVhc29uKSB7ICAgfQogIGxldCBfYmFuU3RhdGUgPSB7CiAgICBhY3RpdmU6IGZhbHNlLAogICAgdGltZXI6IG51bGwsCiAgICByZWFzb246ICcnCiAgfTsKICBmdW5jdGlvbiBfc2hvd0JhblNjcmVlbihyZWFzb24pIHsKICAgIGNvbnN0IHJlbmRlciA9ICgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBleCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYmFuX292ZXJsYXknKTsKICAgICAgICBpZiAoZXgpIGV4LnJlbW92ZSgpOwogICAgICAgIGNvbnN0IG8gPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICBvLmlkID0gJ190bF9iYW5fb3ZlcmxheSc7CiAgICAgICAgby5zdHlsZS5jc3NUZXh0ID0gJ3Bvc2l0aW9uOmZpeGVkIWltcG9ydGFudDt0b3A6MCFpbXBvcnRhbnQ7bGVmdDowIWltcG9ydGFudDt3aWR0aDoxMDB2dyFpbXBvcnRhbnQ7aGVpZ2h0OjEwMHZoIWltcG9ydGFudDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC45NikhaW1wb3J0YW50O3otaW5kZXg6MjE0NzQ4MzY0NyFpbXBvcnRhbnQ7ZGlzcGxheTpmbGV4IWltcG9ydGFudDthbGlnbi1pdGVtczpjZW50ZXIhaW1wb3J0YW50O2p1c3RpZnktY29udGVudDpjZW50ZXIhaW1wb3J0YW50O2ZvbnQtZmFtaWx5Om1vbm9zcGFjZSFpbXBvcnRhbnQ7JzsKICAgICAgICBvLmlubmVySFRNTCA9ICc8ZGl2IHN0eWxlPSJiYWNrZ3JvdW5kOiMwZDBkMGQ7Ym9yZGVyOjJweCBzb2xpZCAjZWYyMzNjO2JvcmRlci1yYWRpdXM6MTZweDtwYWRkaW5nOjM2cHggMzJweDttYXgtd2lkdGg6NDMwcHg7dGV4dC1hbGlnbjpjZW50ZXI7Ym94LXNoYWRvdzowIDAgODBweCByZ2JhKDIzOSwzNSw2MCwwLjYpLDAgMCAxNjBweCByZ2JhKDIzOSwzNSw2MCwwLjE1KTsiPicgKyAnPGRpdiBzdHlsZT0iZm9udC1zaXplOjUycHg7bWFyZ2luLWJvdHRvbToxNHB4OyI+8J+aqDwvZGl2PicgKyAnPHN0eWxlPkBrZXlmcmFtZXMgX3RsQmxpbmt7NTAle29wYWNpdHk6MH19I190bF9iYW5fb3ZlcmxheSAuZ2xpdGNoe2FuaW1hdGlvbjpfdGxCbGluayAwLjc1cyBzdGVwLWVuZCBpbmZpbml0ZTt9PC9zdHlsZT4nICsgJzxkaXYgY2xhc3M9ImdsaXRjaCIgc3R5bGU9ImZvbnQtZmFtaWx5OlwnQ291cmllciBOZXdcJyxtb25vc3BhY2U7Zm9udC1zaXplOjE2cHg7Zm9udC13ZWlnaHQ6OTAwO2NvbG9yOiNlZjIzM2M7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOjNweDttYXJnaW4tYm90dG9tOjE0cHg7Ij7imqAgVGhp4bq/dCBi4buLIC8gSVAgxJHDoyBi4buLIGtob8OhPC9kaXY+JyArICc8ZGl2IHN0eWxlPSJjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNzgpO2ZvbnQtc2l6ZToxMi41cHg7bGluZS1oZWlnaHQ6MS45O21hcmdpbi1ib3R0b206MTRweDsiPicgKyAocmVhc29uIHx8ICdQaMOhdCBoaeG7h24gbcO0aSB0csaw4budbmcga2jDtG5nIGjhu6NwIGzhu4cuJykgKyAnPGJyPkxpw6puIGjhu4cgYWRtaW4gxJHhu4MgxJHGsOG7o2MgbeG7nyBraG/DoS48L2Rpdj4nICsgJzxkaXYgaWQ9Il90bF9iYW5fc3RhdHVzIiBzdHlsZT0iY29sb3I6I2ZmYzEwNztmb250LXNpemU6MTEuNXB4O2xpbmUtaGVpZ2h0OjEuODsiPvCflIQgxJBhbmcga2nhu4NtIHRyYSBt4buXaSAxNSBnacOieS4uLjxicj5DaOG7iSBraGkgPGIgc3R5bGU9ImNvbG9yOiMwMGU2NzY7Ij5hZG1pbiBt4bufIGtob8OhIHRyb25nIHBhbmVsIHNlcnZlcjwvYj4gcuG7k2kgRjUgdHJhbmcgbeG7m2kgZMO5bmcgbOG6oWkgxJHGsOG7o2MuPC9kaXY+JyArICc8ZGl2IHN0eWxlPSJjb2xvcjpyZ2JhKDIzOSwzNSw2MCwwLjQ1KTtmb250LXNpemU6OXB4O2xldHRlci1zcGFjaW5nOjJweDtmb250LWZhbWlseTpcJ0NvdXJpZXIgTmV3XCcsbW9ub3NwYWNlO21hcmdpbi10b3A6MTZweDsiPlRIScOKTiBUQUkgVMOZIFThu5hJIC8vIEJBTiBMT0NLIHY3LjAgKENI4buIIEFETUlOIE3hu54pPC9kaXY+JyArICc8L2Rpdj4nOwogICAgICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQobyk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9OwogICAgaWYgKGRvY3VtZW50LmJvZHkpIHJlbmRlcigpOyBlbHNlIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ0RPTUNvbnRlbnRMb2FkZWQnLCByZW5kZXIpOwogIH0KICBmdW5jdGlvbiBfcHVyZ2VDbGllbnRTdGF0ZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGtpbGwgPSBbXTsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCBsb2NhbFN0b3JhZ2UubGVuZ3RoOyBpKyspIHsKICAgICAgICBjb25zdCBrID0gbG9jYWxTdG9yYWdlLmtleShpKTsKICAgICAgICBpZiAoayAmJiAoay5pbmRleE9mKCdfdGxfJykgPT09IDAgfHwgay5pbmRleE9mKCdfdGllcF8nKSA9PT0gMCkpIGtpbGwucHVzaChrKTsKICAgICAgfQogICAgICBraWxsLmZvckVhY2goayA9PiB7IHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKGspOyB9IGNhdGNoIChfKSB7fSB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBbICd0bC1wYW5lbCcsICd0bC1mbG9hdEJ0bicsICd0bC1jb25uLW92ZXJsYXknLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICdfdGxfYmFuX292ZXJsYXknLCAndGllcC1tb2RhbC1vdmVybGF5JywgJ3RpZXAtbW9kYWwtc3R5bGUnLCAndGwtYW5zLWJsb2NrJywgJ3RsLWNvbm4tZngtYmFyJywgJ3RsLWNvbm4tZngtcGV0YWxzJywgJ190bF9hbm5vdW5jZV9vdmVybGF5JywgJ190bC1hbm5vdW5jZS1zdHlsZScgXS5mb3JFYWNoKGlkID0+IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgIEtFWV9TVEFUVVMgPSB7IHZhbGlkOiBmYWxzZSwgdHlwZTogbnVsbCwgZXhwaXJlc19hdDogbnVsbCB9OwogICAgICBfc2VjU2Vzc2lvbiA9IHsgdG9rZW46IG51bGwsIGV4cDogMCwgZnBIYXNoOiBudWxsLCBzZXE6IDEgfTsKICAgICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9wdXJnZU1haW5VSSgpIHsKICAgIHRyeSB7CiAgICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWFucy1ibG9jaycsICd0bC1jb25uLWZ4LWJhcicsICd0bC1jb25uLWZ4LXBldGFscycsICd0bC11aS1zdHlsZScsICd0aWVwLW1vZGFsLW92ZXJsYXknLCAndGllcC1tb2RhbC1zdHlsZScgXS5mb3JFYWNoKGZ1bmN0aW9uIChpZCkgewogICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogICAgICAgIGlmIChlbCkgZWwucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0gfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmICh0eXBlb2YgU0VTU0lPTiAhPT0gJ3VuZGVmaW5lZCcpIHsKICAgICAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBbXTsKICAgICAgICBTRVNTSU9OLmJhbmtBbnN3ZXJzID0gW107CiAgICAgICAgU0VTU0lPTi5hbnNGaWxlQW5zd2VycyA9IFtdOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc2VsZlVuaW5zdGFsbFNjcmlwdCgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGtpbGwgPSBbXTsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCBsb2NhbFN0b3JhZ2UubGVuZ3RoOyBpKyspIHsKICAgICAgICBjb25zdCBrID0gbG9jYWxTdG9yYWdlLmtleShpKTsKICAgICAgICBpZiAoayAmJiAoay5pbmRleE9mKCdfdGxfJykgPT09IDAgfHwgay5pbmRleE9mKCdfdGllcF8nKSA9PT0gMCB8fCBrLmluZGV4T2YoJ19fdGxfJykgPT09IDApKSBraWxsLnB1c2goayk7CiAgICAgIH0KICAgICAga2lsbC5mb3JFYWNoKGsgPT4gewogICAgICAgIHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKGspOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHRyeSB7IGlmICh0eXBlb2YgR01fZGVsZXRlVmFsdWUgPT09ICdmdW5jdGlvbicpIEdNX2RlbGV0ZVZhbHVlKGspOyB9IGNhdGNoIChfKSB7fQogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBbICd0bC1wYW5lbCcsICd0bC1mbG9hdEJ0bicsICd0bC1jb25uLW92ZXJsYXknLCAndGwtY29ubi1wYW5lbCcsICd0bC11aS1zdHlsZScsICd0bC1sb2NrLXN0eWxlJywgJ190bF9iYW5fb3ZlcmxheScsICd0aWVwLW1vZGFsLW92ZXJsYXknLCAndGllcC1tb2RhbC1zdHlsZScsICd0bC1hbnMtYmxvY2snLCAndGwtY29ubi1meC1iYXInLCAndGwtY29ubi1meC1wZXRhbHMnLCAnX3RsX2Fubm91bmNlX292ZXJsYXknLCAnX3RsLWFubm91bmNlLXN0eWxlJywgJ19fdGxfcWJyaWRnZScsICdfdGxfZHRfc29mdF9sb2NrJywgJ3RsLW1haW4tc3VjY2Vzcy1jaGlwJyBdLmZvckVhY2goaWQgPT4gewogICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogICAgICAgIGlmIChlbCAmJiBlbC5yZW1vdmUpIGVsLnJlbW92ZSgpOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2hlYXJ0YmVhdFRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2hlYXJ0YmVhdFRpbWVyKTsgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsgfQogICAgICBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSB7IGNsZWFyVGltZW91dChfYmFua0ZhbGxiYWNrVGltZXIpOyBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOyB9CiAgICAgIGlmIChfYmFua05hdlRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7IF9iYW5rTmF2VGltZXIgPSBudWxsOyB9CiAgICAgIGlmIChfZ3VhcmRUaW1lcikgeyBjbGVhckludGVydmFsKF9ndWFyZFRpbWVyKTsgX2d1YXJkVGltZXIgPSBudWxsOyB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgICBLRVlfU1RBVFVTID0geyB2YWxpZDogZmFsc2UsIHR5cGU6IG51bGwsIGV4cGlyZXNfYXQ6IG51bGwgfTsKICAgICAgX2JhblN0YXRlLmFjdGl2ZSA9IGZhbHNlOwogICAgICBfc2VjU2Vzc2lvbiA9IHsgdG9rZW46IG51bGwsIGV4cDogMCwgZnBIYXNoOiBudWxsLCBzZXE6IDEgfTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCB1dyA9ICh0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJykgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgIGlmICh1dykgeyBkZWxldGUgdXcuX19rdl9xX2J1ZjsgZGVsZXRlIHV3Ll9fdGxfaG9va2VkOyB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfYmFuUG9sbE9uY2UoKSB7CiAgICAoYXN5bmMgKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9sb2NrLXN0YXR1cycsIHsgaHdpZDogZ2V0SFdJRCgpIH0pOwogICAgICAgIF9zaG93QW5ub3VuY2UociAmJiByLmFubm91bmNlKTsKICAgICAgICBpZiAociAmJiAoci5yZXZva2VkIHx8IHIuYmFubmVkKSkgewogICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fc3RhdHVzJyk7CiAgICAgICAgICBpZiAoZWwpIGVsLmlubmVySFRNTCA9ICfwn5SEIFRoaeG6v3QgYuG7iy9JUCDEkWFuZyBi4buLIGtob8OhIOKAlCA8Yj5jaOG7iSBhZG1pbiBt4bufIGtob8OhIHRyb25nIHBhbmVsIHNlcnZlcjwvYj4gbeG7m2kgZMO5bmcgbOG6oWkgxJHGsOG7o2MuJzsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKHIgJiYgci5sb2NrZWQgPT09IGZhbHNlICYmICFyLmJhbm5lZCAmJiAhci5yZXZva2VkKSB7CiAgICAgICAgICBfZXhpdEJhbk1vZGUoKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgY29uc3QgZWwyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fc3RhdHVzJyk7CiAgICAgICAgaWYgKGVsMikgZWwyLmlubmVySFRNTCA9ICfwn5SEIFbhuqtuIMSRYW5nIGNo4budIGFkbWluIG3hu58ga2hvw6EuLi4gKHThu7Ega2nhu4NtIHRyYSBs4bqhaSBzYXUgMTUgZ2nDonkpJzsKICAgICAgfSBjYXRjaCAoXykgewogICAgICB9CiAgICB9KSgpOwogIH0KICBmdW5jdGlvbiBfZW50ZXJCYW5Nb2RlKHJlYXNvbikgewogICAgaWYgKF9iYW5TdGF0ZS5hY3RpdmUpIHJldHVybjsKICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSB0cnVlOwogICAgX2JhblN0YXRlLnJlYXNvbiA9IHJlYXNvbiB8fCAnJzsKICAgIHRyeSB7IF9wdXJnZUNsaWVudFN0YXRlKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2hlYXJ0YmVhdFRpbWVyKSB7CiAgICAgICAgY2xlYXJJbnRlcnZhbChfaGVhcnRiZWF0VGltZXIpOwogICAgICAgIF9oZWFydGJlYXRUaW1lciA9IG51bGw7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2d1YXJkVGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9ndWFyZFRpbWVyKTsKICAgICAgICBfZ3VhcmRUaW1lciA9IG51bGw7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2d1YXJkQkMpIHsKICAgICAgICBfZ3VhcmRCQy5jbG9zZSgpOwogICAgICAgIF9ndWFyZEJDID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWNvbm4tb3ZlcmxheScsICd0aWVwLW1vZGFsLW92ZXJsYXknIF0uZm9yRWFjaChpZCA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgICAgICAgaWYgKGVsKSBlbC5yZW1vdmUoKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0pOwogICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgS0VZX1NUQVRVUyA9IHsKICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICB0eXBlOiBudWxsLAogICAgICBleHBpcmVzX2F0OiBudWxsCiAgICB9OwogICAgdHJ5IHsKICAgICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgICAgdG9rZW46IG51bGwsCiAgICAgICAgZXhwOiAwLAogICAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgICBzZXE6IDEKICAgICAgfTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBfc2hvd0JhblNjcmVlbihyZWFzb24pOwogICAgX2JhblN0YXRlLnRpbWVyID0gc2V0SW50ZXJ2YWwoX2JhblBvbGxPbmNlLCAxNWUzKTsKICAgIHNldFRpbWVvdXQoX2JhblBvbGxPbmNlLCA1ZTMpOwogIH0KICBmdW5jdGlvbiBfZXhpdEJhbk1vZGUoKSB7CiAgICBpZiAoIV9iYW5TdGF0ZS5hY3RpdmUpIHJldHVybjsKICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSBmYWxzZTsKICAgIHRyeSB7CiAgICAgIGlmIChfYmFuU3RhdGUudGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9iYW5TdGF0ZS50aW1lcik7CiAgICAgICAgX2JhblN0YXRlLnRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fb3ZlcmxheScpOwogICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgfSBjYXRjaCAoXykge30KICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICB0cnkgewogICAgICAgIHdpbmRvdy5sb2NhdGlvbi5yZWxvYWQoKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0sIDgwMCk7CiAgfQogIGxldCBfcmVtb3RlTG9ja1N0YXRlID0gewogICAgYWN0aXZlOiBmYWxzZSwKICAgIHRpbWVyOiBudWxsLAogICAgcmVhc29uOiAnJywKICAgIHJlcG9ydGVkOiBmYWxzZQogIH07CiAgZnVuY3Rpb24gX3JsU2VuZFJlcG9ydChyZWFzb24pIHsgICB9CiAgZnVuY3Rpb24gX3Nob3dSZW1vdGVMb2NrU2NyZWVuKHJlYXNvbikgeyAgIH0KICBmdW5jdGlvbiBfcmVtb3RlTG9ja1BvbGxPbmNlKCkgeyAgIH0KICBmdW5jdGlvbiBfZW50ZXJSZW1vdGVMb2NrKHJlYXNvbikgeyAgIH0KICBmdW5jdGlvbiBfZXhpdFJlbW90ZUxvY2soKSB7ICAgfQogIGZ1bmN0aW9uIF9pc093bkhvb2soZm4pIHsKICAgIHRyeSB7IHJldHVybiAhIShmbiAmJiAoZm4uX19rdk93biB8fCBmbi5fX3RsT3duSG9vaykpOyB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBmdW5jdGlvbiBfZGV0ZWN0SG9va05vdygpIHsKICAgIHRyeSB7CiAgICAgIHZhciB1dyA9ICh0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJykgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgIGZ1bmN0aW9uIG5hdE9mKGZuKSB7IHRyeSB7IHJldHVybiBGdW5jdGlvbi5wcm90b3R5cGUudG9TdHJpbmcuY2FsbChmbikgfHwgJyc7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuICcnOyB9IH0KICAgICAgaWYgKG5hdmlnYXRvci53ZWJkcml2ZXIpIHJldHVybiAnd2ViZHJpdmVyJzsKICAgICAgdHJ5IHsKICAgICAgICBpZiAodXcuZmV0Y2ggJiYgIV9pc093bkhvb2sodXcuZmV0Y2gpICYmIG5hdE9mKHV3LmZldGNoKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPCAwKSByZXR1cm4gJ2ZldGNoX2hvb2tlZCc7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIHRyeSB7CiAgICAgICAgdmFyIG9wZW5GbiA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuOwogICAgICAgIGlmIChvcGVuRm4gJiYgIV9pc093bkhvb2sob3BlbkZuKSAmJiBuYXRPZihvcGVuRm4pLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA8IDApIHJldHVybiAneGhyX29wZW5faG9va2VkJzsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gbnVsbDsKICB9CiAgZnVuY3Rpb24gX2RldnRvb2xzT3BlbigpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiB3aW5kb3cub3V0ZXJXaWR0aCAtIHdpbmRvdy5pbm5lcldpZHRoID4gMTYwIHx8IHdpbmRvdy5vdXRlckhlaWdodCAtIHdpbmRvdy5pbm5lckhlaWdodCA+IDIwMDsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIGZhbHNlOwogICAgfQogIH0KICBfcHJlU2Nhbkhvb2sgPSBudWxsOwogIGZ1bmN0aW9uIF9pbml0R3VhcmRCQygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNoTmFtZSA9ICdfdGx0Z18nICsgQVBJX1NFQ1JFVC5zbGljZSgwLCA4KTsKICAgICAgX2d1YXJkQkMgPSBuZXcgQnJvYWRjYXN0Q2hhbm5lbChjaE5hbWUpOwogICAgICBfZ3VhcmRCQy5vbm1lc3NhZ2UgPSBldnQgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoZXZ0ICYmIGV2dC5kYXRhICYmIGV2dC5kYXRhLnQgPT09ICdUTF9IQicpIHt9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfTsKICAgICAgc2V0VGltZW91dCgoKSA9PiB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGlmIChfZ3VhcmRCQykgX2d1YXJkQkMucG9zdE1lc3NhZ2UoewogICAgICAgICAgICB0OiAnVExfSEInLAogICAgICAgICAgICB0czogRGF0ZS5ub3coKQogICAgICAgICAgfSk7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfSwgNzAwKTsKICAgICAgc2V0SW50ZXJ2YWwoKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoX2d1YXJkQkMpIF9ndWFyZEJDLnBvc3RNZXNzYWdlKHsKICAgICAgICAgICAgdDogJ1RMX0hCJywKICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgIH0pOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0sIDE1ZTMpOwogICAgfSBjYXRjaCAoXykgewogICAgICBfaW5pdEd1YXJkTFMoKTsKICAgIH0KICB9CiAgbGV0IF9ndWFyZFRzTWVtbyA9IDA7IC8vIFtuby1jYWNoZV0gZOG6pXUgdGjhu51pIGdpYW4gZ3VhcmQgY2jhu4kgdHJvbmcgUkFNIHBoacOqbiBsw6BtIHZp4buHYwogIGZ1bmN0aW9uIF9pbml0R3VhcmRMUygpIHsKICAgIF9ndWFyZFRzTWVtbyA9IERhdGUubm93KCk7CiAgICBzZXRJbnRlcnZhbCgoKSA9PiB7IHRyeSB7IF9ndWFyZFRzTWVtbyA9IERhdGUubm93KCk7IH0gY2F0Y2ggKF8pIHt9IH0sIDI1MDApOwogIH0KICBsZXQgX3NjYW5TdHJpa2VzID0gMDsKICBsZXQgX2R0TG9ja2VkID0gZmFsc2U7CiAgbGV0IF9kdFNvZnRFbCA9IG51bGw7CiAgZnVuY3Rpb24gX3NvZnREZXZMb2NrKG9uKSB7CiAgICB0cnkgewogICAgICBpZiAob24gJiYgIV9kdFNvZnRFbCkgewogICAgICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICBkLmlkID0gJ190bF9kdF9zb2Z0X2xvY2snOwogICAgICAgIGQuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDtpbnNldDowO3otaW5kZXg6MjE0NzQ4MzY0NjtiYWNrZ3JvdW5kOnJnYmEoMjAsNiwxMiwuOTIpO2NvbG9yOiNmYmNmZTg7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3BhZGRpbmc6MjRweDtmb250OjE0cHgvMS42IHN5c3RlbS11aSxzYW5zLXNlcmlmOyc7CiAgICAgICAgZC5pbm5lckhUTUwgPSAnPGRpdiBzdHlsZT0ibWF4LXdpZHRoOjQwMHB4O3RleHQtYWxpZ246Y2VudGVyO2JhY2tncm91bmQ6IzNiMGEyNDtib3JkZXI6MXB4IHNvbGlkICNmNDcyYjY7Ym9yZGVyLXJhZGl1czoxNHB4O3BhZGRpbmc6MjZweCI+PGRpdiBzdHlsZT0iZm9udC1zaXplOjM0cHg7bWFyZ2luLWJvdHRvbTo4cHgiPvCfm6DvuI88L2Rpdj48ZGl2IHN0eWxlPSJmb250LXdlaWdodDo4MDA7bWFyZ2luLWJvdHRvbTo4cHgiPsSQYW5nIHBow6F0IGhp4buHbiBjw7RuZyBj4bulIG5ow6AgcGjDoXQgdHJp4buDbjwvZGl2PjxkaXYgc3R5bGU9ImZvbnQtc2l6ZToxM3B4O29wYWNpdHk6Ljg1Ij5WdWkgbMOybmcgxJHDs25nIERldlRvb2xzL2Phu61hIHPhu5Uga2nhu4NtIHRyYSDigJQgc2NyaXB0IHPhur0gdOG7sSBob+G6oXQgxJHhu5luZyBs4bqhaSBuZ2F5LjwvZGl2PjwvZGl2Pic7CiAgICAgICAgKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50KS5hcHBlbmRDaGlsZChkKTsKICAgICAgICBfZHRTb2Z0RWwgPSBkOwogICAgICB9IGVsc2UgaWYgKCFvbiAmJiBfZHRTb2Z0RWwpIHsgdHJ5IHsgX2R0U29mdEVsLnJlbW92ZSgpOyB9IGNhdGNoIChfKSB7fSBfZHRTb2Z0RWwgPSBudWxsOyB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc3RhcnRQZXJpb2RpY1NjYW4oKSB7CiAgICBzZXRJbnRlcnZhbChmdW5jdGlvbiAoKSB7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKENVUlJFTlRfS0VZKSB7CiAgICAgICAgICBjb25zdCBob29rUmVhc29uID0gX2RldGVjdEhvb2tOb3coKTsKICAgICAgICAgIGlmIChob29rUmVhc29uKSB7CiAgICAgICAgICAgIF9zY2FuU3RyaWtlcysrOwogICAgICAgICAgICBnbVBvc3QoJy9sb2NrLXJlcG9ydCcsIHsgaHdpZDogZ2V0SFdJRCgpLCByZWFzb246ICdob29rOicgKyBob29rUmVhc29uIH0pLmNhdGNoKGZ1bmN0aW9uICgpIHt9KTsKICAgICAgICAgICAgaWYgKF9zY2FuU3RyaWtlcyA+PSAyICYmICFfYmFuU3RhdGUuYWN0aXZlKSB7CiAgICAgICAgICAgICAgdHJ5IHsgX3B1cmdlQ2xpZW50U3RhdGUoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICBfZW50ZXJCYW5Nb2RlKCdQaMOhdCBoaeG7h24gaG9vay9kdW1wIG3DtGkgdHLGsOG7nW5nICgnICsgaG9va1JlYXNvbiArICcpIOKAlCB04bqhbSBraG/DoSDEkeG6v24ga2hpIMSRw7NuZyBjw7RuZyBj4bulLicpOwogICAgICAgICAgICB9CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBfc2NhblN0cmlrZXMgPSBNYXRoLm1heCgwLCBfc2NhblN0cmlrZXMgLSAxKTsKICAgICAgICAgIH0KICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3Qgb3BlbiA9IF9kZXZ0b29sc09wZW4oKTsKICAgICAgICBnbVBvc3QoJy9kZXZ0b29scy1yZXBvcnQnLCB7IGh3aWQ6IGdldEhXSUQoKSwgb3Blbjogb3BlbiA/IDEgOiAwIH0pLnRoZW4oZnVuY3Rpb24gKHIpIHsKICAgICAgICAgIGlmIChyICYmIHIubG9ja2VkICYmICFfZHRMb2NrZWQpIHsKICAgICAgICAgICAgX2R0TG9ja2VkID0gdHJ1ZTsKICAgICAgICAgICAgX3NvZnREZXZMb2NrKHRydWUpOwogICAgICAgICAgfSBlbHNlIGlmICgoIXIgfHwgIXIubG9ja2VkKSAmJiBfZHRMb2NrZWQpIHsKICAgICAgICAgICAgX2R0TG9ja2VkID0gZmFsc2U7CiAgICAgICAgICAgIF9zb2Z0RGV2TG9jayhmYWxzZSk7CiAgICAgICAgICB9CiAgICAgICAgfSkuY2F0Y2goZnVuY3Rpb24gKCkge30pOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwgNjAwMCk7CiAgfQogIGZ1bmN0aW9uIF9pbml0R3VhcmQoKSB7CiAgICB0cnkgeyBfaW5pdEd1YXJkQkMoKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IF9pbml0R3VhcmRMUygpOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgX3N0YXJ0UGVyaW9kaWNTY2FuKCk7IH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9jcnlwdG9PYmooKSB7CiAgICByZXR1cm4gdHlwZW9mIGNyeXB0byAhPT0gJ3VuZGVmaW5lZCcgPyBjcnlwdG8gOiB3aW5kb3cuY3J5cHRvOwogIH0KICBmdW5jdGlvbiBfanNTaGEyNTZCeXRlcyhtc2cpIHsKICAgIGZ1bmN0aW9uIHJvdHIobiwgeCkgeyByZXR1cm4gKHggPj4+IG4pIHwgKHggPDwgKDMyIC0gbikpOyB9CiAgICB2YXIgSyA9IFsweDQyOGEyZjk4LDB4NzEzNzQ0OTEsMHhiNWMwZmJjZiwweGU5YjVkYmE1LDB4Mzk1NmMyNWIsMHg1OWYxMTFmMSwweDkyM2Y4MmE0LDB4YWIxYzVlZDUsMHhkODA3YWE5OCwweDEyODM1YjAxLDB4MjQzMTg1YmUsMHg1NTBjN2RjMywweDcyYmU1ZDc0LDB4ODBkZWIxZmUsMHg5YmRjMDZhNywweGMxOWJmMTc0LDB4ZTQ5YjY5YzEsMHhlZmJlNDc4NiwweDBmYzE5ZGM2LDB4MjQwY2ExY2MsMHgyZGU5MmM2ZiwweDRhNzQ4NGFhLDB4NWNiMGE5ZGMsMHg3NmY5ODhkYSwweDk4M2U1MTUyLDB4YTgzMWM2NmQsMHhiMDAzMjdjOCwweGJmNTk3ZmM3LDB4YzZlMDBiZjMsMHhkNWE3OTE0NywweDA2Y2E2MzUxLDB4MTQyOTI5NjcsMHgyN2I3MGE4NSwweDJlMWIyMTM4LDB4NGQyYzZkZmMsMHg1MzM4MGQxMywweDY1MGE3MzU0LDB4NzY2YTBhYmIsMHg4MWMyYzkyZSwweDkyNzIyYzg1LDB4YTJiZmU4YTEsMHhhODFhNjY0YiwweGMyNGI4YjcwLDB4Yzc2YzUxYTMsMHhkMTkyZTgxOSwweGQ2OTkwNjI0LDB4ZjQwZTM1ODUsMHgxMDZhYTA3MCwweDE5YTRjMTE2LDB4MWUzNzZjMDgsMHgyNzQ4Nzc0YywweDM0YjBiY2I1LDB4MzkxYzBjYjMsMHg0ZWQ4YWE0YSwweDViOWNjYTRmLDB4NjgyZTZmZjMsMHg3NDhmODJlZSwweDc4YTU2MzZmLDB4ODRjODc4MTQsMHg4Y2M3MDIwOCwweDkwYmVmZmZhLDB4YTQ1MDZjZWIsMHhiZWY5YTNmNywweGM2NzE3OGYyXTsKICAgIHZhciBieXRlcyA9IEFycmF5LmZyb20odHlwZW9mIG1zZyA9PT0gJ3N0cmluZycgPyBuZXcgVGV4dEVuY29kZXIoKS5lbmNvZGUobXNnKSA6IChBcnJheS5pc0FycmF5KG1zZykgPyBtc2cgOiBbXSkpOwogICAgdmFyIGJpdExlbiA9IGJ5dGVzLmxlbmd0aCAqIDg7CiAgICBieXRlcyA9IGJ5dGVzLnNsaWNlKCk7CiAgICBieXRlcy5wdXNoKDB4ODApOwogICAgd2hpbGUgKGJ5dGVzLmxlbmd0aCAlIDY0ICE9PSA1NikgYnl0ZXMucHVzaCgwKTsKICAgIGZvciAodmFyIGkgPSA3OyBpID49IDA7IGktLSkgYnl0ZXMucHVzaCgoYml0TGVuID4+PiAoaSAqIDgpKSAmIDB4ZmYpOwogICAgdmFyIEggPSBbMHg2YTA5ZTY2NywweGJiNjdhZTg1LDB4M2M2ZWYzNzIsMHhhNTRmZjUzYSwweDUxMGU1MjdmLDB4OWIwNTY4OGMsMHgxZjgzZDlhYiwweDViZTBjZDE5XTsKICAgIGZvciAodmFyIGJsb2NrID0gMDsgYmxvY2sgPCBieXRlcy5sZW5ndGg7IGJsb2NrICs9IDY0KSB7CiAgICAgIHZhciBXID0gW107CiAgICAgIGZvciAodmFyIHQgPSAwOyB0IDwgMTY7IHQrKykgV1t0XSA9ICgoYnl0ZXNbYmxvY2sgKyB0ICogNF0gPDwgMjQpIHwgKGJ5dGVzW2Jsb2NrICsgdCAqIDQgKyAxXSA8PCAxNikgfCAoYnl0ZXNbYmxvY2sgKyB0ICogNCArIDJdIDw8IDgpIHwgYnl0ZXNbYmxvY2sgKyB0ICogNCArIDNdKSA+Pj4gMDsKICAgICAgZm9yICh0ID0gMTY7IHQgPCA2NDsgdCsrKSB7CiAgICAgICAgdmFyIHMwID0gcm90cig3LCBXW3QgLSAxNV0pIF4gcm90cigxOCwgV1t0IC0gMTVdKSBeIChXW3QgLSAxNV0gPj4+IDMpOwogICAgICAgIHZhciBzMSA9IHJvdHIoMTcsIFdbdCAtIDJdKSBeIHJvdHIoMTksIFdbdCAtIDJdKSBeIChXW3QgLSAyXSA+Pj4gMTApOwogICAgICAgIFdbdF0gPSAoV1t0IC0gMTZdICsgczAgKyBXW3QgLSA3XSArIHMxKSB8IDA7CiAgICAgIH0KICAgICAgdmFyIGEgPSBIWzBdLCBiID0gSFsxXSwgYyA9IEhbMl0sIGQgPSBIWzNdLCBlID0gSFs0XSwgZiA9IEhbNV0sIGcgPSBIWzZdLCBoID0gSFs3XTsKICAgICAgZm9yICh0ID0gMDsgdCA8IDY0OyB0KyspIHsKICAgICAgICB2YXIgUzEgPSByb3RyKDYsIGUpIF4gcm90cigxMSwgZSkgXiByb3RyKDI1LCBlKTsKICAgICAgICB2YXIgY2ggPSAoZSAmIGYpIF4gKCh+ZSkgJiBnKTsKICAgICAgICB2YXIgdDEgPSAoaCArIFMxICsgY2ggKyBLW3RdICsgV1t0XSkgfCAwOwogICAgICAgIHZhciBTMCA9IHJvdHIoMiwgYSkgXiByb3RyKDEzLCBhKSBeIHJvdHIoMjIsIGEpOwogICAgICAgIHZhciBtYWogPSAoYSAmIGIpIF4gKGEgJiBjKSBeIChiICYgYyk7CiAgICAgICAgdmFyIHQyID0gKFMwICsgbWFqKSB8IDA7CiAgICAgICAgaCA9IGc7IGcgPSBmOyBmID0gZTsgZSA9IChkICsgdDEpIHwgMDsgZCA9IGM7IGMgPSBiOyBiID0gYTsgYSA9ICh0MSArIHQyKSB8IDA7CiAgICAgIH0KICAgICAgSFswXSA9IChIWzBdICsgYSkgfCAwOyBIWzFdID0gKEhbMV0gKyBiKSB8IDA7IEhbMl0gPSAoSFsyXSArIGMpIHwgMDsgSFszXSA9IChIWzNdICsgZCkgfCAwOwogICAgICBIWzRdID0gKEhbNF0gKyBlKSB8IDA7IEhbNV0gPSAoSFs1XSArIGYpIHwgMDsgSFs2XSA9IChIWzZdICsgZykgfCAwOyBIWzddID0gKEhbN10gKyBoKSB8IDA7CiAgICB9CiAgICByZXR1cm4gSC5tYXAoZnVuY3Rpb24oeCkgewogICAgICB2YXIgcyA9ICcnOwogICAgICBmb3IgKHZhciBiYiA9IDA7IGJiIDwgNDsgYmIrKykgcyArPSAoKHggPj4+ICgyNCAtIGJiICogOCkpICYgMHhmZikudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJyk7CiAgICAgIHJldHVybiBzOwogICAgfSkuam9pbignJyk7CiAgfQogIGZ1bmN0aW9uIF9qc0htYWNIZXgoa2V5U3RyLCBtc2dTdHIpIHsKICAgIHZhciBlbmMgPSBuZXcgVGV4dEVuY29kZXIoKTsKICAgIHZhciBrZXkgPSBBcnJheS5mcm9tKGVuYy5lbmNvZGUoU3RyaW5nKGtleVN0ciB8fCAnJykpKTsKICAgIGlmIChrZXkubGVuZ3RoID4gNjQpIHsKICAgICAgdmFyIGggPSBfanNTaGEyNTZCeXRlcyhrZXkpOwogICAgICBrZXkgPSBbXTsKICAgICAgZm9yICh2YXIgaSA9IDA7IGkgPCAzMjsgaSsrKSBrZXkucHVzaChwYXJzZUludChoLnN1YnN0cihpICogMiwgMiksIDE2KSk7CiAgICB9CiAgICB3aGlsZSAoa2V5Lmxlbmd0aCA8IDY0KSBrZXkucHVzaCgwKTsKICAgIHZhciBpcGFkID0ga2V5Lm1hcChmdW5jdGlvbihiKSB7IHJldHVybiBiIF4gMHgzNjsgfSk7CiAgICB2YXIgb3BhZCA9IGtleS5tYXAoZnVuY3Rpb24oYikgeyByZXR1cm4gYiBeIDB4NWM7IH0pOwogICAgdmFyIGlubmVySGV4ID0gX2pzU2hhMjU2Qnl0ZXMoaXBhZC5jb25jYXQoQXJyYXkuZnJvbShlbmMuZW5jb2RlKFN0cmluZyhtc2dTdHIgfHwgJycpKSkpKTsKICAgIHZhciBpbm5lckJ5dGVzID0gW107CiAgICBmb3IgKHZhciBqID0gMDsgaiA8IDMyOyBqKyspIGlubmVyQnl0ZXMucHVzaChwYXJzZUludChpbm5lckhleC5zdWJzdHIoaiAqIDIsIDIpLCAxNikpOwogICAgcmV0dXJuIF9qc1NoYTI1NkJ5dGVzKG9wYWQuY29uY2F0KGlubmVyQnl0ZXMpKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2htYWNIZXgoc2VjcmV0LCBzdHIpIHsKICAgIGNvbnN0IGVuYyA9IG5ldyBUZXh0RW5jb2RlciwgYyA9IF9jcnlwdG9PYmooKTsKICAgIHRyeSB7CiAgICAgIGlmIChjICYmIGMuc3VidGxlKSB7CiAgICAgICAgY29uc3Qga2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBlbmMuZW5jb2RlKHNlY3JldCksIHsgbmFtZTogJ0hNQUMnLCBoYXNoOiAnU0hBLTI1NicgfSwgZmFsc2UsIFsgJ3NpZ24nIF0pOwogICAgICAgIGNvbnN0IHNpZyA9IGF3YWl0IGMuc3VidGxlLnNpZ24oJ0hNQUMnLCBrZXksIGVuYy5lbmNvZGUoc3RyKSk7CiAgICAgICAgcmV0dXJuIEFycmF5LmZyb20obmV3IFVpbnQ4QXJyYXkoc2lnKSkubWFwKGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkuam9pbignJyk7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gX2pzSG1hY0hleChzZWNyZXQsIHN0cik7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9hcGlQcmVmaXgoKSB7CiAgICBpZiAoIV9hcGlQcmVmaXhDYWNoZSkgX2FwaVByZWZpeENhY2hlID0gJy8nICsgKGF3YWl0IF9obWFjSGV4KEFQSV9TRUNSRVQsICdnb2Rtb2RlOmFwaTpwcmVmaXg6djQnKSkuc2xpY2UoMCwgMTIpOwogICAgcmV0dXJuIF9hcGlQcmVmaXhDYWNoZTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX3NpZ25SZXEoYm9keVN0ciwgc2Vzc2lvblRvaykgewogICAgY29uc3QgYyA9IF9jcnlwdG9PYmooKSwgZW5jID0gbmV3IFRleHRFbmNvZGVyOwogICAgY29uc3QgdHMgPSBNYXRoLmZsb29yKERhdGUubm93KCkgLyAxZTMpLnRvU3RyaW5nKCk7CiAgICBsZXQgbm9uY2UgPSAnJzsKICAgIHRyeSB7IG5vbmNlID0gQXJyYXkuZnJvbShjLmdldFJhbmRvbVZhbHVlcyhuZXcgVWludDhBcnJheSg4KSksIGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkuam9pbignJyk7IH0gY2F0Y2ggKF8pIHsKICAgICAgbm9uY2UgPSBBcnJheS5mcm9tKG5ldyBVaW50OEFycmF5KDgpLCBmdW5jdGlvbigpIHsgcmV0dXJuIE1hdGguZmxvb3IoTWF0aC5yYW5kb20oKSAqIDI1NikudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJyk7IH0pLmpvaW4oJycpOwogICAgfQogICAgbGV0IGJvZHlIYXNoID0gJycsIHNpZ24gPSAnJywgc3VidGxlT2sgPSBmYWxzZTsKICAgIHRyeSB7CiAgICAgIGlmIChjICYmIGMuc3VidGxlKSB7CiAgICAgICAgY29uc3QgYm9keUhhc2hCdWYgPSBhd2FpdCBjLnN1YnRsZS5kaWdlc3QoJ1NIQS0yNTYnLCBlbmMuZW5jb2RlKGJvZHlTdHIgfHwgJycpKTsKICAgICAgICBib2R5SGFzaCA9IEFycmF5LmZyb20obmV3IFVpbnQ4QXJyYXkoYm9keUhhc2hCdWYpKS5tYXAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgICAgICBjb25zdCBobWFjS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBlbmMuZW5jb2RlKEFQSV9TRUNSRVQpLCB7IG5hbWU6ICdITUFDJywgaGFzaDogJ1NIQS0yNTYnIH0sIGZhbHNlLCBbICdzaWduJyBdKTsKICAgICAgICBjb25zdCBzaWdCdWYgPSBhd2FpdCBjLnN1YnRsZS5zaWduKCdITUFDJywgaG1hY0tleSwgZW5jLmVuY29kZSh0cyArICd8JyArIG5vbmNlICsgJ3wnICsgYm9keUhhc2ggKyAnfCcgKyAoc2Vzc2lvblRvayB8fCAnJykpKTsKICAgICAgICBzaWduID0gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShzaWdCdWYpKS5tYXAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgICAgICBzdWJ0bGVPayA9IHRydWU7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBpZiAoIXN1YnRsZU9rKSB7CiAgICAgIGJvZHlIYXNoID0gX2pzU2hhMjU2Qnl0ZXMoYm9keVN0ciB8fCAnJyk7CiAgICAgIHNpZ24gPSBfanNIbWFjSGV4KEFQSV9TRUNSRVQsIHRzICsgJ3wnICsgbm9uY2UgKyAnfCcgKyBib2R5SGFzaCArICd8JyArIChzZXNzaW9uVG9rIHx8ICcnKSk7CiAgICB9CiAgICByZXR1cm4geyAnWC1Ucyc6IHRzLCAnWC1Ob25jZSc6IG5vbmNlLCAnWC1TaWduJzogc2lnbiB9OwogIH0KICBmdW5jdGlvbiBfY29sbGVjdERldmljZSgpIHsKICAgIGNvbnN0IHVhID0gbmF2aWdhdG9yLnVzZXJBZ2VudCB8fCAnJzsKICAgIGNvbnN0IGlzQW5kcm9pZCA9IC9hbmRyb2lkL2kudGVzdCh1YSk7CiAgICBjb25zdCBpc0lPUyA9IC9pcGhvbmV8aXBhZHxpcG9kL2kudGVzdCh1YSk7CiAgICBsZXQgbW9kZWwgPSAnJzsKICAgIGlmIChpc0FuZHJvaWQpIHsKICAgICAgY29uc3QgbSA9IHVhLm1hdGNoKC87XHMqKFteOyldKz8pXHMrQnVpbGRcLy9pKSB8fCB1YS5tYXRjaCgvYW5kcm9pZFxzK1teOyldKztccyooW147KV0rKS9pKTsKICAgICAgbW9kZWwgPSBtID8gbVsxXS50cmltKCkgOiAnJzsKICAgIH0gZWxzZSBpZiAoaXNJT1MpIHsKICAgICAgbW9kZWwgPSAvaXBhZC9pLnRlc3QodWEpID8gJ2lQYWQnIDogL2lwb2QvaS50ZXN0KHVhKSA/ICdpUG9kJyA6ICdpUGhvbmUnOwogICAgICBpZiAoL2ZvY3VzL2kudGVzdCh1YSkpIG1vZGVsICs9ICcgKEZvY3VzKSc7CiAgICB9CiAgICBjb25zdCBjb25uID0gbmF2aWdhdG9yLmNvbm5lY3Rpb24gfHwgbmF2aWdhdG9yLm1vekNvbm5lY3Rpb24gfHwgbmF2aWdhdG9yLndlYmtpdENvbm5lY3Rpb247CiAgICByZXR1cm4gewogICAgICBvczogaXNBbmRyb2lkID8gJ0FuZHJvaWQnIDogaXNJT1MgPyAnaU9TJyA6IG5hdmlnYXRvci5wbGF0Zm9ybSB8fCAnVW5rbm93bicsCiAgICAgIG1vZGVsOiBtb2RlbCB8fCAnJywKICAgICAgYnJhbmQ6ICcnLAogICAgICBpc01vYmlsZTogaXNBbmRyb2lkIHx8IGlzSU9TLAogICAgICB0b3VjaFBvaW50czogbmF2aWdhdG9yLm1heFRvdWNoUG9pbnRzIHx8IDAsCiAgICAgIGNvcmVzOiBuYXZpZ2F0b3IuaGFyZHdhcmVDb25jdXJyZW5jeSB8fCAwLAogICAgICBtZW1vcnk6IG5hdmlnYXRvci5kZXZpY2VNZW1vcnkgfHwgMCwKICAgICAgc2NyZWVuOiBgJHtzY3JlZW4ud2lkdGh9eCR7c2NyZWVuLmhlaWdodH1gLAogICAgICBwaXhlbFJhdGlvOiB3aW5kb3cuZGV2aWNlUGl4ZWxSYXRpbyB8fCAxLAogICAgICBjb25uZWN0aW9uOiBjb25uID8gY29ubi5lZmZlY3RpdmVUeXBlIHx8ICcnIDogJycsCiAgICAgIHZlbmRvcjogbmF2aWdhdG9yLnZlbmRvciB8fCAnJywKICAgICAgbGFuZ3VhZ2U6IG5hdmlnYXRvci5sYW5ndWFnZSB8fCAnJywKICAgICAgdGltZXpvbmU6IEludGwuRGF0ZVRpbWVGb3JtYXQoKS5yZXNvbHZlZE9wdGlvbnMoKS50aW1lWm9uZSB8fCAnJywKICAgICAgd2ViZHJpdmVyOiAhIW5hdmlnYXRvci53ZWJkcml2ZXIKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RlAoKSB7CiAgICByZXR1cm4gewogICAgICB1YTogbmF2aWdhdG9yLnVzZXJBZ2VudCwKICAgICAgcGxhdGZvcm06IG5hdmlnYXRvci5wbGF0Zm9ybSB8fCAnJywKICAgICAgbGFuZ3VhZ2U6IG5hdmlnYXRvci5sYW5ndWFnZSB8fCAnJywKICAgICAgdGltZXpvbmU6IEludGwuRGF0ZVRpbWVGb3JtYXQoKS5yZXNvbHZlZE9wdGlvbnMoKS50aW1lWm9uZSB8fCAnJywKICAgICAgd2ViZHJpdmVyOiAhIW5hdmlnYXRvci53ZWJkcml2ZXIsCiAgICAgIGhhcmR3YXJlQ29uY3VycmVuY3k6IG5hdmlnYXRvci5oYXJkd2FyZUNvbmN1cnJlbmN5IHx8IDAsCiAgICAgIGRldmljZU1lbW9yeTogbmF2aWdhdG9yLmRldmljZU1lbW9yeSB8fCAwLAogICAgICBtYXhUb3VjaFBvaW50czogbmF2aWdhdG9yLm1heFRvdWNoUG9pbnRzIHx8IDAsCiAgICAgIHNjcmVlbjogYCR7c2NyZWVuLndpZHRofXgke3NjcmVlbi5oZWlnaHR9YCwKICAgICAgY29sb3JEZXB0aDogc2NyZWVuLmNvbG9yRGVwdGgsCiAgICAgIHBpeGVsUmF0aW86IHdpbmRvdy5kZXZpY2VQaXhlbFJhdGlvIHx8IDEKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RW52KCkgewogICAgY29uc3QgZW52ID0ge307CiAgICB0cnkgewogICAgICBjb25zdCBuYXRpdmVTcmMgPSBGdW5jdGlvbi5wcm90b3R5cGUudG9TdHJpbmc7CiAgICAgIGNvbnN0IG9wZW5GbiA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuOwogICAgICBjb25zdCBzZW5kRm4gPSBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgICAgY29uc3QgZmV0Y2hGbiA9ICh0eXBlb2YgZmV0Y2ggPT09ICdmdW5jdGlvbicpID8gZmV0Y2ggOiBudWxsOwogICAgICBjb25zdCBvd25PcGVuID0gISEob3BlbkZuICYmIChvcGVuRm4uX19rdk93biB8fCBvcGVuRm4uX190bE93bkhvb2spKTsKICAgICAgY29uc3Qgb3duU2VuZCA9ICEhKHNlbmRGbiAmJiAoc2VuZEZuLl9fa3ZPd24gfHwgc2VuZEZuLl9fdGxPd25Ib29rKSk7CiAgICAgIGNvbnN0IG93bkZldGNoID0gISEoZmV0Y2hGbiAmJiAoZmV0Y2hGbi5fX2t2T3duIHx8IGZldGNoRm4uX190bE93bkhvb2spKTsKICAgICAgZW52Lm93bkhvb2sgPSBvd25PcGVuIHx8IG93blNlbmQgfHwgb3duRmV0Y2g7IC8vIFt2NDldIHNlcnZlciBi4buPIHF1YSBj4bqjbmggYsOhbyBob29rIGRvIGNow61uaCBzY3JpcHQgZ+G6r24KICAgICAgZW52Lnhockhvb2tlZCA9ICFlbnYub3duSG9vayAmJiAoCiAgICAgICAgKG9wZW5GbiAmJiBuYXRpdmVTcmMuY2FsbChvcGVuRm4pLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA9PT0gLTEpIHx8CiAgICAgICAgKHNlbmRGbiAmJiBuYXRpdmVTcmMuY2FsbChzZW5kRm4pLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA9PT0gLTEpCiAgICAgICk7CiAgICAgIGVudi5mZXRjaEhvb2tlZCA9ICEhKGZldGNoRm4gJiYgIW93bkZldGNoICYmIG5hdGl2ZVNyYy5jYWxsKGZldGNoRm4pLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA9PT0gLTEpOwogICAgICBlbnYubmF0aXZlRmV0Y2ggPSAhIShmZXRjaEZuICYmIG93bkZldGNoKTsKICAgICAgZW52LmdtTGVhayA9IE9iamVjdC5nZXRPd25Qcm9wZXJ0eU5hbWVzKHdpbmRvdykuc29tZShmdW5jdGlvbiAobikgeyByZXR1cm4gL15HTV98XmdtXy8udGVzdChuKTsgfSk7CiAgICAgIGNvbnN0IG5hdGl2ZVRleHQgPSAoZm4pID0+IHsgdHJ5IHsgcmV0dXJuIG5hdGl2ZVNyYy5jYWxsKGZuKTsgfSBjYXRjaCAoXykgeyByZXR1cm4gJyc7IH0gfTsKICAgICAgZW52Lm5hdGl2ZUJ0b2EgPSB0eXBlb2YgYnRvYSA9PT0gJ2Z1bmN0aW9uJyAmJiBuYXRpdmVUZXh0KGJ0b2EpLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA+PSAwOwogICAgICBlbnYubmF0aXZlQXRvYiA9IHR5cGVvZiBhdG9iID09PSAnZnVuY3Rpb24nICYmIG5hdGl2ZVRleHQoYXRvYikuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID49IDA7CiAgICAgIGVudi5uYXRpdmVKc29uUGFyc2UgPSB0eXBlb2YgSlNPTiAhPT0gJ3VuZGVmaW5lZCcgJiYgbmF0aXZlVGV4dChKU09OLnBhcnNlKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPj0gMDsKICAgICAgZW52Lm5hdGl2ZVNldFRpbWVvdXQgPSB0eXBlb2Ygc2V0VGltZW91dCA9PT0gJ2Z1bmN0aW9uJyAmJiBuYXRpdmVUZXh0KHNldFRpbWVvdXQpLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA+PSAwOwogICAgICBlbnYubHNIb29rZWQgPSB0eXBlb2YgU3RvcmFnZSAhPT0gJ3VuZGVmaW5lZCcgJiYgU3RvcmFnZS5wcm90b3R5cGUgJiYgbmF0aXZlVGV4dChTdG9yYWdlLnByb3RvdHlwZS5nZXRJdGVtKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPCAwOwogICAgICBlbnYuZGV2dG9vbHNFeHQgPSBbICdfX1ZVRV9ERVZUT09MU19HTE9CQUxfSE9PS19fJywgJ19fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXycsICdfX2luc3BlY3RvcicsICdfX25pZ2h0bWFyZScgXS5zb21lKGZ1bmN0aW9uIChrKSB7IHJldHVybiAhIXdpbmRvd1trXTsgfSk7CiAgICAgIGVudi5kZXZ0b29scyA9ICh3aW5kb3cub3V0ZXJXaWR0aCAmJiB3aW5kb3cuaW5uZXJXaWR0aCAmJiBNYXRoLmFicyh3aW5kb3cub3V0ZXJXaWR0aCAtIHdpbmRvdy5pbm5lcldpZHRoKSA+IDE2MCkKICAgICAgICB8fCAod2luZG93Lm91dGVySGVpZ2h0ICYmIHdpbmRvdy5pbm5lckhlaWdodCAmJiBNYXRoLmFicyh3aW5kb3cub3V0ZXJIZWlnaHQgLSB3aW5kb3cuaW5uZXJIZWlnaHQpID4gMTYwKTsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCB0MCA9IHBlcmZvcm1hbmNlLm5vdygpOwogICAgICAgIGRlYnVnZ2VyOwogICAgICAgIGlmIChwZXJmb3JtYW5jZS5ub3coKSAtIHQwID4gODApIGVudi5kZXZ0b29scyA9IHRydWU7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGVudjsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2Rlcml2ZUtleShzZXNzaW9uVG9rZW4pIHsKICAgIGNvbnN0IGVuYyA9IG5ldyBUZXh0RW5jb2RlciwgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGJhc2VLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGVuYy5lbmNvZGUoKHNlc3Npb25Ub2tlbiB8fCAnJykgKyAnfCcgKyBBUElfU0VDUkVUKSwgJ1BCS0RGMicsIGZhbHNlLCBbICdkZXJpdmVCaXRzJyBdKTsKICAgIGNvbnN0IGJpdHMgPSBhd2FpdCBjLnN1YnRsZS5kZXJpdmVCaXRzKHsKICAgICAgbmFtZTogJ1BCS0RGMicsCiAgICAgIHNhbHQ6IGVuYy5lbmNvZGUoJ2dvZG1vZGUtdjQtc2FsdCcpLAogICAgICBpdGVyYXRpb25zOiAyMDAwMCwKICAgICAgaGFzaDogJ1NIQS0yNTYnCiAgICB9LCBiYXNlS2V5LCAyNTYpOwogICAgcmV0dXJuIGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgYml0cywgewogICAgICBuYW1lOiAnQUVTLUdDTScKICAgIH0sIGZhbHNlLCBbICdkZWNyeXB0JyBdKTsKICB9CiAgZnVuY3Rpb24gX2I2NFRvQnl0ZXMoYjY0KSB7CiAgICBjb25zdCBiaW4gPSBhdG9iKGI2NCk7CiAgICByZXR1cm4gVWludDhBcnJheS5mcm9tKGJpbiwgeCA9PiB4LmNoYXJDb2RlQXQoMCkpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfZGVjcnlwdEFuc3dlcnMocGF5bG9hZCwgc2Vzc2lvblRva2VuKSB7CiAgICBjb25zdCBjID0gX2NyeXB0b09iaigpOwogICAgY29uc3Qga2V5ID0gYXdhaXQgX2Rlcml2ZUtleShzZXNzaW9uVG9rZW4pOwogICAgY29uc3QgaXYgPSBfYjY0VG9CeXRlcyhwYXlsb2FkLml2KSwgZGF0YSA9IF9iNjRUb0J5dGVzKHBheWxvYWQuZGF0YSksIHRhZyA9IF9iNjRUb0J5dGVzKHBheWxvYWQudGFnKTsKICAgIGNvbnN0IGJ1ZiA9IG5ldyBVaW50OEFycmF5KGRhdGEubGVuZ3RoICsgdGFnLmxlbmd0aCk7CiAgICBidWYuc2V0KGRhdGEpOwogICAgYnVmLnNldCh0YWcsIGRhdGEubGVuZ3RoKTsKICAgIGNvbnN0IHBsYWluID0gYXdhaXQgYy5zdWJ0bGUuZGVjcnlwdCh7CiAgICAgIG5hbWU6ICdBRVMtR0NNJywKICAgICAgaXY6IGl2CiAgICB9LCBrZXksIGJ1Zik7CiAgICByZXR1cm4gSlNPTi5wYXJzZSgobmV3IFRleHREZWNvZGVyKS5kZWNvZGUocGxhaW4pKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2Vuc3VyZVNlc3Npb24oa2V5LCBod2lkKSB7CiAgICBpZiAoX3NlY1Nlc3Npb24udG9rZW4gJiYgX3NlY1Nlc3Npb24uZXhwID4gRGF0ZS5ub3coKSkgcmV0dXJuIF9zZWNTZXNzaW9uLnRva2VuOwogICAgaWYgKCFrZXkpIHRocm93IG5ldyBFcnJvcignVGhp4bq/dSBrZXkg4oCUIGtow7RuZyB0aOG7gyB4w6FjIHRo4buxYyBwaGnDqm4nKTsKICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hdHRlc3QnLCB7CiAgICAgIGtleToga2V5LAogICAgICBod2lkOiBod2lkIHx8IGdldEhXSUQoKSwKICAgICAgZnA6IF9jb2xsZWN0RlAoKSwKICAgICAgZGV2aWNlOiBfY29sbGVjdERldmljZSgpLAogICAgICBlbnY6IF9jb2xsZWN0RW52KCksCiAgICAgIGNsaWVudFZlcnNpb246IDUzLAogICAgICBjb25uZWN0b3JWZXJzaW9uOiA1MwogICAgfSk7CiAgICBpZiAoIXIuc3VjY2VzcykgdGhyb3cgbmV3IEVycm9yKHIubWVzc2FnZSB8fCByLmVycm9yIHx8ICdYw6FjIHRo4buxYyB0aGnhur90IGLhu4svbeG6oW5nIHRo4bqldCBi4bqhaSAoSFRUUCAnICsgKHIuX2h0dHBTdGF0dXMgfHwgMCkgKyAnKSDigJQgeGVtIHBhbmVsIGFkbWluIGxvZyDEkeG7gyBiaeG6v3QgbMO9IGRvKScpOwogICAgaWYgKHIgJiYgci5zY3JpcHRPZmYpIHsgdHJ5IHsgX3NlbGZVbmluc3RhbGxTY3JpcHQoKTsgfSBjYXRjaCAoXykge30gdGhyb3cgbmV3IEVycm9yKCdBZG1pbiDEkcOjIHThuq90IFVubG9jayBWaW9sZW50bW9ua2V5IHNjcmlwdC4nKTsgfQogICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgIHRva2VuOiByLnNlc3Npb24sCiAgICAgIGV4cDogRGF0ZS5ub3coKSArIChyLmV4cGlyZXNJbiAtIDMwKSAqIDFlMywKICAgICAgZnBIYXNoOiByLmZwSGFzaCwKICAgICAgc2VxOiAxCiAgICB9OwogICAgaWYgKHIuZGV2aWNlKSBDVVJSRU5UX0RFVklDRSA9IHIuZGV2aWNlOwogICAgcmV0dXJuIHIuc2Vzc2lvbjsKICB9CiAgZnVuY3Rpb24gX3N0YXJ0SGVhcnRiZWF0KCkgewogICAgaWYgKF9oZWFydGJlYXRUaW1lcikgcmV0dXJuOwogICAgX2hlYXJ0YmVhdFRpbWVyID0gc2V0SW50ZXJ2YWwoYXN5bmMgKCkgPT4gewogICAgICBpZiAoIUNVUlJFTlRfS0VZKSByZXR1cm47CiAgICAgIGxldCByID0gbnVsbDsKICAgICAgdHJ5IHsKICAgICAgICByID0gYXdhaXQgZ21Qb3N0KCcvaGVhcnRiZWF0JywgewogICAgICAgICAga2V5OiBDVVJSRU5UX0tFWSwKICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgIGZwOiBfY29sbGVjdEZQKCksCiAgICAgICAgICBkZXZpY2U6IF9jb2xsZWN0RGV2aWNlKCksCiAgICAgICAgICBlbnY6IF9jb2xsZWN0RW52KCksCiAgICAgICAgICBjbGllbnRWZXJzaW9uOiA1MywKICAgICAgICAgIGNvbm5lY3RvclZlcnNpb246IDUzCiAgICAgICAgfSk7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICBfaGVhcnRiZWF0RmFpbCsrOwogICAgICAgIF9zZXRTZXJ2ZXJPbmxpbmUoZmFsc2UpOwogICAgICAgIGlmIChfaGVhcnRiZWF0RmFpbCA+PSAxMCkgewogICAgICAgICAgYWRkTG9nKCfimqDvuI8gTeG6oW5nIHnhur91L23huqV0IGvhur90IG7hu5FpIHNlcnZlciDigJQgZ2nhu68gbmd1ecOqbiBwaGnDqm4sIHThu7EgdGjhu60gbOG6oWkgbmjhu4twIHNhdSAoa2jDtG5nIHBo4bqjaSBiYW4sIGtow7RuZyB4b8OhIGtleSkuJywgJ3dhcm4nKTsKICAgICAgICAgIF9oZWFydGJlYXRGYWlsID0gMDsKICAgICAgICB9CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmIChyICYmIHIucmV2b2tlZCkgewogICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHRodSBo4buTaSBxdXnhu4FuOiB0aGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBfaGVhcnRiZWF0RmFpbCA9IDA7CiAgICAgIGlmIChyICYmIHIuc2NyaXB0T2ZmKSB7IHRyeSB7IF9zZWxmVW5pbnN0YWxsU2NyaXB0KCk7IH0gY2F0Y2ggKF8pIHt9IHJldHVybjsgfQogICAgICBfc2V0U2VydmVyT25saW5lKHRydWUpOwogICAgICBpZiAociAmJiByLmJsb2NrZWQgJiYgci5yZWFzb24gPT09ICdkZXZ0b29sc19vcGVuJykgewogICAgICAgIF9zb2Z0RGV2TG9jayh0cnVlKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgci5ibG9ja2VkKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgcGjDoXQgaGnhu4duIG3DtGkgdHLGsOG7nW5nIGtow7RuZyBo4bujcCBs4buHICgnICsgKHIucmVhc29uIHx8ICd1bmtub3duJykgKyAnKS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgKHIuX2h0dHBTdGF0dXMgPT09IDQwNCB8fCByLl9odHRwU3RhdHVzID09PSA0MDMgJiYgci5yZXZva2VkKSkgewogICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgX2VudGVyQmFuTW9kZSgnVGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgICBpZiAociAmJiByLnVpX3RoZW1lKSBfYXBwbHlSZW1vdGVUaGVtZShyLnVpX3RoZW1lKTsKICAgIH0sIDE1ZTMpOwogIH0KICBhc3luYyBmdW5jdGlvbiBnbVBvc3QocGF0aCwgZGF0YSkgewogICAgY29uc3QgaGVhZGVycyA9IHsKICAgICAgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJwogICAgfTsKICAgIGxldCBzZXNzaW9uVG9rZW4gPSBudWxsOwogICAgY29uc3QgcHJlZml4ID0gYXdhaXQgX2FwaVByZWZpeCgpOwogICAgY29uc3QgYWN0dWFsUGF0aCA9IHByZWZpeCArIHBhdGg7CiAgICBpZiAocGF0aCA9PT0gJy9wcm9jZXNzJyB8fCBwYXRoID09PSAnL2ZpcmUnIHx8IHBhdGggPT09ICcvbW9kdWxlJyB8fCBwYXRoID09PSAnL2Fuc3dlcnMvbG9va3VwJyB8fCBwYXRoID09PSAnL2Fuc2ZpbGUvZGVjb2RlJykgewogICAgICB0cnkgewogICAgICAgIHNlc3Npb25Ub2tlbiA9IGF3YWl0IF9lbnN1cmVTZXNzaW9uKGRhdGEgJiYgZGF0YS5rZXksIGRhdGEgJiYgZGF0YS5od2lkKTsKICAgICAgICBoZWFkZXJzWydYLVNlc3Npb24nXSA9IHNlc3Npb25Ub2tlbjsKICAgICAgICBoZWFkZXJzWydYLVNlcSddID0gU3RyaW5nKF9zZWNTZXNzaW9uLnNlcSB8fCAxKTsKICAgICAgICBpZiAoX3NlY1Nlc3Npb24uZnBIYXNoKSBoZWFkZXJzWydYLUZwLUhhc2gnXSA9IF9zZWNTZXNzaW9uLmZwSGFzaDsKICAgICAgfSBjYXRjaCAoX3Nlc3NFcnIpIHsKICAgICAgICBpZiAocGF0aCAhPT0gJy9hbnN3ZXJzL2xvb2t1cCcpIHRocm93IF9zZXNzRXJyOwogICAgICAgIGRlbGV0ZSBoZWFkZXJzWydYLVNlc3Npb24nXTsKICAgICAgfQogICAgfQogICAgbGV0IHJlcUJvZHkgPSBKU09OLnN0cmluZ2lmeShkYXRhKTsKICAgIGlmIChSRVFVRVNUX0VOQ1JZUFRJT04pIHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBlbmMgPSBhd2FpdCBfZW5jcnlwdFBheWxvYWQoZGF0YSwgc2Vzc2lvblRva2VuIHx8IF9hcGlQcmVmaXhDYWNoZSB8fCAnJyk7CiAgICAgICAgcmVxQm9keSA9IEpTT04uc3RyaW5naWZ5KGVuYyk7CiAgICAgICAgaGVhZGVyc1snWC1FbmMtViddID0gJzUnOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfQogICAgdHJ5IHsKICAgICAgT2JqZWN0LmFzc2lnbihoZWFkZXJzLCBhd2FpdCBfc2lnblJlcShyZXFCb2R5LCBzZXNzaW9uVG9rZW4pKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBNQVhfUkVUUlkgPSAwOwogICAgbGV0IHJlc3VsdCA9IG51bGw7CiAgICBmb3IgKGxldCBhdHRlbXB0ID0gMDsgYXR0ZW1wdCA8PSBNQVhfUkVUUlk7IGF0dGVtcHQrKykgewogICAgICB0cnkgewogICAgICAgIHJlc3VsdCA9IGF3YWl0IG5ldyBQcm9taXNlKChyZXNvbHZlLCByZWplY3QpID0+IHsKICAgICAgICAgIF94aHJDYWxsKHsKICAgICAgICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgICAgICAgIHVybDogU0VSVkVSX0JBU0UgKyBhY3R1YWxQYXRoLAogICAgICAgICAgICBoZWFkZXJzOiBoZWFkZXJzLAogICAgICAgICAgICBkYXRhOiByZXFCb2R5LAogICAgICAgICAgICB0aW1lb3V0OiAocGF0aCA9PT0gJy92ZXJpZnknIHx8IHBhdGggPT09ICcvYXR0ZXN0JykgPyAoYXR0ZW1wdCA9PT0gMCA/IDIyZTMgOiAxMmUzKSA6IChhdHRlbXB0ID09PSAwID8gMTJlMyA6IDhlMyksCiAgICAgICAgICAgIG9ubG9hZDogciA9PiB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGNvbnN0IHBhcnNlZCA9IEpTT04ucGFyc2Uoci5yZXNwb25zZVRleHQpOwogICAgICAgICAgICAgICAgcGFyc2VkLl9odHRwU3RhdHVzID0gci5zdGF0dXM7CiAgICAgICAgICAgICAgICByZXNvbHZlKHBhcnNlZCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykgewogICAgICAgICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcignUGFyc2UgZXJyb3IgKEhUVFAgJyArIHIuc3RhdHVzICsgJyknKSk7CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9LAogICAgICAgICAgICBvbmVycm9yOiAoKSA9PiByZWplY3QobmV3IEVycm9yKCdOZXR3b3JrIGVycm9yJykpLAogICAgICAgICAgICBvbnRpbWVvdXQ6ICgpID0+IHJlamVjdChuZXcgRXJyb3IoJ1RpbWVvdXQnKSkKICAgICAgICAgIH0pOwogICAgICAgIH0pOwogICAgICAgIGlmIChyZXN1bHQgJiYgcmVzdWx0Ll9odHRwU3RhdHVzID49IDUwMCAmJiByZXN1bHQuX2h0dHBTdGF0dXMgPCA2MDAgJiYgYXR0ZW1wdCA8IE1BWF9SRVRSWSkgewogICAgICAgICAgYXdhaXQgbmV3IFByb21pc2UocjIgPT4gc2V0VGltZW91dChyMiwgMTIwMCAqIChhdHRlbXB0ICsgMSkpKTsKICAgICAgICAgIGNvbnRpbnVlOwogICAgICAgIH0KICAgICAgICBicmVhazsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIGlmIChhdHRlbXB0IDwgTUFYX1JFVFJZKSB7CiAgICAgICAgICBhd2FpdCBuZXcgUHJvbWlzZShyMiA9PiBzZXRUaW1lb3V0KHIyLCAxMjAwICogKGF0dGVtcHQgKyAxKSkpOwogICAgICAgICAgY29udGludWU7CiAgICAgICAgfQogICAgICAgIHRocm93IGU7CiAgICAgIH0KICAgIH0KICAgIGlmIChwYXRoID09PSAnL3Byb2Nlc3MnICYmIHJlc3VsdCAmJiByZXN1bHQuZW5jcnlwdGVkICYmIHJlc3VsdC5wYXlsb2FkICYmIHNlc3Npb25Ub2tlbikgewogICAgICB0cnkgewogICAgICAgIHJlc3VsdC5xdWVzdGlvbnMgPSBhd2FpdCBfZGVjcnlwdEFuc3dlcnMocmVzdWx0LnBheWxvYWQsIHNlc3Npb25Ub2tlbik7CiAgICAgICAgcmVzdWx0LmVuY3J5cHRlZCA9IGZhbHNlOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgcmVzdWx0LnN1Y2Nlc3MgPSBmYWxzZTsKICAgICAgICByZXN1bHQubWVzc2FnZSA9ICdHaeG6o2kgbcOjIMSRw6FwIMOhbiB0aOG6pXQgYuG6oWk6ICcgKyBlLm1lc3NhZ2U7CiAgICAgIH0KICAgIH0KICAgIGlmICgocGF0aCA9PT0gJy9hbnN3ZXJzL2xvb2t1cCcgfHwgcGF0aCA9PT0gJy9hbnNmaWxlL2RlY29kZScpICYmIHJlc3VsdCAmJiByZXN1bHQuZW5jcnlwdGVkICYmIHJlc3VsdC5wYXlsb2FkICYmIHNlc3Npb25Ub2tlbikgewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHNlYWxlZCA9IGF3YWl0IF9kZWNyeXB0QW5zd2VycyhyZXN1bHQucGF5bG9hZCwgc2Vzc2lvblRva2VuKTsKICAgICAgICBPYmplY3QuYXNzaWduKHJlc3VsdCwgc2VhbGVkKTsKICAgICAgICByZXN1bHQuZW5jcnlwdGVkID0gZmFsc2U7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICByZXN1bHQuc3VjY2VzcyA9IGZhbHNlOwogICAgICAgIHJlc3VsdC5tZXNzYWdlID0gJ0dp4bqjaSBtw6MgZOG7ryBsaeG7h3UgdGjhuqV0IGLhuqFpOiAnICsgKGUgJiYgZS5tZXNzYWdlKTsKICAgICAgfQogICAgfQogICAgaWYgKHJlc3VsdCAmJiByZXN1bHQubmV4dF9zZXNzaW9uKSB7CiAgICAgIF9zZWNTZXNzaW9uLnRva2VuID0gcmVzdWx0Lm5leHRfc2Vzc2lvbjsKICAgICAgX3NlY1Nlc3Npb24uZXhwID0gRGF0ZS5ub3coKSArIDI3MCAqIDFlMzsKICAgICAgX3NlY1Nlc3Npb24uc2VxID0gcmVzdWx0Lm5leHRfc2VxID8gcGFyc2VJbnQocmVzdWx0Lm5leHRfc2VxLCAxMCkgOiAoX3NlY1Nlc3Npb24uc2VxIHx8IDEpICsgMTsKICAgICAgZGVsZXRlIHJlc3VsdC5uZXh0X3Nlc3Npb247CiAgICAgIGRlbGV0ZSByZXN1bHQubmV4dF9zZXE7CiAgICB9CiAgICByZXR1cm4gcmVzdWx0OwogIH0KICBmdW5jdGlvbiBnZXRVc2VySW5mbygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IG0gPSBkb2N1bWVudC5jb29raWUubWF0Y2goLyg/Ol58OyApdXNlcj0oW147XSopLyk7CiAgICAgIGlmIChtICYmIG1bMV0pIHsKICAgICAgICBjb25zdCBwYXJzZWQgPSBKU09OLnBhcnNlKGRlY29kZVVSSUNvbXBvbmVudChtWzFdKSk7CiAgICAgICAgaWYgKHBhcnNlZCAmJiAocGFyc2VkLl9pZCB8fCBwYXJzZWQuaWQpKSByZXR1cm4gcGFyc2VkOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgcmV0dXJuIHdpbmRvdy51c2VyX2luZm8gfHwgd2luZG93LnBfY29uZmlnPy51c2VyX2luZm8gfHwgdW5zYWZlV2luZG93Py51c2VyX2luZm8gfHwgbnVsbDsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIG51bGw7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9ub3JtT2xtTmFtZShzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDogcykudHJpbSgpLnJlcGxhY2UoL3MrL2csICcgJyk7CiAgfQogIGZ1bmN0aW9uIF9yZWFkT2xtRG9tKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgc2VscyA9IFsKICAgICAgICAnI2luZm8tYWNjb3VudCBpbnB1dC5mb3JtLWNvbnRyb2xbcmVhZG9ubHldJywKICAgICAgICAnI2luZm8tYWNjb3VudCBpbnB1dCcsCiAgICAgICAgJy51c2VyLW5hbWUgLm5hbWUnLCAnLnVzZXJuYW1lIC5uYW1lJywgJy5hY2NvdW50LW5hbWUnLAogICAgICAgICdbY2xhc3MqPSJ1c2VyTmFtZSJdJywgJ1tjbGFzcyo9IlVzZXJOYW1lIl0nLCAnW2NsYXNzKj0iYWNjb3VudC1uYW1lIl0nLAogICAgICAgICdoZWFkZXIgLmF2YXRhciB+IHNwYW4nLCAnLmhlYWRlci11c2VyIC5uYW1lJywgJy50YnAtdXNlci1uYW1lJywgJy51c2VyLWluZm8tbmFtZScKICAgICAgXTsKICAgICAgZm9yIChsZXQgayA9IDA7IGsgPCBzZWxzLmxlbmd0aDsgaysrKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKHNlbHNba10pOwogICAgICAgIGlmICghZWwpIGNvbnRpbnVlOwogICAgICAgIGNvbnN0IHJhdyA9IGVsLnZhbHVlICE9IG51bGwgPyBlbC52YWx1ZSA6IGVsLnRleHRDb250ZW50OwogICAgICAgIGNvbnN0IHYgPSBfbm9ybU9sbU5hbWUocmF3KTsKICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA+PSAyICYmIHYubGVuZ3RoIDw9IDgwICYmICEvXijEkcSDbmcgbmjhuq1wfMSRxINuZyBuaOG6rXBzKiR8bG9naW4pJC9pLnRlc3QodikpIHJldHVybiB2OwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuICcnOwogIH0KICBmdW5jdGlvbiBnZXRPbG1Vc2VybmFtZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IG0gPSBkb2N1bWVudC5jb29raWUubWF0Y2goLyg/Ol58OyApdXNlcj0oW147XSopLyk7CiAgICAgIGlmIChtICYmIG1bMV0pIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcCA9IEpTT04ucGFyc2UoZGVjb2RlVVJJQ29tcG9uZW50KG1bMV0pKTsKICAgICAgICAgIGlmIChwKSB7CiAgICAgICAgICAgIGNvbnN0IHYgPSBwLnVzZXJuYW1lIHx8IHAubmFtZSB8fCBwLmZ1bGxfbmFtZSB8fCBwLmVtYWlsIHx8IHAubmlja25hbWU7CiAgICAgICAgICAgIGlmICh2KSByZXR1cm4gX25vcm1PbG1OYW1lKHYpOwogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgbGV0IHVpID0gbnVsbDsKICAgICAgdHJ5IHsgdWkgPSB3aW5kb3cudXNlcl9pbmZvIHx8ICh3aW5kb3cucF9jb25maWcgJiYgd2luZG93LnBfY29uZmlnLnVzZXJfaW5mbykgfHwgKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnICYmIHVuc2FmZVdpbmRvdy51c2VyX2luZm8pIHx8IG51bGw7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIGlmICh1aSkgewogICAgICAgIGNvbnN0IHYgPSB1aS51c2VybmFtZSB8fCB1aS5uYW1lIHx8IHVpLmZ1bGxfbmFtZSB8fCB1aS5lbWFpbCB8fCB1aS5uaWNrbmFtZTsKICAgICAgICBpZiAodikgcmV0dXJuIF9ub3JtT2xtTmFtZSh2KTsKICAgICAgfQogICAgICB0cnkgewogICAgICAgIGNvbnN0IHBjID0gd2luZG93LnBfY29uZmlnIHx8IHt9OwogICAgICAgIGNvbnN0IHB2ID0gcGMudXNlcm5hbWUgfHwgcGMubmFtZSB8fCBwYy5mdWxsX25hbWUgfHwgcGMuZW1haWw7CiAgICAgICAgaWYgKHB2KSByZXR1cm4gX25vcm1PbG1OYW1lKHB2KTsKICAgICAgfSBjYXRjaCAoXykge30KICAgICAgY29uc3QgZCA9IF9yZWFkT2xtRG9tKCk7CiAgICAgIGlmIChkKSByZXR1cm4gZDsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCB2ID0gbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ29sbV91c2VyJykgfHwgbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ3VzZXJuYW1lJykgfHwgbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ3VzZXJfbmFtZScpOwogICAgICAgIGlmICh2KSByZXR1cm4gX25vcm1PbG1OYW1lKHYpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnS2hvbmdYYWNEaW5oJzsKICB9CiAgbGV0IF9od2lkTWVtbyA9IG51bGw7IC8vIFtuby1jYWNoZV0gSFdJRCB0w61uaCB0cm9uZyBwaGnDqm4sIGtow7RuZyBnaGkgbG9jYWxTdG9yYWdlCiAgZnVuY3Rpb24gZ2V0SFdJRCgpIHsKICAgIGlmIChfaHdpZE1lbW8pIHJldHVybiBfaHdpZE1lbW87CiAgICBjb25zdCB1YSA9IG5hdmlnYXRvci51c2VyQWdlbnQgKyBuYXZpZ2F0b3IubGFuZ3VhZ2UgKyBzY3JlZW4ud2lkdGggKyBzY3JlZW4uaGVpZ2h0OwogICAgbGV0IGhhc2ggPSA1MzgxOwogICAgZm9yIChsZXQgaSA9IDA7IGkgPCB1YS5sZW5ndGg7IGkrKykgaGFzaCA9IChoYXNoIDw8IDUpICsgaGFzaCBeIHVhLmNoYXJDb2RlQXQoaSk7CiAgICBfaHdpZE1lbW8gPSAnSFcnICsgTWF0aC5hYnMoaGFzaCkudG9TdHJpbmcoMTYpLnRvVXBwZXJDYXNlKCkucGFkU3RhcnQoOCwgJzAnKTsKICAgIHJldHVybiBfaHdpZE1lbW87CiAgfQogIGZ1bmN0aW9uIHJpcElkRnJvbVVybCgpIHsKICAgIGNvbnN0IG0gPSB3aW5kb3cubG9jYXRpb24ucGF0aG5hbWUubWF0Y2goLy0oXGQrKSg/Olw/fFwvfCQpLyk7CiAgICByZXR1cm4gbSA/IG1bMV0gOiBudWxsOwogIH0KICBmdW5jdGlvbiBkZXRlY3RVc2VySUQoKSB7CiAgICBjb25zdCB1aSA9IGdldFVzZXJJbmZvKCk7CiAgICByZXR1cm4gU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgKHVpID8gdWkuX2lkIHx8IHVpLmlkIDogbnVsbCkgfHwgd2luZG93Py5wX2NvbmZpZz8uaWRfdXNlciB8fCBudWxsOwogIH0KICBmdW5jdGlvbiBkZXRlY3RTY2hvb2xJRChkYXRhKSB7CiAgICByZXR1cm4gZGF0YT8uaWRfc2Nob29sIHx8IHdpbmRvdz8ucF9jb25maWc/LnNjaG9vbF9pZCB8fCBnZXRVc2VySW5mbygpPy5pZF9zY2hvb2wgfHwgbnVsbDsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0R3JvdXBJRCgpIHsKICAgIGNvbnN0IG0gPSB3aW5kb3cubG9jYXRpb24uaHJlZi5tYXRjaCgvXC9sb3BcL1teL10rXC4oXGQrKS8pOwogICAgcmV0dXJuIG0gJiYgbVsxXSA/IG1bMV0gOiBudWxsOwogIH0KICBmdW5jdGlvbiBmb3JjZUdldE1ldGEoKSB7CiAgICBjb25zdCB1aSA9IGdldFVzZXJJbmZvKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF91c2VyKSBTRVNTSU9OLm1ldGEuaWRfdXNlciA9IHVpICYmICh1aS5faWQgfHwgdWkuaWQpIHx8IHdpbmRvdz8ucF9jb25maWc/LmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF9jYXRlKSBTRVNTSU9OLm1ldGEuaWRfY2F0ZSA9IHdpbmRvdz8ucF9jb25maWc/LmlkX2NhdGUgfHwgd2luZG93Py5wX2NvbmZpZz8uaWRfZXhhbSB8fCBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaWRfY2F0ZScpIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpZF9leGFtJykgfHwgcmlwSWRGcm9tVXJsKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlKSBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSA9IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpX2MnKSB8fCBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaWRfY291cnNld2FyZScpIHx8IFNFU1NJT04ubWV0YS5pZF9jYXRlOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuaWRfc2Nob29sKSBTRVNTSU9OLm1ldGEuaWRfc2Nob29sID0gdWkgJiYgdWkuaWRfc2Nob29sIHx8IHdpbmRvdz8ucF9jb25maWc/LnNjaG9vbF9pZCB8fCBudWxsOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuY3NyZl90b2tlbikgewogICAgICBjb25zdCBtID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKTsKICAgICAgU0VTU0lPTi5tZXRhLmNzcmZfdG9rZW4gPSBtID8gbS5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSA6IHdpbmRvdy5jc3JmX3Rva2VuIHx8ICcnOwogICAgfQogICAgaWYgKCFTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lKSBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lID0gZGV0ZWN0U3ViamVjdE5hbWUoKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlKSBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgPSBkZXRlY3RFeGVyY2lzZVRpdGxlKCk7CiAgfQogIGNvbnN0IEtOT1dOX1NVQkpFQ1RTID0gWwogICAgJ8SQ4buLYSBsw60nLCAnxJDhu4thIGzDvScsICdUaeG6v25nIEFuaCcsICdUb8OhbicsICdOZ+G7ryB2xINuJywgJ1bEg24nLCAnVuG6rXQgbMOtJywgJ1bhuq10IGzDvScsCiAgICAnSMOzYSBo4buNYycsICdIb8OhIGjhu41jJywgJ1NpbmggaOG7jWMnLCAnTOG7i2NoIHPhu60nLCAnR2nDoW8gZOG7pWMgY8O0bmcgZMOibicsICdHRENEJywKICAgICdUaW4gaOG7jWMnLCAnQ8O0bmcgbmdo4buHJywgJ8OCbSBuaOG6oWMnLCAnTeG7uSB0aHXhuq10JywgJ1Ro4buDIGThu6VjJywgJ0tob2EgaOG7jWMgdOG7sSBuaGnDqm4nLAogICAgJ1Rp4bq/bmcgVmnhu4d0JywgJ1Thu7Egbmhpw6puIHbDoCB4w6MgaOG7mWknLCAnTOG7i2NoIHPhu60gdsOgIMSQ4buLYSBsw60nLCAnxJDhuqFvIMSR4bupYycsCiAgICAnUGjDsm5nIHRo4bunIHbDoCBhbiBuaW5oIHF14buRYyBwaMOybmcnCiAgXTsKICBmdW5jdGlvbiBfbm9ybVRleHQocykgewogICAgcmV0dXJuIFN0cmluZyhzIHx8ICcnKS50b0xvd2VyQ2FzZSgpCiAgICAgIC5ub3JtYWxpemUoJ05GRCcpLnJlcGxhY2UoL1tcdTAzMDAtXHUwMzZmXS9nLCAnJykKICAgICAgLnJlcGxhY2UoL8SRL2csICdkJykucmVwbGFjZSgvW15hLXowLTlcc10vZywgJyAnKS5yZXBsYWNlKC9ccysvZywgJyAnKS50cmltKCk7CiAgfQogIGZ1bmN0aW9uIGRldGVjdFN1YmplY3ROYW1lKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcGMgPSB3aW5kb3cucF9jb25maWcgfHwge307CiAgICAgIGNvbnN0IGNhbmQgPSBbcGMuc3ViamVjdF9uYW1lLCBwYy5zdWJqZWN0LCBwYy5jYXRlX25hbWUsIHBjLmNhdGVfdGl0bGUsIHBjLnN1YmplY3RfY29kZSwgcGMubmFtZV07CiAgICAgIGZvciAoY29uc3QgYyBvZiBjYW5kKSB7CiAgICAgICAgY29uc3QgdiA9IChjID09IG51bGwgPyAnJyA6IFN0cmluZyhjKSkudHJpbSgpOwogICAgICAgIGlmICh2ICYmIHYubGVuZ3RoIDw9IDgwKSByZXR1cm4gdjsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IHNlbCA9IFsnW2NsYXNzKj0ic3ViamVjdC1uYW1lIl0nLCAnW2NsYXNzKj0ic3ViamVjdE5hbWUiXScsICdbY2xhc3MqPSJjYXRlLW5hbWUiXScsICdbY2xhc3MqPSJjYXRlTmFtZSJdJywgJy5iYWRnZS1zdWJqZWN0JywgJy50YWctc3ViamVjdCcsICdbY2xhc3MqPSJiYWRnZS1jYXRlIl0nLCAnW2NsYXNzKj0icGlsbC1zdWJqZWN0Il0nLCAnW2NsYXNzKj0idGFnLWNhdGUiXSddOwogICAgICBmb3IgKGNvbnN0IHMgb2Ygc2VsKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKHMpOwogICAgICAgIGlmIChlbCkgewogICAgICAgICAgY29uc3QgdiA9IChlbC50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOwogICAgICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPD0gNjApIHJldHVybiB2OwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG5vZGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaDEsaDIsaDMsaDQsLnRpdGxlLC5leGFtLXRpdGxlLC5wcmFjdGljZS10aXRsZSwuZXhlcmNpc2UtdGl0bGUsLmxlc3Nvbi10aXRsZSxbY2xhc3MqPSJiYWRnZSJdLFtjbGFzcyo9ImNoaXAiXSxbY2xhc3MqPSJ0YWciXScpOwogICAgICBjb25zdCBoYXkgPSBbXTsKICAgICAgbm9kZXMuZm9yRWFjaChuID0+IHsgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7IGlmICh0ICYmIHQubGVuZ3RoIDwgMTIwKSBoYXkucHVzaCh0KTsgfSk7CiAgICAgIGhheS5wdXNoKGRvY3VtZW50LnRpdGxlIHx8ICcnKTsKICAgICAgZm9yIChjb25zdCBzdWJqIG9mIEtOT1dOX1NVQkpFQ1RTKSB7CiAgICAgICAgY29uc3QgayA9IF9ub3JtVGV4dChzdWJqKTsKICAgICAgICBpZiAoIWspIGNvbnRpbnVlOwogICAgICAgIGZvciAoY29uc3QgdCBvZiBoYXkpIHsgaWYgKF9ub3JtVGV4dCh0KS5pbmNsdWRlcyhrKSkgcmV0dXJuIHN1Ymo7IH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnJzsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0RXhlcmNpc2VUaXRsZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHBjID0gd2luZG93LnBfY29uZmlnIHx8IHt9OwogICAgICBjb25zdCBjYW5kID0gW3BjLnRpdGxlLCBwYy5leGVyY2lzZV90aXRsZSwgcGMuZXhhbV9uYW1lLCBwYy5leGVyY2lzZV9uYW1lLCBwYy50ZXN0X3RpdGxlLCBwYy5jb3Vyc2V3YXJlX3RpdGxlLCBwYy5uYW1lXTsKICAgICAgZm9yIChjb25zdCBjIG9mIGNhbmQpIHsKICAgICAgICBjb25zdCB2ID0gKGMgPT0gbnVsbCA/ICcnIDogU3RyaW5nKGMpKS50cmltKCk7CiAgICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPD0gMzAwKSByZXR1cm4gdjsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG5vZGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaDEsLmV4YW0tdGl0bGUsLnByYWN0aWNlLXRpdGxlLC5leGVyY2lzZS10aXRsZSwubGVzc29uLXRpdGxlLC5jYXJkLXRpdGxlLFtjbGFzcyo9InRpdGxlLW1haW4iXSxbY2xhc3MqPSJsZXNzb24tbmFtZSJdJyk7CiAgICAgIGxldCBiZXN0ID0gJyc7CiAgICAgIG5vZGVzLmZvckVhY2gobiA9PiB7IGNvbnN0IHQgPSAobi50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOyBpZiAodCAmJiB0Lmxlbmd0aCA+IGJlc3QubGVuZ3RoICYmIHQubGVuZ3RoIDw9IDMwMCkgYmVzdCA9IHQ7IH0pOwogICAgICBpZiAoYmVzdCkgcmV0dXJuIGJlc3Q7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgbGV0IGxhc3QgPSAnJzsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnW2NsYXNzKj0iYnJlYWRjcnVtYiJdIGEsW2NsYXNzKj0iY3J1bWIiXSBhLC5icmVhZGNydW1iIGEsbmF2IGEnKS5mb3JFYWNoKGEgPT4geyBjb25zdCB0ID0gKGEudGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKTsgaWYgKHQpIGxhc3QgPSB0OyB9KTsKICAgICAgaWYgKGxhc3QgJiYgbGFzdC5sZW5ndGggPD0gMzAwKSByZXR1cm4gbGFzdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBsZXQgdCA9IChkb2N1bWVudC50aXRsZSB8fCAnJykucmVwbGFjZSgvWy184oCTXVxzKihPTE18b2xtKShcLlZOfFwudm4pPy4qJC9pLCAnJykucmVwbGFjZSgvXlxzKsSQxINuZyBuaOG6rXAuKiQvaSwgJycpLnRyaW0oKTsKICAgICAgaWYgKHQgJiYgdC5sZW5ndGggPD0gMzAwKSByZXR1cm4gdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJyc7CiAgfQogIGZ1bmN0aW9uIGlzRXhlcmNpc2VQYWdlKCkgewogICAgdHJ5IHsKICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucyAmJiBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgcmV0dXJuIHRydWU7CiAgICAgIGNvbnN0IHAgPSBsb2NhdGlvbi5wYXRobmFtZSB8fCAnJzsKICAgICAgY29uc3QgcSA9IGxvY2F0aW9uLnNlYXJjaCB8fCAnJzsKICAgICAgaWYgKC9eXC8oaG9jLWJhaXxiYWktdGFwLWR1b2MtZ2lhb3xsb3AtaG9jLWN1YS10b2l8aG9tZXxkYXNoYm9hcmR8cHJvZmlsZXxjYS1uaGFufGtob2EtaG9jfGJhaS10YXApKFwvfFw/fCQpL2kudGVzdChwKSkgcmV0dXJuIGZhbHNlOwogICAgICBpZiAoL2lkX2V4YW09fGlkX2V4ZXJjaXNlPXxpZF9jb3Vyc2V3YXJlPS9pLnRlc3QocSkpIHJldHVybiB0cnVlOwogICAgICBpZiAoL1wvKGV4ZXJjaXNlfGx1eWVuLXRhcHxraWVtLXRyYXxxdWl6fGxlc3Nvbnxjb3Vyc2V3YXJlfGhvbWV3b3JrfGJhaS1sYW18bGFtLWJhaXxsYW0tYmFpLXRhcHxub3AtYmFpKShcL3xcP3wkKS9pLnRlc3QocCkpIHJldHVybiB0cnVlOwogICAgICBpZiAoZG9jdW1lbnQucXVlcnlTZWxlY3RvcigndGV4dGFyZWFbZGF0YS1hY2NlcHRdLC50aW1lLWNvdW50ZG93biwjc3VibWl0LXRlc3QsW2RhdGEtcXVlc3Rpb24taWRdLFtjbGFzcyo9InF1ZXN0aW9uLWl0ZW0iXSwucXVlc3Rpb24tbGlzdCAucS1pdGVtLFtjbGFzcyo9ImV4YW0tYm9keSJdLFtjbGFzcyo9InF1ZXN0aW9uLWNvbnRlbnQiXScpKSByZXR1cm4gdHJ1ZTsKICAgICAgcmV0dXJuIGZhbHNlOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gcmVmcmVzaFN1YmplY3RUaXRsZVVJKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgc2UgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3ViamVjdC1uYW1lJyk7CiAgICAgIGNvbnN0IHRlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWV4ZXJjaXNlLXRpdGxlJyk7CiAgICAgIGlmIChzZSkgc2UudGV4dENvbnRlbnQgPSBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICfigJQnOwogICAgICBpZiAodGUpIHRlLnRleHRDb250ZW50ID0gU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICfigJQnOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgY29uc3QgX3RsTG9nU2VlbkFyciA9IFtdOwogIGNvbnN0IF90bExvZ1NlZW5TZXQgPSBuZXcgU2V0KCk7CiAgZnVuY3Rpb24gYWRkTG9nKG1zZywgdHlwZSA9ICcnKSB7CiAgICBjb25zdCBib3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9nYm94Jyk7CiAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgdHJ5IHsKICAgICAgY29uc3QgX2xvZ0tleSA9ICh0eXBlIHx8ICcnKSArICd8JyArIFN0cmluZyhtc2cgPT0gbnVsbCA/ICcnIDogbXNnKTsKICAgICAgaWYgKF90bExvZ1NlZW5TZXQuaGFzKF9sb2dLZXkpKSByZXR1cm47CiAgICAgIF90bExvZ1NlZW5TZXQuYWRkKF9sb2dLZXkpOwogICAgICBfdGxMb2dTZWVuQXJyLnB1c2goX2xvZ0tleSk7CiAgICAgIGlmIChfdGxMb2dTZWVuQXJyLmxlbmd0aCA+IDMwMCkgX3RsTG9nU2VlblNldC5kZWxldGUoX3RsTG9nU2VlbkFyci5zaGlmdCgpKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBkLmNsYXNzTmFtZSA9ICd0bC1sb2cgJyArIHR5cGU7CiAgICBjb25zdCB0aW1lID0gKG5ldyBEYXRlKS50b0xvY2FsZVRpbWVTdHJpbmcoJ3ZpLVZOJywgewogICAgICBob3VyOiAnMi1kaWdpdCcsCiAgICAgIG1pbnV0ZTogJzItZGlnaXQnLAogICAgICBzZWNvbmQ6ICcyLWRpZ2l0JwogICAgfSk7CiAgICBkLmlubmVySFRNTCA9IGBbJHt0aW1lfV0gJHttc2d9YDsKICAgIGJveC5hcHBlbmRDaGlsZChkKTsKICAgIGJveC5zY3JvbGxUb3AgPSBib3guc2Nyb2xsSGVpZ2h0OwogIH0KICB3aW5kb3cuYWRkTG9nID0gYWRkTG9nOwogIGZ1bmN0aW9uIHNob3dOb3RpZnlDYXJkKHRpdGxlLCBsaW5lcykgewogICAgdHJ5IHsKICAgICAgdmFyIG9sZCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1ub3RpZnktY2FyZCcpOwogICAgICBpZiAob2xkKSBvbGQucmVtb3ZlKCk7CiAgICAgIHZhciBjYXJkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGNhcmQuaWQgPSAndGwtbm90aWZ5LWNhcmQnOwogICAgICBjYXJkLnN0eWxlLmNzc1RleHQgPSAncG9zaXRpb246Zml4ZWQ7dG9wOjE0cHg7cmlnaHQ6MTJweDt6LWluZGV4OjIxNDc0ODM2NDc7bWF4LXdpZHRoOjMwMHB4O2JhY2tncm91bmQ6cmdiYSgyNTUsMjU1LDI1NSwwLjk3KTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMTI0LDEwOCwyNDAsMC4zNSk7Ym9yZGVyLXJhZGl1czoxNHB4O2JveC1zaGFkb3c6MCAxMnB4IDQwcHggcmdiYSg4MCw3MCwxODAsMC4yNSk7cGFkZGluZzoxMnB4IDE0cHg7Zm9udC1mYW1pbHk6UmFqZGhhbmksc3lzdGVtLXVpLHNhbnMtc2VyaWY7JzsKICAgICAgdmFyIGhlYWQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgaGVhZC5zdHlsZS5jc3NUZXh0ID0gJ2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjhweDttYXJnaW4tYm90dG9tOjZweDsnOwogICAgICB2YXIgZG90ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3BhbicpOyBkb3QudGV4dENvbnRlbnQgPSAn4pyFJzsKICAgICAgdmFyIHQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdiJyk7CiAgICAgIHQudGV4dENvbnRlbnQgPSB0aXRsZSB8fCAnU3VjY2Vzcyc7CiAgICAgIHQuc3R5bGUuY3NzVGV4dCA9ICdmb250LXNpemU6MTNweDtjb2xvcjojNmQ1Y2UwO2xldHRlci1zcGFjaW5nOi4zcHg7JzsKICAgICAgdmFyIGNsb3NlID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3BhbicpOwogICAgICBjbG9zZS50ZXh0Q29udGVudCA9ICfinJUnOwogICAgICBjbG9zZS5zdHlsZS5jc3NUZXh0ID0gJ21hcmdpbi1sZWZ0OmF1dG87Y3Vyc29yOnBvaW50ZXI7Y29sb3I6IzlhYTBjODtmb250LXNpemU6MTNweDtwYWRkaW5nOjAgNHB4Oyc7CiAgICAgIGNsb3NlLm9uY2xpY2sgPSBmdW5jdGlvbiAoKSB7IGNhcmQucmVtb3ZlKCk7IH07CiAgICAgIGhlYWQuYXBwZW5kQ2hpbGQoZG90KTsgaGVhZC5hcHBlbmRDaGlsZCh0KTsgaGVhZC5hcHBlbmRDaGlsZChjbG9zZSk7CiAgICAgIGNhcmQuYXBwZW5kQ2hpbGQoaGVhZCk7CiAgICAgIChsaW5lcyB8fCBbXSkuZm9yRWFjaChmdW5jdGlvbiAobG4sIGlkeCkgewogICAgICAgIHZhciByb3cgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICByb3cuc3R5bGUuY3NzVGV4dCA9ICdmb250LXNpemU6MTEuNXB4O2NvbG9yOiM0YTRmNzg7bGluZS1oZWlnaHQ6MS41NTttYXJnaW4tdG9wOjJweDsnOwogICAgICAgIHJvdy50ZXh0Q29udGVudCA9IChpZHggKyAxKSArICcuICcgKyBsbjsKICAgICAgICBjYXJkLmFwcGVuZENoaWxkKHJvdyk7CiAgICAgIH0pOwogICAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKGNhcmQpOwogICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uICgpIHsgaWYgKGNhcmQucGFyZW50Tm9kZSkgY2FyZC5yZW1vdmUoKTsgfSwgNzAwMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBsZXQgX21haW5TdWNjZXNzU2hvd24gPSBmYWxzZTsKICBmdW5jdGlvbiBzaG93TWFpblN1Y2Nlc3NPbmNlKCkgewogICAgdHJ5IHsKICAgICAgaWYgKF9tYWluU3VjY2Vzc1Nob3duIHx8IF9zTFMuZ2V0KExTX01BSU5fT0spKSByZXR1cm47CiAgICAgIF9tYWluU3VjY2Vzc1Nob3duID0gdHJ1ZTsKICAgICAgdHJ5IHsgX3NMUy5zZXQoTFNfTUFJTl9PSywgJzEnKTsgfSBjYXRjaCAoXykge30KICAgICAgc2V0VGltZW91dChmdW5jdGlvbiAoKSB7CiAgICAgICAgdHJ5IHsgY29uc3QgbG9hZGluZyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zaGVsbC1jaGlwJyk7IGlmIChsb2FkaW5nKSBsb2FkaW5nLnJlbW92ZSgpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIGNvbnN0IG9sZCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tYWluLXN1Y2Nlc3MtY2hpcCcpOwogICAgICAgIGlmIChvbGQpIG9sZC5yZW1vdmUoKTsKICAgICAgICBjb25zdCBjaGlwID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgY2hpcC5pZCA9ICd0bC1tYWluLXN1Y2Nlc3MtY2hpcCc7CiAgICAgICAgY2hpcC50ZXh0Q29udGVudCA9ICdNYWluIFN1Y2Nlc3MnOwogICAgICAgIGNoaXAuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDtib3R0b206MTRweDtsZWZ0OjUwJTt0cmFuc2Zvcm06dHJhbnNsYXRlWCgtNTAlKTt6LWluZGV4OjIxNDc0ODM2NDU7YmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuOTUpO2NvbG9yOiM2ZDVjZTA7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NjAwO3BhZGRpbmc6OHB4IDE0cHg7Ym9yZGVyLXJhZGl1czoyMHB4O2JvcmRlcjoxcHggc29saWQgcmdiYSgxMjQsMTA4LDI0MCwwLjM1KTtib3gtc2hhZG93OjAgNnB4IDIwcHggcmdiYSgxMDksOTIsMjI0LDAuMTgpO21heC13aWR0aDo5MHZ3O3RleHQtYWxpZ246Y2VudGVyOyc7CiAgICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChjaGlwKTsKICAgICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uICgpIHsgaWYgKGNoaXAucGFyZW50Tm9kZSkgY2hpcC5yZW1vdmUoKTsgfSwgNTAwMCk7CiAgICAgIH0sIDM1MCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBsZXQgX2xvZ29NZW1vID0gbnVsbDsgLy8gW25vLWNhY2hlXSBsb2dvIG7DunQgdHLDsm4gY2jhu4kgdHJvbmcgUkFNIHBoacOqbiBsw6BtIHZp4buHYwogIGZ1bmN0aW9uIF9sc0xvZ29DYWNoZSgpIHsgcmV0dXJuIF9sb2dvTWVtbzsgfQogIGZ1bmN0aW9uIF9sc0xvZ29DYWNoZVNldChvYmopIHsgX2xvZ29NZW1vID0gb2JqOyB9CiAgZnVuY3Rpb24gX2xzTG9nb0NhY2hlRGVsKCkgeyBfbG9nb01lbW8gPSBudWxsOyB9CiAgYXN5bmMgZnVuY3Rpb24gX2xvZ29BZXNLZXkoKSB7CiAgICBjb25zdCBkID0gYXdhaXQgY3J5cHRvLnN1YnRsZS5kaWdlc3QoJ1NIQS0yNTYnLCBuZXcgVGV4dEVuY29kZXIoKS5lbmNvZGUoU3RyaW5nKEFQSV9TRUNSRVQgfHwgJycpICsgJzpnb2Rtb2RlOmxvZ286djEnKSk7CiAgICByZXR1cm4gY3J5cHRvLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGQsIHsgbmFtZTogJ0FFUy1HQ00nIH0sIGZhbHNlLCBbJ2RlY3J5cHQnXSk7CiAgfQogIGZ1bmN0aW9uIF9iNjR1cmxCeXRlcyh4KSB7CiAgICBjb25zdCBiaW4gPSBhdG9iKFN0cmluZyh4IHx8ICcnKS5yZXBsYWNlKC8tL2csICcrJykucmVwbGFjZSgvXy9nLCAnLycpKTsKICAgIGNvbnN0IGEgPSBuZXcgVWludDhBcnJheShiaW4ubGVuZ3RoKTsKICAgIGZvciAodmFyIGkgPSAwOyBpIDwgYmluLmxlbmd0aDsgaSsrKSBhW2ldID0gYmluLmNoYXJDb2RlQXQoaSk7CiAgICByZXR1cm4gYTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2xvZ29EZWMoaikgewogICAgY29uc3Qga2V5ID0gYXdhaXQgX2xvZ29BZXNLZXkoKTsKICAgIGNvbnN0IGl2ID0gX2I2NHVybEJ5dGVzKGouaXYpOwogICAgY29uc3QgY3QgPSBfYjY0dXJsQnl0ZXMoai5jdCk7CiAgICBjb25zdCB0YWcgPSBfYjY0dXJsQnl0ZXMoai50YWcpOwogICAgY29uc3QgY29tYmluZWQgPSBuZXcgVWludDhBcnJheShjdC5sZW5ndGggKyB0YWcubGVuZ3RoKTsKICAgIGNvbWJpbmVkLnNldChjdCk7IGNvbWJpbmVkLnNldCh0YWcsIGN0Lmxlbmd0aCk7CiAgICBjb25zdCBwdCA9IGF3YWl0IGNyeXB0by5zdWJ0bGUuZGVjcnlwdCh7IG5hbWU6ICdBRVMtR0NNJywgaXY6IGl2IH0sIGtleSwgY29tYmluZWQpOwogICAgcmV0dXJuIG5ldyBUZXh0RGVjb2RlcigpLmRlY29kZShwdCk7CiAgfQogIGZ1bmN0aW9uIF9hcHBseUxvZ29Ub0J0bihkYXRhVXJsKSB7CiAgICBjb25zdCBmYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgaWYgKCFmYiB8fCAhZGF0YVVybCkgcmV0dXJuOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZEltYWdlID0gJ3VybCgiJyArIGRhdGFVcmwgKyAnIiknOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZFNpemUgPSAnNzQlIDc0JSc7CiAgICBmYi5zdHlsZS5iYWNrZ3JvdW5kUG9zaXRpb24gPSAnY2VudGVyJzsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRSZXBlYXQgPSAnbm8tcmVwZWF0JzsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICcjZmZmZmZmJzsKICAgIGZiLnN0eWxlLmNvbG9yID0gJ3RyYW5zcGFyZW50JzsKICAgIGZiLnRleHRDb250ZW50ID0gJyc7CiAgfQogIGZ1bmN0aW9uIF9yZXN0b3JlRGVmYXVsdExvZ29CdG4oKSB7CiAgICBjb25zdCBmYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgaWYgKCFmYikgcmV0dXJuOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZEltYWdlID0gJyc7CiAgICBmYi5zdHlsZS5iYWNrZ3JvdW5kU2l6ZSA9ICcnOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJyc7CiAgICBmYi5zdHlsZS5jb2xvciA9ICcnOwogICAgZmIudGV4dENvbnRlbnQgPSAn4pqhJzsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2xvYWRGbG9hdExvZ28oKSB7CiAgICBsZXQgYmFkVHJhbnNwb3J0ID0gZmFsc2U7CiAgICB0cnkgewogICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgIGNvbnN0IHIgPSBhd2FpdCBmZXRjaChTRVJWRVJfQkFTRSArIHByZWZpeCArICcvbG9nbycsIHsgY3JlZGVudGlhbHM6ICdvbWl0JywgY2FjaGU6ICduby1zdG9yZScgfSk7CiAgICAgIGlmICghciB8fCAhci5vaykgdGhyb3cgbmV3IEVycm9yKCdIVFRQICcgKyAociAmJiByLnN0YXR1cykpOwogICAgICBjb25zdCBqID0gYXdhaXQgci5qc29uKCk7CiAgICAgIGlmIChqICYmIGouc3VjY2VzcyAmJiBqLml2ICYmIGouY3QgJiYgai50YWcpIHsKICAgICAgICBsZXQgZGF0YVVybCA9ICcnOwogICAgICAgIHRyeSB7IGRhdGFVcmwgPSBhd2FpdCBfbG9nb0RlYyhqKTsgfSBjYXRjaCAoXykgeyBiYWRUcmFuc3BvcnQgPSB0cnVlOyB9CiAgICAgICAgaWYgKGJhZFRyYW5zcG9ydCB8fCAhL15kYXRhOmltYWdlXC8vLnRlc3QoZGF0YVVybCkpIHsKICAgICAgICAgIGNvbnN0IGUgPSBuZXcgRXJyb3IoJ2JhZF9sb2dvX3RyYW5zcG9ydCcpOyBlLmJhZFRyYW5zcG9ydCA9IHRydWU7IHRocm93IGU7CiAgICAgICAgfQogICAgICAgIGNvbnN0IG9sZCA9IF9sc0xvZ29DYWNoZSgpOwogICAgICAgIGlmICghb2xkIHx8IG9sZC51cGRhdGVkQXQgIT09IChqLnVwZGF0ZWRBdCB8fCAwKSB8fCBvbGQuZGF0YVVybCAhPT0gZGF0YVVybCkgewogICAgICAgICAgX2xzTG9nb0NhY2hlU2V0KHsgZGF0YVVybDogZGF0YVVybCwgdXBkYXRlZEF0OiBqLnVwZGF0ZWRBdCB8fCBEYXRlLm5vdygpLCBtaW1lOiBqLm1pbWUgfHwgJycsIHRzOiBqLnRzIHx8IDAgfSk7CiAgICAgICAgfQogICAgICAgIF9hcHBseUxvZ29Ub0J0bihkYXRhVXJsKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgdGhyb3cgbmV3IEVycm9yKCdzZXJ2ZXJfbG9nb19lbXB0eScpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBpZiAoZSAmJiBlLmJhZFRyYW5zcG9ydCkgeyBfbHNMb2dvQ2FjaGVEZWwoKTsgcmV0dXJuOyB9CiAgICAgIGNvbnN0IGNhY2hlZCA9IF9sc0xvZ29DYWNoZSgpOwogICAgICBpZiAoY2FjaGVkICYmIGNhY2hlZC5kYXRhVXJsKSBfYXBwbHlMb2dvVG9CdG4oY2FjaGVkLmRhdGFVcmwpOwogICAgfQogIH0KICBmdW5jdGlvbiBfc3RhcnRMb2dvV2F0Y2hlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNhY2hlZCA9IF9sc0xvZ29DYWNoZSgpOwogICAgICBjb25zdCBhcHBseUNhY2hlZCA9IGZ1bmN0aW9uICgpIHsKICAgICAgICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZsb2F0QnRuJykpIHsKICAgICAgICAgIGlmIChjYWNoZWQgJiYgY2FjaGVkLmRhdGFVcmwpIF9hcHBseUxvZ29Ub0J0bihjYWNoZWQuZGF0YVVybCk7CiAgICAgICAgfSBlbHNlIGlmICghX2xvZ29XYXRjaGVyT24pIHsKICAgICAgICAgIHNldFRpbWVvdXQoYXBwbHlDYWNoZWQsIDMwMCk7CiAgICAgICAgfQogICAgICB9OwogICAgICBhcHBseUNhY2hlZCgpOwogICAgICBpZiAoX2xvZ29XYXRjaGVyT24pIHJldHVybjsKICAgICAgX2xvZ29XYXRjaGVyT24gPSB0cnVlOwogICAgICBfbG9hZEZsb2F0TG9nbygpOwogICAgICBzZXRJbnRlcnZhbChmdW5jdGlvbiAoKSB7IF9sb2FkRmxvYXRMb2dvKCk7IH0sIDQ1MDAwKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGxldCBfc3VwQ2FjaGUgPSB7IHN0YXJzOiBudWxsLCBjb2luczogbnVsbCB9OwogIGFzeW5jIGZ1bmN0aW9uIF9zdXBwb3J0QmFzZSgpIHsKICAgIHJldHVybiB7CiAgICAgIGtleTogQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKSB8fCAnJywKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBvbG1fdXNlcjogKHR5cGVvZiBnZXRPbG1Vc2VybmFtZSA9PT0gJ2Z1bmN0aW9uJyA/IGdldE9sbVVzZXJuYW1lKCkgOiAnJykgfHwgJycKICAgIH07CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9sb2FkU3VwcG9ydFN0YXRzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYiA9IGF3YWl0IF9zdXBwb3J0QmFzZSgpOwogICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvc3VwcG9ydC9zdGF0cycsIE9iamVjdC5hc3NpZ24oe30sIGIsIHsgYWN0aW9uOiAnZ2V0JyB9KSk7CiAgICAgIGlmIChyICYmIHIuc3VjY2VzcykgewogICAgICAgIF9zdXBDYWNoZSA9IHsgc3RhcnM6IChyLnN0YXJzID09IG51bGwgPyBudWxsIDogci5zdGFycyksIGNvaW5zOiAoci5jb2lucyA9PSBudWxsID8gbnVsbCA6IHIuY29pbnMpIH07CiAgICAgICAgY29uc3Qgc1ZhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtc3RhcnMtdmFsJyk7CiAgICAgICAgY29uc3QgY1ZhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtY29pbnMtdmFsJyk7CiAgICAgICAgaWYgKHNWYWwpIHNWYWwudGV4dENvbnRlbnQgPSAn4q2QIEhp4buHbiB04bqhaTogJyArIChyLnN0YXJzID09IG51bGwgPyAn4oCUJyA6IHIuc3RhcnMpICsgJyBzYW8nOwogICAgICAgIGlmIChjVmFsKSBjVmFsLnRleHRDb250ZW50ID0gJ/CfqpkgSGnhu4duIHThuqFpOiAnICsgKHIuY29pbnMgPT0gbnVsbCA/ICfigJQnIDogci5jb2lucykgKyAnIHh1JzsKICAgICAgICBjb25zdCBzaSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtc3RhcnMnKTsKICAgICAgICBjb25zdCBjaSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtY29pbnMnKTsKICAgICAgICBpZiAoc2kgJiYgci5zdGFycyAhPSBudWxsKSBzaS52YWx1ZSA9IHIuc3RhcnM7CiAgICAgICAgaWYgKGNpICYmIHIuY29pbnMgIT0gbnVsbCkgY2kudmFsdWUgPSByLmNvaW5zOwogICAgICB9CiAgICB9IGNhdGNoIChlKSB7CiAgICAgIGFkZExvZygn4pqg77iPIEtow7RuZyB04bqjaSDEkcaw4bujYyBTYW8vWHU6ICcgKyAoZSAmJiBlLm1lc3NhZ2UgfHwgJycpLCAnd2FybicpOwogICAgfQogIH0KICBjb25zdCBfb3ZNZW1vID0geyBzdGFyczogbnVsbCwgY29pbnM6IG51bGwgfTsgLy8gW25vLWNhY2hlXSBTYW8vWHUgaGnhu4NuIHRo4buLIOG6o28gY2jhu4kgdHJvbmcgcGhpw6puCiAgbGV0IF9vdk9ic2VydmVyID0gbnVsbDsKICBmdW5jdGlvbiBfb3ZOdW0odikgeyBjb25zdCBuID0gcGFyc2VJbnQodiwgMTApOyByZXR1cm4gaXNGaW5pdGUobikgJiYgbiA+PSAwID8gbiA6IG51bGw7IH0KICBmdW5jdGlvbiBfcGF0Y2hCYXJlTnVtYmVyKGljb25SZSwgdmFsKSB7CiAgICB0cnkgewogICAgICBjb25zdCBob3N0cyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ1tjbGFzcyo9InN0YXIiIGldLFtjbGFzcyo9InNhbyIgaV0sW2NsYXNzKj0iY29pbiIgaV0sW2NsYXNzKj0ieHUiIGldLFtjbGFzcyo9InBvaW50IiBpXSxbY2xhc3MqPSJnZW0iIGldLFtjbGFzcyo9InJld2FyZCIgaV0nKTsKICAgICAgaG9zdHMuZm9yRWFjaChmdW5jdGlvbiAoaG9zdCkgewogICAgICAgIGNvbnN0IHNjb3BlID0gaG9zdC5wYXJlbnRFbGVtZW50IHx8IGhvc3Q7CiAgICAgICAgc2NvcGUucXVlcnlTZWxlY3RvckFsbCgnc3BhbixkaXYsc3Ryb25nLGIsZW0scCcpLmZvckVhY2goZnVuY3Rpb24gKGVsKSB7CiAgICAgICAgICBpZiAoZWwuY2hpbGRyZW4gJiYgZWwuY2hpbGRyZW4ubGVuZ3RoKSByZXR1cm47CiAgICAgICAgICBjb25zdCB0ID0gKGVsLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7CiAgICAgICAgICBpZiAoL15bXGRdW1xkLixcc10qJC8udGVzdCh0KSkgZWwudGV4dENvbnRlbnQgPSB2YWwudG9Mb2NhbGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdzcGFuLGRpdixzdHJvbmcsYixlbScpLmZvckVhY2goZnVuY3Rpb24gKGVsKSB7CiAgICAgICAgaWYgKGVsLmNoaWxkcmVuICYmIGVsLmNoaWxkcmVuLmxlbmd0aCkgcmV0dXJuOwogICAgICAgIGlmICghaWNvblJlLnRlc3QoZWwudGV4dENvbnRlbnQgfHwgJycpKSByZXR1cm47CiAgICAgICAgY29uc3Qgc2NvcGUgPSBlbC5wYXJlbnRFbGVtZW50IHx8IGVsOwogICAgICAgIHNjb3BlLnF1ZXJ5U2VsZWN0b3JBbGwoJ3NwYW4sZGl2LHN0cm9uZyxiLGVtJykuZm9yRWFjaChmdW5jdGlvbiAobikgewogICAgICAgICAgaWYgKG4gPT09IGVsKSByZXR1cm47CiAgICAgICAgICBpZiAobi5jaGlsZHJlbiAmJiBuLmNoaWxkcmVuLmxlbmd0aCkgcmV0dXJuOwogICAgICAgICAgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7CiAgICAgICAgICBpZiAoL15bXGRdW1xkLixcc10qJC8udGVzdCh0KSkgbi50ZXh0Q29udGVudCA9IHZhbC50b0xvY2FsZVN0cmluZygndmktVk4nKTsKICAgICAgICB9KTsKICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc2Nhbk9sbVN0YXRzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgc3RhcnMgPSBfb3ZOdW0oX292TWVtby5zdGFycyk7CiAgICAgIGNvbnN0IGNvaW5zID0gX292TnVtKF9vdk1lbW8uY29pbnMpOwogICAgICBpZiAoc3RhcnMgPT0gbnVsbCAmJiBjb2lucyA9PSBudWxsKSByZXR1cm47CiAgICAgIGNvbnN0IHJlWHUgPSAvKF58XHMpKFtcZF1bXGQuLFxzXSopXHMqKHh1fGNvaW58Y29pbnMpXHMqKCR8Wy4sITopXSkvaTsKICAgICAgY29uc3QgcmVTdGFyID0gLyhefFxzKShbXGRdW1xkLixcc10qKVxzKihzYW98c3RhcnxzdGFyc3zirZB84piFKVxzKigkfFsuLCE6KV0pL2k7CiAgICAgIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ3NwYW4sIGRpdiwgcCwgc3Ryb25nLCBlbSwgYiwgbGknKS5mb3JFYWNoKGZ1bmN0aW9uIChlbCkgewogICAgICAgIGlmIChlbC5jaGlsZHJlbiAmJiBlbC5jaGlsZHJlbi5sZW5ndGgpIHJldHVybjsKICAgICAgICBjb25zdCB0eHQgPSAoZWwudGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKTsKICAgICAgICBpZiAoIXR4dCB8fCB0eHQubGVuZ3RoID4gMjYpIHJldHVybjsKICAgICAgICBpZiAoY29pbnMgIT0gbnVsbCAmJiByZVh1LnRlc3QodHh0KSkgewogICAgICAgICAgZWwudGV4dENvbnRlbnQgPSB0eHQucmVwbGFjZShyZVh1LCBmdW5jdGlvbiAobSwgcHJlLCBudW0sIHVuaXQpIHsgcmV0dXJuIHByZSArIGNvaW5zLnRvTG9jYWxlU3RyaW5nKCd2aS1WTicpICsgJyAnICsgdW5pdDsgfSk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGlmIChzdGFycyAhPSBudWxsICYmIHJlU3Rhci50ZXN0KHR4dCkpIHsKICAgICAgICAgIGVsLnRleHRDb250ZW50ID0gdHh0LnJlcGxhY2UocmVTdGFyLCBmdW5jdGlvbiAobSwgcHJlLCBudW0sIHVuaXQpIHsgcmV0dXJuIHByZSArIHN0YXJzLnRvTG9jYWxlU3RyaW5nKCd2aS1WTicpICsgJyAnICsgdW5pdDsgfSk7CiAgICAgICAgfQogICAgICB9KTsKICAgICAgaWYgKHN0YXJzICE9IG51bGwpIF9wYXRjaEJhcmVOdW1iZXIoL3N0YXJ8c2FvfOKtkHzimIUvaSwgc3RhcnMpOwogICAgICBpZiAoY29pbnMgIT0gbnVsbCkgX3BhdGNoQmFyZU51bWJlcigvXGJ4dVxifGNvaW588J+qmXzwn5KwL2ksIGNvaW5zKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9zdGFydE9sbVN0YXRPYnNlcnZlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGhhcyA9IF9vdk51bShfb3ZNZW1vLnN0YXJzKSAhPSBudWxsIHx8IF9vdk51bShfb3ZNZW1vLmNvaW5zKSAhPSBudWxsOwogICAgICBpZiAoIWhhcyB8fCBfc3RhdFdhdGNoZXJPbikgcmV0dXJuOwogICAgICBfc3RhdFdhdGNoZXJPbiA9IHRydWU7CiAgICAgIF9vdk9ic2VydmVyID0gbmV3IE11dGF0aW9uT2JzZXJ2ZXIoZnVuY3Rpb24gKCkgeyBzZXRUaW1lb3V0KF9zY2FuT2xtU3RhdHMsIDYwMCk7IH0pOwogICAgICBfb3ZPYnNlcnZlci5vYnNlcnZlKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50LCB7IGNoaWxkTGlzdDogdHJ1ZSwgc3VidHJlZTogdHJ1ZSwgY2hhcmFjdGVyRGF0YTogdHJ1ZSB9KTsKICAgICAgX3NjYW5PbG1TdGF0cygpOwogICAgICBzZXRJbnRlcnZhbChfc2Nhbk9sbVN0YXRzLCAxNTAwMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfYXBwbHlPbG1TdGF0T3ZlcnJpZGUoa2luZCwgdmFsKSB7CiAgICB0cnkgewogICAgICBpZiAoa2luZCA9PT0gJ3N0YXJzJykgeyBfb3ZNZW1vLnN0YXJzID0gdmFsID09IG51bGwgPyBudWxsIDogU3RyaW5nKHZhbCk7IH0KICAgICAgaWYgKGtpbmQgPT09ICdjb2lucycpIHsgX292TWVtby5jb2lucyA9IHZhbCA9PSBudWxsID8gbnVsbCA6IFN0cmluZyh2YWwpOyB9CiAgICAgIGlmICh2YWwgPT0gbnVsbCkgeyBfc2Nhbk9sbVN0YXRzKCk7IHJldHVybjsgfQogICAgICBfc3RhcnRPbG1TdGF0T2JzZXJ2ZXIoKTsKICAgICAgX3NjYW5PbG1TdGF0cygpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgYXN5bmMgZnVuY3Rpb24gX3NhdmVTdXBwb3J0KGtpbmQpIHsKICAgIGNvbnN0IGlucCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGtpbmQgPT09ICdzdGFycycgPyAndGwtc3VwLXN0YXJzJyA6ICd0bC1zdXAtY29pbnMnKTsKICAgIGNvbnN0IHZhbCA9IGlucCA/IHBhcnNlSW50KGlucC52YWx1ZSwgMTApIDogTmFOOwogICAgaWYgKCFpc0Zpbml0ZSh2YWwpIHx8IHZhbCA8IDApIHsgYWRkTG9nKCfimqDvuI8gTmjhuq1wIHPhu5EgJyArIChraW5kID09PSAnc3RhcnMnID8gJ3NhbycgOiAneHUnKSArICcgaOG7o3AgbOG7hyAo4omlIDApLicsICd3YXJuJyk7IHJldHVybjsgfQogICAgdHJ5IHsKICAgICAgY29uc3QgYiA9IGF3YWl0IF9zdXBwb3J0QmFzZSgpOwogICAgICBjb25zdCBwYXlsb2FkID0gT2JqZWN0LmFzc2lnbih7fSwgYiwgeyBhY3Rpb246ICdzZXQnIH0pOwogICAgICBwYXlsb2FkW2tpbmRdID0gdmFsOwogICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvc3VwcG9ydC9zdGF0cycsIHBheWxvYWQpOwogICAgICBpZiAociAmJiByLnN1Y2Nlc3MpIHsKICAgICAgICBhZGRMb2coJ+KchSDEkMOjIGzGsHUgJyArIChraW5kID09PSAnc3RhcnMnID8gJ1NhbycgOiAnWHUnKSArICc6ICcgKyB2YWwsICdvaycpOwogICAgICAgIF9hcHBseU9sbVN0YXRPdmVycmlkZShraW5kLCB2YWwpOwogICAgICAgIGFkZExvZygn8J+Rge+4jyDEkMOjIGhp4buDbiB0aOG7iyDhuqNvICcgKyAoa2luZCA9PT0gJ3N0YXJzJyA/ICdTYW8nIDogJ1h1JykgKyAnID0gJyArIHZhbCArICcgdHLDqm4gZ2lhbyBkaeG7h24gT0xNIChjaOG7iSDEkeG7lWkgaGnhu4NuIHRo4buLLCBraMO0bmcgxJHhu5VpIGThu68gbGnhu4d1IHRo4bqtdCkuJywgJ2luZm8nKTsKICAgICAgICBfbG9hZFN1cHBvcnRTdGF0cygpOwogICAgICB9CiAgICAgIGVsc2UgYWRkTG9nKCfinYwgJyArICgociAmJiByLm1lc3NhZ2UpIHx8ICdMxrB1IHRo4bqldCBi4bqhaScpLCAnZXJyJyk7CiAgICB9IGNhdGNoIChlKSB7IGFkZExvZygn4p2MIEzhu5dpIG3huqFuZzogJyArIChlICYmIGUubWVzc2FnZSB8fCAnJyksICdlcnInKTsgfQogIH0KCiAgZnVuY3Rpb24gX2lzQ2xhc3NMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24uaHJlZiB8fCAnJykuaW5kZXhPZignbG9wLWhvYy1jdWEtdG9pJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2lzSG9tZXdvcmtMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24ucGF0aG5hbWUgfHwgJycpID09PSAnL2JhaS10YXAtZHVvYy1naWFvJyB8fAogICAgICAgICAgICAgU3RyaW5nKGxvY2F0aW9uLmhyZWYgfHwgJycpLmluZGV4T2YoJ2JhaS10YXAtZHVvYy1naWFvJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2FjY291bnRQYWdlKCkgewogICAgdHJ5IHsgcmV0dXJuIF9pc0NsYXNzTGlzdFBhZ2UoKSB8fCBfaXNIb21ld29ya0xpc3RQYWdlKCk7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGZ1bmN0aW9uIF9yZW1vdmVPbG1Mb2dSb3dzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvZ2JveCcpOwogICAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgICBib3gucXVlcnlTZWxlY3RvckFsbCgnLnRsLWxvZycpLmZvckVhY2gobiA9PiB7CiAgICAgICAgaWYgKG4uZ2V0QXR0cmlidXRlICYmIG4uZ2V0QXR0cmlidXRlKCdkYXRhLW9sbS1yb3cnKSA9PT0gJzEnKSB7IG4ucmVtb3ZlKCk7IHJldHVybjsgfQogICAgICAgIGlmICgvVMOgaSBraG/huqNuIE9MTS9pLnRlc3Qobi50ZXh0Q29udGVudCB8fCAnJykpIG4ucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2Vuc3VyZU9sbUxvZyh1KSB7CiAgICB0cnkgewogICAgICBjb25zdCBib3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9nYm94Jyk7CiAgICAgIGlmICghYm94KSByZXR1cm47CiAgICAgIGJveC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtbG9nW2RhdGEtb2xtLXJvdz0iMSJdJykuZm9yRWFjaChuID0+IG4ucmVtb3ZlKCkpOwogICAgICBpZiAoIXUgfHwgdSA9PT0gJ0tob25nWGFjRGluaCcpIHJldHVybjsKICAgICAgY29uc3QgZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBkLmNsYXNzTmFtZSA9ICd0bC1sb2cgaW5mbyc7CiAgICAgIGQuc2V0QXR0cmlidXRlKCdkYXRhLW9sbS1yb3cnLCAnMScpOwogICAgICBjb25zdCB0aW1lID0gKG5ldyBEYXRlKS50b0xvY2FsZVRpbWVTdHJpbmcoJ3ZpLVZOJywgeyBob3VyOiAnMi1kaWdpdCcsIG1pbnV0ZTogJzItZGlnaXQnLCBzZWNvbmQ6ICcyLWRpZ2l0JyB9KTsKICAgICAgZC5pbm5lckhUTUwgPSBgWyR7dGltZX1dIPCfkaQgVMOgaSBraG/huqNuIE9MTTogJHt1fWA7CiAgICAgIGJveC5hcHBlbmRDaGlsZChkKTsKICAgICAgYm94LnNjcm9sbFRvcCA9IGJveC5zY3JvbGxIZWlnaHQ7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfcmVmcmVzaE9sbUFjY291bnQoZm9yY2UpIHsKICAgIHRyeSB7CiAgICAgIGxldCB1ID0gZ2V0T2xtVXNlcm5hbWUoKTsKICAgICAgaWYgKHUgPT09ICdLaG9uZ1hhY0RpbmgnKSB1ID0gJyc7CiAgICAgIGlmICh1ID09PSBfbGFzdE9sbVVzZXIgJiYgIWZvcmNlKSByZXR1cm47CiAgICAgIF9sYXN0T2xtVXNlciA9IHU7CiAgICAgIGlmICh1KSB7IHRyeSB7IFNFU1NJT04ubWV0YS51c2VybmFtZSA9IHU7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgaWYgKF9hY2NvdW50UGFnZSgpKSBfZW5zdXJlT2xtTG9nKHUpOyBlbHNlIF9yZW1vdmVPbG1Mb2dSb3dzKCk7CiAgICAgIGlmICh1ICYmIENVUlJFTlRfS0VZKSB7CiAgICAgICAgZ21Qb3N0KCcvdmVyaWZ5JywgeyBrZXk6IENVUlJFTlRfS0VZLCBod2lkOiBnZXRIV0lEKCksIG9sbV91c2VyOiB1IH0pLnRoZW4ociA9PiB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSAociAmJiAoci5vbG1fdXNlciB8fCByLm9sbV9hY2NvdW50KSkgfHwgJyc7CiAgICAgICAgICBpZiAoc2VydmVyT2xtICYmIHUgJiYgU3RyaW5nKHNlcnZlck9sbSkudG9Mb3dlckNhc2UoKSAhPT0gU3RyaW5nKHUpLnRvTG93ZXJDYXNlKCkpIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgdSk7CiAgICAgICAgfSkuY2F0Y2goKCkgPT4ge30pOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBidWlsZExvY2tTY3JlZW4ocmVhc29uKSB7CiAgICB0cnkgewogICAgICBfYmFuU3RhdGUuYWN0aXZlID0gZmFsc2U7CiAgICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfaGVhcnRiZWF0VGltZXIpOyBfaGVhcnRiZWF0VGltZXIgPSBudWxsOyB9CiAgICAgIGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBpZiAoIWRvY3VtZW50LmJvZHkpIHsgc2V0VGltZW91dCgoKSA9PiBidWlsZExvY2tTY3JlZW4ocmVhc29uKSwgMTgwKTsgcmV0dXJuOyB9CiAgICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNvbm4tb3ZlcmxheScpKSByZXR1cm47CiAgICBsZXQgbG9ja1N0eWxlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvY2stc3R5bGUnKTsKICAgIGlmICghbG9ja1N0eWxlKSB7CiAgICAgIGxvY2tTdHlsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICAgIGxvY2tTdHlsZS5pZCA9ICd0bC1sb2NrLXN0eWxlJzsKICAgICAgZG9jdW1lbnQuaGVhZC5hcHBlbmRDaGlsZChsb2NrU3R5bGUpOwogICAgfQogICAgbG9ja1N0eWxlLnRleHRDb250ZW50ID0gZ2V0TG9ja1NjcmVlblN0eWxlcygpOwogICAgY29uc3Qgb3ZlcmxheSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgb3ZlcmxheS5pZCA9ICd0bC1jb25uLW92ZXJsYXknOwogICAgY29uc3QgdGxGeCA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpLnBhbmVsRXh0cmEgfHwgJyc7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGAKICAgICAgICAgICAgPGRpdiBpZD0idGwtY29ubi1wYW5lbCI+CiAgICAgICAgICAgICAgICAke3RsRnh9CiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1sb2NrLWhlYWRlciI+CiAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWJyYW5kLW5hbWUiPvCfmoAgVEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gR09EIE1PREUgdjMuODwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0idGwtaGVhZGVyLXRhZyI+TUFYIFNFQ1VSRTwvc3Bhbj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtbG9jay1ib2R5Ij4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1sZWZ0LWNvbCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWxvZ28iPvCfjpM8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtbGVmdC10aXRsZSI+T0xNIEdPRCBNT0RFPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWxlZnQtc3ViIj5I4buHIHRo4buRbmcga8OtY2ggaG/huqF0PGJyPmLhuqNuIHF1eeG7gW4gdGhlbyBIV0lEPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWh3aWQiIGlkPSJ0bC1od2lkLWRpc3BsYXkiPjwvZGl2PgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXJpZ2h0LWNvbCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN1YnRpdGxlIj7wn5SQIE5I4bqsUCBMSUNFTlNFIEtFWSDEkOG7giBLw41DSCBIT+G6oFQ8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgJHtyZWFzb24gPyAnPGRpdiBjbGFzcz0idGwtd2FybmluZyI+4pqg77iPICcgKyByZWFzb24gKyAnPC9kaXY+JyA6ICcnfQogICAgICAgICAgICAgICAgICAgICAgICA8aW5wdXQgdHlwZT0idGV4dCIgY2xhc3M9InRsLWlucHV0IiBpZD0idGwta2V5LWlucHV0IgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgcGxhY2Vob2xkZXI9Ik5o4bqtcCBrZXkgYuG6o24gcXV54buBbi4uLiIgYXV0b2NvbXBsZXRlPSJvZmYiPgogICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0bC1idG4gdGwtYnRuLXVubG9jayIgaWQ9InRsLWJ0bi11bmxvY2siPvCflJMgS8ONQ0ggSE/huqBUIE5HQVk8L2J1dHRvbj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtYnRuIHRsLWJ0bi12aXAiIGlkPSJ0bC1idG4tYnV5Ij7wn5KOIE1VQSBLRVkgKExJw4pOIEjhu4YgQURNSU4pPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLWVyciI+PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWZvb3RlciI+8J+UkiBLZXkgxJHGsOG7o2Mga2nhu4NtIHRyYSDEkeG7i25oIGvhu7Mg4oCiIELhuqNvIG3huq10IHRoZW8gSFdJRDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWh3aWQtZGlzcGxheScpLnRleHRDb250ZW50ID0gYPCflJEgSFdJRDogJHtnZXRIV0lEKCl9YDsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1idG4tYnV5Jykub25jbGljayA9ICgpID0+IHdpbmRvdy5vcGVuKCdodHRwczovL3QubWUvbHVvbmd0dXllbjIwJywgJ19ibGFuaycpOwogICAgY29uc3QgYnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWJ0bi11bmxvY2snKTsKICAgIGNvbnN0IGVyckJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1lcnInKTsKICAgIGxldCB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgIGJ0bi5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewogICAgICBpZiAodmVyaWZ5aW5nKSByZXR1cm47CiAgICAgIGNvbnN0IGtleSA9IChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwta2V5LWlucHV0JykudmFsdWUgfHwgJycpLnRyaW0oKS50b1VwcGVyQ2FzZSgpOwogICAgICBpZiAoIWtleSkgewogICAgICAgIGVyckJveC50ZXh0Q29udGVudCA9ICfinYwgVnVpIGzDsm5nIG5o4bqtcCBrZXkhJzsKICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIHZlcmlmeWluZyA9IHRydWU7CiAgICAgIGJ0bi50ZXh0Q29udGVudCA9ICfij7MgxJBBTkcgWMOBQyBUSOG7sEMuLi4nOwogICAgICBidG4uZGlzYWJsZWQgPSB0cnVlOwogICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgICAgY29uc3QgcGluZ09rID0gYXdhaXQgbmV3IFByb21pc2UocmVzb2x2ZSA9PiB7CiAgICAgICAgICBfeGhyQ2FsbCh7CiAgICAgICAgICAgIG1ldGhvZDogJ0dFVCcsCiAgICAgICAgICAgIHVybDogU0VSVkVSX0JBU0UgKyBwcmVmaXggKyAnL3BpbmcnLAogICAgICAgICAgICB0aW1lb3V0OiA4ZTMsCiAgICAgICAgICAgIG9ubG9hZDogciA9PiByZXNvbHZlKHIuc3RhdHVzID09PSAyMDApLAogICAgICAgICAgICBvbmVycm9yOiAoKSA9PiByZXNvbHZlKGZhbHNlKSwKICAgICAgICAgICAgb250aW1lb3V0OiAoKSA9PiByZXNvbHZlKGZhbHNlKQogICAgICAgICAgfSk7CiAgICAgICAgfSk7CiAgICAgICAgaWYgKCFwaW5nT2spIHRocm93IG5ldyBFcnJvcignTOG7l2kga+G6v3Qgc2VydmVyIHZ1aSBsw7JuZyBrw61jaCBob+G6oXQgbOG6oWkga2V5IOG7nyBtZW51IMSRxINuZyBuaOG6rXAga2V5LiBLaeG7g20gdHJhOiAxKSBVUkwgU0VSVkVSX0JBU0UsIDIpIEFQSV9TRUNSRVQga2jhu5twIEdPRE1PREVfU0VDUkVUIHRyw6puIHNlcnZlciwgMykgxJHDoyBkZXBsb3kvcmVkZXBsb3kuJyk7CiAgICAgICAgY29uc3QgY3VycmVudE9sbSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgICAgY29uc3QgcmVzdWx0ID0gYXdhaXQgZ21Qb3N0KCcvdmVyaWZ5JywgewogICAgICAgICAga2V5OiBrZXksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBvbG1fdXNlcjogY3VycmVudE9sbQogICAgICAgIH0pOwogICAgICAgIGlmIChyZXN1bHQuc3VjY2VzcyB8fCByZXN1bHQudmFsaWQpIHsKICAgICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IHJlc3VsdC5vbG1fdXNlciB8fCByZXN1bHQub2xtX2FjY291bnQgfHwgJyc7CiAgICAgICAgICBpZiAoc2VydmVyT2xtICYmIGN1cnJlbnRPbG0gJiYgY3VycmVudE9sbSAhPT0gJ0tob25nWGFjRGluaCcpIHsKICAgICAgICAgICAgaWYgKHNlcnZlck9sbS50b0xvd2VyQ2FzZSgpICE9PSBjdXJyZW50T2xtLnRvTG93ZXJDYXNlKCkpIHsKICAgICAgICAgICAgICBlcnJCb3guaW5uZXJIVE1MID0gYPCfmqsgPGI+VMOgaSBraG/huqNuIE9MTSBraMO0bmcga2jhu5twITwvYj48YnI+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIEtleSBkw6BuaCBjaG86IDxiPiR7c2VydmVyT2xtfTwvYj48YnI+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIEhp4buHbiB04bqhaTogPGI+JHtjdXJyZW50T2xtfTwvYj48YnI+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIFZ1aSBsw7JuZyDEkcSDbmcgbmjhuq1wIMSRw7puZyB0w6BpIGtob+G6o24gT0xNIWA7CiAgICAgICAgICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICAgICAgICAgIGJ0bi50ZXh0Q29udGVudCA9ICfwn5STIEvDjUNIIEhP4bqgVCc7CiAgICAgICAgICAgICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICAgICAgdmVyaWZ5aW5nID0gZmFsc2U7CiAgICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBfc0xTLnNldChMU19LRVksIGtleSk7CiAgICAgICAgICBfc0xTLnNldChMU19UWVBFLCByZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiB8fCAnVEhVT05HJyk7CiAgICAgICAgICBfc0xTLnNldChMU19FWFAsIHJlc3VsdC5leHBpcmVzX2F0IHx8ICcnKTsKICAgICAgICAgIENVUlJFTlRfS0VZID0ga2V5OwogICAgICAgICAgS0VZX1NUQVRVUyA9IHsKICAgICAgICAgICAgdmFsaWQ6IHRydWUsCiAgICAgICAgICAgIHR5cGU6IHJlc3VsdC50eXBlIHx8IHJlc3VsdC5wbGFuLAogICAgICAgICAgICBleHBpcmVzX2F0OiByZXN1bHQuZXhwaXJlc19hdCB8fCByZXN1bHQuZXhwCiAgICAgICAgICB9OwogICAgICAgICAgaWYgKHJlc3VsdC51aV90aGVtZSkgX2FwcGx5UmVtb3RlVGhlbWUocmVzdWx0LnVpX3RoZW1lKTsKICAgICAgICAgIGNvbnN0IGtleVR5cGVMYWJlbCA9IChyZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiB8fCAnVEhVT05HJykudG9VcHBlckNhc2UoKTsKICAgICAgICAgIGNvbnN0IGlzUHJlbWl1bSA9IFsgJ1BSRU1JVU0nLCAnVklQJywgJ1VOTElNSVRFRCcgXS5pbmNsdWRlcyhrZXlUeXBlTGFiZWwpOwogICAgICAgICAgbGV0IGV4cGlyeUxpbmUgPSAnJzsKICAgICAgICAgIGNvbnN0IGV4UmF3ID0gcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cCB8fCAnJzsKICAgICAgICAgIGlmIChleFJhdykgewogICAgICAgICAgICBjb25zdCBleHBEYXRlID0gbmV3IERhdGUoZXhSYXcpOwogICAgICAgICAgICBjb25zdCBkYXlzTGVmdCA9IE1hdGguY2VpbCgoZXhwRGF0ZSAtIG5ldyBEYXRlKSAvICgxZTMgKiA2MCAqIDYwICogMjQpKTsKICAgICAgICAgICAgY29uc3QgZXhwU3RyID0gZXhwRGF0ZS50b0xvY2FsZURhdGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgICAgIGlmIChkYXlzTGVmdCA+IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+JHtleHBTdHJ9PC9iPiAoY8OybiA8Yj4ke2RheXNMZWZ0fTwvYj4gbmfDoHkpYDsgZWxzZSBpZiAoZGF5c0xlZnQgPT09IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+SMO0bSBuYXk8L2I+ICgke2V4cFN0cn0pYDsgZWxzZSBleHBpcnlMaW5lID0gYPCfk4UgSOG6v3QgaOG6oW46IDxiPiR7ZXhwU3RyfTwvYj4gPHNwYW4gc3R5bGU9ImNvbG9yOiNmZjQ0NDQ7Ij4oxJHDoyBo4bq/dCBo4bqhbik8L3NwYW4+YDsKICAgICAgICAgIH0KICAgICAgICAgIG92ZXJsYXkucmVtb3ZlKCk7CiAgICAgICAgICBpZiAoIWlzUHJlbWl1bSkgewogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinIUnLAogICAgICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgICAgIGxpbmVzOiBbIGBMb+G6oWkga2V5OiA8Yj4ke2tleVR5cGVMYWJlbH08L2I+YCwgLi4uZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIGA8c3BhbiBzdHlsZT0iY29sb3I6I2ZmYzEwNzsiPuKaoO+4jyBLZXkgdGjGsOG7nW5nOiBDaOG7qWMgbsSDbmcgIkNIVeG6qE4gQuG7iiAxMCDEkEnhu4JNIiBi4buLIHbDtCBoaeG7h3UgaG/DoS48L3NwYW4+YCwgYPCfko4gTsOibmcgY+G6pXAgbMOqbiBQUkVNSVVNIMSR4buDIGTDuW5nIMSR4bqneSDEkeG7pyB0w61uaCBuxINuZyFgIF0sCiAgICAgICAgICAgICAgb25PazogKCkgPT4gY3JlYXRlVUkodHJ1ZSkKICAgICAgICAgICAgfSk7CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5KOJywKICAgICAgICAgICAgICB0aXRsZTogJ0vDjUNIIEhP4bqgVCBUSMOATkggQ8OUTkchJywKICAgICAgICAgICAgICBsaW5lczogWyBgTG/huqFpIGtleTogPGI+JHtrZXlUeXBlTGFiZWx9PC9iPiDwn5KOYCwgLi4uZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIGDwn5STIFThuqV0IGPhuqMgdMOtbmggbsSDbmcgxJHDoyDEkcaw4bujYyBt4bufIGtob8OhIWAgXSwKICAgICAgICAgICAgICBvbk9rOiAoKSA9PiBjcmVhdGVVSSh0cnVlKQogICAgICAgICAgICB9KTsKICAgICAgICAgIH0KICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3Qgc3RhdHVzID0gcmVzdWx0Ll9odHRwU3RhdHVzOwogICAgICAgICAgbGV0IG1zZyA9IHJlc3VsdC5tZXNzYWdlIHx8IHJlc3VsdC5yZWFzb24gfHwgcmVzdWx0LmVycm9yIHx8ICcnOwogICAgICAgICAgaWYgKHN0YXR1cyA9PT0gNDA0IHx8IHJlc3VsdC5lcnJvciA9PT0gJ05vdCBmb3VuZCcpIHsKICAgICAgICAgICAgbXNnID0gJ+KdjCBUaGnhur90IGLhu4svSVAgY8OzIHRo4buDIMSRw6MgYuG7iyBraG/DoSBob+G6t2Mgc2FpIMSRxrDhu51uZyBk4bqrbiBBUEkuIEtp4buDbSB0cmEgQVBJX1NFQ1JFVCBraOG7m3Agc2VydmVyLic7CiAgICAgICAgICB9IGVsc2UgaWYgKHN0YXR1cyA9PT0gNDAzKSB7CiAgICAgICAgICAgIG1zZyA9ICfinYwgJyArIChtc2cgfHwgJ1RoaeG6v3QgYuG7iy9t4bqhbmcga2jDtG5nIGjhu6NwIGzhu4cgKG3DoXkg4bqjby9wcm94eS9WUE4vdHLDrG5oIGR1eeG7h3QgZ2nhuqMpIOKAlCBjw7MgdGjhu4MgxJHDoyBi4buLIGtob8OhIHbEqW5oIHZp4buFbiwgbGnDqm4gaOG7hyBhZG1pbi4nKTsKICAgICAgICAgIH0gZWxzZSBpZiAoIW1zZykgewogICAgICAgICAgICBtc2cgPSAn4p2MIEtleSBraMO0bmcgaOG7o3AgbOG7hyEgKEtleVZhdWx0IHThu6sgY2jhu5FpKSc7CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBtc2cgPSAn4p2MICcgKyBtc2c7CiAgICAgICAgICB9CiAgICAgICAgICB0cnkgeyBfcHVyZ2VNYWluVUkoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgIGVyckJveC50ZXh0Q29udGVudCA9IG1zZyArIChzdGF0dXMgPyBgIFtIVFRQICR7c3RhdHVzfV1gIDogJycpOwogICAgICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICAgICAgYnRuLnRleHRDb250ZW50ID0gJ/CflJMgS8ONQ0ggSE/huqBUJzsKICAgICAgICAgIGJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgdmVyaWZ5aW5nID0gZmFsc2U7CiAgICAgICAgfQogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgZXJyQm94LnRleHRDb250ZW50ID0gJ+KdjCBM4buXaSBr4bq/dCBzZXJ2ZXIgdnVpIGzDsm5nIGvDrWNoIGhv4bqhdCBs4bqhaSBrZXkg4bufIG1lbnUgxJHEg25nIG5o4bqtcCBrZXkuJzsKICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgYnRuLnRleHRDb250ZW50ID0gJ/CflJMgS8ONQ0ggSE/huqBUJzsKICAgICAgICBidG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgICAgfQogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1rZXktaW5wdXQnKS5hZGRFdmVudExpc3RlbmVyKCdrZXlkb3duJywgZSA9PiB7CiAgICAgIGlmIChlLmtleSA9PT0gJ0VudGVyJykgYnRuLmNsaWNrKCk7CiAgICB9KTsKICB9CiAgZnVuY3Rpb24gX3NldFNlcnZlck9ubGluZShvbikgewogICAgdHJ5IHsKICAgICAgY29uc3Qgd3JhcCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdnJXcmFwJyk7CiAgICAgIGNvbnN0IHN0YXR1cyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdnJTdGF0dXMnKTsKICAgICAgaWYgKCF3cmFwKSByZXR1cm47CiAgICAgIHdyYXAuc3R5bGUuZGlzcGxheSA9IG9uID8gJ2ZsZXgnIDogJ25vbmUnOwogICAgICBpZiAoc3RhdHVzKSBzdGF0dXMudGV4dENvbnRlbnQgPSBvbiA/ICdPbmxpbmUnIDogJyc7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBjcmVhdGVVSShzaG93Tm93KSB7CiAgICB0cnkgewogICAgICBjb25zdCBzdGFsZVBhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICAgIGlmIChzdGFsZVBhbmVsKSB7CiAgICAgICAgY29uc3QgaG9zdCA9IHN0YWxlUGFuZWwucGFyZW50RWxlbWVudDsKICAgICAgICBzdGFsZVBhbmVsLnJlbW92ZSgpOwogICAgICAgIGlmIChob3N0ICYmIGhvc3QgIT09IHN0YWxlUGFuZWwgJiYgIWhvc3QuY2hpbGRyZW4ubGVuZ3RoKSBob3N0LnJlbW92ZSgpOwogICAgICB9CiAgICAgIGNvbnN0IHN0YWxlRmxvYXQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgICAgaWYgKHN0YWxlRmxvYXQpIHsKICAgICAgICBjb25zdCBob3N0MiA9IHN0YWxlRmxvYXQucGFyZW50RWxlbWVudDsKICAgICAgICBzdGFsZUZsb2F0LnJlbW92ZSgpOwogICAgICAgIGlmIChob3N0MiAmJiBob3N0MiAhPT0gc3RhbGVGbG9hdCAmJiAhaG9zdDIuY2hpbGRyZW4ubGVuZ3RoKSBob3N0Mi5yZW1vdmUoKTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIGlmICghZG9jdW1lbnQuYm9keSkgeyBzZXRUaW1lb3V0KCgpID0+IGNyZWF0ZVVJKHNob3dOb3cpLCAxODApOyByZXR1cm47IH0KICAgIGxldCB1aVN0eWxlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXVpLXN0eWxlJyk7CiAgICBpZiAoIXVpU3R5bGUpIHsKICAgICAgdWlTdHlsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICAgIHVpU3R5bGUuaWQgPSAndGwtdWktc3R5bGUnOwogICAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKHVpU3R5bGUpOwogICAgfQogICAgdWlTdHlsZS50ZXh0Q29udGVudCA9IGdldE1haW5VSVN0eWxlcygpOwogICAgY29uc3Qga2V5VHlwZSA9IEtFWV9TVEFUVVMudHlwZSB8fCBfc0xTLmdldChMU19UWVBFKSB8fCAnVEhVT05HJzsKICAgIGNvbnN0IGtleVR5cGVVcCA9IGtleVR5cGUudG9VcHBlckNhc2UoKTsKICAgIGNvbnN0IGJhZGdlQ2xhc3MgPSBrZXlUeXBlVXAgPT09ICdVTkxJTUlURUQnID8gJ3RsLWJhZGdlIHVubGltaXRlZCcgOiBrZXlUeXBlVXAgPT09ICdQUkVNSVVNJyB8fCBrZXlUeXBlVXAgPT09ICdWSVAnID8gJ3RsLWJhZGdlIHZpcCcgOiAndGwtYmFkZ2UnOwogICAgY29uc3QgYmFkZ2VJY29uID0ga2V5VHlwZVVwID09PSAnVU5MSU1JVEVEJyA/ICfwn5SlIFVOTElNSVRFRCcgOiBrZXlUeXBlVXAgPT09ICdQUkVNSVVNJyB8fCBrZXlUeXBlVXAgPT09ICdWSVAnID8gJ/Cfko4gUFJFTUlVTScgOiAn8J+UkSBUSMav4bucTkcnOwogICAgY29uc3QgZXhwU3RyID0gKCgpID0+IHsKICAgICAgY29uc3QgZSA9IF9zTFMuZ2V0KExTX0VYUCk7CiAgICAgIGlmICghZSkgcmV0dXJuICcnOwogICAgICBjb25zdCBkID0gbmV3IERhdGUoZSk7CiAgICAgIHJldHVybiBpc05hTihkKSA/ICcnIDogYCAoZXhwOiAke2QudG9Mb2NhbGVEYXRlU3RyaW5nKCd2aS1WTicpfSlgOwogICAgfSkoKTsKICAgIGNvbnN0IHRoZW1lQ2FyZHNIVE1MID0gWyAnZGVmYXVsdCcsICdncmF5JywgJ3BpbmsnIF0ubWFwKHQgPT4gewogICAgICBjb25zdCB0SW5mbyA9IGdldFRoZW1lQ29sb3JzKHQpOwogICAgICBjb25zdCBpc0FjdGl2ZSA9IHQgPT09IENVUlJFTlRfVEhFTUU7CiAgICAgIHJldHVybiBgPGRpdiBjbGFzcz0idGwtdGMgJHtpc0FjdGl2ZSA/ICdhY3RpdmUnIDogJyd9IiBkYXRhLXQ9IiR7dH0iPlxuICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXRjLXByZXYiIHN0eWxlPSJiYWNrZ3JvdW5kOiR7dEluZm8ucHJldmlld0JnfTtib3JkZXI6MXB4IHNvbGlkICR7dEluZm8ucHJldmlld0JvcmRlcn07Ij5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtdGMtcHJldi1pbm5lciI+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0idGwtdGMtcHJldi10ZXh0IiBzdHlsZT0iY29sb3I6JHt0SW5mby5wcmV2aWV3VGV4dH07Ij4ke3RJbmZvLnRoZW1lTGFiZWwucmVwbGFjZSgvXlteXHNdK1xzLywgJycpLnRvVXBwZXJDYXNlKCl9PC9zcGFuPlxuICAgICAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC10Yy1sYmwiPiR7dEluZm8udGhlbWVMYWJlbH08L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICB9KS5qb2luKCcnKTsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICBjb25zdCB3cmFwID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICB3cmFwLmlubmVySFRNTCA9IGAKICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtZmxvYXRCdG4iPuKaoTwvYnV0dG9uPgogICAgICAgICAgICA8ZGl2IGlkPSJ0bC1wYW5lbCIgY2xhc3M9ImhpZGRlbiI+CiAgICAgICAgICAgICAgICAke3RjLnBhbmVsRXh0cmEgfHwgJyd9CiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1wLWhlYWRlciI+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtcC1icmFuZCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJ0bC1icmFuZC1pY29uIj7wn5qAPC9zcGFuPgogICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0idGwtcC1uYW1lIj5USEnDik4gVEFJIFTDmSBU4buYSSAvLyBHT0QgTU9ERTwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9IiR7YmFkZ2VDbGFzc30iPiR7YmFkZ2VJY29ufTwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1oZHItcmlnaHQiPgogICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1zZXR0aW5nc0J0biIgdGl0bGU9IkPDoGkgxJHhurd0IGdpYW8gZGnhu4duIj7impk8L2J1dHRvbj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWRpdmlkZXIiPjwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtY2xvc2VCdG4iPuKclTwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1zbyIgY2xhc3M9ImhpZGRlbiI+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28taGRyIj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXNvLXRpdGxlIj7impkgQ8OASSDEkOG6tlQgR0lBTyBESeG7hk48L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgICAgIDxidXR0b24gaWQ9InRsLXNvQ2xvc2UiPuKclTwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWJvZHkiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1sYmwiPvCfjqggQ2jhu41uIG3DoHUgc+G6r2MgZ2lhbyBkaeG7h248L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtdGhlbWUtY2FyZHMiPiR7dGhlbWVDYXJkc0hUTUx9PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWRpdmlkZXIiPjwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1oaW50Ij7DgXAgZOG7pW5nIG5nYXkgbOG6rXAgdOG7qWMgY2hvIHRvw6BuIGLhu5kgZ2lhbyBkaeG7h248YnI+a+G7gyBj4bqjIG3DoG4gaMOsbmggxJHEg25nIG5o4bqtcCB2w6AgdGjDtG5nIGLDoW8ga2V5PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWRpdmlkZXIiPjwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1sYmwiPvCflJEgUXXhuqNuIGzDvSBrZXk8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtY2hhbmdlLWtleSIgaWQ9InRsLWNoYW5nZUtleSI+8J+UhCDEkOG7lEkgS0VZPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWhpbnQiIHN0eWxlPSJtYXJnaW4tdG9wOjRweDsiPlhvw6Ega2V5IGhp4buHbiB04bqhaSB2w6AgcXVheSB24buBIG3DoG4gaMOsbmggxJHEg25nIG5o4bqtcDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC10YWJCYXIiPgogICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLXRhYiBhY3RpdmUiIGRhdGEtcGFuZT0iZnVuYyI+4pqhIENo4bupYyBuxINuZzwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLXRhYiIgZGF0YS1wYW5lPSJzdXBwb3J0Ij7wn5KsIEjhu5cgdHLhu6M8L2J1dHRvbj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtcGFuZSIgaWQ9InRsLXBhbmUtZnVuYyI+CiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1ib2R5Ij4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJwYW5lbC1sZWZ0Ij4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic2VjdC10aXRsZSI+4pqhIFRy4bqhbmcgdGjDoWkgaOG7hyB0aOG7kW5nPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InN0YXR1cy1yb3ciPuKchSBO4bqhcCBk4buvIGxp4buHdTombmJzcDs8c3BhbiBpZD0idGwtcWNvdW50IiBzdHlsZT0iY29sb3I6IzM0ZDM5OTtmb250LXdlaWdodDo3MDA7Ij4wPC9zcGFuPiZuYnNwO2PDonU8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic3RhdHVzLXJvdyI+8J+UjSBDaOG6vyDEkeG7mTombmJzcDs8c3BhbiBpZD0idGwtbW9kZS1kZXRlY3RlZCIgc3R5bGU9ImNvbG9yOiR7dGMuYzF9O2ZvbnQtd2VpZ2h0OjcwMDsiPlBSQUNUSUNFPC9zcGFuPjwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0dXMtcm93Ij7wn5SQIEtleTombmJzcDs8c3BhbiBzdHlsZT0iY29sb3I6I2ZiYmYyNDsiPiR7a2V5VHlwZX08L3NwYW4+JHtleHBTdHJ9PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImNvbnNvbGUtd3JhcCIgaWQ9InRsLWxvZ2JveCI+PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0icGFuZWwtcmlnaHQiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWdyb3VwIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtbGFiZWwiPuKamSBDaOG6vyDEkeG7mSB2xrDhu6N0IHLDoG88L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtcm93Ij4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0iY3RybC1yb3ctaWNvbiI+8J+Okzwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8c2VsZWN0IGlkPSJ0bC1tb2RlU2VsZWN0Ij4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0icHJhY3RpY2UiPkx1eeG7h24gVOG6rXA8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iZXhhbSIgc2VsZWN0ZWQ+S2nhu4NtIFRyYTwvb3B0aW9uPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJ2aWRlbyI+VmlkZW8gUXVpejwvb3B0aW9uPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvc2VsZWN0PgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWdyb3VwIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtbGFiZWwiPuKPsSBUaOG7nWkgZ2lhbiBsw6BtIGLDoGkgKHBow7p0KTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJjdHJsLXJvdy1pY29uIj7ij7A8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPGlucHV0IHR5cGU9Im51bWJlciIgc3RlcD0iMC4wMSIgY2xhc3M9ImdvZC1pbnB1dCIgaWQ9InRsLWdvZC10aW1lIgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBwbGFjZWhvbGRlcj0iVOG7sSByYW5kb20gMTDigJMzMCBwaMO6dCBraGkgY2jGsGEgbmjhuq1wIMK3IG5o4bqtcCB0YXkgxJHhu4MgdMO5eSBjaOG7iW5oICh2ZCAyNS4zMCA9IDI1cDMwcykiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWdyb3VwIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtbGFiZWwiPvCfjq8gxJBp4buDbSBt4bulYyB0acOqdTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJjdHJsLXJvdy1pY29uIj7irZA8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPHNlbGVjdCBpZD0idGwtZ29kLXRhcmdldC1zY29yZSI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IjciPjfEkTwvb3B0aW9uPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSI4Ij44xJE8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iOSI+OcSRPC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IjEwIiBzZWxlY3RlZD4xMMSRPC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPC9zZWxlY3Q+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InBhbmVsLWFjdGlvbiI+CiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtZmlyZUJ0biI+4pa2IENIVeG6qE4gQuG7iiAxMCDEkEnhu4JNPC9idXR0b24+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtcGFuZSBoaWRkZW4iIGlkPSJ0bC1wYW5lLXN1cHBvcnQiPgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN1cC1jYXJkIj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1sYWJlbCI+4q2QIFNhbyB0w6BpIGtob+G6o24gT0xNPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN1cC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGlucHV0IHR5cGU9Im51bWJlciIgaWQ9InRsLXN1cC1zdGFycyIgbWluPSIwIiBzdGVwPSIxIiBwbGFjZWhvbGRlcj0iVkQ6IDIxODIiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtc3VwLXNhdmUiIGlkPSJ0bC1zdXAtc3RhcnMtc2F2ZSI+8J+SviBMxrB1IFNhbzwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLXZhbCIgaWQ9InRsLXN1cC1zdGFycy12YWwiPuKtkCBDaMawYSB04bqjaeKApjwvZGl2PgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN1cC1jYXJkIj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1sYWJlbCI+8J+qmSBYdSB0w6BpIGtob+G6o24gT0xNPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN1cC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGlucHV0IHR5cGU9Im51bWJlciIgaWQ9InRsLXN1cC1jb2lucyIgbWluPSIwIiBzdGVwPSIxIiBwbGFjZWhvbGRlcj0iVkQ6IDMwIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLXN1cC1zYXZlIiBpZD0idGwtc3VwLWNvaW5zLXNhdmUiPvCfkr4gTMawdSBYdTwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLXZhbCIgaWQ9InRsLXN1cC1jb2lucy12YWwiPvCfqpkgQ2jGsGEgdOG6o2nigKY8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1oaW50IiBzdHlsZT0icGFkZGluZzowIDExcHggMTBweCI+U2FvIC8gWHUgbMawdSB0aGVvIHTDoGkga2hv4bqjbiBPTE0gxJFhbmcgxJHEg25nIG5o4bqtcDsga2hpIGLhuqVtIEzGsHUgc+G6vSBoaeG7g24gdGjhu4sg4bqjbyBz4buRIG3hu5tpIG5nYXkgdHLDqm4gaGVhZGVyIG9sbS52biAoY2jhu4kgxJHhu5VpIGdpYW8gZGnhu4duLCBraMO0bmcgxJHhu5VpIGThu68gbGnhu4d1IHRo4bqtdCkuPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLXJvdyIgc3R5bGU9Im1hcmdpbjo4cHggMTFweCAxMnB4Ij4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtc3VwLXNhdmUiIGlkPSJ0bC1zdXAtcmVzZXQiIHN0eWxlPSJiYWNrZ3JvdW5kOiR7dGMucGFuZWxJbnNldH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07Y29sb3I6JHt0Yy50ZXh0U3Ryb25nfTsiPuKGuiBYb8OhIHTDuXkgY2jhu4luaCBoaeG7g24gdGjhu4sgU2FvL1h1PC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8L2Rpdj4gICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtcC1mb290ZXIiIGNsYXNzPSJmb290ZXIiPgogICAgICAgICAgICAgICAgICAgIDxzcGFuPkdPRCBNT0RFIC8vIE1BWCBTRUNVUkU8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtc3ZyV3JhcCIgc3R5bGU9ImRpc3BsYXk6bm9uZTthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjVweDsiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1zdnJEb3QiIHN0eWxlPSJ3aWR0aDo3cHg7aGVpZ2h0OjdweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOiMzOGJkZjg7Ym94LXNoYWRvdzowIDAgOXB4IHJnYmEoNTYsMTg5LDI0OCwwLjg1KTthbmltYXRpb246Y29ubkJsaW5rIDEuNHMgZWFzZS1pbi1vdXQgaW5maW5pdGU7Ij48L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gaWQ9InRsLXN2clN0YXR1cyIgc3R5bGU9ImNvbG9yOiMzOGJkZjg7Zm9udC13ZWlnaHQ6NjAwOyI+T25saW5lPC9zcGFuPgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKHdyYXApOwogICAgdHJ5IHsgX3N0YXJ0TG9nb1dhdGNoZXIoKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IF9zdGFydE9sbVN0YXRPYnNlcnZlcigpOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgX3NjaGVkdWxlQW5zRmlsZVJlc2N1ZSgpOyB9IGNhdGNoIChfKSB7fQogICAgY29uc3QgZmxvYXRCdG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGNvbnN0IHBhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICBmbG9hdEJ0bi5vbmNsaWNrID0gKCkgPT4geyBpZiAoX2ZiTW92ZWQpIHsgX2ZiTW92ZWQgPSBmYWxzZTsgcmV0dXJuOyB9IHRyeSB7IF9sb2FkRmxvYXRMb2dvKCk7IH0gY2F0Y2ggKF8pIHt9IHBhbmVsLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGRlbicpOyB9OwogICAgbGV0IF9mYkRyYWcgPSBudWxsLCBfZmJNb3ZlZCA9IGZhbHNlOwogICAgZmxvYXRCdG4uYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vkb3duJywgZnVuY3Rpb24gKGUpIHsKICAgICAgX2ZiRHJhZyA9IHsgeDogZS5jbGllbnRYLCB5OiBlLmNsaWVudFksIGw6IGZsb2F0QnRuLm9mZnNldExlZnQsIHQ6IGZsb2F0QnRuLm9mZnNldFRvcCwgbW92ZWQ6IGZhbHNlIH07CiAgICB9KTsKICAgIGZsb2F0QnRuLmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoc3RhcnQnLCBmdW5jdGlvbiAoZSkgewogICAgICBjb25zdCB0ID0gZS50b3VjaGVzICYmIGUudG91Y2hlc1swXTsgaWYgKCF0KSByZXR1cm47CiAgICAgIF9mYkRyYWcgPSB7IHg6IHQuY2xpZW50WCwgeTogdC5jbGllbnRZLCBsOiBmbG9hdEJ0bi5vZmZzZXRMZWZ0LCB0OiBmbG9hdEJ0bi5vZmZzZXRUb3AsIG1vdmVkOiBmYWxzZSB9OwogICAgfSwgeyBwYXNzaXZlOiB0cnVlIH0pOwogICAgZnVuY3Rpb24gX2ZiTW92ZShlKSB7CiAgICAgIGlmICghX2ZiRHJhZykgcmV0dXJuOwogICAgICBjb25zdCBwdCA9IGUudG91Y2hlcyA/IGUudG91Y2hlc1swXSA6IGU7CiAgICAgIGNvbnN0IGR4ID0gcHQuY2xpZW50WCAtIF9mYkRyYWcueCwgZHkgPSBwdC5jbGllbnRZIC0gX2ZiRHJhZy55OwogICAgICBpZiAoTWF0aC5hYnMoZHgpICsgTWF0aC5hYnMoZHkpID4gNSkgeyBfZmJEcmFnLm1vdmVkID0gdHJ1ZTsgX2ZiTW92ZWQgPSB0cnVlOyB9CiAgICAgIGlmICghX2ZiRHJhZy5tb3ZlZCkgcmV0dXJuOwogICAgICBmbG9hdEJ0bi5zdHlsZS5yaWdodCA9ICdhdXRvJzsKICAgICAgZmxvYXRCdG4uc3R5bGUuYm90dG9tID0gJ2F1dG8nOwogICAgICBmbG9hdEJ0bi5zdHlsZS5sZWZ0ID0gTWF0aC5tYXgoNiwgTWF0aC5taW4od2luZG93LmlubmVyV2lkdGggLSA2MiwgX2ZiRHJhZy5sICsgZHgpKSArICdweCc7CiAgICAgIGZsb2F0QnRuLnN0eWxlLnRvcCA9IE1hdGgubWF4KDYsIE1hdGgubWluKHdpbmRvdy5pbm5lckhlaWdodCAtIDYyLCBfZmJEcmFnLnQgKyBkeSkpICsgJ3B4JzsKICAgICAgaWYgKGUuY2FuY2VsYWJsZSAmJiBlLnR5cGUgPT09ICd0b3VjaG1vdmUnKSBlLnByZXZlbnREZWZhdWx0KCk7CiAgICB9CiAgICBmdW5jdGlvbiBfZmJFbmQoKSB7IF9mYkRyYWcgPSBudWxsOyB9CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZW1vdmUnLCBfZmJNb3ZlKTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNobW92ZScsIF9mYk1vdmUsIHsgcGFzc2l2ZTogZmFsc2UgfSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZXVwJywgX2ZiRW5kKTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoZW5kJywgX2ZiRW5kKTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1jbG9zZUJ0bicpLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgIHBhbmVsLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgICBjb25zdCBzbyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zbycpOwogICAgICBpZiAoc28pIHNvLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgfTsKICAgIGNvbnN0IHRhYkJ0bnMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtdGFiJyk7CiAgICB0YWJCdG5zLmZvckVhY2goZnVuY3Rpb24gKGIpIHsKICAgICAgYi5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsIGZ1bmN0aW9uICgpIHsKICAgICAgICB0YWJCdG5zLmZvckVhY2goZnVuY3Rpb24gKHgpIHsgeC5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCB4ID09PSBiKTsgfSk7CiAgICAgICAgWydmdW5jJywgJ3N1cHBvcnQnXS5mb3JFYWNoKGZ1bmN0aW9uIChwKSB7CiAgICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lLScgKyBwKTsKICAgICAgICAgIGlmIChlbCkgZWwuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZGVuJywgcCAhPT0gYi5kYXRhc2V0LnBhbmUpOwogICAgICAgIH0pOwogICAgICAgIGlmIChiLmRhdGFzZXQucGFuZSA9PT0gJ3N1cHBvcnQnKSBfbG9hZFN1cHBvcnRTdGF0cygpOwogICAgICB9KTsKICAgIH0pOwogICAgY29uc3Qgc3RhcnNTYXZlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXN1cC1zdGFycy1zYXZlJyk7CiAgICBjb25zdCBjb2luc1NhdmUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3VwLWNvaW5zLXNhdmUnKTsKICAgIGlmIChzdGFyc1NhdmUpIHN0YXJzU2F2ZS5vbmNsaWNrID0gKCkgPT4gX3NhdmVTdXBwb3J0KCdzdGFycycpOwogICAgaWYgKGNvaW5zU2F2ZSkgY29pbnNTYXZlLm9uY2xpY2sgPSAoKSA9PiBfc2F2ZVN1cHBvcnQoJ2NvaW5zJyk7CiAgICBjb25zdCByZXNldFN1cEJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtcmVzZXQnKTsKICAgIGlmIChyZXNldFN1cEJ0bikgcmVzZXRTdXBCdG4ub25jbGljayA9ICgpID0+IHsKICAgICAgX2FwcGx5T2xtU3RhdE92ZXJyaWRlKCdzdGFycycsIG51bGwpOwogICAgICBfYXBwbHlPbG1TdGF0T3ZlcnJpZGUoJ2NvaW5zJywgbnVsbCk7CiAgICAgIGFkZExvZygn4oa6IMSQw6MgeG/DoSB0w7l5IGNo4buJbmggaGnhu4NuIHRo4buLIFNhby9YdSAodHLhu58gduG7gSBz4buRIGdpYW8gZGnhu4duIGfhu5FjIGtoaSB04bqjaSBs4bqhaSB0cmFuZykuJywgJ3dhcm4nKTsKICAgIH07ICAgIGNvbnN0IGhkciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wLWhlYWRlcicpOwogICAgbGV0IGlzRHJhZ2dpbmcgPSBmYWxzZSwgc3RhcnRYID0gMCwgc3RhcnRZID0gMCwgaW5pdExlZnQgPSAwLCBpbml0VG9wID0gMDsKICAgIGlmIChoZHIpIHsKICAgICAgaGRyLmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNlZG93bicsIGUgPT4gewogICAgICAgIGlmIChlLnRhcmdldC5pZCA9PT0gJ3RsLWNsb3NlQnRuJyB8fCBlLnRhcmdldC5pZCA9PT0gJ3RsLXNldHRpbmdzQnRuJykgcmV0dXJuOwogICAgICAgIGlzRHJhZ2dpbmcgPSB0cnVlOwogICAgICAgIHN0YXJ0WCA9IGUuY2xpZW50WDsKICAgICAgICBzdGFydFkgPSBlLmNsaWVudFk7CiAgICAgICAgY29uc3QgciA9IHBhbmVsLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgICAgIGluaXRMZWZ0ID0gci5sZWZ0OwogICAgICAgIGluaXRUb3AgPSByLnRvcDsKICAgICAgfSk7CiAgICAgIGhkci5hZGRFdmVudExpc3RlbmVyKCd0b3VjaHN0YXJ0JywgZSA9PiB7CiAgICAgICAgY29uc3QgdCA9IGUudG91Y2hlcyAmJiBlLnRvdWNoZXNbMF07CiAgICAgICAgaWYgKCF0IHx8IGUudGFyZ2V0LmlkID09PSAndGwtY2xvc2VCdG4nIHx8IGUudGFyZ2V0LmlkID09PSAndGwtc2V0dGluZ3NCdG4nKSByZXR1cm47CiAgICAgICAgaXNEcmFnZ2luZyA9IHRydWU7CiAgICAgICAgc3RhcnRYID0gdC5jbGllbnRYOwogICAgICAgIHN0YXJ0WSA9IHQuY2xpZW50WTsKICAgICAgICBjb25zdCByID0gcGFuZWwuZ2V0Qm91bmRpbmdDbGllbnRSZWN0KCk7CiAgICAgICAgaW5pdExlZnQgPSByLmxlZnQ7CiAgICAgICAgaW5pdFRvcCA9IHIudG9wOwogICAgICB9LCB7IHBhc3NpdmU6IHRydWUgfSk7CiAgICB9CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCd0b3VjaG1vdmUnLCBlID0+IHsKICAgICAgaWYgKCFpc0RyYWdnaW5nKSByZXR1cm47CiAgICAgIGNvbnN0IHQgPSBlLnRvdWNoZXMgJiYgZS50b3VjaGVzWzBdOwogICAgICBpZiAoIXQpIHJldHVybjsKICAgICAgcGFuZWwuc3R5bGUubGVmdCA9IGluaXRMZWZ0ICsgdC5jbGllbnRYIC0gc3RhcnRYICsgJ3B4JzsKICAgICAgcGFuZWwuc3R5bGUudG9wID0gaW5pdFRvcCArIHQuY2xpZW50WSAtIHN0YXJ0WSArICdweCc7CiAgICAgIHBhbmVsLnN0eWxlLnRyYW5zZm9ybSA9ICdub25lJzsKICAgIH0sIHsgcGFzc2l2ZTogdHJ1ZSB9KTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoZW5kJywgKCkgPT4geyBpc0RyYWdnaW5nID0gZmFsc2U7IH0pOwogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vtb3ZlJywgZSA9PiB7CiAgICAgIGlmICghaXNEcmFnZ2luZykgcmV0dXJuOwogICAgICBwYW5lbC5zdHlsZS5sZWZ0ID0gaW5pdExlZnQgKyBlLmNsaWVudFggLSBzdGFydFggKyAncHgnOwogICAgICBwYW5lbC5zdHlsZS50b3AgPSBpbml0VG9wICsgZS5jbGllbnRZIC0gc3RhcnRZICsgJ3B4JzsKICAgICAgcGFuZWwuc3R5bGUudHJhbnNmb3JtID0gJ25vbmUnOwogICAgfSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZXVwJywgKCkgPT4gewogICAgICBpc0RyYWdnaW5nID0gZmFsc2U7CiAgICB9KTsKICAgIGNvbnN0IHNvID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXNvJyk7CiAgICBjb25zdCBzZXR0aW5nc0J0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zZXR0aW5nc0J0bicpOwogICAgY29uc3Qgc29DbG9zZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zb0Nsb3NlJyk7CiAgICBpZiAoc2V0dGluZ3NCdG4gJiYgc28pIHsKICAgICAgc2V0dGluZ3NCdG4ub25jbGljayA9ICgpID0+IHsKICAgICAgICBjb25zdCBpc09wZW4gPSAhc28uY2xhc3NMaXN0LmNvbnRhaW5zKCdoaWRkZW4nKTsKICAgICAgICBzby5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nKTsKICAgICAgICBzZXR0aW5nc0J0bi5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCAhaXNPcGVuKTsKICAgICAgfTsKICAgIH0KICAgIGlmIChzb0Nsb3NlKSB7CiAgICAgIHNvQ2xvc2Uub25jbGljayA9ICgpID0+IHsKICAgICAgICBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgICBpZiAoc2V0dGluZ3NCdG4pIHNldHRpbmdzQnRuLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwogICAgICB9OwogICAgfQogICAgaWYgKHNvKSB7CiAgICAgIHNvLnF1ZXJ5U2VsZWN0b3JBbGwoJy50bC10YycpLmZvckVhY2goY2FyZCA9PiB7CiAgICAgICAgY2FyZC5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsICgpID0+IHsKICAgICAgICAgIGNvbnN0IG5ld1RoZW1lID0gY2FyZC5kYXRhc2V0LnQ7CiAgICAgICAgICBpZiAobmV3VGhlbWUgPT09IENVUlJFTlRfVEhFTUUpIHsKICAgICAgICAgICAgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgICAgICAgIGlmIChzZXR0aW5nc0J0bikgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIHNvLnF1ZXJ5U2VsZWN0b3JBbGwoJy50bC10YycpLmZvckVhY2goYyA9PiB7CiAgICAgICAgICAgIGMuY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgYy5kYXRhc2V0LnQgPT09IG5ld1RoZW1lKTsKICAgICAgICAgIH0pOwogICAgICAgICAgYXBwbHlUaGVtZUxpdmUobmV3VGhlbWUpOwogICAgICAgICAgX3Bvc3RVaVRoZW1lKG5ld1RoZW1lKTsKICAgICAgICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICAgICAgICBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgICAgICAgaWYgKHNldHRpbmdzQnRuKSBzZXR0aW5nc0J0bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICAgICAgICAgIH0sIDMyMCk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgfQogICAgY29uc3QgbW9kZVNlbGVjdCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tb2RlU2VsZWN0Jyk7CiAgICBjb25zdCBkZXRlY3RlZE1vZGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZS1kZXRlY3RlZCcpOwogICAgaWYgKG1vZGVTZWxlY3QpIHsKICAgICAgbW9kZVNlbGVjdC5hZGRFdmVudExpc3RlbmVyKCdjaGFuZ2UnLCBmdW5jdGlvbigpIHsKICAgICAgICBpZiAoZGV0ZWN0ZWRNb2RlKSBkZXRlY3RlZE1vZGUudGV4dENvbnRlbnQgPSB0aGlzLnZhbHVlLnRvVXBwZXJDYXNlKCk7CiAgICAgIH0pOwogICAgfQogICAgdmFyIF9nb2RUaW1lQ3VzdG9tID0gZmFsc2U7CiAgICBmdW5jdGlvbiBfcmFuZEV4YW1UaW1lKCkgeyB2YXIgbSA9IDEwICsgTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogMjEpOyB2YXIgc2VjID0gTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogNjApOyByZXR1cm4gbSArICcuJyArIFN0cmluZyhzZWMpLnBhZFN0YXJ0KDIsICcwJyk7IH0gLy8gW3Y5LjRdIDEwLi4zMCBwaMO6dCArIDAwLi41OSBnacOieSwgdmQgMTUuMTUKICAgIGZ1bmN0aW9uIF9zeW5jR29kVGltZUF1dG8oKSB7CiAgICAgIHZhciBpbnAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRpbWUnKTsKICAgICAgaWYgKCFpbnAgfHwgX2dvZFRpbWVDdXN0b20pIHJldHVybjsKICAgICAgaW5wLnZhbHVlID0gX3JhbmRFeGFtVGltZSgpOwogICAgICB0cnkgeyB3aW5kb3cuX190bEdvZFRpbWVDdXN0b20gPSBmYWxzZTsgfSBjYXRjaCAoXykge30KICAgIH0KICAgIHZhciBfZ29kVGltZUVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10aW1lJyk7CiAgICBpZiAoX2dvZFRpbWVFbCkgewogICAgICBbJ2lucHV0JywgJ2NoYW5nZScsICdibHVyJywgJ3Bhc3RlJywgJ2tleWRvd24nXS5mb3JFYWNoKGZ1bmN0aW9uKGV2KSB7CiAgICAgICAgX2dvZFRpbWVFbC5hZGRFdmVudExpc3RlbmVyKGV2LCBmdW5jdGlvbigpIHsKICAgICAgICAgIF9nb2RUaW1lQ3VzdG9tID0gdHJ1ZTsKICAgICAgICAgIHRyeSB7IHdpbmRvdy5fX3RsR29kVGltZUN1c3RvbSA9IHRydWU7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgICBfc3luY0dvZFRpbWVBdXRvKCk7CiAgICB9CiAgICBhc3luYyBmdW5jdGlvbiBmb3JjZUZldGNoUXVlc3Rpb25zKCkgewogICAgICB0cnkgewogICAgICAgIGZvcmNlR2V0TWV0YSgpOwogICAgICAgIGNvbnN0IFVXID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSB7CiAgICAgICAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgYnVmLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgICAgICAgY29uc3QgaXQgPSBidWZbaV07CiAgICAgICAgICAgICAgaWYgKGl0ICYmIGl0LnVybCAmJiBpdC50ZXh0KSB7CiAgICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShpdC51cmwsIGl0LnRleHQpOwogICAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgeyB0cnkgeyByZXNjdWVBbnNGaWxlUmVxdWVzdCgpOyB9IGNhdGNoIChfKSB7fSByZXR1cm4gdHJ1ZTsgfQogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCByZXNMaXN0ID0gKHR5cGVvZiBwZXJmb3JtYW5jZSAhPT0gJ3VuZGVmaW5lZCcgJiYgcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSkgPyBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlKCdyZXNvdXJjZScpIDogW107CiAgICAgICAgICBmb3IgKGxldCByaSA9IDA7IHJpIDwgcmVzTGlzdC5sZW5ndGg7IHJpKyspIHsKICAgICAgICAgICAgY29uc3QgdSA9IHJlc0xpc3RbcmldLm5hbWUgfHwgJyc7CiAgICAgICAgICAgIGlmICghdSB8fCB1LmluZGV4T2YoU0VSVkVSX0JBU0UpICE9PSAtMSkgY29udGludWU7CiAgICAgICAgICAgIGlmICghKHUuaW5kZXhPZignZ2V0LXF1ZXN0aW9uJykgIT09IC0xIHx8IHUuaW5kZXhPZignZ2V0LXRlc3QnKSAhPT0gLTEgfHwgQVBJX0tFWVdPUkRTLnNvbWUoayA9PiB1LmluZGV4T2YoaykgIT09IC0xKSkpIGNvbnRpbnVlOwogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIGNvbnN0IHIyID0gYXdhaXQgZmV0Y2godSwgeyBjcmVkZW50aWFsczogJ2luY2x1ZGUnLCBjYWNoZTogJ25vLWNhY2hlJyB9KTsKICAgICAgICAgICAgICBpZiAocjIgJiYgcjIub2spIHsKICAgICAgICAgICAgICAgIGNvbnN0IHQyID0gYXdhaXQgcjIudGV4dCgpOwogICAgICAgICAgICAgICAgdHJ5IHsgaGFuZGxlUmF3UmVzcG9uc2UodSwgdDIpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSB7IHRyeSB7IHJlc2N1ZUFuc0ZpbGVSZXF1ZXN0KCk7IH0gY2F0Y2ggKF8pIHt9IHJldHVybiB0cnVlOyB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICBjb25zdCBsYXN0ID0gVVcuX190bF9sYXN0X3FyZXE7CiAgICAgICAgaWYgKGxhc3QgJiYgbGFzdC51cmwpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGZvcHRzID0gewogICAgICAgICAgICAgIG1ldGhvZDogbGFzdC5tZXRob2QgfHwgJ0dFVCcsCiAgICAgICAgICAgICAgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywKICAgICAgICAgICAgICBjYWNoZTogJ25vLWNhY2hlJwogICAgICAgICAgICB9OwogICAgICAgICAgICBpZiAobGFzdC5ib2R5ICYmIChsYXN0Lm1ldGhvZCB8fCAnR0VUJykudG9VcHBlckNhc2UoKSAhPT0gJ0dFVCcpIHsKICAgICAgICAgICAgICBmb3B0cy5oZWFkZXJzID0gewogICAgICAgICAgICAgICAgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQ7IGNoYXJzZXQ9VVRGLTgnLAogICAgICAgICAgICAgICAgJ1gtUmVxdWVzdGVkLVdpdGgnOiAnWE1MSHR0cFJlcXVlc3QnCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgICBmb3B0cy5ib2R5ID0gbGFzdC5ib2R5OwogICAgICAgICAgICB9CiAgICAgICAgICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKGxhc3QudXJsLCBmb3B0cyk7CiAgICAgICAgICAgIGlmIChyZXMub2spIHsKICAgICAgICAgICAgICBjb25zdCB0eHQgPSBhd2FpdCByZXMudGV4dCgpOwogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShsYXN0LnVybCwgdHh0KTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgICAgIGNvbnNvbGUud2FybignW1RMXSByZXBsYXkgZmFpbCcsIGUpOwogICAgICAgICAgfQogICAgICAgIH0KICAgICAgICByZXR1cm4gU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDA7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICByZXR1cm4gZmFsc2U7CiAgICAgIH0KICAgIH0KICAgIGZ1bmN0aW9uIF9hcHBseUV4YW1UaW1lKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgaW5wID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWdvZC10aW1lIik7CiAgICAgIGlmICghaW5wKSByZXR1cm47CiAgICAgIGNvbnN0IG1vZGVFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1tb2RlU2VsZWN0Iik7CiAgICAgIGNvbnN0IG1vZGUgPSBtb2RlRWwgPyBtb2RlRWwudmFsdWUgOiAiZXhhbSI7CiAgICAgIGlmICghX2dvZFRpbWVDdXN0b20gJiYgIVN0cmluZyhpbnAudmFsdWUgfHwgIiIpLnRyaW0oKSkgX3N5bmNHb2RUaW1lQXV0bygpOwogICAgICBjb25zdCBzID0gU3RyaW5nKGlucC52YWx1ZSB8fCAiIikudHJpbSgpIHx8ICIxMC4wMCI7CiAgICAgIGNvbnN0IHBhcnRzID0gcy5zcGxpdCgvWy46XS8pOwogICAgICBjb25zdCBtaW5zID0gcGFyc2VJbnQocGFydHNbMF0pIHx8IDA7CiAgICAgIGxldCBzZWNzID0gcGFyc2VJbnQocGFydHNbMV0gfHwgIjAiKTsgaWYgKGlzTmFOKHNlY3MpKSBzZWNzID0gMDsKICAgICAgY29uc3QgdG90YWwgPSBNYXRoLm1heCgzMCwgbWlucyAqIDYwICsgc2Vjcyk7CiAgICAgIHRyeSB7IHdpbmRvdy50b3RhbF90aW1lID0gdG90YWw7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIGNvbnN0IG1tID0gU3RyaW5nKE1hdGguZmxvb3IodG90YWwgLyA2MCkpLnBhZFN0YXJ0KDIsICIwIik7CiAgICAgIGNvbnN0IHNzID0gU3RyaW5nKHRvdGFsICUgNjApLnBhZFN0YXJ0KDIsICIwIik7CiAgICAgIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoIi50aW1lLWNvdW50ZG93bixbY2xhc3MqPWNvdW50ZG93bl0sW2lkKj1jb3VudGRvd25dLFtjbGFzcyo9dGltZXJdLCN0aW1lLWxlZnQsI2V4YW0tdGltZXIiKS5mb3JFYWNoKGZ1bmN0aW9uKGVsKSB7CiAgICAgICAgaWYgKGVsICYmIGVsLnRleHRDb250ZW50ICYmIC9cZHsxLDJ9OlxkezJ9Ly50ZXN0KGVsLnRleHRDb250ZW50KSkgZWwudGV4dENvbnRlbnQgPSBtbSArICI6IiArIHNzOwogICAgICB9KTsKICAgICAgYWRkTG9nKCLij7HvuI8gxJDhurd0IHRo4budaSBnaWFuIGzDoG0gYsOgaTogIiArIG1pbnMgKyAiIHBow7p0ICIgKyBzZWNzICsgIiBnacOieSAoIiArIG1tICsgIjoiICsgc3MgKyAiKS4iLCAiaW5mbyIpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgY29uc3QgZmlyZUJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1maXJlQnRuJyk7CiAgICBmdW5jdGlvbiBfdGd0U2NvcmVWYWwoKXsKICAgICAgdHJ5IHsKICAgICAgICB2YXIgX2VsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10YXJnZXQtc2NvcmUnKTsKICAgICAgICB2YXIgX3YgPSBfZWwgPyBwYXJzZUZsb2F0KF9lbC52YWx1ZSkgOiAxMDsKICAgICAgICBpZiAoIWlzRmluaXRlKF92KSkgX3YgPSAxMDsKICAgICAgICByZXR1cm4gTWF0aC5taW4oMTAsIE1hdGgubWF4KDcsIF92KSk7CiAgICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuIDEwOyB9CiAgICB9CiAgICBmdW5jdGlvbiB1cGRhdGVGaXJlTGFiZWwoKXsKICAgICAgaWYgKCFmaXJlQnRuKSByZXR1cm47CiAgICAgIHZhciBfdiA9IF90Z3RTY29yZVZhbCgpOwogICAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgICAgZmlyZUJ0bi5pbm5lckhUTUwgPSAn8J+UkiBDSFXhuqhOIELhu4o4SSAnICsgX3YgKyAnIMSQSeG7gk0gKENI4buOIFBSRU1JVU0pJzsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKCFmaXJlQnRuLmRpc2FibGVkKSBmaXJlQnRuLnRleHRDb250ZW50ID0gJ/CfkqUgQ0hV4bqoTiBC4buKOEkgJyArIF92ICsgJyDEkEnhu4JNJzsKICAgIH0KICAgIGlmICghaXNQcmVtaXVtS2V5KCkpIHsKICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgIGZpcmVCdG4uc3R5bGUuYmFja2dyb3VuZCA9ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0NDQsIzY2NiknOwogICAgICBmaXJlQnRuLnN0eWxlLmN1cnNvciA9ICdub3QtYWxsb3dlZCc7CiAgICAgIGZpcmVCdG4uc3R5bGUub3BhY2l0eSA9ICcwLjYnOwogICAgICBmaXJlQnRuLnRpdGxlID0gJ0No4bupYyBuxINuZyBuw6B5IGNo4buJIGTDoG5oIGNobyBrZXkgUFJFTUlVTS4gTGnDqm4gaOG7hyDEkeG7gyBuw6JuZyBj4bqlcCEnOwogICAgICBmaXJlQnRuLm9uY2xpY2sgPSBlID0+IHsKICAgICAgICBlLnByZXZlbnREZWZhdWx0KCk7CiAgICAgICAgYWRkTG9nKCfwn5SSIENo4bupYyBuxINuZyBuw6B5IHnDqnUgY+G6p3Uga2V5IFBSRU1JVU0hJywgJ2VycicpOwogICAgICAgIGFkZExvZygn8J+SjiBMacOqbiBo4buHIGFkbWluIMSR4buDIG7Dom5nIGPhuqVwIGtleSBQUkVNSVVNLicsICd3YXJuJyk7CiAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgIGljb246ICfwn5SSJywKICAgICAgICAgIHRpdGxlOiAnWcOKVSBD4bqmVSBLRVkgUFJFTUlVTScsCiAgICAgICAgICBsaW5lczogWyAnQ2jhu6ljIG7Eg25nIDxiPiJDSFXhuqhOIELhu4ogMTAgxJBJ4buCTSI8L2I+IGNo4buJIGTDoG5oIGNobyBrZXkgUFJFTUlVTSEnLCBgS2V5IGPhu6dhIGLhuqFuIGzDoCBrZXkgPGI+JHsoS0VZX1NUQVRVUy50eXBlIHx8ICdUSMav4bucTkcnKS50b1VwcGVyQ2FzZSgpfTwvYj4uYCwgJ/Cfko4gTGnDqm4gaOG7hyBhZG1pbiDEkeG7gyBuw6JuZyBj4bqlcCBsw6puIFBSRU1JVU0hJyBdCiAgICAgICAgfSk7CiAgICAgIH07CiAgICB9IGVsc2UgewogICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgZmlyZUJ0bi5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewogICAgICAgIGFkZExvZygn8J+UjSDEkOG7k25nIGLhu5kgZOG7ryBsaeG7h3UgdGjDtCB04burIE9MTS4uLicsICdpbmZvJyk7CiAgICAgICAgYXdhaXQgZm9yY2VGZXRjaFF1ZXN0aW9ucygpOwogICAgICAgIGZvcmNlR2V0TWV0YSgpOwogICAgICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgIVNFU1NJT04ubWV0YS5pZF9jYXRlKSB7CiAgICAgICAgICBhZGRMb2coJ+KdjCBDaMawYSBjw7MgSUQgdXNlci9jYXRlICh1c2VyPScgKyAoU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgJz8nKSArICcsIGNhdGU9JyArIChTRVNTSU9OLm1ldGEuaWRfY2F0ZSB8fCAnPycpICsgJykuIEjDo3kgRjUgaG/hurdjIGNo4budIHThuqNpIHhvbmcgY8OidSBo4buPaS4nLCAnZXJyJyk7CiAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgdGl0bGU6ICdUSEnhur5VIEThu64gTEnhu4ZVJywKICAgICAgICAgICAgbGluZXM6IFsgJ0NoxrBhIG5o4bqtbiDEkcaw4bujYyBJRCB0w6BpIGtob+G6o24gLyBiw6BpIHThuq1wIHThu6sgdHJhbmcgT0xNLjxicj5WdWkgbMOybmcgRjUgdHJhbmcsIMSR4bujaSBkYW5oIHPDoWNoIGPDonUgaOG7j2kgbuG6oXAgeG9uZyBy4buTaSBi4bqlbSBs4bqhaS4nIF0KICAgICAgICAgIH0pOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA9PT0gMCkgewogICAgICAgICAgaWYgKCFfc3ludGhlc2l6ZVF1ZXN0aW9uc0Zyb21BbnN3ZXJzKGZhbHNlKSkgewogICAgICAgICAgICBhZGRMb2coJ+KdjCBDaMawYSBu4bqhcCDEkcaw4bujYyBjw6J1IGjhu49pLiBIw6N5IEY1IHRyYW5nIGhv4bq3YyBsw6BtIG3hu5tpIGLDoGkgdOG6rXAuJywgJ2VycicpOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5OtJywKICAgICAgICAgICAgICB0aXRsZTogJ0NIxq9BIEPDkyBDw4JVIEjhu45JJywKICAgICAgICAgICAgICBsaW5lczogWyAnRGFuaCBzw6FjaCBjw6J1IGjhu49pIMSRYW5nIHRy4buRbmcuIEY1IHRyYW5nIGLDoGkgdOG6rXAgcuG7k2kgYuG6pW0gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBhZGRMb2coJ+KchSBEw7luZyAnICsgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCArICcgY8OidSBk4buxbmcgdOG7qyDEkcOhcCDDoW4ga2hvL3NlcnZlciDEkeG7gyBu4buZcC4nLCAnb2snKTsKICAgICAgICB9CiAgICAgICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgICAgICBjb25zdCBtb2RlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKS52YWx1ZTsKICAgICAgICBfc3luY0dvZFRpbWVBdXRvKCk7IC8vIGNoxrBhIHTDuXkgY2jhu4luaCAtPiByYW5kb20gMTDigJMzMCBwaMO6dDsgxJHDoyB0w7l5IGNo4buJbmggLT4gZ2nhu68gbmd1ecOqbiBnacOhIHRy4buLIG5nxrDhu51pIGTDuW5nCiAgICAgICAgY29uc3QgdGltZV9zdHIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRpbWUnKS52YWx1ZTsKICAgICAgICBfYXBwbHlFeGFtVGltZSgpOwogICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSB0cnVlOwogICAgICAgIGZpcmVCdG4udGV4dENvbnRlbnQgPSAn4o+zIMSQQU5HIFjhu6wgTMOdIFRSw4pOIFNFUlZFUi4uLic7CiAgICAgICAgYWRkTG9nKCfwn5qAIEfhu61pIGThu68gbGnhu4d1IHRow7QgbMOqbiBzZXJ2ZXIgKG1vZGU6ICcgKyBtb2RlICsgJykuLi4nLCAnd2FybicpOwogICAgICAgIHRyeSB7CiAgICAgICAgICBsZXQgcmVzdWx0ID0gbnVsbDsKICAgICAgICAgIGZvciAobGV0IF9mYSA9IDA7IF9mYSA8IDE7IF9mYSsrKSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgcmVzdWx0ID0gYXdhaXQgZ21Qb3N0KCcvZmlyZScsIHsKICAgICAgICAgICAgICAgIGtleToga2V5LAogICAgICAgICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgICAgICAgc2Vzc2lvbjogewogICAgICAgICAgICAgICAgICByYXdfcXVlc3Rpb25zOiBTRVNTSU9OLnJhd19xdWVzdGlvbnMsCiAgICAgICAgICAgICAgICAgIGFuc3dlcnM6IFtdLmNvbmNhdChTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzIHx8IFtdLCBTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKSwKICAgICAgICAgICAgICAgICAgbWV0YTogU0VTU0lPTi5tZXRhLAogICAgICAgICAgICAgICAgICB2aWRlb19sZW5ndGg6IFNFU1NJT04udmlkZW9fbGVuZ3RoCiAgICAgICAgICAgICAgICB9LAogICAgICAgICAgICAgICAgbW9kZTogbW9kZSwKICAgICAgICAgICAgICAgIHRpbWVfc3RyOiB0aW1lX3N0ciwKICAgICAgICAgICAgICAgIGdyYWRlOiB3aW5kb3cuZ3JhZGUgfHwgd2luZG93LmlkX2dyYWRlIHx8ICcxMCcsCiAgICAgICAgICAgICAgICB0YXJnZXRfc2NvcmU6IFN0cmluZyhfdGd0U2NvcmVWYWwoKSksCiAgICAgICAgICAgICAgICBvbG1fdXNlcjogKGdldE9sbVVzZXJuYW1lKCkgfHwgJycpCiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgYnJlYWs7CiAgICAgICAgICAgIH0gY2F0Y2ggKF9mZSkgewogICAgICAgICAgICAgIHRocm93IF9mZTsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgaWYgKHJlc3VsdCAmJiByZXN1bHQucmV2b2tlZCkgewogICAgICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgdGh1IGjhu5NpIHF1eeG7gW46IHRoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGlmICghKHJlc3VsdC5zdWNjZXNzIHx8IHJlc3VsdC52YWxpZCkpIHsKICAgICAgICAgICAgY29uc3Qgc3QgPSByZXN1bHQuX2h0dHBTdGF0dXM7CiAgICAgICAgICAgIGNvbnN0IG1zZyA9IHJlc3VsdC5tZXNzYWdlIHx8ICdM4buXaSBraMO0bmcgeMOhYyDEkeG7i25oIHThu6sgc2VydmVyJzsKICAgICAgICAgICAgYWRkTG9nKCfinYwgU2VydmVyIHThu6sgY2jhu5FpOiAnICsgbXNnLCAnZXJyJyk7CiAgICAgICAgICAgIGlmIChzdCA9PT0gNDAxKSBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5SSJywKICAgICAgICAgICAgICB0aXRsZTogJ0tFWSBLSMOUTkcgSOG7olAgTOG7hicsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnLCAnVnVpIGzDsm5nIG5o4bqtcCBrZXkgaOG7o3AgbOG7hyBob+G6t2MgbGnDqm4gaOG7hyBhZG1pbi4nIF0KICAgICAgICAgICAgfSk7IGVsc2UgaWYgKHN0ID09PSA0MDMpIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ/Cfko4nLAogICAgICAgICAgICAgIHRpdGxlOiAnQ+G6pk4gS0VZIFBSRU1JVU0nLAogICAgICAgICAgICAgIGxpbmVzOiBbIG1zZyBdCiAgICAgICAgICAgIH0pOyBlbHNlIGlmIChzdCA9PT0gNDI5KSBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfij7MnLAogICAgICAgICAgICAgIHRpdGxlOiAnUVXDgSBU4bqmTiBTVeG6pFQnLAogICAgICAgICAgICAgIGxpbmVzOiBbIG1zZywgJ1Z1aSBsw7JuZyBjaOG7nSB2w6BpIHBow7p0IHLhu5NpIHRo4butIGzhuqFpLicgXQogICAgICAgICAgICB9KTsgZWxzZSBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfimqDvuI8nLAogICAgICAgICAgICAgIHRpdGxlOiAnS0jDlE5HIE7hu5hQIMSQxq/hu6JDJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2cgXQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgZmlyZUJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgYWRkTG9nKCfwn5OkIFNlcnZlciDEkcOjIGThu7FuZyB4b25nIGLDoGkg4oCUIMSRYW5nIGfhu61pIGzDqm4gT0xNLi4uJywgJ2luZm8nKTsKICAgICAgICAgIF9hcHBseUV4YW1UaW1lKCk7CiAgICAgICAgICBpZiAocmVzdWx0LnN1bW1hcnkgJiYgQXJyYXkuaXNBcnJheShyZXN1bHQuc3VtbWFyeS5pdGVtcykgJiYgcmVzdWx0LnN1bW1hcnkuaXRlbXMubGVuZ3RoKSB7CiAgICAgICAgICAgIGFkZExvZygn8J+nriBTZXJ2ZXIgxJHDoyBnaeG6o2kgJyArIChyZXN1bHQuc3VtbWFyeS5jb3VudCB8fCByZXN1bHQuc3VtbWFyeS5pdGVtcy5sZW5ndGgpICsgJyBjw6J1IChtb2RlOiAnICsgKHJlc3VsdC5zdW1tYXJ5Lm1vZGUgfHwgbW9kZSkgKyAnKS4nLCAnaW5mbycpOwogICAgICAgICAgfQogICAgICAgICAgY29uc3QgY3NyZiA9IFNFU1NJT04ubWV0YS5jc3JmX3Rva2VuIHx8IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJ21ldGFbbmFtZT0iY3NyZi10b2tlbiJdJyk/LmdldEF0dHJpYnV0ZSgnY29udGVudCcpIHx8ICcnOwogICAgICAgICAgbGV0IHJlc3BvbnNlID0gbnVsbDsKICAgICAgICAgIGZvciAobGV0IF9zYSA9IDA7IF9zYSA8IDE7IF9zYSsrKSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgcmVzcG9uc2UgPSBhd2FpdCBmZXRjaChyZXN1bHQuZW5kcG9pbnQgfHwgJy9jb3Vyc2UvdGVhY2hlci1zdGF0aWMnLCB7CiAgICAgICAgICAgICAgICBtZXRob2Q6ICdQT1NUJywKICAgICAgICAgICAgICAgIGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsCiAgICAgICAgICAgICAgICBoZWFkZXJzOiB7CiAgICAgICAgICAgICAgICAgICdjb250ZW50LXR5cGUnOiAnYXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkOyBjaGFyc2V0PVVURi04JywKICAgICAgICAgICAgICAgICAgJ3gtY3NyZi10b2tlbic6IGNzcmYsCiAgICAgICAgICAgICAgICAgICd4LXJlcXVlc3RlZC13aXRoJzogJ1hNTEh0dHBSZXF1ZXN0JwogICAgICAgICAgICAgICAgfSwKICAgICAgICAgICAgICAgIGJvZHk6IHJlc3VsdC5wYXJhbXNfc3RyCiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgaWYgKHJlc3BvbnNlLm9rKSBicmVhazsKICAgICAgICAgICAgfSBjYXRjaCAoX3NlKSB7CiAgICAgICAgICAgICAgdGhyb3cgX3NlOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBpZiAocmVzcG9uc2Uub2spIHsKICAgICAgICAgICAgYWRkTG9nKCfinIUgTuG7mXAgYsOgaSB0aMOgbmggY8O0bmchIEtp4buDbSB0cmEgxJFp4buDbSBPTE0uJywgJ29rJyk7CiAgICAgICAgICAgIGZpcmVCdG4udGV4dENvbnRlbnQgPSAn4pyFIFRIw4BOSCBDw5RORyEnOwogICAgICAgICAgICBmaXJlQnRuLnN0eWxlLmJhY2tncm91bmQgPSAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMDBiMDliLCMwMGU2NzYpJzsKICAgICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4pyFJywKICAgICAgICAgICAgICB0aXRsZTogJ07hu5hQIELDgEkgVEjDgE5IIEPDlE5HJywKICAgICAgICAgICAgICBsaW5lczogWyAnU2VydmVyIMSRw6MgeOG7rSBsw70gPGI+JyArIChyZXN1bHQuc3VtbWFyeSA/IHJlc3VsdC5zdW1tYXJ5LmNvdW50IHx8IDAgOiBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoKSArICc8L2I+IGPDonUgdsOgIGfhu61pIGzDqm4gT0xNLicsICdUcmFuZyBz4bq9IHThu7EgdOG6o2kgbOG6oWkgc2F1IHbDoGkgZ2nDonkuJyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICBzZXRUaW1lb3V0KCgpID0+IHdpbmRvdy5sb2NhdGlvbi5yZWxvYWQoKSwgMjUwMCk7CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBhZGRMb2coJ+KdjCBPTE0gdHLhuqMgduG7gSBs4buXaSBIVFRQICcgKyByZXNwb25zZS5zdGF0dXMsICdlcnInKTsKICAgICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4p2MJywKICAgICAgICAgICAgICB0aXRsZTogJ07hu5hQIELDgEkgVEjhuqRUIELhuqBJJywKICAgICAgICAgICAgICBsaW5lczogWyAnTcOheSBjaOG7pyBPTE0gdHLhuqMgbOG7l2kgSFRUUCAnICsgcmVzcG9uc2Uuc3RhdHVzICsgJy48YnI+VGjhu60gRjUgdHJhbmcgcuG7k2kgYuG6pW0gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICBmaXJlQnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICAgIGFkZExvZygn4p2MIEzhu5dpOiAnICsgZS5tZXNzYWdlLCAnZXJyJyk7CiAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICBpY29uOiAn8J+MkCcsCiAgICAgICAgICAgIHRpdGxlOiAnTOG7lkkgS+G6vlQgTuG7kEknLAogICAgICAgICAgICBsaW5lczogWyAnS2jDtG5nIGvhur90IG7hu5FpIMSRxrDhu6NjIHNlcnZlci9PTE06IDxiPicgKyAoZS5tZXNzYWdlIHx8ICcnKSArICc8L2I+JyBdCiAgICAgICAgICB9KTsKICAgICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICAgIH0KICAgICAgfTsKICAgIH0KICAgIHZhciBfdGd0U2VsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10YXJnZXQtc2NvcmUnKTsKICAgIGlmIChfdGd0U2VsKSB7CiAgICAgIF90Z3RTZWwuYWRkRXZlbnRMaXN0ZW5lcignY2hhbmdlJywgdXBkYXRlRmlyZUxhYmVsKTsKICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICB9CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtY2hhbmdlS2V5Jykub25jbGljayA9ICgpID0+IHsKICAgICAgc2hvd0NvbmZpcm1Nb2RhbCh7CiAgICAgICAgaWNvbjogJ/CflIQnLAogICAgICAgIHRpdGxlOiAnxJDhu5RJIEtFWT8nLAogICAgICAgIGxpbmVzOiBbICdLZXkgaGnhu4duIHThuqFpIHPhur0gYuG7iyA8Yj54b8OhIGhvw6BuIHRvw6BuPC9iPi4nLCAnQuG6oW4gc+G6vSDEkcaw4bujYyDEkcawYSB24buBIG3DoG4gaMOsbmggxJHEg25nIG5o4bqtcC4nIF0sCiAgICAgICAgb2tUZXh0OiAn8J+UhCDEkOG7lEkgS0VZJywKICAgICAgICBjYW5jZWxUZXh0OiAnSOG7plknLAogICAgICAgIG9uT2s6ICgpID0+IHsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19UWVBFKTsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgICAgICBLRVlfU1RBVFVTID0gewogICAgICAgICAgICB2YWxpZDogZmFsc2UsCiAgICAgICAgICAgIHR5cGU6IG51bGwsCiAgICAgICAgICAgIGV4cGlyZXNfYXQ6IG51bGwKICAgICAgICAgIH07CiAgICAgICAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgICAgICAgdG9rZW46IG51bGwsCiAgICAgICAgICAgIGV4cDogMCwKICAgICAgICAgICAgZnBIYXNoOiBudWxsLAogICAgICAgICAgICBzZXE6IDEKICAgICAgICAgIH07CiAgICAgICAgICBDVVJSRU5UX0RFVklDRSA9ICcnOwogICAgICAgICAgdHJ5IHsgX3NlbGZVbmluc3RhbGxTY3JpcHQoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgIHBhbmVsLnJlbW92ZSgpOwogICAgICAgICAgZmxvYXRCdG4ucmVtb3ZlKCk7CiAgICAgICAgICBidWlsZExvY2tTY3JlZW4oKTsKICAgICAgICB9CiAgICAgIH0pOwogICAgfTsKICAgIGlmIChzaG93Tm93ICE9PSBmYWxzZSkgewogICAgICBjb25zdCBfX21haW5QYW5lbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lbCcpOwogICAgICBpZiAoX19tYWluUGFuZWwpIF9fbWFpblBhbmVsLmNsYXNzTGlzdC5yZW1vdmUoJ2hpZGRlbicpOwogICAgfQogICAgc2hvd01haW5TdWNjZXNzT25jZSgpOwogICAgX3NldFNlcnZlck9ubGluZSh0cnVlKTsKICAgIHRyeSB7CiAgICAgIGNvbnN0IF91MCA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgIF9sYXN0T2xtVXNlciA9IChfdTAgJiYgX3UwICE9PSAnS2hvbmdYYWNEaW5oJykgPyBfdTAgOiAnJzsKICAgICAgaWYgKF9hY2NvdW50UGFnZSgpKSBfZW5zdXJlT2xtTG9nKF9sYXN0T2xtVXNlcik7CiAgICB9IGNhdGNoIChfKSB7fQogICAgaWYgKCFfYWNjb3VudFdhdGNoZXJPbikgewogICAgICBfYWNjb3VudFdhdGNoZXJPbiA9IHRydWU7CiAgICAgIHNldEludGVydmFsKCgpID0+IF9yZWZyZXNoT2xtQWNjb3VudChmYWxzZSksIDIwMDApOwogICAgICB0cnkgeyB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcignZm9jdXMnLCAoKSA9PiBfcmVmcmVzaE9sbUFjY291bnQodHJ1ZSkpOyB9IGNhdGNoIChfKSB7fQogICAgICB0cnkgeyB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncGFnZXNob3cnLCAoKSA9PiBfcmVmcmVzaE9sbUFjY291bnQodHJ1ZSkpOyB9IGNhdGNoIChfKSB7fQogICAgICBzZXRJbnRlcnZhbCgoKSA9PiB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGlmIChfYWNjb3VudFBhZ2UoKSkgX2Vuc3VyZU9sbUxvZyhfbGFzdE9sbVVzZXIpOwogICAgICAgICAgZWxzZSBfcmVtb3ZlT2xtTG9nUm93cygpOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0sIDYwMDApOwogICAgfQogICAgYWRkTG9nKCfihLnvuI8gxJBhbmcgY2jhu50gbuG6oXAgY8OidSBo4buPaS4uLicsICdpbmZvJyk7CiAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgIGFkZExvZygn4pqg77iPIEtleSB0aMaw4budbmc6IENo4bupYyBuxINuZyAiQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk0iIGLhu4sga2hvw6EhJywgJ3dhcm4nKTsKICAgICAgYWRkTG9nKCfwn5KOIE7Dom5nIGPhuqVwIFBSRU1JVU0gxJHhu4MgbeG7nyBraG/DoSB0b8OgbiBi4buZIHTDrW5oIG7Eg25nLicsICd3YXJuJyk7CiAgICB9IGVsc2UgewogICAgICBhZGRMb2coJ/Cfko4gS2V5IFBSRU1JVU06IFThuqV0IGPhuqMgdMOtbmggbsSDbmcgxJHDoyDEkcaw4bujYyBt4bufIGtob8OhIScsICdvaycpOwogICAgfQogICAgdHJ5IHsgX3N0YXJ0SGVhcnRiZWF0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICBmb3JjZUdldE1ldGEoKTsKICAgIHJlZnJlc2hTdWJqZWN0VGl0bGVVSSgpOwogICAgX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCk7CiAgfQogIGZ1bmN0aW9uIF9jYW5jZWxCYW5rRmFsbGJhY2soKSB7CiAgICBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSB7IGNsZWFyVGltZW91dChfYmFua0ZhbGxiYWNrVGltZXIpOyBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOyB9CiAgICBfYmFua1JldHJ5ID0gMDsKICB9CiAgbGV0IF9iYW5rTmF2VGltZXIgPSBudWxsOwogIGZ1bmN0aW9uIF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpIHsKICAgIHRyeSB7CiAgICAgIGlmICghaXNFeGVyY2lzZVBhZ2UoKSkgewogICAgICAgIF9jYW5jZWxCYW5rRmFsbGJhY2soKTsKICAgICAgICBpZiAoIV9iYW5rTmF2VGltZXIpIHsKICAgICAgICAgIF9iYW5rTmF2VGltZXIgPSBzZXRJbnRlcnZhbCgoKSA9PiB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgaWYgKGlzRXhlcmNpc2VQYWdlKCkpIHsKICAgICAgICAgICAgICAgIGlmIChfYmFua05hdlRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7IF9iYW5rTmF2VGltZXIgPSBudWxsOyB9CiAgICAgICAgICAgICAgICBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKTsKICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICB9LCA0MDAwKTsKICAgICAgICB9CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmIChfYmFua05hdlRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7IF9iYW5rTmF2VGltZXIgPSBudWxsOyB9CiAgICAgIF9jYW5jZWxCYW5rRmFsbGJhY2soKTsKICAgICAgX2JhbmtSZXRyeSA9IDA7CiAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCAyNTAwKTsgLy8gW3Y0OF0gaU9TOiB0cmEga2hvIHNhdSAyLjVzLCBraG9uZyBjaG8gNjBzCiAgICAgIGFkZExvZygn4o+zIFRyYW5nIGLDoGkgdOG6rXA6IHNhdSAyLjVzIG7hur91IGNoxrBhIG7huqFwIGPDonUgaOG7j2kgc+G6vSB04buxIHRyYSBraG8gxJHDoXAgw6FuIHNlcnZlciAodGjhu60gbOG6oWkgbmhhbmggNnMsIDEycywgMjBzLCAzMHMsIDQ1cykuJywgJ2luZm8nKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIHRyeSB7CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcignaGFzaGNoYW5nZScsICgpID0+IF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpKTsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwb3BzdGF0ZScsICgpID0+IF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpKTsKICB9IGNhdGNoIChfKSB7fQogIGZ1bmN0aW9uIF9lc2NCYW5rKHMpIHsKICAgIHJldHVybiBTdHJpbmcocyA9PSBudWxsID8gJycgOiBzKS5yZXBsYWNlKC8mL2csICcmYW1wOycpLnJlcGxhY2UoLzwvZywgJyZsdDsnKS5yZXBsYWNlKC8+L2csICcmZ3Q7Jyk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjayhmb3JjZSkgewogICAgaWYgKCFmb3JjZSAmJiAhaXNFeGVyY2lzZVBhZ2UoKSkgcmV0dXJuOwogICAgaWYgKCFmb3JjZSAmJiBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgcmV0dXJuOwogICAgaWYgKCFpc0V4ZXJjaXNlUGFnZSgpICYmIGZvcmNlKSBmb3JjZUdldE1ldGEoKTsKICAgIGZvcmNlR2V0TWV0YSgpOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA9IGRldGVjdFN1YmplY3ROYW1lKCkgfHwgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJzsKICAgIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA9IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJyc7CiAgICBTRVNTSU9OLm1ldGEuaWRfY2F0ZSA9IFNFU1NJT04ubWV0YS5pZF9jYXRlIHx8IHJpcElkRnJvbVVybCgpOwogICAgcmVmcmVzaFN1YmplY3RUaXRsZVVJKCk7CiAgICBjb25zdCBjYXRlID0gU0VTU0lPTi5tZXRhLmlkX2NhdGU7CiAgICBpZiAoIWNhdGUgJiYgIVNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUpIHsgYWRkTG9nKCfihLnvuI8gQ2jGsGEgeMOhYyDEkeG7i25oIG3DoyBtw7RuIChpZF9jYXRlKSAvIHTDqm4gbcO0biDEkeG7gyB0cmEga2hvIMSRw6FwIMOhbi4nLCAnd2FybicpOyByZXR1cm47IH0KICAgIGFkZExvZygn8J+UjiBUcmEga2hvIMSRw6FwIMOhbiBzZXJ2ZXIgKGzhuqduIHRo4butICcgKyAoX2JhbmtSZXRyeSArIDEpICsgJyk6ICcgKyAoU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA/ICdtw7RuICcgKyBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIDogJ23DtG4gJyArIGNhdGUpICsgJy4uLicsICdpbmZvJyk7CiAgICB0cnkgewogICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvYW5zd2Vycy9sb29rdXAnLCB7CiAgICAgICAga2V5OiBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpLAogICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICBjYXRlOiBjYXRlIHx8ICcnLAogICAgICAgIHN1YmplY3Q6IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJycsCiAgICAgICAgZXhlcmNpc2VfdGl0bGU6IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJywKICAgICAgICBjb3Vyc2V3YXJlOiBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSB8fCAnJywKICAgICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKQogICAgICB9KTsKICAgICAgaWYgKHIgJiYgci5mb3VuZCkgewogICAgICAgIGxldCBzY29wZWQgPSBbXTsKICAgICAgICBsZXQgbWF0Y2hlZEV4ID0gbnVsbDsKICAgICAgICBpZiAoci5tYXRjaGVkX2V4ZXJjaXNlICYmIEFycmF5LmlzQXJyYXkoci5leGVyY2lzZXMpICYmIHIuZXhlcmNpc2VzLmxlbmd0aCkgewogICAgICAgICAgbWF0Y2hlZEV4ID0gci5leGVyY2lzZXMuZmluZChleCA9PiBleC5rZXkgPT09IHIubWF0Y2hlZF9leGVyY2lzZS5rZXkpCiAgICAgICAgICAgIHx8IHIuZXhlcmNpc2VzLmZpbmQoZXggPT4gZXgudGl0bGUgPT09IHIubWF0Y2hlZF9leGVyY2lzZS50aXRsZSkKICAgICAgICAgICAgfHwgbnVsbDsKICAgICAgICB9CiAgICAgICAgaWYgKG1hdGNoZWRFeCAmJiAobWF0Y2hlZEV4Lml0ZW1zIHx8IFtdKS5sZW5ndGgpIHNjb3BlZCA9IG1hdGNoZWRFeC5pdGVtczsKICAgICAgICBlbHNlIGlmIChBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGggPT09IDEgJiYgKHIuZXhlcmNpc2VzWzBdLml0ZW1zIHx8IFtdKS5sZW5ndGgpIHNjb3BlZCA9IHIuZXhlcmNpc2VzWzBdLml0ZW1zOwogICAgICAgIGVsc2Ugc2NvcGVkID0gci5pdGVtcyB8fCBbXTsKICAgICAgICBpZiAoIXNjb3BlZC5sZW5ndGgpIHsKICAgICAgICAgIGFkZExvZygn4oS577iPIEtobyBjaMawYSBjw7MgxJHDoXAgw6FuIGto4bubcCBiw6BpIHThuq1wIG7DoHkgKMSRYW5nIGNo4budIHBo4bqjbiBo4buTaSB0aGVvIGTDtWkgbcO0bikuLi4nLCAnd2FybicpOwogICAgICAgICAgX2JhbmtSZXRyeSsrOwogICAgICAgICAgY29uc3QgX19sYWRkZXIgPSBbNjAwMCwgMTIwMDAsIDIwMDAwLCAzMDAwMCwgNDUwMDAsIDYwMDAwXTsKICAgICAgICAgIGlmIChfYmFua1JldHJ5IDw9IDYwKSB7CiAgICAgICAgICAgIGNvbnN0IHdhaXRNcyA9IF9fbGFkZGVyW01hdGgubWluKF9iYW5rUmV0cnkgLSAxLCBfX2xhZGRlci5sZW5ndGggLSAxKV07CiAgICAgICAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCB3YWl0TXMpOwogICAgICAgICAgfQogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBTRVNTSU9OLmJhbmtBbnN3ZXJzID0gc2NvcGVkOwogICAgICAgIF9yZWZyZXNoUUNvdW50KCk7CiAgICAgICAgX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2Vycyh0cnVlKTsKICAgICAgICByZW5kZXJBbnN3ZXJzQmxvY2soc2NvcGVkLCAi8J+TmiBLaG8gc2VydmVyOiAiICsgKHIuc3ViamVjdCB8fCAiTcO0biIpICsgKG1hdGNoZWRFeCA/ICgiIMK3ICIgKyAobWF0Y2hlZEV4LnRpdGxlIHx8ICJCw6BpIHThuq1wIikpIDogIiIpICsgIiDigJQgIiArIHNjb3BlZC5sZW5ndGggKyAiIGPDonUsIMSR4bqpeSB4deG7kW5nIGxvZyEiKTsKICAgICAgICBhZGRMb2coJ+KchSBLaG8gc2VydmVyIGPDsyAnICsgc2NvcGVkLmxlbmd0aCArICcgxJHDoXAgw6FuIGNobyBiw6BpIHThuq1wIMSRYW5nIG3hu58g4oCUIMSRw6MgaGnhu4NuIHRo4buLIHh14buRbmcgZMaw4bubaSEnLCAnb2snKTsKICAgICAgfSBlbHNlIHsKICAgICAgICBhZGRMb2coJ+KEue+4jyBLaG8gc2VydmVyIGNoxrBhIGPDsyDEkcOhcCDDoW4gY2hvICcgKyAoU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAoJ23DtG4gJyArIChjYXRlIHx8ICc/JykpKSArICcgYsOgaSB04bqtcCBuw6B5LicsICd3YXJuJyk7CiAgICAgICAgX2JhbmtSZXRyeSsrOwogICAgICAgIGNvbnN0IF9fbGFkZGVyID0gWzYwMDAsIDEyMDAwLCAyMDAwMCwgMzAwMDAsIDQ1MDAwLCA2MDAwMF07CiAgICAgICAgaWYgKF9iYW5rUmV0cnkgPD0gNjApIHsKICAgICAgICAgIGNvbnN0IHdhaXRNcyA9IF9fbGFkZGVyW01hdGgubWluKF9iYW5rUmV0cnkgLSAxLCBfX2xhZGRlci5sZW5ndGggLSAxKV07IC8vIFt2NDhdIGxhZGRlciBuaGFuaCBjaG8gaU9TCiAgICAgICAgICBfYmFua0ZhbGxiYWNrVGltZXIgPSBzZXRUaW1lb3V0KF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjaywgd2FpdE1zKTsKICAgICAgICB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gVHJhIGtobyDEkcOhcCDDoW4gbOG7l2k6ICcgKyAoKGUgJiYgZS5tZXNzYWdlKSB8fCBlKSwgJ2VycicpOwogICAgICBfYmFua1JldHJ5Kys7CiAgICAgIGNvbnN0IF9fbGFkZGVyID0gWzYwMDAsIDEyMDAwLCAyMDAwMCwgMzAwMDAsIDQ1MDAwLCA2MDAwMF07CiAgICAgIGlmIChfYmFua1JldHJ5IDw9IDYwKSB7CiAgICAgICAgY29uc3Qgd2FpdE1zID0gX19sYWRkZXJbTWF0aC5taW4oX2JhbmtSZXRyeSAtIDEsIF9fbGFkZGVyLmxlbmd0aCAtIDEpXTsKICAgICAgICBfYmFua0ZhbGxiYWNrVGltZXIgPSBzZXRUaW1lb3V0KF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjaywgd2FpdE1zKTsKICAgICAgfQogICAgfQogIH0KICBsZXQgX2xhc3RBbnNGaWxlS2V5ID0gJyc7CiAgbGV0IF9wZW5kaW5nQW5zRmlsZSA9IG51bGw7CiAgbGV0IF9hbnNGaWxlUmVzY3VlZCA9IGZhbHNlOwogIGxldCBfcmVzY3VlU2NoZWR1bGVkID0gZmFsc2U7CiAgZnVuY3Rpb24gX2V4dHJhY3RBbnNGaWxlUmF3KHRleHQpIHsKICAgIGlmICh0ZXh0ID09IG51bGwpIHJldHVybiAnJzsKICAgIGNvbnN0IHQgPSBTdHJpbmcodGV4dCkudHJpbSgpOwogICAgaWYgKCF0KSByZXR1cm4gJyc7CiAgICB0cnkgewogICAgICBjb25zdCBqID0gSlNPTi5wYXJzZSh0KTsKICAgICAgaWYgKGogJiYgdHlwZW9mIGogPT09ICdvYmplY3QnKSB7CiAgICAgICAgaWYgKGouZmMgfHwgai5mZiB8fCBqLnRmIHx8IGouZGcgfHwgai5ucnEgfHwgai5ybnEpIHJldHVybiB0OwogICAgICAgIGZvciAoY29uc3QgayBvZiBbICdkYXRhJywgJ2NvbnRlbnQnLCAnYW5zd2VyX2ZpbGUnLCAnZmlsZScsICdwYXlsb2FkJywgJ2FucycsICdhbnN3ZXJzJywgJ3Jlc3VsdCcsICdib2R5JyBdKSB7CiAgICAgICAgICBpZiAodHlwZW9mIGpba10gPT09ICdzdHJpbmcnICYmIGpba10udHJpbSgpKSByZXR1cm4galtrXTsKICAgICAgICAgIGlmIChqW2tdICYmIHR5cGVvZiBqW2tdID09PSAnb2JqZWN0JykgcmV0dXJuIEpTT04uc3RyaW5naWZ5KGpba10pOwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG0gPSB0Lm1hdGNoKC9bQS1aYS16MC05Ky89Xy1dezQwLH0vZyk7CiAgICAgIGlmIChtICYmIG0ubGVuZ3RoKSByZXR1cm4gbS5zb3J0KChhLCBiKSA9PiBiLmxlbmd0aCAtIGEubGVuZ3RoKVswXTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gdDsKICB9CiAgZnVuY3Rpb24gX2Fuc1NpZyhyYXcpIHsKICAgIHJldHVybiByYXcubGVuZ3RoICsgJ3wnICsgcmF3LnNsaWNlKDAsIDEyMCkgKyAnfCcgKyByYXcuc2xpY2UoLTEyMCk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9zdWJtaXRBbnNGaWxlKHVybCwgcmF3LCBrZXlTaWcpIHsKICAgIGZvcmNlR2V0TWV0YSgpOwogICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgIGlmICgha2V5KSByZXR1cm4gZmFsc2U7CiAgICBfbGFzdEFuc0ZpbGVLZXkgPSBrZXlTaWc7CiAgICBhZGRMb2coJ/Cfl53vuI8gUGjDoXQgaGnhu4duIGZpbGUgxJHDoXAgw6FuIGdldC1jcnQtYW5zLWZpbGUg4oCUIGfhu61pIHNlcnZlciBnaeG6o2kgbcOjLi4uJywgJ3dhcm4nKTsKICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hbnNmaWxlL2RlY29kZScsIHsKICAgICAga2V5OiBrZXksCiAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgcGF5bG9hZDogcmF3LAogICAgICB1cmw6IHVybCwKICAgICAgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCksCiAgICAgIG1ldGE6IHsKICAgICAgICBpZF91c2VyOiBTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKSwKICAgICAgICBpZF9jYXRlOiBTRVNTSU9OLm1ldGEuaWRfY2F0ZSwKICAgICAgICBpZF9jb3Vyc2V3YXJlOiBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSwKICAgICAgICBzdWJqZWN0X25hbWU6IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCAnJywKICAgICAgICBleGVyY2lzZV90aXRsZTogU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCAnJywKICAgICAgICBzdWJqZWN0X2lkOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9pZCB8fCBudWxsLAogICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpCiAgICAgIH0KICAgIH0pOwogICAgaWYgKCEoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgIGFkZExvZygn4p2MIFNlcnZlciBnaeG6o2kgbcOjIGZpbGUgxJHDoXAgw6FuIGzhu5dpOiAnICsgKHIubWVzc2FnZSB8fCAna2jDtG5nIHLDtScpLCAnZXJyJyk7CiAgICAgIF9sYXN0QW5zRmlsZUtleSA9ICcnOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgICBjb25zdCBpdGVtcyA9IHIucXVlc3Rpb25zIHx8IHIuaXRlbXMgfHwgW107CiAgICBpZiAoIWl0ZW1zLmxlbmd0aCkgeyBhZGRMb2coJ+KEue+4jyBGaWxlIMSRw6FwIMOhbiBraMO0bmcgY8OzIGPDonUgaOG7o3AgbOG7hy4nLCAnd2FybicpOyByZXR1cm4gZmFsc2U7IH0KICAgIFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgPSBpdGVtczsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHNlZW4gPSBuZXcgU2V0KChTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKS5tYXAoYiA9PiBiICYmIGIucWlkKSk7CiAgICAgIChpdGVtcyB8fCBbXSkuZm9yRWFjaChpdCA9PiB7IGlmIChpdCAmJiBpdC5xaWQgJiYgIXNlZW4uaGFzKGl0LnFpZCkpIFNFU1NJT04uYmFua0Fuc3dlcnMucHVzaChpdCk7IH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IHNlYyA9IHIuZGVjb2RlZF9zZWN0aW9ucyB8fCByLnNlY3Rpb25zIHx8IHt9OwogICAgY29uc3Qgc2VjTGFiZWwgPSBPYmplY3Qua2V5cyhzZWMpLmZpbHRlcihrID0+IHNlY1trXSkubWFwKGsgPT4gay50b1VwcGVyQ2FzZSgpICsgJz0nICsgc2VjW2tdKS5qb2luKCcgwrcgJyk7CiAgICByZW5kZXJBbnN3ZXJzQmxvY2soaXRlbXMsICfwn5eC77iPIGdldC1jcnQtYW5zLWZpbGU6ICcgKyBpdGVtcy5sZW5ndGggKyAnIMSRw6FwIMOhbicgKyAoc2VjTGFiZWwgPyAnICgnICsgc2VjTGFiZWwgKyAnKScgOiAnJykgKyAnIOKAlCBzZXJ2ZXIgZ2nhuqNpIG3DoyB4b25nLCBoaeG7g24gdGjhu4sgeHXhu5FuZyBkxrDhu5tpIScpOwogICAgYWRkTG9nKCfinIUgxJDDoyBuaOG6rW4gJyArIGl0ZW1zLmxlbmd0aCArICcgxJHDoXAgw6FuIHThu6sgZ2V0LWNydC1hbnMtZmlsZScgKyAoc2VjTGFiZWwgPyAnIFsnICsgc2VjTGFiZWwgKyAnXScgOiAnJykgKyAnLicsICdvaycpOwogICAgX3JlZnJlc2hRQ291bnQoKTsKICAgIF9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnModHJ1ZSk7CiAgICByZXR1cm4gdHJ1ZTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gaGFuZGxlQW5zRmlsZVJlc3BvbnNlKHVybCwgdGV4dCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcmF3ID0gX2V4dHJhY3RBbnNGaWxlUmF3KHRleHQpOwogICAgICBpZiAoIXJhdyB8fCByYXcubGVuZ3RoIDwgMTYpIHJldHVybjsKICAgICAgY29uc3Qga2V5U2lnID0gX2Fuc1NpZyhyYXcpOwogICAgICBpZiAoa2V5U2lnID09PSBfbGFzdEFuc0ZpbGVLZXkpIHJldHVybjsKICAgICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgICAgaWYgKCFrZXkpIHsKICAgICAgICBfcGVuZGluZ0Fuc0ZpbGUgPSB7IHVybDogdXJsLCByYXc6IHJhdywgdHM6IERhdGUubm93KCkgfTsKICAgICAgICBhZGRMb2coJ+KPsyDEkMOjIGLhuq90IGZpbGUgxJHDoXAgw6FuIGdldC1jcnQtYW5zLWZpbGUgKGNoxrBhIGPDsyBrZXkpIOKAlCBz4bq9IGdp4bqjaSBtw6MgbmdheSBzYXUga2hpIGvDrWNoIGhv4bqhdC4nLCAnd2FybicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBhd2FpdCBfc3VibWl0QW5zRmlsZSh1cmwsIHJhdywga2V5U2lnKTsKICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gWOG7rSBsw70gZmlsZSDEkcOhcCDDoW4gbOG7l2k6ICcgKyAoZSAmJiBlLm1lc3NhZ2UgfHwgZSksICd3YXJuJyk7CiAgICB9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIGZsdXNoUGVuZGluZ0Fuc0ZpbGUoKSB7CiAgICBpZiAoIV9wZW5kaW5nQW5zRmlsZSkgcmV0dXJuOwogICAgY29uc3QgcCA9IF9wZW5kaW5nQW5zRmlsZTsKICAgIGNvbnN0IHNpZyA9IF9hbnNTaWcocC5yYXcpOwogICAgaWYgKHNpZyA9PT0gX2xhc3RBbnNGaWxlS2V5KSB7IF9wZW5kaW5nQW5zRmlsZSA9IG51bGw7IHJldHVybjsgfQogICAgdHJ5IHsKICAgICAgaWYgKGF3YWl0IF9zdWJtaXRBbnNGaWxlKHAudXJsLCBwLnJhdywgc2lnKSkgX3BlbmRpbmdBbnNGaWxlID0gbnVsbDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIHJlc2N1ZUFuc0ZpbGVSZXF1ZXN0KCkgewogICAgaWYgKF9hbnNGaWxlUmVzY3VlZCkgcmV0dXJuIHRydWU7CiAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgaWYgKCFrZXkpIHJldHVybiBmYWxzZTsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHJlc0xpc3QgPSAodHlwZW9mIHBlcmZvcm1hbmNlICE9PSAndW5kZWZpbmVkJyAmJiBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlKSA/IHBlcmZvcm1hbmNlLmdldEVudHJpZXNCeVR5cGUoJ3Jlc291cmNlJykgOiBbXTsKICAgICAgZm9yIChsZXQgcmkgPSAwOyByaSA8IHJlc0xpc3QubGVuZ3RoOyByaSsrKSB7CiAgICAgICAgY29uc3QgdSA9IHJlc0xpc3RbcmldLm5hbWUgfHwgJyc7CiAgICAgICAgaWYgKHUuaW5kZXhPZignZ2V0LWNydC1hbnMtZmlsZScpID09PSAtMSkgY29udGludWU7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IHIyID0gYXdhaXQgZmV0Y2godSwgeyBjcmVkZW50aWFsczogJ2luY2x1ZGUnLCBjYWNoZTogJ25vLWNhY2hlJyB9KTsKICAgICAgICAgIGlmIChyMiAmJiByMi5vaykgewogICAgICAgICAgICBjb25zdCB0MiA9IGF3YWl0IHIyLnRleHQoKTsKICAgICAgICAgICAgY29uc3QgcmF3ID0gX2V4dHJhY3RBbnNGaWxlUmF3KHQyKTsKICAgICAgICAgICAgaWYgKHJhdyAmJiByYXcubGVuZ3RoID49IDE2KSB7CiAgICAgICAgICAgICAgaWYgKGF3YWl0IF9zdWJtaXRBbnNGaWxlKHUsIHJhdywgX2Fuc1NpZyhyYXcpKSkgeyBfYW5zRmlsZVJlc2N1ZWQgPSB0cnVlOyByZXR1cm4gdHJ1ZTsgfQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfQogICAgICBjb25zdCBVVyA9IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICBjb25zdCBsYXN0ID0gVVcuX190bF9sYXN0X2Fuc3JlcTsKICAgICAgaWYgKGxhc3QgJiYgbGFzdC51cmwpIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgZm9wdHMgPSB7IG1ldGhvZDogbGFzdC5tZXRob2QgfHwgJ0dFVCcsIGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsIGNhY2hlOiAnbm8tY2FjaGUnIH07CiAgICAgICAgICBpZiAobGFzdC5ib2R5ICYmIChsYXN0Lm1ldGhvZCB8fCAnR0VUJykudG9VcHBlckNhc2UoKSAhPT0gJ0dFVCcpIHsKICAgICAgICAgICAgZm9wdHMuaGVhZGVycyA9IHsgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQ7IGNoYXJzZXQ9VVRGLTgnLCAnWC1SZXF1ZXN0ZWQtV2l0aCc6ICdYTUxIdHRwUmVxdWVzdCcgfTsKICAgICAgICAgICAgZm9wdHMuYm9keSA9IGxhc3QuYm9keTsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IHIzID0gYXdhaXQgZmV0Y2gobGFzdC51cmwsIGZvcHRzKTsKICAgICAgICAgIGlmIChyMyAmJiByMy5vaykgewogICAgICAgICAgICBjb25zdCB0MyA9IGF3YWl0IHIzLnRleHQoKTsKICAgICAgICAgICAgY29uc3QgcmF3ID0gX2V4dHJhY3RBbnNGaWxlUmF3KHQzKTsKICAgICAgICAgICAgaWYgKHJhdyAmJiByYXcubGVuZ3RoID49IDE2KSB7CiAgICAgICAgICAgICAgaWYgKGF3YWl0IF9zdWJtaXRBbnNGaWxlKGxhc3QudXJsLCByYXcsIF9hbnNTaWcocmF3KSkpIHsgX2Fuc0ZpbGVSZXNjdWVkID0gdHJ1ZTsgcmV0dXJuIHRydWU7IH0KICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gZmFsc2U7CiAgfQogIGZ1bmN0aW9uIF9zY2hlZHVsZUFuc0ZpbGVSZXNjdWUoKSB7CiAgICBpZiAoX3Jlc2N1ZVNjaGVkdWxlZCkgcmV0dXJuOwogICAgX3Jlc2N1ZVNjaGVkdWxlZCA9IHRydWU7CiAgICBjb25zdCB0aWNrID0gYXN5bmMgKCkgPT4gewogICAgICBhd2FpdCBmbHVzaFBlbmRpbmdBbnNGaWxlKCk7CiAgICAgIGF3YWl0IHJlc2N1ZUFuc0ZpbGVSZXF1ZXN0KCk7CiAgICB9OwogICAgdGljaygpOwogICAgbGV0IGxvb3BzID0gMDsKICAgIGNvbnN0IGl2ID0gc2V0SW50ZXJ2YWwoYXN5bmMgKCkgPT4gewogICAgICBpZiAoX2Fuc0ZpbGVSZXNjdWVkIHx8ICsrbG9vcHMgPiA5KSB7IGNsZWFySW50ZXJ2YWwoaXYpOyByZXR1cm47IH0KICAgICAgYXdhaXQgdGljaygpOwogICAgfSwgMjAwMDApOwogICAgY29uc3Qgb25Sb3V0ZSA9ICgpID0+IHsgX2Fuc0ZpbGVSZXNjdWVkID0gZmFsc2U7IHRpY2soKTsgfTsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwb3BzdGF0ZScsIG9uUm91dGUpOwogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2hhc2hjaGFuZ2UnLCBvblJvdXRlKTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3REb21RdWVzdGlvbklkcygpIHsKICAgIGNvbnN0IGlkcyA9IFtdOwogICAgdHJ5IHsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnW2RhdGEtcXVlc3Rpb24taWRdLFtkYXRhLXFpZF0sW2RhdGEtcXVlc3Rpb25dLFtkYXRhLWlkLXFdLFtpZF49InF1ZXN0aW9uLSJdLFtpZF49InFpZC0iXSwucXVlc3Rpb24taXRlbSxbY2xhc3MqPSJxdWVzdGlvbi1pdGVtIl0sW2NsYXNzKj0icS1pdGVtIl0nKS5mb3JFYWNoKGZ1bmN0aW9uIChlbCkgewogICAgICAgIGZvciAoY29uc3QgYSBvZiBbICdkYXRhLXF1ZXN0aW9uLWlkJywgJ2RhdGEtcWlkJywgJ2RhdGEtcXVlc3Rpb24nLCAnZGF0YS1pZC1xJyBdKSB7CiAgICAgICAgICBjb25zdCB2ID0gZWwuZ2V0QXR0cmlidXRlICYmIGVsLmdldEF0dHJpYnV0ZShhKTsKICAgICAgICAgIGlmICh2ICYmIC9eXGR7Myx9JC8udGVzdCh2KSkgeyBpZHMucHVzaCh2KTsgcmV0dXJuOyB9CiAgICAgICAgfQogICAgICAgIGNvbnN0IG0gPSAoZWwuaWQgfHwgJycpLm1hdGNoKC8oXGR7Myx9KS8pOwogICAgICAgIGlmIChtICYmIGlkcy5pbmRleE9mKG1bMV0pID09PSAtMSkgaWRzLnB1c2gobVsxXSk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBpZHM7CiAgfQogIGZ1bmN0aW9uIF9iYW5rSXRlbVRvUmF3KGl0KSB7CiAgICBjb25zdCBhbnMgPSBBcnJheS5pc0FycmF5KGl0ICYmIGl0LmFuc3dlcnMpID8gaXQuYW5zd2Vycy5tYXAoU3RyaW5nKSA6IFtdOwogICAgaWYgKCFhbnMubGVuZ3RoKSByZXR1cm4gbnVsbDsKICAgIGNvbnN0IGxldHRlcnMgPSBhbnMubWFwKGEgPT4gYS50cmltKCkudG9VcHBlckNhc2UoKSkuZmlsdGVyKGEgPT4gL15bQS1HXSQvLnRlc3QoYSkpOwogICAgaWYgKGxldHRlcnMubGVuZ3RoICYmIGxldHRlcnMubGVuZ3RoID09PSBhbnMubGVuZ3RoKSB7CiAgICAgIHJldHVybiB7IHR5cGU6IDEsIGFuczogbGV0dGVycy5tYXAobCA9PiBTdHJpbmcoJ0FCQ0RFRkcnLmluZGV4T2YobCkpKSwgY291bnQ6IDQsIHNjb3JlOiAxIH07CiAgICB9CiAgICBjb25zdCB0ZiA9IGFucy5tYXAoYSA9PiAoL8SRw7puZy9pLnRlc3QoYSkgPyAnMScgOiAoL3NhaS9pLnRlc3QoYSkgPyAnMCcgOiBudWxsKSkpLmZpbHRlcih2ID0+IHYgIT09IG51bGwpOwogICAgaWYgKHRmLmxlbmd0aCAmJiB0Zi5sZW5ndGggPT09IGFucy5sZW5ndGgpIHJldHVybiB7IHR5cGU6IDEzLCBhbnM6IHRmLCBjb3VudDogdGYubGVuZ3RoLCBzY29yZTogMSB9OwogICAgcmV0dXJuIHsgdHlwZTogNCwgYW5zOiBhbnMsIGNvdW50OiBhbnMubGVuZ3RoLCBzY29yZTogMSwgaXNUZXh0OiB0cnVlIH07CiAgfQogIGZ1bmN0aW9uIF9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnMoYXV0bykgewogICAgdHJ5IHsKICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucyAmJiBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgcmV0dXJuIHRydWU7CiAgICAgIGNvbnN0IHNvdXJjZXMgPSBbXS5jb25jYXQoU0VTU0lPTi5hbnNGaWxlQW5zd2VycyB8fCBbXSwgU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSk7CiAgICAgIGlmICghc291cmNlcy5sZW5ndGgpIHJldHVybiBmYWxzZTsKICAgICAgY29uc3QgZG9tSWRzID0gX2NvbGxlY3REb21RdWVzdGlvbklkcygpOwogICAgICBjb25zdCBzeW50aCA9IFtdOwogICAgICBzb3VyY2VzLmZvckVhY2goZnVuY3Rpb24gKGl0LCBpZHgpIHsKICAgICAgICBjb25zdCByYXcgPSBpdC5yYXcgfHwgX2JhbmtJdGVtVG9SYXcoaXQpOwogICAgICAgIGlmICghcmF3KSByZXR1cm47CiAgICAgICAgY29uc3QgaWQgPSBkb21JZHNbaWR4XSB8fCBpdC5xaWQgfHwgaXQuaWQgfHwgKCdzeW5fJyArIChpZHggKyAxKSk7CiAgICAgICAgY29uc3Qgc2NvcmUgPSAodHlwZW9mIHJhdy5zY29yZSA9PT0gJ251bWJlcicpID8gcmF3LnNjb3JlIDogMTsKICAgICAgICBjb25zdCBxID0geyBpZDogU3RyaW5nKGlkKSwgc2NvcmU6IHNjb3JlIH07CiAgICAgICAgaWYgKHJhdy50eXBlID09PSAxMykgewogICAgICAgICAgcS5xX3R5cGUgPSAxMzsKICAgICAgICAgIHEuanNvbl9jb250ZW50ID0gSlNPTi5zdHJpbmdpZnkoeyB0eXBlOiAnb2xtLWxpc3QnLCBuYW1lOiAndHJ1ZS1mYWxzZScsIGNoaWxkcmVuOiAocmF3LmFucyB8fCBbXSkubWFwKHYgPT4gKHsgY29ycmVjdDogdiA9PT0gJzEnIHx8IHYgPT09IDEgfHwgdiA9PT0gdHJ1ZSB9KSkgfSk7CiAgICAgICAgfSBlbHNlIGlmIChyYXcudHlwZSA9PT0gNikgewogICAgICAgICAgY29uc3QgbiA9IE1hdGgubWF4KDIsIHJhdy5jb3VudCB8fCAocmF3LmFucyB8fCBbXSkubGVuZ3RoIHx8IDIpOwogICAgICAgICAgcS5xX3R5cGUgPSA2OwogICAgICAgICAgcS5qc29uX2NvbnRlbnQgPSBKU09OLnN0cmluZ2lmeSh7IHR5cGU6ICdvbG0tbGlzdCcsIG5hbWU6ICdsaW5rLWxpc3QnLCBsaXN0VHlwZTogJ21hdGNoaW5nJywgY2hpbGRyZW46IEFycmF5LmZyb20oeyBsZW5ndGg6IG4gfSwgZnVuY3Rpb24gKF8sIG9pKSB7IHJldHVybiB7IGlkeDogb2kgfTsgfSkgfSk7CiAgICAgICAgfSBlbHNlIGlmIChyYXcudHlwZSA9PT0gNCkgewogICAgICAgICAgcS5xX3R5cGUgPSAxMTsKICAgICAgICAgIHEudHlwZSA9ICdmaWxsbWUtaW5wdXQnOwogICAgICAgICAgcS5jb250ZW50ID0gU3RyaW5nKChyYXcuYW5zICYmIHJhdy5hbnNbMF0pIHx8ICcnKTsKICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3QgY291bnQgPSBNYXRoLm1heCg0LCByYXcuY291bnQgfHwgNCk7CiAgICAgICAgICBjb25zdCBjaG9zZW4gPSBuZXcgU2V0KChyYXcuYW5zIHx8IFtdKS5tYXAoYSA9PiBwYXJzZUludChhLCAxMCkpLmZpbHRlcihuID0+IE51bWJlci5pc0Zpbml0ZShuKSkpOwogICAgICAgICAgcS5xX3R5cGUgPSAxOwogICAgICAgICAgcS5qc29uX2NvbnRlbnQgPSBKU09OLnN0cmluZ2lmeSh7IHR5cGU6ICdvbG0tbGlzdCcsIG5hbWU6ICdjaG9pY2UnLCBjaGlsZHJlbjogQXJyYXkuZnJvbSh7IGxlbmd0aDogY291bnQgfSwgZnVuY3Rpb24gKF8sIG9pKSB7IHJldHVybiB7IGNvcnJlY3Q6IGNob3Nlbi5oYXMob2kpIH07IH0pIH0pOwogICAgICAgIH0KICAgICAgICBzeW50aC5wdXNoKHEpOwogICAgICB9KTsKICAgICAgaWYgKCFzeW50aC5sZW5ndGgpIHJldHVybiBmYWxzZTsKICAgICAgU0VTU0lPTi5yYXdfcXVlc3Rpb25zID0gc3ludGg7CiAgICAgIGlmICghYXV0bykgYWRkTG9nKCfwn6esIEThu7FuZyAnICsgc3ludGgubGVuZ3RoICsgJyBjw6J1IHThu6sgxJHDoXAgw6FuIGtoby9zZXJ2ZXIgxJHhu4Mgc+G6tW4gc8OgbmcgbuG7mXAuJywgJ29rJyk7CiAgICAgIF9yZWZyZXNoUUNvdW50KCk7CiAgICAgIHJldHVybiB0cnVlOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgY29uc3QgQVBJX0tFWVdPUkRTID0gWyAnZ2V0LXF1ZXN0aW9uLW9mLWlkcycsICdnZXQtcXVlc3Rpb24/YmVsb25ncz0xJywgJ2dldC1xdWVzdGlvbicsICdnZXQtdGVzdCcsICdnZXQtY3J0LWFucy1maWxlJyBdOwogIGZ1bmN0aW9uIHJlbmRlckFuc3dlcnNCbG9jayhsaXN0LCBoZWFkZXJNc2cpIHsKICAgIGNvbnN0IGJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1sb2dib3giKTsKICAgIGlmICghYm94KSByZXR1cm47CiAgICBsZXQgYmxvY2sgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgidGwtYW5zLWJsb2NrIik7CiAgICBpZiAoIWJsb2NrKSB7CiAgICAgIGJsb2NrID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiZGl2Iik7CiAgICAgIGJsb2NrLmlkID0gInRsLWFucy1ibG9jayI7CiAgICAgIGJsb2NrLnN0eWxlLmNzc1RleHQgPSAiYm9yZGVyLXRvcDoxcHggZGFzaGVkIHJnYmEoMjU1LDE5Myw3LC4zNSk7bWFyZ2luLXRvcDo0cHg7cGFkZGluZy10b3A6NHB4IjsKICAgICAgYm94LmFwcGVuZENoaWxkKGJsb2NrKTsKICAgIH0KICAgIGJsb2NrLmlubmVySFRNTCA9ICIiOwogICAgaWYgKGhlYWRlck1zZykgYWRkTG9nKGhlYWRlck1zZywgIm9rIik7CiAgICBjb25zdCBpdGVtcyA9IEFycmF5LmlzQXJyYXkobGlzdCkgPyBsaXN0IDogW107CiAgICBsZXQgaSA9IDA7CiAgICBmdW5jdGlvbiBjaHVuaygpIHsKICAgICAgY29uc3QgZnJhZyA9IGRvY3VtZW50LmNyZWF0ZURvY3VtZW50RnJhZ21lbnQoKTsKICAgICAgZm9yIChsZXQgbiA9IDA7IG4gPCAxMCAmJiBpIDwgaXRlbXMubGVuZ3RoOyBuKyssIGkrKykgewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBxID0gaXRlbXNbaV07CiAgICAgICAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiZGl2Iik7CiAgICAgICAgICBkLmNsYXNzTmFtZSA9ICJ0bC1sb2cgb2siOwogICAgICAgICAgY29uc3QgYW5zID0gKHEuYW5zd2VycyB8fCBbXSkuam9pbigiIHwgIik7CiAgICAgICAgICBkLmlubmVySFRNTCA9ICI8Yj5RIiArIChxLmluZGV4IHx8IChpICsgMSkpICsgIjo8L2I+ICIgKyBfZXNjQmFuayhTdHJpbmcocS50aXRsZSB8fCAiIikuc3Vic3RyaW5nKDAsIDYwKSkgKyAnIOKGkiA8c3BhbiBzdHlsZT0iY29sb3I6I2ZmYzEwNztmb250LXdlaWdodDo3MDA7Ij4nICsgX2VzY0JhbmsoYW5zKSArICI8L3NwYW4+IjsKICAgICAgICAgIGZyYWcuYXBwZW5kQ2hpbGQoZCk7CiAgICAgICAgfSBjYXRjaCAoXykgeyAvKiBt4buZdCBjw6J1IGzhu5dpIGtow7RuZyDEkcaw4bujYyBsw6BtIGjhu49uZyBj4bqjIGto4buRaSBoaeG7g24gdGjhu4sgKi8gfQogICAgICB9CiAgICAgIGJsb2NrLmFwcGVuZENoaWxkKGZyYWcpOwogICAgICBib3guc2Nyb2xsVG9wID0gYm94LnNjcm9sbEhlaWdodDsKICAgICAgaWYgKGkgPCBpdGVtcy5sZW5ndGgpIHNldFRpbWVvdXQoY2h1bmssIDI1KTsKICAgICAgZWxzZSBhZGRMb2coIuKchSDEkMOjIGhp4buDbiB0aOG7iyAiICsgaXRlbXMubGVuZ3RoICsgIiDEkcOhcCDDoW4iLCAib2siKTsKICAgIH0KICAgIGNodW5rKCk7CiAgfQogIGZ1bmN0aW9uIGhhbmRsZVJhd1Jlc3BvbnNlKHVybCwgdGV4dCkgewogICAgaWYgKCF1cmwgfHwgIXRleHQpIHJldHVybjsKICAgIGlmICh1cmwuaW5kZXhPZignZ2V0LWNydC1hbnMtZmlsZScpICE9PSAtMSkgeyB0cnkgeyBoYW5kbGVBbnNGaWxlUmVzcG9uc2UodXJsLCB0ZXh0KTsgfSBjYXRjaCAoXykge30gcmV0dXJuOyB9CiAgICBjb25zdCBpc1FBcGkgPSBBUElfS0VZV09SRFMuc29tZShrID0+IHVybC5pbmNsdWRlcyhrKSk7CiAgICBjb25zdCBpc0xlZyA9IHVybC5pbmNsdWRlcygnZ2V0LXF1ZXN0aW9uJykgfHwgdXJsLmluY2x1ZGVzKCdnZXQtdGVzdCcpIHx8IHRleHQuaW5jbHVkZXMoJ2pzb25fY29udGVudCcpIHx8IHRleHQuaW5jbHVkZXMoJyJxdWVzdGlvbnMiJyk7CiAgICBpZiAoIWlzUUFwaSAmJiAhaXNMZWcpIHJldHVybjsKICAgIGxldCBkYXRhOwogICAgdHJ5IHsKICAgICAgZGF0YSA9IEpTT04ucGFyc2UodGV4dCk7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybjsKICAgIH0KICAgIGxldCBxTGlzdCA9IGRhdGEucXVlc3Rpb25zIHx8IGRhdGEuZGF0YSB8fCBkYXRhLmFuc3dlcnMgfHwgKEFycmF5LmlzQXJyYXkoZGF0YSkgPyBkYXRhIDogbnVsbCk7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIHFMaXN0ICYmIHFMaXN0LnF1ZXN0aW9ucykgcUxpc3QgPSBxTGlzdC5xdWVzdGlvbnM7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIGRhdGEuZGF0YSAmJiBBcnJheS5pc0FycmF5KGRhdGEuZGF0YS5xdWVzdGlvbnMpKSBxTGlzdCA9IGRhdGEuZGF0YS5xdWVzdGlvbnM7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIGRhdGEucmVzdWx0ICYmIGRhdGEucmVzdWx0LnF1ZXN0aW9ucykgcUxpc3QgPSBkYXRhLnJlc3VsdC5xdWVzdGlvbnM7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpICYmIEFycmF5LmlzQXJyYXkoZGF0YS5pdGVtcykpIHFMaXN0ID0gZGF0YS5pdGVtczsKICAgIGlmICghQXJyYXkuaXNBcnJheShxTGlzdCkgfHwgcUxpc3QubGVuZ3RoID09PSAwKSByZXR1cm47CiAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBxTGlzdDsKICAgIGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0KICAgIF9iYW5rUmV0cnkgPSAwOwogICAgU0VTU0lPTi5tZXRhLmlkX3VzZXIgPSBxTGlzdFswXT8uaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKTsKICAgIFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlID0gZGF0YS5pZF9jb3Vyc2V3YXJlIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpX2MnKTsKICAgIFNFU1NJT04ubWV0YS5pZF9jYXRlID0gZGF0YS5pZF9jYXRlIHx8IGRhdGEuaWRfZXhhbSB8fCByaXBJZEZyb21VcmwoKTsKICAgIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPSBkYXRhLnN1YmplY3RfbmFtZSB8fCBkYXRhLnN1YmplY3QgfHwgZGF0YS5jYXRlX25hbWUgfHwgZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID0gZGF0YS50aXRsZSB8fCBkYXRhLm5hbWUgfHwgZGF0YS5leGVyY2lzZV90aXRsZSB8fCBkZXRlY3RFeGVyY2lzZVRpdGxlKCkgfHwgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgPSBkYXRhLnN1YmplY3RfaWQgfHwgZGF0YS5jYXRlX2lkIHx8IFNFU1NJT04ubWV0YS5zdWJqZWN0X2lkIHx8IG51bGw7CiAgICByZWZyZXNoU3ViamVjdFRpdGxlVUkoKTsKICAgIFNFU1NJT04ubWV0YS5pZF9zY2hvb2wgPSBkZXRlY3RTY2hvb2xJRChkYXRhKTsKICAgIFNFU1NJT04ubWV0YS5pZF9ncm91cCA9IGRldGVjdEdyb3VwSUQoKTsKICAgIGNvbnN0IG10ID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKTsKICAgIFNFU1NJT04ubWV0YS5jc3JmX3Rva2VuID0gbXQgPyBtdC5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSA6IHdpbmRvdy5jc3JmX3Rva2VuIHx8ICcnOwogICAgaWYgKHdpbmRvdy50b3RhbF90aW1lKSBTRVNTSU9OLnZpZGVvX2xlbmd0aCA9IE1hdGguY2VpbCh3aW5kb3cudG90YWxfdGltZSk7IGVsc2UgaWYgKGRhdGEudG90YWxfdGltZSkgU0VTU0lPTi52aWRlb19sZW5ndGggPSBNYXRoLmNlaWwoZGF0YS50b3RhbF90aW1lKTsKICAgIGlmIChkYXRhLnR5cGUgPT0gNSB8fCB3aW5kb3cubG9jYXRpb24uaHJlZi5pbmNsdWRlcygndmlkZW8nKSB8fCBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCd2aWRlbyxpZnJhbWVbc3JjKj0ieW91dHViZSJdJykpIFNFU1NJT04uYXV0b19tb2RlID0gJ3ZpZGVvJzsgZWxzZSBpZiAoZGF0YS50eXBlX2V4YW0gPT0gMSB8fCBkYXRhLmlzX2V4YW0gPT0gMSB8fCB3aW5kb3cuaXNfZXhhbSA9PSAxIHx8IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJy50aW1lLWNvdW50ZG93biwjc3VibWl0LXRlc3QnKSkgU0VTU0lPTi5hdXRvX21vZGUgPSAnZXhhbSc7IGVsc2UgU0VTU0lPTi5hdXRvX21vZGUgPSAncHJhY3RpY2UnOwogICAgY29uc3QgcWNFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1xY291bnQnKTsKICAgIGNvbnN0IG1kRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZS1kZXRlY3RlZCcpOwogICAgaWYgKHFjRWwpIHFjRWwudGV4dENvbnRlbnQgPSBxTGlzdC5sZW5ndGg7CiAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgaWYgKG1kRWwpIHsKICAgICAgbWRFbC50ZXh0Q29udGVudCA9IFNFU1NJT04uYXV0b19tb2RlLnRvVXBwZXJDYXNlKCk7CiAgICAgIGNvbnN0IG1zID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKTsKICAgICAgaWYgKG1zKSBtcy52YWx1ZSA9IFNFU1NJT04uYXV0b19tb2RlOwogICAgfQogICAgYWRkTG9nKGDwn5OlIFske1NFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJ23DtG4gPyd9XSR7U0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID8gJyDCtyAnICsgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIDogJyd9IOKAlCBu4bqhcCAke3FMaXN0Lmxlbmd0aH0gY8OidSBo4buPaSAoJHtTRVNTSU9OLmF1dG9fbW9kZX0pLi4uYCwgJ2luZm8nKTsKICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBDaMawYSBjw7Mga2V5IOKAlCBraMO0bmcgdGjhu4MgZ2nhuqNpIG3Doy4nLCAnd2FybicpOwogICAgICByZXR1cm47CiAgICB9CiAgICBhZGRMb2coJ/CflIQgU2VydmVyIMSRYW5nIGdp4bqjaSAnICsgcUxpc3QubGVuZ3RoICsgJyBjw6J1Li4uJywgJ2luZm8nKTsKICAgIGdtUG9zdCgnL3Byb2Nlc3MnLCB7CiAgICAgIGtleToga2V5LAogICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgIHF1ZXN0aW9uczogcUxpc3QsCiAgICAgIG1ldGE6IHsKICAgICAgICBpZF91c2VyOiBTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKSwKICAgICAgICBpZF9jYXRlOiBTRVNTSU9OLm1ldGEuaWRfY2F0ZSwKICAgICAgICBpZF9jb3Vyc2V3YXJlOiBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSwKICAgICAgICBzdWJqZWN0X25hbWU6IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJycsCiAgICAgICAgZXhlcmNpc2VfdGl0bGU6IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJywKICAgICAgICBzdWJqZWN0X2lkOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9pZCB8fCBudWxsLAogICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpCiAgICAgIH0KICAgIH0pLnRoZW4ocmVzdWx0ID0+IHsKICAgICAgaWYgKCEocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSkgewogICAgICAgIGFkZExvZygn4p2MIFNlcnZlcjogJyArIChyZXN1bHQubWVzc2FnZSB8fCAnTOG7l2kgZ2nhuqNpIG3DoycpLCAnZXJyJyk7CiAgICAgICAgdHJ5IHsgX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKHRydWUpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAoIUFycmF5LmlzQXJyYXkocmVzdWx0LnF1ZXN0aW9ucykgfHwgIXJlc3VsdC5xdWVzdGlvbnMubGVuZ3RoKSB7CiAgICAgICAgYWRkTG9nKCfihLnvuI8gU2VydmVyIGNoxrBhIGPDsyDEkcOhcCDDoW4g4oCUIHThu7EgdHJhIGtobyDEkcOhcCDDoW4uJywgJ3dhcm4nKTsKICAgICAgICB0cnkgeyBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2sodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGNvbnN0IF9fdmFsaWRBbnMgPSAocmVzdWx0LnF1ZXN0aW9ucyB8fCBbXSkuc29tZShxID0+IEFycmF5LmlzQXJyYXkocS5hbnN3ZXJzKSAmJiBxLmFuc3dlcnMuc29tZShhID0+IGEgJiYgYSAhPT0gJ0tow7RuZyB04buxIMSR4buZbmcgdHLDrWNoIHh14bqldCDEkcaw4bujYy4nICYmIGEgIT09ICdM4buXaSBnaeG6o2kgbcOjJyAmJiBhLmluZGV4T2YoJ3F1w6EgbOG7m24nKSA9PT0gLTEpKTsKICAgICAgaWYgKCFfX3ZhbGlkQW5zKSB7CiAgICAgICAgYWRkTG9nKCfimqDvuI8gxJDDoXAgw6FuIHNlcnZlciBjaMawYSBo4bujcCBs4buHIOKAlCB04buxIHRyYSBraG8gxJHDoXAgw6FuLicsICd3YXJuJyk7CiAgICAgICAgdHJ5IHsgX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKHRydWUpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICByZW5kZXJBbnN3ZXJzQmxvY2socmVzdWx0LnF1ZXN0aW9ucywgIiIpOwogICAgfSkuY2F0Y2goZSA9PiB7CiAgICAgIGFkZExvZygn4p2MIEzhu5dpIGvhur90IG7hu5FpIHNlcnZlcjogJyArIGUubWVzc2FnZSwgJ2VycicpOwogICAgICB0cnkgeyBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2sodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9CiAgICB9KTsKICB9CiAgKGZ1bmN0aW9uIGluamVjdFBhZ2VIb29rKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgY29kZSA9ICcoJyArIGZ1bmN0aW9uKCkgewogICAgICAgIGlmICh3aW5kb3cuX190bF9ob29rZWQpIHJldHVybjsKICAgICAgICB3aW5kb3cuX190bF9ob29rZWQgPSB0cnVlOwogICAgICAgIHdpbmRvdy5fX2t2X3FfYnVmID0gd2luZG93Ll9fa3ZfcV9idWYgfHwgW107CiAgICAgICAgZnVuY3Rpb24gX190bF9icmlkZ2VFbCgpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHZhciBiID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ19fdGxfcWJyaWRnZScpOwogICAgICAgICAgICBpZiAoIWIpIHsKICAgICAgICAgICAgICBiID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgICAgICAgYi5pZCA9ICdfX3RsX3FicmlkZ2UnOwogICAgICAgICAgICAgIGIuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgICAgICAgICAoZG9jdW1lbnQuYm9keSB8fCBkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQpLmFwcGVuZENoaWxkKGIpOwogICAgICAgICAgICB9CiAgICAgICAgICAgIHJldHVybiBiOwogICAgICAgICAgfSBjYXRjaCAoZSkgeyByZXR1cm4gbnVsbDsgfQogICAgICAgIH0KICAgICAgICBmdW5jdGlvbiBfX3RsX3B1c2godXJsLCB0ZXh0KSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB3aW5kb3cuX19rdl9xX2J1Zi5wdXNoKHsKICAgICAgICAgICAgICB1cmw6IHVybCwKICAgICAgICAgICAgICB0ZXh0OiB0ZXh0LAogICAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICB0cnkgeyBpZiAod2luZG93LnBhcmVudCAmJiB3aW5kb3cucGFyZW50ICE9PSB3aW5kb3cgJiYgQXJyYXkuaXNBcnJheSh3aW5kb3cucGFyZW50Ll9fa3ZfcV9idWYpKSB3aW5kb3cucGFyZW50Ll9fa3ZfcV9idWYucHVzaCh7IHVybDogdXJsLCB0ZXh0OiB0ZXh0LCB0czogRGF0ZS5ub3coKSB9KTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgdmFyIGIgPSBfX3RsX2JyaWRnZUVsKCk7CiAgICAgICAgICAgIGlmIChiKSB7CiAgICAgICAgICAgICAgdHJ5IHsgYi5zZXRBdHRyaWJ1dGUoJ2RhdGEtbGF0ZXN0JywgSlNPTi5zdHJpbmdpZnkoeyB1cmw6IHVybCwgdGV4dDogdGV4dCB9KSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgICAgdHJ5IHsgYi5kaXNwYXRjaEV2ZW50KG5ldyBDdXN0b21FdmVudCgnX190bF9xYnJpZGdlJywgeyBkZXRhaWw6IHsgdXJsOiB1cmwsIHRleHQ6IHRleHQgfSB9KSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgICAgdHJ5IHsgZG9jdW1lbnQuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ19fa3ZfcWRhdGEnLCB7IGRldGFpbDogeyB1cmw6IHVybCwgdGV4dDogdGV4dCB9IH0pKTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgd2luZG93LmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCdfX2t2X3FkYXRhJywgewogICAgICAgICAgICAgIGRldGFpbDogewogICAgICAgICAgICAgICAgdXJsOiB1cmwsCiAgICAgICAgICAgICAgICB0ZXh0OiB0ZXh0CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9KSk7CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICBmdW5jdGlvbiBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIG1ldGhvZCwgYm9keSkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIHUgPSAodXJsIHx8ICcnKS50b0xvd2VyQ2FzZSgpOwogICAgICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgIT09IC0xKSB7CiAgICAgICAgICAgICAgd2luZG93Ll9fdGxfbGFzdF9hbnNyZXEgPSB7IHVybDogdXJsLCBtZXRob2Q6IG1ldGhvZCB8fCAnR0VUJywgYm9keTogYm9keSB8fCBudWxsLCB0czogRGF0ZS5ub3coKSB9OwogICAgICAgICAgICB9CiAgICAgICAgICAgIGlmICh1LmluZGV4T2YoJ2dldC1xdWVzdGlvbicpICE9PSAtMSB8fCB1LmluZGV4T2YoJ2dldC10ZXN0JykgIT09IC0xKSB7CiAgICAgICAgICAgICAgd2luZG93Ll9fdGxfbGFzdF9xcmVxID0gewogICAgICAgICAgICAgICAgdXJsOiB1cmwsCiAgICAgICAgICAgICAgICBtZXRob2Q6IG1ldGhvZCB8fCAnR0VUJywKICAgICAgICAgICAgICAgIGJvZHk6IGJvZHkgfHwgbnVsbCwKICAgICAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgdmFyIF9fbyA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuOwogICAgICAgIHZhciBfX3MgPSBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgICAgICBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbiA9IGZ1bmN0aW9uKG0sIHUpIHsKICAgICAgICAgIHRoaXMuX190bF91cmwgPSB1OwogICAgICAgICAgcmV0dXJuIF9fby5hcHBseSh0aGlzLCBhcmd1bWVudHMpOwogICAgICAgIH07CiAgICAgICAgdHJ5IHsgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4uX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQgPSBmdW5jdGlvbihib2R5KSB7CiAgICAgICAgICB2YXIgc2VsZiA9IHRoaXM7CiAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcShzZWxmLl9fdGxfdXJsIHx8ICcnLCAnUE9TVCcsIGJvZHkgfHwgbnVsbCk7CiAgICAgICAgICB0aGlzLmFkZEV2ZW50TGlzdGVuZXIoJ2xvYWQnLCBmdW5jdGlvbigpIHsKICAgICAgICAgICAgaWYgKHNlbGYuc3RhdHVzID09PSAyMDApIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0pOwogICAgICAgICAgcmV0dXJuIF9fcy5hcHBseSh0aGlzLCBhcmd1bWVudHMpOwogICAgICAgIH07CiAgICAgICAgdHJ5IHsgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQuX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgdmFyIF9fZiA9IHdpbmRvdy5mZXRjaDsKICAgICAgICB3aW5kb3cuZmV0Y2ggPSBmdW5jdGlvbigpIHsKICAgICAgICAgIHZhciBhcmdzID0gYXJndW1lbnRzOwogICAgICAgICAgdmFyIHVybCA9IHR5cGVvZiBhcmdzWzBdID09PSAnc3RyaW5nJyA/IGFyZ3NbMF0gOiBhcmdzWzBdICYmIGFyZ3NbMF0udXJsID8gYXJnc1swXS51cmwgOiAnJzsKICAgICAgICAgIHZhciBvcHRzID0gYXJnc1sxXSB8fCAodHlwZW9mIGFyZ3NbMF0gPT09ICdvYmplY3QnID8gYXJnc1swXSA6IG51bGwpOwogICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEodXJsLCBvcHRzICYmIG9wdHMubWV0aG9kIHx8ICdHRVQnLCBvcHRzICYmIG9wdHMuYm9keSB8fCBudWxsKTsKICAgICAgICAgIHJldHVybiBfX2YuYXBwbHkodGhpcywgYXJncykudGhlbihmdW5jdGlvbihyZXMpIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICB2YXIgY2wgPSByZXMuY2xvbmUoKTsKICAgICAgICAgICAgICBjbC50ZXh0KCkudGhlbihmdW5jdGlvbih0KSB7CiAgICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgICBfX3RsX3B1c2godXJsIHx8IHJlcy51cmwgfHwgJycsIHQpOwogICAgICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgcmV0dXJuIHJlczsKICAgICAgICAgIH0pOwogICAgICAgIH07CiAgICAgICAgdHJ5IHsgd2luZG93LmZldGNoLl9fa3ZPd24gPSB0cnVlOyB9IGNhdGNoIChlKSB7fQogICAgICAgIGZ1bmN0aW9uIF9fdGxfaG9va0ZyYW1lKHcpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGlmICghdyB8fCB3Ll9fdGxfaG9va2VkX2ZyYW1lKSByZXR1cm47CiAgICAgICAgICAgIHcuX190bF9ob29rZWRfZnJhbWUgPSB0cnVlOwogICAgICAgICAgICB3Ll9fa3ZfcV9idWYgPSB3Ll9fa3ZfcV9idWYgfHwgW107CiAgICAgICAgICAgIHZhciBveCA9IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgICAgICAgIHZhciBvcyA9IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQ7CiAgICAgICAgICAgIHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4gPSBmdW5jdGlvbihtLCB1KSB7IHRoaXMuX190bF91cmwgPSB1OyByZXR1cm4gb3guYXBwbHkodGhpcywgYXJndW1lbnRzKTsgfTsKICAgICAgICAgICAgdHJ5IHsgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3Blbi5fX2t2T3duID0gdHJ1ZTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKGJvZHkpIHsKICAgICAgICAgICAgICB2YXIgc2VsZiA9IHRoaXM7CiAgICAgICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEoc2VsZi5fX3RsX3VybCB8fCAnJywgJ1BPU1QnLCBib2R5IHx8IG51bGwpOwogICAgICAgICAgICAgIHNlbGYuYWRkRXZlbnRMaXN0ZW5lcignbG9hZCcsIGZ1bmN0aW9uKCkgewogICAgICAgICAgICAgICAgaWYgKHNlbGYuc3RhdHVzID09PSAyMDApIHsgdHJ5IHsgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOyB9IGNhdGNoIChlKSB7fSB9CiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgcmV0dXJuIG9zLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7CiAgICAgICAgICAgIH07CiAgICAgICAgICAgIHRyeSB7IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQuX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIHZhciBvZiA9IHcuZmV0Y2g7CiAgICAgICAgICAgIHcuZmV0Y2ggPSBmdW5jdGlvbigpIHsKICAgICAgICAgICAgICB2YXIgYXJncyA9IGFyZ3VtZW50czsKICAgICAgICAgICAgICB2YXIgdXJsID0gdHlwZW9mIGFyZ3NbMF0gPT09ICdzdHJpbmcnID8gYXJnc1swXSA6IChhcmdzWzBdICYmIGFyZ3NbMF0udXJsKSB8fCAnJzsKICAgICAgICAgICAgICB2YXIgb3B0cyA9IGFyZ3NbMV0gfHwgKHR5cGVvZiBhcmdzWzBdID09PSAnb2JqZWN0JyA/IGFyZ3NbMF0gOiBudWxsKTsKICAgICAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIChvcHRzICYmIG9wdHMubWV0aG9kKSB8fCAnR0VUJywgKG9wdHMgJiYgb3B0cy5ib2R5KSB8fCBudWxsKTsKICAgICAgICAgICAgICByZXR1cm4gb2YuYXBwbHkodGhpcywgYXJncykudGhlbihmdW5jdGlvbihyZXMpIHsKICAgICAgICAgICAgICAgIHRyeSB7IHJlcy5jbG9uZSgpLnRleHQoKS50aGVuKGZ1bmN0aW9uKHQpIHsgX190bF9wdXNoKHVybCB8fCByZXMudXJsIHx8ICcnLCB0KTsgfSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgICAgICByZXR1cm4gcmVzOwogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICB9OwogICAgICAgICAgICB0cnkgeyB3LmZldGNoLl9fa3ZPd24gPSB0cnVlOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgZnVuY3Rpb24gX190bF9ob29rRnJhbWVzKCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGZyYW1lcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2lmcmFtZSxmcmFtZScpOwogICAgICAgICAgICBmb3IgKHZhciBpID0gMDsgaSA8IGZyYW1lcy5sZW5ndGg7IGkrKykgewogICAgICAgICAgICAgIHRyeSB7IF9fdGxfaG9va0ZyYW1lKGZyYW1lc1tpXS5jb250ZW50V2luZG93KTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgX190bF9ob29rRnJhbWVzKCk7CiAgICAgICAgdmFyIF9fZnJhbWVJdiA9IHNldEludGVydmFsKF9fdGxfaG9va0ZyYW1lcywgMTUwMCk7CiAgICAgICAgc2V0VGltZW91dChmdW5jdGlvbigpIHsgdHJ5IHsgY2xlYXJJbnRlcnZhbChfX2ZyYW1lSXYpOyB9IGNhdGNoIChlKSB7fSB9LCAxMjAwMDApOwogICAgICB9ICsgJykoKTsnOwogICAgICBsZXQgX19pbmpUcmllcyA9IDA7CiAgICAgIGZ1bmN0aW9uIF9faW5qZWN0SG9vaygpewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBzRWwgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzY3JpcHQnKTsKICAgICAgICAgIHNFbC50ZXh0Q29udGVudCA9IGNvZGU7CiAgICAgICAgICAoZG9jdW1lbnQuaGVhZCB8fCBkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQpLmFwcGVuZENoaWxkKHNFbCk7CiAgICAgICAgICBzRWwucmVtb3ZlKCk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICBpZiAoKytfX2lualRyaWVzIDwgMTUpIHNldFRpbWVvdXQoX19pbmplY3RIb29rLCA2MDApOyAvLyBbdjQ4XSBpT1MgRm9jdXM6IGhlYWQvZG9jdW1lbnQgY2h1YSBzYW4gc2FuZyB0aGkgdGh1IGxhaQogICAgICB9CiAgICAgIF9faW5qZWN0SG9vaygpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBjb25zb2xlLndhcm4oJ1tUTF0gaW5qZWN0IGZhaWwnLCBlKTsKICAgIH0KICB9KSgpOwogIGZ1bmN0aW9uIHNldHVwS1ZCdWZSZWFkZXIoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBVVyA9IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICBsZXQgcHJvY2Vzc2VkID0gMDsKICAgICAgZnVuY3Rpb24gZHJhaW4oKSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICBpZiAoIUFycmF5LmlzQXJyYXkoYnVmKSB8fCBidWYubGVuZ3RoIDw9IHByb2Nlc3NlZCkgcmV0dXJuOwogICAgICAgICAgZm9yIChsZXQgaSA9IHByb2Nlc3NlZDsgaSA8IGJ1Zi5sZW5ndGg7IGkrKykgewogICAgICAgICAgICBjb25zdCBpdCA9IGJ1ZltpXTsKICAgICAgICAgICAgaWYgKGl0ICYmIGl0LnVybCAmJiBpdC50ZXh0KSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKGl0LnVybCwgaXQudGV4dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgcHJvY2Vzc2VkID0gYnVmLmxlbmd0aDsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIHRyeSB7CiAgICAgICAgVVcuYWRkRXZlbnRMaXN0ZW5lcignX19rdl9xZGF0YScsIGZ1bmN0aW9uKGV2dCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgY29uc3QgZCA9IGV2dCAmJiBldnQuZGV0YWlsOwogICAgICAgICAgICBpZiAoZCAmJiBkLnVybCAmJiBkLnRleHQpIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoZC51cmwsIGQudGV4dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9KTsKICAgICAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdfX2t2X3FkYXRhJywgZnVuY3Rpb24oZXZ0KSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBjb25zdCBkID0gZXZ0ICYmIGV2dC5kZXRhaWw7CiAgICAgICAgICAgIGlmIChkICYmIGQudXJsICYmIGQudGV4dCkgewogICAgICAgICAgICAgIHRyeSB7IGhhbmRsZVJhd1Jlc3BvbnNlKGQudXJsLCBkLnRleHQpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYnVmKSkgcHJvY2Vzc2VkID0gYnVmLmxlbmd0aDsKICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9KTsKICAgICAgICB2YXIgYnJpZGdlRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX190bF9xYnJpZGdlJyk7CiAgICAgICAgaWYgKGJyaWRnZUVsKSB7CiAgICAgICAgICBicmlkZ2VFbC5hZGRFdmVudExpc3RlbmVyKCdfX3RsX3FicmlkZ2UnLCBmdW5jdGlvbihldnQpIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICBjb25zdCBkID0gZXZ0ICYmIGV2dC5kZXRhaWw7CiAgICAgICAgICAgICAgaWYgKGQgJiYgZC51cmwgJiYgZC50ZXh0KSB7CiAgICAgICAgICAgICAgICB0cnkgeyBoYW5kbGVSYXdSZXNwb25zZShkLnVybCwgZC50ZXh0KTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgIH0pOwogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGxhdGVzdCA9IGJyaWRnZUVsLmdldEF0dHJpYnV0ZSgnZGF0YS1sYXRlc3QnKTsKICAgICAgICAgICAgaWYgKGxhdGVzdCkgewogICAgICAgICAgICAgIHZhciBwID0gSlNPTi5wYXJzZShsYXRlc3QpOwogICAgICAgICAgICAgIGlmIChwICYmIHAudXJsICYmIHAudGV4dCkgaGFuZGxlUmF3UmVzcG9uc2UocC51cmwsIHAudGV4dCk7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgICBkcmFpbigpOwogICAgICBpZiAoZG9jdW1lbnQucmVhZHlTdGF0ZSA9PT0gJ2xvYWRpbmcnKSBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdET01Db250ZW50TG9hZGVkJywgZHJhaW4pOyBlbHNlIHNldFRpbWVvdXQoZHJhaW4sIDgwMCk7CiAgICAgIGNvbnN0IGl2ID0gc2V0SW50ZXJ2YWwoZHJhaW4sIDE1MCk7CiAgICAgIHNldFRpbWVvdXQoKCkgPT4gY2xlYXJJbnRlcnZhbChpdiksIDkwZTMpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgc2V0dXBLVkJ1ZlJlYWRlcigpOwogIGFzeW5jIGZ1bmN0aW9uIHN0YXJ0dXAoKSB7CiAgICB0cnkgeyBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbSgnX3RsX3JlbW90ZV9sb2NrZWQnKTsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oJ190bF9wb2lzb25lZCcpOyB9IGNhdGNoIChfKSB7fQogICAgY29uc3Qgc3RvcmVkS2V5ID0gX3NMUy5nZXQoTFNfS0VZKTsKICAgIGNvbnN0IHN0b3JlZEV4cCA9IF9zTFMuZ2V0KExTX0VYUCk7CiAgICBpZiAoc3RvcmVkS2V5KSB7CiAgICAgIGlmIChzdG9yZWRFeHApIHsKICAgICAgICBjb25zdCBleHBEYXRlID0gbmV3IERhdGUoc3RvcmVkRXhwKTsKICAgICAgICBjb25zdCBub3cgPSBuZXcgRGF0ZTsKICAgICAgICBpZiAoIWlzTmFOKGV4cERhdGUpICYmIGV4cERhdGUgPCBub3cpIHsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICAgICAgICB0cnkgeyBfc0xTLmRlbChMU19NQUlOX09LKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgIGJ1aWxkTG9ja1NjcmVlbign4o+wIEtleSDEkcOjIGjhur90IGjhuqFuISBWdWkgbMOybmcgbmjhuq1wIGtleSBt4bubaS4nKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgIH0KICAgICAgdHJ5IHsKICAgICAgICBDVVJSRU5UX0tFWSA9IHN0b3JlZEtleTsKICAgICAgICBLRVlfU1RBVFVTID0geyB2YWxpZDogdHJ1ZSwgdHlwZTogX3NMUy5nZXQoTFNfVFlQRSkgfHwgJ1RIVU9ORycsIGV4cGlyZXNfYXQ6IHN0b3JlZEV4cCB8fCAnJyB9OwogICAgICAgIGNyZWF0ZVVJKHRydWUpOwogICAgICAgIGNvbnN0IGN1cnJlbnRPbG0gPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy92ZXJpZnknLCB7CiAgICAgICAgICBrZXk6IHN0b3JlZEtleSwKICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgIG9sbV91c2VyOiBjdXJyZW50T2xtCiAgICAgICAgfSk7CiAgICAgICAgaWYgKHIuc3VjY2VzcyB8fCByLnZhbGlkKSB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSByLm9sbV91c2VyIHx8IHIub2xtX2FjY291bnQgfHwgJyc7CiAgICAgICAgICBpZiAoc2VydmVyT2xtICYmIGN1cnJlbnRPbG0gJiYgY3VycmVudE9sbSAhPT0gJ0tob25nWGFjRGluaCcpIHsKICAgICAgICAgICAgaWYgKHNlcnZlck9sbS50b0xvd2VyQ2FzZSgpICE9PSBjdXJyZW50T2xtLnRvTG93ZXJDYXNlKCkpIHsKICAgICAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19LRVkpOwogICAgICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX1RZUEUpOwogICAgICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICAgICAgICAgICAgaGFuZGxlT2xtTWlzbWF0Y2goc2VydmVyT2xtLCBjdXJyZW50T2xtKTsKICAgICAgICAgICAgICByZXR1cm47CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIEtFWV9TVEFUVVMgPSB7IHZhbGlkOiB0cnVlLCB0eXBlOiByLnR5cGUsIGV4cGlyZXNfYXQ6IHIuZXhwaXJlc19hdCB9OwogICAgICAgICAgX3NMUy5zZXQoTFNfVFlQRSwgci50eXBlIHx8ICdUSFVPTkcnKTsKICAgICAgICAgIF9zTFMuc2V0KExTX0VYUCwgci5leHBpcmVzX2F0IHx8ICcnKTsKICAgICAgICAgIGlmIChyLnVpX3RoZW1lKSBfYXBwbHlSZW1vdGVUaGVtZShyLnVpX3RoZW1lKTsKICAgICAgICB9IGVsc2UgewogICAgICAgICAgaWYgKHIgJiYgci5pbmZyYUVycm9yKSB7CiAgICAgICAgICAgIGFkZExvZygn4pqg77iPIEzhu5dpIGvhur90IHNlcnZlciDigJQgZ2nhu68gZ2lhbyBkaeG7h24sIHThu7EgdGjhu60gbOG6oWkgbmjhu4twIHNhdSAoa2jDtG5nIHhvw6Ega2V5KS4nLCAnd2FybicpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBpZiAociAmJiByLl9odHRwU3RhdHVzID09PSA0MDQpIHsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnVGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgdHJ5IHsgX3B1cmdlTWFpblVJKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19LRVkpOwogICAgICAgICAgdHJ5IHsgX3NMUy5kZWwoTFNfTUFJTl9PSyk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBidWlsZExvY2tTY3JlZW4oci5tZXNzYWdlIHx8ICdLZXkga2jDtG5nIGPDsm4gaOG7o3AgbOG7hyEnKTsKICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKG5ldEVycikgewogICAgICAgIGFkZExvZygn4pqg77iPIEzhu5dpIGvhur90IHNlcnZlciB2dWkgbMOybmcga8OtY2ggaG/huqF0IGzhuqFpIGtleSDhu58gbWVudSDEkcSDbmcgbmjhuq1wIGtleSDigJQgZ2nhu68gZ2lhbyBkaeG7h24sIHThu7EgdGjhu60gbOG6oWkgbmjhu4twIHNhdS4nLCAnd2FybicpOwogICAgICB9CiAgICB9IGVsc2UgewogICAgICBidWlsZExvY2tTY3JlZW4oKTsKICAgIH0KICAgIHNldEludGVydmFsKGFzeW5jICgpID0+IHsKICAgICAgaWYgKCFDVVJSRU5UX0tFWSkgcmV0dXJuOwogICAgICB0cnkgewogICAgICAgIGNvbnN0IGN1cnJlbnRPbG0gPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy92ZXJpZnknLCB7CiAgICAgICAgICBrZXk6IENVUlJFTlRfS0VZLAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgb2xtX3VzZXI6IGN1cnJlbnRPbG0KICAgICAgICB9KTsKICAgICAgICBpZiAociAmJiByLnJldm9rZWQpIHsKICAgICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgdGh1IGjhu5NpIHF1eeG7gW46IHRoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGlmIChyICYmIHIuaW5mcmFFcnJvcikgcmV0dXJuOwogICAgICAgIGlmICghKHIuc3VjY2VzcyB8fCByLnZhbGlkKSkgewogICAgICAgICAgaWYgKHIgJiYgci5faHR0cFN0YXR1cyA9PT0gNDA0KSB7CiAgICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1RoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIHRyeSB7IF9wdXJnZU1haW5VSSgpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgIHRyeSB7IF9zTFMuZGVsKExTX01BSU5fT0spOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgICAgICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgICAgICAgIHRva2VuOiBudWxsLAogICAgICAgICAgICBleHA6IDAsCiAgICAgICAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgICAgICAgc2VxOiAxCiAgICAgICAgICB9OwogICAgICAgICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgIGljb246ICfimqDvuI8nLAogICAgICAgICAgICB0aXRsZTogJ0tFWSDEkMODIELhu4ogS0jDk0EhJywKICAgICAgICAgICAgbGluZXM6IFsgci5tZXNzYWdlIHx8ICdLZXkgxJHDoyBi4buLIHbDtCBoaeG7h3UgaG/DoSEnLCAnVG9vbCBz4bq9IGLhu4sga2jDs2EgbmdheSBs4bqtcCB04bupYyEnIF0sCiAgICAgICAgICAgIG9uT2s6ICgpID0+IGJ1aWxkTG9ja1NjcmVlbihyLm1lc3NhZ2UgfHwgJ0tleSDEkcOjIGLhu4sgdsO0IGhp4buHdSBob8OhIScpCiAgICAgICAgICB9KTsKICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3Qgc2VydmVyT2xtID0gci5vbG1fdXNlciB8fCByLm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgaGFuZGxlT2xtTWlzbWF0Y2goc2VydmVyT2xtLCBjdXJyZW50T2xtKTsKICAgICAgICAgICAgICByZXR1cm47CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9LCA1ICogNjAgKiAxZTMpOwogIH0KICB0cnkgeyBfaW5pdEd1YXJkKCk7IH0gY2F0Y2ggKF8pIHt9CiAgaWYgKGRvY3VtZW50LnJlYWR5U3RhdGUgPT09ICdsb2FkaW5nJykgewogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsIHN0YXJ0dXApOwogIH0gZWxzZSB7CiAgICBzdGFydHVwKCk7CiAgfQp9KSgpOwo=';
const CONNECTOR_MODULE_VERSION = parseInt(process.env.CONNECTOR_MODULE_VERSION || '53', 10);
let CONNECTOR_MODULE_SRC = process.env.CONNECTOR_MODULE_SRC || '';
if (!CONNECTOR_MODULE_SRC) {
  try {
    const fs = require('fs');
    const p = process.env.CONNECTOR_MODULE_PATH || './connector.module.js';
    CONNECTOR_MODULE_SRC = fs.readFileSync(p, 'utf8');
    console.log('[v8] Đã nạp connector module từ file ' + p + ' (' + CONNECTOR_MODULE_SRC.length + ' bytes)');
  } catch (e) {
    try {
      CONNECTOR_MODULE_SRC = Buffer.from(CONNECTOR_MODULE_EMBEDDED_B64, 'base64').toString('utf8');
      console.log('[v8] Đã nạp connector module từ EMBEDDED base64 (' + CONNECTOR_MODULE_SRC.length + ' bytes) — self-contained.');
    } catch (e2) {
      console.warn('[v8] Lỗi giải mã embedded connector. Loader sẽ nhận code rỗng.');
      CONNECTOR_MODULE_SRC = 'console.warn("[loader] Connector module lỗi trên server.");';
    }
  }
}
(function validateConnectorAtBoot() {
  try {
    const patched = patchConnectorSrc(CONNECTOR_MODULE_SRC);
    const chk = compileCheckJs(patched, 'connector-boot');
    if (chk.ok) {
      console.log('[HARDEN] Connector syntax OK (' + CONNECTOR_MODULE_SRC.length + ' bytes, patched ' + patched.length + ' bytes).');
      return;
    }
    console.error('[HARDEN] Connector module loi syntax: ' + chk.error);
    try {
      const embedded = Buffer.from(CONNECTOR_MODULE_EMBEDDED_B64, 'base64').toString('utf8');
      const embChk = compileCheckJs(patchConnectorSrc(embedded), 'connector-embedded-boot');
      if (embChk.ok) {
        CONNECTOR_MODULE_SRC = embedded;
        console.warn('[HARDEN] Rollback connector sang EMBEDDED base64 thanh cong.');
      }
    } catch (e2) {
      console.error('[HARDEN] Rollback embedded that bai: ' + (e2 && e2.message || e2));
    }
  } catch (_) {}
})();
function compileCheckJs(src, label) {
  try {
    new vm.Script(String(src == null ? '' : src), { filename: (label || 'payload') + '.js' });
    return { ok: true, error: null };
  } catch (e) {
    return { ok: false, error: (e && e.name ? e.name + ': ' : '') + (e && e.message ? e.message : String(e)) };
  }
}
const SAFE_MAINTENANCE_SRC = ';(function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#0d1117;color:#ff6b6b;display:flex;align-items:center;justify-content:center;font-family:monospace;font-size:14px;padding:20px;text-align:center;";d.textContent="[HARDEN] Loader: server dang cap nhat, vui long tai lai sau vai phut.";(document.documentElement||document.body).appendChild(d);}catch(_){}})();\n';
function safeJs(src, label) {
  const chk = compileCheckJs(src, label);
  if (chk.ok) return { src: src, ok: true, error: null };
  try { adminLog('js-syntax-invalid', { label: label, error: chk.error, bytes: String(src || '').length }); } catch (_) {}
  console.error('[HARDEN] Payload JS loi syntax (' + label + '): ' + chk.error + ' — dung payload bao tri.');
  return { src: SAFE_MAINTENANCE_SRC, ok: false, error: chk.error };
}
function deRetryLoader(src) {
  try {
    var out = String(src == null ? '' : src);
    out = out.replace(/for\s*\(\s*var\s+attempt\s*=\s*0\s*;\s*attempt\s*<\s*backoff\.length\s*;\s*attempt\+\+\s*\)/g,
      'for (var attempt = 0; attempt < 1; attempt++)');
    out = out.replace(/await\s+sleep\s*\(\s*backoff\s*\[\s*attempt\s*\]\s*\)\s*;?/g,
      '/* v35: single activation attempt, no backoff spam to KeyVault */');
    out = out.replace(/bgRetries\s*<\s*\d+/g, 'bgRetries < 4'); // [v98] mạng yếu: thử lại 4 lần nền
    out = out.replace(/setTimeout\(refreshInBackground,\s*8000\)/g, 'setTimeout(refreshInBackground, 15000)');
    return out;
  } catch (_) { return src; }
}
const CONNECTOR_SHELL_SRC = ";(function(){\n'use strict';\nvar SERVER_BASE = \"__TL_SERVER_BASE__\";\nvar API_SECRET = \"__TL_API_SECRET__\";\nvar LS_KEY = '_tl_conn_key';\nvar LS_TYPE = '_tl_conn_type';\nvar LS_EXP = '_tl_conn_exp';\nvar SERVER_OFFLINE_MSG = ''; // [v98] ẩn hộp thông báo lỗi mạng/định dạng key trên màn đăng nhập\nvar MENU_CACHE_KEY = '_tl_menu_enc_v1';\nfunction _menuHash(s){ var h=0; for (var i=0;i<s.length;i++){ h=((h<<5)-h)+s.charCodeAt(i); h|=0; } return String(h); }\nfunction parseExpMs(e){ if(!e) return 0; var n=typeof e==='number'?e:Date.parse(String(e)); if(isNaN(n)||n<=0) return 0; if(n<1e10) n*=1000; return n; }\nfunction _b64Buf(buf){ var b=''; for (var i=0;i<buf.length;i++) b+=String.fromCharCode(buf[i]); return btoa(b); }\nfunction _unb64Buf(s){ var b=atob(s); var a=new Uint8Array(b.length); for (var i=0;i<b.length;i++) a[i]=b.charCodeAt(i); return a; }\nasync function _menuAesKey(){ var p=(lsGet(LS_KEY)||'')+'|'+API_SECRET; var base=await crypto.subtle.importKey('raw',new TextEncoder().encode(p),'PBKDF2',false,['deriveBits']); var bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode('godmode-menu-salt'),iterations:20000,hash:'SHA-256'},base,256); return crypto.subtle.importKey('raw',bits,{name:'AES-GCM'},false,['encrypt','decrypt']); }\nasync function saveMenuCache(src, expMs){ try{ if(!src||src.length<200) return; var key=await _menuAesKey(); var iv=crypto.getRandomValues(new Uint8Array(12)); var pt=new TextEncoder().encode(src); var ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,pt); var blob={v:1,k:_menuHash(lsGet(LS_KEY)||''),iv:_b64Buf(iv),data:_b64Buf(new Uint8Array(ct)),exp:(expMs&&expMs>Date.now())?expMs:(Date.now()+10*60e3)}; lsSet(MENU_CACHE_KEY,JSON.stringify(blob)); }catch(_){} }\nasync function readMenuCache(){ try{ var raw=lsGet(MENU_CACHE_KEY); if(!raw) return null; var b=JSON.parse(raw); if(!b||!b.data||!b.iv) return null; if(b.k!==_menuHash(lsGet(LS_KEY)||'')){ lsDel(MENU_CACHE_KEY); return null; } if(b.exp<=Date.now()){ lsDel(MENU_CACHE_KEY); return null; } var key=await _menuAesKey(); var pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:_unb64Buf(b.iv)},key,_unb64Buf(b.data)); return new TextDecoder().decode(pt); }catch(_){ try{ lsDel(MENU_CACHE_KEY); }catch(__){} return null; } }\nfunction clearMenuCache(){ lsDel(MENU_CACHE_KEY); }\nvar PBKDF2_ITERS = 20000;\n\nfunction lsGet(k){ try{ return localStorage.getItem(k); }catch(_){ return null; } }\nfunction lsSet(k,v){ try{ localStorage.setItem(k,v); }catch(_){} }\nfunction lsDel(k){ try{ localStorage.removeItem(k); }catch(_){} }\n\nfunction bridgeXhr(){\n  try{ if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest; }catch(_){}\n  try{ if (window.__tlFetchXhr) return window.__tlFetchXhr; }catch(_){}\n  return null;\n}\nfunction bridgeStyle(){\n  try{ if (typeof GM_addStyle === 'function') return GM_addStyle; }catch(_){}\n  return null;\n}\n\nfunction getHWID(){\n  var h = lsGet('_tl_hwid');\n  if (!h){\n    var ua = (navigator.userAgent||'') + (navigator.language||'') + screen.width + screen.height;\n    var hash = 5381;\n    for (var i=0;i<ua.length;i++){ hash = ((hash<<5) + hash) ^ ua.charCodeAt(i); hash = hash >>> 0; }\n    h = 'HW' + Math.abs(hash).toString(16).toUpperCase().padStart(8,'0');\n  }\n  return h;\n}\nfunction getOlmUsername(){\n  try{\n    var m = document.cookie.match(/(?:^|; )user=([^;]*)/);\n    if (m && m[1]){\n      var p = JSON.parse(decodeURIComponent(m[1]));\n      var v = p && (p.username || p.name || p.full_name || p.email || p.nickname);\n      if (v) return String(v).trim();\n    }\n  }catch(_){}\n  try{ var ui = window.user_info || (window.p_config && window.p_config.user_info);\n    if (ui){ var v2 = ui.username || ui.name || ui.full_name || ui.email || ui.nickname; if (v2) return String(v2).trim(); } }catch(_){}\n  try{ var pc = window.p_config || {}; var pv = pc.username || pc.name || pc.full_name || pc.email; if (pv) return String(pv).trim(); }catch(_){}\n  try{ var v3 = localStorage.getItem('olm_user') || localStorage.getItem('username') || localStorage.getItem('user_name'); if (v3) return String(v3).trim(); }catch(_){}\n  return '';\n}\nfunction collectFP(){\n  return {\n    ua: navigator.userAgent || '', platform: navigator.platform || '', language: navigator.language || '',\n    timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''), webdriver: !!navigator.webdriver,\n    hardwareConcurrency: navigator.hardwareConcurrency || 0, deviceMemory: navigator.deviceMemory || 0,\n    maxTouchPoints: navigator.maxTouchPoints || 0, screen: screen.width + 'x' + screen.height,\n    colorDepth: screen.colorDepth || 0, pixelRatio: window.devicePixelRatio || 1\n  };\n}\nfunction collectDevice(){\n  var ua = navigator.userAgent || '';\n  var isA = /android/i.test(ua), isI = /iphone|ipad|ipod/i.test(ua);\n  var conn = navigator.connection || {};\n  return {\n    os: isA ? 'Android' : isI ? 'iOS' : (navigator.platform || 'Unknown'), model: '', brand: '',\n    isMobile: isA || isI, touchPoints: navigator.maxTouchPoints || 0, cores: navigator.hardwareConcurrency || 0,\n    memory: navigator.deviceMemory || 0, screen: screen.width + 'x' + screen.height, pixelRatio: window.devicePixelRatio || 1,\n    connection: conn.effectiveType || '', vendor: navigator.vendor || '', language: navigator.language || '',\n    timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''), webdriver: !!navigator.webdriver\n  };\n}\n\nfunction b64ToBytes(b64){\n  var bin = atob(b64);\n  var a = new Uint8Array(bin.length);\n  for (var i=0;i<bin.length;i++) a[i] = bin.charCodeAt(i);\n  return a;\n}\nasync function deriveKey(token, sec){\n  var enc = new TextEncoder();\n  var base = await crypto.subtle.importKey('raw', enc.encode((token||'') + '|' + (sec || API_SECRET)), 'PBKDF2', false, ['deriveBits']);\n  var bits = await crypto.subtle.deriveBits({ name:'PBKDF2', salt: enc.encode('godmode-v4-salt'), iterations: PBKDF2_ITERS, hash:'SHA-256' }, base, 256);\n  return crypto.subtle.importKey('raw', bits, { name:'AES-GCM' }, false, ['decrypt']);\n}\nasync function decryptConnector(payload, token, sec){\n  var key = await deriveKey(token, sec);\n  var iv = b64ToBytes(payload.iv), data = b64ToBytes(payload.data), tag = b64ToBytes(payload.tag);\n  var ct = new Uint8Array(data.length + tag.length);\n  ct.set(data); ct.set(tag, data.length);\n  var pt = await crypto.subtle.decrypt({ name:'AES-GCM', iv: iv }, key, ct);\n  return JSON.parse(new TextDecoder().decode(pt));\n}\n\nfunction postJson(path, body, extraHeaders){\n  return new Promise(function(resolve, reject){\n    var headers = { 'Content-Type':'application/json' };\n    if (extraHeaders){ for (var k in extraHeaders) headers[k] = extraHeaders[k]; }\n    var xhr = bridgeXhr();\n    var opts = {\n      method:'POST', url: SERVER_BASE + path, headers: headers, data: JSON.stringify(body), timeout: 30000,\n      onload: function(r){\n        try{ resolve({ ok: r.status>=200 && r.status<300, status: r.status, json: JSON.parse(r.responseText||'{}') }); }\n        catch(_){ resolve({ ok:false, status:r.status||0, json:{} }); }\n      },\n      onerror: function(){ reject(new Error('Network error')); },\n      ontimeout: function(){ reject(new Error('Timeout')); }\n    };\n    if (xhr){ try{ xhr(opts); return; }catch(_){} }\n    (function(){\n      var __ac = (typeof AbortController !== 'undefined') ? new AbortController() : null;\n      if (__ac) setTimeout(function(){ try{ __ac.abort(); }catch(_){} }, 30000);\n      return fetch(SERVER_BASE + path, { method:'POST', headers:headers, body: JSON.stringify(body), credentials:'omit', cache:'no-store', signal: __ac ? __ac.signal : undefined });\n    })()\n      .then(function(r){ return r.text().then(function(t){ var j={}; try{ j=JSON.parse(t||'{}'); }catch(_){} resolve({ ok:r.ok, status:r.status, json:j }); }); })\n      .catch(function(e){ reject(e); });\n  });\n}\nasync function postJsonSoft(path, body, extraHeaders){ try{ return await postJson(path, body, extraHeaders); }catch(_){ await sleep(1500); try{ return await postJson(path, body, extraHeaders); }catch(e){ throw e; } } }\nfunction sleep(ms){ return new Promise(function(res){ setTimeout(res, ms); }); }\n\nvar btnEl = null, errEl = null, warnEl = null, inputEl = null, busy = false, mainAlive = false;\nvar LS_THEME_KEY = '_tiep_theme';\nvar SHELL_THEME_LIST = ['default','gray','pink'];\nvar SHELL_THEMES = {\n  default: {\n    c1: '#7c6cf0', bgOverlay: 'rgba(238,240,249,0.82)', bgPanel: 'rgba(255,255,255,0.97)',\n    border: 'rgba(124,108,240,0.22)', borderStrong: 'rgba(124,108,240,0.48)',\n    headerBg: 'linear-gradient(135deg,#f3f1ff 0%,#e9f1ff 100%)',\n    glowColor: 'rgba(124,108,240,0.22)', glowStrong: 'rgba(124,108,240,0.45)', glowMid: 'rgba(124,108,240,0.14)',\n    inputBorder: 'rgba(124,108,240,0.42)', inputColor: '#3b3587',\n    floatGradient: 'linear-gradient(135deg,#7c6cf0,#4f83e8)',\n    brandGradient: 'linear-gradient(90deg,#7c6cf0,#4f83e8,#7c6cf0)',\n    panelInset: 'rgba(124,108,240,0.055)', panelExtra: '', fxCSS: ''\n  },\n  gray: {\n    c1: '#e0e0e0', bgOverlay: 'rgba(10,10,10,0.97)', bgPanel: 'rgba(20,20,20,0.94)',\n    border: 'rgba(200,200,200,0.18)', borderStrong: 'rgba(230,230,230,0.30)',\n    headerBg: 'linear-gradient(135deg,rgba(120,120,120,0.14),rgba(60,60,60,0.05))',\n    glowColor: 'rgba(210,210,210,0.35)', glowStrong: 'rgba(220,220,220,0.60)', glowMid: 'rgba(200,200,200,0.20)',\n    inputBorder: 'rgba(200,200,200,0.38)', inputColor: '#d8d8d8',\n    floatGradient: 'linear-gradient(135deg,#c0c0c0,#666666)',\n    brandGradient: 'linear-gradient(90deg,#c0c0c0,#ffffff,#d0d0d0,#c0c0c0)',\n    panelInset: 'rgba(200,200,200,0.07)',\n    panelExtra: '<div id=\"tl-conn-fx-bar\"></div>',\n    fxCSS: '#tl-conn-fx-bar{height:2px;background:linear-gradient(90deg,transparent,rgba(255,255,255,0.08),rgba(255,255,255,0.55),rgba(255,255,255,0.08),transparent);background-size:300% 100%;animation:metalSweep 2.8s linear infinite;}@keyframes metalSweep{0%{background-position:100% 0}100%{background-position:-200% 0}}#tl-conn-panel{box-shadow:0 0 60px rgba(0,0,0,0.85),0 0 30px rgba(180,180,180,0.06),inset 0 1px 0 rgba(255,255,255,0.08);}'\n  },\n  pink: {\n    c1: '#ff6eb4', bgOverlay: 'rgba(18,4,14,0.97)', bgPanel: 'rgba(26,4,18,0.93)',\n    border: 'rgba(255,110,180,0.20)', borderStrong: 'rgba(255,110,180,0.38)',\n    headerBg: 'linear-gradient(135deg,rgba(255,110,180,0.12),rgba(255,20,147,0.06))',\n    glowColor: 'rgba(255,110,180,0.45)', glowStrong: 'rgba(255,110,180,0.75)', glowMid: 'rgba(255,110,180,0.22)',\n    inputBorder: 'rgba(255,110,180,0.42)', inputColor: '#ffb3d9',\n    floatGradient: 'linear-gradient(135deg,#ff6eb4,#ff1493)',\n    brandGradient: 'linear-gradient(90deg,#ff6eb4,#ffcce8,#ff1493,#ff6eb4)',\n    panelInset: 'rgba(255,110,180,0.10)',\n    panelExtra: '<div id=\"tl-conn-fx-petals\"><div class=\"sakura-petal\" style=\"width:7px;height:7px;left:8%;top:-10px;animation-duration:3.8s;animation-delay:0s;\"></div><div class=\"sakura-petal\" style=\"width:5px;height:5px;left:28%;top:-10px;animation-duration:5.1s;animation-delay:0.9s;\"></div><div class=\"sakura-petal\" style=\"width:8px;height:8px;left:55%;top:-10px;animation-duration:4.4s;animation-delay:1.7s;\"></div><div class=\"sakura-petal\" style=\"width:4px;height:4px;left:75%;top:-10px;animation-duration:3.2s;animation-delay:0.4s;\"></div><div class=\"sakura-petal\" style=\"width:6px;height:6px;left:92%;top:-10px;animation-duration:4.9s;animation-delay:2.1s;\"></div></div>',\n    fxCSS: '#tl-conn-panel{animation:sakuraPanelGlow 3s ease-in-out infinite;}@keyframes sakuraPanelGlow{0%,100%{box-shadow:0 0 60px rgba(0,0,0,0.8),0 0 25px rgba(255,110,180,0.10),inset 0 0 0 1px rgba(255,110,180,0.06);}50%{box-shadow:0 0 60px rgba(0,0,0,0.8),0 0 45px rgba(255,110,180,0.20),inset 0 0 0 1px rgba(255,110,180,0.12);}}.sakura-petal{position:absolute;pointer-events:none;border-radius:50% 0 50% 0;background:rgba(255,110,180,0.22);animation:sakuraDrift linear infinite;}@keyframes sakuraDrift{0%{transform:translateY(-10px) rotate(0deg);opacity:0.7}100%{transform:translateY(420px) rotate(270deg);opacity:0}}#tl-conn-fx-petals{position:absolute;top:0;left:0;right:0;height:100%;pointer-events:none;overflow:hidden;z-index:0;border-radius:16px;}'\n  }\n};\nfunction currentShellTheme(){\n  try{ var t = (localStorage.getItem(LS_THEME_KEY) || '').toString().trim().toLowerCase(); if (SHELL_THEMES[t]) return t; }catch(_){}\n  return 'default';\n}\nfunction shellSetTheme(t, opts){\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;\n  if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);\n  var style = document.getElementById('tl-lock-style');\n  if (style){ style.textContent = shellCss(SHELL_THEMES[t] || SHELL_THEMES.default); }\n  var panel = document.getElementById('tl-conn-panel');\n  if (panel){\n    Array.prototype.forEach.call(panel.querySelectorAll('#tl-conn-fx-bar,#tl-conn-fx-petals'), function(n){ n.remove(); });\n    var tc = SHELL_THEMES[t] || SHELL_THEMES.default;\n    if (tc.panelExtra){ var tmp=document.createElement('div'); tmp.innerHTML=tc.panelExtra; if (tmp.firstElementChild) panel.insertBefore(tmp.firstElementChild, panel.firstChild); }\n  }\n  try{ window.dispatchEvent(new CustomEvent('tl:theme', { detail: { theme: t, source: 'shell' } })); }catch(_){}\n}\nfunction shellCss(tc){\n  tc = tc || SHELL_THEMES.default;\n  return [\n    '@import url(\"https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap\");',\n    '#tl-conn-overlay{position:fixed;top:0;left:0;width:100vw;height:100vh;background:' + tc.bgOverlay + ';backdrop-filter:blur(16px);z-index:2147483646;display:flex;align-items:center;justify-content:center;font-family:\"Rajdhani\",sans-serif;}',\n    '#tl-conn-panel{width:540px;max-width:95vw;background:' + tc.bgPanel + ';border:1px solid ' + tc.borderStrong + ';border-radius:16px;box-shadow:0 0 60px rgba(0,0,0,0.9),0 0 30px ' + tc.glowColor + ';overflow:hidden;animation:tlShellFadeIn .3s ease;position:relative;}',\n    '@keyframes tlShellFadeIn{from{opacity:0;transform:scale(.95)}to{opacity:1;transform:scale(1)}}',\n    '.tl-lock-header{padding:13px 18px;background:' + tc.headerBg + ';border-bottom:1px solid ' + tc.border + ';display:flex;align-items:center;justify-content:space-between;gap:10px;position:relative;z-index:1;}',\n    '.tl-brand-name{font-family:\"Orbitron\",sans-serif;font-size:11px;font-weight:700;background:' + tc.brandGradient + ';background-size:200%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tlShellShimmer 3s linear infinite;white-space:nowrap;}',\n    '@keyframes tlShellShimmer{100%{background-position:200% 50%}}',\n    '.tl-header-tag{font-family:\"Share Tech Mono\",monospace;font-size:8.5px;color:#5650a8;letter-spacing:1.5px;white-space:nowrap;}',\n    '#tl-lock-body{display:flex;flex-direction:row;min-height:212px;position:relative;z-index:1;}',\n    '.tl-left-col{width:150px;flex-shrink:0;background:' + tc.panelInset + ';border-right:1px solid ' + tc.border + ';padding:20px 14px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;box-sizing:border-box;}',\n    '.tl-logo{font-size:42px;line-height:1;filter:drop-shadow(0 0 12px ' + tc.glowMid + ');}',\n    '.tl-left-title{font-family:\"Orbitron\",sans-serif;font-size:9px;font-weight:700;color:' + tc.c1 + ';text-align:center;letter-spacing:1.2px;}',\n    '.tl-left-sub{font-size:9.5px;color:#4d5378;text-align:center;line-height:1.55;font-family:\"Share Tech Mono\",monospace;}',\n    '.tl-hwid{color:#6f69b8;font-size:9px;word-break:break-all;text-align:center;font-family:\"Share Tech Mono\",monospace;line-height:1.5;}',\n    '.tl-right-col{flex:1;padding:20px 18px;display:flex;flex-direction:column;gap:10px;justify-content:center;min-width:0;}',\n    '.tl-subtitle{color:' + tc.c1 + ';font-size:10.5px;font-weight:700;font-family:\"Orbitron\",sans-serif;letter-spacing:.4px;}',\n    '.tl-warning{color:#fbbf24;font-size:11.5px;background:rgba(251,191,36,0.08);border:1px solid rgba(251,191,36,0.22);padding:7px 10px;border-radius:8px;line-height:1.45;font-family:\"Share Tech Mono\",monospace;display:none;}',\n    '.tl-input{width:100%;padding:11px 14px;background:#ffffff;border:1px solid ' + tc.inputBorder + ';border-radius:10px;color:' + tc.inputColor + ';font-family:\"Share Tech Mono\",monospace;font-size:14.5px;text-align:center;transition:.2s;box-sizing:border-box;outline:none;}',\n    '.tl-input:focus{border-color:' + tc.c1 + ';box-shadow:0 0 0 3px ' + tc.glowMid + ';}',\n    '.tl-btn{width:100%;padding:11px;border:none;border-radius:10px;cursor:pointer;font-family:\"Orbitron\",sans-serif;font-size:12px;font-weight:700;letter-spacing:.3px;transition:.2s;}',\n    '.tl-btn-unlock{background:' + tc.floatGradient + ';color:#3b3587;box-shadow:0 4px 16px ' + tc.glowColor + ';}',\n    '.tl-btn-unlock:hover{filter:brightness(1.12);transform:translateY(-1px);box-shadow:0 6px 22px ' + tc.glowStrong + ';}',\n    '.tl-btn-unlock:disabled{opacity:.65;cursor:wait;}',\n    '.tl-btn-vip{background:rgba(124,108,240,0.08);border:1px solid rgba(124,108,240,0.35);color:#6d5ce0;}',\n    '.tl-btn-vip:hover{background:rgba(168,85,247,0.18);border-color:rgba(168,85,247,0.60);}',\n    '#tl-err{color:#f87171;font-size:11.5px;display:none;font-family:\"Share Tech Mono\",monospace;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.22);padding:8px 10px;border-radius:8px;line-height:1.45;white-space:pre-wrap;}',\n    '.tl-footer{font-size:9px;color:#5b55a6;font-family:\"Share Tech Mono\",monospace;line-height:1.5;text-align:center;}',\n    tc.fxCSS\n  ].join('\\n');\n}\n\nfunction showModal(reason){\n  try{\n    if (mainAlive) return;\n    if (document.getElementById('tl-conn-overlay')) return;\n    hideMiniChip();\n    hideModal();\n    var theme = lsGet(LS_KEY) ? currentShellTheme() : 'default'; // [v71] chưa có key hợp lệ: màn khoá mặc định OLM Sáng\n    var tc = SHELL_THEMES[theme] || SHELL_THEMES.default;\n    var style = document.createElement('style');\n    style.id = 'tl-lock-style';\n    style.textContent = shellCss(tc);\n    (document.head || document.documentElement).appendChild(style);\n    var ov = document.createElement('div');\n    ov.id = 'tl-conn-overlay';\n    ov.innerHTML =\n      '<div id=\"tl-conn-panel\">' +\n        '<div class=\"tl-lock-header\">' +\n          '<span class=\"tl-brand-name\">🚀 THIÊN TAI TÙ TỘI // GOD MODE v3.8</span>' +\n          '<span class=\"tl-header-tag\">MAX SECURE</span>' +\n        '</div>' +\n        '<div id=\"tl-lock-body\">' +\n          '<div class=\"tl-left-col\">' +\n            '<div class=\"tl-logo\">🎓</div>' +\n            '<div class=\"tl-left-title\">OLM GOD MODE</div>' +\n            '<div class=\"tl-left-sub\">Hệ thống kích hoạt<br>bản quyền theo HWID</div>' +\n            '<div class=\"tl-hwid\" id=\"tl-hwid-display\"></div>' +\n          '</div>' +\n          '<div class=\"tl-right-col\">' +\n            '<div class=\"tl-subtitle\">🔐 NHẬP LICENSE KEY ĐỂ KÍCH HOẠT</div>' +\n            '<div class=\"tl-warning\" id=\"tl-shell-warning\"></div>' +\n            '<input type=\"text\" class=\"tl-input\" id=\"tl-key-input\" placeholder=\"Nhập key bản quyền...\" autocomplete=\"off\" spellcheck=\"false\">' +\n            '<button class=\"tl-btn tl-btn-unlock\" id=\"tl-btn-unlock\" type=\"button\">🔓 KÍCH HOẠT NGAY</button>' +\n            '<button class=\"tl-btn tl-btn-vip\" id=\"tl-btn-buy\" type=\"button\">💎 MUA KEY (LIÊN HỆ ADMIN)</button>' +\n            '<div id=\"tl-err\"></div>' +\n            '<div class=\"tl-footer\">🔒 Key được kiểm tra định kỳ • Bảo mật theo HWID</div>' +\n          '</div>' +\n        '</div>' +\n      '</div>';\n    document.body.appendChild(ov);\n    if (tc.panelExtra){\n      var tmpFx = document.createElement('div');\n      tmpFx.innerHTML = tc.panelExtra;\n      var fxNode = tmpFx.firstElementChild;\n      var panel = document.getElementById('tl-conn-panel');\n      if (fxNode && panel) panel.insertBefore(fxNode, panel.firstChild);\n    }\n    var hwid = document.getElementById('tl-hwid-display');\n    if (hwid) hwid.textContent = '🔑 HWID: ' + getHWID();\n    inputEl = document.getElementById('tl-key-input');\n    btnEl = document.getElementById('tl-btn-unlock');\n    errEl = document.getElementById('tl-err');\n    warnEl = document.getElementById('tl-shell-warning');\n    var buy = document.getElementById('tl-btn-buy');\n    if (buy) buy.onclick = function(){ try{ window.open('https://t.me/luongtuyen20','_blank'); }catch(_){} };\n    if (btnEl) btnEl.onclick = onActivateClick;\n    if (inputEl){\n      var saved = lsGet(LS_KEY);\n      if (saved) inputEl.value = saved;\n      inputEl.addEventListener('keydown', function(e){ if (e && e.key === 'Enter') onActivateClick(); });\n    }\n    if (reason) setWarning(reason);\n    if (inputEl) { try{ inputEl.focus(); }catch(_){} }\n  }catch(_){}\n}\nfunction hideModal(){\n  try{ var e = document.getElementById('tl-conn-overlay'); if (e) e.remove(); }catch(_){}\n  try{ var old = document.getElementById('tl-shell-overlay'); if (old) old.remove(); }catch(_){}\n  try{ var s = document.getElementById('tl-lock-style'); if (s && !mainAlive) s.remove(); }catch(_){}\n  try{ var os = document.getElementById('tl-shell-style'); if (os) os.remove(); }catch(_){}\n}\nfunction showMiniChip(text){\n  try{\n    hideModal();\n    var old = document.getElementById('tl-shell-chip');\n    if (old) old.remove();\n    var c = document.createElement('div');\n    c.id = 'tl-shell-chip';\n    c.textContent = text || '⏳ Đang tải GOD MODE...';\n    c.style.cssText = 'position:fixed;bottom:14px;left:50%;transform:translateX(-50%);z-index:2147483645;background:rgba(255,255,255,0.95);color:#6d5ce0;font-size:12px;font-weight:600;padding:8px 14px;border-radius:20px;border:1px solid rgba(124,108,240,0.35);';\n    document.body.appendChild(c);\n  }catch(_){}\n}\nfunction hideMiniChip(){ try{ var c = document.getElementById('tl-shell-chip'); if (c) c.remove(); }catch(_){} }\nfunction setBusy(on, label){\n  busy = on;\n  if (btnEl){ btnEl.disabled = on; btnEl.textContent = label || (on ? '⏳ ĐANG XÁC THỰC...' : '🔓 KÍCH HOẠT NGAY'); }\n}\nfunction setError(msg){\n  if (!errEl) return;\n  errEl.textContent = msg || '';\n  errEl.style.display = msg ? 'block' : 'none';\n  if (warnEl) warnEl.style.display = 'none';\n}\nfunction setWarning(msg){\n  if (!warnEl) return;\n  warnEl.textContent = '⚠️ ' + msg;\n  warnEl.style.display = msg ? 'block' : 'none';\n  if (errEl) errEl.style.display = 'none';\n}\n\nfunction saveSession(key, r){\n  lsSet(LS_KEY, key);\n  lsSet(LS_TYPE, (r.type || r.plan || 'THUONG'));\n  lsSet(LS_EXP, (r.expires_at || r.exp || ''));\n}\nfunction evalMain(src){\n  hideMiniChip(); hideModal();\n  var gmx = bridgeXhr(), gms = bridgeStyle();\n  var uw = null;\n  try{ uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window; }catch(_){ uw = window; }\n  var fn = new Function('GM_xmlhttpRequest', 'GM_addStyle', 'unsafeWindow', src);\n  fn.call(window, gmx, gms, uw);\n  mainAlive = true;\n}\nasync function launchMain(sessionToken, connector, sec, expMs){\n  if (!connector || !connector.iv || !connector.data) throw new Error('Thiếu payload mã hoá giao diện chính');\n  var plain = await decryptConnector(connector, sessionToken, sec);\n  var mainSrc = plain && plain.src;\n  if (!mainSrc || mainSrc.length < 200) throw new Error('Giao diện chính không hợp lệ');\n  try{ await saveMenuCache(mainSrc, expMs || parseExpMs(plain.expires_at)); }catch(_){}\n  evalMain(mainSrc);\n}\n\nasync function fetchMainFromServer(key, expMs){\n  var a = await postJsonSoft('/attest', { key:key, hwid:getHWID(), fp:collectFP(), device:collectDevice(), env:{}, clientVersion:46, connectorVersion:46 });\n  var ar = a.json || {};\n  if (!(ar.success || ar.session)) throw new Error(ar.message || 'Phiên xác thực thất bại');\n  var sec = ar.sec || API_SECRET;\n  var exp = expMs || parseExpMs(ar.expires_at);\n  if (ar.connector){ await launchMain(ar.session, ar.connector, sec, exp); return true; }\n  var c = await postJsonSoft('/code', { key:key, hwid:getHWID() }, { 'X-Session': ar.session, 'X-Seq': '1' });\n  var cr = c.json || {};\n  if (cr.connector){ await launchMain(ar.session || cr.next_session, cr.connector, cr.sec || sec, exp || parseExpMs(cr.expires_at)); return true; }\n  throw new Error(cr.message || 'Không tải được giao diện chính từ server');\n}\n\nvar bgRetries = 0;\nvar bgRetries = 0;\nasync function refreshInBackground(opts){\n  opts = opts || {};\n  var stored = lsGet(LS_KEY);\n  if (!stored) return;\n  try{\n    var v = await postJsonSoft('/verify', { key: stored, hwid: getHWID(), olm_user: getOlmUsername() });\n    var r = v.json || {};\n    if (r.success || r.valid){\n      bgRetries = 0;\n      saveSession(stored, r);\n      if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme); // [v71] đồng bộ theme từ verify\n      // Chip \"Đang tải GOD MODE...\" chỉ hiện khi tải giao diện chính sau kích hoạt / lần đầu;\n      // reload có cache chạy nền im lặng, không hiện chip nữa.\n      if (!mainAlive && !opts.silent) showMiniChip();\n      try{ await fetchMainFromServer(stored, parseExpMs(r.expires_at)); }catch(_){}\n      hideMiniChip();\n      return;\n    }\n    if (r.infraError || v.status >= 500){\n      if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 15000); return; }\n      bgRetries++;\n      if (bgRetries < 4){ setTimeout(function(){ refreshInBackground(opts); }, 10000); return; }\n      showModal(''); // [v98] không hiện thông báo lỗi mạng\n      return;\n    }\n    if (v.status === 403 && (r.revoked || r.banned || r.blocked)){ clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip(); showModal('🚫 Thiết bị/IP đã bị khoá: ' + (r.reason || r.message || '')); return; }\n    clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP);\n    hideMiniChip();\n    showModal(''); // [v98] không hiện thông báo định dạng key\n  }catch(e){\n    if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 15000); return; }\n    bgRetries++;\n    if (bgRetries < 4){ setTimeout(function(){ refreshInBackground(opts); }, 10000); return; }\n    hideMiniChip();\n    showModal(''); // [v98] không hiện thông báo lỗi mạng\n  }\n}\nasync function activate(key){\n  if (busy) return;\n  setBusy(true); setError('');\n  var olmUser = getOlmUsername();\n  var lastErr = '';\n  var backoff = [1500, 3000, 6000];\n  for (var attempt = 0; attempt < 1; attempt++){ // [v98] giữ 1 lần xác thực KeyVault; retry mạng do postJsonSoft lo\n    try{\n      var v = await postJsonSoft('/verify', { key: key, hwid: getHWID(), olm_user: olmUser });\n      var r = v.json || {};\n      if (r.success || r.valid){\n        var serverOlm = r.olm_user || r.olm_account || '';\n        if (serverOlm && olmUser && serverOlm.toLowerCase() !== olmUser.toLowerCase()){\n          setError('🚫 Tài khoản OLM không khớp!\\nKey dành cho: ' + serverOlm + '\\nHiện tại: ' + olmUser);\n          setBusy(false); return;\n        }\n        saveSession(key, r);\n        if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme);\n        showMiniChip();\n        try {\n          await fetchMainFromServer(key, parseExpMs(r.expires_at));\n          hideMiniChip();\n          setBusy(false); return;\n        } catch (e) { hideMiniChip(); lastErr = (e && e.message) || 'Không tải được giao diện chính từ server'; }\n      }\n      if (r.infraError || v.status >= 500){ lastErr = r.message || 'Mạng/KeyVault tạm bận — đang thử lại'; }\n      else if (v.status === 403 && (r.revoked || r.banned || r.blocked)){\n        setError('🚫 Thiết bị/IP đã bị khoá: ' + (r.reason || r.message || 'liên hệ admin')); setBusy(false); return;\n      }\n      else if (v.status === 401){ setError(''); setBusy(false); try{ setTimeout(function(){ refreshInBackground({ silent: true }); }, 4000); }catch(_){} return; } // [v98] ẩn thông báo định dạng key\n      else { lastErr = r.message || r.reason || 'Key không hợp lệ'; }\n    }catch(e){ lastErr = (e && e.message) || 'Lỗi kết nối'; }\n    await sleep(backoff[attempt]);\n  }\n  setError(''); // [v98] ẩn thông báo lỗi kết server; tự thử lại nền\ntry{ setTimeout(function(){ refreshInBackground({ silent: true }); }, 5000); }catch(_){}\n  setBusy(false);\n}\nfunction onActivateClick(){\n  var key = ((inputEl && inputEl.value) || '').trim().toUpperCase();\n  if (!key){ setError('❌ Vui lòng nhập key!'); return; }\n  activate(key);\n}\n\nfunction reportDevTools(){\n  var open = false;\n  try{ open = (window.outerWidth - window.innerWidth > 160) || (window.outerHeight - window.innerHeight > 220) || !!navigator.webdriver; }catch(_){}\n  postJson('/devtools-report', { hwid: getHWID(), open: open ? 1 : 0 }).then(function(o){\n    var r = (o && o.json) || {};\n    if (r.locked){\n      showModal('🛠️ Đang phát hiện công cụ nhà phát triển (DevTools/Scourge) — đóng để tiếp tục sử dụng.');\n    }\n  }).catch(function(){});\n}\nsetInterval(reportDevTools, 6000);\n// [v71] lắng nghe theme từ menu chính, áp ngay cho màn khoá nếu đang mở\ntry{ window.addEventListener('tl:theme', function(e){ try{ if(!e||!e.detail||e.detail.source==='shell') return; if(SHELL_THEME_LIST.indexOf(e.detail.theme)>=0 && document.getElementById('tl-conn-overlay')) shellSetTheme(e.detail.theme, { persist:false }); }catch(_){} }); }catch(_){}\n\nasync function boot(){\n  var stored = lsGet(LS_KEY);\n  if (stored){\n    try{\n      var cached = await readMenuCache();\n      if (cached){ evalMain(cached); refreshInBackground({ silent: true }); return; }\n    }catch(_){ clearMenuCache(); }\n    refreshInBackground({ silent: false });\n    return;\n  }\n  showModal('');\n}\n\nif (document.readyState === 'loading'){ document.addEventListener('DOMContentLoaded', boot); } else { boot(); }\n})();\n";

function renderShellSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  let src = String(CONNECTOR_SHELL_SRC);
  src = src.split('"__TL_SERVER_BASE__"').join(JSON.stringify(origin));
  src = src.split('"__TL_API_SECRET__"').join(JSON.stringify(SECRET));
  const full = IOS_BRIDGE_SHIM + GM_LEAK_SANITIZER + deRetryLoader(src);
  const safe = safeJs(full, 'shell-login');
  return safe.src;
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
const PROC_CACHE_TTL = 900 * 1e3; // [v98] cache 15 phút cho mạng yếu
function _processCacheKey(questions) {
  try {
    const slim = (questions || []).slice(0, 40).map(function (q) { return [ q && q.id, q && (q.content || q.json_content || '') ].join('|'); });
    return crypto.createHash('sha256').update(JSON.stringify(slim)).digest('hex').slice(0, 28);
  } catch (_) { return 'p-' + Date.now(); }
}
function patchConnectorSrc(src) {
  let out = String(src || '');
  try {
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
      "  function addLog(msg, type = '') {\n    if (type === 'info') return; // [v30] ẩn thông tin màu xanh nước biển; đáp án (ok) vẫn hiển thị\n    const box = document.getElementById('tl-logbox');"
    );
    out = out.replace('_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 6000);',
      '_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 60000); // [v30] tra kho sau 60s (1 phút)');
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
      '          const waitMs = 60000; // [v30] chu kỳ tra kho 60s (1 phút)',
      '          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);',
      '        }'
    ].join('\n');
    out = out.replace(OLD_C7, NEW_C7);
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
      'setTimeout(() => clearInterval(iv), 600e3); // [v41] gate: giữ drain buffer 10 phút thay vì 90s'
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
    if (out.includes("    setInterval(() => _refreshOlmAccount(false), 2000);")) {
      out = out.replace(
        "    setInterval(() => _refreshOlmAccount(false), 2000);",
        [
          "    setInterval(() => _refreshOlmAccount(false), 2000);",
          "    try {",
          "      if (!window.__tlAnnPollStarted) {",
          "        window.__tlAnnPollStarted = 1;",
          "        setInterval(async function () {",
          "          try {",
          "            var __pfx = await _apiPrefix();",
          "            var __ar = await fetch(SERVER_BASE + __pfx + '/ping', { credentials: 'omit', cache: 'no-store' });",
          "            if (__ar.ok) { var __aj = await __ar.json(); _showAnnounce(__aj && __aj.announce); }",
          "          } catch (_) {}",
          "        }, 25000);",
          "      }",
          "    } catch (_) {}",
        ].join("\n")
      );
    }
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
        '            addLog(\'💎 Key nâng cấp PREMIUM — đã mở khoá "CHUẨN BỊ 10 ĐIỂM".\', \'ok\');',
        '            try { _startHeartbeat(); } catch (_) {}',
        '          } else {',
        '            addLog(\'⚠️ Key hạ xuống THƯỜNG — "CHUẨN BỊ 10 ĐIỂM" đã khoá lại.\', \'warn\');',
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
      '    }, 60e3); // [v44] poll loai key moi 60s: Premium <-> Thuong tu dong'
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
      + 'if(wd>160||hd>200){if(!window.__tlDevtoolsOpen)__dtReport();}else{window.__tlDevtoolsOpen=false;}}catch(_){}},1500);'
      + 'setInterval(function(){try{var t0=performance.now();debugger;if(performance.now()-t0>80){if(!window.__tlDevtoolsOpen)__dtReport();}}catch(_){}},6000);'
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
    ''
  ].join('\n');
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
function buildConnectorPayload(sessionToken) {
  const built = IOS_BRIDGE_SHIM + GM_LEAK_SANITIZER + patchConnectorSrc(CONNECTOR_MODULE_SRC);
  const safe = safeJs(built, 'connector-payload');
  return encryptAnswers({
    src: safe.src,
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
    var __b64 = "${connB64}";\n    var bin = atob(__b64);\n    var bytes = new Uint8Array(bin.length);\n    for (var i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);\n    var __src = new TextDecoder('utf-8').decode(bytes);\n    \n    // [v6.7.1 iOS-FIX] KHONG gan window.GM_xmlhttpRequest / window.__GMFunc__ (tranh GM leak); __gmXhr/__gmStyle truyen qua tham so new Function.
    (new Function('GM_addStyle','GM_getValue','GM_setValue','GM_xmlhttpRequest','unsafeWindow', __src)).call(window, __gmStyle, __gmGet, __gmSet, __gmXhr, __uw);\n  } catch(e) {\n    __tlFail(e && e.message ? e.message : String(e));\n  }\n})();\n`;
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
    if (r.processCount === 0 && r.fireCount === 0 && r.codeCount >= 3) return 'lay connector/code nhieu ma khong co process/fire thuc — dump script';
    return null;
  }
  if (event === 'ansfile') {
    r.ansCount = (r.ansCount || 0) + 1;
    if (r.ansCount >= 25) return 'tai/giai file dap an bat thuong >=25 lan — dump kho du lieu';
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
}
const olmBans = new Map;
const answerBank = new Map;
const _lookupCache = new Map();
const LOOKUP_CACHE_TTL = 600e3; // [v98] cache tra kho 10 phút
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
    if (KV_ENABLED) kvSaveState().catch(() => {});
    else { bankFileSave(); }
  }, 3500);
}
async function kvSaveState() {
  if (!KV_ENABLED) { bankFileSave(); return; }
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
    kvSaveLogs().catch(() => {});
  } catch (_) {}
}
const BANK_FILE = process.env.BANK_FILE || path.join(__dirname, 'godmode_bank.json');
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
    });
  }
  return kvLoadPromise;
}
ensureKvLoaded();
bankFileLoad();
loadAdminLogo();
loadSupportStats();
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
  const looksIos = /iphone|ipad|ipod|crios|fxios|focus|userscripts|wkbrowser|mobile\/\d|applecoremedia/.test(ua);
  if (!looksIos) return false;
  if (/webdriver|headlesschrome|puppeteer|playwright|selenium|electron|phantomjs|node-fetch|undici|curl|python-requests|python-httpx|python-urllib|aiohttp|okhttp|scrapy|bot\/|headless\b/i.test(ua)) return false;
  return true;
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
async function strongDeviceGate(req, res, label, opts) {
  opts = opts || {};
  const ip = getClientIp(req);
  const hwid = (req.body && req.body.hwid) || req.headers['x-hwid'] || null;
  if (isLoopbackIp(ip)) return false;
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
      addBan(ip, hwid, 'IP proxy/VPN/datacenter bị chặn cứng (STRONG_GUARD) — ' + (p.org || ''), deviceNameOf(hwid), 'auto');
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
  fpJson: 8192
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
  for (const [hwid, v] of devices) if (now - (v.lastSeen || 0) > 30 * 86400 * 1e3) devices.delete(hwid);
  for (const ip of [...realIps]) {
    let hit = false;
    for (const v of realDevices.values()) if (v.ip === ip) { hit = true; break; }
    if (!hit) realIps.delete(ip);
  }
  for (const [k, v] of keyActivity) {
    const last = v.firstAttestAt || 0;
    if (now - last > 24 * 3600 * 1e3 && !v.processCount && !v.fireCount) keyActivity.delete(k);
  }
  for (const [k, v] of deviceActivity) if (now - (v.lastSeen || 0) > 24 * 3600 * 1e3) deviceActivity.delete(k);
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
const EMU_MARKERS = [ 'emulator', 'sdk built for', 'genymotion', 'bluestacks', 'nox', 'ldplayer', 'memu', 'andy', 'droid4x', 'ipadian', 'windroy', 'youwave', 'leapdroid', 'koplayer', 'remix os', 'phoenixos', 'primeos', 'virtualbox', 'vmware', 'qemu', 'android_x86', 'x86_64; rv', 'android sdk', 'google_sdk', 'sdk_gphone', 'emulator64', 'vbox86', 'andvm', 'duos', 'appplayer', 'microvirt', 'titandx', 'browserless', 'phantomjs', 'slimerjs', 'nightmare', 'cypress', 'testcafe', 'headless' ];
const BAD_UA = [ 'headlesschrome', 'phantom', 'puppeteer', 'selenium', 'webdriver', 'playwright', 'electron', 'cef', 'wkhtml', 'chrome-lighthouse', 'bot', 'crawl', 'spider', 'scrapy', 'curl', 'wget', 'python-requests', 'axios', 'okhttp', 'java/', 'go-http-client', 'libwww', 'httpclient', 'postman', 'insomnia', 'libcurl', 'node-fetch', 'undici', 'deno', 'bun/', 'httpie', 'python-urllib', 'python-httpx', 'aiohttp', 'guzzle', 'reqwest', 'rust', 'php/', 'ruby/', 'k6', 'jmeter', 'loadrunner', 'headless' ];
function isBadUA(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  if (!ua || ua.length < 20) return true;
  if (/iphone|ipad|ipod|crios|fxios|focus\//.test(ua) && !/webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs/i.test(ua)) return false;
  if (BAD_UA.some(k => ua.includes(k))) return true;
  if (EMU_MARKERS.some(k => ua.includes(k))) return true;
  return false;
}
function isMobileUA(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  return /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile\/|wv\)|webview|mobi/.test(ua);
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
  let deviceName = '';
  if (isAndroid) {
    const m = ua.match(/;\s*([^;)]+?)\s+build\//i) || ua.match(/android\s+[^;)]+;\s*([^;)]+)/i);
    deviceName = m ? m[1].trim() : dev.model || 'Android Device';
  } else if (isIOS) {
    deviceName = /ipad/i.test(ua) ? 'iPad' : /ipod/i.test(ua) ? 'iPod' : 'iPhone';
    if (dev.model) deviceName += ' ' + dev.model;
  } else {
    deviceName = dev.model || navigator_platform_fallback(fp);
  }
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
function wrapLoaderKey(ua) {
  const mat = crypto.pbkdf2Sync(String(LOADER_CLIENT_TOKEN || '') + '|' + String(ua || '').slice(0, 160), 'tl-loader-key-wrap-v1', 16384, 32, 'sha256');
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', mat, iv);
  const ct = Buffer.concat([ c.update(LOADER_KEY_BUF), c.final() ]);
  return { v: 'kseal', iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), d: ct.toString('base64') };
}
function sealedLookupBody(body, sess) {
  if (!sess) return Object.assign({ success: true, encrypted: false, reason: 'legacy_session_allowed' }, body, {
    found: !!body.found,
    matched: !!body.matched,
    count: body.count || 0
  });
  return { success: true, encrypted: true, payload: encryptAnswers(body, sess), count: body.count || 0, found: !!body.found, matched: !!body.matched };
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
  return payload;
}
const SECRET_KEY = process.env.OLM_SECRET_KEY || '1047823200';
const APP_ID = process.env.APP_ID || 'tiep_god_mode_v3';
function decryptOLM(base64Str) {
  if (!base64Str) return null;
  const rawBuf = Buffer.from(base64Str, 'base64');
  const rawStr = rawBuf.toString('latin1');
  const candidates = [process.env.OLM_SECRET_KEY, '1047823200']
    .filter(v => typeof v === 'string' && v.length > 0);
  let lastOut = null;
  for (const candidateKey of candidates) {
    try {
      let decrypted = '';
      for (let i = 0; i < rawStr.length; i++) {
        decrypted += String.fromCharCode(rawStr.charCodeAt(i) ^ candidateKey.charCodeAt(i % candidateKey.length));
      }
      const out = Buffer.from(Uint8Array.from(decrypted, c => c.charCodeAt(0))).toString('utf-8');
      lastOut = out;
      if (_looksOlmDecoded(out)) return out;
    } catch (e) {
      console.error('[decryptOLM]', e.message);
    }
  }
  return lastOut;
}
function decryptQuestionItem(item) {
  if (!item || typeof item !== 'object') return item || {};
  const out = Array.isArray(item) ? item.slice() : Object.assign({}, item);
  for (const f of ['content', 'json_content', 'title']) {
    const v = out[f];
    if (typeof v !== 'string' || v.trim().length < 24) continue;
    try {
      const dec = decryptOLM(v);
      if (_looksOlmDecoded(dec)) out[f] = dec;
    } catch (_) {}
  }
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

function extractAnswers(htmlContent) {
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
  const fillInNodes = $('input[data-accept]');
  if (fillInNodes.length > 0) {
    fillInNodes.each((_, el) => answers.push($(el).attr('data-accept')));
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
  if (typeof jsonStr !== 'string' || !jsonStr.trim().startsWith('{')) return out;
  let j;
  try { j = JSON.parse(jsonStr); } catch (_) { return out; }
  const root = (j && j.root) || j;
  const textOf = (node) => Array.isArray(node && node.children) ? node.children.map(c => (c && c.text) || '').join(' ') : '';
  const topChildren = Array.isArray(root && root.children) ? root.children : [];
  for (const p of topChildren) {
    if (p && p.type === 'paragraph') {
      const t = textOf(p).replace(/\s+/g, ' ').trim();
      if (t.length >= 6) { out.stem = t; break; }
    }
  }
  function findList(n, d) {
    if (!n || d > 10 || typeof n !== 'object') return null;
    if (Array.isArray(n.children) && (n.type === 'olm-list' || n.name === 'quiz-list' || n.listType === 'singlechoice' || n.listType === 'true-false' || n.listType === 'matching')) return n;
    if (Array.isArray(n.children)) for (const c of n.children) { const r = findList(c, d + 1); if (r) return r; }
    return null;
  }
  const list = findList(root, 0);
  if (list && Array.isArray(list.children)) {
    list.children.forEach(li => {
      if (!li) return;
      const ok = li.correct === true || li.correct === 'true' || li.correct === 1;
      if (!ok) return;
      const t = textOf(li).replace(/\s+/g, ' ').trim();
      if (t) out.answers.push(t);
    });
  }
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
    const pushItem = (it) => {
      if (!it || !Array.isArray(it.answers) || !it.answers.some(a => a && !_answerLooksBad(a))) return;
      const k = String(it.qid || it.stem || it.title || '');
      if (!k || seen.has(k)) return;
      seen.add(k); items.push(it);
    };
    for (const e of entries) {
      const mt = normBankText(meta.exercise_title || '');
      for (const ex of (e.exercises || [])) {
        const et = normBankText(ex.title || '');
        if (!mt || !et || et.includes(mt) || mt.includes(et)) (ex.items || []).forEach(pushItem);
      }
      (e.items || []).forEach(pushItem);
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
      if (best && bestScore >= 0.18) {
        const ans = (best.answers || []).filter(a => !_answerLooksBad(a)).slice(0, 8);
        if (ans.length) { p.answers = ans; filled++; }
      }
    }
    return filled > 0;
  } catch (_) { return false; }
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
  if (rawContent) {
    const htmlB64 = decodeOlmRawContent(rawContent);
    let ha = extractAnswers(htmlB64);
    if (!ha.some(_answerLooksBad) && ha.length) { if (!out.answers.length) out.answers = ha; }
    else {
      const x = decryptOLM(rawContent);
      if (x) {
        const hx = extractAnswers(x);
        if (!hx.some(_answerLooksBad) && hx.length && !out.answers.length) out.answers = hx;
      }
    }
    if (!out.stem) out.stem = extractQuestionStem(item, htmlB64);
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
  const _fresh = !!(meta && (meta.fresh || meta.route === 'verify'));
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
  const tok = String(req.headers['x-tl-loader'] || '');
  if (tok.length !== LOADER_CLIENT_TOKEN.length) return 'loader_token_len';
  if (!crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(LOADER_CLIENT_TOKEN))) return 'loader_token_bad';
  return null;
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
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*'); // [v48] cho fetch thuần trên iOS Focus (khi VM_xhr không khả dụng)
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,Content-Type,Accept');
  res.json({ ok: true, v: 'a256gcm', seal: { iv: LOADER_SEAL.iv, d: LOADER_SEAL.d } });
}
async function serveLoaderSessionKey(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.session-key.json', true);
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
  res.setHeader('Access-Control-Allow-Origin', '*'); // [v48] cho fetch thuần trên iOS Focus
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,Content-Type,Accept');
  res.json({ ok: true, k: LOADER_KEY_BUF.toString('base64'), seal: wrapLoaderKey(req.headers['user-agent'] || ''), t: Date.now() });
}
async function serveLoaderHooks(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.hooks.js', true);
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
  if (!HOOKS_SEAL) {
    try { adminLog('hooks-maintenance', { ip: ip }); } catch (_) {}
    return res.status(200).json({ ok: false, error: 'maintenance' });
  }
  try { adminLog('loader-hooks-served', { ip: ip, sealB64: HOOKS_SEAL.d.length }); } catch (_) {}
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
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
app.get(API_PREFIX + '/bootstrap.js', async (req, res) => {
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
app.get(API_PREFIX + '/loader.user.js', async (req, res) => {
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
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(LOADER_BOOT_SRC);
  } catch (err) {
    console.error('[/loader.user.js]', err);
    res.status(500).send('// server error');
  }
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
});
app.post(API_PREFIX + '/support/stats', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'support-stats')) return;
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
});
app.post(API_PREFIX + '/verify', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'verify')) return;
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
  }
  res.json(result);
});
app.post(API_PREFIX + '/attest', async (req, res) => {
  const ip = getClientIp(req);
  const {key: key, hwid: hwid, fp: fp, device: device} = req.body || {};
  if (guardBanned(req, res, ip, hwid, 'attest')) return;
  if (hookEnvBlock(req, res)) return;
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
  if (!v.ok) {
    if (isIosReq(req) || realMobileReq(req, hwid)) {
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
        banned: !!(v.ban && AUTO_BAN)
      });
      return res.status(403).json({
        success: false,
        message: v.ban ? 'Thiết bị/mạng không hợp lệ — đã bị khoá vĩnh viễn, liên hệ admin' : 'Chỉ hỗ trợ trên máy Android/iOS thật với trình duyệt thật'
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
    model: device && device.model || '',
    os: device && device.os || '',
    ip: ip,
    lastSeen: Date.now()
  });
  kvSaveState();
  kvReportDevice({ key: key, hwid: hwid, name: v.deviceName, os: (device && device.os) || '', model: (device && device.model) || '', ip: ip, ua: String(req.headers['user-agent'] || ''), route: 'attest' });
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
    announce: getAnnouncePayload()
  };
  trackDevice(hwid, {
    device: v.deviceName,
    ip: ip
  });
  if (SCRIPT_UNLOCK) {
    let mc = menuCacheGet(key, hwid);
    if (!mc) { mc = buildConnectorPayload(token); menuCachePut(key, hwid, mc, kv.expires_at); }
    resp.connector = mc;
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
});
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
    if (kv.infraError) return infraSoft(res, kv, 'process');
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
  const _pcHit = _processCache.get(_pcKey); // [v98] key tính sớm trước proxyVerify
  if (_pcHit && _pcHit.exp > Date.now() && !__pcHasValid(_pcHit.processed)) { try { _processCache.delete(_pcKey); } catch (_) {} }
  if (_pcHit && _pcHit.exp > Date.now() && __pcHasValid(_pcHit.processed)) {
    const _pcPayload = { success: true, encrypted: true, count: _pcHit.count, payload: encryptAnswers(_pcHit.processed, req.headers['x-session']) };
    return res.json(rotateSession(req, _pcPayload));
  }
  try {
  const processed = questions.slice(0, LIMITS.questions).map((rawItem, index) => {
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
  });
  const _bmeta = (req.body && req.body.meta) || {};
  if (req.body && req.body.olm_user && !_bmeta.olm_user) _bmeta.olm_user = req.body.olm_user;
  try { _fillBadAnswersFromBank(_bmeta, processed); } catch (_) {}
  if (req._sess) req._sess.fireReady = true;
  try {
    bankUpsert(_bmeta, processed, key, (req.body && req.body.olm_user) || '');
    scheduleBankSave();
  } catch (_) {}
  const payload = {
    success: true,
    encrypted: true,
    count: processed.length,
    payload: encryptAnswers(processed, req.headers['x-session'])
  };
  if (__pcHasValid(processed)) { try { _processCache.set(_pcKey, { processed: processed, count: processed.length, exp: Date.now() + PROC_CACHE_TTL }); } catch (_) {} }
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
  const kvFire = await proxyVerify(key, hwid, null, { fresh: true, route: 'fire' }); // [v44] verify tuoc cho nut 10 diem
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
  const kv = (kvFire && kvFire.success) ? kvFire : await proxyVerify(key, hwid, null, { fresh: true, route: 'fire' }); // [v44]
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
    _lookupCache.set(_lkKey, { body: _emptyBody, exp: Date.now() + LOOKUP_CACHE_TTL });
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
  adminLog('bank-lookup', { ip: ip, hwid: hwid, cate: c, subject: subj, exercise: exTitle, matched: !!targetEx, matchedTitle: targetEx ? (targetEx.title || '') : '', count: scopedSource.length });
  const items = (targetEx || (entry.exercises || []).length === 1)
    ? scopedSource.map((it, i) => ({ index: i + 1, qid: it.qid, title: it.title, stem: it.stem || '', answers: it.answers || [] }))
    : []; // [v48] không khớp bài và kho có nhiều bài: không đổ toàn bộ items xuống client (giảm nặng data tra cứu)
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
  _lookupCache.set(_lkKey, { body: body, exp: Date.now() + LOOKUP_CACHE_TTL });
  res.json(rotateSession(req, sealedLookupBody(body, req.headers['x-session'])));
});
app.post(API_PREFIX + '/code', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'code')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'code')) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('code:' + ip + '|' + (req.body && req.body.hwid || ''), 10, 6e4)) return res.status(429).json({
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
  if (!SCRIPT_UNLOCK) return res.status(403).json({ success: false, scriptOff: true, message: 'Admin đã tắt Unlock Violentmonkey script.' });
  const djCode = dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'code');
  if (djCode) { if (enforceDumpPermanent(req, res, key, hwid, ip, djCode, deviceNameOf(hwid))) return; }
  adminLog('code', {
    key: maskKey(key),
    hwid: hwid,
    device: deviceNameOf(hwid),
    ip: ip,
    connectorVersion: CONNECTOR_MODULE_VERSION
  });
  try {
  let mc = menuCacheGet(key, hwid);
  if (!mc) { mc = buildConnectorPayload(req._token); menuCachePut(key, hwid, mc, kv.expires_at); }
  const payload = {
    success: true,
    encrypted: true,
    connectorVersion: CONNECTOR_MODULE_VERSION,
    connector: mc,
    expires_at: kv.expires_at || ''
  };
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
  if (!v.ok) {
    if (isIosReq(req) || realMobileReq(req, hwid)) {
      adminLog('heartbeat-soft-mobile', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        reason: v.reason
      });
    } else {
      if (v.ban && AUTO_BAN && !isLoopbackIp(ip) && !realMobileReq(req, hwid)) addBan(ip, hwid, 'heartbeat: ' + v.reason, v.deviceName, 'auto');
      adminLog('heartbeat-block', {
        ip: ip,
        hwid: hwid,
        device: v.deviceName,
        reason: v.reason,
        banned: !!(v.ban && AUTO_BAN)
      });
      return res.status(403).json({
        blocked: true,
        reason: v.reason,
        message: 'Phát hiện môi trường không hợp lệ — đã khoá'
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
  const premium = isPremiumType(kv.type);
  const out = {
    ok: true,
    t: Date.now(),
    nextCheck: 3e4,
    premium: premium,
    connectorVersion: CONNECTOR_MODULE_VERSION,
    scriptOff: !SCRIPT_UNLOCK,
    ui_theme: uiThemeStore.get(hwid) || '',
    devtoolsBlocked: devBlocked(ip, hwid || ''),
    announce: getAnnouncePayload()
  };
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
  const __aesOn = !!(__sh.modules && __sh.modules[0] && __sh.modules[0].on);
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
    var on=!!(d.modules && d.modules[0] && d.modules[0].on);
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
  const banRows = [ ...banned.entries() ].slice(0, 50).map(([k, v]) => `<tr>\n<td style="font-family:monospace;font-size:11px">${_esc(k)}</td>\n<td style="font-size:11px">${_esc(v.device || '')}</td>\n<td style="font-size:10px">${v.by === 'admin' ? '🔒 ADMIN' : 'auto'}</td>\n<td style="font-size:11px;color:#ef233c">${_esc(v.reason || '')}</td>\n<td style="font-size:10px;color:#8b949e">${_esc(new Date(v.t || 0).toLocaleString('vi-VN'))}</td>\n<td><form method="POST" action="${ADMIN_PATH}/unban" style="display:inline"><input type="hidden" name="key" value="${_esc(k)}"><button style="padding:4px 10px;font-size:10px;margin:0" class="danger">MỞ KHOÁ</button></form></td>\n</tr>`).join('');
  const permaRows = [...permaDevices].map(function (id) { return '<tr><td style="font-family:monospace;color:#fca5a5">' + _esc(id) + '</td><td><form method="POST" action="' + ADMIN_PATH + '/unban" class="inline"><input type="hidden" name="key" value="dev:' + _esc(id) + '"><button style="padding:4px 10px;font-size:10px" class="danger">🔓 MỞ KHOÁ</button></form></td></tr>'; }).join('');
  const devRows = [ ...devices.entries() ].slice(0, 50).map(([hwid, d]) => `<tr>\n<td style="font-family:monospace;font-size:11px">${_esc(hwid)}</td>\n<td style="font-size:11px;color:#00f2fe">${_esc(d.name || '')}</td>\n<td style="font-size:10px">${_esc(d.os || '')} ${_esc(d.model || '')}</td>\n<td style="font-size:10px">${_esc(d.ip || '')}</td>\n<td style="font-size:10px;color:#8b949e">${_esc(new Date(d.lastSeen || 0).toLocaleString('vi-VN'))}</td>\n<td><form method="POST" action="${ADMIN_PATH}/ban-device" class="inline" onsubmit="return confirm('Khoá TOÀN DIỆN thiết bị này? Mọi IP sẽ bị chặn vĩnh viễn.')"><input type="hidden" name="hwid" value="${_esc(hwid)}"><button style="padding:3px 9px;font-size:10px" class="danger">🛑 Khoá</button></form></td>\n</tr>`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Dashboard — GOD MODE Admin v4</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1150px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:20px;margin:0;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}\n.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px}\n.card .lbl{font-size:10px;color:#8b949e;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}\n.card .val{font-size:14px;font-weight:700;font-family:monospace;color:#00f2fe;word-break:break-all}\n.card .val.ok{color:#00e676}.card .val.bad{color:#ef233c}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#4facfe;text-transform:uppercase;letter-spacing:1px}\nform.inline{display:flex;gap:8px;flex-wrap:wrap;align-items:center}\ninput{padding:9px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#00f2fe;font-family:monospace;font-size:12px;outline:none;min-width:160px}\nbutton{padding:9px 16px;border:none;border-radius:6px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:12px}\nbutton.danger{background:linear-gradient(135deg,#d90429,#ef233c)}\nbutton.warn{background:linear-gradient(135deg,#f59e0b,#ef4444)}\n.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px}\n.msg.ok{background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}\n.msg.warn{background:rgba(255,193,7,.1);border:1px solid rgba(255,193,7,.3);color:#ffc107}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:6px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n.toggle-row{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:10px}\n.toggle{display:flex;align-items:center;gap:8px;font-size:12px;background:#0d1117;border:1px solid #30363d;padding:8px 12px;border-radius:8px}\n.toggle .st{font-weight:700}\n.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}\n@media(max-width:800px){.grid2{grid-template-columns:1fr}}\n</style></head><body><div class="wrap">\n<div class="top"><h1>⚙️ GOD MODE v4 — ADMIN DASHBOARD</h1><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 KHO ĐÁP ÁN (${answerBank.size} môn · ${[...answerBank.values()].reduce((s, e) => s + ((e.exercises || []).length || 0), 0)} bài tập)</a>
<a href="${ADMIN_PATH}/logo" style="color:#a78bfa;text-decoration:none;font-size:12px;border:1px solid rgba(167,139,250,.4);padding:6px 12px;border-radius:6px">🖼 LOGO GIAO DIỆN</a>
<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a></div></div>\n${msg ? `<div class="msg ${msg.includes('thành công') || msg.includes('OK') || msg.includes('✅') ? 'ok' : 'warn'}">${_esc(msg)}</div>` : ''}\n<div class="cards">\n<div class="card"><div class="lbl">Trạng thái server</div><div class="val ok">● ĐANG CHẠY</div></div>\n<div class="card"><div class="lbl">Uptime</div><div class="val">${uptStr}</div></div>\n<div class="card"><div class="lbl">Ẩn API Prefix</div><div class="val">${_esc(API_PREFIX)}</div></div>\n<div class="card"><div class="lbl">Auto-ban</div><div class="val ${AUTO_BAN ? 'ok' : 'bad'}">${AUTO_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Chặn kèo script VM (chỉ VM/proxy/desktop)</div><div class="val ${BLOCK_VM_SCRIPT ? 'warn' : 'ok'}">${BLOCK_VM_SCRIPT ? '🛑 Chặn VM/proxy (mobile vẫn OK)' : '✅ Bình thường'}</div></div>\n<div class="card"><div class="lbl">Tài khoản OLM bị ban</div><div class="val" style="color:#ef4444">${olmBans.size}</div></div>\n<div class="card"><div class="lbl">HARD_DC_BAN (proxy/VM gọi API→ban)</div><div class="val ${HARD_DC_BAN ? 'ok' : 'bad'}">${HARD_DC_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">SAFE_MODE (chống ban nhầm — auto-ban chỉ log)</div><div class="val ${SAFE_MODE ? 'ok' : 'bad'}">${SAFE_MODE ? 'BẬT (an toàn)' : 'TẮT (nguy cơ ban nhầm)'}</div></div>\n<div class="card"><div class="lbl">SMART_BAN heuristic (máy ảo/proxy)</div><div class="val ${SMART_BAN ? 'ok' : 'bad'}">${SMART_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Ban thủ công (vĩnh viễn)</div><div class="val" style="color:#ef4444">Chỉ admin gỡ</div></div>\n<div class="card"><div class="lbl">Thiết bị thật đã nhận diện</div><div class="val" style="color:#4facfe">${realDevices.size} máy</div></div>\n<div class="card"><div class="lbl">STRONG_GUARD (chặn cứng VM/desktop/proxy/VPN/DC)</div><div class="val ${STRONG_GUARD ? 'ok' : 'bad'}">${STRONG_GUARD ? '🛑 BẬT' : '⚠️ TẮT'}</div></div>
<div class="card"><div class="lbl">🖼 Logo nút tròn script</div><div class="val ${adminLogo.dataUrl ? 'ok' : ''}">${adminLogo.dataUrl ? '✅ Đã nạp' : '⚠️ Chưa nạp'}</div></div>
<div class="card"><div class="lbl">DUMPER_GUARD (phát hiện dump→ban key)</div><div class="val ${DUMPER_GUARD ? 'ok' : 'bad'}">${DUMPER_GUARD ? 'BẬT' : 'TẮT'}</div></div>
<div class="card"><div class="lbl">Unlock Violentmonkey script</div><div class="val ${SCRIPT_UNLOCK ? 'ok' : 'bad'}">${SCRIPT_UNLOCK ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Key đã khoá (revoke)</div><div class="val bad">${BANNED_KEYS.size} key</div></div>
<div class="card"><div class="lbl">Thiết bị khoá toàn diện (mọi IP)</div><div class="val bad">${permaDevices.size} máy</div></div>
<div class="card"><div class="lbl">Thông báo xuống script</div><div class="val ${ANNOUNCE.enabled && ANNOUNCE.message ? 'ok' : ''}">${ANNOUNCE.enabled && ANNOUNCE.message ? 'BẬT (' + _esc(ANNOUNCE.level) + ')' : 'TẮT'}</div></div>\n${SECRET === DEFAULT_SECRET ? '<div class="card" style="grid-column:1/-1;border-color:#ef4444"><div class="lbl" style="color:#ef4444">⚠️ SECRET MẶC ĐỊNH ĐÃ RÒ RỈ — đặt env GODMODE_SECRET NGAY</div></div>' : ''}\n<div class="card"><div class="lbl">Chỉ Android/iOS</div><div class="val ${MOBILE_ONLY ? 'ok' : 'bad'}">${MOBILE_ONLY ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Đang bị khoá</div><div class="val bad">${banned.size} IP/thiết bị</div></div>\n<div class="card"><div class="lbl">Thiết bị đã kết nối</div><div class="val">${devices.size}</div></div>\n<div class="card"><div class="lbl">Lưu trữ ban vĩnh viễn</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (bền vững)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>
<div class="card"><div class="lbl">Lưu trữ log hoạt động</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (không mất khi restart)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>\n\n<div class="card"><div class="lbl">🛡 Bảo mật AES (AES-256-GCM)</div><div class="val ${__shOn === __shTotal ? 'ok' : 'bad'}">${__shOn}/${__shTotal} ONLINE</div></div>
<div class="card"><div class="lbl">Chữ ký request (anti-fake)</div><div class="val ${secInfo.reqSign ? 'ok' : 'bad'}">${secInfo.reqSign ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Anti-share key</div><div class="val ${secInfo.antiShare ? 'ok' : 'bad'}">${secInfo.antiShare ? 'BẬT' : 'TẮT'} • ${secInfo.shareCount} phát hiện</div></div>\n<div class="card"><div class="lbl">Tấn công fake/fire</div><div class="val ${secInfo.fakeCount + secInfo.fireCount ? 'bad' : 'ok'}">${secInfo.fakeCount} fake • ${secInfo.fireCount} fire</div></div>\n</div>\n\n<div class="panel">\n<h2>🎛 BẬT / TẮT BẢO MẬT</h2>\n<div class="toggle-row">\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="autoBan"><button class="${AUTO_BAN ? 'warn' : ''}">${AUTO_BAN ? '⛔ TẮT auto-ban' : '✅ BẬT auto-ban'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="mobileOnly"><button class="${MOBILE_ONLY ? 'warn' : ''}">${MOBILE_ONLY ? '📴 TẮT chỉ-mobile' : '📱 BẬT chỉ-mobile'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="banDesktop"><button class="${BAN_DESKTOP ? 'warn' : ''}">${BAN_DESKTOP ? '💻 TẮT ban desktop' : '💻 BẬT ban desktop'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="blockVmScript"><button class="${BLOCK_VM_SCRIPT ? 'warn' : ''}" style="${BLOCK_VM_SCRIPT ? 'background:linear-gradient(135deg,#f59e0b,#eab308)' : ''}">${BLOCK_VM_SCRIPT ? '🛑 ĐANG chặn VM/proxy (Android/iOS vẫn OK) — bấm để TẮT' : '🔓 BẬT chặn kèo script VM (chỉ chặn VM/proxy/desktop)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="hardDcBan"><button class="${HARD_DC_BAN ? 'warn' : ''}">${HARD_DC_BAN ? '🌐 TẮT HARD_DC_BAN' : '🌐 BẬT HARD_DC_BAN (proxy/VM→ban)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="safeMode"><button class="${SAFE_MODE ? '' : 'warn'}">${SAFE_MODE ? '🛡️ TẮT SAFE_MODE (cho phép ban cứng)' : '🛡️ BẬT SAFE_MODE (chống ban nhầm)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="smartBan"><button class="${SMART_BAN ? '' : 'warn'}">${SMART_BAN ? '🧠 TẮT SMART_BAN' : '🧠 BẬT SMART_BAN (chỉ ban máy ảo/proxy)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="strongGuard"><button class="${STRONG_GUARD ? 'warn' : ''}">${STRONG_GUARD ? '🛑 TẮT STRONG_GUARD (ban cứng)' : '🛡️ BẬT STRONG_GUARD (chỉ Android/iOS thật)'}</button></form>
<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="dumperGuard"><button class="${DUMPER_GUARD ? 'warn' : ''}">${DUMPER_GUARD ? '🕵️ TẮT DUMPER_GUARD' : '🕵️ BẬT DUMPER_GUARD (dump→ban key)'}</button></form>
<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="scriptUnlock"><button class="${SCRIPT_UNLOCK ? '' : 'warn'}">${SCRIPT_UNLOCK ? '🔓 BẬT Unlock Violentmonkey script' : '🚫 TẮT Unlock Violentmonkey script (client tự xoá UI)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="bankey"><input name="key" placeholder="KEY cần khoá (revoke)" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#ef4444,#b91c1c)">🔨 Khoá key</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="unbankey"><input name="key" placeholder="KEY cần mở khoá" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#22c55e,#15803d)">🔓 Mở khoá key</button></form>\n<div class="panel" style="margin-top:16px;border-color:rgba(239,68,68,.4)">\n<h2 style="color:#ef4444">🚫 BAN TÀI KHOẢN OLM (phút / ngày / tháng / vĩnh viễn)</h2>\n<form method="POST" action="${ADMIN_PATH}/olm-ban" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;margin-bottom:14px">\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Tài khoản OLM (email/username)</label>\n<input name="olm_user" required placeholder="vd: user@olm.vn" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:200px;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Thời gian</label>\n<input name="value" type="number" min="1" value="1" style="width:70px;padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Đơn vị</label>\n<select name="unit" style="padding:7px 8px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">\n<option value="minute">Phút</option>\n<option value="day" selected>Ngày</option>\n<option value="month">Tháng</option>\n<option value="permanent">Vĩnh viễn</option>\n</select></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Lý do</label>\n<input name="reason" placeholder="Vi phạm điều khoản" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:180px;font-size:12px"></div>\n<button type="submit" style="background:linear-gradient(135deg,#ef4444,#b91c1c);padding:8px 18px">🚫 BAN</button>\n</form>\n<div style="font-size:10px;color:#8b949e;margin-bottom:8px">💡 Khi BAN: script trên server tự check — người dùng đăng nhập tài khoản OLM bị ban sẽ thấy thông báo <b style="color:#fca5a5">TÀI KHOẢN OLM ĐÃ BỊ CẤM</b> full-screen. Ban hết hạn tự gỡ. Chọn "Vĩnh viễn" = không hết hạn.</div>\n<table><thead><tr><th>Tài khoản OLM</th><th>Thời gian còn lại</th><th>Lý do</th><th>Thời gian ban</th><th>Thao tác</th></tr></thead>\n<tbody id="olm-ban-tbody"><tr><td colspan="5" class="empty">Đang tải...</td></tr></tbody></table>\n</div>\n<script>\nfunction _escOl(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction _unbanOl(olm){\n  var fd=new URLSearchParams(); fd.append('olm_user', olm);\n  fetch('${ADMIN_PATH}/olm-unban',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8'},body:fd.toString()}).then(function(){ _refreshOl(); }).catch(function(){ _refreshOl(); });\n}\ndocument.addEventListener('click',function(e){ var b=e.target&&e.target.closest?e.target.closest('button[data-olm-unban]'):null; if(b){ _unbanOl(decodeURIComponent(b.getAttribute('data-olm-unban')||'')); } });\nfunction _renderOl(d){\n  var tb=document.getElementById('olm-ban-tbody');\n  var list=(d&&d.list)||[];\n  if(!list.length){ tb.innerHTML='<tr><td colspan="5" style="text-align:center;color:#00e676;padding:16px;font-size:12px">✅ Chưa có tài khoản OLM nào bị ban.</td></tr>'; return; }\n  var html='';\n  list.forEach(function(r){\n    html+='<tr style="background:rgba(239,68,68,.05)">';\n    html+='<td style="font-family:monospace;font-size:11px;color:#fca5a5">'+_escOl(r.olm)+'</td>';\n    html+='<td style="font-size:11px;color:#ef4444;font-weight:700">'+(r.permanent?'♾️ VĨNH VIÊN':('⏳ '+_escOl(r.remain)))+'</td>';\n    html+='<td style="font-size:10px;color:#ffc107;max-width:180px">'+_escOl(r.reason||'')+'</td>';\n    html+='<td style="font-size:10px;color:#8b949e;font-family:monospace">'+(r.t?new Date(r.t).toLocaleString('vi-VN'):'')+'</td>';\n    html+='<td><button data-olm-unban="'+encodeURIComponent(r.olm)+'" style="background:linear-gradient(135deg,#00b09b,#96c93d)">🔓 UNBAN</button></td>';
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
<div class="panel">\n<h2>🚫 DANH SÁCH BỊ KHOÁ VĨNH VIỄN (IP + THIẾT BỊ)</h2>\n<form method="POST" action="${ADMIN_PATH}/unban-all" style="margin-bottom:10px" onsubmit="return confirm('Mở khoá TẤT CẢ IP/thiết bị bị khoá + xóa cache IP? Các thiết bị bị khoá nhầm sẽ hoạt động lại ngay.')"><button type="submit" style="background:linear-gradient(135deg,#00b09b,#96c93d);padding:10px 20px;font-size:13px;font-weight:bold">🔓 MỞ KHOÁ TẤT CẢ (reset thiết bị bị khoá)</button></form>\n${banned.size === 0 ? '<div style="font-size:12px;color:#8b949e;padding:8px">Chưa có thiết bị/IP nào bị khoá.</div>' : `<table><thead><tr><th>Đối tượng</th><th>Tên máy</th><th>Nguồn</th><th>Lý do</th><th>Thời gian</th><th></th></tr></thead><tbody>${banRows}</tbody></table>`}\n<h2 style="margin-top:16px">➕ KHOÁ THỦ CÔNG</h2>\n<form method="POST" action="${ADMIN_PATH}/ban" class="inline">\n<input name="target" placeholder="IP hoặc HWID (vd: 1.2.3.4 hoặc HW1234ABCD)" required>\n<input name="reason" placeholder="Lý do" value="manual">\n<button class="danger">🚫 KHOÁ</button>\n</form>\n</div>\n\n<div class="panel">\n<h2>📱 THIẾT BỊ ĐÃ KẾT NỐI (tên máy)</h2>\n <a href="${ADMIN_PATH}/devices" style="color:#4facfe;text-decoration:none;font-size:11px;border:1px solid rgba(79,172,254,.4);padding:4px 10px;border-radius:6px;margin-left:10px">📱 Xem tab Thiết bị & OLM & Môn →</a>\n${devices.size === 0 ? '<div style="font-size:12px;color:#8b949e;padding:8px">Chưa có thiết bị nào xác thực thành công.</div>' : `<table><thead><tr><th>HWID</th><th>Tên máy</th><th>Hệ điều hành</th><th>IP cuối</th><th>Lần cuối</th><th></th></tr></thead><tbody>${devRows}</tbody></table>`}\n</div>\n\n<div class="panel">\n<h2>📜 LOG GẦN NHẤT (có tên máy gửi lên server) — ${ADMIN_LOG.length} bản ghi${KV_ENABLED ? ' · 💾 KV bền vững' : ''}</h2>\n<table><thead><tr><th>Thời gian</th><th>Loại</th><th>Tên máy</th><th>HWID</th><th>IP</th><th>OK</th><th>OLM User</th><th>Chi tiết</th></tr></thead>\n<tbody>${logRows || '<tr><td colspan="7" style="text-align:center;color:#8b949e">Chưa có request nào.</td></tr>'}</tbody></table>\n<div class="hint">verify = nhập key • attest = xác thực thiết bị/mạng • process = giải mã đáp án • fire = nộp bài • ban/reject = bị khoá/từ chối${KV_ENABLED ? ' • 💾 Log được lưu vào KV bền vững — không mất khi restart/cold start.' : ' • ⚠️ Chưa có KV — log mất khi restart; đặt KV_REST_API_URL + KV_REST_API_TOKEN để bền vững.'}</div>\n</div>\n</div></body></html>`;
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
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>🔒 Khoá Script Lạ — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1200px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#ef233c,#ffc107);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#ffc107;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.bad .n{color:#ef233c}.stat.ok .n{color:#00e676}.stat.info .n{color:#4facfe}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:#161b22}\ntr.locked-row{background:rgba(239,35,60,.05)}\n.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace}\n.badge.locked{background:rgba(239,35,60,.15);color:#ef233c;border:1px solid rgba(239,35,60,.4)}\n.badge.unlocked{background:rgba(0,230,118,.12);color:#00e676;border:1px solid rgba(0,230,118,.4)}\nbutton{padding:5px 10px;border:none;border-radius:5px;color:#fff;font-weight:700;cursor:pointer;font-size:10px;margin-right:4px;margin-bottom:3px}\nbutton.unlock{background:linear-gradient(135deg,#00b09b,#96c93d)}\nbutton.relock{background:linear-gradient(135deg,#f59e0b,#ef4444)}\nbutton.del{background:rgba(139,148,158,.2);color:#8b949e;border:1px solid #30363d}\nbutton:hover{filter:brightness(1.15)}\n.empty{text-align:center;color:#8b949e;padding:24px;font-size:12px}\n.mono{font-family:monospace;font-size:10px;word-break:break-all}\n.reason{color:#ffc107;font-size:10px;max-width:200px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n#refresh-ind{font-size:10px;color:#00e676;font-family:monospace}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>🔒 THIẾT BỊ BỊ KHOÁ DO PHÁT HIỆN SCRIPT LẠ</h1>\n<div style="display:flex;gap:8px;align-items:center">\n<span id="refresh-ind">● tự động refresh mỗi 5s</span>\n<a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n<div class="stats">\n<div class="stat bad"><div class="n" id="st-locked">—</div><div>Đang bị khoá</div></div>\n<div class="stat ok"><div class="n" id="st-unlocked">—</div><div>Đã mở khoá</div></div>\n<div class="stat info"><div class="n" id="st-total">—</div><div>Tổng lượt báo cáo</div></div>\n</div>\n<div class="panel">\n<h2>📋 DANH SÁCH (tự động cập nhật khi có thiết bị bị khoá)</h2>\n<table><thead><tr>\n<th>Trạng thái</th><th>Thời gian khoá</th><th>Tên máy / Thiết bị</th><th>HWID</th><th>IP</th><th>Key</th><th>OLM User</th><th>Lý do</th><th>Lần check cuối</th><th>Thao tác</th>\n</tr></thead><tbody id="tbody"><tr><td colspan="10" class="empty">Đang tải...</td></tr></tbody></table>\n<div class="hint">💡 Khi bấm <b style="color:#00e676">MỞ KHOÁ</b>: thiết bị đó sẽ tự động hoạt động lại trong vòng ~20s (script polling server), key được giữ nguyên — người dùng KHÔNG cần nhập lại key. Bấm <b style="color:#ffc107">KHOÁ LẠI</b> để khoá lại thiết bị đã mở. <b>XOÁ</b> = xoá bản ghi (cũng có tác dụng mở khoá).</div>\n</div>\n</div>\n<script>\nfunction fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}\nfunction esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction act(hwid, action){\n  fetch('${ADMIN_PATH}/api/locked/'+action, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({hwid:hwid})})\n    .then(function(){ refresh(); })\n    .catch(function(){});\n}\nfunction render(d){\n  document.getElementById('st-locked').textContent = d.lockedActive||0;\n  document.getElementById('st-total').textContent = d.count||0;\n  document.getElementById('st-unlocked').textContent = (d.count||0)-(d.lockedActive||0);\n  var tb = document.getElementById('tbody');\n  var list = d.locked||[];\n  if(!list.length){ tb.innerHTML = '<tr><td colspan="10" class="empty">✅ Chưa có thiết bị nào bị khoá do script lạ.</td></tr>'; return; }\n  var html = '';\n  list.forEach(function(r){\n    var isLocked = r.status==='locked';\n    html += '<tr class="'+(isLocked?'locked-row':'')+'">';\n    html += '<td><span class="badge '+(isLocked?'locked':'unlocked')+'">'+(isLocked?'🔒 ĐANG KHOÁ':'✅ ĐÃ MỞ')+'</span></td>';\n    html += '<td class="mono">'+fmt(r.t)+'</td>';\n    html += '<td style="color:#00f2fe">'+esc(r.device||'')+'</td>';\n    html += '<td class="mono">'+esc(r.hwid||'')+'</td>';\n    html += '<td class="mono" style="color:#ffc107">'+esc(r.ip||'')+'</td>';\n    html += '<td class="mono">'+esc(r.keyMasked||'')+'</td>';\n    html += '<td class="mono">'+esc(r.olm_user||'')+'</td>';\n    html += '<td class="reason">'+esc(r.reason||'')+'</td>';\n    html += '<td class="mono">'+fmt(r.lastSeen)+'</td>';\n    html += '<td>';\n    if(isLocked){ html += '<button class="unlock" onclick="act(\\''+esc(r.hwid)+'\\',\\'unlock\\')">🔓 MỞ KHOÁ</button>'; }\n    else { html += '<button class="relock" onclick="act(\\''+esc(r.hwid)+'\\',\\'lock\\')">🔒 KHOÁ LẠI</button>'; }\n    html += '<button class="del" onclick="act(\\''+esc(r.hwid)+'\\',\\'delete\\')">🗑 XOÁ</button>';\n    html += '</td></tr>';\n  });\n  tb.innerHTML = html;\n}\nfunction refresh(){\n  fetch('${ADMIN_PATH}/api/locked')\n    .then(function(r){return r.json();})\n    .then(function(d){ render(d); setTimeout(refresh, 5000); })\n    .catch(function(){ setTimeout(refresh, 5000); });\n}\nrefresh();\n<\/script>\n</body></html>`;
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
function adminDevicesPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>📱 Thiết bị & OLM — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1200px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#00f2fe;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.info .n{color:#4facfe}.stat.ok .n{color:#00e676}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:#161b22}\n.mono{font-family:monospace;font-size:10px;word-break:break-all}\n.empty{text-align:center;color:#8b949e;padding:24px;font-size:12px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n#refresh-ind{font-size:10px;color:#00e676;font-family:monospace}\n.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace;background:rgba(79,172,254,.15);color:#4facfe;border:1px solid rgba(79,172,254,.4)}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>📱 THIẾT BỊ & TÀI KHOẢN OLM & MÔN ĐANG LÀM</h1>\n<div style="display:flex;gap:8px;align-items:center">\n<span id="refresh-ind">● tự động refresh mỗi 5s</span>\n<a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n<div class="stats">\n<div class="stat info"><div class="n" id="st-dev">—</div><div>Thiết bị hoạt động</div></div>\n<div class="stat ok"><div class="n" id="st-olm">—</div><div>Có tài khoản OLM</div></div>\n</div>\n<div class="panel">\n<h2>📋 DANH SÁCH (tự động cập nhật)</h2>\n<table><thead><tr>\n<th>Tên máy</th><th>HWID</th><th>IP</th><th>Tài khoản OLM</th><th>Môn (id_cate)</th><th>Chế độ làm bài</th><th>Lần hoạt động cuối</th>\n</tr></thead><tbody id="tbody"><tr><td colspan="7" class="empty">Đang tải...</td></tr></tbody></table>\n<div class="hint">💡 Cột <b>Tài khoản OLM</b> được ghi nhận khi user đăng nhập key (gửi kèm olm_user). Cột <b>Môn (id_cate)</b> + <b>Chế độ</b> được ghi nhận khi user nộp bài (/fire) — id_cate là mã môn của OLM. Thiết bị không hoạt động quá 24h tự biến mất.</div>\n</div>\n</div>\n<script>\nfunction fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}\nfunction esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction modeLabel(m){ if(!m) return '—'; if(m==='exam') return '📝 Kiểm tra (exam)'; if(m==='video') return '🎬 Video'; return '✏️ Luyện tập (practice)'; }\nfunction render(d){\n  document.getElementById('st-dev').textContent = d.count||0;\n  document.getElementById('st-olm').textContent = d.withOlm||0;\n  var tb = document.getElementById('tbody');\n  var list = d.list||[];\n  if(!list.length){ tb.innerHTML = '<tr><td colspan="7" class="empty">✅ Chưa có thiết bị nào hoạt động. Khi user đăng nhập key & nộp bài sẽ hiện ở đây.</td></tr>'; return; }\n  var html = '';\n  list.forEach(function(r){\n    html += '<tr>';\n    html += '<td style="color:#00f2fe">'+esc(r.device||'')+'</td>';\n    html += '<td class="mono">'+esc(r.hwid||'')+'</td>';\n    html += '<td class="mono" style="color:#ffc107">'+esc(r.ip||'')+'</td>';\n    html += '<td class="mono" style="color:#fca5a5;font-weight:700">'+(r.olm_user?esc(r.olm_user):'<span style="color:#8b949e">— chưa gửi</span>')+'</td>';\n    html += '<td class="mono">'+(r.id_cate?('<span class="badge">'+esc(r.id_cate)+'</span>'):'<span style="color:#8b949e">—</span>')+'</td>';\n    html += '<td style="font-size:10px">'+modeLabel(r.mode)+'</td>';\n    html += '<td class="mono">'+fmt(r.lastSeen)+'</td>';\n    html += '</tr>';\n  });\n  tb.innerHTML = html;\n}\nfunction refresh(){\n  fetch('${ADMIN_PATH}/api/devices')\n    .then(function(r){return r.json();})\n    .then(function(d){ render(d); setTimeout(refresh, 5000); })\n    .catch(function(){ setTimeout(refresh, 5000); });\n}\nrefresh();\n<\/script>\n</body></html>`;
}
app.get(ADMIN_PATH + '/devices', (req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminDevicesPage());
});
app.get(ADMIN_PATH + '/api/devices', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const now = Date.now();
  const DAY = 24 * 3600 * 1e3;
  const list = [];
  let withOlm = 0;
  const all = new Set;
  deviceActivity.forEach((v, k) => all.add(k));
  devices.forEach((v, k) => all.add(k));
  all.forEach(hwid => {
    const act = deviceActivity.get(hwid) || {};
    const dev = devices.get(hwid) || {};
    const lastSeen = act.lastSeen || dev.lastSeen || 0;
    if (lastSeen && now - lastSeen > DAY) return;
    if (act.olm_user) withOlm++;
    list.push({
      hwid: hwid,
      device: act.device || dev.name || '',
      ip: act.ip || dev.ip || '',
      olm_user: act.olm_user || '',
      id_cate: act.id_cate || '',
      mode: act.mode || '',
      id_user: act.id_user || '',
      lastSeen: lastSeen
    });
  });
  list.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  res.json({
    list: list.slice(0, 200),
    count: list.length,
    withOlm: withOlm
  });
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
  res.json({ list: list });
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
    msg = SCRIPT_UNLOCK ? '✅ BẬT Unlock Violentmonkey script: server tiếp tục tự gửi script xuống loader.' : '🚫 TẮT Unlock Violentmonkey script: server ngừng gửi script; client đang chạy sẽ tự xoá toàn bộ UI/dữ liệu trên trang.';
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
  if (!target) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Thiếu đối tượng khoá!'));
  const ipLike = /^\d+\.\d+\.\d+\.\d+$/.test(target);
  if (!ipLike && validHwid(target)) {
    banDevicePerma(target, reason, deviceNameOf(target));
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã KHOÁ TOÀN DIỆN thiết bị ' + target + ' — mọi IP của máy này bị chặn vĩnh viễn.'));
  }
  const key = target.includes(':') ? target : (ipLike ? 'ip:' + target : 'dev:' + target);
  const nowBan = Date.now();
  banned.set(key, {
    reason: reason,
    device: '',
    t: nowBan,
    by: 'admin',
    revokedAt: nowBan
  });
  kvSaveState();
  adminLog('admin', { action: 'ban', target: key, reason: reason, ip: getClientIp(req) });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã khoá: ' + key));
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
  res.json({
    list: list,
    count: list.length
  });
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
  res.json({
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
    error: 'Internal server error'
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
  app.listen(PORT, () => {
    console.log(`\n🚀 GOD MODE Server v53.0 (anti-copy: no-store/no-sniff, /fire chỉ tổng hợp số liệu, vá clamp thời gian nộp bài) running → http://localhost:${PORT}`);
    console.log(`   Ẩn API prefix: ${API_PREFIX}`);
    console.log(`   Admin: ${ADMIN_PATH} (${ADMIN_USER})`);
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
}
module.exports = app;
