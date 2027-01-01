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

function strictTmFirefoxAllowed(req) {
  try {
    const ua = String((req.headers && req.headers['user-agent']) || '').toLowerCase();
    const manager = String((req.headers && req.headers['x-userscript-manager']) || '').toLowerCase();
    const platform = String((req.headers && req.headers['x-tm-platform']) || '').toLowerCase();
    if (manager !== 'tampermonkey') return false;
    if (!/firefox|fxios|fxandroid/i.test(ua)) return false;
    if (/webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|ldplayer|memuplayer|mumuplayer|emulator|genymotion|sdk_gphone|emulator64/i.test(ua)) return false;
    const androidOk = /android/.test(ua) && platform === 'android';
    const iosOk = /iphone|ipad|ipod/.test(ua) && platform === 'ios';
    return androidOk || iosOk;
  } catch (_) { return false; }
}
// Old userscripts already installed on Android/iOS may not send the new TM headers.
// They must still be genuine Firefox mobile requests from the OLM page; direct cross-site
// browser fetches, desktops, bots and emulators remain rejected.
function strictTmFirefoxCompatAllowed(req) {
  try {
    if (strictTmFirefoxAllowed(req)) return true;
    const ua = String((req.headers && req.headers['user-agent']) || '').toLowerCase();
    if (!isLegitLoaderUA(ua)) return false;
    const manager = String((req.headers && req.headers['x-userscript-manager']) || '').toLowerCase();
    if (manager && manager !== 'tampermonkey') return false;
    const platform = String((req.headers && req.headers['x-tm-platform']) || '').toLowerCase();
    if (platform && platform !== 'android' && platform !== 'ios') return false;
    const site = String((req.headers && req.headers['sec-fetch-site']) || '').toLowerCase();
    const dest = String((req.headers && req.headers['sec-fetch-dest']) || '').toLowerCase();
    const mode = String((req.headers && req.headers['sec-fetch-mode']) || '').toLowerCase();
    if (dest === 'document' || mode === 'navigate') return false;
    if (site === 'cross-site') {
      if (__v48LoaderTokenOk(req)) return true;
      const refCs = String((req.headers && req.headers['referer']) || '').toLowerCase();
      const originCs = String((req.headers && req.headers['origin']) || '').toLowerCase();
      if (!refCs && !originCs) return false;
      return /(^|https?:\/\/)([a-z0-9-]+\.)?olm\.vn([/:?#]|$)/.test(refCs + ' ' + originCs);
    }
    if (site && !/^(none|same-origin|same-site)$/.test(site)) return false;
    const ref = String((req.headers && req.headers['referer']) || '').toLowerCase();
    const origin = String((req.headers && req.headers['origin']) || '').toLowerCase();
    if (ref || origin) return /(^|https?:\/\/)([a-z0-9-]+\.)?olm\.vn([/:?#]|$)/.test(ref + ' ' + origin);
    return true;
  } catch (_) { return false; }
}
function strictClientBlock(req, res) {
  try { adminLog('strict-client-block', { ip: getClientIp(req), ua: String(req.headers['user-agent'] || '').slice(0, 120) }); } catch (_) {}
  return res.status(403).json({ success: false, blocked: true, reason: 'environment_not_allowed', message: 'Chỉ hỗ trợ Tampermonkey trên Firefox Android/iOS.' });
}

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
  const iosMobile = /iphone|ipad|ipod/.test(ua);
  const automation = /webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|ldplayer|memu|emulator|genymotion|sdk_gphone|emulator64/i.test(ua);
  const androidFirefoxBrowser = /firefox|fxandroid/i.test(ua);
  const iosFirefoxBrowser = /firefox|fxios/i.test(ua);
  const androidReal = mobileAndroid && androidFirefoxBrowser && !automation;
  const iosReal = iosMobile && iosFirefoxBrowser && !automation;
  return androidReal || iosReal;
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
const __LARGE_BODY_ROUTES = ['/g', '/ansfile/decode', '/bank/import-questions', '/process', '/fire', '/answers/lookup'];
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
    const __iosBypassShield = /iphone|ipad|ipod|crios|fxios/i.test(String(req.headers['user-agent'] || '').toLowerCase());
    if (!__iosBypassShield && (prof.block === 'bot' || prof.block === 'emu' || (prof.block === 'desktop' && BLOCK_VM_SCRIPT))) {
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
  allowedHeaders: [ 'Content-Type', 'X-Session', 'X-Fp-Hash', 'X-Seq', 'X-HWID', 'X-Ts', 'X-Nonce', 'X-Sign', 'X-Enc-V', 'X-TL-Loader', 'X-TL-Sid', 'X-Userscript-Manager', 'X-TM-Platform' ],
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

app.use((req, res, next) => {
  try {
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    if (!/\.js(?:\?|$)/i.test(req.path || '')) res.setHeader('X-Frame-Options', 'DENY');
  } catch (_) {}
  next();
});
function __tlWrapAsyncRoute(handler) {
  if (!handler || handler.constructor.name !== 'AsyncFunction') return handler;
  return function (req, res, next) {
    Promise.resolve(handler.call(this, req, res, next)).catch(next);
  };
}
const __origAppGet = app.get.bind(app);
const __origAppPost = app.post.bind(app);
app.get = function (route, ...handlers) { return __origAppGet(route, ...handlers.map(__tlWrapAsyncRoute)); };
app.post = function (route, ...handlers) { return __origAppPost(route, ...handlers.map(__tlWrapAsyncRoute)); };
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

const TL_GATEWAY_ROUTES = Object.freeze({
  verify: '/verify',
  attest: '/attest',
  code: '/code',
  process: '/process',
  fire: '/fire',
  heartbeat: '/heartbeat',
  'lock-report': '/lock-report',
  'lock-status': '/lock-status',
  'ui-theme': '/ui-theme',
  'answers/lookup': '/answers/lookup',
  'ansfile/decode': '/ansfile/decode',
  'devtools-report': '/devtools-report',
  module: '/module'
});
app.use((req, res, next) => {
  try {
    if (req.method !== 'POST') return next();
    const p = String(req.path || '').split('?')[0];
    const strictRe = /^\/(verify|attest|code|process|fire|heartbeat|lock-report|lock-status|ui-theme|answers\/lookup|ansfile\/decode|devtools-report|module)$/;
    if (p === '/g' || strictRe.test(p)) {
      if (!strictTmFirefoxCompatAllowed(req)) return strictClientBlock(req, res);
    }
  } catch (_) {}
  next();
});
app.post('/g', (req, res, next) => {
  try {
    const routeKey = String((req.body && req.body._route) || '');
    const route = TL_GATEWAY_ROUTES[routeKey];
    if (!route) return res.status(400).json({ success: false, message: 'bad_gateway_route' });
    delete req.body._route;
    req.url = API_PREFIX + route;
    next();
  } catch (_) {
    res.status(400).json({ success: false, message: 'gateway_error' });
  }
});

const DEFAULT_SECRET = 'a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7';
let SECRET = process.env.GODMODE_SECRET || DEFAULT_SECRET;
const GODMODE_BUILD_LABEL = 'v48-secure-log-anti-spoof';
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
const LOADER_BOOT_SEAL = {"iv":"kH1ucWWXyDor+UHg","tag":"/ZxvXT9BrbNZUL2boOTwZg==","d":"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"};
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
const CONNECTOR_MODULE_EMBEDDED_B64 = 'Y29uc3QgU0VSVkVSX0JBU0UgPSAnaHR0cHM6Ly9tb2RnYW1lLnZlcmNlbC5hcHAnOwpjb25zdCBBUElfU0VDUkVUID0gJ2E3ZjNjOWUxYjJkNDg1MDZmYWUxYzdkM2I5ZjBlMmE0YzZkOGYxYTNiNWU3YzlkMGYyYTRjNmU4YjFkM2Y1YTcnOwpjb25zdCBSRVFVRVNUX0VOQ1JZUFRJT04gPSBmYWxzZTsKKGZ1bmN0aW9uKCkgewogICd1c2Ugc3RyaWN0JzsKICBjb25zdCBfX3RsRW5jID0gbmV3IFRleHRFbmNvZGVyKCksIF9fdGxEZWMgPSBuZXcgVGV4dERlY29kZXIoKSwgX19jb25uRGVyaXZlTWVtbyA9IHsgazogJycsIHY6IG51bGwgfTsKICBmdW5jdGlvbiBfbmF0aXZlWGhyKGQpIHsKICAgIHJldHVybiBuZXcgUHJvbWlzZShmdW5jdGlvbihyZXNvbHZlLCByZWplY3QpIHsKICAgICAgZCA9IGQgfHwge307CiAgICAgIHZhciBjdHJsID0gbnVsbCwgdG1vID0gbnVsbDsKICAgICAgdHJ5IHsKICAgICAgICBpZiAodHlwZW9mIEFib3J0Q29udHJvbGxlciAhPT0gJ3VuZGVmaW5lZCcpIGN0cmwgPSBuZXcgQWJvcnRDb250cm9sbGVyKCk7CiAgICAgICAgaWYgKGQudGltZW91dCkgdG1vID0gc2V0VGltZW91dChmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7IGlmIChjdHJsKSBjdHJsLmFib3J0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBpZiAodHlwZW9mIGQub250aW1lb3V0ID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub250aW1lb3V0KHsgZXJyb3I6ICdUaW1lb3V0JyB9KTsgfSBjYXRjaCAoXykge30gfQogICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcignVGltZW91dCcpKTsKICAgICAgICB9LCBkLnRpbWVvdXQpOwogICAgICAgIHZhciBvcHRzID0geyBtZXRob2Q6IGQubWV0aG9kIHx8ICdHRVQnLCBoZWFkZXJzOiBkLmhlYWRlcnMgfHwge30sIGNyZWRlbnRpYWxzOiAnb21pdCcsIGNhY2hlOiAnbm8tc3RvcmUnLCBtb2RlOiAnY29ycycgfTsKICAgICAgICBpZiAoY3RybCkgb3B0cy5zaWduYWwgPSBjdHJsLnNpZ25hbDsKICAgICAgICBpZiAoZC5kYXRhICE9PSB1bmRlZmluZWQgJiYgZC5kYXRhICE9PSBudWxsKSBvcHRzLmJvZHkgPSBkLmRhdGE7CiAgICAgICAgZmV0Y2goZC51cmwsIG9wdHMpLnRoZW4oZnVuY3Rpb24ocikgewogICAgICAgICAgaWYgKHRtbykgY2xlYXJUaW1lb3V0KHRtbyk7CiAgICAgICAgICByZXR1cm4gci50ZXh0KCkudGhlbihmdW5jdGlvbih0KSB7CiAgICAgICAgICAgIHZhciBvdXQgPSB7IHN0YXR1czogci5zdGF0dXMsIHJlc3BvbnNlVGV4dDogdCwgcmVzcG9uc2U6IHQsIHJlYWR5U3RhdGU6IDQsIGZpbmFsVXJsOiByLnVybCB9OwogICAgICAgICAgICBpZiAodHlwZW9mIGQub25sb2FkID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25sb2FkKG91dCk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgICAgcmVzb2x2ZShvdXQpOwogICAgICAgICAgfSk7CiAgICAgICAgfSkuY2F0Y2goZnVuY3Rpb24oZXJyKSB7CiAgICAgICAgICBpZiAodG1vKSBjbGVhclRpbWVvdXQodG1vKTsKICAgICAgICAgIGNvbnN0IG1zZyA9IFN0cmluZyhlcnIgJiYgZXJyLm1lc3NhZ2UgfHwgZXJyKTsKICAgICAgICAgIGlmICh0eXBlb2YgZC5vbmVycm9yID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25lcnJvcih7IGVycm9yOiBtc2cgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIHJlamVjdChuZXcgRXJyb3IobXNnKSk7CiAgICAgICAgfSk7CiAgICAgIH0gY2F0Y2ggKGVycikgewogICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgIGNvbnN0IG1zZzIgPSBTdHJpbmcoZXJyICYmIGVyci5tZXNzYWdlIHx8IGVycik7CiAgICAgICAgaWYgKHR5cGVvZiBkLm9uZXJyb3IgPT09ICdmdW5jdGlvbicpIHsgdHJ5IHsgZC5vbmVycm9yKHsgZXJyb3I6IG1zZzIgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICByZWplY3QobmV3IEVycm9yKG1zZzIpKTsKICAgICAgfQogICAgfSk7CiAgfQogIGZ1bmN0aW9uIF9yZXNvbHZlWGhyKCkgewogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTV94bWxodHRwUmVxdWVzdCA9PT0gJ2Z1bmN0aW9uJykgcmV0dXJuIEdNX3htbGh0dHBSZXF1ZXN0OyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTSAhPT0gJ3VuZGVmaW5lZCcgJiYgR00gJiYgdHlwZW9mIEdNLnhtbEh0dHBSZXF1ZXN0ID09PSAnZnVuY3Rpb24nKSByZXR1cm4gZnVuY3Rpb24oZCkgeyByZXR1cm4gR00ueG1sSHR0cFJlcXVlc3QoZCk7IH07IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBpZiAodHlwZW9mIHdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgJiYgdHlwZW9mIHdpbmRvdy5fX3RsRmV0Y2hYaHIgPT09ICdmdW5jdGlvbicpIHJldHVybiB3aW5kb3cuX190bEZldGNoWGhyOyB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIF9uYXRpdmVYaHI7CiAgfQogIHZhciBfeGhySW1wbCA9IF9yZXNvbHZlWGhyKCk7CiAgZnVuY3Rpb24gX3hockNhbGwob3B0cykgewogICAgdHJ5IHsgcmV0dXJuIF94aHJJbXBsKG9wdHMpOyB9IGNhdGNoIChfKSB7IHJldHVybiBfbmF0aXZlWGhyKG9wdHMpOyB9CiAgfQogIGNvbnN0IExTX0tFWSA9ICdfdGxfY29ubl9rZXknOwogIGNvbnN0IExTX1RZUEUgPSAnX3RsX2Nvbm5fdHlwZSc7CiAgY29uc3QgTFNfRVhQID0gJ190bF9jb25uX2V4cCc7CiAgY29uc3QgTFNfTUFJTl9PSyA9ICdfdGxfbWFpbl9vayc7CiAgY29uc3QgTFNfVEhFTUVfS0VZID0gJ190aWVwX3RoZW1lJzsKICBjb25zdCBDQUNIRV9TQ0hFTUEgPSAnZ29kLXY1Myc7CiAgZnVuY3Rpb24gX21pZ3JhdGVDb2RlQ2FjaGVzKCkgewogICAgdHJ5IHsKICAgICAgaWYgKGxvY2FsU3RvcmFnZS5nZXRJdGVtKCdfdGxfY2FjaGVfc2NoZW1hJykgPT09IENBQ0hFX1NDSEVNQSkgcmV0dXJuOwogICAgICBbJ190bF9tZW51X2VuY192MScsICdfdGxfbWVudV9lbmNfdjInLCAnX3RsX21lbnVfZW5jX3YzJywgJ190bF9ob29rX3NyY192MScsICdfdGxfaG9va19zcmNfdjInXS5mb3JFYWNoKGZ1bmN0aW9uIChrKSB7IHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKGspOyB9IGNhdGNoIChfKSB7fSB9KTsKICAgICAgdHJ5IHsgbG9jYWxTdG9yYWdlLnNldEl0ZW0oJ190bF9jYWNoZV9zY2hlbWEnLCBDQUNIRV9TQ0hFTUEpOyB9IGNhdGNoIChfKSB7fQogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2V4cE1zKHYpIHsKICAgIGlmICghdikgcmV0dXJuIDA7CiAgICBsZXQgbiA9IHR5cGVvZiB2ID09PSAnbnVtYmVyJyA/IHYgOiBEYXRlLnBhcnNlKFN0cmluZyh2KSk7CiAgICBpZiAoaXNOYU4obikpIHsKICAgICAgY29uc3QgbSA9IFN0cmluZyh2KS50cmltKCkubWF0Y2goL14oXGR7MSwyfSlcLyhcZHsxLDJ9KVwvKFxkezR9KSg/OlsgXShcZHsxLDJ9KTooXGR7MSwyfSkoPzo6KFxkezEsMn0pKT8pPyQvKTsKICAgICAgaWYgKG0pIG4gPSBuZXcgRGF0ZSgrbVszXSwgK21bMl0gLSAxLCArbVsxXSwgKyhtWzRdIHx8IDIzKSwgKyhtWzVdIHx8IDU5KSwgKyhtWzZdIHx8IDU5KSkuZ2V0VGltZSgpOwogICAgfQogICAgaWYgKGlzTmFOKG4pIHx8IG4gPD0gMCkgcmV0dXJuIDA7CiAgICBpZiAobiA8IDFlMTApIG4gKj0gMTAwMDsKICAgIHJldHVybiBuOwogIH0KICBjb25zdCBVSV9USEVNRV9JRFMgPSBbICdkZWZhdWx0JywgJ2dyYXknLCAncGluaycgXTsKICBmdW5jdGlvbiBfdGxHZXRUaGVtZSgpIHsKICAgIHRyeSB7CiAgICAgIHZhciB2ID0gKGxvY2FsU3RvcmFnZS5nZXRJdGVtKExTX1RIRU1FX0tFWSkgfHwgJycpLnRvU3RyaW5nKCkudHJpbSgpLnRvTG93ZXJDYXNlKCk7CiAgICAgIGlmIChVSV9USEVNRV9JRFMuaW5kZXhPZih2KSA+PSAwKSByZXR1cm4gdjsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJ2RlZmF1bHQnOwogIH0KICBmdW5jdGlvbiBfdGxTZXRUaGVtZSh0KSB7CiAgICB0cnkgeyBsb2NhbFN0b3JhZ2Uuc2V0SXRlbShMU19USEVNRV9LRVksIFVJX1RIRU1FX0lEUy5pbmRleE9mKHQpID49IDAgPyB0IDogJ2RlZmF1bHQnKTsgfSBjYXRjaCAoXykge30KICB9CiAgbGV0IENVUlJFTlRfS0VZID0gbnVsbDsKICBsZXQgS0VZX1NUQVRVUyA9IHsKICAgIHZhbGlkOiBmYWxzZSwKICAgIHR5cGU6IG51bGwsCiAgICBleHBpcmVzX2F0OiBudWxsCiAgfTsKICBsZXQgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICBjb25zdCBTRVNTSU9OID0gewogICAgcmF3X3F1ZXN0aW9uczogW10sCiAgICBtZXRhOiB7CiAgICAgIGlkX3VzZXI6IG51bGwsCiAgICAgIGlkX2NhdGU6IG51bGwsCiAgICAgIGlkX2NvdXJzZXdhcmU6IG51bGwsCiAgICAgIGlkX3NjaG9vbDogbnVsbCwKICAgICAgaWRfZ3JvdXA6IG51bGwsCiAgICAgIGNzcmZfdG9rZW46IG51bGwsCiAgICAgIHN1YmplY3RfbmFtZTogbnVsbCwKICAgICAgZXhlcmNpc2VfdGl0bGU6IG51bGwsCiAgICAgIHN1YmplY3RfaWQ6IG51bGwKICAgIH0sCiAgICBhdXRvX21vZGU6ICdwcmFjdGljZScsCiAgICB2aWRlb19sZW5ndGg6IDkwMCwKICAgIGJhbmtBbnN3ZXJzOiBbXSwKICAgIGFuc0ZpbGVBbnN3ZXJzOiBbXSwKICAgIGNsaWVudERlY29kZTogdHJ1ZQogIH07CiAgbGV0IF9sYXN0T2xtVXNlciA9ICcnOwogIGxldCBfYW5uU2VlblRzID0gMDsgCiAgbGV0IF9sb2dvV2F0Y2hlck9uID0gZmFsc2U7CiAgbGV0IF9zdGF0V2F0Y2hlck9uID0gZmFsc2U7CiAgbGV0IF9hY2NvdW50V2F0Y2hlck9uID0gZmFsc2U7CiAgZnVuY3Rpb24gX3NldFFDb3VudChuKSB7CiAgICB0cnkgewogICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1xY291bnQnKTsKICAgICAgaWYgKGVsKSBlbC50ZXh0Q29udGVudCA9IFN0cmluZyhuIHx8IDApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3JlZnJlc2hRQ291bnQoKSB7CiAgICB0cnkgewogICAgICBjb25zdCByYXcgPSAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zIHx8IFtdKS5sZW5ndGg7CiAgICAgIGNvbnN0IGJhbmsgPSAoU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSkubGVuZ3RoOwogICAgICBjb25zdCBhbnNmID0gKFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgfHwgW10pLmxlbmd0aDsKICAgICAgX3NldFFDb3VudChyYXcgfHwgTWF0aC5tYXgoYmFuaywgYW5zZikgfHwgMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBzZXRJbnRlcnZhbChfcmVmcmVzaFFDb3VudCwgMjUwMCk7CiAgbGV0IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7CiAgbGV0IF9iYW5rUmV0cnkgPSAwOwogIGxldCBDVVJSRU5UX1RIRU1FID0gX3RsR2V0VGhlbWUoKTsgCiAgZnVuY3Rpb24gaXNQcmVtaXVtS2V5KCkgewogICAgY29uc3QgdCA9IChLRVlfU1RBVFVTLnR5cGUgfHwgX3NMUy5nZXQoTFNfVFlQRSkgfHwgJycpLnRvU3RyaW5nKCkudG9VcHBlckNhc2UoKTsKICAgIHJldHVybiB0ID09PSAnUFJFTUlVTScgfHwgdCA9PT0gJ1ZJUCcgfHwgdCA9PT0gJ1VOTElNSVRFRCc7CiAgfQogIGZ1bmN0aW9uIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSkgewogICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX1RZUEUpOwogICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfRVhQKTsKICAgIHRyeSB7IF9zTFMuZGVsKExTX01BSU5fT0spOyB9IGNhdGNoIChfKSB7fQogICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgS0VZX1NUQVRVUyA9IHsKICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICB0eXBlOiBudWxsLAogICAgICBleHBpcmVzX2F0OiBudWxsCiAgICB9OwogICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgIHRva2VuOiBudWxsLAogICAgICBleHA6IDAsCiAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgc2VxOiAxCiAgICB9OwogICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgIHRyeSB7IF9wdXJnZU1haW5VSSgpOyB9IGNhdGNoIChfKSB7fQogICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgaWNvbjogJ/CfmqsnLAogICAgICB0aXRsZTogJ1TDgEkgS0hP4bqiTiBPTE0gS0jDlE5HIEtI4buaUCEnLAogICAgICBsaW5lczogWyBgS2V5IMSRxrDhu6NjIMSRxINuZyBrw70gY2hvIHTDoGkga2hv4bqjbjogPGI+JHtzZXJ2ZXJPbG19PC9iPmAsIGBUw6BpIGtob+G6o24gT0xNIGhp4buHbiB04bqhaTogPGI+JHtjdXJyZW50T2xtfTwvYj5gLCBg4pqg77iPIFZ1aSBsw7JuZyDEkcSDbmcgbmjhuq1wIMSRw7puZyB0w6BpIGtob+G6o24gT0xNIMSR4buDIHPhu60gZOG7pW5nIGtleSBuw6B5LGAsIGBob+G6t2MgbGnDqm4gaOG7hyBhZG1pbiDEkeG7gyDEkcaw4bujYyBo4buXIHRy4bujIWAgXSwKICAgICAgb25PazogKCkgPT4gYnVpbGRMb2NrU2NyZWVuKCfimqDvuI8gVMOgaSBraG/huqNuIE9MTSBraMO0bmcga2jhu5twIHbhu5tpIGtleSDEkcOjIMSRxINuZyBrw70hJykKICAgIH0pOwogIH0KICBmdW5jdGlvbiBnZXRUaGVtZUNvbG9ycyh0aGVtZSkgewogICAgY29uc3QgVCA9IHsKICAgICAgZGVmYXVsdDogewogICAgICAgIGMxOiAnIzViNGZkNicsCiAgICAgICAgYzI6ICcjMjU2M2ViJywKICAgICAgICBiZ092ZXJsYXk6ICdyZ2JhKDIzOCwyNDAsMjQ5LDAuODYpJywKICAgICAgICBiZ1BhbmVsOiAncmdiYSgyNTUsMjU1LDI1NSwwLjk4NSknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMTI0LDEwOCwyNDAsMC4yOCknLAogICAgICAgIGJvcmRlclN0cm9uZzogJ3JnYmEoMTA5LDkyLDIyNCwwLjU1KScsCiAgICAgICAgYm9yZGVyU3VidGxlOiAncmdiYSgxMjQsMTA4LDI0MCwwLjE0KScsCiAgICAgICAgaGVhZGVyQmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNGYyZmYgMCUsI2U5ZjFmZiAxMDAlKScsCiAgICAgICAgZ2xvd0NvbG9yOiAncmdiYSgxMjQsMTA4LDI0MCwwLjIwKScsCiAgICAgICAgZ2xvd1N0cm9uZzogJ3JnYmEoMTI0LDEwOCwyNDAsMC40MiknLAogICAgICAgIGdsb3dNaWQ6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMTQpJywKICAgICAgICBnbG93U3VidGxlOiAncmdiYSgxMjQsMTA4LDI0MCwwLjA4KScsCiAgICAgICAgZ2xvd1B1bHNlOiAncmdiYSgxMjQsMTA4LDI0MCwwLjMyKScsCiAgICAgICAgaW5wdXRCb3JkZXI6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuNDUpJywKICAgICAgICBpbnB1dENvbG9yOiAnIzMzMmY3YScsCiAgICAgICAgb2xtTG9nQ29sb3I6ICcjYzdkOWZmJywKICAgICAgICBmaXJlVGV4dDogJyNmZmZmZmYnLAogICAgICAgIGZsb2F0R3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM3YzZjZjAsIzRmODNlOCknLAogICAgICAgIGJyYW5kR3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoOTBkZWcsIzdjNmNmMCwjNGY4M2U4LCM3YzZjZjApJywKICAgICAgICBzdGF0dXNCb3JkZXI6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMjIpJywKICAgICAgICBzdGF0dXNCZzogJ3JnYmEoMTI0LDEwOCwyNDAsMC4wNyknLAogICAgICAgIHBhbmVsSW5zZXQ6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMDYpJywKICAgICAgICBzZWxlY3RCb3JkZXI6ICdyZ2JhKDEyNCwxMDgsMjQwLDAuMjgpJywKICAgICAgICBjb25zb2xlQm9yZGVyOiAncmdiYSgxMjQsMTA4LDI0MCwwLjIyKScsCiAgICAgICAgZnhDU1M6ICcnLAogICAgICAgIHBhbmVsRXh0cmE6ICcnLAogICAgICAgIHRleHQ6ICcjMjMyYTUyJywKICAgICAgICB0ZXh0U3Ryb25nOiAnIzMzMmY3YScsCiAgICAgICAgdGV4dE11dGVkOiAnIzU2NTBhOCcsCiAgICAgICAgaW5wdXRCZzogJyNmZmZmZmYnLAogICAgICAgIGNvbnNvbGVUZXh0OiAnI2YyZjdmZicsCiAgICAgICAgdGhlbWVMYWJlbDogJ/CflLUgT0xNIEJsdWUgKFPDoW5nKScsCiAgICAgICAgcHJldmlld0JnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjZmZmZmZmLCNkZmU2ZmYpJywKICAgICAgICBwcmV2aWV3Qm9yZGVyOiAncmdiYSgxMDksOTIsMjI0LDAuNTUpJywKICAgICAgICBwcmV2aWV3VGV4dDogJyM1YjRmZDYnCiAgICAgIH0sCiAgICAgIGdyYXk6IHsKICAgICAgICBjMTogJyNlMGUwZTAnLAogICAgICAgIGMyOiAnI2EwYTBhMCcsCiAgICAgICAgYmdPdmVybGF5OiAncmdiYSgxMCwxMCwxMCwwLjk3KScsCiAgICAgICAgYmdQYW5lbDogJ3JnYmEoMjAsMjAsMjAsMC45NCknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMjAwLDIwMCwyMDAsMC4xOCknLAogICAgICAgIGJvcmRlclN0cm9uZzogJ3JnYmEoMjMwLDIzMCwyMzAsMC4zMCknLAogICAgICAgIGJvcmRlclN1YnRsZTogJ3JnYmEoMTcwLDE3MCwxNzAsMC4xMCknLAogICAgICAgIGhlYWRlckJnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZyxyZ2JhKDEyMCwxMjAsMTIwLDAuMTQpLHJnYmEoNjAsNjAsNjAsMC4wNSkpJywKICAgICAgICBnbG93Q29sb3I6ICdyZ2JhKDIxMCwyMTAsMjEwLDAuMzUpJywKICAgICAgICBnbG93U3Ryb25nOiAncmdiYSgyMjAsMjIwLDIyMCwwLjYwKScsCiAgICAgICAgZ2xvd01pZDogJ3JnYmEoMjAwLDIwMCwyMDAsMC4yMCknLAogICAgICAgIGdsb3dTdWJ0bGU6ICdyZ2JhKDE2MCwxNjAsMTYwLDAuMDcpJywKICAgICAgICBnbG93UHVsc2U6ICdyZ2JhKDIwMCwyMDAsMjAwLDAuNDUpJywKICAgICAgICBpbnB1dEJvcmRlcjogJ3JnYmEoMjAwLDIwMCwyMDAsMC4zOCknLAogICAgICAgIGlucHV0Q29sb3I6ICcjZDhkOGQ4JywKICAgICAgICB0ZXh0OiAnI2U4ZjBmZicsIHRleHRTdHJvbmc6ICcjZjNmNGY2JywgdGV4dE11dGVkOiAnI2M5Y2VkNicsIGlucHV0Qmc6ICdyZ2JhKDAsMCwwLDAuNDIpJywgY29uc29sZVRleHQ6ICcjZjJmN2ZmJywKICAgICAgICBvbG1Mb2dDb2xvcjogJyNmM2Y0ZjYnLAogICAgICAgIGZpcmVUZXh0OiAnI2ZmZmZmZicsCiAgICAgICAgZmxvYXRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2MwYzBjMCwjNjY2NjY2KScsCiAgICAgICAgYnJhbmRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCg5MGRlZywjYzBjMGMwLCNmZmZmZmYsI2QwZDBkMCwjYzBjMGMwKScsCiAgICAgICAgc3RhdHVzQm9yZGVyOiAncmdiYSgxNjAsMTYwLDE2MCwwLjIwKScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDYwLDYwLDYwLDAuMDcpJywKICAgICAgICBwYW5lbEluc2V0OiAncmdiYSgyMDAsMjAwLDIwMCwwLjA3KScsCiAgICAgICAgc2VsZWN0Qm9yZGVyOiAncmdiYSgxOTAsMTkwLDE5MCwwLjIwKScsCiAgICAgICAgY29uc29sZUJvcmRlcjogJ3JnYmEoMTYwLDE2MCwxNjAsMC4xMCknLAogICAgICAgIGZ4Q1NTOiAnXG4gICAgICAgICAgICAgICAgICAgICN0bC1jb25uLWZ4LWJhciB7IGhlaWdodDoycHg7IGJhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LHJnYmEoMjU1LDI1NSwyNTUsMC4wOCkscmdiYSgyNTUsMjU1LDI1NSwwLjU1KSxyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpLHRyYW5zcGFyZW50KTsgYmFja2dyb3VuZC1zaXplOjMwMCUgMTAwJTsgYW5pbWF0aW9uOm1ldGFsU3dlZXAgMi44cyBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBtZXRhbFN3ZWVwIHsgMCV7YmFja2dyb3VuZC1wb3NpdGlvbjoxMDAlIDB9IDEwMCV7YmFja2dyb3VuZC1wb3NpdGlvbjotMjAwJSAwfSB9XG4gICAgICAgICAgICAgICAgICAgICN0bC1wYW5lbCB7IGJveC1zaGFkb3c6IDAgMCA2MHB4IHJnYmEoMCwwLDAsMC44NSksIDAgMCAzMHB4IHJnYmEoMTgwLDE4MCwxODAsMC4wNiksIGluc2V0IDAgMXB4IDAgcmdiYSgyNTUsMjU1LDI1NSwwLjA4KTsgfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1wYW5lbCB7IGJveC1zaGFkb3c6IDAgMCA2MHB4IHJnYmEoMCwwLDAsMC44NSksIGluc2V0IDAgMXB4IDAgcmdiYSgyNTUsMjU1LDI1NSwwLjA4KTsgfVxuICAgICAgICAgICAgICAgICcsCiAgICAgICAgcGFuZWxFeHRyYTogJzxkaXYgaWQ9InRsLWNvbm4tZngtYmFyIj48L2Rpdj4nLAogICAgICAgIHRoZW1lTGFiZWw6ICfimqsgWMOhbSBC4bqhYycsCiAgICAgICAgcHJldmlld0JnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMWExYTFhLCM2NjY2NjYpJywKICAgICAgICBwcmV2aWV3Qm9yZGVyOiAncmdiYSgyMjAsMjIwLDIyMCwwLjQ1KScsCiAgICAgICAgcHJldmlld1RleHQ6ICcjZTBlMGUwJwogICAgICB9LAogICAgICBwaW5rOiB7CiAgICAgICAgYzE6ICcjZmY2ZWI0JywKICAgICAgICBjMjogJyNmZjE0OTMnLAogICAgICAgIGJnT3ZlcmxheTogJ3JnYmEoMTgsNCwxNCwwLjk3KScsCiAgICAgICAgYmdQYW5lbDogJ3JnYmEoMjYsNCwxOCwwLjkzKScsCiAgICAgICAgYm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjIwKScsCiAgICAgICAgYm9yZGVyU3Ryb25nOiAncmdiYSgyNTUsMTEwLDE4MCwwLjM4KScsCiAgICAgICAgYm9yZGVyU3VidGxlOiAncmdiYSgyNTUsMTEwLDE4MCwwLjEyKScsCiAgICAgICAgaGVhZGVyQmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMjU1LDExMCwxODAsMC4xMikscmdiYSgyNTUsMjAsMTQ3LDAuMDYpKScsCiAgICAgICAgZ2xvd0NvbG9yOiAncmdiYSgyNTUsMTEwLDE4MCwwLjQ1KScsCiAgICAgICAgZ2xvd1N0cm9uZzogJ3JnYmEoMjU1LDExMCwxODAsMC43NSknLAogICAgICAgIGdsb3dNaWQ6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMjIpJywKICAgICAgICBnbG93U3VidGxlOiAncmdiYSgyNTUsMjAsMTQ3LDAuMDcpJywKICAgICAgICBnbG93UHVsc2U6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNTUpJywKICAgICAgICBpbnB1dEJvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC40MiknLAogICAgICAgIGlucHV0Q29sb3I6ICcjZmZiM2Q5JywKICAgICAgICB0ZXh0OiAnI2ZmZTRmMScsIHRleHRTdHJvbmc6ICcjZmZmMGY3JywgdGV4dE11dGVkOiAnI2Y5YjhkNCcsIGlucHV0Qmc6ICdyZ2JhKDAsMCwwLDAuNDIpJywgY29uc29sZVRleHQ6ICcjZjJmN2ZmJywKICAgICAgICBvbG1Mb2dDb2xvcjogJyNmZmQ2ZTgnLAogICAgICAgIGZpcmVUZXh0OiAnI2ZmZjZmYicsCiAgICAgICAgZmxvYXRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2ZmNmViNCwjZmYxNDkzKScsCiAgICAgICAgYnJhbmRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCg5MGRlZywjZmY2ZWI0LCNmZmNjZTgsI2ZmMTQ5MywjZmY2ZWI0KScsCiAgICAgICAgc3RhdHVzQm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjIwKScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDI1NSwyMCwxNDcsMC4wNSknLAogICAgICAgIHBhbmVsSW5zZXQ6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMTApJywKICAgICAgICBzZWxlY3RCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMjApJywKICAgICAgICBjb25zb2xlQm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjEyKScsCiAgICAgICAgZnhDU1M6ICdcbiAgICAgICAgICAgICAgICAgICAgI3RsLXBhbmVsIHsgYW5pbWF0aW9uOnNha3VyYVBhbmVsR2xvdyAzcyBlYXNlLWluLW91dCBpbmZpbml0ZTsgfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1wYW5lbCB7IGFuaW1hdGlvbjpzYWt1cmFQYW5lbEdsb3cgM3MgZWFzZS1pbi1vdXQgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBzYWt1cmFQYW5lbEdsb3cge1xuICAgICAgICAgICAgICAgICAgICAgICAgMCUsMTAwJXsgYm94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOCksMCAwIDI1cHggcmdiYSgyNTUsMTEwLDE4MCwwLjEwKSxpbnNldCAwIDAgMCAxcHggcmdiYSgyNTUsMTEwLDE4MCwwLjA2KTsgfVxuICAgICAgICAgICAgICAgICAgICAgICAgNTAleyBib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC44KSwwIDAgNDVweCByZ2JhKDI1NSwxMTAsMTgwLDAuMjApLGluc2V0IDAgMCAwIDFweCByZ2JhKDI1NSwxMTAsMTgwLDAuMTIpOyB9XG4gICAgICAgICAgICAgICAgICAgIH1cbiAgICAgICAgICAgICAgICAgICAgLnNha3VyYS1wZXRhbCB7IHBvc2l0aW9uOmFic29sdXRlOyBwb2ludGVyLWV2ZW50czpub25lOyBib3JkZXItcmFkaXVzOjUwJSAwIDUwJSAwOyBiYWNrZ3JvdW5kOnJnYmEoMjU1LDExMCwxODAsMC4yMik7IGFuaW1hdGlvbjpzYWt1cmFEcmlmdCBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBzYWt1cmFEcmlmdCB7IDAle3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0xMHB4KSByb3RhdGUoMGRlZyk7b3BhY2l0eTowLjd9IDEwMCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoNDIwcHgpIHJvdGF0ZSgyNzBkZWcpO29wYWNpdHk6MH0gfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1meC1wZXRhbHMgeyBwb3NpdGlvbjphYnNvbHV0ZTt0b3A6MDtsZWZ0OjA7cmlnaHQ6MDtoZWlnaHQ6MTAwJTtwb2ludGVyLWV2ZW50czpub25lO292ZXJmbG93OmhpZGRlbjt6LWluZGV4OjA7Ym9yZGVyLXJhZGl1czoxNnB4OyB9XG4gICAgICAgICAgICAgICAgJywKICAgICAgICBwYW5lbEV4dHJhOiAnPGRpdiBpZD0idGwtY29ubi1meC1wZXRhbHMiPicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjdweDtoZWlnaHQ6N3B4O2xlZnQ6OCU7dG9wOi0xMHB4O2FuaW1hdGlvbi1kdXJhdGlvbjozLjhzO2FuaW1hdGlvbi1kZWxheTowczsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjVweDtoZWlnaHQ6NXB4O2xlZnQ6MjglO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NS4xczthbmltYXRpb24tZGVsYXk6MC45czsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjhweDtoZWlnaHQ6OHB4O2xlZnQ6NTUlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NC40czthbmltYXRpb24tZGVsYXk6MS43czsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjRweDtoZWlnaHQ6NHB4O2xlZnQ6NzUlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246My4yczthbmltYXRpb24tZGVsYXk6MC40czsiPjwvZGl2PicgKwogICAgICAgICAgJzxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjZweDtoZWlnaHQ6NnB4O2xlZnQ6OTIlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NC45czthbmltYXRpb24tZGVsYXk6Mi4xczsiPjwvZGl2PicgKwogICAgICAgICAgJzwvZGl2PicsCiAgICAgICAgdGhlbWVMYWJlbDogJ/CfjLggSOG7k25nIFNha3VyYScsCiAgICAgICAgcHJldmlld0JnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMWEwNTEwLCNmZjZlYjQ1NSknLAogICAgICAgIHByZXZpZXdCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNTUpJywKICAgICAgICBwcmV2aWV3VGV4dDogJyNmZjZlYjQnCiAgICAgIH0KICAgIH07CiAgICByZXR1cm4gVFt0aGVtZV0gfHwgVC5kZWZhdWx0OwogIH0KICBmdW5jdGlvbiBnZXRMb2NrU2NyZWVuU3R5bGVzKCkgewogICAgY29uc3QgdGMgPSBnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKTsKICAgIHJldHVybiBgCiAgICAgICAgICAgIEBpbXBvcnQgdXJsKCdodHRwczovL2ZvbnRzLmdvb2dsZWFwaXMuY29tL2NzczI/ZmFtaWx5PU9yYml0cm9uOndnaHRANDAwOzcwMDs5MDAmZmFtaWx5PVNoYXJlK1RlY2grTW9ubyZmYW1pbHk9UmFqZGhhbmk6d2dodEA0MDA7NjAwOzcwMCZkaXNwbGF5PXN3YXAnKTsKICAgICAgICAgICAgI3RsLWNvbm4tb3ZlcmxheSB7IHBvc2l0aW9uOmZpeGVkO3RvcDowO2xlZnQ6MDt3aWR0aDoxMDB2dztoZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDoke3RjLmJnT3ZlcmxheX07YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTZweCk7ei1pbmRleDoyMTQ3NDgzNjQ3O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH0KICAgICAgICAgICAgI3RsLWNvbm4tcGFuZWwgeyB3aWR0aDo1NDBweDttYXgtd2lkdGg6OTV2dztiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlclN0cm9uZ307Ym9yZGVyLXJhZGl1czoxNnB4O2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjkpLDAgMCAzMHB4ICR7dGMuZ2xvd0NvbG9yfTtvdmVyZmxvdzpoaWRkZW47YW5pbWF0aW9uOnRsRmFkZUluIDAuM3MgZWFzZTtwb3NpdGlvbjpyZWxhdGl2ZTsgfQogICAgICAgICAgICBAa2V5ZnJhbWVzIHRsRmFkZUluIHsgZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKDAuOTUpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06c2NhbGUoMSl9IH0KICAgICAgICAgICAgLnRsLWxvY2staGVhZGVyIHsgcGFkZGluZzoxM3B4IDE4cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlcn07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtnYXA6MTBweDsgfQogICAgICAgICAgICAudGwtYnJhbmQtbmFtZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTFweDtmb250LXdlaWdodDo3MDA7YmFja2dyb3VuZDoke3RjLmJyYW5kR3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToyMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtpdC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YW5pbWF0aW9uOnRsU2hpbW1lciAzcyBsaW5lYXIgaW5maW5pdGU7d2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxTaGltbWVyIHsgMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjIwMCUgNTAlfSB9CiAgICAgICAgICAgIC50bC1oZWFkZXItdGFnIHsgZm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZTo4LjVweDtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMjgpO2xldHRlci1zcGFjaW5nOjEuNXB4O3doaXRlLXNwYWNlOm5vd3JhcDsgfQogICAgICAgICAgICAjdGwtbG9jay1ib2R5IHsgZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOnJvdzttaW4taGVpZ2h0OjIxMnB4OyB9CiAgICAgICAgICAgIC50bC1sZWZ0LWNvbCB7IHdpZHRoOjE1MHB4O2ZsZXgtc2hyaW5rOjA7YmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2JvcmRlci1yaWdodDoxcHggc29saWQgJHt0Yy5ib3JkZXJ9O3BhZGRpbmc6MjBweCAxNHB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Z2FwOjEwcHg7Ym94LXNpemluZzpib3JkZXItYm94OyB9CiAgICAgICAgICAgIC50bC1sb2dvIHsgZm9udC1zaXplOjQycHg7bGluZS1oZWlnaHQ6MTtmaWx0ZXI6ZHJvcC1zaGFkb3coMCAwIDEycHggJHt0Yy5nbG93TWlkfSk7IH0KICAgICAgICAgICAgLnRsLWxlZnQtdGl0bGUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjlweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5jMX07dGV4dC1hbGlnbjpjZW50ZXI7bGV0dGVyLXNwYWNpbmc6MS4ycHg7IH0KICAgICAgICAgICAgLnRsLWxlZnQtc3ViIHsgZm9udC1zaXplOjkuNXB4O2NvbG9yOiR7dGMudGV4dE11dGVkfTt0ZXh0LWFsaWduOmNlbnRlcjtsaW5lLWhlaWdodDoxLjU1O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTsgfQogICAgICAgICAgICAudGwtaHdpZCB7IGNvbG9yOiR7dGMudGV4dE11dGVkfTtmb250LXNpemU6OXB4O3dvcmQtYnJlYWs6YnJlYWstYWxsO3RleHQtYWxpZ246Y2VudGVyO2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtsaW5lLWhlaWdodDoxLjU7IH0KICAgICAgICAgICAgLnRsLXJpZ2h0LWNvbCB7IGZsZXg6MTtwYWRkaW5nOjIwcHggMThweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgLnRsLXN1YnRpdGxlIHsgY29sb3I6JHt0Yy5jMX07Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo3MDA7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2xldHRlci1zcGFjaW5nOjAuNHB4OyB9CiAgICAgICAgICAgIC50bC13YXJuaW5nIHsgY29sb3I6I2ZiYmYyNDtmb250LXNpemU6MTEuNXB4O2JhY2tncm91bmQ6cmdiYSgyNTEsMTkxLDM2LDAuMDgpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyNTEsMTkxLDM2LDAuMjIpO3BhZGRpbmc6N3B4IDEwcHg7Ym9yZGVyLXJhZGl1czo4cHg7bGluZS1oZWlnaHQ6MS40NTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7IH0KICAgICAgICAgICAgLnRsLWlucHV0IHsgd2lkdGg6MTAwJTtwYWRkaW5nOjExcHggMTRweDtiYWNrZ3JvdW5kOiR7dGMuaW5wdXRCZ307Ym9yZGVyOjFweCBzb2xpZCAke3RjLmlucHV0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjEwcHg7Y29sb3I6JHt0Yy5pbnB1dENvbG9yfTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjE0LjVweDt0ZXh0LWFsaWduOmNlbnRlcjt0cmFuc2l0aW9uOjAuMnM7Ym94LXNpemluZzpib3JkZXItYm94O291dGxpbmU6bm9uZTsgfQogICAgICAgICAgICAudGwtaW5wdXQ6Zm9jdXMgeyBib3JkZXItY29sb3I6JHt0Yy5jMX07Ym94LXNoYWRvdzowIDAgMCAzcHggJHt0Yy5nbG93TWlkfTsgfQogICAgICAgICAgICAudGwtYnRuIHsgd2lkdGg6MTAwJTtwYWRkaW5nOjExcHg7Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czoxMHB4O2N1cnNvcjpwb2ludGVyO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTJweDtmb250LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNpbmc6MC4zcHg7dHJhbnNpdGlvbjowLjJzOyB9CiAgICAgICAgICAgIC50bC1idG4tdW5sb2NrIHsgYmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2NvbG9yOiNmZmY7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTsgfQogICAgICAgICAgICAudGwtYnRuLXVubG9jazpob3ZlciB7IGZpbHRlcjpicmlnaHRuZXNzKDEuMTIpO3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0xcHgpO2JveC1zaGFkb3c6MCA2cHggMjJweCAke3RjLmdsb3dTdHJvbmd9OyB9CiAgICAgICAgICAgIC50bC1idG4tdmlwIHsgYmFja2dyb3VuZDpyZ2JhKDE2OCw4NSwyNDcsMC4wOCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDE2OCw4NSwyNDcsMC4zNSk7Y29sb3I6I2MwODRmYzsgfQogICAgICAgICAgICAudGwtYnRuLXZpcDpob3ZlciB7IGJhY2tncm91bmQ6cmdiYSgxNjgsODUsMjQ3LDAuMTgpO2JvcmRlci1jb2xvcjpyZ2JhKDE2OCw4NSwyNDcsMC42MCk7IH0KICAgICAgICAgICAgI3RsLWVyciB7IGNvbG9yOiNmODcxNzE7Zm9udC1zaXplOjExLjVweDtkaXNwbGF5Om5vbmU7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2JhY2tncm91bmQ6cmdiYSgyMzksNjgsNjgsMC4wOCk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDIzOSw2OCw2OCwwLjIyKTtwYWRkaW5nOjhweCAxMHB4O2JvcmRlci1yYWRpdXM6OHB4O2xpbmUtaGVpZ2h0OjEuNDU7IH0KICAgICAgICAgICAgLnRsLWZvb3RlciB7IGZvbnQtc2l6ZTo5cHg7Y29sb3I6JHt0Yy50ZXh0TXV0ZWR9O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtsaW5lLWhlaWdodDoxLjU7dGV4dC1hbGlnbjpjZW50ZXI7IH0KICAgICAgICAgICAgJHt0Yy5meENTU30KICAgICAgICBgOwogIH0KICBmdW5jdGlvbiBnZXRNYWluVUlTdHlsZXMoKSB7CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgcmV0dXJuIGAKICAgICAgICAgICAgQGltcG9ydCB1cmwoJ2h0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20vY3NzMj9mYW1pbHk9T3JiaXRyb246d2dodEA0MDA7NzAwOzkwMCZmYW1pbHk9U2hhcmUrVGVjaCtNb25vJmZhbWlseT1SYWpkaGFuaTp3Z2h0QDQwMDs2MDA7NzAwJmRpc3BsYXk9c3dhcCcpOwogICAgICAgICAgICAjdGwtZmxvYXRCdG4geyBwb3NpdGlvbjpmaXhlZDtib3R0b206MjhweDtyaWdodDoyOHB4O3dpZHRoOjU0cHg7aGVpZ2h0OjU0cHg7Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo1MCU7Y3Vyc29yOnBvaW50ZXI7ei1pbmRleDoxMDAwMDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym94LXNoYWRvdzowIDAgMCAwICR7dGMuZ2xvd1N0cm9uZ30sMCAwIDIwcHggJHt0Yy5nbG93Q29sb3J9LDAgNHB4IDIwcHggcmdiYSgwLDAsMCwwLjUpO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LXNpemU6MjJweDt0cmFuc2l0aW9uOnRyYW5zZm9ybSAwLjJzIGVhc2UsYm94LXNoYWRvdyAwLjJzIGVhc2U7YW5pbWF0aW9uOnB1bHNlUmluZyAyLjVzIGVhc2Utb3V0IGluZmluaXRlOyB9CiAgICAgICAgICAgICN0bC1mbG9hdEJ0bjpob3ZlciB7IHRyYW5zZm9ybTpzY2FsZSgxLjEpIHJvdGF0ZSgxMGRlZyk7IH0KICAgICAgICAgICAgQGtleWZyYW1lcyBwdWxzZVJpbmcgeyAwJXtib3gtc2hhZG93OjAgMCAwIDAgJHt0Yy5nbG93UHVsc2V9LDAgMCAyMHB4ICR7dGMuZ2xvd0NvbG9yfTt9IDcwJXtib3gtc2hhZG93OjAgMCAwIDE2cHggcmdiYSgwLDAsMCwwKSwwIDAgMjBweCAke3RjLmdsb3dDb2xvcn07fSAxMDAle2JveC1zaGFkb3c6MCAwIDAgMCByZ2JhKDAsMCwwLDApLDAgMCAyMHB4ICR7dGMuZ2xvd0NvbG9yfTt9IH0KICAgICAgICAgICAgQGtleWZyYW1lcyBjb25uQmxpbmsgeyAwJSwxMDAle29wYWNpdHk6MX0gNTAle29wYWNpdHk6MC4zfSB9CiAgICAgICAgICAgICN0bC1wYW5lbCB7IHBvc2l0aW9uOmZpeGVkO3RvcDo1MCU7bGVmdDo1MCU7dHJhbnNmb3JtOnRyYW5zbGF0ZSgtNTAlLC01MCUpO3dpZHRoOjQwMHB4O21heC13aWR0aDo5N3Z3O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigyNHB4KTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtib3JkZXItcmFkaXVzOjE2cHg7Ym94LXNoYWRvdzowIDIwcHggNjBweCByZ2JhKDAsMCwwLDAuODUpLGluc2V0IDAgMCAwIDFweCAke3RjLnBhbmVsSW5zZXR9O3otaW5kZXg6OTk5OTtvdmVyZmxvdzpoaWRkZW47Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmOyB9CiAgICAgICAgICAgICN0bC1wYW5lbC5oaWRkZW4geyBkaXNwbGF5Om5vbmU7IH0KICAgICAgICAgICAgI3RsLXAtaGVhZGVyIHsgY3Vyc29yOm1vdmU7cGFkZGluZzoxMnB4IDE1cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlcn07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbjt1c2VyLXNlbGVjdDpub25lO2dhcDo4cHg7IH0KICAgICAgICAgICAgLnRsLXAtYnJhbmQgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo3cHg7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgLnRsLWJyYW5kLWljb24geyBkaXNwbGF5OmlubGluZS1ibG9jazthbmltYXRpb246dGxSb2NrZXRCb2IgMi42cyBlYXNlLWluLW91dCBpbmZpbml0ZTsgfQogICAgICAgICAgICBAa2V5ZnJhbWVzIHRsUm9ja2V0Qm9iIHsgMCUsMTAwJXt0cmFuc2Zvcm06dHJhbnNsYXRlWSgwKSByb3RhdGUoLTZkZWcpfSA1MCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTNweCkgcm90YXRlKDZkZWcpfSB9CiAgICAgICAgICAgIC50bC1wLW5hbWUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo3MDA7YmFja2dyb3VuZDoke3RjLmJyYW5kR3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToyMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtpdC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YW5pbWF0aW9uOnRsU2hpbW1lciAzcyBsaW5lYXIgaW5maW5pdGU7d2hpdGUtc3BhY2U6bm93cmFwO292ZXJmbG93OmhpZGRlbjt0ZXh0LW92ZXJmbG93OmVsbGlwc2lzOyB9CiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxTaGltbWVyIHsgMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjIwMCUgNTAlfSB9CiAgICAgICAgICAgIC50bC1iYWRnZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6N3B4O2ZvbnQtd2VpZ2h0OjkwMDtjb2xvcjojZmZmO2JvcmRlci1yYWRpdXM6NHB4O3BhZGRpbmc6M3B4IDdweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4xNCk7d2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgICAgICAgICAgIC50bC1iYWRnZS52aXAgeyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2E4NTVmNywjNjM2NmYxKTtib3gtc2hhZG93OjAgMCAxMHB4IHJnYmEoMTY4LDg1LDI0NywwLjQpOyB9CiAgICAgICAgICAgIC50bC1iYWRnZS51bmxpbWl0ZWQgeyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y1OWUwYiwjZWY0NDQ0KTtib3gtc2hhZG93OjAgMCAxMHB4IHJnYmEoMjQ1LDE1OCwxMSwwLjQpOyB9CiAgICAgICAgICAgIC50bC1oZHItcmlnaHQgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo2cHg7ZmxleC1zaHJpbms6MDsgfQogICAgICAgICAgICAudGwtZGl2aWRlciB7IHdpZHRoOjFweDtoZWlnaHQ6MTZweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4xMCk7ZGlzcGxheTppbmxpbmUtYmxvY2s7IH0KICAgICAgICAgICAgI3RsLWNsb3NlQnRuLCN0bC1zZXR0aW5nc0J0biB7IHdpZHRoOjI4cHg7aGVpZ2h0OjI4cHg7Ym9yZGVyLXJhZGl1czo2cHg7Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07YmFja2dyb3VuZDoke3RjLnBhbmVsSW5zZXR9O2NvbG9yOiR7dGMudGV4dFN0cm9uZ307Y3Vyc29yOnBvaW50ZXI7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO3RyYW5zaXRpb246MC4ycztmb250LXNpemU6MTJweDsgfQogICAgICAgICAgICAjdGwtY2xvc2VCdG46aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjM5LDY4LDY4LDAuMTgpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSw2OCw2OCwwLjQ1KTtjb2xvcjojZjg3MTcxOyB9CiAgICAgICAgICAgICN0bC1zZXR0aW5nc0J0bjpob3ZlciwjdGwtc2V0dGluZ3NCdG4uYWN0aXZlIHsgYmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9O2JvcmRlci1jb2xvcjoke3RjLmJvcmRlclN0cm9uZ307Y29sb3I6JHt0Yy5jMX07IH0KICAgICAgICAgICAgI3RsLWJvZHkgeyBkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246cm93OyB9CiAgICAgICAgICAgIC5wYW5lbC1sZWZ0IHsgd2lkdGg6NTUlO3BhZGRpbmc6MTFweDtib3JkZXItcmlnaHQ6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo1cHg7bWluLWhlaWdodDoxODVweDtib3gtc2l6aW5nOmJvcmRlci1ib3g7Y29sb3I6JHt0Yy50ZXh0fTsgfQogICAgICAgICAgICAucGFuZWwtcmlnaHQgeyBmbGV4OjE7cGFkZGluZzoxMXB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjlweDttaW4td2lkdGg6MDtib3gtc2l6aW5nOmJvcmRlci1ib3g7Y29sb3I6JHt0Yy50ZXh0fTsgfQogICAgICAgICAgICAuc2VjdC10aXRsZSB7IGZvbnQtc2l6ZTo4LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy50ZXh0U3Ryb25nfTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2xldHRlci1zcGFjaW5nOjFweDttYXJnaW4tYm90dG9tOjNweDsgfQogICAgICAgICAgICAuc3RhdHVzLXJvdyB7IGRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjVweDtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjEwLjVweDtjb2xvcjoke3RjLnRleHR9O2xpbmUtaGVpZ2h0OjEuNjU7ZmxleC13cmFwOndyYXA7IH0KICAgICAgICAgICAgI3RsLWxvZ2JveC5jb25zb2xlLXdyYXAgeyBmbGV4OjE7bWluLWhlaWdodDo2NHB4O21heC1oZWlnaHQ6OThweDtvdmVyZmxvdy15OmF1dG87Ym9yZGVyOjFweCBzb2xpZCAke3RjLmNvbnNvbGVCb3JkZXJ9O2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcscmdiYSgxMCwxNCwzOCwwLjkyKSxyZ2JhKDgsMTEsMzAsMC44NikpO3BhZGRpbmc6OHB4IDlweDtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7Zm9udC1zaXplOjEwLjVweDtsaW5lLWhlaWdodDoxLjYyO2NvbG9yOiR7dGMuY29uc29sZVRleHR9O21hcmdpbi10b3A6NnB4O3dvcmQtYnJlYWs6YnJlYWstd29yZDtzY3JvbGxiYXItd2lkdGg6dGhpbjtzY3JvbGxiYXItY29sb3I6JHt0Yy5nbG93TWlkfSB0cmFuc3BhcmVudDsgfQogICAgICAgICAgICAjdGwtbG9nYm94LmNvbnNvbGUtd3JhcDo6LXdlYmtpdC1zY3JvbGxiYXIgeyB3aWR0aDo1cHg7IH0KICAgICAgICAgICAgI3RsLWxvZ2JveC5jb25zb2xlLXdyYXA6Oi13ZWJraXQtc2Nyb2xsYmFyLXRodW1iIHsgYmFja2dyb3VuZDoke3RjLmdsb3dNaWR9O2JvcmRlci1yYWRpdXM6NnB4OyB9CiAgICAgICAgICAgIC50bC1sb2cgeyBtYXJnaW4tYm90dG9tOjNweDtsaW5lLWhlaWdodDoxLjU7d29yZC1icmVhazpicmVhay13b3JkO3BhZGRpbmctbGVmdDozcHg7Ym9yZGVyLWxlZnQ6MnB4IHNvbGlkIHRyYW5zcGFyZW50OyB9CiAgICAgICAgICAgIC50bC1sb2cub2sgICB7IGNvbG9yOiM0YWRlODA7dGV4dC1zaGFkb3c6MCAwIDZweCByZ2JhKDc0LDIyMiwxMjgsMC4xNik7IH0KICAgICAgICAgICAgLnRsLWxvZy5hbnMgIHsgY29sb3I6IzdkZDNmYzsgfQogICAgICAgICAgICAudGwtbG9nLm9sbSAgeyBjb2xvcjojZmZmZmZmICFpbXBvcnRhbnQ7Zm9udC13ZWlnaHQ6NzAwO3RleHQtc2hhZG93OjAgMCA4cHggcmdiYSgyNTUsMjU1LDI1NSwwLjI4KTsgfQogICAgICAgICAgICAudGwtbG9nLmVyciAgeyBjb2xvcjojZmNhNWE1O3RleHQtc2hhZG93OjAgMCA2cHggcmdiYSgyNTIsMTY1LDE2NSwwLjE4KTsgfQogICAgICAgICAgICAudGwtbG9nLndhcm4geyBjb2xvcjojZmNkMzRkOyB9CiAgICAgICAgICAgIC50bC1sb2cuaW5mbyB7IGNvbG9yOiR7dGMuYzF9OyB9CiAgICAgICAgICAgIC5jdHJsLWdyb3VwIHsgZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6NXB4OyB9CiAgICAgICAgICAgIC5jdHJsLWxhYmVsIHsgZm9udC1zaXplOjguNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLnRleHRTdHJvbmd9O3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7bGV0dGVyLXNwYWNpbmc6MC44cHg7IH0KICAgICAgICAgICAgLmN0cmwtcm93IHsgZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6OHB4O2JhY2tncm91bmQ6JHt0Yy5wYW5lbEluc2V0fTtib3JkZXI6MXB4IHNvbGlkICR7dGMuc2VsZWN0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjhweDtwYWRkaW5nOjhweCAxMHB4OyB9CiAgICAgICAgICAgIC5jdHJsLXJvdy1pY29uIHsgZm9udC1zaXplOjE0cHg7ZmxleC1zaHJpbms6MDt3aWR0aDoxOHB4O3RleHQtYWxpZ246Y2VudGVyOyB9CiAgICAgICAgICAgICN0bC1tb2RlU2VsZWN0IHsgZmxleDoxO2JhY2tncm91bmQ6dHJhbnNwYXJlbnQ7Ym9yZGVyOm5vbmU7Y29sb3I6JHt0Yy5pbnB1dENvbG9yfTtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEzcHg7Zm9udC13ZWlnaHQ6NjAwO291dGxpbmU6bm9uZTtjdXJzb3I6cG9pbnRlcjtwYWRkaW5nOjA7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgI3RsLW1vZGVTZWxlY3Qgb3B0aW9uIHsgYmFja2dyb3VuZDojMGQxYTNlO2NvbG9yOiNmZmY7IH0KICAgICAgICAgICAgI3RsLWdvZC10aW1lLmdvZC1pbnB1dCB7IGZsZXg6MTtiYWNrZ3JvdW5kOnRyYW5zcGFyZW50O2JvcmRlcjpub25lO2NvbG9yOiNmYmJmMjQ7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZToxM3B4O291dGxpbmU6bm9uZTtwYWRkaW5nOjA7bWluLXdpZHRoOjA7IH0KICAgICAgICAgICAgI3RsLWdvZC10aW1lLmdvZC1pbnB1dDo6LXdlYmtpdC1pbm5lci1zcGluLWJ1dHRvbiwjdGwtZ29kLXRpbWUuZ29kLWlucHV0Ojotd2Via2l0LW91dGVyLXNwaW4tYnV0dG9uIHsgLXdlYmtpdC1hcHBlYXJhbmNlOm5vbmU7IH0KICAgICAgICAgICAgI3RsLWdvZC10YXJnZXQtc2NvcmUgeyBmbGV4OjE7YmFja2dyb3VuZDp0cmFuc3BhcmVudDtib3JkZXI6bm9uZTtjb2xvcjojZmJiZjI0O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTNweDtmb250LXdlaWdodDo2MDA7b3V0bGluZTpub25lO2N1cnNvcjpwb2ludGVyO3BhZGRpbmc6MDttaW4td2lkdGg6MDsgfQogICAgICAgICAgICAjdGwtZ29kLXRhcmdldC1zY29yZSBvcHRpb24geyBiYWNrZ3JvdW5kOiMwZDFhM2U7Y29sb3I6I2ZmZjsgfQogICAgICAgICAgICAjdGwtdGFiQmFyIHsgZGlzcGxheTpmbGV4O2dhcDo2cHg7cGFkZGluZzoxMHB4IDExcHggMDsgfQogICAgICAgICAgICAudGwtdGFiIHsgZmxleDoxO3BhZGRpbmc6OHB4IDZweDtib3JkZXItcmFkaXVzOjhweDtib3JkZXI6MXB4IHNvbGlkICR7dGMuc2VsZWN0Qm9yZGVyfTtiYWNrZ3JvdW5kOiR7dGMucGFuZWxJbnNldH07Y29sb3I6JHt0Yy50ZXh0fTtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjkuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzouNHB4O2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246MC4yczsgfQogICAgICAgICAgICAudGwtdGFiOmhvdmVyIHsgYm9yZGVyLWNvbG9yOiR7dGMuYm9yZGVyU3Ryb25nfTtjb2xvcjoke3RjLmMxfTsgfQogICAgICAgICAgICAudGwtdGFiLmFjdGl2ZSB7IGJhY2tncm91bmQ6JHt0Yy5nbG93U3VidGxlfTtib3JkZXItY29sb3I6JHt0Yy5ib3JkZXJTdHJvbmd9O2NvbG9yOiR7dGMuYzF9OyB9CiAgICAgICAgICAgIC50bC1wYW5lIHsgcGFkZGluZzowOyB9CiAgICAgICAgICAgIC50bC1wYW5lLmhpZGRlbiB7IGRpc3BsYXk6bm9uZTsgfQogICAgICAgICAgICAudGwtc3VwLWNhcmQgeyBiYWNrZ3JvdW5kOiR7dGMucGFuZWxJbnNldH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07Ym9yZGVyLXJhZGl1czoxMHB4O3BhZGRpbmc6MTFweDttYXJnaW46MTBweCAxMXB4OyB9CiAgICAgICAgICAgIC50bC1zdXAtcm93IHsgZGlzcGxheTpmbGV4O2dhcDo4cHg7YWxpZ24taXRlbXM6Y2VudGVyO21hcmdpbi10b3A6NnB4OyB9CiAgICAgICAgICAgIC50bC1zdXAtcm93IGlucHV0W3R5cGU9bnVtYmVyXSB7IGZsZXg6MTttaW4td2lkdGg6MDtiYWNrZ3JvdW5kOiR7dGMuaW5wdXRCZ307Ym9yZGVyOjFweCBzb2xpZCAke3RjLmlucHV0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjoke3RjLmlucHV0Q29sb3J9O3BhZGRpbmc6OXB4IDEwcHg7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZToxM3B4O291dGxpbmU6bm9uZTsgfQogICAgICAgICAgICAudGwtc3VwLXNhdmUgeyBwYWRkaW5nOjlweCAxNHB4O2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6OHB4O2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMDtmb250LXNpemU6MTFweDtjdXJzb3I6cG9pbnRlcjt3aGl0ZS1zcGFjZTpub3dyYXA7IH0KICAgICAgICAgICAgLnRsLXN1cC12YWwgeyBmb250LXNpemU6MTFweDtjb2xvcjoke3RjLmMxfTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJyxtb25vc3BhY2U7bWFyZ2luLXRvcDo3cHg7IH0KICAgICAgICAgICAgLnRsLWVtcHR5IHsgcGFkZGluZzoyOHB4IDE0cHg7dGV4dC1hbGlnbjpjZW50ZXI7Y29sb3I6JHt0Yy50ZXh0TXV0ZWR9O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTNweDtsaW5lLWhlaWdodDoxLjg7IH0KICAgICAgICAgICAgLnBhbmVsLWFjdGlvbiB7IHBhZGRpbmc6MTBweCAxMXB4O2JvcmRlci10b3A6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTsgfQogICAgICAgICAgICAjdGwtZmlyZUJ0biB7IHdpZHRoOjEwMCU7cGFkZGluZzoxM3B4O2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjEwcHg7Y29sb3I6JHt0Yy5maXJlVGV4dH07Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtd2VpZ2h0OjkwMDtmb250LXNpemU6MTNweDtjdXJzb3I6cG9pbnRlcjtib3gtc2hhZG93OjAgNHB4IDE2cHggJHt0Yy5nbG93Q29sb3J9O3RyYW5zaXRpb246MC4ycztsZXR0ZXItc3BhY2luZzowLjVweDt0ZXh0LXNoYWRvdzowIDFweCA0cHggcmdiYSgwLDAsMCwwLjQyKTsgfQogICAgICAgICAgICAjdGwtZmlyZUJ0bjpob3ZlciB7IGZpbHRlcjpicmlnaHRuZXNzKDEuMTApO3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0xcHgpO2JveC1zaGFkb3c6MCA2cHggMjRweCAke3RjLmdsb3dTdHJvbmd9OyB9CiAgICAgICAgICAgICN0bC1maXJlQnRuOmRpc2FibGVkIHsgb3BhY2l0eTowLjU7Y3Vyc29yOm5vdC1hbGxvd2VkOyB9CiAgICAgICAgICAgICN0bC1wLWZvb3Rlci5mb290ZXIgeyBwYWRkaW5nOjdweCAxM3B4O2JvcmRlci10b3A6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47YWxpZ24taXRlbXM6Y2VudGVyO2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6OXB4O2NvbG9yOiR7dGMudGV4dE11dGVkfTtnYXA6OHB4OyB9CiAgICAgICAgICAgICN0bC1zbyB7IHBvc2l0aW9uOmFic29sdXRlO3RvcDowO2xlZnQ6MDtyaWdodDowO2JvdHRvbTowO2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigxMnB4KTt6LWluZGV4OjIwO2JvcmRlci1yYWRpdXM6MTZweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO292ZXJmbG93OmhpZGRlbjsgfQogICAgICAgICAgICAjdGwtc28uaGlkZGVuIHsgZGlzcGxheTpub25lOyB9CiAgICAgICAgICAgIC50bC1zby1oZHIgeyBwYWRkaW5nOjEzcHggMTVweDtiYWNrZ3JvdW5kOiR7dGMuaGVhZGVyQmd9O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2ZsZXgtc2hyaW5rOjA7IH0KICAgICAgICAgICAgLnRsLXNvLXRpdGxlIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMC41cHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuYzF9OyB9CiAgICAgICAgICAgICN0bC1zb0Nsb3NlIHsgd2lkdGg6MjZweDtoZWlnaHQ6MjZweDtib3JkZXItcmFkaXVzOjZweDtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtiYWNrZ3JvdW5kOiR7dGMuZ2xvd1N1YnRsZX07Y29sb3I6JHt0Yy5jMX07Y3Vyc29yOnBvaW50ZXI7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtc2l6ZToxMnB4O3RyYW5zaXRpb246MC4yczsgfQogICAgICAgICAgICAjdGwtc29DbG9zZTpob3ZlciB7IGJhY2tncm91bmQ6cmdiYSgyMzksNjgsNjgsMC4xNSk7Ym9yZGVyLWNvbG9yOnJnYmEoMjM5LDY4LDY4LDAuNTApO2NvbG9yOiNmODcxNzE7IH0KICAgICAgICAgICAgLnRsLXNvLWJvZHkgeyBwYWRkaW5nOjE0cHg7ZmxleDoxO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjEycHg7b3ZlcmZsb3cteTphdXRvOyB9CiAgICAgICAgICAgIC50bC1zby1sYmwgeyBmb250LXNpemU6OS41cHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMudGV4dE11dGVkfTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2xldHRlci1zcGFjaW5nOjEuMnB4O21hcmdpbi1ib3R0b206MnB4OyB9CiAgICAgICAgICAgIC50bC10aGVtZS1jYXJkcyB7IGRpc3BsYXk6ZmxleDtnYXA6OHB4OyB9CiAgICAgICAgICAgIC50bC10YyB7IGZsZXg6MTtjdXJzb3I6cG9pbnRlcjtib3JkZXItcmFkaXVzOjEwcHg7Ym9yZGVyOjJweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07cGFkZGluZzo4cHggNnB4O3RleHQtYWxpZ246Y2VudGVyO3RyYW5zaXRpb246YWxsIDAuMjJzO2JhY2tncm91bmQ6JHt0Yy5wYW5lbEluc2V0fTtwb3NpdGlvbjpyZWxhdGl2ZTsgfQogICAgICAgICAgICAudGwtdGM6aG92ZXIgeyB0cmFuc2Zvcm06dHJhbnNsYXRlWSgtMnB4KTtib3JkZXItY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjE4KTsgfQogICAgICAgICAgICAudGwtdGMuYWN0aXZlIHsgYm9yZGVyLWNvbG9yOiR7dGMuYzF9O2JveC1zaGFkb3c6MCAwIDE0cHggJHt0Yy5nbG93TWlkfTsgfQogICAgICAgICAgICAudGwtdGMtcHJldiB7IHdpZHRoOjEwMCU7aGVpZ2h0OjM4cHg7Ym9yZGVyLXJhZGl1czo3cHg7bWFyZ2luLWJvdHRvbTo3cHg7b3ZlcmZsb3c6aGlkZGVuO3Bvc2l0aW9uOnJlbGF0aXZlOyB9CiAgICAgICAgICAgIC50bC10Yy1wcmV2LWlubmVyIHsgcG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7IH0KICAgICAgICAgICAgLnRsLXRjLXByZXYtdGV4dCB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6N3B4O2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzoxcHg7b3BhY2l0eTowLjk7IH0KICAgICAgICAgICAgLnRsLXRjLWxibCB7IGZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjYwMDtjb2xvcjoke3RjLnRleHR9OyB9CiAgICAgICAgICAgIC50bC10Yy5hY3RpdmUgLnRsLXRjLWxibCB7IGNvbG9yOiR7dGMuYzF9O2ZvbnQtd2VpZ2h0OjcwMDsgfQogICAgICAgICAgICAudGwtdGMuYWN0aXZlOjphZnRlciB7IGNvbnRlbnQ6J+Kckyc7cG9zaXRpb246YWJzb2x1dGU7dG9wOjVweDtyaWdodDo3cHg7Y29sb3I6JHt0Yy5jMX07Zm9udC1zaXplOjExcHg7Zm9udC13ZWlnaHQ6OTAwOyB9CiAgICAgICAgICAgIC50bC1zby1kaXZpZGVyIHsgaGVpZ2h0OjFweDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx0cmFuc3BhcmVudCwke3RjLmJvcmRlcn0sdHJhbnNwYXJlbnQpOyB9CiAgICAgICAgICAgIC50bC1oaW50IHsgZm9udC1zaXplOjEwcHg7Y29sb3I6JHt0Yy50ZXh0TXV0ZWR9O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTt0ZXh0LWFsaWduOmNlbnRlcjtsaW5lLWhlaWdodDoxLjY7IH0KICAgICAgICAgICAgLnRsLWNoYW5nZS1rZXkgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTBweDtiYWNrZ3JvdW5kOnJnYmEoMjM5LDY4LDY4LDAuMDgpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyMzksNjgsNjgsMC4zNSk7Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2Y4NzE3MTtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo3MDA7Y3Vyc29yOnBvaW50ZXI7dHJhbnNpdGlvbjowLjJzO2xldHRlci1zcGFjaW5nOjAuNXB4OyB9CiAgICAgICAgICAgIC50bC1jaGFuZ2Uta2V5OmhvdmVyIHsgYmFja2dyb3VuZDpyZ2JhKDIzOSw2OCw2OCwwLjE4KTtib3JkZXItY29sb3I6cmdiYSgyMzksNjgsNjgsMC42MCk7IH0KICAgICAgICAgICAgI3RpZXAtbW9kYWwtb3ZlcmxheSB7IHBvc2l0aW9uOmZpeGVkO3RvcDowO2xlZnQ6MDt3aWR0aDoxMDB2dztoZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNzIpO3otaW5kZXg6MjE0NzQ4MzY0NjtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtYm94IHsgd2lkdGg6MzIwcHg7bWF4LXdpZHRoOjkwdnc7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJTdHJvbmd9O2JvcmRlci1yYWRpdXM6MTZweDtwYWRkaW5nOjI2cHggMjJweCAyMnB4O3RleHQtYWxpZ246Y2VudGVyO2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjkpLGluc2V0IDAgMCAwIDFweCAke3RjLnBhbmVsSW5zZXR9O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjsgfQogICAgICAgICAgICAudGllcC1tb2RhbC1pY29uIHsgZm9udC1zaXplOjM4cHg7bWFyZ2luLWJvdHRvbTo4cHg7IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtdGl0bGUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuYzF9O21hcmdpbi1ib3R0b206MTJweDtsaW5lLWhlaWdodDoxLjU7IH0KICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXMgeyBjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNzgpO2ZvbnQtc2l6ZToxM3B4O2xpbmUtaGVpZ2h0OjEuNjU7bWFyZ2luLWJvdHRvbToxOHB4OyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIGIgeyBjb2xvcjojZmZmOyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLW9rIHsgcGFkZGluZzoxMHB4IDM2cHg7YmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiNmZmY7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMS41cHg7Zm9udC13ZWlnaHQ6OTAwO2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246MC4ycztib3gtc2hhZG93OjAgNHB4IDE2cHggJHt0Yy5nbG93Q29sb3J9OyB9CiAgICAgICAgICAgIC50aWVwLW1vZGFsLW9rOmhvdmVyIHsgdHJhbnNmb3JtOnNjYWxlKDEuMDYpO2JveC1zaGFkb3c6MCAwIDI0cHggJHt0Yy5nbG93Q29sb3J9OyB9CiAgICAgICAgICAgICN0bC1wYW5lbCB7IGJvcmRlci1yYWRpdXM6MThweDsgfQogICAgICAgICAgICAjdGwtcC1oZWFkZXIgeyBib3gtc2hhZG93Omluc2V0IDAgLTFweCAwICR7dGMuYm9yZGVyU3VidGxlfTsgfQogICAgICAgICAgICAudGwtdGFiIHsgdHJhbnNpdGlvbjpiYWNrZ3JvdW5kIC4xOHMgZWFzZSxib3JkZXItY29sb3IgLjE4cyBlYXNlLGNvbG9yIC4xOHMgZWFzZSx0cmFuc2Zvcm0gLjE4cyBlYXNlOyB9CiAgICAgICAgICAgIC50bC10YWI6aG92ZXIgeyB0cmFuc2Zvcm06dHJhbnNsYXRlWSgtMXB4KTsgfQogICAgICAgICAgICAudGwtdGFiLmFjdGl2ZSB7IGJhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZywke3RjLmdsb3dTdWJ0bGV9LCR7dGMucGFuZWxJbnNldH0pO2JveC1zaGFkb3c6MCAwIDEycHggJHt0Yy5nbG93TWlkfTsgfQogICAgICAgICAgICAuY3RybC1yb3cgeyB0cmFuc2l0aW9uOmJvcmRlci1jb2xvciAuMThzIGVhc2UsYmFja2dyb3VuZCAuMThzIGVhc2U7IH0KICAgICAgICAgICAgLmN0cmwtcm93OmZvY3VzLXdpdGhpbiB7IGJvcmRlci1jb2xvcjoke3RjLmJvcmRlclN0cm9uZ307YmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9OyB9CiAgICAgICAgICAgICN0bC1maXJlQnRuIHsgYmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToxODAlIDE4MCU7YW5pbWF0aW9uOnRsQnRuR3JhZCA1cyBlYXNlIGluZmluaXRlO2NvbG9yOiR7dGMuZmlyZVRleHR9OyB9CiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxCdG5HcmFkIHsgMCUsMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjAlIDUwJX0gNTAle2JhY2tncm91bmQtcG9zaXRpb246MTAwJSA1MCV9IH0KICAgICAgICAgICAgI3RsLXBhbmVsLCN0bC1mbG9hdEJ0bnt1c2VyLXNlbGVjdDpub25lOy13ZWJraXQtdXNlci1zZWxlY3Q6bm9uZTstd2Via2l0LXRvdWNoLWNhbGxvdXQ6bm9uZTt9CiAgICAgICAgICAgICN0bC1sb2dib3guaGFzLWFucyAudGwtbG9nOm5vdCguYW5zKXtkaXNwbGF5Om5vbmUhaW1wb3J0YW50O30KICAgICAgICAgICAgI3RsLWxvZ2JveCAudGwtbG9nLmFuc3tjb2xvcjojZTVlZGZmO30KICAgICAgICAgICAgJHt0Yy5meENTU30KICAgICAgICBgOwogIH0KICBmdW5jdGlvbiBfZW5zdXJlTW9kYWxTdHlsZSgpIHsKICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGllcC1tb2RhbC1zdHlsZScpKSByZXR1cm47CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgY29uc3QgbXMgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgbXMuaWQgPSAndGllcC1tb2RhbC1zdHlsZSc7CiAgICBtcy50ZXh0Q29udGVudCA9IGBcbiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxNb2RhbElue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTpzY2FsZSgwLjkyKX10b3tvcGFjaXR5OjE7dHJhbnNmb3JtOnNjYWxlKDEpfX1cbiAgICAgICAgICAgICN0aWVwLW1vZGFsLW92ZXJsYXl7cG9zaXRpb246Zml4ZWQhaW1wb3J0YW50O3RvcDowIWltcG9ydGFudDtsZWZ0OjAhaW1wb3J0YW50O3dpZHRoOjEwMHZ3IWltcG9ydGFudDtoZWlnaHQ6MTAwdmghaW1wb3J0YW50O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjc1KSFpbXBvcnRhbnQ7ei1pbmRleDoyMTQ3NDgzNjQ2IWltcG9ydGFudDtkaXNwbGF5OmZsZXghaW1wb3J0YW50O2FsaWduLWl0ZW1zOmNlbnRlciFpbXBvcnRhbnQ7anVzdGlmeS1jb250ZW50OmNlbnRlciFpbXBvcnRhbnQ7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtYm94e3dpZHRoOjMyMHB4O21heC13aWR0aDo5MHZ3O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3Ryb25nfTtib3JkZXItcmFkaXVzOjE2cHg7cGFkZGluZzoyNnB4IDIycHggMjJweDt0ZXh0LWFsaWduOmNlbnRlcjtib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC45KSxpbnNldCAwIDAgMCAxcHggJHt0Yy5wYW5lbEluc2V0fTtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7YW5pbWF0aW9uOnRsTW9kYWxJbiAwLjIycyBlYXNlO31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWljb257Zm9udC1zaXplOjM4cHg7bWFyZ2luLWJvdHRvbTo4cHg7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtdGl0bGV7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMnB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTttYXJnaW4tYm90dG9tOjEycHg7bGluZS1oZWlnaHQ6MS41O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVze2NvbG9yOiR7dGMudGV4dH07Zm9udC1zaXplOjEzcHg7bGluZS1oZWlnaHQ6MS43O21hcmdpbi1ib3R0b206MThweDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1saW5lcyBie2NvbG9yOiR7dGMudGV4dFN0cm9uZ307fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2t7cGFkZGluZzoxMHB4IDM2cHg7YmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiNmZmY7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMS41cHg7Zm9udC13ZWlnaHQ6OTAwO2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246MC4ycztib3gtc2hhZG93OjAgNHB4IDE2cHggJHt0Yy5nbG93Q29sb3J9O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLW9rOmhvdmVye3RyYW5zZm9ybTpzY2FsZSgxLjA2KTtib3gtc2hhZG93OjAgMCAyNHB4ICR7dGMuZ2xvd0NvbG9yfTt9XG4gICAgICAgIGA7CiAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKG1zKTsKICB9CiAgZnVuY3Rpb24gc2hvd0N1c3RvbU1vZGFsKHtpY29uOiBpY29uLCB0aXRsZTogdGl0bGUsIGxpbmVzOiBsaW5lcywgb25Pazogb25Pa30pIHsKICAgIF9lbnN1cmVNb2RhbFN0eWxlKCk7CiAgICBjb25zdCBleGlzdGluZyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLW92ZXJsYXknKTsKICAgIGlmIChleGlzdGluZykgZXhpc3RpbmcucmVtb3ZlKCk7CiAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBvdmVybGF5LmlkID0gJ3RpZXAtbW9kYWwtb3ZlcmxheSc7CiAgICBjb25zdCBsaW5lc0hUTUwgPSAoQXJyYXkuaXNBcnJheShsaW5lcykgPyBsaW5lcyA6IFsgbGluZXMgXSkubWFwKGwgPT4gYDxkaXY+JHtsfTwvZGl2PmApLmpvaW4oJycpOwogICAgb3ZlcmxheS5pbm5lckhUTUwgPSBgXG4gICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWJveCI+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1pY29uIj4ke2ljb24gfHwgJ+KEue+4jyd9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC10aXRsZSI+JHt0aXRsZSB8fCAnVGjDtG5nIGLDoW8nfTwvZGl2PlxuICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtbGluZXMiPiR7bGluZXNIVE1MfTwvZGl2PlxuICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRpZXAtbW9kYWwtb2siIGlkPSJ0aWVwLW1vZGFsLW9rLWJ0biI+T0s8L2J1dHRvbj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgY29uc3QgY2xvc2UgPSAoKSA9PiB7CiAgICAgIG92ZXJsYXkucmVtb3ZlKCk7CiAgICAgIGlmIChvbk9rKSBvbk9rKCk7CiAgICB9OwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb2stYnRuJykub25jbGljayA9IGNsb3NlOwogICAgb3ZlcmxheS5vbmNsaWNrID0gZSA9PiB7CiAgICAgIGlmIChlLnRhcmdldCA9PT0gb3ZlcmxheSkgY2xvc2UoKTsKICAgIH07CiAgfQogIGZ1bmN0aW9uIHNob3dDb25maXJtTW9kYWwoe2ljb246IGljb24sIHRpdGxlOiB0aXRsZSwgbGluZXM6IGxpbmVzLCBva1RleHQ6IG9rVGV4dCwgY2FuY2VsVGV4dDogY2FuY2VsVGV4dCwgb25Pazogb25Pa30pIHsKICAgIF9lbnN1cmVNb2RhbFN0eWxlKCk7CiAgICBjb25zdCBleGlzdGluZyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLW92ZXJsYXknKTsKICAgIGlmIChleGlzdGluZykgZXhpc3RpbmcucmVtb3ZlKCk7CiAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBvdmVybGF5LmlkID0gJ3RpZXAtbW9kYWwtb3ZlcmxheSc7CiAgICBjb25zdCBsaW5lc0hUTUwgPSAoQXJyYXkuaXNBcnJheShsaW5lcykgPyBsaW5lcyA6IFsgbGluZXMgXSkubWFwKGwgPT4gYDxkaXY+JHtsfTwvZGl2PmApLmpvaW4oJycpOwogICAgb3ZlcmxheS5pbm5lckhUTUwgPSBgXG4gICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWJveCI+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1pY29uIj4ke2ljb24gfHwgJ+Kdkyd9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC10aXRsZSI+JHt0aXRsZSB8fCAnWMOhYyBuaOG6rW4nfTwvZGl2PlxuICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtbGluZXMiPiR7bGluZXNIVE1MfTwvZGl2PlxuICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6ZmxleDtnYXA6MTBweDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyOyI+XG4gICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRpZXAtbW9kYWwtb2siIGlkPSJ0aWVwLWNvbmZpcm0tY2FuY2VsLWJ0biIgc3R5bGU9ImJhY2tncm91bmQ6cmdiYSgyNTUsMjU1LDI1NSwwLjA4KTtib3gtc2hhZG93Om5vbmU7Ij4ke2NhbmNlbFRleHQgfHwgJ0jhu6ZZJ308L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtY29uZmlybS1vay1idG4iPiR7b2tUZXh0IHx8ICdYw4FDIE5I4bqsTid9PC9idXR0b24+XG4gICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICA8L2Rpdj5gOwogICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvdmVybGF5KTsKICAgIGNvbnN0IGRpc21pc3MgPSAoKSA9PiBvdmVybGF5LnJlbW92ZSgpOwogICAgY29uc3QgY29uZmlybSA9ICgpID0+IHsKICAgICAgb3ZlcmxheS5yZW1vdmUoKTsKICAgICAgaWYgKG9uT2spIG9uT2soKTsKICAgIH07CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGllcC1jb25maXJtLWNhbmNlbC1idG4nKS5vbmNsaWNrID0gZGlzbWlzczsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLWNvbmZpcm0tb2stYnRuJykub25jbGljayA9IGNvbmZpcm07CiAgICBvdmVybGF5Lm9uY2xpY2sgPSBlID0+IHsKICAgICAgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSBkaXNtaXNzKCk7CiAgICB9OwogIH0KICBmdW5jdGlvbiBfZW5zdXJlQW5ub3VuY2VTdHlsZSgpIHsKICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsLWFubm91bmNlLXN0eWxlJykpIHJldHVybjsKICAgIGNvbnN0IHN0ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3R5bGUnKTsKICAgIHN0LmlkID0gJ190bC1hbm5vdW5jZS1zdHlsZSc7CiAgICBzdC50ZXh0Q29udGVudCA9IFsKICAgICAgIkBrZXlmcmFtZXMgdGxBbm5Jbntmcm9te29wYWNpdHk6MDt0cmFuc2Zvcm06dHJhbnNsYXRlWSgxOHB4KSBzY2FsZSguOTYpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06dHJhbnNsYXRlWSgwKSBzY2FsZSgxKX19IiwKICAgICAgIiNfdGxfYW5ub3VuY2Vfb3ZlcmxheXtwb3NpdGlvbjpmaXhlZDtpbnNldDowO3otaW5kZXg6MjE0NzQ4MzY0NTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7cGFkZGluZzoyMnB4O2JhY2tncm91bmQ6cmdiYSg2LDEwLDIwLC43Mik7YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTBweCk7LXdlYmtpdC1iYWNrZHJvcC1maWx0ZXI6Ymx1cigxMHB4KX0iLAogICAgICAiLnRsLWFubi1jYXJke3dpZHRoOjM4MHB4O21heC13aWR0aDo5NHZ3O2JvcmRlci1yYWRpdXM6MjJweDtwYWRkaW5nOjI2cHggMjRweCAyMnB4O2NvbG9yOiNmZmY7Ym94LXNoYWRvdzowIDI0cHggODBweCByZ2JhKDAsMCwwLC42KTthbmltYXRpb246dGxBbm5JbiAuMjhzIGVhc2U7b3ZlcmZsb3c6aGlkZGVuO3Bvc2l0aW9uOnJlbGF0aXZlfSIsCiAgICAgICIudGwtYW5uLWNhcmQ6OmJlZm9yZXtjb250ZW50OicnO3Bvc2l0aW9uOmFic29sdXRlO2luc2V0OjA7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMjU1LDI1NSwyNTUsLjE2KSx0cmFuc3BhcmVudCA1NSUpO3BvaW50ZXItZXZlbnRzOm5vbmV9IiwKICAgICAgIi50bC1hbm4taWNvbntmb250LXNpemU6NDBweDtsaW5lLWhlaWdodDoxO21hcmdpbi1ib3R0b206MTJweDt0ZXh0LWFsaWduOmNlbnRlcn0iLAogICAgICAiLnRsLWFubi10aXRsZXtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC13ZWlnaHQ6ODAwO2ZvbnQtc2l6ZToxNXB4O2xldHRlci1zcGFjaW5nOi40cHg7dGV4dC1hbGlnbjpjZW50ZXI7bWFyZ2luLWJvdHRvbToxMnB4fSIsCiAgICAgICIudGwtYW5uLW1zZ3tmb250LXNpemU6MTMuNXB4O2xpbmUtaGVpZ2h0OjEuNztjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LC45Mik7d2hpdGUtc3BhY2U6cHJlLXdyYXA7d29yZC1icmVhazpicmVhay13b3JkO3RleHQtYWxpZ246Y2VudGVyO21heC1oZWlnaHQ6NDZ2aDtvdmVyZmxvdzphdXRvfSIsCiAgICAgICIudGwtYW5uLWZvb3R7bWFyZ2luLXRvcDoxOHB4O2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyfSIsCiAgICAgICIudGwtYW5uLWJ0bntib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxMHB4IDMwcHg7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtd2VpZ2h0OjgwMDtmb250LXNpemU6MTJweDtjb2xvcjojMGIxMjIwO2N1cnNvcjpwb2ludGVyO2JveC1zaGFkb3c6MCA4cHggMjRweCByZ2JhKDAsMCwwLC4zNSl9IiwKICAgICAgIi50bC1hbm4tdGFne3Bvc2l0aW9uOmFic29sdXRlO3RvcDoxMnB4O3JpZ2h0OjE0cHg7Zm9udC1zaXplOjlweDtsZXR0ZXItc3BhY2luZzoxLjVweDtvcGFjaXR5Oi43O3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZX0iCiAgICBdLmpvaW4oJ1xuJyk7CiAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKHN0KTsKICB9CiAgZnVuY3Rpb24gX3Nob3dBbm5vdW5jZShhbm4pIHsKICAgIHRyeSB7CiAgICAgIGlmICghYW5uIHx8ICFhbm4ubWVzc2FnZSkgewogICAgICAgIHZhciBnb25lID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9hbm5vdW5jZV9vdmVybGF5Jyk7CiAgICAgICAgaWYgKGdvbmUpIGdvbmUucmVtb3ZlKCk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIHZhciBfYW5uVHMgPSBhbm4udHMgfHwgMDsKICAgICAgaWYgKF9hbm5UcyAmJiBfYW5uVHMgPD0gX2FublNlZW5UcykgcmV0dXJuOwogICAgICBfZW5zdXJlQW5ub3VuY2VTdHlsZSgpOwogICAgICBjb25zdCBvbGQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Fubm91bmNlX292ZXJsYXknKTsKICAgICAgaWYgKG9sZCkgb2xkLnJlbW92ZSgpOwogICAgICBjb25zdCBsZXZlbCA9IGFubi5sZXZlbCB8fCAnaW5mbyc7CiAgICAgIGNvbnN0IG1ldGEgPSB7CiAgICAgICAgaW5mbzogICAgeyBpY29uOiAn4oS577iPJywgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8nLCBncmFkOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjNGZhY2ZlIDAlLCMwMGYyZmUgMTAwJSknLCBidG46ICfEkMOjIGhp4buDdScgfSwKICAgICAgICB3YXJuOiAgICB7IGljb246ICfimqDvuI8nLCB0aXRsZTogYW5uLnRpdGxlIHx8ICdD4bqjbmggYsOhbycsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNmQzNjUgMCUsI2ZkYTA4NSAxMDAlKScsIGJ0bjogJ8SQw6MgaGnhu4N1JyB9LAogICAgICAgIGVycm9yOiAgIHsgaWNvbjogJ+KblCcsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvIGjhu4cgdGjhu5FuZycsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNTU3NmMgMCUsI2YwOTNmYiAxMDAlKScsIGJ0bjogJ8SQw6MgaGnhu4N1JyB9LAogICAgICAgIGJsb2NrZWQ6IHsgaWNvbjogJ/CfmqsnLCB0aXRsZTogYW5uLnRpdGxlIHx8ICdUaMO0bmcgYsOhbyBjaOG6t24nLCBncmFkOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMmIyZDQyIDAlLCMxMTEzMWYgMTAwJSknLCBidG46IG51bGwgfQogICAgICB9W2xldmVsXSB8fCB7IGljb246ICfihLnvuI8nLCB0aXRsZTogYW5uLnRpdGxlIHx8ICdUaMO0bmcgYsOhbycsIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0ZmFjZmUsIzAwZjJmZSknLCBidG46ICfEkMOjIGhp4buDdScgfTsKICAgICAgY29uc3Qgb3ZlcmxheSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBvdmVybGF5LmlkID0gJ190bF9hbm5vdW5jZV9vdmVybGF5JzsKICAgICAgY29uc3QgY2FyZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBjYXJkLmNsYXNzTmFtZSA9ICd0bC1hbm4tY2FyZCc7CiAgICAgIGNhcmQuc3R5bGUuYmFja2dyb3VuZCA9IG1ldGEuZ3JhZDsKICAgICAgY29uc3QgdGFnID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIHRhZy5jbGFzc05hbWUgPSAndGwtYW5uLXRhZyc7CiAgICAgIHRhZy50ZXh0Q29udGVudCA9ICdTZXJ2ZXIgdGjDtG5nIGLDoW8nOwogICAgICBjb25zdCBpY29uID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGljb24uY2xhc3NOYW1lID0gJ3RsLWFubi1pY29uJzsKICAgICAgaWNvbi50ZXh0Q29udGVudCA9IG1ldGEuaWNvbjsKICAgICAgY29uc3QgdGl0bGUgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgdGl0bGUuY2xhc3NOYW1lID0gJ3RsLWFubi10aXRsZSc7CiAgICAgIHRpdGxlLnRleHRDb250ZW50ID0gbWV0YS50aXRsZTsKICAgICAgY29uc3QgbXNnID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIG1zZy5jbGFzc05hbWUgPSAndGwtYW5uLW1zZyc7CiAgICAgIG1zZy50ZXh0Q29udGVudCA9IFN0cmluZyhhbm4ubWVzc2FnZSB8fCAnJyk7CiAgICAgIGNhcmQuYXBwZW5kQ2hpbGQodGFnKTsgY2FyZC5hcHBlbmRDaGlsZChpY29uKTsgY2FyZC5hcHBlbmRDaGlsZCh0aXRsZSk7IGNhcmQuYXBwZW5kQ2hpbGQobXNnKTsKICAgICAgaWYgKG1ldGEuYnRuKSB7CiAgICAgICAgY29uc3QgZm9vdCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIGZvb3QuY2xhc3NOYW1lID0gJ3RsLWFubi1mb290JzsKICAgICAgICBjb25zdCBidG4gPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdidXR0b24nKTsKICAgICAgICBidG4uY2xhc3NOYW1lID0gJ3RsLWFubi1idG4nOwogICAgICAgIGJ0bi50ZXh0Q29udGVudCA9IG1ldGEuYnRuOwogICAgICAgIGJ0bi5vbmNsaWNrID0gZnVuY3Rpb24gKCkgeyBfYW5uU2VlblRzID0gX2FublRzIHx8IERhdGUubm93KCk7IG92ZXJsYXkucmVtb3ZlKCk7IH07CiAgICAgICAgZm9vdC5hcHBlbmRDaGlsZChidG4pOwogICAgICAgIGNhcmQuYXBwZW5kQ2hpbGQoZm9vdCk7CiAgICAgICAgb3ZlcmxheS5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsIGZ1bmN0aW9uIChlKSB7IGlmIChlLnRhcmdldCA9PT0gb3ZlcmxheSkgeyBfYW5uU2VlblRzID0gX2FublRzIHx8IERhdGUubm93KCk7IG92ZXJsYXkucmVtb3ZlKCk7IH0gfSk7CiAgICAgIH0KICAgICAgb3ZlcmxheS5hcHBlbmRDaGlsZChjYXJkKTsKICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvdmVybGF5KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF90ZWFyZG93bk1haW5WaXN1YWxGb3JUaGVtZSgpIHsKICAgIHRyeSB7CiAgICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWFucy1ibG9jaycsICd0bC1jb25uLWZ4LWJhcicsICd0bC1jb25uLWZ4LXBldGFscycsICd0bC1jb25uLWZ4LXNoaW5lJyBdLmZvckVhY2goZnVuY3Rpb24gKGlkKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgICAgICAgaWYgKGVsKSBlbC5yZW1vdmUoKTsKICAgICAgfSk7CiAgICAgIGNvbnN0IHVpU3R5bGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtdWktc3R5bGUnKTsKICAgICAgaWYgKHVpU3R5bGUpIHVpU3R5bGUucmVtb3ZlKCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBhcHBseVRoZW1lTGl2ZShuZXdUaGVtZSwgb3B0cykgewogICAgaWYgKFVJX1RIRU1FX0lEUy5pbmRleE9mKG5ld1RoZW1lKSA8IDApIHJldHVybjsKICAgIGlmIChuZXdUaGVtZSA9PT0gQ1VSUkVOVF9USEVNRSAmJiAhKG9wdHMgJiYgb3B0cy5mb3JjZSkpIHsKICAgICAgX3JlZnJlc2hUaGVtZUNhcmRzKG5ld1RoZW1lKTsKICAgICAgcmV0dXJuOwogICAgfQogICAgQ1VSUkVOVF9USEVNRSA9IG5ld1RoZW1lOwogICAgX3RsU2V0VGhlbWUobmV3VGhlbWUpOyAKICAgIGNvbnN0IGxvY2tTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2NrLXN0eWxlJyk7CiAgICBpZiAobG9ja1N0eWxlKSBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJyk7CiAgICBpZiAobXMpIG1zLnJlbW92ZSgpOwogICAgY29uc3QgbG9ja1BhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNvbm4tcGFuZWwnKTsKICAgIGlmIChsb2NrUGFuZWwpIHsKICAgICAgbG9ja1BhbmVsLnF1ZXJ5U2VsZWN0b3JBbGwoJyN0bC1jb25uLWZ4LWJhciwjdGwtY29ubi1meC1wZXRhbHMsI3RsLWNvbm4tZngtc2hpbmUsLnRsLXNwYXJrbGUnKS5mb3JFYWNoKGZ1bmN0aW9uIChuKSB7IG4ucmVtb3ZlKCk7IH0pOwogICAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKTsKICAgICAgaWYgKHRjLnBhbmVsRXh0cmEpIHsKICAgICAgICBjb25zdCB0bXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICB0bXAuaW5uZXJIVE1MID0gdGMucGFuZWxFeHRyYTsKICAgICAgICBpZiAodG1wLmZpcnN0RWxlbWVudENoaWxkKSBsb2NrUGFuZWwuaW5zZXJ0QmVmb3JlKHRtcC5maXJzdEVsZW1lbnRDaGlsZCwgbG9ja1BhbmVsLmZpcnN0Q2hpbGQpOwogICAgICB9CiAgICB9CiAgICBjb25zdCBvbGRQYW5lbEZvclRoZW1lID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICBjb25zdCBoYWRNYWluID0gISEob2xkUGFuZWxGb3JUaGVtZSB8fCBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKSk7CiAgICBjb25zdCB3YXNWaXNpYmxlID0gISFvbGRQYW5lbEZvclRoZW1lICYmICFvbGRQYW5lbEZvclRoZW1lLmNsYXNzTGlzdC5jb250YWlucygnaGlkZGVuJyk7CiAgICBfdGVhcmRvd25NYWluVmlzdWFsRm9yVGhlbWUoKTsKICAgIGlmIChoYWRNYWluKSB7CiAgICAgIGNyZWF0ZVVJKHdhc1Zpc2libGUpOwogICAgICBzaG93Tm90aWZ5Q2FyZCgnTWVudSBOZXcgU3VjY2VzcycsIFsKICAgICAgICAnxJDDoyBjaHV54buDbiBnaWFvIGRp4buHbjogJyArIChnZXRUaGVtZUNvbG9ycyhuZXdUaGVtZSkudGhlbWVMYWJlbCB8fCBuZXdUaGVtZSkKICAgICAgXSk7CiAgICB9CiAgICBfcmVmcmVzaFRoZW1lQ2FyZHMobmV3VGhlbWUpOwogICAgdHJ5IHsgd2luZG93LmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCd0bDp0aGVtZScsIHsgZGV0YWlsOiB7IHRoZW1lOiBuZXdUaGVtZSwgc291cmNlOiAnbWFpbicgfSB9KSk7IH0gY2F0Y2ggKF8pIHt9CiAgfQogIGNvbnN0IFVJX1RIRU1FX0xJU1QgPSBVSV9USEVNRV9JRFM7CiAgZnVuY3Rpb24gX3Bvc3RVaVRoZW1lKHQpIHsKICAgIChhc3luYyBmdW5jdGlvbiAoKSB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgayA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSkgfHwgJyc7CiAgICAgICAgaWYgKCFrIHx8ICF0KSByZXR1cm47CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3VpLXRoZW1lJywgeyBrZXk6IGssIGh3aWQ6IGdldEhXSUQoKSwgdGhlbWU6IHQgfSk7CiAgICAgICAgaWYgKHIgJiYgci5wYXlsb2FkICYmIF9zZWNTZXNzaW9uLnRva2VuKSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBjb25zdCBkZWMgPSBhd2FpdCBfZGVjcnlwdEFuc3dlcnMoci5wYXlsb2FkLCBfc2VjU2Vzc2lvbi50b2tlbik7CiAgICAgICAgICAgIGlmIChkZWMgJiYgZGVjLmNvbG9ycykgeyB3aW5kb3cuX19UTF9USEVNRV9PVkVSUklERSA9IHdpbmRvdy5fX1RMX1RIRU1FX09WRVJSSURFIHx8IHt9OyB3aW5kb3cuX19UTF9USEVNRV9PVkVSUklERVtkZWMudGhlbWVdID0gZGVjLmNvbG9yczsgfQogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9KSgpOwogIH0KICBmdW5jdGlvbiBfcmVmcmVzaFRoZW1lQ2FyZHModCkgewogICAgdHJ5IHsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnRsLXRjJykuZm9yRWFjaChmdW5jdGlvbiAoYykgewogICAgICAgIGMuY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgYy5kYXRhc2V0LnQgPT09IHQpOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9hcHBseVJlbW90ZVRoZW1lKHQpIHsKICAgIGlmICghdCB8fCBVSV9USEVNRV9MSVNULmluZGV4T2YodCkgPCAwKSByZXR1cm47CiAgICBpZiAodCA9PT0gQ1VSUkVOVF9USEVNRSkgeyBfcmVmcmVzaFRoZW1lQ2FyZHModCk7IHJldHVybjsgfQogICAgX3RsU2V0VGhlbWUodCk7CiAgICBhcHBseVRoZW1lTGl2ZSh0KTsKICB9CiAgdHJ5IHsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCd0bDp0aGVtZScsIGZ1bmN0aW9uIChlKSB7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKCFlIHx8ICFlLmRldGFpbCB8fCBlLmRldGFpbC5zb3VyY2UgPT09ICdtYWluJykgcmV0dXJuOwogICAgICAgIGlmIChVSV9USEVNRV9JRFMuaW5kZXhPZihlLmRldGFpbC50aGVtZSkgPj0gMCAmJiBlLmRldGFpbC50aGVtZSAhPT0gQ1VSUkVOVF9USEVNRSkgYXBwbHlUaGVtZUxpdmUoZS5kZXRhaWwudGhlbWUpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSk7CiAgfSBjYXRjaCAoXykge30KICBsZXQgX3NlY1Nlc3Npb24gPSB7CiAgICB0b2tlbjogbnVsbCwKICAgIGV4cDogMCwKICAgIGZwSGFzaDogbnVsbCwKICAgIHNlcTogMQogIH07CiAgbGV0IF9hcGlQcmVmaXhDYWNoZSA9IG51bGw7CiAgbGV0IF9oZWFydGJlYXRUaW1lciA9IG51bGw7CiAgbGV0IF9oZWFydGJlYXRGYWlsID0gMDsKICBsZXQgX2Fuc3dlcnNTaG93biA9IGZhbHNlOwogIGxldCBfcHJvY2Vzc0luZmxpZ2h0ID0gZmFsc2U7CiAgbGV0IF9wcm9jZXNzU3RhcnRlZEF0ID0gMDsKICBjb25zdCBQUk9DRVNTX1dBSVRfQkFOS19NUyA9IDYwMDAwOwogIGNvbnN0IF9FTkNfUEZYID0gJ19FNV8nOwogIGZ1bmN0aW9uIF9sc1hvcih2YWx1ZSkgewogICAgaWYgKCF2YWx1ZSkgcmV0dXJuICcnOwogICAgdHJ5IHsKICAgICAgY29uc3QgayA9IGdldEhXSUQoKSArIEFQSV9TRUNSRVQuc2xpY2UoMCwgMTApOwogICAgICBsZXQgciA9ICcnOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHZhbHVlLmxlbmd0aDsgaSsrKSByICs9IFN0cmluZy5mcm9tQ2hhckNvZGUodmFsdWUuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIF9FTkNfUEZYICsgYnRvYSh1bmVzY2FwZShlbmNvZGVVUklDb21wb25lbnQocikpKTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIHZhbHVlOwogICAgfQogIH0KICBmdW5jdGlvbiBfbHNVbnhvcihlbmNvZGVkKSB7CiAgICBpZiAoIWVuY29kZWQpIHJldHVybiBudWxsOwogICAgaWYgKCFlbmNvZGVkLnN0YXJ0c1dpdGgoX0VOQ19QRlgpKSByZXR1cm4gZW5jb2RlZDsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHYgPSBkZWNvZGVVUklDb21wb25lbnQoZXNjYXBlKGF0b2IoZW5jb2RlZC5zbGljZShfRU5DX1BGWC5sZW5ndGgpKSkpOwogICAgICBjb25zdCBrID0gZ2V0SFdJRCgpICsgQVBJX1NFQ1JFVC5zbGljZSgwLCAxMCk7CiAgICAgIGxldCByID0gJyc7CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgdi5sZW5ndGg7IGkrKykgciArPSBTdHJpbmcuZnJvbUNoYXJDb2RlKHYuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIHI7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiBlbmNvZGVkOwogICAgfQogIH0KICBjb25zdCBfbHNGYWxsYmFja01lbSA9IG5ldyBNYXAoKTsKICBjb25zdCBfc0xTID0gewogICAgZ2V0OiBrZXkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHYgPSBfbHNVbnhvcihsb2NhbFN0b3JhZ2UuZ2V0SXRlbShrZXkpKTsKICAgICAgICBpZiAodiAhPT0gbnVsbCAmJiB2ICE9PSB1bmRlZmluZWQpIHJldHVybiB2OwogICAgICB9IGNhdGNoIChfKSB7fQogICAgICB0cnkgewogICAgICAgIGNvbnN0IHJhdyA9IHNlc3Npb25TdG9yYWdlLmdldEl0ZW0oa2V5KTsKICAgICAgICBpZiAocmF3ICE9PSBudWxsICYmIHJhdyAhPT0gdW5kZWZpbmVkKSByZXR1cm4gX2xzVW54b3IocmF3KTsKICAgICAgfSBjYXRjaCAoXykge30KICAgICAgcmV0dXJuIF9sc0ZhbGxiYWNrTWVtLmhhcyhrZXkpID8gX2xzRmFsbGJhY2tNZW0uZ2V0KGtleSkgOiBudWxsOwogICAgfSwKICAgIHNldDogKGtleSwgdikgPT4gewogICAgICBjb25zdCB2YWwgPSB2ID8gX2xzWG9yKHYpIDogJyc7CiAgICAgIHRyeSB7IGxvY2FsU3RvcmFnZS5zZXRJdGVtKGtleSwgdmFsKTsgX2xzRmFsbGJhY2tNZW0uZGVsZXRlKGtleSk7IHJldHVybjsgfSBjYXRjaCAoXykge30KICAgICAgdHJ5IHsgc2Vzc2lvblN0b3JhZ2Uuc2V0SXRlbShrZXksIHZhbCk7IF9sc0ZhbGxiYWNrTWVtLmRlbGV0ZShrZXkpOyByZXR1cm47IH0gY2F0Y2ggKF8pIHt9CiAgICAgIF9sc0ZhbGxiYWNrTWVtLnNldChrZXksIHYpOwogICAgfSwKICAgIGRlbDoga2V5ID0+IHsKICAgICAgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oa2V5KTsgfSBjYXRjaCAoXykge30KICAgICAgdHJ5IHsgc2Vzc2lvblN0b3JhZ2UucmVtb3ZlSXRlbShrZXkpOyB9IGNhdGNoIChfKSB7fQogICAgICBfbHNGYWxsYmFja01lbS5kZWxldGUoa2V5KTsKICAgIH0KICB9OwogIGFzeW5jIGZ1bmN0aW9uIF9lbmNyeXB0UGF5bG9hZChkYXRhLCBoaW50KSB7CiAgICBjb25zdCBlbmMgPSBfX3RsRW5jLCBjID0gX2NyeXB0b09iaigpOwogICAgY29uc3QgaXYgPSBjLmdldFJhbmRvbVZhbHVlcyhuZXcgVWludDhBcnJheSgxMikpOwogICAgY29uc3QgdHMgPSBNYXRoLmZsb29yKERhdGUubm93KCkgLyAxZTMpOwogICAgY29uc3Qgbm9uY2UgPSBBcnJheS5mcm9tKGMuZ2V0UmFuZG9tVmFsdWVzKG5ldyBVaW50OEFycmF5KDgpKSwgYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgIGNvbnN0IHJhd0tleSA9IGVuYy5lbmNvZGUoQVBJX1NFQ1JFVCArIChoaW50IHx8ICcnKSArICh0cyA+Pj4gNykudG9TdHJpbmcoMTYpKTsKICAgIGNvbnN0IGJhc2VLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIHJhd0tleSwgJ1BCS0RGMicsIGZhbHNlLCBbICdkZXJpdmVCaXRzJyBdKTsKICAgIGNvbnN0IGJpdHMgPSBhd2FpdCBjLnN1YnRsZS5kZXJpdmVCaXRzKHsKICAgICAgbmFtZTogJ1BCS0RGMicsCiAgICAgIHNhbHQ6IGVuYy5lbmNvZGUoJ3RsNXJlcScgKyBub25jZSksCiAgICAgIGl0ZXJhdGlvbnM6IDEyMDAsCiAgICAgIGhhc2g6ICdTSEEtMjU2JwogICAgfSwgYmFzZUtleSwgMjU2KTsKICAgIGNvbnN0IGFlc0tleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgYml0cywgewogICAgICBuYW1lOiAnQUVTLUdDTScKICAgIH0sIGZhbHNlLCBbICdlbmNyeXB0JyBdKTsKICAgIGNvbnN0IGN0ID0gbmV3IFVpbnQ4QXJyYXkoYXdhaXQgYy5zdWJ0bGUuZW5jcnlwdCh7CiAgICAgIG5hbWU6ICdBRVMtR0NNJywKICAgICAgaXY6IGl2CiAgICB9LCBhZXNLZXksIGVuYy5lbmNvZGUoSlNPTi5zdHJpbmdpZnkoZGF0YSkpKSk7CiAgICBjb25zdCBiNjQgPSBhID0+IGJ0b2EoU3RyaW5nLmZyb21DaGFyQ29kZSguLi5hKSk7CiAgICByZXR1cm4gewogICAgICBfZTogNSwKICAgICAgaXY6IGI2NChpdiksCiAgICAgIGQ6IGI2NChjdC5zbGljZSgwLCAtMTYpKSwKICAgICAgdDogYjY0KGN0LnNsaWNlKC0xNikpLAogICAgICB0czogdHMsCiAgICAgIG46IG5vbmNlCiAgICB9OwogIH0KICBsZXQgX2d1YXJkQWN0aXZlID0gZmFsc2U7CiAgbGV0IF9ndWFyZFRpbWVyID0gbnVsbDsKICBsZXQgX2d1YXJkQkMgPSBudWxsOwogIGxldCBfcHJlU2Nhbkhvb2sgPSBudWxsOwogIGxldCBfaG9va1N0cmlrZSA9IDA7CiAgY29uc3QgX0dVQVJEX1NUQVJUX1RTID0gRGF0ZS5ub3coKTsKICBjb25zdCBfR1VBUkRfTFMgPSBbICdfdGxfY29ubl9rZXknLCAnX3RsX2Nvbm5fdHlwZScsICdfdGxfY29ubl9leHAnIF07IAogIGNvbnN0IF9HVUFSRF9VSSA9IFsgJ3RsLWNvbm4tb3ZlcmxheScsICd0bC1wYW5lbCcsICd0bC1mbG9hdEJ0bicsICd0bC11aS1zdHlsZScsICd0bC1sb2NrLXN0eWxlJywgJ3RpZXAtbW9kYWwtc3R5bGUnLCAndGllcC1tb2RhbC1vdmVybGF5JyBdOwogIGxldCBfZHRTdHJpa2VzID0gMDsKICBmdW5jdGlvbiBfd2lwZUNvZGVDYWNoZXMoKSB7CiAgICBbJ190bF9tZW51X2VuY192MScsICdfdGxfbWVudV9lbmNfdjInLCAnX3RsX21lbnVfZW5jX3YzJywgJ190bF9ob29rX3NyY192MScsICdfdGxfaG9va19zcmNfdjInXS5mb3JFYWNoKGZ1bmN0aW9uIChrKSB7IHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKGspOyB9IGNhdGNoIChfKSB7fSB9KTsKICAgIHRyeSB7IGlmICh0eXBlb2YgR01fZGVsZXRlVmFsdWUgPT09ICdmdW5jdGlvbicpIHsgR01fZGVsZXRlVmFsdWUoJ190bF9tZW51X2VuY192MicpOyBHTV9kZWxldGVWYWx1ZSgnX3RsX2hvb2tfc3JjX3YxJyk7IH0gfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3Nob3dHdWFyZFdhcm5pbmcocmVhc29uKSB7CiAgICB0cnkgewogICAgICBfcHVyZ2VNYWluVUkoKTsKICAgICAgbGV0IHcgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2d1YXJkX3dhcm4nKTsKICAgICAgaWYgKCF3KSB7CiAgICAgICAgdyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIHcuaWQgPSAnX3RsX2d1YXJkX3dhcm4nOwogICAgICAgIHcuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDt0b3A6OHB4O2xlZnQ6OHB4O3JpZ2h0OjhweDt6LWluZGV4OjIxNDc0ODM2NDY7YmFja2dyb3VuZDpyZ2JhKDYwLDEwLDIwLC45NCk7Y29sb3I6I2ZlY2RkMztib3JkZXI6MXB4IHNvbGlkICNmNDcyYjY7Ym9yZGVyLXJhZGl1czoxMnB4O3BhZGRpbmc6MTBweCAxNHB4O2ZvbnQ6MTJweC8xLjUgc3lzdGVtLXVpLHNhbnMtc2VyaWY7Ym94LXNoYWRvdzowIDAgMzBweCByZ2JhKDI0NCwxMTQsMTgyLC4zNSknOwogICAgICAgIChkb2N1bWVudC5ib2R5IHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQodyk7CiAgICAgIH0KICAgICAgdy50ZXh0Q29udGVudCA9ICfwn5ugICcgKyAocmVhc29uIHx8ICdQaMOhdCBoaeG7h24gY8O0bmcgY+G7pSBraeG7g20gdHJhIOKAlCDEkcOjIHThuqFtIHhvw6EgY29kZSBjYWNoZSB2w6Ag4bqpbiBnaWFvIGRp4buHbi4nKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9zZWxmRGVzdHJ1Y3QocmVhc29uKSB7CiAgICB0cnkgewogICAgICBfZHRTdHJpa2VzID0gOTk7CiAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgIF9wdXJnZU1haW5VSSgpOwogICAgICBfd2lwZUNvZGVDYWNoZXMoKTsKICAgICAgX3Nob3dHdWFyZFdhcm5pbmcocmVhc29uKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGxldCBfYmFuU3RhdGUgPSB7CiAgICBhY3RpdmU6IGZhbHNlLAogICAgdGltZXI6IG51bGwsCiAgICByZWFzb246ICcnCiAgfTsKICBmdW5jdGlvbiBfc2hvd0JhblNjcmVlbihyZWFzb24pIHsKICAgIGNvbnN0IHJlbmRlciA9ICgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBleCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYmFuX292ZXJsYXknKTsKICAgICAgICBpZiAoZXgpIGV4LnJlbW92ZSgpOwogICAgICAgIGNvbnN0IG8gPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICBvLmlkID0gJ190bF9iYW5fb3ZlcmxheSc7CiAgICAgICAgby5zdHlsZS5jc3NUZXh0ID0gJ3Bvc2l0aW9uOmZpeGVkIWltcG9ydGFudDt0b3A6MCFpbXBvcnRhbnQ7bGVmdDowIWltcG9ydGFudDt3aWR0aDoxMDB2dyFpbXBvcnRhbnQ7aGVpZ2h0OjEwMHZoIWltcG9ydGFudDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC45NikhaW1wb3J0YW50O3otaW5kZXg6MjE0NzQ4MzY0NyFpbXBvcnRhbnQ7ZGlzcGxheTpmbGV4IWltcG9ydGFudDthbGlnbi1pdGVtczpjZW50ZXIhaW1wb3J0YW50O2p1c3RpZnktY29udGVudDpjZW50ZXIhaW1wb3J0YW50O2ZvbnQtZmFtaWx5Om1vbm9zcGFjZSFpbXBvcnRhbnQ7JzsKICAgICAgICBvLmlubmVySFRNTCA9ICc8ZGl2IHN0eWxlPSJiYWNrZ3JvdW5kOiMwZDBkMGQ7Ym9yZGVyOjJweCBzb2xpZCAjZWYyMzNjO2JvcmRlci1yYWRpdXM6MTZweDtwYWRkaW5nOjM2cHggMzJweDttYXgtd2lkdGg6NDMwcHg7dGV4dC1hbGlnbjpjZW50ZXI7Ym94LXNoYWRvdzowIDAgODBweCByZ2JhKDIzOSwzNSw2MCwwLjYpLDAgMCAxNjBweCByZ2JhKDIzOSwzNSw2MCwwLjE1KTsiPicgKyAnPGRpdiBzdHlsZT0iZm9udC1zaXplOjUycHg7bWFyZ2luLWJvdHRvbToxNHB4OyI+8J+aqDwvZGl2PicgKyAnPHN0eWxlPkBrZXlmcmFtZXMgX3RsQmxpbmt7NTAle29wYWNpdHk6MH19I190bF9iYW5fb3ZlcmxheSAuZ2xpdGNoe2FuaW1hdGlvbjpfdGxCbGluayAwLjc1cyBzdGVwLWVuZCBpbmZpbml0ZTt9PC9zdHlsZT4nICsgJzxkaXYgY2xhc3M9ImdsaXRjaCIgc3R5bGU9ImZvbnQtZmFtaWx5OlwnQ291cmllciBOZXdcJyxtb25vc3BhY2U7Zm9udC1zaXplOjE2cHg7Zm9udC13ZWlnaHQ6OTAwO2NvbG9yOiNlZjIzM2M7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2xldHRlci1zcGFjaW5nOjNweDttYXJnaW4tYm90dG9tOjE0cHg7Ij7imqAgVGhp4bq/dCBi4buLIC8gSVAgxJHDoyBi4buLIGtob8OhPC9kaXY+JyArICc8ZGl2IHN0eWxlPSJjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNzgpO2ZvbnQtc2l6ZToxMi41cHg7bGluZS1oZWlnaHQ6MS45O21hcmdpbi1ib3R0b206MTRweDsiPicgKyAocmVhc29uIHx8ICdQaMOhdCBoaeG7h24gbcO0aSB0csaw4budbmcga2jDtG5nIGjhu6NwIGzhu4cuJykgKyAnPGJyPkxpw6puIGjhu4cgYWRtaW4gxJHhu4MgxJHGsOG7o2MgbeG7nyBraG/DoS48L2Rpdj4nICsgJzxkaXYgaWQ9Il90bF9iYW5fc3RhdHVzIiBzdHlsZT0iY29sb3I6I2ZmYzEwNztmb250LXNpemU6MTEuNXB4O2xpbmUtaGVpZ2h0OjEuODsiPvCflIQgxJBhbmcga2nhu4NtIHRyYSBt4buXaSAxNSBnacOieS4uLjxicj5DaOG7iSBraGkgPGIgc3R5bGU9ImNvbG9yOiMwMGU2NzY7Ij5hZG1pbiBt4bufIGtob8OhIHRyb25nIHBhbmVsIHNlcnZlcjwvYj4gcuG7k2kgRjUgdHJhbmcgbeG7m2kgZMO5bmcgbOG6oWkgxJHGsOG7o2MuPC9kaXY+JyArICc8ZGl2IHN0eWxlPSJjb2xvcjpyZ2JhKDIzOSwzNSw2MCwwLjQ1KTtmb250LXNpemU6OXB4O2xldHRlci1zcGFjaW5nOjJweDtmb250LWZhbWlseTpcJ0NvdXJpZXIgTmV3XCcsbW9ub3NwYWNlO21hcmdpbi10b3A6MTZweDsiPlRIScOKTiBUQUkgVMOZIFThu5hJIC8vIEJBTiBMT0NLIHY3LjAgKENI4buIIEFETUlOIE3hu54pPC9kaXY+JyArICc8L2Rpdj4nOwogICAgICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQobyk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9OwogICAgaWYgKGRvY3VtZW50LmJvZHkpIHJlbmRlcigpOyBlbHNlIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ0RPTUNvbnRlbnRMb2FkZWQnLCByZW5kZXIpOwogIH0KICBmdW5jdGlvbiBfcHVyZ2VDbGllbnRTdGF0ZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGtpbGwgPSBbXTsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCBsb2NhbFN0b3JhZ2UubGVuZ3RoOyBpKyspIHsKICAgICAgICBjb25zdCBrID0gbG9jYWxTdG9yYWdlLmtleShpKTsKICAgICAgICBpZiAoayAmJiAoay5pbmRleE9mKCdfdGxfJykgPT09IDAgfHwgay5pbmRleE9mKCdfdGllcF8nKSA9PT0gMCkpIGtpbGwucHVzaChrKTsKICAgICAgfQogICAgICBraWxsLmZvckVhY2goayA9PiB7IHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKGspOyB9IGNhdGNoIChfKSB7fSB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBbICd0bC1wYW5lbCcsICd0bC1mbG9hdEJ0bicsICd0bC1jb25uLW92ZXJsYXknLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICdfdGxfYmFuX292ZXJsYXknLCAndGllcC1tb2RhbC1vdmVybGF5JywgJ3RpZXAtbW9kYWwtc3R5bGUnLCAndGwtYW5zLWJsb2NrJywgJ3RsLWNvbm4tZngtYmFyJywgJ3RsLWNvbm4tZngtcGV0YWxzJywgJ190bF9hbm5vdW5jZV9vdmVybGF5JywgJ190bC1hbm5vdW5jZS1zdHlsZScgXS5mb3JFYWNoKGlkID0+IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgIEtFWV9TVEFUVVMgPSB7IHZhbGlkOiBmYWxzZSwgdHlwZTogbnVsbCwgZXhwaXJlc19hdDogbnVsbCB9OwogICAgICBfc2VjU2Vzc2lvbiA9IHsgdG9rZW46IG51bGwsIGV4cDogMCwgZnBIYXNoOiBudWxsLCBzZXE6IDEgfTsKICAgICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9wdXJnZU1haW5VSSgpIHsKICAgIHRyeSB7CiAgICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWFucy1ibG9jaycsICd0bC1jb25uLWZ4LWJhcicsICd0bC1jb25uLWZ4LXBldGFscycsICd0bC11aS1zdHlsZScsICd0aWVwLW1vZGFsLW92ZXJsYXknLCAndGllcC1tb2RhbC1zdHlsZScgXS5mb3JFYWNoKGZ1bmN0aW9uIChpZCkgewogICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogICAgICAgIGlmIChlbCkgZWwucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0gfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmICh0eXBlb2YgU0VTU0lPTiAhPT0gJ3VuZGVmaW5lZCcpIHsKICAgICAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBbXTsKICAgICAgICBTRVNTSU9OLmJhbmtBbnN3ZXJzID0gW107CiAgICAgICAgU0VTU0lPTi5hbnNGaWxlQW5zd2VycyA9IFtdOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICB0cnkgewogICAgd2luZG93Ll9fdGxUZWFyZG93bk1haW4gPSBmdW5jdGlvbiAoKSB7CiAgICAgIHRyeSB7IF9wdXJnZU1haW5VSSgpOyB9IGNhdGNoIChfKSB7fQogICAgfTsKICB9IGNhdGNoIChfKSB7fQogIHRyeSB7CiAgICB2YXIgX19ibG9ja0NvcHkgPSBmdW5jdGlvbiAoZSkgeyB0cnkgeyBlLnByZXZlbnREZWZhdWx0KCk7IGUuc3RvcFByb3BhZ2F0aW9uKCk7IH0gY2F0Y2ggKF8pIHt9IH07CiAgICBbJ2NvbnRleHRtZW51JywgJ2NvcHknLCAnY3V0JywgJ2RyYWdzdGFydCddLmZvckVhY2goZnVuY3Rpb24gKGV2KSB7CiAgICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoZXYsIGZ1bmN0aW9uIChlKSB7CiAgICAgICAgdmFyIHQgPSBlICYmIGUudGFyZ2V0OwogICAgICAgIGlmICh0ICYmIHQuY2xvc2VzdCAmJiB0LmNsb3Nlc3QoJyN0bC1wYW5lbCwjdGwtZmxvYXRCdG4sI3RpZXAtbW9kYWwtb3ZlcmxheSwjX3RsX2Jhbl9vdmVybGF5JykpIF9fYmxvY2tDb3B5KGUpOwogICAgICB9LCB0cnVlKTsKICAgIH0pOwogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcigna2V5ZG93bicsIGZ1bmN0aW9uIChlKSB7CiAgICAgIGlmICghZSkgcmV0dXJuOwogICAgICB2YXIgayA9IChlLmtleSB8fCAnJykudG9Mb3dlckNhc2UoKTsKICAgICAgaWYgKChlLmN0cmxLZXkgfHwgZS5tZXRhS2V5KSAmJiBbJ2MnLCAndScsICdzJywgJ3AnLCAnaScsICdmJ10uaW5kZXhPZihrKSA+PSAwKSB7CiAgICAgICAgdmFyIHQgPSBlLnRhcmdldDsKICAgICAgICBpZiAodCAmJiB0LmNsb3Nlc3QgJiYgdC5jbG9zZXN0KCcjdGwtcGFuZWwsI3RsLWZsb2F0QnRuJykpIF9fYmxvY2tDb3B5KGUpOwogICAgICB9CiAgICB9LCB0cnVlKTsKICB9IGNhdGNoIChfKSB7fQogIGZ1bmN0aW9uIF9zZWxmVW5pbnN0YWxsU2NyaXB0KCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qga2lsbCA9IFtdOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IGxvY2FsU3RvcmFnZS5sZW5ndGg7IGkrKykgewogICAgICAgIGNvbnN0IGsgPSBsb2NhbFN0b3JhZ2Uua2V5KGkpOwogICAgICAgIGlmIChrICYmIChrLmluZGV4T2YoJ190bF8nKSA9PT0gMCB8fCBrLmluZGV4T2YoJ190aWVwXycpID09PSAwIHx8IGsuaW5kZXhPZignX190bF8nKSA9PT0gMCkpIGtpbGwucHVzaChrKTsKICAgICAgfQogICAgICBraWxsLmZvckVhY2goayA9PiB7CiAgICAgICAgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oayk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgdHJ5IHsgaWYgKHR5cGVvZiBHTV9kZWxldGVWYWx1ZSA9PT0gJ2Z1bmN0aW9uJykgR01fZGVsZXRlVmFsdWUoayk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWNvbm4tb3ZlcmxheScsICd0bC1jb25uLXBhbmVsJywgJ3RsLXVpLXN0eWxlJywgJ3RsLWxvY2stc3R5bGUnLCAnX3RsX2Jhbl9vdmVybGF5JywgJ3RpZXAtbW9kYWwtb3ZlcmxheScsICd0aWVwLW1vZGFsLXN0eWxlJywgJ3RsLWFucy1ibG9jaycsICd0bC1jb25uLWZ4LWJhcicsICd0bC1jb25uLWZ4LXBldGFscycsICdfdGxfYW5ub3VuY2Vfb3ZlcmxheScsICdfdGwtYW5ub3VuY2Utc3R5bGUnLCAnX190bF9xYnJpZGdlJywgJ190bF9kdF9zb2Z0X2xvY2snLCAndGwtbWFpbi1zdWNjZXNzLWNoaXAnIF0uZm9yRWFjaChpZCA9PiB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgICAgICAgaWYgKGVsICYmIGVsLnJlbW92ZSkgZWwucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfaGVhcnRiZWF0VGltZXIpOyBfaGVhcnRiZWF0VGltZXIgPSBudWxsOyB9CiAgICAgIGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0KICAgICAgaWYgKF9iYW5rTmF2VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfYmFua05hdlRpbWVyKTsgX2JhbmtOYXZUaW1lciA9IG51bGw7IH0KICAgICAgaWYgKF9ndWFyZFRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2d1YXJkVGltZXIpOyBfZ3VhcmRUaW1lciA9IG51bGw7IH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgIEtFWV9TVEFUVVMgPSB7IHZhbGlkOiBmYWxzZSwgdHlwZTogbnVsbCwgZXhwaXJlc19hdDogbnVsbCB9OwogICAgICBfYmFuU3RhdGUuYWN0aXZlID0gZmFsc2U7CiAgICAgIF9zZWNTZXNzaW9uID0geyB0b2tlbjogbnVsbCwgZXhwOiAwLCBmcEhhc2g6IG51bGwsIHNlcTogMSB9OwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IHV3ID0gKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnKSA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgICAgaWYgKHV3KSB7IGRlbGV0ZSB1dy5fX2t2X3FfYnVmOyBkZWxldGUgdXcuX190bF9ob29rZWQ7IH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbSgnX3RsX21lbnVfZW5jX3YxJyk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyB3aW5kb3cuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ3RsOmtleS1jbGVhcmVkJykpOyB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfYmFuUG9sbE9uY2UoKSB7CiAgICAoYXN5bmMgKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9sb2NrLXN0YXR1cycsIHsgaHdpZDogZ2V0SFdJRCgpIH0pOwogICAgICAgIF9zaG93QW5ub3VuY2UociAmJiByLmFubm91bmNlKTsKICAgICAgICBpZiAociAmJiAoci5yZXZva2VkIHx8IHIuYmFubmVkKSkgewogICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fc3RhdHVzJyk7CiAgICAgICAgICBpZiAoZWwpIGVsLmlubmVySFRNTCA9ICfwn5SEIFRoaeG6v3QgYuG7iy9JUCDEkWFuZyBi4buLIGtob8OhIOKAlCA8Yj5jaOG7iSBhZG1pbiBt4bufIGtob8OhIHRyb25nIHBhbmVsIHNlcnZlcjwvYj4gbeG7m2kgZMO5bmcgbOG6oWkgxJHGsOG7o2MuJzsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKHIgJiYgci5sb2NrZWQgPT09IGZhbHNlICYmICFyLmJhbm5lZCAmJiAhci5yZXZva2VkKSB7CiAgICAgICAgICBfZXhpdEJhbk1vZGUoKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgY29uc3QgZWwyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fc3RhdHVzJyk7CiAgICAgICAgaWYgKGVsMikgZWwyLmlubmVySFRNTCA9ICfwn5SEIFbhuqtuIMSRYW5nIGNo4budIGFkbWluIG3hu58ga2hvw6EuLi4gKHThu7Ega2nhu4NtIHRyYSBs4bqhaSBzYXUgMTUgZ2nDonkpJzsKICAgICAgfSBjYXRjaCAoXykgewogICAgICB9CiAgICB9KSgpOwogIH0KICBmdW5jdGlvbiBfZW50ZXJCYW5Nb2RlKHJlYXNvbikgewogICAgaWYgKF9iYW5TdGF0ZS5hY3RpdmUpIHJldHVybjsKICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSB0cnVlOwogICAgX2JhblN0YXRlLnJlYXNvbiA9IHJlYXNvbiB8fCAnJzsKICAgIHRyeSB7IF9wdXJnZUNsaWVudFN0YXRlKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2hlYXJ0YmVhdFRpbWVyKSB7CiAgICAgICAgY2xlYXJJbnRlcnZhbChfaGVhcnRiZWF0VGltZXIpOwogICAgICAgIF9oZWFydGJlYXRUaW1lciA9IG51bGw7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2d1YXJkVGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9ndWFyZFRpbWVyKTsKICAgICAgICBfZ3VhcmRUaW1lciA9IG51bGw7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAoX2d1YXJkQkMpIHsKICAgICAgICBfZ3VhcmRCQy5jbG9zZSgpOwogICAgICAgIF9ndWFyZEJDID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWNvbm4tb3ZlcmxheScsICd0aWVwLW1vZGFsLW92ZXJsYXknIF0uZm9yRWFjaChpZCA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZChpZCk7CiAgICAgICAgaWYgKGVsKSBlbC5yZW1vdmUoKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0pOwogICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgS0VZX1NUQVRVUyA9IHsKICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICB0eXBlOiBudWxsLAogICAgICBleHBpcmVzX2F0OiBudWxsCiAgICB9OwogICAgdHJ5IHsKICAgICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgICAgdG9rZW46IG51bGwsCiAgICAgICAgZXhwOiAwLAogICAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgICBzZXE6IDEKICAgICAgfTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBfc2hvd0JhblNjcmVlbihyZWFzb24pOwogICAgX2JhblN0YXRlLnRpbWVyID0gc2V0SW50ZXJ2YWwoX2JhblBvbGxPbmNlLCAxNWUzKTsKICAgIHNldFRpbWVvdXQoX2JhblBvbGxPbmNlLCA1ZTMpOwogIH0KICBmdW5jdGlvbiBfZXhpdEJhbk1vZGUoKSB7CiAgICBpZiAoIV9iYW5TdGF0ZS5hY3RpdmUpIHJldHVybjsKICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSBmYWxzZTsKICAgIHRyeSB7CiAgICAgIGlmIChfYmFuU3RhdGUudGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9iYW5TdGF0ZS50aW1lcik7CiAgICAgICAgX2JhblN0YXRlLnRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fb3ZlcmxheScpOwogICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgfSBjYXRjaCAoXykge30KICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICB0cnkgewogICAgICAgIHdpbmRvdy5sb2NhdGlvbi5yZWxvYWQoKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0sIDgwMCk7CiAgfQogIGxldCBfcmVtb3RlTG9ja1N0YXRlID0gewogICAgYWN0aXZlOiBmYWxzZSwKICAgIHRpbWVyOiBudWxsLAogICAgcmVhc29uOiAnJywKICAgIHJlcG9ydGVkOiBmYWxzZQogIH07CiAgZnVuY3Rpb24gX3JsU2VuZFJlcG9ydChyZWFzb24pIHsgICB9CiAgZnVuY3Rpb24gX3Nob3dSZW1vdGVMb2NrU2NyZWVuKHJlYXNvbikgeyAgIH0KICBmdW5jdGlvbiBfcmVtb3RlTG9ja1BvbGxPbmNlKCkgeyAgIH0KICBmdW5jdGlvbiBfZW50ZXJSZW1vdGVMb2NrKHJlYXNvbikgeyAgIH0KICBmdW5jdGlvbiBfZXhpdFJlbW90ZUxvY2soKSB7ICAgfQogIGZ1bmN0aW9uIF9pc093bkhvb2soZm4pIHsKICAgIHRyeSB7IHJldHVybiAhIShmbiAmJiAoZm4uX19rdk93biB8fCBmbi5fX3RsT3duSG9vaykpOyB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBmdW5jdGlvbiBfZGV0ZWN0SG9va05vdygpIHsKICAgIHRyeSB7CiAgICAgIGlmIChfaXNNb2JpbGVVQSgpKSByZXR1cm4gbnVsbDsKICAgICAgdmFyIHV3ID0gKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnKSA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgICAgZnVuY3Rpb24gbmF0T2YoZm4pIHsgdHJ5IHsgcmV0dXJuIEZ1bmN0aW9uLnByb3RvdHlwZS50b1N0cmluZy5jYWxsKGZuKSB8fCAnJzsgfSBjYXRjaCAoXykgeyByZXR1cm4gJyc7IH0gfQogICAgICBpZiAobmF2aWdhdG9yLndlYmRyaXZlcikgcmV0dXJuICd3ZWJkcml2ZXInOwogICAgICB0cnkgewogICAgICAgIGlmICh1dy5mZXRjaCAmJiAhX2lzT3duSG9vayh1dy5mZXRjaCkgJiYgbmF0T2YodXcuZmV0Y2gpLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA8IDApIHJldHVybiAnZmV0Y2hfaG9va2VkJzsKICAgICAgfSBjYXRjaCAoXykge30KICAgICAgdHJ5IHsKICAgICAgICB2YXIgb3BlbkZuID0gWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgICAgaWYgKG9wZW5GbiAmJiAhX2lzT3duSG9vayhvcGVuRm4pICYmIG5hdE9mKG9wZW5GbikuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpIDwgMCkgcmV0dXJuICd4aHJfb3Blbl9ob29rZWQnOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBudWxsOwogIH0KICBmdW5jdGlvbiBfZGV2dG9vbHNPcGVuKCkgewogICAgdHJ5IHsKICAgICAgaWYgKG5hdmlnYXRvci53ZWJkcml2ZXIpIHJldHVybiB0cnVlOwogICAgICBpZiAod2luZG93Ll9fVlVFX0RFVlRPT0xTX0dMT0JBTF9IT09LX18gfHwgd2luZG93Ll9fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXyB8fCB3aW5kb3cuX19pbnNwZWN0b3IpIHJldHVybiB0cnVlOwogICAgICBpZiAoKHdpbmRvdy5vdXRlcldpZHRoIC0gd2luZG93LmlubmVyV2lkdGgpID4gMTYwIHx8ICh3aW5kb3cub3V0ZXJIZWlnaHQgLSB3aW5kb3cuaW5uZXJIZWlnaHQpID4gMjAwKSByZXR1cm4gdHJ1ZTsKICAgICAgdmFyIHQwID0gcGVyZm9ybWFuY2Uubm93KCk7CiAgICAgIGRlYnVnZ2VyOwogICAgICBpZiAoKHBlcmZvcm1hbmNlLm5vdygpIC0gdDApID4gNjApIHJldHVybiB0cnVlOwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBmYWxzZTsKICB9CiAgX3ByZVNjYW5Ib29rID0gbnVsbDsKICBmdW5jdGlvbiBfaW5pdEd1YXJkQkMoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBjaE5hbWUgPSAnX3RsdGdfJyArIEFQSV9TRUNSRVQuc2xpY2UoMCwgOCk7CiAgICAgIF9ndWFyZEJDID0gbmV3IEJyb2FkY2FzdENoYW5uZWwoY2hOYW1lKTsKICAgICAgX2d1YXJkQkMub25tZXNzYWdlID0gZXZ0ID0+IHsKICAgICAgICB0cnkgewogICAgICAgICAgaWYgKGV2dCAmJiBldnQuZGF0YSAmJiBldnQuZGF0YS50ID09PSAnVExfSEInKSB7fQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH07CiAgICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoX2d1YXJkQkMpIF9ndWFyZEJDLnBvc3RNZXNzYWdlKHsKICAgICAgICAgICAgdDogJ1RMX0hCJywKICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgIH0pOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0sIDcwMCk7CiAgICAgIHNldEludGVydmFsKCgpID0+IHsKICAgICAgICB0cnkgewogICAgICAgICAgaWYgKF9ndWFyZEJDKSBfZ3VhcmRCQy5wb3N0TWVzc2FnZSh7CiAgICAgICAgICAgIHQ6ICdUTF9IQicsCiAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICB9KTsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9LCAxNWUzKTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgX2luaXRHdWFyZExTKCk7CiAgICB9CiAgfQogIGxldCBfZ3VhcmRUc01lbW8gPSAwOyAKICBmdW5jdGlvbiBfaW5pdEd1YXJkTFMoKSB7CiAgICBfZ3VhcmRUc01lbW8gPSBEYXRlLm5vdygpOwogICAgc2V0SW50ZXJ2YWwoKCkgPT4geyB0cnkgeyBfZ3VhcmRUc01lbW8gPSBEYXRlLm5vdygpOyB9IGNhdGNoIChfKSB7fSB9LCAyNTAwKTsKICB9CiAgbGV0IF9zY2FuU3RyaWtlcyA9IDA7CiAgbGV0IF9kdExvY2tlZCA9IGZhbHNlOwogIGxldCBfZHRTb2Z0RWwgPSBudWxsOwogIGZ1bmN0aW9uIF9zb2Z0RGV2TG9jayhvbikgewogICAgdHJ5IHsKICAgICAgaWYgKG9uICYmICFfZHRTb2Z0RWwpIHsKICAgICAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgZC5pZCA9ICdfdGxfZHRfc29mdF9sb2NrJzsKICAgICAgICBkLnN0eWxlLmNzc1RleHQgPSAncG9zaXRpb246Zml4ZWQ7aW5zZXQ6MDt6LWluZGV4OjIxNDc0ODM2NDY7YmFja2dyb3VuZDpyZ2JhKDIwLDYsMTIsLjkyKTtjb2xvcjojZmJjZmU4O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtwYWRkaW5nOjI0cHg7Zm9udDoxNHB4LzEuNiBzeXN0ZW0tdWksc2Fucy1zZXJpZjsnOwogICAgICAgIGQuaW5uZXJIVE1MID0gJzxkaXYgc3R5bGU9Im1heC13aWR0aDo0MDBweDt0ZXh0LWFsaWduOmNlbnRlcjtiYWNrZ3JvdW5kOiMzYjBhMjQ7Ym9yZGVyOjFweCBzb2xpZCAjZjQ3MmI2O2JvcmRlci1yYWRpdXM6MTRweDtwYWRkaW5nOjI2cHgiPjxkaXYgc3R5bGU9ImZvbnQtc2l6ZTozNHB4O21hcmdpbi1ib3R0b206OHB4Ij7wn5ug77iPPC9kaXY+PGRpdiBzdHlsZT0iZm9udC13ZWlnaHQ6ODAwO21hcmdpbi1ib3R0b206OHB4Ij7EkGFuZyBwaMOhdCBoaeG7h24gY8O0bmcgY+G7pSBuaMOgIHBow6F0IHRyaeG7g248L2Rpdj48ZGl2IHN0eWxlPSJmb250LXNpemU6MTNweDtvcGFjaXR5Oi44NSI+VnVpIGzDsm5nIMSRw7NuZyBEZXZUb29scy9j4butYSBz4buVIGtp4buDbSB0cmEg4oCUIHNjcmlwdCBz4bq9IHThu7EgaG/huqF0IMSR4buZbmcgbOG6oWkgbmdheS48L2Rpdj48L2Rpdj4nOwogICAgICAgIChkb2N1bWVudC5ib2R5IHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQoZCk7CiAgICAgICAgX2R0U29mdEVsID0gZDsKICAgICAgfSBlbHNlIGlmICghb24gJiYgX2R0U29mdEVsKSB7IHRyeSB7IF9kdFNvZnRFbC5yZW1vdmUoKTsgfSBjYXRjaCAoXykge30gX2R0U29mdEVsID0gbnVsbDsgfQogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3N0YXJ0UGVyaW9kaWNTY2FuKCkgewogICAgc2V0SW50ZXJ2YWwoZnVuY3Rpb24gKCkgewogICAgICB0cnkgewogICAgICAgIGlmIChDVVJSRU5UX0tFWSAmJiAhX2lzTW9iaWxlVUEoKSkgewogICAgICAgICAgY29uc3QgaG9va1JlYXNvbiA9IF9kZXRlY3RIb29rTm93KCk7CiAgICAgICAgICBpZiAoaG9va1JlYXNvbikgewogICAgICAgICAgICBfc2NhblN0cmlrZXMrKzsKICAgICAgICAgICAgZ21Qb3N0KCcvbG9jay1yZXBvcnQnLCB7IGh3aWQ6IGdldEhXSUQoKSwgcmVhc29uOiAnaG9vazonICsgaG9va1JlYXNvbiB9KS5jYXRjaChmdW5jdGlvbiAoKSB7fSk7CiAgICAgICAgICAgIGlmIChfc2NhblN0cmlrZXMgPj0gMiAmJiAhX2JhblN0YXRlLmFjdGl2ZSkgewogICAgICAgICAgICAgIHRyeSB7IF9wdXJnZUNsaWVudFN0YXRlKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnUGjDoXQgaGnhu4duIGhvb2svZHVtcCBtw7RpIHRyxrDhu51uZyAoJyArIGhvb2tSZWFzb24gKyAnKSDigJQgdOG6oW0ga2hvw6EgxJHhur9uIGtoaSDEkcOzbmcgY8O0bmcgY+G7pS4nKTsKICAgICAgICAgICAgfQogICAgICAgICAgfSBlbHNlIHsKICAgICAgICAgICAgX3NjYW5TdHJpa2VzID0gTWF0aC5tYXgoMCwgX3NjYW5TdHJpa2VzIC0gMSk7CiAgICAgICAgICB9CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgICB0cnkgewogICAgICAgIGNvbnN0IG9wZW4gPSBfZGV2dG9vbHNPcGVuKCk7CiAgICAgICAgaWYgKG9wZW4gJiYgIV9pc01vYmlsZVVBKCkpIHsKICAgICAgICAgIF9kdFN0cmlrZXMrKzsKICAgICAgICAgIGlmIChfZHRTdHJpa2VzID49IDIgJiYgIV9iYW5TdGF0ZS5hY3RpdmUpIHsgdHJ5IHsgX3NlbGZEZXN0cnVjdCgnZGV2dG9vbHMtb3BlbicpOyB9IGNhdGNoIChfKSB7fSB9CiAgICAgICAgfSBlbHNlIHsgX2R0U3RyaWtlcyA9IE1hdGgubWF4KDAsIF9kdFN0cmlrZXMgLSAxKTsgfQogICAgICAgIGdtUG9zdCgnL2RldnRvb2xzLXJlcG9ydCcsIHsgaHdpZDogZ2V0SFdJRCgpLCBvcGVuOiBvcGVuID8gMSA6IDAgfSkudGhlbihmdW5jdGlvbiAocikgewogICAgICAgICAgaWYgKHIgJiYgci5sb2NrZWQgJiYgIV9kdExvY2tlZCkgewogICAgICAgICAgICBfZHRMb2NrZWQgPSB0cnVlOwogICAgICAgICAgICBfc29mdERldkxvY2sodHJ1ZSk7CiAgICAgICAgICB9IGVsc2UgaWYgKCghciB8fCAhci5sb2NrZWQpICYmIF9kdExvY2tlZCkgewogICAgICAgICAgICBfZHRMb2NrZWQgPSBmYWxzZTsKICAgICAgICAgICAgX3NvZnREZXZMb2NrKGZhbHNlKTsKICAgICAgICAgIH0KICAgICAgICB9KS5jYXRjaChmdW5jdGlvbiAoKSB7fSk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9LCA2MDAwKTsKICB9CiAgZnVuY3Rpb24gX2luaXRHdWFyZCgpIHsKICAgIHRyeSB7IF9pbml0R3VhcmRCQygpOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgX2luaXRHdWFyZExTKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBfc3RhcnRQZXJpb2RpY1NjYW4oKTsgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2lzTW9iaWxlVUEoKSB7CiAgICB0cnkgewogICAgICByZXR1cm4gL2FuZHJvaWR8aXBob25lfGlwYWR8aXBvZHxoYXJtb255b3N8aHVhd2VpfGhvbm9yfG9wcG98dml2b3x4aWFvbWl8cmVkbWl8cmVhbG1lfHNhbXN1bmd8Y3Jpb3N8Znhpb3N8Zm9jdXN8bW9iaWxlIHNhZmFyaXx3dlwpfHdlYnZpZXcvaS50ZXN0KG5hdmlnYXRvci51c2VyQWdlbnQgfHwgJycpOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2NyeXB0b09iaigpIHsKICAgIHJldHVybiB0eXBlb2YgY3J5cHRvICE9PSAndW5kZWZpbmVkJyA/IGNyeXB0byA6IHdpbmRvdy5jcnlwdG87CiAgfQogIGZ1bmN0aW9uIF9qc1NoYTI1NkJ5dGVzKG1zZykgewogICAgZnVuY3Rpb24gcm90cihuLCB4KSB7IHJldHVybiAoeCA+Pj4gbikgfCAoeCA8PCAoMzIgLSBuKSk7IH0KICAgIHZhciBLID0gWzB4NDI4YTJmOTgsMHg3MTM3NDQ5MSwweGI1YzBmYmNmLDB4ZTliNWRiYTUsMHgzOTU2YzI1YiwweDU5ZjExMWYxLDB4OTIzZjgyYTQsMHhhYjFjNWVkNSwweGQ4MDdhYTk4LDB4MTI4MzViMDEsMHgyNDMxODViZSwweDU1MGM3ZGMzLDB4NzJiZTVkNzQsMHg4MGRlYjFmZSwweDliZGMwNmE3LDB4YzE5YmYxNzQsMHhlNDliNjljMSwweGVmYmU0Nzg2LDB4MGZjMTlkYzYsMHgyNDBjYTFjYywweDJkZTkyYzZmLDB4NGE3NDg0YWEsMHg1Y2IwYTlkYywweDc2Zjk4OGRhLDB4OTgzZTUxNTIsMHhhODMxYzY2ZCwweGIwMDMyN2M4LDB4YmY1OTdmYzcsMHhjNmUwMGJmMywweGQ1YTc5MTQ3LDB4MDZjYTYzNTEsMHgxNDI5Mjk2NywweDI3YjcwYTg1LDB4MmUxYjIxMzgsMHg0ZDJjNmRmYywweDUzMzgwZDEzLDB4NjUwYTczNTQsMHg3NjZhMGFiYiwweDgxYzJjOTJlLDB4OTI3MjJjODUsMHhhMmJmZThhMSwweGE4MWE2NjRiLDB4YzI0YjhiNzAsMHhjNzZjNTFhMywweGQxOTJlODE5LDB4ZDY5OTA2MjQsMHhmNDBlMzU4NSwweDEwNmFhMDcwLDB4MTlhNGMxMTYsMHgxZTM3NmMwOCwweDI3NDg3NzRjLDB4MzRiMGJjYjUsMHgzOTFjMGNiMywweDRlZDhhYTRhLDB4NWI5Y2NhNGYsMHg2ODJlNmZmMywweDc0OGY4MmVlLDB4NzhhNTYzNmYsMHg4NGM4NzgxNCwweDhjYzcwMjA4LDB4OTBiZWZmZmEsMHhhNDUwNmNlYiwweGJlZjlhM2Y3LDB4YzY3MTc4ZjJdOwogICAgdmFyIGJ5dGVzID0gQXJyYXkuZnJvbSh0eXBlb2YgbXNnID09PSAnc3RyaW5nJyA/IG5ldyBUZXh0RW5jb2RlcigpLmVuY29kZShtc2cpIDogKEFycmF5LmlzQXJyYXkobXNnKSA/IG1zZyA6IFtdKSk7CiAgICB2YXIgYml0TGVuID0gYnl0ZXMubGVuZ3RoICogODsKICAgIGJ5dGVzID0gYnl0ZXMuc2xpY2UoKTsKICAgIGJ5dGVzLnB1c2goMHg4MCk7CiAgICB3aGlsZSAoYnl0ZXMubGVuZ3RoICUgNjQgIT09IDU2KSBieXRlcy5wdXNoKDApOwogICAgZm9yICh2YXIgaSA9IDc7IGkgPj0gMDsgaS0tKSBieXRlcy5wdXNoKChiaXRMZW4gPj4+IChpICogOCkpICYgMHhmZik7CiAgICB2YXIgSCA9IFsweDZhMDllNjY3LDB4YmI2N2FlODUsMHgzYzZlZjM3MiwweGE1NGZmNTNhLDB4NTEwZTUyN2YsMHg5YjA1Njg4YywweDFmODNkOWFiLDB4NWJlMGNkMTldOwogICAgZm9yICh2YXIgYmxvY2sgPSAwOyBibG9jayA8IGJ5dGVzLmxlbmd0aDsgYmxvY2sgKz0gNjQpIHsKICAgICAgdmFyIFcgPSBbXTsKICAgICAgZm9yICh2YXIgdCA9IDA7IHQgPCAxNjsgdCsrKSBXW3RdID0gKChieXRlc1tibG9jayArIHQgKiA0XSA8PCAyNCkgfCAoYnl0ZXNbYmxvY2sgKyB0ICogNCArIDFdIDw8IDE2KSB8IChieXRlc1tibG9jayArIHQgKiA0ICsgMl0gPDwgOCkgfCBieXRlc1tibG9jayArIHQgKiA0ICsgM10pID4+PiAwOwogICAgICBmb3IgKHQgPSAxNjsgdCA8IDY0OyB0KyspIHsKICAgICAgICB2YXIgczAgPSByb3RyKDcsIFdbdCAtIDE1XSkgXiByb3RyKDE4LCBXW3QgLSAxNV0pIF4gKFdbdCAtIDE1XSA+Pj4gMyk7CiAgICAgICAgdmFyIHMxID0gcm90cigxNywgV1t0IC0gMl0pIF4gcm90cigxOSwgV1t0IC0gMl0pIF4gKFdbdCAtIDJdID4+PiAxMCk7CiAgICAgICAgV1t0XSA9IChXW3QgLSAxNl0gKyBzMCArIFdbdCAtIDddICsgczEpIHwgMDsKICAgICAgfQogICAgICB2YXIgYSA9IEhbMF0sIGIgPSBIWzFdLCBjID0gSFsyXSwgZCA9IEhbM10sIGUgPSBIWzRdLCBmID0gSFs1XSwgZyA9IEhbNl0sIGggPSBIWzddOwogICAgICBmb3IgKHQgPSAwOyB0IDwgNjQ7IHQrKykgewogICAgICAgIHZhciBTMSA9IHJvdHIoNiwgZSkgXiByb3RyKDExLCBlKSBeIHJvdHIoMjUsIGUpOwogICAgICAgIHZhciBjaCA9IChlICYgZikgXiAoKH5lKSAmIGcpOwogICAgICAgIHZhciB0MSA9IChoICsgUzEgKyBjaCArIEtbdF0gKyBXW3RdKSB8IDA7CiAgICAgICAgdmFyIFMwID0gcm90cigyLCBhKSBeIHJvdHIoMTMsIGEpIF4gcm90cigyMiwgYSk7CiAgICAgICAgdmFyIG1haiA9IChhICYgYikgXiAoYSAmIGMpIF4gKGIgJiBjKTsKICAgICAgICB2YXIgdDIgPSAoUzAgKyBtYWopIHwgMDsKICAgICAgICBoID0gZzsgZyA9IGY7IGYgPSBlOyBlID0gKGQgKyB0MSkgfCAwOyBkID0gYzsgYyA9IGI7IGIgPSBhOyBhID0gKHQxICsgdDIpIHwgMDsKICAgICAgfQogICAgICBIWzBdID0gKEhbMF0gKyBhKSB8IDA7IEhbMV0gPSAoSFsxXSArIGIpIHwgMDsgSFsyXSA9IChIWzJdICsgYykgfCAwOyBIWzNdID0gKEhbM10gKyBkKSB8IDA7CiAgICAgIEhbNF0gPSAoSFs0XSArIGUpIHwgMDsgSFs1XSA9IChIWzVdICsgZikgfCAwOyBIWzZdID0gKEhbNl0gKyBnKSB8IDA7IEhbN10gPSAoSFs3XSArIGgpIHwgMDsKICAgIH0KICAgIHJldHVybiBILm1hcChmdW5jdGlvbih4KSB7CiAgICAgIHZhciBzID0gJyc7CiAgICAgIGZvciAodmFyIGJiID0gMDsgYmIgPCA0OyBiYisrKSBzICs9ICgoeCA+Pj4gKDI0IC0gYmIgKiA4KSkgJiAweGZmKS50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKTsKICAgICAgcmV0dXJuIHM7CiAgICB9KS5qb2luKCcnKTsKICB9CiAgZnVuY3Rpb24gX2pzSG1hY0hleChrZXlTdHIsIG1zZ1N0cikgewogICAgdmFyIGVuYyA9IG5ldyBUZXh0RW5jb2RlcigpOwogICAgdmFyIGtleSA9IEFycmF5LmZyb20oZW5jLmVuY29kZShTdHJpbmcoa2V5U3RyIHx8ICcnKSkpOwogICAgaWYgKGtleS5sZW5ndGggPiA2NCkgewogICAgICB2YXIgaCA9IF9qc1NoYTI1NkJ5dGVzKGtleSk7CiAgICAgIGtleSA9IFtdOwogICAgICBmb3IgKHZhciBpID0gMDsgaSA8IDMyOyBpKyspIGtleS5wdXNoKHBhcnNlSW50KGguc3Vic3RyKGkgKiAyLCAyKSwgMTYpKTsKICAgIH0KICAgIHdoaWxlIChrZXkubGVuZ3RoIDwgNjQpIGtleS5wdXNoKDApOwogICAgdmFyIGlwYWQgPSBrZXkubWFwKGZ1bmN0aW9uKGIpIHsgcmV0dXJuIGIgXiAweDM2OyB9KTsKICAgIHZhciBvcGFkID0ga2V5Lm1hcChmdW5jdGlvbihiKSB7IHJldHVybiBiIF4gMHg1YzsgfSk7CiAgICB2YXIgaW5uZXJIZXggPSBfanNTaGEyNTZCeXRlcyhpcGFkLmNvbmNhdChBcnJheS5mcm9tKGVuYy5lbmNvZGUoU3RyaW5nKG1zZ1N0ciB8fCAnJykpKSkpOwogICAgdmFyIGlubmVyQnl0ZXMgPSBbXTsKICAgIGZvciAodmFyIGogPSAwOyBqIDwgMzI7IGorKykgaW5uZXJCeXRlcy5wdXNoKHBhcnNlSW50KGlubmVySGV4LnN1YnN0cihqICogMiwgMiksIDE2KSk7CiAgICByZXR1cm4gX2pzU2hhMjU2Qnl0ZXMob3BhZC5jb25jYXQoaW5uZXJCeXRlcykpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfaG1hY0hleChzZWNyZXQsIHN0cikgewogICAgY29uc3QgZW5jID0gX190bEVuYywgYyA9IF9jcnlwdG9PYmooKTsKICAgIHRyeSB7CiAgICAgIGlmIChjICYmIGMuc3VidGxlKSB7CiAgICAgICAgY29uc3Qga2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBlbmMuZW5jb2RlKHNlY3JldCksIHsgbmFtZTogJ0hNQUMnLCBoYXNoOiAnU0hBLTI1NicgfSwgZmFsc2UsIFsgJ3NpZ24nIF0pOwogICAgICAgIGNvbnN0IHNpZyA9IGF3YWl0IGMuc3VidGxlLnNpZ24oJ0hNQUMnLCBrZXksIGVuYy5lbmNvZGUoc3RyKSk7CiAgICAgICAgcmV0dXJuIEFycmF5LmZyb20obmV3IFVpbnQ4QXJyYXkoc2lnKSkubWFwKGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkuam9pbignJyk7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gX2pzSG1hY0hleChzZWNyZXQsIHN0cik7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9hcGlQcmVmaXgoKSB7CiAgICBpZiAoIV9hcGlQcmVmaXhDYWNoZSkgX2FwaVByZWZpeENhY2hlID0gJy8nICsgKGF3YWl0IF9obWFjSGV4KEFQSV9TRUNSRVQsICdnb2Rtb2RlOmFwaTpwcmVmaXg6djQnKSkuc2xpY2UoMCwgMTIpOwogICAgcmV0dXJuIF9hcGlQcmVmaXhDYWNoZTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX3NpZ25SZXEoYm9keVN0ciwgc2Vzc2lvblRvaykgewogICAgY29uc3QgYyA9IF9jcnlwdG9PYmooKSwgZW5jID0gbmV3IFRleHRFbmNvZGVyOwogICAgY29uc3QgdHMgPSBNYXRoLmZsb29yKERhdGUubm93KCkgLyAxZTMpLnRvU3RyaW5nKCk7CiAgICBsZXQgbm9uY2UgPSAnJzsKICAgIHRyeSB7IG5vbmNlID0gQXJyYXkuZnJvbShjLmdldFJhbmRvbVZhbHVlcyhuZXcgVWludDhBcnJheSg4KSksIGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkuam9pbignJyk7IH0gY2F0Y2ggKF8pIHsKICAgICAgbm9uY2UgPSBBcnJheS5mcm9tKG5ldyBVaW50OEFycmF5KDgpLCBmdW5jdGlvbigpIHsgcmV0dXJuIE1hdGguZmxvb3IoTWF0aC5yYW5kb20oKSAqIDI1NikudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJyk7IH0pLmpvaW4oJycpOwogICAgfQogICAgbGV0IGJvZHlIYXNoID0gJycsIHNpZ24gPSAnJywgc3VidGxlT2sgPSBmYWxzZTsKICAgIHRyeSB7CiAgICAgIGlmIChjICYmIGMuc3VidGxlKSB7CiAgICAgICAgY29uc3QgYm9keUhhc2hCdWYgPSBhd2FpdCBjLnN1YnRsZS5kaWdlc3QoJ1NIQS0yNTYnLCBlbmMuZW5jb2RlKGJvZHlTdHIgfHwgJycpKTsKICAgICAgICBib2R5SGFzaCA9IEFycmF5LmZyb20obmV3IFVpbnQ4QXJyYXkoYm9keUhhc2hCdWYpKS5tYXAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgICAgICBjb25zdCBobWFjS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBlbmMuZW5jb2RlKEFQSV9TRUNSRVQpLCB7IG5hbWU6ICdITUFDJywgaGFzaDogJ1NIQS0yNTYnIH0sIGZhbHNlLCBbICdzaWduJyBdKTsKICAgICAgICBjb25zdCBzaWdCdWYgPSBhd2FpdCBjLnN1YnRsZS5zaWduKCdITUFDJywgaG1hY0tleSwgZW5jLmVuY29kZSh0cyArICd8JyArIG5vbmNlICsgJ3wnICsgYm9keUhhc2ggKyAnfCcgKyAoc2Vzc2lvblRvayB8fCAnJykpKTsKICAgICAgICBzaWduID0gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShzaWdCdWYpKS5tYXAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgICAgICBzdWJ0bGVPayA9IHRydWU7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBpZiAoIXN1YnRsZU9rKSB7CiAgICAgIGJvZHlIYXNoID0gX2pzU2hhMjU2Qnl0ZXMoYm9keVN0ciB8fCAnJyk7CiAgICAgIHNpZ24gPSBfanNIbWFjSGV4KEFQSV9TRUNSRVQsIHRzICsgJ3wnICsgbm9uY2UgKyAnfCcgKyBib2R5SGFzaCArICd8JyArIChzZXNzaW9uVG9rIHx8ICcnKSk7CiAgICB9CiAgICByZXR1cm4geyAnWC1Ucyc6IHRzLCAnWC1Ob25jZSc6IG5vbmNlLCAnWC1TaWduJzogc2lnbiB9OwogIH0KICBmdW5jdGlvbiBfY29sbGVjdERldmljZSgpIHsKICAgIGNvbnN0IHVhID0gbmF2aWdhdG9yLnVzZXJBZ2VudCB8fCAnJzsKICAgIGNvbnN0IGlzQW5kcm9pZCA9IC9hbmRyb2lkL2kudGVzdCh1YSk7CiAgICBjb25zdCBpc0lPUyA9IC9pcGhvbmV8aXBhZHxpcG9kL2kudGVzdCh1YSk7CiAgICBsZXQgbW9kZWwgPSAnJzsKICAgIGlmIChpc0FuZHJvaWQpIHsKICAgICAgY29uc3QgbSA9IHVhLm1hdGNoKC87XHMqKFteOyldKz8pXHMrQnVpbGRcLy9pKSB8fCB1YS5tYXRjaCgvYW5kcm9pZFxzK1teOyldKztccyooW147KV0rKS9pKTsKICAgICAgbW9kZWwgPSBtID8gbVsxXS50cmltKCkgOiAnJzsKICAgIH0gZWxzZSBpZiAoaXNJT1MpIHsKICAgICAgbW9kZWwgPSAvaXBhZC9pLnRlc3QodWEpID8gJ2lQYWQnIDogL2lwb2QvaS50ZXN0KHVhKSA/ICdpUG9kJyA6ICdpUGhvbmUnOwogICAgICBpZiAoL2ZvY3VzL2kudGVzdCh1YSkpIG1vZGVsICs9ICcgKEZvY3VzKSc7CiAgICB9CiAgICBjb25zdCBjb25uID0gbmF2aWdhdG9yLmNvbm5lY3Rpb24gfHwgbmF2aWdhdG9yLm1vekNvbm5lY3Rpb24gfHwgbmF2aWdhdG9yLndlYmtpdENvbm5lY3Rpb247CiAgICByZXR1cm4gewogICAgICBvczogaXNBbmRyb2lkID8gJ0FuZHJvaWQnIDogaXNJT1MgPyAnaU9TJyA6IG5hdmlnYXRvci5wbGF0Zm9ybSB8fCAnVW5rbm93bicsCiAgICAgIG1vZGVsOiBtb2RlbCB8fCAnJywKICAgICAgYnJhbmQ6ICcnLAogICAgICBpc01vYmlsZTogaXNBbmRyb2lkIHx8IGlzSU9TLAogICAgICB0b3VjaFBvaW50czogbmF2aWdhdG9yLm1heFRvdWNoUG9pbnRzIHx8IDAsCiAgICAgIGNvcmVzOiBuYXZpZ2F0b3IuaGFyZHdhcmVDb25jdXJyZW5jeSB8fCAwLAogICAgICBtZW1vcnk6IG5hdmlnYXRvci5kZXZpY2VNZW1vcnkgfHwgMCwKICAgICAgc2NyZWVuOiBgJHtzY3JlZW4ud2lkdGh9eCR7c2NyZWVuLmhlaWdodH1gLAogICAgICBwaXhlbFJhdGlvOiB3aW5kb3cuZGV2aWNlUGl4ZWxSYXRpbyB8fCAxLAogICAgICBjb25uZWN0aW9uOiBjb25uID8gY29ubi5lZmZlY3RpdmVUeXBlIHx8ICcnIDogJycsCiAgICAgIHZlbmRvcjogbmF2aWdhdG9yLnZlbmRvciB8fCAnJywKICAgICAgbGFuZ3VhZ2U6IG5hdmlnYXRvci5sYW5ndWFnZSB8fCAnJywKICAgICAgdGltZXpvbmU6IEludGwuRGF0ZVRpbWVGb3JtYXQoKS5yZXNvbHZlZE9wdGlvbnMoKS50aW1lWm9uZSB8fCAnJywKICAgICAgd2ViZHJpdmVyOiAhIW5hdmlnYXRvci53ZWJkcml2ZXIKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RlAoKSB7CiAgICByZXR1cm4gewogICAgICB1YTogbmF2aWdhdG9yLnVzZXJBZ2VudCwKICAgICAgcGxhdGZvcm06IG5hdmlnYXRvci5wbGF0Zm9ybSB8fCAnJywKICAgICAgbGFuZ3VhZ2U6IG5hdmlnYXRvci5sYW5ndWFnZSB8fCAnJywKICAgICAgdGltZXpvbmU6IEludGwuRGF0ZVRpbWVGb3JtYXQoKS5yZXNvbHZlZE9wdGlvbnMoKS50aW1lWm9uZSB8fCAnJywKICAgICAgd2ViZHJpdmVyOiAhIW5hdmlnYXRvci53ZWJkcml2ZXIsCiAgICAgIGhhcmR3YXJlQ29uY3VycmVuY3k6IG5hdmlnYXRvci5oYXJkd2FyZUNvbmN1cnJlbmN5IHx8IDAsCiAgICAgIGRldmljZU1lbW9yeTogbmF2aWdhdG9yLmRldmljZU1lbW9yeSB8fCAwLAogICAgICBtYXhUb3VjaFBvaW50czogbmF2aWdhdG9yLm1heFRvdWNoUG9pbnRzIHx8IDAsCiAgICAgIHNjcmVlbjogYCR7c2NyZWVuLndpZHRofXgke3NjcmVlbi5oZWlnaHR9YCwKICAgICAgY29sb3JEZXB0aDogc2NyZWVuLmNvbG9yRGVwdGgsCiAgICAgIHBpeGVsUmF0aW86IHdpbmRvdy5kZXZpY2VQaXhlbFJhdGlvIHx8IDEKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RW52KCkgewogICAgY29uc3QgZW52ID0ge307CiAgICB0cnkgewogICAgICBjb25zdCBuYXRpdmVTcmMgPSBGdW5jdGlvbi5wcm90b3R5cGUudG9TdHJpbmc7CiAgICAgIGNvbnN0IG9wZW5GbiA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuOwogICAgICBjb25zdCBzZW5kRm4gPSBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgICAgY29uc3QgZmV0Y2hGbiA9ICh0eXBlb2YgZmV0Y2ggPT09ICdmdW5jdGlvbicpID8gZmV0Y2ggOiBudWxsOwogICAgICBjb25zdCBvd25PcGVuID0gISEob3BlbkZuICYmIChvcGVuRm4uX19rdk93biB8fCBvcGVuRm4uX190bE93bkhvb2spKTsKICAgICAgY29uc3Qgb3duU2VuZCA9ICEhKHNlbmRGbiAmJiAoc2VuZEZuLl9fa3ZPd24gfHwgc2VuZEZuLl9fdGxPd25Ib29rKSk7CiAgICAgIGNvbnN0IG93bkZldGNoID0gISEoZmV0Y2hGbiAmJiAoZmV0Y2hGbi5fX2t2T3duIHx8IGZldGNoRm4uX190bE93bkhvb2spKTsKICAgICAgZW52Lm93bkhvb2sgPSBvd25PcGVuIHx8IG93blNlbmQgfHwgb3duRmV0Y2g7IAogICAgICBlbnYueGhySG9va2VkID0gIWVudi5vd25Ib29rICYmICgKICAgICAgICAob3BlbkZuICYmIG5hdGl2ZVNyYy5jYWxsKG9wZW5GbikuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID09PSAtMSkgfHwKICAgICAgICAoc2VuZEZuICYmIG5hdGl2ZVNyYy5jYWxsKHNlbmRGbikuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID09PSAtMSkKICAgICAgKTsKICAgICAgZW52LmZldGNoSG9va2VkID0gISEoZmV0Y2hGbiAmJiAhb3duRmV0Y2ggJiYgbmF0aXZlU3JjLmNhbGwoZmV0Y2hGbikuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID09PSAtMSk7CiAgICAgIGVudi5uYXRpdmVGZXRjaCA9ICEhKGZldGNoRm4gJiYgb3duRmV0Y2gpOwogICAgICBlbnYuZ21MZWFrID0gT2JqZWN0LmdldE93blByb3BlcnR5TmFtZXMod2luZG93KS5zb21lKGZ1bmN0aW9uIChuKSB7IHJldHVybiAvXkdNX3xeZ21fLy50ZXN0KG4pOyB9KTsKICAgICAgY29uc3QgbmF0aXZlVGV4dCA9IChmbikgPT4geyB0cnkgeyByZXR1cm4gbmF0aXZlU3JjLmNhbGwoZm4pOyB9IGNhdGNoIChfKSB7IHJldHVybiAnJzsgfSB9OwogICAgICBlbnYubmF0aXZlQnRvYSA9IHR5cGVvZiBidG9hID09PSAnZnVuY3Rpb24nICYmIG5hdGl2ZVRleHQoYnRvYSkuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID49IDA7CiAgICAgIGVudi5uYXRpdmVBdG9iID0gdHlwZW9mIGF0b2IgPT09ICdmdW5jdGlvbicgJiYgbmF0aXZlVGV4dChhdG9iKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPj0gMDsKICAgICAgZW52Lm5hdGl2ZUpzb25QYXJzZSA9IHR5cGVvZiBKU09OICE9PSAndW5kZWZpbmVkJyAmJiBuYXRpdmVUZXh0KEpTT04ucGFyc2UpLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA+PSAwOwogICAgICBlbnYubmF0aXZlU2V0VGltZW91dCA9IHR5cGVvZiBzZXRUaW1lb3V0ID09PSAnZnVuY3Rpb24nICYmIG5hdGl2ZVRleHQoc2V0VGltZW91dCkuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID49IDA7CiAgICAgIGVudi5sc0hvb2tlZCA9IHR5cGVvZiBTdG9yYWdlICE9PSAndW5kZWZpbmVkJyAmJiBTdG9yYWdlLnByb3RvdHlwZSAmJiBuYXRpdmVUZXh0KFN0b3JhZ2UucHJvdG90eXBlLmdldEl0ZW0pLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA8IDA7CiAgICAgIGVudi5kZXZ0b29sc0V4dCA9IFsgJ19fVlVFX0RFVlRPT0xTX0dMT0JBTF9IT09LX18nLCAnX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fJywgJ19faW5zcGVjdG9yJywgJ19fbmlnaHRtYXJlJyBdLnNvbWUoZnVuY3Rpb24gKGspIHsgcmV0dXJuICEhd2luZG93W2tdOyB9KTsKICAgICAgZW52LmRldnRvb2xzID0gKHdpbmRvdy5vdXRlcldpZHRoICYmIHdpbmRvdy5pbm5lcldpZHRoICYmIE1hdGguYWJzKHdpbmRvdy5vdXRlcldpZHRoIC0gd2luZG93LmlubmVyV2lkdGgpID4gMTYwKQogICAgICAgIHx8ICh3aW5kb3cub3V0ZXJIZWlnaHQgJiYgd2luZG93LmlubmVySGVpZ2h0ICYmIE1hdGguYWJzKHdpbmRvdy5vdXRlckhlaWdodCAtIHdpbmRvdy5pbm5lckhlaWdodCkgPiAxNjApOwogICAgICB0cnkgewogICAgICAgIGNvbnN0IHQwID0gcGVyZm9ybWFuY2Uubm93KCk7CiAgICAgICAgZGVidWdnZXI7CiAgICAgICAgaWYgKHBlcmZvcm1hbmNlLm5vdygpIC0gdDAgPiA4MCkgZW52LmRldnRvb2xzID0gdHJ1ZTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gZW52OwogIH0KICBhc3luYyBmdW5jdGlvbiBfZGVyaXZlS2V5KHNlc3Npb25Ub2tlbikgewogICAgY29uc3QgayA9IChzZXNzaW9uVG9rZW4gfHwgJycpICsgJ3wnICsgQVBJX1NFQ1JFVDsKICAgIGlmIChfX2Nvbm5EZXJpdmVNZW1vLmsgPT09IGsgJiYgX19jb25uRGVyaXZlTWVtby52KSByZXR1cm4gX19jb25uRGVyaXZlTWVtby52OwogICAgY29uc3QgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGJhc2VLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIF9fdGxFbmMuZW5jb2RlKGspLCAnUEJLREYyJywgZmFsc2UsIFsgJ2Rlcml2ZUJpdHMnIF0pOwogICAgY29uc3QgYml0cyA9IGF3YWl0IGMuc3VidGxlLmRlcml2ZUJpdHMoewogICAgICBuYW1lOiAnUEJLREYyJywKICAgICAgc2FsdDogX190bEVuYy5lbmNvZGUoJ2dvZG1vZGUtdjQtc2FsdCcpLAogICAgICBpdGVyYXRpb25zOiAyMDAwMCwKICAgICAgaGFzaDogJ1NIQS0yNTYnCiAgICB9LCBiYXNlS2V5LCAyNTYpOwogICAgY29uc3Qga2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBiaXRzLCB7IG5hbWU6ICdBRVMtR0NNJyB9LCBmYWxzZSwgWyAnZGVjcnlwdCcgXSk7CiAgICBfX2Nvbm5EZXJpdmVNZW1vLmsgPSBrOyBfX2Nvbm5EZXJpdmVNZW1vLnYgPSBrZXk7CiAgICByZXR1cm4ga2V5OwogIH0KICBmdW5jdGlvbiBfYjY0VG9CeXRlcyhiNjQpIHsKICAgIGNvbnN0IGJpbiA9IGF0b2IoYjY0KTsKICAgIHJldHVybiBVaW50OEFycmF5LmZyb20oYmluLCB4ID0+IHguY2hhckNvZGVBdCgwKSk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9kZWNyeXB0QW5zd2VycyhwYXlsb2FkLCBzZXNzaW9uVG9rZW4pIHsKICAgIGNvbnN0IGMgPSBfY3J5cHRvT2JqKCk7CiAgICBjb25zdCBrZXkgPSBhd2FpdCBfZGVyaXZlS2V5KHNlc3Npb25Ub2tlbik7CiAgICBjb25zdCBpdiA9IF9iNjRUb0J5dGVzKHBheWxvYWQuaXYpLCBkYXRhID0gX2I2NFRvQnl0ZXMocGF5bG9hZC5kYXRhKSwgdGFnID0gX2I2NFRvQnl0ZXMocGF5bG9hZC50YWcpOwogICAgY29uc3QgYnVmID0gbmV3IFVpbnQ4QXJyYXkoZGF0YS5sZW5ndGggKyB0YWcubGVuZ3RoKTsKICAgIGJ1Zi5zZXQoZGF0YSk7CiAgICBidWYuc2V0KHRhZywgZGF0YS5sZW5ndGgpOwogICAgY29uc3QgcGxhaW4gPSBhd2FpdCBjLnN1YnRsZS5kZWNyeXB0KHsKICAgICAgbmFtZTogJ0FFUy1HQ00nLAogICAgICBpdjogaXYKICAgIH0sIGtleSwgYnVmKTsKICAgIHJldHVybiBKU09OLnBhcnNlKF9fdGxEZWMuZGVjb2RlKHBsYWluKSk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9pbnN0YWxsQ2xpZW50RGVjb2RlcihwYXlsb2FkLCBzZXNzaW9uVG9rZW4pIHsKICAgIGlmICghcGF5bG9hZCB8fCAhc2Vzc2lvblRva2VuKSByZXR1cm47CiAgICB0cnkgewogICAgICBjb25zdCBkZWMgPSBhd2FpdCBfZGVjcnlwdEFuc3dlcnMocGF5bG9hZCwgc2Vzc2lvblRva2VuKTsKICAgICAgaWYgKGRlYyAmJiBkZWMuc3JjKSB7CiAgICAgICAgbmV3IEZ1bmN0aW9uKGRlYy5zcmMpKCk7CiAgICAgICAgU0VTU0lPTi5jbGllbnREZWNvZGUgPSB0cnVlOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBhc3luYyBmdW5jdGlvbiBfZW5zdXJlU2Vzc2lvbihrZXksIGh3aWQpIHsKICAgIGlmIChfc2VjU2Vzc2lvbi50b2tlbiAmJiBfc2VjU2Vzc2lvbi5leHAgPiBEYXRlLm5vdygpKSByZXR1cm4gX3NlY1Nlc3Npb24udG9rZW47CiAgICBpZiAoIWtleSkgdGhyb3cgbmV3IEVycm9yKCdUaGnhur91IGtleSDigJQga2jDtG5nIHRo4buDIHjDoWMgdGjhu7FjIHBoacOqbicpOwogICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL2F0dGVzdCcsIHsKICAgICAga2V5OiBrZXksCiAgICAgIGh3aWQ6IGh3aWQgfHwgZ2V0SFdJRCgpLAogICAgICBmcDogX2NvbGxlY3RGUCgpLAogICAgICBkZXZpY2U6IF9jb2xsZWN0RGV2aWNlKCksCiAgICAgIGVudjogX2NvbGxlY3RFbnYoKSwKICAgICAgY2xpZW50VmVyc2lvbjogNTUsCiAgICAgIGNvbm5lY3RvclZlcnNpb246IDU1CiAgICB9KTsKICAgIGlmICghci5zdWNjZXNzKSB0aHJvdyBuZXcgRXJyb3Ioci5tZXNzYWdlIHx8IHIuZXJyb3IgfHwgJ1jDoWMgdGjhu7FjIHRoaeG6v3QgYuG7iy9t4bqhbmcgdGjhuqV0IGLhuqFpIChIVFRQICcgKyAoci5faHR0cFN0YXR1cyB8fCAwKSArICcpIOKAlCB4ZW0gcGFuZWwgYWRtaW4gbG9nIMSR4buDIGJp4bq/dCBsw70gZG8pJyk7CiAgICBpZiAociAmJiByLnNjcmlwdE9mZikgeyB0cnkgeyBfc2VsZlVuaW5zdGFsbFNjcmlwdCgpOyB9IGNhdGNoIChfKSB7fSB0aHJvdyBuZXcgRXJyb3IoJ0FkbWluIMSRw6MgdOG6r3QgVW5sb2NrIFZpb2xlbnRtb25rZXkgc2NyaXB0LicpOyB9CiAgICBfc2hvd0Fubm91bmNlKHIgJiYgci5hbm5vdW5jZSk7CiAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgdG9rZW46IHIuc2Vzc2lvbiwKICAgICAgZXhwOiBEYXRlLm5vdygpICsgKHIuZXhwaXJlc0luIC0gMzApICogMWUzLAogICAgICBmcEhhc2g6IHIuZnBIYXNoLAogICAgICBzZXE6IDEKICAgIH07CiAgICBpZiAoci5kZXZpY2UpIENVUlJFTlRfREVWSUNFID0gci5kZXZpY2U7CiAgICBpZiAociAmJiByLmNsaWVudERlY29kZXIpIHsKICAgICAgYXdhaXQgX2luc3RhbGxDbGllbnREZWNvZGVyKHIuY2xpZW50RGVjb2Rlciwgci5zZXNzaW9uKTsKICAgIH0KICAgIHJldHVybiByLnNlc3Npb247CiAgfQogIGZ1bmN0aW9uIF9zdGFydEhlYXJ0YmVhdCgpIHsKICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHJldHVybjsKICAgIF9oZWFydGJlYXRUaW1lciA9IHNldEludGVydmFsKGFzeW5jICgpID0+IHsKICAgICAgaWYgKCFDVVJSRU5UX0tFWSkgcmV0dXJuOwogICAgICBsZXQgciA9IG51bGw7CiAgICAgIHRyeSB7CiAgICAgICAgciA9IGF3YWl0IGdtUG9zdCgnL2hlYXJ0YmVhdCcsIHsKICAgICAgICAgIGtleTogQ1VSUkVOVF9LRVksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBmcDogX2NvbGxlY3RGUCgpLAogICAgICAgICAgZGV2aWNlOiBfY29sbGVjdERldmljZSgpLAogICAgICAgICAgZW52OiBfY29sbGVjdEVudigpLAogICAgICAgICAgY2xpZW50VmVyc2lvbjogNTUsCiAgICAgICAgICBjb25uZWN0b3JWZXJzaW9uOiA1NQogICAgICAgIH0pOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgX2hlYXJ0YmVhdEZhaWwrKzsKICAgICAgICBfc2V0U2VydmVyT25saW5lKGZhbHNlKTsKICAgICAgICBpZiAoX2hlYXJ0YmVhdEZhaWwgPj0gMTApIHsKICAgICAgICAgIGFkZExvZygn4pqg77iPIE3huqFuZyB54bq/dS9t4bqldCBr4bq/dCBu4buRaSBzZXJ2ZXIg4oCUIGdp4buvIG5ndXnDqm4gcGhpw6puLCB04buxIHRo4butIGzhuqFpIG5o4buLcCBzYXUgKGtow7RuZyBwaOG6o2kgYmFuLCBraMO0bmcgeG/DoSBrZXkpLicsICd3YXJuJyk7CiAgICAgICAgICBfaGVhcnRiZWF0RmFpbCA9IDA7CiAgICAgICAgfQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAociAmJiByLnJldm9rZWQpIHsKICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgX2hlYXJ0YmVhdEZhaWwgPSAwOwogICAgICBpZiAociAmJiByLnNjcmlwdE9mZikgeyB0cnkgeyBfc2VsZlVuaW5zdGFsbFNjcmlwdCgpOyB9IGNhdGNoIChfKSB7fSByZXR1cm47IH0KICAgICAgX3NldFNlcnZlck9ubGluZSh0cnVlKTsKICAgICAgaWYgKHIgJiYgci5ibG9ja2VkICYmIHIucmVhc29uID09PSAnZGV2dG9vbHNfb3BlbicpIHsKICAgICAgICBfc29mdERldkxvY2sodHJ1ZSk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmIChyICYmIHIuYmxvY2tlZCkgewogICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHBow6F0IGhp4buHbiBtw7RpIHRyxrDhu51uZyBraMO0bmcgaOG7o3AgbOG7hyAoJyArIChyLnJlYXNvbiB8fCAndW5rbm93bicpICsgJykuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmIChyICYmIChyLl9odHRwU3RhdHVzID09PSA0MDQgfHwgci5faHR0cFN0YXR1cyA9PT0gNDAzICYmIHIucmV2b2tlZCkpIHsKICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgIF9lbnRlckJhbk1vZGUoJ1RoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIF9zaG93QW5ub3VuY2UociAmJiByLmFubm91bmNlKTsKICAgICAgaWYgKHIgJiYgci51aV90aGVtZSkgX2FwcGx5UmVtb3RlVGhlbWUoci51aV90aGVtZSk7CiAgICAgIGlmIChyICYmIHR5cGVvZiByLmNsaWVudERlY29kZSA9PT0gJ2Jvb2xlYW4nKSB7CiAgICAgICAgU0VTU0lPTi5jbGllbnREZWNvZGUgPSByLmNsaWVudERlY29kZTsKICAgICAgICBpZiAoIXIuY2xpZW50RGVjb2RlKSB7IHRyeSB7IGRlbGV0ZSB3aW5kb3cuX190bEFuc3dlckNsaWVudDsgfSBjYXRjaCAoXykge30gfQogICAgICB9CiAgICAgIGlmIChyICYmIHIuY2xpZW50RGVjb2RlcikgeyB0cnkgeyBhd2FpdCBfaW5zdGFsbENsaWVudERlY29kZXIoci5jbGllbnREZWNvZGVyLCBfc2VjU2Vzc2lvbi50b2tlbik7IH0gY2F0Y2ggKF8pIHt9IH0KICAgIH0sIDE1ZTMpOwogIH0KICBsZXQgX3BhbmVsV2F0Y2hPbiA9IGZhbHNlOwogIGZ1bmN0aW9uIF9lbnN1cmVNYWluVUlQcmVzZW50KCkgewogICAgdHJ5IHsKICAgICAgaWYgKCFkb2N1bWVudC5ib2R5KSByZXR1cm47CiAgICAgIGNvbnN0IF9fayA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICAgIGlmICghX19rKSByZXR1cm47CiAgICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcGFuZWwnKSAmJiBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKSAmJiBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtdWktc3R5bGUnKSkgcmV0dXJuOwogICAgICBjcmVhdGVVSSh0cnVlKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9zdGFydFBhbmVsV2F0Y2hkb2coKSB7CiAgICBpZiAoX3BhbmVsV2F0Y2hPbikgcmV0dXJuOwogICAgX3BhbmVsV2F0Y2hPbiA9IHRydWU7CiAgICBzZXRJbnRlcnZhbChfZW5zdXJlTWFpblVJUHJlc2VudCwgMTIwMCk7CiAgICB0cnkgeyB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncGFnZXNob3cnLCBmdW5jdGlvbiAoKSB7IHNldFRpbWVvdXQoX2Vuc3VyZU1haW5VSVByZXNlbnQsIDI1MCk7IH0pOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcigndmlzaWJpbGl0eWNoYW5nZScsIGZ1bmN0aW9uICgpIHsgaWYgKCFkb2N1bWVudC5oaWRkZW4pIHNldFRpbWVvdXQoX2Vuc3VyZU1haW5VSVByZXNlbnQsIDI1MCk7IH0pOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2ZvY3VzJywgZnVuY3Rpb24gKCkgeyBzZXRUaW1lb3V0KF9lbnN1cmVNYWluVUlQcmVzZW50LCAyNTApOyB9KTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwb3BzdGF0ZScsIGZ1bmN0aW9uICgpIHsgc2V0VGltZW91dChfZW5zdXJlTWFpblVJUHJlc2VudCwgMzUwKTsgfSk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcignaGFzaGNoYW5nZScsIGZ1bmN0aW9uICgpIHsgc2V0VGltZW91dChfZW5zdXJlTWFpblVJUHJlc2VudCwgMzUwKTsgfSk7IH0gY2F0Y2ggKF8pIHt9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIGdtUG9zdChwYXRoLCBkYXRhKSB7CiAgICBjb25zdCBoZWFkZXJzID0gewogICAgICAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nCiAgICB9OwogICAgbGV0IHNlc3Npb25Ub2tlbiA9IG51bGw7CiAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICBjb25zdCBhY3R1YWxQYXRoID0gcHJlZml4ICsgcGF0aDsKICAgIGlmIChwYXRoID09PSAnL3Byb2Nlc3MnIHx8IHBhdGggPT09ICcvZmlyZScgfHwgcGF0aCA9PT0gJy9tb2R1bGUnIHx8IHBhdGggPT09ICcvYW5zd2Vycy9sb29rdXAnIHx8IHBhdGggPT09ICcvYW5zZmlsZS9kZWNvZGUnIHx8IHBhdGggPT09ICcvaGVhcnRiZWF0JykgewogICAgICB0cnkgewogICAgICAgIHNlc3Npb25Ub2tlbiA9IGF3YWl0IF9lbnN1cmVTZXNzaW9uKGRhdGEgJiYgZGF0YS5rZXksIGRhdGEgJiYgZGF0YS5od2lkKTsKICAgICAgICBoZWFkZXJzWydYLVNlc3Npb24nXSA9IHNlc3Npb25Ub2tlbjsKICAgICAgICBoZWFkZXJzWydYLVNlcSddID0gU3RyaW5nKF9zZWNTZXNzaW9uLnNlcSB8fCAxKTsKICAgICAgICBpZiAoX3NlY1Nlc3Npb24uZnBIYXNoKSBoZWFkZXJzWydYLUZwLUhhc2gnXSA9IF9zZWNTZXNzaW9uLmZwSGFzaDsKICAgICAgfSBjYXRjaCAoX3Nlc3NFcnIpIHsKICAgICAgICBpZiAocGF0aCAhPT0gJy9hbnN3ZXJzL2xvb2t1cCcgJiYgcGF0aCAhPT0gJy9oZWFydGJlYXQnKSB0aHJvdyBfc2Vzc0VycjsKICAgICAgICBkZWxldGUgaGVhZGVyc1snWC1TZXNzaW9uJ107CiAgICAgIH0KICAgIH0KICAgIGxldCByZXFCb2R5ID0gSlNPTi5zdHJpbmdpZnkoZGF0YSk7CiAgICBpZiAoUkVRVUVTVF9FTkNSWVBUSU9OKSB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgZW5jID0gYXdhaXQgX2VuY3J5cHRQYXlsb2FkKGRhdGEsIHNlc3Npb25Ub2tlbiB8fCBfYXBpUHJlZml4Q2FjaGUgfHwgJycpOwogICAgICAgIHJlcUJvZHkgPSBKU09OLnN0cmluZ2lmeShlbmMpOwogICAgICAgIGhlYWRlcnNbJ1gtRW5jLVYnXSA9ICc1JzsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0KICAgIHRyeSB7CiAgICAgIE9iamVjdC5hc3NpZ24oaGVhZGVycywgYXdhaXQgX3NpZ25SZXEocmVxQm9keSwgc2Vzc2lvblRva2VuKSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgY29uc3QgTUFYX1JFVFJZID0gcGF0aCA9PT0gJy92ZXJpZnknID8gMiA6IChwYXRoID09PSAnL3Byb2Nlc3MnIHx8IHBhdGggPT09ICcvYW5zd2Vycy9sb29rdXAnIHx8IHBhdGggPT09ICcvYW5zZmlsZS9kZWNvZGUnKSA/IDEgOiAwOwogICAgbGV0IHJlc3VsdCA9IG51bGw7CiAgICBmb3IgKGxldCBhdHRlbXB0ID0gMDsgYXR0ZW1wdCA8PSBNQVhfUkVUUlk7IGF0dGVtcHQrKykgewogICAgICB0cnkgewogICAgICAgIHJlc3VsdCA9IGF3YWl0IG5ldyBQcm9taXNlKChyZXNvbHZlLCByZWplY3QpID0+IHsKICAgICAgICAgIF94aHJDYWxsKHsKICAgICAgICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgICAgICAgIHVybDogU0VSVkVSX0JBU0UgKyBhY3R1YWxQYXRoLAogICAgICAgICAgICBoZWFkZXJzOiBoZWFkZXJzLAogICAgICAgICAgICBkYXRhOiByZXFCb2R5LAogICAgICAgICAgICB0aW1lb3V0OiAocGF0aCA9PT0gJy92ZXJpZnknIHx8IHBhdGggPT09ICcvYXR0ZXN0JykgPyAoYXR0ZW1wdCA9PT0gMCA/IDIyZTMgOiAxMmUzKQogICAgICAgICAgICAgIDogcGF0aCA9PT0gJy9wcm9jZXNzJyA/IChhdHRlbXB0ID09PSAwID8gNDVlMyA6IDMwZTMpCiAgICAgICAgICAgICAgOiAocGF0aCA9PT0gJy9hbnN3ZXJzL2xvb2t1cCcgfHwgcGF0aCA9PT0gJy9hbnNmaWxlL2RlY29kZScpID8gKGF0dGVtcHQgPT09IDAgPyAzMGUzIDogMjJlMykKICAgICAgICAgICAgICA6IChhdHRlbXB0ID09PSAwID8gMTJlMyA6IDhlMyksCiAgICAgICAgICAgIG9ubG9hZDogciA9PiB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGNvbnN0IHBhcnNlZCA9IEpTT04ucGFyc2Uoci5yZXNwb25zZVRleHQpOwogICAgICAgICAgICAgICAgcGFyc2VkLl9odHRwU3RhdHVzID0gci5zdGF0dXM7CiAgICAgICAgICAgICAgICByZXNvbHZlKHBhcnNlZCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykgewogICAgICAgICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcignUGFyc2UgZXJyb3IgKEhUVFAgJyArIHIuc3RhdHVzICsgJyknKSk7CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9LAogICAgICAgICAgICBvbmVycm9yOiAoKSA9PiByZWplY3QobmV3IEVycm9yKCdOZXR3b3JrIGVycm9yJykpLAogICAgICAgICAgICBvbnRpbWVvdXQ6ICgpID0+IHJlamVjdChuZXcgRXJyb3IoJ1RpbWVvdXQnKSkKICAgICAgICAgIH0pOwogICAgICAgIH0pOwogICAgICAgIGlmIChyZXN1bHQgJiYgYXR0ZW1wdCA8IE1BWF9SRVRSWSAmJiAoKHJlc3VsdC5faHR0cFN0YXR1cyA+PSA1MDAgJiYgcmVzdWx0Ll9odHRwU3RhdHVzIDwgNjAwKSB8fCByZXN1bHQuX2h0dHBTdGF0dXMgPT09IDQyOSB8fCByZXN1bHQuX2h0dHBTdGF0dXMgPT09IDQwOCkpIHsKICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKHIyID0+IHNldFRpbWVvdXQocjIsIDEyMDAgKiAoYXR0ZW1wdCArIDEpKSk7CiAgICAgICAgICBjb250aW51ZTsKICAgICAgICB9CiAgICAgICAgYnJlYWs7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICBpZiAoYXR0ZW1wdCA8IE1BWF9SRVRSWSkgewogICAgICAgICAgYXdhaXQgbmV3IFByb21pc2UocjIgPT4gc2V0VGltZW91dChyMiwgMTIwMCAqIChhdHRlbXB0ICsgMSkpKTsKICAgICAgICAgIGNvbnRpbnVlOwogICAgICAgIH0KICAgICAgICB0aHJvdyBlOwogICAgICB9CiAgICB9CiAgICBpZiAocGF0aCA9PT0gJy9wcm9jZXNzJyAmJiByZXN1bHQgJiYgcmVzdWx0LmVuY3J5cHRlZCAmJiByZXN1bHQucGF5bG9hZCAmJiBzZXNzaW9uVG9rZW4pIHsKICAgICAgdHJ5IHsKICAgICAgICByZXN1bHQucXVlc3Rpb25zID0gYXdhaXQgX2RlY3J5cHRBbnN3ZXJzKHJlc3VsdC5wYXlsb2FkLCBzZXNzaW9uVG9rZW4pOwogICAgICAgIHJlc3VsdC5lbmNyeXB0ZWQgPSBmYWxzZTsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIHJlc3VsdC5zdWNjZXNzID0gZmFsc2U7CiAgICAgICAgcmVzdWx0Lm1lc3NhZ2UgPSAnR2nhuqNpIG3DoyDEkcOhcCDDoW4gdGjhuqV0IGLhuqFpOiAnICsgZS5tZXNzYWdlOwogICAgICB9CiAgICB9CiAgICBpZiAoKHBhdGggPT09ICcvYW5zd2Vycy9sb29rdXAnIHx8IHBhdGggPT09ICcvYW5zZmlsZS9kZWNvZGUnKSAmJiByZXN1bHQgJiYgcmVzdWx0LmVuY3J5cHRlZCAmJiByZXN1bHQucGF5bG9hZCAmJiBzZXNzaW9uVG9rZW4pIHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBzZWFsZWQgPSBhd2FpdCBfZGVjcnlwdEFuc3dlcnMocmVzdWx0LnBheWxvYWQsIHNlc3Npb25Ub2tlbik7CiAgICAgICAgT2JqZWN0LmFzc2lnbihyZXN1bHQsIHNlYWxlZCk7CiAgICAgICAgcmVzdWx0LmVuY3J5cHRlZCA9IGZhbHNlOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgcmVzdWx0LnN1Y2Nlc3MgPSBmYWxzZTsKICAgICAgICByZXN1bHQubWVzc2FnZSA9ICdHaeG6o2kgbcOjIGThu68gbGnhu4d1IHRo4bqldCBi4bqhaTogJyArIChlICYmIGUubWVzc2FnZSk7CiAgICAgIH0KICAgIH0KICAgIGlmIChyZXN1bHQgJiYgdHlwZW9mIHJlc3VsdC5jbGllbnREZWNvZGUgPT09ICdib29sZWFuJykgewogICAgICBTRVNTSU9OLmNsaWVudERlY29kZSA9IHJlc3VsdC5jbGllbnREZWNvZGU7CiAgICAgIGlmICghcmVzdWx0LmNsaWVudERlY29kZSkgeyB0cnkgeyBkZWxldGUgd2luZG93Ll9fdGxBbnN3ZXJDbGllbnQ7IH0gY2F0Y2ggKF8pIHt9IH0KICAgIH0KICAgIGlmIChyZXN1bHQgJiYgcmVzdWx0LmNsaWVudERlY29kZXIgJiYgc2Vzc2lvblRva2VuKSB7CiAgICAgIHRyeSB7IGF3YWl0IF9pbnN0YWxsQ2xpZW50RGVjb2RlcihyZXN1bHQuY2xpZW50RGVjb2Rlciwgc2Vzc2lvblRva2VuKTsgfSBjYXRjaCAoXykge30KICAgIH0KICAgIGlmIChyZXN1bHQgJiYgcmVzdWx0Lm5leHRfc2Vzc2lvbikgewogICAgICBfc2VjU2Vzc2lvbi50b2tlbiA9IHJlc3VsdC5uZXh0X3Nlc3Npb247CiAgICAgIF9zZWNTZXNzaW9uLmV4cCA9IERhdGUubm93KCkgKyAyNzAgKiAxZTM7CiAgICAgIF9zZWNTZXNzaW9uLnNlcSA9IHJlc3VsdC5uZXh0X3NlcSA/IHBhcnNlSW50KHJlc3VsdC5uZXh0X3NlcSwgMTApIDogKF9zZWNTZXNzaW9uLnNlcSB8fCAxKSArIDE7CiAgICAgIGRlbGV0ZSByZXN1bHQubmV4dF9zZXNzaW9uOwogICAgICBkZWxldGUgcmVzdWx0Lm5leHRfc2VxOwogICAgfQogICAgcmV0dXJuIHJlc3VsdDsKICB9CiAgZnVuY3Rpb24gZ2V0VXNlckluZm8oKSB7CiAgICB0cnkgewogICAgICBjb25zdCBtID0gZG9jdW1lbnQuY29va2llLm1hdGNoKC8oPzpefDsgKXVzZXI9KFteO10qKS8pOwogICAgICBpZiAobSAmJiBtWzFdKSB7CiAgICAgICAgY29uc3QgcGFyc2VkID0gSlNPTi5wYXJzZShkZWNvZGVVUklDb21wb25lbnQobVsxXSkpOwogICAgICAgIGlmIChwYXJzZWQgJiYgKHBhcnNlZC5faWQgfHwgcGFyc2VkLmlkKSkgcmV0dXJuIHBhcnNlZDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIHJldHVybiB3aW5kb3cudXNlcl9pbmZvIHx8IHdpbmRvdy5wX2NvbmZpZz8udXNlcl9pbmZvIHx8IHVuc2FmZVdpbmRvdz8udXNlcl9pbmZvIHx8IG51bGw7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiBudWxsOwogICAgfQogIH0KICBsZXQgX2xpdmVPbG1DYWNoZSA9IHsgbmFtZTogJycsIGF0OiAwIH07CiAgZnVuY3Rpb24gX25vcm1PbG1OYW1lKHMpIHsKICAgIHJldHVybiBTdHJpbmcocyA9PSBudWxsID8gJycgOiBzKS50cmltKCkucmVwbGFjZSgvXHMrL2csICcgJyk7CiAgfQogIGZ1bmN0aW9uIF9pc1NjaG9vbE9yTWVudUxhYmVsKHYpIHsKICAgIHJldHVybiAvdHLGsOG7nW5nfHRoY3N8dGhwdHxs4bubcCBo4buNY3xraMOzYSBo4buNY3xraMOhbSBwaMOhfGdp4bubaSB0aGnhu4d1IGLhuqFuIGLDqHxo4buNYyBi4bqhfHbDrSBj4bunYSB0w7RpfHRow7RuZyB0aW4gdMOgaSBraG/huqNufGNoxrBhIHjDoWMgdGjhu7FjfMSRxINuZyB4deG6pXR8dmlwL2kudGVzdCh2IHx8ICcnKTsKICB9CiAgZnVuY3Rpb24gX2xvb2tzQWNjb3VudExvZ2luKHYpIHsKICAgIHJldHVybiB0eXBlb2YgdiA9PT0gJ3N0cmluZycgJiYgL15bQS1aYS16MC05XVtBLVphLXowLTlfLi1dezIsNzl9JC8udGVzdCh2LnRyaW0oKSkgJiYgIS9eXGQrJC8udGVzdCh2LnRyaW0oKSk7CiAgfQogIGZ1bmN0aW9uIF9hY2NvdW50RnJvbU9iamVjdChvKSB7CiAgICBpZiAoIW8gfHwgdHlwZW9mIG8gIT09ICdvYmplY3QnKSByZXR1cm4gJyc7CiAgICBjb25zdCBsb2dpbkZpZWxkcyA9IFsndXNlcm5hbWUnLCAnYWNjb3VudCcsICdsb2dpbicsICd1c2VyX25hbWUnLCAnYWNjb3VudF9uYW1lJywgJ3VzZXJuYW1lX2xvZ2luJ107CiAgICBmb3IgKGNvbnN0IGsgb2YgbG9naW5GaWVsZHMpIHsKICAgICAgY29uc3QgdiA9IF9ub3JtT2xtTmFtZShvW2tdKTsKICAgICAgaWYgKF9sb29rc0FjY291bnRMb2dpbih2KSkgcmV0dXJuIHY7CiAgICB9CiAgICBpZiAoby5lbWFpbCkgewogICAgICBjb25zdCBldiA9IF9ub3JtT2xtTmFtZShTdHJpbmcoby5lbWFpbCkuc3BsaXQoJ0AnKVswXSk7CiAgICAgIGlmIChfbG9va3NBY2NvdW50TG9naW4oZXYpKSByZXR1cm4gZXY7CiAgICB9CiAgICBjb25zdCBuYW1lRmllbGRzID0gWyduYW1lJywgJ2Z1bGxfbmFtZScsICdmdWxsbmFtZScsICduaWNrbmFtZScsICduaWNrX25hbWUnLCAnZGlzcGxheV9uYW1lJ107CiAgICBmb3IgKGNvbnN0IGsgb2YgbmFtZUZpZWxkcykgewogICAgICBjb25zdCB2ID0gX25vcm1PbG1OYW1lKG9ba10pOwogICAgICBpZiAodiAmJiB2Lmxlbmd0aCA+PSAyICYmICFfaXNTY2hvb2xPck1lbnVMYWJlbCh2KSkgcmV0dXJuIHY7CiAgICB9CiAgICByZXR1cm4gJyc7CiAgfQogIGZ1bmN0aW9uIF9yZWFkT2xtQWNjb3VudENvb2tpZXMoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBwYXJ0cyA9IFN0cmluZyhkb2N1bWVudC5jb29raWUgfHwgJycpLnNwbGl0KCc7Jyk7CiAgICAgIGxldCBkaXNwbGF5ID0gJyc7CiAgICAgIGZvciAoY29uc3QgcGFydCBvZiBwYXJ0cykgewogICAgICAgIGNvbnN0IGVxID0gcGFydC5pbmRleE9mKCc9Jyk7CiAgICAgICAgaWYgKGVxIDwgMCkgY29udGludWU7CiAgICAgICAgY29uc3QgY25hbWUgPSBwYXJ0LnNsaWNlKDAsIGVxKS50cmltKCkudG9Mb3dlckNhc2UoKTsKICAgICAgICBpZiAoIS91c2VyfGFjY291bnR8cHJvZmlsZXxtZW1iZXJ8YXV0aHxvbG0vLnRlc3QoY25hbWUpKSBjb250aW51ZTsKICAgICAgICBpZiAoL2NzcmZ8eHNyZnx0b2tlbnxzZXNzaW9ufHJlbWVtYmVyfHRoZW1lfGdhX3xjZl98dGxfLy50ZXN0KGNuYW1lKSkgY29udGludWU7CiAgICAgICAgY29uc3QgcmF3ID0gZGVjb2RlVVJJQ29tcG9uZW50KHBhcnQuc2xpY2UoZXEgKyAxKS50cmltKCkpOwogICAgICAgIGxldCBvYmogPSBudWxsOwogICAgICAgIHRyeSB7IG9iaiA9IEpTT04ucGFyc2UocmF3KTsgfSBjYXRjaCAoXykgeyBvYmogPSBudWxsOyB9CiAgICAgICAgaWYgKG9iaikgewogICAgICAgICAgY29uc3QgdiA9IF9hY2NvdW50RnJvbU9iamVjdChvYmopOwogICAgICAgICAgaWYgKHYpIHJldHVybiB2OwogICAgICAgICAgY29uc3QgZHYgPSBfbm9ybU9sbU5hbWUob2JqLm5hbWUgfHwgb2JqLmZ1bGxfbmFtZSB8fCBvYmoubmlja25hbWUgfHwgb2JqLmRpc3BsYXlfbmFtZSk7CiAgICAgICAgICBpZiAoZHYgJiYgIWRpc3BsYXkgJiYgIV9pc1NjaG9vbE9yTWVudUxhYmVsKGR2KSkgZGlzcGxheSA9IGR2OwogICAgICAgIH0KICAgICAgICBjb25zdCBkaXJlY3QgPSBfbm9ybU9sbU5hbWUocmF3LnJlcGxhY2UoL15bIiddfFsiJ10kL2csICcnKSk7CiAgICAgICAgaWYgKF9sb29rc0FjY291bnRMb2dpbihkaXJlY3QpKSByZXR1cm4gZGlyZWN0OwogICAgICB9CiAgICAgIHJldHVybiBkaXNwbGF5OwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gJyc7IH0KICB9CiAgZnVuY3Rpb24gX3JlYWRPbG1Eb21BY2NvdW50KCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgcm9vdHMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdoZWFkZXIsIG5hdiwgW2NsYXNzKj0icG9wb3ZlciJdLCBbY2xhc3MqPSJkcm9wZG93biJdLCBbY2xhc3MqPSJtZW51Il0sIFtjbGFzcyo9InVzZXIiXSwgW2NsYXNzKj0iYWNjb3VudCJdJyk7CiAgICAgIGxldCBmYWxsYmFjayA9ICcnOwogICAgICBmb3IgKGNvbnN0IHJvb3Qgb2Ygcm9vdHMpIHsKICAgICAgICBjb25zdCBub2RlcyA9IHJvb3QucXVlcnlTZWxlY3RvckFsbCgnKicpOwogICAgICAgIGZvciAoY29uc3QgZWwgb2Ygbm9kZXMpIHsKICAgICAgICAgIGlmIChlbC5jaGlsZHJlbiAmJiBlbC5jaGlsZHJlbi5sZW5ndGgpIGNvbnRpbnVlOwogICAgICAgICAgY29uc3QgdiA9IF9ub3JtT2xtTmFtZShlbC50ZXh0Q29udGVudCB8fCBlbC5nZXRBdHRyaWJ1dGUoJ2FyaWEtbGFiZWwnKSB8fCBlbC52YWx1ZSB8fCAnJyk7CiAgICAgICAgICBpZiAoIXYgfHwgdi5sZW5ndGggPCAyIHx8IHYubGVuZ3RoID4gOTAgfHwgX2lzU2Nob29sT3JNZW51TGFiZWwodikpIGNvbnRpbnVlOwogICAgICAgICAgaWYgKF9sb29rc0FjY291bnRMb2dpbih2KSkgcmV0dXJuIHY7CiAgICAgICAgICBpZiAoIWZhbGxiYWNrICYmIC9bQS1aw4At4bu5XVthLXrDoC3hu7ldKyg/OlxzK1tBLVrDgC3hu7ldW2EtesOgLeG7uV0rKSsvLnRlc3QodikpIGZhbGxiYWNrID0gdjsKICAgICAgICB9CiAgICAgIH0KICAgICAgcmV0dXJuIGZhbGxiYWNrOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gJyc7IH0KICB9CiAgYXN5bmMgZnVuY3Rpb24gX2ZldGNoTGl2ZU9sbVVzZXIoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBwYXRocyA9IFsKICAgICAgICAnL2FwaS91c2VyL21lJywgJy9hcGkvdXNlcnMvbWUnLCAnL2FwaS9tZScsICcvYXBpL3YxL21lJywgJy9hcGkvYWNjb3VudC9tZScsCiAgICAgICAgJy9hcGkvYWNjb3VudC9pbmZvJywgJy9hcGkvcHJvZmlsZScsICcvYXBpL3VzZXIvcHJvZmlsZScsICcvYXBpL21lL3Byb2ZpbGUnLAogICAgICAgICcvYXBpL3N0dWRlbnRzL21lJywgJy9hcGkvc3R1ZGVudC9tZScsICcvdGFpLWtob2FuL3Rob25nLXRpbicsICcvdGFpLWtob2FuJywKICAgICAgICAnL3VzZXIvcHJvZmlsZScsICcvaG8tc28nLCAnL3Byb2ZpbGUnCiAgICAgIF07CiAgICAgIGZvciAoY29uc3QgcGF0aCBvZiBwYXRocykgewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCByID0gYXdhaXQgZmV0Y2gocGF0aCwgeyBjcmVkZW50aWFsczogJ2luY2x1ZGUnLCBjYWNoZTogJ25vLXN0b3JlJywgaGVhZGVyczogeyAnQWNjZXB0JzogJ2FwcGxpY2F0aW9uL2pzb24sIHRleHQvaHRtbDtxPTAuOScgfSB9KTsKICAgICAgICAgIGlmICghciB8fCAhci5vaykgY29udGludWU7CiAgICAgICAgICBjb25zdCB0ZXh0ID0gYXdhaXQgci50ZXh0KCk7CiAgICAgICAgICBpZiAoIXRleHQpIGNvbnRpbnVlOwogICAgICAgICAgbGV0IGogPSBudWxsOwogICAgICAgICAgdHJ5IHsgaiA9IEpTT04ucGFyc2UodGV4dCk7IH0gY2F0Y2ggKF8pIHsgaiA9IG51bGw7IH0KICAgICAgICAgIGZvciAoY29uc3QgbyBvZiBbaiwgaiAmJiBqLnVzZXIsIGogJiYgai5kYXRhLCBqICYmIGouZGF0YSAmJiBqLmRhdGEudXNlciwgaiAmJiBqLnByb2ZpbGUsIGogJiYgai5yZXN1bHRdKSB7CiAgICAgICAgICAgIGNvbnN0IHYgPSBfYWNjb3VudEZyb21PYmplY3Qobyk7CiAgICAgICAgICAgIGlmICh2KSByZXR1cm4gdjsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IG0gPSB0ZXh0Lm1hdGNoKC8oPzp1c2VybmFtZXxhY2NvdW50fGxvZ2lufHVzZXJfbmFtZXxhY2NvdW50X25hbWUpIj9ccypbOj1dXHMqIihbXiJcbl17Myw4MH0pIi9pKTsKICAgICAgICAgIGlmIChtICYmIF9sb29rc0FjY291bnRMb2dpbihtWzFdKSkgcmV0dXJuIG1bMV07CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnJzsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX3JlZnJlc2hMaXZlT2xtVXNlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IG4gPSBhd2FpdCBfZmV0Y2hMaXZlT2xtVXNlcigpOwogICAgICBpZiAobiAmJiBuICE9PSAnS2hvbmdYYWNEaW5oJykgX2xpdmVPbG1DYWNoZSA9IHsgbmFtZTogbiwgYXQ6IERhdGUubm93KCkgfTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGdldE9sbVVzZXJuYW1lKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgdWkgPSBnZXRVc2VySW5mbygpOwogICAgICBjb25zdCBmcm9tVXNlckluZm8gPSBfYWNjb3VudEZyb21PYmplY3QodWkpOwogICAgICBpZiAoZnJvbVVzZXJJbmZvKSByZXR1cm4gZnJvbVVzZXJJbmZvOwogICAgICBjb25zdCBjayA9IF9yZWFkT2xtQWNjb3VudENvb2tpZXMoKTsKICAgICAgaWYgKGNrKSByZXR1cm4gY2s7CiAgICAgIGlmICh1aSkgewogICAgICAgIGNvbnN0IGR2ID0gX25vcm1PbG1OYW1lKHVpLm5hbWUgfHwgdWkuZnVsbF9uYW1lIHx8IHVpLmZ1bGxuYW1lIHx8IHVpLm5pY2tuYW1lIHx8IHVpLmRpc3BsYXlfbmFtZSk7CiAgICAgICAgaWYgKGR2ICYmICFfaXNTY2hvb2xPck1lbnVMYWJlbChkdikpIHJldHVybiBkdjsKICAgICAgfQogICAgICBjb25zdCBwYyA9IHdpbmRvdy5wX2NvbmZpZyB8fCB7fTsKICAgICAgY29uc3QgcHYgPSBfYWNjb3VudEZyb21PYmplY3QocGMpIHx8IF9ub3JtT2xtTmFtZShwYy51c2VybmFtZSB8fCBwYy5uYW1lIHx8IHBjLmZ1bGxfbmFtZSk7CiAgICAgIGlmIChwdiAmJiAhX2lzU2Nob29sT3JNZW51TGFiZWwocHYpKSByZXR1cm4gcHY7CiAgICAgIGNvbnN0IGRvbSA9IF9yZWFkT2xtRG9tQWNjb3VudCgpOwogICAgICBpZiAoZG9tKSByZXR1cm4gZG9tOwogICAgICB0cnkgewogICAgICAgIGNvbnN0IGxzID0gbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ29sbV91c2VyJykgfHwgbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ3VzZXJuYW1lJykgfHwgbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ3VzZXJfbmFtZScpOwogICAgICAgIGNvbnN0IGx2ID0gX25vcm1PbG1OYW1lKGxzKTsKICAgICAgICBpZiAobHYgJiYgIV9pc1NjaG9vbE9yTWVudUxhYmVsKGx2KSkgcmV0dXJuIGx2OwogICAgICB9IGNhdGNoIChfKSB7fQogICAgICBpZiAoX2xpdmVPbG1DYWNoZS5uYW1lICYmIERhdGUubm93KCkgLSBfbGl2ZU9sbUNhY2hlLmF0IDwgMzBlMykgcmV0dXJuIF9saXZlT2xtQ2FjaGUubmFtZTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJ0tob25nWGFjRGluaCc7CiAgfQogIGxldCBfaHdpZE1lbW8gPSBudWxsOyAKICBmdW5jdGlvbiBnZXRIV0lEKCkgewogICAgaWYgKF9od2lkTWVtbykgcmV0dXJuIF9od2lkTWVtbzsKICAgIGNvbnN0IHVhID0gbmF2aWdhdG9yLnVzZXJBZ2VudCArIG5hdmlnYXRvci5sYW5ndWFnZSArIHNjcmVlbi53aWR0aCArIHNjcmVlbi5oZWlnaHQ7CiAgICBsZXQgaGFzaCA9IDUzODE7CiAgICBmb3IgKGxldCBpID0gMDsgaSA8IHVhLmxlbmd0aDsgaSsrKSBoYXNoID0gKGhhc2ggPDwgNSkgKyBoYXNoIF4gdWEuY2hhckNvZGVBdChpKTsKICAgIF9od2lkTWVtbyA9ICdIVycgKyBNYXRoLmFicyhoYXNoKS50b1N0cmluZygxNikudG9VcHBlckNhc2UoKS5wYWRTdGFydCg4LCAnMCcpOwogICAgcmV0dXJuIF9od2lkTWVtbzsKICB9CiAgZnVuY3Rpb24gcmlwSWRGcm9tVXJsKCkgewogICAgY29uc3QgbSA9IHdpbmRvdy5sb2NhdGlvbi5wYXRobmFtZS5tYXRjaCgvLShcZCspKD86XD98XC98JCkvKTsKICAgIHJldHVybiBtID8gbVsxXSA6IG51bGw7CiAgfQogIGZ1bmN0aW9uIGRldGVjdFVzZXJJRCgpIHsKICAgIGNvbnN0IHVpID0gZ2V0VXNlckluZm8oKTsKICAgIHJldHVybiBTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCAodWkgPyB1aS5faWQgfHwgdWkuaWQgOiBudWxsKSB8fCB3aW5kb3c/LnBfY29uZmlnPy5pZF91c2VyIHx8IG51bGw7CiAgfQogIGZ1bmN0aW9uIGRldGVjdFNjaG9vbElEKGRhdGEpIHsKICAgIHJldHVybiBkYXRhPy5pZF9zY2hvb2wgfHwgd2luZG93Py5wX2NvbmZpZz8uc2Nob29sX2lkIHx8IGdldFVzZXJJbmZvKCk/LmlkX3NjaG9vbCB8fCBudWxsOwogIH0KICBmdW5jdGlvbiBkZXRlY3RHcm91cElEKCkgewogICAgY29uc3QgbSA9IHdpbmRvdy5sb2NhdGlvbi5ocmVmLm1hdGNoKC9cL2xvcFwvW14vXStcLihcZCspLyk7CiAgICByZXR1cm4gbSAmJiBtWzFdID8gbVsxXSA6IG51bGw7CiAgfQogIGZ1bmN0aW9uIGZvcmNlR2V0TWV0YSgpIHsKICAgIGNvbnN0IHVpID0gZ2V0VXNlckluZm8oKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX3VzZXIpIFNFU1NJT04ubWV0YS5pZF91c2VyID0gdWkgJiYgKHVpLl9pZCB8fCB1aS5pZCkgfHwgd2luZG93Py5wX2NvbmZpZz8uaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX2NhdGUpIFNFU1NJT04ubWV0YS5pZF9jYXRlID0gd2luZG93Py5wX2NvbmZpZz8uaWRfY2F0ZSB8fCB3aW5kb3c/LnBfY29uZmlnPy5pZF9leGFtIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpZF9jYXRlJykgfHwgbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lkX2V4YW0nKSB8fCByaXBJZEZyb21VcmwoKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUpIFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlID0gbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lfYycpIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpZF9jb3Vyc2V3YXJlJykgfHwgU0VTU0lPTi5tZXRhLmlkX2NhdGU7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF9zY2hvb2wpIFNFU1NJT04ubWV0YS5pZF9zY2hvb2wgPSB1aSAmJiB1aS5pZF9zY2hvb2wgfHwgd2luZG93Py5wX2NvbmZpZz8uc2Nob29sX2lkIHx8IG51bGw7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5jc3JmX3Rva2VuKSB7CiAgICAgIGNvbnN0IG0gPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCdtZXRhW25hbWU9ImNzcmYtdG9rZW4iXScpOwogICAgICBTRVNTSU9OLm1ldGEuY3NyZl90b2tlbiA9IG0gPyBtLmdldEF0dHJpYnV0ZSgnY29udGVudCcpIDogd2luZG93LmNzcmZfdG9rZW4gfHwgJyc7CiAgICB9CiAgICBpZiAoIVNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUpIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPSBkZXRlY3RTdWJqZWN0TmFtZSgpOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUpIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA9IGRldGVjdEV4ZXJjaXNlVGl0bGUoKTsKICB9CiAgY29uc3QgS05PV05fU1VCSkVDVFMgPSBbCiAgICAnxJDhu4thIGzDrScsICfEkOG7i2EgbMO9JywgJ1Rp4bq/bmcgQW5oJywgJ1Rvw6FuJywgJ05n4buvIHbEg24nLCAnVsSDbicsICdW4bqtdCBsw60nLCAnVuG6rXQgbMO9JywKICAgICdIw7NhIGjhu41jJywgJ0hvw6EgaOG7jWMnLCAnU2luaCBo4buNYycsICdM4buLY2ggc+G7rScsICdHacOhbyBk4bulYyBjw7RuZyBkw6JuJywgJ0dEQ0QnLAogICAgJ1RpbiBo4buNYycsICdDw7RuZyBuZ2jhu4cnLCAnw4JtIG5o4bqhYycsICdN4bu5IHRodeG6rXQnLCAnVGjhu4MgZOG7pWMnLCAnS2hvYSBo4buNYyB04buxIG5oacOqbicsCiAgICAnVGnhur9uZyBWaeG7h3QnLCAnVOG7sSBuaGnDqm4gdsOgIHjDoyBo4buZaScsICdM4buLY2ggc+G7rSB2w6AgxJDhu4thIGzDrScsICfEkOG6oW8gxJHhu6ljJywKICAgICdQaMOybmcgdGjhu6cgdsOgIGFuIG5pbmggcXXhu5FjIHBow7JuZycKICBdOwogIGZ1bmN0aW9uIF9ub3JtVGV4dChzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgfHwgJycpLnRvTG93ZXJDYXNlKCkKICAgICAgLm5vcm1hbGl6ZSgnTkZEJykucmVwbGFjZSgvW1x1MDMwMC1cdTAzNmZdL2csICcnKQogICAgICAucmVwbGFjZSgvxJEvZywgJ2QnKS5yZXBsYWNlKC9bXmEtejAtOVxzXS9nLCAnICcpLnJlcGxhY2UoL1xzKy9nLCAnICcpLnRyaW0oKTsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0U3ViamVjdE5hbWUoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBwYyA9IHdpbmRvdy5wX2NvbmZpZyB8fCB7fTsKICAgICAgY29uc3QgY2FuZCA9IFtwYy5zdWJqZWN0X25hbWUsIHBjLnN1YmplY3QsIHBjLmNhdGVfbmFtZSwgcGMuY2F0ZV90aXRsZSwgcGMuc3ViamVjdF9jb2RlLCBwYy5uYW1lXTsKICAgICAgZm9yIChjb25zdCBjIG9mIGNhbmQpIHsKICAgICAgICBjb25zdCB2ID0gKGMgPT0gbnVsbCA/ICcnIDogU3RyaW5nKGMpKS50cmltKCk7CiAgICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPD0gODApIHJldHVybiB2OwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3Qgc2VsID0gWydbY2xhc3MqPSJzdWJqZWN0LW5hbWUiXScsICdbY2xhc3MqPSJzdWJqZWN0TmFtZSJdJywgJ1tjbGFzcyo9ImNhdGUtbmFtZSJdJywgJ1tjbGFzcyo9ImNhdGVOYW1lIl0nLCAnLmJhZGdlLXN1YmplY3QnLCAnLnRhZy1zdWJqZWN0JywgJ1tjbGFzcyo9ImJhZGdlLWNhdGUiXScsICdbY2xhc3MqPSJwaWxsLXN1YmplY3QiXScsICdbY2xhc3MqPSJ0YWctY2F0ZSJdJ107CiAgICAgIGZvciAoY29uc3QgcyBvZiBzZWwpIHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3Iocyk7CiAgICAgICAgaWYgKGVsKSB7CiAgICAgICAgICBjb25zdCB2ID0gKGVsLnRleHRDb250ZW50IHx8ICcnKS50cmltKCkucmVwbGFjZSgvXHMrL2csICcgJyk7CiAgICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA8PSA2MCkgcmV0dXJuIHY7CiAgICAgICAgfQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3Qgbm9kZXMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdoMSxoMixoMyxoNCwudGl0bGUsLmV4YW0tdGl0bGUsLnByYWN0aWNlLXRpdGxlLC5leGVyY2lzZS10aXRsZSwubGVzc29uLXRpdGxlLFtjbGFzcyo9ImJhZGdlIl0sW2NsYXNzKj0iY2hpcCJdLFtjbGFzcyo9InRhZyJdJyk7CiAgICAgIGNvbnN0IGhheSA9IFtdOwogICAgICBub2Rlcy5mb3JFYWNoKG4gPT4geyBjb25zdCB0ID0gKG4udGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKTsgaWYgKHQgJiYgdC5sZW5ndGggPCAxMjApIGhheS5wdXNoKHQpOyB9KTsKICAgICAgaGF5LnB1c2goZG9jdW1lbnQudGl0bGUgfHwgJycpOwogICAgICBmb3IgKGNvbnN0IHN1Ymogb2YgS05PV05fU1VCSkVDVFMpIHsKICAgICAgICBjb25zdCBrID0gX25vcm1UZXh0KHN1YmopOwogICAgICAgIGlmICghaykgY29udGludWU7CiAgICAgICAgZm9yIChjb25zdCB0IG9mIGhheSkgeyBpZiAoX25vcm1UZXh0KHQpLmluY2x1ZGVzKGspKSByZXR1cm4gc3ViajsgfQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuICcnOwogIH0KICBmdW5jdGlvbiBkZXRlY3RFeGVyY2lzZVRpdGxlKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcGMgPSB3aW5kb3cucF9jb25maWcgfHwge307CiAgICAgIGNvbnN0IGNhbmQgPSBbcGMudGl0bGUsIHBjLmV4ZXJjaXNlX3RpdGxlLCBwYy5leGFtX25hbWUsIHBjLmV4ZXJjaXNlX25hbWUsIHBjLnRlc3RfdGl0bGUsIHBjLmNvdXJzZXdhcmVfdGl0bGUsIHBjLm5hbWVdOwogICAgICBmb3IgKGNvbnN0IGMgb2YgY2FuZCkgewogICAgICAgIGNvbnN0IHYgPSAoYyA9PSBudWxsID8gJycgOiBTdHJpbmcoYykpLnRyaW0oKTsKICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA8PSAzMDApIHJldHVybiB2OwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3Qgbm9kZXMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdoMSwuZXhhbS10aXRsZSwucHJhY3RpY2UtdGl0bGUsLmV4ZXJjaXNlLXRpdGxlLC5sZXNzb24tdGl0bGUsLmNhcmQtdGl0bGUsW2NsYXNzKj0idGl0bGUtbWFpbiJdLFtjbGFzcyo9Imxlc3Nvbi1uYW1lIl0nKTsKICAgICAgbGV0IGJlc3QgPSAnJzsKICAgICAgbm9kZXMuZm9yRWFjaChuID0+IHsgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCkucmVwbGFjZSgvXHMrL2csICcgJyk7IGlmICh0ICYmIHQubGVuZ3RoID4gYmVzdC5sZW5ndGggJiYgdC5sZW5ndGggPD0gMzAwKSBiZXN0ID0gdDsgfSk7CiAgICAgIGlmIChiZXN0KSByZXR1cm4gYmVzdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBsZXQgbGFzdCA9ICcnOwogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdbY2xhc3MqPSJicmVhZGNydW1iIl0gYSxbY2xhc3MqPSJjcnVtYiJdIGEsLmJyZWFkY3J1bWIgYSxuYXYgYScpLmZvckVhY2goYSA9PiB7IGNvbnN0IHQgPSAoYS50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpOyBpZiAodCkgbGFzdCA9IHQ7IH0pOwogICAgICBpZiAobGFzdCAmJiBsYXN0Lmxlbmd0aCA8PSAzMDApIHJldHVybiBsYXN0OwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGxldCB0ID0gKGRvY3VtZW50LnRpdGxlIHx8ICcnKS5yZXBsYWNlKC9bLXzigJNdXHMqKE9MTXxvbG0pKFwuVk58XC52bik/LiokL2ksICcnKS5yZXBsYWNlKC9eXHMqxJDEg25nIG5o4bqtcC4qJC9pLCAnJykudHJpbSgpOwogICAgICBpZiAodCAmJiB0Lmxlbmd0aCA8PSAzMDApIHJldHVybiB0OwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnJzsKICB9CiAgZnVuY3Rpb24gaXNFeGVyY2lzZVBhZ2UoKSB7CiAgICB0cnkgewogICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zICYmIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSByZXR1cm4gdHJ1ZTsKICAgICAgY29uc3QgcCA9IGxvY2F0aW9uLnBhdGhuYW1lIHx8ICcnOwogICAgICBjb25zdCBxID0gbG9jYXRpb24uc2VhcmNoIHx8ICcnOwogICAgICBpZiAoL15cLyhob2MtYmFpfGJhaS10YXAtZHVvYy1naWFvfGxvcC1ob2MtY3VhLXRvaXxob21lfGRhc2hib2FyZHxwcm9maWxlfGNhLW5oYW58a2hvYS1ob2N8YmFpLXRhcCkoXC98XD98JCkvaS50ZXN0KHApKSByZXR1cm4gZmFsc2U7CiAgICAgIGlmICgvaWRfZXhhbT18aWRfZXhlcmNpc2U9fGlkX2NvdXJzZXdhcmU9L2kudGVzdChxKSkgcmV0dXJuIHRydWU7CiAgICAgIGlmICgvXC8oZXhlcmNpc2V8bHV5ZW4tdGFwfGtpZW0tdHJhfHF1aXp8bGVzc29ufGNvdXJzZXdhcmV8aG9tZXdvcmt8YmFpLWxhbXxsYW0tYmFpfGxhbS1iYWktdGFwfG5vcC1iYWkpKFwvfFw/fCQpL2kudGVzdChwKSkgcmV0dXJuIHRydWU7CiAgICAgIGlmIChkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCd0ZXh0YXJlYVtkYXRhLWFjY2VwdF0sLnRpbWUtY291bnRkb3duLCNzdWJtaXQtdGVzdCxbZGF0YS1xdWVzdGlvbi1pZF0sW2NsYXNzKj0icXVlc3Rpb24taXRlbSJdLC5xdWVzdGlvbi1saXN0IC5xLWl0ZW0sW2NsYXNzKj0iZXhhbS1ib2R5Il0sW2NsYXNzKj0icXVlc3Rpb24tY29udGVudCJdJykpIHJldHVybiB0cnVlOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBmdW5jdGlvbiByZWZyZXNoU3ViamVjdFRpdGxlVUkoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBzZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdWJqZWN0LW5hbWUnKTsKICAgICAgY29uc3QgdGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZXhlcmNpc2UtdGl0bGUnKTsKICAgICAgaWYgKHNlKSBzZS50ZXh0Q29udGVudCA9IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJ+KAlCc7CiAgICAgIGlmICh0ZSkgdGUudGV4dENvbnRlbnQgPSBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJ+KAlCc7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBjb25zdCBfdGxMb2dTZWVuQXJyID0gW107CiAgY29uc3QgX3RsTG9nU2VlblNldCA9IG5ldyBTZXQoKTsKICBmdW5jdGlvbiBfdGxMb2dBbGxvd2VkKG1zZywgdHlwZSkgewogICAgY29uc3QgbSA9IFN0cmluZyhtc2cgPT0gbnVsbCA/ICcnIDogbXNnKTsKICAgIGNvbnN0IGxvdyA9IG0udG9Mb3dlckNhc2UoKTsKICAgIGlmICh0eXBlID09PSAnd2FybicpIHJldHVybiBmYWxzZTsKICAgIGlmICh0eXBlID09PSAnZXJyJykgcmV0dXJuIC9zZXJ2ZXJ8Z2nhuqNpIG3Do3xnaWFpIG1hfGRlY29kZXx04burIGNo4buRaXx0dSBjaG9pfGh0dHB8a+G6v3QgbuG7kWl8a2V0IG5vaXxt4bqhbmcgeeG6v3V8bWFuZyB5ZXV8bOG7l2kga+G6v3QvaS50ZXN0KGxvdyk7CiAgICBpZiAodHlwZSA9PT0gJ29rJykgewogICAgICBpZiAoL2tleSBwcmVtaXVtfG3hu58ga2hvw6F8bW8ga2hvYXx04bqldCBj4bqjIHTDrW5oIG7Eg25nL2kudGVzdChsb3cpKSByZXR1cm4gdHJ1ZTsKICAgICAgaWYgKC/EkcOhcCDDoW58ZGFwIGFufGPDonUgaOG7j2l8Y2F1IGhvaXxnaeG6o2kgbcOjfGdpYWkgbWF8c2VydmVyIMSRw6MgZ2nhuqNpfGtobyBzZXJ2ZXJ8ZOG7sW5nIC4qY8OidS9pLnRlc3QobG93KSkgcmV0dXJuIHRydWU7CiAgICAgIHJldHVybiBmYWxzZTsKICAgIH0KICAgIGlmICh0eXBlID09PSAnaW5mbycpIHsKICAgICAgcmV0dXJuIC/EkcOhcCDDoW58ZGFwIGFufGPDonV8Y2F1fGdp4bqjaSBtw6N8Z2lhaSBtYXxzZXJ2ZXIgxJHDoyBnaeG6o2l8a2hvIHNlcnZlci9pLnRlc3QobG93KTsKICAgIH0KICAgIHJldHVybiBmYWxzZTsKICB9CiAgZnVuY3Rpb24gYWRkTG9nKG1zZywgdHlwZSkgewogICAgdHlwZSA9IHR5cGUgfHwgJyc7CiAgICBpZiAoIV90bExvZ0FsbG93ZWQobXNnLCB0eXBlKSkgcmV0dXJuOwogICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvZ2JveCcpOwogICAgaWYgKCFib3gpIHJldHVybjsKICAgIGxldCBjbHMgPSB0eXBlOwogICAgaWYgKChjbHMgPT09ICdvaycgfHwgY2xzID09PSAnaW5mbycpICYmIC/EkcOhcCDDoW58ZGFwIGFufGPDonV8Y2F1fGdp4bqjaXxnaWFpL2kudGVzdChTdHJpbmcobXNnIHx8ICcnKS50b0xvd2VyQ2FzZSgpKSkgY2xzID0gJ2Fucyc7CiAgICB0cnkgewogICAgICBjb25zdCBfbG9nS2V5ID0gY2xzICsgJ3wnICsgU3RyaW5nKG1zZyA9PSBudWxsID8gJycgOiBtc2cpOwogICAgICBpZiAoX3RsTG9nU2VlblNldC5oYXMoX2xvZ0tleSkpIHJldHVybjsKICAgICAgX3RsTG9nU2VlblNldC5hZGQoX2xvZ0tleSk7CiAgICAgIF90bExvZ1NlZW5BcnIucHVzaChfbG9nS2V5KTsKICAgICAgaWYgKF90bExvZ1NlZW5BcnIubGVuZ3RoID4gMTIwKSBfdGxMb2dTZWVuU2V0LmRlbGV0ZShfdGxMb2dTZWVuQXJyLnNoaWZ0KCkpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIGQuY2xhc3NOYW1lID0gJ3RsLWxvZyAnICsgY2xzOwogICAgY29uc3QgdGltZSA9IChuZXcgRGF0ZSkudG9Mb2NhbGVUaW1lU3RyaW5nKCd2aS1WTicsIHsgaG91cjogJzItZGlnaXQnLCBtaW51dGU6ICcyLWRpZ2l0Jywgc2Vjb25kOiAnMi1kaWdpdCcgfSk7CiAgICBkLnRleHRDb250ZW50ID0gJ1snICsgdGltZSArICddICcgKyBTdHJpbmcobXNnID09IG51bGwgPyAnJyA6IG1zZyk7CiAgICBib3guYXBwZW5kQ2hpbGQoZCk7CiAgICB0cnkgewogICAgICBjb25zdCBub2RlcyA9IGJveC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtbG9nJyk7CiAgICAgIGlmIChub2Rlcy5sZW5ndGggPiA2MCkgZm9yIChsZXQgayA9IDA7IGsgPCBub2Rlcy5sZW5ndGggLSA2MDsgaysrKSBub2Rlc1trXS5yZW1vdmUoKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBib3guc2Nyb2xsVG9wID0gYm94LnNjcm9sbEhlaWdodDsKICB9CiAgd2luZG93LmFkZExvZyA9IGFkZExvZzsKICBmdW5jdGlvbiBzaG93Tm90aWZ5Q2FyZCh0aXRsZSwgbGluZXMpIHsKICAgIHRyeSB7CiAgICAgIHZhciBvbGQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbm90aWZ5LWNhcmQnKTsKICAgICAgaWYgKG9sZCkgb2xkLnJlbW92ZSgpOwogICAgICB2YXIgY2FyZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBjYXJkLmlkID0gJ3RsLW5vdGlmeS1jYXJkJzsKICAgICAgY2FyZC5zdHlsZS5jc3NUZXh0ID0gJ3Bvc2l0aW9uOmZpeGVkO3RvcDoxNHB4O3JpZ2h0OjEycHg7ei1pbmRleDoyMTQ3NDgzNjQ3O21heC13aWR0aDozMDBweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC45Nyk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDEyNCwxMDgsMjQwLDAuMzUpO2JvcmRlci1yYWRpdXM6MTRweDtib3gtc2hhZG93OjAgMTJweCA0MHB4IHJnYmEoODAsNzAsMTgwLDAuMjUpO3BhZGRpbmc6MTJweCAxNHB4O2ZvbnQtZmFtaWx5OlJhamRoYW5pLHN5c3RlbS11aSxzYW5zLXNlcmlmOyc7CiAgICAgIHZhciBoZWFkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGhlYWQuc3R5bGUuY3NzVGV4dCA9ICdkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7bWFyZ2luLWJvdHRvbTo2cHg7JzsKICAgICAgdmFyIGRvdCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3NwYW4nKTsgZG90LnRleHRDb250ZW50ID0gJ+KchSc7CiAgICAgIHZhciB0ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYicpOwogICAgICB0LnRleHRDb250ZW50ID0gdGl0bGUgfHwgJ1N1Y2Nlc3MnOwogICAgICB0LnN0eWxlLmNzc1RleHQgPSAnZm9udC1zaXplOjEzcHg7Y29sb3I6IzZkNWNlMDtsZXR0ZXItc3BhY2luZzouM3B4Oyc7CiAgICAgIHZhciBjbG9zZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3NwYW4nKTsKICAgICAgY2xvc2UudGV4dENvbnRlbnQgPSAn4pyVJzsKICAgICAgY2xvc2Uuc3R5bGUuY3NzVGV4dCA9ICdtYXJnaW4tbGVmdDphdXRvO2N1cnNvcjpwb2ludGVyO2NvbG9yOiM5YWEwYzg7Zm9udC1zaXplOjEzcHg7cGFkZGluZzowIDRweDsnOwogICAgICBjbG9zZS5vbmNsaWNrID0gZnVuY3Rpb24gKCkgeyBjYXJkLnJlbW92ZSgpOyB9OwogICAgICBoZWFkLmFwcGVuZENoaWxkKGRvdCk7IGhlYWQuYXBwZW5kQ2hpbGQodCk7IGhlYWQuYXBwZW5kQ2hpbGQoY2xvc2UpOwogICAgICBjYXJkLmFwcGVuZENoaWxkKGhlYWQpOwogICAgICAobGluZXMgfHwgW10pLmZvckVhY2goZnVuY3Rpb24gKGxuLCBpZHgpIHsKICAgICAgICB2YXIgcm93ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgcm93LnN0eWxlLmNzc1RleHQgPSAnZm9udC1zaXplOjExLjVweDtjb2xvcjojNGE0Zjc4O2xpbmUtaGVpZ2h0OjEuNTU7bWFyZ2luLXRvcDoycHg7JzsKICAgICAgICByb3cudGV4dENvbnRlbnQgPSAoaWR4ICsgMSkgKyAnLiAnICsgbG47CiAgICAgICAgY2FyZC5hcHBlbmRDaGlsZChyb3cpOwogICAgICB9KTsKICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChjYXJkKTsKICAgICAgc2V0VGltZW91dChmdW5jdGlvbiAoKSB7IGlmIChjYXJkLnBhcmVudE5vZGUpIGNhcmQucmVtb3ZlKCk7IH0sIDcwMDApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgbGV0IF9tYWluU3VjY2Vzc1Nob3duID0gZmFsc2U7CiAgZnVuY3Rpb24gc2hvd01haW5TdWNjZXNzT25jZSgpIHsKICAgIHRyeSB7CiAgICAgIGlmIChfbWFpblN1Y2Nlc3NTaG93biB8fCBfc0xTLmdldChMU19NQUlOX09LKSkgcmV0dXJuOwogICAgICBfbWFpblN1Y2Nlc3NTaG93biA9IHRydWU7CiAgICAgIHRyeSB7IF9zTFMuc2V0KExTX01BSU5fT0ssICcxJyk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIHNldFRpbWVvdXQoZnVuY3Rpb24gKCkgewogICAgICAgIHRyeSB7IGNvbnN0IGxvYWRpbmcgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc2hlbGwtY2hpcCcpOyBpZiAobG9hZGluZykgbG9hZGluZy5yZW1vdmUoKTsgfSBjYXRjaCAoXykge30KICAgICAgICBjb25zdCBvbGQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbWFpbi1zdWNjZXNzLWNoaXAnKTsKICAgICAgICBpZiAob2xkKSBvbGQucmVtb3ZlKCk7CiAgICAgICAgY29uc3QgY2hpcCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIGNoaXAuaWQgPSAndGwtbWFpbi1zdWNjZXNzLWNoaXAnOwogICAgICAgIGNoaXAudGV4dENvbnRlbnQgPSAnTWFpbiBTdWNjZXNzJzsKICAgICAgICBjaGlwLnN0eWxlLmNzc1RleHQgPSAncG9zaXRpb246Zml4ZWQ7Ym90dG9tOjE0cHg7bGVmdDo1MCU7dHJhbnNmb3JtOnRyYW5zbGF0ZVgoLTUwJSk7ei1pbmRleDoyMTQ3NDgzNjQ1O2JhY2tncm91bmQ6cmdiYSgyNTUsMjU1LDI1NSwwLjk1KTtjb2xvcjojNmQ1Y2UwO2ZvbnQtc2l6ZToxMnB4O2ZvbnQtd2VpZ2h0OjYwMDtwYWRkaW5nOjhweCAxNHB4O2JvcmRlci1yYWRpdXM6MjBweDtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMTI0LDEwOCwyNDAsMC4zNSk7Ym94LXNoYWRvdzowIDZweCAyMHB4IHJnYmEoMTA5LDkyLDIyNCwwLjE4KTttYXgtd2lkdGg6OTB2dzt0ZXh0LWFsaWduOmNlbnRlcjsnOwogICAgICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQoY2hpcCk7CiAgICAgICAgc2V0VGltZW91dChmdW5jdGlvbiAoKSB7IGlmIChjaGlwLnBhcmVudE5vZGUpIGNoaXAucmVtb3ZlKCk7IH0sIDUwMDApOwogICAgICB9LCAzNTApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgbGV0IF9sb2dvTWVtbyA9IG51bGw7IAogIGZ1bmN0aW9uIF9sc0xvZ29DYWNoZSgpIHsgcmV0dXJuIF9sb2dvTWVtbzsgfQogIGZ1bmN0aW9uIF9sc0xvZ29DYWNoZVNldChvYmopIHsgX2xvZ29NZW1vID0gb2JqOyB9CiAgZnVuY3Rpb24gX2xzTG9nb0NhY2hlRGVsKCkgeyBfbG9nb01lbW8gPSBudWxsOyB9CiAgYXN5bmMgZnVuY3Rpb24gX2xvZ29BZXNLZXkoKSB7CiAgICBjb25zdCBkID0gYXdhaXQgY3J5cHRvLnN1YnRsZS5kaWdlc3QoJ1NIQS0yNTYnLCBuZXcgVGV4dEVuY29kZXIoKS5lbmNvZGUoU3RyaW5nKEFQSV9TRUNSRVQgfHwgJycpICsgJzpnb2Rtb2RlOmxvZ286djEnKSk7CiAgICByZXR1cm4gY3J5cHRvLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGQsIHsgbmFtZTogJ0FFUy1HQ00nIH0sIGZhbHNlLCBbJ2RlY3J5cHQnXSk7CiAgfQogIGZ1bmN0aW9uIF9iNjR1cmxCeXRlcyh4KSB7CiAgICBjb25zdCBiaW4gPSBhdG9iKFN0cmluZyh4IHx8ICcnKS5yZXBsYWNlKC8tL2csICcrJykucmVwbGFjZSgvXy9nLCAnLycpKTsKICAgIGNvbnN0IGEgPSBuZXcgVWludDhBcnJheShiaW4ubGVuZ3RoKTsKICAgIGZvciAodmFyIGkgPSAwOyBpIDwgYmluLmxlbmd0aDsgaSsrKSBhW2ldID0gYmluLmNoYXJDb2RlQXQoaSk7CiAgICByZXR1cm4gYTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2xvZ29EZWMoaikgewogICAgY29uc3Qga2V5ID0gYXdhaXQgX2xvZ29BZXNLZXkoKTsKICAgIGNvbnN0IGl2ID0gX2I2NHVybEJ5dGVzKGouaXYpOwogICAgY29uc3QgY3QgPSBfYjY0dXJsQnl0ZXMoai5jdCk7CiAgICBjb25zdCB0YWcgPSBfYjY0dXJsQnl0ZXMoai50YWcpOwogICAgY29uc3QgY29tYmluZWQgPSBuZXcgVWludDhBcnJheShjdC5sZW5ndGggKyB0YWcubGVuZ3RoKTsKICAgIGNvbWJpbmVkLnNldChjdCk7IGNvbWJpbmVkLnNldCh0YWcsIGN0Lmxlbmd0aCk7CiAgICBjb25zdCBwdCA9IGF3YWl0IGNyeXB0by5zdWJ0bGUuZGVjcnlwdCh7IG5hbWU6ICdBRVMtR0NNJywgaXY6IGl2IH0sIGtleSwgY29tYmluZWQpOwogICAgcmV0dXJuIG5ldyBUZXh0RGVjb2RlcigpLmRlY29kZShwdCk7CiAgfQogIGZ1bmN0aW9uIF9hcHBseUxvZ29Ub0J0bihkYXRhVXJsKSB7CiAgICBjb25zdCBmYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgaWYgKCFmYiB8fCAhZGF0YVVybCkgcmV0dXJuOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZEltYWdlID0gJ3VybCgiJyArIGRhdGFVcmwgKyAnIiknOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZFNpemUgPSAnNzQlIDc0JSc7CiAgICBmYi5zdHlsZS5iYWNrZ3JvdW5kUG9zaXRpb24gPSAnY2VudGVyJzsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRSZXBlYXQgPSAnbm8tcmVwZWF0JzsKICAgIGZiLnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICcjZmZmZmZmJzsKICAgIGZiLnN0eWxlLmNvbG9yID0gJ3RyYW5zcGFyZW50JzsKICAgIGZiLnRleHRDb250ZW50ID0gJyc7CiAgfQogIGZ1bmN0aW9uIF9yZXN0b3JlRGVmYXVsdExvZ29CdG4oKSB7CiAgICBjb25zdCBmYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgaWYgKCFmYikgcmV0dXJuOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZEltYWdlID0gJyc7CiAgICBmYi5zdHlsZS5iYWNrZ3JvdW5kU2l6ZSA9ICcnOwogICAgZmIuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJyc7CiAgICBmYi5zdHlsZS5jb2xvciA9ICcnOwogICAgZmIudGV4dENvbnRlbnQgPSAn4pqhJzsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2xvYWRGbG9hdExvZ28oKSB7CiAgICBsZXQgYmFkVHJhbnNwb3J0ID0gZmFsc2U7CiAgICB0cnkgewogICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgIGNvbnN0IHIgPSBhd2FpdCBmZXRjaChTRVJWRVJfQkFTRSArIHByZWZpeCArICcvbG9nbycsIHsgY3JlZGVudGlhbHM6ICdvbWl0JywgY2FjaGU6ICduby1zdG9yZScgfSk7CiAgICAgIGlmICghciB8fCAhci5vaykgdGhyb3cgbmV3IEVycm9yKCdIVFRQICcgKyAociAmJiByLnN0YXR1cykpOwogICAgICBjb25zdCBqID0gYXdhaXQgci5qc29uKCk7CiAgICAgIGlmIChqICYmIGouc3VjY2VzcyAmJiBqLml2ICYmIGouY3QgJiYgai50YWcpIHsKICAgICAgICBsZXQgZGF0YVVybCA9ICcnOwogICAgICAgIHRyeSB7IGRhdGFVcmwgPSBhd2FpdCBfbG9nb0RlYyhqKTsgfSBjYXRjaCAoXykgeyBiYWRUcmFuc3BvcnQgPSB0cnVlOyB9CiAgICAgICAgaWYgKGJhZFRyYW5zcG9ydCB8fCAhL15kYXRhOmltYWdlXC8vLnRlc3QoZGF0YVVybCkpIHsKICAgICAgICAgIGNvbnN0IGUgPSBuZXcgRXJyb3IoJ2JhZF9sb2dvX3RyYW5zcG9ydCcpOyBlLmJhZFRyYW5zcG9ydCA9IHRydWU7IHRocm93IGU7CiAgICAgICAgfQogICAgICAgIGNvbnN0IG9sZCA9IF9sc0xvZ29DYWNoZSgpOwogICAgICAgIGlmICghb2xkIHx8IG9sZC51cGRhdGVkQXQgIT09IChqLnVwZGF0ZWRBdCB8fCAwKSB8fCBvbGQuZGF0YVVybCAhPT0gZGF0YVVybCkgewogICAgICAgICAgX2xzTG9nb0NhY2hlU2V0KHsgZGF0YVVybDogZGF0YVVybCwgdXBkYXRlZEF0OiBqLnVwZGF0ZWRBdCB8fCBEYXRlLm5vdygpLCBtaW1lOiBqLm1pbWUgfHwgJycsIHRzOiBqLnRzIHx8IDAgfSk7CiAgICAgICAgfQogICAgICAgIF9hcHBseUxvZ29Ub0J0bihkYXRhVXJsKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgdGhyb3cgbmV3IEVycm9yKCdzZXJ2ZXJfbG9nb19lbXB0eScpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBpZiAoZSAmJiBlLmJhZFRyYW5zcG9ydCkgeyBfbHNMb2dvQ2FjaGVEZWwoKTsgcmV0dXJuOyB9CiAgICAgIGNvbnN0IGNhY2hlZCA9IF9sc0xvZ29DYWNoZSgpOwogICAgICBpZiAoY2FjaGVkICYmIGNhY2hlZC5kYXRhVXJsKSBfYXBwbHlMb2dvVG9CdG4oY2FjaGVkLmRhdGFVcmwpOwogICAgfQogIH0KICBmdW5jdGlvbiBfc3RhcnRMb2dvV2F0Y2hlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNhY2hlZCA9IF9sc0xvZ29DYWNoZSgpOwogICAgICBjb25zdCBhcHBseUNhY2hlZCA9IGZ1bmN0aW9uICgpIHsKICAgICAgICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZsb2F0QnRuJykpIHsKICAgICAgICAgIGlmIChjYWNoZWQgJiYgY2FjaGVkLmRhdGFVcmwpIF9hcHBseUxvZ29Ub0J0bihjYWNoZWQuZGF0YVVybCk7CiAgICAgICAgfSBlbHNlIGlmICghX2xvZ29XYXRjaGVyT24pIHsKICAgICAgICAgIHNldFRpbWVvdXQoYXBwbHlDYWNoZWQsIDMwMCk7CiAgICAgICAgfQogICAgICB9OwogICAgICBhcHBseUNhY2hlZCgpOwogICAgICBpZiAoX2xvZ29XYXRjaGVyT24pIHJldHVybjsKICAgICAgX2xvZ29XYXRjaGVyT24gPSB0cnVlOwogICAgICBfbG9hZEZsb2F0TG9nbygpOwogICAgICBzZXRJbnRlcnZhbChmdW5jdGlvbiAoKSB7IF9sb2FkRmxvYXRMb2dvKCk7IH0sIDQ1MDAwKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGxldCBfc3VwQ2FjaGUgPSB7IHN0YXJzOiBudWxsLCBjb2luczogbnVsbCB9OwogIGFzeW5jIGZ1bmN0aW9uIF9zdXBwb3J0QmFzZSgpIHsKICAgIHJldHVybiB7CiAgICAgIGtleTogQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKSB8fCAnJywKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBvbG1fdXNlcjogKHR5cGVvZiBnZXRPbG1Vc2VybmFtZSA9PT0gJ2Z1bmN0aW9uJyA/IGdldE9sbVVzZXJuYW1lKCkgOiAnJykgfHwgJycKICAgIH07CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9sb2FkU3VwcG9ydFN0YXRzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYiA9IGF3YWl0IF9zdXBwb3J0QmFzZSgpOwogICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvc3VwcG9ydC9zdGF0cycsIE9iamVjdC5hc3NpZ24oe30sIGIsIHsgYWN0aW9uOiAnZ2V0JyB9KSk7CiAgICAgIGlmIChyICYmIHIuc3VjY2VzcykgewogICAgICAgIF9zdXBDYWNoZSA9IHsgc3RhcnM6IChyLnN0YXJzID09IG51bGwgPyBudWxsIDogci5zdGFycyksIGNvaW5zOiAoci5jb2lucyA9PSBudWxsID8gbnVsbCA6IHIuY29pbnMpIH07CiAgICAgICAgY29uc3Qgc1ZhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtc3RhcnMtdmFsJyk7CiAgICAgICAgY29uc3QgY1ZhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtY29pbnMtdmFsJyk7CiAgICAgICAgaWYgKHNWYWwpIHNWYWwudGV4dENvbnRlbnQgPSAn4q2QIEhp4buHbiB04bqhaTogJyArIChyLnN0YXJzID09IG51bGwgPyAn4oCUJyA6IHIuc3RhcnMpICsgJyBzYW8nOwogICAgICAgIGlmIChjVmFsKSBjVmFsLnRleHRDb250ZW50ID0gJ/CfqpkgSGnhu4duIHThuqFpOiAnICsgKHIuY29pbnMgPT0gbnVsbCA/ICfigJQnIDogci5jb2lucykgKyAnIHh1JzsKICAgICAgICBjb25zdCBzaSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtc3RhcnMnKTsKICAgICAgICBjb25zdCBjaSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtY29pbnMnKTsKICAgICAgICBpZiAoc2kgJiYgci5zdGFycyAhPSBudWxsKSBzaS52YWx1ZSA9IHIuc3RhcnM7CiAgICAgICAgaWYgKGNpICYmIHIuY29pbnMgIT0gbnVsbCkgY2kudmFsdWUgPSByLmNvaW5zOwogICAgICB9CiAgICB9IGNhdGNoIChlKSB7CiAgICAgIGFkZExvZygn4pqg77iPIEtow7RuZyB04bqjaSDEkcaw4bujYyBTYW8vWHU6ICcgKyAoZSAmJiBlLm1lc3NhZ2UgfHwgJycpLCAnd2FybicpOwogICAgfQogIH0KICBjb25zdCBfb3ZNZW1vID0geyBzdGFyczogbnVsbCwgY29pbnM6IG51bGwgfTsgCiAgbGV0IF9vdk9ic2VydmVyID0gbnVsbDsKICBmdW5jdGlvbiBfb3ZOdW0odikgeyBjb25zdCBuID0gcGFyc2VJbnQodiwgMTApOyByZXR1cm4gaXNGaW5pdGUobikgJiYgbiA+PSAwID8gbiA6IG51bGw7IH0KICBmdW5jdGlvbiBfcGF0Y2hCYXJlTnVtYmVyKGljb25SZSwgdmFsKSB7CiAgICB0cnkgewogICAgICBjb25zdCBob3N0cyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ1tjbGFzcyo9InN0YXIiIGldLFtjbGFzcyo9InNhbyIgaV0sW2NsYXNzKj0iY29pbiIgaV0sW2NsYXNzKj0ieHUiIGldLFtjbGFzcyo9InBvaW50IiBpXSxbY2xhc3MqPSJnZW0iIGldLFtjbGFzcyo9InJld2FyZCIgaV0nKTsKICAgICAgaG9zdHMuZm9yRWFjaChmdW5jdGlvbiAoaG9zdCkgewogICAgICAgIGNvbnN0IHNjb3BlID0gaG9zdC5wYXJlbnRFbGVtZW50IHx8IGhvc3Q7CiAgICAgICAgc2NvcGUucXVlcnlTZWxlY3RvckFsbCgnc3BhbixkaXYsc3Ryb25nLGIsZW0scCcpLmZvckVhY2goZnVuY3Rpb24gKGVsKSB7CiAgICAgICAgICBpZiAoZWwuY2hpbGRyZW4gJiYgZWwuY2hpbGRyZW4ubGVuZ3RoKSByZXR1cm47CiAgICAgICAgICBjb25zdCB0ID0gKGVsLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7CiAgICAgICAgICBpZiAoL15bXGRdW1xkLixcc10qJC8udGVzdCh0KSkgZWwudGV4dENvbnRlbnQgPSB2YWwudG9Mb2NhbGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdzcGFuLGRpdixzdHJvbmcsYixlbScpLmZvckVhY2goZnVuY3Rpb24gKGVsKSB7CiAgICAgICAgaWYgKGVsLmNoaWxkcmVuICYmIGVsLmNoaWxkcmVuLmxlbmd0aCkgcmV0dXJuOwogICAgICAgIGlmICghaWNvblJlLnRlc3QoZWwudGV4dENvbnRlbnQgfHwgJycpKSByZXR1cm47CiAgICAgICAgY29uc3Qgc2NvcGUgPSBlbC5wYXJlbnRFbGVtZW50IHx8IGVsOwogICAgICAgIHNjb3BlLnF1ZXJ5U2VsZWN0b3JBbGwoJ3NwYW4sZGl2LHN0cm9uZyxiLGVtJykuZm9yRWFjaChmdW5jdGlvbiAobikgewogICAgICAgICAgaWYgKG4gPT09IGVsKSByZXR1cm47CiAgICAgICAgICBpZiAobi5jaGlsZHJlbiAmJiBuLmNoaWxkcmVuLmxlbmd0aCkgcmV0dXJuOwogICAgICAgICAgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7CiAgICAgICAgICBpZiAoL15bXGRdW1xkLixcc10qJC8udGVzdCh0KSkgbi50ZXh0Q29udGVudCA9IHZhbC50b0xvY2FsZVN0cmluZygndmktVk4nKTsKICAgICAgICB9KTsKICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfc2Nhbk9sbVN0YXRzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgc3RhcnMgPSBfb3ZOdW0oX292TWVtby5zdGFycyk7CiAgICAgIGNvbnN0IGNvaW5zID0gX292TnVtKF9vdk1lbW8uY29pbnMpOwogICAgICBpZiAoc3RhcnMgPT0gbnVsbCAmJiBjb2lucyA9PSBudWxsKSByZXR1cm47CiAgICAgIGNvbnN0IHJlWHUgPSAvKF58XHMpKFtcZF1bXGQuLFxzXSopXHMqKHh1fGNvaW58Y29pbnMpXHMqKCR8Wy4sITopXSkvaTsKICAgICAgY29uc3QgcmVTdGFyID0gLyhefFxzKShbXGRdW1xkLixcc10qKVxzKihzYW98c3RhcnxzdGFyc3zirZB84piFKVxzKigkfFsuLCE6KV0pL2k7CiAgICAgIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ3NwYW4sIGRpdiwgcCwgc3Ryb25nLCBlbSwgYiwgbGknKS5mb3JFYWNoKGZ1bmN0aW9uIChlbCkgewogICAgICAgIGlmIChlbC5jaGlsZHJlbiAmJiBlbC5jaGlsZHJlbi5sZW5ndGgpIHJldHVybjsKICAgICAgICBjb25zdCB0eHQgPSAoZWwudGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKTsKICAgICAgICBpZiAoIXR4dCB8fCB0eHQubGVuZ3RoID4gMjYpIHJldHVybjsKICAgICAgICBpZiAoY29pbnMgIT0gbnVsbCAmJiByZVh1LnRlc3QodHh0KSkgewogICAgICAgICAgZWwudGV4dENvbnRlbnQgPSB0eHQucmVwbGFjZShyZVh1LCBmdW5jdGlvbiAobSwgcHJlLCBudW0sIHVuaXQpIHsgcmV0dXJuIHByZSArIGNvaW5zLnRvTG9jYWxlU3RyaW5nKCd2aS1WTicpICsgJyAnICsgdW5pdDsgfSk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGlmIChzdGFycyAhPSBudWxsICYmIHJlU3Rhci50ZXN0KHR4dCkpIHsKICAgICAgICAgIGVsLnRleHRDb250ZW50ID0gdHh0LnJlcGxhY2UocmVTdGFyLCBmdW5jdGlvbiAobSwgcHJlLCBudW0sIHVuaXQpIHsgcmV0dXJuIHByZSArIHN0YXJzLnRvTG9jYWxlU3RyaW5nKCd2aS1WTicpICsgJyAnICsgdW5pdDsgfSk7CiAgICAgICAgfQogICAgICB9KTsKICAgICAgaWYgKHN0YXJzICE9IG51bGwpIF9wYXRjaEJhcmVOdW1iZXIoL3N0YXJ8c2FvfOKtkHzimIUvaSwgc3RhcnMpOwogICAgICBpZiAoY29pbnMgIT0gbnVsbCkgX3BhdGNoQmFyZU51bWJlcigvXGJ4dVxifGNvaW588J+qmXzwn5KwL2ksIGNvaW5zKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9zdGFydE9sbVN0YXRPYnNlcnZlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGhhcyA9IF9vdk51bShfb3ZNZW1vLnN0YXJzKSAhPSBudWxsIHx8IF9vdk51bShfb3ZNZW1vLmNvaW5zKSAhPSBudWxsOwogICAgICBpZiAoIWhhcyB8fCBfc3RhdFdhdGNoZXJPbikgcmV0dXJuOwogICAgICBfc3RhdFdhdGNoZXJPbiA9IHRydWU7CiAgICAgIF9vdk9ic2VydmVyID0gbmV3IE11dGF0aW9uT2JzZXJ2ZXIoZnVuY3Rpb24gKCkgeyBzZXRUaW1lb3V0KF9zY2FuT2xtU3RhdHMsIDYwMCk7IH0pOwogICAgICBfb3ZPYnNlcnZlci5vYnNlcnZlKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50LCB7IGNoaWxkTGlzdDogdHJ1ZSwgc3VidHJlZTogdHJ1ZSwgY2hhcmFjdGVyRGF0YTogdHJ1ZSB9KTsKICAgICAgX3NjYW5PbG1TdGF0cygpOwogICAgICBzZXRJbnRlcnZhbChfc2Nhbk9sbVN0YXRzLCAxNTAwMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfYXBwbHlPbG1TdGF0T3ZlcnJpZGUoa2luZCwgdmFsKSB7CiAgICB0cnkgewogICAgICBpZiAoa2luZCA9PT0gJ3N0YXJzJykgeyBfb3ZNZW1vLnN0YXJzID0gdmFsID09IG51bGwgPyBudWxsIDogU3RyaW5nKHZhbCk7IH0KICAgICAgaWYgKGtpbmQgPT09ICdjb2lucycpIHsgX292TWVtby5jb2lucyA9IHZhbCA9PSBudWxsID8gbnVsbCA6IFN0cmluZyh2YWwpOyB9CiAgICAgIGlmICh2YWwgPT0gbnVsbCkgeyBfc2Nhbk9sbVN0YXRzKCk7IHJldHVybjsgfQogICAgICBfc3RhcnRPbG1TdGF0T2JzZXJ2ZXIoKTsKICAgICAgX3NjYW5PbG1TdGF0cygpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgYXN5bmMgZnVuY3Rpb24gX3NhdmVTdXBwb3J0KGtpbmQpIHsKICAgIGNvbnN0IGlucCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGtpbmQgPT09ICdzdGFycycgPyAndGwtc3VwLXN0YXJzJyA6ICd0bC1zdXAtY29pbnMnKTsKICAgIGNvbnN0IHZhbCA9IGlucCA/IHBhcnNlSW50KGlucC52YWx1ZSwgMTApIDogTmFOOwogICAgaWYgKCFpc0Zpbml0ZSh2YWwpIHx8IHZhbCA8IDApIHsgYWRkTG9nKCfimqDvuI8gTmjhuq1wIHPhu5EgJyArIChraW5kID09PSAnc3RhcnMnID8gJ3NhbycgOiAneHUnKSArICcgaOG7o3AgbOG7hyAo4omlIDApLicsICd3YXJuJyk7IHJldHVybjsgfQogICAgdHJ5IHsKICAgICAgY29uc3QgYiA9IGF3YWl0IF9zdXBwb3J0QmFzZSgpOwogICAgICBjb25zdCBwYXlsb2FkID0gT2JqZWN0LmFzc2lnbih7fSwgYiwgeyBhY3Rpb246ICdzZXQnIH0pOwogICAgICBwYXlsb2FkW2tpbmRdID0gdmFsOwogICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvc3VwcG9ydC9zdGF0cycsIHBheWxvYWQpOwogICAgICBpZiAociAmJiByLnN1Y2Nlc3MpIHsKICAgICAgICBhZGRMb2coJ+KchSDEkMOjIGzGsHUgJyArIChraW5kID09PSAnc3RhcnMnID8gJ1NhbycgOiAnWHUnKSArICc6ICcgKyB2YWwsICdvaycpOwogICAgICAgIF9hcHBseU9sbVN0YXRPdmVycmlkZShraW5kLCB2YWwpOwogICAgICAgIGFkZExvZygn8J+Rge+4jyDEkMOjIGhp4buDbiB0aOG7iyDhuqNvICcgKyAoa2luZCA9PT0gJ3N0YXJzJyA/ICdTYW8nIDogJ1h1JykgKyAnID0gJyArIHZhbCArICcgdHLDqm4gZ2lhbyBkaeG7h24gT0xNIChjaOG7iSDEkeG7lWkgaGnhu4NuIHRo4buLLCBraMO0bmcgxJHhu5VpIGThu68gbGnhu4d1IHRo4bqtdCkuJywgJ2luZm8nKTsKICAgICAgICBfbG9hZFN1cHBvcnRTdGF0cygpOwogICAgICB9CiAgICAgIGVsc2UgYWRkTG9nKCfinYwgJyArICgociAmJiByLm1lc3NhZ2UpIHx8ICdMxrB1IHRo4bqldCBi4bqhaScpLCAnZXJyJyk7CiAgICB9IGNhdGNoIChlKSB7IGFkZExvZygn4p2MIEzhu5dpIG3huqFuZzogJyArIChlICYmIGUubWVzc2FnZSB8fCAnJyksICdlcnInKTsgfQogIH0KCiAgZnVuY3Rpb24gX2lzQ2xhc3NMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24uaHJlZiB8fCAnJykuaW5kZXhPZignbG9wLWhvYy1jdWEtdG9pJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2lzSG9tZXdvcmtMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24ucGF0aG5hbWUgfHwgJycpID09PSAnL2JhaS10YXAtZHVvYy1naWFvJyB8fAogICAgICAgICAgICAgU3RyaW5nKGxvY2F0aW9uLmhyZWYgfHwgJycpLmluZGV4T2YoJ2JhaS10YXAtZHVvYy1naWFvJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2FjY291bnRQYWdlKCkgewogICAgdHJ5IHsgcmV0dXJuIF9pc0NsYXNzTGlzdFBhZ2UoKSB8fCBfaXNIb21ld29ya0xpc3RQYWdlKCk7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGZ1bmN0aW9uIF9yZW1vdmVPbG1Mb2dSb3dzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvZ2JveCcpOwogICAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgICBib3gucXVlcnlTZWxlY3RvckFsbCgnLnRsLWxvZycpLmZvckVhY2gobiA9PiB7CiAgICAgICAgaWYgKG4uZ2V0QXR0cmlidXRlICYmIG4uZ2V0QXR0cmlidXRlKCdkYXRhLW9sbS1yb3cnKSA9PT0gJzEnKSB7IG4ucmVtb3ZlKCk7IHJldHVybjsgfQogICAgICAgIGlmICgvVMOgaSBraG/huqNuIE9MTS9pLnRlc3Qobi50ZXh0Q29udGVudCB8fCAnJykpIG4ucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2Vuc3VyZU9sbUxvZyh1KSB7CiAgICB0cnkgewogICAgICBjb25zdCBib3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9nYm94Jyk7CiAgICAgIGlmICghYm94KSByZXR1cm47CiAgICAgIGJveC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtbG9nW2RhdGEtb2xtLXJvdz0iMSJdJykuZm9yRWFjaChuID0+IG4ucmVtb3ZlKCkpOwogICAgICBpZiAoIXUgfHwgdSA9PT0gJ0tob25nWGFjRGluaCcpIHJldHVybjsKICAgICAgY29uc3QgZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBkLmNsYXNzTmFtZSA9ICd0bC1sb2cgb2xtJzsKICAgICAgZC5zZXRBdHRyaWJ1dGUoJ2RhdGEtb2xtLXJvdycsICcxJyk7CiAgICAgIGNvbnN0IHRpbWUgPSAobmV3IERhdGUpLnRvTG9jYWxlVGltZVN0cmluZygndmktVk4nLCB7IGhvdXI6ICcyLWRpZ2l0JywgbWludXRlOiAnMi1kaWdpdCcsIHNlY29uZDogJzItZGlnaXQnIH0pOwogICAgICBkLnRleHRDb250ZW50ID0gJ1snICsgdGltZSArICddIPCfkaQgVMOgaSBraG/huqNuIE9MTTogJyArIFN0cmluZyh1ID09IG51bGwgPyAnJyA6IHUpOwogICAgICBib3guYXBwZW5kQ2hpbGQoZCk7CiAgICAgIGJveC5zY3JvbGxUb3AgPSBib3guc2Nyb2xsSGVpZ2h0OwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3JlZnJlc2hPbG1BY2NvdW50KGZvcmNlKSB7CiAgICB0cnkgewogICAgICBfcmVmcmVzaExpdmVPbG1Vc2VyKCkudGhlbihmdW5jdGlvbiAoKSB7IHRyeSB7IGlmIChnZXRPbG1Vc2VybmFtZSgpICE9PSBfbGFzdE9sbVVzZXIpIF9yZWZyZXNoT2xtQWNjb3VudCh0cnVlKTsgfSBjYXRjaCAoXykge30gfSkuY2F0Y2goZnVuY3Rpb24gKCkge30pOwogICAgICBsZXQgdSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgIGlmICh1ID09PSAnS2hvbmdYYWNEaW5oJykgdSA9ICcnOwogICAgICBpZiAodSA9PT0gX2xhc3RPbG1Vc2VyICYmICFmb3JjZSkgcmV0dXJuOwogICAgICBfbGFzdE9sbVVzZXIgPSB1OwogICAgICBpZiAodSkgeyB0cnkgeyBTRVNTSU9OLm1ldGEudXNlcm5hbWUgPSB1OyB9IGNhdGNoIChfKSB7fSB9CiAgICAgIGlmIChfYWNjb3VudFBhZ2UoKSkgX2Vuc3VyZU9sbUxvZyh1KTsgZWxzZSBfcmVtb3ZlT2xtTG9nUm93cygpOwogICAgICBpZiAodSAmJiBDVVJSRU5UX0tFWSkgewogICAgICAgIGdtUG9zdCgnL3ZlcmlmeScsIHsga2V5OiBDVVJSRU5UX0tFWSwgaHdpZDogZ2V0SFdJRCgpLCBvbG1fdXNlcjogdSB9KS50aGVuKHIgPT4gewogICAgICAgICAgY29uc3Qgc2VydmVyT2xtID0gKHIgJiYgKHIub2xtX3VzZXIgfHwgci5vbG1fYWNjb3VudCkpIHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiB1ICYmIFN0cmluZyhzZXJ2ZXJPbG0pLnRvTG93ZXJDYXNlKCkgIT09IFN0cmluZyh1KS50b0xvd2VyQ2FzZSgpKSBoYW5kbGVPbG1NaXNtYXRjaChzZXJ2ZXJPbG0sIHUpOwogICAgICAgIH0pLmNhdGNoKCgpID0+IHt9KTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gYnVpbGRMb2NrU2NyZWVuKHJlYXNvbikgewogICAgdHJ5IHsKICAgICAgX2JhblN0YXRlLmFjdGl2ZSA9IGZhbHNlOwogICAgICBpZiAoX2hlYXJ0YmVhdFRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2hlYXJ0YmVhdFRpbWVyKTsgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsgfQogICAgICBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSB7IGNsZWFyVGltZW91dChfYmFua0ZhbGxiYWNrVGltZXIpOyBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOyB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgaWYgKCFkb2N1bWVudC5ib2R5KSB7IHNldFRpbWVvdXQoKCkgPT4gYnVpbGRMb2NrU2NyZWVuKHJlYXNvbiksIDE4MCk7IHJldHVybjsgfQogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1jb25uLW92ZXJsYXknKSkgcmV0dXJuOwogICAgbGV0IGxvY2tTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2NrLXN0eWxlJyk7CiAgICBpZiAoIWxvY2tTdHlsZSkgewogICAgICBsb2NrU3R5bGUgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgICBsb2NrU3R5bGUuaWQgPSAndGwtbG9jay1zdHlsZSc7CiAgICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQobG9ja1N0eWxlKTsKICAgIH0KICAgIGxvY2tTdHlsZS50ZXh0Q29udGVudCA9IGdldExvY2tTY3JlZW5TdHlsZXMoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGwtY29ubi1vdmVybGF5JzsKICAgIGNvbnN0IHRsRnggPSBnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKS5wYW5lbEV4dHJhIHx8ICcnOwogICAgb3ZlcmxheS5pbm5lckhUTUwgPSBgCiAgICAgICAgICAgIDxkaXYgaWQ9InRsLWNvbm4tcGFuZWwiPgogICAgICAgICAgICAgICAgJHt0bEZ4fQogICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtbG9jay1oZWFkZXIiPgogICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJ0bC1icmFuZC1uYW1lIj7wn5qAIFRIScOKTiBUQUkgVMOZIFThu5hJIC8vIEdPRCBNT0RFIHYzLjg8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWhlYWRlci10YWciPk1BWCBTRUNVUkU8L3NwYW4+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLWxvY2stYm9keSI+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtbGVmdC1jb2wiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1sb2dvIj7wn46TPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWxlZnQtdGl0bGUiPk9MTSBHT0QgTU9ERTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1sZWZ0LXN1YiI+SOG7hyB0aOG7kW5nIGvDrWNoIGhv4bqhdDxicj5i4bqjbiBxdXnhu4FuIHRoZW8gSFdJRDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1od2lkIiBpZD0idGwtaHdpZC1kaXNwbGF5Ij48L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1yaWdodC1jb2wiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdWJ0aXRsZSI+8J+UkCBOSOG6rFAgTElDRU5TRSBLRVkgxJDhu4IgS8ONQ0ggSE/huqBUPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgICR7cmVhc29uID8gJzxkaXYgY2xhc3M9InRsLXdhcm5pbmciPuKaoO+4jyAnICsgcmVhc29uICsgJzwvZGl2PicgOiAnJ30KICAgICAgICAgICAgICAgICAgICAgICAgPGlucHV0IHR5cGU9InRleHQiIGNsYXNzPSJ0bC1pbnB1dCIgaWQ9InRsLWtleS1pbnB1dCIKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHBsYWNlaG9sZGVyPSJOaOG6rXAga2V5IGLhuqNuIHF1eeG7gW4uLi4iIGF1dG9jb21wbGV0ZT0ib2ZmIj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtYnRuIHRsLWJ0bi11bmxvY2siIGlkPSJ0bC1idG4tdW5sb2NrIj7wn5STIEvDjUNIIEhP4bqgVCBOR0FZPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLWJ0biB0bC1idG4tdmlwIiBpZD0idGwtYnRuLWJ1eSI+8J+SjiBNVUEgS0VZIChMScOKTiBI4buGIEFETUlOKTwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1lcnIiPjwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1mb290ZXIiPvCflJIgS2V5IMSRxrDhu6NjIGtp4buDbSB0cmEgxJHhu4tuaCBr4buzIOKAoiBC4bqjbyBt4bqtdCB0aGVvIEhXSUQ8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICA8L2Rpdj5gOwogICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvdmVybGF5KTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1od2lkLWRpc3BsYXknKS50ZXh0Q29udGVudCA9IGDwn5SRIEhXSUQ6ICR7Z2V0SFdJRCgpfWA7CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtYnRuLWJ1eScpLm9uY2xpY2sgPSAoKSA9PiB3aW5kb3cub3BlbignaHR0cHM6Ly90Lm1lL2x1b25ndHV5ZW4yMCcsICdfYmxhbmsnKTsKICAgIGNvbnN0IGJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1idG4tdW5sb2NrJyk7CiAgICBjb25zdCBlcnJCb3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZXJyJyk7CiAgICBsZXQgdmVyaWZ5aW5nID0gZmFsc2U7CiAgICBidG4ub25jbGljayA9IGFzeW5jICgpID0+IHsKICAgICAgaWYgKHZlcmlmeWluZykgcmV0dXJuOwogICAgICBjb25zdCBrZXkgPSAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWtleS1pbnB1dCcpLnZhbHVlIHx8ICcnKS50cmltKCkudG9VcHBlckNhc2UoKTsKICAgICAgaWYgKCFrZXkpIHsKICAgICAgICBlcnJCb3gudGV4dENvbnRlbnQgPSAn4p2MIFZ1aSBsw7JuZyBuaOG6rXAga2V5ISc7CiAgICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICB2ZXJpZnlpbmcgPSB0cnVlOwogICAgICBidG4udGV4dENvbnRlbnQgPSAn4o+zIMSQQU5HIFjDgUMgVEjhu7BDLi4uJzsKICAgICAgYnRuLmRpc2FibGVkID0gdHJ1ZTsKICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgcHJlZml4ID0gYXdhaXQgX2FwaVByZWZpeCgpOwogICAgICAgIGNvbnN0IHBpbmdPayA9IGF3YWl0IG5ldyBQcm9taXNlKHJlc29sdmUgPT4gewogICAgICAgICAgX3hockNhbGwoewogICAgICAgICAgICBtZXRob2Q6ICdHRVQnLAogICAgICAgICAgICB1cmw6IFNFUlZFUl9CQVNFICsgcHJlZml4ICsgJy9waW5nJywKICAgICAgICAgICAgdGltZW91dDogOGUzLAogICAgICAgICAgICBvbmxvYWQ6IHIgPT4gcmVzb2x2ZShyLnN0YXR1cyA9PT0gMjAwKSwKICAgICAgICAgICAgb25lcnJvcjogKCkgPT4gcmVzb2x2ZShmYWxzZSksCiAgICAgICAgICAgIG9udGltZW91dDogKCkgPT4gcmVzb2x2ZShmYWxzZSkKICAgICAgICAgIH0pOwogICAgICAgIH0pOwogICAgICAgIGlmICghcGluZ09rKSB0aHJvdyBuZXcgRXJyb3IoJ0zhu5dpIGvhur90IHNlcnZlciB2dWkgbMOybmcga8OtY2ggaG/huqF0IGzhuqFpIGtleSDhu58gbWVudSDEkcSDbmcgbmjhuq1wIGtleS4gS2nhu4NtIHRyYTogMSkgVVJMIFNFUlZFUl9CQVNFLCAyKSBBUElfU0VDUkVUIGto4bubcCBHT0RNT0RFX1NFQ1JFVCB0csOqbiBzZXJ2ZXIsIDMpIMSRw6MgZGVwbG95L3JlZGVwbG95LicpOwogICAgICAgIGNvbnN0IGN1cnJlbnRPbG0gPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICAgIGNvbnN0IHJlc3VsdCA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsKICAgICAgICAgIGtleToga2V5LAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgb2xtX3VzZXI6IGN1cnJlbnRPbG0KICAgICAgICB9KTsKICAgICAgICBpZiAocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSByZXN1bHQub2xtX3VzZXIgfHwgcmVzdWx0Lm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgZXJyQm94LmlubmVySFRNTCA9IGDwn5qrIDxiPlTDoGkga2hv4bqjbiBPTE0ga2jDtG5nIGto4bubcCE8L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBLZXkgZMOgbmggY2hvOiA8Yj4ke3NlcnZlck9sbX08L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBIaeG7h24gdOG6oWk6IDxiPiR7Y3VycmVudE9sbX08L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBWdWkgbMOybmcgxJHEg25nIG5o4bqtcCDEkcO6bmcgdMOgaSBraG/huqNuIE9MTSFgOwogICAgICAgICAgICAgIGVyckJveC5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgICAgICAgICAgICBidG4udGV4dENvbnRlbnQgPSAn8J+UkyBLw41DSCBIT+G6oFQnOwogICAgICAgICAgICAgIGJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgICAgIHZlcmlmeWluZyA9IGZhbHNlOwogICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgX3NMUy5zZXQoTFNfS0VZLCBrZXkpOwogICAgICAgICAgX3NMUy5zZXQoTFNfVFlQRSwgcmVzdWx0LnR5cGUgfHwgcmVzdWx0LnBsYW4gfHwgJ1RIVU9ORycpOwogICAgICAgICAgX3NMUy5zZXQoTFNfRVhQLCByZXN1bHQuZXhwaXJlc19hdCB8fCAnJyk7CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IGtleTsKICAgICAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgICAgIHZhbGlkOiB0cnVlLAogICAgICAgICAgICB0eXBlOiByZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiwKICAgICAgICAgICAgZXhwaXJlc19hdDogcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cAogICAgICAgICAgfTsKICAgICAgICAgIGlmIChyZXN1bHQudWlfdGhlbWUpIF9hcHBseVJlbW90ZVRoZW1lKHJlc3VsdC51aV90aGVtZSk7CiAgICAgICAgICBpZiAodHlwZW9mIHJlc3VsdC5jbGllbnREZWNvZGUgPT09ICdib29sZWFuJykgewogICAgICAgICAgICBTRVNTSU9OLmNsaWVudERlY29kZSA9IHJlc3VsdC5jbGllbnREZWNvZGU7CiAgICAgICAgICAgIGlmICghcmVzdWx0LmNsaWVudERlY29kZSkgeyB0cnkgeyBkZWxldGUgd2luZG93Ll9fdGxBbnN3ZXJDbGllbnQ7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IGtleVR5cGVMYWJlbCA9IChyZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiB8fCAnVEhVT05HJykudG9VcHBlckNhc2UoKTsKICAgICAgICAgIGNvbnN0IGlzUHJlbWl1bSA9IFsgJ1BSRU1JVU0nLCAnVklQJywgJ1VOTElNSVRFRCcgXS5pbmNsdWRlcyhrZXlUeXBlTGFiZWwpOwogICAgICAgICAgbGV0IGV4cGlyeUxpbmUgPSAnJzsKICAgICAgICAgIGNvbnN0IGV4UmF3ID0gcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cCB8fCAnJzsKICAgICAgICAgIGlmIChleFJhdykgewogICAgICAgICAgICBjb25zdCBleHBEYXRlID0gbmV3IERhdGUoZXhSYXcpOwogICAgICAgICAgICBjb25zdCBkYXlzTGVmdCA9IE1hdGguY2VpbCgoZXhwRGF0ZSAtIG5ldyBEYXRlKSAvICgxZTMgKiA2MCAqIDYwICogMjQpKTsKICAgICAgICAgICAgY29uc3QgZXhwU3RyID0gZXhwRGF0ZS50b0xvY2FsZURhdGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgICAgIGlmIChkYXlzTGVmdCA+IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+JHtleHBTdHJ9PC9iPiAoY8OybiA8Yj4ke2RheXNMZWZ0fTwvYj4gbmfDoHkpYDsgZWxzZSBpZiAoZGF5c0xlZnQgPT09IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+SMO0bSBuYXk8L2I+ICgke2V4cFN0cn0pYDsgZWxzZSBleHBpcnlMaW5lID0gYPCfk4UgSOG6v3QgaOG6oW46IDxiPiR7ZXhwU3RyfTwvYj4gPHNwYW4gc3R5bGU9ImNvbG9yOiNmZjQ0NDQ7Ij4oxJHDoyBo4bq/dCBo4bqhbik8L3NwYW4+YDsKICAgICAgICAgIH0KICAgICAgICAgIG92ZXJsYXkucmVtb3ZlKCk7CiAgICAgICAgICBpZiAoIWlzUHJlbWl1bSkgewogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinIUnLAogICAgICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgICAgIGxpbmVzOiBbIGBMb+G6oWkga2V5OiA8Yj4ke2tleVR5cGVMYWJlbH08L2I+YCwgLi4uZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIGA8c3BhbiBzdHlsZT0iY29sb3I6I2ZmYzEwNzsiPuKaoO+4jyBLZXkgdGjGsOG7nW5nOiBDaOG7qWMgbsSDbmcgIkNIVeG6qE4gQuG7iiAxMCDEkEnhu4JNIiBi4buLIHbDtCBoaeG7h3UgaG/DoS48L3NwYW4+YCwgYPCfko4gTsOibmcgY+G6pXAgbMOqbiBQUkVNSVVNIMSR4buDIGTDuW5nIMSR4bqneSDEkeG7pyB0w61uaCBuxINuZyFgIF0sCiAgICAgICAgICAgICAgb25PazogKCkgPT4gY3JlYXRlVUkodHJ1ZSkKICAgICAgICAgICAgfSk7CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5KOJywKICAgICAgICAgICAgICB0aXRsZTogJ0vDjUNIIEhP4bqgVCBUSMOATkggQ8OUTkchJywKICAgICAgICAgICAgICBsaW5lczogWyBgTG/huqFpIGtleTogPGI+JHtrZXlUeXBlTGFiZWx9PC9iPiDwn5KOYCwgLi4uZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIGDwn5STIFThuqV0IGPhuqMgdMOtbmggbsSDbmcgxJHDoyDEkcaw4bujYyBt4bufIGtob8OhIWAgXSwKICAgICAgICAgICAgICBvbk9rOiAoKSA9PiBjcmVhdGVVSSh0cnVlKQogICAgICAgICAgICB9KTsKICAgICAgICAgIH0KICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3Qgc3RhdHVzID0gcmVzdWx0Ll9odHRwU3RhdHVzOwogICAgICAgICAgbGV0IG1zZyA9IHJlc3VsdC5tZXNzYWdlIHx8IHJlc3VsdC5yZWFzb24gfHwgcmVzdWx0LmVycm9yIHx8ICcnOwogICAgICAgICAgaWYgKHN0YXR1cyA9PT0gNDA0IHx8IHJlc3VsdC5lcnJvciA9PT0gJ05vdCBmb3VuZCcpIHsKICAgICAgICAgICAgbXNnID0gJ+KdjCBUaGnhur90IGLhu4svSVAgY8OzIHRo4buDIMSRw6MgYuG7iyBraG/DoSBob+G6t2Mgc2FpIMSRxrDhu51uZyBk4bqrbiBBUEkuIEtp4buDbSB0cmEgQVBJX1NFQ1JFVCBraOG7m3Agc2VydmVyLic7CiAgICAgICAgICB9IGVsc2UgaWYgKHN0YXR1cyA9PT0gNDAzKSB7CiAgICAgICAgICAgIG1zZyA9ICfinYwgJyArIChtc2cgfHwgJ1RoaeG6v3QgYuG7iy9t4bqhbmcga2jDtG5nIGjhu6NwIGzhu4cgKG3DoXkg4bqjby9wcm94eS9WUE4vdHLDrG5oIGR1eeG7h3QgZ2nhuqMpIOKAlCBjw7MgdGjhu4MgxJHDoyBi4buLIGtob8OhIHbEqW5oIHZp4buFbiwgbGnDqm4gaOG7hyBhZG1pbi4nKTsKICAgICAgICAgIH0gZWxzZSBpZiAoIW1zZykgewogICAgICAgICAgICBtc2cgPSAn4p2MIEtleSBraMO0bmcgaOG7o3AgbOG7hyEgKEtleVZhdWx0IHThu6sgY2jhu5FpKSc7CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBtc2cgPSAn4p2MICcgKyBtc2c7CiAgICAgICAgICB9CiAgICAgICAgICB0cnkgeyBfcHVyZ2VNYWluVUkoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgIGVyckJveC50ZXh0Q29udGVudCA9IG1zZyArIChzdGF0dXMgPyBgIFtIVFRQICR7c3RhdHVzfV1gIDogJycpOwogICAgICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICAgICAgYnRuLnRleHRDb250ZW50ID0gJ/CflJMgS8ONQ0ggSE/huqBUJzsKICAgICAgICAgIGJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgdmVyaWZ5aW5nID0gZmFsc2U7CiAgICAgICAgfQogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgZXJyQm94LnRleHRDb250ZW50ID0gJ+KdjCBM4buXaSBr4bq/dCBzZXJ2ZXIgdnVpIGzDsm5nIGvDrWNoIGhv4bqhdCBs4bqhaSBrZXkg4bufIG1lbnUgxJHEg25nIG5o4bqtcCBrZXkuJzsKICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgYnRuLnRleHRDb250ZW50ID0gJ/CflJMgS8ONQ0ggSE/huqBUJzsKICAgICAgICBidG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgICAgfQogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1rZXktaW5wdXQnKS5hZGRFdmVudExpc3RlbmVyKCdrZXlkb3duJywgZSA9PiB7CiAgICAgIGlmIChlLmtleSA9PT0gJ0VudGVyJykgYnRuLmNsaWNrKCk7CiAgICB9KTsKICB9CiAgZnVuY3Rpb24gX3NldFNlcnZlck9ubGluZShvbikgewogICAgdHJ5IHsKICAgICAgY29uc3Qgd3JhcCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdnJXcmFwJyk7CiAgICAgIGNvbnN0IHN0YXR1cyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdnJTdGF0dXMnKTsKICAgICAgaWYgKCF3cmFwKSByZXR1cm47CiAgICAgIHdyYXAuc3R5bGUuZGlzcGxheSA9IG9uID8gJ2ZsZXgnIDogJ25vbmUnOwogICAgICBpZiAoc3RhdHVzKSBzdGF0dXMudGV4dENvbnRlbnQgPSBvbiA/ICdPbmxpbmUnIDogJyc7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBsZXQgX3ZlcmlmeVJldHJ5VGltZXIgPSBudWxsOwogIGxldCBfdmVyaWZ5UmV0cnlOID0gMDsKICBmdW5jdGlvbiBfc2NoZWR1bGVWZXJpZnlSZXRyeSgpIHsKICAgIGlmIChfdmVyaWZ5UmV0cnlUaW1lciB8fCAhQ1VSUkVOVF9LRVkpIHJldHVybjsKICAgIGNvbnN0IGRlbGF5cyA9IFs0MDAwLCAxMjAwMCwgMzAwMDBdOwogICAgY29uc3QgcnVuID0gYXN5bmMgKCkgPT4gewogICAgICBpZiAoIUNVUlJFTlRfS0VZKSB7IF92ZXJpZnlSZXRyeVRpbWVyID0gbnVsbDsgcmV0dXJuOyB9CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsga2V5OiBDVVJSRU5UX0tFWSwgaHdpZDogZ2V0SFdJRCgpLCBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKSB9KTsKICAgICAgICBpZiAociAmJiAoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgICAgICBfdmVyaWZ5UmV0cnlOID0gMDsKICAgICAgICAgIF92ZXJpZnlSZXRyeVRpbWVyID0gbnVsbDsKICAgICAgICAgIF9zZXRTZXJ2ZXJPbmxpbmUodHJ1ZSk7CiAgICAgICAgICBLRVlfU1RBVFVTID0geyB2YWxpZDogdHJ1ZSwgdHlwZTogci50eXBlLCBleHBpcmVzX2F0OiByLmV4cGlyZXNfYXQgfTsKICAgICAgICAgIF9zTFMuc2V0KExTX1RZUEUsIHIudHlwZSB8fCAnVEhVT05HJyk7CiAgICAgICAgICBfc0xTLnNldChMU19FWFAsIHIuZXhwaXJlc19hdCB8fCAnJyk7CiAgICAgICAgICBpZiAodHlwZW9mIHIuY2xpZW50RGVjb2RlID09PSAnYm9vbGVhbicpIHsKICAgICAgICAgICAgU0VTU0lPTi5jbGllbnREZWNvZGUgPSByLmNsaWVudERlY29kZTsKICAgICAgICAgICAgaWYgKCFyLmNsaWVudERlY29kZSkgeyB0cnkgeyBkZWxldGUgd2luZG93Ll9fdGxBbnN3ZXJDbGllbnQ7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIH0KICAgICAgICAgIGlmIChyLmNsaWVudERlY29kZXIpIHsgdHJ5IHsgYXdhaXQgX2luc3RhbGxDbGllbnREZWNvZGVyKHIuY2xpZW50RGVjb2Rlciwgci5zZXNzaW9uKTsgfSBjYXRjaCAoXykge30gfQogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAociAmJiByLmluZnJhRXJyb3IgJiYgX3ZlcmlmeVJldHJ5TiA8IGRlbGF5cy5sZW5ndGgpIHsKICAgICAgICAgIGNvbnN0IGQgPSBkZWxheXNbX3ZlcmlmeVJldHJ5TisrXTsKICAgICAgICAgIF92ZXJpZnlSZXRyeVRpbWVyID0gc2V0VGltZW91dChydW4sIGQpOwogICAgICAgIH0gZWxzZSB7IF92ZXJpZnlSZXRyeVRpbWVyID0gbnVsbDsgfQogICAgICB9IGNhdGNoIChfKSB7CiAgICAgICAgaWYgKF92ZXJpZnlSZXRyeU4gPCBkZWxheXMubGVuZ3RoKSB7CiAgICAgICAgICBjb25zdCBkID0gZGVsYXlzW192ZXJpZnlSZXRyeU4rK107CiAgICAgICAgICBfdmVyaWZ5UmV0cnlUaW1lciA9IHNldFRpbWVvdXQocnVuLCBkKTsKICAgICAgICB9IGVsc2UgX3ZlcmlmeVJldHJ5VGltZXIgPSBudWxsOwogICAgICB9CiAgICB9OwogICAgX3ZlcmlmeVJldHJ5VGltZXIgPSBzZXRUaW1lb3V0KHJ1biwgMjUwMCk7CiAgfQogIGZ1bmN0aW9uIGNyZWF0ZVVJKHNob3dOb3cpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHN0YWxlUGFuZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcGFuZWwnKTsKICAgICAgaWYgKHN0YWxlUGFuZWwpIHsKICAgICAgICBjb25zdCBob3N0ID0gc3RhbGVQYW5lbC5wYXJlbnRFbGVtZW50OwogICAgICAgIHN0YWxlUGFuZWwucmVtb3ZlKCk7CiAgICAgICAgaWYgKGhvc3QgJiYgaG9zdCAhPT0gc3RhbGVQYW5lbCAmJiAhaG9zdC5jaGlsZHJlbi5sZW5ndGgpIGhvc3QucmVtb3ZlKCk7CiAgICAgIH0KICAgICAgY29uc3Qgc3RhbGVGbG9hdCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgICBpZiAoc3RhbGVGbG9hdCkgewogICAgICAgIGNvbnN0IGhvc3QyID0gc3RhbGVGbG9hdC5wYXJlbnRFbGVtZW50OwogICAgICAgIHN0YWxlRmxvYXQucmVtb3ZlKCk7CiAgICAgICAgaWYgKGhvc3QyICYmIGhvc3QyICE9PSBzdGFsZUZsb2F0ICYmICFob3N0Mi5jaGlsZHJlbi5sZW5ndGgpIGhvc3QyLnJlbW92ZSgpOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgaWYgKCFkb2N1bWVudC5ib2R5KSB7IHNldFRpbWVvdXQoKCkgPT4gY3JlYXRlVUkoc2hvd05vdyksIDE4MCk7IHJldHVybjsgfQogICAgbGV0IHVpU3R5bGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtdWktc3R5bGUnKTsKICAgIGlmICghdWlTdHlsZSkgewogICAgICB1aVN0eWxlID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3R5bGUnKTsKICAgICAgdWlTdHlsZS5pZCA9ICd0bC11aS1zdHlsZSc7CiAgICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQodWlTdHlsZSk7CiAgICB9CiAgICB1aVN0eWxlLnRleHRDb250ZW50ID0gZ2V0TWFpblVJU3R5bGVzKCk7CiAgICBjb25zdCBrZXlUeXBlID0gS0VZX1NUQVRVUy50eXBlIHx8IF9zTFMuZ2V0KExTX1RZUEUpIHx8ICdUSFVPTkcnOwogICAgY29uc3Qga2V5VHlwZVVwID0ga2V5VHlwZS50b1VwcGVyQ2FzZSgpOwogICAgY29uc3QgYmFkZ2VDbGFzcyA9IGtleVR5cGVVcCA9PT0gJ1VOTElNSVRFRCcgPyAndGwtYmFkZ2UgdW5saW1pdGVkJyA6IGtleVR5cGVVcCA9PT0gJ1BSRU1JVU0nIHx8IGtleVR5cGVVcCA9PT0gJ1ZJUCcgPyAndGwtYmFkZ2UgdmlwJyA6ICd0bC1iYWRnZSc7CiAgICBjb25zdCBiYWRnZUljb24gPSBrZXlUeXBlVXAgPT09ICdVTkxJTUlURUQnID8gJ/CflKUgVU5MSU1JVEVEJyA6IGtleVR5cGVVcCA9PT0gJ1BSRU1JVU0nIHx8IGtleVR5cGVVcCA9PT0gJ1ZJUCcgPyAn8J+SjiBQUkVNSVVNJyA6ICfwn5SRIFRIxq/hu5xORyc7CiAgICBjb25zdCBleHBTdHIgPSAoKCkgPT4gewogICAgICBjb25zdCBlID0gX3NMUy5nZXQoTFNfRVhQKTsKICAgICAgaWYgKCFlKSByZXR1cm4gJyc7CiAgICAgIGNvbnN0IGQgPSBuZXcgRGF0ZShlKTsKICAgICAgcmV0dXJuIGlzTmFOKGQpID8gJycgOiBgIChleHA6ICR7ZC50b0xvY2FsZURhdGVTdHJpbmcoJ3ZpLVZOJyl9KWA7CiAgICB9KSgpOwogICAgY29uc3QgdGhlbWVDYXJkc0hUTUwgPSBbICdkZWZhdWx0JywgJ2dyYXknLCAncGluaycgXS5tYXAodCA9PiB7CiAgICAgIGNvbnN0IHRJbmZvID0gZ2V0VGhlbWVDb2xvcnModCk7CiAgICAgIGNvbnN0IGlzQWN0aXZlID0gdCA9PT0gQ1VSUkVOVF9USEVNRTsKICAgICAgcmV0dXJuIGA8ZGl2IGNsYXNzPSJ0bC10YyAke2lzQWN0aXZlID8gJ2FjdGl2ZScgOiAnJ30iIGRhdGEtdD0iJHt0fSI+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtdGMtcHJldiIgc3R5bGU9ImJhY2tncm91bmQ6JHt0SW5mby5wcmV2aWV3Qmd9O2JvcmRlcjoxcHggc29saWQgJHt0SW5mby5wcmV2aWV3Qm9yZGVyfTsiPlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC10Yy1wcmV2LWlubmVyIj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJ0bC10Yy1wcmV2LXRleHQiIHN0eWxlPSJjb2xvcjoke3RJbmZvLnByZXZpZXdUZXh0fTsiPiR7dEluZm8udGhlbWVMYWJlbC5yZXBsYWNlKC9eW15cc10rXHMvLCAnJykudG9VcHBlckNhc2UoKX08L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXRjLWxibCI+JHt0SW5mby50aGVtZUxhYmVsfTwvZGl2PlxuICAgICAgICAgICAgPC9kaXY+YDsKICAgIH0pLmpvaW4oJycpOwogICAgY29uc3QgdGMgPSBnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKTsKICAgIGNvbnN0IHdyYXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIHdyYXAuaW5uZXJIVE1MID0gYAogICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1mbG9hdEJ0biI+4pqhPC9idXR0b24+CiAgICAgICAgICAgIDxkaXYgaWQ9InRsLXBhbmVsIiBjbGFzcz0iaGlkZGVuIj4KICAgICAgICAgICAgICAgICR7dGMucGFuZWxFeHRyYSB8fCAnJ30KICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXAtaGVhZGVyIj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1wLWJyYW5kIj4KICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWJyYW5kLWljb24iPvCfmoA8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJ0bC1wLW5hbWUiPlRIScOKTiBUQUkgVMOZIFThu5hJIC8vIEdPRCBNT0RFPC9zcGFuPgogICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0iJHtiYWRnZUNsYXNzfSI+JHtiYWRnZUljb259PC9zcGFuPgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWhkci1yaWdodCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxidXR0b24gaWQ9InRsLXNldHRpbmdzQnRuIiB0aXRsZT0iQ8OgaSDEkeG6t3QgZ2lhbyBkaeG7h24iPuKamTwvYnV0dG9uPgogICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0idGwtZGl2aWRlciI+PC9zcGFuPgogICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1jbG9zZUJ0biI+4pyVPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXNvIiBjbGFzcz0iaGlkZGVuIj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1oZHIiPgogICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0idGwtc28tdGl0bGUiPuKamSBDw4BJIMSQ4bq2VCBHSUFPIERJ4buGTjwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtc29DbG9zZSI+4pyVPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tYm9keSI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWxibCI+8J+OqCBDaOG7jW4gbcOgdSBz4bqvYyBnaWFvIGRp4buHbjwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC10aGVtZS1jYXJkcyI+JHt0aGVtZUNhcmRzSFRNTH08L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tZGl2aWRlciI+PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWhpbnQiPsOBcCBk4bulbmcgbmdheSBs4bqtcCB04bupYyBjaG8gdG/DoG4gYuG7mSBnaWFvIGRp4buHbjxicj5r4buDIGPhuqMgbcOgbiBow6xuaCDEkcSDbmcgbmjhuq1wIHbDoCB0aMO0bmcgYsOhbyBrZXk8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tZGl2aWRlciI+PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWxibCI+8J+UkSBRdeG6o24gbMO9IGtleTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0bC1jaGFuZ2Uta2V5IiBpZD0idGwtY2hhbmdlS2V5Ij7wn5SEIMSQ4buUSSBLRVk8L2J1dHRvbj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtaGludCIgc3R5bGU9Im1hcmdpbi10b3A6NHB4OyI+WG/DoSBrZXkgaGnhu4duIHThuqFpIHbDoCBxdWF5IHbhu4EgbcOgbiBow6xuaCDEkcSDbmcgbmjhuq1wPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXRhYkJhciI+CiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtdGFiIGFjdGl2ZSIgZGF0YS1wYW5lPSJmdW5jIj7imqEgQ2jhu6ljIG7Eg25nPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtdGFiIiBkYXRhLXBhbmU9InN1cHBvcnQiPvCfkqwgSOG7lyB0cuG7ozwvYnV0dG9uPgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1wYW5lIiBpZD0idGwtcGFuZS1mdW5jIj4KICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLWJvZHkiPgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InBhbmVsLWxlZnQiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzZWN0LXRpdGxlIj7imqEgVHLhuqFuZyB0aMOhaSBo4buHIHRo4buRbmc8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic3RhdHVzLXJvdyI+4pyFIE7huqFwIGThu68gbGnhu4d1OiZuYnNwOzxzcGFuIGlkPSJ0bC1xY291bnQiIHN0eWxlPSJjb2xvcjojMzRkMzk5O2ZvbnQtd2VpZ2h0OjcwMDsiPjA8L3NwYW4+Jm5ic3A7Y8OidTwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0dXMtcm93Ij7wn5SNIENo4bq/IMSR4buZOiZuYnNwOzxzcGFuIGlkPSJ0bC1tb2RlLWRldGVjdGVkIiBzdHlsZT0iY29sb3I6JHt0Yy5jMX07Zm9udC13ZWlnaHQ6NzAwOyI+UFJBQ1RJQ0U8L3NwYW4+PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InN0YXR1cy1yb3ciPvCflJAgS2V5OiZuYnNwOzxzcGFuIHN0eWxlPSJjb2xvcjojZmJiZjI0OyI+JHtrZXlUeXBlfTwvc3Bhbj4ke2V4cFN0cn08L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY29uc29sZS13cmFwIiBpZD0idGwtbG9nYm94Ij48L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJwYW5lbC1yaWdodCI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtZ3JvdXAiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1sYWJlbCI+4pqZIENo4bq/IMSR4buZIHbGsOG7o3QgcsOgbzwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1yb3ciPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJjdHJsLXJvdy1pY29uIj7wn46TPC9zcGFuPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxzZWxlY3QgaWQ9InRsLW1vZGVTZWxlY3QiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJwcmFjdGljZSI+THV54buHbiBU4bqtcDwvb3B0aW9uPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJleGFtIiBzZWxlY3RlZD5LaeG7g20gVHJhPC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9InZpZGVvIj5WaWRlbyBRdWl6PC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPC9zZWxlY3Q+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtZ3JvdXAiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1sYWJlbCI+4o+xIFRo4budaSBnaWFuIGzDoG0gYsOgaSAocGjDunQpPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLXJvdyI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9ImN0cmwtcm93LWljb24iPuKPsDwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8aW5wdXQgdHlwZT0ibnVtYmVyIiBzdGVwPSIwLjAxIiBjbGFzcz0iZ29kLWlucHV0IiBpZD0idGwtZ29kLXRpbWUiCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHBsYWNlaG9sZGVyPSJU4buxIHJhbmRvbSAxMOKAkzMwIHBow7p0IGtoaSBjaMawYSBuaOG6rXAgwrcgbmjhuq1wIHRheSDEkeG7gyB0w7l5IGNo4buJbmggKHZkIDI1LjMwID0gMjVwMzBzKSI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9ImN0cmwtZ3JvdXAiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0iY3RybC1sYWJlbCI+8J+OryDEkGnhu4NtIG3hu6VjIHRpw6p1PC9kaXY+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLXJvdyI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9ImN0cmwtcm93LWljb24iPuKtkDwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8c2VsZWN0IGlkPSJ0bC1nb2QtdGFyZ2V0LXNjb3JlIj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iNyI+N8SRPC9vcHRpb24+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IjgiPjjEkTwvb3B0aW9uPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSI5Ij45xJE8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iMTAiIHNlbGVjdGVkPjEwxJE8L29wdGlvbj4KICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L3NlbGVjdD4KICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0icGFuZWwtYWN0aW9uIj4KICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1maXJlQnRuIj7ilrYgQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk08L2J1dHRvbj4KICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1wYW5lIGhpZGRlbiIgaWQ9InRsLXBhbmUtc3VwcG9ydCI+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLWNhcmQiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWxhYmVsIj7irZAgU2FvIHTDoGkga2hv4bqjbiBPTE08L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLXJvdyI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8aW5wdXQgdHlwZT0ibnVtYmVyIiBpZD0idGwtc3VwLXN0YXJzIiBtaW49IjAiIHN0ZXA9IjEiIHBsYWNlaG9sZGVyPSJWRDogMjE4MiI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0bC1zdXAtc2F2ZSIgaWQ9InRsLXN1cC1zdGFycy1zYXZlIj7wn5K+IEzGsHUgU2FvPC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdXAtdmFsIiBpZD0idGwtc3VwLXN0YXJzLXZhbCI+4q2QIENoxrBhIHThuqNp4oCmPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLWNhcmQiPgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJjdHJsLWxhYmVsIj7wn6qZIFh1IHTDoGkga2hv4bqjbiBPTE08L2Rpdj4KICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3VwLXJvdyI+CiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8aW5wdXQgdHlwZT0ibnVtYmVyIiBpZD0idGwtc3VwLWNvaW5zIiBtaW49IjAiIHN0ZXA9IjEiIHBsYWNlaG9sZGVyPSJWRDogMzAiPgogICAgICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtc3VwLXNhdmUiIGlkPSJ0bC1zdXAtY29pbnMtc2F2ZSI+8J+SviBMxrB1IFh1PC9idXR0b24+CiAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdXAtdmFsIiBpZD0idGwtc3VwLWNvaW5zLXZhbCI+8J+qmSBDaMawYSB04bqjaeKApjwvZGl2PgogICAgICAgICAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWhpbnQiIHN0eWxlPSJwYWRkaW5nOjAgMTFweCAxMHB4Ij5TYW8gLyBYdSBsxrB1IHRoZW8gdMOgaSBraG/huqNuIE9MTSDEkWFuZyDEkcSDbmcgbmjhuq1wOyBraGkgYuG6pW0gTMawdSBz4bq9IGhp4buDbiB0aOG7iyDhuqNvIHPhu5EgbeG7m2kgbmdheSB0csOqbiBoZWFkZXIgb2xtLnZuIChjaOG7iSDEkeG7lWkgZ2lhbyBkaeG7h24sIGtow7RuZyDEkeG7lWkgZOG7ryBsaeG7h3UgdGjhuq10KS48L2Rpdj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdXAtcm93IiBzdHlsZT0ibWFyZ2luOjhweCAxMXB4IDEycHgiPgogICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0bC1zdXAtc2F2ZSIgaWQ9InRsLXN1cC1yZXNldCIgc3R5bGU9ImJhY2tncm91bmQ6JHt0Yy5wYW5lbEluc2V0fTtib3JkZXI6MXB4IHNvbGlkICR7dGMuc2VsZWN0Qm9yZGVyfTtjb2xvcjoke3RjLnRleHRTdHJvbmd9OyI+4oa6IFhvw6EgdMO5eSBjaOG7iW5oIGhp4buDbiB0aOG7iyBTYW8vWHU8L2J1dHRvbj4KICAgICAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgICAgIDwvZGl2PiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1wLWZvb3RlciIgY2xhc3M9ImZvb3RlciI+CiAgICAgICAgICAgICAgICAgICAgPHNwYW4+R09EIE1PREUgLy8gTUFYIFNFQ1VSRTwvc3Bhbj4KICAgICAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1zdnJXcmFwIiBzdHlsZT0iZGlzcGxheTpub25lO2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NXB4OyI+CiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXN2ckRvdCIgc3R5bGU9IndpZHRoOjdweDtoZWlnaHQ6N3B4O2JvcmRlci1yYWRpdXM6NTAlO2JhY2tncm91bmQ6IzM4YmRmODtib3gtc2hhZG93OjAgMCA5cHggcmdiYSg1NiwxODksMjQ4LDAuODUpO2FuaW1hdGlvbjpjb25uQmxpbmsgMS40cyBlYXNlLWluLW91dCBpbmZpbml0ZTsiPjwvZGl2PgogICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBpZD0idGwtc3ZyU3RhdHVzIiBzdHlsZT0iY29sb3I6IzM4YmRmODtmb250LXdlaWdodDo2MDA7Ij5PbmxpbmU8L3NwYW4+CiAgICAgICAgICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgICAgPC9kaXY+YDsKICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQod3JhcCk7CiAgICB0cnkgeyBfc3RhcnRMb2dvV2F0Y2hlcigpOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgX3N0YXJ0T2xtU3RhdE9ic2VydmVyKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBfc2NoZWR1bGVBbnNGaWxlUmVzY3VlKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBmbG9hdEJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgY29uc3QgcGFuZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcGFuZWwnKTsKICAgIHRyeSB7IGZsb2F0QnRuLnN0eWxlLmNvbG9yID0gKGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpLmZpcmVUZXh0KSB8fCAnI2ZmZmZmZic7IH0gY2F0Y2ggKF8pIHt9CiAgICBmbG9hdEJ0bi5vbmNsaWNrID0gKCkgPT4geyBpZiAoX2ZiTW92ZWQpIHsgX2ZiTW92ZWQgPSBmYWxzZTsgcmV0dXJuOyB9IHRyeSB7IF9sb2FkRmxvYXRMb2dvKCk7IH0gY2F0Y2ggKF8pIHt9IHBhbmVsLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGRlbicpOyB9OwogICAgbGV0IF9mYkRyYWcgPSBudWxsLCBfZmJNb3ZlZCA9IGZhbHNlOwogICAgZmxvYXRCdG4uYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vkb3duJywgZnVuY3Rpb24gKGUpIHsKICAgICAgX2ZiRHJhZyA9IHsgeDogZS5jbGllbnRYLCB5OiBlLmNsaWVudFksIGw6IGZsb2F0QnRuLm9mZnNldExlZnQsIHQ6IGZsb2F0QnRuLm9mZnNldFRvcCwgbW92ZWQ6IGZhbHNlIH07CiAgICB9KTsKICAgIGZsb2F0QnRuLmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoc3RhcnQnLCBmdW5jdGlvbiAoZSkgewogICAgICBjb25zdCB0ID0gZS50b3VjaGVzICYmIGUudG91Y2hlc1swXTsgaWYgKCF0KSByZXR1cm47CiAgICAgIF9mYkRyYWcgPSB7IHg6IHQuY2xpZW50WCwgeTogdC5jbGllbnRZLCBsOiBmbG9hdEJ0bi5vZmZzZXRMZWZ0LCB0OiBmbG9hdEJ0bi5vZmZzZXRUb3AsIG1vdmVkOiBmYWxzZSB9OwogICAgfSwgeyBwYXNzaXZlOiB0cnVlIH0pOwogICAgZnVuY3Rpb24gX2ZiTW92ZShlKSB7CiAgICAgIGlmICghX2ZiRHJhZykgcmV0dXJuOwogICAgICBjb25zdCBwdCA9IGUudG91Y2hlcyA/IGUudG91Y2hlc1swXSA6IGU7CiAgICAgIGNvbnN0IGR4ID0gcHQuY2xpZW50WCAtIF9mYkRyYWcueCwgZHkgPSBwdC5jbGllbnRZIC0gX2ZiRHJhZy55OwogICAgICBpZiAoTWF0aC5hYnMoZHgpICsgTWF0aC5hYnMoZHkpID4gNSkgeyBfZmJEcmFnLm1vdmVkID0gdHJ1ZTsgX2ZiTW92ZWQgPSB0cnVlOyB9CiAgICAgIGlmICghX2ZiRHJhZy5tb3ZlZCkgcmV0dXJuOwogICAgICBmbG9hdEJ0bi5zdHlsZS5yaWdodCA9ICdhdXRvJzsKICAgICAgZmxvYXRCdG4uc3R5bGUuYm90dG9tID0gJ2F1dG8nOwogICAgICBmbG9hdEJ0bi5zdHlsZS5sZWZ0ID0gTWF0aC5tYXgoNiwgTWF0aC5taW4od2luZG93LmlubmVyV2lkdGggLSA2MiwgX2ZiRHJhZy5sICsgZHgpKSArICdweCc7CiAgICAgIGZsb2F0QnRuLnN0eWxlLnRvcCA9IE1hdGgubWF4KDYsIE1hdGgubWluKHdpbmRvdy5pbm5lckhlaWdodCAtIDYyLCBfZmJEcmFnLnQgKyBkeSkpICsgJ3B4JzsKICAgICAgaWYgKGUuY2FuY2VsYWJsZSAmJiBlLnR5cGUgPT09ICd0b3VjaG1vdmUnKSBlLnByZXZlbnREZWZhdWx0KCk7CiAgICB9CiAgICBmdW5jdGlvbiBfZmJFbmQoKSB7IF9mYkRyYWcgPSBudWxsOyB9CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZW1vdmUnLCBfZmJNb3ZlKTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNobW92ZScsIF9mYk1vdmUsIHsgcGFzc2l2ZTogZmFsc2UgfSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZXVwJywgX2ZiRW5kKTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoZW5kJywgX2ZiRW5kKTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1jbG9zZUJ0bicpLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgIHBhbmVsLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgICBjb25zdCBzbyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zbycpOwogICAgICBpZiAoc28pIHNvLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgfTsKICAgIGNvbnN0IHRhYkJ0bnMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtdGFiJyk7CiAgICB0YWJCdG5zLmZvckVhY2goZnVuY3Rpb24gKGIpIHsKICAgICAgYi5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsIGZ1bmN0aW9uICgpIHsKICAgICAgICB0YWJCdG5zLmZvckVhY2goZnVuY3Rpb24gKHgpIHsgeC5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCB4ID09PSBiKTsgfSk7CiAgICAgICAgWydmdW5jJywgJ3N1cHBvcnQnXS5mb3JFYWNoKGZ1bmN0aW9uIChwKSB7CiAgICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lLScgKyBwKTsKICAgICAgICAgIGlmIChlbCkgZWwuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZGVuJywgcCAhPT0gYi5kYXRhc2V0LnBhbmUpOwogICAgICAgIH0pOwogICAgICAgIGlmIChiLmRhdGFzZXQucGFuZSA9PT0gJ3N1cHBvcnQnKSBfbG9hZFN1cHBvcnRTdGF0cygpOwogICAgICB9KTsKICAgIH0pOwogICAgY29uc3Qgc3RhcnNTYXZlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXN1cC1zdGFycy1zYXZlJyk7CiAgICBjb25zdCBjb2luc1NhdmUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc3VwLWNvaW5zLXNhdmUnKTsKICAgIGlmIChzdGFyc1NhdmUpIHN0YXJzU2F2ZS5vbmNsaWNrID0gKCkgPT4gX3NhdmVTdXBwb3J0KCdzdGFycycpOwogICAgaWYgKGNvaW5zU2F2ZSkgY29pbnNTYXZlLm9uY2xpY2sgPSAoKSA9PiBfc2F2ZVN1cHBvcnQoJ2NvaW5zJyk7CiAgICBjb25zdCByZXNldFN1cEJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdXAtcmVzZXQnKTsKICAgIGlmIChyZXNldFN1cEJ0bikgcmVzZXRTdXBCdG4ub25jbGljayA9ICgpID0+IHsKICAgICAgX2FwcGx5T2xtU3RhdE92ZXJyaWRlKCdzdGFycycsIG51bGwpOwogICAgICBfYXBwbHlPbG1TdGF0T3ZlcnJpZGUoJ2NvaW5zJywgbnVsbCk7CiAgICAgIGFkZExvZygn4oa6IMSQw6MgeG/DoSB0w7l5IGNo4buJbmggaGnhu4NuIHRo4buLIFNhby9YdSAodHLhu58gduG7gSBz4buRIGdpYW8gZGnhu4duIGfhu5FjIGtoaSB04bqjaSBs4bqhaSB0cmFuZykuJywgJ3dhcm4nKTsKICAgIH07ICAgIGNvbnN0IGhkciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wLWhlYWRlcicpOwogICAgbGV0IGlzRHJhZ2dpbmcgPSBmYWxzZSwgc3RhcnRYID0gMCwgc3RhcnRZID0gMCwgaW5pdExlZnQgPSAwLCBpbml0VG9wID0gMDsKICAgIGlmIChoZHIpIHsKICAgICAgaGRyLmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNlZG93bicsIGUgPT4gewogICAgICAgIGlmIChlLnRhcmdldC5pZCA9PT0gJ3RsLWNsb3NlQnRuJyB8fCBlLnRhcmdldC5pZCA9PT0gJ3RsLXNldHRpbmdzQnRuJykgcmV0dXJuOwogICAgICAgIGlzRHJhZ2dpbmcgPSB0cnVlOwogICAgICAgIHN0YXJ0WCA9IGUuY2xpZW50WDsKICAgICAgICBzdGFydFkgPSBlLmNsaWVudFk7CiAgICAgICAgY29uc3QgciA9IHBhbmVsLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgICAgIGluaXRMZWZ0ID0gci5sZWZ0OwogICAgICAgIGluaXRUb3AgPSByLnRvcDsKICAgICAgfSk7CiAgICAgIGhkci5hZGRFdmVudExpc3RlbmVyKCd0b3VjaHN0YXJ0JywgZSA9PiB7CiAgICAgICAgY29uc3QgdCA9IGUudG91Y2hlcyAmJiBlLnRvdWNoZXNbMF07CiAgICAgICAgaWYgKCF0IHx8IGUudGFyZ2V0LmlkID09PSAndGwtY2xvc2VCdG4nIHx8IGUudGFyZ2V0LmlkID09PSAndGwtc2V0dGluZ3NCdG4nKSByZXR1cm47CiAgICAgICAgaXNEcmFnZ2luZyA9IHRydWU7CiAgICAgICAgc3RhcnRYID0gdC5jbGllbnRYOwogICAgICAgIHN0YXJ0WSA9IHQuY2xpZW50WTsKICAgICAgICBjb25zdCByID0gcGFuZWwuZ2V0Qm91bmRpbmdDbGllbnRSZWN0KCk7CiAgICAgICAgaW5pdExlZnQgPSByLmxlZnQ7CiAgICAgICAgaW5pdFRvcCA9IHIudG9wOwogICAgICB9LCB7IHBhc3NpdmU6IHRydWUgfSk7CiAgICB9CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCd0b3VjaG1vdmUnLCBlID0+IHsKICAgICAgaWYgKCFpc0RyYWdnaW5nKSByZXR1cm47CiAgICAgIGNvbnN0IHQgPSBlLnRvdWNoZXMgJiYgZS50b3VjaGVzWzBdOwogICAgICBpZiAoIXQpIHJldHVybjsKICAgICAgcGFuZWwuc3R5bGUubGVmdCA9IGluaXRMZWZ0ICsgdC5jbGllbnRYIC0gc3RhcnRYICsgJ3B4JzsKICAgICAgcGFuZWwuc3R5bGUudG9wID0gaW5pdFRvcCArIHQuY2xpZW50WSAtIHN0YXJ0WSArICdweCc7CiAgICAgIHBhbmVsLnN0eWxlLnRyYW5zZm9ybSA9ICdub25lJzsKICAgIH0sIHsgcGFzc2l2ZTogdHJ1ZSB9KTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoZW5kJywgKCkgPT4geyBpc0RyYWdnaW5nID0gZmFsc2U7IH0pOwogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vtb3ZlJywgZSA9PiB7CiAgICAgIGlmICghaXNEcmFnZ2luZykgcmV0dXJuOwogICAgICBwYW5lbC5zdHlsZS5sZWZ0ID0gaW5pdExlZnQgKyBlLmNsaWVudFggLSBzdGFydFggKyAncHgnOwogICAgICBwYW5lbC5zdHlsZS50b3AgPSBpbml0VG9wICsgZS5jbGllbnRZIC0gc3RhcnRZICsgJ3B4JzsKICAgICAgcGFuZWwuc3R5bGUudHJhbnNmb3JtID0gJ25vbmUnOwogICAgfSk7CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZXVwJywgKCkgPT4gewogICAgICBpc0RyYWdnaW5nID0gZmFsc2U7CiAgICB9KTsKICAgIGNvbnN0IHNvID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXNvJyk7CiAgICBjb25zdCBzZXR0aW5nc0J0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zZXR0aW5nc0J0bicpOwogICAgY29uc3Qgc29DbG9zZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zb0Nsb3NlJyk7CiAgICBpZiAoc2V0dGluZ3NCdG4gJiYgc28pIHsKICAgICAgc2V0dGluZ3NCdG4ub25jbGljayA9ICgpID0+IHsKICAgICAgICBjb25zdCBpc09wZW4gPSAhc28uY2xhc3NMaXN0LmNvbnRhaW5zKCdoaWRkZW4nKTsKICAgICAgICBzby5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nKTsKICAgICAgICBzZXR0aW5nc0J0bi5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCAhaXNPcGVuKTsKICAgICAgfTsKICAgIH0KICAgIGlmIChzb0Nsb3NlKSB7CiAgICAgIHNvQ2xvc2Uub25jbGljayA9ICgpID0+IHsKICAgICAgICBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgICBpZiAoc2V0dGluZ3NCdG4pIHNldHRpbmdzQnRuLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwogICAgICB9OwogICAgfQogICAgaWYgKHNvKSB7CiAgICAgIHNvLnF1ZXJ5U2VsZWN0b3JBbGwoJy50bC10YycpLmZvckVhY2goY2FyZCA9PiB7CiAgICAgICAgY2FyZC5hZGRFdmVudExpc3RlbmVyKCdjbGljaycsICgpID0+IHsKICAgICAgICAgIGNvbnN0IG5ld1RoZW1lID0gY2FyZC5kYXRhc2V0LnQ7CiAgICAgICAgICBpZiAobmV3VGhlbWUgPT09IENVUlJFTlRfVEhFTUUpIHsKICAgICAgICAgICAgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgICAgICAgIGlmIChzZXR0aW5nc0J0bikgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIHNvLnF1ZXJ5U2VsZWN0b3JBbGwoJy50bC10YycpLmZvckVhY2goYyA9PiB7CiAgICAgICAgICAgIGMuY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgYy5kYXRhc2V0LnQgPT09IG5ld1RoZW1lKTsKICAgICAgICAgIH0pOwogICAgICAgICAgYXBwbHlUaGVtZUxpdmUobmV3VGhlbWUpOwogICAgICAgICAgX3Bvc3RVaVRoZW1lKG5ld1RoZW1lKTsKICAgICAgICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICAgICAgICBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgICAgICAgaWYgKHNldHRpbmdzQnRuKSBzZXR0aW5nc0J0bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICAgICAgICAgIH0sIDMyMCk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgfQogICAgY29uc3QgbW9kZVNlbGVjdCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tb2RlU2VsZWN0Jyk7CiAgICBjb25zdCBkZXRlY3RlZE1vZGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZS1kZXRlY3RlZCcpOwogICAgaWYgKG1vZGVTZWxlY3QpIHsKICAgICAgbW9kZVNlbGVjdC5hZGRFdmVudExpc3RlbmVyKCdjaGFuZ2UnLCBmdW5jdGlvbigpIHsKICAgICAgICBpZiAoZGV0ZWN0ZWRNb2RlKSBkZXRlY3RlZE1vZGUudGV4dENvbnRlbnQgPSB0aGlzLnZhbHVlLnRvVXBwZXJDYXNlKCk7CiAgICAgIH0pOwogICAgfQogICAgdmFyIF9nb2RUaW1lQ3VzdG9tID0gZmFsc2U7CiAgICBmdW5jdGlvbiBfcmFuZEV4YW1UaW1lKCkgeyB2YXIgbSA9IDEwICsgTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogMjEpOyB2YXIgc2VjID0gTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogNjApOyByZXR1cm4gbSArICcuJyArIFN0cmluZyhzZWMpLnBhZFN0YXJ0KDIsICcwJyk7IH0gCiAgICBmdW5jdGlvbiBfc3luY0dvZFRpbWVBdXRvKCkgewogICAgICB2YXIgaW5wID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10aW1lJyk7CiAgICAgIGlmICghaW5wIHx8IF9nb2RUaW1lQ3VzdG9tKSByZXR1cm47CiAgICAgIGlucC52YWx1ZSA9IF9yYW5kRXhhbVRpbWUoKTsKICAgICAgdHJ5IHsgd2luZG93Ll9fdGxHb2RUaW1lQ3VzdG9tID0gZmFsc2U7IH0gY2F0Y2ggKF8pIHt9CiAgICB9CiAgICB2YXIgX2dvZFRpbWVFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGltZScpOwogICAgaWYgKF9nb2RUaW1lRWwpIHsKICAgICAgWydpbnB1dCcsICdjaGFuZ2UnLCAnYmx1cicsICdwYXN0ZScsICdrZXlkb3duJ10uZm9yRWFjaChmdW5jdGlvbihldikgewogICAgICAgIF9nb2RUaW1lRWwuYWRkRXZlbnRMaXN0ZW5lcihldiwgZnVuY3Rpb24oKSB7CiAgICAgICAgICBfZ29kVGltZUN1c3RvbSA9IHRydWU7CiAgICAgICAgICB0cnkgeyB3aW5kb3cuX190bEdvZFRpbWVDdXN0b20gPSB0cnVlOyB9IGNhdGNoIChfKSB7fQogICAgICAgIH0pOwogICAgICB9KTsKICAgICAgX3N5bmNHb2RUaW1lQXV0bygpOwogICAgfQogICAgYXN5bmMgZnVuY3Rpb24gZm9yY2VGZXRjaFF1ZXN0aW9ucygpIHsKICAgICAgdHJ5IHsKICAgICAgICBmb3JjZUdldE1ldGEoKTsKICAgICAgICBjb25zdCBVVyA9IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYnVmKSkgewogICAgICAgICAgICBmb3IgKGxldCBpID0gMDsgaSA8IGJ1Zi5sZW5ndGg7IGkrKykgewogICAgICAgICAgICAgIGNvbnN0IGl0ID0gYnVmW2ldOwogICAgICAgICAgICAgIGlmIChpdCAmJiBpdC51cmwgJiYgaXQudGV4dCkgewogICAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoaXQudXJsLCBpdC50ZXh0KTsKICAgICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHsgdHJ5IHsgcmVzY3VlQW5zRmlsZVJlcXVlc3QoKTsgfSBjYXRjaCAoXykge30gcmV0dXJuIHRydWU7IH0KICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcmVzTGlzdCA9ICh0eXBlb2YgcGVyZm9ybWFuY2UgIT09ICd1bmRlZmluZWQnICYmIHBlcmZvcm1hbmNlLmdldEVudHJpZXNCeVR5cGUpID8gcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSgncmVzb3VyY2UnKSA6IFtdOwogICAgICAgICAgZm9yIChsZXQgcmkgPSAwOyByaSA8IHJlc0xpc3QubGVuZ3RoOyByaSsrKSB7CiAgICAgICAgICAgIGNvbnN0IHUgPSByZXNMaXN0W3JpXS5uYW1lIHx8ICcnOwogICAgICAgICAgICBpZiAoIXUgfHwgdS5pbmRleE9mKFNFUlZFUl9CQVNFKSAhPT0gLTEpIGNvbnRpbnVlOwogICAgICAgICAgICBpZiAoISh1LmluZGV4T2YoJ2dldC1xdWVzdGlvbicpICE9PSAtMSB8fCB1LmluZGV4T2YoJ2dldC10ZXN0JykgIT09IC0xIHx8IEFQSV9LRVlXT1JEUy5zb21lKGsgPT4gdS5pbmRleE9mKGspICE9PSAtMSkpKSBjb250aW51ZTsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICBjb25zdCByMiA9IGF3YWl0IGZldGNoKHUsIHsgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywgY2FjaGU6ICduby1jYWNoZScgfSk7CiAgICAgICAgICAgICAgaWYgKHIyICYmIHIyLm9rKSB7CiAgICAgICAgICAgICAgICBjb25zdCB0MiA9IGF3YWl0IHIyLnRleHQoKTsKICAgICAgICAgICAgICAgIHRyeSB7IGhhbmRsZVJhd1Jlc3BvbnNlKHUsIHQyKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgeyB0cnkgeyByZXNjdWVBbnNGaWxlUmVxdWVzdCgpOyB9IGNhdGNoIChfKSB7fSByZXR1cm4gdHJ1ZTsgfQogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgY29uc3QgbGFzdCA9IFVXLl9fdGxfbGFzdF9xcmVxOwogICAgICAgIGlmIChsYXN0ICYmIGxhc3QudXJsKSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBjb25zdCBmb3B0cyA9IHsKICAgICAgICAgICAgICBtZXRob2Q6IGxhc3QubWV0aG9kIHx8ICdHRVQnLAogICAgICAgICAgICAgIGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsCiAgICAgICAgICAgICAgY2FjaGU6ICduby1jYWNoZScKICAgICAgICAgICAgfTsKICAgICAgICAgICAgaWYgKGxhc3QuYm9keSAmJiAobGFzdC5tZXRob2QgfHwgJ0dFVCcpLnRvVXBwZXJDYXNlKCkgIT09ICdHRVQnKSB7CiAgICAgICAgICAgICAgZm9wdHMuaGVhZGVycyA9IHsKICAgICAgICAgICAgICAgICdDb250ZW50LVR5cGUnOiAnYXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkOyBjaGFyc2V0PVVURi04JywKICAgICAgICAgICAgICAgICdYLVJlcXVlc3RlZC1XaXRoJzogJ1hNTEh0dHBSZXF1ZXN0JwogICAgICAgICAgICAgIH07CiAgICAgICAgICAgICAgZm9wdHMuYm9keSA9IGxhc3QuYm9keTsKICAgICAgICAgICAgfQogICAgICAgICAgICBjb25zdCByZXMgPSBhd2FpdCBmZXRjaChsYXN0LnVybCwgZm9wdHMpOwogICAgICAgICAgICBpZiAocmVzLm9rKSB7CiAgICAgICAgICAgICAgY29uc3QgdHh0ID0gYXdhaXQgcmVzLnRleHQoKTsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UobGFzdC51cmwsIHR4dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgICAgICBjb25zb2xlLndhcm4oJ1tUTF0gcmVwbGF5IGZhaWwnLCBlKTsKICAgICAgICAgIH0KICAgICAgICB9CiAgICAgICAgcmV0dXJuIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgcmV0dXJuIGZhbHNlOwogICAgICB9CiAgICB9CiAgICBmdW5jdGlvbiBfYXBwbHlFeGFtVGltZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGlucCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1nb2QtdGltZSIpOwogICAgICBpZiAoIWlucCkgcmV0dXJuOwogICAgICBjb25zdCBtb2RlRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgidGwtbW9kZVNlbGVjdCIpOwogICAgICBjb25zdCBtb2RlID0gbW9kZUVsID8gbW9kZUVsLnZhbHVlIDogImV4YW0iOwogICAgICBpZiAoIV9nb2RUaW1lQ3VzdG9tICYmICFTdHJpbmcoaW5wLnZhbHVlIHx8ICIiKS50cmltKCkpIF9zeW5jR29kVGltZUF1dG8oKTsKICAgICAgY29uc3QgcyA9IFN0cmluZyhpbnAudmFsdWUgfHwgIiIpLnRyaW0oKSB8fCAiMTAuMDAiOwogICAgICBjb25zdCBwYXJ0cyA9IHMuc3BsaXQoL1suOl0vKTsKICAgICAgY29uc3QgbWlucyA9IHBhcnNlSW50KHBhcnRzWzBdKSB8fCAwOwogICAgICBsZXQgc2VjcyA9IHBhcnNlSW50KHBhcnRzWzFdIHx8ICIwIik7IGlmIChpc05hTihzZWNzKSkgc2VjcyA9IDA7CiAgICAgIGNvbnN0IHRvdGFsID0gTWF0aC5tYXgoMzAsIG1pbnMgKiA2MCArIHNlY3MpOwogICAgICB0cnkgeyB3aW5kb3cudG90YWxfdGltZSA9IHRvdGFsOyB9IGNhdGNoIChfKSB7fQogICAgICBjb25zdCBtbSA9IFN0cmluZyhNYXRoLmZsb29yKHRvdGFsIC8gNjApKS5wYWRTdGFydCgyLCAiMCIpOwogICAgICBjb25zdCBzcyA9IFN0cmluZyh0b3RhbCAlIDYwKS5wYWRTdGFydCgyLCAiMCIpOwogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCIudGltZS1jb3VudGRvd24sW2NsYXNzKj1jb3VudGRvd25dLFtpZCo9Y291bnRkb3duXSxbY2xhc3MqPXRpbWVyXSwjdGltZS1sZWZ0LCNleGFtLXRpbWVyIikuZm9yRWFjaChmdW5jdGlvbihlbCkgewogICAgICAgIGlmIChlbCAmJiBlbC50ZXh0Q29udGVudCAmJiAvXGR7MSwyfTpcZHsyfS8udGVzdChlbC50ZXh0Q29udGVudCkpIGVsLnRleHRDb250ZW50ID0gbW0gKyAiOiIgKyBzczsKICAgICAgfSk7CiAgICAgIGFkZExvZygi4o+x77iPIMSQ4bq3dCB0aOG7nWkgZ2lhbiBsw6BtIGLDoGk6ICIgKyBtaW5zICsgIiBwaMO6dCAiICsgc2VjcyArICIgZ2nDonkgKCIgKyBtbSArICI6IiArIHNzICsgIikuIiwgImluZm8iKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGNvbnN0IGZpcmVCdG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmlyZUJ0bicpOwogICAgZnVuY3Rpb24gX3RndFNjb3JlVmFsKCl7CiAgICAgIHRyeSB7CiAgICAgICAgdmFyIF9lbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGFyZ2V0LXNjb3JlJyk7CiAgICAgICAgdmFyIF92ID0gX2VsID8gcGFyc2VGbG9hdChfZWwudmFsdWUpIDogMTA7CiAgICAgICAgaWYgKCFpc0Zpbml0ZShfdikpIF92ID0gMTA7CiAgICAgICAgcmV0dXJuIE1hdGgubWluKDEwLCBNYXRoLm1heCg3LCBfdikpOwogICAgICB9IGNhdGNoIChfKSB7IHJldHVybiAxMDsgfQogICAgfQogICAgZnVuY3Rpb24gdXBkYXRlRmlyZUxhYmVsKCl7CiAgICAgIGlmICghZmlyZUJ0bikgcmV0dXJuOwogICAgICB0cnkgeyBmaXJlQnRuLnN0eWxlLmNvbG9yID0gKGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpLmZpcmVUZXh0KSB8fCAnI2ZmZmZmZic7IGZpcmVCdG4uc3R5bGUudGV4dFNoYWRvdyA9ICcwIDFweCA0cHggcmdiYSgwLDAsMCwwLjQyKSc7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIHZhciBfdiA9IF90Z3RTY29yZVZhbCgpOwogICAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgICAgZmlyZUJ0bi5pbm5lckhUTUwgPSAn8J+UkiBDSFXhuqhOIELhu4o4SSAnICsgX3YgKyAnIMSQSeG7gk0gKENI4buOIFBSRU1JVU0pJzsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKCFmaXJlQnRuLmRpc2FibGVkKSBmaXJlQnRuLnRleHRDb250ZW50ID0gJ/CfkqUgQ0hV4bqoTiBC4buKOEkgJyArIF92ICsgJyDEkEnhu4JNJzsKICAgIH0KICAgIGlmICghaXNQcmVtaXVtS2V5KCkpIHsKICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgIGZpcmVCdG4uc3R5bGUuYmFja2dyb3VuZCA9ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0NDQsIzY2NiknOwogICAgICBmaXJlQnRuLnN0eWxlLmN1cnNvciA9ICdub3QtYWxsb3dlZCc7CiAgICAgIGZpcmVCdG4uc3R5bGUub3BhY2l0eSA9ICcwLjYnOwogICAgICBmaXJlQnRuLnRpdGxlID0gJ0No4bupYyBuxINuZyBuw6B5IGNo4buJIGTDoG5oIGNobyBrZXkgUFJFTUlVTS4gTGnDqm4gaOG7hyDEkeG7gyBuw6JuZyBj4bqlcCEnOwogICAgICBmaXJlQnRuLm9uY2xpY2sgPSBlID0+IHsKICAgICAgICBlLnByZXZlbnREZWZhdWx0KCk7CiAgICAgICAgYWRkTG9nKCfwn5SSIENo4bupYyBuxINuZyBuw6B5IHnDqnUgY+G6p3Uga2V5IFBSRU1JVU0hJywgJ2VycicpOwogICAgICAgIGFkZExvZygn8J+SjiBMacOqbiBo4buHIGFkbWluIMSR4buDIG7Dom5nIGPhuqVwIGtleSBQUkVNSVVNLicsICd3YXJuJyk7CiAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgIGljb246ICfwn5SSJywKICAgICAgICAgIHRpdGxlOiAnWcOKVSBD4bqmVSBLRVkgUFJFTUlVTScsCiAgICAgICAgICBsaW5lczogWyAnQ2jhu6ljIG7Eg25nIDxiPiJDSFXhuqhOIELhu4ogMTAgxJBJ4buCTSI8L2I+IGNo4buJIGTDoG5oIGNobyBrZXkgUFJFTUlVTSEnLCBgS2V5IGPhu6dhIGLhuqFuIGzDoCBrZXkgPGI+JHsoS0VZX1NUQVRVUy50eXBlIHx8ICdUSMav4bucTkcnKS50b1VwcGVyQ2FzZSgpfTwvYj4uYCwgJ/Cfko4gTGnDqm4gaOG7hyBhZG1pbiDEkeG7gyBuw6JuZyBj4bqlcCBsw6puIFBSRU1JVU0hJyBdCiAgICAgICAgfSk7CiAgICAgIH07CiAgICB9IGVsc2UgewogICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgZmlyZUJ0bi5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewogICAgICAgIGFkZExvZygn8J+UjSDEkOG7k25nIGLhu5kgZOG7ryBsaeG7h3UgdGjDtCB04burIE9MTS4uLicsICdpbmZvJyk7CiAgICAgICAgYXdhaXQgZm9yY2VGZXRjaFF1ZXN0aW9ucygpOwogICAgICAgIGZvcmNlR2V0TWV0YSgpOwogICAgICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgIVNFU1NJT04ubWV0YS5pZF9jYXRlKSB7CiAgICAgICAgICBhZGRMb2coJ+KdjCBDaMawYSBjw7MgSUQgdXNlci9jYXRlICh1c2VyPScgKyAoU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgJz8nKSArICcsIGNhdGU9JyArIChTRVNTSU9OLm1ldGEuaWRfY2F0ZSB8fCAnPycpICsgJykuIEjDo3kgRjUgaG/hurdjIGNo4budIHThuqNpIHhvbmcgY8OidSBo4buPaS4nLCAnZXJyJyk7CiAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgdGl0bGU6ICdUSEnhur5VIEThu64gTEnhu4ZVJywKICAgICAgICAgICAgbGluZXM6IFsgJ0NoxrBhIG5o4bqtbiDEkcaw4bujYyBJRCB0w6BpIGtob+G6o24gLyBiw6BpIHThuq1wIHThu6sgdHJhbmcgT0xNLjxicj5WdWkgbMOybmcgRjUgdHJhbmcsIMSR4bujaSBkYW5oIHPDoWNoIGPDonUgaOG7j2kgbuG6oXAgeG9uZyBy4buTaSBi4bqlbSBs4bqhaS4nIF0KICAgICAgICAgIH0pOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA9PT0gMCkgewogICAgICAgICAgaWYgKCFfc3ludGhlc2l6ZVF1ZXN0aW9uc0Zyb21BbnN3ZXJzKGZhbHNlKSkgewogICAgICAgICAgICBhZGRMb2coJ+KdjCBDaMawYSBu4bqhcCDEkcaw4bujYyBjw6J1IGjhu49pLiBIw6N5IEY1IHRyYW5nIGhv4bq3YyBsw6BtIG3hu5tpIGLDoGkgdOG6rXAuJywgJ2VycicpOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5OtJywKICAgICAgICAgICAgICB0aXRsZTogJ0NIxq9BIEPDkyBDw4JVIEjhu45JJywKICAgICAgICAgICAgICBsaW5lczogWyAnRGFuaCBzw6FjaCBjw6J1IGjhu49pIMSRYW5nIHRy4buRbmcuIEY1IHRyYW5nIGLDoGkgdOG6rXAgcuG7k2kgYuG6pW0gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBhZGRMb2coJ+KchSBEw7luZyAnICsgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCArICcgY8OidSBk4buxbmcgdOG7qyDEkcOhcCDDoW4ga2hvL3NlcnZlciDEkeG7gyBu4buZcC4nLCAnb2snKTsKICAgICAgICB9CiAgICAgICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgICAgICBjb25zdCBtb2RlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKS52YWx1ZTsKICAgICAgICBfc3luY0dvZFRpbWVBdXRvKCk7IAogICAgICAgIGNvbnN0IHRpbWVfc3RyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10aW1lJykudmFsdWU7CiAgICAgICAgX2FwcGx5RXhhbVRpbWUoKTsKICAgICAgICBmaXJlQnRuLmRpc2FibGVkID0gdHJ1ZTsKICAgICAgICBmaXJlQnRuLnRleHRDb250ZW50ID0gJ+KPsyDEkEFORyBY4busIEzDnSBUUsOKTiBTRVJWRVIuLi4nOwogICAgICAgIGFkZExvZygn8J+agCBH4butaSBk4buvIGxp4buHdSB0aMO0IGzDqm4gc2VydmVyIChtb2RlOiAnICsgbW9kZSArICcpLi4uJywgJ3dhcm4nKTsKICAgICAgICB0cnkgewogICAgICAgICAgbGV0IHJlc3VsdCA9IG51bGw7CiAgICAgICAgICBmb3IgKGxldCBfZmEgPSAwOyBfZmEgPCAxOyBfZmErKykgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIHJlc3VsdCA9IGF3YWl0IGdtUG9zdCgnL2ZpcmUnLCB7CiAgICAgICAgICAgICAgICBrZXk6IGtleSwKICAgICAgICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgICAgICAgIHNlc3Npb246IHsKICAgICAgICAgICAgICAgICAgcmF3X3F1ZXN0aW9uczogU0VTU0lPTi5yYXdfcXVlc3Rpb25zLAogICAgICAgICAgICAgICAgICBhbnN3ZXJzOiBbXS5jb25jYXQoU0VTU0lPTi5hbnNGaWxlQW5zd2VycyB8fCBbXSwgU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSksCiAgICAgICAgICAgICAgICAgIG1ldGE6IFNFU1NJT04ubWV0YSwKICAgICAgICAgICAgICAgICAgdmlkZW9fbGVuZ3RoOiBTRVNTSU9OLnZpZGVvX2xlbmd0aAogICAgICAgICAgICAgICAgfSwKICAgICAgICAgICAgICAgIG1vZGU6IG1vZGUsCiAgICAgICAgICAgICAgICB0aW1lX3N0cjogdGltZV9zdHIsCiAgICAgICAgICAgICAgICBncmFkZTogd2luZG93LmdyYWRlIHx8IHdpbmRvdy5pZF9ncmFkZSB8fCAnMTAnLAogICAgICAgICAgICAgICAgdGFyZ2V0X3Njb3JlOiBTdHJpbmcoX3RndFNjb3JlVmFsKCkpLAogICAgICAgICAgICAgICAgb2xtX3VzZXI6IChnZXRPbG1Vc2VybmFtZSgpIHx8ICcnKQogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICAgIGJyZWFrOwogICAgICAgICAgICB9IGNhdGNoIChfZmUpIHsKICAgICAgICAgICAgICB0aHJvdyBfZmU7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIGlmIChyZXN1bHQgJiYgcmVzdWx0LnJldm9rZWQpIHsKICAgICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHRodSBo4buTaSBxdXnhu4FuOiB0aGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBpZiAoIShyZXN1bHQuc3VjY2VzcyB8fCByZXN1bHQudmFsaWQpKSB7CiAgICAgICAgICAgIGNvbnN0IHN0ID0gcmVzdWx0Ll9odHRwU3RhdHVzOwogICAgICAgICAgICBjb25zdCBtc2cgPSByZXN1bHQubWVzc2FnZSB8fCAnTOG7l2kga2jDtG5nIHjDoWMgxJHhu4tuaCB04burIHNlcnZlcic7CiAgICAgICAgICAgIGFkZExvZygn4p2MIFNlcnZlciB04burIGNo4buRaTogJyArIG1zZywgJ2VycicpOwogICAgICAgICAgICBpZiAoc3QgPT09IDQwMSkgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn8J+UkicsCiAgICAgICAgICAgICAgdGl0bGU6ICdLRVkgS0jDlE5HIEjhu6JQIEzhu4YnLAogICAgICAgICAgICAgIGxpbmVzOiBbIG1zZywgJ1Z1aSBsw7JuZyBuaOG6rXAga2V5IGjhu6NwIGzhu4cgaG/hurdjIGxpw6puIGjhu4cgYWRtaW4uJyBdCiAgICAgICAgICAgIH0pOyBlbHNlIGlmIChzdCA9PT0gNDAzKSBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5KOJywKICAgICAgICAgICAgICB0aXRsZTogJ0PhuqZOIEtFWSBQUkVNSVVNJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2cgXQogICAgICAgICAgICB9KTsgZWxzZSBpZiAoc3QgPT09IDQyOSkgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4o+zJywKICAgICAgICAgICAgICB0aXRsZTogJ1FVw4EgVOG6pk4gU1XhuqRUJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2csICdWdWkgbMOybmcgY2jhu50gdsOgaSBwaMO6dCBy4buTaSB0aOG7rSBs4bqhaS4nIF0KICAgICAgICAgICAgfSk7IGVsc2Ugc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgICB0aXRsZTogJ0tIw5RORyBO4buYUCDEkMav4buiQycsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGFkZExvZygn8J+TpCBTZXJ2ZXIgxJHDoyBk4buxbmcgeG9uZyBiw6BpIOKAlCDEkWFuZyBn4butaSBsw6puIE9MTS4uLicsICdpbmZvJyk7CiAgICAgICAgICBfYXBwbHlFeGFtVGltZSgpOwogICAgICAgICAgaWYgKHJlc3VsdC5zdW1tYXJ5ICYmIEFycmF5LmlzQXJyYXkocmVzdWx0LnN1bW1hcnkuaXRlbXMpICYmIHJlc3VsdC5zdW1tYXJ5Lml0ZW1zLmxlbmd0aCkgewogICAgICAgICAgICBhZGRMb2coJ/Cfp64gU2VydmVyIMSRw6MgZ2nhuqNpICcgKyAocmVzdWx0LnN1bW1hcnkuY291bnQgfHwgcmVzdWx0LnN1bW1hcnkuaXRlbXMubGVuZ3RoKSArICcgY8OidSAobW9kZTogJyArIChyZXN1bHQuc3VtbWFyeS5tb2RlIHx8IG1vZGUpICsgJykuJywgJ2luZm8nKTsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IGNzcmYgPSBTRVNTSU9OLm1ldGEuY3NyZl90b2tlbiB8fCBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCdtZXRhW25hbWU9ImNzcmYtdG9rZW4iXScpPy5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSB8fCAnJzsKICAgICAgICAgIGxldCByZXNwb25zZSA9IG51bGw7CiAgICAgICAgICBmb3IgKGxldCBfc2EgPSAwOyBfc2EgPCAxOyBfc2ErKykgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIHJlc3BvbnNlID0gYXdhaXQgZmV0Y2gocmVzdWx0LmVuZHBvaW50IHx8ICcvY291cnNlL3RlYWNoZXItc3RhdGljJywgewogICAgICAgICAgICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgICAgICAgICAgICBjcmVkZW50aWFsczogJ2luY2x1ZGUnLAogICAgICAgICAgICAgICAgaGVhZGVyczogewogICAgICAgICAgICAgICAgICAnY29udGVudC10eXBlJzogJ2FwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZDsgY2hhcnNldD1VVEYtOCcsCiAgICAgICAgICAgICAgICAgICd4LWNzcmYtdG9rZW4nOiBjc3JmLAogICAgICAgICAgICAgICAgICAneC1yZXF1ZXN0ZWQtd2l0aCc6ICdYTUxIdHRwUmVxdWVzdCcKICAgICAgICAgICAgICAgIH0sCiAgICAgICAgICAgICAgICBib2R5OiByZXN1bHQucGFyYW1zX3N0cgogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICAgIGlmIChyZXNwb25zZS5vaykgYnJlYWs7CiAgICAgICAgICAgIH0gY2F0Y2ggKF9zZSkgewogICAgICAgICAgICAgIHRocm93IF9zZTsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgaWYgKHJlc3BvbnNlLm9rKSB7CiAgICAgICAgICAgIGFkZExvZygn4pyFIE7hu5lwIGLDoGkgdGjDoG5oIGPDtG5nISBLaeG7g20gdHJhIMSRaeG7g20gT0xNLicsICdvaycpOwogICAgICAgICAgICBmaXJlQnRuLnRleHRDb250ZW50ID0gJ+KchSBUSMOATkggQ8OUTkchJzsKICAgICAgICAgICAgZmlyZUJ0bi5zdHlsZS5iYWNrZ3JvdW5kID0gJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzAwYjA5YiwjMDBlNjc2KSc7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KchScsCiAgICAgICAgICAgICAgdGl0bGU6ICdO4buYUCBCw4BJIFRIw4BOSCBDw5RORycsCiAgICAgICAgICAgICAgbGluZXM6IFsgJ1NlcnZlciDEkcOjIHjhu60gbMO9IDxiPicgKyAocmVzdWx0LnN1bW1hcnkgPyByZXN1bHQuc3VtbWFyeS5jb3VudCB8fCAwIDogU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCkgKyAnPC9iPiBjw6J1IHbDoCBn4butaSBsw6puIE9MTS4nLCAnVHJhbmcgc+G6vSB04buxIHThuqNpIGzhuqFpIHNhdSB2w6BpIGdpw6J5LicgXQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgc2V0VGltZW91dCgoKSA9PiB3aW5kb3cubG9jYXRpb24ucmVsb2FkKCksIDI1MDApOwogICAgICAgICAgfSBlbHNlIHsKICAgICAgICAgICAgYWRkTG9nKCfinYwgT0xNIHRy4bqjIHbhu4EgbOG7l2kgSFRUUCAnICsgcmVzcG9uc2Uuc3RhdHVzLCAnZXJyJyk7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KdjCcsCiAgICAgICAgICAgICAgdGl0bGU6ICdO4buYUCBCw4BJIFRI4bqkVCBC4bqgSScsCiAgICAgICAgICAgICAgbGluZXM6IFsgJ03DoXkgY2jhu6cgT0xNIHRy4bqjIGzhu5dpIEhUVFAgJyArIHJlc3BvbnNlLnN0YXR1cyArICcuPGJyPlRo4butIEY1IHRyYW5nIHLhu5NpIGLhuqVtIGzhuqFpLicgXQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgZmlyZUJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgICBhZGRMb2coJ+KdjCBM4buXaTogJyArIGUubWVzc2FnZSwgJ2VycicpOwogICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgaWNvbjogJ/CfjJAnLAogICAgICAgICAgICB0aXRsZTogJ0zhu5ZJIEvhur5UIE7hu5BJJywKICAgICAgICAgICAgbGluZXM6IFsgJ0tow7RuZyBr4bq/dCBu4buRaSDEkcaw4bujYyBzZXJ2ZXIvT0xNOiA8Yj4nICsgKGUubWVzc2FnZSB8fCAnJykgKyAnPC9iPicgXQogICAgICAgICAgfSk7CiAgICAgICAgICBmaXJlQnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgICB9CiAgICAgIH07CiAgICB9CiAgICB2YXIgX3RndFNlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGFyZ2V0LXNjb3JlJyk7CiAgICBpZiAoX3RndFNlbCkgewogICAgICBfdGd0U2VsLmFkZEV2ZW50TGlzdGVuZXIoJ2NoYW5nZScsIHVwZGF0ZUZpcmVMYWJlbCk7CiAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgfQogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNoYW5nZUtleScpLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgIHNob3dDb25maXJtTW9kYWwoewogICAgICAgIGljb246ICfwn5SEJywKICAgICAgICB0aXRsZTogJ8SQ4buUSSBLRVk/JywKICAgICAgICBsaW5lczogWyAnS2V5IGhp4buHbiB04bqhaSBz4bq9IGLhu4sgPGI+eG/DoSBob8OgbiB0b8OgbjwvYj4uJywgJ0LhuqFuIHPhur0gxJHGsOG7o2MgxJHGsGEgduG7gSBtw6BuIGjDrG5oIMSRxINuZyBuaOG6rXAuJyBdLAogICAgICAgIG9rVGV4dDogJ/CflIQgxJDhu5RJIEtFWScsCiAgICAgICAgY2FuY2VsVGV4dDogJ0jhu6ZZJywKICAgICAgICBvbk9rOiAoKSA9PiB7CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19LRVkpOwogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfVFlQRSk7CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19FWFApOwogICAgICAgICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgICAgICAgS0VZX1NUQVRVUyA9IHsKICAgICAgICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICAgICAgICB0eXBlOiBudWxsLAogICAgICAgICAgICBleHBpcmVzX2F0OiBudWxsCiAgICAgICAgICB9OwogICAgICAgICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgICAgICAgIHRva2VuOiBudWxsLAogICAgICAgICAgICBleHA6IDAsCiAgICAgICAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgICAgICAgc2VxOiAxCiAgICAgICAgICB9OwogICAgICAgICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgICAgICAgIHRyeSB7IF9zZWxmVW5pbnN0YWxsU2NyaXB0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBwYW5lbC5yZW1vdmUoKTsKICAgICAgICAgIGZsb2F0QnRuLnJlbW92ZSgpOwogICAgICAgICAgYnVpbGRMb2NrU2NyZWVuKCk7CiAgICAgICAgfQogICAgICB9KTsKICAgIH07CiAgICBpZiAoc2hvd05vdyAhPT0gZmFsc2UpIHsKICAgICAgY29uc3QgX19tYWluUGFuZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcGFuZWwnKTsKICAgICAgaWYgKF9fbWFpblBhbmVsKSBfX21haW5QYW5lbC5jbGFzc0xpc3QucmVtb3ZlKCdoaWRkZW4nKTsKICAgIH0KICAgIHNob3dNYWluU3VjY2Vzc09uY2UoKTsKICAgIF9zZXRTZXJ2ZXJPbmxpbmUodHJ1ZSk7CiAgICB0cnkgewogICAgICBjb25zdCBfdTAgPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICBfbGFzdE9sbVVzZXIgPSAoX3UwICYmIF91MCAhPT0gJ0tob25nWGFjRGluaCcpID8gX3UwIDogJyc7CiAgICAgIGlmIChfYWNjb3VudFBhZ2UoKSkgX2Vuc3VyZU9sbUxvZyhfbGFzdE9sbVVzZXIpOwogICAgfSBjYXRjaCAoXykge30KICAgIGlmICghX2FjY291bnRXYXRjaGVyT24pIHsKICAgICAgX2FjY291bnRXYXRjaGVyT24gPSB0cnVlOwogICAgICBzZXRJbnRlcnZhbCgoKSA9PiBfcmVmcmVzaE9sbUFjY291bnQoZmFsc2UpLCAyMDAwKTsKICAgICAgdHJ5IHsgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2ZvY3VzJywgKCkgPT4gX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpKTsgfSBjYXRjaCAoXykge30KICAgICAgdHJ5IHsgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3BhZ2VzaG93JywgKCkgPT4gX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpKTsgfSBjYXRjaCAoXykge30KICAgICAgc2V0SW50ZXJ2YWwoKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoX2FjY291bnRQYWdlKCkpIF9lbnN1cmVPbG1Mb2coX2xhc3RPbG1Vc2VyKTsKICAgICAgICAgIGVsc2UgX3JlbW92ZU9sbUxvZ1Jvd3MoKTsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9LCA2MDAwKTsKICAgIH0KICAgIGlmICghaXNQcmVtaXVtS2V5KCkpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gS2V5IHRoxrDhu51uZzogQ2jhu6ljIG7Eg25nICJDSFXhuqhOIELhu4ogMTAgxJBJ4buCTSIgYuG7iyBraG/DoSEnLCAnd2FybicpOwogICAgICBhZGRMb2coJ/Cfko4gTsOibmcgY+G6pXAgUFJFTUlVTSDEkeG7gyBt4bufIGtob8OhIHRvw6BuIGLhu5kgdMOtbmggbsSDbmcuJywgJ3dhcm4nKTsKICAgIH0gZWxzZSB7CiAgICAgIGFkZExvZygn8J+SjiBLZXkgUFJFTUlVTTogVOG6pXQgY+G6oyB0w61uaCBuxINuZyDEkcOjIMSRxrDhu6NjIG3hu58ga2hvw6EhJywgJ29rJyk7CiAgICB9CiAgICB0cnkgeyBfc3RhcnRIZWFydGJlYXQoKTsgfSBjYXRjaCAoXykge30KICAgIGZvcmNlR2V0TWV0YSgpOwogICAgcmVmcmVzaFN1YmplY3RUaXRsZVVJKCk7CiAgICBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKTsKICB9CiAgZnVuY3Rpb24gX2NhbmNlbEJhbmtGYWxsYmFjaygpIHsKICAgIGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0KICAgIF9iYW5rUmV0cnkgPSAwOwogIH0KICBsZXQgX2JhbmtOYXZUaW1lciA9IG51bGw7CiAgZnVuY3Rpb24gX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCkgewogICAgdHJ5IHsKICAgICAgaWYgKCFpc0V4ZXJjaXNlUGFnZSgpKSB7CiAgICAgICAgX2NhbmNlbEJhbmtGYWxsYmFjaygpOwogICAgICAgIGlmICghX2JhbmtOYXZUaW1lcikgewogICAgICAgICAgX2JhbmtOYXZUaW1lciA9IHNldEludGVydmFsKCgpID0+IHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICBpZiAoaXNFeGVyY2lzZVBhZ2UoKSkgewogICAgICAgICAgICAgICAgaWYgKF9iYW5rTmF2VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfYmFua05hdlRpbWVyKTsgX2JhbmtOYXZUaW1lciA9IG51bGw7IH0KICAgICAgICAgICAgICAgIF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgIH0sIDIwMDApOwogICAgICAgIH0KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKF9iYW5rTmF2VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfYmFua05hdlRpbWVyKTsgX2JhbmtOYXZUaW1lciA9IG51bGw7IH0KICAgICAgX2NhbmNlbEJhbmtGYWxsYmFjaygpOwogICAgICBfYmFua1JldHJ5ID0gMDsKICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2ssIFBST0NFU1NfV0FJVF9CQU5LX01TKTsgCiAgICB9IGNhdGNoIChfKSB7fQogIH0KICB0cnkgewogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2hhc2hjaGFuZ2UnLCAoKSA9PiBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKSk7CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncG9wc3RhdGUnLCAoKSA9PiBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKSk7CiAgfSBjYXRjaCAoXykge30KICBmdW5jdGlvbiBfZXNjQmFuayhzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDogcykucmVwbGFjZSgvJi9nLCAnJmFtcDsnKS5yZXBsYWNlKC88L2csICcmbHQ7JykucmVwbGFjZSgvPi9nLCAnJmd0OycpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2soZm9yY2UpIHsKICAgIGlmICghZm9yY2UgJiYgIWlzRXhlcmNpc2VQYWdlKCkpIHJldHVybjsKICAgIGlmICghZm9yY2UgJiYgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHJldHVybjsKICAgIGlmIChfcHJvY2Vzc0luZmxpZ2h0ICYmIChEYXRlLm5vdygpIC0gX3Byb2Nlc3NTdGFydGVkQXQpIDwgUFJPQ0VTU19XQUlUX0JBTktfTVMpIHsKICAgICAgY29uc3QgX19yZW1haW4gPSBQUk9DRVNTX1dBSVRfQkFOS19NUyAtIChEYXRlLm5vdygpIC0gX3Byb2Nlc3NTdGFydGVkQXQpOwogICAgICBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsKICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChmdW5jdGlvbiAoKSB7IHRyeSB7IF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjayh0cnVlKTsgfSBjYXRjaCAoXykge30gfSwgX19yZW1haW4pOwogICAgICByZXR1cm47CiAgICB9CiAgICBpZiAoIShDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpKSkgcmV0dXJuOwogICAgaWYgKCFpc0V4ZXJjaXNlUGFnZSgpICYmIGZvcmNlKSBmb3JjZUdldE1ldGEoKTsKICAgIGZvcmNlR2V0TWV0YSgpOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA9IGRldGVjdFN1YmplY3ROYW1lKCkgfHwgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJzsKICAgIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA9IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJyc7CiAgICBTRVNTSU9OLm1ldGEuaWRfY2F0ZSA9IFNFU1NJT04ubWV0YS5pZF9jYXRlIHx8IHJpcElkRnJvbVVybCgpOwogICAgcmVmcmVzaFN1YmplY3RUaXRsZVVJKCk7CiAgICBjb25zdCBjYXRlID0gU0VTU0lPTi5tZXRhLmlkX2NhdGU7CiAgICBpZiAoIWNhdGUgJiYgIVNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUpIHsgYWRkTG9nKCfihLnvuI8gQ2jGsGEgeMOhYyDEkeG7i25oIG3DoyBtw7RuIChpZF9jYXRlKSAvIHTDqm4gbcO0biDEkeG7gyB0cmEga2hvIMSRw6FwIMOhbi4nLCAnd2FybicpOyByZXR1cm47IH0KICAgIGFkZExvZygn8J+UjiBUcmEga2hvIMSRw6FwIMOhbiBzZXJ2ZXIgKGzhuqduIHRo4butICcgKyAoX2JhbmtSZXRyeSArIDEpICsgJyk6ICcgKyAoU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA/ICdtw7RuICcgKyBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIDogJ23DtG4gJyArIGNhdGUpICsgJy4uLicsICdpbmZvJyk7CiAgICB0cnkgewogICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvYW5zd2Vycy9sb29rdXAnLCB7CiAgICAgICAga2V5OiBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpLAogICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICBjYXRlOiBjYXRlIHx8ICcnLAogICAgICAgIHN1YmplY3Q6IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJycsCiAgICAgICAgZXhlcmNpc2VfdGl0bGU6IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJywKICAgICAgICBjb3Vyc2V3YXJlOiBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSB8fCAnJywKICAgICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKQogICAgICB9KTsKICAgICAgaWYgKHIgJiYgci5mb3VuZCkgewogICAgICAgIGxldCBzY29wZWQgPSBbXTsKICAgICAgICBsZXQgbWF0Y2hlZEV4ID0gbnVsbDsKICAgICAgICBpZiAoci5tYXRjaGVkX2V4ZXJjaXNlICYmIEFycmF5LmlzQXJyYXkoci5leGVyY2lzZXMpICYmIHIuZXhlcmNpc2VzLmxlbmd0aCkgewogICAgICAgICAgbWF0Y2hlZEV4ID0gci5leGVyY2lzZXMuZmluZChleCA9PiBleC5rZXkgPT09IHIubWF0Y2hlZF9leGVyY2lzZS5rZXkpCiAgICAgICAgICAgIHx8IHIuZXhlcmNpc2VzLmZpbmQoZXggPT4gZXgudGl0bGUgPT09IHIubWF0Y2hlZF9leGVyY2lzZS50aXRsZSkKICAgICAgICAgICAgfHwgbnVsbDsKICAgICAgICB9CiAgICAgICAgaWYgKG1hdGNoZWRFeCAmJiAobWF0Y2hlZEV4Lml0ZW1zIHx8IFtdKS5sZW5ndGgpIHNjb3BlZCA9IG1hdGNoZWRFeC5pdGVtczsKICAgICAgICBlbHNlIGlmIChBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGggPT09IDEgJiYgKHIuZXhlcmNpc2VzWzBdLml0ZW1zIHx8IFtdKS5sZW5ndGgpIHNjb3BlZCA9IHIuZXhlcmNpc2VzWzBdLml0ZW1zOwogICAgICAgIGVsc2Ugc2NvcGVkID0gci5pdGVtcyB8fCBbXTsKICAgICAgICBpZiAoIXNjb3BlZC5sZW5ndGgpIHsKICAgICAgICAgIGFkZExvZygn4oS577iPIEtobyBjaMawYSBjw7MgxJHDoXAgw6FuIGto4bubcCBiw6BpIHThuq1wIG7DoHkgKMSRYW5nIGNo4budIHBo4bqjbiBo4buTaSB0aGVvIGTDtWkgbcO0bikuLi4nLCAnd2FybicpOwogICAgICAgICAgX2JhbmtSZXRyeSsrOwogICAgICAgICAgY29uc3QgX19sYWRkZXIgPSBbMjAwMDAsIDQ1MDAwLCA5MDAwMCwgMTIwMDAwLCAxODAwMDAsIDI0MDAwMF07CiAgICAgICAgICBpZiAoX2JhbmtSZXRyeSA8PSA2MCkgewogICAgICAgICAgICBjb25zdCB3YWl0TXMgPSBfX2xhZGRlcltNYXRoLm1pbihfYmFua1JldHJ5IC0gMSwgX19sYWRkZXIubGVuZ3RoIC0gMSldOwogICAgICAgICAgICBfYmFua0ZhbGxiYWNrVGltZXIgPSBzZXRUaW1lb3V0KF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjaywgd2FpdE1zKTsKICAgICAgICAgIH0KICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKF9hbnN3ZXJzU2hvd24pIHJldHVybjsKICAgICAgICBTRVNTSU9OLmJhbmtBbnN3ZXJzID0gc2NvcGVkOwogICAgICAgIF9yZWZyZXNoUUNvdW50KCk7CiAgICAgICAgX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2Vycyh0cnVlKTsKICAgICAgICByZW5kZXJBbnN3ZXJzQmxvY2soc2NvcGVkLCAi8J+TmiBLaG8gc2VydmVyOiAiICsgKHIuc3ViamVjdCB8fCAiTcO0biIpICsgKG1hdGNoZWRFeCA/ICgiIMK3ICIgKyAobWF0Y2hlZEV4LnRpdGxlIHx8ICJCw6BpIHThuq1wIikpIDogIiIpICsgIiDigJQgIiArIHNjb3BlZC5sZW5ndGggKyAiIGPDonUsIMSR4bqpeSB4deG7kW5nIGxvZyEiKTsKICAgICAgICBhZGRMb2coJ+KchSBLaG8gc2VydmVyIGPDsyAnICsgc2NvcGVkLmxlbmd0aCArICcgxJHDoXAgw6FuIGNobyBiw6BpIHThuq1wIMSRYW5nIG3hu58g4oCUIMSRw6MgaGnhu4NuIHRo4buLIHh14buRbmcgZMaw4bubaSEnLCAnb2snKTsKICAgICAgfSBlbHNlIHsKICAgICAgICBhZGRMb2coJ+KEue+4jyBLaG8gc2VydmVyIGNoxrBhIGPDsyDEkcOhcCDDoW4gY2hvICcgKyAoU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAoJ23DtG4gJyArIChjYXRlIHx8ICc/JykpKSArICcgYsOgaSB04bqtcCBuw6B5LicsICd3YXJuJyk7CiAgICAgICAgX2JhbmtSZXRyeSsrOwogICAgICAgIGNvbnN0IF9fbGFkZGVyID0gWzIwMDAwLCA0NTAwMCwgOTAwMDAsIDEyMDAwMCwgMTgwMDAwLCAyNDAwMDBdOwogICAgICAgIGlmIChfYmFua1JldHJ5IDw9IDYwKSB7CiAgICAgICAgICBjb25zdCB3YWl0TXMgPSBfX2xhZGRlcltNYXRoLm1pbihfYmFua1JldHJ5IC0gMSwgX19sYWRkZXIubGVuZ3RoIC0gMSldOyAKICAgICAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCB3YWl0TXMpOwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoZSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBUcmEga2hvIMSRw6FwIMOhbiBs4buXaTogJyArICgoZSAmJiBlLm1lc3NhZ2UpIHx8IGUpLCAnZXJyJyk7CiAgICAgIF9iYW5rUmV0cnkrKzsKICAgICAgY29uc3QgX19sYWRkZXIgPSBbMjAwMDAsIDQ1MDAwLCA5MDAwMCwgMTIwMDAwLCAxODAwMDAsIDI0MDAwMF07CiAgICAgIGlmIChfYmFua1JldHJ5IDw9IDYwKSB7CiAgICAgICAgY29uc3Qgd2FpdE1zID0gX19sYWRkZXJbTWF0aC5taW4oX2JhbmtSZXRyeSAtIDEsIF9fbGFkZGVyLmxlbmd0aCAtIDEpXTsKICAgICAgICBfYmFua0ZhbGxiYWNrVGltZXIgPSBzZXRUaW1lb3V0KF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjaywgd2FpdE1zKTsKICAgICAgfQogICAgfQogIH0KICBsZXQgX2xhc3RBbnNGaWxlS2V5ID0gJyc7CiAgbGV0IF9wZW5kaW5nQW5zRmlsZSA9IG51bGw7CiAgbGV0IF9hbnNGaWxlUmVzY3VlZCA9IGZhbHNlOwogIGxldCBfcmVzY3VlU2NoZWR1bGVkID0gZmFsc2U7CiAgZnVuY3Rpb24gX2V4dHJhY3RBbnNGaWxlUmF3KHRleHQpIHsKICAgIGlmICh0ZXh0ID09IG51bGwpIHJldHVybiAnJzsKICAgIGNvbnN0IHQgPSBTdHJpbmcodGV4dCkudHJpbSgpOwogICAgaWYgKCF0KSByZXR1cm4gJyc7CiAgICB0cnkgewogICAgICBjb25zdCBqID0gSlNPTi5wYXJzZSh0KTsKICAgICAgaWYgKGogJiYgdHlwZW9mIGogPT09ICdvYmplY3QnKSB7CiAgICAgICAgaWYgKGouZmMgfHwgai5mZiB8fCBqLnRmIHx8IGouZGcgfHwgai5ucnEgfHwgai5ybnEpIHJldHVybiB0OwogICAgICAgIGZvciAoY29uc3QgayBvZiBbICdkYXRhJywgJ2NvbnRlbnQnLCAnYW5zd2VyX2ZpbGUnLCAnZmlsZScsICdwYXlsb2FkJywgJ2FucycsICdhbnN3ZXJzJywgJ3Jlc3VsdCcsICdib2R5JyBdKSB7CiAgICAgICAgICBpZiAodHlwZW9mIGpba10gPT09ICdzdHJpbmcnICYmIGpba10udHJpbSgpKSByZXR1cm4galtrXTsKICAgICAgICAgIGlmIChqW2tdICYmIHR5cGVvZiBqW2tdID09PSAnb2JqZWN0JykgcmV0dXJuIEpTT04uc3RyaW5naWZ5KGpba10pOwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG0gPSB0Lm1hdGNoKC9bQS1aYS16MC05Ky89Xy1dezQwLH0vZyk7CiAgICAgIGlmIChtICYmIG0ubGVuZ3RoKSByZXR1cm4gbS5zb3J0KChhLCBiKSA9PiBiLmxlbmd0aCAtIGEubGVuZ3RoKVswXTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gdDsKICB9CiAgZnVuY3Rpb24gX2Fuc1NpZyhyYXcpIHsKICAgIHJldHVybiByYXcubGVuZ3RoICsgJ3wnICsgcmF3LnNsaWNlKDAsIDEyMCkgKyAnfCcgKyByYXcuc2xpY2UoLTEyMCk7CiAgfQogIGZ1bmN0aW9uIF9hZG9wdEFuc0l0ZW1zKGl0ZW1zLCBzb3VyY2VMYWJlbCkgewogICAgaWYgKCFBcnJheS5pc0FycmF5KGl0ZW1zKSB8fCAhaXRlbXMubGVuZ3RoKSByZXR1cm4gZmFsc2U7CiAgICBTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzID0gaXRlbXM7CiAgICB0cnkgeyBTRVNTSU9OLl9hbnNGaWxlU2lnID0gKFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlIHx8ICcnKSArICd8JyArIChTRVNTSU9OLm1ldGEuaWRfY2F0ZSB8fCAnJykgKyAnfCcgKyAoU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IHNlZW4gPSBuZXcgU2V0KChTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKS5tYXAoYiA9PiBiICYmIGIucWlkKSk7CiAgICAgIChpdGVtcyB8fCBbXSkuZm9yRWFjaChpdCA9PiB7IGlmIChpdCAmJiBpdC5xaWQgJiYgIXNlZW4uaGFzKGl0LnFpZCkpIFNFU1NJT04uYmFua0Fuc3dlcnMucHVzaChpdCk7IH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHJlbmRlckFuc3dlcnNCbG9jayhpdGVtcywgKHNvdXJjZUxhYmVsIHx8ICfwn5eC77iPJykgKyAnOiAnICsgaXRlbXMubGVuZ3RoICsgJyDEkcOhcCDDoW4g4oCUIGhp4buDbiB0aOG7iyB4deG7kW5nIGTGsOG7m2khJyk7CiAgICBhZGRMb2coJ+KchSBHaeG6o2kgbcOjIHRow6BuaCBjw7RuZyAnICsgaXRlbXMubGVuZ3RoICsgJyDEkcOhcCDDoW4nICsgKHNvdXJjZUxhYmVsID8gJyAoJyArIHNvdXJjZUxhYmVsICsgJyknIDogJycpICsgJyB0csOqbiB0csOsbmggZHV54buHdC4nLCAnb2snKTsKICAgIF9yZWZyZXNoUUNvdW50KCk7CiAgICBfc3ludGhlc2l6ZVF1ZXN0aW9uc0Zyb21BbnN3ZXJzKHRydWUpOwogICAgcmV0dXJuIHRydWU7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9zdWJtaXRBbnNGaWxlKHVybCwgcmF3LCBrZXlTaWcpIHsKICAgIGZvcmNlR2V0TWV0YSgpOwogICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgIGlmICgha2V5KSByZXR1cm4gZmFsc2U7CiAgICBfbGFzdEFuc0ZpbGVLZXkgPSBrZXlTaWc7CiAgICBhZGRMb2coJ/Cfl53vuI8gUGjDoXQgaGnhu4duIGZpbGUgxJHDoXAgw6FuIGdldC1jcnQtYW5zLWZpbGUg4oCUIGfhu61pIHNlcnZlciBnaeG6o2kgbcOjLi4uJywgJ3dhcm4nKTsKICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hbnNmaWxlL2RlY29kZScsIHsKICAgICAga2V5OiBrZXksCiAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgcGF5bG9hZDogcmF3LAogICAgICB1cmw6IHVybCwKICAgICAgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCksCiAgICAgIG1ldGE6IHsKICAgICAgICBpZF91c2VyOiBTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKSwKICAgICAgICBpZF9jYXRlOiBTRVNTSU9OLm1ldGEuaWRfY2F0ZSwKICAgICAgICBpZF9jb3Vyc2V3YXJlOiBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSwKICAgICAgICBzdWJqZWN0X25hbWU6IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCAnJywKICAgICAgICBleGVyY2lzZV90aXRsZTogU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCAnJywKICAgICAgICBzdWJqZWN0X2lkOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9pZCB8fCBudWxsLAogICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpCiAgICAgIH0KICAgIH0pOwogICAgaWYgKCEoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgIGFkZExvZygn4p2MIFNlcnZlciBnaeG6o2kgbcOjIGZpbGUgxJHDoXAgw6FuIGzhu5dpOiAnICsgKHIubWVzc2FnZSB8fCAna2jDtG5nIHLDtScpLCAnZXJyJyk7CiAgICAgIF9sYXN0QW5zRmlsZUtleSA9ICcnOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgICBjb25zdCBpdGVtcyA9IHIucXVlc3Rpb25zIHx8IHIuaXRlbXMgfHwgW107CiAgICBpZiAoIWl0ZW1zLmxlbmd0aCkgeyBhZGRMb2coJ+KEue+4jyBGaWxlIMSRw6FwIMOhbiBraMO0bmcgY8OzIGPDonUgaOG7o3AgbOG7hy4nLCAnd2FybicpOyByZXR1cm4gZmFsc2U7IH0KICAgIGNvbnN0IHNlYyA9IHIuZGVjb2RlZF9zZWN0aW9ucyB8fCByLnNlY3Rpb25zIHx8IHt9OwogICAgY29uc3Qgc2VjTGFiZWwgPSBPYmplY3Qua2V5cyhzZWMpLmZpbHRlcihrID0+IHNlY1trXSkubWFwKGsgPT4gay50b1VwcGVyQ2FzZSgpICsgJz0nICsgc2VjW2tdKS5qb2luKCcgwrcgJyk7CiAgICBpZiAoIV9hZG9wdEFuc0l0ZW1zKGl0ZW1zLCAn8J+Xgu+4jyBnZXQtY3J0LWFucy1maWxlJyArIChzZWNMYWJlbCA/ICcgKCcgKyBzZWNMYWJlbCArICcpJyA6ICcnKSkpIHJldHVybiBmYWxzZTsKICAgIGFkZExvZygn4pyFIMSQw6Mgbmjhuq1uICcgKyBpdGVtcy5sZW5ndGggKyAnIMSRw6FwIMOhbiB04burIGdldC1jcnQtYW5zLWZpbGUnICsgKHNlY0xhYmVsID8gJyBbJyArIHNlY0xhYmVsICsgJ10nIDogJycpICsgJyDigJQgc2VydmVyIGdp4bqjaSBtw6MgeG9uZy4nLCAnb2snKTsKICAgIHJldHVybiB0cnVlOwogIH0KICBhc3luYyBmdW5jdGlvbiBoYW5kbGVBbnNGaWxlUmVzcG9uc2UodXJsLCB0ZXh0KSB7CiAgICB0cnkgewogICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodGV4dCk7CiAgICAgIGlmICghcmF3IHx8IHJhdy5sZW5ndGggPCAxNikgcmV0dXJuOwogICAgICBjb25zdCBrZXlTaWcgPSBfYW5zU2lnKHJhdyk7CiAgICAgIGlmIChrZXlTaWcgPT09IF9sYXN0QW5zRmlsZUtleSkgcmV0dXJuOwogICAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgICBpZiAoIWtleSkgewogICAgICAgIF9wZW5kaW5nQW5zRmlsZSA9IHsgdXJsOiB1cmwsIHJhdzogcmF3LCB0czogRGF0ZS5ub3coKSB9OwogICAgICAgIGFkZExvZygn4o+zIMSQw6MgYuG6r3QgZmlsZSDEkcOhcCDDoW4gZ2V0LWNydC1hbnMtZmlsZSAoY2jGsGEgY8OzIGtleSkg4oCUIHPhur0gZ2nhuqNpIG3DoyBuZ2F5IHNhdSBraGkga8OtY2ggaG/huqF0LicsICd3YXJuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGlmIChTRVNTSU9OLmNsaWVudERlY29kZSAhPT0gZmFsc2UpIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgZGMgPSAodHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3cpLl9fdGxBbnN3ZXJDbGllbnQgfHwgd2luZG93Ll9fdGxBbnN3ZXJDbGllbnQ7CiAgICAgICAgICBpZiAoZGMgJiYgZGMuZGVjb2RlQW5zRmlsZSkgewogICAgICAgICAgICBjb25zdCBkZWNvZGVkID0gZGMuZGVjb2RlQW5zRmlsZShyYXcpOwogICAgICAgICAgICBjb25zdCBsb2NhbEl0ZW1zID0gZGVjb2RlZCA/IGRjLmJ1aWxkSXRlbXMoZGVjb2RlZCkgOiBbXTsKICAgICAgICAgICAgaWYgKGxvY2FsSXRlbXMubGVuZ3RoKSB7IF9hZG9wdEFuc0l0ZW1zKGxvY2FsSXRlbXMsICfwn5eC77iPIGdldC1jcnQtYW5zLWZpbGUgKGdp4bqjaSBtw6MgdHLDqm4gdHLDrG5oIGR1eeG7h3QpJyk7IHJldHVybjsgfQogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgYXdhaXQgX3N1Ym1pdEFuc0ZpbGUodXJsLCByYXcsIGtleVNpZyk7CiAgICB9IGNhdGNoIChlKSB7CiAgICAgIGFkZExvZygn4pqg77iPIFjhu60gbMO9IGZpbGUgxJHDoXAgw6FuIGzhu5dpOiAnICsgKGUgJiYgZS5tZXNzYWdlIHx8IGUpLCAnd2FybicpOwogICAgfQogIH0KICBhc3luYyBmdW5jdGlvbiBmbHVzaFBlbmRpbmdBbnNGaWxlKCkgewogICAgaWYgKCFfcGVuZGluZ0Fuc0ZpbGUpIHJldHVybjsKICAgIGNvbnN0IHAgPSBfcGVuZGluZ0Fuc0ZpbGU7CiAgICBjb25zdCBzaWcgPSBfYW5zU2lnKHAucmF3KTsKICAgIGlmIChzaWcgPT09IF9sYXN0QW5zRmlsZUtleSkgeyBfcGVuZGluZ0Fuc0ZpbGUgPSBudWxsOyByZXR1cm47IH0KICAgIHRyeSB7CiAgICAgIGlmIChhd2FpdCBfc3VibWl0QW5zRmlsZShwLnVybCwgcC5yYXcsIHNpZykpIF9wZW5kaW5nQW5zRmlsZSA9IG51bGw7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBhc3luYyBmdW5jdGlvbiByZXNjdWVBbnNGaWxlUmVxdWVzdCgpIHsKICAgIGlmIChfYW5zRmlsZVJlc2N1ZWQpIHJldHVybiB0cnVlOwogICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgIGlmICgha2V5KSByZXR1cm4gZmFsc2U7CiAgICB0cnkgewogICAgICBjb25zdCByZXNMaXN0ID0gKHR5cGVvZiBwZXJmb3JtYW5jZSAhPT0gJ3VuZGVmaW5lZCcgJiYgcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSkgPyBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlKCdyZXNvdXJjZScpIDogW107CiAgICAgIGZvciAobGV0IHJpID0gMDsgcmkgPCByZXNMaXN0Lmxlbmd0aDsgcmkrKykgewogICAgICAgIGNvbnN0IHUgPSByZXNMaXN0W3JpXS5uYW1lIHx8ICcnOwogICAgICAgIGlmICh1LmluZGV4T2YoJ2dldC1jcnQtYW5zLWZpbGUnKSA9PT0gLTEpIGNvbnRpbnVlOwogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCByMiA9IGF3YWl0IGZldGNoKHUsIHsgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywgY2FjaGU6ICduby1jYWNoZScgfSk7CiAgICAgICAgICBpZiAocjIgJiYgcjIub2spIHsKICAgICAgICAgICAgY29uc3QgdDIgPSBhd2FpdCByMi50ZXh0KCk7CiAgICAgICAgICAgIGNvbnN0IHJhdyA9IF9leHRyYWN0QW5zRmlsZVJhdyh0Mik7CiAgICAgICAgICAgIGlmIChyYXcgJiYgcmF3Lmxlbmd0aCA+PSAxNikgewogICAgICAgICAgICAgIGlmIChhd2FpdCBfc3VibWl0QW5zRmlsZSh1LCByYXcsIF9hbnNTaWcocmF3KSkpIHsgX2Fuc0ZpbGVSZXNjdWVkID0gdHJ1ZTsgcmV0dXJuIHRydWU7IH0KICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgY29uc3QgVVcgPSB0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJyA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgICAgY29uc3QgbGFzdCA9IFVXLl9fdGxfbGFzdF9hbnNyZXE7CiAgICAgIGlmIChsYXN0ICYmIGxhc3QudXJsKSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGZvcHRzID0geyBtZXRob2Q6IGxhc3QubWV0aG9kIHx8ICdHRVQnLCBjcmVkZW50aWFsczogJ2luY2x1ZGUnLCBjYWNoZTogJ25vLWNhY2hlJyB9OwogICAgICAgICAgaWYgKGxhc3QuYm9keSAmJiAobGFzdC5tZXRob2QgfHwgJ0dFVCcpLnRvVXBwZXJDYXNlKCkgIT09ICdHRVQnKSB7CiAgICAgICAgICAgIGZvcHRzLmhlYWRlcnMgPSB7ICdDb250ZW50LVR5cGUnOiAnYXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkOyBjaGFyc2V0PVVURi04JywgJ1gtUmVxdWVzdGVkLVdpdGgnOiAnWE1MSHR0cFJlcXVlc3QnIH07CiAgICAgICAgICAgIGZvcHRzLmJvZHkgPSBsYXN0LmJvZHk7CiAgICAgICAgICB9CiAgICAgICAgICBjb25zdCByMyA9IGF3YWl0IGZldGNoKGxhc3QudXJsLCBmb3B0cyk7CiAgICAgICAgICBpZiAocjMgJiYgcjMub2spIHsKICAgICAgICAgICAgY29uc3QgdDMgPSBhd2FpdCByMy50ZXh0KCk7CiAgICAgICAgICAgIGNvbnN0IHJhdyA9IF9leHRyYWN0QW5zRmlsZVJhdyh0Myk7CiAgICAgICAgICAgIGlmIChyYXcgJiYgcmF3Lmxlbmd0aCA+PSAxNikgewogICAgICAgICAgICAgIGlmIChhd2FpdCBfc3VibWl0QW5zRmlsZShsYXN0LnVybCwgcmF3LCBfYW5zU2lnKHJhdykpKSB7IF9hbnNGaWxlUmVzY3VlZCA9IHRydWU7IHJldHVybiB0cnVlOyB9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGZhbHNlOwogIH0KICBmdW5jdGlvbiBfc2NoZWR1bGVBbnNGaWxlUmVzY3VlKCkgewogICAgaWYgKF9yZXNjdWVTY2hlZHVsZWQpIHJldHVybjsKICAgIF9yZXNjdWVTY2hlZHVsZWQgPSB0cnVlOwogICAgY29uc3QgdGljayA9IGFzeW5jICgpID0+IHsKICAgICAgYXdhaXQgZmx1c2hQZW5kaW5nQW5zRmlsZSgpOwogICAgICBhd2FpdCByZXNjdWVBbnNGaWxlUmVxdWVzdCgpOwogICAgfTsKICAgIHRpY2soKTsKICAgIGxldCBsb29wcyA9IDA7CiAgICBjb25zdCBpdiA9IHNldEludGVydmFsKGFzeW5jICgpID0+IHsKICAgICAgaWYgKF9hbnNGaWxlUmVzY3VlZCB8fCArK2xvb3BzID4gOSkgeyBjbGVhckludGVydmFsKGl2KTsgcmV0dXJuOyB9CiAgICAgIGF3YWl0IHRpY2soKTsKICAgIH0sIDIwMDAwKTsKICAgIGNvbnN0IG9uUm91dGUgPSAoKSA9PiB7IF9hbnNGaWxlUmVzY3VlZCA9IGZhbHNlOyB0aWNrKCk7IH07CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncG9wc3RhdGUnLCBvblJvdXRlKTsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdoYXNoY2hhbmdlJywgb25Sb3V0ZSk7CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RG9tUXVlc3Rpb25JZHMoKSB7CiAgICBjb25zdCBpZHMgPSBbXTsKICAgIHRyeSB7CiAgICAgIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ1tkYXRhLXF1ZXN0aW9uLWlkXSxbZGF0YS1xaWRdLFtkYXRhLXF1ZXN0aW9uXSxbZGF0YS1pZC1xXSxbaWRePSJxdWVzdGlvbi0iXSxbaWRePSJxaWQtIl0sLnF1ZXN0aW9uLWl0ZW0sW2NsYXNzKj0icXVlc3Rpb24taXRlbSJdLFtjbGFzcyo9InEtaXRlbSJdJykuZm9yRWFjaChmdW5jdGlvbiAoZWwpIHsKICAgICAgICBmb3IgKGNvbnN0IGEgb2YgWyAnZGF0YS1xdWVzdGlvbi1pZCcsICdkYXRhLXFpZCcsICdkYXRhLXF1ZXN0aW9uJywgJ2RhdGEtaWQtcScgXSkgewogICAgICAgICAgY29uc3QgdiA9IGVsLmdldEF0dHJpYnV0ZSAmJiBlbC5nZXRBdHRyaWJ1dGUoYSk7CiAgICAgICAgICBpZiAodiAmJiAvXlxkezMsfSQvLnRlc3QodikpIHsgaWRzLnB1c2godik7IHJldHVybjsgfQogICAgICAgIH0KICAgICAgICBjb25zdCBtID0gKGVsLmlkIHx8ICcnKS5tYXRjaCgvKFxkezMsfSkvKTsKICAgICAgICBpZiAobSAmJiBpZHMuaW5kZXhPZihtWzFdKSA9PT0gLTEpIGlkcy5wdXNoKG1bMV0pOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gaWRzOwogIH0KICBmdW5jdGlvbiBfYmFua0l0ZW1Ub1JhdyhpdCkgewogICAgY29uc3QgYW5zID0gQXJyYXkuaXNBcnJheShpdCAmJiBpdC5hbnN3ZXJzKSA/IGl0LmFuc3dlcnMubWFwKFN0cmluZykgOiBbXTsKICAgIGlmICghYW5zLmxlbmd0aCkgcmV0dXJuIG51bGw7CiAgICBjb25zdCBsZXR0ZXJzID0gYW5zLm1hcChhID0+IGEudHJpbSgpLnRvVXBwZXJDYXNlKCkpLmZpbHRlcihhID0+IC9eW0EtR10kLy50ZXN0KGEpKTsKICAgIGlmIChsZXR0ZXJzLmxlbmd0aCAmJiBsZXR0ZXJzLmxlbmd0aCA9PT0gYW5zLmxlbmd0aCkgewogICAgICByZXR1cm4geyB0eXBlOiAxLCBhbnM6IGxldHRlcnMubWFwKGwgPT4gU3RyaW5nKCdBQkNERUZHJy5pbmRleE9mKGwpKSksIGNvdW50OiA0LCBzY29yZTogMSB9OwogICAgfQogICAgY29uc3QgdGYgPSBhbnMubWFwKGEgPT4gKC/EkcO6bmcvaS50ZXN0KGEpID8gJzEnIDogKC9zYWkvaS50ZXN0KGEpID8gJzAnIDogbnVsbCkpKS5maWx0ZXIodiA9PiB2ICE9PSBudWxsKTsKICAgIGlmICh0Zi5sZW5ndGggJiYgdGYubGVuZ3RoID09PSBhbnMubGVuZ3RoKSByZXR1cm4geyB0eXBlOiAxMywgYW5zOiB0ZiwgY291bnQ6IHRmLmxlbmd0aCwgc2NvcmU6IDEgfTsKICAgIHJldHVybiB7IHR5cGU6IDQsIGFuczogYW5zLCBjb3VudDogYW5zLmxlbmd0aCwgc2NvcmU6IDEsIGlzVGV4dDogdHJ1ZSB9OwogIH0KICBmdW5jdGlvbiBfc3ludGhlc2l6ZVF1ZXN0aW9uc0Zyb21BbnN3ZXJzKGF1dG8pIHsKICAgIHRyeSB7CiAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMgJiYgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHJldHVybiB0cnVlOwogICAgICBjb25zdCBzb3VyY2VzID0gW10uY29uY2F0KFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgfHwgW10sIFNFU1NJT04uYmFua0Fuc3dlcnMgfHwgW10pOwogICAgICBpZiAoIXNvdXJjZXMubGVuZ3RoKSByZXR1cm4gZmFsc2U7CiAgICAgIGNvbnN0IGRvbUlkcyA9IF9jb2xsZWN0RG9tUXVlc3Rpb25JZHMoKTsKICAgICAgY29uc3Qgc3ludGggPSBbXTsKICAgICAgc291cmNlcy5mb3JFYWNoKGZ1bmN0aW9uIChpdCwgaWR4KSB7CiAgICAgICAgY29uc3QgcmF3ID0gaXQucmF3IHx8IF9iYW5rSXRlbVRvUmF3KGl0KTsKICAgICAgICBpZiAoIXJhdykgcmV0dXJuOwogICAgICAgIGNvbnN0IGlkID0gZG9tSWRzW2lkeF0gfHwgaXQucWlkIHx8IGl0LmlkIHx8ICgnc3luXycgKyAoaWR4ICsgMSkpOwogICAgICAgIGNvbnN0IHNjb3JlID0gKHR5cGVvZiByYXcuc2NvcmUgPT09ICdudW1iZXInKSA/IHJhdy5zY29yZSA6IDE7CiAgICAgICAgY29uc3QgcSA9IHsgaWQ6IFN0cmluZyhpZCksIHNjb3JlOiBzY29yZSB9OwogICAgICAgIGlmIChyYXcudHlwZSA9PT0gMTMpIHsKICAgICAgICAgIHEucV90eXBlID0gMTM7CiAgICAgICAgICBxLmpzb25fY29udGVudCA9IEpTT04uc3RyaW5naWZ5KHsgdHlwZTogJ29sbS1saXN0JywgbmFtZTogJ3RydWUtZmFsc2UnLCBjaGlsZHJlbjogKHJhdy5hbnMgfHwgW10pLm1hcCh2ID0+ICh7IGNvcnJlY3Q6IHYgPT09ICcxJyB8fCB2ID09PSAxIHx8IHYgPT09IHRydWUgfSkpIH0pOwogICAgICAgIH0gZWxzZSBpZiAocmF3LnR5cGUgPT09IDYpIHsKICAgICAgICAgIGNvbnN0IG4gPSBNYXRoLm1heCgyLCByYXcuY291bnQgfHwgKHJhdy5hbnMgfHwgW10pLmxlbmd0aCB8fCAyKTsKICAgICAgICAgIHEucV90eXBlID0gNjsKICAgICAgICAgIHEuanNvbl9jb250ZW50ID0gSlNPTi5zdHJpbmdpZnkoeyB0eXBlOiAnb2xtLWxpc3QnLCBuYW1lOiAnbGluay1saXN0JywgbGlzdFR5cGU6ICdtYXRjaGluZycsIGNoaWxkcmVuOiBBcnJheS5mcm9tKHsgbGVuZ3RoOiBuIH0sIGZ1bmN0aW9uIChfLCBvaSkgeyByZXR1cm4geyBpZHg6IG9pIH07IH0pIH0pOwogICAgICAgIH0gZWxzZSBpZiAocmF3LnR5cGUgPT09IDQpIHsKICAgICAgICAgIHEucV90eXBlID0gMTE7CiAgICAgICAgICBxLnR5cGUgPSAnZmlsbG1lLWlucHV0JzsKICAgICAgICAgIHEuY29udGVudCA9IFN0cmluZygocmF3LmFucyAmJiByYXcuYW5zWzBdKSB8fCAnJyk7CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IGNvdW50ID0gTWF0aC5tYXgoNCwgcmF3LmNvdW50IHx8IDQpOwogICAgICAgICAgY29uc3QgY2hvc2VuID0gbmV3IFNldCgocmF3LmFucyB8fCBbXSkubWFwKGEgPT4gcGFyc2VJbnQoYSwgMTApKS5maWx0ZXIobiA9PiBOdW1iZXIuaXNGaW5pdGUobikpKTsKICAgICAgICAgIHEucV90eXBlID0gMTsKICAgICAgICAgIHEuanNvbl9jb250ZW50ID0gSlNPTi5zdHJpbmdpZnkoeyB0eXBlOiAnb2xtLWxpc3QnLCBuYW1lOiAnY2hvaWNlJywgY2hpbGRyZW46IEFycmF5LmZyb20oeyBsZW5ndGg6IGNvdW50IH0sIGZ1bmN0aW9uIChfLCBvaSkgeyByZXR1cm4geyBjb3JyZWN0OiBjaG9zZW4uaGFzKG9pKSB9OyB9KSB9KTsKICAgICAgICB9CiAgICAgICAgc3ludGgucHVzaChxKTsKICAgICAgfSk7CiAgICAgIGlmICghc3ludGgubGVuZ3RoKSByZXR1cm4gZmFsc2U7CiAgICAgIFNFU1NJT04ucmF3X3F1ZXN0aW9ucyA9IHN5bnRoOwogICAgICBpZiAoIWF1dG8pIGFkZExvZygn8J+nrCBE4buxbmcgJyArIHN5bnRoLmxlbmd0aCArICcgY8OidSB04burIMSRw6FwIMOhbiBraG8vc2VydmVyIMSR4buDIHPhurVuIHPDoG5nIG7hu5lwLicsICdvaycpOwogICAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgICByZXR1cm4gdHJ1ZTsKICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGNvbnN0IEFQSV9LRVlXT1JEUyA9IFsgJ2dldC1xdWVzdGlvbi1vZi1pZHMnLCAnZ2V0LXF1ZXN0aW9uP2JlbG9uZ3M9MScsICdnZXQtcXVlc3Rpb24nLCAnZ2V0LXRlc3QnLCAnZ2V0LWNydC1hbnMtZmlsZScgXTsKICBmdW5jdGlvbiByZW5kZXJBbnN3ZXJzQmxvY2sobGlzdCwgaGVhZGVyTXNnKSB7CiAgICBjb25zdCBib3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgidGwtbG9nYm94Iik7CiAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgbGV0IGJsb2NrID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWFucy1ibG9jayIpOwogICAgaWYgKCFibG9jaykgewogICAgICBibG9jayA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoImRpdiIpOwogICAgICBibG9jay5pZCA9ICJ0bC1hbnMtYmxvY2siOwogICAgICBibG9jay5zdHlsZS5jc3NUZXh0ID0gImJvcmRlci10b3A6MXB4IGRhc2hlZCByZ2JhKDI1NSwxOTMsNywuMzUpO21hcmdpbi10b3A6NHB4O3BhZGRpbmctdG9wOjRweCI7CiAgICAgIGJveC5hcHBlbmRDaGlsZChibG9jayk7CiAgICB9CiAgICBibG9jay5pbm5lckhUTUwgPSAiIjsKICAgIHRyeSB7IGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0gfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGNvbnN0IF9fYnggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgidGwtbG9nYm94Iik7IGlmIChfX2J4KSBfX2J4LmNsYXNzTGlzdC5hZGQoImhhcy1hbnMiKTsgfSBjYXRjaCAoXykge30KICAgIF9hbnN3ZXJzU2hvd24gPSB0cnVlOwogICAgaWYgKGhlYWRlck1zZykgYWRkTG9nKGhlYWRlck1zZywgIm9rIik7CiAgICBjb25zdCBpdGVtcyA9IEFycmF5LmlzQXJyYXkobGlzdCkgPyBsaXN0IDogW107CiAgICBsZXQgaSA9IDA7CiAgICBmdW5jdGlvbiBjaHVuaygpIHsKICAgICAgY29uc3QgZnJhZyA9IGRvY3VtZW50LmNyZWF0ZURvY3VtZW50RnJhZ21lbnQoKTsKICAgICAgZm9yIChsZXQgbiA9IDA7IG4gPCAyNSAmJiBpIDwgaXRlbXMubGVuZ3RoOyBuKyssIGkrKykgewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBxID0gaXRlbXNbaV07CiAgICAgICAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiZGl2Iik7CiAgICAgICAgICBkLmNsYXNzTmFtZSA9ICJ0bC1sb2cgYW5zIjsKICAgICAgICAgIGNvbnN0IGFucyA9IChxLmFuc3dlcnMgfHwgW10pLmpvaW4oIiB8ICIpOwogICAgICAgICAgZC5pbm5lckhUTUwgPSAiPGI+USIgKyAocS5pbmRleCB8fCAoaSArIDEpKSArICI6PC9iPiAiICsgX2VzY0JhbmsoU3RyaW5nKHEudGl0bGUgfHwgIiIpLnN1YnN0cmluZygwLCA2MCkpICsgJyDihpIgPHNwYW4gc3R5bGU9ImNvbG9yOiNmZmMxMDc7Zm9udC13ZWlnaHQ6NzAwOyI+JyArIF9lc2NCYW5rKGFucykgKyAiPC9zcGFuPiI7CiAgICAgICAgICBmcmFnLmFwcGVuZENoaWxkKGQpOwogICAgICAgIH0gY2F0Y2ggKF8pIHsgICB9CiAgICAgIH0KICAgICAgYmxvY2suYXBwZW5kQ2hpbGQoZnJhZyk7CiAgICAgIGJveC5zY3JvbGxUb3AgPSBib3guc2Nyb2xsSGVpZ2h0OwogICAgICBpZiAoaSA8IGl0ZW1zLmxlbmd0aCkgc2V0VGltZW91dChjaHVuaywgOCk7CiAgICAgIGVsc2UgYWRkTG9nKCLinIUgxJDDoyBoaeG7g24gdGjhu4sgIiArIGl0ZW1zLmxlbmd0aCArICIgxJHDoXAgw6FuIiwgImFucyIpOwogICAgfQogICAgY2h1bmsoKTsKICB9CiAgZnVuY3Rpb24gaGFuZGxlUmF3UmVzcG9uc2UodXJsLCB0ZXh0KSB7CiAgICBpZiAoIXVybCB8fCAhdGV4dCkgcmV0dXJuOwogICAgaWYgKHVybC5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgIT09IC0xKSB7IHRyeSB7IGhhbmRsZUFuc0ZpbGVSZXNwb25zZSh1cmwsIHRleHQpOyB9IGNhdGNoIChfKSB7fSByZXR1cm47IH0KICAgIGNvbnN0IGlzUUFwaSA9IEFQSV9LRVlXT1JEUy5zb21lKGsgPT4gdXJsLmluY2x1ZGVzKGspKTsKICAgIGNvbnN0IGlzTGVnID0gdXJsLmluY2x1ZGVzKCdnZXQtcXVlc3Rpb24nKSB8fCB1cmwuaW5jbHVkZXMoJ2dldC10ZXN0JykgfHwgdGV4dC5pbmNsdWRlcygnanNvbl9jb250ZW50JykgfHwgdGV4dC5pbmNsdWRlcygnInF1ZXN0aW9ucyInKTsKICAgIGlmICghaXNRQXBpICYmICFpc0xlZykgcmV0dXJuOwogICAgbGV0IGRhdGE7CiAgICB0cnkgewogICAgICBkYXRhID0gSlNPTi5wYXJzZSh0ZXh0KTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuOwogICAgfQogICAgbGV0IHFMaXN0ID0gZGF0YS5xdWVzdGlvbnMgfHwgZGF0YS5kYXRhIHx8IGRhdGEuYW5zd2VycyB8fCAoQXJyYXkuaXNBcnJheShkYXRhKSA/IGRhdGEgOiBudWxsKTsKICAgIGlmICghQXJyYXkuaXNBcnJheShxTGlzdCkgJiYgcUxpc3QgJiYgcUxpc3QucXVlc3Rpb25zKSBxTGlzdCA9IHFMaXN0LnF1ZXN0aW9uczsKICAgIGlmICghQXJyYXkuaXNBcnJheShxTGlzdCkgJiYgZGF0YS5kYXRhICYmIEFycmF5LmlzQXJyYXkoZGF0YS5kYXRhLnF1ZXN0aW9ucykpIHFMaXN0ID0gZGF0YS5kYXRhLnF1ZXN0aW9uczsKICAgIGlmICghQXJyYXkuaXNBcnJheShxTGlzdCkgJiYgZGF0YS5yZXN1bHQgJiYgZGF0YS5yZXN1bHQucXVlc3Rpb25zKSBxTGlzdCA9IGRhdGEucmVzdWx0LnF1ZXN0aW9uczsKICAgIGlmICghQXJyYXkuaXNBcnJheShxTGlzdCkgJiYgQXJyYXkuaXNBcnJheShkYXRhLml0ZW1zKSkgcUxpc3QgPSBkYXRhLml0ZW1zOwogICAgaWYgKCFBcnJheS5pc0FycmF5KHFMaXN0KSB8fCBxTGlzdC5sZW5ndGggPT09IDApIHJldHVybjsKICAgIHRyeSB7IGNvbnN0IF9fYngwID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWxvZ2JveCIpOyBpZiAoX19ieDApIF9fYngwLmNsYXNzTGlzdC5yZW1vdmUoImhhcy1hbnMiKTsgfSBjYXRjaCAoXykge30KICAgIF9hbnN3ZXJzU2hvd24gPSBmYWxzZTsKICAgIFNFU1NJT04ucmF3X3F1ZXN0aW9ucyA9IHFMaXN0OwogICAgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgeyBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsgfQogICAgX2JhbmtSZXRyeSA9IDA7CiAgICBTRVNTSU9OLm1ldGEuaWRfdXNlciA9IHFMaXN0WzBdPy5pZF91c2VyIHx8IGRldGVjdFVzZXJJRCgpOwogICAgU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUgPSBkYXRhLmlkX2NvdXJzZXdhcmUgfHwgbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lfYycpOwogICAgU0VTU0lPTi5tZXRhLmlkX2NhdGUgPSBkYXRhLmlkX2NhdGUgfHwgZGF0YS5pZF9leGFtIHx8IHJpcElkRnJvbVVybCgpOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA9IGRhdGEuc3ViamVjdF9uYW1lIHx8IGRhdGEuc3ViamVjdCB8fCBkYXRhLmNhdGVfbmFtZSB8fCBkZXRlY3RTdWJqZWN0TmFtZSgpIHx8IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJyc7CiAgICBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgPSBkYXRhLnRpdGxlIHx8IGRhdGEubmFtZSB8fCBkYXRhLmV4ZXJjaXNlX3RpdGxlIHx8IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJyc7CiAgICBTRVNTSU9OLm1ldGEuc3ViamVjdF9pZCA9IGRhdGEuc3ViamVjdF9pZCB8fCBkYXRhLmNhdGVfaWQgfHwgU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgfHwgbnVsbDsKICAgIHJlZnJlc2hTdWJqZWN0VGl0bGVVSSgpOwogICAgU0VTU0lPTi5tZXRhLmlkX3NjaG9vbCA9IGRldGVjdFNjaG9vbElEKGRhdGEpOwogICAgU0VTU0lPTi5tZXRhLmlkX2dyb3VwID0gZGV0ZWN0R3JvdXBJRCgpOwogICAgY29uc3QgbXQgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCdtZXRhW25hbWU9ImNzcmYtdG9rZW4iXScpOwogICAgU0VTU0lPTi5tZXRhLmNzcmZfdG9rZW4gPSBtdCA/IG10LmdldEF0dHJpYnV0ZSgnY29udGVudCcpIDogd2luZG93LmNzcmZfdG9rZW4gfHwgJyc7CiAgICBpZiAod2luZG93LnRvdGFsX3RpbWUpIFNFU1NJT04udmlkZW9fbGVuZ3RoID0gTWF0aC5jZWlsKHdpbmRvdy50b3RhbF90aW1lKTsgZWxzZSBpZiAoZGF0YS50b3RhbF90aW1lKSBTRVNTSU9OLnZpZGVvX2xlbmd0aCA9IE1hdGguY2VpbChkYXRhLnRvdGFsX3RpbWUpOwogICAgaWYgKGRhdGEudHlwZSA9PSA1IHx8IHdpbmRvdy5sb2NhdGlvbi5ocmVmLmluY2x1ZGVzKCd2aWRlbycpIHx8IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJ3ZpZGVvLGlmcmFtZVtzcmMqPSJ5b3V0dWJlIl0nKSkgU0VTU0lPTi5hdXRvX21vZGUgPSAndmlkZW8nOyBlbHNlIGlmIChkYXRhLnR5cGVfZXhhbSA9PSAxIHx8IGRhdGEuaXNfZXhhbSA9PSAxIHx8IHdpbmRvdy5pc19leGFtID09IDEgfHwgZG9jdW1lbnQucXVlcnlTZWxlY3RvcignLnRpbWUtY291bnRkb3duLCNzdWJtaXQtdGVzdCcpKSBTRVNTSU9OLmF1dG9fbW9kZSA9ICdleGFtJzsgZWxzZSBTRVNTSU9OLmF1dG9fbW9kZSA9ICdwcmFjdGljZSc7CiAgICBjb25zdCBxY0VsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXFjb3VudCcpOwogICAgY29uc3QgbWRFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tb2RlLWRldGVjdGVkJyk7CiAgICBpZiAocWNFbCkgcWNFbC50ZXh0Q29udGVudCA9IHFMaXN0Lmxlbmd0aDsKICAgIF9yZWZyZXNoUUNvdW50KCk7CiAgICBpZiAobWRFbCkgewogICAgICBtZEVsLnRleHRDb250ZW50ID0gU0VTU0lPTi5hdXRvX21vZGUudG9VcHBlckNhc2UoKTsKICAgICAgY29uc3QgbXMgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZVNlbGVjdCcpOwogICAgICBpZiAobXMpIG1zLnZhbHVlID0gU0VTU0lPTi5hdXRvX21vZGU7CiAgICB9CiAgICAvLyBbdjU0XSDhuqhuIGxvZyB0aMO0bmcgYsOhbyAi8J+TpSBbbcO0biA/XSDCtyA8YsOgaT4g4oCUIG7huqFwIE4gY8OidSBo4buPaSAobW9kZSkuLi4iIHRoZW8gecOqdSBj4bqndTogZ2nhu68gY2jhu6ljIG7Eg25nLCBraMO0bmcgZ2hpIGxvZyBpbmZvIG7DoHkuCiAgICBpZiAoU0VTU0lPTi5jbGllbnREZWNvZGUgIT09IGZhbHNlKSB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgZGNRID0gKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93KS5fX3RsQW5zd2VyQ2xpZW50IHx8IHdpbmRvdy5fX3RsQW5zd2VyQ2xpZW50OwogICAgICAgIGlmIChkY1EgJiYgZGNRLmRlY29kZUl0ZW0pIHsKICAgICAgICAgIGxldCBsb2NhbERlY29kZWQgPSAwOwogICAgICAgICAgcUxpc3QgPSBxTGlzdC5tYXAoZnVuY3Rpb24gKHEpIHsKICAgICAgICAgICAgdHJ5IHsgY29uc3QgZCA9IGRjUS5kZWNvZGVJdGVtKHEpOyBpZiAoZCAmJiBkICE9PSBxKSBsb2NhbERlY29kZWQgKz0gMTsgcmV0dXJuIGQ7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuIHE7IH0KICAgICAgICAgIH0pOwogICAgICAgICAgaWYgKGxvY2FsRGVjb2RlZCkgYWRkTG9nKCfwn5STIMSQw6MgZ2nhuqNpIG3DoyBj4bulYyBi4buZICcgKyBsb2NhbERlY29kZWQgKyAnIGPDonUgaOG7j2kgYuG6r3QgdOG7qyBBUEkgT0xNIHRyxrDhu5tjIGtoaSBn4butaSBzZXJ2ZXIuJywgJ29rJyk7CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgfQogICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgIGlmICgha2V5KSB7CiAgICAgIHJldHVybjsKICAgIH0KICAgIGNvbnN0IF9fYW5zU2lnID0gKFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlIHx8ICcnKSArICd8JyArIChTRVNTSU9OLm1ldGEuaWRfY2F0ZSB8fCAnJykgKyAnfCcgKyAoU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnKTsKICAgIGlmIChTRVNTSU9OLmNsaWVudERlY29kZSAhPT0gZmFsc2UgJiYgQXJyYXkuaXNBcnJheShTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzKSAmJiBTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzLmxlbmd0aCA+IDAgJiYgU0VTU0lPTi5fYW5zRmlsZVNpZyA9PT0gX19hbnNTaWcpIHsKICAgICAgY29uc3QgbG9jYWxOID0gU0VTU0lPTi5hbnNGaWxlQW5zd2Vycy5sZW5ndGg7CiAgICAgIGFkZExvZygn4pyFIEdp4bqjaSBtw6MgdGjDoG5oIGPDtG5nICcgKyBsb2NhbE4gKyAnIMSRw6FwIMOhbiBuZ2F5IHRyw6puIHRyw6xuaCBkdXnhu4d0IOKAlCBraMO0bmcgZ+G7rWkgecOqdSBj4bqndSBnaeG6o2kgbcOjIHThu5tpIHNlcnZlci4nLCAnb2snKTsKICAgICAgdHJ5IHsgX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2Vycyh0cnVlKTsgfSBjYXRjaCAoXykge30KICAgICAgcmV0dXJuOwogICAgfQogICAgLy8gW3Y1NF0g4bqobiBsb2cgIvCflIQgU2VydmVyIMSRYW5nIGdp4bqjaSBOIGPDonUuLi4iIHRoZW8gecOqdSBj4bqndTsgdGnhur9uIHRyw6xuaCBn4butaSAvcHJvY2VzcyB24bqrbiBjaOG6oXkgYsOsbmggdGjGsOG7nW5nLgogICAgX3Byb2Nlc3NJbmZsaWdodCA9IHRydWU7CiAgICBfcHJvY2Vzc1N0YXJ0ZWRBdCA9IERhdGUubm93KCk7CiAgICBnbVBvc3QoJy9wcm9jZXNzJywgewogICAgICBrZXk6IGtleSwKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBxdWVzdGlvbnM6IHFMaXN0LAogICAgICBtZXRhOiB7CiAgICAgICAgaWRfdXNlcjogU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCksCiAgICAgICAgaWRfY2F0ZTogU0VTU0lPTi5tZXRhLmlkX2NhdGUsCiAgICAgICAgaWRfY291cnNld2FyZTogU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUsCiAgICAgICAgc3ViamVjdF9uYW1lOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnLAogICAgICAgIGV4ZXJjaXNlX3RpdGxlOiBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJycsCiAgICAgICAgc3ViamVjdF9pZDogU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgfHwgbnVsbCwKICAgICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKQogICAgICB9CiAgICB9KS50aGVuKHJlc3VsdCA9PiB7CiAgICAgIF9wcm9jZXNzSW5mbGlnaHQgPSBmYWxzZTsKICAgICAgaWYgKCEocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSkgewogICAgICAgIGFkZExvZygn4p2MIFNlcnZlcjogJyArIChyZXN1bHQubWVzc2FnZSB8fCAnTOG7l2kgZ2nhuqNpIG3DoycpLCAnZXJyJyk7CiAgICAgICAgdHJ5IHsgX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKHRydWUpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAoIUFycmF5LmlzQXJyYXkocmVzdWx0LnF1ZXN0aW9ucykgfHwgIXJlc3VsdC5xdWVzdGlvbnMubGVuZ3RoKSB7CiAgICAgICAgYWRkTG9nKCfihLnvuI8gU2VydmVyIGNoxrBhIGPDsyDEkcOhcCDDoW4g4oCUIHThu7EgdHJhIGtobyDEkcOhcCDDoW4uJywgJ3dhcm4nKTsKICAgICAgICB0cnkgeyBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2sodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGNvbnN0IF9fdmFsaWRBbnMgPSAocmVzdWx0LnF1ZXN0aW9ucyB8fCBbXSkuc29tZShxID0+IEFycmF5LmlzQXJyYXkocS5hbnN3ZXJzKSAmJiBxLmFuc3dlcnMuc29tZShhID0+IGEgJiYgYSAhPT0gJ0tow7RuZyB04buxIMSR4buZbmcgdHLDrWNoIHh14bqldCDEkcaw4bujYy4nICYmIGEgIT09ICdM4buXaSBnaeG6o2kgbcOjJyAmJiBhLmluZGV4T2YoJ3F1w6EgbOG7m24nKSA9PT0gLTEpKTsKICAgICAgaWYgKCFfX3ZhbGlkQW5zKSB7CiAgICAgICAgYWRkTG9nKCfimqDvuI8gxJDDoXAgw6FuIHNlcnZlciBjaMawYSBo4bujcCBs4buHIOKAlCB04buxIHRyYSBraG8gxJHDoXAgw6FuLicsICd3YXJuJyk7CiAgICAgICAgdHJ5IHsgX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKHRydWUpOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICByZW5kZXJBbnN3ZXJzQmxvY2socmVzdWx0LnF1ZXN0aW9ucywgIiIpOwogICAgfSkuY2F0Y2goZSA9PiB7CiAgICAgIF9wcm9jZXNzSW5mbGlnaHQgPSBmYWxzZTsKICAgICAgYWRkTG9nKCfinYwgTOG7l2kga+G6v3QgbuG7kWkgc2VydmVyOiAnICsgZS5tZXNzYWdlLCAnZXJyJyk7CiAgICAgIHRyeSB7IF9jaGVja0Fuc3dlckJhbmtGYWxsYmFjayh0cnVlKTsgfSBjYXRjaCAoXykge30KICAgIH0pOwogICAgdHJ5IHsgc2V0VGltZW91dChmdW5jdGlvbiAoKSB7IGlmICghX2Fuc3dlcnNTaG93biAmJiAhX3Byb2Nlc3NJbmZsaWdodCkgeyB0cnkgeyBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2sodHJ1ZSk7IH0gY2F0Y2ggKF8pIHt9IH0gfSwgUFJPQ0VTU19XQUlUX0JBTktfTVMpOyB9IGNhdGNoIChfKSB7fQogIH0KICAoZnVuY3Rpb24gaW5qZWN0UGFnZUhvb2soKSB7CiAgICB0cnkgewogICAgICBjb25zdCBjb2RlID0gJygnICsgZnVuY3Rpb24oKSB7CiAgICAgICAgaWYgKHdpbmRvdy5fX3RsX2hvb2tlZCkgcmV0dXJuOwogICAgICAgIHdpbmRvdy5fX3RsX2hvb2tlZCA9IHRydWU7CiAgICAgICAgd2luZG93Ll9fa3ZfcV9idWYgPSB3aW5kb3cuX19rdl9xX2J1ZiB8fCBbXTsKICAgICAgICBmdW5jdGlvbiBfX3RsX2JyaWRnZUVsKCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX190bF9xYnJpZGdlJyk7CiAgICAgICAgICAgIGlmICghYikgewogICAgICAgICAgICAgIGIgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICAgICAgICBiLmlkID0gJ19fdGxfcWJyaWRnZSc7CiAgICAgICAgICAgICAgYi5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogICAgICAgICAgICAgIChkb2N1bWVudC5ib2R5IHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQoYik7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgcmV0dXJuIGI7CiAgICAgICAgICB9IGNhdGNoIChlKSB7IHJldHVybiBudWxsOyB9CiAgICAgICAgfQogICAgICAgIGZ1bmN0aW9uIF9fdGxfcHVzaCh1cmwsIHRleHQpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHdpbmRvdy5fX2t2X3FfYnVmLnB1c2goewogICAgICAgICAgICAgIHVybDogdXJsLAogICAgICAgICAgICAgIHRleHQ6IHRleHQsCiAgICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIHRyeSB7IGlmICh3aW5kb3cucGFyZW50ICYmIHdpbmRvdy5wYXJlbnQgIT09IHdpbmRvdyAmJiBBcnJheS5pc0FycmF5KHdpbmRvdy5wYXJlbnQuX19rdl9xX2J1ZikpIHdpbmRvdy5wYXJlbnQuX19rdl9xX2J1Zi5wdXNoKHsgdXJsOiB1cmwsIHRleHQ6IHRleHQsIHRzOiBEYXRlLm5vdygpIH0pOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB2YXIgYiA9IF9fdGxfYnJpZGdlRWwoKTsKICAgICAgICAgICAgaWYgKGIpIHsKICAgICAgICAgICAgICB0cnkgeyBiLnNldEF0dHJpYnV0ZSgnZGF0YS1sYXRlc3QnLCBKU09OLnN0cmluZ2lmeSh7IHVybDogdXJsLCB0ZXh0OiB0ZXh0IH0pKTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgICB0cnkgeyBiLmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCdfX3RsX3FicmlkZ2UnLCB7IGRldGFpbDogeyB1cmw6IHVybCwgdGV4dDogdGV4dCB9IH0pKTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgfQogICAgICAgICAgICB0cnkgeyBkb2N1bWVudC5kaXNwYXRjaEV2ZW50KG5ldyBDdXN0b21FdmVudCgnX19rdl9xZGF0YScsIHsgZGV0YWlsOiB7IHVybDogdXJsLCB0ZXh0OiB0ZXh0IH0gfSkpOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB3aW5kb3cuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ19fa3ZfcWRhdGEnLCB7CiAgICAgICAgICAgICAgZGV0YWlsOiB7CiAgICAgICAgICAgICAgICB1cmw6IHVybCwKICAgICAgICAgICAgICAgIHRleHQ6IHRleHQKICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0pKTsKICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgfQogICAgICAgIGZ1bmN0aW9uIF9fdGxfcmVtZW1iZXJfcmVxKHVybCwgbWV0aG9kLCBib2R5KSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB2YXIgdSA9ICh1cmwgfHwgJycpLnRvTG93ZXJDYXNlKCk7CiAgICAgICAgICAgIGlmICh1LmluZGV4T2YoJ2dldC1jcnQtYW5zLWZpbGUnKSAhPT0gLTEpIHsKICAgICAgICAgICAgICB3aW5kb3cuX190bF9sYXN0X2Fuc3JlcSA9IHsgdXJsOiB1cmwsIG1ldGhvZDogbWV0aG9kIHx8ICdHRVQnLCBib2R5OiBib2R5IHx8IG51bGwsIHRzOiBEYXRlLm5vdygpIH07CiAgICAgICAgICAgIH0KICAgICAgICAgICAgaWYgKHUuaW5kZXhPZignZ2V0LXF1ZXN0aW9uJykgIT09IC0xIHx8IHUuaW5kZXhPZignZ2V0LXRlc3QnKSAhPT0gLTEpIHsKICAgICAgICAgICAgICB3aW5kb3cuX190bF9sYXN0X3FyZXEgPSB7CiAgICAgICAgICAgICAgICB1cmw6IHVybCwKICAgICAgICAgICAgICAgIG1ldGhvZDogbWV0aG9kIHx8ICdHRVQnLAogICAgICAgICAgICAgICAgYm9keTogYm9keSB8fCBudWxsLAogICAgICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgICAgICB9OwogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICB2YXIgX19vID0gWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgICAgdmFyIF9fcyA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5zZW5kOwogICAgICAgIFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuID0gZnVuY3Rpb24obSwgdSkgewogICAgICAgICAgdGhpcy5fX3RsX3VybCA9IHU7CiAgICAgICAgICByZXR1cm4gX19vLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7CiAgICAgICAgfTsKICAgICAgICB0cnkgeyBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3Blbi5fX2t2T3duID0gdHJ1ZTsgfSBjYXRjaCAoZSkge30KICAgICAgICBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKGJvZHkpIHsKICAgICAgICAgIHZhciBzZWxmID0gdGhpczsKICAgICAgICAgIF9fdGxfcmVtZW1iZXJfcmVxKHNlbGYuX190bF91cmwgfHwgJycsICdQT1NUJywgYm9keSB8fCBudWxsKTsKICAgICAgICAgIHRoaXMuYWRkRXZlbnRMaXN0ZW5lcignbG9hZCcsIGZ1bmN0aW9uKCkgewogICAgICAgICAgICBpZiAoc2VsZi5zdGF0dXMgPT09IDIwMCkgewogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBfX3RsX3B1c2goc2VsZi5yZXNwb25zZVVSTCB8fCBzZWxmLl9fdGxfdXJsIHx8ICcnLCBzZWxmLnJlc3BvbnNlVGV4dCB8fCAnJyk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgfQogICAgICAgICAgfSk7CiAgICAgICAgICByZXR1cm4gX19zLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7CiAgICAgICAgfTsKICAgICAgICB0cnkgeyBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZC5fX2t2T3duID0gdHJ1ZTsgfSBjYXRjaCAoZSkge30KICAgICAgICB2YXIgX19mID0gd2luZG93LmZldGNoOwogICAgICAgIHdpbmRvdy5mZXRjaCA9IGZ1bmN0aW9uKCkgewogICAgICAgICAgdmFyIGFyZ3MgPSBhcmd1bWVudHM7CiAgICAgICAgICB2YXIgdXJsID0gdHlwZW9mIGFyZ3NbMF0gPT09ICdzdHJpbmcnID8gYXJnc1swXSA6IGFyZ3NbMF0gJiYgYXJnc1swXS51cmwgPyBhcmdzWzBdLnVybCA6ICcnOwogICAgICAgICAgdmFyIG9wdHMgPSBhcmdzWzFdIHx8ICh0eXBlb2YgYXJnc1swXSA9PT0gJ29iamVjdCcgPyBhcmdzWzBdIDogbnVsbCk7CiAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIG9wdHMgJiYgb3B0cy5tZXRob2QgfHwgJ0dFVCcsIG9wdHMgJiYgb3B0cy5ib2R5IHx8IG51bGwpOwogICAgICAgICAgcmV0dXJuIF9fZi5hcHBseSh0aGlzLCBhcmdzKS50aGVuKGZ1bmN0aW9uKHJlcykgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIHZhciBjbCA9IHJlcy5jbG9uZSgpOwogICAgICAgICAgICAgIGNsLnRleHQoKS50aGVuKGZ1bmN0aW9uKHQpIHsKICAgICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICAgIF9fdGxfcHVzaCh1cmwgfHwgcmVzLnVybCB8fCAnJywgdCk7CiAgICAgICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICByZXR1cm4gcmVzOwogICAgICAgICAgfSk7CiAgICAgICAgfTsKICAgICAgICB0cnkgeyB3aW5kb3cuZmV0Y2guX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgZnVuY3Rpb24gX190bF9ob29rRnJhbWUodykgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgaWYgKCF3IHx8IHcuX190bF9ob29rZWRfZnJhbWUpIHJldHVybjsKICAgICAgICAgICAgdy5fX3RsX2hvb2tlZF9mcmFtZSA9IHRydWU7CiAgICAgICAgICAgIHcuX19rdl9xX2J1ZiA9IHcuX19rdl9xX2J1ZiB8fCBbXTsKICAgICAgICAgICAgdmFyIG94ID0gdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbjsKICAgICAgICAgICAgdmFyIG9zID0gdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgICAgICAgICAgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbiA9IGZ1bmN0aW9uKG0sIHUpIHsgdGhpcy5fX3RsX3VybCA9IHU7IHJldHVybiBveC5hcHBseSh0aGlzLCBhcmd1bWVudHMpOyB9OwogICAgICAgICAgICB0cnkgeyB3LlhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuLl9fa3ZPd24gPSB0cnVlOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB3LlhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5zZW5kID0gZnVuY3Rpb24oYm9keSkgewogICAgICAgICAgICAgIHZhciBzZWxmID0gdGhpczsKICAgICAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcShzZWxmLl9fdGxfdXJsIHx8ICcnLCAnUE9TVCcsIGJvZHkgfHwgbnVsbCk7CiAgICAgICAgICAgICAgc2VsZi5hZGRFdmVudExpc3RlbmVyKCdsb2FkJywgZnVuY3Rpb24oKSB7CiAgICAgICAgICAgICAgICBpZiAoc2VsZi5zdGF0dXMgPT09IDIwMCkgeyB0cnkgeyBfX3RsX3B1c2goc2VsZi5yZXNwb25zZVVSTCB8fCBzZWxmLl9fdGxfdXJsIHx8ICcnLCBzZWxmLnJlc3BvbnNlVGV4dCB8fCAnJyk7IH0gY2F0Y2ggKGUpIHt9IH0KICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgICByZXR1cm4gb3MuYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgICAgICAgICAgfTsKICAgICAgICAgICAgdHJ5IHsgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZC5fX2t2T3duID0gdHJ1ZTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgdmFyIG9mID0gdy5mZXRjaDsKICAgICAgICAgICAgdy5mZXRjaCA9IGZ1bmN0aW9uKCkgewogICAgICAgICAgICAgIHZhciBhcmdzID0gYXJndW1lbnRzOwogICAgICAgICAgICAgIHZhciB1cmwgPSB0eXBlb2YgYXJnc1swXSA9PT0gJ3N0cmluZycgPyBhcmdzWzBdIDogKGFyZ3NbMF0gJiYgYXJnc1swXS51cmwpIHx8ICcnOwogICAgICAgICAgICAgIHZhciBvcHRzID0gYXJnc1sxXSB8fCAodHlwZW9mIGFyZ3NbMF0gPT09ICdvYmplY3QnID8gYXJnc1swXSA6IG51bGwpOwogICAgICAgICAgICAgIF9fdGxfcmVtZW1iZXJfcmVxKHVybCwgKG9wdHMgJiYgb3B0cy5tZXRob2QpIHx8ICdHRVQnLCAob3B0cyAmJiBvcHRzLmJvZHkpIHx8IG51bGwpOwogICAgICAgICAgICAgIHJldHVybiBvZi5hcHBseSh0aGlzLCBhcmdzKS50aGVuKGZ1bmN0aW9uKHJlcykgewogICAgICAgICAgICAgICAgdHJ5IHsgcmVzLmNsb25lKCkudGV4dCgpLnRoZW4oZnVuY3Rpb24odCkgeyBfX3RsX3B1c2godXJsIHx8IHJlcy51cmwgfHwgJycsIHQpOyB9KTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgICAgIHJldHVybiByZXM7CiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIH07CiAgICAgICAgICAgIHRyeSB7IHcuZmV0Y2guX19rdk93biA9IHRydWU7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICBmdW5jdGlvbiBfX3RsX2hvb2tGcmFtZXMoKSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB2YXIgZnJhbWVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaWZyYW1lLGZyYW1lJyk7CiAgICAgICAgICAgIGZvciAodmFyIGkgPSAwOyBpIDwgZnJhbWVzLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgICAgICAgdHJ5IHsgX190bF9ob29rRnJhbWUoZnJhbWVzW2ldLmNvbnRlbnRXaW5kb3cpOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICBfX3RsX2hvb2tGcmFtZXMoKTsKICAgICAgICB2YXIgX19mcmFtZUl2ID0gc2V0SW50ZXJ2YWwoX190bF9ob29rRnJhbWVzLCAxNTAwKTsKICAgICAgICBzZXRUaW1lb3V0KGZ1bmN0aW9uKCkgeyB0cnkgeyBjbGVhckludGVydmFsKF9fZnJhbWVJdik7IH0gY2F0Y2ggKGUpIHt9IH0sIDEyMDAwMCk7CiAgICAgIH0gKyAnKSgpOyc7CiAgICAgIGxldCBfX2lualRyaWVzID0gMDsKICAgICAgZnVuY3Rpb24gX19pbmplY3RIb29rKCl7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IHNFbCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3NjcmlwdCcpOwogICAgICAgICAgc0VsLnRleHRDb250ZW50ID0gY29kZTsKICAgICAgICAgIChkb2N1bWVudC5oZWFkIHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQoc0VsKTsKICAgICAgICAgIHNFbC5yZW1vdmUoKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIGlmICgrK19faW5qVHJpZXMgPCAxNSkgc2V0VGltZW91dChfX2luamVjdEhvb2ssIDYwMCk7IAogICAgICB9CiAgICAgIF9faW5qZWN0SG9vaygpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBjb25zb2xlLndhcm4oJ1tUTF0gaW5qZWN0IGZhaWwnLCBlKTsKICAgIH0KICB9KSgpOwogIGZ1bmN0aW9uIHNldHVwS1ZCdWZSZWFkZXIoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBVVyA9IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICBsZXQgcHJvY2Vzc2VkID0gMDsKICAgICAgZnVuY3Rpb24gZHJhaW4oKSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICBpZiAoIUFycmF5LmlzQXJyYXkoYnVmKSB8fCBidWYubGVuZ3RoIDw9IHByb2Nlc3NlZCkgcmV0dXJuOwogICAgICAgICAgZm9yIChsZXQgaSA9IHByb2Nlc3NlZDsgaSA8IGJ1Zi5sZW5ndGg7IGkrKykgewogICAgICAgICAgICBjb25zdCBpdCA9IGJ1ZltpXTsKICAgICAgICAgICAgaWYgKGl0ICYmIGl0LnVybCAmJiBpdC50ZXh0KSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKGl0LnVybCwgaXQudGV4dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgcHJvY2Vzc2VkID0gYnVmLmxlbmd0aDsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIHRyeSB7CiAgICAgICAgVVcuYWRkRXZlbnRMaXN0ZW5lcignX19rdl9xZGF0YScsIGZ1bmN0aW9uKGV2dCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgY29uc3QgZCA9IGV2dCAmJiBldnQuZGV0YWlsOwogICAgICAgICAgICBpZiAoZCAmJiBkLnVybCAmJiBkLnRleHQpIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoZC51cmwsIGQudGV4dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9KTsKICAgICAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdfX2t2X3FkYXRhJywgZnVuY3Rpb24oZXZ0KSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBjb25zdCBkID0gZXZ0ICYmIGV2dC5kZXRhaWw7CiAgICAgICAgICAgIGlmIChkICYmIGQudXJsICYmIGQudGV4dCkgewogICAgICAgICAgICAgIHRyeSB7IGhhbmRsZVJhd1Jlc3BvbnNlKGQudXJsLCBkLnRleHQpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYnVmKSkgcHJvY2Vzc2VkID0gYnVmLmxlbmd0aDsKICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9KTsKICAgICAgICB2YXIgYnJpZGdlRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX190bF9xYnJpZGdlJyk7CiAgICAgICAgaWYgKGJyaWRnZUVsKSB7CiAgICAgICAgICBicmlkZ2VFbC5hZGRFdmVudExpc3RlbmVyKCdfX3RsX3FicmlkZ2UnLCBmdW5jdGlvbihldnQpIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICBjb25zdCBkID0gZXZ0ICYmIGV2dC5kZXRhaWw7CiAgICAgICAgICAgICAgaWYgKGQgJiYgZC51cmwgJiYgZC50ZXh0KSB7CiAgICAgICAgICAgICAgICB0cnkgeyBoYW5kbGVSYXdSZXNwb25zZShkLnVybCwgZC50ZXh0KTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgIH0pOwogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGxhdGVzdCA9IGJyaWRnZUVsLmdldEF0dHJpYnV0ZSgnZGF0YS1sYXRlc3QnKTsKICAgICAgICAgICAgaWYgKGxhdGVzdCkgewogICAgICAgICAgICAgIHZhciBwID0gSlNPTi5wYXJzZShsYXRlc3QpOwogICAgICAgICAgICAgIGlmIChwICYmIHAudXJsICYmIHAudGV4dCkgaGFuZGxlUmF3UmVzcG9uc2UocC51cmwsIHAudGV4dCk7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgICBkcmFpbigpOwogICAgICBpZiAoZG9jdW1lbnQucmVhZHlTdGF0ZSA9PT0gJ2xvYWRpbmcnKSBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdET01Db250ZW50TG9hZGVkJywgZHJhaW4pOyBlbHNlIHNldFRpbWVvdXQoZHJhaW4sIDgwMCk7CiAgICAgIGNvbnN0IGl2ID0gc2V0SW50ZXJ2YWwoZHJhaW4sIDE1MCk7CiAgICAgIHNldFRpbWVvdXQoKCkgPT4gY2xlYXJJbnRlcnZhbChpdiksIDkwZTMpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgc2V0dXBLVkJ1ZlJlYWRlcigpOwogIGFzeW5jIGZ1bmN0aW9uIHN0YXJ0dXAoKSB7CiAgICB0cnkgeyBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbSgnX3RsX3JlbW90ZV9sb2NrZWQnKTsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oJ190bF9wb2lzb25lZCcpOyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgX21pZ3JhdGVDb2RlQ2FjaGVzKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBzdG9yZWRLZXkgPSBfc0xTLmdldChMU19LRVkpOwogICAgY29uc3Qgc3RvcmVkRXhwID0gX3NMUy5nZXQoTFNfRVhQKTsKICAgIGlmIChzdG9yZWRLZXkpIHsKICAgICAgaWYgKHN0b3JlZEV4cCkgewogICAgICAgIGNvbnN0IGV4cE1zID0gX2V4cE1zKHN0b3JlZEV4cCk7CiAgICAgICAgaWYgKGV4cE1zICYmIGV4cE1zIDwgRGF0ZS5ub3coKSkgewogICAgICAgICAgdHJ5IHsgX3NlbGZVbmluc3RhbGxTY3JpcHQoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgIGJ1aWxkTG9ja1NjcmVlbign4o+wIEtleSDEkcOjIGjhur90IGjhuqFuISBWdWkgbMOybmcgbmjhuq1wIGtleSBt4bubaS4nKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgIH0KICAgICAgdHJ5IHsKICAgICAgICBDVVJSRU5UX0tFWSA9IHN0b3JlZEtleTsKICAgICAgICBLRVlfU1RBVFVTID0geyB2YWxpZDogdHJ1ZSwgdHlwZTogX3NMUy5nZXQoTFNfVFlQRSkgfHwgJ1RIVU9ORycsIGV4cGlyZXNfYXQ6IHN0b3JlZEV4cCB8fCAnJyB9OwogICAgICAgIGNyZWF0ZVVJKHRydWUpOwogICAgICAgIHRyeSB7IF9zdGFydFBhbmVsV2F0Y2hkb2coKTsgfSBjYXRjaCAoXykge30KICAgICAgICBjb25zdCBjdXJyZW50T2xtID0gZ2V0T2xtVXNlcm5hbWUoKTsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvdmVyaWZ5JywgewogICAgICAgICAga2V5OiBzdG9yZWRLZXksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBvbG1fdXNlcjogY3VycmVudE9sbQogICAgICAgIH0pOwogICAgICAgIGlmIChyLnN1Y2Nlc3MgfHwgci52YWxpZCkgewogICAgICAgICAgY29uc3Qgc2VydmVyT2xtID0gci5vbG1fdXNlciB8fCByLm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19UWVBFKTsKICAgICAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19FWFApOwogICAgICAgICAgICAgIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSk7CiAgICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBLRVlfU1RBVFVTID0geyB2YWxpZDogdHJ1ZSwgdHlwZTogci50eXBlLCBleHBpcmVzX2F0OiByLmV4cGlyZXNfYXQgfTsKICAgICAgICAgIF9zTFMuc2V0KExTX1RZUEUsIHIudHlwZSB8fCAnVEhVT05HJyk7CiAgICAgICAgICBfc0xTLnNldChMU19FWFAsIHIuZXhwaXJlc19hdCB8fCAnJyk7CiAgICAgICAgICBpZiAoci51aV90aGVtZSkgX2FwcGx5UmVtb3RlVGhlbWUoci51aV90aGVtZSk7CiAgICAgICAgICBpZiAodHlwZW9mIHIuY2xpZW50RGVjb2RlID09PSAnYm9vbGVhbicpIHsKICAgICAgICAgICAgU0VTU0lPTi5jbGllbnREZWNvZGUgPSByLmNsaWVudERlY29kZTsKICAgICAgICAgICAgaWYgKCFyLmNsaWVudERlY29kZSkgeyB0cnkgeyBkZWxldGUgd2luZG93Ll9fdGxBbnN3ZXJDbGllbnQ7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIH0KICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3QgX190cmFuc2llbnRWZXJpZnkgPSAhIShyICYmIChyLmluZnJhRXJyb3IgfHwgci50ZW1wb3JhcnkgfHwgci5faHR0cFN0YXR1cyA9PT0gNDI5IHx8IHIuX2h0dHBTdGF0dXMgPT09IDQwOCB8fCAhci5faHR0cFN0YXR1cyB8fCAoci5faHR0cFN0YXR1cyA+PSA1MDAgJiYgci5faHR0cFN0YXR1cyA8IDYwMCkgfHwgL3ThuqFtfG3huqFuZ3x0aW1lb3V0fGzhu5dpIHNlcnZlcnx1bmF2YWlsYWJsZXxyZXRyeXxrdi9pLnRlc3QoU3RyaW5nKHIubWVzc2FnZSB8fCAnJykpKSk7CiAgICAgICAgICBpZiAoX190cmFuc2llbnRWZXJpZnkpIHsKICAgICAgICAgICAgX3NjaGVkdWxlVmVyaWZ5UmV0cnkoKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgaWYgKHIgJiYgKHIuX2h0dHBTdGF0dXMgPT09IDQwMyB8fCByLnJldm9rZWQgfHwgci5iYW5uZWQgfHwgci5ibG9ja2VkKSkgewogICAgICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgdGh1IGjhu5NpIHF1eeG7gW46IHRoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGlmIChyICYmIHIuX2h0dHBTdGF0dXMgPT09IDQwMSkgewogICAgICAgICAgICB0cnkgeyBfc2VsZlVuaW5zdGFsbFNjcmlwdCgpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICBidWlsZExvY2tTY3JlZW4oci5tZXNzYWdlIHx8ICdLZXkga2jDtG5nIGPDsm4gaOG7o3AgbOG7hyBob+G6t2Mga2jDtG5nIHThu5NuIHThuqFpIScpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBfc2NoZWR1bGVWZXJpZnlSZXRyeSgpOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgfSBjYXRjaCAobmV0RXJyKSB7CiAgICAgICAgX3NjaGVkdWxlVmVyaWZ5UmV0cnkoKTsKICAgICAgfQogICAgfSBlbHNlIHsKICAgICAgYnVpbGRMb2NrU2NyZWVuKCk7CiAgICB9CiAgICBzZXRJbnRlcnZhbChhc3luYyAoKSA9PiB7CiAgICAgIGlmICghQ1VSUkVOVF9LRVkpIHJldHVybjsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBjdXJyZW50T2xtID0gZ2V0T2xtVXNlcm5hbWUoKTsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvdmVyaWZ5JywgewogICAgICAgICAga2V5OiBDVVJSRU5UX0tFWSwKICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgIG9sbV91c2VyOiBjdXJyZW50T2xtCiAgICAgICAgfSk7CiAgICAgICAgaWYgKHIgJiYgci5yZXZva2VkKSB7CiAgICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHRodSBo4buTaSBxdXnhu4FuOiB0aGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAociAmJiAoci5pbmZyYUVycm9yIHx8IHIudGVtcG9yYXJ5IHx8IHIuX2h0dHBTdGF0dXMgPT09IDQyOSB8fCByLl9odHRwU3RhdHVzID09PSA0MDggfHwgIXIuX2h0dHBTdGF0dXMgfHwgKHIuX2h0dHBTdGF0dXMgPj0gNTAwICYmIHIuX2h0dHBTdGF0dXMgPCA2MDApIHx8IC904bqhbXxt4bqhbmd8dGltZW91dHxs4buXaSBzZXJ2ZXJ8dW5hdmFpbGFibGV8cmV0cnl8a3YvaS50ZXN0KFN0cmluZyhyLm1lc3NhZ2UgfHwgJycpKSkpIHJldHVybjsKICAgICAgICBpZiAoIShyLnN1Y2Nlc3MgfHwgci52YWxpZCkpIHsKICAgICAgICAgIGlmIChyICYmIChyLl9odHRwU3RhdHVzID09PSA0MDMgfHwgci5yZXZva2VkIHx8IHIuYmFubmVkIHx8IHIuYmxvY2tlZCkpIHsKICAgICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHRodSBo4buTaSBxdXnhu4FuOiB0aGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBpZiAociAmJiByLl9odHRwU3RhdHVzID09PSA0MDEpIHsKICAgICAgICAgICAgdHJ5IHsgX3NlbGZVbmluc3RhbGxTY3JpcHQoKTsgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgICAgICAgICBfc2VjU2Vzc2lvbiA9IHsgdG9rZW46IG51bGwsIGV4cDogMCwgZnBIYXNoOiBudWxsLCBzZXE6IDEgfTsKICAgICAgICAgICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgICB0aXRsZTogJ0tFWSDEkMODIELhu4ogS0jDk0EhJywKICAgICAgICAgICAgICBsaW5lczogWyByLm1lc3NhZ2UgfHwgJ0tleSDEkcOjIGLhu4sgdsO0IGhp4buHdSBob8OhIScgXSwKICAgICAgICAgICAgICBvbk9rOiAoKSA9PiBidWlsZExvY2tTY3JlZW4oci5tZXNzYWdlIHx8ICdLZXkgxJHDoyBi4buLIHbDtCBoaeG7h3UgaG/DoSEnKQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgX3NjaGVkdWxlVmVyaWZ5UmV0cnkoKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3Qgc2VydmVyT2xtID0gci5vbG1fdXNlciB8fCByLm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgaGFuZGxlT2xtTWlzbWF0Y2goc2VydmVyT2xtLCBjdXJyZW50T2xtKTsKICAgICAgICAgICAgICByZXR1cm47CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9LCA1ICogNjAgKiAxZTMpOwogIH0KICB0cnkgeyBfaW5pdEd1YXJkKCk7IH0gY2F0Y2ggKF8pIHt9CiAgaWYgKGRvY3VtZW50LnJlYWR5U3RhdGUgPT09ICdsb2FkaW5nJykgewogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsIHN0YXJ0dXApOwogIH0gZWxzZSB7CiAgICBzdGFydHVwKCk7CiAgfQp9KSgpOwo=';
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


const CONNECTOR_SHELL_SRC = ";(function(){\n'use strict';\nvar __enc = new TextEncoder(), __dec = new TextDecoder(), __deriveMemo = { k: \"\", v: null }, __menuKeyMemo = { p: \"\", v: null };\nfunction __tlBrowserAllowed(){\n  var ua = String((typeof navigator !== 'undefined' && navigator.userAgent) || '').toLowerCase();\n  var mobileAndroid = /android/.test(ua);\n  var iosMobile = /iphone|ipad|ipod|crios|fxios|mobile safari/i.test(ua);\n  var androidAutomation = /webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|ldplayer|memu|emulator|genymotion|sdk_gphone|emulator64/i.test(ua);\n  var androidReal = mobileAndroid && !androidAutomation;\n  var iosReal = iosMobile;\n  return androidReal || iosReal;\n}\nif (!__tlBrowserAllowed()) { try { console.info('[TL] Hỗ trợ Android 9–17 trình duyệt thật và iOS Safari/Chrome/Focus/Firefox.'); } catch (_) {} return; }\nvar SERVER_BASE = \"__TL_SERVER_BASE__\";\nvar API_SECRET = \"__TL_API_SECRET__\";\nvar LS_KEY = '_tl_conn_key';\nvar LS_TYPE = '_tl_conn_type';\nvar LS_EXP = '_tl_conn_exp';\nvar SERVER_OFFLINE_MSG = ''; \nvar MENU_CACHE_KEY = '_tl_menu_enc_v3';\nfunction _menuHash(s){ var h=0; for (var i=0;i<s.length;i++){ h=((h<<5)-h)+s.charCodeAt(i); h|=0; } return String(h); }\nfunction parseExpMs(e){ if(!e) return 0; var s=String(e).trim(); var n=typeof e==='number'?e:Date.parse(s); if(isNaN(n)){ var m=s.match(/^(\\d{1,2})\\/(\\d{1,2})\\/(\\d{4})(?:[ ](\\d{1,2}):(\\d{1,2})(?::(\\d{1,2}))?)?$/); if(m){ n=new Date(+m[3], +m[2]-1, +m[1], +(m[4]||23), +(m[5]||59), +(m[6]||59)).getTime(); } } if(isNaN(n)||n<=0) return 0; if(n<1e10) n*=1000; return n; }\nfunction _b64Buf(buf){ var b=''; for (var i=0;i<buf.length;i++) b+=String.fromCharCode(buf[i]); return btoa(b); }\nfunction _unb64Buf(s){ var b=atob(s); var a=new Uint8Array(b.length); for (var i=0;i<b.length;i++) a[i]=b.charCodeAt(i); return a; }\nasync function _menuAesKey(){ if(!crypto||!crypto.subtle||!crypto.subtle.importKey) throw new Error('crypto.subtle không khả dụng (iOS)'); var p=(lsGet(LS_KEY)||'')+'|'+API_SECRET; if (__menuKeyMemo.p === p && __menuKeyMemo.v) return __menuKeyMemo.v; var base=await crypto.subtle.importKey('raw',__enc.encode(p),'PBKDF2',false,['deriveBits']); var bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:__enc.encode('godmode-menu-salt'),iterations:20000,hash:'SHA-256'},base,256); var v=await crypto.subtle.importKey('raw',bits,{name:'AES-GCM'},false,['encrypt','decrypt']); __menuKeyMemo.p=p; __menuKeyMemo.v=v; return v; }\nasync function saveMenuCache(src, expMs){ try{ if(!src||src.length<200) return; var key=await _menuAesKey(); var iv=crypto.getRandomValues(new Uint8Array(12)); var pt=__enc.encode(src); var ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,pt); var blob={v:1,k:_menuHash(lsGet(LS_KEY)||''),iv:_b64Buf(iv),data:_b64Buf(new Uint8Array(ct)),exp:(expMs&&expMs>Date.now())?expMs:(Date.now()+10*60e3), fp:_menuFP()}; lsSet(MENU_CACHE_KEY,JSON.stringify(blob)); }catch(_){} }\nasync function readMenuCache(){ try{ var raw=lsGet(MENU_CACHE_KEY); if(!raw) return null; var b=JSON.parse(raw); if(!b||!b.data||!b.iv) return null; if(b.fp && b.fp !== _menuFP()){ lsDel(MENU_CACHE_KEY); return null; } if(b.k!==_menuHash(lsGet(LS_KEY)||'')){ lsDel(MENU_CACHE_KEY); return null; } if(b.exp<=Date.now()){ lsDel(MENU_CACHE_KEY); return null; } var key=await _menuAesKey(); var pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:_unb64Buf(b.iv)},key,_unb64Buf(b.data)); return __dec.decode(pt); }catch(_){ try{ lsDel(MENU_CACHE_KEY); }catch(__){} return null; } }\nfunction clearMenuCache(){ lsDel(MENU_CACHE_KEY); }\nfunction _menuFP(){ try{ var s=getHWID()+'|'+(navigator.userAgent||'')+'|'+(screen.width||0)+'x'+(screen.height||0); var h=5381; for(var i=0;i<s.length;i++){h=((h<<5)-h)+s.charCodeAt(i);h|=0;} return String(h>>>0); }catch(_){ return ''; } }\nfunction __wipeCodeCaches(){ try{ lsDel(MENU_CACHE_KEY); }catch(_){} ['_tl_menu_enc_v1','_tl_menu_enc_v2','_tl_hook_src_v1'].forEach(function(k){ try{ localStorage.removeItem(k); }catch(_){} }); }\nvar PBKDF2_ITERS = 20000;\n\nvar __lsMem = {};\nfunction lsGet(k){ try{ var v=localStorage.getItem(k); if(v!==null && v!==undefined) return v; }catch(_){} try{ var v=sessionStorage.getItem(k); if(v!==null && v!==undefined) return v; }catch(_){} return Object.prototype.hasOwnProperty.call(__lsMem,k) ? __lsMem[k] : null; }\nfunction lsSet(k,v){ try{ localStorage.setItem(k,v); return; }catch(_){} try{ sessionStorage.setItem(k,v); return; }catch(_){} __lsMem[k]=v; }\nfunction lsDel(k){ try{ localStorage.removeItem(k); }catch(_){} try{ sessionStorage.removeItem(k); }catch(_){} delete __lsMem[k]; }\n\nfunction bridgeXhr(){\n  try{ if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest; }catch(_){}\n  try{ if (window.__tlFetchXhr) return window.__tlFetchXhr; }catch(_){}\n  return null;\n}\nfunction bridgeStyle(){\n  try{ if (typeof GM_addStyle === 'function') return GM_addStyle; }catch(_){}\n  return null;\n}\n\nfunction getHWID(){\n  var h = lsGet('_tl_hwid');\n  if (!h){\n    var ua = (navigator.userAgent||'') + (navigator.language||'') + screen.width + screen.height;\n    var hash = 5381;\n    for (var i=0;i<ua.length;i++){ hash = ((hash<<5) + hash) ^ ua.charCodeAt(i); hash = hash >>> 0; }\n    h = 'HW' + Math.abs(hash).toString(16).toUpperCase().padStart(8,'0');\n  }\n  return h;\n}\nfunction getOlmUsername(){\n  try{\n    var m = document.cookie.match(/(?:^|; )user=([^;]*)/);\n    if (m && m[1]){\n      var p = JSON.parse(decodeURIComponent(m[1]));\n      var v = p && (p.username || p.name || p.full_name || p.email || p.nickname);\n      if (v) return String(v).trim();\n    }\n  }catch(_){}\n  try{ var ui = window.user_info || (window.p_config && window.p_config.user_info);\n    if (ui){ var v2 = ui.username || ui.name || ui.full_name || ui.email || ui.nickname; if (v2) return String(v2).trim(); } }catch(_){}\n  try{ var pc = window.p_config || {}; var pv = pc.username || pc.name || pc.full_name || pc.email; if (pv) return String(pv).trim(); }catch(_){}\n  try{ var v3 = localStorage.getItem('olm_user') || localStorage.getItem('username') || localStorage.getItem('user_name'); if (v3) return String(v3).trim(); }catch(_){}\n  return '';\n}\nfunction collectFP(){\n  return {\n    ua: navigator.userAgent || '', platform: navigator.platform || '', language: navigator.language || '',\n    timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''), webdriver: !!navigator.webdriver,\n    hardwareConcurrency: navigator.hardwareConcurrency || 0, deviceMemory: navigator.deviceMemory || 0,\n    maxTouchPoints: navigator.maxTouchPoints || 0, screen: screen.width + 'x' + screen.height,\n    colorDepth: screen.colorDepth || 0, pixelRatio: window.devicePixelRatio || 1\n  };\n}\nfunction collectDevice(){\n  var ua = navigator.userAgent || '';\n  var isA = /android/i.test(ua), isI = /iphone|ipad|ipod/i.test(ua);\n  var conn = navigator.connection || {};\n  return {\n    os: isA ? 'Android' : isI ? 'iOS' : (navigator.platform || 'Unknown'), model: '', brand: '',\n    isMobile: isA || isI, touchPoints: navigator.maxTouchPoints || 0, cores: navigator.hardwareConcurrency || 0,\n    memory: navigator.deviceMemory || 0, screen: screen.width + 'x' + screen.height, pixelRatio: window.devicePixelRatio || 1,\n    connection: conn.effectiveType || '', vendor: navigator.vendor || '', language: navigator.language || '',\n    timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone || ''), webdriver: !!navigator.webdriver\n  };\n}\n\nfunction b64ToBytes(b64){\n  var bin = atob(b64);\n  var a = new Uint8Array(bin.length);\n  for (var i=0;i<bin.length;i++) a[i] = bin.charCodeAt(i);\n  return a;\n}\nasync function deriveKey(token, sec){ if(!crypto||!crypto.subtle||!crypto.subtle.importKey) throw new Error('crypto.subtle không khả dụng (iOS)');\n  var k = (token||'') + '|' + (sec || API_SECRET);\n  if (__deriveMemo.k === k && __deriveMemo.v) return __deriveMemo.v;\n  var base = await crypto.subtle.importKey('raw', __enc.encode(k), 'PBKDF2', false, ['deriveBits']);\n  var bits = await crypto.subtle.deriveBits({ name:'PBKDF2', salt: __enc.encode('godmode-v4-salt'), iterations: PBKDF2_ITERS, hash:'SHA-256' }, base, 256);\n  var v = await crypto.subtle.importKey('raw', bits, { name:'AES-GCM' }, false, ['decrypt']);\n  __deriveMemo.k = k; __deriveMemo.v = v;\n  return v;\n}\nasync function decryptConnector(payload, token, sec){\n  var key = await deriveKey(token, sec);\n  var iv = b64ToBytes(payload.iv), data = b64ToBytes(payload.data), tag = b64ToBytes(payload.tag);\n  var ct = new Uint8Array(data.length + tag.length);\n  ct.set(data); ct.set(tag, data.length);\n  var pt = await crypto.subtle.decrypt({ name:'AES-GCM', iv: iv }, key, ct);\n  return JSON.parse(__dec.decode(pt));\n}\nvar __lastSrcScan = { score: 0, hits: [] };\nvar __tlDecryptSandbox = (function(){\n  function __wipe(u){ try{ if (u && typeof u.fill === \"function\") u.fill(0); }catch(_){} }\n  async function decryptEnvelope(env, token, sec){\n    if (!env || env.enc !== \"a256gcm-rk\") return null;\n    var transport = await deriveKey(token, sec);\n    var wiv = b64ToBytes(env.wiv), wdata = b64ToBytes(env.wdata), wtag = b64ToBytes(env.wtag);\n    var wct = new Uint8Array(wdata.length + wtag.length); wct.set(wdata); wct.set(wtag, wdata.length); __wipe(wdata); __wipe(wtag);\n    var wpt = await crypto.subtle.decrypt({ name:\"AES-GCM\", iv: wiv }, transport, wct); __wipe(wct); __wipe(wiv);\n    var mk = new Uint8Array(wpt); __wipe(wpt);\n    var mkKey = await crypto.subtle.importKey(\"raw\", mk, { name:\"AES-GCM\" }, false, [\"decrypt\"]); __wipe(mk);\n    var iv = b64ToBytes(env.iv), data = b64ToBytes(env.data), tag = b64ToBytes(env.tag);\n    var ct = new Uint8Array(data.length + tag.length); ct.set(data); ct.set(tag, data.length); __wipe(data); __wipe(tag);\n    var pt = await crypto.subtle.decrypt({ name:\"AES-GCM\", iv: iv }, mkKey, ct); __wipe(ct); __wipe(iv);\n    var text = __dec.decode(pt); __wipe(pt);\n    return JSON.parse(text);\n  }\n  return { decryptEnvelope: decryptEnvelope };\n})();\nfunction __scanMainSource(src){\n  var text = String(src || \"\"); var hits = [];\n  function has(x){ try{ return text.indexOf(x) >= 0; }catch(_){ return false; } }\n  if (has(\"GM_download(\")) hits.push(\"GM_download\");\n  if (has(\"saveAs(\")) hits.push(\"saveAs\");\n  if (has(\"FileSaver\")) hits.push(\"FileSaver\");\n  if (has(\"createObjectURL\") && has(\"download\")) hits.push(\"blob-download\");\n  if (has(\"fetch(\") && (has(\".user.js\") || has(\"loader.custom\"))) hits.push(\"fetch-loader\");\n  if (has(\"XMLHttpRequest\") && (has(\".user.js\") || has(\"loader.custom\"))) hits.push(\"xhr-loader\");\n  if (has('createElement(\"script\")') || has(\"createElement('script')\")){ if (has(\".user.js\") || has(\"loader.custom\")) hits.push(\"script-tag\"); }\n  return { score: hits.length * 2, hits: hits, strong: hits.length > 0 };\n}\nfunction __recordSrcScan(src){ try{ __lastSrcScan = __scanMainSource(src); }catch(_){} }\nfunction __scanRuntimeHooks(){\n  var hits = [];\n  try{ if (typeof GM_download === \"function\") hits.push(\"GM_download\"); }catch(_){}\n  try{ if (typeof saveAs === \"function\") hits.push(\"saveAs\"); }catch(_){}\n  try{ if (typeof FileSaver !== \"undefined\") hits.push(\"FileSaver\"); }catch(_){}\n  return hits;\n}\nfunction __hookReport(){\n  var rt = __scanRuntimeHooks();\n  var hits = rt.concat((__lastSrcScan && __lastSrcScan.hits) || []);\n  var strong = hits.length > 0;\n  return { score: hits.length * 3 + (strong ? 4 : 0), hits: hits.slice(0, 20), clean: hits.length === 0, strong: strong };\n}\n\nfunction postJson(path, body, extraHeaders){\n  return new Promise(function(resolve, reject){\n    var headers = { 'Content-Type':'application/json' };\n    if (extraHeaders){ for (var k in extraHeaders) headers[k] = extraHeaders[k]; }\n    var xhr = bridgeXhr();\n    var opts = {\n      method:'POST', url: SERVER_BASE + path, headers: headers, data: JSON.stringify(body), timeout: 30000,\n      onload: function(r){\n        try{ resolve({ ok: r.status>=200 && r.status<300, status: r.status, json: JSON.parse(r.responseText||'{}') }); }\n        catch(_){ resolve({ ok:false, status:r.status||0, json:{} }); }\n      },\n      onerror: function(){ reject(new Error('Network error')); },\n      ontimeout: function(){ reject(new Error('Timeout')); }\n    };\n    if (xhr){ try{ xhr(opts); return; }catch(_){} }\n    (function(){\n      var __ac = (typeof AbortController !== 'undefined') ? new AbortController() : null;\n      if (__ac) setTimeout(function(){ try{ __ac.abort(); }catch(_){} }, 30000);\n      return fetch(SERVER_BASE + path, { method:'POST', headers:headers, body: JSON.stringify(body), credentials:'omit', cache:'no-store', signal: __ac ? __ac.signal : undefined });\n    })()\n      .then(function(r){ return r.text().then(function(t){ var j={}; try{ j=JSON.parse(t||'{}'); }catch(_){} resolve({ ok:r.ok, status:r.status, json:j }); }); })\n      .catch(function(e){ reject(e); });\n  });\n}\nasync function postJsonSoft(path, body, extraHeaders){ try{ return await postJson(path, body, extraHeaders); }catch(_){ await sleep(700); try{ return await postJson(path, body, extraHeaders); }catch(_){ await sleep(1300); return await postJson(path, body, extraHeaders); } } }\nfunction sleep(ms){ return new Promise(function(res){ setTimeout(res, ms); }); }\n\nvar btnEl = null, errEl = null, warnEl = null, inputEl = null, busy = false, mainAlive = false;\nvar LS_THEME_KEY = '_tiep_theme';\nvar SHELL_THEME_LIST = ['default','gray','pink'];\nvar SHELL_THEMES = {\n  default: {\n    c1: '#7c6cf0', bgOverlay: 'rgba(238,240,249,0.82)', bgPanel: 'rgba(255,255,255,0.97)',\n    border: 'rgba(124,108,240,0.22)', borderStrong: 'rgba(124,108,240,0.48)',\n    headerBg: 'linear-gradient(135deg,#f3f1ff 0%,#e9f1ff 100%)',\n    glowColor: 'rgba(124,108,240,0.22)', glowStrong: 'rgba(124,108,240,0.45)', glowMid: 'rgba(124,108,240,0.14)',\n    inputBorder: 'rgba(124,108,240,0.42)', inputColor: '#3b3587',\n    floatGradient: 'linear-gradient(135deg,#7c6cf0,#4f83e8)',\n    brandGradient: 'linear-gradient(90deg,#7c6cf0,#4f83e8,#7c6cf0)',\n    panelInset: 'rgba(124,108,240,0.055)', panelExtra: '', fxCSS: ''\n  },\n  gray: {\n    c1: '#e0e0e0', bgOverlay: 'rgba(10,10,10,0.97)', bgPanel: 'rgba(20,20,20,0.94)',\n    border: 'rgba(200,200,200,0.18)', borderStrong: 'rgba(230,230,230,0.30)',\n    headerBg: 'linear-gradient(135deg,rgba(120,120,120,0.14),rgba(60,60,60,0.05))',\n    glowColor: 'rgba(210,210,210,0.35)', glowStrong: 'rgba(220,220,220,0.60)', glowMid: 'rgba(200,200,200,0.20)',\n    inputBorder: 'rgba(200,200,200,0.38)', inputColor: '#d8d8d8',\n    floatGradient: 'linear-gradient(135deg,#c0c0c0,#666666)',\n    brandGradient: 'linear-gradient(90deg,#c0c0c0,#ffffff,#d0d0d0,#c0c0c0)',\n    panelInset: 'rgba(200,200,200,0.07)',\n    panelExtra: '<div id=\"tl-conn-fx-bar\"></div>',\n    fxCSS: '#tl-conn-fx-bar{height:2px;background:linear-gradient(90deg,transparent,rgba(255,255,255,0.08),rgba(255,255,255,0.55),rgba(255,255,255,0.08),transparent);background-size:300% 100%;animation:metalSweep 2.8s linear infinite;}@keyframes metalSweep{0%{background-position:100% 0}100%{background-position:-200% 0}}#tl-conn-panel{box-shadow:0 0 60px rgba(0,0,0,0.85),0 0 30px rgba(180,180,180,0.06),inset 0 1px 0 rgba(255,255,255,0.08);}'\n  },\n  pink: {\n    c1: '#ff6eb4', bgOverlay: 'rgba(18,4,14,0.97)', bgPanel: 'rgba(26,4,18,0.93)',\n    border: 'rgba(255,110,180,0.20)', borderStrong: 'rgba(255,110,180,0.38)',\n    headerBg: 'linear-gradient(135deg,rgba(255,110,180,0.12),rgba(255,20,147,0.06))',\n    glowColor: 'rgba(255,110,180,0.45)', glowStrong: 'rgba(255,110,180,0.75)', glowMid: 'rgba(255,110,180,0.22)',\n    inputBorder: 'rgba(255,110,180,0.42)', inputColor: '#ffb3d9',\n    floatGradient: 'linear-gradient(135deg,#ff6eb4,#ff1493)',\n    brandGradient: 'linear-gradient(90deg,#ff6eb4,#ffcce8,#ff1493,#ff6eb4)',\n    panelInset: 'rgba(255,110,180,0.10)',\n    panelExtra: '<div id=\"tl-conn-fx-petals\"><div class=\"sakura-petal\" style=\"width:7px;height:7px;left:8%;top:-10px;animation-duration:3.8s;animation-delay:0s;\"></div><div class=\"sakura-petal\" style=\"width:5px;height:5px;left:28%;top:-10px;animation-duration:5.1s;animation-delay:0.9s;\"></div><div class=\"sakura-petal\" style=\"width:8px;height:8px;left:55%;top:-10px;animation-duration:4.4s;animation-delay:1.7s;\"></div><div class=\"sakura-petal\" style=\"width:4px;height:4px;left:75%;top:-10px;animation-duration:3.2s;animation-delay:0.4s;\"></div><div class=\"sakura-petal\" style=\"width:6px;height:6px;left:92%;top:-10px;animation-duration:4.9s;animation-delay:2.1s;\"></div></div>',\n    fxCSS: '#tl-conn-panel{animation:sakuraPanelGlow 3s ease-in-out infinite;}@keyframes sakuraPanelGlow{0%,100%{box-shadow:0 0 60px rgba(0,0,0,0.8),0 0 25px rgba(255,110,180,0.10),inset 0 0 0 1px rgba(255,110,180,0.06);}50%{box-shadow:0 0 60px rgba(0,0,0,0.8),0 0 45px rgba(255,110,180,0.20),inset 0 0 0 1px rgba(255,110,180,0.12);}}.sakura-petal{position:absolute;pointer-events:none;border-radius:50% 0 50% 0;background:rgba(255,110,180,0.22);animation:sakuraDrift linear infinite;}@keyframes sakuraDrift{0%{transform:translateY(-10px) rotate(0deg);opacity:0.7}100%{transform:translateY(420px) rotate(270deg);opacity:0}}#tl-conn-fx-petals{position:absolute;top:0;left:0;right:0;height:100%;pointer-events:none;overflow:hidden;z-index:0;border-radius:16px;}'\n  }\n};\nfunction currentShellTheme(){\n  try{ var t = (localStorage.getItem(LS_THEME_KEY) || '').toString().trim().toLowerCase(); if (SHELL_THEMES[t]) return t; }catch(_){}\n  return 'default';\n}\nfunction shellSetTheme(t, opts){\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;\n  if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);\n  var style = document.getElementById('tl-lock-style');\n  if (style){ style.textContent = shellCss(SHELL_THEMES[t] || SHELL_THEMES.default); }\n  var panel = document.getElementById('tl-conn-panel');\n  if (panel){\n    Array.prototype.forEach.call(panel.querySelectorAll('#tl-conn-fx-bar,#tl-conn-fx-petals'), function(n){ n.remove(); });\n    var tc = SHELL_THEMES[t] || SHELL_THEMES.default;\n    if (tc.panelExtra){ var tmp=document.createElement('div'); tmp.innerHTML=tc.panelExtra; if (tmp.firstElementChild) panel.insertBefore(tmp.firstElementChild, panel.firstChild); }\n  }\n  try{ window.dispatchEvent(new CustomEvent('tl:theme', { detail: { theme: t, source: 'shell' } })); }catch(_){}\n}\nfunction shellCss(tc){\n  tc = tc || SHELL_THEMES.default;\n  return [\n    '#tl-conn-overlay{position:fixed;top:0;left:0;width:100vw;height:100vh;background:' + tc.bgOverlay + ';backdrop-filter:blur(16px);z-index:2147483646;display:flex;align-items:center;justify-content:center;font-family:\"Rajdhani\",sans-serif;}',\n    '#tl-conn-panel{width:540px;max-width:95vw;background:' + tc.bgPanel + ';border:1px solid ' + tc.borderStrong + ';border-radius:16px;box-shadow:0 0 60px rgba(0,0,0,0.9),0 0 30px ' + tc.glowColor + ';overflow:hidden;animation:tlShellFadeIn .3s ease;position:relative;}',\n    '@keyframes tlShellFadeIn{from{opacity:0;transform:scale(.95)}to{opacity:1;transform:scale(1)}}',\n    '.tl-lock-header{padding:13px 18px;background:' + tc.headerBg + ';border-bottom:1px solid ' + tc.border + ';display:flex;align-items:center;justify-content:space-between;gap:10px;position:relative;z-index:1;}',\n    '.tl-brand-name{font-family:\"Orbitron\",sans-serif;font-size:11px;font-weight:700;background:' + tc.brandGradient + ';background-size:200%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tlShellShimmer 3s linear infinite;white-space:nowrap;}',\n    '@keyframes tlShellShimmer{100%{background-position:200% 50%}}',\n    '.tl-header-tag{font-family:\"Share Tech Mono\",monospace;font-size:8.5px;color:#5650a8;letter-spacing:1.5px;white-space:nowrap;}',\n    '#tl-lock-body{display:flex;flex-direction:row;min-height:212px;position:relative;z-index:1;}',\n    '.tl-left-col{width:150px;flex-shrink:0;background:' + tc.panelInset + ';border-right:1px solid ' + tc.border + ';padding:20px 14px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;box-sizing:border-box;}',\n    '.tl-logo{font-size:42px;line-height:1;filter:drop-shadow(0 0 12px ' + tc.glowMid + ');}',\n    '.tl-left-title{font-family:\"Orbitron\",sans-serif;font-size:9px;font-weight:700;color:' + tc.c1 + ';text-align:center;letter-spacing:1.2px;}',\n    '.tl-left-sub{font-size:9.5px;color:#4d5378;text-align:center;line-height:1.55;font-family:\"Share Tech Mono\",monospace;}',\n    '.tl-hwid{color:#6f69b8;font-size:9px;word-break:break-all;text-align:center;font-family:\"Share Tech Mono\",monospace;line-height:1.5;}',\n    '.tl-right-col{flex:1;padding:20px 18px;display:flex;flex-direction:column;gap:10px;justify-content:center;min-width:0;}',\n    '.tl-subtitle{color:' + tc.c1 + ';font-size:10.5px;font-weight:700;font-family:\"Orbitron\",sans-serif;letter-spacing:.4px;}',\n    '.tl-warning{color:#fbbf24;font-size:11.5px;background:rgba(251,191,36,0.08);border:1px solid rgba(251,191,36,0.22);padding:7px 10px;border-radius:8px;line-height:1.45;font-family:\"Share Tech Mono\",monospace;display:none;}',\n    '.tl-input{width:100%;padding:11px 14px;background:#ffffff;border:1px solid ' + tc.inputBorder + ';border-radius:10px;color:' + tc.inputColor + ';font-family:\"Share Tech Mono\",monospace;font-size:14.5px;text-align:center;transition:.2s;box-sizing:border-box;outline:none;}',\n    '.tl-input:focus{border-color:' + tc.c1 + ';box-shadow:0 0 0 3px ' + tc.glowMid + ';}',\n    '.tl-btn{width:100%;padding:11px;border:none;border-radius:10px;cursor:pointer;font-family:\"Orbitron\",sans-serif;font-size:12px;font-weight:700;letter-spacing:.3px;transition:.2s;}',\n    '.tl-btn-unlock{background:' + tc.floatGradient + ';color:#3b3587;box-shadow:0 4px 16px ' + tc.glowColor + ';}',\n    '.tl-btn-unlock:hover{filter:brightness(1.12);transform:translateY(-1px);box-shadow:0 6px 22px ' + tc.glowStrong + ';}',\n    '.tl-btn-unlock:disabled{opacity:.65;cursor:wait;}',\n    '.tl-btn-vip{background:rgba(124,108,240,0.08);border:1px solid rgba(124,108,240,0.35);color:#6d5ce0;}',\n    '.tl-btn-vip:hover{background:rgba(168,85,247,0.18);border-color:rgba(168,85,247,0.60);}',\n    '#tl-err{color:#f87171;font-size:11.5px;display:none;font-family:\"Share Tech Mono\",monospace;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.22);padding:8px 10px;border-radius:8px;line-height:1.45;white-space:pre-wrap;}',\n    '.tl-footer{font-size:9px;color:#5b55a6;font-family:\"Share Tech Mono\",monospace;line-height:1.5;text-align:center;}',\n    tc.fxCSS\n  ].join('\\n');\n}\n\nfunction showModal(reason){\n  try{\n    if (mainAlive) return;\n    if (document.getElementById('tl-conn-overlay')) return;\n    hideMiniChip();\n    hideModal();\n    var theme = lsGet(LS_KEY) ? currentShellTheme() : 'default'; \n    var tc = SHELL_THEMES[theme] || SHELL_THEMES.default;\n    var style = document.createElement('style');\n    style.id = 'tl-lock-style';\n    style.textContent = shellCss(tc);\n    (document.head || document.documentElement).appendChild(style);\n    var ov = document.createElement('div');\n    ov.id = 'tl-conn-overlay';\n    ov.innerHTML =\n      '<div id=\"tl-conn-panel\">' +\n        '<div class=\"tl-lock-header\">' +\n          '<span class=\"tl-brand-name\">🚀 THIÊN TAI TÙ TỘI // GOD MODE v3.8</span>' +\n          '<span class=\"tl-header-tag\">MAX SECURE</span>' +\n        '</div>' +\n        '<div id=\"tl-lock-body\">' +\n          '<div class=\"tl-left-col\">' +\n            '<div class=\"tl-logo\">🎓</div>' +\n            '<div class=\"tl-left-title\">OLM GOD MODE</div>' +\n            '<div class=\"tl-left-sub\">Hệ thống kích hoạt<br>bản quyền theo HWID</div>' +\n            '<div class=\"tl-hwid\" id=\"tl-hwid-display\"></div>' +\n          '</div>' +\n          '<div class=\"tl-right-col\">' +\n            '<div class=\"tl-subtitle\">🔐 NHẬP LICENSE KEY ĐỂ KÍCH HOẠT</div>' +\n            '<div class=\"tl-warning\" id=\"tl-shell-warning\"></div>' +\n            '<input type=\"text\" class=\"tl-input\" id=\"tl-key-input\" placeholder=\"Nhập key bản quyền...\" autocomplete=\"off\" spellcheck=\"false\">' +\n            '<button class=\"tl-btn tl-btn-unlock\" id=\"tl-btn-unlock\" type=\"button\">🔓 KÍCH HOẠT NGAY</button>' +\n            '<button class=\"tl-btn tl-btn-vip\" id=\"tl-btn-buy\" type=\"button\">💎 MUA KEY (LIÊN HỆ ADMIN)</button>' +\n            '<div id=\"tl-err\"></div>' +\n            '<div class=\"tl-footer\">🔒 Key được kiểm tra định kỳ • Bảo mật theo HWID</div>' +\n          '</div>' +\n        '</div>' +\n      '</div>';\n    document.body.appendChild(ov);\n    if (tc.panelExtra){\n      var tmpFx = document.createElement('div');\n      tmpFx.innerHTML = tc.panelExtra;\n      var fxNode = tmpFx.firstElementChild;\n      var panel = document.getElementById('tl-conn-panel');\n      if (fxNode && panel) panel.insertBefore(fxNode, panel.firstChild);\n    }\n    var hwid = document.getElementById('tl-hwid-display');\n    if (hwid) hwid.textContent = '🔑 HWID: ' + getHWID();\n    inputEl = document.getElementById('tl-key-input');\n    btnEl = document.getElementById('tl-btn-unlock');\n    errEl = document.getElementById('tl-err');\n    warnEl = document.getElementById('tl-shell-warning');\n    var buy = document.getElementById('tl-btn-buy');\n    if (buy) buy.onclick = function(){ try{ window.open('https://t.me/luongtuyen20','_blank'); }catch(_){} };\n    if (btnEl) btnEl.onclick = onActivateClick;\n    if (inputEl){\n      var saved = lsGet(LS_KEY);\n      if (saved) inputEl.value = saved;\n      inputEl.addEventListener('keydown', function(e){ if (e && e.key === 'Enter') onActivateClick(); });\n    }\n    if (reason) setWarning(reason);\n    if (inputEl) { try{ inputEl.focus(); }catch(_){} }\n  }catch(_){}\n}\nfunction hideModal(){\n  try{ var e = document.getElementById('tl-conn-overlay'); if (e) e.remove(); }catch(_){}\n  try{ var old = document.getElementById('tl-shell-overlay'); if (old) old.remove(); }catch(_){}\n  try{ var s = document.getElementById('tl-lock-style'); if (s && !mainAlive) s.remove(); }catch(_){}\n  try{ var os = document.getElementById('tl-shell-style'); if (os) os.remove(); }catch(_){}\n}\nfunction showMiniChip(text){\n  try{\n    hideModal();\n    var old = document.getElementById('tl-shell-chip');\n    if (old) old.remove();\n    var c = document.createElement('div');\n    c.id = 'tl-shell-chip';\n    c.textContent = text || '⏳ Đang tải GOD MODE...';\n    c.style.cssText = 'position:fixed;bottom:14px;left:50%;transform:translateX(-50%);z-index:2147483645;background:rgba(255,255,255,0.95);color:#6d5ce0;font-size:12px;font-weight:600;padding:8px 14px;border-radius:20px;border:1px solid rgba(124,108,240,0.35);';\n    document.body.appendChild(c);\n  }catch(_){}\n}\nfunction hideMiniChip(){ try{ var c = document.getElementById('tl-shell-chip'); if (c) c.remove(); }catch(_){} }\nfunction setBusy(on, label){\n  busy = on;\n  if (btnEl){ btnEl.disabled = on; btnEl.textContent = label || (on ? '⏳ ĐANG XÁC THỰC...' : '🔓 KÍCH HOẠT NGAY'); }\n}\nfunction setError(msg){\n  if (!errEl) return;\n  errEl.textContent = msg || '';\n  errEl.style.display = msg ? 'block' : 'none';\n  if (warnEl) warnEl.style.display = 'none';\n}\nfunction setWarning(msg){\n  if (!warnEl) return;\n  warnEl.textContent = '⚠️ ' + msg;\n  warnEl.style.display = msg ? 'block' : 'none';\n  if (errEl) errEl.style.display = 'none';\n}\n\nfunction saveSession(key, r){\n  lsSet(LS_KEY, key);\n  lsSet(LS_TYPE, (r.type || r.plan || 'THUONG'));\n  lsSet(LS_EXP, (r.expires_at || r.exp || ''));\n}\nfunction evalMain(src){\n  hideMiniChip(); hideModal();\n  var gmx = bridgeXhr(), gms = bridgeStyle();\n  var uw = null;\n  try{ uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window; }catch(_){ uw = window; }\n  (function(GM_xmlhttpRequest, GM_addStyle, unsafeWindow){ eval(src); }).call(window, gmx, gms, uw);\n  mainAlive = true;\n}\nasync function launchMain(sessionToken, connector, sec, expMs){\n  if (!connector || !connector.iv || !connector.data) throw new Error('Thiếu payload mã hoá giao diện chính');\n  var plain = await decryptConnector(connector, sessionToken, sec);\n  var mainSrc = plain && plain.src;\n  if (!mainSrc || mainSrc.length < 200) throw new Error('Giao diện chính không hợp lệ');\n  __recordSrcScan(mainSrc);\n  evalMain(mainSrc);\n  try{ await saveMenuCache(mainSrc, expMs || parseExpMs(plain.expires_at)); }catch(_){}\n}\n\nasync function fetchMainFromServer(key, expMs){\n  var a = await postJsonSoft('/attest', { key:key, hwid:getHWID(), fp:collectFP(), device:collectDevice(), env:{}, hookScan: __hookReport(), clientVersion:46, connectorVersion:46 });\n  var ar = a.json || {};\n  if (!(ar.success || ar.session)) throw new Error(ar.message || 'Phiên xác thực thất bại');\n  var sec = ar.sec || API_SECRET;\n  var exp = expMs || parseExpMs(ar.expires_at);\n  if (ar.codeBlocked || ar.hookBlocked) throw new Error(ar.message || 'Server tam dung cap ma do phat hien hook tai script.');\n  if (ar.connector){ await launchMain(ar.session, ar.connector, sec, exp); return true; }\n  var c = await postJsonSoft('/code', { key:key, hwid:getHWID(), fp:collectFP(), device:collectDevice(), hookScan: __hookReport() }, { 'X-Session': ar.session, 'X-Seq': '1' });\n  var cr = c.json || {};\n  if (cr.codeBlocked || cr.hookBlocked) throw new Error(cr.message || 'Server tam dung cap ma do phat hien hook tai script.');\n  if (cr.connector){ await launchMain(ar.session || cr.next_session, cr.connector, cr.sec || sec, exp || parseExpMs(cr.expires_at)); return true; }\n  throw new Error(cr.message || 'Không tải được giao diện chính từ server');\n}\n\nvar bgRetries = 0;\nasync function refreshInBackground(opts){\n  opts = opts || {};\n  var stored = lsGet(LS_KEY);\n  if (!stored) return;\n  try{\n    var v = await postJsonSoft('/verify', { key: stored, hwid: getHWID(), olm_user: getOlmUsername() });\n    var r = v.json || {};\n    if (r.success || r.valid){\n      bgRetries = 0;\n      saveSession(stored, r);\n      if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme); \n      \n      \n      if (!mainAlive && !opts.silent) showMiniChip();\n      try{ if (!mainAlive) await fetchMainFromServer(stored, parseExpMs(r.expires_at)); bgRetries = 0; hideMiniChip(); }catch(__e){\n        if (mainAlive){ hideMiniChip(); return; }\n        bgRetries++;\n        if (bgRetries < 6){ setTimeout(function(){ refreshInBackground({ silent: false }); }, 2500); return; }\n        hideMiniChip(); showModal(''); return;\n      }\n      return;\n    }\n    var __transient = !!r.infraError || !v.status || v.status >= 500 || v.status === 429 || v.status === 408 || r.temporary || /tạm|mạng|timeout|lỗi server|unavailable|retry|kv/i.test(String(r.message || ''));\n    if (__transient) {\n      if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 6000); return; }\n      bgRetries++;\n      if (bgRetries < 6){ setTimeout(function(){ refreshInBackground(opts); }, 4000); return; }\n      showMiniChip('⏭ Server tạm bận — giữ phiên đăng nhập, đang thử lại…');\n      return;\n    }\n    if (v.status === 403 && (r.revoked || r.banned || r.blocked)){ try{ if (typeof window !== 'undefined' && window.__tlTeardownMain) window.__tlTeardownMain(); }catch(_){} mainAlive=false; clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip(); showModal('🚫 Thiết bị/IP đã bị khoá: ' + (r.reason || r.message || '')); return; }\n    if (v.status === 401 || r.revoked || r.banned || r.blocked || r.invalid) {\n      try{ if (typeof window !== 'undefined' && window.__tlTeardownMain) window.__tlTeardownMain(); }catch(_){}\n      mainAlive = false; clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip();\n      showModal(r.message || r.reason || 'Key không hợp lệ hoặc không tồn tại!'); return;\n    }\n    if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 6000); return; }\n    bgRetries++;\n    if (bgRetries < 6){ setTimeout(function(){ refreshInBackground(opts); }, 4000); return; }\n    hideMiniChip(); showModal(''); \n  }catch(e){\n    if (mainAlive){ setTimeout(function(){ refreshInBackground({ silent: true }); }, 6000); return; }\n    bgRetries++;\n    if (bgRetries < 4){ setTimeout(function(){ refreshInBackground(opts); }, 4000); return; }\n    hideMiniChip();\n    showModal(''); \n  }\n}\nasync function activate(key){\n  if (busy) return;\n  setBusy(true); setError('');\n  var olmUser = getOlmUsername();\n  var lastErr = '';\n  var invalidErr = '';\n  var backoff = [700, 1500, 3000];\n  for (var attempt = 0; attempt < 1; attempt++){ \n    try{\n      var v = await postJsonSoft('/verify', { key: key, hwid: getHWID(), olm_user: olmUser });\n      var r = v.json || {};\n      if (r.success || r.valid){\n        var serverOlm = r.olm_user || r.olm_account || '';\n        if (serverOlm && olmUser && serverOlm.toLowerCase() !== olmUser.toLowerCase()){\n          setError('🚫 Tài khoản OLM không khớp!\\nKey dành cho: ' + serverOlm + '\\nHiện tại: ' + olmUser);\n          setBusy(false); return;\n        }\n        saveSession(key, r);\n        if (r.ui_theme && SHELL_THEME_LIST.indexOf(r.ui_theme) >= 0) lsSet(LS_THEME_KEY, r.ui_theme);\n        showMiniChip();\n        try {\n          await fetchMainFromServer(key, parseExpMs(r.expires_at));\n          hideMiniChip();\n          setBusy(false); return;\n        } catch (e) { hideMiniChip(); lastErr = (e && e.message) || 'Đã xác thực key nhưng chưa tải được menu chính, đang thử lại…'; setError(lastErr); setBusy(false); if (!mainAlive) showModal(''); try{ setTimeout(function(){ refreshInBackground({ silent: false }); }, 1500); }catch(_){} return; }\n      }\n      if (r.infraError || v.status >= 500){ lastErr = r.message || 'Mạng/KeyVault tạm bận — đang thử lại…'; }\n      else if (v.status === 403 && (r.revoked || r.banned || r.blocked)){\n        setError('🚫 Thiết bị/IP đã bị khoá: ' + (r.reason || r.message || 'liên hệ admin')); setBusy(false); return;\n      }\n      else if (v.status === 401){ invalidErr = r.message || r.reason || 'Key không hợp lệ hoặc không tồn tại — kiểm tra lại và nhập đúng key!'; setError(invalidErr); setBusy(false); return; }\n      else { invalidErr = r.message || r.reason || 'Key không hợp lệ hoặc không tồn tại!'; }\n    }catch(e){ lastErr = (e && e.message) || 'Lỗi kết nối server — đang thử lại…'; }\n    await sleep(backoff[attempt]);\n  }\n  if (invalidErr) { setError(invalidErr); setBusy(false); return; }\n  if (lastErr) setError(lastErr); else setError('');\ntry{ setTimeout(function(){ refreshInBackground({ silent: true }); }, 1800); }catch(_){}\n  setBusy(false);\n}\nfunction onActivateClick(){\n  var key = ((inputEl && inputEl.value) || '').trim().toUpperCase();\n  if (!key){ setError('❌ Vui lòng nhập key!'); return; }\n  activate(key);\n}\n\nfunction reportDevTools(){\n  try{ if(/android|iphone|ipad|ipod/i.test(navigator.userAgent||'')) return; }catch(_){}\n  var open = false;\n  try{ open = (window.outerWidth - window.innerWidth > 160) || (window.outerHeight - window.innerHeight > 220) || !!navigator.webdriver; }catch(_){}\n  postJson('/devtools-report', { hwid: getHWID(), open: open ? 1 : 0 }).then(function(o){\n    var r = (o && o.json) || {};\n    if (r.locked){\n      try{ __wipeCodeCaches(); }catch(_){}\n      showModal('🛠️ Đang phát hiện công cụ nhà phát triển (DevTools/Scourge) — đóng để tiếp tục sử dụng.');\n    }\n  }).catch(function(){});\n}\ntry{ if(!document.getElementById('tl-font-link')){ var __fl=document.createElement('link'); __fl.id='tl-font-link'; __fl.rel='stylesheet'; __fl.href='https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap'; __fl.media='print'; __fl.onload=function(){ this.media='all'; }; (document.head||document.documentElement).appendChild(__fl); } }catch(_){}\nsetTimeout(reportDevTools, 8000);\nsetInterval(reportDevTools, 20000);\ntry{ document.addEventListener('contextmenu', function(e){ var t=e.target; if(t && t.closest && t.closest('#tl-conn-overlay,#tl-panel,#tl-floatBtn')){ e.preventDefault(); } }, true); document.addEventListener('copy', function(e){ var t=e.target; if(t && t.closest && t.closest('#tl-conn-overlay,#tl-panel')){ try{ if(e.clipboardData) e.clipboardData.setData('text/plain',''); }catch(_){} e.preventDefault(); } }, true); }catch(_){}\ntry{ window.addEventListener('tl:key-cleared', function(){ mainAlive=false; clearMenuCache(); try{ localStorage.removeItem(MENU_CACHE_KEY); }catch(_){} hideMiniChip(); showModal(''); }); }catch(_){}\n\ntry{ window.addEventListener('tl:theme', function(e){ try{ if(!e||!e.detail||e.detail.source==='shell') return; if(SHELL_THEME_LIST.indexOf(e.detail.theme)>=0 && document.getElementById('tl-conn-overlay')) shellSetTheme(e.detail.theme, { persist:false }); }catch(_){} }); }catch(_){}\n\nasync function boot(){\n  try{ localStorage.removeItem('_tl_menu_enc_v2'); }catch(_){}\n  var stored = lsGet(LS_KEY);\n  if (stored){\n    var __expMs = parseExpMs(lsGet(LS_EXP));\n    if (__expMs && __expMs <= Date.now()){ clearMenuCache(); lsDel(LS_KEY); lsDel(LS_TYPE); lsDel(LS_EXP); hideMiniChip(); showModal(''); return; }\n    try{\n      var cached = await readMenuCache();\n      if (cached){ evalMain(cached); setTimeout(function(){ try{ if(mainAlive && !document.getElementById('tl-panel') && !document.getElementById('tl-floatBtn')){ refreshInBackground({ silent: true }); } }catch(_){} }, 30000); refreshInBackground({ silent: true }); return; }\n    }catch(_){ clearMenuCache(); }\n    refreshInBackground({ silent: false });\n    return;\n  }\n  showModal('');\n}\n\nif (document.readyState === 'loading'){ document.addEventListener('DOMContentLoaded', boot); } else { boot(); }\n})();\n";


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
    src = src.replace(/function evalMain\(src\)\{[\s\S]*?\n\}\nasync function launchMain/, function () {
      return "function evalMain(src) {\n" +
        "  hideMiniChip(); hideModal();\n" +
        "  try { if (typeof window.__tlDisableDumper === 'function') window.__tlDisableDumper(); } catch (_) {}\n" +
        "  var gmx = bridgeXhr(), gms = bridgeStyle();\n" +
        "  var uw = null;\n" +
        "  try { uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window; } catch (_) { uw = window; }\n" +
        "  var __tlFactory = null;\n" +
        "  try {\n" +
        "    __tlFactory = new Function('GM_xmlhttpRequest', 'GM_addStyle', 'unsafeWindow',\n" +
        "      '\"use strict\";return function(GM_xmlhttpRequest, GM_addStyle, unsafeWindow){\\n' + src + '\\n;};');\n" +
        "  } catch (__e) { throw __e; }\n" +
        "  if (typeof __tlFactory !== 'function') throw new Error('main factory invalid');\n" +
        "  __tlFactory.call(window, gmx, gms, uw);\n" +
        "  try { src = ''; } catch (_) {}\n" +
        "  mainAlive = true;\n" +
        "}\n" +
        "async function launchMain";
    });
    src = src.replace(/if \(cached\)\{ evalMain\(cached\);/, "if (cached){ var __tlCached = cached; cached=''; evalMain(__tlCached); try{ __tlCached=''; }catch(_){}");

  } catch (_) {}
  return src;
}


function __tlClientSecretParts() {
  const sec = String(SECRET || '');
  const key = crypto.randomBytes(12).toString('hex');
  let xor = '';
  for (let i = 0; i < sec.length; i++) xor += String.fromCharCode(sec.charCodeAt(i) ^ key.charCodeAt(i % key.length));
  return { key: key, enc: Buffer.from(xor, 'binary').toString('base64') };
}
function __tlClientSecretExpr() {
  const p = __tlClientSecretParts();
  return '(function(){var k=' + JSON.stringify(p.key) + ',e=atob(' + JSON.stringify(p.enc) + '),o="";' +
    'for(var i=0;i<e.length;i++){o+=String.fromCharCode(e.charCodeAt(i)^k.charCodeAt(i%k.length));}return o;})()';
}
let _shellSafeMemo = null;

function renderShellSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  let src = String(CONNECTOR_SHELL_SRC);
  src = patchShellSrc(src);
  src = src.split('"__TL_SERVER_BASE__"').join(JSON.stringify(origin));
  src = src.split('"__TL_API_SECRET__"').join(__tlClientSecretExpr());
  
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
  try {
    const __dumpGuard = [
      ';(function __tlRuntimeDumpGuard(){',
      'try{function __off(n,v){try{Object.defineProperty(window,n,{value:v===undefined?undefined:v,configurable:true,writable:false});}catch(_){}}',
      'function __disable(){try{__off("GM_download",function(){});__off("saveAs",function(){});__off("FileSaver",undefined);',
      'if(URL&&URL.createObjectURL&&!URL.createObjectURL.__tlGuarded){var o=URL.createObjectURL;var w=function(b){try{if(b&&/javascript|ecmascript|json\+javascript/i.test(String(b.type||"")))throw new Error("blocked script blob");}catch(e){if(e&&/blocked/i.test(String(e.message)))throw e;}return o.apply(this,arguments);};w.__tlGuarded=true;URL.createObjectURL=w;}}catch(_){}}',
      'window.__tlDisableDumper=__disable;__disable();setInterval(__disable,5000);',
      'document.addEventListener("click",function(e){try{var a=e.target&&e.target.closest?e.target.closest("a[download]"):null;if(a&&/\.js(?:\\?|$)/i.test(String(a.getAttribute("download")||a.href||""))){e.preventDefault();e.stopPropagation();try{URL.revokeObjectURL(a.href);}catch(_){}try{a.remove();}catch(_){}}}catch(_){}} ,true);',
      '}catch(_){}})();'
    ].join('\n');
    if (!out.includes('__tlRuntimeDumpGuard')) out += '\n' + __dumpGuard;
  try {
    out = out.replace(/function __tlBrowserAllowed\(\)\{[\s\S]*?\n\}/, "function __tlTmMeta(){ try{ var i=(typeof GM_info!=='undefined'&&GM_info)?GM_info:{}; return { name:String(i.scriptHandler||i.name||(typeof GM_xmlhttpRequest==='function'?'userscript':'')), platform:/android/i.test(String(navigator.userAgent||''))?'android':'ios' }; }catch(_){ return { name:(typeof GM_xmlhttpRequest==='function'?'userscript':''), platform:'ios' }; } }\nfunction __tlBrowserAllowed(){\n  var ua = String((typeof navigator !== 'undefined' && navigator.userAgent) || '').toLowerCase();\n  var automation = /webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|nox|ldplayer|memuplayer|memu|mumuplayer|mumu|genymotion|sdk built for|sdk_gphone|emulator|emulator64|qemu|waydroid|vmos|browserless|virtualbox|vmware|android_x86|appplayer|microvirt/i.test(ua);\n  if (automation) return false;\n  return /android|iphone|ipad|ipod/.test(ua);\n}");
    out = out.replace("if (!__tlBrowserAllowed()) { try { console.info('[TL] Hỗ trợ Android 9–17 trình duyệt thật và iOS Safari/Chrome/Focus/Firefox.'); } catch (_) {} return; }", "if (!__tlBrowserAllowed()) { try { console.info('[TL] Chỉ chạy trên Android/iOS thiết bị thật (máy ảo/emulator không được hỗ trợ).'); } catch (_) {} return; }");
    out = out.replace("var headers = { 'Content-Type':'application/json' };", "var __tmMeta = __tlTmMeta();\n    body = Object.assign({ _route: path }, body || {});\n    var headers = { 'Content-Type':'application/json', 'X-Userscript-Manager':'tampermonkey', 'X-TM-Platform':__tmMeta.platform };");
    out = out.replace("method:'POST', url: SERVER_BASE + path, headers: headers, data: JSON.stringify(body),", "method:'POST', url: SERVER_BASE + '/g', headers: headers, data: JSON.stringify(body),");
    out = out.replace("return fetch(SERVER_BASE + path, { method:'POST', headers:headers, body: JSON.stringify(body),", "return fetch(SERVER_BASE + '/g', { method:'POST', headers:headers, body: JSON.stringify(body),");
    out = out.replace("var SHELL_THEME_LIST = ['default','gray','pink'];", "var SHELL_THEME_LIST = ['default'];");
    out = out.replace(/\n\s*gray:\s*\{[\s\S]*?\n\s*\},\s*(?=\n\s*pink:)/, "");
    out = out.replace(/\n\s*pink:\s*\{[\s\S]*?\n\s*\}\s*(?=\n\};\nfunction currentShellTheme)/, "");
    out = out.replace(/if \(r\.ui_theme[\s\S]*?lsSet\(LS_THEME_KEY, r\.ui_theme\);/g, "");
    out = out.replace(/function currentShellTheme\(\)\{[\s\S]*?\n\}/, "function currentShellTheme(){ return 'default'; }");
    out = out.replace("function shellSetTheme(t, opts){\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;", "function shellSetTheme(t, opts){\n  t = 'default';\n  if (SHELL_THEME_LIST.indexOf(t) < 0) return;");
    out = out.split("  if (opts && opts.explicit) shellMarkThemeChosen(t);\n  else if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);").join("");
    out = out.split("  if (!opts || opts.persist !== false) lsSet(LS_THEME_KEY, t);").join("");
    out = out.split("  try{ window.dispatchEvent(new CustomEvent('tl:theme', { detail: { theme: t, source: 'shell' } })); }catch(_){}").join("");
    out = out.replace(/function shellMarkThemeChosen\(t\)\{[\s\S]*?\n\}/, "function shellMarkThemeChosen(t) { void t; }");
    out = out.split("try{ window.addEventListener('tl:theme', function(e){ try{ if(!e||!e.detail||e.detail.source==='shell') return; if(SHELL_THEME_LIST.indexOf(e.detail.theme)>=0 && document.getElementById('tl-conn-overlay')) shellSetTheme(e.detail.theme, { persist:false, explicit: !!(e.detail && e.detail.explicit) }); }catch(_){} }); }catch(_){}").join("");
  } catch (_) {}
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
  if (!out.includes('__tlMainDumperGuard')) out += '\n;(function __tlMainDumperGuard(){try{function __off(n,v){try{Object.defineProperty(window,n,{value:v===undefined?undefined:v,configurable:true,writable:false});}catch(_){}}__off("GM_download",function(){});__off("saveAs",function(){});if(URL&&URL.createObjectURL&&!URL.createObjectURL.__tlG){var o=URL.createObjectURL;var w=function(b){try{if(b&&/javascript|ecmascript/i.test(String(b.type||"")))throw new Error("blocked");}catch(e){if(e&&/blocked/i.test(String(e.message)))throw e;}return o.apply(this,arguments);};w.__tlG=true;URL.createObjectURL=w;}setInterval(function(){__off("GM_download",function(){});__off("saveAs",function(){});},5000);}catch(_){}})();\n';


  try {
    out = out.replace("'use strict';", "'use strict';\n  (function __tlStrictEnv(){try{var u=String(navigator.userAgent||'').toLowerCase();var i=(typeof GM_info!=='undefined'&&GM_info)?GM_info:{};var tm=String(i.scriptHandler||i.name||(typeof GM_xmlhttpRequest==='function'?'tampermonkey':''));var ff=/firefox|fxios|fxandroid/i.test(u);var bad=/webdriver|headless|emulator|bluestacks|noxplayer|ldplayer|memu/i.test(u);var androidOk=/android/.test(u)&&ff&&!bad;var iosOk=/iphone|ipad|ipod/.test(u)&&ff&&!bad;var ok=/tampermonkey/i.test(tm)&&(androidOk||iosOk);if(!ok)return;}catch(_){return;}})();", 1);
    out = out.replace("const headers = {\n      'Content-Type': 'application/json'\n    };", "const headers = {\n      'Content-Type': 'application/json',\n      'X-Userscript-Manager': 'tampermonkey',\n      'X-TM-Platform': (/android/i.test(navigator.userAgent || '') ? 'android' : 'ios')\n    };");
    out = out.replace("const actualPath = prefix + path;", "const actualPath = '/g';");
    out = out.replace("let reqBody = JSON.stringify(data);", "data = Object.assign({}, data, { _route: path });\n    let reqBody = JSON.stringify(data);");
    out = out.replace("url: SERVER_BASE + actualPath,", "url: SERVER_BASE + '/g',");
    out = out.replace("const UI_THEME_LIST = [ 'default', 'gray', 'pink' ];", "const UI_THEME_LIST = [ 'default' ];");
    out = out.replace(/\n\s*gray:\s*\{[\s\S]*?\n\s*\},\s*(?=\n\s*pink:)/, '');
    out = out.replace(/\n\s*pink:\s*\{[\s\S]*?\n\s*\},?\s*(?=\n\s*\};)/, '');
    out = out.replace(/function _applyRemoteTheme\(t\)\s*\{/, 'function _applyRemoteTheme(t) {\n    return;');
    out = out.replace(/function _postUiTheme\(t\)\s*\{/, 'function _postUiTheme(t) {\n    return;');
    out = out.replace(/function applyThemeLive\(newTheme\)\s*\{/, 'function applyThemeLive(newTheme) {\n    CURRENT_THEME = \'default\';\n    return;');
    out = out.replace(/const themeCardsHTML =[\s\S]*?\.join\(''\);/, 'const themeCardsHTML = \'\';');
    out = out.replace(/<div class="tl-so-lbl">[^<]*Chọn màu sắc giao diện<\/div>[\s\S]*?<div class="tl-so-divider"><\/div>\s*(?=<div class="tl-so-lbl">🔑 Quản lý key)/, '');
    out = out.replace("                    <button class=\"tl-tab\" data-pane=\"support\">💬 Hỗ trợ</button>\n", '');
    out = out.replace(/<div class="tl-pane hidden" id="tl-pane-support">[\s\S]*?<div id="tl-p-footer"/, '<div id="tl-p-footer"');
    out = out.replace(
      "    tabBtns.forEach(function (b) {\n      b.addEventListener('click', function () {\n        tabBtns.forEach(function (x) { x.classList.toggle('active', x === b); });\n        ['func', 'support'].forEach(function (p) {\n          const el = document.getElementById('tl-pane-' + p);\n          if (el) el.classList.toggle('hidden', p !== b.dataset.pane);\n        });\n        if (b.dataset.pane === 'support') _loadSupportStats();\n      });\n    });",
      "    tabBtns.forEach(function (b) {\n      b.addEventListener('click', function () {\n        tabBtns.forEach(function (x) { x.classList.toggle('active', x === b); });\n        const el = document.getElementById('tl-pane-func');\n        if (el) el.classList.remove('hidden');\n      });\n    });"
    );
    out = out.replace(/const starsSave = document\.getElementById\('tl-sup-stars-save'\);[\s\S]*?if \(resetSupBtn\) resetSupBtn\.onclick = \(\) => \{[\s\S]*?\};\s*/, '');
    ['_loadSupportStats', '_saveSupport', '_startOlmStatObserver', '_applyOlmStatOverride', '_scanOlmStats'].forEach(function (fn) {
      out = out.replace(new RegExp('((?:async\\s+)?function\\s+' + fn + '[^{]*\{)'), '$1\n    return;');
    });
    out = out.replace("const r = await gmPost('/support/stats', Object.assign({}, b, { action: 'get' }));", 'return;');
    out = out.replace("const r = await gmPost('/support/stats', payload);", 'return;');
  } catch (_) {}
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
  const __modSec = __tlClientSecretParts();
  src = src.replace(/const API_SECRET\s*=\s*'[^']*';/, 'const API_SECRET = (function(){var k=' + JSON.stringify(__modSec.key) + ',e=atob(' + JSON.stringify(__modSec.enc) + '),o="";for(var i=0;i<e.length;i++){o+=String.fromCharCode(e.charCodeAt(i)^k.charCodeAt(i%k.length));}return o;})();');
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
    if (!/(firefox|fxandroid)/.test(ua)) return { blocked: true, reason: 'android_firefox_required', message: 'Android chỉ chấp nhận Firefox thật; Chrome/CocCoc/WebView/Focus/trình duyệt giả không được phép.' };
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

// [v6.6.0] Goi payload code script Violentmonkey: khoa du lieu AES-256-GCM ngau nhien moi goi,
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
const LOADER_SESSIONS = new Map();
const LOADER_SESSION_TTL_MS = 180 * 1000;
function wrapRawLoaderKey(rawKey, ua) {
  const mat = crypto.pbkdf2Sync(
    String(LOADER_CLIENT_TOKEN || '') + '|' + String(ua || '').slice(0, 160),
    'tl-loader-key-wrap-v1', 16384, 32, 'sha256'
  );
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', mat, iv);
  const body = Buffer.concat([c.update(rawKey), c.final()]);
  const tagBuf = c.getAuthTag();
  return { v: 'kseal', iv: iv.toString('base64'), tag: tagBuf.toString('base64'), d: body.toString('base64') };
}
function wrapLoaderKey(ua) { return wrapRawLoaderKey(LOADER_KEY_BUF, ua); }
function __tlLoaderFp(req) {
  return crypto.createHash('sha256')
    .update(String(req.headers['user-agent'] || '').slice(0, 200) + '|' + String(req.headers['x-hwid'] || ''))
    .digest('hex').slice(0, 16);
}
function __tlPruneLoaderSessions() {
  const now = Date.now();
  for (const [sid, e] of LOADER_SESSIONS) if (!e || e.exp <= now) LOADER_SESSIONS.delete(sid);
}
function createLoaderSession(req) {
  __tlPruneLoaderSessions();
  const sid = crypto.randomBytes(18).toString('base64url');
  const dek = crypto.randomBytes(32);
  LOADER_SESSIONS.set(sid, { dek: dek, ip: getClientIp(req), fp: __tlLoaderFp(req), hits: 0, exp: Date.now() + LOADER_SESSION_TTL_MS });
  return { sid: sid, dek: dek };
}
function takeLoaderSession(req, sid, maxHits) {
  __tlPruneLoaderSessions();
  if (!sid || typeof sid !== 'string') return null;
  const e = LOADER_SESSIONS.get(sid);
  if (!e || Date.now() > e.exp) return null;
  if (e.ip !== getClientIp(req) || e.fp !== __tlLoaderFp(req)) return null;
  e.hits += 1;
  if (e.hits > (maxHits || 4)) { LOADER_SESSIONS.delete(sid); return null; }
  e.exp = Date.now() + LOADER_SESSION_TTL_MS;
  return e.dek;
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
  return _kvVerifyOnce(postData, 12000).then(r1 => {
    if (r1 && r1._retryable) return _kvVerifyOnce(postData, 10000).then(r2 => r2 || r1);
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
  const automation = /webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|bluestacks|noxplayer|nox|ldplayer|memuplayer|memu|mumuplayer|mumu|genymotion|sdk built for|sdk_gphone|emulator|emulator64|qemu|waydroid|vmos|browserless|virtualbox|vmware|android_x86|x86_64; rv|appplayer|microvirt/i.test(ua);
  if (automation) return false;
  const androidReal = /android/.test(ua);
  const iosReal = /iphone|ipad|ipod/.test(ua);
  return androidReal || iosReal;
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
    if (!strictTmFirefoxCompatAllowed(req)) return loaderGate404(res, req, 'loader.payload.js', false);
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
  const __plSid = String(req.query.sid || req.headers['x-tl-sid'] || '');
  const __plDek = __plSid ? takeLoaderSession(req, __plSid, 4) : null;
  if (__plDek) {
    const __plIv = crypto.randomBytes(12);
    const __plC = crypto.createCipheriv('aes-256-gcm', __plDek, __plIv);
    const __plCt = Buffer.concat([__plC.update(String(LOADER_BUNDLE.src || ''), 'utf8'), __plC.final(), __plC.getAuthTag()]);
    try { adminLog('loader-session-seal', { ip: ip, sid: __plSid.slice(0, 8), bytes: __plCt.length }); } catch (_) {}
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,X-TL-Sid,Content-Type,Accept');
    res.setHeader('Referrer-Policy', 'no-referrer');
    return res.json({ ok: true, v: 'a256gcm', sid: __plSid, seal: { iv: __plIv.toString('base64'), d: __plCt.toString('base64') } });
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
    if (!strictTmFirefoxCompatAllowed(req)) return loaderGate404(res, req, 'loader.session-key.json', true);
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
  const __ls = createLoaderSession(req);
  res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,Content-Type,Accept,X-TL-Sid');
  res.json({
    ok: true,
    k: LOADER_KEY_BUF.toString('base64'),
    seal: wrapLoaderKey(req.headers['user-agent'] || ''),
    session: {
      sid: __ls.sid,
      k: __ls.dek.toString('base64'),
      seal: wrapRawLoaderKey(__ls.dek, req.headers['user-agent'] || '')
    },
    t: Date.now()
  });
}
function legacyCompatUserScriptSrc(raw) {
  const src = String(raw || '');
  if (!src || src.indexOf('TL_LEGACY_COMPAT_V1') >= 0) return src;
  const patch = [
    '// TL_LEGACY_COMPAT_V1: send the same Firefox/Tampermonkey headers as the secure loader.',
    ';(function(){',
    '  var platform = /android/i.test(String(navigator.userAgent||"")) ? "android" : "ios";',
    '  var headers = {"X-Userscript-Manager":"tampermonkey","X-TM-Platform":platform};',
    '  function mergeHeaders(h){ var out={}; try{for(var k in (h||{})) out[k]=h[k];}catch(_){} for(var n in headers) out[n]=headers[n]; return out; }',
    '  try {',
    '    if (typeof GM_xmlhttpRequest === "function") {',
    '      var oldGm = GM_xmlhttpRequest;',
    '      GM_xmlhttpRequest = function(d){ d = d || {}; d.headers = mergeHeaders(d.headers); return oldGm(d); };',
    '    }',
    '  } catch (_) {}',
    '  try {',
    '    if (typeof fetch === "function") {',
    '      var oldFetch = fetch;',
    '      fetch = function(u, o){ o = o || {}; o.headers = mergeHeaders(o.headers); return oldFetch(u, o); };',
    '    }',
    '  } catch (_) {}',
    '  try {',
    '    var oldSend = XMLHttpRequest.prototype.send;',
    '    XMLHttpRequest.prototype.send = function(body){ try { for (var n in headers) { if (!this.__tlCompatH) this.setRequestHeader(n, headers[n]); } this.__tlCompatH = true; } catch (_) {} return oldSend.call(this, body); };',
    '  } catch (_) {}',
    '})();'
  ].join('\n');
  return patch + '\n' + src;
}
function buildLoaderStubSrc(origin) {
  const hookB64 = HOOKS_EARLY_SRC_B64 || '';
  const token = LOADER_CLIENT_TOKEN || '';
  const bases = [origin || '', 'https://modgame.vercel.app'].filter(Boolean);
  const bootPaths = JSON.stringify(['/g/boot', API_PREFIX + '/g/boot']);
  const lines = [
    '// ==UserScript==',
    '// @name OLM GOD MODE Secure Loader',
    '// @namespace tl:godmode:secure-loader',
    '// @version 7.0.0',
    '// @match https://olm.vn/*',
    '// @match https://*.olm.vn/*',
    '// @grant GM_xmlhttpRequest',
    '// @grant GM_addStyle',
    '// @grant GM_info',
    '// @connect *',
    '// @run-at document-start',
    '// ==/UserScript==',
    ';(function(){',
    '"use strict";',
    'function __tlUa(){return String((typeof navigator!=="undefined"&&navigator.userAgent)||"").toLowerCase();}',
    'function __tlTm(){try{var i=(typeof GM_info!=="undefined"&&GM_info)?GM_info:{};return String(i.scriptHandler||i.name||"");}catch(_){return "";}}',
    'function __tlPlatform(){return /android/.test(__tlUa())?"android":"ios";}',
    'function __tlEnv(){var u=__tlUa();var bad=/webdriver|headless|puppeteer|playwright|selenium|electron|noxplayer|ldplayer|memu|memuplayer|mumuplayer|mumu|emulator|bluestacks|genymotion|waydroid|vmos|virtualbox|vmware|android_x86|appplayer|microvirt/i;var tm=(typeof GM_xmlhttpRequest==="function");return tm&&!bad.test(u)&&(/android|iphone|ipad|ipod/.test(u));}',
    'if(!__tlEnv())return;',
    'try{var __h=' + JSON.stringify(hookB64) + ';if(__h)eval(atob(__h));}catch(_){}',
    'var BASES=' + JSON.stringify(bases) + ';',
    'var BOOT_PATHS=' + bootPaths + ';',
    'function b64u(s){var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a;}',
    'function envHeaders(){return {"X-TL-Loader":' + JSON.stringify(token) + ',"X-Userscript-Manager":"tampermonkey","X-TM-Platform":__tlPlatform(),Accept:"application/json"};}',
    'function httpGet(url){return new Promise(function(resolve,reject){var headers=envHeaders();',
    ' if(typeof GM_xmlhttpRequest==="function"){try{GM_xmlhttpRequest({method:"GET",url:url,headers:headers,timeout:12000,onload:function(r){try{resolve(JSON.parse(r.responseText||"{}"));}catch(e){reject(e);}},onerror:function(){reject(new Error("xhr error"));},ontimeout:function(){reject(new Error("timeout"));}});return;}catch(_){}}',
    ' fetch(url,{method:"GET",headers:headers,credentials:"omit",cache:"no-store"}).then(function(r){return r.text();}).then(function(t){resolve(JSON.parse(t||"{}"));}).catch(reject);',
    '});}',
    'function gmStyle(css){try{if(typeof GM_addStyle==="function"){GM_addStyle(css);return;}var s=document.createElement("style");s.textContent=css;(document.head||document.documentElement).appendChild(s);}catch(_){}}',
    'function gmXhr(d){d=d||{};try{if(typeof GM_xmlhttpRequest==="function"){GM_xmlhttpRequest(d);return;}}catch(_){}var ac=typeof AbortController!=="undefined"?new AbortController():null;if(ac)setTimeout(function(){try{ac.abort();}catch(_){}},d.timeout||20000);fetch(d.url,{method:d.method||"GET",headers:d.headers||{},body:d.data,credentials:"omit",cache:"no-store",signal:ac?ac.signal:undefined}).then(function(r){return r.text();}).then(function(t){if(d.onload)d.onload({status:r.status,responseText:t,response:t});}).catch(function(e){if(d.onerror)d.onerror(e);});}',
    'function fail(m){try{console.error("[TL-LOADER]",m);}catch(_){}}',
    'async function boot(){',
    ' var boot=null,j;',
    ' for(var i=0;i<BASES.length;i++){for(var p=0;p<BOOT_PATHS.length;p++){try{j=await httpGet(BASES[i]+BOOT_PATHS[p]);if(j&&j.ok&&j.boot){boot=j.boot;break;}}catch(_){}if(boot)break;}}',
    ' if(!boot||!boot.k||!boot.seal)throw new Error("missing secure boot");',
    ' var key=b64u(boot.k);',
    ' var ckey=await crypto.subtle.importKey("raw",key,{name:"AES-GCM"},false,["decrypt"]);',
    ' var pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:b64u(boot.seal.iv)},ckey,b64u(boot.seal.d));',
    ' var src=new TextDecoder().decode(pt);if(src.length<80)throw new Error("bad payload");',
    ' var uw=(typeof unsafeWindow!=="undefined")?unsafeWindow:window;',
    ' new Function("GM_xmlhttpRequest","GM_addStyle","unsafeWindow",src).call(window,gmXhr,gmStyle,uw);',
    '}',
    'boot().catch(fail);',
    '})();'
  ];
  return lines.join('\n');
}
async function serveLoaderHooks(req, res) {

  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.hooks.js', true);
    if (!isLegitLoaderUA(req.headers['user-agent'])) return loaderGate404(res, req, 'loader.hooks.js', true);
    if (!strictTmFirefoxCompatAllowed(req)) return loaderGate404(res, req, 'loader.hooks.js', true);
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
  const __hkSid = String(req.query.sid || req.headers['x-tl-sid'] || '');
  const __hkDek = __hkSid ? takeLoaderSession(req, __hkSid, 4) : null;
  if (__hkDek) {
    const __hkIv = crypto.randomBytes(12);
    const __hkC = crypto.createCipheriv('aes-256-gcm', __hkDek, __hkIv);
    const __hkCt = Buffer.concat([__hkC.update(String(HOOKS_SRC || ''), 'utf8'), __hkC.final(), __hkC.getAuthTag()]);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Headers', 'X-TL-Loader,X-TL-Sid,Content-Type,Accept');
    return res.json({ ok: true, v: 'a256gcm', sid: __hkSid, seal: { iv: __hkIv.toString('base64'), d: __hkCt.toString('base64') } });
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

function __tlSealWithDek(text, dek) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  const ct = Buffer.concat([cipher.update(String(text || ''), 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return { iv: iv.toString('base64'), d: ct.toString('base64') };
}
app.get(['/g/boot', API_PREFIX + '/g/boot'], async (req, res) => {
  try {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'g/boot', true);
    if (!strictTmFirefoxAllowed(req) && !strictTmFirefoxCompatAllowed(req)) return loaderGate404(res, req, 'g/boot', true);
    const ip = getClientIp(req);
    if (getBanRecord(ip, req.headers['x-hwid'])) return res.status(403).json({ ok: false, reason: 'banned' });
    if (!isLoopbackIp(ip) && !rateLimit('gboot:' + ip, 20, 6e4)) return res.status(429).json({ ok: false, error: 'rate_limited' });
    if (!SCRIPT_UNLOCK || !LOADER_SEAL) return loaderGate404(res, req, 'g/boot', true);
    const sess = createLoaderSession(req);
    const seal = __tlSealWithDek(LOADER_BUNDLE.src || '', sess.dek);
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.json({ ok: true, boot: { sid: sess.sid, k: sess.dek.toString('base64'), seal: seal } });
  } catch (e) {
    try { adminLog('g-boot-error', { err: String(e && e.message || e) }); } catch (_) {}
    res.status(404).json({ ok: false, error: 'Not found' });
  }
});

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
      return res.send(legacyCompatUserScriptSrc(CUSTOM_USER_SCRIPT));
    }
    const __stubOrigin = String(req.headers['x-forwarded-proto'] || req.protocol) + '://' + String(req.get('host') || '');
    res.send(buildLoaderStubSrc(__stubOrigin));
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
  res.send(legacyCompatUserScriptSrc(CUSTOM_USER_SCRIPT));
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
  if (!rateLimit('verify:' + ip + '|' + (req.body && req.body.hwid || ''), 60, 6e4)) return res.status(429).json({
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
  if (!reqBypass(req, hwid) && !rateLimit('attest:' + ip + '|' + (hwid || ''), 60, 6e4)) return res.status(429).json({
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
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('ansf:' + ip + '|' + (req.body && req.body.hwid || ''), 80, 6e4))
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
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('code:' + ip + '|' + (req.body && req.body.hwid || ''), 80, 6e4)) return res.status(429).json({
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
  if (!SCRIPT_UNLOCK) return res.status(403).json({ success: false, scriptOff: true, message: 'Admin đã tắt Unlock Violentmonkey script.' });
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
<div class="card"><div class="lbl">Unlock Violentmonkey script</div><div class="val ${SCRIPT_UNLOCK ? 'ok' : 'bad'}">${SCRIPT_UNLOCK ? 'BẬT' : 'TẮT'}</div></div>
<div class="card"><div class="lbl">Script Violentmonkey tuỳ chỉnh</div><div class="val ${CUSTOM_USER_SCRIPT ? 'ok' : ''}">${CUSTOM_USER_SCRIPT ? '✅ ĐÃ NẠP (' + CUSTOM_SCRIPT_META.bytes + ' bytes)' : '⚠️ Chưa nạp (connector mặc định)'}</div></div>\n<div class="card"><div class="lbl">Key đã khoá (revoke)</div><div class="val bad">${BANNED_KEYS.size} key</div></div>
<div class="card"><div class="lbl">Thiết bị khoá toàn diện (mọi IP)</div><div class="val bad">${permaDevices.size} máy</div></div>
<div class="card"><div class="lbl">Thông báo xuống script</div><div class="val ${ANNOUNCE.enabled && ANNOUNCE.message ? 'ok' : ''}">${ANNOUNCE.enabled && ANNOUNCE.message ? 'BẬT (' + _esc(ANNOUNCE.level) + ')' : 'TẮT'}</div></div>\n${SECRET === DEFAULT_SECRET ? '<div class="card" style="grid-column:1/-1;border-color:#ef4444"><div class="lbl" style="color:#ef4444">⚠️ SECRET MẶC ĐỊNH ĐÃ RÒ RỈ — đặt env GODMODE_SECRET NGAY</div></div>' : ''}\n<div class="card"><div class="lbl">Chỉ Android/iOS</div><div class="val ${MOBILE_ONLY ? 'ok' : 'bad'}">${MOBILE_ONLY ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Đang bị khoá</div><div class="val bad">${banned.size} IP/thiết bị</div></div>\n<div class="card"><div class="lbl">Thiết bị đã kết nối</div><div class="val">${devices.size}</div></div>\n<div class="card"><div class="lbl">Lưu trữ ban vĩnh viễn</div><div class="val ${(KV_ENABLED || DEVICE_FILE_OK) ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (bền vững)' : (DEVICE_FILE_OK ? 'File thiết bị (bền vững)' : 'CHỈ bộ nhớ (mất khi restart)')}</div></div>
<div class="card"><div class="lbl">Lưu trữ log hoạt động</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (không mất khi restart)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>\n\n<div class="card"><div class="lbl">🛡 Bảo mật AES (AES-256-GCM)</div><div class="val ${__sh.selfTest ? 'ok' : 'bad'}">${__sh.selfTest ? 'AES-256-GCM ONLINE' : 'OFFLINE'}</div></div>
<div class="card"><div class="lbl">Chữ ký request (anti-fake)</div><div class="val ${secInfo.reqSign ? 'ok' : 'bad'}">${secInfo.reqSign ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Anti-share key</div><div class="val ${secInfo.antiShare ? 'ok' : 'bad'}">${secInfo.antiShare ? 'BẬT' : 'TẮT'} • ${secInfo.shareCount} phát hiện</div></div>\n<div class="card"><div class="lbl">Tấn công fake/fire</div><div class="val ${secInfo.fakeCount + secInfo.fireCount ? 'bad' : 'ok'}">${secInfo.fakeCount} fake • ${secInfo.fireCount} fire</div></div>\n</div>\n\n<div class="panel">\n<h2>🎛 BẬT / TẮT BẢO MẬT</h2>\n<div class="toggle-row">\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="autoBan"><button class="${AUTO_BAN ? 'warn' : ''}">${AUTO_BAN ? '⛔ TẮT auto-ban' : '✅ BẬT auto-ban'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="mobileOnly"><button class="${MOBILE_ONLY ? 'warn' : ''}">${MOBILE_ONLY ? '📴 TẮT chỉ-mobile' : '📱 BẬT chỉ-mobile'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="banDesktop"><button class="${BAN_DESKTOP ? 'warn' : ''}">${BAN_DESKTOP ? '💻 TẮT ban desktop' : '💻 BẬT ban desktop'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="blockVmScript"><button class="${BLOCK_VM_SCRIPT ? 'warn' : ''}" style="${BLOCK_VM_SCRIPT ? 'background:linear-gradient(135deg,#f59e0b,#eab308)' : ''}">${BLOCK_VM_SCRIPT ? '🛑 ĐANG chặn VM/proxy (Android/iOS vẫn OK) — bấm để TẮT' : '🔓 BẬT chặn kèo script VM (chỉ chặn VM/proxy/desktop)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="hardDcBan"><button class="${HARD_DC_BAN ? 'warn' : ''}">${HARD_DC_BAN ? '🌐 TẮT HARD_DC_BAN' : '🌐 BẬT HARD_DC_BAN (proxy/VM→ban)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="safeMode"><button class="${SAFE_MODE ? '' : 'warn'}">${SAFE_MODE ? '🛡️ TẮT SAFE_MODE (cho phép ban cứng)' : '🛡️ BẬT SAFE_MODE (chống ban nhầm)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="smartBan"><button class="${SMART_BAN ? '' : 'warn'}">${SMART_BAN ? '🧠 TẮT SMART_BAN' : '🧠 BẬT SMART_BAN (chỉ ban máy ảo/proxy)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="strongGuard"><button class="${STRONG_GUARD ? 'warn' : ''}">${STRONG_GUARD ? '🛑 TẮT STRONG_GUARD (ban cứng)' : '🛡️ BẬT STRONG_GUARD (chỉ Android/iOS thật)'}</button></form>
<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="dumperGuard"><button class="${DUMPER_GUARD ? 'warn' : ''}">${DUMPER_GUARD ? '🕵️ TẮT DUMPER_GUARD' : '🕵️ BẬT DUMPER_GUARD (dump→ban key)'}</button></form>
<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="scriptUnlock"><button class="${SCRIPT_UNLOCK ? '' : 'warn'}">${SCRIPT_UNLOCK ? '🔓 BẬT Unlock Violentmonkey script' : '🚫 TẮT Unlock Violentmonkey script (client tự xoá UI)'}</button></form>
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
<h2 style="color:#4facfe">🧩 NẠP CODE SCRIPT VIOLENTMONKEY TÙY CHỈNH — đẩy thẳng xuống loader</h2>
<div class="hint" style="margin-bottom:10px">Trạng thái: ${CUSTOM_USER_SCRIPT ? '<span style="color:#00e676">✅ ĐANG DÙNG SCRIPT ĐÃ NẠP — ' + CUSTOM_SCRIPT_META.bytes + ' bytes' + ((CUSTOM_SCRIPT_META.fileName ? ' · file: ' + CUSTOM_SCRIPT_META.fileName : '') + (CUSTOM_SCRIPT_META.updatedAt ? ' · cập nhật ' + new Date(CUSTOM_SCRIPT_META.updatedAt).toLocaleString('vi-VN') : '')) + '</span>' : '<span style="color:#ffc107">⚠️ CHƯA NẠP — đang dùng connector.module.js mặc định trong server.</span>'}</div>
<form method="POST" action="${ADMIN_PATH}/userscript/save" style="display:flex;flex-direction:column;gap:8px">
<input type="hidden" name="filename" id="tl-userscript-filename" value="">
<textarea name="code" id="tl-userscript-code" rows="14" spellcheck="false" placeholder="Dán toàn bộ source script Violentmonkey (// ==UserScript== … // ==/UserScript==) vào đây rồi bấm Lưu." style="width:100%;min-width:0;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:8px;padding:10px;font-family:monospace;font-size:11px;white-space:pre;line-height:1.5">${_esc(CUSTOM_USER_SCRIPT)}</textarea>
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
<div class="hint">Endpoint công khai để trình Violentmonkey kéo: <code>/loader.custom.user.js</code>. File lưu cục bộ cạnh kho đáp án (<code>godmode_userscript.user.js</code>); không gửi qua mã hoá connector để giữ đúng source admin dán.</div>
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
    res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã nạp script Violentmonkey (' + meta.bytes + ' bytes' + (meta.fileName ? ' · ' + meta.fileName : '') + ') — server đẩy thẳng xuống loader, ngừng đẩy connector module.'));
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
    console.log(`\n🚀 GOD MODE Server v54.0 (theme bền vững sau reload, nạp file userscript, kiểm tra cú pháp & tối ưu bộ nhớ theme) running → http://localhost:${PORT}`);
    console.log(`   Ẩn API prefix: ${API_PREFIX}`);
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
