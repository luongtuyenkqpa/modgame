'use strict';

const express = require('express');

const cheerio = require('cheerio');

const cors = require('cors');

const https = require('https');

const http = require('http');

const kvKeepAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 12,
  keepAliveMsecs: 3e4,
  timeout: 3e4
});

const geoKeepAgent = new https.Agent({
  keepAlive: true,
  maxSockets: 8,
  keepAliveMsecs: 3e4,
  timeout: 12e3
});

const geoHttpAgent = new http.Agent({
  keepAlive: true,
  maxSockets: 8,
  keepAliveMsecs: 3e4,
  timeout: 12e3
});

const crypto = require('crypto');

const vm = require('vm');

const fs = require('fs');

const path = require('path');

const SHIELD_ENABLED = process.env.SHIELD_ENABLED !== 'false';

const SHIELD_PASSPHRASE = process.env.SHIELD_SECRET || '7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6';

const SHIELD_AES_KEY = crypto.scryptSync(String(SHIELD_PASSPHRASE), 'tl-shield-aes256-gcm-v2', 32, {
  N: 16384,
  r: 8,
  p: 1
});

function shieldSeal(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', SHIELD_AES_KEY, iv);
  const ct = Buffer.concat([ cipher.update(JSON.stringify(obj), 'utf8'), cipher.final() ]);
  return {
    v: 'a256gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    d: ct.toString('base64')
  };
}

function shieldOpen(packet) {
  if (!packet || packet.v !== 'a256gcm') throw new Error('shield: bad packet');
  const decipher = crypto.createDecipheriv('aes-256-gcm', SHIELD_AES_KEY, Buffer.from(packet.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(packet.tag, 'base64'));
  const out = Buffer.concat([ decipher.update(Buffer.from(packet.d, 'base64')), decipher.final() ]);
  return JSON.parse(out.toString('utf8'));
}

let shieldSelfTestOk = false;

try {
  const __t = shieldOpen(shieldSeal({
    t: 1,
    at: Date.now()
  }));
  shieldSelfTestOk = !!(__t && __t.t === 1);
} catch (_) {
  shieldSelfTestOk = false;
}

const SHIELD_BYPASS_IPS = new Set(String(process.env.SHIELD_BYPASS_IPS || '').split(',').map((x => x.trim())).filter(Boolean));

const SHIELD_SNOOP_PUBLIC_RE = /\/(bootstrap\.js|kv-payload\.js|loader\.user\.js|loader\.payload\.js|loader\.session-key\.json|loader\.bundle\.js|connector\.features\.js)(\?|$)/i;

const SHIELD_SNOOP_PATH_RE = /(^|\/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config|secret|shield|connector|payload)\.(js|mjs|cjs|ts|json|map)$|(^|\/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.env(\.[a-z0-9]+)?|dockerfile|procfile|vercel\.json|\.gitignore|\.env\.local|\.env\.production|\.env\.example|\.vercelignore)(\/|\?|$)|(^|\/)(work|client_fix|attachments|backup|backups|data|tmp)(\/|\?|$)|\/node_modules\/|\/\.git\/|\.(bak|orig|swp|sql|pem|key|crt|map|md)$|\.user\.js$|\.DS_Store$/i;

function shieldIsSnoop(p) {
  if (SHIELD_SNOOP_PUBLIC_RE.test(p)) return false;
  return SHIELD_SNOOP_PATH_RE.test(p);
}

const SHIELD_BOT_MARKERS = [ 'headlesschrome', 'headless', 'phantom', 'puppeteer', 'selenium', 'webdriver', 'playwright', 'electron', 'cef', 'wkhtml', 'lighthouse', 'bot', 'crawl', 'spider', 'scrapy', 'curl', 'wget', 'python-requests', 'python-httpx', 'python-urllib', 'aiohttp', 'okhttp', 'java/', 'go-http-client', 'libwww', 'httpclient', 'postman', 'insomnia', 'libcurl', 'node-fetch', 'undici', 'deno', 'bun/', 'httpie', 'guzzle', 'reqwest', 'php/', 'ruby/', 'k6', 'jmeter', 'axios', 'scraper', 'http-bench', 'benchmark', 'colly', 'crawlee', 'crawlers' ];

const SHIELD_EMU_MARKERS = [ 'emulator', 'sdk built for', 'genymotion', 'bluestacks', 'nox', 'ldplayer', 'memu', 'memuplay', 'andy', 'droid4x', 'ipadian', 'windroy', 'youwave', 'leapdroid', 'koplayer', 'remix os', 'phoenix os', 'primeos', 'virtualbox', 'vmware', 'qemu', 'android_x86', 'android sdk', 'google_sdk', 'sdk_gphone', 'emulator64', 'vbox86', 'microvirt', 'appplayer', 'titandx', 'vmos', 'duos', 'browserless', 'mumu', 'mi player', 'xiangying', 'redfinger', 'noxplayer', '9fork' ];

const SHIELD_DESKTOP_RE = /windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox/i;

const SHIELD_MOBILE_RE = /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi|miui|coloros|oxygenos/i;

function shieldUaProfile(uaRaw) {
  const ua = String(uaRaw || '').toLowerCase();
  if (SHIELD_BOT_MARKERS.some((k => ua.includes(k)))) return {
    block: 'bot',
    reason: 'bot_ua'
  };
  if (!ua || ua.length < 15) return {
    block: 'bot',
    reason: 'ua_empty'
  };
  if (SHIELD_EMU_MARKERS.some((k => ua.includes(k)))) return {
    block: 'emu',
    reason: 'emulator_ua'
  };
  if (SHIELD_MOBILE_RE.test(ua)) return {
    mobile: true
  };
  if (SHIELD_DESKTOP_RE.test(ua)) return {
    block: 'desktop',
    reason: 'desktop_os'
  };
  return {
    unknown: true
  };
}

function shieldSealBlock(res, status, code) {
  try {
    res.status(status);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Shield', 'aes256gcm');
    res.json({
      shield: 1,
      v: 'a256gcm',
      ts: Date.now(),
      data: shieldSeal({
        code,
        at: (new Date).toISOString(),
        k: 'shield-v2'
      })
    });
  } catch (_) {}
}

function shieldIsAdminPath(p) {
  return p === ADMIN_PATH || String(p || '').startsWith(ADMIN_PATH + '/');
}

function shieldStatus() {
  const mod = (id, name, active, enforced) => ({
    id,
    name,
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
    modules: [ mod('aes', 'AES-256-GCM mã hoá gói chặn/lỗi', shieldSelfTestOk, false), mod('snoop', 'Chặn dò đọc trộm source (.env / .git / server.js…)', true, true), mod('net', 'Anti VPS / Proxy / VPN / Tor / Datacenter', BLOCK_VM_SCRIPT || HARD_DC_BAN, true), mod('ua', 'Anti máy ảo / emulator / bot / desktop', BLOCK_VM_SCRIPT, true), mod('devtools', 'Anti chế độ nhà phát triển (F12 / debugger / dump)', true, false), mod('sig', 'Chữ ký request HMAC (anti-fake)', REQ_SIGN, false), mod('autoban', 'Auto-ban máy ảo / proxy / datacenter', AUTO_BAN, false), mod('smartban', 'SMART_BAN heuristic (chỉ ban máy ảo/proxy)', SMART_BAN, false), mod('dumper', 'DUMPER_GUARD (dump → ban key + thiết bị)', DUMPER_GUARD, false), mod('harddc', 'HARD_DC_BAN IP datacenter gọi API', HARD_DC_BAN, false) ]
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
  limit: '64kb'
}));

function __deepCleanProto(o) {
  if (!o || typeof o !== 'object') return o;
  if (Array.isArray(o)) {
    for (const v of o) __deepCleanProto(v);
    return o;
  }
  for (const k of Object.keys(o)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      try {
        delete o[k];
      } catch (_) {}
    } else __deepCleanProto(o[k]);
  }
  return o;
}

app.use(((req, _res, next) => {
  try {
    __deepCleanProto(req.body);
    __deepCleanProto(req.query);
  } catch (_) {}
  next();
}));

const extShield = {
  loaded: false,
  version: null,
  middlewareCount: 0,
  error: null,
  mtime: 0,
  middlewares: []
};

function loadExternalShield() {
  try {
    const idxPath = require.resolve(path.join(__dirname, 'index.js'));
    delete require.cache[idxPath];
    globalThis.__TL_SHIELD_BOOTSTRAP__ = true;
    let mod;
    try {
      mod = require(idxPath);
    } finally {
      delete globalThis.__TL_SHIELD_BOOTSTRAP__;
    }
    const hooks = mod && (mod.shieldHooks || mod.shield && mod.shield.shieldHooks);
    if (hooks && typeof hooks === 'object') {
      const fns = Array.isArray(hooks.middlewares) ? hooks.middlewares.filter((fn => typeof fn === 'function')) : [];
      extShield.loaded = true;
      extShield.version = hooks.version || 'unknown';
      extShield.middlewares = fns;
      extShield.middlewareCount = fns.length;
      extShield.error = null;
      try {
        extShield.mtime = fs.statSync(path.join(__dirname, 'index.js')).mtimeMs;
      } catch (_) {}
      console.log('[v47] External shield tu index.js: loaded=' + extShield.loaded + ' version=' + extShield.version + ' hooks=' + fns.length);
    } else {
      extShield.error = 'index.js khong co exports.shieldHooks';
      extShield.middlewares = [];
      extShield.middlewareCount = 0;
      extShield.loaded = false;
    }
  } catch (e) {
    extShield.loaded = false;
    extShield.error = String(e && e.message || e);
    extShield.middlewares = [];
    extShield.middlewareCount = 0;
  }
}

loadExternalShield();

try {
  fs.watch(__dirname, {
    persistent: false
  }, ((_ev, f) => {
    if (f && /index\.js$/.test(f)) loadExternalShield();
  }));
} catch (_) {}

app.disable('x-powered-by');

app.disable('etag');

app.set('trust proxy', parseInt(process.env.TRUST_PROXY || '1', 10) || 1);

app.use(((_req, res, next) => {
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
}));

app.use(((req, res, next) => {
  const hooks = extShield.middlewares;
  if (!hooks || !hooks.length) return next();
  let i = 0;
  const step = err => {
    if (err) return next(err);
    if (i >= hooks.length) return next();
    const fn = hooks[i++];
    try {
      fn(req, res, (e => {
        if (e) return next(e);
        step();
      }));
    } catch (e) {
      next(e);
    }
  };
  step();
}));

app.use((async (req, res, next) => {
  try {
    if (!SHIELD_ENABLED) return next();
    if (req.method === 'OPTIONS') return next();
    const p = (req.path || '').split('?')[0] || '/';
    if (shieldIsAdminPath(p)) return next();
    const ip = getClientIp(req);
    if (process.env.SHIELD_BYPASS_KEY && req.headers['x-shield-bypass'] === process.env.SHIELD_BYPASS_KEY) return next();
    if (SHIELD_BYPASS_IPS.has(ip)) return next();
    if (shieldIsSnoop(p)) {
      adminLog('shield-snoop', {
        ip,
        path: p,
        ua: String(req.headers['user-agent'] || '').slice(0, 80)
      });
      return shieldSealBlock(res, 404, 'source_snoop');
    }
    const prof = shieldUaProfile(req.headers['user-agent']);
    if (prof.block === 'bot' || prof.block === 'emu' || prof.block === 'desktop' && BLOCK_VM_SCRIPT) {
      adminLog('shield-ua-block', {
        ip,
        path: p,
        reason: prof.reason,
        ua: String(req.headers['user-agent'] || '').slice(0, 80)
      });
      return shieldSealBlock(res, 403, prof.reason);
    }
    if (p.startsWith(API_PREFIX)) {
      if (isLoopbackIp(ip)) return next();
      if (BLOCK_VM_SCRIPT || HARD_DC_BAN) {
        const g = await guardProxyInfo(ip);
        const netRisk = !!(g && (g.isVPN || g.isDC && !trustedCarrierMobile(g)));
        if (netRisk && !trustedCarrierMobile(g)) {
          adminLog('shield-net-block', {
            ip,
            path: p,
            org: g.org || '',
            risk: g.risk || '',
            mobile: uaIsMobile(req.headers['user-agent'])
          });
          return shieldSealBlock(res, 403, 'network_risk');
        }
      }
    }
    next();
  } catch (e) {
    try {
      adminLog('shield-error', {
        err: String(e && e.message || e)
      });
    } catch (_) {}
    next();
  }
}));

const CORS_ALLOWED_HOSTS = (process.env.CORS_ALLOW || '').split(',').map((x => x.trim())).filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    const allowed = String(process.env.CORS_ALLOW || '').split(',').map((x => x.trim())).filter(Boolean);
    if (allowed.some((h => origin === 'https://' + h || origin === 'http://' + h || origin.endsWith('.' + h)))) return cb(null, true);
    if (/^https?:\/\/([a-z0-9-]+\.)?olm\.vn(:\d+)?$/.test(origin)) return cb(null, true);
    return cb(null, false);
  },
  methods: [ 'GET', 'POST', 'OPTIONS' ],
  allowedHeaders: [ 'Content-Type', 'X-Session', 'X-Fp-Hash', 'X-Seq', 'X-HWID', 'X-Ts', 'X-Nonce', 'X-Sign', 'X-Enc-V', 'X-TL-Loader' ],
  credentials: false
}));

app.options(/.*/, cors());

app.use(((req, res, next) => {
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
}));

const DEFAULT_SECRET = 'a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7';

let SECRET = process.env.GODMODE_SECRET || DEFAULT_SECRET;

const BOOTSTRAP_PUBLIC_KEY = process.env.BOOTSTRAP_KEY || 'b7f2c91a4e6d8f03c5b7a291e4d68c0af53b2d91c6e480a7f1d2c5b6a4e809137';

const DEFAULT_LOADER_KEY_B64 = 'Iwb8PVvhlRHAz5kLGuRTsdsreDYv8e5YZdd8l1rAq4A=';

const LOADER_KEY_B64 = function() {
  const raw = process.env.LOADER_AES_KEY || DEFAULT_LOADER_KEY_B64;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) return Buffer.from(raw, 'hex').toString('base64');
  return raw;
}();

const LOADER_KEY_BUF = Buffer.from(LOADER_KEY_B64, 'base64');

if (LOADER_KEY_BUF.length !== 32) {
  console.error('[FATAL SECURITY] LOADER_AES_KEY phải là 32 bytes (hex 64 ký tự hoặc base64 32 bytes).');
  process.exit(1);
}

const USING_DEFAULT_LOADER_KEY = !process.env.LOADER_AES_KEY;

const __BOOT_SEAL_KEY = function() {
  const s1 = Buffer.from('65393fd3f13262da', 'hex');
  const s2 = Buffer.from('d63c2c0a45fca99f', 'hex');
  const s3 = Buffer.from('8d07240107ff8d7003d0cc30023afcec', 'hex');
  return crypto.scryptSync(Buffer.concat([ s1, s2, s3 ]), 'tl-boot-src-aes256-gcm-v96', 32, {
    N: 16384,
    r: 8,
    p: 1
  });
}();

const LOADER_BOOT_SEAL = {
  iv: 'I48MIv0pAvIGf4C1',
  tag: '1YmnR+dREXoI8Q7rWsFW1g==',
  d: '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'
};

const LOADER_BOOT_SRC = function() {
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', __BOOT_SEAL_KEY, Buffer.from(LOADER_BOOT_SEAL.iv, 'base64'));
    d.setAuthTag(Buffer.from(LOADER_BOOT_SEAL.tag, 'base64'));
    const out = Buffer.concat([ d.update(Buffer.from(LOADER_BOOT_SEAL.d, 'base64')), d.final() ]);
    const src = out.toString('utf8');
    if (src.indexOf('// ==UserScript==') !== 0) throw new Error('bad boot seal prefix');
    return src;
  } catch (e) {
    console.error('[v9.6][CRITICAL] Giai ma LOADER_BOOT_SRC that bai: ' + (e && e.message || e));
    process.exit(1);
  }
}();

const LOADER_BUNDLE = function() {
  const FALLBACK = ';(function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#7f1d1d;color:#fff;display:flex;align-items:center;justify-content:center;padding:20px;font:14px/1.6 sans-serif;";d.textContent="Loader đang bảo trì, vui lòng thử lại sau.";(document.documentElement||document.body).appendChild(d);}catch(_){}})();';
  try {
    const m = /__CIPHER\s*=\s*\{"iv":"([^"]+)","data":"([^"]+)"\}/.exec(LOADER_BOOT_SRC);
    if (!m) return {
      ok: false,
      src: FALLBACK,
      error: 'missing __CIPHER marker',
      bytes: 0
    };
    const ct = Buffer.from(m[2], 'base64');
    const tag = ct.slice(-16);
    const body = ct.slice(0, -16);
    const d = crypto.createDecipheriv('aes-256-gcm', LOADER_KEY_BUF, Buffer.from(m[1], 'base64'));
    d.setAuthTag(tag);
    const out = Buffer.concat([ d.update(body), d.final() ]);
    const src = out.toString('utf8');
    if (!src || src.length < 64) return {
      ok: false,
      src: FALLBACK,
      error: 'decrypted payload too small',
      bytes: src.length
    };
    return {
      ok: true,
      src,
      error: null,
      bytes: src.length
    };
  } catch (e) {
    return {
      ok: false,
      src: FALLBACK,
      error: String(e && e.message || e),
      bytes: 0
    };
  }
}();

if (LOADER_BUNDLE.ok) {
  console.log('[v9.5] Bundle loader đã được server giải mã AES-256-GCM trong RAM (' + LOADER_BUNDLE.bytes + ' bytes); khóa KHÔNG được công bố ra ngoài.');
} else {
  console.error('[v9.5][CRITICAL] Giải mã bundle loader thất bại: ' + LOADER_BUNDLE.error + ' — kiểm tra env LOADER_AES_KEY (phải khớp khóa đã mã hóa bundle).');
}

const LOADER_SEAL = function() {
  try {
    if (!LOADER_BUNDLE.ok) return null;
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', LOADER_KEY_BUF, iv);
    const ct = Buffer.concat([ c.update(LOADER_BUNDLE.src, 'utf8'), c.final(), c.getAuthTag() ]);
    return {
      iv: iv.toString('base64'),
      d: ct.toString('base64')
    };
  } catch (e) {
    try {
      console.error('[v9.5.2][CRITICAL] Niêm phong bundle thất bại: ' + (e && e.message || e));
    } catch (_) {}
    return null;
  }
}();

function hmacHex(s) {
  return crypto.createHmac('sha256', SECRET).update(s).digest('hex');
}

function computeApiPrefix(sec) {
  return '/' + crypto.createHmac('sha256', sec).update('godmode:api:prefix:v4').digest('hex').slice(0, 12);
}

let API_PREFIX = computeApiPrefix(SECRET);

console.log('[SECURITY] Ẩn API prefix: ' + API_PREFIX + ' (client tự tính từ SECRET)');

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

const CONNECTOR_MODULE_EMBEDDED_B64 = 'Y29uc3QgU0VSVkVSX0JBU0UgPSAnaHR0cHM6Ly9tb2RnYW1lLnZlcmNlbC5hcHAnOwoKY29uc3QgQVBJX1NFQ1JFVCA9ICdhN2YzYzllMWIyZDQ4NTA2ZmFlMWM3ZDNiOWYwZTJhNGM2ZDhmMWEzYjVlN2M5ZDBmMmE0YzZlOGIxZDNmNWE3JzsKCmNvbnN0IFJFUVVFU1RfRU5DUllQVElPTiA9IGZhbHNlOwoKKGZ1bmN0aW9uKCkgewogICd1c2Ugc3RyaWN0JzsKICBmdW5jdGlvbiBfbmF0aXZlWGhyKGQpIHsKICAgIHJldHVybiBuZXcgUHJvbWlzZSgoZnVuY3Rpb24ocmVzb2x2ZSwgcmVqZWN0KSB7CiAgICAgIGQgPSBkIHx8IHt9OwogICAgICB2YXIgY3RybCA9IG51bGwsIHRtbyA9IG51bGw7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKHR5cGVvZiBBYm9ydENvbnRyb2xsZXIgIT09ICd1bmRlZmluZWQnKSBjdHJsID0gbmV3IEFib3J0Q29udHJvbGxlcjsKICAgICAgICBpZiAoZC50aW1lb3V0KSB0bW8gPSBzZXRUaW1lb3V0KChmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGlmIChjdHJsKSBjdHJsLmFib3J0KCk7CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgaWYgKHR5cGVvZiBkLm9udGltZW91dCA9PT0gJ2Z1bmN0aW9uJykgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIGQub250aW1lb3V0KHsKICAgICAgICAgICAgICAgIGVycm9yOiAnVGltZW91dCcKICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgIH0KICAgICAgICAgIHJlamVjdChuZXcgRXJyb3IoJ1RpbWVvdXQnKSk7CiAgICAgICAgfSksIGQudGltZW91dCk7CiAgICAgICAgdmFyIG9wdHMgPSB7CiAgICAgICAgICBtZXRob2Q6IGQubWV0aG9kIHx8ICdHRVQnLAogICAgICAgICAgaGVhZGVyczogZC5oZWFkZXJzIHx8IHt9LAogICAgICAgICAgY3JlZGVudGlhbHM6ICdvbWl0JywKICAgICAgICAgIGNhY2hlOiAnbm8tc3RvcmUnLAogICAgICAgICAgbW9kZTogJ2NvcnMnCiAgICAgICAgfTsKICAgICAgICBpZiAoY3RybCkgb3B0cy5zaWduYWwgPSBjdHJsLnNpZ25hbDsKICAgICAgICBpZiAoZC5kYXRhICE9PSB1bmRlZmluZWQgJiYgZC5kYXRhICE9PSBudWxsKSBvcHRzLmJvZHkgPSBkLmRhdGE7CiAgICAgICAgZmV0Y2goZC51cmwsIG9wdHMpLnRoZW4oKGZ1bmN0aW9uKHIpIHsKICAgICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgICAgcmV0dXJuIHIudGV4dCgpLnRoZW4oKGZ1bmN0aW9uKHQpIHsKICAgICAgICAgICAgdmFyIG91dCA9IHsKICAgICAgICAgICAgICBzdGF0dXM6IHIuc3RhdHVzLAogICAgICAgICAgICAgIHJlc3BvbnNlVGV4dDogdCwKICAgICAgICAgICAgICByZXNwb25zZTogdCwKICAgICAgICAgICAgICByZWFkeVN0YXRlOiA0LAogICAgICAgICAgICAgIGZpbmFsVXJsOiByLnVybAogICAgICAgICAgICB9OwogICAgICAgICAgICBpZiAodHlwZW9mIGQub25sb2FkID09PSAnZnVuY3Rpb24nKSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGQub25sb2FkKG91dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgICByZXNvbHZlKG91dCk7CiAgICAgICAgICB9KSk7CiAgICAgICAgfSkpLmNhdGNoKChmdW5jdGlvbihlcnIpIHsKICAgICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgICAgY29uc3QgbXNnID0gU3RyaW5nKGVyciAmJiBlcnIubWVzc2FnZSB8fCBlcnIpOwogICAgICAgICAgaWYgKHR5cGVvZiBkLm9uZXJyb3IgPT09ICdmdW5jdGlvbicpIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICBkLm9uZXJyb3IoewogICAgICAgICAgICAgICAgZXJyb3I6IG1zZwogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgfQogICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcihtc2cpKTsKICAgICAgICB9KSk7CiAgICAgIH0gY2F0Y2ggKGVycikgewogICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgIGNvbnN0IG1zZzIgPSBTdHJpbmcoZXJyICYmIGVyci5tZXNzYWdlIHx8IGVycik7CiAgICAgICAgaWYgKHR5cGVvZiBkLm9uZXJyb3IgPT09ICdmdW5jdGlvbicpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGQub25lcnJvcih7CiAgICAgICAgICAgICAgZXJyb3I6IG1zZzIKICAgICAgICAgICAgfSk7CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0KICAgICAgICByZWplY3QobmV3IEVycm9yKG1zZzIpKTsKICAgICAgfQogICAgfSkpOwogIH0KICBmdW5jdGlvbiBfcmVzb2x2ZVhocigpIHsKICAgIHRyeSB7CiAgICAgIGlmICh0eXBlb2YgR01feG1saHR0cFJlcXVlc3QgPT09ICdmdW5jdGlvbicpIHJldHVybiBHTV94bWxodHRwUmVxdWVzdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBpZiAodHlwZW9mIEdNICE9PSAndW5kZWZpbmVkJyAmJiBHTSAmJiB0eXBlb2YgR00ueG1sSHR0cFJlcXVlc3QgPT09ICdmdW5jdGlvbicpIHJldHVybiBmdW5jdGlvbihkKSB7CiAgICAgICAgcmV0dXJuIEdNLnhtbEh0dHBSZXF1ZXN0KGQpOwogICAgICB9OwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmICh0eXBlb2Ygd2luZG93ICE9PSAndW5kZWZpbmVkJyAmJiB0eXBlb2Ygd2luZG93Ll9fdGxGZXRjaFhociA9PT0gJ2Z1bmN0aW9uJykgcmV0dXJuIHdpbmRvdy5fX3RsRmV0Y2hYaHI7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIF9uYXRpdmVYaHI7CiAgfQogIHZhciBfeGhySW1wbCA9IF9yZXNvbHZlWGhyKCk7CiAgZnVuY3Rpb24gX3hockNhbGwob3B0cykgewogICAgdHJ5IHsKICAgICAgcmV0dXJuIF94aHJJbXBsKG9wdHMpOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gX25hdGl2ZVhocihvcHRzKTsKICAgIH0KICB9CiAgY29uc3QgTFNfS0VZID0gJ190bF9jb25uX2tleSc7CiAgY29uc3QgTFNfVFlQRSA9ICdfdGxfY29ubl90eXBlJzsKICBjb25zdCBMU19FWFAgPSAnX3RsX2Nvbm5fZXhwJzsKICBjb25zdCBMU19USEVNRSA9ICdfdGllcF90aGVtZSc7CiAgbGV0IENVUlJFTlRfS0VZID0gbnVsbDsKICBsZXQgS0VZX1NUQVRVUyA9IHsKICAgIHZhbGlkOiBmYWxzZSwKICAgIHR5cGU6IG51bGwsCiAgICBleHBpcmVzX2F0OiBudWxsCiAgfTsKICBsZXQgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICBjb25zdCBTRVNTSU9OID0gewogICAgcmF3X3F1ZXN0aW9uczogW10sCiAgICBtZXRhOiB7CiAgICAgIGlkX3VzZXI6IG51bGwsCiAgICAgIGlkX2NhdGU6IG51bGwsCiAgICAgIGlkX2NvdXJzZXdhcmU6IG51bGwsCiAgICAgIGlkX3NjaG9vbDogbnVsbCwKICAgICAgaWRfZ3JvdXA6IG51bGwsCiAgICAgIGNzcmZfdG9rZW46IG51bGwsCiAgICAgIHN1YmplY3RfbmFtZTogbnVsbCwKICAgICAgZXhlcmNpc2VfdGl0bGU6IG51bGwsCiAgICAgIHN1YmplY3RfaWQ6IG51bGwKICAgIH0sCiAgICBhdXRvX21vZGU6ICdwcmFjdGljZScsCiAgICB2aWRlb19sZW5ndGg6IDkwMCwKICAgIGJhbmtBbnN3ZXJzOiBbXSwKICAgIGFuc0ZpbGVBbnN3ZXJzOiBbXQogIH07CiAgbGV0IF9sYXN0T2xtVXNlciA9ICcnOwogIGZ1bmN0aW9uIF9zZXRRQ291bnQobikgewogICAgdHJ5IHsKICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcWNvdW50Jyk7CiAgICAgIGlmIChlbCkgZWwudGV4dENvbnRlbnQgPSBTdHJpbmcobiB8fCAwKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9yZWZyZXNoUUNvdW50KCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcmF3ID0gKFNFU1NJT04ucmF3X3F1ZXN0aW9ucyB8fCBbXSkubGVuZ3RoOwogICAgICBjb25zdCBiYW5rID0gKFNFU1NJT04uYmFua0Fuc3dlcnMgfHwgW10pLmxlbmd0aDsKICAgICAgY29uc3QgYW5zZiA9IChTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzIHx8IFtdKS5sZW5ndGg7CiAgICAgIF9zZXRRQ291bnQocmF3IHx8IE1hdGgubWF4KGJhbmssIGFuc2YpIHx8IDApOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgc2V0SW50ZXJ2YWwoX3JlZnJlc2hRQ291bnQsIDI1MDApOwogIGxldCBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOwogIGxldCBfYmFua1JldHJ5ID0gMDsKICBsZXQgQ1VSUkVOVF9USEVNRSA9IGxvY2FsU3RvcmFnZS5nZXRJdGVtKExTX1RIRU1FKSB8fCAnZGVmYXVsdCc7CiAgZnVuY3Rpb24gaXNQcmVtaXVtS2V5KCkgewogICAgY29uc3QgdCA9IChLRVlfU1RBVFVTLnR5cGUgfHwgX3NMUy5nZXQoTFNfVFlQRSkgfHwgJycpLnRvU3RyaW5nKCkudG9VcHBlckNhc2UoKTsKICAgIHJldHVybiB0ID09PSAnUFJFTUlVTScgfHwgdCA9PT0gJ1ZJUCcgfHwgdCA9PT0gJ1VOTElNSVRFRCc7CiAgfQogIGZ1bmN0aW9uIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSkgewogICAgdHJ5IHsKICAgICAgYWRkTG9nKCfihLnvuI8gVHLDrG5oIGR1eeG7h3QgxJFhbmcgZMO5bmcgT0xNOiAnICsgKGN1cnJlbnRPbG0gfHwgJz8nKSArICcgKHNlcnZlciBnaGkgbmjhuq1uOiAnICsgKHNlcnZlck9sbSB8fCAnPycpICsgJykg4oCUIHThu7EgxJHhu5NuZyBi4buZIHTDoGkga2hv4bqjbiBt4bubaSBuaOG6pXQuJywgJ3dhcm4nKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGdldFRoZW1lQ29sb3JzKHRoZW1lKSB7CiAgICBjb25zdCBUID0gewogICAgICBkZWZhdWx0OiB7CiAgICAgICAgYzE6ICcjMDBmMmZlJywKICAgICAgICBjMjogJyM0ZmFjZmUnLAogICAgICAgIGJnT3ZlcmxheTogJ3JnYmEoMTMsMTcsMjMsMC45NSknLAogICAgICAgIGJnUGFuZWw6ICdyZ2JhKDEzLDE3LDIzLDAuODgpJywKICAgICAgICBib3JkZXI6ICdyZ2JhKDAsMjQyLDI1NCwwLjIpJywKICAgICAgICBib3JkZXJTdHJvbmc6ICdyZ2JhKDAsMjQyLDI1NCwwLjMpJywKICAgICAgICBib3JkZXJTdWJ0bGU6ICdyZ2JhKDAsMjQyLDI1NCwwLjEyKScsCiAgICAgICAgaGVhZGVyQmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMCwyNDIsMjU0LDAuMDcpLHJnYmEoNzksMTcyLDI1NCwwLjA0KSknLAogICAgICAgIGdsb3dDb2xvcjogJ3JnYmEoMCwyNDIsMjU0LDAuNDUpJywKICAgICAgICBnbG93U3Ryb25nOiAncmdiYSgwLDI0MiwyNTQsMC43KScsCiAgICAgICAgZ2xvd01pZDogJ3JnYmEoMCwyNDIsMjU0LDAuMjUpJywKICAgICAgICBnbG93U3VidGxlOiAncmdiYSgwLDI0MiwyNTQsMC4wOCknLAogICAgICAgIGdsb3dQdWxzZTogJ3JnYmEoMCwyNDIsMjU0LDAuNTUpJywKICAgICAgICBpbnB1dEJvcmRlcjogJ3JnYmEoMCwyNDIsMjU0LDAuNCknLAogICAgICAgIGlucHV0Q29sb3I6ICcjMDBmMmZlJywKICAgICAgICBmbG9hdEdyYWRpZW50OiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMDBmMmZlLCM0ZmFjZmUpJywKICAgICAgICBicmFuZEdyYWRpZW50OiAnbGluZWFyLWdyYWRpZW50KDkwZGVnLCMwMGYyZmUsIzRmYWNmZSwjMDBmMmZlKScsCiAgICAgICAgc3RhdHVzQm9yZGVyOiAncmdiYSgwLDIzMCwxMjAsMC4yNSknLAogICAgICAgIHN0YXR1c0JnOiAncmdiYSgwLDIzMCwxMjAsMC4wNCknLAogICAgICAgIHBhbmVsSW5zZXQ6ICdyZ2JhKDAsMjQyLDI1NCwwLjA4KScsCiAgICAgICAgc2VsZWN0Qm9yZGVyOiAncmdiYSgwLDI0MiwyNTQsMC4yKScsCiAgICAgICAgY29uc29sZUJvcmRlcjogJ3JnYmEoMCwyNDIsMjU0LDAuMTIpJywKICAgICAgICBmeENTUzogJycsCiAgICAgICAgcGFuZWxFeHRyYTogJycsCiAgICAgICAgdGhlbWVMYWJlbDogJ/CflLUgTeG6t2MgxJDhu4tuaCcsCiAgICAgICAgcHJldmlld0JnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMDAxNTIwLCMwMGYyZmU1NSknLAogICAgICAgIHByZXZpZXdCb3JkZXI6ICdyZ2JhKDAsMjQyLDI1NCwwLjUpJywKICAgICAgICBwcmV2aWV3VGV4dDogJyMwMGYyZmUnCiAgICAgIH0sCiAgICAgIGdyYXk6IHsKICAgICAgICBjMTogJyNlMGUwZTAnLAogICAgICAgIGMyOiAnI2EwYTBhMCcsCiAgICAgICAgYmdPdmVybGF5OiAncmdiYSgxMCwxMCwxMCwwLjk3KScsCiAgICAgICAgYmdQYW5lbDogJ3JnYmEoMjAsMjAsMjAsMC45NCknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMjAwLDIwMCwyMDAsMC4xOCknLAogICAgICAgIGJvcmRlclN0cm9uZzogJ3JnYmEoMjMwLDIzMCwyMzAsMC4zKScsCiAgICAgICAgYm9yZGVyU3VidGxlOiAncmdiYSgxNzAsMTcwLDE3MCwwLjEpJywKICAgICAgICBoZWFkZXJCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcscmdiYSgxMjAsMTIwLDEyMCwwLjEyKSxyZ2JhKDYwLDYwLDYwLDAuMDUpKScsCiAgICAgICAgZ2xvd0NvbG9yOiAncmdiYSgyMTAsMjEwLDIxMCwwLjM1KScsCiAgICAgICAgZ2xvd1N0cm9uZzogJ3JnYmEoMjIwLDIyMCwyMjAsMC42KScsCiAgICAgICAgZ2xvd01pZDogJ3JnYmEoMjAwLDIwMCwyMDAsMC4yKScsCiAgICAgICAgZ2xvd1N1YnRsZTogJ3JnYmEoMTYwLDE2MCwxNjAsMC4wNyknLAogICAgICAgIGdsb3dQdWxzZTogJ3JnYmEoMjAwLDIwMCwyMDAsMC40NSknLAogICAgICAgIGlucHV0Qm9yZGVyOiAncmdiYSgyMDAsMjAwLDIwMCwwLjM4KScsCiAgICAgICAgaW5wdXRDb2xvcjogJyNkOGQ4ZDgnLAogICAgICAgIGZsb2F0R3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNjMGMwYzAsIzY2NiknLAogICAgICAgIGJyYW5kR3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoOTBkZWcsI2MwYzBjMCwjZmZmZmZmLCNkMGQwZDAsI2MwYzBjMCknLAogICAgICAgIHN0YXR1c0JvcmRlcjogJ3JnYmEoMTYwLDE2MCwxNjAsMC4yKScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDYwLDYwLDYwLDAuMDcpJywKICAgICAgICBwYW5lbEluc2V0OiAncmdiYSgyMDAsMjAwLDIwMCwwLjA3KScsCiAgICAgICAgc2VsZWN0Qm9yZGVyOiAncmdiYSgxOTAsMTkwLDE5MCwwLjIpJywKICAgICAgICBjb25zb2xlQm9yZGVyOiAncmdiYSgxNjAsMTYwLDE2MCwwLjEpJywKICAgICAgICBmeENTUzogYFxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1meC1iYXIgeyBoZWlnaHQ6MnB4OyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZyx0cmFuc3BhcmVudCxyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpLHJnYmEoMjU1LDI1NSwyNTUsMC41NSkscmdiYSgyNTUsMjU1LDI1NSwwLjA4KSx0cmFuc3BhcmVudCk7IGJhY2tncm91bmQtc2l6ZTozMDAlIDEwMCU7IGFuaW1hdGlvbjptZXRhbFN3ZWVwIDIuOHMgbGluZWFyIGluZmluaXRlOyB9XG4gICAgICAgICAgICAgICAgICAgIEBrZXlmcmFtZXMgbWV0YWxTd2VlcCB7IDAle2JhY2tncm91bmQtcG9zaXRpb246MTAwJSAwfSAxMDAle2JhY2tncm91bmQtcG9zaXRpb246LTIwMCUgMH0gfVxuICAgICAgICAgICAgICAgICAgICAjdGwtcGFuZWwgeyBib3gtc2hhZG93OiAwIDAgNjBweCByZ2JhKDAsMCwwLDAuODUpLCAwIDAgMzBweCByZ2JhKDE4MCwxODAsMTgwLDAuMDYpLCBpbnNldCAwIDFweCAwIHJnYmEoMjU1LDI1NSwyNTUsMC4wOCk7IH1cbiAgICAgICAgICAgICAgICAgICAgI3RsLWNvbm4tcGFuZWwgeyBib3gtc2hhZG93OiAwIDAgNjBweCByZ2JhKDAsMCwwLDAuODUpLCBpbnNldCAwIDFweCAwIHJnYmEoMjU1LDI1NSwyNTUsMC4wOCk7IH1cbiAgICAgICAgICAgICAgICBgLAogICAgICAgIHBhbmVsRXh0cmE6ICc8ZGl2IGlkPSJ0bC1jb25uLWZ4LWJhciI+PC9kaXY+JywKICAgICAgICB0aGVtZUxhYmVsOiAn4pqrIFjDoW0gQuG6oWMnLAogICAgICAgIHByZXZpZXdCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzFhMWExYSwjNjY2KScsCiAgICAgICAgcHJldmlld0JvcmRlcjogJ3JnYmEoMjIwLDIyMCwyMjAsMC40NSknLAogICAgICAgIHByZXZpZXdUZXh0OiAnI2UwZTBlMCcKICAgICAgfSwKICAgICAgcGluazogewogICAgICAgIGMxOiAnI2ZmNmViNCcsCiAgICAgICAgYzI6ICcjZmYxNDkzJywKICAgICAgICBiZ092ZXJsYXk6ICdyZ2JhKDE4LDQsMTQsMC45NyknLAogICAgICAgIGJnUGFuZWw6ICdyZ2JhKDI2LDQsMTgsMC45MyknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC4yKScsCiAgICAgICAgYm9yZGVyU3Ryb25nOiAncmdiYSgyNTUsMTEwLDE4MCwwLjM4KScsCiAgICAgICAgYm9yZGVyU3VidGxlOiAncmdiYSgyNTUsMTEwLDE4MCwwLjEyKScsCiAgICAgICAgaGVhZGVyQmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLHJnYmEoMjU1LDExMCwxODAsMC4wOSkscmdiYSgyNTUsMjAsMTQ3LDAuMDQpKScsCiAgICAgICAgZ2xvd0NvbG9yOiAncmdiYSgyNTUsMTEwLDE4MCwwLjQ1KScsCiAgICAgICAgZ2xvd1N0cm9uZzogJ3JnYmEoMjU1LDExMCwxODAsMC43NSknLAogICAgICAgIGdsb3dNaWQ6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMjIpJywKICAgICAgICBnbG93U3VidGxlOiAncmdiYSgyNTUsMjAsMTQ3LDAuMDcpJywKICAgICAgICBnbG93UHVsc2U6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNTUpJywKICAgICAgICBpbnB1dEJvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC40MiknLAogICAgICAgIGlucHV0Q29sb3I6ICcjZmZiM2Q5JywKICAgICAgICBmbG9hdEdyYWRpZW50OiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjZmY2ZWI0LCNmZjE0OTMpJywKICAgICAgICBicmFuZEdyYWRpZW50OiAnbGluZWFyLWdyYWRpZW50KDkwZGVnLCNmZjZlYjQsI2ZmY2NlOCwjZmYxNDkzLCNmZjZlYjQpJywKICAgICAgICBzdGF0dXNCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMiknLAogICAgICAgIHN0YXR1c0JnOiAncmdiYSgyNTUsMjAsMTQ3LDAuMDUpJywKICAgICAgICBwYW5lbEluc2V0OiAncmdiYSgyNTUsMTEwLDE4MCwwLjEpJywKICAgICAgICBzZWxlY3RCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMiknLAogICAgICAgIGNvbnNvbGVCb3JkZXI6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMTIpJywKICAgICAgICBmeENTUzogYFxuICAgICAgICAgICAgICAgICAgICAjdGwtcGFuZWwgeyBhbmltYXRpb246c2FrdXJhUGFuZWxHbG93IDNzIGVhc2UtaW4tb3V0IGluZmluaXRlOyB9XG4gICAgICAgICAgICAgICAgICAgICN0bC1jb25uLXBhbmVsIHsgYW5pbWF0aW9uOnNha3VyYVBhbmVsR2xvdyAzcyBlYXNlLWluLW91dCBpbmZpbml0ZTsgfVxuICAgICAgICAgICAgICAgICAgICBAa2V5ZnJhbWVzIHNha3VyYVBhbmVsR2xvdyB7XG4gICAgICAgICAgICAgICAgICAgICAgICAwJSwxMDAleyBib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC44KSwwIDAgMjVweCByZ2JhKDI1NSwxMTAsMTgwLDAuMSksaW5zZXQgMCAwIDAgMXB4IHJnYmEoMjU1LDExMCwxODAsMC4wNik7IH1cbiAgICAgICAgICAgICAgICAgICAgICAgIDUwJXsgYm94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOCksMCAwIDQ1cHggcmdiYSgyNTUsMTEwLDE4MCwwLjIpLGluc2V0IDAgMCAwIDFweCByZ2JhKDI1NSwxMTAsMTgwLDAuMTIpOyB9XG4gICAgICAgICAgICAgICAgICAgIH1cbiAgICAgICAgICAgICAgICAgICAgLnNha3VyYS1wZXRhbCB7IHBvc2l0aW9uOmFic29sdXRlOyBwb2ludGVyLWV2ZW50czpub25lOyBib3JkZXItcmFkaXVzOjUwJSAwIDUwJSAwOyBiYWNrZ3JvdW5kOnJnYmEoMjU1LDExMCwxODAsMC4yMik7IGFuaW1hdGlvbjpzYWt1cmFEcmlmdCBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBzYWt1cmFEcmlmdCB7IDAle3RyYW5zZm9ybTp0cmFuc2xhdGVZKC0xMHB4KSByb3RhdGUoMGRlZyk7b3BhY2l0eTowLjd9IDEwMCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoNDIwcHgpIHJvdGF0ZSgyNzBkZWcpO29wYWNpdHk6MH0gfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1meC1wZXRhbHMgeyBwb3NpdGlvbjphYnNvbHV0ZTt0b3A6MDtsZWZ0OjA7cmlnaHQ6MDtoZWlnaHQ6MTAwJTtwb2ludGVyLWV2ZW50czpub25lO292ZXJmbG93OmhpZGRlbjt6LWluZGV4OjA7Ym9yZGVyLXJhZGl1czoxNnB4OyB9XG4gICAgICAgICAgICAgICAgYCwKICAgICAgICBwYW5lbEV4dHJhOiBgPGRpdiBpZD0idGwtY29ubi1meC1wZXRhbHMiPlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzYWt1cmEtcGV0YWwiIHN0eWxlPSJ3aWR0aDo3cHg7aGVpZ2h0OjdweDtsZWZ0OjglO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246My44czthbmltYXRpb24tZGVsYXk6MHM7Ij48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic2FrdXJhLXBldGFsIiBzdHlsZT0id2lkdGg6NXB4O2hlaWdodDo1cHg7bGVmdDoyOCU7dG9wOi0xMHB4O2FuaW1hdGlvbi1kdXJhdGlvbjo1LjFzO2FuaW1hdGlvbi1kZWxheTowLjlzOyI+PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjhweDtoZWlnaHQ6OHB4O2xlZnQ6NTUlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246NC40czthbmltYXRpb24tZGVsYXk6MS43czsiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzYWt1cmEtcGV0YWwiIHN0eWxlPSJ3aWR0aDo0cHg7aGVpZ2h0OjRweDtsZWZ0Ojc1JTt0b3A6LTEwcHg7YW5pbWF0aW9uLWR1cmF0aW9uOjMuMnM7YW5pbWF0aW9uLWRlbGF5OjAuNHM7Ij48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic2FrdXJhLXBldGFsIiBzdHlsZT0id2lkdGg6NnB4O2hlaWdodDo2cHg7bGVmdDo5MiU7dG9wOi0xMHB4O2FuaW1hdGlvbi1kdXJhdGlvbjo0LjlzO2FuaW1hdGlvbi1kZWxheToyLjFzOyI+PC9kaXY+XG4gICAgICAgICAgICAgICAgPC9kaXY+YCwKICAgICAgICB0aGVtZUxhYmVsOiAn8J+MuCBI4buTbmcgU2FrdXJhJywKICAgICAgICBwcmV2aWV3Qmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMxYTA1MTAsI2ZmNmViNDU1KScsCiAgICAgICAgcHJldmlld0JvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC41NSknLAogICAgICAgIHByZXZpZXdUZXh0OiAnI2ZmNmViNCcKICAgICAgfQogICAgfTsKICAgIHJldHVybiBUW3RoZW1lXSB8fCBULmRlZmF1bHQ7CiAgfQogIGZ1bmN0aW9uIGdldExvY2tTY3JlZW5TdHlsZXMoKSB7CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgcmV0dXJuIGBcbiAgICAgICAgICAgIEBpbXBvcnQgdXJsKCdodHRwczovL2ZvbnRzLmdvb2dsZWFwaXMuY29tL2NzczI/ZmFtaWx5PU9yYml0cm9uOndnaHRANDAwOzcwMDs5MDAmZmFtaWx5PVNoYXJlK1RlY2grTW9ubyZmYW1pbHk9UmFqZGhhbmk6d2dodEA0MDA7NjAwOzcwMCZkaXNwbGF5PXN3YXAnKTtcbiAgICAgICAgICAgICN0bC1jb25uLW92ZXJsYXkgeyBwb3NpdGlvbjpmaXhlZDt0b3A6MDtsZWZ0OjA7d2lkdGg6MTAwdnc7aGVpZ2h0OjEwMHZoO2JhY2tncm91bmQ6JHt0Yy5iZ092ZXJsYXl9O2JhY2tkcm9wLWZpbHRlcjpibHVyKDE1cHgpO3otaW5kZXg6MjE0NzQ4MzY0NztkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmOyB9XG4gICAgICAgICAgICAjdGwtY29ubi1wYW5lbCB7IHdpZHRoOjQyMHB4O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3Ryb25nfTtib3JkZXItcmFkaXVzOjIwcHg7Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOCksMCAwIDAgMXB4ICR7dGMucGFuZWxJbnNldH0gaW5zZXQ7dGV4dC1hbGlnbjpjZW50ZXI7b3ZlcmZsb3c6aGlkZGVuO2FuaW1hdGlvbjp0bEZhZGVJbiAwLjNzIGVhc2U7cG9zaXRpb246cmVsYXRpdmU7IH1cbiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxGYWRlSW4geyBmcm9te29wYWNpdHk6MDt0cmFuc2Zvcm06c2NhbGUoMC45NSl9dG97b3BhY2l0eToxO3RyYW5zZm9ybTpzY2FsZSgxKX0gfVxuICAgICAgICAgICAgI3RsLWNvbm4taGVhZGVyIHsgcGFkZGluZzoyMnB4O2JhY2tncm91bmQ6JHt0Yy5oZWFkZXJCZ307Ym9yZGVyLWJvdHRvbToxcHggc29saWQgJHt0Yy5ib3JkZXJ9OyB9XG4gICAgICAgICAgICAudGwtYnJhbmQtbmFtZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MjJweDtmb250LXdlaWdodDo3MDA7YmFja2dyb3VuZDoke3RjLmJyYW5kR3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToyMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtpdC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YW5pbWF0aW9uOnRsU2hpbW1lciAzcyBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxTaGltbWVyIHsgMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjIwMCUgNTAlfSB9XG4gICAgICAgICAgICAjdGwtY29ubi1ib2R5IHsgcGFkZGluZzozMHB4IDI1cHg7IH1cbiAgICAgICAgICAgIC50bC1zdWJ0aXRsZSB7IGNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43KTtmb250LXNpemU6MTNweDttYXJnaW4tYm90dG9tOjEwcHg7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubyc7IH1cbiAgICAgICAgICAgIC50bC13YXJuaW5nIHsgY29sb3I6I2ZmYzEwNztmb250LXNpemU6MTJweDttYXJnaW4tYm90dG9tOjIwcHg7YmFja2dyb3VuZDpyZ2JhKDI1NSwxOTMsNywwLjEpO3BhZGRpbmc6OHB4O2JvcmRlci1yYWRpdXM6NnB4OyB9XG4gICAgICAgICAgICAudGwtaW5wdXQgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTRweDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC41NSk7Ym9yZGVyOjFweCBzb2xpZCAke3RjLmlucHV0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjEwcHg7Y29sb3I6JHt0Yy5pbnB1dENvbG9yfTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJztmb250LXNpemU6MTZweDt0ZXh0LWFsaWduOmNlbnRlcjttYXJnaW4tYm90dG9tOjE1cHg7dHJhbnNpdGlvbjowLjJzO2JveC1zaXppbmc6Ym9yZGVyLWJveDsgfVxuICAgICAgICAgICAgLnRsLWlucHV0OmZvY3VzIHsgb3V0bGluZTpub25lO2JvcmRlci1jb2xvcjoke3RjLmMxfTtib3gtc2hhZG93OjAgMCAxNnB4ICR7dGMuZ2xvd01pZH07IH1cbiAgICAgICAgICAgIC50bC1idG4geyB3aWR0aDoxMDAlO3BhZGRpbmc6MTRweDtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjEwcHg7Y3Vyc29yOnBvaW50ZXI7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxNHB4O2ZvbnQtd2VpZ2h0OjkwMDttYXJnaW4tYm90dG9tOjEycHg7dHJhbnNpdGlvbjowLjJzOyB9XG4gICAgICAgICAgICAudGwtYnRuLXVubG9jayB7IGJhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZywjMDBiMDliLCM5NmM5M2QpO2NvbG9yOiNmZmY7IH1cbiAgICAgICAgICAgIC50bC1idG4tdW5sb2NrOmhvdmVyIHsgdHJhbnNmb3JtOnNjYWxlKDEuMDIpO2JveC1zaGFkb3c6MCAwIDI1cHggcmdiYSgwLDE3NiwxNTUsMC42KTsgfVxuICAgICAgICAgICAgLnRsLWJ0bi12aXAgeyBiYWNrZ3JvdW5kOnJnYmEoMjE3LDQsNDEsMC4xKTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjE3LDQsNDEsMC41KTtjb2xvcjojZWYyMzNjOyB9XG4gICAgICAgICAgICAudGwtYnRuLXZpcDpob3ZlciB7IGJhY2tncm91bmQ6cmdiYSgyMTcsNCw0MSwwLjIpO3RyYW5zZm9ybTpzY2FsZSgxLjAxKTsgfVxuICAgICAgICAgICAgI3RsLWVyciB7IGNvbG9yOiNlZjIzM2M7Zm9udC1zaXplOjEzcHg7bWFyZ2luLXRvcDoxMnB4O2Rpc3BsYXk6bm9uZTtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJztiYWNrZ3JvdW5kOnJnYmEoMjM5LDM1LDYwLDAuMSk7cGFkZGluZzo4cHg7Ym9yZGVyLXJhZGl1czo2cHg7IH1cbiAgICAgICAgICAgIC50bC1od2lkIHsgY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjIyKTtmb250LXNpemU6MTBweDttYXJnaW4tdG9wOjE1cHg7d29yZC1icmVhazpicmVhay1hbGw7Zm9udC1mYW1pbHk6bW9ub3NwYWNlOyB9XG4gICAgICAgICAgICAudGwtZm9vdCB7IG1hcmdpbi10b3A6MTVweDtmb250LXNpemU6MTFweDtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMTMpOyB9XG4gICAgICAgICAgICAke3RjLmZ4Q1NTfVxuICAgICAgICBgOwogIH0KICBmdW5jdGlvbiBnZXRNYWluVUlTdHlsZXMoKSB7CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgcmV0dXJuIGBcbiAgICAgICAgICAgIEBpbXBvcnQgdXJsKCdodHRwczovL2ZvbnRzLmdvb2dsZWFwaXMuY29tL2NzczI/ZmFtaWx5PU9yYml0cm9uOndnaHRANDAwOzcwMDs5MDAmZmFtaWx5PVNoYXJlK1RlY2grTW9ubyZmYW1pbHk9UmFqZGhhbmk6d2dodEA0MDA7NjAwOzcwMCZkaXNwbGF5PXN3YXAnKTtcbiAgICAgICAgICAgICN0bC1mbG9hdEJ0biB7IHBvc2l0aW9uOmZpeGVkO2JvdHRvbToyOHB4O3JpZ2h0OjI4cHg7d2lkdGg6NTZweDtoZWlnaHQ6NTZweDtib3JkZXItcmFkaXVzOjUwJTtib3JkZXI6bm9uZTtjdXJzb3I6cG9pbnRlcjt6LWluZGV4OjEwMDAwO2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtib3gtc2hhZG93OjAgMCAwIDAgJHt0Yy5nbG93U3Ryb25nfSwwIDAgMjBweCAke3RjLmdsb3dDb2xvcn0sMCA0cHggMjBweCByZ2JhKDAsMCwwLDAuNSk7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtc2l6ZToyMnB4O3RyYW5zaXRpb246dHJhbnNmb3JtIDAuMnMgZWFzZSxib3gtc2hhZG93IDAuMnMgZWFzZTthbmltYXRpb246Y29ublB1bHNlUmluZyAyLjVzIGVhc2Utb3V0IGluZmluaXRlOyB9XG4gICAgICAgICAgICAjdGwtZmxvYXRCdG46aG92ZXIgeyB0cmFuc2Zvcm06c2NhbGUoMS4xMikgcm90YXRlKDE1ZGVnKTsgfVxuICAgICAgICAgICAgQGtleWZyYW1lcyBjb25uUHVsc2VSaW5nIHsgMCV7Ym94LXNoYWRvdzowIDAgMCAwICR7dGMuZ2xvd1B1bHNlfX03MCV7Ym94LXNoYWRvdzowIDAgMCAxNXB4IHJnYmEoMCwwLDAsMCl9MTAwJXtib3gtc2hhZG93OjAgMCAwIDAgcmdiYSgwLDAsMCwwKX0gfVxuICAgICAgICAgICAgQGtleWZyYW1lcyBjb25uQmxpbmsgeyAwJSwxMDAle29wYWNpdHk6MX01MCV7b3BhY2l0eTowLjN9IH1cbiAgICAgICAgICAgICN0bC1wYW5lbCB7IHBvc2l0aW9uOmZpeGVkO3RvcDo1MCU7bGVmdDo1MCU7dHJhbnNmb3JtOnRyYW5zbGF0ZSgtNTAlLC01MCUpO3dpZHRoOjM2MHB4O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigyNHB4KTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtib3JkZXItcmFkaXVzOjE2cHg7Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOCk7ei1pbmRleDo5OTk5O292ZXJmbG93OmhpZGRlbjtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH1cbiAgICAgICAgICAgICN0bC1wYW5lbC5oaWRkZW4geyBkaXNwbGF5Om5vbmU7IH1cbiAgICAgICAgICAgICN0bC1wLWhlYWRlciB7IGN1cnNvcjptb3ZlO3BhZGRpbmc6MTRweCAxNnB4IDEycHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjsgfVxuICAgICAgICAgICAgLnRsLXAtYnJhbmQgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7IH1cbiAgICAgICAgICAgIC50bC1wLW5hbWUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjExLjVweDtmb250LXdlaWdodDo3MDA7YmFja2dyb3VuZDoke3RjLmJyYW5kR3JhZGllbnR9O2JhY2tncm91bmQtc2l6ZToyMDAlOy13ZWJraXQtYmFja2dyb3VuZC1jbGlwOnRleHQ7LXdlYmtpdC10ZXh0LWZpbGwtY29sb3I6dHJhbnNwYXJlbnQ7YW5pbWF0aW9uOnRsU2hpbW1lciAzcyBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgIEBrZXlmcmFtZXMgdGxTaGltbWVyIHsgMTAwJXtiYWNrZ3JvdW5kLXBvc2l0aW9uOjIwMCUgNTAlfSB9XG4gICAgICAgICAgICAudGwtYmFkZ2UgeyBmb250LWZhbWlseTonT3JiaXRyb24nO2ZvbnQtc2l6ZTo3LjVweDtmb250LXdlaWdodDo5MDA7Y29sb3I6I2ZmZjtib3JkZXItcmFkaXVzOjRweDtwYWRkaW5nOjNweCA2cHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM1NTUsIzc3Nyk7IH1cbiAgICAgICAgICAgIC50bC1iYWRnZS52aXAgeyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2E4NTVmNywjNjM2NmYxKTtib3gtc2hhZG93OjAgMCAxMHB4IHJnYmEoMTY4LDg1LDI0NywwLjQpOyB9XG4gICAgICAgICAgICAudGwtYmFkZ2UudW5saW1pdGVkIHsgYmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNTllMGIsI2VmNDQ0NCk7Ym94LXNoYWRvdzowIDAgMTBweCByZ2JhKDI0NSwxNTgsMTEsMC40KTsgfVxuICAgICAgICAgICAgI3RsLWNsb3NlQnRuLCN0bC1zZXR0aW5nc0J0biB7IHdpZHRoOjI4cHg7aGVpZ2h0OjI4cHg7Ym9yZGVyLXJhZGl1czo1MCU7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMSk7YmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMDQpO2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC41KTtjdXJzb3I6cG9pbnRlcjtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7dHJhbnNpdGlvbjowLjJzO2ZvbnQtc2l6ZToxM3B4OyB9XG4gICAgICAgICAgICAjdGwtY2xvc2VCdG46aG92ZXIgeyBib3JkZXItY29sb3I6cmdiYSgyMTcsNCw0MSwwLjYpO2JhY2tncm91bmQ6cmdiYSgyMTcsNCw0MSwwLjE1KTtjb2xvcjojZWYyMzNjOyB9XG4gICAgICAgICAgICAjdGwtc2V0dGluZ3NCdG46aG92ZXIgeyBib3JkZXItY29sb3I6JHt0Yy5ib3JkZXJTdHJvbmd9O2JhY2tncm91bmQ6JHt0Yy5nbG93U3VidGxlfTtjb2xvcjoke3RjLmMxfTsgfVxuICAgICAgICAgICAgI3RsLXNldHRpbmdzQnRuLmFjdGl2ZSB7IGJvcmRlci1jb2xvcjoke3RjLmMxfTtiYWNrZ3JvdW5kOiR7dGMuZ2xvd1N1YnRsZX07Y29sb3I6JHt0Yy5jMX07IH1cbiAgICAgICAgICAgICN0bC1wLWJvZHkgeyBwYWRkaW5nOjE0cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6MTJweDsgfVxuICAgICAgICAgICAgLnRsLXN0YXRib3ggeyBib3JkZXI6MXB4IHNvbGlkICR7dGMuc3RhdHVzQm9yZGVyfTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMHB4O2JhY2tncm91bmQ6JHt0Yy5zdGF0dXNCZ307IH1cbiAgICAgICAgICAgIC50bC1zdGF0cm93IHsgZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6OHB4O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6MTEuNXB4O2NvbG9yOiNjY2M7bWFyZ2luLXRvcDo0cHg7IH1cbiAgICAgICAgICAgICN0bC1tb2RlU2VsZWN0IHsgd2lkdGg6MTAwJTtwYWRkaW5nOjEwcHg7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNCk7Ym9yZGVyOjFweCBzb2xpZCAke3RjLnNlbGVjdEJvcmRlcn07Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2ZmZjtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7Zm9udC1zaXplOjE0cHg7b3V0bGluZTpub25lO21hcmdpbi10b3A6NXB4OyB9XG4gICAgICAgICAgICAjdGwtZ29kLXRhcmdldC1zY29yZSB7IHdpZHRoOjEwMCU7cGFkZGluZzoxMHB4O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjQpO2JvcmRlcjoxcHggc29saWQgJHt0Yy5zZWxlY3RCb3JkZXJ9O2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiNmZmMxMDc7Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxNHB4O291dGxpbmU6bm9uZTttYXJnaW4tdG9wOjVweDsgfVxuICAgICAgICAgICAgLnRsLWdvZC1pbnB1dCB7IHdpZHRoOjEwMCU7cGFkZGluZzoxMHB4O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjQpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyNTUsMTkzLDcsMC4zKTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZmZjMTA3O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nO2ZvbnQtc2l6ZToxM3B4O291dGxpbmU6bm9uZTttYXJnaW4tdG9wOjVweDtib3gtc2l6aW5nOmJvcmRlci1ib3g7IH1cbiAgICAgICAgICAgICN0bC1maXJlQnRuIHsgd2lkdGg6MTAwJTtwYWRkaW5nOjEzcHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNkOTA0MjksI2VmMjMzYyk7Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czoxMHB4O2NvbG9yOiNmZmY7Zm9udC1mYW1pbHk6J09yYml0cm9uJztmb250LXdlaWdodDo5MDA7Zm9udC1zaXplOjE0cHg7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDAgMjBweCByZ2JhKDIxNyw0LDQxLDAuNCk7dHJhbnNpdGlvbjowLjJzO21hcmdpbi10b3A6NXB4OyB9XG4gICAgICAgICAgICAjdGwtZmlyZUJ0bjpob3ZlciB7IGJveC1zaGFkb3c6MCAwIDMwcHggcmdiYSgyMTcsNCw0MSwwLjcpOyB9XG4gICAgICAgICAgICAjdGwtZmlyZUJ0bjpkaXNhYmxlZCB7IG9wYWNpdHk6MC41O2N1cnNvcjpub3QtYWxsb3dlZDsgfVxuICAgICAgICAgICAgLnRsLWNvbnNvbGUgeyBib3JkZXI6MXB4IHNvbGlkICR7dGMuY29uc29sZUJvcmRlcn07Ym9yZGVyLXJhZGl1czoxMHB4O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjgyKTtwYWRkaW5nOjhweDtoZWlnaHQ6OTZweDtvdmVyZmxvdy15OmF1dG87Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZToxMC41cHg7bGluZS1oZWlnaHQ6MS41O2NvbG9yOiNhYWE7IH1cbiAgICAgICAgICAgIC50bC1sb2cgeyBtYXJnaW4tYm90dG9tOjJweDtwYWRkaW5nOjFweCAzcHg7bGluZS1oZWlnaHQ6MS41O3dvcmQtYnJlYWs6YnJlYWstd29yZDt3aGl0ZS1zcGFjZTpub3JtYWw7IH1cbiAgICAgICAgICAgIC50bC1sb2cub2sgICB7IGNvbG9yOiMwMGU2NzY7IH1cbiAgICAgICAgICAgIC50bC1sb2cuZXJyICB7IGNvbG9yOiNlZjIzM2M7IH1cbiAgICAgICAgICAgIC50bC1sb2cud2FybiB7IGNvbG9yOiNmZmMxMDc7IH1cbiAgICAgICAgICAgIC50bC1sb2cuaW5mbyB7IGNvbG9yOiM0ZmFjZmU7IH1cbiAgICAgICAgICAgICN0bC1wLWZvb3RlciB7IHBhZGRpbmc6OHB4IDE0cHg7Ym9yZGVyLXRvcDoxcHggc29saWQgJHt0Yy5ib3JkZXJTdWJ0bGV9O2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbjtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJztmb250LXNpemU6OXB4O2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4yKTsgfVxuICAgICAgICAgICAgXG4gICAgICAgICAgICAjdGwtc28geyBwb3NpdGlvbjphYnNvbHV0ZTt0b3A6MDtsZWZ0OjA7cmlnaHQ6MDtib3R0b206MDtiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTJweCk7ei1pbmRleDoyMDtib3JkZXItcmFkaXVzOjE2cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtvdmVyZmxvdzpoaWRkZW47IH1cbiAgICAgICAgICAgICN0bC1zby5oaWRkZW4geyBkaXNwbGF5Om5vbmU7IH1cbiAgICAgICAgICAgIC50bC1zby1oZHIgeyBwYWRkaW5nOjEzcHggMTZweDtiYWNrZ3JvdW5kOiR7dGMuaGVhZGVyQmd9O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2ZsZXgtc2hyaW5rOjA7IH1cbiAgICAgICAgICAgIC50bC1zby10aXRsZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTsgfVxuICAgICAgICAgICAgI3RsLXNvQ2xvc2UgeyB3aWR0aDoyNnB4O2hlaWdodDoyNnB4O2JvcmRlci1yYWRpdXM6NTAlO2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJ9O2JhY2tncm91bmQ6JHt0Yy5nbG93U3VidGxlfTtjb2xvcjoke3RjLmMxfTtjdXJzb3I6cG9pbnRlcjtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Zm9udC1zaXplOjEycHg7dHJhbnNpdGlvbjowLjJzOyB9XG4gICAgICAgICAgICAjdGwtc29DbG9zZTpob3ZlciB7IGJhY2tncm91bmQ6cmdiYSgyMTcsNCw0MSwwLjE1KTtib3JkZXItY29sb3I6cmdiYSgyMTcsNCw0MSwwLjUpO2NvbG9yOiNlZjIzM2M7IH1cbiAgICAgICAgICAgIC50bC1zby1ib2R5IHsgcGFkZGluZzoxNHB4O2ZsZXg6MTtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4O292ZXJmbG93LXk6YXV0bzsgfVxuICAgICAgICAgICAgLnRsLXNvLWxibCB7IGZvbnQtc2l6ZTo5LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjI4KTt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7Zm9udC1mYW1pbHk6J09yYml0cm9uJztsZXR0ZXItc3BhY2luZzoxLjJweDttYXJnaW4tYm90dG9tOjJweDsgfVxuICAgICAgICAgICAgLnRsLXRoZW1lLWNhcmRzIHsgZGlzcGxheTpmbGV4O2dhcDo4cHg7IH1cbiAgICAgICAgICAgIC50bC10YyB7IGZsZXg6MTtjdXJzb3I6cG9pbnRlcjtib3JkZXItcmFkaXVzOjEwcHg7Ym9yZGVyOjJweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMDcpO3BhZGRpbmc6OHB4IDZweDt0ZXh0LWFsaWduOmNlbnRlcjt0cmFuc2l0aW9uOmFsbCAwLjIycztiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC4zKTtwb3NpdGlvbjpyZWxhdGl2ZTsgfVxuICAgICAgICAgICAgLnRsLXRjOmhvdmVyIHsgdHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTNweCk7Ym9yZGVyLWNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4xOCk7Ym94LXNoYWRvdzowIDZweCAxOHB4IHJnYmEoMCwwLDAsMC40KTsgfVxuICAgICAgICAgICAgLnRsLXRjLmFjdGl2ZSB7IGJvcmRlci1jb2xvcjoke3RjLmMxfTtib3gtc2hhZG93OjAgMCAxNHB4ICR7dGMuZ2xvd01pZH07IH1cbiAgICAgICAgICAgIC50bC10Yy1wcmV2IHsgd2lkdGg6MTAwJTtoZWlnaHQ6MzhweDtib3JkZXItcmFkaXVzOjdweDttYXJnaW4tYm90dG9tOjdweDtvdmVyZmxvdzpoaWRkZW47cG9zaXRpb246cmVsYXRpdmU7IH1cbiAgICAgICAgICAgIC50bC10Yy1wcmV2LWlubmVyIHsgcG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7IH1cbiAgICAgICAgICAgIC50bC10Yy1wcmV2LXRleHQgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjdweDtmb250LXdlaWdodDo3MDA7bGV0dGVyLXNwYWNpbmc6MXB4O29wYWNpdHk6MC45OyB9XG4gICAgICAgICAgICAudGwtdGMtbGJsIHsgZm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMC41cHg7Zm9udC13ZWlnaHQ6NjAwO2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC42KTsgfVxuICAgICAgICAgICAgLnRsLXRjLmFjdGl2ZSAudGwtdGMtbGJsIHsgY29sb3I6JHt0Yy5jMX07Zm9udC13ZWlnaHQ6NzAwOyB9XG4gICAgICAgICAgICAudGwtdGMuYWN0aXZlOjphZnRlciB7IGNvbnRlbnQ6J+Kckyc7cG9zaXRpb246YWJzb2x1dGU7dG9wOjVweDtyaWdodDo3cHg7Y29sb3I6JHt0Yy5jMX07Zm9udC1zaXplOjExcHg7Zm9udC13ZWlnaHQ6OTAwOyB9XG4gICAgICAgICAgICAudGwtc28tZGl2aWRlciB7IGhlaWdodDoxcHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoOTBkZWcsdHJhbnNwYXJlbnQsJHt0Yy5ib3JkZXJ9LHRyYW5zcGFyZW50KTsgfVxuICAgICAgICAgICAgLnRsLWhpbnQgeyBmb250LXNpemU6MTBweDtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMik7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubyc7dGV4dC1hbGlnbjpjZW50ZXI7bGluZS1oZWlnaHQ6MS42OyB9XG4gICAgICAgICAgICAudGwtY2hhbmdlLWtleSB7IHdpZHRoOjEwMCU7cGFkZGluZzoxMHB4O2JhY2tncm91bmQ6cmdiYSgyMzksMzUsNjAsMC4xKTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjM5LDM1LDYwLDAuMzgpO2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiNlZjIzM2M7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMC41cHg7Zm9udC13ZWlnaHQ6NzAwO2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246MC4ycztsZXR0ZXItc3BhY2luZzowLjVweDsgfVxuICAgICAgICAgICAgLnRsLWNoYW5nZS1rZXk6aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjM5LDM1LDYwLDAuMik7Ym9yZGVyLWNvbG9yOnJnYmEoMjM5LDM1LDYwLDAuNjUpO2JveC1zaGFkb3c6MCAwIDE0cHggcmdiYSgyMzksMzUsNjAsMC4yNSk7IH1cbiAgICAgICAgICAgIFxuICAgICAgICAgICAgI3RpZXAtbW9kYWwtb3ZlcmxheSB7IHBvc2l0aW9uOmZpeGVkO3RvcDowO2xlZnQ6MDt3aWR0aDoxMDB2dztoZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNzIpO3otaW5kZXg6MjE0NzQ4MzY0NjtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7IH1cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWJveCB7IHdpZHRoOjMyMHB4O2JhY2tncm91bmQ6JHt0Yy5iZ1BhbmVsfTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3Ryb25nfTtib3JkZXItcmFkaXVzOjE2cHg7cGFkZGluZzoyNnB4IDIycHggMjJweDt0ZXh0LWFsaWduOmNlbnRlcjtib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC45KSxpbnNldCAwIDAgMCAxcHggJHt0Yy5wYW5lbEluc2V0fTtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH1cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWljb24geyBmb250LXNpemU6MzhweDttYXJnaW4tYm90dG9tOjhweDsgfVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtdGl0bGUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuYzF9O21hcmdpbi1ib3R0b206MTJweDtsaW5lLWhlaWdodDoxLjU7IH1cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIHsgY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjc4KTtmb250LXNpemU6MTNweDtsaW5lLWhlaWdodDoxLjY1O21hcmdpbi1ib3R0b206MThweDsgfVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXMgYiB7IGNvbG9yOiNmZmY7IH1cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLW9rIHsgcGFkZGluZzoxMHB4IDM2cHg7YmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6OHB4O2NvbG9yOiNmZmY7Zm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMS41cHg7Zm9udC13ZWlnaHQ6OTAwO2N1cnNvcjpwb2ludGVyO3RyYW5zaXRpb246MC4ycztib3gtc2hhZG93OjAgNHB4IDE2cHggJHt0Yy5nbG93Q29sb3J9OyB9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1vazpob3ZlciB7IHRyYW5zZm9ybTpzY2FsZSgxLjA2KTtib3gtc2hhZG93OjAgMCAyNHB4ICR7dGMuZ2xvd0NvbG9yfTsgfVxuICAgICAgICAgICAgJHt0Yy5meENTU31cbiAgICAgICAgYDsKICB9CiAgZnVuY3Rpb24gX2Vuc3VyZU1vZGFsU3R5bGUoKSB7CiAgICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtc3R5bGUnKSkgcmV0dXJuOwogICAgY29uc3QgdGMgPSBnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKTsKICAgIGNvbnN0IG1zID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3R5bGUnKTsKICAgIG1zLmlkID0gJ3RpZXAtbW9kYWwtc3R5bGUnOwogICAgbXMudGV4dENvbnRlbnQgPSBgXG4gICAgICAgICAgICBAa2V5ZnJhbWVzIHRsTW9kYWxJbntmcm9te29wYWNpdHk6MDt0cmFuc2Zvcm06c2NhbGUoMC45Mil9dG97b3BhY2l0eToxO3RyYW5zZm9ybTpzY2FsZSgxKX19XG4gICAgICAgICAgICAjdGllcC1tb2RhbC1vdmVybGF5e3Bvc2l0aW9uOmZpeGVkIWltcG9ydGFudDt0b3A6MCFpbXBvcnRhbnQ7bGVmdDowIWltcG9ydGFudDt3aWR0aDoxMDB2dyFpbXBvcnRhbnQ7aGVpZ2h0OjEwMHZoIWltcG9ydGFudDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC43NSkhaW1wb3J0YW50O3otaW5kZXg6MjE0NzQ4MzY0NiFpbXBvcnRhbnQ7ZGlzcGxheTpmbGV4IWltcG9ydGFudDthbGlnbi1pdGVtczpjZW50ZXIhaW1wb3J0YW50O2p1c3RpZnktY29udGVudDpjZW50ZXIhaW1wb3J0YW50O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWJveHt3aWR0aDozMjBweDttYXgtd2lkdGg6OTB2dztiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlclN0cm9uZ307Ym9yZGVyLXJhZGl1czoxNnB4O3BhZGRpbmc6MjZweCAyMnB4IDIycHg7dGV4dC1hbGlnbjpjZW50ZXI7Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOSksaW5zZXQgMCAwIDAgMXB4ICR7dGMucGFuZWxJbnNldH07Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmO2FuaW1hdGlvbjp0bE1vZGFsSW4gMC4yMnMgZWFzZTt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1pY29ue2ZvbnQtc2l6ZTozOHB4O21hcmdpbi1ib3R0b206OHB4O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLXRpdGxle2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTJweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5jMX07bWFyZ2luLWJvdHRvbToxMnB4O2xpbmUtaGVpZ2h0OjEuNTt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1saW5lc3tjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuODIpO2ZvbnQtc2l6ZToxM3B4O2xpbmUtaGVpZ2h0OjEuNzttYXJnaW4tYm90dG9tOjE4cHg7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXMgYntjb2xvcjojZmZmO31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLW9re3BhZGRpbmc6MTBweCAzNnB4O2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTEuNXB4O2ZvbnQtd2VpZ2h0OjkwMDtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOjAuMnM7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1vazpob3Zlcnt0cmFuc2Zvcm06c2NhbGUoMS4wNik7Ym94LXNoYWRvdzowIDAgMjRweCAke3RjLmdsb3dDb2xvcn07fVxuICAgICAgICBgOwogICAgZG9jdW1lbnQuaGVhZC5hcHBlbmRDaGlsZChtcyk7CiAgfQogIGZ1bmN0aW9uIHNob3dDdXN0b21Nb2RhbCh7aWNvbiwgdGl0bGUsIGxpbmVzLCBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAoKGwgPT4gYDxkaXY+JHtsfTwvZGl2PmApKS5qb2luKCcnKTsKICAgIG92ZXJsYXkuaW5uZXJIVE1MID0gYFxuICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1ib3giPlxuICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtaWNvbiI+JHtpY29uIHx8ICfihLnvuI8nfTwvZGl2PlxuICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtdGl0bGUiPiR7dGl0bGUgfHwgJ1Row7RuZyBiw6FvJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWxpbmVzIj4ke2xpbmVzSFRNTH08L2Rpdj5cbiAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0aWVwLW1vZGFsLW9rIiBpZD0idGllcC1tb2RhbC1vay1idG4iPk9LPC9idXR0b24+XG4gICAgICAgICAgICA8L2Rpdj5gOwogICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvdmVybGF5KTsKICAgIGNvbnN0IGNsb3NlID0gKCkgPT4gewogICAgICBvdmVybGF5LnJlbW92ZSgpOwogICAgICBpZiAob25Paykgb25PaygpOwogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLW9rLWJ0bicpLm9uY2xpY2sgPSBjbG9zZTsKICAgIG92ZXJsYXkub25jbGljayA9IGUgPT4gewogICAgICBpZiAoZS50YXJnZXQgPT09IG92ZXJsYXkpIGNsb3NlKCk7CiAgICB9OwogIH0KICBmdW5jdGlvbiBzaG93Q29uZmlybU1vZGFsKHtpY29uLCB0aXRsZSwgbGluZXMsIG9rVGV4dCwgY2FuY2VsVGV4dCwgb25Pa30pIHsKICAgIF9lbnN1cmVNb2RhbFN0eWxlKCk7CiAgICBjb25zdCBleGlzdGluZyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLW92ZXJsYXknKTsKICAgIGlmIChleGlzdGluZykgZXhpc3RpbmcucmVtb3ZlKCk7CiAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBvdmVybGF5LmlkID0gJ3RpZXAtbW9kYWwtb3ZlcmxheSc7CiAgICBjb25zdCBsaW5lc0hUTUwgPSAoQXJyYXkuaXNBcnJheShsaW5lcykgPyBsaW5lcyA6IFsgbGluZXMgXSkubWFwKChsID0+IGA8ZGl2PiR7bH08L2Rpdj5gKSkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4p2TJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdYw6FjIG5o4bqtbid9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7Ij5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtY29uZmlybS1jYW5jZWwtYnRuIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpO2JveC1zaGFkb3c6bm9uZTsiPiR7Y2FuY2VsVGV4dCB8fCAnSOG7plknfTwvYnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0aWVwLW1vZGFsLW9rIiBpZD0idGllcC1jb25maXJtLW9rLWJ0biI+JHtva1RleHQgfHwgJ1jDgUMgTkjhuqxOJ308L2J1dHRvbj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgY29uc3QgZGlzbWlzcyA9ICgpID0+IG92ZXJsYXkucmVtb3ZlKCk7CiAgICBjb25zdCBjb25maXJtID0gKCkgPT4gewogICAgICBvdmVybGF5LnJlbW92ZSgpOwogICAgICBpZiAob25Paykgb25PaygpOwogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLWNvbmZpcm0tY2FuY2VsLWJ0bicpLm9uY2xpY2sgPSBkaXNtaXNzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtY29uZmlybS1vay1idG4nKS5vbmNsaWNrID0gY29uZmlybTsKICAgIG92ZXJsYXkub25jbGljayA9IGUgPT4gewogICAgICBpZiAoZS50YXJnZXQgPT09IG92ZXJsYXkpIGRpc21pc3MoKTsKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGwtYW5ub3VuY2Utc3R5bGUnKSkgcmV0dXJuOwogICAgY29uc3Qgc3QgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgc3QuaWQgPSAnX3RsLWFubm91bmNlLXN0eWxlJzsKICAgIHN0LnRleHRDb250ZW50ID0gWyAnQGtleWZyYW1lcyB0bEFubklue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDE4cHgpIHNjYWxlKC45Nil9dG97b3BhY2l0eToxO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDApIHNjYWxlKDEpfX0nLCAnI190bF9hbm5vdW5jZV9vdmVybGF5e3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7ei1pbmRleDoyMTQ3NDgzNjQ1O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtwYWRkaW5nOjIycHg7YmFja2dyb3VuZDpyZ2JhKDYsMTAsMjAsLjcyKTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigxMHB4KTstd2Via2l0LWJhY2tkcm9wLWZpbHRlcjpibHVyKDEwcHgpfScsICcudGwtYW5uLWNhcmR7d2lkdGg6MzgwcHg7bWF4LXdpZHRoOjk0dnc7Ym9yZGVyLXJhZGl1czoyMnB4O3BhZGRpbmc6MjZweCAyNHB4IDIycHg7Y29sb3I6I2ZmZjtib3gtc2hhZG93OjAgMjRweCA4MHB4IHJnYmEoMCwwLDAsLjYpO2FuaW1hdGlvbjp0bEFubkluIC4yOHMgZWFzZTtvdmVyZmxvdzpoaWRkZW47cG9zaXRpb246cmVsYXRpdmV9JywgJy50bC1hbm4tY2FyZDo6YmVmb3Jle2NvbnRlbnQ6XCdcJztwb3NpdGlvbjphYnNvbHV0ZTtpbnNldDowO2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZyxyZ2JhKDI1NSwyNTUsMjU1LC4xNiksdHJhbnNwYXJlbnQgNTUlKTtwb2ludGVyLWV2ZW50czpub25lfScsICcudGwtYW5uLWljb257Zm9udC1zaXplOjQwcHg7bGluZS1oZWlnaHQ6MTttYXJnaW4tYm90dG9tOjEycHg7dGV4dC1hbGlnbjpjZW50ZXJ9JywgJy50bC1hbm4tdGl0bGV7Zm9udC1mYW1pbHk6XCdPcmJpdHJvblwnLHNhbnMtc2VyaWY7Zm9udC13ZWlnaHQ6ODAwO2ZvbnQtc2l6ZToxNXB4O2xldHRlci1zcGFjaW5nOi40cHg7dGV4dC1hbGlnbjpjZW50ZXI7bWFyZ2luLWJvdHRvbToxMnB4fScsICcudGwtYW5uLW1zZ3tmb250LXNpemU6MTMuNXB4O2xpbmUtaGVpZ2h0OjEuNztjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LC45Mik7d2hpdGUtc3BhY2U6cHJlLXdyYXA7d29yZC1icmVhazpicmVhay13b3JkO3RleHQtYWxpZ246Y2VudGVyO21heC1oZWlnaHQ6NDZ2aDtvdmVyZmxvdzphdXRvfScsICcudGwtYW5uLWZvb3R7bWFyZ2luLXRvcDoxOHB4O2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyfScsICcudGwtYW5uLWJ0bntib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxMHB4IDMwcHg7Zm9udC1mYW1pbHk6XCdPcmJpdHJvblwnLHNhbnMtc2VyaWY7Zm9udC13ZWlnaHQ6ODAwO2ZvbnQtc2l6ZToxMnB4O2NvbG9yOiMwYjEyMjA7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDhweCAyNHB4IHJnYmEoMCwwLDAsLjM1KX0nLCAnLnRsLWFubi10YWd7cG9zaXRpb246YWJzb2x1dGU7dG9wOjEycHg7cmlnaHQ6MTRweDtmb250LXNpemU6OXB4O2xldHRlci1zcGFjaW5nOjEuNXB4O29wYWNpdHk6Ljc7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlfScgXS5qb2luKCdcbicpOwogICAgZG9jdW1lbnQuaGVhZC5hcHBlbmRDaGlsZChzdCk7CiAgfQogIGZ1bmN0aW9uIF9zaG93QW5ub3VuY2UoYW5uKSB7CiAgICB0cnkgewogICAgICBpZiAoIWFubiB8fCAhYW5uLm1lc3NhZ2UpIHsKICAgICAgICB2YXIgZ29uZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYW5ub3VuY2Vfb3ZlcmxheScpOwogICAgICAgIGlmIChnb25lKSBnb25lLnJlbW92ZSgpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICB2YXIgX2FubktleSA9ICdfdGxfYW5uX3NlZW5fdHMnOwogICAgICB2YXIgX3NlZW4gPSAwOwogICAgICB0cnkgewogICAgICAgIF9zZWVuID0gcGFyc2VJbnQobG9jYWxTdG9yYWdlLmdldEl0ZW0oX2FubktleSkgfHwgJzAnLCAxMCkgfHwgMDsKICAgICAgfSBjYXRjaCAoX2UwKSB7fQogICAgICB2YXIgX2FublRzID0gYW5uLnRzIHx8IDA7CiAgICAgIGlmIChfYW5uVHMgJiYgX2FublRzIDw9IF9zZWVuKSByZXR1cm47CiAgICAgIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCk7CiAgICAgIGNvbnN0IG9sZCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYW5ub3VuY2Vfb3ZlcmxheScpOwogICAgICBpZiAob2xkKSBvbGQucmVtb3ZlKCk7CiAgICAgIGNvbnN0IGxldmVsID0gYW5uLmxldmVsIHx8ICdpbmZvJzsKICAgICAgY29uc3QgbWV0YSA9IHsKICAgICAgICBpbmZvOiB7CiAgICAgICAgICBpY29uOiAn4oS577iPJywKICAgICAgICAgIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvJywKICAgICAgICAgIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0ZmFjZmUgMCUsIzAwZjJmZSAxMDAlKScsCiAgICAgICAgICBidG46ICfEkMOjIGhp4buDdScKICAgICAgICB9LAogICAgICAgIHdhcm46IHsKICAgICAgICAgIGljb246ICfimqDvuI8nLAogICAgICAgICAgdGl0bGU6IGFubi50aXRsZSB8fCAnQ+G6o25oIGLDoW8nLAogICAgICAgICAgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y2ZDM2NSAwJSwjZmRhMDg1IDEwMCUpJywKICAgICAgICAgIGJ0bjogJ8SQw6MgaGnhu4N1JwogICAgICAgIH0sCiAgICAgICAgZXJyb3I6IHsKICAgICAgICAgIGljb246ICfim5QnLAogICAgICAgICAgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8gaOG7hyB0aOG7kW5nJywKICAgICAgICAgIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmNTU3NmMgMCUsI2YwOTNmYiAxMDAlKScsCiAgICAgICAgICBidG46ICfEkMOjIGhp4buDdScKICAgICAgICB9LAogICAgICAgIGJsb2NrZWQ6IHsKICAgICAgICAgIGljb246ICfwn5qrJywKICAgICAgICAgIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvIGNo4bq3bicsCiAgICAgICAgICBncmFkOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMmIyZDQyIDAlLCMxMTEzMWYgMTAwJSknLAogICAgICAgICAgYnRuOiBudWxsCiAgICAgICAgfQogICAgICB9W2xldmVsXSB8fCB7CiAgICAgICAgaWNvbjogJ+KEue+4jycsCiAgICAgICAgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8nLAogICAgICAgIGdyYWQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0ZmFjZmUsIzAwZjJmZSknLAogICAgICAgIGJ0bjogJ8SQw6MgaGnhu4N1JwogICAgICB9OwogICAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIG92ZXJsYXkuaWQgPSAnX3RsX2Fubm91bmNlX292ZXJsYXknOwogICAgICBjb25zdCBjYXJkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGNhcmQuY2xhc3NOYW1lID0gJ3RsLWFubi1jYXJkJzsKICAgICAgY2FyZC5zdHlsZS5iYWNrZ3JvdW5kID0gbWV0YS5ncmFkOwogICAgICBjb25zdCB0YWcgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgdGFnLmNsYXNzTmFtZSA9ICd0bC1hbm4tdGFnJzsKICAgICAgdGFnLnRleHRDb250ZW50ID0gJ1NlcnZlciB0aMO0bmcgYsOhbyc7CiAgICAgIGNvbnN0IGljb24gPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgaWNvbi5jbGFzc05hbWUgPSAndGwtYW5uLWljb24nOwogICAgICBpY29uLnRleHRDb250ZW50ID0gbWV0YS5pY29uOwogICAgICBjb25zdCB0aXRsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICB0aXRsZS5jbGFzc05hbWUgPSAndGwtYW5uLXRpdGxlJzsKICAgICAgdGl0bGUudGV4dENvbnRlbnQgPSBtZXRhLnRpdGxlOwogICAgICBjb25zdCBtc2cgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgbXNnLmNsYXNzTmFtZSA9ICd0bC1hbm4tbXNnJzsKICAgICAgbXNnLnRleHRDb250ZW50ID0gU3RyaW5nKGFubi5tZXNzYWdlIHx8ICcnKTsKICAgICAgY2FyZC5hcHBlbmRDaGlsZCh0YWcpOwogICAgICBjYXJkLmFwcGVuZENoaWxkKGljb24pOwogICAgICBjYXJkLmFwcGVuZENoaWxkKHRpdGxlKTsKICAgICAgY2FyZC5hcHBlbmRDaGlsZChtc2cpOwogICAgICBpZiAobWV0YS5idG4pIHsKICAgICAgICBjb25zdCBmb290ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgZm9vdC5jbGFzc05hbWUgPSAndGwtYW5uLWZvb3QnOwogICAgICAgIGNvbnN0IGJ0biA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2J1dHRvbicpOwogICAgICAgIGJ0bi5jbGFzc05hbWUgPSAndGwtYW5uLWJ0bic7CiAgICAgICAgYnRuLnRleHRDb250ZW50ID0gbWV0YS5idG47CiAgICAgICAgYnRuLm9uY2xpY2sgPSBmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGxvY2FsU3RvcmFnZS5zZXRJdGVtKF9hbm5LZXksIFN0cmluZyhfYW5uVHMgfHwgRGF0ZS5ub3coKSkpOwogICAgICAgICAgfSBjYXRjaCAoX2UxKSB7fQogICAgICAgICAgb3ZlcmxheS5yZW1vdmUoKTsKICAgICAgICB9OwogICAgICAgIGZvb3QuYXBwZW5kQ2hpbGQoYnRuKTsKICAgICAgICBjYXJkLmFwcGVuZENoaWxkKGZvb3QpOwogICAgICAgIG92ZXJsYXkuYWRkRXZlbnRMaXN0ZW5lcignY2xpY2snLCAoZnVuY3Rpb24oZSkgewogICAgICAgICAgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oX2FubktleSwgU3RyaW5nKF9hbm5UcyB8fCBEYXRlLm5vdygpKSk7CiAgICAgICAgICAgIH0gY2F0Y2ggKF9lMikge30KICAgICAgICAgICAgb3ZlcmxheS5yZW1vdmUoKTsKICAgICAgICAgIH0KICAgICAgICB9KSk7CiAgICAgIH0KICAgICAgb3ZlcmxheS5hcHBlbmRDaGlsZChjYXJkKTsKICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvdmVybGF5KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGFwcGx5VGhlbWVMaXZlKG5ld1RoZW1lKSB7CiAgICBDVVJSRU5UX1RIRU1FID0gbmV3VGhlbWU7CiAgICBsb2NhbFN0b3JhZ2Uuc2V0SXRlbShMU19USEVNRSwgbmV3VGhlbWUpOwogICAgY29uc3QgdWlTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC11aS1zdHlsZScpOwogICAgaWYgKHVpU3R5bGUpIHVpU3R5bGUudGV4dENvbnRlbnQgPSBnZXRNYWluVUlTdHlsZXMoKTsKICAgIGNvbnN0IGxvY2tTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2NrLXN0eWxlJyk7CiAgICBpZiAobG9ja1N0eWxlKSBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJyk7CiAgICBpZiAobXMpIG1zLnJlbW92ZSgpOwogICAgY29uc3QgZmIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGlmIChmYikgewogICAgICBmYi5zdHlsZS5hbmltYXRpb24gPSAnbm9uZSc7CiAgICAgIHZvaWQgZmIub2Zmc2V0V2lkdGg7CiAgICAgIGZiLnN0eWxlLmFuaW1hdGlvbiA9ICcnOwogICAgfQogICAgY29uc3QgbG9ja1BhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNvbm4tcGFuZWwnKTsKICAgIGlmIChsb2NrUGFuZWwpIHsKICAgICAgY29uc3QgZXhpc3RGeCA9IGxvY2tQYW5lbC5xdWVyeVNlbGVjdG9yKCcjdGwtY29ubi1meC1iYXIsI3RsLWNvbm4tZngtcGV0YWxzJyk7CiAgICAgIGlmIChleGlzdEZ4KSBleGlzdEZ4LnJlbW92ZSgpOwogICAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKTsKICAgICAgaWYgKHRjLnBhbmVsRXh0cmEpIHsKICAgICAgICBjb25zdCB0bXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICB0bXAuaW5uZXJIVE1MID0gdGMucGFuZWxFeHRyYTsKICAgICAgICBsb2NrUGFuZWwuaW5zZXJ0QmVmb3JlKHRtcC5maXJzdEVsZW1lbnRDaGlsZCwgbG9ja1BhbmVsLmZpcnN0Q2hpbGQpOwogICAgICB9CiAgICB9CiAgfQogIGxldCBfc2VjU2Vzc2lvbiA9IHsKICAgIHRva2VuOiBudWxsLAogICAgZXhwOiAwLAogICAgZnBIYXNoOiBudWxsLAogICAgc2VxOiAxCiAgfTsKICBsZXQgX2FwaVByZWZpeENhY2hlID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdEZhaWwgPSAwOwogIGNvbnN0IF9FTkNfUEZYID0gJ19FNV8nOwogIGZ1bmN0aW9uIF9sc1hvcih2YWx1ZSkgewogICAgaWYgKCF2YWx1ZSkgcmV0dXJuICcnOwogICAgdHJ5IHsKICAgICAgY29uc3QgayA9IGdldEhXSUQoKSArIEFQSV9TRUNSRVQuc2xpY2UoMCwgMTApOwogICAgICBsZXQgciA9ICcnOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHZhbHVlLmxlbmd0aDsgaSsrKSByICs9IFN0cmluZy5mcm9tQ2hhckNvZGUodmFsdWUuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIF9FTkNfUEZYICsgYnRvYSh1bmVzY2FwZShlbmNvZGVVUklDb21wb25lbnQocikpKTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIHZhbHVlOwogICAgfQogIH0KICBmdW5jdGlvbiBfbHNVbnhvcihlbmNvZGVkKSB7CiAgICBpZiAoIWVuY29kZWQpIHJldHVybiBudWxsOwogICAgaWYgKCFlbmNvZGVkLnN0YXJ0c1dpdGgoX0VOQ19QRlgpKSByZXR1cm4gZW5jb2RlZDsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHYgPSBkZWNvZGVVUklDb21wb25lbnQoZXNjYXBlKGF0b2IoZW5jb2RlZC5zbGljZShfRU5DX1BGWC5sZW5ndGgpKSkpOwogICAgICBjb25zdCBrID0gZ2V0SFdJRCgpICsgQVBJX1NFQ1JFVC5zbGljZSgwLCAxMCk7CiAgICAgIGxldCByID0gJyc7CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgdi5sZW5ndGg7IGkrKykgciArPSBTdHJpbmcuZnJvbUNoYXJDb2RlKHYuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIHI7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiBlbmNvZGVkOwogICAgfQogIH0KICBjb25zdCBfc0xTID0gewogICAgZ2V0OiBrZXkgPT4gewogICAgICB0cnkgewogICAgICAgIHJldHVybiBfbHNVbnhvcihsb2NhbFN0b3JhZ2UuZ2V0SXRlbShrZXkpKTsKICAgICAgfSBjYXRjaCAoXykgewogICAgICAgIHJldHVybiBudWxsOwogICAgICB9CiAgICB9LAogICAgc2V0OiAoa2V5LCB2KSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oa2V5LCB2ID8gX2xzWG9yKHYpIDogJycpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwKICAgIGRlbDoga2V5ID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShrZXkpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfQogIH07CiAgYXN5bmMgZnVuY3Rpb24gX2VuY3J5cHRQYXlsb2FkKGRhdGEsIGhpbnQpIHsKICAgIGNvbnN0IGVuYyA9IG5ldyBUZXh0RW5jb2RlciwgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGl2ID0gYy5nZXRSYW5kb21WYWx1ZXMobmV3IFVpbnQ4QXJyYXkoMTIpKTsKICAgIGNvbnN0IHRzID0gTWF0aC5mbG9vcihEYXRlLm5vdygpIC8gMWUzKTsKICAgIGNvbnN0IG5vbmNlID0gQXJyYXkuZnJvbShjLmdldFJhbmRvbVZhbHVlcyhuZXcgVWludDhBcnJheSg4KSksIChiID0+IGIudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJykpKS5qb2luKCcnKTsKICAgIGNvbnN0IHJhd0tleSA9IGVuYy5lbmNvZGUoQVBJX1NFQ1JFVCArIChoaW50IHx8ICcnKSArICh0cyA+Pj4gNykudG9TdHJpbmcoMTYpKTsKICAgIGNvbnN0IGJhc2VLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIHJhd0tleSwgJ1BCS0RGMicsIGZhbHNlLCBbICdkZXJpdmVCaXRzJyBdKTsKICAgIGNvbnN0IGJpdHMgPSBhd2FpdCBjLnN1YnRsZS5kZXJpdmVCaXRzKHsKICAgICAgbmFtZTogJ1BCS0RGMicsCiAgICAgIHNhbHQ6IGVuYy5lbmNvZGUoJ3RsNXJlcScgKyBub25jZSksCiAgICAgIGl0ZXJhdGlvbnM6IDEyMDAsCiAgICAgIGhhc2g6ICdTSEEtMjU2JwogICAgfSwgYmFzZUtleSwgMjU2KTsKICAgIGNvbnN0IGFlc0tleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgYml0cywgewogICAgICBuYW1lOiAnQUVTLUdDTScKICAgIH0sIGZhbHNlLCBbICdlbmNyeXB0JyBdKTsKICAgIGNvbnN0IGN0ID0gbmV3IFVpbnQ4QXJyYXkoYXdhaXQgYy5zdWJ0bGUuZW5jcnlwdCh7CiAgICAgIG5hbWU6ICdBRVMtR0NNJywKICAgICAgaXYKICAgIH0sIGFlc0tleSwgZW5jLmVuY29kZShKU09OLnN0cmluZ2lmeShkYXRhKSkpKTsKICAgIGNvbnN0IGI2NCA9IGEgPT4gYnRvYShTdHJpbmcuZnJvbUNoYXJDb2RlKC4uLmEpKTsKICAgIHJldHVybiB7CiAgICAgIF9lOiA1LAogICAgICBpdjogYjY0KGl2KSwKICAgICAgZDogYjY0KGN0LnNsaWNlKDAsIC0xNikpLAogICAgICB0OiBiNjQoY3Quc2xpY2UoLTE2KSksCiAgICAgIHRzLAogICAgICBuOiBub25jZQogICAgfTsKICB9CiAgbGV0IF9ndWFyZEFjdGl2ZSA9IGZhbHNlOwogIGxldCBfZ3VhcmRUaW1lciA9IG51bGw7CiAgbGV0IF9ndWFyZEJDID0gbnVsbDsKICBsZXQgX3ByZVNjYW5Ib29rID0gbnVsbDsKICBsZXQgX2hvb2tTdHJpa2UgPSAwOwogIGNvbnN0IF9HVUFSRF9TVEFSVF9UUyA9IERhdGUubm93KCk7CiAgY29uc3QgX0dVQVJEX0xTID0gWyAnX3RsX2Nvbm5fa2V5JywgJ190bF9jb25uX3R5cGUnLCAnX3RsX2Nvbm5fZXhwJywgJ190aWVwX3RoZW1lJywgJ190bF9od2lkJywgJ190bF9ndWFyZF90cycgXTsKICBjb25zdCBfR1VBUkRfVUkgPSBbICd0bC1jb25uLW92ZXJsYXknLCAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICd0aWVwLW1vZGFsLXN0eWxlJywgJ3RpZXAtbW9kYWwtb3ZlcmxheScgXTsKICBmdW5jdGlvbiBfc2hvd0d1YXJkV2FybmluZyhyZWFzb24pIHt9CiAgZnVuY3Rpb24gX3NlbGZEZXN0cnVjdChyZWFzb24pIHt9CiAgbGV0IF9iYW5TdGF0ZSA9IHsKICAgIGFjdGl2ZTogZmFsc2UsCiAgICB0aW1lcjogbnVsbCwKICAgIHJlYXNvbjogJycKICB9OwogIGZ1bmN0aW9uIF9zaG93QmFuU2NyZWVuKHJlYXNvbikgewogICAgY29uc3QgcmVuZGVyID0gKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGV4ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fb3ZlcmxheScpOwogICAgICAgIGlmIChleCkgZXgucmVtb3ZlKCk7CiAgICAgICAgY29uc3QgbyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIG8uaWQgPSAnX3RsX2Jhbl9vdmVybGF5JzsKICAgICAgICBvLnN0eWxlLmNzc1RleHQgPSAncG9zaXRpb246Zml4ZWQhaW1wb3J0YW50O3RvcDowIWltcG9ydGFudDtsZWZ0OjAhaW1wb3J0YW50O3dpZHRoOjEwMHZ3IWltcG9ydGFudDtoZWlnaHQ6MTAwdmghaW1wb3J0YW50O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjk2KSFpbXBvcnRhbnQ7ei1pbmRleDoyMTQ3NDgzNjQ3IWltcG9ydGFudDtkaXNwbGF5OmZsZXghaW1wb3J0YW50O2FsaWduLWl0ZW1zOmNlbnRlciFpbXBvcnRhbnQ7anVzdGlmeS1jb250ZW50OmNlbnRlciFpbXBvcnRhbnQ7Zm9udC1mYW1pbHk6bW9ub3NwYWNlIWltcG9ydGFudDsnOwogICAgICAgIG8uaW5uZXJIVE1MID0gJzxkaXYgc3R5bGU9ImJhY2tncm91bmQ6IzBkMGQwZDtib3JkZXI6MnB4IHNvbGlkICNlZjIzM2M7Ym9yZGVyLXJhZGl1czoxNnB4O3BhZGRpbmc6MzZweCAzMnB4O21heC13aWR0aDo0MzBweDt0ZXh0LWFsaWduOmNlbnRlcjtib3gtc2hhZG93OjAgMCA4MHB4IHJnYmEoMjM5LDM1LDYwLDAuNiksMCAwIDE2MHB4IHJnYmEoMjM5LDM1LDYwLDAuMTUpOyI+JyArICc8ZGl2IHN0eWxlPSJmb250LXNpemU6NTJweDttYXJnaW4tYm90dG9tOjE0cHg7Ij7wn5qoPC9kaXY+JyArICc8c3R5bGU+QGtleWZyYW1lcyBfdGxCbGlua3s1MCV7b3BhY2l0eTowfX0jX3RsX2Jhbl9vdmVybGF5IC5nbGl0Y2h7YW5pbWF0aW9uOl90bEJsaW5rIDAuNzVzIHN0ZXAtZW5kIGluZmluaXRlO308L3N0eWxlPicgKyAnPGRpdiBjbGFzcz0iZ2xpdGNoIiBzdHlsZT0iZm9udC1mYW1pbHk6XCdDb3VyaWVyIE5ld1wnLG1vbm9zcGFjZTtmb250LXNpemU6MTZweDtmb250LXdlaWdodDo5MDA7Y29sb3I6I2VmMjMzYzt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6M3B4O21hcmdpbi1ib3R0b206MTRweDsiPuKaoCBUaGnhur90IGLhu4sgLyBJUCDEkcOjIGLhu4sga2hvw6E8L2Rpdj4nICsgJzxkaXYgc3R5bGU9ImNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43OCk7Zm9udC1zaXplOjEyLjVweDtsaW5lLWhlaWdodDoxLjk7bWFyZ2luLWJvdHRvbToxNHB4OyI+JyArIChyZWFzb24gfHwgJ1Bow6F0IGhp4buHbiBtw7RpIHRyxrDhu51uZyBraMO0bmcgaOG7o3AgbOG7hy4nKSArICc8YnI+TGnDqm4gaOG7hyBhZG1pbiDEkeG7gyDEkcaw4bujYyBt4bufIGtob8OhLjwvZGl2PicgKyAnPGRpdiBpZD0iX3RsX2Jhbl9zdGF0dXMiIHN0eWxlPSJjb2xvcjojZmZjMTA3O2ZvbnQtc2l6ZToxMS41cHg7bGluZS1oZWlnaHQ6MS44OyI+8J+UhCDEkGFuZyBraeG7g20gdHJhIG3hu5dpIDE1IGdpw6J5Li4uPGJyPkNo4buJIGtoaSA8YiBzdHlsZT0iY29sb3I6IzAwZTY3NjsiPmFkbWluIG3hu58ga2hvw6EgdHJvbmcgcGFuZWwgc2VydmVyPC9iPiBy4buTaSBGNSB0cmFuZyBt4bubaSBkw7luZyBs4bqhaSDEkcaw4bujYy48L2Rpdj4nICsgJzxkaXYgc3R5bGU9ImNvbG9yOnJnYmEoMjM5LDM1LDYwLDAuNDUpO2ZvbnQtc2l6ZTo5cHg7bGV0dGVyLXNwYWNpbmc6MnB4O2ZvbnQtZmFtaWx5OlwnQ291cmllciBOZXdcJyxtb25vc3BhY2U7bWFyZ2luLXRvcDoxNnB4OyI+VEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gQkFOIExPQ0sgdjcuMCAoQ0jhu4ggQURNSU4gTeG7nik8L2Rpdj4nICsgJzwvZGl2Pic7CiAgICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH07CiAgICBpZiAoZG9jdW1lbnQuYm9keSkgcmVuZGVyKCk7IGVsc2UgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsIHJlbmRlcik7CiAgfQogIGZ1bmN0aW9uIF9wdXJnZUNsaWVudFN0YXRlKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qga2lsbCA9IFtdOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IGxvY2FsU3RvcmFnZS5sZW5ndGg7IGkrKykgewogICAgICAgIGNvbnN0IGsgPSBsb2NhbFN0b3JhZ2Uua2V5KGkpOwogICAgICAgIGlmIChrICYmIChrLmluZGV4T2YoJ190bF8nKSA9PT0gMCB8fCBrLmluZGV4T2YoJ190aWVwXycpID09PSAwKSkga2lsbC5wdXNoKGspOwogICAgICB9CiAgICAgIGtpbGwuZm9yRWFjaCgoayA9PiB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKGspOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0pKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBbICd0bC1wYW5lbCcsICd0bC1mbG9hdEJ0bicsICd0bC1jb25uLW92ZXJsYXknLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICdfdGxfYmFuX292ZXJsYXknLCAndGllcC1tb2RhbC1vdmVybGF5JywgJ3RpZXAtbW9kYWwtc3R5bGUnIF0uZm9yRWFjaCgoaWQgPT4gewogICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwogICAgICAgIGlmIChlbCkgZWwucmVtb3ZlKCk7CiAgICAgIH0pKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICAgIHR5cGU6IG51bGwsCiAgICAgICAgZXhwaXJlc19hdDogbnVsbAogICAgICB9OwogICAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgICB0b2tlbjogbnVsbCwKICAgICAgICBleHA6IDAsCiAgICAgICAgZnBIYXNoOiBudWxsLAogICAgICAgIHNlcTogMQogICAgICB9OwogICAgICBDVVJSRU5UX0RFVklDRSA9ICcnOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2JhblBvbGxPbmNlKCkgewogICAgKGFzeW5jICgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvbG9jay1zdGF0dXMnLCB7CiAgICAgICAgICBod2lkOiBnZXRIV0lEKCkKICAgICAgICB9KTsKICAgICAgICBfc2hvd0Fubm91bmNlKHIgJiYgci5hbm5vdW5jZSk7CiAgICAgICAgaWYgKHIgJiYgKHIucmV2b2tlZCB8fCByLmJhbm5lZCkpIHsKICAgICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYmFuX3N0YXR1cycpOwogICAgICAgICAgaWYgKGVsKSBlbC5pbm5lckhUTUwgPSAn8J+UhCBUaGnhur90IGLhu4svSVAgxJFhbmcgYuG7iyBraG/DoSDigJQgPGI+Y2jhu4kgYWRtaW4gbeG7nyBraG/DoSB0cm9uZyBwYW5lbCBzZXJ2ZXI8L2I+IG3hu5tpIGTDuW5nIGzhuqFpIMSRxrDhu6NjLic7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGlmIChyICYmIHIubG9ja2VkID09PSBmYWxzZSAmJiAhci5iYW5uZWQgJiYgIXIucmV2b2tlZCkgewogICAgICAgICAgX2V4aXRCYW5Nb2RlKCk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGNvbnN0IGVsMiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGxfYmFuX3N0YXR1cycpOwogICAgICAgIGlmIChlbDIpIGVsMi5pbm5lckhUTUwgPSAn8J+UhCBW4bqrbiDEkWFuZyBjaOG7nSBhZG1pbiBt4bufIGtob8OhLi4uICh04buxIGtp4buDbSB0cmEgbOG6oWkgc2F1IDE1IGdpw6J5KSc7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9KSgpOwogIH0KICBmdW5jdGlvbiBfZW50ZXJCYW5Nb2RlKHJlYXNvbikgewogICAgaWYgKF9iYW5TdGF0ZS5hY3RpdmUpIHJldHVybjsKICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSB0cnVlOwogICAgX2JhblN0YXRlLnJlYXNvbiA9IHJlYXNvbiB8fCAnJzsKICAgIHRyeSB7CiAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgaWYgKF9oZWFydGJlYXRUaW1lcikgewogICAgICAgIGNsZWFySW50ZXJ2YWwoX2hlYXJ0YmVhdFRpbWVyKTsKICAgICAgICBfaGVhcnRiZWF0VGltZXIgPSBudWxsOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgaWYgKF9ndWFyZFRpbWVyKSB7CiAgICAgICAgY2xlYXJJbnRlcnZhbChfZ3VhcmRUaW1lcik7CiAgICAgICAgX2d1YXJkVGltZXIgPSBudWxsOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgaWYgKF9ndWFyZEJDKSB7CiAgICAgICAgX2d1YXJkQkMuY2xvc2UoKTsKICAgICAgICBfZ3VhcmRCQyA9IG51bGw7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBbICd0bC1wYW5lbCcsICd0bC1mbG9hdEJ0bicsICd0bC1jb25uLW92ZXJsYXknLCAndGllcC1tb2RhbC1vdmVybGF5JyBdLmZvckVhY2goKGlkID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSkpOwogICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgS0VZX1NUQVRVUyA9IHsKICAgICAgdmFsaWQ6IGZhbHNlLAogICAgICB0eXBlOiBudWxsLAogICAgICBleHBpcmVzX2F0OiBudWxsCiAgICB9OwogICAgdHJ5IHsKICAgICAgX3NlY1Nlc3Npb24gPSB7CiAgICAgICAgdG9rZW46IG51bGwsCiAgICAgICAgZXhwOiAwLAogICAgICAgIGZwSGFzaDogbnVsbCwKICAgICAgICBzZXE6IDEKICAgICAgfTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBfc2hvd0JhblNjcmVlbihyZWFzb24pOwogICAgX2JhblN0YXRlLnRpbWVyID0gc2V0SW50ZXJ2YWwoX2JhblBvbGxPbmNlLCAxNWUzKTsKICAgIHNldFRpbWVvdXQoX2JhblBvbGxPbmNlLCA1ZTMpOwogIH0KICBmdW5jdGlvbiBfZXhpdEJhbk1vZGUoKSB7CiAgICBpZiAoIV9iYW5TdGF0ZS5hY3RpdmUpIHJldHVybjsKICAgIF9iYW5TdGF0ZS5hY3RpdmUgPSBmYWxzZTsKICAgIHRyeSB7CiAgICAgIGlmIChfYmFuU3RhdGUudGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9iYW5TdGF0ZS50aW1lcik7CiAgICAgICAgX2JhblN0YXRlLnRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fb3ZlcmxheScpOwogICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgfSBjYXRjaCAoXykge30KICAgIHNldFRpbWVvdXQoKCgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICB3aW5kb3cubG9jYXRpb24ucmVsb2FkKCk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9KSwgODAwKTsKICB9CiAgbGV0IF9yZW1vdGVMb2NrU3RhdGUgPSB7CiAgICBhY3RpdmU6IGZhbHNlLAogICAgdGltZXI6IG51bGwsCiAgICByZWFzb246ICcnLAogICAgcmVwb3J0ZWQ6IGZhbHNlCiAgfTsKICBmdW5jdGlvbiBfcmxTZW5kUmVwb3J0KHJlYXNvbikge30KICBmdW5jdGlvbiBfc2hvd1JlbW90ZUxvY2tTY3JlZW4ocmVhc29uKSB7fQogIGZ1bmN0aW9uIF9yZW1vdGVMb2NrUG9sbE9uY2UoKSB7fQogIGZ1bmN0aW9uIF9lbnRlclJlbW90ZUxvY2socmVhc29uKSB7fQogIGZ1bmN0aW9uIF9leGl0UmVtb3RlTG9jaygpIHt9CiAgZnVuY3Rpb24gX2RldGVjdEhvb2tOb3coKSB7CiAgICByZXR1cm4gbnVsbDsKICB9CiAgZnVuY3Rpb24gX2RldnRvb2xzT3BlbigpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiB3aW5kb3cub3V0ZXJXaWR0aCAtIHdpbmRvdy5pbm5lcldpZHRoID4gMTYwIHx8IHdpbmRvdy5vdXRlckhlaWdodCAtIHdpbmRvdy5pbm5lckhlaWdodCA+IDIwMDsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIGZhbHNlOwogICAgfQogIH0KICBfcHJlU2Nhbkhvb2sgPSBudWxsOwogIGZ1bmN0aW9uIF9pbml0R3VhcmRCQygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNoTmFtZSA9ICdfdGx0Z18nICsgQVBJX1NFQ1JFVC5zbGljZSgwLCA4KTsKICAgICAgX2d1YXJkQkMgPSBuZXcgQnJvYWRjYXN0Q2hhbm5lbChjaE5hbWUpOwogICAgICBfZ3VhcmRCQy5vbm1lc3NhZ2UgPSBldnQgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoZXZ0ICYmIGV2dC5kYXRhICYmIGV2dC5kYXRhLnQgPT09ICdUTF9IQicpIHt9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfTsKICAgICAgc2V0VGltZW91dCgoKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoX2d1YXJkQkMpIF9ndWFyZEJDLnBvc3RNZXNzYWdlKHsKICAgICAgICAgICAgdDogJ1RMX0hCJywKICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgIH0pOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0pLCA3MDApOwogICAgICBzZXRJbnRlcnZhbCgoKCkgPT4gewogICAgICAgIHRyeSB7CiAgICAgICAgICBpZiAoX2d1YXJkQkMpIF9ndWFyZEJDLnBvc3RNZXNzYWdlKHsKICAgICAgICAgICAgdDogJ1RMX0hCJywKICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgIH0pOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0pLCAxNWUzKTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgX2luaXRHdWFyZExTKCk7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9pbml0R3VhcmRMUygpIHsKICAgIGNvbnN0IFRTX0tFWSA9ICdfdGxfZ3VhcmRfdHMnOwogICAgY29uc3Qgbm93ID0gRGF0ZS5ub3coKTsKICAgIGNvbnN0IHByZXYgPSBwYXJzZUludChsb2NhbFN0b3JhZ2UuZ2V0SXRlbShUU19LRVkpIHx8ICcwJyk7CiAgICBsb2NhbFN0b3JhZ2Uuc2V0SXRlbShUU19LRVksIG5vdy50b1N0cmluZygpKTsKICAgIHNldEludGVydmFsKCgoKSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oVFNfS0VZLCBEYXRlLm5vdygpLnRvU3RyaW5nKCkpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSksIDI1MDApOwogIH0KICBmdW5jdGlvbiBfc3RhcnRQZXJpb2RpY1NjYW4oKSB7fQogIGZ1bmN0aW9uIF9pbml0R3VhcmQoKSB7fQogIGZ1bmN0aW9uIF9jcnlwdG9PYmooKSB7CiAgICByZXR1cm4gdHlwZW9mIGNyeXB0byAhPT0gJ3VuZGVmaW5lZCcgPyBjcnlwdG8gOiB3aW5kb3cuY3J5cHRvOwogIH0KICBmdW5jdGlvbiBfanNTaGEyNTZCeXRlcyhtc2cpIHsKICAgIGZ1bmN0aW9uIHJvdHIobiwgeCkgewogICAgICByZXR1cm4geCA+Pj4gbiB8IHggPDwgMzIgLSBuOwogICAgfQogICAgdmFyIEsgPSBbIDExMTYzNTI0MDgsIDE4OTk0NDc0NDEsIDMwNDkzMjM0NzEsIDM5MjEwMDk1NzMsIDk2MTk4NzE2MywgMTUwODk3MDk5MywgMjQ1MzYzNTc0OCwgMjg3MDc2MzIyMSwgMzYyNDM4MTA4MCwgMzEwNTk4NDAxLCA2MDcyMjUyNzgsIDE0MjY4ODE5ODcsIDE5MjUwNzgzODgsIDIxNjIwNzgyMDYsIDI2MTQ4ODgxMDMsIDMyNDgyMjI1ODAsIDM4MzUzOTA0MDEsIDQwMjIyMjQ3NzQsIDI2NDM0NzA3OCwgNjA0ODA3NjI4LCA3NzAyNTU5ODMsIDEyNDkxNTAxMjIsIDE1NTUwODE2OTIsIDE5OTYwNjQ5ODYsIDI1NTQyMjA4ODIsIDI4MjE4MzQzNDksIDI5NTI5OTY4MDgsIDMyMTAzMTM2NzEsIDMzMzY1NzE4OTEsIDM1ODQ1Mjg3MTEsIDExMzkyNjk5MywgMzM4MjQxODk1LCA2NjYzMDcyMDUsIDc3MzUyOTkxMiwgMTI5NDc1NzM3MiwgMTM5NjE4MjI5MSwgMTY5NTE4MzcwMCwgMTk4NjY2MTA1MSwgMjE3NzAyNjM1MCwgMjQ1Njk1NjAzNywgMjczMDQ4NTkyMSwgMjgyMDMwMjQxMSwgMzI1OTczMDgwMCwgMzM0NTc2NDc3MSwgMzUxNjA2NTgxNywgMzYwMDM1MjgwNCwgNDA5NDU3MTkwOSwgMjc1NDIzMzQ0LCA0MzAyMjc3MzQsIDUwNjk0ODYxNiwgNjU5MDYwNTU2LCA4ODM5OTc4NzcsIDk1ODEzOTU3MSwgMTMyMjgyMjIxOCwgMTUzNzAwMjA2MywgMTc0Nzg3Mzc3OSwgMTk1NTU2MjIyMiwgMjAyNDEwNDgxNSwgMjIyNzczMDQ1MiwgMjM2MTg1MjQyNCwgMjQyODQzNjQ3NCwgMjc1NjczNDE4NywgMzIwNDAzMTQ3OSwgMzMyOTMyNTI5OCBdOwogICAgdmFyIGJ5dGVzID0gQXJyYXkuZnJvbSh0eXBlb2YgbXNnID09PSAnc3RyaW5nJyA/IChuZXcgVGV4dEVuY29kZXIpLmVuY29kZShtc2cpIDogQXJyYXkuaXNBcnJheShtc2cpID8gbXNnIDogW10pOwogICAgdmFyIGJpdExlbiA9IGJ5dGVzLmxlbmd0aCAqIDg7CiAgICBieXRlcyA9IGJ5dGVzLnNsaWNlKCk7CiAgICBieXRlcy5wdXNoKDEyOCk7CiAgICB3aGlsZSAoYnl0ZXMubGVuZ3RoICUgNjQgIT09IDU2KSBieXRlcy5wdXNoKDApOwogICAgZm9yICh2YXIgaSA9IDc7IGkgPj0gMDsgaS0tKSBieXRlcy5wdXNoKGJpdExlbiA+Pj4gaSAqIDggJiAyNTUpOwogICAgdmFyIEggPSBbIDE3NzkwMzM3MDMsIDMxNDQxMzQyNzcsIDEwMTM5MDQyNDIsIDI3NzM0ODA3NjIsIDEzNTk4OTMxMTksIDI2MDA4MjI5MjQsIDUyODczNDYzNSwgMTU0MTQ1OTIyNSBdOwogICAgZm9yICh2YXIgYmxvY2sgPSAwOyBibG9jayA8IGJ5dGVzLmxlbmd0aDsgYmxvY2sgKz0gNjQpIHsKICAgICAgdmFyIFcgPSBbXTsKICAgICAgZm9yICh2YXIgdCA9IDA7IHQgPCAxNjsgdCsrKSBXW3RdID0gKGJ5dGVzW2Jsb2NrICsgdCAqIDRdIDw8IDI0IHwgYnl0ZXNbYmxvY2sgKyB0ICogNCArIDFdIDw8IDE2IHwgYnl0ZXNbYmxvY2sgKyB0ICogNCArIDJdIDw8IDggfCBieXRlc1tibG9jayArIHQgKiA0ICsgM10pID4+PiAwOwogICAgICBmb3IgKHQgPSAxNjsgdCA8IDY0OyB0KyspIHsKICAgICAgICB2YXIgczAgPSByb3RyKDcsIFdbdCAtIDE1XSkgXiByb3RyKDE4LCBXW3QgLSAxNV0pIF4gV1t0IC0gMTVdID4+PiAzOwogICAgICAgIHZhciBzMSA9IHJvdHIoMTcsIFdbdCAtIDJdKSBeIHJvdHIoMTksIFdbdCAtIDJdKSBeIFdbdCAtIDJdID4+PiAxMDsKICAgICAgICBXW3RdID0gV1t0IC0gMTZdICsgczAgKyBXW3QgLSA3XSArIHMxIHwgMDsKICAgICAgfQogICAgICB2YXIgYSA9IEhbMF0sIGIgPSBIWzFdLCBjID0gSFsyXSwgZCA9IEhbM10sIGUgPSBIWzRdLCBmID0gSFs1XSwgZyA9IEhbNl0sIGggPSBIWzddOwogICAgICBmb3IgKHQgPSAwOyB0IDwgNjQ7IHQrKykgewogICAgICAgIHZhciBTMSA9IHJvdHIoNiwgZSkgXiByb3RyKDExLCBlKSBeIHJvdHIoMjUsIGUpOwogICAgICAgIHZhciBjaCA9IGUgJiBmIF4gfmUgJiBnOwogICAgICAgIHZhciB0MSA9IGggKyBTMSArIGNoICsgS1t0XSArIFdbdF0gfCAwOwogICAgICAgIHZhciBTMCA9IHJvdHIoMiwgYSkgXiByb3RyKDEzLCBhKSBeIHJvdHIoMjIsIGEpOwogICAgICAgIHZhciBtYWogPSBhICYgYiBeIGEgJiBjIF4gYiAmIGM7CiAgICAgICAgdmFyIHQyID0gUzAgKyBtYWogfCAwOwogICAgICAgIGggPSBnOwogICAgICAgIGcgPSBmOwogICAgICAgIGYgPSBlOwogICAgICAgIGUgPSBkICsgdDEgfCAwOwogICAgICAgIGQgPSBjOwogICAgICAgIGMgPSBiOwogICAgICAgIGIgPSBhOwogICAgICAgIGEgPSB0MSArIHQyIHwgMDsKICAgICAgfQogICAgICBIWzBdID0gSFswXSArIGEgfCAwOwogICAgICBIWzFdID0gSFsxXSArIGIgfCAwOwogICAgICBIWzJdID0gSFsyXSArIGMgfCAwOwogICAgICBIWzNdID0gSFszXSArIGQgfCAwOwogICAgICBIWzRdID0gSFs0XSArIGUgfCAwOwogICAgICBIWzVdID0gSFs1XSArIGYgfCAwOwogICAgICBIWzZdID0gSFs2XSArIGcgfCAwOwogICAgICBIWzddID0gSFs3XSArIGggfCAwOwogICAgfQogICAgcmV0dXJuIEgubWFwKChmdW5jdGlvbih4KSB7CiAgICAgIHZhciBzID0gJyc7CiAgICAgIGZvciAodmFyIGJiID0gMDsgYmIgPCA0OyBiYisrKSBzICs9ICh4ID4+PiAyNCAtIGJiICogOCAmIDI1NSkudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJyk7CiAgICAgIHJldHVybiBzOwogICAgfSkpLmpvaW4oJycpOwogIH0KICBmdW5jdGlvbiBfanNIbWFjSGV4KGtleVN0ciwgbXNnU3RyKSB7CiAgICB2YXIgZW5jID0gbmV3IFRleHRFbmNvZGVyOwogICAgdmFyIGtleSA9IEFycmF5LmZyb20oZW5jLmVuY29kZShTdHJpbmcoa2V5U3RyIHx8ICcnKSkpOwogICAgaWYgKGtleS5sZW5ndGggPiA2NCkgewogICAgICB2YXIgaCA9IF9qc1NoYTI1NkJ5dGVzKGtleSk7CiAgICAgIGtleSA9IFtdOwogICAgICBmb3IgKHZhciBpID0gMDsgaSA8IDMyOyBpKyspIGtleS5wdXNoKHBhcnNlSW50KGguc3Vic3RyKGkgKiAyLCAyKSwgMTYpKTsKICAgIH0KICAgIHdoaWxlIChrZXkubGVuZ3RoIDwgNjQpIGtleS5wdXNoKDApOwogICAgdmFyIGlwYWQgPSBrZXkubWFwKChmdW5jdGlvbihiKSB7CiAgICAgIHJldHVybiBiIF4gNTQ7CiAgICB9KSk7CiAgICB2YXIgb3BhZCA9IGtleS5tYXAoKGZ1bmN0aW9uKGIpIHsKICAgICAgcmV0dXJuIGIgXiA5MjsKICAgIH0pKTsKICAgIHZhciBpbm5lckhleCA9IF9qc1NoYTI1NkJ5dGVzKGlwYWQuY29uY2F0KEFycmF5LmZyb20oZW5jLmVuY29kZShTdHJpbmcobXNnU3RyIHx8ICcnKSkpKSk7CiAgICB2YXIgaW5uZXJCeXRlcyA9IFtdOwogICAgZm9yICh2YXIgaiA9IDA7IGogPCAzMjsgaisrKSBpbm5lckJ5dGVzLnB1c2gocGFyc2VJbnQoaW5uZXJIZXguc3Vic3RyKGogKiAyLCAyKSwgMTYpKTsKICAgIHJldHVybiBfanNTaGEyNTZCeXRlcyhvcGFkLmNvbmNhdChpbm5lckJ5dGVzKSk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9obWFjSGV4KHNlY3JldCwgc3RyKSB7CiAgICBjb25zdCBlbmMgPSBuZXcgVGV4dEVuY29kZXIsIGMgPSBfY3J5cHRvT2JqKCk7CiAgICB0cnkgewogICAgICBpZiAoYyAmJiBjLnN1YnRsZSkgewogICAgICAgIGNvbnN0IGtleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgZW5jLmVuY29kZShzZWNyZXQpLCB7CiAgICAgICAgICBuYW1lOiAnSE1BQycsCiAgICAgICAgICBoYXNoOiAnU0hBLTI1NicKICAgICAgICB9LCBmYWxzZSwgWyAnc2lnbicgXSk7CiAgICAgICAgY29uc3Qgc2lnID0gYXdhaXQgYy5zdWJ0bGUuc2lnbignSE1BQycsIGtleSwgZW5jLmVuY29kZShzdHIpKTsKICAgICAgICByZXR1cm4gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShzaWcpKS5tYXAoKGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkpLmpvaW4oJycpOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIF9qc0htYWNIZXgoc2VjcmV0LCBzdHIpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfYXBpUHJlZml4KCkgewogICAgaWYgKCFfYXBpUHJlZml4Q2FjaGUpIF9hcGlQcmVmaXhDYWNoZSA9ICcvJyArIChhd2FpdCBfaG1hY0hleChBUElfU0VDUkVULCAnZ29kbW9kZTphcGk6cHJlZml4OnY0JykpLnNsaWNlKDAsIDEyKTsKICAgIHJldHVybiBfYXBpUHJlZml4Q2FjaGU7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9zaWduUmVxKGJvZHlTdHIsIHNlc3Npb25Ub2spIHsKICAgIGNvbnN0IGMgPSBfY3J5cHRvT2JqKCksIGVuYyA9IG5ldyBUZXh0RW5jb2RlcjsKICAgIGNvbnN0IHRzID0gTWF0aC5mbG9vcihEYXRlLm5vdygpIC8gMWUzKS50b1N0cmluZygpOwogICAgbGV0IG5vbmNlID0gJyc7CiAgICB0cnkgewogICAgICBub25jZSA9IEFycmF5LmZyb20oYy5nZXRSYW5kb21WYWx1ZXMobmV3IFVpbnQ4QXJyYXkoOCkpLCAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKSkuam9pbignJyk7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIG5vbmNlID0gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheSg4KSwgKGZ1bmN0aW9uKCkgewogICAgICAgIHJldHVybiBNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkgKiAyNTYpLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpOwogICAgICB9KSkuam9pbignJyk7CiAgICB9CiAgICBsZXQgYm9keUhhc2ggPSAnJywgc2lnbiA9ICcnLCBzdWJ0bGVPayA9IGZhbHNlOwogICAgdHJ5IHsKICAgICAgaWYgKGMgJiYgYy5zdWJ0bGUpIHsKICAgICAgICBjb25zdCBib2R5SGFzaEJ1ZiA9IGF3YWl0IGMuc3VidGxlLmRpZ2VzdCgnU0hBLTI1NicsIGVuYy5lbmNvZGUoYm9keVN0ciB8fCAnJykpOwogICAgICAgIGJvZHlIYXNoID0gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShib2R5SGFzaEJ1ZikpLm1hcCgoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKSkuam9pbignJyk7CiAgICAgICAgY29uc3QgaG1hY0tleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgZW5jLmVuY29kZShBUElfU0VDUkVUKSwgewogICAgICAgICAgbmFtZTogJ0hNQUMnLAogICAgICAgICAgaGFzaDogJ1NIQS0yNTYnCiAgICAgICAgfSwgZmFsc2UsIFsgJ3NpZ24nIF0pOwogICAgICAgIGNvbnN0IHNpZ0J1ZiA9IGF3YWl0IGMuc3VidGxlLnNpZ24oJ0hNQUMnLCBobWFjS2V5LCBlbmMuZW5jb2RlKHRzICsgJ3wnICsgbm9uY2UgKyAnfCcgKyBib2R5SGFzaCArICd8JyArIChzZXNzaW9uVG9rIHx8ICcnKSkpOwogICAgICAgIHNpZ24gPSBBcnJheS5mcm9tKG5ldyBVaW50OEFycmF5KHNpZ0J1ZikpLm1hcCgoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKSkuam9pbignJyk7CiAgICAgICAgc3VidGxlT2sgPSB0cnVlOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgaWYgKCFzdWJ0bGVPaykgewogICAgICBib2R5SGFzaCA9IF9qc1NoYTI1NkJ5dGVzKGJvZHlTdHIgfHwgJycpOwogICAgICBzaWduID0gX2pzSG1hY0hleChBUElfU0VDUkVULCB0cyArICd8JyArIG5vbmNlICsgJ3wnICsgYm9keUhhc2ggKyAnfCcgKyAoc2Vzc2lvblRvayB8fCAnJykpOwogICAgfQogICAgcmV0dXJuIHsKICAgICAgJ1gtVHMnOiB0cywKICAgICAgJ1gtTm9uY2UnOiBub25jZSwKICAgICAgJ1gtU2lnbic6IHNpZ24KICAgIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RGV2aWNlKCkgewogICAgY29uc3QgdWEgPSBuYXZpZ2F0b3IudXNlckFnZW50IHx8ICcnOwogICAgY29uc3QgaXNBbmRyb2lkID0gL2FuZHJvaWQvaS50ZXN0KHVhKTsKICAgIGNvbnN0IGlzSU9TID0gL2lwaG9uZXxpcGFkfGlwb2QvaS50ZXN0KHVhKTsKICAgIGxldCBtb2RlbCA9ICcnOwogICAgaWYgKGlzQW5kcm9pZCkgewogICAgICBjb25zdCBtID0gdWEubWF0Y2goLztccyooW147KV0rPylccytCdWlsZFwvL2kpIHx8IHVhLm1hdGNoKC9hbmRyb2lkXHMrW147KV0rO1xzKihbXjspXSspL2kpOwogICAgICBtb2RlbCA9IG0gPyBtWzFdLnRyaW0oKSA6ICcnOwogICAgfSBlbHNlIGlmIChpc0lPUykgewogICAgICBtb2RlbCA9IC9pcGFkL2kudGVzdCh1YSkgPyAnaVBhZCcgOiAvaXBvZC9pLnRlc3QodWEpID8gJ2lQb2QnIDogJ2lQaG9uZSc7CiAgICAgIGlmICgvZm9jdXMvaS50ZXN0KHVhKSkgbW9kZWwgKz0gJyAoRm9jdXMpJzsKICAgIH0KICAgIGNvbnN0IGNvbm4gPSBuYXZpZ2F0b3IuY29ubmVjdGlvbiB8fCBuYXZpZ2F0b3IubW96Q29ubmVjdGlvbiB8fCBuYXZpZ2F0b3Iud2Via2l0Q29ubmVjdGlvbjsKICAgIHJldHVybiB7CiAgICAgIG9zOiBpc0FuZHJvaWQgPyAnQW5kcm9pZCcgOiBpc0lPUyA/ICdpT1MnIDogbmF2aWdhdG9yLnBsYXRmb3JtIHx8ICdVbmtub3duJywKICAgICAgbW9kZWw6IG1vZGVsIHx8ICcnLAogICAgICBicmFuZDogJycsCiAgICAgIGlzTW9iaWxlOiBpc0FuZHJvaWQgfHwgaXNJT1MsCiAgICAgIHRvdWNoUG9pbnRzOiBuYXZpZ2F0b3IubWF4VG91Y2hQb2ludHMgfHwgMCwKICAgICAgY29yZXM6IG5hdmlnYXRvci5oYXJkd2FyZUNvbmN1cnJlbmN5IHx8IDAsCiAgICAgIG1lbW9yeTogbmF2aWdhdG9yLmRldmljZU1lbW9yeSB8fCAwLAogICAgICBzY3JlZW46IGAke3NjcmVlbi53aWR0aH14JHtzY3JlZW4uaGVpZ2h0fWAsCiAgICAgIHBpeGVsUmF0aW86IHdpbmRvdy5kZXZpY2VQaXhlbFJhdGlvIHx8IDEsCiAgICAgIGNvbm5lY3Rpb246IGNvbm4gPyBjb25uLmVmZmVjdGl2ZVR5cGUgfHwgJycgOiAnJywKICAgICAgdmVuZG9yOiBuYXZpZ2F0b3IudmVuZG9yIHx8ICcnLAogICAgICBsYW5ndWFnZTogbmF2aWdhdG9yLmxhbmd1YWdlIHx8ICcnLAogICAgICB0aW1lem9uZTogSW50bC5EYXRlVGltZUZvcm1hdCgpLnJlc29sdmVkT3B0aW9ucygpLnRpbWVab25lIHx8ICcnLAogICAgICB3ZWJkcml2ZXI6ICEhbmF2aWdhdG9yLndlYmRyaXZlcgogICAgfTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3RGUCgpIHsKICAgIHJldHVybiB7CiAgICAgIHVhOiBuYXZpZ2F0b3IudXNlckFnZW50LAogICAgICBwbGF0Zm9ybTogbmF2aWdhdG9yLnBsYXRmb3JtIHx8ICcnLAogICAgICBsYW5ndWFnZTogbmF2aWdhdG9yLmxhbmd1YWdlIHx8ICcnLAogICAgICB0aW1lem9uZTogSW50bC5EYXRlVGltZUZvcm1hdCgpLnJlc29sdmVkT3B0aW9ucygpLnRpbWVab25lIHx8ICcnLAogICAgICB3ZWJkcml2ZXI6ICEhbmF2aWdhdG9yLndlYmRyaXZlciwKICAgICAgaGFyZHdhcmVDb25jdXJyZW5jeTogbmF2aWdhdG9yLmhhcmR3YXJlQ29uY3VycmVuY3kgfHwgMCwKICAgICAgZGV2aWNlTWVtb3J5OiBuYXZpZ2F0b3IuZGV2aWNlTWVtb3J5IHx8IDAsCiAgICAgIG1heFRvdWNoUG9pbnRzOiBuYXZpZ2F0b3IubWF4VG91Y2hQb2ludHMgfHwgMCwKICAgICAgc2NyZWVuOiBgJHtzY3JlZW4ud2lkdGh9eCR7c2NyZWVuLmhlaWdodH1gLAogICAgICBjb2xvckRlcHRoOiBzY3JlZW4uY29sb3JEZXB0aCwKICAgICAgcGl4ZWxSYXRpbzogd2luZG93LmRldmljZVBpeGVsUmF0aW8gfHwgMQogICAgfTsKICB9CiAgbGV0IF9kZXZ0b29sc1Byb2JlVHJpZ2dlcmVkID0gZmFsc2U7CiAgZnVuY3Rpb24gX3Byb2JlQ29uc29sZUZvcm1hdHRlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHByb2JlID0ge307CiAgICAgIE9iamVjdC5kZWZpbmVQcm9wZXJ0eShwcm9iZSwgJ3onLCB7CiAgICAgICAgZ2V0OiBmdW5jdGlvbigpIHsKICAgICAgICAgIF9kZXZ0b29sc1Byb2JlVHJpZ2dlcmVkID0gdHJ1ZTsKICAgICAgICAgIHJldHVybiAxOwogICAgICAgIH0KICAgICAgfSk7CiAgICAgIGNvbnNvbGUubG9nKHByb2JlKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RW52KCkgewogICAgY29uc3QgZW52ID0ge307CiAgICB0cnkgewogICAgICBjb25zdCBuYXRpdmVTcmMgPSBGdW5jdGlvbi5wcm90b3R5cGUudG9TdHJpbmc7CiAgICAgIGVudi54aHJIb29rZWQgPSBuYXRpdmVTcmMuY2FsbChYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbikuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID09PSAtMSB8fCBuYXRpdmVTcmMuY2FsbChYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCkuaW5kZXhPZignW25hdGl2ZSBjb2RlXScpID09PSAtMTsKICAgICAgZW52LmZldGNoSG9va2VkID0gdHlwZW9mIGZldGNoID09PSAnZnVuY3Rpb24nICYmIG5hdGl2ZVNyYy5jYWxsKGZldGNoKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPT09IC0xOwogICAgICBlbnYuZ21MZWFrID0gT2JqZWN0LmdldE93blByb3BlcnR5TmFtZXMod2luZG93KS5zb21lKChmdW5jdGlvbihuKSB7CiAgICAgICAgcmV0dXJuIC9eR01ffF5nbV8vLnRlc3Qobik7CiAgICAgIH0pKTsKICAgICAgY29uc3Qgd2lkZUdhcCA9IHdpbmRvdy5vdXRlcldpZHRoICYmIHdpbmRvdy5pbm5lcldpZHRoICYmIE1hdGguYWJzKHdpbmRvdy5vdXRlcldpZHRoIC0gd2luZG93LmlubmVyV2lkdGgpID4gMTYwOwogICAgICBjb25zdCBoaWdoR2FwID0gd2luZG93Lm91dGVySGVpZ2h0ICYmIHdpbmRvdy5pbm5lckhlaWdodCAmJiBNYXRoLmFicyh3aW5kb3cub3V0ZXJIZWlnaHQgLSB3aW5kb3cuaW5uZXJIZWlnaHQpID4gMTgwOwogICAgICBfcHJvYmVDb25zb2xlRm9ybWF0dGVyKCk7CiAgICAgIGVudi5kZXZ0b29scyA9ICEhKHdpZGVHYXAgfHwgaGlnaEdhcCB8fCBfZGV2dG9vbHNQcm9iZVRyaWdnZXJlZCB8fCAhIXdpbmRvdy5fX1RMX0RFVlRPT0xTX09QRU4pOwogICAgICB0cnkgewogICAgICAgIGNvbnN0IHQwID0gcGVyZm9ybWFuY2Uubm93KCk7CiAgICAgICAgbGV0IHggPSAwOwogICAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgMjJlMzsgaSsrKSB4ICs9IE1hdGguc3FydChpICogMTcgKyAzKTsKICAgICAgICBpZiAocGVyZm9ybWFuY2Uubm93KCkgLSB0MCA+IDQ1KSBlbnYuZGV2dG9vbHMgPSB0cnVlOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBlbnY7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9kZXJpdmVLZXkoc2Vzc2lvblRva2VuKSB7CiAgICBjb25zdCBlbmMgPSBuZXcgVGV4dEVuY29kZXIsIGMgPSBfY3J5cHRvT2JqKCk7CiAgICBjb25zdCBiYXNlS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBlbmMuZW5jb2RlKChzZXNzaW9uVG9rZW4gfHwgJycpICsgJ3wnICsgQVBJX1NFQ1JFVCksICdQQktERjInLCBmYWxzZSwgWyAnZGVyaXZlQml0cycgXSk7CiAgICBjb25zdCBiaXRzID0gYXdhaXQgYy5zdWJ0bGUuZGVyaXZlQml0cyh7CiAgICAgIG5hbWU6ICdQQktERjInLAogICAgICBzYWx0OiBlbmMuZW5jb2RlKCdnb2Rtb2RlLXY0LXNhbHQnKSwKICAgICAgaXRlcmF0aW9uczogMWUzLAogICAgICBoYXNoOiAnU0hBLTI1NicKICAgIH0sIGJhc2VLZXksIDI1Nik7CiAgICByZXR1cm4gYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBiaXRzLCB7CiAgICAgIG5hbWU6ICdBRVMtR0NNJwogICAgfSwgZmFsc2UsIFsgJ2RlY3J5cHQnIF0pOwogIH0KICBmdW5jdGlvbiBfYjY0VG9CeXRlcyhiNjQpIHsKICAgIGNvbnN0IGJpbiA9IGF0b2IoYjY0KTsKICAgIHJldHVybiBVaW50OEFycmF5LmZyb20oYmluLCAoeCA9PiB4LmNoYXJDb2RlQXQoMCkpKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2RlY3J5cHRBbnN3ZXJzKHBheWxvYWQsIHNlc3Npb25Ub2tlbikgewogICAgY29uc3QgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGtleSA9IGF3YWl0IF9kZXJpdmVLZXkoc2Vzc2lvblRva2VuKTsKICAgIGNvbnN0IGl2ID0gX2I2NFRvQnl0ZXMocGF5bG9hZC5pdiksIGRhdGEgPSBfYjY0VG9CeXRlcyhwYXlsb2FkLmRhdGEpLCB0YWcgPSBfYjY0VG9CeXRlcyhwYXlsb2FkLnRhZyk7CiAgICBjb25zdCBidWYgPSBuZXcgVWludDhBcnJheShkYXRhLmxlbmd0aCArIHRhZy5sZW5ndGgpOwogICAgYnVmLnNldChkYXRhKTsKICAgIGJ1Zi5zZXQodGFnLCBkYXRhLmxlbmd0aCk7CiAgICBjb25zdCBwbGFpbiA9IGF3YWl0IGMuc3VidGxlLmRlY3J5cHQoewogICAgICBuYW1lOiAnQUVTLUdDTScsCiAgICAgIGl2CiAgICB9LCBrZXksIGJ1Zik7CiAgICByZXR1cm4gSlNPTi5wYXJzZSgobmV3IFRleHREZWNvZGVyKS5kZWNvZGUocGxhaW4pKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2Vuc3VyZVNlc3Npb24oa2V5LCBod2lkKSB7CiAgICBpZiAoX3NlY1Nlc3Npb24udG9rZW4gJiYgX3NlY1Nlc3Npb24uZXhwID4gRGF0ZS5ub3coKSkgcmV0dXJuIF9zZWNTZXNzaW9uLnRva2VuOwogICAgaWYgKCFrZXkpIHRocm93IG5ldyBFcnJvcignVGhp4bq/dSBrZXkg4oCUIGtow7RuZyB0aOG7gyB4w6FjIHRo4buxYyBwaGnDqm4nKTsKICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hdHRlc3QnLCB7CiAgICAgIGtleSwKICAgICAgaHdpZDogaHdpZCB8fCBnZXRIV0lEKCksCiAgICAgIGZwOiBfY29sbGVjdEZQKCksCiAgICAgIGRldmljZTogX2NvbGxlY3REZXZpY2UoKSwKICAgICAgZW52OiBfY29sbGVjdEVudigpLAogICAgICBjbGllbnRWZXJzaW9uOiAzOSwKICAgICAgY29ubmVjdG9yVmVyc2lvbjogMzkKICAgIH0pOwogICAgaWYgKCFyLnN1Y2Nlc3MpIHRocm93IG5ldyBFcnJvcihyLm1lc3NhZ2UgfHwgci5lcnJvciB8fCAnWMOhYyB0aOG7sWMgdGhp4bq/dCBi4buLL23huqFuZyB0aOG6pXQgYuG6oWkgKEhUVFAgJyArIChyLl9odHRwU3RhdHVzIHx8IDApICsgJykg4oCUIHhlbSBwYW5lbCBhZG1pbiBsb2cgxJHhu4MgYmnhur90IGzDvSBkbyknKTsKICAgIF9zaG93QW5ub3VuY2UociAmJiByLmFubm91bmNlKTsKICAgIF9zZWNTZXNzaW9uID0gewogICAgICB0b2tlbjogci5zZXNzaW9uLAogICAgICBleHA6IERhdGUubm93KCkgKyAoci5leHBpcmVzSW4gLSAzMCkgKiAxZTMsCiAgICAgIGZwSGFzaDogci5mcEhhc2gsCiAgICAgIHNlcTogMQogICAgfTsKICAgIGlmIChyLmRldmljZSkgQ1VSUkVOVF9ERVZJQ0UgPSByLmRldmljZTsKICAgIHJldHVybiByLnNlc3Npb247CiAgfQogIGZ1bmN0aW9uIF9zdGFydEhlYXJ0YmVhdCgpIHsKICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHJldHVybjsKICAgIF9oZWFydGJlYXRUaW1lciA9IHNldEludGVydmFsKChhc3luYyAoKSA9PiB7CiAgICAgIGlmICghQ1VSUkVOVF9LRVkpIHJldHVybjsKICAgICAgbGV0IHIgPSBudWxsOwogICAgICB0cnkgewogICAgICAgIHIgPSBhd2FpdCBnbVBvc3QoJy9oZWFydGJlYXQnLCB7CiAgICAgICAgICBrZXk6IENVUlJFTlRfS0VZLAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgZnA6IF9jb2xsZWN0RlAoKSwKICAgICAgICAgIGRldmljZTogX2NvbGxlY3REZXZpY2UoKSwKICAgICAgICAgIGVudjogX2NvbGxlY3RFbnYoKSwKICAgICAgICAgIGNsaWVudFZlcnNpb246IDM5LAogICAgICAgICAgY29ubmVjdG9yVmVyc2lvbjogMzkKICAgICAgICB9KTsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIF9oZWFydGJlYXRGYWlsKys7CiAgICAgICAgaWYgKF9oZWFydGJlYXRGYWlsID49IDEwKSB7CiAgICAgICAgICBhZGRMb2coJ+KaoO+4jyBN4bqhbmcgeeG6v3UvbeG6pXQga+G6v3QgbuG7kWkgc2VydmVyIOKAlCBnaeG7ryBuZ3V5w6puIHBoacOqbiwgdOG7sSB0aOG7rSBs4bqhaSBuaOG7i3Agc2F1IChraMO0bmcgcGjhuqNpIGJhbiwga2jDtG5nIHhvw6Ega2V5KS4nLCAnd2FybicpOwogICAgICAgICAgX2hlYXJ0YmVhdEZhaWwgPSAwOwogICAgICAgIH0KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgci5yZXZva2VkKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgdGh1IGjhu5NpIHF1eeG7gW46IHRoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIF9oZWFydGJlYXRGYWlsID0gMDsKICAgICAgaWYgKHIgJiYgci5ibG9ja2VkKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgcGjDoXQgaGnhu4duIG3DtGkgdHLGsOG7nW5nIGtow7RuZyBo4bujcCBs4buHICgnICsgKHIucmVhc29uIHx8ICd1bmtub3duJykgKyAnKS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgKHIuX2h0dHBTdGF0dXMgPT09IDQwNCB8fCByLl9odHRwU3RhdHVzID09PSA0MDMgJiYgci5yZXZva2VkKSkgewogICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgX2VudGVyQmFuTW9kZSgnVGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgfSksIDE1ZTMpOwogIH0KICBhc3luYyBmdW5jdGlvbiBnbVBvc3QocGF0aCwgZGF0YSkgewogICAgY29uc3QgaGVhZGVycyA9IHsKICAgICAgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJwogICAgfTsKICAgIGxldCBzZXNzaW9uVG9rZW4gPSBudWxsOwogICAgY29uc3QgcHJlZml4ID0gYXdhaXQgX2FwaVByZWZpeCgpOwogICAgY29uc3QgYWN0dWFsUGF0aCA9IHByZWZpeCArIHBhdGg7CiAgICBpZiAocGF0aCA9PT0gJy9wcm9jZXNzJyB8fCBwYXRoID09PSAnL2ZpcmUnIHx8IHBhdGggPT09ICcvbW9kdWxlJyB8fCBwYXRoID09PSAnL2Fuc3dlcnMvbG9va3VwJyB8fCBwYXRoID09PSAnL2Fuc2ZpbGUvZGVjb2RlJykgewogICAgICB0cnkgewogICAgICAgIHNlc3Npb25Ub2tlbiA9IGF3YWl0IF9lbnN1cmVTZXNzaW9uKGRhdGEgJiYgZGF0YS5rZXksIGRhdGEgJiYgZGF0YS5od2lkKTsKICAgICAgICBoZWFkZXJzWydYLVNlc3Npb24nXSA9IHNlc3Npb25Ub2tlbjsKICAgICAgICBoZWFkZXJzWydYLVNlcSddID0gU3RyaW5nKF9zZWNTZXNzaW9uLnNlcSB8fCAxKTsKICAgICAgICBpZiAoX3NlY1Nlc3Npb24uZnBIYXNoKSBoZWFkZXJzWydYLUZwLUhhc2gnXSA9IF9zZWNTZXNzaW9uLmZwSGFzaDsKICAgICAgfSBjYXRjaCAoX3Nlc3NFcnIpIHsKICAgICAgICBpZiAocGF0aCAhPT0gJy9hbnN3ZXJzL2xvb2t1cCcpIHRocm93IF9zZXNzRXJyOwogICAgICAgIGRlbGV0ZSBoZWFkZXJzWydYLVNlc3Npb24nXTsKICAgICAgfQogICAgfQogICAgbGV0IHJlcUJvZHkgPSBKU09OLnN0cmluZ2lmeShkYXRhKTsKICAgIGlmIChSRVFVRVNUX0VOQ1JZUFRJT04pIHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBlbmMgPSBhd2FpdCBfZW5jcnlwdFBheWxvYWQoZGF0YSwgc2Vzc2lvblRva2VuIHx8IF9hcGlQcmVmaXhDYWNoZSB8fCAnJyk7CiAgICAgICAgcmVxQm9keSA9IEpTT04uc3RyaW5naWZ5KGVuYyk7CiAgICAgICAgaGVhZGVyc1snWC1FbmMtViddID0gJzUnOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfQogICAgdHJ5IHsKICAgICAgT2JqZWN0LmFzc2lnbihoZWFkZXJzLCBhd2FpdCBfc2lnblJlcShyZXFCb2R5LCBzZXNzaW9uVG9rZW4pKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBNQVhfUkVUUlkgPSBwYXRoID09PSAnL2hlYXJ0YmVhdCcgPyAzIDogMjsKICAgIGxldCByZXN1bHQgPSBudWxsOwogICAgZm9yIChsZXQgYXR0ZW1wdCA9IDA7IGF0dGVtcHQgPD0gTUFYX1JFVFJZOyBhdHRlbXB0KyspIHsKICAgICAgdHJ5IHsKICAgICAgICByZXN1bHQgPSBhd2FpdCBuZXcgUHJvbWlzZSgoKHJlc29sdmUsIHJlamVjdCkgPT4gewogICAgICAgICAgX3hockNhbGwoewogICAgICAgICAgICBtZXRob2Q6ICdQT1NUJywKICAgICAgICAgICAgdXJsOiBTRVJWRVJfQkFTRSArIGFjdHVhbFBhdGgsCiAgICAgICAgICAgIGhlYWRlcnMsCiAgICAgICAgICAgIGRhdGE6IHJlcUJvZHksCiAgICAgICAgICAgIHRpbWVvdXQ6IGF0dGVtcHQgPT09IDAgPyAxMmUzIDogOGUzLAogICAgICAgICAgICBvbmxvYWQ6IHIgPT4gewogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBjb25zdCBwYXJzZWQgPSBKU09OLnBhcnNlKHIucmVzcG9uc2VUZXh0KTsKICAgICAgICAgICAgICAgIHBhcnNlZC5faHR0cFN0YXR1cyA9IHIuc3RhdHVzOwogICAgICAgICAgICAgICAgcmVzb2x2ZShwYXJzZWQpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgICAgICAgICAgIHJlamVjdChuZXcgRXJyb3IoJ1BhcnNlIGVycm9yIChIVFRQICcgKyByLnN0YXR1cyArICcpJykpOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSwKICAgICAgICAgICAgb25lcnJvcjogKCkgPT4gcmVqZWN0KG5ldyBFcnJvcignTmV0d29yayBlcnJvcicpKSwKICAgICAgICAgICAgb250aW1lb3V0OiAoKSA9PiByZWplY3QobmV3IEVycm9yKCdUaW1lb3V0JykpCiAgICAgICAgICB9KTsKICAgICAgICB9KSk7CiAgICAgICAgaWYgKHJlc3VsdCAmJiByZXN1bHQuX2h0dHBTdGF0dXMgPj0gNTAwICYmIHJlc3VsdC5faHR0cFN0YXR1cyA8IDYwMCAmJiBhdHRlbXB0IDwgTUFYX1JFVFJZKSB7CiAgICAgICAgICBhd2FpdCBuZXcgUHJvbWlzZSgocjIgPT4gc2V0VGltZW91dChyMiwgMTIwMCAqIChhdHRlbXB0ICsgMSkpKSk7CiAgICAgICAgICBjb250aW51ZTsKICAgICAgICB9CiAgICAgICAgYnJlYWs7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICBpZiAoYXR0ZW1wdCA8IE1BWF9SRVRSWSkgewogICAgICAgICAgYXdhaXQgbmV3IFByb21pc2UoKHIyID0+IHNldFRpbWVvdXQocjIsIDEyMDAgKiAoYXR0ZW1wdCArIDEpKSkpOwogICAgICAgICAgY29udGludWU7CiAgICAgICAgfQogICAgICAgIHRocm93IGU7CiAgICAgIH0KICAgIH0KICAgIGlmIChwYXRoID09PSAnL3Byb2Nlc3MnICYmIHJlc3VsdCAmJiByZXN1bHQuZW5jcnlwdGVkICYmIHJlc3VsdC5wYXlsb2FkICYmIHNlc3Npb25Ub2tlbikgewogICAgICB0cnkgewogICAgICAgIHJlc3VsdC5xdWVzdGlvbnMgPSBhd2FpdCBfZGVjcnlwdEFuc3dlcnMocmVzdWx0LnBheWxvYWQsIHNlc3Npb25Ub2tlbik7CiAgICAgICAgcmVzdWx0LmVuY3J5cHRlZCA9IGZhbHNlOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgcmVzdWx0LnN1Y2Nlc3MgPSBmYWxzZTsKICAgICAgICByZXN1bHQubWVzc2FnZSA9ICdHaeG6o2kgbcOjIMSRw6FwIMOhbiB0aOG6pXQgYuG6oWk6ICcgKyBlLm1lc3NhZ2U7CiAgICAgIH0KICAgIH0KICAgIGlmIChyZXN1bHQgJiYgcmVzdWx0Lm5leHRfc2Vzc2lvbikgewogICAgICBfc2VjU2Vzc2lvbi50b2tlbiA9IHJlc3VsdC5uZXh0X3Nlc3Npb247CiAgICAgIF9zZWNTZXNzaW9uLmV4cCA9IERhdGUubm93KCkgKyAyNzAgKiAxZTM7CiAgICAgIF9zZWNTZXNzaW9uLnNlcSA9IHJlc3VsdC5uZXh0X3NlcSA/IHBhcnNlSW50KHJlc3VsdC5uZXh0X3NlcSwgMTApIDogKF9zZWNTZXNzaW9uLnNlcSB8fCAxKSArIDE7CiAgICAgIGRlbGV0ZSByZXN1bHQubmV4dF9zZXNzaW9uOwogICAgICBkZWxldGUgcmVzdWx0Lm5leHRfc2VxOwogICAgfQogICAgcmV0dXJuIHJlc3VsdDsKICB9CiAgZnVuY3Rpb24gX3NjYW5Db29raWVJZGVudGl0eSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHBhcnRzID0gU3RyaW5nKGRvY3VtZW50LmNvb2tpZSB8fCAnJykuc3BsaXQoJzsnKTsKICAgICAgbGV0IGJlc3QgPSBudWxsOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHBhcnRzLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgY29uc3QgZXEgPSBwYXJ0c1tpXS5pbmRleE9mKCc9Jyk7CiAgICAgICAgaWYgKGVxIDwgMCkgY29udGludWU7CiAgICAgICAgY29uc3QgY25hbWUgPSBwYXJ0c1tpXS5zbGljZSgwLCBlcSkudHJpbSgpOwogICAgICAgIGNvbnN0IGN2YWwgPSBkZWNvZGVVUklDb21wb25lbnQocGFydHNbaV0uc2xpY2UoZXEgKyAxKS50cmltKCkpOwogICAgICAgIGlmICghY3ZhbCkgY29udGludWU7CiAgICAgICAgaWYgKC9eKGNzcmZ8eHNyZnxqd3R8c2lkfHNlc3Npb258cmVtZW1iZXJ8dGhlbWV8dGxffF90bHxnYV98X2dhfGNmX3xnb29nbGV8YW1wbGlmeXxpbnRlcmNvbSkvaS50ZXN0KGNuYW1lKSkgY29udGludWU7CiAgICAgICAgbGV0IG9iaiA9IG51bGw7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIG9iaiA9IEpTT04ucGFyc2UoY3ZhbCk7CiAgICAgICAgfSBjYXRjaCAoXykgewogICAgICAgICAgb2JqID0gbnVsbDsKICAgICAgICB9CiAgICAgICAgaWYgKG9iaiAmJiB0eXBlb2Ygb2JqID09PSAnb2JqZWN0JykgewogICAgICAgICAgY29uc3QgdWlkID0gb2JqLl9pZCB8fCBvYmouaWQgfHwgb2JqLnVzZXJfaWQgfHwgb2JqLnVpZCB8fCBvYmoudXNlciAmJiAob2JqLnVzZXIuX2lkIHx8IG9iai51c2VyLmlkKSB8fCBudWxsOwogICAgICAgICAgY29uc3QgbmFtZSA9IG9iai51c2VybmFtZSB8fCBvYmoubmFtZSB8fCBvYmouZnVsbF9uYW1lIHx8IG9iai5mdWxsbmFtZSB8fCBvYmouZW1haWwgfHwgb2JqLm5pY2tuYW1lIHx8IG9iai5uaWNrX25hbWUgfHwgb2JqLmxvZ2luIHx8IG9iai5hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHVpZCB8fCBuYW1lICYmIFN0cmluZyhuYW1lKS5sZW5ndGggPj0gMikgewogICAgICAgICAgICBiZXN0ID0gYmVzdCB8fCAodWlkID8gb2JqIDogYmVzdCk7CiAgICAgICAgICAgIGlmICh1aWQpIHJldHVybiBvYmo7CiAgICAgICAgICB9CiAgICAgICAgfQogICAgICB9CiAgICAgIHJldHVybiBiZXN0OwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gbnVsbDsKICAgIH0KICB9CiAgZnVuY3Rpb24gZ2V0VXNlckluZm8oKSB7CiAgICB0cnkgewogICAgICBjb25zdCBjID0gX3NjYW5Db29raWVJZGVudGl0eSgpOwogICAgICBpZiAoYyAmJiAoYy5faWQgfHwgYy5pZCB8fCBjLnVzZXJuYW1lIHx8IGMubmFtZSkpIHJldHVybiBjOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIHJldHVybiB3aW5kb3cudXNlcl9pbmZvIHx8IHdpbmRvdy5wX2NvbmZpZyAmJiB3aW5kb3cucF9jb25maWcudXNlcl9pbmZvIHx8IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnICYmIHVuc2FmZVdpbmRvdy51c2VyX2luZm8gfHwgbnVsbDsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIG51bGw7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9ub3JtT2xtTmFtZShzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDogcykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOwogIH0KICBmdW5jdGlvbiBfdmFsaWRPbG1UZXh0KHJhdykgewogICAgY29uc3QgdiA9IF9ub3JtT2xtTmFtZShyYXcpOwogICAgaWYgKCF2IHx8IHYubGVuZ3RoIDwgMiB8fCB2Lmxlbmd0aCA+IDgwKSByZXR1cm4gJyc7CiAgICBpZiAoL14oxJHEg25nIG5o4bqtcHzEkcSDbmcgeHXhuqV0fHRow7RuZyB0aW4gdMOgaSBraG/huqNufGjhu41jIGLhuqF8dsOtIGPhu6dhIHTDtGl8bOG7m3AgaOG7jWMgY+G7p2EgdMO0aXxraMOhbSBwaMOhIHZpcHxnaeG7m2kgdGhp4buHdSBi4bqhbiBiw6h8bWVudXxwcm9maWxlfGxvZ2lufGxvZ291dHxndWVzdHxudWxsfHVuZGVmaW5lZHxo4buNYyBzaW5ofGdpw6FvIHZpw6puKSQvaS50ZXN0KHYpKSByZXR1cm4gJyc7CiAgICByZXR1cm4gdjsKICB9CiAgZnVuY3Rpb24gX2xvb2tzTGlrZURpc3BsYXlOYW1lKHYpIHsKICAgIHJldHVybiB2LnNwbGl0KCcgJykuZmlsdGVyKEJvb2xlYW4pLmxlbmd0aCA+PSAyICYmIC9bQS1aw4At4bu4XS91LnRlc3Qodik7CiAgfQogIGZ1bmN0aW9uIF9lbFZpc2libGUoZWwpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHN0ID0gZ2V0Q29tcHV0ZWRTdHlsZShlbCk7CiAgICAgIHJldHVybiBzdC5kaXNwbGF5ICE9PSAnbm9uZScgJiYgc3QudmlzaWJpbGl0eSAhPT0gJ2hpZGRlbicgJiYgZWwub2Zmc2V0UGFyZW50ICE9PSBudWxsOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gdHJ1ZTsKICAgIH0KICB9CiAgZnVuY3Rpb24gX3JlYWRPbG1Eb20oKSB7CiAgICBsZXQgZmFsbGJhY2sgPSAnJzsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHNlbHMgPSBbICcjaW5mby1hY2NvdW50IGlucHV0LmZvcm0tY29udHJvbFtyZWFkb25seV0nLCAnI2luZm8tYWNjb3VudCBpbnB1dCcsICcudXNlci1uYW1lIC5uYW1lJywgJy51c2VybmFtZSAubmFtZScsICcuYWNjb3VudC1uYW1lJywgJ1tjbGFzcyo9InVzZXJOYW1lIl0nLCAnW2NsYXNzKj0iVXNlck5hbWUiXScsICdbY2xhc3MqPSJhY2NvdW50LW5hbWUiXScsICdbY2xhc3MqPSJmdWxsbmFtZSJdJywgJ1tjbGFzcyo9IkZ1bGxOYW1lIl0nLCAnW2NsYXNzKj0ibmFtZS11c2VyIl0nLCAnW2RhdGEtdGVzdGlkKj0idXNlciJdIFtjbGFzcyo9Im5hbWUiXScsICdbY2xhc3MqPSJwb3BvdmVyIl0gW2NsYXNzKj0ibmFtZSJdJywgJ1tjbGFzcyo9ImRyb3Bkb3duIl0gW2NsYXNzKj0ibmFtZSJdJywgJ1tjbGFzcyo9InVzZXItY2FyZCJdJywgJ1tjbGFzcyo9InVzZXJDYXJkIl0nLCAnaGVhZGVyIFtjbGFzcyo9Im5hbWUiXScsICcuaGVhZGVyLXVzZXIgLm5hbWUnLCAnLnRicC11c2VyLW5hbWUnLCAnLnVzZXItaW5mby1uYW1lJywgJy5hY2NvdW50LWluZm8gLm5hbWUnLCAnLnByb2ZpbGUtbmFtZScsICcubWVudS11c2VyLW5hbWUnLCAnLnByb2ZpbGVfX25hbWUnLCAnLnVzZXItcHJvZmlsZV9fbmFtZScsICdbcm9sZT0ibWVudSJdIFtjbGFzcyo9InRpdGxlIl0nLCAnYXNpZGUgW2NsYXNzKj0ibmFtZSJdJyBdOwogICAgICBmb3IgKGxldCBrID0gMDsgayA8IHNlbHMubGVuZ3RoOyBrKyspIHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3Ioc2Vsc1trXSk7CiAgICAgICAgaWYgKCFlbCB8fCAhX2VsVmlzaWJsZShlbCkpIGNvbnRpbnVlOwogICAgICAgIGNvbnN0IHJhdyA9IGVsLnZhbHVlICE9IG51bGwgPyBlbC52YWx1ZSA6IGVsLnRleHRDb250ZW50OwogICAgICAgIGNvbnN0IHYgPSBfdmFsaWRPbG1UZXh0KHJhdyk7CiAgICAgICAgaWYgKCF2KSBjb250aW51ZTsKICAgICAgICBpZiAoX2xvb2tzTGlrZURpc3BsYXlOYW1lKHYpKSByZXR1cm4gdjsKICAgICAgICBpZiAoIWZhbGxiYWNrKSBmYWxsYmFjayA9IHY7CiAgICAgIH0KICAgICAgY29uc3Qgd2Fsa1Jvb3RzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaGVhZGVyLCBuYXYsIFtjbGFzcyo9InBvcG92ZXIiXSwgW2NsYXNzKj0iZHJvcGRvd24iXSwgW2NsYXNzKj0ibWVudSJdLCBbY2xhc3MqPSJ1c2VyIl0nKTsKICAgICAgZm9yIChsZXQgciA9IDA7IHIgPCB3YWxrUm9vdHMubGVuZ3RoOyByKyspIHsKICAgICAgICBjb25zdCBub2RlcyA9IHdhbGtSb290c1tyXS5xdWVyeVNlbGVjdG9yQWxsKCcqJyk7CiAgICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCBub2Rlcy5sZW5ndGg7IGkrKykgewogICAgICAgICAgaWYgKG5vZGVzW2ldLmNoaWxkcmVuICYmIG5vZGVzW2ldLmNoaWxkcmVuLmxlbmd0aCkgY29udGludWU7CiAgICAgICAgICBpZiAoIV9lbFZpc2libGUobm9kZXNbaV0pKSBjb250aW51ZTsKICAgICAgICAgIGNvbnN0IHYgPSBfdmFsaWRPbG1UZXh0KG5vZGVzW2ldLnRleHRDb250ZW50IHx8IG5vZGVzW2ldLmdldEF0dHJpYnV0ZSgnYXJpYS1sYWJlbCcpIHx8ICcnKTsKICAgICAgICAgIGlmICghdikgY29udGludWU7CiAgICAgICAgICBpZiAoX2xvb2tzTGlrZURpc3BsYXlOYW1lKHYpKSByZXR1cm4gdjsKICAgICAgICAgIGlmICghZmFsbGJhY2spIGZhbGxiYWNrID0gdjsKICAgICAgICB9CiAgICAgIH0KICAgICAgY29uc3QgaW1ncyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2ltZ1thbHRdJyk7CiAgICAgIGZvciAobGV0IGsgPSAwOyBrIDwgaW1ncy5sZW5ndGg7IGsrKykgewogICAgICAgIGNvbnN0IHYgPSBfdmFsaWRPbG1UZXh0KGltZ3Nba10uZ2V0QXR0cmlidXRlKCdhbHQnKSB8fCAnJyk7CiAgICAgICAgaWYgKCF2IHx8IHYubGVuZ3RoID4gNDApIGNvbnRpbnVlOwogICAgICAgIGlmICgvXijhuqNuaHxhdmF0YXJ8bG9nb3xzY2hvb2x8dHLGsOG7nW5nfHRydW9uZykkL2kudGVzdCh2KSkgY29udGludWU7CiAgICAgICAgaWYgKF9sb29rc0xpa2VEaXNwbGF5TmFtZSh2KSkgcmV0dXJuIHY7CiAgICAgICAgaWYgKCFmYWxsYmFjaykgZmFsbGJhY2sgPSB2OwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGZhbGxiYWNrOwogIH0KICBsZXQgX29sbUxpdmVDYWNoZSA9IHsKICAgIG5hbWU6ICcnLAogICAgYXQ6IDAKICB9OwogIGxldCBfb2xtTGl2ZUZldGNoQXQgPSAwOwogIGFzeW5jIGZ1bmN0aW9uIF9mZXRjaExpdmVPbG1Vc2VyKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcGF0aHMgPSBbICcvYXBpL3VzZXIvbWUnLCAnL2FwaS91c2Vycy9tZScsICcvYXBpL21lJywgJy9hcGkvdjEvbWUnLCAnL2FwaS9hY2NvdW50L21lJywgJy9hcGkvYWNjb3VudC9pbmZvJywgJy9hcGkvcHJvZmlsZScsICcvYXBpL3VzZXIvcHJvZmlsZScsICcvYXBpL21lL3Byb2ZpbGUnLCAnL2FwaS9zdHVkZW50cy9tZScsICcvYXBpL3N0dWRlbnQvbWUnLCAnL3RhaS1raG9hbi90aG9uZy10aW4nLCAnL3RhaS1raG9hbicsICcvdXNlci9wcm9maWxlJywgJy9oby1zbycsICcvcHJvZmlsZScsICcvbWUnIF07CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgcGF0aHMubGVuZ3RoOyBpKyspIHsKICAgICAgICB0cnkgewogICAgICAgICAgbGV0IGN0bCA9IG51bGwsIHRtbyA9IG51bGw7CiAgICAgICAgICBpZiAodHlwZW9mIEFib3J0Q29udHJvbGxlciAhPT0gJ3VuZGVmaW5lZCcpIHsKICAgICAgICAgICAgY3RsID0gbmV3IEFib3J0Q29udHJvbGxlcjsKICAgICAgICAgICAgdG1vID0gc2V0VGltZW91dCgoZnVuY3Rpb24oKSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGlmIChjdGwpIGN0bC5hYm9ydCgpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgIH0pLCAzMjAwKTsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IHIgPSBhd2FpdCBmZXRjaChwYXRoc1tpXSwgewogICAgICAgICAgICBjcmVkZW50aWFsczogJ2luY2x1ZGUnLAogICAgICAgICAgICBoZWFkZXJzOiB7CiAgICAgICAgICAgICAgJ0FjY2VwdCc6ICdhcHBsaWNhdGlvbi9qc29uLCB0ZXh0L2h0bWw7cT0wLjksICovKjtxPTAuOCcKICAgICAgICAgICAgfSwKICAgICAgICAgICAgY2FjaGU6ICduby1zdG9yZScsCiAgICAgICAgICAgIHNpZ25hbDogY3RsID8gY3RsLnNpZ25hbCA6IHVuZGVmaW5lZAogICAgICAgICAgfSk7CiAgICAgICAgICBpZiAodG1vKSBjbGVhclRpbWVvdXQodG1vKTsKICAgICAgICAgIGlmICghciB8fCAhci5vaykgY29udGludWU7CiAgICAgICAgICBjb25zdCB0ZXh0ID0gYXdhaXQgci50ZXh0KCk7CiAgICAgICAgICBpZiAoIXRleHQpIGNvbnRpbnVlOwogICAgICAgICAgbGV0IGogPSBudWxsOwogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgaiA9IEpTT04ucGFyc2UodGV4dCk7CiAgICAgICAgICB9IGNhdGNoIChfKSB7CiAgICAgICAgICAgIGogPSBudWxsOwogICAgICAgICAgfQogICAgICAgICAgY29uc3Qgc291cmNlcyA9IFsgaiwgaiAmJiBqLnVzZXIsIGogJiYgai5kYXRhLCBqICYmIGouZGF0YSAmJiBqLmRhdGEudXNlciwgaiAmJiBqLnByb2ZpbGUsIGogJiYgai5yZXN1bHQgXTsKICAgICAgICAgIGZvciAobGV0IHMgPSAwOyBzIDwgc291cmNlcy5sZW5ndGg7IHMrKykgewogICAgICAgICAgICBjb25zdCBvID0gc291cmNlc1tzXTsKICAgICAgICAgICAgaWYgKCFvIHx8IHR5cGVvZiBvICE9PSAnb2JqZWN0JykgY29udGludWU7CiAgICAgICAgICAgIGNvbnN0IGNhbmRzID0gWyBvLnVzZXJuYW1lLCBvLm5hbWUsIG8uZnVsbF9uYW1lLCBvLmZ1bGxuYW1lLCBvLmVtYWlsLCBvLm5pY2tuYW1lLCBvLm5pY2tfbmFtZSwgby5sb2dpbiwgby5hY2NvdW50LCBvLmRpc3BsYXlfbmFtZSwgby51c2VyX25hbWUsIG8ucmVhbF9uYW1lLCBvLnVzZXIgJiYgby51c2VyLm5hbWUsIG8udXNlciAmJiBvLnVzZXIuZnVsbF9uYW1lLCBvLnVzZXIgJiYgby51c2VyLnVzZXJuYW1lLCBvLnByb2ZpbGUgJiYgby5wcm9maWxlLm5hbWUsIG8ucHJvZmlsZSAmJiBvLnByb2ZpbGUuZnVsbF9uYW1lIF07CiAgICAgICAgICAgIGZvciAobGV0IGsgPSAwOyBrIDwgY2FuZHMubGVuZ3RoOyBrKyspIHsKICAgICAgICAgICAgICBjb25zdCB2ID0gX3ZhbGlkT2xtVGV4dChjYW5kc1trXSk7CiAgICAgICAgICAgICAgaWYgKHYpIHJldHVybiB2OwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBjb25zdCBodG1sUmUgPSAvKD86ZnVsbF9uYW1lfGZ1bGxuYW1lfGRpc3BsYXlfbmFtZXxuaWNrX25hbWV8bmlja25hbWV8dXNlcm5hbWV8Im5hbWUiKXMqWzo9XXMqWyInXShbXiInXXsyLDgwfSlbIiddL2dpOwogICAgICAgICAgbGV0IG07CiAgICAgICAgICB3aGlsZSAobSA9IGh0bWxSZS5leGVjKHRleHQpKSB7CiAgICAgICAgICAgIGNvbnN0IHYgPSBfdmFsaWRPbG1UZXh0KG1bMV0pOwogICAgICAgICAgICBpZiAoX2xvb2tzTGlrZURpc3BsYXlOYW1lKHYpKSByZXR1cm4gdjsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IGxhYmVsUmUgPSAvPCg/OmhbMS02XXxzcGFufGRpdnxzdHJvbmd8cClbXj5dKj4oW148Pl17Myw4MH0pPFwvKD86aFsxLTZdfHNwYW58ZGl2fHN0cm9uZ3xwKT4vZ2k7CiAgICAgICAgICB3aGlsZSAobSA9IGxhYmVsUmUuZXhlYyh0ZXh0KSkgewogICAgICAgICAgICBjb25zdCB2ID0gX3ZhbGlkT2xtVGV4dChtWzFdKTsKICAgICAgICAgICAgaWYgKF9sb29rc0xpa2VEaXNwbGF5TmFtZSh2KSAmJiAhL2jhu41jIHNpbmh8Z2nDoW8gdmnDqm58dmlwfHRow7RuZyB0aW58aOG7jWMgYuG6oXx2w60vaS50ZXN0KHYpKSByZXR1cm4gdjsKICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuICcnOwogIH0KICBmdW5jdGlvbiBfcmVhZE9sbUNvb2tpZXMoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBjID0gX3NjYW5Db29raWVJZGVudGl0eSgpOwogICAgICBpZiAoYykgewogICAgICAgIGNvbnN0IHYgPSBfdmFsaWRPbG1UZXh0KGMudXNlcm5hbWUgfHwgYy5uYW1lIHx8IGMuZnVsbF9uYW1lIHx8IGMuZnVsbG5hbWUgfHwgYy5uaWNrbmFtZSB8fCBjLm5pY2tfbmFtZSB8fCBjLmRpc3BsYXlfbmFtZSB8fCBjLnVzZXJfaW5mbyAmJiBjLnVzZXJfaW5mby5uYW1lKTsKICAgICAgICBpZiAodikgcmV0dXJuIHY7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBwYXJ0cyA9IFN0cmluZyhkb2N1bWVudC5jb29raWUgfHwgJycpLnNwbGl0KCc7Jyk7CiAgICAgIGxldCBmYWxsYmFjayA9ICcnOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHBhcnRzLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgY29uc3QgZXEgPSBwYXJ0c1tpXS5pbmRleE9mKCc9Jyk7CiAgICAgICAgaWYgKGVxIDwgMCkgY29udGludWU7CiAgICAgICAgY29uc3QgY25hbWUgPSBwYXJ0c1tpXS5zbGljZSgwLCBlcSkudHJpbSgpLnRvTG93ZXJDYXNlKCk7CiAgICAgICAgaWYgKCEvbmFtZXx1c2VyfGFjY291bnR8cHJvZmlsZXxzdHVkZW50fG1lbWJlcnxhdXRofG9sbS8udGVzdChjbmFtZSkpIGNvbnRpbnVlOwogICAgICAgIGlmICgvY3NyZnx4c3JmfGp3dHxzZXNzaW9ufHJlbWVtYmVyfHRva2VufHRoZW1lfHRsX3xnYV98Y2ZffGdvb2dsZS9pLnRlc3QoY25hbWUpKSBjb250aW51ZTsKICAgICAgICBsZXQgY3ZhbCA9IGRlY29kZVVSSUNvbXBvbmVudChwYXJ0c1tpXS5zbGljZShlcSArIDEpLnRyaW0oKSk7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IG9iaiA9IEpTT04ucGFyc2UoY3ZhbCk7CiAgICAgICAgICBjb25zdCB2ID0gX3ZhbGlkT2xtVGV4dChvYmoudXNlcm5hbWUgfHwgb2JqLm5hbWUgfHwgb2JqLmZ1bGxfbmFtZSB8fCBvYmouZnVsbG5hbWUgfHwgb2JqLm5pY2tuYW1lIHx8IG9iai5kaXNwbGF5X25hbWUpOwogICAgICAgICAgaWYgKF9sb29rc0xpa2VEaXNwbGF5TmFtZSh2KSkgcmV0dXJuIHY7CiAgICAgICAgICBpZiAodiAmJiAhZmFsbGJhY2spIGZhbGxiYWNrID0gdjsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIGN2YWwgPSBjdmFsLnJlcGxhY2UoL15bIiddfFsiJ10kL2csICcnKTsKICAgICAgICBjb25zdCB2ID0gX3ZhbGlkT2xtVGV4dChjdmFsKTsKICAgICAgICBpZiAoX2xvb2tzTGlrZURpc3BsYXlOYW1lKHYpKSByZXR1cm4gdjsKICAgICAgfQogICAgICByZXR1cm4gZmFsbGJhY2s7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiAnJzsKICAgIH0KICB9CiAgZnVuY3Rpb24gZ2V0T2xtVXNlcm5hbWUoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBsaXZlID0gX29sbUxpdmVDYWNoZS5uYW1lICYmIERhdGUubm93KCkgLSBfb2xtTGl2ZUNhY2hlLmF0IDwgM2U0ID8gX29sbUxpdmVDYWNoZS5uYW1lIDogJyc7CiAgICAgIGNvbnN0IGRvbSA9IF9yZWFkT2xtRG9tKCk7CiAgICAgIGNvbnN0IGNrID0gX3JlYWRPbG1Db29raWVzKCk7CiAgICAgIGxldCBnbG9iYWxOYW1lID0gJyc7CiAgICAgIGxldCB1aSA9IG51bGw7CiAgICAgIHRyeSB7CiAgICAgICAgdWkgPSB3aW5kb3cudXNlcl9pbmZvIHx8IHdpbmRvdy5wX2NvbmZpZyAmJiB3aW5kb3cucF9jb25maWcudXNlcl9pbmZvIHx8IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnICYmIHVuc2FmZVdpbmRvdy51c2VyX2luZm8gfHwgbnVsbDsKICAgICAgfSBjYXRjaCAoXykge30KICAgICAgaWYgKHVpKSB7CiAgICAgICAgY29uc3QgdiA9IF92YWxpZE9sbVRleHQodWkudXNlcm5hbWUgfHwgdWkubmFtZSB8fCB1aS5mdWxsX25hbWUgfHwgdWkuZW1haWwgfHwgdWkubmlja25hbWUpOwogICAgICAgIGlmICh2KSBnbG9iYWxOYW1lID0gdjsKICAgICAgfQogICAgICBpZiAoIWdsb2JhbE5hbWUpIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcGMgPSB3aW5kb3cucF9jb25maWcgfHwge307CiAgICAgICAgICBnbG9iYWxOYW1lID0gX3ZhbGlkT2xtVGV4dChwYy51c2VybmFtZSB8fCBwYy5uYW1lIHx8IHBjLmZ1bGxfbmFtZSB8fCBwYy5lbWFpbCB8fCBwYy51c2VyX25hbWUgfHwgcGMudXNlcl9pbmZvICYmIChwYy51c2VyX2luZm8ubmFtZSB8fCBwYy51c2VyX2luZm8udXNlcm5hbWUpKTsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIGNvbnN0IGNhbmRpZGF0ZXMgPSBbXTsKICAgICAgaWYgKGxpdmUpIGNhbmRpZGF0ZXMucHVzaCh7CiAgICAgICAgbjogbGl2ZSwKICAgICAgICBzOiA1CiAgICAgIH0pOwogICAgICBpZiAoZG9tKSBjYW5kaWRhdGVzLnB1c2goewogICAgICAgIG46IGRvbSwKICAgICAgICBzOiBfbG9va3NMaWtlRGlzcGxheU5hbWUoZG9tKSA/IDQgOiAzCiAgICAgIH0pOwogICAgICBpZiAoY2spIGNhbmRpZGF0ZXMucHVzaCh7CiAgICAgICAgbjogY2ssCiAgICAgICAgczogMgogICAgICB9KTsKICAgICAgaWYgKGdsb2JhbE5hbWUpIGNhbmRpZGF0ZXMucHVzaCh7CiAgICAgICAgbjogZ2xvYmFsTmFtZSwKICAgICAgICBzOiAxCiAgICAgIH0pOwogICAgICBjYW5kaWRhdGVzLnNvcnQoKGZ1bmN0aW9uKGEsIGIpIHsKICAgICAgICByZXR1cm4gYi5zIC0gYS5zOwogICAgICB9KSk7CiAgICAgIGlmIChjYW5kaWRhdGVzLmxlbmd0aCkgcmV0dXJuIGNhbmRpZGF0ZXNbMF0ubjsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJ0tob25nWGFjRGluaCc7CiAgfQogIGZ1bmN0aW9uIGdldEhXSUQoKSB7CiAgICBsZXQgaCA9IGxvY2FsU3RvcmFnZS5nZXRJdGVtKCdfdGxfaHdpZCcpOwogICAgaWYgKCFoKSB7CiAgICAgIGNvbnN0IHVhID0gbmF2aWdhdG9yLnVzZXJBZ2VudCArIG5hdmlnYXRvci5sYW5ndWFnZSArIHNjcmVlbi53aWR0aCArIHNjcmVlbi5oZWlnaHQ7CiAgICAgIGxldCBoYXNoID0gNTM4MTsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPCB1YS5sZW5ndGg7IGkrKykgaGFzaCA9IChoYXNoIDw8IDUpICsgaGFzaCBeIHVhLmNoYXJDb2RlQXQoaSk7CiAgICAgIGggPSAnSFcnICsgTWF0aC5hYnMoaGFzaCkudG9TdHJpbmcoMTYpLnRvVXBwZXJDYXNlKCkucGFkU3RhcnQoOCwgJzAnKTsKICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oJ190bF9od2lkJywgaCk7CiAgICB9CiAgICByZXR1cm4gaDsKICB9CiAgZnVuY3Rpb24gcmlwSWRGcm9tVXJsKCkgewogICAgY29uc3QgbSA9IHdpbmRvdy5sb2NhdGlvbi5wYXRobmFtZS5tYXRjaCgvLShcZCspKD86XD98XC98JCkvKTsKICAgIHJldHVybiBtID8gbVsxXSA6IG51bGw7CiAgfQogIGZ1bmN0aW9uIGRldGVjdFVzZXJJRCgpIHsKICAgIGNvbnN0IHVpID0gZ2V0VXNlckluZm8oKTsKICAgIHJldHVybiBTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCAodWkgPyB1aS5faWQgfHwgdWkuaWQgOiBudWxsKSB8fCB3aW5kb3c/LnBfY29uZmlnPy5pZF91c2VyIHx8IG51bGw7CiAgfQogIGZ1bmN0aW9uIGRldGVjdFNjaG9vbElEKGRhdGEpIHsKICAgIHJldHVybiBkYXRhPy5pZF9zY2hvb2wgfHwgd2luZG93Py5wX2NvbmZpZz8uc2Nob29sX2lkIHx8IGdldFVzZXJJbmZvKCk/LmlkX3NjaG9vbCB8fCBudWxsOwogIH0KICBmdW5jdGlvbiBkZXRlY3RHcm91cElEKCkgewogICAgY29uc3QgbSA9IHdpbmRvdy5sb2NhdGlvbi5ocmVmLm1hdGNoKC9cL2xvcFwvW14vXStcLihcZCspLyk7CiAgICByZXR1cm4gbSAmJiBtWzFdID8gbVsxXSA6IG51bGw7CiAgfQogIGZ1bmN0aW9uIGZvcmNlR2V0TWV0YSgpIHsKICAgIGNvbnN0IHVpID0gZ2V0VXNlckluZm8oKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX3VzZXIpIFNFU1NJT04ubWV0YS5pZF91c2VyID0gdWkgJiYgKHVpLl9pZCB8fCB1aS5pZCkgfHwgd2luZG93Py5wX2NvbmZpZz8uaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX2NhdGUpIFNFU1NJT04ubWV0YS5pZF9jYXRlID0gd2luZG93Py5wX2NvbmZpZz8uaWRfY2F0ZSB8fCB3aW5kb3c/LnBfY29uZmlnPy5pZF9leGFtIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpZF9jYXRlJykgfHwgbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lkX2V4YW0nKSB8fCByaXBJZEZyb21VcmwoKTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUpIFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlID0gbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lfYycpIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpZF9jb3Vyc2V3YXJlJykgfHwgU0VTU0lPTi5tZXRhLmlkX2NhdGU7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5pZF9zY2hvb2wpIFNFU1NJT04ubWV0YS5pZF9zY2hvb2wgPSB1aSAmJiB1aS5pZF9zY2hvb2wgfHwgd2luZG93Py5wX2NvbmZpZz8uc2Nob29sX2lkIHx8IG51bGw7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5jc3JmX3Rva2VuKSB7CiAgICAgIGNvbnN0IG0gPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCdtZXRhW25hbWU9ImNzcmYtdG9rZW4iXScpOwogICAgICBTRVNTSU9OLm1ldGEuY3NyZl90b2tlbiA9IG0gPyBtLmdldEF0dHJpYnV0ZSgnY29udGVudCcpIDogd2luZG93LmNzcmZfdG9rZW4gfHwgJyc7CiAgICB9CiAgICBpZiAoIVNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUpIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPSBkZXRlY3RTdWJqZWN0TmFtZSgpOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUpIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA9IGRldGVjdEV4ZXJjaXNlVGl0bGUoKTsKICB9CiAgY29uc3QgS05PV05fU1VCSkVDVFMgPSBbICfEkOG7i2EgbMOtJywgJ8SQ4buLYSBsw70nLCAnVGnhur9uZyBBbmgnLCAnVG/DoW4nLCAnTmfhu68gdsSDbicsICdWxINuJywgJ1bhuq10IGzDrScsICdW4bqtdCBsw70nLCAnSMOzYSBo4buNYycsICdIb8OhIGjhu41jJywgJ1NpbmggaOG7jWMnLCAnTOG7i2NoIHPhu60nLCAnR2nDoW8gZOG7pWMgY8O0bmcgZMOibicsICdHRENEJywgJ1RpbiBo4buNYycsICdDw7RuZyBuZ2jhu4cnLCAnw4JtIG5o4bqhYycsICdN4bu5IHRodeG6rXQnLCAnVGjhu4MgZOG7pWMnLCAnS2hvYSBo4buNYyB04buxIG5oacOqbicsICdUaeG6v25nIFZp4buHdCcsICdU4buxIG5oacOqbiB2w6AgeMOjIGjhu5lpJywgJ0zhu4tjaCBz4butIHbDoCDEkOG7i2EgbMOtJywgJ8SQ4bqhbyDEkeG7qWMnLCAnUGjDsm5nIHRo4bunIHbDoCBhbiBuaW5oIHF14buRYyBwaMOybmcnIF07CiAgZnVuY3Rpb24gX25vcm1UZXh0KHMpIHsKICAgIHJldHVybiBTdHJpbmcocyB8fCAnJykudG9Mb3dlckNhc2UoKS5ub3JtYWxpemUoJ05GRCcpLnJlcGxhY2UoL1tcdTAzMDAtXHUwMzZmXS9nLCAnJykucmVwbGFjZSgvxJEvZywgJ2QnKS5yZXBsYWNlKC9bXmEtejAtOVxzXS9nLCAnICcpLnJlcGxhY2UoL1xzKy9nLCAnICcpLnRyaW0oKTsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0U3ViamVjdE5hbWUoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBwYyA9IHdpbmRvdy5wX2NvbmZpZyB8fCB7fTsKICAgICAgY29uc3QgY2FuZCA9IFsgcGMuc3ViamVjdF9uYW1lLCBwYy5zdWJqZWN0LCBwYy5jYXRlX25hbWUsIHBjLmNhdGVfdGl0bGUsIHBjLnN1YmplY3RfY29kZSwgcGMubmFtZSBdOwogICAgICBmb3IgKGNvbnN0IGMgb2YgY2FuZCkgewogICAgICAgIGNvbnN0IHYgPSAoYyA9PSBudWxsID8gJycgOiBTdHJpbmcoYykpLnRyaW0oKTsKICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA8PSA4MCkgcmV0dXJuIHY7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBzZWwgPSBbICdbY2xhc3MqPSJzdWJqZWN0LW5hbWUiXScsICdbY2xhc3MqPSJzdWJqZWN0TmFtZSJdJywgJ1tjbGFzcyo9ImNhdGUtbmFtZSJdJywgJ1tjbGFzcyo9ImNhdGVOYW1lIl0nLCAnLmJhZGdlLXN1YmplY3QnLCAnLnRhZy1zdWJqZWN0JywgJ1tjbGFzcyo9ImJhZGdlLWNhdGUiXScsICdbY2xhc3MqPSJwaWxsLXN1YmplY3QiXScsICdbY2xhc3MqPSJ0YWctY2F0ZSJdJyBdOwogICAgICBmb3IgKGNvbnN0IHMgb2Ygc2VsKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKHMpOwogICAgICAgIGlmIChlbCkgewogICAgICAgICAgY29uc3QgdiA9IChlbC50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpLnJlcGxhY2UoL1xzKy9nLCAnICcpOwogICAgICAgICAgaWYgKHYgJiYgdi5sZW5ndGggPD0gNjApIHJldHVybiB2OwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IG5vZGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnaDEsaDIsaDMsaDQsLnRpdGxlLC5leGFtLXRpdGxlLC5wcmFjdGljZS10aXRsZSwuZXhlcmNpc2UtdGl0bGUsLmxlc3Nvbi10aXRsZSxbY2xhc3MqPSJiYWRnZSJdLFtjbGFzcyo9ImNoaXAiXSxbY2xhc3MqPSJ0YWciXScpOwogICAgICBjb25zdCBoYXkgPSBbXTsKICAgICAgbm9kZXMuZm9yRWFjaCgobiA9PiB7CiAgICAgICAgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7CiAgICAgICAgaWYgKHQgJiYgdC5sZW5ndGggPCAxMjApIGhheS5wdXNoKHQpOwogICAgICB9KSk7CiAgICAgIGhheS5wdXNoKGRvY3VtZW50LnRpdGxlIHx8ICcnKTsKICAgICAgZm9yIChjb25zdCBzdWJqIG9mIEtOT1dOX1NVQkpFQ1RTKSB7CiAgICAgICAgY29uc3QgayA9IF9ub3JtVGV4dChzdWJqKTsKICAgICAgICBpZiAoIWspIGNvbnRpbnVlOwogICAgICAgIGZvciAoY29uc3QgdCBvZiBoYXkpIHsKICAgICAgICAgIGlmIChfbm9ybVRleHQodCkuaW5jbHVkZXMoaykpIHJldHVybiBzdWJqOwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnJzsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0RXhlcmNpc2VUaXRsZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHBjID0gd2luZG93LnBfY29uZmlnIHx8IHt9OwogICAgICBjb25zdCBjYW5kID0gWyBwYy50aXRsZSwgcGMuZXhlcmNpc2VfdGl0bGUsIHBjLmV4YW1fbmFtZSwgcGMuZXhlcmNpc2VfbmFtZSwgcGMudGVzdF90aXRsZSwgcGMuY291cnNld2FyZV90aXRsZSwgcGMubmFtZSBdOwogICAgICBmb3IgKGNvbnN0IGMgb2YgY2FuZCkgewogICAgICAgIGNvbnN0IHYgPSAoYyA9PSBudWxsID8gJycgOiBTdHJpbmcoYykpLnRyaW0oKTsKICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA8PSAzMDApIHJldHVybiB2OwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3Qgbm9kZXMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdoMSwuZXhhbS10aXRsZSwucHJhY3RpY2UtdGl0bGUsLmV4ZXJjaXNlLXRpdGxlLC5sZXNzb24tdGl0bGUsLmNhcmQtdGl0bGUsW2NsYXNzKj0idGl0bGUtbWFpbiJdLFtjbGFzcyo9Imxlc3Nvbi1uYW1lIl0nKTsKICAgICAgbGV0IGJlc3QgPSAnJzsKICAgICAgbm9kZXMuZm9yRWFjaCgobiA9PiB7CiAgICAgICAgY29uc3QgdCA9IChuLnRleHRDb250ZW50IHx8ICcnKS50cmltKCkucmVwbGFjZSgvXHMrL2csICcgJyk7CiAgICAgICAgaWYgKHQgJiYgdC5sZW5ndGggPiBiZXN0Lmxlbmd0aCAmJiB0Lmxlbmd0aCA8PSAzMDApIGJlc3QgPSB0OwogICAgICB9KSk7CiAgICAgIGlmIChiZXN0KSByZXR1cm4gYmVzdDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBsZXQgbGFzdCA9ICcnOwogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdbY2xhc3MqPSJicmVhZGNydW1iIl0gYSxbY2xhc3MqPSJjcnVtYiJdIGEsLmJyZWFkY3J1bWIgYSxuYXYgYScpLmZvckVhY2goKGEgPT4gewogICAgICAgIGNvbnN0IHQgPSAoYS50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpOwogICAgICAgIGlmICh0KSBsYXN0ID0gdDsKICAgICAgfSkpOwogICAgICBpZiAobGFzdCAmJiBsYXN0Lmxlbmd0aCA8PSAzMDApIHJldHVybiBsYXN0OwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGxldCB0ID0gKGRvY3VtZW50LnRpdGxlIHx8ICcnKS5yZXBsYWNlKC9bLXzigJNdXHMqKE9MTXxvbG0pKFwuVk58XC52bik/LiokL2ksICcnKS5yZXBsYWNlKC9eXHMqxJDEg25nIG5o4bqtcC4qJC9pLCAnJykudHJpbSgpOwogICAgICBpZiAodCAmJiB0Lmxlbmd0aCA8PSAzMDApIHJldHVybiB0OwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnJzsKICB9CiAgZnVuY3Rpb24gaXNFeGVyY2lzZVBhZ2UoKSB7CiAgICB0cnkgewogICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zICYmIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSByZXR1cm4gdHJ1ZTsKICAgICAgY29uc3QgcCA9IGxvY2F0aW9uLnBhdGhuYW1lIHx8ICcnOwogICAgICBjb25zdCBxID0gbG9jYXRpb24uc2VhcmNoIHx8ICcnOwogICAgICBpZiAoL2lkX2NhdGU9fGlkX2V4YW09fGlkX2NvdXJzZXdhcmU9fChefFs/Jl0paV9jPXxjYXRlX2lkPXxleGFtX2lkPS9pLnRlc3QocSkpIHJldHVybiB0cnVlOwogICAgICBpZiAoL1wvKGV4ZXJjaXNlfHByYWN0aWNlfGx1eWVuLXRhcHxleGFtfHRlc3R8a2llbS10cmF8YmFpLXRhcHxsZXNzb258cXVpenxjb3Vyc2V3YXJlKShcL3xcP3wkKS9pLnRlc3QocCkpIHJldHVybiB0cnVlOwogICAgICBpZiAoZG9jdW1lbnQucXVlcnlTZWxlY3RvcignLnF1ZXN0aW9uLWxpc3QsLnEtaXRlbSxbY2xhc3MqPSJxdWVzdGlvbi1pdGVtIl0sW2RhdGEtcXVlc3Rpb24taWRdLHRleHRhcmVhW2RhdGEtYWNjZXB0XSwudGltZS1jb3VudGRvd24sI3N1Ym1pdC10ZXN0LFtjbGFzcyo9ImV4YW0tYm9keSJdLFtjbGFzcyo9InF1ZXN0aW9uLWNvbnRlbnQiXScpKSByZXR1cm4gdHJ1ZTsKICAgICAgcmV0dXJuIGZhbHNlOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgfQogIGZ1bmN0aW9uIHJlZnJlc2hTdWJqZWN0VGl0bGVVSSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHNlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXN1YmplY3QtbmFtZScpOwogICAgICBjb25zdCB0ZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1leGVyY2lzZS10aXRsZScpOwogICAgICBpZiAoc2UpIHNlLnRleHRDb250ZW50ID0gU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAn4oCUJzsKICAgICAgaWYgKHRlKSB0ZS50ZXh0Q29udGVudCA9IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAn4oCUJzsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGNvbnN0IF90bExvZ1NlZW5BcnIgPSBbXTsKICBjb25zdCBfdGxMb2dTZWVuU2V0ID0gbmV3IFNldDsKICBmdW5jdGlvbiBhZGRMb2cobXNnLCB0eXBlID0gJycpIHsKICAgIGNvbnN0IGJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2dib3gnKTsKICAgIGlmICghYm94KSByZXR1cm47CiAgICB0cnkgewogICAgICBjb25zdCBfbG9nS2V5ID0gKHR5cGUgfHwgJycpICsgJ3wnICsgU3RyaW5nKG1zZyA9PSBudWxsID8gJycgOiBtc2cpOwogICAgICBpZiAoX3RsTG9nU2VlblNldC5oYXMoX2xvZ0tleSkpIHJldHVybjsKICAgICAgX3RsTG9nU2VlblNldC5hZGQoX2xvZ0tleSk7CiAgICAgIF90bExvZ1NlZW5BcnIucHVzaChfbG9nS2V5KTsKICAgICAgaWYgKF90bExvZ1NlZW5BcnIubGVuZ3RoID4gMzAwKSBfdGxMb2dTZWVuU2V0LmRlbGV0ZShfdGxMb2dTZWVuQXJyLnNoaWZ0KCkpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIGQuY2xhc3NOYW1lID0gJ3RsLWxvZyAnICsgdHlwZTsKICAgIGNvbnN0IHRpbWUgPSAobmV3IERhdGUpLnRvTG9jYWxlVGltZVN0cmluZygndmktVk4nLCB7CiAgICAgIGhvdXI6ICcyLWRpZ2l0JywKICAgICAgbWludXRlOiAnMi1kaWdpdCcsCiAgICAgIHNlY29uZDogJzItZGlnaXQnCiAgICB9KTsKICAgIGQuaW5uZXJIVE1MID0gYFske3RpbWV9XSAke21zZ31gOwogICAgYm94LmFwcGVuZENoaWxkKGQpOwogICAgYm94LnNjcm9sbFRvcCA9IGJveC5zY3JvbGxIZWlnaHQ7CiAgfQogIHdpbmRvdy5hZGRMb2cgPSBhZGRMb2c7CiAgZnVuY3Rpb24gX2lzQ2xhc3NMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24uaHJlZiB8fCAnJykuaW5kZXhPZignbG9wLWhvYy1jdWEtdG9pJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9pc0hvbWV3b3JrTGlzdFBhZ2UoKSB7CiAgICB0cnkgewogICAgICByZXR1cm4gU3RyaW5nKGxvY2F0aW9uLnBhdGhuYW1lIHx8ICcnKSA9PT0gJy9iYWktdGFwLWR1b2MtZ2lhbycgfHwgU3RyaW5nKGxvY2F0aW9uLmhyZWYgfHwgJycpLmluZGV4T2YoJ2JhaS10YXAtZHVvYy1naWFvJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9hY2NvdW50UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBfaXNDbGFzc0xpc3RQYWdlKCkgfHwgX2lzSG9tZXdvcmtMaXN0UGFnZSgpOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9yZW1vdmVPbG1Mb2dSb3dzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvZ2JveCcpOwogICAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgICBib3gucXVlcnlTZWxlY3RvckFsbCgnLnRsLWxvZycpLmZvckVhY2goKG4gPT4gewogICAgICAgIGlmIChuLmdldEF0dHJpYnV0ZSAmJiBuLmdldEF0dHJpYnV0ZSgnZGF0YS1vbG0tcm93JykgPT09ICcxJykgewogICAgICAgICAgbi5yZW1vdmUoKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKC9Uw6BpIGtob+G6o24gT0xNL2kudGVzdChuLnRleHRDb250ZW50IHx8ICcnKSkgbi5yZW1vdmUoKTsKICAgICAgfSkpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2Vuc3VyZU9sbUxvZyh1KSB7CiAgICB0cnkgewogICAgICBjb25zdCBib3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9nYm94Jyk7CiAgICAgIGlmICghYm94KSByZXR1cm47CiAgICAgIGJveC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtbG9nW2RhdGEtb2xtLXJvdz0iMSJdJykuZm9yRWFjaCgobiA9PiBuLnJlbW92ZSgpKSk7CiAgICAgIGlmICghdSB8fCB1ID09PSAnS2hvbmdYYWNEaW5oJykgewogICAgICAgIGNvbnN0IGQwID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgZDAuY2xhc3NOYW1lID0gJ3RsLWxvZyB3YXJuJzsKICAgICAgICBkMC5zZXRBdHRyaWJ1dGUoJ2RhdGEtb2xtLXJvdycsICcxJyk7CiAgICAgICAgY29uc3QgdDAgPSAobmV3IERhdGUpLnRvTG9jYWxlVGltZVN0cmluZygndmktVk4nLCB7CiAgICAgICAgICBob3VyOiAnMi1kaWdpdCcsCiAgICAgICAgICBtaW51dGU6ICcyLWRpZ2l0JywKICAgICAgICAgIHNlY29uZDogJzItZGlnaXQnCiAgICAgICAgfSk7CiAgICAgICAgZDAuaW5uZXJIVE1MID0gJ1snICsgdDAgKyAnXSDimqDvuI8gQ2jGsGEgxJHEg25nIG5o4bqtcCB0w6BpIGtob+G6o24gT0xNJzsKICAgICAgICBib3guYXBwZW5kQ2hpbGQoZDApOwogICAgICAgIGJveC5zY3JvbGxUb3AgPSBib3guc2Nyb2xsSGVpZ2h0OwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGQuY2xhc3NOYW1lID0gJ3RsLWxvZyBpbmZvJzsKICAgICAgZC5zZXRBdHRyaWJ1dGUoJ2RhdGEtb2xtLXJvdycsICcxJyk7CiAgICAgIGNvbnN0IHRpbWUgPSAobmV3IERhdGUpLnRvTG9jYWxlVGltZVN0cmluZygndmktVk4nLCB7CiAgICAgICAgaG91cjogJzItZGlnaXQnLAogICAgICAgIG1pbnV0ZTogJzItZGlnaXQnLAogICAgICAgIHNlY29uZDogJzItZGlnaXQnCiAgICAgIH0pOwogICAgICBkLmlubmVySFRNTCA9IGBbJHt0aW1lfV0g8J+RpCBUw6BpIGtob+G6o24gT0xNOiAke3V9YDsKICAgICAgYm94LmFwcGVuZENoaWxkKGQpOwogICAgICBib3guc2Nyb2xsVG9wID0gYm94LnNjcm9sbEhlaWdodDsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIF9yZWZyZXNoT2xtQWNjb3VudChmb3JjZSkgewogICAgdHJ5IHsKICAgICAgaWYgKERhdGUubm93KCkgLSBfb2xtTGl2ZUZldGNoQXQgPiAxNWUzKSB7CiAgICAgICAgX29sbUxpdmVGZXRjaEF0ID0gRGF0ZS5ub3coKTsKICAgICAgICBjb25zdCBsaXZlID0gYXdhaXQgX2ZldGNoTGl2ZU9sbVVzZXIoKTsKICAgICAgICBpZiAobGl2ZSkgX29sbUxpdmVDYWNoZSA9IHsKICAgICAgICAgIG5hbWU6IGxpdmUsCiAgICAgICAgICBhdDogRGF0ZS5ub3coKQogICAgICAgIH07CiAgICAgIH0KICAgICAgbGV0IHUgPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICBpZiAodSA9PT0gJ0tob25nWGFjRGluaCcgJiYgX29sbUxpdmVDYWNoZS5uYW1lKSB1ID0gX29sbUxpdmVDYWNoZS5uYW1lOwogICAgICBpZiAodSA9PT0gJ0tob25nWGFjRGluaCcpIHUgPSAnJzsKICAgICAgaWYgKHUgPT09IF9sYXN0T2xtVXNlciAmJiAhZm9yY2UpIHJldHVybjsKICAgICAgY29uc3QgY2hhbmdlZCA9ICEhX2xhc3RPbG1Vc2VyICYmICEhdSAmJiBTdHJpbmcoX2xhc3RPbG1Vc2VyKS50b0xvd2VyQ2FzZSgpICE9PSBTdHJpbmcodSkudG9Mb3dlckNhc2UoKTsKICAgICAgY29uc3QgbG9nZ2VkT3V0ID0gISFfbGFzdE9sbVVzZXIgJiYgIXU7CiAgICAgIF9sYXN0T2xtVXNlciA9IHU7CiAgICAgIGlmICh1KSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIFNFU1NJT04ubWV0YS51c2VybmFtZSA9IHU7CiAgICAgICAgICBTRVNTSU9OLm1ldGEuaWRfdXNlciA9IGRldGVjdFVzZXJJRCgpIHx8IFNFU1NJT04ubWV0YS5pZF91c2VyOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgaWYgKGNoYW5nZWQgfHwgbG9nZ2VkT3V0KSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGRlbGV0ZSB3aW5kb3cudXNlcl9pbmZvOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGlmICh3aW5kb3cucF9jb25maWcpIGRlbGV0ZSB3aW5kb3cucF9jb25maWcudXNlcl9pbmZvOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKCdvbG1fdXNlcicpOwogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oJ3VzZXJuYW1lJyk7CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbSgndXNlcl9uYW1lJyk7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB0cnkgewogICAgICAgICAgU0VTU0lPTi5iYW5rQW5zd2VycyA9IFtdOwogICAgICAgICAgU0VTU0lPTi5hbnNGaWxlQW5zd2VycyA9IFtdOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgaWYgKGxvZ2dlZE91dCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgU0VTU0lPTi5tZXRhLnVzZXJuYW1lID0gJyc7CiAgICAgICAgICAgIFNFU1NJT04ubWV0YS5pZF91c2VyID0gbnVsbDsKICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBfb2xtTGl2ZUNhY2hlID0gewogICAgICAgICAgICAgIG5hbWU6ICcnLAogICAgICAgICAgICAgIGF0OiAwCiAgICAgICAgICAgIH07CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0KICAgICAgfQogICAgICBpZiAoX2FjY291bnRQYWdlKCkpIF9lbnN1cmVPbG1Mb2codSk7IGVsc2UgX3JlbW92ZU9sbUxvZ1Jvd3MoKTsKICAgICAgaWYgKHUgJiYgQ1VSUkVOVF9LRVkpIHsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvdmVyaWZ5JywgewogICAgICAgICAga2V5OiBDVVJSRU5UX0tFWSwKICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgIG9sbV91c2VyOiB1CiAgICAgICAgfSkuY2F0Y2goKGZ1bmN0aW9uKCkgewogICAgICAgICAgcmV0dXJuIG51bGw7CiAgICAgICAgfSkpOwogICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IHIgJiYgKHIub2xtX3VzZXIgfHwgci5vbG1fYWNjb3VudCkgfHwgJyc7CiAgICAgICAgaWYgKHNlcnZlck9sbSAmJiB1ICYmIFN0cmluZyhzZXJ2ZXJPbG0pLnRvTG93ZXJDYXNlKCkgIT09IFN0cmluZyh1KS50b0xvd2VyQ2FzZSgpKSBoYW5kbGVPbG1NaXNtYXRjaChzZXJ2ZXJPbG0sIHUpOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBsZXQgX2FudGlEZWJ1Z1RpbWVyID0gbnVsbDsKICBmdW5jdGlvbiBfZGV2dG9vbHNPcGVuTm93KCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgd2lkZUdhcCA9IHdpbmRvdy5vdXRlcldpZHRoICYmIHdpbmRvdy5pbm5lcldpZHRoICYmIE1hdGguYWJzKHdpbmRvdy5vdXRlcldpZHRoIC0gd2luZG93LmlubmVyV2lkdGgpID4gMTYwOwogICAgICBjb25zdCBoaWdoR2FwID0gd2luZG93Lm91dGVySGVpZ2h0ICYmIHdpbmRvdy5pbm5lckhlaWdodCAmJiBNYXRoLmFicyh3aW5kb3cub3V0ZXJIZWlnaHQgLSB3aW5kb3cuaW5uZXJIZWlnaHQpID4gMTgwOwogICAgICBfcHJvYmVDb25zb2xlRm9ybWF0dGVyKCk7CiAgICAgIGlmICh3aWRlR2FwIHx8IGhpZ2hHYXAgfHwgX2RldnRvb2xzUHJvYmVUcmlnZ2VyZWQgfHwgISF3aW5kb3cuX19UTF9ERVZUT09MU19PUEVOKSByZXR1cm4gdHJ1ZTsKICAgICAgbGV0IHQwID0gcGVyZm9ybWFuY2Uubm93KCksIHggPSAwOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IDE4ZTM7IGkrKykgeCArPSBNYXRoLnNxcnQoaSAqIDEzICsgNSk7CiAgICAgIGlmIChwZXJmb3JtYW5jZS5ub3coKSAtIHQwID4gNDUpIHJldHVybiB0cnVlOwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBmYWxzZTsKICB9CiAgZnVuY3Rpb24gX3Jlc3RvcmVOZXR3b3JrSG9va3MoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBVVyA9IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICBpZiAodHlwZW9mIFVXLl9fdGxfcmVzdG9yZUhvb2tzID09PSAnZnVuY3Rpb24nKSBVVy5fX3RsX3Jlc3RvcmVIb29rcygpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX3dpcGVGZWF0dXJlcyhyZWFzb24pIHsKICAgIHRyeSB7CiAgICAgIGlmIChfYW50aURlYnVnVGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9hbnRpRGVidWdUaW1lcik7CiAgICAgICAgX2FudGlEZWJ1Z1RpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9oZWFydGJlYXRUaW1lcik7CiAgICAgICAgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIF9yZXN0b3JlTmV0d29ya0hvb2tzKCk7CiAgICB0cnkgewogICAgICB3aW5kb3cuX19UTF9GRUFUVVJFU19SRUFEWSA9IGZhbHNlOwogICAgICB3aW5kb3cuX19UTF9GRUFUVVJFU19WID0gMDsKICAgICAgd2luZG93Ll9fVExfRkVBVFVSRV9TUkMgPSAnJzsKICAgICAgd2luZG93Ll9fdGxfaG9va2VkID0gZmFsc2U7CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKHdpbmRvdy5fX3RsX3Jlc3RvcmVIb29rcykgd2luZG93Ll9fdGxfcmVzdG9yZUhvb2tzKCk7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtY29ubi1vdmVybGF5JywgJ3RsLXVpLXN0eWxlJywgJ3RsLWxvY2stc3R5bGUnIF0uZm9yRWFjaCgoZnVuY3Rpb24oaWQpIHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9KSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfVFlQRSk7CiAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgQ1VSUkVOVF9LRVkgPSBudWxsOwogICAgICBLRVlfU1RBVFVTID0gewogICAgICAgIHZhbGlkOiBmYWxzZSwKICAgICAgICB0eXBlOiBudWxsLAogICAgICAgIGV4cGlyZXNfYXQ6IG51bGwKICAgICAgfTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBidWlsZExvY2tTY3JlZW4oJ+KaoO+4jyBQaMOhdCBoaeG7h24gRGV2VG9vbHMvZ+G7oSBs4buXaSBob+G6t2MgbeG6pXQgcXV54buBbiBrZXkg4oCUIMSRw6MgdOG6r3QgY2jhu6ljIG7Eg25nLCBxdWF5IGzhuqFpIG3DoG4gaMOsbmggbmjhuq1wIGtleS4nKTsKICB9CiAgZnVuY3Rpb24gX3N0YXJ0QW50aURlYnVnKCkgewogICAgaWYgKF9hbnRpRGVidWdUaW1lcikgcmV0dXJuOwogICAgX2FudGlEZWJ1Z1RpbWVyID0gc2V0SW50ZXJ2YWwoKGZ1bmN0aW9uKCkgewogICAgICBpZiAoIUNVUlJFTlRfS0VZKSByZXR1cm47CiAgICAgIHRyeSB7CiAgICAgICAgaWYgKF9kZXZ0b29sc09wZW5Ob3coKSkgX3dpcGVGZWF0dXJlcygnZGV2dG9vbHMnKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0pLCAyZTMpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfZGVjcnlwdEZlYXR1cmVQYXlsb2FkKHBheWxvYWQsIGtleSkgewogICAgY29uc3QgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGRpZ2VzdCA9IGF3YWl0IGMuc3VidGxlLmRpZ2VzdCgnU0hBLTI1NicsIChuZXcgVGV4dEVuY29kZXIpLmVuY29kZSgndGwtZmVhdHVyZS12MXwnICsgQVBJX1NFQ1JFVCArICd8JyArIFN0cmluZyhrZXkgfHwgJycpKSk7CiAgICBjb25zdCBmS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCBkaWdlc3QsIHsKICAgICAgbmFtZTogJ0FFUy1HQ00nCiAgICB9LCBmYWxzZSwgWyAnZGVjcnlwdCcgXSk7CiAgICBjb25zdCBpdiA9IF9iNjRUb0J5dGVzKHBheWxvYWQuaXYpLCBkYXRhID0gX2I2NFRvQnl0ZXMocGF5bG9hZC5kYXRhKSwgdGFnID0gX2I2NFRvQnl0ZXMocGF5bG9hZC50YWcpOwogICAgY29uc3QgYnVmID0gbmV3IFVpbnQ4QXJyYXkoZGF0YS5sZW5ndGggKyB0YWcubGVuZ3RoKTsKICAgIGJ1Zi5zZXQoZGF0YSk7CiAgICBidWYuc2V0KHRhZywgZGF0YS5sZW5ndGgpOwogICAgY29uc3QgcGxhaW4gPSBhd2FpdCBjLnN1YnRsZS5kZWNyeXB0KHsKICAgICAgbmFtZTogJ0FFUy1HQ00nLAogICAgICBpdgogICAgfSwgZktleSwgYnVmKTsKICAgIHJldHVybiAobmV3IFRleHREZWNvZGVyKS5kZWNvZGUocGxhaW4pOwogIH0KICBhc3luYyBmdW5jdGlvbiBfZmV0Y2hGZWF0dXJlTWFuaWZlc3Qoa2V5KSB7CiAgICB0cnkgewogICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgIGNvbnN0IHVybCA9IFNFUlZFUl9CQVNFICsgcHJlZml4ICsgJy9jb25uZWN0b3IuZmVhdHVyZXMuanM/a2V5PScgKyBlbmNvZGVVUklDb21wb25lbnQoa2V5KSArICcmaHdpZD0nICsgZW5jb2RlVVJJQ29tcG9uZW50KGdldEhXSUQoKSk7CiAgICAgIGNvbnN0IHIgPSBhd2FpdCBuZXcgUHJvbWlzZSgoZnVuY3Rpb24ocmVzb2x2ZSwgcmVqZWN0KSB7CiAgICAgICAgX3hockNhbGwoewogICAgICAgICAgbWV0aG9kOiAnR0VUJywKICAgICAgICAgIHVybCwKICAgICAgICAgIHRpbWVvdXQ6IDllMywKICAgICAgICAgIG9ubG9hZDogcmVzb2x2ZSwKICAgICAgICAgIG9uZXJyb3I6IHJlamVjdCwKICAgICAgICAgIG9udGltZW91dDogcmVqZWN0CiAgICAgICAgfSk7CiAgICAgIH0pKTsKICAgICAgaWYgKHIgJiYgci5zdGF0dXMgPT09IDIwMCAmJiAoci5yZXNwb25zZVRleHQgfHwgJycpLmxlbmd0aCA+IDApIHsKICAgICAgICBjb25zdCBqID0gSlNPTi5wYXJzZShyLnJlc3BvbnNlVGV4dCk7CiAgICAgICAgaWYgKGogJiYgai5vayAmJiBqLmRhdGEgJiYgai5pdiAmJiBqLnRhZykgewogICAgICAgICAgY29uc3QgcGxhaW4gPSBhd2FpdCBfZGVjcnlwdEZlYXR1cmVQYXlsb2FkKGosIGtleSk7CiAgICAgICAgICB3aW5kb3cuX19UTF9GRUFUVVJFX1NSQyA9IHBsYWluOwogICAgICAgICAgd2luZG93Ll9fVExfRkVBVFVSRVNfUkVBRFkgPSB0cnVlOwogICAgICAgICAgd2luZG93Ll9fVExfRkVBVFVSRVNfViA9IGoudiB8fCBDT05ORUNUT1JfTU9EVUxFX1ZFUlNJT047CiAgICAgICAgICByZXR1cm4gdHJ1ZTsKICAgICAgICB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gZmFsc2U7CiAgfQogIGZ1bmN0aW9uIGJ1aWxkTG9ja1NjcmVlbihyZWFzb24pIHsKICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtY29ubi1vdmVybGF5JykpIHJldHVybjsKICAgIGxldCBsb2NrU3R5bGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9jay1zdHlsZScpOwogICAgaWYgKCFsb2NrU3R5bGUpIHsKICAgICAgbG9ja1N0eWxlID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3R5bGUnKTsKICAgICAgbG9ja1N0eWxlLmlkID0gJ3RsLWxvY2stc3R5bGUnOwogICAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKGxvY2tTdHlsZSk7CiAgICB9CiAgICBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBvdmVybGF5LmlkID0gJ3RsLWNvbm4tb3ZlcmxheSc7CiAgICBjb25zdCB0bEZ4ID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSkucGFuZWxFeHRyYSB8fCAnJzsKICAgIG92ZXJsYXkuaW5uZXJIVE1MID0gYFxuICAgICAgICAgICAgPGRpdiBpZD0idGwtY29ubi1wYW5lbCI+XG4gICAgICAgICAgICAgICAgJHt0bEZ4fVxuICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLWNvbm4taGVhZGVyIj5cbiAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWJyYW5kLW5hbWUiPvCfmoAgVEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gR09EIE1PREUgdjMuNTwvc3Bhbj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1jb25uLWJvZHkiPlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdWJ0aXRsZSI+8J+UkCBOSOG6rFAgTElDRU5TRSBLRVkgxJDhu4IgS8ONQ0ggSE/huqBUPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICR7cmVhc29uID8gYDxkaXYgY2xhc3M9InRsLXdhcm5pbmciPuKaoO+4jyAke3JlYXNvbn08L2Rpdj5gIDogJyd9XG4gICAgICAgICAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJ0ZXh0IiBjbGFzcz0idGwtaW5wdXQiIGlkPSJ0bC1rZXktaW5wdXQiXG4gICAgICAgICAgICAgICAgICAgICAgICAgICBwbGFjZWhvbGRlcj0iTmjhuq1wIGtleSBi4bqjbiBxdXnhu4FuLi4uIiBhdXRvY29tcGxldGU9Im9mZiI+XG4gICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLWJ0biB0bC1idG4tdW5sb2NrIiBpZD0idGwtYnRuLXVubG9jayI+8J+UkyBLw41DSCBIT+G6oFQ8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtYnRuIHRsLWJ0bi12aXAiICAgaWQ9InRsLWJ0bi1idXkiPvCfko4gTVVBIEtFWSAoTEnDik4gSOG7hik8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtZXJyIj48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtaHdpZCIgaWQ9InRsLWh3aWQtZGlzcGxheSI+PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWZvb3QiPlnDqnUgY+G6p3U6IG3DoXkgQW5kcm9pZC9pT1MgdGjhuq10IOKAoiB0csOsbmggZHV54buHdCB0aOG6rXQg4oCiIG3huqFuZyB0aOG6rXQ8L2Rpdj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWh3aWQtZGlzcGxheScpLnRleHRDb250ZW50ID0gYPCflJEgSFdJRDogJHtnZXRIV0lEKCl9YDsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1idG4tYnV5Jykub25jbGljayA9ICgpID0+IHdpbmRvdy5vcGVuKCdodHRwczovL3QubWUvbHVvbmd0dXllbjIwJywgJ19ibGFuaycpOwogICAgY29uc3QgYnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWJ0bi11bmxvY2snKTsKICAgIGNvbnN0IGVyckJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1lcnInKTsKICAgIGxldCB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgIGJ0bi5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewogICAgICBpZiAodmVyaWZ5aW5nKSByZXR1cm47CiAgICAgIGNvbnN0IGtleSA9IChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwta2V5LWlucHV0JykudmFsdWUgfHwgJycpLnRyaW0oKS50b1VwcGVyQ2FzZSgpOwogICAgICBpZiAoIWtleSkgewogICAgICAgIGVyckJveC50ZXh0Q29udGVudCA9ICfinYwgVnVpIGzDsm5nIG5o4bqtcCBrZXkhJzsKICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIHZlcmlmeWluZyA9IHRydWU7CiAgICAgIGJ0bi50ZXh0Q29udGVudCA9ICfij7MgxJBBTkcgWMOBQyBUSOG7sEMuLi4nOwogICAgICBidG4uZGlzYWJsZWQgPSB0cnVlOwogICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgICAgY29uc3QgcGluZ09rID0gYXdhaXQgbmV3IFByb21pc2UoKHJlc29sdmUgPT4gewogICAgICAgICAgX3hockNhbGwoewogICAgICAgICAgICBtZXRob2Q6ICdHRVQnLAogICAgICAgICAgICB1cmw6IFNFUlZFUl9CQVNFICsgcHJlZml4ICsgJy9waW5nJywKICAgICAgICAgICAgdGltZW91dDogOGUzLAogICAgICAgICAgICBvbmxvYWQ6IHIgPT4gcmVzb2x2ZShyLnN0YXR1cyA9PT0gMjAwKSwKICAgICAgICAgICAgb25lcnJvcjogKCkgPT4gcmVzb2x2ZShmYWxzZSksCiAgICAgICAgICAgIG9udGltZW91dDogKCkgPT4gcmVzb2x2ZShmYWxzZSkKICAgICAgICAgIH0pOwogICAgICAgIH0pKTsKICAgICAgICBpZiAoIXBpbmdPaykgdGhyb3cgbmV3IEVycm9yKCdLSMOUTkcgS+G6vlQgTuG7kEkgxJDGr+G7okMgU0VSVkVSLiBLaeG7g20gdHJhOiAxKSBVUkwgU0VSVkVSX0JBU0UsIDIpIEFQSV9TRUNSRVQga2jhu5twIEdPRE1PREVfU0VDUkVUIHRyw6puIHNlcnZlciwgMykgxJHDoyBkZXBsb3kvcmVkZXBsb3kuJyk7CiAgICAgICAgY29uc3QgY3VycmVudE9sbSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgICAgY29uc3QgcmVzdWx0ID0gYXdhaXQgZ21Qb3N0KCcvdmVyaWZ5JywgewogICAgICAgICAga2V5LAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgb2xtX3VzZXI6IGN1cnJlbnRPbG0KICAgICAgICB9KTsKICAgICAgICBpZiAocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSByZXN1bHQub2xtX3VzZXIgfHwgcmVzdWx0Lm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgZXJyQm94LmlubmVySFRNTCA9IGDwn5qrIDxiPlTDoGkga2hv4bqjbiBPTE0ga2jDtG5nIGto4bubcCE8L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBLZXkgZMOgbmggY2hvOiA8Yj4ke3NlcnZlck9sbX08L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBIaeG7h24gdOG6oWk6IDxiPiR7Y3VycmVudE9sbX08L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBWdWkgbMOybmcgxJHEg25nIG5o4bqtcCDEkcO6bmcgdMOgaSBraG/huqNuIE9MTSFgOwogICAgICAgICAgICAgIGVyckJveC5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgICAgICAgICAgICBidG4udGV4dENvbnRlbnQgPSAn8J+UkyBLw41DSCBIT+G6oFQnOwogICAgICAgICAgICAgIGJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgICAgIHZlcmlmeWluZyA9IGZhbHNlOwogICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgX3NMUy5zZXQoTFNfS0VZLCBrZXkpOwogICAgICAgICAgX3NMUy5zZXQoTFNfVFlQRSwgcmVzdWx0LnR5cGUgfHwgcmVzdWx0LnBsYW4gfHwgJ1RIVU9ORycpOwogICAgICAgICAgX3NMUy5zZXQoTFNfRVhQLCByZXN1bHQuZXhwaXJlc19hdCB8fCAnJyk7CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IGtleTsKICAgICAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgICAgIHZhbGlkOiB0cnVlLAogICAgICAgICAgICB0eXBlOiByZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiwKICAgICAgICAgICAgZXhwaXJlc19hdDogcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cAogICAgICAgICAgfTsKICAgICAgICAgIGNvbnN0IGtleVR5cGVMYWJlbCA9IChyZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiB8fCAnVEhVT05HJykudG9VcHBlckNhc2UoKTsKICAgICAgICAgIGNvbnN0IGlzUHJlbWl1bSA9IFsgJ1BSRU1JVU0nLCAnVklQJywgJ1VOTElNSVRFRCcgXS5pbmNsdWRlcyhrZXlUeXBlTGFiZWwpOwogICAgICAgICAgbGV0IGV4cGlyeUxpbmUgPSAnJzsKICAgICAgICAgIGNvbnN0IGV4UmF3ID0gcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cCB8fCAnJzsKICAgICAgICAgIGlmIChleFJhdykgewogICAgICAgICAgICBjb25zdCBleHBEYXRlID0gbmV3IERhdGUoZXhSYXcpOwogICAgICAgICAgICBjb25zdCBkYXlzTGVmdCA9IE1hdGguY2VpbCgoZXhwRGF0ZSAtIG5ldyBEYXRlKSAvICgxZTMgKiA2MCAqIDYwICogMjQpKTsKICAgICAgICAgICAgY29uc3QgZXhwU3RyID0gZXhwRGF0ZS50b0xvY2FsZURhdGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgICAgIGlmIChkYXlzTGVmdCA+IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+JHtleHBTdHJ9PC9iPiAoY8OybiA8Yj4ke2RheXNMZWZ0fTwvYj4gbmfDoHkpYDsgZWxzZSBpZiAoZGF5c0xlZnQgPT09IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+SMO0bSBuYXk8L2I+ICgke2V4cFN0cn0pYDsgZWxzZSBleHBpcnlMaW5lID0gYPCfk4UgSOG6v3QgaOG6oW46IDxiPiR7ZXhwU3RyfTwvYj4gPHNwYW4gc3R5bGU9ImNvbG9yOiNmZjQ0NDQ7Ij4oxJHDoyBo4bq/dCBo4bqhbik8L3NwYW4+YDsKICAgICAgICAgIH0KICAgICAgICAgIG92ZXJsYXkucmVtb3ZlKCk7CiAgICAgICAgICBpZiAoIWlzUHJlbWl1bSkgewogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinIUnLAogICAgICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgICAgIGxpbmVzOiBbIGBMb+G6oWkga2V5OiA8Yj4ke2tleVR5cGVMYWJlbH08L2I+YCwgLi4uZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIGA8c3BhbiBzdHlsZT0iY29sb3I6I2ZmYzEwNzsiPuKaoO+4jyBLZXkgdGjGsOG7nW5nOiBDaOG7qWMgbsSDbmcgIkNIVeG6qE4gQuG7iiAxMCDEkEnhu4JNIiBi4buLIHbDtCBoaeG7h3UgaG/DoS48L3NwYW4+YCwgYPCfko4gTsOibmcgY+G6pXAgbMOqbiBQUkVNSVVNIMSR4buDIGTDuW5nIMSR4bqneSDEkeG7pyB0w61uaCBuxINuZyFgIF0sCiAgICAgICAgICAgICAgb25PazogKCkgPT4gY3JlYXRlVUkoKQogICAgICAgICAgICB9KTsKICAgICAgICAgIH0gZWxzZSB7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ/Cfko4nLAogICAgICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgICAgIGxpbmVzOiBbIGBMb+G6oWkga2V5OiA8Yj4ke2tleVR5cGVMYWJlbH08L2I+IPCfko5gLCAuLi5leHBpcnlMaW5lID8gWyBleHBpcnlMaW5lIF0gOiBbXSwgYPCflJMgVOG6pXQgY+G6oyB0w61uaCBuxINuZyDEkcOjIMSRxrDhu6NjIG3hu58ga2hvw6EhYCBdLAogICAgICAgICAgICAgIG9uT2s6ICgpID0+IGNyZWF0ZVVJKCkKICAgICAgICAgICAgfSk7CiAgICAgICAgICB9CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IHN0YXR1cyA9IHJlc3VsdC5faHR0cFN0YXR1czsKICAgICAgICAgIGxldCBtc2cgPSByZXN1bHQubWVzc2FnZSB8fCByZXN1bHQucmVhc29uIHx8IHJlc3VsdC5lcnJvciB8fCAnJzsKICAgICAgICAgIGlmIChzdGF0dXMgPT09IDQwNCB8fCByZXN1bHQuZXJyb3IgPT09ICdOb3QgZm91bmQnKSB7CiAgICAgICAgICAgIG1zZyA9ICfinYwgVGhp4bq/dCBi4buLL0lQIGPDsyB0aOG7gyDEkcOjIGLhu4sga2hvw6EgaG/hurdjIHNhaSDEkcaw4budbmcgZOG6q24gQVBJLiBLaeG7g20gdHJhIEFQSV9TRUNSRVQga2jhu5twIHNlcnZlci4nOwogICAgICAgICAgfSBlbHNlIGlmIChzdGF0dXMgPT09IDQwMykgewogICAgICAgICAgICBtc2cgPSAn4p2MICcgKyAobXNnIHx8ICdUaGnhur90IGLhu4svbeG6oW5nIGtow7RuZyBo4bujcCBs4buHIChtw6F5IOG6o28vcHJveHkvVlBOL3Ryw6xuaCBkdXnhu4d0IGdp4bqjKSDigJQgY8OzIHRo4buDIMSRw6MgYuG7iyBraG/DoSB2xKluaCB2aeG7hW4sIGxpw6puIGjhu4cgYWRtaW4uJyk7CiAgICAgICAgICB9IGVsc2UgaWYgKCFtc2cpIHsKICAgICAgICAgICAgbXNnID0gJ+KdjCBLZXkga2jDtG5nIGjhu6NwIGzhu4chIChLZXlWYXVsdCB04burIGNo4buRaSknOwogICAgICAgICAgfSBlbHNlIHsKICAgICAgICAgICAgbXNnID0gJ+KdjCAnICsgbXNnOwogICAgICAgICAgfQogICAgICAgICAgZXJyQm94LnRleHRDb250ZW50ID0gbXNnICsgKHN0YXR1cyA/IGAgW0hUVFAgJHtzdGF0dXN9XWAgOiAnJyk7CiAgICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgICBidG4udGV4dENvbnRlbnQgPSAn8J+UkyBLw41DSCBIT+G6oFQnOwogICAgICAgICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICBlcnJCb3gudGV4dENvbnRlbnQgPSAn4p2MIEtow7RuZyB0aOG7gyBr4bq/dCBu4buRaSBzZXJ2ZXI6ICcgKyBlLm1lc3NhZ2U7CiAgICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICAgIGJ0bi50ZXh0Q29udGVudCA9ICfwn5STIEvDjUNIIEhP4bqgVCc7CiAgICAgICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgdmVyaWZ5aW5nID0gZmFsc2U7CiAgICAgIH0KICAgIH07CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwta2V5LWlucHV0JykuYWRkRXZlbnRMaXN0ZW5lcigna2V5ZG93bicsIChlID0+IHsKICAgICAgaWYgKGUua2V5ID09PSAnRW50ZXInKSBidG4uY2xpY2soKTsKICAgIH0pKTsKICB9CiAgZnVuY3Rpb24gY3JlYXRlVUkoKSB7CiAgICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJykpIHJldHVybjsKICAgIGxldCB1aVN0eWxlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXVpLXN0eWxlJyk7CiAgICBpZiAoIXVpU3R5bGUpIHsKICAgICAgdWlTdHlsZSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICAgIHVpU3R5bGUuaWQgPSAndGwtdWktc3R5bGUnOwogICAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKHVpU3R5bGUpOwogICAgfQogICAgdWlTdHlsZS50ZXh0Q29udGVudCA9IGdldE1haW5VSVN0eWxlcygpOwogICAgY29uc3Qga2V5VHlwZSA9IEtFWV9TVEFUVVMudHlwZSB8fCBfc0xTLmdldChMU19UWVBFKSB8fCAnVEhVT05HJzsKICAgIGNvbnN0IGtleVR5cGVVcCA9IGtleVR5cGUudG9VcHBlckNhc2UoKTsKICAgIGNvbnN0IGJhZGdlQ2xhc3MgPSBrZXlUeXBlVXAgPT09ICdVTkxJTUlURUQnID8gJ3RsLWJhZGdlIHVubGltaXRlZCcgOiBrZXlUeXBlVXAgPT09ICdQUkVNSVVNJyB8fCBrZXlUeXBlVXAgPT09ICdWSVAnID8gJ3RsLWJhZGdlIHZpcCcgOiAndGwtYmFkZ2UnOwogICAgY29uc3QgYmFkZ2VJY29uID0ga2V5VHlwZVVwID09PSAnVU5MSU1JVEVEJyA/ICfwn5SlIFVOTElNSVRFRCcgOiBrZXlUeXBlVXAgPT09ICdQUkVNSVVNJyB8fCBrZXlUeXBlVXAgPT09ICdWSVAnID8gJ/Cfko4gUFJFTUlVTScgOiAn8J+UkSBUSMav4bucTkcnOwogICAgY29uc3QgZXhwU3RyID0gKCgpID0+IHsKICAgICAgY29uc3QgZSA9IF9zTFMuZ2V0KExTX0VYUCk7CiAgICAgIGlmICghZSkgcmV0dXJuICcnOwogICAgICBjb25zdCBkID0gbmV3IERhdGUoZSk7CiAgICAgIHJldHVybiBpc05hTihkKSA/ICcnIDogYCAoZXhwOiAke2QudG9Mb2NhbGVEYXRlU3RyaW5nKCd2aS1WTicpfSlgOwogICAgfSkoKTsKICAgIGNvbnN0IHRoZW1lQ2FyZHNIVE1MID0gWyAnZGVmYXVsdCcsICdncmF5JywgJ3BpbmsnIF0ubWFwKCh0ID0+IHsKICAgICAgY29uc3QgdEluZm8gPSBnZXRUaGVtZUNvbG9ycyh0KTsKICAgICAgY29uc3QgaXNBY3RpdmUgPSB0ID09PSBDVVJSRU5UX1RIRU1FOwogICAgICByZXR1cm4gYDxkaXYgY2xhc3M9InRsLXRjICR7aXNBY3RpdmUgPyAnYWN0aXZlJyA6ICcnfSIgZGF0YS10PSIke3R9Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC10Yy1wcmV2IiBzdHlsZT0iYmFja2dyb3VuZDoke3RJbmZvLnByZXZpZXdCZ307Ym9yZGVyOjFweCBzb2xpZCAke3RJbmZvLnByZXZpZXdCb3JkZXJ9OyI+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXRjLXByZXYtaW5uZXIiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXRjLXByZXYtdGV4dCIgc3R5bGU9ImNvbG9yOiR7dEluZm8ucHJldmlld1RleHR9OyI+JHt0SW5mby50aGVtZUxhYmVsLnJlcGxhY2UoL15bXlxzXStccy8sICcnKS50b1VwcGVyQ2FzZSgpfTwvc3Bhbj5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtdGMtbGJsIj4ke3RJbmZvLnRoZW1lTGFiZWx9PC9kaXY+XG4gICAgICAgICAgICA8L2Rpdj5gOwogICAgfSkpLmpvaW4oJycpOwogICAgY29uc3QgdGMgPSBnZXRUaGVtZUNvbG9ycyhDVVJSRU5UX1RIRU1FKTsKICAgIGNvbnN0IHdyYXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIHdyYXAuaW5uZXJIVE1MID0gYFxuICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtZmxvYXRCdG4iPuKaoTwvYnV0dG9uPlxuICAgICAgICAgICAgPGRpdiBpZD0idGwtcGFuZWwiIGNsYXNzPSJoaWRkZW4iPlxuICAgICAgICAgICAgICAgICR7dGMucGFuZWxFeHRyYSB8fCAnJ31cbiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1wLWhlYWRlciI+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXAtYnJhbmQiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4+8J+agDwvc3Bhbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJ0bC1wLW5hbWUiPlRIScOKTiBUQUkgVMOZIFThu5hJIC8vIEdPRCBNT0RFPC9zcGFuPlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9IiR7YmFkZ2VDbGFzc30iPiR7YmFkZ2VJY29ufTwvc3Bhbj5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjZweDsiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtc2V0dGluZ3NCdG4iIHRpdGxlPSJDw6BpIMSR4bq3dCBnaWFvIGRp4buHbiI+4pqZPC9idXR0b24+XG4gICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1jbG9zZUJ0biI+4pyVPC9idXR0b24+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgIDwvZGl2PlxuXG4gICAgICAgICAgICAgICAgXHgzYyEtLSBTZXR0aW5ncyBvdmVybGF5IC0tXHgzZVxuICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXNvIiBjbGFzcz0iaGlkZGVuIj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28taGRyIj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIGNsYXNzPSJ0bC1zby10aXRsZSI+4pqZIEPDgEkgxJDhurZUIEdJQU8gREnhu4ZOPC9zcGFuPlxuICAgICAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBpZD0idGwtc29DbG9zZSI+4pyVPC9idXR0b24+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1ib2R5Ij5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWxibCI+8J+OqCBDaOG7jW4gbcOgdSBz4bqvYyBnaWFvIGRp4buHbjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtdGhlbWUtY2FyZHMiPiR7dGhlbWVDYXJkc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1kaXZpZGVyIj48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWhpbnQiPsOBcCBk4bulbmcgbmdheSBs4bqtcCB04bupYyBjaG8gdG/DoG4gYuG7mSBnaWFvIGRp4buHbjxicj5r4buDIGPhuqMgbcOgbiBow6xuaCDEkcSDbmcgbmjhuq1wIHbDoCB0aMO0bmcgYsOhbyBrZXk8L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWRpdmlkZXIiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tbGJsIj7wn5SRIFF14bqjbiBsw70ga2V5PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0bC1jaGFuZ2Uta2V5IiBpZD0idGwtY2hhbmdlS2V5Ij7wn5SEIMSQ4buUSSBLRVk8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWhpbnQiIHN0eWxlPSJtYXJnaW4tdG9wOjRweDsiPlhvw6Ega2V5IGhp4buHbiB04bqhaSB2w6AgcXVheSB24buBIG3DoG4gaMOsbmggxJHEg25nIG5o4bqtcDwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cblxuICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXAtYm9keSI+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN0YXRib3giPlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjQpO2ZvbnQtc2l6ZToxMHB4O3RleHQtdHJhbnNmb3JtOnVwcGVyY2FzZTtmb250LXdlaWdodDo2MDA7Ij4vLyBUcuG6oW5nIHRow6FpIGjhu4cgdGjhu5FuZzwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3RhdHJvdyI+4pyFIE7huqFwIGThu68gbGnhu4d1OiA8c3BhbiBpZD0idGwtcWNvdW50IiBzdHlsZT0iY29sb3I6IzAwZTY3Njtmb250LXdlaWdodDpib2xkO21hcmdpbi1sZWZ0OjVweCI+MDwvc3Bhbj4gY8OidTwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3RhdHJvdyI+8J+UjSBDaOG6vyDEkeG7mTogPHNwYW4gaWQ9InRsLW1vZGUtZGV0ZWN0ZWQiIHN0eWxlPSJjb2xvcjojNGZhY2ZlO2ZvbnQtd2VpZ2h0OmJvbGQ7bWFyZ2luLWxlZnQ6NXB4Ij5QUkFDVElDRTwvc3Bhbj48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXN0YXRyb3ciPvCflJAgS2V5OiA8c3BhbiBzdHlsZT0iY29sb3I6I2ZmYzEwNzsiPiR7a2V5VHlwZX08L3NwYW4+JHtleHBTdHJ9PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJoZWlnaHQ6MXB4O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LCR7dGMuYm9yZGVyfSx0cmFuc3BhcmVudCk7Ij48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTo5LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5nbG93Q29sb3J9O2ZvbnQtZmFtaWx5OidPcmJpdHJvbic7Ij7impkgQ0jhur4gxJDhu5ggVsav4buiVCBSw4BPPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c2VsZWN0IGlkPSJ0bC1tb2RlU2VsZWN0Ij5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJwcmFjdGljZSI+4pqhIEx1eeG7h24gVOG6rXA8L29wdGlvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJleGFtIiBzZWxlY3RlZD7wn5SlIEtp4buDbSBUcmE8L29wdGlvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJ2aWRlbyI+8J+OpSBWaWRlbyBRdWl6PC9vcHRpb24+XG4gICAgICAgICAgICAgICAgICAgICAgICA8L3NlbGVjdD5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTo5LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5nbG93Q29sb3J9O2ZvbnQtZmFtaWx5OidPcmJpdHJvbic7bWFyZ2luLXRvcDo2cHg7Ij7ij7EgVEjhu5xJIEdJQU4gTMOATSBCw4BJIChQSMOaVCk8L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJudW1iZXIiIHN0ZXA9IjAuMDEiIGNsYXNzPSJ0bC1nb2QtaW5wdXQiIGlkPSJ0bC1nb2QtdGltZSJcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBwbGFjZWhvbGRlcj0iVOG7sSByYW5kb20gMTDigJMzMCBwaMO6dCBraGkgY2jGsGEgbmjhuq1wIMK3IG5o4bqtcCB0YXkgxJHhu4MgdMO5eSBjaOG7iW5oICh2ZCAyNS4zMCA9IDI1cDMwcykiPlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6OS41cHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuZ2xvd0NvbG9yfTtmb250LWZhbWlseTonT3JiaXRyb24nO21hcmdpbi10b3A6NnB4OyI+8J+OryDEkGnhu4NtIG3hu6VjIHRpw6p1PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxzZWxlY3QgaWQ9InRsLWdvZC10YXJnZXQtc2NvcmUiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iNyI+N8SRPC9vcHRpb24+XG4gICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSI4Ij44xJE8L29wdGlvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IjkiPjnEkTwvb3B0aW9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iMTAiIHNlbGVjdGVkPjEwxJE8L29wdGlvbj5cbiAgICAgICAgICAgICAgICAgICAgPC9zZWxlY3Q+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1maXJlQnRuIj7wn5KlIENIVeG6qE4gQuG7iiAxMCDEkEnhu4JNPC9idXR0b24+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWNvbnNvbGUiIGlkPSJ0bC1sb2dib3giPjwvZGl2PlxuICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXAtZm9vdGVyIj5cbiAgICAgICAgICAgICAgICAgICAgPHNwYW4+R09EIE1PREUgdjMuNSDigJQgU0VDVVJFIHY1LjEgKHYxNyBhbnRpLWJhbik8L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjVweDsiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0id2lkdGg6NnB4O2hlaWdodDo2cHg7Ym9yZGVyLXJhZGl1czo1MCU7YmFja2dyb3VuZDojMDBlNjc2O2JveC1zaGFkb3c6MCAwIDZweCAjMDBlNjc2O2FuaW1hdGlvbjpjb25uQmxpbmsgMS44cyBpbmZpbml0ZTsiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gaWQ9InRsLXN2clN0YXR1cyI+8J+UtSBTZXJ2ZXI6IE9LPC9zcGFuPlxuICAgICAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKHdyYXApOwogICAgdHJ5IHsKICAgICAgX3NjaGVkdWxlQW5zRmlsZVJlc2N1ZSgpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IGZsb2F0QnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZsb2F0QnRuJyk7CiAgICBjb25zdCBwYW5lbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lbCcpOwogICAgZmxvYXRCdG4ub25jbGljayA9ICgpID0+IHBhbmVsLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGRlbicpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNsb3NlQnRuJykub25jbGljayA9ICgpID0+IHsKICAgICAgcGFuZWwuY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgIGNvbnN0IHNvID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXNvJyk7CiAgICAgIGlmIChzbykgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICB9OwogICAgY29uc3QgaGRyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXAtaGVhZGVyJyk7CiAgICBsZXQgaXNEcmFnZ2luZyA9IGZhbHNlLCBzdGFydFggPSAwLCBzdGFydFkgPSAwLCBpbml0TGVmdCA9IDAsIGluaXRUb3AgPSAwOwogICAgaWYgKGhkcikgewogICAgICBoZHIuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vkb3duJywgKGUgPT4gewogICAgICAgIGlmIChlLnRhcmdldC5pZCA9PT0gJ3RsLWNsb3NlQnRuJyB8fCBlLnRhcmdldC5pZCA9PT0gJ3RsLXNldHRpbmdzQnRuJykgcmV0dXJuOwogICAgICAgIGlzRHJhZ2dpbmcgPSB0cnVlOwogICAgICAgIHN0YXJ0WCA9IGUuY2xpZW50WDsKICAgICAgICBzdGFydFkgPSBlLmNsaWVudFk7CiAgICAgICAgY29uc3QgciA9IHBhbmVsLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgICAgIGluaXRMZWZ0ID0gci5sZWZ0OwogICAgICAgIGluaXRUb3AgPSByLnRvcDsKICAgICAgfSkpOwogICAgfQogICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vtb3ZlJywgKGUgPT4gewogICAgICBpZiAoIWlzRHJhZ2dpbmcpIHJldHVybjsKICAgICAgcGFuZWwuc3R5bGUubGVmdCA9IGluaXRMZWZ0ICsgZS5jbGllbnRYIC0gc3RhcnRYICsgJ3B4JzsKICAgICAgcGFuZWwuc3R5bGUudG9wID0gaW5pdFRvcCArIGUuY2xpZW50WSAtIHN0YXJ0WSArICdweCc7CiAgICAgIHBhbmVsLnN0eWxlLnRyYW5zZm9ybSA9ICdub25lJzsKICAgIH0pKTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNldXAnLCAoKCkgPT4gewogICAgICBpc0RyYWdnaW5nID0gZmFsc2U7CiAgICB9KSk7CiAgICBjb25zdCBzbyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zbycpOwogICAgY29uc3Qgc2V0dGluZ3NCdG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc2V0dGluZ3NCdG4nKTsKICAgIGNvbnN0IHNvQ2xvc2UgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc29DbG9zZScpOwogICAgaWYgKHNldHRpbmdzQnRuICYmIHNvKSB7CiAgICAgIHNldHRpbmdzQnRuLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgICAgY29uc3QgaXNPcGVuID0gIXNvLmNsYXNzTGlzdC5jb250YWlucygnaGlkZGVuJyk7CiAgICAgICAgc28uY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZGVuJyk7CiAgICAgICAgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnRvZ2dsZSgnYWN0aXZlJywgIWlzT3Blbik7CiAgICAgIH07CiAgICB9CiAgICBpZiAoc29DbG9zZSkgewogICAgICBzb0Nsb3NlLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgICAgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgICAgaWYgKHNldHRpbmdzQnRuKSBzZXR0aW5nc0J0bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICAgICAgfTsKICAgIH0KICAgIGlmIChzbykgewogICAgICBzby5xdWVyeVNlbGVjdG9yQWxsKCcudGwtdGMnKS5mb3JFYWNoKChjYXJkID0+IHsKICAgICAgICBjYXJkLmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgKCgpID0+IHsKICAgICAgICAgIGNvbnN0IG5ld1RoZW1lID0gY2FyZC5kYXRhc2V0LnQ7CiAgICAgICAgICBpZiAobmV3VGhlbWUgPT09IENVUlJFTlRfVEhFTUUpIHsKICAgICAgICAgICAgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgICAgICAgIGlmIChzZXR0aW5nc0J0bikgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIHNvLnF1ZXJ5U2VsZWN0b3JBbGwoJy50bC10YycpLmZvckVhY2goKGMgPT4gewogICAgICAgICAgICBjLmNsYXNzTGlzdC50b2dnbGUoJ2FjdGl2ZScsIGMuZGF0YXNldC50ID09PSBuZXdUaGVtZSk7CiAgICAgICAgICB9KSk7CiAgICAgICAgICBhcHBseVRoZW1lTGl2ZShuZXdUaGVtZSk7CiAgICAgICAgICBjb25zdCBleGlzdEZ4ID0gcGFuZWwucXVlcnlTZWxlY3RvcignI3RsLWNvbm4tZngtYmFyLCN0bC1jb25uLWZ4LXBldGFscycpOwogICAgICAgICAgaWYgKGV4aXN0RngpIGV4aXN0RngucmVtb3ZlKCk7CiAgICAgICAgICBjb25zdCBuZXdUYyA9IGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKTsKICAgICAgICAgIGlmIChuZXdUYy5wYW5lbEV4dHJhKSB7CiAgICAgICAgICAgIGNvbnN0IHRtcCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgICAgICB0bXAuaW5uZXJIVE1MID0gbmV3VGMucGFuZWxFeHRyYTsKICAgICAgICAgICAgY29uc3QgZnhFbCA9IHRtcC5maXJzdEVsZW1lbnRDaGlsZDsKICAgICAgICAgICAgaWYgKGZ4RWwpIHBhbmVsLmluc2VydEJlZm9yZShmeEVsLCBwYW5lbC5maXJzdENoaWxkKTsKICAgICAgICAgIH0KICAgICAgICAgIHNldFRpbWVvdXQoKCgpID0+IHsKICAgICAgICAgICAgc28uY2xhc3NMaXN0LmFkZCgnaGlkZGVuJyk7CiAgICAgICAgICAgIGlmIChzZXR0aW5nc0J0bikgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7CiAgICAgICAgICB9KSwgMzIwKTsKICAgICAgICB9KSk7CiAgICAgIH0pKTsKICAgIH0KICAgIGNvbnN0IG1vZGVTZWxlY3QgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZVNlbGVjdCcpOwogICAgY29uc3QgZGV0ZWN0ZWRNb2RlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGUtZGV0ZWN0ZWQnKTsKICAgIGlmIChtb2RlU2VsZWN0KSB7CiAgICAgIG1vZGVTZWxlY3QuYWRkRXZlbnRMaXN0ZW5lcignY2hhbmdlJywgKGZ1bmN0aW9uKCkgewogICAgICAgIGlmIChkZXRlY3RlZE1vZGUpIGRldGVjdGVkTW9kZS50ZXh0Q29udGVudCA9IHRoaXMudmFsdWUudG9VcHBlckNhc2UoKTsKICAgICAgfSkpOwogICAgfQogICAgdmFyIF9nb2RUaW1lQ3VzdG9tID0gZmFsc2U7CiAgICBmdW5jdGlvbiBfcmFuZEV4YW1UaW1lKCkgewogICAgICB2YXIgbSA9IDEwICsgTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogMjEpOwogICAgICB2YXIgc2VjID0gTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogNjApOwogICAgICByZXR1cm4gbSArICcuJyArIFN0cmluZyhzZWMpLnBhZFN0YXJ0KDIsICcwJyk7CiAgICB9CiAgICBmdW5jdGlvbiBfc3luY0dvZFRpbWVBdXRvKCkgewogICAgICB2YXIgaW5wID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10aW1lJyk7CiAgICAgIGlmICghaW5wIHx8IF9nb2RUaW1lQ3VzdG9tKSByZXR1cm47CiAgICAgIGlucC52YWx1ZSA9IF9yYW5kRXhhbVRpbWUoKTsKICAgICAgdHJ5IHsKICAgICAgICB3aW5kb3cuX190bEdvZFRpbWVDdXN0b20gPSBmYWxzZTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0KICAgIHZhciBfZ29kVGltZUVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10aW1lJyk7CiAgICBpZiAoX2dvZFRpbWVFbCkgewogICAgICBbICdpbnB1dCcsICdjaGFuZ2UnLCAnYmx1cicsICdwYXN0ZScsICdrZXlkb3duJyBdLmZvckVhY2goKGZ1bmN0aW9uKGV2KSB7CiAgICAgICAgX2dvZFRpbWVFbC5hZGRFdmVudExpc3RlbmVyKGV2LCAoZnVuY3Rpb24oKSB7CiAgICAgICAgICBfZ29kVGltZUN1c3RvbSA9IHRydWU7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB3aW5kb3cuX190bEdvZFRpbWVDdXN0b20gPSB0cnVlOwogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9KSk7CiAgICAgIH0pKTsKICAgICAgX3N5bmNHb2RUaW1lQXV0bygpOwogICAgfQogICAgYXN5bmMgZnVuY3Rpb24gZm9yY2VGZXRjaFF1ZXN0aW9ucygpIHsKICAgICAgdHJ5IHsKICAgICAgICBmb3JjZUdldE1ldGEoKTsKICAgICAgICBjb25zdCBVVyA9IHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnID8gdW5zYWZlV2luZG93IDogd2luZG93OwogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgaWYgKEFycmF5LmlzQXJyYXkoYnVmKSkgewogICAgICAgICAgICBmb3IgKGxldCBpID0gMDsgaSA8IGJ1Zi5sZW5ndGg7IGkrKykgewogICAgICAgICAgICAgIGNvbnN0IGl0ID0gYnVmW2ldOwogICAgICAgICAgICAgIGlmIChpdCAmJiBpdC51cmwgJiYgaXQudGV4dCkgewogICAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoaXQudXJsLCBpdC50ZXh0KTsKICAgICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHJlc2N1ZUFuc0ZpbGVSZXF1ZXN0KCk7CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgcmV0dXJuIHRydWU7CiAgICAgICAgfQogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCByZXNMaXN0ID0gdHlwZW9mIHBlcmZvcm1hbmNlICE9PSAndW5kZWZpbmVkJyAmJiBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlID8gcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSgncmVzb3VyY2UnKSA6IFtdOwogICAgICAgICAgZm9yIChsZXQgcmkgPSAwOyByaSA8IHJlc0xpc3QubGVuZ3RoOyByaSsrKSB7CiAgICAgICAgICAgIGNvbnN0IHUgPSByZXNMaXN0W3JpXS5uYW1lIHx8ICcnOwogICAgICAgICAgICBpZiAoIXUgfHwgdS5pbmRleE9mKFNFUlZFUl9CQVNFKSAhPT0gLTEpIGNvbnRpbnVlOwogICAgICAgICAgICBpZiAoISh1LmluZGV4T2YoJ2dldC1xdWVzdGlvbicpICE9PSAtMSB8fCB1LmluZGV4T2YoJ2dldC10ZXN0JykgIT09IC0xIHx8IEFQSV9LRVlXT1JEUy5zb21lKChrID0+IHUuaW5kZXhPZihrKSAhPT0gLTEpKSkpIGNvbnRpbnVlOwogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIGNvbnN0IHIyID0gYXdhaXQgZmV0Y2godSwgewogICAgICAgICAgICAgICAgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywKICAgICAgICAgICAgICAgIGNhY2hlOiAnbm8tY2FjaGUnCiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgaWYgKHIyICYmIHIyLm9rKSB7CiAgICAgICAgICAgICAgICBjb25zdCB0MiA9IGF3YWl0IHIyLnRleHQoKTsKICAgICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKHUsIHQyKTsKICAgICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgcmVzY3VlQW5zRmlsZVJlcXVlc3QoKTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgIHJldHVybiB0cnVlOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICBjb25zdCBsYXN0ID0gVVcuX190bF9sYXN0X3FyZXE7CiAgICAgICAgaWYgKGxhc3QgJiYgbGFzdC51cmwpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGZvcHRzID0gewogICAgICAgICAgICAgIG1ldGhvZDogbGFzdC5tZXRob2QgfHwgJ0dFVCcsCiAgICAgICAgICAgICAgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywKICAgICAgICAgICAgICBjYWNoZTogJ25vLWNhY2hlJwogICAgICAgICAgICB9OwogICAgICAgICAgICBpZiAobGFzdC5ib2R5ICYmIChsYXN0Lm1ldGhvZCB8fCAnR0VUJykudG9VcHBlckNhc2UoKSAhPT0gJ0dFVCcpIHsKICAgICAgICAgICAgICBmb3B0cy5oZWFkZXJzID0gewogICAgICAgICAgICAgICAgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQ7IGNoYXJzZXQ9VVRGLTgnLAogICAgICAgICAgICAgICAgJ1gtUmVxdWVzdGVkLVdpdGgnOiAnWE1MSHR0cFJlcXVlc3QnCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgICBmb3B0cy5ib2R5ID0gbGFzdC5ib2R5OwogICAgICAgICAgICB9CiAgICAgICAgICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKGxhc3QudXJsLCBmb3B0cyk7CiAgICAgICAgICAgIGlmIChyZXMub2spIHsKICAgICAgICAgICAgICBjb25zdCB0eHQgPSBhd2FpdCByZXMudGV4dCgpOwogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShsYXN0LnVybCwgdHh0KTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgICAgIGNvbnNvbGUud2FybignW1RMXSByZXBsYXkgZmFpbCcsIGUpOwogICAgICAgICAgfQogICAgICAgIH0KICAgICAgICByZXR1cm4gU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDA7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICByZXR1cm4gZmFsc2U7CiAgICAgIH0KICAgIH0KICAgIGZ1bmN0aW9uIF9hcHBseUV4YW1UaW1lKCkgewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGlucCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGltZScpOwogICAgICAgIGlmICghaW5wKSByZXR1cm47CiAgICAgICAgY29uc3QgbW9kZUVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKTsKICAgICAgICBjb25zdCBtb2RlID0gbW9kZUVsID8gbW9kZUVsLnZhbHVlIDogJ2V4YW0nOwogICAgICAgIGlmICghX2dvZFRpbWVDdXN0b20gJiYgIVN0cmluZyhpbnAudmFsdWUgfHwgJycpLnRyaW0oKSkgX3N5bmNHb2RUaW1lQXV0bygpOwogICAgICAgIGNvbnN0IHMgPSBTdHJpbmcoaW5wLnZhbHVlIHx8ICcnKS50cmltKCkgfHwgJzEwLjAwJzsKICAgICAgICBjb25zdCBwYXJ0cyA9IHMuc3BsaXQoL1suOl0vKTsKICAgICAgICBjb25zdCBtaW5zID0gcGFyc2VJbnQocGFydHNbMF0pIHx8IDA7CiAgICAgICAgbGV0IHNlY3MgPSBwYXJzZUludChwYXJ0c1sxXSB8fCAnMCcpOwogICAgICAgIGlmIChpc05hTihzZWNzKSkgc2VjcyA9IDA7CiAgICAgICAgY29uc3QgdG90YWwgPSBNYXRoLm1heCgzMCwgbWlucyAqIDYwICsgc2Vjcyk7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIHdpbmRvdy50b3RhbF90aW1lID0gdG90YWw7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICBjb25zdCBtbSA9IFN0cmluZyhNYXRoLmZsb29yKHRvdGFsIC8gNjApKS5wYWRTdGFydCgyLCAnMCcpOwogICAgICAgIGNvbnN0IHNzID0gU3RyaW5nKHRvdGFsICUgNjApLnBhZFN0YXJ0KDIsICcwJyk7CiAgICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnRpbWUtY291bnRkb3duLFtjbGFzcyo9Y291bnRkb3duXSxbaWQqPWNvdW50ZG93bl0sW2NsYXNzKj10aW1lcl0sI3RpbWUtbGVmdCwjZXhhbS10aW1lcicpLmZvckVhY2goKGZ1bmN0aW9uKGVsKSB7CiAgICAgICAgICBpZiAoZWwgJiYgZWwudGV4dENvbnRlbnQgJiYgL1xkezEsMn06XGR7Mn0vLnRlc3QoZWwudGV4dENvbnRlbnQpKSBlbC50ZXh0Q29udGVudCA9IG1tICsgJzonICsgc3M7CiAgICAgICAgfSkpOwogICAgICAgIGFkZExvZygn4o+x77iPIMSQ4bq3dCB0aOG7nWkgZ2lhbiBsw6BtIGLDoGk6ICcgKyBtaW5zICsgJyBwaMO6dCAnICsgc2VjcyArICcgZ2nDonkgKCcgKyBtbSArICc6JyArIHNzICsgJykuJywgJ2luZm8nKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0KICAgIGNvbnN0IGZpcmVCdG4gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmlyZUJ0bicpOwogICAgZnVuY3Rpb24gX3RndFNjb3JlVmFsKCkgewogICAgICB0cnkgewogICAgICAgIHZhciBfZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRhcmdldC1zY29yZScpOwogICAgICAgIHZhciBfdiA9IF9lbCA/IHBhcnNlRmxvYXQoX2VsLnZhbHVlKSA6IDEwOwogICAgICAgIGlmICghaXNGaW5pdGUoX3YpKSBfdiA9IDEwOwogICAgICAgIHJldHVybiBNYXRoLm1pbigxMCwgTWF0aC5tYXgoNywgX3YpKTsKICAgICAgfSBjYXRjaCAoXykgewogICAgICAgIHJldHVybiAxMDsKICAgICAgfQogICAgfQogICAgZnVuY3Rpb24gdXBkYXRlRmlyZUxhYmVsKCkgewogICAgICBpZiAoIWZpcmVCdG4pIHJldHVybjsKICAgICAgdmFyIF92ID0gX3RndFNjb3JlVmFsKCk7CiAgICAgIGlmICghaXNQcmVtaXVtS2V5KCkpIHsKICAgICAgICBmaXJlQnRuLmlubmVySFRNTCA9ICfwn5SSIENIVeG6qE4gQuG7ijhJICcgKyBfdiArICcgxJBJ4buCTSAoQ0jhu44gUFJFTUlVTSknOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAoIWZpcmVCdG4uZGlzYWJsZWQpIGZpcmVCdG4udGV4dENvbnRlbnQgPSAn8J+SpSBDSFXhuqhOIELhu4o4SSAnICsgX3YgKyAnIMSQSeG7gk0nOwogICAgfQogICAgaWYgKCFpc1ByZW1pdW1LZXkoKSkgewogICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgZmlyZUJ0bi5zdHlsZS5iYWNrZ3JvdW5kID0gJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzQ0NCwjNjY2KSc7CiAgICAgIGZpcmVCdG4uc3R5bGUuY3Vyc29yID0gJ25vdC1hbGxvd2VkJzsKICAgICAgZmlyZUJ0bi5zdHlsZS5vcGFjaXR5ID0gJzAuNic7CiAgICAgIGZpcmVCdG4udGl0bGUgPSAnQ2jhu6ljIG7Eg25nIG7DoHkgY2jhu4kgZMOgbmggY2hvIGtleSBQUkVNSVVNLiBMacOqbiBo4buHIMSR4buDIG7Dom5nIGPhuqVwISc7CiAgICAgIGZpcmVCdG4ub25jbGljayA9IGUgPT4gewogICAgICAgIGUucHJldmVudERlZmF1bHQoKTsKICAgICAgICBhZGRMb2coJ/CflJIgQ2jhu6ljIG7Eg25nIG7DoHkgecOqdSBj4bqndSBrZXkgUFJFTUlVTSEnLCAnZXJyJyk7CiAgICAgICAgYWRkTG9nKCfwn5KOIExpw6puIGjhu4cgYWRtaW4gxJHhu4MgbsOibmcgY+G6pXAga2V5IFBSRU1JVU0uJywgJ3dhcm4nKTsKICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgaWNvbjogJ/CflJInLAogICAgICAgICAgdGl0bGU6ICdZw4pVIEPhuqZVIEtFWSBQUkVNSVVNJywKICAgICAgICAgIGxpbmVzOiBbICdDaOG7qWMgbsSDbmcgPGI+IkNIVeG6qE4gQuG7iiAxMCDEkEnhu4JNIjwvYj4gY2jhu4kgZMOgbmggY2hvIGtleSBQUkVNSVVNIScsIGBLZXkgY+G7p2EgYuG6oW4gbMOgIGtleSA8Yj4keyhLRVlfU1RBVFVTLnR5cGUgfHwgJ1RIxq/hu5xORycpLnRvVXBwZXJDYXNlKCl9PC9iPi5gLCAn8J+SjiBMacOqbiBo4buHIGFkbWluIMSR4buDIG7Dom5nIGPhuqVwIGzDqm4gUFJFTUlVTSEnIF0KICAgICAgICB9KTsKICAgICAgfTsKICAgIH0gZWxzZSB7CiAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICBmaXJlQnRuLm9uY2xpY2sgPSBhc3luYyAoKSA9PiB7CiAgICAgICAgYWRkTG9nKCfwn5SNIMSQ4buTbmcgYuG7mSBk4buvIGxp4buHdSB0aMO0IHThu6sgT0xNLi4uJywgJ2luZm8nKTsKICAgICAgICBhd2FpdCBmb3JjZUZldGNoUXVlc3Rpb25zKCk7CiAgICAgICAgZm9yY2VHZXRNZXRhKCk7CiAgICAgICAgaWYgKCFTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCAhU0VTU0lPTi5tZXRhLmlkX2NhdGUpIHsKICAgICAgICAgIGFkZExvZygn4p2MIENoxrBhIGPDsyBJRCB1c2VyL2NhdGUgKHVzZXI9JyArIChTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCAnPycpICsgJywgY2F0ZT0nICsgKFNFU1NJT04ubWV0YS5pZF9jYXRlIHx8ICc/JykgKyAnKS4gSMOjeSBGNSBob+G6t2MgY2jhu50gdOG6o2kgeG9uZyBjw6J1IGjhu49pLicsICdlcnInKTsKICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgIGljb246ICfimqDvuI8nLAogICAgICAgICAgICB0aXRsZTogJ1RISeG6vlUgROG7riBMSeG7hlUnLAogICAgICAgICAgICBsaW5lczogWyAnQ2jGsGEgbmjhuq1uIMSRxrDhu6NjIElEIHTDoGkga2hv4bqjbiAvIGLDoGkgdOG6rXAgdOG7qyB0cmFuZyBPTE0uPGJyPlZ1aSBsw7JuZyBGNSB0cmFuZywgxJHhu6NpIGRhbmggc8OhY2ggY8OidSBo4buPaSBu4bqhcCB4b25nIHLhu5NpIGLhuqVtIGzhuqFpLicgXQogICAgICAgICAgfSk7CiAgICAgICAgICByZXR1cm47CiAgICAgICAgfQogICAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID09PSAwKSB7CiAgICAgICAgICBpZiAoIV9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnMoZmFsc2UpKSB7CiAgICAgICAgICAgIGFkZExvZygn4p2MIENoxrBhIG7huqFwIMSRxrDhu6NjIGPDonUgaOG7j2kuIEjDo3kgRjUgdHJhbmcgaG/hurdjIGzDoG0gbeG7m2kgYsOgaSB04bqtcC4nLCAnZXJyJyk7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ/Cfk60nLAogICAgICAgICAgICAgIHRpdGxlOiAnQ0jGr0EgQ8OTIEPDglUgSOG7jkknLAogICAgICAgICAgICAgIGxpbmVzOiBbICdEYW5oIHPDoWNoIGPDonUgaOG7j2kgxJFhbmcgdHLhu5FuZy4gRjUgdHJhbmcgYsOgaSB04bqtcCBy4buTaSBi4bqlbSBs4bqhaS4nIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGFkZExvZygn4pyFIETDuW5nICcgKyBTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoICsgJyBjw6J1IGThu7FuZyB04burIMSRw6FwIMOhbiBraG8vc2VydmVyIMSR4buDIG7hu5lwLicsICdvaycpOwogICAgICAgIH0KICAgICAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgICAgIGNvbnN0IG1vZGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZVNlbGVjdCcpLnZhbHVlOwogICAgICAgIF9zeW5jR29kVGltZUF1dG8oKTsKICAgICAgICBjb25zdCB0aW1lX3N0ciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1nb2QtdGltZScpLnZhbHVlOwogICAgICAgIF9hcHBseUV4YW1UaW1lKCk7CiAgICAgICAgZmlyZUJ0bi5kaXNhYmxlZCA9IHRydWU7CiAgICAgICAgZmlyZUJ0bi50ZXh0Q29udGVudCA9ICfij7MgxJBBTkcgWOG7rCBMw50gVFLDik4gU0VSVkVSLi4uJzsKICAgICAgICBhZGRMb2coJ/CfmoAgR+G7rWkgZOG7ryBsaeG7h3UgdGjDtCBsw6puIHNlcnZlciAobW9kZTogJyArIG1vZGUgKyAnKS4uLicsICd3YXJuJyk7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGxldCByZXN1bHQgPSBudWxsOwogICAgICAgICAgZm9yIChsZXQgX2ZhID0gMDsgX2ZhIDwgMjsgX2ZhKyspIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICByZXN1bHQgPSBhd2FpdCBnbVBvc3QoJy9maXJlJywgewogICAgICAgICAgICAgICAga2V5LAogICAgICAgICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgICAgICAgc2Vzc2lvbjogewogICAgICAgICAgICAgICAgICByYXdfcXVlc3Rpb25zOiBTRVNTSU9OLnJhd19xdWVzdGlvbnMsCiAgICAgICAgICAgICAgICAgIGFuc3dlcnM6IFtdLmNvbmNhdChTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzIHx8IFtdLCBTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKSwKICAgICAgICAgICAgICAgICAgbWV0YTogU0VTU0lPTi5tZXRhLAogICAgICAgICAgICAgICAgICB2aWRlb19sZW5ndGg6IFNFU1NJT04udmlkZW9fbGVuZ3RoCiAgICAgICAgICAgICAgICB9LAogICAgICAgICAgICAgICAgbW9kZSwKICAgICAgICAgICAgICAgIHRpbWVfc3RyLAogICAgICAgICAgICAgICAgZ3JhZGU6IHdpbmRvdy5ncmFkZSB8fCB3aW5kb3cuaWRfZ3JhZGUgfHwgJzEwJywKICAgICAgICAgICAgICAgIHRhcmdldF9zY29yZTogU3RyaW5nKF90Z3RTY29yZVZhbCgpKSwKICAgICAgICAgICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpIHx8ICcnCiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgYnJlYWs7CiAgICAgICAgICAgIH0gY2F0Y2ggKF9mZSkgewogICAgICAgICAgICAgIGlmIChfZmEgPT09IDApIHsKICAgICAgICAgICAgICAgIGFkZExvZygn4pqg77iPIE3huqV0IG3huqFuZyBraGkgZ+G7rWkgc2VydmVyIOKAlCB04buxIHRo4butIGzhuqFpIHNhdSAxLjVzLi4uJywgJ3dhcm4nKTsKICAgICAgICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKChyID0+IHNldFRpbWVvdXQociwgMTUwMCkpKTsKICAgICAgICAgICAgICAgIGNvbnRpbnVlOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgICB0aHJvdyBfZmU7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIGlmIChyZXN1bHQgJiYgcmVzdWx0LnJldm9rZWQpIHsKICAgICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnU2VydmVyIHRodSBo4buTaSBxdXnhu4FuOiB0aGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBpZiAoIShyZXN1bHQuc3VjY2VzcyB8fCByZXN1bHQudmFsaWQpKSB7CiAgICAgICAgICAgIGNvbnN0IHN0ID0gcmVzdWx0Ll9odHRwU3RhdHVzOwogICAgICAgICAgICBjb25zdCBtc2cgPSByZXN1bHQubWVzc2FnZSB8fCAnTOG7l2kga2jDtG5nIHjDoWMgxJHhu4tuaCB04burIHNlcnZlcic7CiAgICAgICAgICAgIGFkZExvZygn4p2MIFNlcnZlciB04burIGNo4buRaTogJyArIG1zZywgJ2VycicpOwogICAgICAgICAgICBpZiAoc3QgPT09IDQwMSkgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn8J+UkicsCiAgICAgICAgICAgICAgdGl0bGU6ICdLRVkgS0jDlE5HIEjhu6JQIEzhu4YnLAogICAgICAgICAgICAgIGxpbmVzOiBbIG1zZywgJ1Z1aSBsw7JuZyBuaOG6rXAga2V5IGjhu6NwIGzhu4cgaG/hurdjIGxpw6puIGjhu4cgYWRtaW4uJyBdCiAgICAgICAgICAgIH0pOyBlbHNlIGlmIChzdCA9PT0gNDAzKSBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5KOJywKICAgICAgICAgICAgICB0aXRsZTogJ0PhuqZOIEtFWSBQUkVNSVVNJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2cgXQogICAgICAgICAgICB9KTsgZWxzZSBpZiAoc3QgPT09IDQyOSkgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4o+zJywKICAgICAgICAgICAgICB0aXRsZTogJ1FVw4EgVOG6pk4gU1XhuqRUJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2csICdWdWkgbMOybmcgY2jhu50gdsOgaSBwaMO6dCBy4buTaSB0aOG7rSBs4bqhaS4nIF0KICAgICAgICAgICAgfSk7IGVsc2Ugc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgICB0aXRsZTogJ0tIw5RORyBO4buYUCDEkMav4buiQycsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGFkZExvZygn8J+TpCBTZXJ2ZXIgxJHDoyBk4buxbmcgeG9uZyBiw6BpIOKAlCDEkWFuZyBn4butaSBsw6puIE9MTS4uLicsICdpbmZvJyk7CiAgICAgICAgICBfYXBwbHlFeGFtVGltZSgpOwogICAgICAgICAgaWYgKHJlc3VsdC5zdW1tYXJ5ICYmIEFycmF5LmlzQXJyYXkocmVzdWx0LnN1bW1hcnkuaXRlbXMpICYmIHJlc3VsdC5zdW1tYXJ5Lml0ZW1zLmxlbmd0aCkgewogICAgICAgICAgICBhZGRMb2coJ/Cfp64gU2VydmVyIMSRw6MgZ2nhuqNpICcgKyAocmVzdWx0LnN1bW1hcnkuY291bnQgfHwgcmVzdWx0LnN1bW1hcnkuaXRlbXMubGVuZ3RoKSArICcgY8OidSAobW9kZTogJyArIChyZXN1bHQuc3VtbWFyeS5tb2RlIHx8IG1vZGUpICsgJykuJywgJ2luZm8nKTsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IGNzcmYgPSBTRVNTSU9OLm1ldGEuY3NyZl90b2tlbiB8fCBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCdtZXRhW25hbWU9ImNzcmYtdG9rZW4iXScpPy5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSB8fCAnJzsKICAgICAgICAgIGxldCByZXNwb25zZSA9IG51bGw7CiAgICAgICAgICBmb3IgKGxldCBfc2EgPSAwOyBfc2EgPCAyOyBfc2ErKykgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIHJlc3BvbnNlID0gYXdhaXQgZmV0Y2gocmVzdWx0LmVuZHBvaW50IHx8ICcvY291cnNlL3RlYWNoZXItc3RhdGljJywgewogICAgICAgICAgICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgICAgICAgICAgICBjcmVkZW50aWFsczogJ2luY2x1ZGUnLAogICAgICAgICAgICAgICAgaGVhZGVyczogewogICAgICAgICAgICAgICAgICAnY29udGVudC10eXBlJzogJ2FwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZDsgY2hhcnNldD1VVEYtOCcsCiAgICAgICAgICAgICAgICAgICd4LWNzcmYtdG9rZW4nOiBjc3JmLAogICAgICAgICAgICAgICAgICAneC1yZXF1ZXN0ZWQtd2l0aCc6ICdYTUxIdHRwUmVxdWVzdCcKICAgICAgICAgICAgICAgIH0sCiAgICAgICAgICAgICAgICBib2R5OiByZXN1bHQucGFyYW1zX3N0cgogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICAgIGlmIChyZXNwb25zZS5vayB8fCBfc2EgPT09IDEpIGJyZWFrOwogICAgICAgICAgICAgIGFkZExvZygn4pqg77iPIE9MTSB0cuG6oyBIVFRQICcgKyByZXNwb25zZS5zdGF0dXMgKyAnIOKAlCB0aOG7rSBs4bqhaSBzYXUgMS44cy4uLicsICd3YXJuJyk7CiAgICAgICAgICAgICAgYXdhaXQgbmV3IFByb21pc2UoKHIgPT4gc2V0VGltZW91dChyLCAxODAwKSkpOwogICAgICAgICAgICB9IGNhdGNoIChfc2UpIHsKICAgICAgICAgICAgICBpZiAoX3NhID09PSAwKSB7CiAgICAgICAgICAgICAgICBhZGRMb2coJ+KaoO+4jyBN4bqldCBt4bqhbmcga2hpIG7hu5lwIE9MTSDigJQgdGjhu60gbOG6oWkgc2F1IDJzLi4uJywgJ3dhcm4nKTsKICAgICAgICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKChyID0+IHNldFRpbWVvdXQociwgMmUzKSkpOwogICAgICAgICAgICAgICAgY29udGludWU7CiAgICAgICAgICAgICAgfQogICAgICAgICAgICAgIHRocm93IF9zZTsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgaWYgKHJlc3BvbnNlLm9rKSB7CiAgICAgICAgICAgIGFkZExvZygn4pyFIE7hu5lwIGLDoGkgdGjDoG5oIGPDtG5nISBLaeG7g20gdHJhIMSRaeG7g20gT0xNLicsICdvaycpOwogICAgICAgICAgICBmaXJlQnRuLnRleHRDb250ZW50ID0gJ+KchSBUSMOATkggQ8OUTkchJzsKICAgICAgICAgICAgZmlyZUJ0bi5zdHlsZS5iYWNrZ3JvdW5kID0gJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzAwYjA5YiwjMDBlNjc2KSc7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KchScsCiAgICAgICAgICAgICAgdGl0bGU6ICdO4buYUCBCw4BJIFRIw4BOSCBDw5RORycsCiAgICAgICAgICAgICAgbGluZXM6IFsgJ1NlcnZlciDEkcOjIHjhu60gbMO9IDxiPicgKyAocmVzdWx0LnN1bW1hcnkgPyByZXN1bHQuc3VtbWFyeS5jb3VudCB8fCAwIDogU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCkgKyAnPC9iPiBjw6J1IHbDoCBn4butaSBsw6puIE9MTS4nLCAnVHJhbmcgc+G6vSB04buxIHThuqNpIGzhuqFpIHNhdSB2w6BpIGdpw6J5LicgXQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgc2V0VGltZW91dCgoKCkgPT4gd2luZG93LmxvY2F0aW9uLnJlbG9hZCgpKSwgMjUwMCk7CiAgICAgICAgICB9IGVsc2UgewogICAgICAgICAgICBhZGRMb2coJ+KdjCBPTE0gdHLhuqMgduG7gSBs4buXaSBIVFRQICcgKyByZXNwb25zZS5zdGF0dXMsICdlcnInKTsKICAgICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn4p2MJywKICAgICAgICAgICAgICB0aXRsZTogJ07hu5hQIELDgEkgVEjhuqRUIELhuqBJJywKICAgICAgICAgICAgICBsaW5lczogWyAnTcOheSBjaOG7pyBPTE0gdHLhuqMgbOG7l2kgSFRUUCAnICsgcmVzcG9uc2Uuc3RhdHVzICsgJy48YnI+VGjhu60gRjUgdHJhbmcgcuG7k2kgYuG6pW0gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICBmaXJlQnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICAgIGFkZExvZygn4p2MIEzhu5dpOiAnICsgZS5tZXNzYWdlLCAnZXJyJyk7CiAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICBpY29uOiAn8J+MkCcsCiAgICAgICAgICAgIHRpdGxlOiAnTOG7lkkgS+G6vlQgTuG7kEknLAogICAgICAgICAgICBsaW5lczogWyAnS2jDtG5nIGvhur90IG7hu5FpIMSRxrDhu6NjIHNlcnZlci9PTE06IDxiPicgKyAoZS5tZXNzYWdlIHx8ICcnKSArICc8L2I+JyBdCiAgICAgICAgICB9KTsKICAgICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICAgIH0KICAgICAgfTsKICAgIH0KICAgIHZhciBfdGd0U2VsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10YXJnZXQtc2NvcmUnKTsKICAgIGlmIChfdGd0U2VsKSB7CiAgICAgIF90Z3RTZWwuYWRkRXZlbnRMaXN0ZW5lcignY2hhbmdlJywgdXBkYXRlRmlyZUxhYmVsKTsKICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICB9CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtY2hhbmdlS2V5Jykub25jbGljayA9ICgpID0+IHsKICAgICAgc2hvd0NvbmZpcm1Nb2RhbCh7CiAgICAgICAgaWNvbjogJ/CflIQnLAogICAgICAgIHRpdGxlOiAnxJDhu5RJIEtFWT8nLAogICAgICAgIGxpbmVzOiBbICdLZXkgaGnhu4duIHThuqFpIHPhur0gYuG7iyA8Yj54b8OhIGhvw6BuIHRvw6BuPC9iPi4nLCAnQuG6oW4gc+G6vSDEkcaw4bujYyDEkcawYSB24buBIG3DoG4gaMOsbmggxJHEg25nIG5o4bqtcC4nIF0sCiAgICAgICAgb2tUZXh0OiAn8J+UhCDEkOG7lEkgS0VZJywKICAgICAgICBjYW5jZWxUZXh0OiAnSOG7plknLAogICAgICAgIG9uT2s6ICgpID0+IHsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19UWVBFKTsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgICAgICBLRVlfU1RBVFVTID0gewogICAgICAgICAgICB2YWxpZDogZmFsc2UsCiAgICAgICAgICAgIHR5cGU6IG51bGwsCiAgICAgICAgICAgIGV4cGlyZXNfYXQ6IG51bGwKICAgICAgICAgIH07CiAgICAgICAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgICAgICAgdG9rZW46IG51bGwsCiAgICAgICAgICAgIGV4cDogMCwKICAgICAgICAgICAgZnBIYXNoOiBudWxsLAogICAgICAgICAgICBzZXE6IDEKICAgICAgICAgIH07CiAgICAgICAgICBDVVJSRU5UX0RFVklDRSA9ICcnOwogICAgICAgICAgcGFuZWwucmVtb3ZlKCk7CiAgICAgICAgICBmbG9hdEJ0bi5yZW1vdmUoKTsKICAgICAgICAgIGJ1aWxkTG9ja1NjcmVlbigpOwogICAgICAgIH0KICAgICAgfSk7CiAgICB9OwogICAgYWRkTG9nKCfinIUgR09EIE1PRCBjb25uZWN0b3Igc3VjY2VzcycsICdvaycpOwogICAgdHJ5IHsKICAgICAgX2ZldGNoRmVhdHVyZU1hbmlmZXN0KENVUlJFTlRfS0VZKS5jYXRjaCgoZnVuY3Rpb24oKSB7fSkpOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGluamVjdFBhZ2VIb29rKCk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgc2V0dXBLVkJ1ZlJlYWRlcigpOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIF9zdGFydEFudGlEZWJ1ZygpOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IF91MCA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgIF9sYXN0T2xtVXNlciA9IF91MCAmJiBfdTAgIT09ICdLaG9uZ1hhY0RpbmgnID8gX3UwIDogJyc7CiAgICAgIGlmIChfYWNjb3VudFBhZ2UoKSkgX2Vuc3VyZU9sbUxvZyhfbGFzdE9sbVVzZXIpOwogICAgfSBjYXRjaCAoXykge30KICAgIHNldEludGVydmFsKCgoKSA9PiBfcmVmcmVzaE9sbUFjY291bnQoZmFsc2UpKSwgMmUzKTsKICAgIHRyeSB7CiAgICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdmb2N1cycsICgoKSA9PiBfcmVmcmVzaE9sbUFjY291bnQodHJ1ZSkpKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncGFnZXNob3cnLCAoKCkgPT4gX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpKSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgc2V0SW50ZXJ2YWwoKCgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBpZiAoX2FjY291bnRQYWdlKCkpIF9lbnN1cmVPbG1Mb2coX2xhc3RPbG1Vc2VyKTsgZWxzZSBfcmVtb3ZlT2xtTG9nUm93cygpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSksIDZlMyk7CiAgICBhZGRMb2coJ+KEue+4jyDEkGFuZyBjaOG7nSBu4bqhcCBjw6J1IGjhu49pLi4uJywgJ2luZm8nKTsKICAgIGlmICghaXNQcmVtaXVtS2V5KCkpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gS2V5IHRoxrDhu51uZzogQ2jhu6ljIG7Eg25nICJDSFXhuqhOIELhu4ogMTAgxJBJ4buCTSIgYuG7iyBraG/DoSEnLCAnd2FybicpOwogICAgICBhZGRMb2coJ/Cfko4gTsOibmcgY+G6pXAgUFJFTUlVTSDEkeG7gyBt4bufIGtob8OhIHRvw6BuIGLhu5kgdMOtbmggbsSDbmcuJywgJ3dhcm4nKTsKICAgIH0gZWxzZSB7CiAgICAgIGFkZExvZygn8J+SjiBLZXkgUFJFTUlVTTogVOG6pXQgY+G6oyB0w61uaCBuxINuZyDEkcOjIMSRxrDhu6NjIG3hu58ga2hvw6EhJywgJ29rJyk7CiAgICAgIF9zdGFydEhlYXJ0YmVhdCgpOwogICAgfQogICAgZm9yY2VHZXRNZXRhKCk7CiAgICByZWZyZXNoU3ViamVjdFRpdGxlVUkoKTsKICAgIF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpOwogIH0KICBmdW5jdGlvbiBfY2FuY2VsQmFua0ZhbGxiYWNrKCkgewogICAgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgewogICAgICBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsKICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsKICAgIH0KICAgIF9iYW5rUmV0cnkgPSAwOwogIH0KICBsZXQgX2JhbmtOYXZUaW1lciA9IG51bGw7CiAgZnVuY3Rpb24gX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCkgewogICAgdHJ5IHsKICAgICAgaWYgKCFpc0V4ZXJjaXNlUGFnZSgpKSB7CiAgICAgICAgX2NhbmNlbEJhbmtGYWxsYmFjaygpOwogICAgICAgIGlmICghX2JhbmtOYXZUaW1lcikgewogICAgICAgICAgX2JhbmtOYXZUaW1lciA9IHNldEludGVydmFsKCgoKSA9PiB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgaWYgKGlzRXhlcmNpc2VQYWdlKCkpIHsKICAgICAgICAgICAgICAgIGlmIChfYmFua05hdlRpbWVyKSB7CiAgICAgICAgICAgICAgICAgIGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7CiAgICAgICAgICAgICAgICAgIF9iYW5rTmF2VGltZXIgPSBudWxsOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCk7CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgfSksIDRlMyk7CiAgICAgICAgfQogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBpZiAoX2JhbmtOYXZUaW1lcikgewogICAgICAgIGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7CiAgICAgICAgX2JhbmtOYXZUaW1lciA9IG51bGw7CiAgICAgIH0KICAgICAgX2NhbmNlbEJhbmtGYWxsYmFjaygpOwogICAgICBfYmFua1JldHJ5ID0gMDsKICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2ssIDI1MDApOwogICAgICBhZGRMb2coJ+KPsyBUcmFuZyBiw6BpIHThuq1wOiBzYXUgMi41cyBu4bq/dSBjaMawYSBu4bqhcCBjw6J1IGjhu49pIHPhur0gdOG7sSB0cmEga2hvIMSRw6FwIMOhbiBzZXJ2ZXIgKHRo4butIGzhuqFpIG5oYW5oIDZzLCAxMnMsIDIwcywgMzBzLCA0NXMpLicsICdpbmZvJyk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICB0cnkgewogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2hhc2hjaGFuZ2UnLCAoKCkgPT4gX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCkpKTsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwb3BzdGF0ZScsICgoKSA9PiBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKSkpOwogIH0gY2F0Y2ggKF8pIHt9CiAgZnVuY3Rpb24gX2VzY0JhbmsocykgewogICAgcmV0dXJuIFN0cmluZyhzID09IG51bGwgPyAnJyA6IHMpLnJlcGxhY2UoLyYvZywgJyZhbXA7JykucmVwbGFjZSgvPC9nLCAnJmx0OycpLnJlcGxhY2UoLz4vZywgJyZndDsnKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrKCkgewogICAgaWYgKCFpc0V4ZXJjaXNlUGFnZSgpKSByZXR1cm47CiAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHJldHVybjsKICAgIGZvcmNlR2V0TWV0YSgpOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA9IGRldGVjdFN1YmplY3ROYW1lKCkgfHwgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJzsKICAgIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA9IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJyc7CiAgICBTRVNTSU9OLm1ldGEuaWRfY2F0ZSA9IFNFU1NJT04ubWV0YS5pZF9jYXRlIHx8IHJpcElkRnJvbVVybCgpOwogICAgdHJ5IHsKICAgICAgY29uc3QgX2V4S2V5ID0gU3RyaW5nKFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlIHx8ICcnKSArICd8JyArIFN0cmluZyhTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJycpICsgJ3wnICsgU3RyaW5nKFNFU1NJT04ubWV0YS5pZF9jYXRlIHx8ICcnKTsKICAgICAgaWYgKFNFU1NJT04ubWV0YS5fbGFzdEV4S2V5ICYmIFNFU1NJT04ubWV0YS5fbGFzdEV4S2V5ICE9PSBfZXhLZXkpIHsKICAgICAgICBTRVNTSU9OLmJhbmtBbnN3ZXJzID0gW107CiAgICAgICAgU0VTU0lPTi5hbnNGaWxlQW5zd2VycyA9IFtdOwogICAgICB9CiAgICAgIFNFU1NJT04ubWV0YS5fbGFzdEV4S2V5ID0gX2V4S2V5OwogICAgfSBjYXRjaCAoXykge30KICAgIHJlZnJlc2hTdWJqZWN0VGl0bGVVSSgpOwogICAgY29uc3QgY2F0ZSA9IFNFU1NJT04ubWV0YS5pZF9jYXRlOwogICAgaWYgKCFjYXRlICYmICFTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lKSB7CiAgICAgIGFkZExvZygn4oS577iPIENoxrBhIHjDoWMgxJHhu4tuaCBtw6MgbcO0biAoaWRfY2F0ZSkgLyB0w6puIG3DtG4gxJHhu4MgdHJhIGtobyDEkcOhcCDDoW4uJywgJ3dhcm4nKTsKICAgICAgcmV0dXJuOwogICAgfQogICAgYWRkTG9nKCfwn5SOIFRyYSBraG8gxJHDoXAgw6FuIHNlcnZlciAobOG6p24gdGjhu60gJyArIChfYmFua1JldHJ5ICsgMSkgKyAnKTogJyArIChTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lID8gJ23DtG4gJyArIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgOiAnbcO0biAnICsgY2F0ZSkgKyAnLi4uJywgJ2luZm8nKTsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hbnN3ZXJzL2xvb2t1cCcsIHsKICAgICAgICBrZXk6IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSksCiAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgIGNhdGU6IGNhdGUgfHwgJycsCiAgICAgICAgc3ViamVjdDogU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJywKICAgICAgICBleGVyY2lzZV90aXRsZTogU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnLAogICAgICAgIGNvdXJzZXdhcmU6IFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlIHx8ICcnLAogICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpCiAgICAgIH0pOwogICAgICBjb25zdCBoYXNJdGVtcyA9IHIgJiYgci5mb3VuZCAmJiAoQXJyYXkuaXNBcnJheShyLml0ZW1zKSAmJiByLml0ZW1zLmxlbmd0aCB8fCBBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGgpOwogICAgICBpZiAoaGFzSXRlbXMpIHsKICAgICAgICBsZXQgc2NvcGVkID0gW107CiAgICAgICAgbGV0IG1hdGNoZWRFeCA9IG51bGw7CiAgICAgICAgaWYgKHIubWF0Y2hlZF9leGVyY2lzZSAmJiBBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGgpIHsKICAgICAgICAgIG1hdGNoZWRFeCA9IHIuZXhlcmNpc2VzLmZpbmQoKGV4ID0+IGV4LmtleSA9PT0gci5tYXRjaGVkX2V4ZXJjaXNlLmtleSkpIHx8IHIuZXhlcmNpc2VzLmZpbmQoKGV4ID0+IGV4LnRpdGxlID09PSByLm1hdGNoZWRfZXhlcmNpc2UudGl0bGUpKSB8fCBudWxsOwogICAgICAgIH0KICAgICAgICBpZiAobWF0Y2hlZEV4ICYmIChtYXRjaGVkRXguaXRlbXMgfHwgW10pLmxlbmd0aCkgc2NvcGVkID0gbWF0Y2hlZEV4Lml0ZW1zOyBlbHNlIGlmIChBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGggPT09IDEgJiYgKHIuZXhlcmNpc2VzWzBdLml0ZW1zIHx8IFtdKS5sZW5ndGgpIHNjb3BlZCA9IHIuZXhlcmNpc2VzWzBdLml0ZW1zOyBlbHNlIHNjb3BlZCA9IHIuaXRlbXMgfHwgW107CiAgICAgICAgU0VTU0lPTi5iYW5rQW5zd2VycyA9IHNjb3BlZDsKICAgICAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgICAgIF9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnModHJ1ZSk7CiAgICAgICAgcmVuZGVyQW5zd2Vyc0Jsb2NrKHNjb3BlZCwgJ/Cfk5ogS2hvIHNlcnZlcjogJyArIChyLnN1YmplY3QgfHwgJ03DtG4nKSArIChtYXRjaGVkRXggPyAnIMK3ICcgKyAobWF0Y2hlZEV4LnRpdGxlIHx8ICdCw6BpIHThuq1wJykgOiAnJykgKyAnIOKAlCAnICsgc2NvcGVkLmxlbmd0aCArICcgY8OidSwgxJHhuql5IHh14buRbmcgbG9nIScpOwogICAgICAgIGFkZExvZygn4pyFIEtobyBzZXJ2ZXIgY8OzICcgKyBzY29wZWQubGVuZ3RoICsgJyDEkcOhcCDDoW4gY2hvIGLDoGkgdOG6rXAgxJFhbmcgbeG7nyDigJQgxJHDoyBoaeG7g24gdGjhu4sgeHXhu5FuZyBkxrDhu5tpIScsICdvaycpOwogICAgICB9IGVsc2UgewogICAgICAgIGFkZExvZygn4oS577iPIEtobyBzZXJ2ZXIgY2jGsGEgY8OzIMSRw6FwIMOhbiBjaG8gJyArIChTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICdtw7RuICcgKyAoY2F0ZSB8fCAnPycpKSArICcgYsOgaSB04bqtcCBuw6B5LicsICd3YXJuJyk7CiAgICAgICAgX2JhbmtSZXRyeSsrOwogICAgICAgIGlmIChfYmFua1JldHJ5IDw9IDUpIHsKICAgICAgICAgIGNvbnN0IHdhaXRNcyA9IFsgNmUzLCAxMmUzLCAyZTQsIDNlNCwgNDVlMyBdW19iYW5rUmV0cnkgLSAxXSB8fCA0NWUzOwogICAgICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2ssIHdhaXRNcyk7CiAgICAgICAgfQogICAgICB9CiAgICB9IGNhdGNoIChlKSB7CiAgICAgIGFkZExvZygn4pqg77iPIFRyYSBraG8gxJHDoXAgw6FuIGzhu5dpOiAnICsgKGUgJiYgZS5tZXNzYWdlIHx8IGUpLCAnZXJyJyk7CiAgICAgIF9iYW5rUmV0cnkrKzsKICAgICAgaWYgKF9iYW5rUmV0cnkgPD0gNSkgewogICAgICAgIGNvbnN0IHdhaXRNcyA9IFsgNmUzLCAxMmUzLCAyZTQsIDNlNCwgNDVlMyBdW19iYW5rUmV0cnkgLSAxXSB8fCA0NWUzOwogICAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCB3YWl0TXMpOwogICAgICB9CiAgICB9CiAgfQogIGxldCBfbGFzdEFuc0ZpbGVLZXkgPSAnJzsKICBsZXQgX3BlbmRpbmdBbnNGaWxlID0gbnVsbDsKICBsZXQgX2Fuc0ZpbGVSZXNjdWVkID0gZmFsc2U7CiAgbGV0IF9yZXNjdWVTY2hlZHVsZWQgPSBmYWxzZTsKICBmdW5jdGlvbiBfZXh0cmFjdEFuc0ZpbGVSYXcodGV4dCkgewogICAgaWYgKHRleHQgPT0gbnVsbCkgcmV0dXJuICcnOwogICAgY29uc3QgdCA9IFN0cmluZyh0ZXh0KS50cmltKCk7CiAgICBpZiAoIXQpIHJldHVybiAnJzsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGogPSBKU09OLnBhcnNlKHQpOwogICAgICBpZiAoaiAmJiB0eXBlb2YgaiA9PT0gJ29iamVjdCcpIHsKICAgICAgICBpZiAoai5mYyB8fCBqLmZmIHx8IGoudGYgfHwgai5kZyB8fCBqLm5ycSB8fCBqLnJucSkgcmV0dXJuIHQ7CiAgICAgICAgZm9yIChjb25zdCBrIG9mIFsgJ2RhdGEnLCAnY29udGVudCcsICdhbnN3ZXJfZmlsZScsICdmaWxlJywgJ3BheWxvYWQnLCAnYW5zJywgJ2Fuc3dlcnMnLCAncmVzdWx0JywgJ2JvZHknIF0pIHsKICAgICAgICAgIGlmICh0eXBlb2YgaltrXSA9PT0gJ3N0cmluZycgJiYgaltrXS50cmltKCkpIHJldHVybiBqW2tdOwogICAgICAgICAgaWYgKGpba10gJiYgdHlwZW9mIGpba10gPT09ICdvYmplY3QnKSByZXR1cm4gSlNPTi5zdHJpbmdpZnkoaltrXSk7CiAgICAgICAgfQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3QgbSA9IHQubWF0Y2goL1tBLVphLXowLTkrLz1fLV17NDAsfS9nKTsKICAgICAgaWYgKG0gJiYgbS5sZW5ndGgpIHJldHVybiBtLnNvcnQoKChhLCBiKSA9PiBiLmxlbmd0aCAtIGEubGVuZ3RoKSlbMF07CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIHQ7CiAgfQogIGZ1bmN0aW9uIF9hbnNTaWcocmF3KSB7CiAgICByZXR1cm4gcmF3Lmxlbmd0aCArICd8JyArIHJhdy5zbGljZSgwLCAxMjApICsgJ3wnICsgcmF3LnNsaWNlKC0xMjApOwogIH0KICBhc3luYyBmdW5jdGlvbiBfc3VibWl0QW5zRmlsZSh1cmwsIHJhdywga2V5U2lnKSB7CiAgICBmb3JjZUdldE1ldGEoKTsKICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgcmV0dXJuIGZhbHNlOwogICAgX2xhc3RBbnNGaWxlS2V5ID0ga2V5U2lnOwogICAgYWRkTG9nKCfwn5ed77iPIFBow6F0IGhp4buHbiBmaWxlIMSRw6FwIMOhbiBnZXQtY3J0LWFucy1maWxlIOKAlCBn4butaSBzZXJ2ZXIgZ2nhuqNpIG3Doy4uLicsICd3YXJuJyk7CiAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvYW5zZmlsZS9kZWNvZGUnLCB7CiAgICAgIGtleSwKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBwYXlsb2FkOiByYXcsCiAgICAgIHVybCwKICAgICAgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCksCiAgICAgIG1ldGE6IHsKICAgICAgICBpZF91c2VyOiBTRVNTSU9OLm1ldGEuaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKSwKICAgICAgICBpZF9jYXRlOiBTRVNTSU9OLm1ldGEuaWRfY2F0ZSwKICAgICAgICBpZF9jb3Vyc2V3YXJlOiBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSwKICAgICAgICBzdWJqZWN0X25hbWU6IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCAnJywKICAgICAgICBleGVyY2lzZV90aXRsZTogU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8IGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB8fCAnJywKICAgICAgICBzdWJqZWN0X2lkOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9pZCB8fCBudWxsLAogICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpCiAgICAgIH0KICAgIH0pOwogICAgaWYgKCEoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgIGFkZExvZygn4p2MIFNlcnZlciBnaeG6o2kgbcOjIGZpbGUgxJHDoXAgw6FuIGzhu5dpOiAnICsgKHIubWVzc2FnZSB8fCAna2jDtG5nIHLDtScpLCAnZXJyJyk7CiAgICAgIF9sYXN0QW5zRmlsZUtleSA9ICcnOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgICBjb25zdCBpdGVtcyA9IHIucXVlc3Rpb25zIHx8IHIuaXRlbXMgfHwgW107CiAgICBpZiAoIWl0ZW1zLmxlbmd0aCkgewogICAgICBhZGRMb2coJ+KEue+4jyBGaWxlIMSRw6FwIMOhbiBraMO0bmcgY8OzIGPDonUgaOG7o3AgbOG7hy4nLCAnd2FybicpOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgICBTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzID0gaXRlbXM7CiAgICB0cnkgewogICAgICBjb25zdCBzZWVuID0gbmV3IFNldCgoU0VTU0lPTi5iYW5rQW5zd2VycyB8fCBbXSkubWFwKChiID0+IGIgJiYgYi5xaWQpKSk7CiAgICAgIChpdGVtcyB8fCBbXSkuZm9yRWFjaCgoaXQgPT4gewogICAgICAgIGlmIChpdCAmJiBpdC5xaWQgJiYgIXNlZW4uaGFzKGl0LnFpZCkpIFNFU1NJT04uYmFua0Fuc3dlcnMucHVzaChpdCk7CiAgICAgIH0pKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBzZWMgPSByLmRlY29kZWRfc2VjdGlvbnMgfHwgci5zZWN0aW9ucyB8fCB7fTsKICAgIGNvbnN0IHNlY0xhYmVsID0gT2JqZWN0LmtleXMoc2VjKS5maWx0ZXIoKGsgPT4gc2VjW2tdKSkubWFwKChrID0+IGsudG9VcHBlckNhc2UoKSArICc9JyArIHNlY1trXSkpLmpvaW4oJyDCtyAnKTsKICAgIHJlbmRlckFuc3dlcnNCbG9jayhpdGVtcywgJ/Cfl4LvuI8gZ2V0LWNydC1hbnMtZmlsZTogJyArIGl0ZW1zLmxlbmd0aCArICcgxJHDoXAgw6FuJyArIChzZWNMYWJlbCA/ICcgKCcgKyBzZWNMYWJlbCArICcpJyA6ICcnKSArICcg4oCUIHNlcnZlciBnaeG6o2kgbcOjIHhvbmcsIGhp4buDbiB0aOG7iyB4deG7kW5nIGTGsOG7m2khJyk7CiAgICBhZGRMb2coJ+KchSDEkMOjIG5o4bqtbiAnICsgaXRlbXMubGVuZ3RoICsgJyDEkcOhcCDDoW4gdOG7qyBnZXQtY3J0LWFucy1maWxlJyArIChzZWNMYWJlbCA/ICcgWycgKyBzZWNMYWJlbCArICddJyA6ICcnKSArICcuJywgJ29rJyk7CiAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2Vycyh0cnVlKTsKICAgIHJldHVybiB0cnVlOwogIH0KICBhc3luYyBmdW5jdGlvbiBoYW5kbGVBbnNGaWxlUmVzcG9uc2UodXJsLCB0ZXh0KSB7CiAgICB0cnkgewogICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodGV4dCk7CiAgICAgIGlmICghcmF3IHx8IHJhdy5sZW5ndGggPCAxNikgcmV0dXJuOwogICAgICBjb25zdCBrZXlTaWcgPSBfYW5zU2lnKHJhdyk7CiAgICAgIGlmIChrZXlTaWcgPT09IF9sYXN0QW5zRmlsZUtleSkgcmV0dXJuOwogICAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgICBpZiAoIWtleSkgewogICAgICAgIF9wZW5kaW5nQW5zRmlsZSA9IHsKICAgICAgICAgIHVybCwKICAgICAgICAgIHJhdywKICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgfTsKICAgICAgICBhZGRMb2coJ+KPsyDEkMOjIGLhuq90IGZpbGUgxJHDoXAgw6FuIGdldC1jcnQtYW5zLWZpbGUgKGNoxrBhIGPDsyBrZXkpIOKAlCBz4bq9IGdp4bqjaSBtw6MgbmdheSBzYXUga2hpIGvDrWNoIGhv4bqhdC4nLCAnd2FybicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICBhd2FpdCBfc3VibWl0QW5zRmlsZSh1cmwsIHJhdywga2V5U2lnKTsKICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gWOG7rSBsw70gZmlsZSDEkcOhcCDDoW4gbOG7l2k6ICcgKyAoZSAmJiBlLm1lc3NhZ2UgfHwgZSksICd3YXJuJyk7CiAgICB9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIGZsdXNoUGVuZGluZ0Fuc0ZpbGUoKSB7CiAgICBpZiAoIV9wZW5kaW5nQW5zRmlsZSkgcmV0dXJuOwogICAgY29uc3QgcCA9IF9wZW5kaW5nQW5zRmlsZTsKICAgIGNvbnN0IHNpZyA9IF9hbnNTaWcocC5yYXcpOwogICAgaWYgKHNpZyA9PT0gX2xhc3RBbnNGaWxlS2V5KSB7CiAgICAgIF9wZW5kaW5nQW5zRmlsZSA9IG51bGw7CiAgICAgIHJldHVybjsKICAgIH0KICAgIHRyeSB7CiAgICAgIGlmIChhd2FpdCBfc3VibWl0QW5zRmlsZShwLnVybCwgcC5yYXcsIHNpZykpIF9wZW5kaW5nQW5zRmlsZSA9IG51bGw7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBhc3luYyBmdW5jdGlvbiByZXNjdWVBbnNGaWxlUmVxdWVzdCgpIHsKICAgIGlmIChfYW5zRmlsZVJlc2N1ZWQpIHJldHVybiB0cnVlOwogICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgIGlmICgha2V5KSByZXR1cm4gZmFsc2U7CiAgICB0cnkgewogICAgICBjb25zdCByZXNMaXN0ID0gdHlwZW9mIHBlcmZvcm1hbmNlICE9PSAndW5kZWZpbmVkJyAmJiBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlID8gcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSgncmVzb3VyY2UnKSA6IFtdOwogICAgICBmb3IgKGxldCByaSA9IDA7IHJpIDwgcmVzTGlzdC5sZW5ndGg7IHJpKyspIHsKICAgICAgICBjb25zdCB1ID0gcmVzTGlzdFtyaV0ubmFtZSB8fCAnJzsKICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgPT09IC0xKSBjb250aW51ZTsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcjIgPSBhd2FpdCBmZXRjaCh1LCB7CiAgICAgICAgICAgIGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsCiAgICAgICAgICAgIGNhY2hlOiAnbm8tY2FjaGUnCiAgICAgICAgICB9KTsKICAgICAgICAgIGlmIChyMiAmJiByMi5vaykgewogICAgICAgICAgICBjb25zdCB0MiA9IGF3YWl0IHIyLnRleHQoKTsKICAgICAgICAgICAgY29uc3QgcmF3ID0gX2V4dHJhY3RBbnNGaWxlUmF3KHQyKTsKICAgICAgICAgICAgaWYgKHJhdyAmJiByYXcubGVuZ3RoID49IDE2KSB7CiAgICAgICAgICAgICAgaWYgKGF3YWl0IF9zdWJtaXRBbnNGaWxlKHUsIHJhdywgX2Fuc1NpZyhyYXcpKSkgewogICAgICAgICAgICAgICAgX2Fuc0ZpbGVSZXNjdWVkID0gdHJ1ZTsKICAgICAgICAgICAgICAgIHJldHVybiB0cnVlOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgY29uc3QgVVcgPSB0eXBlb2YgdW5zYWZlV2luZG93ICE9PSAndW5kZWZpbmVkJyA/IHVuc2FmZVdpbmRvdyA6IHdpbmRvdzsKICAgICAgY29uc3QgbGFzdCA9IFVXLl9fdGxfbGFzdF9hbnNyZXE7CiAgICAgIGlmIChsYXN0ICYmIGxhc3QudXJsKSB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGZvcHRzID0gewogICAgICAgICAgICBtZXRob2Q6IGxhc3QubWV0aG9kIHx8ICdHRVQnLAogICAgICAgICAgICBjcmVkZW50aWFsczogJ2luY2x1ZGUnLAogICAgICAgICAgICBjYWNoZTogJ25vLWNhY2hlJwogICAgICAgICAgfTsKICAgICAgICAgIGlmIChsYXN0LmJvZHkgJiYgKGxhc3QubWV0aG9kIHx8ICdHRVQnKS50b1VwcGVyQ2FzZSgpICE9PSAnR0VUJykgewogICAgICAgICAgICBmb3B0cy5oZWFkZXJzID0gewogICAgICAgICAgICAgICdDb250ZW50LVR5cGUnOiAnYXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkOyBjaGFyc2V0PVVURi04JywKICAgICAgICAgICAgICAnWC1SZXF1ZXN0ZWQtV2l0aCc6ICdYTUxIdHRwUmVxdWVzdCcKICAgICAgICAgICAgfTsKICAgICAgICAgICAgZm9wdHMuYm9keSA9IGxhc3QuYm9keTsKICAgICAgICAgIH0KICAgICAgICAgIGNvbnN0IHIzID0gYXdhaXQgZmV0Y2gobGFzdC51cmwsIGZvcHRzKTsKICAgICAgICAgIGlmIChyMyAmJiByMy5vaykgewogICAgICAgICAgICBjb25zdCB0MyA9IGF3YWl0IHIzLnRleHQoKTsKICAgICAgICAgICAgY29uc3QgcmF3ID0gX2V4dHJhY3RBbnNGaWxlUmF3KHQzKTsKICAgICAgICAgICAgaWYgKHJhdyAmJiByYXcubGVuZ3RoID49IDE2KSB7CiAgICAgICAgICAgICAgaWYgKGF3YWl0IF9zdWJtaXRBbnNGaWxlKGxhc3QudXJsLCByYXcsIF9hbnNTaWcocmF3KSkpIHsKICAgICAgICAgICAgICAgIF9hbnNGaWxlUmVzY3VlZCA9IHRydWU7CiAgICAgICAgICAgICAgICByZXR1cm4gdHJ1ZTsKICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGZhbHNlOwogIH0KICBmdW5jdGlvbiBfc2NoZWR1bGVBbnNGaWxlUmVzY3VlKCkgewogICAgaWYgKF9yZXNjdWVTY2hlZHVsZWQpIHJldHVybjsKICAgIF9yZXNjdWVTY2hlZHVsZWQgPSB0cnVlOwogICAgY29uc3QgdGljayA9IGFzeW5jICgpID0+IHsKICAgICAgYXdhaXQgZmx1c2hQZW5kaW5nQW5zRmlsZSgpOwogICAgICBhd2FpdCByZXNjdWVBbnNGaWxlUmVxdWVzdCgpOwogICAgfTsKICAgIHRpY2soKTsKICAgIGxldCBsb29wcyA9IDA7CiAgICBjb25zdCBpdiA9IHNldEludGVydmFsKChhc3luYyAoKSA9PiB7CiAgICAgIGlmIChfYW5zRmlsZVJlc2N1ZWQgfHwgKytsb29wcyA+IDkpIHsKICAgICAgICBjbGVhckludGVydmFsKGl2KTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgYXdhaXQgdGljaygpOwogICAgfSksIDJlNCk7CiAgICBjb25zdCBvblJvdXRlID0gKCkgPT4gewogICAgICBfYW5zRmlsZVJlc2N1ZWQgPSBmYWxzZTsKICAgICAgdGljaygpOwogICAgfTsKICAgIHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwb3BzdGF0ZScsIG9uUm91dGUpOwogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2hhc2hjaGFuZ2UnLCBvblJvdXRlKTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3REb21RdWVzdGlvbklkcygpIHsKICAgIGNvbnN0IGlkcyA9IFtdOwogICAgdHJ5IHsKICAgICAgZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnW2RhdGEtcXVlc3Rpb24taWRdLFtkYXRhLXFpZF0sW2RhdGEtcXVlc3Rpb25dLFtkYXRhLWlkLXFdLFtpZF49InF1ZXN0aW9uLSJdLFtpZF49InFpZC0iXSwucXVlc3Rpb24taXRlbSxbY2xhc3MqPSJxdWVzdGlvbi1pdGVtIl0sW2NsYXNzKj0icS1pdGVtIl0nKS5mb3JFYWNoKChmdW5jdGlvbihlbCkgewogICAgICAgIGZvciAoY29uc3QgYSBvZiBbICdkYXRhLXF1ZXN0aW9uLWlkJywgJ2RhdGEtcWlkJywgJ2RhdGEtcXVlc3Rpb24nLCAnZGF0YS1pZC1xJyBdKSB7CiAgICAgICAgICBjb25zdCB2ID0gZWwuZ2V0QXR0cmlidXRlICYmIGVsLmdldEF0dHJpYnV0ZShhKTsKICAgICAgICAgIGlmICh2ICYmIC9eXGR7Myx9JC8udGVzdCh2KSkgewogICAgICAgICAgICBpZHMucHVzaCh2KTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgIH0KICAgICAgICBjb25zdCBtID0gKGVsLmlkIHx8ICcnKS5tYXRjaCgvKFxkezMsfSkvKTsKICAgICAgICBpZiAobSAmJiBpZHMuaW5kZXhPZihtWzFdKSA9PT0gLTEpIGlkcy5wdXNoKG1bMV0pOwogICAgICB9KSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGlkczsKICB9CiAgZnVuY3Rpb24gX2JhbmtJdGVtVG9SYXcoaXQpIHsKICAgIGNvbnN0IGFucyA9IEFycmF5LmlzQXJyYXkoaXQgJiYgaXQuYW5zd2VycykgPyBpdC5hbnN3ZXJzLm1hcChTdHJpbmcpIDogW107CiAgICBpZiAoIWFucy5sZW5ndGgpIHJldHVybiBudWxsOwogICAgY29uc3QgbGV0dGVycyA9IGFucy5tYXAoKGEgPT4gYS50cmltKCkudG9VcHBlckNhc2UoKSkpLmZpbHRlcigoYSA9PiAvXltBLUddJC8udGVzdChhKSkpOwogICAgaWYgKGxldHRlcnMubGVuZ3RoICYmIGxldHRlcnMubGVuZ3RoID09PSBhbnMubGVuZ3RoKSB7CiAgICAgIHJldHVybiB7CiAgICAgICAgdHlwZTogMSwKICAgICAgICBhbnM6IGxldHRlcnMubWFwKChsID0+IFN0cmluZygnQUJDREVGRycuaW5kZXhPZihsKSkpKSwKICAgICAgICBjb3VudDogNCwKICAgICAgICBzY29yZTogMQogICAgICB9OwogICAgfQogICAgY29uc3QgdGYgPSBhbnMubWFwKChhID0+IC/EkcO6bmcvaS50ZXN0KGEpID8gJzEnIDogL3NhaS9pLnRlc3QoYSkgPyAnMCcgOiBudWxsKSkuZmlsdGVyKCh2ID0+IHYgIT09IG51bGwpKTsKICAgIGlmICh0Zi5sZW5ndGggJiYgdGYubGVuZ3RoID09PSBhbnMubGVuZ3RoKSByZXR1cm4gewogICAgICB0eXBlOiAxMywKICAgICAgYW5zOiB0ZiwKICAgICAgY291bnQ6IHRmLmxlbmd0aCwKICAgICAgc2NvcmU6IDEKICAgIH07CiAgICByZXR1cm4gewogICAgICB0eXBlOiA0LAogICAgICBhbnMsCiAgICAgIGNvdW50OiBhbnMubGVuZ3RoLAogICAgICBzY29yZTogMSwKICAgICAgaXNUZXh0OiB0cnVlCiAgICB9OwogIH0KICBmdW5jdGlvbiBfc3ludGhlc2l6ZVF1ZXN0aW9uc0Zyb21BbnN3ZXJzKGF1dG8pIHsKICAgIHRyeSB7CiAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMgJiYgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHJldHVybiB0cnVlOwogICAgICBjb25zdCBzb3VyY2VzID0gW10uY29uY2F0KFNFU1NJT04uYW5zRmlsZUFuc3dlcnMgfHwgW10sIFNFU1NJT04uYmFua0Fuc3dlcnMgfHwgW10pOwogICAgICBpZiAoIXNvdXJjZXMubGVuZ3RoKSByZXR1cm4gZmFsc2U7CiAgICAgIGNvbnN0IGRvbUlkcyA9IF9jb2xsZWN0RG9tUXVlc3Rpb25JZHMoKTsKICAgICAgY29uc3Qgc3ludGggPSBbXTsKICAgICAgc291cmNlcy5mb3JFYWNoKChmdW5jdGlvbihpdCwgaWR4KSB7CiAgICAgICAgY29uc3QgcmF3ID0gaXQucmF3IHx8IF9iYW5rSXRlbVRvUmF3KGl0KTsKICAgICAgICBpZiAoIXJhdykgcmV0dXJuOwogICAgICAgIGNvbnN0IGlkID0gZG9tSWRzW2lkeF0gfHwgaXQucWlkIHx8IGl0LmlkIHx8ICdzeW5fJyArIChpZHggKyAxKTsKICAgICAgICBjb25zdCBzY29yZSA9IHR5cGVvZiByYXcuc2NvcmUgPT09ICdudW1iZXInID8gcmF3LnNjb3JlIDogMTsKICAgICAgICBjb25zdCBxID0gewogICAgICAgICAgaWQ6IFN0cmluZyhpZCksCiAgICAgICAgICBzY29yZQogICAgICAgIH07CiAgICAgICAgaWYgKHJhdy50eXBlID09PSAxMykgewogICAgICAgICAgcS5xX3R5cGUgPSAxMzsKICAgICAgICAgIHEuanNvbl9jb250ZW50ID0gSlNPTi5zdHJpbmdpZnkoewogICAgICAgICAgICB0eXBlOiAnb2xtLWxpc3QnLAogICAgICAgICAgICBuYW1lOiAndHJ1ZS1mYWxzZScsCiAgICAgICAgICAgIGNoaWxkcmVuOiAocmF3LmFucyB8fCBbXSkubWFwKCh2ID0+ICh7CiAgICAgICAgICAgICAgY29ycmVjdDogdiA9PT0gJzEnIHx8IHYgPT09IDEgfHwgdiA9PT0gdHJ1ZQogICAgICAgICAgICB9KSkpCiAgICAgICAgICB9KTsKICAgICAgICB9IGVsc2UgaWYgKHJhdy50eXBlID09PSA2KSB7CiAgICAgICAgICBjb25zdCBuID0gTWF0aC5tYXgoMiwgcmF3LmNvdW50IHx8IChyYXcuYW5zIHx8IFtdKS5sZW5ndGggfHwgMik7CiAgICAgICAgICBxLnFfdHlwZSA9IDY7CiAgICAgICAgICBxLmpzb25fY29udGVudCA9IEpTT04uc3RyaW5naWZ5KHsKICAgICAgICAgICAgdHlwZTogJ29sbS1saXN0JywKICAgICAgICAgICAgbmFtZTogJ2xpbmstbGlzdCcsCiAgICAgICAgICAgIGxpc3RUeXBlOiAnbWF0Y2hpbmcnLAogICAgICAgICAgICBjaGlsZHJlbjogQXJyYXkuZnJvbSh7CiAgICAgICAgICAgICAgbGVuZ3RoOiBuCiAgICAgICAgICAgIH0sIChmdW5jdGlvbihfLCBvaSkgewogICAgICAgICAgICAgIHJldHVybiB7CiAgICAgICAgICAgICAgICBpZHg6IG9pCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgfSkpCiAgICAgICAgICB9KTsKICAgICAgICB9IGVsc2UgaWYgKHJhdy50eXBlID09PSA0KSB7CiAgICAgICAgICBxLnFfdHlwZSA9IDExOwogICAgICAgICAgcS50eXBlID0gJ2ZpbGxtZS1pbnB1dCc7CiAgICAgICAgICBxLmNvbnRlbnQgPSBTdHJpbmcocmF3LmFucyAmJiByYXcuYW5zWzBdIHx8ICcnKTsKICAgICAgICB9IGVsc2UgewogICAgICAgICAgY29uc3QgY291bnQgPSBNYXRoLm1heCg0LCByYXcuY291bnQgfHwgNCk7CiAgICAgICAgICBjb25zdCBjaG9zZW4gPSBuZXcgU2V0KChyYXcuYW5zIHx8IFtdKS5tYXAoKGEgPT4gcGFyc2VJbnQoYSwgMTApKSkuZmlsdGVyKChuID0+IE51bWJlci5pc0Zpbml0ZShuKSkpKTsKICAgICAgICAgIHEucV90eXBlID0gMTsKICAgICAgICAgIHEuanNvbl9jb250ZW50ID0gSlNPTi5zdHJpbmdpZnkoewogICAgICAgICAgICB0eXBlOiAnb2xtLWxpc3QnLAogICAgICAgICAgICBuYW1lOiAnY2hvaWNlJywKICAgICAgICAgICAgY2hpbGRyZW46IEFycmF5LmZyb20oewogICAgICAgICAgICAgIGxlbmd0aDogY291bnQKICAgICAgICAgICAgfSwgKGZ1bmN0aW9uKF8sIG9pKSB7CiAgICAgICAgICAgICAgcmV0dXJuIHsKICAgICAgICAgICAgICAgIGNvcnJlY3Q6IGNob3Nlbi5oYXMob2kpCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgfSkpCiAgICAgICAgICB9KTsKICAgICAgICB9CiAgICAgICAgc3ludGgucHVzaChxKTsKICAgICAgfSkpOwogICAgICBpZiAoIXN5bnRoLmxlbmd0aCkgcmV0dXJuIGZhbHNlOwogICAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBzeW50aDsKICAgICAgaWYgKCFhdXRvKSBhZGRMb2coJ/Cfp6wgROG7sW5nICcgKyBzeW50aC5sZW5ndGggKyAnIGPDonUgdOG7qyDEkcOhcCDDoW4ga2hvL3NlcnZlciDEkeG7gyBz4bq1biBzw6BuZyBu4buZcC4nLCAnb2snKTsKICAgICAgX3JlZnJlc2hRQ291bnQoKTsKICAgICAgcmV0dXJuIHRydWU7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiBmYWxzZTsKICAgIH0KICB9CiAgY29uc3QgQVBJX0tFWVdPUkRTID0gWyAnZ2V0LXF1ZXN0aW9uLW9mLWlkcycsICdnZXQtcXVlc3Rpb24/YmVsb25ncz0xJywgJ2dldC1xdWVzdGlvbicsICdnZXQtdGVzdCcsICdnZXQtY3J0LWFucy1maWxlJyBdOwogIGZ1bmN0aW9uIHJlbmRlckFuc3dlcnNCbG9jayhsaXN0LCBoZWFkZXJNc2cpIHsKICAgIGNvbnN0IGJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2dib3gnKTsKICAgIGlmICghYm94KSByZXR1cm47CiAgICBsZXQgYmxvY2sgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtYW5zLWJsb2NrJyk7CiAgICBpZiAoIWJsb2NrKSB7CiAgICAgIGJsb2NrID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIGJsb2NrLmlkID0gJ3RsLWFucy1ibG9jayc7CiAgICAgIGJsb2NrLnN0eWxlLmNzc1RleHQgPSAnYm9yZGVyLXRvcDoxcHggZGFzaGVkIHJnYmEoMjU1LDE5Myw3LC4zNSk7bWFyZ2luLXRvcDo0cHg7cGFkZGluZy10b3A6NHB4JzsKICAgICAgYm94LmFwcGVuZENoaWxkKGJsb2NrKTsKICAgIH0KICAgIGJsb2NrLmlubmVySFRNTCA9ICcnOwogICAgaWYgKGhlYWRlck1zZykgYWRkTG9nKGhlYWRlck1zZywgJ29rJyk7CiAgICBjb25zdCBpdGVtcyA9IEFycmF5LmlzQXJyYXkobGlzdCkgPyBsaXN0IDogW107CiAgICBsZXQgaSA9IDA7CiAgICBmdW5jdGlvbiBjaHVuaygpIHsKICAgICAgY29uc3QgZnJhZyA9IGRvY3VtZW50LmNyZWF0ZURvY3VtZW50RnJhZ21lbnQoKTsKICAgICAgZm9yIChsZXQgbiA9IDA7IG4gPCAxMCAmJiBpIDwgaXRlbXMubGVuZ3RoOyBuKyssIGkrKykgewogICAgICAgIGNvbnN0IHEgPSBpdGVtc1tpXTsKICAgICAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgICAgZC5jbGFzc05hbWUgPSAndGwtbG9nIG9rJzsKICAgICAgICBjb25zdCBhbnMgPSAocS5hbnN3ZXJzIHx8IFtdKS5qb2luKCcgfCAnKTsKICAgICAgICBkLmlubmVySFRNTCA9ICc8Yj5RJyArIChxLmluZGV4IHx8IGkgKyAxKSArICc6PC9iPiAnICsgX2VzY0JhbmsoU3RyaW5nKHEudGl0bGUgfHwgJycpLnN1YnN0cmluZygwLCA2MCkpICsgJyDihpIgPHNwYW4gc3R5bGU9ImNvbG9yOiNmZmMxMDc7Zm9udC13ZWlnaHQ6NzAwOyI+JyArIF9lc2NCYW5rKGFucykgKyAnPC9zcGFuPic7CiAgICAgICAgZnJhZy5hcHBlbmRDaGlsZChkKTsKICAgICAgfQogICAgICBibG9jay5hcHBlbmRDaGlsZChmcmFnKTsKICAgICAgYm94LnNjcm9sbFRvcCA9IGJveC5zY3JvbGxIZWlnaHQ7CiAgICAgIGlmIChpIDwgaXRlbXMubGVuZ3RoKSBzZXRUaW1lb3V0KGNodW5rLCAyNSk7IGVsc2UgYWRkTG9nKCfinIUgxJDDoyBoaeG7g24gdGjhu4sgJyArIGl0ZW1zLmxlbmd0aCArICcgxJHDoXAgw6FuJywgJ29rJyk7CiAgICB9CiAgICBjaHVuaygpOwogIH0KICBmdW5jdGlvbiBoYW5kbGVSYXdSZXNwb25zZSh1cmwsIHRleHQpIHsKICAgIGlmICghdXJsIHx8ICF0ZXh0KSByZXR1cm47CiAgICBpZiAodXJsLmluZGV4T2YoJ2dldC1jcnQtYW5zLWZpbGUnKSAhPT0gLTEpIHsKICAgICAgdHJ5IHsKICAgICAgICBoYW5kbGVBbnNGaWxlUmVzcG9uc2UodXJsLCB0ZXh0KTsKICAgICAgfSBjYXRjaCAoXykge30KICAgICAgcmV0dXJuOwogICAgfQogICAgY29uc3QgaXNRQXBpID0gQVBJX0tFWVdPUkRTLnNvbWUoKGsgPT4gdXJsLmluY2x1ZGVzKGspKSk7CiAgICBjb25zdCBpc0xlZyA9IHVybC5pbmNsdWRlcygnZ2V0LXF1ZXN0aW9uJykgfHwgdXJsLmluY2x1ZGVzKCdnZXQtdGVzdCcpIHx8IHRleHQuaW5jbHVkZXMoJ2pzb25fY29udGVudCcpIHx8IHRleHQuaW5jbHVkZXMoJyJxdWVzdGlvbnMiJyk7CiAgICBpZiAoIWlzUUFwaSAmJiAhaXNMZWcpIHJldHVybjsKICAgIGxldCBkYXRhOwogICAgdHJ5IHsKICAgICAgZGF0YSA9IEpTT04ucGFyc2UodGV4dCk7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybjsKICAgIH0KICAgIGNvbnN0IHFMaXN0ID0gZGF0YS5xdWVzdGlvbnMgfHwgZGF0YS5kYXRhIHx8IChBcnJheS5pc0FycmF5KGRhdGEpID8gZGF0YSA6IG51bGwpOwogICAgaWYgKCFBcnJheS5pc0FycmF5KHFMaXN0KSB8fCBxTGlzdC5sZW5ndGggPT09IDApIHJldHVybjsKICAgIFNFU1NJT04ucmF3X3F1ZXN0aW9ucyA9IHFMaXN0OwogICAgaWYgKF9iYW5rRmFsbGJhY2tUaW1lcikgewogICAgICBjbGVhclRpbWVvdXQoX2JhbmtGYWxsYmFja1RpbWVyKTsKICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsKICAgIH0KICAgIF9iYW5rUmV0cnkgPSAwOwogICAgU0VTU0lPTi5tZXRhLmlkX3VzZXIgPSBxTGlzdFswXT8uaWRfdXNlciB8fCBkZXRlY3RVc2VySUQoKTsKICAgIFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlID0gZGF0YS5pZF9jb3Vyc2V3YXJlIHx8IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCkuZ2V0KCdpX2MnKTsKICAgIFNFU1NJT04ubWV0YS5pZF9jYXRlID0gZGF0YS5pZF9jYXRlIHx8IGRhdGEuaWRfZXhhbSB8fCByaXBJZEZyb21VcmwoKTsKICAgIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgPSBkYXRhLnN1YmplY3RfbmFtZSB8fCBkYXRhLnN1YmplY3QgfHwgZGF0YS5jYXRlX25hbWUgfHwgZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID0gZGF0YS50aXRsZSB8fCBkYXRhLm5hbWUgfHwgZGF0YS5leGVyY2lzZV90aXRsZSB8fCBkZXRlY3RFeGVyY2lzZVRpdGxlKCkgfHwgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgPSBkYXRhLnN1YmplY3RfaWQgfHwgZGF0YS5jYXRlX2lkIHx8IFNFU1NJT04ubWV0YS5zdWJqZWN0X2lkIHx8IG51bGw7CiAgICByZWZyZXNoU3ViamVjdFRpdGxlVUkoKTsKICAgIFNFU1NJT04ubWV0YS5pZF9zY2hvb2wgPSBkZXRlY3RTY2hvb2xJRChkYXRhKTsKICAgIFNFU1NJT04ubWV0YS5pZF9ncm91cCA9IGRldGVjdEdyb3VwSUQoKTsKICAgIGNvbnN0IG10ID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKTsKICAgIFNFU1NJT04ubWV0YS5jc3JmX3Rva2VuID0gbXQgPyBtdC5nZXRBdHRyaWJ1dGUoJ2NvbnRlbnQnKSA6IHdpbmRvdy5jc3JmX3Rva2VuIHx8ICcnOwogICAgaWYgKHdpbmRvdy50b3RhbF90aW1lKSBTRVNTSU9OLnZpZGVvX2xlbmd0aCA9IE1hdGguY2VpbCh3aW5kb3cudG90YWxfdGltZSk7IGVsc2UgaWYgKGRhdGEudG90YWxfdGltZSkgU0VTU0lPTi52aWRlb19sZW5ndGggPSBNYXRoLmNlaWwoZGF0YS50b3RhbF90aW1lKTsKICAgIGlmIChkYXRhLnR5cGUgPT0gNSB8fCB3aW5kb3cubG9jYXRpb24uaHJlZi5pbmNsdWRlcygndmlkZW8nKSB8fCBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCd2aWRlbyxpZnJhbWVbc3JjKj0ieW91dHViZSJdJykpIFNFU1NJT04uYXV0b19tb2RlID0gJ3ZpZGVvJzsgZWxzZSBpZiAoZGF0YS50eXBlX2V4YW0gPT0gMSB8fCBkYXRhLmlzX2V4YW0gPT0gMSB8fCB3aW5kb3cuaXNfZXhhbSA9PSAxIHx8IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJy50aW1lLWNvdW50ZG93biwjc3VibWl0LXRlc3QnKSkgU0VTU0lPTi5hdXRvX21vZGUgPSAnZXhhbSc7IGVsc2UgU0VTU0lPTi5hdXRvX21vZGUgPSAncHJhY3RpY2UnOwogICAgY29uc3QgcWNFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1xY291bnQnKTsKICAgIGNvbnN0IG1kRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZS1kZXRlY3RlZCcpOwogICAgaWYgKHFjRWwpIHFjRWwudGV4dENvbnRlbnQgPSBxTGlzdC5sZW5ndGg7CiAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgaWYgKG1kRWwpIHsKICAgICAgbWRFbC50ZXh0Q29udGVudCA9IFNFU1NJT04uYXV0b19tb2RlLnRvVXBwZXJDYXNlKCk7CiAgICAgIGNvbnN0IG1zID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKTsKICAgICAgaWYgKG1zKSBtcy52YWx1ZSA9IFNFU1NJT04uYXV0b19tb2RlOwogICAgfQogICAgYWRkTG9nKGDwn5OlIFske1NFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJ23DtG4gPyd9XSR7U0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID8gJyDCtyAnICsgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIDogJyd9IOKAlCBu4bqhcCAke3FMaXN0Lmxlbmd0aH0gY8OidSBo4buPaSAoJHtTRVNTSU9OLmF1dG9fbW9kZX0pLi4uYCwgJ2luZm8nKTsKICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBDaMawYSBjw7Mga2V5IOKAlCBraMO0bmcgdGjhu4MgZ2nhuqNpIG3Doy4nLCAnd2FybicpOwogICAgICByZXR1cm47CiAgICB9CiAgICBhZGRMb2coJ/CflIQgU2VydmVyIMSRYW5nIGdp4bqjaSAnICsgcUxpc3QubGVuZ3RoICsgJyBjw6J1Li4uJywgJ2luZm8nKTsKICAgIGdtUG9zdCgnL3Byb2Nlc3MnLCB7CiAgICAgIGtleSwKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBxdWVzdGlvbnM6IHFMaXN0LAogICAgICBtZXRhOiB7CiAgICAgICAgaWRfdXNlcjogU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCksCiAgICAgICAgaWRfY2F0ZTogU0VTU0lPTi5tZXRhLmlkX2NhdGUsCiAgICAgICAgaWRfY291cnNld2FyZTogU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUsCiAgICAgICAgc3ViamVjdF9uYW1lOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnLAogICAgICAgIGV4ZXJjaXNlX3RpdGxlOiBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJycsCiAgICAgICAgc3ViamVjdF9pZDogU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgfHwgbnVsbCwKICAgICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKQogICAgICB9CiAgICB9KS50aGVuKChyZXN1bHQgPT4gewogICAgICBpZiAoIShyZXN1bHQuc3VjY2VzcyB8fCByZXN1bHQudmFsaWQpKSB7CiAgICAgICAgYWRkTG9nKCfinYwgU2VydmVyOiAnICsgKHJlc3VsdC5tZXNzYWdlIHx8ICdM4buXaSBnaeG6o2kgbcOjJyksICdlcnInKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgcmVuZGVyQW5zd2Vyc0Jsb2NrKHJlc3VsdC5xdWVzdGlvbnMsICcnKTsKICAgIH0pKS5jYXRjaCgoZSA9PiBhZGRMb2coJ+KdjCBM4buXaSBr4bq/dCBu4buRaSBzZXJ2ZXI6ICcgKyBlLm1lc3NhZ2UsICdlcnInKSkpOwogIH0KICBmdW5jdGlvbiBpbmplY3RQYWdlSG9vaygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNvZGUgPSAnKCcgKyBmdW5jdGlvbigpIHsKICAgICAgICBpZiAod2luZG93Ll9fdGxfaG9va2VkKSByZXR1cm47CiAgICAgICAgd2luZG93Ll9fdGxfaG9va2VkID0gdHJ1ZTsKICAgICAgICB3aW5kb3cuX19rdl9xX2J1ZiA9IHdpbmRvdy5fX2t2X3FfYnVmIHx8IFtdOwogICAgICAgIGZ1bmN0aW9uIF9fdGxfYnJpZGdlRWwoKSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB2YXIgYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfX3RsX3FicmlkZ2UnKTsKICAgICAgICAgICAgaWYgKCFiKSB7CiAgICAgICAgICAgICAgYiA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgICAgICAgIGIuaWQgPSAnX190bF9xYnJpZGdlJzsKICAgICAgICAgICAgICBiLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICAgICAgICAgICAgKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50KS5hcHBlbmRDaGlsZChiKTsKICAgICAgICAgICAgfQogICAgICAgICAgICByZXR1cm4gYjsKICAgICAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICAgICAgcmV0dXJuIG51bGw7CiAgICAgICAgICB9CiAgICAgICAgfQogICAgICAgIGZ1bmN0aW9uIF9fdGxfcHVzaCh1cmwsIHRleHQpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHdpbmRvdy5fX2t2X3FfYnVmLnB1c2goewogICAgICAgICAgICAgIHVybCwKICAgICAgICAgICAgICB0ZXh0LAogICAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIGlmICh3aW5kb3cucGFyZW50ICYmIHdpbmRvdy5wYXJlbnQgIT09IHdpbmRvdyAmJiBBcnJheS5pc0FycmF5KHdpbmRvdy5wYXJlbnQuX19rdl9xX2J1ZikpIHdpbmRvdy5wYXJlbnQuX19rdl9xX2J1Zi5wdXNoKHsKICAgICAgICAgICAgICAgIHVybCwKICAgICAgICAgICAgICAgIHRleHQsCiAgICAgICAgICAgICAgICB0czogRGF0ZS5ub3coKQogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB2YXIgYiA9IF9fdGxfYnJpZGdlRWwoKTsKICAgICAgICAgICAgaWYgKGIpIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgYi5zZXRBdHRyaWJ1dGUoJ2RhdGEtbGF0ZXN0JywgSlNPTi5zdHJpbmdpZnkoewogICAgICAgICAgICAgICAgICB1cmwsCiAgICAgICAgICAgICAgICAgIHRleHQKICAgICAgICAgICAgICAgIH0pKTsKICAgICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBiLmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCdfX3RsX3FicmlkZ2UnLCB7CiAgICAgICAgICAgICAgICAgIGRldGFpbDogewogICAgICAgICAgICAgICAgICAgIHVybCwKICAgICAgICAgICAgICAgICAgICB0ZXh0CiAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0pKTsKICAgICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgZG9jdW1lbnQuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ19fa3ZfcWRhdGEnLCB7CiAgICAgICAgICAgICAgICBkZXRhaWw6IHsKICAgICAgICAgICAgICAgICAgdXJsLAogICAgICAgICAgICAgICAgICB0ZXh0CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgfSkpOwogICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB3aW5kb3cuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ19fa3ZfcWRhdGEnLCB7CiAgICAgICAgICAgICAgZGV0YWlsOiB7CiAgICAgICAgICAgICAgICB1cmwsCiAgICAgICAgICAgICAgICB0ZXh0CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9KSk7CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICBmdW5jdGlvbiBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIG1ldGhvZCwgYm9keSkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIHUgPSAodXJsIHx8ICcnKS50b0xvd2VyQ2FzZSgpOwogICAgICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgIT09IC0xKSB7CiAgICAgICAgICAgICAgd2luZG93Ll9fdGxfbGFzdF9hbnNyZXEgPSB7CiAgICAgICAgICAgICAgICB1cmwsCiAgICAgICAgICAgICAgICBtZXRob2Q6IG1ldGhvZCB8fCAnR0VUJywKICAgICAgICAgICAgICAgIGJvZHk6IGJvZHkgfHwgbnVsbCwKICAgICAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgfQogICAgICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtcXVlc3Rpb24nKSAhPT0gLTEgfHwgdS5pbmRleE9mKCdnZXQtdGVzdCcpICE9PSAtMSkgewogICAgICAgICAgICAgIHdpbmRvdy5fX3RsX2xhc3RfcXJlcSA9IHsKICAgICAgICAgICAgICAgIHVybCwKICAgICAgICAgICAgICAgIG1ldGhvZDogbWV0aG9kIHx8ICdHRVQnLAogICAgICAgICAgICAgICAgYm9keTogYm9keSB8fCBudWxsLAogICAgICAgICAgICAgICAgdHM6IERhdGUubm93KCkKICAgICAgICAgICAgICB9OwogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0KICAgICAgICB2YXIgX19vID0gWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgICAgdmFyIF9fcyA9IFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5zZW5kOwogICAgICAgIFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuID0gZnVuY3Rpb24obSwgdSkgewogICAgICAgICAgdGhpcy5fX3RsX3VybCA9IHU7CiAgICAgICAgICByZXR1cm4gX19vLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7CiAgICAgICAgfTsKICAgICAgICBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKGJvZHkpIHsKICAgICAgICAgIHZhciBzZWxmID0gdGhpczsKICAgICAgICAgIF9fdGxfcmVtZW1iZXJfcmVxKHNlbGYuX190bF91cmwgfHwgJycsICdQT1NUJywgYm9keSB8fCBudWxsKTsKICAgICAgICAgIHRoaXMuYWRkRXZlbnRMaXN0ZW5lcignbG9hZCcsIChmdW5jdGlvbigpIHsKICAgICAgICAgICAgaWYgKHNlbGYuc3RhdHVzID09PSAyMDApIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0pKTsKICAgICAgICAgIHJldHVybiBfX3MuYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgICAgICB9OwogICAgICAgIHZhciBfX2YgPSB3aW5kb3cuZmV0Y2g7CiAgICAgICAgd2luZG93LmZldGNoID0gZnVuY3Rpb24oKSB7CiAgICAgICAgICB2YXIgYXJncyA9IGFyZ3VtZW50czsKICAgICAgICAgIHZhciB1cmwgPSB0eXBlb2YgYXJnc1swXSA9PT0gJ3N0cmluZycgPyBhcmdzWzBdIDogYXJnc1swXSAmJiBhcmdzWzBdLnVybCA/IGFyZ3NbMF0udXJsIDogJyc7CiAgICAgICAgICB2YXIgb3B0cyA9IGFyZ3NbMV0gfHwgKHR5cGVvZiBhcmdzWzBdID09PSAnb2JqZWN0JyA/IGFyZ3NbMF0gOiBudWxsKTsKICAgICAgICAgIF9fdGxfcmVtZW1iZXJfcmVxKHVybCwgb3B0cyAmJiBvcHRzLm1ldGhvZCB8fCAnR0VUJywgb3B0cyAmJiBvcHRzLmJvZHkgfHwgbnVsbCk7CiAgICAgICAgICByZXR1cm4gX19mLmFwcGx5KHRoaXMsIGFyZ3MpLnRoZW4oKGZ1bmN0aW9uKHJlcykgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIHZhciBjbCA9IHJlcy5jbG9uZSgpOwogICAgICAgICAgICAgIGNsLnRleHQoKS50aGVuKChmdW5jdGlvbih0KSB7CiAgICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgICBfX3RsX3B1c2godXJsIHx8IHJlcy51cmwgfHwgJycsIHQpOwogICAgICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgICB9KSk7CiAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIHJldHVybiByZXM7CiAgICAgICAgICB9KSk7CiAgICAgICAgfTsKICAgICAgICB3aW5kb3cuX190bF9yZXN0b3JlSG9va3MgPSBmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuID0gX19vOwogICAgICAgICAgICBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IF9fczsKICAgICAgICAgICAgaWYgKHR5cGVvZiBfX2YgPT09ICdmdW5jdGlvbicpIHdpbmRvdy5mZXRjaCA9IF9fZjsKICAgICAgICAgICAgd2luZG93Ll9fdGxfaG9va2VkID0gZmFsc2U7CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH07CiAgICAgICAgZnVuY3Rpb24gX190bF9ob29rRnJhbWUodykgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgaWYgKCF3IHx8IHcuX190bF9ob29rZWRfZnJhbWUpIHJldHVybjsKICAgICAgICAgICAgdy5fX3RsX2hvb2tlZF9mcmFtZSA9IHRydWU7CiAgICAgICAgICAgIHcuX19rdl9xX2J1ZiA9IHcuX19rdl9xX2J1ZiB8fCBbXTsKICAgICAgICAgICAgdmFyIG94ID0gdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbjsKICAgICAgICAgICAgdmFyIG9zID0gdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZDsKICAgICAgICAgICAgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbiA9IGZ1bmN0aW9uKG0sIHUpIHsKICAgICAgICAgICAgICB0aGlzLl9fdGxfdXJsID0gdTsKICAgICAgICAgICAgICByZXR1cm4gb3guYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgICAgICAgICAgfTsKICAgICAgICAgICAgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKGJvZHkpIHsKICAgICAgICAgICAgICB2YXIgc2VsZiA9IHRoaXM7CiAgICAgICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEoc2VsZi5fX3RsX3VybCB8fCAnJywgJ1BPU1QnLCBib2R5IHx8IG51bGwpOwogICAgICAgICAgICAgIHNlbGYuYWRkRXZlbnRMaXN0ZW5lcignbG9hZCcsIChmdW5jdGlvbigpIHsKICAgICAgICAgICAgICAgIGlmIChzZWxmLnN0YXR1cyA9PT0gMjAwKSB7CiAgICAgICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICAgICAgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOwogICAgICAgICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgIH0pKTsKICAgICAgICAgICAgICByZXR1cm4gb3MuYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgICAgICAgICAgfTsKICAgICAgICAgICAgdmFyIG9mID0gdy5mZXRjaDsKICAgICAgICAgICAgdy5mZXRjaCA9IGZ1bmN0aW9uKCkgewogICAgICAgICAgICAgIHZhciBhcmdzID0gYXJndW1lbnRzOwogICAgICAgICAgICAgIHZhciB1cmwgPSB0eXBlb2YgYXJnc1swXSA9PT0gJ3N0cmluZycgPyBhcmdzWzBdIDogYXJnc1swXSAmJiBhcmdzWzBdLnVybCB8fCAnJzsKICAgICAgICAgICAgICB2YXIgb3B0cyA9IGFyZ3NbMV0gfHwgKHR5cGVvZiBhcmdzWzBdID09PSAnb2JqZWN0JyA/IGFyZ3NbMF0gOiBudWxsKTsKICAgICAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIG9wdHMgJiYgb3B0cy5tZXRob2QgfHwgJ0dFVCcsIG9wdHMgJiYgb3B0cy5ib2R5IHx8IG51bGwpOwogICAgICAgICAgICAgIHJldHVybiBvZi5hcHBseSh0aGlzLCBhcmdzKS50aGVuKChmdW5jdGlvbihyZXMpIHsKICAgICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICAgIHJlcy5jbG9uZSgpLnRleHQoKS50aGVuKChmdW5jdGlvbih0KSB7CiAgICAgICAgICAgICAgICAgICAgX190bF9wdXNoKHVybCB8fCByZXMudXJsIHx8ICcnLCB0KTsKICAgICAgICAgICAgICAgICAgfSkpOwogICAgICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgICAgIHJldHVybiByZXM7CiAgICAgICAgICAgICAgfSkpOwogICAgICAgICAgICB9OwogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgZnVuY3Rpb24gX190bF9ob29rRnJhbWVzKCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGZyYW1lcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2lmcmFtZSxmcmFtZScpOwogICAgICAgICAgICBmb3IgKHZhciBpID0gMDsgaSA8IGZyYW1lcy5sZW5ndGg7IGkrKykgewogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBfX3RsX2hvb2tGcmFtZShmcmFtZXNbaV0uY29udGVudFdpbmRvdyk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgX190bF9ob29rRnJhbWVzKCk7CiAgICAgICAgdmFyIF9fZnJhbWVJdiA9IHNldEludGVydmFsKF9fdGxfaG9va0ZyYW1lcywgMTUwMCk7CiAgICAgICAgc2V0VGltZW91dCgoZnVuY3Rpb24oKSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBjbGVhckludGVydmFsKF9fZnJhbWVJdik7CiAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgIH0pLCAxMmU0KTsKICAgICAgfSArICcpKCk7JzsKICAgICAgY29uc3Qgc0VsID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc2NyaXB0Jyk7CiAgICAgIHNFbC50ZXh0Q29udGVudCA9IGNvZGU7CiAgICAgIChkb2N1bWVudC5oZWFkIHx8IGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQoc0VsKTsKICAgICAgc0VsLnJlbW92ZSgpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBjb25zb2xlLndhcm4oJ1tUTF0gaW5qZWN0IGZhaWwnLCBlKTsKICAgIH0KICB9CiAgZnVuY3Rpb24gc2V0dXBLVkJ1ZlJlYWRlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IFVXID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgIGxldCBwcm9jZXNzZWQgPSAwOwogICAgICBmdW5jdGlvbiBkcmFpbigpIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgIGlmICghQXJyYXkuaXNBcnJheShidWYpIHx8IGJ1Zi5sZW5ndGggPD0gcHJvY2Vzc2VkKSByZXR1cm47CiAgICAgICAgICBmb3IgKGxldCBpID0gcHJvY2Vzc2VkOyBpIDwgYnVmLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgICAgIGNvbnN0IGl0ID0gYnVmW2ldOwogICAgICAgICAgICBpZiAoaXQgJiYgaXQudXJsICYmIGl0LnRleHQpIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoaXQudXJsLCBpdC50ZXh0KTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgdHJ5IHsKICAgICAgICBVVy5hZGRFdmVudExpc3RlbmVyKCdfX2t2X3FkYXRhJywgKGZ1bmN0aW9uKGV2dCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgY29uc3QgZCA9IGV2dCAmJiBldnQuZGV0YWlsOwogICAgICAgICAgICBpZiAoZCAmJiBkLnVybCAmJiBkLnRleHQpIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoZC51cmwsIGQudGV4dCk7CiAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgfQogICAgICAgICAgICBjb25zdCBidWYgPSBVVy5fX2t2X3FfYnVmOwogICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9KSk7CiAgICAgICAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignX19rdl9xZGF0YScsIChmdW5jdGlvbihldnQpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGQgPSBldnQgJiYgZXZ0LmRldGFpbDsKICAgICAgICAgICAgaWYgKGQgJiYgZC51cmwgJiYgZC50ZXh0KSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIGhhbmRsZVJhd1Jlc3BvbnNlKGQudXJsLCBkLnRleHQpOwogICAgICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0pKTsKICAgICAgICB2YXIgYnJpZGdlRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX190bF9xYnJpZGdlJyk7CiAgICAgICAgaWYgKGJyaWRnZUVsKSB7CiAgICAgICAgICBicmlkZ2VFbC5hZGRFdmVudExpc3RlbmVyKCdfX3RsX3FicmlkZ2UnLCAoZnVuY3Rpb24oZXZ0KSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgY29uc3QgZCA9IGV2dCAmJiBldnQuZGV0YWlsOwogICAgICAgICAgICAgIGlmIChkICYmIGQudXJsICYmIGQudGV4dCkgewogICAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoZC51cmwsIGQudGV4dCk7CiAgICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgICAgICAgIGlmIChBcnJheS5pc0FycmF5KGJ1ZikpIHByb2Nlc3NlZCA9IGJ1Zi5sZW5ndGg7CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgfSkpOwogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGxhdGVzdCA9IGJyaWRnZUVsLmdldEF0dHJpYnV0ZSgnZGF0YS1sYXRlc3QnKTsKICAgICAgICAgICAgaWYgKGxhdGVzdCkgewogICAgICAgICAgICAgIHZhciBwID0gSlNPTi5wYXJzZShsYXRlc3QpOwogICAgICAgICAgICAgIGlmIChwICYmIHAudXJsICYmIHAudGV4dCkgaGFuZGxlUmF3UmVzcG9uc2UocC51cmwsIHAudGV4dCk7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgICBkcmFpbigpOwogICAgICBpZiAoZG9jdW1lbnQucmVhZHlTdGF0ZSA9PT0gJ2xvYWRpbmcnKSBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdET01Db250ZW50TG9hZGVkJywgZHJhaW4pOyBlbHNlIHNldFRpbWVvdXQoZHJhaW4sIDgwMCk7CiAgICAgIGNvbnN0IGl2ID0gc2V0SW50ZXJ2YWwoZHJhaW4sIDE1MCk7CiAgICAgIHNldFRpbWVvdXQoKCgpID0+IGNsZWFySW50ZXJ2YWwoaXYpKSwgOWU0KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGFzeW5jIGZ1bmN0aW9uIHN0YXJ0dXAoKSB7CiAgICB0cnkgewogICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbSgnX3RsX3JlbW90ZV9sb2NrZWQnKTsKICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oJ190bF9wb2lzb25lZCcpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IHN0b3JlZEtleSA9IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBjb25zdCBzdG9yZWRFeHAgPSBfc0xTLmdldChMU19FWFApOwogICAgaWYgKHN0b3JlZEtleSkgewogICAgICBpZiAoc3RvcmVkRXhwKSB7CiAgICAgICAgY29uc3QgZXhwRGF0ZSA9IG5ldyBEYXRlKHN0b3JlZEV4cCk7CiAgICAgICAgY29uc3Qgbm93ID0gbmV3IERhdGU7CiAgICAgICAgaWYgKCFpc05hTihleHBEYXRlKSAmJiBleHBEYXRlIDwgbm93KSB7CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19LRVkpOwogICAgICAgICAgYnVpbGRMb2NrU2NyZWVuKCfij7AgS2V5IMSRw6MgaOG6v3QgaOG6oW4hIFZ1aSBsw7JuZyBuaOG6rXAga2V5IG3hu5tpLicpOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgfQogICAgICB0cnkgewogICAgICAgIGNvbnN0IGN1cnJlbnRPbG0gPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy92ZXJpZnknLCB7CiAgICAgICAgICBrZXk6IHN0b3JlZEtleSwKICAgICAgICAgIGh3aWQ6IGdldEhXSUQoKSwKICAgICAgICAgIG9sbV91c2VyOiBjdXJyZW50T2xtCiAgICAgICAgfSk7CiAgICAgICAgaWYgKHIuc3VjY2VzcyB8fCByLnZhbGlkKSB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSByLm9sbV91c2VyIHx8IHIub2xtX2FjY291bnQgfHwgJyc7CiAgICAgICAgICBpZiAoc2VydmVyT2xtICYmIGN1cnJlbnRPbG0gJiYgY3VycmVudE9sbSAhPT0gJ0tob25nWGFjRGluaCcpIHsKICAgICAgICAgICAgaWYgKHNlcnZlck9sbS50b0xvd2VyQ2FzZSgpICE9PSBjdXJyZW50T2xtLnRvTG93ZXJDYXNlKCkpIHsKICAgICAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19LRVkpOwogICAgICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX1RZUEUpOwogICAgICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICAgICAgICAgICAgaGFuZGxlT2xtTWlzbWF0Y2goc2VydmVyT2xtLCBjdXJyZW50T2xtKTsKICAgICAgICAgICAgICByZXR1cm47CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIENVUlJFTlRfS0VZID0gc3RvcmVkS2V5OwogICAgICAgICAgS0VZX1NUQVRVUyA9IHsKICAgICAgICAgICAgdmFsaWQ6IHRydWUsCiAgICAgICAgICAgIHR5cGU6IHIudHlwZSwKICAgICAgICAgICAgZXhwaXJlc19hdDogci5leHBpcmVzX2F0CiAgICAgICAgICB9OwogICAgICAgICAgX3NMUy5zZXQoTFNfVFlQRSwgci50eXBlIHx8ICdUSFVPTkcnKTsKICAgICAgICAgIF9zTFMuc2V0KExTX0VYUCwgci5leHBpcmVzX2F0IHx8ICcnKTsKICAgICAgICAgIGNyZWF0ZVVJKCk7CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGlmIChyICYmIHIuaW5mcmFFcnJvcikgewogICAgICAgICAgICBidWlsZExvY2tTY3JlZW4oJ+KaoO+4jyBN4bqhbmcgeeG6v3UvY2jGsGEga+G6v3QgbuG7kWkgxJHGsOG7o2Mgc2VydmVyIChLZXlWYXVsdCB04bqhbSBi4bqtbikg4oCUIGdp4buvIGtleSwgxJFhbmcgdGjhu60gbOG6oWkgc2F1IDhzLiBDaOG7iSBkw7luZyDEkcaw4bujYyBraGkgc2VydmVyIHjDoWMgdGjhu7FjIGjhu6NwIGzhu4cuJyk7CiAgICAgICAgICAgIHNldFRpbWVvdXQoc3RhcnR1cCwgOGUzKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgaWYgKHIgJiYgci5faHR0cFN0YXR1cyA9PT0gNDA0KSB7CiAgICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1RoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICAgICAgICBidWlsZExvY2tTY3JlZW4oci5tZXNzYWdlIHx8ICdLZXkga2jDtG5nIGPDsm4gaOG7o3AgbOG7hyEnKTsKICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKG5ldEVycikgewogICAgICAgIGFkZExvZygn4pqg77iPIENoxrBhIGvhur90IG7hu5FpIMSRxrDhu6NjIHNlcnZlciAobeG6oW5nIHnhur91KSDigJQgxJFhbmcgdGjhu60gbOG6oWksIGNoxrBhIGPhuqVwIGNo4bupYyBuxINuZy4nLCAnd2FybicpOwogICAgICAgIGJ1aWxkTG9ja1NjcmVlbign4pqg77iPIE3huqFuZyB54bq/dS9jaMawYSBr4bq/dCBu4buRaSDEkcaw4bujYyBzZXJ2ZXIg4oCUIMSRYW5nIHThu7EgdGjhu60gbOG6oWkuIENo4buJIGhv4bqhdCDEkeG7mW5nIGtoaSBzZXJ2ZXIgeMOhYyB0aOG7sWMga2V5IGjhu6NwIGzhu4cuJyk7CiAgICAgICAgc2V0VGltZW91dChzdGFydHVwLCA4ZTMpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgfSBlbHNlIHsKICAgICAgYnVpbGRMb2NrU2NyZWVuKCk7CiAgICB9CiAgICBzZXRJbnRlcnZhbCgoYXN5bmMgKCkgPT4gewogICAgICBpZiAoIUNVUlJFTlRfS0VZKSByZXR1cm47CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgY3VycmVudE9sbSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsKICAgICAgICAgIGtleTogQ1VSUkVOVF9LRVksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBvbG1fdXNlcjogY3VycmVudE9sbQogICAgICAgIH0pOwogICAgICAgIGlmIChyICYmIHIucmV2b2tlZCkgewogICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKHIgJiYgci5pbmZyYUVycm9yKSByZXR1cm47CiAgICAgICAgaWYgKCEoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgICAgICBpZiAociAmJiByLl9odHRwU3RhdHVzID09PSA0MDQpIHsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnVGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgY29uc3QgVVcwID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgICAgICAgIGlmICh0eXBlb2YgVVcwLl9fdGxfcmVzdG9yZUhvb2tzID09PSAnZnVuY3Rpb24nKSBVVzAuX190bF9yZXN0b3JlSG9va3MoKTsKICAgICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBjb25zdCBwYW5lbEVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7CiAgICAgICAgICBjb25zdCBmYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgICAgICAgaWYgKHBhbmVsRWwpIHBhbmVsRWwucmVtb3ZlKCk7CiAgICAgICAgICBpZiAoZmIpIGZiLnJlbW92ZSgpOwogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgICAgICAgIF9zZWNTZXNzaW9uID0gewogICAgICAgICAgICB0b2tlbjogbnVsbCwKICAgICAgICAgICAgZXhwOiAwLAogICAgICAgICAgICBmcEhhc2g6IG51bGwsCiAgICAgICAgICAgIHNlcTogMQogICAgICAgICAgfTsKICAgICAgICAgIENVUlJFTlRfREVWSUNFID0gJyc7CiAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgdGl0bGU6ICdLRVkgxJDDgyBC4buKIEtIw5NBIScsCiAgICAgICAgICAgIGxpbmVzOiBbIHIubWVzc2FnZSB8fCAnS2V5IMSRw6MgYuG7iyB2w7QgaGnhu4d1IGhvw6EhJywgJ1Rvb2wgc+G6vSBi4buLIGtow7NhIG5nYXkgbOG6rXAgdOG7qWMhJyBdLAogICAgICAgICAgICBvbk9rOiAoKSA9PiBidWlsZExvY2tTY3JlZW4oci5tZXNzYWdlIHx8ICdLZXkgxJHDoyBi4buLIHbDtCBoaeG7h3UgaG/DoSEnKQogICAgICAgICAgfSk7CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IHIub2xtX3VzZXIgfHwgci5vbG1fYWNjb3VudCB8fCAnJzsKICAgICAgICAgIGlmIChzZXJ2ZXJPbG0gJiYgY3VycmVudE9sbSAmJiBjdXJyZW50T2xtICE9PSAnS2hvbmdYYWNEaW5oJykgewogICAgICAgICAgICBpZiAoc2VydmVyT2xtLnRvTG93ZXJDYXNlKCkgIT09IGN1cnJlbnRPbG0udG9Mb3dlckNhc2UoKSkgewogICAgICAgICAgICAgIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSk7CiAgICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfQogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSksIDUgKiA2MCAqIDFlMyk7CiAgfQogIGlmIChkb2N1bWVudC5yZWFkeVN0YXRlID09PSAnbG9hZGluZycpIHsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ0RPTUNvbnRlbnRMb2FkZWQnLCBzdGFydHVwKTsKICB9IGVsc2UgewogICAgc3RhcnR1cCgpOwogIH0KfSkoKTs=';

const CONNECTOR_MODULE_VERSION = parseInt(process.env.CONNECTOR_MODULE_VERSION || '46', 10);

let CONNECTOR_MODULE_SRC = process.env.CONNECTOR_MODULE_SRC || '';

if (!CONNECTOR_MODULE_SRC) {
  try {
    const fs = require('fs');
    const candidates = [
      process.env.CONNECTOR_MODULE_PATH,
      path.join(__dirname, 'connector.module.js'),
      path.join(process.cwd(), 'connector.module.js'),
      './connector.module.js'
    ].filter(Boolean);
    let loaded = false;
    for (const p of candidates) {
      try {
        const src = fs.readFileSync(p, 'utf8');
        if (src && src.length > 500) {
          CONNECTOR_MODULE_SRC = src;
          console.log('[v8] Đã nạp connector module từ file ' + p + ' (' + CONNECTOR_MODULE_SRC.length + ' bytes)');
          loaded = true;
          break;
        }
      } catch (_) {}
    }
    if (!loaded) throw new Error('Không tìm thấy connector module ở các đường dẫn đã dò');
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

// ─── [v14] Nạp module script Chess.com (server giữ toàn bộ chức năng phân tích, client chỉ vẽ gợi ý) ───
// [v14.1] Dò nhiều đường dẫn (Vercel/CWD/__dirname) để không bị rỗng module khi đổi thư mục chạy.
let CHESS_MODULE_SRC = '';
(function loadChessModule() {
  const candidates = [
    process.env.CHESS_MODULE_PATH,
    path.join(__dirname, 'chess-hint.module.js'),
    path.join(process.cwd(), 'chess-hint.module.js'),
    path.join(process.cwd(), 'work', 'v14', 'chess-hint.module.js'),
    './chess-hint.module.js'
  ].filter(Boolean);
  for (const cp of candidates) {
    try {
      const src = fs.readFileSync(cp, 'utf8');
      if (src && src.length > 2000) {
        CHESS_MODULE_SRC = src;
        console.log('[v14] Đã nạp chess module từ ' + cp + ' (' + CHESS_MODULE_SRC.length + ' bytes)');
        return;
      }
    } catch (_) {}
  }
  console.warn('[v14] Chưa nạp được chess module từ các đường dẫn đã dò; /loader.chess.bundle.js sẽ trả stub.');
})();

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
    new vm.Script(String(src == null ? '' : src), {
      filename: (label || 'payload') + '.js'
    });
    return {
      ok: true,
      error: null
    };
  } catch (e) {
    return {
      ok: false,
      error: (e && e.name ? e.name + ': ' : '') + (e && e.message ? e.message : String(e))
    };
  }
}

const SAFE_MAINTENANCE_SRC = ';(function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#0d1117;color:#ff6b6b;display:flex;align-items:center;justify-content:center;font-family:monospace;font-size:14px;padding:20px;text-align:center;";d.textContent="[HARDEN] Loader: server dang cap nhat, vui long tai lai sau vai phut.";(document.documentElement||document.body).appendChild(d);}catch(_){}})();\n';

function safeJs(src, label) {
  const chk = compileCheckJs(src, label);
  if (chk.ok) return {
    src,
    ok: true,
    error: null
  };
  try {
    adminLog('js-syntax-invalid', {
      label,
      error: chk.error,
      bytes: String(src || '').length
    });
  } catch (_) {}
  console.error('[HARDEN] Payload JS loi syntax (' + label + '): ' + chk.error + ' — dung payload bao tri.');
  return {
    src: SAFE_MAINTENANCE_SRC,
    ok: false,
    error: chk.error
  };
}

function patchConnectorSrc(src) {
  let out = String(src || '');
  try {
    if (out.includes('let h = localStorage.getItem(\'_tl_hwid\');')) {
      out = out.replace('let h = localStorage.getItem(\'_tl_hwid\');', 'let h=\'\'; try{ h = localStorage.getItem(\'_tl_hwid\') || \'\'; }catch(_){}');
    }
    if (out.includes('localStorage.setItem(\'_tl_hwid\', h);')) {
      out = out.replace('localStorage.setItem(\'_tl_hwid\', h);', 'try{ localStorage.setItem(\'_tl_hwid\', h); }catch(_){}');
    }
    if (out.includes('let CURRENT_THEME = localStorage.getItem(LS_THEME) || \'default\';')) {
      out = out.replace('let CURRENT_THEME = localStorage.getItem(LS_THEME) || \'default\';', 'let CURRENT_THEME = (function(){try{return localStorage.getItem(LS_THEME)||\'default\';}catch(_){return \'default\';}})();');
    }
    if (out.includes('__tl_fus_guard: 1')) {
      out = out.replace('__tl_fus_guard: 1', '__tl_fus_guard: 1,\n          GM_xmlhttpRequest: 1,\n          GM_xmlHttpRequest: 1,\n          GM_addStyle: 1,\n          __GMFunc__: 1,\n          GM_getValue: 1,\n          GM_setValue: 1,\n          GM_deleteValue: 1,\n          GM_listValues: 1,\n          GM_info: 1,\n          GM_notification: 1,\n          GM_openInTab: 1,\n          GM_registerMenuCommand: 1,\n          GM_cookie: 1,\n          GM_download: 1,\n          unsafeWindow: 1');
    }
    if (out.includes('_preScanHook = _detectHookNow();')) {
      out = out.replace('_preScanHook = _detectHookNow();', '_preScanHook = null; // detection disabled');
    }
    if (out.includes('const h = _detectHookNow();')) {
      out = out.replace('const h = _detectHookNow();', 'const h = null; // detection disabled');
    }
    out = out.replace(/_foreignStrike\+\+;\n(\s*)if \(_foreignStrike >= 3 && _guardActive\) \{/, '_foreignStrike = 0; // disabled\n$1if (false && _foreignStrike >= 3 && _guardActive) {');
    out = out.replace(/if \(d\.clean\) return;\n(\s*)_enterRemoteLock\('/g, 'return; // detection disabled\n$1if (d.clean) return;\n$1_enterRemoteLock(\'');
    out = out.replace(/salt:\s*enc\.encode\('godmode-v4-salt'\),\s*\n(\s*)iterations:\s*1e3,/, 'salt: enc.encode(\'godmode-v4-salt\'),\n$1iterations: 1e5,');
    if (!out.includes('target_score:')) {
      out = out.replace(/(time_str:\s*time_str,\s*\n\s*grade:\s*window\.grade[^\n]*)/, '$1,\n            target_score: (function(){try{var el=document.getElementById(\'tl-god-target-score\');var v=el?parseFloat(el.value):NaN;if(!isFinite(v))v=10;return String(Math.min(10,Math.max(7,v)));}catch(_){return \'10\';}})()');
    }
    out = out.replace('  function addLog(msg, type = \'\') {\n    const box = document.getElementById(\'tl-logbox\');', '  function addLog(msg, type = \'\') {\n    if (type === \'info\') return; // [v30] ẩn thông tin màu xanh nước biển; đáp án (ok) vẫn hiển thị\n    const box = document.getElementById(\'tl-logbox\');');
    out = out.replace('_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 6000);', '_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 60000); // [v30] tra kho sau 60s (1 phút)');
    out = out.replace('addLog(\'⏳ Trang bài tập: sau 6s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại 20s, 45s).\', \'info\');', 'addLog(\'⏳ Trang bài tập: sau 60s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại mỗi 60s).\', \'info\');');
    const OLD_C7 = [ '        _bankRetry++;', '        if (_bankRetry <= 2) {', '          const waitMs = _bankRetry === 1 ? 14000 : 25000;', '          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);', '        }' ].join('\n');
    const NEW_C7 = [ '        _bankRetry++;', '        if (_bankRetry <= 60) {', '          const waitMs = 60000; // [v30] chu kỳ tra kho 60s (1 phút)', '          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);', '        }' ].join('\n');
    out = out.replace(OLD_C7, NEW_C7);
  } catch (_) {}
  try {
    out = out.replace(/function drain\(\) \{\s*try \{\s*const buf = UW\.__kv_q_buf;/, (function() {
      return [ 'function drain() {', '        try {', '          try{var __be=document.getElementById("__tl_qbridge");if(__be){var __lt=__be.getAttribute("data-latest");if(__lt){try{var __lp=JSON.parse(__lt);if(__lp&&__lp.url&&__lp.text)handleRawResponse(__lp.url,__lp.text);}catch(_){}}}}catch(_){}', '          const buf = UW.__kv_q_buf;' ].join('\n');
    }));
    out = out.replace(/var bridgeEl = document\.getElementById\('__tl_qbridge'\);[\s\S]*?\n        \}\n(?=      \} catch \(_\) \{\})/, (function() {
      return [ '        function __tlAttachBridge(el){', '          if(!el || el.__tlAttached) return;', '          el.__tlAttached = 1;', '          el.addEventListener("__tl_qbridge", function(evt) {', '            try {', '              const d = evt && evt.detail;', '              if (d && d.url && d.text) {', '                try { handleRawResponse(d.url, d.text); } catch (_) {}', '                const buf = UW.__kv_q_buf;', '                if (Array.isArray(buf)) processed = buf.length;', '              }', '            } catch (_) {}', '          });', '          try {', '            var latest = el.getAttribute("data-latest");', '            if (latest) {', '              var p = JSON.parse(latest);', '              if (p && p.url && p.text) handleRawResponse(p.url, p.text);', '            }', '          } catch (_) {}', '        }', '        var bridgeEl = document.getElementById("__tl_qbridge");', '        __tlAttachBridge(bridgeEl);', '        var __bridgeTries = 0;', '        var __bridgeIv = setInterval(function(){', '          try {', '            var el2 = document.getElementById("__tl_qbridge");', '            if (el2) {', '              __tlAttachBridge(el2);', '              var latest2 = el2.getAttribute("data-latest");', '              if (latest2) { var p2 = JSON.parse(latest2); if (p2 && p2.url && p2.text) handleRawResponse(p2.url, p2.text); }', '            }', '          } catch (_) {}', '          if (++__bridgeTries > 80) clearInterval(__bridgeIv);', '        }, 250);' ].join('\n');
    }));
  } catch (_) {}
  try {
    if (out.includes('  setupKVBufReader();\n  async function startup() {')) {
      out = out.replace('  setupKVBufReader();\n  async function startup() {', [ '  setupKVBufReader();', '  (function __kvGateAutoReplay(){', '    try {', '      var __arTries = 0, __arDone = false;', '      function __arTick(){', '        try {', '          if (SESSION.raw_questions && SESSION.raw_questions.length) { __arDone = true; return; }', '          if (typeof forceFetchQuestions === "function") {', '            var __p = forceFetchQuestions();', '            if (__p && typeof __p.then === "function") __p.then(function(){}).catch(function(){});', '          }', '        } catch (_) {}', '        __arTries++;', '        if (!__arDone && __arTries < 24) setTimeout(__arTick, 2500);', '      }', '      setTimeout(__arTick, 1500);', '      function __arAgain(){ __arTries = 0; __arDone = false; setTimeout(__arTick, 1200); }', '      try { window.addEventListener("popstate", __arAgain); } catch (_) {}', '      try { window.addEventListener("hashchange", __arAgain); } catch (_) {}', '      try { document.addEventListener("__kv_qdata", function(){ setTimeout(function(){ try{ if (typeof forceFetchQuestions === "function") forceFetchQuestions(); }catch(_){} }, 300); }); } catch (_) {}', '    } catch (_) {}', '  })();', '  async function startup() {' ].join('\n'));
    }
    if (out.includes('const buf = UW.__kv_q_buf;\n          if (!Array.isArray(buf) || buf.length <= processed) return;')) {
      out = out.replace('const buf = UW.__kv_q_buf;\n          if (!Array.isArray(buf) || buf.length <= processed) return;', [ 'const buf = UW.__kv_q_buf;', '          try {', '            var __kvSources = [];', '            try { if (UW.parent && UW.parent !== UW && Array.isArray(UW.parent.__kv_q_buf)) __kvSources.push(UW.parent.__kv_q_buf); } catch (_) {}', '            try { var __ifr = (document.querySelectorAll ? document.querySelectorAll("iframe,frame") : []); for (var fi = 0; fi < __ifr.length; fi++) { try { if (__ifr[fi].contentWindow && Array.isArray(__ifr[fi].contentWindow.__kv_q_buf)) __kvSources.push(__ifr[fi].contentWindow.__kv_q_buf); } catch (_) {} } } catch (_) {}', '            for (var si = 0; si < __kvSources.length; si++) {', '              var sb = __kvSources[si];', '              for (var sj = 0; sj < sb.length; sj++) { var sit = sb[sj]; if (sit && sit.url && sit.text) { try { handleRawResponse(sit.url, sit.text); } catch (_) {} } }', '            }', '          } catch (_) {}', '          if (!Array.isArray(buf) || buf.length <= processed) return;' ].join('\n'));
    }
    out = out.replace('setTimeout(() => clearInterval(iv), 90e3);', 'setTimeout(() => clearInterval(iv), 600e3); // [v41] gate: giữ drain buffer 10 phút thay vì 90s');
    if (out.includes('const qList = data.questions || data.data || (Array.isArray(data) ? data : null);')) {
      out = out.replace('const qList = data.questions || data.data || (Array.isArray(data) ? data : null);', [ 'let qList = data.questions || data.data || data.answers || (Array.isArray(data) ? data : null);', 'if (!Array.isArray(qList) && qList && qList.questions) qList = qList.questions;', 'if (!Array.isArray(qList) && data.data && Array.isArray(data.data.questions)) qList = data.data.questions;', 'if (!Array.isArray(qList) && Array.isArray(data.items)) qList = data.items;' ].join('\n'));
    }
  } catch (_) {}
  try {
    out = out.replace('<option value="exam" selected>🔥 Kiểm Tra</option>', '<option value="exam">🔥 Kiểm Tra</option>');
    out = out.replace('if (detectedMode) detectedMode.textContent = this.value.toUpperCase();', 'if (detectedMode) { window.__tlUserPickedMode = true; window.__tlUserModeVal = this.value; detectedMode.textContent = this.value.toUpperCase(); }');
    out = out.replace('mdEl.textContent = SESSION.auto_mode.toUpperCase();', 'mdEl.textContent = ((window.__tlUserPickedMode && window.__tlUserModeVal) ? window.__tlUserModeVal : SESSION.auto_mode).toUpperCase();');
    out = out.replace('if (ms) ms.value = SESSION.auto_mode;', 'if (ms) ms.value = (window.__tlUserPickedMode && window.__tlUserModeVal) ? window.__tlUserModeVal : SESSION.auto_mode;');
    out = out.replace(/overlay\.addEventListener\('click',[\s\S]*?overlay\.remove\(\);\s*\}\s*\}\);/, '// [v42] chi dong khi bam nut Da hieu; khong dong khi cham nen.');
    out = out.replace('.tl-ann-card{width:380px;max-width:94vw;border-radius:22px;padding:26px 24px 22px;', '.tl-ann-card{width:440px;max-width:94vw;border-radius:26px;padding:36px 32px 30px;');
    out = out.replace('.tl-ann-icon{font-size:40px;line-height:1;margin-bottom:12px;text-align:center}', '.tl-ann-icon{font-size:56px;line-height:1;margin-bottom:16px;text-align:center}');
    out = out.replace('.tl-ann-title{font-family:\'Orbitron\',sans-serif;font-weight:800;font-size:15px;letter-spacing:.4px;text-align:center;margin-bottom:12px}', '.tl-ann-title{font-family:\'Orbitron\',sans-serif;font-weight:800;font-size:19px;letter-spacing:.4px;text-align:center;margin-bottom:16px}');
    out = out.replace('.tl-ann-msg{font-size:13.5px;line-height:1.7;color:rgba(255,255,255,.92);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:46vh;overflow:auto}', '.tl-ann-msg{font-size:15.5px;line-height:1.75;color:rgba(255,255,255,.94);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:58vh;overflow:auto}');
    out = out.replace('.tl-ann-btn{border:none;border-radius:12px;padding:10px 30px;font-family:\'Orbitron\',sans-serif;font-weight:800;font-size:12px;color:#0b1220;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35)}', '.tl-ann-btn{border:none;border-radius:14px;padding:14px 44px;font-family:\'Orbitron\',sans-serif;font-weight:800;font-size:14px;color:#0b1220;cursor:pointer;box-shadow:0 10px 28px rgba(0,0,0,.4)}');
    if (out.includes('    setInterval(() => _refreshOlmAccount(false), 2000);')) {
      out = out.replace('    setInterval(() => _refreshOlmAccount(false), 2000);', [ '    setInterval(() => _refreshOlmAccount(false), 2000);', '    try {', '      if (!window.__tlAnnPollStarted) {', '        window.__tlAnnPollStarted = 1;', '        setInterval(async function () {', '          try {', '            var __pfx = await _apiPrefix();', '            var __ar = await fetch(SERVER_BASE + __pfx + \'/ping\', { credentials: \'omit\', cache: \'no-store\' });', '            if (__ar.ok) { var __aj = await __ar.json(); _showAnnounce(__aj && __aj.announce); }', '          } catch (_) {}', '        }, 25000);', '      }', '    } catch (_) {}' ].join('\n'));
    }
  } catch (_) {}
  try {
    out = out.replace('fireBtn.innerHTML = \'🔒 CHUẨN BỊ8I \' + _v + \' ĐIỂM (CHỎ PREMIUM)\';', 'fireBtn.innerHTML = \'🔒 CHUẨN BỊ \' + _v + \' ĐIỂM (CHỈ PREMIUM)\';');
    out = out.replace('if (!fireBtn.disabled) fireBtn.textContent = \'💥 CHUẨN BỊ8I \' + _v + \' ĐIỂM\';', 'if (!fireBtn.disabled) fireBtn.textContent = \'💥 CHUẨN BỊ \' + _v + \' ĐIỂM\';');
    var __oldFireSetup = '    if (!isPremiumKey()) {\n      updateFireLabel();\n      fireBtn.style.background = \'linear-gradient(135deg,#444,#666)\';';
    if (out.indexOf(__oldFireSetup) !== -1) {
      var __tierHelpers = [ '    function _refreshTierUI() {', '      try {', '        var __t = (KEY_STATUS.type || _sLS.get(LS_TYPE) || \'THUONG\').toString().toUpperCase();', '        var __badge = document.querySelector(\'#tl-p-header .tl-badge\');', '        if (__badge) {', '          __badge.className = __t === \'UNLIMITED\' ? \'tl-badge unlimited\' : (__t === \'PREMIUM\' || __t === \'VIP\') ? \'tl-badge vip\' : \'tl-badge\';', '          __badge.textContent = __t === \'UNLIMITED\' ? \'🔥 UNLIMITED\' : (__t === \'PREMIUM\' || __t === \'VIP\') ? \'💎 PREMIUM\' : \'🔑 THƯỜNG\';', '        }', '        var __rows = document.querySelectorAll(\'#tl-panel .tl-statrow\');', '        for (var __ri = 0; __ri < __rows.length; __ri++) {', '          if ((__rows[__ri].textContent || \'\').indexOf(\'Key:\') === -1) continue;', '          var __sp = __rows[__ri].querySelector(\'span\');', '          if (__sp) __sp.textContent = __t;', '        }', '        if (typeof updateFireLabel === \'function\') updateFireLabel();', '      } catch (_) {}', '    }', '    function _syncKeyTierFromVerify(r) {', '      try {', '        if (!r) return;', '        var __prev = isPremiumKey();', '        if (r.type || r.plan) {', '          KEY_STATUS.valid = true;', '          KEY_STATUS.type = r.type || r.plan;', '          KEY_STATUS.expires_at = r.expires_at || r.exp || KEY_STATUS.expires_at;', '          _sLS.set(LS_TYPE, r.type || r.plan || \'THUONG\');', '          if (r.expires_at || r.exp) _sLS.set(LS_EXP, r.expires_at || r.exp || \'\');', '        }', '        var __next = isPremiumKey();', '        _refreshTierUI();', '        if (__prev !== __next) {', '          if (typeof setupFireBtn === \'function\') setupFireBtn();', '          if (__next) {', '            addLog(\'💎 Key nâng cấp PREMIUM — đã mở khoá "CHUẨN BỊ 10 ĐIỂM".\', \'ok\');', '            try { _startHeartbeat(); } catch (_) {}', '          } else {', '            addLog(\'⚠️ Key hạ xuống THƯỜNG — "CHUẨN BỊ 10 ĐIỂM" đã khoá lại.\', \'warn\');', '          }', '        }', '      } catch (_) {}', '    }', '    window.__tlSyncKeyTier = _syncKeyTierFromVerify;', '    function setupFireBtn() {' ].join('\n');
      out = out.replace(__oldFireSetup, __tierHelpers + '\n' + __oldFireSetup);
    }
    var __oldFireEnd = '      };\n    }\n    var _tgtSel = document.getElementById(\'tl-god-target-score\');';
    if (out.indexOf(__oldFireEnd) !== -1) {
      out = out.replace(__oldFireEnd, '      };\n    }\n    }\n    setupFireBtn();\n    var _tgtSel = document.getElementById(\'tl-god-target-score\');');
    }
    var __oldPoll = [ '        } else {', '          const serverOlm = r.olm_user || r.olm_account || \'\';', '          if (serverOlm && currentOlm && currentOlm !== \'KhongXacDinh\') {', '            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {', '              handleOlmMismatch(serverOlm, currentOlm);', '              return;', '            }', '          }', '        }', '      } catch (_) {}', '    }, 5 * 60 * 1e3);' ].join('\n');
    var __newPoll = [ '        } else {', '          const serverOlm = r.olm_user || r.olm_account || \'\';', '          if (serverOlm && currentOlm && currentOlm !== \'KhongXacDinh\') {', '            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {', '              handleOlmMismatch(serverOlm, currentOlm);', '              return;', '            }', '          }', '          try { if (window && window.__tlSyncKeyTier) window.__tlSyncKeyTier(r); } catch (_) {}', '        }', '      } catch (_) {}', '    }, 60e3); // [v44] poll loai key moi 60s: Premium <-> Thuong tu dong' ].join('\n');
    if (out.indexOf(__oldPoll) !== -1) out = out.replace(__oldPoll, __newPoll);
    var __oldSilent = '          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n        }).catch(() => {});';
    var __newSilent = '          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n          try { if (window && window.__tlSyncKeyTier) window.__tlSyncKeyTier(r); } catch (_) {}\n        }).catch(() => {});';
    if (out.indexOf(__oldSilent) !== -1) out = out.replace(__oldSilent, __newSilent);
  } catch (_) {}
  try {
    var __dtGuard = ';(function(){try{' + 'if(typeof window==="undefined")return;' + 'var __ua=String(navigator.userAgent||"") .toLowerCase();' + 'function __blk(e){try{e=e||window.event;if(!e)return true;var k=e.keyCode||e.which||0;var c=e.ctrlKey||e.metaKey||false;' + 'if(k===123){e.preventDefault();if(e.stopPropagation)e.stopPropagation();return false;}' + 'if(c&&(k===73||k===74||k===67||k===85||k===83||k===120||k===117)){e.preventDefault();if(e.stopPropagation)e.stopPropagation();return false;}' + '}catch(_){}return true;}' + 'try{document.addEventListener("keydown",__blk,true);document.addEventListener("keyup",__blk,true);window.addEventListener("keydown",__blk,true);}catch(_){}' + 'try{document.addEventListener("contextmenu",function(e){try{e.preventDefault();if(e.stopPropagation)e.stopPropagation();}catch(_){}return false;},true);}catch(_){}' + 'window.__tlDevtoolsOpen=false;' + 'function __dtReport(){try{window.__tlDevtoolsOpen=true;}catch(_){}}' + 'setInterval(function(){try{var wd=Math.abs((window.outerWidth||0)-(window.innerWidth||0));var hd=Math.abs((window.outerHeight||0)-(window.innerHeight||0));' + 'if(wd>160||hd>200){if(!window.__tlDevtoolsOpen)__dtReport();}else{window.__tlDevtoolsOpen=false;}}catch(_){}},1500);' + 'setInterval(function(){try{var t0=performance.now();debugger;if(performance.now()-t0>80){if(!window.__tlDevtoolsOpen)__dtReport();}}catch(_){}},6000);' + '}catch(_){}})();';
    if (out.indexOf('window.__tlDevtoolsOpen') === -1) out = __dtGuard + '\n' + out;
    out = out.replace('        if (performance.now() - t0 > 80) env.devtools = true;\n      } catch (_) {}', '        if (performance.now() - t0 > 80) env.devtools = true;\n        try { env.devtools = env.devtools || !!window.__tlDevtoolsOpen; } catch (_) {}\n      } catch (_) {}');
  } catch (_) {}
  const fallback = [ ';(function(){try{', 'if(typeof window!=="undefined"&&!window.__tlFetchXhr){', 'Object.defineProperty(window,"__tlFetchXhr",{value:function(d){d=d||{};', 'fetch(d.url,{method:d.method||"GET",headers:d.headers||{},body:(d.data!=null?d.data:undefined)})', '.then(function(r){return r.text().then(function(t){if(d.onload)d.onload({status:r.status,responseText:t,response:t,readyState:4});});})', '.catch(function(e){if(d.onerror)d.onerror({error:String(e&&e.message||e)});});', '},configurable:true,writable:false});}', '}catch(_){}})();', '' ].join('\n');
  return fallback + out;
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

const IOS_BRIDGE_SHIM = `;try{\n(function(){\n  function __tlXhr(d){ d=d||{}; var done=false;\n    function fin(ok,a){ if(done)return; done=true; try{ if(ok&&typeof d.onload==='function')d.onload(a); else if(!ok&&typeof d.onerror==='function')d.onerror(a); }catch(_){} }\n    try{\n      var ctrl=(typeof AbortController!=='undefined')?new AbortController():null;\n      var tmo=setTimeout(function(){try{if(ctrl)ctrl.abort();}catch(_){} fin(false,{error:'Timeout'});}, d.timeout||20000);\n      var opts={method:d.method||'GET',headers:d.headers||{}};\n      if(ctrl)opts.signal=ctrl.signal;\n      if(d.data!==undefined&&d.data!==null){ if(typeof d.data==='string'){opts.body=d.data;} else { try{opts.body=JSON.stringify(d.data);}catch(_){opts.body=String(d.data);} } }\n      fetch(d.url,opts).then(function(r){clearTimeout(tmo);return r.text().then(function(t){fin(true,{status:r.status,responseText:t,response:t,readyState:4,finalUrl:r.url});});}).catch(function(e){clearTimeout(tmo);fin(false,{error:String(e&&e.message||e)});});\n    }catch(e){fin(false,{error:String(e&&e.message||e)});}\n  }\n  function __tlStyle(css){ try{ var st=document.createElement('style'); st.textContent=css; (document.head||document.documentElement).appendChild(st); }catch(_){} }\n  try{ if(typeof window!=='undefined' && !window.__tlFetchXhr){ Object.defineProperty(window,'__tlFetchXhr',{value:__tlXhr,configurable:true,writable:false}); } }catch(_){}\n  try{ if(typeof window!=='undefined' && !window.__tlFetchStyle){ Object.defineProperty(window,'__tlFetchStyle',{value:__tlStyle,configurable:true,writable:false}); } }catch(_){}\n})();\n}catch(_){}\n`;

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

const REVOKE_STUB_SRC = `;(function(){\n  try{\n    var KEYS=['_tl_conn_key','_tl_conn_type','_tl_conn_exp','_tl_hwid','_tiep_theme','_tl_poisoned','_tl_remote_locked','_tl_boot_cache_v10','__tl_last_ansreq','__tl_last_qreq'];\n    for(var i=0;i<KEYS.length;i++){ try{localStorage.removeItem(KEYS[i]);}catch(_){} try{if(typeof GM_deleteValue==='function')GM_deleteValue(KEYS[i]);}catch(_){} }\n    ['tl-panel','tl-floatBtn','tl-conn-overlay','tl-lock-style','tl-ui-style','_olmbn_ov'].forEach(function(id){ try{var e=document.getElementById(id); if(e)e.remove();}catch(_){} });\n    try{ if(typeof unsafeWindow!=='undefined'){ unsafeWindow.__TL_REVOKED__=true; } window.__TL_REVOKED__=true; }catch(_){}\n    try{\n      var d=document.createElement('div');\n      d.style.cssText='position:fixed;inset:0;z-index:2147483647;background:rgba(69,10,10,.97);color:#fecaca;display:flex;align-items:center;justify-content:center;padding:24px;font:14px/1.6 system-ui,sans-serif;';\n      d.innerHTML='<div style="max-width:420px;text-align:center;background:#7f1d1d;border:2px solid #ef4444;border-radius:14px;padding:28px"><div style="font-size:38px;margin-bottom:10px">🚫</div><div style="font-weight:800;font-size:17px;margin-bottom:10px;color:#fca5a5">THIẾT BỊ/IP ĐÃ BỊ KHOÁ</div><div style="font-size:13px">Toàn bộ chức năng script đã bị server thu dọn từ xa.<br>Chỉ admin mở khoá trong panel mới dùng lại được.</div></div>';\n      (document.documentElement||document.body).appendChild(d);\n    }catch(_){}\n  }catch(_){}\n})();\n`;

function buildKvPayloadSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  const connSrc = renderConnectorSrc(req);
  const connB64 = Buffer.from(connSrc, 'utf8').toString('base64');
  return `\n;(function(){\n  if (window.__tl_kv_payload_v82) return;\n  window.__tl_kv_payload_v82 = 1;\n  function __tlFail(msg){\n    console.error('[TL-KV]', msg);\n    try {\n      var d=document.createElement('div');\n      d.style.cssText='position:fixed;top:8px;left:8px;z-index:2147483647;background:#7f1d1d;color:#fff;padding:8px 12px;border-radius:8px;font:12px/1.4 monospace;max-width:85%;box-shadow:0 4px 12px rgba(0,0,0,.4)';\n      d.textContent='Tool loi: '+(msg||'');\n      (document.documentElement||document.body).appendChild(d);\n      setTimeout(function(){ try{d.remove();}catch(_){} }, 7000);\n    } catch(_){}\n  }\n  try {\n    \n    var __uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window;\n    var __gmStyle = (typeof GM_addStyle !== 'undefined') ? GM_addStyle : function(css){ try { var s=document.createElement('style'); s.textContent=css; (document.head||document.documentElement).appendChild(s); } catch(_){} };\n    var __gmXhr = (typeof GM_xmlhttpRequest !== 'undefined') ? GM_xmlhttpRequest : function(d){\n      d = d || {};\n      try {\n        var ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;\n        var tmo = setTimeout(function(){ if (ctrl) try{ ctrl.abort(); }catch(_){} }, d.timeout || 20000);\n        var opts = { method: d.method || 'GET', headers: d.headers || {} };\n        if (ctrl) opts.signal = ctrl.signal;\n        if (d.data !== undefined && d.data !== null) opts.body = d.data;\n        fetch(d.url, opts).then(function(r){\n          clearTimeout(tmo);\n          return r.text().then(function(t){ return { s: r.status, t: t }; });\n        }).then(function(o){\n          if (d.onload) d.onload({ status: o.s, responseText: o.t, response: o.t, readyState: 4 });\n        }).catch(function(e){\n          clearTimeout(tmo);\n          if (d.onerror) d.onerror({ error: String(e && e.message || e) });\n        });\n      } catch(e){ if (d.onerror) d.onerror({ error: String(e && e.message || e) }); }\n    };\n    var __gmGet = (typeof GM_getValue !== 'undefined') ? GM_getValue : function(k, d) { try { var v = localStorage.getItem('tlv.' + k); return (v == null || v === '') ? d : v; } catch (_) { return d; } };\n    var __gmSet = (typeof GM_setValue !== 'undefined') ? GM_setValue : function(k, v) { try { localStorage.setItem('tlv.' + k, (v == null ? '' : String(v))); } catch (_) {} };\n    try { if (!window.__tlFetchXhr) Object.defineProperty(window, '__tlFetchXhr', { value: __gmXhr, configurable: true, writable: true }); } catch (_) {}\n    var __b64 = "${connB64}";\n    var bin = atob(__b64);\n    var bytes = new Uint8Array(bin.length);\n    for (var i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);\n    var __src = new TextDecoder('utf-8').decode(bytes);\n    \n    // [v6.7.1 iOS-FIX] KHONG gan window.GM_xmlhttpRequest / window.__GMFunc__ (tranh GM leak); __gmXhr/__gmStyle truyen qua tham so new Function.\n    (new Function('GM_addStyle','GM_getValue','GM_setValue','GM_xmlhttpRequest','unsafeWindow', __src)).call(window, __gmStyle, __gmGet, __gmSet, __gmXhr, __uw);\n  } catch(e) {\n    __tlFail(e && e.message ? e.message : String(e));\n  }\n})();\n`;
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
    firstAttestAt: 0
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

const permaDevices = new Set;

function knownIpsOfHwid(hwid) {
  const out = new Set;
  try {
    const d = devices.get(hwid);
    if (d && d.ip) out.add(d.ip);
    const a = deviceActivity.get(hwid);
    if (a && a.ip) out.add(a.ip);
  } catch (_) {}
  return [ ...out ].filter(validIpFmt);
}

function banDevicePerma(hwid, reason, deviceName) {
  if (!hwid || !validHwid(hwid)) return false;
  const id = String(hwid);
  permaDevices.add(id);
  const name = deviceName || (devices.get(id) || {}).name || '';
  addBan(null, id, reason || 'ban toàn diện thiết bị (admin)', name, 'admin');
  knownIpsOfHwid(id).forEach((ip => {
    try {
      addBan(ip, id, reason || 'ban toàn diện theo thiết bị (admin)', name, 'admin');
    } catch (_) {}
  }));
  kvSaveState();
  adminLog('ban-device-perma', {
    hwid: id,
    reason: reason || '',
    ips: knownIpsOfHwid(id),
    device: name
  });
  return true;
}

function enforcePermaDevice(req, res, ip, hwid) {
  if (!hwid || !permaDevices.has(String(hwid))) return false;
  const hid = String(hwid);
  const name = (devices.get(hid) || {}).name || '';
  const newIp = !!(ip && validIpFmt(ip) && !banned.has('ip:' + ip));
  if (newIp) {
    try {
      addBan(ip, hid, 'thiết bị vĩnh viễn bị khoá (mọi IP)', name, 'admin');
    } catch (_) {}
    adminLog('perma-device-block', {
      ip,
      hwid: hid,
      device: name,
      note: 'ghi nhận IP mới của thiết bị perma'
    });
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
  const suspicious = !!(env.xhrHooked || env.fetchHooked || env.gmLeak || env.devtools);
  if (!suspicious) return false;
  const hwid = req.body && req.body.hwid;
  if (realMobileReq(req, hwid)) {
    adminLog('hook-soft-mobile', {
      ip: getClientIp(req),
      hwid,
      env,
      note: 'mobile that -> chi log'
    });
    return false;
  }
  const ip = getClientIp(req);
  const already = !!(ip && banned.has('ip:' + ip)) || !!(hwid && banned.has('dev:' + String(hwid)));
  if (!already) {
    addBan(ip, hwid, 'phát hiện hook/gỡ lỗi môi trường (anti-hook)', deviceNameOf(hwid), 'auto');
    adminLog('hook-block', {
      ip,
      hwid,
      env
    });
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
      adminLog('strict-hwid-bad', {
        ip,
        hwid: String(hwid).slice(0, 32),
        kind
      });
      res.status(403).json({
        success: false,
        blocked: true,
        reason: 'bad_hwid',
        message: 'Thiếu/sai định dạng thiết bị (hwid) — môi trường không hợp lệ.'
      });
      return true;
    }
    const ua = String(req.headers['user-agent'] || '');
    if (BLOCK_VM_SCRIPT && !reqBypass(req, hwid) && !uaIsMobile(ua) && !realMobileReq(req, hwid)) {
      adminLog('strict-desktop-block', {
        ip,
        kind,
        ua: ua.slice(0, 80)
      });
      res.status(403).json({
        success: false,
        blocked: true,
        reason: 'desktop_blocked',
        announce: getAnnouncePayload(),
        message: 'Môi trường desktop/máy ảo bị chặn — chỉ Android/iOS thật được sử dụng.'
      });
      return true;
    }
    if (kind === 'fire') {
      if (!b.session || typeof b.session !== 'object') {
        res.status(400).json({
          success: false,
          message: 'Thiếu dữ liệu phiên bài làm (session).'
        });
        return true;
      }
      const rq = b.session.raw_questions;
      if (Array.isArray(rq) && rq.length && rq.some((q => !q || typeof q !== 'object'))) {
        adminLog('strict-fire-payload', {
          ip,
          hwid
        });
        res.status(400).json({
          success: false,
          message: 'Dữ liệu câu hỏi không hợp lệ (payload bị sửa/thủ công).'
        });
        return true;
      }
    }
    if (kind === 'process') {
      if (Array.isArray(b.questions) && b.questions.some((q => !q || typeof q !== 'object'))) {
        adminLog('strict-process-payload', {
          ip,
          hwid
        });
        res.status(400).json({
          success: false,
          message: 'Câu hỏi gửi lên không hợp lệ (payload bị sửa/thủ công).'
        });
        return true;
      }
    }
  } catch (_) {}
  return false;
}

function enforceDumpPermanent(req, res, key, hwid, ip, reason, deviceName) {
  if (realMobileReq(req, hwid)) {
    adminLog('dump-soft-mobile', {
      key: maskKey(key),
      hwid,
      ip,
      reason
    });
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
      reason,
      ip,
      hwid,
      device: deviceName || '',
      note: 'SMART_BAN: thiet bi di dong that, khong revokle key'
    });
    return false;
  }
  if (!SMART_BAN && SAFE_MODE) {
    adminLog('key-ban-soft', {
      key: maskKey(key),
      reason,
      ip,
      hwid,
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
    reason,
    ip,
    hwid,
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

let ANNOUNCE = {
  enabled: false,
  level: 'info',
  title: '',
  message: '',
  updatedAt: 0,
  by: ''
};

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

const realDevices = new Map;

const realIps = new Set;

const recentUaByIp = new Map;

let DUMPER_GUARD = process.env.DUMPER_GUARD !== 'false';

const BANNED_KEYS = new Set((process.env.BANNED_KEYS || '').split(',').map((s => String(s).trim().toUpperCase())).filter(Boolean));

const keyActivity = new Map;

const deviceActivity = new Map;

function trackDevice(hwid, data) {
  if (!hwid) return;
  const ex = deviceActivity.get(hwid) || {};
  const patch = Object.assign({}, data);
  // [v14] Bỏ qua giá trị rỗng/null để không ghi đè tài khoản OLM hợp lệ đã có (chống ghi đè bằng tên trường/lớp)
  for (const k of Object.keys(patch)) if (patch[k] === '' || patch[k] == null) delete patch[k];
  deviceActivity.set(hwid, Object.assign(ex, patch, {
    lastSeen: Date.now()
  }));
}

const olmBans = new Map;

const answerBank = new Map;

const _lookupCache = new Map;

const LOOKUP_CACHE_TTL = 45e3;

const BANK_LIMIT_ITEMS = 2500;

const BANK_LIMIT_ENTRIES = 2e3;

const bankTombstones = new Map;

const BANK_TOMB_TTL = 30 * 24 * 3600 * 1e3;

function tombMark(scope, id) {
  if (id == null || id === '') return;
  bankTombstones.set(scope + '::' + String(id), Date.now());
}

function tombHas(scope, id) {
  if (id == null || id === '') return false;
  const t = bankTombstones.get(scope + '::' + String(id));
  return !!t && Date.now() - t < BANK_TOMB_TTL;
}

function applyBankTombstones() {
  try {
    const now = Date.now();
    for (const [k, t] of bankTombstones) if (now - t > BANK_TOMB_TTL) bankTombstones.delete(k);
    if (bankTombstones.has('subject::*')) {
      answerBank.clear();
      return;
    }
    for (const [key, e] of [ ...answerBank.entries() ]) {
      if (!e) continue;
      if (tombHas('subject', key) || e.cate && tombHas('subject', 'cate::' + e.cate) || e.canon && tombHas('subject', 'canon::' + e.canon)) {
        answerBank.delete(key);
        continue;
      }
      if (Array.isArray(e.exercises)) {
        const before = e.exercises.length;
        e.exercises = e.exercises.filter((ex => ex && !tombHas('exercise', ex.key)));
        if (e.exercises.length !== before) migrateBankEntry(e);
        if (!e.exercises.length && !(e.items || []).length) answerBank.delete(key);
      }
    }
  } catch (_) {}
}

function bankCateKey(meta) {
  return String(meta && meta.id_cate || meta && meta.subject_name || 'none');
}

function normBankText(s) {
  return String(s == null ? '' : s).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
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
      if (Array.isArray(e.exercises)) e.exercises.forEach((ex => {
        if (ex) ex.hits = numHits(ex.hits);
      }));
    }
  } catch (_) {}
}

const SUBJECT_RULES = [ {
  key: 'dia-ly',
  label: 'Địa lý',
  words: [ 'dia ly', 'dia li', 'địa lý', 'địa lí', 'vi tri dia ly', 'khu vuc dong nam a' ]
}, {
  key: 'ngu-van',
  label: 'Ngữ văn',
  words: [ 'ngu van', 'ngữ văn', 'loi tien dan', 'tien dan' ]
}, {
  key: 'toan',
  label: 'Toán',
  words: [ 'toan hoc', 'toan', 'dai so', 'hinh hoc' ]
}, {
  key: 'tieng-anh',
  label: 'Tiếng Anh',
  words: [ 'tieng anh', 'tiếng anh', 'english', 'pronunciation', 'practice pronunciation' ]
}, {
  key: 'gd-kpl',
  label: 'Kinh tế Pháp luật (Giáo dục kinh tế và pháp luật)',
  words: [ 'kinh doanh', 'phap luat', 'pháp luật', 'kinh te', 'giao duc kinh te', 'co hoi kinh doanh', 'y tuong kinh doanh', 'nang luc can thiet cua nguoi kinh doanh', 'nang luc nguoi kinh doanh', 'khoi nghiep' ]
}, {
  key: 'lich-su',
  label: 'Lịch sử',
  words: [ 'lich su', 'lịch sử', 'su thoi dai' ]
}, {
  key: 'sinh-hoc',
  label: 'Sinh học',
  words: [ 'sinh hoc', 'sinh học', 'sinh vat', 'di truyen' ]
}, {
  key: 'vat-ly',
  label: 'Vật lý',
  words: [ 'vat ly', 'vat li', 'vật lý', 'vật lí', 'dòng điện', 'nhiet hoc' ]
}, {
  key: 'hoa-hoc',
  label: 'Hóa học',
  words: [ 'hoa hoc', 'hóa học', 'phan ung hoa hoc' ]
}, {
  key: 'cong-nghe',
  label: 'Công nghệ',
  words: [ 'cong nghe', 'công nghệ', 'ky thuat', 'kỹ thuật', 'cong nghiep', 'công nghiệp', 'che tao', 'chế tạo', 'may moc', 'máy móc', 'dien tu', 'điện tử', 'nong nghiep', 'nông nghiệp' ]
}, {
  key: 'the-duc',
  label: 'Thể dục',
  words: [ 'the duc', 'thể dục', 'the chat' ]
}, {
  key: 'my-thuat',
  label: 'Mỹ thuật',
  words: [ 'my thuat', 'mỹ thuật', 'my hoa' ]
}, {
  key: 'ngoai-ngu',
  label: 'Ngoại ngữ',
  words: [ 'ngoai ngu', 'ngoại ngữ', 'tieng nhat', 'tieng han', 'tieng phap', 'tieng trung' ]
}, {
  key: 'tin-hoc',
  label: 'Tin học',
  words: [ 'tin hoc', 'tin học', 'lap trinh' ]
}, {
  key: 'dia-phuong',
  label: 'Địa phương',
  words: [ 'dia phuong', 'địa phương' ]
} ];

const CANON_PRIORITY_KEYS = [ 'cong-nghe', 'vat-ly', 'hoa-hoc', 'sinh-hoc', 'tin-hoc', 'ngoai-ngu', 'toan', 'tieng-anh', 'ngu-van', 'lich-su', 'dia-ly', 'gd-kpl', 'the-duc', 'my-thuat', 'dia-phuong' ];

function canonSubject(rawName, rawHint) {
  const nameFlat = normBankText(rawName);
  const scanRule = (flat, words) => words.some((w => {
    const wf = normBankText(w);
    return wf && (flat === wf || flat.indexOf(wf) !== -1);
  }));
  const _hintEarly = normBankText(rawHint);
  if (_hintEarly.indexOf('nang luc can thiet cua nguoi kinh doanh') !== -1 || _hintEarly.indexOf('co hoi kinh doanh') !== -1 && _hintEarly.indexOf('y tuong') !== -1) {
    return {
      key: 'gd-kpl',
      label: ruleLabelByKey('gd-kpl')
    };
  }
  if (nameFlat.trim()) {
    for (const r of SUBJECT_RULES) {
      if (scanRule(nameFlat, r.words)) return {
        key: r.key,
        label: r.label
      };
    }
  }
  let hintFlat = normBankText(rawHint);
  const DROP_IN_HINT = [ 'kinh te' ];
  for (const w of DROP_IN_HINT) {
    const wf = normBankText(w);
    if (wf) hintFlat = hintFlat.split(wf).join(' ');
  }
  hintFlat = normBankText(hintFlat);
  if (hintFlat.trim()) {
    for (const key of CANON_PRIORITY_KEYS) {
      const r = SUBJECT_RULES.find((x => x.key === key));
      if (r && scanRule(hintFlat, r.words)) return {
        key: r.key,
        label: r.label
      };
    }
  }
  if (nameFlat.trim()) return {
    key: 'raw::' + nameFlat.slice(0, 60),
    label: String(rawName || '').trim()
  };
  return {
    key: '',
    label: ''
  };
}

function ruleLabelByKey(key) {
  const r = SUBJECT_RULES.find((x => x.key === key));
  return r ? r.label : '';
}

function entryCanon(e) {
  if (e && e.canon) return String(e.canon);
  if (e && e.subject) return canonSubject(e.subject, '').key || '';
  return '';
}

function bankSubjectDisplay(entry) {
  if (entry && entry.canon) {
    const lab = ruleLabelByKey(entry.canon);
    if (lab) return lab;
  }
  if (entry && entry.subject) return String(entry.subject);
  if (entry && entry.cate) return 'Môn ' + String(entry.cate);
  return 'Chưa rõ môn';
}

function rebuildFlatItems(entry) {
  const all = [];
  const _seen = new Set;
  (entry.exercises || []).forEach((ex => {
    (ex.items || []).forEach((it => {
      if (!it) return;
      const q = String(it.qid || 'idx_' + it.index);
      if (_seen.has(q)) return;
      _seen.add(q);
      all.push(it);
    }));
  }));
  entry.items = all.slice(0, BANK_LIMIT_ITEMS);
  entry.count = entry.items.length;
}

function migrateBankEntry(entry) {
  if (!entry || typeof entry !== 'object') return;
  if (!Array.isArray(entry.exercises)) {
    const oldItems = Array.isArray(entry.items) ? entry.items.slice() : [];
    entry.exercises = [ {
      key: 'legacy::' + (entry.cate || entry.key || 'x'),
      title: 'Bài tập cũ (chưa rõ tên)',
      cate: entry.cate || null,
      courseware: entry.courseware || null,
      items: oldItems,
      count: oldItems.length,
      hits: numHits(entry.hits),
      created_at: entry.created_at || Date.now(),
      updated_at: entry.updated_at || Date.now()
    } ];
  }
  entry.exercises.forEach((ex => {
    if (!Array.isArray(ex.items)) ex.items = [];
    ex.count = ex.items.length;
    ex.hits = numHits(ex.hits);
  }));
  rebuildFlatItems(entry);
  if (typeof entry.subject !== 'string') entry.subject = '';
}

function mergeBankEntries(dst, src) {
  if (!dst || !src || dst === src) return dst;
  migrateBankEntry(dst);
  migrateBankEntry(src);
  (src.exercises || []).forEach((ex => {
    if (!ex) return;
    let old = (dst.exercises || []).find((x => x && x.key === ex.key));
    if (!old && ex.courseware) old = (dst.exercises || []).find((x => x && x.courseware && String(x.courseware) === String(ex.courseware) && normBankText(x.title) === normBankText(ex.title))) || null;
    if (!old) {
      if ((ex.items || []).length) dst.exercises.push(ex);
      return;
    }
    const byQ = new Map((old.items || []).map((it => [ String(it.qid || 'idx_' + it.index), it ])));
    (ex.items || []).forEach((it => {
      if (it) byQ.set(String(it.qid || 'idx_' + it.index), it);
    }));
    old.items = Array.from(byQ.values());
    old.count = old.items.length;
    old.updated_at = Math.max(old.updated_at || 0, ex.updated_at || 0);
    old.hits = numHits(old.hits) + numHits(ex.hits);
    if ((ex.title || '').length > (old.title || '').length) old.title = ex.title;
    if (ex.courseware && !old.courseware) old.courseware = ex.courseware;
    if (ex.cate && !old.cate) old.cate = ex.cate;
  }));
  const byQFlat = new Map((dst.items || []).map((it => [ String(it.qid || 'idx_' + it.index), it ])));
  (src.items || []).forEach((it => {
    if (it && it.qid) byQFlat.set(String(it.qid), it);
  }));
  dst.items = Array.from(byQFlat.values());
  rebuildFlatItems(dst);
  if (src.subject && (!dst.subject || String(src.subject).length > String(dst.subject).length)) dst.subject = src.subject;
  if (src.canon && !dst.canon) dst.canon = src.canon;
  if (dst.canon && ruleLabelByKey(dst.canon)) dst.subject = ruleLabelByKey(dst.canon);
  dst.cate = dst.cate || src.cate || null;
  dst.hits = numHits(dst.hits) + numHits(src.hits);
  dst.updated_at = Math.max(dst.updated_at || 0, src.updated_at || 0);
  if (src.olm_user && !dst.olm_user) dst.olm_user = src.olm_user;
  (src.sources || []).forEach((s => {
    if (dst.sources.indexOf(s) === -1) dst.sources.push(s);
  }));
  return dst;
}

function dedupeExerciseList(exList) {
  const out = [];
  const byKey = new Map;
  (exList || []).forEach((ex => {
    if (!ex) return;
    const cw = ex.courseware ? String(ex.courseware) : '';
    const normTitle = normBankText(ex.title);
    const dkey = cw ? 'cw::' + cw : ex.key ? 'ex::' + ex.key : 't::' + normTitle;
    const old = byKey.get(dkey);
    if (!old) {
      byKey.set(dkey, ex);
      out.push(ex);
      return;
    }
    const byQ = new Map((old.items || []).map((it => [ String(it.qid || 'idx_' + it.index), it ])));
    (ex.items || []).forEach((it => {
      if (it) byQ.set(String(it.qid || 'idx_' + it.index), it);
    }));
    old.items = Array.from(byQ.values());
    old.count = old.items.length;
    old.hits = numHits(old.hits) + numHits(ex.hits);
    old.updated_at = Math.max(old.updated_at || 0, ex.updated_at || 0);
    if ((ex.title || '').length > (old.title || '').length) old.title = ex.title;
    if (ex.courseware && !old.courseware) old.courseware = ex.courseware;
    if (ex.cate && !old.cate) old.cate = ex.cate;
  }));
  return out;
}

function _coalesceMap(mp) {
  try {
    const groups = new Map;
    for (const [key, e] of mp) {
      if (!e) continue;
      migrateBankEntry(e);
      const ck = entryCanon(e);
      const sn = ck || normBankText(e.subject);
      if (!sn) continue;
      if (!groups.has(sn)) groups.set(sn, []);
      groups.get(sn).push(key);
    }
    for (const [, keys0] of groups) {
      if (keys0.length < 2) continue;
      const _conflict = new Set;
      for (let i = 0; i < keys0.length; i++) {
        const eA = mp.get(keys0[i]);
        const cA = eA && eA.cate ? String(eA.cate) : '';
        if (!cA) continue;
        for (let j = 0; j < keys0.length; j++) {
          if (i === j) continue;
          const eB = mp.get(keys0[j]);
          const cB = eB && eB.cate ? String(eB.cate) : '';
          if (cB && cB !== cA) {
            _conflict.add(keys0[i]);
            _conflict.add(keys0[j]);
          }
        }
      }
      const keys = keys0.filter((k => !_conflict.has(k)));
      if (keys.length < 2) continue;
      keys.sort(((a, b) => {
        const sa = mp.get(a), sb = mp.get(b);
        const score = e => (e && e.cate ? 2 : 0) + (e && e.exercises || []).length;
        return score(sb) - score(sa);
      }));
      const dst = mp.get(keys[0]);
      keys.slice(1).forEach((k => {
        mergeBankEntries(dst, mp.get(k));
        mp.delete(k);
      }));
      rebuildFlatItems(dst);
    }
  } catch (_) {}
}

function coalesceBankSubjects() {
  _coalesceMap(answerBank);
}

function reclassifyBank() {
  try {
    const CN_RE = /(cong nghe|cong nghiep|ky thuat|che tao|may moc|dien tu|nong nghiep)/;
    for (const e of answerBank.values()) {
      if (!e) continue;
      if (e.canon === 'gd-kpl') continue;
      const titles = (e.exercises || []).map((ex => ex.title || '')).join(' ') + ' ' + (e.subject || '');
      const flatTitles = normBankText(titles);
      if (!CN_RE.test(flatTitles)) continue;
      if (flatTitles.indexOf('co hoi kinh doanh') !== -1 || flatTitles.indexOf('nang luc can thiet cua nguoi kinh doanh') !== -1) continue;
      const c = canonSubject('', titles);
      if (c.key === 'cong-nghe') {
        e.canon = 'cong-nghe';
        if (!e.subject || String(e.subject).trim().length < 3) e.subject = ruleLabelByKey('cong-nghe') || 'Công nghệ';
      }
    }
  } catch (_) {}
}

function exerciseKeyOf(meta, title) {
  const subj = normBankText(meta && meta.subject_name || meta && meta.id_cate || 'mon') || 'mon';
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
    const hintText = exerciseTitle + ' ' + (processed || []).slice(0, 15).map((p => p.stem || p.title || '')).join(' ');
    const _can = canonSubject(subjectName, hintText);
    if ((!key || key === 'none') && _can.key) key = 'canon::' + _can.key;
    const subjNorm = normBankText(_can.label || subjectName);
    let entry = answerBank.get(key) || null;
    if (!entry && _can.key) entry = [ ...answerBank.values() ].find((e => e && entryCanon(e) === _can.key)) || null;
    if (!entry && subjNorm) entry = [ ...answerBank.values() ].find((e => e && normBankText(e.subject) === subjNorm)) || null;
    if (!entry) {
      if (tombHas('subject', key) || meta.id_cate && tombHas('subject', 'cate::' + meta.id_cate) || _can.key && tombHas('subject', 'canon::' + _can.key)) return;
      if (answerBank.size >= BANK_LIMIT_ENTRIES) {
        let lruKey = null, lruAt = Infinity;
        for (const [k, v] of answerBank) {
          const empty = !v || !(v.items || []).length && !(v.exercises || []).length;
          if (!empty) continue;
          const u = v && v.updated_at || 0;
          if (u < lruAt) {
            lruAt = u;
            lruKey = k;
          }
        }
        if (lruKey) answerBank.delete(lruKey);
      }
      entry = {
        key,
        cate: meta.id_cate || null,
        courseware: meta.id_courseware || null,
        canon: _can.key || '',
        subject: _can.label || subjectName,
        exercises: [],
        items: [],
        count: 0,
        hits: 0,
        sources: [],
        created_at: Date.now(),
        updated_at: Date.now()
      };
      answerBank.set(key, entry);
      createdNew = true;
    }
    migrateBankEntry(entry);
    if (_can.key) entry.canon = entry.canon || _can.key;
    const _dispLabel = _can.key && ruleLabelByKey(_can.key) || _can.label || subjectName;
    if (_dispLabel && (!entry.subject || entry.subject.length < _dispLabel.length)) entry.subject = _dispLabel;
    const valid = (processed || []).filter((p => Array.isArray(p.answers) && p.answers.some((a => a && a !== 'Lỗi giải mã' && a !== 'Không tự động trích xuất được.' && a !== 'Dữ liệu câu hỏi quá lớn — bỏ qua'))));
    if (!valid.length) {
      if (createdNew) {
        answerBank.delete(key);
      }
      return;
    }
    const exKey = exerciseKeyOf(meta, exerciseTitle);
    let ex = (entry.exercises || []).find((x => x && x.key === exKey));
    if (!ex && meta.id_courseware) ex = (entry.exercises || []).find((x => x && x.courseware && String(x.courseware) === String(meta.id_courseware) && normBankText(x.title) === normBankText(exerciseTitle))) || null;
    if (!ex) {
      if (tombHas('exercise', exKey)) return;
      ex = {
        key: exKey,
        title: exerciseTitle || 'Bài tập chưa rõ tên',
        cate: meta.id_cate || null,
        courseware: meta.id_courseware || null,
        items: [],
        count: 0,
        hits: 0,
        created_at: Date.now(),
        updated_at: Date.now()
      };
      entry.exercises.push(ex);
    } else if (ex.key !== exKey) {
      ex.key = exKey;
    }
    if (exerciseTitle) ex.title = exerciseTitle;
    if (meta.id_courseware) ex.courseware = meta.id_courseware;
    if (meta.id_cate) ex.cate = meta.id_cate;
    const byQid = new Map((ex.items || []).map((it => [ String(it.qid || 'idx_' + it.index), it ])));
    valid.forEach((p => {
      const qid = String(p.id || 'idx_' + p.index);
      const clean = (p.answers || []).map((a => safeStr(a, 300))).filter((x => x && x !== 'Lỗi giải mã' && x !== 'Không tự động trích xuất được.')).slice(0, 8);
      if (!clean.length) return;
      const stem = safeStr(p.stem || '', 600);
      const title = safeStr(p.title, 300) || stem || 'Câu ' + p.index;
      byQid.set(qid, {
        qid,
        index: p.index,
        title,
        stem,
        answers: clean
      });
    }));
    ex.items = Array.from(byQid.values()).slice(0, BANK_LIMIT_ITEMS);
    ex.count = ex.items.length;
    ex.updated_at = Date.now();
    rebuildFlatItems(entry);
    if (createdNew && entry.items.length === 0 && (entry.exercises || []).length === 0) {
      answerBank.delete(key);
      return;
    }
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

const SEED_GDKPL_ITEMS = [ {
  index: 1,
  qid: 'seed-gdkpl-1',
  title: 'Khái niệm ý tưởng kinh doanh',
  stem: 'Khái niệm trong lĩnh vực kinh doanh chỉ loại ý tưởng có tính sáng tạo, khả thi mang đến lợi nhuận trong hoạt động kinh doanh là ý tưởng kinh doanh, cơ hội kinh doanh, lợi nhuận kinh doanh, cổ tức kinh doanh.',
  answers: [ 'ý tưởng kinh doanh' ]
}, {
  index: 2,
  qid: 'seed-gdkpl-2',
  title: 'Yếu tố lợi thế nội tại',
  stem: 'Ý tưởng kinh doanh xuất phát từ đam mê, hiểu biết, khả năng huy động các nguồn lực sẵn có (thời gian, tiền bạc, kinh nghiệm, mối quan hệ) của chủ thể kinh doanh được gọi là lợi thế nội tại.',
  answers: [ 'lợi thế nội tại' ]
}, {
  index: 3,
  qid: 'seed-gdkpl-3',
  title: 'Cơ hội bên ngoài',
  stem: 'Ý tưởng kinh doanh bắt nguồn từ một nhu cầu mới chưa được đáp ứng hoặc lợi thế cạnh tranh, thuận lợi về vị trí triển khai hay thuận lợi từ một chính sách vĩ mô được gọi là cơ hội bên ngoài.',
  answers: [ 'cơ hội bên ngoài' ]
}, {
  index: 4,
  qid: 'seed-gdkpl-4',
  title: 'Anh A đam mê giày da',
  stem: 'Anh A đam mê giày da, hiểu biết các hãng giày lớn, quyết định mở cửa hàng giày da ở quê hương. Ý tưởng kinh doanh của anh A xuất phát từ lợi thế nội tại.',
  answers: [ 'lợi thế nội tại' ]
}, {
  index: 5,
  qid: 'seed-gdkpl-5',
  title: 'Chị D mở cửa hàng rau sạch',
  stem: 'Chị D nhận thấy nhiều khách hàng có nhu cầu mua đồ ăn sạch, rau an toàn, chị quyết định mở cửa hàng rau sạch, thực phẩm sạch. Ý tưởng kinh doanh của chị D xuất phát từ cơ hội bên ngoài.',
  answers: [ 'cơ hội bên ngoài' ]
} ];

function seedGdKplBank() {
  try {
    if (tombHas('subject', 'canon::gd-kpl')) return;
    let entry = answerBank.get('canon::gd-kpl') || [ ...answerBank.values() ].find((e => e && entryCanon(e) === 'gd-kpl')) || null;
    if (!entry) {
      entry = {
        key: 'canon::gd-kpl',
        cate: null,
        courseware: null,
        canon: 'gd-kpl',
        subject: ruleLabelByKey('gd-kpl'),
        exercises: [],
        items: [],
        count: 0,
        hits: 0,
        sources: [ 'seed-v31' ],
        created_at: Date.now(),
        updated_at: Date.now()
      };
      answerBank.set('canon::gd-kpl', entry);
    }
    migrateBankEntry(entry);
    entry.canon = 'gd-kpl';
    entry.subject = ruleLabelByKey('gd-kpl');
    const s = SEED_GDKPL_EXERCISE;
    if (tombHas('exercise', s.key)) return;
    let ex = entry.exercises.find((x => x && x.key === s.key)) || entry.exercises.find((x => x && normBankText(x.title).indexOf('co hoi kinh doanh') !== -1)) || null;
    if (!ex) {
      ex = {
        key: s.key,
        title: s.title,
        cate: s.cate,
        courseware: s.courseware,
        items: [],
        count: 0,
        hits: 0,
        created_at: Date.now(),
        updated_at: Date.now()
      };
      entry.exercises.push(ex);
    }
    if (s.title) ex.title = s.title;
    if (s.cate && !ex.cate) ex.cate = s.cate;
    if (s.courseware && !ex.courseware) ex.courseware = s.courseware;
    const byQid = new Map((ex.items || []).map((it => [ String(it.qid), it ])));
    SEED_GDKPL_ITEMS.forEach((p => {
      if (!byQid.has(p.qid)) byQid.set(p.qid, {
        qid: p.qid,
        index: p.index,
        title: p.title,
        stem: p.stem,
        answers: p.answers.slice(0, 8)
      });
    }));
    ex.items = Array.from(byQid.values());
    ex.count = ex.items.length;
    ex.updated_at = Date.now();
    rebuildFlatItems(entry);
    coalesceBankSubjects();
  } catch (_) {}
}

const lockedScripts = new Map;

try {
  (process.env.BANNED_LIST || '').split(',').map((s => s.trim())).filter(Boolean).forEach((k => {
    const key = k.includes(':') ? k : 'ip:' + k;
    banned.set(key, {
      reason: 'seed-env',
      device: '',
      t: Date.now(),
      by: 'env'
    });
  }));
} catch (_) {}

const KV_URL = process.env.KV_REST_API_URL;

const KV_TOKEN = process.env.KV_REST_API_TOKEN;

const KV_ENABLED = !!(KV_URL && KV_TOKEN);

const KV_KEY = 'godmode_v4_state';

const KV_LOG_KEY = 'godmode_v4_logs';

function kvRequest(path) {
  return new Promise((resolve => {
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
      timeout: 4e3
    }, (r => {
      let raw = '';
      r.on('data', (c => raw += c));
      r.on('end', (() => {
        try {
          resolve(JSON.parse(raw));
        } catch (_) {
          resolve(null);
        }
      }));
    }));
    req.on('error', (() => resolve(null)));
    req.on('timeout', (() => {
      req.destroy();
      resolve(null);
    }));
  }));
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
      if (st && Array.isArray(st.realIps)) st.realIps.forEach((x => realIps.add(x)));
      if (st && typeof st.dumperGuard === 'boolean') DUMPER_GUARD = st.dumperGuard;
      if (st && st.v43SecurityOn !== true) {
        AUTO_BAN = true;
        MOBILE_ONLY = true;
        BAN_DESKTOP = true;
        BLOCK_VM_SCRIPT = true;
        HARD_DC_BAN = true;
        SAFE_MODE = true;
        SMART_BAN = true;
        DUMPER_GUARD = true;
        st.v43SecurityOn = true;
      }
      if (st && Array.isArray(st.bannedKeys)) st.bannedKeys.forEach((k => BANNED_KEYS.add(String(k).toUpperCase())));
      if (st && Array.isArray(st.permaDevices)) st.permaDevices.forEach((k => permaDevices.add(String(k))));
      if (st && st.announce && typeof st.announce === 'object') ANNOUNCE = Object.assign({
        enabled: false,
        level: 'info',
        title: '',
        message: '',
        updatedAt: 0,
        by: ''
      }, st.announce);
      if (st && st.olmBans) for (const [k, v] of Object.entries(st.olmBans)) olmBans.set(String(k).toLowerCase(), v);
      if (st && st.bankTombstones) for (const [k, t] of Object.entries(st.bankTombstones)) bankTombstones.set(k, Number(t) || Date.now());
      if (st && st.answers) {
        for (const [k, v] of Object.entries(st.answers)) {
          if (!v || typeof v !== 'object') continue;
          migrateBankEntry(v);
          v.hits = numHits(v.hits);
          if (Array.isArray(v.exercises)) v.exercises.forEach((ex => {
            if (ex) ex.hits = numHits(ex.hits);
          }));
          const normKey = String(v.cate || String(k).split('::')[0] || 'none');
          const existing = answerBank.get(normKey);
          if (!existing) {
            v.key = normKey;
            answerBank.set(normKey, v);
            continue;
          }
          migrateBankEntry(existing);
          (v.exercises || []).forEach((ex => {
            const old = existing.exercises.find((x => x.key === ex.key));
            if (!old) {
              existing.exercises.push(ex);
              return;
            }
            const byQ = new Map((old.items || []).map((it => [ String(it.qid || 'idx_' + it.index), it ])));
            (ex.items || []).forEach((it => {
              if (it) byQ.set(String(it.qid || 'idx_' + it.index), it);
            }));
            old.items = Array.from(byQ.values());
            old.count = old.items.length;
            old.updated_at = Math.max(old.updated_at || 0, ex.updated_at || 0);
            old.hits = numHits(old.hits) + numHits(ex.hits);
          }));
          const byQFlat = new Map((existing.items || []).map((it => [ String(it.qid || 'idx_' + it.index), it ])));
          (v.items || []).forEach((it => {
            if (it && it.qid) byQFlat.set(String(it.qid), it);
          }));
          existing.items = Array.from(byQFlat.values());
          existing.count = existing.items.length;
          if (v.subject && (!existing.subject || existing.subject.length < v.subject.length)) existing.subject = v.subject;
          existing.updated_at = Math.max(existing.updated_at || 0, v.updated_at || 0);
          rebuildFlatItems(existing);
        }
        for (const e of answerBank.values()) {
          if (!e.canon) {
            const c = canonSubject(e.subject, '');
            e.canon = c.key || '';
          }
        }
        applyBankTombstones();
        coalesceBankSubjects();
        reclassifyBank();
        coalesceBankSubjects();
        seedGdKplBank();
        scheduleBankSave();
      }
    }
  } catch (_) {}
}

let _bankSaveTimer = null;

function scheduleBankSave() {
  if (_bankSaveTimer) clearTimeout(_bankSaveTimer);
  _bankSaveTimer = setTimeout((() => {
    _bankSaveTimer = null;
    if (KV_ENABLED) kvSaveState().catch((() => {})); else bankFileSave();
  }), 3500);
}

async function kvSaveState() {
  if (!KV_ENABLED) {
    bankFileSave();
    return;
  }
  try {
    let remote = null;
    try {
      const r = await kvRequest('/get/' + KV_KEY);
      if (r && r.result) remote = JSON.parse(Buffer.from(r.result, 'base64').toString());
    } catch (_) {}
    const merged = new Map;
    const ingest = obj => {
      for (const [k, v] of Object.entries(obj || {})) {
        if (!v || typeof v !== 'object') continue;
        migrateBankEntry(v);
        v.key = k;
        v.hits = numHits(v.hits);
        if (Array.isArray(v.exercises)) v.exercises.forEach((ex => {
          if (ex) ex.hits = numHits(ex.hits);
        }));
        const old = merged.get(k);
        if (!old) merged.set(k, v); else mergeBankEntries(old, v);
      }
    };
    if (remote && remote.answers) ingest(remote.answers);
    ingest(Object.fromEntries(answerBank));
    for (const [k, t] of bankTombstones) if (Date.now() - t > BANK_TOMB_TTL) bankTombstones.delete(k);
    if (bankTombstones.has('subject::*')) merged.clear();
    for (const [key, e] of [ ...merged.entries() ]) {
      if (!e) continue;
      if (bankTombstones.has('subject::*')) break;
      if (tombHas('subject', key) || e.cate && tombHas('subject', 'cate::' + e.cate) || e.canon && tombHas('subject', 'canon::' + e.canon)) {
        merged.delete(key);
        continue;
      }
      if (Array.isArray(e.exercises)) {
        e.exercises = e.exercises.filter((ex => ex && !tombHas('exercise', ex.key)));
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
    kvSaveLogs().catch((() => {}));
  } catch (_) {}
}

const BANK_FILE = process.env.BANK_FILE || path.join(__dirname, 'godmode_bank.json');

let BANK_FILE_OK = false;

function ingestBankObject(obj, target) {
  for (const [k, v] of Object.entries(obj || {})) {
    if (!v || typeof v !== 'object') continue;
    migrateBankEntry(v);
    v.key = k;
    v.hits = numHits(v.hits);
    if (Array.isArray(v.exercises)) v.exercises.forEach((ex => {
      if (ex) ex.hits = numHits(ex.hits);
    }));
    const old = target.get(k);
    if (!old) {
      target.set(k, v);
      continue;
    }
    migrateBankEntry(old);
    mergeBankEntries(old, v);
  }
}

function filterBankByTombstones(mp) {
  for (const [key, e] of [ ...mp.entries() ]) {
    if (!e) continue;
    if (tombHas('subject', key) || e.cate && tombHas('subject', 'cate::' + e.cate) || e.canon && tombHas('subject', 'canon::' + e.canon)) {
      mp.delete(key);
      continue;
    }
    if (Array.isArray(e.exercises)) {
      e.exercises = e.exercises.filter((ex => ex && !tombHas('exercise', ex.key)));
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
      for (const e of answerBank.values()) {
        if (!e.canon) {
          const c = canonSubject(e.subject, '');
          e.canon = c.key || '';
        }
      }
      applyBankTombstones();
      coalesceBankSubjects();
      reclassifyBank();
      coalesceBankSubjects();
      seedGdKplBank();
      scheduleBankSave();
    }
    BANK_FILE_OK = true;
  } catch (_) {
    BANK_FILE_OK = false;
  }
}

function bankFileSave() {
  if (KV_ENABLED) return;
  try {
    const merged = new Map;
    ingestBankObject(Object.fromEntries(answerBank), merged);
    for (const [k, t] of bankTombstones) if (Date.now() - t > BANK_TOMB_TTL) bankTombstones.delete(k);
    if (bankTombstones.has('subject::*')) merged.clear(); else filterBankByTombstones(merged);
    _coalesceMap(merged);
    const st = {
      answers: Object.fromEntries(merged),
      bankTombstones: Object.fromEntries(bankTombstones),
      t: Date.now()
    };
    const tmp = BANK_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(st));
    fs.renameSync(tmp, BANK_FILE);
    BANK_FILE_OK = true;
  } catch (_) {
    BANK_FILE_OK = false;
  }
}

let kvLoaded = false;

let kvLoadPromise = null;

function ensureKvLoaded() {
  if (!KV_ENABLED) return Promise.resolve();
  if (kvLoaded) return Promise.resolve();
  if (!kvLoadPromise) {
    kvLoadPromise = kvLoadState().then((() => {
      kvLoaded = true;
    }));
  }
  return kvLoadPromise;
}

ensureKvLoaded();

bankFileLoad();

seedGdKplBank();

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

function isIosReq(req) {
  return !!(req && req.headers && isIosUa(req.headers['user-agent']));
}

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
  if (!ip || ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1') return {
    risk: 'low'
  };
  try {
    if (typeof ALLOW_LIST !== 'undefined' && ALLOW_LIST.includes(ip)) return {
      risk: 'low'
    };
  } catch (_) {}
  try {
    return await checkProxyIp(ip);
  } catch (_) {
    return {
      risk: 'low'
    };
  }
}

function guardBanned(req, res, ip, hwid, label) {
  if (enforcePermaDevice(req, res, ip, hwid)) return true;
  const b = getBanRecord(ip, hwid);
  if (!b) return false;
  adminLog('ban-blocked-request', {
    ip,
    hwid,
    label,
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
    ip,
    hwid,
    label
  });
  const botUa = !realMobileReq(req, hwid) && isBadUA(req.headers['user-agent']);
  if (botUa) {
    res.status(404).json({
      error: 'Not found'
    });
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
  if (by === 'auto') {
    if (SMART_BAN && isRealMobileDevice(ip, hwid, recentUaByIp.get(ip) || '')) {
      adminLog('ban-skip-real-device', {
        ip,
        hwid,
        reason,
        device: deviceName || '',
        note: 'SMART_BAN: thiet bi di dong that, KHONG auto-ban'
      });
      return;
    }
    if (!SMART_BAN && SAFE_MODE) {
      adminLog('ban-soft', {
        ip,
        hwid,
        reason,
        device: deviceName || '',
        note: 'SAFE_MODE: auto-ban chi log, KHONG khoa'
      });
      return;
    }
  }
  const now = Date.now();
  if (ip && !(by === 'auto' && isAdminBan(banned.get('ip:' + ip)))) {
    banned.set('ip:' + ip, {
      reason,
      device: deviceName || '',
      t: now,
      by,
      revokedAt: now
    });
  }
  if (hwid && !(by === 'auto' && isAdminBan(banned.get('dev:' + String(hwid))))) {
    banned.set('dev:' + String(hwid), {
      reason,
      device: deviceName || '',
      t: now,
      by,
      ip: ip || '',
      revokedAt: now
    });
  }
  kvSaveState();
  adminLog('ban', {
    ip,
    hwid,
    reason,
    device: deviceName || '',
    by
  });
}

function removeBan(key) {
  banned.delete(key);
  kvSaveState();
}

function normOlm(u) {
  return String(u || '').trim().toLowerCase();
}

// [v14] Chuẩn hoá tài khoản OLM: loại tên trường/lớp ("Trường THCS-THPT Hòa Phú (2026 – 2027)"), chỉ giữ username thật (vd b2_luongvantuyen)
function sanitizeOlmUser(raw) {
  const s = String(raw == null ? '' : raw).trim();
  if (!s) return '';
  if (/Trường|THPT|THCS|Tiểu học|Lớp|(20\d{2}\s*[–\-~.]\s*20\d{2})/i.test(s)) return '';
  if (/\s/.test(s) && !/^[A-Za-z0-9._-]+$/.test(s) && s.split(/\s+/).length >= 3) return '';
  if (s.length > 48) return '';
  return s;
}

function addOlmBan(olm, minutes, reason, by) {
  const k = normOlm(olm);
  if (!k) return false;
  const mins = Number(minutes);
  const until = minutes === -1 || minutes === '-1' || minutes === 'permanent' || isNaN(mins) || mins <= 0 ? null : Date.now() + Math.floor(mins) * 60 * 1e3;
  olmBans.set(k, {
    reason: String(reason || 'vi pham').slice(0, 200),
    until,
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
    remain,
    t: b.t,
    by: b.by
  };
}

function fmtOlmRemain(b) {
  if (!b) return '';
  return b.permanent ? 'VINH VIEN' : b.remain || 'con hieu luc';
}

function recordLockReport({hwid, ip, device, reason, keyMasked, olm_user}) {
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

function timingSafeEqStr(a, b) {
  const A = Buffer.from(String(a == null ? '' : a), 'utf8');
  const B = Buffer.from(String(b == null ? '' : b), 'utf8');
  if (A.length !== B.length) return false;
  try {
    return crypto.timingSafeEqual(A, B);
  } catch (_) {
    return false;
  }
}

let ADMIN_USER = process.env.ADMIN_USER || 'Adminn';

let ADMIN_HASH = process.env.ADMIN_PASS_HASH || hashPass(process.env.ADMIN_PASS || '120510@');

const adminLogins = new Map;

const adminSessions = new Map;

setInterval((() => {
  const now = Date.now();
  for (const [t, s] of adminSessions) if (s.exp < now) adminSessions.delete(t);
}), 6e4).unref();

const ADMIN_LOCK_TIER_MIN = [ 10, 20, 30, 45, 60 ];

const adminLockMap = new Map;

function adminLockActive(ip) {
  const e = adminLockMap.get(ip);
  if (!e || !e.lockedUntil || e.lockedUntil <= Date.now()) return null;
  return e;
}

function adminLockRemainingText(e) {
  const remainMin = Math.max(1, Math.ceil((e.lockedUntil - Date.now()) / 6e4));
  const tierMin = ADMIN_LOCK_TIER_MIN[Math.min((e.tier || 1) - 1, ADMIN_LOCK_TIER_MIN.length - 1)];
  return `🔒 Đăng nhập admin tạm khoá: còn khoảng ${remainMin} phút (bậc ${e.tier} = ${tierMin} phút/lần). Lần sai tiếp theo sau khi hết khoá sẽ bị tăng thời gian khóa.`;
}

setInterval((() => {
  const now = Date.now();
  for (const [ip, e] of adminLockMap) {
    if (e && e.lockedUntil && e.lockedUntil < now - 30 * 60 * 1e3) adminLockMap.delete(ip);
  }
}), 5 * 6e4).unref();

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
      type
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
  return [ e && e.t || '', e && e.type || '', e && e.ip || '', e && e.hwid || '', e && e.device || '', e && e.message || e.reason || e.questions || e.action || '' ].join('|');
}

function mergeLogEntries(base, extra) {
  const seen = new Set;
  const out = [];
  for (const e of base.concat(extra || [])) {
    if (!e || typeof e !== 'object') continue;
    const id = logEntryId(e);
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(e);
  }
  out.sort(((a, b) => new Date(b.t || 0) - new Date(a.t || 0)));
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
      try {
        remote = JSON.parse(Buffer.from(r.result, 'base64').toString()) || [];
      } catch (_) {
        remote = [];
      }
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
  if (now - lastLogSaveAt > 4e3) {
    lastLogSaveAt = now;
    kvSaveLogs().catch((() => {}));
  }
  if (logFlushTimer) clearTimeout(logFlushTimer);
  logFlushTimer = setTimeout((() => {
    logFlushTimer = null;
    lastLogSaveAt = 0;
    kvSaveLogs().catch((() => {}));
  }), 2500);
  if (logFlushTimer && typeof logFlushTimer.unref === 'function') logFlushTimer.unref();
}

async function ensureKvLogsLoaded() {
  if (!KV_ENABLED) return;
  if (logsLoaded) return;
  try {
    await kvLoadLogs();
  } catch (_) {}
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
  if (/^\d{1,3}([.:]\d{1,2})?$/.test(t)) return t;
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
  const fwdAll = (req.headers['x-forwarded-for'] || '').split(',').map((x => x.trim())).filter(Boolean);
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

const RATE_BUCKETS_MAX = 5e4;

function rateLimit(key, max, windowMs) {
  const now = Date.now();
  if (!rateBuckets.has(key) && rateBuckets.size >= RATE_BUCKETS_MAX) {
    const firstKey = rateBuckets.keys().next().value;
    rateBuckets.delete(firstKey);
  }
  const arr = (rateBuckets.get(key) || []).filter((t => now - t < windowMs));
  if (arr.length >= max) {
    rateBuckets.set(key, arr);
    return false;
  }
  arr.push(now);
  rateBuckets.set(key, arr);
  return true;
}

setInterval((() => {
  const now = Date.now();
  for (const [k, arr] of rateBuckets) {
    const f = arr.filter((t => now - t < 12e4));
    if (f.length === 0) rateBuckets.delete(k); else rateBuckets.set(k, f);
  }
}), 6e4).unref();

const recentUaAt = new Map;

setInterval((() => {
  const now = Date.now();
  for (const [k, arr] of fireUsage) {
    const f = arr.filter((t => now - t < 3600 * 1e3));
    if (f.length) fireUsage.set(k, f); else fireUsage.delete(k);
  }
  for (const [k, v] of keyUsage) if (now - v.t > 2 * 3600 * 1e3) keyUsage.delete(k);
  for (const [ip, e] of keyFail) if (now - (e.first || 0) > 10 * 60 * 1e3) keyFail.delete(ip);
  for (const [hwid, v] of realDevices) if (now - (v.lastSeen || 0) > 30 * 86400 * 1e3) realDevices.delete(hwid);
  for (const [hwid, v] of devices) if (now - (v.lastSeen || 0) > 30 * 86400 * 1e3) devices.delete(hwid);
  for (const ip of [ ...realIps ]) {
    let hit = false;
    for (const v of realDevices.values()) if (v.ip === ip) {
      hit = true;
      break;
    }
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
    const f = arr.filter((t => now - t < 10 * 60 * 1e3));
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
    const old = [ ...lockedScripts.entries() ].sort(((a, b) => (a[1].lastSeen || 0) - (b[1].lastSeen || 0)));
    for (let i = 0; i < lockedScripts.size - 2e3; i++) lockedScripts.delete(old[i][0]);
  }
}), 6e4).unref();

const HONEYPOT_PATHS = [ '/api', '/.env', '/.env.local', '/.env.production', '/.env.backup', '/wp-admin', '/phpmyadmin', '/.git', '/.git/config', '/.git/HEAD', '/config', '/server.js', '/backup', '/source', '/install', '/console', '/debug', '/shell', '/etc', '/etc/passwd', '/admin/login.php', '/xmlrpc.php', '/.htaccess', '/wp-login.php', '/actuator', '/actuator/env', '/actuator/health', '/manager/html', '/solr', '/jmx-console', '/cgi-bin', '/cgi-bin/luci', '/boaform', '/setup.php', '/info.php', '/test.php', '/phpinfo.php', '/_profiler', '/telescope', '/horizon', '/vendor', '/node_modules', '/package.json', '/package-lock.json', '/yarn.lock', '/composer.json', '/Dockerfile', '/docker-compose.yml', '/.DS_Store', '/thumbs.db', '/admin.php', '/login.php', '/autodiscover/autodiscover.xml', '/owa', '/ecp', '/remote/login', '/dana-na', '/pulse/web/login', '/index.php?s=/Index/\\think\\app/invokefunction', '/.well-known/security.txt' ];

app.use((async (req, res, next) => {
  try {
    await ensureKvLoaded();
    await ensureKvLogsLoaded();
  } catch (_) {}
  try {
    const ip = getClientIp(req);
    if (ip && req.headers['user-agent']) {
      recentUaByIp.set(ip, String(req.headers['user-agent']));
      recentUaAt.set(ip, Date.now());
    }
    const hwidMw = req.headers['x-hwid'] || null;
    const hwidBodyMw = req.body && req.body.hwid || null;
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
    if (HONEYPOT_PATHS.some((h => p === h || p.startsWith(h + '/')))) {
      const hwidHoneypot = req.headers['x-hwid'] || null;
      if (!isLoopback && AUTO_BAN && !reqBypass(req, hwidHoneypot)) addBan(ip, hwidHoneypot, 'honeypot-scan:' + p, ''); else if (reqBypass(req, hwidHoneypot)) adminLog('honeypot-skip-real', {
        ip,
        path: p
      });
      return res.status(404).json({
        error: 'Not found'
      });
    }
  } catch (err) {
    return next(err);
  }
  next();
}));

const REQ_SIGN = process.env.REQ_SIGN !== 'false';

const usedNonces = new Map;

setInterval((() => {
  const now = Date.now();
  for (const [n, exp] of usedNonces) if (exp < now) usedNonces.delete(n);
}), 6e4).unref();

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

app.use(((req, res, next) => {
  if (req.path && req.path.startsWith(API_PREFIX)) {
    const _kvIp = getClientIp(req);
    if (!isLoopbackIp(_kvIp) && ALLOW_LIST.indexOf(_kvIp) < 0 && kvBlockedIps.has(_kvIp)) {
      adminLog('kv-ip-ban-block', {
        ip: _kvIp,
        path: req.path
      });
      return res.status(403).json({
        success: false,
        blocked: true,
        revoked: true,
        reason: 'kv_ip_ban',
        announce: getAnnouncePayload(),
        message: 'IP đã bị khoá trên hệ thống quản lý key — không thể sử dụng script.'
      });
    }
  }
  next();
}));

app.use(((req, res, next) => {
  if (req.method === 'POST' && req.path.startsWith(API_PREFIX)) {
    if (!verifyReqSig(req)) {
      FAKE_REQ_COUNT++;
      const ip = getClientIp(req);
      const ua = String(req.headers['user-agent'] || '');
      const hwid = req.headers['x-hwid'] || null;
      if (isIosReq(req) || uaIsMobile(ua) || reqBypass(req, hwid)) {
        adminLog('nosign-mobile-soft', {
          ip,
          path: req.path,
          ua: ua.slice(0, 80)
        });
        FAKE_REQ_COUNT--;
        return next();
      }
      adminLog('fake-req', {
        ip,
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
}));

app.use(((req, res, next) => {
  const ip = getClientIp(req);
  if (isLoopbackIp(ip) || ALLOW_LIST.includes(ip)) return next();
  const hwidRl = req.headers['x-hwid'] || null;
  const mobile = reqBypass(req, hwidRl);
  if (mobile) {
    if (!rateLimit('g:' + ip, 600, 6e4)) return res.status(429).json({
      error: 'Too many requests'
    });
    if (!rateLimit('burst:' + ip, 60, 2e3)) return res.status(429).json({
      error: 'Too many requests'
    });
    return next();
  }
  if (!rateLimit('g:' + ip, 90, 6e4)) {
    adminLog('ratelimit-global', {
      ip,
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
      ip,
      path: req.path,
      ua: String(req.headers['user-agent'] || '').slice(0, 50)
    });
    if (AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, null, 'burst-flood (>10 req/2s)', '', 'auto');
    return res.status(429).json({
      error: 'Too many requests'
    });
  }
  next();
}));

app.use((async (req, res, next) => {
  if (!HARD_DC_BAN || !req.path.startsWith(API_PREFIX)) return next();
  const ip = getClientIp(req);
  if (isLoopbackIp(ip) || ALLOW_LIST.includes(ip)) return next();
  const hit = ipCache.get(ip);
  if (hit && hit.expire > Date.now() && hit.info && hit.info.risk === 'high' && hit.info.isDC && hit.info.isVPN) {
    if (trustedCarrierMobile(hit.info)) {
      adminLog('dc-skip-carrier', {
        ip,
        org: hit.info.org || ''
      });
      return next();
    }
    addBan(ip, null, 'IP datacenter/proxy goi API (HARD_DC_BAN) — ' + (hit.info.org || ''), '', 'auto');
    adminLog('dc-ban', {
      ip,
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
}));

const ipCache = new Map;

const DC_KEYWORDS = [ 'amazon', 'ec2', 'google cloud', 'gcp', 'google compute', 'microsoft azure', 'azure microsoft', 'digitalocean', 'ovh', 'ovhcloud', 'soyoustart', 'kimsufi', 'hetzner', 'linode', 'akamai', 'vultr', 'choopa', 'leaseweb', 'colocrossing', 'data center', 'datacenter', 'hosting', 'hosted', 'proxy', 'vpn', 'shadowsocks', 'v2ray', 'trojan', 'wireguard', 'openvpn', 'outline', 'shadowrocket', 'contabo', 'buyvm', 'frantech', 'racknerd', 'greencloud', 'alibaba', 'alibaba cloud', 'tencent cloud', 'tencent', 'huawei cloud', 'ucloud', 'baidu cloud', 'oracle cloud', 'oracle corporation', 'ibm cloud', 'scaleway', 'online.net', 'dedibox', 'cloudflare', 'fastly', 'bunnycdn', 'bunny.net', 'gcore', 'cdn77', 'stackpath', 'maxcdn', 'keycdn', 'cloudfront', 'rackspace', 'liquid web', 'servercentral', 'internap', 'm247', 'psychz', 'quadranet', 'nocix', 'datapacket', 'sharktech', 'limestone', 'hosthatch', 'virmach', 'cloudcone', 'rackrd', 'dacentec', 'mythost', 'ionos', '1&1', 'datashack', 'bandwagon', 'bandwagonhost', 'vps', 'virtual private server', 'dedicated server', 'game server', 'seedbox', 'tor exit', 'socks5', 'socks proxy', 'http proxy', 'public proxy', 'abuse', 'spamhaus', 'datacamp', 'skyway', 'quantil', 'shivom', 'servercheap', 'cpanel', 'plesk' ];

const ALLOW_LIST = (process.env.PROXY_ALLOW_LIST || '').split(',').map((x => x.trim())).filter(Boolean);

function checkProxyIp(ip) {
  return new Promise((resolve => {
    if (!validIpFmt(ip) || ALLOW_LIST.includes(ip)) return resolve({
      risk: 'low'
    });
    const hit = ipCache.get(ip);
    if (hit && hit.expire > Date.now()) return resolve(hit.info);
    const done = (info, ttlMs) => {
      ipCache.set(ip, {
        info,
        expire: Date.now() + (ttlMs || 36e5)
      });
      resolve(info);
    };
    const finishFail = note => done({
      risk: 'low',
      degraded: true,
      note
    }, 6e4);
    function fallbackIpWho() {
      const r0 = https.get('https://ipwho.is/' + encodeURIComponent(ip) + '?fields=success,type,country,connection,security', {
        agent: geoKeepAgent,
        timeout: 3500
      }, (r3 => {
        let raw = '';
        r3.on('data', (c => raw += c));
        r3.on('end', (() => {
          try {
            const j = JSON.parse(raw);
            if (!j || j.success === false) return fallbackIpApi();
            const org = String(j.connection && (j.connection.org || j.connection.isp || j.connection.domain) || '').toLowerCase();
            const sec = j.security || {};
            const dc = !!(sec.hosting || j.type === 'hosting' || DC_KEYWORDS.some((k => org.includes(k))));
            const vpn = !!(sec.proxy || sec.vpn || sec.tor || sec.relay || sec.anonymous);
            const mobile = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|carrier|cellular|mobile|telecom/i.test(org) && !dc;
            done({
              risk: vpn || dc && !mobile ? 'high' : 'low',
              isDC: dc,
              isVPN: vpn,
              isMobile: mobile,
              carrier: mobile,
              country: j.country || '',
              org
            });
          } catch (_) {
            fallbackIpApi();
          }
        }));
      }));
      r0.on('error', (() => fallbackIpApi()));
      r0.on('timeout', (() => {
        r0.destroy();
        fallbackIpApi();
      }));
    }
    const parseIpApiIs = raw => {
      try {
        const j = JSON.parse(raw);
        const org = String(j.asn && j.asn.org || j.company && j.company.name || '').toLowerCase();
        const isDC = !!(j.is_datacenter || j.company && j.company.type === 'hosting');
        const isVPN = !!(j.is_vpn || j.is_proxy || j.is_tor || j.is_abuser);
        const kw = DC_KEYWORDS.some((k => org.includes(k)));
        const CARRIER_RE = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|vietnam postal|hanoi telecom|sai gon|carrier|cellular|mobile network|telecom/i;
        if (CARRIER_RE.test(org)) {
          return {
            risk: 'low',
            carrier: true,
            isMobile: true,
            isDC,
            isVPN,
            country: j.location && j.location.country_code || '',
            org
          };
        }
        return {
          risk: isDC && (isVPN || kw) ? 'high' : 'low',
          isDC,
          isVPN,
          country: j.location && j.location.country_code || '',
          org
        };
      } catch (_) {
        return null;
      }
    };
    const fallbackIpApi = () => {
      const r2 = http.get(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,org,isp,proxy,hosting,mobile`, {
        agent: geoHttpAgent,
        timeout: 3e3
      }, (resp => {
        let raw = '';
        resp.on('data', (c => raw += c));
        resp.on('end', (() => {
          try {
            const j = JSON.parse(raw);
            if (j && j.status === 'success') {
              const org = String(j.isp || j.org || '').toLowerCase();
              const isDC = !!j.hosting;
              const isVPN = !!j.proxy;
              const isMobile = !!j.mobile;
              const kw = DC_KEYWORDS.some((k => org.includes(k)));
              const CARRIER_RE2 = /viettel|vinaphone|mobifone|fpt|vietnamobile|gtel|vietnam postal|hanoi telecom|sai gon|carrier|cellular|mobile|telecom/i;
              if (isMobile || CARRIER_RE2.test(org)) {
                done({
                  risk: 'low',
                  isMobile: true,
                  carrier: true,
                  isDC,
                  isVPN,
                  country: j.country || '',
                  org
                });
                return;
              }
              done({
                risk: isDC && (isVPN || kw) ? 'high' : 'low',
                isDC,
                isVPN,
                country: j.country || '',
                org
              });
            } else {
              finishFail('fallback-fail');
            }
          } catch (_) {
            finishFail('fallback-parse');
          }
        }));
      }));
      r2.on('error', (() => finishFail('fallback-error')));
      r2.on('timeout', (() => {
        r2.destroy();
        finishFail('fallback-timeout');
      }));
    };
    const req = https.get(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`, {
      agent: geoKeepAgent,
      timeout: 4e3
    }, (r => {
      let raw = '';
      r.on('data', (c => raw += c));
      r.on('end', (() => {
        const info = parseIpApiIs(raw);
        if (info) done(info); else fallbackIpWho();
      }));
    }));
    req.on('error', (() => fallback()));
    req.on('timeout', (() => {
      req.destroy();
      fallback();
    }));
  }));
}

const EMU_MARKERS = [ 'emulator', 'sdk built for', 'genymotion', 'bluestacks', 'nox', 'ldplayer', 'memu', 'andy', 'droid4x', 'ipadian', 'windroy', 'youwave', 'leapdroid', 'koplayer', 'remix os', 'phoenixos', 'primeos', 'virtualbox', 'vmware', 'qemu', 'android_x86', 'x86_64; rv', 'android sdk', 'google_sdk', 'sdk_gphone', 'emulator64', 'vbox86', 'andvm', 'duos', 'appplayer', 'microvirt', 'titandx', 'browserless', 'phantomjs', 'slimerjs', 'nightmare', 'cypress', 'testcafe', 'headless' ];

const BAD_UA = [ 'headlesschrome', 'phantom', 'puppeteer', 'selenium', 'webdriver', 'playwright', 'electron', 'cef', 'wkhtml', 'chrome-lighthouse', 'bot', 'crawl', 'spider', 'scrapy', 'curl', 'wget', 'python-requests', 'axios', 'okhttp', 'java/', 'go-http-client', 'libwww', 'httpclient', 'postman', 'insomnia', 'libcurl', 'node-fetch', 'undici', 'deno', 'bun/', 'httpie', 'python-urllib', 'python-httpx', 'aiohttp', 'guzzle', 'reqwest', 'rust', 'php/', 'ruby/', 'k6', 'jmeter', 'loadrunner', 'headless' ];

function isBadUA(uaHeader) {
  const ua = String(uaHeader || '').toLowerCase();
  if (!ua || ua.length < 20) return true;
  if (/iphone|ipad|ipod|crios|fxios|focus\//.test(ua) && !/webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs/i.test(ua)) return false;
  if (BAD_UA.some((k => ua.includes(k)))) return true;
  if (EMU_MARKERS.some((k => ua.includes(k)))) return true;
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
  if (BAD_UA.some((k => ua.includes(k)))) {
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
  if (EMU_MARKERS.some((k => ua.includes(k)))) {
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
  const _touchPts = dev.touchPoints != null ? dev.touchPoints : fp && fp.maxTouchPoints || 0;
  const isIOS = /iphone|ipad|ipod/i.test(ua) || /macintosh|mac os x/i.test(ua) && _touchPts > 0;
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
        deviceName,
        score: 1,
        softScore: true
      };
    }
    return {
      ok: false,
      ban: BAN_DESKTOP,
      reason: 'không phải máy Android/iOS thật',
      deviceName,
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
    deviceName,
    score,
    suspicious: true
  };
  if (score >= 5) return {
    ok: true,
    ban: false,
    reason: '',
    deviceName,
    score,
    suspicious: true,
    softScore: true
  };
  return {
    ok: true,
    ban: false,
    reason: '',
    deviceName,
    score,
    suspicious
  };
}

function navigator_platform_fallback(fp) {
  return fp && fp.platform || 'Unknown';
}

function deriveKey(sessionToken) {
  return crypto.pbkdf2Sync(String(sessionToken || '') + '|' + SECRET, 'godmode-v4-salt', 1e5, 32, 'sha256');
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

function fpHash(fp) {
  return crypto.createHmac('sha256', SECRET).update(JSON.stringify(fp || {}).slice(0, 800)).digest('hex').slice(0, 16);
}

const keyUsage = new Map;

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
      hwid,
      ip,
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
  const arr = (fireUsage.get(key) || []).filter((t => now - t < 3600 * 1e3));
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
  const {key, hwid} = req.body || {};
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
  try {
    const rawBuf = Buffer.from(base64Str, 'base64');
    const rawStr = rawBuf.toString('latin1');
    let decrypted = '';
    for (let i = 0; i < rawStr.length; i++) {
      decrypted += String.fromCharCode(rawStr.charCodeAt(i) ^ SECRET_KEY.charCodeAt(i % SECRET_KEY.length));
    }
    return Buffer.from(Uint8Array.from(decrypted, (c => c.charCodeAt(0)))).toString('utf-8');
  } catch (e) {
    console.error('[decryptOLM]', e.message);
    return null;
  }
}

function extractAnswers(htmlContent) {
  if (typeof htmlContent !== 'string' || htmlContent.length > LIMITS.itemText) return [ 'Dữ liệu câu hỏi quá lớn — bỏ qua' ];
  const $ = cheerio.load(htmlContent.slice(0, LIMITS.itemText));
  let answers = [];
  const correctNodes = $('.correctAnswer');
  if (correctNodes.length > 0) {
    correctNodes.each(((_, el) => answers.push($(el).text().replace('||', '').trim())));
    return answers;
  }
  const fillInNodes = $('input[data-accept]');
  if (fillInNodes.length > 0) {
    fillInNodes.each(((_, el) => answers.push($(el).attr('data-accept'))));
    return answers;
  }
  let isMatching = false;
  $('li').each(((_, li) => {
    const text = $(li).text().trim();
    if (text.includes('||')) {
      isMatching = true;
      answers.push(text.split('||').map((s => s.trim())).filter((s => s)).join(' ➔ '));
    }
  }));
  if (isMatching) return answers;
  return [ 'Không tự động trích xuất được.' ];
}

function stripHtmlTags(s) {
  try {
    return String(s == null ? '' : s).replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&quot;/gi, '"').replace(/&#\d+;/g, ' ').replace(/\s+/g, ' ').trim();
  } catch (_) {
    return String(s || '');
  }
}

function extractQuestionStem(item, htmlContent) {
  try {
    if (item) {
      for (const k of [ 'stem', 'question', 'question_text', 'content_text', 'title' ]) {
        if (typeof item[k] === 'string' && item[k].trim().length >= 6) return safeStr(stripHtmlTags(item[k]), 600);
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
          for (const k of [ 'title', 'question', 'question_text', 'stem', 'content_text', 'text', 'name', 'content' ]) {
            const v = n[k];
            if (typeof v === 'string') {
              const clean = stripHtmlTags(v);
              if (clean.length > best.length && clean.length <= 800 && !/^(data-accept|true|false)$/i.test(clean)) best = clean;
            }
          }
          for (const k of [ 'content', 'json_content', 'children', 'questions', 'items', 'data', 'list', 'root' ]) {
            if (Array.isArray(n[k])) n[k].forEach((c => walk(c, d + 1))); else if (n[k] && typeof n[k] === 'object') walk(n[k], d + 1);
          }
        };
        walk(j, 0);
        if (best) return safeStr(best, 600);
      } catch (_) {}
    }
    const $ = cheerio.load(raw);
    let best = '';
    $('[class*="question-content"],[class*="q-content"],[class*="stem"],[class*="question__content"],.question-text,.content-main,[class*="exam-question"]').each(((_, el) => {
      const t = stripHtmlTags($(el).text());
      if (t.length > best.length && t.length <= 800) best = t;
    }));
    if (best) return safeStr(best, 600);
    const parts = [];
    $('p, li, .quiz-content, .q-title, .title').each(((_, el) => {
      const t = stripHtmlTags($(el).text());
      if (t.length >= 8 && t.length <= 500) parts.push(t);
    }));
    if (parts.length) return safeStr(parts.join(' '), 600);
  } catch (_) {}
  return '';
}

const ANSFILE_SECTIONS = [ 'fc', 'tf', 'dg', 'nrq' ];

const ANSFILE_SECTION_ALIAS = {
  fc: 'fc',
  ff: 'fc',
  tf: 'tf',
  dg: 'dg',
  nrq: 'nrq',
  rnq: 'nrq'
};

function normalizeAnsFile(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
  const out = {};
  let any = false;
  for (const rawKey of Object.keys(o)) {
    const canon = ANSFILE_SECTION_ALIAS[String(rawKey).toLowerCase()];
    const v = o[rawKey];
    if (canon && v && typeof v === 'object' && !Array.isArray(v)) {
      out[canon] = v;
      any = true;
    }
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
  const tryParse = s => {
    try {
      return JSON.parse(s);
    } catch (_) {
      return null;
    }
  };
  const accept = v => normalizeAnsFile(v);
  let obj = tryParse(str);
  if (accept(obj)) return normalizeAnsFile(obj);
  if (obj && typeof obj === 'object') {
    for (const k of [ 'data', 'content', 'answer_file', 'file', 'payload', 'ans', 'answers', 'result', 'body' ]) {
      const v = obj[k];
      if (typeof v === 'string' && v.trim()) {
        const inner = decodeAnsFilePayload(v);
        if (inner) return inner;
      } else if (v && typeof v === 'object') {
        const inner = decodeAnsFilePayload(JSON.stringify(v));
        if (inner) return inner;
      }
    }
  }
  const xorRaw = decryptOLM(str);
  if (xorRaw) {
    const jx = tryParse(xorRaw);
    if (accept(jx)) return normalizeAnsFile(jx);
  }
  try {
    const b64dec = Buffer.from(str, 'base64').toString('utf8');
    const j2 = tryParse(b64dec);
    if (accept(j2)) return normalizeAnsFile(j2);
    const xorB64 = decryptOLM(b64dec);
    if (xorB64) {
      const j3 = tryParse(xorB64);
      if (accept(j3)) return normalizeAnsFile(j3);
    }
  } catch (_) {}
  try {
    const tokens = str.match(/[A-Za-z0-9+/=_-]{40,}/g) || [];
    for (const tk of tokens.sort(((a, b) => b.length - a.length))) {
      const inner = decodeAnsFilePayload(tk);
      if (inner) return inner;
    }
  } catch (_) {}
  return null;
}

function sectionCountsOf(decoded) {
  const out = {};
  ANSFILE_SECTIONS.forEach((k => {
    out[k] = decoded && decoded[k] && typeof decoded[k] === 'object' ? Object.keys(decoded[k]).length : 0;
  }));
  return out;
}

function buildAnsFileItems(decoded) {
  const items = [];
  const LETTERS = [ 'A', 'B', 'C', 'D', 'E', 'F', 'G' ];
  let seq = 0;
  const pushEntry = (section, key, entry) => {
    if (!entry || typeof entry !== 'object') return;
    const ans = Array.isArray(entry.answer) ? entry.answer : [];
    const score = typeof entry.score === 'number' ? entry.score : ans.length ? 1 : 0;
    seq += 1;
    const base = {
      index: seq,
      qid: String(section) + '_' + String(key),
      id: String(key),
      section,
      title: 'Câu ' + key,
      stem: '',
      score
    };
    if (section === 'fc') {
      const idxs = ans.map((v => parseInt(v, 10))).filter((n => Number.isFinite(n)));
      const count = Math.max(4, ...idxs.map((n => n + 1)));
      const labels = idxs.map((n => LETTERS[n] || '#' + (n + 1)));
      items.push(Object.assign({}, base, {
        answers: labels,
        raw: {
          type: 1,
          ans: idxs.map(String),
          count,
          score,
          label: labels
        }
      }));
    } else if (section === 'tf') {
      const flags = ans.map((v => v === 1 || v === '1' || v === true ? '1' : '0'));
      items.push(Object.assign({}, base, {
        answers: flags.map((f => f === '1' ? 'Đúng' : 'Sai')),
        raw: {
          type: 13,
          ans: flags,
          count: flags.length,
          score
        }
      }));
    } else if (section === 'dg') {
      items.push(Object.assign({}, base, {
        answers: ans.map((v => String(v))),
        raw: {
          type: 6,
          ans: ans.map(((_, i) => String(i))),
          count: Math.max(2, ans.length),
          score,
          given: ans.map((v => String(v)))
        }
      }));
    } else if (section === 'nrq') {
      items.push(Object.assign({}, base, {
        answers: ans.map((v => String(v))),
        raw: {
          type: 4,
          ans: ans.map(((_, i) => String(i))),
          count: ans.length || 1,
          score,
          isText: true
        }
      }));
    }
  };
  ANSFILE_SECTIONS.forEach((sec => {
    const map = decoded[sec];
    if (map && typeof map === 'object') {
      Object.keys(map).sort(((a, b) => (parseInt(a, 10) || 0) - (parseInt(b, 10) || 0))).forEach((k => pushEntry(sec, k, map[k])));
    }
  }));
  return items;
}

function synthesizeQuestionsFromAnswers(items) {
  const out = [];
  (items || []).forEach(((it, idx) => {
    const raw = it && it.raw;
    if (!raw) return;
    const id = it.qid || it.id || 'syn_' + (idx + 1);
    const score = typeof raw.score === 'number' ? raw.score : 1;
    const base = {
      id: String(id),
      score
    };
    if (raw.type === 13) {
      base.q_type = 13;
      base.json_content = JSON.stringify({
        type: 'olm-list',
        name: 'true-false',
        children: (raw.ans || []).map((v => ({
          correct: v === '1' || v === 1 || v === true
        })))
      });
    } else if (raw.type === 6) {
      const n = Math.max(2, raw.count || (raw.ans || []).length || 2);
      base.q_type = 6;
      base.json_content = JSON.stringify({
        type: 'olm-list',
        name: 'link-list',
        listType: 'matching',
        children: Array.from({
          length: n
        }, ((_, oi) => ({
          idx: oi
        })))
      });
    } else if (raw.type === 4) {
      base.q_type = 11;
      base.type = 'fillme-input';
      base.content = String(raw.ans && raw.ans[0] || '');
    } else {
      const count = Math.max(4, raw.count || 4);
      const chosen = new Set((raw.ans || []).map((a => parseInt(a, 10))).filter((n => Number.isFinite(n))));
      base.q_type = 1;
      base.json_content = JSON.stringify({
        type: 'olm-list',
        name: 'choice',
        children: Array.from({
          length: count
        }, ((_, oi) => ({
          correct: chosen.has(oi)
        })))
      });
    }
    out.push(base);
  }));
  return out;
}

function buildParams(sq) {
  const count = sq.count || 4;
  if (sq.type === 6) {
    const orderArr = Array.from(Array(Math.max(count, 15)), ((_, k) => k));
    return {
      js: '',
      order_l: orderArr,
      order_r: orderArr
    };
  }
  return {
    js: '',
    order: Array.from(Array(count), ((_, k) => k))
  };
}

function findCorrectInfo(node) {
  const results = [];
  function traverse(n, depth) {
    depth = depth || 0;
    if (!n || depth > 30) return;
    const subQ_ID = n.id || n._id || (n.props ? n.props.id : null);
    const _contentIsText = typeof n.content === 'string';
    if (n.type === 'fillme-input' && n.content || _contentIsText && n.content.includes('data-accept=')) {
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
          ans: options.map((o => o.correct == true || o.correct === 'true' || o.correct == 1 ? '1' : '0')),
          count: options.length,
          skill: n.id_skill,
          subId: subQ_ID
        });
        return;
      }
      if (options && (n.name === 'link-list' || n.listType === 'matching')) {
        results.push({
          type: 6,
          ans: options.map(((_, idx) => idx.toString())),
          count: options.length,
          skill: n.id_skill,
          subId: subQ_ID
        });
        return;
      }
      if (options && options.some((c => c.correct !== undefined))) {
        const trueIndex = options.findIndex((o => o.correct == true || o.correct === 'true' || o.correct == 1));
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
    if (Array.isArray(n.children)) n.children.forEach((c => traverse(c, depth + 1))); else if (Array.isArray(n.questions)) n.questions.forEach((c => traverse(c, depth + 1))); else if (Array.isArray(n.items)) n.items.forEach((c => traverse(c, depth + 1))); else if (Array.isArray(n.list)) n.list.forEach((c => traverse(c, depth + 1))); else if (n.root) traverse(n.root, depth + 1);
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
  if (t === 13) return (sq.ans || []).map((a => a === '1' || a === 1 || a === true ? '0' : '1'));
  if (t === 6) {
    const n = Math.max(sq.count || (sq.ans || []).length || 2, 2);
    return (sq.ans || []).map(((_, idx) => String((idx + 1) % n)));
  }
  const c = parseInt(sq.ans && sq.ans[0], 10);
  const n2 = Math.max(sq.count || 4, 2);
  return [ String((isNaN(c) ? 0 : c + 1) % n2) ];
}

function buildFirePayload({raw_questions, meta, video_length}, mode, timeStr, grade, targetScore) {
  const timeParts = (timeStr || '10.00').split('.');
  const userMins = parseInt(timeParts[0]) || 0;
  let userSecsStr = timeParts[1] || '0';
  if (userSecsStr.length === 1) userSecsStr += '0';
  const userSecs = parseInt(userSecsStr.substring(0, 2));
  let calcSeconds = userMins * 60 + userSecs;
  if (calcSeconds < 30) calcSeconds = 120;
  const totalPackages = raw_questions.length;
  const tgtScore = Math.min(10, Math.max(7, parseFloat(targetScore) || 10));
  const tgtRatio = tgtScore / 10;
  const tgtCorrectCount = Math.round(totalPackages * tgtRatio);
  const wrongSet = new Set;
  for (let wi = tgtCorrectCount; wi < totalPackages; wi++) wrongSet.add(wi);
  const isExam = mode === 'exam', isVideo = mode === 'video';
  const now = Math.floor(Date.now() / 1e3);
  let totalSeconds, timeInit;
  totalSeconds = calcSeconds;
  timeInit = now - totalSeconds;
  const params = new URLSearchParams;
  const fakeLog = [];
  let max_tn_score = 0, tn_score_calc = 0, tl_max_calc = 0;
  raw_questions.forEach(((q, i) => {
    const subQuestions = findCorrectInfo(q);
    const sub_count = subQuestions.length;
    const is_tl = q.q_type == 18 || q.type == 18 || q.q_type == 11;
    let final_score = sub_count;
    if (q.score !== undefined && q.score !== null && q.score !== '') final_score = parseFloat(q.score); else if (q.point !== undefined && q.point !== null && q.point !== '') final_score = parseFloat(q.point);
    const makeWrong = tgtScore < 10 && wrongSet.has(i);
    const _isEssayQ = q.q_type == 18 || q.type == 18 || q.q_type == 11;
    if (!isVideo) {
      params.append('quiz_list[]', q.id || q._id);
      params.append(`score_list[${q.id || q._id}]`, makeWrong && !_isEssayQ ? '0' : final_score);
    }
    let skillIDs = [ ...new Set(subQuestions.map((sq => sq.skill)).filter((s => s != null))) ];
    if (!isVideo) skillIDs.forEach((s => params.append('correct_skill[]', s)));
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
            if (sq.type === 4) ans_list.push(JSON.stringify([ '' ])); else if (sq.type === 13) ans_list.push(JSON.stringify(sq.ans.map((a => a === '1' ? '0' : '1')))); else if (sq.type === 6) ans_list.push(JSON.stringify(sq.ans.map(((_, idx) => ((idx + 1) % Math.max(sq.count, 1)).toString())))); else ans_list.push(JSON.stringify(((parseInt(sq.ans[0] || '0') + 1) % (sq.count || 4)).toString()));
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
          mresult,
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
      subQuestions.forEach((sq => {
        q_params_arr.push(JSON.stringify(buildParams(sq)));
        a_params_arr.push(JSON.stringify(makeWrong ? _wrongAnsForFire(sq) : sq.ans));
      }));
      fakeLog.push({
        q_params: JSON.stringify(q_params_arr),
        a_params: JSON.stringify(a_params_arr),
        result: makeWrong ? 0 : 1,
        correct: makeWrong ? 0 : 1,
        wrong: makeWrong ? 1 : 0,
        a_index: i,
        time_spent: Math.max(5, Math.round(totalSeconds / Math.max(1, totalPackages) * (.55 + Math.random() * .8)))
      });
    }
  }));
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
  const items = (rawQuestions || []).map(((q, i) => {
    let answers = [];
    try {
      const subs = findCorrectInfo(q);
      answers = subs.flatMap((sq => {
        if (sq.type === 1) {
          const lbl = [ 'A', 'B', 'C', 'D', 'E' ][parseInt(sq.ans && sq.ans[0], 10)];
          return lbl ? [ lbl ] : [];
        }
        return (sq.ans || []).map(String);
      }));
    } catch (_) {}
    return {
      i: i + 1,
      id: q.id || q._id || null,
      answers
    };
  }));
  return {
    count: (rawQuestions || []).length,
    mode: mode || 'practice',
    items
  };
}

const _kvVerifyCache = new Map;

const KV_OK_TTL = 12e4;

const KV_FAIL_TTL = 15e3;

const KV_GRACE_TTL = 10 * 6e4;

function proxyVerify(key, hwid, olmUser, meta) {
  const ck = String(key || '') + '|' + String(hwid || '') + '|' + String(olmUser || '');
  const now = Date.now();
  const hit = _kvVerifyCache.get(ck);
  const _fresh = !!(meta && (meta.fresh || meta.route === 'verify'));
  if (!_fresh && hit && hit.exp > now && hit.res && hit.res.success) return Promise.resolve(hit.res);
  return _proxyVerifyRaw(key, hwid, olmUser, meta).then((res => {
    try {
      if (res && res.success) {
        _kvVerifyCache.set(ck, {
          res,
          exp: now + KV_OK_TTL,
          savedAt: now
        });
      } else if (res && res.infraError) {
        if (hit && hit.res && hit.res.success && now - (hit.savedAt || 0) < KV_GRACE_TTL) return hit.res;
        const ttl = KV_FAIL_TTL;
        _kvVerifyCache.set(ck, {
          res,
          exp: now + ttl,
          savedAt: hit ? hit.savedAt : now
        });
      } else {
        _kvVerifyCache.set(ck, {
          res,
          exp: now + KV_FAIL_TTL,
          savedAt: now
        });
      }
    } catch (_) {}
    return res;
  }));
}

function kvExpired(kv) {
  if (!kv) return false;
  const e = kv.expires_at;
  if (e == null || e === '') return false;
  let n = typeof e === 'number' ? e : Date.parse(String(e));
  if (isNaN(n) || n <= 0) return false;
  if (n < 1e12) n = n * 1e3;
  return n < Date.now();
}

function rejectExpired(req, res, kv, label) {
  adminLog('key-expired', {
    ip: getClientIp(req),
    hwid: req.body && req.body.hwid,
    key: maskKey(req.body && req.body.key),
    label
  });
  res.status(401).json({
    success: false,
    expired: true,
    revoked: true,
    reason: 'key_expired',
    message: 'Key đã hết hạn — liên hệ admin để cấp/gia hạn key mới.',
    announce: getAnnouncePayload()
  });
  return true;
}

function infraSoft(res, kv, route) {
  adminLog('kv-infra-soft-' + route, {
    message: kv && kv.message || ''
  });
  res.json({
    success: false,
    infraError: true,
    message: kv && kv.message || 'Mạng/KeyVault tạm bận — tự thử lại sau (không phải sai key, không phải ban).'
  });
  return true;
}

function _proxyVerifyRaw(key, hwid, olmUser, meta) {
  return new Promise((resolve => {
    const postData = JSON.stringify(Object.assign({
      key,
      app: APP_ID,
      device: hwid || 'unknown',
      olm_user: olmUser || ''
    }, meta || {}));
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
      timeout: 4e3
    };
    const req = https.request(opts, (res => {
      let raw = '';
      res.on('data', (c => raw += c));
      res.on('end', (() => {
        if (res.statusCode !== 200) return resolve({
          success: false,
          infraError: true,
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
          resolve({
            success: false,
            infraError: true,
            message: `KeyVault trả về không phải JSON (có thể đang khởi động): ${raw.slice(0, 80)}`
          });
        }
      }));
    }));
    req.on('error', (e => resolve({
      success: false,
      infraError: true,
      message: 'Lỗi kết nối KeyVault: ' + e.message
    })));
    req.on('timeout', (() => {
      req.destroy();
      resolve({
        success: false,
        infraError: true,
        message: 'KeyVault timeout (server đang ngủ — thử lại)'
      });
    }));
    req.write(postData);
    req.end();
  }));
}

const kvBlockedIps = new Set;

let kvIpsCacheUntil = 0;

function kvPostJson(path, payload, cb) {
  try {
    const body = JSON.stringify(payload || {});
    const r = https.request({
      hostname: 'keyvault-vn.onrender.com',
      port: 443,
      path,
      method: 'POST',
      agent: kvKeepAgent,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body)
      },
      timeout: 4e3
    }, (function(res) {
      let raw = '';
      res.on('data', (function(c) {
        raw += c;
      }));
      res.on('end', (function() {
        try {
          cb && cb(null, {
            status: res.statusCode
          });
        } catch (_) {}
      }));
    }));
    r.on('error', (function(e) {
      try {
        cb && cb(e);
      } catch (_) {}
    }));
    r.on('timeout', (function() {
      r.destroy();
      try {
        cb && cb(new Error('timeout'));
      } catch (_) {}
    }));
    r.write(body);
    r.end();
  } catch (_) {}
}

function kvReportDevice(data) {
  try {
    kvPostJson('/api/device-report', Object.assign({
      app: APP_ID,
      ts: Date.now()
    }, data || {}), (function() {}));
  } catch (_) {}
}

function kvSyncBannedIps() {
  if (Date.now() < kvIpsCacheUntil) return;
  kvIpsCacheUntil = Date.now() + 6e4;
  const paths = [ '/api/banned-ips', '/api/blocked-ips', '/api/kv/blocked-ips' ];
  let idx = 0;
  function tryNext() {
    if (idx >= paths.length) return;
    const path = paths[idx++];
    const r = https.request({
      hostname: 'keyvault-vn.onrender.com',
      port: 443,
      path,
      method: 'GET',
      agent: kvKeepAgent,
      timeout: 3500
    }, (function(res) {
      let raw = '';
      res.on('data', (function(c) {
        raw += c;
      }));
      res.on('end', (function() {
        try {
          const j = JSON.parse(raw);
          const arr = Array.isArray(j) ? j : j.ips || j.bannedIps || j.blocked || j.list || j.data && j.data.ips || [];
          if (Array.isArray(arr)) {
            kvBlockedIps.clear();
            arr.forEach((function(x) {
              const ip = String(x && (x.ip || x) || '').trim();
              if (validIpFmt(ip)) kvBlockedIps.add(ip);
            }));
            adminLog('kv-ipsync', {
              count: kvBlockedIps.size
            });
          }
        } catch (_) {}
      }));
    }));
    r.on('error', (function() {
      tryNext();
    }));
    r.on('timeout', (function() {
      r.destroy();
      tryNext();
    }));
    r.end();
  }
  tryNext();
}

setInterval(kvSyncBannedIps, 6e4);

try {
  kvSyncBannedIps();
} catch (_) {}

app.get('/', ((_req, res) => res.json({
  ok: true,
  t: Date.now()
})));

app.get(API_PREFIX + '/ping', ((req, res) => {
  const ip = getClientIp(req);
  if (!isLoopbackIp(ip) && !rateLimit('ping:' + ip, 20, 6e4)) {
    return res.status(429).json({
      error: 'Too many requests'
    });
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
  res.json({
    ok: true,
    t: Date.now(),
    announce: getAnnouncePayload()
  });
}));

app.get('/loader-key.json', ((req, res) => {
  try {
    adminLog('legacy-loader-key-probe', {
      ip: getClientIp(req),
      ua: String(req.headers['user-agent'] || '').slice(0, 80)
    });
  } catch (_) {}
  res.status(404).json({
    ok: false,
    error: 'Not found'
  });
}));

const LOADER_CLIENT_TOKEN = function() {
  return '8974dc5c' + '2a2e39e91499106d5b13de730fc79242' + '0c9abfd4';
}();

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
  try {
    adminLog('loader-gate-404', {
      ip: getClientIp(req),
      path: label,
      reason: loaderClientBlockReason(req),
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
  } catch (_) {}
  if (jsonMode) return res.status(404).json({
    ok: false,
    error: 'Not found'
  });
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
    try {
      adminLog('payload-denied-banned', {
        ip,
        hwid: _hw
      });
    } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldrpl:' + ip, 30, 6e4)) return res.status(429).send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) {
    try {
      adminLog('badua-block', {
        ip,
        path: 'loader.payload.js',
        ua: String(req.headers['user-agent'] || '').slice(0, 60)
      });
    } catch (_) {}
    return res.status(404).send('// not found');
  }
  const p = await guardProxyInfo(ip);
  if (HARD_DC_BAN && p.risk === 'high' && p.isDC && p.isVPN && !trustedCarrierMobile(p)) {
    try {
      addBan(ip, null, 'IP datacenter/proxy kéo loader.payload.js (HARD_DC_BAN v11)', '', 'auto');
    } catch (_) {}
    try {
      adminLog('dc-ban', {
        ip,
        path: 'loader.payload.js',
        org: p.org || ''
      });
    } catch (_) {}
    return res.status(404).send('// not found');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hw)) {
    try {
      adminLog('vm-smart-block', {
        ip,
        path: 'loader.payload.js',
        ua: String(req.headers['user-agent'] || '').slice(0, 60)
      });
    } catch (_) {}
    return res.status(404).send('// not found');
  }
  if (!LOADER_SEAL) {
    try {
      adminLog('payload-maintenance', {
        ip
      });
    } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  try {
    adminLog('loader-seal-served', {
      ip,
      sealB64: LOADER_SEAL.d.length
    });
  } catch (_) {}
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.json({
    ok: true,
    v: 'a256gcm',
    seal: {
      iv: LOADER_SEAL.iv,
      d: LOADER_SEAL.d
    }
  });
}

async function serveLoaderBundlePlain(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.bundle.js', false);
  }
  const ip = getClientIp(req);
  const _hw = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hw)) {
    try {
      adminLog('bundle-denied-banned', {
        ip,
        hwid: _hw
      });
    } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldrplb:' + ip, 30, 6e4)) return res.status(429).send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) {
    try {
      adminLog('badua-block', {
        ip,
        path: 'loader.bundle.js',
        ua: String(req.headers['user-agent'] || '').slice(0, 60)
      });
    } catch (_) {}
    return res.status(404).send('// not found');
  }
  const p = await guardProxyInfo(ip);
  if (HARD_DC_BAN && p.risk === 'high' && p.isDC && p.isVPN && !trustedCarrierMobile(p)) {
    try {
      addBan(ip, null, 'IP datacenter/proxy kéo loader.bundle.js (HARD_DC_BAN v23)', '', 'auto');
    } catch (_) {}
    try {
      adminLog('dc-ban', {
        ip,
        path: 'loader.bundle.js',
        org: p.org || ''
      });
    } catch (_) {}
    return res.status(404).send('// not found');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hw)) {
    try {
      adminLog('vm-smart-block', {
        ip,
        path: 'loader.bundle.js',
        ua: String(req.headers['user-agent'] || '').slice(0, 60)
      });
    } catch (_) {}
    return res.status(404).send('// not found');
  }
  if (!LOADER_BUNDLE.ok || !LOADER_BUNDLE.src) {
    try {
      adminLog('bundle-plain-maintenance', {
        ip
      });
    } catch (_) {}
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  try {
    adminLog('loader-bundle-plain-served', {
      ip,
      bytes: LOADER_BUNDLE.bytes
    });
  } catch (_) {}
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*'); // [v14.1] cho phép userscript nạp từ olm.vn/chess.com
  res.send(LOADER_BUNDLE.src);
}

async function serveLoaderSessionKey(req, res) {
  {
    const __blk = loaderClientBlockReason(req);
    if (__blk) return loaderGate404(res, req, 'loader.session-key.json', true);
  }
  const ip = getClientIp(req);
  const _hw = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hw)) {
    try {
      adminLog('session-key-denied-banned', {
        ip,
        hwid: _hw
      });
    } catch (_) {}
    return res.status(403).json({
      ok: false,
      reason: 'banned'
    });
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldrk:' + ip, 20, 6e4)) return res.status(429).json({
    ok: false,
    error: 'rate_limited'
  });
  if (isBadUA(req.headers['user-agent'])) {
    try {
      adminLog('badua-block', {
        ip,
        path: 'loader.session-key.json',
        ua: String(req.headers['user-agent'] || '').slice(0, 60)
      });
    } catch (_) {}
    return res.status(404).json({
      error: 'Not found'
    });
  }
  const p = await guardProxyInfo(ip);
  if (HARD_DC_BAN && p.risk === 'high' && p.isDC && p.isVPN && !trustedCarrierMobile(p)) {
    try {
      addBan(ip, null, 'IP datacenter/proxy kéo loader.session-key.json (HARD_DC_BAN v11)', '', 'auto');
    } catch (_) {}
    try {
      adminLog('dc-ban', {
        ip,
        path: 'loader.session-key.json',
        org: p.org || ''
      });
    } catch (_) {}
    return res.status(404).json({
      error: 'Not found'
    });
  }
  try {
    adminLog('loader-session-key-ok-no-key', {
      ip
    });
  } catch (_) {}
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.json({
    ok: true,
    t: Date.now()
  });
}

app.get('/loader.payload.js', serveLoaderPayload);

app.get(API_PREFIX + '/loader.payload.js', serveLoaderPayload);

app.get('/loader.session-key.json', serveLoaderSessionKey);

app.get(API_PREFIX + '/loader.session-key.json', serveLoaderSessionKey);

app.get('/loader.bundle.js', serveLoaderBundlePlain);

app.get(API_PREFIX + '/loader.bundle.js', serveLoaderBundlePlain);

// ─── [v14] Bundle script Chess.com: server giữ code, client chỉ tải về hiển thị gợi ý ───
function serveChessBundlePlain(req, res) {
  const ip = getClientIp(req);
  const _hw = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hw)) return res.status(403).type('application/javascript; charset=utf-8').send(REVOKE_STUB_SRC);
  if (!isLoopbackIp(ip) && !rateLimit('ldrchess:' + ip, 30, 6e4)) return res.status(429).type('application/javascript; charset=utf-8').send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) return res.status(404).type('application/javascript; charset=utf-8').send('// not found');
  try { adminLog('chess-bundle-served', { ip, bytes: CHESS_MODULE_SRC.length }); } catch (_) {}
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*'); // [v14.1] cho phép userscript nạp từ chess.com
  res.send(CHESS_MODULE_SRC || ';(function(){console.warn("[chess] module trống trên server");})();');
}
app.get('/loader.chess.bundle.js', serveChessBundlePlain);
app.get(API_PREFIX + '/loader.chess.bundle.js', serveChessBundlePlain);
app.get('/chess/client.js', serveChessBundlePlain);
app.get(API_PREFIX + '/chess/client.js', serveChessBundlePlain);
// [v14.1] Bí danh công khai ổn định để loader không phụ thuộc 1 đường dẫn duy nhất
app.get('/chess.bundle.js', serveChessBundlePlain);
app.get(API_PREFIX + '/chess.bundle.js', serveChessBundlePlain);
app.get('/olm.bundle.js', serveLoaderBundlePlain);
app.get(API_PREFIX + '/olm.bundle.js', serveLoaderBundlePlain);

app.get(API_PREFIX + '/bootstrap.js', (async (req, res) => {
  const ip = getClientIp(req);
  const _hwBoot = req.headers['x-hwid'] || null;
  const banRec = getBanRecord(ip, _hwBoot);
  if (banRec) {
    adminLog('bootstrap-denied-banned', {
      ip,
      hwid: _hwBoot,
      reason: banRec.reason || ''
    });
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
      ip,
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
      ip,
      path: 'bootstrap.js',
      org: pBoot.org || ''
    });
    return res.status(404).json({
      error: 'Not found'
    });
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hwBoot)) {
    adminLog('vm-smart-block', {
      ip,
      path: 'bootstrap.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      isDC: !!pBoot.isDC
    });
    return res.status(404).json({
      error: 'Not found'
    });
  }
  try {
    const src = renderConnectorSrc(req);
    const bootChk = compileCheckJs(src, 'bootstrap-served');
    if (!bootChk.ok) {
      adminLog('bootstrap-invalid', {
        error: bootChk.error,
        bytes: src.length
      });
      return res.status(503).json({
        ok: false,
        error: 'maintenance'
      });
    }
    const payload = bootstrapEncrypt(src);
    adminLog('bootstrap', {
      ip,
      ua: String(req.headers['user-agent'] || '').slice(0, 80),
      bytes: src.length
    });
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      v: CONNECTOR_MODULE_VERSION,
      payload
    });
  } catch (err) {
    console.error('[/bootstrap.js]', err);
    res.status(500).json({
      ok: false,
      error: 'Server error'
    });
  }
}));

app.get(API_PREFIX + '/kv-payload.js', (async (req, res) => {
  const ip = getClientIp(req);
  const _hwKvp = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hwKvp)) {
    adminLog('kvp-denied-banned', {
      ip,
      hwid: _hwKvp
    });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('kvp:' + ip, 40, 6e4)) return res.status(429).send('/* too many requests */');
  if (isBadUA(req.headers['user-agent'])) {
    adminLog('badua-block', {
      ip,
      path: 'kv-payload.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    return res.status(404).send('/* not found */');
  }
  const pKvp = await guardProxyInfo(ip);
  if (HARD_DC_BAN && pKvp.risk === 'high' && pKvp.isDC && pKvp.isVPN && !trustedCarrierMobile(pKvp)) {
    addBan(ip, null, 'IP datacenter/proxy keo kv-payload.js (HARD_DC_BAN v11) — ' + (pKvp.org || ''), '', 'auto');
    adminLog('dc-ban', {
      ip,
      path: 'kv-payload.js',
      org: pKvp.org || ''
    });
    return res.status(404).send('/* not found */');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hwKvp)) {
    adminLog('vm-smart-block', {
      ip,
      path: 'kv-payload.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      isDC: !!pKvp.isDC
    });
    return res.status(404).send('/* not found */');
  }
  try {
    adminLog('kv-payload-served', {
      ip,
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
}));

app.get(API_PREFIX + '/loader.user.js', (async (req, res) => {
  const ip = getClientIp(req);
  const _hwLdr = req.headers['x-hwid'] || null;
  if (getBanRecord(ip, _hwLdr)) {
    adminLog('loader-denied-banned', {
      ip,
      hwid: _hwLdr
    });
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    return res.status(200).send(REVOKE_STUB_SRC);
  }
  if (!isLoopbackIp(ip) && !rateLimit('ldr:' + ip, 30, 6e4)) return res.status(429).send('// too many requests');
  if (isBadUA(req.headers['user-agent'])) {
    adminLog('badua-block', {
      ip,
      path: 'loader.user.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60)
    });
    return res.status(404).send('// not found');
  }
  const pLdr = await guardProxyInfo(ip);
  if (HARD_DC_BAN && pLdr.risk === 'high' && pLdr.isDC && pLdr.isVPN && !trustedCarrierMobile(pLdr)) {
    addBan(ip, null, 'IP datacenter/proxy keo loader.user.js (HARD_DC_BAN v11) — ' + (pLdr.org || ''), '', 'auto');
    adminLog('dc-ban', {
      ip,
      path: 'loader.user.js',
      org: pLdr.org || ''
    });
    return res.status(404).send('// not found');
  }
  if (BLOCK_VM_SCRIPT && !isMobileUA(req.headers['user-agent']) && !reqBypass(req, _hwLdr)) {
    adminLog('vm-smart-block', {
      ip,
      path: 'loader.user.js',
      ua: String(req.headers['user-agent'] || '').slice(0, 60),
      isDC: !!pLdr.isDC
    });
    return res.status(404).send('// not found');
  }
  try {
    adminLog('loader-served', {
      ip,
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
}));

app.post(API_PREFIX + '/olm-check', ((req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('olmc:' + ip, 15, 6e4)) return res.status(429).json({
    banned: false
  });
  const olm_user = sanitizeOlmUser(safeStr(req.body && req.body.olm_user || '', LIMITS.user));
  const ob = checkOlmBan(olm_user);
  if (ob) {
    adminLog('olm-ban-check', {
      olm_user: normOlm(olm_user),
      ip,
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
}));

function chessKeyHash(key) {
  return crypto.createHash('sha256').update('chess-v1|' + SECRET + '|' + String(key || '')).digest();
}

function chessEncrypt(obj, key) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', chessKeyHash(key), iv);
  const data = Buffer.concat([ c.update(JSON.stringify(obj), 'utf8'), c.final() ]);
  return {
    iv: iv.toString('base64'),
    tag: c.getAuthTag().toString('base64'),
    data: data.toString('base64')
  };
}

function chessParseFEN(fen) {
  const parts = String(fen || '').split(' ');
  const pos = parts[0] || '';
  const board = {};
  pos.split('/').forEach((function(row, r) {
    let c = 0;
    for (const ch of row) {
      if (/[1-8]/.test(ch)) { // [v14] ô trống: số 1–8; sửa lỗi cũ /d/ biến số thành quân cờ
        c += parseInt(ch, 10);
        continue;
      }
      board['abcdefgh'[c] + (8 - r)] = ch;
      c++;
    }
  }));
  return {
    board,
    turn: parts[1] === 'b' ? 'b' : 'w'
  };
}

function chessValue(p) {
  return {
    p: 100,
    n: 320,
    b: 330,
    r: 500,
    q: 900,
    k: 0
  }[String(p).toLowerCase()] || 0;
}

function chessColor(p) {
  return p === p.toUpperCase() ? 'w' : 'b';
}

function chessAttacked(board, sq, by) {
  const files = 'abcdefgh', f = files.indexOf(sq[0]), r = parseInt(sq[1], 10);
  const pawnRow = by === 'w' ? r - 1 : r + 1;
  for (const df of [ -1, 1 ]) {
    const nf = f + df;
    if (nf >= 0 && nf <= 7 && pawnRow >= 1 && pawnRow <= 8) {
      const p = board[files[nf] + pawnRow];
      if (p && chessColor(p) === by && p.toLowerCase() === 'p') return true;
    }
  }
  for (const d of [ [ -2, -1 ], [ -2, 1 ], [ -1, -2 ], [ -1, 2 ], [ 1, -2 ], [ 1, 2 ], [ 2, -1 ], [ 2, 1 ] ]) {
    const nf = f + d[0], nr = r + d[1];
    if (nf < 0 || nf > 7 || nr < 1 || nr > 8) continue;
    const p = board[files[nf] + nr];
    if (p && chessColor(p) === by && p.toLowerCase() === 'n') return true;
  }
  for (let df = -1; df <= 1; df++) for (let dr = -1; dr <= 1; dr++) {
    if (!df && !dr) continue;
    const nf = f + df, nr = r + dr;
    if (nf >= 0 && nf <= 7 && nr >= 1 && nr <= 8) {
      const p = board[files[nf] + nr];
      if (p && chessColor(p) === by && p.toLowerCase() === 'k') return true;
    }
  }
  const rays = [];
  for (const d of [ [ 1, 0 ], [ -1, 0 ], [ 0, 1 ], [ 0, -1 ] ]) {
    let nf = f + d[0], nr = r + d[1];
    while (nf >= 0 && nf <= 7 && nr >= 1 && nr <= 8) {
      const p = board[files[nf] + nr];
      if (p) {
        if (chessColor(p) === by && /[qr]/i.test(p)) return true;
        break;
      }
      nf += d[0];
      nr += d[1];
    }
  }
  for (const d of [ [ 1, 1 ], [ 1, -1 ], [ -1, 1 ], [ -1, -1 ] ]) {
    let nf = f + d[0], nr = r + d[1];
    while (nf >= 0 && nf <= 7 && nr >= 1 && nr <= 8) {
      const p = board[files[nf] + nr];
      if (p) {
        if (chessColor(p) === by && /[qb]/i.test(p)) return true;
        break;
      }
      nf += d[0];
      nr += d[1];
    }
  }
  return false;
}

function chessOwnKing(board, color) {
  return Object.keys(board).find((function(sq) {
    return board[sq].toLowerCase() === 'k' && chessColor(board[sq]) === color;
  }));
}

function chessMovesFor(board, sq) {
  const piece = board[sq];
  if (!piece) return [];
  const color = piece === piece.toUpperCase() ? 'w' : 'b';
  const files = 'abcdefgh';
  const f = files.indexOf(sq[0]);
  const r = parseInt(sq[1], 10);
  const out = [];
  const enemy = color === 'w' ? 'b' : 'w';
  const ok = function(t) {
    if (!t || !/^[a-h][1-8]$/.test(t)) return false;
    const v = board[t];
    return !v || (v === v.toUpperCase() ? 'w' : 'b') === enemy;
  };
  const push = function(t) {
    if (ok(t)) out.push(sq + t);
  };
  const low = piece.toLowerCase();
  if (low === 'p') {
    const dr = color === 'w' ? 1 : -1;
    const promoRank = color === 'w' ? '8' : '1';
    const pushPawn = function(target) {
      if (target[1] === promoRank) {
        [ 'q', 'r', 'b', 'n' ].forEach((function(pr) { out.push(sq + target + pr); }));
      } else out.push(sq + target);
    };
    const one = files[f] + (r + dr);
    if (!board[one]) {
      pushPawn(one);
      const start = color === 'w' ? 2 : 7;
      if (r === start) {
        const two = files[f] + (r + 2 * dr);
        if (!board[two]) out.push(sq + two);
      }
    }
    [ -1, 1 ].forEach((function(df) {
      const nf = f + df;
      if (nf < 0 || nf > 7) return;
      const tt = files[nf] + (r + dr);
      if (board[tt] && chessColor(board[tt]) !== color) pushPawn(tt);
    }));
  } else if (low === 'n') {
    [ [ -2, -1 ], [ -2, 1 ], [ -1, -2 ], [ -1, 2 ], [ 1, -2 ], [ 1, 2 ], [ 2, -1 ], [ 2, 1 ] ].forEach((function(d) {
      const nf = f + d[0], nr = r + d[1];
      if (nf >= 0 && nf <= 7 && nr >= 1 && nr <= 8) push(files[nf] + nr);
    }));
  } else if (low === 'k') {
    for (let df = -1; df <= 1; df++) for (let dr = -1; dr <= 1; dr++) {
      if (!df && !dr) continue;
      const nf = f + df, nr = r + dr;
      if (nf >= 0 && nf <= 7 && nr >= 1 && nr <= 8) push(files[nf] + nr);
    }
  } else {
    const rays = [];
    if (low === 'b' || low === 'q') rays.push([ 1, 1 ], [ 1, -1 ], [ -1, 1 ], [ -1, -1 ]);
    if (low === 'r' || low === 'q') rays.push([ 1, 0 ], [ -1, 0 ], [ 0, 1 ], [ 0, -1 ]);
    rays.forEach((function(d) {
      let nf = f + d[0], nr = r + d[1];
      while (nf >= 0 && nf <= 7 && nr >= 1 && nr <= 8) {
        const t = files[nf] + nr;
        if (!board[t]) out.push(sq + t); else {
          if ((board[t] === board[t].toUpperCase() ? 'w' : 'b') === enemy) out.push(sq + t);
          break;
        }
        nf += d[0];
        nr += d[1];
      }
    }));
  }
  return out;
}

// ─── [v14] BÀN CỜ THÔNG MINH: minimax alpha-beta depth 2 + material + PST ───
// Bảng vị trí (PST), hàng 8→1 cho trắng; đen lật ngược. Giá trị nhỏ, phụ trợ material.
const PST_P = [
  0, 0, 0, 0, 0, 0, 0, 0,
  50, 50, 50, 50, 50, 50, 50, 50,
  10, 10, 20, 30, 30, 20, 10, 10,
  5, 5, 10, 25, 25, 10, 5, 5,
  0, 0, 0, 20, 20, 0, 0, 0,
  5, -5, -10, 0, 0, -10, -5, 5,
  5, 10, 10, -20, -20, 10, 10, 5,
  0, 0, 0, 0, 0, 0, 0, 0
];
const PST_N = [
  -50, -40, -30, -30, -30, -30, -40, -50,
  -40, -20, 0, 0, 0, 0, -20, -40,
  -30, 0, 10, 15, 15, 10, 0, -30,
  -30, 5, 15, 20, 20, 15, 5, -30,
  -30, 0, 15, 20, 20, 15, 0, -30,
  -30, 5, 10, 15, 15, 10, 5, -30,
  -40, -20, 0, 5, 5, 0, -20, -40,
  -50, -40, -30, -30, -30, -30, -40, -50
];
const PST_B = [
  -20, -10, -10, -10, -10, -10, -10, -20,
  -10, 0, 0, 0, 0, 0, 0, -10,
  -10, 0, 5, 10, 10, 5, 0, -10,
  -10, 5, 5, 10, 10, 5, 5, -10,
  -10, 0, 10, 10, 10, 10, 0, -10,
  -10, 10, 10, 10, 10, 10, 10, -10,
  -10, 5, 0, 0, 0, 0, 5, -10,
  -20, -10, -10, -10, -10, -10, -10, -20
];
const PST_K = [
  -30, -40, -40, -50, -50, -40, -40, -30,
  -30, -40, -40, -50, -50, -40, -40, -30,
  -30, -40, -40, -50, -50, -40, -40, -30,
  -30, -40, -40, -50, -50, -40, -40, -30,
  -20, -30, -30, -40, -40, -30, -30, -20,
  -10, -20, -20, -20, -20, -20, -20, -10,
  20, 20, 0, 0, 0, 0, 20, 20,
  20, 30, 10, 0, 0, 10, 30, 20
];

function chessApplyMove(board, uci) {
  const b = Object.assign({}, board);
  const from = uci.slice(0, 2);
  const to = uci.slice(2, 4);
  const p = b[from];
  delete b[from];
  let np = p;
  if (p && p.toLowerCase() === 'p' && (to[1] === '8' || to[1] === '1')) {
    const promo = (uci[4] || 'q').toLowerCase();
    np = p === p.toUpperCase() ? promo.toUpperCase() : promo;
  }
  b[to] = np;
  return b;
}

function chessGenLegal(state) {
  const out = [];
  Object.keys(state.board).forEach((function(sq) {
    const p = state.board[sq];
    const color = p === p.toUpperCase() ? 'w' : 'b';
    if (color !== state.turn) return;
    chessMovesFor(state.board, sq).forEach((function(uci) {
      const test = chessApplyMove(state.board, uci);
      const ksq = chessOwnKing(test, state.turn);
      if (ksq && chessAttacked(test, ksq, state.turn === 'w' ? 'b' : 'w')) return;
      out.push({
        uci: uci,
        from: sq,
        to: uci.slice(2, 4),
        capture: !!state.board[uci.slice(2, 4)],
        promo: uci[4] || null
      });
    }));
  }));
  return out;
}

function chessEvalBoard(board, turn) {
  let score = 0;
  const files = 'abcdefgh';
  Object.keys(board).forEach((function(sq) {
    const p = board[sq];
    const c = p === p.toUpperCase() ? 'w' : 'b';
    const low = p.toLowerCase();
    let v = chessValue(p);
    const f = files.indexOf(sq[0]);
    const r = parseInt(sq[1], 10) - 1;
    const pst = low === 'p' ? PST_P : low === 'n' ? PST_N : low === 'b' ? PST_B : low === 'k' ? PST_K : null;
    if (pst && f >= 0 && r >= 0) v += c === 'w' ? pst[r * 8 + f] : pst[(7 - r) * 8 + f];
    score += c === 'w' ? v : -v;
  }));
  return turn === 'w' ? score : -score;
}

function chessSearch(board, turn, depth, alpha, beta) {
  if (depth <= 0) return chessEvalBoard(board, turn);
  const moves = chessGenLegal({
    board: board,
    turn: turn
  });
  if (!moves.length) {
    const ksq = chessOwnKing(board, turn);
    if (ksq && chessAttacked(board, ksq, turn === 'w' ? 'b' : 'w')) return -100000 - depth;
    return 0; // hòa do hết nước (stalemate)
  }
  moves.sort((function(a, b) {
    const va = a.capture ? chessValue(board[a.to] || 'p') : 0;
    const vb = b.capture ? chessValue(board[b.to] || 'p') : 0;
    return vb - va;
  }));
  let best = -Infinity;
  for (const m of moves) {
    const nb = chessApplyMove(board, m.uci);
    const sc = -chessSearch(nb, turn === 'w' ? 'b' : 'w', depth - 1, -beta, -alpha);
    if (sc > best) best = sc;
    if (best > alpha) alpha = best;
    if (alpha >= beta) break;
  }
  return best;
}

function chessBestMove(fen) {
  const state = chessParseFEN(fen);
  const moves = chessGenLegal(state);
  if (!moves.length) return {
    move: null,
    score: 0,
    depth: 0,
    moves: []
  };
  const depth = moves.length <= 28 ? 2 : 1;
  const scored = [];
  let alpha = -Infinity;
  for (const m of moves) {
    const nb = chessApplyMove(state.board, m.uci);
    let sc = -chessSearch(nb, state.turn === 'w' ? 'b' : 'w', depth - 1, -Infinity, -alpha);
    if (m.capture) sc += Math.round(chessValue(state.board[m.to]) * 0.12);
    if (m.promo) sc += 85;
    scored.push({
      uci: m.uci,
      score: Math.round(sc),
      capture: m.capture,
      promo: m.promo
    });
    if (sc > alpha) alpha = sc;
  }
  scored.sort((function(a, b) { return b.score - a.score; }));
  return {
    move: scored[0].uci,
    score: scored[0].score,
    depth: depth,
    moves: scored.slice(0, 3)
  };
}

// ─── [v14] CHESS.COM: bật/tắt + thống kê phân tích chạy trên server ───
let CHESS_ENABLED = process.env.CHESS_DISABLED === '1' ? false : true;
const CHESS_STATS = {
  total: 0,
  byKey: new Map(),
  recent: []
};
function chessMaskKey(k) {
  const s = String(k || '');
  return s.length <= 12 ? s : s.slice(0, 4) + '…' + s.slice(-4);
}
function chessRecordAnalysis(ip, key, fen, best) {
  try {
    CHESS_STATS.total++;
    const mk = chessMaskKey(key);
    CHESS_STATS.byKey.set(mk, (CHESS_STATS.byKey.get(mk) || 0) + 1);
    CHESS_STATS.recent.unshift({
      t: Date.now(),
      ip: String(ip || '').slice(0, 45),
      key: mk,
      fen: String(fen || '').slice(0, 100),
      move: best && best.move || null,
      score: Math.round((best && best.score) || 0),
      depth: (best && best.depth) || 0
    });
    if (CHESS_STATS.recent.length > 60) CHESS_STATS.recent.length = 60;
  } catch (_) {}
}
async function chessAnalyzeJson(req, res) {
  const ip = getClientIp(req);
  if (!rateLimit('chess:' + ip, 24, 6e4)) return res.status(429).json({
    ok: false,
    message: 'too many requests'
  });
  if (!CHESS_ENABLED) return res.status(503).json({
    ok: false,
    disabled: true,
    message: 'Chess hint đang tắt ở server'
  });
  const key = String(req.body && req.body.key || '').trim();
  const fen = String(req.body && req.body.fen || '').trim();
  if (!key || !/^[A-Za-z0-9_-]{6,64}$/.test(key) || fen.length < 8 || fen.length > 220) {
    return res.status(400).json({
      ok: false,
      message: 'invalid payload'
    });
  }
  try {
    const best = chessBestMove(fen);
    chessRecordAnalysis(ip, key, fen, best);
    const payload = {
      ok: true,
      move: best.move,
      score: Math.round(best.score || 0),
      depth: best.depth || 1,
      moves: best.moves || [],
      turn: (fen.split(' ')[1] || 'w'),
      v: 2
    };
    res.json(Object.assign({
      ok: true,
      v: 2
    }, chessEncrypt(payload, key)));
  } catch (_) {
    res.status(500).json({
      ok: false,
      message: 'analysis failed'
    });
  }
}

app.post('/chess/analyze', ((req, res) => chessAnalyzeJson(req, res)));

app.post(API_PREFIX + '/chess/analyze', ((req, res) => chessAnalyzeJson(req, res)));

app.post(API_PREFIX + '/verify', (async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'verify')) return;
  if (!rateLimit('verify:' + ip + '|' + (req.body && req.body.hwid || ''), 20, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu'
  });
  let {key, hwid, olm_user} = req.body || {};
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
  olm_user = sanitizeOlmUser(safeStr(olm_user, LIMITS.user)); // [v14] bỏ tên trường/lớp, chỉ giữ username thật
  const _obV = checkOlmBan(olm_user);
  if (_obV) {
    adminLog('olm-ban-verify', {
      olm_user: normOlm(olm_user),
      hwid,
      ip,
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
      hwid,
      ip,
      route: 'verify'
    }); else return res.status(403).json({
      success: false,
      message: 'Key đang được dùng trên nhiều thiết bị (anti-share)'
    });
  }
  const result = await proxyVerify(key, hwid, olm_user, {
    ip,
    ua: String(req.headers['user-agent'] || ''),
    device_name: deviceNameOf(hwid),
    route: 'verify'
  });
  if (!result.success) {
    if (result.infraError) {
      adminLog('kv-infra-soft', {
        key: maskKey(key),
        hwid,
        ip,
        message: result.message || ''
      });
    } else if (realMobileReq(req, hwid)) {
      adminLog('verify-fail-mobile-soft', {
        key: maskKey(key),
        hwid,
        ip,
        message: result.message || ''
      });
    } else if (recordKeyFail(ip) && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, null, 'brute-force key (>=10 sai/10 phut)', '', 'auto');
  } else resetKeyFail(ip);
  if (result.success && keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'verify')) return;
  if (result.success && kvExpired(result)) return rejectExpired(req, res, result, 'verify');
  adminLog('verify', {
    key: maskKey(key),
    hwid,
    device: deviceNameOf(hwid),
    olm_user,
    ip,
    success: !!result.success,
    type: result.type || '',
    message: result.message || ''
  });
  trackDevice(hwid, {
    olm_user: normOlm(olm_user),
    ip
  });
  kvReportDevice({
    key,
    hwid,
    olm_user,
    ip,
    ua: String(req.headers['user-agent'] || ''),
    route: 'verify'
  });
  if (result && typeof result === 'object') result.announce = getAnnouncePayload();
  res.json(result);
}));

app.get(API_PREFIX + '/connector.features.js', (async (req, res) => {
  const ip = getClientIp(req);
  const hwid = String(req.query.hwid || req.headers['x-hwid'] || '');
  if (guardBanned(req, res, ip, hwid, 'features')) return;
  if (!rateLimit('feat:' + ip + '|' + (hwid || ''), 30, 6e4)) return res.status(429).type('application/javascript; charset=utf-8').send('// too many requests');
  const key = String(req.query.key || '').trim();
  if (!validKey(key) || hwid && !validHwid(hwid)) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(403).type('application/javascript; charset=utf-8').send(REVOKE_STUB_SRC);
  }
  let result = null;
  try {
    result = await proxyVerify(key, hwid, '', {
      ip,
      ua: String(req.headers['user-agent'] || ''),
      device_name: deviceNameOf(hwid),
      route: 'features'
    });
  } catch (_) {
    result = null;
  }
  if (!result || !result.success || kvExpired(result)) {
    adminLog('features-denied', {
      ip,
      hwid,
      reason: result && result.message || 'invalid key'
    });
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store');
    return res.status(403).type('application/javascript; charset=utf-8').send(REVOKE_STUB_SRC);
  }
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'features')) return;
  const featureSrc = renderConnectorSrc(req);
  const fKey = crypto.createHash('sha256').update('tl-feature-v1|' + SECRET + '|' + key).digest();
  const fIv = crypto.randomBytes(12);
  const fCipher = crypto.createCipheriv('aes-256-gcm', fKey, fIv);
  const fData = Buffer.concat([ fCipher.update(featureSrc, 'utf8'), fCipher.final() ]);
  adminLog('connector-features-served', {
    ip,
    hwid,
    bytes: featureSrc.length,
    type: result.type || ''
  });
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    ok: true,
    v: CONNECTOR_MODULE_VERSION,
    iv: fIv.toString('base64'),
    tag: fCipher.getAuthTag().toString('base64'),
    data: fData.toString('base64')
  });
}));

app.post(API_PREFIX + '/attest', (async (req, res) => {
  const ip = getClientIp(req);
  const {key, hwid, fp, device} = req.body || {};
  if (guardBanned(req, res, ip, hwid, 'attest')) return;
  if (hookEnvBlock(req, res)) return;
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
      hwid,
      ip,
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
        ip,
        hwid,
        device: v.deviceName,
        reason: v.reason
      });
    } else {
      if (v.ban && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, hwid, v.reason, v.deviceName, 'auto');
      adminLog('reject', {
        ip,
        hwid,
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
      ip,
      deviceName: v.deviceName,
      firstSeen: _rd.firstSeen || Date.now(),
      lastSeen: Date.now()
    });
  }
  const p = reqBypass(req, hwid) ? {
    risk: 'low'
  } : await checkProxyIp(ip);
  if (p.risk === 'high') {
    if (!reqBypass(req, hwid) && HARD_DC_BAN && p.isDC && p.isVPN && !(uaIsMobile(req.headers['user-agent']) || SMART_BAN && isRealMobileDevice(ip, hwid, req.headers['user-agent']))) {
      if (reqBypass(req, hwid)) {
        adminLog('proxy-warn-real', {
          ip,
          hwid,
          device: v.deviceName,
          note: 'thiet bi that bo qua proxy-ban v33'
        });
      } else addBan(ip, hwid, 'proxy/VPN/datacenter + IP datacenter (HARD_DC_BAN)', v.deviceName, 'auto');
      adminLog('proxy-ban', {
        ip,
        hwid,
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
      ip,
      hwid,
      device: v.deviceName,
      reason: 'proxy/VPN (soft, co the la nha mang di dong CGNAT)',
      org: p.org || '',
      country: p.country || ''
    });
  }
  if (keyBlocked(req, res, key, ip, hwid, v.deviceName, 'attest')) return;
  dumperJudge(key, hwid, ip, v.deviceName, 'attest');
  const kv = await proxyVerify(key, hwid, null, {
    ip,
    ua: String(req.headers['user-agent'] || ''),
    device_name: v.deviceName,
    os: device && device.os || '',
    model: device && device.model || ''
  });
  if (!kv.success) {
    if (realMobileReq(req, hwid)) adminLog('attest-fail-mobile-soft', {
      key: maskKey(key),
      hwid,
      ip
    }); else if (recordKeyFail(ip) && AUTO_BAN && !isLoopbackIp(ip)) addBan(ip, hwid, 'brute-force key (10 lần sai)', v.deviceName, 'auto');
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
    ip,
    lastSeen: Date.now()
  });
  kvSaveState();
  kvReportDevice({
    key,
    hwid,
    name: v.deviceName,
    os: device && device.os || '',
    model: device && device.model || '',
    ip,
    ua: String(req.headers['user-agent'] || ''),
    route: 'attest'
  });
  const fph = fpHash(fp);
  const token = signSession({
    k: key,
    h: hwid || '',
    ip,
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
    ip
  });
  resp.connector = buildConnectorPayload(token);
  adminLog('attest', {
    key: maskKey(key),
    hwid,
    device: v.deviceName,
    ip,
    success: true,
    premium: isPremiumType(kv.type)
  });
  res.json(resp);
}));

app.post(API_PREFIX + '/process', (async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'process')) return;
  if (!requireSession(req, res)) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('ip:' + ip + '|' + (req.body && req.body.hwid || ''), 30, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu (IP)'
  });
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'process')) return;
  const {key, hwid, questions} = req.body || {};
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
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'process');
  dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'process');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'core')) return;
  adminLog('process', {
    key: maskKey(key),
    hwid,
    device: deviceNameOf(hwid),
    ip,
    questions: questions.length,
    subject: req.body && req.body.meta && req.body.meta.subject_name || '',
    exercise: req.body && req.body.meta && req.body.meta.exercise_title || '',
    type: kv.type || ''
  });
  try {
    const processed = questions.slice(0, LIMITS.questions).map(((item, index) => {
      const rawContent = item && (item.content || item.json_content) || '';
      const safeRaw = typeof rawContent === 'string' ? rawContent.slice(0, LIMITS.itemText) : '';
      const htmlDecrypted = safeRaw ? decryptOLM(safeRaw) : null;
      const answers = htmlDecrypted ? extractAnswers(htmlDecrypted) : [ 'Lỗi giải mã' ];
      const stem = extractQuestionStem(item, htmlDecrypted);
      return {
        index: index + 1,
        id: item ? safeStr(item.id, 80) : null,
        title: item ? safeStr(item.title, 200) || stem || `Câu ${index + 1}` : stem || `Câu ${index + 1}`,
        stem,
        answers
      };
    }));
    if (req._sess) req._sess.fireReady = true;
    try {
      const _bmeta = req.body && req.body.meta || {};
      const _cleanOlm = sanitizeOlmUser(req.body && req.body.olm_user || ''); // [v14] loại tên trường/lớp
      if (_cleanOlm && !_bmeta.olm_user) _bmeta.olm_user = _cleanOlm;
      bankUpsert(_bmeta, processed, key, _cleanOlm);
      scheduleBankSave();
    } catch (_) {}
    const payload = {
      success: true,
      encrypted: true,
      count: processed.length,
      payload: encryptAnswers(processed, req.headers['x-session'])
    };
    res.json(rotateSession(req, payload));
  } catch (err) {
    console.error('[/process]', err);
    res.status(500).json({
      success: false,
      message: 'Server error'
    });
  }
}));

app.post(API_PREFIX + '/ansfile/decode', (async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'ansfile')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'ansfile')) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('ansf:' + ip + '|' + (req.body && req.body.hwid || ''), 40, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu (IP)'
  });
  const {key, hwid, payload, url, meta} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  const _body0 = req.body || {};
  const rawPayload = typeof payload === 'string' && payload.trim() ? payload : payload != null ? JSON.stringify(payload) : _body0.file || _body0.content || _body0.answer_file || _body0.ans || '';
  if (!rawPayload || !String(rawPayload).trim()) return res.status(400).json({
    success: false,
    message: 'Thiếu dữ liệu file đáp án'
  });
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'ansfile');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'ansfile')) return;
  const djAns = dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'ansfile');
  if (djAns) {
    if (enforceDumpPermanent(req, res, key, hwid, ip, djAns, deviceNameOf(hwid))) return;
  }
  const decoded = decodeAnsFilePayload(rawPayload);
  if (!decoded) return res.status(400).json({
    success: false,
    message: 'Không giải mã được file đáp án (sai định dạng)'
  });
  const items = buildAnsFileItems(decoded);
  try {
    const bmeta = Object.assign({}, meta || {}, {
      olm_user: sanitizeOlmUser(req.body && req.body.olm_user || (meta && meta.olm_user) || '') // [v14] chỉ giữ username thật
    });
    if (items.length) {
      bankUpsert(bmeta, items, key, bmeta.olm_user || '');
      scheduleBankSave();
    }
  } catch (_) {}
  adminLog('ansfile-decode', {
    ip,
    hwid,
    key: maskKey(key),
    count: items.length,
    sections: sectionCountsOf(decoded),
    url: String(url || '').slice(0, 160)
  });
  res.json(rotateSession(req, {
    success: true,
    source: 'ansfile',
    count: items.length,
    questions: items,
    items,
    sections: sectionCountsOf(decoded),
    decoded_sections: sectionCountsOf(decoded)
  }));
}));

app.post(API_PREFIX + '/fire', (async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'fire')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'fire')) return;
  const {key, hwid, session, mode, time_str, grade, target_score} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  if (!req._sess || !req._sess.fireReady) {
    adminLog('fire-noready', {
      ip,
      hwid,
      key: maskKey(key)
    });
  }
  dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'fire');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'core')) return;
  const kvFire = await proxyVerify(key, hwid, null, {
    fresh: true,
    route: 'fire'
  });
  if (!kvFire.success) {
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
      ip,
      hwid,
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
    raw_questions: (session.raw_questions || []).filter((q => q && typeof q === 'object')).slice(0, LIMITS.questions),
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
  if (!safeSession.raw_questions.length) return res.status(400).json({
    success: false,
    message: 'Không dựng được câu hỏi từ đáp án kho.'
  });
  const kv = kvFire && kvFire.success ? kvFire : await proxyVerify(key, hwid, null, {
    fresh: true,
    route: 'fire'
  });
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
  adminLog('fire', {
    key: maskKey(key),
    hwid,
    device: deviceNameOf(hwid),
    ip,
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
    ip
  });
  try {
    const paramsStr = buildFirePayload(safeSession, safeMode, safeTime, safeGrade, safeTargetScore);
    const summary = buildFireSummary(safeSession.raw_questions, safeMode);
    res.json(rotateSession(req, {
      success: true,
      params_str: paramsStr,
      endpoint: '/course/teacher-static',
      summary,
      summary_mode: safeMode
    }));
  } catch (err) {
    console.error('[/fire]', err);
    res.status(500).json({
      success: false,
      message: 'Server error'
    });
  }
}));

app.post(API_PREFIX + '/answers/lookup', (async (req, res) => {
  const ip = getClientIp(req);
  const hwid0 = req.body && req.body.hwid;
  if (guardBanned(req, res, ip, hwid0, 'lookup')) return;
  if (!requireSession(req, res, {
    legacyLookup: true
  })) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'lookup')) return;
  if (!reqBypass(req, hwid0) && !rateLimit('bank:' + ip + '|' + (hwid0 || ''), 30, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu tra kho (IP)'
  });
  const {key, hwid, cate, courseware, olm_user, subject, exercise_title} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'lookup');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'lookup')) return;
  const c = safeStr(cate, 80);
  const cw = safeStr(courseware, 80);
  const subj = safeStr(subject, 120);
  const exTitle = safeStr(exercise_title, 300);
  const _lkKey = [ c, subj, cw, exTitle ].join('|');
  const _lkHit = _lookupCache.get(_lkKey);
  if (_lkHit && _lkHit.exp > Date.now()) return res.json(rotateSession(req, Object.assign({}, _lkHit.body)));
  let entry = null;
  if (c) entry = answerBank.get(c) || null;
  if (!entry && c) entry = [ ...answerBank.values() ].find((e => String(e.cate || '') === c || (e.exercises || []).some((ex => String(ex.cate || '') === c)))) || null;
  if (!entry && subj) {
    const sc = canonSubject(subj, '');
    entry = [ ...answerBank.values() ].find((e => sc.key && entryCanon(e) === sc.key)) || [ ...answerBank.values() ].find((e => normBankText(e.subject) === normBankText(subj))) || null;
  }
  if (!entry) {
    const _emptyBody = {
      success: true,
      found: false,
      cate: c || null,
      subject: subj || null,
      count: 0,
      items: [],
      exercises: []
    };
    _lookupCache.set(_lkKey, {
      body: _emptyBody,
      exp: Date.now() + LOOKUP_CACHE_TTL
    });
    return res.json(rotateSession(req, Object.assign({}, _emptyBody)));
  }
  migrateBankEntry(entry);
  entry.exercises = dedupeExerciseList(entry.exercises || []);
  entry.hits = numHits(entry.hits) + 1;
  entry.last_lookup_at = Date.now();
  let targetEx = null;
  if (c) targetEx = (entry.exercises || []).find((ex => String(ex.cate || '') === c)) || null;
  if (!targetEx && cw) targetEx = (entry.exercises || []).find((ex => String(ex.courseware || '') === cw)) || null;
  if (exTitle) {
    const tn = normBankText(exTitle);
    if (!targetEx) targetEx = (entry.exercises || []).find((ex => {
      const en = normBankText(ex.title);
      return en === tn || tn && en && (en.includes(tn) || tn.includes(en));
    })) || null;
  }
  if (targetEx) {
    targetEx.hits = numHits(targetEx.hits) + 1;
    targetEx.last_lookup_at = Date.now();
  }
  const scopedSource = targetEx && targetEx.items && targetEx.items.length ? targetEx.items : entry.items || [];
  adminLog('bank-lookup', {
    ip,
    hwid,
    cate: c,
    subject: subj,
    exercise: exTitle,
    matched: !!targetEx,
    matchedTitle: targetEx ? targetEx.title || '' : '',
    count: scopedSource.length
  });
  const items = scopedSource.map(((it, i) => ({
    index: i + 1,
    qid: it.qid,
    title: it.title,
    stem: it.stem || '',
    answers: it.answers || []
  })));
  const exercises = (entry.exercises || []).map((ex => ({
    key: ex.key,
    title: ex.title || '',
    cate: ex.cate || null,
    courseware: ex.courseware || null,
    count: ex.count || (ex.items || []).length,
    hits: ex.hits || 0,
    items: (ex.items || []).map(((it, i) => ({
      index: i + 1,
      qid: it.qid,
      title: it.title,
      stem: it.stem || '',
      answers: it.answers || []
    })))
  })));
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
    subject: entry.subject || entry.canon && ruleLabelByKey(entry.canon) || subj || null,
    exercise_title: targetEx ? targetEx.title : exTitle || null,
    courseware: targetEx ? targetEx.courseware || cw : entry.courseware || cw,
    count: items.length,
    items,
    exercises
  };
  _lookupCache.set(_lkKey, {
    body,
    exp: Date.now() + LOOKUP_CACHE_TTL
  });
  res.json(rotateSession(req, Object.assign({}, body)));
}));

app.post(API_PREFIX + '/code', (async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'code')) return;
  if (!requireSession(req, res)) return;
  if (hookEnvBlock(req, res)) return;
  if (strictClientGate(req, res, 'code')) return;
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('code:' + ip + '|' + (req.body && req.body.hwid || ''), 10, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu'
  });
  const {key, hwid} = req.body || {};
  if (!key) return res.status(401).json({
    success: false,
    message: 'Missing key'
  });
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'code');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'code')) return;
  const djCode = dumperJudge(key, hwid, ip, deviceNameOf(hwid), 'code');
  if (djCode) {
    if (enforceDumpPermanent(req, res, key, hwid, ip, djCode, deviceNameOf(hwid))) return;
  }
  adminLog('code', {
    key: maskKey(key),
    hwid,
    device: deviceNameOf(hwid),
    ip,
    connectorVersion: CONNECTOR_MODULE_VERSION
  });
  try {
    const payload = {
      success: true,
      encrypted: true,
      connectorVersion: CONNECTOR_MODULE_VERSION,
      connector: buildConnectorPayload(req._token)
    };
    res.json(rotateSession(req, payload));
  } catch (err) {
    console.error('[/code]', err);
    res.status(500).json({
      success: false,
      message: 'Server error'
    });
  }
}));

app.post(API_PREFIX + '/heartbeat', (async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'heartbeat')) return;
  if (hookEnvBlock(req, res)) return;
  const _hbHwid = req.body && req.body.hwid || null;
  if (!reqBypass(req, _hbHwid) && !rateLimit('hb:' + ip + '|' + _hbHwid, 30, 6e4)) return res.status(429).json({
    success: false,
    message: 'Quá nhiều yêu cầu'
  });
  const {key, hwid, fp, device, clientVersion} = req.body || {};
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
      hwid,
      ip,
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
        ip,
        hwid,
        device: v.deviceName,
        reason: v.reason
      });
    } else {
      if (v.ban && AUTO_BAN && !isLoopbackIp(ip) && !realMobileReq(req, hwid)) addBan(ip, hwid, 'heartbeat: ' + v.reason, v.deviceName, 'auto');
      adminLog('heartbeat-block', {
        ip,
        hwid,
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
      ip,
      deviceName: v.deviceName,
      firstSeen: _rdh.firstSeen || Date.now(),
      lastSeen: Date.now()
    });
  }
  const p = reqBypass(req, hwid) ? {
    risk: 'low'
  } : await checkProxyIp(ip);
  if (p.risk === 'high') {
    if (!reqBypass(req, hwid) && HARD_DC_BAN && p.isDC && p.isVPN && !(uaIsMobile(req.headers['user-agent']) || SMART_BAN && isRealMobileDevice(ip, hwid, req.headers['user-agent']))) {
      addBan(ip, hwid, 'heartbeat: proxy/VPN/datacenter + IP datacenter (HARD_DC_BAN)', v.deviceName, 'auto');
      adminLog('proxy-ban', {
        ip,
        hwid,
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
      ip,
      hwid,
      device: v.deviceName,
      reason: 'proxy/VPN (soft, co the la nha mang di dong)',
      org: p.org || ''
    });
  }
  if (keyBlocked(req, res, key, ip, hwid, v.deviceName, 'heartbeat')) return;
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) {
    if (kv.infraError) {
      adminLog('heartbeat-infra-soft', {
        ip,
        hwid,
        message: kv.message || ''
      });
      return res.json({
        ok: true,
        degraded: true,
        t: Date.now(),
        nextCheck: 15e3
      });
    }
    adminLog('heartbeat-block', {
      ip,
      hwid,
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
    premium,
    connectorVersion: CONNECTOR_MODULE_VERSION,
    announce: getAnnouncePayload()
  };
  const cv = parseInt(clientVersion, 10) || 0;
  if (cv === 0 && parseInt(req.body && req.body.connectorVersion || '0', 10) === 0) {
    const dj0 = dumperJudge(key, hwid, ip, v.deviceName, 'heartbeat-zero');
    if (dj0) {
      if (enforceDumpPermanent(req, res, key, hwid, ip, dj0, v.deviceName)) return;
    }
  }
  const ccv = connectorVersion;
  if (ccv < CONNECTOR_MODULE_VERSION) {
    let tok2 = null;
    const sessTok2 = req.headers['x-session'];
    const sess2 = verifySession(sessTok2);
    if (sess2 && sess2.k === key && sess2.h === (hwid || '')) tok2 = sessTok2; else tok2 = signSession({
      k: key,
      h: hwid || '',
      ip,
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
      hwid,
      ip,
      from: ccv,
      to: CONNECTOR_MODULE_VERSION
    });
  }
  res.json(out);
}));

app.post(API_PREFIX + '/lock-report', ((req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('lockrep:' + ip, 10, 6e4)) return res.status(429).json({
    ok: false
  });
  let {hwid, reason, olm_user} = req.body || {};
  const key = req.body && req.body.key;
  if (!hwid || !validHwid(hwid)) return res.status(400).json({
    ok: false,
    message: 'hwid không hợp lệ'
  });
  reason = safeStr(reason, LIMITS.reason);
  olm_user = sanitizeOlmUser(safeStr(olm_user, LIMITS.user));
  const device = req.body && req.body.device || {};
  const devName = device && device.model ? ((device.os || '') + ' ' + device.model).trim() : deviceNameOf(hwid);
  const lrBan = getBanRecord(ip, hwid);
  if (lrBan) {
    return res.json({
      ok: false,
      locked: true,
      banned: true,
      revoked: true,
      reason: lrBan.reason || ''
    });
  }
  adminLog('lock-report', {
    hwid,
    ip,
    device: devName,
    reason: String(reason || '').slice(0, 120),
    olm_user: olm_user || ''
  });
  res.json({
    ok: true,
    t: Date.now()
  });
}));

app.post(API_PREFIX + '/lock-status', ((req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('lockst:' + ip, 30, 6e4)) return res.status(429).json({
    ok: false
  });
  const {hwid} = req.body || {};
  if (hwid && !validHwid(hwid)) return res.json({
    locked: false
  });
  const lb = getBanRecord(ip, hwid);
  if (lb) {
    return res.json({
      locked: true,
      banned: true,
      revoked: true,
      permanent: true,
      reason: lb.reason || '',
      announce: getAnnouncePayload(),
      t: Date.now()
    });
  }
  if (hwid && permaDevices.has(String(hwid))) {
    return res.json({
      locked: true,
      banned: true,
      revoked: true,
      permanent: true,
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
    locked,
    banned: false,
    revoked: false,
    reason: locked ? rec.reason || '' : '',
    announce: getAnnouncePayload(),
    t: Date.now()
  });
}));

function _parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p => {
    const [k, ...v] = p.split('=');
    if (k) out[k.trim()] = decodeURIComponent(v.join('='));
  }));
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
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Admin — GOD MODE v4</title><style>\n*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9}\n.box{width:340px;background:#161b22;border:1px solid #30363d;border-radius:14px;padding:28px;box-shadow:0 0 40px rgba(0,0,0,.6)}\nh1{font-size:18px;margin:0 0 4px;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\n.sub{font-size:11px;color:#8b949e;margin-bottom:20px;font-family:monospace}\nlabel{font-size:11px;color:#8b949e;display:block;margin:10px 0 4px;text-transform:uppercase;letter-spacing:.5px}\ninput{width:100%;padding:11px;background:#0d1117;border:1px solid #30363d;border-radius:8px;color:#00f2fe;font-family:monospace;font-size:14px;outline:none}\ninput:focus{border-color:#00f2fe;box-shadow:0 0 12px rgba(0,242,254,.3)}\nbutton{width:100%;margin-top:18px;padding:12px;border:none;border-radius:8px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:13px;letter-spacing:1px}\nbutton:hover{filter:brightness(1.1)}\n.err{background:rgba(239,35,60,.12);border:1px solid rgba(239,35,60,.4);color:#ef233c;padding:8px;border-radius:6px;font-size:12px;margin-top:12px;text-align:center}\n.aesbox{margin-top:18px;border-top:1px solid #30363d;padding-top:14px}\n.aesbadge{display:flex;align-items:center;gap:9px;padding:11px 13px;border-radius:10px;font-size:12px;font-weight:800;letter-spacing:.4px}\n.aesbadge.on{background:rgba(0,230,118,.10);color:#00e676;border:1px solid rgba(0,230,118,.35)}\n.aesbadge.off{background:rgba(239,35,60,.10);color:#ef233c;border:1px solid rgba(239,35,60,.35)}\n.aesbadge .sdot{width:8px;height:8px;border-radius:50%;background:currentColor;flex:none}\n.aessub{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.5}\n.aessub b{color:#4facfe;font-weight:700}\n.snote b{color:#4facfe;font-weight:700}\n</style></head><body><div class="box">\n<h1>🚀 GOD MODE v4 — ADMIN</h1><div class="sub">// server control panel</div>\n<form method="POST" action="${ADMIN_PATH}/login">\n<label>Tài khoản</label><input name="username" autocomplete="username" autofocus>\n<label>Mật khẩu</label><input type="password" name="password" autocomplete="current-password">\n<button>🔓 ĐĂNG NHẬP</button>\n${msg ? `<div class="err">${_esc(msg)}</div>` : ''}\n</form>\n<div class="aesbox">\n<div class="aesbadge ${__aesOn ? 'on' : 'off'}" id="aes-badge"><span class="sdot"></span><span id="aes-label">🛡 Bảo mật AES — ${__aesOn ? 'ONLINE' : 'OFFLINE'}</span></div>\n<div class="aessub">AES-256-GCM mã hoá gói chặn/lỗi · bảo mật từ index.js: <b id="ext-info">${__ext.loaded ? 'v' + __ext.version + ' · ' + __ext.middlewareCount + ' hook' : 'chưa nạp (' + (__ext.error || 'n/a') + ')'}</b></div>\n</div>\n<script>\n(function(){\n  function __tick(){ fetch('${ADMIN_PATH}/shield-status.json',{cache:'no-store'}).then(function(r){return r.json();}).then(function(d){\n    if(!d) return;\n    var b=document.getElementById('aes-badge');\n    var on=!!(d.modules && d.modules[0] && d.modules[0].on);\n    if(b) b.className='aesbadge '+(on?'on':'off');\n    var l=document.getElementById('aes-label'); if(l) l.textContent='🛡 Bảo mật AES — '+(on?'ONLINE':'OFFLINE');\n    var e=document.getElementById('ext-info');\n    if(e && d.external){ e.textContent = d.external.loaded ? ('v'+d.external.version+' · '+d.external.middlewareCount+' hook') : ('chưa nạp ('+(d.external.error||'n/a')+')'); }\n  }).catch(function(){}); setTimeout(__tick,15000); }\n  setTimeout(__tick,1500);\n  // [v47] chong go lenh console/devtools tren trang admin: dem goi console + phat hien dock, bao ve server qua console-report\n  (function(){\n    var __n=0; var __orig={};\n    ['error','warn','log','debug'].forEach(function(k){ __orig[k]=console[k]; console[k]=function(){ __n++; if(__n>=25){ try{ fetch('${ADMIN_PATH}/console-report',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'n='+__n+'&devtools='+(window.__tlDevtoolsOpen?1:0)+'&ua='+encodeURIComponent(navigator.userAgent)}); }catch(_){} } return __orig[k]&&__orig[k].apply(console,arguments); }; });\n    setInterval(function(){ try{ var dock=(window.outerWidth-window.innerWidth>160)||(window.outerHeight-window.innerHeight>200); if(dock){ __n++; if(__n%10===0){ fetch('${ADMIN_PATH}/console-report',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'devtools=1&n='+__n}); } } }catch(_){} },2000);\n  })();\n})();\n<\/script>\n</div></body></html>`;
}

app.use(((req, res, next) => {
  if (req.method === 'POST' && req.path.startsWith(ADMIN_PATH + '/')) {
    const origin = String(req.headers['origin'] || '').replace(/^https?:\/\//, '').split('/')[0];
    const referer = String(req.headers['referer'] || '').replace(/^https?:\/\//, '').split('/')[0];
    const host = req.get('host') || '';
    const ok = !origin && !referer || origin && origin === host || !origin && referer && (referer === host || referer.endsWith('.' + host));
    if (!ok) {
      adminLog('csrf-block', {
        ip: getClientIp(req),
        path: req.path,
        origin,
        referer,
        host
      });
      return res.status(403).send('CSRF check failed');
    }
  }
  if (req.path.startsWith(ADMIN_PATH)) res.setHeader('Referrer-Policy', 'same-origin');
  next();
}));

app.get(ADMIN_PATH, ((req, res) => {
  if (isAdmin(req)) return res.redirect(ADMIN_PATH + '/dashboard');
  res.send(adminLoginPage(''));
}));

app.post(ADMIN_PATH + '/login', (async (req, res) => {
  const ip = getClientIp(req);
  if (!isLoopbackIp(ip) && HARD_DC_BAN) {
    const pAdmin = await checkProxyIp(ip);
    if (pAdmin.risk === 'high' && pAdmin.isDC) {
      adminLog('admin-login-dc-block', {
        ip,
        org: pAdmin.org || ''
      });
      return res.status(403).send(adminLoginPage('Truy cập từ IP datacenter/proxy bị từ chối.'));
    }
  }
  const _prevLock = adminLockMap.get(ip);
  if (_prevLock && _prevLock.lockedUntil && _prevLock.lockedUntil <= Date.now()) {
    _prevLock.fails = 0;
    adminLockMap.set(ip, _prevLock);
  }
  const lockedNow = adminLockActive(ip);
  if (lockedNow) return res.status(429).send(adminLoginPage(adminLockRemainingText(lockedNow)));
  const {username, password} = req.body || {};
  const _uEq = timingSafeEqStr(safeStr(username, 80), ADMIN_USER);
  const _pEq = verifyPass(String(password || ''), ADMIN_HASH);
  if (!_uEq) verifyPass(String(password || ''), ADMIN_HASH);
  if (_uEq && _pEq) {
    adminLockMap.delete(ip);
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
      ip
    });
    return res.redirect(ADMIN_PATH + '/dashboard');
  }
  const lockEntry = adminLockMap.get(ip) || {
    fails: 0,
    tier: 0,
    lockedUntil: 0
  };
  lockEntry.fails += 1;
  if (lockEntry.fails >= 3) {
    lockEntry.tier = Math.min(lockEntry.tier + 1, ADMIN_LOCK_TIER_MIN.length);
    const mins = ADMIN_LOCK_TIER_MIN[lockEntry.tier - 1];
    lockEntry.lockedUntil = Date.now() + mins * 60 * 1e3;
    adminLockMap.set(ip, lockEntry);
    adminLog('admin-lockout', {
      ip,
      fails: lockEntry.fails,
      tier: lockEntry.tier,
      minutes: mins
    });
    return res.status(429).send(adminLoginPage(`❌ Sai ${lockEntry.fails} lần liên tiếp → khoá ${mins} phút (bậc ${lockEntry.tier}). Hết khoá, nếu tiếp tục sai thời gian khoá sẽ tăng lên bậc tiếp theo.`));
  }
  adminLockMap.set(ip, lockEntry);
  res.status(401).send(adminLoginPage('Sai tài khoản hoặc mật khẩu.'));
}));

app.get(ADMIN_PATH + '/shield-status.json', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Shield', 'aes256gcm');
  res.json(shieldStatus());
}));

app.post(ADMIN_PATH + '/console-report', ((req, res) => {
  if (!rateLimit('crep:' + getClientIp(req), 30, 6e4)) return res.status(429).end();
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
}));

app.get(ADMIN_PATH + '/logout', ((req, res) => {
  const tok = _parseCookies(req)['god_admin'];
  if (tok) adminSessions.delete(tok);
  res.setHeader('Set-Cookie', `god_admin=; Path=${ADMIN_PATH}; HttpOnly; Max-Age=0; SameSite=Strict`);
  res.redirect(ADMIN_PATH);
}));

function adminDashboardPage(msg) {
  const upt = Math.floor(process.uptime());
  const uptStr = Math.floor(upt / 3600) + 'h ' + Math.floor(upt % 3600 / 60) + 'm ' + upt % 60 + 's';
  const lockActive = [ ...lockedScripts.values() ].filter((x => x.status === 'locked')).length;
  const __sh = shieldStatus();
  const __shOn = __sh.modules.filter((function(m) {
    return m.on;
  })).length;
  const __shTotal = __sh.modules.length;
  const secInfo = {
    reqSign: REQ_SIGN,
    antiShare: ANTI_SHARE,
    shareCount: SHARE_DETECT_COUNT,
    fakeCount: FAKE_REQ_COUNT,
    fireCount: FIRE_ATTACK_COUNT
  };
  const logRows = ADMIN_LOG.slice(0, ADMIN_LOG_MAX).map((e => `<tr>\n<td style="font-family:monospace;font-size:10px;color:#8b949e">${_esc(new Date(e.t).toLocaleString('vi-VN'))}</td>\n<td><span style="color:${e.type === 'verify' ? '#4facfe' : e.type === 'process' ? '#00e676' : e.type === 'ban' || e.type === 'reject' ? '#ef233c' : '#ffc107'}">${_esc(e.type)}</span></td>\n<td style="font-family:monospace">${_esc(e.device || '')}</td>\n<td style="font-family:monospace;font-size:10px">${_esc(e.hwid || '')}</td>\n<td style="font-size:10px">${_esc(e.ip || '')}</td>\n<td>${e.success === undefined ? '—' : e.success ? '<span style="color:#00e676">✅</span>' : '<span style="color:#ef233c">❌</span>'}</td>\n<td style="font-family:monospace;font-size:10px">${_esc(e.olm_user || '')}</td>\n<td style="font-size:10px;max-width:180px;overflow:hidden;text-overflow:ellipsis">${_esc(e.message || (e.questions ? e.questions + ' câu' : '') || e.reason || '')}</td>\n</tr>`)).join('');
  const banRows = [ ...banned.entries() ].slice(0, 50).map((([k, v]) => `<tr>\n<td style="font-family:monospace;font-size:11px">${_esc(k)}</td>\n<td style="font-size:11px">${_esc(v.device || '')}</td>\n<td style="font-size:10px">${v.by === 'admin' ? '🔒 ADMIN' : 'auto'}</td>\n<td style="font-size:11px;color:#ef233c">${_esc(v.reason || '')}</td>\n<td style="font-size:10px;color:#8b949e">${_esc(new Date(v.t || 0).toLocaleString('vi-VN'))}</td>\n<td><form method="POST" action="${ADMIN_PATH}/unban" style="display:inline"><input type="hidden" name="key" value="${_esc(k)}"><button style="padding:4px 10px;font-size:10px;margin:0" class="danger">MỞ KHOÁ</button></form></td>\n</tr>`)).join('');
  const permaRows = [ ...permaDevices ].map((function(id) {
    return '<tr><td style="font-family:monospace;color:#fca5a5">' + _esc(id) + '</td><td><form method="POST" action="' + ADMIN_PATH + '/unban" class="inline"><input type="hidden" name="key" value="dev:' + _esc(id) + '"><button style="padding:4px 10px;font-size:10px" class="danger">🔓 MỞ KHOÁ</button></form></td></tr>';
  })).join('');
  const devRows = [ ...devices.entries() ].slice(0, 50).map((([hwid, d]) => `<tr>\n<td style="font-family:monospace;font-size:11px">${_esc(hwid)}</td>\n<td style="font-size:11px;color:#00f2fe">${_esc(d.name || '')}</td>\n<td style="font-size:10px">${_esc(d.os || '')} ${_esc(d.model || '')}</td>\n<td style="font-size:10px">${_esc(d.ip || '')}</td>\n<td style="font-size:10px;color:#8b949e">${_esc(new Date(d.lastSeen || 0).toLocaleString('vi-VN'))}</td>\n<td><form method="POST" action="${ADMIN_PATH}/ban-device" class="inline" onsubmit="return confirm('Khoá TOÀN DIỆN thiết bị này? Mọi IP sẽ bị chặn vĩnh viễn.')"><input type="hidden" name="hwid" value="${_esc(hwid)}"><button style="padding:3px 9px;font-size:10px" class="danger">🛑 Khoá</button></form></td>\n</tr>`)).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Dashboard — GOD MODE Admin v4</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1150px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:20px;margin:0;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}\n.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px}\n.card .lbl{font-size:10px;color:#8b949e;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}\n.card .val{font-size:14px;font-weight:700;font-family:monospace;color:#00f2fe;word-break:break-all}\n.card .val.ok{color:#00e676}.card .val.bad{color:#ef233c}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#4facfe;text-transform:uppercase;letter-spacing:1px}\nform.inline{display:flex;gap:8px;flex-wrap:wrap;align-items:center}\ninput{padding:9px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#00f2fe;font-family:monospace;font-size:12px;outline:none;min-width:160px}\nbutton{padding:9px 16px;border:none;border-radius:6px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:12px}\nbutton.danger{background:linear-gradient(135deg,#d90429,#ef233c)}\nbutton.warn{background:linear-gradient(135deg,#f59e0b,#ef4444)}\n.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px}\n.msg.ok{background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}\n.msg.warn{background:rgba(255,193,7,.1);border:1px solid rgba(255,193,7,.3);color:#ffc107}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:6px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n.toggle-row{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:10px}\n.toggle{display:flex;align-items:center;gap:8px;font-size:12px;background:#0d1117;border:1px solid #30363d;padding:8px 12px;border-radius:8px}\n.toggle .st{font-weight:700}\n.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}\n@media(max-width:800px){.grid2{grid-template-columns:1fr}}\n</style></head><body><div class="wrap">\n<div class="top"><h1>⚙️ GOD MODE v4 — ADMIN DASHBOARD</h1><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 KHO ĐÁP ÁN (${answerBank.size} môn · ${[ ...answerBank.values() ].reduce(((s, e) => s + ((e.exercises || []).length || 0)), 0)} bài tập)</a>\n<a href="${ADMIN_PATH}/locked" style="color:#ffc107;text-decoration:none;font-size:12px;border:1px solid rgba(255,193,7,.4);padding:6px 12px;border-radius:6px">🔒 TAB KHOÁ SCRIPT LẠ (${lockActive})</a>\n<a href="${ADMIN_PATH}/chess" style="color:#7ee787;text-decoration:none;font-size:12px;border:1px solid rgba(126,231,135,.4);padding:6px 12px;border-radius:6px">♟️ CHESS.COM (${CHESS_STATS.total} lượt phân tích)</a><a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a></div></div>\n${msg ? `<div class="msg ${msg.includes('thành công') || msg.includes('OK') || msg.includes('✅') ? 'ok' : 'warn'}">${_esc(msg)}</div>` : ''}\n<div class="cards">\n<div class="card"><div class="lbl">Trạng thái server</div><div class="val ok">● ĐANG CHẠY</div></div>\n<div class="card"><div class="lbl">Uptime</div><div class="val">${uptStr}</div></div>\n<div class="card"><div class="lbl">Ẩn API Prefix</div><div class="val">${_esc(API_PREFIX)}</div></div>\n<div class="card"><div class="lbl">Auto-ban</div><div class="val ${AUTO_BAN ? 'ok' : 'bad'}">${AUTO_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Chặn kèo script VM (chỉ VM/proxy/desktop)</div><div class="val ${BLOCK_VM_SCRIPT ? 'warn' : 'ok'}">${BLOCK_VM_SCRIPT ? '🛑 Chặn VM/proxy (mobile vẫn OK)' : '✅ Bình thường'}</div></div>\n<div class="card"><div class="lbl">Tài khoản OLM bị ban</div><div class="val" style="color:#ef4444">${olmBans.size}</div></div>\n<div class="card"><div class="lbl">HARD_DC_BAN (proxy/VM gọi API→ban)</div><div class="val ${HARD_DC_BAN ? 'ok' : 'bad'}">${HARD_DC_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">SAFE_MODE (chống ban nhầm — auto-ban chỉ log)</div><div class="val ${SAFE_MODE ? 'ok' : 'bad'}">${SAFE_MODE ? 'BẬT (an toàn)' : 'TẮT (nguy cơ ban nhầm)'}</div></div>\n<div class="card"><div class="lbl">SMART_BAN heuristic (máy ảo/proxy)</div><div class="val ${SMART_BAN ? 'ok' : 'bad'}">${SMART_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Ban thủ công (vĩnh viễn)</div><div class="val" style="color:#ef4444">Chỉ admin gỡ</div></div>\n<div class="card"><div class="lbl">Thiết bị thật đã nhận diện</div><div class="val" style="color:#4facfe">${realDevices.size} máy</div></div>\n<div class="card"><div class="lbl">DUMPER_GUARD (phát hiện dump→ban key)</div><div class="val ${DUMPER_GUARD ? 'ok' : 'bad'}">${DUMPER_GUARD ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Key đã khoá (revoke)</div><div class="val bad">${BANNED_KEYS.size} key</div></div>\n<div class="card"><div class="lbl">Thiết bị khoá toàn diện (mọi IP)</div><div class="val bad">${permaDevices.size} máy</div></div>\n<div class="card"><div class="lbl">Thông báo xuống script</div><div class="val ${ANNOUNCE.enabled && ANNOUNCE.message ? 'ok' : ''}">${ANNOUNCE.enabled && ANNOUNCE.message ? 'BẬT (' + _esc(ANNOUNCE.level) + ')' : 'TẮT'}</div></div>\n${SECRET === DEFAULT_SECRET ? '<div class="card" style="grid-column:1/-1;border-color:#ef4444"><div class="lbl" style="color:#ef4444">⚠️ SECRET MẶC ĐỊNH ĐÃ RÒ RỈ — đặt env GODMODE_SECRET NGAY</div></div>' : ''}\n<div class="card"><div class="lbl">Chỉ Android/iOS</div><div class="val ${MOBILE_ONLY ? 'ok' : 'bad'}">${MOBILE_ONLY ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Đang bị khoá</div><div class="val bad">${banned.size} IP/thiết bị</div></div>\n<div class="card"><div class="lbl">Thiết bị đã kết nối</div><div class="val">${devices.size}</div></div>\n<div class="card"><div class="lbl">Lưu trữ ban vĩnh viễn</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (bền vững)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>\n<div class="card"><div class="lbl">Lưu trữ log hoạt động</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (không mất khi restart)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>\n<div class="card"><div class="lbl">Khoá script lạ (mở được)</div><div class="val ${lockActive ? 'bad' : 'ok'}"><a href="${ADMIN_PATH}/locked" style="color:inherit;text-decoration:none">${lockActive} đang khoá</a></div></div>\n<div class="card"><div class="lbl">🛡 Bảo mật AES (AES-256-GCM)</div><div class="val ${__shOn === __shTotal ? 'ok' : 'bad'}">${__shOn}/${__shTotal} ONLINE</div></div>\n<div class="card"><div class="lbl">Chữ ký request (anti-fake)</div><div class="val ${secInfo.reqSign ? 'ok' : 'bad'}">${secInfo.reqSign ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Anti-share key</div><div class="val ${secInfo.antiShare ? 'ok' : 'bad'}">${secInfo.antiShare ? 'BẬT' : 'TẮT'} • ${secInfo.shareCount} phát hiện</div></div>\n<div class="card"><div class="lbl">Tấn công fake/fire</div><div class="val ${secInfo.fakeCount + secInfo.fireCount ? 'bad' : 'ok'}">${secInfo.fakeCount} fake • ${secInfo.fireCount} fire</div></div>\n</div>\n\n<div class="panel">\n<h2>🎛 BẬT / TẮT BẢO MẬT</h2>\n<div class="toggle-row">\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="autoBan"><button class="${AUTO_BAN ? 'warn' : ''}">${AUTO_BAN ? '⛔ TẮT auto-ban' : '✅ BẬT auto-ban'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="mobileOnly"><button class="${MOBILE_ONLY ? 'warn' : ''}">${MOBILE_ONLY ? '📴 TẮT chỉ-mobile' : '📱 BẬT chỉ-mobile'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="banDesktop"><button class="${BAN_DESKTOP ? 'warn' : ''}">${BAN_DESKTOP ? '💻 TẮT ban desktop' : '💻 BẬT ban desktop'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="blockVmScript"><button class="${BLOCK_VM_SCRIPT ? 'warn' : ''}" style="${BLOCK_VM_SCRIPT ? 'background:linear-gradient(135deg,#f59e0b,#eab308)' : ''}">${BLOCK_VM_SCRIPT ? '🛑 ĐANG chặn VM/proxy (Android/iOS vẫn OK) — bấm để TẮT' : '🔓 BẬT chặn kèo script VM (chỉ chặn VM/proxy/desktop)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="hardDcBan"><button class="${HARD_DC_BAN ? 'warn' : ''}">${HARD_DC_BAN ? '🌐 TẮT HARD_DC_BAN' : '🌐 BẬT HARD_DC_BAN (proxy/VM→ban)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="safeMode"><button class="${SAFE_MODE ? '' : 'warn'}">${SAFE_MODE ? '🛡️ TẮT SAFE_MODE (cho phép ban cứng)' : '🛡️ BẬT SAFE_MODE (chống ban nhầm)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="smartBan"><button class="${SMART_BAN ? '' : 'warn'}">${SMART_BAN ? '🧠 TẮT SMART_BAN' : '🧠 BẬT SMART_BAN (chỉ ban máy ảo/proxy)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="dumperGuard"><button class="${DUMPER_GUARD ? 'warn' : ''}">${DUMPER_GUARD ? '🕵️ TẮT DUMPER_GUARD' : '🕵️ BẬT DUMPER_GUARD (dump→ban key)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="bankey"><input name="key" placeholder="KEY cần khoá (revoke)" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#ef4444,#b91c1c)">🔨 Khoá key</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="unbankey"><input name="key" placeholder="KEY cần mở khoá" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#22c55e,#15803d)">🔓 Mở khoá key</button></form>\n<div class="panel" style="margin-top:16px;border-color:rgba(239,68,68,.4)">\n<h2 style="color:#ef4444">🚫 BAN TÀI KHOẢN OLM (phút / ngày / tháng / vĩnh viễn)</h2>\n<form method="POST" action="${ADMIN_PATH}/olm-ban" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;margin-bottom:14px">\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Tài khoản OLM (email/username)</label>\n<input name="olm_user" required placeholder="vd: user@olm.vn" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:200px;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Thời gian</label>\n<input name="value" type="number" min="1" value="1" style="width:70px;padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Đơn vị</label>\n<select name="unit" style="padding:7px 8px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">\n<option value="minute">Phút</option>\n<option value="day" selected>Ngày</option>\n<option value="month">Tháng</option>\n<option value="permanent">Vĩnh viễn</option>\n</select></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Lý do</label>\n<input name="reason" placeholder="Vi phạm điều khoản" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:180px;font-size:12px"></div>\n<button type="submit" style="background:linear-gradient(135deg,#ef4444,#b91c1c);padding:8px 18px">🚫 BAN</button>\n</form>\n<div style="font-size:10px;color:#8b949e;margin-bottom:8px">💡 Khi BAN: script trên server tự check — người dùng đăng nhập tài khoản OLM bị ban sẽ thấy thông báo <b style="color:#fca5a5">TÀI KHOẢN OLM ĐÃ BỊ CẤM</b> full-screen. Ban hết hạn tự gỡ. Chọn "Vĩnh viễn" = không hết hạn.</div>\n<table><thead><tr><th>Tài khoản OLM</th><th>Thời gian còn lại</th><th>Lý do</th><th>Thời gian ban</th><th>Thao tác</th></tr></thead>\n<tbody id="olm-ban-tbody"><tr><td colspan="5" class="empty">Đang tải...</td></tr></tbody></table>\n</div>\n<script>\nfunction _escOl(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction _unbanOl(olm){\n  var fd=new URLSearchParams(); fd.append('olm_user', olm);\n  fetch('${ADMIN_PATH}/olm-unban',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8'},body:fd.toString()}).then(function(){ _refreshOl(); }).catch(function(){ _refreshOl(); });\n}\ndocument.addEventListener('click',function(e){ var b=e.target&&e.target.closest?e.target.closest('button[data-olm-unban]'):null; if(b){ _unbanOl(decodeURIComponent(b.getAttribute('data-olm-unban')||'')); } });\nfunction _renderOl(d){\n  var tb=document.getElementById('olm-ban-tbody');\n  var list=(d&&d.list)||[];\n  if(!list.length){ tb.innerHTML='<tr><td colspan="5" style="text-align:center;color:#00e676;padding:16px;font-size:12px">✅ Chưa có tài khoản OLM nào bị ban.</td></tr>'; return; }\n  var html='';\n  list.forEach(function(r){\n    html+='<tr style="background:rgba(239,68,68,.05)">';\n    html+='<td style="font-family:monospace;font-size:11px;color:#fca5a5">'+_escOl(r.olm)+'</td>';\n    html+='<td style="font-size:11px;color:#ef4444;font-weight:700">'+(r.permanent?'♾️ VĨNH VIÊN':('⏳ '+_escOl(r.remain)))+'</td>';\n    html+='<td style="font-size:10px;color:#ffc107;max-width:180px">'+_escOl(r.reason||'')+'</td>';\n    html+='<td style="font-size:10px;color:#8b949e;font-family:monospace">'+(r.t?new Date(r.t).toLocaleString('vi-VN'):'')+'</td>';\n    html+='<td><button data-olm-unban="'+encodeURIComponent(r.olm)+'" style="background:linear-gradient(135deg,#00b09b,#96c93d)">🔓 UNBAN</button></td>';\n    html+='</tr>';\n  });\n  tb.innerHTML=html;\n}\nfunction _refreshOl(){ fetch('${ADMIN_PATH}/olm-bans.json').then(function(r){return r.json();}).then(function(d){_renderOl(d);setTimeout(_refreshOl,5000);}).catch(function(){setTimeout(_refreshOl,5000);}); }\n_refreshOl();\n<\/script>\n</div>\n<div class="hint">Auto-ban: khoá vĩnh viễn IP+thiết bị khi phát hiện máy ảo/proxy/VPN/trình duyệt giả. Chỉ-mobile: chỉ chấp nhận Android/iOS thật. Ban desktop: khoá cả máy tính (mặc định tắt — chỉ từ chối).</div>\n</div>\n\n<div class="grid2">\n<div class="panel">\n<h2>🔑 ĐỔI MẬT KHẨU ADMIN</h2>\n<form method="POST" action="${ADMIN_PATH}/change-password" class="inline" style="flex-direction:column;align-items:stretch">\n<input type="password" name="old" placeholder="Mật khẩu hiện tại" required>\n<input type="password" name="new" placeholder="Mật khẩu mới (tối thiểu 6 ký tự)" required>\n<input type="password" name="confirm" placeholder="Xác nhận mật khẩu mới" required>\n<button>💾 ĐỔI MẬT KHẨU</button>\n</form>\n<div class="hint">Mật khẩu được lưu dạng hash scrypt (không bao giờ lưu plaintext). Sau khi đổi, mọi phiên đăng nhập khác sẽ bị đăng xuất.${KV_ENABLED ? ' Đã lưu vào KV — tồn tại qua restart.' : ' ⚠️ Chưa có KV — đổi mật khẩu sẽ mất khi server restart (đặt env KV_REST_API_URL + KV_REST_API_TOKEN để bền vững).'}</div>\n</div>\n<div class="panel">\n<h2>🛡 ĐỔI SECRET (ẩn API + ký phiên)</h2>\n<form method="POST" action="${ADMIN_PATH}/set-secret" class="inline" style="flex-direction:column;align-items:stretch">\n<input name="secret" placeholder="64 ký tự hex (hoặc để trống = random)" value="">\n<button class="warn">⚠️ ĐỔI SECRET (sẽ đổi API prefix)</button>\n</form>\n<div class="hint">⚠️ Khi đổi SECRET, API prefix thay đổi → PHẢI cập nhật API_SECRET trong connector userscript cho khớp, nếu không script sẽ không kết nối được.${KV_ENABLED ? ' Đã lưu vào KV.' : ' ⚠️ Mất khi restart nếu không có KV.'}</div>\n</div>\n</div>\n\n\n<div class="panel" style="border-color:rgba(79,172,254,.4)">\n<h2 style="color:#4facfe">📢 THÔNG BÁO XUỐNG SCRIPT (hiển thị toàn màn hình trên thiết bị người dùng)</h2>\n<form method="POST" action="${ADMIN_PATH}/announce-save" style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end">\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Mức</label>\n<select name="level" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">\n<option value="info"${ANNOUNCE.level === 'info' ? ' selected' : ''}>ℹ️ Thông tin</option>\n<option value="warn"${ANNOUNCE.level === 'warn' ? ' selected' : ''}>⚠️ Cảnh báo</option>\n<option value="error"${ANNOUNCE.level === 'error' ? ' selected' : ''}>⛔ Lỗi / bảo trì</option>\n<option value="blocked"${ANNOUNCE.level === 'blocked' ? ' selected' : ''}>🚫 Chặn (không nút đóng)</option>\n</select></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Tiêu đề</label>\n<input name="title" value="${_esc(ANNOUNCE.title)}" placeholder="VD: Bảo trì hệ thống 22h00" style="min-width:220px"></div>\n<div style="flex:1;min-width:260px"><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Nội dung</label>\n<textarea name="message" rows="3" placeholder="Nội dung thông báo hiển thị giữa màn hình..." style="width:100%;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px;font-family:inherit">${_esc(ANNOUNCE.message)}</textarea></div>\n<div style="display:flex;flex-direction:column;gap:6px">\n<label style="font-size:11px;color:#c9d1d9;display:flex;gap:6px;align-items:center"><input type="checkbox" name="enabled" value="on"${ANNOUNCE.enabled ? ' checked' : ''}> Bật hiển thị</label>\n<button style="background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117">💾 Lưu & đẩy xuống</button>\n</div>\n</form>\n<form method="POST" action="${ADMIN_PATH}/announce-clear" style="margin-top:8px"><button class="danger" style="font-size:11px;padding:6px 12px">🧺 Tắt & xoá thông báo</button></form>\n<div class="hint">Thông báo đi kèm attest/heartbeat/lock-status; connector v38+ vẽ overlay toàn màn hình gọn đẹp. Mức <b>blocked</b> không cho đóng.</div>\n</div>\n<div class="panel" style="border-color:rgba(239,68,68,.45)">\n<h2 style="color:#ef4444">🛑 KHOÁ TOÀN DIỆN THIẾT BỊ (HWID) — MỌI IP ĐỀU VĨNH VIỄN</h2>\n<form method="POST" action="${ADMIN_PATH}/ban-device" class="inline">\n<input name="hwid" placeholder="HWID thiết bị (vd: HW2334B90D)" required>\n<input name="reason" placeholder="Lý do" value="vi phạm">\n<button class="danger">🚫 KHOÁ TOÀN DIỆN</button>\n</form>\n<div class="hint">Khi khoá: HWID + mọi IP thiết bị từng dùng và IP sau này đều bị chặn; script thu dọn dữ liệu và chặn chạy. Chỉ admin mở khoá thủ công trong danh sách bên dưới.</div>\n${permaDevices.size ? '<table style="margin-top:10px"><thead><tr><th>HWID vĩnh viễn</th><th>Thao tác</th></tr></thead><tbody>' + permaRows + '</tbody></table>' : '<div style="font-size:12px;color:#8b949e;padding:6px">Chưa có thiết bị nào bị khoá toàn diện.</div>'}\n</div>\n<div class="panel">\n<h2>🚫 DANH SÁCH BỊ KHOÁ VĨNH VIỄN (IP + THIẾT BỊ)</h2>\n<form method="POST" action="${ADMIN_PATH}/unban-all" style="margin-bottom:10px" onsubmit="return confirm('Mở khoá TẤT CẢ IP/thiết bị bị khoá + xóa cache IP? Các thiết bị bị khoá nhầm sẽ hoạt động lại ngay.')"><button type="submit" style="background:linear-gradient(135deg,#00b09b,#96c93d);padding:10px 20px;font-size:13px;font-weight:bold">🔓 MỞ KHOÁ TẤT CẢ (reset thiết bị bị khoá)</button></form>\n${banned.size === 0 ? '<div style="font-size:12px;color:#8b949e;padding:8px">Chưa có thiết bị/IP nào bị khoá.</div>' : `<table><thead><tr><th>Đối tượng</th><th>Tên máy</th><th>Nguồn</th><th>Lý do</th><th>Thời gian</th><th></th></tr></thead><tbody>${banRows}</tbody></table>`}\n<h2 style="margin-top:16px">➕ KHOÁ THỦ CÔNG</h2>\n<form method="POST" action="${ADMIN_PATH}/ban" class="inline">\n<input name="target" placeholder="IP hoặc HWID (vd: 1.2.3.4 hoặc HW1234ABCD)" required>\n<input name="reason" placeholder="Lý do" value="manual">\n<button class="danger">🚫 KHOÁ</button>\n</form>\n</div>\n\n<div class="panel">\n<h2>📱 THIẾT BỊ ĐÃ KẾT NỐI (tên máy)</h2>\n <a href="${ADMIN_PATH}/devices" style="color:#4facfe;text-decoration:none;font-size:11px;border:1px solid rgba(79,172,254,.4);padding:4px 10px;border-radius:6px;margin-left:10px">📱 Xem tab Thiết bị & OLM & Môn →</a>\n${devices.size === 0 ? '<div style="font-size:12px;color:#8b949e;padding:8px">Chưa có thiết bị nào xác thực thành công.</div>' : `<table><thead><tr><th>HWID</th><th>Tên máy</th><th>Hệ điều hành</th><th>IP cuối</th><th>Lần cuối</th><th></th></tr></thead><tbody>${devRows}</tbody></table>`}\n</div>\n\n<div class="panel">\n<h2>📜 LOG GẦN NHẤT (có tên máy gửi lên server) — ${ADMIN_LOG.length} bản ghi${KV_ENABLED ? ' · 💾 KV bền vững' : ''}</h2>\n<table><thead><tr><th>Thời gian</th><th>Loại</th><th>Tên máy</th><th>HWID</th><th>IP</th><th>OK</th><th>OLM User</th><th>Chi tiết</th></tr></thead>\n<tbody>${logRows || '<tr><td colspan="7" style="text-align:center;color:#8b949e">Chưa có request nào.</td></tr>'}</tbody></table>\n<div class="hint">verify = nhập key • attest = xác thực thiết bị/mạng • process = giải mã đáp án • fire = nộp bài • ban/reject = bị khoá/từ chối${KV_ENABLED ? ' • 💾 Log được lưu vào KV bền vững — không mất khi restart/cold start.' : ' • ⚠️ Chưa có KV — log mất khi restart; đặt KV_REST_API_URL + KV_REST_API_TOKEN để bền vững.'}</div>\n</div>\n</div></body></html>`;
}

app.get(ADMIN_PATH + '/dashboard', (async (req, res) => {
  if (!requireAdmin(req, res)) return;
  try {
    await kvSaveLogs();
    await ensureKvLogsLoaded();
  } catch (_) {}
  res.send(adminDashboardPage(req.query.msg || ''));
}));

function adminLockedPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>🔒 Khoá Script Lạ — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1200px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#ef233c,#ffc107);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#ffc107;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.bad .n{color:#ef233c}.stat.ok .n{color:#00e676}.stat.info .n{color:#4facfe}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:#161b22}\ntr.locked-row{background:rgba(239,35,60,.05)}\n.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace}\n.badge.locked{background:rgba(239,35,60,.15);color:#ef233c;border:1px solid rgba(239,35,60,.4)}\n.badge.unlocked{background:rgba(0,230,118,.12);color:#00e676;border:1px solid rgba(0,230,118,.4)}\nbutton{padding:5px 10px;border:none;border-radius:5px;color:#fff;font-weight:700;cursor:pointer;font-size:10px;margin-right:4px;margin-bottom:3px}\nbutton.unlock{background:linear-gradient(135deg,#00b09b,#96c93d)}\nbutton.relock{background:linear-gradient(135deg,#f59e0b,#ef4444)}\nbutton.del{background:rgba(139,148,158,.2);color:#8b949e;border:1px solid #30363d}\nbutton:hover{filter:brightness(1.15)}\n.empty{text-align:center;color:#8b949e;padding:24px;font-size:12px}\n.mono{font-family:monospace;font-size:10px;word-break:break-all}\n.reason{color:#ffc107;font-size:10px;max-width:200px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n#refresh-ind{font-size:10px;color:#00e676;font-family:monospace}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>🔒 THIẾT BỊ BỊ KHOÁ DO PHÁT HIỆN SCRIPT LẠ</h1>\n<div style="display:flex;gap:8px;align-items:center">\n<span id="refresh-ind">● tự động refresh mỗi 5s</span>\n<a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n<div class="stats">\n<div class="stat bad"><div class="n" id="st-locked">—</div><div>Đang bị khoá</div></div>\n<div class="stat ok"><div class="n" id="st-unlocked">—</div><div>Đã mở khoá</div></div>\n<div class="stat info"><div class="n" id="st-total">—</div><div>Tổng lượt báo cáo</div></div>\n</div>\n<div class="panel">\n<h2>📋 DANH SÁCH (tự động cập nhật khi có thiết bị bị khoá)</h2>\n<table><thead><tr>\n<th>Trạng thái</th><th>Thời gian khoá</th><th>Tên máy / Thiết bị</th><th>HWID</th><th>IP</th><th>Key</th><th>OLM User</th><th>Lý do</th><th>Lần check cuối</th><th>Thao tác</th>\n</tr></thead><tbody id="tbody"><tr><td colspan="10" class="empty">Đang tải...</td></tr></tbody></table>\n<div class="hint">💡 Khi bấm <b style="color:#00e676">MỞ KHOÁ</b>: thiết bị đó sẽ tự động hoạt động lại trong vòng ~20s (script polling server), key được giữ nguyên — người dùng KHÔNG cần nhập lại key. Bấm <b style="color:#ffc107">KHOÁ LẠI</b> để khoá lại thiết bị đã mở. <b>XOÁ</b> = xoá bản ghi (cũng có tác dụng mở khoá).</div>\n</div>\n</div>\n<script>\nfunction fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}\nfunction esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction act(hwid, action){\n  fetch('${ADMIN_PATH}/api/locked/'+action, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({hwid:hwid})})\n    .then(function(){ refresh(); })\n    .catch(function(){});\n}\nfunction render(d){\n  document.getElementById('st-locked').textContent = d.lockedActive||0;\n  document.getElementById('st-total').textContent = d.count||0;\n  document.getElementById('st-unlocked').textContent = (d.count||0)-(d.lockedActive||0);\n  var tb = document.getElementById('tbody');\n  var list = d.locked||[];\n  if(!list.length){ tb.innerHTML = '<tr><td colspan="10" class="empty">✅ Chưa có thiết bị nào bị khoá do script lạ.</td></tr>'; return; }\n  var html = '';\n  list.forEach(function(r){\n    var isLocked = r.status==='locked';\n    html += '<tr class="'+(isLocked?'locked-row':'')+'">';\n    html += '<td><span class="badge '+(isLocked?'locked':'unlocked')+'">'+(isLocked?'🔒 ĐANG KHOÁ':'✅ ĐÃ MỞ')+'</span></td>';\n    html += '<td class="mono">'+fmt(r.t)+'</td>';\n    html += '<td style="color:#00f2fe">'+esc(r.device||'')+'</td>';\n    html += '<td class="mono">'+esc(r.hwid||'')+'</td>';\n    html += '<td class="mono" style="color:#ffc107">'+esc(r.ip||'')+'</td>';\n    html += '<td class="mono">'+esc(r.keyMasked||'')+'</td>';\n    html += '<td class="mono">'+esc(r.olm_user||'')+'</td>';\n    html += '<td class="reason">'+esc(r.reason||'')+'</td>';\n    html += '<td class="mono">'+fmt(r.lastSeen)+'</td>';\n    html += '<td>';\n    if(isLocked){ html += '<button class="unlock" onclick="act(\\''+esc(r.hwid)+'\\',\\'unlock\\')">🔓 MỞ KHOÁ</button>'; }\n    else { html += '<button class="relock" onclick="act(\\''+esc(r.hwid)+'\\',\\'lock\\')">🔒 KHOÁ LẠI</button>'; }\n    html += '<button class="del" onclick="act(\\''+esc(r.hwid)+'\\',\\'delete\\')">🗑 XOÁ</button>';\n    html += '</td></tr>';\n  });\n  tb.innerHTML = html;\n}\nfunction refresh(){\n  fetch('${ADMIN_PATH}/api/locked')\n    .then(function(r){return r.json();})\n    .then(function(d){ render(d); setTimeout(refresh, 5000); })\n    .catch(function(){ setTimeout(refresh, 5000); });\n}\nrefresh();\n<\/script>\n</body></html>`;
}

function adminAnswersPage(msg, query) {
  query = query || {};
  const all = [ ...answerBank.values() ].sort(((a, b) => (b.updated_at || 0) - (a.updated_at || 0)));
  all.forEach((e => migrateBankEntry(e)));
  const qText = String(query.q || '').trim();
  const fSubject = String(query.subject || '').trim();
  const qNorm = normBankText(qText);
  let entries = all.slice();
  if (fSubject) entries = entries.filter((e => entryCanon(e) === fSubject || normBankText(e.subject) === normBankText(fSubject) || String(e.cate || '') === fSubject));
  if (qNorm) entries = entries.filter((e => {
    if (normBankText(bankSubjectDisplay(e)).includes(qNorm)) return true;
    return (e.exercises || []).some((ex => normBankText(ex.title).includes(qNorm) || (ex.items || []).some((it => normBankText(it.title || '').includes(qNorm)))));
  }));
  const groups = new Map;
  entries.forEach((e => {
    const key = entryCanon(e) || normBankText(e.subject) || 'cate::' + (e.cate || e.key);
    if (!groups.has(key)) groups.set(key, {
      label: bankSubjectDisplay(e),
      entries: []
    });
    const g = groups.get(key);
    const lab = bankSubjectDisplay(e);
    if (lab && (!g.label || /^Môn /.test(g.label) || lab.length > String(g.label).length)) g.label = lab;
    g.entries.push(e);
  }));
  let _bankAllEx = [];
  entries.forEach((e => {
    _bankAllEx = _bankAllEx.concat(e.exercises || []);
  }));
  _bankAllEx = dedupeExerciseList(_bankAllEx);
  const totalEx = _bankAllEx.length;
  const totalQ = _bankAllEx.reduce(((s, ex) => s + (ex.count || (ex.items || []).length || 0)), 0);
  const totalHits = entries.reduce(((s, e) => s + numHits(e.hits)), 0);
  const subjectOpts = [];
  const seenS = new Set;
  all.forEach((e => {
    const lab = bankSubjectDisplay(e);
    const k = entryCanon(e) || normBankText(lab);
    if (k && !seenS.has(k)) {
      seenS.add(k);
      subjectOpts.push({
        k,
        lab
      });
    }
  }));
  const groupCards = [ ...groups.entries() ].map((([gk, g]) => {
    let _gExList = [];
    g.entries.forEach((e => {
      _gExList = _gExList.concat(e.exercises || []);
    }));
    _gExList = dedupeExerciseList(_gExList);
    const gEx = _gExList.length;
    const gQ = _gExList.reduce(((s, ex) => s + (ex.count || (ex.items || []).length || 0)), 0);
    let exHtml = '';
    _gExList.forEach((ex => {
      const owner = g.entries.find((e => (e.exercises || []).some((x => x === ex)))) || g.entries[0];
      const qa = (ex.items || []).map(((it, i) => '<div class="qa"><span class="qn">Câu ' + (i + 1) + '</span> ' + _esc(it.stem || it.title || '') + ' <span class="ans">→ ' + _esc((it.answers || []).join(' | ')) + '</span></div>')).join('');
      const ownerKey = owner ? owner.key : '';
      exHtml += '<details class="ex"><summary><span class="ex-t">📝 ' + _esc(ex.title || 'Bài tập chưa rõ tên') + '</span><span class="ex-meta">' + (ex.count || 0) + ' câu · ' + (ex.hits || 0) + ' lượt' + (ex.courseware ? ' · cw ' + _esc(ex.courseware) : '') + '</span></summary><div class="qa-wrap">' + (qa || '<div class="empty-mini">Chưa có đáp án.</div>') + '<form method="POST" action="' + ADMIN_PATH + '/answers/exercise-delete" class="ex-del"><input type="hidden" name="key" value="' + _esc(ownerKey) + '"><input type="hidden" name="exKey" value="' + _esc(ex.key) + '"><button class="danger sm">🗑 Xoá bài tập này</button></form></div></details>';
    }));
    const allCates = [ ...new Set(g.entries.flatMap((e => [ e.cate, ...(e.exercises || []).map((ex => ex.cate)) ])).filter(Boolean).map(String)) ];
    const actHtml = g.entries.map((e => '<div class="entry-row">' + allCates.map((c => '<span class="chip">cate: ' + _esc(c) + '</span>')).join('') + (e.olm_user ? '<span class="chip user">' + _esc(e.olm_user) + '</span>' : '') + '<a href="' + ADMIN_PATH + '/answers/item-export?key=' + encodeURIComponent(e.key) + '&format=txt" download class="btn mini blue">📄 TXT</a>' + '<a href="' + ADMIN_PATH + '/answers/item-export?key=' + encodeURIComponent(e.key) + '&format=json" download class="btn mini green">⬇️ JSON</a>' + '<form method="POST" action="' + ADMIN_PATH + '/answers/delete" class="inline"><input type="hidden" name="key" value="' + _esc(e.key) + '"><button class="danger sm">🗑 Xoá môn này</button></form></div>')).join('');
    return '<div class="subj-card"><div class="subj-head"><div class="subj-name">📚 ' + _esc(g.label) + '</div><div class="subj-counts">' + gEx + ' bài tập · ' + gQ + ' câu</div></div><div class="ex-list">' + (exHtml || '<div class="empty-mini">Chưa có bài tập.</div>') + '</div><div class="subj-actions">' + actHtml + '</div></div>';
  })).join('');
  const subjectOptsHtml = subjectOpts.map((o => '<option value="' + _esc(o.k) + '"' + (fSubject === o.k ? ' selected' : '') + '>' + _esc(o.lab) + '</option>')).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>📚 Kho Đáp Án Theo Môn — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1280px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#00e676,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#00e676;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.ok .n{color:#00e676}.stat.info .n{color:#4facfe}\n.filter-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}\n.filter-bar select,.filter-bar input{padding:8px 10px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;font-size:12px;outline:none}\n.filter-bar input{min-width:260px}\nbutton{padding:6px 12px;border:none;border-radius:6px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:11px}\nbutton.danger{background:linear-gradient(135deg,#d90429,#ef233c)}\nbutton.sm{padding:4px 10px;font-size:10px}\n.btn{display:inline-block;text-decoration:none;padding:4px 10px;font-size:10px;font-weight:700;border-radius:5px}\n.btn.mini.blue{background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117}\n.btn.mini.green{background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff}\n.btn.reset{color:#8b949e;border:1px solid #30363d;padding:6px 12px;border-radius:6px;font-size:11px}\n.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}\n.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:14px}\n.subj-card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px}\n.subj-head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;border-bottom:1px solid #21262d;padding-bottom:8px}\n.subj-name{font-size:14px;font-weight:800;color:#00e676}\n.subj-counts{font-size:10px;color:#4facfe;font-family:monospace}\n.chip{display:inline-block;background:#0d1117;border:1px solid #30363d;border-radius:4px;padding:2px 7px;font-size:9.5px;color:#8b949e;font-family:monospace}\n.chip.user{color:#fca5a5;border-color:rgba(239,68,68,.35)}\n.ex-list{display:flex;flex-direction:column;gap:8px;max-height:520px;overflow-y:auto;padding-right:2px}\ndetails.ex{background:#0d1117;border:1px solid #21262d;border-radius:8px;padding:8px}\ndetails.ex summary{cursor:pointer;display:flex;flex-direction:column;gap:3px}\n.ex-t{font-size:12px;font-weight:700;color:#c9d1d9}\n.ex-meta{font-size:10px;color:#8b949e}\n.qa-wrap{margin-top:8px;display:flex;flex-direction:column;gap:4px}\n.qa{font-size:11px;color:#c9d1d9;line-height:1.5;border-left:2px solid rgba(79,172,254,.35);padding-left:8px}\n.qa .qn{color:#4facfe;font-weight:700;font-family:monospace}\n.qa .ans{color:#ffd166;font-weight:700}\n.ex-del{margin-top:8px}\n.subj-actions{display:flex;gap:6px;flex-wrap:wrap;align-items:center;border-top:1px solid #21262d;padding-top:8px}\n.entry-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}\n.inline{display:inline;margin:0}\n.empty-mini{font-size:11px;color:#8b949e;padding:6px}\n.empty{text-align:center;color:#8b949e;padding:30px;font-size:13px;grid-column:1/-1}\n.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px;background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}\n.hint{font-size:10px;color:#8b949e;margin-top:14px;line-height:1.7}\n.promo-banner{margin:12px 0;padding:12px 16px;border-radius:10px;background:linear-gradient(135deg,rgba(255,193,7,.14),rgba(239,68,68,.14));border:1px solid rgba(255,193,7,.45);color:#ffd166;font-weight:700;font-size:12.5px;text-align:center;letter-spacing:.3px}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>📚 KHO ĐÁP ÁN THEO MÔN — BÀI TẬP → CÂU HỎI / ĐÁP ÁN</h1>\n<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n${msg ? `<div class="msg">${_esc(msg)}</div>` : ''}\n<div class="stats">\n<div class="stat info"><div class="n">${groups.size}</div><div>Môn (cột)</div></div>\n<div class="stat info"><div class="n">${totalEx}</div><div>Bài tập</div></div>\n<div class="stat ok"><div class="n">${totalQ}</div><div>Tổng câu trả lời</div></div>\n<div class="stat info"><div class="n">${totalHits.toLocaleString('vi-VN')}</div><div>Lượt tra cứu</div></div>\n<div class="stat ${KV_ENABLED || BANK_FILE_OK ? 'ok' : ''}"><div class="n">${KV_ENABLED ? 'KV' : BANK_FILE_OK ? 'FILE' : 'MEMORY'}</div><div>${KV_ENABLED ? 'Lưu bền vững qua restart' : BANK_FILE_OK ? 'Lưu file cục bộ, bền vững qua restart' : 'Chưa có lưu trữ bền vững — mất khi restart'}</div></div>\n</div>\n<div class="promo-banner">📢 THUÊ KEY — IB TÁO GIÁ HẠT RẺ &nbsp;·&nbsp; ✍️ by THIÊN TAI TÙ TỘI</div>\n<div class="panel">\n<h2>🔍 LỌC MÔN HỌC / TÌM BÀI TẬP</h2>\n<form method="GET" action="${ADMIN_PATH}/answers" class="filter-bar">\n<select name="subject"><option value="">— Tất cả môn —</option>${subjectOptsHtml}</select>\n<input name="q" value="${_esc(qText)}" placeholder="Tìm theo tên bài tập / nội dung câu hỏi...">\n<button type="submit">🔎 Lọc / Tìm</button>\n<a class="btn reset" href="${ADMIN_PATH}/answers">↺ Xoá lọc</a>\n</form>\n<div class="toolbar">\n<a href="${ADMIN_PATH}/answers/export.json" download style="background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;text-decoration:none;padding:8px 14px;border-radius:6px;font-size:11px;font-weight:700">⬇️ Toàn bộ — JSON</a>\n<a href="${ADMIN_PATH}/answers/export.txt" download style="background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117;text-decoration:none;padding:8px 14px;border-radius:6px;font-size:11px;font-weight:700">⬇️ Toàn bộ — TXT</a>\n<span style="font-size:10px;color:#8b949e">📥 TXT đọc được ngay; JSON để sao lưu/khôi phục cấu trúc môn → bài tập → câu hỏi.</span>\n<form method="POST" action="${ADMIN_PATH}/answers/clear-all" class="inline" onsubmit="return confirm('Xoá TOÀN BỘ kho đáp án? Không thể hoàn tác.')">\n<button class="danger">🧹 Xoá toàn bộ kho đáp án</button>\n</form>\n</div>\n<div class="hint">💡 Mỗi môn học là một <b>cột/thẻ riêng</b>; bên trong liệt kê từng <b>bài tập</b> (tên bài tập được script tự lấy), mở từng bài tập để xem <b>câu hỏi + đáp án</b>. Kho tự lưu mỗi lần máy user giải đáp án (route /process). Script chờ 6s (thử lại 20s, 45s) rồi tra kho khi đang ở <b>trang bài tập</b>; trang danh sách/lớp học sẽ không tra kho.</div>\n</div>\n<div class="grid">${groupCards || '<div class="empty">✅ Chưa có dữ liệu. Khi script giải đáp án trên trang bài tập, môn → bài tập → đáp án sẽ tự hiển thị ở đây.</div>'}</div>\n<div class="hint">🗑 <b>Xoá môn này</b> = xoá toàn bộ bài tập thuộc dòng môn (cate) đó; <b>Xoá bài tập này</b> = xoá đúng một bài tập. Thẻ môn hiển thị cả tài khoản nguồn (nếu có) và link tải TXT/JSON riêng.</div>\n</div></body></html>`;
}

function adminDevicesPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>📱 Thiết bị & OLM — GOD MODE Admin</title><style>\n*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}\n.wrap{max-width:1200px;margin:0 auto}\n.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}\nh1{font-size:18px;margin:0;background:linear-gradient(90deg,#00f2fe,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}\na.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}\na.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}\n.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}\n.panel h2{font-size:13px;margin:0 0 12px;color:#00f2fe;text-transform:uppercase;letter-spacing:1px}\n.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}\n.stat .n{font-size:20px;font-weight:900;font-family:monospace}\n.stat.info .n{color:#4facfe}.stat.ok .n{color:#00e676}\ntable{width:100%;border-collapse:collapse;font-size:11px}\nth,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}\nth{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px;position:sticky;top:0;background:#161b22}\n.mono{font-family:monospace;font-size:10px;word-break:break-all}\n.empty{text-align:center;color:#8b949e;padding:24px;font-size:12px}\n.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.6}\n#refresh-ind{font-size:10px;color:#00e676;font-family:monospace}\n.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace;background:rgba(79,172,254,.15);color:#4facfe;border:1px solid rgba(79,172,254,.4)}\n</style></head><body><div class="wrap">\n<div class="top">\n<h1>📱 THIẾT BỊ & TÀI KHOẢN OLM & MÔN ĐANG LÀM</h1>\n<div style="display:flex;gap:8px;align-items:center">\n<span id="refresh-ind">● tự động refresh mỗi 5s</span>\n<a href="${ADMIN_PATH}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>\n<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>\n<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a>\n</div>\n</div>\n<div class="stats">\n<div class="stat info"><div class="n" id="st-dev">—</div><div>Thiết bị hoạt động</div></div>\n<div class="stat ok"><div class="n" id="st-olm">—</div><div>Có tài khoản OLM</div></div>\n</div>\n<div class="panel">\n<h2>📋 DANH SÁCH (tự động cập nhật)</h2>\n<table><thead><tr>\n<th>Tên máy</th><th>HWID</th><th>IP</th><th>Tài khoản OLM</th><th>Môn (id_cate)</th><th>Chế độ làm bài</th><th>Lần hoạt động cuối</th>\n</tr></thead><tbody id="tbody"><tr><td colspan="7" class="empty">Đang tải...</td></tr></tbody></table>\n<div class="hint">💡 Cột <b>Tài khoản OLM</b> được ghi nhận khi user đăng nhập key (gửi kèm olm_user). Cột <b>Môn (id_cate)</b> + <b>Chế độ</b> được ghi nhận khi user nộp bài (/fire) — id_cate là mã môn của OLM. Thiết bị không hoạt động quá 24h tự biến mất.</div>\n</div>\n</div>\n<script>\nfunction fmt(t){try{return new Date(t).toLocaleString('vi-VN');}catch(e){return '';}}\nfunction esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction modeLabel(m){ if(!m) return '—'; if(m==='exam') return '📝 Kiểm tra (exam)'; if(m==='video') return '🎬 Video'; return '✏️ Luyện tập (practice)'; }\nfunction render(d){\n  document.getElementById('st-dev').textContent = d.count||0;\n  document.getElementById('st-olm').textContent = d.withOlm||0;\n  var tb = document.getElementById('tbody');\n  var list = d.list||[];\n  if(!list.length){ tb.innerHTML = '<tr><td colspan="7" class="empty">✅ Chưa có thiết bị nào hoạt động. Khi user đăng nhập key & nộp bài sẽ hiện ở đây.</td></tr>'; return; }\n  var html = '';\n  list.forEach(function(r){\n    html += '<tr>';\n    html += '<td style="color:#00f2fe">'+esc(r.device||'')+'</td>';\n    html += '<td class="mono">'+esc(r.hwid||'')+'</td>';\n    html += '<td class="mono" style="color:#ffc107">'+esc(r.ip||'')+'</td>';\n    html += '<td class="mono" style="color:#fca5a5;font-weight:700">'+(r.olm_user?esc(r.olm_user):'<span style="color:#8b949e">— chưa gửi</span>')+'</td>';\n    html += '<td class="mono">'+(r.id_cate?('<span class="badge">'+esc(r.id_cate)+'</span>'):'<span style="color:#8b949e">—</span>')+'</td>';\n    html += '<td style="font-size:10px">'+modeLabel(r.mode)+'</td>';\n    html += '<td class="mono">'+fmt(r.lastSeen)+'</td>';\n    html += '</tr>';\n  });\n  tb.innerHTML = html;\n}\nfunction refresh(){\n  fetch('${ADMIN_PATH}/api/devices')\n    .then(function(r){return r.json();})\n    .then(function(d){ render(d); setTimeout(refresh, 5000); })\n    .catch(function(){ setTimeout(refresh, 5000); });\n}\nrefresh();\n<\/script>\n</body></html>`;
}

app.get(ADMIN_PATH + '/devices', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminDevicesPage());
}));

app.get(ADMIN_PATH + '/api/devices', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const now = Date.now();
  const DAY = 24 * 3600 * 1e3;
  const list = [];
  let withOlm = 0;
  const all = new Set;
  deviceActivity.forEach(((v, k) => all.add(k)));
  devices.forEach(((v, k) => all.add(k)));
  all.forEach((hwid => {
    const act = deviceActivity.get(hwid) || {};
    const dev = devices.get(hwid) || {};
    const lastSeen = act.lastSeen || dev.lastSeen || 0;
    if (lastSeen && now - lastSeen > DAY) return;
    if (act.olm_user) withOlm++;
    list.push({
      hwid,
      device: act.device || dev.name || '',
      ip: act.ip || dev.ip || '',
      olm_user: act.olm_user || '',
      id_cate: act.id_cate || '',
      mode: act.mode || '',
      id_user: act.id_user || '',
      lastSeen
    });
  }));
  list.sort(((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0)));
  res.json({
    list: list.slice(0, 200),
    count: list.length,
    withOlm
  });
}));

app.get(ADMIN_PATH + '/answers', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminAnswersPage(req.query.msg || '', req.query));
}));

app.get(ADMIN_PATH + '/answers.json', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [ ...answerBank.values() ].sort(((a, b) => (b.updated_at || 0) - (a.updated_at || 0)));
  list.forEach((e => migrateBankEntry(e)));
  sanitizeBankHits();
  res.json({
    list
  });
}));

// ─── [v14] TRANG ADMIN CHESS.COM: engine phân tích chạy trên server, client chỉ hiển thị ───
app.get(ADMIN_PATH + '/chess', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const msg = String(req.query.msg || '');
  const rows = CHESS_STATS.recent.map((function(r) {
    return '<tr><td class="mono">' + _esc(new Date(r.t).toLocaleString('vi-VN')) + '</td>' +
      '<td class="mono">' + _esc(r.key) + '</td>' +
      '<td class="mono">' + _esc(r.ip) + '</td>' +
      '<td style="color:#00e676;font-weight:700;font-family:monospace">' + _esc(r.move || '—') + '</td>' +
      '<td>' + r.score + '</td><td>d' + r.depth + '</td>' +
      '<td class="mono fen">' + _esc(r.fen) + '</td></tr>';
  })).join('');
  const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>♟️ Chess.com — GOD MODE Admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#0d1117;font-family:'Segoe UI',system-ui,sans-serif;color:#c9d1d9;padding:20px}
.wrap{max-width:1180px;margin:0 auto}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;flex-wrap:wrap;gap:8px}
h1{font-size:18px;margin:0;background:linear-gradient(90deg,#7ee787,#4facfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
a.back{color:#4facfe;text-decoration:none;font-size:12px;border:1px solid rgba(79,172,254,.4);padding:6px 12px;border-radius:6px}
a.logout{color:#ef233c;text-decoration:none;font-size:12px;border:1px solid rgba(239,35,60,.4);padding:6px 12px;border-radius:6px}
.panel{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;margin-bottom:16px}
.panel h2{font-size:13px;margin:0 0 12px;color:#7ee787;text-transform:uppercase;letter-spacing:1px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 16px;font-size:12px}
.stat .n{font-size:20px;font-weight:900;font-family:monospace}.stat.ok .n{color:#00e676}.stat.info .n{color:#4facfe}.stat.bad .n{color:#ef233c}
table{width:100%;border-collapse:collapse;font-size:11px}
th,td{padding:7px 8px;text-align:left;border-bottom:1px solid #21262d;vertical-align:top}
th{color:#8b949e;font-size:10px;text-transform:uppercase;letter-spacing:.5px}
.mono{font-family:monospace;font-size:10px;word-break:break-all}
.fen{max-width:280px;color:#8b949e}
button{padding:9px 16px;border:none;border-radius:6px;background:linear-gradient(135deg,#00b09b,#96c93d);color:#fff;font-weight:700;cursor:pointer;font-size:12px}
button.warn{background:linear-gradient(135deg,#f59e0b,#ef4444)}
a.btn{display:inline-block;text-decoration:none;padding:8px 14px;border-radius:6px;font-size:12px;font-weight:700;background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117}
.msg{padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px;background:rgba(0,230,118,.1);border:1px solid rgba(0,230,118,.3);color:#00e676}
.hint{font-size:10px;color:#8b949e;margin-top:8px;line-height:1.7}
.badge{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;font-family:monospace}
.badge.on{background:rgba(0,230,118,.15);color:#00e676;border:1px solid rgba(0,230,118,.4)}
.badge.off{background:rgba(239,68,68,.15);color:#ef233c;border:1px solid rgba(239,68,68,.4)}
</style></head><body><div class="wrap">
<div class="top"><h1>♟️ CHESS.COM — ENGINE GỢI Ý NƯỚC ĐI (PHÂN TÍCH CHẠY Ở SERVER)</h1>
<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
<a class="back" href="${ADMIN_PATH}/dashboard">⬅ VỀ DASHBOARD</a>
<a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a></div></div>
${msg ? '<div class="msg">' + _esc(msg) + '</div>' : ''}
<div class="stats">
<div class="stat ${CHESS_ENABLED ? 'ok' : 'bad'}"><div class="n">${CHESS_ENABLED ? 'BẬT' : 'TẮT'}</div><div>Phân tích server</div></div>
<div class="stat info"><div class="n">${CHESS_STATS.total}</div><div>Tổng lượt phân tích</div></div>
<div class="stat info"><div class="n">${CHESS_STATS.byKey.size}</div><div>Key đã dùng</div></div>
<div class="stat info"><div class="n">${CHESS_STATS.recent.length}</div><div>Bản ghi gần nhất</div></div>
<div class="stat ${CHESS_MODULE_SRC ? 'ok' : 'bad'}"><div class="n">${CHESS_MODULE_SRC ? CHESS_MODULE_SRC.length : 0}</div><div>Bytes module client</div></div>
</div>
<div class="panel">
<h2>🎛 ĐIỀU KHIỂN</h2>
<form method="POST" action="${ADMIN_PATH}/chess/toggle" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px">
<button class="${CHESS_ENABLED ? 'warn' : ''}">${CHESS_ENABLED ? '⛔ TẮT engine Chess.com' : '✅ BẬT engine Chess.com'}</button>
<span class="badge ${CHESS_ENABLED ? 'on' : 'off'}">${CHESS_ENABLED ? '● ONLINE' : '● OFFLINE'}</span>
<a class="btn" href="/loader.chess.bundle.js" download>⬇️ Tải script Chess.com (userscript)</a>
<a class="btn" href="${API_PREFIX}/loader.chess.bundle.js" download style="filter:grayscale(.4)">🔁 Bản qua API prefix</a>
</form>
<div class="hint">💡 Toàn bộ tính toán nước đi (minimax + material + vị trí quân) chạy trên <b>server</b> qua route <code>/chess/analyze</code>; script trên chess.com chỉ gửi FEN bàn cờ, nhận kết quả đã mã hoá AES-256-GCM và vẽ mũi tên gợi ý. Không còn Stockfish/engine local trên trình duyệt.</div>
</div>
<div class="panel">
<h2>🧾 LỊCH SỬ GỢI Ý (60 bản ghi gần nhất)</h2>
<table><thead><tr><th>Thời gian</th><th>Key</th><th>IP</th><th>Nước gợi ý</th><th>Điểm</th><th>Depth</th><th>FEN</th></tr></thead>
<tbody>${rows || '<tr><td colspan="7" style="text-align:center;color:#8b949e;padding:16px;font-size:12px">Chưa có lượt phân tích nào.</td></tr>'}</tbody></table>
</div>
</div></body></html>`;
  res.send(html);
}));

app.get(ADMIN_PATH + '/api/chess/stats', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  res.json({
    enabled: CHESS_ENABLED,
    total: CHESS_STATS.total,
    keys: CHESS_STATS.byKey.size,
    recent: CHESS_STATS.recent
  });
}));

app.post(ADMIN_PATH + '/chess/toggle', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  CHESS_ENABLED = !CHESS_ENABLED;
  try { adminLog('chess-toggle', { enabled: CHESS_ENABLED }); } catch (_) {}
  res.redirect(ADMIN_PATH + '/chess?msg=' + encodeURIComponent(CHESS_ENABLED ? 'Đã BẬT engine gợi ý Chess.com.' : 'Đã TẮT engine gợi ý Chess.com.'));
}));

app.post(ADMIN_PATH + '/answers/delete', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const k = String(req.body && req.body.key || '');
  const _e = answerBank.get(k);
  if (_e) {
    tombMark('subject', k);
    if (_e.cate) tombMark('subject', 'cate::' + _e.cate);
    if (_e.canon) tombMark('subject', 'canon::' + _e.canon);
    (_e.exercises || []).forEach((ex => ex && tombMark('exercise', ex.key)));
    answerBank.delete(k);
    kvSaveState();
    adminLog('bank-delete', {
      key: k
    });
  }
  res.redirect(ADMIN_PATH + '/answers?msg=' + encodeURIComponent('Đã xoá kho môn: ' + k));
}));

app.post(ADMIN_PATH + '/answers/exercise-delete', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const k = String(req.body && req.body.key || '');
  const exKey = String(req.body && req.body.exKey || '');
  const entry = answerBank.get(k);
  if (entry && Array.isArray(entry.exercises)) {
    tombMark('exercise', exKey);
    entry.exercises = entry.exercises.filter((ex => ex && ex.key !== exKey));
    migrateBankEntry(entry);
    if (!entry.exercises.length) answerBank.delete(k);
    kvSaveState();
    adminLog('bank-exercise-delete', {
      key: k,
      exKey
    });
  }
  res.redirect(ADMIN_PATH + '/answers?msg=' + encodeURIComponent('Đã xoá bài tập khỏi kho.'));
}));

app.post(ADMIN_PATH + '/answers/clear-all', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const n = answerBank.size;
  bankTombstones.set('subject::*', Date.now());
  answerBank.clear();
  kvSaveState();
  adminLog('bank-clear', {
    entries: n
  });
  res.redirect(ADMIN_PATH + '/answers?msg=' + encodeURIComponent('Đã xoá toàn bộ kho đáp án (' + n + ' môn).'));
}));

function answersExportPayload() {
  const list = [ ...answerBank.values() ].sort(((a, b) => (b.updated_at || 0) - (a.updated_at || 0)));
  list.forEach((e => migrateBankEntry(e)));
  const subjects = list.map((e => ({
    key: e.key,
    subject: e.subject || '',
    subject_label: bankSubjectDisplay(e),
    cate: e.cate || null,
    courseware: e.courseware || null,
    olm_user: e.olm_user || '',
    sources: e.sources || [],
    count: dedupeExerciseList(e.exercises || []).reduce(((s2, ex) => s2 + (ex.count || (ex.items || []).length || 0)), 0),
    hits: numHits(e.hits),
    created_at: e.created_at || 0,
    updated_at: e.updated_at || 0,
    exercises: dedupeExerciseList(e.exercises || []).map((ex => ({
      key: ex.key,
      title: ex.title || '',
      cate: ex.cate || null,
      courseware: ex.courseware || null,
      count: ex.count || (ex.items || []).length || 0,
      hits: numHits(ex.hits),
      updated_at: ex.updated_at || 0,
      items: (ex.items || []).map((it => ({
        index: it.index,
        qid: it.qid || null,
        title: it.title || '',
        stem: it.stem || '',
        answers: it.answers || []
      })))
    }))),
    items: (e.items || []).map((it => ({
      index: it.index,
      qid: it.qid || null,
      title: it.title || '',
      stem: it.stem || '',
      answers: it.answers || []
    })))
  })));
  return {
    exported_at: (new Date).toISOString(),
    total_subjects: subjects.length,
    total_exercises: subjects.reduce(((s, x) => s + (x.exercises || []).length), 0),
    total_questions: subjects.reduce(((s, x) => s + x.count), 0),
    subjects
  };
}

function answersToText(payload) {
  const L = [];
  const bar = '═══════════════════════════════════════════════════';
  L.push(bar);
  L.push('  📚 KHO ĐÁP ÁN THEO MÔN — GOD MODE ADMIN');
  L.push('  Xuất lúc: ' + (new Date).toLocaleString('vi-VN'));
  L.push('  Tổng môn: ' + payload.total_subjects + ' | Tổng bài tập: ' + (payload.total_exercises || 0) + ' | Tổng câu: ' + payload.total_questions);
  L.push(bar);
  (payload.subjects || []).forEach(((s, si) => {
    L.push('');
    L.push('╔════════ MÔN ' + (si + 1) + ': ' + (s.subject_label || s.subject || s.cate || s.key) + ' ════════╗');
    if (s.cate) L.push('  🆔 ID_CATE (môn): ' + s.cate);
    if (s.courseware) L.push('  🆔 ID_COURSEWARE: ' + s.courseware);
    if (s.olm_user) L.push('  👤 Tài khoản nguồn: ' + s.olm_user);
    L.push('  📊 Bài tập: ' + (s.exercises || []).length + ' · Câu: ' + s.count + ' · Lượt tra: ' + s.hits);
    if (s.updated_at) L.push('  🔄 Cập nhật: ' + new Date(s.updated_at).toLocaleString('vi-VN'));
    const exList = s.exercises && s.exercises.length ? s.exercises : [ {
      title: 'Bài tập',
      items: s.items || []
    } ];
    exList.forEach(((ex, ei) => {
      L.push('');
      L.push('  📝 Bài tập ' + (ei + 1) + ': ' + (ex.title || 'Chưa rõ tên') + ' (' + (ex.count || (ex.items || []).length) + ' câu)');
      L.push('  ' + '─'.repeat(44));
      (ex.items || []).forEach(((it, i) => {
        const stem = String(it.stem || it.title || '');
        const answers = (it.answers || []).filter((a => a && a !== 'Không tự động trích xuất được.' && a !== 'Lỗi giải mã' && a !== 'Dữ liệu câu hỏi quá lớn — bỏ qua'));
        L.push('  ❓ Câu ' + (i + 1) + (it.qid ? ' [qid:' + it.qid + ']' : ''));
        if (stem) L.push('     Câu hỏi: ' + stem);
        const ansText = answers.length ? answers.join('  |  ') : '(Chưa có đáp án)';
        L.push('  ✅ **ĐÁP ÁN: ' + ansText + '**');
      }));
    }));
  }));
  L.push('');
  L.push(bar);
  L.push('  📢 THUÊ KEY — IB TÁO GIÁ HẠT RẺ');
  L.push('  ✍️  by THIÊN TAI TÙ TỘI');
  L.push(bar);
  return L.join('\n') + '\n';
}

function exportStamp() {
  return (new Date).toISOString().slice(0, 19).replace(/[:T]/g, '-');
}

app.get(ADMIN_PATH + '/answers/export.json', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const payload = answersExportPayload();
  adminLog('bank-export', {
    scope: 'all',
    format: 'json',
    subjects: payload.total_subjects,
    questions: payload.total_questions,
    ip: getClientIp(req)
  });
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="kho-dap-an-' + exportStamp() + '.json"');
  res.send(Buffer.from(JSON.stringify(payload, null, 2), 'utf8'));
}));

app.get(ADMIN_PATH + '/answers/export.txt', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const payload = answersExportPayload();
  adminLog('bank-export', {
    scope: 'all',
    format: 'txt',
    subjects: payload.total_subjects,
    questions: payload.total_questions,
    ip: getClientIp(req)
  });
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="kho-dap-an-' + exportStamp() + '.txt"');
  res.send(Buffer.from(answersToText(payload), 'utf8'));
}));

app.get(ADMIN_PATH + '/answers/item-export', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const key = safeStr(req.query && req.query.key || '', 80);
  const fmt = String(req.query && req.query.format || 'txt').toLowerCase();
  let entry = answerBank.get(key) || null;
  if (!entry) entry = [ ...answerBank.values() ].find((e => String(e.cate || '') === key || entryCanon(e) === key || normBankText(e.subject) === normBankText(key) || (e.exercises || []).some((ex => String(ex.cate || '') === key)))) || null;
  if (!entry) return res.status(404).send('Khong tim thay mon: ' + key);
  const payload = answersExportPayload();
  const subj = payload.subjects.find((s => s.key === entry.key)) || payload.subjects[0];
  const safeKey = String(key).replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 60) || 'mon';
  adminLog('bank-export', {
    scope: 'item',
    format: fmt,
    key,
    questions: subj.count,
    ip: getClientIp(req)
  });
  if (fmt === 'json') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="dap-an-mon-' + safeKey + '-' + exportStamp() + '.json"');
    res.send(Buffer.from(JSON.stringify(subj, null, 2), 'utf8'));
  } else {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="dap-an-mon-' + safeKey + '-' + exportStamp() + '.txt"');
    res.send(Buffer.from(answersToText({
      total_subjects: 1,
      total_exercises: (subj.exercises || []).length,
      total_questions: subj.count,
      subjects: [ subj ]
    }), 'utf8'));
  }
}));

app.get(ADMIN_PATH + '/locked', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  res.send(adminLockedPage());
}));

app.post(ADMIN_PATH + '/change-password', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const {old, new: npass, confirm} = req.body || {};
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
}));

app.post(ADMIN_PATH + '/toggle', ((req, res) => {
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
  } else if (flag === 'dumperGuard') {
    DUMPER_GUARD = !DUMPER_GUARD;
    msg = DUMPER_GUARD ? '✅ Đã BẬT DUMPER_GUARD (phát hiện dump → ban key+hwid+ip).' : '⚠️ Đã TẮT DUMPER_GUARD.';
  } else if (flag === 'bankey') {
    const kk = String(req.body && req.body.key || '').trim().toUpperCase();
    if (kk) {
      BANNED_KEYS.add(kk);
      kvSaveState();
      msg = '🔨 Đã KHOÁ key ' + maskKey(kk) + ' — mọi chức năng dùng key này bị server từ chối (revoke) và client tự xoá dữ liệu.';
    } else msg = 'Thiếu key để khoá.';
  } else if (flag === 'unbankey') {
    const uk = String(req.body && req.body.key || '').trim().toUpperCase();
    if (uk && BANNED_KEYS.delete(uk)) {
      kvSaveState();
      msg = '🔓 Đã MỞ KHOÁ key ' + maskKey(uk) + '.';
    } else msg = 'Không tìm thấy key để mở khoá.';
  }
  kvSaveState();
  adminLog('admin', {
    action: 'toggle:' + flag,
    value: flag === 'autoBan' ? AUTO_BAN : flag === 'mobileOnly' ? MOBILE_ONLY : flag === 'banDesktop' ? BAN_DESKTOP : flag === 'blockVmScript' ? BLOCK_VM_SCRIPT : flag === 'hardDcBan' ? HARD_DC_BAN : flag === 'safeMode' ? SAFE_MODE : flag === 'smartBan' ? SMART_BAN : flag === 'dumperGuard' ? DUMPER_GUARD : req.body && req.body.key || '',
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent(msg));
}));

app.post(ADMIN_PATH + '/unban', ((req, res) => {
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
}));

app.post(ADMIN_PATH + '/unban-all', ((req, res) => {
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
}));

app.post(ADMIN_PATH + '/ban', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const target = String(req.body && req.body.target || '').trim();
  const reason = String(req.body && req.body.reason || 'manual').trim();
  if (!target) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Thiếu đối tượng khoá!'));
  const ipLike = /^\d+\.\d+\.\d+\.\d+$/.test(target);
  if (!ipLike && validHwid(target)) {
    banDevicePerma(target, reason, deviceNameOf(target));
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã KHOÁ TOÀN DIỆN thiết bị ' + target + ' — mọi IP của máy này bị chặn vĩnh viễn.'));
  }
  const key = target.includes(':') ? target : ipLike ? 'ip:' + target : 'dev:' + target;
  const nowBan = Date.now();
  banned.set(key, {
    reason,
    device: '',
    t: nowBan,
    by: 'admin',
    revokedAt: nowBan
  });
  kvSaveState();
  adminLog('admin', {
    action: 'ban',
    target: key,
    reason,
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã khoá: ' + key));
}));

app.post(ADMIN_PATH + '/ban-device', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && (req.body.hwid || req.body.target) || '').trim();
  const reason = String(req.body && req.body.reason || 'admin-ban-device').trim();
  const wantsJson = (req.headers.accept || '').includes('application/json') || req.body && req.body.json === '1';
  if (!hwid) {
    if (wantsJson) return res.json({
      ok: false,
      message: 'Thieu HWID'
    });
    return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('Thieu HWID thiet bi!'));
  }
  banDevicePerma(hwid, reason, deviceNameOf(hwid));
  if (wantsJson) return res.json({
    ok: true,
    hwid,
    ips: knownIpsOfHwid(hwid)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('Da khoa toan dien thiet bi ' + hwid + ' (moi IP).'));
}));

app.post(ADMIN_PATH + '/announce-save', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const enabled = String(req.body && req.body.enabled || '') === 'on' || String(req.body && req.body.enabled || '') === '1';
  const level = [ 'info', 'warn', 'error', 'blocked' ].includes(String(req.body && req.body.level || '')) ? String(req.body.level) : 'info';
  const title = safeStr(req.body && req.body.title, 120).slice(0, 120);
  const message = safeStr(req.body && req.body.message, 2e3).slice(0, 2e3);
  ANNOUNCE = {
    enabled,
    level,
    title,
    message,
    updatedAt: Date.now(),
    by: getClientIp(req)
  };
  kvSaveState();
  adminLog('admin', {
    action: 'announce-save',
    enabled,
    level,
    title
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent(enabled ? 'Da bat thong bao xuong script (' + level + ').' : 'Da luu (tat hien thi).'));
}));

app.post(ADMIN_PATH + '/announce-clear', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  ANNOUNCE.enabled = false;
  ANNOUNCE.message = '';
  kvSaveState();
  adminLog('admin', {
    action: 'announce-clear'
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('Da tat/xoa thong bao.'));
}));

app.post(ADMIN_PATH + '/olm-ban', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const olm = String(req.body && req.body.olm_user || '').trim();
  const unit = String(req.body && req.body.unit || 'day');
  const rawVal = parseFloat(req.body && req.body.value || '1');
  const val = isNaN(rawVal) || rawVal <= 0 ? 1 : rawVal;
  const reason = String(req.body && req.body.reason || 'vi pham dieu khoan').trim();
  if (!olm) return res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('❌ Thiếu tài khoản OLM!'));
  let minutes;
  if (unit === 'permanent') minutes = -1; else if (unit === 'minute') minutes = Math.max(1, val); else if (unit === 'month') minutes = Math.max(1, val) * 30 * 24 * 60; else minutes = Math.max(1, val) * 24 * 60;
  addOlmBan(olm, minutes, reason, 'admin');
  const unitLabel = unit === 'permanent' ? 'vinh vien' : unit === 'minute' ? 'phut' : unit === 'month' ? 'thang' : 'ngay';
  adminLog('admin', {
    action: 'olm-ban',
    olm: normOlm(olm),
    unit,
    value: val,
    minutes,
    reason,
    ip: getClientIp(req)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent('✅ Đã BAN tài khoản OLM: ' + olm + ' (' + (unit === 'permanent' ? 'VĨNH VIỄN' : val + ' ' + unitLabel) + ')'));
}));

app.post(ADMIN_PATH + '/olm-unban', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const olm = String(req.body && (req.body.olm_user || req.body.olm) || req.query.olm_user || '').trim();
  const wantsJson = (req.headers.accept || '').includes('application/json') || req.headers['x-requested-with'] === 'XMLHttpRequest';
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
    had,
    ip: getClientIp(req)
  });
  if (wantsJson) return res.json({
    ok: had,
    olm: normOlm(olm)
  });
  res.redirect(ADMIN_PATH + '/dashboard?msg=' + encodeURIComponent(had ? '✅ Đã UNBAN tài khoản OLM: ' + olm : '⚠️ Không tìm thấy tài khoản: ' + olm));
}));

app.get(ADMIN_PATH + '/olm-bans.json', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [ ...olmBans.entries() ].map((([k, v]) => {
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
  })).filter((x => x.remain !== 'đã hết hạn'));
  res.json({
    list,
    count: list.length
  });
}));

app.post(ADMIN_PATH + '/set-secret', ((req, res) => {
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
}));

app.get(ADMIN_PATH + '/logs.json', (async (req, res) => {
  if (!requireAdmin(req, res)) return;
  try {
    await kvSaveLogs();
    await kvLoadLogs(true);
  } catch (_) {}
  res.json({
    logs: ADMIN_LOG.slice(0, ADMIN_LOG_MAX),
    count: ADMIN_LOG.length,
    persistent: !!KV_ENABLED
  });
}));

app.get(ADMIN_PATH + '/api/locked', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [ ...lockedScripts.entries() ].slice(0, 200).map((([k, v]) => ({
    hwid: k,
    ip: v.ip || '',
    device: v.device || '',
    reason: v.reason || '',
    keyMasked: v.keyMasked || '',
    olm_user: v.olm_user || '',
    t: v.t || 0,
    lastSeen: v.lastSeen || 0,
    status: v.status || 'locked',
    unlockedAt: v.unlockedAt || 0
  }))).sort(((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0)));
  res.json({
    locked: list,
    count: lockedScripts.size,
    lockedActive: list.filter((x => x.status === 'locked')).length
  });
}));

app.post(ADMIN_PATH + '/api/locked/unlock', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && req.body.hwid || '').trim();
  const rec = hwid && lockedScripts.get(hwid);
  if (rec) {
    rec.status = 'unlocked';
    rec.unlockedAt = Date.now();
    banned.delete('dev:' + hwid);
    if (rec.ip) banned.delete('ip:' + rec.ip);
    kvSaveState();
    adminLog('admin', {
      action: 'unlock-script',
      hwid,
      ip: rec.ip,
      device: rec.device || '',
      ipAdmin: getClientIp(req)
    });
  }
  res.json({
    ok: true,
    unlocked: !!rec
  });
}));

app.post(ADMIN_PATH + '/api/locked/lock', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && req.body.hwid || '').trim();
  const reason = String(req.body && req.body.reason || 'admin re-lock').slice(0, 200);
  if (!hwid) return res.json({
    ok: false
  });
  const rec = lockedScripts.get(hwid) || {
    hwid,
    ip: '',
    device: '',
    keyMasked: '',
    olm_user: '',
    t: Date.now()
  };
  rec.status = 'locked';
  rec.lockedBy = 'admin';
  rec.reason = reason;
  rec.lastSeen = Date.now();
  lockedScripts.set(hwid, rec);
  kvSaveState();
  adminLog('admin', {
    action: 'lock-script',
    hwid,
    reason,
    ipAdmin: getClientIp(req)
  });
  res.json({
    ok: true
  });
}));

app.post(ADMIN_PATH + '/api/locked/delete', ((req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && req.body.hwid || '').trim();
  if (hwid) {
    lockedScripts.delete(hwid);
    kvSaveState();
    adminLog('admin', {
      action: 'delete-lock-record',
      hwid,
      ipAdmin: getClientIp(req)
    });
  }
  res.json({
    ok: true
  });
}));

app.use(((_req, res) => {
  if (SHIELD_ENABLED) return shieldSealBlock(res, 404, 'not_found');
  res.status(404).json({
    success: false,
    error: 'Not found',
    message: 'Endpoint không tồn tại hoặc yêu cầu bị từ chối.'
  });
}));

app.use(((err, _req, res, _next) => {
  console.error('[server-error]', err && err.message ? err.message : err);
  if (SHIELD_ENABLED) return shieldSealBlock(res, 500, 'internal');
  res.status(500).json({
    success: false,
    error: 'Internal server error'
  });
}));

process.on('unhandledRejection', (err => {
  try {
    console.error('[unhandledRejection]', err && err.message ? err.message : err);
    adminLog('unhandled-rejection', {
      error: String(err && err.message || err || '').slice(0, LIMITS.reason)
    });
  } catch (_) {}
}));

process.on('uncaughtException', (err => {
  try {
    console.error('[uncaughtException]', err && err.stack || err);
  } catch (_) {}
}));

if (require.main === module) {
  app.listen(PORT, (() => {
    console.log(`\n🚀 GOD MODE Server v39.0 (server-authoritative slim) running → http://localhost:${PORT}`);
    console.log(`   Ẩn API prefix: ${API_PREFIX}`);
    console.log(`   Admin: ${ADMIN_PATH} (${ADMIN_USER})`);
    if (USING_DEFAULT_LOADER_KEY) console.warn('[31m[v9.5][CRITICAL] LOADER_AES_KEY đang mặc định (đã lộ trong bản dump cũ) — đặt env LOADER_AES_KEY (hex 64) và mã hoá lại bundle NGAY; từ v9.6 khóa chỉ tồn tại trong RAM server, không trả về Network qua bất kỳ route nào.[0m');
    console.log(`   Lưu trữ bền vững (KV): ${KV_ENABLED ? 'CÓ' : 'KHÔNG — đặt env KV_REST_API_URL + KV_REST_API_TOKEN để ban/mật khẩu tồn tại qua restart'}`);
    if (!KV_ENABLED) console.log(`   Kho đáp án (file dự phòng): ${BANK_FILE_OK ? 'ĐANG DÙNG ' + BANK_FILE : 'không ghi được file (' + BANK_FILE + ') — kho chỉ còn trong RAM, sẽ mất khi restart'}`);
    if (SAFE_MODE) console.log('[32m[v13 SAFE_MODE ĐANG BẬT] Auto-ban chỉ log + từ chối, KHÔNG khoá vĩnh viễn — không còn ban nhầm IP thật. Tắt: env SAFE_MODE=false hoặc panel admin.[0m'); else console.log('[33m[v13] CẢNH BÁO: SAFE_MODE đang TẮT — auto-ban sẽ khoá vĩnh viễn, dễ ban nhầm IP nhà mạng di động (CGNAT).[0m');
    if (!HARD_DC_BAN) console.log('[33m[v13] HARD_DC_BAN đang TẮT (kill-switch). Bật trong panel admin nếu muốn chặn cứng IP datacenter.[0m');
    if (SMART_BAN) console.log('[32m[v14 SMART_BAN ĐANG BẬT] Chi ban may ao/emulator/proxy xac nhan; Android/iOS thật không bị auto-ban; ban admin là tuyệt đối, không tự mở.[0m'); else console.log('[33m[v14] SMART_BAN dang TAT — de ban thong minh, bat lai trong panel admin.[0m');
    if (!BLOCK_VM_SCRIPT) console.warn('[33m   [SECURITY v12] SMART_VM_BLOCK dang TAT — vao admin panel BAT de chi cho Android/iOS that keo code (chan VM/proxy/desktop, KHONG anh huong user that).[0m');
    if (BLOCK_VM_SCRIPT) console.log('[32m   [SECURITY v12] SMART_VM_BLOCK dang BAT: chi chan VM/proxy/datacenter/desktop, Android/iOS that van hoat dong binh thuong.[0m');
    console.log(SHIELD_ENABLED && shieldSelfTestOk ? '[32m[v47 SHIELD v2] AES-256-GCM self-test OK (ONLINE); seal chan/loi + anti VPS/proxy/VPN + anti devtools san sang.[0m' : '[33m[v47 SHIELD v2] selfTest=' + shieldSelfTestOk + ' shieldEnabled=' + SHIELD_ENABLED + ' (dat env SHIELD_ENABLED=false de tat chan).[0m');
    console.log('[v47] External shield (index.js): loaded=' + extShield.loaded + ' version=' + extShield.version + ' hooks=' + extShield.middlewareCount + (extShield.error ? ' err=' + extShield.error : ''));
    if (SECRET === DEFAULT_SECRET) console.warn('[31m   [SECURITY] SECRET MAC DINH DA ROI ROI — dat env GODMODE_SECRET (64 hex) NGAY.[0m');
  }));
}

module.exports = app;