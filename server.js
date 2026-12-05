'use strict';
const express = require('express');
const cheerio = require('cheerio');
const cors = require('cors');
const https = require('https');
const http = require('http');
// [v42] keep-alive TLS/TCP cho goi ra KeyVault / ipapi → giam do tre moi request
const kvKeepAgent = new https.Agent({ keepAlive: true, maxSockets: 12, keepAliveMsecs: 30000, timeout: 30000 });
const geoKeepAgent = new https.Agent({ keepAlive: true, maxSockets: 8, keepAliveMsecs: 30000, timeout: 12000 });
const geoHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 8, keepAliveMsecs: 30000, timeout: 12000 });
const crypto = require('crypto');
const vm = require('vm');
const fs = require('fs');
const path = require('path');
// [v45] SHIELD v2 nhung vao server.js (tu index.js SHIELD v1): AES-256-GCM seal phan hoi
// chan/loi, chan do source, anti bot/emulator/desktop, anti VPS/proxy/VPN/Tor, anti devtools.
// Kill-switch: env SHIELD_ENABLED=false de tat toan bo (debug). Code cu giu nguyen.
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
const SHIELD_SNOOP_PUBLIC_RE = /\/(bootstrap\.js|kv-payload\.js|loader\.user\.js|loader\.payload\.js|loader\.session-key\.json)(\?|$)/i;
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
  // on = nang luc thuc te cua module (crypto chay duoc / toggle bat); khong nhom chung SHIELD_ENABLED.
  // enforced = module co thuc chan request hay khong (SHIELD_ENABLED=false -> van ONLINE nhung KHONG chan, dung de debug).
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
  limit: '64kb'
}));
app.use((req, res, next) => {
  try {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
  } catch (_) {}
  next();
});
// [v47] Chong prototype pollution: loai bo khoa __proto__/constructor/prototype trong body & query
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
// [v47] Bo nap dong chuc nang bao mat tu file index.js: moi khi index.js them/sua hook bao mat,
// server.js tu doc exports.shieldHooks (middleware/status/seal) ma khong can sua server.js.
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
// [v47] Chay cac hook bao mat nap tu index.js (external shield). Hook chan response thi khong goi next.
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
// [v45] SHIELD v2 global middleware: chan do source, bot/emulator/desktop, VPS/proxy/VPN/Tor
// truoc khi cham route app; mobile nha mang that (reqBypass) duoc qua; giu nguyen toggle cu.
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
// [v9.5 SECURITY] Khóa AES-256-GCM cho bundle loader: CHỈ nằm trong RAM server.
// TUYỆT ĐỐI không trả khóa ra bất kỳ endpoint nào (/loader-key.json đã bị gỡ vĩnh viễn).
// Cấu hình qua env LOADER_AES_KEY: hex 64 ký tự (32 bytes) HOẶC base64 32 bytes.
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
// [v10.1] Anti-lộ khóa trên mạng: endpoint session-key KHÔNG còn trả `k` plaintext.
// Mỗi request sinh salt+iv ngẫu nhiên; khóa bundle được bọc PBKDF2-SHA256 -> AES-256-GCM.
// Mobile và PC dùng chung đường WebCrypto này; các route/cơ chế gate khác giữ nguyên code cũ.
const KEY_ENC_PARTS = ["3f51f3b032eee43d77b2f3", "5ebd6f33f447bfdc8def02", "85078c0f9694c55c4eb4"];
const KEY_ENC_PW = Buffer.from(KEY_ENC_PARTS.join(""), "hex");
const KEY_ENC_ITER = 120000;
function wrapLoaderKey() {
  const salt = crypto.randomBytes(16);
  const dk = crypto.pbkdf2Sync(KEY_ENC_PW, salt, KEY_ENC_ITER, 32, "sha256");
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", dk, iv);
  const ct = Buffer.concat([c.update(LOADER_KEY_BUF.toString("base64"), "utf8"), c.final(), c.getAuthTag()]);
  return { iv: iv.toString("base64"), salt: salt.toString("base64"), iter: KEY_ENC_ITER, data: ct.toString("base64") };
}
// [v9.5] Thân mã bundle mã hoá AES-256-GCM; server tự giải mã trong RAM lúc khởi động, client không giữ khóa.
// [v9.6 SECURITY] Loader Violentmonkey niêm phong AES-256-GCM ngay trong source file:
// đọc file tĩnh chỉ thấy ciphertext; server giải mã trong RAM lúc khởi động, không log, không lộ plaintext.
// [v10] Packet bundle niêm phong AES-256-GCM (gồm hook bắt API OLM). Chỉ giải mã trong RAM server; khóa không công bố.
// [v10] Bundle niêm phong AES-256-GCM (gồm cả hook bắt API OLM). Giải mã trong RAM server lúc boot.
const LOADER_BUNDLE_PACKET = { iv: "VSNVT1Ueitf2w35v", data: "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" };

// [v10] Shell userscript runtime-only: fetch seal + khóa phiên (route có kiểm soát), WebCrypto giải mã, chạy bundle.
// File tĩnh không chứa keyword API OLM, không chứa ciphertext nghiệp vụ, không giải mã được offline.
const LOADER_BOOT_SRC = `// ==UserScript==
// @name         THIÊN TAI TÙ TỘI
// @namespace    dev.luongtuyen
// @version      10.1.1
// @description  v10.1.1
// @author       Thiên Tai Tù Tội
// @match        https://olm.vn/*
// @match        https://*.olm.vn/*
// @run-at       document-start
// @grant        unsafeWindow
// @grant        GM_addStyle
// @grant        GM_xmlhttpRequest
// @connect      modgame.vercel.app
// @connect      olm.vn
// ==/UserScript==

;(function __tlGenericTap(){
  try{
    var UW=(typeof unsafeWindow!=="undefined")?unsafeWindow:window;
    var BUF=UW.__kv_q_buf||(UW.__kv_q_buf=[]);
    function push(item){
      try{
        if(!item||!item.url) return;
        if(BUF.length>180) BUF.splice(0,BUF.length-180);
        BUF.push(item);
        try{ UW.dispatchEvent(new CustomEvent("__kv_qdata",{detail:item})); }catch(_){}
      }catch(_){}
    }
    var xo=UW.XMLHttpRequest&&UW.XMLHttpRequest.prototype.open;
    var xs=UW.XMLHttpRequest&&UW.XMLHttpRequest.prototype.send;
    if(xo&&xs){
      UW.XMLHttpRequest.prototype.open=function(m,u){
        this.__tapU=String(u||"");
        this.__tapM=m;
        return xo.apply(this,arguments);
      };
      UW.XMLHttpRequest.prototype.send=function(){
        var self=this;
        try{
          if(String(self.__tapM||"GET").toUpperCase()==="GET"){
            self.addEventListener("loadend",function(){
              try{ if(self.status===200&&self.responseText) push({url:self.responseURL||self.__tapU,text:self.responseText}); }catch(_){}
            },{once:true});
          }
        }catch(_){}
        return xs.apply(this,arguments);
      };
    }
    if(UW.fetch){
      var of=UW.fetch;
      UW.fetch=function(){
        var args=arguments;
        return of.apply(this,args).then(function(res){
          try{
            var u=(typeof args[0]==="string")?args[0]:((args[0]&&args[0].url)||(res&&res.url)||"");
            if(res&&typeof res.clone==="function"){
              res.clone().text().then(function(t){ if(t) push({url:u,text:t}); }).catch(function(){});
            }
          }catch(_){}
          return res;
        });
      };
    }
  }catch(_){}
})();

;(function __TLAesLoaderBoot(){
  'use strict';
  function __fail(m){
    try{
      var d=document.createElement("div");
      d.style.cssText="position:fixed;top:10px;left:10px;z-index:2147483647;background:#7f1d1d;color:#fff;padding:10px 14px;border-radius:8px;font:12px/1.5 monospace;max-width:85%";
      d.textContent="LOADER: "+(m||"");
      (document.documentElement||document.body).appendChild(d);
      setTimeout(function(){try{d.remove();}catch(_){}},9000);
    }catch(_){}
  }
  function __gmXhr(d){
    d=d||{};
    try{
      var ctrl=(typeof AbortController!=="undefined")?new AbortController():null;
      var tmo=setTimeout(function(){ if(ctrl)try{ctrl.abort();}catch(_){} }, d.timeout||20000);
      var opts={method:d.method||"GET",headers:d.headers||{}};
      if(ctrl)opts.signal=ctrl.signal;
      if(d.data!==undefined&&d.data!==null)opts.body=d.data;
      fetch(d.url,opts).then(function(r){
        clearTimeout(tmo);
        return r.text().then(function(t){ return {s:r.status,t:t}; });
      }).then(function(o){
        if(d.onload)d.onload({status:o.s,responseText:o.t,response:o.t,readyState:4});
      }).catch(function(e){
        clearTimeout(tmo);
        if(d.onerror)d.onerror({error:String(e&&e.message||e)});
      });
    }catch(e){ if(d.onerror)d.onerror({error:String(e&&e.message||e)}); }
  }
  function __gmStyle(css){
    try{
      var st=document.createElement("style");
      st.textContent=css;
      (document.head||document.documentElement).appendChild(st);
    }catch(_){}
  }
  var __SEAL_URLS=["https://modgame.vercel.app/loader.payload.js","https://YOUR_SERVER_DOMAIN/loader.payload.js"];
  var __KEY_URLS=["https://modgame.vercel.app/loader.session-key.json","https://YOUR_SERVER_DOMAIN/loader.session-key.json"];
  var __KPW=["3f51f3b032eee43d77b2f3","5ebd6f33f447bfdc8def02","85078c0f9694c55c4eb4"].join("");
  function __b64Bytes(s){
    try{
      var bin=atob(s);
      var a=new Uint8Array(bin.length);
      for(var i=0;i<bin.length;i++)a[i]=bin.charCodeAt(i);
      return a;
    }catch(_){ return null; }
  }
  function __hexBytes(h){
    try{
      var a=new Uint8Array(h.length/2);
      for(var i=0;i<a.length;i++)a[i]=parseInt(h.substr(i*2,2),16);
      return a;
    }catch(_){ return null; }
  }
  async function __fetchSeal(){
    for(var i=0;i<__SEAL_URLS.length;i++){
      try{
        var r=await fetch(__SEAL_URLS[i],{cache:"no-store",credentials:"omit",headers:{Accept:"application/json,*/*","X-TL-Loader":"8974dc5c2a2e39e91499106d5b13de730fc792420c9abfd4"}});
        if(!r.ok) continue;
        var j=await r.json();
        if(j&&j.ok&&j.seal&&typeof j.seal.iv==="string"&&typeof j.seal.d==="string") return j.seal;
      }catch(_){}
    }
    throw new Error("Thiếu dữ liệu mã hoá từ server");
  }
  async function __fetchKey(){
    for(var i=0;i<__KEY_URLS.length;i++){
      try{
        var r=await fetch(__KEY_URLS[i],{cache:"no-store",credentials:"omit",headers:{Accept:"application/json,*/*","X-TL-Loader":"8974dc5c2a2e39e91499106d5b13de730fc792420c9abfd4"}});
        if(!r.ok) continue;
        var j=await r.json();
        if(j&&j.ok&&typeof j.k==="string"&&j.k.length>=40) return j.k;
        if(j&&j.ok&&j.enc){
          var base=await crypto.subtle.importKey("raw",__hexBytes(__KPW),{name:"PBKDF2"},false,["deriveKey"]);
          var tKey=await crypto.subtle.deriveKey({name:"PBKDF2",salt:__b64Bytes(j.enc.salt),iterations:j.enc.iter||120000,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["decrypt"]);
          var pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:__b64Bytes(j.enc.iv)},tKey,__b64Bytes(j.enc.data));
          var k=new TextDecoder().decode(pt);
          if(typeof k==="string"&&k.length>=40) return k;
        }
      }catch(_){}
    }
    throw new Error("Thiếu khóa phiên từ server");
  }
  async function __boot(){
    if(!(crypto&&crypto.subtle)){ __fail("Trình duyệt thiếu WebCrypto, dùng Violentmonkey bản mới nhất"); return; }
    try{
      var seal=await __fetchSeal();
      var kb64=await __fetchKey();
      var keyBytes=__b64Bytes(kb64), ivBytes=__b64Bytes(seal.iv), ctBytes=__b64Bytes(seal.d);
      if(!keyBytes||!ivBytes||!ctBytes) throw new Error("bad_payload");
      var key=await crypto.subtle.importKey("raw",keyBytes,{name:"AES-GCM"},false,["decrypt"]);
      var pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:ivBytes},key,ctBytes);
      var src=new TextDecoder().decode(pt);
      if(!src||src.length<80) throw new Error("bad_payload");
      var uw=(typeof unsafeWindow!=="undefined")?unsafeWindow:window;
      new Function("GM_xmlhttpRequest","GM_addStyle","unsafeWindow",src).call(window,__gmXhr,__gmStyle,uw);
    }catch(e){ __fail(e&&e.message||String(e)); }
  }
  __boot();
})();
`;
(function validateLoaderBootSrc() {
  try {
    new vm.Script(LOADER_BOOT_SRC, { filename: 'loader.boot.js' });
    if (LOADER_BOOT_SRC.indexOf('// ==UserScript==') !== 0) throw new Error('bad boot prefix');
    console.log('[v10] Loader shell OK (' + LOADER_BOOT_SRC.length + ' bytes); hook API nằm trong bundle AES-GCM.');
  } catch (e) {
    console.error('[v10][CRITICAL] Loader shell lỗi syntax: ' + (e && e.message || e));
    process.exit(1);
  }
})();

// [v9.5 SECURITY] Giải mã bundle AES-256-GCM NGAY TRÊN SERVER lúc khởi động (trong RAM).
// Chỉ server giữ khóa; client không nhận khóa, không tự giải mã. Server giao thân mã đã giải mã.
const LOADER_BUNDLE = (function () {
  const FALLBACK = ';(function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#7f1d1d;color:#fff;display:flex;align-items:center;justify-content:center;padding:20px;font:14px/1.6 sans-serif;";d.textContent="Loader đang bảo trì, vui lòng thử lại sau.";(document.documentElement||document.body).appendChild(d);}catch(_){}})();';
  try {
    const ct = Buffer.from(LOADER_BUNDLE_PACKET.data, "base64");
    const tag = ct.slice(-16);
    const body = ct.slice(0, -16);
    const d = crypto.createDecipheriv('aes-256-gcm', LOADER_KEY_BUF, Buffer.from(LOADER_BUNDLE_PACKET.iv, 'base64'));
    d.setAuthTag(tag);
    const out = Buffer.concat([d.update(body), d.final()]);
    const src = out.toString("utf8");
    if (!src || src.length < 64) return { ok: false, src: FALLBACK, error: "decrypted payload too small", bytes: src.length };
    new vm.Script(src, { filename: 'loader.bundle.js' });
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
// [v9.5.2] Niêm phong thân mã bằng AES-256-GCM ngay trong RAM server trước khi giao:
// route payload chỉ trả ciphertext; khóa giao riêng qua route có kiểm soát. Xem trang/đọc file mạng
// chỉ thấy dữ liệu mã hoá, không lộ plaintext và endpoint OLM; runtime cuối máy mới giải mã.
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
const CONNECTOR_MODULE_EMBEDDED_B64 = 'Y29uc3QgU0VSVkVSX0JBU0UgPSAnaHR0cHM6Ly9tb2RnYW1lLnZlcmNlbC5hcHAnOwpjb25zdCBBUElfU0VDUkVUID0gJ2E3ZjNjOWUxYjJkNDg1MDZmYWUxYzdkM2I5ZjBlMmE0YzZkOGYxYTNiNWU3YzlkMGYyYTRjNmU4YjFkM2Y1YTcnOwpjb25zdCBSRVFVRVNUX0VOQ1JZUFRJT04gPSBmYWxzZTsKKGZ1bmN0aW9uKCkgewogICd1c2Ugc3RyaWN0JzsKICBmdW5jdGlvbiBfbmF0aXZlWGhyKGQpIHsKICAgIHJldHVybiBuZXcgUHJvbWlzZShmdW5jdGlvbihyZXNvbHZlLCByZWplY3QpIHsKICAgICAgZCA9IGQgfHwge307CiAgICAgIHZhciBjdHJsID0gbnVsbCwgdG1vID0gbnVsbDsKICAgICAgdHJ5IHsKICAgICAgICBpZiAodHlwZW9mIEFib3J0Q29udHJvbGxlciAhPT0gJ3VuZGVmaW5lZCcpIGN0cmwgPSBuZXcgQWJvcnRDb250cm9sbGVyKCk7CiAgICAgICAgaWYgKGQudGltZW91dCkgdG1vID0gc2V0VGltZW91dChmdW5jdGlvbigpIHsKICAgICAgICAgIHRyeSB7IGlmIChjdHJsKSBjdHJsLmFib3J0KCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICBpZiAodHlwZW9mIGQub250aW1lb3V0ID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub250aW1lb3V0KHsgZXJyb3I6ICdUaW1lb3V0JyB9KTsgfSBjYXRjaCAoXykge30gfQogICAgICAgICAgcmVqZWN0KG5ldyBFcnJvcignVGltZW91dCcpKTsKICAgICAgICB9LCBkLnRpbWVvdXQpOwogICAgICAgIHZhciBvcHRzID0geyBtZXRob2Q6IGQubWV0aG9kIHx8ICdHRVQnLCBoZWFkZXJzOiBkLmhlYWRlcnMgfHwge30sIGNyZWRlbnRpYWxzOiAnb21pdCcsIGNhY2hlOiAnbm8tc3RvcmUnLCBtb2RlOiAnY29ycycgfTsKICAgICAgICBpZiAoY3RybCkgb3B0cy5zaWduYWwgPSBjdHJsLnNpZ25hbDsKICAgICAgICBpZiAoZC5kYXRhICE9PSB1bmRlZmluZWQgJiYgZC5kYXRhICE9PSBudWxsKSBvcHRzLmJvZHkgPSBkLmRhdGE7CiAgICAgICAgZmV0Y2goZC51cmwsIG9wdHMpLnRoZW4oZnVuY3Rpb24ocikgewogICAgICAgICAgaWYgKHRtbykgY2xlYXJUaW1lb3V0KHRtbyk7CiAgICAgICAgICByZXR1cm4gci50ZXh0KCkudGhlbihmdW5jdGlvbih0KSB7CiAgICAgICAgICAgIHZhciBvdXQgPSB7IHN0YXR1czogci5zdGF0dXMsIHJlc3BvbnNlVGV4dDogdCwgcmVzcG9uc2U6IHQsIHJlYWR5U3RhdGU6IDQsIGZpbmFsVXJsOiByLnVybCB9OwogICAgICAgICAgICBpZiAodHlwZW9mIGQub25sb2FkID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25sb2FkKG91dCk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgICAgcmVzb2x2ZShvdXQpOwogICAgICAgICAgfSk7CiAgICAgICAgfSkuY2F0Y2goZnVuY3Rpb24oZXJyKSB7CiAgICAgICAgICBpZiAodG1vKSBjbGVhclRpbWVvdXQodG1vKTsKICAgICAgICAgIGNvbnN0IG1zZyA9IFN0cmluZyhlcnIgJiYgZXJyLm1lc3NhZ2UgfHwgZXJyKTsKICAgICAgICAgIGlmICh0eXBlb2YgZC5vbmVycm9yID09PSAnZnVuY3Rpb24nKSB7IHRyeSB7IGQub25lcnJvcih7IGVycm9yOiBtc2cgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICAgIHJlamVjdChuZXcgRXJyb3IobXNnKSk7CiAgICAgICAgfSk7CiAgICAgIH0gY2F0Y2ggKGVycikgewogICAgICAgIGlmICh0bW8pIGNsZWFyVGltZW91dCh0bW8pOwogICAgICAgIGNvbnN0IG1zZzIgPSBTdHJpbmcoZXJyICYmIGVyci5tZXNzYWdlIHx8IGVycik7CiAgICAgICAgaWYgKHR5cGVvZiBkLm9uZXJyb3IgPT09ICdmdW5jdGlvbicpIHsgdHJ5IHsgZC5vbmVycm9yKHsgZXJyb3I6IG1zZzIgfSk7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgICByZWplY3QobmV3IEVycm9yKG1zZzIpKTsKICAgICAgfQogICAgfSk7CiAgfQogIGZ1bmN0aW9uIF9yZXNvbHZlWGhyKCkgewogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTV94bWxodHRwUmVxdWVzdCA9PT0gJ2Z1bmN0aW9uJykgcmV0dXJuIEdNX3htbGh0dHBSZXF1ZXN0OyB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgaWYgKHR5cGVvZiBHTSAhPT0gJ3VuZGVmaW5lZCcgJiYgR00gJiYgdHlwZW9mIEdNLnhtbEh0dHBSZXF1ZXN0ID09PSAnZnVuY3Rpb24nKSByZXR1cm4gZnVuY3Rpb24oZCkgeyByZXR1cm4gR00ueG1sSHR0cFJlcXVlc3QoZCk7IH07IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyBpZiAodHlwZW9mIHdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgJiYgdHlwZW9mIHdpbmRvdy5fX3RsRmV0Y2hYaHIgPT09ICdmdW5jdGlvbicpIHJldHVybiB3aW5kb3cuX190bEZldGNoWGhyOyB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIF9uYXRpdmVYaHI7CiAgfQogIHZhciBfeGhySW1wbCA9IF9yZXNvbHZlWGhyKCk7CiAgZnVuY3Rpb24gX3hockNhbGwob3B0cykgewogICAgdHJ5IHsgcmV0dXJuIF94aHJJbXBsKG9wdHMpOyB9IGNhdGNoIChfKSB7IHJldHVybiBfbmF0aXZlWGhyKG9wdHMpOyB9CiAgfQogIGNvbnN0IExTX0tFWSA9ICdfdGxfY29ubl9rZXknOwogIGNvbnN0IExTX1RZUEUgPSAnX3RsX2Nvbm5fdHlwZSc7CiAgY29uc3QgTFNfRVhQID0gJ190bF9jb25uX2V4cCc7CiAgY29uc3QgTFNfVEhFTUUgPSAnX3RpZXBfdGhlbWUnOwogIGxldCBDVVJSRU5UX0tFWSA9IG51bGw7CiAgbGV0IEtFWV9TVEFUVVMgPSB7CiAgICB2YWxpZDogZmFsc2UsCiAgICB0eXBlOiBudWxsLAogICAgZXhwaXJlc19hdDogbnVsbAogIH07CiAgbGV0IENVUlJFTlRfREVWSUNFID0gJyc7CiAgY29uc3QgU0VTU0lPTiA9IHsKICAgIHJhd19xdWVzdGlvbnM6IFtdLAogICAgbWV0YTogewogICAgICBpZF91c2VyOiBudWxsLAogICAgICBpZF9jYXRlOiBudWxsLAogICAgICBpZF9jb3Vyc2V3YXJlOiBudWxsLAogICAgICBpZF9zY2hvb2w6IG51bGwsCiAgICAgIGlkX2dyb3VwOiBudWxsLAogICAgICBjc3JmX3Rva2VuOiBudWxsLAogICAgICBzdWJqZWN0X25hbWU6IG51bGwsCiAgICAgIGV4ZXJjaXNlX3RpdGxlOiBudWxsLAogICAgICBzdWJqZWN0X2lkOiBudWxsCiAgICB9LAogICAgYXV0b19tb2RlOiAncHJhY3RpY2UnLAogICAgdmlkZW9fbGVuZ3RoOiA5MDAsCiAgICBiYW5rQW5zd2VyczogW10sCiAgICBhbnNGaWxlQW5zd2VyczogW10KICB9OwogIGxldCBfbGFzdE9sbVVzZXIgPSAnJzsKICBmdW5jdGlvbiBfc2V0UUNvdW50KG4pIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXFjb3VudCcpOwogICAgICBpZiAoZWwpIGVsLnRleHRDb250ZW50ID0gU3RyaW5nKG4gfHwgMCk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBmdW5jdGlvbiBfcmVmcmVzaFFDb3VudCgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHJhdyA9IChTRVNTSU9OLnJhd19xdWVzdGlvbnMgfHwgW10pLmxlbmd0aDsKICAgICAgY29uc3QgYmFuayA9IChTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKS5sZW5ndGg7CiAgICAgIGNvbnN0IGFuc2YgPSAoU0VTU0lPTi5hbnNGaWxlQW5zd2VycyB8fCBbXSkubGVuZ3RoOwogICAgICBfc2V0UUNvdW50KHJhdyB8fCBNYXRoLm1heChiYW5rLCBhbnNmKSB8fCAwKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIHNldEludGVydmFsKF9yZWZyZXNoUUNvdW50LCAyNTAwKTsKICBsZXQgX2JhbmtGYWxsYmFja1RpbWVyID0gbnVsbDsKICBsZXQgX2JhbmtSZXRyeSA9IDA7CiAgbGV0IENVUlJFTlRfVEhFTUUgPSBsb2NhbFN0b3JhZ2UuZ2V0SXRlbShMU19USEVNRSkgfHwgJ2RlZmF1bHQnOwogIGZ1bmN0aW9uIGlzUHJlbWl1bUtleSgpIHsKICAgIGNvbnN0IHQgPSAoS0VZX1NUQVRVUy50eXBlIHx8IF9zTFMuZ2V0KExTX1RZUEUpIHx8ICcnKS50b1N0cmluZygpLnRvVXBwZXJDYXNlKCk7CiAgICByZXR1cm4gdCA9PT0gJ1BSRU1JVU0nIHx8IHQgPT09ICdWSVAnIHx8IHQgPT09ICdVTkxJTUlURUQnOwogIH0KICBmdW5jdGlvbiBoYW5kbGVPbG1NaXNtYXRjaChzZXJ2ZXJPbG0sIGN1cnJlbnRPbG0pIHsKICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19UWVBFKTsKICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0VYUCk7CiAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICBLRVlfU1RBVFVTID0gewogICAgICB2YWxpZDogZmFsc2UsCiAgICAgIHR5cGU6IG51bGwsCiAgICAgIGV4cGlyZXNfYXQ6IG51bGwKICAgIH07CiAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgdG9rZW46IG51bGwsCiAgICAgIGV4cDogMCwKICAgICAgZnBIYXNoOiBudWxsLAogICAgICBzZXE6IDEKICAgIH07CiAgICBDVVJSRU5UX0RFVklDRSA9ICcnOwogICAgY29uc3QgcGFuZWxFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lbCcpOwogICAgY29uc3QgZmIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGlmIChwYW5lbEVsKSBwYW5lbEVsLnJlbW92ZSgpOwogICAgaWYgKGZiKSBmYi5yZW1vdmUoKTsKICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgIGljb246ICfwn5qrJywKICAgICAgdGl0bGU6ICdUw4BJIEtIT+G6ok4gT0xNIEtIw5RORyBLSOG7mlAhJywKICAgICAgbGluZXM6IFsgYEtleSDEkcaw4bujYyDEkcSDbmcga8O9IGNobyB0w6BpIGtob+G6o246IDxiPiR7c2VydmVyT2xtfTwvYj5gLCBgVMOgaSBraG/huqNuIE9MTSBoaeG7h24gdOG6oWk6IDxiPiR7Y3VycmVudE9sbX08L2I+YCwgYOKaoO+4jyBWdWkgbMOybmcgxJHEg25nIG5o4bqtcCDEkcO6bmcgdMOgaSBraG/huqNuIE9MTSDEkeG7gyBz4butIGThu6VuZyBrZXkgbsOgeSxgLCBgaG/hurdjIGxpw6puIGjhu4cgYWRtaW4gxJHhu4MgxJHGsOG7o2MgaOG7lyB0cuG7oyFgIF0sCiAgICAgIG9uT2s6ICgpID0+IGJ1aWxkTG9ja1NjcmVlbign4pqg77iPIFTDoGkga2hv4bqjbiBPTE0ga2jDtG5nIGto4bubcCB24bubaSBrZXkgxJHDoyDEkcSDbmcga8O9IScpCiAgICB9KTsKICB9CiAgZnVuY3Rpb24gZ2V0VGhlbWVDb2xvcnModGhlbWUpIHsKICAgIGNvbnN0IFQgPSB7CiAgICAgIGRlZmF1bHQ6IHsKICAgICAgICBjMTogJyMwMGYyZmUnLAogICAgICAgIGMyOiAnIzRmYWNmZScsCiAgICAgICAgYmdPdmVybGF5OiAncmdiYSgxMywxNywyMywwLjk1KScsCiAgICAgICAgYmdQYW5lbDogJ3JnYmEoMTMsMTcsMjMsMC44OCknLAogICAgICAgIGJvcmRlcjogJ3JnYmEoMCwyNDIsMjU0LDAuMiknLAogICAgICAgIGJvcmRlclN0cm9uZzogJ3JnYmEoMCwyNDIsMjU0LDAuMyknLAogICAgICAgIGJvcmRlclN1YnRsZTogJ3JnYmEoMCwyNDIsMjU0LDAuMTIpJywKICAgICAgICBoZWFkZXJCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcscmdiYSgwLDI0MiwyNTQsMC4wNykscmdiYSg3OSwxNzIsMjU0LDAuMDQpKScsCiAgICAgICAgZ2xvd0NvbG9yOiAncmdiYSgwLDI0MiwyNTQsMC40NSknLAogICAgICAgIGdsb3dTdHJvbmc6ICdyZ2JhKDAsMjQyLDI1NCwwLjcpJywKICAgICAgICBnbG93TWlkOiAncmdiYSgwLDI0MiwyNTQsMC4yNSknLAogICAgICAgIGdsb3dTdWJ0bGU6ICdyZ2JhKDAsMjQyLDI1NCwwLjA4KScsCiAgICAgICAgZ2xvd1B1bHNlOiAncmdiYSgwLDI0MiwyNTQsMC41NSknLAogICAgICAgIGlucHV0Qm9yZGVyOiAncmdiYSgwLDI0MiwyNTQsMC40KScsCiAgICAgICAgaW5wdXRDb2xvcjogJyMwMGYyZmUnLAogICAgICAgIGZsb2F0R3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMwMGYyZmUsIzRmYWNmZSknLAogICAgICAgIGJyYW5kR3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoOTBkZWcsIzAwZjJmZSwjNGZhY2ZlLCMwMGYyZmUpJywKICAgICAgICBzdGF0dXNCb3JkZXI6ICdyZ2JhKDAsMjMwLDEyMCwwLjI1KScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDAsMjMwLDEyMCwwLjA0KScsCiAgICAgICAgcGFuZWxJbnNldDogJ3JnYmEoMCwyNDIsMjU0LDAuMDgpJywKICAgICAgICBzZWxlY3RCb3JkZXI6ICdyZ2JhKDAsMjQyLDI1NCwwLjIpJywKICAgICAgICBjb25zb2xlQm9yZGVyOiAncmdiYSgwLDI0MiwyNTQsMC4xMiknLAogICAgICAgIGZ4Q1NTOiAnJywKICAgICAgICBwYW5lbEV4dHJhOiAnJywKICAgICAgICB0aGVtZUxhYmVsOiAn8J+UtSBN4bq3YyDEkOG7i25oJywKICAgICAgICBwcmV2aWV3Qmc6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMwMDE1MjAsIzAwZjJmZTU1KScsCiAgICAgICAgcHJldmlld0JvcmRlcjogJ3JnYmEoMCwyNDIsMjU0LDAuNSknLAogICAgICAgIHByZXZpZXdUZXh0OiAnIzAwZjJmZScKICAgICAgfSwKICAgICAgZ3JheTogewogICAgICAgIGMxOiAnI2UwZTBlMCcsCiAgICAgICAgYzI6ICcjYTBhMGEwJywKICAgICAgICBiZ092ZXJsYXk6ICdyZ2JhKDEwLDEwLDEwLDAuOTcpJywKICAgICAgICBiZ1BhbmVsOiAncmdiYSgyMCwyMCwyMCwwLjk0KScsCiAgICAgICAgYm9yZGVyOiAncmdiYSgyMDAsMjAwLDIwMCwwLjE4KScsCiAgICAgICAgYm9yZGVyU3Ryb25nOiAncmdiYSgyMzAsMjMwLDIzMCwwLjMpJywKICAgICAgICBib3JkZXJTdWJ0bGU6ICdyZ2JhKDE3MCwxNzAsMTcwLDAuMSknLAogICAgICAgIGhlYWRlckJnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZyxyZ2JhKDEyMCwxMjAsMTIwLDAuMTIpLHJnYmEoNjAsNjAsNjAsMC4wNSkpJywKICAgICAgICBnbG93Q29sb3I6ICdyZ2JhKDIxMCwyMTAsMjEwLDAuMzUpJywKICAgICAgICBnbG93U3Ryb25nOiAncmdiYSgyMjAsMjIwLDIyMCwwLjYpJywKICAgICAgICBnbG93TWlkOiAncmdiYSgyMDAsMjAwLDIwMCwwLjIpJywKICAgICAgICBnbG93U3VidGxlOiAncmdiYSgxNjAsMTYwLDE2MCwwLjA3KScsCiAgICAgICAgZ2xvd1B1bHNlOiAncmdiYSgyMDAsMjAwLDIwMCwwLjQ1KScsCiAgICAgICAgaW5wdXRCb3JkZXI6ICdyZ2JhKDIwMCwyMDAsMjAwLDAuMzgpJywKICAgICAgICBpbnB1dENvbG9yOiAnI2Q4ZDhkOCcsCiAgICAgICAgZmxvYXRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsI2MwYzBjMCwjNjY2KScsCiAgICAgICAgYnJhbmRHcmFkaWVudDogJ2xpbmVhci1ncmFkaWVudCg5MGRlZywjYzBjMGMwLCNmZmZmZmYsI2QwZDBkMCwjYzBjMGMwKScsCiAgICAgICAgc3RhdHVzQm9yZGVyOiAncmdiYSgxNjAsMTYwLDE2MCwwLjIpJywKICAgICAgICBzdGF0dXNCZzogJ3JnYmEoNjAsNjAsNjAsMC4wNyknLAogICAgICAgIHBhbmVsSW5zZXQ6ICdyZ2JhKDIwMCwyMDAsMjAwLDAuMDcpJywKICAgICAgICBzZWxlY3RCb3JkZXI6ICdyZ2JhKDE5MCwxOTAsMTkwLDAuMiknLAogICAgICAgIGNvbnNvbGVCb3JkZXI6ICdyZ2JhKDE2MCwxNjAsMTYwLDAuMSknLAogICAgICAgIGZ4Q1NTOiBgXG4gICAgICAgICAgICAgICAgICAgICN0bC1jb25uLWZ4LWJhciB7IGhlaWdodDoycHg7IGJhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LHJnYmEoMjU1LDI1NSwyNTUsMC4wOCkscmdiYSgyNTUsMjU1LDI1NSwwLjU1KSxyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpLHRyYW5zcGFyZW50KTsgYmFja2dyb3VuZC1zaXplOjMwMCUgMTAwJTsgYW5pbWF0aW9uOm1ldGFsU3dlZXAgMi44cyBsaW5lYXIgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgQGtleWZyYW1lcyBtZXRhbFN3ZWVwIHsgMCV7YmFja2dyb3VuZC1wb3NpdGlvbjoxMDAlIDB9IDEwMCV7YmFja2dyb3VuZC1wb3NpdGlvbjotMjAwJSAwfSB9XG4gICAgICAgICAgICAgICAgICAgICN0bC1wYW5lbCB7IGJveC1zaGFkb3c6IDAgMCA2MHB4IHJnYmEoMCwwLDAsMC44NSksIDAgMCAzMHB4IHJnYmEoMTgwLDE4MCwxODAsMC4wNiksIGluc2V0IDAgMXB4IDAgcmdiYSgyNTUsMjU1LDI1NSwwLjA4KTsgfVxuICAgICAgICAgICAgICAgICAgICAjdGwtY29ubi1wYW5lbCB7IGJveC1zaGFkb3c6IDAgMCA2MHB4IHJnYmEoMCwwLDAsMC44NSksIGluc2V0IDAgMXB4IDAgcmdiYSgyNTUsMjU1LDI1NSwwLjA4KTsgfVxuICAgICAgICAgICAgICAgIGAsCiAgICAgICAgcGFuZWxFeHRyYTogJzxkaXYgaWQ9InRsLWNvbm4tZngtYmFyIj48L2Rpdj4nLAogICAgICAgIHRoZW1lTGFiZWw6ICfimqsgWMOhbSBC4bqhYycsCiAgICAgICAgcHJldmlld0JnOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjMWExYTFhLCM2NjYpJywKICAgICAgICBwcmV2aWV3Qm9yZGVyOiAncmdiYSgyMjAsMjIwLDIyMCwwLjQ1KScsCiAgICAgICAgcHJldmlld1RleHQ6ICcjZTBlMGUwJwogICAgICB9LAogICAgICBwaW5rOiB7CiAgICAgICAgYzE6ICcjZmY2ZWI0JywKICAgICAgICBjMjogJyNmZjE0OTMnLAogICAgICAgIGJnT3ZlcmxheTogJ3JnYmEoMTgsNCwxNCwwLjk3KScsCiAgICAgICAgYmdQYW5lbDogJ3JnYmEoMjYsNCwxOCwwLjkzKScsCiAgICAgICAgYm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjIpJywKICAgICAgICBib3JkZXJTdHJvbmc6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMzgpJywKICAgICAgICBib3JkZXJTdWJ0bGU6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMTIpJywKICAgICAgICBoZWFkZXJCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcscmdiYSgyNTUsMTEwLDE4MCwwLjA5KSxyZ2JhKDI1NSwyMCwxNDcsMC4wNCkpJywKICAgICAgICBnbG93Q29sb3I6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuNDUpJywKICAgICAgICBnbG93U3Ryb25nOiAncmdiYSgyNTUsMTEwLDE4MCwwLjc1KScsCiAgICAgICAgZ2xvd01pZDogJ3JnYmEoMjU1LDExMCwxODAsMC4yMiknLAogICAgICAgIGdsb3dTdWJ0bGU6ICdyZ2JhKDI1NSwyMCwxNDcsMC4wNyknLAogICAgICAgIGdsb3dQdWxzZTogJ3JnYmEoMjU1LDExMCwxODAsMC41NSknLAogICAgICAgIGlucHV0Qm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjQyKScsCiAgICAgICAgaW5wdXRDb2xvcjogJyNmZmIzZDknLAogICAgICAgIGZsb2F0R3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCNmZjZlYjQsI2ZmMTQ5MyknLAogICAgICAgIGJyYW5kR3JhZGllbnQ6ICdsaW5lYXItZ3JhZGllbnQoOTBkZWcsI2ZmNmViNCwjZmZjY2U4LCNmZjE0OTMsI2ZmNmViNCknLAogICAgICAgIHN0YXR1c0JvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC4yKScsCiAgICAgICAgc3RhdHVzQmc6ICdyZ2JhKDI1NSwyMCwxNDcsMC4wNSknLAogICAgICAgIHBhbmVsSW5zZXQ6ICdyZ2JhKDI1NSwxMTAsMTgwLDAuMSknLAogICAgICAgIHNlbGVjdEJvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC4yKScsCiAgICAgICAgY29uc29sZUJvcmRlcjogJ3JnYmEoMjU1LDExMCwxODAsMC4xMiknLAogICAgICAgIGZ4Q1NTOiBgXG4gICAgICAgICAgICAgICAgICAgICN0bC1wYW5lbCB7IGFuaW1hdGlvbjpzYWt1cmFQYW5lbEdsb3cgM3MgZWFzZS1pbi1vdXQgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICAgICAgICAgI3RsLWNvbm4tcGFuZWwgeyBhbmltYXRpb246c2FrdXJhUGFuZWxHbG93IDNzIGVhc2UtaW4tb3V0IGluZmluaXRlOyB9XG4gICAgICAgICAgICAgICAgICAgIEBrZXlmcmFtZXMgc2FrdXJhUGFuZWxHbG93IHtcbiAgICAgICAgICAgICAgICAgICAgICAgIDAlLDEwMCV7IGJveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjgpLDAgMCAyNXB4IHJnYmEoMjU1LDExMCwxODAsMC4xKSxpbnNldCAwIDAgMCAxcHggcmdiYSgyNTUsMTEwLDE4MCwwLjA2KTsgfVxuICAgICAgICAgICAgICAgICAgICAgICAgNTAleyBib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC44KSwwIDAgNDVweCByZ2JhKDI1NSwxMTAsMTgwLDAuMiksaW5zZXQgMCAwIDAgMXB4IHJnYmEoMjU1LDExMCwxODAsMC4xMik7IH1cbiAgICAgICAgICAgICAgICAgICAgfVxuICAgICAgICAgICAgICAgICAgICAuc2FrdXJhLXBldGFsIHsgcG9zaXRpb246YWJzb2x1dGU7IHBvaW50ZXItZXZlbnRzOm5vbmU7IGJvcmRlci1yYWRpdXM6NTAlIDAgNTAlIDA7IGJhY2tncm91bmQ6cmdiYSgyNTUsMTEwLDE4MCwwLjIyKTsgYW5pbWF0aW9uOnNha3VyYURyaWZ0IGxpbmVhciBpbmZpbml0ZTsgfVxuICAgICAgICAgICAgICAgICAgICBAa2V5ZnJhbWVzIHNha3VyYURyaWZ0IHsgMCV7dHJhbnNmb3JtOnRyYW5zbGF0ZVkoLTEwcHgpIHJvdGF0ZSgwZGVnKTtvcGFjaXR5OjAuN30gMTAwJXt0cmFuc2Zvcm06dHJhbnNsYXRlWSg0MjBweCkgcm90YXRlKDI3MGRlZyk7b3BhY2l0eTowfSB9XG4gICAgICAgICAgICAgICAgICAgICN0bC1jb25uLWZ4LXBldGFscyB7IHBvc2l0aW9uOmFic29sdXRlO3RvcDowO2xlZnQ6MDtyaWdodDowO2hlaWdodDoxMDAlO3BvaW50ZXItZXZlbnRzOm5vbmU7b3ZlcmZsb3c6aGlkZGVuO3otaW5kZXg6MDtib3JkZXItcmFkaXVzOjE2cHg7IH1cbiAgICAgICAgICAgICAgICBgLAogICAgICAgIHBhbmVsRXh0cmE6IGA8ZGl2IGlkPSJ0bC1jb25uLWZ4LXBldGFscyI+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjdweDtoZWlnaHQ6N3B4O2xlZnQ6OCU7dG9wOi0xMHB4O2FuaW1hdGlvbi1kdXJhdGlvbjozLjhzO2FuaW1hdGlvbi1kZWxheTowczsiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzYWt1cmEtcGV0YWwiIHN0eWxlPSJ3aWR0aDo1cHg7aGVpZ2h0OjVweDtsZWZ0OjI4JTt0b3A6LTEwcHg7YW5pbWF0aW9uLWR1cmF0aW9uOjUuMXM7YW5pbWF0aW9uLWRlbGF5OjAuOXM7Ij48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0ic2FrdXJhLXBldGFsIiBzdHlsZT0id2lkdGg6OHB4O2hlaWdodDo4cHg7bGVmdDo1NSU7dG9wOi0xMHB4O2FuaW1hdGlvbi1kdXJhdGlvbjo0LjRzO2FuaW1hdGlvbi1kZWxheToxLjdzOyI+PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InNha3VyYS1wZXRhbCIgc3R5bGU9IndpZHRoOjRweDtoZWlnaHQ6NHB4O2xlZnQ6NzUlO3RvcDotMTBweDthbmltYXRpb24tZHVyYXRpb246My4yczthbmltYXRpb24tZGVsYXk6MC40czsiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJzYWt1cmEtcGV0YWwiIHN0eWxlPSJ3aWR0aDo2cHg7aGVpZ2h0OjZweDtsZWZ0OjkyJTt0b3A6LTEwcHg7YW5pbWF0aW9uLWR1cmF0aW9uOjQuOXM7YW5pbWF0aW9uLWRlbGF5OjIuMXM7Ij48L2Rpdj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5gLAogICAgICAgIHRoZW1lTGFiZWw6ICfwn4y4IEjhu5NuZyBTYWt1cmEnLAogICAgICAgIHByZXZpZXdCZzogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzFhMDUxMCwjZmY2ZWI0NTUpJywKICAgICAgICBwcmV2aWV3Qm9yZGVyOiAncmdiYSgyNTUsMTEwLDE4MCwwLjU1KScsCiAgICAgICAgcHJldmlld1RleHQ6ICcjZmY2ZWI0JwogICAgICB9CiAgICB9OwogICAgcmV0dXJuIFRbdGhlbWVdIHx8IFQuZGVmYXVsdDsKICB9CiAgZnVuY3Rpb24gZ2V0TG9ja1NjcmVlblN0eWxlcygpIHsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICByZXR1cm4gYFxuICAgICAgICAgICAgQGltcG9ydCB1cmwoJ2h0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20vY3NzMj9mYW1pbHk9T3JiaXRyb246d2dodEA0MDA7NzAwOzkwMCZmYW1pbHk9U2hhcmUrVGVjaCtNb25vJmZhbWlseT1SYWpkaGFuaTp3Z2h0QDQwMDs2MDA7NzAwJmRpc3BsYXk9c3dhcCcpO1xuICAgICAgICAgICAgI3RsLWNvbm4tb3ZlcmxheSB7IHBvc2l0aW9uOmZpeGVkO3RvcDowO2xlZnQ6MDt3aWR0aDoxMDB2dztoZWlnaHQ6MTAwdmg7YmFja2dyb3VuZDoke3RjLmJnT3ZlcmxheX07YmFja2Ryb3AtZmlsdGVyOmJsdXIoMTVweCk7ei1pbmRleDoyMTQ3NDgzNjQ3O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtmb250LWZhbWlseTonUmFqZGhhbmknLHNhbnMtc2VyaWY7IH1cbiAgICAgICAgICAgICN0bC1jb25uLXBhbmVsIHsgd2lkdGg6NDIwcHg7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJTdHJvbmd9O2JvcmRlci1yYWRpdXM6MjBweDtib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC44KSwwIDAgMCAxcHggJHt0Yy5wYW5lbEluc2V0fSBpbnNldDt0ZXh0LWFsaWduOmNlbnRlcjtvdmVyZmxvdzpoaWRkZW47YW5pbWF0aW9uOnRsRmFkZUluIDAuM3MgZWFzZTtwb3NpdGlvbjpyZWxhdGl2ZTsgfVxuICAgICAgICAgICAgQGtleWZyYW1lcyB0bEZhZGVJbiB7IGZyb217b3BhY2l0eTowO3RyYW5zZm9ybTpzY2FsZSgwLjk1KX10b3tvcGFjaXR5OjE7dHJhbnNmb3JtOnNjYWxlKDEpfSB9XG4gICAgICAgICAgICAjdGwtY29ubi1oZWFkZXIgeyBwYWRkaW5nOjIycHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlcn07IH1cbiAgICAgICAgICAgIC50bC1icmFuZC1uYW1lIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToyMnB4O2ZvbnQtd2VpZ2h0OjcwMDtiYWNrZ3JvdW5kOiR7dGMuYnJhbmRHcmFkaWVudH07YmFja2dyb3VuZC1zaXplOjIwMCU7LXdlYmtpdC1iYWNrZ3JvdW5kLWNsaXA6dGV4dDstd2Via2l0LXRleHQtZmlsbC1jb2xvcjp0cmFuc3BhcmVudDthbmltYXRpb246dGxTaGltbWVyIDNzIGxpbmVhciBpbmZpbml0ZTsgfVxuICAgICAgICAgICAgQGtleWZyYW1lcyB0bFNoaW1tZXIgeyAxMDAle2JhY2tncm91bmQtcG9zaXRpb246MjAwJSA1MCV9IH1cbiAgICAgICAgICAgICN0bC1jb25uLWJvZHkgeyBwYWRkaW5nOjMwcHggMjVweDsgfVxuICAgICAgICAgICAgLnRsLXN1YnRpdGxlIHsgY29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjcpO2ZvbnQtc2l6ZToxM3B4O21hcmdpbi1ib3R0b206MTBweDtmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJzsgfVxuICAgICAgICAgICAgLnRsLXdhcm5pbmcgeyBjb2xvcjojZmZjMTA3O2ZvbnQtc2l6ZToxMnB4O21hcmdpbi1ib3R0b206MjBweDtiYWNrZ3JvdW5kOnJnYmEoMjU1LDE5Myw3LDAuMSk7cGFkZGluZzo4cHg7Ym9yZGVyLXJhZGl1czo2cHg7IH1cbiAgICAgICAgICAgIC50bC1pbnB1dCB7IHdpZHRoOjEwMCU7cGFkZGluZzoxNHB4O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjU1KTtib3JkZXI6MXB4IHNvbGlkICR7dGMuaW5wdXRCb3JkZXJ9O2JvcmRlci1yYWRpdXM6MTBweDtjb2xvcjoke3RjLmlucHV0Q29sb3J9O2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nO2ZvbnQtc2l6ZToxNnB4O3RleHQtYWxpZ246Y2VudGVyO21hcmdpbi1ib3R0b206MTVweDt0cmFuc2l0aW9uOjAuMnM7Ym94LXNpemluZzpib3JkZXItYm94OyB9XG4gICAgICAgICAgICAudGwtaW5wdXQ6Zm9jdXMgeyBvdXRsaW5lOm5vbmU7Ym9yZGVyLWNvbG9yOiR7dGMuYzF9O2JveC1zaGFkb3c6MCAwIDE2cHggJHt0Yy5nbG93TWlkfTsgfVxuICAgICAgICAgICAgLnRsLWJ0biB7IHdpZHRoOjEwMCU7cGFkZGluZzoxNHB4O2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6MTBweDtjdXJzb3I6cG9pbnRlcjtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjE0cHg7Zm9udC13ZWlnaHQ6OTAwO21hcmdpbi1ib3R0b206MTJweDt0cmFuc2l0aW9uOjAuMnM7IH1cbiAgICAgICAgICAgIC50bC1idG4tdW5sb2NrIHsgYmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMwMGIwOWIsIzk2YzkzZCk7Y29sb3I6I2ZmZjsgfVxuICAgICAgICAgICAgLnRsLWJ0bi11bmxvY2s6aG92ZXIgeyB0cmFuc2Zvcm06c2NhbGUoMS4wMik7Ym94LXNoYWRvdzowIDAgMjVweCByZ2JhKDAsMTc2LDE1NSwwLjYpOyB9XG4gICAgICAgICAgICAudGwtYnRuLXZpcCB7IGJhY2tncm91bmQ6cmdiYSgyMTcsNCw0MSwwLjEpO2JvcmRlcjoxcHggc29saWQgcmdiYSgyMTcsNCw0MSwwLjUpO2NvbG9yOiNlZjIzM2M7IH1cbiAgICAgICAgICAgIC50bC1idG4tdmlwOmhvdmVyIHsgYmFja2dyb3VuZDpyZ2JhKDIxNyw0LDQxLDAuMik7dHJhbnNmb3JtOnNjYWxlKDEuMDEpOyB9XG4gICAgICAgICAgICAjdGwtZXJyIHsgY29sb3I6I2VmMjMzYztmb250LXNpemU6MTNweDttYXJnaW4tdG9wOjEycHg7ZGlzcGxheTpub25lO2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nO2JhY2tncm91bmQ6cmdiYSgyMzksMzUsNjAsMC4xKTtwYWRkaW5nOjhweDtib3JkZXItcmFkaXVzOjZweDsgfVxuICAgICAgICAgICAgLnRsLWh3aWQgeyBjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMjIpO2ZvbnQtc2l6ZToxMHB4O21hcmdpbi10b3A6MTVweDt3b3JkLWJyZWFrOmJyZWFrLWFsbDtmb250LWZhbWlseTptb25vc3BhY2U7IH1cbiAgICAgICAgICAgIC50bC1mb290IHsgbWFyZ2luLXRvcDoxNXB4O2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4xMyk7IH1cbiAgICAgICAgICAgICR7dGMuZnhDU1N9XG4gICAgICAgIGA7CiAgfQogIGZ1bmN0aW9uIGdldE1haW5VSVN0eWxlcygpIHsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICByZXR1cm4gYFxuICAgICAgICAgICAgQGltcG9ydCB1cmwoJ2h0dHBzOi8vZm9udHMuZ29vZ2xlYXBpcy5jb20vY3NzMj9mYW1pbHk9T3JiaXRyb246d2dodEA0MDA7NzAwOzkwMCZmYW1pbHk9U2hhcmUrVGVjaCtNb25vJmZhbWlseT1SYWpkaGFuaTp3Z2h0QDQwMDs2MDA7NzAwJmRpc3BsYXk9c3dhcCcpO1xuICAgICAgICAgICAgI3RsLWZsb2F0QnRuIHsgcG9zaXRpb246Zml4ZWQ7Ym90dG9tOjI4cHg7cmlnaHQ6MjhweDt3aWR0aDo1NnB4O2hlaWdodDo1NnB4O2JvcmRlci1yYWRpdXM6NTAlO2JvcmRlcjpub25lO2N1cnNvcjpwb2ludGVyO3otaW5kZXg6MTAwMDA7YmFja2dyb3VuZDoke3RjLmZsb2F0R3JhZGllbnR9O2JveC1zaGFkb3c6MCAwIDAgMCAke3RjLmdsb3dTdHJvbmd9LDAgMCAyMHB4ICR7dGMuZ2xvd0NvbG9yfSwwIDRweCAyMHB4IHJnYmEoMCwwLDAsMC41KTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Zm9udC1zaXplOjIycHg7dHJhbnNpdGlvbjp0cmFuc2Zvcm0gMC4ycyBlYXNlLGJveC1zaGFkb3cgMC4ycyBlYXNlO2FuaW1hdGlvbjpjb25uUHVsc2VSaW5nIDIuNXMgZWFzZS1vdXQgaW5maW5pdGU7IH1cbiAgICAgICAgICAgICN0bC1mbG9hdEJ0bjpob3ZlciB7IHRyYW5zZm9ybTpzY2FsZSgxLjEyKSByb3RhdGUoMTVkZWcpOyB9XG4gICAgICAgICAgICBAa2V5ZnJhbWVzIGNvbm5QdWxzZVJpbmcgeyAwJXtib3gtc2hhZG93OjAgMCAwIDAgJHt0Yy5nbG93UHVsc2V9fTcwJXtib3gtc2hhZG93OjAgMCAwIDE1cHggcmdiYSgwLDAsMCwwKX0xMDAle2JveC1zaGFkb3c6MCAwIDAgMCByZ2JhKDAsMCwwLDApfSB9XG4gICAgICAgICAgICBAa2V5ZnJhbWVzIGNvbm5CbGluayB7IDAlLDEwMCV7b3BhY2l0eToxfTUwJXtvcGFjaXR5OjAuM30gfVxuICAgICAgICAgICAgI3RsLXBhbmVsIHsgcG9zaXRpb246Zml4ZWQ7dG9wOjUwJTtsZWZ0OjUwJTt0cmFuc2Zvcm06dHJhbnNsYXRlKC01MCUsLTUwJSk7d2lkdGg6MzYwcHg7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JhY2tkcm9wLWZpbHRlcjpibHVyKDI0cHgpO2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJ9O2JvcmRlci1yYWRpdXM6MTZweDtib3gtc2hhZG93OjAgMCA2MHB4IHJnYmEoMCwwLDAsMC44KTt6LWluZGV4Ojk5OTk7b3ZlcmZsb3c6aGlkZGVuO2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjsgfVxuICAgICAgICAgICAgI3RsLXBhbmVsLmhpZGRlbiB7IGRpc3BsYXk6bm9uZTsgfVxuICAgICAgICAgICAgI3RsLXAtaGVhZGVyIHsgY3Vyc29yOm1vdmU7cGFkZGluZzoxNHB4IDE2cHggMTJweDtiYWNrZ3JvdW5kOiR7dGMuaGVhZGVyQmd9O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuOyB9XG4gICAgICAgICAgICAudGwtcC1icmFuZCB7IGRpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjhweDsgfVxuICAgICAgICAgICAgLnRsLXAtbmFtZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTEuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtiYWNrZ3JvdW5kOiR7dGMuYnJhbmRHcmFkaWVudH07YmFja2dyb3VuZC1zaXplOjIwMCU7LXdlYmtpdC1iYWNrZ3JvdW5kLWNsaXA6dGV4dDstd2Via2l0LXRleHQtZmlsbC1jb2xvcjp0cmFuc3BhcmVudDthbmltYXRpb246dGxTaGltbWVyIDNzIGxpbmVhciBpbmZpbml0ZTsgfVxuICAgICAgICAgICAgQGtleWZyYW1lcyB0bFNoaW1tZXIgeyAxMDAle2JhY2tncm91bmQtcG9zaXRpb246MjAwJSA1MCV9IH1cbiAgICAgICAgICAgIC50bC1iYWRnZSB7IGZvbnQtZmFtaWx5OidPcmJpdHJvbic7Zm9udC1zaXplOjcuNXB4O2ZvbnQtd2VpZ2h0OjkwMDtjb2xvcjojZmZmO2JvcmRlci1yYWRpdXM6NHB4O3BhZGRpbmc6M3B4IDZweDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsIzU1NSwjNzc3KTsgfVxuICAgICAgICAgICAgLnRsLWJhZGdlLnZpcCB7IGJhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZywjYTg1NWY3LCM2MzY2ZjEpO2JveC1zaGFkb3c6MCAwIDEwcHggcmdiYSgxNjgsODUsMjQ3LDAuNCk7IH1cbiAgICAgICAgICAgIC50bC1iYWRnZS51bmxpbWl0ZWQgeyBiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcsI2Y1OWUwYiwjZWY0NDQ0KTtib3gtc2hhZG93OjAgMCAxMHB4IHJnYmEoMjQ1LDE1OCwxMSwwLjQpOyB9XG4gICAgICAgICAgICAjdGwtY2xvc2VCdG4sI3RsLXNldHRpbmdzQnRuIHsgd2lkdGg6MjhweDtoZWlnaHQ6MjhweDtib3JkZXItcmFkaXVzOjUwJTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjU1LDI1NSwyNTUsMC4xKTtiYWNrZ3JvdW5kOnJnYmEoMjU1LDI1NSwyNTUsMC4wNCk7Y29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjUpO2N1cnNvcjpwb2ludGVyO2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjt0cmFuc2l0aW9uOjAuMnM7Zm9udC1zaXplOjEzcHg7IH1cbiAgICAgICAgICAgICN0bC1jbG9zZUJ0bjpob3ZlciB7IGJvcmRlci1jb2xvcjpyZ2JhKDIxNyw0LDQxLDAuNik7YmFja2dyb3VuZDpyZ2JhKDIxNyw0LDQxLDAuMTUpO2NvbG9yOiNlZjIzM2M7IH1cbiAgICAgICAgICAgICN0bC1zZXR0aW5nc0J0bjpob3ZlciB7IGJvcmRlci1jb2xvcjoke3RjLmJvcmRlclN0cm9uZ307YmFja2dyb3VuZDoke3RjLmdsb3dTdWJ0bGV9O2NvbG9yOiR7dGMuYzF9OyB9XG4gICAgICAgICAgICAjdGwtc2V0dGluZ3NCdG4uYWN0aXZlIHsgYm9yZGVyLWNvbG9yOiR7dGMuYzF9O2JhY2tncm91bmQ6JHt0Yy5nbG93U3VidGxlfTtjb2xvcjoke3RjLmMxfTsgfVxuICAgICAgICAgICAgI3RsLXAtYm9keSB7IHBhZGRpbmc6MTRweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4OyB9XG4gICAgICAgICAgICAudGwtc3RhdGJveCB7IGJvcmRlcjoxcHggc29saWQgJHt0Yy5zdGF0dXNCb3JkZXJ9O2JvcmRlci1yYWRpdXM6MTBweDtwYWRkaW5nOjEwcHg7YmFja2dyb3VuZDoke3RjLnN0YXR1c0JnfTsgfVxuICAgICAgICAgICAgLnRsLXN0YXRyb3cgeyBkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2dhcDo4cHg7Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubycsbW9ub3NwYWNlO2ZvbnQtc2l6ZToxMS41cHg7Y29sb3I6I2NjYzttYXJnaW4tdG9wOjRweDsgfVxuICAgICAgICAgICAgI3RsLW1vZGVTZWxlY3QgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTBweDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC40KTtib3JkZXI6MXB4IHNvbGlkICR7dGMuc2VsZWN0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTRweDtvdXRsaW5lOm5vbmU7bWFyZ2luLXRvcDo1cHg7IH0KICAgICAgICAgICAgI3RsLWdvZC10YXJnZXQtc2NvcmUgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTBweDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC40KTtib3JkZXI6MXB4IHNvbGlkICR7dGMuc2VsZWN0Qm9yZGVyfTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZmZjMTA3O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTRweDtvdXRsaW5lOm5vbmU7bWFyZ2luLXRvcDo1cHg7IH1cbiAgICAgICAgICAgIC50bC1nb2QtaW5wdXQgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTBweDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC40KTtib3JkZXI6MXB4IHNvbGlkIHJnYmEoMjU1LDE5Myw3LDAuMyk7Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2ZmYzEwNztmb250LWZhbWlseTonU2hhcmUgVGVjaCBNb25vJztmb250LXNpemU6MTNweDtvdXRsaW5lOm5vbmU7bWFyZ2luLXRvcDo1cHg7Ym94LXNpemluZzpib3JkZXItYm94OyB9XG4gICAgICAgICAgICAjdGwtZmlyZUJ0biB7IHdpZHRoOjEwMCU7cGFkZGluZzoxM3B4O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDEzNWRlZywjZDkwNDI5LCNlZjIzM2MpO2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6MTBweDtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5OidPcmJpdHJvbic7Zm9udC13ZWlnaHQ6OTAwO2ZvbnQtc2l6ZToxNHB4O2N1cnNvcjpwb2ludGVyO2JveC1zaGFkb3c6MCAwIDIwcHggcmdiYSgyMTcsNCw0MSwwLjQpO3RyYW5zaXRpb246MC4yczttYXJnaW4tdG9wOjVweDsgfVxuICAgICAgICAgICAgI3RsLWZpcmVCdG46aG92ZXIgeyBib3gtc2hhZG93OjAgMCAzMHB4IHJnYmEoMjE3LDQsNDEsMC43KTsgfVxuICAgICAgICAgICAgI3RsLWZpcmVCdG46ZGlzYWJsZWQgeyBvcGFjaXR5OjAuNTtjdXJzb3I6bm90LWFsbG93ZWQ7IH1cbiAgICAgICAgICAgIC50bC1jb25zb2xlIHsgYm9yZGVyOjFweCBzb2xpZCAke3RjLmNvbnNvbGVCb3JkZXJ9O2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOnJnYmEoMCwwLDAsMC44Mik7cGFkZGluZzo4cHg7aGVpZ2h0Ojk2cHg7b3ZlcmZsb3cteTphdXRvO2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nLG1vbm9zcGFjZTtmb250LXNpemU6MTAuNXB4O2xpbmUtaGVpZ2h0OjEuNTtjb2xvcjojYWFhOyB9XG4gICAgICAgICAgICAudGwtbG9nIHsgbWFyZ2luLWJvdHRvbToycHg7cGFkZGluZzoxcHggM3B4O2xpbmUtaGVpZ2h0OjEuNTt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7d2hpdGUtc3BhY2U6bm9ybWFsOyB9XG4gICAgICAgICAgICAudGwtbG9nLm9rICAgeyBjb2xvcjojMDBlNjc2OyB9XG4gICAgICAgICAgICAudGwtbG9nLmVyciAgeyBjb2xvcjojZWYyMzNjOyB9XG4gICAgICAgICAgICAudGwtbG9nLndhcm4geyBjb2xvcjojZmZjMTA3OyB9XG4gICAgICAgICAgICAudGwtbG9nLmluZm8geyBjb2xvcjojNGZhY2ZlOyB9XG4gICAgICAgICAgICAjdGwtcC1mb290ZXIgeyBwYWRkaW5nOjhweCAxNHB4O2JvcmRlci10b3A6MXB4IHNvbGlkICR7dGMuYm9yZGVyU3VidGxlfTtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47Zm9udC1mYW1pbHk6J1NoYXJlIFRlY2ggTW9ubyc7Zm9udC1zaXplOjlweDtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMik7IH1cbiAgICAgICAgICAgIFxuICAgICAgICAgICAgI3RsLXNvIHsgcG9zaXRpb246YWJzb2x1dGU7dG9wOjA7bGVmdDowO3JpZ2h0OjA7Ym90dG9tOjA7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JhY2tkcm9wLWZpbHRlcjpibHVyKDEycHgpO3otaW5kZXg6MjA7Ym9yZGVyLXJhZGl1czoxNnB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47b3ZlcmZsb3c6aGlkZGVuOyB9XG4gICAgICAgICAgICAjdGwtc28uaGlkZGVuIHsgZGlzcGxheTpub25lOyB9XG4gICAgICAgICAgICAudGwtc28taGRyIHsgcGFkZGluZzoxM3B4IDE2cHg7YmFja2dyb3VuZDoke3RjLmhlYWRlckJnfTtib3JkZXItYm90dG9tOjFweCBzb2xpZCAke3RjLmJvcmRlclN1YnRsZX07ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjtmbGV4LXNocmluazowOyB9XG4gICAgICAgICAgICAudGwtc28tdGl0bGUgeyBmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEwLjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5jMX07IH1cbiAgICAgICAgICAgICN0bC1zb0Nsb3NlIHsgd2lkdGg6MjZweDtoZWlnaHQ6MjZweDtib3JkZXItcmFkaXVzOjUwJTtib3JkZXI6MXB4IHNvbGlkICR7dGMuYm9yZGVyfTtiYWNrZ3JvdW5kOiR7dGMuZ2xvd1N1YnRsZX07Y29sb3I6JHt0Yy5jMX07Y3Vyc29yOnBvaW50ZXI7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2ZvbnQtc2l6ZToxMnB4O3RyYW5zaXRpb246MC4yczsgfVxuICAgICAgICAgICAgI3RsLXNvQ2xvc2U6aG92ZXIgeyBiYWNrZ3JvdW5kOnJnYmEoMjE3LDQsNDEsMC4xNSk7Ym9yZGVyLWNvbG9yOnJnYmEoMjE3LDQsNDEsMC41KTtjb2xvcjojZWYyMzNjOyB9XG4gICAgICAgICAgICAudGwtc28tYm9keSB7IHBhZGRpbmc6MTRweDtmbGV4OjE7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtnYXA6MTJweDtvdmVyZmxvdy15OmF1dG87IH1cbiAgICAgICAgICAgIC50bC1zby1sYmwgeyBmb250LXNpemU6OS41cHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC4yOCk7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtZmFtaWx5OidPcmJpdHJvbic7bGV0dGVyLXNwYWNpbmc6MS4ycHg7bWFyZ2luLWJvdHRvbToycHg7IH1cbiAgICAgICAgICAgIC50bC10aGVtZS1jYXJkcyB7IGRpc3BsYXk6ZmxleDtnYXA6OHB4OyB9XG4gICAgICAgICAgICAudGwtdGMgeyBmbGV4OjE7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyLXJhZGl1czoxMHB4O2JvcmRlcjoycHggc29saWQgcmdiYSgyNTUsMjU1LDI1NSwwLjA3KTtwYWRkaW5nOjhweCA2cHg7dGV4dC1hbGlnbjpjZW50ZXI7dHJhbnNpdGlvbjphbGwgMC4yMnM7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuMyk7cG9zaXRpb246cmVsYXRpdmU7IH1cbiAgICAgICAgICAgIC50bC10Yzpob3ZlciB7IHRyYW5zZm9ybTp0cmFuc2xhdGVZKC0zcHgpO2JvcmRlci1jb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuMTgpO2JveC1zaGFkb3c6MCA2cHggMThweCByZ2JhKDAsMCwwLDAuNCk7IH1cbiAgICAgICAgICAgIC50bC10Yy5hY3RpdmUgeyBib3JkZXItY29sb3I6JHt0Yy5jMX07Ym94LXNoYWRvdzowIDAgMTRweCAke3RjLmdsb3dNaWR9OyB9XG4gICAgICAgICAgICAudGwtdGMtcHJldiB7IHdpZHRoOjEwMCU7aGVpZ2h0OjM4cHg7Ym9yZGVyLXJhZGl1czo3cHg7bWFyZ2luLWJvdHRvbTo3cHg7b3ZlcmZsb3c6aGlkZGVuO3Bvc2l0aW9uOnJlbGF0aXZlOyB9XG4gICAgICAgICAgICAudGwtdGMtcHJldi1pbm5lciB7IHBvc2l0aW9uOmFic29sdXRlO2luc2V0OjA7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyOyB9XG4gICAgICAgICAgICAudGwtdGMtcHJldi10ZXh0IHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZTo3cHg7Zm9udC13ZWlnaHQ6NzAwO2xldHRlci1zcGFjaW5nOjFweDtvcGFjaXR5OjAuOTsgfVxuICAgICAgICAgICAgLnRsLXRjLWxibCB7IGZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjYwMDtjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNik7IH1cbiAgICAgICAgICAgIC50bC10Yy5hY3RpdmUgLnRsLXRjLWxibCB7IGNvbG9yOiR7dGMuYzF9O2ZvbnQtd2VpZ2h0OjcwMDsgfVxuICAgICAgICAgICAgLnRsLXRjLmFjdGl2ZTo6YWZ0ZXIgeyBjb250ZW50OifinJMnO3Bvc2l0aW9uOmFic29sdXRlO3RvcDo1cHg7cmlnaHQ6N3B4O2NvbG9yOiR7dGMuYzF9O2ZvbnQtc2l6ZToxMXB4O2ZvbnQtd2VpZ2h0OjkwMDsgfVxuICAgICAgICAgICAgLnRsLXNvLWRpdmlkZXIgeyBoZWlnaHQ6MXB4O2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDkwZGVnLHRyYW5zcGFyZW50LCR7dGMuYm9yZGVyfSx0cmFuc3BhcmVudCk7IH1cbiAgICAgICAgICAgIC50bC1oaW50IHsgZm9udC1zaXplOjEwcHg7Y29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjIpO2ZvbnQtZmFtaWx5OidTaGFyZSBUZWNoIE1vbm8nO3RleHQtYWxpZ246Y2VudGVyO2xpbmUtaGVpZ2h0OjEuNjsgfVxuICAgICAgICAgICAgLnRsLWNoYW5nZS1rZXkgeyB3aWR0aDoxMDAlO3BhZGRpbmc6MTBweDtiYWNrZ3JvdW5kOnJnYmEoMjM5LDM1LDYwLDAuMSk7Ym9yZGVyOjFweCBzb2xpZCByZ2JhKDIzOSwzNSw2MCwwLjM4KTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZWYyMzNjO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTAuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOjAuMnM7bGV0dGVyLXNwYWNpbmc6MC41cHg7IH1cbiAgICAgICAgICAgIC50bC1jaGFuZ2Uta2V5OmhvdmVyIHsgYmFja2dyb3VuZDpyZ2JhKDIzOSwzNSw2MCwwLjIpO2JvcmRlci1jb2xvcjpyZ2JhKDIzOSwzNSw2MCwwLjY1KTtib3gtc2hhZG93OjAgMCAxNHB4IHJnYmEoMjM5LDM1LDYwLDAuMjUpOyB9XG4gICAgICAgICAgICBcbiAgICAgICAgICAgICN0aWVwLW1vZGFsLW92ZXJsYXkgeyBwb3NpdGlvbjpmaXhlZDt0b3A6MDtsZWZ0OjA7d2lkdGg6MTAwdnc7aGVpZ2h0OjEwMHZoO2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjcyKTt6LWluZGV4OjIxNDc0ODM2NDY7ZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyOyB9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1ib3ggeyB3aWR0aDozMjBweDtiYWNrZ3JvdW5kOiR7dGMuYmdQYW5lbH07Ym9yZGVyOjFweCBzb2xpZCAke3RjLmJvcmRlclN0cm9uZ307Ym9yZGVyLXJhZGl1czoxNnB4O3BhZGRpbmc6MjZweCAyMnB4IDIycHg7dGV4dC1hbGlnbjpjZW50ZXI7Ym94LXNoYWRvdzowIDAgNjBweCByZ2JhKDAsMCwwLDAuOSksaW5zZXQgMCAwIDAgMXB4ICR7dGMucGFuZWxJbnNldH07Zm9udC1mYW1pbHk6J1JhamRoYW5pJyxzYW5zLXNlcmlmOyB9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1pY29uIHsgZm9udC1zaXplOjM4cHg7bWFyZ2luLWJvdHRvbTo4cHg7IH1cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLXRpdGxlIHsgZm9udC1mYW1pbHk6J09yYml0cm9uJyxzYW5zLXNlcmlmO2ZvbnQtc2l6ZToxMnB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmMxfTttYXJnaW4tYm90dG9tOjEycHg7bGluZS1oZWlnaHQ6MS41OyB9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1saW5lcyB7IGNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43OCk7Zm9udC1zaXplOjEzcHg7bGluZS1oZWlnaHQ6MS42NTttYXJnaW4tYm90dG9tOjE4cHg7IH1cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIGIgeyBjb2xvcjojZmZmOyB9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1vayB7IHBhZGRpbmc6MTBweCAzNnB4O2JhY2tncm91bmQ6JHt0Yy5mbG9hdEdyYWRpZW50fTtib3JkZXI6bm9uZTtib3JkZXItcmFkaXVzOjhweDtjb2xvcjojZmZmO2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXNpemU6MTEuNXB4O2ZvbnQtd2VpZ2h0OjkwMDtjdXJzb3I6cG9pbnRlcjt0cmFuc2l0aW9uOjAuMnM7Ym94LXNoYWRvdzowIDRweCAxNnB4ICR7dGMuZ2xvd0NvbG9yfTsgfVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2s6aG92ZXIgeyB0cmFuc2Zvcm06c2NhbGUoMS4wNik7Ym94LXNoYWRvdzowIDAgMjRweCAke3RjLmdsb3dDb2xvcn07IH1cbiAgICAgICAgICAgICR7dGMuZnhDU1N9XG4gICAgICAgIGA7CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVNb2RhbFN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJykpIHJldHVybjsKICAgIGNvbnN0IHRjID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3N0eWxlJyk7CiAgICBtcy5pZCA9ICd0aWVwLW1vZGFsLXN0eWxlJzsKICAgIG1zLnRleHRDb250ZW50ID0gYFxuICAgICAgICAgICAgQGtleWZyYW1lcyB0bE1vZGFsSW57ZnJvbXtvcGFjaXR5OjA7dHJhbnNmb3JtOnNjYWxlKDAuOTIpfXRve29wYWNpdHk6MTt0cmFuc2Zvcm06c2NhbGUoMSl9fVxuICAgICAgICAgICAgI3RpZXAtbW9kYWwtb3ZlcmxheXtwb3NpdGlvbjpmaXhlZCFpbXBvcnRhbnQ7dG9wOjAhaW1wb3J0YW50O2xlZnQ6MCFpbXBvcnRhbnQ7d2lkdGg6MTAwdnchaW1wb3J0YW50O2hlaWdodDoxMDB2aCFpbXBvcnRhbnQ7YmFja2dyb3VuZDpyZ2JhKDAsMCwwLDAuNzUpIWltcG9ydGFudDt6LWluZGV4OjIxNDc0ODM2NDYhaW1wb3J0YW50O2Rpc3BsYXk6ZmxleCFpbXBvcnRhbnQ7YWxpZ24taXRlbXM6Y2VudGVyIWltcG9ydGFudDtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyIWltcG9ydGFudDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1ib3h7d2lkdGg6MzIwcHg7bWF4LXdpZHRoOjkwdnc7YmFja2dyb3VuZDoke3RjLmJnUGFuZWx9O2JvcmRlcjoxcHggc29saWQgJHt0Yy5ib3JkZXJTdHJvbmd9O2JvcmRlci1yYWRpdXM6MTZweDtwYWRkaW5nOjI2cHggMjJweCAyMnB4O3RleHQtYWxpZ246Y2VudGVyO2JveC1zaGFkb3c6MCAwIDYwcHggcmdiYSgwLDAsMCwwLjkpLGluc2V0IDAgMCAwIDFweCAke3RjLnBhbmVsSW5zZXR9O2ZvbnQtZmFtaWx5OidSYWpkaGFuaScsc2Fucy1zZXJpZjthbmltYXRpb246dGxNb2RhbEluIDAuMjJzIGVhc2U7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtaWNvbntmb250LXNpemU6MzhweDttYXJnaW4tYm90dG9tOjhweDt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC10aXRsZXtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjEycHg7Zm9udC13ZWlnaHQ6NzAwO2NvbG9yOiR7dGMuYzF9O21hcmdpbi1ib3R0b206MTJweDtsaW5lLWhlaWdodDoxLjU7fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtbGluZXN7Y29sb3I6cmdiYSgyNTUsMjU1LDI1NSwwLjgyKTtmb250LXNpemU6MTNweDtsaW5lLWhlaWdodDoxLjc7bWFyZ2luLWJvdHRvbToxOHB4O31cbiAgICAgICAgICAgIC50aWVwLW1vZGFsLWxpbmVzIGJ7Y29sb3I6I2ZmZjt9XG4gICAgICAgICAgICAudGllcC1tb2RhbC1va3twYWRkaW5nOjEwcHggMzZweDtiYWNrZ3JvdW5kOiR7dGMuZmxvYXRHcmFkaWVudH07Ym9yZGVyOm5vbmU7Ym9yZGVyLXJhZGl1czo4cHg7Y29sb3I6I2ZmZjtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC1zaXplOjExLjVweDtmb250LXdlaWdodDo5MDA7Y3Vyc29yOnBvaW50ZXI7dHJhbnNpdGlvbjowLjJzO2JveC1zaGFkb3c6MCA0cHggMTZweCAke3RjLmdsb3dDb2xvcn07fVxuICAgICAgICAgICAgLnRpZXAtbW9kYWwtb2s6aG92ZXJ7dHJhbnNmb3JtOnNjYWxlKDEuMDYpO2JveC1zaGFkb3c6MCAwIDI0cHggJHt0Yy5nbG93Q29sb3J9O31cbiAgICAgICAgYDsKICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQobXMpOwogIH0KICBmdW5jdGlvbiBzaG93Q3VzdG9tTW9kYWwoe2ljb246IGljb24sIHRpdGxlOiB0aXRsZSwgbGluZXM6IGxpbmVzLCBvbk9rOiBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAobCA9PiBgPGRpdj4ke2x9PC9kaXY+YCkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4oS577iPJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdUaMO0bmcgYsOhbyd9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtbW9kYWwtb2stYnRuIj5PSzwvYnV0dG9uPlxuICAgICAgICAgICAgPC9kaXY+YDsKICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQob3ZlcmxheSk7CiAgICBjb25zdCBjbG9zZSA9ICgpID0+IHsKICAgICAgb3ZlcmxheS5yZW1vdmUoKTsKICAgICAgaWYgKG9uT2spIG9uT2soKTsKICAgIH07CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGllcC1tb2RhbC1vay1idG4nKS5vbmNsaWNrID0gY2xvc2U7CiAgICBvdmVybGF5Lm9uY2xpY2sgPSBlID0+IHsKICAgICAgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSBjbG9zZSgpOwogICAgfTsKICB9CiAgZnVuY3Rpb24gc2hvd0NvbmZpcm1Nb2RhbCh7aWNvbjogaWNvbiwgdGl0bGU6IHRpdGxlLCBsaW5lczogbGluZXMsIG9rVGV4dDogb2tUZXh0LCBjYW5jZWxUZXh0OiBjYW5jZWxUZXh0LCBvbk9rOiBvbk9rfSkgewogICAgX2Vuc3VyZU1vZGFsU3R5bGUoKTsKICAgIGNvbnN0IGV4aXN0aW5nID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtbW9kYWwtb3ZlcmxheScpOwogICAgaWYgKGV4aXN0aW5nKSBleGlzdGluZy5yZW1vdmUoKTsKICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIG92ZXJsYXkuaWQgPSAndGllcC1tb2RhbC1vdmVybGF5JzsKICAgIGNvbnN0IGxpbmVzSFRNTCA9IChBcnJheS5pc0FycmF5KGxpbmVzKSA/IGxpbmVzIDogWyBsaW5lcyBdKS5tYXAobCA9PiBgPGRpdj4ke2x9PC9kaXY+YCkuam9pbignJyk7CiAgICBvdmVybGF5LmlubmVySFRNTCA9IGBcbiAgICAgICAgICAgIDxkaXYgY2xhc3M9InRpZXAtbW9kYWwtYm94Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLWljb24iPiR7aWNvbiB8fCAn4p2TJ308L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0aWVwLW1vZGFsLXRpdGxlIj4ke3RpdGxlIHx8ICdYw6FjIG5o4bqtbid9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGllcC1tb2RhbC1saW5lcyI+JHtsaW5lc0hUTUx9PC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2dhcDoxMHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7Ij5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGllcC1tb2RhbC1vayIgaWQ9InRpZXAtY29uZmlybS1jYW5jZWwtYnRuIiBzdHlsZT0iYmFja2dyb3VuZDpyZ2JhKDI1NSwyNTUsMjU1LDAuMDgpO2JveC1zaGFkb3c6bm9uZTsiPiR7Y2FuY2VsVGV4dCB8fCAnSOG7plknfTwvYnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJ0aWVwLW1vZGFsLW9rIiBpZD0idGllcC1jb25maXJtLW9rLWJ0biI+JHtva1RleHQgfHwgJ1jDgUMgTkjhuqxOJ308L2J1dHRvbj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgY29uc3QgZGlzbWlzcyA9ICgpID0+IG92ZXJsYXkucmVtb3ZlKCk7CiAgICBjb25zdCBjb25maXJtID0gKCkgPT4gewogICAgICBvdmVybGF5LnJlbW92ZSgpOwogICAgICBpZiAob25Paykgb25PaygpOwogICAgfTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLWNvbmZpcm0tY2FuY2VsLWJ0bicpLm9uY2xpY2sgPSBkaXNtaXNzOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RpZXAtY29uZmlybS1vay1idG4nKS5vbmNsaWNrID0gY29uZmlybTsKICAgIG92ZXJsYXkub25jbGljayA9IGUgPT4gewogICAgICBpZiAoZS50YXJnZXQgPT09IG92ZXJsYXkpIGRpc21pc3MoKTsKICAgIH07CiAgfQogIGZ1bmN0aW9uIF9lbnN1cmVBbm5vdW5jZVN0eWxlKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfdGwtYW5ub3VuY2Utc3R5bGUnKSkgcmV0dXJuOwogICAgY29uc3Qgc3QgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgc3QuaWQgPSAnX3RsLWFubm91bmNlLXN0eWxlJzsKICAgIHN0LnRleHRDb250ZW50ID0gWwogICAgICAiQGtleWZyYW1lcyB0bEFubklue2Zyb217b3BhY2l0eTowO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDE4cHgpIHNjYWxlKC45Nil9dG97b3BhY2l0eToxO3RyYW5zZm9ybTp0cmFuc2xhdGVZKDApIHNjYWxlKDEpfX0iLAogICAgICAiI190bF9hbm5vdW5jZV9vdmVybGF5e3Bvc2l0aW9uOmZpeGVkO2luc2V0OjA7ei1pbmRleDoyMTQ3NDgzNjQ1O2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7anVzdGlmeS1jb250ZW50OmNlbnRlcjtwYWRkaW5nOjIycHg7YmFja2dyb3VuZDpyZ2JhKDYsMTAsMjAsLjcyKTtiYWNrZHJvcC1maWx0ZXI6Ymx1cigxMHB4KTstd2Via2l0LWJhY2tkcm9wLWZpbHRlcjpibHVyKDEwcHgpfSIsCiAgICAgICIudGwtYW5uLWNhcmR7d2lkdGg6MzgwcHg7bWF4LXdpZHRoOjk0dnc7Ym9yZGVyLXJhZGl1czoyMnB4O3BhZGRpbmc6MjZweCAyNHB4IDIycHg7Y29sb3I6I2ZmZjtib3gtc2hhZG93OjAgMjRweCA4MHB4IHJnYmEoMCwwLDAsLjYpO2FuaW1hdGlvbjp0bEFubkluIC4yOHMgZWFzZTtvdmVyZmxvdzpoaWRkZW47cG9zaXRpb246cmVsYXRpdmV9IiwKICAgICAgIi50bC1hbm4tY2FyZDo6YmVmb3Jle2NvbnRlbnQ6Jyc7cG9zaXRpb246YWJzb2x1dGU7aW5zZXQ6MDtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxMzVkZWcscmdiYSgyNTUsMjU1LDI1NSwuMTYpLHRyYW5zcGFyZW50IDU1JSk7cG9pbnRlci1ldmVudHM6bm9uZX0iLAogICAgICAiLnRsLWFubi1pY29ue2ZvbnQtc2l6ZTo0MHB4O2xpbmUtaGVpZ2h0OjE7bWFyZ2luLWJvdHRvbToxMnB4O3RleHQtYWxpZ246Y2VudGVyfSIsCiAgICAgICIudGwtYW5uLXRpdGxle2ZvbnQtZmFtaWx5OidPcmJpdHJvbicsc2Fucy1zZXJpZjtmb250LXdlaWdodDo4MDA7Zm9udC1zaXplOjE1cHg7bGV0dGVyLXNwYWNpbmc6LjRweDt0ZXh0LWFsaWduOmNlbnRlcjttYXJnaW4tYm90dG9tOjEycHh9IiwKICAgICAgIi50bC1hbm4tbXNne2ZvbnQtc2l6ZToxMy41cHg7bGluZS1oZWlnaHQ6MS43O2NvbG9yOnJnYmEoMjU1LDI1NSwyNTUsLjkyKTt3aGl0ZS1zcGFjZTpwcmUtd3JhcDt3b3JkLWJyZWFrOmJyZWFrLXdvcmQ7dGV4dC1hbGlnbjpjZW50ZXI7bWF4LWhlaWdodDo0NnZoO292ZXJmbG93OmF1dG99IiwKICAgICAgIi50bC1hbm4tZm9vdHttYXJnaW4tdG9wOjE4cHg7ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpjZW50ZXJ9IiwKICAgICAgIi50bC1hbm4tYnRue2JvcmRlcjpub25lO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjEwcHggMzBweDtmb250LWZhbWlseTonT3JiaXRyb24nLHNhbnMtc2VyaWY7Zm9udC13ZWlnaHQ6ODAwO2ZvbnQtc2l6ZToxMnB4O2NvbG9yOiMwYjEyMjA7Y3Vyc29yOnBvaW50ZXI7Ym94LXNoYWRvdzowIDhweCAyNHB4IHJnYmEoMCwwLDAsLjM1KX0iLAogICAgICAiLnRsLWFubi10YWd7cG9zaXRpb246YWJzb2x1dGU7dG9wOjEycHg7cmlnaHQ6MTRweDtmb250LXNpemU6OXB4O2xldHRlci1zcGFjaW5nOjEuNXB4O29wYWNpdHk6Ljc7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlfSIKICAgIF0uam9pbignXG4nKTsKICAgIGRvY3VtZW50LmhlYWQuYXBwZW5kQ2hpbGQoc3QpOwogIH0KICBmdW5jdGlvbiBfc2hvd0Fubm91bmNlKGFubikgewogICAgdHJ5IHsKICAgICAgaWYgKCFhbm4gfHwgIWFubi5tZXNzYWdlKSB7CiAgICAgICAgdmFyIGdvbmUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Fubm91bmNlX292ZXJsYXknKTsKICAgICAgICBpZiAoZ29uZSkgZ29uZS5yZW1vdmUoKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgdmFyIF9hbm5LZXkgPSAnX3RsX2Fubl9zZWVuX3RzJzsKICAgICAgdmFyIF9zZWVuID0gMDsKICAgICAgdHJ5IHsgX3NlZW4gPSBwYXJzZUludChsb2NhbFN0b3JhZ2UuZ2V0SXRlbShfYW5uS2V5KSB8fCAnMCcsIDEwKSB8fCAwOyB9IGNhdGNoIChfZTApIHt9CiAgICAgIHZhciBfYW5uVHMgPSBhbm4udHMgfHwgMDsKICAgICAgaWYgKF9hbm5UcyAmJiBfYW5uVHMgPD0gX3NlZW4pIHJldHVybjsKICAgICAgX2Vuc3VyZUFubm91bmNlU3R5bGUoKTsKICAgICAgY29uc3Qgb2xkID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9hbm5vdW5jZV9vdmVybGF5Jyk7CiAgICAgIGlmIChvbGQpIG9sZC5yZW1vdmUoKTsKICAgICAgY29uc3QgbGV2ZWwgPSBhbm4ubGV2ZWwgfHwgJ2luZm8nOwogICAgICBjb25zdCBtZXRhID0gewogICAgICAgIGluZm86ICAgIHsgaWNvbjogJ+KEue+4jycsIHRpdGxlOiBhbm4udGl0bGUgfHwgJ1Row7RuZyBiw6FvJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzRmYWNmZSAwJSwjMDBmMmZlIDEwMCUpJywgYnRuOiAnxJDDoyBoaeG7g3UnIH0sCiAgICAgICAgd2FybjogICAgeyBpY29uOiAn4pqg77iPJywgdGl0bGU6IGFubi50aXRsZSB8fCAnQ+G6o25oIGLDoW8nLCBncmFkOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjZjZkMzY1IDAlLCNmZGEwODUgMTAwJSknLCBidG46ICfEkMOjIGhp4buDdScgfSwKICAgICAgICBlcnJvcjogICB7IGljb246ICfim5QnLCB0aXRsZTogYW5uLnRpdGxlIHx8ICdUaMO0bmcgYsOhbyBo4buHIHRo4buRbmcnLCBncmFkOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjZjU1NzZjIDAlLCNmMDkzZmIgMTAwJSknLCBidG46ICfEkMOjIGhp4buDdScgfSwKICAgICAgICBibG9ja2VkOiB7IGljb246ICfwn5qrJywgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8gY2jhurduJywgZ3JhZDogJ2xpbmVhci1ncmFkaWVudCgxMzVkZWcsIzJiMmQ0MiAwJSwjMTExMzFmIDEwMCUpJywgYnRuOiBudWxsIH0KICAgICAgfVtsZXZlbF0gfHwgeyBpY29uOiAn4oS577iPJywgdGl0bGU6IGFubi50aXRsZSB8fCAnVGjDtG5nIGLDoW8nLCBncmFkOiAnbGluZWFyLWdyYWRpZW50KDEzNWRlZywjNGZhY2ZlLCMwMGYyZmUpJywgYnRuOiAnxJDDoyBoaeG7g3UnIH07CiAgICAgIGNvbnN0IG92ZXJsYXkgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgb3ZlcmxheS5pZCA9ICdfdGxfYW5ub3VuY2Vfb3ZlcmxheSc7CiAgICAgIGNvbnN0IGNhcmQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgY2FyZC5jbGFzc05hbWUgPSAndGwtYW5uLWNhcmQnOwogICAgICBjYXJkLnN0eWxlLmJhY2tncm91bmQgPSBtZXRhLmdyYWQ7CiAgICAgIGNvbnN0IHRhZyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICB0YWcuY2xhc3NOYW1lID0gJ3RsLWFubi10YWcnOwogICAgICB0YWcudGV4dENvbnRlbnQgPSAnU2VydmVyIHRow7RuZyBiw6FvJzsKICAgICAgY29uc3QgaWNvbiA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBpY29uLmNsYXNzTmFtZSA9ICd0bC1hbm4taWNvbic7CiAgICAgIGljb24udGV4dENvbnRlbnQgPSBtZXRhLmljb247CiAgICAgIGNvbnN0IHRpdGxlID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICAgIHRpdGxlLmNsYXNzTmFtZSA9ICd0bC1hbm4tdGl0bGUnOwogICAgICB0aXRsZS50ZXh0Q29udGVudCA9IG1ldGEudGl0bGU7CiAgICAgIGNvbnN0IG1zZyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBtc2cuY2xhc3NOYW1lID0gJ3RsLWFubi1tc2cnOwogICAgICBtc2cudGV4dENvbnRlbnQgPSBTdHJpbmcoYW5uLm1lc3NhZ2UgfHwgJycpOwogICAgICBjYXJkLmFwcGVuZENoaWxkKHRhZyk7IGNhcmQuYXBwZW5kQ2hpbGQoaWNvbik7IGNhcmQuYXBwZW5kQ2hpbGQodGl0bGUpOyBjYXJkLmFwcGVuZENoaWxkKG1zZyk7CiAgICAgIGlmIChtZXRhLmJ0bikgewogICAgICAgIGNvbnN0IGZvb3QgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICBmb290LmNsYXNzTmFtZSA9ICd0bC1hbm4tZm9vdCc7CiAgICAgICAgY29uc3QgYnRuID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYnV0dG9uJyk7CiAgICAgICAgYnRuLmNsYXNzTmFtZSA9ICd0bC1hbm4tYnRuJzsKICAgICAgICBidG4udGV4dENvbnRlbnQgPSBtZXRhLmJ0bjsKICAgICAgICBidG4ub25jbGljayA9IGZ1bmN0aW9uICgpIHsgdHJ5IHsgbG9jYWxTdG9yYWdlLnNldEl0ZW0oX2FubktleSwgU3RyaW5nKF9hbm5UcyB8fCBEYXRlLm5vdygpKSk7IH0gY2F0Y2ggKF9lMSkge30gb3ZlcmxheS5yZW1vdmUoKTsgfTsKICAgICAgICBmb290LmFwcGVuZENoaWxkKGJ0bik7CiAgICAgICAgY2FyZC5hcHBlbmRDaGlsZChmb290KTsKICAgICAgICBvdmVybGF5LmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgZnVuY3Rpb24gKGUpIHsgaWYgKGUudGFyZ2V0ID09PSBvdmVybGF5KSB7IHRyeSB7IGxvY2FsU3RvcmFnZS5zZXRJdGVtKF9hbm5LZXksIFN0cmluZyhfYW5uVHMgfHwgRGF0ZS5ub3coKSkpOyB9IGNhdGNoIChfZTIpIHt9IG92ZXJsYXkucmVtb3ZlKCk7IH0gfSk7CiAgICAgIH0KICAgICAgb3ZlcmxheS5hcHBlbmRDaGlsZChjYXJkKTsKICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvdmVybGF5KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGFwcGx5VGhlbWVMaXZlKG5ld1RoZW1lKSB7CiAgICBDVVJSRU5UX1RIRU1FID0gbmV3VGhlbWU7CiAgICBsb2NhbFN0b3JhZ2Uuc2V0SXRlbShMU19USEVNRSwgbmV3VGhlbWUpOwogICAgY29uc3QgdWlTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC11aS1zdHlsZScpOwogICAgaWYgKHVpU3R5bGUpIHVpU3R5bGUudGV4dENvbnRlbnQgPSBnZXRNYWluVUlTdHlsZXMoKTsKICAgIGNvbnN0IGxvY2tTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2NrLXN0eWxlJyk7CiAgICBpZiAobG9ja1N0eWxlKSBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBjb25zdCBtcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0aWVwLW1vZGFsLXN0eWxlJyk7CiAgICBpZiAobXMpIG1zLnJlbW92ZSgpOwogICAgY29uc3QgZmIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgIGlmIChmYikgewogICAgICBmYi5zdHlsZS5hbmltYXRpb24gPSAnbm9uZSc7CiAgICAgIHZvaWQgZmIub2Zmc2V0V2lkdGg7CiAgICAgIGZiLnN0eWxlLmFuaW1hdGlvbiA9ICcnOwogICAgfQogICAgY29uc3QgbG9ja1BhbmVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWNvbm4tcGFuZWwnKTsKICAgIGlmIChsb2NrUGFuZWwpIHsKICAgICAgY29uc3QgZXhpc3RGeCA9IGxvY2tQYW5lbC5xdWVyeVNlbGVjdG9yKCcjdGwtY29ubi1meC1iYXIsI3RsLWNvbm4tZngtcGV0YWxzJyk7CiAgICAgIGlmIChleGlzdEZ4KSBleGlzdEZ4LnJlbW92ZSgpOwogICAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKTsKICAgICAgaWYgKHRjLnBhbmVsRXh0cmEpIHsKICAgICAgICBjb25zdCB0bXAgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgICB0bXAuaW5uZXJIVE1MID0gdGMucGFuZWxFeHRyYTsKICAgICAgICBsb2NrUGFuZWwuaW5zZXJ0QmVmb3JlKHRtcC5maXJzdEVsZW1lbnRDaGlsZCwgbG9ja1BhbmVsLmZpcnN0Q2hpbGQpOwogICAgICB9CiAgICB9CiAgfQogIGxldCBfc2VjU2Vzc2lvbiA9IHsKICAgIHRva2VuOiBudWxsLAogICAgZXhwOiAwLAogICAgZnBIYXNoOiBudWxsLAogICAgc2VxOiAxCiAgfTsKICBsZXQgX2FwaVByZWZpeENhY2hlID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICBsZXQgX2hlYXJ0YmVhdEZhaWwgPSAwOwogIGNvbnN0IF9FTkNfUEZYID0gJ19FNV8nOwogIGZ1bmN0aW9uIF9sc1hvcih2YWx1ZSkgewogICAgaWYgKCF2YWx1ZSkgcmV0dXJuICcnOwogICAgdHJ5IHsKICAgICAgY29uc3QgayA9IGdldEhXSUQoKSArIEFQSV9TRUNSRVQuc2xpY2UoMCwgMTApOwogICAgICBsZXQgciA9ICcnOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHZhbHVlLmxlbmd0aDsgaSsrKSByICs9IFN0cmluZy5mcm9tQ2hhckNvZGUodmFsdWUuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIF9FTkNfUEZYICsgYnRvYSh1bmVzY2FwZShlbmNvZGVVUklDb21wb25lbnQocikpKTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIHZhbHVlOwogICAgfQogIH0KICBmdW5jdGlvbiBfbHNVbnhvcihlbmNvZGVkKSB7CiAgICBpZiAoIWVuY29kZWQpIHJldHVybiBudWxsOwogICAgaWYgKCFlbmNvZGVkLnN0YXJ0c1dpdGgoX0VOQ19QRlgpKSByZXR1cm4gZW5jb2RlZDsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHYgPSBkZWNvZGVVUklDb21wb25lbnQoZXNjYXBlKGF0b2IoZW5jb2RlZC5zbGljZShfRU5DX1BGWC5sZW5ndGgpKSkpOwogICAgICBjb25zdCBrID0gZ2V0SFdJRCgpICsgQVBJX1NFQ1JFVC5zbGljZSgwLCAxMCk7CiAgICAgIGxldCByID0gJyc7CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgdi5sZW5ndGg7IGkrKykgciArPSBTdHJpbmcuZnJvbUNoYXJDb2RlKHYuY2hhckNvZGVBdChpKSBeIGsuY2hhckNvZGVBdChpICUgay5sZW5ndGgpKTsKICAgICAgcmV0dXJuIHI7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIHJldHVybiBlbmNvZGVkOwogICAgfQogIH0KICBjb25zdCBfc0xTID0gewogICAgZ2V0OiBrZXkgPT4gewogICAgICB0cnkgewogICAgICAgIHJldHVybiBfbHNVbnhvcihsb2NhbFN0b3JhZ2UuZ2V0SXRlbShrZXkpKTsKICAgICAgfSBjYXRjaCAoXykgewogICAgICAgIHJldHVybiBudWxsOwogICAgICB9CiAgICB9LAogICAgc2V0OiAoa2V5LCB2KSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oa2V5LCB2ID8gX2xzWG9yKHYpIDogJycpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwKICAgIGRlbDoga2V5ID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShrZXkpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfQogIH07CiAgYXN5bmMgZnVuY3Rpb24gX2VuY3J5cHRQYXlsb2FkKGRhdGEsIGhpbnQpIHsKICAgIGNvbnN0IGVuYyA9IG5ldyBUZXh0RW5jb2RlciwgYyA9IF9jcnlwdG9PYmooKTsKICAgIGNvbnN0IGl2ID0gYy5nZXRSYW5kb21WYWx1ZXMobmV3IFVpbnQ4QXJyYXkoMTIpKTsKICAgIGNvbnN0IHRzID0gTWF0aC5mbG9vcihEYXRlLm5vdygpIC8gMWUzKTsKICAgIGNvbnN0IG5vbmNlID0gQXJyYXkuZnJvbShjLmdldFJhbmRvbVZhbHVlcyhuZXcgVWludDhBcnJheSg4KSksIGIgPT4gYi50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKSkuam9pbignJyk7CiAgICBjb25zdCByYXdLZXkgPSBlbmMuZW5jb2RlKEFQSV9TRUNSRVQgKyAoaGludCB8fCAnJykgKyAodHMgPj4+IDcpLnRvU3RyaW5nKDE2KSk7CiAgICBjb25zdCBiYXNlS2V5ID0gYXdhaXQgYy5zdWJ0bGUuaW1wb3J0S2V5KCdyYXcnLCByYXdLZXksICdQQktERjInLCBmYWxzZSwgWyAnZGVyaXZlQml0cycgXSk7CiAgICBjb25zdCBiaXRzID0gYXdhaXQgYy5zdWJ0bGUuZGVyaXZlQml0cyh7CiAgICAgIG5hbWU6ICdQQktERjInLAogICAgICBzYWx0OiBlbmMuZW5jb2RlKCd0bDVyZXEnICsgbm9uY2UpLAogICAgICBpdGVyYXRpb25zOiAxMjAwLAogICAgICBoYXNoOiAnU0hBLTI1NicKICAgIH0sIGJhc2VLZXksIDI1Nik7CiAgICBjb25zdCBhZXNLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGJpdHMsIHsKICAgICAgbmFtZTogJ0FFUy1HQ00nCiAgICB9LCBmYWxzZSwgWyAnZW5jcnlwdCcgXSk7CiAgICBjb25zdCBjdCA9IG5ldyBVaW50OEFycmF5KGF3YWl0IGMuc3VidGxlLmVuY3J5cHQoewogICAgICBuYW1lOiAnQUVTLUdDTScsCiAgICAgIGl2OiBpdgogICAgfSwgYWVzS2V5LCBlbmMuZW5jb2RlKEpTT04uc3RyaW5naWZ5KGRhdGEpKSkpOwogICAgY29uc3QgYjY0ID0gYSA9PiBidG9hKFN0cmluZy5mcm9tQ2hhckNvZGUoLi4uYSkpOwogICAgcmV0dXJuIHsKICAgICAgX2U6IDUsCiAgICAgIGl2OiBiNjQoaXYpLAogICAgICBkOiBiNjQoY3Quc2xpY2UoMCwgLTE2KSksCiAgICAgIHQ6IGI2NChjdC5zbGljZSgtMTYpKSwKICAgICAgdHM6IHRzLAogICAgICBuOiBub25jZQogICAgfTsKICB9CiAgbGV0IF9ndWFyZEFjdGl2ZSA9IGZhbHNlOwogIGxldCBfZ3VhcmRUaW1lciA9IG51bGw7CiAgbGV0IF9ndWFyZEJDID0gbnVsbDsKICBsZXQgX3ByZVNjYW5Ib29rID0gbnVsbDsKICBsZXQgX2hvb2tTdHJpa2UgPSAwOwogIGNvbnN0IF9HVUFSRF9TVEFSVF9UUyA9IERhdGUubm93KCk7CiAgY29uc3QgX0dVQVJEX0xTID0gWyAnX3RsX2Nvbm5fa2V5JywgJ190bF9jb25uX3R5cGUnLCAnX3RsX2Nvbm5fZXhwJywgJ190aWVwX3RoZW1lJywgJ190bF9od2lkJywgJ190bF9ndWFyZF90cycgXTsKICBjb25zdCBfR1VBUkRfVUkgPSBbICd0bC1jb25uLW92ZXJsYXknLCAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtdWktc3R5bGUnLCAndGwtbG9jay1zdHlsZScsICd0aWVwLW1vZGFsLXN0eWxlJywgJ3RpZXAtbW9kYWwtb3ZlcmxheScgXTsKICBmdW5jdGlvbiBfc2hvd0d1YXJkV2FybmluZyhyZWFzb24pIHsgICB9CiAgZnVuY3Rpb24gX3NlbGZEZXN0cnVjdChyZWFzb24pIHsgICB9CiAgbGV0IF9iYW5TdGF0ZSA9IHsKICAgIGFjdGl2ZTogZmFsc2UsCiAgICB0aW1lcjogbnVsbCwKICAgIHJlYXNvbjogJycKICB9OwogIGZ1bmN0aW9uIF9zaG93QmFuU2NyZWVuKHJlYXNvbikgewogICAgY29uc3QgcmVuZGVyID0gKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGV4ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ190bF9iYW5fb3ZlcmxheScpOwogICAgICAgIGlmIChleCkgZXgucmVtb3ZlKCk7CiAgICAgICAgY29uc3QgbyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgIG8uaWQgPSAnX3RsX2Jhbl9vdmVybGF5JzsKICAgICAgICBvLnN0eWxlLmNzc1RleHQgPSAncG9zaXRpb246Zml4ZWQhaW1wb3J0YW50O3RvcDowIWltcG9ydGFudDtsZWZ0OjAhaW1wb3J0YW50O3dpZHRoOjEwMHZ3IWltcG9ydGFudDtoZWlnaHQ6MTAwdmghaW1wb3J0YW50O2JhY2tncm91bmQ6cmdiYSgwLDAsMCwwLjk2KSFpbXBvcnRhbnQ7ei1pbmRleDoyMTQ3NDgzNjQ3IWltcG9ydGFudDtkaXNwbGF5OmZsZXghaW1wb3J0YW50O2FsaWduLWl0ZW1zOmNlbnRlciFpbXBvcnRhbnQ7anVzdGlmeS1jb250ZW50OmNlbnRlciFpbXBvcnRhbnQ7Zm9udC1mYW1pbHk6bW9ub3NwYWNlIWltcG9ydGFudDsnOwogICAgICAgIG8uaW5uZXJIVE1MID0gJzxkaXYgc3R5bGU9ImJhY2tncm91bmQ6IzBkMGQwZDtib3JkZXI6MnB4IHNvbGlkICNlZjIzM2M7Ym9yZGVyLXJhZGl1czoxNnB4O3BhZGRpbmc6MzZweCAzMnB4O21heC13aWR0aDo0MzBweDt0ZXh0LWFsaWduOmNlbnRlcjtib3gtc2hhZG93OjAgMCA4MHB4IHJnYmEoMjM5LDM1LDYwLDAuNiksMCAwIDE2MHB4IHJnYmEoMjM5LDM1LDYwLDAuMTUpOyI+JyArICc8ZGl2IHN0eWxlPSJmb250LXNpemU6NTJweDttYXJnaW4tYm90dG9tOjE0cHg7Ij7wn5qoPC9kaXY+JyArICc8c3R5bGU+QGtleWZyYW1lcyBfdGxCbGlua3s1MCV7b3BhY2l0eTowfX0jX3RsX2Jhbl9vdmVybGF5IC5nbGl0Y2h7YW5pbWF0aW9uOl90bEJsaW5rIDAuNzVzIHN0ZXAtZW5kIGluZmluaXRlO308L3N0eWxlPicgKyAnPGRpdiBjbGFzcz0iZ2xpdGNoIiBzdHlsZT0iZm9udC1mYW1pbHk6XCdDb3VyaWVyIE5ld1wnLG1vbm9zcGFjZTtmb250LXNpemU6MTZweDtmb250LXdlaWdodDo5MDA7Y29sb3I6I2VmMjMzYzt0ZXh0LXRyYW5zZm9ybTp1cHBlcmNhc2U7bGV0dGVyLXNwYWNpbmc6M3B4O21hcmdpbi1ib3R0b206MTRweDsiPuKaoCBUaGnhur90IGLhu4sgLyBJUCDEkcOjIGLhu4sga2hvw6E8L2Rpdj4nICsgJzxkaXYgc3R5bGU9ImNvbG9yOnJnYmEoMjU1LDI1NSwyNTUsMC43OCk7Zm9udC1zaXplOjEyLjVweDtsaW5lLWhlaWdodDoxLjk7bWFyZ2luLWJvdHRvbToxNHB4OyI+JyArIChyZWFzb24gfHwgJ1Bow6F0IGhp4buHbiBtw7RpIHRyxrDhu51uZyBraMO0bmcgaOG7o3AgbOG7hy4nKSArICc8YnI+TGnDqm4gaOG7hyBhZG1pbiDEkeG7gyDEkcaw4bujYyBt4bufIGtob8OhLjwvZGl2PicgKyAnPGRpdiBpZD0iX3RsX2Jhbl9zdGF0dXMiIHN0eWxlPSJjb2xvcjojZmZjMTA3O2ZvbnQtc2l6ZToxMS41cHg7bGluZS1oZWlnaHQ6MS44OyI+8J+UhCDEkGFuZyBraeG7g20gdHJhIG3hu5dpIDE1IGdpw6J5Li4uPGJyPkNo4buJIGtoaSA8YiBzdHlsZT0iY29sb3I6IzAwZTY3NjsiPmFkbWluIG3hu58ga2hvw6EgdHJvbmcgcGFuZWwgc2VydmVyPC9iPiBy4buTaSBGNSB0cmFuZyBt4bubaSBkw7luZyBs4bqhaSDEkcaw4bujYy48L2Rpdj4nICsgJzxkaXYgc3R5bGU9ImNvbG9yOnJnYmEoMjM5LDM1LDYwLDAuNDUpO2ZvbnQtc2l6ZTo5cHg7bGV0dGVyLXNwYWNpbmc6MnB4O2ZvbnQtZmFtaWx5OlwnQ291cmllciBOZXdcJyxtb25vc3BhY2U7bWFyZ2luLXRvcDoxNnB4OyI+VEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gQkFOIExPQ0sgdjcuMCAoQ0jhu4ggQURNSU4gTeG7nik8L2Rpdj4nICsgJzwvZGl2Pic7CiAgICAgICAgZG9jdW1lbnQuYm9keS5hcHBlbmRDaGlsZChvKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH07CiAgICBpZiAoZG9jdW1lbnQuYm9keSkgcmVuZGVyKCk7IGVsc2UgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsIHJlbmRlcik7CiAgfQogIGZ1bmN0aW9uIF9wdXJnZUNsaWVudFN0YXRlKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qga2lsbCA9IFtdOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IGxvY2FsU3RvcmFnZS5sZW5ndGg7IGkrKykgewogICAgICAgIGNvbnN0IGsgPSBsb2NhbFN0b3JhZ2Uua2V5KGkpOwogICAgICAgIGlmIChrICYmIChrLmluZGV4T2YoJ190bF8nKSA9PT0gMCB8fCBrLmluZGV4T2YoJ190aWVwXycpID09PSAwKSkga2lsbC5wdXNoKGspOwogICAgICB9CiAgICAgIGtpbGwuZm9yRWFjaChrID0+IHsgdHJ5IHsgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oayk7IH0gY2F0Y2ggKF8pIHt9IH0pOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIFsgJ3RsLXBhbmVsJywgJ3RsLWZsb2F0QnRuJywgJ3RsLWNvbm4tb3ZlcmxheScsICd0bC11aS1zdHlsZScsICd0bC1sb2NrLXN0eWxlJywgJ190bF9iYW5fb3ZlcmxheScsICd0aWVwLW1vZGFsLW92ZXJsYXknLCAndGllcC1tb2RhbC1zdHlsZScgXS5mb3JFYWNoKGlkID0+IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9KTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgIEtFWV9TVEFUVVMgPSB7IHZhbGlkOiBmYWxzZSwgdHlwZTogbnVsbCwgZXhwaXJlc19hdDogbnVsbCB9OwogICAgICBfc2VjU2Vzc2lvbiA9IHsgdG9rZW46IG51bGwsIGV4cDogMCwgZnBIYXNoOiBudWxsLCBzZXE6IDEgfTsKICAgICAgQ1VSUkVOVF9ERVZJQ0UgPSAnJzsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9iYW5Qb2xsT25jZSgpIHsKICAgIChhc3luYyAoKSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL2xvY2stc3RhdHVzJywgeyBod2lkOiBnZXRIV0lEKCkgfSk7CiAgICAgICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgICAgIGlmIChyICYmIChyLnJldm9rZWQgfHwgci5iYW5uZWQpKSB7CiAgICAgICAgICBfcHVyZ2VDbGllbnRTdGF0ZSgpOwogICAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Jhbl9zdGF0dXMnKTsKICAgICAgICAgIGlmIChlbCkgZWwuaW5uZXJIVE1MID0gJ/CflIQgVGhp4bq/dCBi4buLL0lQIMSRYW5nIGLhu4sga2hvw6Eg4oCUIDxiPmNo4buJIGFkbWluIG3hu58ga2hvw6EgdHJvbmcgcGFuZWwgc2VydmVyPC9iPiBt4bubaSBkw7luZyBs4bqhaSDEkcaw4bujYy4nOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAociAmJiByLmxvY2tlZCA9PT0gZmFsc2UgJiYgIXIuYmFubmVkICYmICFyLnJldm9rZWQpIHsKICAgICAgICAgIF9leGl0QmFuTW9kZSgpOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBjb25zdCBlbDIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Jhbl9zdGF0dXMnKTsKICAgICAgICBpZiAoZWwyKSBlbDIuaW5uZXJIVE1MID0gJ/CflIQgVuG6q24gxJFhbmcgY2jhu50gYWRtaW4gbeG7nyBraG/DoS4uLiAodOG7sSBraeG7g20gdHJhIGzhuqFpIHNhdSAxNSBnacOieSknOwogICAgICB9IGNhdGNoIChfKSB7CiAgICAgIH0KICAgIH0pKCk7CiAgfQogIGZ1bmN0aW9uIF9lbnRlckJhbk1vZGUocmVhc29uKSB7CiAgICBpZiAoX2JhblN0YXRlLmFjdGl2ZSkgcmV0dXJuOwogICAgX2JhblN0YXRlLmFjdGl2ZSA9IHRydWU7CiAgICBfYmFuU3RhdGUucmVhc29uID0gcmVhc29uIHx8ICcnOwogICAgdHJ5IHsgX3B1cmdlQ2xpZW50U3RhdGUoKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfaGVhcnRiZWF0VGltZXIpIHsKICAgICAgICBjbGVhckludGVydmFsKF9oZWFydGJlYXRUaW1lcik7CiAgICAgICAgX2hlYXJ0YmVhdFRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfZ3VhcmRUaW1lcikgewogICAgICAgIGNsZWFySW50ZXJ2YWwoX2d1YXJkVGltZXIpOwogICAgICAgIF9ndWFyZFRpbWVyID0gbnVsbDsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGlmIChfZ3VhcmRCQykgewogICAgICAgIF9ndWFyZEJDLmNsb3NlKCk7CiAgICAgICAgX2d1YXJkQkMgPSBudWxsOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgWyAndGwtcGFuZWwnLCAndGwtZmxvYXRCdG4nLCAndGwtY29ubi1vdmVybGF5JywgJ3RpZXAtbW9kYWwtb3ZlcmxheScgXS5mb3JFYWNoKGlkID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBlbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKICAgICAgICBpZiAoZWwpIGVsLnJlbW92ZSgpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSk7CiAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICBLRVlfU1RBVFVTID0gewogICAgICB2YWxpZDogZmFsc2UsCiAgICAgIHR5cGU6IG51bGwsCiAgICAgIGV4cGlyZXNfYXQ6IG51bGwKICAgIH07CiAgICB0cnkgewogICAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgICB0b2tlbjogbnVsbCwKICAgICAgICBleHA6IDAsCiAgICAgICAgZnBIYXNoOiBudWxsLAogICAgICAgIHNlcTogMQogICAgICB9OwogICAgfSBjYXRjaCAoXykge30KICAgIF9zaG93QmFuU2NyZWVuKHJlYXNvbik7CiAgICBfYmFuU3RhdGUudGltZXIgPSBzZXRJbnRlcnZhbChfYmFuUG9sbE9uY2UsIDE1ZTMpOwogICAgc2V0VGltZW91dChfYmFuUG9sbE9uY2UsIDVlMyk7CiAgfQogIGZ1bmN0aW9uIF9leGl0QmFuTW9kZSgpIHsKICAgIGlmICghX2JhblN0YXRlLmFjdGl2ZSkgcmV0dXJuOwogICAgX2JhblN0YXRlLmFjdGl2ZSA9IGZhbHNlOwogICAgdHJ5IHsKICAgICAgaWYgKF9iYW5TdGF0ZS50aW1lcikgewogICAgICAgIGNsZWFySW50ZXJ2YWwoX2JhblN0YXRlLnRpbWVyKTsKICAgICAgICBfYmFuU3RhdGUudGltZXIgPSBudWxsOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnX3RsX2Jhbl9vdmVybGF5Jyk7CiAgICAgIGlmIChlbCkgZWwucmVtb3ZlKCk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgc2V0VGltZW91dCgoKSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgd2luZG93LmxvY2F0aW9uLnJlbG9hZCgpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwgODAwKTsKICB9CiAgbGV0IF9yZW1vdGVMb2NrU3RhdGUgPSB7CiAgICBhY3RpdmU6IGZhbHNlLAogICAgdGltZXI6IG51bGwsCiAgICByZWFzb246ICcnLAogICAgcmVwb3J0ZWQ6IGZhbHNlCiAgfTsKICBmdW5jdGlvbiBfcmxTZW5kUmVwb3J0KHJlYXNvbikgeyAgIH0KICBmdW5jdGlvbiBfc2hvd1JlbW90ZUxvY2tTY3JlZW4ocmVhc29uKSB7ICAgfQogIGZ1bmN0aW9uIF9yZW1vdGVMb2NrUG9sbE9uY2UoKSB7ICAgfQogIGZ1bmN0aW9uIF9lbnRlclJlbW90ZUxvY2socmVhc29uKSB7ICAgfQogIGZ1bmN0aW9uIF9leGl0UmVtb3RlTG9jaygpIHsgICB9CiAgZnVuY3Rpb24gX2RldGVjdEhvb2tOb3coKSB7IHJldHVybiBudWxsOyAgIH0KICBmdW5jdGlvbiBfZGV2dG9vbHNPcGVuKCkgewogICAgdHJ5IHsKICAgICAgcmV0dXJuIHdpbmRvdy5vdXRlcldpZHRoIC0gd2luZG93LmlubmVyV2lkdGggPiAxNjAgfHwgd2luZG93Lm91dGVySGVpZ2h0IC0gd2luZG93LmlubmVySGVpZ2h0ID4gMjAwOwogICAgfSBjYXRjaCAoXykgewogICAgICByZXR1cm4gZmFsc2U7CiAgICB9CiAgfQogIF9wcmVTY2FuSG9vayA9IG51bGw7CiAgZnVuY3Rpb24gX2luaXRHdWFyZEJDKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgY2hOYW1lID0gJ190bHRnXycgKyBBUElfU0VDUkVULnNsaWNlKDAsIDgpOwogICAgICBfZ3VhcmRCQyA9IG5ldyBCcm9hZGNhc3RDaGFubmVsKGNoTmFtZSk7CiAgICAgIF9ndWFyZEJDLm9ubWVzc2FnZSA9IGV2dCA9PiB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGlmIChldnQgJiYgZXZ0LmRhdGEgJiYgZXZ0LmRhdGEudCA9PT0gJ1RMX0hCJykge30KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9OwogICAgICBzZXRUaW1lb3V0KCgpID0+IHsKICAgICAgICB0cnkgewogICAgICAgICAgaWYgKF9ndWFyZEJDKSBfZ3VhcmRCQy5wb3N0TWVzc2FnZSh7CiAgICAgICAgICAgIHQ6ICdUTF9IQicsCiAgICAgICAgICAgIHRzOiBEYXRlLm5vdygpCiAgICAgICAgICB9KTsKICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9LCA3MDApOwogICAgICBzZXRJbnRlcnZhbCgoKSA9PiB7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGlmIChfZ3VhcmRCQykgX2d1YXJkQkMucG9zdE1lc3NhZ2UoewogICAgICAgICAgICB0OiAnVExfSEInLAogICAgICAgICAgICB0czogRGF0ZS5ub3coKQogICAgICAgICAgfSk7CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfSwgMTVlMyk7CiAgICB9IGNhdGNoIChfKSB7CiAgICAgIF9pbml0R3VhcmRMUygpOwogICAgfQogIH0KICBmdW5jdGlvbiBfaW5pdEd1YXJkTFMoKSB7CiAgICBjb25zdCBUU19LRVkgPSAnX3RsX2d1YXJkX3RzJzsKICAgIGNvbnN0IG5vdyA9IERhdGUubm93KCk7CiAgICBjb25zdCBwcmV2ID0gcGFyc2VJbnQobG9jYWxTdG9yYWdlLmdldEl0ZW0oVFNfS0VZKSB8fCAnMCcpOwogICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oVFNfS0VZLCBub3cudG9TdHJpbmcoKSk7CiAgICBzZXRJbnRlcnZhbCgoKSA9PiB7CiAgICAgIHRyeSB7CiAgICAgICAgbG9jYWxTdG9yYWdlLnNldEl0ZW0oVFNfS0VZLCBEYXRlLm5vdygpLnRvU3RyaW5nKCkpOwogICAgICB9IGNhdGNoIChfKSB7fQogICAgfSwgMjUwMCk7CiAgfQogIGZ1bmN0aW9uIF9zdGFydFBlcmlvZGljU2NhbigpIHsgICB9CiAgZnVuY3Rpb24gX2luaXRHdWFyZCgpIHsgICB9CiAgZnVuY3Rpb24gX2NyeXB0b09iaigpIHsKICAgIHJldHVybiB0eXBlb2YgY3J5cHRvICE9PSAndW5kZWZpbmVkJyA/IGNyeXB0byA6IHdpbmRvdy5jcnlwdG87CiAgfQogIGZ1bmN0aW9uIF9qc1NoYTI1NkJ5dGVzKG1zZykgewogICAgZnVuY3Rpb24gcm90cihuLCB4KSB7IHJldHVybiAoeCA+Pj4gbikgfCAoeCA8PCAoMzIgLSBuKSk7IH0KICAgIHZhciBLID0gWzB4NDI4YTJmOTgsMHg3MTM3NDQ5MSwweGI1YzBmYmNmLDB4ZTliNWRiYTUsMHgzOTU2YzI1YiwweDU5ZjExMWYxLDB4OTIzZjgyYTQsMHhhYjFjNWVkNSwweGQ4MDdhYTk4LDB4MTI4MzViMDEsMHgyNDMxODViZSwweDU1MGM3ZGMzLDB4NzJiZTVkNzQsMHg4MGRlYjFmZSwweDliZGMwNmE3LDB4YzE5YmYxNzQsMHhlNDliNjljMSwweGVmYmU0Nzg2LDB4MGZjMTlkYzYsMHgyNDBjYTFjYywweDJkZTkyYzZmLDB4NGE3NDg0YWEsMHg1Y2IwYTlkYywweDc2Zjk4OGRhLDB4OTgzZTUxNTIsMHhhODMxYzY2ZCwweGIwMDMyN2M4LDB4YmY1OTdmYzcsMHhjNmUwMGJmMywweGQ1YTc5MTQ3LDB4MDZjYTYzNTEsMHgxNDI5Mjk2NywweDI3YjcwYTg1LDB4MmUxYjIxMzgsMHg0ZDJjNmRmYywweDUzMzgwZDEzLDB4NjUwYTczNTQsMHg3NjZhMGFiYiwweDgxYzJjOTJlLDB4OTI3MjJjODUsMHhhMmJmZThhMSwweGE4MWE2NjRiLDB4YzI0YjhiNzAsMHhjNzZjNTFhMywweGQxOTJlODE5LDB4ZDY5OTA2MjQsMHhmNDBlMzU4NSwweDEwNmFhMDcwLDB4MTlhNGMxMTYsMHgxZTM3NmMwOCwweDI3NDg3NzRjLDB4MzRiMGJjYjUsMHgzOTFjMGNiMywweDRlZDhhYTRhLDB4NWI5Y2NhNGYsMHg2ODJlNmZmMywweDc0OGY4MmVlLDB4NzhhNTYzNmYsMHg4NGM4NzgxNCwweDhjYzcwMjA4LDB4OTBiZWZmZmEsMHhhNDUwNmNlYiwweGJlZjlhM2Y3LDB4YzY3MTc4ZjJdOwogICAgdmFyIGJ5dGVzID0gQXJyYXkuZnJvbSh0eXBlb2YgbXNnID09PSAnc3RyaW5nJyA/IG5ldyBUZXh0RW5jb2RlcigpLmVuY29kZShtc2cpIDogKEFycmF5LmlzQXJyYXkobXNnKSA/IG1zZyA6IFtdKSk7CiAgICB2YXIgYml0TGVuID0gYnl0ZXMubGVuZ3RoICogODsKICAgIGJ5dGVzID0gYnl0ZXMuc2xpY2UoKTsKICAgIGJ5dGVzLnB1c2goMHg4MCk7CiAgICB3aGlsZSAoYnl0ZXMubGVuZ3RoICUgNjQgIT09IDU2KSBieXRlcy5wdXNoKDApOwogICAgZm9yICh2YXIgaSA9IDc7IGkgPj0gMDsgaS0tKSBieXRlcy5wdXNoKChiaXRMZW4gPj4+IChpICogOCkpICYgMHhmZik7CiAgICB2YXIgSCA9IFsweDZhMDllNjY3LDB4YmI2N2FlODUsMHgzYzZlZjM3MiwweGE1NGZmNTNhLDB4NTEwZTUyN2YsMHg5YjA1Njg4YywweDFmODNkOWFiLDB4NWJlMGNkMTldOwogICAgZm9yICh2YXIgYmxvY2sgPSAwOyBibG9jayA8IGJ5dGVzLmxlbmd0aDsgYmxvY2sgKz0gNjQpIHsKICAgICAgdmFyIFcgPSBbXTsKICAgICAgZm9yICh2YXIgdCA9IDA7IHQgPCAxNjsgdCsrKSBXW3RdID0gKChieXRlc1tibG9jayArIHQgKiA0XSA8PCAyNCkgfCAoYnl0ZXNbYmxvY2sgKyB0ICogNCArIDFdIDw8IDE2KSB8IChieXRlc1tibG9jayArIHQgKiA0ICsgMl0gPDwgOCkgfCBieXRlc1tibG9jayArIHQgKiA0ICsgM10pID4+PiAwOwogICAgICBmb3IgKHQgPSAxNjsgdCA8IDY0OyB0KyspIHsKICAgICAgICB2YXIgczAgPSByb3RyKDcsIFdbdCAtIDE1XSkgXiByb3RyKDE4LCBXW3QgLSAxNV0pIF4gKFdbdCAtIDE1XSA+Pj4gMyk7CiAgICAgICAgdmFyIHMxID0gcm90cigxNywgV1t0IC0gMl0pIF4gcm90cigxOSwgV1t0IC0gMl0pIF4gKFdbdCAtIDJdID4+PiAxMCk7CiAgICAgICAgV1t0XSA9IChXW3QgLSAxNl0gKyBzMCArIFdbdCAtIDddICsgczEpIHwgMDsKICAgICAgfQogICAgICB2YXIgYSA9IEhbMF0sIGIgPSBIWzFdLCBjID0gSFsyXSwgZCA9IEhbM10sIGUgPSBIWzRdLCBmID0gSFs1XSwgZyA9IEhbNl0sIGggPSBIWzddOwogICAgICBmb3IgKHQgPSAwOyB0IDwgNjQ7IHQrKykgewogICAgICAgIHZhciBTMSA9IHJvdHIoNiwgZSkgXiByb3RyKDExLCBlKSBeIHJvdHIoMjUsIGUpOwogICAgICAgIHZhciBjaCA9IChlICYgZikgXiAoKH5lKSAmIGcpOwogICAgICAgIHZhciB0MSA9IChoICsgUzEgKyBjaCArIEtbdF0gKyBXW3RdKSB8IDA7CiAgICAgICAgdmFyIFMwID0gcm90cigyLCBhKSBeIHJvdHIoMTMsIGEpIF4gcm90cigyMiwgYSk7CiAgICAgICAgdmFyIG1haiA9IChhICYgYikgXiAoYSAmIGMpIF4gKGIgJiBjKTsKICAgICAgICB2YXIgdDIgPSAoUzAgKyBtYWopIHwgMDsKICAgICAgICBoID0gZzsgZyA9IGY7IGYgPSBlOyBlID0gKGQgKyB0MSkgfCAwOyBkID0gYzsgYyA9IGI7IGIgPSBhOyBhID0gKHQxICsgdDIpIHwgMDsKICAgICAgfQogICAgICBIWzBdID0gKEhbMF0gKyBhKSB8IDA7IEhbMV0gPSAoSFsxXSArIGIpIHwgMDsgSFsyXSA9IChIWzJdICsgYykgfCAwOyBIWzNdID0gKEhbM10gKyBkKSB8IDA7CiAgICAgIEhbNF0gPSAoSFs0XSArIGUpIHwgMDsgSFs1XSA9IChIWzVdICsgZikgfCAwOyBIWzZdID0gKEhbNl0gKyBnKSB8IDA7IEhbN10gPSAoSFs3XSArIGgpIHwgMDsKICAgIH0KICAgIHJldHVybiBILm1hcChmdW5jdGlvbih4KSB7CiAgICAgIHZhciBzID0gJyc7CiAgICAgIGZvciAodmFyIGJiID0gMDsgYmIgPCA0OyBiYisrKSBzICs9ICgoeCA+Pj4gKDI0IC0gYmIgKiA4KSkgJiAweGZmKS50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKTsKICAgICAgcmV0dXJuIHM7CiAgICB9KS5qb2luKCcnKTsKICB9CiAgZnVuY3Rpb24gX2pzSG1hY0hleChrZXlTdHIsIG1zZ1N0cikgewogICAgdmFyIGVuYyA9IG5ldyBUZXh0RW5jb2RlcigpOwogICAgdmFyIGtleSA9IEFycmF5LmZyb20oZW5jLmVuY29kZShTdHJpbmcoa2V5U3RyIHx8ICcnKSkpOwogICAgaWYgKGtleS5sZW5ndGggPiA2NCkgewogICAgICB2YXIgaCA9IF9qc1NoYTI1NkJ5dGVzKGtleSk7CiAgICAgIGtleSA9IFtdOwogICAgICBmb3IgKHZhciBpID0gMDsgaSA8IDMyOyBpKyspIGtleS5wdXNoKHBhcnNlSW50KGguc3Vic3RyKGkgKiAyLCAyKSwgMTYpKTsKICAgIH0KICAgIHdoaWxlIChrZXkubGVuZ3RoIDwgNjQpIGtleS5wdXNoKDApOwogICAgdmFyIGlwYWQgPSBrZXkubWFwKGZ1bmN0aW9uKGIpIHsgcmV0dXJuIGIgXiAweDM2OyB9KTsKICAgIHZhciBvcGFkID0ga2V5Lm1hcChmdW5jdGlvbihiKSB7IHJldHVybiBiIF4gMHg1YzsgfSk7CiAgICB2YXIgaW5uZXJIZXggPSBfanNTaGEyNTZCeXRlcyhpcGFkLmNvbmNhdChBcnJheS5mcm9tKGVuYy5lbmNvZGUoU3RyaW5nKG1zZ1N0ciB8fCAnJykpKSkpOwogICAgdmFyIGlubmVyQnl0ZXMgPSBbXTsKICAgIGZvciAodmFyIGogPSAwOyBqIDwgMzI7IGorKykgaW5uZXJCeXRlcy5wdXNoKHBhcnNlSW50KGlubmVySGV4LnN1YnN0cihqICogMiwgMiksIDE2KSk7CiAgICByZXR1cm4gX2pzU2hhMjU2Qnl0ZXMob3BhZC5jb25jYXQoaW5uZXJCeXRlcykpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfaG1hY0hleChzZWNyZXQsIHN0cikgewogICAgY29uc3QgZW5jID0gbmV3IFRleHRFbmNvZGVyLCBjID0gX2NyeXB0b09iaigpOwogICAgdHJ5IHsKICAgICAgaWYgKGMgJiYgYy5zdWJ0bGUpIHsKICAgICAgICBjb25zdCBrZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGVuYy5lbmNvZGUoc2VjcmV0KSwgeyBuYW1lOiAnSE1BQycsIGhhc2g6ICdTSEEtMjU2JyB9LCBmYWxzZSwgWyAnc2lnbicgXSk7CiAgICAgICAgY29uc3Qgc2lnID0gYXdhaXQgYy5zdWJ0bGUuc2lnbignSE1BQycsIGtleSwgZW5jLmVuY29kZShzdHIpKTsKICAgICAgICByZXR1cm4gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShzaWcpKS5tYXAoYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBfanNIbWFjSGV4KHNlY3JldCwgc3RyKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2FwaVByZWZpeCgpIHsKICAgIGlmICghX2FwaVByZWZpeENhY2hlKSBfYXBpUHJlZml4Q2FjaGUgPSAnLycgKyAoYXdhaXQgX2htYWNIZXgoQVBJX1NFQ1JFVCwgJ2dvZG1vZGU6YXBpOnByZWZpeDp2NCcpKS5zbGljZSgwLCAxMik7CiAgICByZXR1cm4gX2FwaVByZWZpeENhY2hlOwogIH0KICBhc3luYyBmdW5jdGlvbiBfc2lnblJlcShib2R5U3RyLCBzZXNzaW9uVG9rKSB7CiAgICBjb25zdCBjID0gX2NyeXB0b09iaigpLCBlbmMgPSBuZXcgVGV4dEVuY29kZXI7CiAgICBjb25zdCB0cyA9IE1hdGguZmxvb3IoRGF0ZS5ub3coKSAvIDFlMykudG9TdHJpbmcoKTsKICAgIGxldCBub25jZSA9ICcnOwogICAgdHJ5IHsgbm9uY2UgPSBBcnJheS5mcm9tKGMuZ2V0UmFuZG9tVmFsdWVzKG5ldyBVaW50OEFycmF5KDgpKSwgYiA9PiBiLnRvU3RyaW5nKDE2KS5wYWRTdGFydCgyLCAnMCcpKS5qb2luKCcnKTsgfSBjYXRjaCAoXykgewogICAgICBub25jZSA9IEFycmF5LmZyb20obmV3IFVpbnQ4QXJyYXkoOCksIGZ1bmN0aW9uKCkgeyByZXR1cm4gTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogMjU2KS50b1N0cmluZygxNikucGFkU3RhcnQoMiwgJzAnKTsgfSkuam9pbignJyk7CiAgICB9CiAgICBsZXQgYm9keUhhc2ggPSAnJywgc2lnbiA9ICcnLCBzdWJ0bGVPayA9IGZhbHNlOwogICAgdHJ5IHsKICAgICAgaWYgKGMgJiYgYy5zdWJ0bGUpIHsKICAgICAgICBjb25zdCBib2R5SGFzaEJ1ZiA9IGF3YWl0IGMuc3VidGxlLmRpZ2VzdCgnU0hBLTI1NicsIGVuYy5lbmNvZGUoYm9keVN0ciB8fCAnJykpOwogICAgICAgIGJvZHlIYXNoID0gQXJyYXkuZnJvbShuZXcgVWludDhBcnJheShib2R5SGFzaEJ1ZikpLm1hcChiID0+IGIudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJykpLmpvaW4oJycpOwogICAgICAgIGNvbnN0IGhtYWNLZXkgPSBhd2FpdCBjLnN1YnRsZS5pbXBvcnRLZXkoJ3JhdycsIGVuYy5lbmNvZGUoQVBJX1NFQ1JFVCksIHsgbmFtZTogJ0hNQUMnLCBoYXNoOiAnU0hBLTI1NicgfSwgZmFsc2UsIFsgJ3NpZ24nIF0pOwogICAgICAgIGNvbnN0IHNpZ0J1ZiA9IGF3YWl0IGMuc3VidGxlLnNpZ24oJ0hNQUMnLCBobWFjS2V5LCBlbmMuZW5jb2RlKHRzICsgJ3wnICsgbm9uY2UgKyAnfCcgKyBib2R5SGFzaCArICd8JyArIChzZXNzaW9uVG9rIHx8ICcnKSkpOwogICAgICAgIHNpZ24gPSBBcnJheS5mcm9tKG5ldyBVaW50OEFycmF5KHNpZ0J1ZikpLm1hcChiID0+IGIudG9TdHJpbmcoMTYpLnBhZFN0YXJ0KDIsICcwJykpLmpvaW4oJycpOwogICAgICAgIHN1YnRsZU9rID0gdHJ1ZTsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIGlmICghc3VidGxlT2spIHsKICAgICAgYm9keUhhc2ggPSBfanNTaGEyNTZCeXRlcyhib2R5U3RyIHx8ICcnKTsKICAgICAgc2lnbiA9IF9qc0htYWNIZXgoQVBJX1NFQ1JFVCwgdHMgKyAnfCcgKyBub25jZSArICd8JyArIGJvZHlIYXNoICsgJ3wnICsgKHNlc3Npb25Ub2sgfHwgJycpKTsKICAgIH0KICAgIHJldHVybiB7ICdYLVRzJzogdHMsICdYLU5vbmNlJzogbm9uY2UsICdYLVNpZ24nOiBzaWduIH07CiAgfQogIGZ1bmN0aW9uIF9jb2xsZWN0RGV2aWNlKCkgewogICAgY29uc3QgdWEgPSBuYXZpZ2F0b3IudXNlckFnZW50IHx8ICcnOwogICAgY29uc3QgaXNBbmRyb2lkID0gL2FuZHJvaWQvaS50ZXN0KHVhKTsKICAgIGNvbnN0IGlzSU9TID0gL2lwaG9uZXxpcGFkfGlwb2QvaS50ZXN0KHVhKTsKICAgIGxldCBtb2RlbCA9ICcnOwogICAgaWYgKGlzQW5kcm9pZCkgewogICAgICBjb25zdCBtID0gdWEubWF0Y2goLztccyooW147KV0rPylccytCdWlsZFwvL2kpIHx8IHVhLm1hdGNoKC9hbmRyb2lkXHMrW147KV0rO1xzKihbXjspXSspL2kpOwogICAgICBtb2RlbCA9IG0gPyBtWzFdLnRyaW0oKSA6ICcnOwogICAgfSBlbHNlIGlmIChpc0lPUykgewogICAgICBtb2RlbCA9IC9pcGFkL2kudGVzdCh1YSkgPyAnaVBhZCcgOiAvaXBvZC9pLnRlc3QodWEpID8gJ2lQb2QnIDogJ2lQaG9uZSc7CiAgICAgIGlmICgvZm9jdXMvaS50ZXN0KHVhKSkgbW9kZWwgKz0gJyAoRm9jdXMpJzsKICAgIH0KICAgIGNvbnN0IGNvbm4gPSBuYXZpZ2F0b3IuY29ubmVjdGlvbiB8fCBuYXZpZ2F0b3IubW96Q29ubmVjdGlvbiB8fCBuYXZpZ2F0b3Iud2Via2l0Q29ubmVjdGlvbjsKICAgIHJldHVybiB7CiAgICAgIG9zOiBpc0FuZHJvaWQgPyAnQW5kcm9pZCcgOiBpc0lPUyA/ICdpT1MnIDogbmF2aWdhdG9yLnBsYXRmb3JtIHx8ICdVbmtub3duJywKICAgICAgbW9kZWw6IG1vZGVsIHx8ICcnLAogICAgICBicmFuZDogJycsCiAgICAgIGlzTW9iaWxlOiBpc0FuZHJvaWQgfHwgaXNJT1MsCiAgICAgIHRvdWNoUG9pbnRzOiBuYXZpZ2F0b3IubWF4VG91Y2hQb2ludHMgfHwgMCwKICAgICAgY29yZXM6IG5hdmlnYXRvci5oYXJkd2FyZUNvbmN1cnJlbmN5IHx8IDAsCiAgICAgIG1lbW9yeTogbmF2aWdhdG9yLmRldmljZU1lbW9yeSB8fCAwLAogICAgICBzY3JlZW46IGAke3NjcmVlbi53aWR0aH14JHtzY3JlZW4uaGVpZ2h0fWAsCiAgICAgIHBpeGVsUmF0aW86IHdpbmRvdy5kZXZpY2VQaXhlbFJhdGlvIHx8IDEsCiAgICAgIGNvbm5lY3Rpb246IGNvbm4gPyBjb25uLmVmZmVjdGl2ZVR5cGUgfHwgJycgOiAnJywKICAgICAgdmVuZG9yOiBuYXZpZ2F0b3IudmVuZG9yIHx8ICcnLAogICAgICBsYW5ndWFnZTogbmF2aWdhdG9yLmxhbmd1YWdlIHx8ICcnLAogICAgICB0aW1lem9uZTogSW50bC5EYXRlVGltZUZvcm1hdCgpLnJlc29sdmVkT3B0aW9ucygpLnRpbWVab25lIHx8ICcnLAogICAgICB3ZWJkcml2ZXI6ICEhbmF2aWdhdG9yLndlYmRyaXZlcgogICAgfTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3RGUCgpIHsKICAgIHJldHVybiB7CiAgICAgIHVhOiBuYXZpZ2F0b3IudXNlckFnZW50LAogICAgICBwbGF0Zm9ybTogbmF2aWdhdG9yLnBsYXRmb3JtIHx8ICcnLAogICAgICBsYW5ndWFnZTogbmF2aWdhdG9yLmxhbmd1YWdlIHx8ICcnLAogICAgICB0aW1lem9uZTogSW50bC5EYXRlVGltZUZvcm1hdCgpLnJlc29sdmVkT3B0aW9ucygpLnRpbWVab25lIHx8ICcnLAogICAgICB3ZWJkcml2ZXI6ICEhbmF2aWdhdG9yLndlYmRyaXZlciwKICAgICAgaGFyZHdhcmVDb25jdXJyZW5jeTogbmF2aWdhdG9yLmhhcmR3YXJlQ29uY3VycmVuY3kgfHwgMCwKICAgICAgZGV2aWNlTWVtb3J5OiBuYXZpZ2F0b3IuZGV2aWNlTWVtb3J5IHx8IDAsCiAgICAgIG1heFRvdWNoUG9pbnRzOiBuYXZpZ2F0b3IubWF4VG91Y2hQb2ludHMgfHwgMCwKICAgICAgc2NyZWVuOiBgJHtzY3JlZW4ud2lkdGh9eCR7c2NyZWVuLmhlaWdodH1gLAogICAgICBjb2xvckRlcHRoOiBzY3JlZW4uY29sb3JEZXB0aCwKICAgICAgcGl4ZWxSYXRpbzogd2luZG93LmRldmljZVBpeGVsUmF0aW8gfHwgMQogICAgfTsKICB9CiAgZnVuY3Rpb24gX2NvbGxlY3RFbnYoKSB7CiAgICBjb25zdCBlbnYgPSB7fTsKICAgIHRyeSB7CiAgICAgIGNvbnN0IG5hdGl2ZVNyYyA9IEZ1bmN0aW9uLnByb3RvdHlwZS50b1N0cmluZzsKICAgICAgZW52Lnhockhvb2tlZCA9IG5hdGl2ZVNyYy5jYWxsKFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5vcGVuKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPT09IC0xCiAgICAgICAgfHwgbmF0aXZlU3JjLmNhbGwoWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQpLmluZGV4T2YoJ1tuYXRpdmUgY29kZV0nKSA9PT0gLTE7CiAgICAgIGVudi5mZXRjaEhvb2tlZCA9ICh0eXBlb2YgZmV0Y2ggPT09ICdmdW5jdGlvbicpICYmIG5hdGl2ZVNyYy5jYWxsKGZldGNoKS5pbmRleE9mKCdbbmF0aXZlIGNvZGVdJykgPT09IC0xOwogICAgICBlbnYuZ21MZWFrID0gT2JqZWN0LmdldE93blByb3BlcnR5TmFtZXMod2luZG93KS5zb21lKGZ1bmN0aW9uIChuKSB7IHJldHVybiAvXkdNX3xeZ21fLy50ZXN0KG4pOyB9KTsKICAgICAgZW52LmRldnRvb2xzID0gKHdpbmRvdy5vdXRlcldpZHRoICYmIHdpbmRvdy5pbm5lcldpZHRoICYmIE1hdGguYWJzKHdpbmRvdy5vdXRlcldpZHRoIC0gd2luZG93LmlubmVyV2lkdGgpID4gMTYwKQogICAgICAgIHx8ICh3aW5kb3cub3V0ZXJIZWlnaHQgJiYgd2luZG93LmlubmVySGVpZ2h0ICYmIE1hdGguYWJzKHdpbmRvdy5vdXRlckhlaWdodCAtIHdpbmRvdy5pbm5lckhlaWdodCkgPiAxNjApOwogICAgICB0cnkgewogICAgICAgIGNvbnN0IHQwID0gcGVyZm9ybWFuY2Uubm93KCk7CiAgICAgICAgZGVidWdnZXI7CiAgICAgICAgaWYgKHBlcmZvcm1hbmNlLm5vdygpIC0gdDAgPiA4MCkgZW52LmRldnRvb2xzID0gdHJ1ZTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gZW52OwogIH0KICBhc3luYyBmdW5jdGlvbiBfZGVyaXZlS2V5KHNlc3Npb25Ub2tlbikgewogICAgY29uc3QgZW5jID0gbmV3IFRleHRFbmNvZGVyLCBjID0gX2NyeXB0b09iaigpOwogICAgY29uc3QgYmFzZUtleSA9IGF3YWl0IGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgZW5jLmVuY29kZSgoc2Vzc2lvblRva2VuIHx8ICcnKSArICd8JyArIEFQSV9TRUNSRVQpLCAnUEJLREYyJywgZmFsc2UsIFsgJ2Rlcml2ZUJpdHMnIF0pOwogICAgY29uc3QgYml0cyA9IGF3YWl0IGMuc3VidGxlLmRlcml2ZUJpdHMoewogICAgICBuYW1lOiAnUEJLREYyJywKICAgICAgc2FsdDogZW5jLmVuY29kZSgnZ29kbW9kZS12NC1zYWx0JyksCiAgICAgIGl0ZXJhdGlvbnM6IDFlMywKICAgICAgaGFzaDogJ1NIQS0yNTYnCiAgICB9LCBiYXNlS2V5LCAyNTYpOwogICAgcmV0dXJuIGMuc3VidGxlLmltcG9ydEtleSgncmF3JywgYml0cywgewogICAgICBuYW1lOiAnQUVTLUdDTScKICAgIH0sIGZhbHNlLCBbICdkZWNyeXB0JyBdKTsKICB9CiAgZnVuY3Rpb24gX2I2NFRvQnl0ZXMoYjY0KSB7CiAgICBjb25zdCBiaW4gPSBhdG9iKGI2NCk7CiAgICByZXR1cm4gVWludDhBcnJheS5mcm9tKGJpbiwgeCA9PiB4LmNoYXJDb2RlQXQoMCkpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfZGVjcnlwdEFuc3dlcnMocGF5bG9hZCwgc2Vzc2lvblRva2VuKSB7CiAgICBjb25zdCBjID0gX2NyeXB0b09iaigpOwogICAgY29uc3Qga2V5ID0gYXdhaXQgX2Rlcml2ZUtleShzZXNzaW9uVG9rZW4pOwogICAgY29uc3QgaXYgPSBfYjY0VG9CeXRlcyhwYXlsb2FkLml2KSwgZGF0YSA9IF9iNjRUb0J5dGVzKHBheWxvYWQuZGF0YSksIHRhZyA9IF9iNjRUb0J5dGVzKHBheWxvYWQudGFnKTsKICAgIGNvbnN0IGJ1ZiA9IG5ldyBVaW50OEFycmF5KGRhdGEubGVuZ3RoICsgdGFnLmxlbmd0aCk7CiAgICBidWYuc2V0KGRhdGEpOwogICAgYnVmLnNldCh0YWcsIGRhdGEubGVuZ3RoKTsKICAgIGNvbnN0IHBsYWluID0gYXdhaXQgYy5zdWJ0bGUuZGVjcnlwdCh7CiAgICAgIG5hbWU6ICdBRVMtR0NNJywKICAgICAgaXY6IGl2CiAgICB9LCBrZXksIGJ1Zik7CiAgICByZXR1cm4gSlNPTi5wYXJzZSgobmV3IFRleHREZWNvZGVyKS5kZWNvZGUocGxhaW4pKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX2Vuc3VyZVNlc3Npb24oa2V5LCBod2lkKSB7CiAgICBpZiAoX3NlY1Nlc3Npb24udG9rZW4gJiYgX3NlY1Nlc3Npb24uZXhwID4gRGF0ZS5ub3coKSkgcmV0dXJuIF9zZWNTZXNzaW9uLnRva2VuOwogICAgaWYgKCFrZXkpIHRocm93IG5ldyBFcnJvcignVGhp4bq/dSBrZXkg4oCUIGtow7RuZyB0aOG7gyB4w6FjIHRo4buxYyBwaGnDqm4nKTsKICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hdHRlc3QnLCB7CiAgICAgIGtleToga2V5LAogICAgICBod2lkOiBod2lkIHx8IGdldEhXSUQoKSwKICAgICAgZnA6IF9jb2xsZWN0RlAoKSwKICAgICAgZGV2aWNlOiBfY29sbGVjdERldmljZSgpLAogICAgICBlbnY6IF9jb2xsZWN0RW52KCksCiAgICAgIG9sbV91c2VyOiBfY3VycmVudE9sbVNhZmUoKSwKICAgICAgY2xpZW50VmVyc2lvbjogMzksCiAgICAgIGNvbm5lY3RvclZlcnNpb246IDM5CiAgICB9KTsKICAgIGlmICghci5zdWNjZXNzKSB0aHJvdyBuZXcgRXJyb3Ioci5tZXNzYWdlIHx8IHIuZXJyb3IgfHwgJ1jDoWMgdGjhu7FjIHRoaeG6v3QgYuG7iy9t4bqhbmcgdGjhuqV0IGLhuqFpIChIVFRQICcgKyAoci5faHR0cFN0YXR1cyB8fCAwKSArICcpIOKAlCB4ZW0gcGFuZWwgYWRtaW4gbG9nIMSR4buDIGJp4bq/dCBsw70gZG8pJyk7CiAgICBfc2hvd0Fubm91bmNlKHIgJiYgci5hbm5vdW5jZSk7CiAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgdG9rZW46IHIuc2Vzc2lvbiwKICAgICAgZXhwOiBEYXRlLm5vdygpICsgKHIuZXhwaXJlc0luIC0gMzApICogMWUzLAogICAgICBmcEhhc2g6IHIuZnBIYXNoLAogICAgICBzZXE6IDEKICAgIH07CiAgICBpZiAoci5kZXZpY2UpIENVUlJFTlRfREVWSUNFID0gci5kZXZpY2U7CiAgICByZXR1cm4gci5zZXNzaW9uOwogIH0KICBmdW5jdGlvbiBfc3RhcnRIZWFydGJlYXQoKSB7CiAgICBpZiAoX2hlYXJ0YmVhdFRpbWVyKSByZXR1cm47CiAgICBfaGVhcnRiZWF0VGltZXIgPSBzZXRJbnRlcnZhbChhc3luYyAoKSA9PiB7CiAgICAgIGlmICghQ1VSUkVOVF9LRVkpIHJldHVybjsKICAgICAgbGV0IHIgPSBudWxsOwogICAgICB0cnkgewogICAgICAgIHIgPSBhd2FpdCBnbVBvc3QoJy9oZWFydGJlYXQnLCB7CiAgICAgICAgICBrZXk6IENVUlJFTlRfS0VZLAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgZnA6IF9jb2xsZWN0RlAoKSwKICAgICAgICAgIGRldmljZTogX2NvbGxlY3REZXZpY2UoKSwKICAgICAgICAgIGVudjogX2NvbGxlY3RFbnYoKSwKICAgICAgICAgIG9sbV91c2VyOiBfY3VycmVudE9sbVNhZmUoKSwKICAgICAgICAgIGNsaWVudFZlcnNpb246IDM5LAogICAgICAgICAgY29ubmVjdG9yVmVyc2lvbjogMzkKICAgICAgICB9KTsKICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgIF9oZWFydGJlYXRGYWlsKys7CiAgICAgICAgaWYgKF9oZWFydGJlYXRGYWlsID49IDEwKSB7CiAgICAgICAgICBhZGRMb2coJ+KaoO+4jyBN4bqhbmcgeeG6v3UvbeG6pXQga+G6v3QgbuG7kWkgc2VydmVyIOKAlCBnaeG7ryBuZ3V5w6puIHBoacOqbiwgdOG7sSB0aOG7rSBs4bqhaSBuaOG7i3Agc2F1IChraMO0bmcgcGjhuqNpIGJhbiwga2jDtG5nIHhvw6Ega2V5KS4nLCAnd2FybicpOwogICAgICAgICAgX2hlYXJ0YmVhdEZhaWwgPSAwOwogICAgICAgIH0KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgci5yZXZva2VkKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgdGh1IGjhu5NpIHF1eeG7gW46IHRoaeG6v3QgYuG7iy9JUCDEkcOjIGLhu4sgYWRtaW4ga2hvw6EuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIF9oZWFydGJlYXRGYWlsID0gMDsKICAgICAgaWYgKHIgJiYgci5ibG9ja2VkKSB7CiAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICBfZW50ZXJCYW5Nb2RlKCdTZXJ2ZXIgcGjDoXQgaGnhu4duIG3DtGkgdHLGsOG7nW5nIGtow7RuZyBo4bujcCBs4buHICgnICsgKHIucmVhc29uIHx8ICd1bmtub3duJykgKyAnKS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKHIgJiYgKHIuX2h0dHBTdGF0dXMgPT09IDQwNCB8fCByLl9odHRwU3RhdHVzID09PSA0MDMgJiYgci5yZXZva2VkKSkgewogICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgX2VudGVyQmFuTW9kZSgnVGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgX3Nob3dBbm5vdW5jZShyICYmIHIuYW5ub3VuY2UpOwogICAgfSwgMTVlMyk7CiAgfQogIGFzeW5jIGZ1bmN0aW9uIGdtUG9zdChwYXRoLCBkYXRhKSB7CiAgICBjb25zdCBoZWFkZXJzID0gewogICAgICAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nCiAgICB9OwogICAgbGV0IHNlc3Npb25Ub2tlbiA9IG51bGw7CiAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICBjb25zdCBhY3R1YWxQYXRoID0gcHJlZml4ICsgcGF0aDsKICAgIGlmIChwYXRoID09PSAnL3Byb2Nlc3MnIHx8IHBhdGggPT09ICcvZmlyZScgfHwgcGF0aCA9PT0gJy9tb2R1bGUnIHx8IHBhdGggPT09ICcvYW5zd2Vycy9sb29rdXAnIHx8IHBhdGggPT09ICcvYW5zZmlsZS9kZWNvZGUnKSB7CiAgICAgIHRyeSB7CiAgICAgICAgc2Vzc2lvblRva2VuID0gYXdhaXQgX2Vuc3VyZVNlc3Npb24oZGF0YSAmJiBkYXRhLmtleSwgZGF0YSAmJiBkYXRhLmh3aWQpOwogICAgICAgIGhlYWRlcnNbJ1gtU2Vzc2lvbiddID0gc2Vzc2lvblRva2VuOwogICAgICAgIGhlYWRlcnNbJ1gtU2VxJ10gPSBTdHJpbmcoX3NlY1Nlc3Npb24uc2VxIHx8IDEpOwogICAgICAgIGlmIChfc2VjU2Vzc2lvbi5mcEhhc2gpIGhlYWRlcnNbJ1gtRnAtSGFzaCddID0gX3NlY1Nlc3Npb24uZnBIYXNoOwogICAgICB9IGNhdGNoIChfc2Vzc0VycikgewogICAgICAgIGlmIChwYXRoICE9PSAnL2Fuc3dlcnMvbG9va3VwJykgdGhyb3cgX3Nlc3NFcnI7CiAgICAgICAgZGVsZXRlIGhlYWRlcnNbJ1gtU2Vzc2lvbiddOwogICAgICB9CiAgICB9CiAgICBsZXQgcmVxQm9keSA9IEpTT04uc3RyaW5naWZ5KGRhdGEpOwogICAgaWYgKFJFUVVFU1RfRU5DUllQVElPTikgewogICAgICB0cnkgewogICAgICAgIGNvbnN0IGVuYyA9IGF3YWl0IF9lbmNyeXB0UGF5bG9hZChkYXRhLCBzZXNzaW9uVG9rZW4gfHwgX2FwaVByZWZpeENhY2hlIHx8ICcnKTsKICAgICAgICByZXFCb2R5ID0gSlNPTi5zdHJpbmdpZnkoZW5jKTsKICAgICAgICBoZWFkZXJzWydYLUVuYy1WJ10gPSAnNSc7CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB9CiAgICB0cnkgewogICAgICBPYmplY3QuYXNzaWduKGhlYWRlcnMsIGF3YWl0IF9zaWduUmVxKHJlcUJvZHksIHNlc3Npb25Ub2tlbikpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IE1BWF9SRVRSWSA9IHBhdGggPT09ICcvaGVhcnRiZWF0JyA/IDMgOiAyOwogICAgbGV0IHJlc3VsdCA9IG51bGw7CiAgICBmb3IgKGxldCBhdHRlbXB0ID0gMDsgYXR0ZW1wdCA8PSBNQVhfUkVUUlk7IGF0dGVtcHQrKykgewogICAgICB0cnkgewogICAgICAgIHJlc3VsdCA9IGF3YWl0IG5ldyBQcm9taXNlKChyZXNvbHZlLCByZWplY3QpID0+IHsKICAgICAgICAgIF94aHJDYWxsKHsKICAgICAgICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgICAgICAgIHVybDogU0VSVkVSX0JBU0UgKyBhY3R1YWxQYXRoLAogICAgICAgICAgICBoZWFkZXJzOiBoZWFkZXJzLAogICAgICAgICAgICBkYXRhOiByZXFCb2R5LAogICAgICAgICAgICB0aW1lb3V0OiBhdHRlbXB0ID09PSAwID8gMTJlMyA6IDhlMywKICAgICAgICAgICAgb25sb2FkOiByID0+IHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgY29uc3QgcGFyc2VkID0gSlNPTi5wYXJzZShyLnJlc3BvbnNlVGV4dCk7CiAgICAgICAgICAgICAgICBwYXJzZWQuX2h0dHBTdGF0dXMgPSByLnN0YXR1czsKICAgICAgICAgICAgICAgIHJlc29sdmUocGFyc2VkKTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7CiAgICAgICAgICAgICAgICByZWplY3QobmV3IEVycm9yKCdQYXJzZSBlcnJvciAoSFRUUCAnICsgci5zdGF0dXMgKyAnKScpKTsKICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0sCiAgICAgICAgICAgIG9uZXJyb3I6ICgpID0+IHJlamVjdChuZXcgRXJyb3IoJ05ldHdvcmsgZXJyb3InKSksCiAgICAgICAgICAgIG9udGltZW91dDogKCkgPT4gcmVqZWN0KG5ldyBFcnJvcignVGltZW91dCcpKQogICAgICAgICAgfSk7CiAgICAgICAgfSk7CiAgICAgICAgaWYgKHJlc3VsdCAmJiByZXN1bHQuX2h0dHBTdGF0dXMgPj0gNTAwICYmIHJlc3VsdC5faHR0cFN0YXR1cyA8IDYwMCAmJiBhdHRlbXB0IDwgTUFYX1JFVFJZKSB7CiAgICAgICAgICBhd2FpdCBuZXcgUHJvbWlzZShyMiA9PiBzZXRUaW1lb3V0KHIyLCAxMjAwICogKGF0dGVtcHQgKyAxKSkpOwogICAgICAgICAgY29udGludWU7CiAgICAgICAgfQogICAgICAgIGJyZWFrOwogICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgaWYgKGF0dGVtcHQgPCBNQVhfUkVUUlkpIHsKICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKHIyID0+IHNldFRpbWVvdXQocjIsIDEyMDAgKiAoYXR0ZW1wdCArIDEpKSk7CiAgICAgICAgICBjb250aW51ZTsKICAgICAgICB9CiAgICAgICAgdGhyb3cgZTsKICAgICAgfQogICAgfQogICAgaWYgKHBhdGggPT09ICcvcHJvY2VzcycgJiYgcmVzdWx0ICYmIHJlc3VsdC5lbmNyeXB0ZWQgJiYgcmVzdWx0LnBheWxvYWQgJiYgc2Vzc2lvblRva2VuKSB7CiAgICAgIHRyeSB7CiAgICAgICAgcmVzdWx0LnF1ZXN0aW9ucyA9IGF3YWl0IF9kZWNyeXB0QW5zd2VycyhyZXN1bHQucGF5bG9hZCwgc2Vzc2lvblRva2VuKTsKICAgICAgICByZXN1bHQuZW5jcnlwdGVkID0gZmFsc2U7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICByZXN1bHQuc3VjY2VzcyA9IGZhbHNlOwogICAgICAgIHJlc3VsdC5tZXNzYWdlID0gJ0dp4bqjaSBtw6MgxJHDoXAgw6FuIHRo4bqldCBi4bqhaTogJyArIGUubWVzc2FnZTsKICAgICAgfQogICAgfQogICAgaWYgKHJlc3VsdCAmJiByZXN1bHQubmV4dF9zZXNzaW9uKSB7CiAgICAgIF9zZWNTZXNzaW9uLnRva2VuID0gcmVzdWx0Lm5leHRfc2Vzc2lvbjsKICAgICAgX3NlY1Nlc3Npb24uZXhwID0gRGF0ZS5ub3coKSArIDI3MCAqIDFlMzsKICAgICAgX3NlY1Nlc3Npb24uc2VxID0gcmVzdWx0Lm5leHRfc2VxID8gcGFyc2VJbnQocmVzdWx0Lm5leHRfc2VxLCAxMCkgOiAoX3NlY1Nlc3Npb24uc2VxIHx8IDEpICsgMTsKICAgICAgZGVsZXRlIHJlc3VsdC5uZXh0X3Nlc3Npb247CiAgICAgIGRlbGV0ZSByZXN1bHQubmV4dF9zZXE7CiAgICB9CiAgICByZXR1cm4gcmVzdWx0OwogIH0KICBmdW5jdGlvbiBnZXRVc2VySW5mbygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IG0gPSBkb2N1bWVudC5jb29raWUubWF0Y2goLyg/Ol58OyApdXNlcj0oW147XSopLyk7CiAgICAgIGlmIChtICYmIG1bMV0pIHsKICAgICAgICBjb25zdCBwYXJzZWQgPSBKU09OLnBhcnNlKGRlY29kZVVSSUNvbXBvbmVudChtWzFdKSk7CiAgICAgICAgaWYgKHBhcnNlZCAmJiAocGFyc2VkLl9pZCB8fCBwYXJzZWQuaWQpKSByZXR1cm4gcGFyc2VkOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgcmV0dXJuIHdpbmRvdy51c2VyX2luZm8gfHwgd2luZG93LnBfY29uZmlnPy51c2VyX2luZm8gfHwgdW5zYWZlV2luZG93Py51c2VyX2luZm8gfHwgbnVsbDsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuIG51bGw7CiAgICB9CiAgfQogIGZ1bmN0aW9uIF9ub3JtT2xtTmFtZShzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDogcykudHJpbSgpLnJlcGxhY2UoL3MrL2csICcgJyk7CiAgfQogIGZ1bmN0aW9uIF9yZWFkT2xtRG9tKCkgewogICAgdHJ5IHsKICAgICAgY29uc3Qgc2VscyA9IFsKICAgICAgICAnI2luZm8tYWNjb3VudCBpbnB1dC5mb3JtLWNvbnRyb2xbcmVhZG9ubHldJywKICAgICAgICAnI2luZm8tYWNjb3VudCBpbnB1dCcsCiAgICAgICAgJy51c2VyLW5hbWUgLm5hbWUnLCAnLnVzZXJuYW1lIC5uYW1lJywgJy5hY2NvdW50LW5hbWUnLAogICAgICAgICdbY2xhc3MqPSJ1c2VyTmFtZSJdJywgJ1tjbGFzcyo9IlVzZXJOYW1lIl0nLCAnW2NsYXNzKj0iYWNjb3VudC1uYW1lIl0nLAogICAgICAgICdoZWFkZXIgLmF2YXRhciB+IHNwYW4nLCAnLmhlYWRlci11c2VyIC5uYW1lJywgJy50YnAtdXNlci1uYW1lJywgJy51c2VyLWluZm8tbmFtZScKICAgICAgXTsKICAgICAgZm9yIChsZXQgayA9IDA7IGsgPCBzZWxzLmxlbmd0aDsgaysrKSB7CiAgICAgICAgY29uc3QgZWwgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKHNlbHNba10pOwogICAgICAgIGlmICghZWwpIGNvbnRpbnVlOwogICAgICAgIGNvbnN0IHJhdyA9IGVsLnZhbHVlICE9IG51bGwgPyBlbC52YWx1ZSA6IGVsLnRleHRDb250ZW50OwogICAgICAgIGNvbnN0IHYgPSBfbm9ybU9sbU5hbWUocmF3KTsKICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA+PSAyICYmIHYubGVuZ3RoIDw9IDgwICYmICEvXijEkcSDbmcgbmjhuq1wfMSRxINuZyBuaOG6rXBzKiR8bG9naW4pJC9pLnRlc3QodikpIHJldHVybiB2OwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuICcnOwogIH0KICAgIGZ1bmN0aW9uIF9jb29raWVVc2VyKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgbSA9IGRvY3VtZW50LmNvb2tpZS5tYXRjaCgvKD86Xnw7ICl1c2VyPShbXjtdKikvKTsKICAgICAgaWYgKCFtIHx8ICFtWzFdKSByZXR1cm4gbnVsbDsKICAgICAgY29uc3QgcCA9IEpTT04ucGFyc2UoZGVjb2RlVVJJQ29tcG9uZW50KG1bMV0pKTsKICAgICAgaWYgKCFwKSByZXR1cm4gbnVsbDsKICAgICAgcmV0dXJuIHAudXNlcm5hbWUgfHwgcC5uYW1lIHx8IHAuZnVsbF9uYW1lIHx8IHAuZW1haWwgfHwgcC5uaWNrbmFtZSB8fCBwLl9pZCB8fCBwLmlkIHx8IG51bGw7CiAgICB9IGNhdGNoIChfKSB7IHJldHVybiBudWxsOyB9CiAgfQogIGZ1bmN0aW9uIF9nbG9iYWxVc2VyKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgdWkgPSB3aW5kb3cudXNlcl9pbmZvIHx8ICh3aW5kb3cucF9jb25maWcgJiYgd2luZG93LnBfY29uZmlnLnVzZXJfaW5mbykgfHwgKHR5cGVvZiB1bnNhZmVXaW5kb3cgIT09ICd1bmRlZmluZWQnICYmIHVuc2FmZVdpbmRvdy51c2VyX2luZm8pIHx8IG51bGw7CiAgICAgIGlmICh1aSkgewogICAgICAgIGNvbnN0IHYgPSB1aS51c2VybmFtZSB8fCB1aS5uYW1lIHx8IHVpLmZ1bGxfbmFtZSB8fCB1aS5lbWFpbCB8fCB1aS5uaWNrbmFtZTsKICAgICAgICBpZiAodikgcmV0dXJuIHY7CiAgICAgIH0KICAgICAgY29uc3QgcGMgPSB3aW5kb3cucF9jb25maWcgfHwge307CiAgICAgIGNvbnN0IHB2ID0gcGMudXNlcm5hbWUgfHwgcGMubmFtZSB8fCBwYy5mdWxsX25hbWUgfHwgcGMuZW1haWw7CiAgICAgIGlmIChwdikgcmV0dXJuIHB2OwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBudWxsOwogIH0KICBmdW5jdGlvbiBnZXRPbG1Vc2VybmFtZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGRvbSA9IF9yZWFkT2xtRG9tKCk7CiAgICAgIGlmIChkb20pIHJldHVybiBfbm9ybU9sbU5hbWUoZG9tKTsKICAgICAgY29uc3QgY2sgPSBfY29va2llVXNlcigpOwogICAgICBpZiAoY2spIHJldHVybiBfbm9ybU9sbU5hbWUoY2spOwogICAgICBjb25zdCBnbCA9IF9nbG9iYWxVc2VyKCk7CiAgICAgIGlmIChnbCkgcmV0dXJuIF9ub3JtT2xtTmFtZShnbCk7CiAgICAgIGNvbnN0IHYgPSBsb2NhbFN0b3JhZ2UuZ2V0SXRlbSgnb2xtX3VzZXInKSB8fCBsb2NhbFN0b3JhZ2UuZ2V0SXRlbSgndXNlcm5hbWUnKSB8fCBsb2NhbFN0b3JhZ2UuZ2V0SXRlbSgndXNlcl9uYW1lJyk7CiAgICAgIGlmICh2KSByZXR1cm4gX25vcm1PbG1OYW1lKHYpOwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiAnS2hvbmdYYWNEaW5oJzsKICB9CiAgZnVuY3Rpb24gZ2V0SFdJRCgpIHsKICAgIGxldCBoID0gbG9jYWxTdG9yYWdlLmdldEl0ZW0oJ190bF9od2lkJyk7CiAgICBpZiAoIWgpIHsKICAgICAgY29uc3QgdWEgPSBuYXZpZ2F0b3IudXNlckFnZW50ICsgbmF2aWdhdG9yLmxhbmd1YWdlICsgc2NyZWVuLndpZHRoICsgc2NyZWVuLmhlaWdodDsKICAgICAgbGV0IGhhc2ggPSA1MzgxOwogICAgICBmb3IgKGxldCBpID0gMDsgaSA8IHVhLmxlbmd0aDsgaSsrKSBoYXNoID0gKGhhc2ggPDwgNSkgKyBoYXNoIF4gdWEuY2hhckNvZGVBdChpKTsKICAgICAgaCA9ICdIVycgKyBNYXRoLmFicyhoYXNoKS50b1N0cmluZygxNikudG9VcHBlckNhc2UoKS5wYWRTdGFydCg4LCAnMCcpOwogICAgICBsb2NhbFN0b3JhZ2Uuc2V0SXRlbSgnX3RsX2h3aWQnLCBoKTsKICAgIH0KICAgIHJldHVybiBoOwogIH0KICBmdW5jdGlvbiByaXBJZEZyb21VcmwoKSB7CiAgICBjb25zdCBtID0gd2luZG93LmxvY2F0aW9uLnBhdGhuYW1lLm1hdGNoKC8tKFxkKykoPzpcP3xcL3wkKS8pOwogICAgcmV0dXJuIG0gPyBtWzFdIDogbnVsbDsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0VXNlcklEKCkgewogICAgY29uc3QgdWkgPSBnZXRVc2VySW5mbygpOwogICAgcmV0dXJuIFNFU1NJT04ubWV0YS5pZF91c2VyIHx8ICh1aSA/IHVpLl9pZCB8fCB1aS5pZCA6IG51bGwpIHx8IHdpbmRvdz8ucF9jb25maWc/LmlkX3VzZXIgfHwgbnVsbDsKICB9CiAgZnVuY3Rpb24gZGV0ZWN0U2Nob29sSUQoZGF0YSkgewogICAgcmV0dXJuIGRhdGE/LmlkX3NjaG9vbCB8fCB3aW5kb3c/LnBfY29uZmlnPy5zY2hvb2xfaWQgfHwgZ2V0VXNlckluZm8oKT8uaWRfc2Nob29sIHx8IG51bGw7CiAgfQogIGZ1bmN0aW9uIGRldGVjdEdyb3VwSUQoKSB7CiAgICBjb25zdCBtID0gd2luZG93LmxvY2F0aW9uLmhyZWYubWF0Y2goL1wvbG9wXC9bXi9dK1wuKFxkKykvKTsKICAgIHJldHVybiBtICYmIG1bMV0gPyBtWzFdIDogbnVsbDsKICB9CiAgZnVuY3Rpb24gZm9yY2VHZXRNZXRhKCkgewogICAgY29uc3QgdWkgPSBnZXRVc2VySW5mbygpOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuaWRfdXNlcikgU0VTU0lPTi5tZXRhLmlkX3VzZXIgPSB1aSAmJiAodWkuX2lkIHx8IHVpLmlkKSB8fCB3aW5kb3c/LnBfY29uZmlnPy5pZF91c2VyIHx8IGRldGVjdFVzZXJJRCgpOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuaWRfY2F0ZSkgU0VTU0lPTi5tZXRhLmlkX2NhdGUgPSB3aW5kb3c/LnBfY29uZmlnPy5pZF9jYXRlIHx8IHdpbmRvdz8ucF9jb25maWc/LmlkX2V4YW0gfHwgbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lkX2NhdGUnKSB8fCBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaWRfZXhhbScpIHx8IHJpcElkRnJvbVVybCgpOwogICAgaWYgKCFTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSkgU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUgPSBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaV9jJykgfHwgbmV3IFVSTFNlYXJjaFBhcmFtcyh3aW5kb3cubG9jYXRpb24uc2VhcmNoKS5nZXQoJ2lkX2NvdXJzZXdhcmUnKSB8fCBTRVNTSU9OLm1ldGEuaWRfY2F0ZTsKICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX3NjaG9vbCkgU0VTU0lPTi5tZXRhLmlkX3NjaG9vbCA9IHVpICYmIHVpLmlkX3NjaG9vbCB8fCB3aW5kb3c/LnBfY29uZmlnPy5zY2hvb2xfaWQgfHwgbnVsbDsKICAgIGlmICghU0VTU0lPTi5tZXRhLmNzcmZfdG9rZW4pIHsKICAgICAgY29uc3QgbSA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJ21ldGFbbmFtZT0iY3NyZi10b2tlbiJdJyk7CiAgICAgIFNFU1NJT04ubWV0YS5jc3JmX3Rva2VuID0gbSA/IG0uZ2V0QXR0cmlidXRlKCdjb250ZW50JykgOiB3aW5kb3cuY3NyZl90b2tlbiB8fCAnJzsKICAgIH0KICAgIGlmICghU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSkgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSA9IGRldGVjdFN1YmplY3ROYW1lKCk7CiAgICBpZiAoIVNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSkgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID0gZGV0ZWN0RXhlcmNpc2VUaXRsZSgpOwogIH0KICBjb25zdCBLTk9XTl9TVUJKRUNUUyA9IFsKICAgICfEkOG7i2EgbMOtJywgJ8SQ4buLYSBsw70nLCAnVGnhur9uZyBBbmgnLCAnVG/DoW4nLCAnTmfhu68gdsSDbicsICdWxINuJywgJ1bhuq10IGzDrScsICdW4bqtdCBsw70nLAogICAgJ0jDs2EgaOG7jWMnLCAnSG/DoSBo4buNYycsICdTaW5oIGjhu41jJywgJ0zhu4tjaCBz4butJywgJ0dpw6FvIGThu6VjIGPDtG5nIGTDom4nLCAnR0RDRCcsCiAgICAnVGluIGjhu41jJywgJ0PDtG5nIG5naOG7hycsICfDgm0gbmjhuqFjJywgJ03hu7kgdGh14bqtdCcsICdUaOG7gyBk4bulYycsICdLaG9hIGjhu41jIHThu7Egbmhpw6puJywKICAgICdUaeG6v25nIFZp4buHdCcsICdU4buxIG5oacOqbiB2w6AgeMOjIGjhu5lpJywgJ0zhu4tjaCBz4butIHbDoCDEkOG7i2EgbMOtJywgJ8SQ4bqhbyDEkeG7qWMnLAogICAgJ1Bow7JuZyB0aOG7pyB2w6AgYW4gbmluaCBxdeG7kWMgcGjDsm5nJwogIF07CiAgZnVuY3Rpb24gX25vcm1UZXh0KHMpIHsKICAgIHJldHVybiBTdHJpbmcocyB8fCAnJykudG9Mb3dlckNhc2UoKQogICAgICAubm9ybWFsaXplKCdORkQnKS5yZXBsYWNlKC9bXHUwMzAwLVx1MDM2Zl0vZywgJycpCiAgICAgIC5yZXBsYWNlKC/EkS9nLCAnZCcpLnJlcGxhY2UoL1teYS16MC05XHNdL2csICcgJykucmVwbGFjZSgvXHMrL2csICcgJykudHJpbSgpOwogIH0KICBmdW5jdGlvbiBkZXRlY3RTdWJqZWN0TmFtZSgpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHBjID0gd2luZG93LnBfY29uZmlnIHx8IHt9OwogICAgICBjb25zdCBjYW5kID0gW3BjLnN1YmplY3RfbmFtZSwgcGMuc3ViamVjdCwgcGMuY2F0ZV9uYW1lLCBwYy5jYXRlX3RpdGxlLCBwYy5zdWJqZWN0X2NvZGUsIHBjLm5hbWVdOwogICAgICBmb3IgKGNvbnN0IGMgb2YgY2FuZCkgewogICAgICAgIGNvbnN0IHYgPSAoYyA9PSBudWxsID8gJycgOiBTdHJpbmcoYykpLnRyaW0oKTsKICAgICAgICBpZiAodiAmJiB2Lmxlbmd0aCA8PSA4MCkgcmV0dXJuIHY7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBzZWwgPSBbJ1tjbGFzcyo9InN1YmplY3QtbmFtZSJdJywgJ1tjbGFzcyo9InN1YmplY3ROYW1lIl0nLCAnW2NsYXNzKj0iY2F0ZS1uYW1lIl0nLCAnW2NsYXNzKj0iY2F0ZU5hbWUiXScsICcuYmFkZ2Utc3ViamVjdCcsICcudGFnLXN1YmplY3QnLCAnW2NsYXNzKj0iYmFkZ2UtY2F0ZSJdJywgJ1tjbGFzcyo9InBpbGwtc3ViamVjdCJdJywgJ1tjbGFzcyo9InRhZy1jYXRlIl0nXTsKICAgICAgZm9yIChjb25zdCBzIG9mIHNlbCkgewogICAgICAgIGNvbnN0IGVsID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvcihzKTsKICAgICAgICBpZiAoZWwpIHsKICAgICAgICAgIGNvbnN0IHYgPSAoZWwudGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKS5yZXBsYWNlKC9ccysvZywgJyAnKTsKICAgICAgICAgIGlmICh2ICYmIHYubGVuZ3RoIDw9IDYwKSByZXR1cm4gdjsKICAgICAgICB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBub2RlcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2gxLGgyLGgzLGg0LC50aXRsZSwuZXhhbS10aXRsZSwucHJhY3RpY2UtdGl0bGUsLmV4ZXJjaXNlLXRpdGxlLC5sZXNzb24tdGl0bGUsW2NsYXNzKj0iYmFkZ2UiXSxbY2xhc3MqPSJjaGlwIl0sW2NsYXNzKj0idGFnIl0nKTsKICAgICAgY29uc3QgaGF5ID0gW107CiAgICAgIG5vZGVzLmZvckVhY2gobiA9PiB7IGNvbnN0IHQgPSAobi50ZXh0Q29udGVudCB8fCAnJykudHJpbSgpOyBpZiAodCAmJiB0Lmxlbmd0aCA8IDEyMCkgaGF5LnB1c2godCk7IH0pOwogICAgICBoYXkucHVzaChkb2N1bWVudC50aXRsZSB8fCAnJyk7CiAgICAgIGZvciAoY29uc3Qgc3ViaiBvZiBLTk9XTl9TVUJKRUNUUykgewogICAgICAgIGNvbnN0IGsgPSBfbm9ybVRleHQoc3Viaik7CiAgICAgICAgaWYgKCFrKSBjb250aW51ZTsKICAgICAgICBmb3IgKGNvbnN0IHQgb2YgaGF5KSB7IGlmIChfbm9ybVRleHQodCkuaW5jbHVkZXMoaykpIHJldHVybiBzdWJqOyB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICByZXR1cm4gJyc7CiAgfQogIGZ1bmN0aW9uIGRldGVjdEV4ZXJjaXNlVGl0bGUoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBwYyA9IHdpbmRvdy5wX2NvbmZpZyB8fCB7fTsKICAgICAgY29uc3QgY2FuZCA9IFtwYy50aXRsZSwgcGMuZXhlcmNpc2VfdGl0bGUsIHBjLmV4YW1fbmFtZSwgcGMuZXhlcmNpc2VfbmFtZSwgcGMudGVzdF90aXRsZSwgcGMuY291cnNld2FyZV90aXRsZSwgcGMubmFtZV07CiAgICAgIGZvciAoY29uc3QgYyBvZiBjYW5kKSB7CiAgICAgICAgY29uc3QgdiA9IChjID09IG51bGwgPyAnJyA6IFN0cmluZyhjKSkudHJpbSgpOwogICAgICAgIGlmICh2ICYmIHYubGVuZ3RoIDw9IDMwMCkgcmV0dXJuIHY7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBub2RlcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2gxLC5leGFtLXRpdGxlLC5wcmFjdGljZS10aXRsZSwuZXhlcmNpc2UtdGl0bGUsLmxlc3Nvbi10aXRsZSwuY2FyZC10aXRsZSxbY2xhc3MqPSJ0aXRsZS1tYWluIl0sW2NsYXNzKj0ibGVzc29uLW5hbWUiXScpOwogICAgICBsZXQgYmVzdCA9ICcnOwogICAgICBub2Rlcy5mb3JFYWNoKG4gPT4geyBjb25zdCB0ID0gKG4udGV4dENvbnRlbnQgfHwgJycpLnRyaW0oKS5yZXBsYWNlKC9ccysvZywgJyAnKTsgaWYgKHQgJiYgdC5sZW5ndGggPiBiZXN0Lmxlbmd0aCAmJiB0Lmxlbmd0aCA8PSAzMDApIGJlc3QgPSB0OyB9KTsKICAgICAgaWYgKGJlc3QpIHJldHVybiBiZXN0OwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGxldCBsYXN0ID0gJyc7CiAgICAgIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ1tjbGFzcyo9ImJyZWFkY3J1bWIiXSBhLFtjbGFzcyo9ImNydW1iIl0gYSwuYnJlYWRjcnVtYiBhLG5hdiBhJykuZm9yRWFjaChhID0+IHsgY29uc3QgdCA9IChhLnRleHRDb250ZW50IHx8ICcnKS50cmltKCk7IGlmICh0KSBsYXN0ID0gdDsgfSk7CiAgICAgIGlmIChsYXN0ICYmIGxhc3QubGVuZ3RoIDw9IDMwMCkgcmV0dXJuIGxhc3Q7CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgbGV0IHQgPSAoZG9jdW1lbnQudGl0bGUgfHwgJycpLnJlcGxhY2UoL1stfOKAk11ccyooT0xNfG9sbSkoXC5WTnxcLnZuKT8uKiQvaSwgJycpLnJlcGxhY2UoL15ccyrEkMSDbmcgbmjhuq1wLiokL2ksICcnKS50cmltKCk7CiAgICAgIGlmICh0ICYmIHQubGVuZ3RoIDw9IDMwMCkgcmV0dXJuIHQ7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuICcnOwogIH0KICBmdW5jdGlvbiBpc0V4ZXJjaXNlUGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMgJiYgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDApIHJldHVybiB0cnVlOwogICAgICBjb25zdCBwID0gbG9jYXRpb24ucGF0aG5hbWUgfHwgJyc7CiAgICAgIGNvbnN0IHEgPSBsb2NhdGlvbi5zZWFyY2ggfHwgJyc7CiAgICAgIGlmICgvaWRfY2F0ZT18aWRfZXhhbT18aWRfY291cnNld2FyZT18KF58Wz8mXSlpX2M9fGNhdGVfaWQ9fGV4YW1faWQ9L2kudGVzdChxKSkgcmV0dXJuIHRydWU7CiAgICAgIGlmICgvXC8oZXhlcmNpc2V8cHJhY3RpY2V8bHV5ZW4tdGFwfGV4YW18dGVzdHxraWVtLXRyYXxiYWktdGFwfGxlc3NvbnxxdWl6fGNvdXJzZXdhcmUpKFwvfFw/fCQpL2kudGVzdChwKSkgcmV0dXJuIHRydWU7CiAgICAgIGlmIChkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCcucXVlc3Rpb24tbGlzdCwucS1pdGVtLFtjbGFzcyo9InF1ZXN0aW9uLWl0ZW0iXSxbZGF0YS1xdWVzdGlvbi1pZF0sdGV4dGFyZWFbZGF0YS1hY2NlcHRdLC50aW1lLWNvdW50ZG93biwjc3VibWl0LXRlc3QsW2NsYXNzKj0iZXhhbS1ib2R5Il0sW2NsYXNzKj0icXVlc3Rpb24tY29udGVudCJdJykpIHJldHVybiB0cnVlOwogICAgICByZXR1cm4gZmFsc2U7CiAgICB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBmdW5jdGlvbiByZWZyZXNoU3ViamVjdFRpdGxlVUkoKSB7CiAgICB0cnkgewogICAgICBjb25zdCBzZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zdWJqZWN0LW5hbWUnKTsKICAgICAgY29uc3QgdGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZXhlcmNpc2UtdGl0bGUnKTsKICAgICAgaWYgKHNlKSBzZS50ZXh0Q29udGVudCA9IFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgJ+KAlCc7CiAgICAgIGlmICh0ZSkgdGUudGV4dENvbnRlbnQgPSBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJ+KAlCc7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBjb25zdCBfdGxMb2dTZWVuQXJyID0gW107CiAgY29uc3QgX3RsTG9nU2VlblNldCA9IG5ldyBTZXQoKTsKICBmdW5jdGlvbiBhZGRMb2cobXNnLCB0eXBlID0gJycpIHsKICAgIGNvbnN0IGJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1sb2dib3gnKTsKICAgIGlmICghYm94KSByZXR1cm47CiAgICB0cnkgewogICAgICBjb25zdCBfbG9nS2V5ID0gKHR5cGUgfHwgJycpICsgJ3wnICsgU3RyaW5nKG1zZyA9PSBudWxsID8gJycgOiBtc2cpOwogICAgICBpZiAoX3RsTG9nU2VlblNldC5oYXMoX2xvZ0tleSkpIHJldHVybjsKICAgICAgX3RsTG9nU2VlblNldC5hZGQoX2xvZ0tleSk7CiAgICAgIF90bExvZ1NlZW5BcnIucHVzaChfbG9nS2V5KTsKICAgICAgaWYgKF90bExvZ1NlZW5BcnIubGVuZ3RoID4gMzAwKSBfdGxMb2dTZWVuU2V0LmRlbGV0ZShfdGxMb2dTZWVuQXJyLnNoaWZ0KCkpOwogICAgfSBjYXRjaCAoXykge30KICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgIGQuY2xhc3NOYW1lID0gJ3RsLWxvZyAnICsgdHlwZTsKICAgIGNvbnN0IHRpbWUgPSAobmV3IERhdGUpLnRvTG9jYWxlVGltZVN0cmluZygndmktVk4nLCB7CiAgICAgIGhvdXI6ICcyLWRpZ2l0JywKICAgICAgbWludXRlOiAnMi1kaWdpdCcsCiAgICAgIHNlY29uZDogJzItZGlnaXQnCiAgICB9KTsKICAgIGQuaW5uZXJIVE1MID0gYFske3RpbWV9XSAke21zZ31gOwogICAgYm94LmFwcGVuZENoaWxkKGQpOwogICAgYm94LnNjcm9sbFRvcCA9IGJveC5zY3JvbGxIZWlnaHQ7CiAgfQogIHdpbmRvdy5hZGRMb2cgPSBhZGRMb2c7CiAgZnVuY3Rpb24gX2lzQ2xhc3NMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24uaHJlZiB8fCAnJykuaW5kZXhPZignbG9wLWhvYy1jdWEtdG9pJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2lzSG9tZXdvcmtMaXN0UGFnZSgpIHsKICAgIHRyeSB7CiAgICAgIHJldHVybiBTdHJpbmcobG9jYXRpb24ucGF0aG5hbWUgfHwgJycpID09PSAnL2JhaS10YXAtZHVvYy1naWFvJyB8fAogICAgICAgICAgICAgU3RyaW5nKGxvY2F0aW9uLmhyZWYgfHwgJycpLmluZGV4T2YoJ2JhaS10YXAtZHVvYy1naWFvJykgIT09IC0xOwogICAgfSBjYXRjaCAoXykgeyByZXR1cm4gZmFsc2U7IH0KICB9CiAgZnVuY3Rpb24gX2FjY291bnRQYWdlKCkgewogICAgdHJ5IHsgcmV0dXJuIF9pc0NsYXNzTGlzdFBhZ2UoKSB8fCBfaXNIb21ld29ya0xpc3RQYWdlKCk7IH0gY2F0Y2ggKF8pIHsgcmV0dXJuIGZhbHNlOyB9CiAgfQogIGZ1bmN0aW9uIF9yZW1vdmVPbG1Mb2dSb3dzKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWxvZ2JveCcpOwogICAgICBpZiAoIWJveCkgcmV0dXJuOwogICAgICBib3gucXVlcnlTZWxlY3RvckFsbCgnLnRsLWxvZycpLmZvckVhY2gobiA9PiB7CiAgICAgICAgaWYgKG4uZ2V0QXR0cmlidXRlICYmIG4uZ2V0QXR0cmlidXRlKCdkYXRhLW9sbS1yb3cnKSA9PT0gJzEnKSB7IG4ucmVtb3ZlKCk7IHJldHVybjsgfQogICAgICAgIGlmICgvVMOgaSBraG/huqNuIE9MTS9pLnRlc3Qobi50ZXh0Q29udGVudCB8fCAnJykpIG4ucmVtb3ZlKCk7CiAgICAgIH0pOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgZnVuY3Rpb24gX2Vuc3VyZU9sbUxvZyh1KSB7CiAgICB0cnkgewogICAgICBjb25zdCBib3ggPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9nYm94Jyk7CiAgICAgIGlmICghYm94KSByZXR1cm47CiAgICAgIGJveC5xdWVyeVNlbGVjdG9yQWxsKCcudGwtbG9nW2RhdGEtb2xtLXJvdz0iMSJdJykuZm9yRWFjaChuID0+IG4ucmVtb3ZlKCkpOwogICAgICBpZiAoIXUgfHwgdSA9PT0gJ0tob25nWGFjRGluaCcpIHJldHVybjsKICAgICAgY29uc3QgZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICBkLmNsYXNzTmFtZSA9ICd0bC1sb2cgaW5mbyc7CiAgICAgIGQuc2V0QXR0cmlidXRlKCdkYXRhLW9sbS1yb3cnLCAnMScpOwogICAgICBjb25zdCB0aW1lID0gKG5ldyBEYXRlKS50b0xvY2FsZVRpbWVTdHJpbmcoJ3ZpLVZOJywgeyBob3VyOiAnMi1kaWdpdCcsIG1pbnV0ZTogJzItZGlnaXQnLCBzZWNvbmQ6ICcyLWRpZ2l0JyB9KTsKICAgICAgZC5pbm5lckhUTUwgPSBgWyR7dGltZX1dIPCfkaQgVMOgaSBraG/huqNuIE9MTTogJHt1fWA7CiAgICAgIGJveC5hcHBlbmRDaGlsZChkKTsKICAgICAgYm94LnNjcm9sbFRvcCA9IGJveC5zY3JvbGxIZWlnaHQ7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICAgIGxldCBfYWRtaW5CbG9ja2VkID0gZmFsc2U7CiAgZnVuY3Rpb24gX2N1cnJlbnRPbG1TYWZlKCkgewogICAgdHJ5IHsgY29uc3QgdSA9IGdldE9sbVVzZXJuYW1lKCk7IHJldHVybiB1ICYmIHUgIT09ICdLaG9uZ1hhY0RpbmgnID8gdSA6ICcnOyB9IGNhdGNoIChfKSB7IHJldHVybiAnJzsgfQogIH0KICBsZXQgX2xhc3RBZG1pblBpbmcgPSAwOwogIGxldCBfYWRtaW5DYWNoZSA9ICcnOwogIGxldCBfYWRtaW5DYWNoZUF0ID0gMDsKICBmdW5jdGlvbiBkZXRlY3RBZG1pbkFjY291bnQoKSB7CiAgICBpZiAoX2FkbWluQ2FjaGUgJiYgRGF0ZS5ub3coKSAtIF9hZG1pbkNhY2hlQXQgPCAxMDAwMCkgcmV0dXJuIF9hZG1pbkNhY2hlOwogICAgbGV0IGhpdCA9ICcnOwogICAgdHJ5IHsKICAgICAgY29uc3QgdWkgPSBnZXRVc2VySW5mbygpIHx8IHt9OwogICAgICBjb25zdCByb2xlS2V5cyA9IFsncm9sZScsICdyb2xlcycsICd0eXBlJywgJ2FjY291bnRfdHlwZScsICd1c2VyX3R5cGUnLCAnaXNfYWRtaW4nLCAnaXNBZG1pbicsICdpc190ZWFjaGVyJywgJ2lzVGVhY2hlcicsICdpc19zdGFmZicsICdpc1N0YWZmJywgJ3Bvc2l0aW9uJ107CiAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgcm9sZUtleXMubGVuZ3RoOyBpKyspIHsKICAgICAgICBjb25zdCBrID0gcm9sZUtleXNbaV07CiAgICAgICAgbGV0IHYgPSB1aVtrXTsKICAgICAgICBpZiAodiA9PSBudWxsICYmIHdpbmRvdy5wX2NvbmZpZykgdiA9IHdpbmRvdy5wX2NvbmZpZ1trXTsKICAgICAgICBpZiAodiA9PT0gdHJ1ZSkgeyBoaXQgPSAnZmxhZzonICsgazsgYnJlYWs7IH0KICAgICAgICBpZiAodHlwZW9mIHYgPT09ICdzdHJpbmcnICYmIHYgJiYgL2FkbWlufHRlYWNoZXJ8c3RhZmZ8c3VwZXJ8cXVhbnRyaXxnaWFvfGdpw6FvfHF14bqjbi9pLnRlc3QodikpIHsgaGl0ID0gayArICc9JyArIHY7IGJyZWFrOyB9CiAgICAgIH0KICAgICAgaWYgKCFoaXQpIHsKICAgICAgICBjb25zdCBlbWFpbCA9IFN0cmluZyh1aS5lbWFpbCB8fCAnJykudG9Mb3dlckNhc2UoKTsKICAgICAgICBpZiAoL2FkbWlufHRlYWNoZXJ8cXVhbnRyaXxnaWFvdmllbnxnaWFvX3ZpZW4vLnRlc3QoZW1haWwpKSBoaXQgPSAnZW1haWw6JyArIGVtYWlsOwogICAgICB9CiAgICAgIGlmICghaGl0KSB7CiAgICAgICAgY29uc3QgdW5hbWUgPSBTdHJpbmcoZ2V0T2xtVXNlcm5hbWUoKSB8fCAnJykudG9Mb3dlckNhc2UoKTsKICAgICAgICBpZiAoLyhefFteYS16XSkoYWRtaW58cXVhbnRyaXx0ZWFjaGVyfGdpYW92aWVuKShbXmEtel18JCkvLnRlc3QodW5hbWUpKSBoaXQgPSAnbmFtZTonICsgdW5hbWU7CiAgICAgIH0KICAgICAgaWYgKCFoaXQpIHsKICAgICAgICBjb25zdCBsaW5rcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2FbaHJlZl0nKTsKICAgICAgICBmb3IgKGxldCBqID0gMDsgaiA8IGxpbmtzLmxlbmd0aDsgaisrKSB7CiAgICAgICAgICBjb25zdCBoID0gbGlua3Nbal0uZ2V0QXR0cmlidXRlKCdocmVmJykgfHwgJyc7CiAgICAgICAgICBpZiAoL1wvKGFkbWlufHRlYWNoZXJ8cXVhbi10cml8Z2lhby12aWVufHN0YWZmfG1hbmFnZSkvaS50ZXN0KGgpKSB7IGhpdCA9ICdocmVmOicgKyBoOyBicmVhazsgfQogICAgICAgIH0KICAgICAgfQogICAgICBpZiAoIWhpdCkgewogICAgICAgIGNvbnN0IGJvZHlUeHQgPSAoZG9jdW1lbnQuYm9keSAmJiBkb2N1bWVudC5ib2R5LmlubmVyVGV4dCB8fCAnJykuc2xpY2UoMCwgMjAwMDApOwogICAgICAgIGlmICgvcXXhuqNuIHRy4buLIHZpw6pufHF14bqjbiB0cuG7iyBo4buHIHRo4buRbmd8dHJhbmcgcXXhuqNuIHRy4buLL2kudGVzdChib2R5VHh0KSkgaGl0ID0gJ2xhYmVsOmFkbWluJzsKICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIF9hZG1pbkNhY2hlID0gaGl0OwogICAgX2FkbWluQ2FjaGVBdCA9IERhdGUubm93KCk7CiAgICByZXR1cm4gaGl0OwogIH0KICBmdW5jdGlvbiBsb2NrQWRtaW5BY2NvdW50KHJlYXNvbikgewogICAgaWYgKF9hZG1pbkJsb2NrZWQpIHJldHVybjsKICAgIF9hZG1pbkJsb2NrZWQgPSB0cnVlOwogICAgdHJ5IHsKICAgICAgaWYgKERhdGUubm93KCkgLSBfbGFzdEFkbWluUGluZyA+IDIwMDAwKSB7CiAgICAgICAgX2xhc3RBZG1pblBpbmcgPSBEYXRlLm5vdygpOwogICAgICAgIGdtUG9zdCgnL2FkbWluLWRldGVjdCcsIHsgaHdpZDogZ2V0SFdJRCgpLCBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKSwgYWRtaW46IFN0cmluZyhyZWFzb24gfHwgJycpLnNsaWNlKDAsIDE2MCksIGNsaWVudDogJ3Y0MCcgfSkuY2F0Y2goZnVuY3Rpb24gKCkge30pOwogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsgaWYgKF9oZWFydGJlYXRUaW1lcikgeyBjbGVhckludGVydmFsKF9oZWFydGJlYXRUaW1lcik7IF9oZWFydGJlYXRUaW1lciA9IG51bGw7IH0gfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0gfSBjYXRjaCAoXykge30KICAgIHRyeSB7IGlmIChfYmFua05hdlRpbWVyKSB7IGNsZWFySW50ZXJ2YWwoX2JhbmtOYXZUaW1lcik7IF9iYW5rTmF2VGltZXIgPSBudWxsOyB9IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgewogICAgICBjb25zdCBwID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXBhbmVsJyk7IGlmIChwKSBwLnJlbW92ZSgpOwogICAgICBjb25zdCBmID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWZsb2F0QnRuJyk7IGlmIChmKSBmLnJlbW92ZSgpOwogICAgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsKICAgICAgZC5pZCA9ICd0bC1hZG1pbi1ibG9jayc7CiAgICAgIGQuc3R5bGUuY3NzVGV4dCA9ICdwb3NpdGlvbjpmaXhlZDtpbnNldDowO3otaW5kZXg6MjE0NzQ4MzY0NztiYWNrZ3JvdW5kOiMwYjBmMTQ7Y29sb3I6I2ZmODA4MDtkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyO2p1c3RpZnktY29udGVudDpjZW50ZXI7Zm9udDoxNHB4IG1vbm9zcGFjZTt0ZXh0LWFsaWduOmNlbnRlcjtwYWRkaW5nOjI0cHgnOwogICAgICBkLnRleHRDb250ZW50ID0gJ1TDoGkga2hv4bqjbiBxdeG6o24gdHLhu4svZ2nDoW8gdmnDqm4g4oCUIHTDrW5oIG7Eg25nIGtow7RuZyBraOG6oyBk4bulbmcgdHLDqm4gdMOgaSBraG/huqNuIG7DoHkuJzsKICAgICAgKGRvY3VtZW50LmRvY3VtZW50RWxlbWVudCB8fCBkb2N1bWVudC5ib2R5KS5hcHBlbmRDaGlsZChkKTsKICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIF9yZWZyZXNoT2xtQWNjb3VudChmb3JjZSkgewogICAgdHJ5IHsKICAgICAgY29uc3QgYWRtaW5IaXQgPSBkZXRlY3RBZG1pbkFjY291bnQoKTsKICAgICAgaWYgKGFkbWluSGl0KSB7IGxvY2tBZG1pbkFjY291bnQoYWRtaW5IaXQpOyByZXR1cm47IH0KICAgICAgbGV0IHUgPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICBpZiAodSA9PT0gJ0tob25nWGFjRGluaCcpIHUgPSAnJzsKICAgICAgY29uc3QgY2hhbmdlZCA9ICEhdSAmJiAhIV9sYXN0T2xtVXNlciAmJiB1ICE9PSBfbGFzdE9sbVVzZXI7CiAgICAgIGlmICh1ID09PSBfbGFzdE9sbVVzZXIgJiYgIWZvcmNlKSByZXR1cm47CiAgICAgIGlmIChjaGFuZ2VkKSB7CiAgICAgICAgdHJ5IHsgU0VTU0lPTi5tZXRhLmlkX3VzZXIgPSBudWxsOyBTRVNTSU9OLm1ldGEudXNlcm5hbWUgPSBudWxsOyB9IGNhdGNoIChfKSB7fQogICAgICAgIHRyeSB7IGZvcmNlR2V0TWV0YSgpOyB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIF9sYXN0T2xtVXNlciA9IHU7CiAgICAgIGlmICh1KSB7IHRyeSB7IFNFU1NJT04ubWV0YS51c2VybmFtZSA9IHU7IH0gY2F0Y2ggKF8pIHt9IH0KICAgICAgaWYgKF9hY2NvdW50UGFnZSgpKSBfZW5zdXJlT2xtTG9nKHUpOyBlbHNlIF9yZW1vdmVPbG1Mb2dSb3dzKCk7CiAgICAgIGlmICh1ICYmIENVUlJFTlRfS0VZKSB7CiAgICAgICAgZ21Qb3N0KCcvdmVyaWZ5JywgeyBrZXk6IENVUlJFTlRfS0VZLCBod2lkOiBnZXRIV0lEKCksIG9sbV91c2VyOiB1IH0pLnRoZW4oZnVuY3Rpb24gKHIpIHsKICAgICAgICAgIGNvbnN0IHNlcnZlck9sbSA9IChyICYmIChyLm9sbV91c2VyIHx8IHIub2xtX2FjY291bnQpKSB8fCAnJzsKICAgICAgICAgIGlmIChzZXJ2ZXJPbG0gJiYgdSAmJiBTdHJpbmcoc2VydmVyT2xtKS50b0xvd2VyQ2FzZSgpICE9PSBTdHJpbmcodSkudG9Mb3dlckNhc2UoKSkgaGFuZGxlT2xtTWlzbWF0Y2goc2VydmVyT2xtLCB1KTsKICAgICAgICB9KS5jYXRjaChmdW5jdGlvbiAoKSB7fSk7CiAgICAgIH0KICAgIH0gY2F0Y2ggKF8pIHt9CiAgfQogIGZ1bmN0aW9uIGJ1aWxkTG9ja1NjcmVlbihyZWFzb24pIHsKICAgIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtY29ubi1vdmVybGF5JykpIHJldHVybjsKICAgIGxldCBsb2NrU3R5bGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbG9jay1zdHlsZScpOwogICAgaWYgKCFsb2NrU3R5bGUpIHsKICAgICAgbG9ja1N0eWxlID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc3R5bGUnKTsKICAgICAgbG9ja1N0eWxlLmlkID0gJ3RsLWxvY2stc3R5bGUnOwogICAgICBkb2N1bWVudC5oZWFkLmFwcGVuZENoaWxkKGxvY2tTdHlsZSk7CiAgICB9CiAgICBsb2NrU3R5bGUudGV4dENvbnRlbnQgPSBnZXRMb2NrU2NyZWVuU3R5bGVzKCk7CiAgICBjb25zdCBvdmVybGF5ID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7CiAgICBvdmVybGF5LmlkID0gJ3RsLWNvbm4tb3ZlcmxheSc7CiAgICBjb25zdCB0bEZ4ID0gZ2V0VGhlbWVDb2xvcnMoQ1VSUkVOVF9USEVNRSkucGFuZWxFeHRyYSB8fCAnJzsKICAgIG92ZXJsYXkuaW5uZXJIVE1MID0gYFxuICAgICAgICAgICAgPGRpdiBpZD0idGwtY29ubi1wYW5lbCI+XG4gICAgICAgICAgICAgICAgJHt0bEZ4fVxuICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLWNvbm4taGVhZGVyIj5cbiAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLWJyYW5kLW5hbWUiPvCfmoAgVEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gR09EIE1PREUgdjMuNTwvc3Bhbj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICA8ZGl2IGlkPSJ0bC1jb25uLWJvZHkiPlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdWJ0aXRsZSI+8J+UkCBOSOG6rFAgTElDRU5TRSBLRVkgxJDhu4IgS8ONQ0ggSE/huqBUPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICR7cmVhc29uID8gYDxkaXYgY2xhc3M9InRsLXdhcm5pbmciPuKaoO+4jyAke3JlYXNvbn08L2Rpdj5gIDogJyd9XG4gICAgICAgICAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJ0ZXh0IiBjbGFzcz0idGwtaW5wdXQiIGlkPSJ0bC1rZXktaW5wdXQiXG4gICAgICAgICAgICAgICAgICAgICAgICAgICBwbGFjZWhvbGRlcj0iTmjhuq1wIGtleSBi4bqjbiBxdXnhu4FuLi4uIiBhdXRvY29tcGxldGU9Im9mZiI+XG4gICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLWJ0biB0bC1idG4tdW5sb2NrIiBpZD0idGwtYnRuLXVubG9jayI+8J+UkyBLw41DSCBIT+G6oFQ8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0idGwtYnRuIHRsLWJ0bi12aXAiICAgaWQ9InRsLWJ0bi1idXkiPvCfko4gTVVBIEtFWSAoTEnDik4gSOG7hik8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtZXJyIj48L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtaHdpZCIgaWQ9InRsLWh3aWQtZGlzcGxheSI+PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLWZvb3QiPlnDqnUgY+G6p3U6IG3DoXkgQW5kcm9pZC9pT1MgdGjhuq10IOKAoiB0csOsbmggZHV54buHdCB0aOG6rXQg4oCiIG3huqFuZyB0aOG6rXQ8L2Rpdj5cbiAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgIDwvZGl2PmA7CiAgICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKG92ZXJsYXkpOwogICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWh3aWQtZGlzcGxheScpLnRleHRDb250ZW50ID0gYPCflJEgSFdJRDogJHtnZXRIV0lEKCl9YDsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1idG4tYnV5Jykub25jbGljayA9ICgpID0+IHdpbmRvdy5vcGVuKCdodHRwczovL3QubWUvbHVvbmd0dXllbjIwJywgJ19ibGFuaycpOwogICAgY29uc3QgYnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWJ0bi11bmxvY2snKTsKICAgIGNvbnN0IGVyckJveCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1lcnInKTsKICAgIGxldCB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgIGJ0bi5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewogICAgICBpZiAodmVyaWZ5aW5nKSByZXR1cm47CiAgICAgIGNvbnN0IGtleSA9IChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwta2V5LWlucHV0JykudmFsdWUgfHwgJycpLnRyaW0oKS50b1VwcGVyQ2FzZSgpOwogICAgICBpZiAoIWtleSkgewogICAgICAgIGVyckJveC50ZXh0Q29udGVudCA9ICfinYwgVnVpIGzDsm5nIG5o4bqtcCBrZXkhJzsKICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIHZlcmlmeWluZyA9IHRydWU7CiAgICAgIGJ0bi50ZXh0Q29udGVudCA9ICfij7MgxJBBTkcgWMOBQyBUSOG7sEMuLi4nOwogICAgICBidG4uZGlzYWJsZWQgPSB0cnVlOwogICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBwcmVmaXggPSBhd2FpdCBfYXBpUHJlZml4KCk7CiAgICAgICAgY29uc3QgcGluZ09rID0gYXdhaXQgbmV3IFByb21pc2UocmVzb2x2ZSA9PiB7CiAgICAgICAgICBfeGhyQ2FsbCh7CiAgICAgICAgICAgIG1ldGhvZDogJ0dFVCcsCiAgICAgICAgICAgIHVybDogU0VSVkVSX0JBU0UgKyBwcmVmaXggKyAnL3BpbmcnLAogICAgICAgICAgICB0aW1lb3V0OiA4ZTMsCiAgICAgICAgICAgIG9ubG9hZDogciA9PiByZXNvbHZlKHIuc3RhdHVzID09PSAyMDApLAogICAgICAgICAgICBvbmVycm9yOiAoKSA9PiByZXNvbHZlKGZhbHNlKSwKICAgICAgICAgICAgb250aW1lb3V0OiAoKSA9PiByZXNvbHZlKGZhbHNlKQogICAgICAgICAgfSk7CiAgICAgICAgfSk7CiAgICAgICAgaWYgKCFwaW5nT2spIHRocm93IG5ldyBFcnJvcignS0jDlE5HIEvhur5UIE7hu5BJIMSQxq/hu6JDIFNFUlZFUi4gS2nhu4NtIHRyYTogMSkgVVJMIFNFUlZFUl9CQVNFLCAyKSBBUElfU0VDUkVUIGto4bubcCBHT0RNT0RFX1NFQ1JFVCB0csOqbiBzZXJ2ZXIsIDMpIMSRw6MgZGVwbG95L3JlZGVwbG95LicpOwogICAgICAgIGNvbnN0IGN1cnJlbnRPbG0gPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICAgIGNvbnN0IHJlc3VsdCA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsKICAgICAgICAgIGtleToga2V5LAogICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgb2xtX3VzZXI6IGN1cnJlbnRPbG0KICAgICAgICB9KTsKICAgICAgICBpZiAocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSByZXN1bHQub2xtX3VzZXIgfHwgcmVzdWx0Lm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgZXJyQm94LmlubmVySFRNTCA9IGDwn5qrIDxiPlTDoGkga2hv4bqjbiBPTE0ga2jDtG5nIGto4bubcCE8L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBLZXkgZMOgbmggY2hvOiA8Yj4ke3NlcnZlck9sbX08L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBIaeG7h24gdOG6oWk6IDxiPiR7Y3VycmVudE9sbX08L2I+PGJyPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBWdWkgbMOybmcgxJHEg25nIG5o4bqtcCDEkcO6bmcgdMOgaSBraG/huqNuIE9MTSFgOwogICAgICAgICAgICAgIGVyckJveC5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICAgICAgICAgICAgICBidG4udGV4dENvbnRlbnQgPSAn8J+UkyBLw41DSCBIT+G6oFQnOwogICAgICAgICAgICAgIGJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgICAgIHZlcmlmeWluZyA9IGZhbHNlOwogICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgICAgX3NMUy5zZXQoTFNfS0VZLCBrZXkpOwogICAgICAgICAgX3NMUy5zZXQoTFNfVFlQRSwgcmVzdWx0LnR5cGUgfHwgcmVzdWx0LnBsYW4gfHwgJ1RIVU9ORycpOwogICAgICAgICAgX3NMUy5zZXQoTFNfRVhQLCByZXN1bHQuZXhwaXJlc19hdCB8fCAnJyk7CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IGtleTsKICAgICAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgICAgIHZhbGlkOiB0cnVlLAogICAgICAgICAgICB0eXBlOiByZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiwKICAgICAgICAgICAgZXhwaXJlc19hdDogcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cAogICAgICAgICAgfTsKICAgICAgICAgIGNvbnN0IGtleVR5cGVMYWJlbCA9IChyZXN1bHQudHlwZSB8fCByZXN1bHQucGxhbiB8fCAnVEhVT05HJykudG9VcHBlckNhc2UoKTsKICAgICAgICAgIGNvbnN0IGlzUHJlbWl1bSA9IFsgJ1BSRU1JVU0nLCAnVklQJywgJ1VOTElNSVRFRCcgXS5pbmNsdWRlcyhrZXlUeXBlTGFiZWwpOwogICAgICAgICAgbGV0IGV4cGlyeUxpbmUgPSAnJzsKICAgICAgICAgIGNvbnN0IGV4UmF3ID0gcmVzdWx0LmV4cGlyZXNfYXQgfHwgcmVzdWx0LmV4cCB8fCAnJzsKICAgICAgICAgIGlmIChleFJhdykgewogICAgICAgICAgICBjb25zdCBleHBEYXRlID0gbmV3IERhdGUoZXhSYXcpOwogICAgICAgICAgICBjb25zdCBkYXlzTGVmdCA9IE1hdGguY2VpbCgoZXhwRGF0ZSAtIG5ldyBEYXRlKSAvICgxZTMgKiA2MCAqIDYwICogMjQpKTsKICAgICAgICAgICAgY29uc3QgZXhwU3RyID0gZXhwRGF0ZS50b0xvY2FsZURhdGVTdHJpbmcoJ3ZpLVZOJyk7CiAgICAgICAgICAgIGlmIChkYXlzTGVmdCA+IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+JHtleHBTdHJ9PC9iPiAoY8OybiA8Yj4ke2RheXNMZWZ0fTwvYj4gbmfDoHkpYDsgZWxzZSBpZiAoZGF5c0xlZnQgPT09IDApIGV4cGlyeUxpbmUgPSBg8J+ThSBI4bq/dCBo4bqhbjogPGI+SMO0bSBuYXk8L2I+ICgke2V4cFN0cn0pYDsgZWxzZSBleHBpcnlMaW5lID0gYPCfk4UgSOG6v3QgaOG6oW46IDxiPiR7ZXhwU3RyfTwvYj4gPHNwYW4gc3R5bGU9ImNvbG9yOiNmZjQ0NDQ7Ij4oxJHDoyBo4bq/dCBo4bqhbik8L3NwYW4+YDsKICAgICAgICAgIH0KICAgICAgICAgIG92ZXJsYXkucmVtb3ZlKCk7CiAgICAgICAgICBpZiAoIWlzUHJlbWl1bSkgewogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinIUnLAogICAgICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgICAgIGxpbmVzOiBbIGBMb+G6oWkga2V5OiA8Yj4ke2tleVR5cGVMYWJlbH08L2I+YCwgLi4uZXhwaXJ5TGluZSA/IFsgZXhwaXJ5TGluZSBdIDogW10sIGA8c3BhbiBzdHlsZT0iY29sb3I6I2ZmYzEwNzsiPuKaoO+4jyBLZXkgdGjGsOG7nW5nOiBDaOG7qWMgbsSDbmcgIkNIVeG6qE4gQuG7iiAxMCDEkEnhu4JNIiBi4buLIHbDtCBoaeG7h3UgaG/DoS48L3NwYW4+YCwgYPCfko4gTsOibmcgY+G6pXAgbMOqbiBQUkVNSVVNIMSR4buDIGTDuW5nIMSR4bqneSDEkeG7pyB0w61uaCBuxINuZyFgIF0sCiAgICAgICAgICAgICAgb25PazogKCkgPT4gY3JlYXRlVUkoKQogICAgICAgICAgICB9KTsKICAgICAgICAgIH0gZWxzZSB7CiAgICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ/Cfko4nLAogICAgICAgICAgICAgIHRpdGxlOiAnS8ONQ0ggSE/huqBUIFRIw4BOSCBDw5RORyEnLAogICAgICAgICAgICAgIGxpbmVzOiBbIGBMb+G6oWkga2V5OiA8Yj4ke2tleVR5cGVMYWJlbH08L2I+IPCfko5gLCAuLi5leHBpcnlMaW5lID8gWyBleHBpcnlMaW5lIF0gOiBbXSwgYPCflJMgVOG6pXQgY+G6oyB0w61uaCBuxINuZyDEkcOjIMSRxrDhu6NjIG3hu58ga2hvw6EhYCBdLAogICAgICAgICAgICAgIG9uT2s6ICgpID0+IGNyZWF0ZVVJKCkKICAgICAgICAgICAgfSk7CiAgICAgICAgICB9CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIGNvbnN0IHN0YXR1cyA9IHJlc3VsdC5faHR0cFN0YXR1czsKICAgICAgICAgIGxldCBtc2cgPSByZXN1bHQubWVzc2FnZSB8fCByZXN1bHQucmVhc29uIHx8IHJlc3VsdC5lcnJvciB8fCAnJzsKICAgICAgICAgIGlmIChzdGF0dXMgPT09IDQwNCB8fCByZXN1bHQuZXJyb3IgPT09ICdOb3QgZm91bmQnKSB7CiAgICAgICAgICAgIG1zZyA9ICfinYwgVGhp4bq/dCBi4buLL0lQIGPDsyB0aOG7gyDEkcOjIGLhu4sga2hvw6EgaG/hurdjIHNhaSDEkcaw4budbmcgZOG6q24gQVBJLiBLaeG7g20gdHJhIEFQSV9TRUNSRVQga2jhu5twIHNlcnZlci4nOwogICAgICAgICAgfSBlbHNlIGlmIChzdGF0dXMgPT09IDQwMykgewogICAgICAgICAgICBtc2cgPSAn4p2MICcgKyAobXNnIHx8ICdUaGnhur90IGLhu4svbeG6oW5nIGtow7RuZyBo4bujcCBs4buHIChtw6F5IOG6o28vcHJveHkvVlBOL3Ryw6xuaCBkdXnhu4d0IGdp4bqjKSDigJQgY8OzIHRo4buDIMSRw6MgYuG7iyBraG/DoSB2xKluaCB2aeG7hW4sIGxpw6puIGjhu4cgYWRtaW4uJyk7CiAgICAgICAgICB9IGVsc2UgaWYgKCFtc2cpIHsKICAgICAgICAgICAgbXNnID0gJ+KdjCBLZXkga2jDtG5nIGjhu6NwIGzhu4chIChLZXlWYXVsdCB04burIGNo4buRaSknOwogICAgICAgICAgfSBlbHNlIHsKICAgICAgICAgICAgbXNnID0gJ+KdjCAnICsgbXNnOwogICAgICAgICAgfQogICAgICAgICAgZXJyQm94LnRleHRDb250ZW50ID0gbXNnICsgKHN0YXR1cyA/IGAgW0hUVFAgJHtzdGF0dXN9XWAgOiAnJyk7CiAgICAgICAgICBlcnJCb3guc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgICAgICBidG4udGV4dENvbnRlbnQgPSAn8J+UkyBLw41DSCBIT+G6oFQnOwogICAgICAgICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICB2ZXJpZnlpbmcgPSBmYWxzZTsKICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICBlcnJCb3gudGV4dENvbnRlbnQgPSAn4p2MIEtow7RuZyB0aOG7gyBr4bq/dCBu4buRaSBzZXJ2ZXI6ICcgKyBlLm1lc3NhZ2U7CiAgICAgICAgZXJyQm94LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgICAgIGJ0bi50ZXh0Q29udGVudCA9ICfwn5STIEvDjUNIIEhP4bqgVCc7CiAgICAgICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgdmVyaWZ5aW5nID0gZmFsc2U7CiAgICAgIH0KICAgIH07CiAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwta2V5LWlucHV0JykuYWRkRXZlbnRMaXN0ZW5lcigna2V5ZG93bicsIGUgPT4gewogICAgICBpZiAoZS5rZXkgPT09ICdFbnRlcicpIGJ0bi5jbGljaygpOwogICAgfSk7CiAgfQogIGZ1bmN0aW9uIGNyZWF0ZVVJKCkgewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lbCcpKSByZXR1cm47CiAgICBsZXQgdWlTdHlsZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC11aS1zdHlsZScpOwogICAgaWYgKCF1aVN0eWxlKSB7CiAgICAgIHVpU3R5bGUgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzdHlsZScpOwogICAgICB1aVN0eWxlLmlkID0gJ3RsLXVpLXN0eWxlJzsKICAgICAgZG9jdW1lbnQuaGVhZC5hcHBlbmRDaGlsZCh1aVN0eWxlKTsKICAgIH0KICAgIHVpU3R5bGUudGV4dENvbnRlbnQgPSBnZXRNYWluVUlTdHlsZXMoKTsKICAgIGNvbnN0IGtleVR5cGUgPSBLRVlfU1RBVFVTLnR5cGUgfHwgX3NMUy5nZXQoTFNfVFlQRSkgfHwgJ1RIVU9ORyc7CiAgICBjb25zdCBrZXlUeXBlVXAgPSBrZXlUeXBlLnRvVXBwZXJDYXNlKCk7CiAgICBjb25zdCBiYWRnZUNsYXNzID0ga2V5VHlwZVVwID09PSAnVU5MSU1JVEVEJyA/ICd0bC1iYWRnZSB1bmxpbWl0ZWQnIDoga2V5VHlwZVVwID09PSAnUFJFTUlVTScgfHwga2V5VHlwZVVwID09PSAnVklQJyA/ICd0bC1iYWRnZSB2aXAnIDogJ3RsLWJhZGdlJzsKICAgIGNvbnN0IGJhZGdlSWNvbiA9IGtleVR5cGVVcCA9PT0gJ1VOTElNSVRFRCcgPyAn8J+UpSBVTkxJTUlURUQnIDoga2V5VHlwZVVwID09PSAnUFJFTUlVTScgfHwga2V5VHlwZVVwID09PSAnVklQJyA/ICfwn5KOIFBSRU1JVU0nIDogJ/CflJEgVEjGr+G7nE5HJzsKICAgIGNvbnN0IGV4cFN0ciA9ICgoKSA9PiB7CiAgICAgIGNvbnN0IGUgPSBfc0xTLmdldChMU19FWFApOwogICAgICBpZiAoIWUpIHJldHVybiAnJzsKICAgICAgY29uc3QgZCA9IG5ldyBEYXRlKGUpOwogICAgICByZXR1cm4gaXNOYU4oZCkgPyAnJyA6IGAgKGV4cDogJHtkLnRvTG9jYWxlRGF0ZVN0cmluZygndmktVk4nKX0pYDsKICAgIH0pKCk7CiAgICBjb25zdCB0aGVtZUNhcmRzSFRNTCA9IFsgJ2RlZmF1bHQnLCAnZ3JheScsICdwaW5rJyBdLm1hcCh0ID0+IHsKICAgICAgY29uc3QgdEluZm8gPSBnZXRUaGVtZUNvbG9ycyh0KTsKICAgICAgY29uc3QgaXNBY3RpdmUgPSB0ID09PSBDVVJSRU5UX1RIRU1FOwogICAgICByZXR1cm4gYDxkaXYgY2xhc3M9InRsLXRjICR7aXNBY3RpdmUgPyAnYWN0aXZlJyA6ICcnfSIgZGF0YS10PSIke3R9Ij5cbiAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC10Yy1wcmV2IiBzdHlsZT0iYmFja2dyb3VuZDoke3RJbmZvLnByZXZpZXdCZ307Ym9yZGVyOjFweCBzb2xpZCAke3RJbmZvLnByZXZpZXdCb3JkZXJ9OyI+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXRjLXByZXYtaW5uZXIiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXRjLXByZXYtdGV4dCIgc3R5bGU9ImNvbG9yOiR7dEluZm8ucHJldmlld1RleHR9OyI+JHt0SW5mby50aGVtZUxhYmVsLnJlcGxhY2UoL15bXlxzXStccy8sICcnKS50b1VwcGVyQ2FzZSgpfTwvc3Bhbj5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtdGMtbGJsIj4ke3RJbmZvLnRoZW1lTGFiZWx9PC9kaXY+XG4gICAgICAgICAgICA8L2Rpdj5gOwogICAgfSkuam9pbignJyk7CiAgICBjb25zdCB0YyA9IGdldFRoZW1lQ29sb3JzKENVUlJFTlRfVEhFTUUpOwogICAgY29uc3Qgd3JhcCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgd3JhcC5pbm5lckhUTUwgPSBgXG4gICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1mbG9hdEJ0biI+4pqhPC9idXR0b24+XG4gICAgICAgICAgICA8ZGl2IGlkPSJ0bC1wYW5lbCIgY2xhc3M9ImhpZGRlbiI+XG4gICAgICAgICAgICAgICAgJHt0Yy5wYW5lbEV4dHJhIHx8ICcnfVxuICAgICAgICAgICAgICAgIDxkaXYgaWQ9InRsLXAtaGVhZGVyIj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtcC1icmFuZCI+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c3Bhbj7wn5qAPC9zcGFuPlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXAtbmFtZSI+VEhJw4pOIFRBSSBUw5kgVOG7mEkgLy8gR09EIE1PREU8L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBjbGFzcz0iJHtiYWRnZUNsYXNzfSI+JHtiYWRnZUljb259PC9zcGFuPlxuICAgICAgICAgICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4OyI+XG4gICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1zZXR0aW5nc0J0biIgdGl0bGU9IkPDoGkgxJHhurd0IGdpYW8gZGnhu4duIj7impk8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxidXR0b24gaWQ9InRsLWNsb3NlQnRuIj7inJU8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgPC9kaXY+XG5cbiAgICAgICAgICAgICAgICBceDNjIS0tIFNldHRpbmdzIG92ZXJsYXkgLS1ceDNlXG4gICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtc28iIGNsYXNzPSJoaWRkZW4iPlxuICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1oZHIiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPHNwYW4gY2xhc3M9InRsLXNvLXRpdGxlIj7impkgQ8OASSDEkOG6tlQgR0lBTyBESeG7hk48L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgICAgICA8YnV0dG9uIGlkPSJ0bC1zb0Nsb3NlIj7inJU8L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWJvZHkiPlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tbGJsIj7wn46oIENo4buNbiBtw6B1IHPhuq9jIGdpYW8gZGnhu4duPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC10aGVtZS1jYXJkcyI+JHt0aGVtZUNhcmRzSFRNTH08L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxkaXYgY2xhc3M9InRsLXNvLWRpdmlkZXIiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtaGludCI+w4FwIGThu6VuZyBuZ2F5IGzhuq1wIHThu6ljIGNobyB0b8OgbiBi4buZIGdpYW8gZGnhu4duPGJyPmvhu4MgY+G6oyBtw6BuIGjDrG5oIMSRxINuZyBuaOG6rXAgdsOgIHRow7RuZyBiw6FvIGtleTwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc28tZGl2aWRlciI+PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zby1sYmwiPvCflJEgUXXhuqNuIGzDvSBrZXk8L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxidXR0b24gY2xhc3M9InRsLWNoYW5nZS1rZXkiIGlkPSJ0bC1jaGFuZ2VLZXkiPvCflIQgxJDhu5RJIEtFWTwvYnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtaGludCIgc3R5bGU9Im1hcmdpbi10b3A6NHB4OyI+WG/DoSBrZXkgaGnhu4duIHThuqFpIHbDoCBxdWF5IHbhu4EgbcOgbiBow6xuaCDEkcSDbmcgbmjhuq1wPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgIDwvZGl2PlxuXG4gICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtcC1ib2R5Ij5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3RhdGJveCI+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJjb2xvcjpyZ2JhKDI1NSwyNTUsMjU1LDAuNCk7Zm9udC1zaXplOjEwcHg7dGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlO2ZvbnQtd2VpZ2h0OjYwMDsiPi8vIFRy4bqhbmcgdGjDoWkgaOG7hyB0aOG7kW5nPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdGF0cm93Ij7inIUgTuG6oXAgZOG7ryBsaeG7h3U6IDxzcGFuIGlkPSJ0bC1xY291bnQiIHN0eWxlPSJjb2xvcjojMDBlNjc2O2ZvbnQtd2VpZ2h0OmJvbGQ7bWFyZ2luLWxlZnQ6NXB4Ij4wPC9zcGFuPiBjw6J1PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IGNsYXNzPSJ0bC1zdGF0cm93Ij7wn5SNIENo4bq/IMSR4buZOiA8c3BhbiBpZD0idGwtbW9kZS1kZXRlY3RlZCIgc3R5bGU9ImNvbG9yOiM0ZmFjZmU7Zm9udC13ZWlnaHQ6Ym9sZDttYXJnaW4tbGVmdDo1cHgiPlBSQUNUSUNFPC9zcGFuPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtc3RhdHJvdyI+8J+UkCBLZXk6IDxzcGFuIHN0eWxlPSJjb2xvcjojZmZjMTA3OyI+JHtrZXlUeXBlfTwvc3Bhbj4ke2V4cFN0cn08L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImhlaWdodDoxcHg7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoOTBkZWcsdHJhbnNwYXJlbnQsJHt0Yy5ib3JkZXJ9LHRyYW5zcGFyZW50KTsiPjwvZGl2PlxuICAgICAgICAgICAgICAgICAgICA8ZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjkuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmdsb3dDb2xvcn07Zm9udC1mYW1pbHk6J09yYml0cm9uJzsiPuKamSBDSOG6viDEkOG7mCBWxq/hu6JUIFLDgE88L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxzZWxlY3QgaWQ9InRsLW1vZGVTZWxlY3QiPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9InByYWN0aWNlIj7imqEgTHV54buHbiBU4bqtcDwvb3B0aW9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9ImV4YW0iIHNlbGVjdGVkPvCflKUgS2nhu4NtIFRyYTwvb3B0aW9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9InZpZGVvIj7wn46lIFZpZGVvIFF1aXo8L29wdGlvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDwvc2VsZWN0PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOjkuNXB4O2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjoke3RjLmdsb3dDb2xvcn07Zm9udC1mYW1pbHk6J09yYml0cm9uJzttYXJnaW4tdG9wOjZweDsiPuKPsSBUSOG7nEkgR0lBTiBMw4BNIELDgEkgKFBIw5pUKTwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGlucHV0IHR5cGU9Im51bWJlciIgc3RlcD0iMC4wMSIgY2xhc3M9InRsLWdvZC1pbnB1dCIgaWQ9InRsLWdvZC10aW1lIlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHBsYWNlaG9sZGVyPSJU4buxIHJhbmRvbSAxMOKAkzMwIHBow7p0IGtoaSBjaMawYSBuaOG6rXAgwrcgbmjhuq1wIHRheSDEkeG7gyB0w7l5IGNo4buJbmggKHZkIDI1LjMwID0gMjVwMzBzKSI+XG4gICAgICAgICAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTo5LjVweDtmb250LXdlaWdodDo3MDA7Y29sb3I6JHt0Yy5nbG93Q29sb3J9O2ZvbnQtZmFtaWx5OidPcmJpdHJvbic7bWFyZ2luLXRvcDo2cHg7Ij7wn46vIMSQaeG7g20gbeG7pWMgdGnDqnU8L2Rpdj5cbiAgICAgICAgICAgICAgICAgICAgPHNlbGVjdCBpZD0idGwtZ29kLXRhcmdldC1zY29yZSI+XG4gICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSI3Ij43xJE8L29wdGlvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IjgiPjjEkTwvb3B0aW9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgPG9wdGlvbiB2YWx1ZT0iOSI+OcSRPC9vcHRpb24+XG4gICAgICAgICAgICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSIxMCIgc2VsZWN0ZWQ+MTDEkTwvb3B0aW9uPlxuICAgICAgICAgICAgICAgICAgICA8L3NlbGVjdD5cbiAgICAgICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgICAgIDxidXR0b24gaWQ9InRsLWZpcmVCdG4iPvCfkqUgQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk08L2J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBjbGFzcz0idGwtY29uc29sZSIgaWQ9InRsLWxvZ2JveCI+PC9kaXY+XG4gICAgICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgICAgICAgPGRpdiBpZD0idGwtcC1mb290ZXIiPlxuICAgICAgICAgICAgICAgICAgICA8c3Bhbj5HT0QgTU9ERSB2My41IOKAlCBTRUNVUkUgdjUuMSAodjE3IGFudGktYmFuKTwvc3Bhbj5cbiAgICAgICAgICAgICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTpmbGV4O2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NXB4OyI+XG4gICAgICAgICAgICAgICAgICAgICAgICA8ZGl2IHN0eWxlPSJ3aWR0aDo2cHg7aGVpZ2h0OjZweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOiMwMGU2NzY7Ym94LXNoYWRvdzowIDAgNnB4ICMwMGU2NzY7YW5pbWF0aW9uOmNvbm5CbGluayAxLjhzIGluZmluaXRlOyI+PC9kaXY+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBpZD0idGwtc3ZyU3RhdHVzIj7wn5S1IFNlcnZlcjogT0s8L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgPC9kaXY+YDsKICAgIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQod3JhcCk7CiAgICB0cnkgeyBfc2NoZWR1bGVBbnNGaWxlUmVzY3VlKCk7IH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBmbG9hdEJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1mbG9hdEJ0bicpOwogICAgY29uc3QgcGFuZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcGFuZWwnKTsKICAgIGZsb2F0QnRuLm9uY2xpY2sgPSAoKSA9PiBwYW5lbC5jbGFzc0xpc3QudG9nZ2xlKCdoaWRkZW4nKTsKICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1jbG9zZUJ0bicpLm9uY2xpY2sgPSAoKSA9PiB7CiAgICAgIHBhbmVsLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgICBjb25zdCBzbyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1zbycpOwogICAgICBpZiAoc28pIHNvLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgfTsKICAgIGNvbnN0IGhkciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wLWhlYWRlcicpOwogICAgbGV0IGlzRHJhZ2dpbmcgPSBmYWxzZSwgc3RhcnRYID0gMCwgc3RhcnRZID0gMCwgaW5pdExlZnQgPSAwLCBpbml0VG9wID0gMDsKICAgIGlmIChoZHIpIHsKICAgICAgaGRyLmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNlZG93bicsIGUgPT4gewogICAgICAgIGlmIChlLnRhcmdldC5pZCA9PT0gJ3RsLWNsb3NlQnRuJyB8fCBlLnRhcmdldC5pZCA9PT0gJ3RsLXNldHRpbmdzQnRuJykgcmV0dXJuOwogICAgICAgIGlzRHJhZ2dpbmcgPSB0cnVlOwogICAgICAgIHN0YXJ0WCA9IGUuY2xpZW50WDsKICAgICAgICBzdGFydFkgPSBlLmNsaWVudFk7CiAgICAgICAgY29uc3QgciA9IHBhbmVsLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgICAgIGluaXRMZWZ0ID0gci5sZWZ0OwogICAgICAgIGluaXRUb3AgPSByLnRvcDsKICAgICAgfSk7CiAgICB9CiAgICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZW1vdmUnLCBlID0+IHsKICAgICAgaWYgKCFpc0RyYWdnaW5nKSByZXR1cm47CiAgICAgIHBhbmVsLnN0eWxlLmxlZnQgPSBpbml0TGVmdCArIGUuY2xpZW50WCAtIHN0YXJ0WCArICdweCc7CiAgICAgIHBhbmVsLnN0eWxlLnRvcCA9IGluaXRUb3AgKyBlLmNsaWVudFkgLSBzdGFydFkgKyAncHgnOwogICAgICBwYW5lbC5zdHlsZS50cmFuc2Zvcm0gPSAnbm9uZSc7CiAgICB9KTsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNldXAnLCAoKSA9PiB7CiAgICAgIGlzRHJhZ2dpbmcgPSBmYWxzZTsKICAgIH0pOwogICAgY29uc3Qgc28gPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtc28nKTsKICAgIGNvbnN0IHNldHRpbmdzQnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXNldHRpbmdzQnRuJyk7CiAgICBjb25zdCBzb0Nsb3NlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLXNvQ2xvc2UnKTsKICAgIGlmIChzZXR0aW5nc0J0biAmJiBzbykgewogICAgICBzZXR0aW5nc0J0bi5vbmNsaWNrID0gKCkgPT4gewogICAgICAgIGNvbnN0IGlzT3BlbiA9ICFzby5jbGFzc0xpc3QuY29udGFpbnMoJ2hpZGRlbicpOwogICAgICAgIHNvLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGRlbicpOwogICAgICAgIHNldHRpbmdzQnRuLmNsYXNzTGlzdC50b2dnbGUoJ2FjdGl2ZScsICFpc09wZW4pOwogICAgICB9OwogICAgfQogICAgaWYgKHNvQ2xvc2UpIHsKICAgICAgc29DbG9zZS5vbmNsaWNrID0gKCkgPT4gewogICAgICAgIHNvLmNsYXNzTGlzdC5hZGQoJ2hpZGRlbicpOwogICAgICAgIGlmIChzZXR0aW5nc0J0bikgc2V0dGluZ3NCdG4uY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7CiAgICAgIH07CiAgICB9CiAgICBpZiAoc28pIHsKICAgICAgc28ucXVlcnlTZWxlY3RvckFsbCgnLnRsLXRjJykuZm9yRWFjaChjYXJkID0+IHsKICAgICAgICBjYXJkLmFkZEV2ZW50TGlzdGVuZXIoJ2NsaWNrJywgKCkgPT4gewogICAgICAgICAgY29uc3QgbmV3VGhlbWUgPSBjYXJkLmRhdGFzZXQudDsKICAgICAgICAgIGlmIChuZXdUaGVtZSA9PT0gQ1VSUkVOVF9USEVNRSkgewogICAgICAgICAgICBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgICAgICAgaWYgKHNldHRpbmdzQnRuKSBzZXR0aW5nc0J0bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgc28ucXVlcnlTZWxlY3RvckFsbCgnLnRsLXRjJykuZm9yRWFjaChjID0+IHsKICAgICAgICAgICAgYy5jbGFzc0xpc3QudG9nZ2xlKCdhY3RpdmUnLCBjLmRhdGFzZXQudCA9PT0gbmV3VGhlbWUpOwogICAgICAgICAgfSk7CiAgICAgICAgICBhcHBseVRoZW1lTGl2ZShuZXdUaGVtZSk7CiAgICAgICAgICBjb25zdCBleGlzdEZ4ID0gcGFuZWwucXVlcnlTZWxlY3RvcignI3RsLWNvbm4tZngtYmFyLCN0bC1jb25uLWZ4LXBldGFscycpOwogICAgICAgICAgaWYgKGV4aXN0RngpIGV4aXN0RngucmVtb3ZlKCk7CiAgICAgICAgICBjb25zdCBuZXdUYyA9IGdldFRoZW1lQ29sb3JzKG5ld1RoZW1lKTsKICAgICAgICAgIGlmIChuZXdUYy5wYW5lbEV4dHJhKSB7CiAgICAgICAgICAgIGNvbnN0IHRtcCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgICAgICB0bXAuaW5uZXJIVE1MID0gbmV3VGMucGFuZWxFeHRyYTsKICAgICAgICAgICAgY29uc3QgZnhFbCA9IHRtcC5maXJzdEVsZW1lbnRDaGlsZDsKICAgICAgICAgICAgaWYgKGZ4RWwpIHBhbmVsLmluc2VydEJlZm9yZShmeEVsLCBwYW5lbC5maXJzdENoaWxkKTsKICAgICAgICAgIH0KICAgICAgICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICAgICAgICBzby5jbGFzc0xpc3QuYWRkKCdoaWRkZW4nKTsKICAgICAgICAgICAgaWYgKHNldHRpbmdzQnRuKSBzZXR0aW5nc0J0bi5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICAgICAgICAgIH0sIDMyMCk7CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgfQogICAgY29uc3QgbW9kZVNlbGVjdCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tb2RlU2VsZWN0Jyk7CiAgICBjb25zdCBkZXRlY3RlZE1vZGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtbW9kZS1kZXRlY3RlZCcpOwogICAgaWYgKG1vZGVTZWxlY3QpIHsKICAgICAgbW9kZVNlbGVjdC5hZGRFdmVudExpc3RlbmVyKCdjaGFuZ2UnLCBmdW5jdGlvbigpIHsKICAgICAgICBpZiAoZGV0ZWN0ZWRNb2RlKSBkZXRlY3RlZE1vZGUudGV4dENvbnRlbnQgPSB0aGlzLnZhbHVlLnRvVXBwZXJDYXNlKCk7CiAgICAgIH0pOwogICAgfQogICAgdmFyIF9nb2RUaW1lQ3VzdG9tID0gZmFsc2U7CiAgICBmdW5jdGlvbiBfcmFuZEV4YW1UaW1lKCkgeyB2YXIgbSA9IDEwICsgTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogMjEpOyB2YXIgc2VjID0gTWF0aC5mbG9vcihNYXRoLnJhbmRvbSgpICogNjApOyByZXR1cm4gbSArICcuJyArIFN0cmluZyhzZWMpLnBhZFN0YXJ0KDIsICcwJyk7IH0gLy8gW3Y5LjRdIDEwLi4zMCBwaMO6dCArIDAwLi41OSBnacOieSwgdmQgMTUuMTUKICAgIGZ1bmN0aW9uIF9zeW5jR29kVGltZUF1dG8oKSB7CiAgICAgIHZhciBpbnAgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRpbWUnKTsKICAgICAgaWYgKCFpbnAgfHwgX2dvZFRpbWVDdXN0b20pIHJldHVybjsKICAgICAgaW5wLnZhbHVlID0gX3JhbmRFeGFtVGltZSgpOwogICAgICB0cnkgeyB3aW5kb3cuX190bEdvZFRpbWVDdXN0b20gPSBmYWxzZTsgfSBjYXRjaCAoXykge30KICAgIH0KICAgIHZhciBfZ29kVGltZUVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10aW1lJyk7CiAgICBpZiAoX2dvZFRpbWVFbCkgewogICAgICBbJ2lucHV0JywgJ2NoYW5nZScsICdibHVyJywgJ3Bhc3RlJywgJ2tleWRvd24nXS5mb3JFYWNoKGZ1bmN0aW9uKGV2KSB7CiAgICAgICAgX2dvZFRpbWVFbC5hZGRFdmVudExpc3RlbmVyKGV2LCBmdW5jdGlvbigpIHsKICAgICAgICAgIF9nb2RUaW1lQ3VzdG9tID0gdHJ1ZTsKICAgICAgICAgIHRyeSB7IHdpbmRvdy5fX3RsR29kVGltZUN1c3RvbSA9IHRydWU7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgfSk7CiAgICAgIH0pOwogICAgICBfc3luY0dvZFRpbWVBdXRvKCk7CiAgICB9CiAgICBhc3luYyBmdW5jdGlvbiBmb3JjZUZldGNoUXVlc3Rpb25zKCkgewogICAgICB0cnkgewogICAgICAgIGZvcmNlR2V0TWV0YSgpOwogICAgICAgIGNvbnN0IFVXID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgICAgdHJ5IHsKICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSB7CiAgICAgICAgICAgIGZvciAobGV0IGkgPSAwOyBpIDwgYnVmLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgICAgICAgY29uc3QgaXQgPSBidWZbaV07CiAgICAgICAgICAgICAgaWYgKGl0ICYmIGl0LnVybCAmJiBpdC50ZXh0KSB7CiAgICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShpdC51cmwsIGl0LnRleHQpOwogICAgICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgeyB0cnkgeyByZXNjdWVBbnNGaWxlUmVxdWVzdCgpOyB9IGNhdGNoIChfKSB7fSByZXR1cm4gdHJ1ZTsgfQogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCByZXNMaXN0ID0gKHR5cGVvZiBwZXJmb3JtYW5jZSAhPT0gJ3VuZGVmaW5lZCcgJiYgcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSkgPyBwZXJmb3JtYW5jZS5nZXRFbnRyaWVzQnlUeXBlKCdyZXNvdXJjZScpIDogW107CiAgICAgICAgICBmb3IgKGxldCByaSA9IDA7IHJpIDwgcmVzTGlzdC5sZW5ndGg7IHJpKyspIHsKICAgICAgICAgICAgY29uc3QgdSA9IHJlc0xpc3RbcmldLm5hbWUgfHwgJyc7CiAgICAgICAgICAgIGlmICghdSB8fCB1LmluZGV4T2YoU0VSVkVSX0JBU0UpICE9PSAtMSkgY29udGludWU7CiAgICAgICAgICAgIGlmICghKHUuaW5kZXhPZignZ2V0LXF1ZXN0aW9uJykgIT09IC0xIHx8IHUuaW5kZXhPZignZ2V0LXRlc3QnKSAhPT0gLTEgfHwgQVBJX0tFWVdPUkRTLnNvbWUoayA9PiB1LmluZGV4T2YoaykgIT09IC0xKSkpIGNvbnRpbnVlOwogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIGNvbnN0IHIyID0gYXdhaXQgZmV0Y2godSwgeyBjcmVkZW50aWFsczogJ2luY2x1ZGUnLCBjYWNoZTogJ25vLWNhY2hlJyB9KTsKICAgICAgICAgICAgICBpZiAocjIgJiYgcjIub2spIHsKICAgICAgICAgICAgICAgIGNvbnN0IHQyID0gYXdhaXQgcjIudGV4dCgpOwogICAgICAgICAgICAgICAgdHJ5IHsgaGFuZGxlUmF3UmVzcG9uc2UodSwgdDIpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgICAgaWYgKFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSB7IHRyeSB7IHJlc2N1ZUFuc0ZpbGVSZXF1ZXN0KCk7IH0gY2F0Y2ggKF8pIHt9IHJldHVybiB0cnVlOyB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICBjb25zdCBsYXN0ID0gVVcuX190bF9sYXN0X3FyZXE7CiAgICAgICAgaWYgKGxhc3QgJiYgbGFzdC51cmwpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGZvcHRzID0gewogICAgICAgICAgICAgIG1ldGhvZDogbGFzdC5tZXRob2QgfHwgJ0dFVCcsCiAgICAgICAgICAgICAgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywKICAgICAgICAgICAgICBjYWNoZTogJ25vLWNhY2hlJwogICAgICAgICAgICB9OwogICAgICAgICAgICBpZiAobGFzdC5ib2R5ICYmIChsYXN0Lm1ldGhvZCB8fCAnR0VUJykudG9VcHBlckNhc2UoKSAhPT0gJ0dFVCcpIHsKICAgICAgICAgICAgICBmb3B0cy5oZWFkZXJzID0gewogICAgICAgICAgICAgICAgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQ7IGNoYXJzZXQ9VVRGLTgnLAogICAgICAgICAgICAgICAgJ1gtUmVxdWVzdGVkLVdpdGgnOiAnWE1MSHR0cFJlcXVlc3QnCiAgICAgICAgICAgICAgfTsKICAgICAgICAgICAgICBmb3B0cy5ib2R5ID0gbGFzdC5ib2R5OwogICAgICAgICAgICB9CiAgICAgICAgICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKGxhc3QudXJsLCBmb3B0cyk7CiAgICAgICAgICAgIGlmIChyZXMub2spIHsKICAgICAgICAgICAgICBjb25zdCB0eHQgPSBhd2FpdCByZXMudGV4dCgpOwogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShsYXN0LnVybCwgdHh0KTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChlKSB7CiAgICAgICAgICAgIGNvbnNvbGUud2FybignW1RMXSByZXBsYXkgZmFpbCcsIGUpOwogICAgICAgICAgfQogICAgICAgIH0KICAgICAgICByZXR1cm4gU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA+IDA7CiAgICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgICByZXR1cm4gZmFsc2U7CiAgICAgIH0KICAgIH0KICAgIGZ1bmN0aW9uIF9hcHBseUV4YW1UaW1lKCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgaW5wID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWdvZC10aW1lIik7CiAgICAgIGlmICghaW5wKSByZXR1cm47CiAgICAgIGNvbnN0IG1vZGVFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1tb2RlU2VsZWN0Iik7CiAgICAgIGNvbnN0IG1vZGUgPSBtb2RlRWwgPyBtb2RlRWwudmFsdWUgOiAiZXhhbSI7CiAgICAgIGlmICghX2dvZFRpbWVDdXN0b20gJiYgIVN0cmluZyhpbnAudmFsdWUgfHwgIiIpLnRyaW0oKSkgX3N5bmNHb2RUaW1lQXV0bygpOwogICAgICBjb25zdCBzID0gU3RyaW5nKGlucC52YWx1ZSB8fCAiIikudHJpbSgpIHx8ICIxMC4wMCI7CiAgICAgIGNvbnN0IHBhcnRzID0gcy5zcGxpdCgvWy46XS8pOwogICAgICBjb25zdCBtaW5zID0gcGFyc2VJbnQocGFydHNbMF0pIHx8IDA7CiAgICAgIGxldCBzZWNzID0gcGFyc2VJbnQocGFydHNbMV0gfHwgIjAiKTsgaWYgKGlzTmFOKHNlY3MpKSBzZWNzID0gMDsKICAgICAgY29uc3QgdG90YWwgPSBNYXRoLm1heCgzMCwgbWlucyAqIDYwICsgc2Vjcyk7CiAgICAgIHRyeSB7IHdpbmRvdy50b3RhbF90aW1lID0gdG90YWw7IH0gY2F0Y2ggKF8pIHt9CiAgICAgIGNvbnN0IG1tID0gU3RyaW5nKE1hdGguZmxvb3IodG90YWwgLyA2MCkpLnBhZFN0YXJ0KDIsICIwIik7CiAgICAgIGNvbnN0IHNzID0gU3RyaW5nKHRvdGFsICUgNjApLnBhZFN0YXJ0KDIsICIwIik7CiAgICAgIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoIi50aW1lLWNvdW50ZG93bixbY2xhc3MqPWNvdW50ZG93bl0sW2lkKj1jb3VudGRvd25dLFtjbGFzcyo9dGltZXJdLCN0aW1lLWxlZnQsI2V4YW0tdGltZXIiKS5mb3JFYWNoKGZ1bmN0aW9uKGVsKSB7CiAgICAgICAgaWYgKGVsICYmIGVsLnRleHRDb250ZW50ICYmIC9cZHsxLDJ9OlxkezJ9Ly50ZXN0KGVsLnRleHRDb250ZW50KSkgZWwudGV4dENvbnRlbnQgPSBtbSArICI6IiArIHNzOwogICAgICB9KTsKICAgICAgYWRkTG9nKCLij7HvuI8gxJDhurd0IHRo4budaSBnaWFuIGzDoG0gYsOgaTogIiArIG1pbnMgKyAiIHBow7p0ICIgKyBzZWNzICsgIiBnacOieSAoIiArIG1tICsgIjoiICsgc3MgKyAiKS4iLCAiaW5mbyIpOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgY29uc3QgZmlyZUJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1maXJlQnRuJyk7CiAgICBmdW5jdGlvbiBfdGd0U2NvcmVWYWwoKXsKICAgICAgdHJ5IHsKICAgICAgICB2YXIgX2VsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLWdvZC10YXJnZXQtc2NvcmUnKTsKICAgICAgICB2YXIgX3YgPSBfZWwgPyBwYXJzZUZsb2F0KF9lbC52YWx1ZSkgOiAxMDsKICAgICAgICBpZiAoIWlzRmluaXRlKF92KSkgX3YgPSAxMDsKICAgICAgICByZXR1cm4gTWF0aC5taW4oMTAsIE1hdGgubWF4KDcsIF92KSk7CiAgICAgIH0gY2F0Y2ggKF8pIHsgcmV0dXJuIDEwOyB9CiAgICB9CiAgICBmdW5jdGlvbiB1cGRhdGVGaXJlTGFiZWwoKXsKICAgICAgaWYgKCFmaXJlQnRuKSByZXR1cm47CiAgICAgIHZhciBfdiA9IF90Z3RTY29yZVZhbCgpOwogICAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgICAgZmlyZUJ0bi5pbm5lckhUTUwgPSAn8J+UkiBDSFXhuqhOIELhu4o4SSAnICsgX3YgKyAnIMSQSeG7gk0gKENI4buOIFBSRU1JVU0pJzsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKCFmaXJlQnRuLmRpc2FibGVkKSBmaXJlQnRuLnRleHRDb250ZW50ID0gJ/CfkqUgQ0hV4bqoTiBC4buKOEkgJyArIF92ICsgJyDEkEnhu4JNJzsKICAgIH0KICAgIGlmICghaXNQcmVtaXVtS2V5KCkpIHsKICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgIGZpcmVCdG4uc3R5bGUuYmFja2dyb3VuZCA9ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCM0NDQsIzY2NiknOwogICAgICBmaXJlQnRuLnN0eWxlLmN1cnNvciA9ICdub3QtYWxsb3dlZCc7CiAgICAgIGZpcmVCdG4uc3R5bGUub3BhY2l0eSA9ICcwLjYnOwogICAgICBmaXJlQnRuLnRpdGxlID0gJ0No4bupYyBuxINuZyBuw6B5IGNo4buJIGTDoG5oIGNobyBrZXkgUFJFTUlVTS4gTGnDqm4gaOG7hyDEkeG7gyBuw6JuZyBj4bqlcCEnOwogICAgICBmaXJlQnRuLm9uY2xpY2sgPSBlID0+IHsKICAgICAgICBlLnByZXZlbnREZWZhdWx0KCk7CiAgICAgICAgYWRkTG9nKCfwn5SSIENo4bupYyBuxINuZyBuw6B5IHnDqnUgY+G6p3Uga2V5IFBSRU1JVU0hJywgJ2VycicpOwogICAgICAgIGFkZExvZygn8J+SjiBMacOqbiBo4buHIGFkbWluIMSR4buDIG7Dom5nIGPhuqVwIGtleSBQUkVNSVVNLicsICd3YXJuJyk7CiAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgIGljb246ICfwn5SSJywKICAgICAgICAgIHRpdGxlOiAnWcOKVSBD4bqmVSBLRVkgUFJFTUlVTScsCiAgICAgICAgICBsaW5lczogWyAnQ2jhu6ljIG7Eg25nIDxiPiJDSFXhuqhOIELhu4ogMTAgxJBJ4buCTSI8L2I+IGNo4buJIGTDoG5oIGNobyBrZXkgUFJFTUlVTSEnLCBgS2V5IGPhu6dhIGLhuqFuIGzDoCBrZXkgPGI+JHsoS0VZX1NUQVRVUy50eXBlIHx8ICdUSMav4bucTkcnKS50b1VwcGVyQ2FzZSgpfTwvYj4uYCwgJ/Cfko4gTGnDqm4gaOG7hyBhZG1pbiDEkeG7gyBuw6JuZyBj4bqlcCBsw6puIFBSRU1JVU0hJyBdCiAgICAgICAgfSk7CiAgICAgIH07CiAgICB9IGVsc2UgewogICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgICAgZmlyZUJ0bi5vbmNsaWNrID0gYXN5bmMgKCkgPT4gewogICAgICAgIGFkZExvZygn8J+UjSDEkOG7k25nIGLhu5kgZOG7ryBsaeG7h3UgdGjDtCB04burIE9MTS4uLicsICdpbmZvJyk7CiAgICAgICAgYXdhaXQgZm9yY2VGZXRjaFF1ZXN0aW9ucygpOwogICAgICAgIGZvcmNlR2V0TWV0YSgpOwogICAgICAgIGlmICghU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgIVNFU1NJT04ubWV0YS5pZF9jYXRlKSB7CiAgICAgICAgICBhZGRMb2coJ+KdjCBDaMawYSBjw7MgSUQgdXNlci9jYXRlICh1c2VyPScgKyAoU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgJz8nKSArICcsIGNhdGU9JyArIChTRVNTSU9OLm1ldGEuaWRfY2F0ZSB8fCAnPycpICsgJykuIEjDo3kgRjUgaG/hurdjIGNo4budIHThuqNpIHhvbmcgY8OidSBo4buPaS4nLCAnZXJyJyk7CiAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICBpY29uOiAn4pqg77iPJywKICAgICAgICAgICAgdGl0bGU6ICdUSEnhur5VIEThu64gTEnhu4ZVJywKICAgICAgICAgICAgbGluZXM6IFsgJ0NoxrBhIG5o4bqtbiDEkcaw4bujYyBJRCB0w6BpIGtob+G6o24gLyBiw6BpIHThuq1wIHThu6sgdHJhbmcgT0xNLjxicj5WdWkgbMOybmcgRjUgdHJhbmcsIMSR4bujaSBkYW5oIHPDoWNoIGPDonUgaOG7j2kgbuG6oXAgeG9uZyBy4buTaSBi4bqlbSBs4bqhaS4nIF0KICAgICAgICAgIH0pOwogICAgICAgICAgcmV0dXJuOwogICAgICAgIH0KICAgICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCA9PT0gMCkgewogICAgICAgICAgaWYgKCFfc3ludGhlc2l6ZVF1ZXN0aW9uc0Zyb21BbnN3ZXJzKGZhbHNlKSkgewogICAgICAgICAgICBhZGRMb2coJ+KdjCBDaMawYSBu4bqhcCDEkcaw4bujYyBjw6J1IGjhu49pLiBIw6N5IEY1IHRyYW5nIGhv4bq3YyBsw6BtIG3hu5tpIGLDoGkgdOG6rXAuJywgJ2VycicpOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfwn5OtJywKICAgICAgICAgICAgICB0aXRsZTogJ0NIxq9BIEPDkyBDw4JVIEjhu45JJywKICAgICAgICAgICAgICBsaW5lczogWyAnRGFuaCBzw6FjaCBjw6J1IGjhu49pIMSRYW5nIHRy4buRbmcuIEY1IHRyYW5nIGLDoGkgdOG6rXAgcuG7k2kgYuG6pW0gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBhZGRMb2coJ+KchSBEw7luZyAnICsgU0VTU0lPTi5yYXdfcXVlc3Rpb25zLmxlbmd0aCArICcgY8OidSBk4buxbmcgdOG7qyDEkcOhcCDDoW4ga2hvL3NlcnZlciDEkeG7gyBu4buZcC4nLCAnb2snKTsKICAgICAgICB9CiAgICAgICAgY29uc3Qga2V5ID0gQ1VSUkVOVF9LRVkgfHwgX3NMUy5nZXQoTFNfS0VZKTsKICAgICAgICBjb25zdCBtb2RlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGVTZWxlY3QnKS52YWx1ZTsKICAgICAgICBfc3luY0dvZFRpbWVBdXRvKCk7IC8vIGNoxrBhIHTDuXkgY2jhu4luaCAtPiByYW5kb20gMTDigJMzMCBwaMO6dDsgxJHDoyB0w7l5IGNo4buJbmggLT4gZ2nhu68gbmd1ecOqbiBnacOhIHRy4buLIG5nxrDhu51pIGTDuW5nCiAgICAgICAgY29uc3QgdGltZV9zdHIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRpbWUnKS52YWx1ZTsKICAgICAgICBfYXBwbHlFeGFtVGltZSgpOwogICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSB0cnVlOwogICAgICAgIGZpcmVCdG4udGV4dENvbnRlbnQgPSAn4o+zIMSQQU5HIFjhu6wgTMOdIFRSw4pOIFNFUlZFUi4uLic7CiAgICAgICAgYWRkTG9nKCfwn5qAIEfhu61pIGThu68gbGnhu4d1IHRow7QgbMOqbiBzZXJ2ZXIgKG1vZGU6ICcgKyBtb2RlICsgJykuLi4nLCAnd2FybicpOwogICAgICAgIHRyeSB7CiAgICAgICAgICBsZXQgcmVzdWx0ID0gbnVsbDsKICAgICAgICAgIGZvciAobGV0IF9mYSA9IDA7IF9mYSA8IDI7IF9mYSsrKSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgcmVzdWx0ID0gYXdhaXQgZ21Qb3N0KCcvZmlyZScsIHsKICAgICAgICAgICAgICAgIGtleToga2V5LAogICAgICAgICAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgICAgICAgICAgc2Vzc2lvbjogewogICAgICAgICAgICAgICAgICByYXdfcXVlc3Rpb25zOiBTRVNTSU9OLnJhd19xdWVzdGlvbnMsCiAgICAgICAgICAgICAgICAgIGFuc3dlcnM6IFtdLmNvbmNhdChTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzIHx8IFtdLCBTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKSwKICAgICAgICAgICAgICAgICAgbWV0YTogU0VTU0lPTi5tZXRhLAogICAgICAgICAgICAgICAgICB2aWRlb19sZW5ndGg6IFNFU1NJT04udmlkZW9fbGVuZ3RoCiAgICAgICAgICAgICAgICB9LAogICAgICAgICAgICAgICAgbW9kZTogbW9kZSwKICAgICAgICAgICAgICAgIHRpbWVfc3RyOiB0aW1lX3N0ciwKICAgICAgICAgICAgICAgIGdyYWRlOiB3aW5kb3cuZ3JhZGUgfHwgd2luZG93LmlkX2dyYWRlIHx8ICcxMCcsCiAgICAgICAgICAgICAgICB0YXJnZXRfc2NvcmU6IFN0cmluZyhfdGd0U2NvcmVWYWwoKSksCiAgICAgICAgICAgICAgICBvbG1fdXNlcjogKGdldE9sbVVzZXJuYW1lKCkgfHwgJycpCiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgYnJlYWs7CiAgICAgICAgICAgIH0gY2F0Y2ggKF9mZSkgewogICAgICAgICAgICAgIGlmIChfZmEgPT09IDApIHsKICAgICAgICAgICAgICAgIGFkZExvZygn4pqg77iPIE3huqV0IG3huqFuZyBraGkgZ+G7rWkgc2VydmVyIOKAlCB04buxIHRo4butIGzhuqFpIHNhdSAxLjVzLi4uJywgJ3dhcm4nKTsKICAgICAgICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKHIgPT4gc2V0VGltZW91dChyLCAxNTAwKSk7CiAgICAgICAgICAgICAgICBjb250aW51ZTsKICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgdGhyb3cgX2ZlOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBpZiAocmVzdWx0ICYmIHJlc3VsdC5yZXZva2VkKSB7CiAgICAgICAgICAgIF9wdXJnZUNsaWVudFN0YXRlKCk7CiAgICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgaWYgKCEocmVzdWx0LnN1Y2Nlc3MgfHwgcmVzdWx0LnZhbGlkKSkgewogICAgICAgICAgICBjb25zdCBzdCA9IHJlc3VsdC5faHR0cFN0YXR1czsKICAgICAgICAgICAgY29uc3QgbXNnID0gcmVzdWx0Lm1lc3NhZ2UgfHwgJ0zhu5dpIGtow7RuZyB4w6FjIMSR4buLbmggdOG7qyBzZXJ2ZXInOwogICAgICAgICAgICBhZGRMb2coJ+KdjCBTZXJ2ZXIgdOG7qyBjaOG7kWk6ICcgKyBtc2csICdlcnInKTsKICAgICAgICAgICAgaWYgKHN0ID09PSA0MDEpIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ/CflJInLAogICAgICAgICAgICAgIHRpdGxlOiAnS0VZIEtIw5RORyBI4buiUCBM4buGJywKICAgICAgICAgICAgICBsaW5lczogWyBtc2csICdWdWkgbMOybmcgbmjhuq1wIGtleSBo4bujcCBs4buHIGhv4bq3YyBsacOqbiBo4buHIGFkbWluLicgXQogICAgICAgICAgICB9KTsgZWxzZSBpZiAoc3QgPT09IDQwMykgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgICBpY29uOiAn8J+SjicsCiAgICAgICAgICAgICAgdGl0bGU6ICdD4bqmTiBLRVkgUFJFTUlVTScsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnIF0KICAgICAgICAgICAgfSk7IGVsc2UgaWYgKHN0ID09PSA0MjkpIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KPsycsCiAgICAgICAgICAgICAgdGl0bGU6ICdRVcOBIFThuqZOIFNV4bqkVCcsCiAgICAgICAgICAgICAgbGluZXM6IFsgbXNnLCAnVnVpIGzDsm5nIGNo4budIHbDoGkgcGjDunQgcuG7k2kgdGjhu60gbOG6oWkuJyBdCiAgICAgICAgICAgIH0pOyBlbHNlIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgICAgaWNvbjogJ+KaoO+4jycsCiAgICAgICAgICAgICAgdGl0bGU6ICdLSMOUTkcgTuG7mFAgxJDGr+G7okMnLAogICAgICAgICAgICAgIGxpbmVzOiBbIG1zZyBdCiAgICAgICAgICAgIH0pOwogICAgICAgICAgICBmaXJlQnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICAgICAgICAgIHVwZGF0ZUZpcmVMYWJlbCgpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBhZGRMb2coJ/Cfk6QgU2VydmVyIMSRw6MgZOG7sW5nIHhvbmcgYsOgaSDigJQgxJFhbmcgZ+G7rWkgbMOqbiBPTE0uLi4nLCAnaW5mbycpOwogICAgICAgICAgX2FwcGx5RXhhbVRpbWUoKTsKICAgICAgICAgIGlmIChyZXN1bHQuc3VtbWFyeSAmJiBBcnJheS5pc0FycmF5KHJlc3VsdC5zdW1tYXJ5Lml0ZW1zKSAmJiByZXN1bHQuc3VtbWFyeS5pdGVtcy5sZW5ndGgpIHsKICAgICAgICAgICAgYWRkTG9nKCfwn6euIFNlcnZlciDEkcOjIGdp4bqjaSAnICsgKHJlc3VsdC5zdW1tYXJ5LmNvdW50IHx8IHJlc3VsdC5zdW1tYXJ5Lml0ZW1zLmxlbmd0aCkgKyAnIGPDonUgKG1vZGU6ICcgKyAocmVzdWx0LnN1bW1hcnkubW9kZSB8fCBtb2RlKSArICcpLicsICdpbmZvJyk7CiAgICAgICAgICB9CiAgICAgICAgICBjb25zdCBjc3JmID0gU0VTU0lPTi5tZXRhLmNzcmZfdG9rZW4gfHwgZG9jdW1lbnQucXVlcnlTZWxlY3RvcignbWV0YVtuYW1lPSJjc3JmLXRva2VuIl0nKT8uZ2V0QXR0cmlidXRlKCdjb250ZW50JykgfHwgJyc7CiAgICAgICAgICBsZXQgcmVzcG9uc2UgPSBudWxsOwogICAgICAgICAgZm9yIChsZXQgX3NhID0gMDsgX3NhIDwgMjsgX3NhKyspIHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICByZXNwb25zZSA9IGF3YWl0IGZldGNoKHJlc3VsdC5lbmRwb2ludCB8fCAnL2NvdXJzZS90ZWFjaGVyLXN0YXRpYycsIHsKICAgICAgICAgICAgICAgIG1ldGhvZDogJ1BPU1QnLAogICAgICAgICAgICAgICAgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywKICAgICAgICAgICAgICAgIGhlYWRlcnM6IHsKICAgICAgICAgICAgICAgICAgJ2NvbnRlbnQtdHlwZSc6ICdhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWQ7IGNoYXJzZXQ9VVRGLTgnLAogICAgICAgICAgICAgICAgICAneC1jc3JmLXRva2VuJzogY3NyZiwKICAgICAgICAgICAgICAgICAgJ3gtcmVxdWVzdGVkLXdpdGgnOiAnWE1MSHR0cFJlcXVlc3QnCiAgICAgICAgICAgICAgICB9LAogICAgICAgICAgICAgICAgYm9keTogcmVzdWx0LnBhcmFtc19zdHIKICAgICAgICAgICAgICB9KTsKICAgICAgICAgICAgICBpZiAocmVzcG9uc2Uub2sgfHwgX3NhID09PSAxKSBicmVhazsKICAgICAgICAgICAgICBhZGRMb2coJ+KaoO+4jyBPTE0gdHLhuqMgSFRUUCAnICsgcmVzcG9uc2Uuc3RhdHVzICsgJyDigJQgdGjhu60gbOG6oWkgc2F1IDEuOHMuLi4nLCAnd2FybicpOwogICAgICAgICAgICAgIGF3YWl0IG5ldyBQcm9taXNlKHIgPT4gc2V0VGltZW91dChyLCAxODAwKSk7CiAgICAgICAgICAgIH0gY2F0Y2ggKF9zZSkgewogICAgICAgICAgICAgIGlmIChfc2EgPT09IDApIHsKICAgICAgICAgICAgICAgIGFkZExvZygn4pqg77iPIE3huqV0IG3huqFuZyBraGkgbuG7mXAgT0xNIOKAlCB0aOG7rSBs4bqhaSBzYXUgMnMuLi4nLCAnd2FybicpOwogICAgICAgICAgICAgICAgYXdhaXQgbmV3IFByb21pc2UociA9PiBzZXRUaW1lb3V0KHIsIDIwMDApKTsKICAgICAgICAgICAgICAgIGNvbnRpbnVlOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgICB0aHJvdyBfc2U7CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICAgIGlmIChyZXNwb25zZS5vaykgewogICAgICAgICAgICBhZGRMb2coJ+KchSBO4buZcCBiw6BpIHRow6BuaCBjw7RuZyEgS2nhu4NtIHRyYSDEkWnhu4NtIE9MTS4nLCAnb2snKTsKICAgICAgICAgICAgZmlyZUJ0bi50ZXh0Q29udGVudCA9ICfinIUgVEjDgE5IIEPDlE5HISc7CiAgICAgICAgICAgIGZpcmVCdG4uc3R5bGUuYmFja2dyb3VuZCA9ICdsaW5lYXItZ3JhZGllbnQoMTM1ZGVnLCMwMGIwOWIsIzAwZTY3NiknOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinIUnLAogICAgICAgICAgICAgIHRpdGxlOiAnTuG7mFAgQsOASSBUSMOATkggQ8OUTkcnLAogICAgICAgICAgICAgIGxpbmVzOiBbICdTZXJ2ZXIgxJHDoyB44butIGzDvSA8Yj4nICsgKHJlc3VsdC5zdW1tYXJ5ID8gcmVzdWx0LnN1bW1hcnkuY291bnQgfHwgMCA6IFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGgpICsgJzwvYj4gY8OidSB2w6AgZ+G7rWkgbMOqbiBPTE0uJywgJ1RyYW5nIHPhur0gdOG7sSB04bqjaSBs4bqhaSBzYXUgdsOgaSBnacOieS4nIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIHNldFRpbWVvdXQoKCkgPT4gd2luZG93LmxvY2F0aW9uLnJlbG9hZCgpLCAyNTAwKTsKICAgICAgICAgIH0gZWxzZSB7CiAgICAgICAgICAgIGFkZExvZygn4p2MIE9MTSB0cuG6oyB24buBIGzhu5dpIEhUVFAgJyArIHJlc3BvbnNlLnN0YXR1cywgJ2VycicpOwogICAgICAgICAgICBzaG93Q3VzdG9tTW9kYWwoewogICAgICAgICAgICAgIGljb246ICfinYwnLAogICAgICAgICAgICAgIHRpdGxlOiAnTuG7mFAgQsOASSBUSOG6pFQgQuG6oEknLAogICAgICAgICAgICAgIGxpbmVzOiBbICdNw6F5IGNo4bunIE9MTSB0cuG6oyBs4buXaSBIVFRQICcgKyByZXNwb25zZS5zdGF0dXMgKyAnLjxicj5UaOG7rSBGNSB0cmFuZyBy4buTaSBi4bqlbSBs4bqhaS4nIF0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIGZpcmVCdG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgICAgICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoZSkgewogICAgICAgICAgYWRkTG9nKCfinYwgTOG7l2k6ICcgKyBlLm1lc3NhZ2UsICdlcnInKTsKICAgICAgICAgIHNob3dDdXN0b21Nb2RhbCh7CiAgICAgICAgICAgIGljb246ICfwn4yQJywKICAgICAgICAgICAgdGl0bGU6ICdM4buWSSBL4bq+VCBO4buQSScsCiAgICAgICAgICAgIGxpbmVzOiBbICdLaMO0bmcga+G6v3QgbuG7kWkgxJHGsOG7o2Mgc2VydmVyL09MTTogPGI+JyArIChlLm1lc3NhZ2UgfHwgJycpICsgJzwvYj4nIF0KICAgICAgICAgIH0pOwogICAgICAgICAgZmlyZUJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgICAgICAgdXBkYXRlRmlyZUxhYmVsKCk7CiAgICAgICAgfQogICAgICB9OwogICAgfQogICAgdmFyIF90Z3RTZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZ29kLXRhcmdldC1zY29yZScpOwogICAgaWYgKF90Z3RTZWwpIHsKICAgICAgX3RndFNlbC5hZGRFdmVudExpc3RlbmVyKCdjaGFuZ2UnLCB1cGRhdGVGaXJlTGFiZWwpOwogICAgICB1cGRhdGVGaXJlTGFiZWwoKTsKICAgIH0KICAgIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1jaGFuZ2VLZXknKS5vbmNsaWNrID0gKCkgPT4gewogICAgICBzaG93Q29uZmlybU1vZGFsKHsKICAgICAgICBpY29uOiAn8J+UhCcsCiAgICAgICAgdGl0bGU6ICfEkOG7lEkgS0VZPycsCiAgICAgICAgbGluZXM6IFsgJ0tleSBoaeG7h24gdOG6oWkgc+G6vSBi4buLIDxiPnhvw6EgaG/DoG4gdG/DoG48L2I+LicsICdC4bqhbiBz4bq9IMSRxrDhu6NjIMSRxrBhIHbhu4EgbcOgbiBow6xuaCDEkcSDbmcgbmjhuq1wLicgXSwKICAgICAgICBva1RleHQ6ICfwn5SEIMSQ4buUSSBLRVknLAogICAgICAgIGNhbmNlbFRleHQ6ICdI4bumWScsCiAgICAgICAgb25PazogKCkgPT4gewogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX1RZUEUpOwogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfRVhQKTsKICAgICAgICAgIENVUlJFTlRfS0VZID0gbnVsbDsKICAgICAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgICAgIHZhbGlkOiBmYWxzZSwKICAgICAgICAgICAgdHlwZTogbnVsbCwKICAgICAgICAgICAgZXhwaXJlc19hdDogbnVsbAogICAgICAgICAgfTsKICAgICAgICAgIF9zZWNTZXNzaW9uID0gewogICAgICAgICAgICB0b2tlbjogbnVsbCwKICAgICAgICAgICAgZXhwOiAwLAogICAgICAgICAgICBmcEhhc2g6IG51bGwsCiAgICAgICAgICAgIHNlcTogMQogICAgICAgICAgfTsKICAgICAgICAgIENVUlJFTlRfREVWSUNFID0gJyc7CiAgICAgICAgICBwYW5lbC5yZW1vdmUoKTsKICAgICAgICAgIGZsb2F0QnRuLnJlbW92ZSgpOwogICAgICAgICAgYnVpbGRMb2NrU2NyZWVuKCk7CiAgICAgICAgfQogICAgICB9KTsKICAgIH07CiAgICBhZGRMb2coJ+KchSBHT0QgTU9EIGNvbm5lY3RvciBzdWNjZXNzJywgJ29rJyk7CiAgICB0cnkgewogICAgICBjb25zdCBfdTAgPSBnZXRPbG1Vc2VybmFtZSgpOwogICAgICBfbGFzdE9sbVVzZXIgPSAoX3UwICYmIF91MCAhPT0gJ0tob25nWGFjRGluaCcpID8gX3UwIDogJyc7CiAgICAgIGlmIChfYWNjb3VudFBhZ2UoKSkgX2Vuc3VyZU9sbUxvZyhfbGFzdE9sbVVzZXIpOwogICAgfSBjYXRjaCAoXykge30KICAgIHNldEludGVydmFsKCgpID0+IF9yZWZyZXNoT2xtQWNjb3VudChmYWxzZSksIDIwMDApOwogICAgdHJ5IHsgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2ZvY3VzJywgKCkgPT4gX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpKTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwYWdlc2hvdycsICgpID0+IF9yZWZyZXNoT2xtQWNjb3VudCh0cnVlKSk7IH0gY2F0Y2ggKF8pIHt9CiAgICB0cnkgeyB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcignc3RvcmFnZScsIGZ1bmN0aW9uICgpIHsgX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpOyB9KTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCd2aXNpYmlsaXR5Y2hhbmdlJywgZnVuY3Rpb24gKCkgeyBpZiAoIWRvY3VtZW50LmhpZGRlbikgX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpOyB9KTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7IHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCdwb3BzdGF0ZScsIGZ1bmN0aW9uICgpIHsgX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpOyB9KTsgfSBjYXRjaCAoXykge30KICAgIHRyeSB7CiAgICAgIGNvbnN0IF9wc1B1c2ggPSBoaXN0b3J5LnB1c2hTdGF0ZSwgX3BzUmVwbGFjZSA9IGhpc3RvcnkucmVwbGFjZVN0YXRlOwogICAgICBoaXN0b3J5LnB1c2hTdGF0ZSA9IGZ1bmN0aW9uICgpIHsgY29uc3QgciA9IF9wc1B1c2guYXBwbHkodGhpcywgYXJndW1lbnRzKTsgdHJ5IHsgX3JlZnJlc2hPbG1BY2NvdW50KHRydWUpOyB9IGNhdGNoIChfKSB7fSByZXR1cm4gcjsgfTsKICAgICAgaGlzdG9yeS5yZXBsYWNlU3RhdGUgPSBmdW5jdGlvbiAoKSB7IGNvbnN0IHIgPSBfcHNSZXBsYWNlLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7IHRyeSB7IF9yZWZyZXNoT2xtQWNjb3VudCh0cnVlKTsgfSBjYXRjaCAoXykge30gcmV0dXJuIHI7IH07CiAgICB9IGNhdGNoIChfKSB7fQogICAgc2V0SW50ZXJ2YWwoKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGlmIChfYWNjb3VudFBhZ2UoKSkgX2Vuc3VyZU9sbUxvZyhfbGFzdE9sbVVzZXIpOwogICAgICAgIGVsc2UgX3JlbW92ZU9sbUxvZ1Jvd3MoKTsKICAgICAgfSBjYXRjaCAoXykge30KICAgIH0sIDYwMDApOwogICAgYWRkTG9nKCfihLnvuI8gxJBhbmcgY2jhu50gbuG6oXAgY8OidSBo4buPaS4uLicsICdpbmZvJyk7CiAgICBpZiAoIWlzUHJlbWl1bUtleSgpKSB7CiAgICAgIGFkZExvZygn4pqg77iPIEtleSB0aMaw4budbmc6IENo4bupYyBuxINuZyAiQ0hV4bqoTiBC4buKIDEwIMSQSeG7gk0iIGLhu4sga2hvw6EhJywgJ3dhcm4nKTsKICAgICAgYWRkTG9nKCfwn5KOIE7Dom5nIGPhuqVwIFBSRU1JVU0gxJHhu4MgbeG7nyBraG/DoSB0b8OgbiBi4buZIHTDrW5oIG7Eg25nLicsICd3YXJuJyk7CiAgICB9IGVsc2UgewogICAgICBhZGRMb2coJ/Cfko4gS2V5IFBSRU1JVU06IFThuqV0IGPhuqMgdMOtbmggbsSDbmcgxJHDoyDEkcaw4bujYyBt4bufIGtob8OhIScsICdvaycpOwogICAgICBfc3RhcnRIZWFydGJlYXQoKTsKICAgIH0KICAgIGZvcmNlR2V0TWV0YSgpOwogICAgcmVmcmVzaFN1YmplY3RUaXRsZVVJKCk7CiAgICBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKTsKICB9CiAgZnVuY3Rpb24gX2NhbmNlbEJhbmtGYWxsYmFjaygpIHsKICAgIGlmIChfYmFua0ZhbGxiYWNrVGltZXIpIHsgY2xlYXJUaW1lb3V0KF9iYW5rRmFsbGJhY2tUaW1lcik7IF9iYW5rRmFsbGJhY2tUaW1lciA9IG51bGw7IH0KICAgIF9iYW5rUmV0cnkgPSAwOwogIH0KICBsZXQgX2JhbmtOYXZUaW1lciA9IG51bGw7CiAgZnVuY3Rpb24gX3NjaGVkdWxlQmFua0ZhbGxiYWNrKCkgewogICAgdHJ5IHsKICAgICAgaWYgKCFpc0V4ZXJjaXNlUGFnZSgpKSB7CiAgICAgICAgX2NhbmNlbEJhbmtGYWxsYmFjaygpOwogICAgICAgIGlmICghX2JhbmtOYXZUaW1lcikgewogICAgICAgICAgX2JhbmtOYXZUaW1lciA9IHNldEludGVydmFsKCgpID0+IHsKICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICBpZiAoaXNFeGVyY2lzZVBhZ2UoKSkgewogICAgICAgICAgICAgICAgaWYgKF9iYW5rTmF2VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfYmFua05hdlRpbWVyKTsgX2JhbmtOYXZUaW1lciA9IG51bGw7IH0KICAgICAgICAgICAgICAgIF9zY2hlZHVsZUJhbmtGYWxsYmFjaygpOwogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICAgIH0sIDQwMDApOwogICAgICAgIH0KICAgICAgICByZXR1cm47CiAgICAgIH0KICAgICAgaWYgKF9iYW5rTmF2VGltZXIpIHsgY2xlYXJJbnRlcnZhbChfYmFua05hdlRpbWVyKTsgX2JhbmtOYXZUaW1lciA9IG51bGw7IH0KICAgICAgX2NhbmNlbEJhbmtGYWxsYmFjaygpOwogICAgICBfYmFua1JldHJ5ID0gMDsKICAgICAgX2JhbmtGYWxsYmFja1RpbWVyID0gc2V0VGltZW91dChfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2ssIDI1MDApOwogICAgICBhZGRMb2coJ+KPsyBUcmFuZyBiw6BpIHThuq1wOiBzYXUgMi41cyBu4bq/dSBjaMawYSBu4bqhcCBjw6J1IGjhu49pIHPhur0gdOG7sSB0cmEga2hvIMSRw6FwIMOhbiBzZXJ2ZXIgKHRo4butIGzhuqFpIG5oYW5oIDZzLCAxMnMsIDIwcywgMzBzLCA0NXMpLicsICdpbmZvJyk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICB0cnkgewogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ2hhc2hjaGFuZ2UnLCAoKSA9PiBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKSk7CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncG9wc3RhdGUnLCAoKSA9PiBfc2NoZWR1bGVCYW5rRmFsbGJhY2soKSk7CiAgfSBjYXRjaCAoXykge30KICBmdW5jdGlvbiBfZXNjQmFuayhzKSB7CiAgICByZXR1cm4gU3RyaW5nKHMgPT0gbnVsbCA/ICcnIDogcykucmVwbGFjZSgvJi9nLCAnJmFtcDsnKS5yZXBsYWNlKC88L2csICcmbHQ7JykucmVwbGFjZSgvPi9nLCAnJmd0OycpOwogIH0KICBhc3luYyBmdW5jdGlvbiBfY2hlY2tBbnN3ZXJCYW5rRmFsbGJhY2soKSB7CiAgICBpZiAoIWlzRXhlcmNpc2VQYWdlKCkpIHJldHVybjsKICAgIGlmIChTRVNTSU9OLnJhd19xdWVzdGlvbnMubGVuZ3RoID4gMCkgcmV0dXJuOwogICAgZm9yY2VHZXRNZXRhKCk7CiAgICBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lID0gZGV0ZWN0U3ViamVjdE5hbWUoKSB8fCBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnOwogICAgU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlID0gZGV0ZWN0RXhlcmNpc2VUaXRsZSgpIHx8IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJzsKICAgIFNFU1NJT04ubWV0YS5pZF9jYXRlID0gU0VTU0lPTi5tZXRhLmlkX2NhdGUgfHwgcmlwSWRGcm9tVXJsKCk7CiAgICByZWZyZXNoU3ViamVjdFRpdGxlVUkoKTsKICAgIGNvbnN0IGNhdGUgPSBTRVNTSU9OLm1ldGEuaWRfY2F0ZTsKICAgIGlmICghY2F0ZSAmJiAhU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSkgeyBhZGRMb2coJ+KEue+4jyBDaMawYSB4w6FjIMSR4buLbmggbcOjIG3DtG4gKGlkX2NhdGUpIC8gdMOqbiBtw7RuIMSR4buDIHRyYSBraG8gxJHDoXAgw6FuLicsICd3YXJuJyk7IHJldHVybjsgfQogICAgYWRkTG9nKCfwn5SOIFRyYSBraG8gxJHDoXAgw6FuIHNlcnZlciAobOG6p24gdGjhu60gJyArIChfYmFua1JldHJ5ICsgMSkgKyAnKTogJyArIChTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lID8gJ23DtG4gJyArIFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgOiAnbcO0biAnICsgY2F0ZSkgKyAnLi4uJywgJ2luZm8nKTsKICAgIHRyeSB7CiAgICAgIGNvbnN0IHIgPSBhd2FpdCBnbVBvc3QoJy9hbnN3ZXJzL2xvb2t1cCcsIHsKICAgICAgICBrZXk6IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSksCiAgICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICAgIGNhdGU6IGNhdGUgfHwgJycsCiAgICAgICAgc3ViamVjdDogU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJywKICAgICAgICBleGVyY2lzZV90aXRsZTogU0VTU0lPTi5tZXRhLmV4ZXJjaXNlX3RpdGxlIHx8ICcnLAogICAgICAgIGNvdXJzZXdhcmU6IFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlIHx8ICcnLAogICAgICAgIG9sbV91c2VyOiBnZXRPbG1Vc2VybmFtZSgpCiAgICAgIH0pOwogICAgICBjb25zdCBoYXNJdGVtcyA9IHIgJiYgci5mb3VuZCAmJiAoQXJyYXkuaXNBcnJheShyLml0ZW1zKSAmJiByLml0ZW1zLmxlbmd0aCB8fCBBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGgpOwogICAgICBpZiAoaGFzSXRlbXMpIHsKICAgICAgICBsZXQgc2NvcGVkID0gW107CiAgICAgICAgbGV0IG1hdGNoZWRFeCA9IG51bGw7CiAgICAgICAgaWYgKHIubWF0Y2hlZF9leGVyY2lzZSAmJiBBcnJheS5pc0FycmF5KHIuZXhlcmNpc2VzKSAmJiByLmV4ZXJjaXNlcy5sZW5ndGgpIHsKICAgICAgICAgIG1hdGNoZWRFeCA9IHIuZXhlcmNpc2VzLmZpbmQoZXggPT4gZXgua2V5ID09PSByLm1hdGNoZWRfZXhlcmNpc2Uua2V5KQogICAgICAgICAgICB8fCByLmV4ZXJjaXNlcy5maW5kKGV4ID0+IGV4LnRpdGxlID09PSByLm1hdGNoZWRfZXhlcmNpc2UudGl0bGUpCiAgICAgICAgICAgIHx8IG51bGw7CiAgICAgICAgfQogICAgICAgIGlmIChtYXRjaGVkRXggJiYgKG1hdGNoZWRFeC5pdGVtcyB8fCBbXSkubGVuZ3RoKSBzY29wZWQgPSBtYXRjaGVkRXguaXRlbXM7CiAgICAgICAgZWxzZSBpZiAoQXJyYXkuaXNBcnJheShyLmV4ZXJjaXNlcykgJiYgci5leGVyY2lzZXMubGVuZ3RoID09PSAxICYmIChyLmV4ZXJjaXNlc1swXS5pdGVtcyB8fCBbXSkubGVuZ3RoKSBzY29wZWQgPSByLmV4ZXJjaXNlc1swXS5pdGVtczsKICAgICAgICBlbHNlIHNjb3BlZCA9IHIuaXRlbXMgfHwgW107CiAgICAgICAgU0VTU0lPTi5iYW5rQW5zd2VycyA9IHNjb3BlZDsKICAgICAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgICAgIF9zeW50aGVzaXplUXVlc3Rpb25zRnJvbUFuc3dlcnModHJ1ZSk7CiAgICAgICAgcmVuZGVyQW5zd2Vyc0Jsb2NrKHNjb3BlZCwgIvCfk5ogS2hvIHNlcnZlcjogIiArIChyLnN1YmplY3QgfHwgIk3DtG4iKSArIChtYXRjaGVkRXggPyAoIiDCtyAiICsgKG1hdGNoZWRFeC50aXRsZSB8fCAiQsOgaSB04bqtcCIpKSA6ICIiKSArICIg4oCUICIgKyBzY29wZWQubGVuZ3RoICsgIiBjw6J1LCDEkeG6qXkgeHXhu5FuZyBsb2chIik7CiAgICAgICAgYWRkTG9nKCfinIUgS2hvIHNlcnZlciBjw7MgJyArIHNjb3BlZC5sZW5ndGggKyAnIMSRw6FwIMOhbiBjaG8gYsOgaSB04bqtcCDEkWFuZyBt4bufIOKAlCDEkcOjIGhp4buDbiB0aOG7iyB4deG7kW5nIGTGsOG7m2khJywgJ29rJyk7CiAgICAgIH0gZWxzZSB7CiAgICAgICAgYWRkTG9nKCfihLnvuI8gS2hvIHNlcnZlciBjaMawYSBjw7MgxJHDoXAgw6FuIGNobyAnICsgKFNFU1NJT04ubWV0YS5zdWJqZWN0X25hbWUgfHwgKCdtw7RuICcgKyAoY2F0ZSB8fCAnPycpKSkgKyAnIGLDoGkgdOG6rXAgbsOgeS4nLCAnd2FybicpOwogICAgICAgIF9iYW5rUmV0cnkrKzsKICAgICAgICBpZiAoX2JhbmtSZXRyeSA8PSA1KSB7CiAgICAgICAgICBjb25zdCB3YWl0TXMgPSBbNjAwMCwgMTIwMDAsIDIwMDAwLCAzMDAwMCwgNDUwMDBdW19iYW5rUmV0cnkgLSAxXSB8fCA0NTAwMDsKICAgICAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCB3YWl0TXMpOwogICAgICAgIH0KICAgICAgfQogICAgfSBjYXRjaCAoZSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBUcmEga2hvIMSRw6FwIMOhbiBs4buXaTogJyArICgoZSAmJiBlLm1lc3NhZ2UpIHx8IGUpLCAnZXJyJyk7CiAgICAgIF9iYW5rUmV0cnkrKzsKICAgICAgaWYgKF9iYW5rUmV0cnkgPD0gNSkgewogICAgICAgIGNvbnN0IHdhaXRNcyA9IFs2MDAwLCAxMjAwMCwgMjAwMDAsIDMwMDAwLCA0NTAwMF1bX2JhbmtSZXRyeSAtIDFdIHx8IDQ1MDAwOwogICAgICAgIF9iYW5rRmFsbGJhY2tUaW1lciA9IHNldFRpbWVvdXQoX2NoZWNrQW5zd2VyQmFua0ZhbGxiYWNrLCB3YWl0TXMpOwogICAgICB9CiAgICB9CiAgfQogIGxldCBfbGFzdEFuc0ZpbGVLZXkgPSAnJzsKICBsZXQgX3BlbmRpbmdBbnNGaWxlID0gbnVsbDsKICBsZXQgX2Fuc0ZpbGVSZXNjdWVkID0gZmFsc2U7CiAgbGV0IF9yZXNjdWVTY2hlZHVsZWQgPSBmYWxzZTsKICBmdW5jdGlvbiBfZXh0cmFjdEFuc0ZpbGVSYXcodGV4dCkgewogICAgaWYgKHRleHQgPT0gbnVsbCkgcmV0dXJuICcnOwogICAgY29uc3QgdCA9IFN0cmluZyh0ZXh0KS50cmltKCk7CiAgICBpZiAoIXQpIHJldHVybiAnJzsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGogPSBKU09OLnBhcnNlKHQpOwogICAgICBpZiAoaiAmJiB0eXBlb2YgaiA9PT0gJ29iamVjdCcpIHsKICAgICAgICBpZiAoai5mYyB8fCBqLmZmIHx8IGoudGYgfHwgai5kZyB8fCBqLm5ycSB8fCBqLnJucSkgcmV0dXJuIHQ7CiAgICAgICAgZm9yIChjb25zdCBrIG9mIFsgJ2RhdGEnLCAnY29udGVudCcsICdhbnN3ZXJfZmlsZScsICdmaWxlJywgJ3BheWxvYWQnLCAnYW5zJywgJ2Fuc3dlcnMnLCAncmVzdWx0JywgJ2JvZHknIF0pIHsKICAgICAgICAgIGlmICh0eXBlb2YgaltrXSA9PT0gJ3N0cmluZycgJiYgaltrXS50cmltKCkpIHJldHVybiBqW2tdOwogICAgICAgICAgaWYgKGpba10gJiYgdHlwZW9mIGpba10gPT09ICdvYmplY3QnKSByZXR1cm4gSlNPTi5zdHJpbmdpZnkoaltrXSk7CiAgICAgICAgfQogICAgICB9CiAgICB9IGNhdGNoIChfKSB7fQogICAgdHJ5IHsKICAgICAgY29uc3QgbSA9IHQubWF0Y2goL1tBLVphLXowLTkrLz1fLV17NDAsfS9nKTsKICAgICAgaWYgKG0gJiYgbS5sZW5ndGgpIHJldHVybiBtLnNvcnQoKGEsIGIpID0+IGIubGVuZ3RoIC0gYS5sZW5ndGgpWzBdOwogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiB0OwogIH0KICBmdW5jdGlvbiBfYW5zU2lnKHJhdykgewogICAgcmV0dXJuIHJhdy5sZW5ndGggKyAnfCcgKyByYXcuc2xpY2UoMCwgMTIwKSArICd8JyArIHJhdy5zbGljZSgtMTIwKTsKICB9CiAgYXN5bmMgZnVuY3Rpb24gX3N1Ym1pdEFuc0ZpbGUodXJsLCByYXcsIGtleVNpZykgewogICAgZm9yY2VHZXRNZXRhKCk7CiAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgaWYgKCFrZXkpIHJldHVybiBmYWxzZTsKICAgIF9sYXN0QW5zRmlsZUtleSA9IGtleVNpZzsKICAgIGFkZExvZygn8J+Xne+4jyBQaMOhdCBoaeG7h24gZmlsZSDEkcOhcCDDoW4gZ2V0LWNydC1hbnMtZmlsZSDigJQgZ+G7rWkgc2VydmVyIGdp4bqjaSBtw6MuLi4nLCAnd2FybicpOwogICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL2Fuc2ZpbGUvZGVjb2RlJywgewogICAgICBrZXk6IGtleSwKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBwYXlsb2FkOiByYXcsCiAgICAgIHVybDogdXJsLAogICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKSwKICAgICAgbWV0YTogewogICAgICAgIGlkX3VzZXI6IFNFU1NJT04ubWV0YS5pZF91c2VyIHx8IGRldGVjdFVzZXJJRCgpLAogICAgICAgIGlkX2NhdGU6IFNFU1NJT04ubWV0YS5pZF9jYXRlLAogICAgICAgIGlkX2NvdXJzZXdhcmU6IFNFU1NJT04ubWV0YS5pZF9jb3Vyc2V3YXJlLAogICAgICAgIHN1YmplY3RfbmFtZTogU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCBkZXRlY3RTdWJqZWN0TmFtZSgpIHx8ICcnLAogICAgICAgIGV4ZXJjaXNlX3RpdGxlOiBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgZGV0ZWN0RXhlcmNpc2VUaXRsZSgpIHx8ICcnLAogICAgICAgIHN1YmplY3RfaWQ6IFNFU1NJT04ubWV0YS5zdWJqZWN0X2lkIHx8IG51bGwsCiAgICAgICAgb2xtX3VzZXI6IGdldE9sbVVzZXJuYW1lKCkKICAgICAgfQogICAgfSk7CiAgICBpZiAoIShyLnN1Y2Nlc3MgfHwgci52YWxpZCkpIHsKICAgICAgYWRkTG9nKCfinYwgU2VydmVyIGdp4bqjaSBtw6MgZmlsZSDEkcOhcCDDoW4gbOG7l2k6ICcgKyAoci5tZXNzYWdlIHx8ICdraMO0bmcgcsO1JyksICdlcnInKTsKICAgICAgX2xhc3RBbnNGaWxlS2V5ID0gJyc7CiAgICAgIHJldHVybiBmYWxzZTsKICAgIH0KICAgIGNvbnN0IGl0ZW1zID0gci5xdWVzdGlvbnMgfHwgci5pdGVtcyB8fCBbXTsKICAgIGlmICghaXRlbXMubGVuZ3RoKSB7IGFkZExvZygn4oS577iPIEZpbGUgxJHDoXAgw6FuIGtow7RuZyBjw7MgY8OidSBo4bujcCBs4buHLicsICd3YXJuJyk7IHJldHVybiBmYWxzZTsgfQogICAgU0VTU0lPTi5hbnNGaWxlQW5zd2VycyA9IGl0ZW1zOwogICAgdHJ5IHsKICAgICAgY29uc3Qgc2VlbiA9IG5ldyBTZXQoKFNFU1NJT04uYmFua0Fuc3dlcnMgfHwgW10pLm1hcChiID0+IGIgJiYgYi5xaWQpKTsKICAgICAgKGl0ZW1zIHx8IFtdKS5mb3JFYWNoKGl0ID0+IHsgaWYgKGl0ICYmIGl0LnFpZCAmJiAhc2Vlbi5oYXMoaXQucWlkKSkgU0VTU0lPTi5iYW5rQW5zd2Vycy5wdXNoKGl0KTsgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgY29uc3Qgc2VjID0gci5kZWNvZGVkX3NlY3Rpb25zIHx8IHIuc2VjdGlvbnMgfHwge307CiAgICBjb25zdCBzZWNMYWJlbCA9IE9iamVjdC5rZXlzKHNlYykuZmlsdGVyKGsgPT4gc2VjW2tdKS5tYXAoayA9PiBrLnRvVXBwZXJDYXNlKCkgKyAnPScgKyBzZWNba10pLmpvaW4oJyDCtyAnKTsKICAgIHJlbmRlckFuc3dlcnNCbG9jayhpdGVtcywgJ/Cfl4LvuI8gZ2V0LWNydC1hbnMtZmlsZTogJyArIGl0ZW1zLmxlbmd0aCArICcgxJHDoXAgw6FuJyArIChzZWNMYWJlbCA/ICcgKCcgKyBzZWNMYWJlbCArICcpJyA6ICcnKSArICcg4oCUIHNlcnZlciBnaeG6o2kgbcOjIHhvbmcsIGhp4buDbiB0aOG7iyB4deG7kW5nIGTGsOG7m2khJyk7CiAgICBhZGRMb2coJ+KchSDEkMOjIG5o4bqtbiAnICsgaXRlbXMubGVuZ3RoICsgJyDEkcOhcCDDoW4gdOG7qyBnZXQtY3J0LWFucy1maWxlJyArIChzZWNMYWJlbCA/ICcgWycgKyBzZWNMYWJlbCArICddJyA6ICcnKSArICcuJywgJ29rJyk7CiAgICBfcmVmcmVzaFFDb3VudCgpOwogICAgX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2Vycyh0cnVlKTsKICAgIHJldHVybiB0cnVlOwogIH0KICBhc3luYyBmdW5jdGlvbiBoYW5kbGVBbnNGaWxlUmVzcG9uc2UodXJsLCB0ZXh0KSB7CiAgICB0cnkgewogICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodGV4dCk7CiAgICAgIGlmICghcmF3IHx8IHJhdy5sZW5ndGggPCAxNikgcmV0dXJuOwogICAgICBjb25zdCBrZXlTaWcgPSBfYW5zU2lnKHJhdyk7CiAgICAgIGlmIChrZXlTaWcgPT09IF9sYXN0QW5zRmlsZUtleSkgcmV0dXJuOwogICAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgICBpZiAoIWtleSkgewogICAgICAgIF9wZW5kaW5nQW5zRmlsZSA9IHsgdXJsOiB1cmwsIHJhdzogcmF3LCB0czogRGF0ZS5ub3coKSB9OwogICAgICAgIGFkZExvZygn4o+zIMSQw6MgYuG6r3QgZmlsZSDEkcOhcCDDoW4gZ2V0LWNydC1hbnMtZmlsZSAoY2jGsGEgY8OzIGtleSkg4oCUIHPhur0gZ2nhuqNpIG3DoyBuZ2F5IHNhdSBraGkga8OtY2ggaG/huqF0LicsICd3YXJuJyk7CiAgICAgICAgcmV0dXJuOwogICAgICB9CiAgICAgIGF3YWl0IF9zdWJtaXRBbnNGaWxlKHVybCwgcmF3LCBrZXlTaWcpOwogICAgfSBjYXRjaCAoZSkgewogICAgICBhZGRMb2coJ+KaoO+4jyBY4butIGzDvSBmaWxlIMSRw6FwIMOhbiBs4buXaTogJyArIChlICYmIGUubWVzc2FnZSB8fCBlKSwgJ3dhcm4nKTsKICAgIH0KICB9CiAgYXN5bmMgZnVuY3Rpb24gZmx1c2hQZW5kaW5nQW5zRmlsZSgpIHsKICAgIGlmICghX3BlbmRpbmdBbnNGaWxlKSByZXR1cm47CiAgICBjb25zdCBwID0gX3BlbmRpbmdBbnNGaWxlOwogICAgY29uc3Qgc2lnID0gX2Fuc1NpZyhwLnJhdyk7CiAgICBpZiAoc2lnID09PSBfbGFzdEFuc0ZpbGVLZXkpIHsgX3BlbmRpbmdBbnNGaWxlID0gbnVsbDsgcmV0dXJuOyB9CiAgICB0cnkgewogICAgICBpZiAoYXdhaXQgX3N1Ym1pdEFuc0ZpbGUocC51cmwsIHAucmF3LCBzaWcpKSBfcGVuZGluZ0Fuc0ZpbGUgPSBudWxsOwogICAgfSBjYXRjaCAoXykge30KICB9CiAgYXN5bmMgZnVuY3Rpb24gcmVzY3VlQW5zRmlsZVJlcXVlc3QoKSB7CiAgICBpZiAoX2Fuc0ZpbGVSZXNjdWVkKSByZXR1cm4gdHJ1ZTsKICAgIGNvbnN0IGtleSA9IENVUlJFTlRfS0VZIHx8IF9zTFMuZ2V0KExTX0tFWSk7CiAgICBpZiAoIWtleSkgcmV0dXJuIGZhbHNlOwogICAgdHJ5IHsKICAgICAgY29uc3QgcmVzTGlzdCA9ICh0eXBlb2YgcGVyZm9ybWFuY2UgIT09ICd1bmRlZmluZWQnICYmIHBlcmZvcm1hbmNlLmdldEVudHJpZXNCeVR5cGUpID8gcGVyZm9ybWFuY2UuZ2V0RW50cmllc0J5VHlwZSgncmVzb3VyY2UnKSA6IFtdOwogICAgICBmb3IgKGxldCByaSA9IDA7IHJpIDwgcmVzTGlzdC5sZW5ndGg7IHJpKyspIHsKICAgICAgICBjb25zdCB1ID0gcmVzTGlzdFtyaV0ubmFtZSB8fCAnJzsKICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgPT09IC0xKSBjb250aW51ZTsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgcjIgPSBhd2FpdCBmZXRjaCh1LCB7IGNyZWRlbnRpYWxzOiAnaW5jbHVkZScsIGNhY2hlOiAnbm8tY2FjaGUnIH0pOwogICAgICAgICAgaWYgKHIyICYmIHIyLm9rKSB7CiAgICAgICAgICAgIGNvbnN0IHQyID0gYXdhaXQgcjIudGV4dCgpOwogICAgICAgICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodDIpOwogICAgICAgICAgICBpZiAocmF3ICYmIHJhdy5sZW5ndGggPj0gMTYpIHsKICAgICAgICAgICAgICBpZiAoYXdhaXQgX3N1Ym1pdEFuc0ZpbGUodSwgcmF3LCBfYW5zU2lnKHJhdykpKSB7IF9hbnNGaWxlUmVzY3VlZCA9IHRydWU7IHJldHVybiB0cnVlOyB9CiAgICAgICAgICAgIH0KICAgICAgICAgIH0KICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICB9CiAgICAgIGNvbnN0IFVXID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgIGNvbnN0IGxhc3QgPSBVVy5fX3RsX2xhc3RfYW5zcmVxOwogICAgICBpZiAobGFzdCAmJiBsYXN0LnVybCkgewogICAgICAgIHRyeSB7CiAgICAgICAgICBjb25zdCBmb3B0cyA9IHsgbWV0aG9kOiBsYXN0Lm1ldGhvZCB8fCAnR0VUJywgY3JlZGVudGlhbHM6ICdpbmNsdWRlJywgY2FjaGU6ICduby1jYWNoZScgfTsKICAgICAgICAgIGlmIChsYXN0LmJvZHkgJiYgKGxhc3QubWV0aG9kIHx8ICdHRVQnKS50b1VwcGVyQ2FzZSgpICE9PSAnR0VUJykgewogICAgICAgICAgICBmb3B0cy5oZWFkZXJzID0geyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZDsgY2hhcnNldD1VVEYtOCcsICdYLVJlcXVlc3RlZC1XaXRoJzogJ1hNTEh0dHBSZXF1ZXN0JyB9OwogICAgICAgICAgICBmb3B0cy5ib2R5ID0gbGFzdC5ib2R5OwogICAgICAgICAgfQogICAgICAgICAgY29uc3QgcjMgPSBhd2FpdCBmZXRjaChsYXN0LnVybCwgZm9wdHMpOwogICAgICAgICAgaWYgKHIzICYmIHIzLm9rKSB7CiAgICAgICAgICAgIGNvbnN0IHQzID0gYXdhaXQgcjMudGV4dCgpOwogICAgICAgICAgICBjb25zdCByYXcgPSBfZXh0cmFjdEFuc0ZpbGVSYXcodDMpOwogICAgICAgICAgICBpZiAocmF3ICYmIHJhdy5sZW5ndGggPj0gMTYpIHsKICAgICAgICAgICAgICBpZiAoYXdhaXQgX3N1Ym1pdEFuc0ZpbGUobGFzdC51cmwsIHJhdywgX2Fuc1NpZyhyYXcpKSkgeyBfYW5zRmlsZVJlc2N1ZWQgPSB0cnVlOyByZXR1cm4gdHJ1ZTsgfQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgfQogICAgfSBjYXRjaCAoXykge30KICAgIHJldHVybiBmYWxzZTsKICB9CiAgZnVuY3Rpb24gX3NjaGVkdWxlQW5zRmlsZVJlc2N1ZSgpIHsKICAgIGlmIChfcmVzY3VlU2NoZWR1bGVkKSByZXR1cm47CiAgICBfcmVzY3VlU2NoZWR1bGVkID0gdHJ1ZTsKICAgIGNvbnN0IHRpY2sgPSBhc3luYyAoKSA9PiB7CiAgICAgIGF3YWl0IGZsdXNoUGVuZGluZ0Fuc0ZpbGUoKTsKICAgICAgYXdhaXQgcmVzY3VlQW5zRmlsZVJlcXVlc3QoKTsKICAgIH07CiAgICB0aWNrKCk7CiAgICBsZXQgbG9vcHMgPSAwOwogICAgY29uc3QgaXYgPSBzZXRJbnRlcnZhbChhc3luYyAoKSA9PiB7CiAgICAgIGlmIChfYW5zRmlsZVJlc2N1ZWQgfHwgKytsb29wcyA+IDkpIHsgY2xlYXJJbnRlcnZhbChpdik7IHJldHVybjsgfQogICAgICBhd2FpdCB0aWNrKCk7CiAgICB9LCAyMDAwMCk7CiAgICBjb25zdCBvblJvdXRlID0gKCkgPT4geyBfYW5zRmlsZVJlc2N1ZWQgPSBmYWxzZTsgdGljaygpOyB9OwogICAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ3BvcHN0YXRlJywgb25Sb3V0ZSk7CiAgICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcignaGFzaGNoYW5nZScsIG9uUm91dGUpOwogIH0KICBmdW5jdGlvbiBfY29sbGVjdERvbVF1ZXN0aW9uSWRzKCkgewogICAgY29uc3QgaWRzID0gW107CiAgICB0cnkgewogICAgICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCdbZGF0YS1xdWVzdGlvbi1pZF0sW2RhdGEtcWlkXSxbZGF0YS1xdWVzdGlvbl0sW2RhdGEtaWQtcV0sW2lkXj0icXVlc3Rpb24tIl0sW2lkXj0icWlkLSJdLC5xdWVzdGlvbi1pdGVtLFtjbGFzcyo9InF1ZXN0aW9uLWl0ZW0iXSxbY2xhc3MqPSJxLWl0ZW0iXScpLmZvckVhY2goZnVuY3Rpb24gKGVsKSB7CiAgICAgICAgZm9yIChjb25zdCBhIG9mIFsgJ2RhdGEtcXVlc3Rpb24taWQnLCAnZGF0YS1xaWQnLCAnZGF0YS1xdWVzdGlvbicsICdkYXRhLWlkLXEnIF0pIHsKICAgICAgICAgIGNvbnN0IHYgPSBlbC5nZXRBdHRyaWJ1dGUgJiYgZWwuZ2V0QXR0cmlidXRlKGEpOwogICAgICAgICAgaWYgKHYgJiYgL15cZHszLH0kLy50ZXN0KHYpKSB7IGlkcy5wdXNoKHYpOyByZXR1cm47IH0KICAgICAgICB9CiAgICAgICAgY29uc3QgbSA9IChlbC5pZCB8fCAnJykubWF0Y2goLyhcZHszLH0pLyk7CiAgICAgICAgaWYgKG0gJiYgaWRzLmluZGV4T2YobVsxXSkgPT09IC0xKSBpZHMucHVzaChtWzFdKTsKICAgICAgfSk7CiAgICB9IGNhdGNoIChfKSB7fQogICAgcmV0dXJuIGlkczsKICB9CiAgZnVuY3Rpb24gX2JhbmtJdGVtVG9SYXcoaXQpIHsKICAgIGNvbnN0IGFucyA9IEFycmF5LmlzQXJyYXkoaXQgJiYgaXQuYW5zd2VycykgPyBpdC5hbnN3ZXJzLm1hcChTdHJpbmcpIDogW107CiAgICBpZiAoIWFucy5sZW5ndGgpIHJldHVybiBudWxsOwogICAgY29uc3QgbGV0dGVycyA9IGFucy5tYXAoYSA9PiBhLnRyaW0oKS50b1VwcGVyQ2FzZSgpKS5maWx0ZXIoYSA9PiAvXltBLUddJC8udGVzdChhKSk7CiAgICBpZiAobGV0dGVycy5sZW5ndGggJiYgbGV0dGVycy5sZW5ndGggPT09IGFucy5sZW5ndGgpIHsKICAgICAgcmV0dXJuIHsgdHlwZTogMSwgYW5zOiBsZXR0ZXJzLm1hcChsID0+IFN0cmluZygnQUJDREVGRycuaW5kZXhPZihsKSkpLCBjb3VudDogNCwgc2NvcmU6IDEgfTsKICAgIH0KICAgIGNvbnN0IHRmID0gYW5zLm1hcChhID0+ICgvxJHDum5nL2kudGVzdChhKSA/ICcxJyA6ICgvc2FpL2kudGVzdChhKSA/ICcwJyA6IG51bGwpKSkuZmlsdGVyKHYgPT4gdiAhPT0gbnVsbCk7CiAgICBpZiAodGYubGVuZ3RoICYmIHRmLmxlbmd0aCA9PT0gYW5zLmxlbmd0aCkgcmV0dXJuIHsgdHlwZTogMTMsIGFuczogdGYsIGNvdW50OiB0Zi5sZW5ndGgsIHNjb3JlOiAxIH07CiAgICByZXR1cm4geyB0eXBlOiA0LCBhbnM6IGFucywgY291bnQ6IGFucy5sZW5ndGgsIHNjb3JlOiAxLCBpc1RleHQ6IHRydWUgfTsKICB9CiAgZnVuY3Rpb24gX3N5bnRoZXNpemVRdWVzdGlvbnNGcm9tQW5zd2VycyhhdXRvKSB7CiAgICB0cnkgewogICAgICBpZiAoU0VTU0lPTi5yYXdfcXVlc3Rpb25zICYmIFNFU1NJT04ucmF3X3F1ZXN0aW9ucy5sZW5ndGggPiAwKSByZXR1cm4gdHJ1ZTsKICAgICAgY29uc3Qgc291cmNlcyA9IFtdLmNvbmNhdChTRVNTSU9OLmFuc0ZpbGVBbnN3ZXJzIHx8IFtdLCBTRVNTSU9OLmJhbmtBbnN3ZXJzIHx8IFtdKTsKICAgICAgaWYgKCFzb3VyY2VzLmxlbmd0aCkgcmV0dXJuIGZhbHNlOwogICAgICBjb25zdCBkb21JZHMgPSBfY29sbGVjdERvbVF1ZXN0aW9uSWRzKCk7CiAgICAgIGNvbnN0IHN5bnRoID0gW107CiAgICAgIHNvdXJjZXMuZm9yRWFjaChmdW5jdGlvbiAoaXQsIGlkeCkgewogICAgICAgIGNvbnN0IHJhdyA9IGl0LnJhdyB8fCBfYmFua0l0ZW1Ub1JhdyhpdCk7CiAgICAgICAgaWYgKCFyYXcpIHJldHVybjsKICAgICAgICBjb25zdCBpZCA9IGRvbUlkc1tpZHhdIHx8IGl0LnFpZCB8fCBpdC5pZCB8fCAoJ3N5bl8nICsgKGlkeCArIDEpKTsKICAgICAgICBjb25zdCBzY29yZSA9ICh0eXBlb2YgcmF3LnNjb3JlID09PSAnbnVtYmVyJykgPyByYXcuc2NvcmUgOiAxOwogICAgICAgIGNvbnN0IHEgPSB7IGlkOiBTdHJpbmcoaWQpLCBzY29yZTogc2NvcmUgfTsKICAgICAgICBpZiAocmF3LnR5cGUgPT09IDEzKSB7CiAgICAgICAgICBxLnFfdHlwZSA9IDEzOwogICAgICAgICAgcS5qc29uX2NvbnRlbnQgPSBKU09OLnN0cmluZ2lmeSh7IHR5cGU6ICdvbG0tbGlzdCcsIG5hbWU6ICd0cnVlLWZhbHNlJywgY2hpbGRyZW46IChyYXcuYW5zIHx8IFtdKS5tYXAodiA9PiAoeyBjb3JyZWN0OiB2ID09PSAnMScgfHwgdiA9PT0gMSB8fCB2ID09PSB0cnVlIH0pKSB9KTsKICAgICAgICB9IGVsc2UgaWYgKHJhdy50eXBlID09PSA2KSB7CiAgICAgICAgICBjb25zdCBuID0gTWF0aC5tYXgoMiwgcmF3LmNvdW50IHx8IChyYXcuYW5zIHx8IFtdKS5sZW5ndGggfHwgMik7CiAgICAgICAgICBxLnFfdHlwZSA9IDY7CiAgICAgICAgICBxLmpzb25fY29udGVudCA9IEpTT04uc3RyaW5naWZ5KHsgdHlwZTogJ29sbS1saXN0JywgbmFtZTogJ2xpbmstbGlzdCcsIGxpc3RUeXBlOiAnbWF0Y2hpbmcnLCBjaGlsZHJlbjogQXJyYXkuZnJvbSh7IGxlbmd0aDogbiB9LCBmdW5jdGlvbiAoXywgb2kpIHsgcmV0dXJuIHsgaWR4OiBvaSB9OyB9KSB9KTsKICAgICAgICB9IGVsc2UgaWYgKHJhdy50eXBlID09PSA0KSB7CiAgICAgICAgICBxLnFfdHlwZSA9IDExOwogICAgICAgICAgcS50eXBlID0gJ2ZpbGxtZS1pbnB1dCc7CiAgICAgICAgICBxLmNvbnRlbnQgPSBTdHJpbmcoKHJhdy5hbnMgJiYgcmF3LmFuc1swXSkgfHwgJycpOwogICAgICAgIH0gZWxzZSB7CiAgICAgICAgICBjb25zdCBjb3VudCA9IE1hdGgubWF4KDQsIHJhdy5jb3VudCB8fCA0KTsKICAgICAgICAgIGNvbnN0IGNob3NlbiA9IG5ldyBTZXQoKHJhdy5hbnMgfHwgW10pLm1hcChhID0+IHBhcnNlSW50KGEsIDEwKSkuZmlsdGVyKG4gPT4gTnVtYmVyLmlzRmluaXRlKG4pKSk7CiAgICAgICAgICBxLnFfdHlwZSA9IDE7CiAgICAgICAgICBxLmpzb25fY29udGVudCA9IEpTT04uc3RyaW5naWZ5KHsgdHlwZTogJ29sbS1saXN0JywgbmFtZTogJ2Nob2ljZScsIGNoaWxkcmVuOiBBcnJheS5mcm9tKHsgbGVuZ3RoOiBjb3VudCB9LCBmdW5jdGlvbiAoXywgb2kpIHsgcmV0dXJuIHsgY29ycmVjdDogY2hvc2VuLmhhcyhvaSkgfTsgfSkgfSk7CiAgICAgICAgfQogICAgICAgIHN5bnRoLnB1c2gocSk7CiAgICAgIH0pOwogICAgICBpZiAoIXN5bnRoLmxlbmd0aCkgcmV0dXJuIGZhbHNlOwogICAgICBTRVNTSU9OLnJhd19xdWVzdGlvbnMgPSBzeW50aDsKICAgICAgaWYgKCFhdXRvKSBhZGRMb2coJ/Cfp6wgROG7sW5nICcgKyBzeW50aC5sZW5ndGggKyAnIGPDonUgdOG7qyDEkcOhcCDDoW4ga2hvL3NlcnZlciDEkeG7gyBz4bq1biBzw6BuZyBu4buZcC4nLCAnb2snKTsKICAgICAgX3JlZnJlc2hRQ291bnQoKTsKICAgICAgcmV0dXJuIHRydWU7CiAgICB9IGNhdGNoIChfKSB7IHJldHVybiBmYWxzZTsgfQogIH0KICBjb25zdCBBUElfS0VZV09SRFMgPSBbICdnZXQtcXVlc3Rpb24tb2YtaWRzJywgJ2dldC1xdWVzdGlvbj9iZWxvbmdzPTEnLCAnZ2V0LXF1ZXN0aW9uJywgJ2dldC10ZXN0JywgJ2dldC1jcnQtYW5zLWZpbGUnIF07CiAgZnVuY3Rpb24gcmVuZGVyQW5zd2Vyc0Jsb2NrKGxpc3QsIGhlYWRlck1zZykgewogICAgY29uc3QgYm94ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInRsLWxvZ2JveCIpOwogICAgaWYgKCFib3gpIHJldHVybjsKICAgIGxldCBibG9jayA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCJ0bC1hbnMtYmxvY2siKTsKICAgIGlmICghYmxvY2spIHsKICAgICAgYmxvY2sgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKTsKICAgICAgYmxvY2suaWQgPSAidGwtYW5zLWJsb2NrIjsKICAgICAgYmxvY2suc3R5bGUuY3NzVGV4dCA9ICJib3JkZXItdG9wOjFweCBkYXNoZWQgcmdiYSgyNTUsMTkzLDcsLjM1KTttYXJnaW4tdG9wOjRweDtwYWRkaW5nLXRvcDo0cHgiOwogICAgICBib3guYXBwZW5kQ2hpbGQoYmxvY2spOwogICAgfQogICAgYmxvY2suaW5uZXJIVE1MID0gIiI7CiAgICBpZiAoaGVhZGVyTXNnKSBhZGRMb2coaGVhZGVyTXNnLCAib2siKTsKICAgIGNvbnN0IGl0ZW1zID0gQXJyYXkuaXNBcnJheShsaXN0KSA/IGxpc3QgOiBbXTsKICAgIGxldCBpID0gMDsKICAgIGZ1bmN0aW9uIGNodW5rKCkgewogICAgICBjb25zdCBmcmFnID0gZG9jdW1lbnQuY3JlYXRlRG9jdW1lbnRGcmFnbWVudCgpOwogICAgICBmb3IgKGxldCBuID0gMDsgbiA8IDEwICYmIGkgPCBpdGVtcy5sZW5ndGg7IG4rKywgaSsrKSB7CiAgICAgICAgY29uc3QgcSA9IGl0ZW1zW2ldOwogICAgICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKTsKICAgICAgICBkLmNsYXNzTmFtZSA9ICJ0bC1sb2cgb2siOwogICAgICAgIGNvbnN0IGFucyA9IChxLmFuc3dlcnMgfHwgW10pLmpvaW4oIiB8ICIpOwogICAgICAgIGQuaW5uZXJIVE1MID0gIjxiPlEiICsgKHEuaW5kZXggfHwgKGkgKyAxKSkgKyAiOjwvYj4gIiArIF9lc2NCYW5rKFN0cmluZyhxLnRpdGxlIHx8ICIiKS5zdWJzdHJpbmcoMCwgNjApKSArICcg4oaSIDxzcGFuIHN0eWxlPSJjb2xvcjojZmZjMTA3O2ZvbnQtd2VpZ2h0OjcwMDsiPicgKyBfZXNjQmFuayhhbnMpICsgIjwvc3Bhbj4iOwogICAgICAgIGZyYWcuYXBwZW5kQ2hpbGQoZCk7CiAgICAgIH0KICAgICAgYmxvY2suYXBwZW5kQ2hpbGQoZnJhZyk7CiAgICAgIGJveC5zY3JvbGxUb3AgPSBib3guc2Nyb2xsSGVpZ2h0OwogICAgICBpZiAoaSA8IGl0ZW1zLmxlbmd0aCkgc2V0VGltZW91dChjaHVuaywgMjUpOwogICAgICBlbHNlIGFkZExvZygi4pyFIMSQw6MgaGnhu4NuIHRo4buLICIgKyBpdGVtcy5sZW5ndGggKyAiIMSRw6FwIMOhbiIsICJvayIpOwogICAgfQogICAgY2h1bmsoKTsKICB9CiAgZnVuY3Rpb24gaGFuZGxlUmF3UmVzcG9uc2UodXJsLCB0ZXh0KSB7CiAgICBpZiAoIXVybCB8fCAhdGV4dCkgcmV0dXJuOwogICAgaWYgKHVybC5pbmRleE9mKCdnZXQtY3J0LWFucy1maWxlJykgIT09IC0xKSB7IHRyeSB7IGhhbmRsZUFuc0ZpbGVSZXNwb25zZSh1cmwsIHRleHQpOyB9IGNhdGNoIChfKSB7fSByZXR1cm47IH0KICAgIGNvbnN0IGlzUUFwaSA9IEFQSV9LRVlXT1JEUy5zb21lKGsgPT4gdXJsLmluY2x1ZGVzKGspKTsKICAgIGNvbnN0IGlzTGVnID0gdXJsLmluY2x1ZGVzKCdnZXQtcXVlc3Rpb24nKSB8fCB1cmwuaW5jbHVkZXMoJ2dldC10ZXN0JykgfHwgdGV4dC5pbmNsdWRlcygnanNvbl9jb250ZW50JykgfHwgdGV4dC5pbmNsdWRlcygnInF1ZXN0aW9ucyInKTsKICAgIGlmICghaXNRQXBpICYmICFpc0xlZykgcmV0dXJuOwogICAgbGV0IGRhdGE7CiAgICB0cnkgewogICAgICBkYXRhID0gSlNPTi5wYXJzZSh0ZXh0KTsKICAgIH0gY2F0Y2ggKF8pIHsKICAgICAgcmV0dXJuOwogICAgfQogICAgY29uc3QgcUxpc3QgPSBkYXRhLnF1ZXN0aW9ucyB8fCBkYXRhLmRhdGEgfHwgKEFycmF5LmlzQXJyYXkoZGF0YSkgPyBkYXRhIDogbnVsbCk7CiAgICBpZiAoIUFycmF5LmlzQXJyYXkocUxpc3QpIHx8IHFMaXN0Lmxlbmd0aCA9PT0gMCkgcmV0dXJuOwogICAgU0VTU0lPTi5yYXdfcXVlc3Rpb25zID0gcUxpc3Q7CiAgICBpZiAoX2JhbmtGYWxsYmFja1RpbWVyKSB7IGNsZWFyVGltZW91dChfYmFua0ZhbGxiYWNrVGltZXIpOyBfYmFua0ZhbGxiYWNrVGltZXIgPSBudWxsOyB9CiAgICBfYmFua1JldHJ5ID0gMDsKICAgIFNFU1NJT04ubWV0YS5pZF91c2VyID0gcUxpc3RbMF0/LmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCk7CiAgICBTRVNTSU9OLm1ldGEuaWRfY291cnNld2FyZSA9IGRhdGEuaWRfY291cnNld2FyZSB8fCBuZXcgVVJMU2VhcmNoUGFyYW1zKHdpbmRvdy5sb2NhdGlvbi5zZWFyY2gpLmdldCgnaV9jJyk7CiAgICBTRVNTSU9OLm1ldGEuaWRfY2F0ZSA9IGRhdGEuaWRfY2F0ZSB8fCBkYXRhLmlkX2V4YW0gfHwgcmlwSWRGcm9tVXJsKCk7CiAgICBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lID0gZGF0YS5zdWJqZWN0X25hbWUgfHwgZGF0YS5zdWJqZWN0IHx8IGRhdGEuY2F0ZV9uYW1lIHx8IGRldGVjdFN1YmplY3ROYW1lKCkgfHwgU0VTU0lPTi5tZXRhLnN1YmplY3RfbmFtZSB8fCAnJzsKICAgIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA9IGRhdGEudGl0bGUgfHwgZGF0YS5uYW1lIHx8IGRhdGEuZXhlcmNpc2VfdGl0bGUgfHwgZGV0ZWN0RXhlcmNpc2VUaXRsZSgpIHx8IFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSB8fCAnJzsKICAgIFNFU1NJT04ubWV0YS5zdWJqZWN0X2lkID0gZGF0YS5zdWJqZWN0X2lkIHx8IGRhdGEuY2F0ZV9pZCB8fCBTRVNTSU9OLm1ldGEuc3ViamVjdF9pZCB8fCBudWxsOwogICAgcmVmcmVzaFN1YmplY3RUaXRsZVVJKCk7CiAgICBTRVNTSU9OLm1ldGEuaWRfc2Nob29sID0gZGV0ZWN0U2Nob29sSUQoZGF0YSk7CiAgICBTRVNTSU9OLm1ldGEuaWRfZ3JvdXAgPSBkZXRlY3RHcm91cElEKCk7CiAgICBjb25zdCBtdCA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3IoJ21ldGFbbmFtZT0iY3NyZi10b2tlbiJdJyk7CiAgICBTRVNTSU9OLm1ldGEuY3NyZl90b2tlbiA9IG10ID8gbXQuZ2V0QXR0cmlidXRlKCdjb250ZW50JykgOiB3aW5kb3cuY3NyZl90b2tlbiB8fCAnJzsKICAgIGlmICh3aW5kb3cudG90YWxfdGltZSkgU0VTU0lPTi52aWRlb19sZW5ndGggPSBNYXRoLmNlaWwod2luZG93LnRvdGFsX3RpbWUpOyBlbHNlIGlmIChkYXRhLnRvdGFsX3RpbWUpIFNFU1NJT04udmlkZW9fbGVuZ3RoID0gTWF0aC5jZWlsKGRhdGEudG90YWxfdGltZSk7CiAgICBpZiAoZGF0YS50eXBlID09IDUgfHwgd2luZG93LmxvY2F0aW9uLmhyZWYuaW5jbHVkZXMoJ3ZpZGVvJykgfHwgZG9jdW1lbnQucXVlcnlTZWxlY3RvcigndmlkZW8saWZyYW1lW3NyYyo9InlvdXR1YmUiXScpKSBTRVNTSU9OLmF1dG9fbW9kZSA9ICd2aWRlbyc7IGVsc2UgaWYgKGRhdGEudHlwZV9leGFtID09IDEgfHwgZGF0YS5pc19leGFtID09IDEgfHwgd2luZG93LmlzX2V4YW0gPT0gMSB8fCBkb2N1bWVudC5xdWVyeVNlbGVjdG9yKCcudGltZS1jb3VudGRvd24sI3N1Ym1pdC10ZXN0JykpIFNFU1NJT04uYXV0b19tb2RlID0gJ2V4YW0nOyBlbHNlIFNFU1NJT04uYXV0b19tb2RlID0gJ3ByYWN0aWNlJzsKICAgIGNvbnN0IHFjRWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtcWNvdW50Jyk7CiAgICBjb25zdCBtZEVsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RsLW1vZGUtZGV0ZWN0ZWQnKTsKICAgIGlmIChxY0VsKSBxY0VsLnRleHRDb250ZW50ID0gcUxpc3QubGVuZ3RoOwogICAgX3JlZnJlc2hRQ291bnQoKTsKICAgIGlmIChtZEVsKSB7CiAgICAgIG1kRWwudGV4dENvbnRlbnQgPSBTRVNTSU9OLmF1dG9fbW9kZS50b1VwcGVyQ2FzZSgpOwogICAgICBjb25zdCBtcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1tb2RlU2VsZWN0Jyk7CiAgICAgIGlmIChtcykgbXMudmFsdWUgPSBTRVNTSU9OLmF1dG9fbW9kZTsKICAgIH0KICAgIGFkZExvZyhg8J+TpSBbJHtTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICdtw7RuID8nfV0ke1NFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA/ICcgwrcgJyArIFNFU1NJT04ubWV0YS5leGVyY2lzZV90aXRsZSA6ICcnfSDigJQgbuG6oXAgJHtxTGlzdC5sZW5ndGh9IGPDonUgaOG7j2kgKCR7U0VTU0lPTi5hdXRvX21vZGV9KS4uLmAsICdpbmZvJyk7CiAgICBjb25zdCBrZXkgPSBDVVJSRU5UX0tFWSB8fCBfc0xTLmdldChMU19LRVkpOwogICAgaWYgKCFrZXkpIHsKICAgICAgYWRkTG9nKCfimqDvuI8gQ2jGsGEgY8OzIGtleSDigJQga2jDtG5nIHRo4buDIGdp4bqjaSBtw6MuJywgJ3dhcm4nKTsKICAgICAgcmV0dXJuOwogICAgfQogICAgYWRkTG9nKCfwn5SEIFNlcnZlciDEkWFuZyBnaeG6o2kgJyArIHFMaXN0Lmxlbmd0aCArICcgY8OidS4uLicsICdpbmZvJyk7CiAgICBnbVBvc3QoJy9wcm9jZXNzJywgewogICAgICBrZXk6IGtleSwKICAgICAgaHdpZDogZ2V0SFdJRCgpLAogICAgICBxdWVzdGlvbnM6IHFMaXN0LAogICAgICBtZXRhOiB7CiAgICAgICAgaWRfdXNlcjogU0VTU0lPTi5tZXRhLmlkX3VzZXIgfHwgZGV0ZWN0VXNlcklEKCksCiAgICAgICAgaWRfY2F0ZTogU0VTU0lPTi5tZXRhLmlkX2NhdGUsCiAgICAgICAgaWRfY291cnNld2FyZTogU0VTU0lPTi5tZXRhLmlkX2NvdXJzZXdhcmUsCiAgICAgICAgc3ViamVjdF9uYW1lOiBTRVNTSU9OLm1ldGEuc3ViamVjdF9uYW1lIHx8ICcnLAogICAgICAgIGV4ZXJjaXNlX3RpdGxlOiBTRVNTSU9OLm1ldGEuZXhlcmNpc2VfdGl0bGUgfHwgJycsCiAgICAgICAgc3ViamVjdF9pZDogU0VTU0lPTi5tZXRhLnN1YmplY3RfaWQgfHwgbnVsbCwKICAgICAgICBvbG1fdXNlcjogZ2V0T2xtVXNlcm5hbWUoKQogICAgICB9CiAgICB9KS50aGVuKHJlc3VsdCA9PiB7CiAgICAgIGlmICghKHJlc3VsdC5zdWNjZXNzIHx8IHJlc3VsdC52YWxpZCkpIHsKICAgICAgICBhZGRMb2coJ+KdjCBTZXJ2ZXI6ICcgKyAocmVzdWx0Lm1lc3NhZ2UgfHwgJ0zhu5dpIGdp4bqjaSBtw6MnKSwgJ2VycicpOwogICAgICAgIHJldHVybjsKICAgICAgfQogICAgICByZW5kZXJBbnN3ZXJzQmxvY2socmVzdWx0LnF1ZXN0aW9ucywgIiIpOwogICAgfSkuY2F0Y2goZSA9PiBhZGRMb2coJ+KdjCBM4buXaSBr4bq/dCBu4buRaSBzZXJ2ZXI6ICcgKyBlLm1lc3NhZ2UsICdlcnInKSk7CiAgfQogIChmdW5jdGlvbiBpbmplY3RQYWdlSG9vaygpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IGNvZGUgPSAnKCcgKyBmdW5jdGlvbigpIHsKICAgICAgICBpZiAod2luZG93Ll9fdGxfaG9va2VkKSByZXR1cm47CiAgICAgICAgd2luZG93Ll9fdGxfaG9va2VkID0gdHJ1ZTsKICAgICAgICB3aW5kb3cuX19rdl9xX2J1ZiA9IHdpbmRvdy5fX2t2X3FfYnVmIHx8IFtdOwogICAgICAgIGZ1bmN0aW9uIF9fdGxfYnJpZGdlRWwoKSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB2YXIgYiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfX3RsX3FicmlkZ2UnKTsKICAgICAgICAgICAgaWYgKCFiKSB7CiAgICAgICAgICAgICAgYiA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgICAgICAgICAgIGIuaWQgPSAnX190bF9xYnJpZGdlJzsKICAgICAgICAgICAgICBiLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICAgICAgICAgICAgKGRvY3VtZW50LmJvZHkgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50KS5hcHBlbmRDaGlsZChiKTsKICAgICAgICAgICAgfQogICAgICAgICAgICByZXR1cm4gYjsKICAgICAgICAgIH0gY2F0Y2ggKGUpIHsgcmV0dXJuIG51bGw7IH0KICAgICAgICB9CiAgICAgICAgZnVuY3Rpb24gX190bF9wdXNoKHVybCwgdGV4dCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgd2luZG93Ll9fa3ZfcV9idWYucHVzaCh7CiAgICAgICAgICAgICAgdXJsOiB1cmwsCiAgICAgICAgICAgICAgdGV4dDogdGV4dCwKICAgICAgICAgICAgICB0czogRGF0ZS5ub3coKQogICAgICAgICAgICB9KTsKICAgICAgICAgICAgdHJ5IHsgaWYgKHdpbmRvdy5wYXJlbnQgJiYgd2luZG93LnBhcmVudCAhPT0gd2luZG93ICYmIEFycmF5LmlzQXJyYXkod2luZG93LnBhcmVudC5fX2t2X3FfYnVmKSkgd2luZG93LnBhcmVudC5fX2t2X3FfYnVmLnB1c2goeyB1cmw6IHVybCwgdGV4dDogdGV4dCwgdHM6IERhdGUubm93KCkgfSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIHZhciBiID0gX190bF9icmlkZ2VFbCgpOwogICAgICAgICAgICBpZiAoYikgewogICAgICAgICAgICAgIHRyeSB7IGIuc2V0QXR0cmlidXRlKCdkYXRhLWxhdGVzdCcsIEpTT04uc3RyaW5naWZ5KHsgdXJsOiB1cmwsIHRleHQ6IHRleHQgfSkpOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICAgIHRyeSB7IGIuZGlzcGF0Y2hFdmVudChuZXcgQ3VzdG9tRXZlbnQoJ19fdGxfcWJyaWRnZScsIHsgZGV0YWlsOiB7IHVybDogdXJsLCB0ZXh0OiB0ZXh0IH0gfSkpOyB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICAgIHRyeSB7IGRvY3VtZW50LmRpc3BhdGNoRXZlbnQobmV3IEN1c3RvbUV2ZW50KCdfX2t2X3FkYXRhJywgeyBkZXRhaWw6IHsgdXJsOiB1cmwsIHRleHQ6IHRleHQgfSB9KSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIHdpbmRvdy5kaXNwYXRjaEV2ZW50KG5ldyBDdXN0b21FdmVudCgnX19rdl9xZGF0YScsIHsKICAgICAgICAgICAgICBkZXRhaWw6IHsKICAgICAgICAgICAgICAgIHVybDogdXJsLAogICAgICAgICAgICAgICAgdGV4dDogdGV4dAogICAgICAgICAgICAgIH0KICAgICAgICAgICAgfSkpOwogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgZnVuY3Rpb24gX190bF9yZW1lbWJlcl9yZXEodXJsLCBtZXRob2QsIGJvZHkpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIHZhciB1ID0gKHVybCB8fCAnJykudG9Mb3dlckNhc2UoKTsKICAgICAgICAgICAgaWYgKHUuaW5kZXhPZignZ2V0LWNydC1hbnMtZmlsZScpICE9PSAtMSkgewogICAgICAgICAgICAgIHdpbmRvdy5fX3RsX2xhc3RfYW5zcmVxID0geyB1cmw6IHVybCwgbWV0aG9kOiBtZXRob2QgfHwgJ0dFVCcsIGJvZHk6IGJvZHkgfHwgbnVsbCwgdHM6IERhdGUubm93KCkgfTsKICAgICAgICAgICAgfQogICAgICAgICAgICBpZiAodS5pbmRleE9mKCdnZXQtcXVlc3Rpb24nKSAhPT0gLTEgfHwgdS5pbmRleE9mKCdnZXQtdGVzdCcpICE9PSAtMSkgewogICAgICAgICAgICAgIHdpbmRvdy5fX3RsX2xhc3RfcXJlcSA9IHsKICAgICAgICAgICAgICAgIHVybDogdXJsLAogICAgICAgICAgICAgICAgbWV0aG9kOiBtZXRob2QgfHwgJ0dFVCcsCiAgICAgICAgICAgICAgICBib2R5OiBib2R5IHx8IG51bGwsCiAgICAgICAgICAgICAgICB0czogRGF0ZS5ub3coKQogICAgICAgICAgICAgIH07CiAgICAgICAgICAgIH0KICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgfQogICAgICAgIHZhciBfX28gPSBYTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUub3BlbjsKICAgICAgICB2YXIgX19zID0gWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQ7CiAgICAgICAgWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4gPSBmdW5jdGlvbihtLCB1KSB7CiAgICAgICAgICB0aGlzLl9fdGxfdXJsID0gdTsKICAgICAgICAgIHJldHVybiBfX28uYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgICAgICB9OwogICAgICAgIFhNTEh0dHBSZXF1ZXN0LnByb3RvdHlwZS5zZW5kID0gZnVuY3Rpb24oYm9keSkgewogICAgICAgICAgdmFyIHNlbGYgPSB0aGlzOwogICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEoc2VsZi5fX3RsX3VybCB8fCAnJywgJ1BPU1QnLCBib2R5IHx8IG51bGwpOwogICAgICAgICAgdGhpcy5hZGRFdmVudExpc3RlbmVyKCdsb2FkJywgZnVuY3Rpb24oKSB7CiAgICAgICAgICAgIGlmIChzZWxmLnN0YXR1cyA9PT0gMjAwKSB7CiAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgIF9fdGxfcHVzaChzZWxmLnJlc3BvbnNlVVJMIHx8IHNlbGYuX190bF91cmwgfHwgJycsIHNlbGYucmVzcG9uc2VUZXh0IHx8ICcnKTsKICAgICAgICAgICAgICB9IGNhdGNoIChlKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9KTsKICAgICAgICAgIHJldHVybiBfX3MuYXBwbHkodGhpcywgYXJndW1lbnRzKTsKICAgICAgICB9OwogICAgICAgIHZhciBfX2YgPSB3aW5kb3cuZmV0Y2g7CiAgICAgICAgd2luZG93LmZldGNoID0gZnVuY3Rpb24oKSB7CiAgICAgICAgICB2YXIgYXJncyA9IGFyZ3VtZW50czsKICAgICAgICAgIHZhciB1cmwgPSB0eXBlb2YgYXJnc1swXSA9PT0gJ3N0cmluZycgPyBhcmdzWzBdIDogYXJnc1swXSAmJiBhcmdzWzBdLnVybCA/IGFyZ3NbMF0udXJsIDogJyc7CiAgICAgICAgICB2YXIgb3B0cyA9IGFyZ3NbMV0gfHwgKHR5cGVvZiBhcmdzWzBdID09PSAnb2JqZWN0JyA/IGFyZ3NbMF0gOiBudWxsKTsKICAgICAgICAgIF9fdGxfcmVtZW1iZXJfcmVxKHVybCwgb3B0cyAmJiBvcHRzLm1ldGhvZCB8fCAnR0VUJywgb3B0cyAmJiBvcHRzLmJvZHkgfHwgbnVsbCk7CiAgICAgICAgICByZXR1cm4gX19mLmFwcGx5KHRoaXMsIGFyZ3MpLnRoZW4oZnVuY3Rpb24ocmVzKSB7CiAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgdmFyIGNsID0gcmVzLmNsb25lKCk7CiAgICAgICAgICAgICAgY2wudGV4dCgpLnRoZW4oZnVuY3Rpb24odCkgewogICAgICAgICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgICAgICAgX190bF9wdXNoKHVybCB8fCByZXMudXJsIHx8ICcnLCB0KTsKICAgICAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgIHJldHVybiByZXM7CiAgICAgICAgICB9KTsKICAgICAgICB9OwogICAgICAgIGZ1bmN0aW9uIF9fdGxfaG9va0ZyYW1lKHcpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGlmICghdyB8fCB3Ll9fdGxfaG9va2VkX2ZyYW1lKSByZXR1cm47CiAgICAgICAgICAgIHcuX190bF9ob29rZWRfZnJhbWUgPSB0cnVlOwogICAgICAgICAgICB3Ll9fa3ZfcV9idWYgPSB3Ll9fa3ZfcV9idWYgfHwgW107CiAgICAgICAgICAgIHZhciBveCA9IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW47CiAgICAgICAgICAgIHZhciBvcyA9IHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLnNlbmQ7CiAgICAgICAgICAgIHcuWE1MSHR0cFJlcXVlc3QucHJvdG90eXBlLm9wZW4gPSBmdW5jdGlvbihtLCB1KSB7IHRoaXMuX190bF91cmwgPSB1OyByZXR1cm4gb3guYXBwbHkodGhpcywgYXJndW1lbnRzKTsgfTsKICAgICAgICAgICAgdy5YTUxIdHRwUmVxdWVzdC5wcm90b3R5cGUuc2VuZCA9IGZ1bmN0aW9uKGJvZHkpIHsKICAgICAgICAgICAgICB2YXIgc2VsZiA9IHRoaXM7CiAgICAgICAgICAgICAgX190bF9yZW1lbWJlcl9yZXEoc2VsZi5fX3RsX3VybCB8fCAnJywgJ1BPU1QnLCBib2R5IHx8IG51bGwpOwogICAgICAgICAgICAgIHNlbGYuYWRkRXZlbnRMaXN0ZW5lcignbG9hZCcsIGZ1bmN0aW9uKCkgewogICAgICAgICAgICAgICAgaWYgKHNlbGYuc3RhdHVzID09PSAyMDApIHsgdHJ5IHsgX190bF9wdXNoKHNlbGYucmVzcG9uc2VVUkwgfHwgc2VsZi5fX3RsX3VybCB8fCAnJywgc2VsZi5yZXNwb25zZVRleHQgfHwgJycpOyB9IGNhdGNoIChlKSB7fSB9CiAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgcmV0dXJuIG9zLmFwcGx5KHRoaXMsIGFyZ3VtZW50cyk7CiAgICAgICAgICAgIH07CiAgICAgICAgICAgIHZhciBvZiA9IHcuZmV0Y2g7CiAgICAgICAgICAgIHcuZmV0Y2ggPSBmdW5jdGlvbigpIHsKICAgICAgICAgICAgICB2YXIgYXJncyA9IGFyZ3VtZW50czsKICAgICAgICAgICAgICB2YXIgdXJsID0gdHlwZW9mIGFyZ3NbMF0gPT09ICdzdHJpbmcnID8gYXJnc1swXSA6IChhcmdzWzBdICYmIGFyZ3NbMF0udXJsKSB8fCAnJzsKICAgICAgICAgICAgICB2YXIgb3B0cyA9IGFyZ3NbMV0gfHwgKHR5cGVvZiBhcmdzWzBdID09PSAnb2JqZWN0JyA/IGFyZ3NbMF0gOiBudWxsKTsKICAgICAgICAgICAgICBfX3RsX3JlbWVtYmVyX3JlcSh1cmwsIChvcHRzICYmIG9wdHMubWV0aG9kKSB8fCAnR0VUJywgKG9wdHMgJiYgb3B0cy5ib2R5KSB8fCBudWxsKTsKICAgICAgICAgICAgICByZXR1cm4gb2YuYXBwbHkodGhpcywgYXJncykudGhlbihmdW5jdGlvbihyZXMpIHsKICAgICAgICAgICAgICAgIHRyeSB7IHJlcy5jbG9uZSgpLnRleHQoKS50aGVuKGZ1bmN0aW9uKHQpIHsgX190bF9wdXNoKHVybCB8fCByZXMudXJsIHx8ICcnLCB0KTsgfSk7IH0gY2F0Y2ggKGUpIHt9CiAgICAgICAgICAgICAgICByZXR1cm4gcmVzOwogICAgICAgICAgICAgIH0pOwogICAgICAgICAgICB9OwogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgZnVuY3Rpb24gX190bF9ob29rRnJhbWVzKCkgewogICAgICAgICAgdHJ5IHsKICAgICAgICAgICAgdmFyIGZyYW1lcyA9IGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2lmcmFtZSxmcmFtZScpOwogICAgICAgICAgICBmb3IgKHZhciBpID0gMDsgaSA8IGZyYW1lcy5sZW5ndGg7IGkrKykgewogICAgICAgICAgICAgIHRyeSB7IF9fdGxfaG9va0ZyYW1lKGZyYW1lc1tpXS5jb250ZW50V2luZG93KTsgfSBjYXRjaCAoZSkge30KICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoZSkge30KICAgICAgICB9CiAgICAgICAgX190bF9ob29rRnJhbWVzKCk7CiAgICAgICAgdmFyIF9fZnJhbWVJdiA9IHNldEludGVydmFsKF9fdGxfaG9va0ZyYW1lcywgMTUwMCk7CiAgICAgICAgc2V0VGltZW91dChmdW5jdGlvbigpIHsgdHJ5IHsgY2xlYXJJbnRlcnZhbChfX2ZyYW1lSXYpOyB9IGNhdGNoIChlKSB7fSB9LCAxMjAwMDApOwogICAgICB9ICsgJykoKTsnOwogICAgICBjb25zdCBzRWwgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzY3JpcHQnKTsKICAgICAgc0VsLnRleHRDb250ZW50ID0gY29kZTsKICAgICAgKGRvY3VtZW50LmhlYWQgfHwgZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50KS5hcHBlbmRDaGlsZChzRWwpOwogICAgICBzRWwucmVtb3ZlKCk7CiAgICB9IGNhdGNoIChlKSB7CiAgICAgIGNvbnNvbGUud2FybignW1RMXSBpbmplY3QgZmFpbCcsIGUpOwogICAgfQogIH0pKCk7CiAgZnVuY3Rpb24gc2V0dXBLVkJ1ZlJlYWRlcigpIHsKICAgIHRyeSB7CiAgICAgIGNvbnN0IFVXID0gdHlwZW9mIHVuc2FmZVdpbmRvdyAhPT0gJ3VuZGVmaW5lZCcgPyB1bnNhZmVXaW5kb3cgOiB3aW5kb3c7CiAgICAgIGxldCBwcm9jZXNzZWQgPSAwOwogICAgICBmdW5jdGlvbiBkcmFpbigpIHsKICAgICAgICB0cnkgewogICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgIGlmICghQXJyYXkuaXNBcnJheShidWYpIHx8IGJ1Zi5sZW5ndGggPD0gcHJvY2Vzc2VkKSByZXR1cm47CiAgICAgICAgICBmb3IgKGxldCBpID0gcHJvY2Vzc2VkOyBpIDwgYnVmLmxlbmd0aDsgaSsrKSB7CiAgICAgICAgICAgIGNvbnN0IGl0ID0gYnVmW2ldOwogICAgICAgICAgICBpZiAoaXQgJiYgaXQudXJsICYmIGl0LnRleHQpIHsKICAgICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgaGFuZGxlUmF3UmVzcG9uc2UoaXQudXJsLCBpdC50ZXh0KTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIH0KICAgICAgdHJ5IHsKICAgICAgICBVVy5hZGRFdmVudExpc3RlbmVyKCdfX2t2X3FkYXRhJywgZnVuY3Rpb24oZXZ0KSB7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICBjb25zdCBkID0gZXZ0ICYmIGV2dC5kZXRhaWw7CiAgICAgICAgICAgIGlmIChkICYmIGQudXJsICYmIGQudGV4dCkgewogICAgICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgICAgICBoYW5kbGVSYXdSZXNwb25zZShkLnVybCwgZC50ZXh0KTsKICAgICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICB9CiAgICAgICAgICAgIGNvbnN0IGJ1ZiA9IFVXLl9fa3ZfcV9idWY7CiAgICAgICAgICAgIGlmIChBcnJheS5pc0FycmF5KGJ1ZikpIHByb2Nlc3NlZCA9IGJ1Zi5sZW5ndGg7CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0pOwogICAgICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ19fa3ZfcWRhdGEnLCBmdW5jdGlvbihldnQpIHsKICAgICAgICAgIHRyeSB7CiAgICAgICAgICAgIGNvbnN0IGQgPSBldnQgJiYgZXZ0LmRldGFpbDsKICAgICAgICAgICAgaWYgKGQgJiYgZC51cmwgJiYgZC50ZXh0KSB7CiAgICAgICAgICAgICAgdHJ5IHsgaGFuZGxlUmF3UmVzcG9uc2UoZC51cmwsIGQudGV4dCk7IH0gY2F0Y2ggKF8pIHt9CiAgICAgICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgICAgICBpZiAoQXJyYXkuaXNBcnJheShidWYpKSBwcm9jZXNzZWQgPSBidWYubGVuZ3RoOwogICAgICAgICAgICB9CiAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgIH0pOwogICAgICAgIHZhciBicmlkZ2VFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdfX3RsX3FicmlkZ2UnKTsKICAgICAgICBpZiAoYnJpZGdlRWwpIHsKICAgICAgICAgIGJyaWRnZUVsLmFkZEV2ZW50TGlzdGVuZXIoJ19fdGxfcWJyaWRnZScsIGZ1bmN0aW9uKGV2dCkgewogICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgIGNvbnN0IGQgPSBldnQgJiYgZXZ0LmRldGFpbDsKICAgICAgICAgICAgICBpZiAoZCAmJiBkLnVybCAmJiBkLnRleHQpIHsKICAgICAgICAgICAgICAgIHRyeSB7IGhhbmRsZVJhd1Jlc3BvbnNlKGQudXJsLCBkLnRleHQpOyB9IGNhdGNoIChfKSB7fQogICAgICAgICAgICAgICAgY29uc3QgYnVmID0gVVcuX19rdl9xX2J1ZjsKICAgICAgICAgICAgICAgIGlmIChBcnJheS5pc0FycmF5KGJ1ZikpIHByb2Nlc3NlZCA9IGJ1Zi5sZW5ndGg7CiAgICAgICAgICAgICAgfQogICAgICAgICAgICB9IGNhdGNoIChfKSB7fQogICAgICAgICAgfSk7CiAgICAgICAgICB0cnkgewogICAgICAgICAgICB2YXIgbGF0ZXN0ID0gYnJpZGdlRWwuZ2V0QXR0cmlidXRlKCdkYXRhLWxhdGVzdCcpOwogICAgICAgICAgICBpZiAobGF0ZXN0KSB7CiAgICAgICAgICAgICAgdmFyIHAgPSBKU09OLnBhcnNlKGxhdGVzdCk7CiAgICAgICAgICAgICAgaWYgKHAgJiYgcC51cmwgJiYgcC50ZXh0KSBoYW5kbGVSYXdSZXNwb25zZShwLnVybCwgcC50ZXh0KTsKICAgICAgICAgICAgfQogICAgICAgICAgfSBjYXRjaCAoXykge30KICAgICAgICB9CiAgICAgIH0gY2F0Y2ggKF8pIHt9CiAgICAgIGRyYWluKCk7CiAgICAgIGlmIChkb2N1bWVudC5yZWFkeVN0YXRlID09PSAnbG9hZGluZycpIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ0RPTUNvbnRlbnRMb2FkZWQnLCBkcmFpbik7IGVsc2Ugc2V0VGltZW91dChkcmFpbiwgODAwKTsKICAgICAgY29uc3QgaXYgPSBzZXRJbnRlcnZhbChkcmFpbiwgMTUwKTsKICAgICAgc2V0VGltZW91dCgoKSA9PiBjbGVhckludGVydmFsKGl2KSwgOTBlMyk7CiAgICB9IGNhdGNoIChfKSB7fQogIH0KICBzZXR1cEtWQnVmUmVhZGVyKCk7CiAgYXN5bmMgZnVuY3Rpb24gc3RhcnR1cCgpIHsKICAgIHRyeSB7IGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKCdfdGxfcmVtb3RlX2xvY2tlZCcpOyBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbSgnX3RsX3BvaXNvbmVkJyk7IH0gY2F0Y2ggKF8pIHt9CiAgICBjb25zdCBzdG9yZWRLZXkgPSBfc0xTLmdldChMU19LRVkpOwogICAgY29uc3Qgc3RvcmVkRXhwID0gX3NMUy5nZXQoTFNfRVhQKTsKICAgIGlmIChzdG9yZWRLZXkpIHsKICAgICAgaWYgKHN0b3JlZEV4cCkgewogICAgICAgIGNvbnN0IGV4cERhdGUgPSBuZXcgRGF0ZShzdG9yZWRFeHApOwogICAgICAgIGNvbnN0IG5vdyA9IG5ldyBEYXRlOwogICAgICAgIGlmICghaXNOYU4oZXhwRGF0ZSkgJiYgZXhwRGF0ZSA8IG5vdykgewogICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgIGJ1aWxkTG9ja1NjcmVlbign4o+wIEtleSDEkcOjIGjhur90IGjhuqFuISBWdWkgbMOybmcgbmjhuq1wIGtleSBt4bubaS4nKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgIH0KICAgICAgdHJ5IHsKICAgICAgICBjb25zdCBjdXJyZW50T2xtID0gZ2V0T2xtVXNlcm5hbWUoKTsKICAgICAgICBjb25zdCByID0gYXdhaXQgZ21Qb3N0KCcvdmVyaWZ5JywgewogICAgICAgICAga2V5OiBzdG9yZWRLZXksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBvbG1fdXNlcjogY3VycmVudE9sbQogICAgICAgIH0pOwogICAgICAgIGlmIChyLnN1Y2Nlc3MgfHwgci52YWxpZCkgewogICAgICAgICAgY29uc3Qgc2VydmVyT2xtID0gci5vbG1fdXNlciB8fCByLm9sbV9hY2NvdW50IHx8ICcnOwogICAgICAgICAgaWYgKHNlcnZlck9sbSAmJiBjdXJyZW50T2xtICYmIGN1cnJlbnRPbG0gIT09ICdLaG9uZ1hhY0RpbmgnKSB7CiAgICAgICAgICAgIGlmIChzZXJ2ZXJPbG0udG9Mb3dlckNhc2UoKSAhPT0gY3VycmVudE9sbS50b0xvd2VyQ2FzZSgpKSB7CiAgICAgICAgICAgICAgbG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oTFNfS0VZKTsKICAgICAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19UWVBFKTsKICAgICAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19FWFApOwogICAgICAgICAgICAgIGhhbmRsZU9sbU1pc21hdGNoKHNlcnZlck9sbSwgY3VycmVudE9sbSk7CiAgICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgICB9CiAgICAgICAgICB9CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IHN0b3JlZEtleTsKICAgICAgICAgIEtFWV9TVEFUVVMgPSB7CiAgICAgICAgICAgIHZhbGlkOiB0cnVlLAogICAgICAgICAgICB0eXBlOiByLnR5cGUsCiAgICAgICAgICAgIGV4cGlyZXNfYXQ6IHIuZXhwaXJlc19hdAogICAgICAgICAgfTsKICAgICAgICAgIF9zTFMuc2V0KExTX1RZUEUsIHIudHlwZSB8fCAnVEhVT05HJyk7CiAgICAgICAgICBfc0xTLnNldChMU19FWFAsIHIuZXhwaXJlc19hdCB8fCAnJyk7CiAgICAgICAgICBjcmVhdGVVSSgpOwogICAgICAgIH0gZWxzZSB7CiAgICAgICAgICBpZiAociAmJiByLmluZnJhRXJyb3IpIHsKICAgICAgICAgICAgYnVpbGRMb2NrU2NyZWVuKCfimqDvuI8gTeG6oW5nIHnhur91L2NoxrBhIGvhur90IG7hu5FpIMSRxrDhu6NjIHNlcnZlciAoS2V5VmF1bHQgdOG6oW0gYuG6rW4pIOKAlCBnaeG7ryBrZXksIMSRYW5nIHRo4butIGzhuqFpIHNhdSA4cy4gQ2jhu4kgZMO5bmcgxJHGsOG7o2Mga2hpIHNlcnZlciB4w6FjIHRo4buxYyBo4bujcCBs4buHLicpOwogICAgICAgICAgICBzZXRUaW1lb3V0KHN0YXJ0dXAsIDhlMyk7CiAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgIH0KICAgICAgICAgIGlmIChyICYmIHIuX2h0dHBTdGF0dXMgPT09IDQwNCkgewogICAgICAgICAgICBfZW50ZXJCYW5Nb2RlKCdUaGnhur90IGLhu4svSVAgxJHDoyBi4buLIGFkbWluIGtob8OhLicpOwogICAgICAgICAgICByZXR1cm47CiAgICAgICAgICB9CiAgICAgICAgICBsb2NhbFN0b3JhZ2UucmVtb3ZlSXRlbShMU19LRVkpOwogICAgICAgICAgYnVpbGRMb2NrU2NyZWVuKHIubWVzc2FnZSB8fCAnS2V5IGtow7RuZyBjw7JuIGjhu6NwIGzhu4chJyk7CiAgICAgICAgfQogICAgICB9IGNhdGNoIChuZXRFcnIpIHsKICAgICAgICBhZGRMb2coJ+KaoO+4jyBDaMawYSBr4bq/dCBu4buRaSDEkcaw4bujYyBzZXJ2ZXIgKG3huqFuZyB54bq/dSkg4oCUIMSRYW5nIHRo4butIGzhuqFpLCBjaMawYSBj4bqlcCBjaOG7qWMgbsSDbmcuJywgJ3dhcm4nKTsKICAgICAgICBidWlsZExvY2tTY3JlZW4oJ+KaoO+4jyBN4bqhbmcgeeG6v3UvY2jGsGEga+G6v3QgbuG7kWkgxJHGsOG7o2Mgc2VydmVyIOKAlCDEkWFuZyB04buxIHRo4butIGzhuqFpLiBDaOG7iSBob+G6oXQgxJHhu5luZyBraGkgc2VydmVyIHjDoWMgdGjhu7FjIGtleSBo4bujcCBs4buHLicpOwogICAgICAgIHNldFRpbWVvdXQoc3RhcnR1cCwgOGUzKTsKICAgICAgICByZXR1cm47CiAgICAgIH0KICAgIH0gZWxzZSB7CiAgICAgIGJ1aWxkTG9ja1NjcmVlbigpOwogICAgfQogICAgc2V0SW50ZXJ2YWwoYXN5bmMgKCkgPT4gewogICAgICBpZiAoIUNVUlJFTlRfS0VZKSByZXR1cm47CiAgICAgIHRyeSB7CiAgICAgICAgY29uc3QgY3VycmVudE9sbSA9IGdldE9sbVVzZXJuYW1lKCk7CiAgICAgICAgY29uc3QgciA9IGF3YWl0IGdtUG9zdCgnL3ZlcmlmeScsIHsKICAgICAgICAgIGtleTogQ1VSUkVOVF9LRVksCiAgICAgICAgICBod2lkOiBnZXRIV0lEKCksCiAgICAgICAgICBvbG1fdXNlcjogY3VycmVudE9sbQogICAgICAgIH0pOwogICAgICAgIGlmIChyICYmIHIucmV2b2tlZCkgewogICAgICAgICAgX3B1cmdlQ2xpZW50U3RhdGUoKTsKICAgICAgICAgIF9lbnRlckJhbk1vZGUoJ1NlcnZlciB0aHUgaOG7k2kgcXV54buBbjogdGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgIHJldHVybjsKICAgICAgICB9CiAgICAgICAgaWYgKHIgJiYgci5pbmZyYUVycm9yKSByZXR1cm47CiAgICAgICAgaWYgKCEoci5zdWNjZXNzIHx8IHIudmFsaWQpKSB7CiAgICAgICAgICBpZiAociAmJiByLl9odHRwU3RhdHVzID09PSA0MDQpIHsKICAgICAgICAgICAgX2VudGVyQmFuTW9kZSgnVGhp4bq/dCBi4buLL0lQIMSRw6MgYuG7iyBhZG1pbiBraG/DoS4nKTsKICAgICAgICAgICAgcmV0dXJuOwogICAgICAgICAgfQogICAgICAgICAgY29uc3QgcGFuZWxFbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0bC1wYW5lbCcpOwogICAgICAgICAgY29uc3QgZmIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGwtZmxvYXRCdG4nKTsKICAgICAgICAgIGlmIChwYW5lbEVsKSBwYW5lbEVsLnJlbW92ZSgpOwogICAgICAgICAgaWYgKGZiKSBmYi5yZW1vdmUoKTsKICAgICAgICAgIGxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKExTX0tFWSk7CiAgICAgICAgICBDVVJSRU5UX0tFWSA9IG51bGw7CiAgICAgICAgICBfc2VjU2Vzc2lvbiA9IHsKICAgICAgICAgICAgdG9rZW46IG51bGwsCiAgICAgICAgICAgIGV4cDogMCwKICAgICAgICAgICAgZnBIYXNoOiBudWxsLAogICAgICAgICAgICBzZXE6IDEKICAgICAgICAgIH07CiAgICAgICAgICBDVVJSRU5UX0RFVklDRSA9ICcnOwogICAgICAgICAgc2hvd0N1c3RvbU1vZGFsKHsKICAgICAgICAgICAgaWNvbjogJ+KaoO+4jycsCiAgICAgICAgICAgIHRpdGxlOiAnS0VZIMSQw4MgQuG7iiBLSMOTQSEnLAogICAgICAgICAgICBsaW5lczogWyByLm1lc3NhZ2UgfHwgJ0tleSDEkcOjIGLhu4sgdsO0IGhp4buHdSBob8OhIScsICdUb29sIHPhur0gYuG7iyBraMOzYSBuZ2F5IGzhuq1wIHThu6ljIScgXSwKICAgICAgICAgICAgb25PazogKCkgPT4gYnVpbGRMb2NrU2NyZWVuKHIubWVzc2FnZSB8fCAnS2V5IMSRw6MgYuG7iyB2w7QgaGnhu4d1IGhvw6EhJykKICAgICAgICAgIH0pOwogICAgICAgIH0gZWxzZSB7CiAgICAgICAgICBjb25zdCBzZXJ2ZXJPbG0gPSByLm9sbV91c2VyIHx8IHIub2xtX2FjY291bnQgfHwgJyc7CiAgICAgICAgICBpZiAoc2VydmVyT2xtICYmIGN1cnJlbnRPbG0gJiYgY3VycmVudE9sbSAhPT0gJ0tob25nWGFjRGluaCcpIHsKICAgICAgICAgICAgaWYgKHNlcnZlck9sbS50b0xvd2VyQ2FzZSgpICE9PSBjdXJyZW50T2xtLnRvTG93ZXJDYXNlKCkpIHsKICAgICAgICAgICAgICBoYW5kbGVPbG1NaXNtYXRjaChzZXJ2ZXJPbG0sIGN1cnJlbnRPbG0pOwogICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAgfQogICAgICAgICAgfQogICAgICAgIH0KICAgICAgfSBjYXRjaCAoXykge30KICAgIH0sIDUgKiA2MCAqIDFlMyk7CiAgfQogIGlmIChkb2N1bWVudC5yZWFkeVN0YXRlID09PSAnbG9hZGluZycpIHsKICAgIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ0RPTUNvbnRlbnRMb2FkZWQnLCBzdGFydHVwKTsKICB9IGVsc2UgewogICAgc3RhcnR1cCgpOwogIH0KfSkoKTsK';
const CONNECTOR_MODULE_VERSION = parseInt(process.env.CONNECTOR_MODULE_VERSION || '42', 10);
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
      "salt: enc.encode('godmode-v4-salt'),\n$1iterations: 1e5,"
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
    // [v41] GATE FIX (KeyVault OLM_user.js / index.js): connector chạy TRẺ sau khi unlock key.
    // Tự replay các request tài nguyên câu hỏi; quét buffer parent/iframe; giữ drain 10 phút;
    // chấp nhận nhiều định dạng dữ liệu câu hỏi (data.data.questions / data.answers / data.items).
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
    // [v42] GIU CHE DO user chon (Kiem Tra / Luyen Tap / Video Quiz), khong reset ve practice.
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
    // [v42] Thong bao: CHI an khi bam "Da hieu"; khong dong khi cham nen; ts da luu localStorage nen khong lap lai.
    out = out.replace(/overlay\.addEventListener\('click',[\s\S]*?overlay\.remove\(\);\s*\}\s*\}\);/, "// [v42] chi dong khi bam nut Da hieu; khong dong khi cham nen.");
    // [v42] Phong to giao dien thong bao
    out = out.replace(".tl-ann-card{width:380px;max-width:94vw;border-radius:22px;padding:26px 24px 22px;", ".tl-ann-card{width:440px;max-width:94vw;border-radius:26px;padding:36px 32px 30px;");
    out = out.replace(".tl-ann-icon{font-size:40px;line-height:1;margin-bottom:12px;text-align:center}", ".tl-ann-icon{font-size:56px;line-height:1;margin-bottom:16px;text-align:center}");
    out = out.replace(".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:15px;letter-spacing:.4px;text-align:center;margin-bottom:12px}", ".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:19px;letter-spacing:.4px;text-align:center;margin-bottom:16px}");
    out = out.replace(".tl-ann-msg{font-size:13.5px;line-height:1.7;color:rgba(255,255,255,.92);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:46vh;overflow:auto}", ".tl-ann-msg{font-size:15.5px;line-height:1.75;color:rgba(255,255,255,.94);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:58vh;overflow:auto}");
    out = out.replace(".tl-ann-btn{border:none;border-radius:12px;padding:10px 30px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:12px;color:#0b1220;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35)}", ".tl-ann-btn{border:none;border-radius:14px;padding:14px 44px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:14px;color:#0b1220;cursor:pointer;box-shadow:0 10px 28px rgba(0,0,0,.4)}");
    // [v42] Poll thong bao moi 25s (ke ca chua co key premium) qua /ping kem announce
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
    // [v44] Sua nhan nut: CHUAN BI8I / CHO PREMIUM -> CHUAN BI / CHI PREMIUM
    out = out.replace("fireBtn.innerHTML = '🔒 CHUẨN BỊ8I ' + _v + ' ĐIỂM (CHỎ PREMIUM)';",
                      "fireBtn.innerHTML = '🔒 CHUẨN BỊ ' + _v + ' ĐIỂM (CHỈ PREMIUM)';");
    out = out.replace("if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ8I ' + _v + ' ĐIỂM';",
                      "if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ ' + _v + ' ĐIỂM';");

    // [v44] Dong bo Premium <-> Thuong tu dong: badge + nhan nut + log + heartbeat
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

    // [v44] Poll /verify moi 60s de tu dong doi Premium <-> Thuong; gan hook dong bo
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

    // [v44] Verify lang khi doi tai khoan OLM cung dong bo loai key
    var __oldSilent = '          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n        }).catch(() => {});';
    var __newSilent = '          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n          try { if (window && window.__tlSyncKeyTier) window.__tlSyncKeyTier(r); } catch (_) {}\n        }).catch(() => {});';
    if (out.indexOf(__oldSilent) !== -1) out = out.replace(__oldSilent, __newSilent);
  } catch (_) {}
  try {
    // [v9.5.2] Anti devtools/menu phím tắt chạy ĐỒNG NHẤT mobile + desktop (không cần bật "Trang cho máy tính"):
    // chặn F12 / Ctrl+Shift+I/J/C / Ctrl+U, menu chuột, phát hiện devtools dock + debugger timing.
    // Cố định qua env.devtools lên server (hookEnvBlock).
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
    // [v45] env.devtools lay them co dinh tu guard khi gui attest/heartbeat len server
    out = out.replace(
      "        if (performance.now() - t0 > 80) env.devtools = true;\n      } catch (_) {}",
      "        if (performance.now() - t0 > 80) env.devtools = true;\n        try { env.devtools = env.devtools || !!window.__tlDevtoolsOpen; } catch (_) {}\n      } catch (_) {}"
    );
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
function buildKvPayloadSrc(req) {
  const origin = req.protocol + '://' + req.get('host');
  const connSrc = renderConnectorSrc(req);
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
  const suspicious = !!(env.xhrHooked || env.fetchHooked || env.gmLeak || env.devtools);
  if (!suspicious) return false;
  const hwid = req.body && req.body.hwid;
  if (realMobileReq(req, hwid)) {
    adminLog('hook-soft-mobile', { ip: getClientIp(req), hwid: hwid, env: env, note: 'mobile that -> chi log' });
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
// [v43] anti-hook tang cuong: chan request gia/desktop/VM/payload sua tay o core routes;
// may that Android/iOS (realMobileReq / reqBypass) van di qua binh thuong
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
// [v43] mac dinh BAT toan bo bao mat; dat env XXX=false de tat khi can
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
const LOOKUP_CACHE_TTL = 45e3;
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
  { key: 'gd-kpl',    label: 'Kinh tế Pháp luật (Giáo dục kinh tế và pháp luật)',       words: ['kinh doanh', 'phap luat', 'pháp luật', 'kinh te', 'giao duc kinh te', 'co hoi kinh doanh', 'y tuong kinh doanh', 'nang luc can thiet cua nguoi kinh doanh', 'nang luc nguoi kinh doanh', 'khoi nghiep'] },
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
const lockedScripts = new Map;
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
      timeout: 4e3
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
        seedGdKplBank();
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
    else bankFileSave();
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
      seedGdKplBank();
      scheduleBankSave();
    }
    BANK_FILE_OK = true;
  } catch (_) { BANK_FILE_OK = false; }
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
    kvLoadPromise = kvLoadState().then(() => {
      kvLoaded = true;
    });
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
// [v9.5.2] Parity bảo mật đồng nhất mobile/desktop:
//  - trustedCarrierMobile: chỉ mạng nhà mạng thật (carrier/mobile, không VPN/không DC) mới được miễn kiểm tra mạng;
//    điện thoại bật VPN/proxy/datacenter vẫn bị chặn y như desktop, không còn miễn chỉ vì UA chứa "mobile".
//  - guardProxyInfo: tra cứu IP cho middleware/route; bỏ qua loopback/allow-list; không ném lỗi ra ngoài.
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
  if (by === 'auto') {
    if (SMART_BAN && isRealMobileDevice(ip, hwid, recentUaByIp.get(ip) || '')) {
      adminLog('ban-skip-real-device', {
        ip: ip,
        hwid: hwid,
        reason: reason,
        device: deviceName || '',
        note: 'SMART_BAN: thiet bi di dong that, KHONG auto-ban'
      });
      return;
    }
    if (!SMART_BAN && SAFE_MODE) {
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
  if (/^\d{1,3}([.:]\d{1,2})?$/.test(t)) return t;
  // [random-time v9.4] client không gửi thời gian tùy chỉnh -> random 10–30 phút + 0–59 giây (vd 15.15)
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
app.use(async (req, res, next) => {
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
    // [v9.5.2] chỉ mạng carrier thật được miễn; mobile dùng VPN/DC vẫn chặn như desktop.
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
      const r0 = https.get('https://ipwho.is/' + encodeURIComponent(ip) + '?fields=success,type,country,connection,security', { agent: geoKeepAgent, timeout: 3500 }, r3 => {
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
        timeout: 3e3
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
      timeout: 4e3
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
function deriveKey(sessionToken) {
  return crypto.pbkdf2Sync(String(sessionToken || '') + '|' + SECRET, 'godmode-v4-salt', 100000, 32, 'sha256');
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
  try {
    const rawBuf = Buffer.from(base64Str, 'base64');
    const rawStr = rawBuf.toString('latin1');
    let decrypted = '';
    for (let i = 0; i < rawStr.length; i++) {
      decrypted += String.fromCharCode(rawStr.charCodeAt(i) ^ SECRET_KEY.charCodeAt(i % SECRET_KEY.length));
    }
    return Buffer.from(Uint8Array.from(decrypted, c => c.charCodeAt(0))).toString('utf-8');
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
    correctNodes.each((_, el) => answers.push($(el).text().replace('||', '').trim()));
    return answers;
  }
  const fillInNodes = $('input[data-accept]');
  if (fillInNodes.length > 0) {
    fillInNodes.each((_, el) => answers.push($(el).attr('data-accept')));
    return answers;
  }
  let isMatching = false;
  $('li').each((_, li) => {
    const text = $(li).text().trim();
    if (text.includes('||')) {
      isMatching = true;
      answers.push(text.split('||').map(s => s.trim()).filter(s => s).join(' ➔ '));
    }
  });
  if (isMatching) return answers;
  return [ 'Không tự động trích xuất được.' ];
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
    for (const k of [ 'data', 'content', 'answer_file', 'file', 'payload', 'ans', 'answers', 'result', 'body' ]) {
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
  const LETTERS = [ 'A', 'B', 'C', 'D', 'E', 'F', 'G' ];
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
  const userSecs = parseInt(userSecsStr.substring(0, 2));
  let calcSeconds = userMins * 60 + userSecs;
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
  // [v44] /verify (poll loai key) va /fire (nut 10 diem) hoi KeyVault moi nhat,
  // khong dung cache 120s de Premium <-> Thuong doi ngay; route khac van cache.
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
// [v43] key het han: ho tro ISO string va epoch (giay / mili giay)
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
function _proxyVerifyRaw(key, hwid, olmUser, meta) {
  return new Promise(resolve => {
    const postData = JSON.stringify(Object.assign({
      key: key,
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
    const req = https.request(opts, res => {
      let raw = '';
      res.on('data', c => raw += c);
      res.on('end', () => {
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
      });
    });
    req.on('error', e => resolve({
      success: false,
      infraError: true,
      message: 'Lỗi kết nối KeyVault: ' + e.message
    }));
    req.on('timeout', () => {
      req.destroy();
      resolve({
        success: false,
        infraError: true,
        message: 'KeyVault timeout (server đang ngủ — thử lại)'
      });
    });
    req.write(postData);
    req.end();
  });
}
const kvBlockedIps = new Set();
let kvIpsCacheUntil = 0;
function kvPostJson(path, payload, cb) {
  try {
    const body = JSON.stringify(payload || {});
    const r = https.request({ hostname: 'keyvault-vn.onrender.com', port: 443, path: path, method: 'POST', agent: kvKeepAgent, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }, timeout: 4e3 }, function (res) {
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
setInterval(kvSyncBannedIps, 60e3);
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
// [v9.5 SECURITY] /loader-key.json ĐÃ BỊ GỠ VĨNH VIỄN: bản cũ công bố raw AES key cho mọi người
// (chỉ cần mở URL là lấy được khóa -> giải mã offline toàn bộ bundle). Giờ chỉ trả 404 generic.
app.get('/loader-key.json', (req, res) => {
  try { adminLog('legacy-loader-key-probe', { ip: getClientIp(req), ua: String(req.headers['user-agent'] || '').slice(0, 80) }); } catch (_) {}
  res.status(404).json({ ok: false, error: 'Not found' });
});
// [v9.5 SECURITY] Giao thân payload đã giải mã SERVER-SIDE (AES-256-GCM). Khóa không bao giờ rời RAM server.
// Bộ lọc giống các endpoint code khác: ban, rate-limit, UA bot/desktop, IP datacenter/proxy.
// [v9.6] Cong giao seal/khoa AES: chi ban loader Violentmonkey (fetch JSON + token X-TL-Loader) moi nhan;
// trinh duyet mo thang link (navigation / Accept text/html / thieu token) -> 404 generic, khong lo du lieu.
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
  res.json({ ok: true, v: 'a256gcm', seal: { iv: LOADER_SEAL.iv, d: LOADER_SEAL.d } });
}
// [v10.1] Route khóa phiên: sau khi qua đủ bộ lọc (ban/rate-limit/bad-UA/DC-VPN), trả envelope AES-GCM.
// Không trả khóa plaintext (`k`) nữa; salt/iv ngẫu nhiên mỗi request, mobile và PC giải bằng WebCrypto. Các gate giữ nguyên code cũ.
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
  try { adminLog('loader-session-key-served', { ip: ip }); } catch (_) {}
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // [v10.1] Trả envelope AES-GCM (PBKDF2 salt/iv ngẫu nhiên mỗi request); không còn trường `k` lộ plaintext trong Network.
  res.json({ ok: true, v: 'v10.1-ke', enc: wrapLoaderKey(), t: Date.now() });
}
app.get('/loader.payload.js', serveLoaderPayload);
app.get(API_PREFIX + '/loader.payload.js', serveLoaderPayload);
app.get('/loader.session-key.json', serveLoaderSessionKey);
app.get(API_PREFIX + '/loader.session-key.json', serveLoaderSessionKey);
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
  try {
    const src = renderConnectorSrc(req);
    const bootChk = compileCheckJs(src, 'bootstrap-served');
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
app.post(API_PREFIX + '/verify', async (req, res) => {
  const ip = getClientIp(req);
  if (guardBanned(req, res, ip, req.body && req.body.hwid || null, 'verify')) return;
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
  if (result && typeof result === 'object') result.announce = getAnnouncePayload();
  res.json(result);
});
app.post(API_PREFIX + '/attest', async (req, res) => {
  const ip = getClientIp(req);
  const {key: key, hwid: hwid, fp: fp, device: device} = req.body || {};
  const olmUserA = safeStr(req.body && req.body.olm_user || '', LIMITS.user);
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
  if (hwid) trackDevice(hwid, { olm_user: normOlm(olmUserA), ip: ip });
  kvReportDevice({ key: key, hwid: hwid, name: v.deviceName, os: (device && device.os) || '', model: (device && device.model) || '', ip: ip, ua: String(req.headers['user-agent'] || ''), olm_user: olmUserA, route: 'attest' });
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
  resp.connector = buildConnectorPayload(token);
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
  if (!reqBypass(req, req.body && req.body.hwid) && !rateLimit('ip:' + ip + '|' + (req.body && req.body.hwid || ''), 30, 6e4)) return res.status(429).json({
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
    hwid: hwid,
    device: deviceNameOf(hwid),
    ip: ip,
    questions: questions.length,
    subject: (req.body && req.body.meta && req.body.meta.subject_name) || '',
    exercise: (req.body && req.body.meta && req.body.meta.exercise_title) || '',
    type: kv.type || ''
  });
  try {
  const processed = questions.slice(0, LIMITS.questions).map((item, index) => {
    const rawContent = item && (item.content || item.json_content) || '';
    const safeRaw = typeof rawContent === 'string' ? rawContent.slice(0, LIMITS.itemText) : '';
    const htmlDecrypted = safeRaw ? decryptOLM(safeRaw) : null;
    const answers = htmlDecrypted ? extractAnswers(htmlDecrypted) : [ 'Lỗi giải mã' ];
    const stem = extractQuestionStem(item, htmlDecrypted);
    return {
      index: index + 1,
      id: item ? safeStr(item.id, 80) : null,
      title: item ? safeStr(item.title, 200) || stem || `Câu ${index + 1}` : stem || `Câu ${index + 1}`,
      stem: stem,
      answers: answers
    };
  });
  if (req._sess) req._sess.fireReady = true;
  try {
    const _bmeta = (req.body && req.body.meta) || {};
    if (req.body && req.body.olm_user && !_bmeta.olm_user) _bmeta.olm_user = req.body.olm_user;
    bankUpsert(_bmeta, processed, key, (req.body && req.body.olm_user) || '');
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
  if (!kv.success) return res.status(401).json({ success: false, message: kv.message || 'Invalid key' });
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
  res.json(rotateSession(req, {
    success: true,
    source: 'ansfile',
    count: items.length,
    questions: items,
    items: items,
    sections: sectionCountsOf(decoded),
    decoded_sections: sectionCountsOf(decoded)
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
  if (!safeSession.raw_questions.length) return res.status(400).json({
    success: false,
    message: 'Không dựng được câu hỏi từ đáp án kho.'
  });
  const kv = (kvFire && kvFire.success) ? kvFire : await proxyVerify(key, hwid, null, { fresh: true, route: 'fire' }); // [v44]
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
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
    const summary = buildFireSummary(safeSession.raw_questions, safeMode);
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
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) return res.status(401).json({ success: false, message: kv.message || 'Invalid key' });
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'lookup');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'lookup')) return;
  const c = safeStr(cate, 80);
  const cw = safeStr(courseware, 80);
  const subj = safeStr(subject, 120);
  const exTitle = safeStr(exercise_title, 300);
  const _lkKey = [c, subj, cw, exTitle].join('|');
  const _lkHit = _lookupCache.get(_lkKey);
  if (_lkHit && _lkHit.exp > Date.now()) return res.json(rotateSession(req, Object.assign({}, _lkHit.body)));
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
    return res.json(rotateSession(req, Object.assign({}, _emptyBody)));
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
  }
  if (targetEx) { targetEx.hits = numHits(targetEx.hits) + 1; targetEx.last_lookup_at = Date.now(); }
  const scopedSource = (targetEx && targetEx.items && targetEx.items.length) ? targetEx.items : (entry.items || []);
  adminLog('bank-lookup', { ip: ip, hwid: hwid, cate: c, subject: subj, exercise: exTitle, matched: !!targetEx, matchedTitle: targetEx ? (targetEx.title || '') : '', count: scopedSource.length });
  const items = scopedSource.map((it, i) => ({ index: i + 1, qid: it.qid, title: it.title, stem: it.stem || '', answers: it.answers || [] }));
  const exercises = (entry.exercises || []).map(ex => ({
    key: ex.key,
    title: ex.title || '',
    cate: ex.cate || null,
    courseware: ex.courseware || null,
    count: ex.count || (ex.items || []).length,
    hits: ex.hits || 0,
    items: (ex.items || []).map((it, i) => ({ index: i + 1, qid: it.qid, title: it.title, stem: it.stem || '', answers: it.answers || [] }))
  }));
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
  res.json(rotateSession(req, Object.assign({}, body)));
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
  const kv = await proxyVerify(key, hwid);
  if (!kv.success) return res.status(401).json({
    success: false,
    message: kv.message || 'Invalid key'
  });
  if (kvExpired(kv)) return rejectExpired(req, res, kv, 'code');
  if (keyBlocked(req, res, key, ip, hwid, deviceNameOf(hwid), 'code')) return;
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
  const olmUserH = safeStr(req.body && req.body.olm_user || '', LIMITS.user);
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
  if (hwid) trackDevice(hwid, { olm_user: normOlm(olmUserH), ip: ip });
  try { kvReportDevice({ hwid: hwid, olm_user: olmUserH, ip: ip, route: 'heartbeat' }); } catch (_) {}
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
  if (ccv < CONNECTOR_MODULE_VERSION) {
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
app.post(API_PREFIX + '/admin-detect', (req, res) => {
  const ip = getClientIp(req);
  if (!rateLimit('admd:' + ip, 12, 6e4)) return res.status(429).json({ ok: false });
  const hwid = safeStr(req.body && req.body.hwid || '', LIMITS.hwid);
  const olm_user = safeStr(req.body && req.body.olm_user || '', LIMITS.user);
  const admin = safeStr(req.body && req.body.admin || '', LIMITS.reason);
  adminLog('admin-detect', { ip: ip, hwid: hwid, olm_user: olm_user, admin: admin, success: true });
  try { kvReportDevice({ hwid: hwid, olm_user: olm_user, ip: ip, route: 'admin-detect', admin: admin }); } catch (_) {}
  res.json({ ok: true, t: Date.now() });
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
  // [v47] chong go lenh console/devtools tren trang admin: dem goi console + phat hien dock, bao ve server qua console-report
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
// [v47] Bao ve trang admin: JS bao ve client (devtools trap + console noise) bao cao ve server de log/chan.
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
<a href="${ADMIN_PATH}/locked" style="color:#ffc107;text-decoration:none;font-size:12px;border:1px solid rgba(255,193,7,.4);padding:6px 12px;border-radius:6px">🔒 TAB KHOÁ SCRIPT LẠ (${lockActive})</a><a class="logout" href="${ADMIN_PATH}/logout">🚪 Đăng xuất</a></div></div>\n${msg ? `<div class="msg ${msg.includes('thành công') || msg.includes('OK') || msg.includes('✅') ? 'ok' : 'warn'}">${_esc(msg)}</div>` : ''}\n<div class="cards">\n<div class="card"><div class="lbl">Trạng thái server</div><div class="val ok">● ĐANG CHẠY</div></div>\n<div class="card"><div class="lbl">Uptime</div><div class="val">${uptStr}</div></div>\n<div class="card"><div class="lbl">Ẩn API Prefix</div><div class="val">${_esc(API_PREFIX)}</div></div>\n<div class="card"><div class="lbl">Auto-ban</div><div class="val ${AUTO_BAN ? 'ok' : 'bad'}">${AUTO_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Chặn kèo script VM (chỉ VM/proxy/desktop)</div><div class="val ${BLOCK_VM_SCRIPT ? 'warn' : 'ok'}">${BLOCK_VM_SCRIPT ? '🛑 Chặn VM/proxy (mobile vẫn OK)' : '✅ Bình thường'}</div></div>\n<div class="card"><div class="lbl">Tài khoản OLM bị ban</div><div class="val" style="color:#ef4444">${olmBans.size}</div></div>\n<div class="card"><div class="lbl">HARD_DC_BAN (proxy/VM gọi API→ban)</div><div class="val ${HARD_DC_BAN ? 'ok' : 'bad'}">${HARD_DC_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">SAFE_MODE (chống ban nhầm — auto-ban chỉ log)</div><div class="val ${SAFE_MODE ? 'ok' : 'bad'}">${SAFE_MODE ? 'BẬT (an toàn)' : 'TẮT (nguy cơ ban nhầm)'}</div></div>\n<div class="card"><div class="lbl">SMART_BAN heuristic (máy ảo/proxy)</div><div class="val ${SMART_BAN ? 'ok' : 'bad'}">${SMART_BAN ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Ban thủ công (vĩnh viễn)</div><div class="val" style="color:#ef4444">Chỉ admin gỡ</div></div>\n<div class="card"><div class="lbl">Thiết bị thật đã nhận diện</div><div class="val" style="color:#4facfe">${realDevices.size} máy</div></div>\n<div class="card"><div class="lbl">DUMPER_GUARD (phát hiện dump→ban key)</div><div class="val ${DUMPER_GUARD ? 'ok' : 'bad'}">${DUMPER_GUARD ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Key đã khoá (revoke)</div><div class="val bad">${BANNED_KEYS.size} key</div></div>
<div class="card"><div class="lbl">Thiết bị khoá toàn diện (mọi IP)</div><div class="val bad">${permaDevices.size} máy</div></div>
<div class="card"><div class="lbl">Thông báo xuống script</div><div class="val ${ANNOUNCE.enabled && ANNOUNCE.message ? 'ok' : ''}">${ANNOUNCE.enabled && ANNOUNCE.message ? 'BẬT (' + _esc(ANNOUNCE.level) + ')' : 'TẮT'}</div></div>\n${SECRET === DEFAULT_SECRET ? '<div class="card" style="grid-column:1/-1;border-color:#ef4444"><div class="lbl" style="color:#ef4444">⚠️ SECRET MẶC ĐỊNH ĐÃ RÒ RỈ — đặt env GODMODE_SECRET NGAY</div></div>' : ''}\n<div class="card"><div class="lbl">Chỉ Android/iOS</div><div class="val ${MOBILE_ONLY ? 'ok' : 'bad'}">${MOBILE_ONLY ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Đang bị khoá</div><div class="val bad">${banned.size} IP/thiết bị</div></div>\n<div class="card"><div class="lbl">Thiết bị đã kết nối</div><div class="val">${devices.size}</div></div>\n<div class="card"><div class="lbl">Lưu trữ ban vĩnh viễn</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (bền vững)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>
<div class="card"><div class="lbl">Lưu trữ log hoạt động</div><div class="val ${KV_ENABLED ? 'ok' : 'bad'}">${KV_ENABLED ? 'KV (không mất khi restart)' : 'CHỈ bộ nhớ (mất khi restart)'}</div></div>\n<div class="card"><div class="lbl">Khoá script lạ (mở được)</div><div class="val ${lockActive ? 'bad' : 'ok'}"><a href="${ADMIN_PATH}/locked" style="color:inherit;text-decoration:none">${lockActive} đang khoá</a></div></div>\n<div class="card"><div class="lbl">🛡 Bảo mật AES (AES-256-GCM)</div><div class="val ${__shOn === __shTotal ? 'ok' : 'bad'}">${__shOn}/${__shTotal} ONLINE</div></div>
<div class="card"><div class="lbl">Chữ ký request (anti-fake)</div><div class="val ${secInfo.reqSign ? 'ok' : 'bad'}">${secInfo.reqSign ? 'BẬT' : 'TẮT'}</div></div>\n<div class="card"><div class="lbl">Anti-share key</div><div class="val ${secInfo.antiShare ? 'ok' : 'bad'}">${secInfo.antiShare ? 'BẬT' : 'TẮT'} • ${secInfo.shareCount} phát hiện</div></div>\n<div class="card"><div class="lbl">Tấn công fake/fire</div><div class="val ${secInfo.fakeCount + secInfo.fireCount ? 'bad' : 'ok'}">${secInfo.fakeCount} fake • ${secInfo.fireCount} fire</div></div>\n</div>\n\n<div class="panel">\n<h2>🎛 BẬT / TẮT BẢO MẬT</h2>\n<div class="toggle-row">\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="autoBan"><button class="${AUTO_BAN ? 'warn' : ''}">${AUTO_BAN ? '⛔ TẮT auto-ban' : '✅ BẬT auto-ban'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="mobileOnly"><button class="${MOBILE_ONLY ? 'warn' : ''}">${MOBILE_ONLY ? '📴 TẮT chỉ-mobile' : '📱 BẬT chỉ-mobile'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="banDesktop"><button class="${BAN_DESKTOP ? 'warn' : ''}">${BAN_DESKTOP ? '💻 TẮT ban desktop' : '💻 BẬT ban desktop'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="blockVmScript"><button class="${BLOCK_VM_SCRIPT ? 'warn' : ''}" style="${BLOCK_VM_SCRIPT ? 'background:linear-gradient(135deg,#f59e0b,#eab308)' : ''}">${BLOCK_VM_SCRIPT ? '🛑 ĐANG chặn VM/proxy (Android/iOS vẫn OK) — bấm để TẮT' : '🔓 BẬT chặn kèo script VM (chỉ chặn VM/proxy/desktop)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="hardDcBan"><button class="${HARD_DC_BAN ? 'warn' : ''}">${HARD_DC_BAN ? '🌐 TẮT HARD_DC_BAN' : '🌐 BẬT HARD_DC_BAN (proxy/VM→ban)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="safeMode"><button class="${SAFE_MODE ? '' : 'warn'}">${SAFE_MODE ? '🛡️ TẮT SAFE_MODE (cho phép ban cứng)' : '🛡️ BẬT SAFE_MODE (chống ban nhầm)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="smartBan"><button class="${SMART_BAN ? '' : 'warn'}">${SMART_BAN ? '🧠 TẮT SMART_BAN' : '🧠 BẬT SMART_BAN (chỉ ban máy ảo/proxy)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline"><input type="hidden" name="flag" value="dumperGuard"><button class="${DUMPER_GUARD ? 'warn' : ''}">${DUMPER_GUARD ? '🕵️ TẮT DUMPER_GUARD' : '🕵️ BẬT DUMPER_GUARD (dump→ban key)'}</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="bankey"><input name="key" placeholder="KEY cần khoá (revoke)" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#ef4444,#b91c1c)">🔨 Khoá key</button></form>\n<form method="POST" action="${ADMIN_PATH}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="unbankey"><input name="key" placeholder="KEY cần mở khoá" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#22c55e,#15803d)">🔓 Mở khoá key</button></form>\n<div class="panel" style="margin-top:16px;border-color:rgba(239,68,68,.4)">\n<h2 style="color:#ef4444">🚫 BAN TÀI KHOẢN OLM (phút / ngày / tháng / vĩnh viễn)</h2>\n<form method="POST" action="${ADMIN_PATH}/olm-ban" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;margin-bottom:14px">\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Tài khoản OLM (email/username)</label>\n<input name="olm_user" required placeholder="vd: user@olm.vn" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:200px;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Thời gian</label>\n<input name="value" type="number" min="1" value="1" style="width:70px;padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px"></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Đơn vị</label>\n<select name="unit" style="padding:7px 8px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;font-size:12px">\n<option value="minute">Phút</option>\n<option value="day" selected>Ngày</option>\n<option value="month">Tháng</option>\n<option value="permanent">Vĩnh viễn</option>\n</select></div>\n<div><label style="display:block;font-size:10px;color:#8b949e;margin-bottom:4px">Lý do</label>\n<input name="reason" placeholder="Vi phạm điều khoản" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:180px;font-size:12px"></div>\n<button type="submit" style="background:linear-gradient(135deg,#ef4444,#b91c1c);padding:8px 18px">🚫 BAN</button>\n</form>\n<div style="font-size:10px;color:#8b949e;margin-bottom:8px">💡 Khi BAN: script trên server tự check — người dùng đăng nhập tài khoản OLM bị ban sẽ thấy thông báo <b style="color:#fca5a5">TÀI KHOẢN OLM ĐÃ BỊ CẤM</b> full-screen. Ban hết hạn tự gỡ. Chọn "Vĩnh viễn" = không hết hạn.</div>\n<table><thead><tr><th>Tài khoản OLM</th><th>Thời gian còn lại</th><th>Lý do</th><th>Thời gian ban</th><th>Thao tác</th></tr></thead>\n<tbody id="olm-ban-tbody"><tr><td colspan="5" class="empty">Đang tải...</td></tr></tbody></table>\n</div>\n<script>\nfunction _escOl(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}\nfunction _unbanOl(olm){\n  var fd=new URLSearchParams(); fd.append('olm_user', olm);\n  fetch('${ADMIN_PATH}/olm-unban',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8'},body:fd.toString()}).then(function(){ _refreshOl(); }).catch(function(){ _refreshOl(); });\n}\ndocument.addEventListener('click',function(e){ var b=e.target&&e.target.closest?e.target.closest('button[data-olm-unban]'):null; if(b){ _unbanOl(decodeURIComponent(b.getAttribute('data-olm-unban')||'')); } });\nfunction _renderOl(d){\n  var tb=document.getElementById('olm-ban-tbody');\n  var list=(d&&d.list)||[];\n  if(!list.length){ tb.innerHTML='<tr><td colspan="5" style="text-align:center;color:#00e676;padding:16px;font-size:12px">✅ Chưa có tài khoản OLM nào bị ban.</td></tr>'; return; }\n  var html='';\n  list.forEach(function(r){\n    html+='<tr style="background:rgba(239,68,68,.05)">';\n    html+='<td style="font-family:monospace;font-size:11px;color:#fca5a5">'+_escOl(r.olm)+'</td>';\n    html+='<td style="font-size:11px;color:#ef4444;font-weight:700">'+(r.permanent?'♾️ VĨNH VIÊN':('⏳ '+_escOl(r.remain)))+'</td>';\n    html+='<td style="font-size:10px;color:#ffc107;max-width:180px">'+_escOl(r.reason||'')+'</td>';\n    html+='<td style="font-size:10px;color:#8b949e;font-family:monospace">'+(r.t?new Date(r.t).toLocaleString('vi-VN'):'')+'</td>';\n    html+='<td><button data-olm-unban="'+encodeURIComponent(r.olm)+'" style="background:linear-gradient(135deg,#00b09b,#96c93d)">🔓 UNBAN</button></td>';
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
  res.send(adminLockedPage());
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
  } else if (flag === 'dumperGuard') {
    DUMPER_GUARD = !DUMPER_GUARD;
    msg = DUMPER_GUARD ? '✅ Đã BẬT DUMPER_GUARD (phát hiện dump → ban key+hwid+ip).' : '⚠️ Đã TẮT DUMPER_GUARD.';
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
    value: flag === 'autoBan' ? AUTO_BAN : flag === 'mobileOnly' ? MOBILE_ONLY : flag === 'banDesktop' ? BAN_DESKTOP : flag === 'blockVmScript' ? BLOCK_VM_SCRIPT : flag === 'hardDcBan' ? HARD_DC_BAN : flag === 'safeMode' ? SAFE_MODE : flag === 'smartBan' ? SMART_BAN : flag === 'dumperGuard' ? DUMPER_GUARD : (req.body && req.body.key) || '',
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
  const list = [ ...lockedScripts.entries() ].slice(0, 200).map(([k, v]) => ({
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
  })).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  res.json({
    locked: list,
    count: lockedScripts.size,
    lockedActive: list.filter(x => x.status === 'locked').length
  });
});
app.post(ADMIN_PATH + '/api/locked/unlock', (req, res) => {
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
      hwid: hwid,
      ip: rec.ip,
      device: rec.device || '',
      ipAdmin: getClientIp(req)
    });
  }
  res.json({
    ok: true,
    unlocked: !!rec
  });
});
app.post(ADMIN_PATH + '/api/locked/lock', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && req.body.hwid || '').trim();
  const reason = String(req.body && req.body.reason || 'admin re-lock').slice(0, 200);
  if (!hwid) return res.json({
    ok: false
  });
  const rec = lockedScripts.get(hwid) || {
    hwid: hwid,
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
    hwid: hwid,
    reason: reason,
    ipAdmin: getClientIp(req)
  });
  res.json({
    ok: true
  });
});
app.post(ADMIN_PATH + '/api/locked/delete', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const hwid = String(req.body && req.body.hwid || '').trim();
  if (hwid) {
    lockedScripts.delete(hwid);
    kvSaveState();
    adminLog('admin', {
      action: 'delete-lock-record',
      hwid: hwid,
      ipAdmin: getClientIp(req)
    });
  }
  res.json({
    ok: true
  });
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
    console.log(`\n🚀 GOD MODE Server v39.0 (server-authoritative slim) running → http://localhost:${PORT}`);
    console.log(`   Ẩn API prefix: ${API_PREFIX}`);
    console.log(`   Admin: ${ADMIN_PATH} (${ADMIN_USER})`);
    if (USING_DEFAULT_LOADER_KEY) console.warn('\x1b[31m[v9.5][CRITICAL] LOADER_AES_KEY đang mặc định (đã lộ trong bản dump cũ) — đặt env LOADER_AES_KEY (hex 64) và mã hoá lại bundle NGAY; từ v9.5 khóa không còn được công bố qua /loader-key.json.\x1b[0m');
    console.log(`   Lưu trữ bền vững (KV): ${KV_ENABLED ? 'CÓ' : 'KHÔNG — đặt env KV_REST_API_URL + KV_REST_API_TOKEN để ban/mật khẩu tồn tại qua restart'}`);
    if (!KV_ENABLED) console.log(`   Kho đáp án (file dự phòng): ${BANK_FILE_OK ? 'ĐANG DÙNG ' + BANK_FILE : 'không ghi được file (' + BANK_FILE + ') — kho chỉ còn trong RAM, sẽ mất khi restart'}`);
    if (SAFE_MODE) console.log('[32m[v13 SAFE_MODE ĐANG BẬT] Auto-ban chỉ log + từ chối, KHÔNG khoá vĩnh viễn — không còn ban nhầm IP thật. Tắt: env SAFE_MODE=false hoặc panel admin.[0m'); else console.log('[33m[v13] CẢNH BÁO: SAFE_MODE đang TẮT — auto-ban sẽ khoá vĩnh viễn, dễ ban nhầm IP nhà mạng di động (CGNAT).[0m');
    if (!HARD_DC_BAN) console.log('[33m[v13] HARD_DC_BAN đang TẮT (kill-switch). Bật trong panel admin nếu muốn chặn cứng IP datacenter.[0m');
    if (SMART_BAN) console.log('[32m[v14 SMART_BAN ĐANG BẬT] Chi ban may ao/emulator/proxy xac nhan; Android/iOS thật không bị auto-ban; ban admin là tuyệt đối, không tự mở.[0m'); else console.log('[33m[v14] SMART_BAN dang TAT — de ban thong minh, bat lai trong panel admin.[0m');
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
