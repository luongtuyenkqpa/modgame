// ==UserScript==
// @name         GOD MODE v10.1 Loader (iOS no-leak, fetch-based)
// @namespace    godmode.v9
// @version      10.3
// @description  v10.3 iOS-first: retry 8 lan + backoff mang yeu; ban thi bi revoked (xoa du lieu client); bridge cuc bo, KHONG gan window.GM_*
// @match        *://*.olm.vn/*
// @match        *://olm.vn/*
// @run-at       document-end
// @grant        none
// ==/UserScript==
;(function(){
  var SERVER_BASE = __ORIGIN__;
  var API_PREFIX = __APREFIX__;
  var BOOT_KEY = __BOOTKEY__;
  function _err(m){ try{ var d=document.createElement('div'); d.style.cssText='position:fixed;top:10px;left:10px;z-index:2147483647;background:#7f1d1d;color:#fff;padding:10px 14px;border-radius:8px;font:12px/1.5 monospace;max-width:85%'; d.textContent='GOD MODE: '+(m||''); (document.documentElement||document.body).appendChild(d); setTimeout(function(){try{d.remove();}catch(_){}},8000); }catch(_){} }
  function _b64dec(b64){ var bin=atob(b64); var bytes=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i); return bytes.buffer; }
  function _gmXhr(d){ d=d||{}; try{ var ctrl=(typeof AbortController!=='undefined')?new AbortController():null; var tmo=setTimeout(function(){if(ctrl)try{ctrl.abort();}catch(_){}}, d.timeout||20000); var opts={method:d.method||'GET',headers:d.headers||{}}; if(ctrl)opts.signal=ctrl.signal; if(d.data!==undefined&&d.data!==null)opts.body=d.data; fetch(d.url,opts).then(function(r){clearTimeout(tmo);return r.text().then(function(t){return{s:r.status,t:t};});}).then(function(o){if(d.onload)d.onload({status:o.s,responseText:o.t,response:o.t,readyState:4});}).catch(function(e){clearTimeout(tmo);if(d.onerror)d.onerror({error:String(e&&e.message||e)});}); }catch(e){ if(d.onerror)d.onerror({error:String(e&&e.message||e)}); } }
  function _gmStyle(css){ try{ var st=document.createElement('style'); st.textContent=css; (document.head||document.documentElement).appendChild(st); }catch(_){} }
  try{}catch(_){}
  var __uw=(typeof unsafeWindow!=='undefined')?unsafeWindow:window;
  function _runConnector(src){ try{ (new Function('GM_xmlhttpRequest','GM_addStyle','unsafeWindow', src)).call(window, _gmXhr, _gmStyle, __uw); }catch(e){ _err('Connector loi: '+(e&&e.message||e)); } }
  async function _boot(){ try{ localStorage.removeItem('_tl_boot_cache_v10'); }catch(_){}
    try{
      var r=null; for(var __t=0;__t<8;__t++){ try{ var __c=(typeof AbortController!=='undefined')?new AbortController():null; var __to=setTimeout(function(){try{__c&&__c.abort();}catch(_){}},18000); try{ r = await fetch(SERVER_BASE + API_PREFIX + '/bootstrap.js', {cache:'no-store',credentials:'omit',mode:'cors',signal:__c?__c.signal:undefined}); }finally{clearTimeout(__to);} if(r.ok) break; }catch(__e){} await new Promise(function(res){setTimeout(res,900*(__t+1));}); } if(!r){  _err('Khong ket noi server sau 8 lan thu (mang yeu/VPN, F5 lai).'); return; }
      if(!r.ok){ if(r.status===403){ try{ var rj=await r.json(); if(rj&&rj.revoked){ try{var ks=['_tl_conn_key','_tl_conn_type','_tl_conn_exp','_tl_hwid','_tl_boot_cache_v10','_tl_poisoned','_tl_remote_locked'];for(var i=0;i<ks.length;i++){try{localStorage.removeItem(ks[i]);}catch(_){}} }catch(_){} try{['tl-panel','tl-floatBtn','tl-conn-overlay'].forEach(function(id){var e=document.getElementById(id);if(e)e.remove();});}catch(_){} _err('REVOKED: thiet bi/IP bi admin khoa. Lien he admin de mo khoa.'); return; } }catch(_){} } if(r.status===404){ _err('Server dang bao tri / script tam khoa (admin da chan keo script).'); } else { _err('Khong keo duoc bootstrap (HTTP '+r.status+')'); } return; }
      var j = await r.json();
      if(j&&j.revoked){ try{var ks=['_tl_conn_key','_tl_conn_type','_tl_conn_exp','_tl_hwid'];for(var i=0;i<ks.length;i++){try{localStorage.removeItem(ks[i]);}catch(_){}}}catch(_){} _err('REVOKED: thiet bi/IP bi admin khoa (revoked).'); return; }
      if(!j||!j.ok||!j.payload){ _err('Bootstrap khong hop le.'); return; }
      var enc = new TextEncoder();
      var keyMat = await crypto.subtle.importKey('raw', enc.encode(BOOT_KEY), 'PBKDF2', false, ['deriveKey']);
      var aesKey = await crypto.subtle.deriveKey({name:'PBKDF2', salt: enc.encode('tl-bootstrap-v8-salt'), iterations: 1000, hash:'SHA-256'}, keyMat, {name:'AES-GCM', length:256}, false, ['decrypt']);
      var iv = _b64dec(j.payload.iv);
      var data = _b64dec(j.payload.data);
      var plain = await crypto.subtle.decrypt({name:'AES-GCM', iv: iv}, aesKey, data);
      var src = new TextDecoder('utf-8').decode(plain); 
      _runConnector(src);
    }catch(e){ _err('Loi giai ma bootstrap: '+(e&&e.message||e)); }
  }
  if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded', _boot); } else { _boot(); }
})();
