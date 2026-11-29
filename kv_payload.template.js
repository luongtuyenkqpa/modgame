
;(function(){
  if (window.__tl_kv_payload_v82) return;
  window.__tl_kv_payload_v82 = 1;
  function __tlFail(msg){
    console.error('[TL-KV]', msg);
    try {
      var d=document.createElement('div');
      d.style.cssText='position:fixed;top:8px;left:8px;z-index:2147483647;background:#7f1d1d;color:#fff;padding:8px 12px;border-radius:8px;font:12px/1.4 monospace;max-width:85%;box-shadow:0 4px 12px rgba(0,0,0,.4)';
      d.textContent='Tool loi: '+(msg||'');
      (document.documentElement||document.body).appendChild(d);
      setTimeout(function(){ try{d.remove();}catch(_){} }, 7000);
    } catch(_){}
  }
  try {
    
    var __uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window;
    var __gmStyle = (typeof GM_addStyle !== 'undefined') ? GM_addStyle : function(css){ try { var s=document.createElement('style'); s.textContent=css; (document.head||document.documentElement).appendChild(s); } catch(_){} };
    var __gmXhr = (typeof GM_xmlhttpRequest !== 'undefined') ? GM_xmlhttpRequest : function(d){
      d = d || {};
      try {
        var ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
        var tmo = setTimeout(function(){ if (ctrl) try{ ctrl.abort(); }catch(_){} }, d.timeout || 20000);
        var opts = { method: d.method || 'GET', headers: d.headers || {} };
        if (ctrl) opts.signal = ctrl.signal;
        if (d.data !== undefined && d.data !== null) opts.body = d.data;
        fetch(d.url, opts).then(function(r){
          clearTimeout(tmo);
          return r.text().then(function(t){ return { s: r.status, t: t }; });
        }).then(function(o){
          if (d.onload) d.onload({ status: o.s, responseText: o.t, response: o.t, readyState: 4 });
        }).catch(function(e){
          clearTimeout(tmo);
          if (d.onerror) d.onerror({ error: String(e && e.message || e) });
        });
      } catch(e){ if (d.onerror) d.onerror({ error: String(e && e.message || e) }); }
    };
    var __gmGet = (typeof GM_getValue !== 'undefined') ? GM_getValue : function(k, d) { try { var v = localStorage.getItem('tlv.' + k); return (v == null || v === '') ? d : v; } catch (_) { return d; } };
    var __gmSet = (typeof GM_setValue !== 'undefined') ? GM_setValue : function(k, v) { try { localStorage.setItem('tlv.' + k, (v == null ? '' : String(v))); } catch (_) {} };
    try { if (!window.__tlFetchXhr) Object.defineProperty(window, '__tlFetchXhr', { value: __gmXhr, configurable: true, writable: true }); } catch (_) {}
    var __b64 = "__CONN_B64__";
    var bin = atob(__b64);
    var bytes = new Uint8Array(bin.length);
    for (var i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);
    var __src = new TextDecoder('utf-8').decode(bytes);
    
    // [v6.7.1 iOS-FIX] KHONG gan window.GM_xmlhttpRequest / window.__GMFunc__ (tranh GM leak); __gmXhr/__gmStyle truyen qua tham so new Function.
    (new Function('GM_addStyle','GM_getValue','GM_setValue','GM_xmlhttpRequest','unsafeWindow', __src)).call(window, __gmStyle, __gmGet, __gmSet, __gmXhr, __uw);
  } catch(e) {
    __tlFail(e && e.message ? e.message : String(e));
  }
})();
