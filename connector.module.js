const SERVER_BASE = 'https://modgame.vercel.app';
const API_SECRET = 'a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7';
const REQUEST_ENCRYPTION = true;
(function() {
  'use strict';
  const __tlEnc = new TextEncoder(), __tlDec = new TextDecoder(), __connDeriveMemo = { k: '', v: null };
  const ICONS = {
    lightning: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
    rocket: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"/><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"/></svg>',
    diamond: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3h12l4 6-10 13L2 9z"/><path d="M11 3 8 9l4 13 4-13-3-6"/><path d="M2 9h20"/></svg>',
    key: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
    flame: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"/></svg>',
    gear: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
    x: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
    refresh: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
    check: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>',
    search: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
    lock: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    clock: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    alarm: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M5 3 2 6"/><path d="m22 6-3-3"/></svg>',
    target: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>',
    star: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>',
    cap: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M22 10 12 5 2 10l10 5 10-5Z"/><path d="M6 12v5c0 1 2 3 6 3s6-2 6-3v-5"/></svg>',
    play: '<svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg>'
  };

  function _nativeXhr(d) {
    return new Promise(function(resolve, reject) {
      d = d || {};
      var ctrl = null, tmo = null;
      try {
        if (typeof AbortController !== 'undefined') ctrl = new AbortController();
        if (d.timeout) tmo = setTimeout(function() {
          try { if (ctrl) ctrl.abort(); } catch (_) {}
          if (typeof d.ontimeout === 'function') { try { d.ontimeout({ error: 'Timeout' }); } catch (_) {} }
          reject(new Error('Timeout'));
        }, d.timeout);
        var opts = { method: d.method || 'GET', headers: d.headers || {}, credentials: 'omit', cache: 'no-store', mode: 'cors' };
        if (ctrl) opts.signal = ctrl.signal;
        if (d.data !== undefined && d.data !== null) opts.body = d.data;
        fetch(d.url, opts).then(function(r) {
          if (tmo) clearTimeout(tmo);
          return r.text().then(function(t) {
            var out = { status: r.status, responseText: t, response: t, readyState: 4, finalUrl: r.url };
            if (typeof d.onload === 'function') { try { d.onload(out); } catch (_) {} }
            resolve(out);
          });
        }).catch(function(err) {
          if (tmo) clearTimeout(tmo);
          const msg = String(err && err.message || err);
          if (typeof d.onerror === 'function') { try { d.onerror({ error: msg }); } catch (_) {} }
          reject(new Error(msg));
        });
      } catch (err) {
        if (tmo) clearTimeout(tmo);
        const msg2 = String(err && err.message || err);
        if (typeof d.onerror === 'function') { try { d.onerror({ error: msg2 }); } catch (_) {} }
        reject(new Error(msg2));
      }
    });
  }
  function _resolveXhr() {
    try { if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest; } catch (_) {}
    try { if (typeof GM !== 'undefined' && GM && typeof GM.xmlHttpRequest === 'function') return function(d) { return GM.xmlHttpRequest(d); }; } catch (_) {}
    try { if (typeof window !== 'undefined' && typeof window.__tlFetchXhr === 'function') return window.__tlFetchXhr; } catch (_) {}
    return _nativeXhr;
  }
  var _xhrImpl = _resolveXhr();
  function _xhrCall(opts) {
    try { return _xhrImpl(opts); } catch (_) { return _nativeXhr(opts); }
  }
  const LS_KEY = '_tl_conn_key';
  const LS_TYPE = '_tl_conn_type';
  const LS_EXP = '_tl_conn_exp';
  const LS_MAIN_OK = '_tl_main_ok';
  const LS_THEME_KEY = '_tiep_theme';
  const CACHE_SCHEMA = 'god-v55';
  function _migrateCodeCaches() {
    try {
      if (localStorage.getItem('_tl_cache_schema') === CACHE_SCHEMA) return;
      ['_tl_menu_enc_v1', '_tl_menu_enc_v2', '_tl_menu_enc_v3', '_tl_menu_enc_v4', '_tl_hook_src_v1', '_tl_hook_src_v2'].forEach(function (k) { try { localStorage.removeItem(k); } catch (_) {} });
      try { localStorage.setItem('_tl_cache_schema', CACHE_SCHEMA); } catch (_) {}
    } catch (_) {}
  }
  function _expMs(v) {
    if (!v) return 0;
    let n = typeof v === 'number' ? v : Date.parse(String(v));
    if (isNaN(n)) {
      const m = String(v).trim().match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ ](\d{1,2}):(\d{1,2})(?::(\d{1,2}))?)?$/);
      if (m) n = new Date(+m[3], +m[2] - 1, +m[1], +(m[4] || 23), +(m[5] || 59), +(m[6] || 59)).getTime();
    }
    if (isNaN(n) || n <= 0) return 0;
    if (n < 1e10) n *= 1000;
    return n;
  }
  const UI_THEME_IDS = [ 'default' ];
  function _tlGetTheme() { return 'default'; }
  function _tlSetTheme() { try { localStorage.setItem(LS_THEME_KEY, 'default'); } catch (_) {} }
  let CURRENT_KEY = null;
  let KEY_STATUS = {
    valid: false,
    type: null,
    expires_at: null
  };
  let CURRENT_DEVICE = '';
  const SESSION = {
    raw_questions: [],
    meta: {
      id_user: null,
      id_cate: null,
      id_courseware: null,
      id_school: null,
      id_group: null,
      csrf_token: null,
      subject_name: null,
      exercise_title: null,
      subject_id: null
    },
    auto_mode: 'practice',
    video_length: 900,
    bankAnswers: [],
    ansFileAnswers: [],
    clientDecode: true
  };
  let _lastOlmUser = '';
  let _annSeenTs = 0; 
  let _logoWatcherOn = false;
  let _statWatcherOn = false;
  let _accountWatcherOn = false;
  function _setQCount(n) {
    try {
      const el = document.getElementById('tl-qcount');
      if (el) el.textContent = String(n || 0);
    } catch (_) {}
  }
  function _refreshQCount() {
    try {
      const raw = (SESSION.raw_questions || []).length;
      const bank = (SESSION.bankAnswers || []).length;
      const ansf = (SESSION.ansFileAnswers || []).length;
      _setQCount(raw || Math.max(bank, ansf) || 0);
    } catch (_) {}
  }
  setInterval(_refreshQCount, 2500);
  let _bankFallbackTimer = null;
  let _bankRetry = 0;
  let CURRENT_THEME = 'default';
  function isPremiumKey() {
    const t = (KEY_STATUS.type || _sLS.get(LS_TYPE) || '').toString().toUpperCase();
    return t === 'PREMIUM' || t === 'VIP' || t === 'UNLIMITED';
  }
  function handleOlmMismatch(serverOlm, currentOlm) {
    localStorage.removeItem(LS_KEY);
    localStorage.removeItem(LS_TYPE);
    localStorage.removeItem(LS_EXP);
    try { _sLS.del(LS_MAIN_OK); } catch (_) {}
    CURRENT_KEY = null;
    KEY_STATUS = {
      valid: false,
      type: null,
      expires_at: null
    };
    _secSession = {
      token: null,
      exp: 0,
      fpHash: null,
      seq: 1
    };
    CURRENT_DEVICE = '';
    try { _purgeMainUI(); } catch (_) {}
    showCustomModal({
      icon: '🚫',
      title: 'TÀI KHOẢN OLM KHÔNG KHỚP!',
      lines: [ `Key được đăng ký cho tài khoản: <b>${serverOlm}</b>`, `Tài khoản OLM hiện tại: <b>${currentOlm}</b>`, `⚠️ Vui lòng đăng nhập đúng tài khoản OLM để sử dụng key này,`, `hoặc liên hệ admin để được hỗ trợ!` ],
      onOk: () => buildLockScreen('⚠️ Tài khoản OLM không khớp với key đã đăng ký!')
    });
  }
  function getThemeColors(theme) {
    const T = {
      default: {
        c1: '#5b4fd6',
        c2: '#2563eb',
        bgOverlay: 'rgba(238,240,249,0.86)',
        bgPanel: 'rgba(255,255,255,0.985)',
        border: 'rgba(124,108,240,0.28)',
        borderStrong: 'rgba(109,92,224,0.55)',
        borderSubtle: 'rgba(124,108,240,0.14)',
        headerBg: 'linear-gradient(135deg,#f4f2ff 0%,#e9f1ff 100%)',
        glowColor: 'rgba(124,108,240,0.20)',
        glowStrong: 'rgba(124,108,240,0.42)',
        glowMid: 'rgba(124,108,240,0.14)',
        glowSubtle: 'rgba(124,108,240,0.08)',
        glowPulse: 'rgba(124,108,240,0.32)',
        inputBorder: 'rgba(124,108,240,0.45)',
        inputColor: '#332f7a',
        olmLogColor: '#c7d9ff',
        fireText: '#ffffff',
        floatGradient: 'linear-gradient(135deg,#7c6cf0,#4f83e8)',
        brandGradient: 'linear-gradient(90deg,#7c6cf0,#4f83e8,#7c6cf0)',
        statusBorder: 'rgba(124,108,240,0.22)',
        statusBg: 'rgba(124,108,240,0.07)',
        panelInset: 'rgba(124,108,240,0.06)',
        selectBorder: 'rgba(124,108,240,0.28)',
        consoleBorder: 'rgba(124,108,240,0.22)',
        fxCSS: '',
        panelExtra: '',
        text: '#232a52',
        textStrong: '#332f7a',
        textMuted: '#5650a8',
        inputBg: '#ffffff',
        consoleText: '#f2f7ff',
        themeLabel: '🔵 OLM Blue (Sáng)',
        previewBg: 'linear-gradient(135deg,#ffffff,#dfe6ff)',
        previewBorder: 'rgba(109,92,224,0.55)',
        previewText: '#5b4fd6'
      },
    };
    return T[theme] || T.default;
  }
  function getLockScreenStyles() {
    const tc = getThemeColors(CURRENT_THEME);
    return `
            @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
            #tl-conn-overlay { position:fixed;top:0;left:0;width:100vw;height:100vh;background:${tc.bgOverlay};backdrop-filter:blur(16px);z-index:2147483647;display:flex;align-items:center;justify-content:center;font-family:'Rajdhani',sans-serif; }
            #tl-conn-panel { width:540px;max-width:95vw;background:${tc.bgPanel};border:1px solid ${tc.borderStrong};border-radius:16px;box-shadow:0 0 60px rgba(0,0,0,0.9),0 0 30px ${tc.glowColor};overflow:hidden;animation:tlFadeIn 0.3s ease;position:relative; }
            @keyframes tlFadeIn { from{opacity:0;transform:scale(0.95)}to{opacity:1;transform:scale(1)} }
            .tl-lock-header { padding:13px 18px;background:${tc.headerBg};border-bottom:1px solid ${tc.border};display:flex;align-items:center;justify-content:space-between;gap:10px; }
            .tl-brand-name { font-family:'Orbitron',sans-serif;font-size:11px;font-weight:700;background:${tc.brandGradient};background-size:200%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tlShimmer 3s linear infinite;white-space:nowrap; }
            @keyframes tlShimmer { 100%{background-position:200% 50%} }
            .tl-header-tag { font-family:'Share Tech Mono',monospace;font-size:8.5px;color:rgba(255,255,255,0.28);letter-spacing:1.5px;white-space:nowrap; }
            #tl-lock-body { display:flex;flex-direction:row;min-height:212px; }
            .tl-left-col { width:150px;flex-shrink:0;background:${tc.panelInset};border-right:1px solid ${tc.border};padding:20px 14px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;box-sizing:border-box; }
            .tl-logo { font-size:42px;line-height:1;filter:drop-shadow(0 0 12px ${tc.glowMid}); }
            .tl-left-title { font-family:'Orbitron',sans-serif;font-size:9px;font-weight:700;color:${tc.c1};text-align:center;letter-spacing:1.2px; }
            .tl-left-sub { font-size:9.5px;color:${tc.textMuted};text-align:center;line-height:1.55;font-family:'Share Tech Mono',monospace; }
            .tl-hwid { color:${tc.textMuted};font-size:9px;word-break:break-all;text-align:center;font-family:'Share Tech Mono',monospace;line-height:1.5; }
            .tl-right-col { flex:1;padding:20px 18px;display:flex;flex-direction:column;gap:10px;justify-content:center;min-width:0; }
            .tl-subtitle { color:${tc.c1};font-size:10.5px;font-weight:700;font-family:'Orbitron',sans-serif;letter-spacing:0.4px; }
            .tl-warning { color:#fbbf24;font-size:11.5px;background:rgba(251,191,36,0.08);border:1px solid rgba(251,191,36,0.22);padding:7px 10px;border-radius:8px;line-height:1.45;font-family:'Share Tech Mono',monospace; }
            .tl-input { width:100%;padding:11px 14px;background:${tc.inputBg};border:1px solid ${tc.inputBorder};border-radius:10px;color:${tc.inputColor};font-family:'Share Tech Mono',monospace;font-size:14.5px;text-align:center;transition:0.2s;box-sizing:border-box;outline:none; }
            .tl-input:focus { border-color:${tc.c1};box-shadow:0 0 0 3px ${tc.glowMid}; }
            .tl-btn { width:100%;padding:11px;border:none;border-radius:10px;cursor:pointer;font-family:'Orbitron',sans-serif;font-size:12px;font-weight:700;letter-spacing:0.3px;transition:0.2s; }
            .tl-btn-unlock { background:${tc.floatGradient};color:#fff;box-shadow:0 4px 16px ${tc.glowColor}; }
            .tl-btn-unlock:hover { filter:brightness(1.12);transform:translateY(-1px);box-shadow:0 6px 22px ${tc.glowStrong}; }
            .tl-btn-vip { background:rgba(168,85,247,0.08);border:1px solid rgba(168,85,247,0.35);color:#c084fc; }
            .tl-btn-vip:hover { background:rgba(168,85,247,0.18);border-color:rgba(168,85,247,0.60); }
            #tl-err { color:#f87171;font-size:11.5px;display:none;font-family:'Share Tech Mono',monospace;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.22);padding:8px 10px;border-radius:8px;line-height:1.45; }
            .tl-footer { font-size:9px;color:${tc.textMuted};font-family:'Share Tech Mono',monospace;line-height:1.5;text-align:center; }
            ${tc.fxCSS}
        `;
  }
  function getMainUIStyles() {
    const tc = getThemeColors(CURRENT_THEME);
    return `
            @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
            #tl-floatBtn { position:fixed;bottom:28px;right:28px;width:54px;height:54px;border:none;border-radius:50%;cursor:pointer;z-index:10000;background:${tc.floatGradient};box-shadow:0 0 0 0 ${tc.glowStrong},0 0 20px ${tc.glowColor},0 4px 20px rgba(0,0,0,0.5);display:flex;align-items:center;justify-content:center;font-size:22px;transition:transform 0.2s ease,box-shadow 0.2s ease;animation:pulseRing 2.5s ease-out infinite; }
            .tl-ico { width:1em;height:1em;display:inline-block;vertical-align:-0.12em;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0; }
            #tl-floatBtn .tl-ico { width:26px;height:26px; }
            .tl-brand-icon .tl-ico { width:18px;height:18px; }
            #tl-settingsBtn .tl-ico,#tl-closeBtn .tl-ico,#tl-soClose .tl-ico { width:14px;height:14px; }
            .tl-tab .tl-ico { width:16px;height:16px; }
            .sect-title .tl-ico { width:11px;height:11px;vertical-align:-1px; }
            .status-row .tl-ico { width:13px;height:13px; }
            .ctrl-label .tl-ico { width:11px;height:11px;vertical-align:-1px; }
            .ctrl-row-icon .tl-ico { width:16px;height:16px; }
            #tl-fireBtn .tl-ico { width:14px;height:14px;vertical-align:-2px; }
            .tl-change-key .tl-ico { width:13px;height:13px;vertical-align:-2px; }
            .tl-so-title .tl-ico { width:14px;height:14px;vertical-align:-2px; }
            .tl-so-lbl .tl-ico { width:13px;height:13px;vertical-align:-2px; }
            #tl-floatBtn:hover { transform:scale(1.1) rotate(10deg); }
            @keyframes pulseRing { 0%{box-shadow:0 0 0 0 ${tc.glowPulse},0 0 20px ${tc.glowColor};} 70%{box-shadow:0 0 0 16px rgba(0,0,0,0),0 0 20px ${tc.glowColor};} 100%{box-shadow:0 0 0 0 rgba(0,0,0,0),0 0 20px ${tc.glowColor};} }
            @keyframes connBlink { 0%,100%{opacity:1} 50%{opacity:0.3} }
            #tl-panel { position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:400px;max-width:97vw;background:${tc.bgPanel};backdrop-filter:blur(24px);border:1px solid ${tc.border};border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,0.85),inset 0 0 0 1px ${tc.panelInset};z-index:9999;overflow:hidden;font-family:'Rajdhani',sans-serif; }
            #tl-panel.hidden { display:none; }
            #tl-p-header { cursor:move;padding:12px 15px;background:${tc.headerBg};border-bottom:1px solid ${tc.border};display:flex;align-items:center;justify-content:space-between;user-select:none;gap:8px; }
            .tl-p-brand { display:flex;align-items:center;gap:7px;min-width:0; }
            .tl-brand-icon { display:inline-block;font-size:16px;line-height:1;animation:tlRocketBob 2.6s ease-in-out infinite; }
            @keyframes tlRocketBob { 0%,100%{transform:translateY(0) rotate(-6deg)} 50%{transform:translateY(-3px) rotate(6deg)} }
            .tl-p-name { font-family:'Orbitron',sans-serif;font-size:10.5px;font-weight:700;background:${tc.brandGradient};background-size:200%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tlShimmer 3s linear infinite;white-space:nowrap;overflow:hidden;text-overflow:ellipsis; }
            @keyframes tlShimmer { 100%{background-position:200% 50%} }
            .tl-badge { font-family:'Orbitron',sans-serif;font-size:7px;font-weight:900;color:#fff;border-radius:4px;padding:3px 7px;background:rgba(255,255,255,0.14);white-space:nowrap; }
            .tl-badge.vip { background:linear-gradient(135deg,#a855f7,#6366f1);box-shadow:0 0 10px rgba(168,85,247,0.4); }
            .tl-badge.unlimited { background:linear-gradient(135deg,#f59e0b,#ef4444);box-shadow:0 0 10px rgba(245,158,11,0.4); }
            .tl-hdr-right { display:flex;align-items:center;gap:6px;flex-shrink:0; }
            .tl-divider { width:1px;height:16px;background:rgba(255,255,255,0.10);display:inline-block; }
            #tl-closeBtn,#tl-settingsBtn { width:28px;height:28px;border-radius:6px;border:1px solid ${tc.selectBorder};background:${tc.panelInset};color:${tc.textStrong};cursor:pointer;display:flex;align-items:center;justify-content:center;transition:0.2s;font-size:12px; }
            #tl-closeBtn:hover { background:rgba(239,68,68,0.18);border-color:rgba(239,68,68,0.45);color:#f87171; }
            #tl-settingsBtn:hover,#tl-settingsBtn.active { background:${tc.glowSubtle};border-color:${tc.borderStrong};color:${tc.c1}; }
            #tl-body { display:flex;flex-direction:row; }
            .panel-left { width:55%;padding:11px;border-right:1px solid ${tc.borderSubtle};display:flex;flex-direction:column;gap:5px;min-height:185px;box-sizing:border-box;color:${tc.text}; }
            .panel-right { flex:1;padding:11px;display:flex;flex-direction:column;gap:9px;min-width:0;box-sizing:border-box;color:${tc.text}; }
            .sect-title { font-size:8.5px;font-weight:700;color:${tc.textStrong};text-transform:uppercase;font-family:'Orbitron',sans-serif;letter-spacing:1px;margin-bottom:3px; }
            .status-row { display:flex;align-items:center;gap:5px;font-family:'Share Tech Mono',monospace;font-size:10.5px;color:${tc.text};line-height:1.65;flex-wrap:wrap; }
            #tl-logbox.console-wrap { flex:1;min-height:64px;max-height:98px;overflow-y:auto;border:1px solid ${tc.consoleBorder};border-radius:10px;background:linear-gradient(180deg,rgba(10,14,38,0.92),rgba(8,11,30,0.86));padding:8px 9px;font-family:'Share Tech Mono',monospace;font-size:10.5px;line-height:1.62;color:${tc.consoleText};margin-top:6px;word-break:break-word;scrollbar-width:thin;scrollbar-color:${tc.glowMid} transparent; }
            #tl-logbox.console-wrap::-webkit-scrollbar { width:5px; }
            #tl-logbox.console-wrap::-webkit-scrollbar-thumb { background:${tc.glowMid};border-radius:6px; }
            .tl-log { margin-bottom:3px;line-height:1.5;word-break:break-word;padding-left:3px;border-left:2px solid transparent; }
            .tl-log.ok   { color:#4ade80;text-shadow:0 0 6px rgba(74,222,128,0.16); }
            .tl-log.ans  { color:#7dd3fc; }
            .tl-log.olm  { color:#ffffff !important;font-weight:700;text-shadow:0 0 8px rgba(255,255,255,0.28); }
            .tl-log.err  { color:#fca5a5;text-shadow:0 0 6px rgba(252,165,165,0.18); }
            .tl-log.warn { color:#fcd34d; }
            .tl-log.info { color:${tc.c1}; }
            .ctrl-group { display:flex;flex-direction:column;gap:5px; }
            .ctrl-label { font-size:8.5px;font-weight:700;color:${tc.textStrong};text-transform:uppercase;font-family:'Orbitron',sans-serif;letter-spacing:0.8px; }
            .ctrl-row { display:flex;align-items:center;gap:8px;background:${tc.panelInset};border:1px solid ${tc.selectBorder};border-radius:8px;padding:8px 10px; }
            .ctrl-row-icon { font-size:14px;flex-shrink:0;width:18px;text-align:center; }
            #tl-modeSelect { flex:1;background:transparent;border:none;color:${tc.inputColor};font-family:'Rajdhani',sans-serif;font-size:13px;font-weight:600;outline:none;cursor:pointer;padding:0;min-width:0; }
            #tl-modeSelect option { background:#0d1a3e;color:#fff; }
            #tl-god-time.god-input { flex:1;background:transparent;border:none;color:#fbbf24;font-family:'Share Tech Mono',monospace;font-size:13px;outline:none;padding:0;min-width:0; }
            #tl-god-time.god-input::-webkit-inner-spin-button,#tl-god-time.god-input::-webkit-outer-spin-button { -webkit-appearance:none; }
            #tl-god-target-score { flex:1;background:transparent;border:none;color:#fbbf24;font-family:'Rajdhani',sans-serif;font-size:13px;font-weight:600;outline:none;cursor:pointer;padding:0;min-width:0; }
            #tl-god-target-score option { background:#0d1a3e;color:#fff; }
            #tl-tabBar { display:flex;gap:6px;padding:10px 11px 0; }
            .tl-tab { flex:1;padding:8px 6px;border-radius:8px;border:1px solid ${tc.selectBorder};background:${tc.panelInset};color:${tc.text};font-family:'Orbitron',sans-serif;font-size:9.5px;font-weight:700;letter-spacing:.4px;cursor:pointer;transition:0.2s; }
            .tl-tab:hover { border-color:${tc.borderStrong};color:${tc.c1}; }
            .tl-tab.active { background:${tc.glowSubtle};border-color:${tc.borderStrong};color:${tc.c1}; }
            .tl-pane { padding:0; }
            .tl-pane.hidden { display:none; }
            .tl-sup-card { background:${tc.panelInset};border:1px solid ${tc.selectBorder};border-radius:10px;padding:11px;margin:10px 11px; }
            .tl-sup-row { display:flex;gap:8px;align-items:center;margin-top:6px; }
            .tl-sup-row input[type=number] { flex:1;min-width:0;background:${tc.inputBg};border:1px solid ${tc.inputBorder};border-radius:8px;color:${tc.inputColor};padding:9px 10px;font-family:'Share Tech Mono',monospace;font-size:13px;outline:none; }
            .tl-sup-save { padding:9px 14px;border:none;border-radius:8px;background:${tc.floatGradient};color:#fff;font-weight:700;font-size:11px;cursor:pointer;white-space:nowrap; }
            .tl-sup-val { font-size:11px;color:${tc.c1};font-family:'Share Tech Mono',monospace;margin-top:7px; }
            .tl-empty { padding:28px 14px;text-align:center;color:${tc.textMuted};font-family:'Rajdhani',sans-serif;font-size:13px;line-height:1.8; }
            .panel-action { padding:10px 11px;border-top:1px solid ${tc.borderSubtle}; }
            #tl-fireBtn { width:100%;padding:13px;background:${tc.floatGradient};border:none;border-radius:10px;color:${tc.fireText};font-family:'Orbitron',sans-serif;font-weight:900;font-size:13px;cursor:pointer;box-shadow:0 4px 16px ${tc.glowColor};transition:0.2s;letter-spacing:0.5px;text-shadow:0 1px 4px rgba(0,0,0,0.42); }
            #tl-fireBtn:hover { filter:brightness(1.10);transform:translateY(-1px);box-shadow:0 6px 24px ${tc.glowStrong}; }
            #tl-fireBtn:disabled { opacity:0.5;cursor:not-allowed; }
            #tl-p-footer.footer { padding:7px 13px;border-top:1px solid ${tc.borderSubtle};display:flex;justify-content:space-between;align-items:center;font-family:'Share Tech Mono',monospace;font-size:9px;color:${tc.textMuted};gap:8px; }
            #tl-so { position:absolute;top:0;left:0;right:0;bottom:0;background:${tc.bgPanel};backdrop-filter:blur(12px);z-index:20;border-radius:16px;display:flex;flex-direction:column;overflow:hidden; }
            #tl-so.hidden { display:none; }
            .tl-so-hdr { padding:13px 15px;background:${tc.headerBg};border-bottom:1px solid ${tc.borderSubtle};display:flex;align-items:center;justify-content:space-between;flex-shrink:0; }
            .tl-so-title { font-family:'Orbitron',sans-serif;font-size:10.5px;font-weight:700;color:${tc.c1}; }
            #tl-soClose { width:26px;height:26px;border-radius:6px;border:1px solid ${tc.border};background:${tc.glowSubtle};color:${tc.c1};cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:12px;transition:0.2s; }
            #tl-soClose:hover { background:rgba(239,68,68,0.15);border-color:rgba(239,68,68,0.50);color:#f87171; }
            .tl-so-body { padding:14px;flex:1;display:flex;flex-direction:column;gap:12px;overflow-y:auto; }
            .tl-so-lbl { font-size:9.5px;font-weight:700;color:${tc.textMuted};text-transform:uppercase;font-family:'Orbitron',sans-serif;letter-spacing:1.2px;margin-bottom:2px; };font-size:11px;font-weight:900; }
            .tl-so-divider { height:1px;background:linear-gradient(90deg,transparent,${tc.border},transparent); }
            .tl-hint { font-size:10px;color:${tc.textMuted};font-family:'Share Tech Mono',monospace;text-align:center;line-height:1.6; }
            .tl-change-key { width:100%;padding:10px;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.35);border-radius:8px;color:#f87171;font-family:'Orbitron',sans-serif;font-size:10.5px;font-weight:700;cursor:pointer;transition:0.2s;letter-spacing:0.5px; }
            .tl-change-key:hover { background:rgba(239,68,68,0.18);border-color:rgba(239,68,68,0.60); }
            #tiep-modal-overlay { position:fixed;top:0;left:0;width:100vw;height:100vh;background:rgba(0,0,0,0.72);z-index:2147483646;display:flex;align-items:center;justify-content:center; }
            .tiep-modal-box { width:320px;max-width:90vw;background:${tc.bgPanel};border:1px solid ${tc.borderStrong};border-radius:16px;padding:26px 22px 22px;text-align:center;box-shadow:0 0 60px rgba(0,0,0,0.9),inset 0 0 0 1px ${tc.panelInset};font-family:'Rajdhani',sans-serif; }
            .tiep-modal-icon { font-size:38px;margin-bottom:8px; }
            .tiep-modal-title { font-family:'Orbitron',sans-serif;font-size:12px;font-weight:700;color:${tc.c1};margin-bottom:12px;line-height:1.5; }
            .tiep-modal-lines { color:rgba(255,255,255,0.78);font-size:13px;line-height:1.65;margin-bottom:18px; }
            .tiep-modal-lines b { color:#fff; }
            .tiep-modal-ok { padding:10px 36px;background:${tc.floatGradient};border:none;border-radius:8px;color:#fff;font-family:'Orbitron',sans-serif;font-size:11.5px;font-weight:900;cursor:pointer;transition:0.2s;box-shadow:0 4px 16px ${tc.glowColor}; }
            .tiep-modal-ok:hover { transform:scale(1.06);box-shadow:0 0 24px ${tc.glowColor}; }
            #tl-panel { border-radius:18px; }
            #tl-p-header { box-shadow:inset 0 -1px 0 ${tc.borderSubtle}; }
            .tl-tab { transition:background .18s ease,border-color .18s ease,color .18s ease,transform .18s ease; }
            .tl-tab:hover { transform:translateY(-1px); }
            .tl-tab.active { background:linear-gradient(135deg,${tc.glowSubtle},${tc.panelInset});box-shadow:0 0 12px ${tc.glowMid}; }
            .ctrl-row { transition:border-color .18s ease,background .18s ease; }
            .ctrl-row:focus-within { border-color:${tc.borderStrong};background:${tc.glowSubtle}; }
            #tl-fireBtn { background:${tc.floatGradient};background-size:180% 180%;animation:tlBtnGrad 5s ease infinite;color:${tc.fireText}; }
            @keyframes tlBtnGrad { 0%,100%{background-position:0% 50%} 50%{background-position:100% 50%} }
            #tl-panel,#tl-floatBtn{user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;}
            #tl-logbox.has-ans .tl-log:not(.ans){display:none!important;}
            #tl-logbox .tl-log.ans{color:#e5edff;}
            ${tc.fxCSS}
        `;
  }
  function _ensureModalStyle() {
    if (document.getElementById('tiep-modal-style')) return;
    const tc = getThemeColors(CURRENT_THEME);
    const ms = document.createElement('style');
    ms.id = 'tiep-modal-style';
    ms.textContent = `\n            @keyframes tlModalIn{from{opacity:0;transform:scale(0.92)}to{opacity:1;transform:scale(1)}}\n            #tiep-modal-overlay{position:fixed!important;top:0!important;left:0!important;width:100vw!important;height:100vh!important;background:rgba(0,0,0,0.75)!important;z-index:2147483646!important;display:flex!important;align-items:center!important;justify-content:center!important;}\n            .tiep-modal-box{width:320px;max-width:90vw;background:${tc.bgPanel};border:1px solid ${tc.borderStrong};border-radius:16px;padding:26px 22px 22px;text-align:center;box-shadow:0 0 60px rgba(0,0,0,0.9),inset 0 0 0 1px ${tc.panelInset};font-family:'Rajdhani',sans-serif;animation:tlModalIn 0.22s ease;}\n            .tiep-modal-icon{font-size:38px;margin-bottom:8px;}\n            .tiep-modal-title{font-family:'Orbitron',sans-serif;font-size:12px;font-weight:700;color:${tc.c1};margin-bottom:12px;line-height:1.5;}\n            .tiep-modal-lines{color:${tc.text};font-size:13px;line-height:1.7;margin-bottom:18px;}\n            .tiep-modal-lines b{color:${tc.textStrong};}\n            .tiep-modal-ok{padding:10px 36px;background:${tc.floatGradient};border:none;border-radius:8px;color:#fff;font-family:'Orbitron',sans-serif;font-size:11.5px;font-weight:900;cursor:pointer;transition:0.2s;box-shadow:0 4px 16px ${tc.glowColor};}\n            .tiep-modal-ok:hover{transform:scale(1.06);box-shadow:0 0 24px ${tc.glowColor};}\n        `;
    document.head.appendChild(ms);
  }
  function showCustomModal({icon: icon, title: title, lines: lines, onOk: onOk}) {
    _ensureModalStyle();
    const existing = document.getElementById('tiep-modal-overlay');
    if (existing) existing.remove();
    const overlay = document.createElement('div');
    overlay.id = 'tiep-modal-overlay';
    const linesHTML = (Array.isArray(lines) ? lines : [ lines ]).map(l => `<div>${l}</div>`).join('');
    overlay.innerHTML = `\n            <div class="tiep-modal-box">\n                <div class="tiep-modal-icon">${icon || 'ℹ️'}</div>\n                <div class="tiep-modal-title">${title || 'Thông báo'}</div>\n                <div class="tiep-modal-lines">${linesHTML}</div>\n                <button class="tiep-modal-ok" id="tiep-modal-ok-btn">OK</button>\n            </div>`;
    document.body.appendChild(overlay);
    const close = () => {
      overlay.remove();
      if (onOk) onOk();
    };
    document.getElementById('tiep-modal-ok-btn').onclick = close;
    overlay.onclick = e => {
      if (e.target === overlay) close();
    };
  }
  function showConfirmModal({icon: icon, title: title, lines: lines, okText: okText, cancelText: cancelText, onOk: onOk}) {
    _ensureModalStyle();
    const existing = document.getElementById('tiep-modal-overlay');
    if (existing) existing.remove();
    const overlay = document.createElement('div');
    overlay.id = 'tiep-modal-overlay';
    const linesHTML = (Array.isArray(lines) ? lines : [ lines ]).map(l => `<div>${l}</div>`).join('');
    overlay.innerHTML = `\n            <div class="tiep-modal-box">\n                <div class="tiep-modal-icon">${icon || '❓'}</div>\n                <div class="tiep-modal-title">${title || 'Xác nhận'}</div>\n                <div class="tiep-modal-lines">${linesHTML}</div>\n                <div style="display:flex;gap:10px;justify-content:center;">\n                    <button class="tiep-modal-ok" id="tiep-confirm-cancel-btn" style="background:rgba(255,255,255,0.08);box-shadow:none;">${cancelText || 'HỦY'}</button>\n                    <button class="tiep-modal-ok" id="tiep-confirm-ok-btn">${okText || 'XÁC NHẬN'}</button>\n                </div>\n            </div>`;
    document.body.appendChild(overlay);
    const dismiss = () => overlay.remove();
    const confirm = () => {
      overlay.remove();
      if (onOk) onOk();
    };
    document.getElementById('tiep-confirm-cancel-btn').onclick = dismiss;
    document.getElementById('tiep-confirm-ok-btn').onclick = confirm;
    overlay.onclick = e => {
      if (e.target === overlay) dismiss();
    };
  }
  function _ensureAnnounceStyle() {
    if (document.getElementById('_tl-announce-style')) return;
    const st = document.createElement('style');
    st.id = '_tl-announce-style';
    st.textContent = [
      "@keyframes tlAnnIn{from{opacity:0;transform:translateY(18px) scale(.96)}to{opacity:1;transform:translateY(0) scale(1)}}",
      "#_tl_announce_overlay{position:fixed;inset:0;z-index:2147483645;display:flex;align-items:center;justify-content:center;padding:22px;background:rgba(6,10,20,.72);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}",
      ".tl-ann-card{width:380px;max-width:94vw;border-radius:22px;padding:26px 24px 22px;color:#fff;box-shadow:0 24px 80px rgba(0,0,0,.6);animation:tlAnnIn .28s ease;overflow:hidden;position:relative}",
      ".tl-ann-card::before{content:'';position:absolute;inset:0;background:linear-gradient(135deg,rgba(255,255,255,.16),transparent 55%);pointer-events:none}",
      ".tl-ann-icon{font-size:40px;line-height:1;margin-bottom:12px;text-align:center}",
      ".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:15px;letter-spacing:.4px;text-align:center;margin-bottom:12px}",
      ".tl-ann-msg{font-size:13.5px;line-height:1.7;color:rgba(255,255,255,.92);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:46vh;overflow:auto}",
      ".tl-ann-foot{margin-top:18px;display:flex;justify-content:center}",
      ".tl-ann-btn{border:none;border-radius:12px;padding:10px 30px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:12px;color:#0b1220;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35)}",
      ".tl-ann-tag{position:absolute;top:12px;right:14px;font-size:9px;letter-spacing:1.5px;opacity:.7;text-transform:uppercase}"
    ].join('\n');
    document.head.appendChild(st);
  }
  function _showAnnounce(ann) {
    try {
      if (!ann || !ann.message) {
        var gone = document.getElementById('_tl_announce_overlay');
        if (gone) gone.remove();
        return;
      }
      var _annTs = ann.ts || 0;
      if (_annTs && _annTs <= _annSeenTs) return;
      _ensureAnnounceStyle();
      const old = document.getElementById('_tl_announce_overlay');
      if (old) old.remove();
      const level = ann.level || 'info';
      const meta = {
        info:    { icon: 'ℹ️', title: ann.title || 'Thông báo', grad: 'linear-gradient(135deg,#4facfe 0%,#00f2fe 100%)', btn: 'Đã hiểu' },
        warn:    { icon: '⚠️', title: ann.title || 'Cảnh báo', grad: 'linear-gradient(135deg,#f6d365 0%,#fda085 100%)', btn: 'Đã hiểu' },
        error:   { icon: '⛔', title: ann.title || 'Thông báo hệ thống', grad: 'linear-gradient(135deg,#f5576c 0%,#f093fb 100%)', btn: 'Đã hiểu' },
        blocked: { icon: '🚫', title: ann.title || 'Thông báo chặn', grad: 'linear-gradient(135deg,#2b2d42 0%,#11131f 100%)', btn: null }
      }[level] || { icon: 'ℹ️', title: ann.title || 'Thông báo', grad: 'linear-gradient(135deg,#4facfe,#00f2fe)', btn: 'Đã hiểu' };
      const overlay = document.createElement('div');
      overlay.id = '_tl_announce_overlay';
      const card = document.createElement('div');
      card.className = 'tl-ann-card';
      card.style.background = meta.grad;
      const tag = document.createElement('div');
      tag.className = 'tl-ann-tag';
      tag.textContent = 'Server thông báo';
      const icon = document.createElement('div');
      icon.className = 'tl-ann-icon';
      icon.textContent = meta.icon;
      const title = document.createElement('div');
      title.className = 'tl-ann-title';
      title.textContent = meta.title;
      const msg = document.createElement('div');
      msg.className = 'tl-ann-msg';
      msg.textContent = String(ann.message || '');
      card.appendChild(tag); card.appendChild(icon); card.appendChild(title); card.appendChild(msg);
      if (meta.btn) {
        const foot = document.createElement('div');
        foot.className = 'tl-ann-foot';
        const btn = document.createElement('button');
        btn.className = 'tl-ann-btn';
        btn.textContent = meta.btn;
        btn.onclick = function () { _annSeenTs = _annTs || Date.now(); overlay.remove(); };
        foot.appendChild(btn);
        card.appendChild(foot);
        overlay.addEventListener('click', function (e) { if (e.target === overlay) { _annSeenTs = _annTs || Date.now(); overlay.remove(); } });
      }
      overlay.appendChild(card);
      document.body.appendChild(overlay);
    } catch (_) {}
  }
  function _teardownMainVisualForTheme() {
    try {
      [ 'tl-panel', 'tl-floatBtn', 'tl-ans-block', 'tl-conn-fx-bar', 'tl-conn-fx-petals', 'tl-conn-fx-shine' ].forEach(function (id) {
        const el = document.getElementById(id);
        if (el) el.remove();
      });
      const uiStyle = document.getElementById('tl-ui-style');
      if (uiStyle) uiStyle.remove();
    } catch (_) {}
  }
  function applyThemeLive(newTheme, opts) {
    CURRENT_THEME = 'default';
    _tlSetTheme('default');
    const lockStyle = document.getElementById('tl-lock-style');
    if (lockStyle) lockStyle.textContent = getLockScreenStyles();
    _refreshThemeCards('default');
  }
  const UI_THEME_LIST = UI_THEME_IDS;
  function _postUiTheme(t) {
    (async function () {
      try {
        const k = CURRENT_KEY || _sLS.get(LS_KEY) || '';
        if (!k || !t) return;
        const r = await gmPost('/ui-theme', { key: k, hwid: getHWID(), theme: t });
        if (r && r.payload && _secSession.token) {
          try {
            const dec = await _decryptAnswers(r.payload, _secSession.token);
            if (dec && dec.colors) { window.__TL_THEME_OVERRIDE = window.__TL_THEME_OVERRIDE || {}; window.__TL_THEME_OVERRIDE[dec.theme] = dec.colors; }
          } catch (_) {}
        }
      } catch (_) {}
    })();
  }
  function _refreshThemeCards(t) {
    try {
      document.querySelectorAll('.tl-tc').forEach(function (c) {
        c.classList.toggle('active', c.dataset.t === t);
      });
    } catch (_) {}
  }
  function _applyRemoteTheme(t) {
    if (!t || UI_THEME_LIST.indexOf(t) < 0) return;
    if (t === CURRENT_THEME) { _refreshThemeCards(t); return; }
    _tlSetTheme(t);
    applyThemeLive(t);
  }
  try {
    window.addEventListener('tl:theme', function (e) {
      try {
        if (!e || !e.detail || e.detail.source === 'main') return;
        if (UI_THEME_IDS.indexOf(e.detail.theme) >= 0 && e.detail.theme !== CURRENT_THEME) applyThemeLive(e.detail.theme);
      } catch (_) {}
    });
  } catch (_) {}
  let _secSession = {
    token: null,
    exp: 0,
    fpHash: null,
    seq: 1
  };
  let _apiPrefixCache = null;
  let _heartbeatTimer = null;
  let _heartbeatFail = 0;
  let _answersShown = false;
  let _processInflight = false;
  let _processStartedAt = 0;
  const PROCESS_WAIT_BANK_MS = 60000;
  const _ENC_PFX = '_E5_';
  function _lsXor(value) {
    if (!value) return '';
    try {
      const k = getHWID() + API_SECRET.slice(0, 10);
      let r = '';
      for (let i = 0; i < value.length; i++) r += String.fromCharCode(value.charCodeAt(i) ^ k.charCodeAt(i % k.length));
      return _ENC_PFX + btoa(unescape(encodeURIComponent(r)));
    } catch (_) {
      return value;
    }
  }
  function _lsUnxor(encoded) {
    if (!encoded) return null;
    if (!encoded.startsWith(_ENC_PFX)) return encoded;
    try {
      const v = decodeURIComponent(escape(atob(encoded.slice(_ENC_PFX.length))));
      const k = getHWID() + API_SECRET.slice(0, 10);
      let r = '';
      for (let i = 0; i < v.length; i++) r += String.fromCharCode(v.charCodeAt(i) ^ k.charCodeAt(i % k.length));
      return r;
    } catch (_) {
      return encoded;
    }
  }
  const _lsFallbackMem = new Map();
  const _sLS = {
    get: key => {
      try {
        const v = _lsUnxor(localStorage.getItem(key));
        if (v !== null && v !== undefined) return v;
      } catch (_) {}
      try {
        const raw = sessionStorage.getItem(key);
        if (raw !== null && raw !== undefined) return _lsUnxor(raw);
      } catch (_) {}
      return _lsFallbackMem.has(key) ? _lsFallbackMem.get(key) : null;
    },
    set: (key, v) => {
      const val = v ? _lsXor(v) : '';
      try { localStorage.setItem(key, val); _lsFallbackMem.delete(key); return; } catch (_) {}
      try { sessionStorage.setItem(key, val); _lsFallbackMem.delete(key); return; } catch (_) {}
      _lsFallbackMem.set(key, v);
    },
    del: key => {
      try { localStorage.removeItem(key); } catch (_) {}
      try { sessionStorage.removeItem(key); } catch (_) {}
      _lsFallbackMem.delete(key);
    }
  };
  async function _encryptPayload(data, hint) {
    const enc = __tlEnc, c = _cryptoObj();
    const iv = c.getRandomValues(new Uint8Array(12));
    const ts = Math.floor(Date.now() / 1e3);
    const nonce = Array.from(c.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
    const rawKey = enc.encode(API_SECRET + (hint || '') + (ts >>> 7).toString(16));
    const baseKey = await c.subtle.importKey('raw', rawKey, 'PBKDF2', false, [ 'deriveBits' ]);
    const bits = await c.subtle.deriveBits({
      name: 'PBKDF2',
      salt: enc.encode('tl5req' + nonce),
      iterations: 1200,
      hash: 'SHA-256'
    }, baseKey, 256);
    const aesKey = await c.subtle.importKey('raw', bits, {
      name: 'AES-GCM'
    }, false, [ 'encrypt' ]);
    const ct = new Uint8Array(await c.subtle.encrypt({
      name: 'AES-GCM',
      iv: iv
    }, aesKey, enc.encode(JSON.stringify(data))));
    const b64 = a => btoa(String.fromCharCode(...a));
    return {
      _e: 5,
      iv: b64(iv),
      d: b64(ct.slice(0, -16)),
      t: b64(ct.slice(-16)),
      ts: ts,
      n: nonce
    };
  }
  async function _decryptPayload(env, hint) {
    const enc = __tlEnc, c = _cryptoObj();
    const iv = _b64ToBytes(env.iv), data = _b64ToBytes(env.d), tag = _b64ToBytes(env.t);
    const ct = new Uint8Array(data.length + tag.length);
    ct.set(data); ct.set(tag, data.length);
    const ts = env.ts, nonce = env.n;
    const rawKey = enc.encode(API_SECRET + (hint || '') + (ts >>> 7).toString(16));
    const baseKey = await c.subtle.importKey('raw', rawKey, 'PBKDF2', false, [ 'deriveBits' ]);
    const bits = await c.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode('tl5req' + nonce), iterations: 1200, hash: 'SHA-256' }, baseKey, 256);
    const aesKey = await c.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, [ 'decrypt' ]);
    const pt = await c.subtle.decrypt({ name: 'AES-GCM', iv: iv }, aesKey, ct);
    return JSON.parse(new TextDecoder().decode(pt));
  }
  let _guardActive = false;
  let _guardTimer = null;
  let _guardBC = null;
  let _preScanHook = null;
  let _hookStrike = 0;
  const _GUARD_START_TS = Date.now();
  const _GUARD_LS = [ '_tl_conn_key', '_tl_conn_type', '_tl_conn_exp' ]; 
  const _GUARD_UI = [ 'tl-conn-overlay', 'tl-panel', 'tl-floatBtn', 'tl-ui-style', 'tl-lock-style', 'tiep-modal-style', 'tiep-modal-overlay' ];
  let _dtStrikes = 0;
  function _wipeCodeCaches() {
    ['_tl_menu_enc_v1', '_tl_menu_enc_v2', '_tl_menu_enc_v3', '_tl_menu_enc_v4', '_tl_hook_src_v1', '_tl_hook_src_v2'].forEach(function (k) { try { localStorage.removeItem(k); } catch (_) {} });
    try { if (typeof GM_deleteValue === 'function') { GM_deleteValue('_tl_menu_enc_v2'); GM_deleteValue('_tl_hook_src_v1'); } } catch (_) {}
  }
  function _showGuardWarning(reason) {
    try {
      _purgeMainUI();
      let w = document.getElementById('_tl_guard_warn');
      if (!w) {
        w = document.createElement('div');
        w.id = '_tl_guard_warn';
        w.style.cssText = 'position:fixed;top:8px;left:8px;right:8px;z-index:2147483646;background:rgba(60,10,20,.94);color:#fecdd3;border:1px solid #f472b6;border-radius:12px;padding:10px 14px;font:12px/1.5 system-ui,sans-serif;box-shadow:0 0 30px rgba(244,114,182,.35)';
        (document.body || document.documentElement).appendChild(w);
      }
      w.textContent = '🛠 ' + (reason || 'Phát hiện công cụ kiểm tra — đã tạm xoá code cache và ẩn giao diện.');
    } catch (_) {}
  }
  function _selfDestruct(reason) {
    try {
      _dtStrikes = 99;
      _purgeClientState();
      _purgeMainUI();
      _wipeCodeCaches();
      _showGuardWarning(reason);
    } catch (_) {}
  }
  let _banState = {
    active: false,
    timer: null,
    reason: ''
  };
  function _showBanScreen(reason) {
    const render = () => {
      try {
        const ex = document.getElementById('_tl_ban_overlay');
        if (ex) ex.remove();
        const o = document.createElement('div');
        o.id = '_tl_ban_overlay';
        o.style.cssText = 'position:fixed!important;top:0!important;left:0!important;width:100vw!important;height:100vh!important;background:rgba(0,0,0,0.96)!important;z-index:2147483647!important;display:flex!important;align-items:center!important;justify-content:center!important;font-family:monospace!important;';
        o.innerHTML = '<div style="background:#0d0d0d;border:2px solid #ef233c;border-radius:16px;padding:36px 32px;max-width:430px;text-align:center;box-shadow:0 0 80px rgba(239,35,60,0.6),0 0 160px rgba(239,35,60,0.15);">' + '<div style="font-size:52px;margin-bottom:14px;">🚨</div>' + '<style>@keyframes _tlBlink{50%{opacity:0}}#_tl_ban_overlay .glitch{animation:_tlBlink 0.75s step-end infinite;}</style>' + '<div class="glitch" style="font-family:\'Courier New\',monospace;font-size:16px;font-weight:900;color:#ef233c;text-transform:uppercase;letter-spacing:3px;margin-bottom:14px;">⚠ Thiết bị / IP đã bị khoá</div>' + '<div style="color:rgba(255,255,255,0.78);font-size:12.5px;line-height:1.9;margin-bottom:14px;">' + (reason || 'Phát hiện môi trường không hợp lệ.') + '<br>Liên hệ admin để được mở khoá.</div>' + '<div id="_tl_ban_status" style="color:#ffc107;font-size:11.5px;line-height:1.8;">🔄 Đang kiểm tra mỗi 15 giây...<br>Chỉ khi <b style="color:#00e676;">admin mở khoá trong panel server</b> rồi F5 trang mới dùng lại được.</div>' + '<div style="color:rgba(239,35,60,0.45);font-size:9px;letter-spacing:2px;font-family:\'Courier New\',monospace;margin-top:16px;">THIÊN TAI TÙ TỘI // BAN LOCK v7.0 (CHỈ ADMIN MỞ)</div>' + '</div>';
        document.body.appendChild(o);
      } catch (_) {}
    };
    if (document.body) render(); else document.addEventListener('DOMContentLoaded', render);
  }
  function _purgeClientState() {
    try {
      const kill = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && (k.indexOf('_tl_') === 0 || k.indexOf('_tiep_') === 0)) kill.push(k);
      }
      kill.forEach(k => { try { localStorage.removeItem(k); } catch (_) {} });
    } catch (_) {}
    try {
      [ 'tl-panel', 'tl-floatBtn', 'tl-conn-overlay', 'tl-ui-style', 'tl-lock-style', '_tl_ban_overlay', 'tiep-modal-overlay', 'tiep-modal-style', 'tl-ans-block', 'tl-conn-fx-bar', 'tl-conn-fx-petals', '_tl_announce_overlay', '_tl-announce-style' ].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.remove();
      });
    } catch (_) {}
    try {
      CURRENT_KEY = null;
      KEY_STATUS = { valid: false, type: null, expires_at: null };
      _secSession = { token: null, exp: 0, fpHash: null, seq: 1 };
      CURRENT_DEVICE = '';
    } catch (_) {}
  }
  function _purgeMainUI() {
    try {
      [ 'tl-panel', 'tl-floatBtn', 'tl-ans-block', 'tl-conn-fx-bar', 'tl-conn-fx-petals', 'tl-ui-style', 'tiep-modal-overlay', 'tiep-modal-style' ].forEach(function (id) {
        const el = document.getElementById(id);
        if (el) el.remove();
      });
    } catch (_) {}
    try { if (_bankFallbackTimer) { clearTimeout(_bankFallbackTimer); _bankFallbackTimer = null; } } catch (_) {}
    try {
      if (typeof SESSION !== 'undefined') {
        SESSION.raw_questions = [];
        SESSION.bankAnswers = [];
        SESSION.ansFileAnswers = [];
      }
    } catch (_) {}
  }
  try {
    window.__tlTeardownMain = function () {
      try { _purgeMainUI(); } catch (_) {}
    };
  } catch (_) {}
  try {
    var __blockCopy = function (e) { try { e.preventDefault(); e.stopPropagation(); } catch (_) {} };
    ['contextmenu', 'copy', 'cut', 'dragstart'].forEach(function (ev) {
      document.addEventListener(ev, function (e) {
        var t = e && e.target;
        if (t && t.closest && t.closest('#tl-panel,#tl-floatBtn,#tiep-modal-overlay,#_tl_ban_overlay')) __blockCopy(e);
      }, true);
    });
    document.addEventListener('keydown', function (e) {
      if (!e) return;
      var k = (e.key || '').toLowerCase();
      if ((e.ctrlKey || e.metaKey) && ['c', 'u', 's', 'p', 'i', 'f'].indexOf(k) >= 0) {
        var t = e.target;
        if (t && t.closest && t.closest('#tl-panel,#tl-floatBtn')) __blockCopy(e);
      }
    }, true);
  } catch (_) {}
  function _selfUninstallScript() {
    try {
      const kill = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && (k.indexOf('_tl_') === 0 || k.indexOf('_tiep_') === 0 || k.indexOf('__tl_') === 0)) kill.push(k);
      }
      kill.forEach(k => {
        try { localStorage.removeItem(k); } catch (_) {}
        try { if (typeof GM_deleteValue === 'function') GM_deleteValue(k); } catch (_) {}
      });
    } catch (_) {}
    try {
      [ 'tl-panel', 'tl-floatBtn', 'tl-conn-overlay', 'tl-conn-panel', 'tl-ui-style', 'tl-lock-style', '_tl_ban_overlay', 'tiep-modal-overlay', 'tiep-modal-style', 'tl-ans-block', 'tl-conn-fx-bar', 'tl-conn-fx-petals', '_tl_announce_overlay', '_tl-announce-style', '__tl_qbridge', '_tl_dt_soft_lock', 'tl-main-success-chip' ].forEach(id => {
        const el = document.getElementById(id);
        if (el && el.remove) el.remove();
      });
    } catch (_) {}
    try {
      if (_heartbeatTimer) { clearInterval(_heartbeatTimer); _heartbeatTimer = null; }
      if (_bankFallbackTimer) { clearTimeout(_bankFallbackTimer); _bankFallbackTimer = null; }
      if (_bankNavTimer) { clearInterval(_bankNavTimer); _bankNavTimer = null; }
      if (_guardTimer) { clearInterval(_guardTimer); _guardTimer = null; }
    } catch (_) {}
    try {
      CURRENT_KEY = null;
      KEY_STATUS = { valid: false, type: null, expires_at: null };
      _banState.active = false;
      _secSession = { token: null, exp: 0, fpHash: null, seq: 1 };
    } catch (_) {}
    try {
      const uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window;
      if (uw) { delete uw.__kv_q_buf; delete uw.__tl_hooked; }
    } catch (_) {}
    try { localStorage.removeItem('_tl_menu_enc_v1'); } catch (_) {}
    try { window.dispatchEvent(new CustomEvent('tl:key-cleared')); } catch (_) {}
  }
  function _banPollOnce() {
    (async () => {
      try {
        const r = await gmPost('/lock-status', { hwid: getHWID() });
        _showAnnounce(r && r.announce);
        if (r && (r.revoked || r.banned)) {
          _purgeClientState();
          const el = document.getElementById('_tl_ban_status');
          if (el) el.innerHTML = '🔄 Thiết bị/IP đang bị khoá — <b>chỉ admin mở khoá trong panel server</b> mới dùng lại được.';
          return;
        }
        if (r && r.locked === false && !r.banned && !r.revoked) {
          _exitBanMode();
          return;
        }
        const el2 = document.getElementById('_tl_ban_status');
        if (el2) el2.innerHTML = '🔄 Vẫn đang chờ admin mở khoá... (tự kiểm tra lại sau 15 giây)';
      } catch (_) {
      }
    })();
  }
  function _enterBanMode(reason) {
    if (_banState.active) return;
    _banState.active = true;
    _banState.reason = reason || '';
    try { _purgeClientState(); } catch (_) {}
    try {
      if (_heartbeatTimer) {
        clearInterval(_heartbeatTimer);
        _heartbeatTimer = null;
      }
    } catch (_) {}
    try {
      if (_guardTimer) {
        clearInterval(_guardTimer);
        _guardTimer = null;
      }
    } catch (_) {}
    try {
      if (_guardBC) {
        _guardBC.close();
        _guardBC = null;
      }
    } catch (_) {}
    [ 'tl-panel', 'tl-floatBtn', 'tl-conn-overlay', 'tiep-modal-overlay' ].forEach(id => {
      try {
        const el = document.getElementById(id);
        if (el) el.remove();
      } catch (_) {}
    });
    CURRENT_KEY = null;
    KEY_STATUS = {
      valid: false,
      type: null,
      expires_at: null
    };
    try {
      _secSession = {
        token: null,
        exp: 0,
        fpHash: null,
        seq: 1
      };
    } catch (_) {}
    _showBanScreen(reason);
    _banState.timer = setInterval(_banPollOnce, 15e3);
    setTimeout(_banPollOnce, 5e3);
  }
  function _exitBanMode() {
    if (!_banState.active) return;
    _banState.active = false;
    try {
      if (_banState.timer) {
        clearInterval(_banState.timer);
        _banState.timer = null;
      }
    } catch (_) {}
    try {
      const el = document.getElementById('_tl_ban_overlay');
      if (el) el.remove();
    } catch (_) {}
    setTimeout(() => {
      try {
        window.location.reload();
      } catch (_) {}
    }, 800);
  }
  let _remoteLockState = {
    active: false,
    timer: null,
    reason: '',
    reported: false
  };
  function _rlSendReport(reason) {   }
  function _showRemoteLockScreen(reason) {   }
  function _remoteLockPollOnce() {   }
  function _enterRemoteLock(reason) {   }
  function _exitRemoteLock() {   }
  function _isOwnHook(fn) {
    try { return !!(fn && (fn.__kvOwn || fn.__tlOwnHook)); } catch (_) { return false; }
  }
  function _detectHookNow() {
    try {
      if (_isMobileUA()) return null;
      var uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window;
      function natOf(fn) { try { return Function.prototype.toString.call(fn) || ''; } catch (_) { return ''; } }
      if (navigator.webdriver) return 'webdriver';
      try {
        if (uw.fetch && !_isOwnHook(uw.fetch) && natOf(uw.fetch).indexOf('[native code]') < 0) return 'fetch_hooked';
      } catch (_) {}
      try {
        var openFn = XMLHttpRequest.prototype.open;
        if (openFn && !_isOwnHook(openFn) && natOf(openFn).indexOf('[native code]') < 0) return 'xhr_open_hooked';
      } catch (_) {}
    } catch (_) {}
    return null;
  }
  function _devtoolsOpen() {
    try {
      if (navigator.webdriver) return true;
      if (window.__VUE_DEVTOOLS_GLOBAL_HOOK__ || window.__REACT_DEVTOOLS_GLOBAL_HOOK__ || window.__inspector) return true;
      if ((window.outerWidth - window.innerWidth) > 160 || (window.outerHeight - window.innerHeight) > 200) return true;
      var t0 = performance.now();
      debugger;
      if ((performance.now() - t0) > 60) return true;
    } catch (_) {}
    return false;
  }
  _preScanHook = null;
  function _initGuardBC() {
    try {
      const chName = '_tltg_' + API_SECRET.slice(0, 8);
      _guardBC = new BroadcastChannel(chName);
      _guardBC.onmessage = evt => {
        try {
          if (evt && evt.data && evt.data.t === 'TL_HB') {}
        } catch (_) {}
      };
      setTimeout(() => {
        try {
          if (_guardBC) _guardBC.postMessage({
            t: 'TL_HB',
            ts: Date.now()
          });
        } catch (_) {}
      }, 700);
      setInterval(() => {
        try {
          if (_guardBC) _guardBC.postMessage({
            t: 'TL_HB',
            ts: Date.now()
          });
        } catch (_) {}
      }, 15e3);
    } catch (_) {
      _initGuardLS();
    }
  }
  let _guardTsMemo = 0; 
  function _initGuardLS() {
    _guardTsMemo = Date.now();
    setInterval(() => { try { _guardTsMemo = Date.now(); } catch (_) {} }, 2500);
  }
  let _scanStrikes = 0;
  let _dtLocked = false;
  let _dtSoftEl = null;
  function _softDevLock(on) {
    try {
      if (on && !_dtSoftEl) {
        const d = document.createElement('div');
        d.id = '_tl_dt_soft_lock';
        d.style.cssText = 'position:fixed;inset:0;z-index:2147483646;background:rgba(20,6,12,.92);color:#fbcfe8;display:flex;align-items:center;justify-content:center;padding:24px;font:14px/1.6 system-ui,sans-serif;';
        d.innerHTML = '<div style="max-width:400px;text-align:center;background:#3b0a24;border:1px solid #f472b6;border-radius:14px;padding:26px"><div style="font-size:34px;margin-bottom:8px">🛠️</div><div style="font-weight:800;margin-bottom:8px">Đang phát hiện công cụ nhà phát triển</div><div style="font-size:13px;opacity:.85">Vui lòng đóng DevTools/cửa sổ kiểm tra — script sẽ tự hoạt động lại ngay.</div></div>';
        (document.body || document.documentElement).appendChild(d);
        _dtSoftEl = d;
      } else if (!on && _dtSoftEl) { try { _dtSoftEl.remove(); } catch (_) {} _dtSoftEl = null; }
    } catch (_) {}
  }
  function _startPeriodicScan() {
    setInterval(function () {
      try {
        if (CURRENT_KEY && !_isMobileUA()) {
          const hookReason = _detectHookNow();
          if (hookReason) {
            _scanStrikes++;
            gmPost('/lock-report', { hwid: getHWID(), reason: 'hook:' + hookReason }).catch(function () {});
            if (_scanStrikes >= 2 && !_banState.active) {
              try { _purgeClientState(); } catch (_) {}
              _enterBanMode('Phát hiện hook/dump môi trường (' + hookReason + ') — tạm khoá đến khi đóng công cụ.');
            }
          } else {
            _scanStrikes = Math.max(0, _scanStrikes - 1);
          }
        }
      } catch (_) {}
      try {
        const open = _devtoolsOpen();
        if (open && !_isMobileUA()) {
          _dtStrikes++;
          if (_dtStrikes >= 2 && !_banState.active) { try { _selfDestruct('devtools-open'); } catch (_) {} }
        } else { _dtStrikes = Math.max(0, _dtStrikes - 1); }
        gmPost('/devtools-report', { hwid: getHWID(), open: open ? 1 : 0 }).then(function (r) {
          if (r && r.locked && !_dtLocked) {
            _dtLocked = true;
            _softDevLock(true);
          } else if ((!r || !r.locked) && _dtLocked) {
            _dtLocked = false;
            _softDevLock(false);
          }
        }).catch(function () {});
      } catch (_) {}
    }, 6000);
  }
  function _initGuard() {
    try { _initGuardBC(); } catch (_) {}
    try { _initGuardLS(); } catch (_) {}
    try { _startPeriodicScan(); } catch (_) {}
  }
  function _isMobileUA() {
    try {
      return /android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview/i.test(navigator.userAgent || '');
    } catch (_) { return false; }
  }
  function _cryptoObj() {
    return typeof crypto !== 'undefined' ? crypto : window.crypto;
  }
  function _jsSha256Bytes(msg) {
    function rotr(n, x) { return (x >>> n) | (x << (32 - n)); }
    var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    var bytes = Array.from(typeof msg === 'string' ? new TextEncoder().encode(msg) : (Array.isArray(msg) ? msg : []));
    var bitLen = bytes.length * 8;
    bytes = bytes.slice();
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (var i = 7; i >= 0; i--) bytes.push((bitLen >>> (i * 8)) & 0xff);
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for (var block = 0; block < bytes.length; block += 64) {
      var W = [];
      for (var t = 0; t < 16; t++) W[t] = ((bytes[block + t * 4] << 24) | (bytes[block + t * 4 + 1] << 16) | (bytes[block + t * 4 + 2] << 8) | bytes[block + t * 4 + 3]) >>> 0;
      for (t = 16; t < 64; t++) {
        var s0 = rotr(7, W[t - 15]) ^ rotr(18, W[t - 15]) ^ (W[t - 15] >>> 3);
        var s1 = rotr(17, W[t - 2]) ^ rotr(19, W[t - 2]) ^ (W[t - 2] >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + K[t] + W[t]) | 0;
        var S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return H.map(function(x) {
      var s = '';
      for (var bb = 0; bb < 4; bb++) s += ((x >>> (24 - bb * 8)) & 0xff).toString(16).padStart(2, '0');
      return s;
    }).join('');
  }
  function _jsHmacHex(keyStr, msgStr) {
    var enc = new TextEncoder();
    var key = Array.from(enc.encode(String(keyStr || '')));
    if (key.length > 64) {
      var h = _jsSha256Bytes(key);
      key = [];
      for (var i = 0; i < 32; i++) key.push(parseInt(h.substr(i * 2, 2), 16));
    }
    while (key.length < 64) key.push(0);
    var ipad = key.map(function(b) { return b ^ 0x36; });
    var opad = key.map(function(b) { return b ^ 0x5c; });
    var innerHex = _jsSha256Bytes(ipad.concat(Array.from(enc.encode(String(msgStr || '')))));
    var innerBytes = [];
    for (var j = 0; j < 32; j++) innerBytes.push(parseInt(innerHex.substr(j * 2, 2), 16));
    return _jsSha256Bytes(opad.concat(innerBytes));
  }
  async function _hmacHex(secret, str) {
    const enc = __tlEnc, c = _cryptoObj();
    try {
      if (c && c.subtle) {
        const key = await c.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [ 'sign' ]);
        const sig = await c.subtle.sign('HMAC', key, enc.encode(str));
        return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
      }
    } catch (_) {}
    return _jsHmacHex(secret, str);
  }
  async function _apiPrefix() {
    if (!_apiPrefixCache) _apiPrefixCache = '/' + (await _hmacHex(API_SECRET, 'godmode:api:prefix:v4')).slice(0, 12);
    return _apiPrefixCache;
  }
  async function _signReq(bodyStr, sessionTok) {
    const c = _cryptoObj(), enc = new TextEncoder;
    const ts = Math.floor(Date.now() / 1e3).toString();
    let nonce = '';
    try { nonce = Array.from(c.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join(''); } catch (_) {
      nonce = Array.from(new Uint8Array(8), function() { return Math.floor(Math.random() * 256).toString(16).padStart(2, '0'); }).join('');
    }
    let bodyHash = '', sign = '', subtleOk = false;
    try {
      if (c && c.subtle) {
        const bodyHashBuf = await c.subtle.digest('SHA-256', enc.encode(bodyStr || ''));
        bodyHash = Array.from(new Uint8Array(bodyHashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
        const hmacKey = await c.subtle.importKey('raw', enc.encode(API_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, [ 'sign' ]);
        const sigBuf = await c.subtle.sign('HMAC', hmacKey, enc.encode(ts + '|' + nonce + '|' + bodyHash + '|' + (sessionTok || '')));
        sign = Array.from(new Uint8Array(sigBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
        subtleOk = true;
      }
    } catch (_) {}
    if (!subtleOk) {
      bodyHash = _jsSha256Bytes(bodyStr || '');
      sign = _jsHmacHex(API_SECRET, ts + '|' + nonce + '|' + bodyHash + '|' + (sessionTok || ''));
    }
    return { 'X-Ts': ts, 'X-Nonce': nonce, 'X-Sign': sign };
  }
  function _collectDevice() {
    const ua = navigator.userAgent || '';
    const isAndroid = /android/i.test(ua);
    const isIOS = /iphone|ipad|ipod/i.test(ua);
    let model = '';
    if (isAndroid) {
      const m = ua.match(/;\s*([^;)]+?)\s+Build\//i) || ua.match(/android\s+[^;)]+;\s*([^;)]+)/i);
      model = m ? m[1].trim() : '';
    } else if (isIOS) {
      model = /ipad/i.test(ua) ? 'iPad' : /ipod/i.test(ua) ? 'iPod' : 'iPhone';
      if (/focus/i.test(ua)) model += ' (Focus)';
    }
    const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    return {
      os: isAndroid ? 'Android' : isIOS ? 'iOS' : navigator.platform || 'Unknown',
      model: model || '',
      brand: '',
      isMobile: isAndroid || isIOS,
      touchPoints: navigator.maxTouchPoints || 0,
      cores: navigator.hardwareConcurrency || 0,
      memory: navigator.deviceMemory || 0,
      screen: `${screen.width}x${screen.height}`,
      pixelRatio: window.devicePixelRatio || 1,
      connection: conn ? conn.effectiveType || '' : '',
      vendor: navigator.vendor || '',
      language: navigator.language || '',
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
      webdriver: !!navigator.webdriver
    };
  }
  function _collectFP() {
    return {
      ua: navigator.userAgent,
      platform: navigator.platform || '',
      language: navigator.language || '',
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
      webdriver: !!navigator.webdriver,
      hardwareConcurrency: navigator.hardwareConcurrency || 0,
      deviceMemory: navigator.deviceMemory || 0,
      maxTouchPoints: navigator.maxTouchPoints || 0,
      screen: `${screen.width}x${screen.height}`,
      colorDepth: screen.colorDepth,
      pixelRatio: window.devicePixelRatio || 1
    };
  }
  function _collectEnv() {
    const env = {};
    try {
      const nativeSrc = Function.prototype.toString;
      const openFn = XMLHttpRequest.prototype.open;
      const sendFn = XMLHttpRequest.prototype.send;
      const fetchFn = (typeof fetch === 'function') ? fetch : null;
      const ownOpen = !!(openFn && (openFn.__kvOwn || openFn.__tlOwnHook));
      const ownSend = !!(sendFn && (sendFn.__kvOwn || sendFn.__tlOwnHook));
      const ownFetch = !!(fetchFn && (fetchFn.__kvOwn || fetchFn.__tlOwnHook));
      env.ownHook = ownOpen || ownSend || ownFetch; 
      env.xhrHooked = !env.ownHook && (
        (openFn && nativeSrc.call(openFn).indexOf('[native code]') === -1) ||
        (sendFn && nativeSrc.call(sendFn).indexOf('[native code]') === -1)
      );
      env.fetchHooked = !!(fetchFn && !ownFetch && nativeSrc.call(fetchFn).indexOf('[native code]') === -1);
      env.nativeFetch = !!(fetchFn && ownFetch);
      env.gmLeak = Object.getOwnPropertyNames(window).some(function (n) { return /^GM_|^gm_/.test(n); });
      const nativeText = (fn) => { try { return nativeSrc.call(fn); } catch (_) { return ''; } };
      env.nativeBtoa = typeof btoa === 'function' && nativeText(btoa).indexOf('[native code]') >= 0;
      env.nativeAtob = typeof atob === 'function' && nativeText(atob).indexOf('[native code]') >= 0;
      env.nativeJsonParse = typeof JSON !== 'undefined' && nativeText(JSON.parse).indexOf('[native code]') >= 0;
      env.nativeSetTimeout = typeof setTimeout === 'function' && nativeText(setTimeout).indexOf('[native code]') >= 0;
      env.lsHooked = typeof Storage !== 'undefined' && Storage.prototype && nativeText(Storage.prototype.getItem).indexOf('[native code]') < 0;
      env.devtoolsExt = [ '__VUE_DEVTOOLS_GLOBAL_HOOK__', '__REACT_DEVTOOLS_GLOBAL_HOOK__', '__inspector', '__nightmare' ].some(function (k) { return !!window[k]; });
      env.devtools = (window.outerWidth && window.innerWidth && Math.abs(window.outerWidth - window.innerWidth) > 160)
        || (window.outerHeight && window.innerHeight && Math.abs(window.outerHeight - window.innerHeight) > 160);
      try {
        const t0 = performance.now();
        debugger;
        if (performance.now() - t0 > 80) env.devtools = true;
      } catch (_) {}
    } catch (_) {}
    return env;
  }
  async function _deriveKey(sessionToken) {
    const k = (sessionToken || '') + '|' + API_SECRET;
    if (__connDeriveMemo.k === k && __connDeriveMemo.v) return __connDeriveMemo.v;
    const c = _cryptoObj();
    const baseKey = await c.subtle.importKey('raw', __tlEnc.encode(k), 'PBKDF2', false, [ 'deriveBits' ]);
    const bits = await c.subtle.deriveBits({
      name: 'PBKDF2',
      salt: __tlEnc.encode('godmode-v4-salt'),
      iterations: 20000,
      hash: 'SHA-256'
    }, baseKey, 256);
    const key = await c.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, [ 'decrypt' ]);
    __connDeriveMemo.k = k; __connDeriveMemo.v = key;
    return key;
  }
  function _b64ToBytes(b64) {
    const bin = atob(b64);
    return Uint8Array.from(bin, x => x.charCodeAt(0));
  }
  async function _decryptAnswers(payload, sessionToken) {
    const c = _cryptoObj();
    const key = await _deriveKey(sessionToken);
    const iv = _b64ToBytes(payload.iv), data = _b64ToBytes(payload.data), tag = _b64ToBytes(payload.tag);
    const buf = new Uint8Array(data.length + tag.length);
    buf.set(data);
    buf.set(tag, data.length);
    const plain = await c.subtle.decrypt({
      name: 'AES-GCM',
      iv: iv
    }, key, buf);
    return JSON.parse(__tlDec.decode(plain));
  }
  async function _installClientDecoder(payload, sessionToken) {
    if (!payload || !sessionToken) return;
    try {
      const dec = await _decryptAnswers(payload, sessionToken);
      if (dec && dec.src) {
        new Function(dec.src)();
        SESSION.clientDecode = true;
      }
    } catch (_) {}
  }
  async function _ensureSession(key, hwid) {
    if (_secSession.token && _secSession.exp > Date.now()) return _secSession.token;
    if (!key) throw new Error('Thiếu key — không thể xác thực phiên');
    const r = await gmPost('/attest', {
      key: key,
      hwid: hwid || getHWID(),
      fp: _collectFP(),
      device: _collectDevice(),
      env: _collectEnv(),
      clientVersion: 55,
      connectorVersion: 55
    });
    if (!r.success) throw new Error(r.message || r.error || 'Xác thực thiết bị/mạng thất bại (HTTP ' + (r._httpStatus || 0) + ') — xem panel admin log để biết lý do)');
    if (r && r.scriptOff) { try { _selfUninstallScript(); } catch (_) {} throw new Error('Admin đã tắt Unlock Tampermonkey script.'); }
    _showAnnounce(r && r.announce);
    _secSession = {
      token: r.session,
      exp: Date.now() + (r.expiresIn - 30) * 1e3,
      fpHash: r.fpHash,
      seq: 1
    };
    if (r.device) CURRENT_DEVICE = r.device;
    if (r && r.clientDecoder) {
      await _installClientDecoder(r.clientDecoder, r.session);
    }
    return r.session;
  }
  function _startHeartbeat() {
    if (_heartbeatTimer) return;
    _heartbeatTimer = setInterval(async () => {
      if (!CURRENT_KEY) return;
      let r = null;
      try {
        r = await gmPost('/heartbeat', {
          key: CURRENT_KEY,
          hwid: getHWID(),
          fp: _collectFP(),
          device: _collectDevice(),
          env: _collectEnv(),
          clientVersion: 55,
          connectorVersion: 55
        });
      } catch (e) {
        _heartbeatFail++;
        _setServerOnline(false);
        if (_heartbeatFail >= 10) {
          addLog('⚠️ Mạng yếu/mất kết nối server — giữ nguyên phiên, tự thử lại nhịp sau (không phải ban, không xoá key).', 'warn');
          _heartbeatFail = 0;
        }
        return;
      }
      if (r && r.revoked) {
        _purgeClientState();
        _enterBanMode('Server thu hồi quyền: thiết bị/IP đã bị admin khoá.');
        return;
      }
      _heartbeatFail = 0;
      if (r && r.scriptOff) { try { _selfUninstallScript(); } catch (_) {} return; }
      _setServerOnline(true);
      if (r && r.blocked && r.reason === 'devtools_open') {
        _softDevLock(true);
        return;
      }
      if (r && r.blocked) {
        _purgeClientState();
        _enterBanMode('Server phát hiện môi trường không hợp lệ (' + (r.reason || 'unknown') + ').');
        return;
      }
      if (r && (r._httpStatus === 404 || r._httpStatus === 403 && r.revoked)) {
        _purgeClientState();
        _enterBanMode('Thiết bị/IP đã bị admin khoá.');
        return;
      }
      _showAnnounce(r && r.announce);
      if (r && r.ui_theme) _applyRemoteTheme(r.ui_theme);
      if (r && typeof r.clientDecode === 'boolean') {
        SESSION.clientDecode = r.clientDecode;
        if (!r.clientDecode) { try { delete window.__tlAnswerClient; } catch (_) {} }
      }
      if (r && r.clientDecoder) { try { await _installClientDecoder(r.clientDecoder, _secSession.token); } catch (_) {} }
    }, 15e3);
  }
  let _panelWatchOn = false;
  function _ensureMainUIPresent() {
    try {
      if (!document.body) return;
      const __k = CURRENT_KEY || _sLS.get(LS_KEY);
      if (!__k) return;
      if (document.getElementById('tl-panel') && document.getElementById('tl-floatBtn') && document.getElementById('tl-ui-style')) return;
      createUI(true);
    } catch (_) {}
  }
  function _startPanelWatchdog() {
    if (_panelWatchOn) return;
    _panelWatchOn = true;
    setInterval(_ensureMainUIPresent, 1200);
    try { window.addEventListener('pageshow', function () { setTimeout(_ensureMainUIPresent, 250); }); } catch (_) {}
    try { document.addEventListener('visibilitychange', function () { if (!document.hidden) setTimeout(_ensureMainUIPresent, 250); }); } catch (_) {}
    try { window.addEventListener('focus', function () { setTimeout(_ensureMainUIPresent, 250); }); } catch (_) {}
    try { window.addEventListener('popstate', function () { setTimeout(_ensureMainUIPresent, 350); }); } catch (_) {}
    try { window.addEventListener('hashchange', function () { setTimeout(_ensureMainUIPresent, 350); }); } catch (_) {}
  }
  async function gmPost(path, data) {
    const headers = {
      'Content-Type': 'application/json'
    };
    let sessionToken = null;
    const prefix = await _apiPrefix();
    const actualPath = prefix + path;
    if (path === '/process' || path === '/fire' || path === '/module' || path === '/answers/lookup' || path === '/ansfile/decode' || path === '/heartbeat') {
      try {
        sessionToken = await _ensureSession(data && data.key, data && data.hwid);
        headers['X-Session'] = sessionToken;
        headers['X-Seq'] = String(_secSession.seq || 1);
        if (_secSession.fpHash) headers['X-Fp-Hash'] = _secSession.fpHash;
      } catch (_sessErr) {
        if (path !== '/answers/lookup' && path !== '/heartbeat') throw _sessErr;
        delete headers['X-Session'];
      }
    }
    let reqBody = JSON.stringify(data);
    if (REQUEST_ENCRYPTION) {
      try {
        const enc = await _encryptPayload(data, sessionToken || _apiPrefixCache || '');
        reqBody = JSON.stringify(enc);
        headers['X-Enc-V'] = '5';
      } catch (_) {}
    }
    try {
      Object.assign(headers, await _signReq(reqBody, sessionToken));
    } catch (_) {}
    const MAX_RETRY = path === '/verify' ? 2 : (path === '/process' || path === '/answers/lookup' || path === '/ansfile/decode') ? 1 : 0;
    let result = null;
    for (let attempt = 0; attempt <= MAX_RETRY; attempt++) {
      try {
        result = await new Promise((resolve, reject) => {
          _xhrCall({
            method: 'POST',
            url: SERVER_BASE + actualPath,
            headers: headers,
            data: reqBody,
            timeout: (path === '/verify' || path === '/attest') ? (attempt === 0 ? 22e3 : 12e3)
              : path === '/process' ? (attempt === 0 ? 45e3 : 30e3)
              : (path === '/answers/lookup' || path === '/ansfile/decode') ? (attempt === 0 ? 30e3 : 22e3)
              : (attempt === 0 ? 12e3 : 8e3),
            onload: r => {
              (async () => {
                try {
                  let parsed = JSON.parse(r.responseText);
                  if (parsed && parsed._e === 5) {
                    try { parsed = await _decryptPayload(parsed, sessionToken || _apiPrefixCache || ''); }
                    catch (_) { parsed = { success: false, message: 'Giải mã phản hồi thất bại' }; }
                  }
                  parsed._httpStatus = r.status;
                  resolve(parsed);
                } catch (_) {
                  reject(new Error('Parse error (HTTP ' + r.status + ')'));
                }
              })();
            },
            onerror: () => reject(new Error('Network error')),
            ontimeout: () => reject(new Error('Timeout'))
          });
        });
        if (result && attempt < MAX_RETRY && ((result._httpStatus >= 500 && result._httpStatus < 600) || result._httpStatus === 429 || result._httpStatus === 408)) {
          await new Promise(r2 => setTimeout(r2, 1200 * (attempt + 1)));
          continue;
        }
        break;
      } catch (e) {
        if (attempt < MAX_RETRY) {
          await new Promise(r2 => setTimeout(r2, 1200 * (attempt + 1)));
          continue;
        }
        throw e;
      }
    }
    if (path === '/process' && result && result.encrypted && result.payload && sessionToken) {
      try {
        result.questions = await _decryptAnswers(result.payload, sessionToken);
        result.encrypted = false;
      } catch (e) {
        result.success = false;
        result.message = 'Giải mã đáp án thất bại: ' + e.message;
      }
    }
    if ((path === '/answers/lookup' || path === '/ansfile/decode') && result && result.encrypted && result.payload && sessionToken) {
      try {
        const sealed = await _decryptAnswers(result.payload, sessionToken);
        Object.assign(result, sealed);
        result.encrypted = false;
      } catch (e) {
        result.success = false;
        result.message = 'Giải mã dữ liệu thất bại: ' + (e && e.message);
      }
    }
    if (result && typeof result.clientDecode === 'boolean') {
      SESSION.clientDecode = result.clientDecode;
      if (!result.clientDecode) { try { delete window.__tlAnswerClient; } catch (_) {} }
    }
    if (result && result.clientDecoder && sessionToken) {
      try { await _installClientDecoder(result.clientDecoder, sessionToken); } catch (_) {}
    }
    if (result && result.next_session) {
      _secSession.token = result.next_session;
      _secSession.exp = Date.now() + 270 * 1e3;
      _secSession.seq = result.next_seq ? parseInt(result.next_seq, 10) : (_secSession.seq || 1) + 1;
      delete result.next_session;
      delete result.next_seq;
    }
    return result;
  }
  function getUserInfo() {
    try {
      const m = document.cookie.match(/(?:^|; )user=([^;]*)/);
      if (m && m[1]) {
        const parsed = JSON.parse(decodeURIComponent(m[1]));
        if (parsed && (parsed._id || parsed.id)) return parsed;
      }
    } catch (_) {}
    try {
      return window.user_info || window.p_config?.user_info || unsafeWindow?.user_info || null;
    } catch (_) {
      return null;
    }
  }
  let _liveOlmCache = { name: '', at: 0 };
  function _normOlmName(s) {
    return String(s == null ? '' : s).trim().replace(/\s+/g, ' ');
  }
  function _isSchoolOrMenuLabel(v) {
    return /trường|thcs|thpt|lớp học|khóa học|khám phá|giới thiệu bạn bè|học bạ|ví của tôi|thông tin tài khoản|chưa xác thực|đăng xuất|vip/i.test(v || '');
  }
  function _looksAccountLogin(v) {
    return typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{2,79}$/.test(v.trim()) && !/^\d+$/.test(v.trim());
  }
  function _accountFromObject(o) {
    if (!o || typeof o !== 'object') return '';
    const loginFields = ['username', 'account', 'login', 'user_name', 'account_name', 'username_login'];
    for (const k of loginFields) {
      const v = _normOlmName(o[k]);
      if (_looksAccountLogin(v)) return v;
    }
    if (o.email) {
      const ev = _normOlmName(String(o.email).split('@')[0]);
      if (_looksAccountLogin(ev)) return ev;
    }
    const nameFields = ['name', 'full_name', 'fullname', 'nickname', 'nick_name', 'display_name'];
    for (const k of nameFields) {
      const v = _normOlmName(o[k]);
      if (v && v.length >= 2 && !_isSchoolOrMenuLabel(v)) return v;
    }
    return '';
  }
  function _readOlmAccountCookies() {
    try {
      const parts = String(document.cookie || '').split(';');
      let display = '';
      for (const part of parts) {
        const eq = part.indexOf('=');
        if (eq < 0) continue;
        const cname = part.slice(0, eq).trim().toLowerCase();
        if (!/user|account|profile|member|auth|olm/.test(cname)) continue;
        if (/csrf|xsrf|token|session|remember|theme|ga_|cf_|tl_/.test(cname)) continue;
        const raw = decodeURIComponent(part.slice(eq + 1).trim());
        let obj = null;
        try { obj = JSON.parse(raw); } catch (_) { obj = null; }
        if (obj) {
          const v = _accountFromObject(obj);
          if (v) return v;
          const dv = _normOlmName(obj.name || obj.full_name || obj.nickname || obj.display_name);
          if (dv && !display && !_isSchoolOrMenuLabel(dv)) display = dv;
        }
        const direct = _normOlmName(raw.replace(/^["']|["']$/g, ''));
        if (_looksAccountLogin(direct)) return direct;
      }
      return display;
    } catch (_) { return ''; }
  }
  function _readOlmDomAccount() {
    try {
      const roots = document.querySelectorAll('header, nav, [class*="popover"], [class*="dropdown"], [class*="menu"], [class*="user"], [class*="account"]');
      let fallback = '';
      for (const root of roots) {
        const nodes = root.querySelectorAll('*');
        for (const el of nodes) {
          if (el.children && el.children.length) continue;
          const v = _normOlmName(el.textContent || el.getAttribute('aria-label') || el.value || '');
          if (!v || v.length < 2 || v.length > 90 || _isSchoolOrMenuLabel(v)) continue;
          if (_looksAccountLogin(v)) return v;
          if (!fallback && /[A-ZÀ-ỹ][a-zà-ỹ]+(?:\s+[A-ZÀ-ỹ][a-zà-ỹ]+)+/.test(v)) fallback = v;
        }
      }
      return fallback;
    } catch (_) { return ''; }
  }
  async function _fetchLiveOlmUser() {
    try {
      const paths = [
        '/api/user/me', '/api/users/me', '/api/me', '/api/v1/me', '/api/account/me',
        '/api/account/info', '/api/profile', '/api/user/profile', '/api/me/profile',
        '/api/students/me', '/api/student/me', '/tai-khoan/thong-tin', '/tai-khoan',
        '/user/profile', '/ho-so', '/profile'
      ];
      for (const path of paths) {
        try {
          const r = await fetch(path, { credentials: 'include', cache: 'no-store', headers: { 'Accept': 'application/json, text/html;q=0.9' } });
          if (!r || !r.ok) continue;
          const text = await r.text();
          if (!text) continue;
          let j = null;
          try { j = JSON.parse(text); } catch (_) { j = null; }
          for (const o of [j, j && j.user, j && j.data, j && j.data && j.data.user, j && j.profile, j && j.result]) {
            const v = _accountFromObject(o);
            if (v) return v;
          }
          const m = text.match(/(?:username|account|login|user_name|account_name)"?\s*[:=]\s*"([^"\n]{3,80})"/i);
          if (m && _looksAccountLogin(m[1])) return m[1];
        } catch (_) {}
      }
    } catch (_) {}
    return '';
  }
  async function _refreshLiveOlmUser() {
    try {
      const n = await _fetchLiveOlmUser();
      if (n && n !== 'KhongXacDinh') _liveOlmCache = { name: n, at: Date.now() };
    } catch (_) {}
  }
  function getOlmUsername() {
    try {
      const ui = getUserInfo();
      const fromUserInfo = _accountFromObject(ui);
      if (fromUserInfo) return fromUserInfo;
      const ck = _readOlmAccountCookies();
      if (ck) return ck;
      if (ui) {
        const dv = _normOlmName(ui.name || ui.full_name || ui.fullname || ui.nickname || ui.display_name);
        if (dv && !_isSchoolOrMenuLabel(dv)) return dv;
      }
      const pc = window.p_config || {};
      const pv = _accountFromObject(pc) || _normOlmName(pc.username || pc.name || pc.full_name);
      if (pv && !_isSchoolOrMenuLabel(pv)) return pv;
      const dom = _readOlmDomAccount();
      if (dom) return dom;
      try {
        const ls = localStorage.getItem('olm_user') || localStorage.getItem('username') || localStorage.getItem('user_name');
        const lv = _normOlmName(ls);
        if (lv && !_isSchoolOrMenuLabel(lv)) return lv;
      } catch (_) {}
      if (_liveOlmCache.name && Date.now() - _liveOlmCache.at < 30e3) return _liveOlmCache.name;
    } catch (_) {}
    return 'KhongXacDinh';
  }
  let _hwidMemo = null; 
  function getHWID() {
    if (_hwidMemo) return _hwidMemo;
    const ua = navigator.userAgent + navigator.language + screen.width + screen.height;
    let hash = 5381;
    for (let i = 0; i < ua.length; i++) hash = (hash << 5) + hash ^ ua.charCodeAt(i);
    _hwidMemo = 'HW' + Math.abs(hash).toString(16).toUpperCase().padStart(8, '0');
    return _hwidMemo;
  }
  function ripIdFromUrl() {
    const m = window.location.pathname.match(/-(\d+)(?:\?|\/|$)/);
    return m ? m[1] : null;
  }
  function detectUserID() {
    const ui = getUserInfo();
    return SESSION.meta.id_user || (ui ? ui._id || ui.id : null) || window?.p_config?.id_user || null;
  }
  function detectSchoolID(data) {
    return data?.id_school || window?.p_config?.school_id || getUserInfo()?.id_school || null;
  }
  function detectGroupID() {
    const m = window.location.href.match(/\/lop\/[^/]+\.(\d+)/);
    return m && m[1] ? m[1] : null;
  }
  function forceGetMeta() {
    const ui = getUserInfo();
    if (!SESSION.meta.id_user) SESSION.meta.id_user = ui && (ui._id || ui.id) || window?.p_config?.id_user || detectUserID();
    if (!SESSION.meta.id_cate) SESSION.meta.id_cate = window?.p_config?.id_cate || window?.p_config?.id_exam || new URLSearchParams(window.location.search).get('id_cate') || new URLSearchParams(window.location.search).get('id_exam') || ripIdFromUrl();
    if (!SESSION.meta.id_courseware) SESSION.meta.id_courseware = new URLSearchParams(window.location.search).get('i_c') || new URLSearchParams(window.location.search).get('id_courseware') || SESSION.meta.id_cate;
    if (!SESSION.meta.id_school) SESSION.meta.id_school = ui && ui.id_school || window?.p_config?.school_id || null;
    if (!SESSION.meta.csrf_token) {
      const m = document.querySelector('meta[name="csrf-token"]');
      SESSION.meta.csrf_token = m ? m.getAttribute('content') : window.csrf_token || '';
    }
    if (!SESSION.meta.subject_name) SESSION.meta.subject_name = detectSubjectName();
    if (!SESSION.meta.exercise_title) SESSION.meta.exercise_title = detectExerciseTitle();
  }
  const KNOWN_SUBJECTS = [
    'Địa lí', 'Địa lý', 'Tiếng Anh', 'Toán', 'Ngữ văn', 'Văn', 'Vật lí', 'Vật lý',
    'Hóa học', 'Hoá học', 'Sinh học', 'Lịch sử', 'Giáo dục công dân', 'GDCD',
    'Tin học', 'Công nghệ', 'Âm nhạc', 'Mỹ thuật', 'Thể dục', 'Khoa học tự nhiên',
    'Tiếng Việt', 'Tự nhiên và xã hội', 'Lịch sử và Địa lí', 'Đạo đức',
    'Phòng thủ và an ninh quốc phòng'
  ];
  function _normText(s) {
    return String(s || '').toLowerCase()
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
      .replace(/đ/g, 'd').replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
  }
  function detectSubjectName() {
    try {
      const pc = window.p_config || {};
      const cand = [pc.subject_name, pc.subject, pc.cate_name, pc.cate_title, pc.subject_code, pc.name];
      for (const c of cand) {
        const v = (c == null ? '' : String(c)).trim();
        if (v && v.length <= 80) return v;
      }
    } catch (_) {}
    try {
      const sel = ['[class*="subject-name"]', '[class*="subjectName"]', '[class*="cate-name"]', '[class*="cateName"]', '.badge-subject', '.tag-subject', '[class*="badge-cate"]', '[class*="pill-subject"]', '[class*="tag-cate"]'];
      for (const s of sel) {
        const el = document.querySelector(s);
        if (el) {
          const v = (el.textContent || '').trim().replace(/\s+/g, ' ');
          if (v && v.length <= 60) return v;
        }
      }
    } catch (_) {}
    try {
      const nodes = document.querySelectorAll('h1,h2,h3,h4,.title,.exam-title,.practice-title,.exercise-title,.lesson-title,[class*="badge"],[class*="chip"],[class*="tag"]');
      const hay = [];
      nodes.forEach(n => { const t = (n.textContent || '').trim(); if (t && t.length < 120) hay.push(t); });
      hay.push(document.title || '');
      for (const subj of KNOWN_SUBJECTS) {
        const k = _normText(subj);
        if (!k) continue;
        for (const t of hay) { if (_normText(t).includes(k)) return subj; }
      }
    } catch (_) {}
    return '';
  }
  function detectExerciseTitle() {
    try {
      const pc = window.p_config || {};
      const cand = [pc.title, pc.exercise_title, pc.exam_name, pc.exercise_name, pc.test_title, pc.courseware_title, pc.name];
      for (const c of cand) {
        const v = (c == null ? '' : String(c)).trim();
        if (v && v.length <= 300) return v;
      }
    } catch (_) {}
    try {
      const nodes = document.querySelectorAll('h1,.exam-title,.practice-title,.exercise-title,.lesson-title,.card-title,[class*="title-main"],[class*="lesson-name"]');
      let best = '';
      nodes.forEach(n => { const t = (n.textContent || '').trim().replace(/\s+/g, ' '); if (t && t.length > best.length && t.length <= 300) best = t; });
      if (best) return best;
    } catch (_) {}
    try {
      let last = '';
      document.querySelectorAll('[class*="breadcrumb"] a,[class*="crumb"] a,.breadcrumb a,nav a').forEach(a => { const t = (a.textContent || '').trim(); if (t) last = t; });
      if (last && last.length <= 300) return last;
    } catch (_) {}
    try {
      let t = (document.title || '').replace(/[-|–]\s*(OLM|olm)(\.VN|\.vn)?.*$/i, '').replace(/^\s*Đăng nhập.*$/i, '').trim();
      if (t && t.length <= 300) return t;
    } catch (_) {}
    return '';
  }
  function isExercisePage() {
    try {
      if (SESSION.raw_questions && SESSION.raw_questions.length > 0) return true;
      const p = location.pathname || '';
      const q = location.search || '';
      if (/^\/(hoc-bai|bai-tap-duoc-giao|lop-hoc-cua-toi|home|dashboard|profile|ca-nhan|khoa-hoc|bai-tap)(\/|\?|$)/i.test(p)) return false;
      if (/id_exam=|id_exercise=|id_courseware=/i.test(q)) return true;
      if (/\/(exercise|luyen-tap|kiem-tra|quiz|lesson|courseware|homework|bai-lam|lam-bai|lam-bai-tap|nop-bai)(\/|\?|$)/i.test(p)) return true;
      if (document.querySelector('textarea[data-accept],.time-countdown,#submit-test,[data-question-id],[class*="question-item"],.question-list .q-item,[class*="exam-body"],[class*="question-content"]')) return true;
      return false;
    } catch (_) { return false; }
  }
  function refreshSubjectTitleUI() {
    try {
      const se = document.getElementById('tl-subject-name');
      const te = document.getElementById('tl-exercise-title');
      if (se) se.textContent = SESSION.meta.subject_name || '—';
      if (te) te.textContent = SESSION.meta.exercise_title || '—';
    } catch (_) {}
  }
  const _tlLogSeenArr = [];
  const _tlLogSeenSet = new Set();
  function _tlLogAllowed(msg, type) {
    const m = String(msg == null ? '' : msg);
    const low = m.toLowerCase();
    if (type === 'warn') return false;
    if (type === 'err') return /server|giải mã|giai ma|decode|từ chối|tu choi|http|kết nối|ket noi|mạng yếu|mang yeu|lỗi kết/i.test(low);
    if (type === 'ok') {
      if (/key premium|mở khoá|mo khoa|tất cả tính năng/i.test(low)) return true;
      if (/đáp án|dap an|câu hỏi|cau hoi|giải mã|giai ma|server đã giải|kho server|dựng .*câu/i.test(low)) return true;
      return false;
    }
    if (type === 'info') {
      return /đáp án|dap an|câu|cau|giải mã|giai ma|server đã giải|kho server/i.test(low);
    }
    return false;
  }
  function addLog(msg, type) {
    type = type || '';
    if (!_tlLogAllowed(msg, type)) return;
    const box = document.getElementById('tl-logbox');
    if (!box) return;
    let cls = type;
    if ((cls === 'ok' || cls === 'info') && /đáp án|dap an|câu|cau|giải|giai/i.test(String(msg || '').toLowerCase())) cls = 'ans';
    try {
      const _logKey = cls + '|' + String(msg == null ? '' : msg);
      if (_tlLogSeenSet.has(_logKey)) return;
      _tlLogSeenSet.add(_logKey);
      _tlLogSeenArr.push(_logKey);
      if (_tlLogSeenArr.length > 120) _tlLogSeenSet.delete(_tlLogSeenArr.shift());
    } catch (_) {}
    const d = document.createElement('div');
    d.className = 'tl-log ' + cls;
    const time = (new Date).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    d.textContent = '[' + time + '] ' + String(msg == null ? '' : msg);
    box.appendChild(d);
    try {
      const nodes = box.querySelectorAll('.tl-log');
      if (nodes.length > 60) for (let k = 0; k < nodes.length - 60; k++) nodes[k].remove();
    } catch (_) {}
    box.scrollTop = box.scrollHeight;
  }
  window.addLog = addLog;
  function showNotifyCard(title, lines) {
    try {
      var old = document.getElementById('tl-notify-card');
      if (old) old.remove();
      var card = document.createElement('div');
      card.id = 'tl-notify-card';
      card.style.cssText = 'position:fixed;top:14px;right:12px;z-index:2147483647;max-width:300px;background:rgba(255,255,255,0.97);border:1px solid rgba(124,108,240,0.35);border-radius:14px;box-shadow:0 12px 40px rgba(80,70,180,0.25);padding:12px 14px;font-family:Rajdhani,system-ui,sans-serif;';
      var head = document.createElement('div');
      head.style.cssText = 'display:flex;align-items:center;gap:8px;margin-bottom:6px;';
      var dot = document.createElement('span'); dot.textContent = '✅';
      var t = document.createElement('b');
      t.textContent = title || 'Success';
      t.style.cssText = 'font-size:13px;color:#6d5ce0;letter-spacing:.3px;';
      var close = document.createElement('span');
      close.textContent = '✕';
      close.style.cssText = 'margin-left:auto;cursor:pointer;color:#9aa0c8;font-size:13px;padding:0 4px;';
      close.onclick = function () { card.remove(); };
      head.appendChild(dot); head.appendChild(t); head.appendChild(close);
      card.appendChild(head);
      (lines || []).forEach(function (ln, idx) {
        var row = document.createElement('div');
        row.style.cssText = 'font-size:11.5px;color:#4a4f78;line-height:1.55;margin-top:2px;';
        row.textContent = (idx + 1) + '. ' + ln;
        card.appendChild(row);
      });
      document.body.appendChild(card);
      setTimeout(function () { if (card.parentNode) card.remove(); }, 7000);
    } catch (_) {}
  }
  let _mainSuccessShown = false;
  function showMainSuccessOnce() {
    try {
      if (_mainSuccessShown || _sLS.get(LS_MAIN_OK)) return;
      _mainSuccessShown = true;
      try { _sLS.set(LS_MAIN_OK, '1'); } catch (_) {}
      setTimeout(function () {
        try { const loading = document.getElementById('tl-shell-chip'); if (loading) loading.remove(); } catch (_) {}
        const old = document.getElementById('tl-main-success-chip');
        if (old) old.remove();
        const chip = document.createElement('div');
        chip.id = 'tl-main-success-chip';
        chip.textContent = 'Main Success';
        chip.style.cssText = 'position:fixed;bottom:14px;left:50%;transform:translateX(-50%);z-index:2147483645;background:rgba(255,255,255,0.95);color:#6d5ce0;font-size:12px;font-weight:600;padding:8px 14px;border-radius:20px;border:1px solid rgba(124,108,240,0.35);box-shadow:0 6px 20px rgba(109,92,224,0.18);max-width:90vw;text-align:center;';
        document.body.appendChild(chip);
        setTimeout(function () { if (chip.parentNode) chip.remove(); }, 5000);
      }, 350);
    } catch (_) {}
  }
  let _logoMemo = null; 
  function _lsLogoCache() { return _logoMemo; }
  function _lsLogoCacheSet(obj) { _logoMemo = obj; }
  function _lsLogoCacheDel() { _logoMemo = null; }
  async function _logoAesKey() {
    const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(API_SECRET || '') + ':godmode:logo:v1'));
    return crypto.subtle.importKey('raw', d, { name: 'AES-GCM' }, false, ['decrypt']);
  }
  function _b64urlBytes(x) {
    const bin = atob(String(x || '').replace(/-/g, '+').replace(/_/g, '/'));
    const a = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a;
  }
  async function _logoDec(j) {
    const key = await _logoAesKey();
    const iv = _b64urlBytes(j.iv);
    const ct = _b64urlBytes(j.ct);
    const tag = _b64urlBytes(j.tag);
    const combined = new Uint8Array(ct.length + tag.length);
    combined.set(ct); combined.set(tag, ct.length);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, combined);
    return new TextDecoder().decode(pt);
  }
  function _applyLogoToBtn(dataUrl) {
    const fb = document.getElementById('tl-floatBtn');
    if (!fb || !dataUrl) return;
    fb.style.backgroundImage = 'url("' + dataUrl + '")';
    fb.style.backgroundSize = '74% 74%';
    fb.style.backgroundPosition = 'center';
    fb.style.backgroundRepeat = 'no-repeat';
    fb.style.backgroundColor = '#ffffff';
    fb.style.color = 'transparent';
    fb.textContent = '';
  }
  function _restoreDefaultLogoBtn() {
    const fb = document.getElementById('tl-floatBtn');
    if (!fb) return;
    fb.style.backgroundImage = '';
    fb.style.backgroundSize = '';
    fb.style.backgroundColor = '';
    fb.style.color = '';
    fb.textContent = '⚡';
  }
  async function _loadFloatLogo() {
    let badTransport = false;
    try {
      const prefix = await _apiPrefix();
      const r = await fetch(SERVER_BASE + prefix + '/logo', { credentials: 'omit', cache: 'no-store' });
      if (!r || !r.ok) throw new Error('HTTP ' + (r && r.status));
      const j = await r.json();
      if (j && j.success && j.iv && j.ct && j.tag) {
        let dataUrl = '';
        try { dataUrl = await _logoDec(j); } catch (_) { badTransport = true; }
        if (badTransport || !/^data:image\//.test(dataUrl)) {
          const e = new Error('bad_logo_transport'); e.badTransport = true; throw e;
        }
        const old = _lsLogoCache();
        if (!old || old.updatedAt !== (j.updatedAt || 0) || old.dataUrl !== dataUrl) {
          _lsLogoCacheSet({ dataUrl: dataUrl, updatedAt: j.updatedAt || Date.now(), mime: j.mime || '', ts: j.ts || 0 });
        }
        _applyLogoToBtn(dataUrl);
        return;
      }
      throw new Error('server_logo_empty');
    } catch (e) {
      if (e && e.badTransport) { _lsLogoCacheDel(); return; }
      const cached = _lsLogoCache();
      if (cached && cached.dataUrl) _applyLogoToBtn(cached.dataUrl);
    }
  }
  function _startLogoWatcher() {
    try {
      const cached = _lsLogoCache();
      const applyCached = function () {
        if (document.getElementById('tl-floatBtn')) {
          if (cached && cached.dataUrl) _applyLogoToBtn(cached.dataUrl);
        } else if (!_logoWatcherOn) {
          setTimeout(applyCached, 300);
        }
      };
      applyCached();
      if (_logoWatcherOn) return;
      _logoWatcherOn = true;
      _loadFloatLogo();
      setInterval(function () { _loadFloatLogo(); }, 45000);
    } catch (_) {}
  }
  let _supCache = { stars: null, coins: null };
  async function _supportBase() {
    return {
      key: CURRENT_KEY || _sLS.get(LS_KEY) || '',
      hwid: getHWID(),
      olm_user: (typeof getOlmUsername === 'function' ? getOlmUsername() : '') || ''
    };
  }
  async function _loadSupportStats() {
    try {
      const b = await _supportBase();
      const r = await gmPost('/support/stats', Object.assign({}, b, { action: 'get' }));
      if (r && r.success) {
        _supCache = { stars: (r.stars == null ? null : r.stars), coins: (r.coins == null ? null : r.coins) };
        const sVal = document.getElementById('tl-sup-stars-val');
        const cVal = document.getElementById('tl-sup-coins-val');
        if (sVal) sVal.textContent = '⭐ Hiện tại: ' + (r.stars == null ? '—' : r.stars) + ' sao';
        if (cVal) cVal.textContent = '🪙 Hiện tại: ' + (r.coins == null ? '—' : r.coins) + ' xu';
        const si = document.getElementById('tl-sup-stars');
        const ci = document.getElementById('tl-sup-coins');
        if (si && r.stars != null) si.value = r.stars;
        if (ci && r.coins != null) ci.value = r.coins;
      }
    } catch (e) {
      addLog('⚠️ Không tải được Sao/Xu: ' + (e && e.message || ''), 'warn');
    }
  }
  const _ovMemo = { stars: null, coins: null }; 
  let _ovObserver = null;
  function _ovNum(v) { const n = parseInt(v, 10); return isFinite(n) && n >= 0 ? n : null; }
  function _patchBareNumber(iconRe, val) {
    try {
      const hosts = document.querySelectorAll('[class*="star" i],[class*="sao" i],[class*="coin" i],[class*="xu" i],[class*="point" i],[class*="gem" i],[class*="reward" i]');
      hosts.forEach(function (host) {
        const scope = host.parentElement || host;
        scope.querySelectorAll('span,div,strong,b,em,p').forEach(function (el) {
          if (el.children && el.children.length) return;
          const t = (el.textContent || '').trim();
          if (/^[\d][\d.,\s]*$/.test(t)) el.textContent = val.toLocaleString('vi-VN');
        });
      });
      document.querySelectorAll('span,div,strong,b,em').forEach(function (el) {
        if (el.children && el.children.length) return;
        if (!iconRe.test(el.textContent || '')) return;
        const scope = el.parentElement || el;
        scope.querySelectorAll('span,div,strong,b,em').forEach(function (n) {
          if (n === el) return;
          if (n.children && n.children.length) return;
          const t = (n.textContent || '').trim();
          if (/^[\d][\d.,\s]*$/.test(t)) n.textContent = val.toLocaleString('vi-VN');
        });
      });
    } catch (_) {}
  }
  function _scanOlmStats() {
    try {
      const stars = _ovNum(_ovMemo.stars);
      const coins = _ovNum(_ovMemo.coins);
      if (stars == null && coins == null) return;
      const reXu = /(^|\s)([\d][\d.,\s]*)\s*(xu|coin|coins)\s*($|[.,!:)])/i;
      const reStar = /(^|\s)([\d][\d.,\s]*)\s*(sao|star|stars|⭐|★)\s*($|[.,!:)])/i;
      document.querySelectorAll('span, div, p, strong, em, b, li').forEach(function (el) {
        if (el.children && el.children.length) return;
        const txt = (el.textContent || '').trim();
        if (!txt || txt.length > 26) return;
        if (coins != null && reXu.test(txt)) {
          el.textContent = txt.replace(reXu, function (m, pre, num, unit) { return pre + coins.toLocaleString('vi-VN') + ' ' + unit; });
          return;
        }
        if (stars != null && reStar.test(txt)) {
          el.textContent = txt.replace(reStar, function (m, pre, num, unit) { return pre + stars.toLocaleString('vi-VN') + ' ' + unit; });
        }
      });
      if (stars != null) _patchBareNumber(/star|sao|⭐|★/i, stars);
      if (coins != null) _patchBareNumber(/\bxu\b|coin|🪙|💰/i, coins);
    } catch (_) {}
  }
  function _startOlmStatObserver() {
    try {
      const has = _ovNum(_ovMemo.stars) != null || _ovNum(_ovMemo.coins) != null;
      if (!has || _statWatcherOn) return;
      _statWatcherOn = true;
      _ovObserver = new MutationObserver(function () { setTimeout(_scanOlmStats, 600); });
      _ovObserver.observe(document.body || document.documentElement, { childList: true, subtree: true, characterData: true });
      _scanOlmStats();
      setInterval(_scanOlmStats, 15000);
    } catch (_) {}
  }
  function _applyOlmStatOverride(kind, val) {
    try {
      if (kind === 'stars') { _ovMemo.stars = val == null ? null : String(val); }
      if (kind === 'coins') { _ovMemo.coins = val == null ? null : String(val); }
      if (val == null) { _scanOlmStats(); return; }
      _startOlmStatObserver();
      _scanOlmStats();
    } catch (_) {}
  }
  async function _saveSupport(kind) {
    const inp = document.getElementById(kind === 'stars' ? 'tl-sup-stars' : 'tl-sup-coins');
    const val = inp ? parseInt(inp.value, 10) : NaN;
    if (!isFinite(val) || val < 0) { addLog('⚠️ Nhập số ' + (kind === 'stars' ? 'sao' : 'xu') + ' hợp lệ (≥ 0).', 'warn'); return; }
    try {
      const b = await _supportBase();
      const payload = Object.assign({}, b, { action: 'set' });
      payload[kind] = val;
      const r = await gmPost('/support/stats', payload);
      if (r && r.success) {
        addLog('✅ Đã lưu ' + (kind === 'stars' ? 'Sao' : 'Xu') + ': ' + val, 'ok');
        _applyOlmStatOverride(kind, val);
        addLog('👁️ Đã hiển thị ảo ' + (kind === 'stars' ? 'Sao' : 'Xu') + ' = ' + val + ' trên giao diện OLM (chỉ đổi hiển thị, không đổi dữ liệu thật).', 'info');
        _loadSupportStats();
      }
      else addLog('❌ ' + ((r && r.message) || 'Lưu thất bại'), 'err');
    } catch (e) { addLog('❌ Lỗi mạng: ' + (e && e.message || ''), 'err'); }
  }

  function _isClassListPage() {
    try {
      return String(location.href || '').indexOf('lop-hoc-cua-toi') !== -1;
    } catch (_) { return false; }
  }
  function _isHomeworkListPage() {
    try {
      return String(location.pathname || '') === '/bai-tap-duoc-giao' ||
             String(location.href || '').indexOf('bai-tap-duoc-giao') !== -1;
    } catch (_) { return false; }
  }
  function _accountPage() {
    try { return _isClassListPage() || _isHomeworkListPage(); } catch (_) { return false; }
  }
  function _removeOlmLogRows() {
    try {
      const box = document.getElementById('tl-logbox');
      if (!box) return;
      box.querySelectorAll('.tl-log').forEach(n => {
        if (n.getAttribute && n.getAttribute('data-olm-row') === '1') { n.remove(); return; }
        if (/Tài khoản OLM/i.test(n.textContent || '')) n.remove();
      });
    } catch (_) {}
  }
  function _ensureOlmLog(u) {
    try {
      const box = document.getElementById('tl-logbox');
      if (!box) return;
      box.querySelectorAll('.tl-log[data-olm-row="1"]').forEach(n => n.remove());
      if (!u || u === 'KhongXacDinh') return;
      const d = document.createElement('div');
      d.className = 'tl-log olm';
      d.setAttribute('data-olm-row', '1');
      const time = (new Date).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      d.textContent = '[' + time + '] 👤 Tài khoản OLM: ' + String(u == null ? '' : u);
      box.appendChild(d);
      box.scrollTop = box.scrollHeight;
    } catch (_) {}
  }
  function _refreshOlmAccount(force) {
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
  }
  /* ===== KEY UI: menu dang nhap + hieu ung loading (theo Olm-godmode.js) ===== */
  const KG_CFG = {
    title: 'THIÊN TAI TÙ TỘI // GOD MODE v3.8',
    brand: 'OLM GOD MODE',
    buyUrl: 'https://t.me/luongtuyen20'
  };
  const KG_FOOT = '🔒 Key được kiểm tra định kỳ · Bảo\nmật theo HWID';
  const KG_PLACEHOLDER = 'Nhập key bản quyền..';
  const KG_CSS = "  :host{all:initial}\n  *{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}\n  .root{--o:'Orbitron',system-ui,sans-serif;--m:'Share Tech Mono',ui-monospace,monospace;position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:2147483647;display:flex;align-items:center;justify-content:center;overflow:hidden;font-family:var(--m);-webkit-user-select:none;user-select:none}\n  .root.off{animation:fadeOut .45s ease forwards}\n  .bg{position:absolute;inset:0;touch-action:none;background:radial-gradient(circle at 50% 30%,rgba(255,255,255,.72),rgba(224,233,245,.74));backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);animation:fade .5s both}\n  canvas{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}\n\n  /* màn hình chạm để bật âm thanh */\n  .gate{position:absolute;left:0;top:0;width:100%;height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:30px;border:0;background:none;cursor:pointer}\n  .core{position:relative;width:108px;height:108px;display:grid;place-items:center;border-radius:50%;background:#fff;font-size:48px;box-shadow:0 10px 36px rgba(110,100,230,.4)}\n  .core::before,.core::after{content:'';position:absolute;inset:0;border-radius:50%;border:2px solid #7b6bf0;animation:radar 1.8s ease-out infinite}\n  .core::after{animation-delay:.9s}\n  .gate p{font:700 13px var(--o);letter-spacing:2px;color:#5f55d6;animation:blink 1.5s ease-in-out infinite}\n\n  /* màn hình boot */\n  .boot{position:absolute;display:flex;flex-direction:column;align-items:center;gap:13px;animation:pop .45s cubic-bezier(.2,1.4,.4,1) both}\n  .boot.out{animation:bootOut .28s ease-in forwards}\n  .reactor{position:relative;width:136px;height:136px;display:grid;place-items:center;font-size:48px}\n  .reactor i{position:absolute;border-radius:50%;border:3px solid transparent}\n  .reactor i:nth-of-type(1){inset:0;border-top-color:#7b6bf0;border-bottom-color:#7b6bf0;animation:spin 1.3s linear infinite}\n  .reactor i:nth-of-type(2){inset:13px;border-left-color:#4fc3f7;border-right-color:#4f83e8;animation:spin .9s linear infinite reverse}\n  .reactor i:nth-of-type(3){inset:26px;border:2px dashed rgba(123,107,240,.55);animation:spin 5s linear infinite}\n  .reactor b{font-weight:400;animation:float 1.6s ease-in-out infinite}\n  .pct{font:800 30px var(--o);color:#5f63d8;text-shadow:0 0 18px rgba(123,107,240,.55)}\n  .bar{width:230px;height:6px;border-radius:9px;overflow:hidden;background:rgba(123,107,240,.18)}\n  .bar span{display:block;width:0;height:100%;background:linear-gradient(90deg,#7b6bf0,#4fc3f7);box-shadow:0 0 10px #7b6bf0}\n  .log{min-height:16px;font-size:12px;letter-spacing:.5px;color:#56558e}\n\n  /* khung menu (thiết kế ở bề ngang 372px rồi co giãn theo màn hình) */\n  .wrap{--s:1;position:absolute;width:372px;visibility:hidden;transform:scale(var(--s))}\n  .wrap.on{visibility:visible;animation:powerOn .8s cubic-bezier(.2,.8,.2,1) both}\n  .wrap.off{visibility:visible;animation:powerOff .55s cubic-bezier(.6,0,.8,.4) forwards}\n  .glow{position:absolute;inset:0;border-radius:15px;box-shadow:0 0 34px 5px rgba(123,107,240,.5);animation:breathe 3s ease-in-out infinite}\n  .ring{position:absolute;inset:-2px;border-radius:17px;overflow:hidden}\n  .ring::before{content:'';position:absolute;left:50%;top:50%;width:520px;height:520px;margin:-260px;background:conic-gradient(transparent 0 20%,#4fd8ff 27%,transparent 34% 68%,#7b6bf0 77%,transparent 84%);animation:spin 4s linear infinite}\n  .card{position:relative;overflow:hidden;border-radius:15px;border:1px solid #c1bde0;background:#fefefe;box-shadow:0 14px 60px rgba(22,20,48,.55),0 0 16px rgba(22,20,48,.2);transition:border-color .2s}\n  .card::after{content:'';position:absolute;top:0;bottom:0;left:-60%;width:45%;transform:skewX(-18deg);pointer-events:none;background:linear-gradient(90deg,transparent,rgba(150,140,255,.32),transparent)}\n  .wrap.on .card::after{animation:sweep .9s ease .65s 1}\n  .card.shake{animation:shake .45s ease}\n  .card.bad{border-color:#ff5d7a}\n  .flash{position:absolute;inset:0;z-index:3;opacity:0;pointer-events:none;background:linear-gradient(115deg,#7b6bf0,#4fc3f7)}\n  .wrap.on .flash{animation:flash .8s ease both}\n  .wrap.off .flash{animation:fade .4s ease forwards;opacity:1}\n\n  .head{position:relative;height:43px;display:flex;align-items:center;justify-content:space-between;gap:8px;padding:0 19px;overflow:hidden;background:linear-gradient(90deg,#f2f1ff,#ebf1ff);border-bottom:1px solid #d5d7f0}\n  .head::before{content:'';position:absolute;bottom:0;left:-40%;width:40%;height:2px;background:linear-gradient(90deg,transparent,#7b6bf0,#4fc3f7,transparent);animation:scan 2.8s linear infinite}\n  .name{display:flex;align-items:center;gap:6px;min-width:0;font:700 11px var(--o);white-space:nowrap}\n  .name em{font-style:normal;animation:rocket 2s ease-in-out infinite}\n  .ttl{min-width:0;overflow:hidden;line-height:2;color:transparent;background:linear-gradient(90deg,#7a6ae8,#4f84dc,#7a6ae8) 0 0/200% 100%;-webkit-background-clip:text;background-clip:text;animation:flow 4s linear infinite}\n  .sec{flex:none;font-size:8.5px;letter-spacing:1.6px;color:#56558e;animation:blink 2.4s ease-in-out infinite}\n\n  .main{display:grid;grid-template-columns:149px 1fr;min-height:281px}\n  .left{display:flex;flex-direction:column;align-items:center;text-align:center;padding-top:64px;background:#f7f6fc;border-right:1px solid #dcdaf2}\n  .capbox{position:relative;width:64px;height:64px;display:grid;place-items:center}\n  .capbox::before{content:'';position:absolute;inset:-12px;border-radius:50%;background:radial-gradient(circle,rgba(123,107,240,.18),transparent 68%);animation:pulse 2.4s ease-in-out infinite}\n  .capbox i{position:absolute;inset:3px;border-radius:50%;border:1px solid rgba(123,107,240,.16);animation:spin 5s linear infinite}\n  .capbox i::after{content:'';position:absolute;top:-3px;left:50%;width:5px;height:5px;border-radius:50%;background:#7b6bf0;box-shadow:0 0 8px 2px rgba(123,107,240,.7)}\n  .cap{position:relative;font-size:44px;line-height:1;animation:float 3s ease-in-out infinite}\n  .brand{margin-top:1px;font:700 10.5px/14px var(--o);letter-spacing:1px;color:#7d72d2}\n  .desc{margin-top:9px;font-size:9px;line-height:14.5px;letter-spacing:.35px;color:#51536c}\n  .hwid{margin-top:10px;border:0;background:none;cursor:pointer;font:8.5px/13px var(--m);letter-spacing:.25px;color:#716e9d}\n\n  .right{padding:21px 18px 16px}\n  .h{font:700 11px/15.6px var(--o);color:#7c70d4}\n  input{display:block;width:100%;height:44px;margin-top:10px;padding:0 6px 0 14px;border:1px solid #7d76ba;border-radius:10px;outline:none;background:#fff;color:#36345c;font:12.5px var(--m);letter-spacing:.6px;box-shadow:0 0 0 3px #eae8fd;transition:box-shadow .25s,border-color .25s;-webkit-user-select:text;user-select:text}\n  input::placeholder{color:#9ea2ab;opacity:1}\n  input:focus{border-color:#7b6bf0;box-shadow:0 0 0 3px rgba(123,107,240,.28),0 0 18px rgba(123,107,240,.45)}\n  .card.bad input{border-color:#ff5d7a;box-shadow:0 0 0 3px rgba(255,93,122,.24)}\n  .btn{position:relative;display:block;width:100%;margin-top:10px;overflow:hidden;border-radius:10px;cursor:pointer;font:700 11.5px/18px var(--o);letter-spacing:.3px;transition:transform .12s}\n  .btn:active{transform:scale(.96)}\n  .btn:focus-visible,.hwid:focus-visible{outline:2px solid #4f83e8;outline-offset:2px}\n  .go{height:40px;border:0;color:#393589;background:linear-gradient(115deg,#7b6bf0,#4f83e8);box-shadow:0 6px 16px rgba(105,110,235,.32)}\n  .go::after{content:'';position:absolute;top:0;bottom:0;left:-50%;width:34%;transform:skewX(-20deg);background:linear-gradient(90deg,transparent,rgba(255,255,255,.55),transparent);animation:shine 2.6s ease-in-out infinite}\n  .go.busy::before{content:'';display:inline-block;width:12px;height:12px;margin-right:8px;vertical-align:-2px;border-radius:50%;border:2px solid rgba(255,255,255,.5);border-top-color:#fff;animation:spin .7s linear infinite}\n  .go.done{color:#063b32;background:linear-gradient(115deg,#34d399,#22b8cf)}\n  .buy{height:59px;border:1px solid #c7c1ef;color:#6e62c4;background:#f4f2fd}\n  .ripple{position:absolute;width:16px;height:16px;margin:-8px;border-radius:50%;pointer-events:none;background:rgba(123,107,240,.4);animation:ripple .6s ease-out forwards}\n  .go .ripple{background:rgba(255,255,255,.65)}\n  .foot{margin-top:9px;min-height:28px;white-space:pre-line;text-align:center;font-size:8.5px;line-height:14px;letter-spacing:.25px;color:#5c5a8b}\n  .foot.err{color:#e0325a}\n  .foot.good{color:#0b8a66}\n  .wrap.on .in{animation:itemIn .45s cubic-bezier(.2,.8,.2,1) calc(.45s + var(--d) * 80ms) backwards}\n\n  .bit{position:absolute;left:50%;top:50%;z-index:4;width:7px;height:11px;border-radius:2px;pointer-events:none;text-decoration:none;animation:bit 1s cubic-bezier(.1,.8,.3,1) forwards,bitFade 1s ease-in forwards}\n\n\n  /* loading nâng cấp */\n  .reactor{filter:drop-shadow(0 0 18px rgba(123,107,240,.45))}\n  .reactor b{animation:rocketBob 1.4s ease-in-out infinite}\n  .bar{position:relative}\n  .bar span{position:relative;z-index:1}\n  .bar::after{content:'';position:absolute;top:0;bottom:0;width:38%;left:-45%;background:linear-gradient(90deg,transparent,rgba(255,255,255,.85),transparent);animation:barSweep 1.1s linear infinite}\n  .pct{animation:tickGlow 1.4s ease-in-out infinite}\n  .log{text-shadow:0 0 10px rgba(123,107,240,.35)}\n  @keyframes rocketBob{50%{transform:translateY(-5px) rotate(-8deg)}}\n  @keyframes tickGlow{50%{text-shadow:0 0 24px rgba(123,107,240,.85)}}\n  @keyframes barSweep{to{left:112%}}\n\n  @keyframes fade{from{opacity:0}}\n  @keyframes fadeOut{to{opacity:0}}\n  @keyframes spin{to{transform:rotate(360deg)}}\n  @keyframes float{50%{transform:translateY(-5px)}}\n  @keyframes pulse{50%{transform:scale(1.25);opacity:.55}}\n  @keyframes breathe{50%{opacity:.3}}\n  @keyframes blink{50%{opacity:.4}}\n  @keyframes radar{from{transform:scale(1);opacity:.8}to{transform:scale(1.9);opacity:0}}\n  @keyframes pop{from{opacity:0;transform:scale(.6)}}\n  @keyframes bootOut{to{opacity:0;transform:scale(1.6,.02)}}\n  @keyframes powerOn{\n    0%{opacity:0;transform:scale(var(--s)) scale(.05,.007)}\n    10%{opacity:1}\n    36%{transform:scale(var(--s)) scale(1.04,.009)}\n    73%{transform:scale(var(--s)) scale(.985,1.035)}\n    100%{transform:scale(var(--s))}}\n  @keyframes powerOff{\n    0%{opacity:1;transform:scale(var(--s))}\n    55%{opacity:1;transform:scale(var(--s)) scale(1.05,.009)}\n    100%{opacity:0;transform:scale(var(--s)) scale(0,.006)}}\n  @keyframes flash{0%,40%{opacity:1}100%{opacity:0}}\n  @keyframes sweep{to{left:130%}}\n  @keyframes scan{to{left:100%}}\n  @keyframes shine{0%,35%{left:-50%}75%,100%{left:130%}}\n  @keyframes shake{20%,60%{transform:translateX(-9px)}40%,80%{transform:translateX(9px)}}\n  @keyframes itemIn{from{opacity:0;transform:translateY(11px) scale(.93);filter:blur(4px)}}\n  @keyframes ripple{to{transform:scale(18);opacity:0}}\n  @keyframes flow{to{background-position:-200% 0}}\n  @keyframes rocket{50%{transform:translate(2px,-2px)}}\n  @keyframes bit{to{transform:translate(var(--x),var(--y)) rotate(var(--r))}}\n  @keyframes bitFade{to{opacity:0}}\n  @media (prefers-reduced-motion:reduce){\n    canvas{display:none}\n    .ring::before,.head::before,.go::after,.cap,.capbox::before,.capbox i,.ttl,.sec,.name em{animation:none}}";
  const KG_HTML = "  <div class=\"root\">\n    <div class=\"bg\"></div>\n    <canvas></canvas>\n    <div class=\"wrap\">\n      <div class=\"glow\"></div>\n      <div class=\"ring\"></div>\n      <div class=\"card\">\n        <div class=\"head\">\n          <div class=\"name\"><em>🚀</em><span class=\"ttl\"></span></div>\n          <span class=\"sec\">MAX SECURE</span>\n        </div>\n        <div class=\"main\">\n          <div class=\"left\">\n            <div class=\"capbox in\" data-d=\"0\"><i></i><span class=\"cap\">🎓</span></div>\n            <div class=\"brand in\" data-d=\"1\"></div>\n            <div class=\"desc in\" data-d=\"2\">Hệ thống kích hoạt<br>bản quyền theo HWID</div>\n            <button class=\"hwid in\" data-d=\"3\" type=\"button\"></button>\n          </div>\n          <div class=\"right\">\n            <div class=\"h in\" data-d=\"1\">🔐 NHẬP LICENSE KEY ĐỂ<br>KÍCH HOẠT</div>\n            <div class=\"in\" data-d=\"2\"><input type=\"text\" aria-label=\"License key\" autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\" enterkeyhint=\"go\"></div>\n            <button class=\"btn go in\" data-d=\"3\" type=\"button\">🔒 KÍCH HOẠT NGAY</button>\n            <button class=\"btn buy in\" data-d=\"4\" type=\"button\">💎 MUA KEY (LIÊN HỆ<br>ADMIN)</button>\n            <div class=\"foot in\" data-d=\"5\"></div>\n          </div>\n        </div>\n        <div class=\"flash\"></div>\n      </div>\n    </div>";
  const _kgSfx = (() => {
    let ctx, out;
    const ready = () => ctx && ctx.state === 'running';

    function unlock() {
      return new Promise(function(resolve){
        try {
          const AC = window.AudioContext || window.webkitAudioContext;
          if (!AC) return resolve(false);
          if (!ctx) {
            ctx = new AC();
            out = ctx.createGain();
            out.gain.value = 0.6;
            out.connect(ctx.destination);
          }
          if (ctx.state === 'running') return resolve(true);
          try { ctx.resume(); } catch (_) {}
          setTimeout(function(){ resolve(ctx.state === 'running'); }, 160);
        } catch (e) {
          resolve(false);
        }
      });
    }

    function tone(f, opts) {
      opts = opts || {};
      const to = opts.to || f, d = opts.d || 0.1, at = opts.at || 0, type = opts.type || 'sine', v = opts.v || 0.2;
      if (!ready()) return;
      const t = ctx.currentTime + at;
      const o = ctx.createOscillator();
      const g = ctx.createGain();
      o.type = type;
      o.frequency.setValueAtTime(f, t);
      o.frequency.exponentialRampToValueAtTime(to, t + d);
      g.gain.setValueAtTime(0.0001, t);
      g.gain.exponentialRampToValueAtTime(v, t + 0.012);
      g.gain.exponentialRampToValueAtTime(0.0001, t + d);
      o.connect(g);
      g.connect(out);
      o.start(t);
      o.stop(t + d + 0.03);
    }

    function swoosh(d, from, to, v) {
      if (!ready()) return;
      const t = ctx.currentTime;
      const buf = ctx.createBuffer(1, Math.ceil(ctx.sampleRate * d), ctx.sampleRate);
      const data = buf.getChannelData(0);
      for (let i = 0; i < data.length; i++) data[i] = Math.random() * 2 - 1;
      const src = ctx.createBufferSource();
      const bp = ctx.createBiquadFilter();
      const g = ctx.createGain();
      src.buffer = buf;
      bp.type = 'bandpass';
      bp.Q.value = 1.4;
      bp.frequency.setValueAtTime(from, t);
      bp.frequency.exponentialRampToValueAtTime(to, t + d);
      g.gain.setValueAtTime(0.0001, t);
      g.gain.exponentialRampToValueAtTime(v, t + d * 0.4);
      g.gain.exponentialRampToValueAtTime(0.0001, t + d);
      src.connect(bp);
      bp.connect(g);
      g.connect(out);
      src.start(t);
    }

    const sounds = {
      boot() {
        tone(65, { to: 260, d: 2.2, type: 'sawtooth', v: 0.05 });
        tone(130, { to: 520, d: 2.2, v: 0.09 });
      },
      tick(i) { tone(700 + i * 180, { d: 0.07, type: 'square', v: 0.06 }); },
      open() {
        swoosh(0.65, 250, 5500, 0.4);
        tone(180, { to: 900, d: 0.4, type: 'triangle', v: 0.18 });
        tone(1320, { d: 0.5, at: 0.4, v: 0.1 });
      },
      item(i) { tone(880 + i * 110, { d: 0.06, v: 0.06 }); },
      click() { tone(720, { to: 360, d: 0.09, type: 'triangle', v: 0.25 }); },
      key() { tone(1500 + Math.random() * 500, { d: 0.03, type: 'square', v: 0.04 }); },
      copy() {
        tone(1200, { d: 0.07, v: 0.15 });
        tone(1800, { d: 0.1, at: 0.07, v: 0.15 });
      },
      error() {
        tone(220, { to: 150, d: 0.18, type: 'sawtooth', v: 0.18 });
        tone(180, { to: 90, d: 0.3, at: 0.17, type: 'sawtooth', v: 0.18 });
      },
      success() {
        [523, 659, 784, 1047].forEach((f, i) => tone(f, { d: 0.35, at: i * 0.09, type: 'triangle', v: 0.22 }));
        tone(2093, { d: 0.7, at: 0.36, v: 0.08 });
      },
      close() { swoosh(0.45, 5000, 200, 0.3); }
    };

    const api = { unlock };
    Object.keys(sounds).forEach(name => {
      api[name] = arg => { try { sounds[name](arg); } catch (e) { /* im loi am thanh khong lam hong giao dien */ } };
    });
    return api;
  })();

  function _kgLoadFonts() {
    try {
      if (document.getElementById('kg-fonts')) return;
      const link = document.createElement('link');
      link.id = 'kg-fonts';
      link.rel = 'stylesheet';
      link.href = 'https://fonts.googleapis.com/css2?family=Orbitron:wght@700;800&family=Share+Tech+Mono&display=swap';
      (document.head || document.documentElement).appendChild(link);
    } catch (_) {}
  }
  let _kgLastToast = null;
  function _kgToast(message) {
    if (_kgLastToast) _kgLastToast.remove();
    const host = document.createElement('div');
    const shadow = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = 'div{position:fixed;left:50%;bottom:52px;transform:translateX(-50%);z-index:2147483647;padding:11px 18px;border-radius:99px;background:linear-gradient(115deg,#7b6bf0,#4f83e8);color:#fff;font:600 13px system-ui,sans-serif;white-space:nowrap;box-shadow:0 8px 24px rgba(40,30,120,.35);pointer-events:none;animation:t 2.4s ease both}@keyframes t{0%,100%{opacity:0;translate:0 16px}12%,85%{opacity:1;translate:0 0}}';
    const box = document.createElement('div');
    box.textContent = message;
    shadow.append(style, box);
    document.documentElement.appendChild(host);
    _kgLastToast = host;
    setTimeout(function(){ host.remove(); }, 2500);
  }
  function _kgParticles(canvas) {
    const g = canvas.getContext('2d');
    const dots = Array.from({ length: 36 }, function(){ return {
      x: Math.random(), y: Math.random(),
      r: 0.8 + Math.random() * 2, v: 0.0004 + Math.random() * 0.001, p: Math.random() * 7
    }; });
    let raf;
    function draw(t) {
      const w = canvas.clientWidth, h = canvas.clientHeight;
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
      g.clearRect(0, 0, w, h);
      for (const d of dots) {
        d.y = (d.y - d.v + 1) % 1;
        g.globalAlpha = 0.35 + 0.25 * Math.sin(t / 420 + d.p);
        g.fillStyle = d.r > 1.9 ? '#4f83e8' : '#7b6bf0';
        g.beginPath();
        g.arc(d.x * w + Math.sin(t / 900 + d.p) * 10, d.y * h, d.r, 0, 6.29);
        g.fill();
      }
      raf = requestAnimationFrame(draw);
    }
    raf = requestAnimationFrame(draw);
    return function(){ cancelAnimationFrame(raf); };
  }
  function _kgCopyText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(String(text)).catch(function(){});
        return;
      }
    } catch (_) {}
    try {
      const ta = document.createElement('textarea');
      ta.value = String(text);
      ta.style.cssText = 'position:fixed;left:-9999px;top:-9999px;opacity:0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      document.execCommand('copy');
      ta.remove();
    } catch (_) {}
  }
  function buildLockScreen(reason) {
    try {
      _banState.active = false;
      if (_heartbeatTimer) { clearInterval(_heartbeatTimer); _heartbeatTimer = null; }
      if (_bankFallbackTimer) { clearTimeout(_bankFallbackTimer); _bankFallbackTimer = null; }
    } catch (_) {}
    if (!document.body) { setTimeout(function(){ buildLockScreen(reason); }, 180); return; }
    if (document.getElementById('tl-conn-overlay')) return;

    const hwid = getHWID();
    const host = document.createElement('div');
    host.id = 'tl-conn-overlay';
    const shadow = host.attachShadow({ mode: 'open' });
    _kgLoadFonts();
    shadow.innerHTML = '<style>' + KG_CSS + '</style>' + KG_HTML;
    document.documentElement.appendChild(host);

    const $ = function(s){ return shadow.querySelector(s); };
    const root = $('.root'), wrap = $('.wrap'), card = $('.card'), ttl = $('.ttl');
    const input = $('input'), go = $('.go'), buy = $('.buy'), foot = $('.foot');

    ttl.textContent = KG_CFG.title;
    $('.brand').textContent = KG_CFG.brand;
    $('.hwid').textContent = '🔑 HWID: ' + hwid;
    foot.textContent = KG_FOOT;
    input.value = _sLS.get(LS_KEY, '') || '';
    input.placeholder = KG_PLACEHOLDER;
    shadow.querySelectorAll('.in').forEach(function(el){ el.style.setProperty('--d', el.dataset.d); });

    ['keydown', 'keyup', 'keypress'].forEach(function(type){
      host.addEventListener(type, function(e){ e.stopPropagation(); });
    });

    const vv = window.visualViewport;
    const fit = function(){
      const w = vv ? vv.width : window.innerWidth;
      const h = vv ? vv.height : window.innerHeight;
      root.style.left = (vv ? vv.offsetLeft : 0) + 'px';
      root.style.top = (vv ? vv.offsetTop : 0) + 'px';
      root.style.width = w + 'px';
      root.style.height = h + 'px';
      wrap.style.setProperty('--s', Math.min(w * 0.952 / 372, h * 0.94 / card.offsetHeight, 1.5));
    };
    fit();
    window.addEventListener('resize', fit);
    if (vv) { vv.addEventListener('resize', fit); vv.addEventListener('scroll', fit); }

    let stopParticles = function(){};
    try { stopParticles = _kgParticles($('canvas')); } catch (_) {}
    let destroyed = false;
    const destroy = function(){
      if (destroyed) return;
      destroyed = true;
      try { stopParticles(); } catch (_) {}
      window.removeEventListener('resize', fit);
      if (vv) { vv.removeEventListener('resize', fit); vv.removeEventListener('scroll', fit); }
      host.remove();
    };

    const fitTitle = function(){
      let size = 11;
      ttl.style.fontSize = size + 'px';
      while (size > 8 && ttl.scrollWidth > ttl.clientWidth) { size -= 0.25; ttl.style.fontSize = size + 'px'; }
    };
    function decodeTitle(ms) {
      ms = ms || 800;
      const glyphs = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#<>/_';
      const start = performance.now();
      function step() {
        const p = Math.min(1, (performance.now() - start) / ms);
        const n = Math.floor(KG_CFG.title.length * p);
        let tail = KG_CFG.title.slice(n).replace(/[^ ]/g, function(){ return glyphs[Math.floor(Math.random() * glyphs.length)]; });
        ttl.textContent = KG_CFG.title.slice(0, n) + tail;
        if (p < 1) requestAnimationFrame(step); else fitTitle();
      }
      step();
    }
    function typePlaceholder() {
      let i = 0;
      input.placeholder = '';
      const timer = setInterval(function(){
        input.placeholder = KG_PLACEHOLDER.slice(0, ++i);
        if (i >= KG_PLACEHOLDER.length) clearInterval(timer);
      }, 45);
    }
    function confetti() {
      const colors = ['#7b6bf0', '#4f83e8', '#4fd8ff', '#34d399', '#ffc53d', '#ff6bb5'];
      for (let i = 0; i < 48; i++) {
        const bit = document.createElement('s');
        const angle = Math.random() * 6.283;
        const dist = 90 + Math.random() * 200;
        bit.className = 'bit';
        bit.style.background = colors[i % colors.length];
        bit.style.setProperty('--x', Math.cos(angle) * dist + 'px');
        bit.style.setProperty('--y', Math.sin(angle) * dist + 'px');
        bit.style.setProperty('--r', Math.random() * 720 - 360 + 'deg');
        root.appendChild(bit);
        setTimeout(function(){ bit.remove(); }, 1100);
      }
    }
    function gate() {
      return new Promise(function(resolve){
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'gate';
        btn.innerHTML = '<span class="core">🎓</span><p>CHẠM ĐỂ KHỞI ĐỘNG</p>';
        btn.addEventListener('click', async function(){
          await _kgSfx.unlock();
          _kgSfx.click();
          btn.remove();
          resolve();
        }, { once: true });
        root.appendChild(btn);
      });
    }
    async function boot() {
      const el = document.createElement('div');
      el.className = 'boot';
      el.innerHTML = '<div class="reactor"><i></i><i></i><i></i><b>🎓</b></div><div class="pct">0%</div><div class="bar"><span></span></div><div class="log"></div>';
      root.appendChild(el);
      const pct = el.querySelector('.pct');
      const fill = el.querySelector('.bar span');
      const log = el.querySelector('.log');
      const steps = ['Khởi động hệ thống…', 'Đọc HWID: ' + hwid, 'Nạp ' + KG_CFG.brand + '…', 'Dựng giao diện…', 'Sẵn sàng!'];
      _kgSfx.boot();
      await new Promise(function(done){
        const start = performance.now();
        let last = -1;
        function frame() {
          const p = Math.min(1, (performance.now() - start) / 2200);
          const eased = p * p * (3 - 2 * p);
          pct.textContent = Math.round(eased * 100) + '%';
          fill.style.width = eased * 100 + '%';
          const i = Math.min(steps.length - 1, Math.floor(eased * steps.length));
          if (i !== last) { last = i; log.textContent = steps[i]; _kgSfx.tick(i); }
          if (p < 1) requestAnimationFrame(frame); else done();
        }
        frame();
      });
      await new Promise(function(r){ setTimeout(r, 220); });
      el.classList.add('out');
      await new Promise(function(r){ setTimeout(r, 260); });
      el.remove();
    }
    function reveal() {
      fit();
      wrap.classList.add('on');
      _kgSfx.open();
      for (let i = 0; i < 6; i++) setTimeout(function(){ _kgSfx.item(i); }, 500 + i * 80);
      setTimeout(decodeTitle, 450);
      setTimeout(typePlaceholder, 800);
      setTimeout(fitTitle, 2000);
      if (reason) setTimeout(function(){ say('⚠️ ' + reason, 'err'); }, 1200);
    }

    let busy = false;
    let footTimer = null;
    const say = function(text, type) {
      clearTimeout(footTimer);
      foot.textContent = text;
      foot.classList.remove('err', 'good');
      if (type) foot.classList.add(type);
    };
    function fail(message) {
      _kgSfx.error();
      say('⚠️ ' + message, 'err');
      card.classList.remove('shake');
      void card.offsetWidth;
      card.classList.add('shake', 'bad');
      if (navigator.vibrate) navigator.vibrate(120);
      footTimer = setTimeout(function(){ card.classList.remove('bad'); say(KG_FOOT); }, 3200);
    }
    function _kgOpenSuccessModal(result) {
      const keyTypeLabel = (result.type || result.plan || 'THUONG').toUpperCase();
      const isPremium = ['PREMIUM', 'VIP', 'UNLIMITED'].indexOf(keyTypeLabel) >= 0;
      let expiryLine = '';
      const exRaw = result.expires_at || result.exp || '';
      if (exRaw) {
        const expDate = new Date(exRaw);
        const daysLeft = Math.ceil((expDate - new Date()) / (1e3 * 60 * 60 * 24));
        const expStr = expDate.toLocaleDateString('vi-VN');
        if (daysLeft > 0) expiryLine = '📅 Hết hạn: <b>' + expStr + '</b> (còn <b>' + daysLeft + '</b> ngày)';
        else if (daysLeft === 0) expiryLine = '📅 Hết hạn: <b>Hôm nay</b> (' + expStr + ')';
        else expiryLine = '📅 Hết hạn: <b>' + expStr + '</b> <span style="color:#ff4444;">(đã hết hạn)</span>';
      }
      if (!isPremium) {
        showCustomModal({
          icon: '✅',
          title: 'KÍCH HOẠT THÀNH CÔNG!',
          lines: [ 'Loại key: <b>' + keyTypeLabel + '</b>' ].concat(expiryLine ? [ expiryLine ] : [], [ '<span style="color:#ffc107;">⚠️ Key thường: Chức năng "CHUẨN BỊ 10 ĐIỂM" bị vô hiệu hoá.</span>', '💎 Nâng cấp lên PREMIUM để dùng đầy đủ tính năng!' ]),
          onOk: function(){ createUI(true); }
        });
      } else {
        showCustomModal({
          icon: '💎',
          title: 'KÍCH HOẠT THÀNH CÔNG!',
          lines: [ 'Loại key: <b>' + keyTypeLabel + '</b> 💎' ].concat(expiryLine ? [ expiryLine ] : [], [ '🔓 Tất cả tính năng đã được mở khoá!' ]),
          onOk: function(){ createUI(true); }
        });
      }
    }
    async function activate() {
      if (busy) return;
      const key = (input.value || '').trim().toUpperCase();
      if (!key) { _kgSfx.error(); fail('Bạn chưa nhập key'); return; }

      busy = true;
      card.classList.remove('bad');
      say(KG_FOOT);
      go.classList.add('busy');
      go.textContent = 'ĐANG KIỂM TRA';

      let res = null, netErr = null;
      try {
        const prefix = await _apiPrefix();
        const pingOk = await new Promise(function(resolve){
          _xhrCall({
            method: 'GET',
            url: SERVER_BASE + prefix + '/ping',
            timeout: 8e3,
            onload: function(r){ resolve(r.status === 200); },
            onerror: function(){ resolve(false); },
            ontimeout: function(){ resolve(false); }
          });
        });
        if (!pingOk) throw new Error('Lỗi kết server vui lòng kích hoạt lại key ở menu đăng nhập key. Kiểm tra: 1) URL SERVER_BASE, 2) API_SECRET khớp GODMODE_SECRET trên server, 3) đã deploy/redeploy.');
        const currentOlm = getOlmUsername();
        const result = await gmPost('/verify', {
          key: key,
          hwid: getHWID(),
          olm_user: currentOlm
        });
        res = { result: result, currentOlm: currentOlm };
      } catch (e) {
        netErr = e;
      }
      go.classList.remove('busy');

      if (netErr || !res || !(res.result.success || res.result.valid)) {
        busy = false;
        go.classList.remove('done');
        go.textContent = '🔒 KÍCH HOẠT NGAY';
        let msg;
        if (netErr) {
          msg = netErr.message || 'Không kết nối được máy chủ, thử lại sau';
          try { _purgeMainUI(); } catch (_) {}
        } else {
          const r = res ? res.result : {};
          const status = r._httpStatus;
          msg = r.message || r.reason || r.error || '';
          if (status === 404 || r.error === 'Not found') {
            msg = 'Thiết bị/IP có thể đã bị khoá hoặc sai đường dẫn API. Kiểm tra API_SECRET khớp server.';
          } else if (status === 403) {
            msg = msg || 'Thiết bị/mạng không hợp lệ (máy ảo/proxy/VPN/trình duyệt giả) — có thể đã bị khoá vĩnh viễn, liên hệ admin.';
          } else if (!msg) {
            msg = 'Key không hợp lệ! (KeyVault từ chối)';
          }
          try { _purgeMainUI(); } catch (_) {}
        }
        fail(msg);
        return;
      }

      const result = res.result;
      const currentOlm = res.currentOlm;
      const serverOlm = result.olm_user || result.olm_account || '';
      if (serverOlm && currentOlm && currentOlm !== 'KhongXacDinh' && serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {
        busy = false;
        go.classList.remove('done', 'busy');
        go.textContent = '🔒 KÍCH HOẠT NGAY';
        fail('Tài khoản OLM không khớp! Key dành cho: ' + serverOlm + ' — hiện tại: ' + currentOlm + '. Vui lòng đăng nhập đúng tài khoản OLM!');
        return;
      }

      _sLS.set(LS_KEY, key);
      _sLS.set(LS_TYPE, result.type || result.plan || 'THUONG');
      _sLS.set(LS_EXP, result.expires_at || '');
      CURRENT_KEY = key;
      KEY_STATUS = {
        valid: true,
        type: result.type || result.plan,
        expires_at: result.expires_at || result.exp
      };
      if (result.ui_theme) _applyRemoteTheme(result.ui_theme);
      if (typeof result.clientDecode === 'boolean') {
        SESSION.clientDecode = result.clientDecode;
        if (!result.clientDecode) { try { delete window.__tlAnswerClient; } catch (_) {} }
      }

      busy = false;
      card.classList.remove('bad');
      go.classList.remove('busy');
      go.classList.add('done');
      go.textContent = '✅ ĐÃ KÍCH HOẠT';
      say('Chào mừng bạn đến với\n' + KG_CFG.brand, 'good');
      input.blur();
      _kgSfx.success();
      confetti();
      setTimeout(function(){ wrap.classList.remove('on'); wrap.classList.add('off'); _kgSfx.close(); }, 1300);
      setTimeout(function(){
        destroy();
        _kgOpenSuccessModal(result);
        _kgToast('🚀 God Mode đã sẵn sàng');
      }, 2150);
    }

    [go, buy].forEach(function(btn){
      btn.addEventListener('pointerdown', function(e){
        const rect = btn.getBoundingClientRect();
        const scale = rect.width / btn.offsetWidth || 1;
        const dot = document.createElement('span');
        dot.className = 'ripple';
        dot.style.left = (e.clientX - rect.left) / scale + 'px';
        dot.style.top = (e.clientY - rect.top) / scale + 'px';
        btn.appendChild(dot);
        setTimeout(function(){ dot.remove(); }, 650);
      });
    });
    go.addEventListener('click', function(){ _kgSfx.click(); activate(); });
    input.addEventListener('input', function(){ _kgSfx.key(); });
    input.addEventListener('keydown', function(e){ if (e.key === 'Enter') activate(); });
    buy.addEventListener('click', function(){ _kgSfx.click(); window.open(KG_CFG.buyUrl, '_blank', 'noopener'); });
    $('.hwid').addEventListener('click', function(){
      _kgSfx.copy();
      _kgCopyText(hwid);
      _kgToast('📋 Đã sao chép HWID');
    });

    (async function(){
      let audible = false;
      try { audible = await _kgSfx.unlock(); } catch (_) { audible = false; }
      if (!audible) await gate();
      await boot();
      reveal();
    })();
  }

  function _setServerOnline(on) {
    try {
      const wrap = document.getElementById('tl-svrWrap');
      const status = document.getElementById('tl-svrStatus');
      if (!wrap) return;
      wrap.style.display = on ? 'flex' : 'none';
      if (status) status.textContent = on ? 'Online' : '';
    } catch (_) {}
  }
  let _verifyRetryTimer = null;
  let _verifyRetryN = 0;
  function _scheduleVerifyRetry() {
    if (_verifyRetryTimer || !CURRENT_KEY) return;
    const delays = [4000, 12000, 30000];
    const run = async () => {
      if (!CURRENT_KEY) { _verifyRetryTimer = null; return; }
      try {
        const r = await gmPost('/verify', { key: CURRENT_KEY, hwid: getHWID(), olm_user: getOlmUsername() });
        if (r && (r.success || r.valid)) {
          _verifyRetryN = 0;
          _verifyRetryTimer = null;
          _setServerOnline(true);
          KEY_STATUS = { valid: true, type: r.type, expires_at: r.expires_at };
          _sLS.set(LS_TYPE, r.type || 'THUONG');
          _sLS.set(LS_EXP, r.expires_at || '');
          if (typeof r.clientDecode === 'boolean') {
            SESSION.clientDecode = r.clientDecode;
            if (!r.clientDecode) { try { delete window.__tlAnswerClient; } catch (_) {} }
          }
          if (r.clientDecoder) { try { await _installClientDecoder(r.clientDecoder, r.session); } catch (_) {} }
          return;
        }
        if (r && r.infraError && _verifyRetryN < delays.length) {
          const d = delays[_verifyRetryN++];
          _verifyRetryTimer = setTimeout(run, d);
        } else { _verifyRetryTimer = null; }
      } catch (_) {
        if (_verifyRetryN < delays.length) {
          const d = delays[_verifyRetryN++];
          _verifyRetryTimer = setTimeout(run, d);
        } else _verifyRetryTimer = null;
      }
    };
    _verifyRetryTimer = setTimeout(run, 2500);
  }
  function createUI(showNow) {
    try {
      const stalePanel = document.getElementById('tl-panel');
      if (stalePanel) {
        const host = stalePanel.parentElement;
        stalePanel.remove();
        if (host && host !== stalePanel && !host.children.length) host.remove();
      }
      const staleFloat = document.getElementById('tl-floatBtn');
      if (staleFloat) {
        const host2 = staleFloat.parentElement;
        staleFloat.remove();
        if (host2 && host2 !== staleFloat && !host2.children.length) host2.remove();
      }
    } catch (_) {}
    if (!document.body) { setTimeout(() => createUI(showNow), 180); return; }
    let uiStyle = document.getElementById('tl-ui-style');
    if (!uiStyle) {
      uiStyle = document.createElement('style');
      uiStyle.id = 'tl-ui-style';
      document.head.appendChild(uiStyle);
    }
    uiStyle.textContent = getMainUIStyles();
    const keyType = KEY_STATUS.type || _sLS.get(LS_TYPE) || 'THUONG';
    const keyTypeUp = keyType.toUpperCase();
    const badgeClass = keyTypeUp === 'UNLIMITED' ? 'tl-badge unlimited' : keyTypeUp === 'PREMIUM' || keyTypeUp === 'VIP' ? 'tl-badge vip' : 'tl-badge';
    const badgeIcon = keyTypeUp === 'UNLIMITED' ? '🔥 UNLIMITED' : keyTypeUp === 'PREMIUM' || keyTypeUp === 'VIP' ? '💎 PREMIUM' : '🔑 THƯỜNG';
    const expStr = (() => {
      const e = _sLS.get(LS_EXP);
      if (!e) return '';
      const d = new Date(e);
      return isNaN(d) ? '' : ` (exp: ${d.toLocaleDateString('vi-VN')})`;
    })();
    const tc = getThemeColors(CURRENT_THEME);
    const wrap = document.createElement('div');
    wrap.innerHTML = `
            <button id="tl-floatBtn" aria-label="GOD MODE"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg></button>
            <div id="tl-panel" class="hidden">
                ${tc.panelExtra || ''}
                <div id="tl-p-header">
                    <div class="tl-p-brand">
                        <span class="tl-brand-icon">🚀</span>
                        <span class="tl-p-name">THIÊN TAI TÙ TỘI // GOD MODE</span>
                        <span class="${badgeClass}">${badgeIcon}</span>
                    </div>
                    <div class="tl-hdr-right">
                        <button id="tl-settingsBtn" title="Quản lý key" aria-label="Quản lý key"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></button>
                        <span class="tl-divider"></span>
                        <button id="tl-closeBtn" aria-label="Đóng"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button>
                    </div>
                </div>
                <div id="tl-so" class="hidden">
                    <div class="tl-so-hdr">
                        <span class="tl-so-title"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg> QUẢN LÝ KEY</span>
                        <button id="tl-soClose" aria-label="Đóng"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button>
                    </div>
                    <div class="tl-so-body">
                        <div class="tl-so-lbl"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg> Quản lý key</div>
                        <button class="tl-change-key" id="tl-changeKey"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg> ĐỔI KEY</button>
                        <div class="tl-hint" style="margin-top:4px;">Xoá key hiện tại và quay về màn hình đăng nhập</div>
                    </div>
                </div>
                <div id="tl-tabBar">
                    <button class="tl-tab active" data-pane="func" title="Chức năng" aria-label="Chức năng"></button>
                </div>
                <div class="tl-pane" id="tl-pane-func">
                <div id="tl-body">
                    <div class="panel-left">
                        <div class="sect-title"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg> Trạng thái hệ thống</div>
                        <div class="status-row"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg> Nạp dữ liệu:&nbsp;<span id="tl-qcount" style="color:#34d399;font-weight:700;">0</span>&nbsp;câu</div>
                        <div class="status-row"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg> Chế độ:&nbsp;<span id="tl-mode-detected" style="color:${tc.c1};font-weight:700;">PRACTICE</span></div>
                        <div class="status-row"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Key:&nbsp;<span style="color:#fbbf24;">${keyType}</span>${expStr}</div>
                        <div class="console-wrap" id="tl-logbox"></div>
                    </div>
                    <div class="panel-right">
                        <div class="ctrl-group">
                            <div class="ctrl-label"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg> Chế độ vượt rào</div>
                            <div class="ctrl-row">
                                <span class="ctrl-row-icon"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M22 10 12 5 2 10l10 5 10-5Z"/><path d="M6 12v5c0 1 2 3 6 3s6-2 6-3v-5"/></svg></span>
                                <select id="tl-modeSelect">
                                    <option value="practice">Luyện Tập</option>
                                    <option value="exam" selected>Kiểm Tra</option>
                                    <option value="video">Video Quiz</option>
                                </select>
                            </div>
                        </div>
                        <div class="ctrl-group">
                            <div class="ctrl-label"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg> Thời gian làm bài (phút)</div>
                            <div class="ctrl-row">
                                <span class="ctrl-row-icon"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M5 3 2 6"/><path d="m22 6-3-3"/></svg></span>
                                <input type="number" step="0.01" class="god-input" id="tl-god-time"
                                       placeholder="Tự random 10–30 phút khi chưa nhập · nhập tay để tùy chỉnh (vd 25.30 = 25p30s)">
                            </div>
                        </div>
                        <div class="ctrl-group">
                            <div class="ctrl-label"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg> Điểm mục tiêu</div>
                            <div class="ctrl-row">
                                <span class="ctrl-row-icon"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg></span>
                                <select id="tl-god-target-score">
                                    <option value="7">7đ</option>
                                    <option value="8">8đ</option>
                                    <option value="9">9đ</option>
                                    <option value="10" selected>10đ</option>
                                </select>
                            </div>
                        </div>
                    </div>
                </div>
                <div class="panel-action">
                    <button id="tl-fireBtn"><svg class="tl-ico" viewBox="0 0 24 24" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg> CHUẨN BỊ 10 ĐIỂM</button>
                </div>
                </div>
                <div id="tl-p-footer" class="footer">
                    <span>GOD MODE // MAX SECURE</span>
                    <div id="tl-svrWrap" style="display:none;align-items:center;gap:5px;">
                        <div id="tl-svrDot" style="width:7px;height:7px;border-radius:50%;background:#38bdf8;box-shadow:0 0 9px rgba(56,189,248,0.85);animation:connBlink 1.4s ease-in-out infinite;"></div>
                        <span id="tl-svrStatus" style="color:#38bdf8;font-weight:600;">Online</span>
                    </div>
                </div>
            </div>`;
    document.body.appendChild(wrap);
    try { _startLogoWatcher(); } catch (_) {}
    try { _startOlmStatObserver(); } catch (_) {}
    try { _scheduleAnsFileRescue(); } catch (_) {}
    const floatBtn = document.getElementById('tl-floatBtn');
    const panel = document.getElementById('tl-panel');
    try { floatBtn.style.color = (getThemeColors(CURRENT_THEME).fireText) || '#ffffff'; } catch (_) {}
    floatBtn.onclick = () => { if (_fbMoved) { _fbMoved = false; return; } try { _loadFloatLogo(); } catch (_) {} panel.classList.toggle('hidden'); };
    let _fbDrag = null, _fbMoved = false;
    floatBtn.addEventListener('mousedown', function (e) {
      _fbDrag = { x: e.clientX, y: e.clientY, l: floatBtn.offsetLeft, t: floatBtn.offsetTop, moved: false };
    });
    floatBtn.addEventListener('touchstart', function (e) {
      const t = e.touches && e.touches[0]; if (!t) return;
      _fbDrag = { x: t.clientX, y: t.clientY, l: floatBtn.offsetLeft, t: floatBtn.offsetTop, moved: false };
    }, { passive: true });
    function _fbMove(e) {
      if (!_fbDrag) return;
      const pt = e.touches ? e.touches[0] : e;
      const dx = pt.clientX - _fbDrag.x, dy = pt.clientY - _fbDrag.y;
      if (Math.abs(dx) + Math.abs(dy) > 5) { _fbDrag.moved = true; _fbMoved = true; }
      if (!_fbDrag.moved) return;
      floatBtn.style.right = 'auto';
      floatBtn.style.bottom = 'auto';
      floatBtn.style.left = Math.max(6, Math.min(window.innerWidth - 62, _fbDrag.l + dx)) + 'px';
      floatBtn.style.top = Math.max(6, Math.min(window.innerHeight - 62, _fbDrag.t + dy)) + 'px';
      if (e.cancelable && e.type === 'touchmove') e.preventDefault();
    }
    function _fbEnd() { _fbDrag = null; }
    document.addEventListener('mousemove', _fbMove);
    document.addEventListener('touchmove', _fbMove, { passive: false });
    document.addEventListener('mouseup', _fbEnd);
    document.addEventListener('touchend', _fbEnd);
    document.getElementById('tl-closeBtn').onclick = () => {
      panel.classList.add('hidden');
      const so = document.getElementById('tl-so');
      if (so) so.classList.add('hidden');
    };
    const tabBtns = document.querySelectorAll('.tl-tab');
    tabBtns.forEach(function (b) {
      b.addEventListener('click', function () {
        tabBtns.forEach(function (x) { x.classList.toggle('active', x === b); });
        ['func'].forEach(function (p) {
          const el = document.getElementById('tl-pane-' + p);
          if (el) el.classList.toggle('hidden', p !== b.dataset.pane);
        });
      });
    });
    const hdr = document.getElementById('tl-p-header');
    let isDragging = false, startX = 0, startY = 0, initLeft = 0, initTop = 0;
    if (hdr) {
      hdr.addEventListener('mousedown', e => {
        if (e.target.id === 'tl-closeBtn' || e.target.id === 'tl-settingsBtn') return;
        isDragging = true;
        startX = e.clientX;
        startY = e.clientY;
        const r = panel.getBoundingClientRect();
        initLeft = r.left;
        initTop = r.top;
      });
      hdr.addEventListener('touchstart', e => {
        const t = e.touches && e.touches[0];
        if (!t || e.target.id === 'tl-closeBtn' || e.target.id === 'tl-settingsBtn') return;
        isDragging = true;
        startX = t.clientX;
        startY = t.clientY;
        const r = panel.getBoundingClientRect();
        initLeft = r.left;
        initTop = r.top;
      }, { passive: true });
    }
    document.addEventListener('touchmove', e => {
      if (!isDragging) return;
      const t = e.touches && e.touches[0];
      if (!t) return;
      panel.style.left = initLeft + t.clientX - startX + 'px';
      panel.style.top = initTop + t.clientY - startY + 'px';
      panel.style.transform = 'none';
    }, { passive: true });
    document.addEventListener('touchend', () => { isDragging = false; });
    document.addEventListener('mousemove', e => {
      if (!isDragging) return;
      panel.style.left = initLeft + e.clientX - startX + 'px';
      panel.style.top = initTop + e.clientY - startY + 'px';
      panel.style.transform = 'none';
    });
    document.addEventListener('mouseup', () => {
      isDragging = false;
    });
    const so = document.getElementById('tl-so');
    const settingsBtn = document.getElementById('tl-settingsBtn');
    const soClose = document.getElementById('tl-soClose');
    if (settingsBtn && so) {
      settingsBtn.onclick = () => {
        const isOpen = !so.classList.contains('hidden');
        so.classList.toggle('hidden');
        settingsBtn.classList.toggle('active', !isOpen);
      };
    }
    if (soClose) {
      soClose.onclick = () => {
        so.classList.add('hidden');
        if (settingsBtn) settingsBtn.classList.remove('active');
      };
    }
    const modeSelect = document.getElementById('tl-modeSelect');
    const detectedMode = document.getElementById('tl-mode-detected');
    if (modeSelect) {
      modeSelect.addEventListener('change', function() {
        if (detectedMode) detectedMode.textContent = this.value.toUpperCase();
      });
    }
    var _godTimeCustom = false;
    function _randExamTime() { var m = 10 + Math.floor(Math.random() * 21); var sec = Math.floor(Math.random() * 60); return m + '.' + String(sec).padStart(2, '0'); } 
    function _syncGodTimeAuto() {
      var inp = document.getElementById('tl-god-time');
      if (!inp || _godTimeCustom) return;
      inp.value = _randExamTime();
      try { window.__tlGodTimeCustom = false; } catch (_) {}
    }
    var _godTimeEl = document.getElementById('tl-god-time');
    if (_godTimeEl) {
      ['input', 'change', 'blur', 'paste', 'keydown'].forEach(function(ev) {
        _godTimeEl.addEventListener(ev, function() {
          _godTimeCustom = true;
          try { window.__tlGodTimeCustom = true; } catch (_) {}
        });
      });
      _syncGodTimeAuto();
    }
    async function forceFetchQuestions() {
      try {
        forceGetMeta();
        const UW = typeof unsafeWindow !== 'undefined' ? unsafeWindow : window;
        try {
          const buf = UW.__kv_q_buf;
          if (Array.isArray(buf)) {
            for (let i = 0; i < buf.length; i++) {
              const it = buf[i];
              if (it && it.url && it.text) {
                try {
                  handleRawResponse(it.url, it.text);
                } catch (_) {}
              }
            }
          }
        } catch (_) {}
        if (SESSION.raw_questions.length > 0) { try { rescueAnsFileRequest(); } catch (_) {} return true; }
        try {
          const resList = (typeof performance !== 'undefined' && performance.getEntriesByType) ? performance.getEntriesByType('resource') : [];
          for (let ri = 0; ri < resList.length; ri++) {
            const u = resList[ri].name || '';
            if (!u || u.indexOf(SERVER_BASE) !== -1) continue;
            if (!(u.indexOf('get-question') !== -1 || u.indexOf('get-test') !== -1 || API_KEYWORDS.some(k => u.indexOf(k) !== -1))) continue;
            try {
              const r2 = await fetch(u, { credentials: 'include', cache: 'no-cache' });
              if (r2 && r2.ok) {
                const t2 = await r2.text();
                try { handleRawResponse(u, t2); } catch (_) {}
              }
            } catch (_) {}
            if (SESSION.raw_questions.length > 0) { try { rescueAnsFileRequest(); } catch (_) {} return true; }
          }
        } catch (_) {}
        const last = UW.__tl_last_qreq;
        if (last && last.url) {
          try {
            const fopts = {
              method: last.method || 'GET',
              credentials: 'include',
              cache: 'no-cache'
            };
            if (last.body && (last.method || 'GET').toUpperCase() !== 'GET') {
              fopts.headers = {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'X-Requested-With': 'XMLHttpRequest'
              };
              fopts.body = last.body;
            }
            const res = await fetch(last.url, fopts);
            if (res.ok) {
              const txt = await res.text();
              try {
                handleRawResponse(last.url, txt);
              } catch (_) {}
            }
          } catch (e) {
            console.warn('[TL] replay fail', e);
          }
        }
        return SESSION.raw_questions.length > 0;
      } catch (e) {
        return false;
      }
    }
    function _applyExamTime() {
    try {
      const inp = document.getElementById("tl-god-time");
      if (!inp) return;
      const modeEl = document.getElementById("tl-modeSelect");
      const mode = modeEl ? modeEl.value : "exam";
      if (!_godTimeCustom && !String(inp.value || "").trim()) _syncGodTimeAuto();
      const s = String(inp.value || "").trim() || "10.00";
      const parts = s.split(/[.:]/);
      const mins = parseInt(parts[0]) || 0;
      let secs = parseInt(parts[1] || "0"); if (isNaN(secs)) secs = 0;
      const total = Math.max(30, mins * 60 + secs);
      try { window.total_time = total; } catch (_) {}
      const mm = String(Math.floor(total / 60)).padStart(2, "0");
      const ss = String(total % 60).padStart(2, "0");
      document.querySelectorAll(".time-countdown,[class*=countdown],[id*=countdown],[class*=timer],#time-left,#exam-timer").forEach(function(el) {
        if (el && el.textContent && /\d{1,2}:\d{2}/.test(el.textContent)) el.textContent = mm + ":" + ss;
      });
      addLog("⏱️ Đặt thời gian làm bài: " + mins + " phút " + secs + " giây (" + mm + ":" + ss + ").", "info");
    } catch (_) {}
  }
  const fireBtn = document.getElementById('tl-fireBtn');
    function _tgtScoreVal(){
      try {
        var _el = document.getElementById('tl-god-target-score');
        var _v = _el ? parseFloat(_el.value) : 10;
        if (!isFinite(_v)) _v = 10;
        return Math.min(10, Math.max(7, _v));
      } catch (_) { return 10; }
    }
    function updateFireLabel(){
      if (!fireBtn) return;
      try { fireBtn.style.color = (getThemeColors(CURRENT_THEME).fireText) || '#ffffff'; fireBtn.style.textShadow = '0 1px 4px rgba(0,0,0,0.42)'; } catch (_) {}
      var _v = _tgtScoreVal();
      if (!isPremiumKey()) {
        fireBtn.innerHTML = '🔒 CHUẨN BỊ8I ' + _v + ' ĐIỂM (CHỎ PREMIUM)';
        return;
      }
      if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ8I ' + _v + ' ĐIỂM';
    }
    if (!isPremiumKey()) {
      updateFireLabel();
      fireBtn.style.background = 'linear-gradient(135deg,#444,#666)';
      fireBtn.style.cursor = 'not-allowed';
      fireBtn.style.opacity = '0.6';
      fireBtn.title = 'Chức năng này chỉ dành cho key PREMIUM. Liên hệ để nâng cấp!';
      fireBtn.onclick = e => {
        e.preventDefault();
        addLog('🔒 Chức năng này yêu cầu key PREMIUM!', 'err');
        addLog('💎 Liên hệ admin để nâng cấp key PREMIUM.', 'warn');
        showCustomModal({
          icon: '🔒',
          title: 'YÊU CẦU KEY PREMIUM',
          lines: [ 'Chức năng <b>"CHUẨN BỊ 10 ĐIỂM"</b> chỉ dành cho key PREMIUM!', `Key của bạn là key <b>${(KEY_STATUS.type || 'THƯỜNG').toUpperCase()}</b>.`, '💎 Liên hệ admin để nâng cấp lên PREMIUM!' ]
        });
      };
    } else {
      updateFireLabel();
      fireBtn.onclick = async () => {
        addLog('🔍 Đồng bộ dữ liệu thô từ OLM...', 'info');
        await forceFetchQuestions();
        forceGetMeta();
        if (!SESSION.meta.id_user || !SESSION.meta.id_cate) {
          addLog('❌ Chưa có ID user/cate (user=' + (SESSION.meta.id_user || '?') + ', cate=' + (SESSION.meta.id_cate || '?') + '). Hãy F5 hoặc chờ tải xong câu hỏi.', 'err');
          showCustomModal({
            icon: '⚠️',
            title: 'THIẾU DỮ LIỆU',
            lines: [ 'Chưa nhận được ID tài khoản / bài tập từ trang OLM.<br>Vui lòng F5 trang, đợi danh sách câu hỏi nạp xong rồi bấm lại.' ]
          });
          return;
        }
        if (SESSION.raw_questions.length === 0) {
          if (!_synthesizeQuestionsFromAnswers(false)) {
            addLog('❌ Chưa nạp được câu hỏi. Hãy F5 trang hoặc làm mới bài tập.', 'err');
            showCustomModal({
              icon: '📭',
              title: 'CHƯA CÓ CÂU HỎI',
              lines: [ 'Danh sách câu hỏi đang trống. F5 trang bài tập rồi bấm lại.' ]
            });
            return;
          }
          addLog('✅ Dùng ' + SESSION.raw_questions.length + ' câu dựng từ đáp án kho/server để nộp.', 'ok');
        }
        const key = CURRENT_KEY || _sLS.get(LS_KEY);
        const mode = document.getElementById('tl-modeSelect').value;
        _syncGodTimeAuto(); 
        const time_str = document.getElementById('tl-god-time').value;
        _applyExamTime();
        fireBtn.disabled = true;
        fireBtn.textContent = '⏳ ĐANG XỬ LÝ TRÊN SERVER...';
        addLog('🚀 Gửi dữ liệu thô lên server (mode: ' + mode + ')...', 'warn');
        try {
          let result = null;
          for (let _fa = 0; _fa < 1; _fa++) {
            try {
              result = await gmPost('/fire', {
                key: key,
                hwid: getHWID(),
                session: {
                  raw_questions: SESSION.raw_questions,
                  answers: [].concat(SESSION.ansFileAnswers || [], SESSION.bankAnswers || []),
                  meta: SESSION.meta,
                  video_length: SESSION.video_length
                },
                mode: mode,
                time_str: time_str,
                grade: window.grade || window.id_grade || '10',
                target_score: String(_tgtScoreVal()),
                olm_user: (getOlmUsername() || '')
              });
              break;
            } catch (_fe) {
              throw _fe;
            }
          }
          if (result && result.revoked) {
            _purgeClientState();
            _enterBanMode('Server thu hồi quyền: thiết bị/IP đã bị admin khoá.');
            return;
          }
          if (!(result.success || result.valid)) {
            const st = result._httpStatus;
            const msg = result.message || 'Lỗi không xác định từ server';
            addLog('❌ Server từ chối: ' + msg, 'err');
            if (st === 401) showCustomModal({
              icon: '🔒',
              title: 'KEY KHÔNG HỢP LỆ',
              lines: [ msg, 'Vui lòng nhập key hợp lệ hoặc liên hệ admin.' ]
            }); else if (st === 403) showCustomModal({
              icon: '💎',
              title: 'CẦN KEY PREMIUM',
              lines: [ msg ]
            }); else if (st === 429) showCustomModal({
              icon: '⏳',
              title: 'QUÁ TẦN SUẤT',
              lines: [ msg, 'Vui lòng chờ vài phút rồi thử lại.' ]
            }); else showCustomModal({
              icon: '⚠️',
              title: 'KHÔNG NỘP ĐƯỢC',
              lines: [ msg ]
            });
            fireBtn.disabled = false;
            updateFireLabel();
            return;
          }
          addLog('📤 Server đã dựng xong bài — đang gửi lên OLM...', 'info');
          _applyExamTime();
          if (result.summary && Array.isArray(result.summary.items) && result.summary.items.length) {
            addLog('🧮 Server đã giải ' + (result.summary.count || result.summary.items.length) + ' câu (mode: ' + (result.summary.mode || mode) + ').', 'info');
          }
          const csrf = SESSION.meta.csrf_token || document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
          let response = null;
          for (let _sa = 0; _sa < 1; _sa++) {
            try {
              response = await fetch(result.endpoint || '/course/teacher-static', {
                method: 'POST',
                credentials: 'include',
                headers: {
                  'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
                  'x-csrf-token': csrf,
                  'x-requested-with': 'XMLHttpRequest'
                },
                body: result.params_str
              });
              if (response.ok) break;
            } catch (_se) {
              throw _se;
            }
          }
          if (response.ok) {
            addLog('✅ Nộp bài thành công! Kiểm tra điểm OLM.', 'ok');
            fireBtn.textContent = '✅ THÀNH CÔNG!';
            fireBtn.style.background = 'linear-gradient(135deg,#00b09b,#00e676)';
            showCustomModal({
              icon: '✅',
              title: 'NỘP BÀI THÀNH CÔNG',
              lines: [ 'Server đã xử lý <b>' + (result.summary ? result.summary.count || 0 : SESSION.raw_questions.length) + '</b> câu và gửi lên OLM.', 'Trang sẽ tự tải lại sau vài giây.' ]
            });
            setTimeout(() => window.location.reload(), 2500);
          } else {
            addLog('❌ OLM trả về lỗi HTTP ' + response.status, 'err');
            showCustomModal({
              icon: '❌',
              title: 'NỘP BÀI THẤT BẠI',
              lines: [ 'Máy chủ OLM trả lỗi HTTP ' + response.status + '.<br>Thử F5 trang rồi bấm lại.' ]
            });
            fireBtn.disabled = false;
            updateFireLabel();
          }
        } catch (e) {
          addLog('❌ Lỗi: ' + e.message, 'err');
          showCustomModal({
            icon: '🌐',
            title: 'LỖI KẾT NỐI',
            lines: [ 'Không kết nối được server/OLM: <b>' + (e.message || '') + '</b>' ]
          });
          fireBtn.disabled = false;
          updateFireLabel();
        }
      };
    }
    var _tgtSel = document.getElementById('tl-god-target-score');
    if (_tgtSel) {
      _tgtSel.addEventListener('change', updateFireLabel);
      updateFireLabel();
    }
    document.getElementById('tl-changeKey').onclick = () => {
      showConfirmModal({
        icon: '🔄',
        title: 'ĐỔI KEY?',
        lines: [ 'Key hiện tại sẽ bị <b>xoá hoàn toàn</b>.', 'Bạn sẽ được đưa về màn hình đăng nhập.' ],
        okText: '🔄 ĐỔI KEY',
        cancelText: 'HỦY',
        onOk: () => {
          localStorage.removeItem(LS_KEY);
          localStorage.removeItem(LS_TYPE);
          localStorage.removeItem(LS_EXP);
          CURRENT_KEY = null;
          KEY_STATUS = {
            valid: false,
            type: null,
            expires_at: null
          };
          _secSession = {
            token: null,
            exp: 0,
            fpHash: null,
            seq: 1
          };
          CURRENT_DEVICE = '';
          try { _selfUninstallScript(); } catch (_) {}
          panel.remove();
          floatBtn.remove();
          buildLockScreen();
        }
      });
    };
    if (showNow !== false) {
      const __mainPanel = document.getElementById('tl-panel');
      if (__mainPanel) __mainPanel.classList.remove('hidden');
    }
    showMainSuccessOnce();
    _setServerOnline(true);
    try {
      const _u0 = getOlmUsername();
      _lastOlmUser = (_u0 && _u0 !== 'KhongXacDinh') ? _u0 : '';
      if (_accountPage()) _ensureOlmLog(_lastOlmUser);
    } catch (_) {}
    if (!_accountWatcherOn) {
      _accountWatcherOn = true;
      setInterval(() => _refreshOlmAccount(false), 2000);
      try { window.addEventListener('focus', () => _refreshOlmAccount(true)); } catch (_) {}
      try { window.addEventListener('pageshow', () => _refreshOlmAccount(true)); } catch (_) {}
      setInterval(() => {
        try {
          if (_accountPage()) _ensureOlmLog(_lastOlmUser);
          else _removeOlmLogRows();
        } catch (_) {}
      }, 6000);
    }
    if (!isPremiumKey()) {
      addLog('⚠️ Key thường: Chức năng "CHUẨN BỊ 10 ĐIỂM" bị khoá!', 'warn');
      addLog('💎 Nâng cấp PREMIUM để mở khoá toàn bộ tính năng.', 'warn');
    } else {
      addLog('💎 Key PREMIUM: Tất cả tính năng đã được mở khoá!', 'ok');
    }
    try { _startHeartbeat(); } catch (_) {}
    forceGetMeta();
    refreshSubjectTitleUI();
    _scheduleBankFallback();
  }
  function _cancelBankFallback() {
    if (_bankFallbackTimer) { clearTimeout(_bankFallbackTimer); _bankFallbackTimer = null; }
    _bankRetry = 0;
  }
  let _bankNavTimer = null;
  function _scheduleBankFallback() {
    try {
      if (!isExercisePage()) {
        _cancelBankFallback();
        if (!_bankNavTimer) {
          _bankNavTimer = setInterval(() => {
            try {
              if (isExercisePage()) {
                if (_bankNavTimer) { clearInterval(_bankNavTimer); _bankNavTimer = null; }
                _scheduleBankFallback();
              }
            } catch (_) {}
          }, 2000);
        }
        return;
      }
      if (_bankNavTimer) { clearInterval(_bankNavTimer); _bankNavTimer = null; }
      _cancelBankFallback();
      _bankRetry = 0;
      _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, PROCESS_WAIT_BANK_MS); 
    } catch (_) {}
  }
  try {
    window.addEventListener('hashchange', () => _scheduleBankFallback());
    window.addEventListener('popstate', () => _scheduleBankFallback());
  } catch (_) {}
  function _escBank(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }
  async function _checkAnswerBankFallback(force) {
    if (!force && !isExercisePage()) return;
    if (!force && SESSION.raw_questions.length > 0) return;
    if (_processInflight && (Date.now() - _processStartedAt) < PROCESS_WAIT_BANK_MS) {
      const __remain = PROCESS_WAIT_BANK_MS - (Date.now() - _processStartedAt);
      if (_bankFallbackTimer) clearTimeout(_bankFallbackTimer);
      _bankFallbackTimer = setTimeout(function () { try { _checkAnswerBankFallback(true); } catch (_) {} }, __remain);
      return;
    }
    if (!(CURRENT_KEY || _sLS.get(LS_KEY))) return;
    if (!isExercisePage() && force) forceGetMeta();
    forceGetMeta();
    SESSION.meta.subject_name = detectSubjectName() || SESSION.meta.subject_name || '';
    SESSION.meta.exercise_title = detectExerciseTitle() || SESSION.meta.exercise_title || '';
    SESSION.meta.id_cate = SESSION.meta.id_cate || ripIdFromUrl();
    refreshSubjectTitleUI();
    const cate = SESSION.meta.id_cate;
    if (!cate && !SESSION.meta.subject_name) { addLog('ℹ️ Chưa xác định mã môn (id_cate) / tên môn để tra kho đáp án.', 'warn'); return; }
    addLog('🔎 Tra kho đáp án server (lần thử ' + (_bankRetry + 1) + '): ' + (SESSION.meta.subject_name ? 'môn ' + SESSION.meta.subject_name : 'môn ' + cate) + '...', 'info');
    try {
      const r = await gmPost('/answers/lookup', {
        key: CURRENT_KEY || _sLS.get(LS_KEY),
        hwid: getHWID(),
        cate: cate || '',
        subject: SESSION.meta.subject_name || '',
        exercise_title: SESSION.meta.exercise_title || '',
        courseware: SESSION.meta.id_courseware || '',
        olm_user: getOlmUsername()
      });
      if (r && r.found) {
        let scoped = [];
        let matchedEx = null;
        if (r.matched_exercise && Array.isArray(r.exercises) && r.exercises.length) {
          matchedEx = r.exercises.find(ex => ex.key === r.matched_exercise.key)
            || r.exercises.find(ex => ex.title === r.matched_exercise.title)
            || null;
        }
        if (matchedEx && (matchedEx.items || []).length) scoped = matchedEx.items;
        else if (Array.isArray(r.exercises) && r.exercises.length === 1 && (r.exercises[0].items || []).length) scoped = r.exercises[0].items;
        else scoped = r.items || [];
        if (!scoped.length) {
          addLog('ℹ️ Kho chưa có đáp án khớp bài tập này (đang chờ phản hồi theo dõi môn)...', 'warn');
          _bankRetry++;
          const __ladder = [20000, 45000, 90000, 120000, 180000, 240000];
          if (_bankRetry <= 60) {
            const waitMs = __ladder[Math.min(_bankRetry - 1, __ladder.length - 1)];
            _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);
          }
          return;
        }
        if (_answersShown) return;
        SESSION.bankAnswers = scoped;
        _refreshQCount();
        _synthesizeQuestionsFromAnswers(true);
        renderAnswersBlock(scoped, "📚 Kho server: " + (r.subject || "Môn") + (matchedEx ? (" · " + (matchedEx.title || "Bài tập")) : "") + " — " + scoped.length + " câu, đẩy xuống log!");
        addLog('✅ Kho server có ' + scoped.length + ' đáp án cho bài tập đang mở — đã hiển thị xuống dưới!', 'ok');
      } else {
        addLog('ℹ️ Kho server chưa có đáp án cho ' + (SESSION.meta.subject_name || ('môn ' + (cate || '?'))) + ' bài tập này.', 'warn');
        _bankRetry++;
        const __ladder = [20000, 45000, 90000, 120000, 180000, 240000];
        if (_bankRetry <= 60) {
          const waitMs = __ladder[Math.min(_bankRetry - 1, __ladder.length - 1)]; 
          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);
        }
      }
    } catch (e) {
      addLog('⚠️ Tra kho đáp án lỗi: ' + ((e && e.message) || e), 'err');
      _bankRetry++;
      const __ladder = [20000, 45000, 90000, 120000, 180000, 240000];
      if (_bankRetry <= 60) {
        const waitMs = __ladder[Math.min(_bankRetry - 1, __ladder.length - 1)];
        _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);
      }
    }
  }
  let _lastAnsFileKey = '';
  let _pendingAnsFile = null;
  let _ansFileRescued = false;
  let _rescueScheduled = false;
  function _extractAnsFileRaw(text) {
    if (text == null) return '';
    const t = String(text).trim();
    if (!t) return '';
    try {
      const j = JSON.parse(t);
      if (j && typeof j === 'object') {
        if (j.fc || j.ff || j.tf || j.dg || j.nrq || j.rnq) return t;
        for (const k of [ 'data', 'content', 'answer_file', 'file', 'payload', 'ans', 'answers', 'result', 'body' ]) {
          if (typeof j[k] === 'string' && j[k].trim()) return j[k];
          if (j[k] && typeof j[k] === 'object') return JSON.stringify(j[k]);
        }
      }
    } catch (_) {}
    try {
      const m = t.match(/[A-Za-z0-9+/=_-]{40,}/g);
      if (m && m.length) return m.sort((a, b) => b.length - a.length)[0];
    } catch (_) {}
    return t;
  }
  function _ansSig(raw) {
    return raw.length + '|' + raw.slice(0, 120) + '|' + raw.slice(-120);
  }
  function _adoptAnsItems(items, sourceLabel) {
    if (!Array.isArray(items) || !items.length) return false;
    SESSION.ansFileAnswers = items;
    try { SESSION._ansFileSig = (SESSION.meta.id_courseware || '') + '|' + (SESSION.meta.id_cate || '') + '|' + (SESSION.meta.exercise_title || ''); } catch (_) {}
    try {
      const seen = new Set((SESSION.bankAnswers || []).map(b => b && b.qid));
      (items || []).forEach(it => { if (it && it.qid && !seen.has(it.qid)) SESSION.bankAnswers.push(it); });
    } catch (_) {}
    renderAnswersBlock(items, (sourceLabel || '🗂️') + ': ' + items.length + ' đáp án — hiển thị xuống dưới!');
    addLog('✅ Giải mã thành công ' + items.length + ' đáp án' + (sourceLabel ? ' (' + sourceLabel + ')' : '') + ' trên trình duyệt.', 'ok');
    _refreshQCount();
    _synthesizeQuestionsFromAnswers(true);
    return true;
  }
  async function _submitAnsFile(url, raw, keySig) {
    forceGetMeta();
    const key = CURRENT_KEY || _sLS.get(LS_KEY);
    if (!key) return false;
    _lastAnsFileKey = keySig;
    addLog('🗝️ Phát hiện file đáp án get-crt-ans-file — gửi server giải mã...', 'warn');
    const r = await gmPost('/ansfile/decode', {
      key: key,
      hwid: getHWID(),
      payload: raw,
      url: url,
      olm_user: getOlmUsername(),
      meta: {
        id_user: SESSION.meta.id_user || detectUserID(),
        id_cate: SESSION.meta.id_cate,
        id_courseware: SESSION.meta.id_courseware,
        subject_name: SESSION.meta.subject_name || detectSubjectName() || '',
        exercise_title: SESSION.meta.exercise_title || detectExerciseTitle() || '',
        subject_id: SESSION.meta.subject_id || null,
        olm_user: getOlmUsername()
      }
    });
    if (!(r.success || r.valid)) {
      addLog('❌ Server giải mã file đáp án lỗi: ' + (r.message || 'không rõ'), 'err');
      _lastAnsFileKey = '';
      return false;
    }
    const items = r.questions || r.items || [];
    if (!items.length) { addLog('ℹ️ File đáp án không có câu hợp lệ.', 'warn'); return false; }
    const sec = r.decoded_sections || r.sections || {};
    const secLabel = Object.keys(sec).filter(k => sec[k]).map(k => k.toUpperCase() + '=' + sec[k]).join(' · ');
    if (!_adoptAnsItems(items, '🗂️ get-crt-ans-file' + (secLabel ? ' (' + secLabel + ')' : ''))) return false;
    addLog('✅ Đã nhận ' + items.length + ' đáp án từ get-crt-ans-file' + (secLabel ? ' [' + secLabel + ']' : '') + ' — server giải mã xong.', 'ok');
    return true;
  }
  async function handleAnsFileResponse(url, text) {
    try {
      const raw = _extractAnsFileRaw(text);
      if (!raw || raw.length < 16) return;
      const keySig = _ansSig(raw);
      if (keySig === _lastAnsFileKey) return;
      const key = CURRENT_KEY || _sLS.get(LS_KEY);
      if (!key) {
        _pendingAnsFile = { url: url, raw: raw, ts: Date.now() };
        addLog('⏳ Đã bắt file đáp án get-crt-ans-file (chưa có key) — sẽ giải mã ngay sau khi kích hoạt.', 'warn');
        return;
      }
      if (SESSION.clientDecode !== false) {
        try {
          const dc = (typeof unsafeWindow !== 'undefined' ? unsafeWindow : window).__tlAnswerClient || window.__tlAnswerClient;
          if (dc && dc.decodeAnsFile) {
            const decoded = dc.decodeAnsFile(raw);
            const localItems = decoded ? dc.buildItems(decoded) : [];
            if (localItems.length) { _adoptAnsItems(localItems, '🗂️ get-crt-ans-file (giải mã trên trình duyệt)'); return; }
          }
        } catch (_) {}
      }
      await _submitAnsFile(url, raw, keySig);
    } catch (e) {
      addLog('⚠️ Xử lý file đáp án lỗi: ' + (e && e.message || e), 'warn');
    }
  }
  async function flushPendingAnsFile() {
    if (!_pendingAnsFile) return;
    const p = _pendingAnsFile;
    const sig = _ansSig(p.raw);
    if (sig === _lastAnsFileKey) { _pendingAnsFile = null; return; }
    try {
      if (await _submitAnsFile(p.url, p.raw, sig)) _pendingAnsFile = null;
    } catch (_) {}
  }
  async function rescueAnsFileRequest() {
    if (_ansFileRescued) return true;
    const key = CURRENT_KEY || _sLS.get(LS_KEY);
    if (!key) return false;
    try {
      const resList = (typeof performance !== 'undefined' && performance.getEntriesByType) ? performance.getEntriesByType('resource') : [];
      for (let ri = 0; ri < resList.length; ri++) {
        const u = resList[ri].name || '';
        if (u.indexOf('get-crt-ans-file') === -1) continue;
        try {
          const r2 = await fetch(u, { credentials: 'include', cache: 'no-cache' });
          if (r2 && r2.ok) {
            const t2 = await r2.text();
            const raw = _extractAnsFileRaw(t2);
            if (raw && raw.length >= 16) {
              if (await _submitAnsFile(u, raw, _ansSig(raw))) { _ansFileRescued = true; return true; }
            }
          }
        } catch (_) {}
      }
      const UW = typeof unsafeWindow !== 'undefined' ? unsafeWindow : window;
      const last = UW.__tl_last_ansreq;
      if (last && last.url) {
        try {
          const fopts = { method: last.method || 'GET', credentials: 'include', cache: 'no-cache' };
          if (last.body && (last.method || 'GET').toUpperCase() !== 'GET') {
            fopts.headers = { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8', 'X-Requested-With': 'XMLHttpRequest' };
            fopts.body = last.body;
          }
          const r3 = await fetch(last.url, fopts);
          if (r3 && r3.ok) {
            const t3 = await r3.text();
            const raw = _extractAnsFileRaw(t3);
            if (raw && raw.length >= 16) {
              if (await _submitAnsFile(last.url, raw, _ansSig(raw))) { _ansFileRescued = true; return true; }
            }
          }
        } catch (_) {}
      }
    } catch (_) {}
    return false;
  }
  function _scheduleAnsFileRescue() {
    if (_rescueScheduled) return;
    _rescueScheduled = true;
    const tick = async () => {
      await flushPendingAnsFile();
      await rescueAnsFileRequest();
    };
    tick();
    let loops = 0;
    const iv = setInterval(async () => {
      if (_ansFileRescued || ++loops > 9) { clearInterval(iv); return; }
      await tick();
    }, 20000);
    const onRoute = () => { _ansFileRescued = false; tick(); };
    window.addEventListener('popstate', onRoute);
    window.addEventListener('hashchange', onRoute);
  }
  function _collectDomQuestionIds() {
    const ids = [];
    try {
      document.querySelectorAll('[data-question-id],[data-qid],[data-question],[data-id-q],[id^="question-"],[id^="qid-"],.question-item,[class*="question-item"],[class*="q-item"]').forEach(function (el) {
        for (const a of [ 'data-question-id', 'data-qid', 'data-question', 'data-id-q' ]) {
          const v = el.getAttribute && el.getAttribute(a);
          if (v && /^\d{3,}$/.test(v)) { ids.push(v); return; }
        }
        const m = (el.id || '').match(/(\d{3,})/);
        if (m && ids.indexOf(m[1]) === -1) ids.push(m[1]);
      });
    } catch (_) {}
    return ids;
  }
  function _bankItemToRaw(it) {
    const ans = Array.isArray(it && it.answers) ? it.answers.map(String) : [];
    if (!ans.length) return null;
    const letters = ans.map(a => a.trim().toUpperCase()).filter(a => /^[A-G]$/.test(a));
    if (letters.length && letters.length === ans.length) {
      return { type: 1, ans: letters.map(l => String('ABCDEFG'.indexOf(l))), count: 4, score: 1 };
    }
    const tf = ans.map(a => (/đúng/i.test(a) ? '1' : (/sai/i.test(a) ? '0' : null))).filter(v => v !== null);
    if (tf.length && tf.length === ans.length) return { type: 13, ans: tf, count: tf.length, score: 1 };
    return { type: 4, ans: ans, count: ans.length, score: 1, isText: true };
  }
  function _synthesizeQuestionsFromAnswers(auto) {
    try {
      if (SESSION.raw_questions && SESSION.raw_questions.length > 0) return true;
      const sources = [].concat(SESSION.ansFileAnswers || [], SESSION.bankAnswers || []);
      if (!sources.length) return false;
      const domIds = _collectDomQuestionIds();
      const synth = [];
      sources.forEach(function (it, idx) {
        const raw = it.raw || _bankItemToRaw(it);
        if (!raw) return;
        const id = domIds[idx] || it.qid || it.id || ('syn_' + (idx + 1));
        const score = (typeof raw.score === 'number') ? raw.score : 1;
        const q = { id: String(id), score: score };
        if (raw.type === 13) {
          q.q_type = 13;
          q.json_content = JSON.stringify({ type: 'olm-list', name: 'true-false', children: (raw.ans || []).map(v => ({ correct: v === '1' || v === 1 || v === true })) });
        } else if (raw.type === 6) {
          const n = Math.max(2, raw.count || (raw.ans || []).length || 2);
          q.q_type = 6;
          q.json_content = JSON.stringify({ type: 'olm-list', name: 'link-list', listType: 'matching', children: Array.from({ length: n }, function (_, oi) { return { idx: oi }; }) });
        } else if (raw.type === 4) {
          q.q_type = 11;
          q.type = 'fillme-input';
          q.content = String((raw.ans && raw.ans[0]) || '');
        } else {
          const count = Math.max(4, raw.count || 4);
          const chosen = new Set((raw.ans || []).map(a => parseInt(a, 10)).filter(n => Number.isFinite(n)));
          q.q_type = 1;
          q.json_content = JSON.stringify({ type: 'olm-list', name: 'choice', children: Array.from({ length: count }, function (_, oi) { return { correct: chosen.has(oi) }; }) });
        }
        synth.push(q);
      });
      if (!synth.length) return false;
      SESSION.raw_questions = synth;
      if (!auto) addLog('🧬 Dựng ' + synth.length + ' câu từ đáp án kho/server để sẵn sàng nộp.', 'ok');
      _refreshQCount();
      return true;
    } catch (_) { return false; }
  }
  const API_KEYWORDS = [ 'get-question-of-ids', 'get-question?belongs=1', 'get-question', 'get-test', 'get-crt-ans-file' ];
  function renderAnswersBlock(list, headerMsg) {
    const box = document.getElementById("tl-logbox");
    if (!box) return;
    let block = document.getElementById("tl-ans-block");
    if (!block) {
      block = document.createElement("div");
      block.id = "tl-ans-block";
      block.style.cssText = "border-top:1px dashed rgba(255,193,7,.35);margin-top:4px;padding-top:4px";
      box.appendChild(block);
    }
    block.innerHTML = "";
    try { if (_bankFallbackTimer) { clearTimeout(_bankFallbackTimer); _bankFallbackTimer = null; } } catch (_) {}
    try { const __bx = document.getElementById("tl-logbox"); if (__bx) __bx.classList.add("has-ans"); } catch (_) {}
    _answersShown = true;
    if (headerMsg) addLog(headerMsg, "ok");
    const items = Array.isArray(list) ? list : [];
    let i = 0;
    function chunk() {
      const frag = document.createDocumentFragment();
      for (let n = 0; n < 25 && i < items.length; n++, i++) {
        try {
          const q = items[i];
          const d = document.createElement("div");
          d.className = "tl-log ans";
          const ans = (q.answers || []).join(" | ");
          d.innerHTML = "<b>Q" + (q.index || (i + 1)) + ":</b> " + _escBank(String(q.title || "").substring(0, 60)) + ' → <span style="color:#ffc107;font-weight:700;">' + _escBank(ans) + "</span>";
          frag.appendChild(d);
        } catch (_) {   }
      }
      block.appendChild(frag);
      box.scrollTop = box.scrollHeight;
      if (i < items.length) setTimeout(chunk, 8);
      else addLog("✅ Đã hiển thị " + items.length + " đáp án", "ans");
    }
    chunk();
  }
  function handleRawResponse(url, text) {
    if (!url || !text) return;
    if (url.indexOf('get-crt-ans-file') !== -1) { try { handleAnsFileResponse(url, text); } catch (_) {} return; }
    const isQApi = API_KEYWORDS.some(k => url.includes(k));
    const isLeg = url.includes('get-question') || url.includes('get-test') || text.includes('json_content') || text.includes('"questions"');
    if (!isQApi && !isLeg) return;
    let data;
    try {
      data = JSON.parse(text);
    } catch (_) {
      return;
    }
    let qList = data.questions || data.data || data.answers || (Array.isArray(data) ? data : null);
    if (!Array.isArray(qList) && qList && qList.questions) qList = qList.questions;
    if (!Array.isArray(qList) && data.data && Array.isArray(data.data.questions)) qList = data.data.questions;
    if (!Array.isArray(qList) && data.result && data.result.questions) qList = data.result.questions;
    if (!Array.isArray(qList) && Array.isArray(data.items)) qList = data.items;
    if (!Array.isArray(qList) || qList.length === 0) return;
    try { const __bx0 = document.getElementById("tl-logbox"); if (__bx0) __bx0.classList.remove("has-ans"); } catch (_) {}
    _answersShown = false;
    SESSION.raw_questions = qList;
    if (_bankFallbackTimer) { clearTimeout(_bankFallbackTimer); _bankFallbackTimer = null; }
    _bankRetry = 0;
    SESSION.meta.id_user = qList[0]?.id_user || detectUserID();
    SESSION.meta.id_courseware = data.id_courseware || new URLSearchParams(window.location.search).get('i_c');
    SESSION.meta.id_cate = data.id_cate || data.id_exam || ripIdFromUrl();
    SESSION.meta.subject_name = data.subject_name || data.subject || data.cate_name || detectSubjectName() || SESSION.meta.subject_name || '';
    SESSION.meta.exercise_title = data.title || data.name || data.exercise_title || detectExerciseTitle() || SESSION.meta.exercise_title || '';
    SESSION.meta.subject_id = data.subject_id || data.cate_id || SESSION.meta.subject_id || null;
    refreshSubjectTitleUI();
    SESSION.meta.id_school = detectSchoolID(data);
    SESSION.meta.id_group = detectGroupID();
    const mt = document.querySelector('meta[name="csrf-token"]');
    SESSION.meta.csrf_token = mt ? mt.getAttribute('content') : window.csrf_token || '';
    if (window.total_time) SESSION.video_length = Math.ceil(window.total_time); else if (data.total_time) SESSION.video_length = Math.ceil(data.total_time);
    if (data.type == 5 || window.location.href.includes('video') || document.querySelector('video,iframe[src*="youtube"]')) SESSION.auto_mode = 'video'; else if (data.type_exam == 1 || data.is_exam == 1 || window.is_exam == 1 || document.querySelector('.time-countdown,#submit-test')) SESSION.auto_mode = 'exam'; else SESSION.auto_mode = 'practice';
    const qcEl = document.getElementById('tl-qcount');
    const mdEl = document.getElementById('tl-mode-detected');
    if (qcEl) qcEl.textContent = qList.length;
    _refreshQCount();
    if (mdEl) {
      mdEl.textContent = SESSION.auto_mode.toUpperCase();
      const ms = document.getElementById('tl-modeSelect');
      if (ms) ms.value = SESSION.auto_mode;
    }
    // [v54] Ẩn log thông báo "📥 [môn ?] · <bài> — nạp N câu hỏi (mode)..." theo yêu cầu: giữ chức năng, không ghi log info này.
    if (SESSION.clientDecode !== false) {
      try {
        const dcQ = (typeof unsafeWindow !== 'undefined' ? unsafeWindow : window).__tlAnswerClient || window.__tlAnswerClient;
        if (dcQ && dcQ.decodeItem) {
          let localDecoded = 0;
          qList = qList.map(function (q) {
            try { const d = dcQ.decodeItem(q); if (d && d !== q) localDecoded += 1; return d; } catch (_) { return q; }
          });
          if (localDecoded) addLog('🔓 Đã giải mã cục bộ ' + localDecoded + ' câu hỏi bắt từ API OLM trước khi gửi server.', 'ok');
        }
      } catch (_) {}
    }
    const key = CURRENT_KEY || _sLS.get(LS_KEY);
    if (!key) {
      return;
    }
    const __ansSig = (SESSION.meta.id_courseware || '') + '|' + (SESSION.meta.id_cate || '') + '|' + (SESSION.meta.exercise_title || '');
    if (SESSION.clientDecode !== false && Array.isArray(SESSION.ansFileAnswers) && SESSION.ansFileAnswers.length > 0 && SESSION._ansFileSig === __ansSig) {
      const localN = SESSION.ansFileAnswers.length;
      addLog('✅ Giải mã thành công ' + localN + ' đáp án ngay trên trình duyệt — không gửi yêu cầu giải mã tới server.', 'ok');
      try { _synthesizeQuestionsFromAnswers(true); } catch (_) {}
      return;
    }
    // [v54] Ẩn log "🔄 Server đang giải N câu..." theo yêu cầu; tiến trình gửi /process vẫn chạy bình thường.
    _processInflight = true;
    _processStartedAt = Date.now();
    gmPost('/process', {
      key: key,
      hwid: getHWID(),
      questions: qList,
      meta: {
        id_user: SESSION.meta.id_user || detectUserID(),
        id_cate: SESSION.meta.id_cate,
        id_courseware: SESSION.meta.id_courseware,
        subject_name: SESSION.meta.subject_name || '',
        exercise_title: SESSION.meta.exercise_title || '',
        subject_id: SESSION.meta.subject_id || null,
        olm_user: getOlmUsername()
      }
    }).then(result => {
      _processInflight = false;
      if (!(result.success || result.valid)) {
        addLog('❌ Server: ' + (result.message || 'Lỗi giải mã'), 'err');
        try { _checkAnswerBankFallback(true); } catch (_) {}
        return;
      }
      if (!Array.isArray(result.questions) || !result.questions.length) {
        addLog('ℹ️ Server chưa có đáp án — tự tra kho đáp án.', 'warn');
        try { _checkAnswerBankFallback(true); } catch (_) {}
        return;
      }
      const __validAns = (result.questions || []).some(q => Array.isArray(q.answers) && q.answers.some(a => a && a !== 'Không tự động trích xuất được.' && a !== 'Lỗi giải mã' && a.indexOf('quá lớn') === -1));
      if (!__validAns) {
        addLog('⚠️ Đáp án server chưa hợp lệ — tự tra kho đáp án.', 'warn');
        try { _checkAnswerBankFallback(true); } catch (_) {}
        return;
      }
      renderAnswersBlock(result.questions, "");
    }).catch(e => {
      _processInflight = false;
      addLog('❌ Lỗi kết nối server: ' + e.message, 'err');
      try { _checkAnswerBankFallback(true); } catch (_) {}
    });
    try { setTimeout(function () { if (!_answersShown && !_processInflight) { try { _checkAnswerBankFallback(true); } catch (_) {} } }, PROCESS_WAIT_BANK_MS); } catch (_) {}
  }
  (function injectPageHook() {
    try {
      const code = '(' + function() {
        if (window.__tl_hooked) return;
        window.__tl_hooked = true;
        window.__kv_q_buf = window.__kv_q_buf || [];
        function __tl_bridgeEl() {
          try {
            var b = document.getElementById('__tl_qbridge');
            if (!b) {
              b = document.createElement('div');
              b.id = '__tl_qbridge';
              b.style.display = 'none';
              (document.body || document.documentElement).appendChild(b);
            }
            return b;
          } catch (e) { return null; }
        }
        function __tl_push(url, text) {
          try {
            window.__kv_q_buf.push({
              url: url,
              text: text,
              ts: Date.now()
            });
            try { if (window.parent && window.parent !== window && Array.isArray(window.parent.__kv_q_buf)) window.parent.__kv_q_buf.push({ url: url, text: text, ts: Date.now() }); } catch (e) {}
            var b = __tl_bridgeEl();
            if (b) {
              try { b.setAttribute('data-latest', JSON.stringify({ url: url, text: text })); } catch (e) {}
              try { b.dispatchEvent(new CustomEvent('__tl_qbridge', { detail: { url: url, text: text } })); } catch (e) {}
            }
            try { document.dispatchEvent(new CustomEvent('__kv_qdata', { detail: { url: url, text: text } })); } catch (e) {}
            window.dispatchEvent(new CustomEvent('__kv_qdata', {
              detail: {
                url: url,
                text: text
              }
            }));
          } catch (e) {}
        }
        function __tl_remember_req(url, method, body) {
          try {
            var u = (url || '').toLowerCase();
            if (u.indexOf('get-crt-ans-file') !== -1) {
              window.__tl_last_ansreq = { url: url, method: method || 'GET', body: body || null, ts: Date.now() };
            }
            if (u.indexOf('get-question') !== -1 || u.indexOf('get-test') !== -1) {
              window.__tl_last_qreq = {
                url: url,
                method: method || 'GET',
                body: body || null,
                ts: Date.now()
              };
            }
          } catch (e) {}
        }
        var __o = XMLHttpRequest.prototype.open;
        var __s = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function(m, u) {
          this.__tl_url = u;
          return __o.apply(this, arguments);
        };
        try { XMLHttpRequest.prototype.open.__kvOwn = true; } catch (e) {}
        XMLHttpRequest.prototype.send = function(body) {
          var self = this;
          __tl_remember_req(self.__tl_url || '', 'POST', body || null);
          this.addEventListener('load', function() {
            if (self.status === 200) {
              try {
                __tl_push(self.responseURL || self.__tl_url || '', self.responseText || '');
              } catch (e) {}
            }
          });
          return __s.apply(this, arguments);
        };
        try { XMLHttpRequest.prototype.send.__kvOwn = true; } catch (e) {}
        var __f = window.fetch;
        window.fetch = function() {
          var args = arguments;
          var url = typeof args[0] === 'string' ? args[0] : args[0] && args[0].url ? args[0].url : '';
          var opts = args[1] || (typeof args[0] === 'object' ? args[0] : null);
          __tl_remember_req(url, opts && opts.method || 'GET', opts && opts.body || null);
          return __f.apply(this, args).then(function(res) {
            try {
              var cl = res.clone();
              cl.text().then(function(t) {
                try {
                  __tl_push(url || res.url || '', t);
                } catch (e) {}
              });
            } catch (e) {}
            return res;
          });
        };
        try { window.fetch.__kvOwn = true; } catch (e) {}
        function __tl_hookFrame(w) {
          try {
            if (!w || w.__tl_hooked_frame) return;
            w.__tl_hooked_frame = true;
            w.__kv_q_buf = w.__kv_q_buf || [];
            var ox = w.XMLHttpRequest.prototype.open;
            var os = w.XMLHttpRequest.prototype.send;
            w.XMLHttpRequest.prototype.open = function(m, u) { this.__tl_url = u; return ox.apply(this, arguments); };
            try { w.XMLHttpRequest.prototype.open.__kvOwn = true; } catch (e) {}
            w.XMLHttpRequest.prototype.send = function(body) {
              var self = this;
              __tl_remember_req(self.__tl_url || '', 'POST', body || null);
              self.addEventListener('load', function() {
                if (self.status === 200) { try { __tl_push(self.responseURL || self.__tl_url || '', self.responseText || ''); } catch (e) {} }
              });
              return os.apply(this, arguments);
            };
            try { w.XMLHttpRequest.prototype.send.__kvOwn = true; } catch (e) {}
            var of = w.fetch;
            w.fetch = function() {
              var args = arguments;
              var url = typeof args[0] === 'string' ? args[0] : (args[0] && args[0].url) || '';
              var opts = args[1] || (typeof args[0] === 'object' ? args[0] : null);
              __tl_remember_req(url, (opts && opts.method) || 'GET', (opts && opts.body) || null);
              return of.apply(this, args).then(function(res) {
                try { res.clone().text().then(function(t) { __tl_push(url || res.url || '', t); }); } catch (e) {}
                return res;
              });
            };
            try { w.fetch.__kvOwn = true; } catch (e) {}
          } catch (e) {}
        }
        function __tl_hookFrames() {
          try {
            var frames = document.querySelectorAll('iframe,frame');
            for (var i = 0; i < frames.length; i++) {
              try { __tl_hookFrame(frames[i].contentWindow); } catch (e) {}
            }
          } catch (e) {}
        }
        __tl_hookFrames();
        var __frameIv = setInterval(__tl_hookFrames, 1500);
        setTimeout(function() { try { clearInterval(__frameIv); } catch (e) {} }, 120000);
      } + ')();';
      let __injTries = 0;
      function __injectHook(){
        try {
          const sEl = document.createElement('script');
          sEl.textContent = code;
          (document.head || document.documentElement).appendChild(sEl);
          sEl.remove();
          return;
        } catch (e) {}
        if (++__injTries < 15) setTimeout(__injectHook, 600); 
      }
      __injectHook();
    } catch (e) {
      console.warn('[TL] inject fail', e);
    }
  })();
  function setupKVBufReader() {
    try {
      const UW = typeof unsafeWindow !== 'undefined' ? unsafeWindow : window;
      let processed = 0;
      function drain() {
        try {
          const buf = UW.__kv_q_buf;
          if (!Array.isArray(buf) || buf.length <= processed) return;
          for (let i = processed; i < buf.length; i++) {
            const it = buf[i];
            if (it && it.url && it.text) {
              try {
                handleRawResponse(it.url, it.text);
              } catch (_) {}
            }
          }
          processed = buf.length;
        } catch (_) {}
      }
      try {
        UW.addEventListener('__kv_qdata', function(evt) {
          try {
            const d = evt && evt.detail;
            if (d && d.url && d.text) {
              try {
                handleRawResponse(d.url, d.text);
              } catch (_) {}
            }
            const buf = UW.__kv_q_buf;
            if (Array.isArray(buf)) processed = buf.length;
          } catch (_) {}
        });
        document.addEventListener('__kv_qdata', function(evt) {
          try {
            const d = evt && evt.detail;
            if (d && d.url && d.text) {
              try { handleRawResponse(d.url, d.text); } catch (_) {}
              const buf = UW.__kv_q_buf;
              if (Array.isArray(buf)) processed = buf.length;
            }
          } catch (_) {}
        });
        var bridgeEl = document.getElementById('__tl_qbridge');
        if (bridgeEl) {
          bridgeEl.addEventListener('__tl_qbridge', function(evt) {
            try {
              const d = evt && evt.detail;
              if (d && d.url && d.text) {
                try { handleRawResponse(d.url, d.text); } catch (_) {}
                const buf = UW.__kv_q_buf;
                if (Array.isArray(buf)) processed = buf.length;
              }
            } catch (_) {}
          });
          try {
            var latest = bridgeEl.getAttribute('data-latest');
            if (latest) {
              var p = JSON.parse(latest);
              if (p && p.url && p.text) handleRawResponse(p.url, p.text);
            }
          } catch (_) {}
        }
      } catch (_) {}
      drain();
      if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', drain); else setTimeout(drain, 800);
      const iv = setInterval(drain, 150);
      setTimeout(() => clearInterval(iv), 90e3);
    } catch (_) {}
  }
  setupKVBufReader();
  async function startup() {
    try { localStorage.removeItem('_tl_remote_locked'); localStorage.removeItem('_tl_poisoned'); } catch (_) {}
    try { _migrateCodeCaches(); } catch (_) {}
    const storedKey = _sLS.get(LS_KEY);
    const storedExp = _sLS.get(LS_EXP);
    if (storedKey) {
      if (storedExp) {
        const expMs = _expMs(storedExp);
        if (expMs && expMs < Date.now()) {
          try { _selfUninstallScript(); } catch (_) {}
          buildLockScreen('⏰ Key đã hết hạn! Vui lòng nhập key mới.');
          return;
        }
      }
      try {
        CURRENT_KEY = storedKey;
        KEY_STATUS = { valid: true, type: _sLS.get(LS_TYPE) || 'THUONG', expires_at: storedExp || '' };
        createUI(true);
        try { _startPanelWatchdog(); } catch (_) {}
        const currentOlm = getOlmUsername();
        const r = await gmPost('/verify', {
          key: storedKey,
          hwid: getHWID(),
          olm_user: currentOlm
        });
        if (r.success || r.valid) {
          const serverOlm = r.olm_user || r.olm_account || '';
          if (serverOlm && currentOlm && currentOlm !== 'KhongXacDinh') {
            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {
              localStorage.removeItem(LS_KEY);
              localStorage.removeItem(LS_TYPE);
              localStorage.removeItem(LS_EXP);
              handleOlmMismatch(serverOlm, currentOlm);
              return;
            }
          }
          KEY_STATUS = { valid: true, type: r.type, expires_at: r.expires_at };
          _sLS.set(LS_TYPE, r.type || 'THUONG');
          _sLS.set(LS_EXP, r.expires_at || '');
          if (r.ui_theme) _applyRemoteTheme(r.ui_theme);
          if (typeof r.clientDecode === 'boolean') {
            SESSION.clientDecode = r.clientDecode;
            if (!r.clientDecode) { try { delete window.__tlAnswerClient; } catch (_) {} }
          }
        } else {
          const __transientVerify = !!(r && (r.infraError || r.temporary || r._httpStatus === 429 || r._httpStatus === 408 || !r._httpStatus || (r._httpStatus >= 500 && r._httpStatus < 600) || /tạm|mạng|timeout|lỗi server|unavailable|retry|kv/i.test(String(r.message || ''))));
          if (__transientVerify) {
            _scheduleVerifyRetry();
            return;
          }
          if (r && (r._httpStatus === 403 || r.revoked || r.banned || r.blocked)) {
            _purgeClientState();
            _enterBanMode('Server thu hồi quyền: thiết bị/IP đã bị admin khoá.');
            return;
          }
          if (r && r._httpStatus === 401) {
            try { _selfUninstallScript(); } catch (_) {}
            buildLockScreen(r.message || 'Key không còn hợp lệ hoặc không tồn tại!');
            return;
          }
          _scheduleVerifyRetry();
          return;
        }
      } catch (netErr) {
        _scheduleVerifyRetry();
      }
    } else {
      buildLockScreen();
    }
    setInterval(async () => {
      if (!CURRENT_KEY) return;
      try {
        const currentOlm = getOlmUsername();
        const r = await gmPost('/verify', {
          key: CURRENT_KEY,
          hwid: getHWID(),
          olm_user: currentOlm
        });
        if (r && r.revoked) {
          _purgeClientState();
          _enterBanMode('Server thu hồi quyền: thiết bị/IP đã bị admin khoá.');
          return;
        }
        if (r && (r.infraError || r.temporary || r._httpStatus === 429 || r._httpStatus === 408 || !r._httpStatus || (r._httpStatus >= 500 && r._httpStatus < 600) || /tạm|mạng|timeout|lỗi server|unavailable|retry|kv/i.test(String(r.message || '')))) return;
        if (!(r.success || r.valid)) {
          if (r && (r._httpStatus === 403 || r.revoked || r.banned || r.blocked)) {
            _purgeClientState();
            _enterBanMode('Server thu hồi quyền: thiết bị/IP đã bị admin khoá.');
            return;
          }
          if (r && r._httpStatus === 401) {
            try { _selfUninstallScript(); } catch (_) {}
            CURRENT_KEY = null;
            _secSession = { token: null, exp: 0, fpHash: null, seq: 1 };
            CURRENT_DEVICE = '';
            showCustomModal({
              icon: '⚠️',
              title: 'KEY ĐÃ BỊ KHÓA!',
              lines: [ r.message || 'Key đã bị vô hiệu hoá!' ],
              onOk: () => buildLockScreen(r.message || 'Key đã bị vô hiệu hoá!')
            });
            return;
          }
          _scheduleVerifyRetry();
          return;
        } else {
          const serverOlm = r.olm_user || r.olm_account || '';
          if (serverOlm && currentOlm && currentOlm !== 'KhongXacDinh') {
            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {
              handleOlmMismatch(serverOlm, currentOlm);
              return;
            }
          }
        }
      } catch (_) {}
    }, 5 * 60 * 1e3);
  }
  try { _initGuard(); } catch (_) {}
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startup);
  } else {
    startup();
  }
})();
