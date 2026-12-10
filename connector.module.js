const SERVER_BASE = 'https://modgame.vercel.app';
const API_SECRET = 'a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7';
const REQUEST_ENCRYPTION = false;
(function() {
  'use strict';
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
  const LS_THEME = '_tiep_theme';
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
    ansFileAnswers: []
  };
  let _lastOlmUser = '';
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
  let CURRENT_THEME = localStorage.getItem(LS_THEME) || 'default';
  function isPremiumKey() {
    const t = (KEY_STATUS.type || _sLS.get(LS_TYPE) || '').toString().toUpperCase();
    return t === 'PREMIUM' || t === 'VIP' || t === 'UNLIMITED';
  }
  function handleOlmMismatch(serverOlm, currentOlm) {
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
        c1: '#8ec5ff',
        c2: '#2563eb',
        bgOverlay: 'rgba(5,10,30,0.96)',
        bgPanel: 'rgba(10,20,52,0.985)',
        border: 'rgba(37,99,235,0.30)',
        borderStrong: 'rgba(96,165,250,0.50)',
        borderSubtle: 'rgba(37,99,235,0.15)',
        headerBg: 'linear-gradient(135deg,#0f2860,#1a3a8a)',
        glowColor: 'rgba(37,99,235,0.45)',
        glowStrong: 'rgba(96,165,250,0.75)',
        glowMid: 'rgba(37,99,235,0.25)',
        glowSubtle: 'rgba(37,99,235,0.10)',
        glowPulse: 'rgba(37,99,235,0.60)',
        inputBorder: 'rgba(96,165,250,0.45)',
        inputColor: '#93c5fd',
        floatGradient: 'linear-gradient(135deg,#1d4ed8,#2563eb)',
        brandGradient: 'linear-gradient(90deg,#60a5fa,#93c5fd,#60a5fa)',
        statusBorder: 'rgba(37,99,235,0.25)',
        statusBg: 'rgba(37,99,235,0.07)',
        panelInset: 'rgba(37,99,235,0.10)',
        selectBorder: 'rgba(37,99,235,0.25)',
        consoleBorder: 'rgba(37,99,235,0.20)',
        fxCSS: '',
        panelExtra: '',
        themeLabel: '🔵 OLM Blue',
        previewBg: 'linear-gradient(135deg,#0a1628,#1d4ed8 60%,#60a5fa)',
        previewBorder: 'rgba(96,165,250,0.55)',
        previewText: '#93c5fd'
      },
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
            .tl-left-sub { font-size:9.5px;color:rgba(255,255,255,0.30);text-align:center;line-height:1.55;font-family:'Share Tech Mono',monospace; }
            .tl-hwid { color:rgba(255,255,255,0.16);font-size:9px;word-break:break-all;text-align:center;font-family:'Share Tech Mono',monospace;line-height:1.5; }
            .tl-right-col { flex:1;padding:20px 18px;display:flex;flex-direction:column;gap:10px;justify-content:center;min-width:0; }
            .tl-subtitle { color:${tc.c1};font-size:10.5px;font-weight:700;font-family:'Orbitron',sans-serif;letter-spacing:0.4px; }
            .tl-warning { color:#fbbf24;font-size:11.5px;background:rgba(251,191,36,0.08);border:1px solid rgba(251,191,36,0.22);padding:7px 10px;border-radius:8px;line-height:1.45;font-family:'Share Tech Mono',monospace; }
            .tl-input { width:100%;padding:11px 14px;background:rgba(0,0,0,0.42);border:1px solid ${tc.inputBorder};border-radius:10px;color:${tc.inputColor};font-family:'Share Tech Mono',monospace;font-size:14.5px;text-align:center;transition:0.2s;box-sizing:border-box;outline:none; }
            .tl-input:focus { border-color:${tc.c1};box-shadow:0 0 0 3px ${tc.glowMid}; }
            .tl-btn { width:100%;padding:11px;border:none;border-radius:10px;cursor:pointer;font-family:'Orbitron',sans-serif;font-size:12px;font-weight:700;letter-spacing:0.3px;transition:0.2s; }
            .tl-btn-unlock { background:${tc.floatGradient};color:#fff;box-shadow:0 4px 16px ${tc.glowColor}; }
            .tl-btn-unlock:hover { filter:brightness(1.12);transform:translateY(-1px);box-shadow:0 6px 22px ${tc.glowStrong}; }
            .tl-btn-vip { background:rgba(168,85,247,0.08);border:1px solid rgba(168,85,247,0.35);color:#c084fc; }
            .tl-btn-vip:hover { background:rgba(168,85,247,0.18);border-color:rgba(168,85,247,0.60); }
            #tl-err { color:#f87171;font-size:11.5px;display:none;font-family:'Share Tech Mono',monospace;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.22);padding:8px 10px;border-radius:8px;line-height:1.45; }
            .tl-footer { font-size:9px;color:rgba(255,255,255,0.14);font-family:'Share Tech Mono',monospace;line-height:1.5;text-align:center; }
            ${tc.fxCSS}
        `;
  }
  function getMainUIStyles() {
    const tc = getThemeColors(CURRENT_THEME);
    return `
            @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
            #tl-floatBtn { position:fixed;bottom:28px;right:28px;width:54px;height:54px;border:none;border-radius:50%;cursor:pointer;z-index:10000;background:${tc.floatGradient};box-shadow:0 0 0 0 ${tc.glowStrong},0 0 20px ${tc.glowColor},0 4px 20px rgba(0,0,0,0.5);display:flex;align-items:center;justify-content:center;font-size:22px;transition:transform 0.2s ease,box-shadow 0.2s ease;animation:pulseRing 2.5s ease-out infinite; }
            #tl-floatBtn:hover { transform:scale(1.1) rotate(10deg); }
            @keyframes pulseRing { 0%{box-shadow:0 0 0 0 ${tc.glowPulse},0 0 20px ${tc.glowColor};} 70%{box-shadow:0 0 0 16px rgba(0,0,0,0),0 0 20px ${tc.glowColor};} 100%{box-shadow:0 0 0 0 rgba(0,0,0,0),0 0 20px ${tc.glowColor};} }
            @keyframes connBlink { 0%,100%{opacity:1} 50%{opacity:0.3} }
            #tl-panel { position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:400px;max-width:97vw;background:${tc.bgPanel};backdrop-filter:blur(24px);border:1px solid ${tc.border};border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,0.85),inset 0 0 0 1px ${tc.panelInset};z-index:9999;overflow:hidden;font-family:'Rajdhani',sans-serif; }
            #tl-panel.hidden { display:none; }
            #tl-p-header { cursor:move;padding:12px 15px;background:${tc.headerBg};border-bottom:1px solid ${tc.border};display:flex;align-items:center;justify-content:space-between;user-select:none;gap:8px; }
            .tl-p-brand { display:flex;align-items:center;gap:7px;min-width:0; }
            .tl-brand-icon { display:inline-block;animation:tlRocketBob 2.6s ease-in-out infinite; }
            @keyframes tlRocketBob { 0%,100%{transform:translateY(0) rotate(-6deg)} 50%{transform:translateY(-3px) rotate(6deg)} }
            .tl-p-name { font-family:'Orbitron',sans-serif;font-size:10.5px;font-weight:700;background:${tc.brandGradient};background-size:200%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;animation:tlShimmer 3s linear infinite;white-space:nowrap;overflow:hidden;text-overflow:ellipsis; }
            @keyframes tlShimmer { 100%{background-position:200% 50%} }
            .tl-badge { font-family:'Orbitron',sans-serif;font-size:7px;font-weight:900;color:#fff;border-radius:4px;padding:3px 7px;background:rgba(255,255,255,0.14);white-space:nowrap; }
            .tl-badge.vip { background:linear-gradient(135deg,#a855f7,#6366f1);box-shadow:0 0 10px rgba(168,85,247,0.4); }
            .tl-badge.unlimited { background:linear-gradient(135deg,#f59e0b,#ef4444);box-shadow:0 0 10px rgba(245,158,11,0.4); }
            .tl-hdr-right { display:flex;align-items:center;gap:6px;flex-shrink:0; }
            .tl-divider { width:1px;height:16px;background:rgba(255,255,255,0.10);display:inline-block; }
            #tl-closeBtn,#tl-settingsBtn { width:28px;height:28px;border-radius:6px;border:1px solid rgba(255,255,255,0.18);background:rgba(255,255,255,0.10);color:rgba(235,242,255,0.92);cursor:pointer;display:flex;align-items:center;justify-content:center;transition:0.2s;font-size:12px; }
            #tl-closeBtn:hover { background:rgba(239,68,68,0.18);border-color:rgba(239,68,68,0.45);color:#f87171; }
            #tl-settingsBtn:hover,#tl-settingsBtn.active { background:${tc.glowSubtle};border-color:${tc.borderStrong};color:${tc.c1}; }
            #tl-body { display:flex;flex-direction:row; }
            .panel-left { width:55%;padding:11px;border-right:1px solid ${tc.borderSubtle};display:flex;flex-direction:column;gap:5px;min-height:185px;box-sizing:border-box;color:#e8f0ff; }
            .panel-right { flex:1;padding:11px;display:flex;flex-direction:column;gap:9px;min-width:0;box-sizing:border-box;color:#e8f0ff; }
            .sect-title { font-size:8.5px;font-weight:700;color:rgba(235,242,255,0.88);text-transform:uppercase;font-family:'Orbitron',sans-serif;letter-spacing:1px;margin-bottom:3px; }
            .status-row { display:flex;align-items:center;gap:5px;font-family:'Share Tech Mono',monospace;font-size:10.5px;color:#e8f0ff;line-height:1.65;flex-wrap:wrap; }
            #tl-logbox.console-wrap { flex:1;min-height:60px;max-height:92px;overflow-y:auto;border:1px solid ${tc.consoleBorder};border-radius:8px;background:rgba(0,0,0,0.78);padding:7px;font-family:'Share Tech Mono',monospace;font-size:10.5px;line-height:1.6;color:#f2f7ff;margin-top:5px;word-break:break-word; }
            .tl-log { margin-bottom:2px;line-height:1.5;word-break:break-word; }
            .tl-log.ok   { color:#4ade80; }
            .tl-log.err  { color:#fca5a5; }
            .tl-log.warn { color:#fcd34d; }
            .tl-log.info { color:${tc.c1}; }
            .ctrl-group { display:flex;flex-direction:column;gap:5px; }
            .ctrl-label { font-size:8.5px;font-weight:700;color:rgba(235,242,255,0.88);text-transform:uppercase;font-family:'Orbitron',sans-serif;letter-spacing:0.8px; }
            .ctrl-row { display:flex;align-items:center;gap:8px;background:${tc.panelInset};border:1px solid ${tc.selectBorder};border-radius:8px;padding:8px 10px; }
            .ctrl-row-icon { font-size:14px;flex-shrink:0;width:18px;text-align:center; }
            #tl-modeSelect { flex:1;background:transparent;border:none;color:#eaf2ff;font-family:'Rajdhani',sans-serif;font-size:13px;font-weight:600;outline:none;cursor:pointer;padding:0;min-width:0; }
            #tl-modeSelect option { background:#0d1a3e;color:#fff; }
            #tl-god-time.god-input { flex:1;background:transparent;border:none;color:#fbbf24;font-family:'Share Tech Mono',monospace;font-size:13px;outline:none;padding:0;min-width:0; }
            #tl-god-time.god-input::-webkit-inner-spin-button,#tl-god-time.god-input::-webkit-outer-spin-button { -webkit-appearance:none; }
            #tl-god-target-score { flex:1;background:transparent;border:none;color:#fbbf24;font-family:'Rajdhani',sans-serif;font-size:13px;font-weight:600;outline:none;cursor:pointer;padding:0;min-width:0; }
            #tl-god-target-score option { background:#0d1a3e;color:#fff; }
            #tl-tabBar { display:flex;gap:6px;padding:10px 11px 0; }
            .tl-tab { flex:1;padding:8px 6px;border-radius:8px;border:1px solid ${tc.selectBorder};background:${tc.panelInset};color:rgba(235,242,255,0.95);font-family:'Orbitron',sans-serif;font-size:9.5px;font-weight:700;letter-spacing:.4px;cursor:pointer;transition:0.2s; }
            .tl-tab:hover { border-color:${tc.borderStrong};color:${tc.c1}; }
            .tl-tab.active { background:${tc.glowSubtle};border-color:${tc.borderStrong};color:${tc.c1}; }
            .tl-pane { padding:0; }
            .tl-pane.hidden { display:none; }
            .tl-sup-card { background:${tc.panelInset};border:1px solid ${tc.selectBorder};border-radius:10px;padding:11px;margin:10px 11px; }
            .tl-sup-row { display:flex;gap:8px;align-items:center;margin-top:6px; }
            .tl-sup-row input[type=number] { flex:1;min-width:0;background:rgba(0,0,0,0.30);border:1px solid ${tc.inputBorder};border-radius:8px;color:#fff;padding:9px 10px;font-family:'Share Tech Mono',monospace;font-size:13px;outline:none; }
            .tl-sup-save { padding:9px 14px;border:none;border-radius:8px;background:${tc.floatGradient};color:#fff;font-weight:700;font-size:11px;cursor:pointer;white-space:nowrap; }
            .tl-sup-val { font-size:11px;color:${tc.c1};font-family:'Share Tech Mono',monospace;margin-top:7px; }
            .tl-empty { padding:28px 14px;text-align:center;color:rgba(235,242,255,0.85);font-family:'Rajdhani',sans-serif;font-size:13px;line-height:1.8; }
            .panel-action { padding:10px 11px;border-top:1px solid ${tc.borderSubtle}; }
            #tl-fireBtn { width:100%;padding:13px;background:${tc.floatGradient};border:none;border-radius:10px;color:#fff;font-family:'Orbitron',sans-serif;font-weight:900;font-size:13px;cursor:pointer;box-shadow:0 4px 16px ${tc.glowColor};transition:0.2s;letter-spacing:0.5px; }
            #tl-fireBtn:hover { filter:brightness(1.10);transform:translateY(-1px);box-shadow:0 6px 24px ${tc.glowStrong}; }
            #tl-fireBtn:disabled { opacity:0.5;cursor:not-allowed; }
            #tl-p-footer.footer { padding:7px 13px;border-top:1px solid ${tc.borderSubtle};display:flex;justify-content:space-between;align-items:center;font-family:'Share Tech Mono',monospace;font-size:9px;color:rgba(235,242,255,0.92);gap:8px; }
            #tl-so { position:absolute;top:0;left:0;right:0;bottom:0;background:${tc.bgPanel};backdrop-filter:blur(12px);z-index:20;border-radius:16px;display:flex;flex-direction:column;overflow:hidden; }
            #tl-so.hidden { display:none; }
            .tl-so-hdr { padding:13px 15px;background:${tc.headerBg};border-bottom:1px solid ${tc.borderSubtle};display:flex;align-items:center;justify-content:space-between;flex-shrink:0; }
            .tl-so-title { font-family:'Orbitron',sans-serif;font-size:10.5px;font-weight:700;color:${tc.c1}; }
            #tl-soClose { width:26px;height:26px;border-radius:6px;border:1px solid ${tc.border};background:${tc.glowSubtle};color:${tc.c1};cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:12px;transition:0.2s; }
            #tl-soClose:hover { background:rgba(239,68,68,0.15);border-color:rgba(239,68,68,0.50);color:#f87171; }
            .tl-so-body { padding:14px;flex:1;display:flex;flex-direction:column;gap:12px;overflow-y:auto; }
            .tl-so-lbl { font-size:9.5px;font-weight:700;color:rgba(255,255,255,0.62);text-transform:uppercase;font-family:'Orbitron',sans-serif;letter-spacing:1.2px;margin-bottom:2px; }
            .tl-theme-cards { display:flex;gap:8px; }
            .tl-tc { flex:1;cursor:pointer;border-radius:10px;border:2px solid rgba(255,255,255,0.07);padding:8px 6px;text-align:center;transition:all 0.22s;background:rgba(0,0,0,0.30);position:relative; }
            .tl-tc:hover { transform:translateY(-2px);border-color:rgba(255,255,255,0.18); }
            .tl-tc.active { border-color:${tc.c1};box-shadow:0 0 14px ${tc.glowMid}; }
            .tl-tc-prev { width:100%;height:38px;border-radius:7px;margin-bottom:7px;overflow:hidden;position:relative; }
            .tl-tc-prev-inner { position:absolute;inset:0;display:flex;align-items:center;justify-content:center; }
            .tl-tc-prev-text { font-family:'Orbitron',sans-serif;font-size:7px;font-weight:700;letter-spacing:1px;opacity:0.9; }
            .tl-tc-lbl { font-family:'Rajdhani',sans-serif;font-size:10.5px;font-weight:600;color:rgba(255,255,255,0.88); }
            .tl-tc.active .tl-tc-lbl { color:${tc.c1};font-weight:700; }
            .tl-tc.active::after { content:'✓';position:absolute;top:5px;right:7px;color:${tc.c1};font-size:11px;font-weight:900; }
            .tl-so-divider { height:1px;background:linear-gradient(90deg,transparent,${tc.border},transparent); }
            .tl-hint { font-size:10px;color:rgba(235,242,255,0.85);font-family:'Share Tech Mono',monospace;text-align:center;line-height:1.6; }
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
            ${tc.fxCSS}
        `;
  }
  function _ensureModalStyle() {
    if (document.getElementById('tiep-modal-style')) return;
    const tc = getThemeColors(CURRENT_THEME);
    const ms = document.createElement('style');
    ms.id = 'tiep-modal-style';
    ms.textContent = `\n            @keyframes tlModalIn{from{opacity:0;transform:scale(0.92)}to{opacity:1;transform:scale(1)}}\n            #tiep-modal-overlay{position:fixed!important;top:0!important;left:0!important;width:100vw!important;height:100vh!important;background:rgba(0,0,0,0.75)!important;z-index:2147483646!important;display:flex!important;align-items:center!important;justify-content:center!important;}\n            .tiep-modal-box{width:320px;max-width:90vw;background:${tc.bgPanel};border:1px solid ${tc.borderStrong};border-radius:16px;padding:26px 22px 22px;text-align:center;box-shadow:0 0 60px rgba(0,0,0,0.9),inset 0 0 0 1px ${tc.panelInset};font-family:'Rajdhani',sans-serif;animation:tlModalIn 0.22s ease;}\n            .tiep-modal-icon{font-size:38px;margin-bottom:8px;}\n            .tiep-modal-title{font-family:'Orbitron',sans-serif;font-size:12px;font-weight:700;color:${tc.c1};margin-bottom:12px;line-height:1.5;}\n            .tiep-modal-lines{color:rgba(255,255,255,0.82);font-size:13px;line-height:1.7;margin-bottom:18px;}\n            .tiep-modal-lines b{color:#fff;}\n            .tiep-modal-ok{padding:10px 36px;background:${tc.floatGradient};border:none;border-radius:8px;color:#fff;font-family:'Orbitron',sans-serif;font-size:11.5px;font-weight:900;cursor:pointer;transition:0.2s;box-shadow:0 4px 16px ${tc.glowColor};}\n            .tiep-modal-ok:hover{transform:scale(1.06);box-shadow:0 0 24px ${tc.glowColor};}\n        `;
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
      var _annKey = '_tl_ann_seen_ts';
      var _seen = 0;
      try { _seen = parseInt(localStorage.getItem(_annKey) || '0', 10) || 0; } catch (_e0) {}
      var _annTs = ann.ts || 0;
      if (_annTs && _annTs <= _seen) return;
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
        btn.onclick = function () { try { localStorage.setItem(_annKey, String(_annTs || Date.now())); } catch (_e1) {} overlay.remove(); };
        foot.appendChild(btn);
        card.appendChild(foot);
        overlay.addEventListener('click', function (e) { if (e.target === overlay) { try { localStorage.setItem(_annKey, String(_annTs || Date.now())); } catch (_e2) {} overlay.remove(); } });
      }
      overlay.appendChild(card);
      document.body.appendChild(overlay);
    } catch (_) {}
  }
  function applyThemeLive(newTheme) {
    CURRENT_THEME = newTheme;
    localStorage.setItem(LS_THEME, newTheme);
    const uiStyle = document.getElementById('tl-ui-style');
    if (uiStyle) uiStyle.textContent = getMainUIStyles();
    const lockStyle = document.getElementById('tl-lock-style');
    if (lockStyle) lockStyle.textContent = getLockScreenStyles();
    const ms = document.getElementById('tiep-modal-style');
    if (ms) ms.remove();
    const fb = document.getElementById('tl-floatBtn');
    if (fb) {
      fb.style.animation = 'none';
      void fb.offsetWidth;
      fb.style.animation = '';
    }
    const lockPanel = document.getElementById('tl-conn-panel');
    if (lockPanel) {
      lockPanel.querySelectorAll('#tl-conn-fx-bar,#tl-conn-fx-petals,#tl-conn-fx-shine,.tl-sparkle').forEach(function (n) { n.remove(); });
      const tc = getThemeColors(newTheme);
      if (tc.panelExtra) {
        const tmp = document.createElement('div');
        tmp.innerHTML = tc.panelExtra;
        lockPanel.insertBefore(tmp.firstElementChild, lockPanel.firstChild);
      }
    }
    const mainPanel = document.getElementById('tl-panel');
    if (mainPanel) {
      mainPanel.querySelectorAll('#tl-conn-fx-bar,#tl-conn-fx-petals,#tl-conn-fx-shine,.tl-sparkle').forEach(function (oldFx) { oldFx.remove(); });
      const tcM = getThemeColors(newTheme);
      if (tcM.panelExtra) {
        const tmpM = document.createElement('div');
        tmpM.innerHTML = tcM.panelExtra;
        const fxM = tmpM.firstElementChild;
        if (fxM) mainPanel.insertBefore(fxM, mainPanel.firstChild);
      }
    }
  }
  const UI_THEME_LIST = [ 'default', 'gray', 'pink' ];
  function _postUiTheme(t) {
    try {
      const k = CURRENT_KEY || _sLS.get(LS_KEY) || '';
      if (!k || !t) return;
      gmPost('/ui-theme', { key: k, hwid: getHWID(), theme: t }).catch(function () {});
    } catch (_) {}
  }
  function _refreshThemeCards(t) {
    try {
      document.querySelectorAll('.tl-tc').forEach(function (c) {
        c.classList.toggle('active', c.dataset.t === t);
      });
    } catch (_) {}
  }
  function _applyRemoteTheme(t) {
    if (!t || UI_THEME_LIST.indexOf(t) < 0 || t === CURRENT_THEME) return;
    applyThemeLive(t);
    _refreshThemeCards(t);
  }
  let _secSession = {
    token: null,
    exp: 0,
    fpHash: null,
    seq: 1
  };
  let _apiPrefixCache = null;
  let _heartbeatTimer = null;
  let _heartbeatFail = 0;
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
  const _sLS = {
    get: key => {
      try {
        return _lsUnxor(localStorage.getItem(key));
      } catch (_) {
        return null;
      }
    },
    set: (key, v) => {
      try {
        localStorage.setItem(key, v ? _lsXor(v) : '');
      } catch (_) {}
    },
    del: key => {
      try {
        localStorage.removeItem(key);
      } catch (_) {}
    }
  };
  async function _encryptPayload(data, hint) {
    const enc = new TextEncoder, c = _cryptoObj();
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
  let _guardActive = false;
  let _guardTimer = null;
  let _guardBC = null;
  let _preScanHook = null;
  let _hookStrike = 0;
  const _GUARD_START_TS = Date.now();
  const _GUARD_LS = [ '_tl_conn_key', '_tl_conn_type', '_tl_conn_exp', '_tiep_theme', '_tl_hwid', '_tl_guard_ts' ];
  const _GUARD_UI = [ 'tl-conn-overlay', 'tl-panel', 'tl-floatBtn', 'tl-ui-style', 'tl-lock-style', 'tiep-modal-style', 'tiep-modal-overlay' ];
  function _showGuardWarning(reason) {   }
  function _selfDestruct(reason) {   }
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
      var uw = (typeof unsafeWindow !== 'undefined') ? unsafeWindow : window;
      function natOf(fn) { try { return Function.prototype.toString.call(fn) || ''; } catch (_) { return ''; } }
      if (navigator.webdriver) return 'webdriver';
      // [v49] Chỉ báo hook NGOÀI script của mình; override fetch/XHR do chính connector gắn marker (__kvOwn) được bỏ qua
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
      return window.outerWidth - window.innerWidth > 160 || window.outerHeight - window.innerHeight > 200;
    } catch (_) {
      return false;
    }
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
  function _initGuardLS() {
    const TS_KEY = '_tl_guard_ts';
    const now = Date.now();
    const prev = parseInt(localStorage.getItem(TS_KEY) || '0');
    localStorage.setItem(TS_KEY, now.toString());
    setInterval(() => {
      try {
        localStorage.setItem(TS_KEY, Date.now().toString());
      } catch (_) {}
    }, 2500);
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
        if (CURRENT_KEY) {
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
    const enc = new TextEncoder, c = _cryptoObj();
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
      env.ownHook = ownOpen || ownSend || ownFetch; // [v49] server bỏ qua cảnh báo hook do chính script gắn
      env.xhrHooked = !env.ownHook && (
        (openFn && nativeSrc.call(openFn).indexOf('[native code]') === -1) ||
        (sendFn && nativeSrc.call(sendFn).indexOf('[native code]') === -1)
      );
      env.fetchHooked = !!(fetchFn && !ownFetch && nativeSrc.call(fetchFn).indexOf('[native code]') === -1);
      env.gmLeak = Object.getOwnPropertyNames(window).some(function (n) { return /^GM_|^gm_/.test(n); });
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
    const enc = new TextEncoder, c = _cryptoObj();
    const baseKey = await c.subtle.importKey('raw', enc.encode((sessionToken || '') + '|' + API_SECRET), 'PBKDF2', false, [ 'deriveBits' ]);
    const bits = await c.subtle.deriveBits({
      name: 'PBKDF2',
      salt: enc.encode('godmode-v4-salt'),
      iterations: 1e3,
      hash: 'SHA-256'
    }, baseKey, 256);
    return c.subtle.importKey('raw', bits, {
      name: 'AES-GCM'
    }, false, [ 'decrypt' ]);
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
    return JSON.parse((new TextDecoder).decode(plain));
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
      clientVersion: 39,
      connectorVersion: 39
    });
    if (!r.success) throw new Error(r.message || r.error || 'Xác thực thiết bị/mạng thất bại (HTTP ' + (r._httpStatus || 0) + ') — xem panel admin log để biết lý do)');
    _showAnnounce(r && r.announce);
    _secSession = {
      token: r.session,
      exp: Date.now() + (r.expiresIn - 30) * 1e3,
      fpHash: r.fpHash,
      seq: 1
    };
    if (r.device) CURRENT_DEVICE = r.device;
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
          clientVersion: 44,
          connectorVersion: 44
        });
      } catch (e) {
        _heartbeatFail++;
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
    }, 15e3);
  }
  async function gmPost(path, data) {
    const headers = {
      'Content-Type': 'application/json'
    };
    let sessionToken = null;
    const prefix = await _apiPrefix();
    const actualPath = prefix + path;
    if (path === '/process' || path === '/fire' || path === '/module' || path === '/answers/lookup' || path === '/ansfile/decode') {
      try {
        sessionToken = await _ensureSession(data && data.key, data && data.hwid);
        headers['X-Session'] = sessionToken;
        headers['X-Seq'] = String(_secSession.seq || 1);
        if (_secSession.fpHash) headers['X-Fp-Hash'] = _secSession.fpHash;
      } catch (_sessErr) {
        if (path !== '/answers/lookup') throw _sessErr;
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
    const MAX_RETRY = path === '/heartbeat' ? 3 : 2;
    let result = null;
    for (let attempt = 0; attempt <= MAX_RETRY; attempt++) {
      try {
        result = await new Promise((resolve, reject) => {
          _xhrCall({
            method: 'POST',
            url: SERVER_BASE + actualPath,
            headers: headers,
            data: reqBody,
            timeout: attempt === 0 ? 12e3 : 8e3,
            onload: r => {
              try {
                const parsed = JSON.parse(r.responseText);
                parsed._httpStatus = r.status;
                resolve(parsed);
              } catch (_) {
                reject(new Error('Parse error (HTTP ' + r.status + ')'));
              }
            },
            onerror: () => reject(new Error('Network error')),
            ontimeout: () => reject(new Error('Timeout'))
          });
        });
        if (result && result._httpStatus >= 500 && result._httpStatus < 600 && attempt < MAX_RETRY) {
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
  function _normOlmName(s) {
    return String(s == null ? '' : s).trim().replace(/s+/g, ' ');
  }
  function _readOlmDom() {
    try {
      const sels = [
        '#info-account input.form-control[readonly]',
        '#info-account input',
        '.user-name .name', '.username .name', '.account-name',
        '[class*="userName"]', '[class*="UserName"]', '[class*="account-name"]',
        'header .avatar ~ span', '.header-user .name', '.tbp-user-name', '.user-info-name'
      ];
      for (let k = 0; k < sels.length; k++) {
        const el = document.querySelector(sels[k]);
        if (!el) continue;
        const raw = el.value != null ? el.value : el.textContent;
        const v = _normOlmName(raw);
        if (v && v.length >= 2 && v.length <= 80 && !/^(đăng nhập|đăng nhậps*$|login)$/i.test(v)) return v;
      }
    } catch (_) {}
    return '';
  }
  function getOlmUsername() {
    try {
      const m = document.cookie.match(/(?:^|; )user=([^;]*)/);
      if (m && m[1]) {
        try {
          const p = JSON.parse(decodeURIComponent(m[1]));
          if (p) {
            const v = p.username || p.name || p.full_name || p.email || p.nickname;
            if (v) return _normOlmName(v);
          }
        } catch (_) {}
      }
      let ui = null;
      try { ui = window.user_info || (window.p_config && window.p_config.user_info) || (typeof unsafeWindow !== 'undefined' && unsafeWindow.user_info) || null; } catch (_) {}
      if (ui) {
        const v = ui.username || ui.name || ui.full_name || ui.email || ui.nickname;
        if (v) return _normOlmName(v);
      }
      try {
        const pc = window.p_config || {};
        const pv = pc.username || pc.name || pc.full_name || pc.email;
        if (pv) return _normOlmName(pv);
      } catch (_) {}
      const d = _readOlmDom();
      if (d) return d;
      try {
        const v = localStorage.getItem('olm_user') || localStorage.getItem('username') || localStorage.getItem('user_name');
        if (v) return _normOlmName(v);
      } catch (_) {}
    } catch (_) {}
    return 'KhongXacDinh';
  }
  function getHWID() {
    let h = localStorage.getItem('_tl_hwid');
    if (!h) {
      const ua = navigator.userAgent + navigator.language + screen.width + screen.height;
      let hash = 5381;
      for (let i = 0; i < ua.length; i++) hash = (hash << 5) + hash ^ ua.charCodeAt(i);
      h = 'HW' + Math.abs(hash).toString(16).toUpperCase().padStart(8, '0');
      localStorage.setItem('_tl_hwid', h);
    }
    return h;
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
      // Chặn trang chủ / danh sách: KHÔNG tra kho đáp án khi chưa vào bài làm cụ thể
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
  function addLog(msg, type = '') {
    const box = document.getElementById('tl-logbox');
    if (!box) return;
    try {
      const _logKey = (type || '') + '|' + String(msg == null ? '' : msg);
      if (_tlLogSeenSet.has(_logKey)) return;
      _tlLogSeenSet.add(_logKey);
      _tlLogSeenArr.push(_logKey);
      if (_tlLogSeenArr.length > 300) _tlLogSeenSet.delete(_tlLogSeenArr.shift());
    } catch (_) {}
    const d = document.createElement('div');
    d.className = 'tl-log ' + type;
    const time = (new Date).toLocaleTimeString('vi-VN', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
    d.innerHTML = `[${time}] ${msg}`;
    box.appendChild(d);
    box.scrollTop = box.scrollHeight;
  }
  window.addLog = addLog;
  async function _loadFloatLogo() {
    try {
      const prefix = await _apiPrefix();
      const r = await fetch(SERVER_BASE + prefix + '/logo', { credentials: 'omit', cache: 'no-store' });
      if (!r || !r.ok) return;
      const j = await r.json();
      if (!j || !j.dataUrl) return;
      const fb = document.getElementById('tl-floatBtn');
      if (!fb) return;
      fb.style.backgroundImage = 'url("' + j.dataUrl + '")';
      fb.style.backgroundSize = 'cover';
      fb.style.backgroundPosition = 'center';
      fb.style.backgroundRepeat = 'no-repeat';
      fb.textContent = '';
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
  const _OV_STARS_KEY = '_tl_ov_stars';
  const _OV_COINS_KEY = '_tl_ov_coins';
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
      const stars = _ovNum(_sLS.get(_OV_STARS_KEY));
      const coins = _ovNum(_sLS.get(_OV_COINS_KEY));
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
      const has = _ovNum(_sLS.get(_OV_STARS_KEY)) != null || _ovNum(_sLS.get(_OV_COINS_KEY)) != null;
      if (!has) return;
      if (_ovObserver) return;
      _ovObserver = new MutationObserver(function () { setTimeout(_scanOlmStats, 600); });
      _ovObserver.observe(document.body || document.documentElement, { childList: true, subtree: true, characterData: true });
      _scanOlmStats();
      setInterval(_scanOlmStats, 15000);
    } catch (_) {}
  }
  function _applyOlmStatOverride(kind, val) {
    try {
      if (kind === 'stars') { if (val == null) _sLS.del(_OV_STARS_KEY); else _sLS.set(_OV_STARS_KEY, String(val)); }
      if (kind === 'coins') { if (val == null) _sLS.del(_OV_COINS_KEY); else _sLS.set(_OV_COINS_KEY, String(val)); }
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
      d.className = 'tl-log info';
      d.setAttribute('data-olm-row', '1');
      const time = (new Date).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      d.innerHTML = `[${time}] 👤 Tài khoản OLM: ${u}`;
      box.appendChild(d);
      box.scrollTop = box.scrollHeight;
    } catch (_) {}
  }
  function _refreshOlmAccount(force) {
    try {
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
  function buildLockScreen(reason) {
    if (document.getElementById('tl-conn-overlay')) return;
    let lockStyle = document.getElementById('tl-lock-style');
    if (!lockStyle) {
      lockStyle = document.createElement('style');
      lockStyle.id = 'tl-lock-style';
      document.head.appendChild(lockStyle);
    }
    lockStyle.textContent = getLockScreenStyles();
    const overlay = document.createElement('div');
    overlay.id = 'tl-conn-overlay';
    const tlFx = getThemeColors(CURRENT_THEME).panelExtra || '';
    overlay.innerHTML = `
            <div id="tl-conn-panel">
                ${tlFx}
                <div class="tl-lock-header">
                    <span class="tl-brand-name">🚀 THIÊN TAI TÙ TỘI // GOD MODE v3.6</span>
                    <span class="tl-header-tag">MAX SECURE</span>
                </div>
                <div id="tl-lock-body">
                    <div class="tl-left-col">
                        <div class="tl-logo">🎓</div>
                        <div class="tl-left-title">OLM GOD MODE</div>
                        <div class="tl-left-sub">Hệ thống kích hoạt<br>bản quyền theo HWID</div>
                        <div class="tl-hwid" id="tl-hwid-display"></div>
                    </div>
                    <div class="tl-right-col">
                        <div class="tl-subtitle">🔐 NHẬP LICENSE KEY ĐỂ KÍCH HOẠT</div>
                        ${reason ? '<div class="tl-warning">⚠️ ' + reason + '</div>' : ''}
                        <input type="text" class="tl-input" id="tl-key-input"
                               placeholder="Nhập key bản quyền..." autocomplete="off">
                        <button class="tl-btn tl-btn-unlock" id="tl-btn-unlock">🔓 KÍCH HOẠT NGAY</button>
                        <button class="tl-btn tl-btn-vip" id="tl-btn-buy">💎 MUA KEY (LIÊN HỆ ADMIN)</button>
                        <div id="tl-err"></div>
                        <div class="tl-footer">🔒 Key được kiểm tra định kỳ • Bảo mật theo HWID</div>
                    </div>
                </div>
            </div>`;
    document.body.appendChild(overlay);
    document.getElementById('tl-hwid-display').textContent = `🔑 HWID: ${getHWID()}`;
    document.getElementById('tl-btn-buy').onclick = () => window.open('https://t.me/luongtuyen20', '_blank');
    const btn = document.getElementById('tl-btn-unlock');
    const errBox = document.getElementById('tl-err');
    let verifying = false;
    btn.onclick = async () => {
      if (verifying) return;
      const key = (document.getElementById('tl-key-input').value || '').trim().toUpperCase();
      if (!key) {
        errBox.textContent = '❌ Vui lòng nhập key!';
        errBox.style.display = 'block';
        return;
      }
      verifying = true;
      btn.textContent = '⏳ ĐANG XÁC THỰC...';
      btn.disabled = true;
      errBox.style.display = 'none';
      try {
        const prefix = await _apiPrefix();
        const pingOk = await new Promise(resolve => {
          _xhrCall({
            method: 'GET',
            url: SERVER_BASE + prefix + '/ping',
            timeout: 8e3,
            onload: r => resolve(r.status === 200),
            onerror: () => resolve(false),
            ontimeout: () => resolve(false)
          });
        });
        if (!pingOk) throw new Error('KHÔNG KẾT NỐI ĐƯỢC SERVER. Kiểm tra: 1) URL SERVER_BASE, 2) API_SECRET khớp GODMODE_SECRET trên server, 3) đã deploy/redeploy.');
        const currentOlm = getOlmUsername();
        const result = await gmPost('/verify', {
          key: key,
          hwid: getHWID(),
          olm_user: currentOlm
        });
        if (result.success || result.valid) {
          const serverOlm = result.olm_user || result.olm_account || '';
          if (serverOlm && currentOlm && currentOlm !== 'KhongXacDinh') {
            if (serverOlm.toLowerCase() !== currentOlm.toLowerCase()) {
              errBox.innerHTML = `🚫 <b>Tài khoản OLM không khớp!</b><br>\n                                Key dành cho: <b>${serverOlm}</b><br>\n                                Hiện tại: <b>${currentOlm}</b><br>\n                                Vui lòng đăng nhập đúng tài khoản OLM!`;
              errBox.style.display = 'block';
              btn.textContent = '🔓 KÍCH HOẠT';
              btn.disabled = false;
              verifying = false;
              return;
            }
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
          const keyTypeLabel = (result.type || result.plan || 'THUONG').toUpperCase();
          const isPremium = [ 'PREMIUM', 'VIP', 'UNLIMITED' ].includes(keyTypeLabel);
          let expiryLine = '';
          const exRaw = result.expires_at || result.exp || '';
          if (exRaw) {
            const expDate = new Date(exRaw);
            const daysLeft = Math.ceil((expDate - new Date) / (1e3 * 60 * 60 * 24));
            const expStr = expDate.toLocaleDateString('vi-VN');
            if (daysLeft > 0) expiryLine = `📅 Hết hạn: <b>${expStr}</b> (còn <b>${daysLeft}</b> ngày)`; else if (daysLeft === 0) expiryLine = `📅 Hết hạn: <b>Hôm nay</b> (${expStr})`; else expiryLine = `📅 Hết hạn: <b>${expStr}</b> <span style="color:#ff4444;">(đã hết hạn)</span>`;
          }
          overlay.remove();
          if (!isPremium) {
            showCustomModal({
              icon: '✅',
              title: 'KÍCH HOẠT THÀNH CÔNG!',
              lines: [ `Loại key: <b>${keyTypeLabel}</b>`, ...expiryLine ? [ expiryLine ] : [], `<span style="color:#ffc107;">⚠️ Key thường: Chức năng "CHUẨN BỊ 10 ĐIỂM" bị vô hiệu hoá.</span>`, `💎 Nâng cấp lên PREMIUM để dùng đầy đủ tính năng!` ],
              onOk: () => createUI()
            });
          } else {
            showCustomModal({
              icon: '💎',
              title: 'KÍCH HOẠT THÀNH CÔNG!',
              lines: [ `Loại key: <b>${keyTypeLabel}</b> 💎`, ...expiryLine ? [ expiryLine ] : [], `🔓 Tất cả tính năng đã được mở khoá!` ],
              onOk: () => createUI()
            });
          }
        } else {
          const status = result._httpStatus;
          let msg = result.message || result.reason || result.error || '';
          if (status === 404 || result.error === 'Not found') {
            msg = '❌ Thiết bị/IP có thể đã bị khoá hoặc sai đường dẫn API. Kiểm tra API_SECRET khớp server.';
          } else if (status === 403) {
            msg = '❌ ' + (msg || 'Thiết bị/mạng không hợp lệ (máy ảo/proxy/VPN/trình duyệt giả) — có thể đã bị khoá vĩnh viễn, liên hệ admin.');
          } else if (!msg) {
            msg = '❌ Key không hợp lệ! (KeyVault từ chối)';
          } else {
            msg = '❌ ' + msg;
          }
          try { _purgeMainUI(); } catch (_) {}
          errBox.textContent = msg + (status ? ` [HTTP ${status}]` : '');
          errBox.style.display = 'block';
          btn.textContent = '🔓 KÍCH HOẠT';
          btn.disabled = false;
          verifying = false;
        }
      } catch (e) {
        errBox.textContent = '❌ Không thể kết nối server: ' + e.message;
        errBox.style.display = 'block';
        btn.textContent = '🔓 KÍCH HOẠT';
        btn.disabled = false;
        verifying = false;
      }
    };
    document.getElementById('tl-key-input').addEventListener('keydown', e => {
      if (e.key === 'Enter') btn.click();
    });
  }
  function createUI() {
    if (document.getElementById('tl-panel')) return;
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
    const themeCardsHTML = [ 'default', 'gray', 'pink' ].map(t => {
      const tInfo = getThemeColors(t);
      const isActive = t === CURRENT_THEME;
      return `<div class="tl-tc ${isActive ? 'active' : ''}" data-t="${t}">\n                <div class="tl-tc-prev" style="background:${tInfo.previewBg};border:1px solid ${tInfo.previewBorder};">\n                    <div class="tl-tc-prev-inner">\n                        <span class="tl-tc-prev-text" style="color:${tInfo.previewText};">${tInfo.themeLabel.replace(/^[^\s]+\s/, '').toUpperCase()}</span>\n                    </div>\n                </div>\n                <div class="tl-tc-lbl">${tInfo.themeLabel}</div>\n            </div>`;
    }).join('');
    const tc = getThemeColors(CURRENT_THEME);
    const wrap = document.createElement('div');
    wrap.innerHTML = `
            <button id="tl-floatBtn">⚡</button>
            <div id="tl-panel" class="hidden">
                ${tc.panelExtra || ''}
                <div id="tl-p-header">
                    <div class="tl-p-brand">
                        <span class="tl-brand-icon">🚀</span>
                        <span class="tl-p-name">THIÊN TAI TÙ TỘI // GOD MODE</span>
                        <span class="${badgeClass}">${badgeIcon}</span>
                    </div>
                    <div class="tl-hdr-right">
                        <button id="tl-settingsBtn" title="Cài đặt giao diện">⚙</button>
                        <span class="tl-divider"></span>
                        <button id="tl-closeBtn">✕</button>
                    </div>
                </div>
                <div id="tl-so" class="hidden">
                    <div class="tl-so-hdr">
                        <span class="tl-so-title">⚙ CÀI ĐẶT GIAO DIỆN</span>
                        <button id="tl-soClose">✕</button>
                    </div>
                    <div class="tl-so-body">
                        <div class="tl-so-lbl">🎨 Chọn màu sắc giao diện</div>
                        <div class="tl-theme-cards">${themeCardsHTML}</div>
                        <div class="tl-so-divider"></div>
                        <div class="tl-hint">Áp dụng ngay lập tức cho toàn bộ giao diện<br>kể cả màn hình đăng nhập và thông báo key</div>
                        <div class="tl-so-divider"></div>
                        <div class="tl-so-lbl">🔑 Quản lý key</div>
                        <button class="tl-change-key" id="tl-changeKey">🔄 ĐỔI KEY</button>
                        <div class="tl-hint" style="margin-top:4px;">Xoá key hiện tại và quay về màn hình đăng nhập</div>
                    </div>
                </div>
                <div id="tl-tabBar">
                    <button class="tl-tab active" data-pane="func">⚡ Chức năng</button>
                    <button class="tl-tab" data-pane="support">💬 Hỗ trợ</button>
                </div>
                <div class="tl-pane" id="tl-pane-func">
                <div id="tl-body">
                    <div class="panel-left">
                        <div class="sect-title">⚡ Trạng thái hệ thống</div>
                        <div class="status-row">✅ Nạp dữ liệu:&nbsp;<span id="tl-qcount" style="color:#34d399;font-weight:700;">0</span>&nbsp;câu</div>
                        <div class="status-row">🔍 Chế độ:&nbsp;<span id="tl-mode-detected" style="color:${tc.c1};font-weight:700;">PRACTICE</span></div>
                        <div class="status-row">🔐 Key:&nbsp;<span style="color:#fbbf24;">${keyType}</span>${expStr}</div>
                        <div class="console-wrap" id="tl-logbox"></div>
                    </div>
                    <div class="panel-right">
                        <div class="ctrl-group">
                            <div class="ctrl-label">⚙ Chế độ vượt rào</div>
                            <div class="ctrl-row">
                                <span class="ctrl-row-icon">🎓</span>
                                <select id="tl-modeSelect">
                                    <option value="practice">Luyện Tập</option>
                                    <option value="exam" selected>Kiểm Tra</option>
                                    <option value="video">Video Quiz</option>
                                </select>
                            </div>
                        </div>
                        <div class="ctrl-group">
                            <div class="ctrl-label">⏱ Thời gian làm bài (phút)</div>
                            <div class="ctrl-row">
                                <span class="ctrl-row-icon">⏰</span>
                                <input type="number" step="0.01" class="god-input" id="tl-god-time"
                                       placeholder="Tự random 10–30 phút khi chưa nhập · nhập tay để tùy chỉnh (vd 25.30 = 25p30s)">
                            </div>
                        </div>
                        <div class="ctrl-group">
                            <div class="ctrl-label">🎯 Điểm mục tiêu</div>
                            <div class="ctrl-row">
                                <span class="ctrl-row-icon">⭐</span>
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
                    <button id="tl-fireBtn">▶ CHUẨN BỊ 10 ĐIỂM</button>
                </div>
                </div>
                <div class="tl-pane hidden" id="tl-pane-support">
                    <div class="tl-sup-card">
                        <div class="ctrl-label">⭐ Sao tài khoản OLM</div>
                        <div class="tl-sup-row">
                            <input type="number" id="tl-sup-stars" min="0" step="1" placeholder="VD: 2182">
                            <button class="tl-sup-save" id="tl-sup-stars-save">💾 Lưu Sao</button>
                        </div>
                        <div class="tl-sup-val" id="tl-sup-stars-val">⭐ Chưa tải…</div>
                    </div>
                    <div class="tl-sup-card">
                        <div class="ctrl-label">🪙 Xu tài khoản OLM</div>
                        <div class="tl-sup-row">
                            <input type="number" id="tl-sup-coins" min="0" step="1" placeholder="VD: 30">
                            <button class="tl-sup-save" id="tl-sup-coins-save">💾 Lưu Xu</button>
                        </div>
                        <div class="tl-sup-val" id="tl-sup-coins-val">🪙 Chưa tải…</div>
                    </div>
                    <div class="tl-hint" style="padding:0 11px 10px">Sao / Xu lưu theo tài khoản OLM đang đăng nhập; khi bấm Lưu sẽ hiển thị ảo số mới ngay trên header olm.vn (chỉ đổi giao diện, không đổi dữ liệu thật).</div>
                    <div class="tl-sup-row" style="margin:8px 11px 12px">
                        <button class="tl-sup-save" id="tl-sup-reset" style="background:rgba(255,255,255,0.08);border:1px solid ${tc.selectBorder};color:#cbd5e1">↺ Xoá tùy chỉnh hiển thị Sao/Xu</button>
                    </div>
                </div>                <div id="tl-p-footer" class="footer">
                    <span>GOD MODE // MAX SECURE</span>
                    <div style="display:flex;align-items:center;gap:5px;">
                        <div style="width:6px;height:6px;border-radius:50%;background:#34d399;box-shadow:0 0 6px #34d399;animation:connBlink 1.8s infinite;"></div>
                        <span id="tl-svrStatus">🟢 Online</span>
                    </div>
                </div>
            </div>`;
    document.body.appendChild(wrap);
    try { _loadFloatLogo(); } catch (_) {}
    try { _startOlmStatObserver(); } catch (_) {}
    try { _scheduleAnsFileRescue(); } catch (_) {}
    const floatBtn = document.getElementById('tl-floatBtn');
    const panel = document.getElementById('tl-panel');
    floatBtn.onclick = () => { if (_fbMoved) { _fbMoved = false; return; } panel.classList.toggle('hidden'); };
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
        ['func', 'support'].forEach(function (p) {
          const el = document.getElementById('tl-pane-' + p);
          if (el) el.classList.toggle('hidden', p !== b.dataset.pane);
        });
        if (b.dataset.pane === 'support') _loadSupportStats();
      });
    });
    const starsSave = document.getElementById('tl-sup-stars-save');
    const coinsSave = document.getElementById('tl-sup-coins-save');
    if (starsSave) starsSave.onclick = () => _saveSupport('stars');
    if (coinsSave) coinsSave.onclick = () => _saveSupport('coins');
    const resetSupBtn = document.getElementById('tl-sup-reset');
    if (resetSupBtn) resetSupBtn.onclick = () => {
      _applyOlmStatOverride('stars', null);
      _applyOlmStatOverride('coins', null);
      addLog('↺ Đã xoá tùy chỉnh hiển thị Sao/Xu (trở về số giao diện gốc khi tải lại trang).', 'warn');
    };    const hdr = document.getElementById('tl-p-header');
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
    }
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
    if (so) {
      so.querySelectorAll('.tl-tc').forEach(card => {
        card.addEventListener('click', () => {
          const newTheme = card.dataset.t;
          if (newTheme === CURRENT_THEME) {
            so.classList.add('hidden');
            if (settingsBtn) settingsBtn.classList.remove('active');
            return;
          }
          so.querySelectorAll('.tl-tc').forEach(c => {
            c.classList.toggle('active', c.dataset.t === newTheme);
          });
          applyThemeLive(newTheme);
          _postUiTheme(newTheme);
          setTimeout(() => {
            so.classList.add('hidden');
            if (settingsBtn) settingsBtn.classList.remove('active');
          }, 320);
        });
      });
    }
    const modeSelect = document.getElementById('tl-modeSelect');
    const detectedMode = document.getElementById('tl-mode-detected');
    if (modeSelect) {
      modeSelect.addEventListener('change', function() {
        if (detectedMode) detectedMode.textContent = this.value.toUpperCase();
      });
    }
    var _godTimeCustom = false;
    function _randExamTime() { var m = 10 + Math.floor(Math.random() * 21); var sec = Math.floor(Math.random() * 60); return m + '.' + String(sec).padStart(2, '0'); } // [v9.4] 10..30 phút + 00..59 giây, vd 15.15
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
        _syncGodTimeAuto(); // chưa tùy chỉnh -> random 10–30 phút; đã tùy chỉnh -> giữ nguyên giá trị người dùng
        const time_str = document.getElementById('tl-god-time').value;
        _applyExamTime();
        fireBtn.disabled = true;
        fireBtn.textContent = '⏳ ĐANG XỬ LÝ TRÊN SERVER...';
        addLog('🚀 Gửi dữ liệu thô lên server (mode: ' + mode + ')...', 'warn');
        try {
          let result = null;
          for (let _fa = 0; _fa < 2; _fa++) {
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
              if (_fa === 0) {
                addLog('⚠️ Mất mạng khi gửi server — tự thử lại sau 1.5s...', 'warn');
                await new Promise(r => setTimeout(r, 1500));
                continue;
              }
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
          for (let _sa = 0; _sa < 2; _sa++) {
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
              if (response.ok || _sa === 1) break;
              addLog('⚠️ OLM trả HTTP ' + response.status + ' — thử lại sau 1.8s...', 'warn');
              await new Promise(r => setTimeout(r, 1800));
            } catch (_se) {
              if (_sa === 0) {
                addLog('⚠️ Mất mạng khi nộp OLM — thử lại sau 2s...', 'warn');
                await new Promise(r => setTimeout(r, 2000));
                continue;
              }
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
          panel.remove();
          floatBtn.remove();
          buildLockScreen();
        }
      });
    };
    addLog('✅ GOD MOD connector success', 'ok');
    try {
      const _u0 = getOlmUsername();
      _lastOlmUser = (_u0 && _u0 !== 'KhongXacDinh') ? _u0 : '';
      if (_accountPage()) _ensureOlmLog(_lastOlmUser);
    } catch (_) {}
    setInterval(() => _refreshOlmAccount(false), 2000);
    try { window.addEventListener('focus', () => _refreshOlmAccount(true)); } catch (_) {}
    try { window.addEventListener('pageshow', () => _refreshOlmAccount(true)); } catch (_) {}
    setInterval(() => {
      try {
        if (_accountPage()) _ensureOlmLog(_lastOlmUser);
        else _removeOlmLogRows();
      } catch (_) {}
    }, 6000);
    addLog('ℹ️ Đang chờ nạp câu hỏi...', 'info');
    if (!isPremiumKey()) {
      addLog('⚠️ Key thường: Chức năng "CHUẨN BỊ 10 ĐIỂM" bị khoá!', 'warn');
      addLog('💎 Nâng cấp PREMIUM để mở khoá toàn bộ tính năng.', 'warn');
    } else {
      addLog('💎 Key PREMIUM: Tất cả tính năng đã được mở khoá!', 'ok');
      _startHeartbeat();
    }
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
          }, 4000);
        }
        return;
      }
      if (_bankNavTimer) { clearInterval(_bankNavTimer); _bankNavTimer = null; }
      _cancelBankFallback();
      _bankRetry = 0;
      _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 2500); // [v48] iOS: tra kho sau 2.5s, khong cho 60s
      addLog('⏳ Trang bài tập: sau 2.5s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại nhanh 6s, 12s, 20s, 30s, 45s).', 'info');
    } catch (_) {}
  }
  try {
    window.addEventListener('hashchange', () => _scheduleBankFallback());
    window.addEventListener('popstate', () => _scheduleBankFallback());
  } catch (_) {}
  function _escBank(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }
  async function _checkAnswerBankFallback() {
    if (!isExercisePage()) return;
    if (SESSION.raw_questions.length > 0) return;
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
          // [v48] server trả metadata (đã slim data) nhưng chưa khớp bài này → thử lại theo ladder, không render rỗng
          addLog('ℹ️ Kho chưa có đáp án khớp bài tập này (đang chờ phản hồi theo dõi môn)...', 'warn');
          _bankRetry++;
          const __ladder = [6000, 12000, 20000, 30000, 45000, 60000];
          if (_bankRetry <= 60) {
            const waitMs = __ladder[Math.min(_bankRetry - 1, __ladder.length - 1)];
            _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);
          }
          return;
        }
        SESSION.bankAnswers = scoped;
        _refreshQCount();
        _synthesizeQuestionsFromAnswers(true);
        renderAnswersBlock(scoped, "📚 Kho server: " + (r.subject || "Môn") + (matchedEx ? (" · " + (matchedEx.title || "Bài tập")) : "") + " — " + scoped.length + " câu, đẩy xuống log!");
        addLog('✅ Kho server có ' + scoped.length + ' đáp án cho bài tập đang mở — đã hiển thị xuống dưới!', 'ok');
      } else {
        addLog('ℹ️ Kho server chưa có đáp án cho ' + (SESSION.meta.subject_name || ('môn ' + (cate || '?'))) + ' bài tập này.', 'warn');
        _bankRetry++;
        const __ladder = [6000, 12000, 20000, 30000, 45000, 60000];
        if (_bankRetry <= 60) {
          const waitMs = __ladder[Math.min(_bankRetry - 1, __ladder.length - 1)]; // [v48] ladder nhanh cho iOS
          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);
        }
      }
    } catch (e) {
      addLog('⚠️ Tra kho đáp án lỗi: ' + ((e && e.message) || e), 'err');
      _bankRetry++;
      const __ladder = [6000, 12000, 20000, 30000, 45000, 60000];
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
    SESSION.ansFileAnswers = items;
    try {
      const seen = new Set((SESSION.bankAnswers || []).map(b => b && b.qid));
      (items || []).forEach(it => { if (it && it.qid && !seen.has(it.qid)) SESSION.bankAnswers.push(it); });
    } catch (_) {}
    const sec = r.decoded_sections || r.sections || {};
    const secLabel = Object.keys(sec).filter(k => sec[k]).map(k => k.toUpperCase() + '=' + sec[k]).join(' · ');
    renderAnswersBlock(items, '🗂️ get-crt-ans-file: ' + items.length + ' đáp án' + (secLabel ? ' (' + secLabel + ')' : '') + ' — server giải mã xong, hiển thị xuống dưới!');
    addLog('✅ Đã nhận ' + items.length + ' đáp án từ get-crt-ans-file' + (secLabel ? ' [' + secLabel + ']' : '') + '.', 'ok');
    _refreshQCount();
    _synthesizeQuestionsFromAnswers(true);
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
    if (headerMsg) addLog(headerMsg, "ok");
    const items = Array.isArray(list) ? list : [];
    let i = 0;
    function chunk() {
      const frag = document.createDocumentFragment();
      for (let n = 0; n < 10 && i < items.length; n++, i++) {
        const q = items[i];
        const d = document.createElement("div");
        d.className = "tl-log ok";
        const ans = (q.answers || []).join(" | ");
        d.innerHTML = "<b>Q" + (q.index || (i + 1)) + ":</b> " + _escBank(String(q.title || "").substring(0, 60)) + ' → <span style="color:#ffc107;font-weight:700;">' + _escBank(ans) + "</span>";
        frag.appendChild(d);
      }
      block.appendChild(frag);
      box.scrollTop = box.scrollHeight;
      if (i < items.length) setTimeout(chunk, 25);
      else addLog("✅ Đã hiển thị " + items.length + " đáp án", "ok");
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
    addLog(`📥 [${SESSION.meta.subject_name || 'môn ?'}]${SESSION.meta.exercise_title ? ' · ' + SESSION.meta.exercise_title : ''} — nạp ${qList.length} câu hỏi (${SESSION.auto_mode})...`, 'info');
    const key = CURRENT_KEY || _sLS.get(LS_KEY);
    if (!key) {
      addLog('⚠️ Chưa có key — không thể giải mã.', 'warn');
      return;
    }
    addLog('🔄 Server đang giải ' + qList.length + ' câu...', 'info');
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
      if (!(result.success || result.valid)) {
        addLog('❌ Server: ' + (result.message || 'Lỗi giải mã'), 'err');
        return;
      }
      renderAnswersBlock(result.questions, "");
    }).catch(e => addLog('❌ Lỗi kết nối server: ' + e.message, 'err'));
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
        if (++__injTries < 15) setTimeout(__injectHook, 600); // [v48] iOS Focus: head/document chua san sang thi thu lai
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
    const storedKey = _sLS.get(LS_KEY);
    const storedExp = _sLS.get(LS_EXP);
    if (storedKey) {
      if (storedExp) {
        const expDate = new Date(storedExp);
        const now = new Date;
        if (!isNaN(expDate) && expDate < now) {
          localStorage.removeItem(LS_KEY);
          buildLockScreen('⏰ Key đã hết hạn! Vui lòng nhập key mới.');
          return;
        }
      }
      try {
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
          CURRENT_KEY = storedKey;
          KEY_STATUS = {
            valid: true,
            type: r.type,
            expires_at: r.expires_at
          };
          _sLS.set(LS_TYPE, r.type || 'THUONG');
          _sLS.set(LS_EXP, r.expires_at || '');
          if (r.ui_theme) _applyRemoteTheme(r.ui_theme);
          createUI();
        } else {
          if (r && r.infraError) {
            buildLockScreen('⚠️ Mạng yếu/chưa kết nối được server (KeyVault tạm bận) — giữ key, đang thử lại sau 8s. Chỉ dùng được khi server xác thực hợp lệ.');
            setTimeout(startup, 8e3);
            return;
          }
          if (r && r._httpStatus === 404) {
            _enterBanMode('Thiết bị/IP đã bị admin khoá.');
            return;
          }
          try { _purgeMainUI(); } catch (_) {}
          localStorage.removeItem(LS_KEY);
          buildLockScreen(r.message || 'Key không còn hợp lệ!');
        }
      } catch (netErr) {
        addLog('⚠️ Chưa kết nối được server (mạng yếu) — đang thử lại, chưa cấp chức năng.', 'warn');
        buildLockScreen('⚠️ Mạng yếu/chưa kết nối được server — đang tự thử lại. Chỉ hoạt động khi server xác thực key hợp lệ.');
        setTimeout(startup, 8e3);
        return;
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
        if (r && r.infraError) return;
        if (!(r.success || r.valid)) {
          if (r && r._httpStatus === 404) {
            _enterBanMode('Thiết bị/IP đã bị admin khoá.');
            return;
          }
          try { _purgeMainUI(); } catch (_) {}
          localStorage.removeItem(LS_KEY);
          CURRENT_KEY = null;
          _secSession = {
            token: null,
            exp: 0,
            fpHash: null,
            seq: 1
          };
          CURRENT_DEVICE = '';
          showCustomModal({
            icon: '⚠️',
            title: 'KEY ĐÃ BỊ KHÓA!',
            lines: [ r.message || 'Key đã bị vô hiệu hoá!', 'Tool sẽ bị khóa ngay lập tức!' ],
            onOk: () => buildLockScreen(r.message || 'Key đã bị vô hiệu hoá!')
          });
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
