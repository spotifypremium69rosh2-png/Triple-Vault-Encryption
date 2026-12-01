import {
  KEY_EXPIRED_MESSAGE,
  KEY_NOT_FOUND_MESSAGE,
  TAMPER_EXACT_MESSAGE,
  TELEGRAM_HANDLE,
  TELEGRAM_URL,
} from './crypto.ts';
import { getServerTimeSnapshot } from './time.ts';

export interface PortalPrefill {
  accessKey?: string;
  payloadSha256?: string;
}

export function generateHostedPortalHtml(initialAppId: string = '', prefill?: PortalPrefill): string {
  const snap = getServerTimeSnapshot();
  const safeAppId = typeof initialAppId === 'string' ? initialAppId.trim().slice(0, 128) : '';
  const safeAccessKey =
    typeof prefill?.accessKey === 'string' ? prefill.accessKey.trim().slice(0, 256) : '';
  const safePayloadSha =
    typeof prefill?.payloadSha256 === 'string' && /^[a-f0-9]{64}$/i.test(prefill.payloadSha256.trim())
      ? prefill.payloadSha256.trim().toLowerCase()
      : '';

  const configJson = JSON.stringify({
    initialAppId: safeAppId,
    initialAccessKey: safeAccessKey,
    initialPayloadSha256: safePayloadSha,
    autoUnlock: Boolean(safeAppId && safeAccessKey),
    creditsText: 'FreakyRoshh Encryption',
    tamperMessage: TAMPER_EXACT_MESSAGE,
    telegramHandle: TELEGRAM_HANDLE,
    telegramUrl: TELEGRAM_URL,
    keyNotFoundMessage: KEY_NOT_FOUND_MESSAGE,
    keyExpiredMessage: KEY_EXPIRED_MESSAGE,
    initialServerEpochMs: snap.serverEpochMs,
    initialServerIst: snap.serverIst,
  }).replace(/</g, '\\u003c');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FreakyRoshh Encryption — Hosted Unlock Portal</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      min-height: 100vh;
      background: #050507;
      color: #E2E8F0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .tv-shell {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .tv-card {
      width: 100%;
      max-width: 540px;
      background: #0D0F14;
      border: 1px solid #1E2430;
      border-radius: 12px;
      padding: 26px;
    }
    .tv-card-denied { border-color: #7F1D1D; }
    .tv-card-expired { border-color: #92400E; }
    .tv-brand-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 6px 12px;
      border-bottom: 1px solid #1B202C;
      padding-bottom: 14px;
      margin-bottom: 18px;
    }
    .tv-brand {
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: #F8FAFC;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .tv-state {
      font-size: 11px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      color: #10B981;
      line-height: 1.4;
    }
    .tv-state-danger { color: #F87171; }
    .tv-state-amber { color: #FBBF24; }
    h1 {
      font-size: 20px;
      margin: 0 0 6px;
      color: #F8FAFC;
    }
    .tv-sub {
      font-size: 12px;
      color: #94A3B8;
      line-height: 1.5;
      margin: 0 0 16px;
    }
    .tv-alert-banner {
      border-radius: 10px;
      padding: 14px 16px;
      margin: 12px 0 16px;
      font-size: 14px;
      line-height: 1.55;
      font-weight: 600;
    }
    .tv-alert-danger {
      background: #1B0B0E;
      border: 1px solid #7F1D1D;
      color: #FCA5A5;
    }
    .tv-alert-amber {
      background: #1A1207;
      border: 1px solid #92400E;
      color: #FDE68A;
    }
    .tv-detail-box {
      background: #07080B;
      border: 1px solid #1E2430;
      border-radius: 10px;
      padding: 14px;
      margin-bottom: 18px;
      font-size: 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      line-height: 1.75;
      color: #CBD5E1;
      word-break: break-word;
      font-variant-numeric: tabular-nums;
    }
    .tv-detail-label { color: #64748B; }
    .tv-clock-bar {
      font-size: 11px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      color: #94A3B8;
      background: #07080B;
      border: 1px solid #1B202C;
      border-radius: 8px;
      padding: 8px 12px;
      margin-bottom: 16px;
      font-variant-numeric: tabular-nums;
    }
    .tv-file-box {
      border: 1px dashed #2A3346;
      background: #080A0E;
      border-radius: 8px;
      padding: 12px 14px;
      margin-bottom: 16px;
    }
    .tv-file-box label {
      margin-bottom: 6px;
      color: #94A3B8;
      font-weight: 500;
    }
    input[type="file"] {
      width: 100%;
      font-size: 12px;
      color: #CBD5E1;
    }
    .tv-file-meta {
      margin-top: 8px;
      font-size: 11px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      color: #10B981;
      display: none;
    }
    label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      color: #CBD5E1;
      margin-bottom: 6px;
    }
    input[type="text"], input[type="password"] {
      width: 100%;
      padding: 11px 13px;
      border-radius: 8px;
      border: 1px solid #262D3D;
      background: #07080B;
      color: #F8FAFC;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
      margin-bottom: 14px;
      outline: none;
    }
    input:focus { border-color: #10B981; }
    button, .tv-cta-link {
      display: block;
      width: 100%;
      padding: 11px 16px;
      border: none;
      border-radius: 8px;
      background: #10B981;
      color: #03150E;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
      text-align: center;
      text-decoration: none;
    }
    button:hover, .tv-cta-link:hover { background: #34D399; }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    .tv-btn-secondary {
      margin-top: 10px;
      background: #151922;
      color: #E2E8F0;
      border: 1px solid #262D3D;
    }
    .tv-btn-secondary:hover { background: #1E2430; }
    .tv-err {
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #7F1D1D;
      background: #1B0B0E;
      color: #FCA5A5;
      font-size: 13px;
      display: none;
      line-height: 1.5;
    }
    .tv-runtime {
      display: none;
      flex-direction: column;
      width: 100%;
      height: 100vh;
      height: 100dvh;
    }
    .tv-runtime-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 16px;
      background: #0A0C10;
      border-bottom: 1px solid #1E2430;
      font-size: 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-variant-numeric: tabular-nums;
      flex-shrink: 0;
    }
    .tv-runtime-btn {
      width: auto;
      padding: 6px 12px;
      font-size: 12px;
      background: #1E2430;
      color: #E2E8F0;
    }
    .tv-runtime-btn:hover { background: #334155; }
    iframe#tv-app-frame {
      flex: 1;
      min-height: 0;
      width: 100%;
      border: 0;
      background: #FFFFFF;
    }
  </style>
</head>
<body>
  <div id="tv-unlock-shell" class="tv-shell">
    <div class="tv-card">
      <div class="tv-brand-row">
        <span class="tv-brand">FreakyRoshh Encryption</span>
        <span class="tv-state">HOSTED PORTAL · IST SYNCED</span>
      </div>
      <h1 id="tv-portal-heading">Authorized Application Unlock</h1>
      <p class="tv-sub">
        Same-origin server unlock portal for downloaded Protected HTML files opened from local or mobile storage.
      </p>
      <div id="tv-ist-clock" class="tv-clock-bar">
        Server IST: ${snap.serverIst}
      </div>

      <div class="tv-file-box">
        <label for="tv-launcher-file">Optional: Load downloaded *-protected.html file to verify integrity</label>
        <input id="tv-launcher-file" type="file" accept=".html,.htm,text/html" />
        <div id="tv-file-status" class="tv-file-meta"></div>
      </div>

      <form id="tv-portal-form">
        <label for="tv-app-id">Application ID</label>
        <input id="tv-app-id" type="text" placeholder="app_..." autocomplete="off" required />

        <label for="tv-access-key">Access Key</label>
        <input id="tv-access-key" type="password" placeholder="VIP-ROSH-X-..." autocomplete="off" required />

        <button id="tv-unlock-btn" type="submit">Verify Key &amp; Unlock Session</button>
      </form>
      <div id="tv-error-box" class="tv-err" role="alert"></div>
    </div>
  </div>

  <!-- Key Not Found / Revoked / Exhausted Screen -->
  <div id="tv-denied-shell" class="tv-shell" style="display: none;">
    <div class="tv-card tv-card-denied">
      <div class="tv-brand-row">
        <span class="tv-brand">FreakyRoshh Encryption</span>
        <span class="tv-state tv-state-danger">ACCESS DENIED · KEY NOT FOUND</span>
      </div>
      <h1>Key Not Found in Database</h1>
      <div id="tv-denied-message" class="tv-alert-banner tv-alert-danger" role="alert">
        ${KEY_NOT_FOUND_MESSAGE}
      </div>
      <div class="tv-detail-box">
        <div><span class="tv-detail-label">Application:</span> <span id="tv-denied-app">Protected Application</span></div>
        <div><span class="tv-detail-label">App ID:</span> <span id="tv-denied-appid">${safeAppId || '--'}</span></div>
        <div><span class="tv-detail-label">Status:</span> <span id="tv-denied-detail">Key revoked, deleted, already used, or invalid</span></div>
        <div><span class="tv-detail-label">Checked IST:</span> <span id="tv-denied-ist">${snap.serverIst}</span></div>
        <div><span class="tv-detail-label">Purchase / Support:</span> ${TELEGRAM_HANDLE} (Telegram)</div>
      </div>
      <a class="tv-cta-link" href="${TELEGRAM_URL}" target="_blank" rel="noopener noreferrer">
        Buy Key on Telegram (${TELEGRAM_HANDLE})
      </a>
      <button id="tv-denied-retry" type="button" class="tv-btn-secondary">
        Try Another Access Key
      </button>
    </div>
  </div>

  <!-- Time Key Expired Screen -->
  <div id="tv-expired-shell" class="tv-shell" style="display: none;">
    <div class="tv-card tv-card-expired">
      <div class="tv-brand-row">
        <span class="tv-brand">FreakyRoshh Encryption</span>
        <span class="tv-state tv-state-amber">TIME OVER · IST EXPIRED</span>
      </div>
      <h1>Time Key Expired</h1>
      <div id="tv-expired-message" class="tv-alert-banner tv-alert-amber" role="alert">
        ${KEY_EXPIRED_MESSAGE}
      </div>
      <div class="tv-detail-box">
        <div><span class="tv-detail-label">Application:</span> <span id="tv-expired-app">Protected Application</span></div>
        <div><span class="tv-detail-label">App ID:</span> <span id="tv-expired-appid">${safeAppId || '--'}</span></div>
        <div><span class="tv-detail-label">Session Status:</span> TIME KEY EXPIRED</div>
        <div><span class="tv-detail-label">Expired At (IST):</span> <span id="tv-expired-at">--</span></div>
        <div><span class="tv-detail-label">Current IST Clock:</span> <span id="tv-expired-live-ist">${snap.serverIst}</span></div>
        <div><span class="tv-detail-label">Renew On Telegram:</span> ${TELEGRAM_HANDLE}</div>
      </div>
      <a class="tv-cta-link" href="${TELEGRAM_URL}" target="_blank" rel="noopener noreferrer">
        Buy More Time on Telegram (${TELEGRAM_HANDLE})
      </a>
      <button id="tv-expired-retry" type="button" class="tv-btn-secondary">
        Enter New Access Key
      </button>
    </div>
  </div>

  <div id="tv-runtime-shell" class="tv-runtime">
    <div class="tv-runtime-bar">
      <span id="tv-runtime-label">FreakyRoshh Encryption · <span id="tv-countdown">--:--</span></span>
      <button id="tv-lock-now" class="tv-runtime-btn" type="button">Lock Session</button>
    </div>
    <iframe id="tv-app-frame" allow="clipboard-read; clipboard-write; fullscreen; autoplay; camera; microphone; geolocation; display-capture; accelerometer; gyroscope; payment"></iframe>
  </div>

  <script id="tv-portal-config" type="application/json">${configJson}</script>
  <script>
    (function () {
      const cfgEl = document.getElementById('tv-portal-config');
      const CONFIG = JSON.parse((cfgEl && cfgEl.textContent) || '{}');
      if (cfgEl) cfgEl.textContent = '';
      const handoffAccessKey = typeof CONFIG.initialAccessKey === 'string' ? CONFIG.initialAccessKey : '';
      CONFIG.initialAccessKey = '';

      const IST_OFFSET_MS = 19800000;
      let serverOffsetMs = CONFIG.initialServerEpochMs - Date.now();
      let verifiedPayloadSha256 = CONFIG.initialPayloadSha256 || undefined;
      let activeAppTitle = 'Protected Application';
      let activeSessionId = null;
      let activeGrantToken = null;
      let expiresAtMs = 0;
      let pollTimer = null;
      let countdownTimer = null;
      let clockTimer = null;
      let activeBlobUrls = [];

      const appIdInput = document.getElementById('tv-app-id');
      if (CONFIG.initialAppId) {
        appIdInput.value = CONFIG.initialAppId;
      }

      function formatIstFromMs(ms) {
        const d = new Date(ms + IST_OFFSET_MS);
        const y = d.getUTCFullYear();
        const m = String(d.getUTCMonth() + 1).padStart(2, '0');
        const day = String(d.getUTCDate()).padStart(2, '0');
        const hh = String(d.getUTCHours()).padStart(2, '0');
        const mm = String(d.getUTCMinutes()).padStart(2, '0');
        const ss = String(d.getUTCSeconds()).padStart(2, '0');
        return y + '-' + m + '-' + day + ' ' + hh + ':' + mm + ':' + ss + ' IST';
      }

      function formatIstTimeFromMs(ms) {
        const d = new Date(ms + IST_OFFSET_MS);
        const hh = String(d.getUTCHours()).padStart(2, '0');
        const mm = String(d.getUTCMinutes()).padStart(2, '0');
        const ss = String(d.getUTCSeconds()).padStart(2, '0');
        return hh + ':' + mm + ':' + ss + ' IST';
      }

      function updatePortalClock() {
        const nowStr = formatIstFromMs(Date.now() + serverOffsetMs);
        const el = document.getElementById('tv-ist-clock');
        if (el) el.textContent = 'Server IST: ' + nowStr;
        const expEl = document.getElementById('tv-expired-live-ist');
        if (expEl) expEl.textContent = nowStr;
        const deniedEl = document.getElementById('tv-denied-ist');
        if (deniedEl) deniedEl.textContent = nowStr;
      }
      clockTimer = setInterval(updatePortalClock, 1000);

      function destroyWithTamperMessage() {
        clearSessionRuntime();
        if (clockTimer) { clearInterval(clockTimer); clockTimer = null; }
        while (document.documentElement.firstChild) {
          document.documentElement.removeChild(document.documentElement.firstChild);
        }
        const head = document.createElement('head');
        const title = document.createElement('title');
        title.textContent = 'INTEGRITY VIOLATION';
        head.appendChild(title);
        const body = document.createElement('body');
        body.style.margin = '0';
        body.style.padding = '32px';
        body.style.minHeight = '100vh';
        body.style.display = 'flex';
        body.style.alignItems = 'center';
        body.style.justifyContent = 'center';
        body.style.background = '#050507';
        body.style.color = '#F87171';
        body.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, monospace';
        const pre = document.createElement('pre');
        pre.id = 'tv-tamper-notice';
        pre.style.whiteSpace = 'pre-wrap';
        pre.style.fontSize = '15px';
        pre.style.lineHeight = '1.7';
        pre.style.margin = '0';
        pre.textContent = CONFIG.tamperMessage;
        body.appendChild(pre);
        document.documentElement.appendChild(head);
        document.documentElement.appendChild(body);
      }

      async function sha256Hex(str) {
        const buf = new TextEncoder().encode(str);
        const digest = await crypto.subtle.digest('SHA-256', buf);
        return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
      }

      function clearSessionRuntime() {
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
        activeSessionId = null;
        activeGrantToken = null;
        expiresAtMs = 0;
        const frame = document.getElementById('tv-app-frame');
        if (frame) {
          frame.removeAttribute('srcdoc');
          frame.src = 'about:blank';
        }
        for (const url of activeBlobUrls) {
          try { URL.revokeObjectURL(url); } catch {}
        }
        activeBlobUrls = [];
      }

      function hideAllShells() {
        document.getElementById('tv-unlock-shell').style.display = 'none';
        document.getElementById('tv-denied-shell').style.display = 'none';
        document.getElementById('tv-expired-shell').style.display = 'none';
        document.getElementById('tv-runtime-shell').style.display = 'none';
      }

      function lockToScreen(reason) {
        clearSessionRuntime();
        hideAllShells();
        document.getElementById('tv-unlock-shell').style.display = 'flex';
        const errBox = document.getElementById('tv-error-box');
        if (errBox) {
          if (reason) {
            errBox.textContent = reason;
            errBox.style.display = 'block';
          } else {
            errBox.style.display = 'none';
          }
        }
      }

      function showDeniedScreen(message, detailText, appNameOverride) {
        clearSessionRuntime();
        hideAllShells();
        document.getElementById('tv-denied-app').textContent = appNameOverride || activeAppTitle;
        document.getElementById('tv-denied-appid').textContent = appIdInput.value || CONFIG.initialAppId || '--';
        document.getElementById('tv-denied-message').textContent = message || CONFIG.keyNotFoundMessage;
        document.getElementById('tv-denied-detail').textContent = detailText || 'Key revoked, deleted, already used, or invalid';
        updatePortalClock();
        document.getElementById('tv-denied-shell').style.display = 'flex';
      }

      function showExpiredScreen(expiredMsOrIso, customMessage, appNameOverride) {
        const expMs = typeof expiredMsOrIso === 'number'
          ? expiredMsOrIso
          : (expiredMsOrIso ? Date.parse(expiredMsOrIso) : expiresAtMs || (Date.now() + serverOffsetMs));
        clearSessionRuntime();
        hideAllShells();
        document.getElementById('tv-expired-app').textContent = appNameOverride || activeAppTitle;
        document.getElementById('tv-expired-appid').textContent = appIdInput.value || CONFIG.initialAppId || '--';
        document.getElementById('tv-expired-message').textContent = customMessage || CONFIG.keyExpiredMessage;
        document.getElementById('tv-expired-at').textContent =
          Number.isFinite(expMs) && expMs > 0 ? formatIstFromMs(expMs) : formatIstFromMs(Date.now() + serverOffsetMs);
        updatePortalClock();
        document.getElementById('tv-expired-shell').style.display = 'flex';
      }

      document.getElementById('tv-denied-retry').addEventListener('click', function () {
        lockToScreen('');
      });

      document.getElementById('tv-expired-retry').addEventListener('click', function () {
        lockToScreen('');
      });

      function hydrateBundleHtml(bundle) {
        let html = bundle.entryHtml;
        const assets = bundle.assets || {};
        const entries = Object.entries(assets);
        if (entries.length === 0) return html;
        const urlMap = {};
        for (const [assetPath, info] of entries) {
          const binStr = atob(info.base64);
          const bytes = new Uint8Array(binStr.length);
          for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
          const blob = new Blob([bytes], { type: info.mimeType || 'application/octet-stream' });
          const blobUrl = URL.createObjectURL(blob);
          activeBlobUrls.push(blobUrl);
          urlMap[assetPath] = blobUrl;
          urlMap['./' + assetPath] = blobUrl;
        }
        const sortedRefs = Object.keys(urlMap).sort((a, b) => b.length - a.length);
        for (const ref of sortedRefs) {
          html = html.split(ref).join(urlMap[ref]);
        }
        return html;
      }

      function injectRuntimeCompatShim(html) {
        var shimBody =
          '(function(){' +
          'function m(){var s=Object.create(null);return{get length(){return Object.keys(s).length;},key:function(i){var k=Object.keys(s);return i>=0&&i<k.length?k[i]:null;},getItem:function(k){k=String(k);return Object.prototype.hasOwnProperty.call(s,k)?s[k]:null;},setItem:function(k,v){s[String(k)]=String(v);},removeItem:function(k){delete s[String(k)];},clear:function(){s=Object.create(null);}};}' +
          'function e(n){try{var st=window[n],t="__tv_p__";st.setItem(t,"1");st.removeItem(t);}catch(err){try{var f=m();Object.defineProperty(window,n,{configurable:true,enumerable:true,get:function(){return f;}});}catch(err2){}}}' +
          'e("localStorage");e("sessionStorage");' +
          'try{document.cookie="__tv_ck=1; path=/";var ok=document.cookie.indexOf("__tv_ck=1")!==-1;if(ok){document.cookie="__tv_ck=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";}else{throw new Error("NOOP");}}catch(errC){try{var cj="";Object.defineProperty(document,"cookie",{configurable:true,get:function(){return cj;},set:function(v){var p=String(v||"").split(";")[0],eq=p.indexOf("=");if(eq>0){var k=p.slice(0,eq).trim(),map={};if(cj){cj.split("; ").forEach(function(x){var i=x.indexOf("=");if(i>0)map[x.slice(0,i)]=x.slice(i+1);});}if(/max-age=0|expires=Thu, 01 Jan 1970/i.test(String(v||""))){delete map[k];}else{map[k]=p.slice(eq+1);}cj=Object.keys(map).map(function(n){return n+"="+map[n];}).join("; ");}}});}catch(errC2){}}' +
          'if(window.location&&window.location.protocol==="about:"&&window.history){try{var op=window.history.pushState,or=window.history.replaceState;if(op)window.history.pushState=function(){try{return op.apply(this,arguments);}catch(err){if(err&&err.name==="SecurityError")return;throw err;}};if(or)window.history.replaceState=function(){try{return or.apply(this,arguments);}catch(err){if(err&&err.name==="SecurityError")return;throw err;}};}catch(err3){}}' +
          '})();';
        var tag = '<scr' + 'ipt>' + shimBody + '</scr' + 'ipt>';
        if (/<head(?:\s[^>]*)?>/i.test(html)) {
          return html.replace(/<head(?:\s[^>]*)?>/i, function (m) { return m + tag; });
        }
        if (/<html(?:\s[^>]*)?>/i.test(html)) {
          return html.replace(/<html(?:\s[^>]*)?>/i, function (m) { return m + '<head>' + tag + '</head>'; });
        }
        if (/<!doctype[^>]*>/i.test(html)) {
          return html.replace(/<!doctype[^>]*>/i, function (m) { return m + tag; });
        }
        return tag + html;
      }

      function updateCountdown() {
        const el = document.getElementById('tv-countdown');
        if (!el || !expiresAtMs) return;
        const syncedNow = Date.now() + serverOffsetMs;
        const rem = Math.max(0, Math.floor((expiresAtMs - syncedNow) / 1000));
        const mins = Math.floor(rem / 60);
        const secs = rem % 60;
        el.textContent =
          String(mins).padStart(2, '0') + ':' + String(secs).padStart(2, '0') +
          ' left · Exp ' + formatIstTimeFromMs(expiresAtMs) +
          ' · Now ' + formatIstTimeFromMs(syncedNow);
        if (rem <= 0) {
          showExpiredScreen(expiresAtMs, CONFIG.keyExpiredMessage);
        }
      }

      async function fetchWithTimeout(url, init, timeoutMs) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs || 12000);
        try {
          return await fetch(url, Object.assign({}, init, { signal: ctrl.signal }));
        } finally {
          clearTimeout(timer);
        }
      }

      document.getElementById('tv-launcher-file').addEventListener('change', async function (e) {
        const file = e.target.files && e.target.files[0];
        const statusEl = document.getElementById('tv-file-status');
        const errBox = document.getElementById('tv-error-box');
        errBox.style.display = 'none';
        if (!file) return;

        try {
          const htmlText = await file.text();
          const doc = new DOMParser().parseFromString(htmlText, 'text/html');
          const brandEl = doc.getElementById('tv-credits-brand');
          const metaCredits = doc.querySelector('meta[name="tv-credits"]');
          const metaApp = doc.querySelector('meta[name="tv-app-id"]');
          const payloadEl = doc.getElementById('tv-encrypted-payload');
          const cfgEl = doc.getElementById('tv-launcher-config');
          let parsedCfg = null;
          if (cfgEl && cfgEl.textContent) {
            parsedCfg = JSON.parse(cfgEl.textContent);
          } else {
            const scripts = Array.from(doc.querySelectorAll('script:not([id])'));
            for (const s of scripts) {
              const txt = s.textContent || '';
              const marker = 'const CONFIG = ';
              const idx = txt.indexOf(marker);
              if (idx !== -1) {
                const endIdx = txt.indexOf(';\\n', idx);
                if (endIdx !== -1) {
                  parsedCfg = JSON.parse(txt.slice(idx + marker.length, endIdx));
                  break;
                }
              }
            }
          }
          if (!parsedCfg || !payloadEl) {
            throw new Error('Selected file is not a valid TRIPLE VAULT Protected HTML launcher.');
          }
          const payload = JSON.parse(payloadEl.textContent || '""');
          if (!brandEl || brandEl.textContent.trim() !== parsedCfg.creditsText ||
              !metaCredits || metaCredits.getAttribute('content') !== parsedCfg.creditsText ||
              !metaApp || metaApp.getAttribute('content') !== parsedCfg.appId) {
            destroyWithTamperMessage();
            return;
          }
          if (window.crypto && window.crypto.subtle) {
            const canonical = [
              brandEl.textContent.trim(),
              parsedCfg.appId,
              parsedCfg.displayName,
              parsedCfg.algorithm,
              parsedCfg.cipherSha256,
              parsedCfg.aadDigest,
              payload
            ].join('|');
            const computed = await sha256Hex(canonical);
            if (computed !== parsedCfg.expectedSeal) {
              destroyWithTamperMessage();
              return;
            }
            verifiedPayloadSha256 = await sha256Hex(payload);
          } else {
            verifiedPayloadSha256 = parsedCfg.cipherSha256;
          }
          appIdInput.value = parsedCfg.appId;
          activeAppTitle = parsedCfg.displayName || parsedCfg.appId;
          document.getElementById('tv-portal-heading').textContent = activeAppTitle;
          statusEl.textContent = 'Integrity verified: ' + activeAppTitle + ' (' + parsedCfg.appId + ')';
          statusEl.style.display = 'block';
        } catch (err) {
          verifiedPayloadSha256 = undefined;
          statusEl.style.display = 'none';
          errBox.textContent = err && err.message ? err.message : 'Failed to inspect Protected HTML file.';
          errBox.style.display = 'block';
        }
      });

      async function pollSessionStatus() {
        if (!activeSessionId || !activeGrantToken) return;
        try {
          const res = await fetchWithTimeout('/api/launcher/session-status', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ sessionId: activeSessionId, grantToken: activeGrantToken })
          }, 8000);
          const data = await res.json();
          if (typeof data.serverEpochMs === 'number') {
            serverOffsetMs = data.serverEpochMs - Date.now();
          }
          if (!data.active) {
            if (data.errorType === 'expired' || data.status === 'expired') {
              showExpiredScreen(data.expiresAt || expiresAtMs, data.reason || CONFIG.keyExpiredMessage);
            } else {
              showDeniedScreen(data.reason || CONFIG.keyNotFoundMessage, 'Key was revoked or removed from database.');
            }
            return;
          }
          if (data.expiresAt) {
            expiresAtMs = Date.parse(data.expiresAt);
          }
        } catch {}
      }

      document.getElementById('tv-lock-now').addEventListener('click', function () {
        lockToScreen('Session manually locked.');
      });

      async function getPortalDeviceProfile() {
        const ua = navigator.userAgent || '';
        let os = 'Device';
        if (/Android/i.test(ua)) os = 'Android';
        else if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
        else if (/Windows/i.test(ua)) os = 'Windows';
        else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
        else if (/Linux/i.test(ua)) os = 'Linux';

        let browser = 'Browser';
        if (/Telegram/i.test(ua)) browser = 'Telegram WebView';
        else if (/Edg/i.test(ua)) browser = 'Edge';
        else if (/Brave/i.test(ua)) browser = 'Brave';
        else if (/Chrome|CriOS/i.test(ua)) browser = 'Chrome';
        else if (/Firefox|FxiOS/i.test(ua)) browser = 'Firefox';
        else if (/Safari/i.test(ua)) browser = 'Safari';

        const screenRes = (window.screen && window.screen.width && window.screen.height)
          ? (window.screen.width + 'x' + window.screen.height)
          : '';
        let tz = '';
        try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch {}
        const rawSig = [
          ua,
          navigator.platform || '',
          screenRes,
          String(window.devicePixelRatio || 1),
          tz,
          navigator.language || '',
          String(navigator.hardwareConcurrency || ''),
          String(navigator.maxTouchPoints || '')
        ].join('|');
        const digest = await sha256Hex(rawSig);
        return {
          deviceId: 'dev_' + digest.slice(0, 16),
          deviceLabel: [os, browser, screenRes, tz].filter(Boolean).join(' · ').slice(0, 150) || 'Hosted Portal Client',
          sourceOrigin: 'Hosted Unlock Portal',
        };
      }

      async function performUnlock(appIdVal, accessKeyVal) {
        const errBox = document.getElementById('tv-error-box');
        const btn = document.getElementById('tv-unlock-btn');
        const keyInput = document.getElementById('tv-access-key');
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Verifying...';

        try {
          const device = await getPortalDeviceProfile();
          const res = await fetchWithTimeout('/api/launcher/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              appId: String(appIdVal || '').trim(),
              accessKey: String(accessKeyVal || ''),
              payloadSha256: verifiedPayloadSha256,
              clientFingerprint: navigator.userAgent.slice(0, 120),
              deviceId: device.deviceId,
              deviceLabel: device.deviceLabel,
              sourceOrigin: device.sourceOrigin
            })
          }, 12000);
          const data = await res.json();
          if (data.tampered) {
            destroyWithTamperMessage();
            return;
          }
          if (typeof data.serverEpochMs === 'number') {
            serverOffsetMs = data.serverEpochMs - Date.now();
          }
          if (!res.ok || !data.authorized) {
            keyInput.value = '';
            if (data.errorType === 'expired') {
              showExpiredScreen(data.expiresAt, data.reason || CONFIG.keyExpiredMessage, data.appName);
            } else if (data.errorType === 'not_found' || res.status === 401) {
              showDeniedScreen(data.reason || CONFIG.keyNotFoundMessage, data.detail || 'Key or device was revoked, deleted, or exhausted.', data.appName);
            } else {
              errBox.textContent = data.reason || 'Authorization rejected.';
              errBox.style.display = 'block';
            }
            return;
          }
          keyInput.value = '';
          activeSessionId = data.sessionId;
          activeGrantToken = data.grantToken;
          expiresAtMs = Date.parse(data.expiresAt);
          if (data.appName) activeAppTitle = data.appName;

          const frame = document.getElementById('tv-app-frame');
          const hydratedHtml = hydrateBundleHtml(data.bundle);
          frame.removeAttribute('src');
          frame.srcdoc = injectRuntimeCompatShim(hydratedHtml);
          hideAllShells();
          document.getElementById('tv-runtime-shell').style.display = 'flex';
          updateCountdown();
          countdownTimer = setInterval(updateCountdown, 1000);
          pollTimer = setInterval(pollSessionStatus, 3000);
        } catch (err) {
          errBox.textContent = err && err.name === 'AbortError'
            ? 'Authorization request timed out. Please retry.'
            : 'Unable to contact TRIPLE VAULT authorization server.';
          errBox.style.display = 'block';
        } finally {
          btn.disabled = false;
          btn.textContent = 'Verify Key & Unlock Session';
        }
      }

      document.getElementById('tv-portal-form').addEventListener('submit', async function (e) {
        e.preventDefault();
        const keyInput = document.getElementById('tv-access-key');
        await performUnlock(appIdInput.value, keyInput.value);
      });

      // Sync clock on initial load
      fetch('/api/health').then(r => r.json()).then(d => {
        if (typeof d.serverEpochMs === 'number') {
          serverOffsetMs = d.serverEpochMs - Date.now();
          updatePortalClock();
        }
      }).catch(() => {});

      // Auto-complete seamless unlock when handed off via POST /portal from a downloaded launcher
      if (CONFIG.autoUnlock && CONFIG.initialAppId && handoffAccessKey) {
        performUnlock(CONFIG.initialAppId, handoffAccessKey);
      }
    })();
  </script>
</body>
</html>`;
}
