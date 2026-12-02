import { BROWSER_CRYPTO_RUNTIME_JS } from './browserCrypto.ts';
import {
  KEY_EXPIRED_MESSAGE,
  KEY_NOT_FOUND_MESSAGE,
  type OfflineKeyEnvelope,
  sha256Hex,
  TAMPER_EXACT_MESSAGE,
  TELEGRAM_HANDLE,
  TELEGRAM_URL,
} from './crypto.ts';
import { formatIstTimestamp, getServerTimeSnapshot } from './time.ts';
import { trimTrailingSlash } from './urlUtils.ts';
import type { ApplicationRecord, EncryptedPackageRecord } from './vaultStore.ts';

export interface FirebasePublicConfig {
  projectId: string;
  apiKey: string;
  databaseId: string;
}

export interface LauncherParams {
  application: ApplicationRecord;
  packageMeta: EncryptedPackageRecord;
  layer5Payload: string;
  keyEnvelopes?: Array<OfflineKeyEnvelope & { sync?: boolean }>;
  serverBaseUrl: string;
  fallbackServerUrl?: string;
  firebaseConfig?: FirebasePublicConfig;
}

export function computeLauncherSeal(params: {
  creditsText: string;
  appId: string;
  displayName: string;
  algorithm: string;
  cipherSha256: string;
  aadDigest: string;
  layer5Payload: string;
}): string {
  const canonical = [
    params.creditsText,
    params.appId,
    params.displayName,
    params.algorithm,
    params.cipherSha256,
    params.aadDigest,
    params.layer5Payload,
  ].join('|');
  return sha256Hex(canonical);
}

export function generateProtectedLauncherHtml(params: LauncherParams): string {
  const { application, packageMeta, layer5Payload, serverBaseUrl } = params;
  const creditsText = 'FreakyRoshh Encryption';
  const expectedSeal = computeLauncherSeal({
    creditsText,
    appId: application.appId,
    displayName: application.displayName,
    algorithm: packageMeta.algorithm,
    cipherSha256: packageMeta.cipherSha256,
    aadDigest: packageMeta.aadDigest,
    layer5Payload,
  });

  const normalizedBase = trimTrailingSlash(serverBaseUrl);
  const derivedFallback =
    params.fallbackServerUrl ||
    (normalizedBase.includes('ais-dev-') ? normalizedBase.replace('ais-dev-', 'ais-pre-') : '');
  const normalizedFallback = derivedFallback ? trimTrailingSlash(derivedFallback) : '';
  const encryptedAtIst = formatIstTimestamp(application.encryptedAt);
  const timeSnap = getServerTimeSnapshot();
  const portalUrl = `${normalizedBase}/portal?appId=${encodeURIComponent(application.appId)}`;

  // Safely escape JSON values for inline script injection
  const configJson = JSON.stringify({
    appId: application.appId,
    displayName: application.displayName,
    originalFilename: application.originalFilename,
    packageType: application.packageType,
    algorithm: packageMeta.algorithm,
    cipherSha256: packageMeta.cipherSha256,
    aadDigest: packageMeta.aadDigest,
    aadMeta: packageMeta.aadMeta,
    encryptedAt: application.encryptedAt,
    encryptedAtIst,
    initialServerEpochMs: timeSnap.serverEpochMs,
    serverBaseUrl: normalizedBase,
    fallbackServerUrl: normalizedFallback,
    portalUrl,
    expectedSeal,
    creditsText,
    tamperMessage: TAMPER_EXACT_MESSAGE,
    telegramHandle: TELEGRAM_HANDLE,
    telegramUrl: TELEGRAM_URL,
    keyNotFoundMessage: KEY_NOT_FOUND_MESSAGE,
    keyExpiredMessage: KEY_EXPIRED_MESSAGE,
    firebase: params.firebaseConfig || null,
  }).replace(/</g, '\\u003c');

  const safeEnvelopesJson = JSON.stringify(params.keyEnvelopes || []).replace(/</g, '\\u003c');
  const safePayloadJson = JSON.stringify(layer5Payload).replace(/</g, '\\u003c');
  const safeDisplayName = application.displayName
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const safeFilename = application.originalFilename
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="tv-credits" content="${creditsText}" />
  <meta name="tv-app-id" content="${application.appId}" />
  <title>FreakyRoshh Encryption — ${safeDisplayName}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      min-height: 100vh;
      background:
        radial-gradient(circle at 50% -10%, rgba(16, 185, 129, 0.16) 0%, rgba(6, 182, 212, 0.06) 38%, rgba(5, 6, 9, 0) 70%),
        #050609;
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
      position: relative;
      overflow: hidden;
      width: 100%;
      max-width: 480px;
      background: linear-gradient(180deg, #0E121B 0%, #090B11 100%);
      border: 1px solid #1E2738;
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.04);
    }
    .tv-card::before {
      content: "";
      position: absolute;
      top: 0;
      left: 0;
      right: 0;
      height: 3px;
      background: linear-gradient(90deg, #10B981 0%, #06B6D4 55%, #3B82F6 100%);
    }
    .tv-card-denied {
      border-color: #7F1D1D;
    }
    .tv-card-denied::before {
      background: linear-gradient(90deg, #EF4444 0%, #F97316 100%);
    }
    .tv-card-expired {
      border-color: #92400E;
    }
    .tv-card-expired::before {
      background: linear-gradient(90deg, #F59E0B 0%, #EF4444 100%);
    }
    .tv-brand-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      border-bottom: 1px solid rgba(148, 163, 184, 0.12);
      padding-bottom: 16px;
      margin-bottom: 22px;
    }
    .tv-brand-wrap {
      display: flex;
      align-items: center;
      gap: 9px;
      flex-shrink: 0;
    }
    .tv-brand-icon {
      width: 22px;
      height: 22px;
      flex-shrink: 0;
      color: #10B981;
    }
    .tv-brand {
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: #F8FAFC;
      white-space: nowrap;
    }
    .tv-state {
      font-size: 11px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      color: #34D399;
      line-height: 1.4;
    }
    .tv-state-danger {
      color: #F87171;
    }
    .tv-state-amber {
      color: #FBBF24;
    }
    h1 {
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.02em;
      margin: 0 0 18px;
      color: #F8FAFC;
      word-break: break-word;
    }
    .tv-app-title {
      font-size: 24px;
      margin: 0 0 22px;
      padding-bottom: 18px;
      border-bottom: 1px solid rgba(148, 163, 184, 0.1);
      color: #FFFFFF;
    }
    .tv-alert-banner {
      border-radius: 10px;
      padding: 14px 16px;
      margin-bottom: 16px;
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
      background: #07090E;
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
    .tv-detail-label {
      color: #64748B;
    }
    label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.03em;
      color: #CBD5E1;
      margin-bottom: 8px;
    }
    input[type="password"], input[type="text"], input[type="url"] {
      width: 100%;
      padding: 12px 14px;
      border-radius: 10px;
      border: 1px solid #253044;
      background: #06080D;
      color: #F8FAFC;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 14px;
      margin-bottom: 16px;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    input:focus {
      border-color: #10B981;
      box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.15);
    }
    button, .tv-cta-link {
      display: block;
      width: 100%;
      padding: 12px 16px;
      border: none;
      border-radius: 10px;
      background: linear-gradient(135deg, #10B981 0%, #059669 100%);
      color: #03150E;
      font-weight: 700;
      font-size: 14px;
      letter-spacing: 0.01em;
      cursor: pointer;
      text-align: center;
      text-decoration: none;
      transition: filter 0.15s ease, transform 0.1s ease;
    }
    button:hover, .tv-cta-link:hover { filter: brightness(1.08); }
    button:active { transform: translateY(1px); }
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
      line-height: 1.5;
      display: none;
    }
    .tv-recovery {
      margin-top: 12px;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid #1E293B;
      background: #080B10;
      display: none;
    }
    .tv-recovery-title {
      font-size: 12px;
      font-weight: 600;
      color: #E2E8F0;
      margin: 0 0 6px;
    }
    .tv-recovery-copy {
      font-size: 12px;
      color: #94A3B8;
      line-height: 1.5;
      margin: 0 0 10px;
    }
    .tv-url-row {
      display: flex;
      gap: 8px;
      align-items: stretch;
    }
    .tv-url-row input {
      margin-bottom: 0;
      flex: 1;
      font-size: 12px;
      padding: 8px 10px;
    }
    .tv-url-save {
      width: auto;
      padding: 8px 12px;
      font-size: 12px;
      background: #1E2430;
      color: #E2E8F0;
      white-space: nowrap;
    }
    .tv-url-save:hover { background: #334155; }
    .tv-note {
      margin-top: 16px;
      font-size: 12px;
      color: #64748B;
      line-height: 1.55;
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
  <!-- 1. Locked Key Entry Screen -->
  <div id="tv-unlock-shell" class="tv-shell">
    <div class="tv-card">
      <div class="tv-brand-row">
        <div class="tv-brand-wrap">
          <svg class="tv-brand-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <rect x="9" y="11" width="6" height="5" rx="1"></rect>
            <path d="M10.5 11V9.5a1.5 1.5 0 0 1 3 0V11"></path>
          </svg>
          <span id="tv-credits-brand" class="tv-brand">${creditsText}</span>
        </div>
        <span id="tv-lock-status" class="tv-state">LOCKED</span>
      </div>
      <h1 class="tv-app-title">${safeDisplayName}</h1>
      <form id="tv-unlock-form">
        <label for="tv-access-key">Access Key</label>
        <input id="tv-access-key" type="password" autocomplete="off" placeholder="VIP-ROSH-X-..." required />
        <button id="tv-unlock-btn" type="submit">Verify Key &amp; Unlock</button>
      </form>
      <div id="tv-error-box" class="tv-err" role="alert"></div>
      <div id="tv-recovery-box" class="tv-recovery">
        <p class="tv-recovery-title">Server Connection Options</p>
        <p class="tv-recovery-copy">
          Optionally connect to a public authorization server URL below:
        </p>
        <div class="tv-url-row">
          <input id="tv-custom-server" type="url" aria-label="Authorization Server URL" placeholder="https://your-server-url" />
          <button id="tv-apply-server" type="button" class="tv-url-save">Use URL</button>
        </div>
      </div>
      <p class="tv-note">
        Protected by FreakyRoshh Encryption · Session closes immediately upon expiration or revocation.
      </p>
    </div>
  </div>

  <!-- 2. Key Not Found / Revoked / Exhausted Screen -->
  <div id="tv-denied-shell" class="tv-shell" style="display: none;">
    <div class="tv-card tv-card-denied">
      <div class="tv-brand-row">
        <div class="tv-brand-wrap">
          <svg class="tv-brand-icon" style="color:#EF4444" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <line x1="15" y1="9" x2="9" y2="15"></line>
            <line x1="9" y1="9" x2="15" y2="15"></line>
          </svg>
          <span class="tv-brand">${creditsText}</span>
        </div>
        <span class="tv-state tv-state-danger">ACCESS DENIED · KEY NOT FOUND</span>
      </div>
      <h1>Key Not Found in Database</h1>
      <div id="tv-denied-message" class="tv-alert-banner tv-alert-danger" role="alert">
        ${KEY_NOT_FOUND_MESSAGE}
      </div>
      <div class="tv-detail-box">
        <div><span class="tv-detail-label">Application:</span> ${safeDisplayName}</div>
        <div><span class="tv-detail-label">Status:</span> <span id="tv-denied-detail">Key revoked, deleted, already used, or invalid</span></div>
        <div><span class="tv-detail-label">Checked IST:</span> <span id="tv-denied-ist">${timeSnap.serverIst}</span></div>
        <div><span class="tv-detail-label">Purchase / Support:</span> ${TELEGRAM_HANDLE} (Telegram)</div>
      </div>
      <a class="tv-cta-link" href="${TELEGRAM_URL}" target="_blank" rel="noopener noreferrer">
        Buy Key on Telegram (${TELEGRAM_HANDLE})
      </a>
      <button id="tv-denied-retry" type="button" class="tv-btn-secondary">
        Try Another Access Key
      </button>
      <p class="tv-note">
        Revoked, deleted, and exhausted one-time keys are permanently blocked across all sessions.
      </p>
    </div>
  </div>

  <!-- 3. Time Key Expired Screen -->
  <div id="tv-expired-shell" class="tv-shell" style="display: none;">
    <div class="tv-card tv-card-expired">
      <div class="tv-brand-row">
        <div class="tv-brand-wrap">
          <svg class="tv-brand-icon" style="color:#F59E0B" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <circle cx="12" cy="12" r="3"></circle>
          </svg>
          <span class="tv-brand">${creditsText}</span>
        </div>
        <span class="tv-state tv-state-amber">TIME OVER · IST EXPIRED</span>
      </div>
      <h1>Time Key Expired</h1>
      <div id="tv-expired-message" class="tv-alert-banner tv-alert-amber" role="alert">
        ${KEY_EXPIRED_MESSAGE}
      </div>
      <div class="tv-detail-box">
        <div><span class="tv-detail-label">Application:</span> ${safeDisplayName}</div>
        <div><span class="tv-detail-label">Session Status:</span> TIME KEY EXPIRED</div>
        <div><span class="tv-detail-label">Expired At (IST):</span> <span id="tv-expired-at">--</span></div>
        <div><span class="tv-detail-label">Current IST Clock:</span> <span id="tv-expired-live-ist">${timeSnap.serverIst}</span></div>
        <div><span class="tv-detail-label">Renew On Telegram:</span> ${TELEGRAM_HANDLE}</div>
      </div>
      <a class="tv-cta-link" href="${TELEGRAM_URL}" target="_blank" rel="noopener noreferrer">
        Buy More Time on Telegram (${TELEGRAM_HANDLE})
      </a>
      <button id="tv-expired-retry" type="button" class="tv-btn-secondary">
        Enter New Access Key
      </button>
      <p class="tv-note">
        Your decrypted session was automatically closed when the authoritative IST timer reached 00:00.
      </p>
    </div>
  </div>

  <!-- 4. Unlocked Application Runtime -->
  <div id="tv-runtime-shell" class="tv-runtime">
    <div class="tv-runtime-bar">
      <span>FreakyRoshh Encryption · ${safeDisplayName} · <span id="tv-countdown">--:--</span></span>
      <button id="tv-lock-now" class="tv-runtime-btn" type="button">Lock Session</button>
    </div>
    <iframe id="tv-app-frame" allow="clipboard-read; clipboard-write; fullscreen; autoplay; camera; microphone; geolocation; display-capture; accelerometer; gyroscope; payment"></iframe>
  </div>

  <script id="tv-launcher-config" type="application/json">${configJson}</script>
  <script id="tv-key-envelopes" type="application/json">${safeEnvelopesJson}</script>
  <script id="tv-encrypted-payload" type="application/octet-stream">${safePayloadJson}</script>
  <script>
${BROWSER_CRYPTO_RUNTIME_JS}
    (function () {
      const CONFIG = JSON.parse(document.getElementById('tv-launcher-config').textContent || '{}');
      const ENVELOPES = JSON.parse(document.getElementById('tv-key-envelopes').textContent || '[]');
      const PAYLOAD = JSON.parse(document.getElementById('tv-encrypted-payload').textContent || '""');
      const IST_OFFSET_MS = 19800000;
      const WINDOW_USAGE_PREFIX = '__TV_USAGE__:';

      let customServerUrl = '';
      let serverOffsetMs = 0;
      let activeSessionId = null;
      let activeGrantToken = null;
      let activeCloudKeyId = null;
      let activeCloudUnlockId = null;
      let activeDeviceId = null;
      let cachedDeviceProfile = null;
      let expiresAtMs = 0;
      let pollTimer = null;
      let countdownTimer = null;
      let liveClockTimer = null;
      let activeBlobUrls = [];
      const memoryUsageMap = {};

      function buildDeviceLabel() {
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
        return [os, browser, screenRes, tz].filter(Boolean).join(' · ').slice(0, 150) || 'Protected Client';
      }

      function getSourceOriginLabel() {
        const proto = (window.location && window.location.protocol) || '';
        if (proto === 'content:') return 'Android Content URI';
        if (proto === 'file:') return 'Local HTML File';
        if (proto === 'blob:') return 'Embedded Sandbox';
        return (window.location && window.location.origin && window.location.origin !== 'null')
          ? window.location.origin.slice(0, 110)
          : 'Standalone Launcher';
      }

      async function getDeviceProfile() {
        if (cachedDeviceProfile) return cachedDeviceProfile;
        let tz = '';
        try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch {}
        const rawSig = [
          navigator.userAgent || '',
          navigator.platform || '',
          (window.screen ? window.screen.width + 'x' + window.screen.height : ''),
          String(window.devicePixelRatio || 1),
          tz,
          navigator.language || '',
          String(navigator.hardwareConcurrency || ''),
          String(navigator.maxTouchPoints || '')
        ].join('|');
        const digest = await sha256Hex(rawSig);
        cachedDeviceProfile = {
          deviceId: 'dev_' + digest.slice(0, 16),
          deviceLabel: buildDeviceLabel(),
          userAgent: String(navigator.userAgent || 'Unknown').slice(0, 200),
          sourceOrigin: getSourceOriginLabel(),
        };
        return cachedDeviceProfile;
      }

      function makeUnlockId() {
        const bytes = new Uint8Array(8);
        crypto.getRandomValues(bytes);
        let hex = '';
        for (let i = 0; i < bytes.length; i++) {
          hex += bytes[i].toString(16).padStart(2, '0');
        }
        return 'unl_' + hex;
      }

      function formatIstTimeFromMs(ms) {
        const d = new Date(ms + IST_OFFSET_MS);
        const hh = String(d.getUTCHours()).padStart(2, '0');
        const mm = String(d.getUTCMinutes()).padStart(2, '0');
        const ss = String(d.getUTCSeconds()).padStart(2, '0');
        return hh + ':' + mm + ':' + ss + ' IST';
      }

      function formatIstTimestampFromMs(ms) {
        const d = new Date(ms + IST_OFFSET_MS);
        const y = d.getUTCFullYear();
        const mo = String(d.getUTCMonth() + 1).padStart(2, '0');
        const day = String(d.getUTCDate()).padStart(2, '0');
        return y + '-' + mo + '-' + day + ' ' + formatIstTimeFromMs(ms);
      }

      function updateLiveIstClocks() {
        const nowText = formatIstTimestampFromMs(Date.now() + serverOffsetMs);
        const liveEl = document.getElementById('tv-live-ist');
        if (liveEl) liveEl.textContent = nowText;
        const expEl = document.getElementById('tv-expired-live-ist');
        if (expEl) expEl.textContent = nowText;
        const deniedEl = document.getElementById('tv-denied-ist');
        if (deniedEl) deniedEl.textContent = nowText;
      }
      liveClockTimer = setInterval(updateLiveIstClocks, 1000);

      function destroyWithTamperMessage() {
        clearSessionRuntime();
        if (liveClockTimer) { clearInterval(liveClockTimer); liveClockTimer = null; }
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
        return window.__TVCrypto.sha256HexAsync(str);
      }

      async function verifyEmbeddedIntegrity() {
        const brandEl = document.getElementById('tv-credits-brand');
        const metaCredits = document.querySelector('meta[name="tv-credits"]');
        const metaApp = document.querySelector('meta[name="tv-app-id"]');
        if (!brandEl || brandEl.textContent.trim() !== CONFIG.creditsText) {
          destroyWithTamperMessage();
          return false;
        }
        if (!metaCredits || metaCredits.getAttribute('content') !== CONFIG.creditsText) {
          destroyWithTamperMessage();
          return false;
        }
        if (!metaApp || metaApp.getAttribute('content') !== CONFIG.appId) {
          destroyWithTamperMessage();
          return false;
        }
        const canonical = [
          brandEl.textContent.trim(),
          CONFIG.appId,
          CONFIG.displayName,
          CONFIG.algorithm,
          CONFIG.cipherSha256,
          CONFIG.aadDigest,
          PAYLOAD
        ].join('|');
        const computed = await sha256Hex(canonical);
        if (computed !== CONFIG.expectedSeal) {
          destroyWithTamperMessage();
          return false;
        }
        return true;
      }

      function clearSessionRuntime() {
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
        activeSessionId = null;
        activeGrantToken = null;
        activeCloudKeyId = null;
        activeCloudUnlockId = null;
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

      function lockToUnlockForm(reason) {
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

      function showDeniedScreen(message, detailText) {
        clearSessionRuntime();
        hideAllShells();
        const msgEl = document.getElementById('tv-denied-message');
        if (msgEl) msgEl.textContent = message || CONFIG.keyNotFoundMessage;
        const detEl = document.getElementById('tv-denied-detail');
        if (detEl) detEl.textContent = detailText || 'Key revoked, deleted, exhausted, or missing from database';
        updateLiveIstClocks();
        document.getElementById('tv-denied-shell').style.display = 'flex';
      }

      function showExpiredScreen(expiredMsOrIso, customMessage) {
        const expMs = typeof expiredMsOrIso === 'number'
          ? expiredMsOrIso
          : (expiredMsOrIso ? Date.parse(expiredMsOrIso) : expiresAtMs || (Date.now() + serverOffsetMs));
        clearSessionRuntime();
        hideAllShells();
        const msgEl = document.getElementById('tv-expired-message');
        if (msgEl) msgEl.textContent = customMessage || CONFIG.keyExpiredMessage;
        const expAtEl = document.getElementById('tv-expired-at');
        if (expAtEl) {
          expAtEl.textContent = Number.isFinite(expMs) && expMs > 0
            ? formatIstTimestampFromMs(expMs)
            : formatIstTimestampFromMs(Date.now() + serverOffsetMs);
        }
        updateLiveIstClocks();
        document.getElementById('tv-expired-shell').style.display = 'flex';
      }

      document.getElementById('tv-denied-retry').addEventListener('click', function () {
        lockToUnlockForm('');
      });

      document.getElementById('tv-expired-retry').addEventListener('click', function () {
        lockToUnlockForm('');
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

      function isHttpOrigin() {
        return Boolean(
          window.location.origin &&
          window.location.origin !== 'null' &&
          window.location.origin.startsWith('http')
        );
      }

      function trimTrailingSlash(u) {
        let out = String(u || '').trim();
        while (out.endsWith('/')) out = out.slice(0, -1);
        return out;
      }

      function isSafeHttpUrl(u) {
        const lower = String(u || '').trim().toLowerCase();
        return lower.startsWith('https://') || lower.startsWith('http://');
      }

      function isPreviewProxyHost(urlStr) {
        const lower = String(urlStr || '').toLowerCase();
        return lower.includes('ais-dev-') || lower.includes('ais-pre-');
      }

      function resolveCandidateBases() {
        const list = [];
        if (customServerUrl) list.push(trimTrailingSlash(customServerUrl));
        if (isHttpOrigin()) list.push(trimTrailingSlash(window.location.origin));
        if (CONFIG.serverBaseUrl) list.push(trimTrailingSlash(CONFIG.serverBaseUrl));
        if (CONFIG.fallbackServerUrl) list.push(trimTrailingSlash(CONFIG.fallbackServerUrl));
        return Array.from(new Set(list.filter(Boolean)));
      }

      function parentRpc(action, payload) {
        return new Promise(function (resolve, reject) {
          if (!window.parent || window.parent === window) {
            reject(new Error('NO_PARENT'));
            return;
          }
          const reqId = 'tvrpc_' + Math.random().toString(36).slice(2) + Date.now().toString(36);
          const timer = setTimeout(function () {
            window.removeEventListener('message', onMsg);
            reject(new Error('PARENT_TIMEOUT'));
          }, 12000);

          function onMsg(ev) {
            const msg = ev.data;
            if (!msg || msg.source !== 'tv-host' || msg.requestId !== reqId) return;
            clearTimeout(timer);
            window.removeEventListener('message', onMsg);
            if (msg.networkError) {
              reject(new Error(msg.error || 'NETWORK_ERROR'));
              return;
            }
            resolve({ ok: Boolean(msg.ok), status: msg.status || 200, data: msg.data });
          }

          window.addEventListener('message', onMsg);
          window.parent.postMessage({
            source: 'tv-launcher',
            requestId: reqId,
            action: action,
            payload: payload
          }, '*');
        });
      }

      async function fetchJsonWithTimeout(url, body, timeoutMs) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeoutMs || 10000);
        try {
          const res = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: ctrl.signal
          });
          const text = await res.text();
          let data;
          try {
            data = JSON.parse(text);
          } catch {
            throw new Error('AUTH_PROXY_HTML_RESPONSE');
          }
          return { ok: res.ok, status: res.status, data: data };
        } finally {
          clearTimeout(timer);
        }
      }

      async function callLauncherApi(endpoint, actionName, body) {
        const embedded = Boolean(window.parent && window.parent !== window);
        if (embedded && !isHttpOrigin()) {
          try {
            return await parentRpc(actionName, body);
          } catch {}
        }

        const bases = resolveCandidateBases();
        const reqTimeout = !isHttpOrigin() ? 3000 : 10000;
        let lastErr = null;
        for (const base of bases) {
          if (!isHttpOrigin() && !customServerUrl && isPreviewProxyHost(base)) {
            continue;
          }
          try {
            return await fetchJsonWithTimeout(base + endpoint, body, reqTimeout);
          } catch (err) {
            lastErr = err;
          }
        }

        if (embedded) {
          return await parentRpc(actionName, body);
        }
        throw lastErr || new Error('NETWORK_UNREACHABLE');
      }

      function readWindowNameUsageMap() {
        try {
          if (typeof window.name === 'string' && window.name.indexOf(WINDOW_USAGE_PREFIX) === 0) {
            const parsed = JSON.parse(window.name.slice(WINDOW_USAGE_PREFIX.length));
            if (parsed && typeof parsed === 'object') return parsed;
          }
        } catch {}
        return {};
      }

      function readLocalDeviceState(keyId) {
        let state = { count: 0, firstUnlockedAtMs: 0, expiresAtMs: 0 };
        const mergeState = function (raw) {
          if (typeof raw === 'number' && Number.isFinite(raw)) {
            state.count = Math.max(state.count, raw);
            return;
          }
          if (raw && typeof raw === 'object') {
            if (typeof raw.count === 'number' && raw.count > state.count) state.count = raw.count;
            if (typeof raw.firstUnlockedAtMs === 'number' && raw.firstUnlockedAtMs > 0) {
              state.firstUnlockedAtMs = state.firstUnlockedAtMs > 0
                ? Math.min(state.firstUnlockedAtMs, raw.firstUnlockedAtMs)
                : raw.firstUnlockedAtMs;
            }
            if (typeof raw.expiresAtMs === 'number' && raw.expiresAtMs > 0) {
              state.expiresAtMs = state.expiresAtMs > 0
                ? Math.min(state.expiresAtMs, raw.expiresAtMs)
                : raw.expiresAtMs;
            }
          }
        };

        mergeState(memoryUsageMap[keyId]);
        const winMap = readWindowNameUsageMap();
        mergeState(winMap[keyId]);

        const parseStored = function (str) {
          if (!str) return null;
          if (/^\d+$/.test(str.trim())) return parseInt(str.trim(), 10) || 0;
          try { return JSON.parse(str); } catch { return null; }
        };
        try { mergeState(parseStored(window.sessionStorage.getItem('tv_usage_' + keyId))); } catch {}
        try { mergeState(parseStored(window.localStorage.getItem('tv_usage_' + keyId))); } catch {}
        return state;
      }

      function writeLocalDeviceState(keyId, nextState) {
        const clean = {
          count: Math.max(0, Number(nextState.count) || 0),
          firstUnlockedAtMs: Number(nextState.firstUnlockedAtMs) || 0,
          expiresAtMs: Number(nextState.expiresAtMs) || 0,
        };
        memoryUsageMap[keyId] = clean;
        const serialized = JSON.stringify(clean);
        try {
          const winMap = readWindowNameUsageMap();
          winMap[keyId] = clean;
          window.name = WINDOW_USAGE_PREFIX + JSON.stringify(winMap);
        } catch {}
        try {
          window.sessionStorage.setItem('tv_usage_' + keyId, serialized);
        } catch {}
        try {
          window.localStorage.setItem('tv_usage_' + keyId, serialized);
        } catch {}
      }

      function parseFirestoreInt(fieldObj) {
        if (!fieldObj || fieldObj.integerValue === undefined) return 0;
        return parseInt(String(fieldObj.integerValue), 10) || 0;
      }

      async function fetchFirestoreKeyDoc(keyId) {
        const fb = CONFIG.firebase;
        if (!fb || !fb.projectId || !fb.databaseId || !fb.apiKey) {
          return { available: false };
        }
        const url =
          'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(fb.projectId) +
          '/databases/' + encodeURIComponent(fb.databaseId) +
          '/documents/key_status/' + encodeURIComponent(keyId) +
          '?key=' + encodeURIComponent(fb.apiKey);

        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        try {
          const res = await fetch(url, { method: 'GET', cache: 'no-store', signal: ctrl.signal });
          const dateHdr = res.headers.get('date');
          if (dateHdr) {
            const parsedDate = Date.parse(dateHdr);
            if (!Number.isNaN(parsedDate)) {
              serverOffsetMs = parsedDate - Date.now();
              updateLiveIstClocks();
            }
          }
          if (res.status === 404) {
            return { available: true, exists: false };
          }
          if (!res.ok) {
            throw new Error('FIRESTORE_HTTP_' + res.status);
          }
          const json = await res.json();
          const f = json.fields || {};
          const usagePolicy = f.usagePolicy && f.usagePolicy.stringValue ? f.usagePolicy.stringValue : 'one_time';
          const maxSessions = parseFirestoreInt(f.maxSessions) || 1;
          const hasMaxUsers = Boolean(f.maxUsers && f.maxUsers.integerValue !== undefined);
          const hasMaxUsesPerDev = Boolean(f.maxUsesPerDevice && f.maxUsesPerDevice.integerValue !== undefined);
          const hasBoundCount = Boolean(f.boundDevicesCount && f.boundDevicesCount.integerValue !== undefined);
          const maxUsers = hasMaxUsers ? Math.max(1, parseFirestoreInt(f.maxUsers)) : (usagePolicy === 'one_time' ? 1 : maxSessions);
          const maxUsesPerDevice = hasMaxUsesPerDev ? Math.max(0, parseFirestoreInt(f.maxUsesPerDevice)) : (usagePolicy === 'one_time' ? 1 : 0);
          const boundDevicesCount = hasBoundCount ? Math.max(0, parseFirestoreInt(f.boundDevicesCount)) : 0;
          const activatesAtMs = parseFirestoreInt(f.activatesAtMs);
          const expiresAtMs = parseFirestoreInt(f.expiresAtMs);
          const timingMode = f.timingMode && f.timingMode.stringValue ? f.timingMode.stringValue : 'fixed_window';
          const rawDurationMs = parseFirestoreInt(f.durationMs);
          const durationMs = rawDurationMs >= 60000
            ? rawDurationMs
            : Math.max(60000, expiresAtMs - activatesAtMs);
          return {
            available: true,
            exists: true,
            name: json.name,
            updateTime: json.updateTime,
            data: {
              keyId: f.keyId && f.keyId.stringValue ? f.keyId.stringValue : keyId,
              appId: f.appId && f.appId.stringValue ? f.appId.stringValue : '',
              ownerUid: f.ownerUid && f.ownerUid.stringValue ? f.ownerUid.stringValue : '',
              usagePolicy: usagePolicy,
              timingMode: timingMode,
              durationMs: durationMs,
              maxSessions: maxSessions,
              maxUsers: maxUsers,
              maxUsesPerDevice: maxUsesPerDevice,
              boundDevicesCount: boundDevicesCount,
              usageCount: parseFirestoreInt(f.usageCount),
              status: f.status && f.status.stringValue ? f.status.stringValue : 'active',
              activatesAtMs: activatesAtMs,
              expiresAtMs: expiresAtMs,
              lastDeviceId: f.lastDeviceId && f.lastDeviceId.stringValue ? f.lastDeviceId.stringValue : '',
            },
          };
        } finally {
          clearTimeout(timer);
        }
      }

      async function fetchFirestoreKeyDevice(keyId, deviceId) {
        const fb = CONFIG.firebase;
        if (!fb || !fb.projectId || !fb.databaseId || !fb.apiKey || !keyId || !deviceId) {
          return { available: false, exists: false };
        }
        const bindingId = keyId + '__' + deviceId;
        const url =
          'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(fb.projectId) +
          '/databases/' + encodeURIComponent(fb.databaseId) +
          '/documents/key_devices/' + encodeURIComponent(bindingId) +
          '?key=' + encodeURIComponent(fb.apiKey);

        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        try {
          const res = await fetch(url, { method: 'GET', cache: 'no-store', signal: ctrl.signal });
          if (res.status === 404) {
            return { available: true, exists: false, bindingId: bindingId };
          }
          if (!res.ok) {
            return { available: false, exists: false, bindingId: bindingId };
          }
          const json = await res.json();
          const f = json.fields || {};
          return {
            available: true,
            exists: true,
            bindingId: bindingId,
            updateTime: json.updateTime,
            data: {
              bindingId: f.bindingId && f.bindingId.stringValue ? f.bindingId.stringValue : bindingId,
              keyId: f.keyId && f.keyId.stringValue ? f.keyId.stringValue : keyId,
              appId: f.appId && f.appId.stringValue ? f.appId.stringValue : '',
              ownerUid: f.ownerUid && f.ownerUid.stringValue ? f.ownerUid.stringValue : '',
              deviceId: f.deviceId && f.deviceId.stringValue ? f.deviceId.stringValue : deviceId,
              usageCount: parseFirestoreInt(f.usageCount),
              maxUsesPerDevice: parseFirestoreInt(f.maxUsesPerDevice),
              firstUnlockedAtMs: parseFirestoreInt(f.firstUnlockedAtMs),
              lastUnlockedAtMs: parseFirestoreInt(f.lastUnlockedAtMs),
              expiresAtMs: parseFirestoreInt(f.expiresAtMs),
            },
          };
        } catch {
          return { available: false, exists: false, bindingId: bindingId };
        } finally {
          clearTimeout(timer);
        }
      }

      async function fetchFirestoreKeyEnvelope(appId, accessKey) {
        const fb = CONFIG.firebase;
        if (!fb || !fb.projectId || !fb.databaseId || !fb.apiKey) {
          return { available: false };
        }
        const trimmedKey = String(accessKey || '').trim();
        if (!trimmedKey) {
          return { available: true, exists: false };
        }
        const lookupDigest = await sha256Hex('TV-KEY-LOOKUP:' + appId + ':' + trimmedKey);
        const lookupId = 'env_' + lookupDigest.slice(0, 32);
        const url =
          'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(fb.projectId) +
          '/databases/' + encodeURIComponent(fb.databaseId) +
          '/documents/key_envelopes/' + encodeURIComponent(lookupId) +
          '?key=' + encodeURIComponent(fb.apiKey);

        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        try {
          const res = await fetch(url, { method: 'GET', cache: 'no-store', signal: ctrl.signal });
          const dateHdr = res.headers.get('date');
          if (dateHdr) {
            const parsedDate = Date.parse(dateHdr);
            if (!Number.isNaN(parsedDate)) {
              serverOffsetMs = parsedDate - Date.now();
              updateLiveIstClocks();
            }
          }
          if (res.status === 404) {
            return { available: true, exists: false };
          }
          if (!res.ok) {
            return { available: false };
          }
          const json = await res.json();
          const f = json.fields || {};
          const docAppId = f.appId && f.appId.stringValue ? f.appId.stringValue : '';
          if (docAppId !== appId) {
            return { available: true, exists: false };
          }
          const envelope = {
            keyId: f.keyId && f.keyId.stringValue ? f.keyId.stringValue : '',
            lookupId: f.lookupId && f.lookupId.stringValue ? f.lookupId.stringValue : lookupId,
            saltHex: f.saltHex && f.saltHex.stringValue ? f.saltHex.stringValue : '',
            iterations: parseFirestoreInt(f.iterations) || 5000,
            ivBase64: f.ivBase64 && f.ivBase64.stringValue ? f.ivBase64.stringValue : '',
            authTagBase64: f.authTagBase64 && f.authTagBase64.stringValue ? f.authTagBase64.stringValue : '',
            ciphertextBase64: f.ciphertextBase64 && f.ciphertextBase64.stringValue ? f.ciphertextBase64.stringValue : '',
            sync: true,
          };
          if (!envelope.keyId || !envelope.saltHex || !envelope.ivBase64 || !envelope.authTagBase64 || !envelope.ciphertextBase64) {
            return { available: true, exists: false };
          }
          return { available: true, exists: true, envelope: envelope };
        } catch {
          return { available: false };
        } finally {
          clearTimeout(timer);
        }
      }

      async function fetchFirestoreRevokedDevice(appId, deviceId) {
        const fb = CONFIG.firebase;
        if (!fb || !fb.projectId || !fb.databaseId || !fb.apiKey || !deviceId) {
          return { available: false, revoked: false };
        }
        const banId = appId + '__' + deviceId;
        const url =
          'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(fb.projectId) +
          '/databases/' + encodeURIComponent(fb.databaseId) +
          '/documents/revoked_devices/' + encodeURIComponent(banId) +
          '?key=' + encodeURIComponent(fb.apiKey);

        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 4500);
        try {
          const res = await fetch(url, { method: 'GET', cache: 'no-store', signal: ctrl.signal });
          if (res.status === 404) return { available: true, revoked: false };
          if (!res.ok) return { available: false, revoked: false };
          return { available: true, revoked: true };
        } catch {
          return { available: false, revoked: false };
        } finally {
          clearTimeout(timer);
        }
      }

      async function fetchFirestoreUnlockDoc(unlockId) {
        const fb = CONFIG.firebase;
        if (!fb || !fb.projectId || !fb.databaseId || !fb.apiKey || !unlockId) {
          return { available: false };
        }
        const url =
          'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(fb.projectId) +
          '/databases/' + encodeURIComponent(fb.databaseId) +
          '/documents/key_unlocks/' + encodeURIComponent(unlockId) +
          '?key=' + encodeURIComponent(fb.apiKey);

        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 4500);
        try {
          const res = await fetch(url, { method: 'GET', cache: 'no-store', signal: ctrl.signal });
          if (res.status === 404) return { available: true, exists: false };
          if (!res.ok) return { available: false };
          const json = await res.json();
          const f = json.fields || {};
          return {
            available: true,
            exists: true,
            status: f.status && f.status.stringValue ? f.status.stringValue : 'active',
          };
        } catch {
          return { available: false };
        } finally {
          clearTimeout(timer);
        }
      }

      async function claimFirestoreKeyUsage(keyId, docState, deviceProfile, unlockId, existingBinding, effectiveMode, effectiveDurationMs) {
        const fb = CONFIG.firebase;
        const commitUrl =
          'https://firestore.googleapis.com/v1/projects/' + encodeURIComponent(fb.projectId) +
          '/databases/' + encodeURIComponent(fb.databaseId) +
          '/documents:commit?key=' + encodeURIComponent(fb.apiKey);

        const isAlreadyBound = Boolean(existingBinding && existingBinding.exists);
        const nextUsage = docState.data.usageCount + 1;
        const nextBoundCount = isAlreadyBound
          ? docState.data.boundDevicesCount
          : docState.data.boundDevicesCount + 1;
        const nextDeviceUsage = isAlreadyBound ? existingBinding.data.usageCount + 1 : 1;
        const nextStatus =
          docState.data.maxUsers === 1 &&
          docState.data.maxUsesPerDevice > 0 &&
          nextDeviceUsage >= docState.data.maxUsesPerDevice
            ? 'exhausted'
            : 'active';
        const bindingId = keyId + '__' + deviceProfile.deviceId;
        const docPath =
          'projects/' + fb.projectId +
          '/databases/' + fb.databaseId +
          '/documents/key_status/' + keyId;
        const devicePath =
          'projects/' + fb.projectId +
          '/databases/' + fb.databaseId +
          '/documents/key_devices/' + bindingId;
        const unlockPath =
          'projects/' + fb.projectId +
          '/databases/' + fb.databaseId +
          '/documents/key_unlocks/' + unlockId;
        const unlockedAtMs = Math.max(1, Math.round(Date.now() + serverOffsetMs));
        const durationToAdd = Math.max(60000, effectiveDurationMs || docState.data.durationMs || 60000);
        const deviceExpiresAtMs = effectiveMode === 'on_first_use'
          ? (isAlreadyBound
              ? (existingBinding.data.expiresAtMs > 0
                  ? existingBinding.data.expiresAtMs
                  : (existingBinding.data.firstUnlockedAtMs + durationToAdd))
              : (unlockedAtMs + durationToAdd))
          : docState.data.expiresAtMs;
        const storedFirstUnlockedAtMs = isAlreadyBound ? existingBinding.data.firstUnlockedAtMs : unlockedAtMs;

        const deviceWrite = isAlreadyBound
          ? {
              update: {
                name: devicePath,
                fields: {
                  bindingId: { stringValue: bindingId },
                  keyId: { stringValue: docState.data.keyId },
                  appId: { stringValue: docState.data.appId },
                  ownerUid: { stringValue: docState.data.ownerUid },
                  deviceId: { stringValue: deviceProfile.deviceId },
                  deviceLabel: { stringValue: deviceProfile.deviceLabel },
                  sourceOrigin: { stringValue: deviceProfile.sourceOrigin },
                  usageCount: { integerValue: String(nextDeviceUsage) },
                  maxUsesPerDevice: { integerValue: String(existingBinding.data.maxUsesPerDevice) },
                  firstUnlockedAtMs: { integerValue: String(existingBinding.data.firstUnlockedAtMs) },
                  lastUnlockedAtMs: { integerValue: String(unlockedAtMs) },
                  ...(existingBinding.data.expiresAtMs > 0 ? { expiresAtMs: { integerValue: String(existingBinding.data.expiresAtMs) } } : {}),
                },
              },
              updateMask: {
                fieldPaths: ['usageCount', 'deviceLabel', 'sourceOrigin', 'lastUnlockedAtMs'],
              },
              updateTransforms: [
                {
                  fieldPath: 'updatedAt',
                  setToServerValue: 'REQUEST_TIME',
                },
              ],
              currentDocument: {
                updateTime: existingBinding.updateTime,
              },
            }
          : {
              update: {
                name: devicePath,
                fields: {
                  bindingId: { stringValue: bindingId },
                  keyId: { stringValue: docState.data.keyId },
                  appId: { stringValue: docState.data.appId },
                  ownerUid: { stringValue: docState.data.ownerUid },
                  deviceId: { stringValue: deviceProfile.deviceId },
                  deviceLabel: { stringValue: deviceProfile.deviceLabel },
                  sourceOrigin: { stringValue: deviceProfile.sourceOrigin },
                  usageCount: { integerValue: '1' },
                  maxUsesPerDevice: { integerValue: String(docState.data.maxUsesPerDevice) },
                  firstUnlockedAtMs: { integerValue: String(unlockedAtMs) },
                  lastUnlockedAtMs: { integerValue: String(unlockedAtMs) },
                  expiresAtMs: { integerValue: String(deviceExpiresAtMs) },
                },
              },
              updateTransforms: [
                {
                  fieldPath: 'updatedAt',
                  setToServerValue: 'REQUEST_TIME',
                },
              ],
              currentDocument: {
                exists: false,
              },
            };

        const payload = {
          writes: [
            {
              update: {
                name: docPath,
                fields: {
                  keyId: { stringValue: docState.data.keyId },
                  appId: { stringValue: docState.data.appId },
                  ownerUid: { stringValue: docState.data.ownerUid },
                  usagePolicy: { stringValue: docState.data.usagePolicy },
                  maxSessions: { integerValue: String(docState.data.maxSessions) },
                  maxUsers: { integerValue: String(docState.data.maxUsers) },
                  maxUsesPerDevice: { integerValue: String(docState.data.maxUsesPerDevice) },
                  boundDevicesCount: { integerValue: String(nextBoundCount) },
                  lastDeviceId: { stringValue: deviceProfile.deviceId },
                  usageCount: { integerValue: String(nextUsage) },
                  status: { stringValue: nextStatus },
                  activatesAtMs: { integerValue: String(docState.data.activatesAtMs) },
                  expiresAtMs: { integerValue: String(docState.data.expiresAtMs) },
                },
              },
              updateMask: {
                fieldPaths: ['usageCount', 'boundDevicesCount', 'lastDeviceId', 'status'],
              },
              updateTransforms: [
                {
                  fieldPath: 'updatedAt',
                  setToServerValue: 'REQUEST_TIME',
                },
              ],
              currentDocument: {
                updateTime: docState.updateTime,
              },
            },
            deviceWrite,
            {
              update: {
                name: unlockPath,
                fields: {
                  unlockId: { stringValue: unlockId },
                  keyId: { stringValue: docState.data.keyId },
                  appId: { stringValue: docState.data.appId },
                  ownerUid: { stringValue: docState.data.ownerUid },
                  deviceId: { stringValue: deviceProfile.deviceId },
                  deviceLabel: { stringValue: deviceProfile.deviceLabel },
                  userAgent: { stringValue: deviceProfile.userAgent },
                  sourceOrigin: { stringValue: deviceProfile.sourceOrigin },
                  status: { stringValue: 'active' },
                  unlockedAtMs: { integerValue: String(unlockedAtMs) },
                  expiresAtMs: { integerValue: String(deviceExpiresAtMs) },
                  usageNumber: { integerValue: String(nextUsage) },
                },
              },
              updateTransforms: [
                {
                  fieldPath: 'updatedAt',
                  setToServerValue: 'REQUEST_TIME',
                },
              ],
              currentDocument: {
                exists: false,
              },
            },
          ],
        };

        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        try {
          const res = await fetch(commitUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
            signal: ctrl.signal,
          });
          if (!res.ok) {
            return { claimed: false, status: res.status };
          }
          try {
            const commitJson = await res.json();
            if (commitJson && commitJson.commitTime) {
              const ct = Date.parse(commitJson.commitTime);
              if (!Number.isNaN(ct)) {
                serverOffsetMs = ct - Date.now();
                updateLiveIstClocks();
              }
            }
          } catch {}
          return {
            claimed: true,
            nextUsage: nextUsage,
            nextDeviceUsage: nextDeviceUsage,
            nextBoundCount: nextBoundCount,
            nextStatus: nextStatus,
            unlockId: unlockId,
            firstUnlockedAtMs: storedFirstUnlockedAtMs,
            expiresAtMs: deviceExpiresAtMs,
          };
        } finally {
          clearTimeout(timer);
        }
      }

      async function tryDirectOfflineUnlock(accessKey) {
        const trimmedKey = String(accessKey || '').trim();
        let res = await window.__TVCrypto.unlockOfflineEnvelopes(
          trimmedKey,
          ENVELOPES,
          CONFIG.appId,
          PAYLOAD,
          CONFIG.aadMeta
        );
        let remoteChecked = false;
        let remoteUnavailable = false;
        if ((!res || !res.matched) && CONFIG.firebase && CONFIG.firebase.projectId && CONFIG.firebase.apiKey) {
          remoteChecked = true;
          const remoteEnv = await fetchFirestoreKeyEnvelope(CONFIG.appId, trimmedKey);
          if (!remoteEnv.available) {
            remoteUnavailable = true;
          } else if (remoteEnv.exists && remoteEnv.envelope) {
            res = await window.__TVCrypto.unlockOfflineEnvelopes(
              trimmedKey,
              [remoteEnv.envelope],
              CONFIG.appId,
              PAYLOAD,
              CONFIG.aadMeta
            );
          }
        }
        if (!res || !res.matched) {
          if (remoteChecked && remoteUnavailable) {
            return {
              ok: false,
              errorType: 'network',
              reason: 'Unable to check newly generated keys against the database. Verify your internet connection and try again.'
            };
          }
          return {
            ok: false,
            errorType: 'not_found',
            reason: CONFIG.keyNotFoundMessage,
            detail: (res && res.noEnvelopes && !remoteChecked)
              ? 'No active keys are embedded in this launcher file.'
              : 'Key not found, revoked, deleted, or belongs to a different application.'
          };
        }

        const grant = res.grant;
        const device = await getDeviceProfile();
        activeDeviceId = device.deviceId;
        const syncedNow = Date.now() + serverOffsetMs;
        let cloudVerified = false;

        // Real-time Firestore DB check (works from content:// & file:// without cookies)
        if (CONFIG.firebase && CONFIG.firebase.projectId && CONFIG.firebase.apiKey) {
          const deviceCheck = await fetchFirestoreRevokedDevice(CONFIG.appId, device.deviceId);
          if (deviceCheck.revoked) {
            return {
              ok: false,
              errorType: 'not_found',
              reason: CONFIG.keyNotFoundMessage,
              detail: 'This device has been revoked by administrator.'
            };
          }

          let doc = null;
          let existingBinding = { available: false, exists: false };
          try {
            const pair = await Promise.all([
              fetchFirestoreKeyDoc(grant.id),
              fetchFirestoreKeyDevice(grant.id, device.deviceId),
            ]);
            doc = pair[0];
            existingBinding = pair[1];
          } catch (netErr) {
            if (grant.sync) {
              return {
                ok: false,
                errorType: 'network',
                reason: 'Unable to verify key against database. Check your internet connection and try again.'
              };
            }
          }

          if (doc && doc.available) {
            if (!doc.exists) {
              if (grant.sync) {
                return {
                  ok: false,
                  errorType: 'not_found',
                  reason: CONFIG.keyNotFoundMessage,
                  detail: 'Key was deleted from the database.'
                };
              }
            } else {
              cloudVerified = true;
              const resolveTimingForDoc = function (d) {
                const effectiveMode =
                  (d && (d.timingMode === 'on_first_use' || d.timingMode === 'fixed_window'))
                    ? d.timingMode
                    : (grant && (grant.mod === 'on_first_use' || grant.mod === 'fixed_window') ? grant.mod : 'fixed_window');
                const effectiveDurationMs =
                  d && typeof d.durationMs === 'number' && d.durationMs >= 60000
                    ? d.durationMs
                    : (grant && typeof grant.dur === 'number' && grant.dur >= 60000
                        ? grant.dur
                        : Math.max(60000, ((d && d.expiresAtMs) || 0) - ((d && d.activatesAtMs) || 0)));
                return { effectiveMode, effectiveDurationMs };
              };

              const checkConstraints = function (d, devBind) {
                const nowCheck = Date.now() + serverOffsetMs;
                const { effectiveMode, effectiveDurationMs } = resolveTimingForDoc(d);
                if (d.status === 'revoked') {
                  return {
                    ok: false,
                    errorType: 'not_found',
                    reason: CONFIG.keyNotFoundMessage,
                    detail: 'Key was revoked by administrator.'
                  };
                }
                if (effectiveMode === 'fixed_window') {
                  if (d.status === 'expired' || nowCheck >= d.expiresAtMs) {
                    return {
                      ok: false,
                      errorType: 'expired',
                      expiresAtMs: d.expiresAtMs,
                      reason: CONFIG.keyExpiredMessage
                    };
                  }
                } else {
                  if (d.status === 'expired') {
                    return {
                      ok: false,
                      errorType: 'expired',
                      expiresAtMs: d.expiresAtMs,
                      reason: CONFIG.keyExpiredMessage
                    };
                  }
                  if (devBind && devBind.exists) {
                    const devExpMs = devBind.data.expiresAtMs > 0
                      ? devBind.data.expiresAtMs
                      : (devBind.data.firstUnlockedAtMs + effectiveDurationMs);
                    if (nowCheck >= devExpMs) {
                      return {
                        ok: false,
                        errorType: 'expired',
                        expiresAtMs: devExpMs,
                        reason: CONFIG.keyExpiredMessage
                      };
                    }
                  }
                }
                if (nowCheck < d.activatesAtMs) {
                  return {
                    ok: false,
                    errorType: 'scheduled',
                    reason: 'Key is scheduled and activates at ' + formatIstTimestampFromMs(d.activatesAtMs) + '.'
                  };
                }
                if (d.status === 'exhausted') {
                  return {
                    ok: false,
                    errorType: 'not_found',
                    reason: CONFIG.keyNotFoundMessage,
                    detail: 'All user slots and per-device limits for this key have been consumed.'
                  };
                }
                if (devBind && devBind.exists) {
                  const devLimit = d.maxUsesPerDevice;
                  if (devLimit > 0 && devBind.data.usageCount >= devLimit) {
                    return {
                      ok: false,
                      errorType: 'not_found',
                      reason: CONFIG.keyNotFoundMessage,
                      detail: 'This device has reached its maximum usage limit (' + devBind.data.usageCount + '/' + devLimit + ' uses).'
                    };
                  }
                } else if (d.boundDevicesCount >= d.maxUsers) {
                  return {
                    ok: false,
                    errorType: 'not_found',
                    reason: CONFIG.keyNotFoundMessage,
                    detail: 'User limit reached: all ' + d.maxUsers + ' device slots are already bound to other users.'
                  };
                }
                return null;
              };

              let currentDoc = doc;
              let currentBinding = existingBinding;
              const initialDeny = checkConstraints(currentDoc.data, currentBinding);
              if (initialDeny) return initialDeny;

              let timingInfo = resolveTimingForDoc(currentDoc.data);
              let unlockId = makeUnlockId();
              let claimRes = await claimFirestoreKeyUsage(
                grant.id,
                currentDoc,
                device,
                unlockId,
                currentBinding,
                timingInfo.effectiveMode,
                timingInfo.effectiveDurationMs
              );

              // Retry briefly if another user bound or updated the key concurrently (409 / 412 contention)
              for (let attempt = 0; !claimRes.claimed && (claimRes.status === 409 || claimRes.status === 412) && attempt < 2; attempt++) {
                try {
                  const refreshed = await Promise.all([
                    fetchFirestoreKeyDoc(grant.id),
                    fetchFirestoreKeyDevice(grant.id, device.deviceId),
                  ]);
                  currentDoc = refreshed[0];
                  currentBinding = refreshed[1];
                  if (!currentDoc.exists) break;
                  const retryDeny = checkConstraints(currentDoc.data, currentBinding);
                  if (retryDeny) return retryDeny;
                  timingInfo = resolveTimingForDoc(currentDoc.data);
                  unlockId = makeUnlockId();
                  claimRes = await claimFirestoreKeyUsage(
                    grant.id,
                    currentDoc,
                    device,
                    unlockId,
                    currentBinding,
                    timingInfo.effectiveMode,
                    timingInfo.effectiveDurationMs
                  );
                } catch {
                  break;
                }
              }

              if (!claimRes.claimed) {
                try {
                  const recheckDev = await fetchFirestoreRevokedDevice(CONFIG.appId, device.deviceId);
                  if (recheckDev.revoked) {
                    return {
                      ok: false,
                      errorType: 'not_found',
                      reason: CONFIG.keyNotFoundMessage,
                      detail: 'This device has been revoked by administrator.'
                    };
                  }
                  const recheckPair = await Promise.all([
                    fetchFirestoreKeyDoc(grant.id),
                    fetchFirestoreKeyDevice(grant.id, device.deviceId),
                  ]);
                  const recheck = recheckPair[0];
                  const recheckBind = recheckPair[1];
                  if (!recheck.exists) {
                    return {
                      ok: false,
                      errorType: 'not_found',
                      reason: CONFIG.keyNotFoundMessage,
                      detail: 'Key was deleted from database.'
                    };
                  }
                  const finalDeny = checkConstraints(recheck.data, recheckBind);
                  if (finalDeny) return finalDeny;
                } catch {}
                return {
                  ok: false,
                  errorType: 'not_found',
                  reason: CONFIG.keyNotFoundMessage,
                  detail: 'Database authorization rejected for this key.'
                };
              }

              const finalExpiresAtMs = claimRes.expiresAtMs || currentDoc.data.expiresAtMs;
              writeLocalDeviceState(grant.id, {
                count: claimRes.nextDeviceUsage,
                firstUnlockedAtMs: claimRes.firstUnlockedAtMs || syncedNow,
                expiresAtMs: finalExpiresAtMs,
              });
              return {
                ok: true,
                expiresAtMs: finalExpiresAtMs,
                cloudKeyId: grant.id,
                cloudUnlockId: unlockId,
                deviceId: device.deviceId,
                bundle: res.bundle
              };
            }
          }
        }

        const grantMode =
          grant.mod === 'on_first_use' || grant.mod === 'fixed_window'
            ? grant.mod
            : 'fixed_window';
        const grantDurationMs =
          typeof grant.dur === 'number' && grant.dur >= 60000
            ? grant.dur
            : Math.max(60000, (grant.exp || 0) - (grant.act || 0));

        if (typeof grant.act === 'number' && syncedNow < grant.act) {
          return {
            ok: false,
            errorType: 'scheduled',
            reason: 'Key is scheduled and activates at ' + formatIstTimestampFromMs(grant.act) + '.'
          };
        }
        if (grantMode === 'fixed_window' && typeof grant.exp === 'number' && syncedNow >= grant.exp) {
          return {
            ok: false,
            errorType: 'expired',
            expiresAtMs: grant.exp,
            reason: CONFIG.keyExpiredMessage
          };
        }
        if (grant.dev && !navigator.userAgent.toLowerCase().includes(String(grant.dev).toLowerCase())) {
          return {
            ok: false,
            errorType: 'device',
            reason: 'Device or client environment restriction not satisfied.'
          };
        }

        const devState = readLocalDeviceState(grant.id);
        let localExpiresAtMs = grant.exp;
        let localFirstUnlockedAtMs = syncedNow;
        if (grantMode === 'on_first_use') {
          if (devState.firstUnlockedAtMs > 0 || devState.expiresAtMs > 0) {
            localFirstUnlockedAtMs = devState.firstUnlockedAtMs > 0 ? devState.firstUnlockedAtMs : syncedNow;
            localExpiresAtMs = devState.expiresAtMs > 0
              ? devState.expiresAtMs
              : (devState.firstUnlockedAtMs + grantDurationMs);
            if (syncedNow >= localExpiresAtMs) {
              return {
                ok: false,
                errorType: 'expired',
                expiresAtMs: localExpiresAtMs,
                reason: CONFIG.keyExpiredMessage
              };
            }
          } else {
            localFirstUnlockedAtMs = syncedNow;
            localExpiresAtMs = syncedNow + grantDurationMs;
          }
        }

        const perDeviceAllowed =
          typeof grant.upd === 'number'
            ? grant.upd
            : (grant.pol === 'one_time' ? 1 : (typeof grant.max === 'number' ? grant.max : 0));
        const usedCount = devState.count;
        if (perDeviceAllowed > 0 && usedCount >= perDeviceAllowed) {
          return {
            ok: false,
            errorType: 'not_found',
            reason: CONFIG.keyNotFoundMessage,
            detail: 'This device has reached its maximum usage limit (' + usedCount + '/' + perDeviceAllowed + ' uses).'
          };
        }
        writeLocalDeviceState(grant.id, {
          count: usedCount + 1,
          firstUnlockedAtMs: localFirstUnlockedAtMs,
          expiresAtMs: localExpiresAtMs,
        });

        return {
          ok: true,
          expiresAtMs: localExpiresAtMs,
          cloudKeyId: cloudVerified ? grant.id : null,
          bundle: res.bundle
        };
      }

      async function syncInitialClock() {
        const embedded = Boolean(window.parent && window.parent !== window);
        if (embedded) return;
        const bases = resolveCandidateBases();
        for (const base of bases) {
          if (!isHttpOrigin() && !customServerUrl && isPreviewProxyHost(base)) {
            continue;
          }
          try {
            const ctrl = new AbortController();
            const timer = setTimeout(() => ctrl.abort(), 3000);
            const res = await fetch(base + '/api/health', { signal: ctrl.signal });
            clearTimeout(timer);
            const d = await res.json();
            if (typeof d.serverEpochMs === 'number') {
              serverOffsetMs = d.serverEpochMs - Date.now();
              updateLiveIstClocks();
              return;
            }
          } catch {}
        }
      }

      const customInput = document.getElementById('tv-custom-server');
      if (customInput) {
        customInput.value = CONFIG.serverBaseUrl || '';
      }
      const applyBtn = document.getElementById('tv-apply-server');
      if (applyBtn) {
        applyBtn.addEventListener('click', function () {
          const val = trimTrailingSlash(customInput.value || '');
          if (val && isSafeHttpUrl(val)) {
            customServerUrl = val;
            const errBox = document.getElementById('tv-error-box');
            errBox.textContent = 'Server URL updated to ' + val + '. Click "Verify Key & Unlock Session" to retry.';
            errBox.style.display = 'block';
          }
        });
      }

      async function pollSessionStatus() {
        if (activeSessionId && activeGrantToken) {
          try {
            const result = await callLauncherApi('/api/launcher/session-status', 'session-status', {
              sessionId: activeSessionId,
              grantToken: activeGrantToken
            });
            const data = result.data;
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
          return;
        }

        if (activeCloudKeyId) {
          try {
            if (activeDeviceId) {
              const devBan = await fetchFirestoreRevokedDevice(CONFIG.appId, activeDeviceId);
              if (devBan.revoked) {
                showDeniedScreen(CONFIG.keyNotFoundMessage, 'This device was revoked by administrator.');
                return;
              }
            }
            if (activeCloudUnlockId) {
              const unlDoc = await fetchFirestoreUnlockDoc(activeCloudUnlockId);
              if (unlDoc.available && (!unlDoc.exists || unlDoc.status === 'revoked')) {
                showDeniedScreen(CONFIG.keyNotFoundMessage, 'Session or device was revoked by administrator.');
                return;
              }
            }
            const doc = await fetchFirestoreKeyDoc(activeCloudKeyId);
            if (!doc.available) return;
            if (!doc.exists || doc.data.status === 'revoked') {
              showDeniedScreen(CONFIG.keyNotFoundMessage, 'Key was revoked or deleted from database.');
              return;
            }
            const syncedNow = Date.now() + serverOffsetMs;
            if (
              doc.data.status === 'expired' ||
              (doc.data.timingMode !== 'on_first_use' && syncedNow >= doc.data.expiresAtMs)
            ) {
              showExpiredScreen(doc.data.expiresAtMs, CONFIG.keyExpiredMessage);
              return;
            }
            if (expiresAtMs > 0 && syncedNow >= expiresAtMs) {
              showExpiredScreen(expiresAtMs, CONFIG.keyExpiredMessage);
              return;
            }
          } catch {}
        }
      }

      document.getElementById('tv-lock-now').addEventListener('click', function () {
        lockToUnlockForm('Session manually locked.');
      });

      function launchUnlockedBundle(bundle, expMs, sessionId, grantToken, cloudKeyId, cloudUnlockId, deviceId) {
        activeSessionId = sessionId || null;
        activeGrantToken = grantToken || null;
        activeCloudKeyId = cloudKeyId || null;
        activeCloudUnlockId = cloudUnlockId || null;
        if (deviceId) activeDeviceId = deviceId;
        expiresAtMs = expMs;

        const frame = document.getElementById('tv-app-frame');
        const hydratedHtml = hydrateBundleHtml(bundle);
        frame.removeAttribute('src');
        frame.srcdoc = injectRuntimeCompatShim(hydratedHtml);

        hideAllShells();
        document.getElementById('tv-runtime-shell').style.display = 'flex';
        updateCountdown();
        countdownTimer = setInterval(updateCountdown, 1000);
        if ((activeSessionId && activeGrantToken) || activeCloudKeyId) {
          pollTimer = setInterval(pollSessionStatus, activeSessionId ? 3000 : 4000);
        }
      }

      document.getElementById('tv-unlock-form').addEventListener('submit', async function (e) {
        e.preventDefault();
        const intact = await verifyEmbeddedIntegrity();
        if (!intact) return;

        const keyInput = document.getElementById('tv-access-key');
        const btn = document.getElementById('tv-unlock-btn');
        const errBox = document.getElementById('tv-error-box');
        const recBox = document.getElementById('tv-recovery-box');
        errBox.style.display = 'none';
        recBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Verifying & Decrypting...';

        const submittedKey = keyInput.value;

        try {
          const payloadSha256 = await sha256Hex(PAYLOAD);
          const device = await getDeviceProfile();
          activeDeviceId = device.deviceId;
          const embedded = Boolean(window.parent && window.parent !== window);

          let serverTried = false;
          if (embedded || isHttpOrigin() || customServerUrl || !isPreviewProxyHost(CONFIG.serverBaseUrl)) {
            try {
              serverTried = true;
              const result = await callLauncherApi('/api/launcher/unlock', 'unlock', {
                appId: CONFIG.appId,
                accessKey: submittedKey,
                payloadSha256: payloadSha256,
                clientFingerprint: device.userAgent.slice(0, 120),
                deviceId: device.deviceId,
                deviceLabel: device.deviceLabel,
                sourceOrigin: device.sourceOrigin
              });
              const data = result.data;
              if (data.tampered) {
                destroyWithTamperMessage();
                return;
              }
              if (typeof data.serverEpochMs === 'number') {
                serverOffsetMs = data.serverEpochMs - Date.now();
              } else if (data.serverUtc) {
                serverOffsetMs = Date.parse(data.serverUtc) - Date.now();
              }
              if (!result.ok || !data.authorized) {
                keyInput.value = '';
                if (data.errorType === 'expired') {
                  showExpiredScreen(data.expiresAt, data.reason || CONFIG.keyExpiredMessage);
                } else if (data.errorType === 'not_found' || result.status === 401) {
                  showDeniedScreen(data.reason || CONFIG.keyNotFoundMessage, data.detail || 'Key or device was revoked, deleted, or exhausted.');
                } else {
                  errBox.textContent = data.reason || 'Authorization rejected.';
                  errBox.style.display = 'block';
                }
                return;
              }
              keyInput.value = '';
              launchUnlockedBundle(data.bundle, Date.parse(data.expiresAt), data.sessionId, data.grantToken, null, null, data.deviceId || device.deviceId);
              return;
            } catch (networkErr) {
              if (embedded && (!ENVELOPES || ENVELOPES.length === 0) && !(CONFIG.firebase && CONFIG.firebase.projectId)) {
                throw networkErr;
              }
            }
          }

          // Direct in-browser 5-layer decryption + Firestore live key verification
          const offlineResult = await tryDirectOfflineUnlock(submittedKey);
          if (!offlineResult.ok) {
            keyInput.value = '';
            if (offlineResult.errorType === 'expired') {
              showExpiredScreen(offlineResult.expiresAtMs, offlineResult.reason);
            } else if (offlineResult.errorType === 'not_found') {
              showDeniedScreen(offlineResult.reason, offlineResult.detail);
            } else {
              errBox.textContent = offlineResult.reason;
              errBox.style.display = 'block';
              if (serverTried && isHttpOrigin()) {
                recBox.style.display = 'block';
              }
            }
            return;
          }

          keyInput.value = '';
          launchUnlockedBundle(
            offlineResult.bundle,
            offlineResult.expiresAtMs,
            null,
            null,
            offlineResult.cloudKeyId,
            offlineResult.cloudUnlockId,
            offlineResult.deviceId
          );
        } catch (err) {
          errBox.textContent = 'Unable to verify access key. Please check your key and try again.';
          errBox.style.display = 'block';
        } finally {
          btn.disabled = false;
          btn.textContent = 'Verify Key & Unlock';
        }
      });

      // Immediate tamper check & initial IST clock sync on load
      verifyEmbeddedIntegrity();
      syncInitialClock();
    })();
  </script>
</body>
</html>`;
}
