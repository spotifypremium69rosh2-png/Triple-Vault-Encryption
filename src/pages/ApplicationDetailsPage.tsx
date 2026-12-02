import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  Download,
  ExternalLink,
  History,
  KeyRound,
  LockOpen,
  MonitorOff,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from 'lucide-react';
import { CloudSyncBanner } from '../components/CloudSyncBanner.tsx';
import { DeleteApplicationModal } from '../components/DeleteApplicationModal.tsx';
import { KeyGeneratorPanel } from '../components/KeyGeneratorPanel.tsx';
import {
  formatBytes,
  formatIstTimestamp,
  formatRemaining,
  statusLabelText,
  statusTextColor,
} from '../components/VaultIcons.tsx';
import { ApplicationSummary, KeySummary, RevokedDeviceSummary, SessionSummary, vaultApi } from '../lib/api.ts';
import {
  deleteApplicationCompletelyFromFirestore,
  deleteKeyStatusFromFirestore,
  hydrateAndSyncVaultWithFirestore,
  isFirebaseAdminConnected,
  recordServerUnlockInFirestore,
  revokeDeviceInFirestore,
  revokeKeyStatusInFirestore,
  revokeUnlockSessionInFirestore,
  unrevokeDeviceInFirestore,
} from '../lib/firebase.ts';
import type { VaultRoute } from './DashboardPage.tsx';

interface ApplicationDetailsPageProps {
  appId: string;
  onNavigate: (route: VaultRoute, appId?: string) => void;
}

export function ApplicationDetailsPage({ appId, onNavigate }: ApplicationDetailsPageProps) {
  const [application, setApplication] = useState<ApplicationSummary | null>(null);
  const [keys, setKeys] = useState<KeySummary[]>([]);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [revokedDevices, setRevokedDevices] = useState<RevokedDeviceSummary[]>([]);
  const [layer5Preview, setLayer5Preview] = useState('');
  const [layer5TotalChars, setLayer5TotalChars] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [showKeyGen, setShowKeyGen] = useState(false);
  const [historyKey, setHistoryKey] = useState<KeySummary | null>(null);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [launcherPreviewHtml, setLauncherPreviewHtml] = useState<string | null>(null);
  const [launcherBlobUrl, setLauncherBlobUrl] = useState<string | null>(null);
  const launcherIframeRef = useRef<HTMLIFrameElement | null>(null);
  const [decryptedOutput, setDecryptedOutput] = useState<{
    entryHtmlPath: string;
    entryHtml: string;
    assetCount: number;
  } | null>(null);

  async function loadDetails(silent: boolean = false) {
    if (!silent) setLoading(true);
    setError(null);
    try {
      const data = await vaultApi.getApplicationDetails(appId);
      setApplication(data.application);
      setKeys(data.keys);
      setSessions(data.sessions);
      setRevokedDevices(data.revokedDevices || []);
      setLayer5Preview(data.layer5Preview);
      setLayer5TotalChars(data.layer5TotalChars);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load application details.');
    } finally {
      if (!silent) setLoading(false);
    }
  }

  useEffect(() => {
    loadDetails();
    const onTelemetry = () => {
      loadDetails(true);
    };
    window.addEventListener('tv-cloud-telemetry-updated', onTelemetry);
    return () => {
      window.removeEventListener('tv-cloud-telemetry-updated', onTelemetry);
    };
  }, [appId]);

  useEffect(() => {
    if (!launcherPreviewHtml) {
      setLauncherBlobUrl(null);
      return;
    }
    const blob = new Blob([launcherPreviewHtml], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    setLauncherBlobUrl(url);
    return () => {
      URL.revokeObjectURL(url);
    };
  }, [launcherPreviewHtml]);

  useEffect(() => {
    if (!launcherPreviewHtml) return;
    async function handleLauncherMessage(event: MessageEvent) {
      const iframeWin = launcherIframeRef.current?.contentWindow;
      if (!iframeWin || event.source !== iframeWin) return;
      if (event.origin !== window.location.origin && event.origin !== 'null') return;
      const msg = event.data;
      if (!msg || msg.source !== 'tv-launcher' || typeof msg.requestId !== 'string') return;
      const endpoint =
        msg.action === 'unlock'
          ? '/api/launcher/unlock'
          : msg.action === 'session-status'
            ? '/api/launcher/session-status'
            : null;
      if (!endpoint) return;
      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(msg.payload || {}),
        });
        const data = await res.json();
        iframeWin.postMessage(
          { source: 'tv-host', requestId: msg.requestId, ok: res.ok, status: res.status, data },
          '*'
        );
        if (msg.action === 'unlock' && res.ok && data?.authorized) {
          if (isFirebaseAdminConnected() && data.keyId && data.sessionId) {
            recordServerUnlockInFirestore({
              unlockId: data.sessionId,
              keyId: data.keyId,
              appId,
              deviceId: data.deviceId || msg.payload?.deviceId || 'unknown',
              deviceLabel: data.deviceLabel || msg.payload?.deviceLabel || 'Admin Test Launcher',
              sourceOrigin: msg.payload?.sourceOrigin || 'Admin Test Launcher',
              expiresAtMs: data.expiresAt ? Date.parse(data.expiresAt) : Date.now() + 300_000,
              usageNumber: typeof data.usageCount === 'number' ? data.usageCount : 1,
              boundDevicesCount: typeof data.boundDevicesCount === 'number' ? data.boundDevicesCount : undefined,
              maxUsers: typeof data.maxUsers === 'number' ? data.maxUsers : undefined,
              maxUsesPerDevice: typeof data.maxUsesPerDevice === 'number' ? data.maxUsesPerDevice : undefined,
              deviceUsageCount: typeof data.deviceUsageCount === 'number' ? data.deviceUsageCount : undefined,
              status: data.keyStatus || 'active',
            }).catch((syncErr) => {
              console.warn('Firestore test launcher unlock sync skipped:', syncErr);
            });
          }
          loadDetails(true);
        }
      } catch (err) {
        iframeWin.postMessage(
          {
            source: 'tv-host',
            requestId: msg.requestId,
            networkError: true,
            error: err instanceof Error ? err.message : 'Host proxy fetch failed',
          },
          '*'
        );
      }
    }
    window.addEventListener('message', handleLauncherMessage);
    return () => window.removeEventListener('message', handleLauncherMessage);
  }, [launcherPreviewHtml, appId]);

  async function handleDownloadLauncher() {
    if (!application) return;
    setNotice(null);
    try {
      const { html, filename } = await vaultApi.fetchLauncherHtml(application.appId);
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(`Downloaded standalone Protected HTML Launcher (${filename}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Launcher download failed.');
    }
  }

  async function handleTestLauncher() {
    if (!application) return;
    try {
      const { html } = await vaultApi.fetchLauncherHtml(application.appId);
      setLauncherPreviewHtml(html);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load launcher preview.');
    }
  }

  async function handleVerify() {
    if (!application) return;
    setNotice(null);
    try {
      const res = await vaultApi.verifyApplication(application.appId);
      setNotice(`${res.message} (${res.durationMs} ms)`);
      if (isFirebaseAdminConnected()) {
        hydrateAndSyncVaultWithFirestore(vaultApi).catch((syncErr) => {
          console.warn('Firestore verify sync skipped:', syncErr);
        });
      }
      await loadDetails(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    }
  }

  async function handleMasterDecrypt() {
    if (!application) return;
    setNotice(null);
    try {
      const res = await vaultApi.masterDecrypt(application.appId);
      setDecryptedOutput({
        entryHtmlPath: res.bundle.entryHtmlPath,
        entryHtml: res.bundle.entryHtml,
        assetCount: Object.keys(res.bundle.assets || {}).length,
      });
      setNotice(`Master Authority permanently decrypted ${res.bundle.entryHtmlPath}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Master decryption failed.');
    }
  }

  async function handleRevokeKey(keyId: string) {
    try {
      const res = await vaultApi.revokeKey(keyId);
      if (isFirebaseAdminConnected()) {
        try {
          await revokeKeyStatusInFirestore(res.key || keyId);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore key revoke sync skipped:', syncErr);
        }
      }
      setNotice('Access key revoked and active bound sessions terminated immediately.');
      await loadDetails(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed.');
    }
  }

  async function handleDeleteKey(keyId: string) {
    try {
      const delRes = await vaultApi.deleteKey(keyId);
      if (isFirebaseAdminConnected()) {
        try {
          await deleteKeyStatusFromFirestore(keyId, delRes.deletedLookupId);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore key delete sync skipped:', syncErr);
        }
      }
      setNotice('Access key deleted. Encrypted application package remains intact.');
      await loadDetails(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key deletion failed.');
    }
  }

  async function handleConfirmDeleteApp(targetAppId: string) {
    const res = await vaultApi.deleteApplication(targetAppId);
    if (isFirebaseAdminConnected()) {
      try {
        await deleteApplicationCompletelyFromFirestore({
          appId: res.deletedAppId || targetAppId,
          packageId: res.deletedPackageId,
          keyIds: res.deletedKeyIds || [],
          lookupIds: res.deletedLookupIds || [],
        });
      } catch (syncErr) {
        console.warn('Firestore full app delete sync skipped:', syncErr);
      }
    }
    setShowDeleteModal(false);
    onNavigate('library');
  }

  async function handleRevokeDevice(params: {
    deviceId: string;
    deviceLabel?: string;
    sessionId?: string;
    reason?: string;
  }) {
    if (!application || !params.deviceId) return;
    setNotice(null);
    setError(null);
    try {
      const res = await vaultApi.revokeDevice({
        appId: application.appId,
        deviceId: params.deviceId,
        deviceLabel: params.deviceLabel,
        sessionId: params.sessionId,
        reason: params.reason || `Revoked on ${application.displayName}`,
      });
      if (isFirebaseAdminConnected()) {
        try {
          await revokeDeviceInFirestore({
            appId: application.appId,
            deviceId: params.deviceId,
            deviceLabel: params.deviceLabel,
            reason: params.reason || `Revoked on ${application.displayName}`,
            revokedSessionIds: res.revokedSessionIds,
          });
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore device revoke sync skipped:', syncErr);
        }
      }
      setNotice(`Revoked device ${params.deviceLabel || params.deviceId} for "${application.displayName}".`);
      await loadDetails(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device revocation failed.');
    }
  }

  async function handleRevokeKeyFromSession(s: SessionSummary) {
    setNotice(null);
    setError(null);
    try {
      const res = await vaultApi.revokeKey(s.keyId, 'Revoked from Application Sessions');
      if (isFirebaseAdminConnected()) {
        try {
          await revokeKeyStatusInFirestore(res.key || s.keyId);
          await revokeUnlockSessionInFirestore(s.sessionId);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore key revoke sync skipped:', syncErr);
        }
      }
      setNotice(`Revoked key ${s.maskedKey} and terminated bound sessions.`);
      await loadDetails(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key revocation failed.');
    }
  }

  async function handleRestoreDevice(ban: RevokedDeviceSummary) {
    setNotice(null);
    setError(null);
    try {
      await vaultApi.unrevokeDevice(ban.banId);
      if (isFirebaseAdminConnected()) {
        try {
          await unrevokeDeviceInFirestore(ban.banId);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore device restore sync skipped:', syncErr);
        }
      }
      setNotice(`Restored device ${ban.deviceLabel} (${ban.deviceId}).`);
      await loadDetails(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to restore device.');
    }
  }

  if (loading) {
    return <div className="h-64 bg-[#0C0E13] border border-[#1E2430] rounded-xl animate-pulse" />;
  }

  if (error && !application) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={() => onNavigate('library')}
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-100"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Library
        </button>
        <div className="bg-red-950/30 border border-red-900/50 rounded-xl p-6 text-sm text-red-400">
          {error}
        </div>
      </div>
    );
  }

  if (!application) return null;

  return (
    <div className="space-y-6">
      <div className="space-y-4 border-b border-[#1A1F2B] pb-6">
        <div className="space-y-2">
          <button
            type="button"
            onClick={() => onNavigate('library')}
            className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-100"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Application Library
          </button>
          <div className="flex flex-wrap items-baseline gap-3">
            <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
              {application.displayName}
            </h1>
            <span className={`text-xs font-mono font-medium ${statusTextColor(application.encryptionStatus)}`}>
              {statusLabelText(application.encryptionStatus)}
            </span>
          </div>
          <p className="text-xs font-mono text-slate-400">
            {application.appId} · {application.originalFilename} · {application.packageType.toUpperCase()} · Uploaded {formatIstTimestamp(application.uploadedAt)}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowKeyGen((v) => !v)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0"
          >
            <KeyRound className="w-3.5 h-3.5" />
            {showKeyGen ? 'Hide Key Generator' : 'Generate Access Key'}
          </button>
          <button
            type="button"
            onClick={handleDownloadLauncher}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Download Protected HTML
          </button>
          <button
            type="button"
            onClick={handleTestLauncher}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] whitespace-nowrap shrink-0"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            Test Launcher
          </button>
          <button
            type="button"
            onClick={handleVerify}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] whitespace-nowrap shrink-0"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            Verify Encryption
          </button>
          <button
            type="button"
            onClick={handleMasterDecrypt}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#151922] text-amber-300 rounded-lg hover:bg-[#1E2430] whitespace-nowrap shrink-0"
          >
            <LockOpen className="w-3.5 h-3.5" />
            Master Decrypt
          </button>
          <button
            type="button"
            onClick={() => setShowDeleteModal(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-red-950/40 text-red-300 border border-red-900/50 rounded-lg hover:bg-red-900/50 whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Delete App
          </button>
        </div>
      </div>

      <CloudSyncBanner onSynced={() => loadDetails(true)} />

      {notice && (
        <div className="bg-[#0A1310] border border-emerald-500/40 rounded-lg px-4 py-3 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      {error && (
        <div className="bg-red-950/30 border border-red-900/50 rounded-lg px-4 py-3 text-xs text-red-400">
          {error}
        </div>
      )}

      {showKeyGen && (
        <section className="bg-[#0C0E13] border border-emerald-500/30 rounded-xl p-6 space-y-4">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-100">
              Generate Access Key for {application.displayName}
            </h2>
            <p className="text-xs text-slate-400">
              Issues a new cryptographically random key bound strictly to {application.appId} without modifying or re-encrypting the package.
            </p>
          </div>
          <KeyGeneratorPanel
            applications={[application]}
            fixedAppId={application.appId}
            onKeyCreated={() => {
              loadDetails(true);
            }}
          />
        </section>
      )}

      {/* Cryptographic envelope details */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-4">
        <h2 className="text-base font-semibold text-slate-100">Cryptographic Package Envelope</h2>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono tabular-nums">
          <div>
            <div className="text-slate-500">Package ID</div>
            <div className="text-slate-200 truncate">{application.packageId}</div>
          </div>
          <div>
            <div className="text-slate-500">Pipeline</div>
            <div className="text-emerald-400">AES-256-GCM · Emoji · 3×B64</div>
          </div>
          <div>
            <div className="text-slate-500">Plaintext / Vault Size</div>
            <div className="text-slate-200">
              {formatBytes(application.plaintextSize)} / {formatBytes(application.packageSize)}
            </div>
          </div>
          <div>
            <div className="text-slate-500">Master Backup</div>
            <div className="text-slate-200">{application.hasMasterBackup ? 'Enabled' : 'Disabled'}</div>
          </div>
        </div>
        {application.packageMeta && (
          <div className="border-t border-[#181D27] pt-3 space-y-1.5 text-xs font-mono text-slate-400 break-all">
            <div>Cipher SHA-256: <span className="text-slate-200">{application.packageMeta.cipherSha256}</span></div>
            <div>AAD Digest: <span className="text-slate-200">{application.packageMeta.aadDigest}</span></div>
            <div>
              Layer 5 Payload ({layer5TotalChars.toLocaleString()} chars):{' '}
              <span className="text-slate-500">{layer5Preview}...</span>
            </div>
          </div>
        )}
      </section>

      {/* Decrypted source inspection (Master Authority only) */}
      {decryptedOutput && (
        <section className="bg-[#0C0E13] border border-amber-500/40 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-amber-300">
                Master Permanent Decryption Output — {decryptedOutput.entryHtmlPath}
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                {decryptedOutput.assetCount} bundled assets · {formatBytes(decryptedOutput.entryHtml.length)} HTML entry
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  const blob = new Blob([decryptedOutput.entryHtml], { type: 'text/html;charset=utf-8' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = decryptedOutput.entryHtmlPath || 'decrypted.html';
                  document.body.appendChild(a);
                  a.click();
                  a.remove();
                  URL.revokeObjectURL(url);
                }}
                className="px-3 py-1.5 text-xs font-medium bg-amber-500 text-slate-950 rounded-lg hover:bg-amber-400 whitespace-nowrap"
              >
                Save Decrypted HTML
              </button>
              <button
                type="button"
                onClick={() => setDecryptedOutput(null)}
                className="px-3 py-1.5 text-xs text-slate-400 hover:text-slate-200"
              >
                Close
              </button>
            </div>
          </div>
          <pre className="max-h-56 overflow-auto bg-[#07080B] border border-[#1E2430] rounded-lg p-3 text-xs font-mono text-slate-300">
            {decryptedOutput.entryHtml.slice(0, 4000)}
          </pre>
        </section>
      )}

      {/* Embedded Live Protected HTML Launcher Tester */}
      {launcherPreviewHtml && launcherBlobUrl && (
        <section className="bg-[#0C0E13] border border-emerald-500/40 rounded-xl overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-[#1E2430] bg-[#090B0F]">
            <span className="text-xs font-mono text-emerald-400">
              Live Standalone Protected HTML Launcher ({application.appId})
            </span>
            <button
              type="button"
              onClick={() => setLauncherPreviewHtml(null)}
              className="text-xs text-slate-400 hover:text-slate-100"
            >
              Close Launcher
            </button>
          </div>
          <iframe
            ref={launcherIframeRef}
            title={`Protected Launcher for ${application.displayName}`}
            src={launcherBlobUrl}
            allow="clipboard-read; clipboard-write; fullscreen; autoplay"
            className="w-full h-[540px] border-0 bg-[#050507]"
          />
        </section>
      )}

      {/* Bound Access Keys Table */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Associated Access Keys ({keys.length})
            </h2>
            <p className="text-xs text-slate-400">
              Keys listed here unlock only {application.displayName} and work with existing Protected HTML launchers.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowKeyGen(true)}
            className="px-3.5 py-1.5 text-xs font-medium bg-[#151922] text-emerald-400 rounded-lg hover:bg-[#1E2430] whitespace-nowrap shrink-0"
          >
            + Add Key
          </button>
        </div>

        {keys.length === 0 ? (
          <p className="py-6 text-center text-sm text-slate-400">
            No access keys have been generated for this application yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2430] text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Masked Key</th>
                  <th className="py-2.5 pr-4 font-medium">Label</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 pr-4 font-medium">Remaining</th>
                  <th className="py-2.5 pr-4 font-medium">Users (Bound)</th>
                  <th className="py-2.5 pr-4 font-medium">Logins / Limit</th>
                  <th className="py-2.5 pr-4 font-medium">Expires (IST)</th>
                  <th className="py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#181D27] font-mono tabular-nums">
                {keys.map((k) => (
                  <tr key={k.keyId} className="hover:bg-[#10131A]">
                    <td className="py-3 pr-4 text-slate-200 whitespace-nowrap">{k.maskedKey}</td>
                    <td className="py-3 pr-4 font-sans text-slate-300">{k.label}</td>
                    <td className={`py-3 pr-4 font-medium ${statusTextColor(k.status)}`}>
                      {statusLabelText(k.status)}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">
                      {k.timingMode !== 'fixed_window' && (k.boundDevicesCount ?? 0) === 0 && k.status === 'active'
                        ? `${k.durationMinutes ?? Math.max(1, Math.round((k.durationMs || 60_000) / 60_000))}m (idle)`
                        : formatRemaining(k.remainingSeconds)}
                    </td>
                    <td className="py-3 pr-4 text-emerald-300 whitespace-nowrap">
                      {k.boundDevicesCount ?? 0}/{k.maxUsers ?? 1}
                    </td>
                    <td className="py-3 pr-4 text-slate-300 whitespace-nowrap">
                      {k.usageCount} · {k.maxUsesPerDevice === 0 ? '∞/dev' : `${k.maxUsesPerDevice}/dev`}
                    </td>
                    <td className="py-3 pr-4 text-slate-400 whitespace-nowrap">
                      {k.timingMode === 'fixed_window'
                        ? formatIstTimestamp(k.expiresAt)
                        : `${k.durationMinutes ?? Math.max(1, Math.round((k.durationMs || 60_000) / 60_000))}m / device · On 1st unlock`}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap space-x-2">
                      <button
                        type="button"
                        onClick={() => setHistoryKey(k)}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-sans bg-[#151922] text-slate-300 rounded hover:bg-[#1E2430]"
                      >
                        <History className="w-3 h-3" />
                        History
                      </button>
                      {k.status !== 'revoked' && (
                        <button
                          type="button"
                          onClick={() => handleRevokeKey(k.keyId)}
                          className="px-2 py-1 text-[11px] font-sans bg-amber-950/40 text-amber-300 border border-amber-900/50 rounded hover:bg-amber-900/40"
                        >
                          Revoke
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => handleDeleteKey(k.keyId)}
                        className="px-2 py-1 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Bound Sessions & Devices */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-slate-100">
            Unlock Sessions &amp; Devices ({sessions.length})
          </h2>
          {revokedDevices.length > 0 && (
            <span className="text-xs font-mono text-red-400">
              {revokedDevices.length} Revoked Device(s)
            </span>
          )}
        </div>
        {sessions.length === 0 ? (
          <p className="text-xs text-slate-400">No launcher sessions have been opened for this application.</p>
        ) : (
          <div className="divide-y divide-[#181D27] text-xs font-mono tabular-nums">
            {sessions.map((s) => {
              const keyRecord = keys.find((k) => k.keyId === s.keyId);
              const canRevokeKey = Boolean(s.keyId && keyRecord && keyRecord.status !== 'revoked');
              return (
                <div key={s.sessionId} className="py-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="text-slate-200 flex flex-wrap items-center gap-2">
                      <span>{s.deviceLabel || s.clientFingerprint}</span>
                      <span className={statusTextColor(s.status)}>· {statusLabelText(s.status)}</span>
                      {s.deviceRevoked && <span className="text-red-400">· DEVICE BANNED</span>}
                    </div>
                    <div className="text-slate-500 break-all">
                      {s.deviceId || s.sessionId} · {s.sourceOrigin || 'Launcher'} · Key: {s.maskedKey} · Remaining: {formatRemaining(s.remainingSeconds)}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-slate-400 mr-1">{formatIstTimestamp(s.issuedAt)}</span>
                    {s.deviceId && !s.deviceRevoked && (
                      <button
                        type="button"
                        onClick={() =>
                          handleRevokeDevice({
                            deviceId: s.deviceId!,
                            deviceLabel: s.deviceLabel || s.clientFingerprint,
                            sessionId: s.sessionId,
                          })
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40 whitespace-nowrap"
                      >
                        <MonitorOff className="w-3 h-3" />
                        Revoke Device
                      </button>
                    )}
                    {canRevokeKey && (
                      <button
                        type="button"
                        onClick={() => handleRevokeKeyFromSession(s)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-sans bg-amber-950/40 text-amber-300 border border-amber-900/50 rounded hover:bg-amber-900/40 whitespace-nowrap"
                      >
                        <ShieldOff className="w-3 h-3" />
                        Revoke Key
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {revokedDevices.length > 0 && (
          <div className="border-t border-[#181D27] pt-3 space-y-2">
            <h3 className="text-xs font-semibold text-red-300">Revoked Devices ({revokedDevices.length})</h3>
            <div className="divide-y divide-[#181D27] text-xs">
              {revokedDevices.map((ban) => (
                <div key={ban.banId} className="py-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="text-slate-200">
                      {ban.deviceLabel} · <span className="font-mono text-red-400">{ban.deviceId}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 font-mono">
                      Revoked {formatIstTimestamp(ban.revokedAt)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleRestoreDevice(ban)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] bg-[#151922] text-emerald-300 border border-[#242B3A] rounded hover:bg-[#1E2430]"
                  >
                    <RotateCcw className="w-3 h-3" />
                    Restore Device
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {historyKey && (() => {
        const activeHistoryKey = keys.find((k) => k.keyId === historyKey.keyId) || historyKey;
        const revokedDeviceSet = new Set(revokedDevices.map((d) => d.deviceId));
        return (
          <div
            className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4"
            role="dialog"
            aria-modal="true"
          >
            <div className="w-full max-w-lg bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-semibold text-slate-100">
                  Key Usage History · {activeHistoryKey.maskedKey}
                </h3>
                <button
                  type="button"
                  onClick={() => setHistoryKey(null)}
                  className="text-xs text-slate-400 hover:text-slate-100"
                >
                  Close
                </button>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400 border-b border-[#181D27] pb-2">
                <span>
                  Bound Devices: {activeHistoryKey.boundDevicesCount ?? 0}/{activeHistoryKey.maxUsers ?? 1}
                </span>
                <span>
                  Per Device Limit:{' '}
                  {activeHistoryKey.maxUsesPerDevice === 0
                    ? 'Unlimited until expiry'
                    : `${activeHistoryKey.maxUsesPerDevice} uses`}
                </span>
              </div>

              {Array.isArray(activeHistoryKey.boundDevices) && activeHistoryKey.boundDevices.length > 0 && (
                <div className="space-y-2 border-b border-[#181D27] pb-3">
                  <h4 className="text-xs font-semibold text-emerald-300">
                    Bound Devices ({activeHistoryKey.boundDevices.length}/{activeHistoryKey.maxUsers})
                  </h4>
                  <div className="max-h-40 overflow-y-auto divide-y divide-[#181D27] text-xs">
                    {activeHistoryKey.boundDevices.map((dev) => {
                      const isRevoked = revokedDeviceSet.has(dev.deviceId);
                      return (
                        <div key={dev.deviceId} className="py-2 flex flex-wrap items-center justify-between gap-2">
                          <div className="min-w-0 space-y-0.5">
                            <div className="text-slate-200 truncate">{dev.deviceLabel}</div>
                            <div className="text-[11px] font-mono text-slate-500">
                              {dev.deviceId} · Logins:{' '}
                              <span className="text-emerald-300">
                                {dev.usageCount}/{activeHistoryKey.maxUsesPerDevice === 0 ? '∞' : activeHistoryKey.maxUsesPerDevice}
                              </span>{' '}
                              · Last: {formatIstTimestamp(dev.lastUnlockedAt)}
                              {dev.expiresAt && (
                                <>
                                  {' '}
                                  · Expires: {formatIstTimestamp(dev.expiresAt)} (
                                  {typeof dev.remainingSeconds === 'number'
                                    ? formatRemaining(dev.remainingSeconds)
                                    : '—'}
                                  )
                                </>
                              )}
                            </div>
                          </div>
                          {!isRevoked ? (
                            <button
                              type="button"
                              onClick={() =>
                                handleRevokeDevice({
                                  deviceId: dev.deviceId,
                                  deviceLabel: dev.deviceLabel,
                                })
                              }
                              className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40 shrink-0"
                            >
                              <MonitorOff className="w-3 h-3" />
                              Revoke Device
                            </button>
                          ) : (
                            <span className="text-[11px] font-mono text-red-400 shrink-0">DEVICE REVOKED</span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="max-h-72 overflow-y-auto divide-y divide-[#181D27] text-xs">
                {activeHistoryKey.usageHistory.map((ev) => (
                  <div key={ev.eventId} className="py-2.5 space-y-1.5">
                    <div className="flex items-center justify-between font-mono">
                      <span className={statusTextColor(ev.action)}>{ev.action.toUpperCase()}</span>
                      <span className="text-slate-500">{formatIstTimestamp(ev.timestamp)}</span>
                    </div>
                    <p className="text-slate-300">{ev.detail}</p>
                    {(ev.deviceId || ev.deviceLabel) && (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                        <span>
                          {ev.deviceLabel || ev.clientFingerprint} · {ev.deviceId || 'N/A'} · {ev.sourceOrigin || 'Launcher'}
                        </span>
                        {ev.deviceId && !revokedDeviceSet.has(ev.deviceId) && (
                          <button
                            type="button"
                            onClick={() =>
                              handleRevokeDevice({
                                deviceId: ev.deviceId!,
                                deviceLabel: ev.deviceLabel || ev.clientFingerprint,
                                sessionId: ev.sessionId,
                              })
                            }
                            className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40"
                          >
                            <MonitorOff className="w-3 h-3" />
                            Revoke Device
                          </button>
                        )}
                        {ev.deviceId && revokedDeviceSet.has(ev.deviceId) && (
                          <span className="text-red-400">DEVICE REVOKED</span>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        );
      })()}

      <DeleteApplicationModal
        application={showDeleteModal ? application : null}
        onCancel={() => setShowDeleteModal(false)}
        onConfirmDelete={handleConfirmDeleteApp}
      />
    </div>
  );
}
