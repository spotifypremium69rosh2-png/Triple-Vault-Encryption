import React, { useEffect, useState } from 'react';
import { MonitorOff, RefreshCw, RotateCcw, ShieldOff, XOctagon } from 'lucide-react';
import { CloudSyncBanner } from '../components/CloudSyncBanner.tsx';
import {
  formatIstTimestamp,
  formatRemaining,
  statusLabelText,
  statusTextColor,
} from '../components/VaultIcons.tsx';
import { RevokedDeviceSummary, SessionSummary, vaultApi } from '../lib/api.ts';
import {
  hydrateAndSyncVaultWithFirestore,
  isFirebaseAdminConnected,
  revokeDeviceInFirestore,
  revokeKeyStatusInFirestore,
  revokeUnlockSessionInFirestore,
  unrevokeDeviceInFirestore,
} from '../lib/firebase.ts';

export function ActiveSessionsPage() {
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [revokedDevices, setRevokedDevices] = useState<RevokedDeviceSummary[]>([]);
  const [serverUtc, setServerUtc] = useState('');
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'expired' | 'revoked' | 'terminated'>('all');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function loadSessions() {
    setError(null);
    try {
      const res = await vaultApi.getSessions();
      setSessions(res.sessions);
      setRevokedDevices(res.revokedDevices || []);
      setServerUtc(res.serverUtc);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sessions.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadSessions();
    const timer = setInterval(loadSessions, 5000);
    const onTelemetry = () => {
      loadSessions();
    };
    window.addEventListener('tv-cloud-telemetry-updated', onTelemetry);
    return () => {
      clearInterval(timer);
      window.removeEventListener('tv-cloud-telemetry-updated', onTelemetry);
    };
  }, []);

  async function handleTerminate(session: SessionSummary) {
    setNotice(null);
    setError(null);
    try {
      await vaultApi.terminateSession(session.sessionId);
      if (isFirebaseAdminConnected()) {
        try {
          await revokeUnlockSessionInFirestore(session.sessionId);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore session terminate sync skipped:', syncErr);
        }
      }
      setNotice(`Session ${session.sessionId} terminated immediately.`);
      await loadSessions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Termination failed.');
    }
  }

  async function handleRevokeKey(session: SessionSummary) {
    setNotice(null);
    setError(null);
    try {
      const res = await vaultApi.revokeKey(session.keyId, 'Revoked from Active Sessions view');
      if (isFirebaseAdminConnected()) {
        try {
          await revokeKeyStatusInFirestore(res.key || session.keyId);
          await revokeUnlockSessionInFirestore(session.sessionId);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore key revoke sync skipped:', syncErr);
        }
      }
      setNotice(`Revoked key ${session.maskedKey} and terminated all its active sessions.`);
      await loadSessions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key revocation failed.');
    }
  }

  async function handleRevokeDevice(session: SessionSummary) {
    if (!session.deviceId) return;
    setNotice(null);
    setError(null);
    try {
      const res = await vaultApi.revokeDevice({
        appId: session.appId,
        deviceId: session.deviceId,
        deviceLabel: session.deviceLabel || session.clientFingerprint,
        sessionId: session.sessionId,
        reason: `Revoked by administrator (${session.maskedKey})`,
      });
      if (isFirebaseAdminConnected()) {
        try {
          await revokeDeviceInFirestore({
            appId: session.appId,
            deviceId: session.deviceId,
            deviceLabel: session.deviceLabel || session.clientFingerprint,
            reason: `Revoked by administrator (${session.maskedKey})`,
            revokedSessionIds: res.revokedSessionIds,
          });
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore device revoke sync skipped:', syncErr);
        }
      }
      setNotice(
        `Revoked device ${session.deviceLabel || session.deviceId} for "${session.appName}".`
      );
      await loadSessions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device revocation failed.');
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
      setNotice(`Restored access for device ${ban.deviceLabel} (${ban.deviceId}).`);
      await loadSessions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to restore device.');
    }
  }

  const filtered = sessions.filter((s) => (statusFilter === 'all' ? true : s.status === statusFilter));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-[#1A1F2B] pb-6">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            HTML Unlock Events &amp; Devices
          </h1>
          <p className="text-sm text-slate-400 font-mono tabular-nums">
            Authoritative Server IST: {serverUtc ? formatIstTimestamp(serverUtc) : 'Syncing...'}
          </p>
        </div>
        <button
          type="button"
          onClick={loadSessions}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0C0E13] border border-[#1E2430] text-slate-200 rounded-lg hover:bg-[#151922] whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Sync IST Clock
        </button>
      </div>

      <CloudSyncBanner onSynced={loadSessions} />

      <div className="inline-flex flex-wrap bg-[#0C0E13] border border-[#1E2430] rounded-lg p-1 gap-1">
        {(['all', 'active', 'expired', 'revoked', 'terminated'] as const).map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              statusFilter === st
                ? 'bg-[#191E28] text-emerald-400'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {st === 'all' ? 'All Unlocks' : statusLabelText(st)}
          </button>
        ))}
      </div>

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

      <div className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5">
        {loading ? (
          <div className="h-40 bg-[#07080B] rounded-lg animate-pulse" />
        ) : filtered.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-400">
            No HTML unlock events match the selected filter.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2430] text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Unlocked At (IST)</th>
                  <th className="py-2.5 pr-4 font-medium">Application</th>
                  <th className="py-2.5 pr-4 font-medium">Access Key</th>
                  <th className="py-2.5 pr-4 font-medium">Device &amp; Origin</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 pr-4 font-medium">Remaining</th>
                  <th className="py-2.5 text-right font-medium">Revoke Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#181D27] font-mono tabular-nums">
                {filtered.map((s) => (
                  <tr key={s.sessionId} className="hover:bg-[#10131A]">
                    <td className="py-3 pr-4 text-slate-300 whitespace-nowrap">
                      <div>{formatIstTimestamp(s.issuedAt)}</div>
                      <div className="text-[11px] text-slate-500">{s.sessionId}</div>
                    </td>
                    <td className="py-3 pr-4 font-sans text-slate-200">{s.appName}</td>
                    <td className="py-3 pr-4 text-slate-400 whitespace-nowrap">{s.maskedKey}</td>
                    <td className="py-3 pr-4 font-sans text-slate-300 max-w-[240px]">
                      <div className="truncate font-medium text-slate-200">
                        {s.deviceLabel || s.clientFingerprint}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 truncate">
                        {s.deviceId || 'N/A'} · {s.sourceOrigin || 'Launcher'}
                      </div>
                    </td>
                    <td className={`py-3 pr-4 font-medium whitespace-nowrap ${statusTextColor(s.status)}`}>
                      <div>{statusLabelText(s.status)}</div>
                      {s.deviceRevoked && (
                        <div className="text-[10px] text-red-400">DEVICE BANNED</div>
                      )}
                    </td>
                    <td className="py-3 pr-4 text-emerald-400 whitespace-nowrap">
                      {formatRemaining(s.remainingSeconds)}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap space-x-1.5">
                      {s.deviceId && !s.deviceRevoked && (
                        <button
                          type="button"
                          onClick={() => handleRevokeDevice(s)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40 whitespace-nowrap"
                        >
                          <MonitorOff className="w-3 h-3" />
                          Revoke Device
                        </button>
                      )}
                      {s.keyId && (
                        <button
                          type="button"
                          onClick={() => handleRevokeKey(s)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-sans bg-amber-950/40 text-amber-300 border border-amber-900/50 rounded hover:bg-amber-900/40 whitespace-nowrap"
                        >
                          <ShieldOff className="w-3 h-3" />
                          Revoke Key
                        </button>
                      )}
                      {s.status === 'active' && (
                        <button
                          type="button"
                          onClick={() => handleTerminate(s)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-sans bg-[#151922] text-slate-300 border border-[#242B3A] rounded hover:bg-[#1E2430] whitespace-nowrap"
                        >
                          <XOctagon className="w-3 h-3" />
                          End Session
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Revoked Devices Registry */}
      <div className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Revoked Devices ({revokedDevices.length})
            </h2>
            <p className="text-xs text-slate-400">
              Devices listed here are blocked immediately on both running and future HTML unlocks.
            </p>
          </div>
        </div>
        {revokedDevices.length === 0 ? (
          <p className="text-xs text-slate-500">No devices have been revoked.</p>
        ) : (
          <div className="divide-y divide-[#181D27] text-xs">
            {revokedDevices.map((ban) => (
              <div key={ban.banId} className="py-3 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="text-slate-200 font-medium">
                    {ban.deviceLabel} · <span className="font-mono text-red-400">{ban.deviceId}</span>
                  </div>
                  <div className="text-slate-400 font-mono text-[11px]">
                    App: {ban.appName} · Revoked: {formatIstTimestamp(ban.revokedAt)}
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
        )}
      </div>
    </div>
  );
}
