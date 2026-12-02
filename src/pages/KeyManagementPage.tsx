import React, { useEffect, useMemo, useState } from 'react';
import { History, KeyRound, MonitorOff, RefreshCw, ShieldOff, Trash2 } from 'lucide-react';
import { CloudSyncBanner } from '../components/CloudSyncBanner.tsx';
import {
  formatIstShort,
  formatIstTimestamp,
  formatRemaining,
  statusLabelText,
  statusTextColor,
} from '../components/VaultIcons.tsx';
import { ApplicationSummary, KeyStatus, KeySummary, KeyUsageEvent, vaultApi } from '../lib/api.ts';
import {
  deleteKeyStatusFromFirestore,
  hydrateAndSyncVaultWithFirestore,
  isFirebaseAdminConnected,
  revokeDeviceInFirestore,
  revokeKeyStatusInFirestore,
  syncKeyStatusToFirestore,
} from '../lib/firebase.ts';
import type { VaultRoute } from './DashboardPage.tsx';

interface KeyManagementPageProps {
  initialAppFilter?: string;
  onNavigate: (route: VaultRoute, appId?: string) => void;
}

export function KeyManagementPage({ initialAppFilter, onNavigate }: KeyManagementPageProps) {
  const [keys, setKeys] = useState<KeySummary[]>([]);
  const [applications, setApplications] = useState<ApplicationSummary[]>([]);
  const [appFilter, setAppFilter] = useState<string>(initialAppFilter || 'all');
  const [statusFilter, setStatusFilter] = useState<'all' | KeyStatus>('all');
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [historyKey, setHistoryKey] = useState<KeySummary | null>(null);
  const [replacementSecret, setReplacementSecret] = useState<{
    plaintextKey: string;
    appName: string;
    maskedKey: string;
  } | null>(null);

  async function loadData(silent: boolean = false) {
    if (!silent) setLoading(true);
    setError(null);
    try {
      const [keysRes, appsRes] = await Promise.all([
        vaultApi.getKeys(),
        vaultApi.getApplications(),
      ]);
      setKeys(keysRes.keys);
      setApplications(appsRes.applications);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load access keys.');
    } finally {
      if (!silent) setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
    const onTelemetry = () => {
      loadData(true);
    };
    window.addEventListener('tv-cloud-telemetry-updated', onTelemetry);
    return () => {
      window.removeEventListener('tv-cloud-telemetry-updated', onTelemetry);
    };
  }, []);

  useEffect(() => {
    if (initialAppFilter) setAppFilter(initialAppFilter);
  }, [initialAppFilter]);

  const filteredKeys = useMemo(() => {
    return keys.filter((k) => {
      if (appFilter !== 'all' && k.appId !== appFilter) return false;
      if (statusFilter !== 'all' && k.status !== statusFilter) return false;
      return true;
    });
  }, [keys, appFilter, statusFilter]);

  async function handleRevoke(key: KeySummary) {
    setNotice(null);
    try {
      const res = await vaultApi.revokeKey(key.keyId);
      if (isFirebaseAdminConnected()) {
        try {
          await revokeKeyStatusInFirestore(res.key || key);
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore key revoke sync skipped:', syncErr);
        }
      }
      setNotice(`Revoked ${key.maskedKey} and terminated its active sessions.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed.');
    }
  }

  async function handleDelete(key: KeySummary) {
    setNotice(null);
    try {
      const delRes = await vaultApi.deleteKey(key.keyId);
      if (isFirebaseAdminConnected()) {
        try {
          await deleteKeyStatusFromFirestore(
            key.keyId,
            delRes.deletedLookupId || key.lookupId || key.offlineEnvelope?.lookupId
          );
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore key delete sync skipped:', syncErr);
        }
      }
      setNotice(`Deleted key ${key.maskedKey}. Application "${key.appName}" remains intact.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deletion failed.');
    }
  }

  async function handleReplacementKey(key: KeySummary) {
    setNotice(null);
    setError(null);
    try {
      const durationMs = Math.max(60_000, Date.parse(key.expiresAt) - Date.parse(key.activatesAt));
      const durationMinutes =
        key.durationMinutes ?? Math.max(1, Math.round((key.durationMs || durationMs) / 60_000));
      const res = await vaultApi.generateKey(key.appId, {
        label: `${key.label} (Replacement)`,
        durationMinutes,
        usagePolicy: key.usagePolicy,
        maxSessions: key.maxSessions,
        maxUsers: key.maxUsers,
        maxUsesPerDevice: key.maxUsesPerDevice,
        deviceRestriction: key.deviceRestriction,
      });
      if (isFirebaseAdminConnected() && res.key) {
        try {
          const synced = await syncKeyStatusToFirestore(res.key);
          if (synced) {
            await vaultApi.markKeysCloudSynced([res.key.keyId]);
          }
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore replacement key sync skipped:', syncErr);
        }
      }
      setReplacementSecret({
        plaintextKey: res.plaintextKey,
        appName: key.appName,
        maskedKey: res.key.maskedKey,
      });
      await loadData(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate replacement key.');
    }
  }

  async function handleRevokeDeviceFromEvent(key: KeySummary, ev: KeyUsageEvent) {
    if (!ev.deviceId) return;
    setNotice(null);
    setError(null);
    try {
      const res = await vaultApi.revokeDevice({
        appId: key.appId,
        deviceId: ev.deviceId,
        deviceLabel: ev.deviceLabel || ev.clientFingerprint,
        sessionId: ev.sessionId,
        reason: `Revoked from Key Usage History (${key.maskedKey})`,
      });
      if (isFirebaseAdminConnected()) {
        try {
          await revokeDeviceInFirestore({
            appId: key.appId,
            deviceId: ev.deviceId,
            deviceLabel: ev.deviceLabel || ev.clientFingerprint,
            reason: `Revoked from Key Usage History (${key.maskedKey})`,
            revokedSessionIds: res.revokedSessionIds,
          });
          await hydrateAndSyncVaultWithFirestore(vaultApi);
        } catch (syncErr) {
          console.warn('Firestore device revoke sync skipped:', syncErr);
        }
      }
      setNotice(`Revoked device ${ev.deviceLabel || ev.deviceId} for "${key.appName}".`);
      await loadData(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device revocation failed.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-[#1A1F2B] pb-6">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            Access Key Management
          </h1>
          <p className="text-sm text-slate-400">
            Revoke, delete, audit usage history, or issue replacement credentials per application.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('key-generator')}
          className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <KeyRound className="w-4 h-4" />
          Generate Access Key
        </button>
      </div>

      <CloudSyncBanner onSynced={loadData} />

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Filter keys by application"
            value={appFilter}
            onChange={(e) => setAppFilter(e.target.value)}
            className="bg-[#0C0E13] border border-[#1E2430] rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
          >
            <option value="all">All Applications ({applications.length})</option>
            {applications.map((app) => (
              <option key={app.appId} value={app.appId}>
                {app.displayName}
              </option>
            ))}
          </select>

          <div className="inline-flex flex-wrap bg-[#0C0E13] border border-[#1E2430] rounded-lg p-1 gap-1">
            {(['all', 'active', 'scheduled', 'expired', 'revoked', 'exhausted'] as const).map((st) => (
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
                {st === 'all' ? 'All' : statusLabelText(st)}
              </button>
            ))}
          </div>
        </div>

        <button
          type="button"
          onClick={() => loadData()}
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs text-slate-300 bg-[#0C0E13] border border-[#1E2430] rounded-lg hover:bg-[#151922] whitespace-nowrap"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh IST State
        </button>
      </div>

      {replacementSecret && (
        <div className="bg-[#0A1310] border border-emerald-500/40 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-emerald-400">
              Replacement Key Issued for {replacementSecret.appName} (Shown Once)
            </span>
            <button
              type="button"
              onClick={() => setReplacementSecret(null)}
              className="text-xs text-slate-400 hover:text-slate-100"
            >
              Dismiss
            </button>
          </div>
          <code className="block bg-[#050507] border border-[#1E2430] rounded px-3 py-2 text-xs font-mono text-emerald-300 select-all">
            {replacementSecret.plaintextKey}
          </code>
        </div>
      )}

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
        ) : filteredKeys.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-400">
            No access keys match the current filter.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2430] text-slate-400">
                  <th className="py-2.5 pr-2.5 font-medium">Key / Label</th>
                  <th className="py-2.5 pr-2.5 font-medium">Application</th>
                  <th className="py-2.5 pr-2.5 font-medium">Status</th>
                  <th className="py-2.5 pr-2.5 font-medium">Users</th>
                  <th className="py-2.5 pr-2.5 font-medium">Logins / Limit</th>
                  <th className="py-2.5 pr-2.5 font-medium">Window (IST)</th>
                  <th className="py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#181D27] font-mono tabular-nums">
                {filteredKeys.map((k) => (
                  <tr key={k.keyId} className="hover:bg-[#10131A]">
                    <td className="py-3 pr-2.5 whitespace-nowrap">
                      <div className="text-slate-200">{k.maskedKey}</div>
                      {k.label && (
                        <div className="text-[11px] font-sans text-slate-400 max-w-[230px] truncate" title={k.label}>
                          {k.label}
                        </div>
                      )}
                    </td>
                    <td className="py-3 pr-2.5 font-sans max-w-[125px]">
                      <button
                        type="button"
                        onClick={() => onNavigate('app-details', k.appId)}
                        title={k.appName}
                        className="text-emerald-400 hover:underline text-left truncate block max-w-full"
                      >
                        {k.appName}
                      </button>
                    </td>
                    <td className="py-3 pr-2.5 whitespace-nowrap">
                      <div className={`font-medium ${statusTextColor(k.status)}`}>
                        {statusLabelText(k.status)}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {k.timingMode !== 'fixed_window' && (k.boundDevicesCount ?? 0) === 0 && k.status === 'active'
                          ? `${k.durationMinutes ?? Math.max(1, Math.round((k.durationMs || 60_000) / 60_000))}m ready`
                          : formatRemaining(k.remainingSeconds)}
                      </div>
                    </td>
                    <td className="py-3 pr-2.5 text-emerald-300 whitespace-nowrap">
                      {k.boundDevicesCount ?? 0}/{k.maxUsers ?? 1}
                    </td>
                    <td className="py-3 pr-2.5 text-slate-300 whitespace-nowrap">
                      {k.usageCount} · {k.maxUsesPerDevice === 0 ? '∞/dev' : `${k.maxUsesPerDevice}/dev`}
                    </td>
                    <td className="py-3 pr-2.5 text-[11px] leading-tight text-slate-400 whitespace-nowrap">
                      {k.timingMode === 'fixed_window' ? (
                        <>
                          <div>{formatIstShort(k.activatesAt)}</div>
                          <div className="text-slate-500">→ {formatIstShort(k.expiresAt)}</div>
                        </>
                      ) : (
                        <>
                          <div className="text-slate-300">
                            {k.durationMinutes ?? Math.max(1, Math.round((k.durationMs || 60_000) / 60_000))}m / device
                          </div>
                          <div className="text-slate-500">Starts on 1st unlock</div>
                        </>
                      )}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap space-x-1">
                      <button
                        type="button"
                        onClick={() => setHistoryKey(k)}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-sans bg-[#151922] text-slate-300 rounded hover:bg-[#1E2430]"
                      >
                        <History className="w-3 h-3" />
                        Usage
                      </button>
                      <button
                        type="button"
                        onClick={() => handleReplacementKey(k)}
                        className="px-2 py-1 text-[11px] font-sans bg-[#151922] text-emerald-300 rounded hover:bg-[#1E2430]"
                      >
                        Replace
                      </button>
                      {k.status !== 'revoked' && (
                        <button
                          type="button"
                          onClick={() => handleRevoke(k)}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-sans bg-amber-950/40 text-amber-300 border border-amber-900/50 rounded hover:bg-amber-900/40"
                        >
                          <ShieldOff className="w-3 h-3" />
                          Revoke
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => handleDelete(k)}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40"
                      >
                        <Trash2 className="w-3 h-3" />
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {historyKey && (() => {
        const activeHistoryKey = keys.find((k) => k.keyId === historyKey.keyId) || historyKey;
        return (
          <div
            className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4"
            role="dialog"
            aria-modal="true"
          >
            <div className="w-full max-w-lg bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-base font-semibold text-slate-100">
                  Usage History · {activeHistoryKey.maskedKey}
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
                    {activeHistoryKey.boundDevices.map((dev) => (
                      <div key={dev.deviceId} className="py-2 flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 space-y-0.5">
                          <div className="text-slate-200 truncate">{dev.deviceLabel}</div>
                          <div className="text-[11px] font-mono text-slate-500">
                            {dev.deviceId} · Logins:{' '}
                            <span className="text-emerald-300">
                              {dev.usageCount}/{activeHistoryKey.maxUsesPerDevice === 0 ? '∞' : activeHistoryKey.maxUsesPerDevice}
                            </span>{' '}
                            · Last: {formatIstShort(dev.lastUnlockedAt)}
                            {dev.expiresAt && (
                              <>
                                {' '}
                                · Exp: {formatIstShort(dev.expiresAt)} (
                                {typeof dev.remainingSeconds === 'number'
                                  ? formatRemaining(dev.remainingSeconds)
                                  : '—'}
                                )
                              </>
                            )}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            handleRevokeDeviceFromEvent(activeHistoryKey, {
                              eventId: dev.deviceId,
                              timestamp: dev.lastUnlockedAt,
                              action: 'unlocked',
                              deviceId: dev.deviceId,
                              deviceLabel: dev.deviceLabel,
                              sourceOrigin: dev.sourceOrigin,
                              detail: '',
                            })
                          }
                          className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40 shrink-0"
                        >
                          <MonitorOff className="w-3 h-3" />
                          Revoke Device
                        </button>
                      </div>
                    ))}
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
                        {ev.deviceId && (
                          <button
                            type="button"
                            onClick={() => handleRevokeDeviceFromEvent(activeHistoryKey, ev)}
                            className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-sans bg-red-950/40 text-red-300 border border-red-900/50 rounded hover:bg-red-900/40"
                          >
                            <MonitorOff className="w-3 h-3" />
                            Revoke Device
                          </button>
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
    </div>
  );
}
