import React, { useMemo, useState } from 'react';
import { Check, Cloud, Copy, KeyRound, ShieldAlert } from 'lucide-react';
import { ApplicationSummary, KeySummary, KeyUsagePolicy, vaultApi } from '../lib/api.ts';
import {
  hydrateAndSyncVaultWithFirestore,
  isFirebaseAdminConnected,
  signInFirebaseAdmin,
  syncKeyStatusToFirestore,
} from '../lib/firebase.ts';
import { CloudSyncBanner } from './CloudSyncBanner.tsx';
import {
  formatIstTimestamp,
  parseIstInputsToIso,
  toIstDateTimeInputs,
} from './VaultIcons.tsx';

const DURATION_PRESETS = [
  { label: '1 min', minutes: 1 },
  { label: '5 min', minutes: 5 },
  { label: '10 min', minutes: 10 },
  { label: '30 min', minutes: 30 },
  { label: '1 hour', minutes: 60 },
  { label: '6 hours', minutes: 360 },
  { label: '12 hours', minutes: 720 },
  { label: '24 hours', minutes: 1440 },
  { label: '7 days', minutes: 10080 },
] as const;

const USER_PRESETS = [1, 5, 10, 25, 50] as const;

interface KeyGeneratorPanelProps {
  applications: ApplicationSummary[];
  fixedAppId?: string;
  onKeyCreated?: (created: KeySummary) => void;
}

export function KeyGeneratorPanel({
  applications,
  fixedAppId,
  onKeyCreated,
}: KeyGeneratorPanelProps) {
  const [selectedAppId, setSelectedAppId] = useState<string>(
    fixedAppId || applications[0]?.appId || ''
  );
  const [mode, setMode] = useState<'preset' | 'custom_minutes' | 'explicit_window'>('preset');
  const [presetMinutes, setPresetMinutes] = useState<number>(60);
  const [customMinutes, setCustomMinutes] = useState<string>('45');

  const nowParts = useMemo(() => toIstDateTimeInputs(Date.now()), []);
  const laterParts = useMemo(
    () => toIstDateTimeInputs(Date.now() + 60 * 60_000),
    []
  );

  const [activationDate, setActivationDate] = useState<string>(nowParts.dateStr);
  const [activationTime, setActivationTime] = useState<string>(nowParts.timeStr);
  const [expirationDate, setExpirationDate] = useState<string>(laterParts.dateStr);
  const [expirationTime, setExpirationTime] = useState<string>(laterParts.timeStr);

  const [maxUsers, setMaxUsers] = useState<string>('10');
  const [perDeviceMode, setPerDeviceMode] = useState<'unlimited' | 'one_time' | 'custom'>('unlimited');
  const [customUsesPerDevice, setCustomUsesPerDevice] = useState<string>('3');
  const [label, setLabel] = useState<string>('');
  const [deviceRestriction, setDeviceRestriction] = useState<string>('');

  const [submitting, setSubmitting] = useState(false);
  const [syncingNow, setSyncingNow] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<{
    plaintextKey: string;
    key: KeySummary;
    cloudSynced: boolean;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const targetAppId = fixedAppId || selectedAppId;
  const parsedMaxUsers = Math.max(1, Math.min(1000, Math.round(Number(maxUsers) || 1)));
  const resolvedMaxUsesPerDevice =
    perDeviceMode === 'unlimited'
      ? 0
      : perDeviceMode === 'one_time'
        ? 1
        : Math.max(1, Math.min(1000, Math.round(Number(customUsesPerDevice) || 1)));
  const resolvedUsagePolicy: KeyUsagePolicy =
    parsedMaxUsers === 1 && resolvedMaxUsesPerDevice === 1 ? 'one_time' : 'multi_use';

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!targetAppId) {
      setError('Select an encrypted application first.');
      return;
    }
    if (!Number.isFinite(Number(maxUsers)) || Number(maxUsers) < 1 || Number(maxUsers) > 1000) {
      setError('Max users (devices) must be between 1 and 1000.');
      return;
    }
    if (
      perDeviceMode === 'custom' &&
      (!Number.isFinite(Number(customUsesPerDevice)) || Number(customUsesPerDevice) < 1 || Number(customUsesPerDevice) > 1000)
    ) {
      setError('Max usage per bound device must be between 1 and 1000.');
      return;
    }
    setError(null);
    setSubmitting(true);
    setCopied(false);

    try {
      let durationMinutes: number | undefined;
      let activatesAt: string | undefined;
      let expiresAt: string | undefined;

      if (mode === 'preset') {
        durationMinutes = presetMinutes;
      } else if (mode === 'custom_minutes') {
        const parsed = Number(customMinutes);
        if (!Number.isFinite(parsed) || parsed <= 0) {
          throw new Error('Custom duration must be greater than 0 minutes.');
        }
        durationMinutes = parsed;
      } else {
        activatesAt = parseIstInputsToIso(activationDate, activationTime);
        expiresAt = parseIstInputsToIso(expirationDate, expirationTime);
      }

      const res = await vaultApi.generateKey(targetAppId, {
        label: label.trim() || undefined,
        durationMinutes,
        activatesAt,
        expiresAt,
        usagePolicy: resolvedUsagePolicy,
        maxUsers: parsedMaxUsers,
        maxUsesPerDevice: resolvedMaxUsesPerDevice,
        deviceRestriction: deviceRestriction.trim() || undefined,
      });

      let syncedOk = false;
      if (isFirebaseAdminConnected() && res.key) {
        try {
          syncedOk = await syncKeyStatusToFirestore(res.key);
          if (syncedOk) {
            await vaultApi.markKeysCloudSynced([res.key.keyId]);
          }
          hydrateAndSyncVaultWithFirestore(vaultApi).catch((syncErr) => {
            console.warn('Full cloud backup after key creation skipped:', syncErr);
          });
        } catch (syncErr) {
          console.warn('Firestore key sync skipped:', syncErr);
        }
      }

      setRevealedSecret({ ...res, cloudSynced: syncedOk });
      setLabel('');
      onKeyCreated?.(res.key);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate access key.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSyncNow() {
    if (!revealedSecret) return;
    setSyncingNow(true);
    setError(null);
    try {
      await signInFirebaseAdmin();
      await hydrateAndSyncVaultWithFirestore(vaultApi);
      window.dispatchEvent(new CustomEvent('tv-cloud-telemetry-updated'));
      setRevealedSecret((prev) => (prev ? { ...prev, cloudSynced: true } : prev));
      onKeyCreated?.(revealedSecret.key);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud sync failed.');
    } finally {
      setSyncingNow(false);
    }
  }

  async function handleCopy() {
    if (!revealedSecret) return;
    try {
      await navigator.clipboard.writeText(revealedSecret.plaintextKey);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="space-y-6">
      <CloudSyncBanner />
      {revealedSecret && (
        <div
          className="bg-[#07110D] border-t border-b border-emerald-500/40 py-4 px-4 space-y-3"
          data-testid="one-time-key-reveal"
        >
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <p className="text-sm font-semibold text-emerald-400">
                Access Key Finalized in Database — Shown Once Only
              </p>
              <p className="text-xs text-slate-400">
                Copy and deliver this credential now. Only a salted cryptographic verifier is stored on the server.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setRevealedSecret(null)}
              className="text-xs text-slate-400 hover:text-slate-200 whitespace-nowrap shrink-0"
            >
              Dismiss
            </button>
          </div>

          <div className="flex items-center gap-3 bg-[#050507] rounded-lg px-3.5 py-2.5">
            <code
              className="flex-1 text-sm font-mono text-emerald-300 select-all break-all"
              data-testid="generated-plaintext-key"
            >
              {revealedSecret.plaintextKey}
            </code>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-emerald-500 text-slate-950 rounded-md hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy Key'}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400 font-mono tabular-nums">
            <span>Bound App: {revealedSecret.key.appName}</span>
            <span aria-hidden="true">·</span>
            <span>Users: {revealedSecret.key.maxUsers} device{revealedSecret.key.maxUsers === 1 ? '' : 's'}</span>
            <span aria-hidden="true">·</span>
            <span>
              Per Device:{' '}
              {revealedSecret.key.maxUsesPerDevice === 0
                ? 'Unlimited until expiry'
                : `${revealedSecret.key.maxUsesPerDevice} use${revealedSecret.key.maxUsesPerDevice === 1 ? '' : 's'}`}
            </span>
            <span aria-hidden="true">·</span>
            {revealedSecret.key.timingMode === 'fixed_window' ? (
              <span>Expires: {formatIstTimestamp(revealedSecret.key.expiresAt)}</span>
            ) : (
              <span>
                Timer: {revealedSecret.key.durationMinutes ?? Math.max(1, Math.round((revealedSecret.key.durationMs || 60_000) / 60_000))}m / device (starts on 1st unlock)
              </span>
            )}
          </div>

          {revealedSecret.cloudSynced ? (
            <p className="text-xs text-emerald-300 flex items-center gap-1.5">
              <Cloud className="w-3.5 h-3.5 shrink-0" />
              Synced to Cloud Database — already-downloaded and newly downloaded Protected HTML files can unlock &amp; bind devices immediately.
            </p>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2 bg-amber-950/30 border border-amber-500/30 rounded-lg px-3 py-2 text-xs text-amber-200">
              <span>
                Connect Cloud Sync so already-downloaded Protected HTML files can unlock with this key without re-downloading.
              </span>
              <button
                type="button"
                onClick={handleSyncNow}
                disabled={syncingNow}
                className="px-3 py-1 font-semibold bg-amber-500 text-slate-950 rounded hover:bg-amber-400 disabled:opacity-50 whitespace-nowrap"
              >
                {syncingNow ? 'Syncing...' : 'Sync Key to Cloud'}
              </button>
            </div>
          )}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-6">
        {!fixedAppId && (
          <div>
            <label
              htmlFor="keygen-app-select"
              className="block text-xs font-medium text-slate-300 mb-2"
            >
              Target Encrypted Application
            </label>
            <select
              id="keygen-app-select"
              value={selectedAppId}
              onChange={(e) => setSelectedAppId(e.target.value)}
              className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              required
            >
              {applications.length === 0 ? (
                <option value="">No encrypted applications available</option>
              ) : (
                applications.map((app) => (
                  <option key={app.appId} value={app.appId}>
                    {app.displayName} ({app.appId})
                  </option>
                ))
              )}
            </select>
          </div>
        )}

        {/* Step 1: Set Time */}
        <div className="bg-[#07090D] border border-[#1B2130] rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="text-[11px] font-mono uppercase tracking-wider text-emerald-400">
                Step 1 · Set Time
              </span>
              <p className="text-xs text-slate-400">
                Presets &amp; Custom Minutes start each bound device&apos;s countdown only when that device first unlocks. Use Schedule IST Window for a fixed clock deadline.
              </p>
            </div>
            <div className="inline-flex flex-wrap max-w-full bg-[#050608] border border-[#1E2430] rounded-lg p-1 gap-1">
              <button
                type="button"
                onClick={() => setMode('preset')}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'preset'
                    ? 'bg-[#191E28] text-emerald-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Presets
              </button>
              <button
                type="button"
                onClick={() => setMode('custom_minutes')}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'custom_minutes'
                    ? 'bg-[#191E28] text-emerald-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Custom Minutes
              </button>
              <button
                type="button"
                onClick={() => setMode('explicit_window')}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'explicit_window'
                    ? 'bg-[#191E28] text-emerald-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Schedule IST Window
              </button>
            </div>
          </div>

          {mode === 'preset' && (
            <div className="grid grid-cols-3 sm:grid-cols-5 gap-2">
              {DURATION_PRESETS.map((preset) => (
                <button
                  key={preset.minutes}
                  type="button"
                  onClick={() => setPresetMinutes(preset.minutes)}
                  className={`px-3 py-2 text-xs font-mono rounded-lg border transition-colors whitespace-nowrap ${
                    presetMinutes === preset.minutes
                      ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300'
                      : 'bg-[#050608] border-[#1E2430] text-slate-300 hover:border-slate-600'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          )}

          {mode === 'custom_minutes' && (
            <div>
              <label
                htmlFor="keygen-custom-minutes"
                className="block text-xs font-medium text-slate-400 mb-1.5"
              >
                Duration in Minutes
              </label>
              <input
                id="keygen-custom-minutes"
                type="number"
                min="1"
                step="1"
                value={customMinutes}
                onChange={(e) => setCustomMinutes(e.target.value)}
                className="w-full bg-[#050608] border border-[#232938] rounded-lg px-3.5 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
          )}

          {mode === 'explicit_window' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-2">
                <label className="block text-xs font-medium text-slate-400">
                  Activation Date &amp; Time (IST)
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="date"
                    aria-label="Activation date"
                    value={activationDate}
                    onChange={(e) => setActivationDate(e.target.value)}
                    className="bg-[#050608] border border-[#232938] rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                    required
                  />
                  <input
                    type="time"
                    aria-label="Activation time"
                    value={activationTime}
                    onChange={(e) => setActivationTime(e.target.value)}
                    className="bg-[#050608] border border-[#232938] rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                    required
                  />
                </div>
              </div>
              <div className="space-y-2">
                <label className="block text-xs font-medium text-slate-400">
                  Expiration Date &amp; Time (IST)
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="date"
                    aria-label="Expiration date"
                    value={expirationDate}
                    onChange={(e) => setExpirationDate(e.target.value)}
                    className="bg-[#050608] border border-[#232938] rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                    required
                  />
                  <input
                    type="time"
                    aria-label="Expiration time"
                    value={expirationTime}
                    onChange={(e) => setExpirationTime(e.target.value)}
                    className="bg-[#050608] border border-[#232938] rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                    required
                  />
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Step 2: Set Users (Device Slots) */}
        <div className="bg-[#07090D] border border-[#1B2130] rounded-xl p-4 space-y-3">
          <div>
            <span className="text-[11px] font-mono uppercase tracking-wider text-emerald-400">
              Step 2 · Set Users (Bound Devices)
            </span>
            <p className="text-xs text-slate-400">
              Maximum distinct user devices that can bind to this key. Extra devices beyond this limit are blocked, while bound devices stay unlocked.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {USER_PRESETS.map((count) => (
              <button
                key={count}
                type="button"
                onClick={() => setMaxUsers(String(count))}
                className={`px-3 py-1.5 text-xs font-mono rounded-lg border transition-colors whitespace-nowrap ${
                  parsedMaxUsers === count
                    ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300'
                    : 'bg-[#050608] border-[#1E2430] text-slate-300 hover:border-slate-600'
                }`}
              >
                {count} {count === 1 ? 'User' : 'Users'}
              </button>
            ))}
            <div className="flex items-center gap-2 ml-auto">
              <label htmlFor="keygen-max-users" className="text-xs text-slate-400 whitespace-nowrap">
                Custom Users:
              </label>
              <input
                id="keygen-max-users"
                type="number"
                min="1"
                max="1000"
                step="1"
                value={maxUsers}
                onChange={(e) => setMaxUsers(e.target.value)}
                className="w-24 bg-[#050608] border border-[#232938] rounded-lg px-3 py-1.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
          </div>
        </div>

        {/* Step 3: Max Usage Per User / Device */}
        <div className="bg-[#07090D] border border-[#1B2130] rounded-xl p-4 space-y-3">
          <div>
            <span className="text-[11px] font-mono uppercase tracking-wider text-emerald-400">
              Step 3 · Max Usage Per User (Per Bound Device)
            </span>
            <p className="text-xs text-slate-400">
              Choose how many times each bound device can use this key before expiration.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => setPerDeviceMode('unlimited')}
              className={`px-3 py-2 text-xs font-medium rounded-lg border text-left transition-colors ${
                perDeviceMode === 'unlimited'
                  ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300'
                  : 'bg-[#050608] border-[#1E2430] text-slate-300 hover:border-slate-600'
              }`}
            >
              <div className="font-semibold">Unlimited Uses</div>
              <div className="text-[11px] text-slate-400">Repeat logins until expiry</div>
            </button>

            <button
              type="button"
              onClick={() => setPerDeviceMode('one_time')}
              className={`px-3 py-2 text-xs font-medium rounded-lg border text-left transition-colors ${
                perDeviceMode === 'one_time'
                  ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300'
                  : 'bg-[#050608] border-[#1E2430] text-slate-300 hover:border-slate-600'
              }`}
            >
              <div className="font-semibold">1 Time Only</div>
              <div className="text-[11px] text-slate-400">Single unlock per device</div>
            </button>

            <button
              type="button"
              onClick={() => setPerDeviceMode('custom')}
              className={`px-3 py-2 text-xs font-medium rounded-lg border text-left transition-colors ${
                perDeviceMode === 'custom'
                  ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300'
                  : 'bg-[#050608] border-[#1E2430] text-slate-300 hover:border-slate-600'
              }`}
            >
              <div className="font-semibold">Custom Limit / Device</div>
              <div className="text-[11px] text-slate-400">Set exact login cap per user</div>
            </button>
          </div>

          {perDeviceMode === 'custom' && (
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <label htmlFor="keygen-max-uses-per-device" className="text-xs font-medium text-slate-300 whitespace-nowrap">
                Max Logins Per Bound Device:
              </label>
              <input
                id="keygen-max-uses-per-device"
                type="number"
                min="1"
                max="1000"
                step="1"
                value={customUsesPerDevice}
                onChange={(e) => setCustomUsesPerDevice(e.target.value)}
                className="w-28 bg-[#050608] border border-[#232938] rounded-lg px-3 py-1.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
          )}

          <div
            className="bg-[#050608] border border-[#1E2430] rounded-lg px-3 py-2 text-xs font-mono text-emerald-300"
            data-testid="keygen-policy-summary"
          >
            Policy:{' '}
            {mode === 'explicit_window'
              ? 'Fixed IST schedule window'
              : `${mode === 'preset' ? `${presetMinutes}m` : `${customMinutes || 0}m`} per device starting on 1st unlock`}{' '}
            · Up to {parsedMaxUsers} device{parsedMaxUsers === 1 ? '' : 's'} can bind ·{' '}
            {resolvedMaxUsesPerDevice === 0
              ? 'Unlimited logins per bound device until expiration'
              : `Max ${resolvedMaxUsesPerDevice} login${resolvedMaxUsesPerDevice === 1 ? '' : 's'} per bound device`}
            {parsedMaxUsers > 1 ? ` · Device #${parsedMaxUsers + 1}+ blocked` : ''}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="keygen-label" className="block text-xs font-medium text-slate-300 mb-1.5">
              Key Label (Optional)
            </label>
            <input
              id="keygen-label"
              type="text"
              maxLength={100}
              placeholder="e.g., VIP 10-User Batch"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="keygen-device" className="block text-xs font-medium text-slate-300 mb-1.5">
              Client / User-Agent Filter (Optional)
            </label>
            <input
              id="keygen-device"
              type="text"
              maxLength={100}
              placeholder="e.g., Chrome or Desktop"
              value={deviceRestriction}
              onChange={(e) => setDeviceRestriction(e.target.value)}
              className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 text-xs text-red-400 bg-red-950/30 border border-red-900/50 rounded-lg px-3.5 py-2.5">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting || !targetAppId}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <KeyRound className="w-4 h-4" />
            {submitting ? 'Finalizing Key in Database...' : 'Generate & Finalize Key'}
          </button>
        </div>
      </form>
    </div>
  );
}
