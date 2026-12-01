import React, { useEffect, useState } from 'react';
import { ArrowRight, KeyRound, Lock, Plus, ShieldCheck, Upload } from 'lucide-react';
import { DashboardSummary, vaultApi } from '../lib/api.ts';
import {
  formatIstTimeOnly,
  formatIstTimestamp,
  statusLabelText,
  statusTextColor,
} from '../components/VaultIcons.tsx';

export type VaultRoute =
  | 'dashboard'
  | 'library'
  | 'upload'
  | 'app-details'
  | 'encryption'
  | 'key-generator'
  | 'keys'
  | 'sessions'
  | 'logs'
  | 'settings';

interface DashboardPageProps {
  onNavigate: (route: VaultRoute, appId?: string) => void;
}

export function DashboardPage({ onNavigate }: DashboardPageProps) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    function loadDashboard() {
      vaultApi
        .getDashboard()
        .then((data) => {
          if (active) setSummary(data);
        })
        .catch((err) => {
          if (active) setError(err instanceof Error ? err.message : 'Failed to load dashboard.');
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }
    loadDashboard();
    const onTelemetry = () => loadDashboard();
    window.addEventListener('tv-cloud-telemetry-updated', onTelemetry);
    return () => {
      active = false;
      window.removeEventListener('tv-cloud-telemetry-updated', onTelemetry);
    };
  }, []);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="h-8 w-56 bg-[#11141B] rounded animate-pulse" />
        <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
          {Array.from({ length: 6 }).map((_, idx) => (
            <div key={idx} className="h-24 bg-[#0C0E13] border border-[#1E2430] rounded-xl" />
          ))}
        </div>
      </div>
    );
  }

  if (error || !summary) {
    return (
      <div className="bg-[#0C0E13] border border-red-900/50 rounded-xl p-6 text-sm text-red-400">
        {error || 'Dashboard data unavailable.'}
      </div>
    );
  }

  const metrics = [
    { label: 'Encrypted Apps', value: summary.totalApplications, tone: 'text-slate-50', route: 'library' as VaultRoute },
    { label: 'Total Keys', value: summary.totalKeys, tone: 'text-slate-50', route: 'keys' as VaultRoute },
    { label: 'Active Keys', value: summary.activeKeys, tone: 'text-emerald-400', route: 'keys' as VaultRoute },
    { label: 'Expired Keys', value: summary.expiredKeys, tone: 'text-slate-300', route: 'keys' as VaultRoute },
    { label: 'Revoked Keys', value: summary.revokedKeys, tone: summary.revokedKeys > 0 ? 'text-red-400' : 'text-slate-400', route: 'keys' as VaultRoute },
    { label: 'Active Sessions', value: summary.activeSessions, tone: summary.activeSessions > 0 ? 'text-emerald-400' : 'text-slate-300', route: 'sessions' as VaultRoute },
  ];

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-[#1A1F2B] pb-6">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            Vault Operations Overview
          </h1>
          <p className="text-sm text-slate-400 font-mono tabular-nums">
            Authoritative IST: {formatIstTimestamp(summary.serverUtc)} · Master Key:{' '}
            {summary.activeMasterKey.fingerprint.slice(0, 12)}
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('upload')}
          className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <Upload className="w-4 h-4" />
          Upload &amp; Encrypt App
        </button>
      </div>

      {/* 6-metric overview grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {metrics.map((item) => (
          <button
            key={item.label}
            type="button"
            onClick={() => onNavigate(item.route)}
            className="text-left bg-[#0C0E13] border border-[#1E2430] hover:border-slate-600 rounded-xl p-4 transition-colors"
          >
            <div className="text-xs text-slate-400 mb-2">{item.label}</div>
            <div className={`text-2xl font-semibold font-mono tabular-nums ${item.tone}`}>
              {item.value}
            </div>
          </button>
        ))}
      </div>

      {/* Quick actions row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('library')}
          className="flex items-center justify-between bg-[#0C0E13] border border-[#1E2430] hover:border-emerald-500/40 rounded-xl p-5 text-left transition-colors"
        >
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Lock className="w-4 h-4 text-emerald-400" />
              <span>Application Library</span>
            </div>
            <p className="text-xs text-slate-400">
              Inspect encrypted packages, download launchers, or manage apps
            </p>
          </div>
          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('key-generator')}
          className="flex items-center justify-between bg-[#0C0E13] border border-[#1E2430] hover:border-emerald-500/40 rounded-xl p-5 text-left transition-colors"
        >
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <KeyRound className="w-4 h-4 text-emerald-400" />
              <span>Generate Access Key</span>
            </div>
            <p className="text-xs text-slate-400">
              Issue new timed credentials for any existing encrypted app
            </p>
          </div>
          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('encryption')}
          className="flex items-center justify-between bg-[#0C0E13] border border-[#1E2430] hover:border-emerald-500/40 rounded-xl p-5 text-left transition-colors"
        >
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Encryption Integrity</span>
            </div>
            <p className="text-xs text-slate-400">
              Verify AES-256-GCM tags, AAD metadata, and tamper protection
            </p>
          </div>
          <ArrowRight className="w-4 h-4 text-slate-500 shrink-0" />
        </button>
      </div>

      {/* Recent Operations & Security Audit Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">Recent Encryption Operations</h2>
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="text-xs text-emerald-400 hover:text-emerald-300 whitespace-nowrap"
            >
              View All Logs
            </button>
          </div>

          {summary.recentOperations.length === 0 ? (
            <div className="py-8 text-center space-y-3">
              <p className="text-sm text-slate-400">No cryptographic operations recorded yet.</p>
              <button
                type="button"
                onClick={() => onNavigate('upload')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430]"
              >
                <Plus className="w-3.5 h-3.5" />
                Encrypt First HTML Application
              </button>
            </div>
          ) : (
            <div className="divide-y divide-[#181D27]">
              {summary.recentOperations.slice(0, 6).map((op) => (
                <div key={op.opId} className="py-3 flex items-start justify-between gap-4">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-2 text-xs font-mono">
                      <span className={statusTextColor(op.status)}>
                        {statusLabelText(op.operationType)}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-400 tabular-nums">{op.durationMs} ms</span>
                    </div>
                    <p className="text-xs text-slate-300 truncate">{op.detail}</p>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                    {formatIstTimeOnly(op.timestamp)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">Recent Security Audit Events</h2>
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="text-xs text-emerald-400 hover:text-emerald-300 whitespace-nowrap"
            >
              Audit Trail
            </button>
          </div>

          {summary.recentLogs.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-400">
              No administrative or access events recorded yet.
            </p>
          ) : (
            <div className="divide-y divide-[#181D27]">
              {summary.recentLogs.slice(0, 6).map((log) => (
                <div key={log.logId} className="py-3 flex items-start justify-between gap-4">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-2 text-xs font-mono">
                      <span className={statusTextColor(log.severity)}>{log.eventType}</span>
                    </div>
                    <p className="text-xs text-slate-300 truncate">{log.message}</p>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0">
                    {formatIstTimeOnly(log.timestamp)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
