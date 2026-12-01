import React, { useEffect, useMemo, useState } from 'react';
import {
  Download,
  ExternalLink,
  KeyRound,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { DeleteApplicationModal } from '../components/DeleteApplicationModal.tsx';
import {
  formatBytes,
  formatIstShort,
  statusLabelText,
  statusTextColor,
} from '../components/VaultIcons.tsx';
import { ApplicationSummary, vaultApi } from '../lib/api.ts';
import {
  deleteApplicationCompletelyFromFirestore,
  hydrateAndSyncVaultWithFirestore,
  isFirebaseAdminConnected,
} from '../lib/firebase.ts';
import type { VaultRoute } from './DashboardPage.tsx';

interface LibraryPageProps {
  onNavigate: (route: VaultRoute, appId?: string) => void;
}

export function LibraryPage({ onNavigate }: LibraryPageProps) {
  const [applications, setApplications] = useState<ApplicationSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'encrypted' | 'verified' | 'tampered'>('all');
  const [sortBy, setSortBy] = useState<'newest' | 'name' | 'keys' | 'size'>('newest');
  const [deleteTarget, setDeleteTarget] = useState<ApplicationSummary | null>(null);

  async function loadApps() {
    setLoading(true);
    setError(null);
    try {
      const res = await vaultApi.getApplications();
      setApplications(res.applications);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load application library.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadApps();
    const onTelemetry = () => {
      loadApps();
    };
    window.addEventListener('tv-cloud-telemetry-updated', onTelemetry);
    return () => {
      window.removeEventListener('tv-cloud-telemetry-updated', onTelemetry);
    };
  }, []);

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = applications.filter((app) => {
      if (statusFilter !== 'all' && app.encryptionStatus !== statusFilter) return false;
      if (!q) return true;
      return (
        app.displayName.toLowerCase().includes(q) ||
        app.originalFilename.toLowerCase().includes(q) ||
        app.appId.toLowerCase().includes(q)
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'name') return a.displayName.localeCompare(b.displayName);
      if (sortBy === 'keys') return b.totalKeys - a.totalKeys;
      if (sortBy === 'size') return b.packageSize - a.packageSize;
      return Date.parse(b.uploadedAt) - Date.parse(a.uploadedAt);
    });
  }, [applications, searchQuery, statusFilter, sortBy]);

  async function handleDownloadLauncher(app: ApplicationSummary) {
    setNotice(null);
    try {
      const { html, filename } = await vaultApi.fetchLauncherHtml(app.appId);
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(`Downloaded Protected HTML Launcher: ${filename}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    }
  }

  async function handleVerify(app: ApplicationSummary) {
    setNotice(null);
    try {
      const res = await vaultApi.verifyApplication(app.appId);
      setNotice(`${app.displayName}: ${res.message} (${res.durationMs} ms)`);
      if (isFirebaseAdminConnected()) {
        hydrateAndSyncVaultWithFirestore(vaultApi).catch((syncErr) => {
          console.warn('Cloud backup after verify skipped:', syncErr);
        });
      }
      await loadApps();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    }
  }

  async function handleConfirmDelete(appId: string) {
    const result = await vaultApi.deleteApplication(appId);
    if (isFirebaseAdminConnected()) {
      try {
        await deleteApplicationCompletelyFromFirestore({
          appId: result.deletedAppId || appId,
          packageId: result.deletedPackageId,
          keyIds: result.deletedKeyIds || [],
          lookupIds: result.deletedLookupIds || [],
        });
      } catch (syncErr) {
        console.warn('Firestore full app delete sync skipped:', syncErr);
      }
    }
    setDeleteTarget(null);
    setNotice(
      `Permanently deleted ${result.deletedAppId} (${result.revokedKeysCount} keys, ${result.terminatedSessionsCount} sessions purged).`
    );
    await loadApps();
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-[#1A1F2B] pb-6">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
            Encrypted Application Library
          </h1>
          <p className="text-sm text-slate-400">
            Select any stored application to generate independent keys without re-uploading or re-encrypting.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('upload')}
          className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <Upload className="w-4 h-4" />
          Upload Application
        </button>
      </div>

      {/* Search, filter & sort toolbar */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            aria-label="Search applications"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by name, filename, or App ID..."
            className="w-full bg-[#0C0E13] border border-[#1E2430] rounded-lg pl-10 pr-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex bg-[#0C0E13] border border-[#1E2430] rounded-lg p-1 gap-1">
            {(['all', 'encrypted', 'verified', 'tampered'] as const).map((status) => (
              <button
                key={status}
                type="button"
                onClick={() => setStatusFilter(status)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  statusFilter === status
                    ? 'bg-[#191E28] text-emerald-400'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {status === 'all' ? 'All' : statusLabelText(status)}
              </button>
            ))}
          </div>

          <select
            aria-label="Sort applications"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'newest' | 'name' | 'keys' | 'size')}
            className="bg-[#0C0E13] border border-[#1E2430] rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500"
          >
            <option value="newest">Sort: Newest</option>
            <option value="name">Sort: Name (A-Z)</option>
            <option value="keys">Sort: Most Keys</option>
            <option value="size">Sort: Largest Package</option>
          </select>
        </div>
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

      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-44 bg-[#0C0E13] border border-[#1E2430] rounded-xl animate-pulse" />
          ))}
        </div>
      ) : filteredApps.length === 0 ? (
        <div className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-10 text-center space-y-3">
          <p className="text-sm text-slate-300">
            {applications.length === 0
              ? 'Your encrypted application library is empty.'
              : 'No encrypted applications match your current search or filter.'}
          </p>
          <p className="text-xs text-slate-500">
            Upload an HTML file or ZIP package to encrypt it once with AES-256-GCM, Emoji encoding, and Triple Base64.
          </p>
          {applications.length === 0 && (
            <button
              type="button"
              onClick={() => onNavigate('upload')}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400"
            >
              <Upload className="w-3.5 h-3.5" />
              Encrypt First Application
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4" data-testid="application-library-grid">
          {filteredApps.map((app) => (
            <article
              key={app.appId}
              className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 flex flex-col justify-between gap-4"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h2 className="text-base font-semibold text-slate-100 truncate">
                      {app.displayName}
                    </h2>
                    <p className="text-xs text-slate-400 font-mono truncate">
                      {app.originalFilename} · {app.appId}
                    </p>
                  </div>
                  <span className={`text-xs font-mono font-medium shrink-0 ${statusTextColor(app.encryptionStatus)}`}>
                    {statusLabelText(app.encryptionStatus)}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400 font-mono tabular-nums">
                  <span>Type: {app.packageType.toUpperCase()}</span>
                  <span aria-hidden="true">·</span>
                  <span>Vault Size: {formatBytes(app.packageSize)}</span>
                  <span aria-hidden="true">·</span>
                  <span>Uploaded: {formatIstShort(app.uploadedAt)}</span>
                </div>

                <div className="grid grid-cols-4 gap-2 border-t border-b border-[#181D27] py-2.5 text-xs font-mono tabular-nums">
                  <div>
                    <div className="text-slate-500">Total Keys</div>
                    <div className="text-slate-100 font-semibold">{app.totalKeys}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Active</div>
                    <div className="text-emerald-400 font-semibold">{app.activeKeys}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Expired</div>
                    <div className="text-slate-300 font-semibold">{app.expiredKeys}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Revoked</div>
                    <div className="text-red-400 font-semibold">{app.revokedKeys}</div>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => onNavigate('app-details', app.appId)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  Open Details
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('app-details', app.appId)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] transition-colors whitespace-nowrap shrink-0"
                >
                  <KeyRound className="w-3.5 h-3.5 text-emerald-400" />
                  Generate Key
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('keys', app.appId)}
                  className="px-3 py-1.5 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] transition-colors whitespace-nowrap shrink-0"
                >
                  View Keys
                </button>
                <button
                  type="button"
                  onClick={() => handleDownloadLauncher(app)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  Protected HTML
                </button>
                <button
                  type="button"
                  onClick={() => handleVerify(app)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] transition-colors whitespace-nowrap shrink-0"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Verify
                </button>
                <button
                  type="button"
                  aria-label={`Delete ${app.displayName}`}
                  onClick={() => setDeleteTarget(app)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-red-950/40 text-red-300 border border-red-900/50 rounded-lg hover:bg-red-900/50 transition-colors whitespace-nowrap shrink-0 ml-auto"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Delete
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      <DeleteApplicationModal
        application={deleteTarget}
        onCancel={() => setDeleteTarget(null)}
        onConfirmDelete={handleConfirmDelete}
      />
    </div>
  );
}
