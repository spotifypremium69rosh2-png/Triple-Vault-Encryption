import React, { useEffect, useState } from 'react';
import { Upload } from 'lucide-react';
import { KeyGeneratorPanel } from '../components/KeyGeneratorPanel.tsx';
import { ApplicationSummary, vaultApi } from '../lib/api.ts';
import type { VaultRoute } from './DashboardPage.tsx';

interface KeyGeneratorPageProps {
  onNavigate: (route: VaultRoute, appId?: string) => void;
}

export function KeyGeneratorPage({ onNavigate }: KeyGeneratorPageProps) {
  const [applications, setApplications] = useState<ApplicationSummary[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    vaultApi
      .getApplications()
      .then((res) => setApplications(res.applications))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="max-w-3xl space-y-6">
      <div className="border-b border-[#1A1F2B] pb-6 space-y-1">
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          Access Key Generator
        </h1>
        <p className="text-sm text-slate-400">
          Generate independent temporary credentials for any previously encrypted application without re-uploading or re-encrypting.
        </p>
      </div>

      {loading ? (
        <div className="h-64 bg-[#0C0E13] border border-[#1E2430] rounded-xl animate-pulse" />
      ) : applications.length === 0 ? (
        <div className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-8 text-center space-y-3">
          <p className="text-sm text-slate-300">
            Encrypt at least one HTML or ZIP application before generating access keys.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('upload')}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400"
          >
            <Upload className="w-3.5 h-3.5" />
            Upload Application
          </button>
        </div>
      ) : (
        <div className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6">
          <KeyGeneratorPanel applications={applications} />
        </div>
      )}
    </div>
  );
}
