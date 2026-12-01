import React, { useEffect, useState } from 'react';
import { AlertOctagon, ShieldCheck } from 'lucide-react';
import { ApplicationSummary, vaultApi } from '../lib/api.ts';
import { formatBytes, statusLabelText, statusTextColor } from '../components/VaultIcons.tsx';

export function EncryptionManagerPage() {
  const [applications, setApplications] = useState<ApplicationSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedAppId, setSelectedAppId] = useState('');
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    tampered: boolean;
    message: string;
    durationMs: number;
    cipherSha256Match: boolean;
  } | null>(null);
  const [tamperLauncherHtml, setTamperLauncherHtml] = useState<string | null>(null);

  async function loadApps() {
    setLoading(true);
    try {
      const res = await vaultApi.getApplications();
      setApplications(res.applications);
      if (!selectedAppId && res.applications[0]) {
        setSelectedAppId(res.applications[0].appId);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadApps();
  }, []);

  async function handleVerify(appId: string) {
    const res = await vaultApi.verifyApplication(appId);
    setVerifyResult(res);
    await loadApps();
  }

  async function handleRunTamperTest(appId: string) {
    const res = await vaultApi.runTamperTest(appId);
    setVerifyResult(res);
  }

  async function handleOpenTamperedLauncher(appId: string) {
    const { html } = await vaultApi.fetchLauncherHtml(appId);
    // Modify credits marker by 1 character to verify self-integrity destruction behavior
    const tampered = html.replace('id="tv-credits-brand" class="tv-brand">TRIPLE VAULT<', 'id="tv-credits-brand" class="tv-brand">TRIPLE VAULX<');
    setTamperLauncherHtml(tampered);
  }

  return (
    <div className="space-y-6">
      <div className="border-b border-[#1A1F2B] pb-6 space-y-1">
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          Encryption Engine &amp; Integrity Manager
        </h1>
        <p className="text-sm text-slate-400">
          Inspect 5-layer transformation telemetry (AES-256-GCM · Bijective Emoji · Triple Base64) and verify tamper detection.
        </p>
      </div>

      {/* 5-Layer Architecture Summary */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
        {[
          { step: 'Layer 1', title: 'AES-256-GCM', desc: '256-bit DEK, 96-bit nonce, 128-bit auth tag, AAD metadata' },
          { step: 'Layer 2', title: 'Emoji Encoding', desc: 'Deterministic 256-byte bijective UTF-8 symbol transform' },
          { step: 'Layer 3', title: 'Base64 Pass 1', desc: 'Binary-safe UTF-8 Base64 encoding pass' },
          { step: 'Layer 4', title: 'Base64 Pass 2', desc: 'Second consecutive Base64 transformation' },
          { step: 'Layer 5', title: 'Base64 Pass 3', desc: 'Final canonical Base64 vault representation' },
        ].map((layer) => (
          <div key={layer.step} className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-4 space-y-1">
            <div className="text-xs font-mono text-emerald-400">{layer.step}</div>
            <div className="text-sm font-semibold text-slate-100">{layer.title}</div>
            <p className="text-xs text-slate-400 leading-relaxed">{layer.desc}</p>
          </div>
        ))}
      </div>

      {/* Interactive Verification & Tamper Testbench */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
        <h2 className="text-base font-semibold text-slate-100">
          Cryptographic Verification &amp; Tamper Detection
        </h2>

        {loading ? (
          <div className="h-24 bg-[#07080B] rounded-lg animate-pulse" />
        ) : applications.length === 0 ? (
          <p className="text-sm text-slate-400">
            Upload an encrypted application first to inspect its 5-layer envelope and test tamper detection.
          </p>
        ) : (
          <>
            <div className="flex flex-col md:flex-row items-stretch md:items-center gap-3">
              <select
                aria-label="Select application for integrity check"
                value={selectedAppId}
                onChange={(e) => setSelectedAppId(e.target.value)}
                className="flex-1 bg-[#07080B] border border-[#232938] rounded-lg px-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              >
                {applications.map((app) => (
                  <option key={app.appId} value={app.appId}>
                    {app.displayName} ({app.appId})
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={() => selectedAppId && handleVerify(selectedAppId)}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 whitespace-nowrap shrink-0"
              >
                <ShieldCheck className="w-4 h-4" />
                Verify Real Integrity
              </button>

              <button
                type="button"
                onClick={() => selectedAppId && handleRunTamperTest(selectedAppId)}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium bg-red-950/40 text-red-300 border border-red-900/50 rounded-lg hover:bg-red-900/50 whitespace-nowrap shrink-0"
              >
                <AlertOctagon className="w-4 h-4" />
                Test Ciphertext Tamper
              </button>

              <button
                type="button"
                onClick={() => selectedAppId && handleOpenTamperedLauncher(selectedAppId)}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium bg-[#151922] text-slate-200 rounded-lg hover:bg-[#1E2430] whitespace-nowrap shrink-0"
              >
                Test Tampered HTML File
              </button>
            </div>

            {verifyResult && (
              <div
                className={`rounded-lg border px-4 py-3 text-xs space-y-1 ${
                  verifyResult.valid
                    ? 'bg-[#0A1310] border-emerald-500/40 text-emerald-300'
                    : 'bg-red-950/30 border-red-900/60 text-red-300'
                }`}
              >
                <div className="font-mono font-semibold">
                  {verifyResult.valid ? 'VERIFIED INTACT' : 'TAMPERING DETECTED'} · {verifyResult.durationMs} ms · SHA-256 Match:{' '}
                  {verifyResult.cipherSha256Match ? 'Yes' : 'No'}
                </div>
                <p>{verifyResult.message}</p>
              </div>
            )}

            {tamperLauncherHtml && (
              <div className="border border-red-900/60 rounded-xl overflow-hidden">
                <div className="flex items-center justify-between px-4 py-2.5 bg-[#12090B] border-b border-red-900/40 text-xs">
                  <span className="font-mono text-red-300">
                    Tampered Protected HTML Self-Destruct Output (1-char credits modification)
                  </span>
                  <button
                    type="button"
                    onClick={() => setTamperLauncherHtml(null)}
                    className="text-slate-400 hover:text-slate-100"
                  >
                    Close
                  </button>
                </div>
                <iframe
                  title="Tampered HTML Self-Destruct Preview"
                  srcDoc={tamperLauncherHtml}
                  className="w-full h-64 border-0 bg-[#050507]"
                />
              </div>
            )}
          </>
        )}
      </section>

      {/* Package Registry Table */}
      {applications.length > 0 && (
        <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">Encrypted Packages</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2430] text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Application</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 pr-4 font-medium">Plaintext</th>
                  <th className="py-2.5 pr-4 font-medium">Layer 1 (GCM)</th>
                  <th className="py-2.5 pr-4 font-medium">Layer 2 (Emoji)</th>
                  <th className="py-2.5 pr-4 font-medium">Layer 5 (3×B64)</th>
                  <th className="py-2.5 font-medium">Cipher SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#181D27] font-mono tabular-nums">
                {applications.map((app) => (
                  <tr key={app.appId} className="hover:bg-[#10131A]">
                    <td className="py-3 pr-4 font-sans font-medium text-slate-200">{app.displayName}</td>
                    <td className={`py-3 pr-4 ${statusTextColor(app.encryptionStatus)}`}>
                      {statusLabelText(app.encryptionStatus)}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">
                      {app.packageMeta ? formatBytes(app.packageMeta.metrics.plaintextBytes) : '—'}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">
                      {app.packageMeta ? formatBytes(app.packageMeta.metrics.layer1Bytes) : '—'}
                    </td>
                    <td className="py-3 pr-4 text-slate-300">
                      {app.packageMeta ? `${app.packageMeta.metrics.layer2Chars.toLocaleString()}` : '—'}
                    </td>
                    <td className="py-3 pr-4 text-emerald-400">
                      {app.packageMeta ? formatBytes(app.packageMeta.metrics.layer5Bytes) : '—'}
                    </td>
                    <td className="py-3 text-slate-400">
                      {app.packageMeta ? `${app.packageMeta.cipherSha256.slice(0, 16)}...` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
