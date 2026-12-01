import React, { useRef, useState } from 'react';
import { FileCode2, FileArchive, ShieldCheck, Upload, XCircle } from 'lucide-react';
import { formatBytes } from '../components/VaultIcons.tsx';
import { ApplicationSummary, EncryptedPackageMeta, vaultApi } from '../lib/api.ts';
import { hydrateAndSyncVaultWithFirestore, isFirebaseAdminConnected } from '../lib/firebase.ts';
import type { VaultRoute } from './DashboardPage.tsx';

interface UploadPageProps {
  onNavigate: (route: VaultRoute, appId?: string) => void;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunks: string[] = [];
  const chunkSize = 0x2000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const sub = bytes.subarray(i, i + chunkSize);
    chunks.push(String.fromCharCode.apply(null, Array.from(sub)));
  }
  return btoa(chunks.join(''));
}

export function UploadPage({ onNavigate }: UploadPageProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [displayName, setDisplayName] = useState('');
  const [enableMasterBackup, setEnableMasterBackup] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    application: ApplicationSummary;
    packageMeta: EncryptedPackageMeta;
  } | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  function handleFilePicked(file: File | undefined) {
    if (!file) return;
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.html') && !lower.endsWith('.htm') && !lower.endsWith('.zip')) {
      setError('Unsupported file type. Select an .html, .htm, or .zip package.');
      return;
    }
    setError(null);
    setResult(null);
    setSelectedFile(file);
    if (!displayName.trim()) {
      setDisplayName(file.name.replace(/\.(html|htm|zip)$/i, ''));
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError('Select an HTML file or ZIP package first.');
      return;
    }

    setError(null);
    setResult(null);
    setUploading(true);
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const arrayBuf = await selectedFile.arrayBuffer();
      if (controller.signal.aborted) return;
      const contentBase64 = arrayBufferToBase64(arrayBuf);
      const uploaded = await vaultApi.uploadApplication(
        {
          filename: selectedFile.name,
          displayName: displayName.trim() || selectedFile.name,
          contentBase64,
          enableMasterBackup,
        },
        controller.signal
      );
      setResult(uploaded);
      setSelectedFile(null);
      setDisplayName('');
      if (isFirebaseAdminConnected()) {
        hydrateAndSyncVaultWithFirestore(vaultApi).catch((syncErr) => {
          console.warn('Cloud backup after upload skipped:', syncErr);
        });
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        setError('Upload cancelled before encryption completed. No partial application was saved.');
      } else {
        setError(err instanceof Error ? err.message : 'Upload or encryption failed.');
      }
    } finally {
      abortRef.current = null;
      setUploading(false);
    }
  }

  function handleCancelUpload() {
    abortRef.current?.abort();
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div className="border-b border-[#1A1F2B] pb-6 space-y-1">
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          Upload &amp; Encrypt Application
        </h1>
        <p className="text-sm text-slate-400">
          Packages are encrypted once on the backend with a unique 256-bit DEK, AES-256-GCM authentication, reversible emoji encoding, and triple Base64 layers.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-5">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-2">
            Application Package (.html, .htm, or .zip)
          </label>
          <div
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              handleFilePicked(e.dataTransfer.files?.[0]);
            }}
            className="border border-dashed border-[#2A3244] hover:border-emerald-500/50 rounded-xl p-8 text-center bg-[#07080B] transition-colors"
          >
            <input
              ref={fileInputRef}
              id="vault-file-input"
              type="file"
              accept=".html,.htm,.zip"
              onChange={(e) => handleFilePicked(e.target.files?.[0])}
              className="sr-only"
            />
            {selectedFile ? (
              <div className="space-y-2">
                <div className="inline-flex items-center gap-2 text-sm font-medium text-emerald-400">
                  {selectedFile.name.toLowerCase().endsWith('.zip') ? (
                    <FileArchive className="w-5 h-5" />
                  ) : (
                    <FileCode2 className="w-5 h-5" />
                  )}
                  <span>{selectedFile.name}</span>
                </div>
                <p className="text-xs font-mono text-slate-400 tabular-nums">
                  Size: {formatBytes(selectedFile.size)}
                </p>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="text-xs text-slate-300 underline hover:text-emerald-400"
                >
                  Choose a different file
                </button>
              </div>
            ) : (
              <div className="space-y-3">
                <Upload className="w-7 h-7 text-slate-400 mx-auto" />
                <p className="text-sm text-slate-300">
                  Drop an HTML file or multi-asset ZIP package here
                </p>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-4 py-2 text-xs font-medium bg-[#151922] text-slate-100 rounded-lg hover:bg-[#1E2430] transition-colors"
                >
                  Browse Files
                </button>
              </div>
            )}
          </div>
        </div>

        <div>
          <label htmlFor="upload-display-name" className="block text-xs font-medium text-slate-300 mb-1.5">
            Custom Display Name
          </label>
          <input
            id="upload-display-name"
            type="text"
            maxLength={140}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="e.g., Internal Analytics Portal"
            className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
            required
          />
        </div>

        <label className="flex items-start gap-3 text-xs text-slate-300 cursor-pointer pt-1">
          <input
            type="checkbox"
            checked={enableMasterBackup}
            onChange={(e) => setEnableMasterBackup(e.target.checked)}
            className="mt-0.5 accent-emerald-500"
          />
          <span>
            Save separately encrypted Master Authority backup (unencrypted source is never stored in ordinary storage)
          </span>
        </label>

        {error && (
          <div
            role="alert"
            className="text-xs text-red-400 bg-red-950/30 border border-red-900/50 rounded-lg px-3.5 py-2.5"
          >
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-2">
          {uploading && (
            <button
              type="button"
              onClick={handleCancelUpload}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-medium bg-red-950/40 text-red-300 border border-red-900/50 rounded-lg hover:bg-red-900/50 whitespace-nowrap shrink-0"
            >
              <XCircle className="w-4 h-4" />
              Abort Upload
            </button>
          )}
          <button
            type="submit"
            disabled={uploading || !selectedFile}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <ShieldCheck className="w-4 h-4" />
            {uploading ? 'Encrypting 5 Layers...' : 'Encrypt & Store in Vault'}
          </button>
        </div>
      </form>

      {result && (
        <div
          className="bg-[#0C0E13] border border-emerald-500/40 rounded-xl p-6 space-y-4"
          data-testid="upload-encryption-result"
        >
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-emerald-400">
                Application Encrypted &amp; Stored Permanently
              </h2>
              <p className="text-xs text-slate-400 font-mono">
                {result.application.displayName} · {result.application.appId}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('app-details', result.application.appId)}
              className="px-4 py-2 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 whitespace-nowrap shrink-0"
            >
              Open Application Details
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs font-mono tabular-nums border-t border-[#181D27] pt-4">
            <div>
              <div className="text-slate-500">Plaintext Bundle</div>
              <div className="text-slate-100">{formatBytes(result.packageMeta.metrics.plaintextBytes)}</div>
            </div>
            <div>
              <div className="text-slate-500">Layer 1 (AES-256-GCM)</div>
              <div className="text-slate-100">{formatBytes(result.packageMeta.metrics.layer1Bytes)}</div>
            </div>
            <div>
              <div className="text-slate-500">Layer 2 (Emoji Symbols)</div>
              <div className="text-slate-100">{result.packageMeta.metrics.layer2Chars.toLocaleString()} glyphs</div>
            </div>
            <div>
              <div className="text-slate-500">Layer 3 (Base64 #1)</div>
              <div className="text-slate-100">{formatBytes(result.packageMeta.metrics.layer3Bytes)}</div>
            </div>
            <div>
              <div className="text-slate-500">Layer 4 (Base64 #2)</div>
              <div className="text-slate-100">{formatBytes(result.packageMeta.metrics.layer4Bytes)}</div>
            </div>
            <div>
              <div className="text-slate-500">Layer 5 (Base64 #3)</div>
              <div className="text-emerald-400">{formatBytes(result.packageMeta.metrics.layer5Bytes)}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
