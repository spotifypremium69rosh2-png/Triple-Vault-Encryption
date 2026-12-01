import React, { useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { ApplicationSummary } from '../lib/api.ts';

interface DeleteApplicationModalProps {
  application: ApplicationSummary | null;
  onCancel: () => void;
  onConfirmDelete: (appId: string) => Promise<void>;
}

export function DeleteApplicationModal({
  application,
  onCancel,
  onConfirmDelete,
}: DeleteApplicationModalProps) {
  const [confirmText, setConfirmText] = useState('');
  const [acknowledged, setAcknowledged] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!application) return null;

  const expectedPhrase = 'DELETE';
  const canDelete = acknowledged && confirmText.trim().toUpperCase() === expectedPhrase && !deleting;

  async function handleConfirm(e: React.FormEvent) {
    e.preventDefault();
    if (!application || !canDelete) return;
    setDeleting(true);
    setError(null);
    try {
      await onConfirmDelete(application.appId);
      setConfirmText('');
      setAcknowledged(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete application.');
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-app-title"
    >
      <div className="w-full max-w-md bg-[#0C0E13] border border-red-900/60 rounded-xl p-6 space-y-5">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h3 id="delete-app-title" className="text-base font-semibold text-slate-100">
              Permanently Delete Application
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              This transactional operation permanently destroys{' '}
              <span className="text-slate-200 font-medium">{application.displayName}</span> ({application.appId}) without affecting other encrypted applications.
            </p>
          </div>
        </div>

        <ul className="text-xs text-slate-400 space-y-1.5 border-t border-b border-[#1E2430] py-3">
          <li>1. Revoke and purge all {application.totalKeys} bound access keys</li>
          <li>2. Terminate all active sessions and remove access grants</li>
          <li>3. Erase encrypted package {application.packageId} from vault storage</li>
          <li>4. Record administrative deletion audit event</li>
        </ul>

        <form onSubmit={handleConfirm} className="space-y-4">
          <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              className="mt-0.5 accent-red-500"
            />
            <span>I understand this encrypted package and its access credentials cannot be recovered.</span>
          </label>

          <div>
            <label htmlFor="delete-confirm-input" className="block text-xs text-slate-400 mb-1.5">
              Type <span className="font-mono text-red-300">DELETE</span> to confirm permanent removal
            </label>
            <input
              id="delete-confirm-input"
              type="text"
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              placeholder="DELETE"
              className="w-full bg-[#07080B] border border-[#2A2F3D] rounded-lg px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-red-500"
              autoFocus
            />
          </div>

          {error && <p className="text-xs text-red-400">{error}</p>}

          <div className="flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onCancel}
              className="px-4 py-2 text-xs font-medium text-slate-300 bg-[#151922] rounded-lg hover:bg-[#1E2430] transition-colors whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!canDelete}
              className="px-4 py-2 text-xs font-semibold text-white bg-red-600 rounded-lg hover:bg-red-500 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
            >
              {deleting ? 'Purging Vault...' : 'Confirm Permanent Delete'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
