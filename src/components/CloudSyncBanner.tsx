import React, { useEffect, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { Cloud } from 'lucide-react';
import { vaultApi } from '../lib/api.ts';
import {
  auth,
  hydrateAndSyncVaultWithFirestore,
  signInFirebaseAdmin,
} from '../lib/firebase.ts';

interface CloudSyncBannerProps {
  adminEmail?: string | null;
  onSynced?: () => void;
}

export function CloudSyncBanner({ adminEmail, onSynced }: CloudSyncBannerProps) {
  const [firebaseUser, setFirebaseUser] = useState<User | null>(auth.currentUser);
  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => setFirebaseUser(user));
    return () => unsub();
  }, []);

  if (firebaseUser && firebaseUser.emailVerified) {
    return null;
  }

  async function handleConnect() {
    setConnecting(true);
    setError(null);
    try {
      await signInFirebaseAdmin(adminEmail || undefined);
      await hydrateAndSyncVaultWithFirestore(vaultApi);
      window.dispatchEvent(new CustomEvent('tv-cloud-telemetry-updated'));
      onSynced?.();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to connect Google Cloud Sync.'
      );
    } finally {
      setConnecting(false);
    }
  }

  return (
    <div className="bg-[#0B0E14] border border-amber-500/35 rounded-lg px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
      <div className="space-y-0.5">
        <p className="text-xs font-medium text-amber-200 flex items-center gap-2">
          <Cloud className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          Cloud Vault Sync is not connected — connect Google so all encrypted apps, keys, and revocations persist across preview &amp; published deployments.
        </p>
        {error && <p className="text-[11px] text-red-400">{error}</p>}
      </div>
      <button
        type="button"
        onClick={handleConnect}
        disabled={connecting}
        className="px-3.5 py-1.5 text-xs font-semibold bg-amber-500 text-slate-950 rounded-md hover:bg-amber-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
      >
        {connecting ? 'Syncing Vault...' : 'Connect Cloud Sync'}
      </button>
    </div>
  );
}

