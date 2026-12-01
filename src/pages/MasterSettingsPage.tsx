import React, { useEffect, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { Cloud, KeyRound, Mail, RefreshCw, ShieldCheck } from 'lucide-react';
import { AdminSettings, MasterKeyMetadata, vaultApi } from '../lib/api.ts';
import {
  auth,
  hydrateAndSyncVaultWithFirestore,
  registerFirebaseEmailPassword,
  signInFirebaseAdmin,
  signInFirebaseEmailPassword,
  signOutFirebaseAdmin,
} from '../lib/firebase.ts';
import { formatIstTimestamp, statusTextColor } from '../components/VaultIcons.tsx';

export function MasterSettingsPage() {
  const [settings, setSettings] = useState<AdminSettings | null>(null);
  const [masterKeys, setMasterKeys] = useState<MasterKeyMetadata[]>([]);
  const [sessionTtl, setSessionTtl] = useState('120');
  const [maxUploadMb, setMaxUploadMb] = useState('50');
  const [defaultBackup, setDefaultBackup] = useState(false);

  const [currentPasscode, setCurrentPasscode] = useState('');
  const [nextPasscode, setNextPasscode] = useState('');
  const [firebaseUser, setFirebaseUser] = useState<User | null>(auth.currentUser);
  const [syncingCloud, setSyncingCloud] = useState(false);
  const [showEmailAuth, setShowEmailAuth] = useState(false);
  const [cloudEmail, setCloudEmail] = useState('');
  const [cloudPassword, setCloudPassword] = useState('');

  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => setFirebaseUser(u));
    vaultApi.getSettings().then((res) => {
      setSettings(res.adminConfig);
      setMasterKeys(res.masterKeys);
      setSessionTtl(String(res.adminConfig.sessionTtlMinutes));
      setMaxUploadMb(String(res.adminConfig.maxUploadMb));
      setDefaultBackup(res.adminConfig.defaultMasterBackup);
      if (res.adminConfig.adminEmail) {
        setCloudEmail(res.adminConfig.adminEmail);
      }
    });
    return () => unsub();
  }, []);

  async function handleSavePolicy(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    setError(null);
    try {
      const res = await vaultApi.updateSettings({
        sessionTtlMinutes: Number(sessionTtl),
        maxUploadMb: Number(maxUploadMb),
        defaultMasterBackup: defaultBackup,
      });
      setSettings(res.adminConfig);
      setNotice('Vault operational policies updated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update settings.');
    }
  }

  async function handleRotatePasscode(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    setError(null);
    try {
      await vaultApi.updatePasscode(currentPasscode, nextPasscode);
      setCurrentPasscode('');
      setNextPasscode('');
      setNotice('Master administrator passcode updated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passcode update failed.');
    }
  }

  async function runFullCloudVaultSync() {
    setSyncingCloud(true);
    setError(null);
    try {
      const res = await hydrateAndSyncVaultWithFirestore(vaultApi);
      window.dispatchEvent(new CustomEvent('tv-cloud-telemetry-updated'));
      const settingsRes = await vaultApi.getSettings();
      setSettings(settingsRes.adminConfig);
      setMasterKeys(settingsRes.masterKeys);
      setNotice(
        `Cloud Vault synchronized: ${res.restoredApps} app(s) & ${res.restoredKeys} key(s) restored; ${res.pushedApps} app(s) & ${res.pushedKeys} key(s) backed up to Firestore.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud Vault sync failed.');
    } finally {
      setSyncingCloud(false);
    }
  }

  async function handleFirebaseSignIn() {
    setError(null);
    setNotice(null);
    try {
      await signInFirebaseAdmin(settings?.adminEmail || undefined);
      await runFullCloudVaultSync();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Firebase Google sign-in failed.');
    }
  }

  async function handleFirebaseEmailAuth(mode: 'signin' | 'register') {
    setError(null);
    setNotice(null);
    try {
      if (mode === 'register') {
        const res = await registerFirebaseEmailPassword(cloudEmail, cloudPassword);
        setNotice(`Verification link sent to ${res.email}. Verify it, then sign in.`);
      } else {
        await signInFirebaseEmailPassword(cloudEmail, cloudPassword);
        setCloudPassword('');
        setShowEmailAuth(false);
        await runFullCloudVaultSync();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Firebase Email/Password sign-in failed.');
    }
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div className="border-b border-[#1A1F2B] pb-6 space-y-1">
        <h1 className="text-2xl font-semibold text-slate-50 tracking-tight">
          Master Authority &amp; Security Settings
        </h1>
        <p className="text-sm text-slate-400">
          Inspect isolated Master Key metadata, configure server security boundaries, and connect optional Firebase cloud metadata replication.
        </p>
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

      {/* Bound Administrator Account */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-3">
        <div className="flex items-center gap-2">
          <Mail className="w-4 h-4 text-emerald-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Bound Administrator Identity
          </h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs font-mono">
          <div>
            <div className="text-slate-500 font-sans mb-1">Administrator Email</div>
            <div className="text-emerald-300">{settings?.adminEmail || 'Pending first login'}</div>
          </div>
          <div>
            <div className="text-slate-500 font-sans mb-1">Authority Binding Mode</div>
            <div className="text-slate-200">
              {settings?.envEmailActive
                ? 'Locked via ADMIN_EMAIL env'
                : settings?.hasClaimedEmail
                  ? 'Persisted in Vault Database'
                  : 'Will bind on login'}
            </div>
          </div>
        </div>
      </section>

      {/* Master Key Hierarchy */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-emerald-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Master Authority Key Hierarchy
          </h2>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          The 256-bit Master Key Encryption Key (KEK) wraps per-application Data Encryption Keys (DEKs) exclusively on the backend. Private key bytes are encrypted under your master passcode when backed up to Cloud Vault.
        </p>

        <div className="divide-y divide-[#181D27] text-xs font-mono tabular-nums">
          {masterKeys.map((mk) => (
            <div key={mk.masterKeyId} className="py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-0.5">
                <div className="text-slate-200">
                  {mk.masterKeyId} · <span className={statusTextColor(mk.status)}>{mk.status.toUpperCase()}</span>
                </div>
                <div className="text-slate-400">
                  SHA-256 Fingerprint: {mk.fingerprint} · {mk.algorithm}
                </div>
              </div>
              <span className="text-slate-500">{formatIstTimestamp(mk.createdAt)}</span>
            </div>
          ))}
        </div>
      </section>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Vault Operational Policy */}
        <form onSubmit={handleSavePolicy} className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">Console &amp; Upload Policy</h2>
          <div>
            <label htmlFor="settings-ttl" className="block text-xs font-medium text-slate-300 mb-1.5">
              Admin Session TTL (Minutes)
            </label>
            <input
              id="settings-ttl"
              type="number"
              min="5"
              max="1440"
              value={sessionTtl}
              onChange={(e) => setSessionTtl(e.target.value)}
              className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="settings-max-mb" className="block text-xs font-medium text-slate-300 mb-1.5">
              Maximum Package Size (MB)
            </label>
            <input
              id="settings-max-mb"
              type="number"
              min="1"
              max="100"
              value={maxUploadMb}
              onChange={(e) => setMaxUploadMb(e.target.value)}
              className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={defaultBackup}
              onChange={(e) => setDefaultBackup(e.target.checked)}
              className="accent-emerald-500"
            />
            <span>Enable Master Authority backup by default on new uploads</span>
          </label>
          <button
            type="submit"
            className="px-4 py-2 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 whitespace-nowrap"
          >
            Save Policy
          </button>
        </form>

        {/* Master Passcode Rotation */}
        <form onSubmit={handleRotatePasscode} className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">Master Passcode Rotation</h2>
          {settings?.envOverrideActive ? (
            <p className="text-xs text-amber-300">
              MASTER_PASSCODE environment variable is active. Update the secret in environment configuration to change it.
            </p>
          ) : (
            <>
              <div>
                <label htmlFor="current-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Current Master Passcode
                </label>
                <input
                  id="current-pass"
                  type="password"
                  value={currentPasscode}
                  onChange={(e) => setCurrentPasscode(e.target.value)}
                  className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                  required
                />
              </div>
              <div>
                <label htmlFor="next-pass" className="block text-xs font-medium text-slate-300 mb-1.5">
                  New Master Passcode (min 6 chars)
                </label>
                <input
                  id="next-pass"
                  type="password"
                  value={nextPasscode}
                  onChange={(e) => setNextPasscode(e.target.value)}
                  className="w-full bg-[#07080B] border border-[#232938] rounded-lg px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                  required
                />
              </div>
              <button
                type="submit"
                className="px-4 py-2 text-xs font-semibold bg-[#151922] text-slate-100 border border-[#252B3B] rounded-lg hover:bg-[#1E2430] whitespace-nowrap"
              >
                Update Passcode
              </button>
            </>
          )}
        </form>
      </div>

      {/* Cloud Vault Persistence & Recovery */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Cloud className="w-4 h-4 text-emerald-400" />
            <h2 className="text-base font-semibold text-slate-100">
              Cloud Vault Persistence &amp; Cross-Deployment Recovery
            </h2>
          </div>
          {firebaseUser && firebaseUser.emailVerified ? (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={runFullCloudVaultSync}
                disabled={syncingCloud}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                {syncingCloud ? 'Syncing & Restoring...' : 'Sync & Restore Cloud Vault Now'}
              </button>
              <button
                type="button"
                onClick={() => signOutFirebaseAdmin()}
                className="px-3 py-1.5 text-xs bg-[#151922] text-slate-300 rounded-lg hover:bg-[#1E2430] whitespace-nowrap"
              >
                Disconnect ({firebaseUser.email})
              </button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleFirebaseSignIn}
                disabled={syncingCloud}
                className="px-3.5 py-1.5 text-xs font-medium bg-[#151922] text-emerald-400 border border-emerald-500/30 rounded-lg hover:bg-[#1E2430] whitespace-nowrap"
              >
                Connect Google Cloud Vault
              </button>
              <button
                type="button"
                onClick={() => setShowEmailAuth((v) => !v)}
                className="px-3 py-1.5 text-xs bg-[#151922] text-slate-300 border border-[#252B3B] rounded-lg hover:bg-[#1E2430] whitespace-nowrap"
              >
                {showEmailAuth ? 'Hide Email Auth' : 'Firebase Email/Password'}
              </button>
            </div>
          )}
        </div>

        {showEmailAuth && (!firebaseUser || !firebaseUser.emailVerified) && (
          <div className="bg-[#07080B] border border-[#1E2430] rounded-lg p-4 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="settings-fb-email" className="block text-xs text-slate-400 mb-1">
                  Firebase Account Email
                </label>
                <input
                  id="settings-fb-email"
                  type="email"
                  value={cloudEmail}
                  onChange={(e) => setCloudEmail(e.target.value)}
                  className="w-full bg-[#0C0E13] border border-[#232938] rounded-lg px-3 py-2 text-xs font-mono text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="settings-fb-pass" className="block text-xs text-slate-400 mb-1">
                  Firebase Account Password
                </label>
                <input
                  id="settings-fb-pass"
                  type="password"
                  value={cloudPassword}
                  onChange={(e) => setCloudPassword(e.target.value)}
                  className="w-full bg-[#0C0E13] border border-[#232938] rounded-lg px-3 py-2 text-xs font-mono text-slate-100"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => handleFirebaseEmailAuth('signin')}
                disabled={syncingCloud}
                className="px-3 py-1.5 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400"
              >
                Sign In with Email &amp; Restore Vault
              </button>
              <button
                type="button"
                onClick={() => handleFirebaseEmailAuth('register')}
                disabled={syncingCloud}
                className="px-3 py-1.5 text-xs bg-[#151922] text-slate-200 border border-[#252B3B] rounded-lg hover:bg-[#1E2430]"
              >
                Create Firebase Email Account
              </button>
            </div>
          </div>
        )}

        <p className="text-xs text-slate-400 leading-relaxed">
          When connected, encrypted Layer-5 application chunks, wrapped DEKs, scrypt-wrapped Master Key records, access keys, bound devices, and sessions replicate to Firestore so closing preview or publishing to a new deployment restores your entire vault automatically.
        </p>
      </section>

      {/* Honest Security Boundaries Documentation */}
      <section className="bg-[#0C0E13] border border-[#1E2430] rounded-xl p-6 space-y-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Cryptographic &amp; Browser Security Boundaries
          </h2>
        </div>
        <ul className="text-xs text-slate-400 space-y-2 list-disc pl-5 leading-relaxed">
          <li>
            <strong className="text-slate-200">Real Security Boundary:</strong> AES-256-GCM authenticated encryption with per-application 256-bit DEKs, 96-bit nonces, 128-bit auth tags, and AAD metadata binding. Emoji encoding and 3× Base64 are deterministic representation layers, not additional cryptographic strength.
          </li>
          <li>
            <strong className="text-slate-200">Authoritative IST Time &amp; Revocation:</strong> All access key windows and timed sessions are synchronized on the server Indian Standard Time (IST, UTC+05:30) clock. Revoking a key or expiring a session immediately rejects further verification and heartbeat checks.
          </li>
          <li>
            <strong className="text-slate-200">Browser Content Disclosure Note:</strong> Once a temporary session is authorized and decrypted HTML/assets are rendered inside the user&apos;s browser, client-side JavaScript cannot prevent a user from copying or saving already-rendered DOM content. Similarly, browser network requests to the authorization API are visible in developer tools; TRIPLE VAULT protects secrets on the server rather than relying on network obscurity.
          </li>
        </ul>
      </section>
    </div>
  );
}
