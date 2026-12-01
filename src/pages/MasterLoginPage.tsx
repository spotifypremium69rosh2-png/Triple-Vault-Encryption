import React, { useEffect, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { Cloud, Lock, Mail, ShieldCheck } from 'lucide-react';
import { TripleVaultMark } from '../components/VaultIcons.tsx';
import { setAuthToken, vaultApi } from '../lib/api.ts';
import {
  auth,
  registerFirebaseEmailPassword,
  signInFirebaseAdmin,
  signInFirebaseEmailPassword,
} from '../lib/firebase.ts';

interface MasterLoginPageProps {
  needsSetup: boolean;
  envOverrideActive: boolean;
  configuredAdminEmail?: string | null;
  onAuthenticated: () => void;
}

export function MasterLoginPage({
  needsSetup,
  envOverrideActive,
  configuredAdminEmail,
  onAuthenticated,
}: MasterLoginPageProps) {
  const [email, setEmail] = useState(configuredAdminEmail || '');
  const [passcode, setPasscode] = useState('');
  const [confirmPasscode, setConfirmPasscode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [firebaseUser, setFirebaseUser] = useState<User | null>(auth.currentUser);
  const [cloudConnecting, setCloudConnecting] = useState(false);
  const [cloudNotice, setCloudNotice] = useState<string | null>(null);
  const [cloudError, setCloudError] = useState<string | null>(null);
  const [showEmailAuth, setShowEmailAuth] = useState(false);
  const [cloudPassword, setCloudPassword] = useState('');

  useEffect(() => {
    if (configuredAdminEmail && !email) {
      setEmail(configuredAdminEmail);
    }
  }, [configuredAdminEmail]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => setFirebaseUser(user));
    return () => unsub();
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setError('Please enter a valid administrator email address.');
      return;
    }

    if (needsSetup) {
      if (passcode.trim().length < 6) {
        setError('Master passcode must be at least 6 characters.');
        return;
      }
      if (passcode !== confirmPasscode) {
        setError('Master passcodes do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const res = needsSetup
        ? await vaultApi.setupPasscode(trimmedEmail, passcode)
        : await vaultApi.login(trimmedEmail, passcode);
      setAuthToken(res.token);
      setPasscode('');
      setConfirmPasscode('');
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleGoogleCloudConnect() {
    setCloudConnecting(true);
    setCloudError(null);
    setCloudNotice(null);
    try {
      const cred = await signInFirebaseAdmin(email.trim() || configuredAdminEmail || undefined);
      if (cred.user?.email && !email.trim()) {
        setEmail(cred.user.email);
      }
      setCloudNotice(`Cloud Vault linked to ${cred.user?.email || 'Google account'}.`);
    } catch (err) {
      setCloudError(err instanceof Error ? err.message : 'Google Cloud sign-in failed.');
    } finally {
      setCloudConnecting(false);
    }
  }

  async function handleFirebaseEmailAuth(mode: 'signin' | 'register') {
    const targetEmail = (email.trim() || configuredAdminEmail || '').trim();
    if (!targetEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail)) {
      setCloudError('Enter your administrator email above first.');
      return;
    }
    if (cloudPassword.length < 6) {
      setCloudError('Firebase Cloud password must be at least 6 characters.');
      return;
    }
    setCloudConnecting(true);
    setCloudError(null);
    setCloudNotice(null);
    try {
      if (mode === 'register') {
        const res = await registerFirebaseEmailPassword(targetEmail, cloudPassword);
        setCloudNotice(`Verification link sent to ${res.email}. Verify your email, then click Cloud Sign In.`);
      } else {
        const cred = await signInFirebaseEmailPassword(targetEmail, cloudPassword);
        setCloudNotice(`Cloud Vault linked to ${cred.user?.email || targetEmail}.`);
        setCloudPassword('');
        setShowEmailAuth(false);
      }
    } catch (err) {
      setCloudError(err instanceof Error ? err.message : 'Firebase Email/Password authentication failed.');
    } finally {
      setCloudConnecting(false);
    }
  }

  const cloudReady = Boolean(firebaseUser && firebaseUser.emailVerified);

  return (
    <div className="min-h-screen bg-[#050507] text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-[#0C0E13] border border-[#1E2430] rounded-xl p-8 space-y-6">
        <div className="flex items-center justify-between border-b border-[#1A1F2B] pb-5">
          <div className="flex items-center gap-3">
            <TripleVaultMark className="w-7 h-7" />
            <span className="text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap">
              TRIPLE VAULT
            </span>
          </div>
          <span className="text-xs font-mono text-emerald-400">
            {needsSetup ? 'Initial Setup' : 'Master Console'}
          </span>
        </div>

        <div className="space-y-1.5">
          <h1 className="text-xl font-semibold text-slate-50">
            {needsSetup ? 'Configure Admin Email & Master Key' : 'Master Administrator Sign In'}
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            {needsSetup
              ? 'Bind your administrator email and claim the master key to initialize your server-isolated vault authority.'
              : 'Sign in with your bound administrator email and master key to unlock your encrypted apps, keys, and cloud vault.'}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="master-email-input"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              Administrator Email
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="master-email-input"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@example.com"
                className="w-full bg-[#07080B] border border-[#252B3B] rounded-lg pl-10 pr-3.5 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                required
                autoFocus={!configuredAdminEmail}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="master-passcode-input"
              className="block text-xs font-medium text-slate-300 mb-1.5"
            >
              {needsSetup ? 'New Master Key / Passcode (min 6 characters)' : 'Master Key / Passcode'}
            </label>
            <input
              id="master-passcode-input"
              type="password"
              autoComplete={needsSetup ? 'new-password' : 'current-password'}
              value={passcode}
              onChange={(e) => setPasscode(e.target.value)}
              placeholder="Enter master key / passcode"
              className="w-full bg-[#07080B] border border-[#252B3B] rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              required
              autoFocus={Boolean(configuredAdminEmail)}
            />
          </div>

          {needsSetup && (
            <div>
              <label
                htmlFor="master-passcode-confirm"
                className="block text-xs font-medium text-slate-300 mb-1.5"
              >
                Confirm Master Key / Passcode
              </label>
              <input
                id="master-passcode-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPasscode}
                onChange={(e) => setConfirmPasscode(e.target.value)}
                placeholder="Re-enter master key"
                className="w-full bg-[#07080B] border border-[#252B3B] rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                required
              />
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="text-xs text-red-400 bg-red-950/30 border border-red-900/50 rounded-lg px-3.5 py-2.5"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold bg-emerald-500 text-slate-950 rounded-lg hover:bg-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            {needsSetup ? <ShieldCheck className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
            {submitting
              ? 'Verifying...'
              : needsSetup
              ? 'Set Credentials & Enter Vault'
              : 'Unlock Master Console'}
          </button>
        </form>

        {/* Cloud Vault Persistence Connection */}
        <div className="border-t border-[#1A1F2B] pt-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
              <Cloud className="w-3.5 h-3.5 text-emerald-400" />
              Cloud Vault Auto-Restore
            </span>
            {cloudReady ? (
              <span className="text-[11px] font-mono text-emerald-400 truncate max-w-[200px]">
                Connected: {firebaseUser?.email}
              </span>
            ) : (
              <span className="text-[11px] font-mono text-amber-400">Not linked</span>
            )}
          </div>

          {!cloudReady && (
            <div className="space-y-2">
              <div className="grid grid-cols-1 sm:grid-cols-[1fr_auto] gap-2">
                <button
                  type="button"
                  onClick={handleGoogleCloudConnect}
                  disabled={cloudConnecting}
                  className="w-full px-3 py-2 text-xs font-medium bg-[#151922] text-emerald-300 border border-emerald-500/30 rounded-lg hover:bg-[#1E2430] disabled:opacity-50 whitespace-nowrap"
                >
                  {cloudConnecting ? 'Connecting...' : 'Connect Google Cloud Vault'}
                </button>
                <button
                  type="button"
                  onClick={() => setShowEmailAuth((v) => !v)}
                  className="w-full sm:w-auto px-3 py-2 text-xs font-medium bg-[#12151D] text-slate-300 border border-[#232938] rounded-lg hover:bg-[#191E28] whitespace-nowrap"
                >
                  {showEmailAuth ? 'Hide Email Auth' : 'Firebase Email/Pass'}
                </button>
              </div>

              {showEmailAuth && (
                <div className="bg-[#07080B] border border-[#1E2430] rounded-lg p-3 space-y-2">
                  <label htmlFor="cloud-fb-password" className="block text-[11px] text-slate-400">
                    Firebase Cloud Account Password (uses Administrator Email above)
                  </label>
                  <input
                    id="cloud-fb-password"
                    type="password"
                    value={cloudPassword}
                    onChange={(e) => setCloudPassword(e.target.value)}
                    placeholder="Firebase account password"
                    className="w-full bg-[#0C0E13] border border-[#252B3B] rounded-md px-3 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleFirebaseEmailAuth('signin')}
                      disabled={cloudConnecting}
                      className="flex-1 px-2.5 py-1.5 text-xs font-semibold bg-emerald-500 text-slate-950 rounded-md hover:bg-emerald-400 disabled:opacity-50 whitespace-nowrap"
                    >
                      Cloud Sign In
                    </button>
                    <button
                      type="button"
                      onClick={() => handleFirebaseEmailAuth('register')}
                      disabled={cloudConnecting}
                      className="flex-1 px-2.5 py-1.5 text-xs bg-[#151922] text-slate-200 border border-[#252B3B] rounded-md hover:bg-[#1E2430] disabled:opacity-50 whitespace-nowrap"
                    >
                      Create Cloud Account
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {cloudNotice && <p className="text-[11px] text-emerald-300">{cloudNotice}</p>}
          {cloudError && <p className="text-[11px] text-red-400">{cloudError}</p>}
        </div>

        <div className="border-t border-[#1A1F2B] pt-4 text-xs text-slate-500 space-y-1">
          <p>
            Authentication mode:{' '}
            <span className="text-slate-300">
              {envOverrideActive ? 'Email + Server Environment Master Key' : 'Email + Server Scrypt Verifier'}
            </span>
          </p>
          <p>Master Key material remains wrapped and isolated; raw keys are never stored in plain text.</p>
        </div>
      </div>
    </div>
  );
}

