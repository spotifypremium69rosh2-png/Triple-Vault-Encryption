import React, { useEffect, useState } from 'react';
import {
  Activity,
  FolderLock,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  ScrollText,
  Settings,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import { onAuthStateChanged } from 'firebase/auth';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import { TripleVaultMark } from './components/VaultIcons.tsx';
import { setAuthToken, setUnauthorizedHandler, vaultApi } from './lib/api.ts';
import {
  auth,
  hydrateAndSyncVaultWithFirestore,
  subscribeCloudTelemetry,
  testConnection,
} from './lib/firebase.ts';
import { ActiveSessionsPage } from './pages/ActiveSessionsPage.tsx';
import { ApplicationDetailsPage } from './pages/ApplicationDetailsPage.tsx';
import { DashboardPage, VaultRoute } from './pages/DashboardPage.tsx';
import { EncryptionManagerPage } from './pages/EncryptionManagerPage.tsx';
import { KeyGeneratorPage } from './pages/KeyGeneratorPage.tsx';
import { KeyManagementPage } from './pages/KeyManagementPage.tsx';
import { LibraryPage } from './pages/LibraryPage.tsx';
import { MasterLoginPage } from './pages/MasterLoginPage.tsx';
import { MasterSettingsPage } from './pages/MasterSettingsPage.tsx';
import { SecurityLogsPage } from './pages/SecurityLogsPage.tsx';
import { UploadPage } from './pages/UploadPage.tsx';

interface NavItem {
  id: VaultRoute;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'library', label: 'Application Library', icon: FolderLock },
  { id: 'upload', label: 'Upload Application', icon: Upload },
  { id: 'encryption', label: 'Encryption Manager', icon: ShieldCheck },
  { id: 'key-generator', label: 'Access Key Generator', icon: KeyRound },
  { id: 'keys', label: 'Key Management', icon: Lock },
  { id: 'sessions', label: 'Active Sessions', icon: Activity },
  { id: 'logs', label: 'Security Logs', icon: ScrollText },
  { id: 'settings', label: 'Master Settings', icon: Settings },
];

export default function App() {
  const [authLoading, setAuthLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [envOverrideActive, setEnvOverrideActive] = useState(false);
  const [configuredAdminEmail, setConfiguredAdminEmail] = useState<string | null>(null);

  const [route, setRoute] = useState<VaultRoute>('dashboard');
  const [selectedAppId, setSelectedAppId] = useState<string>('');
  const [keyAppFilter, setKeyAppFilter] = useState<string | undefined>(undefined);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  async function refreshAuthStatus() {
    try {
      const status = await vaultApi.getAuthStatus();
      setNeedsSetup(status.needsSetup);
      setEnvOverrideActive(status.envOverrideActive);
      setConfiguredAdminEmail(status.adminEmail ?? null);
      setAuthenticated(status.authenticated);
    } catch {
      setAuthenticated(false);
    } finally {
      setAuthLoading(false);
    }
  }

  useEffect(() => {
    testConnection();
    setUnauthorizedHandler(() => {
      setAuthenticated(false);
      refreshAuthStatus();
    });
    refreshAuthStatus();
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    if (!authenticated) return;
    let cancelled = false;
    let unsubTelemetry: (() => void) | null = null;

    const unsubAuth = onAuthStateChanged(auth, async (user) => {
      if (unsubTelemetry) {
        unsubTelemetry();
        unsubTelemetry = null;
      }
      if (cancelled || !user || !user.emailVerified) return;

      unsubTelemetry = subscribeCloudTelemetry(async (snapshot) => {
        if (cancelled) return;
        try {
          const res = await vaultApi.syncCloudTelemetry(snapshot);
          if (!cancelled && (res.updatedKeys > 0 || res.addedUnlocks > 0 || snapshot.revokedDevices?.length)) {
            window.dispatchEvent(new CustomEvent('tv-cloud-telemetry-updated'));
          }
        } catch (err) {
          console.warn('Cloud telemetry sync skipped:', err);
        }
      });

      try {
        const syncRes = await hydrateAndSyncVaultWithFirestore(vaultApi);
        if (
          !cancelled &&
          (syncRes.restoredApps > 0 ||
            syncRes.restoredKeys > 0 ||
            syncRes.restoredSessions > 0 ||
            syncRes.restoredMasterKey ||
            syncRes.pushedApps > 0 ||
            syncRes.pushedKeys > 0)
        ) {
          window.dispatchEvent(new CustomEvent('tv-cloud-telemetry-updated'));
        }
      } catch (err) {
        console.warn('Auto Cloud Vault hydration/sync skipped:', err);
      }
    });
    return () => {
      cancelled = true;
      if (unsubTelemetry) unsubTelemetry();
      unsubAuth();
    };
  }, [authenticated]);

  function handleNavigate(nextRoute: VaultRoute, appId?: string) {
    if (nextRoute === 'app-details' && appId) {
      setSelectedAppId(appId);
    }
    if (nextRoute === 'keys') {
      setKeyAppFilter(appId);
    } else {
      setKeyAppFilter(undefined);
    }
    setRoute(nextRoute);
    setMobileNavOpen(false);
  }

  async function handleLogout() {
    try {
      await vaultApi.logout();
    } finally {
      setAuthToken(null);
      setAuthenticated(false);
      refreshAuthStatus();
    }
  }

  if (authLoading) {
    return (
      <div className="min-h-screen bg-[#050507] text-slate-300 flex items-center justify-center">
        <div className="flex items-center gap-3 text-sm font-mono">
          <TripleVaultMark className="w-6 h-6" />
          <span>Initializing TRIPLE VAULT...</span>
        </div>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <ErrorBoundary>
        <MasterLoginPage
          needsSetup={needsSetup}
          envOverrideActive={envOverrideActive}
          configuredAdminEmail={configuredAdminEmail}
          onAuthenticated={() => {
            setNeedsSetup(false);
            setAuthenticated(true);
            setRoute('dashboard');
            refreshAuthStatus();
          }}
        />
      </ErrorBoundary>
    );
  }

  const activeNavId: VaultRoute = route === 'app-details' ? 'library' : route;

  return (
    <ErrorBoundary>
      <div className="min-h-screen bg-[#050507] text-slate-100 flex">
        {/* Desktop Sidebar */}
        <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-[#090B0F] border-r border-[#1A1F2B]">
          <div className="h-16 px-5 flex items-center gap-3 border-b border-[#1A1F2B]">
            <TripleVaultMark className="w-6 h-6 shrink-0" />
            <span className="text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
              TRIPLE VAULT
            </span>
          </div>

          <nav aria-label="Primary" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeNavId === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavigate(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm rounded-lg transition-colors text-left whitespace-nowrap ${
                    isActive
                      ? 'bg-[#12161F] text-emerald-400 font-medium'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-[#0E1118]'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="p-3 border-t border-[#1A1F2B]">
            <button
              type="button"
              onClick={handleLogout}
              className="w-full flex items-center gap-3 px-3 py-2 text-xs font-medium text-slate-400 hover:text-red-300 hover:bg-[#12151E] rounded-lg transition-colors"
            >
              <LogOut className="w-4 h-4 shrink-0" />
              <span>Lock Master Console</span>
            </button>
          </div>
        </aside>

        {/* Mobile Header + Drawer */}
        <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
          <header className="lg:hidden sticky top-0 z-30 h-14 px-4 bg-[#090B0F]/95 backdrop-blur border-b border-[#1A1F2B] flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <TripleVaultMark className="w-5 h-5" />
              <span className="text-sm font-bold tracking-tight text-slate-50 whitespace-nowrap">
                TRIPLE VAULT
              </span>
            </div>
            <button
              type="button"
              aria-label="Toggle navigation menu"
              onClick={() => setMobileNavOpen((v) => !v)}
              className="p-2 text-slate-300 hover:text-white rounded-lg"
            >
              {mobileNavOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </header>

          {mobileNavOpen && (
            <nav
              aria-label="Mobile navigation"
              className="lg:hidden bg-[#090B0F] border-b border-[#1A1F2B] px-3 py-3 space-y-1"
            >
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeNavId === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavigate(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm rounded-lg text-left ${
                      isActive
                        ? 'bg-[#12161F] text-emerald-400 font-medium'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
              <button
                type="button"
                onClick={handleLogout}
                className="w-full flex items-center gap-3 px-3 py-2.5 text-sm text-red-400 rounded-lg text-left"
              >
                <LogOut className="w-4 h-4 shrink-0" />
                <span>Lock Master Console</span>
              </button>
            </nav>
          )}

          {/* Main Content Viewport */}
          <main className="flex-1 p-5 sm:p-8 max-w-[1360px] w-full mx-auto">
            {route === 'dashboard' && <DashboardPage onNavigate={handleNavigate} />}
            {route === 'library' && <LibraryPage onNavigate={handleNavigate} />}
            {route === 'upload' && <UploadPage onNavigate={handleNavigate} />}
            {route === 'app-details' && selectedAppId && (
              <ApplicationDetailsPage appId={selectedAppId} onNavigate={handleNavigate} />
            )}
            {route === 'encryption' && <EncryptionManagerPage />}
            {route === 'key-generator' && <KeyGeneratorPage onNavigate={handleNavigate} />}
            {route === 'keys' && (
              <KeyManagementPage initialAppFilter={keyAppFilter} onNavigate={handleNavigate} />
            )}
            {route === 'sessions' && <ActiveSessionsPage />}
            {route === 'logs' && <SecurityLogsPage />}
            {route === 'settings' && <MasterSettingsPage />}
          </main>
        </div>
      </div>
    </ErrorBoundary>
  );
}
