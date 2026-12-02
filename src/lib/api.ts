export type KeyStatus = 'scheduled' | 'active' | 'expired' | 'revoked' | 'exhausted';
export type KeyUsagePolicy = 'one_time' | 'multi_use';
export type KeyTimingMode = 'on_first_use' | 'fixed_window';
export type SessionStatus = 'active' | 'expired' | 'revoked' | 'terminated';

export interface PackageMetrics {
  plaintextBytes: number;
  layer1Bytes: number;
  layer2Chars: number;
  layer2Utf8Bytes: number;
  layer3Bytes: number;
  layer4Bytes: number;
  layer5Bytes: number;
}

export interface EncryptedPackageMeta {
  packageId: string;
  appId: string;
  algorithm: string;
  aadDigest: string;
  cipherSha256: string;
  metrics: PackageMetrics;
  masterKeyId: string;
  createdAt: string;
}

export interface ApplicationSummary {
  appId: string;
  displayName: string;
  originalFilename: string;
  packageType: 'html' | 'zip';
  packageId: string;
  packageSize: number;
  plaintextSize: number;
  encryptionStatus: 'encrypted' | 'verified' | 'tampered';
  applicationStatus: 'active' | 'archived';
  hasMasterBackup: boolean;
  uploadedAt: string;
  encryptedAt: string;
  lastVerifiedAt?: string;
  totalKeys: number;
  activeKeys: number;
  scheduledKeys: number;
  expiredKeys: number;
  revokedKeys: number;
  exhaustedKeys: number;
  packageMeta: EncryptedPackageMeta | null;
}

export interface KeyUsageEvent {
  eventId: string;
  timestamp: string;
  action: 'issued' | 'unlocked' | 'rejected' | 'revoked' | 'expired' | 'exhausted';
  sessionId?: string;
  clientFingerprint?: string;
  deviceId?: string;
  deviceLabel?: string;
  sourceOrigin?: string;
  detail: string;
}

export interface OfflineKeyEnvelopeSummary {
  keyId: string;
  lookupId?: string;
  saltHex: string;
  iterations: number;
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
}

export interface BoundDeviceRecord {
  deviceId: string;
  deviceLabel: string;
  sourceOrigin: string;
  usageCount: number;
  firstUnlockedAt: string;
  lastUnlockedAt: string;
  expiresAt?: string;
  remainingSeconds?: number;
}

export interface KeySummary {
  keyId: string;
  appId: string;
  appName: string;
  maskedKey: string;
  label: string;
  usagePolicy: KeyUsagePolicy;
  timingMode?: KeyTimingMode;
  durationMs?: number;
  durationMinutes?: number;
  maxSessions: number;
  maxUsers: number;
  maxUsesPerDevice: number;
  boundDevicesCount: number;
  boundDevices: BoundDeviceRecord[];
  usageCount: number;
  status: KeyStatus;
  activatesAt: string;
  expiresAt: string;
  createdAt: string;
  deviceRestriction?: string;
  revokedAt?: string;
  cloudSynced?: boolean;
  lookupId?: string;
  offlineEnvelope?: OfflineKeyEnvelopeSummary | null;
  remainingSeconds: number;
  usageHistory: KeyUsageEvent[];
}

export interface SessionSummary {
  sessionId: string;
  appId: string;
  appName: string;
  keyId: string;
  maskedKey: string;
  grantId: string;
  status: SessionStatus;
  issuedAt: string;
  expiresAt: string;
  terminatedAt?: string;
  clientFingerprint: string;
  deviceId?: string;
  deviceLabel?: string;
  sourceOrigin?: string;
  deviceRevoked?: boolean;
  remainingSeconds: number;
}

export interface RevokedDeviceSummary {
  banId: string;
  appId: string;
  appName: string;
  deviceId: string;
  deviceLabel: string;
  reason: string;
  revokedAt: string;
}

export interface AuditLogEntry {
  logId: string;
  appId?: string;
  eventType: string;
  severity: 'info' | 'warning' | 'critical';
  message: string;
  timestamp: string;
}

export interface EncryptionOpEntry {
  opId: string;
  appId?: string;
  operationType: 'encrypt' | 'verify' | 'master_decrypt' | 'tamper_check' | 'delete';
  status: 'success' | 'failed';
  durationMs: number;
  detail: string;
  timestamp: string;
}

export interface MasterKeyMetadata {
  masterKeyId: string;
  fingerprint: string;
  algorithm: string;
  status: 'active' | 'retired';
  createdAt: string;
}

export interface DashboardSummary {
  serverUtc: string;
  serverIst?: string;
  serverEpochMs?: number;
  totalApplications: number;
  totalKeys: number;
  activeKeys: number;
  scheduledKeys: number;
  expiredKeys: number;
  revokedKeys: number;
  exhaustedKeys: number;
  activeSessions: number;
  recentOperations: EncryptionOpEntry[];
  recentLogs: AuditLogEntry[];
  activeMasterKey: MasterKeyMetadata;
}

export interface AdminSettings {
  adminEmail: string | null;
  hasClaimedEmail: boolean;
  envEmailActive?: boolean;
  hasClaimedPasscode: boolean;
  envOverrideActive: boolean;
  claimedAt: string | null;
  sessionTtlMinutes: number;
  maxUploadMb: number;
  defaultMasterBackup: boolean;
}

export interface CloudVaultSnapshot {
  adminEmail: string | null;
  masterKeyWraps: Array<{
    wrapId: string;
    masterKeyId: string;
    adminEmail?: string;
    fingerprint: string;
    algorithm: 'SCRYPT-AES-256-GCM';
    saltHex: string;
    ivBase64: string;
    authTagBase64: string;
    wrappedMasterBase64: string;
    createdAt: string;
    updatedAt: string;
  }>;
  master_key_metadata: MasterKeyMetadata[];
  applications: Array<{
    appId: string;
    displayName: string;
    originalFilename: string;
    packageType: 'html' | 'zip';
    packageId: string;
    packageSize: number;
    plaintextSize: number;
    encryptionStatus: 'encrypted' | 'verified' | 'tampered';
    applicationStatus: 'active' | 'archived';
    hasMasterBackup: boolean;
    uploadedAt: string;
    encryptedAt: string;
    lastVerifiedAt?: string;
    totalKeys?: number;
    activeKeys?: number;
    scheduledKeys?: number;
    expiredKeys?: number;
    revokedKeys?: number;
    exhaustedKeys?: number;
  }>;
  encrypted_packages: Array<{
    packageId: string;
    appId: string;
    algorithm: string;
    wrappedDek: {
      wrappedDekBase64: string;
      wrapIvBase64: string;
      wrapAuthTagBase64: string;
    };
    aadMeta: {
      appId: string;
      originalFilename: string;
      encryptionTimestamp: string;
      version: 'TRIPLE-VAULT-1';
    };
    aadDigest: string;
    cipherSha256: string;
    metrics: PackageMetrics;
    masterKeyId: string;
    createdAt: string;
    chunkCount: number;
    backupChunkCount: number;
  }>;
  packageChunks: Array<{
    chunkId: string;
    packageId: string;
    appId: string;
    chunkKind: 'package' | 'backup';
    chunkIndex: number;
    totalChunks: number;
    data: string;
    updatedAt: string;
  }>;
  application_keys: Array<{
    keyId: string;
    appId: string;
    maskedKey: string;
    verifierHash: string;
    label: string;
    usagePolicy: KeyUsagePolicy;
    timingMode?: KeyTimingMode;
    durationMs?: number;
    maxSessions: number;
    maxUsers: number;
    maxUsesPerDevice: number;
    boundDevicesCount: number;
    boundDevices: Array<{
      deviceId: string;
      deviceLabel: string;
      usageCount: number;
      firstBoundAt: string;
      lastUsedAt: string;
      expiresAt?: string;
      sourceOrigin?: string;
    }>;
    usageCount: number;
    status: KeyStatus;
    activatesAt: string;
    expiresAt: string;
    createdAt: string;
    deviceRestriction?: string;
    revokedAt?: string;
    cloudSynced?: boolean;
    lookupId?: string;
    offlineEnvelope?: OfflineKeyEnvelopeSummary;
    usageHistory: KeyUsageEvent[];
  }>;
  authorized_sessions: Array<{
    sessionId: string;
    appId: string;
    keyId: string;
    grantId: string;
    status: SessionStatus;
    issuedAt: string;
    expiresAt: string;
    terminatedAt?: string;
    clientFingerprint: string;
    deviceId?: string;
    deviceLabel?: string;
    sourceOrigin?: string;
  }>;
  revoked_devices: Array<{
    banId: string;
    appId: string;
    deviceId: string;
    deviceLabel: string;
    reason: string;
    revokedAt: string;
  }>;
  security_audit_logs: AuditLogEntry[];
  encryption_operations: EncryptionOpEntry[];
}

export interface CloudVaultHydrateResult {
  ok: boolean;
  restoredApps: number;
  restoredPackages: number;
  restoredKeys: number;
  restoredSessions: number;
  restoredMasterKey: boolean;
}

// Keep admin session token strictly in JS memory (never localStorage/sessionStorage)
let inMemoryToken: string | null = null;
let onUnauthorizedCallback: (() => void) | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

export function setUnauthorizedHandler(cb: (() => void) | null): void {
  onUnauthorizedCallback = cb;
}

async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }
  const res = await fetch(url, { ...init, headers });
  if (res.status === 401 && inMemoryToken && url !== '/api/auth/login') {
    inMemoryToken = null;
    onUnauthorizedCallback?.();
  }
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { error?: string; reason?: string };
      message = body.error || body.reason || message;
    } catch {
      // ignore non-JSON body
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export const vaultApi = {
  getAuthStatus: () =>
    apiFetch<{
      needsSetup: boolean;
      envOverrideActive: boolean;
      adminEmail: string | null;
      hasClaimedEmail?: boolean;
      authenticated: boolean;
      expiresAt: string | null;
    }>('/api/auth/status'),

  setupPasscode: (email: string, passcode: string) =>
    apiFetch<{ token: string; expiresAt: string; adminEmail?: string | null }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ email, passcode }),
    }),

  login: (email: string, passcode: string) =>
    apiFetch<{ token: string; expiresAt: string; adminEmail?: string | null }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, passcode }),
    }),

  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),

  getDashboard: () => apiFetch<DashboardSummary>('/api/dashboard'),

  getApplications: () => apiFetch<{ applications: ApplicationSummary[] }>('/api/applications'),

  uploadApplication: (
    payload: {
      filename: string;
      displayName: string;
      contentBase64: string;
      enableMasterBackup: boolean;
    },
    signal?: AbortSignal
  ) =>
    apiFetch<{ application: ApplicationSummary; packageMeta: EncryptedPackageMeta }>('/api/applications', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    }),

  getApplicationDetails: (appId: string) =>
    apiFetch<{
      application: ApplicationSummary;
      keys: KeySummary[];
      sessions: SessionSummary[];
      revokedDevices: RevokedDeviceSummary[];
      layer5Preview: string;
      layer5TotalChars: number;
    }>(`/api/applications/${encodeURIComponent(appId)}`),

  verifyApplication: (appId: string) =>
    apiFetch<{
      valid: boolean;
      tampered: boolean;
      message: string;
      durationMs: number;
      cipherSha256Match: boolean;
    }>(`/api/applications/${encodeURIComponent(appId)}/verify`, { method: 'POST' }),

  runTamperTest: (appId: string, mutatedPayload?: string) =>
    apiFetch<{
      valid: boolean;
      tampered: boolean;
      message: string;
      durationMs: number;
      cipherSha256Match: boolean;
    }>(`/api/applications/${encodeURIComponent(appId)}/tamper-test`, {
      method: 'POST',
      body: JSON.stringify({ mutatedPayload }),
    }),

  masterDecrypt: (appId: string) =>
    apiFetch<{
      application: ApplicationSummary;
      bundle: {
        format: string;
        entryHtmlPath: string;
        entryHtml: string;
        assets: Record<string, { mimeType: string; base64: string }>;
      };
    }>(`/api/applications/${encodeURIComponent(appId)}/master-decrypt`, { method: 'POST' }),

  fetchLauncherHtml: async (appId: string): Promise<{ html: string; filename: string }> => {
    const headers = new Headers();
    if (inMemoryToken) headers.set('Authorization', `Bearer ${inMemoryToken}`);
    const res = await fetch(`/api/applications/${encodeURIComponent(appId)}/launcher`, { headers });
    if (!res.ok) {
      throw new Error('Failed to generate Protected HTML Launcher');
    }
    const disp = res.headers.get('Content-Disposition') || '';
    const match = disp.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : `${appId}-protected.html`;
    const html = await res.text();
    return { html, filename };
  },

  deleteApplication: (appId: string) =>
    apiFetch<{
      deletedAppId: string;
      deletedPackageId?: string;
      deletedKeyIds?: string[];
      deletedLookupIds?: string[];
      revokedKeysCount: number;
      terminatedSessionsCount: number;
      removedGrantsCount: number;
    }>(`/api/applications/${encodeURIComponent(appId)}`, { method: 'DELETE' }),

  getKeys: (appId?: string) =>
    apiFetch<{ keys: KeySummary[] }>(
      appId ? `/api/keys?appId=${encodeURIComponent(appId)}` : '/api/keys'
    ),

  generateKey: (
    appId: string,
    body: {
      label?: string;
      durationMinutes?: number;
      activatesAt?: string;
      expiresAt?: string;
      usagePolicy: KeyUsagePolicy;
      maxSessions?: number;
      maxUsers?: number;
      maxUsesPerDevice?: number;
      deviceRestriction?: string;
    }
  ) =>
    apiFetch<{ key: KeySummary; plaintextKey: string }>(
      `/api/applications/${encodeURIComponent(appId)}/keys`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      }
    ),

  revokeKey: (keyId: string, reason?: string) =>
    apiFetch<{ key: KeySummary }>(`/api/keys/${encodeURIComponent(keyId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),

  deleteKey: (keyId: string) =>
    apiFetch<{ deletedKeyId: string; deletedLookupId?: string }>(`/api/keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
    }),

  markKeysCloudSynced: (keyIds: string[]) =>
    apiFetch<{ ok: boolean; updatedCount: number }>('/api/keys/cloud-sync', {
      method: 'POST',
      body: JSON.stringify({ keyIds }),
    }),

  syncCloudTelemetry: (payload: {
    keyStatuses?: Array<{ keyId: string; usageCount: number; boundDevicesCount?: number; status: KeyStatus }>;
    keyDevices?: Array<{
      bindingId: string;
      keyId: string;
      appId: string;
      deviceId: string;
      deviceLabel: string;
      sourceOrigin?: string;
      usageCount: number;
      firstUnlockedAtMs: number;
      lastUnlockedAtMs: number;
      expiresAtMs?: number;
    }>;
    unlocks?: Array<{
      unlockId: string;
      keyId: string;
      appId: string;
      deviceId: string;
      deviceLabel: string;
      userAgent?: string;
      sourceOrigin?: string;
      status: 'active' | 'expired' | 'revoked';
      unlockedAtMs: number;
      expiresAtMs: number;
      usageNumber: number;
    }>;
    revokedDevices?: Array<{
      banId: string;
      appId: string;
      deviceId: string;
      deviceLabel?: string;
      reason?: string;
      revokedAtMs: number;
    }>;
  }) =>
    apiFetch<{ ok: boolean; updatedKeys: number; addedUnlocks: number }>('/api/sync/cloud-telemetry', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getSessions: () =>
    apiFetch<{
      sessions: SessionSummary[];
      revokedDevices: RevokedDeviceSummary[];
      serverUtc: string;
      serverIst?: string;
      serverEpochMs?: number;
    }>('/api/sessions'),

  terminateSession: (sessionId: string) =>
    apiFetch<{ session: SessionSummary }>(`/api/sessions/${encodeURIComponent(sessionId)}/terminate`, {
      method: 'POST',
    }),

  revokeDevice: (payload: {
    appId: string;
    deviceId: string;
    deviceLabel?: string;
    sessionId?: string;
    reason?: string;
  }) =>
    apiFetch<{ ban: RevokedDeviceSummary; revokedSessionIds: string[] }>('/api/devices/revoke', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  unrevokeDevice: (banId: string) =>
    apiFetch<{ unrevokedBanId: string }>(`/api/devices/${encodeURIComponent(banId)}`, {
      method: 'DELETE',
    }),

  getLogs: () =>
    apiFetch<{ auditLogs: AuditLogEntry[]; encryptionOperations: EncryptionOpEntry[] }>('/api/logs'),

  getSettings: () =>
    apiFetch<{ adminConfig: AdminSettings; masterKeys: MasterKeyMetadata[] }>('/api/settings'),

  updateSettings: (patch: {
    sessionTtlMinutes?: number;
    maxUploadMb?: number;
    defaultMasterBackup?: boolean;
  }) =>
    apiFetch<{ adminConfig: AdminSettings }>('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  updatePasscode: (currentPasscode: string, nextPasscode: string) =>
    apiFetch<{ ok: boolean }>('/api/settings/passcode', {
      method: 'POST',
      body: JSON.stringify({ currentPasscode, nextPasscode }),
    }),

  exportCloudVault: () => apiFetch<CloudVaultSnapshot>('/api/vault/cloud-export'),

  hydrateCloudVault: (snapshot: Partial<CloudVaultSnapshot>) =>
    apiFetch<CloudVaultHydrateResult>('/api/vault/cloud-hydrate', {
      method: 'POST',
      body: JSON.stringify(snapshot),
    }),
};
