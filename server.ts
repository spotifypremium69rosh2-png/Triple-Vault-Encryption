import dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {
  type AuthenticatedRequest,
  createRateLimiter,
  getSessionWrapSecret,
  issueAdminToken,
  registerSessionWrapSecret,
  requireMasterAuth,
  revokeAdminToken,
  verifyAdminToken,
} from './server/auth.ts';
import { generateProtectedLauncherHtml } from './server/launcherTemplate.ts';
import { generateHostedPortalHtml } from './server/portalTemplate.ts';
import { getServerTimeSnapshot } from './server/time.ts';
import { resolveServerBaseUrls } from './server/urlUtils.ts';
import { VaultStore } from './server/vaultStore.ts';

const PORT = Number(process.env.PORT || 3000);
const vault = new VaultStore(process.cwd());

function loadPublicFirebaseConfig(): { projectId: string; apiKey: string; databaseId: string } | undefined {
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return undefined;
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as {
      projectId?: string;
      apiKey?: string;
      firestoreDatabaseId?: string;
    };
    if (raw.projectId && raw.apiKey && raw.firestoreDatabaseId) {
      return {
        projectId: raw.projectId,
        apiKey: raw.apiKey,
        databaseId: raw.firestoreDatabaseId,
      };
    }
  } catch {
    // optional
  }
  return undefined;
}
const PUBLIC_FIREBASE_CONFIG = loadPublicFirebaseConfig();

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '60mb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));

// Security headers suitable for iframe-embedded AI Studio preview
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

const authLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 25, store: vault });
const unlockLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 40, store: vault });

function getReqServerBaseUrls(req: express.Request): { serverBaseUrl: string; fallbackServerUrl?: string } {
  return resolveServerBaseUrls({
    forwardedProto: typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'] : undefined,
    protocol: req.protocol,
    forwardedHost: typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'] : undefined,
    host: req.get('host'),
    publicOverride: process.env.PUBLIC_VAULT_URL,
    appUrl: process.env.APP_URL,
    port: PORT,
  });
}

// Public health check & authoritative IST clock sync
app.get('/api/health', (_req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.json({ ok: true, ...getServerTimeSnapshot() });
});

// Hosted Unlock Portal (same-origin unlock for downloaded Protected HTML files opened from content:// or file://)
app.get('/portal', (req, res) => {
  const appId = typeof req.query.appId === 'string' ? req.query.appId : '';
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(generateHostedPortalHtml(appId));
});

// Seamless top-level POST handoff from downloaded local/mobile launchers (keeps accessKey out of query URLs)
app.post('/portal', (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const rawAppId = typeof body.appId === 'string' ? body.appId : (typeof req.query.appId === 'string' ? req.query.appId : '');
  const rawAccessKey = typeof body.accessKey === 'string' ? body.accessKey : '';
  const rawSha = typeof body.payloadSha256 === 'string' ? body.payloadSha256 : '';
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(
    generateHostedPortalHtml(rawAppId, {
      accessKey: rawAccessKey,
      payloadSha256: rawSha,
    })
  );
});

// Master Auth status (reports whether first-run passcode claim is needed)
app.get('/api/auth/status', (req, res) => {
  const cfg = vault.getAdminConfig();
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const session = token ? verifyAdminToken(token) : null;
  res.json({
    needsSetup: !cfg.envOverrideActive && !cfg.hasClaimedPasscode,
    envOverrideActive: cfg.envOverrideActive,
    adminEmail: cfg.adminEmail,
    hasClaimedEmail: cfg.hasClaimedEmail,
    authenticated: Boolean(session),
    expiresAt: session ? new Date(session.exp * 1000).toISOString() : null,
  });
});

// One-time first-run Master Administrator Email + Passcode setup
app.post('/api/auth/setup', authLimiter, (req, res) => {
  const { email, passcode } = req.body || {};
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    res.status(400).json({ error: 'A valid administrator email address is required.' });
    return;
  }
  if (typeof passcode !== 'string' || passcode.trim().length < 6 || passcode.length > 128) {
    res.status(400).json({ error: 'Master passcode must be between 6 and 128 characters.' });
    return;
  }
  const claimed = vault.claimFirstRunPasscode(passcode, email);
  if (!claimed) {
    res.status(409).json({ error: 'Master passcode is already configured.' });
    return;
  }
  const cfg = vault.getAdminConfig();
  const { token, expiresAt, jti, exp } = issueAdminToken(cfg.sessionTtlMinutes);
  registerSessionWrapSecret(jti, passcode, exp);
  res.status(201).json({ token, expiresAt, adminEmail: cfg.adminEmail });
});

// Master Administrator Email + Passcode Login
app.post('/api/auth/login', authLimiter, (req, res) => {
  const { email, passcode } = req.body || {};
  if (typeof email !== 'string' || !email.trim()) {
    res.status(400).json({ error: 'Administrator email address is required.' });
    return;
  }
  if (typeof passcode !== 'string' || !passcode) {
    res.status(400).json({ error: 'Master passcode is required.' });
    return;
  }
  const cfg = vault.getAdminConfig();
  if (!cfg.envOverrideActive && !cfg.hasClaimedPasscode) {
    res.status(409).json({ error: 'Master passcode has not been initialized yet.' });
    return;
  }
  const check = vault.verifyAdminCredentials(email, passcode);
  if (!check.valid) {
    vault.addAuditLog(
      'MASTER_LOGIN_FAILED',
      'warning',
      `Failed master administrator login attempt for ${email.trim().toLowerCase()}`
    );
    res.status(401).json({ error: check.reason || 'Invalid administrator email or master passcode.' });
    return;
  }
  const { token, expiresAt, jti, exp } = issueAdminToken(cfg.sessionTtlMinutes);
  registerSessionWrapSecret(jti, passcode, exp);
  vault.addAuditLog('MASTER_LOGIN_SUCCESS', 'info', `Master administrator ${check.boundEmail} authenticated`);
  res.json({ token, expiresAt, adminEmail: check.boundEmail });
});

app.post('/api/auth/logout', (req, res) => {
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith('Bearer ')) {
    revokeAdminToken(authHeader.slice(7).trim());
  }
  res.json({ ok: true });
});

// --- PROTECTED MASTER ADMIN ROUTES ---

app.get('/api/dashboard', requireMasterAuth, (_req, res) => {
  res.json(vault.getDashboardSummary());
});

app.get('/api/applications', requireMasterAuth, (_req, res) => {
  res.json({ applications: vault.getApplicationsWithCounts() });
});

app.post('/api/applications', requireMasterAuth, async (req, res) => {
  try {
    const { filename, displayName, contentBase64, enableMasterBackup } = req.body || {};
    if (typeof filename !== 'string' || !filename.trim()) {
      res.status(400).json({ error: 'Original filename is required.' });
      return;
    }
    if (typeof contentBase64 !== 'string' || !contentBase64.trim()) {
      res.status(400).json({ error: 'Application file content is required.' });
      return;
    }
    const rawBuffer = Buffer.from(contentBase64, 'base64');
    const maxBytes = vault.getAdminConfig().maxUploadMb * 1024 * 1024;
    if (rawBuffer.length > maxBytes) {
      res.status(413).json({ error: `Package exceeds ${vault.getAdminConfig().maxUploadMb} MB limit.` });
      return;
    }
    const result = await vault.uploadAndEncryptApplication({
      filename: path.basename(filename.trim()),
      displayName: typeof displayName === 'string' && displayName.trim() ? displayName.trim() : path.basename(filename.trim()),
      rawBuffer,
      enableMasterBackup: Boolean(enableMasterBackup),
    });
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Upload encryption failed.' });
  }
});

app.get('/api/applications/:appId', requireMasterAuth, (req, res) => {
  try {
    const apps = vault.getApplicationsWithCounts();
    const application = apps.find((a) => a.appId === req.params.appId);
    if (!application) {
      res.status(404).json({ error: 'Application not found.' });
      return;
    }
    const keys = vault.getKeysPublic(application.appId);
    const sessions = vault.getSessionsPublic().filter((s) => s.appId === application.appId);
    const revokedDevices = vault.getRevokedDevices(application.appId);
    const { layer5Payload } = vault.getApplicationPackagePayload(application.appId);
    res.json({
      application,
      keys,
      sessions,
      revokedDevices,
      layer5Preview: layer5Payload.slice(0, 180),
      layer5TotalChars: layer5Payload.length,
    });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Application lookup failed.' });
  }
});

app.post('/api/applications/:appId/verify', requireMasterAuth, (req, res) => {
  try {
    const result = vault.verifyApplicationIntegrity(req.params.appId);
    res.json(result);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Verification failed.' });
  }
});

app.post('/api/applications/:appId/tamper-test', requireMasterAuth, (req, res) => {
  try {
    const { mutatedPayload } = req.body || {};
    const { layer5Payload } = vault.getApplicationPackagePayload(req.params.appId);
    const testPayload =
      typeof mutatedPayload === 'string' && mutatedPayload.length > 0
        ? mutatedPayload
        : `${layer5Payload.slice(0, -1)}${layer5Payload.endsWith('A') ? 'B' : 'A'}`;
    const result = vault.verifyApplicationIntegrity(req.params.appId, testPayload);
    res.json(result);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Tamper test failed.' });
  }
});

app.post('/api/applications/:appId/master-decrypt', requireMasterAuth, (req, res) => {
  try {
    const result = vault.masterDecryptApplication(req.params.appId);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Master decryption failed.' });
  }
});

app.get('/api/applications/:appId/launcher', requireMasterAuth, (req, res) => {
  try {
    const { application, packageMeta, layer5Payload } = vault.getApplicationPackagePayload(req.params.appId);
    const { serverBaseUrl, fallbackServerUrl } = getReqServerBaseUrls(req);
    const keyEnvelopes = vault.getLauncherKeyEnvelopes(req.params.appId);
    const html = generateProtectedLauncherHtml({
      application,
      packageMeta,
      layer5Payload,
      keyEnvelopes,
      serverBaseUrl,
      fallbackServerUrl,
      firebaseConfig: PUBLIC_FIREBASE_CONFIG,
    });
    const safeSlug = application.displayName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || application.appId;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeSlug}-protected.html"`);
    res.send(html);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Launcher generation failed.' });
  }
});

app.delete('/api/applications/:appId', requireMasterAuth, (req, res) => {
  try {
    const result = vault.deleteApplication(req.params.appId);
    res.json(result);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Application deletion failed.' });
  }
});

// Keys
app.get('/api/keys', requireMasterAuth, (req, res) => {
  const appId = typeof req.query.appId === 'string' ? req.query.appId : undefined;
  res.json({ keys: vault.getKeysPublic(appId) });
});

app.post('/api/applications/:appId/keys', requireMasterAuth, (req, res) => {
  try {
    const {
      label,
      durationMinutes,
      activatesAt,
      expiresAt,
      usagePolicy,
      maxSessions,
      maxUsers,
      maxUsesPerDevice,
      deviceRestriction,
    } = req.body || {};
    const policy = usagePolicy === 'one_time' ? 'one_time' : 'multi_use';
    const parsedMaxUsers =
      typeof maxUsers === 'number'
        ? maxUsers
        : maxUsers !== undefined && maxUsers !== ''
          ? Number(maxUsers)
          : undefined;
    const parsedMaxUsesPerDevice =
      typeof maxUsesPerDevice === 'number'
        ? maxUsesPerDevice
        : maxUsesPerDevice !== undefined && maxUsesPerDevice !== ''
          ? Number(maxUsesPerDevice)
          : undefined;
    const created = vault.generateKeyForApplication({
      appId: req.params.appId,
      label,
      durationMinutes: typeof durationMinutes === 'number' ? durationMinutes : Number(durationMinutes) || undefined,
      activatesAt,
      expiresAt,
      usagePolicy: policy,
      maxSessions: typeof maxSessions === 'number' ? maxSessions : Number(maxSessions) || undefined,
      maxUsers: typeof parsedMaxUsers === 'number' && Number.isFinite(parsedMaxUsers) ? parsedMaxUsers : undefined,
      maxUsesPerDevice:
        typeof parsedMaxUsesPerDevice === 'number' && Number.isFinite(parsedMaxUsesPerDevice)
          ? parsedMaxUsesPerDevice
          : undefined,
      deviceRestriction,
    });
    // Plaintext credential returned ONCE here; never persisted
    res.status(201).json({
      key: vault.getKeysPublic(req.params.appId).find((k) => k.keyId === created.keyRecord.keyId),
      plaintextKey: created.plaintextKey,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Key generation failed.' });
  }
});

app.post('/api/keys/:keyId/revoke', requireMasterAuth, (req, res) => {
  try {
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
    const updated = vault.revokeKey(req.params.keyId, reason);
    res.json({ key: vault.getKeysPublic(updated.appId).find((k) => k.keyId === updated.keyId) });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Key revocation failed.' });
  }
});

app.delete('/api/keys/:keyId', requireMasterAuth, (req, res) => {
  try {
    const deleted = vault.deleteKey(req.params.keyId);
    res.json({ deletedKeyId: deleted.deletedKeyId, deletedLookupId: deleted.deletedLookupId });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Key deletion failed.' });
  }
});

app.post('/api/keys/cloud-sync', requireMasterAuth, (req, res) => {
  const rawIds = req.body?.keyIds;
  const keyIds = Array.isArray(rawIds)
    ? rawIds.filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
    : [];
  const updatedCount = vault.markKeysCloudSynced(keyIds);
  res.json({ ok: true, updatedCount });
});

app.post('/api/sync/cloud-telemetry', requireMasterAuth, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const result = vault.syncCloudTelemetry({
      keyStatuses: Array.isArray(body.keyStatuses) ? body.keyStatuses : undefined,
      keyDevices: Array.isArray(body.keyDevices) ? body.keyDevices : undefined,
      unlocks: Array.isArray(body.unlocks) ? body.unlocks : undefined,
      revokedDevices: Array.isArray(body.revokedDevices) ? body.revokedDevices : undefined,
    });
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Telemetry sync failed.' });
  }
});

// Full Encrypted Vault Cloud Export & Hydration (never exposes raw master key or plaintext access keys)
app.get('/api/vault/cloud-export', requireMasterAuth, (req: AuthenticatedRequest, res) => {
  try {
    const wrapSecret = req.adminSession ? getSessionWrapSecret(req.adminSession.jti) : undefined;
    const snapshot = vault.exportCloudVaultSnapshot(wrapSecret);
    res.json(snapshot);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Cloud vault export failed.' });
  }
});

app.post('/api/vault/cloud-hydrate', requireMasterAuth, (req: AuthenticatedRequest, res) => {
  try {
    const wrapSecret = req.adminSession ? getSessionWrapSecret(req.adminSession.jti) : undefined;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const result = vault.hydrateFromCloudSnapshot(body, wrapSecret);
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Cloud vault hydration failed.' });
  }
});

// Sessions & Device Bans
app.get('/api/sessions', requireMasterAuth, (_req, res) => {
  res.json({
    sessions: vault.getSessionsPublic(),
    revokedDevices: vault.getRevokedDevices(),
    ...getServerTimeSnapshot(),
  });
});

app.post('/api/sessions/:sessionId/terminate', requireMasterAuth, (req, res) => {
  try {
    const terminated = vault.terminateSession(req.params.sessionId);
    res.json({ session: terminated });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Session termination failed.' });
  }
});

app.post('/api/devices/revoke', requireMasterAuth, (req, res) => {
  try {
    const { appId, deviceId, deviceLabel, sessionId, reason } = req.body || {};
    if (typeof appId !== 'string' || typeof deviceId !== 'string') {
      res.status(400).json({ error: 'appId and deviceId are required.' });
      return;
    }
    const result = vault.revokeDevice({
      appId,
      deviceId,
      deviceLabel: typeof deviceLabel === 'string' ? deviceLabel : undefined,
      sessionId: typeof sessionId === 'string' ? sessionId : undefined,
      reason: typeof reason === 'string' ? reason : undefined,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Device revocation failed.' });
  }
});

app.delete('/api/devices/:banId', requireMasterAuth, (req, res) => {
  try {
    vault.unrevokeDevice(req.params.banId);
    res.json({ unrevokedBanId: req.params.banId });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Device restore failed.' });
  }
});

// Audit logs & encryption operations
app.get('/api/logs', requireMasterAuth, (_req, res) => {
  res.json({
    auditLogs: vault.getAuditLogs(),
    encryptionOperations: vault.getEncryptionOperations(),
  });
});

// Master Settings
app.get('/api/settings', requireMasterAuth, (_req, res) => {
  res.json({
    adminConfig: vault.getAdminConfig(),
    masterKeys: vault.getMasterKeyMetadata(),
  });
});

app.patch('/api/settings', requireMasterAuth, (req, res) => {
  try {
    vault.updateSettings(req.body || {});
    res.json({ adminConfig: vault.getAdminConfig() });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Settings update failed.' });
  }
});

app.post('/api/settings/passcode', requireMasterAuth, (req: AuthenticatedRequest, res) => {
  try {
    const { currentPasscode, nextPasscode } = req.body || {};
    if (typeof currentPasscode !== 'string' || typeof nextPasscode !== 'string' || nextPasscode.trim().length < 6) {
      res.status(400).json({ error: 'Valid current passcode and new passcode (min 6 chars) are required.' });
      return;
    }
    const ok = vault.updateAdminPasscode(currentPasscode, nextPasscode);
    if (!ok) {
      res.status(401).json({ error: 'Current passcode is incorrect.' });
      return;
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Passcode rotation failed.' });
  }
});

// --- PUBLIC PROTECTED LAUNCHER AUTHORIZATION ENDPOINTS ---
// Used by standalone downloaded *-protected.html launchers (including file:// and srcdoc origins)
app.use(['/api/launcher/unlock', '/api/launcher/session-status'], (req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
});

app.post('/api/launcher/unlock', unlockLimiter, (req, res) => {
  const { appId, accessKey, payloadSha256, clientFingerprint, deviceId, deviceLabel, sourceOrigin } = req.body || {};
  if (typeof appId !== 'string' || typeof accessKey !== 'string') {
    res.status(400).json({ authorized: false, reason: 'Application ID and access key are required.' });
    return;
  }
  const result = vault.authorizeLauncherUnlock({
    appId: appId.trim(),
    accessKey,
    payloadSha256: typeof payloadSha256 === 'string' ? payloadSha256 : undefined,
    clientFingerprint: typeof clientFingerprint === 'string' ? clientFingerprint : req.get('user-agent') || 'Unknown Client',
    deviceId: typeof deviceId === 'string' ? deviceId : undefined,
    deviceLabel: typeof deviceLabel === 'string' ? deviceLabel : undefined,
    sourceOrigin: typeof sourceOrigin === 'string' ? sourceOrigin : undefined,
  });
  if (!result.authorized) {
    res.status(result.tampered ? 422 : 401).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/launcher/session-status', (req, res) => {
  const { sessionId, grantToken } = req.body || {};
  if (typeof sessionId !== 'string' || typeof grantToken !== 'string') {
    res.status(400).json({ active: false, status: 'not_found', reason: 'Missing session credentials.' });
    return;
  }
  const status = vault.checkSessionStatus(sessionId, grantToken);
  res.json(status);
});

// Authenticated live launcher test route (lets admin test the generated HTML launcher directly in a tab/iframe)
app.get('/api/launcher/view/:appId', requireMasterAuth, (req, res) => {
  try {
    const { application, packageMeta, layer5Payload } = vault.getApplicationPackagePayload(req.params.appId);
    const { serverBaseUrl, fallbackServerUrl } = getReqServerBaseUrls(req);
    const keyEnvelopes = vault.getLauncherKeyEnvelopes(req.params.appId);
    const html = generateProtectedLauncherHtml({
      application,
      packageMeta,
      layer5Payload,
      keyEnvelopes,
      serverBaseUrl,
      fallbackServerUrl,
      firebaseConfig: PUBLIC_FIREBASE_CONFIG,
    });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Launcher unavailable.' });
  }
});

// Unknown API routes return JSON 404
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found' });
});

// Vite dev middleware in development, static dist in production
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`TRIPLE VAULT server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
