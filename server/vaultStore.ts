import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  computeKeyFingerprint,
  computeKeyLookupId,
  createOfflineKeyEnvelope,
  decryptPackageLayers,
  encryptPackageLayers,
  generateAccessCredential,
  generateMasterKeyMaterial,
  hashCredential,
  KEY_EXPIRED_MESSAGE,
  KEY_NOT_FOUND_MESSAGE,
  type OfflineKeyEnvelope,
  type PackageAadMetadata,
  sha256Hex,
  TamperError,
  unwrapDekWithMasterKey,
  unwrapMasterKeyWithPasscode,
  verifyCredentialHash,
  type WrappedDek,
  type WrappedMasterKey,
  wrapMasterKeyWithPasscode,
} from './crypto.ts';
import {
  deserializeBundle,
  parseApplicationUpload,
  serializeBundle,
  type VaultAppBundle,
} from './packageHandler.ts';
import { formatIstIso, formatIstTimestamp } from './time.ts';

export type KeyUsagePolicy = 'one_time' | 'multi_use';
export type KeyTimingMode = 'on_first_use' | 'fixed_window';
export type KeyStatus = 'scheduled' | 'active' | 'expired' | 'revoked' | 'exhausted';
export type SessionStatus = 'active' | 'expired' | 'revoked' | 'terminated';

export interface ApplicationRecord {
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
}

export interface EncryptedPackageRecord {
  packageId: string;
  appId: string;
  algorithm: 'AES-256-GCM+EMOJI+3XB64';
  wrappedDek: WrappedDek;
  aadMeta: PackageAadMetadata;
  aadDigest: string;
  cipherSha256: string;
  metrics: {
    plaintextBytes: number;
    layer1Bytes: number;
    layer2Chars: number;
    layer2Utf8Bytes: number;
    layer3Bytes: number;
    layer4Bytes: number;
    layer5Bytes: number;
  };
  masterKeyId: string;
  createdAt: string;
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

export interface BoundDeviceRecord {
  deviceId: string;
  deviceLabel: string;
  usageCount: number;
  firstBoundAt: string;
  lastUsedAt: string;
  expiresAt?: string;
  sourceOrigin?: string;
}

export interface ApplicationKeyRecord {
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
  offlineEnvelope?: OfflineKeyEnvelope;
  usageHistory: KeyUsageEvent[];
}

export interface AuthorizedSessionRecord {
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
}

export interface RevokedDeviceRecord {
  banId: string;
  appId: string;
  deviceId: string;
  deviceLabel: string;
  reason: string;
  revokedAt: string;
}

export interface AccessGrantRecord {
  grantId: string;
  sessionId: string;
  appId: string;
  keyId: string;
  grantTokenHash: string;
  status: 'active' | 'expired' | 'revoked';
  issuedAt: string;
  expiresAt: string;
}

export interface MasterKeyMetadataRecord {
  masterKeyId: string;
  fingerprint: string;
  algorithm: 'AES-256-GCM-KEK';
  status: 'active' | 'retired';
  createdAt: string;
}

export interface SecurityAuditLogRecord {
  logId: string;
  appId?: string;
  eventType: string;
  severity: 'info' | 'warning' | 'critical';
  message: string;
  timestamp: string;
}

export interface EncryptionOperationRecord {
  opId: string;
  appId?: string;
  operationType: 'encrypt' | 'verify' | 'master_decrypt' | 'tamper_check' | 'delete';
  status: 'success' | 'failed';
  durationMs: number;
  detail: string;
  timestamp: string;
}

export interface VaultDatabase {
  adminConfig: {
    adminEmail: string | null;
    passcodeHash: string | null;
    claimedAt: string | null;
    sessionTtlMinutes: number;
    maxUploadMb: number;
    defaultMasterBackup: boolean;
  };
  applications: ApplicationRecord[];
  encrypted_packages: EncryptedPackageRecord[];
  application_keys: ApplicationKeyRecord[];
  authorized_sessions: AuthorizedSessionRecord[];
  access_grants: AccessGrantRecord[];
  revoked_devices: RevokedDeviceRecord[];
  master_key_metadata: MasterKeyMetadataRecord[];
  security_audit_logs: SecurityAuditLogRecord[];
  encryption_operations: EncryptionOperationRecord[];
}

export interface CreateKeyOptions {
  appId: string;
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

function nowIso(nowMs?: number): string {
  return new Date(nowMs ?? Date.now()).toISOString();
}

function makeId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

export interface CloudPackageChunk {
  chunkId: string;
  packageId: string;
  appId: string;
  chunkKind: 'package' | 'backup';
  chunkIndex: number;
  totalChunks: number;
  data: string;
  updatedAt: string;
}

export interface CloudMasterWrapRecord extends WrappedMasterKey {
  wrapId: string;
  masterKeyId: string;
  adminEmail?: string;
  fingerprint: string;
  createdAt: string;
  updatedAt: string;
}

export interface CloudVaultSnapshot {
  adminEmail: string | null;
  masterKeyWraps: CloudMasterWrapRecord[];
  master_key_metadata: MasterKeyMetadataRecord[];
  applications: Array<
    ApplicationRecord & {
      totalKeys?: number;
      activeKeys?: number;
      scheduledKeys?: number;
      expiredKeys?: number;
      revokedKeys?: number;
      exhaustedKeys?: number;
    }
  >;
  encrypted_packages: Array<
    EncryptedPackageRecord & {
      chunkCount: number;
      backupChunkCount: number;
    }
  >;
  packageChunks: CloudPackageChunk[];
  application_keys: ApplicationKeyRecord[];
  authorized_sessions: AuthorizedSessionRecord[];
  revoked_devices: RevokedDeviceRecord[];
  security_audit_logs: SecurityAuditLogRecord[];
  encryption_operations: EncryptionOperationRecord[];
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function isValidEmail(email: string): boolean {
  const trimmed = email.trim();
  return trimmed.length >= 3 && trimmed.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

export class VaultStore {
  private readonly storageDir: string;
  private readonly packagesDir: string;
  private readonly backupsDir: string;
  private readonly masterDir: string;
  private readonly dbPath: string;
  private readonly masterKeyPath: string;
  private db: VaultDatabase;
  private masterKeyBuffer: Buffer;
  private masterKeysById = new Map<string, Buffer>();

  constructor(baseDir: string = process.cwd()) {
    this.storageDir = path.resolve(baseDir, '.vault_storage');
    this.packagesDir = path.join(this.storageDir, 'packages');
    this.backupsDir = path.join(this.storageDir, 'backups');
    this.masterDir = path.resolve(baseDir, '.vault_master');
    this.dbPath = path.join(this.storageDir, 'db.json');
    this.masterKeyPath = path.join(this.masterDir, 'master.key');

    fs.mkdirSync(this.packagesDir, { recursive: true });
    fs.mkdirSync(this.backupsDir, { recursive: true });
    fs.mkdirSync(this.masterDir, { recursive: true, mode: 0o700 });

    this.masterKeyBuffer = this.loadOrCreateMasterKey();
    this.db = this.loadOrInitDb();
    this.ensureMasterKeyMetadata();
    const active = this.getActiveMasterKey();
    if (active) {
      this.masterKeysById.set(active.masterKeyId, this.masterKeyBuffer);
    }
  }

  private loadOrCreateMasterKey(): Buffer {
    const envHex = process.env.MASTER_VAULT_KEY?.trim();
    if (envHex && /^[0-9a-fA-F]{64}$/.test(envHex)) {
      return Buffer.from(envHex, 'hex');
    }
    if (fs.existsSync(this.masterKeyPath)) {
      const hex = fs.readFileSync(this.masterKeyPath, 'utf8').trim();
      if (/^[0-9a-fA-F]{64}$/.test(hex)) {
        return Buffer.from(hex, 'hex');
      }
    }
    const { keyBuffer } = generateMasterKeyMaterial();
    fs.writeFileSync(this.masterKeyPath, keyBuffer.toString('hex'), { mode: 0o600 });
    return keyBuffer;
  }

  private loadOrInitDb(): VaultDatabase {
    if (fs.existsSync(this.dbPath)) {
      const raw = fs.readFileSync(this.dbPath, 'utf8');
      const parsed = JSON.parse(raw) as VaultDatabase;
      const normalizedKeys = (parsed.application_keys || []).map((k) => {
        const boundDevices = Array.isArray(k.boundDevices) ? k.boundDevices : [];
        const maxUsers =
          typeof k.maxUsers === 'number' && k.maxUsers >= 1
            ? Math.min(1000, Math.round(k.maxUsers))
            : k.usagePolicy === 'one_time'
              ? 1
              : Math.max(1, Math.min(1000, k.maxSessions || 10));
        const maxUsesPerDevice =
          typeof k.maxUsesPerDevice === 'number' && k.maxUsesPerDevice >= 0
            ? Math.min(1000, Math.round(k.maxUsesPerDevice))
            : k.usagePolicy === 'one_time'
              ? 1
              : 0;
        const boundDevicesCount =
          typeof k.boundDevicesCount === 'number'
            ? Math.max(boundDevices.length, k.boundDevicesCount)
            : boundDevices.length;
        const parsedSpan = Date.parse(k.expiresAt) - Date.parse(k.activatesAt);
        const durationMs =
          typeof k.durationMs === 'number' && k.durationMs >= 60_000
            ? Math.round(k.durationMs)
            : Number.isFinite(parsedSpan) && parsedSpan >= 60_000
              ? Math.round(parsedSpan)
              : 60_000;
        const timingMode: KeyTimingMode =
          k.timingMode === 'on_first_use'
            ? 'on_first_use'
            : k.timingMode === 'fixed_window'
              ? 'fixed_window'
              : 'fixed_window';
        return {
          ...k,
          timingMode,
          durationMs,
          maxUsers,
          maxUsesPerDevice,
          boundDevicesCount,
          boundDevices,
        };
      });
      return {
        adminConfig: {
          adminEmail: parsed.adminConfig?.adminEmail ?? null,
          passcodeHash: parsed.adminConfig?.passcodeHash ?? null,
          claimedAt: parsed.adminConfig?.claimedAt ?? null,
          sessionTtlMinutes: parsed.adminConfig?.sessionTtlMinutes ?? 120,
          maxUploadMb: parsed.adminConfig?.maxUploadMb ?? 50,
          defaultMasterBackup: Boolean(parsed.adminConfig?.defaultMasterBackup),
        },
        applications: parsed.applications || [],
        encrypted_packages: parsed.encrypted_packages || [],
        application_keys: normalizedKeys,
        authorized_sessions: parsed.authorized_sessions || [],
        access_grants: parsed.access_grants || [],
        revoked_devices: parsed.revoked_devices || [],
        master_key_metadata: parsed.master_key_metadata || [],
        security_audit_logs: parsed.security_audit_logs || [],
        encryption_operations: parsed.encryption_operations || [],
      };
    }

    const initial: VaultDatabase = {
      adminConfig: {
        adminEmail: null,
        passcodeHash: null,
        claimedAt: null,
        sessionTtlMinutes: 120,
        maxUploadMb: 50,
        defaultMasterBackup: false,
      },
      applications: [],
      encrypted_packages: [],
      application_keys: [],
      authorized_sessions: [],
      access_grants: [],
      revoked_devices: [],
      master_key_metadata: [],
      security_audit_logs: [],
      encryption_operations: [],
    };
    this.persistDb(initial);
    return initial;
  }

  private ensureMasterKeyMetadata(): void {
    const fp = computeKeyFingerprint(this.masterKeyBuffer);
    const existingActive = this.db.master_key_metadata.find(
      (m) => m.status === 'active' && m.fingerprint === fp
    );
    if (!existingActive) {
      for (const m of this.db.master_key_metadata) {
        m.status = 'retired';
      }
      this.db.master_key_metadata.unshift({
        masterKeyId: makeId('mk'),
        fingerprint: fp,
        algorithm: 'AES-256-GCM-KEK',
        status: 'active',
        createdAt: nowIso(),
      });
      this.persistDb(this.db);
    }
  }

  private persistDb(nextDb: VaultDatabase = this.db): void {
    const tmp = `${this.dbPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(nextDb, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.dbPath);
  }

  private resolveSafePath(dir: string, filename: string): string {
    const resolved = path.resolve(dir, filename);
    if (!resolved.startsWith(dir + path.sep)) {
      throw new Error('Unsafe storage path rejected');
    }
    return resolved;
  }

  public addAuditLog(
    eventType: string,
    severity: 'info' | 'warning' | 'critical',
    message: string,
    appId?: string
  ): void {
    this.db.security_audit_logs.unshift({
      logId: makeId('log'),
      appId,
      eventType,
      severity,
      message,
      timestamp: nowIso(),
    });
    if (this.db.security_audit_logs.length > 500) {
      this.db.security_audit_logs.length = 500;
    }
    this.persistDb();
  }

  public addEncryptionOp(
    operationType: EncryptionOperationRecord['operationType'],
    status: 'success' | 'failed',
    durationMs: number,
    detail: string,
    appId?: string
  ): void {
    this.db.encryption_operations.unshift({
      opId: makeId('op'),
      appId,
      operationType,
      status,
      durationMs,
      detail,
      timestamp: nowIso(),
    });
    if (this.db.encryption_operations.length > 500) {
      this.db.encryption_operations.length = 500;
    }
    this.persistDb();
  }

  private getKeyTimingConfig(key: ApplicationKeyRecord): {
    timingMode: KeyTimingMode;
    durationMs: number;
  } {
    const parsedSpan = Date.parse(key.expiresAt) - Date.parse(key.activatesAt);
    const durationMs =
      typeof key.durationMs === 'number' && key.durationMs >= 60_000
        ? Math.round(key.durationMs)
        : Number.isFinite(parsedSpan) && parsedSpan >= 60_000
          ? Math.round(parsedSpan)
          : 60_000;
    const timingMode: KeyTimingMode =
      key.timingMode === 'on_first_use' ? 'on_first_use' : 'fixed_window';
    return { timingMode, durationMs };
  }

  // Authoritative server UTC clock synchronization
  public syncTimeStates(nowMs: number = Date.now()): void {
    let changed = false;
    for (const key of this.db.application_keys) {
      if (key.status === 'revoked' || key.status === 'exhausted') continue;
      const { timingMode } = this.getKeyTimingConfig(key);
      const actMs = Date.parse(key.activatesAt);
      const expMs = Date.parse(key.expiresAt);
      if (timingMode === 'on_first_use') {
        if (nowMs < actMs) {
          if (key.status !== 'scheduled') {
            key.status = 'scheduled';
            changed = true;
          }
        } else if (key.status === 'scheduled') {
          key.status = 'active';
          changed = true;
        }
        continue;
      }

      if (nowMs >= expMs) {
        if (key.status !== 'expired') {
          key.status = 'expired';
          key.usageHistory.unshift({
            eventId: makeId('kev'),
            timestamp: nowIso(nowMs),
            action: 'expired',
            detail: 'Server IST clock expiration boundary reached',
          });
          changed = true;
        }
      } else if (nowMs < actMs) {
        if (key.status !== 'scheduled') {
          key.status = 'scheduled';
          changed = true;
        }
      } else {
        if (key.status !== 'active') {
          key.status = 'active';
          changed = true;
        }
      }
    }

    for (const sess of this.db.authorized_sessions) {
      if (sess.status === 'active' && nowMs >= Date.parse(sess.expiresAt)) {
        sess.status = 'expired';
        sess.terminatedAt = nowIso(nowMs);
        changed = true;
      }
    }

    for (const grant of this.db.access_grants) {
      if (grant.status === 'active' && nowMs >= Date.parse(grant.expiresAt)) {
        grant.status = 'expired';
        changed = true;
      }
    }

    if (changed) {
      this.persistDb();
    }
  }

  private getMasterKeyForPackage(packageMeta: EncryptedPackageRecord): Buffer {
    return this.masterKeysById.get(packageMeta.masterKeyId) || this.masterKeyBuffer;
  }

  public getEffectiveAdminEmail(): string | null {
    const envEmail = process.env.ADMIN_EMAIL?.trim();
    if (envEmail && isValidEmail(envEmail)) {
      return normalizeEmail(envEmail);
    }
    return this.db.adminConfig.adminEmail ? normalizeEmail(this.db.adminConfig.adminEmail) : null;
  }

  public getAdminConfig() {
    return {
      adminEmail: this.getEffectiveAdminEmail(),
      hasClaimedEmail: Boolean(this.db.adminConfig.adminEmail),
      envEmailActive: Boolean(process.env.ADMIN_EMAIL?.trim()),
      hasClaimedPasscode: Boolean(this.db.adminConfig.passcodeHash),
      envOverrideActive: Boolean(process.env.MASTER_PASSCODE?.trim()),
      claimedAt: this.db.adminConfig.claimedAt,
      sessionTtlMinutes: this.db.adminConfig.sessionTtlMinutes,
      maxUploadMb: this.db.adminConfig.maxUploadMb,
      defaultMasterBackup: this.db.adminConfig.defaultMasterBackup,
    };
  }

  public claimFirstRunPasscode(passcode: string, email?: string): boolean {
    if (process.env.MASTER_PASSCODE?.trim()) return false;
    if (this.db.adminConfig.passcodeHash) return false;
    if (email !== undefined) {
      if (!isValidEmail(email)) return false;
      this.db.adminConfig.adminEmail = normalizeEmail(email);
    }
    this.db.adminConfig.passcodeHash = hashCredential(passcode);
    this.db.adminConfig.claimedAt = nowIso();
    this.persistDb();
    this.addAuditLog(
      'MASTER_PASSCODE_CLAIMED',
      'info',
      `Initial master administrator credentials configured${this.db.adminConfig.adminEmail ? ` for ${this.db.adminConfig.adminEmail}` : ''}`
    );
    return true;
  }

  public verifyAdminPasscode(passcode: string): boolean {
    const envCode = process.env.MASTER_PASSCODE?.trim();
    if (envCode) {
      const a = Buffer.from(passcode, 'utf8');
      const b = Buffer.from(envCode, 'utf8');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    }
    if (!this.db.adminConfig.passcodeHash) return false;
    return verifyCredentialHash(passcode, this.db.adminConfig.passcodeHash);
  }

  public verifyAdminCredentials(
    email: string,
    passcode: string
  ): { valid: boolean; reason?: string; boundEmail?: string } {
    if (!isValidEmail(email)) {
      return { valid: false, reason: 'Please enter a valid administrator email address.' };
    }
    if (!this.verifyAdminPasscode(passcode)) {
      return { valid: false, reason: 'Invalid master passcode.' };
    }
    const normalized = normalizeEmail(email);
    const boundEmail = this.getEffectiveAdminEmail();
    if (boundEmail && boundEmail !== normalized) {
      return {
        valid: false,
        reason: 'Administrator email does not match the registered vault owner.',
      };
    }
    if (!boundEmail) {
      this.db.adminConfig.adminEmail = normalized;
      this.persistDb();
      this.addAuditLog('ADMIN_EMAIL_BOUND', 'info', `Vault administrator email bound to ${normalized}`);
    }
    return { valid: true, boundEmail: normalized };
  }

  public updateAdminPasscode(currentPasscode: string, nextPasscode: string): boolean {
    if (process.env.MASTER_PASSCODE?.trim()) {
      throw new Error('Cannot change passcode in UI while MASTER_PASSCODE environment variable is active');
    }
    if (!this.verifyAdminPasscode(currentPasscode)) {
      return false;
    }
    this.db.adminConfig.passcodeHash = hashCredential(nextPasscode);
    this.db.adminConfig.claimedAt = nowIso();
    this.persistDb();
    this.addAuditLog('MASTER_PASSCODE_ROTATED', 'warning', 'Master administrator passcode updated');
    return true;
  }

  public updateSettings(patch: {
    sessionTtlMinutes?: number;
    maxUploadMb?: number;
    defaultMasterBackup?: boolean;
  }): void {
    if (typeof patch.sessionTtlMinutes === 'number' && patch.sessionTtlMinutes >= 5 && patch.sessionTtlMinutes <= 1440) {
      this.db.adminConfig.sessionTtlMinutes = Math.round(patch.sessionTtlMinutes);
    }
    if (typeof patch.maxUploadMb === 'number' && patch.maxUploadMb >= 1 && patch.maxUploadMb <= 100) {
      this.db.adminConfig.maxUploadMb = Math.round(patch.maxUploadMb);
    }
    if (typeof patch.defaultMasterBackup === 'boolean') {
      this.db.adminConfig.defaultMasterBackup = patch.defaultMasterBackup;
    }
    this.persistDb();
    this.addAuditLog('MASTER_SETTINGS_UPDATED', 'info', 'Master security configuration updated');
  }

  public getMasterKeyMetadata() {
    return this.db.master_key_metadata;
  }

  public getActiveMasterKey(): MasterKeyMetadataRecord {
    return this.db.master_key_metadata.find((m) => m.status === 'active') || this.db.master_key_metadata[0];
  }

  public async uploadAndEncryptApplication(params: {
    filename: string;
    displayName: string;
    rawBuffer: Buffer;
    enableMasterBackup?: boolean;
  }): Promise<{
    application: ApplicationRecord;
    packageMeta: EncryptedPackageRecord;
  }> {
    const start = Date.now();
    const { packageType, bundle } = await parseApplicationUpload(params.filename, params.rawBuffer);

    const appId = makeId('app');
    const packageId = makeId('pkg');
    const uploadedAt = formatIstIso(start);
    const encryptedAt = formatIstIso(start);
    const plaintextBuffer = serializeBundle(bundle);
    const activeMaster = this.getActiveMasterKey();

    const aadMeta: PackageAadMetadata = {
      appId,
      originalFilename: params.filename,
      encryptionTimestamp: encryptedAt,
      version: 'TRIPLE-VAULT-1',
    };

    const encrypted = encryptPackageLayers(plaintextBuffer, this.masterKeyBuffer, aadMeta);

    const pkgPath = this.resolveSafePath(this.packagesDir, `${packageId}.tvpkg`);
    fs.writeFileSync(pkgPath, encrypted.layer5Payload, { encoding: 'utf8', mode: 0o600 });

    const hasMasterBackup = Boolean(params.enableMasterBackup);
    if (hasMasterBackup) {
      // Separately protected master backup encrypted with a distinct backup DEK
      const backupAad: PackageAadMetadata = {
        appId,
        originalFilename: `${params.filename}.master-backup`,
        encryptionTimestamp: encryptedAt,
        version: 'TRIPLE-VAULT-1',
      };
      const backupEnc = encryptPackageLayers(params.rawBuffer, this.masterKeyBuffer, backupAad);
      const bakPath = this.resolveSafePath(this.backupsDir, `${appId}.tvbak`);
      fs.writeFileSync(
        bakPath,
        JSON.stringify({
          appId,
          originalFilename: params.filename,
          aadMeta: backupAad,
          wrappedDek: backupEnc.wrappedDek,
          layer5Payload: backupEnc.layer5Payload,
        }),
        { encoding: 'utf8', mode: 0o600 }
      );
    }

    const application: ApplicationRecord = {
      appId,
      displayName: params.displayName.trim() || params.filename,
      originalFilename: params.filename,
      packageType,
      packageId,
      packageSize: encrypted.metrics.layer5Bytes,
      plaintextSize: plaintextBuffer.length,
      encryptionStatus: 'encrypted',
      applicationStatus: 'active',
      hasMasterBackup,
      uploadedAt,
      encryptedAt,
    };

    const packageMeta: EncryptedPackageRecord = {
      packageId,
      appId,
      algorithm: 'AES-256-GCM+EMOJI+3XB64',
      wrappedDek: encrypted.wrappedDek,
      aadMeta,
      aadDigest: encrypted.aadDigest,
      cipherSha256: encrypted.cipherSha256,
      metrics: encrypted.metrics,
      masterKeyId: activeMaster.masterKeyId,
      createdAt: encryptedAt,
    };

    this.db.applications.unshift(application);
    this.db.encrypted_packages.unshift(packageMeta);
    this.persistDb();

    const durationMs = Math.max(1, Date.now() - start);
    this.addEncryptionOp(
      'encrypt',
      'success',
      durationMs,
      `Encrypted ${params.filename} (${plaintextBuffer.length}B -> ${encrypted.metrics.layer5Bytes}B Layer-5)`,
      appId
    );
    this.addAuditLog(
      'APP_ENCRYPTED',
      'info',
      `Application "${application.displayName}" (${appId}) encrypted with unique 256-bit DEK and stored persistently`,
      appId
    );

    return { application, packageMeta };
  }

  public getApplicationPackagePayload(appId: string): {
    application: ApplicationRecord;
    packageMeta: EncryptedPackageRecord;
    layer5Payload: string;
  } {
    const application = this.db.applications.find((a) => a.appId === appId);
    if (!application) throw new Error('Application not found');
    const packageMeta = this.db.encrypted_packages.find((p) => p.packageId === application.packageId);
    if (!packageMeta) throw new Error('Encrypted package metadata missing');
    const pkgPath = this.resolveSafePath(this.packagesDir, `${packageMeta.packageId}.tvpkg`);
    if (!fs.existsSync(pkgPath)) throw new Error('Encrypted package payload missing from vault storage');
    const layer5Payload = fs.readFileSync(pkgPath, 'utf8');
    return { application, packageMeta, layer5Payload };
  }

  public verifyApplicationIntegrity(appId: string, overrideLayer5Payload?: string): {
    valid: boolean;
    tampered: boolean;
    message: string;
    durationMs: number;
    cipherSha256Match: boolean;
  } {
    const start = Date.now();
    const { application, packageMeta, layer5Payload } = this.getApplicationPackagePayload(appId);
    const payloadToCheck = overrideLayer5Payload ?? layer5Payload;
    const incomingHash = sha256Hex(payloadToCheck);
    const cipherSha256Match = incomingHash === packageMeta.cipherSha256;

    try {
      const plaintextBuf = decryptPackageLayers(
        payloadToCheck,
        packageMeta.wrappedDek,
        this.getMasterKeyForPackage(packageMeta),
        packageMeta.aadMeta
      );
      // Verify bundle structure deserializes cleanly
      deserializeBundle(plaintextBuf);
      plaintextBuf.fill(0);

      if (!overrideLayer5Payload) {
        application.encryptionStatus = 'verified';
        application.lastVerifiedAt = nowIso();
        this.persistDb();
      }

      const durationMs = Math.max(1, Date.now() - start);
      this.addEncryptionOp(
        overrideLayer5Payload ? 'tamper_check' : 'verify',
        'success',
        durationMs,
        'AES-256-GCM AuthTag, AAD, Emoji, and Triple Base64 verified intact',
        appId
      );
      return {
        valid: true,
        tampered: false,
        message: 'AES-256-GCM tag, AAD metadata, Emoji layer, and Triple Base64 layers verified.',
        durationMs,
        cipherSha256Match,
      };
    } catch (err) {
      const durationMs = Math.max(1, Date.now() - start);
      const isTamper = err instanceof TamperError;
      if (!overrideLayer5Payload) {
        application.encryptionStatus = 'tampered';
        this.persistDb();
      }
      this.addEncryptionOp(
        overrideLayer5Payload ? 'tamper_check' : 'verify',
        'failed',
        durationMs,
        err instanceof Error ? err.message : 'Integrity verification failed',
        appId
      );
      this.addAuditLog(
        'INTEGRITY_TAMPER_DETECTED',
        'critical',
        `Ciphertext/metadata tampering detected for "${application.displayName}" (${appId})`,
        appId
      );
      return {
        valid: false,
        tampered: isTamper || !cipherSha256Match,
        message: err instanceof Error ? err.message : 'Integrity check failed',
        durationMs,
        cipherSha256Match,
      };
    }
  }

  public masterDecryptApplication(appId: string): {
    application: ApplicationRecord;
    bundle: VaultAppBundle;
  } {
    const start = Date.now();
    const { application, packageMeta, layer5Payload } = this.getApplicationPackagePayload(appId);
    const plaintext = decryptPackageLayers(
      layer5Payload,
      packageMeta.wrappedDek,
      this.getMasterKeyForPackage(packageMeta),
      packageMeta.aadMeta
    );
    const bundle = deserializeBundle(plaintext);
    const durationMs = Math.max(1, Date.now() - start);
    this.addEncryptionOp(
      'master_decrypt',
      'success',
      durationMs,
      `Master Authority permanently decrypted "${application.displayName}"`,
      appId
    );
    this.addAuditLog(
      'MASTER_PERMANENT_DECRYPT',
      'warning',
      `Master Authority performed permanent decryption for "${application.displayName}" (${appId})`,
      appId
    );
    return { application, bundle };
  }

  public generateKeyForApplication(options: CreateKeyOptions, nowMs: number = Date.now()): {
    keyRecord: ApplicationKeyRecord;
    plaintextKey: string;
  } {
    this.syncTimeStates(nowMs);
    const application = this.db.applications.find((a) => a.appId === options.appId);
    if (!application) {
      throw new Error('Cannot generate key: application does not exist');
    }

    const createdAt = nowIso(nowMs);
    const timingMode: KeyTimingMode =
      options.activatesAt || options.expiresAt ? 'fixed_window' : 'on_first_use';
    const activatesMs = options.activatesAt ? Date.parse(options.activatesAt) : nowMs;
    if (Number.isNaN(activatesMs)) {
      throw new Error('Invalid activation date/time');
    }

    let expiresMs: number;
    let durationMs: number;
    if (options.expiresAt) {
      expiresMs = Date.parse(options.expiresAt);
      durationMs = Math.max(60_000, expiresMs - activatesMs);
    } else if (typeof options.durationMinutes === 'number' && options.durationMinutes > 0) {
      durationMs = Math.max(60_000, Math.round(options.durationMinutes * 60_000));
      expiresMs = activatesMs + durationMs;
    } else {
      throw new Error('Either validity duration or explicit expiration date/time is required');
    }

    if (Number.isNaN(expiresMs) || expiresMs <= activatesMs) {
      throw new Error('Expiration time must be strictly after activation time');
    }

    const keyId = makeId('key');
    const durationMinutes = Math.max(1, Math.round(durationMs / 60_000));
    const { plaintextKey, maskedKey, verifierHash } = generateAccessCredential(durationMinutes);

    const hasExplicitDeviceConfig =
      typeof options.maxUsers === 'number' || typeof options.maxUsesPerDevice === 'number';
    const maxUsers = hasExplicitDeviceConfig
      ? Math.max(1, Math.min(1000, Math.round(options.maxUsers ?? (options.usagePolicy === 'one_time' ? 1 : 10))))
      : options.usagePolicy === 'one_time'
        ? 1
        : Math.max(1, Math.min(1000, Math.round(options.maxSessions || 10)));
    const maxUsesPerDevice = hasExplicitDeviceConfig
      ? Math.max(
          0,
          Math.min(1000, Math.round(options.maxUsesPerDevice ?? (options.usagePolicy === 'one_time' ? 1 : 0)))
        )
      : options.usagePolicy === 'one_time'
        ? 1
        : 0;
    const effectivePolicy: KeyUsagePolicy =
      maxUsers === 1 && maxUsesPerDevice === 1 ? 'one_time' : 'multi_use';
    const maxSessions =
      maxUsesPerDevice > 0 ? Math.min(1_000_000, maxUsers * maxUsesPerDevice) : 1_000_000;

    const packageMeta = this.db.encrypted_packages.find((p) => p.packageId === application.packageId);
    let offlineEnvelope: OfflineKeyEnvelope | undefined;
    if (packageMeta) {
      const dek = unwrapDekWithMasterKey(
        packageMeta.wrappedDek,
        this.getMasterKeyForPackage(packageMeta),
        application.appId
      );
      try {
        offlineEnvelope = createOfflineKeyEnvelope({
          plaintextKey,
          keyId,
          appId: options.appId,
          dek,
          activatesAtMs: activatesMs,
          expiresAtMs: expiresMs,
          timingMode,
          durationMs,
          usagePolicy: effectivePolicy,
          maxSessions,
          maxUsers,
          maxUsesPerDevice,
          deviceRestriction: options.deviceRestriction?.trim() || undefined,
        });
      } finally {
        dek.fill(0);
      }
    }

    const lookupId = computeKeyLookupId(options.appId, plaintextKey);

    let initialStatus: KeyStatus = 'active';
    if (timingMode === 'fixed_window' && nowMs >= expiresMs) initialStatus = 'expired';
    else if (nowMs < activatesMs) initialStatus = 'scheduled';

    const perDeviceSummary = maxUsesPerDevice > 0 ? `${maxUsesPerDevice} uses/device` : 'unlimited uses/device';
    const timingSummary =
      timingMode === 'on_first_use'
        ? `${durationMinutes}m/device (starts on 1st unlock)`
        : 'fixed IST schedule';
    const keyRecord: ApplicationKeyRecord = {
      keyId,
      appId: options.appId,
      maskedKey,
      verifierHash,
      label: (options.label || '').trim() || 'Access Key',
      usagePolicy: effectivePolicy,
      timingMode,
      durationMs,
      maxSessions,
      maxUsers,
      maxUsesPerDevice,
      boundDevicesCount: 0,
      boundDevices: [],
      usageCount: 0,
      status: initialStatus,
      activatesAt: nowIso(activatesMs),
      expiresAt: nowIso(expiresMs),
      createdAt,
      deviceRestriction: options.deviceRestriction?.trim() || undefined,
      lookupId,
      offlineEnvelope,
      usageHistory: [
        {
          eventId: makeId('kev'),
          timestamp: createdAt,
          action: 'issued',
          detail: `Issued (${maxUsers} max users · ${perDeviceSummary} · ${timingSummary})`,
        },
      ],
    };

    this.db.application_keys.unshift(keyRecord);
    this.persistDb();

    this.addAuditLog(
      'ACCESS_KEY_GENERATED',
      'info',
      `Generated key ${maskedKey} ("${keyRecord.label}", ${maxUsers} users, ${perDeviceSummary}, ${timingSummary}) for "${application.displayName}"`,
      application.appId
    );

    return { keyRecord, plaintextKey };
  }

  public getLauncherKeyEnvelopes(
    appId: string,
    nowMs: number = Date.now()
  ): Array<OfflineKeyEnvelope & { sync?: boolean }> {
    this.syncTimeStates(nowMs);
    const out: Array<OfflineKeyEnvelope & { sync?: boolean }> = [];
    for (const k of this.db.application_keys) {
      if (k.appId !== appId) continue;
      if (k.status !== 'active' && k.status !== 'scheduled') continue;
      if (k.offlineEnvelope) {
        out.push({
          ...k.offlineEnvelope,
          sync: Boolean(k.cloudSynced),
        });
      }
    }
    return out;
  }

  public markKeysCloudSynced(keyIds: string[]): number {
    if (!Array.isArray(keyIds) || keyIds.length === 0) return 0;
    const set = new Set(keyIds);
    let updated = 0;
    for (const k of this.db.application_keys) {
      if (set.has(k.keyId) && !k.cloudSynced) {
        k.cloudSynced = true;
        updated += 1;
      }
    }
    if (updated > 0) {
      this.persistDb();
    }
    return updated;
  }

  public revokeKey(keyId: string, reason: string = 'Revoked by Master Administrator'): ApplicationKeyRecord {
    this.syncTimeStates();
    const key = this.db.application_keys.find((k) => k.keyId === keyId);
    if (!key) throw new Error('Access key not found');
    const now = nowIso();
    key.status = 'revoked';
    key.revokedAt = now;
    key.usageHistory.unshift({
      eventId: makeId('kev'),
      timestamp: now,
      action: 'revoked',
      detail: reason,
    });

    // Immediately terminate active sessions & grants bound to this key
    for (const sess of this.db.authorized_sessions) {
      if (sess.keyId === keyId && sess.status === 'active') {
        sess.status = 'revoked';
        sess.terminatedAt = now;
      }
    }
    for (const grant of this.db.access_grants) {
      if (grant.keyId === keyId && grant.status === 'active') {
        grant.status = 'revoked';
      }
    }

    this.persistDb();
    this.addAuditLog('ACCESS_KEY_REVOKED', 'warning', `Revoked key ${key.maskedKey} and terminated bound sessions`, key.appId);
    return key;
  }

  public deleteKey(keyId: string): { deletedKeyId: string; deletedLookupId?: string; appId: string } {
    const key = this.db.application_keys.find((k) => k.keyId === keyId);
    if (!key) throw new Error('Access key not found');
    const deletedLookupId = key.lookupId || key.offlineEnvelope?.lookupId;
    const appId = key.appId;

    const now = nowIso();
    // Terminate any remaining active sessions bound to this key
    for (const sess of this.db.authorized_sessions) {
      if (sess.keyId === keyId && sess.status === 'active') {
        sess.status = 'terminated';
        sess.terminatedAt = now;
      }
    }
    this.db.access_grants = this.db.access_grants.filter((g) => g.keyId !== keyId);
    this.db.application_keys = this.db.application_keys.filter((k) => k.keyId !== keyId);
    this.persistDb();
    this.addAuditLog(
      'ACCESS_KEY_DELETED',
      'warning',
      `Deleted key ${key.maskedKey}; encrypted application remains intact`,
      key.appId
    );
    return { deletedKeyId: keyId, deletedLookupId, appId };
  }

  public authorizeLauncherUnlock(params: {
    appId: string;
    accessKey: string;
    payloadSha256?: string;
    clientFingerprint: string;
    deviceId?: string;
    deviceLabel?: string;
    sourceOrigin?: string;
    nowMs?: number;
  }): {
    authorized: boolean;
    tampered?: boolean;
    errorType?: 'not_found' | 'expired' | 'scheduled' | 'device' | 'tampered';
    reason?: string;
    detail?: string;
    sessionId?: string;
    grantToken?: string;
    keyId?: string;
    usageCount?: number;
    maxSessions?: number;
    maxUsers?: number;
    boundDevicesCount?: number;
    maxUsesPerDevice?: number;
    deviceUsageCount?: number;
    keyStatus?: KeyStatus;
    deviceId?: string;
    deviceLabel?: string;
    appName?: string;
    expiresAt?: string;
    expiresAtIst?: string;
    serverUtc?: string;
    serverIst?: string;
    serverEpochMs?: number;
    bundle?: VaultAppBundle;
  } {
    const nowMs = params.nowMs ?? Date.now();
    this.syncTimeStates(nowMs);

    const resolvedDeviceId =
      typeof params.deviceId === 'string' && /^[a-zA-Z0-9_\-]{6,64}$/.test(params.deviceId.trim())
        ? params.deviceId.trim()
        : `dev_${sha256Hex(params.clientFingerprint || 'unknown').slice(0, 16)}`;
    const resolvedDeviceLabel = (params.deviceLabel || '').trim().slice(0, 160) || params.clientFingerprint.slice(0, 120);
    const resolvedSourceOrigin = (params.sourceOrigin || '').trim().slice(0, 120) || 'Web / Hosted';

    const application = this.db.applications.find((a) => a.appId === params.appId);
    if (!application) {
      return {
        authorized: false,
        errorType: 'not_found',
        reason: KEY_NOT_FOUND_MESSAGE,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    const bannedDevice = this.db.revoked_devices.find(
      (d) => d.appId === params.appId && d.deviceId === resolvedDeviceId
    );
    if (bannedDevice) {
      this.addAuditLog(
        'DEVICE_REVOKED_ATTEMPT',
        'warning',
        `Blocked revoked device ${resolvedDeviceLabel} (${resolvedDeviceId}) on "${application.displayName}"`,
        params.appId
      );
      return {
        authorized: false,
        errorType: 'not_found',
        reason: KEY_NOT_FOUND_MESSAGE,
        appName: application.displayName,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    const { packageMeta, layer5Payload } = this.getApplicationPackagePayload(params.appId);

    // Tamper check if launcher sent its embedded payload digest
    if (params.payloadSha256 && params.payloadSha256 !== packageMeta.cipherSha256) {
      this.addAuditLog(
        'LAUNCHER_TAMPER_DETECTED',
        'critical',
        `Protected HTML payload mismatch detected during unlock attempt for "${application.displayName}"`,
        params.appId
      );
      return {
        authorized: false,
        tampered: true,
        errorType: 'tampered',
        reason: 'Encrypted HTML payload integrity check failed.',
      };
    }

    // Match key strictly against keys belonging ONLY to params.appId
    const appKeys = this.db.application_keys.filter((k) => k.appId === params.appId);
    let matchedKey: ApplicationKeyRecord | undefined;
    for (const candidate of appKeys) {
      if (verifyCredentialHash(params.accessKey.trim(), candidate.verifierHash)) {
        matchedKey = candidate;
        break;
      }
    }

    if (!matchedKey) {
      // Check if key belongs to ANOTHER application to give clear diagnostic log (never unlock!)
      const otherAppKey = this.db.application_keys.find(
        (k) => k.appId !== params.appId && verifyCredentialHash(params.accessKey.trim(), k.verifierHash)
      );
      if (otherAppKey) {
        this.addAuditLog(
          'CROSS_APP_KEY_REJECTED',
          'warning',
          `Rejected key ${otherAppKey.maskedKey} (bound to ${otherAppKey.appId}) from unlocking ${params.appId}`,
          params.appId
        );
        return {
          authorized: false,
          errorType: 'not_found',
          reason: KEY_NOT_FOUND_MESSAGE,
          appName: application.displayName,
          serverUtc: nowIso(nowMs),
          serverIst: formatIstTimestamp(nowMs),
          serverEpochMs: nowMs,
        };
      }
      this.addAuditLog('INVALID_KEY_ATTEMPT', 'warning', `Invalid access key submitted for ${application.displayName}`, params.appId);
      return {
        authorized: false,
        errorType: 'not_found',
        reason: KEY_NOT_FOUND_MESSAGE,
        appName: application.displayName,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    if (matchedKey.status === 'revoked') {
      matchedKey.usageHistory.unshift({
        eventId: makeId('kev'),
        timestamp: nowIso(nowMs),
        action: 'rejected',
        clientFingerprint: params.clientFingerprint,
        detail: 'Rejected: key has been revoked',
      });
      this.persistDb();
      return {
        authorized: false,
        errorType: 'not_found',
        reason: KEY_NOT_FOUND_MESSAGE,
        appName: application.displayName,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    if (matchedKey.status === 'scheduled') {
      return {
        authorized: false,
        errorType: 'scheduled',
        reason: `Key is scheduled and activates at ${formatIstTimestamp(matchedKey.activatesAt)}.`,
        appName: application.displayName,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    const { timingMode, durationMs } = this.getKeyTimingConfig(matchedKey);

    if (timingMode === 'fixed_window') {
      if (matchedKey.status === 'expired' || nowMs >= Date.parse(matchedKey.expiresAt)) {
        matchedKey.status = 'expired';
        this.persistDb();
        return {
          authorized: false,
          errorType: 'expired',
          reason: KEY_EXPIRED_MESSAGE,
          appName: application.displayName,
          expiresAt: matchedKey.expiresAt,
          expiresAtIst: formatIstTimestamp(matchedKey.expiresAt),
          serverUtc: nowIso(nowMs),
          serverIst: formatIstTimestamp(nowMs),
          serverEpochMs: nowMs,
        };
      }
    } else if (matchedKey.status === 'expired') {
      return {
        authorized: false,
        errorType: 'expired',
        reason: KEY_EXPIRED_MESSAGE,
        appName: application.displayName,
        expiresAt: matchedKey.expiresAt,
        expiresAtIst: formatIstTimestamp(matchedKey.expiresAt),
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    if (!Array.isArray(matchedKey.boundDevices)) {
      matchedKey.boundDevices = [];
    }
    const existingBinding = matchedKey.boundDevices.find((d) => d.deviceId === resolvedDeviceId);
    const maxUsers = Math.max(1, matchedKey.maxUsers || (matchedKey.usagePolicy === 'one_time' ? 1 : 10));
    const maxUsesPerDevice =
      typeof matchedKey.maxUsesPerDevice === 'number'
        ? Math.max(0, matchedKey.maxUsesPerDevice)
        : matchedKey.usagePolicy === 'one_time'
          ? 1
          : 0;

    if (matchedKey.status === 'exhausted') {
      return {
        authorized: false,
        errorType: 'not_found',
        reason: KEY_NOT_FOUND_MESSAGE,
        detail: 'All user slots and per-device limits for this key have been consumed.',
        appName: application.displayName,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    let deviceExpiresAtMs: number;
    if (timingMode === 'on_first_use') {
      if (existingBinding) {
        const storedDevExp = existingBinding.expiresAt
          ? Date.parse(existingBinding.expiresAt)
          : Date.parse(existingBinding.firstBoundAt) + durationMs;
        deviceExpiresAtMs = Number.isFinite(storedDevExp) ? storedDevExp : nowMs + durationMs;
        if (nowMs >= deviceExpiresAtMs) {
          matchedKey.usageHistory.unshift({
            eventId: makeId('kev'),
            timestamp: nowIso(nowMs),
            action: 'rejected',
            clientFingerprint: params.clientFingerprint,
            deviceId: resolvedDeviceId,
            deviceLabel: resolvedDeviceLabel,
            sourceOrigin: resolvedSourceOrigin,
            detail: `Rejected ${resolvedDeviceLabel}: device countdown expired (${formatIstTimestamp(deviceExpiresAtMs)})`,
          });
          this.persistDb();
          return {
            authorized: false,
            errorType: 'expired',
            reason: KEY_EXPIRED_MESSAGE,
            detail: `Your device time key expired at ${formatIstTimestamp(deviceExpiresAtMs)}.`,
            appName: application.displayName,
            expiresAt: nowIso(deviceExpiresAtMs),
            expiresAtIst: formatIstTimestamp(deviceExpiresAtMs),
            serverUtc: nowIso(nowMs),
            serverIst: formatIstTimestamp(nowMs),
            serverEpochMs: nowMs,
          };
        }
      } else {
        deviceExpiresAtMs = nowMs + durationMs;
      }
    } else {
      deviceExpiresAtMs = Date.parse(matchedKey.expiresAt);
    }

    if (existingBinding) {
      if (maxUsesPerDevice > 0 && existingBinding.usageCount >= maxUsesPerDevice) {
        matchedKey.usageHistory.unshift({
          eventId: makeId('kev'),
          timestamp: nowIso(nowMs),
          action: 'rejected',
          clientFingerprint: params.clientFingerprint,
          deviceId: resolvedDeviceId,
          deviceLabel: resolvedDeviceLabel,
          sourceOrigin: resolvedSourceOrigin,
          detail: `Blocked ${resolvedDeviceLabel}: device usage limit reached (${existingBinding.usageCount}/${maxUsesPerDevice})`,
        });
        this.persistDb();
        return {
          authorized: false,
          errorType: 'not_found',
          reason: KEY_NOT_FOUND_MESSAGE,
          detail: `This device has reached its maximum usage limit (${maxUsesPerDevice} uses).`,
          appName: application.displayName,
          serverUtc: nowIso(nowMs),
          serverIst: formatIstTimestamp(nowMs),
          serverEpochMs: nowMs,
        };
      }
    } else if (matchedKey.boundDevices.length >= maxUsers) {
      matchedKey.usageHistory.unshift({
        eventId: makeId('kev'),
        timestamp: nowIso(nowMs),
        action: 'rejected',
        clientFingerprint: params.clientFingerprint,
        deviceId: resolvedDeviceId,
        deviceLabel: resolvedDeviceLabel,
        sourceOrigin: resolvedSourceOrigin,
        detail: `Blocked new device ${resolvedDeviceLabel}: all ${maxUsers} user slots are already bound`,
      });
      this.persistDb();
      return {
        authorized: false,
        errorType: 'not_found',
        reason: KEY_NOT_FOUND_MESSAGE,
        detail: `User limit reached: all ${maxUsers} device slots are already bound to existing users.`,
        appName: application.displayName,
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
      };
    }

    if (
      matchedKey.deviceRestriction &&
      !params.clientFingerprint.toLowerCase().includes(matchedKey.deviceRestriction.toLowerCase())
    ) {
      matchedKey.usageHistory.unshift({
        eventId: makeId('kev'),
        timestamp: nowIso(nowMs),
        action: 'rejected',
        clientFingerprint: params.clientFingerprint,
        detail: `Device/client restriction mismatch (required: ${matchedKey.deviceRestriction})`,
      });
      this.persistDb();
      return {
        authorized: false,
        errorType: 'device',
        reason: 'Device or client environment restriction not satisfied.',
      };
    }

    // Decrypt package in memory after verifying AES-256-GCM authTag + AAD
    let bundle: VaultAppBundle;
    try {
      const plaintext = decryptPackageLayers(
        layer5Payload,
        packageMeta.wrappedDek,
        this.getMasterKeyForPackage(packageMeta),
        packageMeta.aadMeta
      );
      bundle = deserializeBundle(plaintext);
      plaintext.fill(0);
    } catch {
      return {
        authorized: false,
        tampered: true,
        reason: 'Ciphertext authentication failed during decryption.',
      };
    }

    // Issue session and short-lived session-bound grant bound to this device's timer
    const sessionId = makeId('sess');
    const grantId = makeId('grant');
    const grantToken = crypto.randomBytes(24).toString('base64url');
    const issuedAt = nowIso(nowMs);
    const expiresAt = nowIso(deviceExpiresAtMs);

    let deviceUsageCount = 1;
    const isNewDevice = !existingBinding;
    if (existingBinding) {
      existingBinding.usageCount += 1;
      existingBinding.lastUsedAt = issuedAt;
      if (!existingBinding.expiresAt) {
        existingBinding.expiresAt = expiresAt;
      }
      existingBinding.deviceLabel = resolvedDeviceLabel;
      existingBinding.sourceOrigin = resolvedSourceOrigin;
      deviceUsageCount = existingBinding.usageCount;
    } else {
      matchedKey.boundDevices.push({
        deviceId: resolvedDeviceId,
        deviceLabel: resolvedDeviceLabel,
        usageCount: 1,
        firstBoundAt: issuedAt,
        lastUsedAt: issuedAt,
        expiresAt,
        sourceOrigin: resolvedSourceOrigin,
      });
    }
    matchedKey.boundDevicesCount = matchedKey.boundDevices.length;
    matchedKey.usageCount += 1;

    const allSlotsBound = matchedKey.boundDevices.length >= maxUsers;
    const allBoundExhausted =
      maxUsesPerDevice > 0 &&
      allSlotsBound &&
      matchedKey.boundDevices.every((d) => d.usageCount >= maxUsesPerDevice);
    if (allBoundExhausted) {
      matchedKey.status = 'exhausted';
    }

    const perDeviceLimitText = maxUsesPerDevice > 0 ? String(maxUsesPerDevice) : '∞';
    matchedKey.usageHistory.unshift({
      eventId: makeId('kev'),
      timestamp: issuedAt,
      action: 'unlocked',
      sessionId,
      clientFingerprint: params.clientFingerprint,
      deviceId: resolvedDeviceId,
      deviceLabel: resolvedDeviceLabel,
      sourceOrigin: resolvedSourceOrigin,
      detail: `Unlocked on ${resolvedDeviceLabel} · ${isNewDevice ? 'Device bound' : 'Bound re-login'} (${matchedKey.boundDevices.length}/${maxUsers} users · Device use ${deviceUsageCount}/${perDeviceLimitText})`,
    });

    this.db.authorized_sessions.unshift({
      sessionId,
      appId: params.appId,
      keyId: matchedKey.keyId,
      grantId,
      status: 'active',
      issuedAt,
      expiresAt,
      clientFingerprint: params.clientFingerprint,
      deviceId: resolvedDeviceId,
      deviceLabel: resolvedDeviceLabel,
      sourceOrigin: resolvedSourceOrigin,
    });

    this.db.access_grants.unshift({
      grantId,
      sessionId,
      appId: params.appId,
      keyId: matchedKey.keyId,
      grantTokenHash: sha256Hex(grantToken),
      status: 'active',
      issuedAt,
      expiresAt,
    });

    this.persistDb();
    this.addAuditLog(
      'SESSION_AUTHORIZED',
      'info',
      `Session ${sessionId} unlocked "${application.displayName}" on ${resolvedDeviceLabel} using ${matchedKey.maskedKey} (${matchedKey.boundDevices.length}/${maxUsers} users)`,
      params.appId
    );

    return {
      authorized: true,
      sessionId,
      grantToken,
      keyId: matchedKey.keyId,
      usageCount: matchedKey.usageCount,
      maxSessions: matchedKey.maxSessions,
      maxUsers,
      boundDevicesCount: matchedKey.boundDevicesCount,
      maxUsesPerDevice,
      deviceUsageCount,
      keyStatus: matchedKey.status,
      deviceId: resolvedDeviceId,
      deviceLabel: resolvedDeviceLabel,
      appName: application.displayName,
      expiresAt,
      expiresAtIst: formatIstTimestamp(expiresAt),
      serverUtc: issuedAt,
      serverIst: formatIstTimestamp(nowMs),
      serverEpochMs: nowMs,
      bundle,
    };
  }

  public checkSessionStatus(
    sessionId: string,
    grantToken: string,
    nowMs: number = Date.now()
  ): {
    active: boolean;
    status: SessionStatus | 'not_found';
    errorType?: 'not_found' | 'expired';
    serverUtc: string;
    serverIst: string;
    serverEpochMs: number;
    expiresAt?: string;
    expiresAtIst?: string;
    remainingSeconds: number;
    reason?: string;
  } {
    this.syncTimeStates(nowMs);
    const sess = this.db.authorized_sessions.find((s) => s.sessionId === sessionId);
    if (!sess) {
      return {
        active: false,
        status: 'not_found',
        errorType: 'not_found',
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
        remainingSeconds: 0,
        reason: KEY_NOT_FOUND_MESSAGE,
      };
    }

    const grant = this.db.access_grants.find((g) => g.grantId === sess.grantId && g.sessionId === sessionId);
    if (!grant || grant.grantTokenHash !== sha256Hex(grantToken)) {
      return {
        active: false,
        status: 'revoked',
        errorType: 'not_found',
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
        remainingSeconds: 0,
        reason: KEY_NOT_FOUND_MESSAGE,
      };
    }

    const key = this.db.application_keys.find((k) => k.keyId === sess.keyId);
    if (!key || key.status === 'revoked') {
      sess.status = 'revoked';
      grant.status = 'revoked';
      this.persistDb();
      return {
        active: false,
        status: 'revoked',
        errorType: 'not_found',
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
        remainingSeconds: 0,
        reason: KEY_NOT_FOUND_MESSAGE,
      };
    }

    const expMs = Date.parse(sess.expiresAt);
    if (sess.status !== 'active' || grant.status !== 'active' || nowMs >= expMs) {
      if (sess.status === 'active') {
        sess.status = 'expired';
        sess.terminatedAt = nowIso(nowMs);
        grant.status = 'expired';
        this.persistDb();
      }
      return {
        active: false,
        status: sess.status,
        errorType: sess.status === 'revoked' || sess.status === 'terminated' ? 'not_found' : 'expired',
        serverUtc: nowIso(nowMs),
        serverIst: formatIstTimestamp(nowMs),
        serverEpochMs: nowMs,
        expiresAt: sess.expiresAt,
        expiresAtIst: formatIstTimestamp(sess.expiresAt),
        remainingSeconds: 0,
        reason:
          sess.status === 'revoked' || sess.status === 'terminated'
            ? KEY_NOT_FOUND_MESSAGE
            : KEY_EXPIRED_MESSAGE,
      };
    }

    const remainingSeconds = Math.max(0, Math.floor((expMs - nowMs) / 1000));
    return {
      active: true,
      status: 'active',
      serverUtc: nowIso(nowMs),
      serverIst: formatIstTimestamp(nowMs),
      serverEpochMs: nowMs,
      expiresAt: sess.expiresAt,
      expiresAtIst: formatIstTimestamp(sess.expiresAt),
      remainingSeconds,
    };
  }

  public terminateSession(sessionId: string): AuthorizedSessionRecord {
    this.syncTimeStates();
    const sess = this.db.authorized_sessions.find((s) => s.sessionId === sessionId);
    if (!sess) throw new Error('Session not found');
    const now = nowIso();
    sess.status = 'terminated';
    sess.terminatedAt = now;
    for (const grant of this.db.access_grants) {
      if (grant.sessionId === sessionId) {
        grant.status = 'revoked';
      }
    }
    this.persistDb();
    this.addAuditLog('SESSION_TERMINATED', 'warning', `Terminated active session ${sessionId}`, sess.appId);
    return sess;
  }

  public revokeDevice(params: {
    appId: string;
    deviceId: string;
    deviceLabel?: string;
    sessionId?: string;
    reason?: string;
  }): { ban: RevokedDeviceRecord; revokedSessionIds: string[] } {
    this.syncTimeStates();
    const appId = params.appId.trim();
    const deviceId = params.deviceId.trim();
    if (!appId || !deviceId) {
      throw new Error('Application ID and Device ID are required');
    }
    const banId = `${appId}__${deviceId}`;
    const now = nowIso();
    const label = (params.deviceLabel || '').trim() || deviceId;
    const reason = (params.reason || '').trim() || 'Revoked by Master Administrator';

    let ban = this.db.revoked_devices.find((d) => d.banId === banId);
    if (!ban) {
      ban = {
        banId,
        appId,
        deviceId,
        deviceLabel: label,
        reason,
        revokedAt: now,
      };
      this.db.revoked_devices.unshift(ban);
    } else {
      ban.deviceLabel = label;
      ban.reason = reason;
      ban.revokedAt = now;
    }

    const revokedSessionIds: string[] = [];
    for (const sess of this.db.authorized_sessions) {
      const sameDevice =
        sess.appId === appId &&
        (sess.deviceId === deviceId || (params.sessionId && sess.sessionId === params.sessionId));
      if (sameDevice && sess.status === 'active') {
        sess.status = 'revoked';
        sess.terminatedAt = now;
        revokedSessionIds.push(sess.sessionId);
      }
    }
    for (const grant of this.db.access_grants) {
      if (revokedSessionIds.includes(grant.sessionId) && grant.status === 'active') {
        grant.status = 'revoked';
      }
    }

    this.persistDb();
    this.addAuditLog(
      'DEVICE_ACCESS_REVOKED',
      'warning',
      `Revoked device ${label} (${deviceId}) and terminated ${revokedSessionIds.length} active session(s)`,
      appId
    );
    return { ban, revokedSessionIds };
  }

  public unrevokeDevice(banId: string): void {
    const existing = this.db.revoked_devices.find((d) => d.banId === banId);
    if (!existing) throw new Error('Revoked device entry not found');
    this.db.revoked_devices = this.db.revoked_devices.filter((d) => d.banId !== banId);
    this.persistDb();
    this.addAuditLog(
      'DEVICE_ACCESS_RESTORED',
      'info',
      `Restored access for device ${existing.deviceLabel} (${existing.deviceId})`,
      existing.appId
    );
  }

  public getRevokedDevices(appId?: string) {
    const list = appId
      ? this.db.revoked_devices.filter((d) => d.appId === appId)
      : this.db.revoked_devices;
    return list.map((d) => {
      const app = this.db.applications.find((a) => a.appId === d.appId);
      return {
        ...d,
        appName: app?.displayName || d.appId,
      };
    });
  }

  public syncCloudTelemetry(payload: {
    keyStatuses?: Array<{
      keyId: string;
      usageCount: number;
      boundDevicesCount?: number;
      status: KeyStatus;
    }>;
    keyDevices?: Array<{
      bindingId: string;
      keyId: string;
      appId: string;
      deviceId: string;
      deviceLabel: string;
      sourceOrigin?: string;
      usageCount: number;
      maxUsesPerDevice?: number;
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
  }): { updatedKeys: number; addedUnlocks: number } {
    const nowMs = Date.now();
    let changed = false;
    let updatedKeys = 0;
    let addedUnlocks = 0;

    if (Array.isArray(payload.revokedDevices)) {
      for (const rd of payload.revokedDevices) {
        if (!rd || !rd.banId || !rd.appId || !rd.deviceId) continue;
        const exists = this.db.revoked_devices.some((d) => d.banId === rd.banId);
        if (!exists) {
          this.db.revoked_devices.unshift({
            banId: rd.banId,
            appId: rd.appId,
            deviceId: rd.deviceId,
            deviceLabel: rd.deviceLabel || rd.deviceId,
            reason: rd.reason || 'Revoked in cloud sync',
            revokedAt: nowIso(rd.revokedAtMs || nowMs),
          });
          changed = true;
        }
      }
    }

    if (Array.isArray(payload.keyDevices)) {
      for (const kd of payload.keyDevices) {
        if (!kd || !kd.keyId || !kd.deviceId) continue;
        const localKey = this.db.application_keys.find((k) => k.keyId === kd.keyId);
        if (!localKey) continue;
        if (!Array.isArray(localKey.boundDevices)) localKey.boundDevices = [];
        const existingDev = localKey.boundDevices.find((d) => d.deviceId === kd.deviceId);
        const firstIso = nowIso(kd.firstUnlockedAtMs || nowMs);
        const lastIso = nowIso(kd.lastUnlockedAtMs || nowMs);
        const { timingMode, durationMs } = this.getKeyTimingConfig(localKey);
        const resolvedDevExpIso =
          typeof kd.expiresAtMs === 'number' && kd.expiresAtMs > 0
            ? nowIso(kd.expiresAtMs)
            : timingMode === 'on_first_use'
              ? nowIso((kd.firstUnlockedAtMs || nowMs) + durationMs)
              : localKey.expiresAt;
        if (existingDev) {
          const nextDevUsage = Math.max(existingDev.usageCount, kd.usageCount || 1);
          if (
            nextDevUsage !== existingDev.usageCount ||
            kd.deviceLabel !== existingDev.deviceLabel ||
            (!existingDev.expiresAt && resolvedDevExpIso)
          ) {
            existingDev.usageCount = nextDevUsage;
            existingDev.lastUsedAt = lastIso;
            if (!existingDev.expiresAt && resolvedDevExpIso) {
              existingDev.expiresAt = resolvedDevExpIso;
            }
            if (kd.deviceLabel) existingDev.deviceLabel = kd.deviceLabel;
            if (kd.sourceOrigin) existingDev.sourceOrigin = kd.sourceOrigin;
            changed = true;
          }
        } else {
          localKey.boundDevices.push({
            deviceId: kd.deviceId,
            deviceLabel: kd.deviceLabel || kd.deviceId,
            usageCount: Math.max(1, kd.usageCount || 1),
            firstBoundAt: firstIso,
            lastUsedAt: lastIso,
            expiresAt: resolvedDevExpIso,
            sourceOrigin: kd.sourceOrigin,
          });
          changed = true;
        }
        localKey.boundDevicesCount = Math.max(localKey.boundDevicesCount || 0, localKey.boundDevices.length);
      }
    }

    if (Array.isArray(payload.keyStatuses)) {
      for (const ks of payload.keyStatuses) {
        if (!ks || !ks.keyId) continue;
        const localKey = this.db.application_keys.find((k) => k.keyId === ks.keyId);
        if (!localKey) continue;
        const prevUsage = localKey.usageCount;
        const prevBound = localKey.boundDevicesCount || 0;
        const prevStatus = localKey.status;
        const maxTotal =
          localKey.maxUsesPerDevice > 0
            ? localKey.maxUsers * localKey.maxUsesPerDevice
            : 1_000_000;
        const nextUsage = Math.min(maxTotal, Math.max(localKey.usageCount, ks.usageCount || 0));
        if (nextUsage > localKey.usageCount) {
          localKey.usageCount = nextUsage;
        }
        if (typeof ks.boundDevicesCount === 'number' && ks.boundDevicesCount > (localKey.boundDevicesCount || 0)) {
          localKey.boundDevicesCount = Math.min(localKey.maxUsers, ks.boundDevicesCount);
        }
        if (ks.status === 'revoked' && localKey.status !== 'revoked') {
          localKey.status = 'revoked';
          localKey.revokedAt = localKey.revokedAt || nowIso(nowMs);
        } else if (localKey.status !== 'revoked' && ks.status === 'exhausted') {
          localKey.status = 'exhausted';
        }
        localKey.cloudSynced = true;
        if (
          localKey.usageCount !== prevUsage ||
          (localKey.boundDevicesCount || 0) !== prevBound ||
          localKey.status !== prevStatus
        ) {
          updatedKeys += 1;
          changed = true;
        }
      }
    }

    if (Array.isArray(payload.unlocks)) {
      const sortedUnlocks = [...payload.unlocks].sort((a, b) => (a.unlockedAtMs || 0) - (b.unlockedAtMs || 0));
      for (const u of sortedUnlocks) {
        if (!u || !u.unlockId || !u.keyId || !u.appId) continue;
        const localKey = this.db.application_keys.find((k) => k.keyId === u.keyId);
        const app = this.db.applications.find((a) => a.appId === u.appId);
        if (!localKey && !app) continue;

        const isBannedDevice = this.db.revoked_devices.some(
          (d) => d.appId === u.appId && d.deviceId === u.deviceId
        );
        const resolvedStatus: SessionStatus =
          u.status === 'revoked' || isBannedDevice || localKey?.status === 'revoked'
            ? 'revoked'
            : u.status === 'expired' || nowMs >= (u.expiresAtMs || 0)
              ? 'expired'
              : 'active';

        const existingSess = this.db.authorized_sessions.find((s) => s.sessionId === u.unlockId);
        if (existingSess) {
          if (existingSess.status === 'active' && resolvedStatus !== 'active') {
            existingSess.status = resolvedStatus;
            existingSess.terminatedAt = nowIso(nowMs);
            changed = true;
          }
          continue;
        }

        const issuedAt = nowIso(u.unlockedAtMs || nowMs);
        const expiresAt = nowIso(u.expiresAtMs || nowMs);
        this.db.authorized_sessions.unshift({
          sessionId: u.unlockId,
          appId: u.appId,
          keyId: u.keyId,
          grantId: `cloud_${u.unlockId}`,
          status: resolvedStatus,
          issuedAt,
          expiresAt,
          terminatedAt: resolvedStatus === 'active' ? undefined : nowIso(nowMs),
          clientFingerprint: u.userAgent || u.deviceLabel || 'Standalone Protected HTML',
          deviceId: u.deviceId,
          deviceLabel: u.deviceLabel,
          sourceOrigin: u.sourceOrigin || 'Standalone HTML',
        });

        if (localKey) {
          if (!Array.isArray(localKey.boundDevices)) localKey.boundDevices = [];
          if (u.deviceId) {
            const devRec = localKey.boundDevices.find((d) => d.deviceId === u.deviceId);
            if (devRec) {
              devRec.usageCount = Math.max(devRec.usageCount, 1);
              if (!devRec.expiresAt && u.expiresAtMs > 0) {
                devRec.expiresAt = expiresAt;
              }
              if (Date.parse(issuedAt) > Date.parse(devRec.lastUsedAt)) {
                devRec.lastUsedAt = issuedAt;
              }
            } else {
              localKey.boundDevices.push({
                deviceId: u.deviceId,
                deviceLabel: u.deviceLabel || u.deviceId,
                usageCount: 1,
                firstBoundAt: issuedAt,
                lastUsedAt: issuedAt,
                expiresAt: u.expiresAtMs > 0 ? expiresAt : undefined,
                sourceOrigin: u.sourceOrigin || 'Standalone HTML',
              });
            }
            localKey.boundDevicesCount = Math.max(
              localKey.boundDevicesCount || 0,
              localKey.boundDevices.length
            );
          }

          if (typeof u.usageNumber === 'number' && u.usageNumber > localKey.usageCount) {
            localKey.usageCount = u.usageNumber;
          }
          const hasEvent = localKey.usageHistory.some((ev) => ev.sessionId === u.unlockId);
          if (!hasEvent) {
            localKey.usageHistory.unshift({
              eventId: makeId('kev'),
              timestamp: issuedAt,
              action: 'unlocked',
              sessionId: u.unlockId,
              clientFingerprint: u.userAgent || u.deviceLabel,
              deviceId: u.deviceId,
              deviceLabel: u.deviceLabel,
              sourceOrigin: u.sourceOrigin || 'Standalone HTML',
              detail: `Unlocked on ${u.deviceLabel} (${u.sourceOrigin || 'Standalone HTML'}) · Users ${localKey.boundDevicesCount}/${localKey.maxUsers}`,
            });
          }
        }

        this.db.security_audit_logs.unshift({
          logId: makeId('log'),
          appId: u.appId,
          eventType: 'LAUNCHER_UNLOCKED',
          severity: 'info',
          message: `HTML unlocked "${app?.displayName || u.appId}" on ${u.deviceLabel} (${u.deviceId}) using ${localKey?.maskedKey || u.keyId}`,
          timestamp: issuedAt,
        });
        if (this.db.security_audit_logs.length > 500) {
          this.db.security_audit_logs.length = 500;
        }
        addedUnlocks += 1;
        changed = true;
      }
      // Keep sessions newest-first
      this.db.authorized_sessions.sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt));
    }

    if (changed) {
      this.persistDb();
    }
    return { updatedKeys, addedUnlocks };
  }

  // Transactional complete application deletion
  public deleteApplication(appId: string): {
    deletedAppId: string;
    deletedPackageId: string;
    deletedKeyIds: string[];
    deletedLookupIds: string[];
    revokedKeysCount: number;
    terminatedSessionsCount: number;
    removedGrantsCount: number;
  } {
    const start = Date.now();
    const application = this.db.applications.find((a) => a.appId === appId);
    if (!application) {
      throw new Error('Application not found');
    }

    // Snapshot before transactional mutation for rollback on partial storage failure
    const snapshot = JSON.stringify(this.db);
    try {
      const boundKeys = this.db.application_keys.filter((k) => k.appId === appId);
      const boundSessions = this.db.authorized_sessions.filter((s) => s.appId === appId);
      const boundGrants = this.db.access_grants.filter((g) => g.appId === appId);

      // 1-3: Revoke keys, terminate sessions, remove grants & device bans
      this.db.application_keys = this.db.application_keys.filter((k) => k.appId !== appId);
      this.db.authorized_sessions = this.db.authorized_sessions.filter((s) => s.appId !== appId);
      this.db.access_grants = this.db.access_grants.filter((g) => g.appId !== appId);
      this.db.revoked_devices = this.db.revoked_devices.filter((d) => d.appId !== appId);

      // 4: Delete encrypted package and optional master backup from storage
      const pkgPath = this.resolveSafePath(this.packagesDir, `${application.packageId}.tvpkg`);
      if (fs.existsSync(pkgPath)) {
        fs.unlinkSync(pkgPath);
      }
      const bakPath = this.resolveSafePath(this.backupsDir, `${appId}.tvbak`);
      if (fs.existsSync(bakPath)) {
        fs.unlinkSync(bakPath);
      }

      // 5-6: Delete encrypted_packages and application metadata records
      this.db.encrypted_packages = this.db.encrypted_packages.filter((p) => p.appId !== appId);
      this.db.applications = this.db.applications.filter((a) => a.appId !== appId);

      // 7: Persist & record deletion event without sensitive secrets
      this.persistDb();
      const durationMs = Math.max(1, Date.now() - start);
      this.addEncryptionOp(
        'delete',
        'success',
        durationMs,
        `Permanently deleted "${application.displayName}" (${boundKeys.length} keys, ${boundSessions.length} sessions purged)`
      );
      this.addAuditLog(
        'APPLICATION_PERMANENTLY_DELETED',
        'critical',
        `Permanently deleted application "${application.displayName}" (${appId}), purged ${boundKeys.length} keys and ${boundSessions.length} sessions`
      );

      return {
        deletedAppId: appId,
        deletedPackageId: application.packageId,
        deletedKeyIds: boundKeys.map((k) => k.keyId),
        deletedLookupIds: boundKeys
          .map((k) => k.lookupId || k.offlineEnvelope?.lookupId)
          .filter((id): id is string => Boolean(id)),
        revokedKeysCount: boundKeys.length,
        terminatedSessionsCount: boundSessions.length,
        removedGrantsCount: boundGrants.length,
      };
    } catch (err) {
      // Rollback DB state if storage unlink or persistence failed
      this.db = JSON.parse(snapshot) as VaultDatabase;
      this.persistDb();
      throw err;
    }
  }

  public getApplicationsWithCounts(nowMs: number = Date.now()) {
    this.syncTimeStates(nowMs);
    return this.db.applications.map((app) => {
      const keys = this.db.application_keys.filter((k) => k.appId === app.appId);
      const pkg = this.db.encrypted_packages.find((p) => p.packageId === app.packageId);
      return {
        ...app,
        totalKeys: keys.length,
        activeKeys: keys.filter((k) => k.status === 'active').length,
        scheduledKeys: keys.filter((k) => k.status === 'scheduled').length,
        expiredKeys: keys.filter((k) => k.status === 'expired').length,
        revokedKeys: keys.filter((k) => k.status === 'revoked').length,
        exhaustedKeys: keys.filter((k) => k.status === 'exhausted').length,
        packageMeta: pkg || null,
      };
    });
  }

  public getKeysPublic(appId?: string, nowMs: number = Date.now()) {
    this.syncTimeStates(nowMs);
    const list = appId
      ? this.db.application_keys.filter((k) => k.appId === appId)
      : this.db.application_keys;

    return list.map((k) => {
      const app = this.db.applications.find((a) => a.appId === k.appId);
      const { timingMode, durationMs } = this.getKeyTimingConfig(k);
      const boundDevices = Array.isArray(k.boundDevices) ? k.boundDevices : [];
      const mappedDevices = boundDevices.map((d) => {
        const expIso =
          d.expiresAt ||
          (timingMode === 'on_first_use'
            ? nowIso(Date.parse(d.firstBoundAt) + durationMs)
            : k.expiresAt);
        const expMs = Date.parse(expIso);
        return {
          deviceId: d.deviceId,
          deviceLabel: d.deviceLabel,
          sourceOrigin: d.sourceOrigin || 'Launcher',
          usageCount: d.usageCount,
          firstUnlockedAt: d.firstBoundAt,
          lastUnlockedAt: d.lastUsedAt,
          expiresAt: expIso,
          remainingSeconds: Number.isFinite(expMs) ? Math.max(0, Math.floor((expMs - nowMs) / 1000)) : 0,
        };
      });
      let remainingSeconds = 0;
      if (k.status === 'active') {
        if (timingMode === 'on_first_use') {
          const activeDeviceRem = mappedDevices
            .map((d) => d.remainingSeconds)
            .filter((r) => r > 0);
          remainingSeconds =
            activeDeviceRem.length > 0
              ? Math.max(...activeDeviceRem)
              : Math.max(1, Math.floor(durationMs / 1000));
        } else {
          remainingSeconds = Math.max(0, Math.floor((Date.parse(k.expiresAt) - nowMs) / 1000));
        }
      }
      return {
        keyId: k.keyId,
        appId: k.appId,
        appName: app?.displayName || k.appId,
        maskedKey: k.maskedKey,
        label: k.label,
        usagePolicy: k.usagePolicy,
        timingMode,
        durationMs,
        durationMinutes: Math.max(1, Math.round(durationMs / 60_000)),
        maxSessions: k.maxSessions,
        maxUsers: k.maxUsers ?? (k.usagePolicy === 'one_time' ? 1 : 10),
        maxUsesPerDevice: k.maxUsesPerDevice ?? (k.usagePolicy === 'one_time' ? 1 : 0),
        boundDevicesCount: Math.max(k.boundDevicesCount || 0, boundDevices.length),
        boundDevices: mappedDevices,
        usageCount: k.usageCount,
        status: k.status,
        activatesAt: k.activatesAt,
        expiresAt: k.expiresAt,
        createdAt: k.createdAt,
        deviceRestriction: k.deviceRestriction,
        revokedAt: k.revokedAt,
        cloudSynced: Boolean(k.cloudSynced),
        lookupId: k.lookupId || k.offlineEnvelope?.lookupId,
        offlineEnvelope: k.offlineEnvelope || null,
        remainingSeconds,
        usageHistory: k.usageHistory,
      };
    });
  }

  public getSessionsPublic(nowMs: number = Date.now()) {
    this.syncTimeStates(nowMs);
    return this.db.authorized_sessions.map((s) => {
      const app = this.db.applications.find((a) => a.appId === s.appId);
      const key = this.db.application_keys.find((k) => k.keyId === s.keyId);
      const remainingSeconds =
        s.status === 'active' ? Math.max(0, Math.floor((Date.parse(s.expiresAt) - nowMs) / 1000)) : 0;
      const isDeviceRevoked = Boolean(
        s.deviceId && this.db.revoked_devices.some((d) => d.appId === s.appId && d.deviceId === s.deviceId)
      );
      return {
        ...s,
        appName: app?.displayName || s.appId,
        maskedKey: key?.maskedKey || 'Deleted Key',
        deviceRevoked: isDeviceRevoked,
        remainingSeconds,
      };
    });
  }

  public getDashboardSummary(nowMs: number = Date.now()) {
    this.syncTimeStates(nowMs);
    const keys = this.db.application_keys;
    const sessions = this.db.authorized_sessions;
    return {
      serverUtc: nowIso(nowMs),
      serverIst: formatIstTimestamp(nowMs),
      serverEpochMs: nowMs,
      totalApplications: this.db.applications.length,
      totalKeys: keys.length,
      activeKeys: keys.filter((k) => k.status === 'active').length,
      scheduledKeys: keys.filter((k) => k.status === 'scheduled').length,
      expiredKeys: keys.filter((k) => k.status === 'expired').length,
      revokedKeys: keys.filter((k) => k.status === 'revoked').length,
      exhaustedKeys: keys.filter((k) => k.status === 'exhausted').length,
      activeSessions: sessions.filter((s) => s.status === 'active').length,
      recentOperations: this.db.encryption_operations.slice(0, 12),
      recentLogs: this.db.security_audit_logs.slice(0, 12),
      activeMasterKey: this.getActiveMasterKey(),
    };
  }

  public exportCloudVaultSnapshot(wrapPasscode?: string): CloudVaultSnapshot {
    this.syncTimeStates();
    const effectivePasscode = wrapPasscode?.trim() || process.env.MASTER_PASSCODE?.trim() || '';
    const adminEmail = this.getEffectiveAdminEmail();
    const masterKeyWraps: CloudMasterWrapRecord[] = [];

    if (effectivePasscode) {
      for (const meta of this.db.master_key_metadata) {
        const keyBuf =
          this.masterKeysById.get(meta.masterKeyId) ||
          (meta.fingerprint === computeKeyFingerprint(this.masterKeyBuffer) ? this.masterKeyBuffer : undefined);
        if (!keyBuf) continue;
        const wrapped = wrapMasterKeyWithPasscode(keyBuf, effectivePasscode);
        masterKeyWraps.push({
          wrapId: meta.masterKeyId,
          masterKeyId: meta.masterKeyId,
          ...(adminEmail ? { adminEmail } : {}),
          fingerprint: meta.fingerprint,
          createdAt: meta.createdAt,
          updatedAt: nowIso(),
          ...wrapped,
        });
      }
    }

    const CHUNK_SIZE = 500_000;
    const packageChunks: CloudPackageChunk[] = [];
    const encrypted_packages: CloudVaultSnapshot['encrypted_packages'] = [];

    for (const pkg of this.db.encrypted_packages) {
      let chunkCount = 0;
      let backupChunkCount = 0;
      const pkgPath = this.resolveSafePath(this.packagesDir, `${pkg.packageId}.tvpkg`);
      if (fs.existsSync(pkgPath)) {
        const rawPkg = fs.readFileSync(pkgPath, 'utf8');
        chunkCount = Math.max(1, Math.ceil(rawPkg.length / CHUNK_SIZE));
        for (let i = 0; i < chunkCount; i++) {
          const slice = rawPkg.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
          packageChunks.push({
            chunkId: `${pkg.packageId}__pkg_c${String(i).padStart(4, '0')}`,
            packageId: pkg.packageId,
            appId: pkg.appId,
            chunkKind: 'package',
            chunkIndex: i,
            totalChunks: chunkCount,
            data: slice,
            updatedAt: pkg.createdAt,
          });
        }
      }

      const bakPath = this.resolveSafePath(this.backupsDir, `${pkg.appId}.tvbak`);
      if (fs.existsSync(bakPath)) {
        const rawBak = fs.readFileSync(bakPath, 'utf8');
        if (rawBak.length > 0) {
          backupChunkCount = Math.max(1, Math.ceil(rawBak.length / CHUNK_SIZE));
          for (let i = 0; i < backupChunkCount; i++) {
            const slice = rawBak.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
            packageChunks.push({
              chunkId: `${pkg.packageId}__bak_c${String(i).padStart(4, '0')}`,
              packageId: pkg.packageId,
              appId: pkg.appId,
              chunkKind: 'backup',
              chunkIndex: i,
              totalChunks: backupChunkCount,
              data: slice,
              updatedAt: pkg.createdAt,
            });
          }
        }
      }

      if (chunkCount > 0) {
        encrypted_packages.push({
          ...pkg,
          chunkCount,
          backupChunkCount,
        });
      }
    }

    return {
      adminEmail,
      masterKeyWraps,
      master_key_metadata: this.db.master_key_metadata,
      applications: this.getApplicationsWithCounts(),
      encrypted_packages,
      packageChunks,
      application_keys: this.db.application_keys,
      authorized_sessions: this.db.authorized_sessions,
      revoked_devices: this.db.revoked_devices,
      security_audit_logs: this.db.security_audit_logs.slice(0, 100),
      encryption_operations: this.db.encryption_operations.slice(0, 100),
    };
  }

  public hydrateFromCloudSnapshot(
    snapshot: Partial<CloudVaultSnapshot>,
    wrapPasscode?: string
  ): {
    restoredApps: number;
    restoredPackages: number;
    restoredKeys: number;
    restoredSessions: number;
    restoredMasterKey: boolean;
  } {
    const effectivePasscode = wrapPasscode?.trim() || process.env.MASTER_PASSCODE?.trim() || '';
    let restoredMasterKey = false;
    let restoredApps = 0;
    let restoredPackages = 0;
    let restoredKeys = 0;
    let restoredSessions = 0;
    let changed = false;

    if (snapshot.adminEmail && isValidEmail(snapshot.adminEmail) && !this.db.adminConfig.adminEmail) {
      this.db.adminConfig.adminEmail = normalizeEmail(snapshot.adminEmail);
      changed = true;
    }

    // 1. Recover Master Authority Key(s) into keyring and adopt if local vault is fresh/empty
    const hadNoAppsBeforeHydrate = this.db.applications.length === 0;
    const activeCloudMetaIds = new Set(
      (snapshot.master_key_metadata || []).filter((m) => m.status === 'active').map((m) => m.masterKeyId)
    );
    const wraps = Array.isArray(snapshot.masterKeyWraps) ? snapshot.masterKeyWraps : [];
    const sortedWraps = [...wraps].sort((a, b) => {
      const aActive = activeCloudMetaIds.has(a.masterKeyId) ? 1 : 0;
      const bActive = activeCloudMetaIds.has(b.masterKeyId) ? 1 : 0;
      if (aActive !== bActive) return bActive - aActive;
      return Date.parse(b.updatedAt || b.createdAt || '') - Date.parse(a.updatedAt || a.createdAt || '');
    });

    if (effectivePasscode && sortedWraps.length > 0) {
      let adoptedPrimary = false;
      for (const wrap of sortedWraps) {
        try {
          const keyBuf = unwrapMasterKeyWithPasscode(wrap, effectivePasscode);
          const fp = computeKeyFingerprint(keyBuf);
          if (fp !== wrap.fingerprint) continue;
          this.masterKeysById.set(wrap.masterKeyId, keyBuf);
          if (
            hadNoAppsBeforeHydrate &&
            !adoptedPrimary &&
            !process.env.MASTER_VAULT_KEY?.trim()
          ) {
            this.masterKeyBuffer = keyBuf;
            fs.writeFileSync(this.masterKeyPath, keyBuf.toString('hex'), { mode: 0o600 });
            adoptedPrimary = true;
            restoredMasterKey = true;
            // Replace unused fresh container metadata with cloud master key metadata
            this.db.master_key_metadata = this.db.master_key_metadata.filter(
              (m) => m.fingerprint === fp
            );
            changed = true;
          }
        } catch {
          // Ignore wraps created under a different passcode
        }
      }
    }

    // 2. Merge master_key_metadata
    for (const meta of snapshot.master_key_metadata || []) {
      if (!meta || !meta.masterKeyId) continue;
      if (!this.db.master_key_metadata.some((m) => m.masterKeyId === meta.masterKeyId)) {
        const isCurrentActive = meta.fingerprint === computeKeyFingerprint(this.masterKeyBuffer);
        this.db.master_key_metadata.push({
          ...meta,
          status: isCurrentActive ? 'active' : 'retired',
        });
        changed = true;
      }
    }
    this.ensureMasterKeyMetadata();

    // 3. Reassemble encrypted chunks and restore applications + packages
    const chunkMap = new Map<string, CloudPackageChunk[]>();
    for (const chunk of snapshot.packageChunks || []) {
      if (!chunk || !chunk.packageId || !chunk.chunkKind) continue;
      const key = `${chunk.packageId}::${chunk.chunkKind}`;
      const arr = chunkMap.get(key) || [];
      arr.push(chunk);
      chunkMap.set(key, arr);
    }

    const pkgById = new Map<string, EncryptedPackageRecord>();
    for (const p of snapshot.encrypted_packages || []) {
      if (p && p.packageId) {
        pkgById.set(p.packageId, {
          packageId: p.packageId,
          appId: p.appId,
          algorithm: p.algorithm,
          wrappedDek: p.wrappedDek,
          aadMeta: p.aadMeta,
          aadDigest: p.aadDigest,
          cipherSha256: p.cipherSha256,
          metrics: p.metrics,
          masterKeyId: p.masterKeyId,
          createdAt: p.createdAt,
        });
      }
    }

    for (const cloudApp of snapshot.applications || []) {
      if (!cloudApp || !cloudApp.appId || !cloudApp.packageId) continue;
      const pkgMeta = pkgById.get(cloudApp.packageId);
      const localApp = this.db.applications.find((a) => a.appId === cloudApp.appId);
      const pkgPath = this.resolveSafePath(this.packagesDir, `${cloudApp.packageId}.tvpkg`);
      const hasLocalPkgFile = fs.existsSync(pkgPath);

      if (!hasLocalPkgFile && pkgMeta) {
        const pkgChunks = (chunkMap.get(`${cloudApp.packageId}::package`) || []).sort(
          (a, b) => a.chunkIndex - b.chunkIndex
        );
        const expectedTotal = pkgChunks[0]?.totalChunks || 0;
        const complete =
          pkgChunks.length > 0 &&
          pkgChunks.length === expectedTotal &&
          pkgChunks.every((c, idx) => c.chunkIndex === idx);

        if (complete) {
          const layer5Payload = pkgChunks.map((c) => c.data).join('');
          if (sha256Hex(layer5Payload) === pkgMeta.cipherSha256) {
            fs.writeFileSync(pkgPath, layer5Payload, { encoding: 'utf8', mode: 0o600 });
            restoredPackages += 1;
            changed = true;
          } else {
            continue; // Do not hydrate corrupted payload
          }
        } else {
          continue;
        }
      }

      const bakPath = this.resolveSafePath(this.backupsDir, `${cloudApp.appId}.tvbak`);
      if (!fs.existsSync(bakPath)) {
        const bakChunks = (chunkMap.get(`${cloudApp.packageId}::backup`) || []).sort(
          (a, b) => a.chunkIndex - b.chunkIndex
        );
        const expectedBakTotal = bakChunks[0]?.totalChunks || 0;
        if (
          bakChunks.length > 0 &&
          bakChunks.length === expectedBakTotal &&
          bakChunks.every((c, idx) => c.chunkIndex === idx)
        ) {
          fs.writeFileSync(bakPath, bakChunks.map((c) => c.data).join(''), {
            encoding: 'utf8',
            mode: 0o600,
          });
          changed = true;
        }
      }

      if (pkgMeta && !this.db.encrypted_packages.some((p) => p.packageId === pkgMeta.packageId)) {
        this.db.encrypted_packages.unshift(pkgMeta);
        changed = true;
      }

      if (!localApp && fs.existsSync(pkgPath)) {
        this.db.applications.unshift({
          appId: cloudApp.appId,
          displayName: cloudApp.displayName,
          originalFilename: cloudApp.originalFilename,
          packageType: cloudApp.packageType,
          packageId: cloudApp.packageId,
          packageSize: cloudApp.packageSize,
          plaintextSize: cloudApp.plaintextSize ?? pkgMeta?.metrics?.plaintextBytes ?? 0,
          encryptionStatus: cloudApp.encryptionStatus,
          applicationStatus: cloudApp.applicationStatus === 'archived' ? 'archived' : 'active',
          hasMasterBackup: Boolean(cloudApp.hasMasterBackup),
          uploadedAt: cloudApp.uploadedAt,
          encryptedAt: cloudApp.encryptedAt,
          lastVerifiedAt: cloudApp.lastVerifiedAt,
        });
        restoredApps += 1;
        changed = true;
      }
    }

    // 4. Restore/merge application keys for present applications
    const appIdSet = new Set(this.db.applications.map((a) => a.appId));
    for (const cloudKey of snapshot.application_keys || []) {
      if (!cloudKey || !cloudKey.keyId || !appIdSet.has(cloudKey.appId)) continue;
      if (!cloudKey.verifierHash) continue;
      const localKey = this.db.application_keys.find((k) => k.keyId === cloudKey.keyId);
      if (!localKey) {
        const boundDevices = Array.isArray(cloudKey.boundDevices) ? cloudKey.boundDevices : [];
        this.db.application_keys.unshift({
          ...cloudKey,
          boundDevices,
          boundDevicesCount: Math.max(cloudKey.boundDevicesCount || 0, boundDevices.length),
          usageHistory: Array.isArray(cloudKey.usageHistory) ? cloudKey.usageHistory : [],
          cloudSynced: true,
        });
        restoredKeys += 1;
        changed = true;
      } else {
        if (!localKey.timingMode && cloudKey.timingMode) {
          localKey.timingMode = cloudKey.timingMode;
          changed = true;
        }
        if ((!localKey.durationMs || localKey.durationMs < 60_000) && typeof cloudKey.durationMs === 'number' && cloudKey.durationMs >= 60_000) {
          localKey.durationMs = cloudKey.durationMs;
          changed = true;
        }
        if (cloudKey.usageCount > localKey.usageCount) {
          localKey.usageCount = cloudKey.usageCount;
          changed = true;
        }
        if (cloudKey.status === 'revoked' && localKey.status !== 'revoked') {
          localKey.status = 'revoked';
          localKey.revokedAt = cloudKey.revokedAt || localKey.revokedAt;
          changed = true;
        } else if (cloudKey.status === 'exhausted' && localKey.status !== 'revoked') {
          localKey.status = 'exhausted';
          changed = true;
        }
        for (const cDev of cloudKey.boundDevices || []) {
          const lDev = localKey.boundDevices.find((d) => d.deviceId === cDev.deviceId);
          if (!lDev) {
            localKey.boundDevices.push(cDev);
            changed = true;
          } else {
            if (!lDev.expiresAt && cDev.expiresAt) {
              lDev.expiresAt = cDev.expiresAt;
              changed = true;
            }
            if (cDev.usageCount > lDev.usageCount) {
              lDev.usageCount = cDev.usageCount;
              lDev.lastUsedAt = cDev.lastUsedAt;
              changed = true;
            }
          }
        }
        localKey.boundDevicesCount = Math.max(
          localKey.boundDevicesCount || 0,
          localKey.boundDevices.length
        );
        localKey.cloudSynced = true;
      }
    }

    // 5. Merge authorized sessions & revoked devices
    for (const sess of snapshot.authorized_sessions || []) {
      if (!sess || !sess.sessionId || !appIdSet.has(sess.appId)) continue;
      const existing = this.db.authorized_sessions.find((s) => s.sessionId === sess.sessionId);
      if (!existing) {
        this.db.authorized_sessions.unshift(sess);
        restoredSessions += 1;
        changed = true;
      } else if (existing.status === 'active' && sess.status !== 'active') {
        existing.status = sess.status;
        existing.terminatedAt = sess.terminatedAt;
        changed = true;
      }
    }

    for (const rd of snapshot.revoked_devices || []) {
      if (!rd || !rd.banId || !appIdSet.has(rd.appId)) continue;
      if (!this.db.revoked_devices.some((d) => d.banId === rd.banId)) {
        this.db.revoked_devices.unshift(rd);
        changed = true;
      }
    }

    for (const log of snapshot.security_audit_logs || []) {
      if (!log || !log.logId) continue;
      if (!this.db.security_audit_logs.some((l) => l.logId === log.logId)) {
        this.db.security_audit_logs.push(log);
        changed = true;
      }
    }

    for (const op of snapshot.encryption_operations || []) {
      if (!op || !op.opId) continue;
      if (!this.db.encryption_operations.some((o) => o.opId === op.opId)) {
        this.db.encryption_operations.push(op);
        changed = true;
      }
    }

    if (changed) {
      this.db.applications.sort((a, b) => Date.parse(b.uploadedAt) - Date.parse(a.uploadedAt));
      this.db.authorized_sessions.sort((a, b) => Date.parse(b.issuedAt) - Date.parse(a.issuedAt));
      this.db.security_audit_logs.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
      if (this.db.security_audit_logs.length > 500) this.db.security_audit_logs.length = 500;
      this.db.encryption_operations.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
      if (this.db.encryption_operations.length > 500) this.db.encryption_operations.length = 500;
      this.syncTimeStates();
      this.persistDb();
    }

    if (restoredApps > 0 || restoredKeys > 0 || restoredMasterKey) {
      this.addAuditLog(
        'CLOUD_VAULT_HYDRATED',
        'info',
        `Restored ${restoredApps} app(s), ${restoredKeys} key(s), ${restoredSessions} session(s) from Firestore cloud vault`
      );
    }

    return {
      restoredApps,
      restoredPackages,
      restoredKeys,
      restoredSessions,
      restoredMasterKey,
    };
  }

  public getAuditLogs() {
    return this.db.security_audit_logs;
  }

  public getEncryptionOperations() {
    return this.db.encryption_operations;
  }
}
