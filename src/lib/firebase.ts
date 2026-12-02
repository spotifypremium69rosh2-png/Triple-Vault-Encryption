import { initializeApp } from 'firebase/app';
import {
  createUserWithEmailAndPassword,
  getAuth,
  GoogleAuthProvider,
  sendEmailVerification,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import type { CloudVaultHydrateResult, CloudVaultSnapshot } from './api.ts';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();

export const OperationType = {
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write',
} as const;

export type OperationTypeValue = (typeof OperationType)[keyof typeof OperationType];

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationTypeValue;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: Array<{
      providerId?: string | null;
      email?: string | null;
    }>;
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationTypeValue,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid ?? null,
      email: auth.currentUser?.email ?? null,
      emailVerified: auth.currentUser?.emailVerified ?? null,
      isAnonymous: auth.currentUser?.isAnonymous ?? null,
      tenantId: auth.currentUser?.tenantId ?? null,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<boolean> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return true;
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
    return false;
  }
}

export function isFirebaseAdminConnected(): boolean {
  return Boolean(auth.currentUser && auth.currentUser.emailVerified);
}

export async function signInFirebaseAdmin(loginHintEmail?: string) {
  if (loginHintEmail && loginHintEmail.trim()) {
    googleProvider.setCustomParameters({ login_hint: loginHintEmail.trim() });
  } else {
    googleProvider.setCustomParameters({});
  }
  return signInWithPopup(auth, googleProvider);
}

export async function signInFirebaseEmailPassword(email: string, password: string) {
  try {
    const cred = await signInWithEmailAndPassword(auth, email.trim(), password);
    if (!cred.user.emailVerified) {
      await sendEmailVerification(cred.user);
      await signOut(auth);
      throw new Error(
        'Email verification required before Cloud Vault access. We sent a verification link to your inbox—verify it and sign in again, or use Google Sign-In.'
      );
    }
    return cred;
  } catch (err: unknown) {
    const code = (err as { code?: string })?.code || '';
    if (code === 'auth/operation-not-allowed') {
      throw new Error(
        'Firebase Email/Password sign-in is not enabled on this project yet. To enable it: open Firebase Console -> Authentication -> Sign-in method -> Enable "Email/Password", or click "Connect Google Cloud Vault" for instant verified access.'
      );
    }
    throw err;
  }
}

export async function registerFirebaseEmailPassword(email: string, password: string) {
  try {
    const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
    await sendEmailVerification(cred.user);
    await signOut(auth);
    return { verificationSent: true, email: email.trim() };
  } catch (err: unknown) {
    const code = (err as { code?: string })?.code || '';
    if (code === 'auth/operation-not-allowed') {
      throw new Error(
        'Firebase Email/Password sign-in is not enabled on this project yet. To enable it: open Firebase Console -> Authentication -> Sign-in method -> Enable "Email/Password", or click "Connect Google Cloud Vault" for instant verified access.'
      );
    }
    throw err;
  }
}

export async function signOutFirebaseAdmin() {
  return signOut(auth);
}

export interface CloudOfflineEnvelopeInput {
  keyId: string;
  lookupId?: string;
  saltHex: string;
  iterations: number;
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
}

export interface CloudSyncKeyInput {
  keyId: string;
  appId: string;
  usagePolicy: 'one_time' | 'multi_use';
  timingMode?: 'on_first_use' | 'fixed_window';
  durationMs?: number;
  maxSessions: number;
  maxUsers?: number;
  maxUsesPerDevice?: number;
  boundDevicesCount?: number;
  usageCount: number;
  status: 'scheduled' | 'active' | 'expired' | 'revoked' | 'exhausted';
  activatesAt: string;
  expiresAt: string;
  lookupId?: string;
  offlineEnvelope?: CloudOfflineEnvelopeInput | null;
}

function buildKeyStatusDoc(key: CloudSyncKeyInput, ownerUid: string) {
  const maxUsers = Math.min(1000, Math.max(1, Math.round(key.maxUsers ?? (key.usagePolicy === 'one_time' ? 1 : key.maxSessions || 10))));
  const maxUsesPerDevice = Math.min(1000, Math.max(0, Math.round(key.maxUsesPerDevice ?? (key.usagePolicy === 'one_time' ? 1 : 0))));
  const maxSessions = maxUsesPerDevice > 0 ? Math.min(1_000_000, maxUsers * maxUsesPerDevice) : 1_000_000;
  const boundDevicesCount = Math.min(maxUsers, Math.max(0, Math.round(key.boundDevicesCount ?? 0)));
  const usageCount = Math.min(maxSessions, Math.max(0, Math.round(key.usageCount || 0)));
  const parsedAct = Date.parse(key.activatesAt);
  const activatesAtMs = Number.isFinite(parsedAct) && parsedAct > 0 ? Math.round(parsedAct) : Date.now();
  const parsedExp = Date.parse(key.expiresAt);
  const expiresAtMs =
    Number.isFinite(parsedExp) && parsedExp > activatesAtMs
      ? Math.round(parsedExp)
      : activatesAtMs + 60_000;
  const timingMode = key.timingMode === 'fixed_window' ? 'fixed_window' : 'on_first_use';
  const durationMs =
    typeof key.durationMs === 'number' && Number.isFinite(key.durationMs) && key.durationMs >= 60_000
      ? Math.min(315_360_000_000, Math.round(key.durationMs))
      : Math.min(315_360_000_000, Math.max(60_000, expiresAtMs - activatesAtMs));

  return {
    keyId: key.keyId,
    appId: key.appId,
    ownerUid,
    usagePolicy: key.usagePolicy === 'one_time' ? 'one_time' : 'multi_use',
    timingMode,
    durationMs,
    maxSessions,
    maxUsers,
    maxUsesPerDevice,
    boundDevicesCount,
    usageCount,
    status: key.status,
    activatesAtMs,
    expiresAtMs,
    updatedAt: serverTimestamp(),
  };
}

export async function syncKeyEnvelopeToFirestore(
  key: CloudSyncKeyInput,
  ownerUid: string
): Promise<boolean> {
  const env = key.offlineEnvelope;
  const lookupId = key.lookupId || env?.lookupId;
  if (!env || !lookupId || key.status === 'revoked' || key.status === 'expired' || key.status === 'exhausted') {
    return false;
  }
  const envPath = `key_envelopes/${lookupId}`;
  const envRef = doc(db, 'key_envelopes', lookupId);
  try {
    const existingEnv = await getDoc(envRef);
    if (!existingEnv.exists()) {
      await setDoc(envRef, {
        lookupId,
        keyId: key.keyId,
        appId: key.appId,
        ownerUid,
        saltHex: env.saltHex,
        iterations: Math.max(1000, Math.min(100000, Math.round(env.iterations || 5000))),
        ivBase64: env.ivBase64,
        authTagBase64: env.authTagBase64,
        ciphertextBase64: env.ciphertextBase64,
        updatedAt: serverTimestamp(),
      });
    }
    return true;
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, envPath);
  }
}

export async function syncKeyStatusToFirestore(key: CloudSyncKeyInput): Promise<boolean> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return false;
  const targetPath = `key_status/${key.keyId}`;
  const docRef = doc(db, 'key_status', key.keyId);
  try {
    const existing = await getDoc(docRef);
    if (!existing.exists()) {
      await setDoc(docRef, buildKeyStatusDoc(key, user.uid));
    } else {
      const existingData = existing.data();
      const maxUsers =
        typeof existingData?.maxUsers === 'number'
          ? existingData.maxUsers
          : Math.max(1, Math.round(key.maxUsers ?? (key.usagePolicy === 'one_time' ? 1 : key.maxSessions || 10)));
      const maxUsesPerDevice =
        typeof existingData?.maxUsesPerDevice === 'number'
          ? existingData.maxUsesPerDevice
          : Math.max(0, Math.round(key.maxUsesPerDevice ?? (key.usagePolicy === 'one_time' ? 1 : 0)));
      const maxSessions =
        maxUsesPerDevice > 0 ? Math.min(1_000_000, maxUsers * maxUsesPerDevice) : 1_000_000;
      const existingBoundCount =
        typeof existingData?.boundDevicesCount === 'number' ? existingData.boundDevicesCount : 0;
      const mergedBoundCount = Math.min(
        maxUsers,
        Math.max(existingBoundCount, key.boundDevicesCount || 0)
      );
      const existingUsage =
        typeof existingData?.usageCount === 'number' ? existingData.usageCount : 0;
      const mergedUsage = Math.min(maxSessions, Math.max(existingUsage, key.usageCount || 0));
      const mergedStatus =
        existingData?.status === 'revoked' || key.status === 'revoked'
          ? 'revoked'
          : maxUsesPerDevice > 0 && mergedUsage >= maxSessions
            ? 'exhausted'
            : key.status;
      const built = buildKeyStatusDoc(key, user.uid);
      await updateDoc(docRef, {
        status: mergedStatus,
        usageCount: mergedUsage,
        maxSessions,
        maxUsers,
        maxUsesPerDevice,
        boundDevicesCount: mergedBoundCount,
        timingMode: existingData?.timingMode || built.timingMode,
        durationMs: typeof existingData?.durationMs === 'number' ? existingData.durationMs : built.durationMs,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, targetPath);
  }

  await syncKeyEnvelopeToFirestore(key, user.uid);
  return true;
}

export async function revokeKeyStatusInFirestore(
  keyOrId: CloudSyncKeyInput | string
): Promise<boolean> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return false;
  const keyId = typeof keyOrId === 'string' ? keyOrId : keyOrId.keyId;
  const targetPath = `key_status/${keyId}`;
  const docRef = doc(db, 'key_status', keyId);
  try {
    const existing = await getDoc(docRef);
    if (existing.exists()) {
      await updateDoc(docRef, {
        status: 'revoked',
        updatedAt: serverTimestamp(),
      });
      return true;
    }
    if (typeof keyOrId !== 'string') {
      await setDoc(docRef, {
        ...buildKeyStatusDoc(keyOrId, user.uid),
        status: 'revoked',
      });
      return true;
    }
    return false;
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, targetPath);
  }
}

export async function deleteKeyEnvelopeFromFirestore(lookupId: string): Promise<boolean> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified || !lookupId) return false;
  const targetPath = `key_envelopes/${lookupId}`;
  const docRef = doc(db, 'key_envelopes', lookupId);
  try {
    const existing = await getDoc(docRef);
    if (existing.exists()) {
      await deleteDoc(docRef);
    }
    return true;
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, targetPath);
  }
}

export async function deleteKeyStatusFromFirestore(
  keyId: string,
  lookupId?: string
): Promise<boolean> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return false;
  const targetPath = `key_status/${keyId}`;
  const docRef = doc(db, 'key_status', keyId);
  try {
    const existing = await getDoc(docRef);
    if (existing.exists()) {
      await deleteDoc(docRef);
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, targetPath);
  }
  const appKeyPath = `application_keys/${keyId}`;
  try {
    const appKeyRef = doc(db, 'application_keys', keyId);
    const existingAppKey = await getDoc(appKeyRef);
    if (existingAppKey.exists()) {
      await deleteDoc(appKeyRef);
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, appKeyPath);
  }
  if (lookupId) {
    await deleteKeyEnvelopeFromFirestore(lookupId);
  }
  return true;
}

export async function deleteAppKeyStatusesFromFirestore(
  keyIds: string[],
  lookupIds: string[] = []
): Promise<void> {
  if (!isFirebaseAdminConnected()) return;
  for (const keyId of keyIds) {
    await deleteKeyStatusFromFirestore(keyId);
  }
  for (const lookupId of lookupIds) {
    await deleteKeyEnvelopeFromFirestore(lookupId);
  }
}

export async function syncAllVaultKeysToFirestore(keys: CloudSyncKeyInput[]): Promise<string[]> {
  if (!isFirebaseAdminConnected() || keys.length === 0) return [];
  const syncedIds: string[] = [];
  for (const key of keys) {
    const ok = await syncKeyStatusToFirestore(key);
    if (ok) syncedIds.push(key.keyId);
  }
  return syncedIds;
}

export interface CloudTelemetrySnapshot {
  keyStatuses?: Array<{
    keyId: string;
    usageCount: number;
    boundDevicesCount?: number;
    status: 'scheduled' | 'active' | 'expired' | 'revoked' | 'exhausted';
  }>;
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
}

export function subscribeCloudTelemetry(
  onTelemetry: (data: CloudTelemetrySnapshot) => void
): () => void {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return () => {};

  const statusQ = query(collection(db, 'key_status'), where('ownerUid', '==', user.uid));
  const devicesQ = query(collection(db, 'key_devices'), where('ownerUid', '==', user.uid));
  const unlocksQ = query(collection(db, 'key_unlocks'), where('ownerUid', '==', user.uid));
  const bansQ = query(collection(db, 'revoked_devices'), where('ownerUid', '==', user.uid));

  const unsubStatus = onSnapshot(
    statusQ,
    (snap) => {
      const keyStatuses = snap.docs.map((d) => {
        const data = d.data();
        return {
          keyId: String(data.keyId || d.id),
          usageCount: typeof data.usageCount === 'number' ? data.usageCount : 0,
          boundDevicesCount: typeof data.boundDevicesCount === 'number' ? data.boundDevicesCount : undefined,
          status: (data.status || 'active') as CloudSyncKeyInput['status'],
        };
      });
      if (keyStatuses.length > 0) {
        onTelemetry({ keyStatuses });
      }
    },
    (error) => {
      handleFirestoreError(error, OperationType.LIST, 'key_status');
    }
  );

  const unsubDevices = onSnapshot(
    devicesQ,
    (snap) => {
      const keyDevices = snap.docs.map((d) => {
        const data = d.data();
        return {
          bindingId: String(data.bindingId || d.id),
          keyId: String(data.keyId || ''),
          appId: String(data.appId || ''),
          deviceId: String(data.deviceId || ''),
          deviceLabel: String(data.deviceLabel || 'Unknown Device'),
          sourceOrigin: typeof data.sourceOrigin === 'string' ? data.sourceOrigin : undefined,
          usageCount: typeof data.usageCount === 'number' ? data.usageCount : 1,
          firstUnlockedAtMs: typeof data.firstUnlockedAtMs === 'number' ? data.firstUnlockedAtMs : Date.now(),
          lastUnlockedAtMs: typeof data.lastUnlockedAtMs === 'number' ? data.lastUnlockedAtMs : Date.now(),
          ...(typeof data.expiresAtMs === 'number' ? { expiresAtMs: data.expiresAtMs } : {}),
        };
      });
      if (keyDevices.length > 0) {
        onTelemetry({ keyDevices });
      }
    },
    (error) => {
      handleFirestoreError(error, OperationType.LIST, 'key_devices');
    }
  );

  const unsubUnlocks = onSnapshot(
    unlocksQ,
    (snap) => {
      const unlocks = snap.docs.map((d) => {
        const data = d.data();
        return {
          unlockId: String(data.unlockId || d.id),
          keyId: String(data.keyId || ''),
          appId: String(data.appId || ''),
          deviceId: String(data.deviceId || ''),
          deviceLabel: String(data.deviceLabel || 'Unknown Device'),
          userAgent: typeof data.userAgent === 'string' ? data.userAgent : undefined,
          sourceOrigin: typeof data.sourceOrigin === 'string' ? data.sourceOrigin : undefined,
          status: (data.status || 'active') as 'active' | 'expired' | 'revoked',
          unlockedAtMs: typeof data.unlockedAtMs === 'number' ? data.unlockedAtMs : Date.now(),
          expiresAtMs: typeof data.expiresAtMs === 'number' ? data.expiresAtMs : Date.now(),
          usageNumber: typeof data.usageNumber === 'number' ? data.usageNumber : 1,
        };
      });
      if (unlocks.length > 0) {
        onTelemetry({ unlocks });
      }
    },
    (error) => {
      handleFirestoreError(error, OperationType.LIST, 'key_unlocks');
    }
  );

  const unsubBans = onSnapshot(
    bansQ,
    (snap) => {
      const revokedDevices = snap.docs.map((d) => {
        const data = d.data();
        return {
          banId: String(data.banId || d.id),
          appId: String(data.appId || ''),
          deviceId: String(data.deviceId || ''),
          deviceLabel: typeof data.deviceLabel === 'string' ? data.deviceLabel : undefined,
          reason: typeof data.reason === 'string' ? data.reason : undefined,
          revokedAtMs: typeof data.revokedAtMs === 'number' ? data.revokedAtMs : Date.now(),
        };
      });
      if (revokedDevices.length > 0) {
        onTelemetry({ revokedDevices });
      }
    },
    (error) => {
      handleFirestoreError(error, OperationType.LIST, 'revoked_devices');
    }
  );

  return () => {
    unsubStatus();
    unsubDevices();
    unsubUnlocks();
    unsubBans();
  };
}

export async function recordServerUnlockInFirestore(params: {
  unlockId: string;
  keyId: string;
  appId: string;
  deviceId: string;
  deviceLabel: string;
  sourceOrigin?: string;
  expiresAtMs: number;
  usageNumber: number;
  boundDevicesCount?: number;
  maxUsers?: number;
  maxUsesPerDevice?: number;
  deviceUsageCount?: number;
  status: CloudSyncKeyInput['status'];
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const nowMs = Date.now();
  let resolvedMaxUsesPerDevice =
    typeof params.maxUsesPerDevice === 'number' ? Math.max(0, params.maxUsesPerDevice) : 0;

  const keyPath = `key_status/${params.keyId}`;
  try {
    const keyRef = doc(db, 'key_status', params.keyId);
    const keySnap = await getDoc(keyRef);
    if (keySnap.exists()) {
      const d = keySnap.data();
      const maxUsers =
        typeof d.maxUsers === 'number'
          ? d.maxUsers
          : Math.max(1, params.maxUsers ?? (typeof d.maxSessions === 'number' ? d.maxSessions : 10));
      resolvedMaxUsesPerDevice =
        typeof d.maxUsesPerDevice === 'number'
          ? d.maxUsesPerDevice
          : Math.max(0, params.maxUsesPerDevice ?? 0);
      const maxSessions =
        resolvedMaxUsesPerDevice > 0 ? Math.min(1_000_000, maxUsers * resolvedMaxUsesPerDevice) : 1_000_000;
      const nextUsage = Math.min(
        maxSessions,
        Math.max(typeof d.usageCount === 'number' ? d.usageCount : 0, params.usageNumber)
      );
      const nextBoundCount = Math.min(
        maxUsers,
        Math.max(
          typeof d.boundDevicesCount === 'number' ? d.boundDevicesCount : 0,
          params.boundDevicesCount ?? 1
        )
      );
      const nextStatus =
        d.status === 'revoked'
          ? 'revoked'
          : params.status === 'exhausted'
            ? 'exhausted'
            : params.status;
      await updateDoc(keyRef, {
        usageCount: nextUsage,
        boundDevicesCount: nextBoundCount,
        lastDeviceId: params.deviceId,
        maxSessions,
        maxUsers,
        maxUsesPerDevice: resolvedMaxUsesPerDevice,
        status: nextStatus,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, keyPath);
  }

  const bindingId = `${params.keyId}__${params.deviceId}`;
  const bindingPath = `key_devices/${bindingId}`;
  try {
    const bindRef = doc(db, 'key_devices', bindingId);
    const bindSnap = await getDoc(bindRef);
    const targetDevUsage = Math.max(1, params.deviceUsageCount ?? 1);
    if (!bindSnap.exists()) {
      await setDoc(bindRef, {
        bindingId,
        keyId: params.keyId,
        appId: params.appId,
        ownerUid: user.uid,
        deviceId: params.deviceId,
        deviceLabel: params.deviceLabel.slice(0, 160),
        sourceOrigin: (params.sourceOrigin || 'Server Launcher').slice(0, 120),
        usageCount: targetDevUsage,
        maxUsesPerDevice: resolvedMaxUsesPerDevice,
        firstUnlockedAtMs: nowMs,
        lastUnlockedAtMs: nowMs,
        expiresAtMs: params.expiresAtMs,
        updatedAt: serverTimestamp(),
      });
    } else {
      const existing = bindSnap.data();
      const prevCount = typeof existing.usageCount === 'number' ? existing.usageCount : 0;
      await updateDoc(bindRef, {
        usageCount: Math.max(prevCount + 1, targetDevUsage),
        deviceLabel: params.deviceLabel.slice(0, 160),
        sourceOrigin: (params.sourceOrigin || 'Server Launcher').slice(0, 120),
        lastUnlockedAtMs: nowMs,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, bindingPath);
  }

  const unlockPath = `key_unlocks/${params.unlockId}`;
  try {
    await setDoc(doc(db, 'key_unlocks', params.unlockId), {
      unlockId: params.unlockId,
      keyId: params.keyId,
      appId: params.appId,
      ownerUid: user.uid,
      deviceId: params.deviceId,
      deviceLabel: params.deviceLabel.slice(0, 160),
      userAgent: params.deviceLabel.slice(0, 220),
      sourceOrigin: (params.sourceOrigin || 'Server Launcher').slice(0, 120),
      status: 'active',
      unlockedAtMs: nowMs,
      expiresAtMs: params.expiresAtMs,
      usageNumber: Math.max(1, params.usageNumber),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, unlockPath);
  }
}

export async function revokeUnlockSessionInFirestore(unlockId: string): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const targetPath = `key_unlocks/${unlockId}`;
  const docRef = doc(db, 'key_unlocks', unlockId);
  try {
    const snap = await getDoc(docRef);
    if (snap.exists()) {
      await updateDoc(docRef, {
        status: 'revoked',
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, targetPath);
  }
}

export async function revokeDeviceInFirestore(params: {
  appId: string;
  deviceId: string;
  deviceLabel?: string;
  reason?: string;
  revokedSessionIds?: string[];
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const banId = `${params.appId}__${params.deviceId}`;
  const banPath = `revoked_devices/${banId}`;
  try {
    await setDoc(doc(db, 'revoked_devices', banId), {
      banId,
      appId: params.appId,
      deviceId: params.deviceId,
      ownerUid: user.uid,
      deviceLabel: (params.deviceLabel || params.deviceId).slice(0, 160),
      reason: (params.reason || 'Revoked by Master Administrator').slice(0, 240),
      revokedAtMs: Date.now(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, banPath);
  }

  // Also mark matching unlock docs as revoked in Firestore
  try {
    const unlocksQ = query(
      collection(db, 'key_unlocks'),
      where('ownerUid', '==', user.uid),
      where('appId', '==', params.appId),
      where('deviceId', '==', params.deviceId)
    );
    const snap = await getDocs(unlocksQ);
    for (const d of snap.docs) {
      await updateDoc(d.ref, { status: 'revoked', updatedAt: serverTimestamp() });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, 'key_unlocks');
  }

  if (Array.isArray(params.revokedSessionIds)) {
    for (const sid of params.revokedSessionIds) {
      await revokeUnlockSessionInFirestore(sid);
    }
  }
}

export async function unrevokeDeviceInFirestore(banId: string): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const targetPath = `revoked_devices/${banId}`;
  const docRef = doc(db, 'revoked_devices', banId);
  try {
    const existing = await getDoc(docRef);
    if (existing.exists()) {
      await deleteDoc(docRef);
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, targetPath);
  }
}

// Non-secret metadata replication to Firestore when Firebase Google Auth is active
export async function syncApplicationMetadataToFirestore(appData: {
  appId: string;
  displayName: string;
  originalFilename: string;
  packageType: 'html' | 'zip';
  packageId: string;
  packageSize: number;
  encryptionStatus: 'encrypted' | 'verified' | 'tampered';
  applicationStatus: 'active' | 'archived' | 'deleted';
  totalKeys: number;
  activeKeys: number;
  expiredKeys: number;
  revokedKeys: number;
  uploadedAt: string;
  encryptedAt: string;
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const targetPath = `applications/${appData.appId}`;
  try {
    await setDoc(doc(db, 'applications', appData.appId), {
      ...appData,
      ownerUid: user.uid,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, targetPath);
  }
}

export async function syncKeyMetadataToFirestore(keyData: {
  keyId: string;
  appId: string;
  maskedKey: string;
  label: string;
  usagePolicy: 'one_time' | 'multi_use';
  maxSessions: number;
  usageCount: number;
  status: 'scheduled' | 'active' | 'expired' | 'revoked' | 'exhausted';
  activatesAt: string;
  expiresAt: string;
  createdAt: string;
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const targetPath = `application_keys/${keyData.keyId}`;
  try {
    await setDoc(doc(db, 'application_keys', keyData.keyId), {
      ...keyData,
      ownerUid: user.uid,
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, targetPath);
  }
}

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function boundedJsonArray<T>(items: T[], maxBytes: number): string {
  const copy = [...items];
  let json = JSON.stringify(copy);
  while (json.length > maxBytes && copy.length > 0) {
    copy.pop();
    json = JSON.stringify(copy);
  }
  return json.length <= maxBytes ? json : '[]';
}

export async function fetchCloudVaultFromFirestore(): Promise<Partial<CloudVaultSnapshot>> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) {
    throw new Error('Firebase verified sign-in required for cloud vault hydration.');
  }
  const uid = user.uid;

  async function listOwnerCollection(colName: string) {
    try {
      const snap = await getDocs(query(collection(db, colName), where('ownerUid', '==', uid)));
      return snap.docs.map((d) => d.data());
    } catch (err) {
      handleFirestoreError(err, OperationType.LIST, colName);
    }
  }

  const [
    wrapDocs,
    mkDocs,
    appDocs,
    pkgDocs,
    chunkDocs,
    keyDocs,
    sessDocs,
    banDocs,
    logDocs,
    opDocs,
  ] = await Promise.all([
    listOwnerCollection('vault_master_wraps'),
    listOwnerCollection('master_key_metadata'),
    listOwnerCollection('applications'),
    listOwnerCollection('encrypted_packages'),
    listOwnerCollection('encrypted_package_chunks'),
    listOwnerCollection('application_keys'),
    listOwnerCollection('authorized_sessions'),
    listOwnerCollection('revoked_devices'),
    listOwnerCollection('security_audit_logs'),
    listOwnerCollection('encryption_operations'),
  ]);

  const masterKeyWraps: CloudVaultSnapshot['masterKeyWraps'] = wrapDocs.map((d) => ({
    wrapId: String(d.wrapId),
    masterKeyId: String(d.masterKeyId),
    ...(typeof d.adminEmail === 'string' ? { adminEmail: d.adminEmail } : {}),
    fingerprint: String(d.fingerprint),
    algorithm: 'SCRYPT-AES-256-GCM',
    saltHex: String(d.saltHex),
    ivBase64: String(d.ivBase64),
    authTagBase64: String(d.authTagBase64),
    wrappedMasterBase64: String(d.wrappedMasterBase64),
    createdAt: String(d.createdAt),
    updatedAt: String(d.updatedAt),
  }));

  const master_key_metadata: CloudVaultSnapshot['master_key_metadata'] = mkDocs.map((d) => ({
    masterKeyId: String(d.masterKeyId),
    fingerprint: String(d.fingerprint),
    algorithm: String(d.algorithm),
    status: d.status === 'retired' ? 'retired' : 'active',
    createdAt: String(d.createdAt),
  }));

  const applications: CloudVaultSnapshot['applications'] = appDocs
    .filter((d) => d.applicationStatus !== 'deleted')
    .map((d) => ({
      appId: String(d.appId),
      displayName: String(d.displayName),
      originalFilename: String(d.originalFilename),
      packageType: d.packageType === 'zip' ? 'zip' : 'html',
      packageId: String(d.packageId),
      packageSize: Number(d.packageSize || 0),
      plaintextSize: Number(d.plaintextSize || 0),
      encryptionStatus: (d.encryptionStatus || 'encrypted') as 'encrypted' | 'verified' | 'tampered',
      applicationStatus: d.applicationStatus === 'archived' ? 'archived' : 'active',
      hasMasterBackup: Boolean(d.hasMasterBackup),
      uploadedAt: String(d.uploadedAt),
      encryptedAt: String(d.encryptedAt),
      ...(typeof d.lastVerifiedAt === 'string' ? { lastVerifiedAt: d.lastVerifiedAt } : {}),
    }));

  const encrypted_packages: CloudVaultSnapshot['encrypted_packages'] = pkgDocs
    .map((d) => {
      const wrappedDek = safeJsonParse<CloudVaultSnapshot['encrypted_packages'][number]['wrappedDek'] | null>(
        d.wrappedDekJson,
        null
      );
      const aadMeta = safeJsonParse<CloudVaultSnapshot['encrypted_packages'][number]['aadMeta'] | null>(
        d.aadMetaJson,
        null
      );
      const metrics = safeJsonParse<CloudVaultSnapshot['encrypted_packages'][number]['metrics'] | null>(
        d.metricsJson,
        null
      );
      if (!wrappedDek || !aadMeta || !metrics) return null;
      return {
        packageId: String(d.packageId),
        appId: String(d.appId),
        algorithm: String(d.algorithm),
        wrappedDek,
        aadMeta,
        aadDigest: String(d.aadDigest),
        cipherSha256: String(d.cipherSha256),
        metrics,
        masterKeyId: String(d.masterKeyId),
        createdAt: String(d.createdAt),
        chunkCount: Number(d.chunkCount || 1),
        backupChunkCount: Number(d.backupChunkCount || 0),
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  const packageChunks: CloudVaultSnapshot['packageChunks'] = chunkDocs.map((d) => ({
    chunkId: String(d.chunkId),
    packageId: String(d.packageId),
    appId: String(d.appId),
    chunkKind: d.chunkKind === 'backup' ? 'backup' : 'package',
    chunkIndex: Number(d.chunkIndex || 0),
    totalChunks: Number(d.totalChunks || 1),
    data: String(d.data || ''),
    updatedAt: String(d.updatedAt || ''),
  }));

  const application_keys: CloudVaultSnapshot['application_keys'] = keyDocs
    .filter((d) => typeof d.verifierHash === 'string' && d.verifierHash.length >= 16)
    .map((d) => ({
      keyId: String(d.keyId),
      appId: String(d.appId),
      maskedKey: String(d.maskedKey),
      verifierHash: String(d.verifierHash),
      label: String(d.label || 'Access Key'),
      usagePolicy: d.usagePolicy === 'one_time' ? 'one_time' : 'multi_use',
      ...(d.timingMode === 'on_first_use' || d.timingMode === 'fixed_window'
        ? { timingMode: d.timingMode as 'on_first_use' | 'fixed_window' }
        : {}),
      ...(typeof d.durationMs === 'number' && d.durationMs >= 60_000
        ? { durationMs: d.durationMs }
        : {}),
      maxSessions: Number(d.maxSessions || 1),
      maxUsers: Number(d.maxUsers ?? (d.usagePolicy === 'one_time' ? 1 : 10)),
      maxUsesPerDevice: Number(d.maxUsesPerDevice ?? (d.usagePolicy === 'one_time' ? 1 : 0)),
      boundDevicesCount: Number(d.boundDevicesCount || 0),
      boundDevices: safeJsonParse(d.boundDevicesJson, []),
      usageCount: Number(d.usageCount || 0),
      status: d.status as CloudVaultSnapshot['application_keys'][number]['status'],
      activatesAt: String(d.activatesAt),
      expiresAt: String(d.expiresAt),
      createdAt: String(d.createdAt),
      ...(typeof d.deviceRestriction === 'string' && d.deviceRestriction
        ? { deviceRestriction: d.deviceRestriction }
        : {}),
      ...(typeof d.revokedAt === 'string' ? { revokedAt: d.revokedAt } : {}),
      cloudSynced: true,
      ...(typeof d.lookupId === 'string' ? { lookupId: d.lookupId } : {}),
      ...(typeof d.offlineEnvelopeJson === 'string'
        ? { offlineEnvelope: safeJsonParse(d.offlineEnvelopeJson, undefined) }
        : {}),
      usageHistory: safeJsonParse(d.usageHistoryJson, []),
    }));

  const authorized_sessions: CloudVaultSnapshot['authorized_sessions'] = sessDocs.map((d) => ({
    sessionId: String(d.sessionId),
    appId: String(d.appId),
    keyId: String(d.keyId),
    grantId: String(d.grantId || `cloud_${d.sessionId}`),
    status: d.status as CloudVaultSnapshot['authorized_sessions'][number]['status'],
    issuedAt: String(d.issuedAt),
    expiresAt: String(d.expiresAt),
    ...(typeof d.terminatedAt === 'string' ? { terminatedAt: d.terminatedAt } : {}),
    clientFingerprint: String(d.clientFingerprint || 'Cloud Session'),
    ...(typeof d.deviceId === 'string' ? { deviceId: d.deviceId } : {}),
    ...(typeof d.deviceLabel === 'string' ? { deviceLabel: d.deviceLabel } : {}),
    ...(typeof d.sourceOrigin === 'string' ? { sourceOrigin: d.sourceOrigin } : {}),
  }));

  const revoked_devices: CloudVaultSnapshot['revoked_devices'] = banDocs.map((d) => ({
    banId: String(d.banId),
    appId: String(d.appId),
    deviceId: String(d.deviceId),
    deviceLabel: String(d.deviceLabel || d.deviceId),
    reason: String(d.reason || 'Revoked'),
    revokedAt: new Date(typeof d.revokedAtMs === 'number' ? d.revokedAtMs : Date.now()).toISOString(),
  }));

  const security_audit_logs: CloudVaultSnapshot['security_audit_logs'] = logDocs.map((d) => ({
    logId: String(d.logId),
    ...(typeof d.appId === 'string' ? { appId: d.appId } : {}),
    eventType: String(d.eventType),
    severity: (d.severity || 'info') as 'info' | 'warning' | 'critical',
    message: String(d.message),
    timestamp: String(d.timestamp),
  }));

  const encryption_operations: CloudVaultSnapshot['encryption_operations'] = opDocs.map((d) => ({
    opId: String(d.opId),
    ...(typeof d.appId === 'string' ? { appId: d.appId } : {}),
    operationType: d.operationType as CloudVaultSnapshot['encryption_operations'][number]['operationType'],
    status: d.status === 'failed' ? 'failed' : 'success',
    durationMs: Number(d.durationMs || 0),
    detail: String(d.detail || ''),
    timestamp: String(d.timestamp),
  }));

  return {
    adminEmail: masterKeyWraps[0]?.adminEmail || user.email || null,
    masterKeyWraps,
    master_key_metadata,
    applications,
    encrypted_packages,
    packageChunks,
    application_keys,
    authorized_sessions,
    revoked_devices,
    security_audit_logs,
    encryption_operations,
  };
}

export async function pushCloudVaultToFirestore(snapshot: CloudVaultSnapshot): Promise<string[]> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return [];
  const uid = user.uid;

  // 1. Wrapped Master Key(s)
  for (const wrap of snapshot.masterKeyWraps) {
    const targetPath = `vault_master_wraps/${wrap.wrapId}`;
    try {
      const ref = doc(db, 'vault_master_wraps', wrap.wrapId);
      const snap = await getDoc(ref);
      const payload = {
        wrapId: wrap.wrapId,
        masterKeyId: wrap.masterKeyId,
        ownerUid: uid,
        ...(wrap.adminEmail ? { adminEmail: wrap.adminEmail.slice(0, 160) } : {}),
        fingerprint: wrap.fingerprint,
        algorithm: wrap.algorithm,
        saltHex: wrap.saltHex,
        ivBase64: wrap.ivBase64,
        authTagBase64: wrap.authTagBase64,
        wrappedMasterBase64: wrap.wrappedMasterBase64,
        createdAt: wrap.createdAt,
        updatedAt: wrap.updatedAt,
      };
      if (!snap.exists()) {
        await setDoc(ref, payload);
      } else {
        await updateDoc(ref, payload);
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  // 2. Master key metadata
  for (const mk of snapshot.master_key_metadata) {
    const targetPath = `master_key_metadata/${mk.masterKeyId}`;
    try {
      const ref = doc(db, 'master_key_metadata', mk.masterKeyId);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        await setDoc(ref, {
          masterKeyId: mk.masterKeyId,
          ownerUid: uid,
          fingerprint: mk.fingerprint,
          algorithm: mk.algorithm,
          status: mk.status,
          createdAt: mk.createdAt,
        });
      } else if (snap.data().status !== mk.status) {
        await updateDoc(ref, { status: mk.status });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  // 3. Applications (MUST exist BEFORE encrypted_packages & application_keys)
  for (const appItem of snapshot.applications) {
    const targetPath = `applications/${appItem.appId}`;
    try {
      const ref = doc(db, 'applications', appItem.appId);
      const snap = await getDoc(ref);
      const baseDoc = {
        appId: appItem.appId,
        ownerUid: uid,
        displayName: appItem.displayName.slice(0, 160),
        originalFilename: appItem.originalFilename.slice(0, 255),
        packageType: appItem.packageType,
        packageId: appItem.packageId,
        packageSize: Math.max(0, Math.round(appItem.packageSize)),
        plaintextSize: Math.max(0, Math.round(appItem.plaintextSize || 0)),
        hasMasterBackup: Boolean(appItem.hasMasterBackup),
        encryptionStatus: appItem.encryptionStatus,
        applicationStatus: appItem.applicationStatus,
        totalKeys: Math.max(0, Math.round(appItem.totalKeys ?? 0)),
        activeKeys: Math.max(0, Math.round(appItem.activeKeys ?? 0)),
        scheduledKeys: Math.max(0, Math.round(appItem.scheduledKeys ?? 0)),
        expiredKeys: Math.max(0, Math.round(appItem.expiredKeys ?? 0)),
        revokedKeys: Math.max(0, Math.round(appItem.revokedKeys ?? 0)),
        exhaustedKeys: Math.max(0, Math.round(appItem.exhaustedKeys ?? 0)),
        uploadedAt: appItem.uploadedAt,
        encryptedAt: appItem.encryptedAt,
        ...(appItem.lastVerifiedAt ? { lastVerifiedAt: appItem.lastVerifiedAt } : {}),
      };
      if (!snap.exists()) {
        await setDoc(ref, baseDoc);
      } else {
        await updateDoc(ref, {
          displayName: baseDoc.displayName,
          encryptionStatus: baseDoc.encryptionStatus,
          applicationStatus: baseDoc.applicationStatus,
          hasMasterBackup: baseDoc.hasMasterBackup,
          plaintextSize: baseDoc.plaintextSize,
          totalKeys: baseDoc.totalKeys,
          activeKeys: baseDoc.activeKeys,
          scheduledKeys: baseDoc.scheduledKeys,
          expiredKeys: baseDoc.expiredKeys,
          revokedKeys: baseDoc.revokedKeys,
          exhaustedKeys: baseDoc.exhaustedKeys,
          ...(appItem.lastVerifiedAt ? { lastVerifiedAt: appItem.lastVerifiedAt } : {}),
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  // 4. Encrypted Packages & Layer-5 Chunks
  for (const pkg of snapshot.encrypted_packages) {
    const targetPath = `encrypted_packages/${pkg.packageId}`;
    try {
      const ref = doc(db, 'encrypted_packages', pkg.packageId);
      const snap = await getDoc(ref);
      const wrappedDekJson = JSON.stringify(pkg.wrappedDek);
      const aadMetaJson = JSON.stringify(pkg.aadMeta);
      const metricsJson = JSON.stringify(pkg.metrics);
      if (!snap.exists()) {
        await setDoc(ref, {
          packageId: pkg.packageId,
          appId: pkg.appId,
          ownerUid: uid,
          algorithm: pkg.algorithm,
          cipherSha256: pkg.cipherSha256,
          aadDigest: pkg.aadDigest,
          plaintextBytes: Math.max(0, Math.round(pkg.metrics.plaintextBytes)),
          layer5Bytes: Math.max(0, Math.round(pkg.metrics.layer5Bytes)),
          masterKeyId: pkg.masterKeyId,
          createdAt: pkg.createdAt,
          wrappedDekJson,
          aadMetaJson,
          metricsJson,
          chunkCount: pkg.chunkCount,
          backupChunkCount: pkg.backupChunkCount,
        });
      } else if (!snap.data().wrappedDekJson || snap.data().chunkCount !== pkg.chunkCount || snap.data().backupChunkCount !== pkg.backupChunkCount) {
        await updateDoc(ref, {
          wrappedDekJson,
          aadMetaJson,
          metricsJson,
          chunkCount: pkg.chunkCount,
          backupChunkCount: pkg.backupChunkCount,
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  for (const chunk of snapshot.packageChunks) {
    const targetPath = `encrypted_package_chunks/${chunk.chunkId}`;
    try {
      const ref = doc(db, 'encrypted_package_chunks', chunk.chunkId);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        await setDoc(ref, {
          chunkId: chunk.chunkId,
          packageId: chunk.packageId,
          appId: chunk.appId,
          ownerUid: uid,
          chunkKind: chunk.chunkKind,
          chunkIndex: chunk.chunkIndex,
          totalChunks: chunk.totalChunks,
          data: chunk.data,
          updatedAt: chunk.updatedAt,
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  // 5. Application Keys + Launcher Real-Time Key Status & Envelopes
  const syncedKeyIds: string[] = [];
  for (const k of snapshot.application_keys) {
    const targetPath = `application_keys/${k.keyId}`;
    try {
      const ref = doc(db, 'application_keys', k.keyId);
      const snap = await getDoc(ref);
      const maxUsers = Math.min(1000, Math.max(1, Math.round(k.maxUsers || 1)));
      const maxUsesPerDevice = Math.min(1000, Math.max(0, Math.round(k.maxUsesPerDevice ?? 0)));
      const maxSessions = Math.max(1, Math.round(k.maxSessions || 1));
      const safeDurationMs =
        typeof k.durationMs === 'number' && Number.isFinite(k.durationMs)
          ? Math.min(315_360_000_000, Math.max(60_000, Math.round(k.durationMs)))
          : undefined;
      const boundDevicesJson = boundedJsonArray(k.boundDevices || [], 240_000);
      const usageHistoryJson = boundedJsonArray(k.usageHistory || [], 240_000);
      const offlineEnvelopeJson = k.offlineEnvelope ? JSON.stringify(k.offlineEnvelope) : undefined;
      if (!snap.exists()) {
        await setDoc(ref, {
          keyId: k.keyId,
          appId: k.appId,
          ownerUid: uid,
          maskedKey: k.maskedKey.slice(0, 64),
          label: (k.label || 'Access Key').slice(0, 120),
          usagePolicy: k.usagePolicy,
          ...(k.timingMode ? { timingMode: k.timingMode } : {}),
          ...(typeof safeDurationMs === 'number' ? { durationMs: safeDurationMs } : {}),
          maxSessions,
          maxUsers,
          maxUsesPerDevice,
          boundDevicesCount: Math.max(0, Math.round(k.boundDevicesCount || 0)),
          usageCount: Math.max(0, Math.round(k.usageCount || 0)),
          status: k.status,
          activatesAt: k.activatesAt,
          expiresAt: k.expiresAt,
          createdAt: k.createdAt,
          verifierHash: k.verifierHash,
          ...(k.lookupId ? { lookupId: k.lookupId } : {}),
          ...(k.deviceRestriction ? { deviceRestriction: k.deviceRestriction.slice(0, 160) } : {}),
          ...(k.revokedAt ? { revokedAt: k.revokedAt } : {}),
          cloudSynced: true,
          ...(offlineEnvelopeJson ? { offlineEnvelopeJson } : {}),
          boundDevicesJson,
          usageHistoryJson,
        });
      } else {
        await updateDoc(ref, {
          status: k.status,
          usageCount: Math.max(0, Math.round(k.usageCount || 0)),
          boundDevicesCount: Math.max(0, Math.round(k.boundDevicesCount || 0)),
          maxSessions,
          maxUsers,
          maxUsesPerDevice,
          ...(k.timingMode ? { timingMode: k.timingMode } : {}),
          ...(typeof safeDurationMs === 'number' ? { durationMs: safeDurationMs } : {}),
          label: (k.label || 'Access Key').slice(0, 120),
          verifierHash: k.verifierHash,
          ...(k.lookupId ? { lookupId: k.lookupId } : {}),
          ...(k.revokedAt ? { revokedAt: k.revokedAt } : {}),
          cloudSynced: true,
          ...(offlineEnvelopeJson ? { offlineEnvelopeJson } : {}),
          boundDevicesJson,
          usageHistoryJson,
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }

    const ok = await syncKeyStatusToFirestore({
      keyId: k.keyId,
      appId: k.appId,
      usagePolicy: k.usagePolicy,
      timingMode: k.timingMode,
      durationMs: k.durationMs,
      maxSessions: k.maxSessions,
      maxUsers: k.maxUsers,
      maxUsesPerDevice: k.maxUsesPerDevice,
      boundDevicesCount: k.boundDevicesCount,
      usageCount: k.usageCount,
      status: k.status,
      activatesAt: k.activatesAt,
      expiresAt: k.expiresAt,
      lookupId: k.lookupId,
      offlineEnvelope: k.offlineEnvelope,
    });
    if (ok) syncedKeyIds.push(k.keyId);
  }

  // 6. Authorized Sessions
  for (const s of snapshot.authorized_sessions) {
    const targetPath = `authorized_sessions/${s.sessionId}`;
    try {
      const ref = doc(db, 'authorized_sessions', s.sessionId);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        await setDoc(ref, {
          sessionId: s.sessionId,
          appId: s.appId,
          keyId: s.keyId,
          ...(s.grantId ? { grantId: s.grantId } : {}),
          ownerUid: uid,
          status: s.status,
          issuedAt: s.issuedAt,
          expiresAt: s.expiresAt,
          ...(s.terminatedAt ? { terminatedAt: s.terminatedAt } : {}),
          clientFingerprint: (s.clientFingerprint || 'Launcher').slice(0, 160),
          ...(s.deviceId ? { deviceId: s.deviceId } : {}),
          ...(s.deviceLabel ? { deviceLabel: s.deviceLabel.slice(0, 160) } : {}),
          ...(s.sourceOrigin ? { sourceOrigin: s.sourceOrigin.slice(0, 120) } : {}),
        });
      } else if (snap.data().status !== s.status) {
        await updateDoc(ref, {
          status: s.status,
          ...(s.terminatedAt ? { terminatedAt: s.terminatedAt } : {}),
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  // 7. Revoked Devices
  for (const rd of snapshot.revoked_devices) {
    const targetPath = `revoked_devices/${rd.banId}`;
    try {
      const ref = doc(db, 'revoked_devices', rd.banId);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        const parsedMs = Date.parse(rd.revokedAt);
        await setDoc(ref, {
          banId: rd.banId,
          appId: rd.appId,
          deviceId: rd.deviceId,
          ownerUid: uid,
          deviceLabel: (rd.deviceLabel || rd.deviceId).slice(0, 160),
          reason: (rd.reason || 'Revoked').slice(0, 240),
          revokedAtMs: Number.isFinite(parsedMs) && parsedMs > 0 ? parsedMs : Date.now(),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, targetPath);
    }
  }

  // 8. Immutable Audit Logs & Operations (create only if absent)
  for (const log of snapshot.security_audit_logs.slice(0, 60)) {
    const targetPath = `security_audit_logs/${log.logId}`;
    try {
      const ref = doc(db, 'security_audit_logs', log.logId);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        await setDoc(ref, {
          logId: log.logId,
          ownerUid: uid,
          ...(log.appId ? { appId: log.appId } : {}),
          eventType: log.eventType.slice(0, 80),
          severity: log.severity,
          message: log.message.slice(0, 500),
          timestamp: log.timestamp,
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, targetPath);
    }
  }

  for (const op of snapshot.encryption_operations.slice(0, 60)) {
    const targetPath = `encryption_operations/${op.opId}`;
    try {
      const ref = doc(db, 'encryption_operations', op.opId);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        await setDoc(ref, {
          opId: op.opId,
          ownerUid: uid,
          ...(op.appId ? { appId: op.appId } : {}),
          operationType: op.operationType,
          status: op.status,
          durationMs: Math.max(0, Math.round(op.durationMs)),
          detail: (op.detail || '').slice(0, 500),
          timestamp: op.timestamp,
        });
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, targetPath);
    }
  }

  return syncedKeyIds;
}

export interface FullVaultSyncResult extends CloudVaultHydrateResult {
  pushedApps: number;
  pushedKeys: number;
}

let activeFullSyncPromise: Promise<FullVaultSyncResult> | null = null;

export async function hydrateAndSyncVaultWithFirestore(vaultClient: {
  hydrateCloudVault: (snapshot: Partial<CloudVaultSnapshot>) => Promise<CloudVaultHydrateResult>;
  exportCloudVault: () => Promise<CloudVaultSnapshot>;
  markKeysCloudSynced: (keyIds: string[]) => Promise<{ ok: boolean; updatedCount: number }>;
}): Promise<FullVaultSyncResult> {
  if (!isFirebaseAdminConnected()) {
    return {
      ok: false,
      restoredApps: 0,
      restoredPackages: 0,
      restoredKeys: 0,
      restoredSessions: 0,
      restoredMasterKey: false,
      pushedApps: 0,
      pushedKeys: 0,
    };
  }
  if (activeFullSyncPromise) {
    return activeFullSyncPromise;
  }
  activeFullSyncPromise = (async () => {
    const cloudSnapshot = await fetchCloudVaultFromFirestore();
    const hydrateRes = await vaultClient.hydrateCloudVault(cloudSnapshot);
    const localSnapshot = await vaultClient.exportCloudVault();
    const syncedKeyIds = await pushCloudVaultToFirestore(localSnapshot);
    if (syncedKeyIds.length > 0) {
      await vaultClient.markKeysCloudSynced(syncedKeyIds);
    }
    return {
      ...hydrateRes,
      pushedApps: localSnapshot.applications.length,
      pushedKeys: syncedKeyIds.length,
    };
  })();

  try {
    return await activeFullSyncPromise;
  } finally {
    activeFullSyncPromise = null;
  }
}

export async function deleteApplicationCompletelyFromFirestore(params: {
  appId: string;
  packageId?: string;
  keyIds?: string[];
  lookupIds?: string[];
}): Promise<void> {
  const user = auth.currentUser;
  if (!user || !user.emailVerified) return;
  const uid = user.uid;

  for (const keyId of params.keyIds || []) {
    await deleteKeyStatusFromFirestore(keyId);
    try {
      const kRef = doc(db, 'application_keys', keyId);
      const snap = await getDoc(kRef);
      if (snap.exists()) await deleteDoc(kRef);
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, `application_keys/${keyId}`);
    }
  }

  for (const lookupId of params.lookupIds || []) {
    await deleteKeyEnvelopeFromFirestore(lookupId);
  }

  // Delete chunks, sessions, and revoked devices scoped to this appId
  const appScopedCollections = ['encrypted_package_chunks', 'authorized_sessions', 'revoked_devices'];
  for (const colName of appScopedCollections) {
    try {
      const snap = await getDocs(
        query(collection(db, colName), where('ownerUid', '==', uid), where('appId', '==', params.appId))
      );
      for (const d of snap.docs) {
        await deleteDoc(d.ref);
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, colName);
    }
  }

  if (params.packageId) {
    try {
      const pkgRef = doc(db, 'encrypted_packages', params.packageId);
      const snap = await getDoc(pkgRef);
      if (snap.exists()) await deleteDoc(pkgRef);
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, `encrypted_packages/${params.packageId}`);
    }
  }

  try {
    const appRef = doc(db, 'applications', params.appId);
    const snap = await getDoc(appRef);
    if (snap.exists()) await deleteDoc(appRef);
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `applications/${params.appId}`);
  }
}
