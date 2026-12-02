import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import JSZip from 'jszip';
import { BROWSER_CRYPTO_RUNTIME_JS } from './browserCrypto.ts';
import {
  computeKeyLookupId,
  decodeEmoji,
  decryptPackageLayers,
  EMOJI_ALPHABET,
  encodeEmoji,
  encryptPackageLayers,
  KEY_EXPIRED_MESSAGE,
  KEY_NOT_FOUND_MESSAGE,
  sha256Hex,
  TAMPER_EXACT_MESSAGE,
  TamperError,
  TELEGRAM_URL,
  tripleBase64Decode,
  tripleBase64Encode,
  unwrapMasterKeyWithPasscode,
  wrapMasterKeyWithPasscode,
} from './crypto.ts';
import { generateProtectedLauncherHtml } from './launcherTemplate.ts';
import { parseApplicationUpload } from './packageHandler.ts';
import { generateHostedPortalHtml } from './portalTemplate.ts';
import { formatIstIso, formatIstTimestamp, getServerTimeSnapshot, parseIstDateTimeToIso } from './time.ts';
import { resolveServerBaseUrls } from './urlUtils.ts';
import { VaultStore } from './vaultStore.ts';

test('Emoji alphabet has 256 unique entries and round-trips all byte values 0..255', () => {
  assert.equal(EMOJI_ALPHABET.length, 256);
  assert.equal(new Set(EMOJI_ALPHABET).size, 256);

  const allBytes = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  const emoji = encodeEmoji(allBytes);
  const decoded = decodeEmoji(emoji);
  assert.equal(Buffer.compare(decoded, allBytes), 0);
});

test('Triple Base64 + Emoji + AES-256-GCM full 5-layer round-trip and tamper detection', () => {
  const masterKey = crypto.randomBytes(32);
  const sample = Buffer.from('<!doctype html><html><body><h1>Vault Payload 🔐</h1></body></html>', 'utf8');
  const aadMeta = {
    appId: 'app_test123',
    originalFilename: 'demo.html',
    encryptionTimestamp: '2026-11-29T12:00:00.000Z',
    version: 'TRIPLE-VAULT-1' as const,
  };

  const encrypted = encryptPackageLayers(sample, masterKey, aadMeta);
  const decrypted = decryptPackageLayers(encrypted.layer5Payload, encrypted.wrappedDek, masterKey, aadMeta);
  assert.equal(Buffer.compare(decrypted, sample), 0);

  // Triple Base64 round-trip check
  const { layer5 } = tripleBase64Encode('hello-emoji-🌌');
  assert.equal(tripleBase64Decode(layer5), 'hello-emoji-🌌');

  // 1-character ciphertext tampering at Layer 5 must fail
  const tamperedPayload =
    encrypted.layer5Payload.slice(0, 10) +
    (encrypted.layer5Payload[10] === 'A' ? 'B' : 'A') +
    encrypted.layer5Payload.slice(11);
  assert.throws(
    () => decryptPackageLayers(tamperedPayload, encrypted.wrappedDek, masterKey, aadMeta),
    (err) => err instanceof TamperError
  );

  // AAD metadata tampering must fail AES-GCM authentication
  assert.throws(
    () =>
      decryptPackageLayers(encrypted.layer5Payload, encrypted.wrappedDek, masterKey, {
        ...aadMeta,
        originalFilename: 'evil.html',
      }),
    (err) => err instanceof TamperError
  );

  // Wrong Master Key must fail DEK unwrap
  assert.throws(
    () => decryptPackageLayers(encrypted.layer5Payload, encrypted.wrappedDek, crypto.randomBytes(32), aadMeta),
    (err) => err instanceof TamperError
  );
});

test('End-to-end multi-app VaultStore lifecycle: HTML & ZIP, persistence, multi-key isolation, UTC expiry, revocation, deletion', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-test-'));
  try {
    const store = new VaultStore(tmpDir);

    // 1. Upload HTML Application A
    const htmlA = Buffer.from('<!doctype html><html><body><h1>App Alpha</h1></body></html>', 'utf8');
    const appARes = await store.uploadAndEncryptApplication({
      filename: 'alpha.html',
      displayName: 'Application Alpha',
      rawBuffer: htmlA,
      enableMasterBackup: true,
    });

    // 2. Upload ZIP Application B (with CSS + JS + image bytes)
    const zip = new JSZip();
    zip.file('index.html', '<html><link rel="stylesheet" href="app.css"><body><h1>App Beta</h1><script src="main.js"></script></body></html>');
    zip.file('app.css', 'body { color: #10B981; }');
    zip.file('main.js', 'window.__betaLoaded = true;');
    const zipBuf = await zip.generateAsync({ type: 'nodebuffer' });

    const appBRes = await store.uploadAndEncryptApplication({
      filename: 'beta.zip',
      displayName: 'Application Beta',
      rawBuffer: zipBuf,
    });

    // 3. Reload VaultStore from disk to confirm persistence
    const reloadedStore = new VaultStore(tmpDir);
    const apps = reloadedStore.getApplicationsWithCounts();
    assert.equal(apps.length, 2);

    // 4. Generate multiple independent keys for App A without re-encrypting
    const t0 = Date.UTC(2026, 10, 29, 20, 0, 0);
    const k1 = reloadedStore.generateKeyForApplication(
      { appId: appARes.application.appId, label: 'Key A1 (5m)', durationMinutes: 5, usagePolicy: 'multi_use', maxSessions: 5 },
      t0
    );
    const k2 = reloadedStore.generateKeyForApplication(
      { appId: appARes.application.appId, label: 'Key A2 (1h)', durationMinutes: 60, usagePolicy: 'multi_use', maxSessions: 5 },
      t0
    );

    // Verify plaintext key is NOT stored in vault database
    const dbFile = fs.readFileSync(path.join(tmpDir, '.vault_storage', 'db.json'), 'utf8');
    assert.equal(dbFile.includes(k1.plaintextKey), false);
    assert.equal(dbFile.includes(k2.plaintextKey), false);

    // 5. Protected HTML Launcher contains FreakyRoshh Encryption branding, tamper message, Access Key label, and NO master key
    const pkgA = reloadedStore.getApplicationPackagePayload(appARes.application.appId);
    const launcherHtml = generateProtectedLauncherHtml({
      application: pkgA.application,
      packageMeta: pkgA.packageMeta,
      layer5Payload: pkgA.layer5Payload,
      serverBaseUrl: 'http://localhost:3000',
    });
    assert.ok(launcherHtml.includes('FreakyRoshh Encryption'));
    assert.ok(launcherHtml.includes('<label for="tv-access-key">Access Key</label>'));
    assert.equal(launcherHtml.includes('Temporary Access Key'), false);
    const unlockShellSlice = launcherHtml.slice(
      launcherHtml.indexOf('id="tv-unlock-shell"'),
      launcherHtml.indexOf('id="tv-denied-shell"')
    );
    assert.equal(unlockShellSlice.includes('App ID:'), false);
    assert.equal(unlockShellSlice.includes('Source:'), false);
    assert.equal(unlockShellSlice.includes('Layers:'), false);
    assert.equal(unlockShellSlice.includes('Encrypted:'), false);
    assert.equal(unlockShellSlice.includes('IST Clock:'), false);
    assert.ok(launcherHtml.includes(TAMPER_EXACT_MESSAGE.split('\n')[0]));
    const masterHex = fs.readFileSync(path.join(tmpDir, '.vault_master', 'master.key'), 'utf8').trim();
    assert.equal(launcherHtml.includes(masterHex), false);

    // 5b. Key format matches VIP-ROSH-X-(MINS/HOURS/DAYS)-(10 random crypto chars)
    assert.match(k1.plaintextKey, /^VIP-ROSH-X-5MINS-[A-Za-z0-9]{10}$/);
    assert.match(k2.plaintextKey, /^VIP-ROSH-X-1HOURS-[A-Za-z0-9]{10}$/);
    const kDay = reloadedStore.generateKeyForApplication(
      { appId: appARes.application.appId, label: 'Key A3 (1d)', durationMinutes: 1440, usagePolicy: 'one_time', maxSessions: 1 },
      t0
    );
    assert.match(kDay.plaintextKey, /^VIP-ROSH-X-1DAYS-[A-Za-z0-9]{10}$/);
    assert.equal(TELEGRAM_URL, 'https://t.me/+pLj2x84Tv5RkMWZl');

    // 6. Unlock App A with Key A1 and Key A2
    const unlockA1 = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: k1.plaintextKey,
      payloadSha256: pkgA.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 10_000,
    });
    assert.equal(unlockA1.authorized, true);
    assert.ok(unlockA1.bundle?.entryHtml.includes('App Alpha'));

    const unlockA2 = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: k2.plaintextKey,
      payloadSha256: pkgA.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 15_000,
    });
    assert.equal(unlockA2.authorized, true);

    // 7. Cross-application isolation: Key A1 MUST NOT unlock App B
    const pkgB = reloadedStore.getApplicationPackagePayload(appBRes.application.appId);
    const crossAttempt = reloadedStore.authorizeLauncherUnlock({
      appId: appBRes.application.appId,
      accessKey: k1.plaintextKey,
      payloadSha256: pkgB.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 20_000,
    });
    assert.equal(crossAttempt.authorized, false);
    assert.equal(crossAttempt.errorType, 'not_found');
    assert.equal(crossAttempt.reason, KEY_NOT_FOUND_MESSAGE);

    // 8. Tampered payload in launcher must be flagged as tampered
    const tamperUnlock = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: k2.plaintextKey,
      payloadSha256: 'deadbeef'.repeat(8),
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 25_000,
    });
    assert.equal(tamperUnlock.authorized, false);
    assert.equal(tamperUnlock.tampered, true);

    // 9. Per-device first-use countdown for Key A1 (5 min = 300s starting at unlock t0 + 10_000 => expires t0 + 310_000)
    const statusActive = reloadedStore.checkSessionStatus(
      unlockA1.sessionId!,
      unlockA1.grantToken!,
      t0 + 309_000
    );
    assert.equal(statusActive.active, true);

    const statusExpired = reloadedStore.checkSessionStatus(
      unlockA1.sessionId!,
      unlockA1.grantToken!,
      t0 + 311_000
    );
    assert.equal(statusExpired.active, false);
    assert.equal(statusExpired.status, 'expired');
    assert.equal(statusExpired.errorType, 'expired');
    assert.equal(statusExpired.reason, KEY_EXPIRED_MESSAGE);

    // Submitting expired Key A1 returns dedicated expired errorType & message
    const expiredUnlockAttempt = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: k1.plaintextKey,
      payloadSha256: pkgA.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 315_000,
    });
    assert.equal(expiredUnlockAttempt.authorized, false);
    assert.equal(expiredUnlockAttempt.errorType, 'expired');
    assert.equal(expiredUnlockAttempt.reason, KEY_EXPIRED_MESSAGE);

    // 10. Revocation of Key A2 immediately invalidates its active session and blocks future unlocks
    reloadedStore.revokeKey(k2.keyRecord.keyId, 'Testing immediate revocation');
    const statusRevoked = reloadedStore.checkSessionStatus(
      unlockA2.sessionId!,
      unlockA2.grantToken!,
      t0 + 30_000
    );
    assert.equal(statusRevoked.active, false);
    assert.equal(statusRevoked.status, 'revoked');
    assert.equal(statusRevoked.errorType, 'not_found');
    assert.equal(statusRevoked.reason, KEY_NOT_FOUND_MESSAGE);

    const revokedUnlockAttempt = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: k2.plaintextKey,
      payloadSha256: pkgA.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 35_000,
    });
    assert.equal(revokedUnlockAttempt.authorized, false);
    assert.equal(revokedUnlockAttempt.errorType, 'not_found');
    assert.equal(revokedUnlockAttempt.reason, KEY_NOT_FOUND_MESSAGE);

    // 10b. One-time key unlocks ONCE and blocks immediate reuse even within validity window
    const kOneTime = reloadedStore.generateKeyForApplication(
      { appId: appARes.application.appId, label: 'One-Time Key', durationMinutes: 5, usagePolicy: 'one_time', maxSessions: 1 },
      t0
    );
    const firstUse = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: kOneTime.plaintextKey,
      payloadSha256: pkgA.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 40_000,
    });
    assert.equal(firstUse.authorized, true);

    const secondUse = reloadedStore.authorizeLauncherUnlock({
      appId: appARes.application.appId,
      accessKey: kOneTime.plaintextKey,
      payloadSha256: pkgA.packageMeta.cipherSha256,
      clientFingerprint: 'TestBrowser/1.0',
      nowMs: t0 + 45_000,
    });
    assert.equal(secondUse.authorized, false);
    assert.equal(secondUse.errorType, 'not_found');
    assert.equal(secondUse.reason, KEY_NOT_FOUND_MESSAGE);

    // 11. Deleting Key A1 preserves App A
    reloadedStore.deleteKey(k1.keyRecord.keyId);
    assert.equal(reloadedStore.getApplicationsWithCounts().length, 2);

    // 12. Deleting App A removes its keys/sessions/files and returns deletedKeyIds while App B stays intact
    const delResult = reloadedStore.deleteApplication(appARes.application.appId);
    assert.equal(delResult.deletedAppId, appARes.application.appId);
    assert.ok(Array.isArray(delResult.deletedKeyIds));
    assert.ok(delResult.deletedKeyIds.includes(k2.keyRecord.keyId));
    assert.ok(delResult.deletedKeyIds.includes(kOneTime.keyRecord.keyId));
    const remainingApps = reloadedStore.getApplicationsWithCounts();
    assert.equal(remainingApps.length, 1);
    assert.equal(remainingApps[0].appId, appBRes.application.appId);
    assert.equal(reloadedStore.verifyApplicationIntegrity(appBRes.application.appId).valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Large package (2MB HTML) encrypts, verifies, and decrypts accurately', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-large-'));
  try {
    const store = new VaultStore(tmpDir);
    const bigBody = 'A'.repeat(2 * 1024 * 1024);
    const largeHtml = Buffer.from(`<!doctype html><html><body><pre>${bigBody}</pre></body></html>`, 'utf8');
    const res = await store.uploadAndEncryptApplication({
      filename: 'large-app.html',
      displayName: 'Large 2MB App',
      rawBuffer: largeHtml,
    });
    const verify = store.verifyApplicationIntegrity(res.application.appId);
    assert.equal(verify.valid, true);
    const dec = store.masterDecryptApplication(res.application.appId);
    assert.equal(dec.bundle.entryHtml.length, largeHtml.length);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('IST (UTC+05:30) formatting, scheduling parse, launcher bridge, and Hosted Portal sync', async () => {
  // 2026-11-30T05:17:52.629Z -> 2026-11-30 10:47:52 IST
  const utcSample = '2026-11-30T05:17:52.629Z';
  assert.equal(formatIstTimestamp(utcSample), '2026-11-30 10:47:52 IST');
  assert.equal(formatIstIso(Date.parse(utcSample)), '2026-11-30T10:47:52.629+05:30');

  const parsedIstIso = parseIstDateTimeToIso('2026-11-30', '10:47');
  assert.equal(Date.parse(parsedIstIso), Date.parse('2026-11-30T05:17:00.000Z'));

  const snap = getServerTimeSnapshot(Date.parse(utcSample));
  assert.equal(snap.serverIst, '2026-11-30 10:47:52 IST');
  assert.equal(snap.timezone, 'Asia/Kolkata');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-ist-'));
  try {
    const store = new VaultStore(tmpDir);
    const res = await store.uploadAndEncryptApplication({
      filename: 'ist-demo.html',
      displayName: 'IST Synced App',
      rawBuffer: Buffer.from('<!doctype html><html><body><h1>IST Ready</h1></body></html>', 'utf8'),
    });
    assert.ok(res.application.encryptedAt.endsWith('+05:30'));
    assert.equal(res.packageMeta.aadMeta.encryptionTimestamp, res.application.encryptedAt);

    const keyRes = store.generateKeyForApplication({
      appId: res.application.appId,
      durationMinutes: 10,
      usagePolicy: 'multi_use',
      maxSessions: 3,
    });
    const syncedCount = store.markKeysCloudSynced([keyRes.keyRecord.keyId]);
    assert.equal(syncedCount, 1);
    const keyEnvelopes = store.getLauncherKeyEnvelopes(res.application.appId);
    assert.equal(keyEnvelopes.length, 1);
    assert.equal(keyEnvelopes[0].sync, true);

    const pkg = store.getApplicationPackagePayload(res.application.appId);
    const launcherHtml = generateProtectedLauncherHtml({
      application: pkg.application,
      packageMeta: pkg.packageMeta,
      layer5Payload: pkg.layer5Payload,
      keyEnvelopes,
      serverBaseUrl: 'https://ais-dev-example.run.app',
      firebaseConfig: {
        projectId: 'demo-proj',
        apiKey: 'demo-api-key',
        databaseId: 'demo-db',
      },
    });

    assert.ok(launcherHtml.includes('IST'));
    assert.ok(launcherHtml.includes('parentRpc'));
    assert.ok(launcherHtml.includes('AbortController'));
    assert.ok(launcherHtml.includes('id="tv-key-envelopes"'));
    assert.ok(launcherHtml.includes('id="tv-denied-shell"'));
    assert.ok(launcherHtml.includes('id="tv-expired-shell"'));
    assert.ok(launcherHtml.includes(KEY_NOT_FOUND_MESSAGE));
    assert.ok(launcherHtml.includes(KEY_EXPIRED_MESSAGE));
    assert.ok(launcherHtml.includes(TELEGRAM_URL));
    assert.ok(launcherHtml.includes('fetchFirestoreKeyDoc'));
    assert.ok(launcherHtml.includes('claimFirestoreKeyUsage'));
    assert.ok(launcherHtml.includes("window.location.origin.startsWith('http')"));

    // Verify generated launcher inline JS parses cleanly with zero syntax errors
    const launcherScriptMatch = launcherHtml.match(/<script>\s*([\s\S]*?)\s*<\/script>/);
    assert.ok(launcherScriptMatch?.[1]);
    new vm.Script(launcherScriptMatch[1]);

    // Verify pure-JS in-browser 5-layer decryption works even when window.crypto.subtle is unavailable (e.g. content://)
    const pureJsCtx: Record<string, unknown> = {
      atob: (s: string) => Buffer.from(s, 'base64').toString('binary'),
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Uint32Array,
      Array,
      Map,
      JSON,
      Math,
      String,
      Error,
      parseInt,
      crypto: undefined,
    };
    vm.runInNewContext(BROWSER_CRYPTO_RUNTIME_JS, pureJsCtx);
    const tvCryptoPure = pureJsCtx.__TVCrypto as {
      sha256HexAsync: (s: string) => Promise<string>;
      unlockOfflineEnvelopes: (
        accessKey: string,
        envelopes: unknown[],
        appId: string,
        payload: string,
        aadMeta: unknown
      ) => Promise<{ matched: boolean; grant?: { id: string; exp: number }; bundle?: { entryHtml: string } }>;
    };

    assert.equal(await tvCryptoPure.sha256HexAsync('triple-vault-test'), sha256Hex('triple-vault-test'));

    const pureUnlock = await tvCryptoPure.unlockOfflineEnvelopes(
      keyRes.plaintextKey,
      keyEnvelopes,
      res.application.appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(pureUnlock.matched, true);
    assert.ok(pureUnlock.bundle?.entryHtml.includes('IST Ready'));

    // Wrong key MUST NOT unlock offline envelope
    const wrongPure = await tvCryptoPure.unlockOfflineEnvelopes(
      'VIP-ROSH-X-5MINS-WRONG123',
      keyEnvelopes,
      res.application.appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(wrongPure.matched, false);

    // WebCrypto path MUST also unlock cleanly
    const webCryptoCtx: Record<string, unknown> = {
      ...pureJsCtx,
      crypto: crypto.webcrypto,
    };
    vm.runInNewContext(BROWSER_CRYPTO_RUNTIME_JS, webCryptoCtx);
    const tvCryptoWeb = webCryptoCtx.__TVCrypto as typeof tvCryptoPure;
    const webUnlock = await tvCryptoWeb.unlockOfflineEnvelopes(
      keyRes.plaintextKey,
      keyEnvelopes,
      res.application.appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(webUnlock.matched, true);
    assert.ok(webUnlock.bundle?.entryHtml.includes('IST Ready'));

    // Revoking key removes its offline envelope from future downloads
    store.revokeKey(keyRes.keyRecord.keyId, 'Revoked before next download');
    assert.equal(store.getLauncherKeyEnvelopes(res.application.appId).length, 0);

    // Re-issue a fresh key to verify server unlock still works cleanly
    const keyRes2 = store.generateKeyForApplication({
      appId: res.application.appId,
      durationMinutes: 10,
      usagePolicy: 'multi_use',
      maxSessions: 3,
    });
    const unlock = store.authorizeLauncherUnlock({
      appId: res.application.appId,
      accessKey: keyRes2.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'TestSuite',
    });
    assert.equal(unlock.authorized, true);
    assert.ok(unlock.serverIst?.endsWith(' IST'));
    assert.equal(typeof unlock.serverEpochMs, 'number');

    const portalHtml = generateHostedPortalHtml(res.application.appId);
    assert.ok(portalHtml.includes('HOSTED PORTAL · IST SYNCED'));
    assert.ok(portalHtml.includes('tv-launcher-config'));
    assert.ok(portalHtml.includes('id="tv-denied-shell"'));
    assert.ok(portalHtml.includes('id="tv-expired-shell"'));
    assert.ok(portalHtml.includes(KEY_NOT_FOUND_MESSAGE));
    assert.ok(portalHtml.includes(KEY_EXPIRED_MESSAGE));
    assert.ok(portalHtml.includes(TELEGRAM_URL));
    assert.ok(portalHtml.includes(res.application.appId));

    // Verify generated portal inline JS parses cleanly with zero syntax errors
    const portalScriptMatch = portalHtml.match(/<script>\s*([\s\S]*?)\s*<\/script>/);
    assert.ok(portalScriptMatch?.[1]);
    new vm.Script(portalScriptMatch[1]);

    // Verify POST /portal handoff prefill generates valid auto-unlock config & rejects non-hex SHA256
    const handoffPortalHtml = generateHostedPortalHtml(res.application.appId, {
      accessKey: keyRes2.plaintextKey,
      payloadSha256: 'not-valid-hex',
    });
    const cfgMatch = handoffPortalHtml.match(/<script id="tv-portal-config" type="application\/json">([\s\S]*?)<\/script>/);
    assert.ok(cfgMatch?.[1]);
    const parsedCfg = JSON.parse(cfgMatch[1]);
    assert.equal(parsedCfg.initialAppId, res.application.appId);
    assert.equal(parsedCfg.initialAccessKey, keyRes2.plaintextKey);
    assert.equal(parsedCfg.initialPayloadSha256, '');
    assert.equal(parsedCfg.autoUnlock, true);

    assert.equal(launcherHtml.includes('tv-portal-handoff'), false);
    assert.equal(launcherHtml.includes('blocked by the preview proxy'), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('resolveServerBaseUrls enforces https:// for non-local hosts even when reverse proxy forwards http', () => {
  const cloudRun = resolveServerBaseUrls({
    forwardedProto: 'http',
    protocol: 'http',
    host: 'ais-dev-7kobbwoozbdsusudpfkydc-308839756147.asia-southeast1.run.app',
  });
  assert.equal(
    cloudRun.serverBaseUrl,
    'https://ais-dev-7kobbwoozbdsusudpfkydc-308839756147.asia-southeast1.run.app'
  );
  assert.equal(
    cloudRun.fallbackServerUrl,
    'https://ais-pre-7kobbwoozbdsusudpfkydc-308839756147.asia-southeast1.run.app'
  );

  const localHttp = resolveServerBaseUrls({
    protocol: 'http',
    host: 'localhost:3000',
  });
  assert.equal(localHttp.serverBaseUrl, 'http://localhost:3000');

  const loopbackHttp = resolveServerBaseUrls({
    protocol: 'http',
    host: '127.0.0.1:3099',
  });
  assert.equal(loopbackHttp.serverBaseUrl, 'http://127.0.0.1:3099');
});

test('Cloud telemetry sync updates key usage counts, records device unlock events, and supports device revocation/restoration', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-telemetry-'));
  try {
    const store = new VaultStore(tmpDir);
    const appRes = await store.uploadAndEncryptApplication({
      filename: 'telemetry.html',
      displayName: 'Telemetry App',
      rawBuffer: Buffer.from('<!doctype html><html><body><h1>Telemetry Ready</h1></body></html>', 'utf8'),
    });
    const appId = appRes.application.appId;
    const pkg = store.getApplicationPackagePayload(appId);

    const keyRes = store.generateKeyForApplication({
      appId,
      label: '5-Use Key',
      durationMinutes: 60,
      usagePolicy: 'multi_use',
      maxSessions: 5,
    });
    assert.match(keyRes.plaintextKey, /^VIP-ROSH-X-1HOURS-[A-Za-z0-9]{10}$/);

    // Simulate standalone HTML unlocking 3 times via Firestore telemetry sync
    const now = Date.now();
    const sync1 = store.syncCloudTelemetry({
      keyStatuses: [{ keyId: keyRes.keyRecord.keyId, usageCount: 3, status: 'active' }],
      unlocks: [
        {
          unlockId: 'unl_device_a_1',
          keyId: keyRes.keyRecord.keyId,
          appId,
          deviceId: 'dev_alpha_11111111',
          deviceLabel: 'Android · Chrome · 412x915',
          sourceOrigin: 'content://org.telegram.messenger.provider',
          status: 'active',
          unlockedAtMs: now - 30_000,
          expiresAtMs: now + 3_570_000,
          usageNumber: 1,
        },
        {
          unlockId: 'unl_device_a_2',
          keyId: keyRes.keyRecord.keyId,
          appId,
          deviceId: 'dev_alpha_11111111',
          deviceLabel: 'Android · Chrome · 412x915',
          sourceOrigin: 'content://org.telegram.messenger.provider',
          status: 'active',
          unlockedAtMs: now - 20_000,
          expiresAtMs: now + 3_580_000,
          usageNumber: 2,
        },
        {
          unlockId: 'unl_device_b_3',
          keyId: keyRes.keyRecord.keyId,
          appId,
          deviceId: 'dev_beta_22222222',
          deviceLabel: 'Windows · Edge · 1920x1080',
          sourceOrigin: 'https://preview.example',
          status: 'active',
          unlockedAtMs: now - 10_000,
          expiresAtMs: now + 3_590_000,
          usageNumber: 3,
        },
      ],
    });
    assert.equal(sync1.updatedKeys, 1);
    assert.equal(sync1.addedUnlocks, 3);

    const syncedKey = store.getKeysPublic(appId).find((k) => k.keyId === keyRes.keyRecord.keyId);
    assert.ok(syncedKey);
    assert.equal(syncedKey.usageCount, 3);
    assert.equal(syncedKey.status, 'active');
    assert.equal(syncedKey.usageHistory.filter((ev) => ev.action === 'unlocked').length, 3);

    const sessions = store.getSessionsPublic().filter((s) => s.appId === appId);
    assert.equal(sessions.length, 3);
    assert.equal(sessions[0].deviceId, 'dev_beta_22222222');

    // Revoke Device Alpha specifically — its sessions terminate immediately and future unlocks are blocked,
    // while Device Beta continues unlocking with the same key!
    const revokeRes = store.revokeDevice({
      appId,
      deviceId: 'dev_alpha_11111111',
      deviceLabel: 'Android · Chrome · 412x915',
      reason: 'Abuse on Device Alpha',
    });
    assert.equal(revokeRes.revokedSessionIds.length, 2);

    const blockedAlpha = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'Android Chrome',
      deviceId: 'dev_alpha_11111111',
      deviceLabel: 'Android · Chrome · 412x915',
      sourceOrigin: 'content://org.telegram.messenger.provider',
      nowMs: now,
    });
    assert.equal(blockedAlpha.authorized, false);
    assert.equal(blockedAlpha.errorType, 'not_found');

    const allowedBeta = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'Windows Edge',
      deviceId: 'dev_beta_22222222',
      deviceLabel: 'Windows · Edge · 1920x1080',
      sourceOrigin: 'https://preview.example',
      nowMs: now + 1000,
    });
    assert.equal(allowedBeta.authorized, true);
    assert.equal(allowedBeta.usageCount, 4);

    // Restore Device Alpha and confirm it can unlock again (boundDevicesCount=2/5, unlimited uses/device keeps key active)
    store.unrevokeDevice(revokeRes.ban.banId);
    const restoredAlpha = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'Android Chrome',
      deviceId: 'dev_alpha_11111111',
      deviceLabel: 'Android · Chrome · 412x915',
      nowMs: now + 2000,
    });
    assert.equal(restoredAlpha.authorized, true);
    assert.equal(restoredAlpha.usageCount, 5);
    assert.equal(restoredAlpha.boundDevicesCount, 2);
    assert.equal(restoredAlpha.maxUsers, 5);
    assert.equal(restoredAlpha.keyStatus, 'active');

    // Verify generated launcher HTML embeds device profile + atomic key_devices + key_unlocks + revoked_devices polling
    const launcherHtml = generateProtectedLauncherHtml({
      application: pkg.application,
      packageMeta: pkg.packageMeta,
      layer5Payload: pkg.layer5Payload,
      serverBaseUrl: 'http://localhost:3000',
      firebaseConfig: { projectId: 'demo-proj', apiKey: 'demo-key', databaseId: 'demo-db' },
    });
    assert.ok(launcherHtml.includes('getDeviceProfile'));
    assert.ok(launcherHtml.includes('revoked_devices/'));
    assert.ok(launcherHtml.includes('key_devices/'));
    assert.ok(launcherHtml.includes('fetchFirestoreKeyDevice'));
    assert.ok(launcherHtml.includes('key_unlocks/'));
    assert.ok(launcherHtml.includes('activeCloudUnlockId'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Multi-key dynamic lookup: keys generated AFTER Protected HTML download unlock it via lookupId + grant.sync and clean up on delete', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-multikey-'));
  try {
    const store = new VaultStore(tmpDir);
    const appRes = await store.uploadAndEncryptApplication({
      filename: 'multi.html',
      displayName: 'Multi-Key App',
      rawBuffer: Buffer.from('<!doctype html><html><body><h1>Multi-Key Unlocked</h1></body></html>', 'utf8'),
    });
    const appId = appRes.application.appId;
    const pkg = store.getApplicationPackagePayload(appId);

    // 1. Issue Key #1 and download Protected HTML BEFORE Key #2 exists
    const k1 = store.generateKeyForApplication({
      appId,
      label: 'First Key',
      durationMinutes: 15,
      usagePolicy: 'multi_use',
      maxSessions: 3,
    });
    store.markKeysCloudSynced([k1.keyRecord.keyId]);
    const bakedEnvelopes = store.getLauncherKeyEnvelopes(appId);
    assert.equal(bakedEnvelopes.length, 1);

    const oldLauncherHtml = generateProtectedLauncherHtml({
      application: pkg.application,
      packageMeta: pkg.packageMeta,
      layer5Payload: pkg.layer5Payload,
      keyEnvelopes: bakedEnvelopes,
      serverBaseUrl: 'https://ais-dev-example.run.app',
      firebaseConfig: {
        projectId: 'demo-proj',
        apiKey: 'demo-api-key',
        databaseId: 'demo-db',
      },
    });
    assert.ok(oldLauncherHtml.includes('fetchFirestoreKeyEnvelope'));
    assert.ok(oldLauncherHtml.includes('TV-KEY-LOOKUP:'));

    const launcherScriptMatch = oldLauncherHtml.match(/<script>\s*([\s\S]*?)\s*<\/script>/);
    assert.ok(launcherScriptMatch?.[1]);
    new vm.Script(launcherScriptMatch[1]);

    // 2. Generate Key #2 LATER without re-uploading or re-downloading the Protected HTML
    const k2 = store.generateKeyForApplication({
      appId,
      label: 'Second Key',
      durationMinutes: 30,
      usagePolicy: 'multi_use',
      maxSessions: 2,
    });
    const expectedLookup1 = computeKeyLookupId(appId, k1.plaintextKey);
    const expectedLookup2 = computeKeyLookupId(appId, k2.plaintextKey);
    assert.notEqual(expectedLookup1, expectedLookup2);
    assert.equal(k1.keyRecord.lookupId, expectedLookup1);
    assert.equal(k2.keyRecord.lookupId, expectedLookup2);

    // Confirm plaintext keys are NEVER persisted in db.json while public metadata exposes lookupId + offlineEnvelope
    const dbRaw = fs.readFileSync(path.join(tmpDir, '.vault_storage', 'db.json'), 'utf8');
    assert.equal(dbRaw.includes(k1.plaintextKey), false);
    assert.equal(dbRaw.includes(k2.plaintextKey), false);

    const publicKeys = store.getKeysPublic(appId);
    const pubK2 = publicKeys.find((k) => k.keyId === k2.keyRecord.keyId);
    assert.ok(pubK2?.lookupId);
    assert.equal(pubK2.lookupId, expectedLookup2);
    assert.ok(pubK2.offlineEnvelope);
    assert.equal(pubK2.offlineEnvelope.lookupId, expectedLookup2);

    // 3. Simulate old launcher failing locally on bakedEnvelopes for Key #2, then fetching remote envelope with sync: true
    const webCtx: Record<string, unknown> = {
      atob: (s: string) => Buffer.from(s, 'base64').toString('binary'),
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Uint32Array,
      Array,
      Map,
      JSON,
      Math,
      String,
      Error,
      parseInt,
      crypto: crypto.webcrypto,
    };
    vm.runInNewContext(BROWSER_CRYPTO_RUNTIME_JS, webCtx);
    const tvCrypto = webCtx.__TVCrypto as {
      sha256HexAsync: (s: string) => Promise<string>;
      unlockOfflineEnvelopes: (
        accessKey: string,
        envelopes: unknown[],
        appId: string,
        payload: string,
        aadMeta: unknown
      ) => Promise<{
        matched: boolean;
        grant?: { id: string; exp: number; sync?: boolean };
        bundle?: { entryHtml: string };
      }>;
    };

    const computedBrowserLookup2 =
      'env_' + (await tvCrypto.sha256HexAsync('TV-KEY-LOOKUP:' + appId + ':' + k2.plaintextKey)).slice(0, 32);
    assert.equal(computedBrowserLookup2, expectedLookup2);

    // Baked envelopes alone do NOT have Key #2
    const bakedMiss = await tvCrypto.unlockOfflineEnvelopes(
      k2.plaintextKey,
      bakedEnvelopes,
      appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(bakedMiss.matched, false);

    // Fetched Firestore envelope (with sync: true) unlocks the ALREADY-DOWNLOADED payload and preserves grant.sync === true
    const remoteEnvelope = { ...pubK2.offlineEnvelope, sync: true };
    const remoteHit = await tvCrypto.unlockOfflineEnvelopes(
      k2.plaintextKey,
      [remoteEnvelope],
      appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(remoteHit.matched, true);
    assert.equal(remoteHit.grant?.id, k2.keyRecord.keyId);
    assert.equal(remoteHit.grant?.sync, true);
    assert.ok(remoteHit.bundle?.entryHtml.includes('Multi-Key Unlocked'));

    // Baked Key #1 also still unlocks the same launcher
    const k1Hit = await tvCrypto.unlockOfflineEnvelopes(
      k1.plaintextKey,
      bakedEnvelopes,
      appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(k1Hit.matched, true);
    assert.equal(k1Hit.grant?.sync, true);

    // 4. Verify deleteKey and deleteApplication return lookupIds for Firestore /key_envelopes cleanup
    const delKeyRes = store.deleteKey(k1.keyRecord.keyId);
    assert.equal(delKeyRes.deletedKeyId, k1.keyRecord.keyId);
    assert.equal(delKeyRes.deletedLookupId, expectedLookup1);

    const delAppRes = store.deleteApplication(appId);
    assert.equal(delAppRes.deletedAppId, appId);
    assert.deepEqual(delAppRes.deletedKeyIds, [k2.keyRecord.keyId]);
    assert.deepEqual(delAppRes.deletedLookupIds, [expectedLookup2]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Stock HTML preservation: BOM decoding, lossless round-trip, and unsandboxed launcher/portal iframe runtime', async () => {
  const sampleHtml = '<!doctype html><html><head><title>Stock Tool ⚡</title></head><body><script>localStorage.setItem("k","v");</script></body></html>';

  // UTF-8 BOM
  const utf8BomBuf = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(sampleHtml, 'utf8')]);
  const parsedUtf8Bom = await parseApplicationUpload('stock.html', utf8BomBuf);
  assert.equal(parsedUtf8Bom.bundle.entryHtml, sampleHtml);

  // UTF-16LE BOM
  const utf16LeBuf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(sampleHtml, 'utf16le')]);
  const parsedUtf16Le = await parseApplicationUpload('stock16.html', utf16LeBuf);
  assert.equal(parsedUtf16Le.bundle.entryHtml, sampleHtml);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-stock-'));
  try {
    const store = new VaultStore(tmpDir);
    const appRes = await store.uploadAndEncryptApplication({
      filename: 'stock.html',
      displayName: 'Stock App',
      rawBuffer: Buffer.from(sampleHtml, 'utf8'),
    });
    const pkg = store.getApplicationPackagePayload(appRes.application.appId);
    const launcherHtml = generateProtectedLauncherHtml({
      application: pkg.application,
      packageMeta: pkg.packageMeta,
      layer5Payload: pkg.layer5Payload,
      serverBaseUrl: 'http://localhost:3000',
    });
    const portalHtml = generateHostedPortalHtml(appRes.application.appId);

    // Neither launcher nor portal may wrap unlocked HTML in a restrictive sandbox attribute
    assert.equal(launcherHtml.includes('id="tv-app-frame" sandbox='), false);
    assert.equal(portalHtml.includes('id="tv-app-frame" sandbox='), false);
    assert.ok(launcherHtml.includes('clipboard-write'));
    assert.ok(portalHtml.includes('clipboard-write'));
    assert.ok(launcherHtml.includes('injectRuntimeCompatShim'));
    assert.ok(portalHtml.includes('injectRuntimeCompatShim'));

    const launcherScriptMatch = launcherHtml.match(/<script>\s*([\s\S]*?)\s*<\/script>/);
    assert.ok(launcherScriptMatch?.[1]);
    new vm.Script(launcherScriptMatch[1]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Device-bound 10-user key allows unlimited repeat logins for bound devices, blocks 11th user, enforces per-device caps, and expires cleanly', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-device-bind-'));
  try {
    const store = new VaultStore(tmpDir);
    const appRes = await store.uploadAndEncryptApplication({
      filename: 'vip.html',
      displayName: 'VIP Multi-User App',
      rawBuffer: Buffer.from('<!doctype html><html><body><h1>VIP Ready</h1></body></html>', 'utf8'),
    });
    const appId = appRes.application.appId;
    const pkg = store.getApplicationPackagePayload(appId);
    const baseNow = Date.now();

    // 1. 12-hour key for 10 users with unlimited uses per bound device (maxUsesPerDevice = 0)
    const k10 = store.generateKeyForApplication(
      {
        appId,
        label: '10 Users · 12 Hours · Unlimited/Device',
        durationMinutes: 720,
        usagePolicy: 'multi_use',
        maxUsers: 10,
        maxUsesPerDevice: 0,
      },
      baseNow
    );
    assert.match(k10.plaintextKey, /^VIP-ROSH-X-12HOURS-[A-Za-z0-9]{10}$/);
    assert.equal(k10.keyRecord.maxUsers, 10);
    assert.equal(k10.keyRecord.maxUsesPerDevice, 0);

    // Bind 10 distinct user devices
    for (let i = 1; i <= 10; i++) {
      const res = store.authorizeLauncherUnlock({
        appId,
        accessKey: k10.plaintextKey,
        payloadSha256: pkg.packageMeta.cipherSha256,
        clientFingerprint: `UserBrowser-${i}`,
        deviceId: `dev_user_${String(i).padStart(2, '0')}`,
        deviceLabel: `Android · Member ${i}`,
        nowMs: baseNow + i * 1000,
      });
      assert.equal(res.authorized, true);
      assert.equal(res.boundDevicesCount, i);
      assert.equal(res.deviceUsageCount, 1);
      assert.equal(res.keyStatus, 'active');
    }

    // 11th distinct device must be rejected!
    const eleventh = store.authorizeLauncherUnlock({
      appId,
      accessKey: k10.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'Extra Intruder Browser',
      deviceId: 'dev_user_11',
      deviceLabel: 'Android · Member 11',
      nowMs: baseNow + 15_000,
    });
    assert.equal(eleventh.authorized, false);
    assert.equal(eleventh.errorType, 'not_found');
    assert.match(eleventh.detail || '', /10 device slots/i);

    // Existing bound device #1 can log in repeatedly (12+ times) until expiry
    for (let r = 2; r <= 6; r++) {
      const repeat = store.authorizeLauncherUnlock({
        appId,
        accessKey: k10.plaintextKey,
        payloadSha256: pkg.packageMeta.cipherSha256,
        clientFingerprint: 'UserBrowser-1',
        deviceId: 'dev_user_01',
        deviceLabel: 'Android · Member 1',
        nowMs: baseNow + 20_000 + r * 1000,
      });
      assert.equal(repeat.authorized, true);
      assert.equal(repeat.boundDevicesCount, 10);
      assert.equal(repeat.deviceUsageCount, r);
      assert.equal(repeat.keyStatus, 'active');
    }

    // Just before Device #1's own 12-hour mark (first unlocked at baseNow + 1000 -> expires baseNow + 1000 + 720m), it is still active
    const justBeforeExpiry = store.authorizeLauncherUnlock({
      appId,
      accessKey: k10.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'UserBrowser-1',
      deviceId: 'dev_user_01',
      deviceLabel: 'Android · Member 1',
      nowMs: baseNow + 720 * 60_000 + 500,
    });
    assert.equal(justBeforeExpiry.authorized, true);

    // After Device #1's 12 hours expire, even bound device #1 receives expired screen
    const afterExpiry = store.authorizeLauncherUnlock({
      appId,
      accessKey: k10.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'UserBrowser-1',
      deviceId: 'dev_user_01',
      deviceLabel: 'Android · Member 1',
      nowMs: baseNow + 720 * 60_000 + 2000,
    });
    assert.equal(afterExpiry.authorized, false);
    assert.equal(afterExpiry.errorType, 'expired');

    // 2. Key with bounded per-device limit: maxUsers = 2, maxUsesPerDevice = 2
    const kBounded = store.generateKeyForApplication(
      {
        appId,
        label: '2 Users · 2 Logins/Device',
        durationMinutes: 60,
        usagePolicy: 'multi_use',
        maxUsers: 2,
        maxUsesPerDevice: 2,
      },
      baseNow
    );
    const a1 = store.authorizeLauncherUnlock({
      appId,
      accessKey: kBounded.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceA',
      deviceId: 'dev_bounded_a',
      deviceLabel: 'Device A',
      nowMs: baseNow + 1000,
    });
    const a2 = store.authorizeLauncherUnlock({
      appId,
      accessKey: kBounded.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceA',
      deviceId: 'dev_bounded_a',
      deviceLabel: 'Device A',
      nowMs: baseNow + 2000,
    });
    assert.equal(a1.authorized, true);
    assert.equal(a2.authorized, true);
    assert.equal(a2.deviceUsageCount, 2);

    // 3rd attempt by Device A is blocked while Device B still has its 2 uses
    const a3 = store.authorizeLauncherUnlock({
      appId,
      accessKey: kBounded.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceA',
      deviceId: 'dev_bounded_a',
      deviceLabel: 'Device A',
      nowMs: baseNow + 3000,
    });
    assert.equal(a3.authorized, false);
    assert.equal(a3.errorType, 'not_found');
    assert.match(a3.detail || '', /maximum usage limit/i);

    const b1 = store.authorizeLauncherUnlock({
      appId,
      accessKey: kBounded.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceB',
      deviceId: 'dev_bounded_b',
      deviceLabel: 'Device B',
      nowMs: baseNow + 4000,
    });
    const b2 = store.authorizeLauncherUnlock({
      appId,
      accessKey: kBounded.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceB',
      deviceId: 'dev_bounded_b',
      deviceLabel: 'Device B',
      nowMs: baseNow + 5000,
    });
    assert.equal(b1.authorized, true);
    assert.equal(b2.authorized, true);
    assert.equal(b2.keyStatus, 'exhausted');

    // 3. Offline envelope grant encodes usr (maxUsers) and upd (maxUsesPerDevice)
    const webCtx: Record<string, unknown> = {
      atob: (s: string) => Buffer.from(s, 'base64').toString('binary'),
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Uint32Array,
      Array,
      Map,
      JSON,
      Math,
      String,
      Error,
      parseInt,
      crypto: crypto.webcrypto,
    };
    vm.runInNewContext(BROWSER_CRYPTO_RUNTIME_JS, webCtx);
    const tvCrypto = webCtx.__TVCrypto as {
      unlockOfflineEnvelopes: (
        accessKey: string,
        envelopes: unknown[],
        appId: string,
        payload: string,
        aadMeta: unknown
      ) => Promise<{
        matched: boolean;
        grant?: { id: string; usr?: number; upd?: number };
      }>;
    };
    const envHit = await tvCrypto.unlockOfflineEnvelopes(
      kBounded.plaintextKey,
      [kBounded.keyRecord.offlineEnvelope],
      appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(envHit.matched, true);
    assert.equal(envHit.grant?.usr, 2);
    assert.equal(envHit.grant?.upd, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Administrator email + passcode claim, case-insensitive verification, env email binding, and Master Key wrap/unwrap', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-auth-'));
  const prevMasterPasscode = process.env.MASTER_PASSCODE;
  const prevAdminEmail = process.env.ADMIN_EMAIL;
  delete process.env.MASTER_PASSCODE;
  delete process.env.ADMIN_EMAIL;

  try {
    // 1. Fresh VaultStore claims email + passcode
    const store = new VaultStore(tmpDir);
    assert.equal(store.getAdminConfig().hasClaimedPasscode, false);
    assert.equal(store.claimFirstRunPasscode('invalid', 'not-an-email'), false);
    assert.equal(store.claimFirstRunPasscode('test-vault-pass-99', 'Owner.Admin@Example.com'), true);

    assert.equal(store.getAdminConfig().hasClaimedEmail, true);
    assert.equal(store.getAdminConfig().adminEmail, 'owner.admin@example.com');

    // Case-insensitive valid login
    assert.equal(store.verifyAdminCredentials('OWNER.ADMIN@example.com', 'test-vault-pass-99').valid, true);
    // Mismatched email rejected even with right passcode
    assert.equal(store.verifyAdminCredentials('other@example.com', 'test-vault-pass-99').valid, false);
    // Wrong passcode rejected
    assert.equal(store.verifyAdminCredentials('owner.admin@example.com', 'wrong-pass').valid, false);

    // 2. Wrap & Unwrap Master Key with scrypt + AES-256-GCM
    const rawMaster = crypto.randomBytes(32);
    const wrapped = wrapMasterKeyWithPasscode(rawMaster, 'test-vault-pass-99');
    const unwrapped = unwrapMasterKeyWithPasscode(wrapped, 'test-vault-pass-99');
    assert.equal(Buffer.compare(unwrapped, rawMaster), 0);

    // Wrong passcode or tampered ciphertext throws
    assert.throws(() => unwrapMasterKeyWithPasscode(wrapped, 'wrong-pass'));
    assert.throws(() =>
      unwrapMasterKeyWithPasscode(
        {
          ...wrapped,
          wrappedMasterBase64: Buffer.from(crypto.randomBytes(32)).toString('base64'),
        },
        'test-vault-pass-99'
      )
    );

    // 3. Env MASTER_PASSCODE mode binds first valid email on first login
    const envDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-env-auth-'));
    try {
      process.env.MASTER_PASSCODE = 'env-passcode-demo';
      const envStore = new VaultStore(envDir);
      assert.equal(envStore.getAdminConfig().envOverrideActive, true);
      assert.equal(envStore.getAdminConfig().adminEmail, null);

      const firstLogin = envStore.verifyAdminCredentials('FirstOwner@Example.COM', 'env-passcode-demo');
      assert.equal(firstLogin.valid, true);
      assert.equal(firstLogin.boundEmail, 'firstowner@example.com');
      assert.equal(envStore.getAdminConfig().adminEmail, 'firstowner@example.com');

      const wrongEmail = envStore.verifyAdminCredentials('intruder@example.com', 'env-passcode-demo');
      assert.equal(wrongEmail.valid, false);
    } finally {
      fs.rmSync(envDir, { recursive: true, force: true });
    }
  } finally {
    if (prevMasterPasscode === undefined) delete process.env.MASTER_PASSCODE;
    else process.env.MASTER_PASSCODE = prevMasterPasscode;
    if (prevAdminEmail === undefined) delete process.env.ADMIN_EMAIL;
    else process.env.ADMIN_EMAIL = prevAdminEmail;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Full Cloud Vault export and fresh-container hydration restores Master Key, encrypted HTML/ZIP, backups, keys, and device bindings', async () => {
  const sourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-cloud-src-'));
  const targetDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-cloud-dst-'));
  const prevMasterPasscode = process.env.MASTER_PASSCODE;
  delete process.env.MASTER_PASSCODE;

  try {
    const srcStore = new VaultStore(sourceDir);
    const wrapSecret = 'sync-secret-pass-77';
    srcStore.claimFirstRunPasscode(wrapSecret, 'vault.owner@example.com');

    const originalHtml = '<!doctype html><html><body><h1>Cloud Recovered App</h1><script>window.__ok=1;</script></body></html>';
    const appRes = await srcStore.uploadAndEncryptApplication({
      filename: 'cloud-app.html',
      displayName: 'Cloud Synced App',
      rawBuffer: Buffer.from(originalHtml, 'utf8'),
      enableMasterBackup: true,
    });
    const keyRes = srcStore.generateKeyForApplication({
      appId: appRes.application.appId,
      label: 'Cloud Recovery Key',
      durationMinutes: 60,
      usagePolicy: 'multi_use',
      maxUsers: 5,
      maxUsesPerDevice: 0,
    });

    const srcPkg = srcStore.getApplicationPackagePayload(appRes.application.appId);
    const srcUnlock = srcStore.authorizeLauncherUnlock({
      appId: appRes.application.appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: srcPkg.packageMeta.cipherSha256,
      clientFingerprint: 'SrcDevice',
      deviceId: 'dev_cloud_01',
      deviceLabel: 'Chrome Desktop',
    });
    assert.equal(srcUnlock.authorized, true);

    const snapshot = srcStore.exportCloudVaultSnapshot(wrapSecret);
    assert.equal(snapshot.adminEmail, 'vault.owner@example.com');
    assert.equal(snapshot.applications.length, 1);
    assert.equal(snapshot.encrypted_packages.length, 1);
    assert.ok(snapshot.packageChunks.length >= 2); // package + backup chunks
    assert.equal(snapshot.masterKeyWraps.length, 1);
    assert.equal(JSON.stringify(snapshot).includes(keyRes.plaintextKey), false);

    // Hydrate into a brand-new empty container directory with a different initial random master.key
    const dstStore = new VaultStore(targetDir);
    dstStore.claimFirstRunPasscode(wrapSecret, 'vault.owner@example.com');

    const srcFp = srcStore.getActiveMasterKey()?.fingerprint;
    assert.notEqual(dstStore.getActiveMasterKey()?.fingerprint, srcFp);

    const hydrateRes = dstStore.hydrateFromCloudSnapshot(snapshot, wrapSecret);
    assert.equal(hydrateRes.restoredMasterKey, true);
    assert.equal(hydrateRes.restoredApps, 1);
    assert.equal(hydrateRes.restoredPackages, 1);
    assert.equal(hydrateRes.restoredKeys, 1);
    assert.equal(hydrateRes.restoredSessions, 1);
    assert.equal(dstStore.getActiveMasterKey()?.fingerprint, srcFp);

    // Integrity check, master decryption, and launcher unlock all succeed on fresh container
    const verify = dstStore.verifyApplicationIntegrity(appRes.application.appId);
    assert.equal(verify.valid, true);
    assert.equal(verify.tampered, false);

    const decrypted = dstStore.masterDecryptApplication(appRes.application.appId);
    assert.equal(decrypted.bundle.entryHtml, originalHtml);

    const dstPkg = dstStore.getApplicationPackagePayload(appRes.application.appId);
    const dstUnlock = dstStore.authorizeLauncherUnlock({
      appId: appRes.application.appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: dstPkg.packageMeta.cipherSha256,
      clientFingerprint: 'DstDevice',
      deviceId: 'dev_cloud_02',
      deviceLabel: 'Pixel Android',
    });
    assert.equal(dstUnlock.authorized, true);
    assert.equal(dstUnlock.boundDevicesCount, 2);
    assert.equal(dstUnlock.bundle?.entryHtml, originalHtml);

    const dstLauncher = generateProtectedLauncherHtml({
      application: dstPkg.application,
      packageMeta: dstPkg.packageMeta,
      layer5Payload: dstPkg.layer5Payload,
      keyEnvelopes: dstStore.getLauncherKeyEnvelopes(appRes.application.appId),
      serverBaseUrl: 'https://ais-pre-example.run.app',
    });
    assert.ok(dstLauncher.includes('FreakyRoshh Encryption'));
  } finally {
    if (prevMasterPasscode === undefined) delete process.env.MASTER_PASSCODE;
    else process.env.MASTER_PASSCODE = prevMasterPasscode;
    fs.rmSync(sourceDir, { recursive: true, force: true });
    fs.rmSync(targetDir, { recursive: true, force: true });
  }
});

test('Per-device first-use countdown timer: delayed first open gets full duration, devices have independent clocks, fixed_window still supported', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'triple-vault-first-use-'));
  try {
    const store = new VaultStore(tmpDir);
    const appRes = await store.uploadAndEncryptApplication({
      filename: 'timer.html',
      displayName: 'Timer Test App',
      rawBuffer: Buffer.from('<!doctype html><html><body><h1>Timer OK</h1></body></html>', 'utf8'),
    });
    const appId = appRes.application.appId;
    const pkg = store.getApplicationPackagePayload(appId);

    const T0 = Date.UTC(2026, 11, 2, 10, 0, 0);
    const TEN_MIN = 10 * 60_000;

    // Generate 10-minute key at T0 (timingMode defaults to on_first_use)
    const keyRes = store.generateKeyForApplication(
      {
        appId,
        label: '10m On-First-Use Key',
        durationMinutes: 10,
        usagePolicy: 'multi_use',
        maxUsers: 5,
        maxUsesPerDevice: 0,
      },
      T0
    );
    assert.equal(keyRes.keyRecord.timingMode, 'on_first_use');
    assert.equal(keyRes.keyRecord.durationMs, TEN_MIN);

    // Key has NOT been used at T0 + 5m: its public metadata remains active (not expired)
    const beforeUse = store.getKeysPublic(appId).find((k) => k.keyId === keyRes.keyRecord.keyId);
    assert.equal(beforeUse?.status, 'active');

    // 1) Device A opens the key 5 minutes AFTER generation (T0 + 5m) -> runs full 10 minutes until T0 + 15m
    const unlockA = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceA-Browser',
      deviceId: 'dev_timer_a',
      deviceLabel: 'Pixel 8 · Device A',
      nowMs: T0 + 5 * 60_000,
    });
    assert.equal(unlockA.authorized, true);
    assert.equal(Date.parse(unlockA.expiresAt!), T0 + 15 * 60_000);

    // At T0 + 14m59s Device A is STILL valid (would have failed under old generation-time clock at T0 + 10m!)
    const statusAValid = store.checkSessionStatus(
      unlockA.sessionId!,
      unlockA.grantToken!,
      T0 + 14 * 60_000 + 59_000
    );
    assert.equal(statusAValid.active, true);

    const reloginAValid = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceA-Browser',
      deviceId: 'dev_timer_a',
      deviceLabel: 'Pixel 8 · Device A',
      nowMs: T0 + 14 * 60_000 + 59_000,
    });
    assert.equal(reloginAValid.authorized, true);
    assert.equal(Date.parse(reloginAValid.expiresAt!), T0 + 15 * 60_000);

    // 2) Device B opens the key at T0 + 8m -> gets its OWN independent 10m timer until T0 + 18m
    const unlockB = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceB-Browser',
      deviceId: 'dev_timer_b',
      deviceLabel: 'iPhone 15 · Device B',
      nowMs: T0 + 8 * 60_000,
    });
    assert.equal(unlockB.authorized, true);
    assert.equal(Date.parse(unlockB.expiresAt!), T0 + 18 * 60_000);

    // At T0 + 15m, Device A expires cleanly...
    const statusAExpired = store.checkSessionStatus(
      unlockA.sessionId!,
      unlockA.grantToken!,
      T0 + 15 * 60_000
    );
    assert.equal(statusAExpired.active, false);
    assert.equal(statusAExpired.errorType, 'expired');

    const unlockAAfterExp = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceA-Browser',
      deviceId: 'dev_timer_a',
      deviceLabel: 'Pixel 8 · Device A',
      nowMs: T0 + 15 * 60_000 + 1_000,
    });
    assert.equal(unlockAAfterExp.authorized, false);
    assert.equal(unlockAAfterExp.errorType, 'expired');

    // ...while at T0 + 16m Device B is STILL allowed and active!
    const statusBActive = store.checkSessionStatus(
      unlockB.sessionId!,
      unlockB.grantToken!,
      T0 + 16 * 60_000
    );
    assert.equal(statusBActive.active, true);

    const reloginBActive = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceB-Browser',
      deviceId: 'dev_timer_b',
      deviceLabel: 'iPhone 15 · Device B',
      nowMs: T0 + 16 * 60_000,
    });
    assert.equal(reloginBActive.authorized, true);
    assert.equal(Date.parse(reloginBActive.expiresAt!), T0 + 18 * 60_000);

    // And at T0 + 18m Device B expires
    const unlockBAfterExp = store.authorizeLauncherUnlock({
      appId,
      accessKey: keyRes.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'DeviceB-Browser',
      deviceId: 'dev_timer_b',
      deviceLabel: 'iPhone 15 · Device B',
      nowMs: T0 + 18 * 60_000,
    });
    assert.equal(unlockBAfterExp.authorized, false);
    assert.equal(unlockBAfterExp.errorType, 'expired');

    // 3) Explicit fixed window preserves timingMode: 'fixed_window'
    const fixedKey = store.generateKeyForApplication(
      {
        appId,
        label: 'Fixed Window Key',
        activatesAt: formatIstIso(T0 + 1_000),
        expiresAt: formatIstIso(T0 + 300_000),
        usagePolicy: 'multi_use',
        maxUsers: 5,
      },
      T0
    );
    assert.equal(fixedKey.keyRecord.timingMode, 'fixed_window');
    const fixedDeviceUnlock = store.authorizeLauncherUnlock({
      appId,
      accessKey: fixedKey.plaintextKey,
      payloadSha256: pkg.packageMeta.cipherSha256,
      clientFingerprint: 'FixedDev',
      deviceId: 'dev_fixed_1',
      nowMs: T0 + 120_000,
    });
    assert.equal(fixedDeviceUnlock.authorized, true);
    assert.equal(Date.parse(fixedDeviceUnlock.expiresAt!), T0 + 300_000);

    // 4) OfflineKeyEnvelope carries mod: 'on_first_use' and dur: 600_000, and launcher HTML script parses cleanly
    const webCtx: Record<string, unknown> = {
      atob: (s: string) => Buffer.from(s, 'base64').toString('binary'),
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Uint32Array,
      Array,
      Map,
      JSON,
      Math,
      String,
      Error,
      parseInt,
      crypto: crypto.webcrypto,
    };
    vm.runInNewContext(BROWSER_CRYPTO_RUNTIME_JS, webCtx);
    const tvCrypto = webCtx.__TVCrypto as {
      unlockOfflineEnvelopes: (
        accessKey: string,
        envelopes: unknown[],
        appId: string,
        payload: string,
        aadMeta: unknown
      ) => Promise<{
        matched: boolean;
        grant?: { id: string; mod?: string; dur?: number; exp: number };
      }>;
    };
    const envHit = await tvCrypto.unlockOfflineEnvelopes(
      keyRes.plaintextKey,
      [keyRes.keyRecord.offlineEnvelope],
      appId,
      pkg.layer5Payload,
      pkg.packageMeta.aadMeta
    );
    assert.equal(envHit.matched, true);
    assert.equal(envHit.grant?.mod, 'on_first_use');
    assert.equal(envHit.grant?.dur, TEN_MIN);

    const launcherHtml = generateProtectedLauncherHtml({
      application: pkg.application,
      packageMeta: pkg.packageMeta,
      layer5Payload: pkg.layer5Payload,
      keyEnvelopes: store.getLauncherKeyEnvelopes(appId),
      serverBaseUrl: 'http://localhost:3000',
      firebaseConfig: { projectId: 'demo-proj', apiKey: 'demo-key', databaseId: 'demo-db' },
    });
    assert.ok(launcherHtml.includes('firstUnlockedAtMs'));
    assert.ok(launcherHtml.includes('deviceExpiresAtMs'));
    const launcherScriptMatch = launcherHtml.match(/<script>\s*([\s\S]*?)\s*<\/script>/);
    assert.ok(launcherScriptMatch?.[1]);
    new vm.Script(launcherScriptMatch[1]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});






