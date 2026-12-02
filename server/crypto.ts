import crypto from 'node:crypto';

export class TamperError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TamperError';
  }
}

export const TAMPER_EXACT_MESSAGE = [
  'credits tampered. send your dad @modxroshh to crack this.',
  'gareeb madarchod hack buy karle profit hoga.',
  '',
  'tmkc bhenchod maa chod di naa.',
].join('\n');

export const TELEGRAM_HANDLE = '@modxroshh';
export const TELEGRAM_URL = 'https://t.me/+pLj2x84Tv5RkMWZl';
export const KEY_NOT_FOUND_MESSAGE = 'Key not found in database. Please buy from @modxroshh Telegram.';
export const KEY_EXPIRED_MESSAGE = 'Your time key is over, please buy more time from @modxroshh Telegram.';

// Build a deterministic, bijective 256-entry single-codepoint emoji table.
// Every codepoint is a standalone Unicode symbol/emoji (no ZWJ, no FE0F, no skin tones),
// ensuring lossless binary-safe 1-byte <-> 1-codepoint round-trip mapping.
function buildEmojiAlphabet(): string[] {
  const ranges: Array<[number, number]> = [
    [0x1f300, 0x1f320], // 33 weather & sky
    [0x1f330, 0x1f37c], // 77 plants & food
    [0x1f380, 0x1f393], // 20 celebration
    [0x1f3a0, 0x1f3c4], // 37 arts & sports
    [0x1f3e0, 0x1f3f0], // 17 buildings
    [0x1f400, 0x1f43e], // 63 animals
    [0x1f440, 0x1f440], // 1 eyes
    [0x1f442, 0x1f450], // 15 gestures
  ];
  const emojis: string[] = [];
  for (const [start, end] of ranges) {
    for (let cp = start; cp <= end; cp++) {
      emojis.push(String.fromCodePoint(cp));
      if (emojis.length === 256) return emojis;
    }
  }
  return emojis;
}

export const EMOJI_ALPHABET: readonly string[] = buildEmojiAlphabet();

const EMOJI_REVERSE_MAP: ReadonlyMap<string, number> = new Map(
  EMOJI_ALPHABET.map((emoji, index) => [emoji, index])
);

export function encodeEmoji(data: Buffer): string {
  if (EMOJI_ALPHABET.length !== 256) {
    throw new Error('Emoji alphabet initialization invariant failed');
  }
  let out = '';
  for (let i = 0; i < data.length; i++) {
    out += EMOJI_ALPHABET[data[i]];
  }
  return out;
}

export function decodeEmoji(emojiStr: string): Buffer {
  const symbols = Array.from(emojiStr);
  const bytes = Buffer.allocUnsafe(symbols.length);
  for (let i = 0; i < symbols.length; i++) {
    const byteVal = EMOJI_REVERSE_MAP.get(symbols[i]);
    if (byteVal === undefined) {
      throw new TamperError('Invalid emoji token detected during Layer 2 reversal');
    }
    bytes[i] = byteVal;
  }
  return bytes;
}

function strictBase64Decode(input: string, layerLabel: string): string {
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    throw new TamperError(`Corrupted Base64 encoding detected at ${layerLabel}`);
  }
  const decoded = Buffer.from(trimmed, 'base64');
  // Verify canonical re-encoding matches input to detect bit-level Base64 tampering
  if (decoded.toString('base64') !== trimmed) {
    throw new TamperError(`Non-canonical Base64 padding/bits detected at ${layerLabel}`);
  }
  return decoded.toString('utf8');
}

export function tripleBase64Encode(utf8Input: string): {
  layer3: string;
  layer4: string;
  layer5: string;
} {
  const layer3 = Buffer.from(utf8Input, 'utf8').toString('base64');
  const layer4 = Buffer.from(layer3, 'utf8').toString('base64');
  const layer5 = Buffer.from(layer4, 'utf8').toString('base64');
  return { layer3, layer4, layer5 };
}

export function tripleBase64Decode(layer5Input: string): string {
  const layer4 = strictBase64Decode(layer5Input, 'Layer 5 (Base64 #3)');
  const layer3 = strictBase64Decode(layer4, 'Layer 4 (Base64 #2)');
  const layer2 = strictBase64Decode(layer3, 'Layer 3 (Base64 #1)');
  return layer2;
}

export interface PackageAadMetadata {
  appId: string;
  originalFilename: string;
  encryptionTimestamp: string;
  version: 'TRIPLE-VAULT-1';
}

export function buildCanonicalAad(meta: PackageAadMetadata): Buffer {
  const canonical = JSON.stringify({
    appId: meta.appId,
    originalFilename: meta.originalFilename,
    encryptionTimestamp: meta.encryptionTimestamp,
    version: meta.version,
  });
  return Buffer.from(canonical, 'utf8');
}

export interface WrappedDek {
  wrappedDekBase64: string;
  wrapIvBase64: string;
  wrapAuthTagBase64: string;
}

export interface EncryptedVaultOutput {
  layer5Payload: string;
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
}

const ENVELOPE_MAGIC = Buffer.from('TV1!', 'ascii'); // 4 bytes

export function wrapDekWithMasterKey(dek: Buffer, masterKey: Buffer, appId: string): WrappedDek {
  if (dek.length !== 32) throw new Error('DEK must be 256 bits (32 bytes)');
  if (masterKey.length !== 32) throw new Error('Master key must be 256 bits (32 bytes)');
  const wrapIv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, wrapIv);
  cipher.setAAD(Buffer.from(`DEK-WRAP:${appId}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    wrappedDekBase64: encrypted.toString('base64'),
    wrapIvBase64: wrapIv.toString('base64'),
    wrapAuthTagBase64: tag.toString('base64'),
  };
}

export function unwrapDekWithMasterKey(wrapped: WrappedDek, masterKey: Buffer, appId: string): Buffer {
  if (masterKey.length !== 32) throw new Error('Master key must be 256 bits (32 bytes)');
  try {
    const iv = Buffer.from(wrapped.wrapIvBase64, 'base64');
    const tag = Buffer.from(wrapped.wrapAuthTagBase64, 'base64');
    const enc = Buffer.from(wrapped.wrappedDekBase64, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, iv);
    decipher.setAAD(Buffer.from(`DEK-WRAP:${appId}`, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
  } catch {
    throw new TamperError('Master key DEK unwrap authentication failed');
  }
}

export interface WrappedMasterKey {
  algorithm: 'SCRYPT-AES-256-GCM';
  saltHex: string;
  ivBase64: string;
  authTagBase64: string;
  wrappedMasterBase64: string;
}

export function wrapMasterKeyWithPasscode(masterKey: Buffer, passcode: string): WrappedMasterKey {
  if (masterKey.length !== 32) throw new Error('Master key must be 256 bits (32 bytes)');
  if (!passcode || passcode.length < 4) throw new Error('Valid passcode is required to wrap master key');
  const salt = crypto.randomBytes(16);
  const kek = crypto.scryptSync(passcode, salt, 32);
  try {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
    cipher.setAAD(Buffer.from('TV-MASTER-WRAP:v1', 'utf8'));
    const encrypted = Buffer.concat([cipher.update(masterKey), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      algorithm: 'SCRYPT-AES-256-GCM',
      saltHex: salt.toString('hex'),
      ivBase64: iv.toString('base64'),
      authTagBase64: authTag.toString('base64'),
      wrappedMasterBase64: encrypted.toString('base64'),
    };
  } finally {
    kek.fill(0);
  }
}

export function unwrapMasterKeyWithPasscode(wrapped: WrappedMasterKey, passcode: string): Buffer {
  if (!passcode) throw new TamperError('Master passcode is required to unwrap master key');
  const salt = Buffer.from(wrapped.saltHex, 'hex');
  const kek = crypto.scryptSync(passcode, salt, 32);
  try {
    const iv = Buffer.from(wrapped.ivBase64, 'base64');
    const authTag = Buffer.from(wrapped.authTagBase64, 'base64');
    const encrypted = Buffer.from(wrapped.wrappedMasterBase64, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAAD(Buffer.from('TV-MASTER-WRAP:v1', 'utf8'));
    decipher.setAuthTag(authTag);
    const masterKey = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    if (masterKey.length !== 32) {
      throw new TamperError('Invalid unwrapped master key length');
    }
    return masterKey;
  } catch {
    throw new TamperError('Master key cloud wrap decryption failed');
  } finally {
    kek.fill(0);
  }
}

export interface OfflineKeyEnvelope {
  keyId: string;
  lookupId?: string;
  saltHex: string;
  iterations: number;
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
}

export function computeKeyLookupId(appId: string, plaintextKey: string): string {
  return `env_${sha256Hex(`TV-KEY-LOOKUP:${appId.trim()}:${plaintextKey.trim()}`).slice(0, 32)}`;
}

export function createOfflineKeyEnvelope(params: {
  plaintextKey: string;
  keyId: string;
  appId: string;
  dek: Buffer;
  activatesAtMs: number;
  expiresAtMs: number;
  timingMode?: 'on_first_use' | 'fixed_window';
  durationMs?: number;
  usagePolicy: 'one_time' | 'multi_use';
  maxSessions: number;
  maxUsers?: number;
  maxUsesPerDevice?: number;
  deviceRestriction?: string;
}): OfflineKeyEnvelope {
  if (params.dek.length !== 32) {
    throw new Error('DEK must be 256 bits (32 bytes)');
  }
  const resolvedDurationMs =
    typeof params.durationMs === 'number' && params.durationMs >= 60_000
      ? Math.round(params.durationMs)
      : Math.max(60_000, params.expiresAtMs - params.activatesAtMs);
  const resolvedTimingMode = params.timingMode === 'fixed_window' ? 'fixed_window' : 'on_first_use';
  const iterations = 5000;
  const salt = crypto.randomBytes(16);
  const wrappingKey = crypto.pbkdf2Sync(
    Buffer.from(params.plaintextKey, 'utf8'),
    salt,
    iterations,
    32,
    'sha256'
  );
  try {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, iv);
    cipher.setAAD(Buffer.from(`TV-KEY-ENV:${params.appId}:${params.keyId}`, 'utf8'));
    const grantPayload = JSON.stringify({
      k: params.dek.toString('base64'),
      id: params.keyId,
      app: params.appId,
      act: params.activatesAtMs,
      exp: params.expiresAtMs,
      mod: resolvedTimingMode,
      dur: resolvedDurationMs,
      pol: params.usagePolicy,
      max: params.maxSessions,
      usr: params.maxUsers ?? (params.usagePolicy === 'one_time' ? 1 : 10),
      upd: params.maxUsesPerDevice ?? (params.usagePolicy === 'one_time' ? 1 : 0),
      dev: params.deviceRestriction || '',
    });
    const encrypted = Buffer.concat([cipher.update(grantPayload, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      keyId: params.keyId,
      lookupId: computeKeyLookupId(params.appId, params.plaintextKey),
      saltHex: salt.toString('hex'),
      iterations,
      ivBase64: iv.toString('base64'),
      authTagBase64: authTag.toString('base64'),
      ciphertextBase64: encrypted.toString('base64'),
    };
  } finally {
    wrappingKey.fill(0);
  }
}

export function encryptPackageLayers(
  plaintext: Buffer,
  masterKey: Buffer,
  aadMeta: PackageAadMetadata
): EncryptedVaultOutput {
  const dek = crypto.randomBytes(32); // 256-bit random DEK
  const nonce = crypto.randomBytes(12); // 96-bit fresh nonce
  const aadBuffer = buildCanonicalAad(aadMeta);

  // LAYER 1: AES-256-GCM
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  cipher.setAAD(aadBuffer);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag(); // 128-bit (16-byte) auth tag

  const layer1Binary = Buffer.concat([ENVELOPE_MAGIC, nonce, authTag, ciphertext]);

  // LAYER 2: Reversible Emoji Encoding
  const layer2Emoji = encodeEmoji(layer1Binary);
  const layer2Utf8Bytes = Buffer.byteLength(layer2Emoji, 'utf8');

  // LAYERS 3, 4, 5: Three consecutive Base64 encoding passes
  const { layer3, layer4, layer5 } = tripleBase64Encode(layer2Emoji);

  // Envelope wrap DEK under Master Authority Key
  const wrappedDek = wrapDekWithMasterKey(dek, masterKey, aadMeta.appId);
  dek.fill(0);

  return {
    layer5Payload: layer5,
    wrappedDek,
    aadMeta,
    aadDigest: crypto.createHash('sha256').update(aadBuffer).digest('hex'),
    cipherSha256: crypto.createHash('sha256').update(layer5, 'utf8').digest('hex'),
    metrics: {
      plaintextBytes: plaintext.length,
      layer1Bytes: layer1Binary.length,
      layer2Chars: Array.from(layer2Emoji).length,
      layer2Utf8Bytes,
      layer3Bytes: Buffer.byteLength(layer3, 'utf8'),
      layer4Bytes: Buffer.byteLength(layer4, 'utf8'),
      layer5Bytes: Buffer.byteLength(layer5, 'utf8'),
    },
  };
}

export function decryptPackageLayers(
  layer5Payload: string,
  wrappedDek: WrappedDek,
  masterKey: Buffer,
  aadMeta: PackageAadMetadata
): Buffer {
  // Reverse Layer 5 -> Layer 4 -> Layer 3
  const layer2Emoji = tripleBase64Decode(layer5Payload);

  // Reverse Layer 2: Emoji -> Layer 1 binary envelope
  const layer1Binary = decodeEmoji(layer2Emoji);

  // Validate header + minimum length (4 magic + 12 nonce + 16 tag = 32 bytes)
  if (layer1Binary.length < 32) {
    throw new TamperError('Truncated AES-256-GCM envelope');
  }
  const magic = layer1Binary.subarray(0, 4);
  if (!magic.equals(ENVELOPE_MAGIC)) {
    throw new TamperError('Invalid TRIPLE VAULT envelope magic header');
  }

  const nonce = layer1Binary.subarray(4, 16);
  const authTag = layer1Binary.subarray(16, 32);
  const ciphertext = layer1Binary.subarray(32);

  // Unwrap DEK using Master Key
  const dek = unwrapDekWithMasterKey(wrappedDek, masterKey, aadMeta.appId);

  try {
    const aadBuffer = buildCanonicalAad(aadMeta);
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, nonce);
    decipher.setAAD(aadBuffer);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext;
  } catch {
    throw new TamperError('AES-256-GCM authentication tag or AAD verification failed');
  } finally {
    dek.fill(0);
  }
}

export function generateMasterKeyMaterial(): {
  keyBuffer: Buffer;
  fingerprint: string;
} {
  const keyBuffer = crypto.randomBytes(32);
  const fingerprint = crypto.createHash('sha256').update(keyBuffer).digest('hex').slice(0, 24).toUpperCase();
  return { keyBuffer, fingerprint };
}

export function computeKeyFingerprint(keyBuffer: Buffer): string {
  return crypto.createHash('sha256').update(keyBuffer).digest('hex').slice(0, 24).toUpperCase();
}

const CRYPTO_KEY_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

export function formatKeyDurationTag(durationMinutes: number = 60): string {
  const mins = Math.max(1, Math.round(durationMinutes));
  if (mins % 1440 === 0) {
    return `${mins / 1440}DAYS`;
  }
  if (mins % 60 === 0) {
    return `${mins / 60}HOURS`;
  }
  return `${mins}MINS`;
}

export function generateAccessCredential(durationMinutes: number = 60): {
  plaintextKey: string;
  maskedKey: string;
  verifierHash: string;
} {
  const durationTag = formatKeyDurationTag(durationMinutes);
  let randomSecret = '';
  for (let i = 0; i < 10; i++) {
    randomSecret += CRYPTO_KEY_ALPHABET[crypto.randomInt(0, CRYPTO_KEY_ALPHABET.length)];
  }
  const plaintextKey = `VIP-ROSH-X-${durationTag}-${randomSecret}`;
  const maskedKey = `VIP-ROSH-X-${durationTag}-••••••${randomSecret.slice(-4)}`;
  const verifierHash = hashCredential(plaintextKey);
  return { plaintextKey, maskedKey, verifierHash };
}

export function hashCredential(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyCredentialHash(secret: string, storedVerifier: string): boolean {
  const parts = storedVerifier.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(secret, salt, 32);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}
