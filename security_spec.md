# TRIPLE VAULT Firestore Security Specification (Phase 0)

## Data Invariants
1. Every document ID (`appId`, `packageId`, `keyId`, `sessionId`, `grantId`, `masterKeyId`, `logId`, `opId`) must satisfy `^[a-zA-Z0-9_\-]+$` with length `1..128` (`bindingId` for `keyId__deviceId` allows `1..260`).
2. Admin vault collections (`/applications`, `/encrypted_packages`, `/encrypted_package_chunks`, `/vault_master_wraps`, `/application_keys`, `/authorized_sessions`, `/access_grants`, `/master_key_metadata`, `/security_audit_logs`, `/encryption_operations`) require verified Firebase authentication (`request.auth != null && request.auth.token.email_verified == true`) and `ownerUid == request.auth.uid` (or bootstrapped admin `spotifypremium69rosh2@gmail.com`). Never grant unauthenticated `get` or `list` access on these collections.
3. `/key_status/{keyId}` stores **zero secrets and zero PII**. Single-document `get` requires a valid, unguessable `keyId`; `list` is strictly locked to the signed-in owner (`existing().ownerUid == request.auth.uid`).
4. `/key_status/{keyId}` terminal statuses (`revoked`, `exhausted`, `expired`) are locked against non-owner modification. Non-owner launcher updates may ONLY increment `usageCount` by exactly `1` while `existing().status == 'active'` (or `scheduled` after `activatesAtMs`) and either `existing().timingMode == 'on_first_use'` or `request.time.toMillis() < existing().expiresAtMs`, keeping `timingMode` and `durationMs` immutable, and MUST atomically:
   - Either bind a NEW device in `/key_devices/{keyId}__{lastDeviceId}` (`usageCount == 1`) when `existing().boundDevicesCount < existing().maxUsers`, incrementing `boundDevicesCount` by `1`. For `on_first_use` keys, `key_devices.create` MUST set `firstUnlockedAtMs` near `request.time.toMillis()` and `expiresAtMs == firstUnlockedAtMs + durationMs`.
   - Or increment an ALREADY-BOUND device in `/key_devices/{keyId}__{lastDeviceId}` by `1` while keeping `boundDevicesCount` and `expiresAtMs` unchanged, provided `request.time.toMillis() < existingBinding.expiresAtMs` (when set) and `existing().maxUsesPerDevice == 0` (unlimited) or `existingBinding.usageCount < existing().maxUsesPerDevice`.
5. `/key_devices/{bindingId}` allows single-doc `get` by `keyId__deviceId` so launchers can verify whether a device is already bound, how many times it has used the key, and its per-device `expiresAtMs` deadline. Unauthenticated create/update is permitted ONLY atomically alongside `/key_status/{keyId}` and ONLY when `deviceId` is absent from `/revoked_devices/{appId}__{deviceId}`.
6. `/key_unlocks/{unlockId}` allows unauthenticated creation ONLY in the same atomic `:commit` batch as a valid `key_status/{keyId}` `usageCount + 1` increment (enforced via `getAfter`), matching `key_devices.expiresAtMs` for `on_first_use` keys, and only if `deviceId` is absent from `/revoked_devices/{appId}__{deviceId}`. Only the owner/admin may `list`, `update`, or `delete` unlock records.
7. `/revoked_devices/{banId}` allows single-doc `get` by `appId__deviceId` for pre-unlock and active-session enforcement, while `list`, `create`, `update`, and `delete` are strictly owner/admin only.
8. `/key_envelopes/{lookupId}` stores only PBKDF2-HMAC-SHA256 + AES-256-GCM encrypted grant envelopes indexed by a one-way SHA-256 `lookupId` derived from `appId + plaintextKey`. Single-doc `get` requires a valid `lookupId`, while `list`, `create`, `update`, and `delete` are strictly verified owner/admin only.
9. `/encrypted_package_chunks/{chunkId}` stores strictly Layer-5 encrypted ciphertext chunks (`<= 600000` chars per doc) tied to `packageId` and `appId`, readable and writable ONLY by verified owner/admin. `/vault_master_wraps/{wrapId}` stores strictly scrypt+AES-256-GCM passcode-wrapped Master KEK blobs (never plaintext key material), readable and writable ONLY by verified owner/admin.

## The "Dirty Dozen" Rejected Payloads
1. Unauthenticated `create` or `get` on `/encrypted_package_chunks/{chunkId}`, `/vault_master_wraps/{wrapId}`, or `/key_status/{keyId}` create -> `PERMISSION_DENIED`.
2. Spoofed `ownerUid` on `/key_status/{keyId}` or `/vault_master_wraps/{wrapId}` create (`ownerUid != request.auth.uid`) -> `PERMISSION_DENIED`.
3. Shadow field injection (`{ ..., isAdmin: true }`) on `/key_status/{keyId}`, `/key_devices/{bindingId}`, or `/encrypted_package_chunks/{chunkId}` -> `PERMISSION_DENIED`.
4. Unauthenticated `list` query on `/key_status`, `/key_devices`, `/encrypted_package_chunks`, or `/vault_master_wraps` -> `PERMISSION_DENIED`.
5. Path poisoning ID (`key_abc$evil` or >128 chars) on `/key_status/{keyId}` -> `PERMISSION_DENIED`.
6. Modifying immutable `expiresAtMs`, `timingMode`, `durationMs`, `maxUsers`, `maxUsesPerDevice`, or `maxSessions` during non-owner `/key_status` update -> `PERMISSION_DENIED`.
7. Client-forged `updatedAt` timestamp (not equal to `request.time`) -> `PERMISSION_DENIED`.
8. Un-revoking a revoked key (`existing().status == 'revoked'` -> `status: 'active'`) by non-owner -> `PERMISSION_DENIED`.
9. Binding an `(N+1)`th new device when `boundDevicesCount >= maxUsers` -> `PERMISSION_DENIED`.
10. Exceeding `maxUsesPerDevice` or unlocking an expired device binding (`request.time.toMillis() >= existingBinding.expiresAtMs`) -> `PERMISSION_DENIED`.
11. Unverified email admin token (`email_verified == false`) attempting write -> `PERMISSION_DENIED`.
12. Deleting `/key_status/{keyId}` or `/encrypted_package_chunks/{chunkId}` by non-owner non-admin user -> `PERMISSION_DENIED`.
