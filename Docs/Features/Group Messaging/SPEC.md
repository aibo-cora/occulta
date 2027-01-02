# Group Messaging — Specification

**Status:** Implemented — v1.9.0  
**Target release:** v1.9.0  
**Related:** `Docs/Features/Bundle/SPEC.md`, `Docs/Features/Crypto/bundle.md`  
**Findings:** `Docs/Features/Group Messaging/FINDINGS.md`

---

## Overview

Send one encrypted bundle to multiple contacts. A random session key encrypts a single shared ciphertext; the session key is then wrapped once per recipient using their stored ECDH + ML-KEM material. Delivered out-of-band (SMS, WhatsApp, Signal, email, etc.).

No message persistence in this release. Groups are a local construct — a named list of contacts used to build the recipient set at send time.

---

## Wire Format — OccultaBundle Changes

### New Mode case

```swift
case group
```

One case only. No PQ variant — PQ is applied silently when ML-KEM material is on file for the contact, classical otherwise. Old builds decode `.group` as `.unsupported` → `BundleError.unsupportedMode` → "requires a newer version of Occulta."

### OccultaBundle (top level)

```
OccultaBundle
├── version                     // unchanged
├── secrecy
│   ├── mode = .group           // NEW — signals group bundle; per-recipient path in Recipient.secrecyContext
│   ├── ephemeralPublicKey      // Data() — empty; per-recipient ephemeral lives in Recipient
│   └── prekeyID               // nil
├── ciphertext                  // AES-GCM(SealedPayload, sessionKey)
├── fingerprintNonce            // unchanged — sender routing
├── senderFingerprint           // unchanged — sender routing
└── group: GroupEnvelope?       // NEW — nil for all existing single-recipient bundles
```

### GroupEnvelope

```
GroupEnvelope
├── version: UInt8              // envelope format version; 1 = trial-decryption slot-finding
├── blind: Data                 // HMAC-SHA256(key: groupID.rawBytes, msg: blindNonce) — fresh per bundle
├── blindNonce: Data            // 16 random bytes
└── recipients: [Recipient]     // one entry per member in the active layer at send time
```

`blind` replaces the former cleartext `id: UUID`. The stable `groupID` lives only inside the AES-GCM-encrypted `SealedPayload.groupID`. A passive observer cannot correlate bundles with a SwiftData `Group` record or across transports without the local DB key.

### Recipient

```
Recipient
├── secrecyContext: SecrecyContext   // per-recipient key-exchange fields
│   ├── mode                   // .forwardSecret (prekey path) or .longTermFallback (exhausted)
│   ├── ephemeralPublicKey     // sender's ephemeral P-256 public key for this recipient
│   └── prekeyID              // UUID of consumed prekey, or nil on longTermFallback path
└── wrappedPayload: Data        // AES-GCM(RecipientPayload, wrappingKey, AAD: blind)
```

No cleartext identity hint. The receiver finds their slot by trial-decryption — an observer with a target's public key cannot confirm membership without deriving a valid wrapping key.

```
RecipientPayload
├── sessionKey: Data            // 32 bytes — decrypts the shared ciphertext
├── prekeyBatch: PrekeySyncBatch?  // sender's fresh prekeys for this recipient, or nil
├── bodyDigest: Data?           // SHA-256(ciphertext); v2.0.0+, nil from older senders (Bug 165)
└── slotProof: Data?            // v2.0.1+: HMAC(routing key, routingTag || senderPublicKey), or random (Bug 196)
```

Each `Recipient` also carries `routingTag: Data?` in the clear (v2.0.1+): HMAC(routing key, file nonce) for a slot sealed
to a pairing that holds a routing key, random bytes of the same size otherwise. The receiver computes one tag per contact it holds a
routing key for and matches it against the slots, which replaces trial decryption for those contacts; the routing key is also mixed into
the slot's key. A pair-key pairing (made at an in-person exchange where both phones sent pair keys) also seals its long-term slot
from a pair-key ECDH and signs its forward-secret slot with a pair signing key, in place of the identity key. When every slot has
a routing key the header's `senderFingerprint` and `SealedPayload.senderProof` are random; a group with one member whose pairing
has none keeps them (decided for 2.0.1). See
`Secure Mode/bugs.md` Bug 196 and `Occulta/Features/Forward+Secrecy/FORWARD_SECRECY_GUIDE.md`.

> **No quantum material in Recipient.** The ML-KEM shared secret is established during proximity key exchange and stored on the contact record. The sender retrieves it at wrap time — nothing extra travels on the wire.

> **`Recipient.secrecyContext.mode`** signals the key-derivation path for unwrapping. The receiver reads this per-recipient, not the outer `bundle.secrecy.mode`. This reuses the existing `SecrecyContext` type — no new fields required.

### SealedPayload

Unchanged structurally. For group bundles, `SealedPayload.prekeyBatch` is always `nil` — prekey replenishment moves to `RecipientPayload` inside each `Recipient.wrappedPayload`.

**Prekey replenishment in group bundles is per-recipient.** Each recipient's `wrappedPayload` carries both the session key and their own prekey batch (when the sender's stock for that contact is below the replenishment threshold or the long-term fallback path is used). The shared `SealedPayload` carries no prekey data. Only the intended recipient can derive the wrapping key, so the prekey batch is as isolated as it was in the single-recipient path.

### Additional Authenticated Data

**Outer ciphertext AAD:**
```
"v4".utf8 || JSON(.sortedKeys, SecrecyContext{mode:.group, ephemeralPublicKey:Data(), prekeyID:nil}) || blind
```
Binds the shared ciphertext to this specific bundle's blind. Cross-group replay requires producing the same `blind`, which requires knowing `groupID` — held only inside the encrypted payload.

**Per-recipient `wrappedPayload` AAD:**
```
blind
```
Binds the wrapped session key to this bundle's blind. A compromised wrapping key cannot be used to substitute a session key from a different bundle — `blind` differs per send.

---

## Crypto Flows

### Encrypt

1. Generate random 256-bit `sessionKey`
2. Generate `blindNonce` (16 random bytes); compute `blind = HMAC-SHA256(key: groupID.rawBytes, msg: blindNonce)`
3. Encode `SealedPayload` (message + groupID inside; `prekeyBatch = nil`)
4. `AES.GCM.seal(payload, using: sessionKey, authenticating: outerAAD)` → `ciphertext`
5. For each member in the active layer:
   - If prekey available:
     - Generate ephemeral P-256 keypair
     - Derive `wrappingKey` via ECDH + ML-KEM using contact prekey (prekey consumed)
     - Set `secrecyContext.mode = .forwardSecret`
   - If no prekey available:
     - Derive `wrappingKey` via long-term identity ECDH + ML-KEM
     - Set `secrecyContext.mode = .longTermFallback`, `ephemeralPublicKey = Data()`, `prekeyID = nil`
   - Build `RecipientPayload(sessionKey: sessionKey, prekeyBatch: batchIfNeeded(for: contact), bodyDigest: SHA-256(ciphertext))`
   - `AES.GCM.seal(RecipientPayload, using: wrappingKey, authenticating: blind)` → `wrappedPayload`
   - Assemble `Recipient(secrecyContext, wrappedPayload)`
6. Assemble `GroupEnvelope(version: 1, blind, blindNonce, recipients)`, attach to bundle, serialize

`batchIfNeeded(for:)` follows the same logic as single-recipient sends: include the batch pending for this contact, if any. One is made when the contact turns out to be out of our keys, or holding 5 or fewer (prekey continuity §3.3), and rides every message until they use a key from it.

### Decrypt

1. Decode bundle — `group != nil` → take group path; check `GroupEnvelope.version == 1`, else reject
2. For a sender whose pairing holds a routing key, the slot carrying `routingTag == HMAC(routingKey, fingerprintNonce)` is ours; open only it, with the routing key mixed into its key (Bug 196). Otherwise, for each `Recipient` entry (trial-decryption):
   - Read `secrecyContext.mode` and derive candidate `wrappingKey` (`.forwardSecret` or `.longTermFallback` path)
   - Attempt `AES.GCM.open(wrappedPayload, authenticating: blind)` — first success is our slot
3. If no slot opened → throw `GroupDecryptError.recipientSlotNotFound`
4. Decode `RecipientPayload` from the opened bytes. If `bodyDigest` is present and isn't `SHA-256(ciphertext)` → throw `GroupDecryptError.bodyDigestMismatch`, before the slot's prekey is consumed. If it's absent and the sender is recorded at `.bodyDigestCapable` → throw `GroupDecryptError.missingBodyDigest`
5. If `RecipientPayload.prekeyBatch != nil` → store batch for the sender
6. Decrypt `ciphertext` authenticating `outerAAD` using `RecipientPayload.sessionKey` → `SealedPayload`
7. Read `SealedPayload.groupID` — if nil, throw `GroupDecryptError.missingGroupID`
8. For a slot found by routing tag, verify `RecipientPayload.slotProof` against the routing key, the tag and the sender's key; `SealedPayload.senderProof` is random filler there. Otherwise verify `SealedPayload.senderProof == HMAC-SHA256(key: sessionKey, msg: senderPublicKey)`. This only says the body was sealed by someone holding the session key, which every recipient does; step 4's `bodyDigest` is what ties the body to the sender. A body carrying an identity challenge without one, or claiming app version 2.0.0 or later without one, is refused whatever the sender's tier

---

## Version Gating

A contact can be added to a group only if their `maxBundleVersion` reflects an app version ≥ 1.9.0.

**Implementation:** Add a new `Version` case (e.g. `.groupCapable`) with `minimumAppVersion = "1.9.0"`. No new field on `Contact.Profile` — `maxBundleVersion` already stores the encrypted capability byte and is updated on every received bundle via `Version.max(forAppVersion:)`. Group eligibility evaluates:

```swift
resolveTargetVersion(for: contact) >= .groupCapable
```

> A contact who has never sent a bundle has `maxBundleVersion == nil` and cannot be added. Version is proven by receipt, not self-reported. No `Contact.Profile` schema change; no SwiftData migration required.

**Runtime gate:** old builds receiving a group bundle decode `mode` as `.unsupported` → `BundleError.unsupportedMode` → "requires a newer version of Occulta."

---

## SwiftData — Group Entity

```swift
@Model Group
├── encryptedID: Data?           // UUID, encrypted — prevents correlation with wire bundle
├── encryptedName: Data?         // display name, readable at any depth (same local DB key)
├── realMemberSlots: [Data]      // always 32 entries — real layer members + random filler
├── duressMemberSlots: [Data]    // always 32 entries — duress layer members + random filler
└── encryptedCreatedAt: Data?    // second-precision TimeInterval — milliseconds truncated
```

All fields encrypted under the local DB key. SwiftData's `persistentModelID` is the only plaintext identifier and reveals nothing about the group.

### Two-array member model

Group membership uses two independent fixed-capacity arrays — one per layer — mirroring the `sealedNormalVerifiers` / `sealedDuressVerifiers` pattern in `AppLayerConfig`.

Each array always contains exactly 32 entries. Real member slots hold `AES-GCM(padded contactIdentifier)` — identifiers are zero-padded to 128 bytes before encryption, producing a fixed 156-byte ciphertext (12-byte nonce + 128-byte data + 16-byte tag). Unused slots hold 156 cryptographically random bytes, indistinguishable from real entries in size and appearance.

**Hard cap: 32 members per layer.** This is sufficient for personal, family, and small-team use cases within Occulta's threat model (proximity-exchanged contacts, out-of-band delivery). The fixed capacity directly determines the forensic footprint per group (2 × 32 × 156 bytes ≈ 10 KB). The coincidence with `AppLayerConfig.maxDepthCount` is incidental.

**Write behaviour:** on every add or remove, both arrays are fully recomputed with fresh nonces. A database diff between any two snapshots shows all 64 entries changed — no slot position, no modified entry, no touched array is identifiable.

**Routing:** `currentDepth == 0` → read/write `realMemberSlots`. `currentDepth > 0` → read/write `duressMemberSlots`. The coercer operates entirely within their own independent array and learns nothing about the real layer.

**Group names** are decryptable at any depth — the local DB key is shared across layers, same as contact names. This is accepted and consistent with existing behaviour.

**Deletion:** hard delete only. No `deletionToken`, no tombstone.

---

## Secure Mode — Depth Routing

Only contacts are filtered by depth via `visibleThroughDepth`. Groups are not filtered — depth selects which member array is active. All group names are visible at all depths.

- **View time** — decrypt the active layer's member slots, skip filler (failed decrypts), display real entries only.
- **Send time** — build `Recipient` slots from the active layer's member slots only.

The duress layer starts as pure filler. Having zero members in the duress layer — or no groups at all at depth > 0 — is indistinguishable from a user who does not use groups at that depth. No UX obligation to populate the duress layer. Duress group setup is the user's responsibility, consistent with the existing secure mode model for contacts and vault entries.

> **UI must surface the active-layer recipient count before the user sends.** No silent omissions.

---

## UI Notes

- **Compose style:** Both Quick and Thread modes are supported. `ComposeToggleV3` is shown in group detail, identical to the contact detail compose experience.
- **Member picker — two sections:**
  - **Can receive group messages** — contacts with `encryptedAppVersion >= "1.9.0"`, tappable to add.
  - **Cannot receive group messages** — all others, non-interactive. Section header copy:
    - `encryptedAppVersion == nil`: "Version unknown — ask them to send you a message"
    - `encryptedAppVersion < "1.9.0"`: "Ask them to update Occulta"
    - If both sub-cases are present, use the broader label: "These contacts need a newer version of Occulta or haven't messaged you yet."
- **Send screen:** displays active-layer recipient count explicitly before the user shares the bundle.

---

## Forensic Trace Properties

- N group records visible in SwiftData store — same accepted tradeoff as contacts (count without content)
- No plaintext fields on any group record
- Two fixed-size arrays (32 × 64 bytes each) per group — member count in either layer is not derivable without the local DB key; real and duress arrays are forensically identical in size and structure
- Full recompute with fresh nonces on every write — no diff attack can identify which slot changed or which layer was modified
- A coercer at depth > 0 operates on `duressMemberSlots` only — no cross-array probe vector; filling 32 duress slots reveals only that the cap is 32, not how many real slots are occupied
- Group UUID stored encrypted — cannot be correlated with a cleartext `GroupEnvelope.id` in an intercepted bundle without the local DB key
- `encryptedCreatedAt` stored at second precision — millisecond correlation attacks not possible
- Hard deletion — no soft-delete residue
- **SQLite WAL:** prior array states persist in the WAL until the next checkpoint; all values are encrypted blobs. Pre-existing condition for all contact and config data — accepted. WAL checkpoint on app launch limits accumulation.
- **Bundle leaks recipient slot count (N)** to anyone holding the bundle — accepted, inherent to one-bundle design. Bundle size also independently indicates N (fixed per-recipient struct size) — same accepted tradeoff.
- **`blind` is per-bundle and unlinkable without `groupID`** — an interceptor cannot cluster bundles by group without knowing `groupID`, which is stored only inside the AES-GCM-encrypted `SealedPayload`. Bundles for the same group produce distinct `blind` values across sends (fresh `blindNonce` each time).

---

## Known Limitations (v1.9.0)

- **No delivery confirmation.** The sender cannot know if any recipient imported and decrypted the bundle. Recipients on older builds receive the bundle but see "requires a newer version" — the sender is not informed.
- **Duress layer group setup requires user initiative.** No in-app prompting or setup flow. Future work: secure mode setup wizard.
- **A member whose key was revoked stays in the group with no warning, and the next send to the group fails** (found 2026-11-14, fixed in code the same day, device check pending: the group screens show a notice and a chip, and a send leaves them out only when the screen named them). `Docs/Bugs/v2.1.0/Revoked-Contact-Stays-In-Group-With-No-Warning-And-Group-Send-Fails-Opaquely.md`.
- **A member could rewrite the body behind another member's slot** (found 2026-10-12, `Secure Mode/bugs.md` Bug 165). Step 8's `senderProof` is computable by every recipient, and no slot committed to the ciphertext. Fixed for v2.0.0 by `RecipientPayload.bodyDigest` (steps 4 and 8). Bundles from senders before v2.0.0 carry no digest and stay open to it until they update, and receivers before v2.0.0 ignore it.

---

## Unified Bundle Format — Implemented (v1.9.0)

For contacts running app version ≥ 1.9.0, `encryptBundle` routes all sends — basket messages, shard operations, custody manifests, and expected-shard notifications — through `seal(message:groupID:recipients:)` with a single-entry `GroupEnvelope`. The `groupID` is ephemeral (generated per bundle via `UUID()`, not stored in the `Group` SwiftData entity).

**Shard forward-secrecy preference:** shard operations are sent on the FS path when a prekey is available. If no prekey is on file, shard operations are silently dropped and the basket is sent on `longTermFallback` — message delivery is never blocked by prekey exhaustion. The next bundle that has a prekey available will carry the deferred shard content. ML-KEM remains required for shard ops regardless of path.

**Shard-only sends (basket == nil):** `SealedPayload.message` is set to `Data()` (empty) as a sentinel. The receiver detects the empty message and returns nil after handling the shard ops, rather than attempting basket decode.

**Receive path:** `buildOwnedBasket` group branch handles identity challenges, shard/custody ops, and the empty-message sentinel. `openGroup` is the single decrypt entry point for all 1.9.0+ inbound bundles.

**Backward compat:** `decryptSealed` is retained for bundles from contacts on < 1.9.0 (including shard/custody bundles from old senders and all identity challenge bundles, which deliberately use v3fs). Identity challenge sends use v3fs/longTermFallback regardless of recipient version — the protocol requires the key path never to fail from prekey exhaustion.

### What this unlocks (future work)

**Group identity challenges.** Possible once `openGroup` absorbs `SealedPayload.identityChallenge` handling currently in `decryptSealed`.

**Per-recipient shard distribution.** Possible once `RecipientPayload` is extended with `shardPayload: Data?` and `openGroup` handles shard routing.

```
RecipientPayload
├── sessionKey: Data
├── prekeyBatch: PrekeySyncBatch?
└── shardPayload: Data?              // FUTURE — per-recipient shard bytes
```

---

## Out of Scope (v1.9.0)

- Message persistence / conversation threading — exploratory design in `Docs/Features/Group Conversations/FINDINGS.md`
- Group admin roles
- Member notifications ("you were added to a group")
- Key ratcheting on member removal — not needed; each bundle uses a fresh random session key
- Proactive prekey replenishment warnings
- Duress group setup guidance
- Group identity challenges (requires `openGroup` to absorb identity-challenge routing from `decryptSealed`)
- Per-recipient shard distribution via `RecipientPayload.shardPayload`
