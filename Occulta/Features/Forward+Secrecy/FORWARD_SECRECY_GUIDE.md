# Forward Secrecy Guide

Internal engineering reference for one-time prekeys: how they are stored, sent, used and deleted.
Commit this file alongside any PR that touches the forward secrecy implementation.

Describes prekey continuity as shipped (`Docs/Features/Prekey Continuity/DESIGN.md` §8): stages 1 to 4 in 2.0.0, and
since 2.0.1 the first batch the in-person exchange hands over (`bugs.md` Bug 196, §3.2). The design doc holds the
decisions and their reasons; this guide holds how the code works. The flow diagram is `forward_secrecy_flow.md`.

---

## Where the code lives

| Type | File | Job |
|---|---|---|
| `PrekeyRecord` | `PrekeyRecord.swift` | The value: everything about prekeys between us and one contact. Data only. |
| `PrekeyRecordCodec` | `PrekeyRecordCodec.swift` | The fixed 16 KB format, and reading the JSON `ForwardSecrecy` stored before stage 1. Lossless. |
| `PrekeyBookkeeper` | `PrekeyBookkeeper.swift` | The rules: which key to seal to, which batch to accept, what a used key proves, when keys go, the size limits. Pure. |
| `PrekeySecretsManager` | `PrekeySecretsManager.swift` | The Enclave and keychain: generating keys, and the legacy keychain keys. |
| `ContactManager` + `SenderPrekeys` | `Services/Contact+Manager+Prekeys.swift` | The only reader and writer of a record: loads, calls the others, stores, saves, flushes the log. |
| `deriveOutboundKey` / `deriveInboundKey` | `Crypto+Manager+KeyDerivation.swift` | Session keys for both directions and both key kinds. |
| `findAndOpenRecipientSlot` | `Crypto+Manager+GroupDecrypt.swift` | Trial-opens group slots and consumes the prekey that opened one. |
| `PairingOffer.makeOwnPrekeys` + `installPairingPrekeys` | `Features/Pairing/PairingOffer.swift`, `Services/Contact+Manager+Pairing.swift` | The exchange's first batch: made during the exchange, installed at save. |

`Contact.Profile` holds the sealed record and does nothing with it.

---

## The record

One `PrekeyRecord` per contact, sealed in `Contact.Profile.prekeyRecordEncrypted`:

```swift
struct PrekeyRecord {
    var ownBatches: [OwnBatch]          // ours, for the contact to seal to: id, createdAt, retiredAt, isPending,
                                        //   keys (16-byte id, Enclave blob; a public key only for a
                                        //   carried-over key without a blob, derived from the blob otherwise),
                                        //   lastResort (stage 2: kept with its batch, never removed by use)
    var inboundBatches: [InboundBatch]  // theirs, for us to seal to: id, keys (id, public key)
    var inboundLastResort: InboundKey?  // stage 2: their last-resort key, outliving their one-time keys
    var acceptedBatchIDs: [Data]        // IDs of their batches already accepted, the 8 most recent
    var latestInboundGeneratedAt: Date? // the date rule, for their batches that carry no ID
    var legacyKeys: LegacyKeys          // our keychain prekeys from before stage 1: none | inUse | retired(since:)
}
```

- **Fixed size (Bug 161).** The codec writes `[0x02][UInt32 length][binary plist][zeros]`, always 16 KB, so the
  sealed field's length says nothing about either side's activity.
- **Never nil.** Written empty when a contact is created (`save(contact:)`, `createContacts(from:)`), overwritten
  with the sealed empty record when it is deleted, and carried over for every existing row by
  `DatabaseMigration.migratePrekeyRecords`. A NULL would separate contacts who exchanged messages from those who
  didn't, with no key needed.
- **The old field** `forwardSecrecyEncrypted` is nil on every row after the migration and `private`. Only the
  migrations reach it, through `retiredForwardSecrecyEncrypted`.
- **An unreadable record** reads as empty with `legacyKeys = .inUse`. The keys held from that contact are lost
  until their next long-term message brings new ones.

---

## Two directions

- **Their keys** (`inboundBatches`): public keys the contact generated and sent us. We seal to them, oldest first.
- **Our keys** (`ownBatches`): we generated them; the contact seals to them. The private halves are Enclave keys.

---

## Our private keys

**Stage 1 keys are Enclave blobs in the record.** `PrekeySecretsManager.generateEnclaveKeys` creates
`SecureEnclave.P256.KeyAgreement.PrivateKey`s (`privateKeyUsage`, `WhenUnlockedThisDeviceOnly`). CryptoKit makes no
keychain item: the wrapped `dataRepresentation` (143 bytes) in the record is the only copy. Deleting it from the
record deletes the key. The blob is useless off this device's Enclave.

**Legacy keys stay in the keychain.** Prekeys made before stage 1 are keychain Enclave keys tagged
`"prekey.<contactID>.<uuid>"`. The keychain never returns an Enclave key's wrapped blob, so they can't move into
the record. The record doesn't list them; `legacyKeys` says whether any may still be in use. They are deleted by
tag prefix once due (see the sweep).

**Lookup order** (`SenderPrekeys.privateKey`): the record's blob for that prekey ID, else the keychain. Both kinds
come back as `PrekeyPrivateKey` (`.enclave` or `.keychain`) and derive through the same function, so a sender
can't tell which one it sealed to.

---

## Key derivation

`Manager.Key.forwardSecretSessionKey(ecdhOutput:ownPublicKey:peerMaterial:quantumMaterial:)`:

```
ikm  = ECDH(ourPrivate, theirPublic)  [ || the two ML-KEM shared secrets, sorted ]
salt = peerPublicKey XOR ownPublicKey            (both 65-byte X9.63)
info = kTransportKeyInfo, or kHybridFSTransportKeyInfo with ML-KEM
key  = HKDF-SHA256(ikm, salt, info), 32 bytes
```

The `SecKey` path gets the ECDH output from `SecKeyCopyKeyExchangeResult`, the CryptoKit path from
`sharedSecretFromKeyAgreement`. `ForwardSecretDerivationEquivalenceTests` proves the two give the same key.

A **long-term** slot to a pair-key pairing (`bugs.md` Bug 196, stage 2) is wrapped under `RoutingKey.longTermKey` instead:

```
ikm  = pk  [ || the two ML-KEM shared secrets, sorted ]       pk = ECDH(our pair agreement key, theirs), X9.63 KDF applied
salt = ourAgreementKey XOR peerAgreementKey                  (both 65-byte X9.63)
info = "Occulta-v1-pairwise-transport-2026", or "Occulta-v2-pairwise-hybrid-transport-2026" with ML-KEM
key  = HKDF-SHA256(ikm, salt, info), 32 bytes
```

The identity key is not in it. The pair-key ECDH runs in the Secure Enclave through `PairingSlotKeys`. A forward-secret slot's
key is the ephemeral ECDH above for every pairing.

The mode name is authoritative: `forwardSecretNoPQ` and `longTermNoPQ` derive without ML-KEM whatever quantum
material is on file.

---

## Sending

`encryptBundle` / `encryptGroupBundle`:

1. Load the record. `PrekeyBookkeeper.takeInboundPrekey` takes the contact's oldest key and removes it.
2. A key → forward-secret slot (`forwardSecret`, or `forwardSecretNoPQ` without ML-KEM): an ephemeral key pair in
   memory, ECDH against the prekey. No one-time key, but the contact's last-resort key (stage 2), in group format →
   the same forward-secret slot sealed to it, its `prekeyID` the derived value (`lastResortPrekeyID`), and the key
   not removed. Neither → long-term slot (`longTermFallback` / `longTermNoPQ`): ECDH between the identity keys, or between
   the pair agreement keys for a pair-key pairing (see Key derivation).
3. Attach our pending batch, if any, with its ID (`pendingBatchForWire`). It rides every message until the contact
   uses a key from it.
4. Store the record; the caller saves.
5. **A routing key, where there is one (`bugs.md` Bug 196).** If the contact's `PairingState` holds a routing key and they
   are recorded at `.pairingCapable` (2.0.1+; a pair-key pairing is in this form whatever tier is stored), each slot is
   sealed in the routing-key form: its wrapping key is `RoutingKey.bind(key, routingKey)`, it carries `routingTag` =
   HMAC(routingKey, nonce), and its `RecipientPayload.slotProof` is keyed by the routing key and covers the tag and our
   key. When every recipient of the file is in this form the header's `senderFingerprint` and the sealed
   `senderProof` are random bytes; one recipient without a routing key keeps both as before (a group that mixes the two
   carries the identity fingerprint, decided for 2.0.1). A slot with none still carries a random tag and a random proof, so
   no field says which slots have one.
6. **A pair-key pairing** (stage 2) also seals the long-term slot key from the pair agreement keys and, in a forward-secret
   slot, signs `senderEphemeralSignature` with the pair signing key (prefixed form only) in place of the identity key.
   It never falls back to the identity key: a pair key that will not import makes the send fail. There is no swap; an
   existing pairing gets a routing key only by a re-exchange in person.

Contacts on 1.9.0+ get the group bundle format with a one-entry recipient list; older ones get the single-recipient
format. Shard content needs a one-time key: without one it is dropped and the message goes on the last-resort key or
the long-term path, so delivery never waits on prekeys. A last-resort bundle opens again on every redelivery, so a
piece operation riding one could be replayed (D5). The receiver drops shard content from long-term and last-resort
slots too, whatever the sender did.

---

## Receiving

`decryptSealed` (single-recipient) and `openGroup` (group), in this order:

1. Identify the sender: by routing tag if some slot carries HMAC(routingKey, nonce) for a routing key we hold (checked for
   every contact first), else by identity fingerprint, which a pairing that holds a routing key refuses (`bugs.md`
   Bug 196). The oldest raw trial decrypt skips such a pairing too. `senderPrekeys(for:)` sweeps their record in memory, so nothing past its
   grace period opens the bundle, and returns a `SenderPrekeys` holding it. It writes nothing: the sweep is saved
   with the record once a slot has opened (step 3 for a one-time key, else step 7).
2. Derive the key and open: `deriveInboundKey`, or `findAndOpenRecipientSlot` trying each slot. With a routing key
   `openSlot` opens only the slot carrying our routing tag, with the routing key mixed into its key (and, for a pair-key
   pairing, the pair-key long-term key), and tries no other; without one it trial-decrypts as before. A forward-secret
   slot's signature is checked against the peer's pair signing key for a pair-key pairing. A `prekeyID` that
   names no one-time key is tried against each last-resort key still in the sender's record, by recomputing its
   derived ID (one HMAC each). Both report which key opened it (`InboundPrekeyUse`). A single-recipient bundle
   naming a last-resort key is rejected: only the group format's sender signature authenticates one.
3. **Consume the prekey the moment it has opened something** (§2.2 of `SECURITY_CHECKLIST.md`):
   `SenderPrekeys.consume` deletes a legacy key from the keychain, applies the bookkeeping below, stores, saves and
   checkpoints the write-ahead log, all before any later check can reject the bundle.
4. The remaining checks: shared ciphertext, sender proof (in the slot, over its routing tag, for a file of the
   routing-key form), the sender-signature gates, payload decoding.
5. Accept the batch the sender attached (`acceptInboundBatch`).
6. If the bundle shows the sender is low on or out of our keys, generate a batch (`replenish(after:into:)`, below).
7. Store the record, save and flush (`ContactManager.save(_:for:)`). This writes the receipt sweep, and retries a
   save at step 3 that failed, throwing if it fails again.

A rejected bundle still has step 3 saved. That is the fail-secure direction: the key already derived the
wrapping key, so keeping it would keep the message openable on a seized phone. Someone holding our batch can make
us burn its keys and deliver it early; nothing more.

**The private key never outlives `deriveInboundKey`.** Consumption happens after it returns: `SecItemDelete` on an
item whose `SecKey` is still referenced crashes on release (mistake 5).

---

## New batches — at the exchange, and when the contact is low on or out of our keys

**At the exchange** (`bugs.md` Bug 196, 2.0.1+). `PairingOffer.makeOwnPrekeys` makes a batch in the Enclave during the
exchange: 15 one-time keys and a last-resort key, in a scratch record. Its public keys travel in the identity message's
`pairing` field, and its digest (`pairing.batchDigest`) is in the transcript the words cover. At save,
`installPairingPrekeys` runs `PrekeyBookkeeper.startPairing`, which installs our batch as pending, retires our earlier
batches and drops what the record held from the peer's old keys, then accepts the peer's batch. Our batch rides every
message until a key from it is used, like any pending batch. On the way it has only Multipeer's encryption, which
authenticates neither phone, so a relay present at the exchange can read its key IDs (Bug 243, **open, needs a
decision**).

After that, `ContactManager.replenish(after:into:)` decides, after every check:
- **A last-resort bundle** (stage 2), by §3.1's table (`PrekeyBookkeeper.useLastResort`): sealed to the pending
  batch's own last-resort key, the batch is delivered and a new one made; to the newest delivered batch's with
  nothing pending, a new one is made; to an older one, nothing, since either the pending batch hasn't reached them
  or this is a repeat delivery (D5). The key stays.
- **A long-term bundle** from a contact with no batch of ours pending: they hold none of our keys, last-resort
  included.
- **A one-time key** (stage 4, §3.3): once it leaves the contact holding `PrekeyBookkeeper.refillThreshold` (5) of our
  one-time keys or fewer, counted over our delivered batches not yet retired, with nothing pending (`needsRefill`). The
  batch rides our next message, so a two-way conversation never reaches the last-resort key.

Nothing generates in `encryptBundle`: every batch after the exchange's is made on receipt. A pairing without the
exchange's batch (made before 2.0.1, or where a phone couldn't make one) bootstraps through the long-term rule above.

Generation runs **after every check that can reject the bundle** (Bug 159): a rejected bundle generates nothing.
That also keeps Enclave key creation out of the ECDH call stack (mistake 4). `generateEnclaveKeys` is all or
nothing: on the first failure it throws, and the keys already made vanish with it, leaving no item behind.

`install` makes the new batch pending with a random 16-byte ID. At most one batch is pending.

---

## What a used key proves (`PrekeyBookkeeper.consume`)

- **Delivery (Bug 157).** A key from the pending batch proves the contact received it: the batch stops being
  pending and its ID and public keys, needed only to send it, are dropped. A key from any other batch leaves the pending
  batch alone.
- **Retirement.** Senders use keys oldest first, so a key from batch *n* retires every older batch.
- **Legacy keys.** The first use of a record-held key moves `legacyKeys` from `inUse` to `retired(since:)`.

---

## Accepting their batch (`PrekeyBookkeeper.accept`)

- **With an ID (Bug 158):** dropped if that ID was accepted before, accepted otherwise, whatever its date.
- **Without an ID** (an older build): the date rule, accepted only if newer than the last one accepted without an
  ID.
- Accepting appends the batch after the keys held from that contact, so they're still used oldest first (stage 4,
  §3.3). At most `maxInboundBatches` (2) are kept; a third drops the oldest. Their last-resort key becomes the new
  batch's.
- Outside the limits → `Errors.invalidPrekeySyncBatch`: an ID that isn't 16 bytes, more than 15 keys, a key that
  isn't 65 bytes, a key ID over 36 bytes (a UUID string). No build sends anything larger; the launch migration
  drops a carried-over batch outside them.

---

## The sweep (D1, Bug 156)

`ContactManager.sweepPrekeys` deletes retired batches 30 days after retirement, and the contact's legacy keychain
keys by tag 30 days after they retired, exactly once (`legacyKeys` → `.none`). The 30 days are kept for messages
sealed to those keys and still in transit.

- **On receipt**, for the sender, in memory before the bundle is opened (`senderPrekeys(for:)`), so nothing past
  its grace period opens it. Written and flushed with the record once a slot has opened; a file that opens no
  slot writes nothing, and the next authenticated receipt or the unlock sweep deletes what was due.
- **At unlock**, for the contacts visible at the authenticated depth, at every depth
  (`OccultaApp.sweepPrekeysIfUnlocked`), flushed by the checkpoint every unlock already takes.

The clock starts at retirement, and retirement needs the contact to move to a newer batch. A key lost in transit
from the batch they are still using stays until they do (Bug 156's residual, open).

---

## Size limits

The bookkeeper keeps the record within what 16 KB is budgeted for, so the codec never has to trim:

| Limit | Value | Enforced in |
|---|---|---|
| Our own keys | 48 | `install`: oldest retired keys first; never a key not yet retired, which are at most 2 × 15 |
| Their keys per batch | 15 | `accept` |
| Their key ID | 36 bytes | `accept` |
| Accepted batch IDs | 8 | `accept` |

The record holds up to two batches of theirs (stage 4 appends). The limits bound keys, not entries, and each
of our batch entries costs about 45 bytes beyond its keys, so the worst case is 48 own keys in as many entries as
they can form with two full batches of theirs. With stage 2's last-resort keys that is the pending batch's 16 plus
32 one-key entries, and the contact's last-resort key: 15,874 bytes, counting the pending batch's public keys as
stored, which leaves room to store them again. The size test keeps 256 bytes of margin. It fits because a delivered
batch drops its ID; with IDs kept the stage 1 shape was 16,508, past the 16,379 available. The codec throws
`overCapacity` past 16 KB, which can only mean a broken invariant. Measure with distinct values, dates included: a
binary plist stores a repeated value once, so a fixture with repeated IDs, blobs or dates understates the size
(mistake 19). And measure the shape with the most entries, not the fewest (mistake 20).

---

## No silent security degradation

With a prekey in hand, any failure on the forward-secret path throws. It never quietly produces a long-term bundle.

| Error | Cause |
|---|---|
| `invalidRecipientMaterial` | long-term key is not exactly 65 bytes |
| `invalidPrekeyMaterial` | the prekey's public key is not exactly 65 bytes |
| `ephemeralKeyGenerationFailed` | the ephemeral key pair could not be generated |
| `keyDerivationFailed` | ECDH or HKDF failed despite valid key material, or no private key for the prekey ID |

---

## Card conversations

A contact met through an introduction card (`Docs/Features/Introduction Cards/SPEC.md`) uses the same record
and the same bookkeeping. What changes is whose keys stand in for the identity key, and how the first messages
are sealed. The card code is `Features/IntroductionCards/`: `ContactManager+Cards.swift` (states, send, receive,
redemption) and `Crypto+Manager+Cards.swift` (`wrapCardRecipient`, `openCardSlot`).

- **Card keys, not identity keys.** Each side has a card agreement key and a card signing key in the Enclave,
  stored as blobs in the contact's sealed card field, not the keychain. They take the identity key's place in the
  fingerprint, `senderProof`, `senderEphemeralSignature` and long-term ECDH. A card contact never gets a bundle
  under the identity key: a missing piece throws (`CardError.keyMaterialMissing`) rather than falling back.
- **No prekeys on the card.** Carol's first messages are sealed ephemeral-to-static to Bob's card agreement key
  under a random `prekeyID`, so they are not forward-secret on Bob's side. Both phones label them Standard
  Encryption. Her pending batch rides those messages exactly as it would between verified contacts.
- **The bootstrap layer** (SPEC §4.3) carries the two ML-KEM ciphertexts: `ct1` in Carol's slots, `ct2` in
  Bob's until Carol answers with an ordinary slot (`bootstrapOpen`). After that every slot is an ordinary hybrid
  slot to a prekey, or long-term between the two card agreement keys.
- **Redemption** runs only when no contact matches a bundle's fingerprint: one ECDH per issued card per slot,
  at every depth. Bob's first batch is generated by the ordinary receive path after its own checks.
- **Leaving the card.** An in-person exchange (`update(key:for:)`) or a discard writes the card field `.empty`
  and drops the card-era batches from the record: own batches, inbound batches, accepted IDs and the last-resort
  key. A re-exchange with a contact that had no card keeps its record.

---

## AAD

```
computeAdditionalAuthentication() = version.rawValue.utf8 || sortedKeys(JSON(SecrecyContext))

Covered by the GCM tag:      version, mode, ephemeralPublicKey, prekeyID
Group bundles also cover:    group.blind (shared ciphertext, and each slot's wrapped payload)
Routing only, not in AAD:    fingerprintNonce, senderFingerprint
Inside the ciphertext:       the payload, its prekey batch, the message
```

Always use `OccultaBundle.computeAdditionalAuthentication(version:secrecy:)` on both seal and open. Its encoder
uses `.sortedKeys`; without it two encoders order keys differently and every open fails (mistake 7).

---

## Wire format

```
OccultaBundle {
  version                    — in AAD
  secrecy {
    mode                     — in AAD: forwardSecret | forwardSecretNoPQ | longTermFallback | longTermNoPQ | group
    ephemeralPublicKey       — in AAD: 65 bytes, empty on the long-term path
    prekeyID                 — in AAD: the prekey's UUID, or nil
  }
  ciphertext                 — AES-GCM: nonce || ct || tag
  fingerprintNonce           — routing, not in AAD
  senderFingerprint          — routing, not in AAD
  group?                     — group format: blind and one recipient slot per member, each with its own secrecy context
}

Recipient {                  — group format, one per member
  secrecyContext
  wrappedPayload
  routingTag?                — Bug 196, 2.0.1+: HMAC(routing key, "occulta-pairing-routing-tag-v1" || fingerprintNonce),
                               or random bytes of the same size in a slot with no routing key. nil from older builds
}

RecipientPayload {           — sealed in the slot
  …
  slotProof?                 — HMAC(routing key, "occulta-pairing-proof-v1" || routingTag || senderPublicKey), or random
}

PrekeySyncBatch {            — inside SealedPayload (single-recipient) or RecipientPayload (group)
  generatedAt                — Date, for the date rule
  id?                        — 16 random bytes on every batch a stage 1 build generates; omitted when nil, as
                               for an older build's batch or one carried over from before stage 1, which must
                               keep travelling without one
  prekeys: [WirePrekey {
    id                       — UUID string
    publicKey                — 65 bytes
  }]                         — no contactID on the wire
  lastResort?                — stage 2: a WirePrekey the sender may seal to more than once once out of
                               one-time keys. Its id never appears in a bundle's prekeyID: a bundle sealed
                               to it carries HMAC-SHA256(id as UUID bytes, ephemeral public key) as a UUID
                               (`SecrecyContext.lastResortPrekeyID`)
}
```

`WirePrekey` carries no `contactID`: our identifier for the contact must not travel, or it would leak the
relationship graph. The receiver supplies its own. `OccultaTests/Interop/InteropVectors.json` pins these bytes,
`prekeyBatchWithID` included, and the routing-key ones (`pairing.*`, which include `pairing.slotProof`, and
`groupEnvelope.v4.routingTag`).

---

## Historical mistakes

1. **Double-encrypting prekey blobs inside ForwardSecrecy.** Individual blobs passed through `cryptoOps.encrypt()`
   inside an already encrypted struct; `JSONDecoder` saw ciphertext and every pop failed silently.
2. **SE tag constructed from the raw UUID.** The lookup passed the bare prekey ID instead of
   `"prekey.<contactID>.<id>"`, so it always returned nil and forward-secret decryption never succeeded.
3. **Silent fallback when FS was intended.** ECDH failure with a valid prekey produced a long-term bundle; the
   caller believed it sent forward-secret.
4. **SE writes interleaved with ECDH.** Generating inside `seal`, right before ECDH, corrupted memory in
   `securityd`.
5. **SecKey held across SecItemDelete.** `CFRelease` on freed SE memory crashed.
6. **fatalError on a nil ECDH error.** `SecKeyCopyKeyExchangeResult` can fail without setting its error.
7. **Non-deterministic AAD.** `JSONEncoder()` without `.sortedKeys` → spurious `authenticationFailure`.
8. **version not in AAD.** The version could be flipped with no GCM failure, showing the wrong security badge.
9. **Speculative batch generation in encryptBundle**, on low stock. Generation runs on receipt, after every check.
10. **ownPrekeys array** to recover tag sequences. The tag is deterministic from contact and prekey ID.
11. **Pending batch overwritten** by a second fallback, orphaning the first batch's keys.
12. **Bootstrap batch generation in encryptBundle.** The fallback exchange bootstraps without a special case.
13. **Generating before the bundle was checked (Bug 159).** A rejected bundle left Enclave keys and a pending
    batch behind.
14. **Any used key cleared the pending batch (Bug 157)**, including one from an older batch, so a batch could
    count as delivered before it went anywhere.
15. **Deduplicating batches by date alone (Bug 158).** A sender whose clock went back could never deliver a batch
    again.
16. **No deletion of unused keys (Bug 156).** Keys a contact never used stayed in the Enclave for good.
17. **A record whose length tracked activity (Bug 161)**, and whose NULL separated contacts never written to.
18. **Prekey deleted only after every check (§2.2).** A bundle that opened and was then rejected left its key
    alive.
19. **A size budget measured with repeated values.** The worst-case fixture repeated one inbound key ID, which a
    binary plist stores once, and used 16-key batches against a 30-key limit. It passed at 13 KB; the real limits
    needed 19 KB, past the 16 KB record. Fixed by distinct values and tighter inbound limits.
20. **A size budget measured on three batches.** The limits bound keys, not the entries holding them, and every
    entry has a fixed cost. 48 keys spread over 34 entries, which a chatty contact losing a file per batch
    produces, came to 16.5 KB. Fixed by dropping a batch's ID at delivery and testing that shape.

---

## Known bugs

Full entries in [`bugs.md`](../../../Docs/Features/Secure%20Mode/bugs.md). Earlier forward-secrecy bugs
(82b, 152, 156, 158, 159, 165, 181) are there too and not yet listed here.

| # | Summary | Status |
|---|---|---|
| 194 | After a contact's identity key changes, our sends go to their old phone's prekeys: the new phone can't open them, and in `.forwardSecretNoPQ` the old phone can | Fixed 2026-11-03 (`release/v2.1.0`): `update(key:for:)` and `reset(identity:)` drop the contact's inbound prekeys, and a launch pass repairs contacts already stuck |
| 243 | The exchange's first batch crosses Multipeer's unauthenticated encryption only, so a relay at the exchange reads its key IDs and can then match the bundles sealed to it | Open, needs a decision |

---

## Protocol review checklist

Before implementing any cryptographic feature, complete every item in `CRYPTO_REVIEW_CHECKLIST.md`.
This guide is for implementation. The checklist is for protocol design. Both are required.
