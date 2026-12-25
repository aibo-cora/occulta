# Introduction Cards — Specification (v1, direct sharing)

**Status:** Draft, 2026-10-16. Not implemented.
**Decisions:** [FINDINGS.md](FINDINGS.md). This document pins down formats and procedures. Where it is more specific than FINDINGS (§2's field list, Q-05's storage), this document wins, and FINDINGS points here.
**Builds on:** `release/v2.0.0` with prekey continuity stages 1 and 2 merged (PR #110):
- `PrekeyRecord`, `PrekeySecretsManager` and `Manager.Key.forwardSecretSessionKey`;
- the group bundle format with `senderEphemeralSignature` and `bodyDigest`;
- `FORWARD_SECRECY_GUIDE.md`.

**Settles:** Q-12. The ML-KEM ciphertext travels inside a classical outer layer in the slot (§4.3).

Names: **Bob** issues a card for his pending contact Carol. **Carol** imports it. A **card conversation** is their exchange of messages between redemption and the meeting. **Bootstrap** is the opening part of a card conversation, before both sides hold the full post-quantum material.

---

## 1. Keys

Each side holds its own set of the following for one relationship. None of them is the identity key, and none outlives the meeting (§7) or a discard (§6.7).

| Key | Kind | Held as | Lifetime |
|---|---|---|---|
| **Card agreement key** | `SecureEnclave.P256.KeyAgreement`, `.privateKeyUsage`, `WhenUnlockedThisDeviceOnly` | `dataRepresentation` blob in the card field (§5) | Until the meeting or a discard |
| **Card signing key** | `SecureEnclave.P256.Signing`, same policy | Blob in the card field | Same |
| **Card ML-KEM key** | `SecureEnclave.MLKEM1024`, same policy (not CryptoKit's default `AfterFirstUnlock`) | Blob in the card field (4,788 bytes measured) | Until the full post-quantum material is held (§4.2) |

**Why two P-256 keys, unlike the identity key.** The identity key is a tagged keychain item (`Manager.Key`), which `SecKey` uses for both ECDH and ECDSA. A tagged item per card would show how many cards exist in a keychain listing, and Q-05 rules that out. CryptoKit's Enclave keys create no keychain item, so the blob is the only copy, as with stage 1 prekeys. Each CryptoKit Enclave key is typed for either agreement or signing, which is why there are two.

**No prekeys on the card (decided 2026-10-16).** Contacts who met in person start the same way: they hold no prekeys for each other after the ceremony, and prekeys start flowing in their first messages (FORWARD_SECRECY_GUIDE, "two fallback messages each way bootstrap a new pair"). Card contacts do likewise:
- Carol's introduction carries her batch.
- Bob's first reply carries his.
- Until then, Carol seals to Bob's card agreement key (§4.3).

This replaces the 2026-10-15 decision to put a batch of 15 on the card, which gave card contacts better first-message protection than people who met in person, at the cost of:
- the prekey-ID linkage (§4.6);
- a trial over 15 keys if the IDs were hidden;
- a card tied into `PrekeyRecord`.

**The cost:** Carol's messages sent before she holds Bob's batch aren't forward-secret on Bob's side. Bob keeps his card agreement key until the meeting, so someone who later holds Bob's unlocked phone could open copies of those messages they saved. Ordinary contacts' first messages have the same property. The secrecy label says so (§6.5).

**OccultaCore addition.** `PostQuantumProvider` today hands out an in-memory handle (`generateKeyPair() -> privateKeyHandle: Any`), which is released after the ceremony. Cards need an ML-KEM private key that survives until the other side's ciphertext arrives. That requires two additions to the provider: a key that can be persisted as a blob, and decapsulation from that blob. Both are first-party, with no new dependency.

**Confirmed 2026-10-16** (`IntroCardEnclaveKeyPersistenceTests`, on an Apple Silicon Simulator with Enclave access). An Enclave ML-KEM-1024 key created with this policy reloads from its `dataRepresentation` after the original is released. It has the same public key and decapsulates to the encapsulator's shared secret. No software fallback is needed. CryptoKit's API is `SecureEnclave.MLKEM1024.PrivateKey(accessControl:)`, `.dataRepresentation` and `init(dataRepresentation:)`.

**iOS 26 at both ends** (Q-06). Below it, card creation is disabled and import fails (FINDINGS W-copy).

---

## 2. The card (wire, unbranded)

A card is a fixed **1,768-byte** binary blob. It has no magic bytes, no version byte, no extension and no file type (Q-04). It is shared as a file with a random 12-hex-character name.

| Offset | Size | Field |
|---|---|---|
| 0 | 64 | Card agreement public key, P-256 `X ‖ Y` (X9.63 without its `0x04` prefix) |
| 64 | 64 | Card signing public key, P-256 `X ‖ Y` |
| 128 | 8 | Expiry, Unix seconds, UInt64 big-endian, XOR the first 8 bytes of SHA-256(bytes 0..<64) |
| 136 | 1,568 | ML-KEM-1024 encapsulation key |
| 1,704 | 64 | ECDSA P-256 signature, raw `r ‖ s` |

**No constant bytes outside the ML-KEM key (decided 2026-10-19).** X9.63's `0x04` prefix would put the same byte at two fixed offsets, and a plain expiry starts with four zero bytes for decades. Either, with the fixed length, is a marker a scanner can match without any cryptography. So the keys go without the prefix, and the expiry is masked with a hash of the agreement key, which any phone recomputes from the bytes just before it. This stops a scanner, not an analyst who knows the format (Q-04's limits). In memory both keys stay X9.63, as every other key in the app.

**Signing payload:** `"Occulta-introduction-card-v1"` ‖ bytes 0..<1704. The signature is made with the card signing key over that payload (CryptoKit hashes with SHA-256).

**Raw, not DER.** A DER signature is 70 to 72 bytes, so the card's length would vary.

**Recognition (Q-04 rule).** A file is a card if and only if all of the following hold:
- it is exactly 1,768 bytes;
- every public key parses as a valid P-256 point. Each is parsed as X9.63 with the prefix restored: that parse checks the point is on the curve, which CryptoKit's raw parse may not;
- the encapsulation key is a valid ML-KEM-1024 key: FIPS 203's modulus check, meaning every one of the 1,024 12-bit coefficients is below 3329, run on every iOS version (decided 2026-10-17). CryptoKit's `MLKEM1024.PublicKey(rawRepresentation:)` checks only the length on iOS 26.2, so a correctly signed card with a garbage key would otherwise be recognised and then fail when Carol encapsulates. `CardIntroduction.verify` applies the same check to Carol's key;
- the signature verifies under the signing key in the card.

The domain label appears only inside the signing payload, never in the file. A later card version gets a new label and its own check, tried in turn, with no version byte.

**Expiry** is the creation time plus 24 hours (Q-05). Import refuses an expired card. Bob's phone enforces the deadline (§6.4).

---

## 3. Messages in a card conversation

Every message in a card conversation uses the existing group format (`mode = .group`) with one recipient slot. Both sides run a build that supports cards, so the outer `version` is this build's current one (`.bodyDigestCapable` today). **No new `Version` or `Mode` case**: a card conversation's bundles carry the same visible fields as any 1:1 bundle. *(2026-12-23, 2.1.0:)* where a card slot has no real value for a field, it carries random bytes of the same size: `routingTag`, and `slotProof` inside the sealed payload. Ordinary and card slots are assembled by the same two functions, `encodedSlotPayload` and `slot`. Card slots from 2.0.1 to 2.0.5 lack both fields, and still open.

Inside a card conversation, wherever the existing code uses the identity key, it uses the sender's card keys instead:

| Existing use | In a card conversation |
|---|---|
| `senderFingerprint = SHA-256(senderPub ‖ nonce)` | `senderPub` = sender's **card agreement** public key |
| `senderEphemeralSignature` (ECDSA over the slot's ephemeral public key) | Made with the sender's **card signing** key, DER as today |
| `senderProof = HMAC(sessionKey, senderLongTermPublicKey)` | The sender's card agreement public key |
| Long-term fallback ECDH (`longTermFallback` / `longTermNoPQ`) | ECDH between the two **card agreement** keys |
| `QuantumKeyMaterial` | Held in the card field (§5), not on `contactPublicKeys` |

---

## 4. Bootstrap and the post-quantum material (settles Q-12)

### 4.1 Why a bootstrap phase

After the ceremony, ordinary contacts already hold `QuantumKeyMaterial`: two ML-KEM shared secrets, one encapsulated each way. A card pair has none yet, so each side encapsulates once to the other's card ML-KEM key, and the ciphertext has to travel with the messages.

Delivery is manual and can arrive out of order. So **every bootstrap message from Carol is self-contained**: whichever one arrives first redeems the card.

The card carries no prekeys (§1). So Carol's bootstrap messages are sealed to Bob's **card agreement key**, ephemeral to static. Bob's bootstrap messages are sealed to the prekey batch in Carol's introduction, as any message to a contact with a batch is.

### 4.2 State on each side

| | Holds after | Sends bootstrap until |
|---|---|---|
| **Carol** | Import: `ss1, ct1` = Encapsulate(Bob's card ML-KEM key), done once. Her own ML-KEM key pair. | She opens any message from Bob: that gives her `ss2` (Decapsulate `ct2`). Then she holds full material and deletes her ML-KEM private key |
| **Bob** | Redemption: `ss1` = Decapsulate(`ct1`), then `ss2, ct2` = Encapsulate(Carol's ML-KEM key), done once. Full material from then on. Deletes the card ML-KEM private key | He opens a non-bootstrap message from Carol, which proves she holds `ss2` |

Full material maps onto the existing type with no change: `QuantumKeyMaterial(encapsulatedSecret, decapsulatedSecret, ourCiphertext, peerCiphertext)`.

### 4.3 Bootstrap slot layout

The `Recipient` has the fields of any slot; `routingTag` and `kemCiphertext`, added since, are filled as §3 says and left out here:

```
Recipient {
  secrecyContext { mode: .forwardSecret, ephemeralPublicKey, prekeyID }   // as any hybrid FS slot
  wrappedPayload = AES-GCM(K_outer, BootstrapLayer, AAD: blind)            // nonce ‖ ct ‖ tag
}

BootstrapLayer (binary) {
  mlkemCiphertext : 1,568 bytes                                           // ct1 from Carol, ct2 from Bob
  inner           : AES-GCM(K_inner, JSON(RecipientPayload), AAD: blind ‖ mlkemCiphertext)
}
```

**Carol's slots** are sealed ephemeral to static: `ecdh = ECDH(ephemeral, Bob's card agreement key)`.
- Their `prekeyID` is a **random** version-4 UUID. It names no key, and it fills a field that every forward-secret slot carries and readers expect: `deriveInboundKey` requires one.
- Nothing in the slot matches anything on the card.

**Bob's slots** go to a key in Carol's batch, as usual, or long-term between the card agreement keys if he has used her batch up. *2026-12-03:* under the proposed post-quantum forward secrecy, Carol's
introduction batch carries ML-KEM halves, and Bob's slots to it use that design's key in place of `K_inner` below
(`Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §7.3, D-PQ11).

**A routing key per pairing (`Secure Mode/bugs.md` Bug 196, 2.0.1).** Not built for cards, and deliberately: a card conversation
uses the two card agreement keys, new for every card, in place of the identity keys, so the identity-key link between two
pairings of one person (the bug) doesn't arise here, and a conversation has no routing tag of its own (its slots carry a random one, §3). The header's fingerprint stays
SHA-256(card key ‖ nonce), which a holder of the card file can compute. The entry's step 6, tagging bootstrap slots with
HMAC(card key, nonce) and deriving a routing key from `ss1` and `ss2` once both sides hold them, is **deferred by the owner to a later release (2026-11-04)**.
A later in-person meeting is a new pairing: it derives its own routing key at the exchange and, between two 2.0.1 phones, also makes a
key pair for the pairing (`Exchange.pairing`: the prekey batch, two P-256 pair keys and an optional ML-DSA-87 key; 2026-11-05).

**Keys.** `ecdh` is the slot's ECDH output. `own` and `peer` are the two 65-byte public keys, as in `forwardSecretSessionKey`.

| Key | Derivation |
|---|---|
| `K_outer` | `forwardSecretSessionKey(ecdh, own, peer, quantumMaterial: nil)`. Classical, `kTransportKeyInfo` |
| `K_inner`, Carol → Bob | `HKDF-SHA256(ikm: ecdh ‖ ss1, salt: peer XOR own, info: "Occulta-v2-card-bootstrap-2026")`, 32 bytes |
| `K_inner`, Bob → Carol | `forwardSecretSessionKey(ecdh, own, peer, quantumMaterial: QKM(ss1, ss2))`. The existing hybrid derivation, `kHybridFSTransportKeyInfo` |

**Why an outer layer, not a field.**
- A new `Recipient` field would make card bundles recognisable on the wire.
- The ML-KEM ciphertext isn't secret, so wrapping it classically costs no post-quantum strength. Everything secret is inside `inner`, under a key that mixes in an ML-KEM secret.
- `blind ‖ mlkemCiphertext` as the inner AAD binds the ciphertext to the payload.

**Why `mode: .forwardSecret`.** It matches an ordinary iOS 26 slot, so bootstrap bundles don't stand out, and the content is under a hybrid key. **The secrecy label isn't read from it for card slots.** Carol's slots, sealed to Bob's card agreement key, aren't forward-secret on Bob's side, so both phones label them **Standard Encryption**: Carol's compose before she holds Bob's batch, and Bob's view of them (§6.5). Claim no more than the design delivers.

**Opening.**
- A side still in bootstrap tries the ordinary hybrid slot key first, then the bootstrap layer. Both derive from the same ECDH output, so the second try is two HKDFs and a GCM check.
- **Bob** derives Carol's bootstrap slots from his card agreement key. He takes that path when the slot's `prekeyID` names none of his prekeys.
- **Carol** never takes that path: nothing is sealed to her card agreement key, so a forward-secret slot naming a prekey she doesn't hold is refused as a missing prekey without trying the key. `openCardSlot` reports how far each slot got (`CardSlotFailure`) in DEBUG logs only; the user-facing text is the same for every stage, so it can't be used to tell which keys a phone holds.
- A side out of bootstrap tries only the ordinary key, except that Carol also accepts a late bootstrap from Bob.

Nothing on the wire says which one it is, except a bootstrap slot's size (§4.5).

### 4.4 The introduction (Carol's bootstrap messages)

A new optional field in `RecipientPayload`, decoded with `decodeIfPresent` like the fields added before it:

```
RecipientPayload.introduction: CardIntroduction? {
  agreementKey          : 65 bytes     // Carol's card agreement public key
  signingKey            : 65 bytes     // Carol's card signing public key
  mlkemEncapsulationKey : 1,568 bytes  // Carol's ML-KEM-1024 key
  signature             : DER          // Carol's card signing key
}
```

**Signing payload:** `"Occulta-card-introduction-v1"` ‖ SHA-256(Bob's 1,768 card bytes) ‖ `agreementKey` ‖ `signingKey` ‖ `mlkemEncapsulationKey`.

The card digest ties the introduction to this card, so it can't be replayed against another card. The signature ties Carol's agreement key to her signing key, which an agreement key can't do itself. Carol's prekey batch travels in the existing `RecipientPayload.prekeyBatch`. The slot's `senderEphemeralSignature`, made with the same signing key, authenticates it. **Every bootstrap message from Carol carries the same introduction keys.** The signature bytes differ between messages: an ECDSA signature is randomised and Carol holds no stored copy to resend (decided 2026-10-17, stage C), so "identical" means the same keys. Bob compares the agreement and signing keys with the ones he stored at redemption (§6.6). He doesn't compare the ML-KEM key (decided 2026-10-18): the slot's signature already binds Carol's signing key, and Bob never uses her ML-KEM key after redemption.

### 4.5 Size (decided 2026-10-16: no padding)

A bootstrap slot is about 1.6 KB larger than an ordinary one, from the ML-KEM ciphertext. Carol's slots add the introduction on top, about 2.3 KB in JSON. Slots aren't padded to hide this.

**Decided 2026-10-16: no padding.** Anyone who can see these bundles on the channel has already seen the 1,768-byte card cross the same channel, so the size adds nothing they don't know. Padding every slot to bootstrap size would cost about 4 KB on every message from every contact, for no measurable gain.

### 4.6 Prekey IDs and the card (no longer applies)

Recorded 2026-10-16 while the card still carried 15 prekeys. Their IDs, printed on the card, would have appeared in the readable `prekeyID` of Carol's first messages: `SecrecyContext` is authenticated, not encrypted. So anyone holding the card could have picked those messages out.

**Removed with the prekeys** (§1, 2026-10-16). Carol's first slots carry a random `prekeyID`, and nothing on the card matches anything in a bundle. Testing a slot against Bob's card agreement key needs the ECDH output, so holding the card doesn't help.

---

## 5. The card field (at rest)

A new property, `Contact.Profile.introductionCardEncrypted: Data`, sealed with the local DB key like every other field.

**Codec**, modelled on `PrekeyRecordCodec`: `[0x01][UInt32 length][binary plist of CardState][zeros]`, always **N bytes**.

- **Never nil.** It is written when a contact is created and overwritten with the sealed empty state on delete. A launch migration writes it for every existing row, as `migratePrekeyRecords` did, so a NULL can't tell contacts apart.
- **Discarding a card overwrites** the field with the empty state, at the same size.
- **N is set by a size test** on the largest state, with distinct values everywhere (FORWARD_SECRECY_GUIDE mistakes 19 and 20). The provisional value is **12 KB**. Measured blob sizes: ML-KEM-1024 4,788 bytes, P-256 143 bytes each. The largest state, Carol's `imported`, comes to about 8.5 KB before plist overhead (card 1,768 + 2 × 143 + 4,788 + ss1 32 + ct1 1,568 + expiry). 12 KB leaves about 3 KB of margin. The sizes came from a Simulator, so the size test also runs on a device before release.

```
enum CardState {
  case empty
  case issued(       // Bob, card out and unused
      card: Data,                    // the 1,768 bytes, for "Share card…" again
      agreementKey: Data, signingKey: Data, mlkemKey: Data,   // Enclave blobs
      expiresAt: Date)
  case imported(     // Carol, until she opens Bob's first message
      peerCard: Data,                // Bob's 1,768 bytes: his card keys and ML-KEM key, and the digest for the introduction
      agreementKey: Data, signingKey: Data, mlkemKey: Data,   // Carol's blobs
      ss1: Data, ct1: Data, expiresAt: Date,
      sentFirstMessage: Bool)        // set on her first send; decides the sweep (§6.4)
  case conversation( // both sides, until the meeting or a discard
      agreementKey: Data, signingKey: Data,                   // own blobs
      peerAgreementKey: Data, peerSigningKey: Data,
      quantum: QuantumKeyMaterial,   // full material, held from the start (Carol stays `imported` until she has ss2)
      bootstrapOpen: Bool,           // still sending bootstrap (§4.2)
      isIssuer: Bool)                // Bob: opens Carol's bootstrap slots and checks her introduction (§6.6)
}
```

**What goes in `PrekeyRecord`** (no format change, and nothing until there's a conversation):
- **Carol** makes her own batch at import, as a pending own batch. It travels in her introduction.
- **Bob** makes his at redemption, once every check has passed, as `installFreshBatch` does after a long-term bundle. It travels in his first reply.
- Each accepts the other's batch as usual.

**Tier** (FINDINGS §3 table), computed from the field and never stored:
- `empty` with no `contactPublicKeys`: Pending exchange.
- `issued`: still Pending exchange.
- `imported` or `conversation`: Not verified.
- In-person keys: Verified.

---

## 6. Procedures

### 6.1 Create (Bob)

**Preconditions:** a pending contact, iOS 26, and a field that is `empty` or `issued`. An `issued` card is cancelled first (§6.2).

1. Generate the card agreement, signing and ML-KEM keys.
2. Build and sign the card (§2).
3. Store `issued`, then save.

Key generation is all or nothing: if any step fails, nothing is stored and no blob survives.

### 6.2 Cancel

Write `empty`. The blobs exist only in the field, so overwriting it deletes the keys.

An `issued` card past `expiresAt` that the sweep hasn't cleared yet is treated as cancelled from the moment it expires (decided 2026-10-17): it can't be shared (`cardShareFile` refuses it), an open share screen closes, and the contact's card section offers a new card.

### 6.3 Import (Carol)

1. **Recognise** the file (§2). **If it's the same card again,** already on a contact visible at the current depth, open that contact and change nothing, whichever contact was picked and even past the card's expiry (decided 2026-10-17, `CardRules.holds`). "The same card" is an `imported` field from these exact bytes, or Carol's side of the `conversation` it led to (her peer agreement key is the card's). Importing it again would make new keys that Bob, who may already hold her first message, wouldn't recognise, and Carol would wait for a reply that never comes. A contact hidden at the current depth isn't matched, so the import goes on as below and shows nothing of it. Otherwise **refuse** the card if it's expired, or below iOS 26.
2. **Attach** it to a contact Carol picks, or a new one. What happens depends on that contact's field (decided 2026-10-16):

   | Field | Result |
   |---|---|
   | any, when the card is one of the user's own (its agreement key matches an `issued` card on any contact, at any depth) | **Refuse** (W-18), checked first after expiry (decided 2026-10-17). Otherwise a person could start a conversation with themselves. At a duress depth this shows a hidden issued card exists to someone who holds its file; kept (decided 2026-10-19, FINDINGS limits) |
   | any, when the contact already has in-person keys (Verified) | **Refuse**, as for creating a card (§6.1): a card is only for someone you haven't met (decided 2026-10-17, phase 2). Pickers list only pending and waiting contacts |
   | `empty` (pending) | Import |
   | `imported` (waiting on an earlier card from Bob) | **Replace.** Write the new `imported` state over the old one, which deletes its keys. Bob can only issue a card from a pending contact, so a new card means his side never got Carol's message, or he discarded the conversation |
   | `conversation` | **Refuse** (W-16). A card claiming to be from Bob must not replace a live conversation: anyone could send one |
   | `issued` (Carol's own card out to Bob: the cards crossed) | **Key order decides** (decided 2026-10-16). Compare the two cards' agreement public keys (X9.63, bytewise). If Bob's is lower, cancel Carol's card (§6.2) and import Bob's. If Carol's is lower, refuse (W-17): Bob's phone, importing Carol's card, makes the same comparison, cancels Bob's card and imports hers. Exactly one card survives, with no question asked. If only the side whose own card wins imports, it waits until the other imports or the cards expire |
3. **Generate** Carol's card agreement, signing and ML-KEM keys, and her own prekey batch.
4. **Encapsulate** to Bob's card ML-KEM key, which gives `ss1` and `ct1`.
5. **Store** `imported`, then save.

### 6.4 Expiry

- **Bob's phone** enforces it at receipt, at every depth (Q-03), and in the unlock sweep across every contact at every depth. An expired `issued` card is cancelled (§6.2).
- **Carol's phone** shows the deadline. It refuses to send a first message after `expiresAt`, so it doesn't send one that can't open.
- **Carol's phone clears a dead card in the unlock sweep,** at every depth: an `imported` field past `expiresAt` with `sentFirstMessage == false` is written `empty`, which deletes its keys and returns Bob's contact to Pending (decided 2026-10-16). The sweep does this, not opening the contact. A contact hidden at a duress depth may never be opened, and cleanup tied to viewing would be a write someone could observe.
- **If Carol sent something, her phone keeps the card.** She can't tell whether Bob opened it in time, and his reply can only be opened with her card keys and `ss1`. It stays until Bob's reply arrives, or until a new card from Bob replaces it (§6.3). There's no timer (decided 2026-10-16), so a slow reply is never cut off.
- **The deadline is when Bob opens the message, not when Carol sends it** (decided 2026-10-16). Carol's send time can't be trusted, because an interceptor would simply backdate it. So a message sent just before the deadline and opened just after fails. The copy says so: the first message "must reach Bob by {date}" (FINDINGS W-01, W-02, W-05, W-09). There's no grace period, which would only lengthen the window for an intercepted card.

### 6.5 Send

| Sender state | Slot |
|---|---|
| Carol `imported` (she holds no batch of Bob's yet) | Bootstrap layer with `ct1` and `introduction`, sealed ephemeral to static to Bob's card agreement key with a random `prekeyID`. **Labelled Standard Encryption** on both phones |
| Bob `conversation` with `bootstrapOpen` | Bootstrap layer with `ct2`. FS to Carol's batch, or long-term |
| Either side, `conversation` without `bootstrapOpen` | Ordinary hybrid slot using the stored material |

Carol's first send sets `sentFirstMessage`, saved before the bundle is handed to the share sheet. A bundle that may have left must never leave the card open to the sweep.

Any failure on these paths throws. A card contact never gets a classical-only or identity-key bundle in their place (FORWARD_SECRECY_GUIDE, "No silent security degradation").

### 6.6 Receive order

1. **Parse** the bundle.
2. **Identify the sender** by `senderFingerprint` across all contacts, hidden ones included. The candidate key is the identity key from `contactPublicKeys`, or the peer card agreement key from an `imported` field (Bob's, read from `peerCard`) or a `conversation` field.
3. **Matched:** open as today. A side in bootstrap uses §4.3's order.
   - **Bob** checks that a repeated introduction has the same agreement and signing keys as the ones he stored at redemption (the signature is checked once, at redemption; see §4.4), and rejects a bundle whose introduction differs, or a bootstrap slot with none.
   - **Carol** treats the first message she opens from Bob as `ss2`: she decapsulates `ct2`, stores full material and deletes her ML-KEM key.
   - **Bob** clears `bootstrapOpen` on the first non-bootstrap slot from Carol.
4. **No match: redemption.** For each contact whose field is `issued`, at every depth, and for each `.forwardSecret` slot:
   - Expired → cancel (§6.2) and go on.
   - Compute ECDH(card agreement key, the slot's ephemeral key), derive `K_outer` and try the bootstrap layer.
   - Decapsulate `ct1` with the card ML-KEM key to get `ss1`. Derive `K_inner` and open the inner layer.
   - Run the checks in this order:
     1. the introduction's signature against this card's digest;
     2. `senderEphemeralSignature` under the introduction's signing key;
     3. `senderFingerprint == SHA-256(introduction.agreementKey ‖ fingerprintNonce)`;
     4. `bodyDigest`, then the body.
   - **All pass:**
     - Encapsulate to Carol's ML-KEM key to get `ss2` and `ct2`.
     - Store `conversation` (`bootstrapOpen = true`, full material).
     - Delete the card ML-KEM key.
     - Accept Carol's batch. Generate Bob's first batch for her (§5), then save.
   - **A check fails:** the card stays `issued`, and nothing is consumed or generated.
5. **Nothing opened:** reject exactly as an unrecognised sender, at every depth.

Finding the card costs one ECDH per active card per slot. Cards expire after a day, so few are active at once. Someone holding a card can make Bob's phone do that work, and nothing more.

### 6.7 Discard (W-15, Bob)

Write `empty`. Drop the contact's inbound batch, own batches and accepted batch IDs from the record. The contact is Pending again.

---

## 7. Meeting check

It runs on every exchange started from a contact whose card field isn't `empty`, and the verdict is shown **only after the ceremony's own confirmation succeeds**. A ceremony that fails gives no card verdict.

**Transcript.** Every value below is one both sides hold identically once the ML-KEM step completes (`HybridExchangeResult`):

```
T = SHA-256("Occulta-card-meeting-v1"
            ‖ sorted(identityKey_A, identityKey_B)
            ‖ sorted(nonce_A, nonce_B)
            ‖ sorted(mlkemCiphertext_A, mlkemCiphertext_B))
```

Each element is written as its length (UInt16, big-endian) followed by its bytes (decided 2026-10-17). The inputs are fixed-width today (65, 16 and 1,568 bytes), but without a length prefix, inputs of other lengths could produce the same transcript (testing found `("ab","c")` and `("a","bc")`). Sorting is on the raw element bytes.

**Proof message.** A new ceremony message, which every card-capable build sends:
- 64 bytes: a raw ECDSA signature by the card signing key over `"Occulta-card-meeting-proof-v1" ‖ T ‖ signerIdentityKey`, whenever the field holds this side's card signing key for the contact (`issued`, `imported` or `conversation`);
- or, with an `empty` field, 64 random bytes.

The signer's identity key in the payload stops a proof being reflected back to its sender. A random filler is indistinguishable from `r ‖ s`, so the message doesn't tell the person in front whether you have a card conversation with them.

**What each side sends and shows** (decided 2026-10-17). The two phones' fields can differ when they meet. If Carol has written but hasn't seen Bob's reply, Bob is in a `conversation` while Carol is still `imported`. A proof sent only from `conversation` would give Bob a false W-11. So each side signs whenever it holds a card signing key, and judges whenever earlier messages exist to vouch for:

| This side's field | Sends | Shows | Afterwards |
|---|---|---|---|
| `empty` | Filler | Nothing | — |
| `issued` (own card out, unused) | Real proof, own card signing key | Nothing: no messages yet | Card cancelled |
| `imported`, `sentFirstMessage == false` | Real proof | Nothing | Cleared |
| `imported`, `sentFirstMessage == true` | Real proof | **W-12 or W-11**, checking the peer's proof against the signing key in `peerCard` | Cleared |
| `conversation` | Real proof | **W-12 or W-11**, checking against the stored `peerSigningKey` | Cleared |

**Verdict,** where the table shows one:
- **The peer's proof verifies:** **W-12**.
- **Otherwise: W-11.** That covers a filler, a bad signature, or no proof message from an older build. A card-capable build always signs when it holds a card key, and the real peer always has one.
- **An exchange with no hybrid result: W-11**, where the table shows a verdict (Bug 203). The proof is signed over a transcript that holds the ML-KEM ciphertexts, so a classical-only exchange has none, and nothing arrives to check. A card conversation needs iOS 26 at both ends, so a person met in person on a phone that did no ML-KEM cannot have been its other end; neither can one whose ML-KEM was removed in transit. A row whose table entry shows nothing shows nothing here too. If this phone made no ML-KEM key of its own, the missing result says nothing about the peer: the verdict is **W-23**, that the check could not run, not W-11.

The proof message is the same 64 bytes in every row, so it doesn't tell the person in front which state this side is in.

**In every row:** the contact takes the identity keys and material from the ceremony, so it is Verified, because in-person keys win the tier (§5). The card field is written `empty`, which deletes every card key, and the card batches are dropped from the record (§6.7's cleanup). Their next messages bootstrap prekeys as for any contact who just met. Nothing about the verdict is stored (Q-10).

---

## 8. Hard blocks (FINDINGS §6)

One predicate: **the contact's field is `imported` or `conversation`.** Vault trustee, shard content, payment cards, identity challenge, Presence Verification and groups refuse when it's true.

Card keys never enter `contactPublicKeys`, so code that reads verified keys finds none. Each feature's refusal still needs a test of its own.

---

## 9. Duress (Q-03)

- **The card field lives on the contact,** so a card is at its contact's depth.
- **Receipt (§6.6) and expiry (§6.4) ignore the current depth.**
- **Every write keeps the field's size.**
- **A hidden contact's card opening at a duress depth** is the presence oracle accepted on 2026-08-13, with no new shape.
- **Nothing a card adds behaves differently at a duress depth, and nothing leads into a hidden contact** (decided 2026-10-19). The first-message view (W-08, Standard Encryption, the trust line) is the same at every depth and has no button into the contact; Bob replies from the contact's details, which the depth-filtered list reaches. A view that changed at a duress depth would tell a coercer the depth; one that opened a hidden contact would let them act on it.

---

## 10. Interop vectors to record

These are recorded from the Swift implementation into `OccultaTests/Interop/InteropVectors.json` and never edited (see that file's `about`). Signatures are random, so the vectors pin signing payloads. GCM vectors use a fixed nonce, as the existing `gcm` kind does.

| Name | Kind | Pins |
|---|---|---|
| `card.v1.encoding` | new `card` | The 1,768 bytes from fixed keys and expiry, with the signature taken as input |
| `card.v1.signingPayload` | `signingPayload` | Label ‖ bytes 0..<1704 |
| `card.v1.introduction.signingPayload` | `signingPayload` | Label ‖ card digest ‖ the three keys |
| `card.v1.bootstrapKey.carol` | `fsKey` | `K_inner` from a fixed `ecdh`, keys and `ss1` |
| `card.v1.bootstrapLayer` | `gcm` | Outer and inner GCM with fixed keys and nonces |
| `recipientPayload.introduction` | `recipientPayload` | JSON with the `introduction` field |
| `card.v1.field.{empty,issued,imported,conversation}` | new `cardField` | The codec's bytes before sealing |
| `card.v1.meeting.transcript` / `.proofPayload` | `signingPayload` | `T` and the proof payload |

---

## 11. Tests

FINDINGS' action-item tests, plus these:
- Every card slot, bootstrap or not, has the visible fields of an ordinary slot, and past the bootstrap the same length. A slot without `routingTag` and `slotProof` still opens (`CardSlotFieldsTests`).
- A card that differs in any byte fails recognition, as does a file of 1,769 or 1,771 bytes.
- An expired card is refused at import and on arrival, at every depth.
- Redemption by the second, not the first, of Carol's bootstrap messages, followed by the first arriving: both open.
- Import into an `imported` contact replaces it and leaves none of the old keys. Import into a `conversation` contact is refused and changes nothing.
- Crossing cards (§6.3): when both phones import, exactly one card survives on both, the one with the lower agreement key. When one phone imports, its card is cancelled if the other card is lower, or the import is refused if its own card is lower.
- The sweep clears an expired `imported` field only when `sentFirstMessage` is false, at every depth, keeping the field's size.
- A bootstrap from a second sender with a different introduction on the same card is rejected after redemption.
- Carol's slots sealed to Bob's card agreement key carry a random version-4 `prekeyID` that matches nothing on the card.
- Carol's compose and Bob's view of her bootstrap messages show Standard Encryption. Both show Forward Secret once Carol seals to Bob's batch.
- A failed redemption leaves the card `issued` and generates nothing.
- Swapping only the card's ML-KEM key fails recognition (the signature covers it).
- `K_inner` (Carol) differs from both `K_outer` and the ordinary hybrid key for the same ECDH.
- Bootstrap ends on both sides exactly as in §4.2, including Bob's late bootstrap arriving after Carol is out of it.
- The card field is the same length in every state, before and after sealing.
- A proof filler and a real proof are the same length. W-11 for no proof message.
- A classical-only exchange (no hybrid result) shows W-11 in each row whose table entry is a verdict, and nothing in the rest (`CardMeetingTableTests.classicalOnly`).
- Where our own ML-KEM key was not made, a held peer key shows W-23, not W-11 (`CardMeetingClassicalOnlyTests.ownFailureIsUnchecked`).
- The §7 table: each field state sends and shows exactly what its row says. A side `imported` with a message sent, meeting a side in `conversation`, gets W-12 on both phones, not a false W-11. Every row ends with an `empty` field and a Verified contact.
- Every §8 feature refuses `imported` and `conversation` contacts.
- A card agreement key's Enclave blob can't be loaded as a signing key, or the reverse. This needs a real Enclave. The two-key design doesn't depend on the answer, but if loading does work, one key could do both jobs later.

Card key creation needs a real Enclave and gets `.enabled(if: secureEnclaveAvailable())`. Everything else injects keys: codec, recognition, signing payloads, derivations, and the state rules.

---

## 12. Migration plan

| Stage | Change | Data |
|---|---|---|
| A | `introductionCardEncrypted` added to `Contact.Profile` (SwiftData lightweight, additive) | A launch migration writes the sealed `empty` state to every row, as `migratePrekeyRecords` did. No existing field changes |
| B | Card creation and import behind the iOS 26 gate | New rows only |
| C | Receive and send paths read the field | Behaviour changes only for contacts with a non-empty field |

**Rollback:** iOS can't downgrade an App Store build, and an older build never opens a newer store. A failed stage A migration leaves the field unwritten, which reads as `empty`. The next launch retries it.

---

## 13. Open items

- **N** (§5): set during the build by a size test on the largest state (Carol's `imported` state), with distinct values everywhere, plus a margin, rounded up to 4 KB. About 12 KB per contact is expected. Agreed 2026-10-16; this is a measurement, not a design question.
- **`PostQuantumProvider` persistence** (§1): API to add, with tests. The Enclave check passed on 2026-10-16 (§1), so no fallback decision is needed.
