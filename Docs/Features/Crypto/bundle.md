# Occulta Bundle — Encrypted Message Envelope

An **OccultaBundle** is the encrypted container used to send any data between two Occulta contacts — messages, vault shards, prekey material, and identity challenges. Every bundle is addressed to a single recipient and can only be opened by the device that holds the matching private key.

**Related:** `Docs/Features/Bundle/SPEC.md` (v4 wire format, byte for byte). `Docs/Features/Prekey Continuity/DESIGN.md` (proposed: when each mode is used, and replacing the long-term fallback between current builds). `PQ_FORWARD_SECRECY.md` (built: an ML-KEM-1024 key on every prekey, so forward secrecy also holds against a quantum computer). Known bugs are listed at the end of this document.

---

## The Big Picture

When you send a message, Occulta does not send your words directly. It:

1. Packages your message (and any attached operations) into a structured envelope
2. Derives a unique session key for this specific message
3. Encrypts the envelope with that key using AES-256-GCM
4. Attaches just enough public metadata for the recipient to find the right decryption key
5. Sends the result — nothing readable is ever on the wire

The recipient reverses the process: finds the matching private key, derives the same session key, decrypts, verifies the authentication tag. If anything was tampered with in transit, the tag fails and the bundle is rejected before any plaintext is produced.

---

## What Travels on the Wire

A bundle has two layers: a small **plaintext envelope** and a large **encrypted payload**.

### Plaintext Envelope (readable by anyone)

| Field | Purpose |
|---|---|
| `version` | Protocol version. Unknown versions are rejected. |
| `secrecy` | Key-exchange metadata: mode, ephemeral public key, prekey ID. Used as tamper-evident AAD. In the group format, which every send to a contact on 1.9.0 or later uses, one-to-one messages included, the mode here is `group` and the other two are empty. |
| `fingerprintNonce` | 16 random bytes, unique per bundle. |
| `senderFingerprint` | Random bytes when every recipient's pairing has a routing key; otherwise `SHA-256(senderPublicKey ∥ nonce)`. See *Sender Anonymity* below. |
| `group` | Group format only. One slot per recipient, each with its own mode, ephemeral public key, prekey ID, `routingTag` and ML-KEM ciphertext in the clear, plus the wrapped session key. |

`version` and `secrecy` are **authenticated** by the AES-GCM tag: changing either makes decryption fail. `fingerprintNonce` and `senderFingerprint` are not, because they are read before any key is derived. Tampering with them can leave a bundle undeliverable, but can't expose its content. An observer can see that a bundle exists, but learns nothing about the content; whether they can tell who sent it is covered under *Sender Anonymity*.

### Encrypted Payload (only the recipient can read)

| Field | Present when |
|---|---|
| `message` | Always — the actual message bytes |
| `prekeyBatch` | Sender is out of prekeys and needs new ones from the recipient |
| `shardOperations` | A vault shard is being distributed, replaced, or returned |
| `custodyManifest` | A list of shard IDs the recipient should confirm |
| `expectedShards` | Removed 2026-09-27 (`bugs.md` Bug 141); ignored when an older build sends it |
| `identityChallenge` | An identity verification request |

All of these travel inside the same AES-GCM operation — one key, one tag, one atomic decryption.

**Why not put the prekey batch in the plaintext envelope?** It used to be there. Moving it inside the ciphertext hides prekey public keys and their count from passive observers, eliminating a relationship-graph leak.

---

## Encryption Modes

Each bundle is labelled with a **mode** that tells the recipient exactly which key derivation to use. There is no guessing or fallback — if the mode is unknown, the bundle is rejected with a clear error rather than a cryptic decryption failure.

### Forward Secret + Hybrid PQ (`forwardSecret`)

The strongest mode. Used when both parties have exchanged keys via UWB proximity.

**How the session key is derived:**
- Sender generates a throwaway (ephemeral) key pair, used for this message only
- Sender performs ECDH with the recipient's *prekey* (a one-time public key, not the long-term identity key)
- The ML-KEM shared secrets from the original UWB exchange are folded in
- HKDF-SHA256 combines everything into a 256-bit session key

The prekey is consumed after opening — it cannot be reused. Even if an attacker records this bundle and later compromises both parties' long-term keys, they still cannot derive this session key. The ephemeral key is gone; the prekey is gone.

The ML-KEM component means the session key is also resistant to quantum computers (harvest-now-decrypt-later attacks).

When the recipient's prekey also carries an ML-KEM-1024 key of its own, the session key depends on one more secret: the sender encapsulates to that key for each message, and the recipient deletes it with the prekey. The mode value is unchanged. See *Post-Quantum Resistance* below.

### Forward Secret, Classical (`forwardSecretNoPQ`)

Same as above but without ML-KEM. Used when the recipient's quantum key material is unavailable (not yet exchanged, or damaged). The ephemeral + prekey path still provides full forward secrecy against classical attackers. Old builds that receive this mode see an explicit "unsupported" error rather than a cryptic failure.

### Long-Term Fallback + Hybrid PQ (`longTermFallback`)

Used when prekeys are exhausted. The session key is derived from both parties' long-term identity keys (ECDH is symmetric — both sides arrive at the same value) plus the ML-KEM shared secrets. No ephemeral key is involved, so this mode does not provide forward secrecy. A bundle encrypted here is protected as long as both long-term private keys remain secure. The ML-KEM component still guards against quantum attackers.

A bundle in this mode always carries a fresh prekey batch inside the ciphertext, so the next message can return to the `forwardSecret` path.

### Long-Term Fallback, Classical (`longTermNoPQ`)

Same as above but without ML-KEM. Used when prekeys are exhausted AND the recipient's quantum key material is unavailable. Offers the same properties as standard ECDH encryption. Old builds see an explicit "unsupported" error.

---

## Security Properties

### Authentication and Tamper Detection

AES-256-GCM produces a 128-bit authentication tag that covers both the ciphertext and the Additional Authenticated Data (AAD). The AAD is `version ∥ secrecyContext` (sorted-key JSON, deterministic). Any modification to the content or the AAD — mode, ephemeral key, prekey ID, version — causes the tag check to fail immediately. No plaintext is ever returned from a failed bundle.

### Forward Secrecy

In `forwardSecret` and `forwardSecretNoPQ` modes, the ephemeral private key and the recipient's prekey private key are both destroyed after the message is opened. An attacker who compromises both devices' long-term keys at any point in the future cannot retroactively decrypt these messages.

### Post-Quantum Resistance (HNDL)

"Harvest now, decrypt later" is an attack where a passive observer records encrypted traffic today and decrypts it once a quantum computer is available. Bundles in `forwardSecret` and `longTermFallback` modes fold ML-KEM (a NIST-standardised post-quantum key encapsulation mechanism) shared secrets into the session key alongside ECDH. Breaking the session key requires breaking both the classical and quantum-resistant components — a quantum computer alone is not enough.

The ML-KEM secrets come from the original UWB proximity exchange. They are device-bound, never transmitted after the exchange, and encrypted at rest under the local DB key.

Those secrets last as long as the pairing, so on their own they leave the forward secrecy of a message classical: someone who records bundles, later takes those secrets from a phone, and has a quantum computer could recover the ECDH part too. A prekey that carries an ML-KEM-1024 key of its own closes this. The sender encapsulates to that key for each message and the session key depends on the result, and the key is deleted with the prekey, so a message opened and deleted stays closed even to a quantum computer. This holds for a prekey issued with such a key to a pairing that holds the exchange's ML-KEM secrets, on builds that support it. A message to any other prekey keeps the properties described above. See `PQ_FORWARD_SECRECY.md`.

### Sender Anonymity

A bundle tells its recipient who sent it in one of two ways, depending on the pairing.

**Routing tag: pairings made in person on 2.0.1 or later.** The exchange gives both phones a shared 32-byte routing key. The recipient's slot carries `routingTag = HMAC-SHA256(routingKey, "occulta-pairing-routing-tag-v1" ∥ nonce)`, and the recipient matches it against the routing key of each contact. When every recipient has a routing key, `senderFingerprint` is random bytes, so knowing the sender's public key says nothing about the bundle. Testing a bundle for its sender takes the routing key, which only the two paired phones hold. Someone who extracts it from either phone can recognise that pairing's bundles, including ones captured earlier.

**Identity fingerprint: every other pairing.** `senderFingerprint` is `SHA-256(senderPublicKey ∥ nonce)`. It uses no secret: **anyone who has the sender's public key, which every contact of theirs does, can test a bundle and confirm who sent it**, including bundles captured before they had the key. Without the key, an observer can neither identify the sender nor link two bundles, because the nonce is new each time. The fingerprint doesn't reveal the content or the recipient, and doesn't allow forgery.

Who can recognise the sender, by recipient:

| Bundle sent to | Recognisable by |
|---|---|
| A contact paired in person on 2.0.1 or later | Only a holder of that pairing's routing key |
| A contact paired before 2.0.1 | Anyone with the sender's public key, until the two pair again in person. Updating the app doesn't change it |
| A group with at least one member whose pairing has no routing key | Anyone with the sender's public key, for the whole bundle |
| An introduction-card contact | Anyone holding the card key the bundle is sent under, which for the card's issuer is in the card file. The fingerprint uses that key, not the identity key |

A slot whose pairing has no routing key carries a random `routingTag` of the same size, so the field doesn't show which members of a mixed group lack one. Card conversations have no routing key and are specified separately (`Docs/Features/Introduction Cards/SPEC.md` §4.3).

Bundles already sent keep the form they were sent in. Background and status of the remaining cases: `Docs/Features/Secure Mode/bugs.md` Bug 196, and step 17a in `Docs/v2.0.0/HARDENING_STEPS.md`.

### What the Plaintext Reveals

Prekey batches, shard operations, and other structured payloads are all inside the ciphertext. Contact names, payload types and prekey counts can't be read. Sizes can, and not everything inside is padded to a fixed size, so a size can hint at what a bundle carries. An observer can see:

- that a bundle exists, its protocol version, its size and the size of each slot
- how many recipients it has, in the group format
- each recipient's key-exchange mode, so whether that slot is forward secret or a fallback, and the ID of the prekey used
- the sender, but only as described under *Sender Anonymity*

The mode also says something about shards. In the group format a shard travels only in a slot sealed to a one-time prekey, so a long-term fallback slot is known to carry none.

### Version Pinning

Unknown `version` or `mode` values are decoded as `.unsupported` and rejected before any key derivation is attempted. This prevents older builds from silently misinterpreting a bundle encrypted with a newer scheme.

---

## Key Exchange Prerequisite

The hybrid PQ modes (`forwardSecret`, `longTermFallback`) require that both parties have previously completed a UWB proximity key exchange. That exchange produces:
- Each party's long-term P-256 identity public key (stored in the contact record)
- ML-KEM shared secrets from mutual encapsulation (stored encrypted under the local DB key)
- An initial prekey batch from each party

Without a prior exchange, the app falls back to the NoPQ modes. If quantum material is lost or damaged (e.g. after a Secure Mode deactivation cycle predating Bug 30's fix), re-exchange restores it.

---

## Protocol Version

The current wire version is `v3fs`. The version tag is included in the AAD so it cannot be stripped or downgraded without breaking the authentication tag.

| Version | Description |
|---|---|
| `v1` | Long-term SE key only. No forward secrecy. Legacy. |
| `v2` | Ephemeral key path. Never shipped. |
| `v3fs` | Per-contact consumed prekey batches. Current. |

---

## Compatibility

| Sender → Receiver | Result |
|---|---|
| Current → Current | All four modes supported |
| Current (NoPQ) → v1.7.0 | `unsupportedMode` error on receiver (explicit, not CryptoKitError) |
| v1.7.0 → Current | Hybrid modes work; classical legacy bundles work |
| Either → Unknown build | Rejected at version or mode check |

If a contact is on an old build that cannot open a NoPQ bundle, the solution is for both parties to update — or, to restore quantum key material via re-exchange so hybrid modes can be used again.

---

## Known Bugs

Detail lives in `Docs/Features/Secure Mode/bugs.md`; this is the subset that concerns bundles and prekeys.

| Bug | Summary | Status |
|---|---|---|
| 82 | A contact identity-key change makes earlier messages from that contact undecryptable | Open (split into 82a/82b) |
| 83 | A contact who downgrades below 1.10.2 stops receiving our forward-secret group messages | Open |
| 152 | A trustee who has used up the owner's prekeys never confirms a backup-key piece | Fixed 2026-09-29 |
| 155 | An identity challenge makes each side generate a fresh prekey batch while the other still has keys | Open — fix decided (group-format challenges, D3) |
| 156 | Unused prekeys are never removed from the Secure Enclave | Fixed on the stage 1 branch; residual open, needs a decision (lost-message keys in a batch still in use) |
| 157 | Using any of our prekeys clears the pending batch, even one from an older batch | Fixed on the stage 1 branch |
| 158 | A sender whose clock moves backwards can lose forward secrecy with a contact indefinitely | Fixed on the stage 1 branch (batch IDs); senders on older builds keep it |
| 159 | A fresh prekey batch is generated before the bundle has passed every check | Fixed 2026-10-08 |
| 160 | No test exercises the real prekey replenishment trigger | Fixed 2026-10-08 |
| 161 | A contact's sealed prekey record changes size with their message activity | Fixed on the stage 1 branch |
