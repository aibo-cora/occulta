# Post-Quantum Forward Secrecy — Design

**Status:** Built, stages 1 to 6 (commit IDs in §14). Device timing on an iPhone 11 is pending (stage 7). Release: to be
chosen by the owner. One question outside this design stays **open, needs a decision** (§13).
**Related:**
- `Docs/Features/Crypto/bundle.md`: the bundle modes and their properties.
- `Docs/Features/Bundle/SPEC.md` and `STREAMING_SPEC.md`: the wire format this changes.
- `Docs/Features/Prekey Continuity/DESIGN.md`: prekeys as Enclave blobs in the sealed record (D9), the batch, the
  last-resort key (§3.1), refill and append (§3.3), the fixed-size record (Bug 161). Everything here builds on it.
- `Docs/Features/Group Messaging/SPEC.md`: the slot format.
- `Docs/Features/Introduction Cards/SPEC.md` §4.3: the card bootstrap layer, the one place a slot carries an ML-KEM
  ciphertext today.
- `Docs/Audit/CRYPTO_REVIEW_CHECKLIST.md`: §11 is this design's review in that format.

---

## 1. The gap

A forward-secret bundle's session key is HKDF over two kinds of secret:

- **An ECDH output** between the sender's ephemeral P-256 key and the recipient's one-time prekey. Both private keys
  are gone once the message is opened. This is what gives forward secrecy.
- **Two ML-KEM-1024 shared secrets** from the in-person exchange (`QuantumKeyMaterial`). They are made once per
  pairing, reused for every message, and kept on both phones, sealed under the local DB key. This is what gives
  resistance to a quantum computer.

Each covers one adversary, and neither covers both at once:

| Adversary | Today |
|---|---|
| Records bundles, later has a quantum computer | Protected: the ML-KEM secrets were never on the wire |
| Records bundles, later seizes a phone | Protected for opened messages: the prekey and ephemeral keys are gone |
| Records bundles, later seizes a phone **and** has a quantum computer | **Not protected.** The phone gives the ML-KEM secrets; Shor's algorithm gives the P-256 ECDH from the public keys in the bundle |

So forward secrecy is classical only. This is the "Messages copied in transit, phone seized later" row of
`Docs/v2.0.0/PROTECTION_ASSESSMENT.md`, against an adversary that also has a quantum computer. CNSA 2.0 (ML-KEM-1024)
is the target that NSA's 2026-12-02 advisory asks to reach sooner. Signal (PQXDH, then SPQR) and Apple (PQ3) close the
same gap the same way: a fresh KEM key per prekey or per ratchet step, deleted after use.

## 2. Goal and non-goals

**Goal.** A message sealed to one of our one-time prekeys can't be opened once that prekey is deleted, even by an
adversary who holds every recorded bundle, the pairing's static ML-KEM secrets, both phones' long-term keys and a
quantum computer.

**How.** Each one-time prekey, and each last-resort key, gets a second half: an ML-KEM-1024 key. Its 64-byte seed is
kept in the contact's sealed record, encrypted under a key that only the prekey's own Enclave P-256 half can derive
(§3.5, D-PQ2). A sender encapsulates to it for
every message and puts the ciphertext in the slot. The receiver decapsulates and folds the secret into the session key,
and deletes both halves together when the prekey is consumed.

**Non-goals.**
- **Post-compromise security.** No ratchet, for the reasons in Prekey Continuity §4.2.
- **Post-quantum signatures.** The slot's ephemeral-key signature stays ECDSA (§11, 4.7).
- **The long-term path.** A long-term slot has no prekey to carry a KEM key. It keeps its static ML-KEM secrets (§8).
- **Classical-only pairings and phones below iOS 26.** Unchanged (§7.4).

---

## 3. Key derivation

### 3.1 The combiner

For a slot sealed to a prekey that has an ML-KEM half:

```
ecdh   = ECDH(ephemeral, prekey), X9.63-KDF with SHA-256, 32 bytes          (as today)
ssKEM  = ML-KEM-1024.Decaps(prekey's ML-KEM half, kemCiphertext), 32 bytes  (sender: from Encaps)
s₁, s₂ = the pairing's two exchange ML-KEM secrets, sorted bytewise         (as today)

IKM  = ecdh ‖ ssKEM ‖ s₁ ‖ s₂                       128 bytes, every part fixed-length
salt = ephemeralPublicKey XOR prekeyPublicKey       65 bytes                   (as today)
info = "Occulta-v3-hybrid-pq-fs-kem-transport-2026" ‖ SHA-256(kemCiphertext)
key  = HKDF-SHA256(IKM, salt, info, 32 bytes)
```

It is `Manager.Key.forwardSecretSessionKey` with one more 32-byte secret and its own info string. The new function
takes plain `Data` and returns a `SymmetricKey`, so it lives with the other pure derivations and is pinned by interop
vectors. `ssKEM` arrives as `Data`, so the production key and a test key go through the one function, as the P-256
half does today (`ForwardSecretDerivationEquivalenceTests`).

### 3.2 Why each input is there

- **`ecdh`** keeps today's classical security. If ML-KEM fell, a message would still be as safe as today.
- **`ssKEM`** gives the forward secrecy against a quantum adversary. Its private key is deleted with the prekey.
- **`s₁ ‖ s₂` stay in.** Decided 2026-12-03 (D-PQ7). They cost nothing, since every pairing that gets ML-KEM halves
  holds them (§7.1). And they do two things the per-message secret doesn't:
  - **They authenticate the pairing against a quantum adversary.** The slot's signature over the ephemeral key is
    ECDSA, which a quantum computer forges. A slot that opens without the static secrets can't be built by anyone who
    wasn't at the exchange. This includes the batches that carry the ML-KEM public keys: they ride inside slots sealed
    with the static secrets, so a quantum adversary without them can't substitute a key of their own.
  - **They are a second post-quantum secret** if the per-prekey key is ever weak, for example through a flaw in the
    ML-KEM implementation.
- **`SHA-256(kemCiphertext)` in `info`.** It binds the ciphertext to the key, the same pattern as the Enclave-bound
  local keys (`Key+Manager.swift`, `info ‖ SHA-256(c)`). FIPS 203's shared secret already depends on the encapsulation
  key, so the public key isn't hashed in as well. Doing that would cost the receiver a public-key derivation from the
  seed on every open.
- **A new info string**, distinct from `kHybridFSTransportKeyInfo`, `kHybridTransportKeyInfo` and every other label, so
  no PQ-FS key can equal a key from another path even if its inputs did.

### 3.3 Which derivation a slot uses

**The receiver decides from its own record and from whether the slot carries `kemCiphertext`.** The slot's
`prekeyID` names a prekey in the record, or derives from a last-resort key in it. Then:

| The key has an ML-KEM half | The slot carries `kemCiphertext` | Derivation tried |
|---|---|---|
| no | either | today's only |
| yes | yes, 1,568 bytes | §3.1 only |
| yes | no | today's only: the sender is on an older build (§7.2) |
| yes | yes, any other length | none: the slot is malformed and doesn't open |

Every slot this build writes carries the field, real or filler (§4.2), and no older build writes it. So its absence
means the sender predates this design, which includes a contact who has downgraded.

- **No new mode value.** A PQ-FS slot keeps `mode = .forwardSecret`, so there is no new mode for old builds to reject.
- **One derivation per slot.** Exactly one derivation is tried, chosen before any key work, so this keeps the rule in
  `OccultaBundle.Mode`: no trial decryption and no fallback on receive.
- **The field's presence is not authenticated, and doesn't need to be.** It can't steer a message to a weaker path:
  - **Stripping it** from a slot sealed with §3.1 makes the receiver derive today's key, which isn't the key the slot
    was sealed with. The slot doesn't open and consumes nothing (§4.3). An adversary who can strip the field can drop
    the bundle, so this gives them nothing new.
  - **Adding it** to a slot from an older build has the same result.
  - **Only the sender chooses the path,** from whether the key in its batch has `kemPublicKey`. The batch travels
    inside a sealed slot, so no one on the path can change that choice.
- **A message from an older build to a key with an ML-KEM half** opens, with classical forward secrecy only. Both
  halves are consumed as usual. That is the most the sender could give, and it is the same message it would have sent
  to a key without one.

**Sender rule.** An inbound key with an ML-KEM public key is always sealed to with §3.1. A sender that can't do that
(no provider, or the pairing's static secrets are unreadable) skips such keys for that contact and seals as it does
for a contact whose keys have run out. It never seals one of them the old way, and it never leaves the field out of a
slot. §7.1 makes the skip unreachable in practice: such keys are only issued to pairings that hold the static secrets,
which needs ML-KEM on both phones.

### 3.4 Pair-key pairings

The slot key of a pair-key pairing is `RoutingKey.bind(derivedKey, routingKey)`. That stays as it is, with `derivedKey`
now from §3.1. The routing key comes from the static ML-KEM secrets and gives no forward secrecy of its own; `ssKEM` is
what changes that. The routing tag, the slot proof and the pair signing key's signature over the ephemeral key are
unchanged.

### 3.5 Storing our ML-KEM half

**Decided 2026-12-03 (D-PQ2), by the owner's explicit sign-off under D9's rule for software keys:** the ML-KEM half is
a software key whose seed is wrapped by the prekey's Enclave P-256 half, not a CryptoKit Enclave ML-KEM key.

**Generating one**, for each one-time and last-resort key in a batch:

```
seed   = 64 random bytes (FIPS 203's d ‖ z); the key is CryptoKit's software MLKEM1024.PrivateKey from it
R      = the public point of a throwaway P-256 key, 65 bytes; its private scalar is discarded at once
wrap   = HKDF-SHA256(IKM  = ECDH(the prekey's Enclave P-256 half, R),
                     salt = the prekey's P-256 public key,
                     info = "Occulta-prekey-kem-seed-wrap-v1" ‖ prekeyID, 32 bytes)
sealed = AES-GCM(wrap, seed, AAD = prekeyID ‖ R)                  12 + 64 + 16 bytes
stored = R ‖ sealed                                               157 bytes, next to the P-256 blob
```

**Opening a slot** unwraps the seed with one more Enclave ECDH against `R`, rebuilds the key, decapsulates and drops
it. **Sending our pending batch** unwraps each seed to derive its public key, which isn't stored, as the P-256 public
key isn't.

**Why each part is there:**
- **The P-256 half wraps it.** The two halves then share one custody: the seed can only be recovered on this phone,
  while it is unlocked, and only while the P-256 blob is still in the record. Deleting a prekey's entry deletes both.
- **`R` is random, never the generator.** An ECDH against the generator gives back the public key (Bug 171). `R`'s
  scalar is discarded, so only the Enclave half can compute the shared point.
- **`prekeyID` in `info` and the AAD.** A sealed seed moved to another entry doesn't unwrap.
- **A new info string,** distinct from every other label (§11, 4.3).

**What this gives up against an Enclave ML-KEM key:** the private key is in app memory while a batch is generated,
while our pending batch is sent and while a slot is opened. An attacker running code in the app at those moments could
copy it. Such an attacker can already ask the Enclave to open any message not yet opened, and the app holds the ECDH
output, the exchange ML-KEM secrets and session keys in memory the same way today. The seed, the expanded key and
`ssKEM` are `Data` owned by `PrekeySecretsManager`, which zeroes them after use.

**What it gains:** about 157 bytes a key instead of 1.9–4.8 KB, a record size that doesn't depend on a device
measurement (§5.2), and no Enclave ML-KEM API, so the half works the same wherever software ML-KEM exists.

---

## 4. Wire changes

### 4.1 The prekey batch

`OccultaBundle.WirePrekey` gains one optional field:

```
WirePrekey { id, publicKey, kemPublicKey? }   // kemPublicKey: ML-KEM-1024 encapsulation key, 1,568 bytes
```

- **All or none.** A batch carries `kemPublicKey` on all 15 one-time keys and its `lastResort`, or on none.
- **Older builds** ignore the unknown key (synthesized `Codable`). A batch without it encodes byte for byte as today,
  so the existing interop vectors don't change. New vectors cover a batch that carries it.
- **On accept** (`PrekeyBookkeeper.accept`), a batch is malformed and dropped whole if it is mixed, or if any
  `kemPublicKey` is not 1,568 bytes or fails `MLKEMKeyCheck.isValidEncapsulationKey1024` (FIPS 203 §7.2). CryptoKit's
  parser checks only the length (`MLKEMKeyCheck.swift`), so the check belongs where the key arrives, not at first use.

The batch travels where it does today, inside the slot (`RecipientPayload.prekeyBatch`), so an observer sees neither
the keys nor their count.

**The exchange's first batch** (`PairingOffer`) carries ML-KEM halves when both phones advertise the capability in the
exchange, the way the `pairing` field advertises pair keys. `RoutingKey.batchDigest` gets a second layout under a new
domain, `"occulta-pairing-batch-v2"`, used only when the batch carries ML-KEM halves. Each key's `kemPublicKey` follows
its public key, with a UInt16 length in front. The v1 layout and its vectors are unchanged. The digest is in the
transcript the comparison words come from, so swapping or stripping an ML-KEM key in the exchange changes the words.

**How the exchange advertises it (decided 2026-12-03).** A phone with ML-KEM sets one optional field, `kemPrekeys: true`, in
its discovery message and in no other. It is encoded only when true, so a phone without ML-KEM sends the same bytes as
before, and an older build ignores the key. Both discovery messages are in the transcript, so removing or adding the
advertisement changes the words. Each phone makes its first batch when the exchange's steps begin, after the peer's
discovery message has arrived, with halves only if both advertised. A peer's first batch that carries halves is refused
unless both advertised, or if it is mixed or a half fails the modulus check: one rule on both sides, so the two digests
agree. A batch with halves is digested with the second layout, one without with the first.

### 4.2 The slot

`OccultaBundle.Recipient` gains one field:

```
Recipient { secrecyContext, wrappedPayload, routingTag?, kemCiphertext? }   // kemCiphertext: 1,568 bytes
```

- **Real** in a slot sealed with §3.1.
- **Filler of the same size in every other slot this build writes:** long-term slots, slots sealed to a key without
  an ML-KEM half, card slots, and slots to recipients on older builds. A mixed group then doesn't differ by slot, as
  Bug 196 requires of `routingTag` (its "encoded lengths match" pin).
- **The filler must look like a ciphertext, not like random bytes.** An ML-KEM ciphertext is compressed coefficients:
  1,024 values of 11 bits and 256 values of 5 bits. Compressing uniform values mod q = 3,329 into 2¹¹ buckets fills
  some buckets twice as often as others, so random bytes are statistically distinguishable from a real ciphertext,
  given enough samples. The filler: draw each coefficient as `Compress_d(x)` for uniform `x` in [0, q) and pack it
  as FIPS 203 does. A real ciphertext is computationally indistinguishable from that (Module-LWE). It is about twenty
  lines of pure code in `OccultaFormats`, needs no ML-KEM, and so runs the same on every OS (D-PQ5, decided).
- **Older builds** ignore the field: every shipped `Recipient` decoder is keyed and drops unknown keys. A test decodes a
  new slot with the previous release's decoder.
- **Only its presence is read before decryption,** and only for a key that has an ML-KEM half, to choose the derivation
  (§3.3). Its bytes are used only in that derivation.

**Rejected: the card bootstrap's layout,** where the ciphertext rides inside `wrappedPayload` under a classical outer
key (Cards SPEC §4.3). It hides the ciphertext, so filler could be random bytes. But it changes `wrappedPayload`'s
format, which older builds would fail to parse, so slots to them would need a different shape and padding to match.
It also costs an extra AEAD layer on every slot, and §3.3's rule would have to tell older senders apart by the inner
format instead of by the field. It hides the ciphertext only from an observer without a quantum computer, to whom it
is already meaningless. Rejected in D-PQ4.

### 4.3 AAD

**Unchanged:**
- **The outer AAD,** `computeAdditionalAuthentication(version:secrecy:) ‖ blind`, and the streamed body's `headerAAD`.
- **The slot's AAD,** `blind`.
- **The ephemeral-key signature's payload,** `"occulta-sender-ephemeral-v1" ‖ ephemeralPublicKey`. No signing domain
  changes.

`kemCiphertext` is bound through the key instead (§3.1, `SHA-256(kemCiphertext)` in `info`). A changed ciphertext
derives a different key, so the slot doesn't open, and a slot that doesn't open consumes nothing. So a copy of a bundle
with an altered ciphertext can't use up the prekey the genuine bundle needs, which is the property Bug 181's fix
established for the header. ML-KEM's implicit rejection returns a pseudo-random secret for a bad ciphertext, not an
error, so the failure is the same generic AEAD failure as any other slot that isn't ours.

### 4.4 Version bytes

None change. The wire `version` stays `0x04` (inline) or `0x0A` (streamed), and readers keep rejecting everything
else. There is no new capability tier either (§7.1).

---

## 5. Size budget

ML-KEM-1024's public key and ciphertext are each 1,568 bytes. Today's group envelope is JSON in a cleartext TLV
section, so a `Data` field is base64. A batch is also inside `RecipientPayload`, which is JSON sealed into
`wrappedPayload`, so it is base64-encoded twice.

### 5.1 Per message

| | Raw | On the wire |
|---|---|---|
| `kemCiphertext`, every slot | 1,568 B | ≈ 2.1 KB (base64 plus key) |
| ML-KEM keys of one batch (15 + last-resort) | 25,088 B | ≈ 33.7 KB in `RecipientPayload`, ≈ 45 KB after the envelope's base64 |
| One-to-one message, no batch riding | | **+2.1 KB** |
| One-to-one message, batch riding | | **+47 KB** |
| 32-member group, no batches | | +67 KB |
| 32-member group, a batch in every slot (worst case) | | +1.5 MB |

A pending batch rides every message to that contact until they use a key from it (Prekey Continuity §3.3), so a
contact who doesn't reply sees +47 KB on each message until they do. A batch-carrying slot is ~45 KB larger than one
without, where today the difference is a couple of kilobytes (D-PQ9). The envelope is capped well above this: the
streamed reader takes up to 8 MiB of sections (`STREAMING_SPEC.md` §5.2), and a full 32-slot worst case is about
1.5 MB.

### 5.2 The fixed-size sealed record

The prekey record is padded to a fixed 16 KiB for every contact, so its size says nothing about activity (Bug 161).
Its worst case is 15,874 bytes today. ML-KEM halves add:

| | Count at the limits | Size |
|---|---|---|
| Our wrapped ML-KEM seeds (`maxOwnKeys`, §3.5) | 48 × 157 B | ≈ 7.5 KB |
| Their ML-KEM public keys (2 batches × 15 + last-resort) | 31 × 1,568 B | ≈ 48.6 KB |
| Today's worst case | | 15.9 KB |
| **Worst case** | | **≈ 72 KB, before the codec's framing of the new fields** |

Notes on the table:
- **No device measurement sets it.** Every part is a fixed size (§3.5). The record stays one fixed size for every
  contact, so the capacity is the worst case for every row: **80 KiB** under the rule below (D-PQ1, decided).
- **The rule:** the worst case rounded up to the next 16 KiB, keeping at least 2 KiB to spare. The existing
  worst-case test enforces it, as it does the 16 KiB today: it builds the record at every limit at once, and the codec
  throws past capacity, never trims.
- **Our own ML-KEM public keys aren't stored.** They are derived from the unwrapped seed when the pending batch is sent, as the
  P-256 ones are (stage 1). That takes 16 Enclave ECDHs to unwrap the seeds.
- **The cost:** at 80 KiB a row, 100 contacts take 8 MB and 1,000 take 80 MB. Enclave ML-KEM keys (the option D-PQ2
  rejected) would have made it 160–320 KiB a row. Every consumption rewrites the row
  and checkpoints the WAL, so each message opened writes the whole record again (D-PQ1, D-PQ2, D-PQ3).

The limits themselves don't change. A key is one entry with two halves, so `maxOwnKeys`, `maxInboundKeysPerBatch`,
`maxInboundBatches` and eviction count it once, and evicting or sweeping it removes both halves.

---

## 6. Enclave cost

**Measured 2026-12-03** on a Mac with an Apple M2 Pro.
- **Simulator:** iPhone 17 Pro, iOS 27.2, five runs. The Simulator uses the Mac's Enclave.
- **Native:** a macOS command-line build on the same Mac, three runs.
- **Keys:** `SecureEnclave.MLKEM1024.PrivateKey(accessControl:)`, with the access control of
  `PostQuantumProvider.generatePersistentKeyPair`.

These were measured for D-PQ2, before it was decided. Under §3.5 the ML-KEM half is a software key, so the Enclave
ML-KEM rows below are the rejected option's costs. What applies now is under "What follows".

The Simulator was measured with a temporary test, not committed. Its code is the measurement to add to
`PrekeyGenerationMeasurementTests` (§12).

| | Simulator | macOS native |
|---|---|---|
| 16 Enclave ML-KEM-1024 keys | 7.2–12.9 ms (median 0.44–0.57 ms a key) | 38–42 ms (median 2.4–2.6 ms a key) |
| 16 Enclave P-256 keys, same runs | 16.7–28.2 ms | 118–153 ms |
| `dataRepresentation` (the blob) | **4,788 B** | **1,873 B** |
| Public key from blob, ×16 | 5.2–8.9 ms | 5.3–6.5 ms |
| Encapsulate (software, the sender), ×16 | 0.5–1.1 ms | 0.5 ms |
| Decapsulate from blob, ×16 | 6.4–12.2 ms (0.4–0.8 ms each) | ≈ 50 ms (≈ 3 ms each) |

What follows, under §3.5:
- **Generation.** A batch makes 16 Enclave P-256 keys as today, plus 16 software ML-KEM keys and 16 more Enclave ECDHs
  to wrap their seeds. A batch is generated on the receive path, on the main actor (Prekey Continuity §4.1). The
  iPhone 11 is the oldest phone that runs iOS 26. Its number decides whether generation has to move off the main
  actor, as D4 left open for the P-256 half.
- **Opening a slot** adds one Enclave ECDH (median 0.6 ms on a device, Prekey Continuity's D9 table) and one software
  decapsulation. Only a slot naming one of our keys gets that far, and a bundle has at most `Group.slotCount` = 32
  slots. So a crafted bundle repeating one of our prekey IDs costs at most 32 of each, as it costs at most 32 ECDHs
  today.
- **Sending** adds one software encapsulation per forward-secret slot, about 0.03–0.07 ms each.
- **Not measured yet on a device:** software ML-KEM-1024 key generation and decapsulation, and the extra ECDHs, on an
  iPhone 11 with no real data (`project_phones_hold_real_data`). They set the generation and opening times, not the
  record size. The Simulator figures under §3.5 are below.

**Measured 2026-12-03, stage 3: the software halves (§3.5), Simulator.** iPhone 17 Pro, iOS 26.2, on the same Mac (Apple
M2 Pro); the Simulator uses the Mac's Enclave. `PrekeyGenerationMeasurementTests.measureKEMHalves`, attached as
`prekey-kem-measurement.txt`: ten runs of a batch of 16 (15 one-time keys and a last-resort key), median and range.
These are **Simulator** numbers, not an iPhone's. The first column is the test build as it runs, **Debug (`-Onone`)**,
so the Swift code in it is unoptimized; the second is the same test with `SWIFT_OPTIMIZATION_LEVEL=-O`. Two runs on a
busy Mac differ by a few milliseconds in the rows that call the Enclave (the second row's median was 6.6 ms in one Debug
run and 11.2 in another); read them as orders of magnitude.

| | Debug, median (range) | Optimized, median |
|---|---|---|
| 16 Enclave P-256 keys (today's generation) | 18.3 ms (13.9–28.3) | 19.8 ms |
| 16 ML-KEM halves for those keys: seed, key, one Enclave ECDH and the wrap, blob rebuilt each time | 13.1 ms (12.5–13.7) | 12.6 ms |
| The same 16 halves with software P-256 halves, no Enclave | 10.1 ms (10.1–10.2) | 9.9 ms |
| Deriving a pending batch's 16 public keys (16 unwraps), on every send | 11.2 ms (7.1–17.1) | 7.1 ms |
| Opening a slot: blob rebuilt, unwrap and decapsulation (160 samples) | 0.48 ms (0.43–0.89) | 0.44 ms |
| A slot's whole key through the receive path, key without a half (today's), blob rebuilt (160 samples) | 0.31 ms (0.26–0.60) | 0.28 ms |
| The same for a key with a half: the second ECDH, the unwrap, the decapsulation and the combiner (160 samples) | 0.71 ms (0.60–1.10) | 0.65 ms |
| One encapsulation, key parsed (160 samples) | 0.03 ms (0.03–0.04) | 0.03 ms |
| One ciphertext filler (160 samples) | 0.39 ms (0.35–0.69) | 0.02 ms |

- **Which rows optimization doesn't change.** Every row but the last is dominated by system code: CryptoKit's ML-KEM and
  P-256, and the Enclave's ECDH and key creation. Their Debug and optimized figures agree within the run-to-run noise.
- **Opening a slot to a key with a half** (stage 4) costs 0.7 ms against 0.3 ms for a key without one, 0.4 ms more.
  A crafted bundle that repeats one of our prekey IDs in all 32 slots costs at most 32 of each: about 23 ms against
  10 ms, on this Mac. The receive path does the same work at every depth.
- A batch's halves cost about as much as the P-256 keys it already makes, so generation roughly doubles: about 20 ms to
  about 33 ms on this Mac.
- **The filler** is the one row of our own Swift code, so it is the one the build changes. As first written it took
  1.76 ms Debug. Drawing its randomness a 64-bit word at a time took that to 1.46 ms, so the system generator's 1,600
  separate calls were not the cost. Packing whole values through a bit buffer instead of bit by bit took it to
  0.39 ms Debug, byte for byte the same output, and **0.02 ms optimized, the cost of an encapsulation**. The shipped app
  is an optimized build. A slot with filler therefore costs about what a slot with a real ciphertext does; the Debug
  figure is 13 times it, which a test run sees and a user doesn't. An iPhone 11's figure is stage 7's, with the others.

---

## 7. Negotiation

### 7.1 No new tier

The two optional fields carry everything either side needs, so `maxBundleVersion` gains no tier and no byte table
changes:
- **The sender** learns from the batch. A key with `kemPublicKey` was issued by a build that reads `kemCiphertext`.
- **The receiver** learns from the slot (§3.3). A slot without `kemCiphertext` was sealed by an older build, and opens
  the old way, even when its key has an ML-KEM half.

A tier would only have told the receiver the second fact in advance, so that it could withhold ML-KEM halves from
contacts who would ignore them. It also couldn't do that reliably: a capability recorded from past messages can't say
which build sealed this slot, and the slot itself can. With no tier, no release has to be tied to this design by app
version.

**We issue ML-KEM halves to a contact only when both hold:**
1. this phone has ML-KEM (`PostQuantumProviderFactory.create()` is non-nil);
2. the pairing holds valid exchange ML-KEM secrets, **or** the batch is the one in Carol's introduction to a card
   (§7.3). Carol doesn't hold both secrets yet when she imports a card, but Bob always does before he seals to her.

Otherwise the batch is P-256 only, as today. The rule is evaluated per batch, and a batch never mixes the two. The
contact's build is not part of it. So a contact still on an older build, with exchange ML-KEM secrets from an
exchange on iOS 26, gets ML-KEM halves that it ignores until it updates. That costs about 45 KB in each slot carrying
a batch to them, and the halves sit in their record, which is a fixed size anyway. Holding back from such contacts was
rejected (D-PQ14).

### 7.2 Older contacts

| | Sender on this build | Sender on an older build |
|---|---|---|
| **Recipient on this build** | Everything here | We issue them ML-KEM halves under §7.1, which they ignore. Their slots carry no `kemCiphertext`, so they open the old way (§3.3), with classical forward secrecy only. Our slots to them carry filler, which they ignore |
| **Recipient on an older build** | Their batches carry no ML-KEM halves, so we seal as today, with filler in the field | Unchanged |

**The first PQ batch.** Our first batch to a contact after the migration pass (§9) carries ML-KEM halves. It is made
at the usual refill trigger (Prekey Continuity §3.3), not ahead of it (D-PQ8). The
contact seals with them once it is on this build and has used up its older keys from us. Keys are used oldest first,
so that can be up to 20 messages later (D-PQ8).

**A contact who downgrades** seals to the remaining keys the old way, with no `kemCiphertext`, and those messages open
under §3.3 with classical forward secrecy only. If the contact updates again, its messages to the keys that are left go
back to §3.1. No message is lost either way. This covers only the contact's build. This phone going back to an older
build is §9's step 6.

### 7.3 Introduction cards

**Decided 2026-12-03 (D-PQ11): Carol's introduction batch carries ML-KEM halves,** so card contacts get post-quantum
forward secrecy from Bob's first reply, as people who met in person do from their first batch (§4.1).

- **Carol's bootstrap slots** are unchanged. They are sealed to Bob's card agreement key, not to a prekey, so they get
  no per-message ML-KEM and carry filler in `kemCiphertext`. They are labelled Standard Encryption, as now.
- **Carol's introduction batch** follows §7.1's rule through its card exception. She makes its 16 ML-KEM halves at
  import, with her P-256 halves. It rides each of her bootstrap messages, about 45 KB more on each. The card spec
  doesn't pad bootstrap messages (Cards SPEC §4.5), and that reasoning is unchanged: whoever sees them has already
  seen the card.
- **Bob's bootstrap slots** to a key in that batch are sealed with §3.1. Bob holds both exchange secrets from
  redemption (Cards SPEC §4.2). The real ciphertext goes in the slot's `kemCiphertext` field, which every slot carries,
  so the slot's shape is unchanged. Inside the bootstrap layer, `K_inner` Bob → Carol is §3.1's key where today it is
  `forwardSecretSessionKey` with the full material. `K_outer`, `ct2` and the inner AAD don't change.
- **Carol opens them** as she does now, up to `K_inner`. She opens `K_outer`, decapsulates `ct2` with her card ML-KEM
  key to get `ss2`, and then derives `K_inner` by §3.3's rule, from her record and the slot's field.
- **After bootstrap,** card peers get ML-KEM halves by §7.1's rule like anyone else, since redemption gives the pairing
  its exchange ML-KEM secrets.

### 7.4 iOS below 26

A phone below iOS 26 has no ML-KEM. It never holds exchange ML-KEM secrets either, since the exchange needs ML-KEM on
both phones. So:
- **As a recipient,** it issues P-256-only batches (rule 1).
- **As a sender,** it holds no keys with ML-KEM halves (rule 2, on the other phone).
- **Its slots carry `kemCiphertext` filler like everyone's.** That is why the filler must not need ML-KEM (§4.2).
- **After the phone reaches iOS 26,** a pairing gets ML-KEM halves only once it has exchange ML-KEM secrets, which
  today means a new in-person exchange. Nothing else about such phones changes here.

### 7.5 The compose indicator

**Decided 2026-12-03 (D-PQ10), wording signed off the same day.** `SecrecyIndicator` (Prekey Continuity §7) gains a
post-quantum mark. It shows when the key the next send will be sealed to has an ML-KEM half and this phone can seal to
it with §3.1. `ContactManager.nextSendSecrecy(for:)` already chooses as `encryptBundle` does, so it reports the mark
from the same choice, including §3.3's sender rule: a key the sender would skip isn't the key it predicts.

| State | Label | Description (the added sentence in bold) |
|---|---|---|
| Green, one-time key with an ML-KEM half | Single View · Forward Secret · Quantum-Resistant | Once {Name} opens it, {Name}'s phone can no longer open saved copies. **That holds even against a future quantum computer.** |
| Blue, last-resort key with an ML-KEM half | Multiple Views · Temporary Key · Quantum-Resistant | This message can be opened by anyone who gets into {Name}'s device for 30 days or more, until the temporary key expires. Wait for {Name}'s reply before sending anything sensitive. **After that, saved copies stay closed even to a future quantum computer.** |

- **No new colour.** The mark is the label's third segment and one sentence; each state keeps its colour.
- **Amber is never marked.** A long-term slot has no prekey, so no per-message ML-KEM (§8).
- **States without the mark keep today's wording,** which stays true. Showing a contact's post-quantum status as such,
  and refusing classical-only sends, is still v2.0.0 hardening step 7. Whatever step 7 shows must agree with this mark.
- **Why these words.** "Quantum-Resistant", not "Quantum-Safe": NIST's term, and no promise beyond §11 4.7, which
  leaves post-quantum authentication after a seized phone out. The added sentences extend the existing claim
  ("{Name}'s phone can no longer open saved copies") and so keep its caveat: an image taken before the message was
  opened still works (D9, finding 2).
- **Depth.** The mark depends only on the contact's keys and this phone's ML-KEM, never on the depth, and shows only
  for a contact the depth shows. Someone holding the unlocked phone learns whether that contact's keys carry ML-KEM,
  which reflects the contact's build and when the pair met, not the depth.

---

## 8. Pair keys, the routing key and last-resort keys

- **Pair-key pairings.** See §3.4 for the slot key and §4.1 for the exchange's first batch and its digest.
  `PrekeyBookkeeper.startPairing` drops the old peer's inbound keys, ML-KEM halves included. Our own retired batches
  keep both halves until the sweep, so messages the old phone sealed before the re-pair still open.
- **The routing key** is unchanged in derivation and use. It binds a slot to a pairing, while `ssKEM` gives each
  message its forward secrecy. The routing key alone, from a seized phone, opens nothing sealed with §3.1.
- **Last-resort keys** get an ML-KEM half, generated with their batch. Several messages may be sealed to one, which an
  IND-CCA2 KEM allows: each message has its own ciphertext and its own secret. The rest is as Prekey Continuity §3.1
  has it:
  - **The derived `prekeyID`** is still `HMAC(lastResortID, ephemeralPublicKey)`, so receive-side matching stays one
    HMAC per candidate, with no Enclave work.
  - **Deletion.** The half is deleted with its batch, 30 days after retirement (D1). Until then, the messages sealed to
    it have post-quantum forward secrecy only from that deletion, as their P-256 forward secrecy does.
  - **Unchanged:** replay behaviour (D5), and that piece operations and manifests never ride a last-resort slot.
- **Long-term slots** have no prekey, so no KEM half. They keep the static ML-KEM secrets and carry `kemCiphertext`
  filler.
- **Identity challenges** go through the same slot path (§3.4 of Prekey Continuity), so a challenge on a one-time or
  last-resort key gets the same protection as a message.

---

## 9. Migration

No message may become unopenable, and nothing already stored changes meaning.

1. **Existing batches stay valid.** Keys without an ML-KEM half, ours and theirs, keep today's derivation (§3.3). They
   are used up, retired and swept as today. A record holds old and new keys side by side through the transition.
2. **The record format.**
   - **Codec.** `PrekeyRecordCodec` gets format version 3. `OwnKey` gains `kemSealedSeed: Data?` (§3.5) and `InboundKey` gains
     `kemPublicKey: Data?`. They are optional, so a version-2 payload decodes unchanged.
   - **Reading.** The codec reads both versions. Version 2 is read only by the migration pass, which re-encodes it.
   - **Capacity.** It grows to §5.2's figure.
3. **One pass over every contact row at launch.** It runs in the launch migrations, as `migratePrekeyRecords` does, and
   rewrites every record at the new capacity: live rows, soft-deleted rows (with filler, by the same rules) and empty
   ones.
   - **Why not lazily.** A row's size is visible without a key, so converting rows as they are opened would leave the
     contacts not visible at the current depth as the 16 KiB rows. Stage 1 rejected lazy migration for the same reason.
   - **Ordering.** The pass has to land before the first version-3 write. A crash midway leaves rows of both sizes
     until the next launch finishes them.
4. **Contact creation and deletion** write the empty or filler record at the new capacity (Bug 161's rule).
5. **New batches** follow §7.1 from the first launch after the pass.
6. **Downgrade.** An older build expects 16 KiB, reads the new record as malformed, and treats it as unreadable. The
   keys held from that contact, and the messages sealed to ours, are lost until the next long-term message. Bug 168's
   mechanism deletes prekey records on a downgrade anyway, and D6 accepted that for TestFlight and sideload users.
   This adds no new kind of loss, and Bug 168's acceptance covers it (D-PQ13, decided).

**Tests for the migration** are in §12.

---

## 10. Depth and forensic constraints

Nothing here may differ in size, presence or timing with the Secure Mode depth.

**At rest**
- **Every contact's record is the same fixed size, at every depth.** That holds whether or not it holds ML-KEM halves,
  and whether or not the contact is on this build or on iOS 26. It doesn't depend on this phone's
  own OS either: every phone grows to the new capacity, iOS 26 or not (D-PQ3, decided).
- **No keychain item.** The ML-KEM half is a software key, so it creates none. D9's test for P-256 halves is
  extended to a full batch, with its positive control.
- **Deletion is a row write,** scrubbed by `StoreScrub` *(2026-12-23; `secure_delete`, named here before, never reached
  SwiftData's connection: `forensic-trace-avoidance.md` S2)*, as for the P-256 blob. Both halves
  go in the same write. No new store, file, `UserDefaults` key or log line, and no `debugPrint` of a KEM secret,
  ciphertext, seed or sealed seed, even under `#if DEBUG`.

**On the wire**
- **Every slot this build writes carries `kemCiphertext`** at 1,568 bytes, whatever its key path, its recipient's
  build, the sender's OS and the depth. The filler is ciphertext-shaped (§4.2).
- **A batch's size** depends on whether it carries ML-KEM halves: on the pairing and this phone's OS, never on the depth. Its
  key count is already fixed at 15 + 1.

**Processing**
- **Generation runs on receipt for any contact the message routes to,** at every depth, as batch generation does
  today. It must not be skipped, shortened or deferred at a duress depth. The extra Enclave time is then the same at
  every depth.
- **The receive steps are the same at every depth:** choosing the derivation from the record and the slot,
  decapsulating and consuming. The depth gate stays where it is, in `buildOwnedBasket`, after all of them.

**The compose indicator's post-quantum mark** (§7.5) doesn't depend on depth, as Prekey Continuity §7 requires of
the indicator now.

---

## 11. Crypto review (`CRYPTO_REVIEW_CHECKLIST.md`)

The block to commit at the decision point is **"PQ Forward-Secret Slot Path (v3)"**, above the new combiner. It
records the content below.

### 1. Key ownership map

- **Our prekey's ML-KEM half.**
  - *Custody:* a software `MLKEM1024.PrivateKey`. Only its seed is stored, sealed under a key derived from the
    prekey's Enclave P-256 half (§3.5), in the contact's sealed record next to that half. In app memory only while a
    batch is generated or sent, or a slot is opened.
  - *Tag:* none, since no keychain item exists. The sealed seed is usable only with this phone's Enclave, through the
    P-256 half.
  - *Public half:* sent inside a sealed batch, never stored on our side.
  - *Key material shared between contacts:* **no**. One key per prekey, per batch, per contact.
- **Their ML-KEM public keys.** Stored in our sealed record and used to encapsulate. Not secret.
- **`ssKEM`.** Ephemeral, in memory, on both sides, for one derivation.
- **The exchange's ML-KEM secrets.** Software, sealed under the local DB key, as today. Key material shared between
  contacts: no (per pairing).
- **The ephemeral P-256 key.** In memory, as today.

### 2. Consumption events

- **What is one-time:** a one-time prekey, both halves. The use that opens its slot consumes it.
- **When:** at the same moment as today, in the same record write. That is after the slot opens and the body digest
  matches, and before anything that can still reject the bundle (Bugs 165 and 181). It is never deferred.
  - Failure paths delete what success paths delete, since consumption follows the slot opening, not the bundle being
    accepted.
  - A slot that doesn't open consumes nothing, including one with an altered `kemCiphertext`.
- **Buffers.** `ssKEM` and the IKM are `Data` in `deriveInboundKey` and `deriveOutboundKey`. Those functions own
  zeroing them, as they own the ECDH output today.
- **Idempotent and one-way.** A second delivery finds no key and doesn't open.
- **Re-derivable:** no. Once both halves are deleted, the slot's key can't be derived again.
- **Last-resort keys** are not consumed by use. They are deleted with their batch, as in Prekey Continuity §3.1.

### 3. Multi-party trace

Example: Alice sends to the group {Bob, Carol}. She holds Bob's one-time key B₇ (P-256 + ML-KEM) and, Carol's one-time
keys being used up, Carol's last-resort key C_LR (with an ML-KEM half).

1. **Bob's slot.** Fresh ephemeral e₁. `(ss₁, ct₁) = Encaps(B₇.kem)`, and the key comes from §3.1 with Bob's static
   secrets. Bob unwraps B₇'s seed, decapsulates, opens his slot, and deletes both halves of B₇.
2. **Carol's slot.** Fresh e₂. `(ss₂, ct₂) = Encaps(C_LR.kem)`, and the key comes from §3.1 with Carol's static
   secrets. Carol matches the derived ID by HMAC, decapsulates and opens. C_LR stays.
3. **What differs between the slots:** the ephemeral keys, the ciphertexts, the KEM secrets, the prekeys and the
   static secrets.
4. **What one recipient learns of another:** Bob sees that Carol's slot exists, and its size, which is the same as
   his. Opening it would need C_LR's two private halves or Carol's static secrets. He has neither.
5. **No two parties ever hold the same secret material.** ML-KEM halves are per contact and per batch, never pooled
   (the checklist's §3 rule, "per-device pools are never shared").
6. **Malformed input is rejected, not repaired:**
   - a mixed batch;
   - a `kemPublicKey` that fails the length or modulus check;
   - a slot that carries `kemCiphertext` but was sealed the old way, or whose `kemCiphertext` is the wrong length.
   A slot without the field, to a key that has an ML-KEM half, is not malformed: it comes from an older build and
   opens the old way (§3.3).

### 4. Security property verification

**4.1 Property.** A slot sealed with §3.1 to one of our one-time prekeys can't be opened once both halves of that
prekey are deleted from our record, by an adversary who holds:
- the bundle;
- the pairing's exchange ML-KEM secrets;
- both phones' long-term and pair keys;
- a quantum computer.

This assumes ML-KEM-1024 is IND-CCA2 and that an older copy of the record is unusable. For the second assumption, see
D9's finding 2: an image taken before the message was opened, plus the phone later, defeats any storage choice.

**4.2 Attacker bound.** Computational. The key is HKDF over `ecdh ‖ ssKEM ‖ s₁ ‖ s₂`, so it is secure if any one of
these three stays secret:
- `ecdh`: CDH on P-256, which falls to a quantum computer;
- `ssKEM`: ML-KEM-1024, Module-LWE;
- `s₁ ‖ s₂`: ML-KEM-1024, but lost when a phone is seized.

Against the §1 adversary only `ssKEM` stands, and its private key is gone.

**4.3 Domain separation.**
- **New HKDF info strings,** for the slot key (§3.1) and the seed wrap (§3.5), distinct from every existing one and
  from each other.
- **New batch-digest domain,** `occulta-pairing-batch-v2`, with every variable part length-prefixed. v1 is unchanged.
- **No signing domain, prefix or signed payload changes.**
- **The IKM is fixed-length parts only,** so there is no concatenation ambiguity.
- **`kemCiphertext` is bound by `SHA-256` in `info`.** It is not signed and needs no domain of its own.
- **The ML-KEM public key has a field of its own.** It can never stand in for a P-256 or identity key: the lengths
  differ, and it is checked on arrival.

**4.4 Harvest-now posture.** What an observer records:
- the ephemeral P-256 key;
- `prekeyID`;
- `kemCiphertext`;
- the sealed slot and body.

The ML-KEM public keys are never visible, since they travel inside sealed batches. Against a pure recorder with a
quantum computer, the static secrets and `ssKEM` both protect, where today only the static secrets do. Against a
recorder who later seizes a phone, `ssKEM` protects every message whose prekey was consumed. This path is in scope for
hybrid PQ (`#23`). It is the forward-secret half of it.

**4.5 Access control.** The P-256 half is created by `PrekeySecretsManager` with:

```swift
SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &error)
```

- **The ML-KEM half** has no access control of its own. Its seed is reachable only through an ECDH by the P-256 half
  (§3.5), so it inherits those flags.
- **No biometry,** so neither is invalidated by biometric re-enrolment, and no `LAContext` is involved.
- **Usable whenever the phone is unlocked.** Someone holding the unlocked phone can decapsulate any key not yet
  consumed, which means opening unopened messages, exactly as with the P-256 half today.

**4.6 Prekey public keys.**
- **One-time use:** enforced. Both private halves are deleted on a successful open.
- **Pools:** per device and per contact (§3).
- **Exhaustion** falls to the last-resort key, which has its own ML-KEM half, then to the long-term key. Never to
  plaintext.
- **No position substitution.** A KEM public key is never taken for a P-256 or identity key (4.3).

**4.7 Not achieved.**
- **Post-compromise security.** A seized phone's static secrets, plus an active adversary, allow impersonation from
  then on.
- **An ML-KEM private key that never leaves hardware.** It is in app memory while used (§3.5, D-PQ2).
- **Post-quantum sender authentication.** The ephemeral-key signature is ECDSA. A quantum adversary can forge it, and
  is stopped only by the static secrets in the key (§3.2), which a seized phone gives up.
- **Messages sealed to a last-resort key:** post-quantum forward secrecy only from that key's deletion, 30 days after
  its batch retires. Indefinitely without a reply.
- **Unopened messages:** openable with the unlocked phone until opened or swept. No quantum computer is needed.
- **Long-term slots:** no forward secrecy of either kind. Post-quantum protection comes only from the static secrets.
- **Pairings outside §7.1's rule** keep today's properties, and so do keys issued before the migration pass. That
  covers pairings without exchange ML-KEM secrets, phones below iOS 26 and Carol's bootstrap slots, which are sealed
  to Bob's card key (§7.3).
- **Messages from older builds,** including a contact who has downgraded, keep today's properties, even when sealed to
  a key with an ML-KEM half: the sender didn't encapsulate (§3.3).
- **Replay resistance** for last-resort bundles: unchanged (D5).
- **Hiding batch presence by size:** not addressed. The signal predates this design, which only makes it larger in
  bytes. Closing it is **open, needs a decision**, as a question for the slot format, not for this design (D-PQ9).
- **An image taken before opening, plus the phone later:** no storage choice defends this (D9, finding 2).

### 5. Layer boundary check

- **The combiner:** `Data` in, `SymmetricKey` out. It is pure, in `OccultaFormats` or beside
  `forwardSecretSessionKey`, with no SwiftData, no UI and no `KeyManagerProtocol` calls.
- **The filler sampler and the batch-digest v2:** pure, in `OccultaFormats`.
- **Seed wrapping** (§3.5) lives in `PrekeySecretsManager`, next to the P-256 half it depends on, never in feature
  code. Its HKDF and AES-GCM steps take `Data` and are pure, so they are pinned by interop vectors; only the ECDH goes
  through the key manager.
- **Without an Enclave,** tests run with `TestKeyManager`'s software P-256 keys doing the wrapping ECDH, and
  CryptoKit's software ML-KEM, as production does.
- **Enclave-only tests** are gated with `.enabled(if: secureEnclaveAvailable())` (§12).

---

## 12. Test plan

**Built.** The "Pure" items are in `PQForwardSecrecyPureTests` (stage 1) and `PQRecordFormatTests` (stage 2); the "App" items
in `PQReceivePathTests` (stage 4), `PQSendPathTests`, `PQSendSealingTests` and the exchange tests at the end of
`ExchangeManagerCommitmentTests` (stage 5), and `PQIndicatorTests` (stage 6); the Enclave-gated items in
`PQPrekeyKEMHalfTests` and `PrekeyGenerationMeasurementTests` (stage 3) and the Enclave suites of stages 4 and 5. The
iPhone 11 measurement is still to run.

### Pure (`OccultaFormats` / `OccultaTests`, run on CI)

- **Combiner.**
  - Known-answer vectors pinned in `InteropVectors.json`.
  - Changing any one of these changes the key: `ecdh`, `ssKEM`, either static secret, the salt, or one bit of
    `kemCiphertext`.
  - Swapping `s₁` and `s₂` doesn't change it.
  - The key differs from `forwardSecretSessionKey`'s for the same `ecdh` and statics.
- **Seed wrapping** (§3.5), with software P-256 keys.
  - Known-answer vectors for `wrap` and `sealed`, pinned in `InteropVectors.json`.
  - A sealed seed doesn't unwrap under another prekey's half, another `prekeyID` or another `R`.
  - `R` equal to the generator is refused when generating and when unwrapping.
  - The rebuilt key's public key matches the one sent in the batch.
- **Filler.**
  - It is 1,568 bytes.
  - Its 11- and 5-bit coefficient histograms match those of CryptoKit ciphertexts, by a chi-square test on iOS 26.
  - Positive control: random bytes fail the same test, so its passing means something.
  - Two fillers never repeat.
- **Wire.**
  - A `WirePrekey` with `kemPublicKey` round-trips.
  - A batch without it encodes byte for byte as before, so every existing vector passes unchanged.
  - New vectors cover a batch with halves and a `Recipient` with `kemCiphertext`.
  - The previous release's `Recipient` decoder reads a new slot.
- **Batch digest.** v1 vectors are unchanged and v2 vectors are new. Stripping one `kemPublicKey`, or swapping two,
  changes the digest.
- **Bookkeeper.**
  - It refuses these batches whole: a mixed batch, a 1,567- or 1,569-byte key, a key failing the modulus check, and a
    last-resort key without a half in a batch with halves.
  - Consumption, eviction, the sweep and `startPairing` each remove both halves.
  - Counts treat a two-half key as one.
- **Codec.**
  - The empty record encodes to exactly the new capacity.
  - So does the record at every limit at once, with at least 2 KiB to spare.
  - Version 2 records decode.
  - It throws past capacity.
- **Issuance rule.** Halves are issued only with ML-KEM and static secrets both present, whatever the contact's
  build. A batch is never mixed.
- **Derivation choice.** Every row of §3.3's table picks the derivation it names, and a wrong-length `kemCiphertext`
  picks none.

### App, with software keys (run on CI)

- **Opening.**
  - A §3.1 slot opens.
  - A slot without `kemCiphertext`, sealed the old way to a two-half key, opens and consumes both halves.
  - Exactly one derivation is attempted per slot: the receive path never tries a second one after a failure.
  - A slot with an altered `kemCiphertext` doesn't open and consumes nothing, and the genuine copy still opens after it.
  - **Stripped field.** A §3.1 slot with `kemCiphertext` removed doesn't open and consumes nothing, and the genuine copy
    still opens after it.
  - **Added field.** A slot from an older build with filler added to it doesn't open and consumes nothing, and the
    genuine copy still opens after it.
- **The sender never leaves the field out.** Every slot this build writes carries `kemCiphertext`, across every key
  path and every reason to skip a key.
- **Slot sizes.** Encoded lengths match across a §3.1 slot, a classical-key slot, a long-term slot, a slot to an
  older-build recipient, and a card slot. Pinned like Bug 196's test.
- **Cards.**
  - Carol's introduction batch carries ML-KEM halves, whatever the state of her exchange secrets.
  - Bob's first reply to a key in it is sealed with §3.1, and Carol opens it after getting `ss2` from `ct2`.
  - Carol's bootstrap slots carry filler and open as now.
  - A card conversation where Bob seals to a key from that batch, then to one from Carol's next batch, opens every
    message.
- **Last-resort.**
  - It opens repeatedly, with a different ciphertext each time.
  - The derived ID's behaviour is unchanged.
  - After retirement plus 30 days both halves are gone, and a late message fails with the generic error.
- **Transition.**
  - A record holding keys with and without halves opens messages to both.
  - The first batch after the migration pass carries halves.
- **Older contacts.** Every cell of §7.2's table, with the older side on the previous release's decoders and sealing
  code. Bundles in both directions open.
- **A contact who downgrades and updates again.** With a two-half key batch in use: messages sealed on the new build,
  then the old build, then the new build again all open, the old-build ones the old way.
- **Migration pass.**
  - After it, every row is at the new capacity, whatever state it started in: live, soft-deleted, empty or
    unreadable.
  - A message sealed before the pass to an old key opens after it.
  - A second launch rewrites nothing.
- **Pairing exchange.** A first batch with halves installs. A swapped half in the exchange makes the words differ.
- **Depth.** At every depth, the receive path runs the same steps, generates the same batch and writes records of the
  same size. The indicator, its post-quantum mark included, resolves the same.
- **Indicator mark.** The mark shows exactly when the bundle that send produces seals the recipient's slot with §3.1:
  green and blue with and without an ML-KEM half, a sender without a provider or static secrets (which skips such
  keys), and amber, which is never marked. The wording matches §7.5's table.
- **The §1 adversary, simulated.**
  - The test hands an "attacker" the recorded bundle, the static secrets, both long-term keys and the classical `ecdh`
    (as if P-256 were broken), but not `ssKEM`. After the open deletes the halves, the attacker can't derive the slot
    key.
  - Positive control: with `ssKEM` it can.

### Enclave-gated (`.enabled(if: secureEnclaveAvailable())`)

- **Seed wrapping with a real Enclave half.** A sealed seed unwraps with its own P-256 half and fails with any other,
  with a changed `R`, `prekeyID` or tag, and once the P-256 blob is gone.
- **No keychain item** after a full batch, checked against a positive control.
- **Two-phone conversations.** `PrekeyConversationTests` extended with real Enclave halves:
  - alternating, bursts, one way, one message in seven lost, and out of order;
  - 100 or more keys each way;
  - every message opens, and both records stay within capacity after every step.
- **Measurement.** `PrekeyGenerationMeasurementTests` gains rows for a batch's ML-KEM halves: generation with seed
  wrapping, and opening (unwrap plus decapsulation). Run it on an iPhone that holds no real data, the oldest available
  on iOS 26, to settle whether generation leaves the main actor (§6).

---

## 13. Decisions

All fourteen were decided by the owner on 2026-12-03, in this order:
- **D-PQ6 and D-PQ12,** by choosing §3.3's per-slot rule over a new tier;
- **D-PQ2,** by choosing the wrapped seed (§3.5);
- **D-PQ1,** by accepting the 80 KiB record (§5.2);
- **D-PQ3,** by growing it on every phone;
- **D-PQ4,** by carrying the ciphertext as a slot field;
- **D-PQ5,** by generating filler with the pure sampler;
- **D-PQ9,** by leaving the batch-carrying slots' growth as it is;
- **D-PQ7,** by keeping the exchange ML-KEM secrets in the key;
- **D-PQ8,** by keeping the usual refill trigger;
- **D-PQ14,** by issuing ML-KEM halves whatever the contact's build;
- **D-PQ13,** by extending Bug 168's acceptance;
- **D-PQ10,** by adding the post-quantum mark to the indicator, wording signed off;
- **D-PQ11,** by giving Carol's introduction batch ML-KEM halves.

**Still open, needs a decision, outside this design:** whether to hide which slots carry a prekey batch by size. The
signal predates this design (D-PQ9, §11 4.7) and belongs to the slot format.

| # | Decision | Notes |
|---|---|---|
| D-PQ1 | **The record's capacity.** | Decided 2026-12-03: 80 KiB for every contact (§5.2), against 16 KiB today: 80 MB for 1,000 contacts, and the whole row is rewritten whenever a message is opened. Prekey Continuity's two-inbound-batch limit stays; keeping ML-KEM keys for one batch only (≈ 48 KiB) was rejected for the extra long-term fallback. |
| D-PQ2 | **Enclave ML-KEM blobs, or a software ML-KEM seed wrapped by the prekey's own Enclave P-256 half.** | Decided 2026-12-03, the owner's explicit sign-off under D9's rule for software keys: the wrapped seed (§3.5). About 157 bytes a key instead of 1.9–4.8 KB. The private key is in app memory while it is used. |
| D-PQ3 | **Whether the record grows on every phone, or only on phones with ML-KEM.** | Decided 2026-12-03: every phone, so every row is the same size on every OS, with one migration pass (§9). Phones below iOS 26 carry about 64 KiB per contact they don't use. Growing only on ML-KEM phones was rejected: it would need a second migration pass when a phone updates to iOS 26. |
| D-PQ4 | **Where the ciphertext travels.** | Decided 2026-12-03: a cleartext `Recipient` field with ciphertext-shaped filler (§4.2). Anyone holding the bundle sees it, as they see the ephemeral key, but the ML-KEM public keys it was made for never appear on the wire. The card-style inner layer was rejected (§4.2). |
| D-PQ5 | **The filler's source.** | Decided 2026-12-03: the pure coefficient sampler, the same on every OS (§4.2), tested against CryptoKit ciphertexts (§12). Encapsulating to a throwaway key was rejected: iOS 26 only, so phones below it would need the sampler anyway, and it would only add a second path. |
| D-PQ6 | **A contact who downgrades after receiving ML-KEM halves.** | Decided 2026-12-03: their slots carry no `kemCiphertext`, so they open the old way, with classical forward secrecy only (§3.3, §7.2). No message is lost, and each slot still has one derivation. |
| D-PQ7 | **Keep the exchange ML-KEM secrets in the combiner.** | Decided 2026-12-03: keep them (§3.2). They are the only post-quantum authentication of the pairing: without them, a quantum adversary who learned our prekey public keys could build a slot that opens. They are also a second PQ secret. Halves go only to pairings that hold them (§7.1). |
| D-PQ8 | **How fast a pair moves to PQ keys.** | Decided 2026-12-03: the first batch after the migration pass is made at the usual refill trigger (§7.2). The contact uses keys oldest first, so it reaches that batch after its older keys whenever the batch arrives; making it earlier would only make it ride more messages, at about 45 KB each. Taking the PQ keys first was rejected: it breaks the retirement rule of Prekey Continuity §3.1. |
| D-PQ9 | **Batch-carrying slots grow by about 45 KB.** | Decided 2026-12-03, for this design: leave it. Today they are already larger than other slots; this design widens the difference in bytes but reveals nothing new, and doesn't depend on depth. Rejected here: padding every slot to batch size (about +48 KB a slot, the only option that closes the signal) and a binary slot encoding (a wire change of its own). Whether to close the signal itself stays **open, needs a decision**, outside this design. |
| D-PQ10 | **The compose indicator.** | Decided 2026-12-03, wording signed off the same day: a "Quantum-Resistant" label segment and one added sentence on the green and blue states when the next send's key has an ML-KEM half (§7.5). Leaving it to v2.0.0 step 7 was rejected. |
| D-PQ11 | **Card bootstrap.** | Decided 2026-12-03: Carol's introduction batch carries ML-KEM halves (§7.3), so card contacts get post-quantum forward secrecy from Bob's first reply, as in-person contacts do. It costs about 45 KB on each of Carol's bootstrap messages and a card exception in §7.1's rule. The slot's shape doesn't change, since every slot carries `kemCiphertext` (D-PQ4). |
| D-PQ12 | **Release and tier number.** | Decided 2026-12-03: no new tier (§7.1). The release that ships this design is still the owner's to choose, but no app version is tied to it. |
| D-PQ13 | **This phone going back to an older build after the migration pass.** | Decided 2026-12-03: covered by Bug 168's acceptance, for TestFlight and sideload users only. The older build can't read the larger record and starts it over, the loss Bug 168 already causes on any downgrade (§9, step 6). |
| D-PQ14 | **Issuing ML-KEM halves to contacts still on an older build.** | Decided 2026-12-03: issue them (§7.1). It is one rule, and a contact goes to §3.1 as soon as it updates and reaches those keys. The cost is about 45 KB on at most about 5 messages per refill, until the contact updates; the record is a fixed size, so it costs no space. Holding back until a slot from them carries `kemCiphertext` was rejected: about one refill cycle slower, and a new per-contact flag. |

---

## 14. Implementation stages

Seven stages, each one commit series on the feature branch, each ending with the full test suite green
(`-scheme OccultaTests`, iPhone 17 Pro Simulator) and the owner's review before the next begins. Every stage boundary
is safe to ship on its own: §3.3's per-slot rule means a build that lacks a later stage either issues no ML-KEM halves
or writes no `kemCiphertext`, and every combination of stages on two phones still opens every message. Nothing is
issued to contacts before stage 5.

No test or measurement runs on a physical iPhone that holds real data. The device timing in stage 7 is the owner's to
run, on a phone they name.

### Stage 1 — Pure primitives (no behaviour change)

**Done** (c2eafd15, 3a7d6111).

- **The combiner** (§3.1): `Data` in, `SymmetricKey` out, with its info string. Beside `forwardSecretSessionKey` or in
  `OccultaFormats`.
- **The seed wrap's pure half** (§3.5): HKDF and AES-GCM over an ECDH output passed in as `Data`; refuses `R` equal to
  the generator.
- **The filler sampler** (§4.2): `Compress_11` and `Compress_5` over uniform values in [0, q), packed as FIPS 203's
  `ByteEncode`, in `OccultaFormats`. Rejection sampling for uniform values mod q, no modulo bias.
- **`RoutingKey.batchDigest` v2** (§4.1) under `occulta-pairing-batch-v2`, length-prefixed. v1 untouched.
- **Wire fields, decode only:** `WirePrekey.kemPublicKey?` and `Recipient.kemCiphertext?`. Nothing writes them yet.
  Existing encodings stay byte for byte (a batch or slot without the field).
- **Tests** (§12, "Pure"): combiner vectors and sensitivity; wrap vectors and refusals; filler length, uniqueness and
  the chi-square test against CryptoKit ciphertexts with the random-bytes positive control (iOS 26 Simulator);
  digest v2 vectors, strip and swap; round-trips of both new fields; every existing interop vector unchanged; the
  previous release's `Recipient` decoder reads a slot with the field. New vectors go in `InteropVectors.json`.
- **Migration:** none; nothing stored changes.

### Stage 2 — The record format and the migration pass (no wire change)

**Done** (3edec1ff).

- **`PrekeyRecordCodec` version 3** (§9): `OwnKey.kemSealedSeed?`, `InboundKey.kemPublicKey?`, capacity **80 KiB**
  (D-PQ1), on every phone (D-PQ3). Reads version 2.
- **The launch pass** (§9, step 3): rewrites every contact row at the new capacity, live, soft-deleted and empty, in
  the launch migrations beside `migratePrekeyRecords`, before any version-3 write. Idempotent. Contact creation and
  deletion write the new size (Bug 161's rule).
- **`PrekeyBookkeeper`:** `accept` drops a batch whole if mixed, if a `kemPublicKey` isn't 1,568 bytes or fails
  `MLKEMKeyCheck.isValidEncapsulationKey1024`, or if a last-resort key lacks a half in a batch with halves. A two-half
  key counts once; consumption, eviction, the sweep and `startPairing` remove both halves.
- **Tests:** §12's codec and bookkeeper items; the migration pass items (every row state, a second launch rewrites
  nothing, a message sealed to an old key before the pass opens after it); every row the same size at every depth.
- **No data loss:** version-2 records decode and are re-encoded with every key kept; a row the pass hasn't reached
  (crash) is finished at the next launch; unreadable rows behave as today. Downgrade: D-PQ13.

### Stage 3 — Generating ML-KEM halves, and performance timing

**Done** (841eb46b, 03d04ff7, 378dbd51).

- **`PrekeySecretsManager`** makes a batch's ML-KEM halves (§3.5): software `MLKEM1024` key from a 64-byte seed,
  the wrap via one ECDH between the prekey's P-256 half and a fresh `R`, stored beside the P-256 blob. It derives the
  public keys for a pending batch by unwrapping. Seed, expanded key and ECDH buffers are zeroed after use. Not yet
  called from batch creation: nothing is issued.
- **Tests:** generation and unwrap with `TestKeyManager`; unwrap fails with another prekey's half, another `R`,
  `prekeyID` or tag; the rebuilt public key matches; Enclave-gated: the wrap with a real Enclave half, and no keychain
  item after a full batch (with its positive control).
- **Performance timing.** `PrekeyGenerationMeasurementTests` gains rows, each over 16 keys and several runs, median
  and range, attached to the result:
  - generating a batch's ML-KEM halves, seed wrap included, beside today's P-256 generation;
  - deriving a pending batch's public keys (16 unwraps);
  - opening: one unwrap plus one decapsulation;
  - one encapsulation and one filler.
  Run on the iPhone 17 Pro Simulator and record the numbers in §6, marked Simulator.

### Stage 4 — The receive path

**Done** (29bd3606).

- **§3.3's choice** in `deriveInboundKey` and the group open path: from the record and the slot's field, one
  derivation, none for a wrong-length field. Unwrap and decapsulate through `PrekeySecretsManager`; the combiner;
  `RoutingKey.bind` for pair-key pairings (§3.4); last-resort keys (§8); `K_inner` Bob → Carol for cards (§7.3).
- **Consumption** removes both halves in the same record write; a slot that doesn't open consumes nothing.
- **Tests:** §12's "Opening" items, every row of §3.3's table, stripped and added fields, the altered ciphertext, a
  last-resort key opened repeatedly, the timing rows for opening re-run.
- Safe alone: no one holds our halves yet, so only today's derivation is reached in the field.

### Stage 5 — The send path and issuance

**Done** (0fa91da8, 921a9adb).

- **Sealing** (§3.3 sender rule): a key with `kemPublicKey` is sealed with §3.1, never the old way; a sender without
  a provider or static secrets skips such keys. **Every slot writes `kemCiphertext`,** real or filler, on every path:
  forward-secret, long-term, card, group, older recipients.
- **Issuance** (§7.1): batches carry halves when this phone has ML-KEM and the pairing holds exchange secrets, or the
  batch is a card introduction; whatever the contact's build (D-PQ14); at the usual refill trigger (D-PQ8).
- **The exchange's first batch** carries halves when both phones advertise it in the exchange, with digest v2 (§4.1).
- **Tests:** §12's "App" items: slot sizes equal across every path (Bug 196's pin), the sender never omits the field,
  transition, older contacts (every cell of §7.2 with the previous release's decoders and sealing), a contact who
  downgrades and updates again, the pairing exchange, cards, the §1 adversary simulation with its positive control,
  and the Enclave-gated two-phone conversations (`PrekeyConversationTests`) with real halves.

### Stage 6 — The compose indicator

**Done** (36217df9).

- **`SecrecyIndicator`** gets §7.5's mark, label and sentences, from `ContactManager.nextSendSecrecy(for:)` making the
  same choice as the send.
- **Tests:** §12's "Indicator mark" and depth items.

### Stage 7 — Device timing and the release gate

**Partly done.** The crypto review block, the docs and the full suite are done; the device timing and the release choice are the owner's.

- **The owner** runs `PrekeyGenerationMeasurementTests` on an iPhone 11 on iOS 26 that holds no real data, and the
  numbers go in §6 beside the Simulator's. They decide whether batch generation leaves the main actor (§6, D4).
- **The crypto review block** "PQ Forward-Secret Slot Path (v3)" (§11) is committed above the combiner.
- **The full suite** runs locally on an Enclave host, with the Testing Gate's skips only
  (`Docs/Audit/SECURITY_CHECKLIST.md`).
- **Docs:** `bundle.md` describes the built mode; this document's status becomes "built"; the release is chosen.
