# Passphrase-Derived Layer Keys — Replacing PINs with Diceware Phrases

**Status:** Proposed, 2026-09-10. Not scheduled for `v1.11.0` — filed against a future **v2.0.0**.
Sequenced *after* the current Secure Mode simplification (`plan.md`'s removal-stages plan: drop the
blob mechanism and staged local-DB-key rotation, revert to pure UI-layer filtering — see that doc for
status). This document assumes that simplification has already landed: no blob, no staged-key rotation,
no `Manager.LayerStore`. It proposes a different, independent mechanism to close the gap that removal
deliberately accepts.

**v2.0.0 release plan, 2026-09-30 — `Docs/v2.0.0/`.** That folder holds this design as steps 1–5 of a
wider hardening plan: the steps around it, a proposed staged rollout, and a protection assessment. This
document stays the owner of the cryptographic design, and that folder owns sequencing.

**Passphrase rollout, 2026-10-19 — [`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md`](../../../Docs/v2.0.0/PASSPHRASE_ROLLOUT.md).
~~Proposed, not decided.~~ Decided, not built (2026-11-28; Bug 120 and the old store's retirement stay open there).**
It plans how the phrase ships, on top of the 2026-10-15 design discussion
below. It covers:
- phrase entry and learning;
- migration from the PIN and the local DB key;
- depths under phrases;
- stages and effort.

It proposed one change to §1, key slots, which was not adopted on 2026-10-19. It also touches §4's entry and
recovery requirements and §5.

**Decided 2026-10-29 by the owner: independent spaces.** The 2026-10-15 storage design in §2 (header slots with
a canary, the chain, the shared key, origin lists) is not adopted. A space is a key plus whatever rows decrypt
under it, with no pointers between spaces, no canary and no common pool. The decision and the ones that follow
from it (no typo checksum, no probation week, lock-off for everyone, Erase All Data scoped to the current space,
the vault's own key, the Enclave not in every guess, Bug 120 as a stated limit) are in
[`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md`](../../../Docs/v2.0.0/PASSPHRASE_ROLLOUT.md) §1.5 and
`Docs/General/decisions.md`, 2026-10-29. Where this document still describes depths, canaries, header slots or
the per-guess Enclave requirement, those parts are superseded and each carries a note. The rest stands as
written. *2026-11-24:* §2.1 states the storage design as decided; §2.2 keeps the history. *2026-11-28: the phrase
is opt-in (rollout §3.1, §3.2), and an install made before 2.1.0 stays on today's store until it opts in.*

**Sequencing precondition met, confirmed 2026-09-11 — see `bugs.md` Bug 119.** Removal Stages 0-4
shipped 2026-09-10; `Manager.LayerStore`, the staged-key protocol, and `RotationRegistry` are
confirmed gone (grepped, zero matches, repeatedly this session). The blocker §5 names is cleared —
§2's open structural question (per-row multi-key sealing without reintroducing Bug 109's tell) is the
next real design work, not this document's own sequencing gate. Bug 119 also grounds §0's framing
against the actual current `Key+Manager.swift` code (`createVaultSEKey`'s access-control flags,
`deriveVaultKey`'s literal HKDF inputs) rather than describing the gap abstractly, cross-references
Bug 62's Gap 2/residual-risk as a case this design closes as a side effect if built with non-editable,
high-entropy phrases, and names one concrete instance of §2's "every consumer needs re-auditing" cost:
`VaultManager.Backup.updateShardStatus`'s cross-depth BEK scan, which assumes one shared key today and
would need to route by `distributionID` instead under per-depth keys.

**Also closes Gap 3's trigger mechanism, not its deeper problem — Bug 62, re-examined 2026-09-11.**
`masterPINCollision` exists only because today's routing is array-comparison (scan
`sealedNormalVerifiers`/`sealedDuressVerifiers` for a match), which is what makes an accidental
6-digit collision (1-in-10⁶) a nameable, detectable event worth a special error case. Canary-based
per-depth authentication (§1) needs no equivalent setup-time check at ~90 bits — accidental collision
between two independently-generated phrases is ~1-in-2⁹⁰, not worth guarding against. No check, no
error, no oracle for a targeted wipe to respond to. **What this doesn't touch: Gap 3's own "deeper
structural problem"** — once the real depth-0 secret is known to a hostile party via direct
compulsion rather than probing, the app still can't distinguish that from the real owner's own
legitimate entry, and the Bug 13 hard-delete conflict this raises is identical regardless of secret
format. That part was never a guessing-difficulty question and isn't resolved by anything in this
document. Nothing here is a design
decision — findability and confirmation only; §2 remains unresolved.

**Design discussion, 2026-10-15. Nothing in it is decided.** It proposes one salt and one Enclave key
per install (§1), a storage design for §2 (one key per row, a key chain between depths, a shared key),
and a key lifetime (§4). Its main finding is that §2's write-frequency requirement can't be met with
per-depth keys once the adversary holds a surrendered phrase and more than one image (§2, "Finding,
2026-10-15"). That is open, needs a decision. Each part sits in its section under that date. *Each part has since
been decided or superseded (2026-10-29 to 2026-11-24, §2.1 and the notes in each section). The finding stays open as
`bugs.md` Bug 120.*

**What this is.** A redesign of how Secure Mode's per-depth PIN gates content, replacing the numeric
PIN (today: pure UI-routing, contributes zero entropy to any encryption key) with a 6–7 word diceware
phrase that is an actual key-derivation input. The goal: make the key that decrypts a given depth's
sensitive content require something that is never present on the device at all, closing the AFU
(After-First-Unlock forensic extraction) gap discussed at length in this feature's own design history —
see the "how does the second attacker get the key" and "is it impossible if we pair ECDH with diceware"
exchanges that motivated this doc, both 2026-09-10.

**Why now, why not just harden the PIN.** Today's PIN is a verifier comparison only —
`Manager.Security.verify(pin)` checks it against `sealedNormalVerifiers`/`sealedDuressVerifiers` and
sets `state`/`currentDepth`. The actual local-DB key (`Manager.Key().createHybridLocalEncryptionKey()`)
is derived from a Secure Enclave ECDH plus a Keychain-stored random component — neither of which
involves the PIN at all, and neither of which needs a biometric, only "device unlocked." A forensic
tool with AFU-level code execution never has to pass the PIN check; it asks the SE and Keychain
directly, bypassing the app's own logic entirely. Swapping the PIN for a longer phrase *without* making
it a KDF input changes nothing here — the verifier is not what an AFU attacker interacts with. The
phrase only matters if it's mixed into the key itself.

---

## 1. Core derivation

For depth `D`, with the user's diceware phrase `P_D` for that depth:

```
passphraseComponent_D = Argon2id(
    password: UTF8(P_D),
    salt:     <32 random bytes, unique per depth per install, stored plaintext in AppLayerConfig —
               salts are not secret, they only need to be unique>,
    params:   <memory/time/parallelism — needs real tuning, see §4>
) → 32 bytes

seComponent_D = ECDH(depth_D_SE_privkey, G)   — same fixed-generator-point mechanism already used
                                                 throughout this codebase (Key+Manager.swift), one
                                                 SE key per depth, tag e.g. "layer.\(D).se.key.occulta"

layerKey_D = HKDF-SHA256(
    IKM:  passphraseComponent_D ‖ seComponent_D,
    salt: seComponent_D's own public key, x963 (binds to this depth's specific SE key generation),
    info: "occulta-layer-key-v1"
) → 32-byte SymmetricKey
```

Two components, two different guarantees: the SE half is device-binding (this key only derives on
*this* device, matching every other key in this app), the passphrase half is human-only (nothing to
extract from the device, full stop). Losing either half is enough to prevent derivation — an attacker
needs *both* the physical device (or its SE, which cannot leave it) *and* the phrase.

**Found 2026-10-21 (`Docs/Features/Secure Mode/bugs.md` Bug 171): the SE half above is not device-binding.
Fixed for the keys that exist today in 2.0.0 (Stages 1 to 7). For the layer keys here it was open (D2); decided 2026-10-29: they take the `ECDH(d, P)` term.** `ECDH(SE_priv, G)` is `d·G`, which is the Enclave key's public point Q, so
the half is the X9.63 KDF of x(Q). Anyone with Q computes it off the device, with no Enclave call and no
biometric. Tested on the Simulator for the keys the app derives this way today, and on an iPhone 15 Pro
for a key with the vault's biometric-or-passcode access control: Q came back with no authentication,
while using the key did require it. The "needs both" claim holds only if Q is out of the attacker's
reach, which was not shown.

**No separate stored verifier.** Unlike today's PIN, correctness isn't checked by comparing against a
stored hash — a stored verifier is itself an offline dictionary-attack target, and for the numeric PIN
today that's fine because the entropy is low and the real protection is app-level lockout, not the
hash's strength. Here it would be the wrong tradeoff: a fast, separately-stored verifier hash would let
an attacker who's captured `seComponent_D` (trivial under AFU, as always) brute-force `P_D` against a
*cheap* comparison instead of against Argon2id's deliberately expensive one. Authentication instead
works the way LUKS/VeraCrypt volumes do: derive `layerKey_D` and attempt to open a small known-format
canary (or the depth's own header record); success means the phrase was right, failure means it wasn't.
**Superseded 2026-10-29: there is no canary and no header.** Any generated phrase derives a key. A phrase that
decrypts nothing opens a new, empty space, and a typo can't be told from one. The phrase is not checked
(decided: no checksum, no retype). *2026-12-09: reversed in part. The account's manifest row (rollout §8, item 28) is the check:
a credential that opens no manifest row is refused, and accounts are created only from inside an account (§1.1). Still
no separate verifier, no checksum and no retype.*
This also removes the current design's dependency on lockout/rate-limiting *for security* — with ~78–90
bits of entropy behind a slow KDF, offline brute force is infeasible even with unlimited attempts and no
rate limit at all. (Lockout can still exist for UX/anti-shoulder-surfing reasons; it stops being the
thing actually holding the line.)

**Dropped 2026-10-29 by the owner (D2 of Bug 171): the per-guess requirement below no longer stands.** The Enclave
doesn't take part in every guess, and the construction below doesn't achieve it. The `ECDH(d, P)` device-binding
term stays, one Enclave call per unlock. Strength rests on 7 words through PBKDF2 (§4), sized to hold with the
Enclave broken. The text is kept as the record.

**Requirement, added 2026-09-29 (threat review): the SE must take part in every guess, not once.** As
written above, `seComponent_D = ECDH(SE_priv, G)` is a constant. Under AFU the attacker calls the SE once,
keeps the 32 bytes, and guesses `P_D` offline on a GPU farm — "needs both the device and the phrase" holds
for one call only, after which the device is irrelevant. This is today's `deriveSecureModeKey()` weakness
carried forward: that key is also a constant, which is why the current 6-digit verifiers fall in under a
second under AFU. Fix: feed the stretched phrase *into* the SE operation.

```
s_D           = KDF(UTF8(P_D), salt_D)                 — PBKDF2/Argon2id, as above
Q_D           = P256.KeyAgreement.PrivateKey(rawRepresentation: s_D).publicKey
seComponent_D = ECDH(depth_D_SE_privkey, Q_D)          — one SE call per unlock attempt
layerKey_D    = HKDF-SHA256(IKM: s_D ‖ seComponent_D, …) — as above
```

Every guess now needs the seized phone's SE, one at a time, at SE speed; nothing can be moved to a GPU farm
unless the SEP itself is broken. At 90 bits this is margin rather than the thing holding the line — but it
is exactly the margin that matters if the SEP does fall, and it costs one SE call per unlock. (`s_D` outside
the P-256 scalar range fails `rawRepresentation:`; probability ~2⁻³², handle by re-deriving with a counter.)

**This fix does not do what it says. ~~Open, needs a decision~~ Decided 2026-10-29: the requirement is dropped (Bug 171, 2026-10-21; D2 below).** With `Q_D = s_D·G`,
`ECDH(SE_priv, Q_D) = s_D·d·G = s_D·Q`. An attacker holding the guess `s_D` and the public Q computes that
in software, so the Enclave takes no part in a guess. Tested on the Simulator: Enclave `ECDH(d, s·G)` equals
software `ECDH(s, Q)`. The requirement stands; this construction doesn't meet it. A peer point whose
discrete log the guess doesn't reveal would (Bug 171, "Fix").

**What Bug 171's fix changes for this design, and what it recommends. Recommended 2026-10-21; decided 2026-10-29 (D2).**
- The ECDH term that exists today is now `ECDH(SE_priv, P)` with P a compiled-in point nobody knows the discrete log of
  (`Manager.Key.enclaveBoundKey(_:)`), so the "device-binding" half is real: the key needs this phone's Enclave, once per
  derivation, plus a Keychain secret per access tier and, on iOS 26+, an Enclave ML-KEM secret. The layer keys can take that
  term as it is.
- It is **one Enclave call per unlock, not one per guess.** P is a constant, so an attacker who has called the Enclave once
  with a phrase-independent peer holds the constant and can guess phrases offline against it. The per-guess requirement
  needs a peer that depends on the phrase and whose discrete log the guess doesn't reveal, which is a hash-to-curve or
  similar construction the app would have to design and nobody independent has reviewed (Bug 171, option 4).
- **Decided 2026-10-29: the recommendation below is taken.** The requirement is out of this section and out of
  step 2 of `HARDENING_STEPS.md`.
- **Recommendation: drop the per-guess requirement and keep the `ECDH(d, P)` device-binding term.** The spec already sizes 7
  words with PBKDF2 to hold with the Secure Enclave broken (§4), so the ~90 bits and the KDF are the line, and the Enclave
  term is margin on top of them, as step 2 of `HARDENING_STEPS.md` already says. The alternative is a bespoke construction
  with no review. If the recommendation is taken, the requirement comes out of this section and out of step 2; until the user
  decides, both stay as written with this note beside them.

**Proposed 2026-10-15: one salt and one Enclave key per install, not one of each per depth.** ~~Not decided.~~
**Decided 2026-11-02: it follows from independent spaces** (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.5): a salt or
an Enclave key per space would be a per-space record, which §1.5 rules out.
At unlock the app doesn't know which depth a phrase belongs to, and must not learn how many depths exist.
With a salt per depth it would run the KDF once per slot: 32 runs, about 30 s at §4's ~1 s per run on an
iPhone 11. With an Enclave key per depth it would also call the Enclave once per key. A per-depth Enclave
key doesn't buy a per-depth erase either: deleting a keychain Enclave key isn't documented to revoke an
older copy (`Docs/Features/Prekey Continuity/DESIGN.md` §9, D9). Different phrases already give different
keys, so one of each does the same job:

```
s          = PBKDF2(UTF8(P_D), salt)                — one salt per install
Q          = P256.KeyAgreement.PrivateKey(rawRepresentation: s).publicKey
layerKey_D = HKDF-SHA256(IKM: s ‖ ECDH(SE_priv, Q), …) — one Enclave key per install
```

*2026-12-03 (rollout §6, 15a, reversed; `decisions.md`, 2026-12-03):* `SE_priv` is a CryptoKit Enclave blob in the
app container beside the store, not a keychain item, created with the store. It opens only the store and goes with
it, so nothing of it outlives the app to date the opt-in.

*2026-12-09: the Enclave term in the block above is superseded. It is `ECDH(SE_priv, P)` with P the compiled-in point,
as decided 2026-10-29 (D2) and as the next section writes it; `Q = s·G` gives no device binding (Bug 171).*

### 1.1 One derivation for every lock type (decided 2026-12-09)

**Decided 2026-12-09 by the owner** (`Docs/General/decisions.md`, "One derivation for every lock type, 2026-12-09").
Under accounts (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §3.4), an account's lock is a PIN or a passphrase, and an install
with no lock uses no credential. One function derives every space key:

**Notation used in this section:**
- `SE_priv`: the install's Secure Enclave private key (P-256). It is created inside the Enclave and never leaves it;
  the app keeps only a CryptoKit blob (below) and asks the Enclave to use it.
- `Q`: that key's public key.
- `P`: a fixed public point built into the app, whose private key nobody knows (Bug 171's fix,
  `Manager.Key.numsX963`). `ECDH(SE_priv, P)` can only be computed by this phone's Enclave.
- `r_U`: 32 random bytes kept in the Keychain for the device-unlock tier, the existing `local.db.random.key.occulta`
  item. *r* for random, *U* for the tier (`TierSecret.deviceUnlock`); the vault's tier secret is `r_B` (biometry) and
  share staging's `r_S`.
- `s`: the PBKDF2 output from the typed credential; `e`: the device term; `spaceKey`: the account's key that seals its
  rows.

**Keychain item and Enclave key are different things.**
- `r_U` is a Keychain item: `kSecClassGenericPassword`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
  (`Key+Manager.swift`). iOS keeps the Keychain encrypted under keys the Secure Enclave guards, but reading the item on
  an unlocked phone hands the 32 bytes themselves to the app, so code execution on that phone can read and take them.
  It is never in a backup and never moves to another phone.
- `SE_priv` is an Enclave key: the app never sees it, only the results of operations such as the ECDH with `P`. Code
  execution on the phone can use it there but never take it away. The Enclave can't hold arbitrary secrets such as 32
  random bytes, only keys it creates and operates on.
- **The blob is not a public key.** CryptoKit's `dataRepresentation` (284 bytes on a Mac) is mainly the private key
  wrapped under a key that never leaves that phone's Enclave, with metadata such as access control; Apple doesn't
  document the format. It also carries `Q` in the clear (below). Handed back to CryptoKit, it lets the Enclave
  unwrap the key internally and run the operation.

```swift
enum Credential {
    case pin([UInt8])        // the digits as typed, each 0–9
    case phrase([UInt16])    // the word-list indices of the 7 words
    case none                // an install with no lock
}

func deriveSpaceKey(for credential: Credential) throws -> SymmetricKey
```

```
input    = tag ‖ values                 tag: one byte, 0x01 PIN, 0x02 phrase, 0x00 none
                                         values: PIN digits one byte each; phrase indices two bytes each, big-endian
s        = PBKDF2-HMAC-SHA256(input, salt, count)       one salt per install, one count for every tag
e        = ECDH(SE_priv, P)                             one Enclave call; SE_priv a blob in the app container (15a)
           ‖ r_U                                         the tier U Keychain secret, reused (below)
           ‖ the Enclave ML-KEM shared secret on iOS 26+
spaceKey = HKDF-SHA256(IKM: s ‖ e, salt: SE_priv's public key x963, info: a fixed space-key label)
```

- **Every lock type takes the same path:** the same salt, the same PBKDF2 count, the same Enclave call and the same
  HKDF. Unlock costs the same time whatever was typed, so timing doesn't show the lock type.
- **The tag keeps the types apart.** No PIN can derive the same key as a phrase or as no lock, since the tag is part of
  the PBKDF2 input. The encoding is fixed per tag, so no two inputs of different types or lengths collide.
  Today's lengths (0, 6 and 14 bytes) already differ, so the tag is not needed for them; it is kept (confirmed by the
  owner 2026-12-09) so that a later change, such as a variable-length PIN, another phrase length or a new credential
  type, can't bring a collision back. It is never stored and costs nothing.
- **A typed value, not a `String`.**
  - The phrase's input is its word indices, as decided (`PASSPHRASE_ROLLOUT.md` §1.5), so case, Unicode and the
    hyphenated words never reach the derivation. Parsing text inside the derivation would put a parsing bug in the key.
  - The lock screen knows whether the number pad or the keyboard was used and passes that as the case; the function
    never guesses the type from the characters.
  - A byte array can be overwritten after use; a Swift `String` can't be cleared and is copied freely. Best effort,
    but better than today's PIN path, which takes a `String` (`Manager.Security.verify(_:)`).
- **Unlock and account creation use the same call.** "Add another space" derives the new account's key from its
  generated phrase through it; the lock screen derives a key and opens the account whose manifest row decrypts, and
  refuses the credential when none does (rollout, 2026-12-09).
- **Strength is the input's, not the function's.** A phrase: about 90.5 bits through PBKDF2, sized to hold with the
  Enclave broken (§4). A PIN: 10⁶ values, which code execution on the phone tries offline after one Enclave call
  (decision 16), so a PIN guards against guessing at the lock screen, where the wrong-try lockout applies, and not
  against an examiner. No lock: nothing beyond the device binding, as decided 2026-10-19.
- **The PIN is part of the key on the new store.** Today's PIN is a check only: it is compared against verifiers, the
  data sits under device keys whatever the PIN, and code execution cracks the verifiers in under a second (Bug 119).
  On the new store a PIN account's rows decrypt only with a key derived from the PIN, so code execution has to try up to
  10⁶ PINs through PBKDF2, about 12 days at the phone's speed at the 1 s target and far less on a GPU. This applies to
  installs on the new store: a fresh 2.1.0 install that sets a PIN (its space resealed under the PIN-derived key, as
  lock-on reseals, 7c) and every account created with a PIN. An upgraded install nobody touched keeps today's check-only
  PIN, since nothing moves.
- **Against a quantum attacker.** A passphrase account holds on its own: PBKDF2, HKDF and AES-GCM are symmetric, Grover
  at best halves the 90.5 bits, and each Grover step would have to run the whole PBKDF2 inside the machine, one after
  another. The device term `ECDH(SE_priv, P)` does not hold: from Q a quantum computer gets `SE_priv`. On iOS 26+ the
  ML-KEM term keeps the device binding; below 26, `r_U` does, for anyone without the Keychain. A PIN or no-lock account
  relies on that, since its own input is only 10⁶ values or none.
- **Pinned by test vectors:** a fixed salt, a software stand-in for the Enclave key, and one vector per tag, as
  §1.6's binding is pinned (rollout), so a change to the encoding or the count shows as a broken vector. These are
  at-rest keys, not wire format, so they stay out of `InteropVectors.json`.
- **The Keychain tier secret: kept, decided 2026-12-09 by the owner.** The space key takes today's Enclave-bound term
  as it is (`Manager.Key.enclaveBoundKey(_:)`): the Enclave ECDH against P, the tier U secret `r_U` (the existing
  `local.db.random.key.occulta` item) and, on iOS 26+, the Enclave ML-KEM secret, on every iOS version, as Bug 171's D1
  did for today's keys.
  - **Why:** below iOS 26 it keeps PIN and no-lock accounts out of reach of a future quantum attacker who holds the
    app's files but not the Keychain. The cost is one more input to an existing call.
  - **`r_U` is reused, never created for an account or for the new store.** It exists on every 2.0.x install, and a
    fresh install creates it at first launch, so the Keychain gains nothing at an opt-in or an account's creation, and
    the item dates only the install, whose existence is out of scope. 15c is amended: `r_U` is not retired at the
    conversion. Erase leaves it, as an install-wide key (9b).
  - **Its loss is the loss of every space**, as today it is the loss of today's store: a missing `r_U` is a loud
    failure, never recreated by a read (Bug 171).
- **The Enclave blob carries Q in the clear.** A CryptoKit Secure Enclave `dataRepresentation` holds its public key's X
  and Y coordinates in plain bytes: seen 2026-12-09 on a Mac (a 284-byte blob), not yet checked on an iPhone. So anyone
  with the app's files has Q without the Enclave, which is why the device term alone doesn't hold below iOS 26 and why
  `r_U` is kept.
- **Excluded from backups:** the new store, its `-wal` and the Enclave blob, as today's stores are
  (`isExcludedFromBackup`, `SecureMode+LayerStoreBackend.swift`). A backup holding them would hand over Q and the rows
  without the Keychain's device-only items.
- **The PBKDF2 count** is still set by the device run on the spare iPhone 11 (decision 6, rollout §1.5); it is one
  number for every tag.

Each attempt is one PBKDF2 run and one Enclave call, then a trial open of the 32 header slots (§2,
2026-10-15), which is cheap. *(Superseded 2026-10-29: no header slots. The KDF input is the phrase's word
indices, not text. Unlock derives one key and trial-decrypts the contact and group records whole, so the
"5 bits off 90" cost below, which came from testing each guess against 32 slots, does not arise.)* *The Enclave call buys nothing per guess as written, which D2 accepted on 2026-10-29 (Bug 171); with the fix it is one real call per unlock.* The cost: each guess is tested against every depth at once, about 5 bits off
90 at 32 slots. The salt only has to be unique per install, which is what defeats precomputation.

**Proposed 2026-10-19: key slots** (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.1). **Not adopted, decided
2026-10-19 by the owner:** depth keys come directly from the phrase, as above (`decisions.md`).
- **What changes.** A depth's header slot would also hold a random depth key, and rows would be sealed
  under that key instead of under `layerKey_D`.
- **What it buys.** A later change to this derivation, such as the iteration count or the KDF itself,
  rewraps one slot instead of resealing every row.
- **What it doesn't.** A key that moves from device-only to phrase-only stays open to earlier images, which
  keep the device-wrapped copy. Cutting them off still needs a reseal.

**Decided 2026-10-19: installs with no lock** use the same derivation, with an empty phrase for depth 0, so
every install has the same storage. Turning a lock on reseals depth 0 under the new phrase
(`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.4). *2026-11-28 (opt-in):* this holds for an install made on 2.1.0. An install
made before it with no lock stays on today's store until the lock is turned on, which migrates it to a phrase.

---

## 2. What `layerKey_D` protects: independent spaces

**Decided 2026-10-29 to 2026-11-24 by the owner. Not built.** §2.1 is the design. §2.2 is the history, kept as
written, which other documents cite by its parts ("requirement 6", "Finding, 2026-10-15", "Why prekeys stay in the
Enclave"). Where they differ, §2.1 holds. The reasoning for each rule is in
[`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md`](../../../Docs/v2.0.0/PASSPHRASE_ROLLOUT.md) ("rollout" below), at the item cited,
and in `decisions.md` under the date.

### 2.1 The design

**Spaces** (rollout §1.5; 2026-10-29).
- *Who is in the store (2026-11-28, opt-in, rollout §3.1):* an install made on 2.1.0, from its first launch; an
  install made before it, only once it opts in (Migrate Now, or turning the lock on), every layer's phrase in one
  sitting (Rule 2, with 8a and its "drop that layer" choice). Until then it keeps today's store, PIN layers and
  Settings, as today, and after it the old store stays until the first cold-launch unlock that opens a space with
  content (rollout §1.2).
- A space is a key plus the rows that open under it. The key is `layerKey` as §1 derives it from a phrase, with one
  salt and one Enclave key per install. A per-space salt or key would be a per-space record.
- There are no depth numbers, no shared key, no pointers between spaces, no common pool, no canary or header, and no
  record that only spaces have. A per-space record is countable once its format is known, and the format is public.
- Any generated phrase opens a space. One that opens nothing is a new, empty space, and a mistyped phrase can't be
  told from one: no checksum and no retype. An install with no lock uses an empty phrase (rollout §1.4).
- Phrases are generated, never chosen, 7 words in every space (§3). The KDF's input is the word indices.
- One identity key per install, in the keychain (rollout decision 15).
- No action removes a space. Erase All Data erases the current space and leaves the install-wide keys (rollout §5).
- A decoy goes stale unless it is used. Nothing copies one space's changes into another.

**The store** (rollout §8, 21, 23; 2026-11-01, 2026-11-02, 2026-11-15).
- One plain SQLite file, through the `sqlite3` C API. No SwiftData after the migration.
- Every table is `WITHOUT ROWID`, keyed by a random 16-byte ID, with the sealed record as its only other column. No
  plaintext column, type, date, order or space tag.

| Table | Holds | Sealed under | Row | Noise rows |
|---|---|---|---|---|
| Small records | Contacts, photos, groups, backup keys, custody shards, the shard and restore queue records, the backup-export record, each space's manifest row, text overflow rows. The type is inside the seal | The space key | One fixed size (below) | Drawn per install, uniformly from 50–1,000, never stored |
| Vault entries | A wrapped entry key and the content, two seals per row | The vault's key, derived from the space key (rollout §6) | 4 KB; a note's text past about 3.5 KB in overflow rows | Drawn per install, uniformly from 10–200 |
| Install-wide state | What isn't any space's | The device-only key | — | — |

- Noise rows are written in the migration's one sitting, at a fresh install's first launch, and with a space that
  migrates later. Never after that: deleted rows grow the unopened set with use (rollout §8, 21, 25).
- The migration writes every space's rows and the noise in one shuffled order, then rebuilds the file once (rollout
  §8, 23).

**The row size** (rollout §8, 29; 2026-11-15, 2026-11-24).
- One size for every small record, fixed in code and the same on every install, never taken from the data. A size
  per install would show in one image the largest record any space ever held.
- Set bottom-up. Every field that can grow has a limit. The row is the largest record any type can reach, counting
  only fields that can coexist, encoded and sealed, rounded up to 4 KB, plus one 4 KB page reserved inside the
  record for later fields. A test builds every type's maximal record. Likely 48–64 KB, set at stage 3 or 4.
- No per-field padding inside a record: the record is padded to the row as a whole, inside the seal.
- A record never grows its row. One past the size is refused, never trimmed.
- Text past the record's budget goes to overflow rows of the same size, listed by ID in the record, so every existing
  contact fits.
- Growth beyond the reserve comes only with a release. Every row, noise included, is extended with random bytes
  outside its seal, which needs no key. An open tries the old sealed length, then the new one.
- A photo is re-encoded at import to about 360 px with its metadata stripped, its quality lowered until it fits about
  24 KB, and the original isn't kept (rollout §1.5).

**Writes** (rollout §8, 22, 23, 26, 28).
- An addition appends a row. An edit rewrites its row in place, under the same ID, in one transaction. A deletion
  overwrites the row with random bytes and keeps it. So a deleted row, another space's row and a noise row look the
  same, and the deletion marker is inside the seal.
- `secure_delete` is on, with a checkpoint after every shred. The store closes when the app goes to the background,
  with persistent WAL off, so SQLite deletes the `-wal`. Tests check that old ciphertext is in neither the file nor
  the `-wal`, and that the `-wal` is gone.
- A row's pages follow its random ID, and the header matches a freshly built file's. If the stage 0 test shows that
  writes break this, the store is rebuilt with `VACUUM INTO` a new file and an atomic replace when it closes after a
  session that added a row, or after any write if rewrites move pages.
- Every write to a space rewrites that space's manifest row in the same transaction.

**Binding and integrity** (rollout §1.6, §8, 28).
- Each seal's AAD is the table's label, the row's 16-byte ID and a one-byte field tag, fixed width on every row
  (decided 2026-11-27); a vault entry's two seals take two tags, every other row one constant tag. The label is a
  constant per table and is never stored. The layout is pinned by a test vector. The store layer seals and
  opens only through calls that take the table and the row ID. This is requirement 6 of §2.2, applied to whole records.
- The manifest row holds a hash over the sorted (row ID, hash of sealed bytes) of every row that opens under the space
  key. Unlock recomputes it. A row rolled back, or one the manifest doesn't list, is not used, and unlock says some
  data was restored from an older copy. A whole space rolled back, manifest included, is not caught.

**Unlock** (rollout §1.5, §8, 27).
- One PBKDF2 run, about 1 s on an iPhone 11 by its count, and the `ECDH(d, P)` term (§1).
- Then a trial open of every small record. A photo's plaintext is dropped once its type is read. Vault rows are
  opened when the vault is. No row carries a key header.
- After PBKDF2, at most 0.5 s at 1,000 contacts and 2 s at 5,000 on an iPhone 11. Over that, lazy decoding first,
  then a 16-byte locator tag per row before stage 4, overwritten when its row is shredded. The PBKDF2 target is never
  lowered.
- The key and every decrypted record are held in memory only. They are dropped when the app goes to the background,
  locks itself or changes space, not on device lock. A 5-minute grace keeps only a copy of the key wrapped by a
  per-session Enclave key, timed on `ContinuousClock`.

**Contacts and references** (rollout §8, 20, 29, 30).
- Each contact is one record, in the space it was created in, with its pairing and its prekeys as Enclave blobs (D9).
  No space gets a copy.
- A contact is referenced by a random 16-byte ID, only inside rows sealed under the same space key. The address-book
  ID is used once at import and never stored. With no references between spaces, a row a space opens never names one
  it can't (requirement 5; the model sweep for it is stage 2's remaining work).
- Each pairing has a routing key in the contact's record, so one person paired in two spaces matches only the
  space whose pairing sealed a file (`bugs.md` Bug 196).
- A retired key drops its ML-KEM material at retirement. A contact keeps the public key and dates of its two latest
  retired keys only.
- A draft is a small record in its space (decided 2026-11-27, rollout §1.6). Its attachments are staged under a key
  derived from the space key and deleted when the store closes; each launch empties `Drafts/` and the staging folder,
  so no draft leaves a file outside the store at rest.

**Message keys.** The 2026-10-04 requirement in §2.2 stands: message keys must not route around the space key. Its
open items were decided 2026-11-28, as listed there.

**What it protects, and what it doesn't.**
- *In one image, with no phrase:* every row has one size, no space tag shows and no per-type count shows. A hidden
  space of H records right after migration is unprovable on (951 − H) / 951 of installs (rollout §8, 21). More than
  1,000 unopened rows right after migration proves one. A decoy can look thin next to the real space (register §I).
- *Across images:* rows a surrendered space can't open change between images, which shows that another space is in
  use. A rekey or lock-on shows a space's size. Recorded as a stated limit, a duress space protects against one
  image and not a series; `bugs.md` Bug 120 keeps it open, needs a decision, and so does the register.
- *Stale pages outside the file,* in APFS free blocks and flash, stay readable with a raw image, the file's key and the
  phrase. A stated limit (rollout §8, 26).
- *Stated limits, decided 2026-11-27:* images taken before the migration, and older keychain images with the legacy
  prekey tags (rollout §4, Bug 170); the old store while it waits for every layer to migrate, which opens with the
  passcode as all data does today (rollout §1.2; *2026-11-28:* on every install it then waits for the first
  cold-launch unlock that opens a space with content, 4b); every pairing made before 2.0.1, which keeps the identity
  fingerprint until re-paired in person and shows the same re-pair note in every space (rollout §8, 30); on a classical
  one, a `.longTermNoPQ` file also opens with the passcode and no phrase (§2.2, decided 2026-11-28); and the
  transport's own records of who sent what (§2.2). The user guidance (rollout step 16) states each.
- *Stated limits from the opt-in, decided 2026-11-28:* the lock screen, and the files once it has, show whether an
  install opted in, not how many spaces it holds (rollout §3.2); until an install opts in, it keeps today's store, whose
  PIN layers are as exposed to an examiner with code execution on the phone as today's device-bound keys are (Bug 119;
  rollout summary).
- *Stated limits, decided 2026-12-03:* one person paired in two spaces holds the same identity key in both records,
  so their phone shows both pairings are yours (rollout §6, 15b); an introduction card's conversation keeps the card
  key's fingerprint (rollout §8, 30); ~~an examiner with a file image sees the old store beside the new one until the
  real user finishes an 8a migration (rollout §3.1)~~ *(reopened 2026-12-07: it shows the migration began at a decoy;
  open, needs a decision, with the decoy emptying in front of the coercer, rollout §3.1)*. Pairings made on 2.0.1 to 2.0.4 get the same re-pair note as
  older ones (rollout §8, 31).
- *Open, needs a decision:* the across-images limit above (Bug 120; *2026-12-03:* still open, and rewriting random
  noise rows each session doesn't close it, since an often-edited row changes again and again); when today's store is
  retired for installs that never opt in (rollout summary; *2026-12-03:* decided while planning the release after
  2.1.0, since with no telemetry the opt-in count can't be known).

**Waiting on a measurement, the outcome decided:** the unlock cost, on a spare iPhone 11 (rollout decision 6); the
write-order test, and the row size's number, both on the Simulator.

**§2.2's requirements under spaces:**

| # | 2026-10-15 | Now |
|---|---|---|
| 1 | Nothing inside a depth names an absolute depth | Holds: the stamps are dropped, and the key that opens a row is its space |
| 2 | Unopenable rows explained as deletions and padding | Replaced: a deletion shreds its row into noise; noise rows from the migration |
| 3 | Each contact is one sealed blob | Holds |
| 4 | A few fixed sizes | One size, fixed in code |
| 5 | No row a depth opens refers to one it can't | Holds by construction; the model sweep remains (stage 2) |
| 6 | Every seal bound to its row | Holds, for whole records (rollout §1.6) |
| 7 | Nothing per depth changes with the depth count | Holds: no container per space; a manifest row changes only with its own space's writes |

### 2.2 Design history

Kept as written from 2026-09-10 to 2026-11-02, with the notes added as decisions were made. §2.1 supersedes it.

**Closed 2026-10-29 by the owner: independent spaces** (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.5;
`decisions.md`, 2026-10-29). The sections below are the design history. What the decision keeps and drops from
the 2026-10-15 proposal:

- **Kept:** each contact is one sealed record, text-only, padded to a few fixed sizes (requirements 3 and 4;
  *2026-11-02: one size*);
  every sealed record is bound to its row with an AAD built from the row's `id` (requirement 6, Bug 123);
  nothing inside a space names an absolute depth (requirement 1); a row a space can open never refers to one it
  can't (requirement 5, which independent spaces satisfy by having no cross-references); nothing per space
  changes together with the space count (requirement 7).
- **Dropped:** the 32 header slots and the canary, the chain between depths, the shared key, the origin lists,
  and the idea that a real depth can classify contacts into a decoy without its phrase. A decoy goes stale
  unless it is used.
- **Changed:** deletion crypto-shreds a row into noise. A deleted row, another space's row and a noise row look
  alike, which replaces requirement 2's "orphan in place". The deletion marker moves inside the sealed record,
  since `Contact.Profile.deletionToken` is a plain optional field today that queries read without a key.
- **Added:** photos in their own table, referenced only by row IDs inside the sealed contact record, ~~with noise
  rows in the same size buckets~~ *(2026-11-02: one size, about 24 KB, and no noise rows; the leak that leaves is
  open, `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.5; closed 2026-11-15: photos are ordinary records in the one
  small-records table, whose noise covers them, §2.1)*. Vault entries keep their wrapped entry key as the cheap check. Unlock decrypts
  contact and group records whole (a few KB each; an estimate to be measured on a device), with a 16-byte
  locator tag per row as the fallback.
- **The finding of 2026-10-15 stands, and is now a stated limit** (Bug 120): a duress space protects against
  one image, not a series. Noise rows don't close it.
- ~~**Open, needs a decision (2026-10-30):** how many noise rows there are and when they are written, and a table
  that only grows, since no space can remove a shredded row~~ (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §8, 21 and 22).
  **Decided 2026-11-01:** an edit rewrites the row in place, so the table grows only with rows added (§8, 22).
  **Decided 2026-11-01 for the contact table:** a per-install count drawn uniformly from 50–1,000, never stored,
  written at migration, at a fresh install's first launch and with a late migration batch (§8, 21).
- ~~**Open, needs a decision (2026-10-31):**~~ SwiftData's `Z_OPT` marks a row shredded in place, and its persistent
  history logs every write with a time, so "look alike" doesn't hold in a SwiftData table (`bugs.md` Bug 190;
  `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §8, 23). **Decided 2026-11-01:** the new store file is plain SQLite. Every
  table sealed under a space key is `WITHOUT ROWID`, keyed by a random 16-byte ID, with the sealed record as its
  only other column (`decisions.md`, 2026-11-01).

This is the part that isn't settled, and it's the crux of whether this proposal is simpler than what
it replaces or just differently shaped.

**Naively:** each depth's *own* sensitive content gets encrypted under `layerKey_D` instead of the one
shared canonical key every depth currently uses. That's what makes "compelling the duress phrase" only
reveal that depth's content — a real, structural partition, not a UI filter over uniformly-readable
storage. This is the actual point of the whole exercise; without it, this proposal degrades back to
"harder-to-guess PIN, same zero-entropy-contribution problem" from §0.

**But this reopens exactly the tell this feature's own history already found the hard way (Bug 109,
`bugs.md`).** If a row belonging to depth 2 is encrypted under `layerKey_2`, then someone holding only
`layerKey_1` (the duress depth they were compelled to reveal) who tries to decrypt it gets an
authentication failure — not silence, an *unmistakable, structural signal* that content exists which
their key doesn't open. Under the current (pre-removal) design this was one field on flagged contacts;
under a fully realized per-depth-key design it would be *every row not visible at the depth being
examined* — a much louder version of the identical problem.

**The fix is the same shape as `Manager.LayerStore`'s own filler-slot pattern** (`sealRandom`, fixed
32-slot array, real content indistinguishable from decoy without the key) — every row would need
*something* that opens cleanly under every depth's key, real content under the depths it belongs to,
random filler everywhere else, so decryption never fails, only decodes to nothing meaningful for the
wrong depth. That is a real, nontrivial per-row (or per-field) multi-key sealing scheme — structurally
close to what the blob array already did for contacts, generalized to arbitrary content and gated by
passphrase-derived keys instead of a single rotating-and-deleted one.

**Honest framing:** this proposal is not "the simple version of Design B." Done correctly — without
reintroducing Bug 109's tell — it converges on comparable structural complexity to the mechanism the
current removal plan is stripping out, trading "rotate a key forward and delete the old one" for "seal
content under N static per-depth keys with filler padding for every depth it doesn't belong to." What's
genuinely different, and the actual reason this is worth building despite that, is the primitive
underneath: a *human secret absent from the device* instead of *device-resident material with a
predictable deletion schedule*. That's a real upgrade in what the mechanism can promise against AFU
specifically. It is not a complexity discount.

**Verified 2026-09-12 — the storage shape this section lands on has a second, independent leak, orthogonal
to whether content-partitioning itself is airtight.** Checked directly across every per-depth-keyed object
currently shipped (`BackupEncryptionKey` rows; `AppLayerConfig`'s `sealedNormalVerifiers`/
`sealedDuressVerifiers`/`pinEnabledPerDepth` arrays; `VaultEntry.visibleThroughDepth`/`.deletionToken`;
`Contact.Profile`'s depth fields; `CustodyShard`/`ReconstructShard`/`PendingShardDistribute` rows; *corrected
2026-10-12: the custody rows and `PendingShardDistribute` aren't per-depth-keyed at all, but sealed under the
device-wide custody key and depth-blind, see `Docs/v2.0.0/ROLLOUT_PLAN.md` stage 4*):
**writing one depth's data never touches any other depth's stored bytes.** Exactly one thing currently
shipped does the opposite — `backup-export-meta.dat` (`ExportMetaSlotCodec`, `Vault+Manager+Backup.swift`),
which re-encodes and reseals its entire 32-slot blob under one fresh nonce on every write, so every byte
changes regardless of which slot's plaintext actually moved. Everything else — including the mechanism
this section sketches ("structurally close to what the blob array already did") — inherits the narrower
behavior quietly unless whoever builds it deliberately re-adopts the old array's actual
reseal-every-slot-with-fresh-nonces mechanism, which the codebase's current dominant pattern (rows, not
arrays) has dropped everywhere it was tried (`VAULT_KEY_LAYERING.md` item 7's own accounting of this exact
loss for BEK's rows — accepted there as a narrow, physical-reimaging-only risk).

The consequence is worse here than it was for BEK, given what this document is actually trying to buy:
two on-disk snapshots taken over time, diffed with no key at all, show exactly which depth's row (or slot)
keeps changing — and ordinary life happens overwhelmingly more often at the real depth than at any duress
depth, which exists only for the rare coercion window. An examiner watching write frequency across
snapshots doesn't need `layerKey_D` for any depth to guess which one is real; the *shape of the activity
itself* points there, independent of whether this section's content-partitioning and filler-padding end up
built perfectly. A design whose whole premise is "compelling one depth's phrase reveals nothing about any
other depth" needs this closed too, not just decryption-failure tells (Bug 109) — silence isn't free if the
silence has a rhythm.

**Not resolved here — this adds a second open requirement to whatever §2's eventual per-row/per-slot
mechanism turns out to be**, on top of the multi-key-sealing question already unresolved above: either
every depth's slot gets touched on every write (the old array's actual mechanism, at whatever storage-churn
cost that implies once derivation is human-passphrase-gated rather than free SE-only derivation), or some
other mechanism hides write-frequency-by-depth. Flagging, not deciding.

**Finding, 2026-10-15: this requirement can't be met once the adversary holds a surrendered phrase.**
Open, needs a decision. Tracked as `Docs/v2.0.0` step 4 and `bugs.md` Bug 120.

- **Without any phrase, per-depth keys alone hide it.** Rows sealed under keys the adversary doesn't
  have carry no depth in the clear. Comparing images shows which rows changed, not whose they were. The
  leak described above comes from containers where a slot's position names its depth, like the old
  arrays. The storage proposed at the end of this section has none.
- **With a surrendered phrase, the adversary can sort the changed rows.** A session can reseal only rows
  it holds keys for. The real depth can hold the keys of the depths below it. A duress depth must never
  hold its parent's. So between two images taken during real use:
  1. Rows the surrendered depth can open didn't change. This half can be fixed: the real depth reseals
     them on every write.
  2. Rows it can't open did change. Nothing that depth does could have changed them, so a depth the user
     didn't surrender exists and is in use. Hiding that means the duress session rewrites rows it can't
     read. With symmetric keys that destroys them. Without destroying them, it needs ciphertexts that
     can be re-randomised without the key (ElGamal-style), and CryptoKit exposes no point arithmetic to
     build that on.

  Item 2 reveals the same fact as item 1, so fixing item 1 alone buys nothing measurable. Resealing every
  depth's rows on every write is therefore not proposed for v2.0.0. A rule that is the same at every depth
  ("reseal everything you can open") doesn't add a tell of its own, because a coerced session at depth 1
  does what a depth with nothing above it would do. It just doesn't close item 2.
- **Ruled out:**
  - **Storing every depth's phrase or key so that any session can rewrite every depth.** Sealed under the
    device key, the passcode opens them. Sealed under the depth above (the chain below), a duress session
    still can't rewrite its parent. Sealed under every depth's key, any surrendered phrase opens every
    depth.
  - **Using the shared key (below) to insert, change or delete other depths' rows.** Every depth holds
    it, the surrendered one included, and with symmetric keys whatever it can write it can read. A
    coercer able to change the real depth's rows could also destroy them. Deleting needs no key, but a
    session can't tell whose row it is dropping, and a marker saying which rows are safe to drop is
    readable by the coercer.
- **The only full fix found: public keys and append-only storage.** Each depth has a key pair, its
  private half behind its phrase, its public half stored with filler public keys for unused slots. Every
  session, at any depth, appends records of one fixed shape at a constant rate, encrypted to every
  depth's public key, with filler where it has nothing for a depth. No session changes existing bytes.
  Old records drop off a fixed-size ring. This hides which depth is active, but:
  - the data layer stops being SwiftData and becomes a custom encrypted log;
  - every depth has to rewrite its whole state before it falls off the ring;
  - a coercer who keeps a duress depth open long enough pushes the real depth's data off the ring, which
    wipes it without any sign.

  Not proposed for v2.0.0. *2026-12-07: recorded as Bug 120's candidate fix (`bugs.md`), under independent spaces
  and with hybrid ECDH and ML-KEM-1024 wraps, iOS 26+; the ring's silent wipe and slot allocation stay open.*
- **The same fact also leaks outside storage.** The transport's records show an ongoing exchange with a
  contact the surrendered depth doesn't show (the open items under the 2026-10-04 requirement below).

**Requirement, added 2026-09-26 (`bugs.md` Bug 123, closed as subsumed into Bug 119):** whatever re-seals
the small per-row fields under layer keys must also bind each ciphertext to its row and field, with an
AAD built from the row's `id` and a field tag, as `VaultEntry.aad(for:)` does for the content fields.
Today they all seal through `Data.encrypt(using:)` with one fixed AAD byte, so a value copied from one row
to another decrypts cleanly. That is harmless while any on-device code can use the local key and forge the
values outright, and becomes a real gap once it can't. Fields: `VaultEntry.visibleThroughDepth`/
`.deletionToken`, `BackupEncryptionKey.depth`/`.deletionToken`, `Contact.Profile.originDepth`/
`.visibleThroughDepth`/`.globalTrusteeDepth`, `PendingShamirSecretRestore.attributeID`/`.deletionToken`.
Doing it in the same migration costs nothing extra.

**Requirement, decided 2026-10-04: message keys must not route around the layer keys.** Sealing the
database under `layerKey_D` does not cover the keys that open messages. Without this requirement, a
surrendered duress phrase plus one keychain query exposes the hidden contacts that the rest of this
section hides.

*The leaks, against code at `732f4f3`:*
- Prekey private keys are Enclave keys tagged `prekey.<contactID>.<uuid>` (`Prekey.seTag`). Listing the
  keychain names every contact that has prekeys. A contactID absent from the surrendered depth is a
  hidden contact, and comparing images shows how often each one messages.
- An Enclave key is usable by anyone holding the passcode (`.privateKeyUsage`,
  `WhenUnlockedThisDeviceOnly`). A captured `.occ` carries `prekeyID` in the clear.
- What else the session key needs (`Crypto+Manager+KeyDerivation.swift`, `deriveInboundKey`):
  - `.forwardSecret` and `.longTermFallback` also mix in the contact's ML-KEM secrets, which are stored on
    the contact (`quantumKeyMaterialEncrypted`). Once the record is sealed under layer keys, a depth that
    can't see the contact can't open these messages. **These modes need no change.**
  - `.forwardSecretNoPQ` and `.longTermNoPQ` need only the prekey or the identity key, both usable with
    the passcode. **These are the gap.** Narrowed by `bugs.md` Bug 196 (2.0.1): a pairing that holds a routing key
    mixes it into every slot's key, and the routing key lives only in the contact's sealed record, so these modes need
    it too; a pair-key pairing's long-term key also comes from a pair-key ECDH in the Enclave, not the identity key. A
    pairing that doesn't hold a routing key, because it was made before 2.0.1 or with a peer on an older build, is still in
    the gap until it is re-made by exchanging keys again in person (there is no in-band swap). Rollout §8, item 30.

*Why prekeys stay in the Enclave.* Moving them into the contact's record would hide them behind the
phrase but break forward secrecy. Consider an image taken before a prekey is used, with the phrase obtained
after: the old image holds the sealed key, and the phrase opens it. Only an Enclave key is absent from
every image and gone for good once deleted. A deleted keychain item survives in an older image of the
keychain, which the passcode opens. So the fix keeps the Enclave key and makes *using* it insufficient
on its own, the way ML-KEM already does for its modes.

**Superseded for prekeys, 2026-10-06** (`Docs/Features/Prekey Continuity/DESIGN.md` §9, decision D9). An
Enclave key kept in the keychain is not "absent from every image". It is a wrapped blob stored on disk
(Apple DTS). Nothing documents that deleting it revokes an older copy, and the keychain records each item's
creation date and doesn't scrub deleted rows. Prekeys stay Enclave keys, but their wrapped blobs move into
the contact's sealed record, generated through CryptoKit. That requires the phrase as well as the passcode to
use an old copy, and it leaves no keychain items for items 2 and 3 below to hide. Item 1 is unchanged.

*The requirement:*
1. **Every classical-only pair gets a per-contact secret.** It is mixed into both the forward-secret and
   the fallback derivation, the same way ML-KEM's secrets are, and stored in the contact's record. New
   pairs derive it at the in-person exchange. Existing pairs exchange it in band, one forward-secret
   message each way, each side contributing half. After its prekey is consumed, an earlier image can't
   open that message. Until both halves arrive, the pair stays in the old mode. Sending in the new mode
   needs the peer's version to support it, through the existing `maxBundleVersion` negotiation.
2. **Prekey tags are random and name no contact.** *(Superseded by D9 above: new prekeys have no keychain
   item, and legacy ones retire within 30 days. *2026-11-15:* stage 4 deletes every legacy keychain prekey once its
   blob verifies, `bugs.md` Bug 170.)* The map from prekey ID to tag lives in the contact's
   record. Existing prekeys are retagged in place. Whether `SecItemUpdate` can change the tag of an
   Enclave key on a device needs checking first. `KeychainMigrationSETests` shows the Simulator can't be
   trusted for that kind of update. Deleting and regenerating instead strands messages already sent to
   the old prekeys (Bug 82).
3. **Random padding of the Enclave prekeys.** *(Superseded by D9 above, for the same reason.)* About 15 prekeys per contact otherwise reveals roughly how
   many contacts exist, hidden ones included. Each install creates a random number of dummy Enclave
   keys, indistinguishable from real prekeys.
   - **Created once, never touched.** The count is drawn once per install. No depth ever deletes or
     replaces a dummy, so no depth ever has to tell a dummy from a real prekey, and no list of dummies
     exists anywhere.
   - **What it hides:** in one image, the adversary sees the total but not the dummy count. Hidden
     contacts whose prekeys fit inside the random range pass as dummies. A range of 32–128, for example,
     covers about six hidden contacts holding a full batch each. The range is not decided.
   - **Build-up:** all dummies exist before any old `prekey.<contactID>.*` tag is retagged, so no image
     catches a partly built pool next to real tags. Enclave key generation time on an iPhone 11 decides
     whether that fits in one sitting. Measure it before choosing.
   - **Coverage:** every install gets the dummies, not only installs with duress depths. Rule 3 of the
     rollout plan applies for the same reason.
   - **Rejected 2026-10-04: replacing dummies at the end of each real-depth session.** It would make
     prekey changes that the surrendered depth can't account for look normal across repeated images. It
     was dropped because it adds almost nothing measurable:
     - Those prekey changes come only from a hidden contact's messages, and the transport's records
       usually show those messages anyway.
     - A session the adversary forces at a duress depth still shows that nothing was replaced.
     - It only matters if row changes between images are hidden too (the write-frequency requirement
       above).

     It would also have needed the real depth to work out which keys no record claims, to read
     coercer-created depths through a chain of stored child keys, and to round its counts. A
     fixed-size pool was rejected for the same reason: holding the total fixed means deleting dummies.

4. **The sender fingerprint is keyed with the per-contact secret (decided 2026-10-04).** Today it is
   `SHA-256(senderPublicKey ‖ nonce)` in the clear (`OccultaBundle.SecrecyContext.fingerprint`). Anyone
   holding the user's public key, which every contact has, can therefore attribute `.occ` files to the
   user wherever they turn up.
   - **The new tag** is an HMAC over a fresh nonce, keyed with the secret the two contacts share: the
     ML-KEM secret, or item 1's classical one. Only the two of them can compute it, and the recipient
     routes exactly as before, one computation per contact.
   - **Group format.** Every send since 1.9.0 uses it, a single contact included. Today a group file
     carries one outer fingerprint for all recipients. Instead, each `Recipient` entry carries its own
     tag, and the outer fingerprint is dropped. The `recipients` array already shows how many recipients
     there are, so per-entry tags reveal nothing new.
   - **Identity challenges** build the fingerprint separately (`IdentityChallenge+Manager.swift`) and get
     the same change.
   - **Mixed groups.** The outer fingerprint remains while any recipient in a file hasn't upgraded, so
     until then that file stays attributable.
   - **What it protects:** attribution of files that reach the adversary without the transport's records,
     such as files on a seized contact's phone, moved through Files, or forwarded. Where the transport's
     records exist, they already show who sent what.

~~*Open, not decided. None of these is accepted:*~~ *Each decided 2026-11-28 by the owner (`decisions.md`,
2026-11-27, "remaining questions"):*
- Messages from senders on old versions, in the classical-only modes, open with the passcode until ~~both
  sides support item 1~~ *the pairing is re-made in person.* **A stated limit, with rollout §8, item 30.** Item 1
  shipped in 2.0.1 as the routing key, with no in-band swap, so this is every classical pairing made before 2.0.1.
  Under D9 `.forwardSecretNoPQ` needs the phrase (its prekey blob is in the sealed record); what remains is
  `.longTermNoPQ`, which needs only the identity key and the sender's public key: first messages after a pairing,
  identity challenges, and contacts on builds older than last-resort keys. Item 30's re-pair note covers it.
- The transport's own records (who sent which file to whom, and when) show that a relationship exists. An
  ongoing two-way exchange with a contact the surrendered depth doesn't show can't pass as a deleted
  contact. That is outside the app. **A stated limit:** the user guidance (rollout step 16) says the app can't hide
  them, and what to look for in a transport.
- ~~Across repeated images, prekeys the surrendered depth can't account for disappear and appear. A new
  batch for a hidden contact shows up as about 15 new keys.~~ *Superseded by D9:* no prekey has a keychain item,
  so a new batch rewrites only its contact's row, Bug 120's limit (open).
- ~~In one image, hidden contacts beyond what the random padding covers make the total stand out.~~ *Superseded by
  D9:* after stage 4 every prekey is inside a fixed-size row, so nothing is left to count; older keychain images
  with the legacy prekeys are a stated limit (rollout §4, Bug 170).

**Proposed 2026-10-15: storage for per-depth keys.** Not decided. Open questions are at the end. It covers
one image. Repeated images are the finding above.

*Keys.*

| Key | How many | Where it lives | What it seals |
|---|---|---|---|
| Enclave key | 1 per install | Keychain | Nothing directly. It is meant to be part of every phrase guess (§1, 2026-10-15); as designed it isn't: ~~open, needs a decision~~ *decided 2026-10-29: the requirement is dropped (D2)* (Bug 171) |
| Depth key, `layerKey_D` | 1 per configured depth | Derived from that depth's phrase and the Enclave key. The depth above also keeps a copy, sealed under its own key | Contacts visible down to that depth; that depth's vault entries |
| Shared key | 1 per install | A copy in every depth's header | Unclassified contacts, and contacts created at a duress depth (shown according to the origin lists below) |

They replace the local-DB key, the Secure Mode key and the vault key for the data they cover, and the PIN
verifiers with them. The identity key, the prekey blobs and the share-staging key stay outside this scheme.
There are no per-row keys.

*Headers.* 32 fixed slots in a random order per install, with filler in the unused ones. A depth's slot is
sealed under its key and holds the canary, the key of the depth below it, and the shared key. Unlock tries
every slot with the derived key, and the slot that opens is the depth. Headers are written only when a depth
is created (requirement 7).

*The chain.* Each depth holds the key of the depth directly below it, so it reaches every depth below. The
real depth can then classify contacts into duress depths without the user typing every phrase. No depth
holds anything belonging to the depths above it. Only configured depths are in the chain: a chain built in
advance to 32 links would tell each depth its position by how many links are left below it.

*Rows.* Each contact is sealed under one key: that of the deepest depth that should see it. Every depth
above already holds that key through the chain, so today's ceiling ("visible at 0…N",
`Contact.Profile.isVisible`) comes from the keys rather than from a stamp. Unclassified contacts, visible at
every depth today, go under the shared key, so a depth added later sees them without a reseal. Vault
entries go under their own depth's key. The depths above can decrypt them but don't show them, which
matches today's exact-depth display (`VaultEntry.isVisible`).

*Contacts created at a duress depth: origin lists.* Today these are visible at the depth that created them
and every depth below it, and hidden above it (`originDepth`, floor semantics; `OriginDepthTests`,
`bornAtDepth1_hiddenAtTheRealDepth`). The model's doc comment gives the reason for the depths below: they
keep working when the operator goes deeper. The reason for hiding them above is in
`Docs/Bugs/v1.10.0/Non-Safe-Sender-Rejection-Is-A-Duress-Detection-Oracle.md`: a contact the user is forced
to add must never reach their real contact list. The chain can't carry this, because a depth below can't
open its parent's key. So these contacts go under the shared key, and display is decided by lists:
- **Each depth keeps an origin list:** the IDs of the shared-key contacts created at that depth, sealed
  under its key. Contacts created at the real depth go on no list.
- **The rule:** a shared-key contact is shown at a depth unless a depth below it created that contact.

| A contact created at depth 2, viewed at | The rule gives | Today |
|---|---|---|
| Depth 0 or 1 | Hidden: depth 2 is below them and created it | Hidden |
| Depth 2 | Shown: the creating depth is itself, not one below | Shown |
| Depth 3 and deeper | Shown: the creating depth is above them | Shown |

- **One write per creation.** Creating a contact changes only the creating depth's own list, and only at a
  duress depth. Real-depth activity never touches a list.
- **The real depth can apply the rule.** It holds every key below it, so at unlock it reads every list below
  it and hides what they name.
- **A surrendered depth sees nothing unexplained.** Every shared-key contact hidden from depth s is on the
  list of a depth below s, which s can read. A contact created at a duress depth above s is on no list s can
  read, so it reads as an ordinary contact created at the real depth.
- **No marker on the row,** so no visible row carries a field a depth can't open.
- **Lists are rows in the general pool,** padded like contact blobs, not part of the header (requirement 7).
- **Deletion stays global, as today.** If a duress session only removed a contact from its own view, a
  readable, intact contact that no list s can see accounts for would show that a depth above still keeps it.
- **Unchanged:** contacts that predate `originDepth` were backfilled to 0, because nothing recorded which were
  created under duress. They stay visible at the real depth, as they are today (the "retroactive gap" in the
  oracle bug doc).

*Why not filler that opens under every depth's key.* Earlier in this section, every row had to open cleanly
under every depth's key. That isn't needed. Bug 109's tell was a visible row where most fields opened and
one category consistently didn't. A row that opens completely or not at all tells the examiner what
filler decrypting to nothing would: this row isn't mine. What has to hold is that such rows can be
explained without another depth (requirement 2). An intermediate version of this design gave each row a
random row key and 32 wrapped copies of it. The chain makes that unnecessary.

*Why not exact-depth contacts.* A decoy depth needs ordinary contacts, which the real depth has too. With
exact-depth visibility each would be two records, and a contact record holds live key state: prekey blobs
(D9), ML-KEM secrets, and the per-contact secret above. The copies drift apart. A message opened at one
depth uses up a prekey only in that copy, and a batch sent from one depth can't open messages that arrive
at the other.

*Why not split a contact's fields between the shared key and a depth key.* If the shared fields hold
anything meaningful, the hidden contact shows at every depth while its other fields don't open, which is
Bug 109's pattern. If they hold nothing, the row tells the examiner what an unopenable row does. A cover
identity, a fake contact shown in place of the hidden one at duress depths, would change the count. It
needs fake key material, since the real public key matches the hidden contact's files in the transport's
records, and a story the user invents per contact. Across images, the real part also changes while the
cover never does.

*Why not a list per depth of every contact it shows.* This was the first form of the origin lists.
Unclassified contacts would be on every depth's list, so adding one at the real depth rewrites one list per
configured depth. Across repeated images, the number of rows that change together gives the number of
depths, without any phrase. Kept in the fixed headers, it is worse: the slots that ever change are exactly
the configured depths. Requirement 7 states the general rule.

*Requirements.*
1. **Nothing inside a depth names an absolute depth.** `currentDepth`, `visibleThroughDepth`,
   `originDepth`, `coercerBaseDepth` and the verifier indices are absolute today. Read inside depth 1, any
   of them says a depth 0 exists. Visibility comes from which key seals a row, so the stamps are dropped
   rather than resealed. Anything else a depth stores about depths is relative to itself.
2. **Rows a depth can't open can be explained without another depth:** as that depth's own deletions, and
   as padding. Deleting leaves the row in place and unopenable, the orphan-in-place pattern the vault
   already uses. No depth can delete a row physically, because none can tell whether a depth above still
   needs it. Padding rows are created during the migration, a random number per install.
3. **Each contact is one sealed blob.** Phone numbers, email, postal and URL addresses, and keys are
   separate SwiftData tables today (`Contact+Model.swift`, `@Relationship`), joined by IDs stored in the
   clear. An unopenable contact with 15 key rows attached is visibly real, not padding.
4. **Blobs are padded up to a few fixed sizes.** A contact's size varies with its prekey count (0–15),
   whether it has ML-KEM keys, and how many fields are filled. Padding rows are spread over the same sizes.
5. **A row a depth can open never refers to a row it can't.** A visible group naming a member the depth
   can't open proves that member exists, which is Bug 109's tell in another form. `Group` keeps every
   depth's membership in one row (`deeperMemberSlots`), so every depth that sees a group would read every
   depth's membership. A group becomes one row per depth that has it, listing only members that depth can
   open. The same check applies to backup-key and custody rows naming trustees (rollout stage 4), and to
   anything else that names a contact by ID. The model hasn't been swept for these yet.
6. **Every sealed blob is bound to its row** with an AAD built from the row's `id`, as the 2026-09-26
   requirement above asks. Most of the fields it names are depth stamps, which requirement 1 drops.
7. **Nothing per depth changes together with the depth count.** Any write that touches one container per
   configured depth reveals, across repeated images and without any phrase, how many depths exist. That
   is the number the 32-slot filler arrays were built to hide. Every later part of this design gets
   checked against this rule. In particular, headers are written only when a depth is created, and
   per-depth state that changes in use lives in rows in the general pool.

*Open, needs a decision.* *(2026-11-02: each item below is gone, decided, or a stated limit in §2.1.)*
- ~~**Creating a depth shows across images.**~~ *Gone under independent spaces (2026-11-02): a new space writes no
  header, and its first row looks like any other addition.* The new depth's header slot changes from filler to a real
  header, and its parent's slot gains the new key. Comparing images taken either side of that shows that a
  depth was created between them, though not how many exist. A slot prepared in advance would need its
  phrase in advance, and phrases are generated when the depth is set up.
- ~~**The padding range.**~~ *Decided 2026-11-01: 50–1,000 per install, uniform (rollout §8, 21).* It sets exactly how many hidden contacts can pass in one image. A wide range costs
  storage; a narrow one covers only a few.
- ~~**The blob sizes** in requirement 4.~~ *Decided 2026-11-02 under independent spaces: one size, about 8 KB, for
  every small record, in one table (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §8, 21). Changed 2026-11-15 and 2026-11-24:
  the size is set bottom-up from field limits, likely 48–64 KB (§2.1, "The row size").*
- **What still leaks in one image:** *(2026-11-02: item 21's cap, and register §I)* hidden rows beyond the padding range stand out, and a duress depth can
  look thin next to the real one (register §I, accepted 2026-09-07). *(Both are stated in §2.1, "What it protects".)*
- **Requirement 5 sweep, a known case.** Today a contact hidden from an intermediate depth stays in a deeper
  depth's member list, and the group form's capacity gate counts it while the header does not
  (`Docs/Bugs/v2.1.0/Group-Form-Capacity-Counts-Members-Hidden-At-The-Depth.md`). The per-depth group row
  removes that state only if a depth's row can never name a contact that depth cannot open. The sweep has to
  say whether a contact hidden from depth 1 can still be named by depth 2's row.
  `GroupHiddenMemberCapacityTests` builds the scenario.

---

## 3. Duress compatibility

Each depth needs its own independently-memorized phrase (mirrors today's per-depth verifier array —
`sealedNormalVerifiers`/`sealedDuressVerifiers` already have this shape, just swap "PIN" for "phrase").
Compelling one depth's phrase derives exactly that depth's key and nothing else — assuming §2's
content-partitioning is actually built, this is where the duress property genuinely holds
cryptographically rather than by UI convention. Setup flow needs to make clear to the user that each
layer's phrase is independent and none of them can recover another.

**Requirements, added 2026-09-29 (threat review):**
- **Every depth's phrase has the same length.** Shortening duress phrases because "they get surrendered
  anyway" is a tell: an attacker cracks the short ones offline, and the one depth that holds out is the real
  one. Uniform strength is part of indistinguishability, not a nicety.
- **Phrases are app-generated and not editable.** User-chosen phrases collapse the entropy the numbers in §4
  assume. Confirmation in the shape of a BIP-39 seed check (already in §4's Recovery paragraph).

---

## 4. Practical constraints

**No native Argon2id.** This codebase deliberately ships zero third-party crypto dependencies — the one
SPM dependency (`swift-crypto`) was removed in `v1.10.3` specifically because it added nothing over
CryptoKit (see `CLAUDE.md`'s Build & Test section). CryptoKit and CommonCrypto do not provide Argon2id.
Two real options, not yet chosen between:
- Vendor and audit a pure-Swift Argon2id implementation — reopens exactly the dependency-risk question
  this project has been deliberately avoiding, just as source instead of SPM.
- Use PBKDF2-HMAC-SHA256 via `CommonCrypto`'s `CCKeyDerivationPBKDF` (natively available, zero new
  dependencies) with a high iteration count. Weaker than Argon2id against GPU/ASIC parallel attack
  (PBKDF2 is not memory-hard), but consistent with the project's existing crypto posture. Iteration
  count needs real analysis against current hardware, not a guessed constant.

This tradeoff should be settled deliberately, not defaulted into — it's a straight security-vs-dependency-
purity call for whoever builds this.

**Sized 2026-09-29 (threat review) — at 7 words, PBKDF2 is enough; at 6 it is not.** 7776-word list, 12.9
bits/word; PBKDF2-HMAC-SHA256 tuned to ~1 s on the slowest supported device (iPhone 11, A13), assumed ~1M
iterations — measure, don't trust that constant. Expected time to crack, order of magnitude:

| Attacker | 6 words (77.5 bits) | 7 words (90.5 bits) |
|---|---|---|
| 1M RTX-4090-class GPUs | ~400,000 years | ~3 billion years |
| All of Bitcoin's SHA-256 throughput, hypothetically repurposed (absurd upper bound) | **~3.5 years** | ~27,000 years |

The second row is the one that matters for a state-level threat model: custom SHA-256 hardware exists at
that scale, and PBKDF2 is not memory-hard. So the choice is **7 words + PBKDF2** (no new dependency) or
6 words + Argon2id — not 6 words + PBKDF2. §1's "~78–90 bits … infeasible" holds at the top of that range
only. The SE-per-guess requirement in §1 would keep both rows off-device entirely; the table is the
fallback if the SEP is broken.

**Proposed 2026-10-15: 7 words with PBKDF2, through CommonCrypto's `CCKeyDerivationPBKDF`.** ~~Not decided.~~
**Decided 2026-11-02 by the owner** (`decisions.md`, 2026-11-02): PBKDF2-HMAC-SHA256 over the word indices, not
Argon2id, with the iteration count tuned to about 1 s on an iPhone 11 by the measuring app (rollout §8, 6).
`CLAUDE.md`'s "CryptoKit and Security.framework" line changes when the import lands.
CommonCrypto is a system library, so this adds no dependency. It would be the app's first CommonCrypto
import, so `CLAUDE.md`'s "CryptoKit and Security.framework" line would change with it. The iteration count
is measured on an iPhone 11, not taken from the constant above.

**UX — no more silent derivation.** Today's SE-only key derives automatically, gated only by device
unlock; nothing prompts the user for anything beyond Face ID. A passphrase-gated key can't work that
way — Argon2id (or even a well-tuned PBKDF2) is deliberately slow, so it can't run on every field
decrypt. The derived `layerKey_D` needs to be cached in memory for a session, the same shape
`VaultManager`'s `LAContext`-gated key already uses, with the same bounded-exposure caveat already
flagged in this conversation: a live memory-inspection-capable AFU exploit could still catch a cached
key mid-session, same as it could today.

**Proposed 2026-10-15: hold the layer key while the device stays unlocked.** ~~Not decided.~~ *Superseded
2026-11-01 and 2026-11-02 (rollout §8, 27): the key is dropped when the app goes to the background, since a
suspended app can't see a device lock, and a 5-minute grace keeps only an Enclave-wrapped copy in memory, never on
disk, consistent with the Face ID re-entry ruled out below.* Two plans meet
here. `Docs/v2.0.0` step 13 drops keys when the app goes to the background, and rollout rule 3 puts the
phrase in front of everyone who uses an app lock. Together that is seven words at every return to the app,
for people who only wanted a lock. Many will turn the lock off, and the people still using one become the
signal rule 3 is there to avoid. Proposed instead: keep the key while the device is unlocked, and drop it
when the device locks (`protectedDataWillBecomeUnavailable`) or after an idle limit. Device lock is when
the phone becomes seizable. While it is unlocked in someone's hands, an implant reads the key at the next
foreground anyway. It still means typing the phrase after every device lock, so it eases the problem
without removing it. **Ruled out:** Face ID re-entry through a stored, wrapped copy of the key. It sits on
disk, so an Enclave exploit opens the real depth, which is the case the phrase exists for.

**Requirement, added 2026-09-29 (threat review): phrase entry must leave no keyboard trace.** Words typed
into an ordinary text field are learned into the iOS keyboard's dynamic lexicon — a standard forensic
artifact that survives the app's own data. Seven diceware words there leak the secret itself *and* signal
that something is being hidden. Entry must go through `isSecureTextEntry` or an in-app word picker built
from the wordlist, with autocorrect, predictive text, and paste off. Nothing about the phrase may reach the
pasteboard, logs, or state restoration snapshots. This is a forensic-trace requirement in its own right, and
it applies whichever way the rest of this document is settled.

**Recovery.** Forgetting `P_D` makes depth `D`'s content permanently unrecoverable — no biometric
fallback, no Apple ID reset path, nothing. This is a materially different risk profile from the current
"lose the device, Face ID gets a new one back in" story, and needs explicit setup-time UX (a
confirmation flow in the shape of a BIP-39 seed-phrase check, not just "type it once and hope") and
clear user-facing warning copy. A forgotten depth-2 phrase does not need to endanger depth-0 or depth-1
— each depth's loss is independent, matching §3.

---

## 5. Sequencing

**2026-10-29:** the passphrase work ships in 2.1.0, the release after 2.0.0, with all data slices in one reseal
and no probation week (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §7.1; `decisions.md`, 2026-10-29).

Not started. Depends on the current removal-stages plan (`plan.md`) landing first — building this on
top of the still-present blob/rotation machinery would mean maintaining two parallel key-hierarchy
concepts at once. Once removal lands, the next real design work is §2: settle whether/how per-row
multi-key sealing is built, since that decision determines whether this is a moderate feature addition
or a rebuild of the same scale as what's being removed.

**Proposed staged rollout, 2026-09-30 — `Docs/v2.0.0/ROLLOUT_PLAN.md`. Not decided.** If adopted, it
replaces the single migration assumed above. The migration splits by data: the vault first, then
contacts, then the remaining depth-stamped records. It never splits by requirement: each slice gets §1,
§1's Enclave-per-guess requirement (~~open, needs a decision~~ *dropped 2026-10-29, D2*; Bug 171), §2's every-depth sealing, its
write-frequency requirement, and the row and field AAD, all at once. Every depth on a device migrates in one step. The phrase replaces the
PIN for every lock user, not only for users with duress depths. §2 remains the blocker. Design it for
vault and contacts together, even though the vault would ship first. *2026-10-29: the slices ship together, in one
reseal (rollout §7.1). 2026-11-28: the phrase is opt-in, so it replaces the PIN only for an install that opts in, and
every layer of that install migrates in one sitting (rollout §3.1).*

**2026-10-15:** §2 has a proposed storage design, not decided: one key per row, a chain between depths,
and a shared key in place of "every-depth sealing". The write-frequency requirement leaves the list above:
it can't be met against a surrendered phrase and is open, needs a decision (§2, finding of that date).

**Passphrase rollout, 2026-10-19 — `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md`. ~~Proposed, not decided.~~ Decided, not
built (2026-11-28).** It plans a release built on the 2026-10-15 design and covers:
- phrase entry and learning;
- migration from the PIN;
- Rule 4's way back, through the old store file (Bug 168's new-store proposal) *(2026-10-29: no way back; the new
  store file stays, and since 2026-11-28 the old store lasts until 4b's unlock, rollout §1.2)*;
- stages and effort.
