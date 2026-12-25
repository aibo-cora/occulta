# v2.0.0 — Hardening Steps

**Status:** Proposed, 2026-09-30. Threat model and related tracked items: [README.md](README.md).
Staging: [ROLLOUT_PLAN.md](ROLLOUT_PLAN.md). What each step buys:
[PROTECTION_ASSESSMENT.md](PROTECTION_ASSESSMENT.md).

Code references are against `3319fd7`. Line numbers drift, so re-check them before citing.

## The list

**A. Close the device-seizure hole**
1. Make a diceware phrase an input to every depth's key, including the vault's
2. ~~Use the Secure Enclave for every guess, not once~~ (dropped 2026-10-29)
3. ~~Make every row open under every depth's key, with filler where the row doesn't belong~~ (superseded
   2026-10-29: independent spaces)
4. Update every depth's slot on every write (not achievable; recorded 2026-10-29 as a stated limit, Bug 120)
5. Bind the small sealed fields to their row and field

**B. Protect messages the adversary already holds**
6. Send prekeys during the in-person exchange (deferred out of v2.0.0, 2026-10-07; shipped in 2.0.1 with Bug 196)
7. Show or require post-quantum per contact
8. Authenticate the exchange peer, not just that it's close
17. Keep message keys behind the depth keys (added 2026-10-04; numbered last so earlier references
    stay valid)

**C. Leave nothing outside the app's own storage**
9. Add a CI check that blocks APIs that leave traces in the OS
10. Shrink the radio fingerprint
11. Keep the app's public face ordinary

**D. Harden the only input an attacker controls**
12. Fuzz the `.occ`/`.occbak` decoders and the share extension
13. Keep keys in memory only briefly

**E. Protect the supply chain**
14. Finish the distribution-build signing checks
15. Protect the developer account with a hardware key, and get an independent review

**F. Outside the code**
16. What at-risk users need to do on the device itself

**Not on the list, deliberately:** a panic-wipe button. See the end of this document.

---

## A. Close the device-seizure hole

### 1. A diceware phrase as a key input for every depth

**Why.** The identity, local-DB, custody, prekey and Secure Mode keys need only an unlocked device. The
vault key accepts the device passcode as an alternative to Face ID. The device passcode is the secret a
well-resourced adversary most often gets. With it, plus code running on the phone, every depth decrypts
and duress is a UI convention. Only a secret that is never stored on the phone changes that. The
secret is an app-generated 7-word phrase per depth, fed into key derivation. It replaces the PIN, and
with it the 6-digit verifiers, which crack in under a second and reveal how many depths exist. Bug 62's
collision check disappears as a side effect: at ~90 bits an accidental collision isn't worth guarding.

**Evidence.**
- `.privateKeyUsage` + `WhenUnlockedThisDeviceOnly`: identity
  ([Key+Manager.swift:101](../../Occulta/Services/Key+Manager.swift)), local DB (`:504`), custody
  (`:752`), Secure Mode (`:937`), prekeys ([PrekeySecretsManager.swift:46](../../Occulta/Features/Forward+Secrecy/PrekeySecretsManager.swift)),
  share index ([ShareIndexKeyManager.swift:87](../../Occulta/Features/ShareExtension/ShareIndexKeyManager.swift)).
- Vault key: `[.privateKeyUsage, .biometryCurrentSet, .or, .devicePasscode]` (`Key+Manager.swift:653`).

**Requirements already in the spec:** 7 words with PBKDF2, or 6 with Argon2id — never 6 with PBKDF2
(§4). Every depth's phrase is the same length, and phrases are app-generated and not editable (§3).
Entry never goes through the ordinary keyboard (§4).

**Tracked:** Bug 119; Bug 62 Gaps 1a/2; spec §1.

### 2. The Secure Enclave inside every guess

**Dropped 2026-10-29 by the owner (D2 of Bug 171).** The per-guess requirement is out, and the `ECDH(d, P)`
device-binding term stays. Strength rests on 7 words through PBKDF2. The text below is the record.

**Why.** If the Enclave's contribution is a fixed value (`ECDH(SE_priv, G)`), one call during extraction
captures it, and guessing moves off the phone to GPU or ASIC farms. Feeding the stretched phrase into
the Enclave operation means each guess costs one Enclave call on that specific phone. At 7 words this
is margin, not the main line of defence. It is the margin that matters if the adversary has a Secure
Enclave exploit, which at this level has to be assumed.

**Ships with 1, not after it.** Adding it later changes the key, which forces a second full reseal.

**Found 2026-10-21 (`bugs.md` Bug 171), and what the fix changes. Recommended; decided 2026-10-29 (D2, above).**
The construction this step names does not meet it: `ECDH(SE_priv, s·G)` equals `ECDH(s, Q)`, which an attacker computes in
software, so the Enclave takes no part in a guess. The fix that landed in 2.0.0 gives the keys that exist today an Enclave term
that is real (`ECDH(SE_priv, P)`, P a point nobody knows the discrete log of) plus a Keychain secret per access tier and, on
iOS 26+, an Enclave ML-KEM secret. That is one Enclave call per unlock, not per guess, because P can't depend on the phrase.
Recommendation: drop the per-guess requirement from this step and keep the `ECDH(d, P)` device-binding term. At 7 words with
PBKDF2 the ~90 bits and the KDF hold the line even with the Enclave broken, and a phrase-dependent peer is a bespoke
hash-to-curve construction with no independent review. Until it is decided, this step and `PASSPHRASE_LAYER_KEYS.md` §1 stay
as written with that note beside them.

**Tracked:** spec §1, requirement of 2026-09-29; Bug 171.

### 3. Every row opens under every depth's key

**Superseded 2026-10-29 by the owner: independent spaces** (`PASSPHRASE_ROLLOUT.md` §1.5). A space is a key plus
whatever rows decrypt under it. There is no canary, chain, shared key or origin list, and no row has to open under
every key. The proposal of 2026-10-15 below is the record.

**Why.** If a depth-2 row is sealed only under depth 2's key, a surrendered duress key gets an
authentication failure when it reaches that row. The failure is proof that something is hidden, and it
also counts how much. This is the Bug 109 tell, but on every row not visible at the examined depth
instead of on one field. Every row must decrypt cleanly under every depth's key: to real content where
it belongs, to filler everywhere else.

**This is the open design problem** and most of the work. Contacts make it harder than the vault,
because one contact can be visible at several depths.

**Proposed 2026-10-15** (spec §2, "Proposed 2026-10-15: storage for per-depth keys"). Not decided. Each
row is sealed under one key: that of the deepest depth that should see it. Each depth holds the key of the
depth below it, so every depth above a row's depth can open it, which gives today's "visible at 0…N" from
the keys alone. Contacts visible at every depth go under a shared key that every depth holds. So do
contacts created at a duress depth, which stay hidden above that depth as today: each depth lists the
contacts it created, and a depth hides any listed by a depth below it. Rows don't need to open cleanly
under every depth's key. A row that opens completely or not at all says only "not mine", and those rows
must be explainable as the depth's own deletions or as padding. The spec lists the requirements this
brings: no absolute depth numbers inside a depth, one sealed blob per contact padded to fixed sizes, no
visible row referring to one the depth can't open (groups become one row per depth), and nothing per depth
that changes together with the depth count.

**Tracked:** spec §2 (design proposed, not decided); Bug 109.

### 4. Update every depth's slot on every write

**Why.** An adversary who images the phone more than once can compare the images without any key. The
real depth's rows change daily and the duress depths' rows almost never change, so the comparison
points at the real one. Each write must reseal every depth's slot with fresh nonces.
`backup-export-meta.dat` (`ExportMetaSlotCodec`) already works this way, and custody shards reseal the
survivors on deletion since Bug 130. Everything else per-depth touches only its own depth's bytes.

**Recorded 2026-10-29 as a stated limit (Bug 120).** A duress space protects against one image, not a series.
In one image and with no phrase the design fixes per-type row counts, row sizes and space tags, and writes every
change as "append a new row, shred the old" *(changed 2026-11-01: an edit rewrites the row in place,
`PASSPHRASE_ROLLOUT.md` §8, 22)*. Rows a surrendered space can't open changing between images are not
fixed, and noise rows don't close it. Still open in the register.

**Not achievable as written, 2026-10-15** (spec §2, "Finding, 2026-10-15"). Open, needs a decision.
- **Without a phrase,** per-depth keys alone hide which depth a changed row belongs to. The comparison
  "without any key" above applies to containers where a slot's position names its depth, like the old
  arrays. The storage proposed for step 3 has none.
- **With a surrendered phrase,** rows that phrase can't open change during real use. Nothing the
  surrendered depth does could have changed them, so they show that another depth exists and is in use.
  A duress session can't rewrite rows it can't read without destroying them. Closing this needs
  re-randomisable encryption, which CryptoKit doesn't offer, or the append-only design described in the
  spec, which costs SwiftData and lets a coercer wipe the real depth by keeping a duress session open.
- **Resealing every depth's rows on every write** fixes only the other half: the surrendered depth's own
  rows never changing. That reveals the same fact, so resealing isn't proposed for v2.0.0.

**Tracked:** Bug 120; spec §2, second requirement and its finding of 2026-10-15.

### 5. Row and field binding for the small sealed fields

**Why.** `VaultEntry.visibleThroughDepth`/`.deletionToken`, `BackupEncryptionKey.depth`/`.deletionToken`,
`Contact.Profile.originDepth`/`.visibleThroughDepth`/`.globalTrusteeDepth` and
`PendingShamirSecretRestore.attributeID`/`.deletionToken` all seal through `Data.encrypt(using:)` with
one fixed AAD byte. A value copied from one row to another therefore decrypts cleanly. That doesn't
matter while code on the phone can forge these values outright. It becomes a real gap once steps 1–4
make forging impossible. Use an AAD built from the row's `id` and a field tag, as `VaultEntry.aad(for:)`
already does. Doing it in the same migration costs nothing extra.

**Under independent spaces** (2026-11-02, proposed, not decided; `PASSPHRASE_ROLLOUT.md` §1.6): none of these
fields stays a field of its own. The depth stamps are dropped and the rest move inside each record's seal, so the
binding is of whole records to their row's ID, with a table label, in the store layer.

**Tracked:** Bug 123 (subsumed into 119); spec §2, requirement of 2026-09-26.

---

## B. Protect messages the adversary already holds

### 6. Prekeys in the in-person exchange

**Why.** The exchange sends no prekeys, and batches are generated only on receipt
(`PrekeySecretsManager.defaultBatchSize` is 15). So the first message in each direction is a long-term
fallback bundle, and so is roughly 1 in 16 after that. An adversary who keeps those files and later
takes the phone can open every one of them. iCloud Messages backups are a standing copy. Sending a
batch during the exchange gives every message forward secrecy from the first.

**Constraints.** Old clients ignore the new field, and messages from an old client still arrive as
fallback. Test the exchange in both directions between old and new versions. The payload's size must
not depend on whether Secure Mode is on.

**Design:** [Prekey Continuity](../Features/Prekey%20Continuity/DESIGN.md), proposed 2026-10-06. Its §3.2 is
this step. Seeding covers only the first message; the design's §3.1 and §3.3 cover the 1 in 16.

**Deferred out of v2.0.0, 2026-10-07.** Once §3.1 and §3.3 ship, a pair leaves the long-term mode at the
contact's first reply, so this step would only protect messages sent to a new contact before that reply.
That doesn't justify a new exchange message, a version check, and end-to-end testing on two physical phones,
none of which is available without real data. The compose indicator warns before that first reply. The
remaining exposure is open, not accepted. The binding worked out for it (D7) is kept in the design's §3.2.

**Shipped in 2.0.1 (Bug 196, PR #159, merged 2026-11-09).** Bug 196's pair-key pairing needed a batch at the exchange,
so each phone's identity message carries its first 15 one-time keys and a last-resort key, and the first message after
meeting is forward secret. The batch is bound by a digest in the transcript the words cover, not by D7's sealing; the
design's §3.2 records the shipped form. The version constraint above is moot from 2.0.5, which refuses to pair with an
older build (Bug 198). What stays open: a pairing made with a 2.0.0 phone uses the long-term key until the contact's first
reply (**open, not accepted**), and a relay that forwards the exchange unchanged can read the batch and match the
bundles sealed to it (Bug 243, **open, needs a decision**).

**Tracked:** new. The measurement comes from the register's note on 82a.

### 7. Show or require post-quantum per contact

**Why.** ML-KEM runs only on iOS 26+ (`PostQuantumProvider`, `#available(iOS 26, *)`). Any pair where one side is
older gets classical crypto only. A well-resourced adversary records traffic now to decrypt later.
Show each contact's post-quantum status, and give at-risk users a setting that refuses to send
classical-only messages. The compose indicator's "Quantum-Resistant" mark, signed off 2026-12-03 with the proposed
post-quantum forward secrecy (`Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §7.5), is the per-send half of this; the
status shown here must agree with it.

**Split, 2026-11-24.** The step has two halves:
- **7a. Show each contact's status.** Built on `v2.1.0/contact-protection-status`, not merged. The detail screen reads
  two facts from the contact's current key row and nothing else: whether the pairing holds ML-KEM material
  (`quantumKeyMaterialEncrypted`), and whether it holds a routing key (`PairingState.routingKey`, which is present exactly
  when the pair keys are, so the screen calls it "Pair keys"). Bug 196 had already built the rows, the list glyph and the
  glyph's link, for pair keys. This branch adds the prompt for a pairing that lacks either one, which says the only fix is
  to exchange keys again in person: nothing is swapped in band. ML-KEM is offered only where this phone can make it
  (iOS 26+), and only for a contact whose recorded build could re-exchange. It stores nothing, and reads the same at every
  depth: the prompt depends on that contact's own row, this phone's OS, and nothing about any other contact. No count or
  summary across contacts exists, and the list glyph is unchanged, so it still follows pair keys only.
- **7b. A setting that refuses to send classical-only.** Not built.

**Tracked:** new.

### 8. Authenticate the exchange peer

**Why.** The session runs with `securityIdentity: nil`
([Exchange+Manager.swift:148](../../Occulta/Services/Exchange+Manager.swift)) and accepts every
invitation (`:768`). The control that exists is proximity plus the diceware comparison. If the user
skips the comparison, someone physically close can win the distance check and sit in the middle.
Either make the comparison mandatory before a contact saves, or implement `didReceiveCertificate`.

**Tracked:** register §B, §3.2 (P1).

### 17. Message keys behind the depth keys

**Status:** decided 2026-10-04. The design is in the spec, §2, "message keys must not route around the
layer keys".

**Why.** Steps 1–5 seal the database, but the keys that open messages are outside it. Prekey private
keys are Enclave keys tagged `prekey.<contactID>.<uuid>`
([Prekey.swift:61](../../Occulta/Features/Forward+Secrecy/Prekey.swift)), and the passcode is enough
to use them. With steps 1–5 alone, a surrendered duress phrase plus a keychain listing gives the
adversary three things:
- **The hidden contacts.** The tags name them.
- **How often each one messages.** Image-to-image changes in tag counts show it.
- **The content of their classical-only messages.** Those modes need only the prekey or identity key.
  Pairs with ML-KEM are already safe, because their derivation also needs the ML-KEM secrets stored in
  the contact's record.

**What changes.**
1. **17a. A per-contact secret for classical-only pairs**, mixed in the way ML-KEM's secrets are. New
   pairs derive it at the exchange. Existing pairs exchange it in band, over forward-secret messages.
2. ~~**17b. Random prekey tags**, with the map kept in the contact's record.~~
3. ~~**17b. Random padding:** each install creates a random number of dummy Enclave keys, once. Nothing
   ever deletes or replaces them. In one image they hide a few hidden contacts' prekeys. Replacing
   dummies each session was considered and rejected: it adds almost nothing measurable, because the
   transport usually shows the same messages.~~

~~Prekeys stay in the Enclave. Moving them into the record would break forward secrecy against an image
taken before the phrase is obtained.~~

**17b superseded, 2026-10-06** ([Prekey Continuity §9](../Features/Prekey%20Continuity/DESIGN.md), D9).
Prekeys stay Enclave keys, but their wrapped blobs move into the contact's sealed record, generated through
CryptoKit, and no prekey is a keychain item any more. A keychain Enclave key is itself a blob on disk with a
creation date, and nothing documents that deleting it revokes an older copy, so the reason above didn't hold.
Software keys in the record are the fallback only with the owner's explicit sign-off.

4. **17a. A sender fingerprint keyed with the per-contact secret** instead of the public key. Today
   anyone with the user's public key, which every contact has, can tell which `.occ` files the user
   sent. Group files carry one tag per recipient entry in place of the single outer fingerprint. It
   ships in 17a because 17a already changes the wire format and its negotiation.

**17a, delivered for new pairings by Bug 196 in 2.0.1 (note, 2026-11-24).** A pairing made at an in-person exchange from 2.0.1
on holds a routing key, derived at the exchange with its pair keys. It labels every slot, is mixed into every slot's key and
covers the sender proof, and the file's outer sender fingerprint is gone for such a pairing. What this step proposed in
band, "existing pairs exchange it in band", was not built: an existing pairing gets a routing key only by exchanging keys
again in person (Bug 196, "Stage 2"). The detail screen says so for each contact that lacks one (step 7a). **Open, needs a
decision:**
- **Pairings without a routing key until they exchange again.** Every pairing made before 2.0.1 stays as it was, with the
  identity key as its only per-contact input and the attributable fingerprint.
- **Peers on older builds.** A pairing with a peer below 2.0.1 can't get one, and 2.0.5 does not exchange with a phone below
  2.0.5, so a re-exchange waits on the peer updating. The screen offers none for a contact whose recorded build is older or
  unknown, so those contacts carry no prompt at all.
- **Group files that include such a contact.** A group file keeps the old, attributable fingerprint while any recipient
  lacks a routing key (see "Mixed groups" below).

**Open, needs a decision.** This step doesn't close these, and none is accepted:
- **Senders on old versions.** Their classical-only messages stay readable until they update.
- **Transport records** still show that a relationship exists. Step 16's guidance has to cover this.
- **Repeated images** show prekeys appearing and disappearing that the surrendered depth can't account
  for. *Changed by D9:* prekey changes become row writes, which step 4 covers like any other. This holds only
  once the legacy keychain prekeys have retired (30 days after the last use of their batch). Until then it
  applies to them as written.
- ~~**More hidden contacts than the random padding covers** make the total stand out in one image.~~ Moot
  under D9: no padding, no prekey keychain items. Legacy keychain prekeys remain countable until they retire.
- **Where prekeys live.** Decided 2026-10-06 (D9, above).
- ~~**The padding range** itself.~~ Moot under D9. The prekey batch size and refill threshold are decided
  separately: 15/5 for v2.0.0 ([Prekey Continuity](../Features/Prekey%20Continuity/DESIGN.md) D4,
  2026-10-06).
- **Mixed groups.** A group file keeps the old, attributable fingerprint while any recipient hasn't
  upgraded.

**Tracked:** new. Found 2026-10-04 while closing the assessment's "unopened messages" residual.

---

## C. Leave nothing outside the app's own storage

### 9. CI check for APIs that leave OS traces

**Why.** The worst leaks so far were outside the app's own storage: the keyboard's learned-words file
(register F1) and Universal Clipboard (F2). Both were fixed by hand, field by field, while one correct
instance of each already existed in the code. Add a test or lint that fails the build on:
- a text input without `.autocorrectionDisabled()`;
- a bare `UIPasteboard` setter, instead of `UIPasteboard.copySensitive(_:)`;
- `NSUserActivity`, Core Spotlight, user notifications, or Siri/Intents donations;
- a new `@AppStorage`/`UserDefaults` key.

None of the APIs in the third bullet is used today, and the check keeps it that way.

**Tracked:** F1 names the lint as "still worth doing"; the wider scope is new.

**Status: built 2026-10-05**, `OccultaTests/OSTraceTests.swift`, on `v2.0.0/os-trace-ci-check`. It runs
inside the existing `OccultaTests` command, so CI needs no new step. Planted violations of each kind
fail, which meets Stage 0's done-condition for this step.
- **What the first run found.** 27 inputs had no `.autocorrectionDisabled()`, including all three
  message compose fields, the Sign editor, the identity-challenge question, and three contact or
  recipient search fields. F1's fix in 2026-08 covered three inputs, and every input added since shipped
  without it. All 27 are fixed.
- **System text selection counts as a pasteboard write.** Its Copy menu skips `copySensitive`, so it
  has no `.localOnly` and no expiry. The identity challenge's incoming question is no longer
  selectable.
- **Search fields.** SwiftUI's search field takes `.autocorrectionDisabled()` only from *after*
  `.searchable` in the chain. A modifier placed before it is ignored. `SearchableModifierPlacementTests`
  measures this on the real `UISearchTextField`. On iOS 26 the field also defaults to autocorrection
  off. The check still requires the modifier, because that default is untested on 18.6.
- **Scope.** The check reads source text. A modifier applied to a container instead of the field
  fails, deliberately. `UserDefaults` keys are checked against the list in `SECURITY_CHECKLIST.md`.

### 10. Shrink the radio fingerprint

**Why.** The Bonjour service `_peer-data-ex._tcp`/`_udp` ([Info.plist](../../Occulta/Info.plist),
`Exchange+Manager.swift:40`) is unique to Occulta. It is broadcast over Bluetooth and Wi-Fi while
advertising, so a passive scanner nearby learns that an exchange is happening. The name must be
declared in `Info.plist`, so it can't be randomized. Advertise only while the exchange screen is in the
foreground, and confirm that advertising stops on every exit path, backgrounding included (`:207`,
`:211`). Document what remains. Random UUID peer names (`:146`) are already right.

**Tracked:** new.

**Status, 2026-10-05.** The exit paths were checked against the code, on `v2.0.0/exchange-advertising-teardown`.
- **Already right:**
  - Advertising starts 3 s after the user taps "Exchange Keys", not when the screen opens.
  - Each exchange gets a fresh random peer name, with no discovery info.
  - It stops on timeout, failure and save.
  - It stops on backgrounding (`KeyExchangeLiveView`, shown in every phase but resting).
  - A 30 s watchdog stops it if ranging updates stop.
- **Fixed:** leaving the screen. Nothing stopped the exchange when the screen went away, so teardown
  depended on the `@State` manager being freed, which isn't guaranteed to stop the advertiser, with
  the watchdog as the only bound. `KeyExchange` now calls `finish()` in `onDisappear`.
  `KeyExchangeTeardownTests` hosts the real screen mid-exchange and checks that removing it stops the
  exchange; it failed before the fix.
- **What remains, and can't be fixed:** the service name is unique to Occulta and fixed in
  `Info.plist`. Anyone in radio range during the seconds of an exchange can tell Occulta is in use.
  They see no peer name that links two exchanges.
- **Open, needs a decision: the joined Wi-Fi network.** MultipeerConnectivity advertises over the Wi-Fi
  network the phone is joined to, not only over the direct peer-to-peer radio. Everyone on that network
  receives the mDNS announcement, and its equipment may log it, a record held by a third party and kept
  longer than anything a nearby scanner sees. Closing this means replacing MultipeerConnectivity with
  Network.framework restricted to the peer-to-peer link. That is a rewrite of the exchange transport,
  and it drops Bluetooth, which the 25 cm exchange may not need.

### 11. Keep the app's public face ordinary

**Why.** Having Occulta installed, and when it was used, can be established without touching the app.
Apple can produce App Store download history, and the OS keeps its own app-usage records (Screen Time /
Biome). No code hides either. The app therefore has to be an ordinary thing to have installed, and its
own words must not overclaim. `Docs/Features/Secure Mode/USER_GUIDE.md` is drafted as shipping copy:
line 100 reads "Even law enforcement cannot decrypt them…", and the heading at line 221 is "Can
Apple/Government Access My Data?". The register also notes that overclaiming a protective guarantee has
never been audited for. Route both through counsel in one pass.

**Tracked:** register §E (Tier 3, P1).

---

## D. Harden the only input an attacker controls

### 12. Fuzz the decoders and the share extension

**Why.** In an app with no network, `.occ`/`.occbak` parsing is the only input an attacker controls.
`ShareViewController` runs that parsing in a separate process and has no tests. Nothing is fuzzed.
Sending a crafted file is the cheapest way to get code running inside Occulta, and until step 1 lands,
code running there can use every key.

**Tracked:** register D5, D6 (P2). Given the above, P2 is low for this threat model.

**Status, 2026-10-30.** Built on `v2.1.0/decoder-fuzzing`: `OccultaTests/Fuzzing/`, run by `DecoderFuzzTests` inside the
existing `OccultaTests` command, so CI needs no new step. It found real bugs (below). D6 is addressed for the entry points
listed; D5 is not: see "What is not covered".
- **How it works.** A deterministic fuzzer with no dependency. Seeds are the encodings recorded in
  `InteropVectors.json` and ones built with the real encoders and keys (a card whose signature verifies, a signed shard).
  Mutations are bit flips, boundary bytes, truncation, extension, copied and deleted ranges, splicing two seeds, length
  and count fields set to 0, max, the high bit and one past the bytes left, and in JSON a number or string swapped for an
  extreme, brackets nested around the parser's limits. A decoder may return, throw or answer nil. A case fails on a
  property break (an accepted input must re-encode to a stable encoding), five seconds without a result, a 1 GiB jump
  in memory, or a trap. A case is a function of (target, seed, iteration), so a failure replays alone with
  `TEST_RUNNER_OCCULTA_FUZZ_*` variables, and `OCCULTA_FUZZ_TRACE` names the case a trap killed. One case in four is
  handed a `Data` slice that doesn't start at 0.
- **The fuzzer is checked.** It rediscovered Bugs 174, 176 and 189 when their fixes were taken out of a copy of the
  sources, within 1, 6,777 and 3,202 cases. Calibration tests show a property break, a hang and a memory jump are
  reported, that a case replays, and that every valid seed is accepted by its own target.
- **Covered.** The binary and JSON bundle envelope, the header and the sections; the sealed payload, the basket (inline
  and streamed) and the legacy JSON forms; `DepthCodec`; the recipient payload, group envelope, signed attribute and
  identity-challenge envelope and payloads; the introduction card (also re-signed, to get past the signature), the card
  introduction, the bootstrap layers and the meeting proof; the body stream's layout, opener and manifest; Shamir
  reconstruction from shares of any shape; the ML-KEM key check and the provider fed a peer's key and ciphertext; the
  exchange's JSON, the discovery token's `NSKeyedUnarchiver`, and `ExchangeManager.handleReceivedData`, which the
  `MCSessionDelegate` calls; imported-contact JSON;
  the vault backup JSON; the sealed-field codecs; the share extension's staged files (ImageIO included) and manifest; and
  a file through `InboundFile.open`, the streamed header and body, sender identification and slot opening, with a check
  that a refused file left the sender's record and the store unchanged.
- **What is not covered.** What runs after a slot opens (prekey acceptance, the shard handlers, `acceptReturnedShard`):
  it needs a contact with keys, and only a paired contact reaches it, so its decoders are fuzzed and its consumers
  (`receivedManifest`, `verify`) are called, but the handlers are not run on hostile content. `ShareViewController` can't
  be driven from the test host (D5; see the update below). The pasteboard is never read, and there is no QR input.
- **What it found.** Bug 189, 513 bytes of `[` in a file or a nearby phone's message end the app inside Foundation's JSON
  scanner (fixed, `BoundedJSON`); Bug 187, a shared image makes ImageIO allocate gigabytes by its declared size or a chunk
  length (fixed for PNG chunks and for dimensions); Bug 186, decoders that trap on a `Data` slice, not reachable today
  (fixed). Bug 188, the extension reads a whole inbound `.occ` into memory, is fixed on `v2.1.0/bug-188-inbound-share-stream` (a chunked copy,
  not merged; its peak memory in the extension is not measured, needs a device). No decoder of
  `OccultaFormats` crashed on any other input in 200,000 cases per target and seed on seeds 11 and 12, run in a
  standalone harness, or in the committed seeds.
- **Cost.** The committed run is four seeds of 400 cases per target, about 30 seconds in the Simulator in a Debug build.
  `TEST_RUNNER_OCCULTA_FUZZ_ITERATIONS=50000` is a local run; `TEST_RUNNER_OCCULTA_FUZZ_SEED=<n>` picks another seed.
- **Update 2026-11-24, `v2.1.0/fuzzing-follow-ups`.** Three follow-ups closed:
  - *Received images (Bug 187, residual 2).* The one path where a contact's bytes reach ImageIO, an image attachment in
    the message view, now goes through the share path's check (`ImageGuard`, the PNG chunk walk and the 100-megapixel
    limit, unchanged) and fails as an undecodable image does. Contact photos have no path from a contact (the Import screen
    was removed). Regression tests with the bug's exact inputs, and a fuzz target (`ReceivedImageTarget`).
  - *`JSONDecoder` (Bug 189, residual 2).* The hand-reviewed list is replaced by a rule the test enforces: no
    `JSONDecoder` in shipped code but the one in `BoundedJSON`. Eleven local decodes were routed through `BoundedJSON`;
    eight in three files the passphrase refactor owns are an exact, temporary exception.
  - *The extension (D5), in part.* What `ShareViewController` does with a file (the size limits, the choice of type,
    sealing a source into the session, writing the manifest) moved unchanged into `ShareIntake`, which the app compiles
    too, and is tested, including a session carried through `ShareSession.staged`. Still untested: asking an
    `NSItemProvider` for its file, opening the app by URL, and the inbound `.occ` handoff (Bug 188, in flight on another branch).
- **Open, needs a decision.** The 100-megapixel limit of Bug 187, its PNG-only chunk check and first-frame-only check
  (residuals 1, 3, 4), and three unguarded image paths (a received video through AVFoundation, the system's share-sheet
  preview, a photo the user picks for a contact); the share extension's inbound read (Bug 188); the extension's
  remaining untested part (D5); converting the eight pending `JSONDecoder` decodes and emptying the exception (Bug 189).
- **Open, needs a decision.** The 100-megapixel limit of Bug 187 and the unchecked decode of received images; the
  share extension's inbound read (Bug 188, until it is measured on a device); the extension itself (D5); that nothing but a list reviewed by hand stops a
  new `JSONDecoder` call on outside bytes (Bug 189, residual 2).

### 13. Keep keys in memory only briefly

**Why.** Keys cached for a session can be read by a live exploit while the phone is unlocked. Drop them
when the app goes to the background or locks. The planned C2 cache ("scene-phase-scoped, cleared on
background") must follow the same rule, and so must the session-cached `layerKey_D` in spec §4. This
narrows the window. It does not defeat a full-device implant on an unlocked phone, and nothing an app
does can.

**Proposed 2026-10-15 for `layerKey_D`** (spec §4): drop it when the device locks or after an idle limit,
not when the app goes to the background. Otherwise every app-lock user types seven words at every return to
the app (rollout rule 3). Not decided.

**Tracked:** new; related to register C2.

---

## E. Protect the supply chain

### 14. Finish the distribution-build signing checks

**Why.** Check the distribution build before submitting:
1. `get-task-allow` must be `false` on the app and both extensions. When it is `true`, any process
   can attach a debugger and read keys.
2. The embedded profile must be an App Store profile.
3. The distribution profile must add no entitlement beyond app groups.
4. `codesign --verify --deep --strict` must pass.

**Last recorded state** (`SECURITY_CHECKLIST.md`, "What is still not verified", and the 2026-08-26
note): not done, because this machine has no Apple Distribution identity. Check whether it was done
for 1.11.x, and record the result.

**Tracked:** register D1.

### 15. Developer account and independent review

**Why.** Whoever controls the Apple developer account can ship an update that extracts data. A solo
developer is one person that an adversary with this level of resources can compromise or compel.
- Put a hardware security key on the Apple ID.
- Sign releases on a dedicated machine.
- Publish a source hash for every tag.

No independent person has reviewed the code yet. Everything so far was written and reviewed in the
same sessions (`SECURITY_CHECKLIST.md` sign-off, condition 3).

**Tracked:** account hardening is new; review is register D4 (P1).

---

## F. Outside the code

### 16. What at-risk users need to do

**Why.** Every Occulta key gated only by "device unlocked" is as strong as the device passcode, until
step 1 ships, and afterwards for everything step 1 doesn't cover. At-risk users need:
- **A long alphanumeric passcode.** Apple calibrates each passcode attempt to about 80 ms, so once a
  tool gets past the Enclave's retry limits, a 6-digit passcode falls in about a day at worst.
- **Lockdown Mode.** It is the only defence against the implant scenario, and it is Apple's.
- **The phone powered off whenever it may leave their control.** Before first unlock, nothing opens.
- **Knowing that side button + volume disables Face ID** until the passcode is entered.

The phrase setup screen is the natural place to show this once. Its wording depends on step 11.

**Tracked:** new.

The guidance must also say that the transport keeps its own records. An ongoing exchange of `.occ` files
with a hidden contact is visible in Messages history and its backups, whatever the app does (step 17).

It must also say that a duress depth doesn't survive comparison across repeated images (step 4, a stated
limit since 2026-10-29). An adversary who imaged the phone earlier and later gets a duress phrase can tell that
another depth exists and is in use.

Under independent spaces (2026-10-29) it must also say:
- A forgotten phrase loses that space's data for good. There is no probation week and no way back once migration
  has finished.
- A mistyped phrase opens an empty space, and what is written there is reachable only by typing the same typo.
- Turning the lock off opens the app with no phrase for anyone who unlocks the phone, and the user's other spaces
  can't be opened until it is turned on again.
- Erase All Data erases only the space it is run in. There is no in-app full wipe; that is the iPhone's own
  reset.
- A decoy goes stale unless it is used, and its contents are only as convincing as its use.

---

## Not recommended: a panic-wipe button

A wipe during an examination can be detected. It can itself carry legal consequences for the user, and
it confirms there was something to destroy. Duress depths serve the same need without either problem.
The open "Erase All Data" item in the register (`Docs/Bugs/v1.10.0/Erase-All-Data-…`) should be read as
keeping the existing erase from being a lever for a coercer, not as a reason to add a faster wipe.
