# v2.0.0 — Passphrase Rollout

**Status:** ~~Proposed, 2026-10-19.~~ **Decided, not built** (2026-11-28, by the owner). Proposed 2026-10-19; the
owner went through §8 on 2026-10-19, and again from 2026-10-29 after the brainstorm of 2026-10-27 to 29 (§1.5), through
2026-11-28, and the items left open on 2026-12-03. Each decision is marked where it applies and logged in
`decisions.md`. Still open: Bug 120, and when today's store is retired, which is decided while planning the release
after 2.1.0 (below). Waiting on a measurement: the three listed below, each with its outcome decided.

**Decided 2026-12-09 by the owner: accounts** (`decisions.md`, "Secure Mode becomes accounts, 2026-12-09"; §3.4).
Secure Mode's depths become independent spaces the user actually uses, each with its own contacts and its own lock,
a PIN or a passphrase. Nested keys is not chosen. Decision 2 (direct derivation, §1.1) stands, and so do 9a/9b and
11a. §3.4's conflicts 1, 3 and 6 belonged to nested keys and fall away. ~~Still open, needs a decision: conflict 2
(a wrong try),~~ *conflict 2 decided the same day (below).* ~~Still open, needs a decision: conflict 4 (gap 2 on untouched installs), 5 (retiring today's store), and §3.4's three accounts items (a
passphrase at a decoy of an unconverted install, what converting a Secure Mode install does with the layers a
coercer created, and whether a fresh 2.1.0 install can still activate today's nested Secure Mode).~~ *2026-12-10:
conflict 4 and the three accounts items are decided ("Moving to the new store", below). Still open, needs a decision:
conflict 5, whether and when today's store is retired; and Bug 120.*

**Decided 2026-12-09 by the owner: a credential that opens no account is refused** (`decisions.md`, "A credential
that opens no account is refused, 2026-12-09"; §3.4 conflict 2):
- **Refused:** a PIN or a passphrase whose key opens no manifest row (item 28), with the same message and wait on
  every install. A wrong try is now a wrong try, with today's escalating waits, from one attempt counter for the whole
  install.
- **Accounts are created only from inside an account,** through "Add another space", which generates the phrase.
  Typed words never become an account, so a passphrase is always generated, as decision 12 meant.
- **Reversed:** §1.5's "a valid phrase that decrypts nothing is a new, empty space" and "no typo check" (2026-10-29),
  and the erase copy's "there is no wrong try". Erase keeps the account's manifest row, so "Your phrase will still
  open Occulta" holds.
- **Not chosen:** user-chosen passphrases, which would put the same weakness on the real account, since the app
  can't tell accounts apart; a strength check on typed phrases, since strength is a property of how a phrase was
  chosen and an attacker's guessing model beats any check on the phone; a checksum word (rejected 2026-10-29, and it
  does nothing for PINs).
- **Added:** a short list of common PINs refused at setup (123456, 000000, repeated and sequential digits, likely
  years), as iOS does for its passcode. It is against guessing at the lock screen; it does nothing against code
  execution, which tries every PIN.
- **The app says why a PIN is weaker** (asked by the owner, 2026-12-09). Wherever the user chooses between a PIN and a
  passphrase (lock setup, the offer when the PIN is turned off, "Add another space"), one short line under each
  choice says what it protects against, with the same words on every install and in every account, naming no
  coercion, duress, accounts or hidden data. Draft, for the copy sweep and counsel (stage 7):
  - *PIN:* "Keeps out someone who picks up your phone. Someone with forensic tools can try every PIN and read your
    data."
  - *Passphrase:* "7 words that can't be guessed, even with forensic tools. If you forget them, your data can't be
    recovered."

  Settings shows the same line under the current lock. Not shown: a warning at each unlock, or a prompt to switch,
  which would mark PIN users and read as pressure. Step 16's guidance says the same at more length.
- **Guidance** (stage 7, step 16) recommends no pattern of lock types across accounts, and says that whichever
  account you would hand over needs a credential you can produce under stress.

**Decided 2026-12-10 by the owner: moving to the new store** (§3.4; `decisions.md`, 2026-12-10). Every 2.1.0 install
creates the new store at first launch with noise and no account. A layer moves when a lock is set or changed at it,
only its own data; a moved decoy keeps showing the shared contacts through a link kept in today's store, sealed under
its key. The conversion from depth 0 empties today's store completely: each decoy moves when its PIN is typed or is
dropped, coercer-created layers are dropped. Today's store is overwritten in place, never shrunk or deleted. The lock
screen tries the new store and today's verifiers on every install, in the same time, with one wrong-try counter, so
every install gets the PIN/keyboard switch. A fresh install has the new store only; "Add another space" replaces
"Activate Secure Mode" everywhere. Accepted: every unlock about 1 s slower; a PIN change rewrites the store; contacts a
coercer made at a decoy that later moved stop showing at deeper decoys.

**Decided 2026-12-10 by the owner: lock off and lock on under accounts** (§3.4; `decisions.md`, 2026-12-10). Lock off
reseals the current account under the no-lock key and the app opens into it; lock on always locks the account you are
in and never routes; other accounts are reached only from the lock screen. A PIN at lock on that opens another account
is refused with the common-PIN message. A stable random refusal set per install (about 0.5% of PINs, from an HMAC under
a key derived from `r_U`, the device-unlock tier's Keychain secret) hides that collision (§3.4).

**Decided 2026-12-09 by the owner: one derivation for every lock type** (`decisions.md`, "One derivation for every
lock type, 2026-12-09"; spec §1.1). One function takes a typed credential, a PIN's digits, a phrase's word indices or
none, tags it, and runs the same PBKDF2, Enclave term and HKDF for all three, so unlock time doesn't show the lock
type. ~~Open, needs a decision: whether the space key keeps the Keychain tier secret, which outlives the app.~~
*Decided 2026-12-09: kept.* The space key takes today's Enclave-bound term as it is, `r_U` included, on every iOS
version; `r_U` is reused, never created for an account or the new store, and 15c no longer retires it. A PIN is part
of the key on the new store, not only a check. The new store and its Enclave blob are excluded from backups, since the
blob holds its public key in the clear (spec §1.1).

**Decided 2026-12-08 by the owner, which supersedes the opt-in migration of 2026-11-28** (`decisions.md`,
"Two lock types, and nothing moves, 2026-12-08"). The mechanism was open (§3.4) *(decided 2026-12-09: accounts,
above)*:
- **Nothing moves** at the update or on its own. An install upgraded to 2.1.0 behaves exactly as it does today.
- **Two lock types, both kept:** a PIN, a simple way to keep out prying eyes, and a passphrase, which encrypts. The
  PIN is not retired.
- **The offer goes** (Migrate Now, Remind me Later, Dismiss). Turning the PIN off offers the passphrase, and the
  next lock setup lets the user choose a PIN or a passphrase. The passphrase is offered only where no PIN is set.
- **Secure Mode:** the same at every depth, the real one and the decoys alike: turning a layer's PIN off offers the
  same choice. **The real layer never loses access.**
- **Not chosen:** the 2026-12-07 legacy space (too complex); two modes where switching moves what you see and
  erases the rest (a coerced switch at a decoy destroys the real layer); a passphrase as a gate only, as the whole
  design (no gain over a PIN).
- **"Save a copy to Files" is dropped** (§8, 24).
- **Superseded or affected** (each marked where it is; accounts chosen 2026-12-09): decisions 4, 5, 7a–7d, 8a/8b, and 9b
  and 11a under nested keys; the 2026-11-28 gaps; the 2026-12-03 "Use an old PIN", "drop that layer", the store's
  retirement and stage 6's screens; §1.2, §1.3, §1.4's offer, §1.5's typo rule, §2.2, §3.1, §3.2's offer, §3.3, §5,
  §6's vault, §7; §8 items 7, 8, 21, 23, 25, 29 and 31; and the 2026-12-07 open item. §3.4 lists the six conflicts.
- ~~**Still open:** whether a fresh 2.1.0 install starts on the new store (§1.4) and can still activate today's
  nested Secure Mode.~~ *Decided 2026-12-10: it does, and it can't (§3.4).*

**Decided 2026-10-19:**
- 2, direct derivation;
- 3, the release after 2.0.0;
- 5, every install migrates *(changed 2026-11-28: an install made before 2.1.0 migrates when it opts in, or, with no
  lock, when it turns the lock on; nothing moves at the update, below)* *(2026-12-08: an install moves only when it
  picks a passphrase; how is open, §3.4)*;
- ~~10, setup required at once;~~ *reversed 2026-11-28: the phrase is opt-in (below)*;
- 12, the full list with 7 words;
- ~~13a, no suggestion bar;~~ *superseded 2026-11-28: a keyboard, then a word list (below)*; 13b, VoiceOver as in
  password fields;
- 15a, 15b, 15c and 15d, keys stay in the keychain, and erase deletes the share key.

**Decided 2026-10-29, which replaces or changes earlier decisions:**
- 1, independent spaces replace the 2026-10-15 storage design (§1.5);
- 4 and Rule 4, no probation week and no old store as the way back; the old store is deleted once the reseal is
  verified (§1.2, §3.2) *(changed 2026-11-28: at the first cold-launch unlock after setup that opens a space with
  content)* *(2026-12-08: superseded; accounts, §3.4)*;
- 7a to 7d, the coercion gate: lock-off for everyone with one warning, lock-on reseals the current space, coercer-
  created layers dropped at migration only (§1.3) *(2026-12-08: superseded; accounts, §3.4)*;
- 8a and 8b, kept, but the old store waits until every layer has migrated; Rule 2 stands for the migration (§3.1)
  *(2026-11-28: 8a gains a "drop that layer" choice)* *(2026-12-08: superseded; accounts, §3.4)*;
- 9a and 9b, no remove-space action; Erase All Data erases the current space only and leaves the install-wide
  keys (§5) *(2026-12-09: holds; accounts chosen, §3.4)*;
- 11a and 11b, the vault's own key from the space key, with an on-screen Face ID gate (§6) *(2026-12-09: holds,
  each account's vault from its own key)*;
- 14, no rehearsal feature (§2.5);
- 16, D2 of Bug 171: the Enclave does not take part in every guess;
- 17, the release is 2.1.0, so `release/v2.1.0` and `v2.1.0/` feature branches;
- 18, downgrade after migration is not supported, and the release notes say so *(2026-11-28: the loss is accepted,
  and the TestFlight notes say so too)*;
- 19, Bug 170's leftovers stay in Bug 170;
- ~~no typo check: no checksum and no retype before the first write (§1.5);~~ *reversed 2026-12-09: a credential that
  opens no account is refused (above); still no checksum and no retype;*
- a bundle for a contact in another space is handled exactly like a corrupt file (§1.5);
- 24, that screen says "The contact who sent this message was deleted or cannot be found", the same message as
  for a deleted contact, and today's app refuses a hidden contact's bundle the same way (decided 2026-10-31, not
  implemented);
- 23, the new store file is plain SQLite: every table sealed under a space key, each `WITHOUT ROWID` with a random
  16-byte key and the sealed record, and no SwiftData (decided 2026-11-01, not built; Bug 190);
- 25, whole-space writes: Erase shows nothing about data still held; a rekey and lock-on are part of Bug 120's
  stated limit; a space that migrates later appends noise rows with its batch, how many settled with 21 (decided
  2026-11-01);
- 21, the contact table's noise count: drawn per install, uniformly from 50–1,000, never stored, written at
  migration, at a fresh install's first launch and with a late migration batch, and never after (decided
  2026-11-01);
- 27, the key cache: memory only, and the key and every decrypted record dropped when the app goes to the
  background, locks or changes space, not on device lock (decided 2026-11-01);
- 22, an edit rewrites the contact's row in place, under the same ID, in place of "append a new row, shred the
  old", so the table grows only with contacts ever added, plus noise (decided 2026-11-01);
- 20, every contact gets a random 16-byte ID at creation (at migration for existing ones), held only inside its
  sealed record and in rows sealed under the same space key; the address-book ID is used once at import and never
  stored (decided 2026-11-02);
- 21's remainder: one table and one row size, about 8 KB, for every small space-sealed record (contacts, groups,
  backup keys, custody shards, the shard and restore queues), its type inside the seal, so item 21's one noise
  draw covers them all and there is no size spread to match; photos and vault entries stay out (decided
  2026-11-02);
- photos: their own table, one row per photo of one fixed size, about 24 KB, re-encoded at about 360 px with its
  metadata stripped, the original not kept, and no noise rows (decided 2026-11-02; ~~the leak this leaves is open~~
  *closed 2026-11-15: photos moved into the one table, whose noise covers them*);
- vault entries: their own table, 4 KB rows with notes limited to about 3.5 KB of text, and a noise count drawn per
  install uniformly from 10–200, never stored, written when the contact noise is (decided 2026-11-02);
- 26, a store-layer test that old ciphertext is gone from the file and its `-wal` after a write and a checkpoint,
  and the store closed when the app goes to the background so SQLite deletes the `-wal` instead of truncating it,
  with a test that it is gone (decided 2026-11-02);
- 27's grace period: 5 minutes in the background, as today, at every depth, through a copy of the space key in
  memory wrapped by a per-session Enclave key that works only while the phone is unlocked (decided 2026-11-02);
- 6, a spare iPhone with no real data, ideally an iPhone 11, for stage 3 on, and until it arrives a measuring app
  with its own bundle ID for the device timings (decided 2026-11-02; neither exists yet);
- the spec's 2026-10-15 sub-items: one salt and one Enclave key per install (forced by §1.5), and PBKDF2-HMAC-SHA256
  through CommonCrypto, not Argon2id, tuned to about 1 s on an iPhone 11; the rest were superseded or decided
  above (decided 2026-11-02);
- the data slices ship together, in one reseal (§7.1);
- 30, one person paired in two spaces: a 32-byte secret per pairing, held only in the contact's sealed record,
  mixed into every slot's key derivation; derived at pairing for new pairings, ~~swapped in a `RecipientPayload`
  field with a confirmation for existing ones, from the card's ML-KEM material for cards~~; each slot carries
  HMAC(secret, nonce) as its routing label in place of the outer `senderFingerprint`, and the sender proof covers
  it; shipped in a release before 2.1.0 (decided 2026-11-03). *Built in 2.0.1 as `bugs.md` Bug 196, without the
  swap: an existing pairing gets the secret only by exchanging keys again in person; cards deferred.*
- Bug 120 is recorded as a stated limit: a duress space protects against one image, not a series; what is fixed
  in one image is uniform records, sizes and no space tag (§5; it stays open in the register).

**Decided 2026-11-15 by the owner** (`decisions.md`, 2026-11-15):
- 29, each contact goes only to the space it was created in, with its pairing and prekeys; no copies;
- 29, one larger fixed row size for every small record, set from the largest contact or photo with headroom, with
  no per-field padding inside a sealed record, limits on growing fields and a cap on retired keys;
- photos move into that one table, so its noise covers them; vault entries keep their own table (§1.5);
- 28, a manifest row per space, checked at unlock; a whole-space rollback stays undetected *(2026-12-09: also what
  tells an account from a wrong credential, above)*;
- 31, Bugs 227, 222, 223 and 211 fixed in 2.0.2 and kept; Bug 234 a space row in stage 5; Bug 214 the
  data-protection entitlement in stage 0;
- §1.1, a later derivation change reseals each space at its next unlock, deriving both ways for a stated window;
- §1.3, re-enabling the lock is settled by 7c;
- 26's remainder, stale pages outside the file, is a stated limit, and step 16's guidance says so;
- 23, no SwiftData after migration, so Bug 190 closes for 2.1.0; no 2.0.x stopgap;
- Bug 170, legacy keychain prekeys deleted in stage 4, the custody key derived from the space key in stage 5;
- Bug 162, one padded custody record per owner, and a stated limit for a holder of the trustee's phrase.

**Decided 2026-11-24 by the owner** (`decisions.md`, 2026-11-24), which closes stage 2's list:
- spec §2 is rewritten in place for independent spaces, with the 2026-09 to 2026-10-15 text kept below it as its
  history, so every reference to it still resolves;
- the unlock cost: everything after PBKDF2 (the Enclave derivation, reading and trial-decrypting every row) takes at
  most 0.5 s at 1,000 contacts and 2 s at 5,000 on an iPhone 11; within it, no locator tag; over it, lazy decoding,
  then the locator tag before stage 4; the PBKDF2 target is never lowered (§1.5);
- 23, write order: the migration writes every row and its noise in one shuffled order and rebuilds the file once;
  a row's pages must follow its random ID and the header must match a freshly built file; if they don't, the store is
  rebuilt with `VACUUM INTO` a new file and an atomic replace when it closes after a session that added a row (after
  any write if rewrites move pages), which changes item 26's "rotation not adopted";
- 29, the row size: fixed in code on every install, never from the data; from the largest record any type can
  reach under its field limits, counting only fields that coexist, sealed, rounded up to 4 KB, plus one 4 KB page
  reserved inside the record; growth beyond the reserve extends every row with random bytes outside the seal in one
  release; contact text and vault notes past the record's budget go to overflow rows, so every existing contact
  fits; the number is set at stage 3 or 4;
- 29, retired keys: a retired key drops its ML-KEM material at retirement, and a contact keeps the public key and
  dates of its two latest retired keys only.

**Decided 2026-11-27 by the owner** (`decisions.md`, 2026-11-27):
- §1.6, binding: each seal's AAD is the table's label ‖ the row's 16-byte ID ‖ a one-byte field tag, fixed width on
  every row, built in the store layer and pinned by a test vector;
- §1.6, drafts: a draft is a small record in its space; its attachments are staged under a key from the space key
  and deleted when the store closes, and each launch empties `Drafts/` and the staging folder, so nothing about a
  draft exists outside the store at rest;
- photos stay at about 360 px and 24 KB, each its own row in the one small-records table, though that row is now
  48–64 KB; the photo never sets the row size;
- stated limits, which step 16's guidance states: images taken before the migration, older keychain images with
  the legacy prekey tags (Bug 170), and the old store while it waits for every layer (§4, §1.2);
- §8, 30: every pairing made before 2.0.1 keeps the identity fingerprint until re-paired in person, a stated limit,
  and shows the same re-pair note in every space;
- Bug 120 stays open, needs a decision: no fix is known.

**Decided 2026-11-28 by the owner** (`decisions.md`, 2026-11-27), spec §2.2's message-key items:
- old senders in the classical-only modes: a stated limit with §8, 30's re-pair note, which covers a pre-2.0.1
  classical pairing's `.longTermNoPQ` files opening with the passcode;
- the transport's records: a stated limit in step 16's guidance;
- the two prekey items: superseded by D9, their remainders in Bug 120 (open) and Bug 170's stated limit;
- also struck: "adding a depth shows across images", gone under spaces since 2026-11-02 *(2026-12-09: stays struck;
  accounts chosen)*.

*Superseded 2026-12-08 (above): nothing moves, and the offer goes.* **Decided 2026-11-28 by the owner: the phrase is opt-in** (`Docs/v2.0.0/PASSPHRASE_UX_REVIEW.md` §F and §G, PR #220;
`decisions.md`, 2026-11-28). It reverses decision 10 and the forced migration of §3.1 and §3.2, and replaces §F's
silent move (below):
- **The offer:** at the first unlock after the update, on an install with a PIN, a short neutral explanation and
  three choices, Migrate Now (the setup ladder), Remind me Later (7 days) and Dismiss. The copy is identical at every
  PIN layer, and its state is one install-wide value, never per layer. Not shown with no lock. It stays in Settings
  after Dismiss (§3.2).
- **Nobody moves until they act** (gap 1, below). Every install made before 2.1.0 stays on today's store, with no lock,
  a PIN or Secure Mode layers alike, until it opts in: Migrate Now, or turning the lock on for an install with none
  (§1.4's option 1, for these installs). Migrate Now moves straight from today's store to phrase keys, with the user
  present: one phrase for a PIN-only install, every layer's in one sitting from the real depth (Rule 2) for a Secure
  Mode install, or 8a's single layer at a decoy, with a "drop that layer" choice the same at every depth. An install
  made on 2.1.0 starts on the new store (§1.4).
- **The Secure Mode control stays as it is today** on every install made before 2.1.0: at a duress layer it shows
  "Activate Secure Mode", as an install without layers does (`Settings.swift:250`). The offer sits beside it.
- **No release-wide date and no gate (4b).** After Migrate Now, the old store is the fallback: it is deleted at the
  first cold-launch unlock, once every layer has migrated or been dropped, that opens a space with content (§1.2).
- **Downgrade:** accepted, as on 2026-10-16; a line in the TestFlight notes (item 18).
- **Also:** an explicit Unlock tap after 7 words, "Lock now" in Settings > Security and an icon-only padlock, the
  5-minute grace with no setting, setup copy asking for a contact or note in each space, no word swaps, and a write
  into a stray space accepted (the UX review, §F).
- **What it costs, none of it a security or privacy loss:** today's store and its code stay until a later release
  retires them, a release not yet set (open, needs a decision, below); and an install that hasn't opted in keeps today's store with today's properties,
  no worse than today, so everything the new store fixes reaches an install at its opt-in (§8, 31's list among them).

*Superseded 2026-12-08 with the opt-in (summary), except gap 2, below.* **Decided 2026-11-28 by the owner: the three gaps found while folding the opt-in in** (`decisions.md`, "The
passphrase is opt-in, 2026-11-28"), each taken alone:
- **Gap 1, the files and Settings marking Secure Mode installs: nobody moves until they act** (above). §F's silent
  move (PIN-only and no-lock installs moved at the update, Secure Mode installs left on today's store) would have
  left an unmoved Secure Mode install the only one on today's store, in any file listing, and "existing Secure Mode
  installs keep their controls" would have shown it in Settings at a decoy, to a coercer with no tools. Every
  install now holds the same files and Settings until it acts.
  - *Why the silent move goes rather than widens:* its one gain was that the files didn't show who opted in. The lock
    screen shows that to anyone who sees the phone (gap 2), so the gain was close to none, and it was what made the
    gap.
  - *First decided as B the same day, then replaced:* every install moved silently, each Secure Mode layer under its
    own phrase-less key in a fixed slot array with PIN routing, and the Secure Mode control retired everywhere. It
    closed the gap but cost a second key format until opt-in, the riskiest reseal in the app run unattended at the
    update for every layer, and no layer changes until opt-in.
  - *What remains of the same fact:* the PIN layers themselves. A 6-digit PIN adds no entropy, so until the install
    opts in they are as exposed to an examiner with code execution on the phone as today's device-bound keys are
    (Bug 119), as under every option.
  - *Not chosen:* the silent move with the control retired and the file difference stated as a limit; B; a deadline
    to opt in (finding 1 again, later); keeping it open.
- **Gap 2, the lock screen: a stated limit.** *(2026-12-08: closed by the always-on PIN/keyboard switch of §3.4,
  only if installs nobody touched get the switch too, §3.4 conflict 4.)* It shows whether an install opted in (7 words or digits), not how many
  spaces there are: a PIN install can hold layers as a phrase install can hold spaces, and the coercer's demand is
  the same either way. Step 16's guidance says so. Not chosen: a deadline for everyone (finding 1 again), or keeping
  it open.
- **Gap 3, the fallback after Migrate Now: 4b for every install.** The old store stays until the first cold-launch
  unlock that opens a space with content, for a PIN-only install as for a Secure Mode one. Until then the old data
  opens as it does today. With duress spaces the first cold unlock may use a decoy's phrase, which proves only that
  phrase. Not chosen: deleting at verification (§G as written), or a fixed 7-day window. *(Under B this was a
  phrase-less copy of each new key in its slot; under nobody-moves the old store is the copy.)*

**Decided 2026-11-28 by the owner: the entry screen** (`decisions.md`, "The phrase entry screen: a keyboard, then a
word list, 2026-11-28"; §2.2). An in-app QWERTY keyboard, then a list of up to 16 words to tap, about 31 taps a
phrase instead of 37. It supersedes 13a; the words on screen while typing are accepted. VoiceOver (13b) stands.

**Decided 2026-12-03 by the owner: the items still open** (`decisions.md`, "The passphrase design's open
decisions, 2026-12-03"), one at a time:
- **The phrase in screenshots, recordings and mirroring** (UX finding 8; §2.2): the words are kept out of captures
  on the setup screen and every entry screen, with detection behind it.
- *(2026-12-08: moot, nothing to migrate from a decoy under §3.4.)* **The lock screen while PIN and phrase paths coexist** (8a; §3.1): "Use an old PIN" on every install made before
  2.1.0 that has opted in, until today's store is retired, so a decoy's Migrate Now shows nothing a PIN-only
  install's doesn't.
- *(2026-12-08: moot with 8a.)* **"Drop that layer" at a decoy** (§8, item 8; §3.1): only the real depth can finish the migration, and the drop
  appears only in its sitting.
- **A file refused in the wrong space** (UX finding 15; §8, item 24): Occulta keeps no copy; ~~the refusal screen
  offers "Save a copy to Files" in every space.~~ *(2026-12-08, reversed:)* the right space opens the original from
  the channel that delivered it. A file AirDropped straight into Occulta and refused in the wrong space is lost
  unless the sender resends it.
- **The phrase key** (§6, 15a, reversed): an Enclave blob in the app container, so nothing of it outlives the app.
- **One identity key across a person's pairings in two spaces** (§6, 15b): a stated limit, in step 16's guidance.
- **Pairings made on 2.0.1 to 2.0.4** (§8, 31): the same re-pair note as pairings made before 2.0.1.
- **Introduction cards' routing switch** (§8, 30): a stated limit for 2.1.0.
- **When today's store is retired:** still open, but decided while planning the release after 2.1.0; the app sends
  no telemetry, so the opt-in count the earlier wording waited for can't be known. *(2026-12-08: with the PIN kept
  and nothing moving, installs nobody touches keep today's store; the question becomes whether it is ever retired,
  §3.4 conflict 5.)*
- **Stage 6's screens** (UX findings 5d, 7, 9, 10, 12, 13, 14, 16, 17; §2.2, §7.2): "Add another space",
  "Erase this data", "Remove the lock" and "Set a new phrase", "Forgot your phrase?", the accessibility table, a
  "hear it" button and an install-wide key layout, a clear-all with no reveal, the copy sweep and the numbered word
  column with no "Show new words". *(2026-12-08: "Remove the lock" and "Set a new phrase" assume a passphrase
  install; PIN↔passphrase switching, "Change lock" and the PIN pad are missing; "Erase this data"'s copy assumes no
  wrong try, §3.4 conflicts 1 and 2.)*
- **Bug 120** stays open (§5).

**Waiting on a measurement, each with its outcome decided:** the unlock cost (the spare iPhone 11, decision 6, with
the measuring app updated to the decided row size), the write-order test (stage 0, on the Simulator) and the row
size's number (stage 3 or 4, on the Simulator, Enclave blob sizes checked on the spare phone).

**Open, needs a decision:** none of stage 2's list. Still open:
- Bug 120's across-images limit, with no fix known;
- **when today's store and its code are retired** (raised 2026-11-28 by nobody-moves-until-they-act; *2026-12-08:
  whether it is ever retired, §3.4 conflict 5*). Until then every
  install made before 2.1.0 that hasn't opted in keeps it, and every one that has keeps "Use an old PIN" (§3.1). *2026-12-10, the
  question as it now stands (§3.4, "Moving to the new store"):* every upgraded install keeps today's store file,
  overwritten in place as its layers move, and an install nobody touches keeps its data there, with Bug 119's
  exposure, for as long as the store exists; "Use an old PIN" no longer exists, since the lock screen checks today's
  verifiers on every install. Retiring the store means either moving those untouched installs at that release, which
  breaks "nothing moves" then, or keeping today's store and its code for good.
  Retiring it means doing something about those installs: required setup at that release, which brings back finding
  1 at a later moment, or the PIN path kept for good. ~~To be decided after 2.1.0 ships, with how many installs have
  opted in known.~~ *2026-12-03: decided while planning the release that follows 2.1.0, whatever its number; the app
  sends no telemetry, so the opt-in count can't be known.* Whatever it is must be the same for every install, so the
  retirement marks no one.
- ~~**pairings made on 2.0.1 to 2.0.4**; **the phrase key's creation date**; **one identity key across a person's
  pairings in two spaces**; **what "drop that layer" drops when chosen at a decoy**~~ (raised 2026-11-29). *Decided
  2026-12-03 (above).*
- ~~**two traces of a migration started at a decoy** (raised 2026-12-07; §3.1): the old store left beside the new one
  shows it in one image, and the decoy empties in front of the coercer (item 29). A proposal, a migration at a decoy
  moving the whole store as one legacy space, is in §3.1, not decided.~~ *Superseded 2026-12-08: the legacy space is
  not chosen, and the migration it belongs to goes with the opt-in; each candidate in §3.4 handles a decoy its own
  way.*

The three gaps the opt-in raised were decided 2026-11-28 (above). Stage 2's other part, the model sweep for requirement 5, is still to do (§7.2),
and so is item 24's check against the long-term slot's derivation.

**What this is.** A plan for shipping the diceware phrase that replaces the PIN. It covers four areas:
- how the phrase is typed and learned;
- how installs with a PIN migrate;
- how data moves from the local DB key to phrase-derived depth keys;
- how multiple depths work under phrases.

**Where it sits.** [`PASSPHRASE_LAYER_KEYS.md`](../../Occulta/Features/SecureMode/PASSPHRASE_LAYER_KEYS.md)
owns the cryptographic design. [ROLLOUT_PLAN.md](ROLLOUT_PLAN.md) owns the sequencing of the whole hardening
plan. This document is a proposed refinement of that plan's stages 2–4 for the phrase alone.

**What it builds on.** The spec's design discussion of 2026-10-15, all of it open there. This document doesn't
restate it:
- one salt and one Enclave key per install (§1);
- storage for per-depth keys: depth keys from phrases, a chain between depths, a shared key, origin lists,
  and requirements 1–7 (§2);
- the finding that the write-frequency requirement can't be met against a surrendered phrase (§2);
- 7 words with PBKDF2 through CommonCrypto (§4);
- holding the key until the device locks (§4).

It also builds on the 2026-10-16 decisions (`bugs.md` Bug 168): the prekey refactor ships in 2.0.0 without
waiting for this work, and a downgrade must lose nothing, through a new store file (proposed then).
*2026-10-29:* the reseal writes a new store file, but a downgrade after migration is not supported (decision 18).

**What is new here.**
- Phrase entry and learning (§2).
- Each starting state's migration (§3), and the tests that prove it loses nothing (§3.3).
- Rule 4's way back (§1.2).
- The coercion gate under phrases (§1.3).
- Installs with no lock (§1.4).
- Key slots, considered and not adopted (§1.1).
- Stages and effort (§7).

Code references are against `75e86c39`.

---

## 1. Proposals and findings

### 1.1 Key slots: not adopted

**Decided 2026-10-19 by the owner: direct derivation.** Rows are sealed directly under `layerKey_D`, as the spec
has it, and key slots are not adopted. Release order B (§7.1) drops out with them. The comparison below is kept
as the record (`decisions.md`, 2026-10-19).

**The 2026-10-15 design.** A depth's header slot holds the canary, the key of the depth below it, and the
shared key. Rows are sealed under `layerKey_D` itself.

**Key slots.** The header slot would also hold a random depth key, and rows would be sealed under that key.
The chain would carry the random keys.

**What it buys.**
- **A later change to the derivation rewraps a slot.** Adding the Enclave step later, raising the PBKDF2
  count or changing the KDF no longer reseals every row. Older images keep the old slot, which is as strong
  as the phrase under the old derivation.
- **A device slot.** A depth key wrapped under an Enclave key that needs only an unlocked device. It gives
  installs with no lock (§1.4) and a lowered gate (§1.3) the same storage as everyone else. Direct derivation
  can do the same with a phrase-less derivation, so this is a convenience, not a capability.
- **A silent reseal before any phrase exists.** Every install reseals under device slots, and phrases come
  later.

**What it doesn't buy.** The first draft of this document overstated these:
- **Earlier images can still unwrap a device slot.** A device slot is on disk in every image taken while it
  exists. If the depth key later moves to phrase-only, those images can still unwrap it, through the old
  Enclave key's copy in the image. Moves to phrase-only include turning a lock on, raising a lowered gate,
  and graduation after a silent reseal.
  - Nothing documents that deleting an Enclave key revokes an older copy (Prekey Continuity §9, D9).
  - The rows stay under the same key, so those images also open data written later.
  - Only a rekey cuts them off, and a rekey is a reseal.
- **So the silent reseal costs a second reseal at graduation.** That is the cost Rule 1 exists to avoid.
- **Regenerating an exposed phrase needs a reseal either way.** Rewrapping protects only if no image was taken
  while the old slot existed, which can't be known.

**Without the silent reseal, what remains is the first point:** changing the derivation later without a
reseal. ~~**Open, needs a decision.**~~ **Decided 2026-11-15 by the owner: nothing is built for it now, and a later
change reseals each space at its next unlock** (`decisions.md`, 2026-11-15).
- The parameters are chosen with headroom (about 1 s on an iPhone 11) and no change is planned.
- A release that changes the derivation derives both ways on every phrase entry, on every install, for a stated
  number of releases, even when the new way opened something: otherwise unlock time would show whether a space has
  been opened since the update, and a decoy no one opens would take twice as long. A space the old way opens is
  resealed under the new key in one transaction. After the window the old way goes, and a space not opened by then
  is lost; the release notes say so in advance.
- The reseal shows across images as a whole-space write, within Bug 120's stated limit (decision 25).

### 1.2 Rule 4's way back: the old store file

*Superseded 2026-12-08; accounts chosen 2026-12-09 (§3.4); kept as the record.*

**Changed 2026-11-28 by the owner (opt-in, the UX review §F, 4b; summary):** the old store is deleted at the first
cold-launch unlock after setup that opens a space with content, not when the reseal verifies, on every install:
nothing moves before an install opts in, so every migration starts from it. No progress record is kept: the only state
is that the old store still exists. Under 8a it still waits for every layer, migrated or dropped. *2026-12-03 (§3.1):
4b applies per layer: a migrated layer leaves the old store at the first cold-launch unlock of its own space with
content, and the file goes when none is left; the space holds the link to its old layer in its sealed manifest row
until then, the one exception to "no progress record".* Until that unlock the
old data is as readable as it is today; under duress layers the first cold unlock may use a decoy's phrase, which
proves only that phrase.

**Superseded 2026-10-29 by the owner: no probation week.** The setup ladder (§2.5) is the only check that a phrase
is remembered. The reseal still writes a new store file, and the old store stays until the reseal has been
verified. Then it is deleted, with its keys, as for an install with no lock (§1.4). The old PIN is no longer a way
back, so a phrase forgotten after setup loses that space's data for good. Why it was dropped: the old store sits
on disk as exposed as today's data for the whole week, tracking progress needs a record per space (decision D),
and no mainstream app holds old data for days pending proof of recall. What remains of this section is the record
of the earlier design. The deletion list in §3.2 still applies, at the end of the reseal instead of at graduation.

**Decided 2026-10-19 by the owner: adopted as proposed below,** both the new store file and the old store as
the way back (`decisions.md`, 2026-10-19). ~~Still open: what a newer build does with a store an older build wrote
to in the meantime (ROLLOUT_PLAN, "A downgrade loses nothing").~~ **Decided 2026-10-29 (decision 18):** a downgrade
after migration is not supported.

Rule 4 keeps a way back until every phrase is proven. The migration requirement of 2026-10-16 proposes
writing the migrated data to a new store file and removing the old store only after the switch (ROLLOUT_PLAN,
"A downgrade loses nothing"). That old store can be the way back, with no new key escrowed anywhere.

**How the week runs.**
- **The reseal runs at phrase setup,** into the new store, sealed under phrase-derived keys only.
- **The old store stays untouched until graduation,** with its keys (the local DB Enclave key and the keychain
  random) and the PIN verifiers inside it.
- **A forgotten phrase during the week:** the old PIN opens the old store as it was at setup. Changes made
  since are lost, and the screen must say so.
- **An image taken during the week** holds two stores:
  - the old one, which shows data as of setup and is readable with the passcode, as all data is today;
  - the new one, which needs the phrases.
- **Graduation** deletes the old store, its keys and the Secure Mode PIN key together.

**Costs.**
- A phrase forgotten during the week loses that week's changes.
- Two stores sit on disk for a week.
- The old store stays as exposed as today's data until graduation.

**Compared with device slots (§1.1),** this leaves nothing that opens the new store once graduation is done.
~~**Open, needs a decision.**~~ **Decided 2026-10-19, superseded 2026-10-29** (top of this section).

### 1.3 The coercion gate under phrases

*Superseded 2026-12-08; accounts chosen 2026-12-09 (§3.4); kept as the record. 2026-12-10: 7a–7c as decided
2026-10-29 carry over to accounts (§3.4, "Lock off and lock on under accounts").*

Today the user chooses the PIN. Two coercion paths depend on that, and so does an absolute depth number.

**Decided 2026-10-19 by the owner (7a–7d; `decisions.md`, 2026-10-19).** The governing rule, raised by the owner:
lock off and lock on must behave identically at every depth and on every install, Secure Mode or not. That
covers the screens, the time taken, what Settings shows afterwards and what changes on disk. Any difference
identifies duress.
- **7a, lock off: kept, built one way for everyone.** Lock off stores the current depth's key under a
  device-only key, so the app opens without a phrase.
  - On an install without Secure Mode, that depth is depth 0. At a duress depth, it is that depth.
  - The container for that key exists on every install, filled with random bytes when no depth has its lock
    off, so its presence says nothing.
  - Images taken while a depth's lock is off can open that depth until it is resealed.
- **7b, the real depth: refused while duress depths exist.** To go lock-free, the real user removes Secure Mode
  first. A coercer is never at the real depth without its phrase, so the refusal is never observed.
- **7c, lock on in a decoy: a new depth below it.** A new phrase means a new key, which the parent's chain copy
  can't follow. Requirement: it takes the same steps and time, and shows the same contacts, as an ordinary
  install's lock-on, which reseals depth 0 under the new phrase. ~~How is design work, open, needs a
  decision.~~ *Superseded 2026-10-29: no new depth (below).* The real user doesn't need this flow to accept an existing phrase: once the lock is on, the lock
  screen does that.
- **7d:** below, under "Depths a coercer created".

**Decided 2026-10-29 by the owner for independent spaces (7b); 7c and 7d follow from it and from §1.5.**
- **7a stands.** Lock-off is built one way for everyone.
- **7b: the refusal is dropped.** The app keeps no list of spaces, so it can't know whether duress spaces exist.
  Lock-off is allowed in every space and on every install, with one warning, the same everywhere: anyone who
  unlocks this phone will open this data. The space's key goes under the device-only key. While the lock is off no
  phrase is asked, so the user's other spaces can't be opened until the lock is turned on again.
- **7c: no new depth.** Lock-on reseals the current space under a new phrase, exactly as an ordinary install's
  lock-on does, so there is nothing to make identical.
  - *2026-12-03, the controls (UX finding 10; `decisions.md`, 2026-12-03):* two actions, not a switch: **"Remove the
    lock"** and **"Set a new phrase"**, each stating its cost ("The old phrase will stop working", "You will learn 7
    new words"). After a new phrase the screen says the previous one now opens an empty space *(2026-12-09: it is
    refused instead, summary)*. The reseal shows
    progress and can't be cancelled. The same words at every space and on every install.
- **7d: migration only.** The old store's PIN list and `coercerBaseDepth` still name coercer-created layers, so
  they are dropped at setup with the contacts they created. After migration a coercer-created space is just
  another space, which the app can't list or drop.

The reasoning before the decision follows.

**The absolute depth number goes regardless.** Requirement 1 of the 2026-10-15 storage drops absolute depth
numbers: the persisted `currentDepth`, `coercerBaseDepth` and the verifier indices. The logic from Bugs 37,
58 and 61 is built on those, so it is rewritten whatever is decided here.

**Lowering the gate** (`disablePIN(at:confirmingPIN:)`,
[Manager+Security.swift:857](../../Occulta/Features/SecureMode/Manager+Security.swift)) opens the app at a
depth with no PIN.
- Under phrases, that depth's key has to open without its phrase. So it is stored under a device-only key, in
  either design.
- Raising the gate again leaves earlier images able to open that depth (§1.1).
- At a duress depth that may be acceptable. At the real depth it hands the real key to anyone with the
  passcode.
- The two options both have a cost. Warning the user leaves the protection in place but exposed. Allowing
  the switch only at duress depths makes the depths behave differently.

~~**Open, needs a decision.**~~ **Decided 2026-10-19 (7a, 7b), and 7b changed 2026-10-29** (above).

**Re-enabling the gate** (`reEnablePIN`,
[Manager+Security.swift:898](../../Occulta/Features/SecureMode/Manager+Security.swift)). The Bug 37 fix accepts
an unknown PIN at depth > 0 as a new layer. That keeps re-enabling indistinguishable from a first-time setup.
Phrases are generated by the app, so the flow can't be carried over as is.
- A first-time lock setup shows a new phrase. A real user returning to an existing depth needs to type their
  existing phrase in a flow that looks the same.
- One candidate: the confirmation step accepts either the phrase just shown (a new layer) or any existing
  phrase (route there).
- Its catch: anyone watching sees the user type something other than what the screen showed.

~~**Open, needs a decision.**~~ *Superseded by 7c (2026-10-29; confirmed by the owner 2026-11-15):* lock-on always
generates a new phrase and reseals the current space, the same on every install, so no flow has to accept an
existing phrase; other spaces are reached from the lock screen. Accepting the old phrase again would leave images
taken while the lock was off able to open the space.

**Depths a coercer created** through that path. The real user doesn't know their PINs, yet Rule 2 needs every
depth's phrase in one sitting. **Decided 2026-10-19 by the owner (7d): dropped at phrase setup** (§3.1), as
`forceDeactivateForRecovery` drops every layer today:
- **The contacts those depths created go with them,** as deletions (orphan-in-place). Under the 2026-10-15
  storage, a contact created at a duress depth stays hidden from the depths above only through that depth's
  origin list. Dropping the list without the contacts would put them in the real user's contact list.
- **A returning coercer** finds their PIN dead, as everyone's is after the release. ~~During the probation week
  the old store still opens with it, as it was at setup.~~ *Superseded 2026-10-29: no probation week (§1.2).*
- `decisions.md`, 2026-10-19.


### 1.4 Installs with no lock

*2026-12-08: the offer is superseded (summary); whether a fresh 2.1.0 install starts on the new store is open again.*
*2026-12-10: decided. A fresh 2.1.0 install starts on the new store, and every upgraded install creates it, empty, at
first launch (§3.4, "Moving to the new store").*

**Changed 2026-11-28 (opt-in, §3.1):** for an install made before 2.1.0, option 1 below: it stays on today's store
until the lock is turned on, which runs the migration then, to a phrase, with the old store kept until 4b's first
cold-launch unlock (§1.2). An install made on 2.1.0 starts on the new store as option 2 has it. Turning the lock on,
on a 2.1.0 install, sets a phrase, never a PIN; on an older one it offers the phrase beside today's PIN, whose settings
work as today until the install opts in (§3.2). The cost is option 1's: the code keeps two formats while such installs
exist.

**Decided 2026-10-19 by the owner: option 2, migrate everyone** (`decisions.md`, 2026-10-19).
- Depth 0's key is derived from an empty phrase, with the install's salt and Enclave key. Protection stays at
  today's level.
- With no phrase to forget, there is no probation week. The old store and its keys are deleted once the reseal
  checks out.
- Turning a lock on later reseals depth 0 through the same path.

The 2026-10-15 storage doesn't say what an install with no app lock does. Two options:

1. **It stays on today's store and key until a lock is turned on,** which runs the migration then. The code
   keeps two formats for as long as such installs exist.
2. **It migrates too,** with depth 0's key derived without a phrase (a fixed empty input). The code has one
   format. Turning a lock on later reseals depth 0.

Either way:
- an install with no lock keeps today's protection;
- whether an install has a lock stays visible, as it is today through `sealedNormalVerifier`.

~~**Open, needs a decision.**~~ **Decided 2026-10-19: option 2** (above).

### 1.5 Independent spaces

**Decided 2026-10-29 by the owner, from the brainstorm of 2026-10-27 to 29** (`decisions.md`, 2026-10-29). This
replaces the 2026-10-15 storage design (header slots with a canary, the chain, the shared key, origin lists).
Decision 1 is closed by it.

- **A space is a key plus whatever rows decrypt under it.** No shared keys, no pointers between spaces, no depth
  numbers. ~~A valid phrase that decrypts nothing is a new, empty space.~~ *2026-12-09: refused instead; new spaces come
  only from "Add another space" (summary).*
- **Phrases are generated by the app, 7 words, never chosen** (decision 12).
- **An empty duress space is acceptable.** The cover story is "I deleted everything", which needs deletion to
  look the same as another space's rows and as noise (below).
- **No canary record, and no record that only spaces have.** A per-space record is countable once its format is
  known, and the format is public.
- **No common pool.** No row is readable without a phrase or shared by all spaces. A coercer who types any
  phrase and sees common rows can subtract them from the duress view, and an empty difference exposes the decoy.
  A fresh phrase opens nothing, on every install.
- **The passphrase stays optional** (decision 5). An install with no lock migrates under an empty phrase, which
  has to bypass any phrase-format check. *2026-11-28 (opt-in, §1.4):* only an install made on 2.1.0 starts under the
  empty phrase; one made before it stays on today's store until the lock is turned on.
- **No per-space identity key** (15b). The identity stays in the keychain.
- **KDF input is the word indices**, not text, so case, Unicode and the four hyphenated words never enter it.
- **Deletion crypto-shreds.** A deleted row is overwritten with random bytes and kept, so deleted rows, other
  spaces' rows and noise look the same. The deletion marker moves inside the sealed payload; `Contact+Model.swift`
  keeps `deletionToken` in a plain optional field that queries filter on (`:106`, `:405`), so its nil or non-nil
  state is readable without a key. The soft-delete cap of 50 rows has to go with it.
- **No slot-indexed verifier arrays.** Today `sealedNormalVerifiers[0]` is always the master PIN and duress PINs
  match at N ≥ 1 (`AppLayerConfig+Model.swift:117-123`), so a duress holder learns that an index 0 exists.
- **No per-row key header** (decided 2026-10-29, replacing the brainstorm's proposal). Unlock trial-decrypts the
  contact and group records whole. They are text-only sealed records of a few KB, so 10k of them is tens of MB,
  which hardware AES-GCM reads in tens of milliseconds (an estimate, to be measured on a device). It isn't the
  per-row-key variant the 2026-10-15 design rejected either, since there is no row key.
  - **Photos live in their own table,** one sealed row per photo. The link is not a column: the sealed contact
    record lists its photos' row IDs, and a photo row names nothing. A contact can have none, one or two
    *(2026-11-02: none or one)*. Unlock
    never reads photos *(2026-11-15: it does once photos share the one table, below)*; they are fetched by ID once the contact opens. A retired photo is shredded like any
    deleted row. The table shows how many photo rows exist, not whose or which are active. ~~It needs noise rows
    in the same size buckets, and photos stored at bounded sizes, or the total would track the real photos of
    every space. The bucket sizes are open, needs a decision.~~ **Decided 2026-11-02 by the owner:** one fixed
    size, about 24 KB. A photo is re-encoded at import to about 360 px (3× a 120-pt avatar) with its metadata
    stripped, its quality lowered until it fits, and the original isn't kept; the thumbnail is made from it in
    memory. **No noise rows.** ~~*Open, needs a decision:*~~ right after migration the table holds exactly every
    space's photos, so a photo row that no contact in the open space lists proves another space. Deleted and
    replaced photos give cover only once the user has made some. The count also tracks every space's photos
    together. **Decided 2026-11-15 by the owner: photos go into the one table of small records** (`decisions.md`,
    2026-11-15). The one row size now fits the larger of a contact and a 24 KB photo (§8, 29), so a photo is an
    ordinary record there, its type inside the seal, and the table's noise covers it; the photo table goes. The
    cost: unlock can't tell a photo row from others before opening it, so it now opens photos too, roughly doubling
    its work when every contact has one; each photo's plaintext is dropped as soon as its type is read. Vault entries
    keep their own table (below).
  - **Vault entries keep their wrapped entry key** (`VaultEntry.encryptedEntryKey`), which is a cheap check of
    its own, so they need no new header. **Decided 2026-11-02:** their own table, 4 KB rows (an entry is text
    only: a seed phrase, a note or a key token, with notes limited to about 3.5 KB of text), and noise rows drawn
    per install uniformly from 10–200, never stored, written at the same moments as the contact noise (§8, 21).
    A hidden space of 40 entries stays unprovable on 79% of installs. At the cap the noise is about 0.8 MB.
  - **Fallback:** a 16-byte locator tag per row (an HMAC under a subkey of the space key), if a device
    measurement shows unlock is too slow. **The threshold, decided 2026-11-24 by the owner** (`decisions.md`,
    2026-11-24):
    - *What is measured:* on an iPhone 11 (decision 6), in Release, at the row size item 29 sets, with one photo per
      contact in the same table and 1,000 noise rows: everything after PBKDF2, that is the Enclave derivation and
      reading, trial-decrypting and decoding every row, at 100, 1,000 and 5,000 contacts, first pass and median. A
      return within the grace (§8, 27) costs the same. The same run sets PBKDF2's count: the smallest multiple of
      10,000 whose median is at least 1 s.
    - *Threshold:* at most 0.5 s at 1,000 contacts and 2 s at 5,000.
    - *Within it:* no locator tag.
    - *Over it, mostly in decrypting and decoding:* records are decoded lazily, which changes no format, and the
      run is repeated. *Over it in reading, or still over:* the locator tag, in the row format before stage 4,
      since adding it later is a migration of every row. A shred overwrites the tag with the row, or a phrase holder
      could pick out their own space's deleted rows.
    - *Never:* lowering the PBKDF2 target to pay for reading.
    - *What unlock time shows:* nothing the file doesn't. The part shared by every phrase scales with the table's
      total row count, which the file shows; the rest scales with the open space's own size, which whoever opened
      it sees.
    - *First:* the measuring app (PR #155) still uses 8,220-byte records and a photo table of its own; it is updated
      to item 29's size and photos in the one table before a device run means anything.
- **Removing a space:** unlock it, crypto-shred its rows into noise, and forget the phrase. The app keeps no record
  of the space.
- **Cost accepted:** a decoy goes stale unless it is actually used. Nothing copies the real space's changes into
  it.

- *(2026-12-08: a PIN lock needs a wrong try, for typos and lockout. Reversed 2026-12-09: a credential that opens no
  manifest row is refused, summary.)* **No typo check: no checksum in the phrase, no retype before the first write** (decided 2026-10-29, item H of the
  brainstorm dropped). A mistyped phrase opens an empty space, and the app can't tell it from a new one. Anything
  written there is reachable only by typing the same typo again. Phrase strength stays 7 words, 90.5 bits.

- **A bundle for a contact in another space** (decided 2026-10-29): the app ignores a bundle whose blinded
  `senderFingerprint` matches no contact in the open space, with the same screen, wording and timing as for a
  corrupt or misaddressed file. It reveals nothing about another space, and the file opens when the right space is
  open. No notice is shown, since a notice would name a contact the open space can't see. ~~Open, needs a
  decision (2026-10-31): a known person's file that won't open is the rejection oracle `b1f9045` removed (§8, 24).~~
  **Decided 2026-10-31:** the screen says "The contact who sent this message was deleted or cannot be found", the
  same as for a deleted contact, so "I deleted them" covers it (§8, 24). *2026-11-03:* this assumes one space
  matches the sender. One person paired in two spaces matches both, so the fingerprint is computed from a secret
  per pairing (decided 2026-11-03; §8, 30).

~~**Proposed in the brainstorm, not decided:** uniform records and noise rows (Bug 120).~~ **Decided 2026-10-29**
(§5, Bug 120): one sealed record per contact in one table, a few fixed sizes with noise rows in the same sizes, no
space tag, and ~~every change written as "append a new row, shred the old"~~ *(2026-11-01: an edit rewrites the
row in place, §8, 22)*. ~~Open, needs a decision: how many noise
rows there are, and a table that only grows (§8, 21 and 22).~~ **Decided 2026-11-01:** the contact table's noise
count is drawn per install, uniformly from 50–1,000, and never stored (§8, 21). ~~Open, needs a decision: a table
that only grows (§8, 22),~~ **Decided 2026-11-01:** an edit rewrites the row in place, so the table grows only with
contacts added (§8, 22). ~~Open, needs a decision: the noise for the other space-sealed tables (§8, 21).~~
**Decided 2026-11-02:** one table and one row size for every small space-sealed record, so the contact noise
covers them all (§8, 21); the "few fixed sizes" above become one.

**Unverified estimates:** unlock is about 1 s of KDF, 50–200 ms to fetch 10k rows and 10–20 ms to trial-decrypt
10k small headers. Not measured on a device.

**Measured 2026-11-01 on an iPhone 15 Pro, iOS 26.7.1** (`ContactRecordCryptoMeasurementTests`, mock 8,220-byte
records, crypto and encoding only, no store read; median of 5 passes):

| Records | Derive the space key (Enclave ECDH, ML-KEM, HKDF) | Reject 1,000 noise rows | Open all | Seal all | Total |
|---|---|---|---|---|---|
| 100 | 6.8 ms | 3.6 ms | 3.8 ms | 3.4 ms | 18 ms |
| 1,000 | 6.8 ms | 3.7 ms | 37 ms | 33 ms | 82 ms |
| 5,000 | 13 ms | 3.7 ms | 183 ms | 166 ms | 370 ms |

- One Enclave ECDH costs about 4.6 ms here against 0.23 ms on the Simulator, so one per record would cost 4.6 s at
  1,000 records. The design's one derivation per unlock stays.
- Opening is mostly JSON decoding: a noise row fails its tag check in under 4 µs.
- Still unmeasured: PBKDF2, reading the rows from the store, and an iPhone 11 (decision 6). *2026-11-24:* rows
  will be larger than 8 KB (§8, 29, likely 48–64 KB, an estimate), so these figures understate reading and
  authenticating; the threshold under "Fallback" above says what the device run decides.

### 1.6 Binding each sealed record to its row (step 5)

**The requirement is decided** (2026-09-26, `bugs.md` Bug 123; spec §2, requirement 6): every sealed blob is bound
to its row with an AAD built from the row's ID. ~~How it applies under independent spaces is proposed 2026-11-02,
not decided.~~ **Decided 2026-11-27 by the owner: the construction below, with the field tag on every row**
(`decisions.md`, 2026-11-27).

**What happens to the fields Bug 123 named.** Each one was sealed on its own with one fixed AAD byte, so a value
copied from one row to another opened cleanly. Under §1.5 and §8, 21 none stays a field of its own:

| Field | Today | Under spaces |
|---|---|---|
| `Contact.Profile.originDepth`, `.visibleThroughDepth`; `VaultEntry.visibleThroughDepth`; `BackupEncryptionKey.depth` | Depth stamps | Dropped (requirement 1): the key that opens a row is its space |
| `Contact.Profile.globalTrusteeDepth` | Always an encrypted −1 since Global Trustees retired; nothing reads it | Dropped; already due to leave the schema |
| `deletionToken` on `Contact.Profile`, `VaultEntry`, `BackupEncryptionKey`, `PendingShamirSecretRestore` | A sealed sentinel; the contact's is a plain optional that queries filter on | Inside the record's seal; a deletion crypto-shreds the row (§1.5) |
| `PendingShamirSecretRestore.attributeID` | Sealed on its own | Inside the record's seal, in the small-record table (§8, 21) |

So step 5 becomes binding whole records, not fields. Each row of the new store is a random 16-byte ID and one
sealed record (§8, 23); a vault entry's row holds two seals, its wrapped entry key and its content.

**Construction.**
- **AAD = a table label ‖ the row's 16-byte ID ‖ a one-byte field tag**, fixed width on every row *(decided
  2026-11-27; proposed with the tag only where a row holds more than one seal)*. A row with one seal uses one
  constant tag; a vault entry's key and content use two, as `VaultEntry.aad(for:)` does today. One layout, one
  pinned vector. The AAD is never stored, so the tag costs nothing in the file.
- **Every row of a table is bound the same way,** overflow and manifest rows included (§8, 28, 29). A contact lists
  its overflow rows' IDs inside its own seal, so one swapped between two contacts fails on the ID. The random bytes
  that extend a row when the row size grows (§8, 29) are outside the seal and bound to nothing, being random; the
  AEAD tag already authenticates the sealed length, so trying the old length then the new needs nothing in the AAD.
- **The label** is a constant per table: small records, photos, vault entries *(2026-11-15: photos are small records, and install-wide state has a table of its own; spec §2.1; so the labels are small records, vault entries and install-wide state)*. It is never stored, so it leaves
  nothing in the file, and it makes a record moved between tables fail whatever the row sizes are.
- **Not in it:**
  - the record's type, which is inside the seal (§8, 21); unlock doesn't know it before opening;
  - a creation date, since the new store has no plaintext column to take it from (today's `VaultEntry.aad(for:)`
    uses `createdAt`);
  - any space identifier, since none exists, and another space's key already fails.
- **Not adopted** (2026-11-27): a key per row, HKDF(space key, label ‖ ID), instead of an AAD, which binds the same
  and adds a derivation per row at unlock, its nonce isolation negligible at any real number of writes; and a
  per-space write counter in every AAD, which would close rollback per row but reseal every row of the space on each
  write (item 25's grouping), where the manifest row already covers rollback (item 28).
- **In the store layer, not at call sites.** Stage 0's store layer seals and opens only through calls that take the
  table and the row ID, so no caller can seal without them. The binding then costs nothing extra in stage 3 or 4.
- **The layout is a sealed contract,** like `Message.Draft.aad(for:)`: changing it makes every row unreadable. Pin
  it with a test vector.

**What it gains.** Within one space, a record copied onto another row fails to open and reads as noise. Without it,
the copy opens as that row:
- a photo copied onto another contact's photo row shows on the wrong contact;
- a contact's record copied onto a noise row makes a second live copy, so deleting the contact leaves one behind.

It costs no stored bytes and no measurable time, since the row ID is read with the row.

**What it doesn't stop.**
- Anyone holding the space's key, who can seal anything they like. Nothing binds against that.
- **Rolling a row back to an older version of itself.** ~~Open, needs a decision.~~ *Decided 2026-11-15: a manifest
  row per space (§8, 28), which catches a row rolled back or brought back, not a whole space rolled back.* An edit rewrites a row in place
  under the same ID (§8, 22), so an older ciphertext of that row from an earlier image still opens (§8, 26).
  Someone who can write the store can bring back a deleted contact's record, or a contact's earlier keys. Closing
  it needs something per space that changes with every write, which §1.5's "no per-space record" rules out (§8,
  28).

**Tests, before stage 3 counts as done:**
- A record copied from one row to another in the same table and space fails, and unlock skips it exactly as it
  skips noise: same path, no separate error.
- Two photo rows' ciphertexts swapped: both fail, and neither contact shows the other's photo.
- A record moved into another table fails, from the label.
- A vault entry's wrapped key or content swapped with another entry's fails (true today; carried over).
- Every migrated record opens under its new row ID, as part of C3's "data survives" test.
- The AAD layout matches its pinned vector.

**Still to sweep (stage 2):**
- sealed fields that stay in SwiftData's install-wide state;
- ~~drafts, which hold contact references sealed under the space key (§8, 20) but have no table assigned yet. Today
  they bind to their row ID and a field tag (`Message.Draft.aad(for:)`).~~ **Drafts: decided 2026-11-27 by the
  owner** (`decisions.md`, 2026-11-27).
  - *Found while assigning the table:* a draft's attachments are files outside any store, in
    `Application Support/Drafts/<draft id>/<file id>.<ext>`. The listing needs no phrase and shows how many drafts
    hold attachments, how many files, their sizes and types. Under spaces, one image and a decoy phrase show folders
    the decoy doesn't list, so another space exists; today a sensitive contact's draft is never written ("Option E",
    `DraftStore`), and spaces have no such flag. Group drafts' files are sealed under tier U's compose key, which
    needs no phrase, so a hidden space's would open, or their deleted remnants, on an AFU image with code execution.
  - *The draft* (recipient reference, text, thread bubbles, compose mode) is a small record in its space, bound as
    above; its text past the record's budget goes to overflow rows, as a contact's does (§8, 29).
  - *Its attachments last only while the space is open.* They are staged under a key derived from the space key, not
    tier U, and deleted when the store closes (background or lock); each launch empties `Drafts/` and the compose
    staging folder before any space opens. At rest nothing about a draft exists outside the store. The cost: an
    attachment in a draft is lost when the app leaves the foreground; leaving compose within the session keeps it.
  - *Not adopted:* attachments as rows in the store (a large video is hundreds or thousands of rows, a total count a
    decoy can't account for, readable with no phrase); today's files kept and sealed under the space key (fixes the
    key, not the listing: a new residual).
  - *Tests, before stage 4 counts as done:* after the store closes, `Drafts/` and the staging folder are empty; a
    draft's text survives a relaunch and its attachments don't; no staged file opens under tier U's compose key; a
    launch after a kill mid-session empties both folders before any space opens.

Each gets the same rule.

---

## 2. Typing the phrase

### 2.1 What the wordlist allows

Measured 2026-10-19 on the bundled `Assets/eff_large_wordlist.txt`:

| Measure | Value |
|---|---|
| Words | 7,776; letters a–z, plus 4 hyphenated: `drop-down`, `felt-tip`, `t-shirt`, `yo-yo` |
| Words that are the start of another word | None |
| Letters until a word is unique | Mean 5.29; 59% within 5 |
| Words sharing a given word's first 3 letters | Median 12, mean 18, max 85 |
| Taps per word, typing until unique | 5.29 (37 per phrase) |
| Taps per word, typing with a 4-word suggestion bar from the 3rd letter | 4.83 (34 per phrase) |
| Taps per word, keyboard then a list of up to 16 words (§2.2), the 7,772 words without a hyphen | Mean 4.38, median 4, max 7 (31 per phrase); the list comes after a median of 3 letters |
| A 6-digit PIN | 6 |

Because no word is the start of another, a word can commit itself as soon as its prefix is unique, with no
confirm step. *2026-11-28:* §2.2's word list replaces that commit.

### 2.2 Keyboard

*2026-12-08: the lock screen also needs a PIN pad, with a switch between pad and keyboard always on screen
(§3.4).*

**Design, decided 2026-11-28 by the owner** (`decisions.md`, "The phrase entry screen: a keyboard, then a word list,
2026-11-28"), superseding 13a. Mockup: [`mockups/passphrase-entry.html`](mockups/passphrase-entry.html).
- **Layout.** A title with **Undo word**, a row of 7 word slots, then one pane holding the keys or the word list,
  with the prefix and **↑ Up** in its header, then Unlock.
- **Keys.** In-app keys in US QWERTY order, three rows, styled as frosted glass with an `occultaAccent` rim. The keys never move. Letters that no list word continues
  with are dimmed and can't be tapped, so an impossible prefix can't be typed. A slip to a neighbouring letter that
  some word does continue with is still taken (the UX review's 5c); the pane's header shows it.
- **Prefix.** The letters typed so far, and how many words share them, show in the pane's header.
- **Word list.** Once 16 or fewer words share the prefix, the keys give way to those words as cards in two
  columns, each with its index in the list. One tap enters the word, and the keys come back for the next one.
  Nothing commits on its own, so typing past a word's unique prefix can't spill into the next word (5b).
- **Taking back** (5d). ↑ Up removes the last letter, from the keys or the list. Undo word clears the word in
  progress, or the last word entered when none is.
- **Dots.** Entered words show only as dots in their slots. A slot lights up as its word goes in, in a colour fixed
  by its position, iOS's system red to purple across the 7 slots, the same for every phrase; the colour never depends on the
  word. No key or word has a pressed state. Haptics: a tick per letter and a
  firmer tap per word; with haptics off, the prefix and the list still show progress (5f).
- **Taps.** A mean of 4.38 per word, a median of 4, at most 7: about 31 for 7 words, against 37 for the 2026-10-19
  design (§2.1).
- **Words.** The 7,772 words without a hyphen, which are the only ones the generator picks (§2.3): 90.47 bits for 7.
  The KDF's input stays each word's index in the bundled list.
- **Unlock** is an explicit tap after word 7. Every phrase gets the same wait and the same screen after it.
- **Accepted** (owner, 2026-11-28): the prefix, the dimmed keys and the list put the phrase on screen while it is
  typed, readable by an onlooker or a camera that can see the screen, more easily than taps on keys. The setup
  screen tells the user to shield the screen while typing, which belongs in step 16's guidance. The screen is the
  same in every space, so it shows nothing about other spaces.
- **VoiceOver** (13b) behaves as it does in iOS's own password fields. It now reads the listed words aloud as well
  as keys, so the setup screen's headphones suggestion to VoiceOver users matters more.
- **Fit.** In the mockup, the list's 8 rows of 52 pt fit an iPhone 17 Pro. An iPhone SE needs a smaller header
  above the pane; to be checked in the Simulator when built.
- **Not chosen,** with mockups made on the way: a word list showing only each word's length and last letter (in
  this layout the tag names the word for 86% of words); a radial dial of 8 × 9 × 9 × 12 sectors, 4 taps a word
  (its leaf ring needs an 8 pt font for 9-letter words); a fixed circular letter dial (letters are slow to find in
  a circle); two side-by-side panes (they don't fit at 44 pt, and one pane does the same with more room); a
  2,048-word list (77 bits for 7 words).

*Superseded 2026-11-28, the design as decided 2026-10-19 (12, 13a, 13b):* in-app letter keys with impossible
letters disabled; a word committing itself at its unique prefix, about 5.3 letters, so 37 taps a phrase; no
suggestion bar (13a), because it saves only about 3 taps and puts whole words on screen, easier to read from a
distance or on CCTV than taps on keys; no visual feedback on a tap, with committed words as dots and press-and-hold
to show them; the same shielding guidance and VoiceOver rule.

**Why not the system keyboard.** Nothing reaches the keyboard's learned words, and there is no paste, no
dictation and no third-party keyboard. Spec §4 requires this whichever way the rest is settled.

**Snapshots and state restoration.** The phrase stays out of both. `AppScreen` already covers the
app-switcher snapshot. *2026-11-12:* only with Secure Mode active (Bug 222); the cover must be on every install
(§8, 31). *Fixed in 2.0.2: the cover goes up on every install, and the design keeps it.*

**Screenshots, recordings and mirroring. Decided 2026-12-03 by the owner** (UX review finding 8; `decisions.md`,
2026-12-03). The phrase leaves the phone through the screen on the setup screen, which shows it whole, and on every
entry screen, whose prefix and word list rebuild it. A screenshot or recording lands in Photos and, with iCloud Photos
on, on every device on the account: the phrase, a forensic artefact, and, for screenshots of several setup screens, a
count of spaces that nothing else on the phone gives. The onlooker and the written copy (above, and step 16) are the
other routes, and neither syncs off the phone.
- **Kept out of captures.** On the setup screen and every entry screen (the ladder and the lock screen) the words, the
  prefix and the list are drawn inside a secure text field's layer, which iOS leaves out of screenshots and screen
  recordings.
- **Detection behind it,** in case an iOS release changes that undocumented behaviour: while the screen is recorded
  or mirrored (`sceneCaptureState`, iOS 17+) the words are hidden and the entry pane reads "Stop screen recording or
  mirroring to enter your phrase"; after `userDidTakeScreenshotNotification` a notice gives the steps to remove it
  (Photos, then Recently Deleted), and on the setup screen offers a new phrase, since nothing is written yet; a
  "Cover the words" button on the setup screen; setup copy that a screenshot is no place to keep a phrase.
- **Nothing records that a capture happened.** The notice is shown and gone. The screens are the same in every space.
- **Checked by hand** each release: the manual checklist screenshots the setup and entry screens once, since no test
  can prove the layer behaviour on every iOS version.
- **Cost:** someone who relies on mirroring can't type a phrase while it is on; the copy says so (UX finding 13).

**The rest of the entry screen, decided 2026-12-03** (UX findings 5d, 13, 14, 17):
- **A clear-all** beside Undo word. **No press-and-hold** to show the entered words: it would put the whole phrase on
  screen, and a slip costs only a retry, since a wrong phrase opens an empty space.
- **Accessibility,** the UX review's finding 13 table: a notice when VoiceOver speaks through the built-in speaker
  (not a block), "word 3 of 7 entered" on each word, Move up and Move down actions on the ladder, Dynamic Type to a
  limit and then a larger-key layout, dot state shown by shape and not colour alone, a hardware keyboard (letters
  only, under the same rules), Switch Control and Voice Control labels on every key, and left to right in every
  language for the dots and the ladder.
- **A "hear it" button** on the setup and ladder screens, through on-device speech, with the headphones advice;
  nothing is stored.
- **The key layout** (QWERTY, AZERTY, QWERTZ) is one install-wide choice in Settings, kept in the install-wide state
  under the device-only key, since the lock screen needs it before any space opens. It isn't detected: iOS doesn't
  expose the hardware layout reliably. No swaps (2026-11-28) and no translations.
- **The generated words** show as a numbered column. There is no "Show new words": a phrase stays exactly as drawn,
  except the new one offered after a screenshot.

### 2.3 Generator

Generation needs four changes. `Manager.PassphraseGenerator.generate` defaults to 5 words, and its
`% 7776` has a tiny bias: 2³² mod 7776 = 2560, so the first 2,560 words are very slightly more likely.

- **7 words**, per spec §4.
- **Rejection sampling** in place of the modulo.
- **Skip the 4 hyphenated words**, so the keyboard needs letters only. That costs 0.0007 bits per word.
- **A separate function.** `generate(sharedKey:)` produces the key-exchange comparison words. Those must stay
  byte-identical, or an older peer shows different words.
- *2026-12-03 (UX finding 17):* the new function's doc comments are written in full; today's are placeholders.

### 2.4 Option: a list with unique short prefixes

The generator could draw from a subset in which every word is fixed by its first few letters:

| Subset | Words | Bits per word | Words for ≥ 90 bits | Taps per phrase |
|---|---|---|---|---|
| Full list | 7,776 | 12.92 | 7 (90.5 bits) | 34–37 |
| One word per 4-letter prefix | 3,748 | 11.87 | 8 (95.0 bits) | 32 |
| One word per 3-letter prefix | 1,375 | 10.43 | 9 (93.8 bits) | 27 |

With a subset, entry can be fully blind: no suggestion bar, nothing on screen but dots. The tradeoff is one
or two more words to memorise. Spec §4's word count assumes the full list; a subset changes the count, not the
strength target.

**Decided 2026-10-19 by the owner (decision 12): the full list, 7 words** (`decisions.md`, 2026-10-19). Fewest
words to memorise. The cost is the suggestion bar of §2.2, which shows candidate words on screen as they are
typed (decision 13). *2026-11-28:* §2.2's word list, with the words on screen accepted.

### 2.5 Learning, and where gamification fits

Memorising is the real burden, more than typing: 7 random words per depth, so 21 for someone with two duress
layers. Gamification goes there.

- **Setup ladder.** See the phrase → fill 2 gaps, choosing from 4 words → put the shuffled words in order →
  type it unaided. Each step must pass before the next.
- **Probation progress.** Rule 4 becomes a ring that fills with correct entries spread over several days.
  When it completes, the app graduates (§3.2).
- **Rehearse: not built (decided 2026-10-29, superseding decision 14).** Routine use already makes users type the
  real phrase, since the key is held only until the device locks (spec §4). A duress phrase is typed rarely, and
  forgetting it loses only decoy content, which an empty duress space already accepts. No prompt, no Settings
  entry and no stored date. The text below is the earlier design.
- **Rehearse.** At the real depth, check any depth's phrase without changing depth. It counts toward that
  depth's Rule 4 progress. After graduation, duress phrases are rarely typed. A periodic rehearsal prompt
  would need a stored "last rehearsed" per depth. **Decided 2026-10-19 by the owner (decision 14):**
  - **A prompt about monthly at unlock,** with "Later", plus "Rehearse phrases" in Settings.
  - **What it covers.** Each depth prompts for the phrases of the depths below it. A depth with nothing below it
    never prompts, like an install without Secure Mode.
  - **What it stores.** The last-rehearsed date is one ordinary row in the general pool, sealed under that depth's
    key (requirements 1 and 7).
  - `decisions.md`, 2026-10-19.

**Constraints.**
- No notifications or badges; `OSTraceTests` forbids them.
- The only stored state is the Rule 4 progress. Per the 2026-10-15 requirements:
  - it lives in rows in the general pool, sealed under each depth's key (requirement 7), not in a
    32-entry array where only real entries change;
  - it names no absolute depth (requirement 1).
- The screens are the same at every depth. A duress depth shows only its own phrase's progress.
- Every lock user gets them (Rule 3).

**Decided 2026-10-19 (13a, 13b; §2.2):** no suggestion bar, and VoiceOver as in iOS's password fields, with a
headphones suggestion. *Superseded 2026-11-28 in part:* §2.2's keyboard and word list replace "no suggestion bar";
VoiceOver stands.

---

## 3. Migrating installs that have a PIN

### 3.1 Starting states

*Superseded 2026-12-08; accounts chosen 2026-12-09 (§3.4); kept as the record.*

**Decided 2026-11-28 by the owner: opt-in, and nobody moves until they act** (the UX review §F, items 1–4b, with gap
1 as decided the same day, summary; `decisions.md`, 2026-11-28). Nothing is required at the first unlock and nothing
moves at the update. Each starting state now runs as follows; the table after it is the earlier, forced version, and
its rows still describe what setup does once someone opts in.

| Today | At the update | When they opt in |
|---|---|---|
| No lock | Nothing changes; no offer | Turning the lock on sets a phrase and migrates depth 0 to the new store (§1.4) |
| PIN only | Nothing changes; the PIN stays the lock screen; the offer at the first unlock | Migrate Now: one phrase, the ladder, then the reseal into the new store; the PIN gate goes |
| Secure Mode with K duress layers | Nothing changes; the same offer at the first unlock, at whichever PIN was typed | At the real depth, K+1 phrases in one sitting (Rule 2), then one reseal of every layer |
| Unlocked at duress depth N | Nothing changes; the same offer | 8a: setup there is real for that layer; the real user finishes from the real depth later, or chooses "I don't remember it: drop that layer", the same choice at every depth, whose copy says what is lost |
| Gate lowered at depth N | Nothing changes; no offer there, since no PIN is typed | With the others when the real user opts in, its key under the device-only key (7a) |
| Depths a coercer created | Nothing changes | Dropped at setup with the contacts they created (7d) |

In every row the old store stays until the first cold-launch unlock after setup, every layer migrated or dropped,
that opens a space with content (4b, §1.2).

- **The Secure Mode control.** It stays as it is today on every install made before 2.1.0, duress PINs included
  (`secureMode` is on in the shipped `features.plist`): at a duress layer it shows "Activate Secure Mode", as an
  install without layers does (`Settings.swift:250`). The offer sits beside it, the same everywhere. After opting in,
  further spaces come from "add a space" (UX review finding 7). An install made on 2.1.0 has no PIN path.
  *2026-12-03:* "Add another space" in Settings → Security, on every install with the lock on, in every space. It runs
  the first setup's flow (generate, show under §2.2's capture rule, ladder, write with the space's manifest row). Its
  copy says a made-up phrase typed at the lock screen opens an empty space, which is not a protected one *(2026-12-09:
  dropped; such a phrase is refused, and this entry is the only way to make an account)*, and asks for
  a contact or note in the new space (P15); a contact can be added by hand in a fresh space, with no pairing. The entry
  says only that the feature exists; its writes are within Bug 120 (§5).
- **What this shows.** Until an install acts, its files and Settings are what they are today, the same with or without
  a lock or layers. After it opts in, the files show it, as the lock screen does (gap 2, a stated limit). To an
  examiner with code execution on the phone, the PIN layers stay as exposed as today's device-bound keys are (Bug 119).
- ~~**The lock screen while both paths exist** (8a, a Secure Mode install mid-setup) is left to stage 6 (UX review,
  finding 11).~~
- **The lock screen while both paths exist. Decided 2026-12-03 by the owner** (`decisions.md`, 2026-12-03). After a
  coercer's Migrate Now at a decoy, a lock screen that still took a PIN where a PIN-only install's no longer does would
  tell them other layers exist. So every install made before 2.1.0 that has opted in has **"Use an old PIN"** on its
  lock screen, until today's store is retired, the same on all of them.
  - With no old store behind it, a PIN fails exactly as a wrong PIN does today: the same wait, the same message, and
    nothing stored differently. It has the same attempt limits as today's PIN lock screen.
  - With the old store, a PIN opens its layer as today, where the real depth offers to finish (below).
  - **4b applies per layer.** A migrated layer's old copy and its PIN leave the old store at the first cold-launch
    unlock of its own new space with content; the old store file goes when no layer is left in it (§1.2). Without
    this, a decoy's old PIN would still open its old copy after that unlock on an 8a install, where a PIN-only
    install's fails, which is the same tell. The migrated space knows its old layer by a field in its own sealed
    manifest row (§8, 28), cleared when the layer is released: inside the space, unreadable and uncountable without
    its phrase. It is the one exception to "no progress record".
  - What it shows: that the install predates 2.1.0. It reverses "no PIN path after opting in" for those installs
    only, as an entry that opens nothing once the old store is gone.
  - ~~Left: an examiner with a file image sees the old store beside the new one until the real user finishes, within
    today's exposure; a stated limit until then.~~ *Reopened 2026-12-07: not today's exposure (below).*
  - Not chosen: a PIN/phrase switch only while layers remain (the tell above); the entry in Settings in every space
    (the same fact, one step deeper).
- **"Drop that layer" and who finishes. Decided 2026-12-03 by the owner** (§8, item 8):
  - **Only the real depth can finish the migration.** Nothing done at a decoy, its own setup included, makes the old
    store deletable (4b). The app knows which depth it is at and shows nothing of it.
  - **The drop appears only in the real depth's sitting** (Rule 2), at the step that asks again for a layer that
    already migrated alone. No decoy's flow has that step, nor does the real depth's on an install where nothing
    migrated alone, so the screens still match at every depth.
  - **Dropping** leaves that layer's old-store copy behind, so the migration can finish. Its rows in the new store stay
    as they are: they open under its phrase if it comes back, and look like noise otherwise. The copy says so.
  - Not chosen: letting a decoy drop itself, which gains nothing and gives a decoy an action toward finishing.

~~**Open, needs a decision (raised 2026-12-07 by the owner): two traces of a migration started at a decoy.**~~ *Superseded 2026-12-08 (§3.4).*
- **The old store left beside the new one.** Today every install has the old store, so its existence says nothing.
  After 2.1.0, a new store in use with the old store still beside it, for as long as the real user hasn't finished,
  says one thing: the migration started at a layer that isn't the real one, and other layers exist. A PIN-only
  install, or one migrated from the real depth, loses the old store at its first cold-launch unlock. One image with no
  phrase tells the two apart; across images the real user's later batch shows too. 4b per layer (above) makes the old
  store smaller, not absent. The 2026-12-03 stated limit called this today's exposure, which it isn't.
- **The decoy empties in front of the coercer.** Most contacts are created at the real depth and shown at the decoys
  (`visibleThroughDepth` holds `Int.max`; the setup's "the contacts you choose"), and under item 29 each contact goes
  only to the space it was created in. A decoy that migrates alone takes almost nothing with it, so the coercer who
  taps Migrate Now there sees a nearly empty space a minute after a full one. On a PIN-only install Migrate Now keeps
  every contact. Item 29's stated limit was written for a coercer who knew a decoy before the migration and checks
  later; under 8a the coercer is the one migrating. A keyless copy was considered and dropped on 2026-11-15 (item 29),
  for a decoy that looked full; it is not reconsidered here, since the proposal below keeps the decoy's view instead.

~~**Proposed 2026-12-07, not decided: a migration started at a decoy moves the whole store.**~~ *Not chosen 2026-12-08 by the owner: too complex.* It would close both
traces and replace 4b per layer.
- **What a decoy's Migrate Now does.** The decoy's phrase is generated, shown and checked as now. Then the whole of
  today's store, every layer's records with their depth stamps, is sealed into the new store as one **legacy space**:
  rows of the one size, under a random key `K_L`, shuffled with noise like any migration (§8, 23). Nothing is split by
  space yet. Today's store is under the one local DB key, so a session at any depth can read all of it.
- **How each layer still opens it.**
  - Every PIN in today's verifier arrays gets a **PIN slot**: `K_L` and that PIN's depth, sealed under a key from the
    PIN and the device-only key, in a fixed array of 32 slots (`AppLayerConfig.maxDepthCount`), the rest random bytes.
    "Use an old PIN" trial-opens the slots. Every install made before 2.1.0 that has opted in carries the array, all
    random on a PIN-only install, so its presence says what "Use an old PIN" already says.
  - The decoy's new phrase opens one **access row**, sealed under its phrase key like any row: `K_L` and its depth.
    The decoy's view is then exactly today's, borrowed contacts included.
  - The decoy's own PIN slot is overwritten with random bytes at the first cold-launch unlock of its phrase with
    content, so its old PIN then fails as on a PIN-only install after 4b. The access row names the slot.
- **The old store** is deleted at 4b's first cold-launch unlock with content, on every install alike: the legacy space
  holds everything it did. 4b per layer and the manifest link are no longer needed.
- **The real user finishes** with the real PIN, which opens the legacy space at depth 0 and offers to finish. The one
  sitting (Rule 2) gives every layer its phrase and splits the legacy space by item 29: each contact to the space it
  was created in. The decoy that migrated first needs its phrase typed again, which writes its space and rewrites its
  access row as an ordinary row; or "drop that layer". Then the legacy space and its slots are shredded. The decoy
  loses its borrowed contacts here, in private, which is item 29's stated limit as written.
- **A second decoy** that migrates before the real user finishes gets its own phrase and access row into the same
  legacy space; nothing else moves.
- **Layers a coercer created** (7d) stay in the legacy space with their PINs, since dropping them from a decoy would
  be visible to the coercer who made them; they are dropped when the real user finishes.

**What each observer sees under the proposal.**
- *One image, no phrase:* the new store's rows, its noise and the 32-slot array, the same as after any migration. The
  old store is gone at 4b everywhere.
- *A coercer at the decoy:* the decoy unchanged, the same lock screen and "Use an old PIN", and the decoy's old PIN
  failing after the first cold unlock, as on a PIN-only install.
- *Across images:* the decoy's migration writes the whole store, as the real depth's does; the real user's finish
  rewrites it later, a whole-space write within Bug 120.
- *Code execution, or the passcode with the PIN or the decoy's phrase:* the legacy space opens whole, as today's store
  does today (Bug 119); no weaker.

**Open in the proposal, to settle before deciding:**
- **The surrendered decoy phrase reads its access row,** which holds a depth number. With a forensic tool and the
  phrase, an examiner learns the decoy's depth is not 0 until the real user finishes. The row could hold a slot index
  in place of the depth, with the depth only inside the slot, but the slot still opens with the phrase-derived key.
- **The migration's length.** At a decoy it seals the whole store, so it takes as long as the real data needs. A decoy
  showing 3 contacts that takes a minute to migrate is a tell. The progress screen would have to run on a fixed
  schedule, at least as long as the largest store it expects.
- **Disk space.** Sealing the whole store needs room for a second copy; "not enough space" at a decoy showing little
  data is a weaker form of the same tell. The message is the same at every depth.
- **A second key format** (the legacy space and its slots) stays until the real user finishes, or until today's store
  is retired.

**Tests the proposal needs.** Migrate Now at a decoy over a seeded store in every visibility class: every layer's
records byte for byte in the legacy space; the decoy's view unchanged, borrowed contacts included; every other PIN
opening its depth through "Use an old PIN"; the decoy's PIN failing after its cold unlock exactly as a PIN-only
install's does after 4b; the old store gone at 4b; one image's structure the same as a PIN-only migration's. The real
user's finish: the split by item 29, a dropped layer's rows shredded, the legacy space and slots gone. A crash at any
step leaves the old store whole until the new store verifies (M6). **No data is lost:** nothing is split or dropped
before the real user's sitting, and the old store stays until the legacy space opens at a cold launch.

*The earlier, forced version (2026-10-19 to 2026-11-27):*

Assuming §1.2: the reseal happens at phrase setup, into a new store.

| Today | At phrase setup | Notes |
|---|---|---|
| No lock | The reseal, with depth 0's key from an empty phrase; no probation week | The old store and its keys go once the reseal checks out (§1.4) |
| PIN only | 1 phrase; the reseal into the new store | ~~The old store stays until graduation~~ The old store goes once the reseal is verified (2026-10-29, §3.2) |
| Secure Mode with K duress layers | At the real depth, after the master PIN: K+1 phrases in one sitting (Rule 2), then one reseal of every depth | Only the real user can give every phrase |
| Unlocked at duress depth N | The same prompt as everywhere. Setup there sets up that depth for real: its phrase, and the data it can see, in the new store. The real user finishes the other depths later from the real depth, typing the decoy's phrase again | **Decided 2026-10-19** (8a, below) |
| Gate lowered at depth N | Behaves like an install with no lock: silent migration, no prompt, the depth's key under a device-only key (7a). The real user gets back by turning the lock on (7c) and using the lock screen, then finishes setup | **Decided 2026-10-19** (8b, below) |
| Depths a coercer created (`coercerBaseDepth > 0`) | Dropped at setup, as `forceDeactivateForRecovery` does today, together with the contacts they created | **Decided 2026-10-19** (§1.3) |

**Decided 2026-10-19 by the owner (8a, 8b; `decisions.md`, 2026-10-19).**
- **8a. A setup started in a decoy is real for that decoy.** Its phrase is set, and the data it can see moves
  into the new store, under its key and the shared key.
  - The real user finishes the other depths later, from the real depth, typing the decoy's phrase again. Rule 2
    holds from then on.
  - The exception to Rule 2 is visible only by comparing images over time, the leak the spec already lists as
    open (Bug 120).
  - Until the real user finishes, the old store opens with the passcode, as all data does today. So the window
    is no weaker than today.
  - **Changed 2026-10-29 (no probation week, §1.2):** the old store and its keys are deleted only once every layer
    in its PIN list has migrated, not when a single reseal verifies. This is a state of the migration alone and
    nothing of it is kept in the new store. 8b follows the same rule: a layer with its lock off migrates silently,
    and the old store waits for the others. Rule 2 stands for the migration: the real user sets up every layer's
    phrase in one sitting.
- **8b. A decoy with its lock off behaves like an install with no lock.** It migrates silently, with no prompt,
  and its key stays under a device-only key (7a).
  - The real user gets back by turning the lock on (7c) and typing the real phrase or PIN at the lock screen,
    then finishes setup.
  - ~~The depth 7c creates on the way is removed later (decision 9).~~ *Superseded 2026-10-29: 7c creates no
    depth, and there is no remove action (§1.3, decision 9).*

### 3.2 Probation and graduation

*2026-12-08: the offer described here is superseded (summary).*

**Superseded 2026-10-29: there is no probation or graduation.** The deletion below runs when the reseal has been
verified, with the same caveat for tier U's `r_U` and ML-KEM record. *Changed 2026-11-28 (4b, §1.2):* it runs at the
first cold-launch unlock after setup, every layer migrated or dropped, that opens a space with content. The "use my old PIN" option and the Rule 4
progress ring (§2.5) are not built. What a forgotten phrase costs is stated in the setup copy, which is the only
safeguard besides the ladder. ~~Decision 10 (setup required at the first unlock) stands.~~ *Reversed 2026-11-28:
opt-in (below).*

**During probation.** Until graduation, the lock screen asks for the phrase. Every lock user also gets
"use my old PIN", which opens the old store as it was at setup (§1.2).

**Graduation.** When every phrase is proven, these are deleted together:
- the old store;
- the local DB Enclave key (`local.db.se.key.occulta`), which leaves every copy of the old store unreadable.
  - *Corrected 2026-10-24 for Bug 171's fix (#123):* tier U's Keychain secret `r_U` (`local.db.random.key.occulta`)
    and, on iOS 26+, its ML-KEM record (`local.db.pq.key.occulta`) also key shard custody, the restore buffer, the
    PIN-verifier wrap and compose staging.
  - So they go only once nothing else uses tier U (ROLLOUT_PLAN stage 4).
- the Secure Mode PIN Enclave key (`app.layer.key.occulta.v1`).

**What the deletion shows.** Keychain items carry creation dates, and an item's absence is visible. ~~Since every
install migrates (§1.4), every install loses the old keys: at once with no lock, at graduation with one. Their
absence says only that the install has migrated.~~ *2026-11-28 (opt-in, nobody moves until they act):* an install
loses the old keys, `app.layer.key.occulta.v1` among them, at 4b's unlock after it opts in, and keeps them until then,
as every install made before 2.1.0 does. Their absence says only that it has opted in, which the lock screen shows
anyway (gap 2). ~~The deletion's date can still differ by about a week between
the two, which says no more than today's verifier scalar about whether there is a lock.~~ *(A leftover of the
probation week: with no week and no forced migration there are no two dates to compare. The deletion's date is 4b's
unlock, after the install opts in.)*

**The offer. Decided 2026-11-28 by the owner, reversing decision 10** (the UX review §F, items 1–2; `decisions.md`,
2026-11-28).
- **When:** at the first unlock after the update, on an install with a PIN. A short, neutral explanation and three
  choices: **Migrate Now** (the setup ladder), **Remind me Later** and **Dismiss**.
- **Remind me Later** waits 7 days: one stored date, written at the tap; the offer returns at the first unlock after
  it, and Later again re-arms it. **Dismiss** ends it; the feature stays in Settings.
- **Neutral copy.** It appears at whichever PIN was typed, a duress layer included, so it never mentions coercion,
  duress, spaces or hidden data: "Replace your PIN with a stronger 7-word passphrase" is the level of claim. A string
  test checks it.
- **Identical at every PIN layer,** and Migrate Now at a duress layer starts setup there (8a).
- **One install-wide state, never per layer:** not yet offered, remind after a date, dismissed. Every PIN install
  writes it the same way. The stored date is a per-install trace, no more revealing than the update's own date.
- **Not shown on installs with no lock;** turning the lock on offers the phrase beside today's PIN (§1.4).
- **No notifications or badges** (`OSTraceTests`).
- **Until an install opts in, its PIN settings are today's:** setting and removing the PIN, and Secure Mode, work as
  they do now (the summary, gap 1).
- **Rule 3: a stated limit, decided 2026-11-28 by the owner (gap 2, summary).** With no end date, the lock screen shows
  from then on whether an install opted in (7 words or digits), and so do the files once it has. Rule 3 permitted an
  opt-in period only if every lock user is offered it, which this does, and only if short, because early adopters mark
  themselves, which this isn't. It says nothing about how many spaces there are: a PIN install can hold layers as a
  phrase install can hold spaces. Step 16's guidance says so.

**UX findings 10–12 under opt-in** (re-read 2026-11-28 as the UX review asks):
- **10, lock off and on.** It now applies only to installs that opted in; before that the PIN toggle is today's. After
  opting in there is no PIN path, so removing the lock and turning it on again sets a new phrase (7c).
- **11, the mixed window.** It now exists only on Secure Mode installs that opt in at a decoy (8a); the "drop that
  layer" choice is adopted, so Rule 2 can always be finished. A PIN lock screen no longer marks anything by itself,
  since every install keeps its PIN until it opts in. The dual lock screen of that window is still stage 6's to design.
- **12, forgetting.** Unchanged for anyone who opts in. Gap 3 (2026-11-28): every install keeps the old store as its
  fallback until the first cold-launch unlock that opens a space with content (4b).

*Superseded 2026-11-28: the setup deadline.* **Setup deadline. Decided 2026-10-19 by the owner (decision 10): required at the first unlock after the update,**
with no "Later" (`decisions.md`, 2026-10-19).
- ~~There is no opt-in period, so setting up early marks no one (Rule 3).~~ *Superseded 2026-11-28: opt-in, with no
  end date; the files mark no one, the lock screen is a stated limit (above).*
- After the update, no install keeps the PIN path ~~beyond the probation week~~ once its reseal is verified
  (2026-10-29: no probation week).
- The cost: after the update, a lock user can't use the app until setup and its learning steps are done, even
  at a bad moment.
- A decoy is no different (8a).

### 3.3 Migration tests

*Superseded 2026-12-08; accounts chosen 2026-12-09 (§3.4); kept as the record.*
*2026-12-10: the tests for accounts are in `ACCOUNTS_REFACTOR_PLAN.md` §5, which reuses this section's fixture.*

**Added 2026-11-03 at the owner's request.** These tests prove that moving from today's encryption to phrase-derived
space keys loses nothing, with the lock on and with it off, on mock data. They are register C3's "data survives"
test (TEST-2) for this migration. No slice counts as done until its part passes (§6).

**The mock data: today's store, sealed the way today's app seals it.** Build on Bug 171's frozen fixture
(`LegacyStore` in `OccultaTests/SecureMode/KeyResealFixtures.swift`). It already seals a value for every encrypted
field under fixed `TestKeyManager` keys, in both key forms (`KeyForm`: below iOS 26 and iOS 26+), with byte values
checked against recorded ones. It needs the following added:
- **Several depths, with data at each.** That means contacts in every visibility class:
  - visible everywhere;
  - visible through depth N;
  - hidden at every duress depth;
  - created under coercion at depth N (`originDepth`);
  - soft-deleted.
- **Vault entries** at each depth, plus one that is unclassified.
- **Groups** whose members span those classes, **drafts** addressed to them, **backup keys**, **custody shards**,
  **restore records** and the **queue records** listed in §8, 21.
- **Every field filled.** Each contact also has a prekey record, and one has a photo.
- **Edge cases:**
  - empty strings;
  - a contact ~~record larger than its 8 KB row~~ whose text is past the record's budget: it migrates whole, the
    rest in overflow rows (§8, 29);
  - a vault note longer than about 3.5 KB: the same, in the vault table;
  - a large, detailed photo: it re-encodes to about 360 px under 24 KB (§1.5; kept 2026-11-27).

  ~~What the migration does with the three that don't fit is open, needs a decision (§8, 29).~~ *Decided 2026-11-24
  (§8, 29) and 2026-11-27 (photos): nothing is refused or trimmed.*
- **What each depth shows, spelled out in the fixture as literal lists.** A fixture guard checks that today's code
  (`Contact.Profile.isVisible(atDepth:)`, `VaultEntry.isVisible(atDepth:whenUnclassified:)` and the group and
  backup-key filters) agrees with those lists. A later change to today's filters then can't quietly move what the
  tests expect.

**What every test checks.**
1. **Each space shows exactly what its depth showed.** After migration, opening each space with its phrase shows
   the same records as the literal list for that depth, with the same plaintext, compared field by field. Nothing
   may be missing and nothing extra may appear.
   - Photos are compared by what the re-encoding promises (§1.5): the photo decodes, is about 360 px, carries no
     metadata, and belongs to the same contact. The original isn't kept, by decision.
2. **References resolve within the space.** Every group member, draft recipient, custody and shard payload and
   `TrusteeTag` in a space names a contact in that same space: the one it named before, now by its random ID (§8,
   20). No reference holds the old identifier's ciphertext, and no reference holds an address-book ID.
3. **Prekeys survive.** A message sealed to a contact's prekey before the migration opens after it, in the space
   that holds the contact (ROLLOUT_PLAN, "Prekeys survive the retagging").
4. **Nothing opens anywhere else.** No record opens under another space's key, and a fresh phrase opens nothing.
   Noise rows open under no key. Each record is bound to its row (§1.6). The new store's row count equals the
   records of every space plus a noise count inside the decided range.
5. **The old store isn't touched until every layer has been migrated and verified.** Before that, it is
   byte-for-byte what was seeded and still opens with the old PINs. Afterwards the store and the keys §3.2 lists are
   gone (Bug 138). *2026-11-28 (4b):* gone at the first cold-launch unlock after that which opens a space with content,
   not before.
6. **Reads fail loudly.** A seeded value that won't open under today's key stops the migration with an error
   (register C1). Nothing is written or deleted, and the user's data is left as it was.

**One test per starting state (§3.1).** Each one runs in both key forms.

| Starting state | What the test does | What must hold, beyond checks 1–6 |
|---|---|---|
| No lock (PIN never set) | Migrates silently under the empty phrase | Depth 0's view is in the space of the empty phrase; no prompt |
| PIN only | Sets up one phrase | Depth 0's view is in the phrase's space |
| Secure Mode with K duress layers, for K = 1 and K = 3 | Sets up K+1 phrases in one sitting from the real depth (Rule 2) | Each depth's view is in its own space |
| Unlocked at duress depth N (8a) | Sets up at N, then later finishes from the real depth, typing N's phrase again | After the first step, only N's view is in the new store, and the old store is intact and opens with every PIN. After the second, every depth's view is in its space and the old store is gone |
| Lock off at duress depth N (8b) | Migrates N silently under the device-only key; later the real user turns the lock on and finishes setup | Same as 8a: the old store waits for the other layers |
| Depths a coercer created (`coercerBaseDepth > 0`) | Sets up as in the K-layer case | The coercer's depths and the contacts born in them are in no space, and their rows are shredded. Everything else checks 1–6 as usual. This is the one deliberate removal, by decision 7d |

**Added 2026-11-28: the opt-in path** (the UX review §G, folded in and changed for gap 1's "nobody moves until they
act", summary; §3.1). §G's silent move is not built, so its move tests become tests that nothing moves, and its
migration order applies to Migrate Now. Unit tests for every item; where a real Enclave is needed the suite gates on
it, otherwise it injects a key manager.

*Migrate Now, in order:*
1. Seal every row of every layer being migrated under its phrase key into the new store, shuffled with the noise rows
   (§8, 23).
2. Open the new store and compare every record with the old one.
3. Switch the app to the new store.
4. Keep the old store and the keys it alone used until the first cold-launch unlock, every layer migrated or dropped,
   that opens a space with content (4b, §1.2); delete them then. A fault in steps 1 to 3 leaves the old store whole.

*Its tests,* beyond checks 1–6 and the starting-state table above, which run at Migrate Now:
- **Nothing moves at the update.** On every starting state (no lock, PIN only, Secure Mode with K = 1 and K = 3, a
  lowered gate, coercer-created layers), launching the new build leaves the old store and every keychain item
  byte-for-byte unchanged until the install acts (the `InteropVectors.json` approach), apart from the offer's one
  install-wide value.
- **Uniform until acted on.** Settings, the lock screen and the files are identical at every layer of a Secure Mode
  install and on a PIN-only install: the Secure Mode control as today, the offer beside it (an `OSTraceTests`-style
  test).
- **Faulty sealer.** An injected failure at each of steps 1 to 3 leaves the old store untouched and the PIN working.
  No half-built new store remains, and the next attempt starts over.
- **Interruption.** Killing the process at each step leaves the old store whole and opening with the PINs, and the
  next attempt starts over with the phrases typed again (UX review, finding 1, suggestion 4).
- **No lock.** Turning the lock on with the phrase migrates the same way (§1.4); 4b applies.
- **The offer.** Shown at every PIN layer with identical copy; a string test finds none of the coercion, duress or
  space words. Dismiss and Later write one install-wide value, never one per layer; Later's date is 7 days ahead; not
  shown with no lock.
- **Wrong-phrase flow.** After Migrate Now, a mistyped phrase opens an empty space with no error and takes the same
  time as a right one (UX review, finding 2).
- **4b.** After Migrate Now the old store survives every launch until a cold-launch unlock opens a space with
  content, and is deleted then with its keys; a warm return within the grace, or an unlock of an empty space, deletes
  nothing. Until then the old PINs still open it.
- **"Drop that layer" (8a).** ~~Dropping a forgotten layer from any depth finishes the migration with that layer's data
  in no space, and the copy is the same at every depth.~~ *2026-12-03 (§3.1):*
  - Migrate Now at a decoy, then a cold-launch unlock of that decoy with content: the old store and the real layer
    stay, and the real PIN still opens the real layer.
  - A drop at the real depth: every other layer migrates and the old store goes at 4b's unlock; the dropped layer's
    rows in the new store are byte for byte as they were.
  - No decoy's flow offers the drop.
- **4b per layer (§3.1).** Migrate Now at a decoy, then a cold-launch unlock of that decoy with content: the decoy's
  old PIN then fails exactly as a PIN-only install's does after 4b, and the real PIN still opens the real layer.
- **"Use an old PIN" (§3.1).** On an install whose old store is gone, a PIN takes the same time, shows the same
  message and stores the same things as a wrong PIN on an install that still has it.
- **Capture (§2.2).** The phrase screens hide the words while `sceneCaptureState` is active; the screenshot notice
  writes nothing.
- **A refused file (§8, 24).** A refused file opened in place from Files is left as it was, nothing is left in the
  container, and the refusal screen ~~with its "Save a copy to Files"~~ is identical in every space.
- **The phrase key (§6, 15a).** Its blob is in the app container; opting in creates no keychain item.

**The lock turned on and off after migration.** On every starting state, after migration:
- the lock is turned off (7a);
- it is turned on again, which reseals the space under a new phrase (7c);
- on an install that had no lock, it is turned on for the first time (§1.4).

After each step, the space shows exactly what it showed before the step, and the old phrase opens nothing.

**Interruptions and repeats.** These carry Bug 171's crash-safety tests over:
- Interrupted at each write point: nothing becomes unreadable, the next launch finishes, and a third run changes
  nothing. *2026-11-28:* for the reseal into phrase keys, "the next launch finishes" becomes "the next attempt starts
  over", with the phrases typed again, since the keys come from them (Migrate Now's tests, above; UX review, finding 1,
  suggestion 4). The old store stays whole throughout.
- A new record is opened and compared before anything old is deleted. A faulty sealer leaves the old store whole.
- At scale (2,000 contacts across three depths, as in `KeyResealScaleTests`), time and memory are attached.

**Where they run.**
- They run on the Simulator, under `.ambientFrozenTestKeyManager`, with the KDF's cost injected (§6) and the
  store in a directory of the test's own (Bug 192).
- Variants that need a real Enclave are gated with `.enabled(if: secureEnclaveAvailable())`.
- They never run on a phone that holds real data. The device run waits for the spare phone (§8, 6) and belongs to
  stage 7.

**When they land.**
- Stage 0 builds the mock data, the literal lists and the fixture guards, which pass against today's code.
- The checks are switched on as their slices land: the vault at stage 3; contacts, photos and groups at stage 4;
  the remaining records at stage 5; every starting state and the lock toggles at stage 6; nothing-moves, the offer
  and 4b at stage 6 (2026-11-28).

---

### 3.4 The mechanism under the 2026-12-08 constraints

**Decided 2026-12-09 by the owner: accounts** (summary). Nested keys is kept below as the record. Raised
2026-12-08: two candidates meet the summary's 2026-12-08 constraints. Both put
every layer's lock behind one lock screen that checks what is typed as a PIN or a passphrase, with a switch between
number pad and keyboard always on screen, which also closes gap 2 (summary).

**Nested keys: the keys follow today's nesting.** *Not chosen 2026-12-09.*
- Each depth has a key, derived one way from the depth above (`K_{d+1} = HKDF(K_d)`). A contact visible through
  depth N is sealed under `K_N`, so every depth that shows it today can read it and no deeper one can; the display
  filter becomes encryption. Decoys keep showing the real layer's contacts.
- Each depth's lock, a PIN or a passphrase, wraps that depth's key in one of 32 slots. This reverses decision 2
  (§1.1, direct derivation): a depth's key has to come both from the depth above and from its own lock. §1.1's
  objection applies: an image taken while a key sits in a device slot can still unwrap it after a rewrap.
- One conversion, the first time any depth picks a passphrase, from any depth alike: today's store is rewritten into
  the new store under the depth keys, and the old file and today's key are destroyed. Depths whose PIN the converting
  session doesn't know start in a device slot until their next unlock.
- After a coercer turns a decoy's PIN off, lock setup checks what is typed against every slot first, as
  `reEnablePIN` does today, so the real PIN or passphrase routes home. Generated phrases need the "type the words
  to confirm" step to accept any phrase that matches a slot. At the real depth with decoys, today's code refuses to
  turn the PIN off (`deactivatePIN`), so switching it needs a "Change lock" that replaces its slot in one step.
- **Costs, inherent to the chain:**
  - everything is only as safe as the real layer's lock, so a decoy's lock protects nothing the real layer's
    doesn't. A 6-digit PIN is no protection against code execution under either candidate (below, "A PIN against
    an examiner");
  - two credentials show which depth is shallower;
  - a decoy that isn't the deepest can count the depths below it;
  - contacts created at a decoy sit under the deepest key, readable by shallower decoys;
  - adding a depth rewrites the contacts visible everywhere;
  - it reopens the 2026-10-29 rule "no common pool" (§1.5).

**Accounts: Secure Mode's depths become independent spaces the user actually uses** (raised by the owner). **Chosen 2026-12-09.**
- §1.5 as decided, applied to Secure Mode: each account is a space with its own contacts, pairings and prekeys, and
  no account shows another's. Under duress the user hands over whichever account they choose. §1.5 already accepts
  that "a decoy goes stale unless it is actually used".
- Each account's key is derived straight from its PIN or passphrase, so decision 2 stands. Changing an account's
  lock reseals that account, as 7c's lock-on does.
- No account list and no switcher: the user switches by locking and typing another credential. Any account can
  create another and keeps no record of it.
- A file for another account gets item 24's refusal screen; the right account opens the original from the channel
  that delivered it.
- **Gains:** each account is as strong as its own lock; none of nested keys' costs; §1.5 stands as decided.
- **Costs:** each account has to be filled by using it, through exchanges made in it or contacts added by hand with
  no pairing ("Add another space", 2026-12-03); duress is handing over an account, not a duress
  PIN that opens a prepared view; one identity key per install still links accounts through contacts (15b, a stated
  limit).
- ~~**Existing installs:** one without Secure Mode converts into one account when it chooses a passphrase. One with
  Secure Mode stays on today's store and nesting until the real user converts from depth 0, and then each decoy
  starts as an empty account. A coercer who picks a passphrase at a decoy before that gets a lock only, with no
  encryption, since the decoy can't take the real layer's contacts; an image could show that a passphrase was set
  but the store never converted. **Open, needs a decision.**~~ *Decided 2026-12-10: "Moving to the new store", below.*
- ~~**Open, needs a decision:** what a credential that opens nothing does. §1.5 has a phrase that opens
  nothing open a new, empty space with no typo check; carried over to PINs, a mistyped PIN silently opens an empty
  account, and refusing it needs a verifier, which direct derivation doesn't have.~~ **Decided 2026-12-09:** refused
  when it opens no manifest row (item 28), which needs no verifier; accounts are created only from inside (summary).
  Found the same day: under the old rule anyone could type 7 words of their choosing and get an account, so
  generation was a default, not a guarantee.

**Moving to the new store: decided 2026-12-10 by the owner** (`decisions.md`, "Moving to the new store, 2026-12-10").
Settles items 2, 3 and 4 of the open list. Notation: *today's store* is the SwiftData store every install has now, under
the device-bound local DB key; *the new store* is §1.5's one-table store, where each account's rows are sealed under
`spaceKey` (the key `deriveSpaceKey` derives from the account's PIN, passphrase or no lock, spec §1.1); a *layer* is a
depth of today's Secure Mode; *depth d* is the decoy a coercer is in.

- **Every 2.1.0 install creates the new store at first launch**, with noise rows (item 21) and no account. No data
  moves, so "nothing moves" holds; having both stores is then the same on every upgraded install and says nothing.
- **A layer moves when a lock is set or changed at it,** PIN or passphrase. The user is present and typing the
  credential, which direct derivation needs. Only that layer's own data moves:
  - *No Secure Mode:* everything moves into one account.
  - *A decoy at depth d:* the contacts it created (`originDepth = d`) move into its account. Its session keeps showing
    the shared contacts it showed before, read from today's store with today's filter for depth d, through a **link**:
    a small record kept in today's store, sealed under the decoy's `spaceKey`, naming depth d. At unlock the app tries
    the derived key against today's store as well; when today's store is emptied the link goes with it, and the decoy
    is a plain account. The link is never in the account's own rows, so the decoy's passphrase never proves it was
    depth d ≥ 1 once today's store is gone.
  - *The real layer (depth 0):* setting or changing its lock is **the conversion** (below).
- **Today's store is overwritten, never shrunk or deleted.** Moved records are shredded in place (`secure_delete`, the
  WAL checkpointed and truncated, item 26); the file keeps its size and stays on every upgraded install until a later
  release retires it the same way everywhere (still open, below).
- **The conversion, from depth 0, empties today's store completely** (item 3). The real layer's records move into the
  real account. Each decoy the real user made moves when they type its PIN (it becomes a PIN account), or is dropped
  with what it created. Layers a coercer created are dropped (7d). Decoys that already moved need nothing. Partial
  conversion is not allowed: decoy verifiers, depth stamps and `coercerBaseDepth` left in today's store would prove a
  depth 0 existed and has gone somewhere. Every decoy starts without the shared contacts, as accepted with accounts.
- **What the coercer sees at a decoy that moves:** the same contacts, the real progress screen (paced to what the decoy
  shows, not to the few records that move), the new store's screens ("Add another space", "Remove the lock", "Set a new
  phrase", "Erase this data", "Forgot your phrase?", the refusal screen) working for real, and the unlock time of a
  derivation. Photos of shared contacts are drawn at about 360 px there, as the new store stores them.
- **"Erase this data" at a decoy:** at a decoy that moved, it erases the account and shreds its link, so the shared
  contacts go from its view. At a decoy that hasn't moved, it asks for the PIN and does a move with nothing: an empty
  account under that PIN, the decoy's own records shredded, the real layer untouched. Today's Erase All Data is a full
  wipe from any depth (`Manager+App.swift`), which no longer runs on an upgraded install with Secure Mode.
- **The lock screen tries both, on every install, in the same time:** a key derived through `deriveSpaceKey` against
  the new store's manifest rows, and today's verifiers for layers still in today's store. One wrong-try counter. So
  every install, untouched ones included, gets the new lock screen with its PIN/keyboard switch, which closes conflict 4
  (gap 2) with a change to the screen and none to the data.
- **A fresh 2.1.0 install** has the new store only (item 4). Nested Secure Mode is not offered there.
- **"Activate Secure Mode" goes on every install** and "Add another space" replaces it; layers that already exist keep
  working until they move.

**Accepted with it** (2026-12-10):
- Every unlock, on every install, takes about 1 s longer than today's PIN unlock: the lock screen can't know whether a
  credential belongs to the new store, so it always runs the derivation.
- Changing a PIN becomes a store rewrite with a progress screen.
- A stated limit: contacts a coercer made at a decoy that later moved stop showing at deeper decoys, where
  `originDepth` showed them before.
- Upgraded installs keep today's store file, overwritten, until it is retired; a fresh install has none, which shows
  only that the install is recent.

**Not chosen for a passphrase at a decoy of an unconverted install:** a passphrase that only locks, with matching screens
(A), which left "Add another space" and the store's format as tells; the legacy space for this case (C), which brought
back a second key format and a port of today's filter onto the new store's rows.

**Lock off and lock on under accounts: decided 2026-12-10 by the owner** (`decisions.md`, "Lock off and lock on under
accounts, 2026-12-10"). 7a–7c of §1.3, as decided 2026-10-29, carried over to accounts.
- **Lock off** reseals the current account under the no-lock key, `deriveSpaceKey(.none)` (spec §1.1), and the app
  opens into it at launch. One warning, the same everywhere: anyone who opens Occulta will see this data. There is no
  lock screen while the lock is off, so no other account can be reached until it is turned on again (7b).
- **Lock on always locks the account you are in** with the new PIN or passphrase (7c). It never routes to another
  account, as today's `reEnablePIN` does with a known PIN. So an account with no lock exists only while the install's
  lock is off, there is never more than one, and nothing is ever left without a credential while the lock is on.
- **Other accounts are reached only from the lock screen.**
- **A PIN at lock on that already opens another account is refused** with the message the common-PIN list uses ("This
  PIN is too easy to guess. Choose another."), with the same timing; nothing about the current account changes.
  Passphrases are generated and never collide.
- **Today's coercion acceptance carries over:** a coercer's new PIN at a decoy becomes that account's lock, as Bugs 37
  and 221 made it.

**The flows:**
1. *One-layer install:* lock on, lock off (the account opens at launch with no credential), lock on again (resealed
   under the new credential).
2. *A coercer turns the lock off at decoy X; the real user gets back:* the app opens into X. Alone, the real user turns
   the lock on in X and sets a new PIN or passphrase for X, locks (Lock now, or relaunch), and types the real credential
   at the lock screen. X keeps the new credential, as a decoy whose credential the user knows, or the user erases it
   from inside. Today's one step (the real PIN in the re-enable sheet) becomes two.
3. *The coercer comes back:* the lock screen, as today after the real user re-enabled the lock; the user gives X's new
   credential or another decoy's. If the coercer had turned the lock on with their own PIN or a passphrase, X carries
   it, and the real credential still opens the real account.
4. *An upgraded Secure Mode install on today's store:* lock off at decoy X lowers the gate there, as today, and moves
   nothing. Lock on at X is "a lock set", so X's own contacts move into an account under the new credential, with its
   link to today's store for the shared ones. The real PIN then reaches depth 0 through today's verifiers.
5. *The real user turns their own lock off:* the real account opens at launch with no credential, by their choice, and
   decoys can't be reached until the lock is on again; lock on gives the real account a new credential.

~~**Open, needs a decision: a PIN refused at lock on that isn't on the common list.**~~ *Decided 2026-12-10 by the owner: the random set below is adopted, and computed as follows.* The list is fixed in code and the
repo is public, so a refused PIN that isn't on it can only be a collision with another account's PIN: about one chance
in 10⁶ per account per try, but a clean signal when it happens. *Proposed 2026-12-10:* also refuse a stable random set of
about 0.5% of PINs per install, a PIN refused when `HMAC(install secret, 0x01 ‖ digits)` falls below a threshold, so a
collision hides among about 5,000 ordinary refusals. Setup refusals don't count against the wrong-try counter, so a
random refusal costs an honest user nothing and a collision looks the same; probing at setup by hand is slow (the PIN
typed twice and about 1 s of PBKDF2 per try), and probing by code execution tries every PIN offline anyway. The cost:
about 1 in 200 PIN choices is refused for no visible reason. Step 16's guidance also says to give X a new PIN, not
one used elsewhere.

**How the refusal set is computed (decided 2026-12-10).** Nothing is stored; it is computed at each lock-setup attempt.
Notation: `r_U` is the random 32-byte secret kept in the Keychain for the device-unlock tier, the one the space keys
already mix in (spec §1.1); `k_refuse` is a key derived from it for this one purpose; `0x01 ‖ digits` is the PIN's
input as the space-key derivation encodes it (a type byte, then one byte per digit).

```
k_refuse     = HKDF-SHA256(IKM: r_U, info: "occulta-pin-refusal-v1")      derived on demand, never stored
refused(pin) = pin is on the common-PIN list in code
            or the first two bytes of HMAC-SHA256(k_refuse, 0x01 ‖ digits), read as a number, are below 328   (≈0.5%)
            or deriveSpaceKey(.pin(digits)) opens a manifest row          (a collision with another account)
```

- **Install-wide and stable:** one `r_U` per install, so the same PIN always gets the same answer there, and nothing
  per account exists to count. `r_U` survives a reinstall and is device-only, so a new phone gets a new set.
- **Same timing:** all three checks run on every attempt, in the same order, before the answer shows; the PBKDF2 run in
  the third (about 1 s) dominates.
- **Writes nothing:** no wrong-try count and no record of refused PINs.
- **Who can compute the set:** whoever holds `r_U`, which means code execution on the phone and the Keychain. That
  examiner tries every PIN offline anyway. Without the Keychain, a collision can't be told from a random refusal.

**A PIN against an examiner, in both.** Decision 16's construction puts the Enclave in no guess: its term is a
constant, so after one Enclave call on the phone, 10^6 PINs are tried offline through PBKDF2. At the target of about
1 s on an iPhone 11 that is about 12 days on that phone and far less on a GPU; the count isn't measured yet, so no
firmer figure. Putting the Enclave in every guess would make it about 77 minutes (4.6 ms each, measured), and decision
16 rejected that as bespoke crypto (hash-to-curve). Either way a PIN keeps out a person without the phone's code
execution, not an examiner, and that examiner can enumerate every PIN-locked layer or account, hidden ones
included. Today's verifiers fall in under a second (Bug 119).

**Conflicts with earlier decisions (found 2026-12-08).** *2026-12-09: 1, 3 and 6 fall away with nested keys; 2, 4 and 5 stay open, needs a decision.*
1. ~~**"Erase this data" under nested keys** (9b, §5).~~ *Moot, 2026-12-09.* It deletes "the contacts… you can see right now", and at a decoy
   those include the real layer's shared contacts. Deleting them breaks "the real layer never loses access"; keeping
   them leaves a decoy that still shows contacts after an erase, which no one-layer install does. Today's app
   deletes everything at any depth. Not a conflict under accounts.
2. **A wrong try** (§1.5, "no typo check"; the erase copy's "there is no wrong try"). A PIN lock needs one, for typos
   and lockout, under both candidates; under accounts, refusing needs a verifier that direct derivation doesn't have.
   **Decided 2026-12-09:** the manifest row is the check (summary).
3. ~~**A conversion started at a decoy, under nested keys.**~~ *Moot, 2026-12-09.* The real key sits in a device slot until the real user's
   next unlock, and by §1.1 an image taken then opens everything for good, even after a rewrap. So switching the real
   layer to a passphrase should reseal the whole store with a fresh chain, not only rewrap its slot.
4. *(Decided 2026-12-10: every install gets the new lock screen, §3.4.)* **Gap 2** (summary) is closed by the always-on switch only if installs nobody touched get the switch too, a UI
   change to "behaves exactly as today" that moves no data.
5. **Retiring today's store.** With the PIN kept and nothing moving, installs nobody touches keep today's store, its
   code and Bug 119's exposure; the open item becomes whether it is ever retired.
6. ~~**"Adding a depth shows across images"**, struck 2026-11-02 under spaces, comes back under nested keys.~~ *Moot, 2026-12-09.*

**Who acts, under the threat model.** *2026-12-09: the cost of choosing accounts.* Nothing moves, so Secure Mode users, the ones the threat model is about, stay
on Bug 119's exposure until they pick a passphrase. Under nested keys the real user switches their own lock with no
loss; under accounts they convert and every decoy starts empty, so fewer will. The passphrase is found only by
turning the PIN off, which limits who finds it under both.

**In both:** nothing account- or depth-specific may live outside the store's one table (Keychain items, user
defaults, files, caches), or it counts them. Prekeys already qualify: since D9 they are Enclave blobs in the
contact's record, and the legacy Keychain prekeys go in stage 4 (Bug 170).

## 4. From the local DB key to depth keys

*2026-12-08: the caller sweep below stands. 2026-12-09: with accounts, the keys are space keys as §1.5 has them,
not depth keys.*

**Every caller changes.** Every encrypted field is sealed today under the one hybrid local DB key
(`createHybridLocalEncryptionKey`, [Key+Manager.swift:438](../../Occulta/Services/Key+Manager.swift)). The
current callers:

| Kind | Sites |
|---|---|
| Explicit `createHybridLocalEncryptionKey()` through `Manager.Ambient` | 24 |
| Implicit `.decrypt()` | 88 |
| Implicit `.encrypt()` | 34 |
| `.encrypt(using:)` / `.decrypt(using:)` with a key derived once | 29 |

About 175 sites in all.

**What the 2026-10-15 storage changes.** Rows are sealed under a depth key or the shared key, with no per-row
keys.
- Each contact becomes one sealed blob, padded to a few fixed sizes (requirements 3, 4). The five
  `@Relationship` tables fold into it.
- The depth stamps are dropped (requirement 1).
- A group becomes one row per depth that has it (requirement 5).
- Origin lists and padding rows are new rows (requirement 2).
- Vault entries go under their own depth's key.

**What that means for the call sites.** Most field-level calls on contacts become one blob decode. The 175
sites are the scope to sweep, together with requirement 5's "not swept yet" list.

**Depth filtering is a second sweep, outside the 175.** Which contacts a depth sees is decided by reading the
depth stamps requirement 1 drops, through an absolute depth number:
- `Contact.Profile.isVisible(atDepth:)` and its `usingKey:` variant, `VaultEntry.isVisible(atDepth:whenUnclassified:)`,
  and `ContactListFilter.visibleContacts`, `isEmptyList` and `groupsWithMembers`. As of `1482a64d`, 24 call sites in
  16 files: every contact list, picker and search, card import, the prekey and classification managers, and
  Secure Mode itself. The list screens are the Bug 25 / Bug 28 failure if one is missed.
- `Group.members(atDepth:)`, 18 call sites, which requirement 5 replaces with one group row per depth.

*2026-12-10, to re-read before the sweep (stage 2): requirement 5 and this second sweep were written for depths in the
new store. Under accounts (§3.4) an account shows every row it decrypts and has no depth stamps, so a group belongs to
the account it was created in, with no row per depth. Today's depth filter doesn't go away: it keeps running on today's
store, for layers that haven't moved and for a moved decoy's link, which shows the shared contacts and groups at that
decoy's depth (`isVisible(atDepth:)`, `Group.members(atDepth:)` on today's records). So the sweep has two targets: new-store
callers, which list an account's rows with no depth, and the merged view at a moved decoy, which adds today's filtered
records, edited as today edits them. Requirement 5's "one group row per depth" is replaced by this;
item 24's check against the long-term slot's derivation is still to do as well.*

Under the new storage a depth sees what decrypts under its own key, and the shared-key contacts the origin lists
don't hide from it (spec §2, 2026-10-15). Every one of these callers
moves to that, and none may fall back to listing every row. New pickers, such as the top-level Trust Check's, go
through `ContactListFilter` so they move with it.

**`Contact.Profile.identifier` is a reference, not only a field** (`bugs.md` Bug 171, "What stays open" item 4;
`decisions.md`, 2026-10-21). Its base64 ciphertext is stored as a value in `Group` member slots,
`Draft.encryptedRecipientID`, the custody and shard payloads and the legacy keychain prekey tags
`prekey.<identifier>.<uuid>`, and hashed into `TrusteeTag`
([KeyReseal+Inventory.swift](../../Occulta/Services/KeyReseal+Inventory.swift), `Profile.identifier`). Bug 171's
reseal left it and every copy byte-identical under the legacy local DB key, which a holder of Q can compute. For
contacts imported from the address book its plaintext is the iOS Contacts entry ID, so each one links to a card in
the phone's Contacts. This migration is where that closes:
- Stage 4 moves the identifier into the contact's blob and rewrites the group slots and drafts that refer to it,
  in the same migration.
- Stage 5 does the same for the custody and shard payloads and `TrusteeTag`. ~~Whether a changed `TrusteeTag` still
  matches what a trustee holds needs checking first.~~ *Checked 2026-11-02:* nothing holding the reference leaves
  the phone. `TrusteeTag` only matches this phone's records against its own contacts, and a custody payload's
  `ownerContactIdentifier` is the trustee's own reference to the owner.
- ~~What the references hold instead is open, needs a decision. It must not be anything that decrypts to the
  identifier outside the contact's own depth.~~ **Decided 2026-11-02:** a random 16-byte contact ID (§8, 20).
- Not closed by it, ~~each open, needs a decision~~ *each a stated limit, decided 2026-11-27 by the owner
  (`decisions.md`, 2026-11-27)*: images taken before the migration, the old store until ~~the reseal is verified~~
  every layer has migrated (§1.2, 8a), and the legacy prekey tags in older keychain images, which outlive an app
  deletion (Bug 170, decision 19). No code reaches an image already taken. An image taken before the update shows
  data as today's would, and the old store, while it waits, opens with the passcode as all data does today; the
  setup copy asks for every layer in one sitting (Rule 2). Step 16's guidance says both.

**Register C1 comes first.** `Data.decrypt()` turns any failure into `nil`, and `String.decrypt()` into `""`.
That is how Bugs 75–78 and 80 became silent loss. The reseal's reads must fail loudly before it ships.

**Not affected: the share extension.** It never links `Manager.Key` or `Manager.Crypto`
([ShareViewController.swift](../../ShareExtension/ShareViewController.swift), header).

---

## 5. Multiple depths

*Superseded 2026-12-08; accounts chosen 2026-12-09 (§3.4); kept as the record.*

**Reading.** "Levels" here means Secure Mode's depths. If selectable security tiers are wanted instead,
Rule 3 allows only two visible states: lock off and lock on.

**What depths cost and how they change.**
- **Memory load.** Every depth's phrase has the same length (spec §3). So each depth adds 7 words to
  memorise.
- **Adding a depth.** The new depth's header slot is written, and its parent's slot gains the new key (spec
  §2, 2026-10-15). That shows across images; ~~the spec has it as open~~ *gone under independent spaces (spec §2.2,
  2026-11-02): a new space writes no header, and its first row looks like any other addition.*
- **Removing a depth: superseded 2026-10-29 by the owner.** Independent spaces share no keys, so no space can
  remove another, and there is no "remove space" action. Deleting content crypto-shreds it (§1.5), so a user who
  deletes everything in a space has emptied it. **Erase All Data erases the current space only:** it shreds that
  space's rows and nothing else's, so one forced from a duress space can't destroy the real space's data.
  - **Decided 2026-10-29: the install-wide keys stay.** Erase clears the space's rows and the share-staging
    container and key, which are transient. The identity key, the tier secrets and the Secure Enclave keys stay,
    because deleting them from one space would break every other space (`Manager.App.eraseAllData` deletes them
    today, `Manager+App.swift:47`). There is no in-app full wipe: the app can't tell a coerced wipe from a real one
    without a record only the real space has. A full wipe of the install is the iPhone's own reset, and the setup
    and Settings copy say so. An erased space still leaves the old identity key in the keychain (Bug 170, unchanged
    by this decision).
  - *2026-12-03, its name and copy (UX finding 9; `decisions.md`, 2026-12-03):* **"Erase this data"**, described by
    what can be seen: "Deletes the contacts, vault and messages you can see right now. Keys that belong to this iPhone
    stay on it; resetting the iPhone removes them. Your phrase will still open Occulta." The last sentence is left
    out on an install with no lock, which the screen already shows. The empty state follows, with one line pointing to
    the iPhone's own reset. No erase after a number of wrong tries: there is no wrong try *(2026-12-09: there is now;
    still no erase after wrong tries, which a coercer could trigger; erase keeps the manifest row)*. The same words in every
    space.
  - The text below is the 2026-10-19 decision (9a, 9b; the chain it relied on is gone).
- **Removing a depth (earlier design).** The 2026-10-15 design doesn't cover this. **Decided 2026-10-19 by the owner (9a, 9b;
  `decisions.md`, 2026-10-19):**
  - **9a, who.** Any depth can remove the depths below it. Removing one removes everything below it too, since
    it holds their keys. No depth removes itself or anything above it.
    - The same option behaves the same at every depth.
    - It replaces today's rule that only the real depth or a coercer's home depth (`coercerBaseDepth`) may
      deactivate, which needs the absolute depth numbers requirement 1 drops.
  - **9b, what.** The removed depths' header slots go back to filler, and the depth above drops their key.
    - Rows sealed only under those keys become unopenable, which requirement 2 explains as deletions. That is
      today's vault orphaning (`orphanVaultEntries`) generalised.
    - The contacts those depths created are deleted, for 7d's reason.
  - ~~**Still open:** it shows across images the same way creating a depth does (spec §2, 2026-10-15, open).~~
    *Moot: 9a and 9b are superseded (no remove action), and creating a depth no longer shows (above).*
- **Repeated images.** The spec's finding stands: a duress depth doesn't survive comparison across images
  once its phrase is surrendered. Step 16's guidance has to say so.
  **Recorded 2026-10-29 as a stated limit (Bug 120)** *(2026-11-27, by the owner: kept open, needs a decision, as
  bugs.md has it; no fix is known, and it stays open so any later mechanism is weighed against it).* Independent
  spaces don't change it, and noise rows can't close it. What the design does fix, in one image and with no phrase:
  - **One table, one row shape:** each contact is one sealed blob (no per-type tables whose counts show), padded
    to a few fixed sizes, with noise rows in the same sizes (spec §2, requirements 3 and 4).
  - **No space tag on any row.**
  - ~~**Every change is "append a new row, shred the old",** so edits, additions and deletions look alike.~~
    **Changed 2026-11-01 (§8, 22):** an edit rewrites the contact's row in place under the same ID, a deletion
    overwrites it with random bytes, and an addition appends a row. Under the old scheme they never looked alike
    either: an addition only appended and a deletion only shredded.
  - It stays open in the register, as a limit and not as accepted.
  - *2026-12-03, by the owner: still open, needs a decision* (`decisions.md`, 2026-12-03). Rewriting a random number
    of noise rows in every session doesn't close it: a single changed row would gain a cover story, but across several
    images a contact edited often changes the same row again and again, while such churn picks rows at random, so the
    pattern picks out live rows. Its cases stay cases of it: item 22's edits in place, item 29's overflow rows, 7c's reseal, item 25's
    whole-space writes and a later derivation change (§1.1).

**One addition to the spec's ruled-out option.** The spec names public keys with append-only storage as the
only full fix for write frequency, and rules it out for v2.0.0. Its wraps would also rest on elliptic-curve key
agreement alone. Today's hybrid local DB key doesn't: its keychain random component exists so the store needs
more than ECDH. Keeping that property would need ML-KEM, which is iOS 26+ against a deployment target of 18.6.
*2026-12-07:* recorded as Bug 120's candidate fix (`bugs.md`), with hybrid wraps (ECDH and ML-KEM-1024), padded key
slots whose dummies match real slots in keys and appends, and two open sub-problems: pruning (the spec's ring and its
silent wipe) and allocating a slot to a new space without knowing which slots are taken. Not adopted; Bug 120 stays
open.

---

## 6. Other things it touches

- **The vault's keys** (decision 11, reframed 2026-10-19 by the owner's question "is it not better to keep vault
  data isolated?").
  - **Already depth-bound.** Under the 2026-10-15 design each depth's vault entries are sealed under that depth's
    key. A decoy can't read the real vault, which is stricter than today's single vault key for every depth.
  - **What it gives up against today's separate vault key:**
    - **11a, a key of its own.** It can be restored for free: a per-depth vault key derived from the depth key
      with a vault-only label. The unlock stays the same, and a depth's vault can then be erased on its own.
    - **11b, a second unlock.** Today the vault key is in memory only while the vault is open, after Face ID. To
      keep that, mix one Face ID-or-passcode Enclave key per install into each depth's vault key. One per
      install, so the depth count doesn't leak.
      - It keeps a keychain item (Bug 170) unless decision 15 moves it to a file.
      - It narrows the memory window.
      - This adversary has the passcode and can compel Face ID, so it mainly stops weaker attackers.
      - The cheaper alternative is an on-screen Face ID gate with no key behind it. Today the vault key accepts
        the device passcode in place of Face ID ([Key+Manager.swift:653](../../Occulta/Services/Key+Manager.swift)).
  - *2026-12-09: holds; accounts chosen, so each account's vault comes from its own key.*
  - **Decided 2026-10-29 by the owner: 11a, plus the cheaper form of 11b.** The vault key is derived from the
    space key with a vault-only label, so a space's vault is isolated and can be erased on its own. Opening the
    vault asks for Face ID on screen, with no key behind it, as the alternative above describes. No Face ID
    Enclave key is mixed in, so there is no new keychain item (Bug 170). The gate stops weaker attackers only,
    because this adversary can compel Face ID. Today's passcode-instead-of-Face-ID fallback
    (`Key+Manager.swift:653`) is not part of the gate.
  - ~~Both open, needs a decision~~ (2026-10-19).
- **Recovery.**
  - A Shamir backup restores vault content without the phrase. Nothing restores contacts. The setup copy must
    say so plainly (spec §4, Recovery).
  - Step 11's counsel pass covers that copy.
  - *2026-12-03 (UX finding 12; `decisions.md`, 2026-12-03):* **"Forgot your phrase?"** on every lock screen with a
    lock, the same everywhere: the vault comes back only from a Shamir backup, nothing restores contacts, and starting
    again means deleting the app and pairing again in person. Setup says it in finding 12's order, with one rule for
    every phrase: "If you write it down, keep it where whoever might take your phone won't look."
- **Bug 92's export passphrase** reuses the keyboard (§2.2). It can ship first and field-test typing before
  anything depends on it.
- **Erase All Data and `forceDeactivateForRecovery`:** Erase All Data erases the current space only (§5,
  2026-10-29). `forceDeactivateForRecovery` drops layers at migration (7d). Header destruction is gone with the
  headers.
- **Where per-install keys live** (decision 15, added 2026-10-19; `bugs.md` Bug 170). The keychain keeps an
  app's items after the app is deleted, so Occulta's keys and their creation dates survive a deletion. So do
  the legacy prekey tags that name contacts. Enclave blobs in files in the app's container go with the app.
  - **The new per-install phrase key** could start as a blob at no cost.
  - **The identity key** can't move without a new identity, which strands every contact (Bug 82).
  - **The keys graduation retires** survive a deletion until then.
  - **Separately, Erase All Data** doesn't delete the share staging key.

  **Decided 2026-10-19 by the owner (15a–15d; `decisions.md`, 2026-10-19).**
  - **15a.** ~~The new per-install phrase key is a keychain item, like the app's other keys.~~ **Reversed 2026-12-03
    by the owner** (`decisions.md`, 2026-12-03): **an Enclave blob in the app container,** beside the store, as pair
    keys and prekeys are, created with the store (at first launch on an install made on 2.1.0, at opt-in on an older
    one). The key opens only the store, so the two share a lifetime, and nothing of it outlives the app: after a
    deletion nothing dates the opt-in (the keys 4b deletes say only that it happened, §3.2). While the app is installed
    the store file's own date shows the opt-in date, within gap 2's stated limit. 15a's only reason was "the new key
    follows the others"; 15b's (a reinstall keeps the identity) doesn't apply. Not chosen: a keychain item created on
    every install at 2.1.0's first launch, which outlives the app on every install; a keychain item at opt-in.
    - ~~**Open, needs a decision (raised 2026-11-29): when the key is created.**~~ *Decided 2026-12-03 (above).* Keychain items carry a creation date
      and outlive an app deletion (Bug 170). Nothing moves at the update: launching the new build leaves every keychain
      item as it was until the install acts (§3.3). So on an install made before 2.1.0 the phrase key would first be
      created at opt-in, or when the lock is turned on. Its date is then the opt-in date, which the lock screen doesn't
      show (gap 2 covers only whether an install opted in), and a keychain image keeps it after the app is gone.
      Today's app creates the Secure Mode key at first launch for this reason (`Manager+Security.swift`, the bootstrap
      in `init`). Candidates, neither weighed yet: create the phrase key on every install at the first launch of 2.1.0,
      the same item dated the same way everywhere; or keep it as an Enclave blob in the app container, which reopens
      15a and goes with the app.
  - **15b.** The identity key stays in the keychain.
    - *Revisited 2026-11-05 (`bugs.md` Bug 196, stage 2):* there is still one identity key per install, in the keychain. For a
    pairing made with pair keys it is no longer the long-term agreement key or the key that signs that pairing's slots and
    challenges: each such pairing has its own Enclave key pair. It stays the pseudonym, the in-person hash check, `Key.owner`,
    the continuity check, and the key for backup pieces, signed attributes and the Sign tab. Under spaces, one person paired in
    two spaces still shares an identity key across records, so linking by it is unchanged; their long-term slots and signatures
    no longer work across spaces. Pair keys are Enclave blobs in the app container, so they go with the app, while the keychain
    identity key survives a reinstall.
    - **Open, needs a decision (raised 2026-11-29): linking by the identity key.** The exchange still sends the
      identity key at every pairing, for the in-person hash check and the continuity check. So a person paired with
      you in two spaces, which a coercer can force (§8, item 30), holds your identity key in two contact records. Each
      record's detail shows that key's hash, and your Settings shows it in full in every space (`bugs.md` Bug 196, open
      decision 3). Whoever holds that person's phone, or the person, can see two records with one key: two of your
      spaces, or a duplicate record. Item 30's routing keys stop files being matched across the two pairings, but not
      this. Bug 196 kept the hashes on 2026-11-04, pending a key per pairing; pair keys shipped, but the identity key
      is still exchanged. ~~This hasn't yet been weighed under spaces, as a fix or as a stated limit.~~
      **Decided 2026-12-03 by the owner: a stated limit.** Step 16's guidance says that pairing one person in two
      spaces lets their phone show both pairings are you. That person's own names for the two records, and the
      messages in each, show the same thing; the key adds proof only where they named them differently. Telling the
      two records apart needs nothing new: each pairing has its own routing key and pair keys. Not chosen: each
      pairing's own hash on screen in place of the identity hash; dropping the identity key from the exchange; an
      identity key per space, held in that space's rows, which would cover only pairings made after it and touch every
      use of the key, so not before 2.1.0 ships.
  - **15c.** The keys graduation retires aren't moved first. *(2026-12-09: except `r_U`, the local DB key's random
    component, which stays: the space keys use it, spec §1.1.)*
  - **15d.** Erase All Data deletes the share staging key, which stays a keychain item. This doesn't depend on the
    passphrase work. Built and merged 2026-10-19 (PR #118, with #119), so it ships in 2.0.0.

  So per-install keys keep outliving an app deletion, with their creation dates. ~~Open, needs a decision (Bug 170): the
  legacy keychain prekeys, and the shard custody key, which waits on stage 5.~~ **Decided 2026-11-15 by the owner
  (Bug 170):** stage 4 deletes every legacy keychain prekey, whose tags name contacts, in the step that moves a
  contact's prekeys into blobs in its record, once those blobs are verified to open; nothing needs them after, since
  a downgrade is not supported (decision 18). Stage 5 derives the shard custody key from the space key and deletes
  its keychain item. What stays after an app deletion is only the install-wide keys of decision 15, which every
  install has.
- **Device Migration** (`Docs/Features/Device Migration/FINDINGS.md`, exploratory) means a new Enclave, so
  phrases are set up again on the new phone. Out of scope here.
- **Tests.**
  - 25 test files (about 8,800 lines) use `Manager.Security` or `PINManager`.
  - `TestKeyManager` needs a depth-key path.
  - The KDF's cost must be injectable, or each derivation costs ~1 s in the suite.
  - The "data survives" reseal test (register C3, TEST-2) is required before any slice counts as done. §3.3 is its
    plan: mock data under today's encryption, one test per starting state, and the lock turned off and on.
- **Devices.** The Simulator can't unlock the vault. Timing (§7, stage 0) and every stage from 3 on need a
  physical phone that holds no real data.
- **Docs to update once decided:**
  - the spec's §1, §4 and §5;
  - ROLLOUT_PLAN's Rule 1 and stages 2–4;
  - `USER_GUIDE.md`, through counsel;
  - `SECURITY_CHECKLIST.md`'s Testing Gate;
  - `CLAUDE.md`'s crypto line, if CommonCrypto comes in (spec §4).

---

## 7. Stages and effort

**Calibration: the prekey refactor.** Its design ([Prekey Continuity](../Features/Prekey%20Continuity/DESIGN.md))
is dated 2026-10-06. Its stages merged between 2026-10-11 (PR #87) and 2026-10-15 (PR #109). That is about two
weeks from a settled design to merged. Weeks below are build time at that pace.

### 7.1 Two release orders

*2026-12-08: order A stands; what its one release carries is re-planned with §3.4.*

**A. One passphrase release.** Every data slice ships in one release. The reseal runs at phrase setup, into a
new store, with the old store as Rule 4's way back (§1.2). *(2026-10-29: no way back; the old store goes once the
reseal is verified. 2026-11-28: at 4b's first cold-launch unlock that opens a space with content, §1.2.)*
- One reseal, and no key escrowed anywhere.
- Matches the owner's 2026-10-15 lean towards shipping all slices together (ROLLOUT_PLAN, release mechanics).
- Stages 0 and 1 can ship earlier: stage 1 through Bug 92's export passphrase.

**B. Silent reseal first.** Key slots and device slots let every install reseal in an earlier release. Phrases
come in a later one.
- The riskiest operation ships and runs alone.
- Graduation then needs a rekey, a second reseal (§1.1).
- About 2–3 more weeks than A.

**B dropped out on 2026-10-19** with key slots (§1.1). That doesn't settle whether the data slices ship
together. A is the owner's 2026-10-15 lean; ROLLOUT_PLAN's stages 2–4 split them by data.
**Decided 2026-10-29 by the owner: A, all slices together in one reseal.** With no probation week there is no way
back after the old store is deleted, so the riskiest operation runs once and is tested hard.

**Decided 2026-10-19 by the owner: the passphrase work ships in the release after 2.0.0.**
- 2.0.0 ships what is merged into `release/v2.0.0` without it.
- Stage 0's groundwork and stage 1's keyboard may go into 2.0.0 if they're ready.
- Why: the prekey records and the reseal are each a large migration, and the app sends no telemetry. Kept in
  separate releases, a failure points at one of them (`decisions.md`, 2026-10-19).

### 7.2 Stages, for order A

*2026-12-08: stage 6 is superseded. 2026-12-09, accounts chosen: stages 3–5 stay close to as written; stage 6 is
re-planned around the two lock types, the PIN pad and switch, PIN↔passphrase changes, and the conversion of a Secure
Mode install; stage 7's step 16 guidance says what a PIN does not protect (§3.4) and how to use accounts. Not
re-estimated.*
*2026-12-10: re-planned in `ACCOUNTS_REFACTOR_PLAN.md` (proposed): ten stages (0, 0b and 1 to 8; 0b is this table's stage 1), the move protocol, and the
no-data-loss tests. The table below is the record.*

| # | Stage | Ships | Weeks |
|---|---|---|---|
| P | Pairing secret, in a release before 2.1.0. *Shipped in 2.0.1, without the swap; cards deferred* | `bugs.md` Bug 196; §8, 30: the secret derived at pairing, swapped for existing pairings, from a card's ML-KEM material; a routing label in each slot; key binding; a new bundle version and interop vectors | Not estimated |
| 0 | Groundwork | The measuring app (§8, 6), updated to item 29's row size with photos in the one table before its device run; the reseal's reads fail loudly (C1); a key cache in memory only that drops the key and every decrypted record when the app goes to the background, locks or changes space, not on device lock (C2; §8, 27); a `VersionedSchema` baseline (register §G); new-store-file mechanics (Bug 168's proposal), as a plain SQLite store layer with `secure_delete` and a checkpoint after every shred (§8, 23), closed when the app goes to the background so its `-wal` is deleted, with tests that old ciphertext is gone from the file and the `-wal` is gone after closing (§8, 26); the "data survives" reseal test (C3): §3.3's mock data, literal lists and fixture guards, with its checks switched on as stages 3–6 land; PBKDF2 and Enclave timing on an iPhone 11, and unlock against the 0.5 s / 2 s threshold (§1.5, "Fallback"); generator v2 (§2.3); install-wide state in its own table, so no SwiftData after migration (§8, 23); the write-order test, on the Simulator: pages in random-ID order and a fresh-file header, with `VACUUM INTO` and an atomic replace on close if it fails (§8, 23); the data-protection entitlement (§8, 31) | 1.5–2 |
| 1 | Keyboard and learning ladder | §2.2, §2.5. Can ship first on Bug 92's export passphrase | 1–1.5, alongside 0 |
| 2 | Close the design | ~~§8's remaining open items~~ *(decided 2026-11-24; spec §2 rewritten; the binding, drafts, photos and the residuals decided 2026-11-27)*; the model sweep for requirement 5 (including the group form's hidden-member capacity case, `Docs/Bugs/v2.1.0/Group-Form-Capacity-Counts-Members-Hidden-At-The-Depth.md`) | 1–2 |
| 3 | Key derivation, space keys; vault into the new store | *(2026-12-09: one `deriveSpaceKey(for: Credential)` for a PIN, a phrase or no lock, spec §1.1, with a test vector per type)* Spec §1 (PBKDF2 over word indices, the `ECDH(d, P)` term, *its Enclave key a blob in the app container, 2026-12-03, §6 15a*); the vault's own key and on-screen Face ID gate; vault notes past their budget in overflow rows (§8, 29); each record bound to its row (step 5, §1.6); the row size set from the field limits, with its maximal-record test (§8, 29), and the locator tag if the device run is over the threshold (§1.5) | 2–3 |
| 4 | Contacts into the new store | One padded text record per contact, each in the space it was created in, at the one row size (§8, 29), long text in overflow rows, a retired key without its ML-KEM material and at most two kept (§8, 29); the migration's rows and noise in one shuffled order, then one rebuild (§8, 23); ~~photos in their own table at one size, re-encoded, with no noise rows;~~ photos re-encoded, as records in the same table (§1.5); a manifest row per space (§8, 28); drafts as records in their space, with attachments that last only while it is open (§1.6); the re-pair note on every pairing made before 2.0.1 (§8, 30) *and, from 2026-12-03, on 2.0.1 to 2.0.4 (§8, 31)*; legacy keychain prekeys deleted once their blobs verify (Bug 170); vault entries in their own table with noise rows; groups per space; stamps dropped; deletion that crypto-shreds; prekey blobs (D9); the ~175 sites in §4; the identifier and the group slots and drafts that refer to it (§4) | 4–7 |
| 5 | Remaining records | Backup keys, custody shards, restore records; the identifier's copies in custody and shard payloads and `TrusteeTag` (§4); the Bug 141 queue and Bug 162's open part, as one padded custody record per owner (ROLLOUT_PLAN stage 4); the backup-export record as a space row (Bug 234); the custody key derived from the space key (Bug 170) | 1–2 |
| 6 | Phrase setup and the phrase lock screen | Every row of §3.1; the coercion gate (§1.3); *(2026-11-28, opt-in; the effort is not re-estimated)* nothing moving at the update, with its tests (§3.3; gap 1); the offer (Migrate Now, Remind me Later, Dismiss) and its Settings entry beside today's Secure Mode control (§3.2); "drop that layer" (8a) *(2026-12-03: only the real depth finishes)*; ~~the lock screen while PIN and phrase paths coexist~~ *(2026-12-03:* "Use an old PIN" and 4b per layer, §3.1*)*; *(2026-12-03)* the capture rule and the rest of the entry screen (§2.2), "Add another space", "Erase this data", "Remove the lock" and "Set a new phrase", "Forgot your phrase?", ~~"Save a copy to Files" on the refusal screen (§8, 24)~~ *(dropped 2026-12-08)*, and the copy sweep of UX finding 16 with counsel; the Unlock tap, "Lock now" and the padlock; Erase All Data scoped to one space; deleting the old store ~~once every layer has migrated~~ ~~at the first cold-launch unlock after setup that opens a space with content, once every layer has migrated or been dropped~~ at the first cold-launch unlock after setup that opens a space with content, once every layer has migrated or been dropped (4b, §1.2); no old-PIN fallback and no graduation; TestFlight notes (downgrade) | 2.5–4 |
| 7 | Copy and test period | Steps 11 and 16 through counsel; TestFlight on phones with several spaces | 1, plus ~1 calendar week: a 7-day phased release |

**Total: about 13–21 weeks of build, roughly 3–5 months.** Stage 4 and stage 2 decide where in that range it
lands. *Not re-estimated after 2026-10-29. Independent spaces drop headers, the chain, the shared key, origin
lists, graduation and the old-PIN fallback, and add the photo table and scoped erase, so the range is a guess
until stage 2 closes.*

---

## 8. Open, needs a decision

Numbered as they are being decided, one by one, from 2026-10-19. The spec's own 2026-10-15 sub-items stay open
there and aren't repeated here.

1. ~~**Adopt the 2026-10-15 storage design** (spec §2) as the shape to build.~~ **Decided 2026-10-29:** not
   adopted. Independent spaces instead (§1.5).
2. ~~**Key slots,** or rows directly under `layerKey_D` (§1.1).~~ **Decided 2026-10-19:** direct derivation.
3. ~~**Which release carries the work** (§7.1).~~ **Decided 2026-10-19:** the release after 2.0.0. ~~Whether
   the data slices ship together stays open (ROLLOUT_PLAN, release mechanics).~~ **Decided 2026-10-29:** they ship
   together, in one reseal (§7.1).
4. ~~**Rule 4's way back** through the old store (§1.2).~~ ~~**Decided 2026-10-19:** adopted, with a new store
   file.~~ **Superseded 2026-10-29:** no probation week and no way back. The reseal writes a new store file, and the
   old store is deleted once the reseal is verified (§1.2, §3.2). **Changed 2026-11-28 (opt-in, 4b):** at the first
   cold-launch unlock after setup that opens a space with content, on every install, since nothing moves before an
   install opts in (§1.2).
5. ~~**Installs with no lock** (§1.4).~~ **Decided 2026-10-19:** migrate everyone, with an empty phrase for
   depth 0. **Changed 2026-11-28 (opt-in):** for an install made before 2.1.0, option 1 instead: it stays on today's
   store until the lock is turned on; nothing moves at the update on any install (§1.4, §3.1).
6. **A test phone with no real data.** Which one? As of 2026-10-19 none is cleared: the iPhone 11 still holds real
   data. Stage 0's timing and every stage from 3 on wait for one.
   *2026-11-01: a hosted test run on the iPhone 15 Pro, which also holds real data, deleted its groups (`bugs.md`
   Bug 192). Nothing hosted in Occulta.app runs on either phone.*

   **Decided 2026-11-02 by the owner: a spare phone, and a measuring app until it arrives** (`decisions.md`,
   2026-11-02).
   - **A spare iPhone with no real data,** ideally an iPhone 11, the slowest phone the app supports (it needs the U1
     chip). Stages 3 on, the migration, several spaces and stage 7's TestFlight need it; none of that is safe on a
     phone with real data.
   - **A measuring app with its own bundle ID** for stage 0's device timings: PBKDF2, the Enclave derivation,
     SQLite reads and trial decryption at scale. It uses throwaway keys and its own files, links no Occulta code
     that touches the store or keychain, and is never a test host for Occulta. iOS keeps its container and
     keychain apart from Occulta's, so it can run on a phone with real data, but each install is asked for first,
     naming the phone. ~~Not built.~~ *Built 2026-11-02 as `Tools/OccultaMeasure/`, PR #155, merged into `develop`
     2026-11-03 and into this branch with #172. It runs on the Simulator; a device run is manual and per phone (its
     README).*
   - *2026-11-24:* what its unlock figures decide is set in advance (§1.5, "Fallback"), and it is updated to item 29's
     row size, with photos in the one table, before the device run. The write-order test (item 23) and the row size
     (item 29) need no phone: the Simulator runs iOS's own SQLite, and record sizes don't depend on the device
     except for Enclave blobs.
7. *(2026-12-08: superseded; accounts, §3.4.)* **The coercion gate** under phrases (§1.3):
   - 7a: ~~lowering it at a duress depth~~ **Decided:** kept, built identically for every depth and install.
   - 7b: ~~lowering it at the real depth~~ ~~**Decided:** refused while duress depths exist.~~ **Superseded
     2026-10-29:** allowed in every space and on every install, with one warning, the same everywhere.
   - 7c: ~~turning it back on~~ ~~**Decided:** a new depth below, behaving like an ordinary lock-on; how is open.~~
     **Superseded 2026-10-29:** no new depth. Lock-on reseals the current space under a new phrase, as an ordinary
     install's lock-on does.
   - 7d: depths a coercer created. ~~Open~~ **Decided 2026-10-19:** dropped at setup, with the contacts they
     created. **Changed 2026-10-29:** at migration only; after it a coercer-created space is just another space.
8. *(2026-12-08: superseded with 8a; accounts, §3.4.)* ~~**Phrase setup seen from a duress depth**, and from a depth with the gate lowered (§3.1).~~ **Decided
   2026-10-19:** a decoy's setup is real and the real depth finishes later (8a); a decoy with its lock off migrates
   like an install with no lock (8b). **Changed 2026-10-29:** both kept, but the old store waits until every layer
   has migrated; Rule 2 stands for the migration (§3.1).
   - ~~**Open, needs a decision (raised 2026-11-29): what "drop that layer" drops when chosen at a decoy.**~~
     *Decided 2026-12-03 (§3.1): only the real depth can finish the migration, and the drop appears only in its
     sitting; tests in §3.3.* The lock screen while both paths exist is decided there too ("Use an old PIN"). Since
     2026-11-28 8a's choice, "I don't remember it: drop that layer", is offered the same at every depth (§3.1), so a
     coercer at a decoy can choose it. Neither this doc nor §3.3's test says which layer it drops from there, or that
     it can't reach the real layer or another decoy's. A decoy can't open those, so the choice must not let it destroy
     them. To be specified, with a test that a drop chosen at a decoy leaves every other layer as it was.
9. ~~**Removing a depth** (§5).~~ **Superseded 2026-10-29:** no remove action; Erase All Data erases the current
   space only (install-wide keys stay). ~~**Decided 2026-10-19:** any depth removes the depths below it, cascading;
   their data becomes unopenable and the contacts they created are deleted. How it shows across images stays
   open, with depth creation.~~
10. ~~**A setup deadline** for lock users without a phrase (§3.2).~~ ~~**Decided 2026-10-19:** required at the
    first unlock after the update.~~ **Reversed 2026-11-28 by the owner:** the phrase is opt-in, offered at the first
    unlock with Migrate Now, Remind me Later (7 days) and Dismiss, and kept in Settings; no deadline and no gate
    (§3.2; the UX review §F; `decisions.md`, 2026-11-28).
11. ~~**The vault's keys** (§6): 11a, a per-depth vault key derived from the depth key; 11b, a second unlock
    (an on-screen Face ID gate, or a real Face ID-or-passcode key).~~ **Decided 2026-10-29:** 11a, with an
    on-screen Face ID gate and no key behind it.
12. ~~**The wordlist**: full list or a short-prefix subset (§2.4).~~ **Decided 2026-10-19:** the full list, 7
    words.
13. ~~**VoiceOver and the suggestion bar** (§2.5).~~ **Decided 2026-10-19:** no suggestion bar, with haptic-only
    feedback; VoiceOver as in iOS's password fields, with a headphones suggestion. **Superseded 2026-11-28 in
    part:** a keyboard, then a list of up to 16 words (§2.2); VoiceOver stands.
14. ~~**Rehearsal reminders** after graduation (§2.5).~~ ~~**Decided 2026-10-19:** a dismissable prompt about
    monthly at unlock, plus a manual entry in Settings.~~ **Superseded 2026-10-29:** no rehearsal feature.
15. ~~**Where per-install keys live** (§6, `bugs.md` Bug 170).~~ **Decided 2026-10-19:** the keychain, for the
    new phrase key and the identity key; retired keys aren't moved; Erase All Data deletes the share staging key.
16. ~~**D2 from Bug 171** (added 2026-10-24): drop the per-guess Enclave requirement, which the spec's construction
    doesn't meet (`PASSPHRASE_LAYER_KEYS.md` §1).~~ **Decided 2026-10-29 by the owner:** the claim is dropped
    and the `ECDH(d, P)` device-binding term stays. Strength rests on 7 words through PBKDF2 (spec §4). Still to
    do: update `PASSPHRASE_LAYER_KEYS.md` §1 and `HARDENING_STEPS.md` step 2.
17. ~~**The version number of the release after 2.0.0** (added 2026-10-24), for example 2.1.0.~~ **Decided
    2026-10-29:** 2.1.0. It names the
    release branch (`release/v<version>`) and the prefix of the passphrase work's feature branches. Nothing on the
    wire depends on it, since the work is local storage.
18. ~~**What a newer build does with a store an older build wrote to in the meantime** (added 2026-10-24; §1.2,
    ROLLOUT_PLAN's "A downgrade loses nothing"). Left open by decision 4.~~ **Decided 2026-10-29 by the owner:**
    a downgrade after migration is not supported, and the release notes say so. The old store is gone, so an
    older build finds no data and starts empty, and the new store stays on disk for the next update. Same as D6
    of Bug 171 and Bug 168. The one window is 8a's migration state, where the old store lasts until every layer
    has migrated.
    **2026-11-28 (the UX review §F):** the loss is accepted, as on 2026-10-16 (`decisions.md`, "Accept the prekey loss
    on downgrade"). Only TestFlight and sideloaded builds can downgrade; the new store is a separate file, so upgrading
    again finds the data. A line in the TestFlight notes says so. Under opt-in the window is longer: an install that
    hasn't opted in keeps the old store, which an older build still opens, and so does one that has, until 4b's
    unlock.
19. ~~**Bug 170's leftovers** (added 2026-10-24; §6, `bugs.md` Bug 170): the legacy keychain prekeys, whose tags name
    contacts and outlive an app deletion until they retire, and the shard custody key, which waits on ROLLOUT_PLAN
    stage 4.~~ **Decided 2026-10-29:** left in Bug 170.
20. **What the identifier's references hold** (added 2026-10-30; §4, `bugs.md` Bug 171 item 4) once
    `Contact.Profile.identifier` moves into the contact's blob: group slots, drafts, custody and shard payloads and
    `TrusteeTag` hold its legacy ciphertext today, which a holder of Q can decrypt.

    **Decided 2026-11-02 by the owner: a random contact ID** (`decisions.md`, 2026-11-02).
    - **The ID:** every contact gets a random 16-byte ID when it is created, however it arrives: imported, created by
      hand, exchanged or from a card. The migration gives each existing contact one. It lives inside the contact's
      sealed record.
    - **References** (group member slots, drafts, custody and shard payloads, the shard records) hold that ID, and
      only inside rows sealed under the same space key, so nothing outside the contact's own space decrypts to it.
      `TrusteeTag` stays a hash, now of the ID, so its code doesn't change.
    - **The address-book ID** is used once at import, to fetch the card (`ContactsListV2.swift:313`), and never
      stored. Nothing reads it afterwards today either: there is no re-sync and no duplicate check. So no space's
      records link a contact to a card in the phone's Contacts, and an imported contact can't be told from any
      other.
    - **Fixed width** removes the reason for `Group`'s 128-byte slot padding (address-book IDs run up to 88 bytes) and
      for hashing into `TrusteeTag` (Bug 145).
    - **Nothing leaves the phone:** every holder of the reference is local, so changing it breaks nothing a
      trustee or contact holds.
    - **Not adopted:** keeping the old identifier, decrypted at migration, inside the sealed rows. Less rewriting, but
      the address-book link would survive for anyone holding a space's phrase, even for a contact renamed in Occulta.
    - ~~**Still open, as before**~~ *Stated limits, decided 2026-11-27* (§4): images taken before the migration, and
      older keychain images with the legacy prekey tags (Bug 170, decision 19).
21. *(2026-12-08: "at migration" becomes "at the conversion" of an install that picks a passphrase, §3.4.)* **How many noise rows there are, and when they are written** (added 2026-10-30; §1.5, §5). The migration has to
    write noise rows, or a table's total shows how many contacts every space holds together: an install with 40
    contacts and no duress space must look like one with 30 visible and 10 hidden. ~~Nothing says how many, whether
    the count is drawn per install, or whether it changes after migration.~~ The prekey dummies had the same question
    ("a range of 32–128… not decided", spec §2); D9 made that one moot, but not this one. A space that migrates
    later than the others (8a, 8b) appends noise rows with its batch too (item 25, decided 2026-11-01); how many is
    part of this item.

    **Decided 2026-11-01 by the owner for the contact table:** the count is drawn per install, uniformly from
    50–1,000, and never stored.
    - **When:** in the migration's one sitting; at first launch on a fresh install, so the two look alike; and as a
      fresh draw from the same range with a space that migrates later (item 25). Never after that: deleted rows,
      shredded in place (item 22), grow the unopened set with use.
    - **Why uniform:** every count of unopened rows up to 1,000 is then equally likely with or without a hidden
      space. The range is public with the code, so only the cap says anything: right after migration, more than
      1,000 unopened rows proves a hidden space. A hidden space of H contacts stays unprovable on (951 − H) / 951 of
      installs: 95% at 50, 79% at 200, 58% at 400. Deleted rows blur it further once the phone is used.
    - **Why absolute:** a range scaled with contact counts would let a large real space show behind a small decoy.
    - **Cost at the cap:** about 8 MB, and about 4 ms to try and reject 1,000 noise rows on an iPhone 15 Pro (5 ms on
      the iPhone 17 Pro Simulator; 8,220-byte records, `ContactRecordCryptoMeasurementTests.measureAtScale`, §1.5); a
      failed tag check skips the JSON decode that dominates a real open. An iPhone 11 is unmeasured (decision 6).
    - ~~**Still open, needs a decision:** noise rows' sizes have to follow how real records spread over the size
      buckets, decided with the blob sizes; the other space-sealed tables (vault entries, groups, the backup-key,
      custody and restore records) each show their own count and need their own draw and range. The photo table is
      its own item (§1.5).~~

    **Decided 2026-11-02 by the owner: one table and one row size for every small space-sealed record**
    (`decisions.md`, 2026-11-02).
    - **One size, about 8 KB.** The fullest measured contact record fits with room: an ML-KEM-1024 key, two P-256
      keys and the 23-prekey peak come to about 5.5 KB encoded. Fields get limits so no record overflows, and the
      size is checked against the largest real record when it is built. With one size, noise rows have no spread
      over buckets to match, so the sizes question goes away.
    - **One table** holds contacts, groups, backup keys, custody shards and the shard and restore queue records
      (`PendingShardDistribute`, `PendingShardStatusUpdate`, `PotentiallyLostShard`, `ReconstructShard`,
      `PendingShamirSecretRestore`). A record's type is inside its seal, so no per-type count shows in an image, and
      the noise draw above covers every type. Several of these hold zero to a few rows per space, so a table of
      their own would show another space's row on its own.
    - **Cost:** a group or custody shard takes 8 KB instead of about 1 KB; there are tens of them. Unlock already
      tries every row.
    - **Kept out:** photos and vault entries, whose size is the user's content. *Decided 2026-11-02 (§1.5):* photos
      in a table of one size with no noise; vault entries in a table of 4 KB rows with noise drawn from 10–200.
    - **Not adopted:** a table per type, each with its own size, draw and range: about seven ranges for tables
      with small, uneven real counts, and each count still shows on its own.
22. **The table only grows** (added 2026-10-30; §1.5). "Append a new row, shred the old" keeps every shredded row
    as noise, and no space can remove one, since nothing tells it from another space's row. So every edit adds a
    row for good. If consuming a prekey rewrites the contact's record (D9, stage 4), every message received does
    too. Unlock trial-decrypts every row, so its cost and the store's size grow with every write ever made, not with
    the contact count; the "10k rows" estimate counts contacts. The locator tag (§1.5) makes each check cheaper but
    doesn't reduce the count.

    **Decided 2026-11-01 by the owner: an edit rewrites the row in place** (`decisions.md`, 2026-11-01). This
    replaces "append a new row, shred the old" (§1.5, §5).
    - **An edit** overwrites the contact's row under the same random ID with a fresh seal, in one transaction. **A
      deletion** overwrites it with random bytes, as before. **An addition** appends a row. The same holds for every
      space-sealed table.
    - **Growth:** the table grows only with rows ever added, plus noise. Edits and received messages (D9) add
      nothing. Under append-and-shred, 20 messages a day would have added about 7,300 rows, about 60 MB and 30 ms of
      unlock a year, for good.
    - **One image:** no difference. The plain SQLite store (item 23) has no `Z_OPT`, no history and no insertion
      order, so a rewritten row looks like any other.
    - **Across images:** an edit shows one changed row, where append-and-shred showed a changed row and a new one.
      A row that changes repeatedly is live, but the chain of appended and shredded rows linked the same way. Part
      of Bug 120's stated limit either way. A record that moves to another size bucket changes its row's size,
      which says what a shred at one size and an append at another said.
    - **What append-and-shred claimed:** that edits, additions and deletions look alike (§5). They didn't: an
      addition only appended and a deletion only shredded. Its other reason was SwiftData's `Z_OPT`, which the plain
      store doesn't have.
    - **Item 21:** unchanged. Its numbers are for the state right after migration; deleted rows still blur it later,
      edits no longer do.
    - **Not adopted:** a free list sealed in each space, so a space reuses rows it shredded (more machinery, no gain
      over rewriting in place), and compaction (no space can tell its own shredded rows from others).
23. *(2026-12-08: the write order for "the migration" applies to the conversion, §3.4.)* **SwiftData's own columns and history** (added 2026-10-31; §1.5, `bugs.md` Bug 190). §1.5 says a deleted row,
    another space's row and a noise row look the same. In a SwiftData table they don't:
    - Shredding in place is an update, so it raises the row's `Z_OPT` to 2 while live and noise rows stay at 1.
    - Noise rows written in one batch at migration take one run of `Z_PK` values.
    - The persistent history tables (`ACHANGE`, `ATRANSACTION`) log every append and every shred with its time. That
      is the series Bug 120 says a duress space can't survive, in one image. They are in every shipped store today.

    ~~The options are in Bug 190: drop the history, shred by delete and insert in a random order, or keep these tables
    outside SwiftData.~~ **Decided 2026-11-01 by the owner: the new store file is plain SQLite** (`decisions.md`,
    2026-11-01). It holds every table sealed under a space key (vault entries, contacts, photos, groups, and the
    backup-key, custody and restore records) through the `sqlite3` C API. *(2026-11-02: the small records share one
    table, item 21.)* Each table is `WITHOUT ROWID`, keyed by a
    random 16-byte ID, with the sealed record as its only other column. That removes `Z_OPT`, insertion order, the
    write counters and the history by construction, and keeps an append and its shred in one transaction.
    ~~Install-wide state stays in SwiftData, where Bug 190 stays open.~~ **Decided 2026-11-15 by the owner: no
    SwiftData after migration** (`decisions.md`, 2026-11-15). Install-wide state moves to a table of its own in the
    same file, sealed under the device-only key, and the SwiftData store file is deleted with the old store once the
    reseal is verified *(2026-11-28: at 4b's unlock, §1.2)*, so Bug 190 closes for 2.1.0 by construction *(for an
    install once it opts in)*. No stopgap in 2.0.x: purging history leaves its
    pages, since `secure_delete` doesn't reach SwiftData's connection (Bugs 210 and 229). Measured first: opening, changing and resealing
    100 records takes about 9 ms, plus about 1.6 ms for the Enclave derivation, on the iPhone 17 Pro Simulator
    (`ContactRecordCryptoMeasurementTests`). ~~Open, needs a decision: whether the SQLite header or page placement
    says anything about write order; not checked.~~ **Write order: decided 2026-11-15 to measure first**~~, open until
    then~~. A row larger than a page goes mostly to overflow pages taken from the end of the file or the freelist, so
    rows added after the migration batch tend to sit after it; noise is written only then, so in one image a row the
    open space can't read in pages allocated later points to another space's activity. The header's change counter
    may count transactions, which WAL mode may not update; not checked. A stage 0 store-layer test builds a migration
    batch and later inserts from two spaces, then reads each row's pages and the header, before and after a `VACUUM`.
    The candidate fix is a `VACUUM` when the store closes (item 26), which rewrites the file in key order, random by
    ID; its cost is a full-file rewrite per session.

    **Decided 2026-11-24 by the owner: the rule and the pass condition now, confirmed by the stage 0 test**
    (`decisions.md`, 2026-11-24).
    - **Three ways the layout can show order, in one image:** the migration batch, if spaces and noise are written
      one after another, each in a run of pages of its own; rows added after migration, in pages allocated later;
      and edits, if a same-size rewrite reallocates a row's overflow chain, which would move every recently written
      row, a hidden space's contacts with every message received, while noise never moves. Whether SQLite overwrites
      a same-size cell in place in a `WITHOUT ROWID` table is what the test finds out.
    - **The migration, whatever the test shows:** every space's rows and the noise are written in one shuffled
      order, and the file is rebuilt once at the end.
    - **The pass condition:** from the file alone, every row's pages appear in the order of its random ID, and the
      header's counters (change counter, page count, freelist, version-valid-for) equal those of a freshly built file
      holding the same rows. The test runs on the Simulator, whose SQLite is iOS's own; it needs no phone.
    - **The fix, if the layout fails:** `VACUUM INTO` a new file, then an atomic replace, when the store closes after
      a session that added a row, or after any write if the test shows rewrites move pages. It needs no key, since it
      copies sealed bytes. If the phone locks before it finishes, `NSFileProtectionComplete` stops the write, the old
      file stays, and the rebuild runs at the next close. *If the layout passes without it,* no rebuild after the
      migration's.
    - **Why `VACUUM INTO` and not `VACUUM`:** `VACUUM` in WAL mode writes the file about three times (a temporary
      database, the WAL, the checkpoint) and may keep the header's counters; `VACUUM INTO` writes it once and starts a
      fresh header. This is the rotation item 26 didn't adopt for cost; once a rebuild is paid for, rotation is the
      cheaper way to do it, and it also discards the old file's key, for what that is worth (item 26).
    - **Cost:** at a 32 KB row, about 100 MB per rebuild at 1,000 contacts with photos and 1,000 noise rows, about
      350 MB at 5,000; additions are rare next to the received messages that rewrite records. Each rebuild leaves the
      old file's blocks freed, within item 26's stated limit.
    - **Not adopted:** `VACUUM` in place after every write (three times the writes, the header possibly unchanged);
      noise rows added after migration so late rows can be explained (reopens item 21, and covers neither edits that
      move nor the header); a stated limit (it is a one-image leak, which §1.5 exists to remove).
24. **A known contact's bundle failing to open is the rejection oracle again** (added 2026-10-31; §1.5,
    `Docs/Bugs/v1.10.0/Non-Safe-Sender-Rejection-Is-A-Duress-Detection-Oracle.md`). The 2026-10-29 rule above
    doesn't cite that document's inbound-path analysis, which removed exactly this behaviour in `b1f9045`. Today a bundle from a contact
    hidden at the current depth opens and shows the sender's name (`identifyOwner` reads `fetchAllContacts()`,
    which filters on `deletionToken` only).
    - **What returns:** a coercer sends, or re-opens, a file from someone they know you paired in the real space.
      The transport names the sender before Occulta runs. In the duress space the file shows the corrupt-file
      screen; in the real space it would open. A file from a known person that won't open is the signal the
      2026-08-08 decision removed, and identical wording didn't stop it being one then.
    - **What is different now:** the same screen appears in every space for a file from a deleted contact, so "I
      deleted them" covers it. ~~Whether that cover is enough is the decision; the 2026-08-08 analysis had the same
      cover available (a hidden contact was absent from the list) and still counted rejection as a tell.~~
      **Decided 2026-10-31 by the owner: the cover is enough** (`decisions.md`, 2026-10-31). The duress list already
      lacks the contact, so the story is needed either way, and a refusal that says "deleted" agrees with the
      list. The screen reads "The contact who sent this message was deleted or cannot be found" at every depth,
      for every bundle whose sender matches no contact. Today's app adopts the same refusal for a contact hidden at
      the current depth; not implemented.
    - **What the rule fixes:** three things that document accepts or leaves open today. The hidden contact's
      content is never decrypted under duress (C1). The name no longer renders for a contact missing from the
      list (the 2026-08-13 presence oracle). Retained `.occ` files from a hidden contact can't be re-opened on
      demand (its 2026-10-23 case A).
    - **It may be forced:** the duress space holds neither the sender's public key nor its prekey blobs (D9), so
      it may have no way to open the bundle at all. Not checked against the long-term slot's derivation.
    - **What happens to the refused file. Decided 2026-12-03 by the owner** (UX review finding 15; `decisions.md`,
      2026-12-03). Occulta keeps no copy, as since Bug 101: a copy left in the container would record that someone
      sent the user an Occulta file. A refusal never deletes an original outside the container (Messages, Mail,
      Files keep theirs), so the right space opens it later from there. ~~The refusal screen offers **"Save a copy to
      Files"** for every refused file, in every space: the still-sealed bytes, to a place the user picks. It covers a
      file sent by AirDrop straight into Occulta, and one queued at the lock screen and opened in the wrong space,
      when its source kept nothing.~~ Not chosen: keeping refused files sealed in the container to retry at each
      unlock (a new trace in the container, and little gained where the original sits in Messages or Files);
      ~~nothing (an AirDropped file is lost).~~
      **Reversed 2026-12-08 by the owner** (`decisions.md`, 2026-12-03 entry): nothing, no "Save a copy to Files".
      The channel that delivered the file keeps the original. A file AirDropped straight into Occulta, or queued at
      the lock screen from a source that kept nothing, and refused in the wrong space is lost when Occulta clears
      iOS's Inbox copy (`clearInboxes()`, Bug 101); the sender resends it. A stated limit, and more common if Secure
      Mode becomes accounts. Dropping the button also drops the only path that writes sealed Occulta files into
      Files.
25. *(2026-12-08: adds a lock change that reseals an account, under accounts, and adding a depth that rewrites the shared contacts, under nested keys, §3.4.)* **A write that reseals all of one space's rows at once groups them** (added 2026-10-31; §1.1, §1.5, Bug 120).
    Rows that change together across two images belong together. With no phrase, an examiner gets which rows make
    up a space and how many it has, which §1.5's "no space tag" is meant to hide. Raised by the owner while ruling
    out a field inside the blob that every unlock changes, which would do this on every use; that idea is dropped.
    ~~The design already has writes of this shape, each open, needs a decision:~~
    - ~~a rekey, which §1.1 says regenerating an exposed phrase and graduation each need;~~
    - ~~removing a space, which shreds all its rows in one pass;~~
    - ~~the migration, if each space's rows are written as one batch. Under the plain SQLite store (§8, 23) the
      random key gives the batch no order, but where its pages land in the file isn't checked.~~

    ~~Spreading such a write over time, or doing it together with writes to other rows, would blur the group.
    Neither is designed.~~

    **Decided 2026-11-01 by the owner.** This is Bug 120 narrowed: any edit in a hidden space already shows across
    images that one exists, and a whole-space write adds that space's size and its full set of rows. Graduation and
    a remove-space action are gone (§3.2, §5), so the writes of this shape are four:
    - **Erase All Data** (§5) shreds the current space's rows. The group is a space that no longer exists, so it
      shows nothing about data still held. Nothing to fix.
    - **A rekey after an exposed phrase** (§1.1) has to overwrite the old rows, since the exposed phrase and this
      phone still open them, so the count is exact. Appending noise rows can't hide it, and replacing noise rows is
      out because no space can tell noise from another space's rows (Bug 120). Part of Bug 120's stated limit.
    - **Lock-on** (7c) reseals the space under the new phrase. Part of Bug 120's stated limit too: while the lock
      was off, anyone who could unlock the phone read the whole space, as the lock-off warning says. Leaving the
      old rows in place as noise and appending the new ones with noise rows would hide the size only from someone
      with an image from that time who couldn't unlock the phone. Not adopted.
    - **The migration** (§3.1). Under Rule 2 every space is written in one sitting into a new file that no earlier
      image holds, so there is no group. In the 8a/8b exception a space migrates later, as one batch, which shows
      its size. That batch also appends a random number of noise rows; how many is settled with item 21. Under the
      plain SQLite store (§8, 23) the random key gives the batch no order, but where its pages land in the file
      isn't checked ~~(item 23's open sub-question)~~ *(decided 2026-11-24, item 23: the batch and its noise are
      written in one shuffled order and the store is rebuilt when it closes after a session that added a row)*.

    Spreading these writes over time was not adopted: it keeps erased or exposed data readable for longer.
26. **Whether an overwritten row is gone below SQLite** (added 2026-11-01; §1.5, §5; not verified). A shred
    overwrites a row with random bytes, and under independent spaces that is the only way a row goes: the key it was
    sealed under comes from a phrase and the device's Enclave key, and neither can be destroyed (Erase keeps the
    install-wide keys, §5). So an old copy of the ciphertext anywhere on the phone still opens with the phrase on
    this phone. Today's rows are under the local DB key, which a rotation or a full erase does destroy.
    - **SQLite: covered as today's app does it.** `secure_delete` zeroes the freed cell, and
      `PRAGMA wal_checkpoint(TRUNCATE)` (`OccultaApp.swift:180`) moves the WAL's frames into the file and truncates
      it. The new store layer needs a test that, after a shred and a checkpoint, finds the old ciphertext in neither
      the file nor its `-wal`.
    - **APFS: not checked.** Truncating the WAL and rewriting a page free blocks without overwriting them. A logical
      or full-file-system extraction reads files and doesn't see free space; a raw volume image with the file's key
      might. Whether a truncated file's freed blocks stay under its own key, and whether deleting the `-wal` and
      letting SQLite recreate it would discard that key, isn't known.
    - **Flash: not checked.** Stale NAND pages need a chip-level read and the device's keys.
    - ~~**Open, needs a decision:** what to verify, and whether the store deletes its `-wal` rather than truncating it.
      A destroyable per-space secret would close it, but it would be a per-space record, which §1.5 rules out.~~

    **Decided 2026-11-02 by the owner** (`decisions.md`, 2026-11-02). Since item 22 this covers every edit too: the
    old version of a rewritten row opens with the same phrase.
    - **A store-layer test** (stage 0): after a write, a shred and a checkpoint, the old ciphertext is in neither
      the file nor its `-wal`.
    - **The store closes when the app goes to the background,** when the key cache drops (item 27); nothing can
      read it without the key then. SQLite deletes the `-wal` when its last connection closes, so the WAL's blocks
      go with its file's key instead of staying freed under a key that still exists. iOS gives each file its own
      key (Apple's documented design, not verified here).
    - **A second test:** after closing, the `-wal` file doesn't exist. It catches a persistent WAL, which Apple's
      SQLite build may default to; if it does, the store turns it off.
      *Simulator, 2026-11-02 (`Tools/OccultaMeasure`, PR #155):* it does. Persistent WAL is already on before any
      PRAGMA, and the `-wal` and `-shm` stay after the last connection closes (the `-wal` at 0 bytes after a
      `TRUNCATE` checkpoint). The store has to turn it off (`SQLITE_FCNTL_PERSIST_WAL`). Not yet confirmed on a
      device.
    - ~~**Open, needs a decision:**~~ stale copies of the main file's pages in APFS free blocks and flash stay under the
      file's key until reused. Reading them takes a raw volume or chip-level image, the file's key and the space's
      phrase; logical and full-file-system extractions read files, not free space. **Decided 2026-11-15 by the owner:
      a stated limit** (`decisions.md`, 2026-11-15). Whoever holds all three reads the space anyway; what the stale
      pages add is its history, deleted records and older versions. Step 16's guidance says so: deleting removes data
      from the app and its file, and a forensic copy of the storage, with the phrase, may recover older versions.
      Rotation (below) stays not adopted: nothing Apple documents says a deleted file's key leaves the flash.
    - ~~**Not adopted:** rotating the file on going to the background after any write (`VACUUM INTO` a new file and
      delete the old one, discarding its key and every stale copy). About 40 MB written per session at 5,000
      contacts, nearly every session since received messages rewrite records, against that narrow attacker.~~
      **Changed 2026-11-24 (item 23):** the same rotation is the store's rebuild for write order, after a session
      that added a row (any write if rewrites move pages), and only if the stage 0 test shows the layout needs it.
      Rotation after every write for this item's attacker alone stays not adopted.
27. **What the key cache holds, and when it drops it** (added 2026-11-01; stage 0, register C2, §1.5). One Enclave
    ECDH costs about 4.6 ms on an iPhone 15 Pro (§1.5's measurements), and a phrase-derived key can't be re-derived
    without the phrase, so a key is derived once and kept for the session. Caching is no weaker than today's
    re-derivation: code running in the app while the phone is unlocked can ask the Enclave for the key at will.

    **Decided 2026-11-01 by the owner:**
    - **Memory only,** as a `SymmetricKey`: never on disk and never copied into `Data`. Swift can't promise a copy is
      wiped, so there are as few copies as possible.
    - **Dropped when the app goes to the background,** not on device lock. iOS suspends a backgrounded app, and a
      suspended app runs no code, so it can't react to the lock; the key would stay in RAM on a locked phone, where an
      after-first-unlock memory dump reads it. Also dropped when the app locks itself and when the space changes, so a
      space's key never outlives its session.
    - **Every decrypted record goes with the key.** Unlock opens every record (§1.5), so a dropped key with the
      plaintext left in memory protects nothing. Re-opening on return is cheap: 37 ms for 1,000 records on the
      iPhone 15 Pro.
    - **The same holds for today's local DB key** (C2).

    ~~**Open, needs a decision:** a grace period, returning to the app without the phrase.~~ **Decided 2026-11-02 by
    the owner: a 5-minute grace, as today** (`AppScreen.swift:53`; `decisions.md`, 2026-11-02).
    - **What stays:** on going to the background the key and every decrypted record are dropped as above. Only a
      copy of the space key stays in memory, wrapped by an Enclave key made for the session, never stored, and usable
      only while the phone is unlocked.
    - **Return within 5 minutes** of going to the background: one Enclave call (about 4.6 ms) unwraps it, and the
      records are re-opened (37 ms per 1,000). Later, or after iOS kills the app, the phrase is needed. The wrapped
      copy is dropped when the 5 minutes run out on return, when the app locks itself and when the space changes.
    - **Every depth alike** (Bug 41).
    - *2026-11-12:* the time away must be measured on a clock the user can't set; today's grace uses the wall
      clock (Bug 227; §8, 31). ~~Open, needs a decision.~~ *Settled 2026-11-15 (item 31): fixed in 2.0.2 on
      `ContinuousClock`, and the phrase grace keeps that clock.*
    - **A memory dump of a locked phone** gets only the wrapped copy: the Enclave refuses while the phone is locked.
      The copy never reaches disk, where it would be §1.1's device slot, which older images unwrap.
    - **What it leaves, as today's PIN grace does:** someone who takes the phone unlocked, or compels its passcode,
      within 5 minutes of the user leaving Occulta opens the space last open with no phrase. A suspended app can't
      see a device lock, so the grace counts time in the background, not locks. If the last space was the real one,
      it is exposed; step 16's guidance should say so.
    - **Not adopted:** no grace, which asks for 7 words on every return to the app.
28. **Rolling a row back to an older version of itself** (added 2026-11-02; §1.6, step 5). Binding a record to its
    row ID stops it being copied onto another row, not onto its own row from an earlier image. An edit rewrites a
    row in place under the same ID (item 22), and the older ciphertext still opens (item 26). Someone who can write
    the store can bring back a deleted contact's record, or a contact's earlier keys, with no phrase. Closing it
    needs something per space that changes with every write, which §1.5's "no per-space record" rules out. ~~Open,
    needs a decision.~~ **Decided 2026-11-15 by the owner: a manifest row per space** (`decisions.md`, 2026-11-15).
    - **Why §1.5 allows it:** its rule is against records that can be recognised and counted ("countable once its
      format is known"). The manifest is an ordinary row: sealed under the space key, the same size, among the others.
    - **What it holds:** a hash over the sorted list of (row ID, hash of the sealed bytes) of every row that opens
      under the space key. Every write to the space rewrites it in the same SQLite transaction.
    - **What unlock does:** it already opens every record (§1.5), so it recomputes the hash and compares. A row rolled
      back, or one the manifest doesn't list (a deleted contact brought back), is not used, and unlock says some data
      was restored from an older copy.
    - **What it doesn't catch:** the whole space rolled back to an earlier image, manifest included. That loses every
      change since, which the user would notice; catching it would need per-space state outside the store.
    - **What it leaves:** across images the manifest is the row that changes with every write, within Bug 120's stated
      limit. In one image it is an ordinary row.
29. *(2026-12-08: the mapping is re-planned with §3.4; under accounts it also has to say what happens to layers a coercer created, 7d.)* **What the migration does with data that doesn't map one to one** (added 2026-11-03 while writing §3.3's
    tests; ~~not decided~~ *decided 2026-11-15 by the owner, below*). §3.3's expectations need both answers.
    - *2026-12-07:* under 8a the loss happens in front of the coercer who migrates the decoy; open, needs a decision,
      with a proposal in §3.1 that keeps the decoy's view until the real user finishes.
    - **Decided 2026-11-15: each contact goes only to the space it was created in** (`decisions.md`, 2026-11-15).
      A contact with `originDepth` 0 goes to the real space, with its pairing and prekeys, whatever its visibility;
      one created at duress depth N goes to space N. No space gets a copy. Copies would hold the same prekey blobs
      (D9), so a prekey used in one space would still open the message in another; both would send to the same
      one-time keys; and each would replace the other's batch with the peer. A keyless copy for decoys was considered
      and dropped: it only keeps a decoy looking full (register §I accepts a thin one), and a listed contact whose
      files show item 24's screen reads worse than one that isn't there. A person reaches another space by being
      paired there in person, which item 30 supports. This settles the two questions below.
    - ~~**A contact today's code shows at several depths.**~~ Most contacts are visible everywhere (`visibleThroughDepth`
      holds `Int.max`), so under 8a each space that can see one receives its own copy. ~~Open, needs a decision:~~
      *Settled 2026-11-15 by the decision above: no space gets a copy.*
      - whether the copies share one random ID (§8, 20) or get one each;
      - what happens to the prekey state, now copied into every space. A prekey consumed in one space is still
        listed in the others, while its private key, held once in the Enclave (`PrekeySecretsManager`), is gone.
    - **Records that don't fit their row.** The decided sizes are 8 KB for a small record, about 3.5 KB of text for
      a vault note and 24 KB for a photo (§1.5, §8, 21). Today's store has no such limits. ~~Open, needs a decision
      for a contact record or a note that is too large: failing the migration loudly, splitting the record, or
      raising the size.~~ *Decided 2026-11-24 (below): text beyond the record's budget goes to overflow rows.*
      - A photo is re-encoded until it fits, by decision, so only a photo that still doesn't fit at the lowest
        quality is a case to cover. *(2026-11-27: none exists; at about 360 px the lowest quality is a few KB. The
        photo limit stays 360 px and 24 KB though each photo row is now 48–64 KB, decided by the owner: the app shows
        a photo only as an avatar, the file and unlock are the same either way, and the photo never sets the row
        size.)*
    - **Found 2026-11-15: every contact is too large for 8 KB.** Since 2.0.1 a contact carries three fields padded to
      fixed sizes: the pairing (16 KB, `PairingCodec`), the card state (12 KB, `CardStateCodec`) and the prekey record
      (16 KB, `PrekeyRecordCodec`). The 8 KB of item 21's remainder predates the pair keys.
    - **Decided 2026-11-15: one larger fixed row size for every small record** (`decisions.md`, 2026-11-15). Inside a
      sealed record the fields are no longer padded one by one, since the record is padded to the row as a whole. The
      size is set from the largest possible contact, or a photo if larger (below), with headroom, probably 24–40 KB;
      it is fixed in code, so a larger contact never changes another row. Every field that can grow has a limit, and
      retired keys are capped at the last few, so no record can outgrow the row. Changing the size later is a
      migration of every row, the same on every install. Not adopted: continuation rows (an edit would rewrite a
      varying number of rows) *(2026-11-24: adopted for long user text only, below)* and two tables (a per-type count
      again).
    - **Decided 2026-11-24 by the owner: the size, the text that doesn't fit, and retired keys** (`decisions.md`,
      2026-11-24).
      - *The size, bottom-up.* Every field that can grow gets a limit first. The row is the largest record any type
        can reach under those limits, counting only fields that can coexist (a card state and a pairing, if the
        record type makes them exclusive), encoded and sealed, rounded up to 4 KB, plus one 4 KB page reserved
        inside the record for fields a later release adds. A test builds the maximal record of every type and fails if
        one doesn't fit. The number is set when the record is built, at stage 3 or 4, on the Simulator; Enclave blob
        sizes are checked on the spare phone (decision 6). From today's fields: the pairing state is about 15.7 KB
        at most (`PairingCodec`, 12 KB of it the ML-DSA blob's room), the prekey record up to 16 KB (`PrekeyBookkeeper`'s
        limits), the card state 12 KB, a key's ML-KEM material about 3.2 KB, so the row is likely 48–64 KB, an
        estimate; two of those figures are budgets, not measured maxima.
      - *Fixed in code, never from the data.* A size taken from the largest existing contact, or grown when a larger
        one appears, would be a number per install, readable in one image with no phrase, that reflects the largest
        record any space ever held: a decoy of short contacts in large rows has nothing to account for it. Fields a
        peer supplies (signed attributes, card state, prekey batches) would let the peer grow every row. Not adopted.
      - *A record never grows its row.* One larger row would be a size class of one. A record past the size is
        refused, never trimmed, as today's codecs do, and the field limits make that unreachable.
      - *Growth beyond the reserve* comes only with a release that raises the limits, on every install at once:
        every row, noise included, is extended with random bytes outside its seal, which needs no space's key; an
        open tries the old sealed length, then the new one; a row is resealed at the full size when its own space next
        writes it. Old and new rows are both random bytes of the new size in one image, and every row changed in the
        same release across images.
      - *Text that doesn't fit: overflow rows.* Contact text is unbounded today (the note, and any number of phone
        numbers, email, postal and URL addresses, which Address Book imports can fill), and every existing contact
        must fit. The record holds a text budget; text beyond it goes to extra rows of the one size in the same table,
        their type inside the seal, listed by row ID in the contact's record as its photo is. Nothing is refused or
        trimmed at migration or later. Vault notes past their budget do the same in the vault table. Editing such
        text rewrites the contact's row and its text rows together, which shows across images within Bug 120's stated
        limit; in one image they are ordinary rows. This is continuation rows for long user text only; structural
        fields stay within the record.
      - *Retired keys.* A key is retired by a re-pair, which stamps every current key row `expiredOn` and overwrites its
        pairing column (`Contact+Manager.swift:706`), or by Revoke, which does the same to the current row
        (`Contact+Manager.swift:797`). Nothing decrypts with a retired key: routing and decryption use the current key
        only (`Contact+Manager.swift:1953`). What reads a retired row is the old public key, for Bug 196's attachment
        pass and the prekey repair sweep's key-change date (`Contact+Manager+Prekeys.swift:222`), and `expiredOn`, for
        the revoked state on screen. Its ML-KEM material is read by nothing, yet with the phrase and the passcode it
        opens captured long-term files of that old pairing. So in the new record a retired key drops its ML-KEM
        material at retirement, and a contact keeps the public key and dates of its two latest retired keys only,
        about 0.2 KB each; the migration applies the same to every contact. 2.0.x keeps the material on its retired rows
        and gets no fix of its own: the drop ships with 2.1.0's migration (decided 2026-11-24 by the owner).
30. **One person paired in two spaces** (added 2026-11-03). ~~Open, needs a decision.~~ **Decided 2026-11-03 by
    the owner: a random secret per pairing, used for both routing and key binding, with `senderProof` covering it**
    (`decisions.md`, 2026-11-03). Not built. ~~Still open, needs a decision: how existing pairings get a secret,
    where the fingerprint goes in a group bundle, how a card carries the secret, and which stage it ships in.~~
    **The remainder, decided 2026-11-03 by the owner,** is at the end of this item.
    - **How it happens.** Any user can pair the same person in two spaces. A coercer can force it: two travel
      companions who hold each other behind a phrase are told to pair in the decoy.
    - **What breaks.** There is one identity per install (15b), and `senderFingerprint` is
      SHA-256(identity key ‖ nonce) (`Contact+Model+Profile.swift:18`). So both spaces match the sender, and §1.5's
      rule for another space's bundle never fires. What happens next depends on the slot:
      - **One-time prekey, last-resort prekey, `.longTermFallback`:** the file fails to open in the space whose
        pairing didn't seal it. Prekeys are per pairing, and so are the ML-KEM secrets (`QuantumKeyMaterial`:
        "Cannot be rederived"). The space shows an error for a contact it holds, not item 24's screen.
      - **`.longTermNoPQ`** (either phone below iOS 26, or a pairing without ML-KEM): plain ECDH between the
        identity keys, so the file opens in every space that holds the sender. The decoy shows the hidden pairing's
        message. With no batch of its own pending, it also sends the sender a fresh batch (Receiving, step 6),
        which mixes the two pairings' prekey state.
    - **When the long-term slot is used.** Not when one-time keys run out: the last-resort key is never removed by
      use, so senders stop there. It is used:
      - for the first messages after pairing ("two fallback messages each way bootstrap a new pair");
      - for every identity challenge (`IdentityChallenge+Manager.swift:504`), which a coercer holding either phone
        can start;
      - for a contact on a build older than last-resort keys.
    - **Proposed by the owner (2026-11-03): an ID that tells which space's pairing sealed a bundle.**
      - *Per pairing, not per space.* A space-wide ID sent to every contact would be the space identifier §1.6
        says doesn't exist. Contacts could compare it. A coercer holding a peer's phone that has two pairings with
        you would see two IDs, which proves two spaces.
      - *What it would be.* A ~~random~~ 32-byte secret, ~~exchanged~~ *derived (2026-11-03, below)* at pairing,
        held only in the contact's sealed record (no keychain item, nothing outside the space).
    - **Two uses, either or both:**
      - *Routing:* `senderFingerprint` = SHA-256(pairing secret ‖ nonce). The space whose pairing didn't seal the
        bundle finds no match, and §1.5's rule applies as decided. It also means only the two parties can test a
        captured file for its sender; today anyone holding the sender's public key can.
      - *Key binding:* the secret mixed into every slot's derivation (`TransportKeyDerivation`). `.longTermNoPQ`
        then fails outside its pairing's space even if routing were bypassed, and the NoPQ modes need the space's
        phrase, which narrows the spec's "gap" (`PASSPHRASE_LAYER_KEYS.md`, ML-KEM modes).
    - **What it costs** ~~**, each open**~~ *(each decided 2026-11-03, below)***:**
      - a wire-format change: the pairing exchange, the fingerprint and the derivation change, so a new bundle
        version and new interop vectors;
      - existing pairings have no secret. One could be sent inside a prekey-sealed message, with the identity
        fingerprint kept until both sides hold it. Until then, and for peers on older builds, this item stays open
        for that pairing;
      - a group bundle carries one `senderFingerprint` for every member (`Crypto+Manager+GroupEncrypt.swift:281`),
        and a per-pairing secret differs per member. The fingerprint would move into each member's slot, or
        receivers would try each slot;
      - a card's first message is fingerprinted by the card's key (`ContactManager+Cards.swift:722`), before any
        pairing exists; the card would carry the secret;
      - item 29: copies of a contact made by the migration would share one pairing and its secret, so this doesn't
        separate them.
    - **What each use gains** (2026-11-03):
      - *Routing* is needed for two pairings to work at all: only the space whose pairing sealed a file matches it,
        and the other shows item 24's screen. It also takes sender testing away from third parties: today anyone with
        the sender's public key can test a captured file, which includes every contact of theirs and a coercer holding
        any of those phones.
      - *Key binding* closes a measurable gap for the NoPQ modes only. Today a `.longTermNoPQ` file needs the
        identity key, in the keychain behind the passcode, and the sender's public key, so it opens outside the app
        with no phrase. So does a `.forwardSecretNoPQ` file whose prekey is still unused. With the secret in the
        derivation, both also need the contact's sealed record, so the phrase. With ML-KEM it adds nothing: those
        modes already need the ML-KEM secrets in the sealed record. The gain lasts while phones below iOS 26 and
        pairings without ML-KEM remain, a real share at a deployment target of 18.6.
      - *Neither* helps against someone with the space's phrase, who gets the record and the secret with it, or with
        item 29's copies.
      - *Cost:* the secret, the pairing-exchange change and the version bump are paid once for both. Key binding
        then adds one input to the derivation. Routing is the larger part, through the group change above.
      - ~~*Recommended, not decided:*~~ *Decided 2026-11-03:* both. `senderProof` (`Contact+Manager.swift`, step 5.5), which today
        authenticates the sender's public key, would also cover the pairing secret, so the routing field is checked
        no less strictly than today.
    - **The remainder, decided 2026-11-03 by the owner** (`decisions.md`, 2026-11-03). ~~Not built.~~ *Built in
      2.0.1 (merged into `develop` 2026-11-10).* The work is tracked as `bugs.md` Bug 196 (194 when this was
      written), with what was built, the tests and what is still open.
      - *New pairings derive the secret at pairing,* from what the exchange already shares: the identity ECDH, both
        pairing nonces and the ML-KEM secrets where present, under a label of its own. It is the same input the
        verification words come from, so the words authenticate it, and it covers the first message after pairing,
        when the travel-companion case strikes. This replaces "a random secret, exchanged at pairing": a field sent
        over Multipeer isn't covered by the words, and it would need a new exchange message.
      - *Existing pairings swap it in bundles.* A new optional field in `RecipientPayload`, next to `prekeyBatch`,
        carries a key, its type and a confirmation. Each side sends a random half and the secret is made from both,
        so two phones sending at once can't conflict. The confirmation tells each side the other holds both halves.
        Until it arrives, the identity fingerprint stays accepted for that pairing; after it, it is refused, as the
        body-digest guard refuses a downgrade. For a classical pairing a half goes only in a one-time-prekey slot, so
        a captured long-term file can't give it away. Not in `SealedPayload` and not as a signed attribute: the
        sealed payload is shared by every member of a group file, so a half there reaches them all.
        *Not kept (2026-11-05, Bug 196's Stage 2): an existing pairing gets a secret only by exchanging keys again
        in person. Until then it stays open for that pairing, as the spec's "gap" says.*
      - *Each slot carries its routing label,* HMAC(pairing secret, the file's nonce), readable before decryption.
        The outer `senderFingerprint` goes, and so does trial decryption: the receiver computes one HMAC per contact
        in the open space and matches the labels. Every file is affected, since a one-to-one file is a group of one
        (`Contact+Manager.swift:1269`). A member holds only their own pairing's secret, so the other slots' labels
        look random to them. The sender proof moves into each slot's `RecipientPayload` and covers its label.
      - *A card needs nothing new.* Its bootstrap slots are labelled HMAC(card agreement key, nonce): a card key is
        new for every card, and only a holder of the card file can compute it, as with today's card fingerprint.
        Once both sides hold `ss1` and `ss2`, the secret is derived from them as at a pairing, and the labels
        switch with the confirmation above. Key binding adds nothing during the bootstrap, since cards need iOS 26.
        *Deferred 2026-11-04 (Bug 196).* **Decided 2026-12-03 by the owner: a stated limit for 2.1.0.** A holder of
        the card file who captures files can recognise that conversation, as in 2.0.0; it shows nothing about spaces
        or depth. Revisited when the card format next changes.
      - *It ships in a release before 2.1.0,* as a stage of its own (§7.2, stage P). A pairing switches only once
        both phones run the new build, so shipped with spaces it would protect no pairing on the day they appear.
        It doesn't depend on the passphrase, and it keeps two large changes in separate releases (2026-10-19).
      - ~~*What stays open:* a pairing with a contact still on an older build keeps the identity fingerprint, and this
        item stays open for it until they upgrade; item 29's copies share one pairing.~~ *Corrected 2026-11-27:* 2.0.1
        shipped without the in-band upgrade (Bug 196, 2026-11-05), so **every pairing made before 2.0.1** keeps the
        identity fingerprint until the two re-pair in person, whether or not both have upgraded; item 29's copies were
        dropped (2026-11-15). The harm needs one person paired at two depths before 2.0.1, whose pairings the migration
        puts in two spaces: both match that person's files. A pairing made under 2.0.1 or later, a coerced one
        included, has a routing key. **Decided 2026-11-27 by the owner: a stated limit, with a re-pair note**
        (`decisions.md`, 2026-11-27). Every pairing made before 2.0.1 shows the same note, "pair in person again to
        upgrade", in every space and on every install that has such a pairing, so it says nothing about spaces; it
        goes when the pairing is replaced. Step 16's guidance says why. Stage 4, with the contact record.
        *2026-11-28, by the owner:* the same limit and note cover spec §2.2's old-sender gap: on a classical pairing
        made before 2.0.1, a `.longTermNoPQ` file needs only the identity key and the sender's public key, so a
        captured one opens with the passcode and no phrase.
31. *(2026-12-08: what the new store fixes reaches an install only when it picks a passphrase.)* **v2.0.1 audit findings this design carries over** (added 2026-11-12, from the three audits of 2026-11-10:
    `Docs/Audit/V2.0.1AuditIndex2026-11-10.md`; the bugs are in `bugs.md`, filed on `v2.1.0/v2.0.1-audit-docs`).
    ~~Each is open, needs a decision, and each would ship in 2.1.0 unless the plan takes it in.~~ *Each is now fixed
    or decided (below).* **2026-11-15:** Bugs 227,
    222, 223 and 211 were fixed in 2.0.2 (`d67932ea`, #183), and the design keeps those fixes: the phrase grace is
    measured on the same `ContinuousClock`, the cover goes up on every install, and with the lock off Settings shows
    nothing of a phrase. The owner decided the other two the same day (below).
    - **Bug 227, the grace period runs on the wall clock** (Critical, conditional). Item 27's 5-minute grace counts
      time in the background and names no clock, so as written it inherits the bug: whoever sets the clock back
      returns to the space last open with no phrase. Proposed: measure on a clock the user can't set that counts
      sleep, and treat a negative or unreadable interval as expired. Stage 0, with the key cache (C2).
    - **Bug 222, the app-switcher cover appears only with Secure Mode active** (High). §2.2 assumed it covers every
      snapshot. Proposed: the cover on every resign, on every install, whether or not a lock is set. Stage 6.
    - **Bug 234, the backup-export record is per depth number** (Low). `backup-export-meta.dat` is not in stage 5's
      list. Proposed: a record sealed in the space's table, so no per-depth file remains. Stage 5. **Decided
      2026-11-15:** as proposed; 2.0.x is left as it is.
    - **Bug 214, no default data-protection entitlement** (Low). The new store file and its `-wal` need the class as
      well. Proposed: the entitlement with `NSFileProtectionComplete`, and a check of the new files' class on a device
      with no real data. Stage 0, with the store layer. **Decided 2026-11-15:** as proposed, in stage 0. Decision 26
      closes the store as the app goes to the background, so no write runs after the files lock; the device check
      confirms it. *Since shipped, before 2.1.0:* the app and the share extension carry
      `com.apple.developer.default-data-protection = NSFileProtectionComplete` (`Occulta.entitlements`;
      `SECURITY_CHECKLIST.md`, the 2.0.5 signed-build check), so stage 0 needs only the device check of the new
      store's files.
    - **Bug 211, the layer file of releases up to 1.10.3 stays in the App Group** (Critical on devices upgraded with
      Secure Mode active). The migration doesn't touch it. Proposed: fixed before 2.1.0; failing that, the migration
      deletes the `blobs` directory. Stage 6 at the latest.
    - **Bug 223, "Learn more" on a lowered lock asks for a current passcode** (Medium). The PIN setup flow goes in
      stage 6, but the check stays: with the lock off (7a), nothing in Settings may show that a phrase exists.
      Stage 6, as a test.
    - **Closed by the design once 2.1.0 ships, each still open in 2.0.x:** Bugs 206, 210, 212, 220, 221, 224, 225,
      226, 228, 229, 230, 231, 232, 233 and 235. *(Bugs 220 and 221 were fixed in 2.0.2, `d67932ea`, #183.)* Erase (212, 235) is new code and needs its own fresh-install test.
      Images taken before the migration keep the old store's history log and residue until that store is deleted,
      and stale blocks after it (item 26's remainder). *2026-11-28 (opt-in, nobody moves until they act):* "once 2.1.0
      ships" becomes "once an install opts in"; until then it keeps today's store with these bugs, as today.
    - **Bugs 198 and 199** (key exchange) are outside this plan but reach Bug 196: its routing key is derived from
      the words' input, so a man in the middle who forces matching words holds it, and an ML-KEM strip leaves the
      classical pairing where key binding matters most. *Fixed in 2.0.5 (`decisions.md`, "The in-person key exchange
      commits to its nonces", 2026-11-20):* the words and the routing key are derived over a committed exchange, and a
      re-exchange can't replace a hybrid pairing with a classical one.
      - **Open, needs a decision (raised 2026-11-29): pairings made on 2.0.1 to 2.0.4.** Their routing keys came
        from the exchange before the commitment, so a man in the middle of such a pairing may hold one. The fix
        protects new exchanges only, and existing pairings are untouched (`decisions.md`, 2026-11-20). With the
        key, that party can pick out the pair's files by their routing labels, the linkage item 30's routing exists
        to remove. Item 30 already gives pairings made before 2.0.1 a re-pair note in every space (2026-11-27). The
        question is whether these pairings get the same note, which re-pairing over the committed exchange would
        clear. Either answer is the same at every depth and on every install, so the note names no space.
        **Decided 2026-12-03 by the owner: the same note,** "pair in person again to upgrade", in every space on every
        install that has such a pairing, gone when the pairing is replaced. It shows only that the pairing dates from a
        window of a few weeks. Stage 4 finds these pairings by a marker from 2.0.5's derivation if one is stored, or by
        the pairing date; to be checked when stage 4 starts.

---

## Related tracked items

[`bugs.md`](../Features/Secure%20Mode/bugs.md) and the register stay canonical. These are the items this plan
depends on or changes.

| Item | Summary | Status | Here |
|---|---|---|---|
| Bugs 211, 214, 222, 223, 227, 234 | v2.0.1 audit findings the design carries over | Filed 2026-11-12 on `v2.1.0/v2.0.1-audit-docs`. 211, 222, 223 and 227 fixed in 2.0.2; 214's entitlement shipped before 2.1.0, its device check left; 234 open in 2.0.x, a space row in stage 5 | §8, 31 |
| Bug 196 | A file names its sender by identity key alone, so two pairings with one person can't be told apart | Fixed in 2.0.1 for new pairings; existing pairings and cards open, as the entry says | §8, 30; stage P, shipped in 2.0.1 |
| Bug 37 | Re-enable PIN fails silently at a lowered gate with an unknown PIN | Closed (fixed) | §1.3: the fix has no phrase equivalent yet |
| Bug 62 | `pinCollision` PIN oracle | Open | Gone with the old store, at 4b's unlock after an install opts in (§1.2, §3.2) |
| Bug 92 | Exported backup opens with the backup key alone; opt-in export passphrase unbuilt | Open, re-scoped 2026-09-24 | §6: shares the keyboard |
| Bug 109 | Per-depth keys leave an authentication-failure tell | Closed moot, 2026-09-10; spec §2 (2026-10-15) argues an all-or-nothing row isn't this tell | §4, §5 |
| Bug 119 | Vault key is device-level; one key opens every depth | Open | The whole plan |
| Bug 120 | Write frequency across images shows the real depth | Open in the register; recorded 2026-10-29 as a stated limit under independent spaces: a duress space protects against one image, not a series | §5 |
| Bug 123 | Small sealed fields share one AAD | Closed, subsumed into 119 | Stage 3 (step 5, §1.6) |
| Bug 138 | A migration destroyed the only copy before saving the replacement | Fixed 2026-09-26 | §1.2: the old store survives until 4b's first cold-launch unlock that opens a space with content |
| Bug 139 | Keys from an interrupted rotation never deleted | Fixed 2026-09-26 (wipe) | The reseal's rule: interruption leaves nothing |
| Bug 141 | Depth-blind owner queue and watch rows | Fixed 2026-09-27; sealing per depth open | Stage 5 |
| Bug 148 | A file opened from outside shows before the PIN screen | Fixed 2026-09-28 | A file arriving behind the lock must still wait, and with phrases it also has no key to open with |
| Bug 162 | A trustee's piece count shows how many depths have a backup | On-screen count and manifest size fixed (PR #114); decided 2026-11-15: a trustee keeps all of one owner's pieces in that contact's padded custody record, and a holder of the trustee's phrase can still count the signed pieces and their dates (a stated limit) | Stage 5 |
| Bug 168 | A downgrade migrates the store back and drops what the older schema lacks | Accepted 2026-10-16 for the prekey records; for the passphrase migration, a new store file with no way back, and a downgrade after migration not supported (decision 18, 2026-10-29) | §1.2, stage 0 |
| Bug 170 | Deleting the app leaves its keychain items, including prekey tags that name contacts | Keys stay in the keychain by decision 15 (2026-10-19); the share key's erase fix built and merged (PR #118, 2026-10-19); decided 2026-11-15: legacy prekeys deleted in stage 4, the custody key derived from the space key in stage 5 | §6, decision 15 |
| Bug 190 | SwiftData's persistent history logs every write with a time; `Z_OPT` marks rows updated in place | Filed 2026-10-31. For the new store, decided 2026-11-01: plain SQLite, so none of it applies there. Decided 2026-11-15: no SwiftData after migration, so it closes for 2.1.0; no stopgap for today's app | §8, 23 |
| Register C1 | Decryption failure not representable | Open, P1 | Stage 0 |
| Register C2 | Local DB key re-derived per operation; no cache | Open, P1. One Enclave ECDH measured at about 4.6 ms on an iPhone 15 Pro (2026-11-01); the cache's rules decided 2026-11-01 | Stage 0; §8, 27 |
| Register C3 | No key-manager seam; no "data survives" reseal test | Open, P1, as recorded. The seam now exists (`Manager.Ambient`, `TestKeyManager`); the test doesn't. Its plan for this migration is §3.3 (2026-11-03) | Stage 0, then stages 3–6 |
| Register §G | No `VersionedSchema` | Open | Stage 0 |
