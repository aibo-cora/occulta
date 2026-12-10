# Accounts refactor plan (2.1.0)

**Status:** Proposed 2026-12-10, not built. The build plan for the design decided 2026-12-08 to 2026-12-10
(`PASSPHRASE_ROLLOUT.md` summary and §3.4; `Docs/General/decisions.md`; spec `PASSPHRASE_LAYER_KEYS.md` §1.1). It
replaces the stage table of rollout §7.2 and the test plan of §3.3, both written for the opt-in migration, which are
kept there as the record. Effort figures are guesses until stage 0's measurements are in.

## Notation

- **Today's store:** the SwiftData store every install has now, its fields sealed under the device-bound local DB key.
- **The new store:** rollout §1.5's plain SQLite file, with no SwiftData (item 23): one table of fixed-size rows for
  every small record, with noise rows and a manifest row per account; the vault's own table; and a table for
  install-wide state. Records are encoded by the app's own codecs (stage 2) and sealed before they reach SQLite.
- **Account:** a space in the new store, with its own contacts, groups, vault, drafts and records, sealed under its
  `spaceKey`.
- **`spaceKey`:** the key `deriveSpaceKey(for: Credential)` derives from an account's PIN, passphrase or no lock
  (spec §1.1).
- **`r_U`:** the 32 random bytes kept in the Keychain for the device-unlock tier, mixed into every `spaceKey`.
- **Layer:** a depth of today's Secure Mode. Depth 0 is the real layer; a decoy is a depth ≥ 1.
- **Move:** copying one layer's own records from today's store into an account, verifying them, then shredding them
  in today's store.
- **Link:** a small record in today's store, sealed under a moved decoy's `spaceKey`, naming the depth whose shared
  contacts that decoy still shows (rollout §3.4).
- **Conversion:** the move of the real layer, which empties today's store completely.

## 1. Principles

1. **One authoritative copy at every moment.** A record is in today's store or in an account, never "half in
   both". Until a move is verified, today's store is authoritative; after it is verified and shredded, the account
   is.
2. **Verify before shred.** Nothing in today's store is shredded until every moved record has been read back from the
   new store under the derived key and compared field by field with its source. A mismatch stops the move, shreds
   nothing, and leaves today's store as it was.
3. **Every step is idempotent and resumable.** A crash at any point leaves a state the next unlock either finishes or
   discards, never a state that loses a record.
4. **Reads fail loudly** (register C1). A field that won't open under today's key stops the move before anything is
   written.
5. **Nothing moves until a lock is set or changed** (decided 2026-12-10). Stages 0 to 4 ship code that is inert for
   data: an install built from them behaves as today apart from the lock screen.
6. **The app writes nothing that marks a layer or an account** outside sealed records (rollout §1.5, item 28).
7. **No test runs on a phone that holds real data.** Device runs use the spare phone (decision 6) or the Simulator.

## 2. What moves

Today's SwiftData models (the source; SwiftData stays only in today's store) and the plain-SQLite record each one
becomes:

| Today | In the new store | Notes |
|---|---|---|
| `Contact.Profile` with `PhoneNumber`, `EmailAddress`, `PostalAddress`, `URLAddress`, `Key` | One contact record per contact, overflow rows for long text (item 29), photo re-encoded at about 360 px (§1.5) | Prekey blobs and pair keys stay inside the record (D9, Bug 196). The random 16-byte ID replaces `identifier` (item 20) |
| `Group` | A group record in the account it was created in | Requirement 5's "row per depth" is replaced (rollout §4, 2026-12-10) |
| `Vault`, `VaultEntry` | The vault table under the account's vault key (11a) | |
| `Message.Draft` | A draft record; attachments staged under a key from `spaceKey` (§1.6) | |
| `BackupEncryptionKey`, `CustodyShard`, `PendingShardStatusUpdate`, `PendingShardDistribute`, `PendingShamirSecretRestore`, `ReconstructShard`, `PotentiallyLostShard`, `GlobalShardConfig` | Small records in the account (rollout stage 5 of §7.2: one padded custody record per owner, Bug 162) | Custody key from `spaceKey` (Bug 170) |
| `Identity.Profile` | Install-wide state table | The identity key stays in the Keychain (15b) |
| `AppLayerConfig` | Stays in today's store while any layer is there; the verifiers go with the layers they belong to | Install-wide lock state (lock on or off, wrong-try counter) moves to the install-wide state table |
| `Item` | Not moved | Template leftover; confirm it is unused before stage 3 |

Which records a layer owns: at depth 0, everything created there (`originDepth` unset); at a decoy d, records with
`originDepth = d`. Shared contacts a decoy shows belong to the real layer and move only at the conversion.

## 3. The move protocol

Every move, from a one-layer install's single move to each step of a conversion, runs the same steps. The credential
has just been typed, so `spaceKey` is available.

| Step | What happens | If it fails or the app dies here |
|---|---|---|
| M1 | Derive `spaceKey`; read the layer's own records from today's store and decode every field; compute a **source digest** (SHA-256 over each record's canonical plaintext, in ID order) | Nothing written. The new lock doesn't take effect; the old credential still opens the layer. The user is told the change didn't happen |
| M2 | In one SQLite transaction: write every record's rows, the account's manifest row (sealed, state `pending`, holding the source digest), and the batch's noise rows, shuffled (item 23); commit; checkpoint | SQLite rolls back: same as M1 |
| M3 | Reopen the new store, open every row the manifest lists under `spaceKey`, decode, recompute the digest, compare with the source digest and record by record with the M1 decode | Mismatch: delete the batch's rows by ID (they hold only sealed data under a key nobody else has), shred nothing in today's store, report failure. A crash leaves the `pending` account: see "Resolving `pending`" |
| M4 | In one SwiftData save on today's store: shred the layer's records (overwrite then delete, `secure_delete`), replace its verifiers with filler, and, for a decoy, write its link; checkpoint and truncate the WAL | The save is atomic: either all of it happened or none. A crash before it: `pending`, source still present |
| M5 | Mark the manifest `complete` in one transaction | A crash: `pending`, source gone |

**Resolving `pending`.** At every unlock that derives a key with a `pending` manifest:
- **Source still in today's store and its digest equals the manifest's:** run M3 and M4 again, then M5. The move
  finishes.
- **Source still there but its digest differs** (the layer was used with its old credential after M2): today's store
  is authoritative. Discard the pending batch and run the move again from M1 with the current source.
- **Source gone:** M4 happened. Run M3 against the account alone (every listed row opens and decodes), then M5.

An unlock with the layer's old credential while a `pending` account exists opens today's store as usual. The source
is authoritative until M4, so nothing written there is lost: the digest check discards the stale copy.

**The conversion** (depth 0) runs one move per layer, in order: each decoy whose PIN the real user types, then the
real layer. Layers the user drops, and those a coercer created, are shredded with the final save, which also clears
`coercerBaseDepth` and every remaining verifier and stamp, so today's store holds nothing. A sealed `conversion` record
in today's store, under the device key, lists the layers still to do; an unlock at depth 0 with it present resumes.
Until the final save the install is in a transient partial state, which the end state never is.

**Erase this data** at a decoy still in today's store runs the move with an empty record set: M2 writes only a
manifest, M4 shreds the decoy's own records and verifiers. At a moved decoy it erases the account and shreds the link.

## 4. Stages

Each stage lands on `release/v2.1.0` with its tests green on the Simulator, and with the Enclave-gated tests run on a
host with an Enclave (CLAUDE.md, "Secure Enclave and the test suite"). Stages 0 to 4 are inert for data.

### Stage 0. Groundwork (1.5–2 weeks)
- **Builds:** the new store's SQLite layer (`secure_delete`, checkpoint after every shred, closed in the background so
  its `-wal` goes, item 26); the write-order test (item 23); the key cache in memory only (item 27); the measuring app
  at the decided row size; PBKDF2 and Enclave timing on the spare phone; the fixture of §5.1. From rollout §7.2's
  stage 0, which this plan's first draft left out:
  - the install-wide state table in the new store, so nothing install-wide stays in SwiftData (item 23);
  - reads that fail loudly in today's store, so a field that won't open is an error and never an empty value
    (register C1; principle 4 and M1 depend on it);
  - a `VersionedSchema` baseline for today's store (register §G), so later changes to it are versioned migrations;
  - the data-protection check (Bug 214): the entitlement already ships (`NSFileProtectionComplete`), so what is
    left is a check on the spare phone that the new store file and its `-wal` carry the class.
- **Exit:** the store layer's tests pass; the measurements set the PBKDF2 count and the row size; the file-protection
  check passes on the spare phone.
- **Tests added by these items:** a field that fails to open under today's key surfaces as an error at every read
  site the move uses; today's store opens under the baseline schema with every frozen store file of §5.1 unchanged.

### Stage 0b. Phrase entry and the setup ladder (1–1.5 weeks, alongside stage 0 or 1)
Rollout §7.2's old stage 1, which this plan's first draft left out. It touches no store and no key, so it can run
beside stages 0 and 1, and may ship earlier on Bug 92's export passphrase. The 1–1.5 weeks is §7.2's figure, set
before the 2026-11-28 redesign of the entry screen, and is not re-estimated.
- **Builds:**
  - the phrase entry screen of rollout §2.2: in-app keys with letters no word continues with dimmed, the prefix
    and word count in the pane's header, the word list once 16 or fewer words share the prefix, seven word slots
    shown as dots, ↑ Up and Undo word, haptics, VoiceOver, and the rule that keeps the words out of screenshots and
    screen recordings;
  - the generator of §2.3: 7 words, rejection sampling in place of `% 7776`, the 4 hyphenated words skipped, as a
    function separate from `generate(sharedKey:)`, which stays byte-identical;
  - the setup ladder of §2.5: see the phrase, fill 2 gaps from 4 words, put the shuffled words in order, type it
    unaided, each step passed before the next, and the "hear it" button.
- **Used by:** stage 4's lock screen (the keyboard side of the switch), stage 5 (a passphrase chosen at lock on or
  change, which needs the generate, show, ladder, write flow) and stage 7 ("Add another space").
- **Exit:** the screens run on fixed phrases with no store behind them.
- **Tests:** no key is enabled that no word continues; nothing commits on its own, so typing past a word's unique
  prefix cannot spill into the next word; the colours and screens do not depend on the word or the phrase; the
  generator's output is uniform over the list (sampled), has no hyphenated word and has 7 words;
  `generate(sharedKey:)` still matches its recorded vectors.

### Stage 1. Credentials and keys (1–1.5 weeks)
- **Builds:** `Credential`, `deriveSpaceKey(for:)` with its type tag, PBKDF2 count and the Enclave-bound term with
  `r_U` (spec §1.1); the refusal check (common PINs, the random set from `k_refuse`, a key derived from `r_U`, and the
  collision check); the backup exclusion of the new store, its `-wal` and the Enclave blob.
- **Tests:** one vector per credential type with a software Enclave stand-in; tags separate types; timing of the three
  refusal checks alike; no Keychain item created; the blob holds `Q` (the Enclave key's public key) in the clear on an
  iPhone, checked once on the spare phone.

### Stage 2. Records and the account format (2–3 weeks)
- **Builds:** the record codecs for every row of §2, overflow rows, the row binding (§1.6), the manifest row with its
  state and digest, noise rows, the link record, the vault table. No app code reads them yet.
- **Tests:** round trip of every record type at its maximal size (item 29); a record never opens under another key or
  in another row; noise opens under no key; the manifest's digest is stable across encode and decode.

### Stage 3. The account data layer (4–7 weeks)
- **Builds:** one repository interface for everything the app reads and writes about contacts, groups, vault, drafts
  and custody, with three backends: today's store at a depth (today's behaviour), an account in the new store, and a
  moved decoy's merged view (its account plus today's store filtered at the link's depth). The ~175 sealing sites and
  the depth-filter sweep (rollout §4, re-read for accounts) go through it. Managers take identifiers (house rule).
- **Ships with:** the today's-store backend only. Behaviour is unchanged.
- **Tests:** snapshot tests of every list, picker, search and count at every depth of the fixture, before and after
  the refactor, equal; the depth filters agree with the fixture's literal lists; no call site lists every row.

### Stage 4. First launch and the lock screen (2–3 weeks)
- **Builds:** the empty new store at first launch, with noise; the lock screen that derives a key against the new
  store's manifests and checks today's verifiers, in the same time, with one wrong-try counter; the PIN pad and
  keyboard switch; lock off and lock on as decided (L, rollout §3.4).
- **Ships with:** no account ever created. Every install now has both stores; unlocks take about 1 s longer.
- **Tests:** today's store byte for byte unchanged after first launch and after any number of unlocks, on every
  starting state; the new store's file is the same shape on every install; timing alike for a right PIN, a wrong PIN,
  a phrase and a refused setup PIN; one counter across both checks; lockout survives a relaunch (anti-rollback, as
  `LockoutAntiRollbackTests`).

### Stage 5. Moves (3–4 weeks)
- **Builds:** the move protocol of §3 for a one-layer install and for a decoy (with its link and the merged view);
  "Erase this data" at a decoy; lock off and lock on moving the layer when a lock is set or changed; the photo drawn
  at 360 px in a merged view.
- **Tests:** §5.2 to §5.6.

### Stage 6. The conversion (2–3 weeks)
- **Builds:** the conversion from depth 0: decoys moved by their typed PINs or dropped, coercer-created layers
  dropped, the `conversion` record and its resume, today's store emptied in the final save.
- **Tests:** §5.3's conversion rows, §5.4 at every step of a three-decoy conversion, and the residue test: after the
  final save, today's store opened with the device key holds no record, verifier, stamp or `coercerBaseDepth`.

### Stage 7. Accounts in the app (2–3 weeks)
- **Builds:** "Add another space" in place of "Activate Secure Mode"; Settings' lock controls with the PIN-strength
  line (rollout summary, 2026-12-09); the refusal screen for files from another account (item 24, with its check
  against the long-term slot's derivation); a fresh install's path on the new store only.
- **Tests:** string tests that no screen names coercion, duress or accounts; screens identical at every account and on
  a one-layer install (`OSTraceTests`-style); a fresh install never creates today's store.

### Stage 8. Copy and release (1 week, plus a phased release)
- Step 11 and step 16 copy through counsel; TestFlight with seeded data (§5.9); a 7-day phased release.

**Total: about 18–27 weeks, a guess, with stage 0b alongside stage 0 or 1; about 19–29 if it runs after them.**

## 5. Tests that confirm no data loss

### 5.1 The fixture
Bug 171's frozen fixture (`LegacyStore` in `OccultaTests/SecureMode/KeyResealFixtures.swift`), extended as rollout
§3.3 set out: several depths with data at each, contacts in every visibility class (everywhere, through depth N,
hidden at every duress depth, created at depth N, soft-deleted), vault entries per depth and unclassified, groups
spanning those classes, drafts, backup keys, custody shards, restore and queue records, every field filled, prekeys on
every contact, a photo, and the edge cases (empty strings, text past the record budget, a long vault note, a large
photo). What each depth shows is spelled out as literal lists, with a guard that today's filters agree with them. Both
key forms (below iOS 26 and iOS 26+).

Added for accounts: a `coercerBaseDepth > 0` layer; a gate lowered at a decoy; installs at 1, 3 and 31 duress depths.

**Frozen store files.** Store files written by the 2.0.x test host (one per starting state) are checked in and opened
by the 2.1.0 code, so the tests run against what production holds, not only against a store the new code built.

### 5.2 What every move test checks
1. **Nothing lost, nothing added.** The account shows exactly the records its layer owned, field by field; a moved
   decoy's merged view shows exactly what that depth showed before.
2. **References resolve.** Every group member, draft recipient and custody reference names a record in the same
   account, by its new ID.
3. **Prekeys survive.** A message sealed to a contact's prekey before the move opens after it.
4. **Nothing opens anywhere else.** No moved record opens under another key; a fresh credential is refused.
5. **Today's store** holds no trace of the moved records (overwritten, not only unlinked), its file size is unchanged,
   and every other layer opens with its PIN exactly as before.
6. **The real layer is untouched** by any move at a decoy.

### 5.3 Scenarios

| Start | Action | Beyond §5.2 |
|---|---|---|
| No lock | Lock on, PIN or passphrase | One account; the no-lock key opens nothing afterwards |
| PIN only | PIN changed; passphrase chosen | One account; the old PIN refused |
| Secure Mode, decoy d | Passphrase or new PIN set at d | d's own records in its account; shared contacts still shown through the link; d's old PIN refused; the real PIN opens depth 0 |
| Secure Mode, decoy d, gate lowered | Lock on at d | As above |
| Moved decoy | "Erase this data" | Account empty; link shredded; the shared contacts no longer shown; the real layer unchanged |
| Unmoved decoy | "Erase this data" | Empty account under d's PIN; d's own records shredded; the real layer unchanged |
| Secure Mode, 1 and 3 decoys | Conversion, every decoy PIN typed | Every layer in its account; today's store empty (residue test) |
| Secure Mode | Conversion, one decoy dropped | The dropped layer's records shredded; others as above |
| Coercer-created layer | Conversion | Its records and verifiers shredded |
| Any moved account | Lock off, then lock on | Same records after each step; the previous credential refused |

### 5.4 Faults at every step
For every scenario of §5.3, an injected failure and, separately, a process kill (a fresh process relaunched on the same
files) at M1 through M5 and inside M4's save:
- the next unlock with the new credential, or with the old one, ends in exactly one authoritative copy, with §5.2's
  checks passing after it finishes;
- the "source used after M2" case: a write through the old credential after M2, then the new credential: the pending
  batch is discarded and the move redone, with the new write present;
- disk full at M2; an Enclave failure at M1; `r_U` missing (a loud failure, nothing written, as Bug 171's tier
  secrets); a SwiftData save failure at M4;
- a conversion killed after each layer resumes at depth 0 and finishes.

### 5.5 Repeats
Running any completed move's resolution again changes nothing; three consecutive unlocks after a crash leave the same
bytes as one.

### 5.6 Scale
5,000 contacts with every field filled and 31 depths, under the decided row size (as `KeyResealScaleTests`): the move
completes, M3 compares every record, and memory stays bounded (records streamed, not all decoded at once).

### 5.7 Upgrade from 2.0.x
For each frozen store file: launch 2.1.0 code, unlock with every layer's PIN, use the app (add, edit, delete a contact,
receive a file), relaunch: today's store keeps every record and nothing moves, until a lock is set. Then every
scenario of §5.3 on that file.

### 5.8 Uniformity and traces
- Today's store's file size and the new store's shape are the same before and after every move (only contents change).
- No Keychain item is created by any move or account creation; the backup-exclusion flags hold on the new store, its
  `-wal` and the blob (`BackupExclusionTests`).
- Unlock and setup timing alike across credential types and outcomes (a statistical test over many runs).

### 5.9 In production
- **Verify before shred** (M3) is the production guard: a mismatch on a user's phone shreds nothing and says the
  change didn't happen, with the data unchanged.
- **The launch stays blocked** if today's store and an account disagree in a way §3's rules don't resolve (as Bug
  171's `LaunchBlockedTests`), rather than guessing.
- **No telemetry**, so nothing reports a failure home: the copy tells the user what happened and that their data is
  unchanged.
- **TestFlight:** the spare phone and testers' test phones seeded from the frozen store files, every scenario of §5.3
  run by hand with a checklist, before the phased release.
- **Downgrade** after a move is not supported (decision 18); the release notes say so.

## 6. Open items this plan depends on

- Whether and when today's store is retired (rollout summary): the plan keeps it, overwritten, indefinitely.
- Bug 120, what writes reveal across images: the moves are whole-layer writes within its stated limit.
- The PBKDF2 count, the unlock cost and the row size: stage 0's measurements.
