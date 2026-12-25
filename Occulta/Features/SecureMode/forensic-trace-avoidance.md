# Forensic Trace Avoidance

Documents every measure taken to prevent a forensic examiner from detecting Secure Mode activation, recovering sensitive contact data, or observing behavioural tells — even with physical device access and raw filesystem/database tools.

**Retired, 2026-09-10 — the blob and local-DB-key-rotation mechanism this document was largely
built around is gone.** `Manager.LayerStore` (the sensitive-contact blob), the staged-key rotation
`activateSecureMode`/`deactivateSecureMode` used to drive, and every re-encryption pass built on top
of it were deleted whole (Removal Stages 0-4, `plan.md`). The reason: this session's own security
analysis (`plan.md`'s Stage 0 decision, `PASSPHRASE_LAYER_KEYS.md`'s honest framing) established that
against the realistic threat model — AFU forensic extraction, code execution on an unlocked device —
an examiner derives the local-DB key and the blob key with equal ease, neither gated by biometrics.
Rotating the key and sealing a blob under a sibling key bought no confidentiality against that
attacker; it only ever protected against a weaker one (a *locked*-device extraction, which the
device's own file-protection classes — S3/S4 below — already cover independently). The **Blob File
Forensics** section and S1 below are retired in full; S5-S7, S9, and K3 are updated to describe what
actually happens now: Secure Mode is UI-only depth filtering, and the file-protection/PRAGMA/timing
measures elsewhere in this document (S2, S3, S4, and everything outside the SQLite section) are
unaffected and remain the document's real protection against raw extraction. Sections retired or
substantively changed are marked inline; original text is kept below each as a historical record,
matching this feature's own convention in `bugs.md`.

**Severity scale**
- **Critical** — directly exposes sensitive contacts or makes Secure Mode activation detectable without any key material
- **High** — activation timing derivable, sensitive data recoverable with device-level access, or coercion scenario broken
- **Medium** — detectable with specific knowledge and tooling; low operational impact
- **Low** — minor timing or metadata correlation; negligible information value

---

## Blob File Forensics — retired, 2026-09-10

**There is no blob.** `Manager.LayerStore`, the `.occbak` sensitive-contact store, and every
measure below that defended it were deleted in full (Removal Stage 2, `plan.md`) — see the notice
at the top of this document for why. Nothing in this section describes shipped code any more. Kept
below verbatim as a historical record of what the blob's own forensic-cover design looked like.

Measures that prevented the `.occbak` file from being identified as a Secure Mode artefact.

| # | Measure | Severity | Status |
|---|---------|----------|--------|
| B1 | No-op blob exists from first launch | High | Retired 2026-09-10 |
| B2 | Last-Modified timestamp normalised to app activity | High | Retired 2026-09-10 |
| B3 | Fixed 32-slot file — constant size regardless of payload | Medium | Retired 2026-09-10 |
| B4 | UUID filename + `.occbak` extension, no header | Medium | Retired 2026-09-10 |
| B5 | SE key created at first launch, not at activation | High | Retired 2026-09-10 |
| B6 | Random nonce per write | Low | Retired 2026-09-10 |
| B7 | `isExcludedFromBackup = true` | Medium | Retired 2026-09-10 |

### B1 — No-op blob from first launch
`maintainNoOpBlob()` runs in `OccultaApp.init()` on every install. A `.occbak` file is written before Secure Mode is ever configured. The file's creation timestamp predates activation by however long the app has been installed. A forensic examiner cannot use the blob's existence or creation date to infer that Secure Mode was activated, or when.

### B2 — Last-Modified timestamp normalisation
`rewriteNoOpBlob()` is called on every `ModelContext` save, debounced to 30 s, when Secure Mode is not active. The blob's Last-Modified timestamp tracks normal app activity (contact edits, vault saves) rather than spiking only at meaningful events like activation or PIN entry. Without this, a single modification timestamp would pinpoint exactly when Secure Mode ran.

### B3 — Fixed 32-slot file
The store file is always exactly `32 × (32 KB + 28)` = **1,049,472 bytes**, regardless of how many sensitive contacts exist or whether Secure Mode has ever been activated. Every slot — real payload or random padding — is sealed to exactly 32 KB of plaintext, producing an identical-sized ciphertext. The file size is constant across all states: no activation, freshly activated with 0 contacts, activated with 30 contacts. Without this, file size would vary with payload size and encode the sensitive contact count or activation state. (Prior to this format, plaintext was bucket-padded to the nearest power-of-2, which was weaker — size still revealed a tier.)

### B4 — UUID filename + `.occbak` extension, no identifying header
Vault backups use the same `.occbak` extension and are indistinguishable at the filesystem level. Vault backups start with a 4-byte "OCBK" magic; blobs do not — the vault restore path rejects blobs via `BackupError.invalidFormat`. No magic bytes, version field, layer count, or anything in the blob that labels it as Secure Mode data.

### B5 — SE key created at first launch
`writeNoOpBlob()` calls `Manager.Key().deriveSecureModeKey()` as a side effect. The Secure Mode SE key is created on first launch, not when Secure Mode is configured. Its Keychain entry's creation timestamp predates activation by the full install lifetime of the app.

### B6 — Random nonce per write; full slot regeneration
Each `push()`, `pop()`, and `rewrite()` re-seals **all 32 slots** with fresh 96-bit random nonces — real payloads and padding alike. Two consecutive blob files are cryptographically unrelated. Without full regeneration, static ciphertext in padding slots would be identifiable by diff, directly flagging which slots hold real payloads and making the permanently-excluded real slot trivially detectable after a few activation cycles.

### B7 — Excluded from backup
`isExcludedFromBackup = true` is set on every blob write. The blob does not appear in iCloud or iTunes/Finder backups. An examiner who obtains a device backup cannot find it.

---

## SQLite / Database Forensics

Measures that prevent recovery of deleted or sensitive data from the raw database file.

| # | Measure | Severity | Status |
|---|---------|----------|--------|
| S1 | DB key rotation on activation (cryptographic erasure) | Critical | Retired 2026-09-10 |
| S2 | Free pages zeroed and the WAL emptied after every purge (`StoreScrub`) | High | ✅ since 2026-12-23; before that it did nothing. ⚠️ reused pages, see S2 |
| S3 | `.completeFileProtection` on SQLite + WAL + SHM | Critical | ✅ |
| S4 | `.completeFileProtection` re-applied on every save | Medium | ✅ |
| S5 | Sensitive contacts depth-filtered at UI (accepted forensic gap); page slack covered by S2 | Medium | ✅ Design decision |
| S6 | `visibleThroughDepth` watermark erased on deactivation | Medium | ✅ Bug 12 fixed; see 2026-09-10 update |
| S7 | Vault entries stamped hidden by explicit classification, not by activation | High | ✅ Bugs 26 & 27 fixed; see 2026-09-10 update |
| S8 | Vault entry row count and empty-vault UI visible during biometric-coerced duress — accepted gap (content cryptographically protected) | Medium | ✅ Design decision |
| S9 | `globalTrusteeDepth` always non-nil; sole trustee mechanism, `GlobalShardConfig` orphaned | Medium | ✅ |

### S1 — DB key rotation on activation (cryptographic erasure) — retired, 2026-09-10

**There is no more key rotation.** `activateSecureMode`/`deactivateSecureMode` no longer touch the
local DB key at all — no staged key, no commit, no superseded-key deletion (Removal Stages 0-3,
`plan.md`). The page-slack protection this measure describes is genuinely gone, not merely
unneeded: a deleted contact's page slack, once cryptographically erased by a rotation, is no longer
re-erased by anything. What remains covering deleted-row residue is S2 (`StoreScrub`, which
zeroes freed pages at the next scrub regardless of any key) — a real but different guarantee, since it
protects at the scrub after a deletion rather than retroactively re-encrypting everything each
activation.

**Why this was removed rather than kept.** The rotation's actual protective value was already
reassessed, independently of this removal, against the realistic threat model: an AFU-capable
examiner derives the local DB key from an unlocked device with no biometric gate, identically before
and after any rotation — there was never a key the rotation put out of that attacker's reach. See
the notice at the top of this document and `plan.md`'s Stage 0 entry for the full reasoning. Kept
below verbatim as a historical record of what the measure did while it existed.

**Original text (historical):** The local DB key is `ECDH(ourSEKey_localDB, G)` — device-bound and
accessible when the device is unlocked. In duress mode the device is unlocked, so the current DB key
is derivable. Without rotation, an examiner who extracts the raw SQLite file could use the current
DB key to decrypt page-slack still containing deleted sensitive contacts. After rotation, deleted
pages are encrypted under the old key, which is deleted after commit — the current DB key decrypts
nothing from those pages. This is the core reason the DB key rotates on activation.

### S2 — Free pages zeroed after every purge

**Corrected, 2026-12-23 (Bugs 210 and 229).** This entry said `PRAGMA secure_delete = ON`, set on a helper connection at
init, was stored in the database header and applied to SwiftData's connection. It isn't: the setting belongs to a
connection. SwiftData's own runs with FAST (measured on its live connection, iOS 26.2 Simulator and macOS; not on an
iPhone), which leaves freed pages as they were. Until this fix, deleted rows and old copies of records stayed in the
file until something reused their pages, used prekeys among them.

**What it does now.** `StoreScrub.run(at:)` replaces the pragma and every checkpoint: launch, every unlock, every
`checkpointStore()` and the end of each key reseal. From a connection of its own it fills the free pages with zeros in
one transaction, frees them again and empties the WAL. It only rewrites the free list as far as the last page that holds
anything. The file keeps its size and its schema cookie, so one image doesn't show that it ran. Tests:
`StoreScrubTests`, on the app's schema.

**What it doesn't cover:**
- **Pages reused before a scrub.** A live row's last page can keep old bytes past the row's end, less than a page each:
  about 300 to 900 bytes were left in tests. They are fragments of sealed values, but a short one can be whole. A scrub
  after each save stops new ones, except where one save frees and reuses a page. Those already in a store stay until
  their row moves. **Open, needs a decision:** rewriting every live row once.
- **Between an edit and the next scrub.** A save that doesn't call `checkpointStore()`, such as a plain contact edit,
  leaves its old copy until the next purge, unlock or launch.
- **A read open elsewhere.** The WAL then keeps the old pages until the next scrub. `run` returns false; callers don't check.
- **The file's size.** Core Data shrinks a file that is mostly free by itself, at a later save (measured: 10 MB to
  0.4 MB). The scrub neither causes nor prevents that.

### S3 — `.completeFileProtection` on all SQLite files
The main `.sqlite`, `-wal`, and `-shm` files are stamped with `FileProtectionType.complete` at init. Files with this class are encrypted by the OS when the device is locked — inaccessible even to jailbreak-level reads. Without this, extracting the SQLite file while the device is locked is possible on a jailbroken device.

### S4 — File protection re-applied on every save
SwiftData can recreate `-wal` and `-shm` sidecar files after WAL merges, schema migrations, and conflict resolution. Newly created sidecar files receive iOS default protection (`completeUnlessOpen`), not `complete`. `OccultaApp` listens to `NSManagedObjectContext.didSaveObjectIDsNotification` and re-stamps all three files on every save so no sidecar can sit with weaker protection.

### S5 — Sensitive contacts remain in DB; UI-only depth filtering

**Updated, 2026-09-10.** Sensitive contacts were never hard-deleted from the SQLite store (that was
Bug 13's own finding, closed as a design decision below this entry). What changed is *why* they
remain readable: there is no more re-encryption pass at all — `activateSecureMode`/
`deactivateSecureMode` do not touch `Contact.Profile` fields (Removal Stages 0-3, `plan.md`). A
contact's `visibleThroughDepth` is set once, by the same explicit classification action
(`ContactManager.setVisibility`/`saveClassification`) whether or not Secure Mode has ever been
activated, and stays exactly as written until the user changes it again. The UI enforces visibility
the same way it always did: at depth 0 (normal PIN) a contact classified sensitive is shown; beyond
its ceiling, it is hidden by the contact list filter.

**Residual forensic gap, unchanged in shape:** a raw SQLite examination during a duress exposure can
find these rows and decrypt them using the canonical key (derivable on an unlocked device, no
biometric gate). This was already an **explicitly accepted trade-off** before this removal — the
removal did not create this gap, it removed a rotation step that this session's own security analysis
established was not meaningfully closing it either (see the notice at the top of this document).

**Design B is not a future upgrade path any more — the machinery it would have required is gone.**
The alternative design this entry used to describe (sensitive contacts as unreadable DB shells, the
blob as sole readable copy, contacts loaded into memory on unlock and wiped on lock) depended entirely
on `Manager.LayerStore` and the staged-key rotation, both deleted. Building it again would mean
re-building the blob mechanism from nothing, against the same security analysis that concluded it
wasn't buying real protection against the realistic threat model. Bug 108, which found Design B's own
missing fifth step (no mechanism to persist a mid-session edit), is closed as moot for the same
reason — nothing is asking that question any more.

Page-slack protection from any deleted row is handled by S2 (`StoreScrub` — freed
pages zeroed at the next scrub) alone now; S1's rotation-based re-erasure is retired, see above.

### S6 — `visibleThroughDepth` always non-nil

**Updated, 2026-09-10.** The migration and creation-time invariant this entry describes are
unaffected by the removal — `visibleThroughDepth` is still always non-nil from creation onward
(`Int.max` for safe contacts, the real depth otherwise), and `DatabaseMigration.
migrateSafeContactVisibilityBackfill` still backfills any legacy nil rows on every launch. What no
longer applies is the *deactivation* half of this entry's history: there is no more "deactivation
re-seals safe contacts to `Int.max` under the staged key" step, because deactivation does not touch
`Contact.Profile` at all now. The invariant this entry protects (no contact is ever observably nil in
steady state) is maintained entirely by the creation-time stamp and the launch migration — it no
longer has a second enforcement point at deactivation, because there is nothing left for deactivation
to re-seal or accidentally regress.

Vault entries: see S7 below, substantially rewritten — the "deactivation always preserves the real
value" claim this paragraph used to make about them no longer holds the way it used to.

### S7 — Vault entry visibility: creation-time stamp only, no lifecycle reset

**Rewritten, 2026-09-10 — this entry used to describe activation/deactivation actively managing every
vault entry's visibility on every cycle. That no longer happens, and the difference is not purely
cosmetic — see the note at the end.**

`VaultEntry.visibleThroughDepth` is stamped exactly once, at creation, with `currentDepth`
(`Vault+Manager.swift:253`, `Vault+Manager+Backup.swift:280`), and compared by **exact match**
(`value == depth`, not a ceiling — `Vault+Model.swift:267`'s own doc comment explains why: a ceiling
would let an entry created at a duress depth leak upward into every shallower depth, including the
real depth-0 vault). Nothing else writes this field any more. The three historical cases this entry
used to describe activation handling (Bugs 26 and 27, both about what happens to a nil or unreadable
stamp) are moot as *activation-time* concerns — activation runs no loop over vault entries at all —
but their underlying fail-safe answer is unchanged at the one remaining read site:
`Manager.Security.isEntryVisible` passes `whenUnclassified: false`, so a nil or undecryptable stamp
still resolves to hidden while restricted, regardless of how it got that way.

**What actually changed, and why it matters:** activation's old bulk re-stamp and deactivation's old
bulk reset (`entry.visibleThroughDepth = nil` on every deactivation) together guaranteed that a stale
depth stamp from one duress session could never survive into a later, unrelated one — depth *numbers*
are reused across duress sessions (a fresh activation always walks back up through 1, 2, 3... the same
way), so without a reset, an entry created during one duress session can resurface in a later,
unrelated session that happens to reach the same depth number. Filed as **`bugs.md` Bug 110** — low
severity (it resurfaces content at the same restriction level it was already exposed to, not a leak
into a safer view; S7's core exact-match protection against upward leakage into the real vault is
unaffected), open, not fixed in this removal effort.

### S8 — Vault entry row count and empty-vault UI: accepted gap
`VaultEntry.id` (UUID) and `createdAt` (Date) are plaintext SwiftData columns. A raw SQLite dump without any key material reveals how many vault entries exist and when they were created. This count is not depth-gated — it is the same whether read at depth 0 or depth N.

**UI mismatch tell.** A coercer who can also force biometric unlock (Face ID) sees the vault UI show 0 entries ("No entries yet") while the raw database contains N rows. That mismatch is a direct tell, structurally identical to the S5 contact-row gap.

**Why this is less severe than S5.** Vault entry *content* (`encryptedLabel`, `encryptedContent`, `encryptedEntryKey`) is sealed under a dedicated SE key that requires a fresh biometric evaluation — entirely independent of the local DB key (which no longer rotates at all — see S1). A duress examiner who only holds the duress PIN cannot unlock the vault at all; they see "Vault Locked" with no UI evidence of hidden entries. The mismatch only materialises under the conjunction of duress PIN *and* forced biometric auth — a more demanding attack than PIN-only coercion.

**`visibleThroughDepth` at depth 0.** `addEntry` stamps every new entry with `visibleThroughDepth = encrypt(currentDepth)` even before Secure Mode is configured, so a non-nil value is not itself a Secure Mode tell. However, decrypting the field (canonical DB key, device unlocked) and finding `0` reveals the entry is hidden at all duress depths — confirming that the entry was deliberately excluded from the duress view.

**No mitigation path without architectural change.** Eliminating the row-count tell requires either (a) not persisting vault entries in SQLite — instead keeping them entirely in memory from an SE-encrypted blob, analogous to Design B for contacts — or (b) padding with decoy rows, which adds complexity without a strong attacker model. Both are deferred. The biometric gate on vault content means the current gap exposes only metadata (count, timestamps), not secrets, without biometric coercion.

### S9 — `globalTrusteeDepth`: always non-nil, sole trustee mechanism

`Contact.Profile.globalTrusteeDepth` marks a contact as a suggested default trustee for
Shamir shard distribution, at a specific depth (exact-match, mirroring
`VaultEntry.visibleThroughDepth`: -1 = not a trustee, N = trustee at exactly depth N).
Designed alongside S6's fix, so it never repeats the nil-as-default mistake: the field
is stamped at contact creation (`Contact+Manager.swift`) and updated only by the explicit
trustee-designation action (`ContactManager+Classification.swift`) — a deliberate,
depth-level policy choice, not a byproduct of Secure Mode's lifecycle. **Updated,
2026-09-10:** the "preserved through activation/deactivation re-keying" this entry used
to describe no longer applies — activation/deactivation touch no `Contact.Profile` field
at all now (Removal Stages 0-3, `plan.md`), so this field is simply never touched by
either, the same way S6 describes for `visibleThroughDepth`. It is unaffected by the
`VaultEntry` depth-reuse gap (`bugs.md` Bug 110) for the same reason `originDepth` is:
a global-trustee designation is a deliberate per-depth-severity policy meant to apply
consistently to any future session reaching that depth, not a session-specific accident.
Backfilled for pre-existing contacts (`DatabaseMigration.migrateGlobalTrusteeDepthBackfill`)
— nil is never a valid steady state, same invariant as `visibleThroughDepth`.

**Sole mechanism at every depth, including 0.** `globalTrusteeDepth` is the only global-
trustee storage `Vault+ShardSetup.swift` and `VaultGlobalTrustees.swift` read or write,
at any depth — a decoy trustee designation made under duress can never leak into the
real suggestion list, and vice versa, because there is exactly one field per contact,
gated by exact depth match. Without this, a vault entry set up while under duress could
seed its trustee suggestions from the real global list, leaking real trustees'
identities into a duress-visible screen — the same shape of leak as the vault-entries
depth bug (see
`Docs/Bugs/v1.10.0/Vault-Entries-Created-At-A-Duress-Depth-Leak-Into-The-Real-Vault.md`).

**`GlobalShardConfig` orphaned, not deleted.** The old flat trustee list this field
replaced (`GlobalShardConfig.trusteeIDs`) is migrated once
(`DatabaseMigration.migrateGlobalShardConfigToPerContact`: stamps `globalTrusteeDepth =
encrypt(0)` for each existing trustee, deletes the row) and then never read or written
by app code again. The model stays declared in the schema for one release, since this
project has no `VersionedSchema`/migration plan and dropping a whole `@Model` type
relies on SwiftData's untested (here) automatic entity-removal inference — not worth
the risk to real user data for what is otherwise a purely cosmetic cleanup. Scheduled
for outright removal once the migration has had time to run in the wild.

### S10 — Identity challenge state: a sealed, per-depth column (Bug 180)

**Added 2026-10-25. This makes one thing worse than before, and says so.** Until now nothing about an identity
challenge was on disk: the outstanding challenge and the "Verified N minutes ago" time lived in the process, and
the temp `.occ` file is deleted when the share sheet goes. Now `Contact.Profile.challengeStateEncrypted` holds them,
so a challenge survives the app being killed (the common flow is challenge, share sheet, app evicted, open the reply).

**What is on disk.** Every row, live, hidden and soft-deleted, has the same column: `ChallengeStateCodec.capacity`
(2 128) bytes of plaintext, 2 156 sealed under the local DB key, in 33 fixed 64-byte slots, one per depth 0…32. A slot
holds, if used: the 32-byte nonce, the issue time, the verified time. The slot index is the depth, so a session
reads and writes its own depth's slot and cannot name another's (`ContactManager+ChallengeLedger.swift`, which reads
`security.currentDepth` itself). Created with the contact, filled on old rows by `migrateChallengeFields` at launch and
unlock, overwritten with the sealed empty state at deletion. Without the key every row is the same length and random
bytes, whether or not Secure Mode was ever used; what it does not hide without the key is *which rows change, and
when* (R7).

**The owner's question is not on disk.** The context note stays in memory, keyed by the challenge. After a kill a
reply still verifies and the sheet omits "You asked:", the same at every depth.

**Lifetime.** An entry is cleared when it settles, or once `|now − issuedAt|` reaches the one-hour threshold, by a
sweep over every row and every slot at launch, at each unlock and whenever the app becomes active. The sweep writes
only when something expired, and checkpoints the log so the cleared slot's predecessor leaves it. The absolute
difference is used so a clock set backwards cannot keep a record alive.

**Open, needs a decision** (none is "accepted"):

- **R1 — an at-rest record of a challenge.** With the local DB key, which an examiner on an unlocked or AFU device
  derives with no biometric (S1, S5), the column shows that a challenge to contact X was outstanding, at which depth,
  and since when. A live slot at index ≥ 1 also shows that a duress layer exists and was used in the last hour, which
  `originDepth` and `visibleThroughDepth` already allow in kind but not in time. Not hideable: the app has no
  per-depth secret by design, and cover traffic was rejected (it needs a key a coercer cannot derive, adds writes
  visible in log timing, and makes the sweep touch rows for no reason).
- **R2 — lifetime beyond the window.** A phone never opened after the hour keeps the slot until the next foreground.
- **R3 — verified-at at rest.** "Who was verified, when", for up to an hour. Droppable as a one-field change if R1 is
  judged too much; the badge would then be lost after a kill.
- **R4 — a reply drained at the wrong depth is consumed.** A reply to the owner's depth-0 challenge that is drained
  after a duress unlock is matched against an empty slot, shown as nothing, and gone; on a forward-secret slot its
  one-time prekey is spent, so the owner must challenge again. That is the price of "nothing in a duress session
  may react to the owner's state", and the same cost `.notOurs` already imposes on any reply with no entry.
- **R5 — an inbound challenge from a contact hidden at this depth still renders**, and approving it signs
  (Bug 173). Unchanged by this.
- **R6 — the note stays in memory** until it settles, expires or the process ends. Unchanged from before.
- **R7 — the column of a contact changes when its challenge does, readable without the key.** Recording, settling or
  sweeping a slot re-seals that contact's column with a fresh random nonce, so two copies of the database (or the
  write-ahead log, or the file's modification time) show *which contact's row changed*, and so that something happened
  with that contact, at about when. No key is needed, unlike R1–R3. Other writes do the same (a prekey record, a card
  field), and a group-format challenge also consumes one of that contact's one-time prekeys, which rewrites its prekey
  record; a challenge to an older contact in the long-term format does not. Proposed, not built: re-seal every
  contact's column on every ledger write and at every sweep, so a changed row singles nobody out. It costs one
  2 156-byte re-seal and save per contact (about 1 MB at 500 contacts) at every launch, unlock, foreground and
  challenge event, with the list re-rendering and the log growing, and it leaves the *timing* of writes. Open, needs a
  decision. R7 is one instance of a class that covers every sealed per-contact column: see S11.

What does not change: the share sheet leaves whatever the transport keeps (a Messages thread, an AirDrop log), outside
the app.

### S11 — Which contact's row changed, and when, is readable without the key

**Added 2026-10-25, found while writing S10 (R7). A class, not a single column, and open, needs a decision.** Nothing
here was mitigated before and nothing is mitigated now.

**Mechanism.** Every sealed per-contact column is re-sealed under a fresh random AES-GCM nonce whenever it is written,
so even a write that stores the same plaintext changes the ciphertext. SQLite then shows the change without any key:
two copies of the database differ in that contact's row, the write-ahead log holds a record for it, and the file's
modification time moves. The content stays sealed; what leaks is *that something happened with contact X, and about
when*, to an examiner with two snapshots or a log. The fixed lengths (Bug 161, the card field, S10) hide what a column
holds, not that it was written.

**What writes a contact's row, from reading the code** (a survey by searching for the assignments and reading the call
sites; not exhaustive, and not exercised):

| Column | Written by |
|---|---|
| `prekeyRecordEncrypted` | A send that takes one of the contact's one-time prekeys (`encryptBundle`, `Contact+Manager.swift`, and the group path); a receive that uses one of ours or accepts a batch (`ContactManager.save(_:for:)`, then `saveAndFlush()`); the 30-day prune, only for a contact it changed; the card procedures |
| `maxBundleVersion` | Every inbound bundle whose claimed version is at or above the recorded tier (`updateMaxVersion`), including one that leaves the tier unchanged, because it re-encrypts the same byte |
| `introductionCardEncrypted` | Creating, cancelling, sharing and importing a card; the sweep, only when it clears a card; deletion |
| `challengeStateEncrypted` | Recording, settling or sweeping a challenge (S10); deletion |
| Name, number, address and other contact fields | Editing the contact |
| Visibility and origin depth, `deletionToken` | Classification, deletion |
| The legacy keychain prekeys | Not the database: `SecItemDelete` on use and on deletion, a separate trace in the keychain |

Message traffic therefore already rewrites a contact's prekey record and tier marker on most sends and receives. Other
tables (drafts, groups, vault entries, the custody and restore records) were not surveyed.

**What this means for each use.** A contact one messages shows many writes anyway, so an identity challenge to them
adds little (S10 R7). It adds more for a contact in the long-term format, whose challenge touches no prekey record.
It also means closing R7 on its own would close nothing: the prekey record and the tier marker single the same contact
out on the same occasions.

**Precedents.** Bug 71 recorded the same correlation for the layer store file's modification time and added jitter to
the maintenance cadence. The vault slot design considered hiding which depth was last active across snapshot diffs by
re-sealing the whole array on every write, and dropped it for the snapshot protection (`bugs.md` Bug 105, the item 7
decision). Neither was applied to contact rows.

**The shape of a fix, not built.** Re-seal every contact's columns whenever any of them is written, and unconditionally
at every launch, unlock and foreground, so a changed row singles nobody out. Cost: one re-seal and save per contact
column per event (about 1 MB per column at 500 contacts for the 2.1 KB challenge column alone, and about 16 KB per
contact for the prekey record), the contact list re-rendering, and the log growing. It still leaves the *timing* of
writes, the keychain trace above and the file's modification time, so it narrows the leak rather than closing it.

---

## Keychain / AppLayerConfig Forensics

Measures that prevent detection via Keychain metadata or the persisted config row.

| # | Measure | Severity | Status |
|---|---------|----------|--------|
| K1 | `persistedDepth` + `pinEnabledPerDepth` encoding — gate state opaque | Medium | ✅ |
| K2 | `persistedDepth` and `pinEnabledPerDepth` always populated from first PIN write | Low | ✅ |
| K3 | Blob key HKDF-domain-separated from PIN verifier keys | Medium | Retired 2026-09-10 |

### K1 — `persistedDepth` + `pinEnabledPerDepth` encoding
The lock state is stored as two independent encrypted structures on `AppLayerConfig`:
- `persistedDepth` — AES-GCM encrypted `Int`; the full `currentDepth` value persisted when the gate is lowered. Restored via `readPersistedDepth()`. Widened from the two-case `RoutingDepth` enum (Bug 50 fix) to carry depths > 1 from multi-layer coercion stacks.
- `pinEnabledPerDepth` — 32-entry padded array of AES-GCM encrypted `UInt8` values (`1` = gate active, `0` = gate suppressed under coercion). All 32 entries are always present, including random filler entries encrypted to `1`. The entry for the current depth is set to `0` when the user calls `disablePIN(at:confirmingPIN:)`. Restored per-depth via `readPinEnabled(at:)`. Each entry is forensically constant in size: `UInt8` encodes to one byte, so both values produce equal-length sealed boxes regardless of gate state (Bug 51 fix — a `Bool` encoding would differ by one byte).

No plaintext boolean flags. A raw `AppLayerConfig` row is all opaque `Data` — nothing about current gate state or routing depth is recoverable without the SE key.

### K2 — `persistedDepth` and `pinEnabledPerDepth` always populated from first PIN write
`configurePIN` calls `writePersistedDepth(0)` and initialises all 32 `pinEnabledPerDepth` entries to encrypted `1` immediately, so both structures are present from the moment any PIN is set. Without this, field absence vs. presence would distinguish no-PIN from PIN-only or Secure Mode states without any keys. Both structures are always present and always opaque.

### K3 — Blob key HKDF domain separation — retired, 2026-09-10
**There is no blob key.** The blob it was separated from was deleted along with the rest of `Manager.LayerStore` (Removal Stage 2, `plan.md`) — see the notice at the top of this document. Kept below verbatim as a historical record.

**Original text (historical):** Blob key: `HKDF(seKey_secureMode, info: "blob-key")`. PIN verifier keys: `HKDF(seKey_secureMode, info: label ∥ pin)`. Different `info` strings guarantee independent key streams. A blob compromise — requiring SE access but not biometrics — yields nothing about the PIN. A PIN verifier compromise yields nothing about blob content.

---

## UI & Behavioural Tells

Measures that prevent an observer from inferring Secure Mode state from app behaviour or UI differences.

| # | Measure | Severity | Status |
|---|---------|----------|--------|
| U1 | Settings PIN toggle interactive in `.normal` / `.duress` | High | ✅ |
| U2 | Grace period uniform across all depths (no tell from asymmetric behaviour) | High | ✅ Bug 41 fixed |
| U3 | `lastUnlockDate = nil` on activation | High | ✅ Bug 5 fixed |
| U4 | PIN lock rendered by direct phase switch — no presentation layer to underlap | High | ✅ Bug 1 fixed; mechanism superseded by `AppScreen`'s `ScreenPhase` switch (Bug 56) |
| U5a | SwiftUI opacity overlay on `.inactive` / `.background` — hides content for PIN gate UX | High | ✅ Superseded — subsumed into `AppScreen`'s native UIKit cover (see U5d); `isContentHidden`/`handleInactive`/`handleBackground`/`handleActive` removed (Bug 56) |
| U5b | Vault `lockGate` — replaces vault list with lock screen when `vault.isUnlocked = false` | High | ✅ (wins race via UIKit notification, SwiftUI render may lag) |
| U5c | `.privacySensitive(true)` on vault entry detail and new-entry sheet | Low | ✅ (widget/Focus Mode redaction only — no effect on OS snapshots) |
| U5d | OS app-switcher snapshot — KTX file taken after `applicationDidEnterBackground` returns (QA1838); animation frame pre-callback | Critical | ✅ KTX gap closed (Bug 56, confirmed on-device) — ⚠️ animation-frame sub-issue remains open, see below |
| U6 | Share index filtered to depth-1 on lock | Critical | ✅ |
| U7 | Trust Check top-level flow: entry point, scenarios and remedies identical at every depth; only the picker's rows differ, through `ContactListFilter` | High | ✅ — ⚠️ copy review open, see U7 |

### U1 — PIN toggle always interactive
In `.normal` and `.duress` states (Secure Mode active), disabling the Settings PIN toggle calls `disablePIN(at:confirmingPIN:)` — it lowers the gate without removing verifiers. When Secure Mode is not active (`isSecureModeActive == false`), the toggle calls `deactivatePIN`. In all cases the toggle is interactive and the UI is indistinguishable. A coerced user asked to "turn off the PIN" produces the same visual result regardless of which state the app is in.

### U2 — Grace period uniform across all depths
`isWithinGracePeriod` applies at any depth — no `isRestricted` short-circuit. Bug 41 removed the unconditional `!self.isRestricted` guard that forced re-lock on every background transition in duress mode. That guard was itself a tell: a coercer who backgrounds and re-foregrounds the app would notice that no grace window exists in duress mode while one clearly existed at the normal-mode unlock screen. Uniform behaviour removes the asymmetry. The `lastUnlockDate = nil` call in `activateSecureMode` continues to force re-lock immediately after activation; no tell is introduced there.

### U3 — Grace period cleared on activation
`activateSecureMode` sets `lastUnlockDate = nil` before transitioning state. The timestamp from the PIN entry that unlocked the app before setup would otherwise allow a ~5 minute window after activation where background→foreground transitions bypass the PIN prompt entirely.

### U4 — PIN lock not underlappable by sheets
Originally used `.fullScreenCover` rather than `.overlay`, since SwiftUI overlays are layout primitives while iOS modal presentations (`.sheet`, `.fullScreenCover`) are UIKit-level operations that stack above any overlay unconditionally — a `.sheet` triggered by a notification tap or in-app action while locked was previously visible above the overlay PIN lock.

**Superseded by Bug 56's `AppScreen` refactor.** The PIN gate is no longer a `.fullScreenCover` presentation at all — `OccultaApp.phaseContent` directly `switch`es on `appScreen.phase` (`.covered` / `.pinRequired` / `.unlocked`) and renders `PINEntry` as plain root content when `.pinRequired`. There is no separate presentation layer to underlap in the first place, which is a stronger guarantee than `.fullScreenCover` provided — nothing (sheet, cover, or otherwise) can stack above content that never was a subordinate presentation.

### U5a — Superseded by `AppScreen`'s native UIKit cover

**Historical design (pre-Bug 56):** a SwiftUI `Color(.systemBackground)` opacity overlay on the root `TabView`, toggled by `security.isContentHidden`, set in `handleInactive()`/`handleBackground()`/`handleActive()` and cleared in `handleActive()`/`unlockNormal()`/`unlockDuress()`. Its documented limitation was exactly what motivated U5d: SwiftUI state changes schedule a re-render rather than painting synchronously, so the OS could take the app-switcher snapshot before the overlay actually rendered.

**Current state:** Bug 56 ("Refactor screen lifecycle into `AppScreen`") removed `isContentHidden`, `handleInactive`, `handleBackground`, `handleActive`, and `needsPINEntry` from `Manager.Security` entirely — grep confirms zero references left in the codebase. Content-hiding is now owned exclusively by `AppScreen`'s synchronous UIKit cover (installed in `sceneWillResignActive`/`sceneWillEnterForeground`, see U5d) plus the `.covered` case of `phaseContent`'s `ScreenPhase` switch, which renders `Color.clear` while the cover is up. There is no longer a separate SwiftUI-layer defense distinct from U5d — the two were merged into one synchronous, UIKit-native mechanism specifically to close U5a's own documented async-render gap.

---

### U5b — Vault `lockGate`

**Scope:** vault tab only. **Layer:** SwiftUI conditional (replaces list content).

When `vault.isUnlocked = false`, the vault tab renders a "🔒 Unlock Vault" screen instead of the entry list. The vault locks synchronously via `UIApplication.willResignActiveNotification` — the same notification that fires before `onChange(.inactive)`. This means the lockGate transition is driven by the same UIKit notification that the vault uses to call `lock()`, so the vault's view update is queued at the same time as the UIKit notification processing.

**Why it partially wins the race:** `vault.lock()` runs synchronously in the notification sink, immediately clearing `authContext`. SwiftUI observes the `isUnlocked = false` change and schedules a re-render. This render is still async — on a loaded device it may not complete before the OS snapshot. The lockGate does not unconditionally win the race.

**Role:** ensures that a user who returns to the vault tab after the grace period sees the lock screen, not a stale list. Provides a second layer of content protection on the vault tab specifically.

**Does not replace U5a or U5d:** operates only on the vault tab, not the contacts list, chat screen, or any other sensitive view.

---

### U5c — `.privacySensitive(true)` on vault views

**Scope:** `VaultEntryDetail` (full view), `VaultNewEntrySheet` (seed phrase / note text editor). **Layer:** SwiftUI redaction system.

Marks content as privacy-sensitive for SwiftUI's `\.redactionReasons` environment. Causes automatic redaction in widget contexts and Lock Screen scenarios where the system sets `privacyReasons` in the environment.

**Does not affect OS snapshots.** `.privacySensitive` operates at SwiftUI's layout level; the OS snapshot is a CALayer-level capture of the rendered pixel buffer. The two systems are orthogonal. A `privacySensitive` view is not redacted in the app-switcher KTX file.

**Role:** prevents vault content appearing in Spring Board widgets, Focus Mode summaries, and other system surfaces that may render app content out of context. Correct and worth keeping; not a snapshot defence.

---

### U5d — KTX snapshot: closed by `AppScreen`'s scene-delegate cover (Bug 56)

**Scope:** entire app. **Layer:** UIKit `UIView` cover installed via `UIWindowSceneDelegate` (synchronous).

**Current implementation** (`AppScreen.swift`, replacing the `UIApplicationDelegate`-level design originally proposed here): a plain `UIView` (`.systemBackground` + a centered spinner) is added as a subview of the key window, synchronously, inside `sceneWillResignActive(_:)` — guarded by `secureModeActive` (`security.isSecureModeActive`, i.e. a duress verifier exists at some depth), so it's a no-op for installs that have never configured Secure Mode. It is removed in `pinViewAppeared()` (once `PINEntry` is actually on screen) or immediately in `evaluate()` when no PIN is required. `sceneWillEnterForeground(_:)` re-installs it defensively on every warm return, before `sceneDidBecomeActive` runs `evaluate()` to decide whether it should stay up.

**Two separate snapshot surfaces** (this distinction still holds and is worth keeping in mind):

- **KTX forensic file** (`Library/SplashBoard/Snapshots/`): persistent; recoverable by Cellebrite, Magnet AXIOM. Per Apple Technical Q&A QA1838 (https://developer.apple.com/library/archive/qa/qa1838/_index.html): *"The snapshot is captured immediately after `-applicationDidEnterBackground:` returns."* **✅ Closed, confirmed on-device.** `sceneWillResignActive` fires strictly before `sceneDidEnterBackground` in the standard UIKit lifecycle — the cover is already in the view hierarchy well before the snapshot is taken, and nothing removes it in between (it only comes down on `pinViewAppeared()`/`evaluate()`, both of which run on the *foreground* return path, not before backgrounding). QA1838 only guarantees the snapshot is taken *no earlier than* `applicationDidEnterBackground` returns — it does not require the cover to be installed *in* that specific method, only that it's present and undisturbed by the time the snapshot fires.
- **Animation frame**: the live pixel buffer SpringBoard captures at gesture-start, before any app callback fires. Not persistent; only visible to a co-present observer. **⚠️ Still open** — not closed by this or any hook-timing-based measure; see below.

**Correcting this doc's own prior "wrong hook" claim.** An earlier version of this entry asserted that using `willResignActive`-family hooks (rather than `didEnterBackground`) was the root cause of a failed prior attempt, and marked U5d "Open" on that basis. That diagnosis conflated two distinct problems:
1. A *UX* concern — `willResignActive` also fires for non-backgrounding events (share sheet, incoming call, Face ID prompt, system alert), none of which produce a snapshot, so gating the cover on it alone causes spurious flashes. `AppScreen` avoids this by scoping the cover to `secureModeActive` and tying removal to concrete UI milestones (`pinViewAppeared()`), not by switching hooks.
2. An *implementation* bug in that specific prior attempt — async Combine delivery (`receive(on: DispatchQueue.main)`) enqueued the cover's installation on the run loop instead of executing it inline, producing the observed 1–2 second live-content flash. That was a synchronicity bug, not a hook-choice bug.

Neither problem required `didEnterBackground` specifically — `AppScreen`'s synchronous, inline install at `sceneWillResignActive` closes the actual KTX race, and does so earlier (and therefore at least as safely) as the originally-proposed `didEnterBackground`-based design. The dedicated second-`UIWindow`-at-`windowLevel > .alert` design sketched in earlier drafts of this entry was never built; the shipped `AppScreen` cover (a plain subview, not an elevated window) achieves the same result more simply.

**Relationship to U5a:** subsumed, not parallel — see U5a above. There is now exactly one synchronous cover mechanism, not two.

**Condition:** only installed when `security.isSecureModeActive`. No-op for users without Secure Mode configured.

**The remaining open concern — animation frame:**

The animation frame is captured before any app callback fires at all — before `sceneWillResignActive`, before anything `AppScreen` or any other in-process code can react to. No hook-timing fix closes this. The only reliable defence is a proactive model: sensitive content hidden by default, revealed on interaction, re-covered on inactivity, so the app-switcher's gesture-start frame captures the already-covered idle state regardless of timing. This remains a UX architecture decision, not yet implemented.

---

### U6 — Share index removed; the extension no longer reads contacts

**Resolved by deletion, 2026-08-16.** This section used to describe how `ShareIndex.sqlite` — a
mirror of the contact list living in the App Group so the share extension could draw a recipient
picker — was kept filtered to depth 1 at all times, since the extension has no PIN prompt and no
access to the security state.

The picker moved into the main app (Bug 84), behind the PIN gate, where the authenticated depth is
known. `syncShareIndex()`, its five call sites, and the `ShareableContact` model are gone, and
`ShareSession.removeLegacyContactIndex` deletes the file and its `-wal`/`-shm` companions from the
App Group on every foreground, so an upgrade does not leave the mirror behind. The rows were always
AES-GCM sealed, but the file's existence, row count, sizes, and mtime are relationship metadata, and
nothing reads them any more.

What this retires: the entire class of defect where the mirror was written at the wrong depth —
Bugs 6, 65, 66, 67, 68, and 69 — along with the reconciliation argument this section carried, which
had to enumerate every path that could change `currentDepth` or `isSecureModeActive` and check each
one against a `syncShareIndex()` call site. There is no longer a second copy to keep in agreement
with the first.

What remains in the App Group: `pending/<session-uuid>/`, holding files the user has explicitly
chosen to share, sealed under the share-staging SE key (`ShareStagingKeyManager`, formerly
`ShareIndexKeyManager`) with `.completeFileProtection`, named positionally, swept after an hour.
Compose attachments staged for a group or a contact with no key are not sealed by this key (`bugs.md` Bug 171, Stage 8). They are sealed under tier U's compose key, the local DB Enclave key and `r_U` with their own HKDF info (`Occulta-v2-compose-staging-2026`, hybrid on iOS 26+), in the app's own container, so staging them adds no Keychain item and no new creation-date tell, and the extension never sees them. A device upgrading to the hybrid form also holds, for the one upgrade, `<file>.resealing` temporaries beside the draft files it is moving.
That key keeps its `share.index` tag and HKDF info string — it still seals staged files and
manifests, and changing either would strand it. Since `bugs.md` Bug 171 (Stage 5) what seals them is
not a function of that key's public point alone: it also needs `r_S`, a 32-byte Keychain secret, and
a PQ record (9,763 bytes; a real ML-KEM key and ciphertext on iOS 26+, filler below), both
generic-password items in the shared group, `WhenUnlockedThisDeviceOnly`. The app's first launch of
2.0.0 creates them on every install, or the extension's first share if that comes first, at the same
sizes everywhere, and the mode byte is the only difference between an iOS 26 device and an older one.
They are dated like the key and deleted with it. On a device that was below iOS 26 the record is classical, and the app's first launch on iOS 26 replaces it with a hybrid one in place (the item keeps its date; only the mode byte and the contents change). A device upgrading its other records (`bugs.md` Bug 171, Stage 6) also holds, for the one upgrade, a *pending* copy of tier U's new record, the same size as every record, which is deleted when the upgrade finishes. A session staged by the previous build opens for its
remaining hour through a legacy fallback in `decrypt`, which goes one release after 2.0.0. Also `inbound/<session-uuid>.occ`, an incoming
`.occ` the extension hands to the app, already sealed by its sender and deleted once the app reads
it. A handoff that never reaches the app is swept after the same hour (`ShareSession.sweepInbound`),
judged by the file's modification date since it has no manifest to read. Until 2026-10-19 nothing
swept `inbound/`, so such a file stayed until Erase All Data, recording that someone had sent the
user an Occulta file.

Erase All Data removes both directories, not just their contents, then deletes the share-staging
key (`bugs.md` Bug 170). Each directory is created on first use, and its creation date, like the
key's `kSecAttrCreationDate`, records the first share into Occulta. The normal sweeps leave the
emptied directories in place, so each also keeps the time of the last share through it as its
modification date — open, needs a decision. Removing them on every foreground would drop the
creation date but move the last-share time into the App Group container's own modification date,
and could delete `inbound/` between the extension creating it and writing into it.

One consequence worth recording here rather than only in the bug: the old `max(currentDepth, 1)`
clamp meant a contact classified as real-only could not be reached from the iOS share sheet at any
depth, including depth 0. The in-app picker runs at the authenticated depth, so that contact is now
shareable — at depth 0, and only there.

### U7 — Trust Check top-level flow

`TrustCheckSheetV2` is opened from a "Help" toolbar button in `ContactsV2` and from the Trust Check card
in contact detail. Design: "Occulta Trust Check — Top-Level Flow"; summary in `Docs/Features/Trust Check/trust-check-top-level.md`.
Every item of its depth and forensic checklist, and where it is enforced:

- **Same at every depth.** The button, the scenario list and every remedy are built from `TrustScenario` and
  `TrustRemedy` (`TrustCheckPlaybook.swift`), values that read no depth. The one input that varies is the picker's
  contact list. `TrustRemedyTests` covers the table; nothing in the flow reads `Manager.Security.currentDepth` except
  the picker view and the sheet's contact lookup, and both pass it straight to `ContactListFilter`.
- **Picker rows from visible contacts only.** `TrustCheckPicker.rows` takes `visibleContacts(atDepth:)`, narrows it with
  `TrustScenario.lists`, orders it with `sortedContacts`, and decides its empty state with `isEmptyList`. A contact hidden
  at the current depth never appears, and when every matching contact is hidden the screen reads "No Not verified
  contacts" (or "No contacts"), exactly as it would with none stored. `TrustCheckPickerDepthTests` covers each scenario.
- **No counts or markers over all stored contacts.** The picker shows no count, and a row's mark is its own contact's
  remedy line, computed from that contact alone. The sheet resolves a tapped row among visible contacts too, so a
  route naming a hidden contact reaches no contact's remedy.
- **File scenario matches the alert.** The reasons Trust Check gives for a file that won't open and the alert in
  `RootView` (`FileNotOpenedCopy`) are one source. A separate message for a file from a contact's old phone must not be
  added: it would appear only if the app searched old keys, telling whoever delivers a file that such a contact exists
  at this depth. `TrustFileRemedyCopyTests` checks all four reasons in both texts (see also C2).
- **Search field (O1).** The picker's search field has `.autocorrectionDisabled()`. It is the flow's only text input,
  and nothing describing what happened is typed.
- **Nothing persisted, logged or donated.** The scenario and contact live in the sheet's navigation stack and `@State`
  only: no `@AppStorage`, no `NSUserActivity`, no App Intents donation, no logging.
- **Signed-text scenario.** Offered only when `FeatureFlags.isEnabled(.signature)`: varies by build, never by depth.
- **Copy.** Titles and remedy text pass the word list in `HiddenStateWordList` (shared with `WhatsNewTests`) in
  `TrustScenarioCopyTests`. That is a tripwire only. **Open, needs a decision:** a person's review of the copy for
  subtler leaks, now and in each language the app ships. Nothing is localized yet.

Pre-existing and unchanged: the Hide / Mark private card in contact detail names Secure Mode ("Move into Secure Mode
protection") and is shown only there, for a contact the user opened. It is outside this flow's scope, but it is text
that names the mechanism on a screen reachable at every depth. **Open, needs a decision.**

---

## OS-Level Artifacts Outside the Container

Added 2026-08-15. Every other section of this document covers artifacts *this app writes*, where
file protection (S3) applies. These two are different in kind: iOS writes them, they live outside
the app container, and **this app's own file-protection measures cannot reach them** — nothing this
app does, deactivation included, touches either. That makes them the weakest link in the document,
and they were absent from it until now. (**Historical note, 2026-09-10:** this paragraph originally
also named key rotation, S1, alongside file protection as a measure that couldn't reach these
artifacts. S1 itself is now retired — see the notice at the top of this document — so the point
simplifies rather than changes: file protection was always the one that mattered for artifacts
outside the container, since rotation never touched anything outside it either.)

| # | Measure | Severity | Status |
|---|---------|----------|--------|
| O1 | Sensitive text inputs excluded from the keyboard's dynamic lexicon | High | ✅ (residual: pre-existing entries) |
| O2 | Sensitive copies are device-local and expiring | High | ✅ (residual: in-window readability) |

### O1 — Keyboard dynamic lexicon

**Scope:** vault label and content editor (`Vault+NewEntrySheet.swift`), shared contact text row
(`ContactFormV2.swift`). **Layer:** `UITextInputTraits` via SwiftUI modifiers.

iOS learns words typed into ordinary text inputs and stores them in the keyboard's dynamic lexicon
at `/private/var/mobile/Library/Keyboard/*-dynamic-text.dat`. That file is outside the app
container, is not covered by our `.completeFileProtection`, is encrypted under no Occulta key, and
**survives deactivation and key rotation** — so a seed phrase typed into the vault was recoverable
from a device image long after S1 had cryptographically erased the vault itself.

**Measure:** `.autocorrectionDisabled()` on all three inputs — which maps to
`UITextInputTraits.autocorrectionType = .no`, the standard mitigation for this vector (OWASP MASVS
MSTG-STORAGE-5) — plus `.textInputAutocapitalization(.never)` on the content editor, where
never-capitalize is also plain correctness, since seed phrases are lowercase.

**Not affected: the PIN.** `PINEntry` is a custom `KeypadButton` grid and never raises the system
keyboard, so no PIN digit has ever reached the lexicon.

**Distinct from U5c.** That editor already carried `.privacySensitive(true)`, which addresses
SwiftUI's redaction system — widgets, Lock Screen, Focus summaries. Orthogonal surface. Its presence
is why this gap survived: the field looked handled.

**Residual — words typed before this shipped are still in the lexicon, and nothing here removes
them.** The lexicon is per-keyboard, not enumerable by the app, and has no API for selective
deletion; it ages out only as the user types other things. The only user-side reset is
Settings → General → Transfer or Reset iPhone → Reset → Reset Keyboard Dictionary, which is itself
a conspicuous act. **Third-party keyboards are outside this measure entirely** — they receive
keystrokes in their own process with their own storage, and `autocorrectionType` is advisory to
them at best.

---

### O2 — System pasteboard and Universal Clipboard

**Scope:** vault entry copy (`Vault+EntryDetail.swift`), signed message copy (`Sign.swift`),
composed message copy (`ComposableMessage.swift`). **Layer:** `UIPasteboard.general`.

`UIPasteboard.general` persists indefinitely, is readable by any app on the device, and — the part
that matters most here — **syncs to the user's other Apple devices over Universal Clipboard unless
`.localOnly` is set**. A decrypted vault entry assigned to `.string` therefore left the device over
the network, which nothing else in this app does at all.

**Measure:** all three sites go through `UIPasteboard.copySensitive(_:)`
(`Occulta/Extensions/UIPasteboard.swift`), which sets `.localOnly: true` and a 120 s
`.expirationDate`. A single entry point rather than three inline fixes, because the failure mode was
precisely that one site already knew the pattern and the two carrying the more sensitive payloads
did not.

**Residual — the pasteboard is still readable by every app on the device for those 120 s**, and the
expiry is enforced by the OS, not by us; a forensic image captured inside the window may contain the
plaintext. `.localOnly` closes the cross-device hop, not on-device exposure.

**Not a defect: pasting into another app moves plaintext beyond our reach.** That is what the copy
button is for, and no measure here should try to prevent it.

---

## Content Gating

Measures that prevent sensitive message content from crossing the lock/depth boundary.

| # | Measure | Severity | Status |
|---|---------|----------|--------|
| C1 | Inbound message suppressed at set-time when restricted | High | ✅ Bug 1 fixed — ⚠️ see C3, the rejection itself is a new, separate signal |
| C2 | Inbound message discarded at duress-unlock — zero processing before depth known | High | ✅ |
| C3 | Rejecting a known, non-safe sender's bundle under duress is a live duress-detection oracle | Critical | ⚠️ Open, unscoped |

### C1 — Content gate at set-time
When the app is already unlocked in restricted mode (duress depth) and `buildOwnedBasket` runs inside `onOpenURL`, if the sender is not a safe contact the basket is suppressed and the standard "not addressed to you" error is surfaced. Without this, a notification tap while in duress mode could surface a message from a sensitive contact before the depth gate could prevent it.

### C2 — Raw data discarded at duress-unlock (Option B)
When the app is locked and a `.occ` file arrives, `onOpenURL` stores the raw encrypted bytes in `pendingFileData` without any processing — no decryption, no sender identification, no shard operations. If the duress PIN is then entered, `onDuress` clears `pendingFileData` without ever calling `buildOwnedBasket` and shows "This message was not addressed to you." If the normal PIN is entered, `onNormal` calls `processInboundFile(pendingFileData)` — the single function that owns all decryption and display logic. The content never crosses the depth boundary because it is never decrypted until the depth is confirmed as normal.

### C3 — Rejecting a known sender is itself a detectable signal
C1's own mechanism produces a side effect it wasn't evaluated for: at depth 0, a bundle from any known contact always processes normally; at a duress depth, a bundle from a known contact who isn't marked safe *at that exact depth* is rejected outright, with a surfaced error, before decryption starts. Real mode has no code path that ever rejects a genuinely known contact's bundle — so that outcome, from a sender already proven to be paired with the device, is only reachable while restricted. A coercer with physical control of the device (this app's only pairing mechanism is physical UWB proximity, so they already have what's needed to force-pair a test identity) can use this as a direct, repeatable duress-detection test, independent of any content shown or hidden anywhere in the UI. Full write-up, scenario, and the fundamental tension this creates with C1's own purpose: `Docs/Bugs/v1.10.0/Non-Safe-Sender-Rejection-Is-A-Duress-Detection-Oracle.md`. Not yet scoped for a fix.
