# Decision Log

A scannable index of decisions made across Secure Mode, Vault, and Contacts — separate from
`bugs.md` (defects and their fixes) and the design docs (`VAULT_KEY_LAYERING.md`,
`RECOVERY_BUFFER_LAYERING.md`, `PASSPHRASE_LAYER_KEYS.md`), which carry the full reasoning trail.
Each entry here is a short pointer: what was decided, why, and what it costs — not a replacement
for the design doc section it links to. When a decision is revisited, add a new dated note to the
existing entry rather than rewriting it, matching this codebase's own convention everywhere else.

**When to add an entry:** a choice that (a) closes off an alternative deliberately, not by default,
and (b) would be genuinely useful to find again without re-reading the design doc that produced it.
Not every implementation detail qualifies — most belong only in the design doc or the code comment
next to them.

**Format:** Context (what prompted it) → Decision (stated plainly) → Why (the load-bearing
rationale, condensed) → Consequences (what it costs or gives up) → Full reasoning (where the rest
lives).

---

## Drop every shard operation kind from a sender not visible at the current depth

**Status:** Decided, 2026-09-11. Implemented (`OccultaApp.filterShardOperations`).

**Context:** Stage 3 of `RECOVERY_BUFFER_LAYERING.md` needed to decide what happens when an inbound
shard-protocol bundle (`.distribute`, `.replace`, `.handback`) arrives from a contact hidden at the
current depth — the mechanism that makes per-depth restore attribution correct rather than
dangerous (§2 of that doc).

**Decision:** Drop the *entire* `shardOperations` array — all three kinds, not just `.handback` —
before it ever reaches `ShardCustodyManager`, whenever the sender isn't visible at the current
depth.

**Why:** The scope started narrower (`.handback` only), on the assumption `.distribute`/`.replace`
had no retry mechanism and dropping them risked permanent shard loss. That assumption was wrong,
found while re-checking it: `PendingShardDistribute` persists until the trustee's own
`custodyManifest` confirms receipt — `queueDistribute`'s own doc comment states this directly, and
`processInboundManifest`'s actual code confirms it; the row is never deleted on send.
(`PendingShardDistribute+Model.swift`'s header comment claimed "deleted on send, fire-and-forget" —
stale, corrected 2026-09-12 to match.) Since all three op kinds already retry safely, dropping all
three closes the same "why let a coercer's session write anything at all" concern that motivated
the original ask, with no data-loss cost.

**Consequences:** A coerced session cannot cause *new* custody-shard writes for a hidden owner at
all — not just cannot see them. Pre-existing rows from before the session are unaffected; this is a
write-path filter, not a retroactive scrub. Complements, doesn't substitute for,
`RECOVERY_BUFFER_LAYERING.md` §6 item 7's trustee-depth-keyed storage partitioning, which was closed as
not building on 2026-09-23 (see that item).
Placement note: this had to become an instance method on `OccultaApp` rather than a free function or
a static member of it — a `static func` inside the `@main`-attributed `OccultaApp` struct was
invisible to `@testable import Occulta` under this toolchain's explicit-module build, reproduced
consistently; as a consequence, this logic isn't unit-testable in isolation (constructing an
`OccultaApp` instance touches real on-disk storage) and is covered by manual/integration
verification instead.

**Full reasoning:** `RECOVERY_BUFFER_LAYERING.md` §2.1.

---

## Orphan rows in place instead of deleting them, never leaving nil/non-nil as a free signal

**Status:** Decided, first shipped 2026-09-10 (`VaultEntry`), extended 2026-09-11
(`BackupEncryptionKey`); declined for `Contact.Profile` (Bug 112).

**Context:** Depth numbers are reused across unrelated future duress sessions — `deactivateSecureMode`
always returns to depth 0 or 1, and a fresh duress-PIN verification walks back up through 1, 2, 3...
the same way every time. Without a mechanism to invalidate a freed depth's leftover state, a later,
unrelated session reactivating at the same depth number inherits the previous session's vault
entries, contacts, or backup key untouched.

**Decision:** Never hard-delete a row when the depth it belongs to is freed. Instead, flip an
encrypted `deletionToken` field from a fixed-width `liveToken` sentinel to a fixed-width
`orphanedToken` sentinel — never absent, never a plaintext boolean, never nil/non-nil as the signal
— and exclude orphaned rows from every functional read. Row count and existence stay constant
regardless of activity; only the encrypted payload's *meaning* changes.

**Why:** Hard-deleting on deactivation makes row count itself a forensic signal — an examiner
comparing two snapshots sees exactly how many rows a deactivation event removed. Encrypted-but-
present nil/non-nil status is scarcely better: SQLite tracks column nullability structurally,
independent of encryption, so "how many rows are orphaned" is answerable with a plain `SELECT
COUNT(*)` and no key at all (the exact gap Bug 112 named and left open for `Contact.Profile`, judged
not worth its migration cost there). A fixed-width sentinel that's always present closes that for
free everywhere it's used.

**Consequences:** Every functional read of the model must filter on `isOrphaned(usingKey:)` — this
already caused three missed-consumer bugs (110, 113, 115, 116) before every call site was found and
fixed. Rows accumulate forever without a separate cap/eviction mechanism (`VaultEntry`/`Contact.Profile`
cap at 50 with oldest-first eviction — itself not correctly ordered for contacts, Bug 117;
`BackupEncryptionKey` is deliberately uncapped, since BEK rows are created rarely enough that
unbounded growth was judged an acceptable trade against the eviction machinery's own complexity).
For `BackupEncryptionKey` specifically, the *filler* half of the three-state model (filler/live/
orphaned, not just live/orphaned) is what additionally hides row *count* up to a 32-row baseline —
`VaultEntry`/`Contact.Profile` don't have this third state, so they don't get row-count camouflage
the same way, only orphan-status camouflage.

**Full reasoning:** `bugs.md` Bug 110 (`VaultEntry`, the original shape), Bug 112 (`Contact.Profile`,
declined), Bug 118 (`BackupEncryptionKey`, the motivating gap for extending it there);
`VAULT_KEY_LAYERING.md` §8 item 14 (`BackupEncryptionKey`'s three-state design in full).

---

## Reuse the same BEK across trustee-set changes rather than regenerating it

**Status:** Existing, shipped behavior — reasoning recorded 2026-09-12, prompted by a design
conversation questioning why `BackupEncryptionKey.Payload.bekBytes` needs to be retained at all,
given `prepareShards`/`distributeShards` already re-split and redistribute shares on every
trustee-set change anyway.

**Context:** Adding, removing, or replacing a trustee re-splits the BEK from scratch and
redistributes to every current trustee — `commitDistribution`'s own logic gives even *unchanged*
trustees a `.replace` op whenever the set changes, because `prepareShards` always calls
`ShamirSecretSharing.split` fresh for the full current recipient list, never an incremental
extension of the existing one. Since a fresh split happens anyway, the question was: why not also
generate a fresh *secret* each time, instead of reusing `bekBytes` unchanged?

**Decision:** `bekBytes` is generated once (`Backup.setup`) and reused as-is across every
subsequent trustee addition, replacement, and re-export. Only `rotate()` — a separate, deliberate
call — generates a new one.

**Why:** Reusing the same secret decouples *who can help recover* (the trustee set, changed freely
and often) from *which files can be recovered* (fixed to whatever secret sealed them). If every
trustee-set change minted a fresh secret, that same redistribution would silently orphan every
`.occbak` already sealed under the old one — any copy sitting in iCloud Drive, email, wherever —
since the newly-distributed shares only ever reconstruct the new secret. The device would then
either need to force an immediate re-export as a hidden side effect of routine trustee management,
or risk the user's most recent *usable* backup silently regressing to whatever predates the last
trustee change, with no warning either way.

**Consequences:** Every `.occbak` ever exported stays restorable by whatever the current trustee
set can reconstruct, indefinitely — trustee management and backup export stay independent user
actions, which is what they should be. The cost is symmetric and deliberate: a genuine rotation
(a suspected leaked share, a hard security reset) is the *only* path that invalidates old backups,
and it's explicit — `rotate()` is its own call, never a side effect of anything routine.

**Full reasoning:** this conversation, 2026-09-12 — not yet folded into `VAULT_KEY_LAYERING.md`'s
own prose.

**Revised, 2026-09-26: removing a trustee now generates a new key** (`bugs.md` Bug 141; the entry "Rotate
the backup key when a trustee is removed; re-send automatically otherwise"). Reuse still holds for adding a
trustee and for re-sending. For a removal it left the removed trustee's piece working, together with any
k−1 other pieces of the same split, against every backup exported afterwards; no label change prevents that.

**Addendum, 2026-09-14 — this decision is about `bekBytes` specifically, and does not extend to
`distributionID`.** Found while tracing `bugs.md` Bug 124 (a removed trustee's shard stays valid
forever, since neither `distributionID` nor `entryID` changes on a trustee-set mutation): the two
fields are allowed to diverge, and Bug 124's proposed fix — regenerate `distributionID` on every
trustee addition, removal, or replacement, while leaving `bekBytes` untouched — is fully consistent
with the reasoning above, not a reversal of it. The `.occbak` continuity this decision protects
depends only on `bekBytes`; confirmed directly, `VaultManager.backupFileAAD` is a fixed constant,
never `distributionID`-dependent, so nothing about an exported backup's decryptability changes when
`distributionID` does.

---

## Don't auto-arm shard collection on first vault-tab visit

**Status:** Decided, 2026-09-21 — considered and dropped in the same conversation, before any code
was written.

**Context:** Exploring ways to reduce friction in the still-unbuilt "start shard return" UX (Stage 3,
`RECOVERY_BUFFER_LAYERING.md` §9.3) — specifically, whether auto-triggering it the first time a user
ever opens the Vault tab, instead of requiring an explicit action, would work. The reasoning offered:
a genuinely fresh install has no prior distribution for any trustee to hand back, so it would be a
harmless no-op there, and would only do something useful on a real recovery (a new device, re-pairing
with trustees who still hold old shares).

**Decision:** Not building this. Checked what "start" would actually gate first: shard absorption
(`absorbShard`, shipped Stage 4, 2026-09-21) already runs unconditionally on every inbound
`.handback`, with no arming step at all. There's nothing left for a "first visit" trigger to start.

**Why:** The trustee-side reasoning (a fresh install draws no handback traffic, since nothing was
ever distributed under that identity) was sound, but it answered a question the current
implementation doesn't ask — Stage 4 already made collection passive and depth-blind, independent of
any explicit start. Building a "first visit" trigger anyway would mean introducing a *new* persisted,
checkable flag (has this vault ever been opened before) purely to gate something that isn't gated.
That flag would itself become exactly the kind of per-depth artifact this whole design has spent
effort avoiding — a coercer opening a fresh duress layer for the first time would produce the
identical stored state a genuine first run does, which is fine only as long as nothing ever reads
that flag to branch behavior differently; better not to create it at all.

**Consequences:** Stage 3's actual remaining friction is discoverability (the user needs to know a
restore/import surface exists) and one narrow mechanical gap found while discussing this:
`storePendingRestore` (opening the `.occbak` file) doesn't immediately re-check shards already
collected before the file was ever opened — it waits for the next unlock or shard arrival. Both are
still open, unscheduled. Whatever Stage 3 eventually builds for discoverability should be an ordinary
UI prompt ("restore from backup?"), not a stored "has this run before" flag.

**Full reasoning:** this conversation, 2026-09-21 — not yet folded into
`RECOVERY_BUFFER_LAYERING.md`'s own prose (Stage 3 section still unbuilt).

**Addendum, 2026-09-23: the mechanical gap named under Consequences is resolved differently.** There is
no "re-check banked shards after the file is written" step to add, because the file is no longer
written at all. See "Open the `.occbak` as a one-shot attempt at the current depth" below. The
discoverability half stands.

---

## Open the `.occbak` as a one-shot attempt at the current depth — never hold it

**Status:** Decided and built, 2026-09-23. The hole it reopened was decided the same day, see
Consequences.

**Context:** Designing Bug 99's remedy. Today `storePendingRestore` writes the opened file into the
sandbox (`backup-import-cache.occbak`) and waits for a later unlock or shard arrival to attempt
reconstruction, and completion is pinned to depth 0. Allowing completion at any depth raised the
question of whether each depth needs its own pending file.

**Decision:** The file is never held. Opening it runs one reconstruction attempt against the in-memory
bytes, at the depth it was opened at, trying every banked shard set (one `PendingShamirSecretRestore`
row per `distributionID`) against it, with the GCM tag deciding the match. Success imports there.
Failure stores nothing, and the user opens the file again once more shares have arrived. Import must
succeed at any depth, the same way.

**Why:** A held file, once completion can happen anywhere, completes at the depth of whatever attempt
comes *next*, not where it was opened: a coercer's file opened in duress lands in depth 0 at the next
real unlock. It also blocks every other depth's restore through `alreadyProcessed`. Per-depth files fix
both only by re-creating arming state, which §9.3 removed. "Attempt first, persist only on failure"
(proposed the same day) has the same two problems. Any-depth import is required because a
depth-privileged success or failure is itself a forensic trace (Bug 99).

**Consequences:**
- Removes `pendingRestoreURL`, `pendingRestoreActive`, `pendingRestoreShardCount`,
  `refreshPendingRestoreState`, the "Recovery in progress" section, and `attemptBackupRestore`'s unlock
  and shard-arrival triggers. Bug 126 becomes moot, as do Bug 100 remedy 3 and the `.occbak` half of
  remedy 1.
- `Backup.reconstruct` and `storePendingRestore` must take the real depth; both hardcode 0 today.
- The global `vault.postRestoreActionNeeded` flag has to go. It would announce a duress-layer import at
  the owner's next depth-0 unlock. Replaced by an in-memory flag reset on vault lock.
- The vault is usually locked when a file is opened (it locks whenever the app goes to the
  background). Decided the same day: Accept asks for Face ID when the vault is locked, then attempts
  at once. Keeping the bytes in memory until the next vault unlock was rejected because it brings
  back a held state.
- UX cost: the user must reopen the file after shares arrive. This reverses `VAULT_BACKUP_GUIDE.md`'s
  "no action between collection and reconstruction" requirement and leaves discoverability to Stage 3.
- **The hole it reopens:** during a genuine recovery, a coercer at a duress depth can open the real
  `.occbak` and import the real vault into his layer, because banked shards aren't bound to a depth. It
  works once (success consumes the shards) and needs a recovery in progress. Decided the same day,
  with a residual: see "Filter restore shards by trustee visibility at completion" below.
- Legacy devices can have a held `.occbak` from before this change. Decided the same day: at the first
  unlock at any depth, delete it under both filenames, plus the old shard file, without a final
  attempt. Covers the v1.10.2-and-earlier files that v1.10.3's rename orphaned (`bugs.md` Bug 127).
  Reasoning and data-loss check: `RECOVERY_BUFFER_LAYERING.md` §8.

**Full reasoning:** `bugs.md` Bug 99, 2026-09-23 addendum; `RECOVERY_BUFFER_LAYERING.md` §9.4.

---

## Filter restore shards by trustee visibility at completion

**Status:** Decided and built, 2026-09-23. Accepted with a known residual.

**Context:** The one-shot file-open design (above) lets a restore complete at any depth, and shard
collection is depth-blind. Together they let a coercer at a duress depth open the owner's real
`.occbak` during a genuine recovery and import the real vault into his layer, using shards the real
trustees handed back.

**Decision:** A restore at depth d uses only banked shards whose sender, the `senderIdentifier` already
stored in each slot, is a contact visible at d at the moment of the attempt.

**Why:** No new stored state, no codec change, no migration. It reuses the visibility model the arrival
gate (`OccultaApp.filterShardOperations`) already applies. It keeps Bug 99 closed: the coercer's own
trustees are created in his layer (`originDepth` = d), count there, and don't count at depth 0.
Considered and not chosen:
- **Accept the window:** the attacker who meets its preconditions is the one who took the old phone and
  knows a recovery is coming.
- **Bind each shard to the depth current when it arrived:** closes the default case below too, but
  needs a `ShardsCodec` v2 and a migration.

**Consequences:**
- **Residual, accepted knowingly:** a contact with no `visibleThroughDepth` is visible at every depth.
  Real trustees the owner didn't hide from a duress layer pass the filter there, so for them the hole
  stays open. Protection holds only for trustees hidden from that layer, and nothing currently prompts
  the owner to hide them.
- A coercer who separately knows the hidden trustees handed back, and holds the real file, sees it fail
  at his depth and can infer another layer exists. He gets no vault data.
- Completion needs contact visibility, which `VaultManager` doesn't read today; the caller has to
  supply it. **Settled 2026-09-23:** as two separate parameters, `currentDepth: Int` and
  `visibleContactIdentifiers: Set<String>`. These are visible *contact* IDs, not trustee IDs, because
  the restoring device doesn't know its trustees. A shard counts when its `senderIdentifier` is in
  the set. The depth stays a parameter because it decides where the result lands (which layer's key
  row, which depth the entries are stamped with), and `VaultManager` can't read it itself. The set
  can't stand in for it, since two depths can have identical visible contacts. The caller
  (`armPendingRestore`) builds the set the way `purgeDraftsNotSafeAtCurrentDepth` does: non-deleted
  contacts, `isVisible(atDepth:usingKey:)`, mapped to `identifier`. So a shard from a trustee the
  owner has since deleted doesn't count. A set was chosen over a closure so the rule stays at the call
  site and tests can pass literal sets. Bundling the two into one value was considered and declined.
- Arrival-depth binding stays the fallback if the residual proves too wide.

**Full reasoning:** `bugs.md` Bug 99, 2026-09-23 addendum; `RECOVERY_BUFFER_LAYERING.md` §9.4.

---

## No "recovery ready" signal before the `.occbak` is opened

**Status:** Decided, 2026-09-23. Nothing built; nothing to remove.

**Context:** Proposed to reduce restore friction: after a trial reconstruction on shard handback, tell
the user a recovery is possible so they know to open their backup file, and show that signal only at
depths where the trustees who handed back shards are visible.

**Decision:** No such signal, in any form.

**Why:** Deciding reason, agreed: no trial reconstruction can tell you anything without the file.
`ShamirSecretSharing.reconstruct` always returns 32 bytes, right or wrong. The only check is the GCM tag
against the file's ciphertext (`Backup.reconstruct`). The restoring device doesn't know the threshold
either (`AttestedShard`'s doc comment: "Do not build on this as if it were `threshold`-strength").
Two further problems, recorded for anyone reconsidering the idea:
- Gating the signal on trustee visibility is a depth check under another name. Real trustees aren't
  visible at a duress depth, so the signal would differ between layers, which is the difference
  Bug 93's follow-up removed by making the banner the same at every depth.
- Even a signal shown the same at every depth changes during a session when it turns on. That is the
  "live tally" reason the shard count was removed from the banner (Bug 100).

**Consequences:** The user finds out a restore is possible only by opening the file. With the one-shot
design above, that attempt is also the completion, so no separate announcement is needed.
Discoverability stays Stage 3's problem, to be solved with an ordinary prompt rather than a
readiness indicator.

**Full reasoning:** this conversation, 2026-09-23; `RECOVERY_BUFFER_LAYERING.md` §9.4.

---

## Restore discoverability: a Restore item in the Vault tab's `+` menu

**Status:** Decided and built, 2026-09-23. The restore screen is pushed onto the Vault tab's navigation
stack rather than presented as a sheet, and the post-restore prompt is bound directly to
`VaultManager.postRestorePromptPending` (no view-side copy). Not walked through in the simulator: the
vault can't unlock there, because the simulator can't create or use a Face ID-protected Secure Enclave key.

**Context:** `RECOVERY_BUFFER_LAYERING.md` Stage 3. After §9.4, restore is only reachable through "Open in
Occulta" from Files, and its steps aren't obvious. The owner has to:
1. exchange contacts again, in person, with each person holding a piece;
2. have each of them send a message, which carries the piece back;
3. open the backup file.

A failed attempt showed nothing, so trying too early looked like nothing happened.

**Decision:**
- The Vault tab's `+` button becomes a menu: "New Entry" and "Restore from Backup…". The restore item
  opens a sheet listing the three steps, ending in a file picker limited to the backup type
  (`com.github.aibo-cora.occulta.backup`). The restore then runs through the same path as "Open in
  Occulta".
- A file picked in that sheet skips the "Restore from this backup?" alert. Files arriving through "Open in
  Occulta" keep it.
- Every failed attempt, from either path, shows one neutral message at every depth.
- The existing backup-key onboarding page gets one line pointing new-phone users to the restore item.

**Why:**
- **The Vault tab, not Settings:** someone who lost their phone looks for their vault in the Vault tab.
- **A menu item:** it's always reachable, including after entries exist, and takes no screen space.
- **The steps sheet:** it puts the non-obvious steps where the action is.
- **Skipping the alert in-app:** the alert guards against a file nobody asked for. A file picked from our
  own sheet was asked for, and the sheet has already explained what happens.
- **The failure message:** safe now because every depth checks its own state. One message covers every
  failure reason, so it never reveals which one happened. This is the "truthful acknowledgment" that
  `RECOVERY_BUFFER_LAYERING.md` §4 row 6 anticipated.

Not chosen:
- **A Settings entry:** not where a new-phone owner looks.
- **An empty-vault prompt:** vanishes as soon as the layer has an entry.
- **Silence on failure:** a too-early attempt looked like nothing happened.

**Consequences:** The menu and sheet read the same at every depth, so there's no new tell. The
empty-vault text stays as it is. The weakest step is still step 2, since nothing tells the trustee to
send a message. A trustee-side prompt would fix that, as a separate decision. **Decided 2026-09-23: no
trustee-side prompt.** The owner's restore screen tells them to ask each person for a message; nothing is
added on the trustee's side.

**2026-09-25: a file picked after the vault locks asks for Face ID.** The restore screen is pushed, so
it stays up when the vault locks (the inactivity timer, which only resets on key use, or leaving the
app), and a pick then failed with a generic "There was an error". It now asks for Face ID and restores,
through `VaultManager.whenUnlocked`, the step Open in Occulta already had; both paths share it.
Cancelling does nothing. Not chosen: dismissing the screen on lock, as `VaultEntryDetail` does (if the
system picker itself makes the app resign active, that would tear the picker down as it opens), and
pausing the inactivity timer while the picker is open (keeps the vault unlocked for as long as the
picker stays up).

**Full reasoning:** this conversation, 2026-09-23; `RECOVERY_BUFFER_LAYERING.md` §9.4.

---

## Re-seal surviving custody shards when one is deleted, not on every pass

**Status:** Decided and built, 2026-09-23 (`bugs.md` Bug 130).

**Context:** Three of the four places that hard-delete `CustodyShard` rows left the survivors
byte-identical, so two snapshots of the trustee's database showed exactly which row went. The fix
re-seals survivors with a fresh nonce. The open question was whether to re-seal on every pass or only
when a row is actually deleted.

**Decision:** `deleteCustodyShards(using:where:)` re-seals every survivor only when it deletes at least
one row. `.distribute`, `.replace` and `processExpectedShards` all delete through it. `purgeCustody` keeps
its existing loop, which re-seals on every purge.

**Why:**
- **Only on deletion:** a snapshot diff already shows the row count, and so whether anything was
  deleted. Re-sealing on a pass that deletes nothing hides nothing extra.
- **Not on every pass:** `processExpectedShards` runs on every inbound bundle, so re-sealing always
  would rewrite every custody row on every message.
- **`purgeCustody` left alone:** its re-seal on every purge is older, tested
  (`ShardCustodyPurgeTests`) and costs nothing that matters, since contact deletion is rare. Moving it
  onto the helper would have weakened it silently.

**Consequences:** Two re-seal rules sit side by side, and the helper's doc comment names the
exception. A pass that deletes nothing leaves custody bytes unchanged. `CustodyDeletionResealTests`
pins that, so moving to always re-sealing has to be deliberate.

**Full reasoning:** `bugs.md` Bug 130.

---

## Recover past poisoned shares by subset search against the GCM tag

**Status:** Decided and built, 2026-09-23 (`bugs.md` Bug 95).

**Context:** One well-formed but wrong shard, handed back by a trustee running a modified app, made
every restore attempt fail, even with k honest shards banked. On the new-device path no shard can be
checked on its own: the key that signed them was on the lost phone, and Bug 125 removed trustee
attestation.

**Decision:** `verifiedKey` tries every shard first, then retries with shards left out, fewest first,
and stops at the first candidate key that opens the `.occbak`. It's capped at 1,024 tries per
distribution. `ShamirSecretSharing.reconstruct` computes its Lagrange weights once per call so the
search stays cheap.

**Why:**
- **The GCM tag is an exact check,** and extra honest shards never change the result, so the first
  subset that works is the full set minus the bad ones.
- **A hostile trustee is reduced to withholding,** which they could always do.
- **Nothing new is stored, shown or sent,** and the search sees only shards from contacts visible at
  the current depth, so it behaves the same at every depth.
- **About 20 lines,** with no format change.

Not chosen:
- **Accept it as a limitation** ("pick trustees who won't run a modified app"). Considered seriously.
  But k-of-n exists to survive some trustees going bad, a coercer who seizes a trustee's phone can do
  it too, and the fix was cheap.
- **Trustees cross-vouch** (each holds every share's fingerprint; the restore takes a majority). Every
  trustee would learn the size of the recovery circle, and a seized trustee phone would hand it to a
  coercer.
- **A Merkle root in the `.occbak`,** with each trustee holding a proof. It checks each share on its
  own and names the cheater, but it changes the file and shard formats, needs a migration for shares
  already out, and loses the check on any file exported before a redistribution. The subset search
  names the bad shares too, as the ones it had to leave out; nothing surfaces them.
- **Berlekamp–Welch error correction.** It needs the threshold, which the restoring device doesn't
  have, and it's far more new arithmetic.
- **A discard-restore control.** Banked shards are depth-blind, so a coercer in a duress layer could
  delete the real restore's shards.
- **Verifiable secret sharing (Feldman or Pedersen).** It needs elliptic-curve point arithmetic, which
  CryptoKit doesn't expose.

**Consequences:** A failing restore can now take up to 1,024 reconstructions and GCM opens instead of
one: under a second at 20 trustees in the measurements. Past the cap (three or more bad shares among
larger groups), a restore still fails as before. Repeating the reconstruction slightly helps an
on-device timing observer, which is filed as Bug 131.

**Moved 2026-10-13** (modularization Phase 3, step 4): the search is now `ShamirSecretSharing.reconstruct(shares:maxAttempts:isCorrect:)` in `OccultaCore`, and `verifiedKey` passes it the GCM check. Same order, cap and zeroing; the Bug 95 suite in `VaultRestoreTrustTests` passes unchanged.

**Full reasoning:** `bugs.md` Bug 95.

---

## Split Bug 92: the stored backup key goes with layer keys, the export passphrase stays

**Status:** Decided, 2026-09-24. Docs only; nothing built.

**Context:** Bug 92 ("a backup file is readable from any layer") had been waiting on a re-rating since
Bug 105 closed. Re-examined against the current code: no in-app path opens a backup file with a stored
backup key, and every depth has its own backup key.

**Decision:** Split it.
- **The on-device half is subsumed into Bug 119.** Extracting the one vault key yields every depth's
  backup key. That's Bug 119's case, and its fix (`PASSPHRASE_LAYER_KEYS.md`'s per-layer keys) covers it.
- **The exported-file half stays open as Bug 92,** re-rated Low. Its remedy is the opt-in, 6-word
  passphrase per export decided on 2026-09-06 (`VAULT_KEY_LAYERING.md` §8 item 4), still unbuilt.

**Why:** Layer keys protect the stored key on the device. They do nothing for a file whose key an
attacker has from somewhere else, most clearly k trustees colluding, and that is what the passphrase is
for. Closing Bug 92 outright would have dropped the passphrase decision from tracking.

**Consequences:** Bug 92's PIN-combined file key and its two costs are superseded. The passphrase is
opt-in, so restoring from shards alone stays the default. The passphrase still protects nothing against
a coercer holding the owner, as the 2026-09-06 decision accepted.

**Full reasoning:** `bugs.md` Bugs 92 and 119.

---

## Typing in the new-entry sheet counts as vault activity; locking clears the sheet

**Status:** Decided and built, 2026-09-25 (`bugs.md` Bug 135).

**Context:** The vault's five-minute inactivity lock counts only use of the vault key. Typing a new
entry never uses it, so a slowly typed seed phrase could hit the lock mid-entry, and the sheet then
stayed open over a locked vault with the secret on screen and no way to save.

**Decision:**
- **Typing counts:** `VaultManager.extendSession()` resets the timer while unlocked, called on every
  change to the sheet's label or content. It applies to this sheet only.
- **Locking clears:** when the vault locks, the sheet empties its fields and closes. No draft is kept,
  in memory or anywhere else.

**Why:**
- **This is the one vault screen where someone works for minutes without the key being used.** A
  phone left idle, or taken and not typed on, still locks after five minutes, and leaving the app
  still locks at once.
- **Clearing, not keeping:** a user who can't finish in five minutes can start again. Keeping a hidden
  draft until Face ID was considered and rejected: a secret would sit in memory over a locked vault
  for no real benefit.

**Consequences:** anything that briefly takes the app out of focus (a call, Control Center, a
notification banner, switching apps to copy words) discards the entry being typed. The timer exception
is limited to this sheet; everywhere else only use of the key counts, a rule Bug 136 currently breaks
for saves.

**2026-09-25:** the "this sheet only" exception is gone with Bug 136's fix. Key use no longer extends
the session anywhere; typing here is one item in the general rule below.

**Full reasoning:** `bugs.md` Bugs 135 and 136.

---

## Vault activity is the person's deliberate actions, not key use

**Status:** Decided and built, 2026-09-25 (`bugs.md` Bug 136).

**Context:** The vault's five-minute inactivity lock was reset whenever the vault key was derived. Most
key use is the app working on its own: a recompute after any save, incoming and outgoing messages,
redraws. So using any part of the app kept the vault unlocked.

**Decision:** `currentKey()` only derives the key. The session is extended only by `unlock` and
`VaultManager.extendSession()`, and the vault screens call `extendSession()` for these events:

1. Unlocking with Face ID (starts the session).
2. Switching to the Vault tab, or returning to it from a pushed screen.
3. Opening an entry.
4. New Entry, Restore from Backup… (opening either).
5. Swipe-deleting an entry.
6. Opening Backup Recovery, or Export backup file.
7. Hold-to-reveal, once when the hold starts.
8. Copy.
9. Manage Shards.
10. Delete, confirmed.
11. Typing in a new entry's label or content.
12. Choosing a new entry's type.
13. Save.
14. Choose Backup File, and picking a file.
15. I understand — Export.
16. Ticking or unticking a trustee.
17. Changing the threshold.
18. Mark for distribution.
19. Revoke, confirmed.
20. The post-restore prompt: appearing, Set up backup, Done.
21. Opening the vault screens in Settings (backup recovery, shard health), and an entry from them.

Opening a screen is covered by one `.onAppear` call on that screen; explicit actions call it in their
handler.

**Why:**
- **Deriving a key isn't an action the person took.** Tying the session to it let automatic work keep
  the vault open indefinitely.
- **In the UI, not in `VaultManager`:** several events (switching tabs, ticking trustees, choosing a
  type) have no `VaultManager` call, and the whole list is then visible in one place: the screens.
- A per-caller `extendingSession:` flag on `currentKey()` was rejected: it would drift as callers are
  added.

Settled with it: scrolling or reading without tapping doesn't count; switching to the Vault tab does;
hold-to-reveal counts once, not continuously.

**Consequences:** reading a revealed entry untouched for five minutes locks the vault and closes the
screen. A new vault screen or action must call `extendSession()`, or it won't keep the vault open;
this list is what reviews check against. Automatic work, however much it uses the key, never extends
the session.

**Full reasoning:** `bugs.md` Bug 136.

---

## Bind the small local-key fields to their rows when layer keys land, not now

**Status:** Decided, 2026-09-26 (`bugs.md` Bug 123, closed as subsumed into Bug 119). Nothing built.

**Context:** Depth stamps, deletion tokens and the restore rows' `attributeID` all seal through
`Data.encrypt(using:)` with one fixed AAD byte, so their ciphertext can be moved from one row to another
and still decrypt. Binding each to its row and field would take a migration across nine fields in four
models.

**Decision:** Don't fix it now. Make it a requirement of Bug 119's remedy (`PASSPHRASE_LAYER_KEYS.md` §2):
the migration that re-seals these fields under layer keys binds them at the same time.

**Why:**
- **Splicing needs write access to a store that is only readable while the phone is unlocked**
  (`FileProtectionType.complete`), and on an unlocked phone any code running as the app can use the local
  key without a prompt (`.privateKeyUsage` only). Such an attacker forges the values outright; binding
  doesn't stop them.
- **Binding matters only once hostile code can't use the key,** which is exactly what layer keys would
  change, and those re-seal these same fields anyway.
- **Now would mean two migrations** for protection against a narrow attacker: one who can write a modified
  container back without running code that uses the app's keys.

**Consequences:** the fields stay unbound until Bug 119's remedy is built, and that remedy can't be
considered complete without binding them. New fields sealed with the helper inherit the same gap until
then.

**Full reasoning:** `bugs.md` Bugs 119 and 123.

---

## One session boundary; queued input exempt by list

**Status:** Decided and built, 2026-09-26 (`bugs.md` Bug 140).

**Context:** State created in one authenticated session could reach the next one, at another depth: an
unanswered restore prompt and the owner's `.occbak` bytes survived the PIN screen, and an in-place depth
change (`deactivateSecureMode`) cleared nothing, leaving the vault unlocked and old vault screens open.
Clean-up was a hand-picked list in `RootView`'s phase handler.

**Decision:** Two kinds of in-memory state, one boundary:
- **Session state** ends at `RootView.endSession()`, which runs on leaving `.unlocked` and whenever
  `Manager.Security.sessionID` changes (an in-place depth change). The unlocked view tree is keyed by
  `sessionID`, so everything inside it goes at once.
- **Input queued before authentication** is exempt, by an explicit list in one comment above `RootView`'s
  state: `pendingFileData`, `pendingShareSession`, and a `.occbak` staged while `.pinRequired`.

Any new piece of state goes on one list or the other.

**Why:**
- **A boundary, not a list of fields:** the missed restore prompt was the list's failure mode (as with Bug
  126); the tree's `.id` and one reset function don't depend on remembering every field.
- **No session change at a PIN unlock:** the PIN screen already tears the tree down, and a second reset
  there would race the delivery of queued input (two `onChange` handlers in one update, order not
  guaranteed).
- **Queued input stays exempt:** delivering it the same after any PIN is what keeps it from being a tell.

**Consequences:** an in-place depth change rebuilds the unlocked tree (Settings' deactivate flow closes
itself as it succeeds; the selected tab is kept) and locks the vault, so the new depth needs its own Face
ID. Leaving the app past the grace period ends the session even for the same person.

**Full reasoning:** `bugs.md` Bug 140.

---

## Rotate the backup key when a trustee is removed; re-send automatically otherwise

**Status:** Decided 2026-09-26, built 2026-09-27 (`bugs.md` Bug 141, with Bug 142).

**Context:** implicit revoke (`expectedShards`) deleted trustees' backup-key pieces, because the owner never
listed them. Listing them correctly would mean a message sent at one depth describing every depth's pieces,
which reads other depths' backup keys. v2.0.0 derives each depth's keys from its own passphrase
(`PASSPHRASE_LAYER_KEYS.md`), so that can't work and isn't wanted now either.

**Decision:**
- **Implicit revoke and the `expectedShards` field are removed.** Old bundles still decode (keyed
  decoding ignores the unknown key), and a `v1.10.3` trustee reads the missing 1:1 field as `nil`. Groups
  always send `shardMetadataAttempted = false`, because a `v1.10.3` member reads `true` with no list as
  "expects nothing"; so our group messages carry no manifest, and 1:1 messages carry it instead. First
  decided as an exemption for backup-key pieces only; changed 2026-09-27 because the only way to tell the
  kinds apart is the piece's `label`, which isn't signed and which no code read, and once the owner sends
  nothing the field has no use.
- **Revocation is cryptographic.** A distribution that drops a trustee splits a new backup key. The owner
  confirms knowing that existing backup files stop working, and is asked to export a new one.
- **No friction otherwise.** A trustee whose identity key changes, or whose manifest no longer lists a
  confirmed piece, gets one automatically: the same key is re-split for the same trustees. "Lost" is left for
  a trustee who has been deleted.
- **Depth-local throughout.** Each depth acts on its own backup-key row: the key-change trigger at the current
  depth, the manifest trigger at each depth's own vault unlock, from watch rows that persist until their split
  is replaced.

**Why:**
- **A new distribution ID isn't a revocation.** It labels pieces for grouping on restore; any k pieces of an
  old split rebuild the same key whatever they're labelled.
- **Only a new secret works without the trustee's cooperation.** It also holds against a trustee who ignores
  a deletion request.
- **The identity key only changes through the in-person exchange**, so sending a piece at that point is what
  the trust model already allows.

**Consequences:**
- Removing a trustee costs one re-export.
- Re-sending replaces every trustee's piece, not just the affected one. Until k trustees hold the new split, a
  restore relies on the old one, which only matters where the threshold equals the number of trustees.
- A trustee who hides a piece and reports it missing causes a re-split each time, which is traffic, not
  exposure: one piece per split is no use on its own.

**Full reasoning:** `bugs.md` Bug 141, "Decision" and "Found while designing the fix".

**Addendum, 2026-09-28: group-only trustees confirm late (`bugs.md` Bug 143), accepted.** Group bundles carry
no manifest, so a trustee who only writes in groups never confirms and export stays blocked until they send a
direct message. Re-enabling group manifests for members on this version (a capability case) was rejected; the
waiting status says instead that confirmations arrive with a trustee's next direct message.

**Addendum, 2026-09-28: "removing a trustee" means leaving anyone out, whatever their status (`bugs.md`
Bug 144).** A trustee hidden at the depth, no longer ML-KEM-capable, or deleted (lost) was left out without a
new key. The rule now lives in `ShardCustodyManager.distributionDropsTrustee`, compared against the real
recipients, and the automatic re-send never leaves anyone out: while a trustee is lost it waits for the owner,
since a re-send without them would rotate the key and break exported backups unasked.

---

## Retire per-entry splitting

**Status:** Decided 2026-09-26, built 2026-09-27.

**Context:** each vault entry is sealed under its own key (PEK), and that key could also be split among
trustees. Reconstructing a PEK only ever worked on the phone that still held the entry
(`tryFinalizeReconstruction` needed the entry's own ciphertext), where the entry was already readable; on a
new phone the entries come from the `.occbak`, which the backup key opens. The owner also had no way to ask
trustees for per-entry pieces back on the same phone. So the splitting protected nothing, while it kept a
second distribution system, a health screen per entry, and cross-depth reads (`recomputeRecoveryHealth`
opened every entry's record) alive.

**Decision:** remove it completely. Each entry keeps its own PEK under the vault key; only splitting it goes.
- **Code:** per-entry `prepareShards`, PEK rotation, reconstruction (`reconstructEntry`,
  `tryFinalizeReconstruction` and friends), status tracking (`updateShardStatus`, `markShardsLost`, the
  status-update and lost-piece drains), recovery health, and their UI (Shard Health, the Per-Entry Keys
  section, the entry detail's shard row, banner and "Manage Shards", the Vault tab's per-entry attention
  rows and split indicator, and the setup screen's entry mode).
- **Handed-back pieces:** only backup-key pieces (`label == "vault-bek-shard"`) are banked. Trustees hand
  back every piece they hold under an owner's old key, and a restore would try each per-entry group against
  the whole `.occbak`. The label is unsigned, but changing it can only make a real piece be ignored, which a
  trustee can already do by withholding it.
- **Pieces on trustees' phones are left:** nothing deletes a piece a trustee holds, and deleting on the
  trustee's side would mean acting on that unsigned label.
- **Schema, cleared this release:** `VaultEntry.shardDistributionEncrypted` stays in the model but is never
  written, and `retireEntrySplittingIfNeeded` (every unlock, idempotent) clears it on every row, deletes
  `PendingShardStatusUpdate` rows, deletes queued per-entry pieces, and orphans banked ones. **The property and
  the `PendingShardStatusUpdate` model leave the schema next release**, once every device has run the
  clean-up, so a SwiftData migration failure could only ever meet empty data.
- **The group padding filler** carries the backup-key label, so a real piece and a filler one are the same size.

**Why:** simplicity and the depth rule. The backup key is now the only split secret, every depth reads only
its own row, and the per-entry paths were the remaining reads across depths.

**Consequences:**
- Per-entry watch rows (`PotentiallyLostShard`) confirmed since the last unlock before the upgrade can't be
  told apart without opening every entry's record, so they stay; nothing reads them.
- A trustee's "held for this contact" count still includes old per-entry pieces. (The Vault tab stopped showing
  the count on 2026-10-16, `bugs.md` Bug 162; the stored rows still include them.)
- Bugs 115 and 116 (per-entry health screens) are moot.

**Full reasoning:** this conversation, 2026-09-26/27; `bugs.md` Bug 141 (which unblocked it).

**Tests:** `EntrySplittingRetirementTests` (clean-up: removes per-entry state, keeps backup-key state,
idempotent, no-op on a device that never split, runs at unlock) and `perEntryPieceNotBanked`; per-entry
tests deleted or moved onto the backup key. Full suite: 913 tests, 907 passed, 0 failed, 6 skipped (the
`KeychainMigrationSETests` baseline). Not walked through on a device: the Vault tab, entry detail and
Vault Recovery screens without their shard rows.

---

## Explain trustees before a depth's first backup-key distribution

**Status:** Decided and built, 2026-09-28.

**Context:** the backup flow explained exporting (`BackupExportEducationView`) and restoring, but nothing
explained choosing trustees: who can be one, that any k of them with the backup file can read everything, and
that removing one replaces the key. `VaultSSSEducationSheet` covered similar ground for per-entry splitting and
was never presented.

**Decision:** `BackupTrusteesEducationSheet` replaces it. The setup screen's button reads "Review" when the
current depth has no backup-key distribution yet and opens it; the sheet's "Queue for Distribution", unlocked by
scrolling to the end, queues the pieces. (First built with the screen's button reading "Queue for Distribution"
and the sheet's "I understand — Queue for Distribution"; changed after device testing, 2026-09-28.) Six sections, with the real k and n: what the backup key does, any k of
n, pieces rebuild the key and not the vault, who can be a trustee (and that confirmations come with a direct
message, Bug 143), trust carefully, and changing trustees.

**Why:** whether to show it is derived from existing state (no distribution at this depth), not a stored "seen
it" flag, which would be a per-depth trace that a layer had been set up. It reappears after a restore, which
starts without a distribution, and looks the same at every depth. It never meets the "Remove trustee?" alert,
which needs an existing distribution.

**Consequences:** an owner who sets up the backup at several depths reads it once per depth. Not walked through
on a device: the simulator can't unlock the vault.


---

## Drop an inbound message whose session ended before it was shown

**Status:** Decided and built, 2026-09-29 (`bugs.md` Bug 148).

**Context:** An inbound `.occ` is decrypted in one synchronous block (prekey burned, saved), then its
attachments are written to temp files behind an `await` before the sheet shows. If the user leaves during that
write and returns past the grace period, the PIN gate comes up before the message is shown. The prekey is gone,
so the bytes can't be re-queued for after the PIN.

**Decision:** `RootView.processInboundFile` drops the result, message or error, when the session ended while it
ran (`sessionEpoch`, advanced by `endSession()`) or the phase isn't `.unlocked`. Nothing is shown, at any depth.

**Why:** the owner accepts losing a message the user didn't wait for. The alternative, holding the decrypted
result and showing it after either PIN, was also safe: a message nobody has seen is equivalent to queued input,
and showing it after either PIN looks the same as the designed queued flow. Dropping is simpler and keeps no
plaintext in memory while the app is locked.

**Consequences:** such a message is lost with no sign to the user; the sender must resend. Deferring the prekey
burn until display, which would allow a re-queue, was not taken: on the group path it would reverse §2.2's
burn-on-open.

**Full reasoning:** `bugs.md` Bug 148, Resolution item 2.

---

## Backup recovery lives only in the Vault tab; Global Trustees retired

**Status:** Decided and built 2026-09-29 (`bugs.md` Bugs 149, 150).

**Context:** Settings › Vault Recovery duplicated the Vault tab (the backup key's status, staleness, erosion and a
link to the same setup screen) and was the one path to that screen with the vault locked (Bug 150). It also held
Global Trustees, a suggestion list whose stored value named the depth a trustee was marked at, readable without
Face ID (Bug 149). A mockup of the change was reviewed first (the "Vault Backup Consolidation" canvas).

**Decision:**
- Settings loses its Vault & Recovery section; `VaultRecoverySettings` is deleted. The Vault tab's Backup Recovery
  row gains Bug 143's hint as a second line while confirmations are outstanding ("Confirms arrive
  with direct messages", shortened after device testing showed the first wording clipped).
- Global Trustees are removed: the screen, the helpers, the pre-selection and the GLOBAL badge. A first
  distribution starts with nothing selected, at every depth.
- Every live contact's `globalTrusteeDepth` is reset to a sealed `-1` at launch; the old `GlobalShardConfig` rows
  are deleted without stamping. The field, with `shardDistributionEncrypted` and `PendingShardStatusUpdate`,
  leaves the schema next release.
- The Backup Recovery screen shows a locked state with Unlock Vault instead of navigating back on lock (replacing
  Bug 134's behaviour); nothing is seeded or decided while locked.

**Why:** one place for backup recovery, reachable only while unlocked; no stored per-contact value that names a
depth; a locked screen that can't be mistaken for an empty one.

**Consequences:** no pre-selected trustees; a duress layer has no separate suggestion list either. Not unit-tested:
the locked state and the Vault tab hint are view code, on the device-check list.

---

## Onboarding redesign: the key exchange's look, a Secure Mode page, nothing stored

**Status:** Decided and built 2026-10-01 (`v2.0.0/onboarding-redesign`). The owner chose the direction (the
"Instrument" mockup, one of three), asked for a Secure Mode page, and approved the result after a walkthrough in the
Simulator.

**Context:** The old onboarding used colours outside the app's tokens and one card layout on all five screens, and
its copy was wrong in places. It said Apache 2.0 (the licence is AGPL-3.0). It showed "Quantum Protection" on iOS
18.6–25, where ML-KEM doesn't run. It claimed "No metadata exposed", though the carrying app sees who sent a file to
whom, and when. It said keys go "via UWB", but UWB only measures distance and MultipeerConnectivity carries the keys.
It also named a legal process twice ("subpoena"; "No legal process can retrieve what was never stored"), the class
`LanguageRiskReview2026-08-01` covers, in strings it never read: its scope was Markdown.

**Decision:**
- Five dark pages over `ParticleFieldView`, in the exchange screen's language: Welcome, Meet, Send anywhere, Secure
  Mode, Vault. Continue on each, Get started on the last.
- No Skip, as before (`USER_ENGAGEMENT_FRICTION.md` M3). The Vault page stays, last: it is the no-contacts signpost
  (C1) and carries the Restore pointer ("Restore discoverability").
- The Secure Mode page shows only with the `secureMode` flag on, since it points to Settings › Security.
- The page explains and points to Settings; it doesn't start setup.
- It states the limit, in the README's own terms: "It stops someone using the app, not someone copying data off the
  phone."
- The post-quantum line names its condition (both phones on iOS 26 or later) and shows on every iOS version, instead
  of being hidden below 26.

**Why:**
- Nothing new is stored: `hasCompletedOnboarding` is still the only write, and no choice made in the flow is
  recorded.
- Naming Secure Mode is safe here, unlike in What's New, which can show at any depth. The onboarding shows only
  before `hasCompletedOnboarding` is set, before any PIN or depth exists, and nothing resets the flag. Settings and
  the README already name the feature; deniability rests on which PIN was entered, not on the feature being unknown.
- Starting setup from the page would need a PIN first, then a contact classification step with no contacts to
  classify. It would also put a second modal in the unlocked tree, where `RootView` keeps its own sheets (an inbound
  file can present at first launch).

**Consequences:** setting up Secure Mode at first launch takes a trip to Settings. The onboarding is dark in light
mode too, like the exchange screen. If it is ever made replayable from Settings, the What's New rule applies to it.
The limit sentence needs revisiting if per-layer keys ship (`Docs/v2.0.0`). Reusing `ParticleCanvas` exposed a leak on
every key exchange, fixed here (`bugs.md` Bug 153).

**Full reasoning:** this entry. `OnboardingTests` pins the page order, the Restore pointer, and a tripwire on
authority names and overclaiming words; the drawing is view code, on the device-check list.

## Accept the prekey loss on downgrade; the prekey refactor doesn't wait for the passphrase work

**Status:** Decided 2026-10-16 by the owner, after the downgrade was measured on a simulator the same day.

**Context:** Prekey Continuity D6 tied the prekey refactor to the passphrase migration's release. The premise was
that an older build can't read a migrated database at all, so a downgrade could never meet a last-resort key or a
blob prekey. That premise is false (`bugs.md` Bug 168). Core Data keeps the newer model in the store's
`Z_MODELCACHE` table, so an older build migrates the store back and drops what it doesn't know. A downgrade from
the refactor deletes every contact's prekey record. Messages sealed to those keys can never be opened, even after
upgrading again. Only TestFlight and sideloaded builds can downgrade on iOS.

**Decision:**
- Accept the loss for TestFlight and sideload users, and say so in the TestFlight notes.
- The prekey refactor doesn't wait for the passphrase work. It is merged into `release/v2.0.0` (PR #110) and
  ships in 2.0.0.

**Why:**
- Release order protected nothing, so the pairing decided on 2026-10-14 had no reason left.
- Making a downgrade lose nothing would mean moving the store for the refactor, which is new work, for a failure
  only testers can reach.

**Consequences:**
- The acceptance covers the refactor's prekey records only. For the passphrase migration, `ROLLOUT_PLAN.md` still
  proposes that a downgrade lose nothing, with a new store file, because there a downgrade would delete everything
  resealed. That is not decided. *2026-10-19:* decided for the passphrase migration; see "The passphrase
  migration writes a new store file" below.
- Which release carries the passphrase work is open. *2026-10-19:* the release after 2.0.0; see "The passphrase work
  ships in the release after 2.0.0" below.

**Full reasoning:** Prekey Continuity `DESIGN.md` §5 (D6); `bugs.md` Bug 168; `Docs/v2.0.0/ROLLOUT_PLAN.md`,
release mechanics.


## Depth keys come directly from the phrase; no key slots

**Status:** Decided 2026-10-19 by the owner.

**Context:** The passphrase rollout plan (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.1) compared two ways to key a
depth. In the spec's way, rows are sealed under `layerKey_D`, derived from the phrase and the install's Enclave
key. In the other, each depth gets a random key held in a slot that `layerKey_D` opens. Slots would let a later
change to the derivation rewrap one slot instead of resealing, and would let every install reseal before any
phrase exists.

**Decision:** Direct derivation, as `PASSPHRASE_LAYER_KEYS.md` §1 has it. No key slots.

**Why:**
- A key once wrapped under a device key stays unwrappable from older images, because nothing documents that
  deleting an Enclave key revokes an older copy (Prekey Continuity D9). So a silent reseal ahead of phrase setup
  needs a second reseal at graduation, which is what Rule 1 exists to avoid. So does raising a lowered gate, or
  replacing an exposed phrase.
- What remains is a cheaper change to the derivation later, which should be rare and can ride a planned reseal.
  It doesn't justify another key layer.

**Consequences:**
- Release order B in the plan (§7.1), a silent reseal first, drops out. The reseal runs at phrase setup.
- Changing the derivation later (the PBKDF2 count, the KDF, the Enclave step) reseals every row.
- `ROLLOUT_PLAN.md` Rule 1 stands as written.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.1; `PASSPHRASE_LAYER_KEYS.md` §1.

## The passphrase work ships in the release after 2.0.0

**Status:** Decided 2026-10-19 by the owner.

**Context:** Since 2026-10-16 the prekey refactor ships in 2.0.0 without waiting for the passphrase work, so
nothing tied that work to 2.0.0 any more. Bug 165's capability tier needs only the 2.0.0 version number. The
passphrase work is about 3–5 months of build (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §7).

**Decision:**
- The passphrase work ships in the release after 2.0.0.
- 2.0.0 ships what is merged into `release/v2.0.0` without it.
- Stage 0's groundwork and stage 1's phrase keyboard may go into 2.0.0 if they're ready. The keyboard would go
  through Bug 92's export passphrase.

**Why:**
- The prekey records and the reseal are each a large migration.
- The app sends no telemetry, so problems arrive only as user reports. In separate releases, a failure points at
  one migration.
- Holding 2.0.0 back would also hold back everything already merged for it.

**Consequences:**
- 2.0.0 adds no protection against the device-seizure case. Bug 119 stays open through it.
- Whether the passphrase work's data slices ship together in that release is still open (the owner's
  2026-10-15 lean, `ROLLOUT_PLAN.md`, release mechanics). *2026-10-29:* they ship together, in one reseal ("Slices
  ship together", below). The release is 2.1.0 ("The passphrase release is 2.1.0", below).

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §7.1; `Docs/v2.0.0/ROLLOUT_PLAN.md`, release mechanics.

## The passphrase migration writes a new store file; the old store is Rule 4's way back

**Status:** Decided 2026-10-19 by the owner. The new store file stands. **Superseded 2026-10-29 for the way back:** no
probation week, no graduation and no old PIN as a way back ("No probation week", below). *2026-11-28:* the old store
is deleted at the first cold-launch unlock after setup, every layer migrated or dropped, that opens a space with content
(4b; "The passphrase is opt-in, 2026-11-28", below).

**Context:**
- Rule 4 of `ROLLOUT_PLAN.md` keeps a way back until every phrase has been entered correctly a few times over
  about a week.
- Bug 168 showed that an older build migrates a newer store back to its own schema, dropping what it doesn't
  know. In the same store file, a downgrade would delete everything resealed.
- Keeping the way back by wrapping the new depth keys under a device key would leave older images able to open
  them for good. That is the reasoning that ruled out key slots the same day.

**Decision:**
- **A new store file.** The reseal writes the migrated data to it, under phrase-derived keys only.
- **The old store stays until graduation,** with its keys (the local DB Enclave key and the keychain random; see the
  2026-10-24 note below) and
  the PIN verifiers inside it.
- **The way back.** A phrase forgotten during the week can be bypassed with the old PIN, which opens the old
  store as it was at setup. Changes made since are lost, and the screen says so.
- **Graduation** deletes the old store, its keys and the Secure Mode PIN key together.

**Why:**
- No new key is ever stored where the passcode alone can reach it.
- An image taken during the week shows the old store, which is exactly as exposed as all data is today, and
  a new store that needs the phrases.
- The same file also makes a downgrade lose nothing. During the week an older build finds the old store as
  it was at setup.

**Consequences:**
- A phrase forgotten during the week loses that week's changes.
- Two stores sit on disk for the week.
- Still open: what a newer build does with a store an older build wrote to in the meantime. *2026-10-29:* a
  downgrade after migration is not supported ("Downgrade after the passphrase migration is not supported", below).
- *2026-10-24, after Bug 171's fix (#123):* the keychain random is tier U's `r_U`, which shard custody, the restore
  buffer, the PIN-verifier wrap and compose staging also use. Graduation deletes the local DB Enclave key, which
  leaves the old store unreadable, and `r_U` only once nothing else uses tier U.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.2; `ROLLOUT_PLAN.md` Rule 4 and "A downgrade loses
nothing"; `bugs.md` Bug 168.

## Installs with no lock migrate too, with an empty phrase for depth 0

**Status:** Decided 2026-10-19 by the owner.

**Context:** The 2026-10-15 storage design (`PASSPHRASE_LAYER_KEYS.md` §2) didn't say what an install with no
app lock does. Such an install has only depth 0, since Secure Mode needs a lock. It could stay on today's store
until a lock is turned on, or migrate with everyone else.

**Decision:**
- **Every install migrates in the passphrase release.** Depth 0's key on an install with no lock is derived
  from an empty phrase, with the install's salt and Enclave key. *(2026-11-28: an install made before 2.1.0 migrates
  only when it opts in, or turns the lock on; nothing moves at the update. "The passphrase is opt-in, 2026-11-28",
  below.)*
- **No probation week for these installs.** With no phrase to forget, the old store and its keys are deleted
  once the reseal checks out.
- **Turning a lock on later** reseals depth 0 under the new phrase, through the same path.

**Why:**
- Staying behind would keep two data layers in the code, old per-field encryption and new padded blobs,
  possibly for good, with every contact feature written for both.
- One format means the old one's code can eventually be deleted.
- A depth-0-only install is the reseal's simplest case.

**Consequences:**
- Every install goes through the reseal, including those that never set a lock. It is the riskiest operation in
  the app (Bugs 75–78, 138).
- An install with no lock keeps today's protection: the empty phrase opens it for anyone with the passcode.
- Every install eventually loses the old keys, so their absence says nothing about a lock (`PASSPHRASE_ROLLOUT.md`
  §3.2).
- *2026-11-28 (opt-in):* the reseal and the loss of the old keys now come only when an install opts in, at 4b's
  unlock, so the keys' absence says the install opted in, which the lock screen shows anyway: a stated limit (gap 2,
  "The passphrase is opt-in, 2026-11-28"). An install made on 2.1.0 starts on the new store under the empty phrase.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.4.

## Depths a coercer created are dropped at phrase setup, with the contacts they created

**Status:** Decided 2026-10-19 by the owner. *2026-10-29:* kept, at migration only; after it a coercer-created space
is just another space ("The coercion gate under independent spaces", below). There is no probation week, so the
consequence below no longer applies.

**Context:** `reEnablePIN`'s Bug 37 path turns an unknown PIN entered at a lowered gate into a new layer. So some
installs reach the passphrase release with depths whose PINs only a coercer knows. Phrase setup needs every
depth's phrase in one sitting (`ROLLOUT_PLAN.md` Rule 2), and the real user can't give these.

**Decision:**
- **Drop those depths at phrase setup,** as `forceDeactivateForRecovery` drops every layer today.
- **Delete the contacts they created with them,** orphan-in-place.

**Why:**
- They hold only what a coercer created.
- After the release no PIN works for anyone, so a returning coercer's dead PIN shows nothing.
- The contacts have to go too. Under the 2026-10-15 storage, a contact created at a duress depth is hidden from
  the depths above only through that depth's origin list. Without the list it would appear in the real user's
  contact list, which `Non-Safe-Sender-Rejection-Is-A-Duress-Detection-Oracle.md` rules out.

**Consequences:**
- During the probation week the old store still opens with that PIN, as it was at setup (Rule 4's way back).

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.3 and §3.1.

## Lock off and lock on behave identically at every depth and on every install

**Status:** Decided 2026-10-19 by the owner. **Superseded in part 2026-10-29:** the rule and lock-off for everyone
(7a) stand. The refusal at the real depth (7b) and the new depth at lock-on (7c) are replaced: lock-off is allowed in
every space with one warning, and lock-on reseals the current space under a new phrase ("The coercion gate under
independent spaces", below). So the consequences about added depths and their removal no longer apply.

**Context:** Under coercion, Secure Mode lets the user turn the lock off at a duress depth (`disablePIN`). The app
then opens straight into the decoy, as it would for an ordinary user who turned their lock off. Turning it back on
with an unknown PIN makes a new layer (`reEnablePIN`, Bug 37). A PIN never locked any data, so these were screen
changes. A phrase does lock the data. So lock off has to keep the depth's key where the app can reach it without
the phrase, and a new phrase means a new key.

**Decision:**
- **The rule.** Lock off and lock on must behave identically at every depth and on every install, Secure Mode or
  not: the same screens, the same time, the same Settings afterwards, the same changes on disk.
- **Lock off is kept, built one way for everyone.** It stores the current depth's key under a device-only key.
  The container for that key exists on every install, filled with random bytes when unused.
- **At the real depth, while duress depths exist, lock off is refused.** The user removes Secure Mode first.
- **Lock on in a decoy creates a new depth below it.** It must take the same steps and time, and show the same
  contacts, as an ordinary install's lock-on. How is open.

**Why:**
- Any difference a coercer can observe identifies duress.
- Lock off at the real depth would leave the real data open to anyone with the passcode. A coercer is never at the
  real depth without its phrase, so refusing there is never observed.
- With keys derived directly from the phrase, the parent depth's chain copy can't follow a changed key. So a new
  phrase has to be a new depth.

**Consequences:**
- Images taken while a depth's lock is off can open that depth until it is resealed.
- Each lock-on in a decoy adds a depth. Removing unwanted ones is decision 9 of the rollout plan, open.
- Making a decoy's lock-on match an ordinary lock-on is open design work.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.3.

## Phrase setup in a decoy is real for that decoy; a decoy with its lock off migrates like an install with no lock

**Status:** Decided 2026-10-19 by the owner. *2026-10-29:* kept, with the old store waiting until every layer has
migrated ("Setup in a duress layer", below); lock-on creates no depth, so the last consequence is moot. *2026-11-28
(opt-in):* setup starts only from Migrate Now, and a forgotten decoy phrase can be dropped with "I don't remember it:
drop that layer", the same choice at every depth. A layer with its lock off gets no offer and migrates when the real
user opts in ("The passphrase is opt-in, 2026-11-28", below).

**Context:**
- Every lock user is asked to set up a phrase (`ROLLOUT_PLAN.md` Rule 3), and the prompt must behave the same at
  every depth.
- A coercer at a decoy can demand that setup finish.
- Rule 2 wants every depth's phrase in one sitting, which only the real user at the real depth can give.
- A decoy whose lock was turned off looks to a coercer like an install with no lock.

**Decision:**
- **Setup started in a decoy sets up that decoy for real:** its phrase, and the data it can see, in the new store.
  The real user finishes the other depths later from the real depth, typing the decoy's phrase again. This is an
  exception to Rule 2.
- **A decoy with its lock off migrates silently, like an install with no lock,** and its key stays under a
  device-only key. The real user gets back by turning the lock on and using the lock screen, then finishes
  setup.

**Why:**
- A setup a coercer can't complete, or one that leaves the install looking unset in an image taken right after,
  identifies the decoy.
- Until the real user finishes, the old store opens with the passcode, as all data does today, so the window
  loses nothing.

**Consequences:**
- Comparing images over time shows that more was set up later. That is the repeated-images leak the spec already
  lists as open (Bug 120).
- The real user has to learn a phrase that was shown under coercion.
- The depth created by turning the lock on in 8b's path has to be removed later (removing a depth, open).

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §3.1.

## Any depth can remove the depths below it; their data becomes unopenable

**Status:** Decided 2026-10-19 by the owner. **Superseded 2026-10-29:** there is no remove action, and Erase All Data
erases the current space only ("Removing a space", below). Kept for the reasoning.

**Context:**
- Today "Deactivate Protection" removes a layer and every layer below it, and orphans their vault entries.
- It is offered only at the real depth or at a coercer's home depth (`coercerBaseDepth`).
- The 2026-10-15 storage drops absolute depth numbers (requirement 1), and each depth holds the keys of the
  depths below it.
- Phrase setup and the lock-on path (7c) can leave depths the real user wants gone.

**Decision:**
- **9a.** Any depth can remove the depths below it, and removing one removes everything below it. No depth removes
  itself or anything above it.
- **9b.** The removed depths' header slots go back to filler, and the depth above drops their key. Rows sealed only
  under those keys become unopenable and read as deletions. The contacts those depths created are deleted.

**Why:**
- The option behaves the same at every depth, so it shows a coercer nothing. A decoy with nothing below it looks
  like an install without Secure Mode.
- Deleting the created contacts follows from origin lists: without the removed depth's list they would surface at
  the depths above.

**Consequences:**
- Removing a depth erases what was reachable only through it, for good.
- It still shows across images, as creating a depth does (spec §2, 2026-10-15, open).

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §5.

## Phrase setup is required at the first unlock after the update

**Status:** Decided 2026-10-19 by the owner. **Reversed 2026-11-28 by the owner:** the phrase is opt-in (below, "The
passphrase is opt-in, 2026-11-28").

**Context:**
- After the passphrase release, a lock user who hasn't set up a phrase stays on the old store with the PIN, at
  today's protection.
- `ROLLOUT_PLAN.md` Rule 3 allows an opt-in period only if it is short, because early adopters mark themselves.
- Options considered: about two weeks of "Later" and then required; required at once; no deadline.

**Decision:** Setup is required at the first unlock after the update, with no "Later".

**Why:**
- No opt-in period means nothing marks an early adopter.
- No install keeps the PIN path beyond the probation week, so the old lock path can leave the code.
- Images taken over time show no difference between users who set up early and those who set up late.

**Consequences:**
- After the update, a lock user can't use the app until setup and its learning steps are done, even at a bad
  moment. The learning steps have to be quick enough for that.
- A decoy behaves the same way (setup in a decoy, decided the same day).

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §3.2.

## Phrases are 7 words from the full EFF list

**Status:** Decided 2026-10-19 by the owner.

**Context:** Phrases are typed on an in-app letter keyboard (`Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §2). Three lists
were compared:
- the full EFF list (7,776 words): 7 words, about 34 taps, with a suggestion bar;
- one word per 4-letter prefix (3,745 words without the hyphenated ones): 8 words, 4 letters each, blind entry;
- one word per 3-letter prefix (1,373 words): 9 words, 3 letters each, blind entry.

**Decision:** The full list, 7 words, as `PASSPHRASE_LAYER_KEYS.md` §4 assumes. The 4 hyphenated words are skipped
when generating.

**Why:** Memorising is the larger burden, at 7 words per depth. The full list asks for the fewest. All three
options are far beyond guessing once every guess needs the Enclave. *Correction 2026-10-24:* Bug 171 showed the
  spec's construction doesn't put the Enclave in every guess (`PASSPHRASE_LAYER_KEYS.md` §1, D2, open). The comparison
  still holds: spec §4 sizes 7 words with PBKDF2 to stand without the Enclave.

**Consequences:**
- Typing needs a suggestion bar from the third letter, because a prefix can match up to 85 words. The bar shows
  candidate words on screen, so a camera in view can see what is typed. Whether the bar can be hidden is decision
  13 of the rollout plan, open. *2026-10-19:* decision 13 dropped the bar; see the next entry. *2026-11-28:* a
  word list of up to 16 replaces it ("The phrase entry screen", below).
- Bug 92's 6-word export passphrase keeps its 77.5 bits.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §2.1–§2.4.

## The phrase keyboard has no suggestion bar; VoiceOver behaves as in iOS password fields

**Status:** Decided 2026-10-19 by the owner. *2026-11-28:* the no-suggestion-bar and no-visual-feedback parts are
superseded by "The phrase entry screen: a keyboard, then a word list, 2026-11-28" (below). VoiceOver and the
shielding guidance stand.

**Context:** With the full EFF list, a 3-letter prefix still matches a median of 12 words, and up to 85. A
suggestion bar from the third letter would let the user tap the word. The keyboard is the app's own, so iOS's
behaviour for password fields doesn't apply on its own.

**Decision:**
- **No suggestion bar.** A word completes itself once its prefix is unique, and letters that can't continue a list
  word are disabled.
- **No visual feedback on a tap,** haptics only. Committed words show as dots.
- **VoiceOver** behaves as it does in iOS's own password fields. The setup screen suggests headphones to VoiceOver
  users.
- **The setup screen tells the user to shield the screen** while typing.

**Why:**
- The bar saves about 3 taps a phrase (34 against 37).
- It puts whole words on screen, which are readable from further away and on poorer video than taps on keys.
- No keyboard stops a camera that can see the keys, so shielding is the user's part.

**Consequences:**
- About 37 taps per 7-word phrase.
- VoiceOver users hear keys read aloud unless they use headphones.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §2.1–§2.2.

## Duress phrases are rehearsed through a monthly in-app prompt and a Settings entry

**Superseded 2026-10-29 by the owner:** no rehearsal feature. Users type the real phrase at every device-lock return, and a forgotten duress phrase loses only decoy content. No prompt, no Settings entry, no stored date. The entry below is kept as the record.

**Status:** Decided 2026-10-19 by the owner.

**Context:**
- The real phrase is typed at every unlock. Duress phrases may go unused for months, and an unused phrase is
  forgotten.
- A forgotten duress phrase leaves the decoy unreachable when it is needed.
- Notifications are forbidden (`OSTraceTests`), so any reminder has to appear inside the app.

**Decision:**
- **A prompt about monthly at unlock,** with "Later": "Rehearse your other phrases."
- **A "Rehearse phrases" entry in Settings.**
- **The check.** Each depth rehearses the phrases of the depths below it, without changing depth.
- **What it stores.** The last-rehearsed date is one ordinary row in the general pool, sealed under that depth's key.

**Why:**
- The prompt keeps duress phrases usable without relying on the user to remember to practise.
- It behaves the same at every depth. A depth with nothing below it never prompts, like an install without
  Secure Mode.

**Consequences:**
- One more stored row per depth that has depths below it, written about monthly.
- The user types duress phrases in front of whoever is present when they choose to rehearse.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §2.5.

## Per-install keys stay in the keychain; Erase All Data deletes the share staging key

**Status:** Decided 2026-10-19 by the owner.

**Context:** iOS keeps an app's keychain items after the app is deleted, so Occulta's keys and their creation dates
outlive an uninstall (`bugs.md` Bug 170). CryptoKit Enclave blobs in files inside the app's container would be
deleted with the app, as prekeys' blobs are under Prekey Continuity D9. Separately, Erase All Data doesn't delete
the share staging key.

**Decision:**
- **15a.** The passphrase work's new per-install Enclave key is a keychain item.
  *Reversed 2026-12-03 by the owner ("The passphrase design's open decisions, 2026-12-03"): an Enclave blob in the
  app container beside the store, so nothing of it outlives the app and nothing dates the opt-in after a deletion.*
- **15b.** The identity key stays in the keychain.
  - *Revisited 2026-11-05 (`bugs.md` Bug 196, stage 2):* there is still one identity key per install, in the keychain. For a
    pairing made with pair keys it is no longer the long-term agreement key or the key that signs that pairing's slots and
    challenges: each such pairing has its own Enclave key pair. It stays the pseudonym, the in-person hash check, `Key.owner`,
    the continuity check, and the key for backup pieces, signed attributes and the Sign tab. Under spaces, one person paired in
    two spaces still shares an identity key across records, so linking by it is unchanged; their long-term slots and signatures
    no longer work across spaces. Pair keys are Enclave blobs in the app container, so they go with the app, while the keychain
    identity key survives a reinstall.
- **15c.** The keys graduation retires (the local DB key and its random component, which is shared with other
  tier U keys since Bug 171's fix, 2026-10-24; the Secure Mode PIN key; the
  vault key) aren't moved first. *(There is no graduation since 2026-10-29; they go at 4b's unlock, 2026-11-28.)*
  *(2026-12-09: the random component, `r_U`, stays; the space keys use it. "One derivation for every lock type,
  2026-12-09".)*
- **15d.** Erase All Data deletes the share staging key, which stays a keychain item.

**Why:**
- Moving the identity key means a new identity, which strands every contact (Bug 82). Keeping it in the keychain
  also lets a reinstall keep the identity.
- Moving the retired keys would need a migration of its own, for keys about to be deleted.
- The new key follows the others.
- The share key's survival of an erase is a plain defect, and fixing it doesn't depend on the passphrase work.

**Consequences:**
- Deleting the app still leaves per-install keys and their creation dates, which show the app was set up and when.
- ~~Open, needs a decision (Bug 170): the legacy keychain prekeys, whose tags name contacts, and the shard custody key (stage 5).~~
  *Decided 2026-11-15:* stage 4 deletes the legacy keychain prekeys once their blobs verify, and stage 5 derives the
  custody key from the space key and deletes its item ("The passphrase design's open items, 2026-11-15"). Older keychain
  images keep the prekey tags, a stated limit (2026-11-27).
- The erase fix can ship in 2.0.0. *2026-10-19:* built and merged in PR #118, with #119's sweep of unread
  `inbound/` handoffs.

**Full reasoning:** `bugs.md` Bug 170; `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §6.

## Fix Bug 171 on every iOS version, and add ML-KEM on iOS 26+

**Status:** Plan adopted 2026-10-21. D1, D6 and the `identifier` question are the user's. Everything else here is recommended; open, needs a decision. Stages 1, 1b, 2, 3, 4, 5, 6, 7 and 8 are built, and the bug is fixed on the Simulator with the items under "What stays open" in `bugs.md` Bug 171 not decided or not done; after Stage 2 an upgraded install's local DB, shard custody and restore buffer data are under the Enclave-bound keys, after Stage 3 its PIN verifiers are wrapped under a key that needs `r_U`, and after the first vault unlock following Stage 4 the vault's per-entry keys and backup keys are under a key that needs `r_B`. After Stage 5 a share session is staged under a key that needs `r_S`, and, on iOS 26+, the Enclave's ML-KEM secret. After Stage 6 a device that was below iOS 26 at the first reseal is upgraded to the hybrid form at its first launch on iOS 26+.

**Context:** Seven symmetric keys are `HKDF(ECDH(enclave_priv, G) …)`. ECDH against the generator G is d·G = Q, the key's own public point, so each is a function of Q and the Enclave never takes part (`bugs.md` Bug 171, `EnclaveGeneratorECDHTests`). The fix gives each key an input that needs the Enclave and a post-quantum-safe secret of its own access tier, and moves existing data over with no loss, no new forensic tell, and nothing a coercer can use. Ciphertext already copied with Q stays readable; no option changes that.

**Decision (the user's, 2026-10-21):** D1, the quantum question.
- Every iOS version gets the same fix: term 1, ECDH against a compiled-in nothing-up-my-sleeve point P, and term 2, a 32-byte Keychain secret per access tier. No OS-version split in them.
- iOS 26+ also gets term 3, an Enclave ML-KEM secret, for all three tiers (device unlock, biometry or passcode, share staging).
- Below 26, a keychain dump that holds Q and the tier secret, analysed later with a quantum computer, stays open, needs a decision, until the device reaches 26 or the passphrase ships. *(2026-11-28: the phrase is opt-in, so "or the install opts in".)*

**Recommended, not decided** (the plan's numbering; each stays open until the user decides it, and any can be overridden at a stage review):
- **D2. The layer-key "Enclave in every guess" requirement.** Drop it and keep the ECDH(d, P) device-binding term. The spec already sizes 7 words with PBKDF2 to hold with the Secure Enclave broken, and the alternative (a hash-to-curve peer) is bespoke crypto with no independent review. Update `PASSPHRASE_LAYER_KEYS.md` and `HARDENING_STEPS.md` step 2. *Decided 2026-10-29 by the owner, as recommended ("The Enclave does not take part in every phrase guess", below).*
- **D3. One root per tier.** Keep today's Enclave keys, with one Keychain secret per tier (tier U reuses the existing `local.db.random.key.occulta`). Consolidating Enclave keys buys nothing measurable and adds keychain churn.
- **D4. Whether an image alone yields Q.** Run it on the Simulator, done (`bugs.md` Bug 171, "Where Q sits at rest"): no cleartext column holds Q, only SHA-1(Q). A device answer needs extraction tooling we don't have, so it stays open.
- **D5. P as a compiled-in NUMS constant, or a stored per-install point.** The constant: it needs no storage, no integrity protection and no scalar.
- **D6. Downgrade.** Decided by the user, 2026-10-21: accept it for TestFlight and sideload, as Bug 168 did, and say so in the TestFlight notes. A new store file would keep an old-key copy that any Q-holder can read for as long as it exists.
- **D7. Sequencing.** Fix all seven keys in 2.0.0. The passphrase release isn't built, and its storage design (spec §2) isn't decided. Key slots were decided against on 2026-10-19.
- **D8. Vault rewrap timing.** At the first vault unlock. The window until then, with the per-entry keys still under the legacy vault key, is open, needs a decision.
- **D9. Removing the v1 read path.** Keep it, migration-only: App Store updates jump straight to the newest version, so removing it loses data for installs that skipped versions.

**Also decided by the user, 2026-10-21:** `Contact.Profile.identifier` stays byte-identical on every row, along with every record that stores it as a value. For contacts imported from the address book its plaintext is the iOS Contacts entry ID, so a holder of Q can still link each imported contact to its address-book entry until the passphrase migration reseals each contact as one record. Open, needs a decision. The migration's part is tracked in `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §4, stages 4 and 5 and decision 20.

**Stage 2 rule (the plan, at the Stage 2a review; recommended; open, needs a decision): the keys follow the epoch.** The three tier U accessors return the Enclave-bound derivation only once `AppLayerConfig.keyEpoch` exists, and the legacy one before, decided once per process by the launch sequence after the reseal. The alternative, switching the keys as soon as the code ships, writes over data it can't read whenever the pass aborts (a background launch with the device locked, a missing secret, a failed read-back): prekey records, restore slots and `ReconstructShard` rows are the known cases. The cost is that an aborted pass leaves the session on the legacy keys until the next launch.

**Decided by the user, 2026-10-22 (Stage 2c): a launch whose reseal stopped partway is blocked.** When the tier U pass committed at least one batch and ended without its epoch (a failed save, a read-back that fails partway, an abort partway), the store is a mix of both keys while the process is on the legacy ones, and the session would read what it can and write over what it can't. The launch reports `blocked`, runs nothing after the pass, and the app shows a neutral storage-error screen in place of the PIN prompt ("Occulta couldn't finish updating its data. Make sure the iPhone has free storage, then reopen the app."), with no retry button. The next launch finishes the pass. Not blocked: a pass that stopped before it wrote anything (a locked device, a missing secret), where the store isn't mixed and the app runs on the legacy keys; and a kill, which never reports. The screen comes before any PIN, so it is the same at every depth, it writes nothing, and its words name no keys, encryption, PIN or Secure Mode. This replaces the earlier recommendation, which let the session run with the committed fields reading as empty.

**Decided by the user, 2026-10-23 (Stage 8): the compose staging key.** PR #122 added an eighth affected key, `ShareStagingKeyManager.deriveComposeStagingKey()`: ECDH against G on the share staging key, with its own HKDF info, which seals the attachments staged for a group or a key-less contact in the app's `tmp/` and `Drafts/`. (1) **No reseal and no legacy fallback:** the key was only ever in dev builds, so files sealed under release's derivation are not carried over. (2) **It moves to the app-only tier, tier U, not to share staging:** compose runs only in the app and its files live in the app's own container, and tier U already has Stage 6's pending-record upgrade. The key is the local DB Enclave key and `r_U` with its own info string, in the form of tier U's record, and it exists only in a process whose tier U keys are Enclave-bound: otherwise imports are refused, never staged in plaintext. The Stage 6 upgrade reseals the draft attachments sealed under the classical compose key to the hybrid one before it commits.

**Why:** The tier secrets are symmetric, so a quantum computer gets only Grover's speed-up against them, and ECDH against P is the same Enclave call as today with a different peer, so no Enclave key is added or replaced. ML-KEM on 26+ closes the keychain-dump case there with an Enclave blob a dump can't use.

**Consequences:**
- Every affected key needs a one-way reseal of what is sealed under it, with the migration plan and tests each stage carries.
- Devices below iOS 26 reseal once into the classical form, and once more into the hybrid form if they reach 26 later.
- The tier secrets are never created by a read. A missing one is nil, a loud failure, once data is sealed under it.

**Full reasoning:** `bugs.md` Bug 171 (Fix, with the stages; Guard).

## Passphrase storage: independent spaces, not the 2026-10-15 design

**Status:** Decided 2026-10-29 by the owner, from the brainstorm of 2026-10-27 to 29. Closes `PASSPHRASE_ROLLOUT.md` decision 1. Reopens 7b, 7c, 7d, 8a, 9a, 9b, 14 and Rules 2 and 4 of `ROLLOUT_PLAN.md`, which assumed a depth hierarchy; each is decided again one by one.

**Context:** The 2026-10-15 storage gave each depth a header slot with a canary, a chain to the depth below, a shared key and origin lists. The brainstorm argued that a per-space record is countable once its format is known, and that a pool readable by every space lets a coercer subtract it from the duress view.

**Decision:** A space is a key plus whatever rows decrypt under it. No canary, no chain, no shared key, no common pool, no depth numbers. A fresh phrase opens nothing, on every install. An empty duress space is acceptable. KDF input is word indices. Deletion crypto-shreds rows into noise. Phrases stay app-generated, 7 words, optional (empty phrase for no-lock installs; *2026-11-28: for installs made on 2.1.0, since an older install stays on today's store until it opts in*). No typo checksum and no retype before the first write (decided 2026-10-29): a mistyped phrase opens an empty space, and what is written there is reachable only by typing the same typo. The identity key stays in the keychain.

**Consequences:** A decoy goes stale unless it is used. The app keeps no list of spaces, so anything that enumerated depths (the lock-off refusal, dropping coercer-created depths, removing depths below, rehearsal of phrases below, "every phrase proven") is decided again.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` §1.5.

## No probation week: the old store goes once the reseal is verified

**Status:** Decided 2026-10-29 by the owner. Supersedes Rule 4 of `ROLLOUT_PLAN.md` and the way-back design of `PASSPHRASE_ROLLOUT.md` §1.2 and §3.2 (decision 4 of 2026-10-19), which kept the old store, its keys and the PIN for about a week.

**Context:** Under independent spaces the app keeps no list of spaces, so a per-space progress record would be a record only spaces have (decision D), and an empty duress space has nothing to prove a phrase against. The week also leaves the old store as exposed as today's data. Keeping old data until the new is verified is normal practice, but holding it for days pending proof of recall is not.

**Decision:** The setup ladder is the only check. The reseal still writes a new store file. Once it has been verified the old store and its keys are deleted, as for an install with no lock. No "use my old PIN", no progress ring. *Changed 2026-11-28 (gap 3, 4b):* the old store is deleted not at verification but at the first cold-launch unlock after setup, every layer migrated or dropped, that opens a space with content, on every install; until then the old data opens as it does today ("The passphrase is opt-in, 2026-11-28", below). The rest stands: no progress record, ring or old-PIN option.

**Consequences:** A phrase forgotten after setup loses that space's data for good, and the setup copy has to say so. The rehearsal prompt (decision 14) becomes the only reminder, and is decided again. What a newer build does with a store an older build wrote to (decision 18) is still open. *Both decided 2026-10-29:* no rehearsal feature, and a downgrade after migration is not supported (below).

## Setup in a duress layer: the old store waits for the real layer

**Status:** Decided 2026-10-29 by the owner. Keeps decision 8a of 2026-10-19 with one change forced by the end of the probation week.

**Decision:** Setup started in a duress layer at migration time is real for that layer. The old store and its keys are deleted only after every layer in its PIN list has migrated, and the real user finishes the real layer later. Until then the real layer is as exposed as today. This is a state of the migration only, not stored in the new store. 8b (a layer with its lock off) follows the same rule. Rule 2 stands for the migration.

**Why:** With no probation week, deleting the old store when one reseal verifies would destroy the real layer's data after a decoy-side setup.

*2026-11-28 (opt-in):* kept, with a "drop that layer" choice, the same at every depth, so the migration can finish when a decoy's phrase is forgotten; the old store waits for every layer migrated or dropped, then for 4b's unlock ("The passphrase is opt-in, 2026-11-28", below). ~~The lock screen while both paths exist is left to stage 6.~~ *2026-12-03: "Use an old PIN" on the lock screen of every install made before 2.1.0 that has opted in, and only the real depth can finish the migration ("The passphrase design's open decisions, 2026-12-03").*

## The coercion gate under independent spaces: lock-off for everyone, with one warning

**Status:** Decided 2026-10-29 by the owner (7b). 7c and 7d follow from it and from the independent-spaces decision. Supersedes 7b, 7c and 7d of 2026-10-19.

**Decision:** Lock-off is allowed in every space and on every install, with one warning that is the same everywhere: anyone who unlocks the phone will open this data. The space's key is stored under the device-only key (7a). While the lock is off no phrase is asked, so the user's other spaces can't be opened until the lock is turned on again. Lock-on reseals the current space under a new phrase, as an ordinary install does. Coercer-created layers are dropped at migration only, with the contacts they created.

**Why:** The app keeps no list of spaces, so the refusal "while duress depths exist" can't be evaluated, and refusing on a guess would make spaces behave differently.

## Removing a space: no action; Erase All Data erases the current space only

**Status:** Decided 2026-10-29 by the owner. Supersedes 9a and 9b of 2026-10-19. The install-wide keys stay (decided the same day, below).

**Decision:** Independent spaces share no keys, so no space removes another, and there is no "remove space" action. Deleting content crypto-shreds it, so emptying a space removes it. Erase All Data erases only the space it is run in, because one forced from a duress space must not delete the real space's data.

**Install-wide keys, decided 2026-10-29:** Erase All Data used to delete the identity key, the tier secrets, the Secure Enclave keys and the share staging key (`Manager.App.eraseAllData`). Deleting the first three from one space would break every other space, so they stay. Erase clears the space's rows and the share-staging container and key, which are transient. There is no in-app full wipe, because the app can't tell a coerced wipe from a real one without a record only the real space has; a full wipe is the iPhone's own reset, and the copy says so. The old identity key in the keychain after an erase stays as Bug 170 has it.

## The vault: its own key from the space key, with an on-screen Face ID gate

**Status:** Decided 2026-10-29 by the owner. Closes 11a and 11b of `PASSPHRASE_ROLLOUT.md`.

**Decision:** Each space's vault key is derived from the space key with a vault-only label (11a). Opening the vault asks for Face ID on screen with no key behind it (the cheaper form of 11b). No Face ID Enclave key is mixed in.

**Why:** It isolates each space's vault and lets one be erased on its own, with no new keychain item (Bug 170). The gate stops weaker attackers only, since this adversary can compel Face ID.

## The Enclave does not take part in every phrase guess (D2 of Bug 171)

**Status:** Decided 2026-10-29 by the owner. Closes decision 16 of `PASSPHRASE_ROLLOUT.md` and D2 of the Bug 171 plan. `PASSPHRASE_LAYER_KEYS.md` §1 and `HARDENING_STEPS.md` step 2 still need updating.

**Decision:** Drop the requirement that the Secure Enclave take part in every guess, which the spec's construction doesn't meet: the Enclave term is a constant, so after one call on the phone guessing can continue offline. Keep the `ECDH(d, P)` device-binding term. Strength rests on 7 words through PBKDF2.

**Why:** 7 words with PBKDF2 are already sized to hold without the Enclave (spec §4). The alternative needs hash-to-curve, which CryptoKit lacks, so bespoke crypto with no independent review.

## Downgrade after the passphrase migration is not supported

**Status:** Decided 2026-10-29 by the owner. Closes decision 18 of `PASSPHRASE_ROLLOUT.md`.

**Decision:** Once migration has finished the old store is gone, so an older build finds no data and starts empty; the new store stays for the next update. The release notes say so. The one window is the migration state of 8a, where the old store lasts until every layer has migrated.

**Why:** Keeping the old store as a way back contradicts dropping the probation week. Same stance as D6 of Bug 171 and Bug 168.

*2026-11-28 (opt-in):* the loss is accepted, as on 2026-10-16, with a line in the TestFlight notes; only TestFlight and sideloaded builds can downgrade. The window is longer now: an install that hasn't opted in keeps today's store, which an older build still opens, and so does one that has, until 4b's unlock ("The passphrase is opt-in, 2026-11-28", below).

## The passphrase release is 2.1.0; Bug 170's leftovers stay in Bug 170

**Status:** Decided 2026-10-29 by the owner. Closes decisions 17 and 19 of `PASSPHRASE_ROLLOUT.md`.

**Decision:** The release after 2.0.0 is 2.1.0: `release/v2.1.0`, with `v2.1.0/` feature branches. The legacy keychain prekeys and the shard custody key stay tracked in Bug 170, with no passphrase-plan decision. *Decided there 2026-11-15:* stages 4 and 5 remove both ("The passphrase design's open items, 2026-11-15").

## Slices ship together; a file for a contact in another space is treated as corrupt

**Status:** Decided 2026-10-29 by the owner. The screen in (2) is the not-found message decided 2026-10-31 (below).

**Decision:** (1) The data slices (vault, contacts, remaining records) move to the new store together, in one reseal at phrase setup (release order A). (2) The app ignores a bundle whose blinded sender tag matches no contact in the open space, with the same screen, wording and timing as for a corrupt or misaddressed file. No notice is shown.

**Why:** (1) With no probation week the reseal is the one-way step, so it runs once. (2) A notice for a contact the open space can't see would reveal that the contact exists.

## Bug 120 under independent spaces: a stated limit, not fixed

**Status:** Recorded 2026-10-29 by the owner. Still open in the register, needs a decision. *2026-11-27, by the owner:* kept open, needs a decision; no fix is known ("The passphrase design's remaining questions, 2026-11-27").

**Decision:** A duress space protects against one image, not a series, and the setup guidance (step 16) says so. In one image and with no phrase the design fixes per-type row counts (one sealed blob per contact), row sizes (a few fixed sizes, noise rows included; *2026-11-02: one size*) and space tags (none), and writes every change as "append a new row, shred the old" *(changed 2026-11-01: an edit rewrites the row in place; see below)*. Rows a surrendered space can't open changing between images are not fixed. The append-only log stays a possible later release, not planned.

**Why:** Noise rows don't close it. A key that recognises noise lets its holder count the real unopenable rows, and without one a duress session can't tell noise from real rows, so rewriting them could destroy real data. Independent spaces drop the chain, so no space can reseal another's rows.

**Full reasoning:** `bugs.md` Bug 120, "Re-examined 2026-10-29".

## No per-row key header; photos in their own table, found by ID

**Status:** Decided 2026-10-29 by the owner. Replaces the brainstorm's per-row key header. ~~The photo table's noise rows and size buckets are open, needs a decision,~~ *(decided 2026-11-02: one size, no noise)* and the unlock cost is an estimate to be measured on a device. **Changed 2026-11-15 for photos:** they are ordinary records in the one small-records table, whose noise covers them, and unlock opens them too, dropping each photo's plaintext once its type is read; the photo table goes ("The passphrase design's open items, 2026-11-15"). The unlock threshold was decided 2026-11-24.

**Decision:** Unlock trial-decrypts the contact and group records whole, since they are text-only sealed records of a few KB. Photos live in their own table, one sealed row each, linked only by row IDs listed inside the sealed contact record. A photo row names no contact. Unlock never reads them, and a retired photo is shredded like any deleted row. Vault entries keep their wrapped entry key as the cheap check. A 16-byte locator tag per row stays as the fallback if a device measurement shows unlock is too slow.

**Why:** A clear photo-to-contact column would make an unopenable contact with photos attached visibly real. Text-only records are cheap to decrypt whole, so a header adds format for no measured gain. The photo table shows how many photo rows exist but not whose or which are active, and noise rows in the same size buckets keep the total from tracking real photos.

## A hidden contact's bundle is refused, with the same message as a deleted contact's

**Status:** Decided 2026-10-31 by the owner. Not implemented. Replaces the 2026-08-13 decision in `Docs/Bugs/v1.10.0/Non-Safe-Sender-Rejection-Is-A-Duress-Detection-Oracle.md` ("the flow is left exactly as it is"), and closes `PASSPHRASE_ROLLOUT.md` §8, item 24.

**Decision:** At a duress depth, a bundle whose sender is a contact hidden at that depth is not decrypted. The app shows "The contact who sent this message was deleted or cannot be found." The same message shows at every depth for every bundle whose sender matches no contact, a deleted contact's included. Under independent spaces the same holds for a contact in another space.

**Why:**
- The duress list already lacks the contact, so the user's answer is "I deleted them" whether the file opens or not. A refusal that says so agrees with the list. Opening it with the sender's name contradicts the list, which is the 2026-08-13 presence oracle.
- The same screen is reachable at depth 0, from a deleted contact. The 2026-08-08 analysis that counted a rejection as a tell didn't weigh deletion as the explanation.
- A hidden contact's content is never decrypted under duress (C1), and retained files can't be re-opened there (2026-10-23 case A).
- The check runs before decryption, so no prekey is consumed and the file still opens at the real depth.

**Consequences:** what the implementation has to hold.
- **One code path.** Hidden contacts are left out of `identifyOwner`'s sender scan, so a hidden sender follows the unknown-sender path, the card redemption attempt included, with the same timing and no writes. Contacts created at a duress depth stay visible there.
- **One message for every no-sender outcome.** It replaces today's "Could not find this file's owner's public key…" at every depth, and covers a matched sender with no openable slot (2026-10-23 case B), the queued-file drain and group bundles.
- **Neighbouring paths follow.** Identity challenges from a hidden contact (Bug 173) get the same rule; shard operations from one are already dropped.
- **Tests.** At a duress depth, a hidden and a deleted contact's bundles give the same error, the same alert and no writes. The hidden one opens at depth 0, with its prekey unconsumed.
- **Not changed.** The raw store shows a hidden contact isn't deleted (`deletionToken` is a plain field; `forensic-trace-avoidance.md` §S5) until crypto-shredding in 2.1.0 (*2026-11-28:* for an install once it opts in). The transport's thread can still show recent traffic with the "deleted" contact, the same strain the missing list entry already puts on the story.

## The new store file is plain SQLite, not SwiftData

**Status:** Decided 2026-11-01 by the owner. Not built. Closes `PASSPHRASE_ROLLOUT.md` §8, item 23. Bug 190 stays open for the SwiftData store that remains. **Changed 2026-11-15:** no SwiftData after migration; install-wide state moves to a table of its own in this file, sealed under the device-only key, so Bug 190 closes for an install that migrates ("The passphrase design's open items, 2026-11-15"). Write order was decided 2026-11-24 ("The passphrase design's last open items").

**Decision:** The new store file the reseal writes holds every table sealed under a space key: vault entries, contacts, photos, groups, and the backup-key, custody and restore records. It is a plain SQLite file through the `sqlite3` C API, with no SwiftData or Core Data. Each table is `WITHOUT ROWID`, keyed by a random 16-byte ID, with the sealed record as its only other column. Install-wide state that no space key seals, such as `AppLayerConfig` and settings, stays in SwiftData. *(2026-11-15: moves into this file; see the status.)*

**Why:**
- In a SwiftData table, `Z_OPT` marks a row shredded in place, `Z_PK` ranks every row by insertion, `Z_PRIMARYKEY` counts every change ever made, and the persistent history logs every write with its time (Bug 190). A plain table has none of them, so the design's "a deleted row, another space's row and a noise row look alike" holds by construction rather than by discipline on every save path.
- A random key orders rows by nothing to do with time.
- One file for every space-sealed table keeps a contact's write and a group's update in one SQLite transaction.
- No dependency is added: the app already calls `sqlite3` for `PRAGMA secure_delete`.
- The cost of sealing is the same either way: 100 records opened, changed and resealed in about 9 ms, plus about 1.6 ms for the Enclave derivation, on the iPhone 17 Pro Simulator (`ContactRecordCryptoMeasurementTests`).

**Consequences:**
- Stage 0 builds a small store layer (open, insert, delete, fetch all, its own schema version) as the new-store-file mechanics, with `secure_delete` on and a checkpoint after every shred.
- A test opens the file and finds only the expected tables and columns.
- ~~**Open, needs a decision:** whether the SQLite file header or page placement says anything about write order. Not checked.~~ *Decided 2026-11-24:* the migration writes every row and its noise in one shuffled order and rebuilds the file once; a stage 0 test sets the pass condition, with `VACUUM INTO` on close if it fails ("The passphrase design's last open items, 2026-11-24").
- The SwiftData store keeps Bug 190's history for the tables that stay there, and today's app has it for every table. *(2026-11-15: no table stays there after migration; an install that hasn't opted in keeps today's store and its history, 2026-11-28.)*

## Whole-space writes: part of Bug 120's stated limit, with noise on a late migration

**Status:** Decided 2026-11-01 by the owner. Not built. Closes `PASSPHRASE_ROLLOUT.md` §8, item 25. Bug 120 stays open in the register; the noise row count is §8, item 21.

**Decision:**
- **Erase All Data:** nothing to fix. Its group is a space that no longer exists.
- **A rekey after an exposed phrase, and lock-on (7c):** part of Bug 120's stated limit, which now also covers the space's size and its set of rows.
- **The migration:** under Rule 2 every space is written in one sitting into a new file, so there is no group. A space that migrates later (8a, 8b) appends a random number of noise rows with its batch; how many is settled with item 21.
- Spreading these writes over time is not adopted.

**Why:**
- Any edit in a hidden space already shows across images that one exists (Bug 120). A whole-space write adds the space's size and rows, and only where it hits a space still holding data does that matter.
- A rekey has to overwrite rows the exposed phrase and this phone still open, so the count is exact. Appended noise can't hide it, and no space can tell noise rows from another space's rows to replace them.
- While a lock is off, anyone who can unlock the phone reads the whole space, as the lock-off warning says. Leaving the old rows as noise at lock-on would hide the size only from someone with an image from then who couldn't unlock the phone, at the cost of a table that grows by the whole space.
- A late migration batch adds only new rows, so appended noise does hide its size, cheaply.
- Spreading a write keeps erased or exposed data readable for longer.

## The contact table's noise rows: 50–1,000 per install, uniform, never stored

**Status:** Decided 2026-11-01 by the owner. Not built. Closes the contact table's part of `PASSPHRASE_ROLLOUT.md` §8, item 21. ~~Open, needs a decision: noise rows' sizes across the size buckets, and the noise for the other space-sealed tables.~~ Decided 2026-11-02: one table and one row size (below).

**Decision:** Each install draws its contact-table noise count uniformly from 50–1,000 and stores it nowhere. The rows are written in the migration's one sitting, at first launch on a fresh install, and as a fresh draw from the same range with a space that migrates later (8a, 8b). None are written after that.

**Why:**
- With a uniform draw, every count of rows a surrendered phrase can't open, up to 1,000, is equally likely with or without a hidden space. The code is public, so the range is too; only the cap says anything. A hidden space of H contacts stays unprovable right after migration on (951 − H) / 951 of installs: 95% at 50, 79% at 200, 58% at 400.
- The range is absolute: one scaled with contact counts would let a large real space show behind a small decoy.
- Deleted rows, shredded in place (item 22), grow the unopened set with use, so later noise adds nothing but size.
- At the cap the noise costs about 8 MB, and about 4 ms to try and reject on an iPhone 15 Pro (`ContactRecordCryptoMeasurementTests.measureAtScale`); an iPhone 11 is unmeasured.

## The key cache: memory only, dropped when the app goes to the background

**Status:** Decided 2026-11-01 by the owner. Not built. Stage 0 of `PASSPHRASE_ROLLOUT.md`, §8 item 27; register C2. ~~The grace period is open, needs a decision.~~ *The grace period was decided 2026-11-02 (below).*

**Decision:** A derived key, today's local DB key or a space key, is kept in memory only, as a `SymmetricKey`, never on disk and never copied into `Data`. The key and every decrypted record are dropped when the app goes to the background, when it locks itself and when the space changes. Not on device lock.

**Why:**
- One Enclave ECDH costs about 4.6 ms on an iPhone 15 Pro, and a phrase-derived key can't be re-derived without the phrase, so a key per operation isn't an option.
- A cache is no weaker than re-deriving: code running in the app while the phone is unlocked can ask the Enclave at will.
- A suspended app runs no code, so "drop on device lock" would leave the key in RAM on a locked phone, readable by an after-first-unlock memory dump. Going to the background is the last moment the app surely runs.
- Unlock opens every record, so the plaintext has to go with the key. Re-opening is cheap: 37 ms for 1,000 records on the iPhone 15 Pro.

~~**Open:** a grace period could keep, in memory only, a copy of the space key wrapped by an Enclave key usable only while the phone is unlocked. On disk it would be §1.1's device slot.~~ *Decided 2026-11-02: a 5-minute grace (below).*

## An edit rewrites the row in place, not "append a new row, shred the old"

**Status:** Decided 2026-11-01 by the owner. Not built. Closes `PASSPHRASE_ROLLOUT.md` §8, item 22, and changes part of the 2026-10-29 independent-spaces decision.

**Decision:** In every table sealed under a space key, an edit overwrites the row under the same random ID with a fresh seal, in one transaction. A deletion overwrites it with random bytes, and an addition appends a row.

**Why:**
- No space can tell its own shredded rows from another space's or from noise, so under append-and-shred every edit added a row for good, and unlock tried every one. With prekeys in the contact's record (D9), every message received would have too: at 20 a day, about 60 MB and 30 ms of unlock a year, never reclaimed.
- In one image nothing changes: the plain SQLite store has no `Z_OPT`, history or insertion order, so a rewritten row looks like any other.
- Across images an edit shows one changed row instead of a changed row and a new one. Repeated changes to one row show it is live, but appended-and-shredded rows linked the same way; Bug 120's stated limit covers both.
- Append-and-shred's stated reason, that edits, additions and deletions look alike, never held: an addition only appended and a deletion only shredded. Its other reason was SwiftData's `Z_OPT`.

**Not adopted:** a sealed per-space free list for reusing shredded rows, and compaction, which no space can do.

**Consequences:** the table grows only with rows ever added, plus noise. Shredded rows now come from deletions alone, so they blur item 21's noise count a little less over time.

## A contact is referenced by a random ID, never by its address-book ID

**Status:** Decided 2026-11-02 by the owner. Not built. Closes `PASSPHRASE_ROLLOUT.md` §8, item 20, and the address-book link left open by Bug 171's `identifier` decision of 2026-10-21.

**Decision:** Every contact gets a random 16-byte ID when it is created, however it arrives; the migration gives each existing contact one. It is held inside the contact's sealed record, and every reference to the contact (group member slots, drafts, custody and shard payloads, the shard records, `TrusteeTag` as a hash of it) holds it only inside a row sealed under the same space key. An address-book import uses the card's Contacts ID once, to fetch it, and stores it nowhere.

**Why:**
- Today the identifier is the Contacts ID for imported contacts, so it links each one to a card in the phone's Contacts. Nothing reads it after import: there is no re-sync and no duplicate check.
- A random ID makes an imported contact look like any other, and no space's records point at the phone's Contacts.
- Every holder of the reference is on this phone (`TrusteeTag` matches local records against local contacts; a custody payload's owner ID is the trustee's own), so changing it breaks nothing anyone else holds.
- A fixed 16 bytes removes the reasons for `Group`'s 128-byte slot padding and for `TrusteeTag`'s hashing (Bug 145).

**Not adopted:** keeping the old identifier inside the sealed rows, which leaves the address-book link readable to anyone with a space's phrase.

**Consequences:** stages 4 and 5 rewrite every reference in the same migration. Images from before it, and older keychain images with legacy prekey tags (Bug 170), keep the old ciphertext.

## One table and one row size for every small space-sealed record

**Status:** Decided 2026-11-02 by the owner. Not built. Closes the rest of `PASSPHRASE_ROLLOUT.md` §8, item 21, except photos and vault entries. **Changed 2026-11-15 and 2026-11-24:** about 8 KB can't hold a contact since 2.0.1's fixed-size pairing, card and prekey fields, so the row is set bottom-up from field limits, fixed in code, likely 48–64 KB; photos join this table, and the backup-export record, manifest rows and text overflow rows are records in it too ("The passphrase design's open items, 2026-11-15" and "last open items, 2026-11-24"). The one table and one size stand.

**Decision:** Contacts, groups, backup keys, custody shards and the shard and restore queue records share one table in the new store. Every row is one size, about 8 KB, with the record's type inside the seal, and item 21's noise draw (50–1,000 per install) covers them all. Photos and vault entries, whose size is the user's content, stay in tables of their own.

**Why:**
- With one size, noise rows have no spread over size buckets to match; with buckets, any mismatch with an install's real records shows where hidden rows sit.
- With one table, no per-type count shows. Several types hold zero to a few rows per space, so a table of their own would show another space's row by itself.
- The fullest measured contact record (an ML-KEM-1024 key, two P-256 keys and 23 prekey blobs) encodes to about 5.5 KB, so 8 KB fits it with fields limited.
- The cost is small: tens of groups and shards at 8 KB instead of about 1 KB, and unlock already tries every row.

**Not adopted:** a table per type, each with its own size, draw and range.

**Consequences:** fields get limits so no record overflows; the size is checked against the largest real record when it is built. The photo and vault-entry sizes and noise are the remaining open part. *(Decided 2026-11-02, below.)*

## Photos: one size, re-encoded, no noise; vault entries: their own table with noise

**Status:** Decided 2026-11-02 by the owner. Not built. Closes the photo table's and vault entries' part of `PASSPHRASE_ROLLOUT.md` §1.5. ~~The photo table's leak is open, needs a decision.~~ **Changed 2026-11-15:** photos move into the one small-records table, whose noise covers them, so the leak below closes and the photo table goes; the re-encoding stays, and the 360 px and 24 KB limits were kept 2026-11-27 though rows are larger. Vault entries stand as decided, with notes past their budget in overflow rows (2026-11-24).

**Decision:**
- **Photos** stay in their own table, one row per photo, at one fixed size of about 24 KB. A contact has none or one. At import a photo is re-encoded to about 360 px with its metadata stripped, its quality lowered until it fits; the original isn't kept, and the thumbnail is made from it in memory. The table gets no noise rows.
- **Vault entries** get their own table of 4 KB rows. Entries are text only (seed phrases, notes, key tokens), and notes are limited to about 3.5 KB of text. Noise rows are drawn per install, uniformly from 10–200, never stored, and written at the same moments as the contact noise.

**Why:**
- One photo size leaves no spread to match. Nothing the app shows needs the original, which today is stored as picked, at full resolution and with its metadata (Bug 193).
- The owner chose no photo noise: a contact may or may not have a photo, so the count varies anyway.
- Vault entries in their own table keep the vault apart from contacts. A hidden space of 40 entries stays unprovable on 79% of installs, for about 0.8 MB of noise at the cap.

~~**Open, needs a decision:**~~ *Closed 2026-11-15 (status):* right after migration the photo table holds exactly every space's photos, so a photo row that no contact in the open space lists proves another space. Deleted and replaced photos cover it only once the user has made some.

**Not adopted:** photos and vault entries in the shared 8 KB table as records spanning several rows.

## The store closes when the app goes to the background, so its WAL file is deleted

**Status:** Decided 2026-11-02 by the owner. Not built. Closes most of `PASSPHRASE_ROLLOUT.md` §8, item 26; ~~stale copies of the main file's pages are open, needs a decision~~ *stale copies of the main file's pages in APFS free blocks and flash were decided 2026-11-15 as a stated limit, which step 16's guidance states ("The passphrase design's open items, 2026-11-15")*.

**Decision:** The new store layer gets a test that, after a write, a shred and a checkpoint, the old ciphertext is in neither the file nor its `-wal`. The store's connection closes when the app goes to the background, when the key cache drops, so SQLite deletes the `-wal`; a second test checks it is gone, and a persistent WAL is turned off if the platform's SQLite defaults to one.

**Why:**
- A space key comes from a phrase and the Enclave, neither of which can be destroyed, so any old copy of a row's ciphertext, deleted or the old version of an edit, still opens with that phrase.
- Truncating the `-wal` frees its blocks under a file key that still exists; deleting the file discards that key (iOS's per-file keys, Apple's documented design, not verified here).
- Nothing can read the store without the key while the app is in the background, so closing it costs nothing.

**Not adopted:** rotating the whole file after any write (`VACUUM INTO` a new file, delete the old). About 40 MB written per session at 5,000 contacts, against an attacker who needs a raw volume or chip-level image, the file's key and the phrase. *Changed 2026-11-24:* the same rotation is the store's rebuild for write order, after a session that added a row, if the stage 0 test shows the layout needs it; rotation after every write for this attacker alone stays not adopted ("The passphrase design's last open items, 2026-11-24").

## A 5-minute grace under the phrase, through an Enclave-wrapped copy of the space key

**Status:** Decided 2026-11-02 by the owner. Not built. Closes the grace period left open in `PASSPHRASE_ROLLOUT.md` §8, item 27.

**Decision:** Returning to the app within 5 minutes of going to the background needs no phrase, at every depth, as today's PIN grace (`AppScreen.swift:53`). The key and every decrypted record are still dropped on going to the background; only a copy of the space key stays in memory, wrapped by a per-session Enclave key that is never stored and works only while the phone is unlocked. One Enclave call unwraps it on return. After 5 minutes, after the app is killed, on the app's own lock and on a change of space, it is gone and the phrase is needed.

**Why:**
- Without it every return to the app, even from a two-second switch, asks for 7 words.
- A memory dump of a locked phone gets only the wrapped copy, since the Enclave refuses then; kept off disk, it can't become §1.1's device slot.
- Today's PIN grace already allows the same window, so nothing new is exposed.

**Consequences:** someone who takes the phone unlocked, or compels its passcode, within 5 minutes of the user leaving Occulta opens the space last open. A suspended app can't see a device lock, so the grace counts time in the background. Step 16's guidance should say so.

*2026-11-15:* the time away is measured on `ContinuousClock`, as Bug 227's 2.0.2 fix does for the PIN. *2026-11-28:* the grace stays fixed at 5 minutes with no setting; "Lock now" and the padlock end it on demand ("The passphrase is opt-in, 2026-11-28").

## A spare test phone, and a separate measuring app until it arrives

**Status:** Decided 2026-11-02 by the owner. Neither exists yet. Closes `PASSPHRASE_ROLLOUT.md` §8, item 6.

**Decision:** The passphrase work gets a spare iPhone with no real data, ideally an iPhone 11, for stage 3 on, the migration, several spaces and TestFlight. Until it arrives, device timings come from a measuring app with its own bundle ID: throwaway keys, its own files, no Occulta store or keychain code, never a test host for Occulta. Each install on a phone is asked for first, naming the phone.

**Why:** Every phone on hand holds real data, and a hosted test run deleted one phone's groups (`bugs.md` Bug 192). A separate app's container and keychain are walled off from Occulta's by iOS, so the timings can be taken now; the release's device testing can't be done that way.

## The phrase KDF is PBKDF2 through CommonCrypto, not Argon2id

**Status:** Decided 2026-11-02 by the owner. Not built. Closes the KDF choice in `PASSPHRASE_LAYER_KEYS.md` §4 and the last of its 2026-10-15 sub-items.

**Decision:** The space key's slow step is PBKDF2-HMAC-SHA256 over the phrase's word indices, through CommonCrypto's `CCKeyDerivationPBKDF`, with one salt per install. Its iteration count is tuned to about 1 s on an iPhone 11, measured by the measuring app, not taken from the spec's assumed constant.

**Why:**
- CommonCrypto is a system library; Argon2id would mean vendoring and auditing third-party crypto source, the supply-chain risk `CLAUDE.md` rules out.
- At 7 words (90.5 bits) PBKDF2 holds without memory-hardness: about 27,000 years even with all of Bitcoin's SHA-256 throughput (spec §4). The Enclave adds nothing per guess (D2), so this figure is the one that stands.
- One salt per install follows from independent spaces: a per-space salt would be a per-space record.

**Not adopted:** Argon2id, vendored, which would allow 6 words.

**Consequences:** it is the app's first CommonCrypto import, so `CLAUDE.md`'s "CryptoKit and Security.framework" line changes when it lands.

## A secret per pairing routes and binds every bundle

**Status:** Decided 2026-11-03 by the owner. ~~Not built.~~ Closes the design of `PASSPHRASE_ROLLOUT.md` §8, item 30; ~~its remainder is open, needs a decision~~ *its remainder was decided the same day (below)*. **Built in 2.0.1** (merged into `develop` 2026-11-10) as `bugs.md` Bug 196, with three changes: the secret, called the routing key in the code, is derived at pairing, not exchanged; a new pairing also gets its own pair key (2026-11-04); and the swap for existing pairings was not kept (2026-11-05), so an existing pairing gets a routing key only by re-pairing in person. Cards were deferred (2026-11-04).

**Context:** There is one identity per install (15b), and `senderFingerprint` is SHA-256(identity key ‖ nonce). One person paired in two spaces, which a coercer can force, matches in both. A prekey or ML-KEM file then fails in the other space with an error for a contact it holds, and a `.longTermNoPQ` file opens there and makes it send the sender a batch.

**Decision:** Each pairing exchanges a random 32-byte secret, held only in the contact's sealed record. `senderFingerprint` becomes SHA-256(pairing secret ‖ nonce); the secret is mixed into every slot's derivation (`TransportKeyDerivation`); and `senderProof` covers it as well as the sender's public key.

**Why:**
- Routing makes two pairings work: only the space whose pairing sealed a file matches it, and the other shows item 24's screen. Only the two parties can test a captured file for its sender; today anyone with the sender's public key can.
- Key binding means a NoPQ file needs the space's phrase, not just the identity key and the passcode. With ML-KEM it adds nothing; the gain lasts while phones below iOS 26 remain.
- Per pairing, not per space: a space-wide ID sent to every contact could be compared, and a peer's phone with two pairings would prove two spaces.

**Consequences:** a new bundle version and new interop vectors. ~~Open, needs a decision: how existing pairings get a secret, the fingerprint's place in a group bundle (one today for every member), how a card carries the secret, and the stage it ships in.~~ Decided 2026-11-03 (below). Neither use helps against someone with the space's phrase, or with item 29's migrated copies. *(2026-11-15: there are no migrated copies; each contact goes only to the space it was created in.)*

**The remainder, decided 2026-11-03 by the owner:**
- *New pairings derive the secret at pairing* from the identity ECDH, both pairing nonces and the ML-KEM secrets where present: the input the verification words come from, so the words authenticate it, and it covers the first message. This replaces "a random secret exchanged at pairing", which the words wouldn't cover.
- *Existing pairings swap it in bundles:* a new optional `RecipientPayload` field carrying a key, its type and a confirmation. Each side sends a random half; the secret is made from both. The identity fingerprint stays accepted for the pairing until the confirmation arrives, and is refused after. A classical pairing's half goes only in a one-time-prekey slot. Not in `SealedPayload` or a signed attribute, since a group file's sealed payload reaches every member. *Not kept (2026-11-05, Bug 196's Stage 2): an existing pairing gets a routing key only by re-pairing in person.*
- *Each slot carries its routing label,* HMAC(pairing secret, nonce), in place of the outer `senderFingerprint` and trial decryption; the sender proof moves into each slot and covers it. Every file is affected, since a one-to-one file is a group of one.
- *Cards need nothing new:* bootstrap slots are labelled with HMAC(card agreement key, nonce), which only a holder of the card file can compute, as today; the secret is derived from `ss1` and `ss2` once both are held. *Deferred 2026-11-04 (Bug 196).*
- *It ships in a release before 2.1.0,* as its own stage, so pairings hold secrets before spaces exist.

~~**Still open:** a pairing with a contact on an older build keeps the identity fingerprint until they upgrade.~~ *Corrected 2026-11-27:* with no swap, every pairing made before 2.0.1 keeps the identity fingerprint until the two re-pair in person, whether or not both have upgraded; a stated limit, with the same "pair in person again to upgrade" note on every such pairing in every space ("The passphrase design's remaining questions, 2026-11-27"). The build, its tests and two smaller open points are tracked as `Docs/Features/Secure Mode/bugs.md` Bug 196 (194 when this was written; built in 2.0.1 without the swap).

---

## OccultaCore: AGPL-3.0, primitives only, two modules

**Status:** Decided, 2026-10-05; step 3 deferred and step 6 verified, 2026-10-31. Built.

**Context:** Modularization Phase 3 extracted the code that is not Occulta-specific into `OccultaCore/` so a second app can use it.

**Decision:** The license stays AGPL-3.0, so closed-source and App Store adopters are ruled out. The public product `OccultaCore` holds primitives only (`ShamirSecretSharing`, `PostQuantumProvider`, `MLKEMKeyCheck`, `TransportKeyDerivation`); Occulta's wire and at-rest formats stay app-only in `OccultaFormats`, a second module and not `@_spi`. A host app chooses its own HKDF labels and key tags, and Occulta's `SaltInfo` labels are wire format that never changes. There is no public signer, and hybrid seal/open is deferred until a host app needs it.

**Why:** The formats carry Occulta-identifying constants (the `OCCB` magic, the `occulta-signed-attribute-v2` prefix), and a host app manages its own keys and does not interoperate with Occulta.

**Consequences:** `TransportKeyDerivation` did not check `ecdhOutput`'s length (`OC-1`); it now throws a typed error for it, fixed 2026-11-01 (Bug 191; `Docs/Features/OccultaCore/decisions.md`).

**Full reasoning:** `Docs/Features/OccultaCore/decisions.md`; what exists: `SPEC.md`; open items: `bugs.md`.
## A draft attachment may be lost when two contact records share an identity key and only one has re-paired

**Status:** Decided 2026-11-07 by the owner: documented, not fixed. **Superseded 2026-11-09: fixed.** The pass now works draft by
draft, so a draft's files move to its own recipient's current key (`bugs.md` Bug 196 addendum). Kept for the reasoning.

**Context:** Bug 196's attachment key (`bugs.md` Bug 196 addendum) moved the key a contact's attachments are sealed under, so
`ContactManager.resealAttachmentKeys` moves the files that are still sealed under the old key: a draft to one contact and a
received attachment not yet opened. It works from pairs of an old key and a new key, one pair per old key. Two records that hold
one identity key share an old key but not always the new one: if one has re-paired and the other has not, they need different
new keys. The pass keeps the first pair it meets, so a file belonging to the other record can be moved to the wrong key and then
not open (security review, round 2, N1).

**Decision:** Leave it. A file affected is lost for the draft or the unopened received attachment; no message, key or history is.
The user attaches the file again, or asks for it again.

**Why:**
- It needs all of these at once: two records for one identity key, only one of them re-paired, a draft or unopened attachment for the
  other record, and the one-time pass at the first unlock after the update (files sealed afterwards use the new key directly).
- Resolving the target from a draft's recipient does not help received files in `tmp/`, which have no recipient. A fall-back to the
  old key on the open path would touch every attachment and keep the old key in use for a release.

**Not chosen:** (1) picking the target from the draft's recipient; (2) a fall-back open under the old key for one release.
Either can be taken up if a real case turns up.

**Consequences:** `bugs.md` Bug 196 keeps the finding in its "Not changed, on purpose or open" list, pointing here.

**Full reasoning:** `bugs.md` Bug 196 addendum and the follow-up review (N1).

## A failed key save can drop a used one-time prekey's pending "used" mark

**Status:** Decided 2026-11-07 by the owner: documented, not fixed. Open limitation, narrow.

**Context:** Opening a bundle that names one of our one-time prekeys removes that key from the sender's prekey record, with its
Enclave blob, and saves at once (`SenderPrekeys.consume`, `ContactManager.senderPrekeys(for:)`). If that save throws, the closure
swallows the error and the change stays pending in `ContactManager`'s context, to be written by the next save; the open's own save at
the end retries and throws if it fails again, so the message is rejected (`Contact+Manager+Prekeys.swift`). The record is the only
place the key's blob lives. `update(key:)` (an in-person exchange's save, or a contact created with a key) calls
`modelContext.rollback()` when it fails. `rollback()` clears the context's record of what is pending without putting values back
on live objects (`bugs.md` Bug 197), so the pending "used" mark is no longer marked for saving (security review, round 2, N7).

**Decision:** Leave it.

**What it takes:** a received bundle whose prekey save fails (a store error, a full disk), then a failed `update(key:)`, before any
other save of that contact's row. The two failures are probably linked, since the same store problem would fail both.

**What it costs:** the in-memory record still says the key is used, so the next message from that sender, in the same run, is opened
against it and saves the record, which repairs it. If the app is relaunched first, the disk still holds the record from before the
consume, with the key and its blob. A copy of the bundle that opened with it could then be opened again, and a later compromise of
the phone's Enclave would expose that one message. One message per occurrence.

**Why:** the trigger is narrow, the cost is one message, and the real fix is the one Bug 197 explores for 2.1.0: operations that work
in their own short-lived context and cannot leave pending changes behind.

**Not chosen:** removing `rollback()` from `update(key:)`, which would stop the collateral but remove the only thing that clears
the pending marker on whatever the restore misses; a throwaway context for `update(key:)`, a larger change to code others read.

**Full reasoning:** `bugs.md` Bug 196 ("Not changed, on purpose or open") and Bug 197; the follow-up security review (N7).

## An attachment can be unreadable until the one-time reseal reaches it, after the update

**Status:** Decided 2026-11-07 by the owner: documented, not fixed. Open limitation, temporary. *Revisited 2026-11-09:* the pass now
works draft by draft and does not walk `tmp/`, which the app empties at every launch, so "a received attachment" below does not apply;
the window for a draft file is unchanged.

**Context:** Bug 196's attachment key (`bugs.md` Bug 196 addendum) changed the base key a contact's attachments are sealed under.
From the first run of the new build `fileEncryptionKey(for:)` returns the new key, so new files are sealed under it at once. Files
already on the phone, drafts and received attachments not yet opened, are still under the old key until
`ContactManager.resealAttachmentKeys`, a background task started at unlock, reaches them (code review, round 1, #4).

**Decision:** Leave it.

**What it costs:** at the first unlock after the update, a file opened before the task reaches it does not open. `adopt(draftMessages:)`
keeps such a file in the draft and does not delete it (`sealInPlace` leaves a file that is already sealed alone), so nothing is lost;
the file opens once the task has moved it. For a small file that is a moment; for a large video it is as long as that file's streamed
move takes. Drafts are listed first. Not traced: how attachment preview and send behave on a file in that state.

**Why:** it happens once, only to a file opened in that window, and loses nothing. Making the open path wait for the task, or fall
back to the old key, touches every attachment open and keeps the old key in use for a release.

**Not chosen:** (1) opening waits for the reseal task; (2) a fall-back open under the old key for one release.

**Full reasoning:** `bugs.md` Bug 196 addendum ("Cost") and the code review, round 1 (#4).

## The passphrase design's open items, 2026-11-15

**Status:** Decided 2026-11-15 by the owner, one at a time. Not built. Closes `PASSPHRASE_ROLLOUT.md` §8, items 28 and 29, §1.1's derivation change, §1.3's re-enable marker, item 26's remainder, item 23's SwiftData remainder (Bug 190), item 31's last two findings, the photo table's noise, and the open parts of Bugs 162 and 170. Still open: the write-order measurement (item 23), the row size and the retired-key cap (set when built), the unlock cost on a device, and spec §2's rewrite *(each decided 2026-11-24, "The passphrase design's last open items")*.

**Decisions:**
- *Where a contact goes (29):* only to the space it was created in (`originDepth`), with its pairing and prekeys; no copies. Copies would share prekey blobs (D9), so a prekey used in one space would still open the message in another, two spaces would send to the same one-time keys, and each would replace the other's batch. A keyless copy for decoys only kept a decoy looking full, which register §I already doesn't require.
- *Row size (29):* since 2.0.1 a contact carries 44 KB of fixed-size fields (pairing 16 KB, card 12 KB, prekeys 16 KB), so 8 KB can't hold one. One larger fixed size for every small record, from the largest contact or photo with headroom; no per-field padding inside a sealed record; limits on every growing field and a cap on retired keys, so no record can outgrow it. Not adopted: continuation rows, two tables.
- *Photos:* ordinary records in that table, so its noise covers them and the photo table goes; unlock now opens them too. Vault entries keep their own table and noise.
- *Rollback (28):* a manifest row per space, an ordinary sealed row holding a hash over every row the space opens, rewritten with each write in the same transaction and checked at unlock; rolled-back or unlisted rows are not used, with a warning. §1.5's rule is against recognisable, countable records, which this isn't. A whole-space rollback stays undetected.
- *A later derivation change (§1.1):* nothing built now; such a release derives both ways on every entry, on every install, for a stated window, and reseals a space the old way opens, so unlock time never shows whether a space was opened since the update.
- *Re-enabling the lock (§1.3):* settled by 7c; lock-on always makes a new phrase and reseals.
- *Stale pages outside the file (26):* a stated limit, said in step 16's guidance; file rotation stays not adopted.
- *SwiftData (23, Bug 190):* none after migration; install-wide state goes to its own table in the plain SQLite file, sealed under the device-only key. No 2.0.x stopgap, since purged history leaves its pages (Bugs 210, 229).
- *Item 31:* Bugs 227, 222, 223 and 211 were fixed in 2.0.2 and the design keeps those fixes; Bug 234's record becomes a space row in stage 5; Bug 214's entitlement lands in stage 0, checked on the spare phone.
- *Keychain leftovers (Bug 170):* stage 4 deletes the legacy keychain prekeys once their blobs verify; stage 5 derives the custody key from the space key and deletes its item.
- *A trustee's pieces (Bug 162):* one padded custody record per owner contact; a holder of the trustee's phrase can still count the owner's signed pieces and their dates, which only the owner's key could disguise. A stated limit.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` at each item.

## The in-person key exchange commits to its nonces; a phone that does not is refused

**Status:** Decided 2026-11-20 by the owner (Bugs 198 and 199, shipped in 2.0.5, before the passphrase release).

**Context:** the verification words were derived from values a man in the middle could still change after seeing both phones' messages
(the discovery message sent the nonce, and a later one replaced it), so five words gave about 32 bits, not 64. The classical path's words
were the transport key's output, the same at every exchange. An ML-KEM key removed from both identity messages changed nothing the words
covered.

**Decision:** commit, then reveal. The discovery message carries a hash of the nonce; the nonce is sent last, initiator first; the words
and the routing key are derived over both nonces and a hash of every message of the exchange, in every shape of exchange, under labels of
their own. One discovery and one identity message per exchange; a deadline per step that ranging does not reset. The screen also says
when this phone sent an ML-KEM key and got none. A peer whose discovery message carries no commitment is refused before any key is
exchanged or saved, in both roles, and the screen says the other phone needs to update Occulta. There is no uncommitted derivation to
fall back to. Decided 2026-11-20 by the owner ("refuse from 2.0.5"), after a first version that kept working with older builds and asked
the two people to compare key rows.

**Why:** a short comparison string is only as strong as its length when everything the other side contributes is fixed before it sees
yours. An exchange that falls back when the commitment is missing is one a man in the middle can steer into the fallback by removing
it, and a phone cannot tell that from a peer on an older build, so one message covers both. The cost is that 2.0.5 cannot pair or
re-exchange with a phone below 2.0.5 until that phone updates; existing pairings are untouched.

**Consequences:** a new wire field in the discovery message and a new message, both ignored harmlessly by older builds, which cannot
complete an exchange with 2.0.5 (What's New says so); new interop vectors (`exchange.*`); nothing stored changes, so existing pairings
are untouched. The per-pairing secret of 2.1.0 ("A secret per pairing
routes and binds every bundle") should derive from the committed exchange's input, so the words authenticate it. *(That
secret shipped in 2.0.1 as the routing key; the decision above derives it over the committed exchange from 2.0.5.)* Bug 199's third part,
decided 2026-11-20 by the owner: a re-exchange that would replace a hybrid pairing with a classical one is refused, and the person
who wants a classical pairing revokes the contact's key and exchanges again (`bugs.md` Bug 196, "A hybrid pairing is not replaced").

## The passphrase design's last open items, 2026-11-24

**Status:** Decided 2026-11-24 by the owner, one at a time. Not built. Closes stage 2's list in `PASSPHRASE_ROLLOUT.md`: spec §2's rewrite, the unlock cost, item 23's write order and item 29's row size, text that doesn't fit and retired keys. Three outcomes wait on a measurement whose meaning is decided here: the unlock run on the spare iPhone 11 (decision 6), the write-order test and the row size's number (both on the Simulator).

**Decisions:**
- *Spec §2:* rewritten in place for independent spaces, with the text of 2026-09 to 2026-10-15 kept below it as its history, so every reference to it still resolves.
- *Unlock cost (§1.5):* everything after PBKDF2 takes at most 0.5 s at 1,000 contacts and 2 s at 5,000 on an iPhone 11, at item 29's row size with photos and 1,000 noise rows; a grace return costs the same. Within it, no locator tag. Over it, lazy decoding first, then the locator tag before stage 4, shredded with its row. The PBKDF2 target is never lowered. The measuring app is updated to the decided row size first.
- *Write order (23):* the migration writes every row and its noise in one shuffled order and rebuilds the file once. Pass condition: a row's pages follow its random ID and the header matches a freshly built file. If it fails, `VACUUM INTO` a new file and an atomic replace when the store closes after a session that added a row (any write if rewrites move pages). Item 26's "rotation not adopted" changes to that.
- *Row size (29):* bottom-up from field limits, counting only fields that coexist, sealed, rounded up to 4 KB, plus one 4 KB page reserved inside the record; a test builds every type's maximal record. Fixed in code on every install, never taken from the data: a size per install would show, in one image, the largest record any space held, and peer-supplied fields could grow it. Growth beyond the reserve comes with a release, by extending every row with random bytes outside its seal, which needs no key. Likely 48–64 KB, an estimate.
- *Text that doesn't fit (29):* the record holds a text budget, and longer contact text, and vault notes, go to overflow rows of the one size, listed in the record like a photo. Nothing is refused or trimmed, so every existing contact fits.
- *Retired keys (29):* a retired key drops its ML-KEM material at retirement, since nothing reads it, and a contact keeps the public key and dates of its two latest retired keys only. It ships with 2.1.0's migration, which applies it to every retired row; 2.0.x gets no fix of its own.

**Not chosen:** the locator tag now, or no threshold until measured; `VACUUM` in place, noise added after migration, or a stated limit for write order; a fixed 48 or 64 KB row, 25% headroom or no reserve; a row size per install, or one that grows with the data; a pre-flight that refuses to migrate an over-long record; retired keys kept whole, or none kept.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` §1.5 ("Fallback") and §8, items 23, 26 and 29.

## The passphrase design's remaining questions, 2026-11-27

**Status:** Decided 2026-11-27 by the owner, one at a time. Not built. The questions a re-read of `PASSPHRASE_ROLLOUT.md` found still open after 2026-11-24.

**Decisions:**
- *Binding (§1.6):* each seal's AAD is the table's label ‖ the row's 16-byte ID ‖ a one-byte field tag, fixed width on every row (one constant tag for a row with one seal, two for a vault entry's key and content). The label is a constant per table (small records, vault entries, install-wide state), never stored. Overflow and manifest rows are bound the same way. Built in the store layer, which seals and opens only through calls that take the table and the row ID; pinned by a test vector.
- *Drafts (§1.6):* a draft (recipient reference, text, thread bubbles, compose mode) is a small record in its space, long text in overflow rows. Its attachments, files outside any store today (`Application Support/Drafts/`, listed with no phrase, so a decoy phrase would show folders it doesn't account for; group ones under tier U's phrase-less compose key), are staged under a key from the space key and deleted when the store closes; each launch empties `Drafts/` and the staging folder before any space opens. An attachment in a draft doesn't survive the app leaving the foreground.
- *Photos (§1.5, §8 29):* stay at about 360 px and 24 KB, each its own row in the one small-records table, though rows are now 48–64 KB. The app shows a photo only as an avatar, the file and unlock cost the same either way, and the photo never sets the row size. No photo fails to fit at the lowest quality.
- *Stated limits (§4, §1.2, Bug 170):* images taken before the migration, older keychain images with the legacy prekey tags, and the old store while it waits for every layer to migrate (8a, 8b), which opens with the passcode as all data does today. No code reaches an image already taken. Step 16's guidance states them, and the setup copy asks for every layer in one sitting.
- *Pairings made before 2.0.1 (§8, 30):* corrected: 2.0.1 shipped without the in-band upgrade, so every such pairing keeps the identity fingerprint until re-paired in person, whether or not both have upgraded. A stated limit, with the same "pair in person again to upgrade" note on every such pairing in every space, so it says nothing about spaces. Stage 4.
- *Bug 120:* stays open, needs a decision. No fix is known; it stays open so a later mechanism is weighed against it.
- *Spec §2.2's message-key items (2026-11-28):* old senders in the classical-only modes are a stated limit with item 30's note, which covers a pre-2.0.1 classical pairing's `.longTermNoPQ` files opening with the passcode and no phrase; the transport's own records are a stated limit in step 16's guidance; the two prekey items are superseded by D9 (no keychain items to list or count), their remainders in Bug 120 and Bug 170's stated limit.

**Not chosen:** the tag only on rows with two seals (two layouts to pin); a key per row from HKDF instead of an AAD; a per-space write counter in every AAD (reseals every row on each write, item 25); draft attachments as store rows (a total row count no decoy accounts for); draft files kept on disk under the space key (the listing still shows them); photo quality up to the row's spare room, more pixels, or the photo inside the contact's row (every row about 24 KB larger); keeping the pre-migration residuals open with no fix in view; no re-pair note for pre-2.0.1 pairings; closing Bug 120 as a stated limit.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` §1.6, §1.5 (photos), §4 and §8, items 20, 29 and 30.

## The passphrase is opt-in, 2026-11-28

**Status:** *Superseded 2026-12-08 ("Two lock types, and nothing moves", below): nothing moves, and the offer goes.* Decided 2026-11-28 by the owner, one item at a time, in the UX review (`Docs/v2.0.0/PASSPHRASE_UX_REVIEW.md` §F and §G, PR #220). Not built. Reverses decision 10 ("Phrase setup is required at the first unlock after the update", above) and the forced migration of `PASSPHRASE_ROLLOUT.md` §3.1 and §3.2; extends decision 5.

**Context:** the forced setup held every lock user at a four-step ladder at whatever moment the first unlock came, Secure Mode users with K+1 phrases in one sitting, then deleted the old store, so a phrase forgotten soon after lost that space for good (UX review, finding 1, Critical).

**Decisions:**
- *Opt-in:* offered, not forced. At the first unlock after the update, on an install with a PIN: a neutral explanation and Migrate Now, Remind me Later (7 days, one stored date) and Dismiss; kept in Settings after Dismiss. The copy is identical at every PIN layer and mentions no coercion, duress, spaces or hidden data; its state is one install-wide value, never per layer; not shown with no lock; no notifications or badges.
- *Nobody moves until they act* (gap 1, below): every install made before 2.1.0 stays on today's store, with no lock, a PIN or Secure Mode layers alike, until it opts in (Migrate Now, or turning the lock on with no lock). Migrate Now moves straight to phrase keys with the user present: every layer's phrase in one sitting from the real depth (Rule 2), or 8a's single layer at a decoy with a "drop that layer" choice the same at every depth. §F's silent move is not built. (The review gives `app.layer.key.occulta.v1` as Secure Mode installs' mark; every install creates it at first launch, so it marks nothing.)
- *4b:* no release-wide date and no gate. After Migrate Now the old store is the fallback, deleted at the first cold-launch unlock, every layer migrated or dropped, that opens a space with content.
- *The Secure Mode control* stays as today on every install made before 2.1.0, with the offer beside it; its PIN settings work as today until the install opts in.
- *Downgrade:* the loss is accepted, as on 2026-10-16; a line in the TestFlight notes.
- *Also:* an explicit Unlock tap, "Lock now" and an icon-only padlock, a fixed 5-minute grace, setup copy asking for content in each space, no word swaps, and a write into a stray space accepted.

**The three gaps found while folding it into the rollout, decided 2026-11-28 by the owner, one at a time:**
- *Gap 1, the files and Settings marking Secure Mode installs:* with §F's silent move, an unmoved Secure Mode install would have been the only one on today's store, in any file listing, and "existing Secure Mode installs keep their controls" would have shown it in Settings at a decoy. **Decided: nobody moves until they act.** The silent move's one gain, files not showing who opted in, is close to none once the lock screen is counted (gap 2), and it was what made the gap. Every install keeps today's files and Settings until it acts. Left: the PIN layers, as exposed to an examiner with code execution on the phone as today's device-bound keys are (Bug 119), under every option. Cost: today's store and its code stay until a later release retires them, and an install that hasn't opted in keeps today's store, no worse than today. *First decided the same day as B* (every install moved silently, each layer under its own phrase-less key in a fixed slot array with PIN routing, the control retired everywhere), *then replaced by the owner for its costs:* a second key format, an unattended reseal of every layer at the update, and no layer changes until opt-in. Not chosen: the silent move with the control retired and the file difference stated as a limit; B; a deadline to opt in; keeping it open.
- *Gap 2, the lock screen showing opt-in:* **a stated limit.** It shows the lock type, not how many spaces; a PIN install can hold layers as a phrase install can hold spaces. Once an install opts in its files show it too. Not chosen: a deadline for everyone; keeping it open.
- *Gap 3, the fallback after Migrate Now:* **4b for every install,** with the old store as the fallback until the first cold-launch unlock that opens a space with content. Not chosen: deleting at verification; a fixed 7-day window.

**Open, needs a decision:** when today's store and its code are retired. Until then every install made before 2.1.0 that hasn't opted in keeps it; retiring it means required setup at that release (finding 1 again, later) or the PIN path kept for good. ~~To be decided after 2.1.0 ships, the same for every install.~~ *2026-12-03: decided while planning the release that follows 2.1.0, the same for every install; with no telemetry the opt-in count can't be known ("The passphrase design's open decisions, 2026-12-03").* With this entry the rollout's status is "Decided, not built".

**Not chosen:** required setup at the first unlock (decision 10); a deferral with a release-wide deadline; §F's silent move (gap 1).

**Full reasoning:** `PASSPHRASE_UX_REVIEW.md` §C (findings 1, 4, 10–12) and §F–§G; `PASSPHRASE_ROLLOUT.md` summary, §1.2, §1.4, §3.1–§3.3 and §8, items 4, 5, 10 and 18.

## The phrase entry screen: a keyboard, then a word list, 2026-11-28

**Status:** Decided 2026-11-28 by the owner. Not built. Supersedes the no-suggestion-bar and no-visual-feedback
parts of "The phrase keyboard has no suggestion bar; VoiceOver behaves as in iOS password fields" (2026-10-19,
decision 13a). Its VoiceOver part (13b) and the shielding guidance stand.

**Context:** the owner found the 13a keyboard too much friction: about 37 taps a phrase, with nothing on screen to
show where the user is in a word. The UX review's finding 5 (PR #220) found the same keyboard mis-commits (5b), has
no partial-word indicator (5e) and gives nothing with haptics off (5f).

**Decision:**
- **Keys.** The app's own keyboard in US QWERTY order, three rows, frosted glass with an `occultaAccent` rim, in one pane below
  a row of 7 word slots. Letters
  that no list word continues with are dimmed and can't be tapped. The keys never move.
- **The prefix** typed so far, and how many words share it, shows in the pane's header.
- **The word list.** Once 16 or fewer words share the prefix, the keys give way to those words as cards in two
  columns. One tap enters the word, and the keys come back for the next one. No word commits on its own.
- **Taking back.** ↑ Up, in the pane's header, removes the last letter. Undo word, by the title, clears the word in
  progress, or the last word entered when none is.
- **Entered words show only as dots.** Each slot lights up as its word goes in, in a rainbow colour fixed by its
  position (iOS's system red to purple), never by the word. No key or word has a pressed state. Haptics: a tick per letter, a firmer tap
  per word.
- **Words.** The EFF list less its 4 hyphenated words, which the generator never picks (decision 12): 7,772 words,
  90.47 bits for 7. The KDF's input stays each word's index in the bundled list.
- **Unlock** is an explicit tap after word 7, and every phrase gets the same wait and the same screen after it.

**Why:**
- About 31 taps a phrase instead of 37: a mean of 4.38 per word, a median of 4, at most 7, measured on the bundled
  list.
- The prefix and the list show the user where they are, and with nothing committing on its own a word can't spill
  into the next (5b, 5e, 5f).

**Accepted:** the prefix, the dimmed keys and the list put the phrase on screen while it is typed, readable by an
onlooker or a camera that can see the screen, more easily than taps on keys (13a's reason, and the review's 5a). The
setup screen tells the user to shield the screen while typing (rollout step 16). The screen is the same in every
space, so it shows nothing about other spaces.

**Consequences:**
- VoiceOver reads the listed words aloud as well as keys, so the headphones suggestion (13b) matters more.
- A slip to a neighbouring letter that some word continues with is still taken (5c); the pane's header shows it.
- In the mockup the list fits an iPhone 17 Pro at 52 pt rows. An iPhone SE needs a smaller header; to be checked in
  the Simulator when built.

**Not chosen:**
- *A blind word list* showing each word's length and last letter: in this layout the tag names the word for 86% of
  words, and it adds work for the user.
- *A radial dial* of 8 × 9 × 9 × 12 sectors, 4 taps a word: its leaf ring needs an 8 pt font for 9-letter words.
- *A fixed circular letter dial:* letters are slow to find in a circle.
- *Two side-by-side panes:* they don't fit at 44 pt, and one pane does the same with more room.
- *A 2,048-word list:* 77 bits for 7 words, below the 90-bit target.

**Full reasoning:** `Docs/v2.0.0/PASSPHRASE_ROLLOUT.md` summary and §2.2; mockup
`Docs/v2.0.0/mockups/passphrase-entry.html`.

## The passphrase design's open decisions, 2026-12-03

**Status:** Decided 2026-12-03 by the owner, one at a time. Not built. The items `PASSPHRASE_ROLLOUT.md` and the UX
review still listed as open, needs a decision, after 2026-11-29.

**Decisions:**
- *The phrase on screen and in captures (UX finding 8):* on the screen that shows a generated phrase and on every
  entry screen (the ladder and the lock screen), the words are drawn inside a secure text field's layer, which iOS
  leaves out of screenshots and screen recordings. Behind it, as a backstop: while the screen is recorded or mirrored
  (`sceneCaptureState`) the words are hidden and the entry pane reads "Stop screen recording or mirroring to enter
  your phrase"; after a screenshot a notice gives the steps to remove it (Photos, then Recently Deleted), and on the
  setup screen offers a new phrase, since nothing is written yet; a "Cover the words" button; and copy that a
  screenshot is no place to keep a phrase. Nothing records that a capture happened. The layer behaviour is
  undocumented, so each release's manual checklist screenshots both screens once.
- *The lock screen while PIN and phrase paths coexist (8a; UX finding 11):* every install made before 2.1.0 that
  has opted in has "Use an old PIN" on its lock screen, until today's store is retired, the same on all of them.
  With no old store behind it, a PIN fails exactly as a wrong PIN does today: the same wait, the same message,
  nothing stored differently, with the same attempt limits as today's PIN lock screen. With 4b applied per layer: a
  migrated layer's old copy and its PIN leave the old store at the first cold-launch unlock of its own new space with
  content, and the old store goes when no layer is left in it. The link is a field in that space's sealed manifest
  row, cleared when the layer is released. A coercer who forced Migrate Now at a decoy then sees what every such
  install shows, before and after that unlock.
- *"Drop that layer" chosen at a decoy (8a):* only the real depth can finish the migration; nothing done at a decoy,
  its own setup included, makes the old store deletable (4b). The choice appears only in the real depth's sitting
  (Rule 2), at the step that asks again for a layer that already migrated alone; no decoy's flow has that step, nor
  does the real depth's on an install where nothing migrated alone. Dropping a layer leaves its old-store copy
  behind so the migration can finish; its rows in the new store stay as they are, open under its phrase if it comes
  back, and the copy says so. Tests: Migrate Now at a decoy, then a cold-launch unlock of that decoy with content,
  leaves the old store and the real layer, which the real PIN still opens; a drop at the real depth migrates every
  other layer and leaves the dropped layer's rows untouched.
- *A file refused in the wrong space (UX finding 15):* Occulta keeps no copy, as since Bug 101; a refusal never
  deletes an original outside the app's container. ~~The refusal screen offers "Save a copy to Files" for every
  refused file in every space: the still-sealed bytes, to a place the user picks. It covers a file sent by AirDrop
  straight into Occulta, of which there is no other copy.~~ *Reversed 2026-12-08 by the owner:* no "Save a copy to
  Files". The channel that delivered a file (Messages, Mail, Files and the like) keeps the original, so the right
  space opens it from there. A file AirDropped straight into Occulta, or queued at the lock screen from a source
  that kept nothing, and refused in the wrong space is lost when iOS's Inbox copy is cleared; the sender resends it,
  and an AirDrop sender is in range by definition. A stated limit. It also drops the only path that writes sealed
  Occulta files into Files.
- *The phrase key (15a, reversed):* the per-install Enclave key of the `ECDH(d, P)` term is a CryptoKit Enclave
  blob in the app container beside the store, as pair keys and prekeys are, not a keychain item. It is created with
  the store: at first launch on an install made on 2.1.0, at opt-in on an older one. Nothing of it outlives the app,
  so nothing dates the opt-in after a deletion; while the app is installed the store file's own date shows it,
  within gap 2's stated limit.
- *One identity key across a person's pairings in two spaces (15b):* a stated limit. Step 16's guidance says that
  pairing one person in two spaces lets their phone show both pairings are you. Telling the two records apart is
  already done by each pairing's routing key and pair keys.
- *Pairings made on 2.0.1 to 2.0.4 (§8, 31):* the same "pair in person again to upgrade" note as pairings made
  before 2.0.1, in every space on every install that has one, gone when the pairing is replaced. Stage 4 finds them
  by a marker from 2.0.5's derivation if one is stored, or by the pairing date.
- *Introduction cards' routing switch (Bug 196):* a stated limit for 2.1.0, no worse than 2.0.0 and with no depth
  observable; revisited when the card format next changes.
- *When today's store is retired:* still open, between required setup at that release and the PIN path kept for
  good, but decided while planning the release that follows 2.1.0, whatever its number. The app sends no telemetry,
  so "how many installs have opted in" can't be known. It also bounds "Use an old PIN".
- *Stage 6's screens (UX findings 5d, 7, 9, 10, 12, 13, 14, 16, 17):*
  - "Add another space" in Settings → Security on every install with the lock on, in every space: the first setup's
    flow (generate, show, ladder, write); the copy says a made-up phrase at the lock screen opens an empty space,
    not a protected one, and asks for something in the new space; a contact can be added by hand in a fresh space.
  - Erase All Data becomes "Erase this data": "Deletes the contacts, vault and messages you can see right now. Keys
    that belong to this iPhone stay on it; resetting the iPhone removes them. Your phrase will still open Occulta."
    The last sentence is left out with no lock. The empty state follows, with a line pointing to the iPhone's
    reset. No erase after a number of wrong tries.
  - The lock toggle becomes "Remove the lock" and "Set a new phrase", each stating its cost; after a new phrase the
    screen says the previous one now opens an empty space; the reseal shows progress and can't be cancelled.
  - "Forgot your phrase?" on every lock screen with a lock: the vault comes back only from a Shamir backup, nothing
    restores contacts, and starting again means deleting the app and pairing again in person. One rule for every
    phrase: "If you write it down, keep it where whoever might take your phone won't look."
  - Accessibility: a notice when VoiceOver speaks through the speaker, "word 3 of 7 entered", Move up and Move down
    on the ladder, Dynamic Type to a limit and then a larger-key layout, dot state by shape, a hardware keyboard
    (letters only, the same rules), Switch Control and Voice Control labels, and left to right in every language.
    The copy says a phrase can't be typed while the screen is mirrored.
  - A "hear it" button on the setup and ladder screens (on-device speech, nothing stored); the key layout (QWERTY,
    AZERTY, QWERTZ) is one install-wide setting, not detected. No swaps and no translations.
  - A clear-all on the entry screen; no press-and-hold to show the words.
  - Finding 16's strings are rewritten in stage 6 with counsel; the generated words show as a numbered column; no
    "Show new words", so phrases stay exactly as drawn, except the new phrase offered after a screenshot.
- *Bug 120:* stays open, needs a decision. Rewriting random noise rows each session doesn't close it: across several
  images a contact edited often changes the same row again and again, while such churn picks rows at random.

**Not chosen:** reacting to captures without keeping the words out of them, or covering only the setup screen; a
PIN/phrase toggle only while layers remain (it tells the coercer other layers exist) or the old-PIN entry in
Settings (the same, one step deeper); letting a decoy drop itself; keeping refused files in the container to retry
them; a keychain phrase key, at opt-in or on every install at 2.1.0's first launch; a per-pairing hash on screen,
dropping the identity key from the exchange, or an identity key per space (only new pairings, every use of the key);
no note for pairings made on 2.0.1 to 2.0.4; building the card switch in 2.1.0; choosing the retirement now; a
press-and-hold reveal; detecting the keyboard layout; "Show new words"; closing Bug 120 as a stated limit.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` summary, §2.2, §3.1, §3.3, §5, §6 (15a, 15b) and §8, items 8, 24, 30
and 31; `PASSPHRASE_UX_REVIEW.md` §F.

## Two lock types, and nothing moves, 2026-12-08

**Status:** Decided 2026-12-08 by the owner. Not built. The mechanism was open (`PASSPHRASE_ROLLOUT.md` §3.4);
*decided 2026-12-09: accounts ("Secure Mode becomes accounts, 2026-12-09", below).*

**Context:** The opt-in migration of 2026-11-28 kept producing traces when it started at a decoy: the old store
beside the new one, and a decoy that empties in front of the coercer who migrated it (rollout §3.1, 2026-12-07).
Each fix opened another gap, and the legacy space proposed to close both was judged too complex.

**Decision:**
- Nothing moves at the update or on its own. An install upgraded to 2.1.0 behaves exactly as it does today.
- Two lock types, both kept: a PIN, a simple way to keep out prying eyes, and a passphrase, which encrypts. The PIN is
  not retired.
- The opt-in offer (Migrate Now, Remind me Later, Dismiss) goes. Turning the PIN off offers the passphrase, and the
  next lock setup lets the user choose a PIN or a passphrase. The passphrase is offered only where no PIN is set.
- Secure Mode works the same at every depth: turning a layer's PIN off offers the same choice. The real layer never
  loses access.

**Not chosen:** the 2026-12-07 legacy space (too complex); two modes where switching moves what you see and erases
the rest (a coerced switch at a decoy destroys the real layer); a passphrase as a gate only, as the whole design (no
gain over a PIN).

**Open, needs a decision:** the mechanism, between nested keys (keys follow today's nesting; reverses decision 2's
direct derivation) and accounts (Secure Mode's depths become independent spaces the user uses; existing Secure Mode
installs stay as today until the real user converts). Also open: whether a fresh 2.1.0 install starts on the new
store and can still activate today's nested Secure Mode.

**Found the same day, each open, needs a decision** (`PASSPHRASE_ROLLOUT.md` §3.4): "Erase this data" at a decoy
under nested keys would delete the real layer's shared contacts or leave them showing; a PIN lock needs a wrong try,
which §1.5's "no typo check" rules out; a conversion started at a decoy leaves images that open everything, so the
real layer's switch to a passphrase should reseal; gap 2 closes only if untouched installs get the PIN/keyboard
switch; today's store may never be retired; nested keys brings back "adding a depth shows across images". A
6-digit PIN protects nothing against code execution under decision 16's construction.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` summary and §3.4; every affected item is marked where it is.

## Secure Mode becomes accounts, 2026-12-09

**Status:** Decided 2026-12-09 by the owner. Not built. Settles the mechanism left open on 2026-12-08
(`PASSPHRASE_ROLLOUT.md` §3.4).

**Context:** Two candidates met the 2026-12-08 constraints. Nested keys kept today's decoys, which show the real
layer's contacts, by deriving each depth's key one way from the depth above. That made every layer only as safe as
the real layer's lock, let two credentials show their order and a middle decoy count the depths below it, needed key
slots against decision 2, and conflicted with "Erase this data" at a decoy.

**Decision:** Accounts. Secure Mode's depths become independent spaces (§1.5) the user actually uses: each account
has its own contacts, pairings and prekeys, its own vault, and its own lock, a PIN or a passphrase, from which its key
is derived directly. No account shows another's. Under duress the user hands over whichever account they choose.
There is no account list or switcher: the user switches by locking and typing another credential, and any account
can create another without keeping a record of it. Decision 2 (direct derivation), 9a/9b and 11a stand.

**Accepted with it:** each account fills only by being used (exchanges made in it, or contacts added by hand with no
pairing); duress is handing over an account, not a
duress PIN that opens a prepared view; a PIN account is no protection against code execution and can be found by
trying every PIN; one identity key per install still links accounts through contacts (15b, a stated limit);
because nothing moves, a Secure Mode install stays on today's store and Bug 119's exposure until the real user
converts, and converting starts every decoy as an empty account.

**Not chosen:** nested keys (kept in §3.4 as the record).

**Open, needs a decision** (`PASSPHRASE_ROLLOUT.md` §3.4): what a credential that opens nothing does, given a PIN
needs a wrong try; whether installs nobody touched get the PIN/keyboard switch; whether today's store is ever
retired; what a passphrase picked at a decoy of an unconverted install does (a lock only, with no encryption, is
the candidate); what converting a Secure Mode install does with the layers a coercer created (7d); whether a fresh
2.1.0 install can still activate today's nested Secure Mode.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` summary and §3.4.

## A credential that opens no account is refused, 2026-12-09

**Status:** Decided 2026-12-09 by the owner. Not built. Settles conflict 2 of `PASSPHRASE_ROLLOUT.md` §3.4 and
reverses two rules of 2026-10-29.

**Context:** Under §1.5, a valid phrase that opened nothing opened a new, empty space. So anyone could type 7 list
words of their own choosing and get an account under them: generation was a default, not a guarantee, and people
pick memorable sequences that a guesser built on human choices finds early. The same rule meant a mistyped PIN
silently opened an empty account, with no wrong try and no lockout.

**Decision:**
- A PIN or a passphrase whose key opens no manifest row (rollout §8, item 28) is refused, with the same message and
  wait on every install. Wrong tries get today's escalating waits, from one attempt counter for the whole install. No
  erase after wrong tries, which a coercer could trigger.
- Accounts are created only from inside an account, through "Add another space", which generates the phrase. Typed
  words never become an account.
- Erase keeps the account's manifest row, so the account's credential still opens it.
- A short list of common PINs is refused at setup (repeated and sequential digits, likely years and the like), as iOS
  does for its passcode. It is against guessing at the lock screen, not against code execution, which tries every PIN.
- Guidance recommends no pattern of lock types across accounts, and says whichever account you would hand over needs a
  credential you can produce under stress.

**Reversed:** "A valid phrase that decrypts nothing is a new, empty space" and "No typo check" (2026-10-29), and the
erase copy's "there is no wrong try" (2026-12-03). Still no checksum and no retype.

**Added the same day, at the owner's request: the app says why a PIN is weaker.** Wherever the user chooses between a
PIN and a passphrase, and in Settings under the current lock, one short line per choice says what it protects against:
a PIN keeps out someone who picks up the phone, not someone with forensic tools, who can try every PIN; a passphrase
can't be guessed even with those tools, and can't be recovered if forgotten. The same words on every install and in
every account, naming no coercion, duress, accounts or hidden data; the wording goes through the copy sweep and counsel
(`PASSPHRASE_ROLLOUT.md` summary). No warning at unlock and no prompt to switch.

**Not chosen:** user-chosen passphrases (the app can't tell a decoy account from the real one, so the weakness would
reach the real account); a strength check on typed phrases (strength belongs to how a phrase was chosen, and an
attacker's guessing model beats any check on the phone); a checksum word (rejected 2026-10-29, and no help for PINs).

**Why it costs nothing in deniability:** a random credential is refused on every install, as it used to open an
empty space on every install; manifest rows look like noise rows, so nothing counts accounts; testing a guess against
a manifest row is the same test as opening any row, so an offline attacker gains nothing.

**Full reasoning:** `PASSPHRASE_ROLLOUT.md` summary, §1.5 and §3.4.

## One derivation for every lock type, 2026-12-09

**Status:** Decided 2026-12-09 by the owner. Not built. Written into `PASSPHRASE_LAYER_KEYS.md` §1.1.

**Context:** Under accounts an account's lock is a PIN or a passphrase, and an install with no lock uses no credential.
The spec had a derivation only for phrases.

**Decision:** One function, `deriveSpaceKey(for: Credential)`, where `Credential` is a PIN's digits, a phrase's word
indices, or none. Its input is a one-byte type tag followed by the values in a fixed encoding, so no two types
collide. Every type goes through the same salt, the same PBKDF2 count, the same `ECDH(SE_priv, P)` term with the
ML-KEM secret on iOS 26+, and the same HKDF, so unlock time doesn't show the lock type. The lock screen passes the
type it knows from the number pad or keyboard; nothing is parsed from a `String`, which also lets the credential's
bytes be overwritten after use. Unlock and "Add another space" use the same call. A test vector per type pins it.

**Not chosen:** a `String` argument, which would parse words back into indices inside the derivation and guess the
type from the characters.

~~**Open, needs a decision:** whether the space key keeps the Keychain tier secret that today's Enclave-bound keys mix
in. 15a's reversal (2026-12-03) keeps the store's keys from outliving the app, and a Keychain item outlives it.~~
**Decided the same day by the owner: kept.** The space key takes today's Enclave-bound term as it is: the Enclave ECDH
against P, the tier U secret `r_U` and, on iOS 26+, the Enclave ML-KEM secret, on every iOS version (as Bug 171's D1).
- *Why:* a CryptoKit Enclave blob holds its public key Q in the clear (seen on a Mac, 284 bytes; not yet checked on an
  iPhone), so anyone with the app's files has Q, and a future quantum computer gets the device term from it. Below iOS
  26, `r_U`, in the Keychain, keeps PIN and no-lock accounts out of that attacker's reach when they lack the Keychain.
  A passphrase account holds without it: everything under it is symmetric. The cost is one input to an existing call.
- *`r_U` is reused,* never created for an account or for the new store: every install has it from first launch, so it
  dates only the install. 15c is amended so it is not retired at the conversion. Its loss is the loss of every space,
  as it is today's store's.
- *Backups:* the new store, its `-wal` and the Enclave blob are excluded, as today's stores are.
- *The PIN is part of the key* on the new store, not only a check: code execution has to try up to 10⁶ PINs through
  PBKDF2, where today it cracks the verifiers in under a second. An upgraded install nobody touched keeps the check-only
  PIN.

**Also fixed in the spec:** §1's code block still showed the Enclave term as `ECDH(SE_priv, Q)` with `Q = s·G`, which
gives no device binding (Bug 171); it is marked superseded by `ECDH(SE_priv, P)`, as decided 2026-10-29.

## Lock off and lock on under accounts, 2026-12-10

**Status:** Decided 2026-12-10 by the owner. Not built. Carries 7a–7c (2026-10-29) over to accounts
(`PASSPHRASE_ROLLOUT.md` §3.4).

**Context:** Today `disablePIN(at:)` lowers the gate at the current depth and keeps every verifier, and the app opens
there; `reEnablePIN` routes a known PIN to its depth, so the real PIN typed in the re-enable sheet returns to depth 0.
Under accounts, routing at lock on would leave the account that had no lock behind without any credential, unreachable
while the lock is on and sharing the one no-lock key with whatever account next turns its lock off.

**Decision:**
- Lock off reseals the current account under the no-lock key (`deriveSpaceKey(.none)`), and the app opens into it at
  launch, with one warning the same everywhere. No other account can be reached until the lock is on again.
- Lock on always locks the account you are in with the new PIN or passphrase, and never routes. Other accounts are
  reached only from the lock screen. An account with no lock exists only while the install's lock is off, and there is
  never more than one.
- A PIN at lock on that already opens another account is refused with the common-PIN message and timing. Passphrases
  are generated and never collide. A coercer's new PIN at a decoy becomes that account's lock, as today.
- The real user's way back after a coercer turned the lock off: turn the lock on in that account with a new credential,
  lock, and type the real credential at the lock screen. Two steps where today has one.

**Not chosen:** routing at lock on, as today, which leaves an account with no credential behind.

**Decided the same day by the owner: a random refusal set.** A refused PIN that isn't on the public common-PIN list
could only be a collision, so about 0.5% of PINs are also refused per install: those whose HMAC under `k_refuse` (a key
derived with its own label from `r_U`, the device-unlock tier's random Keychain secret) falls below a threshold. Computed
at each attempt, never stored; the same answer every time on one install; all three checks timed alike; setup refusals
kept off the wrong-try counter. Cost: about 1 in 200 PIN choices refused for no visible reason.

## Moving to the new store, 2026-12-10

**Status:** Decided 2026-12-10 by the owner. Not built. Settles how upgraded installs reach accounts, the conversion of
a Secure Mode install, and fresh installs (`PASSPHRASE_ROLLOUT.md` §3.4, "Moving to the new store"). Checked first by a
walk through every starting state and action against six rules: the real layer never loses access; a decoy looks like a
one-layer install to a live coercer; one image shows nothing beyond Bug 119; no data loss; nothing moves without the
user; passphrases generated and unmatched credentials refused.

**Context:** a passphrase picked by a coercer at a decoy of an install still on today's store could not become an
account without taking the real layer's shared contacts. A passphrase that only locked left tells a live coercer could
see ("Add another space", the store's format); the legacy space for this case brought back a second key format and a
port of today's filter.

**Decision** (today's store: the SwiftData store every install has now; the new store: the one-table store where each
account's rows are sealed under a key derived from its PIN, passphrase or no lock):
- Every 2.1.0 install creates the new store at first launch, with noise and no account. No data moves.
- A layer moves when a lock is set or changed at it, PIN or passphrase, and only its own data moves. A moved decoy keeps
  showing the shared contacts from today's store through a link kept in today's store, sealed under the decoy's key, so
  the link disappears with today's store and never proves the decoy's depth.
- Setting or changing the real layer's lock is the conversion, and it empties today's store completely: each decoy the
  real user made moves when its PIN is typed, or is dropped; layers a coercer created are dropped (7d); decoys that
  already moved need nothing. A partial conversion would leave depth structure proving a depth 0 existed.
- Today's store is overwritten in place, never shrunk or deleted, until it is retired the same way everywhere.
- "Erase this data" at a moved decoy also shreds its link; at a decoy still on today's store it asks for the PIN and
  moves nothing into an empty account, leaving the real layer untouched, in place of today's full wipe.
- The lock screen tries the new store and today's verifiers on every install, in the same time, with one wrong-try
  counter, so every install gets the PIN/keyboard switch (gap 2 closed by a screen change, no data change).
- A fresh 2.1.0 install has the new store only. "Add another space" replaces "Activate Secure Mode" on every install;
  layers that exist keep working until they move.

**Accepted:** every unlock about 1 s slower, on every install; a PIN change becomes a store rewrite with a progress
screen; contacts a coercer made at a decoy that later moved stop showing at deeper decoys (a stated limit); upgraded
installs keep today's store file until it is retired, which a fresh install doesn't have.

**Not chosen:** a passphrase that only locks (A); the legacy space for this case (C).

**Still open, needs a decision:** whether and when today's store is retired; Bug 120.

## Message text and the OS's own readers, 2026-12-22

**Status:** Decided and built 2026-12-22, for 2.1.0. Three gaps below are open, need a decision.

**Context:** an OS assistant can read a conversation after it is decrypted, from the screen or from what is typed. On
iOS 27 Siri AI does so for the app on screen; the user can exclude an app (27.2, Settings > Siri > Excluded Apps), but
we found no way for an app to exclude itself or to check. Signal blocks captures on iOS 27 for the same reason and calls
that incomplete.

**Decision:**
- *Captures:* message content is drawn inside `CaptureShield` (`hiddenFromCapture()`), the secure text field's layer
  chosen for the phrase screens on 2026-12-03. It covers the message list in read and compose, the full-screen photo,
  the draft fields, the attachment chips, and an identity challenge's question. Always on, the same at every depth, with
  no setting: a difference would tell a coercer the depth.
- *Third-party keyboards:* refused in the whole app (`AppDelegate`). One given Full Access can send what is typed off
  the device. Cost: a language only a third-party keyboard offers can't be typed in Occulta.
- *Writing Tools:* off for the whole app, set once on `RootView`, and again inside the shield, which doesn't inherit it.

**What it doesn't do:** it is no protection from iOS itself or from an implant. Both can read the app's memory and its
accessibility tree, which VoiceOver needs and which still holds the text.

**Open, needs a decision:**
- *The suggestion bar:* the system keyboard shows the word being typed above the keys, although autocorrection is off
  (seen on iOS 26.2 and 27.2). The keyboard is drawn outside the app, so a capture taken while typing shows that word.
  SwiftUI has no setting for the bar. Untested options: a UIKit text view with spell checking off, or our own keyboard.
- *Menus over messages:* the Liquid Glass of an open menu shows what is behind it, blurred past reading on the display.
  A capture the app makes of itself skips the blur, and there the text was legible. That a system screenshot keeps the
  blur is not confirmed; the release checklist checks it.
- *The vault and the Sign tab:* a revealed vault entry, the new-entry sheet and the text to sign are not shielded.

**Not chosen:** putting the whole window in the secure layer. It would cover menus too, but it moves the window's own
layer, so an iOS change could leave the entire app blank rather than one view unprotected.

**For the merge with the accounts branches:** `CaptureShield.swift` and its tests exist there too, for the phrase
screens. Keep this version: the same initialiser, plus sizing to its content, the model context, and a presenter for
sheets and menus. Never pass the whole environment (`\.self`) into it: text fields inside then take no taps.

---

## Attachment metadata and file names: what is still open, 2026-12-22

**Status:** Open, needs a decision, all of it. The recommendations below are not decisions.

**Context:** `bugs.md` Bugs 251 and 252. Photos and image files attached in the app are now stripped of location and camera
metadata, and a picked file is staged under a random name. Both gaps are in the shipped 2.0.5. What follows was not decided or
not fixed.

**1. Video metadata.** Video is sent with its metadata, location included, by both routes. It is streamed into the sealed file so
that no plaintext is written.
- (a) Overwrite the location atoms with same-size `free` atoms as the bytes stream past. No re-encode, no plaintext file. Needs an
  MP4/QuickTime atom walker; timed metadata tracks need separate handling.
- (b) Remux through `AVAssetWriter`'s in-memory segment output. The result is a fragmented MP4.
- (c) `AVAssetExportSession` with its sharing metadata filter. Least code, but it writes the video to disk as plaintext.
- (d) Send as now, and tell the sender.
- *Recommended:* prototype (a) on footage from a real iPhone. None of these has been tried.

**2. The share route sends an image it can't strip.** When `ShareSession.stripEXIF` returns nil (a format ImageIO can't parse or
write, such as WebP or SVG), the original bytes are sent.
- (a) Refuse it, as the app now does. Those formats can then no longer be shared through the extension.
- (b) Leave it.
- *Recommended:* (a), so the two routes give the same answer.

**3. Animated and multi-picture images.** The app refuses them; the share route silently keeps the first frame.
- (a) Strip every frame and keep the animation, on both routes. More code: frame timing and loop count have to be carried over,
  and each format needs its own check that nothing identifying survives.
- (b) Refuse on both routes.
- (c) Leave the two routes different.
- *Recommended:* (a) for GIF and APNG, (b) for the rest. Spatial photos may count as two pictures and be refused today; not tried.

**4. Image formats the app can no longer attach.** WebP and SVG, and by the same rule camera RAW (not tried) and damaged files.
- (a) Keep refusing.
- (b) Convert WebP and RAW to JPEG or PNG before stripping. The recipient gets a different format from the file picked.
- *Recommended:* (a) until a user reports it.

**5. Drafts saved by an earlier build** hold their photos unstripped, and send them that way.
- (a) Strip image attachments when a draft is restored (`ComposeViewModel.adopt`). It has to open and reseal them, and say
  something when one can't be stripped.
- (b) Leave them. The exposure ends when those drafts are sent or deleted.
- *Recommended:* (a).

**6. An image file is recognised by its extension.** One with a wrong or missing extension is sent as picked.
- (a) Also check the first bytes for known image signatures, without handing the file to ImageIO.
- (b) Leave it.
- *Recommended:* (a).

**7. A draft's copy keeps the unsanitized extension** (Bug 252), so the part of a name after its last dot can appear in `Drafts/`.
- (a) Sanitize it in `Message.Draft.attachmentFilename`, falling back to the old name when loading, or existing drafts lose that
  attachment.
- (b) Leave it.
- *Recommended:* (a).

**8. Which release.** The fix is on a branch based on `release/v2.1.0`.
- (a) Ship it with 2.1.0.
- (b) Also backport it to a 2.0.x release, since 2.0.5 users are sending locations now.
- *Recommended:* (b) if a 2.0.x release is still possible. The backport has not been tried.

---

## A deleted contact's row is kept, and emptied, 2026-12-23

**Status:** Decided (Yura), shipped with `bugs.md` Bug 255 (`Docs/Features/Secure Mode/bugs.md`).

**Decision:** Deleting a contact keeps its row and removes everything on it that says who it was: names, organisation,
photo, birthday, note, phone numbers, addresses, web addresses, signed attributes, keys, and the identifier. There is no
restore, and nothing is kept for one.

**Why:** The row stays so that the number of contacts on disk doesn't drop on a delete. Its contents were sealed, but under
a key that needs only an unlocked phone, and the app tells the person that deleting removes all information.

**If restore is built:** it can keep details only for deletions made after it ships, and it has to decide what to keep,
how long, and how to keep the contact's depth, which deletion scrubs today.
