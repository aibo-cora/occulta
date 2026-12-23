//
//  DatabaseMigration.swift
//  Occulta
//
//  One-time migration from EncryptionScheme.v1_identityDerived to v2_hybridPQ.
//
//  Responsibilities:
//    1. Decrypt every field with the v1 key (no AAD)
//    2. Re-encrypt with the v2 hybrid key (with AAD)
//    3. Encrypt identifierFromOutside and identifierAcquirer (previously plaintext)
//    4. Mark each record's encryptionScheme = 2 after successful re-encryption
//    5. Save per-record for crash safety
//

import Foundation
import SwiftData
import CryptoKit
import OccultaFormats

struct DatabaseMigration {

    enum MigrationError: Error {
        case legacyDecryptionFailed(field: String, contactID: String)
        case encryptionFailed(field: String, contactID: String)
        case hybridKeyUnavailable
        case legacyKeyUnavailable

        /// Legacy decryption *threw* rather than returning nil.
        ///
        /// The two are not interchangeable and only this one occurs in practice:
        /// `decryptLegacy` surfaces an AES-GCM tag mismatch as a thrown
        /// `CryptoKitError.authenticationFailure`, so `guard let … else { throw
        /// legacyDecryptionFailed }` never fires for it and the field and contact were
        /// being discarded in exactly the failure mode that happens. See Bug 90.
        ///
        /// `alreadyV2` is the diagnostic that matters: it records whether the field could
        /// be read with the *current* key, which means it had already been migrated and
        /// this row is half-converted — Bug 90's second defect, observed rather than
        /// inferred.
        case legacyDecryptionThrew(field: String, contactID: String, alreadyV2: Bool, underlying: Error)
    }

    /// Run the v1 → v2 migration for all contacts in the given context.
    ///
    /// Processes one contact at a time. Each contact is fully re-encrypted
    /// and saved before moving to the next. If the app is killed mid-migration,
    /// already-migrated contacts have `encryptionScheme == 2` and will be skipped
    /// on the next launch.
    ///
    /// - Parameters:
    ///   - modelContext: The SwiftData context to fetch and save contacts.
    ///   - legacyCrypto: Crypto manager configured with the v1 key path.
    ///   - newCrypto: Crypto manager configured with the v2 hybrid key path.
    static func migrateToV2(modelContext: ModelContext, legacyCrypto: LegacyCryptoProtocol, newCrypto: CryptoProtocol) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let descriptor = FetchDescriptor<Contact.Profile>(
            predicate: #Predicate { $0.encryptionScheme == v1 }
        )
        let contacts = try modelContext.fetch(descriptor)

        for contact in contacts {
            // One contact's failure must not end the pass (Bug 90). Before this, a bare
            // `try` here meant the first row whose legacy ciphertext would not authenticate
            // stopped every row after it, permanently — and the rows after it may be
            // perfectly migratable, which is what made it a bug rather than a row with
            // unrecoverable data.
            do {
                if contact.deletionToken == nil {
                    try self.migrateContact(contact, legacyCrypto: legacyCrypto, newCrypto: newCrypto)
                }
                // Soft-deleted rows: skip re-encryption but advance the scheme marker
                // so they are never fetched again on subsequent launches.
                //
                // Inside the `do` deliberately: a throwing save must roll back too.
                contact.encryptionScheme = EncryptionScheme.v2_hybridPQ.rawValue
                try modelContext.save()
            } catch {
                // Discard this contact's partial mutation. `migrateContact` assigns field by
                // field, so a throw partway leaves earlier fields already converted on the
                // live object; without this the next contact's `save()` would commit them and
                // create exactly the half-converted row this fix exists to repair.
                //
                // Safe because `LaunchSequence.run` suspends autosave for the whole sequence and this
                // migration runs first, so nothing else has pending changes on this context —
                // correct by ordering, which is why it is written down here.
                modelContext.rollback()

                // The marker is deliberately not advanced: the row stays at v1 and is retried
                // next launch. Marking it v2 would collapse "not yet migrated" into "migrated"
                // and destroy the only evidence that a retry is possible — the same reasoning
                // as Bug 80's `reencryptPreserving`.
            }
        }
    }

    /// One-time backfill for contacts whose `visibleThroughDepth` predates the
    /// "never nil" creation-time stamp (Contact+Manager.swift). A lingering nil marks
    /// a contact as pre-dating that fix — a forensic tell distinct from its encrypted
    /// content, since column presence/absence is visible without decryption. Re-seals
    /// every nil row to encrypted Int.max (safe/never-classified), identical in meaning
    /// to nil but indistinguishable in column presence from every other contact. See
    /// forensic-trace-avoidance.md S6.
    ///
    /// Idempotent: the predicate only matches remaining nil rows, so already-backfilled
    /// contacts are skipped on subsequent launches.
    ///
    /// Excludes soft-deleted rows (Bug 97): a deleted row with a nil stamp is left for
    /// `migrateScrubDeletedDepthStamps` to handle with keyless random bytes. Stamping it
    /// here instead would seal a fresh value under the *current* key on a row whose other
    /// fields don't decrypt under it — the exact asymmetry Bug 88's keyless-filler remedy
    /// was written to avoid.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateSafeContactVisibilityBackfill(modelContext: ModelContext) throws {
        let descriptor = FetchDescriptor<Contact.Profile>(
            predicate: #Predicate { $0.visibleThroughDepth == nil && $0.deletionToken == nil }
        )
        let contacts = try modelContext.fetch(descriptor)
        guard !contacts.isEmpty else { return }

        for contact in contacts {
            contact.visibleThroughDepth = try DepthCodec.encode(Int.max).encrypt()
        }
        try modelContext.save()
    }

    /// Resets every live contact's `globalTrusteeDepth` to a sealed, fixed-width -1, the value
    /// every row holds once Global Trustees are retired (`decisions.md`, "Backup recovery
    /// lives only in the Vault tab; Global Trustees retired").
    ///
    /// A trustee's stamp was the depth they were marked at, sealed under the local key, which
    /// opens without Face ID: a contact marked at depth 2 told anyone running code as the app
    /// that a depth 2 exists (`bugs.md` Bug 149). Also covers what the old backfill did: a
    /// nil stamp (a contact predating the field) becomes -1.
    ///
    /// Rewrites only a stamp that is nil or decrypts to anything but a fixed-width -1. A row
    /// already there is left byte-identical, so an ordinary launch rewrites nothing. A stamp
    /// that doesn't decrypt is left alone too, as `migrateDepthFieldsToFixedWidth` does: a
    /// readable -1 among a row's unreadable fields is the mixed-readability row Bug 97 rejected.
    /// The local key is derived once for the pass. Soft-deleted rows are
    /// `migrateScrubDeletedDepthStamps`'s (Bug 97). Runs on every launch and touches no depth.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateRetireGlobalTrustees(modelContext: ModelContext) throws {
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.deletionToken == nil })
        )
        guard !contacts.isEmpty,
              let key = try Manager.Ambient.keyManager.createHybridLocalEncryptionKey()
        else { return }

        var didChange = false
        for contact in contacts {
            if let stamp = contact.globalTrusteeDepth {
                guard let plain = stamp.decrypt(using: key) else { continue }
                if stamp.count == DepthCodec.sealedSize, DepthCodec.decode(plain) == -1 { continue }
            }
            contact.globalTrusteeDepth = try DepthCodec.encode(-1).encrypt(using: key)
            didChange = true
        }
        if didChange { try modelContext.save() }
    }

    /// One-time backfill for contacts predating the `originDepth` field — every
    /// pre-existing contact starts nil after the lightweight schema migration adds the
    /// column. Nil is not a valid steady state for this field (same invariant as
    /// `visibleThroughDepth`/`globalTrusteeDepth`); backfills to encrypted 0.
    ///
    /// 0 is the only safe default: there is no historical record of what depth any
    /// existing contact was actually added at, and 0 ("not duress-origin, defer to the
    /// existing ceiling") guarantees no existing contact is ever retroactively confined
    /// to a wrong guessed depth.
    ///
    /// Idempotent: the predicate only matches remaining nil rows.
    ///
    /// Excludes soft-deleted rows (Bug 97) — see `migrateSafeContactVisibilityBackfill`'s
    /// doc comment for why.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateOriginDepthBackfill(modelContext: ModelContext) throws {
        let descriptor = FetchDescriptor<Contact.Profile>(
            predicate: #Predicate { $0.originDepth == nil && $0.deletionToken == nil }
        )
        let contacts = try modelContext.fetch(descriptor)
        guard !contacts.isEmpty else { return }

        for contact in contacts {
            contact.originDepth = try DepthCodec.encode(0).encrypt()
        }
        try modelContext.save()
    }

    /// Converts any remaining legacy JSON depth plaintexts to `DepthCodec`'s fixed-width
    /// format, so every row's ciphertext is the same length regardless of value (Bug 85).
    ///
    /// Runs at launch rather than inside rotation, and that is the point: rotation only
    /// happens on devices that use Secure Mode, so a format transition riding it would
    /// leave the format mix correlated with the very secret the fix exists to hide. A
    /// launch pass runs identically on every install, which is what restores uniformity
    /// as the innocent baseline.
    ///
    /// Four cases are deliberately left byte-identical rather than rewritten:
    ///
    /// - **Absent (nil).** For `Contact.Profile` the three backfills above own that case, so
    ///   this pass must run after them and must not manufacture a value of its own. For
    ///   `VaultEntry` nil is a legitimate steady state rather than a gap — `isEntryVisible`
    ///   reads it as "visible at every depth" for entries pre-dating the field — so
    ///   inventing a value there would change what the user sees. Either way: leave it.
    /// - **Undecryptable.** This is the important one. `isVisible` fails *closed* on a
    ///   ciphertext it cannot read — "non-nil field that won't decrypt = sensitive shell;
    ///   exclude" — so a stranded row is currently *hidden*. Resolving it to a default
    ///   here would persist that default, and the only permissive default available
    ///   (`Int.max`) means visible at every duress depth. That is Bug 87's failure mode;
    ///   written into a migration it would fire on every stranded row at once instead of
    ///   one per rotation. Preserving the bytes keeps the fail-closed reading intact.
    /// - **Already fixed-width.** Makes the pass idempotent across launches.
    /// - **Would not survive the round-trip.** A belt-and-braces guard: the value is only
    ///   rewritten when decoding the re-encoded form reproduces it exactly, so the pass
    ///   can never quietly change a value it did not fully understand.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateDepthFieldsToFixedWidth(modelContext: ModelContext) throws {
        // Live rows only. A soft-deleted row's stamps belong to
        // `migrateScrubDeletedDepthStamps`, which replaces the value outright rather than
        // converting it; normalising one here first would hand that pass a row it can no
        // longer tell apart from an already-scrubbed one (Bug 89).
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.deletionToken == nil })
        )
        var didChange = false

        for contact in contacts {
            if let rewritten = try Self.fixedWidthRewrite(of: contact.visibleThroughDepth) {
                contact.visibleThroughDepth = rewritten
                didChange = true
            }
            if let rewritten = try Self.fixedWidthRewrite(of: contact.globalTrusteeDepth) {
                contact.globalTrusteeDepth = rewritten
                didChange = true
            }
            if let rewritten = try Self.fixedWidthRewrite(of: contact.originDepth) {
                contact.originDepth = rewritten
                didChange = true
            }
        }

        // VaultEntry carries the same kind of stamp under the same local DB key. Its range
        // is narrower — no Int.max sentinel, only a depth — so the leak is the second-order
        // one: a depth of 10 or more is two JSON bytes where a smaller one is one. Same
        // defect, same fix.
        for entry in try modelContext.fetch(FetchDescriptor<VaultEntry>()) {
            if let rewritten = try Self.fixedWidthRewrite(of: entry.visibleThroughDepth) {
                entry.visibleThroughDepth = rewritten
                didChange = true
            }
        }

        // AppLayerConfig's two scalar depths. Only the scalars: the padded arrays on the
        // same model are Bug 86, where the format and `fillerSize` have to change together
        // and a sequence number does not fit a depth's one-byte payload at all.
        //
        // These are also written rarely — `coercerBaseDepth` only on a coercion event — so
        // without this pass they would sit in the old format almost indefinitely, unlike
        // fields that any classification change rewrites.
        for config in try modelContext.fetch(FetchDescriptor<AppLayerConfig>()) {
            if let rewritten = try Self.fixedWidthRewrite(of: config.persistedDepth) {
                config.persistedDepth = rewritten
                didChange = true
            }
            if let rewritten = try Self.fixedWidthRewrite(of: config.coercerBaseDepth) {
                config.coercerBaseDepth = rewritten
                didChange = true
            }
        }

        if didChange { try modelContext.save() }
    }


    /// The fixed-width re-encryption of `field`, or nil when it must be left untouched.
    /// Every nil return is a case the migration is required not to rewrite — see
    /// `migrateDepthFieldsToFixedWidth`.
    private static func fixedWidthRewrite(of field: Data?) throws -> Data? {
        if case .converted(let sealed) = try Self.rewriteOutcome(of: field) { return sealed }
        return nil
    }

    /// Why a field was or was not rewritten. Every non-`converted` case is one the migration
    /// is required not to touch — the distinction exists so a device can report *which*,
    /// since "nothing changed" has six very different causes and they are not equally benign.
    enum DepthRewriteOutcome {
        case converted(Data)
        case absent             // nil — the backfills own it, or VaultEntry's "visible" state
        case undecryptable      // present but the key cannot read it — leave the bytes alone
        case undecodable        // decrypts, but neither format parses
        case alreadyFixedWidth  // nothing to do; keeps the pass idempotent
        case wouldNotRoundTrip  // the value would not survive re-encoding — refuse to guess
        case sealFailed         // decoded fine, but could not be re-encrypted
    }

    static func rewriteOutcome(of field: Data?) throws -> DepthRewriteOutcome {
        guard let field                             else { return .absent }
        guard let plain = field.decrypt()           else { return .undecryptable }
        guard let value = DepthCodec.decode(plain)  else { return .undecodable }
        let reencoded = DepthCodec.encode(value)
        guard reencoded != plain                    else { return .alreadyFixedWidth }
        guard DepthCodec.decode(reencoded) == value else { return .wouldNotRoundTrip }
        guard let sealed = try reencoded.encrypt()  else { return .sealFailed }
        return .converted(sealed)
    }

    /// Carries every contact's prekey state from the retired `forwardSecrecyEncrypted` into `prekeyRecordEncrypted`,
    /// and sets the old field to nil (prekey continuity stage 1, `DESIGN.md` "Migration").
    ///
    /// One pass over every row, live and soft-deleted, rather than converting each record when it's first opened:
    /// whether a row is converted shows without any key (a variable-length JSON blob or nil, against a fixed 16 KB
    /// record), so a lazy conversion would leave unconverted exactly the contacts never opened, which after the
    /// per-depth reseal are the ones hidden from the depth in use. It runs before that reseal for the same reason.
    ///
    /// Afterwards every row's new field is present at one size and every row's old field is nil, whatever the row
    /// held:
    ///
    /// - **Live row.** Today's record, converted by `PrekeyRecordCodec`, dropping the contact's keys if they are
    ///   outside the bookkeeper's limits. One that won't decrypt, decode or fit
    ///   becomes an empty record with legacy keys marked in use, as `ContactManager.prekeyRecord(for:)` reads an
    ///   unreadable one: the keys held from that contact are lost, and their next long-term message restores
    ///   them. No old record at all means no message was ever exchanged, so no legacy keys either.
    /// - **Soft-deleted row.** No keys are kept for a deleted contact, so its record is empty, decided by
    ///   readability as `migrateScrubDeletedDepthStamps` decides the depth stamps: sealed when the row's
    ///   `deletionToken` decrypts, as `deleteContact` writes it; random bytes at the sealed length when it
    ///   doesn't, so the field doesn't read cleanly on a row nothing else on which does.
    ///
    /// Rows still at the v1 scheme are skipped: their old field isn't under the current key yet, and `migrateToV2`
    /// retries them first. Idempotent: a row with a new field and no old one is left byte-identical.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migratePrekeyRecords(modelContext: ModelContext) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.encryptionScheme != v1 })
        )
        var didChange = false

        for contact in contacts {
            guard contact.prekeyRecordEncrypted == nil || contact.retiredForwardSecrecyEncrypted != nil else { continue }

            if contact.prekeyRecordEncrypted == nil {
                if let token = contact.deletionToken {
                    contact.prekeyRecordEncrypted = token.decrypt() == Data([1])
                        ? try Self.sealedPrekeyRecord(.empty)
                        : Data.randomBytes(try Self.sealedPrekeyRecord(.empty).count)
                } else {
                    contact.prekeyRecordEncrypted = try Self.sealedPrekeyRecord(
                        Self.carriedOverPrekeyRecord(from: contact.retiredForwardSecrecyEncrypted)
                    )
                }
            }
            contact.retiredForwardSecrecyEncrypted = nil
            didChange = true
        }

        if didChange { try modelContext.save() }
    }

    /// Rewrites every contact's prekey record at version 3's capacity (`PQ_FORWARD_SECRECY.md` §9, step 3), so that
    /// every row is one size again after the ML-KEM halves made the record 80 KiB.
    ///
    /// One pass over every row, live, soft-deleted and empty, for the reason `migratePrekeyRecords` gives: a row's size
    /// shows without any key, so converting rows as they are opened would leave the contacts not visible at the depth in
    /// use as the old size. It runs after `migratePrekeyRecords`, which writes the rows it creates at the new size, and
    /// before anything else writes a record.
    ///
    /// Whatever a row at another size held, it ends at the new size, because a row left at the old one stands out
    /// against the rest without any key (§9, §10):
    ///
    /// - **Live row whose record reads.** Decrypted, decoded whichever version, and encoded again: every key is kept
    ///   and nothing changes but the capacity.
    /// - **Live row that doesn't decrypt or doesn't decode.** The record `ContactManager.prekeyRecord(for:)` already
    ///   reads it as, sealed: empty, with legacy keys marked in use. This build loses nothing it could use. The
    ///   launch migrations run only once the reseal has succeeded, and it has moved every row's field under the one
    ///   local key, so a row that doesn't decrypt now is stranded, not waiting to be moved.
    /// - **Soft-deleted row.** No keys are kept for a deleted contact, so the sealed empty record when its
    ///   `deletionToken` decrypts, and random bytes at the new sealed size when it doesn't, as `migratePrekeyRecords`
    ///   decides, whatever the old field held.
    /// - **A row already at the new size** is left byte-identical, so a second launch rewrites nothing. The size is
    ///   that of a sealed empty record, which every sealed record shares.
    ///
    /// Saved in batches, so a crash midway leaves rows of both sizes and the next launch finishes them. Skips v1 rows
    /// until `migrateToV2` has converted them, and rows with no record, which `migratePrekeyRecords` writes.
    ///
    /// The local DB key is derived once, before any row, and held for the whole pass. A row it fails to open then failed
    /// with the key in hand, so it is unreadable and not out of reach: if the key were derived again for each row, one that
    /// became unavailable midway (a device that locks during a long pass) would make every row after it look unreadable,
    /// and each would be overwritten.
    ///
    /// - Throws: `hybridKeyUnavailable` before touching any row, when the local DB key can't be derived, and the same if
    ///   it can't seal later. The pass then retries at the next unlock.
    static func migratePrekeyRecordCapacity(modelContext: ModelContext) throws {
        guard let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey() else {
            throw MigrationError.hybridKeyUnavailable
        }
        let codec = PrekeyRecordCodec()
        let seal = { (record: PrekeyRecord) throws -> Data in
            guard let sealed = try codec.encode(record).encrypt(using: key) else { throw MigrationError.hybridKeyUnavailable }
            return sealed
        }
        let current = try seal(.empty).count
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.encryptionScheme != v1 })
        )
        var unsaved = 0

        for contact in contacts {
            guard let field = contact.prekeyRecordEncrypted, field.count != current else { continue }

            if let token = contact.deletionToken {
                contact.prekeyRecordEncrypted = token.decrypt(using: key) == Data([1])
                    ? try seal(.empty)
                    : Data.randomBytes(current)
            } else if let plaintext = field.decrypt(using: key), let record = try? codec.decode(plaintext) {
                contact.prekeyRecordEncrypted = try seal(record)
            } else {
                var unreadable = PrekeyRecord.empty
                unreadable.legacyKeys = .inUse
                contact.prekeyRecordEncrypted = try seal(unreadable)
            }

            unsaved += 1
            if unsaved == Self.prekeyRecordSaveBatch {
                try modelContext.save()
                unsaved = 0
            }
        }

        if unsaved > 0 { try modelContext.save() }
    }

    /// Rows rewritten between saves by `migratePrekeyRecordCapacity`.
    private static let prekeyRecordSaveBatch = 50

    /// A live row's record from its old one; see `migratePrekeyRecords`. Also `ContactManager.prekeyRecord(for:)`'s
    /// for a row the launch pass didn't reach.
    static func carriedOverPrekeyRecord(from old: Data?) -> PrekeyRecord {
        guard let old else { return .empty }
        let codec = PrekeyRecordCodec()
        if let plaintext = old.decrypt(),
           var record = try? codec.decode(plaintext),
           (try? codec.encode(record)) != nil {
            // Before stage 1 the contact's keys were held to looser bounds. Keys outside today's are dropped, as
            // `accept` would refuse them; our pending batch stays, and the contact's next batch replaces them.
            if !record.inboundBatches.allSatisfy({ PrekeyBookkeeper.fitsLimits($0.keys) }) {
                record.inboundBatches = []
            }
            return record
        }
        var fresh = PrekeyRecord.empty
        fresh.legacyKeys = .inUse
        return fresh
    }

    private static func sealedPrekeyRecord(_ record: PrekeyRecord) throws -> Data {
        guard let sealed = try PrekeyRecordCodec().encode(record).encrypt() else { throw MigrationError.hybridKeyUnavailable }
        return sealed
    }

    /// Seals the empty card state into every row whose `introductionCardEncrypted` is nil (introduction cards
    /// stage A, `Docs/Features/Introduction Cards/BUILD_PLAN.md`).
    ///
    /// One pass over every row, live, hidden and soft-deleted, for the reason `migratePrekeyRecords` gives: a
    /// NULL against a fixed-size sealed field would separate the contacts the pass never reached, and without any
    /// key. A soft-deleted row gets the same sealed empty state a deletion writes. Rows still at the v1 scheme are
    /// skipped, as there: `migrateToV2` retries them first, and the launch after finds them.
    ///
    /// If it fails, the fields stay nil, read as `.empty` (`Contact.Profile.cardState`), and the pass retries at
    /// the next launch or unlock. Touches no other field. Idempotent: a row that has the field is left
    /// byte-identical.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateCardFields(modelContext: ModelContext) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.encryptionScheme != v1 })
        )
        var didChange = false

        for contact in contacts where contact.introductionCardEncrypted == nil {
            guard let sealed = try CardStateCodec().encode(.empty).encrypt() else { throw MigrationError.hybridKeyUnavailable }
            contact.introductionCardEncrypted = sealed
            didChange = true
        }

        if didChange { try modelContext.save() }
    }

    /// Seals the empty challenge state into every row whose `challengeStateEncrypted` is nil (`bugs.md` Bug 180).
    ///
    /// A copy of `migrateCardFields`, for the same reasons: one pass over every row, live, hidden and soft-deleted,
    /// because a NULL against a fixed-size sealed field would separate the contacts the pass never reached, and
    /// without any key; a soft-deleted row gets the same sealed empty state a deletion writes; rows still at the v1
    /// scheme are skipped until `migrateToV2` has converted them.
    ///
    /// If it fails, the fields stay nil, read as empty (`Contact.Profile.challengeState`), and the pass retries at
    /// the next launch or unlock. Touches no other field. Idempotent: a row that has the field is left
    /// byte-identical.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateChallengeFields(modelContext: ModelContext) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.encryptionScheme != v1 })
        )
        var didChange = false

        for contact in contacts where contact.challengeStateEncrypted == nil {
            guard let sealed = try ChallengeStateCodec().encode(.empty).encrypt() else { throw MigrationError.hybridKeyUnavailable }
            contact.challengeStateEncrypted = sealed
            didChange = true
        }

        if didChange { try modelContext.save() }
    }

    /// Seals the empty pairing state into every key row whose `pairingEncrypted` is nil (`bugs.md` Bug 196).
    ///
    /// A copy of `migrateCardFields`, for the same reasons: one pass over every row, live, hidden and soft-deleted,
    /// because a NULL against a fixed-size sealed field would separate the pairings the pass never reached, and without
    /// any key; a soft-deleted row gets the same sealed empty state a deletion writes; rows still at the v1 scheme are
    /// skipped until `migrateToV2` has converted them. A key row belongs to a contact, so the pass walks contacts.
    ///
    /// If it fails, the fields stay nil, read as empty (`ContactManager.pairingState(of:)`), and the pass
    /// retries at the next launch or unlock. Touches no other field. Idempotent: a row that has the field is left
    /// byte-identical.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migratePairingFields(modelContext: ModelContext) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.encryptionScheme != v1 })
        )
        var didChange = false

        for key in contacts.flatMap({ $0.contactPublicKeys ?? [] }) where key.pairingEncrypted == nil {
            guard let sealed = try PairingCodec().encode(.empty).encrypt() else { throw MigrationError.hybridKeyUnavailable }
            key.pairingEncrypted = sealed
            didChange = true
        }

        if didChange { try modelContext.save() }
    }

    /// Moves a postal `country` that is still under the v1 key onto the current one (`bugs.md` Bug 216).
    ///
    /// `migrateContact` left `country` out of its field list, so a v1 contact's value stayed sealed under the v1 key, a
    /// function of the identity public key, while the row was marked v2 and nothing retried it. The list is fixed; this
    /// pass repairs the rows that were converted before it was.
    ///
    /// A value is touched only if it does not open under the current key and does open under the v1 key. One that opens
    /// under the current key is left byte-identical, and one that opens under neither (a row stranded by a rotation, or
    /// noise) is left as it is, which is what the key reseal does with a value it can't open. Empty values are skipped. Rows still at the v1 scheme are `migrateToV2`'s,
    /// and soft-deleted rows are skipped as there: their content is erased.
    ///
    /// Migration plan, nothing is lost: the plaintext is read before anything is written, the new ciphertext is opened and
    /// compared with it before it replaces the old, and every change is committed by one `save()` at the end, so a failure
    /// leaves every row as it was and the next launch tries again. Idempotent: once a row is resealed it opens under the
    /// current key and is skipped, so the pass writes nothing on a store without such rows. The column is a sealed string
    /// either way, so its size does not change. The passphrase release reads every field: after this pass no `country` is
    /// left that only the v1 key opens.
    ///
    /// - Parameters:
    ///   - modelContext: The context to fetch and save postal addresses.
    ///   - legacyCrypto: Opens values sealed under the v1 key.
    ///   - newCrypto: The current key, as `Manager.Crypto()` derives it.
    static func migrateCountryOrphans(modelContext: ModelContext, legacyCrypto: LegacyCryptoProtocol, newCrypto: CryptoProtocol) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let addresses = try modelContext.fetch(FetchDescriptor<Contact.Profile.PostalAddress>())
        var didChange = false

        for address in addresses {
            guard let profile = address.profile, profile.encryptionScheme != v1, profile.deletionToken == nil,
                  !address.country.isEmpty, let sealed = Data(base64Encoded: address.country), !sealed.isEmpty
            else { continue }

            // Under the current key already: nothing to do, and nothing to write.
            if (try? newCrypto.decrypt(data: sealed)) != nil { continue }

            guard let plaintext = try? legacyCrypto.decryptLegacy(data: sealed),
                  let resealed = try newCrypto.encrypt(data: plaintext),
                  try newCrypto.decrypt(data: resealed) == plaintext
            else { continue }

            address.country = resealed.base64EncodedString()
            didChange = true
        }

        if didChange { try modelContext.save() }
    }

    /// Clears the routing key and pair keys from key rows that were revoked before `ContactManager.reset(identity:)` did it
    /// (`bugs.md` Bug 201).
    ///
    /// A revoke only stamped `expiredOn`, so the expired row kept its pairing column: the routing key and the Enclave
    /// blobs of the pair keys. A re-pair clears the rows it retires; this does the same for the rows a revoke expired, by
    /// writing the sealed empty state over any whose column reads as a pairing that holds something.
    ///
    /// One pass over every row of every contact that is no longer at the v1 scheme, live, hidden and soft-deleted, so the
    /// pass reaches the same rows at every depth. A row that is not expired is the current pairing and is never touched. A
    /// column that can't be read is left as it is: it may be mid-reseal, and an unreadable value isn't one this can judge.
    ///
    /// Migration plan, nothing is lost: only a row that is already expired is changed, and nothing reads an expired row's
    /// pairing (`ContactManager.pairingState(for:)` looks at the current key). The empty state is sealed at the same size as
    /// the state it replaces, so the column's length doesn't change. Every change is committed by one `save()` at the end,
    /// so a failure leaves every row as it was and the next launch tries again. Idempotent: a cleared row reads as empty and
    /// is skipped, so a store with nothing to clear is not written.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateRevokedPairings(modelContext: ModelContext) throws {
        let v1 = EncryptionScheme.v1_identityDerived.rawValue
        let contacts = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.encryptionScheme != v1 })
        )
        var didChange = false

        for key in contacts.flatMap({ $0.contactPublicKeys ?? [] }) where key.expiredOn != nil {
            guard let sealed = key.pairingEncrypted, let plaintext = sealed.decrypt(),
                  let state = try? PairingCodec().decode(plaintext), state != .empty
            else { continue }
            guard let empty = try PairingCodec().encode(.empty).encrypt() else { throw MigrationError.hybridKeyUnavailable }
            key.pairingEncrypted = empty
            didChange = true
        }

        if didChange { try modelContext.save() }
    }

    /// Empties the contacts that earlier builds marked deleted and left whole (`bugs.md` Bug 255): names, photo, numbers,
    /// addresses, keys, and the identifier, as `deleteContact` does now.
    ///
    /// Migration plan, nothing the app can show is lost: no screen or export reads a deleted contact, and there is no
    /// restore. Live and hidden contacts are not touched, so the pass does the same at every depth. All rows are
    /// committed by one `save()`, so a failure leaves them as they were and the next launch tries again. Idempotent: an
    /// emptied row is not written again.
    ///
    /// Runs before `migrateUnlinkedContactRows`, which deletes the rows this unlinks.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateEmptyDeletedContacts(modelContext: ModelContext) throws {
        let deleted = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.deletionToken != nil })
        )
        let full = deleted.filter(\.holdsDetails)
        guard !full.isEmpty else { return }

        for contact in full {
            guard let identifier = try Data(UUID().uuidString.utf8).encrypt()?.base64EncodedString() else {
                throw MigrationError.hybridKeyUnavailable
            }
            contact.empty(replacingIdentifierWith: identifier)
        }
        try modelContext.save()
    }

    /// Deletes the phone, email, postal, URL and key rows that no contact holds (`bugs.md` Bugs 254, 255).
    ///
    /// Editing and deleting a contact unlink its old rows. Both empty them first, and this deletes them, with any key row
    /// no contact holds, at launch, when no screen holds one. Earlier builds didn't empty them either, so theirs still hold
    /// their sealed values, the values the person had removed among them.
    ///
    /// Migration plan, nothing is lost: every screen and export reaches these rows through a contact's relationship, so a
    /// row with no contact is one the app can't show. The rows a contact holds are not touched, so the pass does the same
    /// at every depth. All deletes are committed by one `save()`, so a failure leaves every row
    /// as it was and the next launch tries again. Idempotent: a store with no such row is not written.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and delete rows.
    static func migrateUnlinkedContactRows(modelContext: ModelContext) throws {
        var unlinked: [any PersistentModel] = []
        unlinked += try modelContext.fetch(FetchDescriptor<Contact.Profile.PhoneNumber>()).filter { $0.profile == nil }
        unlinked += try modelContext.fetch(FetchDescriptor<Contact.Profile.EmailAddress>()).filter { $0.profile == nil }
        unlinked += try modelContext.fetch(FetchDescriptor<Contact.Profile.PostalAddress>()).filter { $0.profile == nil }
        unlinked += try modelContext.fetch(FetchDescriptor<Contact.Profile.URLAddress>()).filter { $0.profile == nil }
        unlinked += try modelContext.fetch(FetchDescriptor<Contact.Profile.Key>()).filter { $0.profile == nil }
        guard !unlinked.isEmpty else { return }

        for row in unlinked { modelContext.delete(row) }
        try modelContext.save()
    }

    /// Deletes any remaining `GlobalShardConfig` rows, the old depth-0-only global trustee
    /// list. It used to stamp `globalTrusteeDepth = encrypt(0)` on those contacts first (the
    /// shard-custody bug doc, item 3); with Global Trustees retired it stamps nothing, which
    /// would otherwise re-mark them at every launch that still finds a row (`bugs.md` Bug 149).
    ///
    /// `GlobalShardConfig` stays declared in the schema for this release only, rather
    /// than being removed outright — dropping a whole `@Model` type relies entirely on
    /// SwiftData's automatic lightweight-migration inference (this project has no
    /// `VersionedSchema`/`SchemaMigrationPlan`), untested here with real user data.
    /// The model is fully orphaned by app code after this migration runs; actual
    /// removal is deferred to a later release.
    ///
    /// Idempotent: once the rows are deleted, the guard below makes every subsequent
    /// run a no-op.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and delete config rows.
    static func migrateDeleteGlobalShardConfig(modelContext: ModelContext) throws {
        let rows = try modelContext.fetch(FetchDescriptor<GlobalShardConfig>())
        guard !rows.isEmpty else { return }

        for row in rows { modelContext.delete(row) }
        try modelContext.save()
    }

    // MARK: - Per-contact migration

    private static func migrateContact(_ contact: Contact.Profile, legacyCrypto: LegacyCryptoProtocol, newCrypto: CryptoProtocol) throws {
        let id = contact.identifier

        // MARK: Scalar string fields (base64-encoded ciphertext)

        contact.givenName          = try reencryptString(contact.givenName,          field: "givenName",          id: id, legacy: legacyCrypto, new: newCrypto)
        contact.familyName         = try reencryptString(contact.familyName,         field: "familyName",         id: id, legacy: legacyCrypto, new: newCrypto)
        contact.middleName         = try reencryptString(contact.middleName,         field: "middleName",         id: id, legacy: legacyCrypto, new: newCrypto)
        contact.namePrefix         = try reencryptString(contact.namePrefix,         field: "namePrefix",         id: id, legacy: legacyCrypto, new: newCrypto)
        contact.nameSuffix         = try reencryptString(contact.nameSuffix,         field: "nameSuffix",         id: id, legacy: legacyCrypto, new: newCrypto)
        contact.nickname           = try reencryptString(contact.nickname,           field: "nickname",           id: id, legacy: legacyCrypto, new: newCrypto)
        contact.organizationName   = try reencryptString(contact.organizationName,   field: "organizationName",   id: id, legacy: legacyCrypto, new: newCrypto)
        contact.departmentName     = try reencryptString(contact.departmentName,     field: "departmentName",     id: id, legacy: legacyCrypto, new: newCrypto)
        contact.jobTitle           = try reencryptString(contact.jobTitle,           field: "jobTitle",           id: id, legacy: legacyCrypto, new: newCrypto)
        contact.phoneticGivenName  = try reencryptString(contact.phoneticGivenName,  field: "phoneticGivenName",  id: id, legacy: legacyCrypto, new: newCrypto)
        contact.phoneticMiddleName = try reencryptString(contact.phoneticMiddleName, field: "phoneticMiddleName", id: id, legacy: legacyCrypto, new: newCrypto)
        contact.phoneticFamilyName = try reencryptString(contact.phoneticFamilyName, field: "phoneticFamilyName", id: id, legacy: legacyCrypto, new: newCrypto)
        contact.note               = try reencryptString(contact.note,               field: "note",               id: id, legacy: legacyCrypto, new: newCrypto)
        contact.identifier         = try reencryptString(contact.identifier,         field: "identifier",         id: id, legacy: legacyCrypto, new: newCrypto)

        // Birthday is optional.
        if let birthday = contact.birthday {
            contact.birthday = try reencryptString(birthday, field: "birthday", id: id, legacy: legacyCrypto, new: newCrypto)
        }

        // MARK: Image data fields (raw encrypted Data, not base64 strings)

        contact.imageData          = try reencryptData(contact.imageData,          field: "imageData",          id: id, legacy: legacyCrypto, new: newCrypto)
        contact.thumbnailImageData = try reencryptData(contact.thumbnailImageData, field: "thumbnailImageData", id: id, legacy: legacyCrypto, new: newCrypto)

        // MARK: Forward secrecy blob

        contact.retiredForwardSecrecyEncrypted = try reencryptData(
            contact.retiredForwardSecrecyEncrypted,
            field: "forwardSecrecyEncrypted",
            id: id,
            legacy: legacyCrypto,
            new: newCrypto
        )
        contact.prekeyRecordEncrypted = try reencryptData(
            contact.prekeyRecordEncrypted,
            field: "prekeyRecordEncrypted",
            id: id,
            legacy: legacyCrypto,
            new: newCrypto
        )

        // MARK: Relationship fields

        try contact.phoneNumbers?.forEach { phone in
            phone.label = try reencryptString(phone.label, field: "phone.label", id: id, legacy: legacyCrypto, new: newCrypto)
            phone.value = try reencryptString(phone.value, field: "phone.value", id: id, legacy: legacyCrypto, new: newCrypto)
        }

        try contact.emailAddresses?.forEach { email in
            email.label = try reencryptString(email.label, field: "email.label", id: id, legacy: legacyCrypto, new: newCrypto)
            email.value = try reencryptString(email.value, field: "email.value", id: id, legacy: legacyCrypto, new: newCrypto)
        }

        try contact.postalAddresses?.forEach { postal in
            postal.label          = try reencryptString(postal.label,          field: "postal.label",   id: id, legacy: legacyCrypto, new: newCrypto)
            postal.street         = try reencryptString(postal.street,         field: "postal.street",  id: id, legacy: legacyCrypto, new: newCrypto)
            postal.city           = try reencryptString(postal.city,           field: "postal.city",    id: id, legacy: legacyCrypto, new: newCrypto)
            postal.state          = try reencryptString(postal.state,          field: "postal.state",   id: id, legacy: legacyCrypto, new: newCrypto)
            postal.postalCode     = try reencryptString(postal.postalCode,     field: "postal.zip",     id: id, legacy: legacyCrypto, new: newCrypto)
            postal.country        = try reencryptString(postal.country,        field: "postal.country", id: id, legacy: legacyCrypto, new: newCrypto)
            postal.isoCountryCode = try reencryptString(postal.isoCountryCode, field: "postal.isoCountryCode", id: id, legacy: legacyCrypto, new: newCrypto)
        }

        try contact.urlAddresses?.forEach { url in
            url.label = try reencryptString(url.label, field: "url.label", id: id, legacy: legacyCrypto, new: newCrypto)
            url.value = try reencryptString(url.value, field: "url.value", id: id, legacy: legacyCrypto, new: newCrypto)
        }

        // MARK: Contact public keys

        try contact.contactPublicKeys?.forEach { key in
            key.material = try reencryptData(key.material, field: "key.material", id: id, legacy: legacyCrypto, new: newCrypto)

            key.owner = try reencryptData(key.owner, field: "key.owner", id: id, legacy: legacyCrypto, new: newCrypto) ?? Data()

            if let acquiredAt = key.acquiredAt {
                key.acquiredAt = try reencryptData(acquiredAt, field: "key.acquiredAt", id: id, legacy: legacyCrypto, new: newCrypto)
            }

            if let expiredOn = key.expiredOn {
                key.expiredOn = try reencryptData(expiredOn, field: "key.expiredOn", id: id, legacy: legacyCrypto, new: newCrypto)
            }
        }
    }

    // MARK: - Field-level re-encryption helpers

    /// Re-encrypt a base64-encoded ciphertext string from v1 → v2.
    ///
    /// Empty strings are preserved as-is (they represent empty plaintext).

    /// Brings the depth stamps of already-soft-deleted rows in line with the rest of their
    /// own row (Bug 89).
    ///
    /// The repair half. `ContactManager.deleteContact` scrubs these at deletion time, so this
    /// covers only rows deleted before that shipped — nothing else will ever rewrite them,
    /// because rotation skips soft-deleted rows and the fixed-width pass now excludes them.
    ///
    /// **What "scrubbed" means depends on the row, and that is the whole design.** The tell
    /// is never the value in the field; it is a stamp whose readability disagrees with the
    /// rest of the row it sits on:
    ///
    /// - **Readable row** (deleted, no rotation since). Its name fields still decrypt, so
    ///   three stamps that did not would not read as concealment but as evidence something
    ///   was deliberately destroyed — the trace this project must not leave. Re-seal the
    ///   benign value instead: `Int.max` / `-1` / `0`, what an ordinary contact holds on a
    ///   device that never activated Secure Mode.
    /// - **Stranded row** (a rotation has happened since deletion). Every other field on it
    ///   is unreadable, so a stamp that decrypts cleanly is the outlier. Random bytes at the
    ///   uniform length. A stamp already sealed under the superseded key is *already*
    ///   consistent and is left byte-identical; only nil or legacy-width fields are rewritten,
    ///   since those leak through length (Bug 85) even when nothing can read them.
    ///
    /// Readability is decided per row by `deletionToken`, which is the ideal oracle: it is set
    /// on exactly this population, always encrypted, and its plaintext is the known constant
    /// `Data([1])` — so it confirms a *correct* decrypt rather than merely a non-throwing one.
    ///
    /// Idempotent in both branches, so it does not rewrite on every launch.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save contacts.
    static func migrateScrubDeletedDepthStamps(modelContext: ModelContext) throws {
        let deleted = try modelContext.fetch(
            FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.deletionToken != nil })
        )
        var didChange = false

        for contact in deleted {
            let readable = contact.deletionToken?.decrypt() == Data([1])

            if let scrubbed = try Self.scrubbedStamp(
                contact.visibleThroughDepth, benign: Int.max, rowIsReadable: readable
            ) {
                contact.visibleThroughDepth = scrubbed
                didChange = true
            }
            if let scrubbed = try Self.scrubbedStamp(
                contact.globalTrusteeDepth, benign: -1, rowIsReadable: readable
            ) {
                contact.globalTrusteeDepth = scrubbed
                didChange = true
            }
            if let scrubbed = try Self.scrubbedStamp(
                contact.originDepth, benign: 0, rowIsReadable: readable
            ) {
                contact.originDepth = scrubbed
                didChange = true
            }
        }

        if didChange { try modelContext.save() }
    }

    /// Gives every `VaultEntry` with no `deletionToken` a live one (`bugs.md` Bug 133).
    ///
    /// The field was added after v1.10.3 (Bug 110). `addEntry` writes it for every new entry,
    /// but entries created by v1.10.3 or earlier have none, and `VaultEntry.isOrphaned` reads
    /// a missing token as orphaned. So on upgrade every one of them vanished from the vault
    /// list, from backup export and from shard custody, and counted toward the orphan cap
    /// whose oldest rows `orphanVaultEntries` hard-deletes.
    ///
    /// Live is the correct value, not a guess: every path that orphans an entry writes a
    /// sealed token, so nil can only mean the row predates the field. A token that doesn't
    /// decrypt is left alone and still reads as orphaned.
    ///
    /// Every pre-field row is rewritten in the same pass, so the change says nothing about
    /// any one entry. Idempotent: after the first run no row has a nil token.
    ///
    /// - Parameter modelContext: The SwiftData context to fetch and save vault entries.
    static func migrateVaultEntryDeletionTokens(modelContext: ModelContext) throws {
        let legacy = try modelContext.fetch(
            FetchDescriptor<VaultEntry>(predicate: #Predicate { $0.deletionToken == nil })
        )
        guard !legacy.isEmpty else { return }

        for entry in legacy {
            // Sealed per row, so each gets its own nonce, as `addEntry` does.
            guard let token = try VaultEntry.liveToken.encrypt() else {
                throw MigrationError.hybridKeyUnavailable
            }
            entry.deletionToken = token
        }
        try modelContext.save()
    }

    /// The replacement for one depth stamp, or nil to leave the field byte-identical.
    ///
    /// Applied per field, not per row: a deleted row can legitimately have one stamp readable
    /// and the others stranded. Historically this was guaranteed — the three backfills didn't
    /// filter `deletionToken`, so an ordinary launch could stamp one field of an already-
    /// deleted row under the current key while leaving the others untouched (Bug 97, fixed
    /// 2026-08-24: all three now exclude deleted rows). `rowIsReadable` decides the *target*
    /// state for the row; each field is then moved to it independently.
    ///
    /// A nil stamp is replaced in both branches — nil is its own tell (S6). In the readable
    /// branch it becomes a sealed benign value, matching a live row; in the stranded branch,
    /// random bytes at the uniform length.
    private static func scrubbedStamp(
        _ field: Data?,
        benign: Int,
        rowIsReadable: Bool
    ) throws -> Data? {
        guard rowIsReadable else {
            // Already sealed at the uniform length — unreadable here, and unreadable is
            // exactly what this row's other fields are. Nothing to do.
            guard field?.count != DepthCodec.sealedSize else { return nil }
            return Data.randomBytes(DepthCodec.sealedSize)
        }

        // Both conditions matter. The value has to be benign, and it has to be fixed-width:
        // a legacy-format stamp can already decode to the benign value while still leaking
        // through its length, and the fixed-width pass no longer visits deleted rows.
        if let field, field.count == DepthCodec.sealedSize,
           let plain = field.decrypt(), DepthCodec.decode(plain) == benign {
            return nil
        }
        return try DepthCodec.encode(benign).encrypt()
    }

    /// Builds the error for a legacy decryption that threw, probing whether the field is
    /// readable with the **current** key on the way.
    ///
    /// That probe is the whole diagnostic. A field that fails the legacy key but succeeds
    /// the current one was already migrated, which means this row is half-converted and
    /// Bug 90's second defect has actually fired here — rather than being a hazard the code
    /// merely permits. It decides whether a fix needs resume-mode for mixed rows or only
    /// needs to stop creating them.
    private static func legacyThrew(
        _ ciphertext: Data, field: String, id: String, new: CryptoProtocol, error: Error
    ) -> MigrationError {
        let alreadyV2 = ((try? new.decrypt(data: ciphertext)) ?? nil) != nil
        return .legacyDecryptionThrew(field: field, contactID: id,
                                      alreadyV2: alreadyV2, underlying: error)
    }

    private static func reencryptString(_ base64: String, field: String, id: String, legacy: LegacyCryptoProtocol, new: CryptoProtocol) throws -> String {
        guard !base64.isEmpty else { return "" }

        guard let ciphertext = Data(base64Encoded: base64) else {
            throw MigrationError.legacyDecryptionFailed(field: field, contactID: id)
        }

        // Empty ciphertext data means the field was empty when encrypted.
        guard !ciphertext.isEmpty else { return "" }

        let decrypted: Data?
        do {
            decrypted = try legacy.decryptLegacy(data: ciphertext)
        } catch {
            let failure = Self.legacyThrew(ciphertext, field: field, id: id, new: new, error: error)
            // Resume: this field was already converted by an earlier run that failed partway
            // (Bug 90). It is correct as it stands, so return it untouched rather than
            // throwing — that is what lets a half-migrated row finish instead of being stuck
            // forever on the field it already converted.
            if case .legacyDecryptionThrew(_, _, alreadyV2: true, _) = failure { return base64 }
            throw failure
        }
        guard let plaintext = decrypted else {
            throw MigrationError.legacyDecryptionFailed(field: field, contactID: id)
        }

        guard let reencrypted = try new.encrypt(data: plaintext) else {
            throw MigrationError.encryptionFailed(field: field, contactID: id)
        }

        return reencrypted.base64EncodedString()
    }

    /// Re-encrypt raw Data ciphertext from v1 → v2.
    ///
    /// Returns nil if input is nil (field was never populated).
    private static func reencryptData(
        _ data: Data?,
        field: String,
        id: String,
        legacy: LegacyCryptoProtocol,
        new: CryptoProtocol
    ) throws -> Data? {
        guard let data, !data.isEmpty else { return nil }

        let decrypted: Data?
        do {
            decrypted = try legacy.decryptLegacy(data: data)
        } catch {
            let failure = Self.legacyThrew(data, field: field, id: id, new: new, error: error)
            // Resume — see reencryptString.
            if case .legacyDecryptionThrew(_, _, alreadyV2: true, _) = failure { return data }
            throw failure
        }
        guard let plaintext = decrypted else {
            throw MigrationError.legacyDecryptionFailed(field: field, contactID: id)
        }

        guard let reencrypted = try new.encrypt(data: plaintext) else {
            throw MigrationError.encryptionFailed(field: field, contactID: id)
        }

        return reencrypted
    }

    /// Encrypt a previously-plaintext string field for the first time.
    ///
    /// Used for fields that were stored unencrypted in v1
    /// (identifierFromOutside, identifierAcquirer).
    private static func encryptNewField(
        _ plaintext: String,
        field: String,
        id: String,
        crypto: CryptoProtocol
    ) throws -> String {
        guard !plaintext.isEmpty else { return "" }

        guard
            let data = plaintext.data(using: .utf8),
            let encrypted = try crypto.encrypt(data: data)
        else {
            throw MigrationError.encryptionFailed(field: field, contactID: id)
        }

        return encrypted.base64EncodedString()
    }
}
