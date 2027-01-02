//
//  Contact+Manager+Prekeys.swift
//  Occulta
//
//  ContactManager's side of prekey continuity stage 1: the only code that reads or writes a contact's
//  PrekeyRecord (`Docs/Features/Prekey Continuity/DESIGN.md` §8). The record's format is PrekeyRecordCodec's,
//  its rules PrekeyBookkeeper's, the Enclave work PrekeySecretsManager's; this file loads, stores and saves.
//

import Foundation
import CryptoKit
import SwiftData
import OccultaCore
import OccultaFormats

/// How the next message to a contact will be sealed (prekey continuity D2).
enum NextSendSecrecy: Equatable {
    /// One of their one-time keys: opens once, then can't be opened from saved copies.
    case forwardSecret
    /// Only their last-resort key: opens again until it expires, 30 days or more after they move on.
    case temporaryKey
    /// The long-term keys of both sides, with no time limit.
    case longTerm
}

/// The next send's key path and whether it is sealed to a key with an ML-KEM half (`PQ_FORWARD_SECRECY.md` §7.5).
struct NextSend: Equatable {
    let secrecy: NextSendSecrecy
    /// Only ever true for a one-time or last-resort key, never for the long-term path.
    let quantumResistant: Bool
}

extension Contact.Profile {
    /// Everything on the row that `ContactManager.nextSend(for:)` reads, so a screen that shows its answer refreshes when
    /// one changes and not before: the answer costs a decrypt of the 80 KiB prekey record. The record; the contact's tier;
    /// the card state; and the pairing's exchange secrets, which decide whether a key with an ML-KEM half can be sealed to.
    var nextSendInputs: [Data?] {
        [self.prekeyRecordEncrypted, self.maxBundleVersion, self.introductionCardEncrypted, self.currentKey?.quantumKeyMaterialEncrypted]
    }
}

extension ContactManager {

    // MARK: - Load and store

    /// The prekey record between us and `contact`.
    ///
    /// Every row has one, written at creation or by `DatabaseMigration.migratePrekeyRecords`. A row without one is a
    /// row that pass hasn't reached, because it failed at launch, so its record is carried over from the retired
    /// field here, the same way. Reading it as empty would lose it: the first store would write a fresh record, and
    /// the pass, which leaves a row's new field alone, would then clear the old one. A row with neither is empty.
    ///
    /// An unreadable record starts over, as it did before stage 1: the keys we held for them and the
    /// batch we were delivering are lost, and the next long-term message from them restores both. Legacy keys
    /// may still exist for them, so the fresh record says so.
    func prekeyRecord(for contact: Contact.Profile) throws -> PrekeyRecord {
        guard let sealed = contact.prekeyRecordEncrypted else {
            return DatabaseMigration.carriedOverPrekeyRecord(from: contact.retiredForwardSecrecyEncrypted)
        }
        guard let plaintext = sealed.decrypt() else {
            var fresh = PrekeyRecord.empty
            fresh.legacyKeys = .inUse
            return fresh
        }
        return try PrekeyRecordCodec().decode(plaintext)
    }

    /// Seals `record` into `contact`. Doesn't save; the caller does.
    func store(_ record: PrekeyRecord, for contact: Contact.Profile) throws {
        guard let sealed = try PrekeyRecordCodec().encode(record).encrypt() else {
            throw ForwardSecrecyError.encryptionFailed
        }
        contact.prekeyRecordEncrypted = sealed
    }

    // MARK: - Sending

    /// Whether this phone can seal a slot to a key with an ML-KEM half: it has ML-KEM, and the pairing's exchange secrets
    /// are present, which §3.1's combiner needs (`PQ_FORWARD_SECRECY.md` §3.3, the sender rule).
    nonisolated static func canSealKEM(quantumMaterial: QuantumKeyMaterial?) -> Bool {
        PostQuantumProviderFactory.create() != nil && (quantumMaterial?.isValid ?? false)
    }

    /// How the next message to the contact `identifier` names will be sealed, as `encryptBundle` chooses: one of their
    /// one-time keys if we hold one; else their last-resort key, used only in the group format; else the long-term
    /// keys. Read by the compose indicator (D2). Per contact and never per depth, so a coerced duress session sees what
    /// any depth would.
    func nextSendSecrecy(for identifier: String) -> NextSendSecrecy {
        self.nextSend(for: identifier).secrecy
    }

    /// The next send's key path, and whether it is sealed with §3.1, which the compose indicator marks Quantum-Resistant
    /// (`PQ_FORWARD_SECRECY.md` §7.5).
    ///
    /// It makes the choice by running the send's own: the same functions on a copy of the record that is never written, with
    /// the same `canSealKEM` and the same group-format gate. So it can't mark a key the send would skip, and can't mark a send
    /// that would seal classically: a key it reports with a half is the key `takeInboundPrekey` hands the send. Nothing in it
    /// reads the Secure Mode depth, so the same contact state gives the same answer at every depth.
    func nextSend(for identifier: String) -> NextSend {
        guard let contact = try? self.fetchContact(by: identifier),
              let record = try? self.prekeyRecord(for: contact) else { return NextSend(secrecy: .longTerm, quantumResistant: false) }

        // The send's gates (`encryptBundle`, `sendCardBundle`): a card conversation is always in the group format, and so
        // can use a last-resort key; any other contact must be at the group tier.
        let groupFormat = contact.cardState.isCardContact || Self.resolveTargetVersion(for: contact, using: Manager.Crypto()).supportsGroups
        let canSealKEM = groupFormat && Self.canSealKEM(quantumMaterial: self.quantumMaterialForSend(to: contact))

        var scratch = record   // the send takes its key out of the record; this copy is thrown away
        let bookkeeper = PrekeyBookkeeper()
        // Keys a send would drop (not points on the curve) or skip (a half it can't seal to) don't count (Bug 204).
        if let key = bookkeeper.takeInboundPrekey(from: &scratch, contactID: contact.identifier, canSealKEM: canSealKEM) {
            return NextSend(secrecy: .forwardSecret, quantumResistant: key.kemPublicKey != nil)
        }
        if groupFormat, let key = bookkeeper.lastResortPrekey(in: scratch, contactID: contact.identifier, canSealKEM: canSealKEM) {
            return NextSend(secrecy: .temporaryKey, quantumResistant: key.kemPublicKey != nil)
        }
        return NextSend(secrecy: .longTerm, quantumResistant: false)
    }

    /// The batch to attach to every message to the contact until they use a key from it, in wire form.
    func pendingBatchForWire(in record: PrekeyRecord) -> OccultaBundle.SealedPayload.PrekeySyncBatch? {
        PrekeyBookkeeper().pendingBatch(
            in: record, publicKeyOfBlob: Manager.PrekeySecretsManager.publicKey(ofBlob:),
            publicKeyOfKEM: Self.kemPublicKey(of:)
        ).map {
            OccultaBundle.SealedPayload.PrekeySyncBatch(
                generatedAt: $0.generatedAt, prekeys: $0.prekeys, id: $0.id, lastResort: $0.lastResort
            )
        }
    }

    // MARK: - Receiving

    /// The sender's prekeys for opening one inbound bundle, swept first, in memory. Writes nothing: what an
    /// unauthenticated file can reach by naming a contact must not cost a save and a flush. Using a key saves the
    /// record at once; a bundle that opens no one-time slot saves it at the end of the open (`save(_:for:)`).
    func senderPrekeys(for sender: Contact.Profile) throws -> SenderPrekeys {
        // The sweep on receipt (D1). Expired keys can't open this bundle, since the open uses the swept record.
        var record = try self.prekeyRecord(for: sender)
        let legacyKeysDue = PrekeyBookkeeper().sweep(&record, now: Date())
        return SenderPrekeys(record: record, legacyKeysDue: legacyKeysDue) { [weak self] prekeys in
            guard let self else { return }
            do {
                try self.save(prekeys, for: sender)
            } catch {
                // The change stays pending in the context, so the next save writes it. The open's own save at
                // the end retries, and throws if it fails again.
                #if DEBUG
                debugPrint("⚠️ A used prekey couldn't be saved out of the record — forward secrecy NOT established for this message: \(error)")
                #endif
            }
        }
    }

    /// Writes `prekeys`' record, with the sweep applied, and flushes the log. Legacy keychain keys that were due
    /// go first, so a failed save leaves the record saying they're retired and the unlock sweep deletes again.
    func save(_ prekeys: SenderPrekeys, for sender: Contact.Profile) throws {
        if prekeys.legacyKeysDue {
            Manager.PrekeySecretsManager().deleteAllKeys(for: sender.identifier)
            prekeys.legacyKeysDue = false
        }
        try self.store(prekeys.record, for: sender)
        try self.saveAndFlush()
    }

    /// Accepts a batch the sender attached, through the bookkeeper's rules (Bug 158). `used` is the key the bundle
    /// opened with: on the long-term keys or a last-resort key it can be opened again, so an old one replayed must
    /// not bring back a batch already used up (`PrekeyBookkeeper.accept`).
    func acceptInboundBatch(
        _ batch: OccultaBundle.SealedPayload.PrekeySyncBatch?, openedWith used: InboundPrekeyUse, into prekeys: SenderPrekeys
    ) throws {
        guard let batch else { return }
        do {
            _ = try PrekeyBookkeeper().accept(
                id: batch.id, generatedAt: batch.generatedAt, prekeys: batch.prekeys, lastResort: batch.lastResort,
                onReopenableSlot: used.consumable == nil, into: &prekeys.record
            )
        } catch PrekeyBookkeeper.BookkeeperError.malformedBatch {
            throw Errors.invalidPrekeySyncBatch
        }
    }

    /// A new batch if the bundle just opened shows the sender is out of our keys. Called after every check that can
    /// reject the bundle (Bug 159), so a rejected one never makes us issue keys.
    /// - Long-term: a sender holding no key of ours, when nothing is pending, as before stage 2.
    /// - A last-resort key: as `PrekeyBookkeeper.useLastResort` decides (§3.1's table; a repeat generates nothing).
    /// - A one-time key: once it leaves the sender holding `PrekeyBookkeeper.refillThreshold` of ours or fewer, with
    ///   nothing pending (§3.3, stage 4). Consuming it already applied its bookkeeping.
    func replenish(after used: InboundPrekeyUse, into prekeys: SenderPrekeys, issuingHalves: Bool) throws {
        switch used {
        case .oneTime:
            guard PrekeyBookkeeper().needsRefill(prekeys.record) else { return }
        case .longTerm:
            guard !PrekeyBookkeeper().hasPendingBatch(prekeys.record) else { return }
        case .lastResort(let keyID):
            guard PrekeyBookkeeper().useLastResort(keyID: keyID, in: &prekeys.record, now: Date()) else { return }
        }
        try self.installFreshBatch(into: prekeys, withHalves: issuingHalves)
    }

    /// Generates a batch in the Enclave and makes it the pending one: the answer to a long-term bundle from a
    /// sender who has no batch of ours waiting. CryptoKit leaves no keychain item, so if anything later fails,
    /// nothing is left behind.
    func installFreshBatch(into prekeys: SenderPrekeys, withHalves: Bool) throws {
        try self.installFreshBatch(into: &prekeys.record, withHalves: withHalves)
    }

    /// `installFreshBatch(into:)` on a record held outside an inbound open: introduction cards make Carol's batch
    /// at import this way. Precondition as `PrekeyBookkeeper.install`: no batch is pending.
    ///
    /// With `withHalves` every key and the last-resort key also get an ML-KEM half (`PQ_FORWARD_SECRECY.md` §3.5), or none
    /// do: the batch is never mixed. The caller decides by §7.1: this phone has ML-KEM and the pairing holds exchange
    /// secrets, or the batch is a card introduction. The same work at every Secure Mode depth. A half that can't be made
    /// gives a batch without any, which every build can use, rather than failing the open it follows.
    func installFreshBatch(into record: inout PrekeyRecord, withHalves: Bool) throws {
        let batchSize = Manager.PrekeySecretsManager.defaultBatchSize
        // One more than the batch: the last-resort key (prekey continuity §3.1), the same kind of Enclave key.
        let keys = try Manager.PrekeySecretsManager().generateOwnKeys(count: batchSize + 1, withHalves: withHalves)
        PrekeyBookkeeper().install(keys: Array(keys.prefix(batchSize)), lastResort: keys[batchSize], into: &record, now: Date())
    }

    /// The ML-KEM encapsulation key of one of our keys, derived by unwrapping its seed. `nil` below iOS 26 or when the
    /// seed won't unwrap.
    nonisolated static func kemPublicKey(of key: PrekeyRecord.OwnKey) -> Data? {
        guard #available(iOS 26, *), let sealed = key.kemSealedSeed, let blob = key.blob else { return nil }
        return try? Manager.PrekeySecretsManager.kemPublicKey(sealedSeed: sealed, prekeyID: key.id, blob: blob)
    }

    // MARK: - Sweep

    /// Deletes what the grace period no longer protects from `contact`'s record, and the contact's legacy keychain
    /// keys once they're due (D1, Bug 156). Doesn't save.
    ///
    /// - Returns: whether the record changed.
    @discardableResult
    func sweepPrekeys(of contact: Contact.Profile, now: Date = Date()) throws -> Bool {
        var record = try self.prekeyRecord(for: contact)
        let before = record
        if PrekeyBookkeeper().sweep(&record, now: now) {
            Manager.PrekeySecretsManager().deleteAllKeys(for: contact.identifier)
        }
        guard record != before else { return false }
        try self.store(record, for: contact)
        return true
    }

    /// The sweep at unlock, over the contacts visible at `depth`: the ones that depth can read once records are
    /// sealed per depth. Saves if anything changed; the caller flushes the log, as it does on every unlock.
    func sweepPrekeys(visibleAtDepth depth: Int, now: Date = Date()) throws {
        guard let key = try Manager.Ambient.keyManager.createHybridLocalEncryptionKey() else { return }
        var changed = false
        for contact in try self.fetchAllContacts() where contact.isVisible(atDepth: depth, usingKey: key) {
            changed = try self.sweepPrekeys(of: contact, now: now) || changed
        }
        if changed { try self.modelContext.save() }
    }

    // MARK: - A contact's key change (Bug 194)

    /// Drops what the contact's old phone gave us from `contact`'s record (`PrekeyBookkeeper.dropInbound`), so the next
    /// message goes in long-term mode to their current key. An unreadable record is left as it is: replacing it
    /// would lose our own batches too. Doesn't save.
    ///
    /// - Returns: whether the record changed.
    @discardableResult
    func dropInboundPrekeys(of contact: Contact.Profile) throws -> Bool {
        guard var record = try? self.prekeyRecord(for: contact) else { return false }
        guard PrekeyBookkeeper().dropInbound(from: &record) else { return false }
        try self.store(record, for: contact)
        return true
    }

    /// When `contact`'s current identity key first appeared, if an earlier key had different material: the start of the
    /// run of identical material that ends the key list. `nil` for a contact who never changed key, or whose records
    /// won't read, which the pass leaves alone.
    private func currentKeyAcquiredAt(of contact: Contact.Profile) -> Date? {
        let open = { (sealed: Data?) -> Data? in sealed?.decrypt() }
        guard let keys = contact.contactPublicKeys, keys.count > 1,
              let current = open(keys[keys.count - 1].material)
        else { return nil }

        var start = keys.count - 1
        while start > 0, open(keys[start - 1].material) == current { start -= 1 }
        guard start > 0, open(keys[start - 1].material) != nil,
              let plaintext = open(keys[start].acquiredAt),
              let text = String(data: plaintext, encoding: .utf8), let seconds = Double(text)
        else { return nil }
        return Date(timeIntervalSince1970: seconds)
    }

    /// Repairs the contacts a key change left holding their old phone's prekeys, from before the fix: the same drop
    /// as the change itself, for each whose inbound state is older than the first appearance of their current key
    /// (`currentKeyAcquiredAt`, `PrekeyBookkeeper.inboundIsStale`). Every contact at every depth, like `sweepCards`.
    ///
    /// Keeps no state and runs at every launch and unlock. It undoes its own trigger: a repaired contact has nothing
    /// inbound left, and once the new phone's batch is accepted its date is newer than its key. The one case it
    /// misjudges is a new phone whose clock is behind ours by more than the time between the exchange and its first
    /// batch: that contact goes back to long-term mode at each launch, and stays readable.
    ///
    /// Saves once and flushes the log. A contact that fails doesn't stop the others; the first error is thrown at
    /// the end.
    func sweepStaleInboundPrekeys() throws {
        var changed = false
        var firstError: Error?

        for contact in try self.fetchAllContacts() {
            guard let acquiredAt = self.currentKeyAcquiredAt(of: contact),
                  let record = try? self.prekeyRecord(for: contact),
                  PrekeyBookkeeper().inboundIsStale(record, since: acquiredAt)
            else { continue }
            do {
                changed = try self.dropInboundPrekeys(of: contact) || changed
            } catch {
                firstError = firstError ?? error
            }
        }

        if changed { try self.saveAndFlush() }
        if let firstError { throw firstError }
    }

    /// The page a save frees and the write-ahead log both still hold the previous record, deleted keys and all, until
    /// the store is scrubbed (`StoreScrub`).
    func saveAndFlush() throws {
        try self.modelContext.save()
        self.security.checkpointStore()
    }
}

/// A sender's prekeys while one inbound bundle is opened: the record first, then the keychain for legacy keys.
///
/// Holds the record for the whole open, so the inbound batch and any new batch land in the same record that
/// `ContactManager` stores at the end. The sweep on receipt is applied to it in memory and saved with it. Using a
/// key applies the bookkeeper's rules (delivery of the pending batch, Bug 157; retirement of older batches and
/// legacy keys) and saves immediately, before anything can still reject the bundle (§2.2 of
/// `SECURITY_CHECKLIST.md`). Applying those rules on a bundle later rejected is the same fail-secure trade
/// `findAndOpenRecipientSlot` makes for consumption: only someone holding our batch can open a slot, and what
/// they can do with it is retire keys early.
final class SenderPrekeys: PrekeyPrivateKeys {

    var record: PrekeyRecord

    private let keychain   = Manager.PrekeySecretsManager()
    private let bookkeeper = PrekeyBookkeeper()
    private let persist: (SenderPrekeys) -> Void

    /// The sweep on receipt found the contact's legacy keychain keys past their grace period. They open nothing,
    /// and are deleted when the record is next saved.
    var legacyKeysDue: Bool

    init(record: PrekeyRecord, legacyKeysDue: Bool, persist: @escaping (SenderPrekeys) -> Void) {
        self.record        = record
        self.legacyKeysDue = legacyKeysDue
        self.persist       = persist
    }

    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey? {
        if let key = self.bookkeeper.ownKey(forPrekeyID: prekeyID, in: self.record), let blob = key.blob {
            return (try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob))
                .map { PrekeyPrivateKey.enclave($0, kem: Self.kemSeed(of: key)) }
        }
        guard !self.legacyKeysDue else { return nil }
        return self.keychain.privateKey(forPrekeyID: prekeyID, contactID: contactID)
    }

    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)? {
        guard let own = self.bookkeeper.lastResortOwnKey(
                  matchingPrekeyID: prekeyID, ephemeralPublicKey: ephemeralPublicKey, in: self.record
              ),
              let blob = own.blob,
              let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        else { return nil }
        return (PrekeyBookkeeper.uuidString(own.id), .enclave(key, kem: Self.kemSeed(of: own)))
    }

    /// The key's ML-KEM half, wrapped under its own record ID.
    private static func kemSeed(of key: PrekeyRecord.OwnKey) -> PrekeyKEMSeed? {
        key.kemSealedSeed.map { PrekeyKEMSeed(sealedSeed: $0, prekeyID: key.id) }
    }

    func consume(prekeyID: String, contactID: String) {
        // A key the record holds no blob for is a legacy keychain key, deleted from the keychain as before.
        if self.bookkeeper.blob(forPrekeyID: prekeyID, in: self.record) == nil {
            self.keychain.consume(prekeyID: prekeyID, contactID: contactID)
        }
        self.bookkeeper.consume(prekeyID: prekeyID, in: &self.record, now: Date())
        self.persist(self)
    }
}
