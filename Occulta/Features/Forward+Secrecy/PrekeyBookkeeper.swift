//
//  PrekeyBookkeeper.swift
//  Occulta
//

import Foundation
import CryptoKit
import OccultaCore
import OccultaFormats

/// The rules for a contact's `PrekeyRecord`: which key to seal to, which batches to accept, what a used key
/// means, and when keys may go (`Docs/Features/Prekey Continuity/DESIGN.md` §8, stage 1).
///
/// Pure: it reads and changes the value it's given and touches nothing else. Generating keys and deleting
/// keychain items are `PrekeySecretsManager`'s; loading, storing and saving the record are `ContactManager`'s.
/// What those have to do as a result comes back as a return value.
///
/// It also keeps the record within the limits `PrekeyRecordCodec`'s fixed size is budgeted for, eviction
/// included (decided 2026-10-09). The codec never trims.
nonisolated
struct PrekeyBookkeeper {

    /// Leftover keys of a retired batch, and legacy keychain keys once retired, are kept this long for messages
    /// sealed to them earlier and still in transit (D1).
    static let gracePeriod: TimeInterval = 30 * 24 * 60 * 60

    /// Our own keys the record may hold: pending, current and retired leftovers, last-resort keys included.
    ///
    /// Only retired keys are ever evicted to stay within it, which works because the keys that aren't retired are
    /// at most two batches: the pending one and the one the contact is using (`install`), each 15 one-time keys
    /// and a last-resort key. A later stage that adds to those has to keep that true;
    /// `PrekeyBookkeeperEvictionTests` checks it.
    static let maxOwnKeys = 48
    /// Our batch size, and every build's: no build sends more. Holding two such batches from the contact (stage 4)
    /// next to `maxOwnKeys` of ours, each with its ML-KEM half, is what the codec's 80 KiB is budgeted for.
    static let maxInboundKeysPerBatch = 15
    /// The contact's batches the record may hold: the one we're using and the next, appended (stage 4, §3.3).
    static let maxInboundBatches = 2
    /// A UUID string, which every build sends as a prekey ID. The contact chooses it, so it is bounded like the rest.
    static let maxInboundKeyIDBytes = 36
    static let maxAcceptedBatchIDs = 8
    /// A new batch is due once the contact holds this many of our one-time keys or fewer (D4: 15/5, §3.3).
    static let refillThreshold = 5
    /// A batch ID is chosen by the sender and stored in the record, twice, so its size is fixed.
    static let batchIDBytes = 16
    /// An ML-KEM-1024 encapsulation key (§4.1 of `PQ_FORWARD_SECRECY.md`). The contact chooses it, so it is bounded.
    static let kemPublicKeyBytes = 1_568

    enum BookkeeperError: Error, Equatable {
        /// An inbound batch with an ID that isn't 16 bytes, too many keys, a key that isn't a 65-byte public
        /// key, an over-long key ID, or a last-resort key whose ID isn't a UUID. Also one with ML-KEM halves that
        /// are only on some of its keys, aren't 1,568 bytes or fail the modulus check (§4.1).
        case malformedBatch
    }

    /// The batch to attach to outbound messages, before it becomes wire format.
    struct OutboundBatch: Equatable {
        /// `nil` for a pending batch carried over from before stage 1, which must keep travelling without one.
        let id: Data?
        let generatedAt: Date
        let prekeys: [OccultaBundle.WirePrekey]
        /// `nil` for a batch made before stage 2, or one whose last-resort blob won't give a public key.
        let lastResort: OccultaBundle.WirePrekey?
    }

    // MARK: - Sending to the contact

    /// The oldest key this contact gave us that can be sealed to, removed so it's used once. `nil` when there's none
    /// left.
    ///
    /// A key that doesn't load as a P-256 point (`loads`) is dropped on the way and the next is tried: sealing to it
    /// would throw, and the same key would be next every time (Bug 204). `accept` no longer lets one in; this is for a
    /// record that holds one from before.
    ///
    /// A key with an ML-KEM half is sealed to with §3.1 only (`PQ_FORWARD_SECRECY.md` §3.3). When the sender can't do that
    /// (`canSealKEM` is false: no ML-KEM, or the pairing's exchange secrets unreadable) such a key is skipped and left in
    /// the record, as though this contact's keys had run out: it is never sealed to the old way, and it isn't spent.
    func takeInboundPrekey(from record: inout PrekeyRecord, contactID: String, canSealKEM: Bool) -> Prekey? {
        var batchIndex = 0
        while batchIndex < record.inboundBatches.count {
            var keys = record.inboundBatches[batchIndex].keys
            var taken: PrekeyRecord.InboundKey?
            var position = 0
            while position < keys.count {
                let key = keys[position]
                if key.kemPublicKey != nil, !canSealKEM {
                    position += 1
                    continue
                }
                keys.remove(at: position)   // used, or dropped as unusable
                if Self.loads(key.publicKey) {
                    taken = key
                    break
                }
            }
            if keys.isEmpty {
                record.inboundBatches.remove(at: batchIndex)
            } else {
                record.inboundBatches[batchIndex].keys = keys
                batchIndex += 1
            }
            if let taken {
                return Prekey(id: taken.id, contactID: contactID, publicKey: taken.publicKey, kemPublicKey: taken.kemPublicKey)
            }
        }
        return nil
    }

    /// The contact's last-resort key, for when `takeInboundPrekey` finds none left. Not removed: it may be sealed
    /// to again until their next batch replaces it (§3.1). `nil` if it doesn't load as a point, which sends in the
    /// long-term mode (Bug 204), and if it has an ML-KEM half the sender can't seal to (`canSealKEM`, as above).
    func lastResortPrekey(in record: PrekeyRecord, contactID: String, canSealKEM: Bool) -> Prekey? {
        record.inboundLastResort.flatMap { Self.loads($0.publicKey) && ($0.kemPublicKey == nil || canSealKEM) ? $0 : nil }
            .map { Prekey(id: $0.id, contactID: contactID, publicKey: $0.publicKey, kemPublicKey: $0.kemPublicKey) }
    }

    /// Forgets everything the contact's old phone gave us, because their identity key changed (Bug 194): the one-time
    /// keys and last-resort key we'd seal to, which only that phone can open, and the batch IDs and date that decide
    /// which batch to accept next. A date left from the old phone could be ahead of the new phone's clock and make
    /// `accept` refuse its first batch. Our own batches stay: the old phone sealed them, and nothing in them is
    /// wrong.
    ///
    /// - Returns: whether the record changed.
    @discardableResult
    func dropInbound(from record: inout PrekeyRecord) -> Bool {
        let before = record
        record.inboundBatches = []
        record.inboundLastResort = nil
        record.acceptedBatchIDs = []
        record.latestInboundGeneratedAt = nil
        return record != before
    }

    /// Whether what we hold from the contact was given to us before their current key arrived at `acquiredAt`, so it
    /// belongs to a phone that no longer is theirs. A record with nothing inbound isn't stale. One with inbound state
    /// and no date predates the date being kept, and is.
    func inboundIsStale(_ record: PrekeyRecord, since acquiredAt: Date) -> Bool {
        guard !record.inboundBatches.isEmpty || record.inboundLastResort != nil
                || !record.acceptedBatchIDs.isEmpty || record.latestInboundGeneratedAt != nil
        else { return false }
        return record.latestInboundGeneratedAt.map { $0 < acquiredAt } ?? true
    }

    /// The batch we're still waiting to deliver, to attach to every message to this contact.
    ///
    /// The record doesn't store the public keys of keys it holds a blob for; `publicKeyOfBlob` derives them, which
    /// the bookkeeper can't do itself without touching the Enclave. Measured at 0.2–0.3 ms a key, 3–6 ms for a
    /// batch of 16, on the Simulator (`PrekeyGenerationMeasurementTests`, decided 2026-10-11). A key carried over
    /// from before stage 1 has no blob, and its stored public key is used. A key whose blob won't give one is left
    /// out: no message sealed to it could be opened.
    ///
    /// A key with an ML-KEM half sends its encapsulation key too, derived by unwrapping the wrapped seed
    /// (`publicKeyOfKEM`, `PQ_FORWARD_SECRECY.md` §3.5): it isn't stored, as the P-256 one isn't. A key whose half won't
    /// give one is left out with the key, so a batch is never mixed.
    ///
    /// No batch goes out when every one-time key, or the last-resort key, would be left out: the contact makes the first
    /// copy of a batch ID final and takes its last-resort key as ours, so such a copy would leave them nothing to seal to
    /// and refuse the complete one for good. A send where the derivation failed for a moment then carries no batch, and the
    /// next one tries again (Bug 249). Leaving out only some one-time keys costs nothing lasting: the contact uses one
    /// of the others, which delivers the batch.
    func pendingBatch(
        in record: PrekeyRecord, publicKeyOfBlob: (Data) -> Data?, publicKeyOfKEM: (PrekeyRecord.OwnKey) -> Data?
    ) -> OutboundBatch? {
        guard let batch = record.ownBatches.first(where: \.isPending) else { return nil }
        let wire = { (key: PrekeyRecord.OwnKey) -> OccultaBundle.WirePrekey? in
            guard let publicKey = key.publicKey ?? key.blob.flatMap(publicKeyOfBlob) else { return nil }
            guard key.kemSealedSeed != nil else {
                return OccultaBundle.WirePrekey(id: Self.uuidString(key.id), publicKey: publicKey)
            }
            return publicKeyOfKEM(key).map {
                OccultaBundle.WirePrekey(id: Self.uuidString(key.id), publicKey: publicKey, kemPublicKey: $0)
            }
        }
        let prekeys = batch.keys.compactMap(wire)
        let lastResort = batch.lastResort.flatMap(wire)
        guard prekeys.isEmpty == batch.keys.isEmpty, (lastResort == nil) == (batch.lastResort == nil) else { return nil }
        return OutboundBatch(id: batch.id, generatedAt: batch.createdAt, prekeys: prekeys, lastResort: lastResort)
    }

    // MARK: - Receiving from the contact

    /// Accepts a batch this contact sent us, after the keys we already hold from them, so they're still used oldest
    /// first (prekey continuity §3.3, stage 4). Their retirement rule depends on that order: our first use of a key
    /// from the new batch tells them we're done with the older one. At most `maxInboundBatches` are kept; a third
    /// drops the oldest, which shouldn't happen, since they refill only once we've started their newest batch, and by
    /// then we've used up the one before it. Dropping keys we hold loses nothing: they keep the private halves until
    /// those retire, and we just won't seal to them. Their last-resort key becomes the new batch's.
    ///
    /// A batch with an ID is dropped if that ID was accepted before (Bug 158). Only the last `maxAcceptedBatchIDs`
    /// are remembered, so a batch whose ID has aged out would be new again, and a bundle on a slot that opens again
    /// (`onReopenableSlot`: the long-term keys or a last-resort key) can be replayed long after its batch was used up.
    /// On such a slot a new ID must therefore also be no older than the newest batch accepted from the contact, by
    /// their date: a replayed batch is older than whatever was accepted since. On a slot sealed to one of our
    /// one-time keys, which can't open twice, a new ID is enough, so a sender whose clock went back isn't stuck
    /// (Bug 158) once they're on our keys. A batch without an ID comes from an older build and keeps
    /// today's rule: accepted only if newer than the last one accepted.
    ///
    /// - Returns: whether the batch was accepted.
    /// - Throws: `malformedBatch` for a batch outside the record's limits, or with a key that is not a point on the curve,
    ///   which no build of ours produces.
    func accept(
        id: Data?, generatedAt: Date, prekeys: [OccultaBundle.WirePrekey], lastResort: OccultaBundle.WirePrekey?,
        onReopenableSlot: Bool, into record: inout PrekeyRecord
    ) throws -> Bool {
        let keys = prekeys.map { PrekeyRecord.InboundKey(id: $0.id, publicKey: $0.publicKey, kemPublicKey: $0.kemPublicKey) }
        let lastResortKey = lastResort.map {
            PrekeyRecord.InboundKey(id: $0.id, publicKey: $0.publicKey, kemPublicKey: $0.kemPublicKey)
        }
        // A last-resort key's ID keys the prekey IDs derived from it, which need it to be a UUID.
        // Every key has to load as a P-256 point, as sealing to it will need: one that doesn't would stop every send to
        // the contact, and to a group they are in (Bug 204).
        // A batch carries ML-KEM halves on all its keys or none, last-resort key included, and each half has to pass
        // FIPS 203's modulus check, which CryptoKit's parser doesn't do: it belongs where the key arrives.
        guard id == nil || id?.count == Self.batchIDBytes, Self.fitsLimits(keys), keys.allSatisfy({ Self.loads($0.publicKey) }),
              lastResortKey.map({ Self.fitsLimits([$0]) && Self.loads($0.publicKey) && UUID(uuidString: $0.id) != nil }) ?? true,
              Self.halvesAreUniformAndValid(keys + (lastResortKey.map { [$0] } ?? []))
        else { throw BookkeeperError.malformedBatch }

        if let id {
            guard !record.acceptedBatchIDs.contains(id) else { return false }
            if onReopenableSlot, let newest = record.latestInboundGeneratedAt, generatedAt < newest { return false }
            record.acceptedBatchIDs.append(id)
            if record.acceptedBatchIDs.count > Self.maxAcceptedBatchIDs {
                record.acceptedBatchIDs.removeFirst(record.acceptedBatchIDs.count - Self.maxAcceptedBatchIDs)
            }
        } else {
            guard generatedAt > (record.latestInboundGeneratedAt ?? .distantPast) else { return false }
        }
        // The newest date accepted, never lowered: a batch a clock-back sender got through on a one-time key mustn't
        // let an older replay through on a reopenable slot.
        record.latestInboundGeneratedAt = max(record.latestInboundGeneratedAt ?? generatedAt, generatedAt)

        if !keys.isEmpty {
            record.inboundBatches.append(PrekeyRecord.InboundBatch(id: id, keys: keys))
            if record.inboundBatches.count > Self.maxInboundBatches {
                record.inboundBatches.removeFirst(record.inboundBatches.count - Self.maxInboundBatches)
            }
        }
        record.inboundLastResort = lastResortKey
        return true
    }

    /// Whether `key` is a 65-byte X9.63 point on P-256, which is what a send derives from.
    static func loads(_ key: Data) -> Bool {
        key.count == 65 && (try? P256.KeyAgreement.PublicKey(x963Representation: key)) != nil
    }

    /// Whether one batch of the contact's keys is within the record's limits. `accept` holds every new batch to it;
    /// the launch migration holds keys carried over from before stage 1, which had looser bounds, to it too.
    static func fitsLimits(_ keys: [PrekeyRecord.InboundKey]) -> Bool {
        keys.count <= Self.maxInboundKeysPerBatch
            && keys.allSatisfy {
                $0.publicKey.count == 65 && $0.id.utf8.count <= Self.maxInboundKeyIDBytes
                    && ($0.kemPublicKey.map { $0.count == Self.kemPublicKeyBytes } ?? true)
            }
    }

    /// Whether a batch's keys, last-resort key included, all carry an ML-KEM half or none does, and every half is a
    /// valid encapsulation key.
    private static func halvesAreUniformAndValid(_ keys: [PrekeyRecord.InboundKey]) -> Bool {
        Self.halvesAreUniformAndValid(keys.map(\.kemPublicKey))
    }

    /// The same, for a batch on the wire: the pairing exchange checks the peer's first batch with it.
    static func halvesAreUniformAndValid(prekeys: [OccultaBundle.WirePrekey], lastResort: OccultaBundle.WirePrekey?) -> Bool {
        Self.halvesAreUniformAndValid((prekeys + (lastResort.map { [$0] } ?? [])).map(\.kemPublicKey))
    }

    private static func halvesAreUniformAndValid(_ halves: [Data?]) -> Bool {
        let present = halves.compactMap { $0 }
        guard !present.isEmpty else { return true }
        return present.count == halves.count && present.allSatisfy(MLKEMKeyCheck.isValidEncapsulationKey1024)
    }

    /// The Enclave blob for one of our prekeys, or `nil` when the record doesn't hold it: a legacy key, whose
    /// private half is a keychain item, or no key of ours at all. The caller tries the keychain next.
    func blob(forPrekeyID prekeyID: String, in record: PrekeyRecord) -> Data? {
        self.ownKey(forPrekeyID: prekeyID, in: record)?.blob
    }

    /// The record's entry for one of our one-time keys: its blob and, if it has one, its ML-KEM half.
    func ownKey(forPrekeyID prekeyID: String, in record: PrekeyRecord) -> PrekeyRecord.OwnKey? {
        guard let id = Self.idBytes(prekeyID) else { return nil }
        for batch in record.ownBatches {
            if let key = batch.keys.first(where: { $0.id == id }) { return key }
        }
        return nil
    }

    /// One of our last-resort keys that a bundle's derived `prekeyID` names, with its own ID and blob. Tried
    /// newest batch first; one HMAC per batch and no Enclave work, so cheap even for a large group bundle.
    func lastResort(
        matchingPrekeyID prekeyID: String, ephemeralPublicKey: Data, in record: PrekeyRecord
    ) -> (keyID: String, blob: Data)? {
        guard let key = self.lastResortOwnKey(matchingPrekeyID: prekeyID, ephemeralPublicKey: ephemeralPublicKey, in: record),
              let blob = key.blob else { return nil }
        return (Self.uuidString(key.id), blob)
    }

    /// The record's entry for the last-resort key a derived `prekeyID` names, with its ML-KEM half if it has one.
    func lastResortOwnKey(
        matchingPrekeyID prekeyID: String, ephemeralPublicKey: Data, in record: PrekeyRecord
    ) -> PrekeyRecord.OwnKey? {
        for batch in record.ownBatches.reversed() {
            guard let key = batch.lastResort, key.blob != nil else { continue }
            if OccultaBundle.SecrecyContext.lastResortPrekeyID(keyID: Self.uuidString(key.id), ephemeralPublicKey: ephemeralPublicKey)
                == prekeyID {
                return key
            }
        }
        return nil
    }

    /// Records that the contact used one of our prekeys: the key is removed, and what its use proves is applied.
    ///
    /// - A key from the pending batch proves they received it, so it stops being pending and its ID and public
    ///   keys, needed only to send it, are dropped. Dropping the ID also keeps each retired entry's fixed cost down,
    ///   which the record's size budget counts on. A key from any other batch leaves the pending batch alone (Bug 157).
    /// - Every older batch retires now: they use keys oldest first, so they're done with those.
    /// - The first use of a record-held key retires the legacy keys we issued them.
    /// - A key the record doesn't hold, a legacy keychain key, changes nothing else.
    func consume(prekeyID: String, in record: inout PrekeyRecord, now: Date) {
        guard let id = Self.idBytes(prekeyID),
              let batchIndex = record.ownBatches.firstIndex(where: { $0.keys.contains { $0.id == id } }),
              let keyIndex = record.ownBatches[batchIndex].keys.firstIndex(where: { $0.id == id })
        else { return }

        let key = record.ownBatches[batchIndex].keys.remove(at: keyIndex)
        Self.applyUse(ofBatchAt: batchIndex, recordHeld: key.blob != nil, in: &record, now: now)
        record.ownBatches.removeAll(where: Self.isSpent)
    }

    /// Records that the contact sealed to one of our last-resort keys, which means they had no one-time key of ours
    /// left (§3.1, "Bookkeeping on receipt"). The key stays. What its use proves is applied as for a one-time key:
    /// its batch, if pending, is delivered; older batches retire; the legacy keys retire.
    ///
    /// - Returns: whether to generate a new batch. Only for the newest batch's key, and only with nothing pending
    ///   once that's applied: the pending batch's own key means the contact has it and has used it up; the newest
    ///   delivered batch's key means they've used everything; an older key means either the pending batch hasn't
    ///   reached them yet or this is a repeat delivery, and a repeat must not generate (D5).
    func useLastResort(keyID: String, in record: inout PrekeyRecord, now: Date) -> Bool {
        guard let id = Self.idBytes(keyID),
              let batchIndex = record.ownBatches.firstIndex(where: { $0.lastResort?.id == id })
        else { return false }
        Self.applyUse(ofBatchAt: batchIndex, recordHeld: true, in: &record, now: now)
        return batchIndex == record.ownBatches.indices.last && !self.hasPendingBatch(record)
    }

    /// What using a key from the batch at `batchIndex` proves (`consume`, `useLastResort`).
    private static func applyUse(ofBatchAt batchIndex: Int, recordHeld: Bool, in record: inout PrekeyRecord, now: Date) {
        if record.ownBatches[batchIndex].isPending {
            record.ownBatches[batchIndex].isPending = false
            record.ownBatches[batchIndex].id = nil
            for index in record.ownBatches[batchIndex].keys.indices {
                record.ownBatches[batchIndex].keys[index].publicKey = nil
            }
        }

        for index in record.ownBatches.indices where index < batchIndex && record.ownBatches[index].retiredAt == nil {
            record.ownBatches[index].retiredAt = now
        }

        if recordHeld, record.legacyKeys == .inUse {
            record.legacyKeys = .retired(since: now)
        }
    }

    /// Whether a batch is waiting to reach the contact. Until one has, no new one is generated.
    func hasPendingBatch(_ record: PrekeyRecord) -> Bool {
        record.ownBatches.contains(where: \.isPending)
    }

    /// Whether to generate a batch now, before the contact runs out (prekey continuity §3.3, stage 4): they hold
    /// `refillThreshold` of our one-time keys or fewer, and none is pending. It then rides our next message, so a
    /// two-way conversation never reaches the last-resort key.
    ///
    /// What they hold is counted from our side: the keys left in our delivered batches that haven't retired. A key is
    /// removed as it's used, so a key used for a message that never reached us still counts, and the refill comes later
    /// than it could; the last-resort key covers that. Nothing is generated while a batch is pending, so this makes one
    /// batch at a time whoever triggers it, and keys not yet retired stay within two batches (`install`).
    func needsRefill(_ record: PrekeyRecord) -> Bool {
        guard !self.hasPendingBatch(record) else { return false }
        let held = record.ownBatches
            .filter { !$0.isPending && $0.retiredAt == nil }
            .reduce(0) { $0 + $1.keys.count }
        return held <= Self.refillThreshold
    }

    /// Adds a batch just generated in the Enclave as the pending one.
    ///
    /// Then holds the record to `maxOwnKeys` by deleting the oldest retired keys first. A retired key can only open a
    /// file the contact sealed before moving to a newer batch and we haven't opened, so evicting one loses that file
    /// early; it is never a key the contact can still seal to.
    ///
    /// Keys that aren't retired are never evicted, even if that leaves the record over `maxOwnKeys`. They are at most
    /// the pending batch and the one before it, 2 × (15 + a last-resort key), so retired keys alone always make room.
    /// Within a retired batch the one-time keys go before its last-resort key. Deleting a key the
    /// contact still holds would silently lose every message they seal to it.
    ///
    /// - Precondition: no batch is pending. The caller checks `hasPendingBatch` first.
    func install(_ blobs: [Data], lastResort: Data? = nil, into record: inout PrekeyRecord, now: Date) {
        let ownKey = { (blob: Data) in PrekeyRecord.OwnKey(id: Self.idBytes(UUID()), blob: blob, publicKey: nil) }
        self.install(keys: blobs.map(ownKey), lastResort: lastResort.map(ownKey), into: &record, now: now)
    }

    /// `install` for keys already made, which may carry an ML-KEM half (`kemSealedSeed`): the half is wrapped under the
    /// key's own ID, so the ID is chosen first (`newOwnKeyID`). A batch holds a half on every key and its last-resort key,
    /// or on none.
    func install(keys: [PrekeyRecord.OwnKey], lastResort: PrekeyRecord.OwnKey?, into record: inout PrekeyRecord, now: Date) {
        assert(!self.hasPendingBatch(record), "a second pending batch would leave the first one undeliverable")
        assert(Set((keys + (lastResort.map { [$0] } ?? [])).map { $0.kemSealedSeed != nil }).count <= 1, "a batch is all halves or none")
        record.ownBatches.append(PrekeyRecord.OwnBatch(
            id: Self.randomBatchID(),
            createdAt: now,
            retiredAt: nil,
            isPending: true,
            keys: keys,
            lastResort: lastResort
        ))

        Self.holdToMaxOwnKeys(&record)
    }

    /// A fresh key ID: a UUID's 16 raw bytes, which a half is wrapped under.
    static func newOwnKeyID() -> Data { Self.idBytes(UUID()) }

    /// A pairing's first batch, made in the exchange before the contact's record could hold it (`bugs.md` Bug 196).
    /// The peer has been sent this batch's public keys with its ID, so it is installed as it stands, pending, and keeps
    /// travelling until a key from it is used.
    ///
    /// A new pairing is a new peer key, so what the record held of the old one is over: the peer's keys, which the old
    /// phone gave us, are dropped, and no message may be sealed to them. Our own earlier batches are kept and retired,
    /// to open anything the old phone sealed before the re-pair and we haven't opened, and the sweep deletes them after
    /// the grace period like any retired batch. The legacy keychain keys stay as they were.
    ///
    /// - Precondition: `batch` is pending and holds the keys of one batch.
    func startPairing(with batch: PrekeyRecord.OwnBatch, in record: inout PrekeyRecord, now: Date) {
        for index in record.ownBatches.indices {
            if record.ownBatches[index].retiredAt == nil { record.ownBatches[index].retiredAt = now }
            if record.ownBatches[index].isPending {
                // Undeliverable now: the peer it was for is gone. Its keys open nothing sent to a key the peer never saw,
                // so only the grace period needs them.
                record.ownBatches[index].isPending = false
                record.ownBatches[index].id = nil
                for key in record.ownBatches[index].keys.indices { record.ownBatches[index].keys[key].publicKey = nil }
            }
        }
        record.inboundBatches = []
        record.inboundLastResort = nil
        record.acceptedBatchIDs = []
        record.latestInboundGeneratedAt = nil

        record.ownBatches.append(batch)
        Self.holdToMaxOwnKeys(&record)
    }

    /// Holds the record to `maxOwnKeys` by deleting the oldest retired keys first (`install`).
    private static func holdToMaxOwnKeys(_ record: inout PrekeyRecord) {
        var excess = record.ownBatches.reduce(0) { $0 + Self.keyCount($1) } - Self.maxOwnKeys
        let retired = record.ownBatches.indices.filter { record.ownBatches[$0].retiredAt != nil }
        for index in retired where excess > 0 {
            let dropped = min(excess, record.ownBatches[index].keys.count)
            record.ownBatches[index].keys.removeFirst(dropped)
            excess -= dropped
            if excess > 0, record.ownBatches[index].lastResort != nil {
                record.ownBatches[index].lastResort = nil
                excess -= 1
            }
        }
        record.ownBatches.removeAll(where: Self.isSpent)
    }

    /// One-time keys and the last-resort key, as `maxOwnKeys` counts them.
    static func keyCount(_ batch: PrekeyRecord.OwnBatch) -> Int {
        batch.keys.count + (batch.lastResort == nil ? 0 : 1)
    }

    /// A batch with nothing left to open and nothing left to send. A last-resort key keeps its batch.
    private static func isSpent(_ batch: PrekeyRecord.OwnBatch) -> Bool {
        batch.keys.isEmpty && batch.lastResort == nil && !batch.isPending
    }

    // MARK: - Maintenance

    /// Deletes what the grace period no longer protects: retired batches whose 30 days are up.
    ///
    /// - Returns: whether the contact's legacy keychain keys are now due for deletion. The caller deletes them by
    ///   tag prefix; the record already says they're gone, so this returns `true` once per contact.
    func sweep(_ record: inout PrekeyRecord, now: Date) -> Bool {
        record.ownBatches.removeAll { batch in
            guard let retiredAt = batch.retiredAt else { return false }
            return now >= retiredAt.addingTimeInterval(Self.gracePeriod)
        }

        guard case .retired(let since) = record.legacyKeys,
              now >= since.addingTimeInterval(Self.gracePeriod)
        else { return false }
        record.legacyKeys = .none
        return true
    }

    // MARK: - IDs

    /// Our prekey IDs are UUIDs: 16 bytes in the record, the UUID string on the wire.
    private static func idBytes(_ uuid: UUID) -> Data {
        withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }

    private static func idBytes(_ string: String) -> Data? {
        UUID(uuidString: string).map(Self.idBytes)
    }

    static func uuidString(_ bytes: Data) -> String {
        let b = [UInt8](bytes)
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])).uuidString
    }

    private static func randomBatchID() -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<Self.batchIDBytes).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }
}
