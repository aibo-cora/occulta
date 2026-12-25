//
//  PartialPendingBatchTests.swift
//  OccultaTests
//
//  Audit lead N2 (SecurityAudit2026-12-06): a send on which our keys' ML-KEM halves won't unwrap must not cost the
//  contact the complete batch later. `pendingBatch` leaves such keys out but keeps the batch's ID, and `accept` makes
//  the first copy of an ID final. Pure: no Enclave, no SwiftData, so these run on CI.
//

import Testing
import Foundation
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

/// A valid ML-KEM-1024 encapsulation key for `halvesAreUniformAndValid`: every coefficient 0 passes the modulus check,
/// and a random ρ keeps each key distinct.
private func validKEMPublicKey() -> Data {
    Data(count: 1_536) + randomBytes(32)
}

/// Our pending batch of 15 keys plus a last-resort key, each with a blob that is its own public key (so
/// `publicKeyOfBlob` is the identity) and a stand-in wrapped seed.
private func pendingRecordWithHalves() -> PrekeyRecord {
    let key = { PrekeyRecord.OwnKey(id: randomBytes(16), blob: randomPoint(), publicKey: nil, kemSealedSeed: randomBytes(157)) }
    var record = PrekeyRecord.empty
    record.ownBatches = [PrekeyRecord.OwnBatch(
        id: randomBytes(16), createdAt: Date(), retiredAt: nil, isPending: true,
        keys: (0..<15).map { _ in key() }, lastResort: key()
    )]
    return record
}

/// The contact's record of us: an earlier batch's last-resort key, which is what they seal to once our one-time keys
/// run out.
private func receiverRecord() -> PrekeyRecord {
    var record = PrekeyRecord.empty
    record.inboundLastResort = PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint())
    return record
}

@Suite("Audit lead N2 — a send whose halves won't unwrap doesn't cost the contact our batch")
struct PartialPendingBatchTests {

    let bookkeeper = PrekeyBookkeeper()

    /// One send on which every half fails, then a send on which they unwrap: the contact ends up holding the complete
    /// batch, whatever the first send carried.
    @Test("After a send on which every half failed, the next send's complete batch is accepted")
    func completeBatchAcceptedAfterFailedSend() throws {
        let sender = pendingRecordWithHalves()
        var receiver = receiverRecord()
        let kem: [Data: Data] = Dictionary(uniqueKeysWithValues: (sender.ownBatches[0].keys + [sender.ownBatches[0].lastResort!])
            .map { ($0.id, validKEMPublicKey()) })

        // First send: no half unwraps.
        if let first = self.bookkeeper.pendingBatch(in: sender, publicKeyOfBlob: { $0 }, publicKeyOfKEM: { _ in nil }) {
            _ = try self.bookkeeper.accept(
                id: first.id, generatedAt: first.generatedAt, prekeys: first.prekeys, lastResort: first.lastResort,
                onReopenableSlot: false, into: &receiver
            )
        }
        // The sender's batch is still pending, so the next message carries it again; this time the halves unwrap.
        #expect(self.bookkeeper.hasPendingBatch(sender))
        let second = try #require(self.bookkeeper.pendingBatch(in: sender, publicKeyOfBlob: { $0 }, publicKeyOfKEM: { kem[$0.id] }))
        #expect(second.prekeys.count == 15 && second.lastResort != nil)

        let accepted = try self.bookkeeper.accept(
            id: second.id, generatedAt: second.generatedAt, prekeys: second.prekeys, lastResort: second.lastResort,
            onReopenableSlot: false, into: &receiver
        )
        #expect(accepted, "the complete batch is refused: the first send's copy made its ID final")
        #expect(receiver.inboundBatches.flatMap(\.keys).count == 15, "the contact holds our 15 one-time keys")
        #expect(receiver.inboundLastResort?.kemPublicKey != nil, "the contact holds our new last-resort key with its half")
    }

    /// The contact never loses the last-resort key it had from us to a send that carried none.
    @Test("A send on which every half failed doesn't take the contact's last-resort key from us away")
    func lastResortKeptAfterFailedSend() throws {
        let sender = pendingRecordWithHalves()
        var receiver = receiverRecord()

        if let first = self.bookkeeper.pendingBatch(in: sender, publicKeyOfBlob: { $0 }, publicKeyOfKEM: { _ in nil }) {
            _ = try self.bookkeeper.accept(
                id: first.id, generatedAt: first.generatedAt, prekeys: first.prekeys, lastResort: first.lastResort,
                onReopenableSlot: false, into: &receiver
            )
        }
        #expect(receiver.inboundLastResort != nil, "the contact has no key of ours left to seal to")
    }
}
