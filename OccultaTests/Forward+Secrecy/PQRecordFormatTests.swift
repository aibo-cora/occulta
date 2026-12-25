//
//  PQRecordFormatTests.swift
//  OccultaTests
//
//  Stage 2 of `Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §14: the prekey record's version 3 (§9), the launch pass
//  that rewrites every row at its capacity, and the bookkeeper's rules for a batch that carries ML-KEM halves (§4.1).
//  No wire change, and nothing writes a half yet: these tests put them in records by hand.
//
//  Pure except the last suite, which opens a real message and so needs an Enclave.
//

import Testing
import Foundation
import CryptoKit
import SwiftData
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

// MARK: - Helpers

private func uuidBytes(_ uuid: UUID = UUID()) -> Data {
    withUnsafeBytes(of: uuid.uuid) { Data($0) }
}

/// An ML-KEM-1024 encapsulation key that passes FIPS 203's modulus check: 1,024 coefficients below 3,329, packed two to
/// three bytes, then ρ. Random, so no two are alike (a binary plist stores a repeated value once).
private func validKEMPublicKey() -> Data {
    var bytes = [UInt8]()
    for _ in 0..<512 {
        let a = UInt16.random(in: 0..<3_329), b = UInt16.random(in: 0..<3_329)
        bytes += [UInt8(a & 0xFF), UInt8(a >> 8) | UInt8((b & 0x0F) << 4), UInt8(b >> 4)]
    }
    return Data(bytes) + randomBytes(32)
}

private func wireWithHalves(_ count: Int) -> [OccultaBundle.WirePrekey] {
    (0..<count).map { _ in
        OccultaBundle.WirePrekey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: validKEMPublicKey())
    }
}

private extension OccultaBundle.WirePrekey {
    func withHalf(_ half: Data?) -> Self { Self(id: self.id, publicKey: self.publicKey, kemPublicKey: half) }
}

private func wireWithoutHalves(_ count: Int) -> [OccultaBundle.WirePrekey] {
    (0..<count).map { _ in OccultaBundle.WirePrekey(id: UUID().uuidString, publicKey: randomPoint()) }
}

/// A record as the previous release wrote it: version 2, 16 KiB, built by hand because nothing writes it any more.
private func version2Plaintext(of record: PrekeyRecord) throws -> Data {
    let encoder = PropertyListEncoder()
    encoder.outputFormat = .binary
    let payload = try encoder.encode(record)
    var plaintext = Data([PrekeyRecordCodec.version2Format])
    withUnsafeBytes(of: UInt32(payload.count).bigEndian) { plaintext.append(contentsOf: $0) }
    plaintext.append(payload)
    precondition(plaintext.count <= PrekeyRecordCodec.version2Capacity)
    return plaintext + Data(count: PrekeyRecordCodec.version2Capacity - plaintext.count)
}

/// Whether `bytes` appear anywhere in the record's stored encoding: how a test shows a half is really gone, not just
/// unreachable.
private func holds(_ bytes: Data, in record: PrekeyRecord) throws -> Bool {
    let encoder = PropertyListEncoder()
    encoder.outputFormat = .binary
    return try encoder.encode(record).range(of: bytes) != nil
}

private func ownKey(blob: Int = 143, seed: Bool) -> PrekeyRecord.OwnKey {
    PrekeyRecord.OwnKey(id: uuidBytes(), blob: randomBytes(blob), publicKey: nil, kemSealedSeed: seed ? randomBytes(157) : nil)
}

/// The largest record the bookkeeper allows, every key carrying its ML-KEM half: 48 own keys with their wrapped seeds
/// and two inbound batches and a last-resort key with their 1,568-byte public keys. The shape is the stage 1 worst case
/// (`PrekeyRecordCodecTests`) plus the halves, every value distinct.
private func fullRecord(halves: Bool) -> PrekeyRecord {
    let start = Date()
    var tick = 0.0
    let date = { () -> Date in tick += 1; return start + tick }
    let oneKey = { (retired: Bool) in
        PrekeyRecord.OwnBatch(id: nil, createdAt: date(), retiredAt: retired ? date() : nil,
                              isPending: false, keys: [ownKey(seed: halves)])
    }
    var pendingKeys = (0..<15).map { _ in ownKey(seed: halves) }
    for index in pendingKeys.indices { pendingKeys[index].publicKey = randomBytes(65) }
    var lastResort = ownKey(seed: halves)
    lastResort.publicKey = randomBytes(65)
    let pending = PrekeyRecord.OwnBatch(id: randomBytes(16), createdAt: date(), retiredAt: nil, isPending: true,
                                        keys: pendingKeys, lastResort: lastResort)
    let inboundKey = {
        PrekeyRecord.InboundKey(
            id: UUID().uuidString.padding(toLength: PrekeyBookkeeper.maxInboundKeyIDBytes, withPad: "x", startingAt: 0),
            publicKey: randomBytes(65), kemPublicKey: halves ? randomBytes(1_568) : nil
        )
    }
    let inbound = { PrekeyRecord.InboundBatch(
        id: randomBytes(16), keys: (0..<PrekeyBookkeeper.maxInboundKeysPerBatch).map { _ in inboundKey() }
    ) }
    return PrekeyRecord(
        ownBatches: (0..<31).map { _ in oneKey(true) } + [oneKey(false), pending],
        inboundBatches: [inbound(), inbound()],
        inboundLastResort: inboundKey(),
        acceptedBatchIDs: (0..<8).map { _ in randomBytes(16) },
        latestInboundGeneratedAt: date(),
        legacyKeys: .retired(since: date())
    )
}

private func payloadLength(of plaintext: Data) -> Int {
    [UInt8](plaintext)[1...4].reduce(0) { ($0 << 8) | Int($1) }
}

// MARK: - Codec

@Suite("PrekeyRecordCodec — version 3")
struct PrekeyRecordVersion3Tests {

    let codec = PrekeyRecordCodec()

    @Test("The capacity is 80 KiB and the version is 3")
    func constants() {
        #expect(PrekeyRecordCodec.capacity == 80 * 1_024)
        #expect(PrekeyRecordCodec.formatVersion == 3)
    }

    @Test("The empty record encodes to exactly the capacity")
    func emptyIsCapacity() throws {
        let plaintext = try self.codec.encode(.empty)
        #expect(plaintext.count == PrekeyRecordCodec.capacity)
        #expect(plaintext.first == 3)
    }

    @Test("A record at every limit, every key with its half, fits with at least 2 KiB to spare and reads back")
    func everyLimitWithHalvesFits() throws {
        let record    = fullRecord(halves: true)
        let plaintext = try self.codec.encode(record)
        #expect(plaintext.count == PrekeyRecordCodec.capacity)
        #expect(try self.codec.decode(plaintext) == record)
        #expect(PrekeyRecordCodec.headerSize + payloadLength(of: plaintext) <= PrekeyRecordCodec.capacity - 2_048,
                "§5.2: the capacity keeps 2 KiB beyond the worst case, so a field added later fails here, not on a device")
        // Positive control for the fixture: it really holds every half, so the figure above is the worst case.
        #expect(record.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey?.count == 1_568 })
        #expect(record.ownBatches.flatMap(\.keys).allSatisfy { $0.kemSealedSeed?.count == 157 })
    }

    @Test("Halves on every key cost real space: the record with them is much larger than without")
    func halvesAreCounted() throws {
        let with    = payloadLength(of: try self.codec.encode(fullRecord(halves: true)))
        let without = payloadLength(of: try self.codec.encode(fullRecord(halves: false)))
        #expect(with - without > 50_000, "31 × 1,568 + 48 × 157 is about 56 KB")
    }

    @Test("Every record is the same length: empty, one key, a record at every limit, with or without halves")
    func lengthIsConstant() throws {
        var oneKey = PrekeyRecord.empty
        oneKey.inboundBatches = [PrekeyRecord.InboundBatch(id: nil, keys: [
            PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomBytes(65), kemPublicKey: randomBytes(1_568))
        ])]
        let lengths = try [PrekeyRecord.empty, oneKey, fullRecord(halves: false), fullRecord(halves: true)]
            .map { try self.codec.encode($0).count }
        #expect(Set(lengths) == [PrekeyRecordCodec.capacity])
    }

    @Test("A record past the capacity throws instead of being trimmed")
    func overCapacityThrows() {
        var record = fullRecord(halves: true)
        record.ownBatches.append(PrekeyRecord.OwnBatch(
            id: randomBytes(16), createdAt: Date(), retiredAt: nil, isPending: false,
            keys: (0..<100).map { _ in ownKey(seed: true) }
        ))
        #expect(throws: PrekeyRecordCodec.CodecError.overCapacity) { try self.codec.encode(record) }
    }

    @Test("A half survives the trip on an own key, a last-resort key and an inbound key")
    func halvesRoundTrip() throws {
        var record = PrekeyRecord.empty
        let seed = randomBytes(157), kem = randomBytes(1_568), lastKem = randomBytes(1_568), lastSeed = randomBytes(157)
        var lastResort = ownKey(seed: false)
        lastResort.kemSealedSeed = lastSeed
        var key = ownKey(seed: false)
        key.kemSealedSeed = seed
        record.ownBatches = [PrekeyRecord.OwnBatch(id: nil, createdAt: Date(), retiredAt: nil, isPending: false,
                                                   keys: [key], lastResort: lastResort)]
        record.inboundBatches = [PrekeyRecord.InboundBatch(id: nil, keys: [
            PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: kem)
        ])]
        record.inboundLastResort = PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: lastKem)

        let back = try self.codec.decode(try self.codec.encode(record))
        #expect(back == record)
        #expect(back.ownBatches[0].keys[0].kemSealedSeed == seed && back.ownBatches[0].lastResort?.kemSealedSeed == lastSeed)
        #expect(back.inboundBatches[0].keys[0].kemPublicKey == kem && back.inboundLastResort?.kemPublicKey == lastKem)
    }
}

@Suite("PrekeyRecordCodec — reading version 2")
struct PrekeyRecordVersion2Tests {

    let codec = PrekeyRecordCodec()

    @Test("A version 2 record decodes, every key kept, and encodes again at the new capacity")
    func version2Decodes() throws {
        let record    = fullRecord(halves: false)
        let plaintext = try version2Plaintext(of: record)
        #expect(plaintext.count == 16 * 1_024 && plaintext.first == 2)

        let decoded = try self.codec.decode(plaintext)
        #expect(decoded == record)
        #expect(decoded.ownBatches.flatMap(\.keys).allSatisfy { $0.kemSealedSeed == nil })
        #expect(decoded.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey == nil })
        #expect(try self.codec.encode(decoded).count == PrekeyRecordCodec.capacity)
        #expect(try self.codec.decode(self.codec.encode(decoded)) == record)
    }

    @Test("An empty version 2 record decodes to the empty record")
    func emptyVersion2() throws {
        #expect(try self.codec.decode(version2Plaintext(of: .empty)) == .empty)
    }

    @Test("A version tag with the other version's size is malformed")
    func versionAndSizeMustAgree() throws {
        let v2 = try version2Plaintext(of: .empty)
        var tagged3 = v2
        tagged3[0] = 3
        #expect(throws: PrekeyRecordCodec.CodecError.malformed) { try self.codec.decode(tagged3) }

        var tagged2 = try self.codec.encode(.empty)
        tagged2[0] = 2
        #expect(throws: PrekeyRecordCodec.CodecError.malformed) { try self.codec.decode(tagged2) }
        #expect(throws: PrekeyRecordCodec.CodecError.malformed) { try self.codec.decode(Data([2]) + Data(count: 100)) }
    }

    @Test("Version 4, which no build writes yet, is malformed")
    func futureVersion() throws {
        var plaintext = try self.codec.encode(.empty)
        plaintext[0] = 4
        #expect(throws: PrekeyRecordCodec.CodecError.malformed) { try self.codec.decode(plaintext) }
    }
}

// MARK: - Bookkeeper

@Suite("PrekeyBookkeeper — a batch with ML-KEM halves")
struct PQBookkeeperTests {

    let bookkeeper = PrekeyBookkeeper()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func accept(
        _ prekeys: [OccultaBundle.WirePrekey], lastResort: OccultaBundle.WirePrekey?, into record: inout PrekeyRecord
    ) throws -> Bool {
        try self.bookkeeper.accept(
            id: randomBytes(16), generatedAt: self.now, prekeys: prekeys, lastResort: lastResort,
            onReopenableSlot: false, into: &record
        )
    }

    @Test("The generator of a valid key passes the modulus check, so the tests below mean something")
    func fixtureControl() {
        #expect(MLKEMKeyCheck.isValidEncapsulationKey1024(validKEMPublicKey()))
        #expect(!MLKEMKeyCheck.isValidEncapsulationKey1024(Data(repeating: 0xFF, count: 1_568)))
    }

    @Test("A batch with a half on every key and its last-resort key is accepted, and the halves are kept")
    func acceptsBatchWithHalves() throws {
        var record = PrekeyRecord.empty
        let keys = wireWithHalves(15), lastResort = wireWithHalves(1)[0]

        #expect(try self.accept(keys, lastResort: lastResort, into: &record))

        #expect(record.inboundBatches.first?.keys.map(\.kemPublicKey) == keys.map(\.kemPublicKey))
        #expect(record.inboundLastResort?.kemPublicKey == lastResort.kemPublicKey)
    }

    @Test("A batch with no halves is accepted as before, and so is one with halves and no last-resort key")
    func acceptsBatchesWithoutHalvesOrLastResort() throws {
        var record = PrekeyRecord.empty
        #expect(try self.accept(wireWithoutHalves(15), lastResort: wireWithoutHalves(1)[0], into: &record))
        #expect(record.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey == nil })
        #expect(record.inboundLastResort?.kemPublicKey == nil)

        #expect(try self.accept(wireWithHalves(15), lastResort: nil, into: &record))
        #expect(record.inboundBatches.last?.keys.allSatisfy { $0.kemPublicKey != nil } == true)
    }

    private enum Bad: CaseIterable, CustomStringConvertible {
        case oneKeyLacksHalf, onlyOneKeyHasHalf, lastResortLacksHalf, onlyLastResortHasHalf
        case short, long, empty, failsModulusCheck, lastResortWrongLength

        var description: String { String(describing: self) }
    }

    private func batch(_ bad: Bad) -> (keys: [OccultaBundle.WirePrekey], lastResort: OccultaBundle.WirePrekey) {
        var keys = wireWithHalves(15)
        var lastResort = wireWithHalves(1)[0]
        switch bad {
        case .oneKeyLacksHalf:        keys[7] = keys[7].withHalf(nil)
        case .onlyOneKeyHasHalf:      keys = wireWithoutHalves(15); keys[3] = keys[3].withHalf(validKEMPublicKey())
        case .lastResortLacksHalf:    lastResort = lastResort.withHalf(nil)
        case .onlyLastResortHasHalf:  keys = wireWithoutHalves(15)
        case .short:                  keys[0] = keys[0].withHalf(validKEMPublicKey().dropLast())
        case .long:                   keys[14] = keys[14].withHalf(validKEMPublicKey() + Data([0]))
        case .empty:                  keys[1] = keys[1].withHalf(Data())
        case .failsModulusCheck:      keys[5] = keys[5].withHalf(Data(repeating: 0xFF, count: 1_568))
        case .lastResortWrongLength:  lastResort = lastResort.withHalf(validKEMPublicKey().dropLast(2))
        }
        return (keys, lastResort)
    }

    @Test("These batches are refused whole, and the record is left exactly as it was")
    func refusedWhole() throws {
        for bad in Bad.allCases {
            var record = PrekeyRecord.empty
            #expect(try self.accept(wireWithHalves(3), lastResort: wireWithHalves(1)[0], into: &record), "a record that holds a batch already")
            let before = record
            let (keys, lastResort) = self.batch(bad)

            #expect(throws: PrekeyBookkeeper.BookkeeperError.malformedBatch, "\(bad)") {
                _ = try self.accept(keys, lastResort: lastResort, into: &record)
            }
            #expect(record == before, "\(bad): its ID isn't remembered, its date isn't kept and none of its keys are held")
        }
    }

    @Test("A last-resort key with a half and one-time keys without are refused, so the mix can't be built from either side")
    func mixedFromBothSides() throws {
        var record = PrekeyRecord.empty
        for bad in [Bad.onlyLastResortHasHalf, .lastResortLacksHalf] {
            let (keys, lastResort) = self.batch(bad)
            #expect(throws: PrekeyBookkeeper.BookkeeperError.malformedBatch) { _ = try self.accept(keys, lastResort: lastResort, into: &record) }
        }
        #expect(record == .empty)
    }

    @Test("A half has to pass the modulus check wherever it arrives from: a 3,329 coefficient is refused")
    func modulusBoundary() throws {
        var record = PrekeyRecord.empty
        var key = [UInt8](repeating: 0, count: 1_568)
        key[0] = 0x01; key[1] = 0x0D   // coefficient 0 = 0xD01 = 3329
        var keys = wireWithHalves(2)
        keys[1] = keys[1].withHalf(Data(key))
        #expect(throws: PrekeyBookkeeper.BookkeeperError.malformedBatch) { _ = try self.accept(keys, lastResort: nil, into: &record) }

        key[0] = 0x00                  // coefficient 0 = 0xD00 = 3328
        keys[1] = keys[1].withHalf(Data(key))
        #expect(try self.accept(keys, lastResort: nil, into: &record))
    }

    // MARK: Both halves go together

    @Test("Taking a one-time key removes its half with it, and leaves the other keys' halves")
    func takeRemovesBothHalves() throws {
        var record = PrekeyRecord.empty
        let keys = wireWithHalves(3)
        _ = try self.accept(keys, lastResort: nil, into: &record)

        let taken = try #require(self.bookkeeper.takeInboundPrekey(from: &record, contactID: "c", canSealKEM: true))

        #expect(taken.id == keys[0].id)
        #expect(try !holds(keys[0].kemPublicKey!, in: record))
        #expect(try holds(keys[1].kemPublicKey!, in: record) && holds(keys[2].kemPublicKey!, in: record))
    }

    @Test("A last-resort key is not removed by use, and the next batch replaces it with its half")
    func lastResortHalfReplaced() throws {
        var record = PrekeyRecord.empty
        let first = wireWithHalves(1)[0], second = wireWithHalves(1)[0]
        _ = try self.accept(wireWithHalves(1), lastResort: first, into: &record)
        _ = self.bookkeeper.takeInboundPrekey(from: &record, contactID: "c", canSealKEM: true)
        #expect(self.bookkeeper.lastResortPrekey(in: record, contactID: "c", canSealKEM: true) != nil)
        #expect(try holds(first.kemPublicKey!, in: record), "use doesn't remove it")

        _ = try self.accept(wireWithHalves(1), lastResort: second, into: &record)

        #expect(try !holds(first.kemPublicKey!, in: record) && holds(second.kemPublicKey!, in: record))
    }

    @Test("A third batch drops the oldest, halves with it")
    func evictedBatchTakesItsHalves() throws {
        var record = PrekeyRecord.empty
        let batches = (0..<3).map { _ in wireWithHalves(15) }
        for (offset, keys) in batches.enumerated() {
            #expect(try self.bookkeeper.accept(
                id: randomBytes(16), generatedAt: self.now + Double(offset), prekeys: keys, lastResort: nil,
                onReopenableSlot: false, into: &record
            ))
        }

        #expect(record.inboundBatches.count == PrekeyBookkeeper.maxInboundBatches)
        for key in batches[0] { #expect(try !holds(key.kemPublicKey!, in: record)) }
        for key in batches[1] + batches[2] { #expect(try holds(key.kemPublicKey!, in: record)) }
    }

    @Test("Our key's wrapped seed goes when the key is used")
    func consumeRemovesSeed() throws {
        var record = PrekeyRecord.empty
        let keys = (0..<3).map { _ in ownKey(seed: true) }
        record.ownBatches = [PrekeyRecord.OwnBatch(id: nil, createdAt: self.now, retiredAt: nil, isPending: false, keys: keys)]

        self.bookkeeper.consume(prekeyID: UUID(uuid: keys[1].id.withUnsafeBytes { $0.load(as: uuid_t.self) }).uuidString,
                                in: &record, now: self.now)

        #expect(try !holds(keys[1].kemSealedSeed!, in: record) && !holds(keys[1].blob!, in: record))
        #expect(try holds(keys[0].kemSealedSeed!, in: record) && holds(keys[2].kemSealedSeed!, in: record))
    }

    @Test("Our batch's seeds go with a retired key evicted to stay within the limit, last-resort seed after the one-time seeds")
    func evictionRemovesSeeds() throws {
        var record = PrekeyRecord.empty
        // Two retired batches of 16 (15 + last-resort) and one current: 48 keys, then a new pending batch of 16.
        let make = { (retiredAt: Date?) in
            PrekeyRecord.OwnBatch(id: nil, createdAt: self.now, retiredAt: retiredAt, isPending: false,
                                  keys: (0..<15).map { _ in ownKey(seed: true) }, lastResort: ownKey(seed: true))
        }
        record.ownBatches = [make(self.now), make(self.now), make(nil)]
        let oldest = record.ownBatches[0]
        let newest = record.ownBatches[2]
        #expect(record.ownBatches.reduce(0) { $0 + PrekeyBookkeeper.keyCount($1) } == PrekeyBookkeeper.maxOwnKeys,
                "a key with two halves counts once")

        self.bookkeeper.install((0..<15).map { _ in randomBytes(143) }, lastResort: randomBytes(143), into: &record, now: self.now)

        #expect(record.ownBatches.reduce(0) { $0 + PrekeyBookkeeper.keyCount($1) } <= PrekeyBookkeeper.maxOwnKeys)
        for key in oldest.keys { #expect(try !holds(key.kemSealedSeed!, in: record)) }
        #expect(try !holds(oldest.lastResort!.kemSealedSeed!, in: record))
        for key in newest.keys { #expect(try holds(key.kemSealedSeed!, in: record), "a key that isn't retired is never evicted") }
    }

    @Test("The sweep removes a retired batch's seeds once its 30 days are up, and not before")
    func sweepRemovesSeeds() throws {
        var record = PrekeyRecord.empty
        let batch = PrekeyRecord.OwnBatch(id: nil, createdAt: self.now, retiredAt: self.now, isPending: false,
                                          keys: (0..<3).map { _ in ownKey(seed: true) }, lastResort: ownKey(seed: true))
        record.ownBatches = [batch]

        _ = self.bookkeeper.sweep(&record, now: self.now + PrekeyBookkeeper.gracePeriod - 1)
        #expect(try holds(batch.keys[0].kemSealedSeed!, in: record))

        _ = self.bookkeeper.sweep(&record, now: self.now + PrekeyBookkeeper.gracePeriod)
        #expect(record.ownBatches.isEmpty)
        for key in batch.keys + [batch.lastResort!] { #expect(try !holds(key.kemSealedSeed!, in: record)) }
    }

    @Test("A new pairing drops the contact's keys with their halves, and retires ours with their seeds still held")
    func startPairingDropsInboundHalves() throws {
        var record = PrekeyRecord.empty
        let inbound = wireWithHalves(15), lastResort = wireWithHalves(1)[0]
        _ = try self.accept(inbound, lastResort: lastResort, into: &record)
        let ours = PrekeyRecord.OwnBatch(id: nil, createdAt: self.now, retiredAt: nil, isPending: false,
                                         keys: [ownKey(seed: true)], lastResort: ownKey(seed: true))
        record.ownBatches = [ours]
        let fresh = PrekeyRecord.OwnBatch(id: randomBytes(16), createdAt: self.now, retiredAt: nil, isPending: true,
                                          keys: [ownKey(seed: true)], lastResort: ownKey(seed: true))

        self.bookkeeper.startPairing(with: fresh, in: &record, now: self.now)

        #expect(record.inboundBatches.isEmpty && record.inboundLastResort == nil)
        for key in inbound + [lastResort] { #expect(try !holds(key.kemPublicKey!, in: record)) }
        #expect(try holds(ours.keys[0].kemSealedSeed!, in: record), "ours stay for the grace period, to open what the old phone sealed")
        #expect(try holds(fresh.keys[0].kemSealedSeed!, in: record))
    }

    @Test("Dropping the inbound state for a changed identity removes the halves too")
    func dropInboundRemovesHalves() throws {
        var record = PrekeyRecord.empty
        let keys = wireWithHalves(15), lastResort = wireWithHalves(1)[0]
        _ = try self.accept(keys, lastResort: lastResort, into: &record)

        #expect(self.bookkeeper.dropInbound(from: &record))

        for key in keys + [lastResort] { #expect(try !holds(key.kemPublicKey!, in: record)) }
    }

    @Test("Counts treat a two-half key as one: 15 keys with halves are a full batch, and a 16th is over the limit")
    func countsOnce() throws {
        let keys = (0..<PrekeyBookkeeper.maxInboundKeysPerBatch).map { _ in
            PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: validKEMPublicKey())
        }
        #expect(PrekeyBookkeeper.fitsLimits(keys))
        #expect(!PrekeyBookkeeper.fitsLimits(keys + [keys[0]]))

        var record = PrekeyRecord.empty
        #expect(try self.accept(Array(wireWithHalves(15)), lastResort: nil, into: &record))
        #expect(throws: PrekeyBookkeeper.BookkeeperError.malformedBatch) {
            _ = try self.accept(wireWithHalves(16), lastResort: nil, into: &record)
        }

        let batch = PrekeyRecord.OwnBatch(id: nil, createdAt: self.now, retiredAt: nil, isPending: false,
                                          keys: (0..<15).map { _ in ownKey(seed: true) }, lastResort: ownKey(seed: true))
        #expect(PrekeyBookkeeper.keyCount(batch) == 16, "15 one-time keys and a last-resort key, one entry each")
    }

    @Test("A carried-over record whose halves are the wrong size is dropped by the limits")
    func fitsLimitsChecksHalfSize() {
        let key = PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: randomBytes(1_567))
        #expect(!PrekeyBookkeeper.fitsLimits([key]))
    }
}

// MARK: - The launch pass

@MainActor
private func makeContainer() throws -> ModelContainer {
    let schema = Schema([
        Contact.Profile.self,
        Contact.Profile.PhoneNumber.self,
        Contact.Profile.EmailAddress.self,
        Contact.Profile.PostalAddress.self,
        Contact.Profile.URLAddress.self,
        Contact.Profile.Key.self,
    ])
    return try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
}

@discardableResult
@MainActor
private func insertRow(
    record: Data?, deletionToken: Data? = nil, scheme: EncryptionScheme = .v2_hybridPQ, in context: ModelContext
) -> Contact.Profile {
    let profile = Contact.Profile(
        identifier: UUID().uuidString, givenName: "", familyName: "", middleName: "",
        nickname: "", organizationName: "", departmentName: "", jobTitle: ""
    )
    profile.encryptionScheme = scheme.rawValue
    profile.prekeyRecordEncrypted = record
    profile.deletionToken = deletionToken
    context.insert(profile)
    return profile
}

private func sealedVersion2(_ record: PrekeyRecord) throws -> Data {
    try #require(try version2Plaintext(of: record).encrypt())
}

private func sealedVersion3(_ record: PrekeyRecord) throws -> Data {
    try #require(try PrekeyRecordCodec().encode(record).encrypt())
}

private func opened(_ field: Data?) throws -> PrekeyRecord {
    let sealed = try #require(field)
    let plaintext = try #require(sealed.decrypt())
    return try PrekeyRecordCodec().decode(plaintext)
}

@MainActor
@Suite("DatabaseMigration — prekey records at version 3's capacity", .serialized)
struct PrekeyRecordCapacityMigrationTests {

    /// A record of the kind a chatty contact leaves: keys of ours pending and retired, the contact's batches, a
    /// last-resort key, dates and legacy keys.
    private func richRecord() -> PrekeyRecord { fullRecord(halves: false) }

    @Test("A live row's record is rewritten at the new capacity with every key kept", .ambientTestKeyManager)
    func liveRowKeepsEverything() throws {
        let context = ModelContext(try makeContainer())
        let record = self.richRecord()
        let old = try sealedVersion2(record)
        let row = insertRow(record: old, in: context)
        let target = try sealedVersion3(.empty).count
        #expect(old.count != target, "precondition: the row is at the old size")

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        #expect(row.prekeyRecordEncrypted?.count == target)
        #expect(try opened(row.prekeyRecordEncrypted) == record, "nothing is lost, reordered or changed but the capacity")
    }

    @Test("A live row with the empty record is rewritten too", .ambientTestKeyManager)
    func liveEmptyRow() throws {
        let context = ModelContext(try makeContainer())
        let row = insertRow(record: try sealedVersion2(.empty), in: context)

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        #expect(row.prekeyRecordEncrypted?.count == (try sealedVersion3(.empty).count))
        #expect(try opened(row.prekeyRecordEncrypted) == .empty)
    }

    @Test("A soft-deleted row whose token decrypts gets the sealed empty record, and any keys it held are gone", .ambientTestKeyManager)
    func deletedRowEmptied() throws {
        let context = ModelContext(try makeContainer())
        let record = self.richRecord()
        let row = insertRow(record: try sealedVersion2(record), deletionToken: try Data([1]).encrypt(), in: context)

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        #expect(row.prekeyRecordEncrypted?.count == (try sealedVersion3(.empty).count))
        #expect(try opened(row.prekeyRecordEncrypted) == .empty)
    }

    @Test("A soft-deleted row whose token doesn't decrypt becomes random bytes at the new size, whatever it held", .ambientTestKeyManager)
    func deletedRowFiller() throws {
        let context = ModelContext(try makeContainer())
        let target = try sealedVersion3(.empty).count
        let oldSize = try sealedVersion2(.empty).count
        let filler = insertRow(record: Data.randomBytes(oldSize), deletionToken: Data.randomBytes(33), in: context)
        let readableRecord = insertRow(record: try sealedVersion2(self.richRecord()), deletionToken: Data.randomBytes(33), in: context)

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        for row in [filler, readableRecord] {
            let field = try #require(row.prekeyRecordEncrypted)
            #expect(field.count == target)
            #expect(field.decrypt() == nil, "as unreadable as the rest of its row")
        }
    }

    @Test("A live row that doesn't decrypt, or decrypts and doesn't decode, becomes the sealed empty record with legacy keys in use", .ambientTestKeyManager)
    func unreadableLiveRowsStartOver() throws {
        let context = ModelContext(try makeContainer())
        let target = try sealedVersion3(.empty).count
        let undecryptable = insertRow(record: Data.randomBytes(try sealedVersion2(.empty).count), in: context)
        let malformed = insertRow(record: try #require(try (Data([9]) + Data(count: 16 * 1_024 - 1)).encrypt()), in: context)
        var expected = PrekeyRecord.empty
        expected.legacyKeys = .inUse

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        for row in [undecryptable, malformed] {
            #expect(row.prekeyRecordEncrypted?.count == target)
            #expect(try opened(row.prekeyRecordEncrypted) == expected, "what `prekeyRecord(for:)` reads it as already")
        }
    }

    @Test("A row with no record, and a row on the v1 scheme, are skipped", .ambientTestKeyManager)
    func skippedRows() throws {
        let context = ModelContext(try makeContainer())
        let v1Field = try sealedVersion2(self.richRecord())
        let none = insertRow(record: nil, in: context)
        let v1 = insertRow(record: v1Field, scheme: .v1_identityDerived, in: context)

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        #expect(none.prekeyRecordEncrypted == nil, "`migratePrekeyRecords` writes it")
        #expect(v1.prekeyRecordEncrypted == v1Field, "`migrateToV2` converts it first")
    }

    /// The whole population at once, in every state the pass converts: one size afterwards, and a second launch
    /// leaves every byte alone.
    @Test("Every row ends at one size, whatever it started with, and a second launch rewrites nothing", .ambientTestKeyManager)
    func everyRowUniformAndIdempotent() throws {
        let container = try makeContainer()
        let context = ModelContext(container)
        insertRow(record: try sealedVersion2(self.richRecord()), in: context)
        insertRow(record: try sealedVersion2(.empty), in: context)
        insertRow(record: try sealedVersion3(.empty), in: context)
        insertRow(record: try sealedVersion3(fullRecord(halves: true)), in: context)
        insertRow(record: try sealedVersion2(self.richRecord()), deletionToken: try Data([1]).encrypt(), in: context)
        insertRow(record: Data.randomBytes(try sealedVersion2(.empty).count), deletionToken: Data.randomBytes(33), in: context)
        insertRow(record: Data.randomBytes(try sealedVersion2(.empty).count), in: context)
        try context.save()

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        let rows = try ModelContext(container).fetch(FetchDescriptor<Contact.Profile>())
        #expect(rows.count == 7)
        #expect(Set(rows.map { $0.prekeyRecordEncrypted?.count }) == [try sealedVersion3(.empty).count],
                "live, soft-deleted readable, soft-deleted filler and stranded live: one count")

        let before = Dictionary(uniqueKeysWithValues: rows.map { ($0.identifier, $0.prekeyRecordEncrypted) })
        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)
        let after = try ModelContext(container).fetch(FetchDescriptor<Contact.Profile>())
        #expect(after.allSatisfy { before[$0.identifier] == $0.prekeyRecordEncrypted },
                "a rewrite would reseal with a fresh nonce, so any change shows in the bytes")
    }

    @Test("A row already at the new size is byte-identical afterwards", .ambientTestKeyManager)
    func currentRowUntouched() throws {
        let context = ModelContext(try makeContainer())
        let field = try sealedVersion3(fullRecord(halves: true))
        let row = insertRow(record: field, in: context)

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        #expect(row.prekeyRecordEncrypted == field)
    }

    /// A pass that stopped partway, which it can at a save: rows of both sizes. The next launch finishes the rest and
    /// leaves what the first run wrote.
    @Test("A pass that stopped midway is finished by the next one", .ambientTestKeyManager)
    func interruptedPassFinishes() throws {
        let container = try makeContainer()
        let context = ModelContext(container)
        let records = (0..<6).map { _ in self.richRecord() }
        var done: [Data] = []
        for (index, record) in records.enumerated() {
            let field = index < 3 ? try sealedVersion3(record) : try sealedVersion2(record)
            if index < 3 { done.append(field) }
            insertRow(record: field, in: context)
        }
        try context.save()
        let sizes = Set(try ModelContext(container).fetch(FetchDescriptor<Contact.Profile>()).map { $0.prekeyRecordEncrypted?.count })
        #expect(sizes.count == 2, "precondition: the state a crash leaves")

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        let rows = try ModelContext(container).fetch(FetchDescriptor<Contact.Profile>())
        #expect(Set(rows.map { $0.prekeyRecordEncrypted?.count }) == [try sealedVersion3(.empty).count])
        #expect(done.allSatisfy { field in rows.contains { $0.prekeyRecordEncrypted == field } }, "the rows already done aren't rewritten")
        let kept = try rows.map { try opened($0.prekeyRecordEncrypted) }
        #expect(records.allSatisfy { kept.contains($0) }, "every key of every row is still there")
    }

    @Test("More rows than one batch are all rewritten", .ambientTestKeyManager)
    func manyRows() throws {
        let container = try makeContainer()
        let context = ModelContext(container)
        let record = self.richRecord()
        for _ in 0..<130 { insertRow(record: try sealedVersion2(record), in: context) }
        try context.save()

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        let rows = try ModelContext(container).fetch(FetchDescriptor<Contact.Profile>())
        #expect(rows.count == 130)
        #expect(Set(rows.map { $0.prekeyRecordEncrypted?.count }) == [try sealedVersion3(.empty).count])
    }

    @Test("The local key is derived once for the whole pass, so a key that goes away midway can't make later rows look unreadable", .ambientTestKeyManager)
    func keyDerivedOnce() throws {
        let keys = try #require(Manager.Ambient.keyManager as? TestKeyManager)
        let context = ModelContext(try makeContainer())
        let record = self.richRecord()
        var rows: [Contact.Profile] = []
        for _ in 0..<20 { rows.append(insertRow(record: try sealedVersion2(record), in: context)) }
        let before = keys.legacyKeyCalls

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)

        #expect(keys.legacyKeyCalls - before == 1, "one derivation, whatever the number of rows")
        #expect(try rows.allSatisfy { try opened($0.prekeyRecordEncrypted) == record }, "none was taken for unreadable")
    }

    @Test("With no local key the pass throws before touching a row", .ambientTestKeyManager)
    func noKeyNoChange() throws {
        let keys = try #require(Manager.Ambient.keyManager as? TestKeyManager)
        let context = ModelContext(try makeContainer())
        let old = try sealedVersion2(self.richRecord())
        let row = insertRow(record: old, in: context)
        keys.simulatesLocalKeyUnavailable = true
        defer { keys.simulatesLocalKeyUnavailable = false }

        #expect(throws: DatabaseMigration.MigrationError.self) {
            try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: context)
        }
        #expect(row.prekeyRecordEncrypted == old)
    }

    @Test("`migratePrekeyRecords` writes the rows it creates at the new size, so the two passes meet", .ambientTestKeyManager)
    func carryOverWritesNewSize() throws {
        let context = ModelContext(try makeContainer())
        let row = insertRow(record: nil, in: context)

        try DatabaseMigration.migratePrekeyRecords(modelContext: context)

        #expect(row.prekeyRecordEncrypted?.count == (try sealedVersion3(.empty).count))
        #expect(try opened(row.prekeyRecordEncrypted) == .empty)
    }
}

// MARK: - Contact creation and deletion

@MainActor
@Suite("Prekey record — a contact created or deleted writes the new size", .serialized)
struct PrekeyRecordCreationDeletionSizeTests {

    private func makeContactManager() throws -> ContactManager {
        let schema = Schema([
            Group.self,
            Contact.Profile.self,
            Contact.Profile.PhoneNumber.self,
            Contact.Profile.EmailAddress.self,
            Contact.Profile.PostalAddress.self,
            Contact.Profile.URLAddress.self,
            Contact.Profile.Key.self,
        ])
        let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
        return ContactManager(modelContainer: container, security: Manager.Security(modelContainer: container, keyManager: TestKeyManager()))
    }

    @Test("Created at depth 0 and at a duress depth, deleted, and holding a full record: every row is one size", .ambientTestKeyManager)
    func everyRowOneSize() throws {
        let cm = try self.makeContactManager()
        let target = try sealedVersion3(.empty).count
        let ids = (0..<3).map { _ in UUID().uuidString }
        try cm.save(contact: Contact.Draft(identifier: ids[0], givenName: "A", familyName: "B"))
        try cm.save(contact: Contact.Draft(identifier: ids[1], givenName: "C", familyName: "D"), currentDepth: 1)
        try cm.save(contact: Contact.Draft(identifier: ids[2], givenName: "E", familyName: "F"), currentDepth: 2)

        let rows = try cm.modelContext.fetch(FetchDescriptor<Contact.Profile>())
        #expect(rows.count == 3)
        #expect(Set(rows.map { $0.prekeyRecordEncrypted?.count }) == [target], "created at every depth")

        try cm.store(fullRecord(halves: true), for: rows[0])
        let doomed = try #require(rows.last)
        try cm.deleteContact(identifier: doomed.identifier)

        #expect(Set(rows.map { $0.prekeyRecordEncrypted?.count }) == [target], "holding a full record, and soft-deleted")
        #expect(doomed.deletionToken != nil)
        #expect(try opened(doomed.prekeyRecordEncrypted) == .empty, "a deletion drops what the record held")
    }
}

// MARK: - A message sealed before the pass

private func secureEnclaveAvailable() -> Bool {
    (try? Manager.Key().createHybridLocalEncryptionKey()) != nil
}

@MainActor
@Suite("Prekey record migration — a message sealed to an old key", .serialized)
struct PrekeyRecordMigrationOpenTests {

    /// The sender's store entry on this phone, and a way to seal bundles from them to us.
    @MainActor private struct Fixture {
        let cm: ContactManager
        let senderKM = TestKeyManager()
        let senderID = "pqrecord.\(UUID().uuidString)"
        let selfPub: Data

        init() throws {
            let schema = Schema([
                Group.self, Contact.Profile.self, Contact.Profile.PhoneNumber.self, Contact.Profile.EmailAddress.self,
                Contact.Profile.PostalAddress.self, Contact.Profile.URLAddress.self, Contact.Profile.Key.self,
            ])
            let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
            self.cm = ContactManager(modelContainer: container, security: Manager.Security(modelContainer: container, keyManager: TestKeyManager()))
            self.selfPub = try Manager.Key().retrieveIdentity()

            let realCrypto = Manager.Crypto()
            let profile = Contact.Profile(
                identifier: self.senderID, givenName: "", familyName: "", middleName: "",
                nickname: "", organizationName: "", departmentName: "", jobTitle: ""
            )
            profile.contactPublicKeys = [Contact.Profile.Key(
                material: try #require(try realCrypto.encrypt(data: try self.senderKM.retrieveIdentity())),
                owner: Data(), date: Data(), quantumKeyMaterialEncrypted: nil
            )]
            profile.maxBundleVersion = try realCrypto.encrypt(data: Data([try #require(OccultaBundle.Version.groupCapable.wireByte)]))
            try self.cm.insertProfile(profile)
        }

        var sender: Contact.Profile { get throws { try #require(try self.cm.fetchContact(by: self.senderID)) } }

        func groupBundle(prekey: Prekey? = nil) throws -> OccultaBundle {
            try Manager.Crypto(keyManager: self.senderKM).seal(
                message: Data("hi".utf8), groupID: UUID(),
                recipients: [GroupRecipient(publicKey: self.selfPub, quantumMaterial: nil, contactPrekey: prekey, pendingBatch: nil)]
            )
        }

        func cleanUp() { Manager.PrekeySecretsManager().deleteAllKeys(for: self.senderID) }
    }

    /// The upgrade, end to end: a phone that held the contact's record at version 2 sealed us a message, the pass ran at
    /// the next launch, and the message opens, consuming the key it was sealed to.
    @Test("A message sealed to a key held in a version 2 record opens after the pass", .enabled(if: secureEnclaveAvailable()))
    func opensAfterPass() throws {
        let f = try Fixture()
        defer { f.cleanUp() }

        // A long-term message from the sender makes us generate our first batch, as it does in use.
        _ = try f.cm.openGroup(bundle: try f.groupBundle(), ownerID: f.senderID)
        let sender = try f.sender
        let record = try f.cm.prekeyRecord(for: sender)
        let wire = try #require(PrekeyBookkeeper().pendingBatch(
            in: record, publicKeyOfBlob: Manager.PrekeySecretsManager.publicKey(ofBlob:), publicKeyOfKEM: { _ in nil }
        )?.prekeys.first)
        let prekey = Prekey(id: wire.id, contactID: f.senderID, publicKey: wire.publicKey)

        // Put the row back as the previous release left it: the same record, at version 2's size.
        sender.encryptionScheme = EncryptionScheme.v2_hybridPQ.rawValue
        sender.prekeyRecordEncrypted = try sealedVersion2(record)
        try f.cm.modelContext.save()
        let target = try sealedVersion3(.empty).count
        #expect(try #require(sender.prekeyRecordEncrypted).count != target)
        let bundle = try f.groupBundle(prekey: prekey)

        try DatabaseMigration.migratePrekeyRecordCapacity(modelContext: f.cm.modelContext)
        #expect(try f.sender.prekeyRecordEncrypted?.count == target)
        #expect(try f.cm.prekeyRecord(for: try f.sender) == record, "the pass changed nothing but the size")

        let opened = try f.cm.openGroup(bundle: bundle, ownerID: f.senderID)

        #expect(opened.sealed.message == Data("hi".utf8))
        let after = try f.cm.prekeyRecord(for: try f.sender)
        #expect(!after.ownBatches.flatMap(\.keys).contains { $0.id == uuidBytes(UUID(uuidString: wire.id)!) }, "the key was consumed")
        #expect(try f.sender.prekeyRecordEncrypted?.count == target, "and the row is still the one size")
    }
}
