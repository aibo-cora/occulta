//
//  CapacityPassMixedUpgradeTests.swift
//  OccultaTests
//
//  Audit lead N3 (SecurityAudit2026-12-06): the record-capacity pass seals an empty record over any live prekey record it
//  can't open, on the premise that launch passes run only over a store wholly under the process's key. The Bug 171
//  Stage 6 upgrade can leave rows under the hybrid key while the process is on the classical one without blocking the
//  launch: one launch moves every batch and is stopped before the epoch, and the next reuses its pending record, aborts
//  before moving anything of its own, and `upgradeIsStranded` counts only that launch's progress.
//
//  The invariant tested is the one the user cares about, whatever the fix: once the device can finish the upgrade, the
//  contact's prekey record is the one it had, with our keys in it.
//

import Testing
import Foundation
import SwiftData
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

/// A record as the release before the PQ halves wrote it: version 2, 16 KiB.
private func version2Plaintext(of record: PrekeyRecord) throws -> Data {
    let encoder = PropertyListEncoder()
    encoder.outputFormat = .binary
    let payload = try encoder.encode(record)
    var plaintext = Data([PrekeyRecordCodec.version2Format])
    withUnsafeBytes(of: UInt32(payload.count).bigEndian) { plaintext.append(contentsOf: $0) }
    plaintext.append(payload)
    try #require(plaintext.count <= PrekeyRecordCodec.version2Capacity)
    return plaintext + Data(count: PrekeyRecordCodec.version2Capacity - plaintext.count)
}

/// Our delivered batch for the contact (whose keys messages may already be sealed to) and the contact's batch for us.
private func recordWithKeys() -> PrekeyRecord {
    var record = PrekeyRecord.empty
    record.ownBatches = [PrekeyRecord.OwnBatch(
        id: nil, createdAt: Date(timeIntervalSince1970: 1_800_000_000), retiredAt: nil, isPending: false,
        keys: (0..<3).map { _ in PrekeyRecord.OwnKey(id: randomBytes(16), blob: randomBytes(143), publicKey: nil) },
        lastResort: PrekeyRecord.OwnKey(id: randomBytes(16), blob: randomBytes(143), publicKey: nil)
    )]
    record.inboundBatches = [PrekeyRecord.InboundBatch(
        id: randomBytes(16), keys: [PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint())]
    )]
    record.legacyKeys = PrekeyRecord.LegacyKeys.none
    return record
}

@Suite("Audit lead N3 — the capacity pass and a hybrid upgrade stopped then aborted", .ambientFrozenTestKeyManager)
@MainActor
struct CapacityPassMixedUpgradeTests {

    @Test("A contact's version 2 prekey record survives an upgrade that was stopped after its batches and then aborted at the next launch")
    func recordSurvives() throws {
        // A classical device on the release before: every value under the classical key, and a contact whose prekey
        // record is still at version 2's size.
        let (keys, store) = try prepare(.classical)
        try #require(resealReport(LaunchSequence.run(context: store.newContext(), keyManager: keys, batchSize: 7))?.outcome == .completed)

        let original = recordWithKeys()
        let id: PersistentIdentifier = try {
            let context = store.newContext()
            let profile = Contact.Profile(
                identifier: UUID().uuidString, givenName: "", familyName: "", middleName: "", nickname: "",
                organizationName: "", departmentName: "", jobTitle: "",
                encryptionScheme: EncryptionScheme.v2_hybridPQ.rawValue
            )
            profile.prekeyRecordEncrypted = Sealing.seal(
                try version2Plaintext(of: original), key: Frozen.newKey(.local, form: .classical), aad: Sealing.fixedAAD
            )
            context.insert(profile)
            try context.save()
            return profile.persistentModelID
        }()
        try #require(store.prekeyRecord(of: id, openedWith: Frozen.newKey(.local, form: .classical)) == original, "precondition")

        // The device reaches iOS 26. The first launch moves every batch to the hybrid key and is stopped before the epoch:
        // blocked, as it should be.
        keys.simulatesNoPostQuantum = false
        keys.hybridRecordToMake = Frozen.recordU
        let stopped = KeyReseal.$faults.withValue(KeyReseal.Faults(interruptAt: .afterLastBatchBeforeEpoch)) {
            LaunchSequence.run(context: store.newContext(), keyManager: keys, batchSize: 7)
        }
        try #require(stopped.blocked, "precondition: the first launch is blocked")
        try #require(store.prekeyRecord(of: id, openedWith: Frozen.newKey(.local, form: .hybrid)) == original,
                     "precondition: the first launch moved the row to the hybrid key")

        // The next launch reuses the pending record and aborts before moving anything: here the vault epoch doesn't open,
        // standing in for any transient abort after `upgradeState` (a key that won't derive, a locked Keychain).
        keys.hybridRecordToMake = nil
        let config = try #require(try store.newContext().fetch(FetchDescriptor<AppLayerConfig>()).first)
        let vaultEpoch = try #require(config.vaultKeyEpoch, "precondition: the fixture has a vault epoch")
        func setVaultEpoch(_ value: Data) throws {
            let context = store.newContext()
            try #require(try context.fetch(FetchDescriptor<AppLayerConfig>()).first).vaultKeyEpoch = value
            try context.save()
        }
        try setVaultEpoch(Sealing.random(vaultEpoch.count))
        let aborted = LaunchSequence.run(context: store.newContext(), keyManager: keys, batchSize: 7)
        guard case .success(let upgrade)? = aborted.upgrade, case .aborted = upgrade.outcome else {
            Issue.record("precondition: the second launch's upgrade aborts, got \(String(describing: aborted.upgrade))"); return
        }

        // The device recovers, and the next launch finishes the upgrade.
        try setVaultEpoch(vaultEpoch)
        let finished = LaunchSequence.run(context: store.newContext(), keyManager: keys, batchSize: 7)
        #expect(!finished.blocked)

        let after = store.prekeyRecord(of: id, openedWith: Frozen.newKey(.local, form: .hybrid))
        #expect(after?.ownBatches == original.ownBatches, "our keys for the contact are gone: \(String(describing: after))")
        #expect(after?.inboundBatches == original.inboundBatches, "the contact's keys for us are gone")
    }
}
