//
//  PQIndicatorTests.swift
//  OccultaTests
//
//  Stage 6 of `Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §14: the compose indicator's Quantum-Resistant mark (§7.5). Its
//  words are the owner's; the choice it reports is the send's own, so these tests send and compare. Software keys throughout,
//  so they run anywhere that has ML-KEM (iOS 26): the half is a real ML-KEM key, the prekey's P-256 half only a point.
//

import Testing
import CryptoKit
import Foundation
import SwiftData
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

// MARK: - The words (§7.5's table, exactly)

@Suite("PQ forward secrecy — the indicator's words (§7.5)")
struct PQIndicatorWordsTests {

    @Test("Green, one-time key with a half: the label and the sentence, exactly")
    func green() {
        #expect(SecrecyIndicator.label(.forwardSecret, quantumResistant: true) == "Single View · Forward Secret · Quantum-Resistant")
        #expect(SecrecyIndicator.description(.forwardSecret, name: "Ada", quantumResistant: true)
                == "Once Ada opens it, Ada's phone can no longer open saved copies. That holds even against a future quantum computer.")
    }

    @Test("Blue, last-resort key with a half: the label and the sentence, exactly")
    func blue() {
        #expect(SecrecyIndicator.label(.temporaryKey, quantumResistant: true) == "Multiple Views · Temporary Key · Quantum-Resistant")
        #expect(SecrecyIndicator.description(.temporaryKey, name: "Ada", quantumResistant: true)
                == "This message can be opened by anyone who gets into Ada's device for 30 days or more, until the temporary key expires. Wait for Ada's reply before sending anything sensitive. After that, saved copies stay closed even to a future quantum computer.")
    }

    @Test("Without the mark the wording is what it was, word for word")
    func unmarked() {
        #expect(SecrecyIndicator.label(.forwardSecret) == "Single View · Forward Secret")
        #expect(SecrecyIndicator.label(.temporaryKey) == "Multiple Views · Temporary Key")
        #expect(SecrecyIndicator.label(.longTerm) == "Multiple Views · Long-Term Key")
        #expect(SecrecyIndicator.description(.forwardSecret, name: "Ada") == "Once Ada opens it, Ada's phone can no longer open saved copies.")
        #expect(SecrecyIndicator.description(.temporaryKey, name: "Ada")
                == "This message can be opened by anyone who gets into Ada's device for 30 days or more, until the temporary key expires. Wait for Ada's reply before sending anything sensitive.")
        #expect(SecrecyIndicator.description(.longTerm, name: "Ada")
                == "This message can be opened by anyone who gets into either device, yours or Ada's, with no time limit. Hold back anything sensitive.")
    }

    @Test("Amber is never marked, whatever it is asked")
    func amberNeverMarked() {
        #expect(SecrecyIndicator.label(.longTerm, quantumResistant: true) == SecrecyIndicator.label(.longTerm))
        #expect(SecrecyIndicator.description(.longTerm, name: "Ada", quantumResistant: true) == SecrecyIndicator.description(.longTerm, name: "Ada"))
    }

    @Test("The mark is the third label segment and one added sentence, so the existing text is a prefix of the marked one")
    func addsOnly() {
        for state in [NextSendSecrecy.forwardSecret, .temporaryKey] {
            #expect(SecrecyIndicator.label(state, quantumResistant: true).hasPrefix(SecrecyIndicator.label(state)))
            #expect(SecrecyIndicator.label(state, quantumResistant: true).hasSuffix(" · Quantum-Resistant"))
            #expect(SecrecyIndicator.description(state, name: "Ada", quantumResistant: true).hasPrefix(SecrecyIndicator.description(state, name: "Ada")))
        }
    }

    @Test("A contact with no given name is 'the recipient' in the marked text too")
    func noName() {
        #expect(SecrecyIndicator.description(.forwardSecret, name: "", quantumResistant: true).contains("the recipient's phone"))
        #expect(SecrecyIndicator.description(.temporaryKey, name: "", quantumResistant: true).contains("the recipient's reply"))
    }
}

// MARK: - The choice: the indicator and the send

/// A contact with a record of prekeys, and what a send does with it.
@MainActor
private struct Rig {
    let container: ModelContainer
    let security: Manager.Security
    let cm: ContactManager
    let id = "peer.\(UUID().uuidString)"

    init() throws {
        let schema = Schema([
            AppLayerConfig.self, Group.self, Contact.Profile.self, Contact.Profile.PhoneNumber.self, Contact.Profile.EmailAddress.self,
            Contact.Profile.PostalAddress.self, Contact.Profile.URLAddress.self, Contact.Profile.Key.self, VaultEntry.self,
        ])
        self.container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
        self.security = Manager.Security(modelContainer: self.container, keyManager: TestKeyManager())
        self.cm = ContactManager(modelContainer: self.container, security: self.security)
    }

    /// A real ML-KEM encapsulation key, so a send that seals to it succeeds.
    @available(iOS 26, *)
    static func half() throws -> Data { try MLKEM1024.PrivateKey().publicKey.rawRepresentation }

    func key(half: Data?) -> PrekeyRecord.InboundKey {
        PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: half)
    }

    func add(record: PrekeyRecord, exchangeSecrets: Bool, tier: OccultaBundle.Version? = .groupCapable) throws {
        let crypto = Manager.Crypto()
        let profile = Contact.Profile(
            identifier: self.id, givenName: "", familyName: "", middleName: "",
            nickname: "", organizationName: "", departmentName: "", jobTitle: ""
        )
        let secrets = QuantumKeyMaterial(
            encapsulatedSecret: randomBytes(32), decapsulatedSecret: randomBytes(32), ourCiphertext: Data(), peerCiphertext: Data()
        )
        profile.contactPublicKeys = [Contact.Profile.Key(
            material: try crypto.encrypt(data: try TestKeyManager().retrieveIdentity()), owner: Data(), date: Data(),
            quantumKeyMaterialEncrypted: exchangeSecrets ? try crypto.encrypt(data: try JSONEncoder().encode(secrets)) : nil
        )]
        if let tier, let byte = tier.wireByte { profile.maxBundleVersion = try crypto.encrypt(data: Data([byte])) }
        profile.visibleThroughDepth = try DepthCodec.encode(Int.max).encrypt()
        profile.originDepth = try DepthCodec.encode(0).encrypt()
        profile.encryptionScheme = EncryptionScheme.v2_hybridPQ.rawValue
        try self.cm.store(record, for: profile)
        try self.cm.insertProfile(profile)
    }

    var record: PrekeyRecord {
        get throws { try self.cm.prekeyRecord(for: try #require(try self.cm.fetchContact(by: self.id))) }
    }

    /// What the next send did, read off the bundle and the record it changed.
    struct Sent: Equatable {
        let secrecy: NextSendSecrecy
        let usedHalf: Bool
        let mode: OccultaBundle.Mode
    }

    func send() throws -> Sent {
        let before = try self.record
        let encoded = try self.cm.encryptBundle(basket: Basket(files: []), for: self.id)
        let bundle = try OccultaBundle.decoded(from: encoded)
        let mode = try #require(bundle.group?.recipients.first?.secrecyContext.mode ?? bundle.secrecy.mode)
        let after = try self.record

        let keysBefore = before.inboundBatches.flatMap(\.keys), keysAfter = Set(after.inboundBatches.flatMap(\.keys).map(\.id))
        let removed = keysBefore.first { !keysAfter.contains($0.id) }
        switch mode {
        case .longTermFallback, .longTermNoPQ:
            return Sent(secrecy: .longTerm, usedHalf: false, mode: mode)
        default:
            if let removed { return Sent(secrecy: .forwardSecret, usedHalf: removed.kemPublicKey != nil, mode: mode) }
            return Sent(secrecy: .temporaryKey, usedHalf: before.inboundLastResort?.kemPublicKey != nil, mode: mode)
        }
    }

    var indicator: NextSend { self.cm.nextSend(for: self.id) }
}

@MainActor
@Suite("PQ forward secrecy — the indicator agrees with the send (§7.5)", .serialized)
struct PQIndicatorAgreementTests {

    /// Predicts, sends, and checks the two agree: the key path, and that the mark shows exactly when the send sealed to a half.
    @available(iOS 26, *)
    private func check(
        oneTime: [Data?] = [], lastResort: Data?? = .none, exchangeSecrets: Bool, tier: OccultaBundle.Version? = .groupCapable,
        expect: NextSend, sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        let rig = try Rig()
        var record = PrekeyRecord.empty
        if !oneTime.isEmpty {
            record.inboundBatches = [PrekeyRecord.InboundBatch(id: nil, keys: oneTime.map { rig.key(half: $0) })]
        }
        if let lastResort { record.inboundLastResort = rig.key(half: lastResort) }
        try rig.add(record: record, exchangeSecrets: exchangeSecrets, tier: tier)

        let predicted = rig.indicator
        let sent = try rig.send()
        #expect(predicted == expect, "the indicator", sourceLocation: sourceLocation)
        #expect(predicted.secrecy == sent.secrecy, "the key path the send used: \(sent)", sourceLocation: sourceLocation)
        #expect(predicted.quantumResistant == sent.usedHalf, "marked exactly when the send sealed to a half: \(sent)", sourceLocation: sourceLocation)
        if sent.usedHalf {
            #expect(sent.mode == .forwardSecret, "a §3.1 slot is a hybrid forward-secret one", sourceLocation: sourceLocation)
        }
    }

    @Test("Each thing the indicator reads is in `nextSendInputs`, so a screen that watches it refreshes when one changes", .ambientTestKeyManager)
    func inputsCoverEveryRead() throws {
        let rig = try Rig()
        try rig.add(record: .empty, exchangeSecrets: false)
        let profile = try #require(try rig.cm.fetchContact(by: rig.id))
        let crypto = Manager.Crypto()

        let changes: [(String, () throws -> Void)] = [
            ("the prekey record",       { profile.prekeyRecordEncrypted = try crypto.encrypt(data: Data([1])) }),
            ("the contact's tier",      { profile.maxBundleVersion = try crypto.encrypt(data: Data([2])) }),
            ("the card state",          { profile.introductionCardEncrypted = try crypto.encrypt(data: Data([3])) }),
            ("the exchange secrets",    { profile.currentKey?.quantumKeyMaterialEncrypted = try crypto.encrypt(data: Data([4])) }),
        ]
        for (name, change) in changes {
            let before = profile.nextSendInputs
            try change()
            #expect(profile.nextSendInputs != before, "\(name)")
        }
    }

    @available(iOS 26, *)
    @Test("Green with a half and the pairing's secrets: marked; the send seals to the half", .ambientTestKeyManager)
    func greenWithHalf() throws {
        try self.check(oneTime: [try Rig.half(), try Rig.half()], exchangeSecrets: true,
                       expect: NextSend(secrecy: .forwardSecret, quantumResistant: true))
    }

    @available(iOS 26, *)
    @Test("Green without a half: no mark, as before", .ambientTestKeyManager)
    func greenWithoutHalf() throws {
        try self.check(oneTime: [nil, nil], exchangeSecrets: true, expect: NextSend(secrecy: .forwardSecret, quantumResistant: false))
        try self.check(oneTime: [nil], exchangeSecrets: false, expect: NextSend(secrecy: .forwardSecret, quantumResistant: false))
    }

    @available(iOS 26, *)
    @Test("Halves held but no exchange secrets: the send skips them, so no mark, and the path falls to long-term", .ambientTestKeyManager)
    func halvesWithoutSecrets() throws {
        try self.check(oneTime: [try Rig.half(), try Rig.half()], exchangeSecrets: false,
                       expect: NextSend(secrecy: .longTerm, quantumResistant: false))
        try self.check(oneTime: [try Rig.half()], lastResort: .some(try Rig.half()), exchangeSecrets: false,
                       expect: NextSend(secrecy: .longTerm, quantumResistant: false))
    }

    @available(iOS 26, *)
    @Test("A key without a half comes first and is the one the send takes: no mark, even with halves behind it and no secrets",
          .ambientTestKeyManager)
    func olderKeyFirst() throws {
        try self.check(oneTime: [nil, try Rig.half()], exchangeSecrets: false, expect: NextSend(secrecy: .forwardSecret, quantumResistant: false))
    }

    @available(iOS 26, *)
    @Test("A half ahead of a key without one is the one the send takes, so marked", .ambientTestKeyManager)
    func halfFirst() throws {
        try self.check(oneTime: [try Rig.half(), nil], exchangeSecrets: true, expect: NextSend(secrecy: .forwardSecret, quantumResistant: true))
    }

    @available(iOS 26, *)
    @Test("Blue: a last-resort key with a half and the secrets is marked; without the secrets it is skipped", .ambientTestKeyManager)
    func blue() throws {
        try self.check(lastResort: .some(try Rig.half()), exchangeSecrets: true, expect: NextSend(secrecy: .temporaryKey, quantumResistant: true))
        try self.check(lastResort: .some(try Rig.half()), exchangeSecrets: false, expect: NextSend(secrecy: .longTerm, quantumResistant: false))
        try self.check(lastResort: .some(nil), exchangeSecrets: true, expect: NextSend(secrecy: .temporaryKey, quantumResistant: false))
    }

    @available(iOS 26, *)
    @Test("Amber: no keys at all is long-term and never marked", .ambientTestKeyManager)
    func amber() throws {
        try self.check(exchangeSecrets: true, expect: NextSend(secrecy: .longTerm, quantumResistant: false))
        try self.check(exchangeSecrets: false, expect: NextSend(secrecy: .longTerm, quantumResistant: false))
    }

    @available(iOS 26, *)
    @Test("A contact below the group tier: its halves are skipped (the single-recipient form can't carry the ciphertext), and not marked",
          .ambientTestKeyManager)
    func belowGroupTier() throws {
        try self.check(oneTime: [try Rig.half()], exchangeSecrets: true, tier: nil, expect: NextSend(secrecy: .longTerm, quantumResistant: false))
        try self.check(oneTime: [nil], exchangeSecrets: true, tier: nil, expect: NextSend(secrecy: .forwardSecret, quantumResistant: false))
    }

    @available(iOS 26, *)
    @Test("The indicator changes nothing: asking leaves the record as it was, and asking twice gives one answer", .ambientTestKeyManager)
    func askingChangesNothing() throws {
        let rig = try Rig()
        var record = PrekeyRecord.empty
        record.inboundBatches = [PrekeyRecord.InboundBatch(id: nil, keys: [rig.key(half: try Rig.half()), rig.key(half: nil)])]
        try rig.add(record: record, exchangeSecrets: true)
        let before = try rig.record

        let first = rig.indicator, second = rig.indicator
        #expect(first == second)
        #expect(try rig.record == before, "the indicator takes a key out of a copy, never the record")
        #expect(rig.cm.nextSendSecrecy(for: rig.id) == first.secrecy)
    }

    // MARK: Depth

    /// The mark depends on the contact's keys and this phone's ML-KEM, never on the depth.
    @available(iOS 26, *)
    @Test("The same contact state gives the same answer at depth 0 and at a duress depth", .ambientTestKeyManager)
    func sameAtEveryDepth() throws {
        let rig = try Rig()
        try rig.security.configurePIN("111111")
        var record = PrekeyRecord.empty
        record.inboundBatches = [PrekeyRecord.InboundBatch(id: nil, keys: [rig.key(half: try Rig.half())])]
        record.inboundLastResort = rig.key(half: try Rig.half())
        try rig.add(record: record, exchangeSecrets: true)

        func answers() -> [NextSend] { [rig.indicator, rig.indicator] }
        let atZero = answers()
        #expect(rig.security.currentDepth == 0)

        try rig.security.activateSecureMode(confirmingEntryPIN: "111111", duressPIN: "999999")
        rig.security.applyVerifyState(for: try rig.security.verify("999999"))
        #expect(rig.security.currentDepth == 1, "precondition: a duress depth")
        let atOne = answers()

        #expect(atZero == atOne && atZero.allSatisfy { $0 == NextSend(secrecy: .forwardSecret, quantumResistant: true) })
    }
}
