//
//  PQSendPathTests.swift
//  OccultaTests
//
//  Stage 5 of `Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §14: the send path seals a key with an ML-KEM half with §3.1
//  and never the old way, every slot carries `kemCiphertext`, and our batches carry halves by §7.1. The suites that make
//  batches or run conversations use a real Enclave; the sealing ones use software keys and run anywhere.
//

import Testing
import CryptoKit
import Foundation
import SwiftData
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

// MARK: - Helpers

private func recordID() -> Data { withUnsafeBytes(of: UUID().uuid) { Data($0) } }

private func makeSecrets() -> QuantumKeyMaterial {
    QuantumKeyMaterial(encapsulatedSecret: randomBytes(32), decapsulatedSecret: randomBytes(32), ourCiphertext: Data(), peerCiphertext: Data())
}

/// Our prekeys as the receive path asks for them, held as software keys, recording what it was asked to consume.
private final class ReceiverKeys: PrekeyPrivateKeys {
    let oneTimeKey = P256.KeyAgreement.PrivateKey()
    let lastResortKey = P256.KeyAgreement.PrivateKey()
    let oneTimeID = recordID()
    let lastResortID = recordID()
    var oneTimeHalf: PrekeyKEMSeed?
    var lastResortHalf: PrekeyKEMSeed?
    private(set) var consumed: [String] = []

    var oneTimeIDString: String { PrekeyBookkeeper.uuidString(self.oneTimeID) }
    var lastResortIDString: String { PrekeyBookkeeper.uuidString(self.lastResortID) }

    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey? {
        prekeyID == self.oneTimeIDString && !self.consumed.contains(prekeyID) ? .enclave(self.oneTimeKey, kem: self.oneTimeHalf) : nil
    }

    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)? {
        OccultaBundle.SecrecyContext.lastResortPrekeyID(keyID: self.lastResortIDString, ephemeralPublicKey: ephemeralPublicKey) == prekeyID
            ? (self.lastResortIDString, .enclave(self.lastResortKey, kem: self.lastResortHalf)) : nil
    }

    func consume(prekeyID: String, contactID: String) { self.consumed.append(prekeyID) }
}

/// A sender and receiver, the keys of the receiver, and bundles sealed to them by this build's sender.
@available(iOS 26, *)
@MainActor
private struct World {
    let senderKM = TestKeyManager()
    let receiverKM = TestKeyManager()
    let keys = ReceiverKeys()
    let secrets = makeSecrets()
    let half: Manager.PrekeySecretsManager.KEMHalf
    let lastResortHalf: Manager.PrekeySecretsManager.KEMHalf

    init() throws {
        self.half = try Manager.PrekeySecretsManager.makeKEMHalf(for: self.keys.oneTimeKey, prekeyID: self.keys.oneTimeID)
        self.lastResortHalf = try Manager.PrekeySecretsManager.makeKEMHalf(for: self.keys.lastResortKey, prekeyID: self.keys.lastResortID)
        self.keys.oneTimeHalf = PrekeyKEMSeed(sealedSeed: self.half.sealedSeed, prekeyID: self.keys.oneTimeID)
        self.keys.lastResortHalf = PrekeyKEMSeed(sealedSeed: self.lastResortHalf.sealedSeed, prekeyID: self.keys.lastResortID)
    }

    var senderPublicKey: Data { get throws { try self.senderKM.retrieveIdentity() } }

    /// The prekey as the sender holds it from a batch, with its half or without.
    func oneTime(withHalf: Bool) -> Prekey {
        Prekey(id: self.keys.oneTimeIDString, contactID: "receiver", publicKey: self.keys.oneTimeKey.publicKey.x963Representation,
               kemPublicKey: withHalf ? self.half.publicKey : nil)
    }

    func lastResort(withHalf: Bool) -> Prekey {
        Prekey(id: self.keys.lastResortIDString, contactID: "receiver", publicKey: self.keys.lastResortKey.publicKey.x963Representation,
               kemPublicKey: withHalf ? self.lastResortHalf.publicKey : nil)
    }

    func seal(
        to prekey: Prekey?, lastResort: Bool = false, quantum: QuantumKeyMaterial? = nil, useSecrets: Bool = true
    ) throws -> OccultaBundle {
        try Manager.Crypto(keyManager: self.senderKM).seal(
            sealedPayload: OccultaBundle.SealedPayload(message: Data("hi".utf8)), groupID: UUID(),
            recipients: [GroupRecipient(
                publicKey: try self.receiverKM.retrieveIdentity(), quantumMaterial: quantum ?? (useSecrets ? self.secrets : nil),
                contactPrekey: prekey, contactPrekeyIsLastResort: lastResort, pendingBatch: nil
            )]
        )
    }

    func open(_ bundle: OccultaBundle, prekeys: (any PrekeyPrivateKeys)? = nil) throws -> InboundPrekeyUse {
        try self.openPayload(bundle, prekeys: prekeys).used
    }

    /// The decoded slot payload and how it opened.
    func openPayload(
        _ bundle: OccultaBundle, prekeys: (any PrekeyPrivateKeys)? = nil, quantum: QuantumKeyMaterial?? = .none
    ) throws -> (payload: OccultaBundle.RecipientPayload, used: InboundPrekeyUse) {
        let opened = try Manager.Crypto(keyManager: self.receiverKM).findAndOpenRecipientSlot(
            in: bundle, blind: try #require(bundle.group).blind, senderContactID: "sender", senderPublicKey: try self.senderPublicKey,
            quantumMaterial: quantum ?? self.secrets, prekeys: prekeys ?? self.keys
        )
        return (opened.0, opened.1)
    }

    static func slot(_ bundle: OccultaBundle) throws -> OccultaBundle.Recipient {
        try #require(bundle.group?.recipients.first)
    }

    /// `bundle` with its slot's field removed, as a build before this design wrote it.
    static func stripped(_ bundle: OccultaBundle) throws -> OccultaBundle {
        let envelope = try #require(bundle.group)
        let slot = try Self.slot(bundle)
        return OccultaBundle(
            version: bundle.version, secrecy: bundle.secrecy, ciphertext: bundle.ciphertext,
            fingerprintNonce: bundle.fingerprintNonce, senderFingerprint: bundle.senderFingerprint,
            group: OccultaBundle.GroupEnvelope(blind: envelope.blind, blindNonce: envelope.blindNonce, recipients: [
                OccultaBundle.Recipient(secrecyContext: slot.secrecyContext, wrappedPayload: slot.wrappedPayload, routingTag: slot.routingTag)
            ])
        )
    }
}

// MARK: - Sealing

@MainActor
@Suite("PQ forward secrecy — sealing to a key with a half (§3.1, §3.3 sender rule)", .serialized)
struct PQSendSealingTests {

    @available(iOS 26, *)
    @Test("A key with a half is sealed with §3.1: the slot carries a real ciphertext, and the receiver opens it", .ambientTestKeyManager)
    func kemSlot() throws {
        let w = try World()
        let bundle = try w.seal(to: w.oneTime(withHalf: true))
        let slot = try World.slot(bundle)

        #expect(slot.secrecyContext.mode == .forwardSecret)
        let ciphertext = try #require(slot.kemCiphertext)
        #expect(ciphertext.count == 1_568)
        #expect(try w.open(bundle) == .oneTime(Prekey(id: w.keys.oneTimeIDString, contactID: "sender", publicKey: Data())))
        #expect(w.keys.consumed == [w.keys.oneTimeIDString])

        // The ciphertext is the encapsulation to the half: its owner decapsulates to a secret that opened the slot.
        let privateKey = try Manager.PrekeySecretsManager.kemPrivateKey(
            sealedSeed: w.half.sealedSeed, prekeyID: w.keys.oneTimeID, prekey: w.keys.oneTimeKey
        )
        #expect(try privateKey.decapsulate(ciphertext).withUnsafeBytes { $0.count } == 32)
    }

    @available(iOS 26, *)
    @Test("Never the old way: a key with a half and no exchange secrets throws; the single-recipient form refuses it", .ambientTestKeyManager)
    func neverClassical() throws {
        let w = try World()
        #expect(throws: Manager.Crypto.EncryptionError.kemUnavailable) {
            _ = try w.seal(to: w.oneTime(withHalf: true), useSecrets: false)
        }
        let crypto = Manager.Crypto(keyManager: w.senderKM)
        #expect(throws: Manager.Crypto.EncryptionError.kemCiphertextNeedsSlot) {
            _ = try crypto.deriveOutboundKey(
                contactPrekey: w.oneTime(withHalf: true), recipientPublicKey: try w.receiverKM.retrieveIdentity(), quantumMaterial: w.secrets
            )
        }
        // Refused before any work on the key: material that would fail the derivation's own checks isn't reached.
        let unusable = Prekey(id: UUID().uuidString, contactID: "c", publicKey: Data([1, 2, 3]), kemPublicKey: Data(count: 1_568))
        #expect(throws: Manager.Crypto.EncryptionError.kemCiphertextNeedsSlot) {
            _ = try crypto.deriveOutboundKey(contactPrekey: unusable, recipientPublicKey: try w.receiverKM.retrieveIdentity(), quantumMaterial: w.secrets)
        }
        #expect(throws: Manager.Crypto.EncryptionError.kemUnavailable) {
            _ = try w.seal(to: w.oneTime(withHalf: true), quantum: QuantumKeyMaterial(
                encapsulatedSecret: Data(count: 31), decapsulatedSecret: Data(count: 32), ourCiphertext: Data(), peerCiphertext: Data()
            ))
        }
    }

    @available(iOS 26, *)
    @Test("A half that won't encapsulate fails and is never sealed to the old way", .ambientTestKeyManager)
    func badHalf() throws {
        let w = try World()
        var prekey = w.oneTime(withHalf: true)
        prekey.kemPublicKey = randomBytes(1_568)
        #expect(throws: Manager.Crypto.EncryptionError.kemUnavailable) { _ = try w.seal(to: prekey) }
    }

    /// The field on every path, and a slot's size the same whichever key it was sealed to (Bug 196's pin, extended).
    /// The field on every path, and a slot's size the same whichever key it was sealed to (Bug 196's pin, extended).
    ///
    /// Lengths are measured on what the format writes, and made exact: the group envelope travels as JSON (§4.4 of the wire
    /// spec), where base64's `/` is escaped as `\/`, so a raw length varies with the random bytes. The escape is undone (the
    /// same bytes with `.withoutEscapingSlashes`) before comparing. The signature's DER length (70 to 72 bytes) varies
    /// too, so the payload's length is taken with that field set to a fixed placeholder; the looser raw wrapped-payload check
    /// stays beside it.
    @available(iOS 26, *)
    @Test("Every slot carries a 1,568-byte field on every path, and slots to keys with and without a half are the same size",
          .ambientTestKeyManager)
    func everySlotCarriesTheField() throws {
        struct Path {
            let name: String
            let bundle: OccultaBundle
            let payload: OccultaBundle.RecipientPayload
        }
        /// Each path has a receiver of its own, so its slot can be opened and its payload measured.
        func path(
            _ name: String, receiverHasHalf: Bool = true, exchangeSecrets: Bool = true,
            seal: (World) throws -> OccultaBundle
        ) throws -> Path {
            let w = try World()
            if !receiverHasHalf { w.keys.oneTimeHalf = nil; w.keys.lastResortHalf = nil }
            let bundle = try seal(w)
            return Path(name: name, bundle: bundle, payload: try w.openPayload(bundle, quantum: .some(exchangeSecrets ? w.secrets : nil)).payload)
        }
        let paths = [
            try path("forward-secret, no half", receiverHasHalf: false) { try $0.seal(to: $0.oneTime(withHalf: false)) },
            try path("forward-secret, half") { try $0.seal(to: $0.oneTime(withHalf: true)) },
            try path("last-resort, no half", receiverHasHalf: false) { try $0.seal(to: $0.lastResort(withHalf: false), lastResort: true) },
            try path("last-resort, half") { try $0.seal(to: $0.lastResort(withHalf: true), lastResort: true) },
            try path("long-term") { try $0.seal(to: nil) },
            try path("forward-secret, no exchange secrets", receiverHasHalf: false, exchangeSecrets: false) {
                try $0.seal(to: $0.oneTime(withHalf: false), useSecrets: false)
            },
            try path("long-term, no exchange secrets", exchangeSecrets: false) { try $0.seal(to: nil, useSecrets: false) },
        ]
        for path in paths {
            #expect(try World.slot(path.bundle).kemCiphertext?.count == 1_568, "\(path.name)")
        }

        // The raw wrapped payload: within the few bytes a DER signature's length and a `/` escape can move it.
        let sizes = Dictionary(uniqueKeysWithValues: try paths.map { ($0.name, try World.slot($0.bundle).wrappedPayload.count) })
        #expect((sizes.values.max() ?? 0) - (sizes.values.min() ?? 0) <= 8, "wrapped payloads differ across paths: \(sizes)")

        // Exactly: the payload inside, with the signature fixed and slashes unescaped, is one length on every path.
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let payloadLengths = Dictionary(uniqueKeysWithValues: try paths.map { path -> (String, Int) in
            let p = path.payload
            let fixed = OccultaBundle.RecipientPayload(
                sessionKey: p.sessionKey, prekeyBatch: p.prekeyBatch, shardOperations: p.shardOperations,
                shardMetadataAttempted: p.shardMetadataAttempted, senderEphemeralSignature: Data(count: 72),
                bodyDigest: p.bodyDigest, slotProof: p.slotProof
            )
            return (path.name, try encoder.encode(fixed).count)
        })
        #expect(Set(payloadLengths.values).count == 1, "the payload's length depends on the path: \(payloadLengths)")

        // Exactly: everything of the slot but the wrapped payload, as the format writes it (`WireHandle.encodeSections`), is one
        // length for slots of one mode, with and without a half. (The mode is written as its name, so a NoPQ slot is four
        // characters longer than a hybrid one: that difference is not new, and the slots compared here share a mode.)
        func wireLength(_ path: Path) throws -> Int {
            let text = String(decoding: try WireHandle.encodeSections(path.bundle), as: UTF8.self).replacingOccurrences(of: "\\/", with: "/")
            return text.utf8.count - (try World.slot(path.bundle)).wrappedPayload.base64EncodedString().utf8.count
        }
        let wire = try paths.map(wireLength)
        #expect(wire[0] == wire[1], "forward-secret, without a half and with: \(wire)")
        #expect(wire[2] == wire[3], "last-resort, without a half and with: \(wire)")
    }

    @available(iOS 26, *)
    @Test("A filler is fresh in every slot, and shaped like a ciphertext", .ambientTestKeyManager)
    func fillerIsFresh() throws {
        let w = try World()
        let fields = try (0..<4).map { _ in try #require(try World.slot(try w.seal(to: nil)).kemCiphertext) }
        #expect(Set(fields).count == 4)
        let realField = try #require(try World.slot(try w.seal(to: w.oneTime(withHalf: true))).kemCiphertext)
        #expect(realField.count == fields[0].count)
    }

    @available(iOS 26, *)
    @Test("A group with a member on a half, one on a classical key and one long-term: all three carry the field and open", .ambientTestKeyManager)
    func mixedGroup() throws {
        let w = try World()
        let plain = ReceiverKeys()
        let identities = [TestKeyManager(), TestKeyManager(), TestKeyManager()]
        let bundle = try Manager.Crypto(keyManager: w.senderKM).seal(
            sealedPayload: OccultaBundle.SealedPayload(message: Data("hi".utf8)), groupID: UUID(),
            recipients: [
                GroupRecipient(publicKey: try identities[0].retrieveIdentity(), quantumMaterial: w.secrets,
                               contactPrekey: w.oneTime(withHalf: true), pendingBatch: nil),
                GroupRecipient(publicKey: try identities[1].retrieveIdentity(), quantumMaterial: w.secrets,
                               contactPrekey: Prekey(id: plain.oneTimeIDString, contactID: "p", publicKey: plain.oneTimeKey.publicKey.x963Representation),
                               pendingBatch: nil),
                GroupRecipient(publicKey: try identities[2].retrieveIdentity(), quantumMaterial: w.secrets, contactPrekey: nil, pendingBatch: nil),
            ]
        )
        let slots = try #require(bundle.group?.recipients)
        #expect(slots.count == 3 && slots.allSatisfy { $0.kemCiphertext?.count == 1_568 })

        let blind = try #require(bundle.group).blind
        let open = { (identity: TestKeyManager, keys: any PrekeyPrivateKeys) in
            try Manager.Crypto(keyManager: identity).findAndOpenRecipientSlot(
                in: bundle, blind: blind, senderContactID: "sender", senderPublicKey: try w.senderPublicKey,
                quantumMaterial: w.secrets, prekeys: keys
            )
        }
        #expect(try open(identities[0], w.keys).1 == .oneTime(Prekey(id: w.keys.oneTimeIDString, contactID: "sender", publicKey: Data())))
        #expect(try open(identities[1], plain).1 == .oneTime(Prekey(id: plain.oneTimeIDString, contactID: "sender", publicKey: Data())))
        #expect(try open(identities[2], ReceiverKeys()).1 == .longTerm)
    }

    // MARK: The sender rule

    @Test("A sender that can't seal to a half skips such keys and leaves them in the record, as if the contact's keys had run out")
    func skipRule() throws {
        func wire(_ half: Bool) -> OccultaBundle.WirePrekey {
            OccultaBundle.WirePrekey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: half ? randomBytes(1_568) : nil)
        }
        var record = PrekeyRecord.empty
        let old = [wire(false), wire(false)], new = [wire(true), wire(true)]
        record.inboundBatches = [
            PrekeyRecord.InboundBatch(id: nil, keys: old.map { PrekeyRecord.InboundKey(id: $0.id, publicKey: $0.publicKey) }),
            PrekeyRecord.InboundBatch(id: nil, keys: new.map { PrekeyRecord.InboundKey(id: $0.id, publicKey: $0.publicKey, kemPublicKey: $0.kemPublicKey) }),
        ]
        record.inboundLastResort = PrekeyRecord.InboundKey(id: UUID().uuidString, publicKey: randomPoint(), kemPublicKey: randomBytes(1_568))
        let bookkeeper = PrekeyBookkeeper()

        // Can't seal to halves: the keys without are used, oldest first, then none, and the halves are all still there.
        #expect(bookkeeper.takeInboundPrekey(from: &record, contactID: "c", canSealKEM: false)?.id == old[0].id)
        #expect(bookkeeper.takeInboundPrekey(from: &record, contactID: "c", canSealKEM: false)?.id == old[1].id)
        #expect(bookkeeper.takeInboundPrekey(from: &record, contactID: "c", canSealKEM: false) == nil)
        #expect(bookkeeper.lastResortPrekey(in: record, contactID: "c", canSealKEM: false) == nil)
        #expect(record.inboundBatches.flatMap(\.keys).map(\.id) == new.map(\.id), "skipped, not spent")
        #expect(record.inboundLastResort != nil)

        // Able to: the half comes with the key.
        let taken = try #require(bookkeeper.takeInboundPrekey(from: &record, contactID: "c", canSealKEM: true))
        #expect(taken.id == new[0].id && taken.kemPublicKey == new[0].kemPublicKey)
        #expect(bookkeeper.lastResortPrekey(in: record, contactID: "c", canSealKEM: true)?.kemPublicKey != nil)
    }

    @Test("canSealKEM needs ML-KEM and valid exchange secrets")
    func canSealMatrix() {
        let valid = makeSecrets()
        let short = QuantumKeyMaterial(encapsulatedSecret: Data(count: 16), decapsulatedSecret: Data(count: 32), ourCiphertext: Data(), peerCiphertext: Data())
        #expect(ContactManager.canSealKEM(quantumMaterial: nil) == false)
        #expect(ContactManager.canSealKEM(quantumMaterial: short) == false)
        #expect(ContactManager.canSealKEM(quantumMaterial: valid) == (PostQuantumProviderFactory.create() != nil))
    }

    // MARK: Transition and older contacts

    @available(iOS 26, *)
    @Test("A record holding keys with and without halves: messages to both open, the old keys first", .ambientTestKeyManager)
    func transition() throws {
        let w = try World()
        let plain = ReceiverKeys()
        let first = try Manager.Crypto(keyManager: w.senderKM).seal(
            sealedPayload: OccultaBundle.SealedPayload(message: Data("old".utf8)), groupID: UUID(),
            recipients: [GroupRecipient(
                publicKey: try w.receiverKM.retrieveIdentity(), quantumMaterial: w.secrets,
                contactPrekey: Prekey(id: plain.oneTimeIDString, contactID: "p", publicKey: plain.oneTimeKey.publicKey.x963Representation),
                pendingBatch: nil
            )]
        )
        let second = try w.seal(to: w.oneTime(withHalf: true))

        #expect(try w.open(first, prekeys: plain) == .oneTime(Prekey(id: plain.oneTimeIDString, contactID: "sender", publicKey: Data())))
        #expect(try w.open(second) == .oneTime(Prekey(id: w.keys.oneTimeIDString, contactID: "sender", publicKey: Data())))
    }

    @available(iOS 26, *)
    @Test("A contact who downgrades and updates: new build, old build, new build again: all open, the old build's the old way", .ambientTestKeyManager)
    func downgradeAndUpdate() throws {
        let w = try World()
        let three = try (0..<3).map { _ -> (ReceiverKeys, Prekey) in
            let keys = ReceiverKeys()
            keys.oneTimeHalf = PrekeyKEMSeed(
                sealedSeed: try Manager.PrekeySecretsManager.makeKEMHalf(for: keys.oneTimeKey, prekeyID: keys.oneTimeID).sealedSeed,
                prekeyID: keys.oneTimeID
            )
            let half = try Manager.PrekeySecretsManager.kemPublicKey(
                sealedSeed: try #require(keys.oneTimeHalf).sealedSeed, prekeyID: keys.oneTimeID, prekey: keys.oneTimeKey
            )
            return (keys, Prekey(id: keys.oneTimeIDString, contactID: "p", publicKey: keys.oneTimeKey.publicKey.x963Representation, kemPublicKey: half))
        }
        // New build: §3.1.
        let newer = try w.seal(to: three[0].1)
        // Old build: the key without its half, no field.
        var withoutHalf = three[1].1
        withoutHalf.kemPublicKey = nil
        let older = try World.stripped(try w.seal(to: withoutHalf))
        // New build again.
        let newerAgain = try w.seal(to: three[2].1)

        for (bundle, keys) in [(newer, three[0].0), (older, three[1].0), (newerAgain, three[2].0)] {
            _ = try w.open(bundle, prekeys: keys)
            #expect(keys.consumed.count == 1)
        }
    }

    @available(iOS 26, *)
    @Test("§7.2: a slot to a recipient on an older build is a classical slot with a filler it ignores, and opens the old way", .ambientTestKeyManager)
    func olderRecipient() throws {
        let w = try World()
        let plain = ReceiverKeys()
        let bundle = try Manager.Crypto(keyManager: w.senderKM).seal(
            sealedPayload: OccultaBundle.SealedPayload(message: Data("hi".utf8)), groupID: UUID(),
            recipients: [GroupRecipient(
                publicKey: try w.receiverKM.retrieveIdentity(), quantumMaterial: w.secrets,
                contactPrekey: Prekey(id: plain.oneTimeIDString, contactID: "p", publicKey: plain.oneTimeKey.publicKey.x963Representation),
                pendingBatch: nil
            )]
        )
        // The previous release's decoder: keyed, and it drops what it doesn't know.
        struct PreviousRecipient: Decodable { let secrecyContext: OccultaBundle.SecrecyContext; let wrappedPayload: Data; let routingTag: Data? }
        let encoded = try JSONEncoder().encode(try World.slot(bundle))
        let previous = try JSONDecoder().decode(PreviousRecipient.self, from: encoded)
        #expect(previous.wrappedPayload == (try World.slot(bundle)).wrappedPayload)
        #expect(try World.slot(bundle).kemCiphertext != nil)
        // Without the field, as that decoder leaves it, it opens.
        #expect(try w.open(try World.stripped(bundle), prekeys: plain) == .oneTime(Prekey(id: plain.oneTimeIDString, contactID: "sender", publicKey: Data())))
    }

    // MARK: The §1 adversary

    /// A recorded bundle, the pairing's secrets, and the prekey's P-256 half, which is what a later compromise of the phone
    /// gives (P-256 treated as broken), but not the ML-KEM half, which the open deleted. The attacker has the classical ECDH.
    @available(iOS 26, *)
    @Test("The adversary with the secrets and the P-256 half can't open a §3.1 slot, and can open a classical one; with ssKEM it can",
          .ambientTestKeyManager)
    func adversary() throws {
        let w = try World()
        let classical = try w.seal(to: w.oneTime(withHalf: false))
        let kem = try w.seal(to: w.oneTime(withHalf: true))

        func attackerKey(for bundle: OccultaBundle, kemSecret: Data?) throws -> SymmetricKey? {
            let slot = try World.slot(bundle)
            let ephemeral = slot.secrecyContext.ephemeralPublicKey
            let shared = try w.keys.oneTimeKey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral))
            let ecdh = Manager.Crypto.ecdhOutput(of: shared)
            let own = w.keys.oneTimeKey.publicKey.x963Representation
            guard let kemSecret else {
                return Manager.Key.forwardSecretSessionKey(ecdhOutput: ecdh, ownPublicKey: own, peerMaterial: ephemeral, quantumMaterial: w.secrets)
            }
            return PQForwardSecrecy.sessionKey(
                ecdhOutput: ecdh, kemSharedSecret: kemSecret,
                staticSecrets: (w.secrets.encapsulatedSecret, w.secrets.decapsulatedSecret),
                ephemeralPublicKey: ephemeral, prekeyPublicKey: own, kemCiphertext: try #require(slot.kemCiphertext)
            )
        }
        func opens(_ bundle: OccultaBundle, _ key: SymmetricKey?) throws -> Bool {
            guard let key, let box = try? AES.GCM.SealedBox(combined: try World.slot(bundle).wrappedPayload) else { return false }
            return (try? AES.GCM.open(box, using: key, authenticating: try #require(bundle.group).blind)) != nil
        }

        // A classical slot: the secrets and the P-256 half are everything it needs.
        #expect(try opens(classical, try attackerKey(for: classical, kemSecret: nil)))
        // A §3.1 slot: the classical key, and the combiner over a guessed ML-KEM secret, don't open it.
        #expect(try !opens(kem, try attackerKey(for: kem, kemSecret: nil)))
        #expect(try !opens(kem, try attackerKey(for: kem, kemSecret: Data(count: 32))))
        #expect(try !opens(kem, try attackerKey(for: kem, kemSecret: randomBytes(32))))
        // Positive control: with the real ML-KEM secret, which the half's owner computes before the open deletes it, it opens.
        let privateKey = try Manager.PrekeySecretsManager.kemPrivateKey(
            sealedSeed: w.half.sealedSeed, prekeyID: w.keys.oneTimeID, prekey: w.keys.oneTimeKey
        )
        let real = try privateKey.decapsulate(try #require(try World.slot(kem).kemCiphertext)).withUnsafeBytes { Data($0) }
        #expect(try opens(kem, try attackerKey(for: kem, kemSecret: real)))
    }

    // MARK: A pending batch's public keys

    @Test("A pending batch sends each half's public key, derived from its seed; a key whose half won't derive is left out; never mixed")
    func pendingBatchHalves() throws {
        func key(seed: Bool) -> PrekeyRecord.OwnKey {
            PrekeyRecord.OwnKey(id: recordID(), blob: randomBytes(143), publicKey: nil, kemSealedSeed: seed ? randomBytes(157) : nil)
        }
        let keys = (0..<15).map { _ in key(seed: true) }, lastResort = key(seed: true)
        var record = PrekeyRecord.empty
        record.ownBatches = [PrekeyRecord.OwnBatch(id: randomBytes(16), createdAt: Date(), retiredAt: nil, isPending: true, keys: keys, lastResort: lastResort)]
        let halfOf = { (key: PrekeyRecord.OwnKey) in Data(repeating: key.id[0], count: 1_568) as Data? }
        let batch = try #require(PrekeyBookkeeper().pendingBatch(
            in: record, publicKeyOfBlob: { $0.prefix(65) }, publicKeyOfKEM: halfOf
        ))
        #expect(batch.prekeys.count == 15 && batch.prekeys.allSatisfy { $0.kemPublicKey?.count == 1_568 })
        #expect(batch.lastResort?.kemPublicKey?.count == 1_568)

        // One half that won't derive: that key goes, and the rest still all have one.
        let skipped = keys[4]
        let partial = try #require(PrekeyBookkeeper().pendingBatch(
            in: record, publicKeyOfBlob: { $0.prefix(65) }, publicKeyOfKEM: { $0.id == skipped.id ? nil : halfOf($0) }
        ))
        #expect(partial.prekeys.count == 14 && partial.prekeys.allSatisfy { $0.kemPublicKey != nil })

        // No halves: the batch is as it was.
        record.ownBatches[0].keys = (0..<15).map { _ in key(seed: false) }
        record.ownBatches[0].lastResort = key(seed: false)
        let plain = try #require(PrekeyBookkeeper().pendingBatch(in: record, publicKeyOfBlob: { $0.prefix(65) }, publicKeyOfKEM: { _ in nil }))
        #expect(plain.prekeys.count == 15 && plain.prekeys.allSatisfy { $0.kemPublicKey == nil } && plain.lastResort?.kemPublicKey == nil)
    }
}

// MARK: - Cards

@MainActor
@Suite("PQ forward secrecy — Bob's slots to Carol's halves (§7.3)", .serialized)
struct PQSendCardTests {

    @available(iOS 26, *)
    @MainActor
    private struct Cards {
        let w: World
        let provider = SoftwareCardKeys()
        let agreement: (publicKey: Data, blob: Data)
        let signing: (publicKey: Data, blob: Data)

        init() throws {
            self.w = try World()
            self.agreement = try self.provider.makeAgreementKey()
            self.signing = try self.provider.makeSigningKey()
        }

        func slot(_ bootstrap: CardSlot.Bootstrap?) -> CardSlot {
            CardSlot(
                keys: self.provider, agreementBlob: self.agreement.blob, signingBlob: self.signing.blob,
                ownAgreementKey: self.agreement.publicKey, bootstrap: bootstrap
            )
        }

        /// Bob's bundle to Carol's prekey.
        func seal(withHalf: Bool, bootstrap: CardSlot.Bootstrap?) throws -> OccultaBundle {
            try Manager.Crypto(keyManager: self.w.senderKM).seal(
                sealedPayload: OccultaBundle.SealedPayload(message: Data("hi".utf8)), groupID: UUID(),
                recipients: [GroupRecipient(
                    publicKey: randomPoint(), quantumMaterial: self.w.secrets, contactPrekey: self.w.oneTime(withHalf: withHalf),
                    pendingBatch: nil, prefixesEphemeralSignature: true, card: self.slot(bootstrap)
                )],
                senderIdentity: self.agreement.publicKey
            )
        }

        /// Carol opens it, holding the pairing's secrets.
        func open(_ bundle: OccultaBundle) throws -> CardSlotOpening {
            try Manager.Crypto(keyManager: self.w.receiverKM).openCardSlot(
                in: bundle, blind: try #require(bundle.group).blind, senderContactID: "bob",
                card: CardReceiveContext(
                    role: .carol, keys: self.provider, agreementBlob: Data(), ownAgreementKey: randomPoint(),
                    peerAgreementKey: self.agreement.publicKey, peerSigningKey: self.signing.publicKey, quantum: self.w.secrets, pending: nil
                ),
                prekeys: self.w.keys
            )
        }
    }

    @available(iOS 26, *)
    @Test("Bob's ordinary slot to a key with a half is sealed with §3.1, carries the ciphertext, and Carol opens it", .ambientTestKeyManager)
    func ordinary() throws {
        let c = try Cards()
        let bundle = try c.seal(withHalf: true, bootstrap: nil)
        #expect(try World.slot(bundle).kemCiphertext?.count == 1_568)
        #expect(try c.open(bundle).wasBootstrap == false)
        // Never the old way: stripped, it doesn't open.
        #expect(throws: (any Error).self) { _ = try c.open(try World.stripped(bundle)) }
    }

    @available(iOS 26, *)
    @Test("Bob's bootstrap slot to a key with a half: K_outer classical, K_inner §3.1; Carol opens it", .ambientTestKeyManager)
    func bootstrap() throws {
        let c = try Cards()
        let bundle = try c.seal(withHalf: true, bootstrap: .bob(ct2: randomBytes(CardBootstrap.mlkemCiphertextCount)))
        #expect(try World.slot(bundle).kemCiphertext?.count == 1_568)
        #expect(try c.open(bundle).wasBootstrap == true)
        #expect(throws: (any Error).self) { _ = try c.open(try World.stripped(bundle)) }
    }

    @available(iOS 26, *)
    @Test("A card slot to a key without a half carries a filler and opens as before", .ambientTestKeyManager)
    func withoutHalf() throws {
        for bootstrap in [nil, CardSlot.Bootstrap.bob(ct2: randomBytes(CardBootstrap.mlkemCiphertextCount))] {
            let c = try Cards()
            c.w.keys.oneTimeHalf = nil   // the receiver's record agrees with the sender's batch: this key has none
            let bundle = try c.seal(withHalf: false, bootstrap: bootstrap)
            #expect(try World.slot(bundle).kemCiphertext?.count == 1_568)
            // Opened the old way, as an older build would: the field is not read for a key without a half.
            #expect(try c.open(bundle).wasBootstrap == (bootstrap != nil))
        }
    }

    @available(iOS 26, *)
    @Test("A card slot to a key with a half, without the pairing's secrets, is never sealed the old way", .ambientTestKeyManager)
    func noSecrets() throws {
        let c = try Cards()
        #expect(throws: (any Error).self) {
            _ = try Manager.Crypto(keyManager: c.w.senderKM).seal(
                sealedPayload: OccultaBundle.SealedPayload(message: Data("hi".utf8)), groupID: UUID(),
                recipients: [GroupRecipient(
                    publicKey: randomPoint(), quantumMaterial: nil, contactPrekey: c.w.oneTime(withHalf: true),
                    pendingBatch: nil, prefixesEphemeralSignature: true, card: c.slot(nil)
                )],
                senderIdentity: c.agreement.publicKey
            )
        }
    }
}

// MARK: - Issuance and conversations, with an Enclave

private func secureEnclaveAvailable() -> Bool {
    (try? Manager.Key().createHybridLocalEncryptionKey()) != nil
}

@MainActor
@Suite("PQ forward secrecy — issuing halves (§7.1)", .serialized)
struct PQIssuanceTests {

    private func makeManager() throws -> ContactManager { try TestSupport.makeContactManager() }

    @available(iOS 26, *)
    @Test("A batch made with halves has one on every key and on the last-resort key, 15 + 1 keys, and sends their public keys",
          .enabled(if: secureEnclaveAvailable()), .ambientTestKeyManager)
    func batchWithHalves() throws {
        let cm = try self.makeManager()
        var record = PrekeyRecord.empty
        try cm.installFreshBatch(into: &record, withHalves: true)

        let batch = try #require(record.ownBatches.first)
        #expect(batch.keys.count == 15 && batch.lastResort != nil)
        for key in batch.keys + [batch.lastResort].compactMap({ $0 }) {
            #expect(key.kemSealedSeed?.count == 157 && key.id.count == 16 && key.blob != nil)
        }
        let wire = try #require(cm.pendingBatchForWire(in: record))
        #expect(wire.prekeys.count == 15 && wire.prekeys.allSatisfy { $0.kemPublicKey.map(MLKEMKeyCheck.isValidEncapsulationKey1024) == true })
        #expect(wire.lastResort?.kemPublicKey.map(MLKEMKeyCheck.isValidEncapsulationKey1024) == true)
        #expect(Set(wire.prekeys.compactMap(\.kemPublicKey)).count == 15, "a half per key, none shared")

        // The record still fits its capacity with a batch of halves in it.
        _ = try PrekeyRecordCodec().encode(record)
    }

    @available(iOS 26, *)
    @Test("A batch made without halves has none, and a batch of either kind has the same number of keys",
          .enabled(if: secureEnclaveAvailable()), .ambientTestKeyManager)
    func batchWithoutHalves() throws {
        let cm = try self.makeManager()
        var plain = PrekeyRecord.empty, halved = PrekeyRecord.empty
        try cm.installFreshBatch(into: &plain, withHalves: false)
        try cm.installFreshBatch(into: &halved, withHalves: true)

        let wire = try #require(cm.pendingBatchForWire(in: plain))
        #expect(wire.prekeys.allSatisfy { $0.kemPublicKey == nil } && wire.lastResort?.kemPublicKey == nil)
        #expect(plain.ownBatches[0].keys.allSatisfy { $0.kemSealedSeed == nil })
        #expect(plain.ownBatches[0].keys.count == halved.ownBatches[0].keys.count, "the batch size doesn't depend on the path")
    }

    @available(iOS 26, *)
    @Test("Our key's half unwraps with its blob and not another's", .enabled(if: secureEnclaveAvailable()), .ambientTestKeyManager)
    func halfBelongsToItsKey() throws {
        let cm = try self.makeManager()
        var record = PrekeyRecord.empty
        try cm.installFreshBatch(into: &record, withHalves: true)
        let keys = record.ownBatches[0].keys
        #expect(ContactManager.kemPublicKey(of: keys[0]) != nil)
        var swapped = keys[0]
        swapped.blob = keys[1].blob
        #expect(ContactManager.kemPublicKey(of: swapped) == nil, "another key's blob doesn't unwrap it")
    }
}

/// One phone of a conversation: its identity, its store, and the other as its one contact, with the pairing's secrets.
@MainActor
private final class Phone {
    let keyManager = TestKeyManager()
    let override: Manager.Ambient.Override
    let contactManager: ContactManager
    let contactID: String
    var modes: [OccultaBundle.Mode] = []

    init(contactID: String) throws {
        self.override = Manager.Ambient.Override(self.keyManager)
        self.contactID = contactID
        let schema = Schema([
            Group.self, Contact.Profile.self, Contact.Profile.PhoneNumber.self, Contact.Profile.EmailAddress.self,
            Contact.Profile.PostalAddress.self, Contact.Profile.URLAddress.self, Contact.Profile.Key.self,
        ])
        let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
        self.contactManager = ContactManager(
            modelContainer: container, security: Manager.Security(modelContainer: container, keyManager: TestKeyManager()),
            pairKeys: SoftwareCardKeys()
        )
    }

    func run<Result>(_ body: () throws -> Result) throws -> Result {
        try Manager.Ambient.$override.withValue(self.override) { try body() }
    }

    /// The other phone as a contact. `quantum` is the pairing's exchange secrets (this side's view); `pairing` makes it a pair-key
    /// pairing with a routing key.
    func add(_ other: Phone, quantum: QuantumKeyMaterial?, pairing: PairingState? = nil) throws {
        try self.run {
            let profile = Contact.Profile(
                identifier: self.contactID, givenName: "", familyName: "", middleName: "",
                nickname: "", organizationName: "", departmentName: "", jobTitle: ""
            )
            let key = Contact.Profile.Key(
                material: try Manager.Crypto().encrypt(data: try other.keyManager.retrieveIdentity()),
                owner: Data(), date: Data(),
                quantumKeyMaterialEncrypted: try quantum.map { try Manager.Crypto().encrypt(data: try JSONEncoder().encode($0)) } ?? nil
            )
            if let pairing { try self.contactManager.store(pairing, in: key) }
            profile.contactPublicKeys = [key]
            let tier = try #require((pairing == nil ? OccultaBundle.Version.prefixedSenderSignatureCapable : .pairingCapable).wireByte)
            profile.maxBundleVersion = try Manager.Crypto().encrypt(data: Data([tier]))
            profile.prekeyRecordEncrypted = try PrekeyRecordCodec().encode(.empty).encrypt()
            try self.contactManager.insertProfile(profile)
        }
    }

    var contact: Contact.Profile { get throws { try #require(try self.contactManager.fetchContact(by: self.contactID)) } }
    var record: PrekeyRecord { get throws { try self.run { try self.contactManager.prekeyRecord(for: try self.contact) } } }

    func send() throws -> OccultaBundle {
        let encoded = try self.run { try self.contactManager.encryptBundle(basket: Basket(files: []), for: self.contactID) }
        let bundle = try OccultaBundle.decoded(from: encoded)
        self.modes.append(try #require(bundle.group?.recipients.first?.secrecyContext.mode))
        return bundle
    }

    func receive(_ bundle: OccultaBundle) throws {
        try self.run { _ = try self.contactManager.openGroup(bundle: bundle, ownerID: self.contactID) }
        _ = try PrekeyRecordCodec().encode(try self.record)
    }
}

@MainActor
@Suite("PQ forward secrecy — conversations with real halves", .serialized)
struct PQConversationTests {

    /// Two phones holding each other, with mirrored exchange secrets unless `secrets` is false.
    private func pair(secrets: Bool, pairKeys: Bool = false) throws -> (alice: Phone, bob: Phone) {
        let alice = try Phone(contactID: "bob"), bob = try Phone(contactID: "alice")
        let x = randomBytes(32), y = randomBytes(32)
        let a = secrets ? QuantumKeyMaterial(encapsulatedSecret: x, decapsulatedSecret: y, ourCiphertext: Data(), peerCiphertext: Data()) : nil
        let b = secrets ? QuantumKeyMaterial(encapsulatedSecret: y, decapsulatedSecret: x, ourCiphertext: Data(), peerCiphertext: Data()) : nil
        if pairKeys {
            let keys = try MirroredPairKeys()
            let routing = randomBytes(32)
            try alice.add(bob, quantum: a, pairing: .paired(routingKey: routing, keys: keys.a))
            try bob.add(alice, quantum: b, pairing: .paired(routingKey: routing, keys: keys.b))
        } else {
            try alice.add(bob, quantum: a)
            try bob.add(alice, quantum: b)
        }
        return (alice, bob)
    }

    private func converse(_ alice: Phone, _ bob: Phone, rounds: Int) throws -> [OccultaBundle] {
        var bundles: [OccultaBundle] = []
        for _ in 0..<rounds {
            let fromAlice = try alice.send(); bundles.append(fromAlice); try bob.receive(fromAlice)
            let fromBob = try bob.send(); bundles.append(fromBob); try alice.receive(fromBob)
        }
        return bundles
    }

    @available(iOS 26, *)
    @Test("With the pairing's secrets, the batches carry halves and the conversation goes on §3.1; every slot carries the field",
          .enabled(if: secureEnclaveAvailable()))
    func identityPairing() throws {
        let (alice, bob) = try self.pair(secrets: true)
        let bundles = try self.converse(alice, bob, rounds: 6)

        let held = try alice.record.inboundBatches.flatMap(\.keys)
        #expect(!held.isEmpty && held.allSatisfy { $0.kemPublicKey != nil }, "Alice holds Bob's keys with their halves")
        #expect(try bob.record.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey != nil })
        #expect(alice.modes.contains(.forwardSecret) && bob.modes.contains(.forwardSecret), "forward-secret slots, with the secrets: \(alice.modes)")
        for bundle in bundles {
            #expect(try World.slot(bundle).kemCiphertext?.count == 1_568, "every slot carries the field")
        }
        // A key used is gone with its half, on the phone that held it.
        let own = try bob.record.ownBatches.flatMap(\.keys)
        #expect(own.allSatisfy { ($0.kemSealedSeed != nil) == ($0.blob != nil) })
    }

    @available(iOS 26, *)
    @Test("A pair-key pairing with the secrets: slots sealed with §3.1 and the routing key open end to end", .enabled(if: secureEnclaveAvailable()))
    func pairKeyPairing() throws {
        let (alice, bob) = try self.pair(secrets: true, pairKeys: true)
        let bundles = try self.converse(alice, bob, rounds: 6)

        #expect(try alice.record.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey != nil })
        #expect(alice.modes.contains(.forwardSecret) && bob.modes.contains(.forwardSecret), "\(alice.modes)")
        for bundle in bundles {
            let slot = try World.slot(bundle)
            #expect(slot.kemCiphertext?.count == 1_568 && slot.routingTag != nil)
        }
    }

    @available(iOS 26, *)
    @Test("Without the pairing's secrets no halves are issued, and the conversation goes on as it did", .enabled(if: secureEnclaveAvailable()))
    func noSecretsNoHalves() throws {
        let (alice, bob) = try self.pair(secrets: false)
        let bundles = try self.converse(alice, bob, rounds: 6)

        #expect(try alice.record.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey == nil })
        #expect(try bob.record.inboundBatches.flatMap(\.keys).allSatisfy { $0.kemPublicKey == nil })
        #expect(alice.modes.contains(.forwardSecretNoPQ))
        for bundle in bundles { #expect(try World.slot(bundle).kemCiphertext?.count == 1_568) }
    }

    @available(iOS 26, *)
    @Test("One hundred messages each way, in bursts, on halves: every one opens and the records stay within capacity",
          .enabled(if: secureEnclaveAvailable()))
    func longConversation() throws {
        let (alice, bob) = try self.pair(secrets: true)
        _ = try self.converse(alice, bob, rounds: 5)
        for burst in 0..<10 {
            for _ in 0..<10 { try bob.receive(try alice.send()) }
            for _ in 0..<(burst % 3 + 1) { try alice.receive(try bob.send()) }
        }
        #expect(alice.modes.filter { $0 == .forwardSecret }.count > 90)
    }
}
