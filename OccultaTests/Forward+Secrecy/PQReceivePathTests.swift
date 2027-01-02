//
//  PQReceivePathTests.swift
//  OccultaTests
//
//  Stage 4 of `Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §14: the receive path chooses a slot's derivation from our
//  record and the slot's `kemCiphertext` (§3.3), and opens a §3.1 slot. Nothing issues halves yet, so the fixtures are
//  sealed by hand: a slot sealed the classical way by the production sender, opened with the prekey's ECDH, and sealed
//  again under §3.1's key with a ciphertext encapsulated to the prekey's half. The send path doesn't exist yet.
//
//  The prekey is a software key, which has the same ECDH as an Enclave one, so these run without an Enclave. The last
//  suite uses a real one, through the record.
//

import Testing
import CryptoKit
import Foundation
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

// MARK: - §3.3's table (pure)

@Suite("§3.3 — which derivation a slot uses")
struct PQSlotDerivationTests {

    @Test("A key without a half takes today's derivation whatever the field holds")
    func noHalf() {
        for field in [nil, Data(), randomBytes(1_567), randomBytes(1_568), randomBytes(1_569)] {
            #expect(PQForwardSecrecy.slotDerivation(keyHasKEMHalf: false, kemCiphertext: field) == .classical)
        }
    }

    @Test("A key with a half and a 1,568-byte field takes §3.1's")
    func halfAndField() {
        #expect(PQForwardSecrecy.slotDerivation(keyHasKEMHalf: true, kemCiphertext: randomBytes(1_568)) == .kem)
    }

    @Test("A key with a half and no field takes today's: the sender predates the design")
    func halfNoField() {
        #expect(PQForwardSecrecy.slotDerivation(keyHasKEMHalf: true, kemCiphertext: nil) == .classical)
    }

    @Test("A key with a half and a field of any other length takes none, the empty field included")
    func halfWrongLength() {
        for count in [0, 1, 32, 1_567, 1_569, 3_136] {
            #expect(PQForwardSecrecy.slotDerivation(keyHasKEMHalf: true, kemCiphertext: randomBytes(count)) == .none, "\(count) bytes")
        }
    }
}

// MARK: - Fixtures

private let secrets = QuantumKeyMaterial(
    encapsulatedSecret: randomBytes(32), decapsulatedSecret: randomBytes(32), ourCiphertext: Data(), peerCiphertext: Data()
)

/// Our prekeys as the receive path asks for them, held as software keys, recording what it was asked to consume.
private final class SoftwareHalfPrekeys: PrekeyPrivateKeys {
    let oneTimeKey = P256.KeyAgreement.PrivateKey()
    let lastResortKey = P256.KeyAgreement.PrivateKey()
    let oneTimeID = withUnsafeBytes(of: UUID().uuid) { Data($0) }
    let lastResortID = withUnsafeBytes(of: UUID().uuid) { Data($0) }
    var oneTimeHalf: PrekeyKEMSeed?
    var lastResortHalf: PrekeyKEMSeed?
    private(set) var consumed: [String] = []

    var oneTimeIDString: String { PrekeyBookkeeper.uuidString(self.oneTimeID) }
    var lastResortIDString: String { PrekeyBookkeeper.uuidString(self.lastResortID) }
    var oneTimePublicKey: Data { self.oneTimeKey.publicKey.x963Representation }
    var lastResortPublicKey: Data { self.lastResortKey.publicKey.x963Representation }

    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey? {
        prekeyID == self.oneTimeIDString && !self.consumed.contains(prekeyID)
            ? .enclave(self.oneTimeKey, kem: self.oneTimeHalf) : nil
    }

    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)? {
        OccultaBundle.SecrecyContext.lastResortPrekeyID(keyID: self.lastResortIDString, ephemeralPublicKey: ephemeralPublicKey) == prekeyID
            ? (self.lastResortIDString, .enclave(self.lastResortKey, kem: self.lastResortHalf)) : nil
    }

    func consume(prekeyID: String, contactID: String) { self.consumed.append(prekeyID) }
}

/// A sender and the slots it seals to one prekey of ours.
@MainActor
private struct Slots {
    let senderKM = TestKeyManager()
    let receiverKM = TestKeyManager()

    var senderPublicKey: Data { get throws { try self.senderKM.retrieveIdentity() } }

    /// A group bundle with one slot, sealed the classical way as a build before this design sealed it: the production sender,
    /// whose slot now carries a filler, with the field removed.
    func classical(to prekeyPublicKey: Data, id: String, lastResort: Bool = false, message: String = "hi") throws -> OccultaBundle {
        try self.settingField(nil, of: try self.productionSeal(to: prekeyPublicKey, id: id, lastResort: lastResort, message: message))
    }

    /// What this build's sender writes for a key without a half: a classical slot with a filler in the field.
    func productionSeal(to prekeyPublicKey: Data, id: String, lastResort: Bool = false, message: String = "hi") throws -> OccultaBundle {
        try Manager.Crypto(keyManager: self.senderKM).seal(
            sealedPayload: OccultaBundle.SealedPayload(message: Data(message.utf8)), groupID: UUID(),
            recipients: [GroupRecipient(
                publicKey: try self.receiverKM.retrieveIdentity(), quantumMaterial: secrets,
                contactPrekey: Prekey(id: id, contactID: "sender", publicKey: prekeyPublicKey),
                contactPrekeyIsLastResort: lastResort, pendingBatch: nil
            )]
        )
    }

    /// `bundle` with its slot sealed again under §3.1's key for `prekey` and its half, the ciphertext in the field. The
    /// slot's content, signature and body are the classical ones; only the key and the field differ.
    ///
    /// The key is `PQForwardSecrecy.sessionKey` over the ECDH, an encapsulation to the half, the pairing's secrets, the
    /// slot's ephemeral key, the prekey's public key and the ciphertext. `ciphertext` replaces the real one in the field
    /// when given (an altered or foreign one); `field` replaces the field itself, `nil` stripping it.
    func kem(
        _ bundle: OccultaBundle, prekey: any PrekeyAgreement, halfPublicKey: Data,
        field: ((Data) -> Data?)? = nil
    ) throws -> OccultaBundle {
        guard #available(iOS 26, *) else { throw SlotError.needsIOS26 }
        let envelope = try #require(bundle.group)
        let entry = try #require(envelope.recipients.first)
        let ephemeral = entry.secrecyContext.ephemeralPublicKey

        let shared = try prekey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral))
        let ecdh = Manager.Crypto.ecdhOutput(of: shared)
        let own = prekey.publicKey.x963Representation
        let classicalKey = try #require(Manager.Key.forwardSecretSessionKey(
            ecdhOutput: ecdh, ownPublicKey: own, peerMaterial: ephemeral, quantumMaterial: secrets
        ))
        let plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: entry.wrappedPayload), using: classicalKey, authenticating: envelope.blind)

        let encapsulated = try MLKEM1024.PublicKey(rawRepresentation: halfPublicKey).encapsulate()
        let ciphertext = encapsulated.encapsulated
        let kemKey = try #require(PQForwardSecrecy.sessionKey(
            ecdhOutput: ecdh, kemSharedSecret: encapsulated.sharedSecret.withUnsafeBytes { Data($0) },
            staticSecrets: (secrets.encapsulatedSecret, secrets.decapsulatedSecret),
            ephemeralPublicKey: ephemeral, prekeyPublicKey: own, kemCiphertext: ciphertext
        ))
        let wrapped = try #require(try AES.GCM.seal(plain, using: kemKey, authenticating: envelope.blind).combined)
        return Self.replacingSlot(of: bundle, with: OccultaBundle.Recipient(
            secrecyContext: entry.secrecyContext, wrappedPayload: wrapped, routingTag: entry.routingTag,
            kemCiphertext: field.map { $0(ciphertext) } ?? ciphertext
        ))
    }

    /// `bundle`'s classical slot with its ephemeral-key signature in the prefixed form a card conversation requires
    /// (`acceptsBareForm: false`), re-sealed under the same classical key.
    func resigned(_ bundle: OccultaBundle, prekey: any PrekeyAgreement) throws -> OccultaBundle {
        let envelope = try #require(bundle.group)
        let entry = try #require(envelope.recipients.first)
        let ephemeral = entry.secrecyContext.ephemeralPublicKey
        let shared = try prekey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral))
        let key = try #require(Manager.Key.forwardSecretSessionKey(
            ecdhOutput: Manager.Crypto.ecdhOutput(of: shared), ownPublicKey: prekey.publicKey.x963Representation,
            peerMaterial: ephemeral, quantumMaterial: secrets
        ))
        let plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: entry.wrappedPayload), using: key, authenticating: envelope.blind)
        var json = try #require(try JSONSerialization.jsonObject(with: plain) as? [String: Any])
        let signature = try self.senderKM.signData(Manager.Crypto.ephemeralSignaturePayload(ephemeral))
        json["senderEphemeralSignature"] = signature.base64EncodedString()
        let patched = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        let wrapped = try #require(try AES.GCM.seal(patched, using: key, authenticating: envelope.blind).combined)
        return Self.replacingSlot(of: bundle, with: OccultaBundle.Recipient(
            secrecyContext: entry.secrecyContext, wrappedPayload: wrapped, routingTag: entry.routingTag, kemCiphertext: entry.kemCiphertext
        ))
    }

    /// `bundle` with the field of its slot replaced, the classical slot otherwise as it was.
    func settingField(_ field: Data?, of bundle: OccultaBundle) throws -> OccultaBundle {
        let envelope = try #require(bundle.group)
        let entry = try #require(envelope.recipients.first)
        return Self.replacingSlot(of: bundle, with: OccultaBundle.Recipient(
            secrecyContext: entry.secrecyContext, wrappedPayload: entry.wrappedPayload, routingTag: entry.routingTag, kemCiphertext: field
        ))
    }

    static func replacingSlot(of bundle: OccultaBundle, with slot: OccultaBundle.Recipient) -> OccultaBundle {
        let envelope = bundle.group!
        return OccultaBundle(
            version: bundle.version, secrecy: bundle.secrecy, ciphertext: bundle.ciphertext,
            fingerprintNonce: bundle.fingerprintNonce, senderFingerprint: bundle.senderFingerprint,
            group: OccultaBundle.GroupEnvelope(blind: envelope.blind, blindNonce: envelope.blindNonce, recipients: [slot])
        )
    }

    func open(_ bundle: OccultaBundle, with prekeys: any PrekeyPrivateKeys) throws -> InboundPrekeyUse {
        try Manager.Crypto(keyManager: self.receiverKM).findAndOpenRecipientSlot(
            in: bundle, blind: try #require(bundle.group).blind, senderContactID: "sender",
            senderPublicKey: try self.senderPublicKey, quantumMaterial: secrets, prekeys: prekeys
        ).1
    }

    enum SlotError: Error { case needsIOS26 }
}

/// The fixture a test starts from: a prekey with a half, and a classical bundle and a §3.1 bundle to it.
@MainActor
@available(iOS 26, *)
private struct Fixture {
    let slots = Slots()
    let prekeys = SoftwareHalfPrekeys()
    let half: Manager.PrekeySecretsManager.KEMHalf
    let classical: OccultaBundle
    let pq: OccultaBundle

    init() throws {
        self.half = try Manager.PrekeySecretsManager.makeKEMHalf(for: self.prekeys.oneTimeKey, prekeyID: self.prekeys.oneTimeID)
        self.prekeys.oneTimeHalf = PrekeyKEMSeed(sealedSeed: self.half.sealedSeed, prekeyID: self.prekeys.oneTimeID)
        self.classical = try self.slots.classical(to: self.prekeys.oneTimePublicKey, id: self.prekeys.oneTimeIDString)
        self.pq = try self.slots.kem(self.classical, prekey: self.prekeys.oneTimeKey, halfPublicKey: self.half.publicKey)
    }

    func open(_ bundle: OccultaBundle) throws -> InboundPrekeyUse {
        try self.slots.open(bundle, with: self.prekeys)
    }
}

// MARK: - The receive path, with software keys

@MainActor
@Suite("PQ forward secrecy — opening a slot (§3.3), with software keys", .serialized)
struct PQReceivePathTests {

    @available(iOS 26, *)
    @Test("A §3.1 slot opens, and consumes the key it was sealed to, once", .ambientTestKeyManager)
    func kemSlotOpens() throws {
        let f = try Fixture()
        let used = try f.open(f.pq)
        #expect(used == .oneTime(Prekey(id: f.prekeys.oneTimeIDString, contactID: "sender", publicKey: Data())))
        #expect(f.prekeys.consumed == [f.prekeys.oneTimeIDString])
    }

    @available(iOS 26, *)
    @Test("A classical slot to a key with a half, the field absent, opens as today and consumes it", .ambientTestKeyManager)
    func classicalSlotToHalfKey() throws {
        let f = try Fixture()
        #expect(f.classical.group?.recipients.first?.kemCiphertext == nil, "precondition: an older build's slot has no field")
        _ = try f.open(f.classical)
        #expect(f.prekeys.consumed == [f.prekeys.oneTimeIDString])
    }

    @available(iOS 26, *)
    @Test("A key without a half takes today's derivation whatever the field holds: absent or a filler", .ambientTestKeyManager)
    func keyWithoutHalfIgnoresField() throws {
        let f = try Fixture()
        let slots = f.slots
        for field in [nil, KEMCiphertextFiller.make(), randomBytes(1_568), randomBytes(40)] {
            let fresh = SoftwareHalfPrekeys()
            _ = try slots.open(try slots.settingField(field, of: try slots.classical(to: fresh.oneTimePublicKey, id: fresh.oneTimeIDString)), with: fresh)
            #expect(fresh.consumed == [fresh.oneTimeIDString])
        }
    }

    @available(iOS 26, *)
    @Test("A field of the wrong length, to a key with a half, fails: no derivation, nothing consumed, the genuine slot still opens",
          .ambientTestKeyManager)
    func wrongLengthField() throws {
        let f = try Fixture()
        for count in [0, 1, 1_567, 1_569] {
            let bad = try f.slots.settingField(randomBytes(count), of: f.pq)
            #expect(throws: (any Error).self, "\(count) bytes") { _ = try f.open(bad) }
            #expect(f.prekeys.consumed.isEmpty, "\(count) bytes consumed something")
        }
        _ = try f.open(f.pq)
        #expect(f.prekeys.consumed == [f.prekeys.oneTimeIDString])
    }

    @available(iOS 26, *)
    @Test("An altered ciphertext doesn't open and consumes nothing; the genuine copy still opens after it", .ambientTestKeyManager)
    func alteredCiphertext() throws {
        let f = try Fixture()
        var altered = [Data]()
        for index in [0, 700, 1_567] {
            var field = try #require(f.pq.group?.recipients.first?.kemCiphertext)
            field[index] ^= 0x01
            altered.append(field)
        }
        for field in altered {
            #expect(throws: (any Error).self) { _ = try f.open(try f.slots.settingField(field, of: f.pq)) }
        }
        #expect(f.prekeys.consumed.isEmpty)
        _ = try f.open(f.pq)
        #expect(f.prekeys.consumed == [f.prekeys.oneTimeIDString])
    }

    @available(iOS 26, *)
    @Test("A §3.1 slot with its field stripped doesn't open and consumes nothing; the genuine copy still opens", .ambientTestKeyManager)
    func strippedField() throws {
        let f = try Fixture()
        #expect(throws: (any Error).self) { _ = try f.open(try f.slots.settingField(nil, of: f.pq)) }
        #expect(f.prekeys.consumed.isEmpty)
        _ = try f.open(f.pq)
        #expect(f.prekeys.consumed.count == 1)
    }

    @available(iOS 26, *)
    @Test("A classical slot with a filler added doesn't open and consumes nothing; the genuine copy still opens", .ambientTestKeyManager)
    func addedField() throws {
        let f = try Fixture()
        #expect(throws: (any Error).self) {
            _ = try f.open(try f.slots.settingField(KEMCiphertextFiller.make(), of: f.classical))
        }
        #expect(f.prekeys.consumed.isEmpty)
        _ = try f.open(f.classical)
        #expect(f.prekeys.consumed.count == 1)
    }

    /// If the receiver tried the other derivation after the first failed, one of these two would open.
    @available(iOS 26, *)
    @Test("No second derivation after a failed first: a §3.1 key under a classical slot, and the reverse, both fail", .ambientTestKeyManager)
    func noFallback() throws {
        let f = try Fixture()
        // §3.1's key, no field: the receiver derives the classical key, which isn't it.
        #expect(throws: (any Error).self) { _ = try f.open(try f.slots.settingField(nil, of: f.pq)) }
        // The classical key, a genuine ciphertext in the field: the receiver derives §3.1's, which isn't it.
        let field = try #require(f.pq.group?.recipients.first?.kemCiphertext)
        #expect(throws: (any Error).self) { _ = try f.open(try f.slots.settingField(field, of: f.classical)) }
        #expect(f.prekeys.consumed.isEmpty)
    }

    @available(iOS 26, *)
    @Test("A slot sealed with another prekey's half doesn't open", .ambientTestKeyManager)
    func wrongHalf() throws {
        let f = try Fixture()
        let other = P256.KeyAgreement.PrivateKey()
        let foreign = try Manager.PrekeySecretsManager.makeKEMHalf(for: other, prekeyID: f.prekeys.oneTimeID)
        let wrongHalf = try f.slots.kem(f.classical, prekey: f.prekeys.oneTimeKey, halfPublicKey: foreign.publicKey)
        #expect(throws: (any Error).self) { _ = try f.open(wrongHalf) }
        #expect(f.prekeys.consumed.isEmpty)
    }

    @available(iOS 26, *)
    @Test("A §3.1 slot needs the pairing's exchange secrets: without them it fails, and nothing is consumed", .ambientTestKeyManager)
    func needsSecrets() throws {
        let f = try Fixture()
        #expect(throws: (any Error).self) {
            _ = try Manager.Crypto(keyManager: f.slots.receiverKM).findAndOpenRecipientSlot(
                in: f.pq, blind: try #require(f.pq.group).blind, senderContactID: "sender",
                senderPublicKey: try f.slots.senderPublicKey, quantumMaterial: nil, prekeys: f.prekeys
            )
        }
        #expect(f.prekeys.consumed.isEmpty)
    }

    // MARK: Last-resort keys (§8)

    @available(iOS 26, *)
    @Test("A last-resort key opens §3.1 slots repeatedly, each with its own ciphertext, and is never consumed", .ambientTestKeyManager)
    func lastResortOpensRepeatedly() throws {
        let f = try Fixture()
        let half = try Manager.PrekeySecretsManager.makeKEMHalf(for: f.prekeys.lastResortKey, prekeyID: f.prekeys.lastResortID)
        f.prekeys.lastResortHalf = PrekeyKEMSeed(sealedSeed: half.sealedSeed, prekeyID: f.prekeys.lastResortID)

        var ciphertexts = Set<Data>()
        for _ in 0..<3 {
            let classical = try f.slots.classical(to: f.prekeys.lastResortPublicKey, id: f.prekeys.lastResortIDString, lastResort: true)
            let bundle = try f.slots.kem(classical, prekey: f.prekeys.lastResortKey, halfPublicKey: half.publicKey)
            ciphertexts.insert(try #require(bundle.group?.recipients.first?.kemCiphertext))
            #expect(try f.open(bundle) == .lastResort(keyID: f.prekeys.lastResortIDString))
        }
        #expect(ciphertexts.count == 3, "a different ciphertext each time")
        #expect(f.prekeys.consumed.isEmpty, "a last-resort key stays")
    }

    @available(iOS 26, *)
    @Test("A last-resort key's half is wrapped under its own record ID, not the derived one a bundle names", .ambientTestKeyManager)
    func lastResortUsesOwnID() throws {
        let f = try Fixture()
        // Wrapped under the derived ID instead: the unwrap in the receive path, which uses the record's, can't open it.
        let classical = try f.slots.classical(to: f.prekeys.lastResortPublicKey, id: f.prekeys.lastResortIDString, lastResort: true)
        let derived = try #require(classical.group?.recipients.first?.secrecyContext.prekeyID)
        let derivedID = Data(derived.utf8)
        let wrongIDHalf = try Manager.PrekeySecretsManager.makeKEMHalf(for: f.prekeys.lastResortKey, prekeyID: derivedID)
        f.prekeys.lastResortHalf = PrekeyKEMSeed(sealedSeed: wrongIDHalf.sealedSeed, prekeyID: f.prekeys.lastResortID)
        let bundle = try f.slots.kem(classical, prekey: f.prekeys.lastResortKey, halfPublicKey: wrongIDHalf.publicKey)
        #expect(throws: (any Error).self) { _ = try f.open(bundle) }
    }

    // MARK: Transition

    @available(iOS 26, *)
    @Test("A record holding keys with and without halves opens messages to both", .ambientTestKeyManager)
    func mixedRecord() throws {
        let f = try Fixture()
        _ = try f.open(f.pq)

        let plain = SoftwareHalfPrekeys()   // a key made before the halves existed
        _ = try f.slots.open(try f.slots.classical(to: plain.oneTimePublicKey, id: plain.oneTimeIDString), with: plain)
        #expect(plain.consumed == [plain.oneTimeIDString])
    }
}

// MARK: - Introduction cards (§7.3)

/// Bob's slots to Carol, hand-sealed: Carol holds the pairing's secrets, as she does once Bob's first message has given her
/// `ss2`, and the slot is sealed to a prekey of hers that has a half. The ordinary slot is one hybrid layer; the
/// bootstrap slot is the two layers of `CardBootstrap`, whose outer key is classical whatever the inner key is.
@MainActor
@Suite("PQ forward secrecy — a card conversation's slots (§7.3)", .serialized)
struct PQCardSlotTests {

    private func carol(for slots: Slots) throws -> CardReceiveContext {
        CardReceiveContext(
            role: .carol, keys: SoftwareCardKeys(), agreementBlob: Data(), ownAgreementKey: randomPoint(),
            peerAgreementKey: randomPoint(), peerSigningKey: try slots.senderPublicKey, quantum: secrets, pending: nil
        )
    }

    @available(iOS 26, *)
    private func open(_ bundle: OccultaBundle, _ f: Fixture) throws -> CardSlotOpening {
        try Manager.Crypto(keyManager: f.slots.receiverKM).openCardSlot(
            in: bundle, blind: try #require(bundle.group).blind, senderContactID: "sender",
            card: try self.carol(for: f.slots), prekeys: f.prekeys
        )
    }

    /// `bundle`'s slot as a bootstrap slot: the classical outer layer, and the inner layer sealed under `innerKey`.
    @available(iOS 26, *)
    private func bootstrap(_ bundle: OccultaBundle, _ f: Fixture, kemInner: Bool) throws -> OccultaBundle {
        let envelope = try #require(bundle.group)
        let entry = try #require(envelope.recipients.first)
        let ephemeral = entry.secrecyContext.ephemeralPublicKey
        let prekey = f.prekeys.oneTimeKey
        let ecdh = Manager.Crypto.ecdhOutput(of: try prekey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral)))
        let own = prekey.publicKey.x963Representation
        let classical = try #require(Manager.Key.forwardSecretSessionKey(ecdhOutput: ecdh, ownPublicKey: own, peerMaterial: ephemeral, quantumMaterial: secrets))
        let plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: entry.wrappedPayload), using: classical, authenticating: envelope.blind)

        let outer = try #require(Manager.Key.forwardSecretSessionKey(ecdhOutput: ecdh, ownPublicKey: own, peerMaterial: ephemeral, quantumMaterial: nil))
        var field: Data?
        let inner: SymmetricKey
        if kemInner {
            let encapsulated = try MLKEM1024.PublicKey(rawRepresentation: f.half.publicKey).encapsulate()
            field = encapsulated.encapsulated
            inner = try #require(PQForwardSecrecy.sessionKey(
                ecdhOutput: ecdh, kemSharedSecret: encapsulated.sharedSecret.withUnsafeBytes { Data($0) },
                staticSecrets: (secrets.encapsulatedSecret, secrets.decapsulatedSecret),
                ephemeralPublicKey: ephemeral, prekeyPublicKey: own, kemCiphertext: encapsulated.encapsulated
            ))
        } else {
            inner = classical
        }
        let wrapped = try CardBootstrap.seal(
            payload: plain, mlkemCiphertext: randomBytes(CardBootstrap.mlkemCiphertextCount), outerKey: outer, innerKey: inner, blind: envelope.blind
        )
        return Slots.replacingSlot(of: bundle, with: OccultaBundle.Recipient(
            secrecyContext: entry.secrecyContext, wrappedPayload: wrapped, routingTag: entry.routingTag, kemCiphertext: field
        ))
    }

    /// The classical slot with a card conversation's signature form, and the §3.1 slot made from it.
    @available(iOS 26, *)
    private func cardBundles(_ f: Fixture) throws -> (classical: OccultaBundle, pq: OccultaBundle) {
        let classical = try f.slots.resigned(f.classical, prekey: f.prekeys.oneTimeKey)
        return (classical, try f.slots.kem(classical, prekey: f.prekeys.oneTimeKey, halfPublicKey: f.half.publicKey))
    }

    /// Why a card slot didn't open: the furthest stage any slot reached.
    @available(iOS 26, *)
    private func failure(of bundle: OccultaBundle, _ f: Fixture) -> CardSlotFailure? {
        do { _ = try self.open(bundle, f); return nil }
        catch GroupDecryptError.cardSlotNotOpened(let stage) { return stage }
        catch { return nil }
    }

    @available(iOS 26, *)
    @Test("An ordinary card slot sealed with §3.1 opens, and names the key to consume", .ambientTestKeyManager)
    func ordinarySlotOpens() throws {
        let f = try Fixture()
        let opening = try self.open(try self.cardBundles(f).pq, f)
        #expect(opening.wasBootstrap == false)
        #expect(opening.used == .oneTime(Prekey(id: f.prekeys.oneTimeIDString, contactID: "sender", publicKey: Data())))
    }

    @available(iOS 26, *)
    @Test("An ordinary card slot sealed the old way to a key with a half, the field absent, opens as today", .ambientTestKeyManager)
    func ordinaryClassicalSlotOpens() throws {
        let f = try Fixture()
        #expect(try self.open(try self.cardBundles(f).classical, f).wasBootstrap == false)
    }

    @available(iOS 26, *)
    @Test("Bob's bootstrap slot, K_inner from §3.1, opens: K_outer is the classical key, K_inner the combiner's", .ambientTestKeyManager)
    func bootstrapInnerKey() throws {
        let f = try Fixture()
        let bundle = try self.bootstrap(try self.cardBundles(f).classical, f, kemInner: true)
        let opening = try self.open(bundle, f)
        #expect(opening.wasBootstrap == true)
    }

    @available(iOS 26, *)
    @Test("A bootstrap slot sealed the old way to a key with a half, the field absent, opens as today", .ambientTestKeyManager)
    func bootstrapClassicalInnerKey() throws {
        let f = try Fixture()
        let bundle = try self.bootstrap(try self.cardBundles(f).classical, f, kemInner: false)
        #expect(try self.open(bundle, f).wasBootstrap == true)
    }

    @available(iOS 26, *)
    @Test("A bootstrap slot with its field stripped, or a classical inner key under a ciphertext, doesn't open", .ambientTestKeyManager)
    func bootstrapMismatchFails() throws {
        let f = try Fixture()
        let base = try self.cardBundles(f).classical
        let kem = try self.bootstrap(base, f, kemInner: true)
        #expect(self.failure(of: try f.slots.settingField(nil, of: kem), f) == .innerLayerDidNotOpen,
                "the outer layer opens, and the inner key is the classical one, which isn't K_inner")
        let classical = try self.bootstrap(base, f, kemInner: false)
        #expect(self.failure(of: try f.slots.settingField(randomBytes(1_568), of: classical), f) == .innerLayerDidNotOpen)
    }

    @available(iOS 26, *)
    @Test("A card slot with a wrong-length field, to a key with a half, is unusable", .ambientTestKeyManager)
    func wrongLengthField() throws {
        let f = try Fixture()
        for count in [0, 1_567, 1_569] {
            let bad = try f.slots.settingField(randomBytes(count), of: try self.cardBundles(f).pq)
            #expect(self.failure(of: bad, f) == .unusableSlot, "\(count) bytes")
        }
    }
}

// MARK: - Consumption removes both halves, in one record write (Enclave)

private func secureEnclaveAvailable() -> Bool {
    (try? Manager.Key().createHybridLocalEncryptionKey()) != nil
}

@MainActor
@Suite("PQ forward secrecy — consuming a key with a half (Enclave)", .serialized)
struct PQConsumptionTests {

    @available(iOS 26, *)
    @Test("Opening a §3.1 slot removes the key and its half in the same write; a slot that doesn't open writes nothing",
          .enabled(if: secureEnclaveAvailable()), .ambientTestKeyManager)
    func consumingRemovesBothHalves() throws {
        let pm = Manager.PrekeySecretsManager()
        let blobs = try pm.generateEnclaveKeys(count: 2)
        let ids = [withUnsafeBytes(of: UUID().uuid) { Data($0) }, withUnsafeBytes(of: UUID().uuid) { Data($0) }]
        let halves = try zip(blobs, ids).map { try Manager.PrekeySecretsManager.makeKEMHalf(forBlob: $0, prekeyID: $1) }
        let keys = zip(zip(blobs, ids), halves).map { pair, half in
            PrekeyRecord.OwnKey(id: pair.1, blob: pair.0, publicKey: nil, kemSealedSeed: half.sealedSeed)
        }
        var record = PrekeyRecord.empty
        record.ownBatches = [PrekeyRecord.OwnBatch(id: nil, createdAt: Date(), retiredAt: nil, isPending: false, keys: keys)]

        var writes: [PrekeyRecord] = []
        let prekeys = SenderPrekeys(record: record, legacyKeysDue: false) { writes.append($0.record) }

        let slots = Slots()
        let publicKey = try #require(Manager.PrekeySecretsManager.publicKey(ofBlob: blobs[0]))
        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blobs[0])
        let classical = try slots.classical(to: publicKey, id: PrekeyBookkeeper.uuidString(ids[0]))
        let pq = try slots.kem(classical, prekey: enclaveKey, halfPublicKey: halves[0].publicKey)

        // A slot that doesn't open writes nothing.
        let altered = try slots.settingField(randomBytes(1_568), of: pq)
        #expect(throws: (any Error).self) { _ = try slots.open(altered, with: prekeys) }
        #expect(writes.isEmpty)
        #expect(prekeys.record == record)

        // One that does removes the key and its half together, in a single write.
        _ = try slots.open(pq, with: prekeys)
        #expect(writes.count == 1)
        let after = try #require(writes.first)
        let stored = PropertyListEncoder().then { $0.outputFormat = .binary }
        let bytes = try stored.encode(after)
        #expect(bytes.range(of: halves[0].sealedSeed) == nil && bytes.range(of: blobs[0]) == nil, "neither half is left")
        #expect(bytes.range(of: halves[1].sealedSeed) != nil && bytes.range(of: blobs[1]) != nil, "the other key keeps both")
        #expect(after.ownBatches.first?.keys.count == 1)
    }
}

private extension PropertyListEncoder {
    func then(_ configure: (PropertyListEncoder) -> Void) -> PropertyListEncoder { configure(self); return self }
}
