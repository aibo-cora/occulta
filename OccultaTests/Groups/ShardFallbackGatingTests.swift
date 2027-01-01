//
//  ShardFallbackGatingTests.swift
//  OccultaTests
//
//  Regression coverage for the fallback-vs-forward-secrecy handling of shard-
//  protocol fields (shardOperations / custodyManifest; expectedShards was removed with
//  implicit revoke, bugs.md Bug 141):
//
//  1. Sender side (ContactManager.encryptBundle, single-recipient / ephemeral
//     group-envelope path): custodyManifest must be dropped
//     alongside shardOperations whenever no prekey is available for this send —
//     not just shardOperations, which is what the code checked before this fix.
//
//  2. Receiver side (ContactManager.openGroup / decryptSealed): even if a sender
//     ignores the rule above (stale build, or a crafted/malicious bundle), the
//     receiver must independently strip shard-protocol content whenever the
//     specific slot it decrypted used the long-term-key fallback path, since
//     that content requires forward secrecy by design.
//

import Testing
import Foundation
import CryptoKit
import SwiftData
@testable import Occulta
@testable import OccultaFormats

/// True when this host can derive the real hybrid local DB key. False on GitHub-hosted CI
/// runners, which are VMs with no Secure Enclave. Tests gated on this report as *skipped*
/// rather than silently passing, so the size of the untested surface stays visible.
private func secureEnclaveAvailable() -> Bool {
    (try? Manager.Key().createHybridLocalEncryptionKey()) != nil
}


// MARK: - Helpers

@MainActor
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
    let security  = Manager.Security(modelContainer: container, keyManager: TestKeyManager())
    return ContactManager(modelContainer: container, security: security)
}

private func makeSignedShardAttr(signer: TestKeyManager) throws -> SignedAttribute {
    let attrID    = UUID()
    let createdAt = Date()
    let value     = Data((0..<33).map { _ in UInt8.random(in: .min ... .max) })
    let payload   = SignedAttribute.signingPayload(
        id: attrID, category: .shard, value: value, entryID: nil, createdAt: createdAt, expiresAt: nil
    )
    return SignedAttribute(
        id: attrID, label: "vault-shard", value: value, category: .shard,
        signature: try signer.signData(payload), createdAt: createdAt, expiresAt: nil, entryID: nil
    )
}

/// The synthetic ML-KEM material `makeRecipient(hasQuantumMaterial: true)` stores
/// on the profile. Both sides of the long-term hybrid derivation are symmetric
/// (`sorted(ML-KEM secrets)` in the IKM, `XOR(peerPub, ourPub)` as the salt), so a
/// test holding these same values rederives the recipient's wrapping key exactly
/// as the recipient device would.
@MainActor
private func syntheticQuantumMaterial() -> QuantumKeyMaterial {
    QuantumKeyMaterial(
        encapsulatedSecret: Data(count: 32), decapsulatedSecret: Data(count: 32),
        ourCiphertext: Data(count: 32), peerCiphertext: Data(count: 32)
    )
}

/// A contact profile whose public key belongs to a live `TestKeyManager` we keep
/// around, so the test can decrypt `encryptBundle`'s output exactly as the real
/// recipient device would. `encryptBundle` always seals via the app's own
/// default `Manager.Crypto()` (the device identity, from `Manager.Ambient`), so
/// only the recipient side needs a controllable key manager here. Tests that read
/// "our" identity take it from `Manager.Ambient` too, so it matches what sealed.
@MainActor
private func makeRecipient(
    identifier: String,
    contactManager: ContactManager,
    capability: OccultaBundle.Version,
    hasPrekey: Bool,
    prekey: HeldPrekey? = nil,
    hasQuantumMaterial: Bool = false
) throws -> (profile: Contact.Profile, km: TestKeyManager)? {
    let recipientKM = TestKeyManager()
    let realCrypto  = Manager.Crypto()
    guard let encryptedKey = try realCrypto.encrypt(data: try recipientKM.retrieveIdentity()) else {
        return nil
    }

    var encryptedQuantum: Data? = nil
    if hasQuantumMaterial {
        guard let encoded = try? JSONEncoder().encode(syntheticQuantumMaterial()) else { return nil }
        encryptedQuantum = try realCrypto.encrypt(data: encoded)
    }

    let profile = Contact.Profile(
        identifier: identifier, givenName: "", familyName: "", middleName: "",
        nickname: "", organizationName: "", departmentName: "", jobTitle: ""
    )
    profile.contactPublicKeys = [Contact.Profile.Key(
        material: encryptedKey, owner: Data(), date: Data(), quantumKeyMaterialEncrypted: encryptedQuantum
    )]
    if let byte = capability.wireByte {
        profile.maxBundleVersion = try realCrypto.encrypt(data: Data([byte]))
    }

    if hasPrekey {
        // Fake EC point (not a real SE keypair) -- only its *presence* matters for
        // the gating logic under test, matching GroupShardGatingTests' own approach. A test that opens the
        // bundle passes `prekey`, whose private half it holds.
        let prekeyPublicKey = try prekey?.publicKey ?? TestKeyManager().retrieveIdentity()
        var record = PrekeyRecord.empty
        record.inboundBatches = [.init(id: nil, keys: [.init(id: prekey?.id ?? UUID().uuidString, publicKey: prekeyPublicKey)])]
        profile.prekeyRecordEncrypted = try PrekeyRecordCodec().encode(record).encrypt()
    }

    try contactManager.insertProfile(profile)
    return (profile, recipientKM)
}

/// What `encoded`, a one-to-one bundle we sent, carries, opened as its recipient would with the one-time `prekey`.
/// Read from the inside: the body is filled to a fixed size, so the bundle's length doesn't show a dropped field.
@MainActor
private func openForwardSecret(
    _ encoded: Data, as recipientKM: TestKeyManager, prekey: HeldPrekey
) throws -> OccultaBundle.SealedPayload {
    let bundle = try OccultaBundle.decoded(from: encoded)
    let crypto = Manager.Crypto(keyManager: recipientKM)
    let (slot, _, mode) = try crypto.findAndOpenRecipientSlot(
        in: bundle, blind: try #require(bundle.group).blind, senderContactID: "self",
        senderPublicKey: try Manager.Ambient.keyManager.retrieveIdentity(), quantumMaterial: nil, prekeys: prekey
    )
    #expect(mode == .forwardSecret || mode == .forwardSecretNoPQ)
    return try WireHandle.decode(payload: try crypto.openGroupCiphertext(bundle, using: SymmetricKey(data: slot.sessionKey)))
}

/// Registers a `Contact.Profile` for `senderKM`'s identity in `contactManager`'s
/// store, so `ContactManager.openGroup`/`decryptSealed` (called with `ownerID:`)
/// can resolve the sender's key material without a fingerprint scan.
@MainActor
private func registerSender(_ senderKM: TestKeyManager, identifier: String, in contactManager: ContactManager) throws {
    let realCrypto = Manager.Crypto()
    guard let encryptedKey = try realCrypto.encrypt(data: try senderKM.retrieveIdentity()) else {
        throw TestSetupError.seUnavailable
    }
    let profile = Contact.Profile(
        identifier: identifier, givenName: "", familyName: "", middleName: "",
        nickname: "", organizationName: "", departmentName: "", jobTitle: ""
    )
    profile.contactPublicKeys = [Contact.Profile.Key(
        material: encryptedKey, owner: Data(), date: Data(), quantumKeyMaterialEncrypted: nil
    )]
    try contactManager.insertProfile(profile)
}

private enum TestSetupError: Error { case seUnavailable }

/// A one-time prekey whose private half the test holds, so it can open what was sealed to it.
private final class HeldPrekey: PrekeyPrivateKeys {
    let id = UUID().uuidString
    let privateKey: SecKey
    let publicKey: Data

    init() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256
        ]
        self.privateKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        self.publicKey  = try #require(SecKeyCopyPublicKey(self.privateKey).flatMap { SecKeyCopyExternalRepresentation($0, nil) as Data? })
    }

    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey? {
        prekeyID == self.id ? .keychain(self.privateKey) : nil
    }
    func consume(prekeyID: String, contactID: String) {}
    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)? { nil }
}

// MARK: - 1. Sender side — ContactManager.encryptBundle

@Suite("encryptBundle — shard-protocol fallback gate")
@MainActor struct EncryptBundleShardFallbackTests {

    @Test("no prekey available: custodyManifest is dropped even with no real shardOperations", .ambientTestKeyManager)
    func fallbackDropsManifestWithoutShardOps() throws {
        let cm = try makeContactManager()
        let (_, recipientKM) = try #require(try makeRecipient(
            identifier: "alice", contactManager: cm, capability: .groupCapable, hasPrekey: false
        ))

        let encoded = try cm.encryptBundle(
            basket: Basket(files: []),
            for: "alice",
            shardOperations: nil,
            custodyManifest: [UUID()]
        )

        let bundle = try OccultaBundle.decoded(from: encoded)
        #expect(bundle.group != nil, "1.9.0+ contact must still use the group-envelope format")

        let senderPub        = try Manager.Ambient.keyManager.retrieveIdentity()
        let recipientCrypto  = Manager.Crypto(keyManager: recipientKM)
        let (recipientPayload, _, mode) = try recipientCrypto.findAndOpenRecipientSlot(
            in: bundle, blind: bundle.group!.blind,
            senderContactID: "self", senderPublicKey: senderPub,
            quantumMaterial: nil, prekeys: Manager.PrekeySecretsManager()
        )
        #expect(mode == .longTermFallback || mode == .longTermNoPQ, "no prekey available -> must use fallback mode")

        let sessionKey  = SymmetricKey(data: recipientPayload.sessionKey)
        let payloadData = try recipientCrypto.openGroupCiphertext(bundle, using: sessionKey)
        let sealed      = try WireHandle.decode(payload: payloadData)

        #expect(sealed.custodyManifest == nil, "custodyManifest must not ride the fallback (non-FS) path")
    }

    @Test("no prekey available: shardOperations and custodyManifest are dropped together", .ambientTestKeyManager)
    func fallbackDropsBothShardFields() throws {
        let cm = try makeContactManager()
        // A real .distribute attribute sets isCarryingShard, which sends encryptBundle
        // through resolveKeyMaterial(requireQuantum: true) -- hence the ML-KEM material
        // on the recipient. That only selects the hybrid variant of the *long-term*
        // derivation, which is symmetric on both sides, so the bundle stays openable
        // here with syntheticQuantumMaterial() (unlike the FS path, whose one-time
        // prekey private half this fixture does not hold -- see
        // forwardSecretPathPreservesManifest).
        let (_, recipientKM) = try #require(try makeRecipient(
            identifier: "bob", contactManager: cm, capability: .groupCapable,
            hasPrekey: false, hasQuantumMaterial: true
        ))

        let op = OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: TestKeyManager()))

        let encoded = try cm.encryptBundle(
            basket: Basket(files: []),
            for: "bob",
            shardOperations: [op],
            custodyManifest: [UUID()]
        )

        let bundle = try OccultaBundle.decoded(from: encoded)
        #expect(bundle.group != nil, "1.9.0+ contact must still use the group-envelope format")

        let senderPub       = try Manager.Ambient.keyManager.retrieveIdentity()
        let recipientCrypto = Manager.Crypto(keyManager: recipientKM)
        let (recipientPayload, _, mode) = try recipientCrypto.findAndOpenRecipientSlot(
            in: bundle, blind: bundle.group!.blind,
            senderContactID: "self", senderPublicKey: senderPub,
            quantumMaterial: syntheticQuantumMaterial(), prekeys: Manager.PrekeySecretsManager()
        )
        #expect(mode == .longTermFallback, "no prekey available, ML-KEM on file -> hybrid fallback mode")

        let sessionKey  = SymmetricKey(data: recipientPayload.sessionKey)
        let payloadData = try recipientCrypto.openGroupCiphertext(bundle, using: sessionKey)
        let sealed      = try WireHandle.decode(payload: payloadData)

        #expect(sealed.shardOperations == nil, "shardOperations must not ride the fallback (non-FS) path")
        #expect(sealed.custodyManifest == nil, "custodyManifest must not ride the fallback (non-FS) path")
    }

    @Test("prekey available: custodyManifest is NOT stripped (control — fix isn't over-broad)", .ambientTestKeyManager)
    func forwardSecretPathPreservesManifest() throws {
        let cm     = try makeContactManager()
        let prekey = try HeldPrekey()
        let (_, recipientKM) = try #require(try makeRecipient(
            identifier: "carol", contactManager: cm, capability: .groupCapable, hasPrekey: true, prekey: prekey
        ))
        let manifest = [UUID(), UUID(), UUID()]

        let encoded = try cm.encryptBundle(
            basket: Basket(files: []), for: "carol",
            shardOperations: nil, custodyManifest: manifest
        )

        let sealed = try openForwardSecret(encoded, as: recipientKM, prekey: prekey)
        #expect(sealed.custodyManifest.map { Array($0.prefix(3)) } == manifest, "the manifest must travel on the FS path")
    }
}

/// Bug 162: a trustee's manifest lists every piece it holds for the owner, one per owner depth
/// with a backup. The bundle's own length no longer shows it, since the body is filled to a fixed size
/// (`BundlePadding`), so this measures the payload inside, without that filler.
@Suite("encryptBundle — custody manifest padding (Bug 162)")
@MainActor struct EncryptBundleManifestPaddingTests {

    /// One encoded ID's worth: a UUID string, its quotes and a comma in the payload's JSON.
    private let encodedIDSize = 39

    private func encodedSize(manifestCount: Int) throws -> Int {
        let cm     = try makeContactManager()
        let prekey = try HeldPrekey()
        let (_, recipientKM) = try #require(try makeRecipient(
            identifier: "dave", contactManager: cm, capability: .groupCapable, hasPrekey: true, prekey: prekey
        ))
        let encoded = try cm.encryptBundle(
            basket: Basket(files: []), for: "dave",
            shardOperations: nil, custodyManifest: (0..<manifestCount).map { _ in UUID() }
        )
        return try WireHandle.encode(payload: try openForwardSecret(encoded, as: recipientKM, prekey: prekey)).count
    }

    @Test("A trustee holding nothing, one piece or three for the owner sends payloads of the same size", .ambientTestKeyManager)
    func sizeIndependentOfPieceCount() throws {
        let none  = try self.encodedSize(manifestCount: 0)
        let one   = try self.encodedSize(manifestCount: 1)
        let three = try self.encodedSize(manifestCount: 3)
        // Within less than one ID.
        #expect(abs(one - none) < self.encodedIDSize)
        #expect(abs(three - none) < self.encodedIDSize)
    }

    @Test("Above the floor the manifest steps up a tier (control: the measurement sees the manifest)", .ambientTestKeyManager)
    func aboveFloorStepsUp() throws {
        let floor = try self.encodedSize(manifestCount: ContactManager.custodyManifestFloor)
        let above = try self.encodedSize(manifestCount: ContactManager.custodyManifestFloor + 1)
        #expect(above - floor > ContactManager.custodyManifestFloor * self.encodedIDSize / 2)
    }
}

// MARK: - 2. Receiver side — ContactManager.openGroup / decryptSealed

// Gated on a real Enclave, not `.ambientTestKeyManager`: receiving a fallback message
// with no pending batch makes the receive path generate a fresh prekey batch through
// `PrekeySecretsManager`, whose private keys are created in the Enclave.
@Suite("openGroup / decryptSealed — receiver strips shard content on fallback slot")
@MainActor struct ReceiverShardFallbackTests {

    @Test("openGroup drops per-recipient shard content when this recipient's own slot used fallback, regardless of what the sender sent", .enabled(if: secureEnclaveAvailable()))
    func openGroupStripsOnFallbackSlot() throws {
        let cm       = try makeContactManager()
        let senderKM = TestKeyManager()
        try registerSender(senderKM, identifier: "sender", in: cm)

        // "Self" (the party decrypting) is always the app's own default identity --
        // openGroup() hardcodes Manager.Crypto() (Manager.Key()) internally.
        let selfPub = try Manager.Key().retrieveIdentity()

        let realOp = OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: senderKM))
        let recipient = GroupRecipient(
            publicKey: selfPub, quantumMaterial: nil,
            contactPrekey: nil,   // no prekey -> this slot seals via longTermFallback
            pendingBatch: nil,
            shardOperations: [realOp]
        )

        let bundle = try Manager.Crypto(keyManager: senderKM).seal(
            message: Data("hi".utf8), groupID: UUID(), recipients: [recipient]
        )

        let result = try cm.openGroup(bundle: bundle, ownerID: "sender")

        #expect(result.recipientShardOperations == nil, "shard ops must be dropped when this recipient's slot used the fallback path")
        #expect(result.recipientCustodyManifest == nil, "custody manifest must be dropped when this recipient's slot used the fallback path")
    }

    /// Bug 164: a one-to-one bundle carries its piece operations and manifest in the shared payload, which the caller
    /// falls back to when the per-recipient fields are empty. They must go on a fallback slot too.
    @Test("openGroup drops a one-to-one bundle's shared piece operations and manifest on a fallback slot", .enabled(if: secureEnclaveAvailable()))
    func openGroupStripsSharedOnFallbackSlot() throws {
        let cm       = try makeContactManager()
        let senderKM = TestKeyManager()
        try registerSender(senderKM, identifier: "sender", in: cm)
        let selfPub  = try Manager.Key().retrieveIdentity()

        let realOp = OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: senderKM))
        let bundle = try Manager.Crypto(keyManager: senderKM).seal(
            sealedPayload: OccultaBundle.SealedPayload(
                message: Data("hi".utf8), shardOperations: [realOp], custodyManifest: [UUID()]
            ),
            groupID:    UUID(),
            recipients: [GroupRecipient(publicKey: selfPub, quantumMaterial: nil, contactPrekey: nil, pendingBatch: nil)]
        )

        let result = try cm.openGroup(bundle: bundle, ownerID: "sender")

        #expect(result.sealed.shardOperations == nil)
        #expect(result.sealed.custodyManifest == nil)
        #expect(result.sealed.message == Data("hi".utf8), "the message itself still opens")
    }

    @Test("decryptSealed drops shard content on the legacy single-recipient path when the bundle used fallback", .enabled(if: secureEnclaveAvailable()))
    func decryptSealedStripsOnFallback() throws {
        let cm       = try makeContactManager()
        let senderKM = TestKeyManager()
        try registerSender(senderKM, identifier: "sender", in: cm)

        let selfPub = try Manager.Key().retrieveIdentity()

        let sealedPayload = OccultaBundle.SealedPayload(
            message: Data("hi".utf8),
            shardOperations: [OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: senderKM))],
            custodyManifest: [UUID()]
        )
        let encodedPayload = try WireHandle.encode(payload: sealedPayload)

        let bundle = try Manager.Crypto(keyManager: senderKM).seal(
            message: encodedPayload,
            contactPrekey: nil,   // no prekey -> longTermFallback
            recipientMaterial: selfPub,
            quantumMaterial: nil,
            version: .v4
        )

        let (sealed, ownerID) = try cm.decryptSealed(bundle: bundle)

        #expect(ownerID == "sender")
        #expect(sealed.shardOperations == nil, "shardOperations must be dropped on a fallback bundle")
        #expect(sealed.custodyManifest == nil, "custodyManifest must be dropped on a fallback bundle")
    }
}

/// Bug 175: `custodyManifestCount` comes off the wire as an unchecked `Int`, and `prefix(_:)` traps on a negative one.
///
/// Through `ContactManager.receivedManifest`, the function `openGroup` calls, not through `openGroup`: the payload
/// is decoded from JSON, because this build never seals `shardMetadataAttempted: true` and so no sealed bundle can
/// carry it. The count a paired contact controls is the one that matters, and it enters here.
@Suite("openGroup — a hostile custodyManifestCount (Bug 175)")
@MainActor struct ReceivedManifestTests {

    private let ids = [UUID(), UUID(), UUID()]

    private func payload(count: Int, attempted: Bool = true) throws -> OccultaBundle.RecipientPayload {
        let json = """
        {"sessionKey":"aGVsbG8=","custodyManifest":[\(self.ids.map { "\"\($0.uuidString)\"" }.joined(separator: ","))],
         "custodyManifestCount":\(count),"shardMetadataAttempted":\(attempted)}
        """
        return try JSONDecoder().decode(OccultaBundle.RecipientPayload.self, from: Data(json.utf8))
    }

    @Test("A negative count is dropped instead of trapping", arguments: [-1, -3, Int.min])
    func negativeCountIsNil(count: Int) throws {
        let payload = try self.payload(count: count)
        #expect(payload.custodyManifestCount == count, "the decoder still accepts it; the receiver is what must cope")
        #expect(ContactManager.receivedManifest(payload, isFallback: false) == nil)
    }

    @Test("A count inside the manifest returns that many IDs (control)")
    func inRangeCount() throws {
        #expect(ContactManager.receivedManifest(try self.payload(count: 2), isFallback: false) == Array(self.ids.prefix(2)))
    }

    @Test("A zero count is still an empty list, the loss-detection signal, not nil")
    func zeroCountIsEmptyList() throws {
        #expect(ContactManager.receivedManifest(try self.payload(count: 0), isFallback: false) == [])
    }

    @Test("A count past the end returns the whole manifest")
    func oversizedCount() throws {
        #expect(ContactManager.receivedManifest(try self.payload(count: 1_000), isFallback: false) == self.ids)
    }

    @Test("Not attempted, or a fallback slot, returns nil whatever the count")
    func notAttemptedOrFallbackIsNil() throws {
        #expect(ContactManager.receivedManifest(try self.payload(count: 2, attempted: false), isFallback: false) == nil)
        #expect(ContactManager.receivedManifest(try self.payload(count: 2), isFallback: true) == nil)
    }
}

// MARK: - 3. Prekey batch rides with a piece (Bug 152)
//
// A queued piece goes with every direct message until the trustee confirms it, and the
// trustee confirms only in a forward-secret reply. `encryptBundle` used to leave the
// pending prekey batch off any message carrying a piece, so once the trustee had used up
// our prekeys they never got more: every reply fell back, dropped its manifest, and the
// piece stayed queued forever.

/// A pending outbound batch of `count` prekeys, stored on `profile` as `encryptBundle` finds it.
///
/// Its keys carry stored public keys and no blobs, the shape of a batch carried over from before stage 1, so
/// sending needs no Enclave: a blob's public key would be derived through one, which these tests run without.
@MainActor
private func storePendingBatch(count: Int, on profile: Contact.Profile) throws -> PrekeyBookkeeper.OutboundBatch {
    let keys = try (0..<count).map { _ in
        PrekeyRecord.OwnKey(id: withUnsafeBytes(of: UUID().uuid) { Data($0) }, blob: nil,
                            publicKey: try TestKeyManager().retrieveIdentity())
    }
    var record = PrekeyRecord.empty
    record.ownBatches = [PrekeyRecord.OwnBatch(
        id: Data((0..<16).map { _ in .random(in: .min ... .max) }), createdAt: Date(), retiredAt: nil,
        isPending: true, keys: keys
    )]
    profile.prekeyRecordEncrypted = try PrekeyRecordCodec().encode(record).encrypt()
    return try #require(PrekeyBookkeeper().pendingBatch(in: record, publicKeyOfBlob: { _ in nil }, publicKeyOfKEM: { _ in nil }))
}

/// A 1.9.0+ contact whose key material is `publicKey`, with the synthetic ML-KEM material,
/// so a bundle carrying a piece can be sealed to it and opened on the long-term path.
@MainActor
private func insertContact(
    identifier: String, publicKey: Data, in contactManager: ContactManager
) throws -> Contact.Profile {
    let realCrypto = Manager.Crypto()
    guard let encryptedKey = try realCrypto.encrypt(data: publicKey),
          let encryptedQuantum = try realCrypto.encrypt(data: try JSONEncoder().encode(syntheticQuantumMaterial()))
    else { throw TestSetupError.seUnavailable }
    let profile = Contact.Profile(
        identifier: identifier, givenName: "", familyName: "", middleName: "",
        nickname: "", organizationName: "", departmentName: "", jobTitle: ""
    )
    profile.contactPublicKeys = [Contact.Profile.Key(
        material: encryptedKey, owner: Data(), date: Data(), quantumKeyMaterialEncrypted: encryptedQuantum
    )]
    if let byte = OccultaBundle.Version.groupCapable.wireByte {
        profile.maxBundleVersion = try realCrypto.encrypt(data: Data([byte]))
    }
    try contactManager.insertProfile(profile)
    return profile
}

@Suite("encryptBundle — the pending prekey batch rides with a piece (Bug 152)")
@MainActor struct PieceCarriesPrekeyBatchTests {

    @Test("A message carrying a piece also carries the pending batch", .ambientTestKeyManager)
    func pieceCarriesBatch() throws {
        let cm = try makeContactManager()
        let recipientKM = TestKeyManager()
        let trustee = try insertContact(identifier: "trustee", publicKey: try recipientKM.retrieveIdentity(), in: cm)
        let batch   = try storePendingBatch(count: 15, on: trustee)

        let op = OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: TestKeyManager()))
        let encoded = try cm.encryptBundle(basket: Basket(files: []), for: "trustee", shardOperations: [op])

        // No prekey from the trustee, so this opens on the long-term path, which the fixture can derive.
        let bundle = try OccultaBundle.decoded(from: encoded)
        let (recipientPayload, _, _) = try Manager.Crypto(keyManager: recipientKM).findAndOpenRecipientSlot(
            in: bundle, blind: try #require(bundle.group).blind,
            senderContactID: "self", senderPublicKey: try Manager.Ambient.keyManager.retrieveIdentity(),
            quantumMaterial: syntheticQuantumMaterial(), prekeys: Manager.PrekeySecretsManager()
        )

        let delivered = try #require(recipientPayload.prekeyBatch)
        #expect(delivered.prekeys == batch.prekeys)
        #expect(delivered.generatedAt == batch.generatedAt)
        #expect(delivered.id == batch.id)
    }

    /// Gated on a real Enclave: `openGroup` on the trustee side generates a fresh prekey batch
    /// through `PrekeySecretsManager`, as `ReceiverShardFallbackTests` explains.
    @Test("The trustee's device stores the batch that came with the piece", .enabled(if: secureEnclaveAvailable()))
    func trusteeStoresBatch() throws {
        // Both ends are this device's own identity: the owner seals to it, and a second
        // store, holding the owner as a contact under the same key, opens it.
        let selfPub = try Manager.Key().retrieveIdentity()

        let ownerSide = try makeContactManager()
        let trustee   = try insertContact(identifier: "trustee", publicKey: selfPub, in: ownerSide)
        let batch     = try storePendingBatch(count: 15, on: trustee)

        let trusteeSide = try makeContactManager()
        let owner       = try insertContact(identifier: "owner", publicKey: selfPub, in: trusteeSide)
        let inboundCount = { try trusteeSide.prekeyRecord(for: owner).inboundBatches.reduce(0) { $0 + $1.keys.count } }
        #expect(try inboundCount() == 0, "precondition: the trustee has used up the owner's prekeys")

        let op = OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: TestKeyManager()))
        let encoded = try ownerSide.encryptBundle(basket: Basket(files: []), for: "trustee", shardOperations: [op])

        _ = try trusteeSide.openGroup(bundle: try OccultaBundle.decoded(from: encoded), ownerID: "owner")

        #expect(try inboundCount() == batch.prekeys.count,
                "the trustee can now reply forward-secret, so its manifest is no longer dropped")
    }
}

// MARK: - 4. Out of one-time keys: the contact's last-resort key (prekey continuity stage 2)

@Suite("encryptBundle — out of one-time keys, the contact's last-resort key (stage 2)")
@MainActor struct SendToLastResortTests {

    /// A 1.9.0+ trustee holding none of our one-time keys from them, only their last-resort key.
    private func trusteeWithOnlyLastResort(in cm: ContactManager) throws -> (TestKeyManager, SoftwareLastResort) {
        let recipientKM = TestKeyManager()
        let trustee = try insertContact(identifier: "trustee", publicKey: try recipientKM.retrieveIdentity(), in: cm)
        let lastResort = try SoftwareLastResort()
        var record = PrekeyRecord.empty
        record.inboundLastResort = PrekeyRecord.InboundKey(id: lastResort.keyID, publicKey: lastResort.publicKey)
        trustee.prekeyRecordEncrypted = try PrekeyRecordCodec().encode(record).encrypt()
        return (recipientKM, lastResort)
    }

    private func open(
        _ encoded: Data, as recipientKM: TestKeyManager, with lastResort: SoftwareLastResort
    ) throws -> (bundle: OccultaBundle, used: InboundPrekeyUse, mode: OccultaBundle.Mode, sealed: OccultaBundle.SealedPayload) {
        let bundle = try OccultaBundle.decoded(from: encoded)
        let recipientCrypto = Manager.Crypto(keyManager: recipientKM)
        let (payload, used, mode) = try recipientCrypto.findAndOpenRecipientSlot(
            in: bundle, blind: try #require(bundle.group).blind,
            senderContactID: "self", senderPublicKey: try Manager.Ambient.keyManager.retrieveIdentity(),
            quantumMaterial: syntheticQuantumMaterial(), prekeys: lastResort
        )
        let sealed = try WireHandle.decode(
            payload: try recipientCrypto.openGroupCiphertext(bundle, using: SymmetricKey(data: payload.sessionKey))
        )
        return (bundle, used, mode, sealed)
    }

    @Test("Sealed forward-secret to the last-resort key, under a derived prekey ID, which stays held", .ambientTestKeyManager)
    func sealsToLastResort() throws {
        let cm = try makeContactManager()
        let (recipientKM, lastResort) = try self.trusteeWithOnlyLastResort(in: cm)

        let opened = try self.open(
            try cm.encryptBundle(basket: Basket(files: []), for: "trustee"), as: recipientKM, with: lastResort
        )

        #expect(opened.used == .lastResort(keyID: lastResort.keyID))
        #expect(opened.mode == .forwardSecret, "not the long-term path")
        let prekeyID = try #require(opened.bundle.group?.recipients.first?.secrecyContext.prekeyID)
        #expect(prekeyID != lastResort.keyID, "the key's own ID never goes in the clear")
        let held = try #require(try cm.fetchContact(by: "trustee"))
        #expect(try cm.prekeyRecord(for: held).inboundLastResort?.id == lastResort.keyID, "not removed by use")
    }

    @Test("Two messages to the same last-resort key carry different prekey IDs", .ambientTestKeyManager)
    func prekeyIDsDiffer() throws {
        let cm = try makeContactManager()
        let (recipientKM, lastResort) = try self.trusteeWithOnlyLastResort(in: cm)

        let ids = try (0..<2).map { _ in
            try #require(try self.open(
                try cm.encryptBundle(basket: Basket(files: []), for: "trustee"), as: recipientKM, with: lastResort
            ).bundle.group?.recipients.first?.secrecyContext.prekeyID)
        }
        #expect(ids[0] != ids[1])
    }

    @Test("A group message to a member out of one-time keys goes to their last-resort key", .ambientTestKeyManager)
    func groupSendUsesLastResort() throws {
        let cm = try makeContactManager()
        let (recipientKM, lastResort) = try self.trusteeWithOnlyLastResort(in: cm)
        let group = try cm.createGroup(name: "G")
        try group.addMember("trustee", atDepth: 0)

        let opened = try self.open(
            try cm.encryptGroupBundle(basket: Basket(files: []), groupID: try #require(group.readID())),
            as: recipientKM, with: lastResort
        )

        #expect(opened.used == .lastResort(keyID: lastResort.keyID))
        #expect(opened.bundle.group?.recipients.first?.secrecyContext.prekeyID != lastResort.keyID)
    }

    /// D5: a last-resort bundle opens again on every redelivery, so a piece operation riding one could be replayed.
    @Test("A piece and a manifest don't ride a last-resort key", .ambientTestKeyManager)
    func noShardContentOnLastResort() throws {
        let cm = try makeContactManager()
        let (recipientKM, lastResort) = try self.trusteeWithOnlyLastResort(in: cm)
        let op = OccultaBundle.ShardOperation(kind: .distribute, attribute: try makeSignedShardAttr(signer: TestKeyManager()))

        let opened = try self.open(
            try cm.encryptBundle(basket: Basket(files: []), for: "trustee", shardOperations: [op], custodyManifest: [UUID()]),
            as: recipientKM, with: lastResort
        )

        #expect(opened.used == .lastResort(keyID: lastResort.keyID))
        #expect(opened.sealed.shardOperations == nil)
        #expect(opened.sealed.custodyManifest == nil)
    }
}

