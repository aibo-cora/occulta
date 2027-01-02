//
//  CardSlotFieldsTests.swift
//  OccultaTests
//
//  A card conversation's slot has the same fields and the same length as an ordinary contact's (`SPEC.md` §3, §4.3).
//  Software keys throughout, so it runs anywhere.
//

import Testing
import Foundation
import CryptoKit
@testable import Occulta
@testable import OccultaFormats

private struct NoPrekeys: PrekeyPrivateKeys {
    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey? { nil }
    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)? { nil }
    func consume(prekeyID: String, contactID: String) {}
}

@MainActor
@Suite("Card slots carry the fields of an ordinary slot (SPEC §3, §4.3)", .serialized)
struct CardSlotFieldsTests {

    /// Which slot of a card conversation to build.
    enum Kind: CaseIterable {
        case carolBootstrap, bobBootstrap, forwardSecret, longTerm
    }

    private let keys = SoftwareCardKeys()
    private let senderAgreement: (publicKey: Data, blob: Data)
    private let senderSigning: (publicKey: Data, blob: Data)
    private let peerAgreement: (publicKey: Data, blob: Data)
    private let secrets = QuantumKeyMaterial(
        encapsulatedSecret: randomBytes(32), decapsulatedSecret: randomBytes(32), ourCiphertext: Data(), peerCiphertext: Data()
    )
    private let prekey = Prekey(
        id: UUID().uuidString, contactID: "peer", publicKey: P256.KeyAgreement.PrivateKey().publicKey.x963Representation
    )

    init() throws {
        self.senderAgreement = try self.keys.makeAgreementKey()
        self.senderSigning = try self.keys.makeSigningKey()
        self.peerAgreement = try self.keys.makeAgreementKey()
    }

    private func seal(prekey: Prekey?, card: CardSlot?) throws -> OccultaBundle {
        try Manager.Crypto(keyManager: TestKeyManager()).seal(
            sealedPayload: OccultaBundle.SealedPayload(message: Data("hi".utf8)), groupID: UUID(),
            recipients: [GroupRecipient(
                publicKey: self.peerAgreement.publicKey, quantumMaterial: self.secrets, contactPrekey: prekey, pendingBatch: nil,
                prefixesEphemeralSignature: true, card: card
            )],
            senderIdentity: card?.ownAgreementKey
        )
    }

    private func cardBundle(_ kind: Kind) throws -> OccultaBundle {
        let ciphertext = randomBytes(CardBootstrap.mlkemCiphertextCount)
        let bootstrap: CardSlot.Bootstrap? = switch kind {
        case .carolBootstrap:
            .carol(ss1: randomBytes(32), ct1: ciphertext, introduction: CardIntroduction(
                agreementKey: self.senderAgreement.publicKey, signingKey: self.senderSigning.publicKey,
                mlkemEncapsulationKey: randomBytes(1_568), signature: randomBytes(71)
            ))
        case .bobBootstrap:
            .bob(ct2: ciphertext)
        case .forwardSecret, .longTerm:
            nil
        }
        return try self.seal(
            prekey: kind == .bobBootstrap || kind == .forwardSecret ? self.prekey : nil,
            card: CardSlot(
                keys: self.keys, agreementBlob: self.senderAgreement.blob, signingBlob: self.senderSigning.blob,
                ownAgreementKey: self.senderAgreement.publicKey, bootstrap: bootstrap
            )
        )
    }

    private func slot(_ bundle: OccultaBundle) throws -> OccultaBundle.Recipient {
        try #require(bundle.group?.recipients.first)
    }

    /// The JSON keys a reader of the file sees in the slot.
    private func visibleFields(_ slot: OccultaBundle.Recipient) throws -> Set<String> {
        Set(try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(slot)) as? [String: Any]).keys)
    }

    private func open(_ bundle: OccultaBundle) throws -> CardSlotOpening {
        try Manager.Crypto(keyManager: TestKeyManager()).openCardSlot(
            in: bundle, blind: try #require(bundle.group).blind, senderContactID: "peer",
            card: CardReceiveContext(
                role: .carol, keys: self.keys, agreementBlob: self.peerAgreement.blob, ownAgreementKey: self.peerAgreement.publicKey,
                peerAgreementKey: self.senderAgreement.publicKey, peerSigningKey: self.senderSigning.publicKey,
                quantum: self.secrets, pending: nil
            ),
            prekeys: NoPrekeys()
        )
    }

    @Test("Every card slot has exactly the visible fields of an ordinary one, with a tag of the same size", arguments: Kind.allCases)
    func visibleFieldsMatch(_ kind: Kind) throws {
        let card = try self.slot(self.cardBundle(kind))
        let ordinary = try self.slot(self.seal(prekey: kind == .longTerm ? nil : self.prekey, card: nil))

        #expect(try self.visibleFields(card) == self.visibleFields(ordinary))
        #expect(card.routingTag?.count == ordinary.routingTag?.count)
        #expect(card.kemCiphertext?.count == ordinary.kemCiphertext?.count)
    }

    @Test("After the opening messages, a card slot is as long as an ordinary one", arguments: [Kind.forwardSecret, .longTerm])
    func lengthsMatch(_ kind: Kind) throws {
        let card = try self.slot(self.cardBundle(kind)).wrappedPayload.count
        let ordinary = try self.slot(self.seal(prekey: kind == .longTerm ? nil : self.prekey, card: nil)).wrappedPayload.count

        // A DER signature varies by a byte or two, which is at most one base64 step.
        #expect(abs(card - ordinary) <= 4)
    }

    @Test("The tag is new in every bundle")
    func tagIsFresh() throws {
        #expect(try self.slot(self.cardBundle(.longTerm)).routingTag != self.slot(self.cardBundle(.longTerm)).routingTag)
    }

    @Test("The sealed payload carries a proof-sized filler, and the slot opens")
    func slotOpens() throws {
        #expect(try self.open(self.cardBundle(.longTerm)).payload.slotProof?.count == RoutingKey.size)
    }

    @Test("A card slot from an older build, without the tag or the proof, still opens")
    func olderSlotOpens() throws {
        let bundle = try self.cardBundle(.longTerm)
        let envelope = try #require(bundle.group)
        let slot = try self.slot(bundle)

        // Take the sealed payload apart with the slot's own key, drop the proof, and seal it again.
        let ecdh = Manager.Crypto.cardECDHOutput(
            try self.keys.sharedSecret(agreementBlob: self.peerAgreement.blob, peerPublicKey: self.senderAgreement.publicKey)
        )
        let key = try #require(Manager.Crypto.cardLongTermKey(
            ecdhOutput: ecdh, ownPublicKey: self.peerAgreement.publicKey, peerPublicKey: self.senderAgreement.publicKey,
            quantumMaterial: self.secrets
        ))
        let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: slot.wrappedPayload), using: key, authenticating: envelope.blind)
        var fields = try #require(try JSONSerialization.jsonObject(with: plain) as? [String: Any])
        fields["slotProof"] = nil
        let wrapped = try #require(try AES.GCM.seal(
            JSONSerialization.data(withJSONObject: fields), using: key, authenticating: envelope.blind
        ).combined)

        let older = OccultaBundle(
            version: bundle.version, secrecy: bundle.secrecy, ciphertext: bundle.ciphertext,
            fingerprintNonce: bundle.fingerprintNonce, senderFingerprint: bundle.senderFingerprint,
            group: .init(blind: envelope.blind, blindNonce: envelope.blindNonce, recipients: [
                .init(secrecyContext: slot.secrecyContext, wrappedPayload: wrapped)
            ])
        )
        #expect(try self.open(older).payload.slotProof == nil)
    }
}
