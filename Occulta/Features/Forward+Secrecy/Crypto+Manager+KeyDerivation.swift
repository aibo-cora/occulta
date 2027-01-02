//
//  Crypto+Manager+KeyDerivation.swift
//  Occulta
//

import Foundation
import CryptoKit
import OccultaCore
import OccultaFormats

// MARK: - Outbound key derivation (shared by both seal overloads)

extension Manager.Crypto {

    /// Derive a symmetric key and build the matching SecrecyContext for an outbound slot.
    ///
    /// `contactPrekey != nil` → FS path: ephemeral ECDH [+ ML-KEM]
    /// `contactPrekey == nil` → fallback: long-term ECDH [+ ML-KEM]
    ///
    /// For a last-resort key (`isLastResort`) the `prekeyID` written is
    /// `SecrecyContext.lastResortPrekeyID`, never the key's own ID, which would link every bundle sealed to it.
    ///
    /// A key with an ML-KEM half can't be sealed to here: its ciphertext needs a slot's field (`deriveOutboundSlotKey`).
    ///
    /// Called by `seal(message:contactPrekey:...)` (single-recipient).
    func deriveOutboundKey(
        contactPrekey: Prekey?,
        isLastResort: Bool = false,
        recipientPublicKey: Data,
        quantumMaterial: QuantumKeyMaterial?,
        pairing: PairingSlotKeys? = nil
    ) throws -> (key: SymmetricKey, context: OccultaBundle.SecrecyContext) {
        // Never the old way for a key with a half: the single-recipient form has no field to carry the ciphertext. Refused
        // before any key work, as there would be nothing to do with the result.
        guard contactPrekey?.kemPublicKey == nil else { throw EncryptionError.kemCiphertextNeedsSlot }
        let slot = try self.deriveOutboundSlotKey(
            contactPrekey: contactPrekey, isLastResort: isLastResort, recipientPublicKey: recipientPublicKey,
            quantumMaterial: quantumMaterial, pairing: pairing
        )
        return (slot.key, slot.context)
    }

    /// `deriveOutboundKey`, and the slot's ML-KEM ciphertext when the key has a half: §3.1's key for a key whose `Prekey`
    /// carries `kemPublicKey`, sealed with one encapsulation to it (`PQ_FORWARD_SECRECY.md` §3.1, §3.3). Never today's
    /// derivation for such a key: with no ML-KEM, or without the pairing's exchange secrets, it throws, and the caller
    /// has skipped such keys before it gets here (`PrekeyBookkeeper.takeInboundPrekey(canSealKEM:)`).
    ///
    /// The caller writes `kemCiphertext` in the slot, or a filler when there is none, so every slot carries the field.
    func deriveOutboundSlotKey(
        contactPrekey: Prekey?,
        isLastResort: Bool = false,
        recipientPublicKey: Data,
        quantumMaterial: QuantumKeyMaterial?,
        pairing: PairingSlotKeys? = nil
    ) throws -> (key: SymmetricKey, context: OccultaBundle.SecrecyContext, kemCiphertext: Data?) {
        if let prekey = contactPrekey {
            guard prekey.publicKey.count == 65 else { throw EncryptionError.invalidPrekeyMaterial }
            guard let (ephemeralPriv, ephemeralPub) = self.keyManager.generateEphemeralKeyPair() else {
                throw EncryptionError.ephemeralKeyGenerationFailed
            }
            var kemCiphertext: Data?
            let key: SymmetricKey
            if let kemPublicKey = prekey.kemPublicKey {
                var ecdh = try Self.ephemeralECDHOutput(ephemeralPriv, peerPublicKey: prekey.publicKey)
                defer { ecdh.resetBytes(in: ecdh.startIndex..<ecdh.endIndex) }
                let sealed = try Self.kemSendKey(
                    ecdhOutput: ecdh, kemPublicKey: kemPublicKey, quantumMaterial: quantumMaterial,
                    ephemeralPublicKey: ephemeralPub, prekeyPublicKey: prekey.publicKey
                )
                (key, kemCiphertext) = (sealed.key, sealed.ciphertext)
            } else {
                guard let derived = self.deriveSessionKey(
                    ephemeralPrivateKey: ephemeralPriv,
                    recipientMaterial: prekey.publicKey,
                    quantumMaterial: quantumMaterial
                ) else { throw EncryptionError.keyDerivationFailed }
                key = derived
            }

            let prekeyID: String
            if isLastResort {
                guard let derived = OccultaBundle.SecrecyContext.lastResortPrekeyID(
                    keyID: prekey.id, ephemeralPublicKey: ephemeralPub
                ) else { throw EncryptionError.invalidPrekeyMaterial }
                prekeyID = derived
            } else {
                prekeyID = prekey.id
            }
            let mode: OccultaBundle.Mode = quantumMaterial != nil ? .forwardSecret : .forwardSecretNoPQ
            let context = OccultaBundle.SecrecyContext(
                mode: mode, ephemeralPublicKey: ephemeralPub, prekeyID: prekeyID
            )
            return (key, context, kemCiphertext)
        } else {
            // A pair-key pairing's long-term slot key comes from the pair-key ECDH: the identity key is not in it (Bug 196).
            let key: SymmetricKey
            if let pairing {
                key = try pairing.longTermKey(quantumMaterial: quantumMaterial)
            } else if let derived = self.deriveSessionKey(using: recipientPublicKey, quantumMaterial: quantumMaterial) {
                key = derived
            } else {
                throw EncryptionError.keyDerivationFailed
            }
            let mode: OccultaBundle.Mode = quantumMaterial != nil ? .longTermFallback : .longTermNoPQ
            let context = OccultaBundle.SecrecyContext(
                mode: mode, ephemeralPublicKey: Data(), prekeyID: nil
            )
            return (key, context, nil)
        }
    }

    /// §3.1's key for a slot sealed to a prekey with a half, and the ciphertext for the slot's field: one encapsulation to
    /// the half, then the combiner over the ECDH, the encapsulated secret and the pairing's exchange secrets. The
    /// encapsulated secret is cleared once the key is made.
    ///
    /// - Throws: `kemUnavailable` with no ML-KEM, without the pairing's valid exchange secrets, or for a half that won't
    ///   encapsulate. Nothing falls back to today's derivation.
    static func kemSendKey(
        ecdhOutput: Data, kemPublicKey: Data, quantumMaterial: QuantumKeyMaterial?,
        ephemeralPublicKey: Data, prekeyPublicKey: Data
    ) throws -> (key: SymmetricKey, ciphertext: Data) {
        guard let provider = PostQuantumProviderFactory.create(), let quantumMaterial, quantumMaterial.isValid,
              var encapsulated = provider.encapsulate(peerPublicKeyData: kemPublicKey)
        else { throw EncryptionError.kemUnavailable }
        defer { encapsulated.sharedSecret.resetBytes(in: encapsulated.sharedSecret.startIndex..<encapsulated.sharedSecret.endIndex) }
        guard let key = PQForwardSecrecy.sessionKey(
            ecdhOutput: ecdhOutput, kemSharedSecret: encapsulated.sharedSecret,
            staticSecrets: (quantumMaterial.encapsulatedSecret, quantumMaterial.decapsulatedSecret),
            ephemeralPublicKey: ephemeralPublicKey, prekeyPublicKey: prekeyPublicKey, kemCiphertext: encapsulated.ciphertext
        ) else { throw EncryptionError.kemUnavailable }
        return (key, encapsulated.ciphertext)
    }
}

// MARK: - Inbound key derivation (shared by decryptSealed and openGroup)

/// Which of our keys opened an inbound bundle or slot.
enum InboundPrekeyUse: Equatable {
    /// A one-time prekey, which is consumed as it opens (§2.2 of `SECURITY_CHECKLIST.md`).
    case oneTime(Prekey)
    /// A last-resort prekey, which stays (prekey continuity §3.1). Its own ID, not the bundle's derived one.
    case lastResort(keyID: String)
    /// The long-term identity keys.
    case longTerm

    /// The one-time prekey to consume, if that's what opened it.
    var consumable: Prekey? {
        if case .oneTime(let prekey) = self { return prekey }
        return nil
    }

    var isLastResort: Bool {
        if case .lastResort = self { return true }
        return false
    }
}

extension Manager.Crypto {

    /// Derive the symmetric key for an inbound SecrecyContext.
    ///
    /// FS modes: look up the one-time prekey the `prekeyID` names, or else the last-resort key it was derived from,
    /// ECDH, and report which (`InboundPrekeyUse`). Fallback modes: long-term ECDH.
    ///
    /// The private key comes from `prekeys`: an Enclave key rebuilt from the sender's record, or a legacy
    /// keychain key. Both derive through the same function (`Manager.Key.forwardSecretSessionKey`), so a
    /// sender can't tell which one it sealed to.
    ///
    /// NoPQ mode variants always use nil quantum material regardless of what the caller passes —
    /// the mode name is authoritative. This lets `openGroup` pass the same quantum material to
    /// all trial-decryption slots without mismatching NoPQ slots that the sender sealed without ML-KEM.
    ///
    /// A prekey with an ML-KEM half is opened with exactly one of two derivations, chosen from the record and the slot's
    /// `kemCiphertext` before any key work (`PQForwardSecrecy.slotDerivation`, §3.3); a single-recipient bundle has no such
    /// field, and so always the classical one.
    ///
    /// Called by `decryptSealed` (single-recipient) and `openGroup` (group path).
    func deriveInboundKey(
        secrecy: OccultaBundle.SecrecyContext,
        senderContactID: String,
        senderPublicKey: Data,
        quantumMaterial: QuantumKeyMaterial?,
        prekeys: PrekeyPrivateKeys,
        pairing: PairingSlotKeys? = nil,
        kemCiphertext: Data? = nil
    ) throws -> (key: SymmetricKey, used: InboundPrekeyUse) {
        switch secrecy.mode {
        case .forwardSecret, .forwardSecretNoPQ:
            guard let prekeyID = secrecy.prekeyID else { throw EncryptionError.keyDerivationFailed }
            #if DEBUG
            debugPrint("Using prekey, ID = \(prekeyID)")
            #endif
            let temp = Prekey(id: prekeyID, contactID: senderContactID, publicKey: Data())
            // NoPQ: sender did not use ML-KEM — ignore any quantum material on file.
            let effectiveQM: QuantumKeyMaterial? = secrecy.mode == .forwardSecretNoPQ ? nil : quantumMaterial
            let privateKey: PrekeyPrivateKey
            let used: InboundPrekeyUse
            if let oneTime = prekeys.privateKey(forPrekeyID: prekeyID, contactID: senderContactID) {
                (privateKey, used) = (oneTime, .oneTime(temp))
            } else if let (keyID, lastResort) = prekeys.lastResortKey(
                forPrekeyID: prekeyID, ephemeralPublicKey: secrecy.ephemeralPublicKey
            ) {
                (privateKey, used) = (lastResort, .lastResort(keyID: keyID))
            } else {
                throw EncryptionError.keyDerivationFailed
            }
            let key: SymmetricKey?
            switch privateKey {
            case .keychain(let secKey):
                key = self.deriveSessionKey(
                    ephemeralPrivateKey: secKey, recipientMaterial: secrecy.ephemeralPublicKey, quantumMaterial: effectiveQM
                )
            case .enclave(let agreement, let kem):
                key = self.deriveCryptoKitSlotKey(
                    agreement: agreement, kem: kem, ephemeralPublicKey: secrecy.ephemeralPublicKey,
                    kemCiphertext: kemCiphertext, quantumMaterial: effectiveQM
                )
            }
            guard let key else { throw EncryptionError.keyDerivationFailed }
            return (key, used)

        case .longTermFallback, .longTermNoPQ:
            // NoPQ: sender did not use ML-KEM — ignore any quantum material on file.
            let effectiveQM: QuantumKeyMaterial? = secrecy.mode == .longTermNoPQ ? nil : quantumMaterial
            if let pairing {
                return (try pairing.longTermKey(quantumMaterial: effectiveQM), .longTerm)
            }
            guard let key = self.deriveSessionKey(using: senderPublicKey, quantumMaterial: effectiveQM) else {
                throw EncryptionError.keyDerivationFailed
            }
            return (key, .longTerm)

        case .group, .unsupported:
            throw OccultaBundle.BundleError.unsupportedMode
        }
    }
}

// MARK: - A prekey held as a CryptoKit key, with or without an ML-KEM half

extension Manager.Crypto {

    /// The key of a forward-secret slot sealed to a prekey held as a CryptoKit key.
    ///
    /// Exactly one derivation, from §3.3's table: the classical one, §3.1's combiner, or none. Nothing is tried a second
    /// time after the first fails, and nothing here consumes anything: a slot that doesn't open leaves the record as it
    /// was. The same at every Secure Mode depth: nothing here reads one.
    func deriveCryptoKitSlotKey(
        agreement: any PrekeyAgreement, kem: PrekeyKEMSeed?, ephemeralPublicKey: Data, kemCiphertext: Data?,
        quantumMaterial: QuantumKeyMaterial?
    ) -> SymmetricKey? {
        let derivation = PQForwardSecrecy.slotDerivation(keyHasKEMHalf: kem != nil, kemCiphertext: kemCiphertext)
        guard derivation != .none,
              let peer = try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey),
              let secret = try? agreement.sharedSecretFromKeyAgreement(with: peer)
        else { return nil }

        switch derivation {
        case .classical:
            return self.deriveSessionKey(
                sharedSecret: secret, ownPublicKey: agreement.publicKey.x963Representation,
                recipientMaterial: ephemeralPublicKey, quantumMaterial: quantumMaterial
            )
        case .kem:
            guard let kem, let kemCiphertext, #available(iOS 26, *),
                  let kemSecret = Self.kemSharedSecret(agreement: agreement, kem: kem, kemCiphertext: kemCiphertext)
            else { return nil }
            return Self.kemSlotKey(
                ecdhOutput: Self.ecdhOutput(of: secret), kemSecret: kemSecret, quantumMaterial: quantumMaterial,
                ephemeralPublicKey: ephemeralPublicKey, prekeyPublicKey: agreement.publicKey.x963Representation,
                kemCiphertext: kemCiphertext
            )
        case .none:
            return nil
        }
    }

    /// ML-KEM shared secret of a slot: the prekey's seed unwrapped (one more Enclave ECDH) and its ciphertext decapsulated.
    /// The caller clears it. `nil` for anything that doesn't unwrap or decapsulate, and on an OS without ML-KEM: a key
    /// with a half and no provider is a failed slot, not a crash.
    @available(iOS 26, *)
    static func kemSharedSecret(agreement: any PrekeyAgreement, kem: PrekeyKEMSeed, kemCiphertext: Data) -> Data? {
        guard let key = try? Manager.PrekeySecretsManager.kemPrivateKey(
                  sealedSeed: kem.sealedSeed, prekeyID: kem.prekeyID, prekey: agreement
              ),
              let secret = try? key.decapsulate(kemCiphertext)
        else { return nil }
        return secret.withUnsafeBytes { Data($0) }
    }

    /// §3.1's key, from the parts. `nil` if the pairing's exchange secrets are missing (a slot without them was never
    /// sealed with this derivation), and the secrets are cleared.
    static func kemSlotKey(
        ecdhOutput: Data, kemSecret: Data, quantumMaterial: QuantumKeyMaterial?, ephemeralPublicKey: Data,
        prekeyPublicKey: Data, kemCiphertext: Data
    ) -> SymmetricKey? {
        var ecdhOutput = ecdhOutput, kemSecret = kemSecret
        defer {
            ecdhOutput.resetBytes(in: ecdhOutput.startIndex..<ecdhOutput.endIndex)
            kemSecret.resetBytes(in: kemSecret.startIndex..<kemSecret.endIndex)
        }
        guard let quantumMaterial, quantumMaterial.isValid else { return nil }
        return PQForwardSecrecy.sessionKey(
            ecdhOutput: ecdhOutput, kemSharedSecret: kemSecret,
            staticSecrets: (quantumMaterial.encapsulatedSecret, quantumMaterial.decapsulatedSecret),
            ephemeralPublicKey: ephemeralPublicKey, prekeyPublicKey: prekeyPublicKey, kemCiphertext: kemCiphertext
        )
    }

    /// CryptoKit's raw shared secret through the X9.63 KDF, as `deriveSessionKey(sharedSecret:…)` takes it first.
    static func ecdhOutput(of sharedSecret: SharedSecret) -> Data {
        sharedSecret.x963DerivedSymmetricKey(using: SHA256.self, sharedInfo: Data(), outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
    }
}
