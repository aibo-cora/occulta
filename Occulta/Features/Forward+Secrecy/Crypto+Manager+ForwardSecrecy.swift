//
//  Crypto+ForwardSecrecy.swift
//  Occulta
//
//  Created by Yura on 3/14/26.
//

import Foundation
import CryptoKit
import OccultaFormats

// MARK: - Forward-secret encryption

extension Manager.Crypto {
    /// Seal a message for a single recipient using the legacy single-recipient format.
    ///
    /// ## When to use this path vs `seal(message:groupID:recipients:)`
    /// This function is retained for two cases:
    ///
    /// 1. **< 1.9.0 contacts** — contacts whose `maxBundleVersion` predates the group
    ///    bundle format must be reached with the single-recipient wire format.
    ///
    /// 2. **Identity challenges** — `sealIdentityBundle` deliberately uses
    ///    `longTermFallback` (no prekey) so that identity verification never fails due
    ///    to prekey exhaustion. The receiver re-derives the session key via long-term
    ///    ECDH, which only works with this path — the group format uses a randomly-
    ///    generated session key that cannot be re-derived from ECDH alone.
    ///
    /// For all ≥ 1.9.0 sends (messages, shard ops, custody manifests),
    /// `ContactManager.encryptBundle` routes through `seal(message:groupID:recipients:)`
    /// with a single-entry ephemeral group.
    ///
    /// ## No silent security degradation
    /// If `contactPrekey` is non-nil, the caller explicitly requested the FS path.
    /// Any failure throws `EncryptionError` rather than silently falling back to the
    /// long-term key path — the caller must know which path was actually used.
    ///
    /// The fallback path is entered ONLY when `contactPrekey` is nil (prekeys exhausted
    /// or deliberately omitted, as for identity challenges).
    func seal(message: Data, contactPrekey: Prekey?, recipientMaterial: Data, quantumMaterial: QuantumKeyMaterial? = nil, version: OccultaBundle.Version = OccultaBundle.currentVersion) throws -> OccultaBundle {
        guard
            recipientMaterial.count == 65
        else {
            throw EncryptionError.invalidRecipientMaterial
        }

        let ourPublicKey = try self.keyManager.retrieveIdentity()

        let fingerprintNonce  = try OccultaBundle.SecrecyContext.generateNonce()
        let senderFingerprint = OccultaBundle.SecrecyContext.fingerprint(for: ourPublicKey, nonce: fingerprintNonce)
        
        let (sessionKey, secrecy) = try self.deriveOutboundKey(
            contactPrekey: contactPrekey,
            recipientPublicKey: recipientMaterial,
            quantumMaterial: quantumMaterial
        )

        let aad = try OccultaBundle.computeAdditionalAuthentication(version: version, secrecy: secrecy)
        guard let ciphertext = try AES.GCM.seal(message, using: sessionKey, nonce: AES.GCM.Nonce(), authenticating: aad).combined else {
            throw EncryptionError.sealFailed
        }

        #if DEBUG
        debugPrint("Sealing message, using mode: \(secrecy.mode)")
        #endif

        return OccultaBundle(version: version, secrecy: secrecy, ciphertext: ciphertext, fingerprintNonce: fingerprintNonce, senderFingerprint: senderFingerprint)
    }
}

// MARK: - Session key derivation

extension Manager.Crypto {
    /// Derive a session key from an ephemeral or prekey private key.
    /// Called by ContactManager. SecKey must be released by caller before consume().
    /// Derive a session key from an ephemeral or prekey private key.
    func deriveSessionKey(ephemeralPrivateKey: SecKey, recipientMaterial: Data, quantumMaterial: QuantumKeyMaterial? = nil) -> SymmetricKey? {
        if let quantumMaterial {
            return self.keyManager.createHybridFSSharedSecret(ephemeralPrivateKey: ephemeralPrivateKey, recipientMaterial: recipientMaterial, quantumMaterial: quantumMaterial)
        } else {
            return self.keyManager.createSharedSecret(ephemeralPrivateKey: ephemeralPrivateKey, recipientMaterial: recipientMaterial)
        }
    }

    /// Derive a session key from a CryptoKit key agreement: the prekey side of the forward-secret exchange
    /// when the prekey is held as a CryptoKit key (an Enclave blob in the contact's record, Prekey Continuity
    /// D9), not as a keychain `SecKey`.
    ///
    /// CryptoKit's `SharedSecret` is the raw ECDH output, whereas the `SecKey` path uses
    /// `.ecdhKeyExchangeCofactorX963SHA256`: ECDH followed by the X9.63 KDF over SHA-256 with no shared info.
    /// So the same KDF step is applied here first; from there both paths share
    /// `Manager.Key.forwardSecretSessionKey`, and produce identical keys.
    ///
    /// - Parameters:
    ///   - sharedSecret:      `ownKey.sharedSecretFromKeyAgreement(with: peer)`.
    ///   - ownPublicKey:      `ownKey.publicKey.x963Representation`.
    ///   - recipientMaterial: The peer's x963 public key, the same value the agreement was made with.
    func deriveSessionKey(
        sharedSecret: SharedSecret, ownPublicKey: Data, recipientMaterial: Data, quantumMaterial: QuantumKeyMaterial? = nil
    ) -> SymmetricKey? {
        let ecdhOutput = sharedSecret
            .x963DerivedSymmetricKey(using: SHA256.self, sharedInfo: Data(), outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
        return Manager.Key.forwardSecretSessionKey(
            ecdhOutput: ecdhOutput, ownPublicKey: ownPublicKey, peerMaterial: recipientMaterial,
            quantumMaterial: quantumMaterial
        )
    }

    /// Derive a session key using the long-term identity key.
    func deriveSessionKey(using material: Data, quantumMaterial: QuantumKeyMaterial? = nil) -> SymmetricKey? {
        if let quantumMaterial {
            return self.keyManager.createHybridSharedSecret(peerP256Material: material, quantumMaterial: quantumMaterial)
        } else {
            return self.keyManager.createSharedSecret(using: material)
        }
    }
}

// MARK: - Bundle open

extension Manager.Crypto {
    /// Open a sealed bundle with a pre-derived session key.
    ///
    /// SecKey must be released and consume() must not yet be called when this is invoked.
    func open(_ bundle: OccultaBundle, using sessionKey: SymmetricKey) throws -> Data {
        let aad = try OccultaBundle.computeAdditionalAuthentication(version: bundle.version, secrecy: bundle.secrecy)
        let box = try AES.GCM.SealedBox(combined: bundle.ciphertext)
        
        return try AES.GCM.open(box, using: sessionKey, authenticating: aad)
    }
}

// MARK: - Errors

extension Manager.Crypto {
    enum EncryptionError: Error {
        case sealFailed
        case keyDerivationFailed
        case ephemeralKeyGenerationFailed
        /// `recipientMaterial` (long-term key) is not a valid 65-byte P-256 x963 key.
        case invalidRecipientMaterial
        /// `contactPrekey.publicKey` from an inbound batch is not a valid 65-byte key.
        case invalidPrekeyMaterial
        /// `seal(message:groupID:recipients:)` was called with an empty recipients array.
        case noRecipients
        /// A key with an ML-KEM half can't be sealed to: no ML-KEM on this phone, no valid exchange secrets for the pairing, or a
        /// half that won't encapsulate. Never answered with today's derivation (`PQ_FORWARD_SECRECY.md` §3.3).
        case kemUnavailable
        /// A key with an ML-KEM half reached the single-recipient form, which has no slot to carry the ciphertext.
        case kemCiphertextNeedsSlot
    }
}
