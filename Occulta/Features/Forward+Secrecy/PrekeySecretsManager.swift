//
//  PrekeySecretsManager.swift
//  Occulta
//
//  Created by Yura on 3/17/26.
//

import Foundation
import CryptoKit
import OccultaFormats

extension Manager {
    /// Manages the full lifecycle of our own prekeys — the private side.
    ///
    /// All private keys are stored in the Secure Enclave tagged
    /// `"prekey.<contactID>.<uuid>"`.
    class PrekeySecretsManager {

        // MARK: - Constants

        static let defaultBatchSize   = 15

        // MARK: - Generation

        /// Generate prekeys as Enclave keys held by their wrapped blobs (`dataRepresentation`), for
        /// `PrekeyBookkeeper.install` to put into the contact's record (prekey continuity D9).
        ///
        /// CryptoKit creates no keychain item: the blob returned is the only copy, so the record holds the key
        /// and deleting it from the record deletes the key (`PrekeyGenerationMeasurementTests` asserts no item
        /// appears). Same access control as the keychain prekeys before them.
        ///
        /// Returns the blobs only: a public key is derived from its blob when needed (`publicKey(ofBlob:)`).
        ///
        /// - Throws: If the Enclave can't create a key. All or nothing, as with `generateBatch`.
        func generateEnclaveKeys(count: Int = PrekeySecretsManager.defaultBatchSize) throws -> [Data] {
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &error
            ) else {
                throw error!.takeRetainedValue() as Error
            }
            return try (0..<count).map { _ in
                try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access).dataRepresentation
            }
        }

        /// `count` prekeys as record entries: Enclave blobs, each with its own ID, and with `withHalves` each also with its
        /// ML-KEM half (`PQ_FORWARD_SECRECY.md` §3.5), wrapped by the key's own P-256 half under that ID. All the keys have
        /// a half or none: an OS with no ML-KEM, or a half that still can't be made after `halfAttempts` tries, gives keys
        /// without any, which every build can use, rather than failing the receive the batch follows. The one place a batch
        /// is made, so the first batch of an exchange, a refill and a card introduction take the same path, and the work
        /// is the same at every depth.
        ///
        /// A failed half is tried again before the batch gives them up, because the likely cause is the Enclave's load for
        /// that moment. Nothing records the fallback: a log or a flag on the contact would be a trace of it, and the next
        /// batch tries again.
        func generateOwnKeys(count: Int, withHalves: Bool) throws -> [PrekeyRecord.OwnKey] {
            let plain = try self.generateEnclaveKeys(count: count).map {
                PrekeyRecord.OwnKey(id: PrekeyBookkeeper.newOwnKeyID(), blob: $0, publicKey: nil)
            }
            guard withHalves, #available(iOS 26, *) else { return plain }
            return Self.attachingHalves(to: plain, attempts: Self.halfAttempts) { blob, prekeyID in
                try Self.makeKEMHalf(forBlob: blob, prekeyID: prekeyID).sealedSeed
            } ?? plain
        }

        /// Tries for each key's half up to `halfAttempts` times.
        static let halfAttempts = 3

        /// `keys` with a wrapped seed on each, or `nil` if any key's half can't be made in `attempts` tries: a batch is
        /// all halves or none, so one that can't is not kept. `makeSealedSeed` takes a key's blob and its ID.
        static func attachingHalves(
            to keys: [PrekeyRecord.OwnKey], attempts: Int, makeSealedSeed: (Data, Data) throws -> Data
        ) -> [PrekeyRecord.OwnKey]? {
            var halved = keys
            for index in halved.indices {
                guard let blob = halved[index].blob else { return nil }
                var sealedSeed: Data?
                for _ in 0..<attempts where sealedSeed == nil {
                    sealedSeed = try? makeSealedSeed(blob, halved[index].id)
                }
                guard let sealedSeed else { return nil }
                halved[index].kemSealedSeed = sealedSeed
            }
            return halved
        }

        /// The X9.63 public key of a prekey held as an Enclave blob, or `nil` if the blob can't be loaded.
        nonisolated static func publicKey(ofBlob blob: Data) -> Data? {
            (try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob))?.publicKey.x963Representation
        }

        /// Generate a batch of prekey pairs for a specific contact, as keychain items.
        ///
        /// How prekeys were stored before stage 1. Production now generates through `generateEnclaveKeys`;
        /// this stays so tests can create the legacy keychain prekeys that existing installs still hold and
        /// the receive path must still open until they retire.
        ///
        /// - Parameters:
        ///   - contactID:       Identifier of the contact this batch is for.
        ///                      Embedded in SE tags to isolate this contact's pool.
        ///   - count:           Number of prekeys to generate. Defaults to 15.
        /// - Returns:
        ///   - `prekeys`:      Generated ``Prekey`` structs (public side only).
        /// - Throws: If SE key creation fails.
        func generateBatch(contactID: String, count: Int = PrekeySecretsManager.defaultBatchSize) throws -> [Prekey] {
            var prekeys: [Prekey] = []

            for _ in 0..<count {
                let id  = UUID().uuidString
                let tag = Prekey.seTag(for: id, contactID: contactID)

                var error: Unmanaged<CFError>?

                guard
                    let access = SecAccessControlCreateWithFlags(
                        kCFAllocatorDefault,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                        [.privateKeyUsage],
                        &error
                    )
                else {
                    throw error!.takeRetainedValue() as Error
                }

                let attributes: NSDictionary = [
                    kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                    kSecAttrKeySizeInBits: 256,
                    kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
                    kSecPrivateKeyAttrs: [
                        kSecAttrIsPermanent: true,
                        kSecAttrApplicationTag: tag.data(using: .utf8)!,
                        kSecAttrAccessControl: access
                    ]
                ]

                guard
                    let privateKey    = SecKeyCreateRandomKey(attributes, &error),
                    let publicKey     = SecKeyCopyPublicKey(privateKey),
                    let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?
                else {
                    // SE key creation failed for this iteration.
                    // Throw immediately — do not silently truncate the batch.
                    // A partial batch would prune old SE keys and increment the sequence
                    // while only providing the contact a fraction of the expected prekeys,
                    // potentially leaving them with zero keys after their existing store
                    // is replaced.
                    throw PrekeyError.seKeyCreationFailed
                }

                prekeys.append(Prekey(id: id, contactID: contactID, publicKey: publicKeyData))
            }

            return prekeys
        }

        // MARK: - Retrieval

        /// Retrieve a prekey private key from the SE by its full ``Prekey`` struct.
        ///
        /// Matches on the full `"prekey.<contactID>.<uuid>"` tag, not just the `uuid` —
        /// a prekey belonging to one contact must never resolve for a lookup claiming
        /// a different `contactID`, even if the `uuid` happens to be presented correctly.
        ///
        /// Returns `nil` if the key was already consumed, pruned, or never existed.
        func retrievePrivateKey(for prekey: Prekey) -> SecKey? {
            self.retrieveKey(tag: prekey.seTag)
        }

        // MARK: - Consumption

        /// Delete a prekey private key from the SE immediately after use.
        ///
        /// This is the exact moment forward secrecy is established for a message.
        /// Matches on the full `"prekey.<contactID>.<uuid>"` tag — see ``retrievePrivateKey(for:)``.
        ///
        /// The status is inspected here rather than at the call sites, which both discard the
        /// return value. A non-success means the private key is still in the Enclave and the
        /// message that just opened has no forward secrecy — the one thing this function exists
        /// to provide — so it must not pass unremarked.
        ///
        /// It stays best-effort in release, deliberately. By the time this runs the message is
        /// already decrypted, so throwing would discard a legitimate message to report a
        /// condition the user cannot act on, and a distinct user-visible error would be a new
        /// surface for no gain. There is nothing to retry either: the failure modes are the
        /// keychain being unavailable, which a second immediate call will not fix, and
        /// `errSecItemNotFound`, which means the key is already gone.
        @discardableResult
        func consume(prekey: Prekey) -> Int {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: prekey.seTag.data(using: .utf8)!,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]
            let status = SecItemDelete(query as CFDictionary)

            #if DEBUG
            if status != errSecSuccess {
                debugPrint("⚠️ Prekey \(prekey.id) survived consume (OSStatus \(status)) — forward secrecy NOT established for this message")
            }
            #endif

            return status == errSecSuccess ? 1 : 0
        }

        /// Delete ALL SE private keys for a contact, regardless of sequence.
        ///
        /// Called when a contact is removed from the app.
        func deleteAllKeys(for contactID: String) {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]

            var items: CFTypeRef?
            guard
                SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess,
                let allItems = items as? [[String: Any]]
            else { return }

            let prefix = "prekey.\(contactID)."

            for item in allItems {
                guard
                    let tagData = item[kSecAttrApplicationTag as String] as? Data,
                    let tag     = String(data: tagData, encoding: .utf8),
                    tag.hasPrefix(prefix)
                else { continue }

                self.deleteKey(tag: tag)
            }
        }

        // MARK: - Stock

        /// Count remaining unconsumed prekey private keys in the SE for a contact.
        func remainingCount(for contactID: String) -> Int {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]

            var items: CFTypeRef?
            guard
                SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess,
                let allItems = items as? [[String: Any]]
            else { return 0 }

            let prefix = "prekey.\(contactID)."
            
            return allItems.filter { item in
                guard
                    let tagData = item[kSecAttrApplicationTag as String] as? Data,
                    let tag     = String(data: tagData, encoding: .utf8)
                else { return false }
                
                return tag.hasPrefix(prefix)
            }.count
        }
        
        private func findAllTags() -> [String] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]

            var items: CFTypeRef?
            guard
                SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess,
                let allItems = items as? [[String: Any]]
            else { return [] }

            let prefix = "prekey."
            let tags = allItems.compactMap { item -> String? in
                guard
                    let tagData = item[kSecAttrApplicationTag as String] as? Data,
                    let tag     = String(data: tagData, encoding: .utf8)
                else { return nil }
                
                return tag.contains(prefix) ? tag : nil
            }
            
            return tags
        }

        /// Delete ALL prekey private keys from the SE, across all contacts.
        func deleteAllKeys() {
            for tag in self.findAllTags() {
                self.deleteKey(tag: tag)
            }
        }

        // MARK: - Private helpers

        private func retrieveKey(tag: String) -> SecKey? {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecReturnRef as String: true,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]

            var item: CFTypeRef?
            
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            let resultSuccess = status == errSecSuccess
            
            if resultSuccess == false {
                debugPrint("Could not retrieve private key to decrypt message.")
            }
            
            guard
                resultSuccess
            else {
                return nil
            }
            
            return (item as! SecKey)
        }

        @discardableResult
        private func deleteKey(tag: String) -> Bool {
            let query: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
            ]
            
            let status = SecItemDelete(query as CFDictionary)
            let result = status == errSecSuccess || status == errSecItemNotFound
            
            #if DEBUG
            debugPrint("Deleted key with tag = \(tag), result = \(result)")
            #endif
            
            return result
        }
        
    }
}

// MARK: - Finding and destroying a prekey's private half

/// A P-256 key agreement, which an Enclave key and a software key both are: what the receive path needs of a prekey's
/// P-256 half held as a CryptoKit key. The software one is how tests run without an Enclave.
nonisolated protocol PrekeyAgreement: DiffieHellmanKeyAgreement where PublicKey == P256.KeyAgreement.PublicKey {}

extension SecureEnclave.P256.KeyAgreement.PrivateKey: PrekeyAgreement {}
extension P256.KeyAgreement.PrivateKey: PrekeyAgreement {}

/// A prekey's ML-KEM half as the record holds it: the wrapped seed, and the ID it was wrapped under (the 16 raw bytes
/// of the key's own record ID; a last-resort key's is its own, not the derived one a bundle names).
struct PrekeyKEMSeed: Equatable {
    let sealedSeed: Data
    let prekeyID: Data
}

/// One of our prekeys' private halves, as the receive path uses it.
enum PrekeyPrivateKey {
    /// A keychain item: every prekey from before stage 1.
    case keychain(SecKey)
    /// A CryptoKit key: an Enclave key rebuilt from its blob in the contact's record (prekey continuity D9), or a software
    /// key in a test. `kem` is the key's ML-KEM half when the record holds one (`PQ_FORWARD_SECRECY.md` §3.5).
    case enclave(any PrekeyAgreement, kem: PrekeyKEMSeed? = nil)
}

/// Where the receive path finds the private half of the prekey a bundle names, and destroys it once the bundle
/// opens. `Manager.Crypto` holds no database, so the caller supplies this: `ContactManager` passes one that reads
/// the sender's record first and the keychain second, and saves at once when a key is used.
protocol PrekeyPrivateKeys {
    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey?
    /// The last-resort key a derived `prekeyID` names, with its own ID (prekey continuity §3.1). It isn't consumed.
    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)?
    /// Destroys it. Called the moment the slot opens, before anything can still reject the bundle (§2.2 of
    /// `SECURITY_CHECKLIST.md`), so it doesn't throw: by then the key has done its work either way.
    func consume(prekeyID: String, contactID: String)
}

/// The keychain alone: what tests pass, and what holds every legacy prekey.
extension Manager.PrekeySecretsManager: PrekeyPrivateKeys {
    func privateKey(forPrekeyID prekeyID: String, contactID: String) -> PrekeyPrivateKey? {
        self.retrievePrivateKey(for: Prekey(id: prekeyID, contactID: contactID, publicKey: Data())).map(PrekeyPrivateKey.keychain)
    }

    func consume(prekeyID: String, contactID: String) {
        self.consume(prekey: Prekey(id: prekeyID, contactID: contactID, publicKey: Data()))
    }

    /// Last-resort keys live only in the record, never in the keychain.
    func lastResortKey(forPrekeyID prekeyID: String, ephemeralPublicKey: Data) -> (keyID: String, key: PrekeyPrivateKey)? {
        nil
    }
}

// MARK: - Errors

extension Manager.PrekeySecretsManager {
    enum PrekeyError: Error {
        /// `SecKeyCreateRandomKey` returned nil during batch generation.
        /// The SE may be temporarily unavailable or under resource pressure.
        case seKeyCreationFailed
        /// The system's random source failed while making an ML-KEM seed.
        case randomFailed
    }
}

// MARK: - ML-KEM halves (`PQ_FORWARD_SECRECY.md` §3.5)

/// A prekey's ML-KEM half: a software `MLKEM1024` key whose 64-byte seed is wrapped by the prekey's P-256 half.
///
/// Only the wrapped seed is kept (`PrekeyRecord.OwnKey.kemSealedSeed`). The public key isn't stored, as the P-256 one
/// isn't: it is derived by unwrapping. `generateOwnKeys` makes them, for the first batch of an exchange, a refill and a card
/// introduction alike.
///
/// Generic over the P-256 half, which is an Enclave key in the app and a software key in tests. The ECDH is the only
/// operation they differ in, and both give the same 32-byte output for the same key, so every other part is shared.
/// Nothing here takes the Secure Mode depth: generation and unwrapping are the same work at every depth.
extension Manager.PrekeySecretsManager {

    /// What generating one half gives.
    @available(iOS 26, *)
    struct KEMHalf {
        /// `R ‖ AES-GCM(wrap, seed)`, 157 bytes, for the record.
        let sealedSeed: Data
        /// The ML-KEM-1024 encapsulation key, 1,568 bytes, for the batch on the wire.
        let publicKey: Data
    }

    /// Makes the ML-KEM half for one prekey: a fresh seed, the key it gives, and the seed wrapped.
    ///
    /// - Parameters:
    ///   - prekey: The prekey's P-256 half. One ECDH against a throwaway point `R` wraps the seed; `R`'s private scalar is
    ///     dropped at once.
    ///   - prekeyID: The prekey's ID as the record holds it: 16 raw UUID bytes. A last-resort key uses its own record ID.
    /// - Throws: `SeedWrap.Failure` if `R` is refused, or the CryptoKit error from the ECDH or the key.
    @available(iOS 26, *)
    nonisolated static func makeKEMHalf<Key: DiffieHellmanKeyAgreement>(
        for prekey: Key, prekeyID: Data
    ) throws -> KEMHalf where Key.PublicKey == P256.KeyAgreement.PublicKey {
        var seed = try Self.randomSeed()
        defer { seed.resetBytes(in: seed.startIndex..<seed.endIndex) }

        let publicKey = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation

        let throwaway = P256.KeyAgreement.PrivateKey()
        var ecdh = try Self.ecdhOutput(prekey, with: throwaway.publicKey)
        defer { ecdh.resetBytes(in: ecdh.startIndex..<ecdh.endIndex) }

        let sealed = try PQForwardSecrecy.SeedWrap.seal(
            seed: seed, ecdhOutput: ecdh, ephemeralPoint: throwaway.publicKey.x963Representation,
            prekeyPublicKey: prekey.publicKey.x963Representation, prekeyID: prekeyID
        )
        return KEMHalf(sealedSeed: sealed, publicKey: publicKey)
    }

    /// The ML-KEM private key a sealed seed gives, one Enclave ECDH against its `R` later. The caller uses it and drops it:
    /// CryptoKit owns the key's storage, so it can't be cleared from here; the seed and the ECDH output, which this
    /// function owns, are cleared before it returns.
    ///
    /// - Throws: `SeedWrap.Failure.authenticationFailed` for another prekey's half, another `prekeyID`, another `R` or any
    ///   changed byte; `.malformed` for a wrong size; `.generatorRefused` for an `R` that is G or -G.
    @available(iOS 26, *)
    nonisolated static func kemPrivateKey<Key: DiffieHellmanKeyAgreement>(
        sealedSeed: Data, prekeyID: Data, prekey: Key
    ) throws -> MLKEM1024.PrivateKey where Key.PublicKey == P256.KeyAgreement.PublicKey {
        guard let point = PQForwardSecrecy.SeedWrap.ephemeralPoint(in: sealedSeed) else {
            throw PQForwardSecrecy.SeedWrap.Failure.malformed
        }
        // Refused before the ECDH: against G or -G it would be a function of the public key alone (Bug 171).
        guard !PQForwardSecrecy.SeedWrap.hasGeneratorX(point) else {
            throw PQForwardSecrecy.SeedWrap.Failure.generatorRefused
        }
        var ecdh = try Self.ecdhOutput(prekey, with: try P256.KeyAgreement.PublicKey(x963Representation: point))
        defer { ecdh.resetBytes(in: ecdh.startIndex..<ecdh.endIndex) }

        var seed = try PQForwardSecrecy.SeedWrap.open(
            stored: sealedSeed, ecdhOutput: ecdh, prekeyPublicKey: prekey.publicKey.x963Representation, prekeyID: prekeyID
        )
        defer { seed.resetBytes(in: seed.startIndex..<seed.endIndex) }
        return try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil)
    }

    /// The encapsulation key of a sealed seed, as a pending batch sends it.
    @available(iOS 26, *)
    nonisolated static func kemPublicKey<Key: DiffieHellmanKeyAgreement>(
        sealedSeed: Data, prekeyID: Data, prekey: Key
    ) throws -> Data where Key.PublicKey == P256.KeyAgreement.PublicKey {
        try Self.kemPrivateKey(sealedSeed: sealedSeed, prekeyID: prekeyID, prekey: prekey).publicKey.rawRepresentation
    }

    /// `makeKEMHalf` for a prekey held as an Enclave blob, which is how the record holds them.
    @available(iOS 26, *)
    nonisolated static func makeKEMHalf(forBlob blob: Data, prekeyID: Data) throws -> KEMHalf {
        try Self.makeKEMHalf(for: try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob), prekeyID: prekeyID)
    }

    /// `kemPublicKey` for a prekey held as an Enclave blob.
    @available(iOS 26, *)
    nonisolated static func kemPublicKey(sealedSeed: Data, prekeyID: Data, blob: Data) throws -> Data {
        try Self.kemPublicKey(
            sealedSeed: sealedSeed, prekeyID: prekeyID,
            prekey: try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        )
    }

    // MARK: Private

    private nonisolated static func randomSeed() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: PQForwardSecrecy.SeedWrap.seedSize)
        defer { for index in bytes.indices { bytes[index] = 0 } }
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw Manager.PrekeySecretsManager.PrekeyError.randomFailed
        }
        return Data(bytes)
    }

    /// The 32-byte ECDH output, which the caller clears.
    private nonisolated static func ecdhOutput<Key: DiffieHellmanKeyAgreement>(
        _ key: Key, with peer: P256.KeyAgreement.PublicKey
    ) throws -> Data where Key.PublicKey == P256.KeyAgreement.PublicKey {
        try key.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}
