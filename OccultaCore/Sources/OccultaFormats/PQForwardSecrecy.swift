//
//  PQForwardSecrecy.swift
//  Occulta
//
//  The pure half of post-quantum forward secrecy (`Docs/Features/Crypto/PQ_FORWARD_SECRECY.md`): the slot key's
//  combiner (§3.1) and the wrap around a prekey's ML-KEM seed (§3.5). Both take every secret as `Data`, so the
//  production key and a test key go through the one function, and both are pinned by the interop vectors. The
//  ECDH, the ML-KEM operations and the Enclave are the caller's.
//

import Foundation
import CryptoKit

public enum PQForwardSecrecy {

    public static let p256KeySize = 65
    public static let secretSize = 32
    public static let kemCiphertextSize = 1_568

    // MARK: - The combiner (§3.1)

    /// HKDF info prefix of the slot key. Distinct from every other label, so no key of this path can equal a key of another.
    public static let sessionKeyInfo = Data("Occulta-v3-hybrid-pq-fs-kem-transport-2026".utf8)

    /// `HKDF-SHA256(ikm: ecdh ‖ ssKEM ‖ s₁ ‖ s₂, salt: ephemeralPublicKey XOR prekeyPublicKey, info: sessionKeyInfo ‖ SHA-256(kemCiphertext))`,
    /// 32 bytes, with `s₁ ‖ s₂` the pairing's two exchange ML-KEM secrets sorted bytewise.
    ///
    /// - Parameters:
    ///   - ecdhOutput: `ECDH(ephemeral, prekey)` after the X9.63 KDF with SHA-256, 32 bytes.
    ///   - kemSharedSecret: the prekey's ML-KEM-1024 shared secret, 32 bytes.
    ///   - staticSecrets: the pairing's two exchange ML-KEM secrets, 32 bytes each, in either order.
    ///   - kemCiphertext: the slot's ciphertext, exactly 1,568 bytes.
    /// - Returns: `nil` for any input of the wrong size.
    public static func sessionKey(
        ecdhOutput: Data, kemSharedSecret: Data, staticSecrets: (Data, Data),
        ephemeralPublicKey: Data, prekeyPublicKey: Data, kemCiphertext: Data
    ) -> SymmetricKey? {
        guard ecdhOutput.count == Self.secretSize, kemSharedSecret.count == Self.secretSize,
              staticSecrets.0.count == Self.secretSize, staticSecrets.1.count == Self.secretSize,
              ephemeralPublicKey.count == Self.p256KeySize, prekeyPublicKey.count == Self.p256KeySize,
              kemCiphertext.count == Self.kemCiphertextSize
        else { return nil }

        let (low, high) = staticSecrets.0.lexicographicallyPrecedes(staticSecrets.1)
            ? (staticSecrets.0, staticSecrets.1) : (staticSecrets.1, staticSecrets.0)
        let ikm  = ecdhOutput + kemSharedSecret + low + high
        let salt = Data(zip(ephemeralPublicKey, prekeyPublicKey).map { $0 ^ $1 })
        let info = Self.sessionKeyInfo + Data(SHA256.hash(data: kemCiphertext))
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: 32)
    }

    // MARK: - Which derivation a slot uses (§3.3)

    /// What the receiver derives a slot's key with.
    public enum SlotDerivation: Equatable {
        /// Today's: the ECDH, with the pairing's exchange secrets when the mode has them.
        case classical
        /// §3.1's combiner, which adds the prekey's ML-KEM secret.
        case kem
        /// Neither: the slot is malformed and doesn't open.
        case none
    }

    /// §3.3's table. The receiver decides from its own record, whether the key the slot names has an ML-KEM half, and
    /// from the slot's `kemCiphertext`. Exactly one derivation follows, chosen before any key work, with no fallback
    /// from one to the other:
    ///
    /// | half | field | |
    /// |---|---|---|
    /// | no | any | classical |
    /// | yes | 1,568 bytes | kem |
    /// | yes | absent | classical: the sender predates this design |
    /// | yes | any other length | none |
    public static func slotDerivation(keyHasKEMHalf: Bool, kemCiphertext: Data?) -> SlotDerivation {
        guard keyHasKEMHalf, let kemCiphertext else { return .classical }
        return kemCiphertext.count == Self.kemCiphertextSize ? .kem : .none
    }

    // MARK: - The seed wrap (§3.5)

    /// The wrap of a prekey's 64-byte ML-KEM seed. The ECDH between the prekey's P-256 half and a throwaway point `R` is the
    /// caller's; stored is `R ‖ AES-GCM(wrap, seed, AAD: prekeyID ‖ R)`.
    public enum SeedWrap {

        public static let seedSize = 64
        /// `nonce ‖ ciphertext ‖ tag`.
        public static let sealedSize = 12 + 64 + 16
        /// `R ‖ sealed`.
        public static let storedSize = 65 + 92

        public static let info = Data("Occulta-prekey-kem-seed-wrap-v1".utf8)

        public enum Failure: Error, Equatable {
            /// An input of the wrong size.
            case malformed
            /// `R` is the P-256 generator G or −G: an ECDH against either is a function of the prekey's public key alone (Bug 171).
            case generatorRefused
            /// Wrong ECDH output, `R`, prekey ID, public key, or a changed byte.
            case authenticationFailed
        }

        /// The P-256 base point G, x9.63.
        static let generator = Data([0x04]) + Data([
            0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
            0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
            0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
            0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
        ])

        /// Whether `point` has the generator's x-coordinate: G itself or −G. The ECDH output is an x-coordinate, so both give
        /// the same output, and against either it is a function of the prekey's public key alone (Bug 171).
        public static func hasGeneratorX(_ point: Data) -> Bool {
            point.count >= 33 && point.subdata(in: point.startIndex + 1 ..< point.startIndex + 33) == Self.generator.subdata(in: 1..<33)
        }

        /// `HKDF-SHA256(ikm: ecdhOutput, salt: prekeyPublicKey, info: info ‖ prekeyID)`, 32 bytes.
        public static func wrapKey(ecdhOutput: Data, prekeyPublicKey: Data, prekeyID: Data) -> SymmetricKey? {
            guard ecdhOutput.count == PQForwardSecrecy.secretSize, prekeyPublicKey.count == PQForwardSecrecy.p256KeySize,
                  !prekeyID.isEmpty else { return nil }
            return HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: ecdhOutput), salt: prekeyPublicKey,
                info: Self.info + prekeyID, outputByteCount: 32
            )
        }

        /// `R ‖ AES-GCM(wrap, seed, AAD: prekeyID ‖ R)`, 157 bytes, with a random nonce.
        public static func seal(
            seed: Data, ecdhOutput: Data, ephemeralPoint: Data, prekeyPublicKey: Data, prekeyID: Data
        ) throws -> Data {
            try Self.seal(seed: seed, ecdhOutput: ecdhOutput, ephemeralPoint: ephemeralPoint,
                          prekeyPublicKey: prekeyPublicKey, prekeyID: prekeyID, nonce: nil)
        }

        /// As `seal`, with a fixed nonce for a known-answer vector. Never called with one outside tests.
        static func seal(
            seed: Data, ecdhOutput: Data, ephemeralPoint: Data, prekeyPublicKey: Data, prekeyID: Data, nonce: AES.GCM.Nonce?
        ) throws -> Data {
            guard seed.count == Self.seedSize, ephemeralPoint.count == PQForwardSecrecy.p256KeySize else { throw Failure.malformed }
            guard !Self.hasGeneratorX(ephemeralPoint) else { throw Failure.generatorRefused }
            guard let key = Self.wrapKey(ecdhOutput: ecdhOutput, prekeyPublicKey: prekeyPublicKey, prekeyID: prekeyID) else {
                throw Failure.malformed
            }
            let box = try AES.GCM.seal(seed, using: key, nonce: nonce, authenticating: prekeyID + ephemeralPoint)
            guard let combined = box.combined, combined.count == Self.sealedSize else { throw Failure.malformed }
            return ephemeralPoint + combined
        }

        /// `R`, the first 65 bytes of a stored wrap: what the caller runs its ECDH against. `nil` for a wrong size;
        /// the generator is returned as it is, and refused by `open`.
        public static func ephemeralPoint(in stored: Data) -> Data? {
            stored.count == Self.storedSize ? Data(stored.prefix(PQForwardSecrecy.p256KeySize)) : nil
        }

        /// The 64-byte seed.
        public static func open(stored: Data, ecdhOutput: Data, prekeyPublicKey: Data, prekeyID: Data) throws -> Data {
            guard let point = Self.ephemeralPoint(in: stored) else { throw Failure.malformed }
            guard !Self.hasGeneratorX(point) else { throw Failure.generatorRefused }
            guard let key = Self.wrapKey(ecdhOutput: ecdhOutput, prekeyPublicKey: prekeyPublicKey, prekeyID: prekeyID) else {
                throw Failure.malformed
            }
            do {
                let box = try AES.GCM.SealedBox(combined: stored.suffix(Self.sealedSize))
                return try AES.GCM.open(box, using: key, authenticating: prekeyID + point)
            } catch {
                throw Failure.authenticationFailed
            }
        }
    }
}
