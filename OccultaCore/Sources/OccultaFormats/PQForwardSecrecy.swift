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

    //  CRYPTO_REVIEW_CHECKLIST — PQ Forward-Secret Slot Path (v3)
    //  ════════════════════════════════════════════════════════════
    //  The path: a slot sealed to a one-time or last-resort prekey that has an ML-KEM half (`Docs/Features/Crypto/
    //  PQ_FORWARD_SECRECY.md`). The combiner below, the seed wrap further down, and the code that calls them.
    //
    //  1. Key ownership map
    //     - Our prekey's ML-KEM half: a software `MLKEM1024.PrivateKey`. Only its 64-byte seed is stored, wrapped under a
    //       key from one ECDH by the prekey's Enclave P-256 half (`SeedWrap`), in the contact's sealed record beside that
    //       half (`PrekeyRecord.OwnKey.kemSealedSeed`, 157 bytes). It is in app memory only while a batch is made, our
    //       pending batch is sent, or a slot is opened.
    //     - Tag: none. No keychain item exists for it (`PQPrekeyKEMHalfEnclaveTests` checks that against a positive
    //       control). The sealed seed opens only on this phone, through the P-256 half.
    //     - Public half: sent inside a sealed batch (`WirePrekey.kemPublicKey`), derived by unwrapping when sent, never
    //       stored on our side. Their ML-KEM public keys are stored in our sealed record and are not secret.
    //     - `ssKEM`, the ECDH output and the slot key: in memory, for one derivation, on each side.
    //     - The exchange's ML-KEM secrets: as before, sealed under the local DB key, one pair per pairing.
    //     - Key material shared between contacts: no. One key per prekey, per batch, per contact.
    //
    //  2. Consumption events
    //     - A one-time prekey is consumed by the open of its slot: both halves leave the record in the same write
    //       (`PrekeyBookkeeper.consume`, applied through `SenderPrekeys.consume`), after the slot opens and its body
    //       digest and header check, and before anything that can still reject the bundle (Bugs 165, 181). A slot that
    //       doesn't open consumes nothing, an altered or missing `kemCiphertext` included. A failure after the slot opens
    //       deletes what a success deletes.
    //     - Last-resort keys are not consumed by use; they go with their batch, 30 days after it retires.
    //     - Buffers: the receive side's `ssKEM`, ECDH output and unwrapped seed are cleared by the functions that make them
    //       (`Manager.Crypto.kemSharedSecret`, `kemSlotKey`, `Manager.PrekeySecretsManager.kemPrivateKey`); the send side's
    //       by `Manager.Crypto.kemSendKey` and `deriveOutboundSlotKey`. The IKM inside `sessionKey` is a local value of this
    //       pure function and is not cleared, and CryptoKit owns the ML-KEM key's storage: both are known limits.
    //     - Idempotent and one-way: a second delivery finds no key and doesn't open. Not re-derivable once both halves
    //       are gone.
    //
    //  3. Multi-party trace — example: Alice sends to the group {Bob, Carol}
    //     - Alice holds Bob's one-time key B7 (P-256 + ML-KEM) and, Carol's one-time keys being used up, Carol's last-resort
    //       key C_LR (with an ML-KEM half). Each slot has its own ephemeral key.
    //     - Bob's slot: (ss1, ct1) = Encaps(B7.kem); key = `sessionKey(...)` with Bob's static secrets. Bob unwraps B7's
    //       seed, decapsulates, opens, and deletes both halves of B7.
    //     - Carol's slot: (ss2, ct2) = Encaps(C_LR.kem), with Carol's static secrets. Carol matches the derived prekey ID
    //       by HMAC, decapsulates and opens. C_LR stays.
    //     - Distinct between the slots: ephemeral keys, ciphertexts, ML-KEM secrets, prekeys, static secrets. Bob sees that
    //       Carol's slot exists and that it is the same size as his; opening it needs C_LR's two halves or Carol's secrets.
    //     - No two parties hold the same secret material; halves are never pooled across contacts.
    //     - Rejected, not repaired: a mixed batch, a `kemPublicKey` of the wrong length or failing the modulus check, a
    //       `kemCiphertext` of the wrong length on a key with a half (`slotDerivation`), a peer's first batch with halves
    //       when both phones didn't advertise ML-KEM prekeys in discovery. A key with a half and a slot without the field is
    //       an older sender's, and opens the old way.
    //     - The sender never seals such a key the old way: with no ML-KEM, or without the pairing's valid secrets, it skips
    //       the key (`takeInboundPrekey(canSealKEM:)`), and a seal that reaches one throws.
    //
    //  4. Security property verification
    //     4.1 Property: a slot sealed with `sessionKey` to a one-time prekey can't be opened once both halves of that
    //         prekey are deleted, by an adversary holding the bundle, the pairing's ML-KEM secrets, both phones'
    //         long-term and pair keys, and a quantum computer. It assumes ML-KEM-1024 is IND-CCA2, and that no older copy of
    //         the record survives (an image taken before the message was opened defeats any storage choice).
    //     4.2 Bound: computational. The key is HKDF over ecdh ‖ ssKEM ‖ s1 ‖ s2, secure while any one stays secret: ecdh
    //         (CDH on P-256, quantum-breakable), ssKEM (Module-LWE), s1 ‖ s2 (ML-KEM, lost when a phone is seized). Against
    //         the adversary above only ssKEM stands, and its private key is gone. `PQSendSealingTests.adversary` runs it,
    //         with its positive control.
    //     4.3 Domain separation: new HKDF info strings for the slot key and the seed wrap, distinct from every other; the
    //         pairing's batch digest has a second layout under `occulta-pairing-batch-v2`, every variable part
    //         length-prefixed, the first unchanged. No signing domain or signed payload changed. The IKM is fixed-length
    //         parts only. `kemCiphertext` is bound by SHA-256 in `info`, so a changed one derives another key. A KEM
    //         public key has a field of its own and is checked on arrival, so it can't stand in for a P-256 key.
    //         The exchange advertises ML-KEM prekeys in its discovery message, which the transcript covers, so removing or
    //         adding it changes the words.
    //     4.4 Harvest-now: an observer records the ephemeral key, `prekeyID`, `kemCiphertext`, the sealed slot and body.
    //         The ML-KEM public keys travel inside sealed batches and are never seen. Against a pure recorder with a quantum
    //         computer the static secrets and ssKEM both protect, where only the static secrets did; against one who later
    //         seizes a phone, ssKEM protects every message whose prekey was consumed. In scope for hybrid PQ (#23): this is
    //         its forward-secret half.
    //     4.5 Access control: the P-256 half is made by `PrekeySecretsManager.generateEnclaveKeys` with
    //         `SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    //         [.privateKeyUsage], &error)`. The ML-KEM half has none of its own: its seed opens only through an ECDH by that
    //         half, so it inherits those flags. No biometry, no `LAContext`, nothing invalidated by re-enrolment. Whoever
    //         holds the unlocked phone can decapsulate any key not yet consumed, as with the P-256 half today.
    //     4.6 Prekey public keys: one-time use is enforced and both private halves are deleted on a successful open;
    //         pools are per device and per contact; exhaustion falls to the last-resort key, which has a half of its own,
    //         then to the long-term key, never to plaintext; a KEM public key is never taken for a P-256 or identity key.
    //         Issuance (`generateOwnKeys`): a batch carries halves on every key and its last-resort key or on none. A half
    //         that can't be made gives a batch without any, rather than failing the open it follows: a silent downgrade of
    //         that batch to today's properties, never a failed receive.
    //     4.7 Not achieved:
    //         - post-compromise security: a seized phone's static secrets and an active adversary allow impersonation from
    //           then on;
    //         - an ML-KEM private key that never leaves hardware: it is in app memory while used;
    //         - post-quantum sender authentication: the ephemeral-key signature is ECDSA, and only the static secrets in
    //           the key stop a quantum forger, which a seized phone gives up;
    //         - messages to a last-resort key: forward secrecy only from that key's deletion, 30 days after its batch
    //           retires, and indefinitely without a reply;
    //         - unopened messages: openable with the unlocked phone until opened or swept, with no quantum computer;
    //         - long-term slots: no forward secrecy of either kind, post-quantum protection only from the static secrets;
    //         - pairings without the exchange's ML-KEM secrets, phones below iOS 26, Carol's bootstrap slots (sealed to
    //           Bob's card key), keys issued before the migration pass, and messages from older builds (including a contact
    //           who downgraded, even to a key with a half): today's properties;
    //         - replay resistance for last-resort bundles: unchanged;
    //         - hiding that a batch rides a message, by size: not addressed here (D-PQ9);
    //         - an image taken before opening, plus the phone later.
    //
    //  5. Layer boundary check
    //     - `sessionKey`, `slotDerivation`, `SeedWrap` (HKDF and AES-GCM over an ECDH output passed in as `Data`), the
    //       filler sampler and the batch digest v2: pure, in this package, `Data` in and `SymmetricKey` or `Data` out, no
    //       SwiftData, UI or `KeyManagerProtocol`. Pinned by `InteropVectors.json`.
    //     - The ECDH, the unwrap and the ML-KEM calls are in `Manager.PrekeySecretsManager` (iOS 26), next to the P-256
    //       half; the choice of derivation and the clearing of buffers are in `Manager.Crypto`.
    //     - Tests: software P-256 keys (the same ECDH) and CryptoKit's software ML-KEM run everywhere. Only the tests that
    //       need a real Enclave or its blobs are gated with `.enabled(if: secureEnclaveAvailable())`.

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
