//
//  PrekeyGenerationMeasurementTests.swift
//  OccultaTests
//
//  ⚠️  Requires a Secure Enclave.
//
//  Supports `Docs/Features/Prekey Continuity/DESIGN.md` decisions D4 (batch size) and D9 (prekeys as
//  Enclave blobs in the sealed record, software keys as a fallback only with the owner's sign-off).
//
//  Asserted:
//    - creating a CryptoKit Enclave key leaves no keychain item behind (D9's premise that the record
//      holds the only copy), checked against a positive control so a "not found" means something.
//
//  Measured and attached as `prekey-measurement.txt`, not asserted, because the numbers belong to the
//  hardware they ran on:
//    - batch generation: today's keychain path, CryptoKit Enclave keys, software keys;
//    - opening one message: today's keychain lookup + ECDH, against rebuilding from a blob + ECDH;
//    - the size of an Enclave key's `dataRepresentation`, which sizes the record field;
//    - deriving a public key from a blob, per key and per send of 16, which the pending batch does instead of
//      storing them (attached separately as `prekey-publickey-measurement.txt`).
//
//  And, for the post-quantum forward secrecy design (`PQ_FORWARD_SECRECY.md` §6, `prekey-kem-measurement.txt`):
//    - generating a batch's ML-KEM halves, seed wrap included, beside today's P-256 generation;
//    - deriving a pending batch's public keys by unwrapping;
//    - opening: one unwrap and one decapsulation;
//    - one encapsulation, and one ciphertext filler.
//
//  D4 is decided at 15/5 without device numbers. An iPhone 11 run is needed only to revisit 50/15.
//
//  ⚠️  Never run this on a phone that holds real Occulta data. The suite is hosted in Occulta.app, so a
//  device run installs a Debug build over the real install and launches it against the real data. Use a
//  phone with nothing on it you need. To read the numbers:
//
//    xcodebuild -project Occulta.xcodeproj -scheme OccultaTests \
//      -destination 'platform=iOS,name=<device name>' \
//      -only-testing:OccultaTests/PrekeyGenerationMeasurementTests test
//    xcrun xcresulttool export attachments --path <the .xcresult it prints> --output-path <dir>
//

import Testing
import CryptoKit
import Foundation
import Security

@testable import Occulta
@testable import OccultaFormats

private func secureEnclaveAvailable() -> Bool {
    (try? Manager.Key().createHybridLocalEncryptionKey()) != nil
}

@Suite("Prekey generation — Enclave blob measurement (D4, D9)")
@MainActor struct PrekeyGenerationMeasurementTests {

    let pm    = Manager.PrekeySecretsManager()
    let clock = ContinuousClock()

    /// The proposed batch (D4). Today's is `PrekeySecretsManager.defaultBatchSize`.
    static let proposedBatchSize = 50

    @Test("A CryptoKit Enclave key leaves no keychain item", .enabled(if: secureEnclaveAvailable()))
    func cryptoKitKeyLeavesNoKeychainItem() throws {
        let contactID = "measure.\(UUID().uuidString)"
        defer { self.pm.deleteAllKeys(for: contactID) }

        // Positive control: a keychain prekey is found by the hash of its public key. Without this,
        // "not found" below could mean the lookup is wrong rather than that nothing was saved.
        let control = try #require(try self.pm.generateBatch(contactID: contactID, count: 1).first)
        #expect(Self.keychainItemCount(publicKey: control.publicKey) == 1,
                "the lookup must find a known keychain prekey, or its negative result means nothing")

        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: try Self.prekeyAccessControl())
        #expect(Self.keychainItemCount(publicKey: key.publicKey.x963Representation) == 0,
                "the record must hold the only copy of the blob")
    }

    @Test("Generation and open costs, attached for D4", .enabled(if: secureEnclaveAvailable()))
    func measureGenerationAndOpen() throws {
        let contactID = "measure.\(UUID().uuidString)"
        defer { self.pm.deleteAllKeys(for: contactID) }

        var report = ["device: \(Self.deviceModel()), \(ProcessInfo.processInfo.operatingSystemVersionString)"]
        defer { Attachment.record(report.joined(separator: "\n"), named: "prekey-measurement.txt") }

        let batch    = Manager.PrekeySecretsManager.defaultBatchSize
        let proposed = Self.proposedBatchSize
        let access   = try Self.prekeyAccessControl()

        // ── Generation ───────────────────────────────────────────────────
        var keychainPrekeys: [Prekey] = []
        let keychainBatch = try self.clock.measure {
            keychainPrekeys = try self.pm.generateBatch(contactID: contactID, count: batch)
        }
        report.append("keychain batch of \(batch) (today): \(Self.ms(keychainBatch)) total")

        var enclaveKeys: [SecureEnclave.P256.KeyAgreement.PrivateKey] = []
        var enclaveTimes: [Duration] = []
        for _ in 0..<proposed {
            enclaveTimes.append(try self.clock.measure {
                enclaveKeys.append(try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access))
            })
        }
        report.append("CryptoKit Enclave, per key: \(Self.stats(enclaveTimes))")
        report.append("CryptoKit Enclave batch of \(batch): \(Self.ms(enclaveTimes.prefix(batch).reduce(.zero, +))) total")
        report.append("CryptoKit Enclave batch of \(proposed): \(Self.ms(enclaveTimes.reduce(.zero, +))) total")

        var softwareTimes: [Duration] = []
        for _ in 0..<proposed {
            softwareTimes.append(self.clock.measure { _ = P256.KeyAgreement.PrivateKey() })
        }
        report.append("software (fallback), per key: \(Self.stats(softwareTimes))")
        report.append("software batch of \(proposed): \(Self.ms(softwareTimes.reduce(.zero, +))) total")

        // ── Record field size ────────────────────────────────────────────
        let sizes = enclaveKeys.map { $0.dataRepresentation.count }
        report.append("dataRepresentation bytes: min \(sizes.min()!), max \(sizes.max()!)")

        // ── Opening one message: the receive path's per-message key work ───
        let sender = P256.KeyAgreement.PrivateKey().publicKey
        let senderSecKey = try #require(Self.publicSecKey(x963: sender.x963Representation))

        var keychainOpen: [Duration] = []
        for prekey in keychainPrekeys {
            keychainOpen.append(try self.clock.measure {
                let privateKey = try #require(self.pm.retrievePrivateKey(for: prekey))
                _ = try #require(Self.ecdh(privateKey, senderSecKey))
            })
        }
        report.append("open, keychain lookup + ECDH (today): \(Self.stats(keychainOpen))")

        let blobs = enclaveKeys.prefix(batch).map { $0.dataRepresentation }
        var blobOpen: [Duration] = []
        for blob in blobs {
            blobOpen.append(try self.clock.measure {
                let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
                _ = try key.sharedSecretFromKeyAgreement(with: sender)
            })
        }
        report.append("open, rebuild from blob + ECDH (D9): \(Self.stats(blobOpen))")
    }

    /// The cost of deriving the pending batch's public keys from their blobs on every send, which the record does
    /// instead of storing them (decided 2026-10-11). A send carries the whole pending batch: 15 one-time keys, and
    /// from stage 2 a last-resort key, so 16. Today's alternative, copying stored keys, is measured alongside.
    @Test("Public keys derived from blobs, attached", .enabled(if: secureEnclaveAvailable()))
    func measurePublicKeyFromBlob() throws {
        var report = ["device: \(Self.deviceModel()), \(ProcessInfo.processInfo.operatingSystemVersionString)"]
        defer { Attachment.record(report.joined(separator: "\n"), named: "prekey-publickey-measurement.txt") }

        let access = try Self.prekeyAccessControl()
        let keys = try (0..<16).map { _ in try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access) }
        let blobs = keys.map(\.dataRepresentation)
        let stored = keys.map(\.publicKey.x963Representation)
        #expect(blobs.map(Manager.PrekeySecretsManager.publicKey(ofBlob:)) == stored,
                "a public key derived from a blob must be the key's own")

        var perKey: [Duration] = []
        var perSend: [Duration] = []
        var copied: [Duration] = []
        for _ in 0..<20 {
            for blob in blobs {
                perKey.append(self.clock.measure { _ = Manager.PrekeySecretsManager.publicKey(ofBlob: blob) })
            }
            perSend.append(self.clock.measure { _ = blobs.map(Manager.PrekeySecretsManager.publicKey(ofBlob:)) })
            copied.append(self.clock.measure { _ = stored.map { $0 } })
        }
        report.append("one key, public key from blob: \(Self.stats(perKey))")
        report.append("one send, 16 public keys from blobs: \(Self.stats(perSend))")
        report.append("one send, 16 stored public keys: \(Self.stats(copied))")
    }

    /// The cost of the ML-KEM halves (`PQ_FORWARD_SECRECY.md` §3.5, §6), each row over a batch of 16 (15 one-time keys and
    /// a last-resort key) and several runs. Every ML-KEM figure is software; the Enclave work is the P-256 half's key and
    /// the one ECDH that wraps or unwraps a seed.
    @available(iOS 26, *)
    @Test("ML-KEM halves: generation, public keys, opening, encapsulation and filler, attached", .enabled(if: secureEnclaveAvailable()))
    func measureKEMHalves() throws {
        typealias PM = Manager.PrekeySecretsManager
        var report = ["device: \(Self.deviceModel()), \(ProcessInfo.processInfo.operatingSystemVersionString)"]
        defer { Attachment.record(report.joined(separator: "\n"), named: "prekey-kem-measurement.txt") }

        let runs = 10, batch = 16
        let newID = { withUnsafeBytes(of: UUID().uuid) { Data($0) } }
        report.append("each row: \(runs) runs of \(batch) keys; median, then range (min–max)")

        // ── 1. Generating a batch ────────────────────────────────────────
        var p256Runs: [Duration] = [], halfRuns: [Duration] = [], softwareRuns: [Duration] = []
        var blobs: [Data] = [], ids: [Data] = [], halves: [PM.KEMHalf] = []
        for _ in 0..<runs {
            p256Runs.append(try self.clock.measure { blobs = try self.pm.generateEnclaveKeys(count: batch) })
            ids = (0..<batch).map { _ in newID() }
            halfRuns.append(try self.clock.measure {
                halves = try zip(blobs, ids).map { try PM.makeKEMHalf(forBlob: $0, prekeyID: $1) }
            })
            let software = (0..<batch).map { _ in P256.KeyAgreement.PrivateKey() }
            softwareRuns.append(try self.clock.measure {
                _ = try zip(software, ids).map { try PM.makeKEMHalf(for: $0, prekeyID: $1) }
            })
        }
        report.append("1a. 16 Enclave P-256 keys (today's generation): \(Self.range(p256Runs))")
        report.append("1b. 16 ML-KEM halves for those keys, seed wrap included (blob rebuilt, one Enclave ECDH each): \(Self.range(halfRuns))")
        report.append("1c. the same 16 halves with software P-256 halves, so without the Enclave: \(Self.range(softwareRuns))")

        // ── 2. Deriving a pending batch's public keys ────────────────────
        var deriveRuns: [Duration] = []
        for _ in 0..<runs {
            deriveRuns.append(try self.clock.measure {
                for index in 0..<batch {
                    _ = try PM.kemPublicKey(sealedSeed: halves[index].sealedSeed, prekeyID: ids[index], blob: blobs[index])
                }
            })
        }
        report.append("2.  deriving 16 public keys, 16 unwraps (a send's cost): \(Self.range(deriveRuns))")

        // ── 3. Opening: one unwrap and one decapsulation ─────────────────
        let ciphertexts = try halves.map { try MLKEM1024.PublicKey(rawRepresentation: $0.publicKey).encapsulate().encapsulated }
        var openRuns: [Duration] = []
        for _ in 0..<runs {
            for index in 0..<batch {
                openRuns.append(try self.clock.measure {
                    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blobs[index])
                    _ = try PM.kemPrivateKey(sealedSeed: halves[index].sealedSeed, prekeyID: ids[index], prekey: key)
                        .decapsulate(ciphertexts[index])
                })
            }
        }
        report.append("3.  opening one slot, blob rebuilt + unwrap + decapsulation: \(Self.range(openRuns))")

        // ── 3b. Opening through the receive path's own derivation (stage 4) ─
        // The whole key for one slot, as `deriveInboundKey` takes it: blob rebuilt, the slot's ECDH, and for a half the
        // second ECDH, the decapsulation and the combiner. The classical figure is what a slot to a key without a half costs.
        let secrets = QuantumKeyMaterial(
            encapsulatedSecret: Data(repeating: 1, count: 32), decapsulatedSecret: Data(repeating: 2, count: 32),
            ourCiphertext: Data(), peerCiphertext: Data()
        )
        let crypto = Manager.Crypto()
        let ephemeral = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
        var classicalSlotRuns: [Duration] = [], kemSlotRuns: [Duration] = []
        for _ in 0..<runs {
            for index in 0..<batch {
                classicalSlotRuns.append(try self.clock.measure {
                    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blobs[index])
                    _ = crypto.deriveCryptoKitSlotKey(
                        agreement: key, kem: nil, ephemeralPublicKey: ephemeral, kemCiphertext: nil, quantumMaterial: secrets
                    )
                })
                kemSlotRuns.append(try self.clock.measure {
                    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blobs[index])
                    _ = crypto.deriveCryptoKitSlotKey(
                        agreement: key, kem: PrekeyKEMSeed(sealedSeed: halves[index].sealedSeed, prekeyID: ids[index]),
                        ephemeralPublicKey: ephemeral, kemCiphertext: ciphertexts[index], quantumMaterial: secrets
                    )
                })
            }
        }
        report.append("3b. a slot's key, key without a half (today's): \(Self.range(classicalSlotRuns))")
        report.append("3c. a slot's key, key with a half (§3.1, receive path): \(Self.range(kemSlotRuns))")

        // ── 4. Sending: one encapsulation, one filler ────────────────────
        var encapsulateRuns: [Duration] = [], fillerRuns: [Duration] = []
        for _ in 0..<runs {
            for half in halves {
                encapsulateRuns.append(try self.clock.measure {
                    _ = try MLKEM1024.PublicKey(rawRepresentation: half.publicKey).encapsulate()
                })
                fillerRuns.append(self.clock.measure { _ = KEMCiphertextFiller.make() })
            }
        }
        report.append("4a. one encapsulation, key parsed: \(Self.range(encapsulateRuns))")
        report.append("4b. one ciphertext filler: \(Self.range(fillerRuns))")
    }

    // MARK: - Helpers

    /// The access control `PrekeySecretsManager.generateBatch` gives its keys, so both paths are measured
    /// under the same constraints.
    private static func prekeyAccessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &error
        ) else { throw error!.takeRetainedValue() as Error }
        return access
    }

    /// Keychain keys whose application label matches this public key. For an EC key the label is the
    /// SHA-1 of its X9.63 public key; the positive control above confirms that on the running OS.
    private static func keychainItemCount(publicKey x963: Data) -> Int {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationLabel as String: Data(Insecure.SHA1.hash(data: x963)),
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var items: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess else { return 0 }
        return (items as? [[String: Any]])?.count ?? 0
    }

    private static func ecdh(_ privateKey: SecKey, _ peer: SecKey) -> Data? {
        var error: Unmanaged<CFError>?
        return SecKeyCopyKeyExchangeResult(
            privateKey, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, &error
        ) as Data?
    }

    private static func publicSecKey(x963: Data) -> SecKey? {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256
        ]
        return SecKeyCreateWithData(x963 as CFData, attrs as CFDictionary, nil)
    }

    private static func deviceModel() -> String {
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] {
            return "\(simulated) (Simulator)"
        }
        var system = utsname()
        uname(&system)
        return withUnsafeBytes(of: system.machine) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
    }

    private static func milliseconds(_ duration: Duration) -> Double {
        let (seconds, attoseconds) = duration.components
        return Double(seconds) * 1_000 + Double(attoseconds) / 1e15
    }

    private static func ms(_ duration: Duration) -> String {
        String(format: "%.2f ms", Self.milliseconds(duration))
    }

    /// Median and range, for the rows that report a whole run.
    private static func range(_ durations: [Duration]) -> String {
        let sorted = durations.map(Self.milliseconds).sorted()
        return String(format: "median %.2f ms (%.2f–%.2f ms), n = %d", sorted[sorted.count / 2], sorted.first!, sorted.last!, sorted.count)
    }

    private static func stats(_ durations: [Duration]) -> String {
        let sorted = durations.map(Self.milliseconds).sorted()
        let median = sorted[sorted.count / 2]
        let p90    = sorted[Int(Double(sorted.count - 1) * 0.9)]
        return String(format: "median %.2f ms, p90 %.2f ms, max %.2f ms (n = %d)",
                      median, p90, sorted.last!, sorted.count)
    }
}
