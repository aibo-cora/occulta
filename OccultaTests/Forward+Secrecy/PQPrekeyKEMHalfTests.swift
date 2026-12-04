//
//  PQPrekeyKEMHalfTests.swift
//  OccultaTests
//
//  Stage 3 of `Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §14: `PrekeySecretsManager` makes a prekey's ML-KEM half and
//  unwraps it again (§3.5). Nothing calls it from batch creation yet.
//
//  The software suites run anywhere: the prekey's P-256 half is a software key, which has the same ECDH as an Enclave one.
//  The last suite needs an Enclave for the real half. Everything ML-KEM is behind iOS 26.
//

import Testing
import CryptoKit
import Foundation
import Security
@testable import Occulta
@testable import OccultaCore
@testable import OccultaFormats

private typealias Manager_ = Manager.PrekeySecretsManager

private func recordID() -> Data {
    withUnsafeBytes(of: UUID().uuid) { Data($0) }
}

@Suite("PrekeySecretsManager — an ML-KEM half, with a software P-256 half")
struct PQPrekeyKEMHalfSoftwareTests {

    let prekey = P256.KeyAgreement.PrivateKey()

    @available(iOS 26, *)
    @Test("A half is a 157-byte wrapped seed and a valid 1,568-byte encapsulation key")
    func shapes() throws {
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: recordID())
        #expect(half.sealedSeed.count == PQForwardSecrecy.SeedWrap.storedSize && half.sealedSeed.count == 157)
        #expect(half.publicKey.count == 1_568)
        #expect(MLKEMKeyCheck.isValidEncapsulationKey1024(half.publicKey))
    }

    @available(iOS 26, *)
    @Test("The rebuilt public key is the one made, and the rebuilt key decapsulates what was encapsulated to it")
    func rebuiltMatches() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)

        #expect(try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: id, prekey: self.prekey) == half.publicKey)

        let encapsulated = try MLKEM1024.PublicKey(rawRepresentation: half.publicKey).encapsulate()
        let key = try Manager_.kemPrivateKey(sealedSeed: half.sealedSeed, prekeyID: id, prekey: self.prekey)
        let secret = try key.decapsulate(encapsulated.encapsulated)
        #expect(secret == encapsulated.sharedSecret)
    }

    @available(iOS 26, *)
    @Test("It fits the record: the wrapped seed is an OwnKey's, and the ID is the record's 16 raw bytes")
    func fitsRecord() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        let key = PrekeyRecord.OwnKey(id: id, blob: Data(count: 143), publicKey: nil, kemSealedSeed: half.sealedSeed)
        #expect(key.id.count == 16 && key.kemSealedSeed?.count == 157)
        #expect(try Manager_.kemPublicKey(sealedSeed: try #require(key.kemSealedSeed), prekeyID: key.id, prekey: self.prekey) == half.publicKey)
    }

    @available(iOS 26, *)
    @Test("Two halves for the same prekey and ID differ: a fresh seed, a fresh R and a fresh nonce each time")
    func halvesDiffer() throws {
        let id = recordID()
        let first = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        let second = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        #expect(first.publicKey != second.publicKey)
        #expect(first.sealedSeed != second.sealedSeed)
        #expect(first.sealedSeed.prefix(65) != second.sealedSeed.prefix(65), "R is not reused")
    }

    @available(iOS 26, *)
    @Test("A full batch of 16 makes 16 distinct halves, each opening only under its own prekey and ID")
    func batch() throws {
        let keys = (0..<16).map { _ in P256.KeyAgreement.PrivateKey() }
        let ids = (0..<16).map { _ in recordID() }
        let halves = try zip(keys, ids).map { try Manager_.makeKEMHalf(for: $0, prekeyID: $1) }

        #expect(Set(halves.map(\.publicKey)).count == 16)
        for index in 0..<16 {
            #expect(try Manager_.kemPublicKey(sealedSeed: halves[index].sealedSeed, prekeyID: ids[index], prekey: keys[index]) == halves[index].publicKey)
            let other = (index + 1) % 16
            #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
                _ = try Manager_.kemPublicKey(sealedSeed: halves[index].sealedSeed, prekeyID: ids[other], prekey: keys[index])
            }
        }
    }

    // MARK: Refusals

    @available(iOS 26, *)
    @Test("Another prekey's P-256 half doesn't unwrap it")
    func anotherPrekey() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
            _ = try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: id, prekey: P256.KeyAgreement.PrivateKey())
        }
    }

    @available(iOS 26, *)
    @Test("Another prekey ID doesn't unwrap it: a wrapped seed moved to another entry fails")
    func anotherPrekeyID() throws {
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: recordID())
        #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
            _ = try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: recordID(), prekey: self.prekey)
        }
    }

    @available(iOS 26, *)
    @Test("Another R doesn't unwrap it: the stored point is part of the key and the AAD")
    func anotherR() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        let swapped = P256.KeyAgreement.PrivateKey().publicKey.x963Representation + half.sealedSeed.dropFirst(65)
        #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
            _ = try Manager_.kemPublicKey(sealedSeed: swapped, prekeyID: id, prekey: self.prekey)
        }
    }

    @available(iOS 26, *)
    @Test("A flipped byte anywhere in the wrapped seed fails: R, nonce, ciphertext and the tag")
    func flippedByte() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        for index in [10, 40, 66, 70, 100, 140, 156] {
            var changed = half.sealedSeed
            changed[index] ^= 0x01
            #expect(throws: (any Error).self, "byte \(index)") {
                _ = try Manager_.kemPublicKey(sealedSeed: changed, prekeyID: id, prekey: self.prekey)
            }
        }
        var tag = half.sealedSeed
        tag[tag.count - 1] ^= 0x01
        #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
            _ = try Manager_.kemPublicKey(sealedSeed: tag, prekeyID: id, prekey: self.prekey)
        }
    }

    @available(iOS 26, *)
    @Test("A wrong-size wrapped seed is malformed")
    func wrongSize() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        for sealed in [Data(), half.sealedSeed.dropLast(), half.sealedSeed + Data([0])] {
            #expect(throws: PQForwardSecrecy.SeedWrap.Failure.malformed) {
                _ = try Manager_.kemPublicKey(sealedSeed: sealed, prekeyID: id, prekey: self.prekey)
            }
        }
    }

    @available(iOS 26, *)
    @Test("A wrapped seed whose R is the generator, or its negation, is refused before any ECDH")
    func generatorRefused() throws {
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: self.prekey, prekeyID: id)
        let negated = PQForwardSecrecy.SeedWrap.generator.prefix(33) + Data(hexString: "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a")
        for point in [PQForwardSecrecy.SeedWrap.generator, Data(negated)] {
            #expect(throws: PQForwardSecrecy.SeedWrap.Failure.generatorRefused) {
                _ = try Manager_.kemPublicKey(sealedSeed: point + half.sealedSeed.dropFirst(65), prekeyID: id, prekey: self.prekey)
            }
        }
    }
}

private extension Data {
    init(hexString: String) {
        var bytes = [UInt8]()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            bytes.append(UInt8(hexString[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}

// MARK: - With a real Enclave half

private func secureEnclaveAvailable() -> Bool {
    (try? Manager.Key().createHybridLocalEncryptionKey()) != nil
}

/// How many keychain items of the classes a stored key could land in the app holds.
private func keychainItemCount() -> Int {
    [kSecClassKey, kSecClassGenericPassword, kSecClassInternetPassword].reduce(0) { total, itemClass in
        let query: [String: Any] = [
            kSecClass as String: itemClass,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var items: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &items) == errSecSuccess else { return total }
        return total + ((items as? [[String: Any]])?.count ?? 0)
    }
}

@MainActor
@Suite("PrekeySecretsManager — a batch's halves are all made or none")
struct PQAttachingHalvesTests {

    private struct Failed: Error {}

    private func keys(_ count: Int) -> [PrekeyRecord.OwnKey] {
        (0..<count).map { _ in PrekeyRecord.OwnKey(id: recordID(), blob: Data([1, 2, 3]), publicKey: nil) }
    }

    @Test("Every key gets the seed made for its own ID")
    func allGetOne() throws {
        let batch = self.keys(4)

        let halved = try #require(Manager_.attachingHalves(to: batch, attempts: 3) { _, id in id + Data([9]) })

        #expect(halved.map(\.kemSealedSeed) == batch.map { $0.id + Data([9]) })
        #expect(halved.map(\.id) == batch.map(\.id), "nothing else about a key changes")
    }

    @Test("A half that fails is tried again, and the batch keeps its halves")
    func retried() throws {
        var calls = 0
        let halved = try #require(Manager_.attachingHalves(to: self.keys(3), attempts: 3) { _, _ in
            calls += 1
            if calls == 1 || calls == 2 { throw Failed() }
            return Data([7])
        })

        #expect(halved.allSatisfy { $0.kemSealedSeed == Data([7]) })
        #expect(calls == 5, "two failures on the first key, then one try each")
    }

    @Test("A key whose half can't be made in the tries given leaves the whole batch without halves")
    func givenUp() {
        var calls = 0
        let halved = Manager_.attachingHalves(to: self.keys(3), attempts: 3) { _, id in
            calls += 1
            if calls > 1 { throw Failed() }   // the first key is made; the second never is
            return id
        }

        #expect(halved == nil, "never a batch with halves on some keys")
        #expect(calls == 1 + 3, "the tries stop at the attempts")
    }

    @Test("A key with no blob can't have a half")
    func noBlob() {
        let batch = [PrekeyRecord.OwnKey(id: recordID(), blob: nil, publicKey: Data())]

        #expect(Manager_.attachingHalves(to: batch, attempts: 3) { _, id in id } == nil)
    }
}

@MainActor
@Suite("PrekeySecretsManager — an ML-KEM half, with an Enclave P-256 half", .serialized)
struct PQPrekeyKEMHalfEnclaveTests {

    let pm = Manager.PrekeySecretsManager()

    @available(iOS 26, *)
    @Test("The wrap with a real Enclave half unwraps through its blob, and not under another Enclave key", .enabled(if: secureEnclaveAvailable()))
    func enclaveWrap() throws {
        let blobs = try self.pm.generateEnclaveKeys(count: 2)
        let id = recordID()

        let half = try Manager_.makeKEMHalf(forBlob: blobs[0], prekeyID: id)

        #expect(try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: id, blob: blobs[0]) == half.publicKey)
        #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
            _ = try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: id, blob: blobs[1])
        }
        #expect(throws: PQForwardSecrecy.SeedWrap.Failure.authenticationFailed) {
            _ = try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: recordID(), blob: blobs[0])
        }
    }

    @available(iOS 26, *)
    @Test("A half made with the Enclave key itself unwraps with it, as a key rebuilt from its blob does",
          .enabled(if: secureEnclaveAvailable()))
    func enclaveKeyObject() throws {
        let blob = try #require(try self.pm.generateEnclaveKeys(count: 1).first)
        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        let id = recordID()
        let half = try Manager_.makeKEMHalf(for: enclaveKey, prekeyID: id)
        #expect(try Manager_.kemPublicKey(sealedSeed: half.sealedSeed, prekeyID: id, prekey: enclaveKey) == half.publicKey)
    }

    @available(iOS 26, *)
    @Test("A full batch, 15 keys and a last-resort key with their halves, leaves no keychain item", .enabled(if: secureEnclaveAvailable()))
    func noKeychainItem() throws {
        let contactID = "kemhalf.\(UUID().uuidString)"
        defer { self.pm.deleteAllKeys(for: contactID) }

        // Positive control: a keychain prekey is an item, so the count sees what a stored key would add.
        let before = keychainItemCount()
        _ = try self.pm.generateBatch(contactID: contactID, count: 1)
        #expect(keychainItemCount() > before, "the count must see a keychain prekey, or a flat count below means nothing")

        let baseline = keychainItemCount()
        let blobs = try self.pm.generateEnclaveKeys(count: 16)
        let halves = try blobs.map { try Manager_.makeKEMHalf(forBlob: $0, prekeyID: recordID()) }
        #expect(halves.count == 16 && Set(halves.map(\.publicKey)).count == 16)
        #expect(keychainItemCount() == baseline, "the Enclave keys are blobs and the halves are wrapped seeds: the record holds all of it")
    }
}
