//
//  PQForwardSecrecyPureTests.swift
//  OccultaTests
//
//  `Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §12 "Pure", stage 1: the combiner, the seed wrap's pure half, the
//  filler sampler, batch digest v2 and the two decode-only wire fields. Known-answer vectors are in
//  `InteropVectors.json` (`pqfs.*`); these tests are what the vectors can't say: sensitivity, refusals, statistics.
//

import Testing
import Foundation
import CryptoKit
@testable import Occulta
@testable import OccultaFormats

private func random(_ count: Int) -> Data { Data((0..<count).map { _ in UInt8.random(in: .min ... .max) }) }
private func point() -> Data { P256.KeyAgreement.PrivateKey().publicKey.x963Representation }
private func bytes(_ key: SymmetricKey) -> Data { key.withUnsafeBytes { Data($0) } }
private extension Data {
    init(hexBytes hex: String) {
        self.init(stride(from: 0, to: hex.count, by: 2).map { i in
            UInt8(hex[hex.index(hex.startIndex, offsetBy: i)..<hex.index(hex.startIndex, offsetBy: i + 2)], radix: 16)!
        })
    }
}
private func flipped(_ data: Data, at index: Int = 0) -> Data { var copy = data; copy[copy.startIndex + index] ^= 0x01; return copy }

// MARK: - Combiner

@MainActor
@Suite("PQ forward secrecy — the combiner (§3.1)")
struct PQCombinerTests {

    struct Inputs {
        var ecdh = random(32), ssKEM = random(32), s1 = random(32), s2 = random(32)
        var ephemeral = point(), prekey = point(), ciphertext = random(1_568)

        func key() -> Data? {
            PQForwardSecrecy.sessionKey(
                ecdhOutput: self.ecdh, kemSharedSecret: self.ssKEM, staticSecrets: (self.s1, self.s2),
                ephemeralPublicKey: self.ephemeral, prekeyPublicKey: self.prekey, kemCiphertext: self.ciphertext
            ).map(bytes)
        }
    }

    @Test("The key is 32 bytes and repeatable")
    func repeatable() throws {
        let inputs = Inputs()
        let key = try #require(inputs.key())
        #expect(key.count == 32)
        #expect(key == inputs.key())
    }

    @Test("Changing any one input changes the key")
    func everyInputMatters() throws {
        let base = Inputs()
        let key = try #require(base.key())
        var variants: [(String, Inputs)] = []
        var v = base; v.ecdh = flipped(base.ecdh); variants.append(("ecdh", v))
        v = base; v.ssKEM = flipped(base.ssKEM); variants.append(("ssKEM", v))
        v = base; v.s1 = flipped(base.s1); variants.append(("s1", v))
        v = base; v.s2 = flipped(base.s2); variants.append(("s2", v))
        v = base; v.ephemeral = point(); variants.append(("ephemeral key (the salt)", v))
        v = base; v.prekey = point(); variants.append(("prekey key (the salt)", v))
        for index in [0, 700, 1_567] {
            v = base; v.ciphertext = flipped(base.ciphertext, at: index); variants.append(("one bit of the ciphertext at \(index)", v))
        }
        for (name, variant) in variants { #expect(variant.key() != key, "\(name) did not change the key") }
        #expect(Set(variants.compactMap { $0.1.key() }).count == variants.count, "no two variants share a key")
    }

    @Test("Swapping the two static secrets does not change the key")
    func staticsAreSorted() throws {
        let inputs = Inputs()
        var swapped = inputs
        swapped.s1 = inputs.s2
        swapped.s2 = inputs.s1
        #expect(try #require(swapped.key()) == inputs.key())
    }

    @Test("Swapping the ephemeral and prekey public keys does not change the key (the salt is an XOR)")
    func saltIsSymmetric() throws {
        let inputs = Inputs()
        var swapped = inputs
        swapped.ephemeral = inputs.prekey
        swapped.prekey = inputs.ephemeral
        #expect(try #require(swapped.key()) == inputs.key())
    }

    @Test("It differs from the key of the path without ML-KEM, for the same ECDH and statics")
    func differsFromForwardSecretSessionKey() throws {
        let inputs = Inputs()
        let material = QuantumKeyMaterial(
            encapsulatedSecret: inputs.s1, decapsulatedSecret: inputs.s2, ourCiphertext: Data(), peerCiphertext: Data()
        )
        let old = try #require(Manager.Key.forwardSecretSessionKey(
            ecdhOutput: inputs.ecdh, ownPublicKey: inputs.ephemeral, peerMaterial: inputs.prekey, quantumMaterial: material
        ))
        #expect(bytes(old) != inputs.key())
        // Control: the old derivation is the one with the same statics, so the comparison means something.
        #expect(bytes(old).count == 32)
    }

    @Test("An input of the wrong size derives nothing")
    func wrongSizes() {
        let ok = Inputs()
        func derive(_ edit: (inout Inputs) -> Void) -> Data? { var v = ok; edit(&v); return v.key() }
        #expect(ok.key() != nil)
        #expect(derive { $0.ecdh = random(31) } == nil)
        #expect(derive { $0.ssKEM = random(33) } == nil)
        #expect(derive { $0.s1 = Data() } == nil)
        #expect(derive { $0.s2 = random(31) } == nil)
        #expect(derive { $0.ephemeral = random(64) } == nil)
        #expect(derive { $0.prekey = random(66) } == nil)
        #expect(derive { $0.ciphertext = random(1_567) } == nil)
        #expect(derive { $0.ciphertext = random(1_569) } == nil)
    }
}

// MARK: - Seed wrap

@Suite("PQ forward secrecy — the seed wrap (§3.5)")
struct PQSeedWrapTests {

    typealias Wrap = PQForwardSecrecy.SeedWrap

    /// A software prekey and a throwaway point, with the ECDH output from both sides.
    struct Fixture {
        let prekey = P256.KeyAgreement.PrivateKey()
        let throwaway = P256.KeyAgreement.PrivateKey()
        let id = random(16)
        let seed = random(64)

        var prekeyPublic: Data { self.prekey.publicKey.x963Representation }
        var point: Data { self.throwaway.publicKey.x963Representation }
        func ecdh(_ private: P256.KeyAgreement.PrivateKey, _ public: P256.KeyAgreement.PublicKey) throws -> Data {
            bytes(try `private`.sharedSecretFromKeyAgreement(with: `public`)
                .x963DerivedSymmetricKey(using: SHA256.self, sharedInfo: Data(), outputByteCount: 32))
        }
        /// What generation computes (the throwaway's side) and what opening computes (the prekey's side).
        func sealed() throws -> Data {
            try Wrap.seal(seed: self.seed, ecdhOutput: try self.ecdh(self.throwaway, self.prekey.publicKey),
                          ephemeralPoint: self.point, prekeyPublicKey: self.prekeyPublic, prekeyID: self.id)
        }
        func openingECDH(_ stored: Data) throws -> Data {
            let r = try P256.KeyAgreement.PublicKey(x963Representation: try #require(Wrap.ephemeralPoint(in: stored)))
            return try self.ecdh(self.prekey, r)
        }
    }

    @Test("A wrap is 157 bytes, starts with R, and opens with the prekey's own half")
    func roundTrip() throws {
        let f = Fixture()
        let stored = try f.sealed()
        #expect(stored.count == 157)
        #expect(stored.prefix(65) == f.point)
        let seed = try Wrap.open(stored: stored, ecdhOutput: try f.openingECDH(stored), prekeyPublicKey: f.prekeyPublic, prekeyID: f.id)
        #expect(seed == f.seed)
    }

    @Test("Two wraps of one seed under one key differ (a fresh nonce each time)")
    func nonceIsFresh() throws {
        let f = Fixture()
        #expect(try f.sealed() != f.sealed())
    }

    @Test("It does not open for another prekey's half, another prekey ID, another R, another public key, or a changed byte")
    func refusals() throws {
        let f = Fixture()
        let stored = try f.sealed()
        let ecdh = try f.openingECDH(stored)
        func open(_ stored: Data = stored, ecdh: Data = ecdh, key: Data = f.prekeyPublic, id: Data = f.id) throws -> Data {
            try Wrap.open(stored: stored, ecdhOutput: ecdh, prekeyPublicKey: key, prekeyID: id)
        }
        #expect(try open() == f.seed, "control: the honest open works")

        let other = Fixture()
        #expect(throws: Wrap.Failure.authenticationFailed) { try open(ecdh: try other.ecdh(other.prekey, f.throwaway.publicKey)) }
        #expect(throws: Wrap.Failure.authenticationFailed) { try open(ecdh: flipped(ecdh)) }
        #expect(throws: Wrap.Failure.authenticationFailed) { try open(id: flipped(f.id)) }
        #expect(throws: Wrap.Failure.authenticationFailed) { try open(key: other.prekeyPublic) }
        // Another R in the stored bytes: the AAD and the ECDH both no longer match.
        #expect(throws: Wrap.Failure.authenticationFailed) { try open(other.point + stored.dropFirst(65)) }
        // Every byte of the sealed part, nonce and tag included.
        for index in [65, 70, 77, 120, 156] {
            #expect(throws: Wrap.Failure.authenticationFailed, "byte \(index)") { try open(flipped(stored, at: index)) }
        }
        #expect(throws: Wrap.Failure.malformed) { try open(Data(stored.dropLast())) }
    }

    @Test("R equal to the P-256 generator, or its negation, is refused when sealing and when opening")
    func generatorRefused() throws {
        // Control: the constant is the generator, scalar 1.
        var one = Data(count: 32); one[31] = 1
        #expect(Wrap.generator == (try P256.KeyAgreement.PrivateKey(rawRepresentation: one)).publicKey.x963Representation)

        // −G: the same x, y = p − Gy. Control: it is a real point on the curve, with G's x and another y.
        let negated = Wrap.generator.prefix(33) + Data(hexBytes: "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a")
        _ = try P256.KeyAgreement.PublicKey(x963Representation: negated)
        #expect(negated != Wrap.generator && negated.dropFirst().prefix(32) == Wrap.generator.dropFirst().prefix(32))

        let f = Fixture()
        let ecdh = random(32)
        for bad in [Wrap.generator, negated] {
            #expect(throws: Wrap.Failure.generatorRefused) {
                try Wrap.seal(seed: f.seed, ecdhOutput: ecdh, ephemeralPoint: bad, prekeyPublicKey: f.prekeyPublic, prekeyID: f.id)
            }
            // A stored wrap whose R was replaced with it.
            let stored = try f.sealed()
            #expect(throws: Wrap.Failure.generatorRefused) {
                try Wrap.open(stored: bad + stored.dropFirst(65), ecdhOutput: ecdh, prekeyPublicKey: f.prekeyPublic, prekeyID: f.id)
            }
        }
        // Control: a point with another x is not refused.
        #expect(!Wrap.hasGeneratorX(f.point))
    }

    @Test("Inputs of the wrong size are refused")
    func sizes() throws {
        let f = Fixture()
        let ecdh = random(32)
        func seal(seed: Data? = nil, ecdh: Data? = nil, r: Data? = nil, key: Data? = nil, id: Data? = nil) throws -> Data {
            try Wrap.seal(seed: seed ?? f.seed, ecdhOutput: ecdh ?? ecdhDefault, ephemeralPoint: r ?? f.point,
                          prekeyPublicKey: key ?? f.prekeyPublic, prekeyID: id ?? f.id)
        }
        let ecdhDefault = ecdh
        #expect(try seal().count == 157)
        #expect(throws: Wrap.Failure.malformed) { try seal(seed: random(63)) }
        #expect(throws: Wrap.Failure.malformed) { try seal(ecdh: random(31)) }
        #expect(throws: Wrap.Failure.malformed) { try seal(r: random(64)) }
        #expect(throws: Wrap.Failure.malformed) { try seal(key: random(64)) }
        #expect(throws: Wrap.Failure.malformed) { try seal(id: Data()) }
        #expect(Wrap.ephemeralPoint(in: random(156)) == nil)
    }
}

// MARK: - Filler

@Suite("PQ forward secrecy — the filler sampler (§4.2)")
struct KEMFillerTests {

    @Test("A filler is 1,568 bytes, and two fillers never repeat")
    func lengthAndUniqueness() {
        let fillers = (0..<200).map { _ in KEMCiphertextFiller.make() }
        #expect(fillers.allSatisfy { $0.count == 1_568 })
        #expect(Set(fillers).count == fillers.count)
    }

    @Test("ByteEncode_d packs least significant bit first, as FIPS 203 does")
    func packing() {
        #expect(KEMCiphertextFiller.encode([1, 2], bits: 5) == Data([0x41, 0x00]))
        #expect(KEMCiphertextFiller.encode([0x7FF, 0], bits: 11) == Data([0xFF, 0x07, 0x00]))
        #expect(KEMCiphertextFiller.encode([0x555, 0x2AA], bits: 11) == self.unpackedExpected())
        for bits in [5, 11] {
            // Typed in steps: as one expression CI's compiler gave up on it.
            let mask: Int = (1 << bits) - 1
            let values: [UInt16] = (0..<256).map { (index: Int) -> UInt16 in UInt16((index * 37 + 5) & mask) }
            #expect(unpack(KEMCiphertextFiller.encode(values, bits: bits), bits: bits, count: 256) == values)
        }
    }

    /// 0x555 | 0x2AA << 11 over 3 bytes (22 bits): 0x555 = 101_0101_0101, 0x2AA = 010_1010_1010.
    private func unpackedExpected() -> Data {
        let word: UInt32 = 0x555 | (0x2AA << 11)
        return Data([UInt8(word & 0xFF), UInt8((word >> 8) & 0xFF), UInt8((word >> 16) & 0xFF)])
    }

    @Test("Compress_d matches FIPS 203 at the edges")
    func compress() {
        #expect(KEMCiphertextFiller.compress(0, bits: 11) == 0)
        #expect(KEMCiphertextFiller.compress(3_328, bits: 11) == 2_047, "3328 · 2048 / 3329 = 2047.4")
        #expect(KEMCiphertextFiller.compress(1_665, bits: 11) == 1_024)
        #expect(KEMCiphertextFiller.compress(1_665, bits: 5) == 16)
        #expect(KEMCiphertextFiller.compress(3_328, bits: 5) == 0)
    }

    @Test("Rejection sampling stays in [0, q) and reaches both ends")
    func uniformRange() {
        var generator = SystemRandomNumberGenerator()
        let draws = (0..<200_000).map { _ in KEMCiphertextFiller.uniform(using: &generator) }
        #expect(draws.allSatisfy { $0 < 3_329 })
        #expect(draws.min() == 0 || draws.min()! < 5)
        #expect(draws.max()! > 3_320)
    }

    /// The draws a filler shares across its coefficients take all five 12-bit slices of every word, so the slices after the
    /// first are tested here; `uniform(using:)` below takes only the first of a word.
    @Test("Draws carried over a word are uniform in [0, q) in every slice position, and rejection leaves no modulo bias")
    func bulkDrawsAreUniform() {
        var generator = SystemRandomNumberGenerator()
        var draws = KEMCiphertextFiller.Draws()
        let samples = 10_000_000
        var counts = [Int](repeating: 0, count: 3_329)
        var low = [Int](repeating: 0, count: 3_329), high = [Int](repeating: 0, count: 3_329)
        for index in 0..<samples {
            let value = Int(draws.next(using: &generator))
            counts[value] += 1
            if index % 2 == 0 { low[value] += 1 } else { high[value] += 1 }
        }
        func limit(_ buckets: Int) -> Double { Double(buckets - 1) + 6 * (Double(2 * (buckets - 1))).squareRoot() }
        let expected = [Double](repeating: 1.0 / 3_329.0, count: 3_329)
        #expect(goodness(counts, expected: expected) < limit(3_329))
        // Draws alternate between early and late slices of a word, so each half has to be uniform on its own.
        #expect(goodness(low, expected: expected) < limit(3_329))
        #expect(goodness(high, expected: expected) < limit(3_329))
    }

    /// A counting generator: how many words a filler takes.
    private struct CountingGenerator: RandomNumberGenerator {
        var inner = SystemRandomNumberGenerator()
        var calls = 0
        mutating func next() -> UInt64 { self.calls += 1; return self.inner.next() }
    }

    @Test("A filler takes about 330 words from the generator, not one call a draw")
    func fillerDrawsInBulk() {
        var generator = CountingGenerator()
        let filler = KEMCiphertextFiller.make(using: &generator)
        #expect(filler.count == 1_568)
        // 1,280 coefficients at 5 draws a word, with 19 % of draws rejected (4,096 → 3,329): about 316 words.
        #expect(generator.calls > 250 && generator.calls < 420, "\(generator.calls) calls")
    }

    @Test("The same seed gives the same filler")
    func seededFillerIsReproducible() {
        var first = SeededGenerator(state: 42), second = SeededGenerator(state: 42), other = SeededGenerator(state: 43)
        #expect(KEMCiphertextFiller.make(using: &first) == KEMCiphertextFiller.make(using: &second))
        #expect(KEMCiphertextFiller.make(using: &first) != KEMCiphertextFiller.make(using: &other))
    }

    // The filler is sampled with the same code as the test of the exact distribution below, so the exact test is
    // what says the coefficient histograms are right; the CryptoKit test says the packing and the shape are those of a real one.

    @Test("Filler coefficients match the exact distribution of Compress_d over uniform values, and random bytes do not")
    func exactDistribution() {
        let samples = 16_000_000
        var generator = SystemRandomNumberGenerator()
        // One pass of the sampler's own draws. Both widths come from the same x, through the sampler's own compress.
        var draws = [Int](repeating: 0, count: 3_329)
        var control11 = [Int](repeating: 0, count: 2_048)   // random bytes: uniform over the buckets
        for _ in 0..<samples {
            draws[Int(KEMCiphertextFiller.uniform(using: &generator))] += 1
            control11[Int.random(in: 0..<2_048, using: &generator)] += 1
        }
        func limit(_ buckets: Int) -> Double { Double(buckets - 1) + 6 * (Double(2 * (buckets - 1))).squareRoot() }

        // The draw itself: uniform over [0, q), so no modulo bias.
        let flat = goodness(draws, expected: [Double](repeating: 1.0 / 3_329.0, count: 3_329))
        #expect(flat < limit(3_329), "the rejection sampler is not uniform: chi-square \(flat)")

        for bits in [11, 5] {
            let buckets = 1 << bits
            var expected = [Double](repeating: 0, count: buckets)
            var filler = [Int](repeating: 0, count: buckets)
            for x in 0..<3_329 {
                let bucket = Int(KEMCiphertextFiller.compress(UInt32(x), bits: bits))
                expected[bucket] += 1.0 / 3_329.0
                filler[bucket] += draws[x]
            }
            let filled = goodness(filler, expected: expected)
            #expect(filled < limit(buckets), "\(bits)-bit filler: chi-square \(filled), limit \(limit(buckets))")

            if bits == 11 {
                // Positive control: random bytes, sampled, fail the same test.
                var control = [Int](repeating: 0, count: buckets)
                control11.enumerated().forEach { control[$0.offset] += $0.element }
                let uniform = goodness(control, expected: expected)
                #expect(uniform > 2 * limit(buckets), "11-bit positive control: random bytes gave chi-square \(uniform), which must fail (limit \(limit(buckets)))")
            } else {
                // 3,329 is within 1 of 32 · 104, so the 5-bit buckets differ by about 1 % and sampling can't separate random
                // bytes from the filler at any count a test can afford. The control is the expected statistic of uniform bytes
                // over a billion draws, computed exactly.
                let draws = 3_000_000_000.0
                let expectedStatistic = expected.reduce(0.0) { $0 + draws * ($1 - 1.0 / 32.0) * ($1 - 1.0 / 32.0) / $1 }
                #expect(expectedStatistic > 2 * limit(buckets), "5-bit positive control: random bytes would give chi-square \(expectedStatistic) over 3e9 draws")
            }
        }
    }

    @available(iOS 26, *)
    @Test("The 11- and 5-bit histograms of fillers match those of CryptoKit ciphertexts; random bytes do not")
    func matchesCryptoKit() throws {
        let count = 3_000
        let key = try MLKEM1024.PrivateKey().publicKey
        var real = (wide: [Int](repeating: 0, count: 2_048), narrow: [Int](repeating: 0, count: 32))
        var fake = real, noise = real
        for _ in 0..<count {
            tally(try key.encapsulate().encapsulated, into: &real)
            tally(KEMCiphertextFiller.make(), into: &fake)
            tally(random(1_568), into: &noise)
        }
        // Two-sample chi-square over equal totals: sum (a - b)² / (a + b), df = buckets - 1.
        func limit(_ buckets: Int) -> Double { Double(buckets - 1) + 6 * (Double(2 * (buckets - 1))).squareRoot() }

        #expect(twoSample(real.wide, fake.wide) < limit(2_048), "11-bit: filler against CryptoKit")
        #expect(twoSample(real.narrow, fake.narrow) < limit(32), "5-bit: filler against CryptoKit")
        // Positive control: random bytes fail the 11-bit comparison. (Over this many samples the 5-bit bias, about 1 %
        // between buckets, is below what a comparison against another sample can resolve; `exactDistribution` covers it.)
        #expect(twoSample(real.wide, noise.wide) > 10 * limit(2_048), "11-bit positive control: random bytes must fail")
    }

    // MARK: helpers

    private func unpack(_ data: Data, bits: Int, count: Int) -> [UInt16] {
        let bytes = [UInt8](data)
        return (0..<count).map { index in
            var value: UInt16 = 0
            for bit in 0..<bits {
                let position = index * bits + bit
                if bytes[position >> 3] >> UInt8(position & 7) & 1 == 1 { value |= 1 << UInt16(bit) }
            }
            return value
        }
    }

    private func tally(_ ciphertext: Data, into histograms: inout (wide: [Int], narrow: [Int])) {
        for value in unpack(ciphertext.prefix(1_408), bits: 11, count: 1_024) { histograms.wide[Int(value)] += 1 }
        for value in unpack(ciphertext.suffix(160), bits: 5, count: 256) { histograms.narrow[Int(value)] += 1 }
    }

    private func goodness(_ observed: [Int], expected: [Double]) -> Double {
        let total = Double(observed.reduce(0, +))
        return zip(observed, expected).reduce(0.0) { sum, pair in
            let e = pair.1 * total
            return e == 0 ? sum : sum + (Double(pair.0) - e) * (Double(pair.0) - e) / e
        }
    }

    private func twoSample(_ a: [Int], _ b: [Int]) -> Double {
        zip(a, b).reduce(0.0) { sum, pair in
            let total = Double(pair.0 + pair.1)
            return total == 0 ? sum : sum + Double((pair.0 - pair.1) * (pair.0 - pair.1)) / total
        }
    }
}

// MARK: - Digest v2, wire fields

@Suite("PQ forward secrecy — batch digest v2 and the wire fields (§4.1, §4.2)")
struct PQWireTests {

    private func half(_ n: UInt8) -> Data { Data(repeating: n, count: 1_568) }
    private let id = Data(repeating: 0xB0, count: 16)
    private let date = Date(timeIntervalSinceReferenceDate: 800_000_000.5)

    private func prekey(_ n: UInt8, kem: Bool) -> OccultaBundle.WirePrekey {
        OccultaBundle.WirePrekey(id: "id-\(n)", publicKey: Data(repeating: n, count: 65), kemPublicKey: kem ? self.half(n) : nil)
    }

    private func v2(_ keys: [OccultaBundle.WirePrekey], _ lastResort: OccultaBundle.WirePrekey?) -> Data {
        RoutingKey.batchDigestV2(id: self.id, generatedAt: self.date, prekeys: keys, lastResort: lastResort)
    }

    @Test("Digest v2 is 32 bytes, repeatable, and not the v1 digest of the same batch")
    func v2Basics() {
        let keys = [self.prekey(1, kem: true), self.prekey(2, kem: true)], last = self.prekey(9, kem: true)
        let digest = self.v2(keys, last)
        #expect(digest.count == 32)
        #expect(digest == self.v2(keys, last))
        #expect(digest != RoutingKey.batchDigest(id: self.id, generatedAt: self.date, prekeys: keys, lastResort: last))
    }

    @Test("v1 ignores kemPublicKey: a batch with halves has the digest of the same batch without")
    func v1Unchanged() {
        let with = [self.prekey(1, kem: true), self.prekey(2, kem: true)], without = [self.prekey(1, kem: false), self.prekey(2, kem: false)]
        #expect(RoutingKey.batchDigest(id: self.id, generatedAt: self.date, prekeys: with, lastResort: nil)
                == RoutingKey.batchDigest(id: self.id, generatedAt: self.date, prekeys: without, lastResort: nil))
    }

    @Test("Stripping, swapping or changing one half changes digest v2")
    func v2Sensitivity() {
        let keys = [self.prekey(1, kem: true), self.prekey(2, kem: true)], last = self.prekey(9, kem: true)
        let base = self.v2(keys, last)

        #expect(self.v2([self.prekey(1, kem: false), keys[1]], last) != base, "a stripped half")
        #expect(self.v2(keys, self.prekey(9, kem: false)) != base, "a stripped last-resort half")

        let swapped = [
            OccultaBundle.WirePrekey(id: keys[0].id, publicKey: keys[0].publicKey, kemPublicKey: keys[1].kemPublicKey),
            OccultaBundle.WirePrekey(id: keys[1].id, publicKey: keys[1].publicKey, kemPublicKey: keys[0].kemPublicKey),
        ]
        #expect(self.v2(swapped, last) != base, "two halves swapped between keys")

        var changed = self.half(1)
        changed[1_000] ^= 1
        #expect(self.v2([OccultaBundle.WirePrekey(id: keys[0].id, publicKey: keys[0].publicKey, kemPublicKey: changed), keys[1]], last) != base,
                "one bit of a half")
        #expect(self.v2([keys[1], keys[0]], last) != base, "control: reordering keys changes it too")
    }

    @Test("A half is length-prefixed: moving bytes between a key and its half can't collide")
    func v2IsUnambiguous() {
        let a = OccultaBundle.WirePrekey(id: "x", publicKey: Data(repeating: 1, count: 65), kemPublicKey: Data([2, 3]))
        let b = OccultaBundle.WirePrekey(id: "x", publicKey: Data(repeating: 1, count: 65), kemPublicKey: Data([2]))
        let c = OccultaBundle.WirePrekey(id: "x", publicKey: Data(repeating: 1, count: 65) + Data([2]), kemPublicKey: Data([3]))
        #expect(Set([self.v2([a], nil), self.v2([b], nil), self.v2([c], nil)]).count == 3)
    }

    // MARK: Wire

    @Test("A WirePrekey with kemPublicKey round-trips; without it the encoding has no such key")
    func wirePrekeyRoundTrip() throws {
        let with = self.prekey(1, kem: true), without = self.prekey(1, kem: false)
        #expect(try JSONDecoder().decode(OccultaBundle.WirePrekey.self, from: JSONEncoder().encode(with)) == with)
        #expect(try JSONDecoder().decode(OccultaBundle.WirePrekey.self, from: JSONEncoder().encode(without)) == without)
        let plain = try #require(String(data: JSONEncoder().encode(without), encoding: .utf8))
        #expect(!plain.contains("kemPublicKey"))
        let sorted = JSONEncoder()
        sorted.outputFormatting = .sortedKeys
        #expect(try sorted.encode(without) == sorted.encode(PreviousWirePrekey(id: without.id, publicKey: without.publicKey)),
                "a key without a half encodes as the previous release's key does")
    }

    /// The previous release's key: no `kemPublicKey`, synthesized Codable.
    private struct PreviousWirePrekey: Codable, Equatable { let id: String; let publicKey: Data }

    @Test("The previous release's WirePrekey reads a key that carries kemPublicKey")
    func previousReleaseReadsPrekey() throws {
        let with = self.prekey(1, kem: true)
        let old = try JSONDecoder().decode(PreviousWirePrekey.self, from: JSONEncoder().encode(with))
        #expect(old == PreviousWirePrekey(id: with.id, publicKey: with.publicKey))
    }

    /// The previous release's `Recipient` decoder, frozen: keyed, `routingTag` optional, nothing else.
    private struct PreviousRecipient: Decodable {
        let secrecyContext: OccultaBundle.SecrecyContext
        let wrappedPayload: Data
        let routingTag: Data?
        enum CodingKeys: String, CodingKey { case secrecyContext, wrappedPayload, routingTag }
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.secrecyContext = try c.decode(OccultaBundle.SecrecyContext.self, forKey: .secrecyContext)
            self.wrappedPayload = try c.decode(Data.self, forKey: .wrappedPayload)
            self.routingTag     = try c.decodeIfPresent(Data.self, forKey: .routingTag)
        }
    }

    private func slot(kem: Data?) -> OccultaBundle.Recipient {
        OccultaBundle.Recipient(
            secrecyContext: OccultaBundle.SecrecyContext(mode: .forwardSecret, ephemeralPublicKey: Data(repeating: 4, count: 65), prekeyID: "pk"),
            wrappedPayload: random(200), routingTag: random(32), kemCiphertext: kem
        )
    }

    @Test("A Recipient with kemCiphertext round-trips, and the previous release's decoder reads it")
    func recipientRoundTrip() throws {
        let slot = self.slot(kem: random(1_568))
        let json = try JSONEncoder().encode(slot)
        let back = try JSONDecoder().decode(OccultaBundle.Recipient.self, from: json)
        #expect(back.kemCiphertext == slot.kemCiphertext)
        #expect(back.wrappedPayload == slot.wrappedPayload && back.routingTag == slot.routingTag)

        let old = try JSONDecoder().decode(PreviousRecipient.self, from: json)
        #expect(old.wrappedPayload == slot.wrappedPayload)
        #expect(old.routingTag == slot.routingTag)
        #expect(old.secrecyContext.prekeyID == "pk")
    }

    @Test("A Recipient without kemCiphertext encodes with no such key, and decodes with nil")
    func recipientWithoutField() throws {
        let slot = self.slot(kem: nil)
        let json = try JSONEncoder().encode(slot)
        #expect(!String(decoding: json, as: UTF8.self).contains("kemCiphertext"))
        #expect(try JSONDecoder().decode(OccultaBundle.Recipient.self, from: json).kemCiphertext == nil)
    }

    @Test("A group bundle carrying kemCiphertext survives WireHandle, and the previous release's decoder reads its slot")
    func throughTheWire() throws {
        let kem = random(1_568)
        let envelope = OccultaBundle.GroupEnvelope(blind: random(32), blindNonce: random(16), recipients: [self.slot(kem: kem), self.slot(kem: nil)])
        let bundle = OccultaBundle(
            version: .v4, secrecy: OccultaBundle.SecrecyContext(mode: .group, ephemeralPublicKey: Data(), prekeyID: nil),
            ciphertext: random(40), fingerprintNonce: random(16), senderFingerprint: random(32), group: envelope
        )
        let encoded = try WireHandle.encode(bundle)
        let section = try #require(try WireHandle.parseSections(encoded.suffix(from: encoded.startIndex + WireHandle.headerLength + 40)).groupEnvelope)
        let decoded = try JSONDecoder().decode(OccultaBundle.GroupEnvelope.self, from: section)
        #expect(decoded.recipients.map(\.kemCiphertext) == [kem, nil])

        struct PreviousEnvelope: Decodable { let recipients: [PreviousRecipient] }
        #expect(try JSONDecoder().decode(PreviousEnvelope.self, from: section).recipients.count == 2)
    }
}
