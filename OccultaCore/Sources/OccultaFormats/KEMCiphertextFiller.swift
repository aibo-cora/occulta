//
//  KEMCiphertextFiller.swift
//  Occulta
//
//  The filler of `Recipient.kemCiphertext` in a slot that has no real one (`Docs/Features/Crypto/PQ_FORWARD_SECRECY.md` §4.2).
//  An ML-KEM-1024 ciphertext is 1,024 coefficients of 11 bits and 256 of 5 bits (FIPS 203 `Compress_d`, `ByteEncode_d`).
//  Random bytes would differ from it statistically: compressing uniform values mod q = 3,329 into 2¹¹ buckets fills some
//  twice as often as others. So each coefficient is `Compress_d(x)` for `x` uniform in [0, q), packed as FIPS 203 does.
//  Pure: needs no ML-KEM, so it runs the same on every OS.
//

import Foundation

public enum KEMCiphertextFiller {

    public static let byteCount = 1_568
    static let modulus: UInt32 = 3_329
    static let wideCount = 1_024   // Compress_11 values, 4 polynomials of 256
    static let narrowCount = 256   // Compress_5 values

    /// 1,568 bytes shaped like an ML-KEM-1024 ciphertext, from the system's random source.
    public static func make() -> Data {
        var generator = SystemRandomNumberGenerator()
        return Self.make(using: &generator)
    }

    static func make<G: RandomNumberGenerator>(using generator: inout G) -> Data {
        var draws = Draws()
        let wide   = (0..<Self.wideCount).map   { _ in Self.compress(draws.next(using: &generator), bits: 11) }
        let narrow = (0..<Self.narrowCount).map { _ in Self.compress(draws.next(using: &generator), bits: 5) }
        return Self.encode(wide, bits: 11) + Self.encode(narrow, bits: 5)
    }

    /// One draw, uniform in [0, q). `make` shares its `Draws` across every coefficient; this is the same sampler with
    /// nothing carried over, for a test of the draw itself.
    static func uniform<G: RandomNumberGenerator>(using generator: inout G) -> UInt32 {
        var draws = Draws()
        return draws.next(using: &generator)
    }

    /// Uniform draws in [0, q) by rejection, from a 64-bit word at a time: each word is five independent 12-bit draws (its
    /// top four bits are unused), so a filler needs about 330 calls to the generator instead of 1,600, which is what made
    /// it cost 60 times an encapsulation. A 12-bit draw at or above q is discarded, so there is no modulo bias.
    struct Draws {
        private var word: UInt64 = 0
        private var remaining = 0

        mutating func next<G: RandomNumberGenerator>(using generator: inout G) -> UInt32 {
            while true {
                if self.remaining == 0 {
                    self.word = generator.next()
                    self.remaining = 5
                }
                let value = UInt32(truncatingIfNeeded: self.word & 0xFFF)
                self.word >>= 12
                self.remaining -= 1
                if value < KEMCiphertextFiller.modulus { return value }
            }
        }
    }

    /// `round(2^d / q · x) mod 2^d`, in integers (q is odd, so there is no tie).
    static func compress(_ x: UInt32, bits: Int) -> UInt16 {
        UInt16(truncatingIfNeeded: ((x << (bits + 1)) + Self.modulus) / (2 * Self.modulus) & ((1 << UInt32(bits)) - 1))
    }

    /// FIPS 203 `ByteEncode_d` for `d < 12`: each value's `d` bits, least significant first, packed into bytes from bit 0.
    /// Whole values at a time through a bit buffer, which gives the bytes the bit-by-bit packing gave (`packing` pins them).
    static func encode(_ values: [UInt16], bits: Int) -> Data {
        var out = [UInt8]()
        out.reserveCapacity((values.count * bits + 7) / 8)
        var buffer: UInt32 = 0
        var held = 0
        for value in values {
            buffer |= UInt32(value) << UInt32(held)
            held += bits
            while held >= 8 {
                out.append(UInt8(truncatingIfNeeded: buffer))
                buffer >>= 8
                held -= 8
            }
        }
        if held > 0 { out.append(UInt8(truncatingIfNeeded: buffer)) }
        return Data(out)
    }
}
