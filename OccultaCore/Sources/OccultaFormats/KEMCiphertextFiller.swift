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
        let wide   = (0..<Self.wideCount).map   { _ in Self.compress(Self.uniform(using: &generator), bits: 11) }
        let narrow = (0..<Self.narrowCount).map { _ in Self.compress(Self.uniform(using: &generator), bits: 5) }
        return Self.encode(wide, bits: 11) + Self.encode(narrow, bits: 5)
    }

    /// Uniform in [0, q) by rejection: 12-bit draws at or above q are discarded, so there is no modulo bias.
    static func uniform<G: RandomNumberGenerator>(using generator: inout G) -> UInt32 {
        while true {
            let value = UInt32.random(in: 0..<4_096, using: &generator)
            if value < Self.modulus { return value }
        }
    }

    /// `round(2^d / q · x) mod 2^d`, in integers (q is odd, so there is no tie).
    static func compress(_ x: UInt32, bits: Int) -> UInt16 {
        UInt16(truncatingIfNeeded: ((x << (bits + 1)) + Self.modulus) / (2 * Self.modulus) & ((1 << UInt32(bits)) - 1))
    }

    /// FIPS 203 `ByteEncode_d` for `d < 12`: each value's `d` bits, least significant first, packed into bytes from bit 0.
    static func encode(_ values: [UInt16], bits: Int) -> Data {
        var out = [UInt8](repeating: 0, count: (values.count * bits + 7) / 8)
        var position = 0
        for value in values {
            for bit in 0..<bits {
                if (value >> UInt16(bit)) & 1 == 1 { out[position >> 3] |= 1 << UInt8(position & 7) }
                position += 1
            }
        }
        return Data(out)
    }
}
