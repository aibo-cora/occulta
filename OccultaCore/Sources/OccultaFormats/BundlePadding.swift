//
//  BundlePadding.swift
//  OccultaFormats
//
//  The sizes a bundle's body is filled up to, so its length doesn't give away what the app put in it.
//  See Docs/Features/Bundle/SPEC.md §4.2.2. Pure: byte counts in, byte counts out, and the filler itself.
//

import Foundation

/// How much filler follows the message in a bundle's body.
///
/// A body holds two kinds of bytes: **visible** ones the user chose (the message and its attachments) and **hidden**
/// ones the app added (backup-key pieces, the custody manifest, a challenge, proofs, length prefixes). Rounding their
/// sum up is not enough: someone who types longer and longer messages sees where the file jumps to the next size, and
/// that gives the hidden length. So the hidden part is first rounded up to a whole `reserve`, and only then is the size
/// chosen. The jump then depends on the visible length alone.
public enum BundlePadding {

    /// The hidden part counts as a multiple of this. One holds a padded custody manifest and 40 returned pieces.
    public static let reserve = 16 * 1024

    /// The smallest body. Sizes double from here to `largestDoubledSize`, then go up by that much at a time.
    public static let smallestSize: UInt64 = 32 * 1024
    public static let largestDoubledSize: UInt64 = 8 * 1024 * 1024

    public enum PaddingError: Error, Equatable {
        /// `SecRandomCopyBytes` failed. Nothing is filled from a predictable source.
        case entropyUnavailable
    }

    /// The length of the body's plaintext once filled.
    public static func paddedLength(hidden: Int, visible: UInt64) -> UInt64 {
        let reserves = (UInt64(hidden) + UInt64(Self.reserve) - 1) / UInt64(Self.reserve)
        let needed = reserves * UInt64(Self.reserve) + visible

        if needed > Self.largestDoubledSize {
            let steps = (needed + Self.largestDoubledSize - 1) / Self.largestDoubledSize
            return steps * Self.largestDoubledSize
        }
        var size = Self.smallestSize
        while size < needed { size *= 2 }
        return size
    }

    /// How many bytes of filler bring the body to `paddedLength`. At most `largestDoubledSize` and a `reserve`.
    public static func fillerLength(hidden: Int, visible: UInt64) -> Int {
        Int(Self.paddedLength(hidden: hidden, visible: visible) - UInt64(hidden) - visible)
    }

    /// `count` random bytes. Readers skip them unread.
    public static func filler(_ count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw PaddingError.entropyUnavailable }
        return bytes
    }
}
