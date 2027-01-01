//
//  BundlePaddingTests.swift
//  OccultaTests
//
//  A bundle's body is filled up to a fixed size (Bundle SPEC §4.2.2), so the file's length doesn't tell what the app put
//  in it, whether it is an identity challenge (Bug 167), or how long a short text is.
//

import Testing
import CryptoKit
import Foundation
@testable import Occulta
@testable import OccultaFormats

private let KiB = 1024
private let MiB = 1024 * 1024

// MARK: - The sizes

@Suite("Bundle padding — sizes")
struct BundlePaddingSizeTests {

    /// Part of what goes on the wire, so written out here and not computed.
    static let sizes: [UInt64] = [
        32_768, 65_536, 131_072, 262_144, 524_288, 1_048_576, 2_097_152, 4_194_304, 8_388_608,
        16_777_216, 25_165_824, 33_554_432
    ]

    @Test("a body that exactly fits a size keeps it, and one byte more takes the next")
    func everyEdge() {
        for (size, next) in zip(Self.sizes, Self.sizes.dropFirst()) {
            let fits = size - UInt64(BundlePadding.reserve)
            #expect(BundlePadding.paddedLength(hidden: 500, visible: fits - 1) == size)
            #expect(BundlePadding.paddedLength(hidden: 500, visible: fits) == size)
            #expect(BundlePadding.paddedLength(hidden: 500, visible: fits + 1) == next)
        }
        #expect(BundlePadding.paddedLength(hidden: 500, visible: 0) == 32_768)
    }

    /// Typed on its own: CI's Xcode can't type-check a long literal inside the `@Test` macro's expansion.
    static let hiddenCases: [(Int, UInt64)] = [
        (0, 32_768), (1, 32_768), (16_384, 32_768), (16_385, 65_536), (32_768, 65_536)
    ]

    @Test("the hidden part counts as whole reserves, and the filler makes up the rest", arguments: hiddenCases)
    func reserves(hidden: Int, expected: UInt64) {
        // 16 KiB visible: with one reserve that fills the smallest size exactly.
        #expect(BundlePadding.paddedLength(hidden: hidden, visible: 16_384) == expected)
        #expect(BundlePadding.fillerLength(hidden: hidden, visible: 16_384) == Int(expected) - hidden - 16_384)
    }

    @Test("within one reserve the hidden length changes nothing, whatever the visible length")
    func hiddenLengthNeverShows() {
        for visible in Self.sizes.flatMap({ [$0 - 20_000, $0 - 16_385, $0 - 16_384, $0 - 16_383, $0 - 1, $0, $0 + 1] }) {
            let none = BundlePadding.paddedLength(hidden: 1, visible: visible)
            for hidden in stride(from: 1, through: BundlePadding.reserve, by: 333) {
                #expect(BundlePadding.paddedLength(hidden: hidden, visible: visible) == none)
            }
        }
    }

    @Test("the filler is never more than 8 MiB and a reserve, at any size up to a terabyte")
    func fillerIsBounded() {
        for visible: UInt64 in [0, 1, 100_000, 8_372_225, 97_000_000, 1_500_000_000, 1 << 40] {
            let filler = BundlePadding.fillerLength(hidden: 500, visible: visible)
            #expect(filler >= 0 && filler < 8 * MiB + BundlePadding.reserve)
        }
    }

    @Test("the filler is the length asked for, and not the same twice")
    func fillerIsRandom() throws {
        #expect(try BundlePadding.filler(0).isEmpty)
        let first = try BundlePadding.filler(4_096)
        #expect(first.count == 4_096)
        #expect(try first != BundlePadding.filler(4_096))
    }
}

// MARK: - The encodings

@Suite("Bundle padding — encodings")
struct BundlePaddingEncodingTests {

    private func payload(_ message: Data, manifest: Int = 32) -> OccultaBundle.SealedPayload {
        OccultaBundle.SealedPayload(
            message: message, custodyManifest: (0..<manifest).map { _ in UUID() }, appVersion: "2.1.0",
            senderProof: Data(repeating: 7, count: 32), groupID: UUID()
        )
    }

    @Test("the inline body is filled to its size, and decodes to what was put in")
    func inline() throws {
        let sealed = self.payload(Data("lunch at one".utf8))
        let padded = try WireHandle.encodePadded(payload: sealed)

        #expect(padded.count == 32 * KiB)
        #expect(try padded.starts(with: WireHandle.encode(payload: sealed)))
        let decoded = try WireHandle.decode(payload: padded)
        #expect(decoded.message == sealed.message && decoded.groupID == sealed.groupID)
        #expect(decoded.custodyManifest == sealed.custodyManifest && decoded.senderProof == sealed.senderProof)
    }

    /// The files' length, and the plaintext's once filled.
    static let streamedCases: [(UInt64, Int)] = [
        (0, 32_768), (10_000, 32_768), (262_144, 524_288), (9_000_000, 16_777_216)
    ]

    @Test("the streamed plaintext is filled to its size with the files counted in", arguments: streamedCases)
    func streamed(files: UInt64, expected: Int) throws {
        let sealed = self.payload(Data("lunch at one".utf8))
        let framed = try BodyStream.Manifest.framePadded(payload: sealed, streamedLength: files)

        #expect(framed.count + Int(files) == expected)
        // `manifest_length` counts the filler, which is what lets a released reader find the first file.
        #expect(try BodyStream.Manifest.length(prefix: framed) == framed.count - BodyStream.Manifest.prefixLength)
        let decoded = try BodyStream.Manifest.decode(framed.subdata(in: BodyStream.Manifest.prefixLength..<framed.count))
        #expect(decoded.message == sealed.message && decoded.groupID == sealed.groupID)
    }

    /// 10 MiB of text beside a 7 MiB file wants more filler than a 16 MiB manifest has room for.
    @Test("the filler stops at the manifest's limit, at a length that shows nothing hidden")
    func stopsAtTheManifestLimit() throws {
        let message = Data(count: 10 * MiB)
        for pieces in [0, 32, 300] {
            let framed = try BodyStream.Manifest.framePadded(
                payload: self.payload(message, manifest: pieces), streamedLength: UInt64(7 * MiB)
            )
            #expect(framed.count == BodyStream.Manifest.prefixLength + BodyStream.maxManifestLength)
        }
    }

    @Test("a manifest that could be sent unpadded still can, and one over the limit is still refused")
    func neverRefusesMoreThanBefore() throws {
        let overhead = try WireHandle.encode(payload: self.payload(Data())).count
        let largest = self.payload(Data(count: BodyStream.maxManifestLength - overhead))
        #expect(try BodyStream.Manifest.framePadded(payload: largest, streamedLength: 5) == BodyStream.Manifest.frame(payload: largest))

        let over = self.payload(Data(count: BodyStream.maxManifestLength - overhead + 1))
        #expect(throws: BodyStream.StreamError.manifestLengthOutOfRange) {
            try BodyStream.Manifest.framePadded(payload: over, streamedLength: 0)
        }
    }
}

// MARK: - Sealed bundles

/// A returned backup-key piece, the size of a real one.
@MainActor private func returnedPiece() -> OccultaBundle.ShardOperation {
    OccultaBundle.ShardOperation(kind: .handback, attribute: ContactManager.fillerShardOperation().attribute)
}

/// The length of the chunk stream or the inline ciphertext, which anyone holding the file reads from its header.
private func bodyLength(of file: Data) throws -> UInt64 {
    try WireHandle.parseHeader(file.prefix(WireHandle.headerLength)).ciphertextLength
}

@Suite("Bundle padding — what a file's length shows")
@MainActor struct BundlePaddingLeakTests {

    enum Layout: CaseIterable { case inline, streamed }

    let us = TestKeyManager()
    let bob = TestKeyManager()

    private func recipient() throws -> GroupRecipient {
        GroupRecipient(publicKey: try self.bob.retrieveIdentity(), quantumMaterial: nil, contactPrekey: nil, pendingBatch: nil)
    }

    private func sealedBodyLength(text: Int, pieces: Int, layout: Layout, in dir: URL) throws -> UInt64 {
        let payload = OccultaBundle.SealedPayload(
            message: Data(count: text), shardOperations: pieces == 0 ? nil : (0..<pieces).map { _ in returnedPiece() },
            custodyManifest: ContactManager.paddedCustodyManifest([]), appVersion: "2.1.0"
        )
        let crypto = Manager.Crypto(keyManager: self.us)
        switch layout {
        case .inline:
            let bundle = try crypto.seal(sealedPayload: payload, groupID: UUID(), recipients: [self.recipient()])
            return UInt64(bundle.ciphertext.count)
        case .streamed:
            let url = dir.appendingPathComponent("probe.occ")
            defer { try? FileManager.default.removeItem(at: url) }
            try crypto.sealStreamed(
                sealedPayload: payload, groupID: UUID(), recipients: [self.recipient()],
                files: StreamedFiles(destination: url, sources: [])
            )
            return try bodyLength(of: Data(contentsOf: url))
        }
    }

    /// The longest text whose body is no longer than an empty one's, by bisection: what a coercer typing messages finds.
    private func jump(_ length: (Int) throws -> UInt64) throws -> Int {
        let smallest = try length(0)
        var fits = 0, jumps = 40_000
        while jumps - fits > 1 {
            let middle = (fits + jumps) / 2
            if try length(middle) == smallest { fits = middle } else { jumps = middle }
        }
        return fits
    }

    /// The text length at which the file jumps to the next size must not move with what else the body carries.
    @Test("a coercer typing longer messages finds the same jump whatever pieces ride along", arguments: Layout.allCases)
    func probe(layout: Layout) throws {
        let dir = try streamedScratchDirectory(); defer { try? FileManager.default.removeItem(at: dir) }
        for pieces in [0, 1, 2, 4, 32] {
            let found = try self.jump { try self.sealedBodyLength(text: $0, pieces: pieces, layout: layout, in: dir) }
            #expect(found == 16 * KiB, "\(pieces) pieces")
        }
    }

    /// The probe is worth nothing if it can't see the leak: against plain rounding, with no reserve, it counts the pieces.
    @Test("the same probe counts the pieces when sizes are only rounded up")
    func probeSeesPlainRounding() throws {
        func jumpWithPlainRounding(pieces: Int) throws -> Int {
            let operations = (0..<pieces).map { _ in returnedPiece() }
            return try self.jump { text in
                let plain = try WireHandle.encode(payload: OccultaBundle.SealedPayload(
                    message: Data(count: text), shardOperations: operations,
                    custodyManifest: ContactManager.paddedCustodyManifest([]), appVersion: "2.1.0"
                )).count
                return UInt64(plain <= 32 * KiB ? 32 * KiB : 64 * KiB)
            }
        }
        let none = try jumpWithPlainRounding(pieces: 0)
        let one  = try jumpWithPlainRounding(pieces: 1)
        let two  = try jumpWithPlainRounding(pieces: 2)
        #expect(none - one > 300 && one - two > 300)
    }

    /// Bug 167, through the send path the app uses.
    @Test("a text, a challenge, a response and a message with no text have one body length", .ambientTestKeyManager,
          arguments: Layout.allCases)
    func oneLengthForEveryKind(layout: Layout) throws {
        let dir = try streamedScratchDirectory(); defer { try? FileManager.default.removeItem(at: dir) }
        let cm = try TestSupport.makeContactManager()
        try insertStreamedSender(
            identifier: "bob", publicKey: try self.bob.retrieveIdentity(),
            marker: layout == .streamed ? .streamedBodyCapable : .bodyDigestCapable, in: cm
        )
        func length(
            _ basket: Basket? = nil, manifest: [UUID]? = nil, challenge: IdentityChallengeEnvelope? = nil
        ) throws -> UInt64 {
            let url = dir.appendingPathComponent("\(UUID().uuidString).occ")
            let used = try cm.encryptBundle(
                basket: basket, for: "bob", custodyManifest: manifest, identityChallenge: challenge,
                output: .file(destination: url, attachments: nil, memoryGuard: .system)
            )
            #expect(used == (layout == .streamed ? .streamed : .inline))
            return try bodyLength(of: Data(contentsOf: url))
        }

        let text = try length(Basket(files: [inlineTextEntry("ok").file]))

        #expect(try length(Basket(files: [inlineTextEntry(String(repeating: "a", count: 15_000)).file])) == text)
        #expect(try length(challenge: .challenge(payload: Data(count: 72), contextNote: "Was this you?")) == text)
        #expect(try length(challenge: .challenge(payload: Data(count: 72), contextNote: nil)) == text)
        #expect(try length(challenge: .response(payload: Data(count: 200))) == text)
        #expect(try length(manifest: []) == text)
        #expect(text == (layout == .streamed ? 32_768 + 16 : 32_768 + 28))
    }

    @Test("the memory guard counts the filler of an inline send", .ambientTestKeyManager)
    func guardCountsFiller() throws {
        let dir = try streamedScratchDirectory(); defer { try? FileManager.default.removeItem(at: dir) }
        let cm = try TestSupport.makeContactManager()
        try insertStreamedSender(identifier: "bob", publicKey: try self.bob.retrieveIdentity(), marker: .bodyDigestCapable, in: cm)
        // 1 MiB and a reserve: filled to 2 MiB.
        let file = OccultaFormats.File(
            content: Data(count: 1 * MiB), format: .file(.init(name: "clip", extension: "mp4")), date: .now
        )
        let needed = 4 * 2 * MiB + MemoryGuard.headroom
        func send(available: Int) throws {
            try cm.encryptBundle(basket: Basket(files: [file]), for: "bob", output: .file(
                destination: dir.appendingPathComponent("\(UUID().uuidString).occ"), attachments: nil,
                memoryGuard: MemoryGuard { available }
            ))
        }

        #expect(throws: MemoryGuard.SendRefusal.tooLargeToSend) { try send(available: needed - 1) }
        try send(available: needed)
    }

    /// Around a chunk (262,144) and around two sizes less a reserve.
    nonisolated static let fileLengths: [Int] = [0, 1, 262_143, 262_144, 262_145, 507_904, 8_372_224, 8_388_609]

    /// Filled, every stream of 256 KiB or more is a whole number of chunks. The files must still come out exact.
    @Test("files of every awkward length arrive unchanged", .ambientTestKeyManager, arguments: fileLengths)
    func filesArriveUnchanged(count: Int) async throws {
        let dir = try streamedScratchDirectory(); defer { try? FileManager.default.removeItem(at: dir) }
        let content = Data.randomBytes(count)
        let url = dir.appendingPathComponent("m.occ")
        let file = OccultaFormats.File(content: content, format: .file(.init(name: "clip", extension: "mp4")), date: .now)
        let us = try Manager.Ambient.keyManager.retrieveIdentity()
        let cm = try TestSupport.makeContactManager()
        try insertStreamedSender(identifier: "us", publicKey: us, marker: .streamedBodyCapable, in: cm)

        // To ourselves: the ambient identity both sends and opens.
        let layout = try cm.encryptBundle(
            basket: Basket(files: [file]), for: "us", output: .file(destination: url, attachments: nil, memoryGuard: .system)
        )
        #expect(layout == .streamed)

        let body = try StreamedBody(reader: try NoCacheFile.reader(url))
        #expect(BundlePaddingSizeTests.sizes.contains(body.layout.plaintextLength))
        let (slot, _, _) = try Manager.Crypto().findAndOpenRecipientSlot(
            in: body.bundle, blind: try #require(body.bundle.group).blind, senderContactID: "us", senderPublicKey: us,
            quantumMaterial: nil, prekeys: Manager.PrekeySecretsManager(), body: .streamed(body)
        )
        let opened = try BundleBody.streamed(body).openManifest(sessionKey: SymmetricKey(data: slot.sessionKey))
        let decoded = try WireHandle.decode(streamedBasket: opened.payload.message)
        let cursor = try #require(opened.cursor)
        try cursor.validate(streamedLengths: decoded.streamedLengths)
        let sink = ByteSink()
        try body.streamFiles(cursor: cursor, streamedLengths: decoded.streamedLengths, sink: sink)
        #expect(sink.bytes == content)
    }
}

private final class ByteSink: StreamSink {
    var bytes = Data()
    func begin(fileIndex: Int) throws {}
    func write(_ data: Data) throws { self.bytes.append(data) }
    func end() throws {}
}
