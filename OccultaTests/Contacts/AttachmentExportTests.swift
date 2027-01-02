//
//  AttachmentExportTests.swift
//  OccultaTests
//
//  Bug 262. Exporting a received attachment hands over the whole plaintext or throws: never an empty file in its place,
//  and never a file the process couldn't hold.
//

import CryptoKit
import Foundation
import OccultaFormats
import Testing
import UIKit
import UniformTypeIdentifiers
@testable import Occulta

@MainActor struct AttachmentExportTests {
    private let manager = AttachmentManager(contactKey: SymmetricKey(size: .bits256))

    private func sealed(_ plain: Data) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("attachment-export-\(UUID().uuidString)")
        try self.manager.encrypt(plain, to: url)
        return url
    }

    /// Changes one byte past the 101-byte header: in the first chunk, unless `offset` says otherwise.
    private func damageBody(of url: URL, at offset: UInt64 = 500) throws {
        let handle = try FileHandle(forUpdating: url)
        defer { try? handle.close() }
        try handle.seek(toOffset: offset)
        let byte = try #require(try handle.read(upToCount: 1)?.first)
        try handle.seek(toOffset: offset)
        try handle.write(contentsOf: Data([byte ^ 0xFF]))
    }

    @Test("the item is the file's plaintext", arguments: [0, 1000, 262_144 + 17])
    func exportsPlaintext(size: Int) async throws {
        let plain = Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) })
        let url   = try self.sealed(plain); defer { try? FileManager.default.removeItem(at: url) }

        let provider = try await self.manager.shareProvider(at: url, filename: "file", contentType: .data)

        #expect(provider.item as? Data == plain)
    }

    @Test("the item holds no plaintext: it reads the file only when asked")
    func readsOnlyWhenAsked() async throws {
        let url      = try self.sealed(Data(repeating: 7, count: 1000)); defer { try? FileManager.default.removeItem(at: url) }
        let provider = try await self.manager.shareProvider(at: url, filename: "file", contentType: .data)

        try FileManager.default.removeItem(at: url)

        #expect(provider.item as? Data == Data())
    }

    @Test("damage in any chunk throws instead of exporting an empty file", arguments: [500, 300_000, 600_000])
    func damagedFileThrows(offset: UInt64) async throws {
        let url = try self.sealed(Data(repeating: 7, count: 2 * 262_144 + 100_000)); defer { try? FileManager.default.removeItem(at: url) }
        try self.damageBody(of: url, at: offset)

        await #expect(throws: CryptoKitError.self) {
            _ = try await self.manager.shareProvider(at: url, filename: "file", contentType: .data)
        }
    }

    @Test("a file above the budget is refused before a byte is decrypted")
    func tooLargeIsRefused() async throws {
        let url = try self.sealed(Data(count: 2_000_000)); defer { try? FileManager.default.removeItem(at: url) }
        // Decrypting this body would throw an authentication error, not the refusal.
        try self.damageBody(of: url)

        await #expect(throws: OccultaBundle.BundleError.tooLargeForDevice) {
            _ = try await self.manager.shareProvider(
                at: url, filename: "file", contentType: .data,
                memoryGuard: MemoryGuard { MemoryGuard.headroom + 1_000_000 }
            )
        }
    }
}
