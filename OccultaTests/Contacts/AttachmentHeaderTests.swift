//
//  AttachmentHeaderTests.swift
//  OccultaTests
//
//  A sealed file's header holds its chunk count and plaintext size as 64-bit numbers. They are authenticated, so a
//  damaged header must throw before either is used: a value above `Int.max` can't be converted, and crashed the app.
//

import CryptoKit
import Foundation
import Testing
@testable import Occulta

@MainActor struct AttachmentHeaderTests {
    @Test("a damaged size in the header throws", arguments: ["chunk count": 9, "plaintext size": 17])
    func damagedSizeThrows(field: String, offset: UInt64) throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("attachment-header-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: url) }
        let manager = AttachmentManager(contactKey: SymmetricKey(size: .bits256))
        try manager.encrypt(Data(count: 10), to: url)

        let handle = try FileHandle(forUpdating: url)
        try handle.seek(toOffset: offset)
        try handle.write(contentsOf: Data(repeating: 0xFF, count: 8))
        try handle.close()

        #expect(throws: AttachmentError.headerMACFailed) { try manager.plaintextSize(at: url) }
    }
}
