//
//  AttachmentManager+Export.swift
//  Occulta
//
//  Bug 262. Exporting a received attachment. In the app target only: `MemoryGuard` is not part of the share extension.
//

import UIKit
import UniformTypeIdentifiers

extension AttachmentManager {

    /// A share-sheet item for the file, which decrypts it only when an app is picked. The item has no way to fail then, so
    /// a file that didn't open used to be exported empty. Every chunk is opened here first, one alive at a time, and its
    /// plaintext dropped: each has a tag of its own, so no fewer would do.
    ///
    /// - Throws: `OccultaBundle.BundleError.tooLargeForDevice` from the header's plaintext size, before a byte is decrypted,
    ///   if the process couldn't hold the file. Any other error means the file doesn't open.
    func shareProvider(
        at url: URL, filename: String, contentType: UTType, memoryGuard: MemoryGuard = .system
    ) async throws -> UIActivityItemProvider {
        let size = try self.plaintextSize(at: url)
        try memoryGuard.checkReceive(bundleLength: size)

        if size > 0 {
            try await Task.detached(priority: .userInitiated) { try self.forEachChunk(at: url) { _ in } }.value
        }

        return ShareProvider(fileURL: url, filename: filename, contentType: contentType, manager: self)
    }
}

// UIActivityItemProvider is @MainActor in UIKit. Stored properties are nonisolated
// so that item and activityViewController can run on UIKit's background thread.
private final class ShareProvider: UIActivityItemProvider, @unchecked Sendable {
    nonisolated let fileURL:     URL
    nonisolated let filename:    String
    nonisolated let contentType: UTType
    nonisolated let manager:     AttachmentManager

    nonisolated init(fileURL: URL, filename: String, contentType: UTType, manager: AttachmentManager) {
        self.fileURL     = fileURL
        self.filename    = filename
        self.contentType = contentType
        self.manager     = manager
        super.init(placeholderItem: Data())
    }

    // Called on a background thread by UIActivityViewController, once an app is picked. `shareProvider` has just opened the
    // whole file, so this fails only if the file went away since.
    nonisolated override var item: Any {
        (try? self.manager.plaintextBlocking(at: self.fileURL)) ?? Data()
    }

    nonisolated override func activityViewController(
        _ ac: UIActivityViewController,
        subjectForActivityType type: UIActivity.ActivityType?
    ) -> String { self.filename }

    nonisolated override func activityViewController(
        _ ac: UIActivityViewController,
        dataTypeIdentifierForActivityType type: UIActivity.ActivityType?
    ) -> String { self.contentType.identifier }
}
