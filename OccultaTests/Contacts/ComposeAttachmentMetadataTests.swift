//
//  ComposeAttachmentMetadataTests.swift
//  OccultaTests
//
//  What an attachment added inside the app carries (`bugs.md` Bugs 251 and 252): a photo or an image file is stripped
//  of its location and camera metadata before it is sealed, and a picked file is staged under a random name. Both go
//  through the compose view model itself, with an injected staging key, so none of this needs a Secure Enclave.
//

import Testing
import CryptoKit
import Foundation
import ImageIO
import SwiftData
import UniformTypeIdentifiers
@testable import Occulta
@testable import OccultaFormats

// MARK: - Fixtures

private struct FixedStagingKey: ComposeStagingKeyProviding {
    let key = SymmetricKey(size: .bits256)
    func deriveComposeStagingKey() throws -> SymmetricKey { self.key }
}

/// What the fixtures carry, and nothing in a stripped copy may.
private let markers = ["SECRET-COMMENT", "SECRET-MAKE", "SECRET-CITY", "SECRET-AUTHOR", "2026:08:15"]

private func frame(_ shade: UInt8) -> CGImage {
    var pixels = [UInt8](repeating: shade, count: 8 * 4 * 4)
    return pixels.withUnsafeMutableBytes { buffer in
        CGContext(
            data: buffer.baseAddress, width: 8, height: 4, bitsPerComponent: 8, bytesPerRow: 32,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )!.makeImage()!
    }
}

private func makeImage(_ type: UTType, frames: Int = 1) throws -> Data {
    let out = NSMutableData()
    let destination = try #require(CGImageDestinationCreateWithData(out, type.identifier as CFString, frames, nil))
    var properties: [CFString: Any] = [
        kCGImagePropertyOrientation: 6,
        kCGImagePropertyExifDictionary: [
            kCGImagePropertyExifDateTimeOriginal: "2026:08:15 12:00:00",
            kCGImagePropertyExifUserComment: "SECRET-COMMENT",
        ],
        kCGImagePropertyGPSDictionary: [
            kCGImagePropertyGPSLatitude: 51.5074, kCGImagePropertyGPSLatitudeRef: "N",
            kCGImagePropertyGPSLongitude: 0.1278, kCGImagePropertyGPSLongitudeRef: "W",
        ],
        kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFMake: "SECRET-MAKE"],
        kCGImagePropertyIPTCDictionary: [kCGImagePropertyIPTCCity: "SECRET-CITY"],
    ]
    if type == .png {
        properties[kCGImagePropertyPNGDictionary] = [kCGImagePropertyPNGAuthor: "SECRET-AUTHOR"]
    }
    for index in 0..<frames {
        CGImageDestinationAddImage(destination, frame(UInt8(index * 80)), properties as CFDictionary)
    }
    #expect(CGImageDestinationFinalize(destination))
    return out as Data
}

private func properties(of data: Data) -> [CFString: Any] {
    guard let source = CGImageSourceCreateWithData(data as CFData, nil) else { return [:] }
    return CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any] ?? [:]
}

private func hasGPS(_ data: Data) -> Bool { properties(of: data)[kCGImagePropertyGPSDictionary] != nil }

private func markersFound(in data: Data) -> [String] {
    markers.filter { data.range(of: Data($0.utf8)) != nil }
}

private func provider(_ data: Data, _ type: UTType) -> NSItemProvider {
    let provider = NSItemProvider()
    provider.registerDataRepresentation(forTypeIdentifier: type.identifier, visibility: .all) { completion in
        completion(data, nil)
        return nil
    }
    return provider
}

// MARK: - Harness

/// A compose screen that stages into a directory of its own, beside the directory the picked files are in.
@MainActor
private struct Compose {
    let root: URL
    let picked: URL
    let staging: URL
    let viewModel: ComposeViewModel

    init() throws {
        self.root = FileManager.default.temporaryDirectory.appendingPathComponent("compose-metadata-\(UUID().uuidString)")
        self.picked = self.root.appendingPathComponent("picked")
        self.staging = self.root.appendingPathComponent("staging")
        try FileManager.default.createDirectory(at: self.picked, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: self.staging, withIntermediateDirectories: true)

        let schema = Schema([Group.self, Contact.Profile.self])
        let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
        let contacts = ContactManager(modelContainer: container, security: Manager.Security(modelContainer: container, keyManager: TestKeyManager()))

        self.viewModel = ComposeViewModel(recipient: .group(UUID()), stagingKeyProvider: FixedStagingKey(), stagingDirectory: self.staging)
        self.viewModel.setup(contactManager: contacts)
    }

    func pick(_ data: Data, named name: String) async throws {
        let url = self.picked.appendingPathComponent(name)
        try data.write(to: url)
        await self.viewModel.attachFile(at: url)
    }

    /// The one staged attachment, opened.
    func sealedContent() async throws -> (url: URL, content: Data) {
        #expect(self.viewModel.messages.count == 1, "\(self.viewModel.errorMessage)")
        let url = try #require(self.viewModel.messages.first?.url)
        #expect(AttachmentManager.isSealed(at: url))
        let manager = try #require(self.viewModel.attachmentManager)
        return (url, try await manager.data(at: url))
    }

    func stagedFiles() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: self.staging.path)
    }

    func clean() { try? FileManager.default.removeItem(at: self.root) }
}

private let strippable: [UTType] = [.jpeg, .png, .heic, .tiff]

// MARK: - Metadata

@Suite("ComposeViewModel — image metadata", .ambientTestKeyManager)
@MainActor struct ComposeAttachmentMetadataTests {

    @Test("the fixtures carry location, camera data and an orientation", arguments: strippable)
    func fixtureCarriesMetadata(type: UTType) throws {
        let data = try makeImage(type)
        #expect(hasGPS(data))
        #expect(markersFound(in: data).contains("SECRET-MAKE"))
        #expect(markersFound(in: data).contains("2026:08:15"))
        #expect(properties(of: data)[kCGImagePropertyOrientation] as? Int == 6)
    }

    @Test("a picked photo is sealed without them, the orientation kept", arguments: strippable)
    func photoIsStripped(type: UTType) async throws {
        let compose = try Compose(); defer { compose.clean() }

        await compose.viewModel.attachMedia(from: provider(try makeImage(type), type), assetID: nil)

        let (_, content) = try await compose.sealedContent()
        #expect(!hasGPS(content))
        #expect(markersFound(in: content) == [])
        #expect(properties(of: content)[kCGImagePropertyOrientation] as? Int == 6)
    }

    @Test("an image picked as a file is sealed without them too, the orientation kept", arguments: strippable)
    func imageFileIsStripped(type: UTType) async throws {
        let compose = try Compose(); defer { compose.clean() }
        let ext = try #require(type.preferredFilenameExtension)

        try await compose.pick(try makeImage(type), named: "Holiday.\(ext.uppercased())")

        let (_, content) = try await compose.sealedContent()
        #expect(!hasGPS(content))
        #expect(markersFound(in: content) == [])
        #expect(properties(of: content)[kCGImagePropertyOrientation] as? Int == 6)
    }

    @Test("an image that can't be stripped is refused and leaves no file",
          arguments: ["broken.jpg", "drawing.svg"])
    func unstrippableFileIsRefused(name: String) async throws {
        let compose = try Compose(); defer { compose.clean() }

        try await compose.pick(Data("<svg xmlns='http://www.w3.org/2000/svg'/> not a picture".utf8), named: name)

        #expect(compose.viewModel.isShowingError)
        #expect(compose.viewModel.messages.isEmpty)
        #expect(compose.viewModel.pendingImports.isEmpty)
        #expect(try compose.stagedFiles() == [])
    }

    @Test("an unstrippable photo is refused and leaves no file")
    func unstrippablePhotoIsRefused() async throws {
        let compose = try Compose(); defer { compose.clean() }

        await compose.viewModel.attachMedia(from: provider(Data("not a picture".utf8), .jpeg), assetID: nil)

        #expect(compose.viewModel.errorMessage == ImportError.imageNotStrippable.errorDescription)
        #expect(compose.viewModel.messages.isEmpty)
        #expect(compose.viewModel.pendingImports.isEmpty)
        #expect(try compose.stagedFiles() == [])
    }

    @Test("an animation is refused by both routes, not cut to its first frame")
    func animationIsRefused() async throws {
        let compose = try Compose(); defer { compose.clean() }
        let gif = try makeImage(.gif, frames: 3)

        await compose.viewModel.attachMedia(from: provider(gif, .gif), assetID: nil)
        #expect(compose.viewModel.errorMessage == ImportError.multiFrameImage.errorDescription)

        compose.viewModel.errorMessage = ""
        try await compose.pick(gif, named: "loop.gif")
        #expect(compose.viewModel.errorMessage == ImportError.multiFrameImage.errorDescription)

        #expect(compose.viewModel.messages.isEmpty)
        #expect(try compose.stagedFiles() == [])
    }

    @Test("a single-frame GIF is attached")
    func stillGIFIsAttached() async throws {
        let compose = try Compose(); defer { compose.clean() }

        try await compose.pick(try makeImage(.gif), named: "still.gif")

        _ = try await compose.sealedContent()
    }

    @Test("a file that isn't an image comes through byte for byte")
    func otherFilesAreUnchanged() async throws {
        let compose = try Compose(); defer { compose.clean() }
        let bytes = Data((0..<200_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })

        try await compose.pick(bytes, named: "report.pdf")

        #expect(try await compose.sealedContent().content == bytes)
    }
}

// MARK: - Staged names

@Suite("ComposeViewModel — staged file names", .ambientTestKeyManager)
@MainActor struct ComposeStagedNameTests {

    @Test("the staged path has a random name; the real one is in the File metadata",
          arguments: [("Alice divorce papers", "PDF"), ("Alice scan", "jpg")])
    func realNameIsNotOnDisk(name: String, ext: String) async throws {
        let compose = try Compose(); defer { compose.clean() }
        let data = ext == "jpg" ? try makeImage(.jpeg) : Data("contents".utf8)

        try await compose.pick(data, named: "\(name).\(ext)")

        let (url, _) = try await compose.sealedContent()
        #expect(!url.path.contains("Alice"))
        #expect(UUID(uuidString: url.deletingPathExtension().lastPathComponent) != nil)
        #expect(url.pathExtension == ext.lowercased())
        #expect(try compose.stagedFiles() == [url.lastPathComponent])

        guard case .file(let metadata) = compose.viewModel.messages.first?.format else {
            Issue.record("expected a file"); return
        }
        #expect(metadata.name == name)
        #expect(metadata.extension == ext.lowercased())
    }

    @Test("an extension that isn't safe on disk stays in the metadata only")
    func unsafeExtension() async throws {
        let compose = try Compose(); defer { compose.clean() }

        try await compose.pick(Data("contents".utf8), named: "notes.alice-and-bob")

        let (url, _) = try await compose.sealedContent()
        #expect(url.pathExtension == "bin")
        guard case .file(let metadata) = compose.viewModel.messages.first?.format else {
            Issue.record("expected a file"); return
        }
        #expect(metadata.extension == "alice-and-bob")
    }
}
