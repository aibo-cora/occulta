//
//  AttachmentPlayerFileNameTests.swift
//  OccultaTests
//
//  A video attached through Browse Files is staged under its own name, and the name can hold characters a URL's
//  host can't. `AttachmentManager.player(for:)` must open the video whatever the file is called.
//

import AVFoundation
import CryptoKit
import Foundation
import Testing
@testable import Occulta

@MainActor struct AttachmentPlayerFileNameTests {
    @Test(
        "opens a video whatever its file name",
        arguments: ["clip.mov", "my clip.mov", "a:b.mov", "[x].mov", "a%zz.mov", "a#b?c.mov", "é 🎬.mov"]
    )
    func opensVideo(named name: String) async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("attachment-player-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let manager = AttachmentManager(contactKey: SymmetricKey(size: .bits256))
        let url     = dir.appendingPathComponent(name)
        try manager.encrypt(try #require(Self.movie), to: url)

        let item   = try #require(manager.player(for: url).currentItem)
        let tracks = try await item.asset.loadTracks(withMediaType: .video)

        #expect(tracks.count == 1)
    }

    /// A one-frame, 64 × 64 black QuickTime movie. Embedded because the Simulator can't be relied on to encode one.
    private static let movie = Data(base64Encoded: """
        AAAAFGZ0eXBxdCAgAAAAAHF0ICAAAAAId2lkZQAAAIhtZGF0AAAANgYFLUdWStxcTEM/lO/FETzRQ6gBAAADAAEDAAADAAECAAHmAAsAAAMA
        AAMAAAMAoAwDkT8BgAAAAEIluCAf3gjlTP+CzB6bUNuzFeOietABEo8M/nvv8ZJ4W4C4X4gXt2czavD6eChMQMkGAAAXlAr/+AZMI+iThpCX
        t+EAAAMTbW9vdgAAAGxtdmhkAAAAAOdcPlrnXD5aAAACWAAAAlgAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAA
        AAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAp90cmFrAAAAXHRraGQAAAAP51w+WudcPloAAAABAAAAAAAAAlgAAAAA
        AAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAEAAAABAAAAAAABEdGFwdAAAABRjbGVmAAAAAABAAAAA
        QAAAAAAAFHByb2YAAAAAAEAAAABAAAAAAAAUZW5vZgAAAAAAQAAAAEAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAAAlgAAAAAAAEAAAAA
        AdNtZGlhAAAAIG1kaGQAAAAA51w+WudcPloAAAJYAAAAKFXEAAAAAAAxaGRscgAAAABtaGxydmlkZWFwcGwAAAAAAAAAABBDb3JlIE1lZGlh
        IFZpZGVvAAABem1pbmYAAAAUdm1oZAAAAAEAQIAAgACAAAAAADhoZGxyAAAAAGRobHJhbGlzYXBwbAAAAAAAAAAAF0NvcmUgTWVkaWEgRGF0
        YSBIYW5kbGVyAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADGFsaXMAAAABAAABAnN0YmwAAACRc3RzZAAAAAAAAAABAAAAgWF2YzEAAAAA
        AAAAAQAAAAAAAAAAAAACAAAAAgAAQABAAEgAAABIAAAAAAAAAAEFSC4yNjQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY//8AAAAnYXZj
        QwFkAAv/4QAMJ2QAC6xWUMN4EGEUAQAEKO48sP34+AAAAAAAAAAAGHN0dHMAAAAAAAAAAQAAAAEAAAAoAAAADXNkdHAAAAAAIAAAABxzdHNj
        AAAAAAAAAAEAAAABAAAAAQAAAAEAAAAUc3RzegAAAAAAAACAAAAAAQAAABRzdGNvAAAAAAAAAAEAAAAk
        """, options: .ignoreUnknownCharacters)
}
