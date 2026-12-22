//
//  PrivateTextInputTests.swift
//  OccultaTests
//
//  What is typed in the app goes to neither a third-party keyboard nor Writing Tools
//  (`Docs/General/decisions.md`, 2026-12-22).
//

import Testing
import SwiftUI
import UIKit

@testable import Occulta

@MainActor
struct PrivateTextInputTests {
    /// Asks the delegate the running app has, as UIKit does, not a new `AppDelegate`.
    @Test("The app refuses third-party keyboards")
    func refusesKeyboards() throws {
        let delegate = try #require(UIApplication.shared.delegate)
        let allowed = delegate.application?(.shared, shouldAllowExtensionPointIdentifier: .keyboard)
        #expect(allowed == false)
    }

    @Test("Writing Tools is turned off at the app's root")
    func rootTurnsWritingToolsOff() throws {
        let source = try String(contentsOf: Self.appSource, encoding: .utf8)
        let root = try #require(source.range(of: "RootView(storeURL: self.storeURL"))
        let group = source[root.lowerBound...].prefix { $0 != "}" }
        #expect(group.contains(".writingToolsBehavior(.disabled)"))
    }

    @Test("Turned off at the root, Writing Tools is off in every kind of field, in sheets and in the capture shield")
    func reachesEveryField() async throws {
        let screen = try await HostedScreen(Fields().writingToolsBehavior(.disabled))
        let inputs = screen.textInputs.compactMap { $0 as? any UITextInputTraits }
        #expect(inputs.count >= 4, "the plain, vertical, shielded and sheet fields")
        for input in inputs {
            #expect(input.writingToolsBehavior == UIWritingToolsBehavior.none)
        }
    }

    private struct Fields: View {
        @State private var text = ""
        @State private var showing = true

        var body: some View {
            VStack {
                TextField("", text: self.$text).autocorrectionDisabled()
                TextField("", text: self.$text, axis: .vertical).autocorrectionDisabled()
                TextField("", text: self.$text, axis: .vertical).autocorrectionDisabled().hiddenFromCapture()
            }
            .sheet(isPresented: self.$showing) {
                TextEditor(text: self.$text).autocorrectionDisabled()
            }
        }
    }

    private static var appSource: URL {
        URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Occulta/App/OccultaApp.swift")
    }
}
