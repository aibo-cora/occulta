//
//  CaptureShieldTests.swift
//  OccultaTests
//
//  `CaptureShield` draws private content inside the view iOS uses for a secure text field's text. No test
//  can prove that iOS leaves it out of captures (the manual checklist does, each release); this one fails when
//  an iOS release stops giving the field that view, and checks that the message screens draw inside it.
//

import Testing
import SwiftData
import SwiftUI
import UIKit
import OccultaFormats

@testable import Occulta

/// On the main actor: the shield makes a `UITextField`, which UIKit requires on the main thread.
@MainActor
struct CaptureShieldTests {
    @Test("This iOS gives a secure text field the view the shield draws in")
    func secureContainerExists() throws {
        let container = try #require(CaptureShield<EmptyView>.secureContainer())
        #expect(String(describing: type(of: container)).contains("CanvasView"), "the secure text layer's view, not another")
        #expect(container.superview == nil, "taken out of the field, which is never on screen")
        #expect(container.subviews.isEmpty)
    }

    @Test("What the shield keeps takes no text input")
    func noTextInput() throws {
        let container = try #require(CaptureShield<EmptyView>.secureContainer())
        #expect(!(container is UITextField))
        #expect(!(container is UITextInput))
        #expect(!container.canBecomeFirstResponder)
    }

    @Test("A shielded view takes the size it has without the shield", arguments: ["Hi", String(repeating: "A longer message. ", count: 20)])
    func keepsSize(text: String) {
        let plain    = UIHostingController(rootView: Text(text).padding(14))
        let shielded = UIHostingController(rootView: Text(text).padding(14).hiddenFromCapture())
        let width = CGSize(width: 300, height: CGFloat.greatestFiniteMagnitude)
        #expect(shielded.sizeThatFits(in: width) == plain.sizeThatFits(in: width))
    }

    /// The thread's compose bar: a field that takes the width its neighbours leave.
    @Test("A shielded text field fills a row as it does without the shield", arguments: ["", "Hi", String(repeating: "A longer message. ", count: 20)])
    func fieldFillsRow(text: String) async throws {
        let field = TextField("", text: .constant(text), axis: .vertical).autocorrectionDisabled()
        func row(_ field: some View) -> some View { HStack { Color.red.frame(width: 34, height: 34); field } }
        let plain    = try #require(try await HostedScreen(row(field)).textInputs.first)
        let shielded = try #require(try await HostedScreen(row(field.hiddenFromCapture())).textInputs.first)
        #expect(shielded.bounds.width > 200)
        #expect(shielded.bounds.size == plain.bounds.size)
    }

    @Test("The model context and colour scheme around the shield reach its content")
    func passesEnvironment() async throws {
        let container = try ModelContainer(for: Contact.Profile.self, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
        let seen = Seen()
        let screen = try await HostedScreen(
            Probe(seen: seen).hiddenFromCapture().modelContainer(container).preferredColorScheme(.dark)
        )
        withExtendedLifetime(screen) {
            #expect(seen.container === container)
            #expect(seen.colorScheme == .dark)
        }
    }

    @Test("The message list is drawn inside the shield, reading and writing")
    func conversationIsShielded() async throws {
        let files = [OccultaFormats.File(content: Data("Hi".utf8), format: .text)]
        let screen = try await HostedScreen(ComposableMessage.Conversation(mode: .write, messages: .constant(files)))
        let lists = screen.views { $0 is UIScrollView }
        #expect(!lists.isEmpty)
        #expect(lists.allSatisfy { $0.isInCaptureShield })
    }

    @Test("Every message compose field is drawn inside the shield")
    func composeFieldsAreShielded() async throws {
        let vm = ComposeViewModel(recipient: .group(UUID()))
        let hero = try await HostedScreen(ComposeHeroV3(vm: vm, headerRight: "", encryptLabel: "Encrypt", onEncrypt: {}))
        let thread = try await HostedScreen(ComposableMessage(vm: vm).environment(ContactManager.preview))
        for screen in [hero, thread] {
            #expect(!screen.textInputs.isEmpty)
            #expect(screen.textInputs.allSatisfy { $0.isInCaptureShield })
        }
    }

    @Test("A compose card opened to write in has its field focused, through the shield")
    func focusesOnAppear() async throws {
        let field = MessageDraftField(text: .constant(""), minHeight: 60, focusOnAppear: true)
        let screen = try await HostedScreen(field.hiddenFromCapture())
        #expect(screen.textInputs.contains { $0.isFirstResponder })
    }

    private final class Seen {
        var container: ModelContainer?
        var colorScheme: ColorScheme?
    }

    private struct Probe: View {
        let seen: Seen
        @Environment(\.modelContext) private var modelContext
        @Environment(\.colorScheme) private var colorScheme

        var body: some View {
            Color.clear.onAppear {
                self.seen.container   = self.modelContext.container
                self.seen.colorScheme = self.colorScheme
            }
        }
    }
}

// MARK: - Hosting

/// A view on screen in a window of the test host, so that UIKit's views behind it exist.
@MainActor
final class HostedScreen {
    private let window: UIWindow

    init<V: View>(_ view: V) async throws {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        self.window = UIWindow(windowScene: scene)
        self.window.rootViewController = UIHostingController(rootView: view)
        self.window.isHidden = false
        self.window.layoutIfNeeded()
        try await Task.sleep(for: .milliseconds(300))
        self.window.layoutIfNeeded()
    }

    /// Every view in the window, sheets included, that `matches`.
    func views(where matches: (UIView) -> Bool) -> [UIView] {
        func walk(_ view: UIView) -> [UIView] { [view] + view.subviews.flatMap(walk) }
        return walk(self.window).filter(matches)
    }

    /// The fields the keyboard types into.
    var textInputs: [UIView] { self.views { $0 is UITextField || $0 is UITextView } }
}

extension UIView {
    /// This view is drawn in a secure text field's canvas that `CaptureShield` holds.
    var isInCaptureShield: Bool {
        sequence(first: self, next: \.superview).dropFirst().contains {
            String(describing: type(of: $0)).contains("CanvasView") && !($0.superview is UITextInput)
        }
    }
}
