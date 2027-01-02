//
//  CaptureShield.swift
//  Occulta
//
//  Keeps private content out of screenshots, screen recordings and mirroring, and so out of an assistant that
//  reads the screen from a capture (`Docs/General/decisions.md`, 2026-12-22). iOS leaves the layer that draws a
//  secure text field's text out of every capture; the content is drawn inside that layer. This is undocumented
//  behaviour, so the manual checklist screenshots the shielded screens each release.
//
//  It is not protection from iOS itself, which draws the content and can read the app's memory and its
//  accessibility tree.
//
//  This is the one file allowed to name `UITextField` (`OSTraceTests`): the field is made only to take its
//  secure layer's view. The field itself is never on screen and never a responder, so it takes no input and
//  nothing reaches the keyboard's learned words.
//

import SwiftData
import SwiftUI
import UIKit

extension View {
    /// Draws this view where iOS leaves it out of captures. The same at every depth, with no setting: a difference
    /// would tell a coercer the depth. `@FocusState` and environment objects don't cross the shield: keep focus inside,
    /// and pass in what the content needs.
    func hiddenFromCapture() -> some View {
        CaptureShield { self }
    }
}

struct CaptureShield<Content: View>: UIViewControllerRepresentable {
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    func makeUIViewController(context: Context) -> ShieldController {
        ShieldController(root: self.root(context))
    }

    func updateUIViewController(_ controller: ShieldController, context: Context) {
        controller.host.rootView = self.root(context)
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiViewController: ShieldController, context: Context) -> CGSize? {
        // A stack proposes infinity to learn how far a view can grow, and a hosting controller answers that with
        // zero, so a text field would be laid out too narrow. Any finite size larger than a screen will do.
        let unbounded: CGFloat = 10_000
        let host = uiViewController.host
        return host.sizeThatFits(in: CGSize(
            width:  min(proposal.width ?? host.view.intrinsicContentSize.width, unbounded),
            height: min(proposal.height ?? unbounded, unbounded)
        ))
    }

    private func root(_ context: Context) -> Root {
        Root(content: self.content, modelContext: context.environment.modelContext)
    }

    /// The content, with what it needs of the environment around the shield, which a hosting controller doesn't
    /// inherit. The colour scheme and text size do reach it. Not `\.self`: with the whole environment passed on, a
    /// text field inside takes no taps and VoiceOver doesn't find it (iOS 27.2).
    struct Root: View {
        let content: Content
        let modelContext: ModelContext

        var body: some View {
            self.content
                .environment(\.modelContext, self.modelContext)
                .writingToolsBehavior(.disabled)
        }
    }

    /// Holds the hosting controller as a child, so that sheets and menus opened from the content have a presenter.
    final class ShieldController: UIViewController {
        let host: UIHostingController<Root>

        init(root: Root) {
            self.host = UIHostingController(rootView: root)
            super.init(nibName: nil, bundle: nil)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

        override func loadView() {
            if let secure = CaptureShield.secureContainer() {
                self.view = secure
            } else {
                assertionFailure("No secure text field canvas on this iOS: shielded content is not kept out of captures")
                self.view = UIView()
            }
        }

        override func viewDidLoad() {
            super.viewDidLoad()
            self.view.backgroundColor = .clear
            self.host.view.backgroundColor = .clear
            // The SwiftUI view around the shield already moves for the keyboard.
            self.host.safeAreaRegions = .container
            self.addChild(self.host)
            self.host.view.frame = self.view.bounds
            self.host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            self.view.addSubview(self.host.view)
            self.host.didMove(toParent: self)
        }
    }

    /// The view that draws a secure text field's text, emptied, or nil if this iOS no longer has one. Found by
    /// its class name, so an iOS that changes it fails `CaptureShieldTests` rather than drawing in some other
    /// view. Nil leaves the content in a plain view: shown, but not kept out of captures.
    @MainActor
    static func secureContainer() -> UIView? {
        let field = UITextField()
        field.isSecureTextEntry = true
        guard let canvas = field.subviews.first(where: { String(describing: type(of: $0)).contains("CanvasView") })
        else { return nil }
        canvas.subviews.forEach { $0.removeFromSuperview() }
        canvas.removeFromSuperview()
        canvas.isUserInteractionEnabled = true
        return canvas
    }
}
