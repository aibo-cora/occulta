//
//  ContactDetailV2.swift
//  Occulta
//

import SwiftUI
import SwiftData
import PhotosUI
import UniformTypeIdentifiers
import UIKit
import CryptoKit
import OccultaFormats

extension Contact {
    struct DetailsV2: View {
        let identifier: String
        /// Puts the cursor in the compose field once the screen appears, as after "Import and write to {Name}".
        let focusCompose: Bool

        @Query private var contacts: [Contact.Profile]
        @Environment(ContactManager.self) private var contactManager
        @Environment(\.dismiss) private var dismiss
        @Environment(\.scenePhase) private var scenePhase

        @State private var editing = false
        @State private var keyDetailsExpanded = false
        /// The status and the card state, read when what they depend on changes. Nil until the first read, which
        /// falls back to a direct one. They decrypt the key owner and the card field, so they aren't recomputed on
        /// every keystroke in compose.
        @State private var cachedStatus: VerificationStatus?
        @State private var cachedCard:   CardState?
        @State private var useThreadCompose = false
        @State private var composeVM: ComposeViewModel
        @State private var draftStore = DraftStore()

        init(identifier: String, focusCompose: Bool = false) {
            self.identifier = identifier
            self.focusCompose = focusCompose
            self._contacts = Query(filter: #Predicate { $0.identifier == identifier })
            self._composeVM = State(initialValue: ComposeViewModel(recipient: .contact(identifier)))
        }

        private var profile: Contact.Profile? { self.contacts.first }

        /// What the header and compose say about the contact, opened once per pass under the pass's key. These were
        /// computed properties, so each read re-derived the key for every field in them: `firstName` alone opened
        /// the given and family name three times over.
        private struct HeaderText {
            let fullName: String
            let subtitle: String
            let firstName: String
        }

        private func headerText(key: SymmetricKey?) -> HeaderText {
            func open(_ sealed: String?) -> String {
                guard let key, let sealed else { return "" }
                return sealed.decrypt(using: key)
            }

            let fullName = [open(self.profile?.givenName), open(self.profile?.familyName)]
                .filter { !$0.isEmpty }.joined(separator: " ")
            let subtitle = [open(self.profile?.jobTitle), open(self.profile?.organizationName)]
                .filter { !$0.isEmpty }.joined(separator: " · ")

            return HeaderText(fullName: fullName, subtitle: subtitle, firstName: IntroCardCopy.firstName(of: fullName))
        }

        private var needsExchange: Bool {
            self.profile?.currentKey == nil
        }

        typealias Shown = (status: VerificationStatus, card: CardState)

        /// The status and card the screen shows: the caches once `onChange` has filled them, a direct read before. They
        /// were computed properties, and the direct read ran in each of the dozen reads of one body on the first
        /// pass, each deriving the key afresh. Now it is read once, under the pass's key. A verified contact has no
        /// card that matters: in-person keys win the tier.
        private func shown(key: SymmetricKey?) -> Shown {
            var read: (status: VerificationStatus, card: CardState?)?

            if self.cachedStatus == nil, let profile = self.profile {
                read = key.map { profile.statusAndCard(using: $0, ourHash: (try? Manager.Ambient.keyManager.retrieveIdentity())?.sha256) }
                    ?? profile.statusAndCard
            }

            let status = self.cachedStatus ?? read?.status ?? .pending

            guard status != .verified else { return (status, .empty) }

            let card = self.cachedCard ?? read?.card ?? key.flatMap { self.profile?.cardState(using: $0) } ?? self.profile?.cardState ?? .empty

            return (status, card)
        }

        /// What `verificationStatus` reads, in a form `onChange` can compare.
        private struct StatusInputs: Equatable {
            let card:           Data?
            let keyCount:       Int
            let lastKeyOwner:   Data?
            let lastKeyExpired: Bool
        }

        private var statusInputs: StatusInputs {
            let last = self.profile?.displayedKey
            return StatusInputs(
                card:           self.profile?.introductionCardEncrypted,
                keyCount:       self.profile?.contactPublicKeys?.count ?? 0,
                lastKeyOwner:   last?.owner,
                lastKeyExpired: last?.expiredOn != nil
            )
        }

        var body: some View {
            // The one derivation of the local DB key for this pass: this body runs on every keystroke in compose
            // (`onChange` reads the draft), and each `decrypt()` would derive afresh. Held in this function only,
            // and not handed to a child view, whose stored properties would keep it past the pass.
            let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey()
            let header = self.headerText(key: key)
            let shown = self.shown(key: key)

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    IdentityStripV2(
                        identifier: self.identifier,
                        fullName: header.fullName,
                        subtitle: header.subtitle,
                        status: shown.status,
                        thumbnail: key.flatMap { key in
                            self.profile?.imageData?.decrypt(using: key) ?? self.profile?.thumbnailImageData?.decrypt(using: key)
                        }
                    )

                    if shown.card.isCardContact, let p = self.profile {
                        // Not verified through a card: the card section comes right under the name, then compose,
                        // and the way to verify goes last (FINDINGS §3).
                        ContactCardSection(profile: p, state: shown.card, name: header.firstName)

                        self.composeBlock(key: key, firstName: header.firstName, shown: shown)

                        if self.needsExchange {
                            ExchangeHeroV2(
                                identifier: self.identifier,
                                title:      IntroCardCopy.meetToVerifyTitle(name: header.firstName),
                                subtitle:   IntroCardCopy.meetToVerifySubtitle
                            )
                        }
                    } else if self.needsExchange {
                        ExchangeHeroV2(identifier: self.identifier)

                        // A pending contact: the card is the alternative to meeting (E3).
                        if let p = self.profile {
                            ContactCardSection(profile: p, state: shown.card, name: header.firstName)
                        }
                    } else {
                        // W-06 for keys that came from another identity (Q-14): always visible, above compose.
                        if shown.status == .unverified {
                            CardNotice(tone: .warn, IntroCardCopy.trustLine)
                        }

                        self.composeBlock(key: key, firstName: header.firstName, shown: shown)
                    }

                    ContactInfoSectionV2(profile: self.profile)

                    if let p = self.profile {
                        Contact.TrustCheckV2(profile: p)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 16)
                .padding(.bottom, 16)
            }
            .background(Color(.systemGroupedBackground))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button { self.editing = true } label: {
                        Label("Edit", systemImage: "pencil")
                    }
                }
            }
            .task {
                self.composeVM.setup(contactManager: self.contactManager)
                if let loaded = self.draftStore.load(
                    recipientID:       self.composeVM.recipientIDString,
                    modelContext:      self.contactManager.modelContext
                ) {
                    self.composeVM.draftText = loaded.text
                    await self.composeVM.adopt(draftMessages: loaded.messages)
                    self.useThreadCompose    = loaded.wasThreadMode
                }
            }
            .onChange(of: self.statusInputs, initial: true) { _, _ in
                let read = self.profile?.statusAndCard
                self.cachedStatus = read?.status
                // The card is read for every contact here, unlike in the list: this is one contact.
                self.cachedCard   = read?.card ?? self.profile?.cardState
            }
            .onChange(of: self.composeVM.draftText) { _, _ in self.scheduleDraftSave() }
            .onChange(of: self.composeVM.messages)  { _, _ in self.scheduleDraftSave() }
            .onDisappear {
                Task {
                    await self.draftStore.flush(
                        recipientID:       self.composeVM.recipientIDString,
                        isSensitive:       self.composeVM.isSensitive(contactManager: self.contactManager),
                        text:              self.composeVM.draftText,
                        messages:          self.composeVM.messages,
                        useThread:         self.useThreadCompose,
                        modelContext:      self.contactManager.modelContext
                    )
                    self.composeVM.cleanup()
                }
            }
            .onChange(of: self.scenePhase) { _, newPhase in self.flushOnBackground(newPhase) }
            .fullScreenCover(isPresented: self.$editing) {
                Contact.FormV2(mode: .edit(identifier: self.identifier)) { self.dismiss() }
            }
            .sheet(item: self.$composeVM.encryptedURL) { url in
                ActivityView(activityItems: [url], onComplete: { completed in
                    try? FileManager.default.removeItem(at: url)
                    if completed { self.composeVM.clearAfterEncrypt() }
                })
            }
            .alert("Error", isPresented: self.$composeVM.isShowingError) {
                Button("OK") { }
            } message: {
                Text(self.composeVM.errorMessage)
            }
        }

        /// Compose, and the key details under it once there are keys.
        @ViewBuilder
        private func composeBlock(key: SymmetricKey?, firstName: String, shown: Shown) -> some View {
            ComposeStyleToggle(useThread: Binding(
                get: { self.useThreadCompose },
                set: { newValue in
                    self.useThreadCompose = newValue
                    self.composeVM.clearAfterEncrypt()
                }
            ))

            if self.useThreadCompose {
                NavigationLink(destination: ComposableMessage(vm: self.composeVM)) {
                    HStack {
                        Text("Open thread")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(.white)
                        if !self.composeVM.messages.isEmpty {
                            Text("\(self.composeVM.messages.count)")
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(.white.opacity(0.3)))
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(Color.occultaAccent)
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                }
            } else {
                ComposeHeroV2(
                    vm: self.composeVM, identifier: self.identifier, focusOnAppear: self.focusCompose,
                    isNotVerified: shown.status == .unverified, card: shown.card, firstName: firstName
                )
            }

            // Not for a card contact: it has no key to describe, and the secrecy line under compose says how it is sealed.
            if !shown.card.isCardContact {
                Text(self.profile?.encryptionSchemeLabel(using: key) ?? "")
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .foregroundColor(.occultaAccent)
            }

            // The glyph in the list leads here: said once, where it can be acted on, without opening the key details (Bug 196).
            if let p = self.profile, !self.needsExchange, !shown.card.isCardContact, let key, p.pairingCapabilities(using: key).upgradeAvailable {
                NavigationLink {
                    KeyExchange(identifier: self.identifier)
                } label: {
                    Label("Re-exchange in person to upgrade", systemImage: "arrow.up.circle")
                        .font(.system(size: 12, weight: .semibold))
                        .frame(maxWidth: .infinity)
                }
            }

            if let p = self.profile, !self.needsExchange {
                KeyDetailsDisclosureV2(profile: p, expanded: self.$keyDetailsExpanded)
            }
        }

        private func scheduleDraftSave() {
            let composeVM      = self.composeVM
            let contactManager = self.contactManager
            self.draftStore.scheduleSave(
                recipientID:       composeVM.recipientIDString,
                isSensitive:       { composeVM.isSensitive(contactManager: contactManager) },
                text:              composeVM.draftText,
                messages:          composeVM.messages,
                useThread:         self.useThreadCompose,
                modelContext:      contactManager.modelContext
            )
        }

        /// `.onDisappear` only fires on navigation away — it doesn't fire when the
        /// app backgrounds while this screen stays on top (a phone call, switching
        /// apps). The debounced auto-save alone doesn't cover that: an edit made
        /// in the last couple seconds before backgrounding may not have fired yet,
        /// and iOS can suspend the process before a plain Task gets to run. A
        /// background task assertion buys the time to flush immediately instead.
        ///
        /// `taskID` lives in a small reference box, not a local `var` — if
        /// `scenePhase` bounces away from `.active` more than once in quick
        /// succession, each call gets its own box, so each ends exactly the
        /// assertion it started, rather than a shared slot letting one call's
        /// cleanup end another's.
        private func flushOnBackground(_ newPhase: ScenePhase) {
            guard newPhase != .active else { return }
            let taskBox = BackgroundTaskBox()
            taskBox.id = UIApplication.shared.beginBackgroundTask {
                UIApplication.shared.endBackgroundTask(taskBox.id)
            }
            Task {
                await self.draftStore.flush(
                    recipientID:       self.composeVM.recipientIDString,
                    isSensitive:       self.composeVM.isSensitive(contactManager: self.contactManager),
                    text:              self.composeVM.draftText,
                    messages:          self.composeVM.messages,
                    useThread:         self.useThreadCompose,
                    modelContext:      self.contactManager.modelContext
                )
                UIApplication.shared.endBackgroundTask(taskBox.id)
            }
        }
    }
}

// BackgroundTaskBox is defined in ContactDetailV3.swift and shared here —
// see that file for why a reference-type box is needed at all.

// MARK: - Compose Style Toggle

private struct ComposeStyleToggle: View {
    @Binding var useThread: Bool

    var body: some View {
        HStack {
            Text("compose style")
                .font(.system(size: 11, weight: .regular, design: .monospaced))
                .foregroundStyle(.secondary)

            Spacer()

            Button {
                withAnimation(.easeInOut(duration: 0.15)) { self.useThread.toggle() }
            } label: {
                HStack(spacing: 6) {
                    if self.useThread {
                        Circle()
                            .fill(Color.occultaAccent)
                            .frame(width: 8, height: 8)
                        Text("Thread")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .foregroundStyle(Color.occultaAccent)
                    } else {
                        Text("⚡")
                            .font(.system(size: 11))
                        Text("Quick")
                            .font(.system(size: 11, weight: .regular, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Color(.tertiarySystemFill))
                .clipShape(Capsule())
            }
            .buttonStyle(.plain)
        }
    }
}

// MARK: - Identity Strip

private struct IdentityStripV2: View {
    let identifier: String
    let fullName: String
    let subtitle: String
    let status: VerificationStatus
    let thumbnail: Data?

    var body: some View {
        HStack(spacing: 14) {
            SwiftUI.Group {
                if let data = self.thumbnail, let img = UIImage(data: data) {
                    Image(uiImage: img).resizable().scaledToFill()
                } else {
                    ZStack {
                        avatarGradientV2(for: self.identifier)
                        Text(self.fullName.initials)
                            .font(.system(size: 18, weight: .semibold, design: .rounded))
                            .foregroundStyle(.white)
                    }
                }
            }
            .frame(width: 52, height: 52)
            .clipShape(Circle())

            VStack(alignment: .leading, spacing: 3) {
                Text(self.fullName)
                    .font(.system(size: 19, weight: .bold))
                    .tracking(-0.4)
                    .lineLimit(1)

                if !self.subtitle.isEmpty {
                    Text(self.subtitle)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer()

            StatusChipV2(status: self.status)
        }
    }
}

// MARK: - Status Chip

private struct StatusChipV2: View {
    let status: VerificationStatus

    var body: some View {
        Text(self.status.chipLabel)
            .font(.system(size: 9, weight: .bold, design: .monospaced))
            .tracking(1.2)
            .foregroundStyle(self.status == .pending ? AnyShapeStyle(.secondary) : AnyShapeStyle(.white))
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(
                SwiftUI.Group {
                    if self.status == .pending {
                        RoundedRectangle(cornerRadius: 4)
                            .strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [3, 2]))
                            .foregroundStyle(.secondary)
                    } else {
                        RoundedRectangle(cornerRadius: 4).fill(self.status.color)
                    }
                }
            )
    }
}

// MARK: - Compose Hero

private struct ComposeHeroV2: View {
    @Bindable var vm: ComposeViewModel
    let identifier: String
    var focusOnAppear = false
    /// Q-09: a Not verified contact's compose shows nothing green.
    var isNotVerified = false
    /// The contact's card field, from the details screen's cache. A card contact's compose differs: Standard
    /// Encryption while its slots go to the card key, and no sending past Carol's deadline.
    var card: CardState = .empty
    /// The contact's first name, from the details screen, which opens it once per pass. Opened here it would cost a
    /// key derivation on every keystroke, since this body reads the draft.
    let firstName: String

    @Environment(ContactManager.self) private var contactManager
    @Environment(ShardCustodyManager.self) private var shardCustodyManager: ShardCustodyManager?

    @Query private var contacts: [Contact.Profile]

    @FocusState private var textFocused: Bool
    @State private var showMediaPicker = false
    @State private var showFilePicker  = false
    @State private var secrecy: NextSendSecrecy?
    @State private var quantumResistant = false
    @State private var cardIsStandard = false
    @State private var cardCanSend    = true

    init(vm: ComposeViewModel, identifier: String, focusOnAppear: Bool = false, isNotVerified: Bool = false, card: CardState = .empty, firstName: String) {
        self.vm = vm
        self.identifier = identifier
        self.focusOnAppear = focusOnAppear
        self.isNotVerified = isNotVerified
        self.card = card
        self.firstName = firstName
        let id = identifier
        self._contacts = Query(filter: #Predicate { $0.identifier == id })
    }

    /// A card contact has no recorded bundle version yet, but its messages are the group format.
    private var isV4: Bool { self.contacts.first?.maxBundleVersion != nil || self.card.isCardContact }

    /// Carol's first message has to reach Bob by this time (W-05); nil once she has sent it, or for anyone else.
    private var firstMessageDeadline: Date? {
        if case .imported(_, _, _, _, _, _, let expiresAt, false) = self.card { return expiresAt }
        return nil
    }

    private var estimatedBundleSize: Int {
        let textBytes = self.vm.draftText.utf8.count
        let fileBytes = self.vm.messages.reduce(0) { acc, file in
            guard let url  = file.url,
                  let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize
            else { return acc }
            return acc + size
        }
        let raw = max(195, textBytes + fileBytes + 195 + self.vm.messages.count * 80)
        return self.isV4 ? raw : Int(Double(raw) * 2.37)
    }

    private var estimatedBundleSizeLabel: String {
        ByteCountFormatter.string(fromByteCount: Int64(self.estimatedBundleSize), countStyle: .file)
    }

    private var canEncrypt: Bool {
        self.cardCanSend
            && (!self.vm.draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || !self.vm.messages.isEmpty)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Encrypt a message").font(.body.bold())
                Spacer()
                Text("→ TO \(self.firstName.uppercased())")
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .padding(.bottom, 10)

            TextField("", text: self.$vm.draftText, axis: .vertical)
                .lineLimit(4...)
                .frame(minHeight: self.vm.messages.isEmpty ? 100 : 60, alignment: .topLeading)
                .tint(.occultaAccent)
                .autocorrectionDisabled()
                .focused(self.$textFocused)
                .task { if self.focusOnAppear { self.textFocused = true } }

            let fileItems = self.vm.messages
                .filter { if case .file = $0.format { return true }; return false }
                .sorted { ($0.date ?? .distantPast) < ($1.date ?? .distantPast) }
            if !fileItems.isEmpty || !self.vm.pendingImports.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(self.vm.pendingImports) { pending in
                            PendingImportChipV2(pending: pending)
                        }
                        ForEach(fileItems) { file in
                            AttachmentChipV2(file: file) {
                                self.vm.deleteMessage(file)
                            }
                        }
                    }
                    .padding(.vertical, 8)
                }
            }

            Divider().padding(.top, self.vm.messages.isEmpty ? 10 : 2)

            HStack {
                HStack(spacing: 10) {
                    Menu {
                        Button { self.showMediaPicker = true } label: {
                            Label("Photos & Videos", systemImage: "photo")
                        }
                        Button { self.showFilePicker = true } label: {
                            Label("Browse Files", systemImage: "folder")
                        }
                    } label: {
                        ZStack {
                            Circle()
                                .fill(Color(.tertiarySystemFill))
                                .overlay(Circle().strokeBorder(Color(.separator), lineWidth: 0.5))
                                .frame(width: 30, height: 30)
                            Image(systemName: "plus")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .tint(.occultaAccent)

                    HStack(spacing: 6) {
                        Circle().fill(self.isNotVerified ? Color.secondary : Color.occultaVerified).frame(width: 6, height: 6)
                        Text("~\(self.estimatedBundleSizeLabel)")
                            .font(.system(size: 10, weight: .regular, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .contentTransition(.numericText())
                            .animation(.easeInOut(duration: 0.2), value: self.estimatedBundleSize)
                    }

                }
                Spacer()
                Button(action: self.encryptAction) {
                    if self.vm.isEncrypting {
                        ProgressView()
                            .tint(.white)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 7)
                            .background(Capsule().fill(Color.occultaAccent))
                    } else {
                        Text("Encrypt")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(self.canEncrypt ? .white : .secondary)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 7)
                            .background(Capsule().fill(self.canEncrypt ? Color.occultaAccent : Color(.tertiarySystemFill)))
                    }
                }
                .disabled(!self.canEncrypt || self.vm.isEncrypting)
                .buttonStyle(.plain)
            }
            .padding(.top, 10)

            // Its own line, below the size and the Encrypt button, with its description (D2).
            if let secrecy = self.secrecy {
                SecrecyIndicator(
                    secrecy: secrecy, name: self.firstName, standard: self.cardIsStandard, isNotVerified: self.isNotVerified,
                    quantumResistant: self.quantumResistant
                )
                    .padding(.top, 10)
            }

            // Past her deadline Carol can't send a first message that would open (W-05): said where she'd tap.
            if !self.cardCanSend, case .imported(_, _, _, _, _, _, let expiresAt, _) = self.card {
                CardNotice(tone: .danger, IntroCardCopy.recipientDeadline(name: self.firstName, deadline: expiresAt))
                    .padding(.top, 10)
            }
        }
        .padding(14)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 14))
        .sheet(isPresented: self.$showMediaPicker) {
            PHPickerRepresentable(isPresented: self.$showMediaPicker) { results in
                results.forEach { result in Task { await self.vm.handleMedia(result) } }
            }
        }
        .fileImporter(
            isPresented: self.$showFilePicker,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            self.vm.handleFile(result)
        }
        // Decrypts the 16 KB prekey record, so only when what it reads changes, not on every keystroke.
        .onChange(of: [self.contacts.first?.prekeyRecordEncrypted, self.contacts.first?.maxBundleVersion, self.contacts.first?.introductionCardEncrypted], initial: true) {
            self.refreshSecrecy()
        }
        // Carol's deadline passes while the screen is open: refresh then, so Encrypt turns off with the notice.
        .task(id: self.firstMessageDeadline) {
            guard let deadline = self.firstMessageDeadline, deadline > .now else { return }
            try? await Task.sleep(for: .seconds(deadline.timeIntervalSinceNow))
            guard !Task.isCancelled else { return }
            self.refreshSecrecy()
        }
    }

    /// The secrecy line and whether Carol may send. A card contact with nothing better than the card key to seal to
    /// reads Standard Encryption: its long-term state would claim keys it doesn't have.
    private func refreshSecrecy() {
        guard let contact = self.contacts.first else { return }
        let next = self.contactManager.nextSend(for: contact.identifier)
        let secrecy = next.secrecy
        self.secrecy = secrecy
        self.quantumResistant = next.quantumResistant

        guard self.card.isCardContact else {
            self.cardIsStandard = false
            self.cardCanSend    = true
            return
        }
        self.cardIsStandard = self.contactManager.cardSecrecyIsStandard(for: contact.identifier) || secrecy == .longTerm
        self.cardCanSend    = self.contactManager.canSendToCardContact(contact.identifier)
    }

    private func encryptAction() {
        let cm  = self.contactManager
        let scm = self.shardCustodyManager
        Task { await self.vm.encrypt(contactManager: cm, shardCustodyManager: scm) }
    }
}

// MARK: - Pending Import Chip

private struct PendingImportChipV2: View {
    let pending: PendingImport

    var body: some View {
        HStack(spacing: 6) {
            ProgressView()
                .controlSize(.mini)
                .frame(width: 20, height: 20)
            Text(self.pending.isLoading ? "Loading…" : "Encrypting…")
                .font(.system(size: 11, weight: .regular, design: .monospaced))
                .foregroundStyle(.secondary)
        }
        .padding(.leading, 8)
        .padding(.trailing, 10)
        .padding(.vertical, 5)
        .background(Color(.tertiarySystemFill))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color(.separator), lineWidth: 0.5))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

// MARK: - Attachment Chip

private struct AttachmentChipV2: View {
    let file: OccultaFormats.File
    let onRemove: () -> Void

    private var isText: Bool {
        if case .text = self.file.format { return true }
        return false
    }

    private var label: String {
        switch self.file.format {
        case .text:
            guard let data = self.file.content, let str = String(data: data, encoding: .utf8) else { return "text" }
            let truncated = str.trimmingCharacters(in: .whitespacesAndNewlines)
            return truncated.count > 28 ? String(truncated.prefix(28)) + "…" : truncated
        case .file(let meta):
            return [meta.name, meta.extension].compactMap { $0 }.joined(separator: ".")
        default:
            return "file"
        }
    }

    private var sfSymbol: String {
        if self.isText { return "paragraph" }
        guard case .file(let meta) = self.file.format else { return "doc" }
        switch meta.extension?.lowercased() {
        case "jpg", "jpeg", "png", "heic": return "photo"
        case "mov", "mp4", "m4v":          return "video"
        default:                           return "doc"
        }
    }

    private var sizeLabel: String? {
        guard !self.isText,
              let url  = self.file.url,
              let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize
        else { return nil }
        return ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)
    }

    var body: some View {
        HStack(spacing: 6) {
            ZStack {
                RoundedRectangle(cornerRadius: 4)
                    .fill(Color.occultaAccent)
                    .frame(width: 20, height: 20)
                Image(systemName: self.sfSymbol)
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(.white)
            }
            Text(self.label)
                .font(.system(size: 11, weight: .regular, design: .monospaced))
                .lineLimit(1)
            if let size = self.sizeLabel {
                Text(size)
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .fixedSize()
            }
            Button(action: self.onRemove) {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.leading, 8)
        .padding(.trailing, 6)
        .padding(.vertical, 5)
        .background(Color(.tertiarySystemFill))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color(.separator), lineWidth: 0.5))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

// MARK: - Exchange Hero

private struct ExchangeHeroV2: View {
    let identifier: String
    var title    = "No key yet"
    var subtitle = "exchange to encrypt messages"

    var body: some View {
        VStack(spacing: 16) {
            HStack(spacing: 14) {
                RoundedRectangle(cornerRadius: 4)
                    .strokeBorder(.white.opacity(0.6), lineWidth: 1.5)
                    .frame(width: 40, height: 40)
                    .overlay(Image(systemName: "key.horizontal.fill").foregroundStyle(.white.opacity(0.9)))

                VStack(alignment: .leading, spacing: 3) {
                    Text(self.title)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(.white)
                    Text(self.subtitle)
                        .font(.system(size: 11, weight: .regular, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.7))
                }
                Spacer()
            }

            HStack(spacing: 12) {
                // Show my QR (placeholder — QR flow wired in edit sheet)
                /*
                Button { } label: {
                    Text("Show my QR")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Capsule().fill(.white.opacity(0.2)))
                }
                .buttonStyle(.plain)
                */
                NavigationLink {
                    KeyExchange(identifier: self.identifier)
                } label: {
                    Text("Go to Exchange")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Color.occultaAccent)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Capsule().fill(.white))
                }
            }
        }
        .padding(14)
        .background(Color.occultaAccent)
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }
}

// MARK: - Key Details Disclosure

private struct KeyDetailsDisclosureV2: View {
    let profile: Contact.Profile
    @Binding var expanded: Bool

    var body: some View {
        VStack(spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.2)) { self.expanded.toggle() }
            } label: {
                HStack {
                    Text("KEY DETAILS")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .tracking(1.6)
                    Spacer()
                    Image(systemName: self.expanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
            }
            .buttonStyle(.plain)

            if self.expanded {
                VStack(spacing: 0) {
                    KeyDetailRow(label: "FP",     value: self.profile.fingerprintFull ?? "—")
                    Divider().padding(.leading, 64)
                    KeyDetailRow(label: "SCHEME", value: self.profile.encryptionSchemeLabel)
                    Divider().padding(.leading, 64)
                    KeyDetailRow(label: "SINCE",  value: self.profile.exchangedDateLabel)
                    Divider().padding(.leading, 14)
                    PairingCapabilityRows(identifier: self.profile.identifier, capabilities: self.profile.pairingCapabilities)
                }
                .padding(.bottom, 4)
            } else if let fp = self.profile.fingerprintPreview {
                Text(fp)
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .padding(.horizontal, 14)
                    .padding(.bottom, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

private struct KeyDetailRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text(self.label)
                .font(.system(size: 10, weight: .regular, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(minWidth: 50, alignment: .leading)
            Text(self.value)
                .font(.system(size: 11, weight: .regular, design: .monospaced))
                .lineLimit(nil)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}

// MARK: - Contact Info Section

private struct ContactInfoSectionV2: View {
    let profile: Contact.Profile?

    /// Without a key nothing opens, so nothing is listed, as when every value fails to decrypt.
    private func phones(key: SymmetricKey?) -> [(label: String, value: String)] {
        guard let key else { return [] }

        return (self.profile?.phoneNumbers ?? []).compactMap {
            let v = $0.value.decrypt(using: key)
            
            if v.contains("+") == false { return nil }
            
            return v.isEmpty ? nil : ($0.label.decrypt(using: key).uppercased().filter { $0.isLetter }, v)
        }
    }

    private func emails(key: SymmetricKey?) -> [(label: String, value: String)] {
        guard let key else { return [] }

        return (self.profile?.emailAddresses ?? []).compactMap {
            let v = $0.value.decrypt(using: key)
            
            return v.isEmpty ? nil : ($0.label.decrypt(using: key).uppercased(), v)
        }
    }

    var body: some View {
        // These were computed properties read a dozen times a pass, including once per row and field, so a contact
        // with a few numbers derived the key dozens of times. Once here; the key is not kept past this function.
        let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey()
        let phones = self.phones(key: key)
        let emails = self.emails(key: key)

        if !phones.isEmpty || !emails.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                Text("CONTACT")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .tracking(1.6)
                    .padding(.leading, 4)

                VStack(spacing: 0) {
                    ForEach(phones.indices, id: \.self) { i in
                        if i > 0 { Divider().padding(.leading, 76) }
                        ContactInfoRowV2(
                            label: phones[i].label,
                            value: phones[i].value,
                            url: URL(string: "tel:\(phones[i].value.filter { !$0.isWhitespace })")
                        )
                    }
                    if !phones.isEmpty && !emails.isEmpty {
                        Divider().padding(.leading, 76)
                    }
                    ForEach(emails.indices, id: \.self) { i in
                        if i > 0 { Divider().padding(.leading, 76) }
                        ContactInfoRowV2(
                            label: emails[i].label,
                            value: emails[i].value,
                            url: URL(string: "mailto:\(emails[i].value)")
                        )
                    }
                }
                .background(Color(.secondarySystemGroupedBackground))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
        }
    }
}

private struct ContactInfoRowV2: View {
    let label: String
    let value: String
    let url: URL?

    var body: some View {
        HStack(spacing: 12) {
            Text(self.label)
                .font(.system(size: 10, weight: .regular, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(minWidth: 50, alignment: .leading)
            if let url {
                Link(self.value, destination: url)
                    .foregroundStyle(Color.occultaAccent)
                    .lineLimit(1)
            } else {
                Text(self.value).lineLimit(1)
            }
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}

#Preview {
    NavigationStack {
        Contact.DetailsV2(identifier: UUID().uuidString)
            .environment(ContactManager.preview)
    }
}
