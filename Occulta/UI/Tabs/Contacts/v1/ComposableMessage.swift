import SwiftUI
import SwiftData
import UniformTypeIdentifiers
import PhotosUI
import AVKit
import OccultaFormats

extension URL: @retroactive Identifiable {
    public var id: String { self.absoluteString }
}

// MARK: - ComposableMessage

struct ComposableMessage: View {
    @Bindable var vm: ComposeViewModel

    @Query private var contacts: [Contact.Profile]
    @Query private var groups:   [Group]
    @Environment(ContactManager.self) private var contactManager
    @Environment(ShardCustodyManager.self) private var shardCustodyManager: ShardCustodyManager?

    @State private var showMediaPicker  = false
    @State private var showFileImporter = false

    init(vm: ComposeViewModel) {
        self.vm = vm
        switch vm.recipient {
        case .contact(let id):
            self._contacts = Query(filter: #Predicate { $0.identifier == id })
        case .group:
            self._contacts = Query(filter: #Predicate { _ in false })
        }
    }

    private var recipient: String {
        switch self.vm.recipient {
        case .contact:
            return self.contacts.first?.givenName.decrypt() ?? ""
        case .group(let groupID):
            return self.groups.first { $0.readID() == groupID }?.readName() ?? ""
        }
    }

    private var canEncrypt: Bool {
        !self.vm.messages.isEmpty
            || !self.vm.draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            if !self.vm.membersWithoutKeys.isEmpty {
                GroupRevokedNoticeV3(names: self.vm.membersWithoutKeys.map(\.name), everyoneRevoked: false)
                    .padding(.horizontal, 14)
                    .padding(.top, 8)
            }

            if self.vm.messages.isEmpty && self.vm.pendingImports.isEmpty {
                ContentUnavailableView {
                    Label("Add content", systemImage: "plus.circle")
                } description: {
                    Text("Type messages or attach photos, videos, or files. Everything will be encrypted together at the end.")
                        .multilineTextAlignment(.center)
                }
            } else {
                Conversation(
                    mode: .write,
                    messages: self.$vm.messages,
                    pendingImports: self.vm.pendingImports,
                    attachmentManager: self.vm.attachmentManager,
                    thumbnails: self.vm.thumbnails,
                    onDelete: { self.vm.deleteMessage($0) }
                )
            }

            HStack(alignment: .center, spacing: 10) {
                Menu {
                    Button { self.showMediaPicker = true } label: {
                        Label("Photos & Videos", systemImage: "photo")
                    }
                    Button { self.showFileImporter = true } label: {
                        Label("Browse Files", systemImage: "folder")
                    }
                } label: {
                    ZStack {
                        Circle()
                            .fill(Color(.tertiarySystemFill))
                            .overlay(Circle().strokeBorder(Color(.separator), lineWidth: 0.5))
                            .frame(width: 34, height: 34)
                        Image(systemName: "plus")
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(Color.occultaAccent)
                    }
                }
                .tint(.occultaAccent)

                TextField("Type a message...", text: self.$vm.draftText, axis: .vertical)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color(.systemGray6))
                    .clipShape(RoundedRectangle(cornerRadius: 22))
                    .lineLimit(1...5)
                    .tint(.occultaAccent)
                    .autocorrectionDisabled()
                    .hiddenFromCapture()

                let hasText = !self.vm.draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                Button { self.vm.addText() } label: {
                    ZStack {
                        Circle()
                            .fill(hasText ? Color.occultaAccent : Color(.tertiarySystemFill))
                            .frame(width: 34, height: 34)
                        Image(systemName: "paperplane.fill")
                            .font(.system(size: 14, weight: .medium))
                            .foregroundStyle(hasText ? AnyShapeStyle(.white) : AnyShapeStyle(Color.secondary))
                    }
                }
                .disabled(!hasText)
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(Color(.systemBackground))
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle(self.recipient)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button(action: self.encryptAction) {
                    if self.vm.isEncrypting {
                        ProgressView()
                    } else {
                        Text("Encrypt")
                            .font(.system(size: 13, weight: .semibold))
                    }
                }
                .disabled(!self.canEncrypt || self.vm.isEncrypting)
                .tint(.occultaAccent)
            }
        }
        .sheet(item: self.$vm.encryptedURL) { url in
            ActivityView(activityItems: [url], onComplete: { completed in
                try? FileManager.default.removeItem(at: url)
                if completed { self.vm.clearAfterEncrypt() }
            })
        }
        .alert("Error", isPresented: self.$vm.isShowingError) {
            Button("OK") { }
        } message: {
            Text(self.vm.errorMessage)
        }
        .sheet(isPresented: self.$showMediaPicker) {
            PHPickerRepresentable(isPresented: self.$showMediaPicker) { results in
                results.forEach { result in Task { await self.vm.handleMedia(result) } }
            }
        }
        .fileImporter(
            isPresented: self.$showFileImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            self.vm.handleFile(result)
        }
    }

    private func encryptAction() {
        let cm  = self.contactManager
        let scm = self.shardCustodyManager
        Task { await self.vm.encrypt(contactManager: cm, shardCustodyManager: scm) }
    }
}

// MARK: - Conversation

extension ComposableMessage {
    struct Conversation: View {
        let mode: Modes
        @Binding var messages: [OccultaFormats.File]
        var pendingImports:    [PendingImport]    = []
        var attachmentManager: AttachmentManager? = nil
        var thumbnails:        [URL: UIImage]     = [:]
        var onDelete:          ((OccultaFormats.File) -> Void)? = nil
        /// Files of a received streamed bundle that are still being decrypted: shown as placeholders.
        var incomingIDs:       Set<UUID>          = []
        /// The attachments of a received streamed bundle could not be opened.
        var receiveFailed:     Bool               = false

        enum Modes {
            case read(messageOwner: String), write
        }

        private enum Item: Identifiable {
            case message(OccultaFormats.File, showHeader: Bool)
            case pending(PendingImport, showHeader: Bool)

            var id: UUID {
                switch self {
                case .message(let f, _): return f.id
                case .pending(let p, _): return p.id
                }
            }
        }

        private var items: [Item] {
            var result: [Item] = []
            for (i, file) in self.messages.enumerated() {
                let show = i == 0 || self.shouldShowDateSeparator(before: self.messages[i - 1], current: file)
                result.append(.message(file, showHeader: show))
            }
            let hasToday = self.messages.last?.date.map { Calendar.current.isDateInToday($0) } ?? false
            for (i, pending) in self.pendingImports.enumerated() {
                result.append(.pending(pending, showHeader: !hasToday && i == 0))
            }
            return result
        }

        var body: some View {
            VStack {
                if case .read(let owner) = self.mode {
                    Contact.Info(identifier: owner).padding(.top)
                }

                if self.receiveFailed {
                    Text("Some attachments couldn't be opened.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 16)
                }

                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .trailing, spacing: 24) {
                            ForEach(self.items) { item in
                                self.itemView(item).id(item.id)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.bottom, 20)
                    }
                    .scrollIndicators(.hidden)
                    .scrollDismissesKeyboard(.interactively)
                    .onChange(of: self.messages) { _, latest in
                        withAnimation(.easeOut(duration: 0.3)) {
                            if let last = latest.last { proxy.scrollTo(last.id, anchor: .bottom) }
                        }
                    }
                    .onChange(of: self.pendingImports.count) { _, _ in
                        withAnimation(.easeOut(duration: 0.3)) {
                            if let last = self.pendingImports.last {
                                proxy.scrollTo(last.id, anchor: .bottom)
                            }
                        }
                    }
                }
            }
            .hiddenFromCapture()
        }

        @ViewBuilder private func itemView(_ item: Item) -> some View {
            switch item {
            case .message(let file, let showHeader):
                VStack(spacing: 6) {
                    if showHeader { DateHeader(date: file.date ?? Date()) }
                    MessageBubble(
                        file: file,
                        mode: self.mode,
                        attachmentManager: self.attachmentManager,
                        thumbnails: self.thumbnails,
                        isIncoming: self.incomingIDs.contains(file.id),
                        onDelete: self.onDelete.map { cb in { cb(file) } }
                    )
                }
            case .pending(let pending, let showHeader):
                VStack(spacing: 6) {
                    if showHeader { DateHeader(date: Date()) }
                    PendingImportBubble(pending: pending)
                }
            }
        }

        private func shouldShowDateSeparator(before: OccultaFormats.File, current: OccultaFormats.File) -> Bool {
            guard let d1 = before.date, let d2 = current.date else { return false }
            return !Calendar.current.isDate(d1, inSameDayAs: d2)
        }
    }
}

// MARK: - MessageBubble

extension ComposableMessage {
    struct MessageBubble: View {
        let file:              OccultaFormats.File
        let mode:              Conversation.Modes
        var attachmentManager: AttachmentManager? = nil
        var thumbnails:        [URL: UIImage]      = [:]
        /// A streamed attachment whose bytes have not all arrived: a placeholder, not a file.
        var isIncoming:        Bool                = false
        var onDelete:          (() -> Void)?      = nil

        @State private var showingFullScreen = false
        @State private var videoPlayer:    AVPlayer? = nil
        @State private var isPlaying:      Bool      = false
        @State private var decryptedImage: UIImage?  = nil
        /// The file is too large to decrypt for a thumbnail on this device (Bug 219): it is shown as any other file.
        @State private var imageTooLarge = false
        /// Set once the file is known to open, which opens the share sheet. Holds no plaintext.
        @State private var export: Export?
        @State private var exportError: String?
        @Environment(\.colorScheme) private var colorScheme

        var body: some View {
            HStack(alignment: .center) {
                Spacer()
                VStack(alignment: .trailing, spacing: 6) {
                    self.contentPreview
                    if let date = self.file.date {
                        Text(date, format: .dateTime.hour().minute())
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .fullScreenCover(isPresented: self.$showingFullScreen) {
                self.fullScreenContent
                    .hiddenFromCapture()
                    .ignoresSafeArea()
            }
            .sheet(item: self.$export) { export in
                ActivityView(activityItems: [export.provider])
            }
            .alert(
                "Can't Share File",
                isPresented: Binding(get: { self.exportError != nil }, set: { if !$0 { self.exportError = nil } })
            ) {
                Button("OK", role: .cancel) { }
            } message: {
                Text(self.exportError ?? "")
            }
        }

        private struct Export: Identifiable {
            let id = UUID()
            let provider: UIActivityItemProvider
        }

        private func share(name: String, metadata: OccultaFormats.File.Metadata) {
            guard let manager = self.attachmentManager, let url = self.file.url else { return }
            let type = UTType(filenameExtension: metadata.extension ?? "bin") ?? .data

            Task {
                do {
                    self.export = Export(provider: try await manager.shareProvider(at: url, filename: name, contentType: type))
                } catch OccultaBundle.BundleError.tooLargeForDevice {
                    self.exportError = "This file is too large to share from this iPhone."
                } catch {
                    self.exportError = "This file couldn't be opened."
                }
            }
        }

        private var fileSize: String? {
            guard let url  = self.file.url,
                  let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
                  size > 0
            else { return nil }
            return ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)
        }

        @ViewBuilder private var fullScreenContent: some View {
            if case .file(let meta) = self.file.format,
               FileExtensions.Image(rawValue: meta.extension ?? "") != nil {
                FullScreenImageViewer(image: self.decryptedImage)
            }
        }

        @ViewBuilder private var contentPreview: some View {
            switch self.file.format {
            case .text:
                if let data = self.file.content, let text = String(data: data, encoding: .utf8) {
                    Text(text.withDetectedLinks())
                        .padding(14)
                        .background(Color.occultaAccent.opacity(0.15))
                        .foregroundStyle(self.colorScheme == .dark ? .white : .black)
                        .clipShape(RoundedRectangle(cornerRadius: 18))
                        .contextMenu {
                            Button {
                                UIPasteboard.general.copySensitive(text)
                                UINotificationFeedbackGenerator().notificationOccurred(.success)
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                            }
                            if let onDelete = self.onDelete {
                                Button(role: .destructive, action: onDelete) {
                                    Label("Delete", systemImage: "trash")
                                }
                            }
                        }
                }

            case .file(let metadata) where self.isIncoming:
                self.incomingBubble(name: metadata.name ?? "file")

            case .file(let metadata):
                let name = metadata.name ?? "file"
                if FileExtensions.Image(rawValue: metadata.extension ?? "") != nil, !self.imageTooLarge {
                    self.imageBubble(name: name, metadata: metadata)
                } else if FileExtensions.Video(rawValue: metadata.extension ?? "") != nil,
                          let url = self.file.url {
                    self.videoBubble(name: name, url: url, metadata: metadata)
                } else {
                    self.genericFileBubble(name: name, metadata: metadata)
                }

            default:
                Text("Unsupported content")
                    .padding(14)
                    .background(Color.occultaAccent)
                    .foregroundStyle(.white)
                    .clipShape(RoundedRectangle(cornerRadius: 18))
            }
        }

        @ViewBuilder private func imageBubble(name: String, metadata: OccultaFormats.File.Metadata) -> some View {
            VStack(spacing: 6) {
                SwiftUI.Group {
                    if let img = self.decryptedImage {
                        Image(uiImage: img).resizable().scaledToFill()
                    } else {
                        ProgressView().tint(.occultaAccent)
                    }
                }
                .frame(maxWidth: 260, maxHeight: 320)
                .clipShape(RoundedRectangle(cornerRadius: 18))
                .onTapGesture { guard self.decryptedImage != nil else { return }; self.showingFullScreen = true }
                .task(id: "\(self.file.url?.path ?? "")|\(self.attachmentManager != nil)") {
                    guard let manager = self.attachmentManager, let url = self.file.url else { return }
                    do {
                        self.decryptedImage = try await manager.displayImage(at: url)
                    } catch OccultaBundle.BundleError.tooLargeForDevice {
                        self.imageTooLarge = true
                    } catch {
                        self.decryptedImage = nil
                    }
                }
                .contextMenu {
                    if case .read = self.mode {
                        Button { self.share(name: name, metadata: metadata) } label: {
                            Label("Share", systemImage: "square.and.arrow.up")
                        }
                    }
                    if let onDelete = self.onDelete {
                        Button(role: .destructive, action: onDelete) {
                            Label("Delete", systemImage: "trash")
                        }
                    }
                }

                self.fileCaptionRow(name: name)
            }
        }

        @ViewBuilder private func videoBubble(name: String, url: URL, metadata: OccultaFormats.File.Metadata) -> some View {
            VStack(spacing: 6) {
                SwiftUI.Group {
                    if let player = self.videoPlayer {
                        VideoPlayerView(player: player)
                    } else {
                        if let thumb = self.thumbnails[url] {
                            Image(uiImage: thumb).resizable().scaledToFill()
                        } else {
                            Color.black
                        }
                    }
                }
                .frame(width: 260, height: 200)
                .clipShape(RoundedRectangle(cornerRadius: 18))
                .onTapGesture {
                    if let player = self.videoPlayer {
                        if self.isPlaying { player.pause() } else { player.play() }
                        
                        self.isPlaying.toggle()
                    } else {
                        let player = self.attachmentManager?.player(for: url) ?? AVPlayer(url: url)
                        self.videoPlayer = player
                        
                        player.play()
                        
                        self.isPlaying = true
                    }
                }
                .onDisappear { self.videoPlayer = nil; self.isPlaying = false }
                .contextMenu {
                    if case .read = self.mode {
                        Button { self.share(name: name, metadata: metadata) } label: {
                            Label("Share", systemImage: "square.and.arrow.up")
                        }
                    }
                    if let onDelete = self.onDelete {
                        Button(role: .destructive, action: onDelete) {
                            Label("Delete", systemImage: "trash")
                        }
                    }
                }

                self.fileCaptionRow(name: name)
            }
        }

        @ViewBuilder private func incomingBubble(name: String) -> some View {
            HStack(spacing: 12) {
                ProgressView().tint(.white)
                Text(name).lineLimit(1)
            }
            .padding(14)
            .background(Color.occultaAccent)
            .foregroundStyle(.white)
            .clipShape(RoundedRectangle(cornerRadius: 18))
        }

        @ViewBuilder private func genericFileBubble(name: String, metadata: OccultaFormats.File.Metadata) -> some View {
            HStack {
                Image(systemName: "doc.fill").font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(name).lineLimit(1)
                    if let size = self.fileSize {
                        Text(size).font(.caption2).foregroundStyle(.white.opacity(0.7))
                    }
                }
            }
            .padding(14)
            .background(Color.occultaAccent)
            .foregroundStyle(.white)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .contextMenu {
                if case .read = self.mode, self.file.url != nil {
                    Button { self.share(name: name, metadata: metadata) } label: {
                        Label("Share", systemImage: "square.and.arrow.up")
                    }
                }
                if let onDelete = self.onDelete {
                    Button(role: .destructive, action: onDelete) {
                        Label("Delete", systemImage: "trash")
                    }
                }
            }
        }

        @ViewBuilder private func fileCaptionRow(name: String) -> some View {
            HStack(spacing: 4) {
                Text(name).font(.caption).foregroundStyle(.primary)
                
                if let size = self.fileSize {
                    Text("·").font(.caption).foregroundStyle(.secondary)
                    Text(size).font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("")
                    Text("")
                }
            }
        }
    }
}

// MARK: - DateHeader

extension ComposableMessage {
    struct DateHeader: View {
        let date: Date

        var body: some View {
            Text(self.label)
                .font(.caption.bold())
                .foregroundStyle(.secondary)
                .padding(.vertical, 6)
                .padding(.horizontal, 16)
                .background(Color(.systemGray5))
                .clipShape(Capsule())
                .frame(maxWidth: .infinity)
        }

        private var label: String {
            let cal = Calendar.current
            if cal.isDateInToday(date)     { return "Today" }
            if cal.isDateInYesterday(date) { return "Yesterday" }
            let f = DateFormatter(); f.dateStyle = .medium
            return f.string(from: date)
        }
    }
}

// MARK: - PendingImportBubble

private struct PendingImportBubble: View {
    let pending: PendingImport

    private var isVisualMedia: Bool {
        FileExtensions.Video(rawValue: self.pending.ext) != nil
            || FileExtensions.Image(rawValue: self.pending.ext) != nil
    }

    var body: some View {
        HStack(alignment: .center) {
            Spacer()
            if self.isVisualMedia {
                self.mediaBubble
            } else {
                self.docBubble
            }
        }
    }

    private var mediaBubble: some View {
        VStack(alignment: .trailing, spacing: 6) {
            VStack(spacing: 6) {
                ZStack {
                    Color.black
                    VStack(spacing: 6) {
                        ProgressView().tint(.white)
                        Text("Loading…").font(.caption2).foregroundStyle(.white)
                    }
                }
                .frame(width: 260, height: 200)
                .clipShape(RoundedRectangle(cornerRadius: 18))

                HStack(spacing: 4) {
                    Text(self.pending.filename).font(.caption).foregroundStyle(.primary)
                    Text("·").font(.caption).foregroundStyle(.secondary)
                    Text(self.pending.isLoading ? "Loading…" : "Encrypting…")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Text(Date(), format: .dateTime.hour().minute())
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private var docBubble: some View {
        VStack(alignment: .trailing, spacing: 6) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color.occultaAccent)
                        .frame(width: 36, height: 36)
                    Image(systemName: "doc.fill")
                        .font(.system(size: 15))
                        .foregroundStyle(.white)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(self.pending.filename)
                        .font(.caption)
                        .lineLimit(1)
                    Text(self.pending.isLoading ? "Loading…" : "Encrypting…")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                ProgressView()
                    .controlSize(.small)
            }
            .padding(10)
            .background(Color(.secondarySystemGroupedBackground))
            .clipShape(RoundedRectangle(cornerRadius: 14))

            Text(Date(), format: .dateTime.hour().minute())
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - FullScreenImageViewer

private struct FullScreenImageViewer: View {
    let image: UIImage?
    @Environment(\.dismiss) private var dismiss

    @State private var scale:         CGFloat  = 1.0
    @State private var offset:        CGSize   = .zero
    @GestureState private var gestureScale:  CGFloat  = 1.0
    @GestureState private var gestureOffset: CGSize   = .zero

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if let image = self.image {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFit()
                    .scaleEffect(max(1, self.scale * self.gestureScale))
                    .offset(
                        x: self.offset.width  + self.gestureOffset.width,
                        y: self.offset.height + self.gestureOffset.height
                    )
                    .gesture(
                        MagnificationGesture()
                            .updating(self.$gestureScale) { value, state, _ in state = value }
                            .onEnded { value in
                                let newScale = max(1, self.scale * value)
                                self.scale = newScale
                                if newScale == 1 { self.offset = .zero }
                            }
                    )
                    .simultaneousGesture(
                        DragGesture()
                            .updating(self.$gestureOffset) { value, state, _ in
                                guard self.scale > 1 else { return }
                                state = value.translation
                            }
                            .onEnded { value in
                                guard self.scale > 1 else { return }
                                self.offset.width  += value.translation.width
                                self.offset.height += value.translation.height
                            }
                    )
                    .onTapGesture(count: 2) {
                        withAnimation(.spring()) { self.scale = 1; self.offset = .zero }
                    }
            } else {
                ProgressView().tint(.white)
            }
        }
        .overlay(alignment: .topTrailing) {
            Button { self.dismiss() } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.white)
                    .padding(10)
                    .background(Circle().fill(.black.opacity(0.5)))
            }
            .padding()
        }
    }
}

// MARK: - VideoPlayerView

private struct VideoPlayerView: UIViewRepresentable {
    let player: AVPlayer

    func makeUIView(context: Context) -> PlayerUIView {
        let view = PlayerUIView()
        view.playerLayer.player = self.player
        view.playerLayer.videoGravity = .resizeAspectFill
        return view
    }

    func updateUIView(_ view: PlayerUIView, context: Context) {
        view.playerLayer.player = self.player
    }

    final class PlayerUIView: UIView {
        override class var layerClass: AnyClass { AVPlayerLayer.self }
        var playerLayer: AVPlayerLayer { self.layer as! AVPlayerLayer }
    }
}

// MARK: - PHPickerRepresentable

struct PHPickerRepresentable: UIViewControllerRepresentable {
    @Binding var isPresented: Bool
    let onPick: ([PHPickerResult]) -> Void

    func makeUIViewController(context: Context) -> PHPickerViewController {
        var config            = PHPickerConfiguration(photoLibrary: .shared())
        config.filter         = .any(of: [.images, .videos])
        config.selectionLimit = 0
        let picker            = PHPickerViewController(configuration: config)
        picker.delegate       = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: PHPickerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(parent: self) }

    final class Coordinator: NSObject, PHPickerViewControllerDelegate {
        var parent: PHPickerRepresentable
        init(parent: PHPickerRepresentable) { self.parent = parent }

        func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
            self.parent.isPresented = false
            self.parent.onPick(results)
        }
    }
}

// MARK: - Preview

#Preview {
    NavigationStack {
        ComposableMessage(vm: ComposeViewModel(recipient: .contact(UUID().uuidString)))
            .environment(ContactManager.preview)
    }
}

#Preview {
    NavigationStack {
        ComposableMessage.Conversation(
            mode: .read(messageOwner: UUID().uuidString),
            messages: .constant([
                OccultaFormats.File(content: "https://www.apple.com".data(using: .utf8), format: .text),
                OccultaFormats.File(content: "Hi".data(using: .utf8), format: .text)
            ])
        )
    }
}
