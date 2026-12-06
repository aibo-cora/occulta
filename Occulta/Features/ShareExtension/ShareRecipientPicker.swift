//
//  ShareRecipientPicker.swift
//  Occulta
//
//  Who a staged share gets encrypted for. Presented by `RootView` only from the .unlocked
//  phase, so the PIN is always answered before this list is drawn (Bug 84).
//
//  Who is listed and in what order is the contacts tab's own (`ContactListFilter`, through
//  `ShareRecipientsModel`), so the two screens cannot show a different set of people at the same depth.
//  The picker keeps `@Query` for the identifiers and draws the opened values the model builds from them
//  when they change (`ShareRecipients`).
//

import SwiftUI
import SwiftData

struct ShareRecipientPicker: View {

    enum Recipient {
        case contact(String)
        case group(UUID)
    }

    let onSelect: (Recipient) -> Void
    let onCancel: () -> Void

    @State private var searchText = ""

    @AppStorage("showFingerprints") private var showFingerprints = false

    @Environment(Manager.Security.self) private var security
    @Environment(\.modelContext) private var modelContext

    @State private var model = ShareRecipientsModel()

    /// Read in `body` only for their identifiers: they say when somebody is added or removed, and the model
    /// opens what the rows draw. The contacts query fetches that one column.
    @Query(Contact.Profile.identifiersDescriptor) private var contacts: [Contact.Profile]
    @Query private var groups: [Group]

    var body: some View {
        let inputs = ShareRecipientsModel.Inputs(
            contactIdentifiers: self.contacts.map(\.identifier),
            groupIDs: self.groups.map(\.persistentModelID),
            depth: self.security.currentDepth
        )

        NavigationStack {
            List {
                if let recipients = self.model.recipients {
                    self.sections(recipients.matching(self.searchText))
                } else {
                    ProgressView()
                        .frame(maxWidth: .infinity)
                        .listRowBackground(Color.clear)
                }
            }
            .task(id: inputs) { self.model.load(inputs, in: self.modelContext.container) }
            .scrollIndicators(.hidden)
            .listStyle(.insetGrouped)
            .searchable(text: self.$searchText, placement: .navigationBarDrawer(displayMode: .always), prompt: "Find a recipient…")
            .autocorrectionDisabled()
            .navigationTitle("Encrypt for")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: self.onCancel)
                }
            }
        }
    }

    @ViewBuilder
    private func sections(_ recipients: ShareRecipients) -> some View {
        let groups     = recipients.groups
        let contacts   = recipients.contacts
        let verified   = contacts.filter { $0.status == .verified }
        let unverified = contacts.filter { $0.status == .unverified }
        let pending    = contacts.filter { $0.status == .pending }

        if !groups.isEmpty {
            Section {
                ForEach(groups) { choice in
                    Button {
                        self.onSelect(.group(choice.id))
                    } label: {
                        GroupChoiceRow(choice: choice)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } header: {
                SectionHeaderV2(label: "GROUPS")
            }
        }

        if !verified.isEmpty {
            Section { self.rows(verified) } header: { SectionHeaderV2(status: .verified) }
        }
        if !unverified.isEmpty {
            Section {
                self.rows(unverified)
            } header: {
                SectionHeaderV2(status: .unverified)
            } footer: {
                Text(IntroCardCopy.notVerifiedListFooter)
            }
        }
        if !pending.isEmpty {
            Section { self.rows(pending) } header: { SectionHeaderV2(status: .pending) }
        }

        if groups.isEmpty && contacts.isEmpty {
            Section {
                Text(self.searchText.isEmpty
                     ? "Exchange keys with someone before you can encrypt for them."
                     : "No contacts or groups match your search.")
                    .font(.body)
                    .padding(.vertical, 4)
            }
            .listRowBackground(Color.clear)
        } else if self.searchText.isEmpty {
            Section {
                Text("\(contacts.count) contact\(contacts.count == 1 ? "" : "s") · \(groups.count) group\(groups.count == 1 ? "" : "s") · encrypted at rest")
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 2)
            }
            .listRowBackground(Color.clear)
        }
    }

    @ViewBuilder
    private func rows(_ items: [ShareRecipients.ContactChoice]) -> some View {
        ForEach(items) { choice in
            Button {
                self.onSelect(.contact(choice.identifier))
            } label: {
                ContactChoiceRow(choice: choice, showFingerprint: self.showFingerprints)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }
}
