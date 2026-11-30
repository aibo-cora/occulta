//
//  ShareRecipientPicker.swift
//  Occulta
//
//  Who a staged share gets encrypted for. Presented by `RootView` only from the .unlocked
//  phase, so the PIN is always answered before this list is drawn (Bug 84).
//
//  Rows, headers, filtering, and sort order are the contacts tab's own — `ContactRowV2`,
//  `GroupRowV2`, `SectionHeaderV2`, `ContactListFilter` — so the two screens cannot show a
//  different set of people at the same depth.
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

    @Query(Contact.Profile.descriptor) private var contacts: [Contact.Profile]
    @Query private var groups: [Group]

    private var selectableGroups: [Group] {
        ContactListFilter.sortedGroups(
            ContactListFilter.groupsWithMembers(self.groups, atDepth: self.security.currentDepth),
            matching: self.searchText
        )
    }

    var body: some View {
        NavigationStack {
            List {
                let groups     = self.selectableGroups
                // The one derivation of the local DB key for this pass: the depth filter, the sort and search, and
                // the statuses all open their fields under it, as the contacts tab's body does.
                let key        = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey()
                let contacts   = ContactListFilter.listing(self.contacts, atDepth: self.security.currentDepth, matching: self.searchText, usingKey: key).shown.map(\.contact)
                // Once per contact: the status opens the key owner hash and, with no keys, the card field.
                let statuses   = ContactListFilter.reads(of: contacts, key: key).mapValues(\.status)
                let verified   = contacts.filter { statuses[$0.identifier] == .verified }
                let unverified = contacts.filter { statuses[$0.identifier] == .unverified }
                let pending    = contacts.filter { statuses[$0.identifier] == .pending }

                if !groups.isEmpty {
                    Section {
                        ForEach(groups) { group in
                            if let groupID = group.readID() {
                                Button {
                                    self.onSelect(.group(groupID))
                                } label: {
                                    GroupRowV2(group: group)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    } header: {
                        SectionHeaderV2(label: "GROUPS")
                    }
                }

                if !verified.isEmpty {
                    Section { self.rows(verified, statuses: statuses) } header: { SectionHeaderV2(status: .verified) }
                }
                if !unverified.isEmpty {
                    Section {
                        self.rows(unverified, statuses: statuses)
                    } header: {
                        SectionHeaderV2(status: .unverified)
                    } footer: {
                        Text(IntroCardCopy.notVerifiedListFooter)
                    }
                }
                if !pending.isEmpty {
                    Section { self.rows(pending, statuses: statuses) } header: { SectionHeaderV2(status: .pending) }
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
    private func rows(_ items: [Contact.Profile], statuses: [String: VerificationStatus]) -> some View {
        ForEach(items) { contact in
            // Read now, not in the closure: a contact deleted before the tap would be read detached.
            let identifier = contact.identifier

            Button {
                self.onSelect(.contact(identifier))
            } label: {
                ContactRowV2(contact: contact, status: statuses[contact.identifier] ?? .pending, showFingerprint: self.showFingerprints)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }
}
