//
//  ContactManager+Recipients.swift
//  Occulta
//
//  What the share-recipient picker draws, opened and read-only. The picker's `@Query`s say which contacts and
//  groups exist and the picker passes only their identifiers; this fetches them in the manager's own context and
//  opens every field under one key, so the picker holds no SwiftData object and its rows decrypt nothing.
//
//  Who is listed, in what order, is `ContactListFilter`'s answer, the one the contacts tab uses, so the two
//  screens cannot show different people at the same depth (Bug 25 / Bug 28).
//

import Foundation
import SwiftData
import CryptoKit

/// Opened values, nothing to write back. Not `Contact.Draft`: that is the whole contact in the clear, made to be
/// edited, and a recipient row needs a name, a mark and a picture.
struct ShareRecipients {

    struct ContactChoice: Identifiable {
        let identifier: String
        let givenName: String
        let familyName: String
        let status: VerificationStatus
        /// The thumbnail, else the full picture, already opened. The picker draws it at 44 pt.
        let avatar: Data?

        var id: String { self.identifier }
    }

    struct GroupChoice: Identifiable {
        /// What `ShareRecipientPicker.Recipient.group` selects by.
        let id: UUID
        let name: String
    }

    /// At the depth, searched and sorted.
    let contacts: [ContactChoice]
    /// Only those with somebody they would reach at the depth (Bug 73): the picker must not offer a group
    /// `encryptGroupBundle` would throw `groupHasNoMembers` for.
    let groups: [GroupChoice]

    static let empty = ShareRecipients(contacts: [], groups: [])
}

extension ContactManager {

    /// Opens the contacts and groups with these identifiers under one local DB key, derived once. No key, or a
    /// failed fetch, gives nothing to choose, as `ContactListFilter.listing` does: without a key `isVisible` treats
    /// every classified contact as hidden.
    ///
    /// A group whose identifier will not open is left out, as it could not be chosen. One whose name will not open
    /// is shown as "Unnamed Group".
    func recipients(
        contactIdentifiers: [String],
        groupIDs: [PersistentIdentifier],
        atDepth depth: Int,
        matching search: String
    ) -> ShareRecipients {
        guard
            let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey(),
            let contacts = try? self.modelContext.fetch(FetchDescriptor<Contact.Profile>(
                predicate: #Predicate { $0.deletionToken == nil && contactIdentifiers.contains($0.identifier) }
            )),
            let groups = try? self.modelContext.fetch(FetchDescriptor<Group>(
                predicate: #Predicate { groupIDs.contains($0.persistentModelID) }
            ))
        else { return .empty }

        let listing = ContactListFilter.listing(contacts, atDepth: depth, matching: search, usingKey: key)
        // Once per contact: the status opens the key owner hash and, with no keys, the card field.
        let statuses = ContactListFilter.reads(of: listing.shown.map(\.contact), key: key).mapValues(\.status)

        let contactChoices = listing.shown.map { entry in
            ShareRecipients.ContactChoice(
                identifier: entry.contact.identifier,
                givenName:  entry.givenName,
                familyName: entry.familyName,
                status:     statuses[entry.contact.identifier] ?? .pending,
                avatar:     entry.contact.thumbnailImageData?.decrypt(using: key) ?? entry.contact.imageData?.decrypt(using: key)
            )
        }

        let reachable = self.reachableMembers(of: groups, atDepth: depth, usingKey: key)

        let groupChoices = groups
            .filter { group in group.members(atDepth: depth, usingKey: key).contains { reachable.contains($0) } }
            .map { (group: $0, name: $0.readName(using: key) ?? "") }
            .filter { search.isEmpty || $0.name.localizedStandardContains(search) }
            .sorted { $0.name < $1.name }
            .compactMap { entry in
                entry.group.readID(using: key).map {
                    ShareRecipients.GroupChoice(id: $0, name: entry.name.isEmpty ? "Unnamed Group" : entry.name)
                }
            }

        return ShareRecipients(contacts: contactChoices, groups: groupChoices)
    }

    /// The identifiers, among the groups' members at `depth`, that a message to the group would reach: stored,
    /// not deleted, and visible at the depth. A group's stored membership is independent of each contact's own
    /// visibility, so a member hidden after being added is still in the list. `encryptGroupBundle` drops those
    /// and throws `groupHasNoMembers` if none are left, and the group screens show them as absent, so a group
    /// with none left is not offered: offering it would also show a coercer at a duress depth a group the rest of
    /// the app shows as empty there.
    private func reachableMembers(of groups: [Group], atDepth depth: Int, usingKey key: SymmetricKey) -> Set<String> {
        let identifiers = Array(Set(groups.flatMap { $0.members(atDepth: depth, usingKey: key) }))

        guard
            !identifiers.isEmpty,
            let members = try? self.modelContext.fetch(FetchDescriptor<Contact.Profile>(
                predicate: #Predicate { $0.deletionToken == nil && identifiers.contains($0.identifier) }
            ))
        else { return [] }

        return Set(members.filter { $0.isVisible(atDepth: depth, usingKey: key) }.map(\.identifier))
    }
}
