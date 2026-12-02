//
//  ShareRecipientsModel.swift
//  Occulta
//
//  What the share-recipient picker draws, opened and read-only. The picker's `@Query`s say which contacts and
//  groups exist and the picker passes only their identifiers; the model fetches those in a context of its own and
//  opens every field under one key, so the picker holds no SwiftData object and its rows decrypt nothing.
//
//  It runs when the picker's inputs change (`.task(id:)`), not in `body`: a body re-evaluates for reasons that
//  have nothing to do with the data, and each pass would otherwise fetch, derive the key, decrypt and sort again.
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

@Observable
final class ShareRecipientsModel {

    /// What the opened values depend on. The picker runs `load` when any of them changes.
    struct Inputs: Hashable {
        let contactIdentifiers: [String]
        let groupIDs: [PersistentIdentifier]
        let depth: Int
        let search: String
    }

    /// Nil until the first `load`, so the picker does not show its empty state for a list it has not read yet.
    private(set) var recipients: ShareRecipients?

    /// Opens the contacts and groups with these identifiers under one local DB key, derived once, in a context
    /// made for this call so nothing it read earlier can be stale. No key, or a failed fetch, gives nothing to
    /// choose, as `ContactListFilter.listing` does: without a key `isVisible` treats every classified contact as
    /// hidden.
    ///
    /// A group whose identifier will not open is left out, as it could not be chosen. One whose name will not open
    /// is shown as "Unnamed Group".
    func load(_ inputs: Inputs, in container: ModelContainer) {
        let context = ModelContext(container)
        let ids     = inputs.contactIdentifiers
        let groupIDs = inputs.groupIDs

        guard
            let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey(),
            let contacts = try? context.fetch(FetchDescriptor<Contact.Profile>(
                predicate: #Predicate { $0.deletionToken == nil && ids.contains($0.identifier) }
            )),
            let groups = try? context.fetch(FetchDescriptor<Group>(
                predicate: #Predicate { groupIDs.contains($0.persistentModelID) }
            ))
        else {
            self.recipients = .empty
            return
        }

        let listing = ContactListFilter.listing(contacts, atDepth: inputs.depth, matching: inputs.search, usingKey: key)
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

        let reachable = Self.reachableMembers(of: groups, atDepth: inputs.depth, usingKey: key, in: context)

        let groupChoices = groups
            .filter { group in group.members(atDepth: inputs.depth, usingKey: key).contains { reachable.contains($0) } }
            .map { (group: $0, name: $0.readName(using: key) ?? "") }
            .filter { inputs.search.isEmpty || $0.name.localizedStandardContains(inputs.search) }
            .sorted { $0.name < $1.name }
            .compactMap { entry in
                entry.group.readID(using: key).map {
                    ShareRecipients.GroupChoice(id: $0, name: entry.name.isEmpty ? "Unnamed Group" : entry.name)
                }
            }

        self.recipients = ShareRecipients(contacts: contactChoices, groups: groupChoices)
    }

    /// The identifiers, among the groups' members at `depth`, that a message to the group would reach: stored,
    /// not deleted, and visible at the depth. A group's stored membership is independent of each contact's own
    /// visibility, so a member hidden after being added is still in the list. `encryptGroupBundle` drops those
    /// and throws `groupHasNoMembers` if none are left, and the group screens show them as absent, so a group
    /// with none left is not offered: offering it would also show a coercer at a duress depth a group the rest of
    /// the app shows as empty there.
    private static func reachableMembers(
        of groups: [Group],
        atDepth depth: Int,
        usingKey key: SymmetricKey,
        in context: ModelContext
    ) -> Set<String> {
        let identifiers = Array(Set(groups.flatMap { $0.members(atDepth: depth, usingKey: key) }))

        guard
            !identifiers.isEmpty,
            let members = try? context.fetch(FetchDescriptor<Contact.Profile>(
                predicate: #Predicate { $0.deletionToken == nil && identifiers.contains($0.identifier) }
            ))
        else { return [] }

        return Set(members.filter { $0.isVisible(atDepth: depth, usingKey: key) }.map(\.identifier))
    }
}
