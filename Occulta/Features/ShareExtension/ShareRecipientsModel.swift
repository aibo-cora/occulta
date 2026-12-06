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
        /// Opened for the search, which matches it, and not drawn.
        let organization: String
        let status: VerificationStatus
        /// What a row shows under the name when the person has turned fingerprints on, to tell contacts of the
        /// same name apart. Nil when the contact has no key yet.
        let fingerprint: String?
        /// The thumbnail, else the full picture, already opened. The picker draws it at 44 pt.
        let avatar: Data?

        var id: String { self.identifier }
    }

    struct GroupChoice: Identifiable {
        /// What `ShareRecipientPicker.Recipient.group` selects by.
        let id: UUID
        let name: String
        /// The name as the search sees it: empty when it would not open, where `name` reads "Unnamed Group".
        let searchName: String
    }

    /// At the depth, searched and sorted.
    let contacts: [ContactChoice]
    /// Only those with somebody they would reach at the depth (Bug 73): the picker must not offer a group
    /// `encryptGroupBundle` would throw `groupHasNoMembers` for.
    let groups: [GroupChoice]

    static let empty = ShareRecipients(contacts: [], groups: [])

    /// Those matching `search`, by `ContactListFilter`'s rule, in the order they are in. Typing narrows what the model
    /// already opened: the search is not one of its inputs, so a keystroke fetches and decrypts nothing.
    func matching(_ search: String) -> ShareRecipients {
        guard !search.isEmpty else { return self }

        return ShareRecipients(
            contacts: self.contacts.filter {
                ContactListFilter.matches(search, given: $0.givenName, family: $0.familyName, organization: $0.organization)
            },
            groups: self.groups.filter { ContactListFilter.matches(search, name: $0.searchName) }
        )
    }
}

@Observable
final class ShareRecipientsModel {

    /// What the opened values depend on. The picker runs `load` when any of them changes. Not the search: that
    /// narrows the result (`ShareRecipients.matching`), and putting it here would open every picture again on each
    /// keystroke.
    struct Inputs: Hashable {
        let contactIdentifiers: [String]
        let groupIDs: [PersistentIdentifier]
        let depth: Int
    }

    /// Nil until the first `load`, so the picker does not show its empty state for a list it has not read yet.
    private(set) var recipients: ShareRecipients?

    /// Opens the contacts and groups with these identifiers under one local DB key, derived once, in a context
    /// made for this call so nothing it read earlier can be stale. No key, or a failed fetch, gives nothing to
    /// choose: without a key `isVisible` treats every classified contact as hidden, and every contact is classified
    /// once it has been created.
    ///
    /// A group whose identifier will not open is left out, as it could not be chosen. One whose name will not open
    /// is shown as "Unnamed Group".
    func load(_ inputs: Inputs, in container: ModelContainer) {
        let context = ModelContext(container)
        let ids     = inputs.contactIdentifiers
        let groupIDs = inputs.groupIDs

        guard
            let filter = ContactListFilter(depth: inputs.depth),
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

        let key     = filter.key
        let listing = filter.listing(contacts)
        // Once per contact: the status opens the key owner hash and, with no keys, the card field.
        let statuses = filter.reads(of: listing.shown.map(\.contact)).mapValues(\.status)

        let contactChoices = listing.shown.map { entry in
            ShareRecipients.ContactChoice(
                identifier:   entry.contact.identifier,
                givenName:    entry.givenName,
                familyName:   entry.familyName,
                organization: entry.contact.organizationName.decrypt(using: key),
                status:       statuses[entry.contact.identifier] ?? .pending,
                fingerprint:  entry.contact.fingerprintPreview(using: key),
                avatar:       entry.contact.thumbnailImageData?.decrypt(using: key) ?? entry.contact.imageData?.decrypt(using: key)
            )
        }

        let reachable = Self.reachableMembers(of: groups, atDepth: inputs.depth, usingKey: key, in: context)

        let offered = groups.filter { group in group.members(atDepth: inputs.depth, usingKey: key).contains { reachable.contains($0) } }

        let groupChoices = filter.groups(offered).compactMap { group in
            let name = group.readName(using: key) ?? ""

            return group.readID(using: key).map {
                ShareRecipients.GroupChoice(id: $0, name: name.isEmpty ? "Unnamed Group" : name, searchName: name)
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
