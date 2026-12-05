//
//  ContactListFilter.swift
//  Occulta
//
//  Depth filtering, search, and sort order for every list of contacts or groups the user
//  picks from. Shared by `ContactsV2`, `CardImportSheet` and `ShareRecipientsModel` so the screens cannot
//  drift — a contact hidden in one and shown in another is the Bug 25 / Bug 28 failure.
//
//  One filter per pass, holding the one derivation of the local DB key. Every field a pass opens, the depth
//  check, the names for search and sort, the statuses, opens under it: each keyless `decrypt()` derives the key
//  afresh (the Enclave-bound derivation: hangs of 0.7 to 2 s a pass on an iPhone 15 Pro, `Docs/Bugs/v2.1.0/`), and
//  a body runs on every push, pop and keystroke, with the sort paying for it on every comparison.
//
//  Lifted out of `ContactsV2`'s computed properties so it can be tested without a `View`.
//

import Foundation
import CryptoKit

struct ContactListFilter {

    /// A contact with the names the list sorts and searches by, opened once.
    struct Entry {
        let contact: Contact.Profile
        let givenName: String
        let familyName: String
    }

    /// What the contacts list draws. `visible` is everyone at the depth, whatever the search says: the empty
    /// state and the count are decided on it. `shown` is `visible` after search and sort.
    struct Listing {
        let visible: [Entry]
        let shown: [Entry]

        static let empty = Listing(visible: [], shown: [])
    }

    let depth: Int
    let search: String
    /// The pass's local DB key, for what the caller opens alongside the filter (the draft marks, the avatars).
    let key: SymmetricKey

    init(depth: Int, search: String = "", key: SymmetricKey) {
        self.depth  = depth
        self.search = search
        self.key    = key
    }

    /// Nil when the key cannot be derived. Callers treat that as an empty list: without one `isVisible` treats
    /// every classified contact as hidden, and every contact is classified once it has been created.
    init?(depth: Int, search: String = "") {
        guard let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey() else { return nil }

        self.init(depth: depth, search: search, key: key)
    }

    /// The contacts visible at the depth, which keeps sensitive contacts out of a duress-depth view, and those
    /// matching the search, sorted: family name first when either side has one, given name otherwise. Search
    /// matches the given and family names and the organization.
    func listing(_ contacts: [Contact.Profile]) -> Listing {
        let visible = contacts
            .filter { $0.isVisible(atDepth: self.depth, usingKey: self.key) }
            .map { Entry(contact: $0, givenName: $0.givenName.decrypt(using: self.key), familyName: $0.familyName.decrypt(using: self.key)) }

        let matching = self.search.isEmpty ? visible : visible.filter {
            Self.matches(
                self.search,
                given: $0.givenName, family: $0.familyName,
                organization: $0.contact.organizationName.decrypt(using: self.key)
            )
        }

        let shown = matching.sorted {
            if !$0.familyName.isEmpty || !$1.familyName.isEmpty { return $0.familyName < $1.familyName }

            return $0.givenName < $1.givenName
        }

        return Listing(visible: visible, shown: shown)
    }

    /// The one search rule for a contact: the given and family names and the organization. The organization is read
    /// only when neither name matched, as the list read it, because opening it costs a decryption.
    static func matches(_ search: String, given: String, family: String, organization: @autoclosure () -> String) -> Bool {
        search.isEmpty
            || given.localizedStandardContains(search)
            || family.localizedStandardContains(search)
            || organization().localizedStandardContains(search)
    }

    /// The one search rule for a group: its name.
    static func matches(_ search: String, name: String) -> Bool {
        search.isEmpty || name.localizedStandardContains(search)
    }

    /// The status and card of each contact, keyed by identifier. The status opens the key owner hash and, with
    /// no keys, the card field, which is read along with it so it is decrypted once.
    func reads(of contacts: [Contact.Profile]) -> [String: (status: VerificationStatus, card: CardState?)] {
        let ourHash = (try? Manager.Ambient.keyManager.retrieveIdentity())?.sha256

        return Dictionary(contacts.map { ($0.identifier, $0.statusAndCard(using: self.key, ourHash: ourHash)) }, uniquingKeysWith: { first, _ in first })
    }

    /// The groups matching the search, by name, in name order. A group whose name will not open sorts and
    /// matches as an empty one.
    func groups(_ groups: [Group]) -> [Group] {
        let named = groups.map { (group: $0, name: $0.readName(using: self.key) ?? "") }

        return named
            .filter { Self.matches(self.search, name: $0.name) }
            .sorted { $0.name < $1.name }
            .map(\.group)
    }
}
