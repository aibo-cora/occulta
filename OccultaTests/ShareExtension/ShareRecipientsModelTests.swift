//
//  ShareRecipientsModelTests.swift
//  OccultaTests
//
//  `ShareRecipientsModel` builds what the share picker draws from identifiers alone. The people it lists
//  have to be the ones `ContactListFilter` lists at the depth, in the same order, since the contacts tab draws
//  from the same filter (Bug 25 / Bug 28); every value has to be what the old row opened for itself; and only
//  the identifiers it is given may be opened.
//

import Testing
import Foundation
import SwiftData
import CryptoKit
@testable import Occulta

// MARK: - Helpers

@MainActor
private func sealed(_ value: String) throws -> String {
    guard let encrypted = try Data(value.utf8).encrypt() else {
        Issue.record("Could not encrypt fixture value")
        return ""
    }
    return encrypted.base64EncodedString()
}

@MainActor
private func makeProfile(
    given: String = "",
    family: String = "",
    organization: String = "",
    visibleThroughDepth: Int? = nil,
    ownerHash: Data? = nil,
    image: Data? = nil,
    thumbnail: Data? = nil
) throws -> Contact.Profile {
    let profile = Contact.Profile(
        identifier: UUID().uuidString,
        givenName: try sealed(given), familyName: try sealed(family), middleName: "",
        nickname: "", organizationName: try sealed(organization), departmentName: "", jobTitle: ""
    )
    if let visibleThroughDepth {
        profile.visibleThroughDepth = try JSONEncoder().encode(visibleThroughDepth).encrypt()
    }
    if let ownerHash {
        profile.contactPublicKeys = [
            Contact.Profile.Key(
                material: try Data(count: 65).encrypt(),
                owner: try #require(try ownerHash.encrypt()),
                date: try #require(try Data("0".utf8).encrypt())
            )
        ]
    }
    if let image     { profile.imageData          = try image.encrypt() }
    if let thumbnail { profile.thumbnailImageData = try thumbnail.encrypt() }
    return profile
}

/// An in-memory store with the contacts and groups saved. The context stays with it, since the fixtures belong to it.
private struct Store {
    let container: ModelContainer
    let context: ModelContext
}

@MainActor
private func makeStore(contacts: [Contact.Profile] = [], groups: [Group] = []) throws -> Store {
    let schema = Schema([
        Group.self,
        Contact.Profile.self,
        Contact.Profile.PhoneNumber.self,
        Contact.Profile.EmailAddress.self,
        Contact.Profile.PostalAddress.self,
        Contact.Profile.URLAddress.self,
        Contact.Profile.Key.self,
        Message.Draft.self,
    ])
    let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
    let context   = ModelContext(container)

    contacts.forEach { context.insert($0) }
    groups.forEach   { context.insert($0) }
    try context.save()

    return Store(container: container, context: context)
}

/// What the picker would draw for these inputs and search, from a model loaded the way the picker loads it and
/// narrowed the way its body narrows it.
@MainActor
private func opened(
    in store: Store,
    contactIdentifiers: [String],
    groupIDs: [PersistentIdentifier],
    atDepth depth: Int,
    matching search: String
) throws -> ShareRecipients {
    let model = ShareRecipientsModel()
    model.load(
        ShareRecipientsModel.Inputs(contactIdentifiers: contactIdentifiers, groupIDs: groupIDs, depth: depth),
        in: store.container
    )
    return try #require(model.recipients).matching(search)
}

// MARK: - Who is listed

@MainActor
@Suite("ShareRecipientsModel — contacts", .ambientTestKeyManager, .serialized)
struct ShareRecipientsModelContactsTests {

    private func fixtures() throws -> [Contact.Profile] {
        [
            try makeProfile(given: "Ann", family: "Zeta"),
            try makeProfile(given: "Bob", family: "Alpha"),
            try makeProfile(given: "Cy",  family: "Mid", visibleThroughDepth: 1),
            try makeProfile(given: "Hid", family: "Den", visibleThroughDepth: 0),
            try makeProfile(given: "Bea"),
            try makeProfile(given: "Abe"),
        ]
    }

    @Test(arguments: [0, 1, 2], ["", "an", "zz"])
    func contacts_areTheOnesTheFilterListsInTheSameOrder(depth: Int, search: String) throws {
        let contacts = try self.fixtures()
        let store    = try makeStore(contacts: contacts)

        let recipients = try opened(in: store, 
            contactIdentifiers: contacts.map(\.identifier), groupIDs: [], atDepth: depth, matching: search
        )

        let expected = try #require(ContactListFilter(depth: depth, search: search)).listing(contacts).shown
        #expect(recipients.contacts.map(\.identifier) == expected.map(\.contact.identifier))
    }

    @Test func contacts_carryTheDecryptedNames() throws {
        let contacts = try self.fixtures()
        let store    = try makeStore(contacts: contacts)

        let recipients = try opened(in: store, contactIdentifiers: contacts.map(\.identifier), groupIDs: [], atDepth: 0, matching: "")

        #expect(recipients.contacts.first { $0.familyName == "Zeta" }?.givenName == "Ann")
        #expect(recipients.contacts.first { $0.givenName == "Abe" }?.familyName == "")
    }

    @Test func hiddenContact_isNotListed() throws {
        let contacts = try self.fixtures()
        let store    = try makeStore(contacts: contacts)

        let recipients = try opened(in: store, contactIdentifiers: contacts.map(\.identifier), groupIDs: [], atDepth: 1, matching: "")

        #expect(recipients.contacts.contains { $0.familyName == "Den" } == false)
        #expect(recipients.contacts.count == 5)
    }

    @Test func onlyTheGivenIdentifiers_areOpened() throws {
        let contacts = try self.fixtures()
        let store    = try makeStore(contacts: contacts)
        let wanted   = [contacts[0].identifier, contacts[1].identifier, "not-a-contact"]

        let recipients = try opened(in: store, contactIdentifiers: wanted, groupIDs: [], atDepth: 0, matching: "")

        #expect(Set(recipients.contacts.map(\.identifier)) == Set([contacts[0].identifier, contacts[1].identifier]))
    }

    @Test func softDeletedContact_isNotListed() throws {
        let gone = try makeProfile(given: "Gone", family: "Soon")
        gone.deletionToken = Data([1])
        let kept = try makeProfile(given: "Kept", family: "Here")
        let store = try makeStore(contacts: [gone, kept])

        let recipients = try opened(in: store, contactIdentifiers: [gone.identifier, kept.identifier], groupIDs: [], atDepth: 0, matching: "")

        #expect(recipients.contacts.map(\.identifier) == [kept.identifier])
    }

    /// The picker narrows what the model opened, so the organization is opened with the rest and matched by the
    /// rule the contacts tab uses.
    @Test func search_matchesTheOrganization_withoutLoadingAgain() throws {
        let acme  = try makeProfile(given: "Ann", family: "Zeta",  organization: "Acme Logistics")
        let other = try makeProfile(given: "Bob", family: "Alpha", organization: "Other")
        let store = try makeStore(contacts: [acme, other])

        let model = ShareRecipientsModel()
        model.load(
            ShareRecipientsModel.Inputs(contactIdentifiers: [acme.identifier, other.identifier], groupIDs: [], depth: 0),
            in: store.container
        )
        let all = try #require(model.recipients)

        #expect(all.matching("").contacts.map(\.identifier) == [other.identifier, acme.identifier])
        #expect(all.matching("acme").contacts.map(\.identifier) == [acme.identifier])
        #expect(all.matching("zz").contacts.isEmpty)
    }

    @Test func noIdentifiers_listsNobody() throws {
        let store = try makeStore(contacts: try self.fixtures())

        #expect(try opened(in: store, contactIdentifiers: [], groupIDs: [], atDepth: 0, matching: "").contacts.isEmpty)
    }
}

// MARK: - What a contact carries

@MainActor
@Suite("ShareRecipientsModel — contact values", .ambientTestKeyManager, .serialized)
struct ShareRecipientsModelValueTests {

    private func ours() throws -> Data { try Manager.Ambient.keyManager.retrieveIdentity().sha256 }

    @Test func status_isWhatTheContactReadsAs() throws {
        let contacts = [
            try makeProfile(given: "No",    family: "Keys"),
            try makeProfile(given: "In",    family: "Person", ownerHash: try self.ours()),
            try makeProfile(given: "Other", family: "Owner",  ownerHash: Data(repeating: 7, count: 32)),
        ]
        let store = try makeStore(contacts: contacts)

        let recipients = try opened(in: store, contactIdentifiers: contacts.map(\.identifier), groupIDs: [], atDepth: 0, matching: "")

        #expect(recipients.contacts.count == 3)
        for contact in contacts {
            #expect(recipients.contacts.first { $0.identifier == contact.identifier }?.status == contact.statusAndCard.status)
        }
    }

    private func avatar(of contact: Contact.Profile) throws -> Data? {
        let recipients = try opened(
            in: try makeStore(contacts: [contact]),
            contactIdentifiers: [contact.identifier], groupIDs: [], atDepth: 0, matching: ""
        )
        return try #require(recipients.contacts.first).avatar
    }

    @Test func fingerprint_isTheOneTheContactReadsAs_andNilWithNoKey() throws {
        let key  = try #require(try Manager.Ambient.keyManager.createHybridLocalEncryptionKey())
        let keyed = try makeProfile(given: "In", family: "Person", ownerHash: try self.ours())
        let bare  = try makeProfile(given: "No", family: "Keys")
        let store = try makeStore(contacts: [keyed, bare])

        let recipients = try opened(
            in: store, contactIdentifiers: [keyed.identifier, bare.identifier], groupIDs: [], atDepth: 0, matching: ""
        )

        #expect(keyed.fingerprintPreview(using: key) == keyed.fingerprintPreview)
        #expect(try #require(keyed.fingerprintPreview(using: key)).isEmpty == false)
        #expect(recipients.contacts.first { $0.identifier == keyed.identifier }?.fingerprint == keyed.fingerprintPreview)
        #expect(recipients.contacts.first { $0.identifier == bare.identifier }?.fingerprint == nil)
    }

    @Test func thumbnail_isPreferredToTheFullPicture() throws {
        let contact = try makeProfile(given: "A", family: "B", image: Data([1, 2, 3]), thumbnail: Data([9]))

        #expect(try self.avatar(of: contact) == Data([9]))
    }

    @Test func fullPicture_isUsedWhenThereIsNoThumbnail() throws {
        let contact = try makeProfile(given: "A", family: "B", image: Data([1, 2, 3]))

        #expect(try self.avatar(of: contact) == Data([1, 2, 3]))
    }

    @Test func noPicture_isNil() throws {
        #expect(try self.avatar(of: try makeProfile(given: "A", family: "B")) == nil)
    }
}

// MARK: - Groups

@MainActor
@Suite("ShareRecipientsModel — groups", .ambientTestKeyManager, .serialized)
struct ShareRecipientsModelGroupsTests {

    /// Groups whose members are stored contacts, as a real group's are. `member` is visible at every depth.
    private struct Fixture {
        let groups: [Group]
        let contacts: [Contact.Profile]
    }

    private func fixtures() throws -> Fixture {
        let member = try makeProfile(given: "Mem", family: "Ber")
        let zulu   = try Group(name: "Zulu")
        let alpha  = try Group(name: "Alpha")
        let deep   = try Group(name: "Deep")
        let empty  = try Group(name: "Empty")
        try zulu.addMember(member.identifier, atDepth: 0)
        try zulu.addMember(member.identifier, atDepth: 1)
        try alpha.addMember(member.identifier, atDepth: 0)
        try deep.addMember(member.identifier, atDepth: 0)
        return Fixture(groups: [zulu, alpha, deep, empty], contacts: [member])
    }

    private func recipients(_ store: Store, _ groups: [Group], depth: Int = 0, search: String = "") throws -> ShareRecipients {
        try opened(in: store, contactIdentifiers: [], groupIDs: groups.map(\.persistentModelID), atDepth: depth, matching: search)
    }

    @Test(arguments: [0, 1], ["", "zu", "zz"])
    func groups_areTheOnesWithMembersAtTheDepth_sortedAndSearched(depth: Int, search: String) throws {
        let fixture = try self.fixtures()
        let store = try makeStore(contacts: fixture.contacts, groups: fixture.groups)

        let recipients = try self.recipients(store, fixture.groups, depth: depth, search: search)

        let expected = try #require(ContactListFilter(depth: depth, search: search)).groups(fixture.groups.filter { !$0.members(atDepth: depth).isEmpty })
        #expect(recipients.groups.map(\.id) == expected.compactMap { $0.readID() })
        #expect(recipients.groups.map(\.name) == expected.map { $0.readName() ?? "Unnamed Group" })
    }

    @Test func groupWithNoMembersAtTheDepth_isLeftOut() throws {
        let fixture = try self.fixtures()
        let store = try makeStore(contacts: fixture.contacts, groups: fixture.groups)

        #expect(try self.recipients(store, fixture.groups, depth: 0).groups.count == 3)
        #expect(try self.recipients(store, fixture.groups, depth: 1).groups.map(\.name) == ["Zulu"])
    }

    @Test func onlyTheGivenGroups_areOpened() throws {
        let fixture = try self.fixtures()
        let store = try makeStore(contacts: fixture.contacts, groups: fixture.groups)

        let recipients = try self.recipients(store, [fixture.groups[0]])

        #expect(recipients.groups.map(\.name) == ["Zulu"])
    }

    // MARK: Members hidden or gone

    /// `encryptGroupBundle` drops members the depth cannot see and throws `groupHasNoMembers` if none are left, so
    /// the picker must not offer a group on the raw member list. Offering it at a duress depth also shows a
    /// coercer a group the group screens show as empty there.
    @Test func groupWhoseOnlyMemberIsHiddenAtTheDepth_isLeftOut() throws {
        let hidden = try makeProfile(given: "Hid", family: "Den", visibleThroughDepth: 0)
        let group  = try Group(name: "Quiet")
        try group.addMember(hidden.identifier, atDepth: 0)
        try group.addMember(hidden.identifier, atDepth: 1)
        let store = try makeStore(contacts: [hidden], groups: [group])

        #expect(try self.recipients(store, [group], depth: 0).groups.map(\.name) == ["Quiet"])
        #expect(try self.recipients(store, [group], depth: 1).groups.isEmpty)
    }

    @Test func groupWithAHiddenAndAVisibleMember_isOffered() throws {
        let hidden  = try makeProfile(given: "Hid", family: "Den", visibleThroughDepth: 0)
        let visible = try makeProfile(given: "Vis", family: "Ible")
        let group   = try Group(name: "Mixed")
        try group.addMember(hidden.identifier, atDepth: 1)
        try group.addMember(visible.identifier, atDepth: 1)
        let store = try makeStore(contacts: [hidden, visible], groups: [group])

        #expect(try self.recipients(store, [group], depth: 1).groups.map(\.name) == ["Mixed"])
    }

    @Test func groupWhoseOnlyMemberIsNotStored_isLeftOut() throws {
        let group = try Group(name: "Ghosts")
        try group.addMember(UUID().uuidString, atDepth: 0)
        let store = try makeStore(groups: [group])

        #expect(try self.recipients(store, [group]).groups.isEmpty)
    }

    @Test func groupWhoseOnlyMemberIsSoftDeleted_isLeftOut() throws {
        let gone  = try makeProfile(given: "Gone", family: "Soon")
        gone.deletionToken = Data([1])
        let group = try Group(name: "Leaving")
        try group.addMember(gone.identifier, atDepth: 0)
        let store = try makeStore(contacts: [gone], groups: [group])

        #expect(try self.recipients(store, [group]).groups.isEmpty)
    }

    // MARK: Names and identifiers

    @Test func unreadableName_isShownAsUnnamed() throws {
        let member = try makeProfile(given: "Mem", family: "Ber")
        let group  = try Group(name: "Gone")
        try group.addMember(member.identifier, atDepth: 0)
        group.encryptedName = nil
        let store = try makeStore(contacts: [member], groups: [group])

        let row = try #require(try self.recipients(store, [group]).groups.first)

        #expect(row.name == "Unnamed Group")
        #expect(row.id == group.readID())
    }

    /// A name that will not open matches no search, as in `ContactListFilter.groups`, though it is drawn as
    /// "Unnamed Group": typing "unnamed" must not find it.
    @Test func unreadableName_matchesNoSearch() throws {
        let member = try makeProfile(given: "Mem", family: "Ber")
        let group  = try Group(name: "Gone")
        try group.addMember(member.identifier, atDepth: 0)
        group.encryptedName = nil
        let store = try makeStore(contacts: [member], groups: [group])

        #expect(try self.recipients(store, [group], search: "").groups.count == 1)
        #expect(try self.recipients(store, [group], search: "unnamed").groups.isEmpty)
    }

    @Test func unreadableID_isLeftOut() throws {
        let member = try makeProfile(given: "Mem", family: "Ber")
        let group  = try Group(name: "Orphan")
        try group.addMember(member.identifier, atDepth: 0)
        group.encryptedID = nil
        let store = try makeStore(contacts: [member], groups: [group])

        #expect(try self.recipients(store, [group]).groups.isEmpty)
    }
}

// MARK: - The picker's contact query

@MainActor
@Suite("Contact.Profile.identifiersDescriptor", .ambientTestKeyManager, .serialized)
struct ContactIdentifiersDescriptorTests {

    @Test func fetchesTheIdentifiersOfTheContactsThatAreNotDeleted() throws {
        let kept = try makeProfile(given: "Kept", family: "Here")
        let gone = try makeProfile(given: "Gone", family: "Soon")
        gone.deletionToken = Data([1])
        let store = try makeStore(contacts: [kept, gone])

        let fetched = try ModelContext(store.container).fetch(Contact.Profile.identifiersDescriptor)

        #expect(fetched.map(\.identifier) == [kept.identifier])
    }

    /// The query exists for the identifiers and for hearing of an insert or a delete; the model opens the rest.
    @Test func fetchesOnlyTheIdentifierColumn_andDoesNotSort() {
        let descriptor = Contact.Profile.identifiersDescriptor

        #expect(descriptor.propertiesToFetch == [\Contact.Profile.identifier])
        #expect(descriptor.sortBy.isEmpty)
    }
}
