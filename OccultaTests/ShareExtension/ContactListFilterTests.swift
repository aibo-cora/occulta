//
//  ContactListFilterTests.swift
//  OccultaTests
//
//  `ContactListFilter` is what both the contacts tab and the share-recipient picker use to
//  decide who is on screen at the current depth. Those two lists showing different people at
//  the same depth is the Bug 25 / Bug 28 shape of failure, so the predicate is tested once
//  here rather than trusted twice in `View` bodies.
//
//  Encrypted round trips need the Enclave — `isVisible(atDepth:)` and `members(atDepth:)`
//  both decrypt.
//

import Testing
import Foundation
import SwiftData
import CryptoKit
@testable import Occulta

// MARK: - Helpers

/// `Contact.Profile`'s initialiser stores its name arguments verbatim, and every read goes
/// through `String.decrypt()` — so a fixture has to hand it ciphertext, base64-encoded, the
/// way the real insert path does. Passing plaintext yields "" from every accessor, which
/// silently collapses sort order rather than failing loudly.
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
    visibleThroughDepth: Int? = nil
) throws -> Contact.Profile {
    let profile = Contact.Profile(
        identifier: UUID().uuidString,
        givenName: try sealed(given), familyName: try sealed(family), middleName: "",
        nickname: "", organizationName: try sealed(organization), departmentName: "", jobTitle: ""
    )
    if let visibleThroughDepth {
        profile.visibleThroughDepth = try JSONEncoder().encode(visibleThroughDepth).encrypt()
    }
    return profile
}

// MARK: - Depth filtering

@MainActor
@Suite("ContactListFilter — depth", .ambientTestKeyManager, .serialized)
struct ContactListFilterDepthTests {

    /// The case the picker exists for: a contact classified as real-only is absent from the
    /// duress view and present at depth 0. Before Bug 84 the share sheet clamped to depth 1
    /// unconditionally, so this contact was unshareable from any depth.
    @Test func sensitiveContact_hiddenAtDepth1_visibleAtDepth0() throws {
        let sensitive = try makeProfile(given: "Real", family: "Only", visibleThroughDepth: 0)

        #expect(ContactListFilter.visibleContacts([sensitive], atDepth: 0).count == 1)
        #expect(ContactListFilter.visibleContacts([sensitive], atDepth: 1).isEmpty)
    }

    @Test func safeContact_visibleAtBothDepths() throws {
        let safe = try makeProfile(given: "Safe", family: "Contact", visibleThroughDepth: 1)

        #expect(ContactListFilter.visibleContacts([safe], atDepth: 0).count == 1)
        #expect(ContactListFilter.visibleContacts([safe], atDepth: 1).count == 1)
    }

    @Test func unclassifiedContact_visibleEverywhere() throws {
        let plain = try makeProfile(given: "No", family: "Classification")

        #expect(ContactListFilter.visibleContacts([plain], atDepth: 0).count == 1)
        #expect(ContactListFilter.visibleContacts([plain], atDepth: 2).count == 1)
    }
}

// MARK: - Search and sort

@MainActor
@Suite("ContactListFilter — search and sort", .ambientTestKeyManager, .serialized)
struct ContactListFilterSortTests {

    @Test func sortedContacts_ordersByFamilyName() throws {
        let zeta  = try makeProfile(given: "Ann",  family: "Zeta")
        let alpha = try makeProfile(given: "Bob",  family: "Alpha")

        let sorted = ContactListFilter.sortedContacts([zeta, alpha], matching: "")
        #expect(sorted.map { $0.familyName.decrypt() } == ["Alpha", "Zeta"])
    }

    @Test func sortedContacts_fallsBackToGivenName_whenNoFamilyNames() throws {
        let bea = try makeProfile(given: "Bea")
        let abe = try makeProfile(given: "Abe")

        let sorted = ContactListFilter.sortedContacts([bea, abe], matching: "")
        #expect(sorted.map { $0.givenName.decrypt() } == ["Abe", "Bea"])
    }

    @Test func sortedContacts_searchMatchesOrganization() throws {
        let one = try makeProfile(given: "Ann", family: "Zeta", organization: "Acme Logistics")
        let two = try makeProfile(given: "Bob", family: "Alpha", organization: "Other")

        let filtered = ContactListFilter.sortedContacts([one, two], matching: "acme")
        #expect(filtered.count == 1)
        #expect(filtered.first?.familyName.decrypt() == "Zeta")
    }

    @Test func sortedGroups_ordersByName_andFiltersBySearch() throws {
        let zulu  = try Group(name: "Zulu")
        let alpha = try Group(name: "Alpha")

        #expect(ContactListFilter.sortedGroups([zulu, alpha], matching: "").map { $0.readName() } == ["Alpha", "Zulu"])
        #expect(ContactListFilter.sortedGroups([zulu, alpha], matching: "zu").map { $0.readName() } == ["Zulu"])
    }
}

// MARK: - Group eligibility

@MainActor
@Suite("ContactListFilter — group eligibility", .ambientTestKeyManager, .serialized)
struct ContactListFilterGroupTests {

    @Test func groupWithMembersAtDepth_isOffered() throws {
        let group = try Group(name: "Field Team")
        try group.addMember(UUID().uuidString, atDepth: 0)

        #expect(ContactListFilter.groupsWithMembers([group], atDepth: 0).count == 1)
    }

    /// Membership is per-depth (Bug 73). A group populated only at depth 0 has nobody in it
    /// at depth 1, and `encryptGroupBundle` would throw `groupHasNoMembers` — so the picker
    /// must not offer it there.
    @Test func groupEmptyAtCurrentDepth_isNotOffered() throws {
        let group = try Group(name: "Field Team")
        try group.addMember(UUID().uuidString, atDepth: 0)

        #expect(ContactListFilter.groupsWithMembers([group], atDepth: 1).isEmpty)
    }

    @Test func groupWithNoMembersAnywhere_isNotOffered() throws {
        let group = try Group(name: "Empty")

        #expect(ContactListFilter.groupsWithMembers([group], atDepth: 0).isEmpty)
    }
}

// MARK: - One key for the pass

/// `listing` is `visibleContacts`, `isEmptyList` and `sortedContacts` under a key derived once, for the contacts
/// list's body and the share picker's. It has to give exactly what those three give, so that moving to it changes
/// nobody's place on either screen (Bug 25 / Bug 28).
@MainActor
@Suite("ContactListFilter — listing under one key", .ambientTestKeyManager, .serialized)
struct ContactListFilterListingTests {

    private func key() throws -> SymmetricKey {
        try #require(try Manager.Ambient.keyManager.createHybridLocalEncryptionKey())
    }

    private func fixtures() throws -> [Contact.Profile] {
        [
            try makeProfile(given: "Ann",  family: "Zeta",  organization: "Acme Logistics"),
            try makeProfile(given: "Bob",  family: "Alpha", organization: "Other"),
            try makeProfile(given: "Cy",   family: "Mid",   organization: "Acme Foods", visibleThroughDepth: 1),
            try makeProfile(given: "Hid",  family: "Den",   organization: "Acme", visibleThroughDepth: 0),
            try makeProfile(given: "Bea"),
            try makeProfile(given: "Abe"),
        ]
    }

    @Test(arguments: [0, 1, 2], ["", "acme", "an", "zz"])
    func listing_matchesTheThreeCallsItReplaces(depth: Int, search: String) throws {
        let contacts = try self.fixtures()
        let key = try self.key()

        let expectedVisible = ContactListFilter.visibleContacts(contacts, atDepth: depth)
        let expectedShown   = ContactListFilter.sortedContacts(expectedVisible, matching: search)
        let listing = ContactListFilter.listing(contacts, atDepth: depth, matching: search, usingKey: key)

        #expect(listing.visible.map(\.contact.identifier) == expectedVisible.map(\.identifier))
        #expect(listing.shown.map(\.contact.identifier) == expectedShown.map(\.identifier))
        #expect(listing.visible.isEmpty == ContactListFilter.isEmptyList(contacts, atDepth: depth))
    }

    @Test func listing_carriesTheDecryptedNames() throws {
        let listing = ContactListFilter.listing(try self.fixtures(), atDepth: 0, matching: "", usingKey: try self.key())

        #expect(listing.shown.first { $0.familyName == "Zeta" }?.givenName == "Ann")
        #expect(listing.shown.first { $0.givenName == "Abe" }?.familyName == "")
    }

    @Test func listing_hiddenContactIsNotCountedAsVisible() throws {
        let listing = ContactListFilter.listing(try self.fixtures(), atDepth: 1, matching: "", usingKey: try self.key())

        #expect(listing.visible.count == 5)
        #expect(listing.visible.contains { $0.familyName == "Den" } == false)
    }

    @Test func listing_withoutAKey_isEmpty() throws {
        let listing = ContactListFilter.listing(try self.fixtures(), atDepth: 0, matching: "", usingKey: nil)

        #expect(listing.visible.isEmpty)
        #expect(listing.shown.isEmpty)
    }
}

// MARK: - Status under one key

@MainActor
@Suite("Contact status — under one key", .ambientTestKeyManager, .serialized)
struct ContactStatusUnderKeyTests {

    private func contact(ownerHash: Data?, expired: Bool = false) throws -> Contact.Profile {
        let profile = try makeProfile(given: "Pat", family: "Lee")
        if let ownerHash {
            let key = Contact.Profile.Key(
                material: try Data(count: 65).encrypt(),
                owner: try #require(try ownerHash.encrypt()),
                date: try #require(try Data("0".utf8).encrypt())
            )
            if expired { key.expiredOn = try Data("1".utf8).encrypt() }
            profile.contactPublicKeys = [key]
        }
        return profile
    }

    @Test func statusAndCard_underKey_matchesPerCallRead() throws {
        let ours  = try Manager.Ambient.keyManager.retrieveIdentity().sha256
        let key   = try #require(try Manager.Ambient.keyManager.createHybridLocalEncryptionKey())
        let cases: [(String, Contact.Profile)] = [
            ("no keys",           try self.contact(ownerHash: nil)),
            ("in-person keys",    try self.contact(ownerHash: ours)),
            ("someone else's",    try self.contact(ownerHash: Data(repeating: 7, count: 32))),
            ("expired in-person", try self.contact(ownerHash: ours, expired: true)),
        ]

        for (name, profile) in cases {
            let direct = profile.statusAndCard
            let keyed  = profile.statusAndCard(using: key, ourHash: ours)

            #expect(keyed.status == direct.status, "\(name)")
            #expect(String(describing: keyed.card) == String(describing: direct.card), "\(name)")
        }
    }

    /// What the contacts tab and the share picker both draw their sections from.
    @Test func reads_matchPerCallStatus_keyedByIdentifier() throws {
        let ours = try Manager.Ambient.keyManager.retrieveIdentity().sha256
        let key  = try #require(try Manager.Ambient.keyManager.createHybridLocalEncryptionKey())
        let contacts = [
            try self.contact(ownerHash: nil),
            try self.contact(ownerHash: ours),
            try self.contact(ownerHash: Data(repeating: 7, count: 32)),
        ]

        let reads = ContactListFilter.reads(of: contacts, key: key)

        #expect(reads.count == contacts.count)
        for contact in contacts {
            #expect(reads[contact.identifier]?.status == contact.statusAndCard.status)
        }
    }

    @Test func reads_withoutAKey_isEmpty() throws {
        #expect(ContactListFilter.reads(of: [try self.contact(ownerHash: nil)], key: nil).isEmpty)
    }

    @Test func statusAndCard_underKey_readsInPersonKeysAsVerified() throws {
        let ours = try Manager.Ambient.keyManager.retrieveIdentity().sha256
        let key  = try #require(try Manager.Ambient.keyManager.createHybridLocalEncryptionKey())

        #expect(try self.contact(ownerHash: ours).statusAndCard(using: key, ourHash: ours).status == .verified)
        #expect(try self.contact(ownerHash: Data(repeating: 7, count: 32)).statusAndCard(using: key, ourHash: ours).status == .unverified)
        #expect(try self.contact(ownerHash: nil).statusAndCard(using: key, ourHash: ours).status == .pending)
    }
}
