//
//  ContactListFilterTests.swift
//  OccultaTests
//
//  `ContactListFilter` is what the contacts tab, the card import sheet and the share-recipient picker use to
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

// MARK: - The filter for a pass

@MainActor
private func filter(depth: Int = 0, search: String = "") throws -> ContactListFilter {
    try #require(ContactListFilter(depth: depth, search: search))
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

        #expect(try filter(depth: 0).listing([sensitive]).visible.count == 1)
        #expect(try filter(depth: 1).listing([sensitive]).visible.isEmpty)
    }

    @Test func safeContact_visibleAtBothDepths() throws {
        let safe = try makeProfile(given: "Safe", family: "Contact", visibleThroughDepth: 1)

        #expect(try filter(depth: 0).listing([safe]).visible.count == 1)
        #expect(try filter(depth: 1).listing([safe]).visible.count == 1)
    }

    @Test func unclassifiedContact_visibleEverywhere() throws {
        let plain = try makeProfile(given: "No", family: "Classification")

        #expect(try filter(depth: 0).listing([plain]).visible.count == 1)
        #expect(try filter(depth: 2).listing([plain]).visible.count == 1)
    }
}

// MARK: - Search and sort

@MainActor
@Suite("ContactListFilter — search and sort", .ambientTestKeyManager, .serialized)
struct ContactListFilterSortTests {

    @Test func shown_ordersByFamilyName() throws {
        let zeta  = try makeProfile(given: "Ann",  family: "Zeta")
        let alpha = try makeProfile(given: "Bob",  family: "Alpha")

        let shown = try filter().listing([zeta, alpha]).shown
        #expect(shown.map(\.familyName) == ["Alpha", "Zeta"])
    }

    @Test func shown_fallsBackToGivenName_whenNoFamilyNames() throws {
        let bea = try makeProfile(given: "Bea")
        let abe = try makeProfile(given: "Abe")

        let shown = try filter().listing([bea, abe]).shown
        #expect(shown.map(\.givenName) == ["Abe", "Bea"])
    }

    @Test func search_matchesOrganization() throws {
        let one = try makeProfile(given: "Ann", family: "Zeta", organization: "Acme Logistics")
        let two = try makeProfile(given: "Bob", family: "Alpha", organization: "Other")

        let shown = try filter(search: "acme").listing([one, two]).shown
        #expect(shown.count == 1)
        #expect(shown.first?.familyName == "Zeta")
    }

    @Test func groups_orderByName_andFilterBySearch() throws {
        let zulu  = try Group(name: "Zulu")
        let alpha = try Group(name: "Alpha")

        #expect(try filter().groups([zulu, alpha]).map { $0.readName() } == ["Alpha", "Zulu"])
        #expect(try filter(search: "zu").groups([zulu, alpha]).map { $0.readName() } == ["Zulu"])
    }

    @Test func groups_withAnUnreadableName_sortFirstAndMatchNoSearch() throws {
        let nameless = try Group(name: "Gone")
        nameless.encryptedName = nil
        let alpha = try Group(name: "Alpha")

        #expect(try filter().groups([alpha, nameless]).map { $0.readName() } == [nil, "Alpha"])
        #expect(try filter(search: "al").groups([alpha, nameless]).map { $0.readName() } == ["Alpha"])
    }
}

// MARK: - The whole listing

/// What the contacts list's body, the card import sheet and the share picker's model each draw from, so the
/// screens cannot show different people at the same depth (Bug 25 / Bug 28).
@MainActor
@Suite("ContactListFilter — listing", .ambientTestKeyManager, .serialized)
struct ContactListFilterListingTests {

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

    /// A contact with no family name sorts ahead of those with one, by given name.
    @Test(arguments: [
        (0, ["Abe", "Bea", "Bob", "Hid", "Cy", "Ann"]),
        (1, ["Abe", "Bea", "Bob", "Cy", "Ann"]),
        (2, ["Abe", "Bea", "Bob", "Ann"]),
    ])
    func shown_isTheVisibleContactsInOrder(depth: Int, expected: [String]) throws {
        let listing = try filter(depth: depth).listing(try self.fixtures())

        #expect(listing.shown.map(\.givenName) == expected)
        #expect(listing.visible.count == expected.count)
    }

    @Test func shown_doesNotDependOnTheOrderOfTheInput() throws {
        let contacts = try self.fixtures()

        let forward  = try filter().listing(contacts).shown.map(\.contact.identifier)
        let backward = try filter().listing(contacts.reversed()).shown.map(\.contact.identifier)

        #expect(forward == backward)
    }

    @Test func search_narrowsShown_butNotVisible() throws {
        let listing = try filter(search: "acme").listing(try self.fixtures())

        #expect(listing.shown.map(\.givenName) == ["Hid", "Cy", "Ann"])
        #expect(listing.visible.count == 6)
    }

    @Test func search_withNoMatch_leavesTheVisibleCount() throws {
        let listing = try filter(search: "zz").listing(try self.fixtures())

        #expect(listing.shown.isEmpty)
        #expect(listing.visible.count == 6)
    }

    @Test func listing_carriesTheDecryptedNames() throws {
        let listing = try filter().listing(try self.fixtures())

        #expect(listing.shown.first { $0.familyName == "Zeta" }?.givenName == "Ann")
        #expect(listing.shown.first { $0.givenName == "Abe" }?.familyName == "")
    }

    @Test func hiddenContact_isNotCountedAsVisible() throws {
        let listing = try filter(depth: 1).listing(try self.fixtures())

        #expect(listing.visible.count == 5)
        #expect(listing.visible.contains { $0.familyName == "Den" } == false)
    }

    @Test func noContacts_isAnEmptyListing() throws {
        let listing = try filter().listing([])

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

        let reads = try filter().reads(of: contacts)

        #expect(reads.count == contacts.count)
        for contact in contacts {
            #expect(reads[contact.identifier]?.status == contact.statusAndCard.status)
        }
    }

    @Test func statusAndCard_underKey_readsInPersonKeysAsVerified() throws {
        let ours = try Manager.Ambient.keyManager.retrieveIdentity().sha256
        let key  = try #require(try Manager.Ambient.keyManager.createHybridLocalEncryptionKey())

        #expect(try self.contact(ownerHash: ours).statusAndCard(using: key, ourHash: ours).status == .verified)
        #expect(try self.contact(ownerHash: Data(repeating: 7, count: 32)).statusAndCard(using: key, ourHash: ours).status == .unverified)
        #expect(try self.contact(ownerHash: nil).statusAndCard(using: key, ourHash: ours).status == .pending)
    }
}
