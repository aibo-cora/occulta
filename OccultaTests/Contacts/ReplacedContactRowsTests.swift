//
//  ReplacedContactRowsTests.swift
//  OccultaTests
//
//  Bug 254 — saving an edit assigned new phone, email, postal and URL arrays, which unlinks the old rows and leaves
//  them in the store, values and all: the cascade rule is only the profile's own deletion. `save(contact:)` empties
//  them now and `migrateUnlinkedContactRows` deletes them at launch, the ones already stored among them.
//
//  Bug 255 — a deleted contact's row is kept, and kept everything: names, photo, numbers, addresses and keys.
//  `deleteContact` empties it now, and `migrateEmptyDeletedContacts` empties the rows earlier builds deleted.
//
//  These run under `.ambientTestKeyManager`, on a store file, so they can search its bytes.
//

import Testing
import Foundation
import SwiftData
import Contacts
@testable import Occulta

// MARK: - Helpers

private func opened(_ column: String) -> String? {
    guard let data = Data(base64Encoded: column), let plain = try? Manager.Crypto().decrypt(data: data) else { return nil }

    return String(data: plain, encoding: .utf8)
}

private func sealed(_ text: String) throws -> String {
    try #require(try Manager.Crypto().encrypt(data: Data(text.utf8))).base64EncodedString()
}

/// A store on disk with the app's schema, and a `ContactManager` that scrubs it as the app's does.
@MainActor
fileprivate final class Store {
    /// One contact child row, of any of the four kinds.
    struct Row: Equatable {
        let kind: String
        let columns: [String]
        let owner: String?
    }

    let directory: URL
    let url: URL
    let container: ModelContainer
    let manager: ContactManager

    init() throws {
        self.directory = FileManager.default.temporaryDirectory.appendingPathComponent("ReplacedRows-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: self.directory, withIntermediateDirectories: true)
        self.url = self.directory.appendingPathComponent("default.store")
        self.container = try ModelContainer(
            for: OccultaApp.schema,
            configurations: ModelConfiguration(schema: OccultaApp.schema, url: self.url, cloudKitDatabase: .none)
        )
        let security = Manager.Security(modelContainer: self.container, keyManager: TestKeyManager(), storeURL: self.url)
        self.manager = ContactManager(modelContainer: self.container, security: security)
    }

    deinit { try? FileManager.default.removeItem(at: self.directory) }

    /// Every child row in the store, read by a context that has nothing cached.
    func rows() throws -> [Row] {
        let context = ModelContext(self.container)
        let phones = try context.fetch(FetchDescriptor<Contact.Profile.PhoneNumber>())
            .map { Row(kind: "phone", columns: [$0.label, $0.value], owner: $0.profile?.identifier) }
        let emails = try context.fetch(FetchDescriptor<Contact.Profile.EmailAddress>())
            .map { Row(kind: "email", columns: [$0.label, $0.value], owner: $0.profile?.identifier) }
        let addresses = try context.fetch(FetchDescriptor<Contact.Profile.PostalAddress>())
            .map { Row(kind: "postal", columns: [$0.label, $0.street, $0.city, $0.state, $0.postalCode, $0.country, $0.isoCountryCode], owner: $0.profile?.identifier) }
        let urls = try context.fetch(FetchDescriptor<Contact.Profile.URLAddress>())
            .map { Row(kind: "url", columns: [$0.label, $0.value], owner: $0.profile?.identifier) }

        var all: [Row] = phones
        all += emails
        all += addresses
        all += urls

        return all.sorted { ($0.kind, $0.columns[1]) < ($1.kind, $1.columns[1]) }
    }

    /// The second column of each row, opened: the number, address, street or URL.
    func values(linked: Bool = true) throws -> [String] {
        try self.rows().filter { ($0.owner != nil) == linked }.compactMap { opened($0.columns[1]) }.sorted()
    }

    /// Whether any file of the store holds `text`.
    func filesHold(_ text: String) throws -> Bool {
        try FileManager.default.contentsOfDirectory(at: self.directory, includingPropertiesForKeys: nil)
            .contains { try Data(contentsOf: $0).range(of: Data(text.utf8)) != nil }
    }

    func readBack() throws -> Contact.Draft {
        let stored = try #require(try self.manager.fetchAllContacts().first)

        return try self.manager.convertToMutableCopy(using: stored.identifier)
    }

    /// What builds before the fix left behind: each array assigned over, and nothing deleted.
    func leaveRowsBehind() throws {
        let context = ModelContext(self.container)
        let profile = try #require(try context.fetch(FetchDescriptor<Contact.Profile>(predicate: #Predicate { $0.deletionToken == nil })).first)

        profile.phoneNumbers = [Contact.Profile.PhoneNumber(label: try sealed("mobile"), value: try sealed("+1 555 0199"))]
        profile.emailAddresses = [Contact.Profile.EmailAddress(label: try sealed("work"), value: try sealed("new@zyxwell.example"))]
        profile.postalAddresses = [Contact.Profile.PostalAddress(
            label: try sealed("home"), street: try sealed("9 New Road"), city: try sealed("Quillfeather"), state: try sealed(""),
            postalCode: try sealed("QF7 9ZX"), country: try sealed("United Kingdom"), isoCountryCode: try sealed("GB")
        )]
        profile.urlAddresses = [Contact.Profile.URLAddress(label: try sealed("site"), value: try sealed("https://zyxwell.example/new"))]
        try context.save()
    }
}

private let original = ["+1 555 0100", "4471 Zyxwell Lane", "ada@zyxwell.example", "https://zyxwell.example/old"]
private let replacement = ["+1 555 0199", "9 New Road", "https://zyxwell.example/new", "new@zyxwell.example"]

private func draft() -> Contact.Draft {
    Contact.Draft(
        identifier: UUID().uuidString,
        givenName: "Ada",
        phoneNumbers: [.init(label: "mobile", value: original[0])],
        emailAddresses: [.init(label: "work", value: original[2])],
        postalAddresses: [.init(label: "home", street: original[1], city: "Quillfeather", postalCode: "QF7 9ZX", country: .init(code: "GB"))],
        urlAddresses: [.init(label: "site", value: original[3])]
    )
}

// MARK: - Tests

@Suite("Bug 254 — replaced contact rows hold nothing and leave the store", .serialized)
@MainActor
struct ReplacedContactRowsTests {

    // MARK: Editing

    @Test("An edit empties the rows it replaces, and the purge then deletes them", .ambientTestKeyManager)
    func editEmptiesReplacedRows() throws {
        let store = try Store()
        try store.manager.save(contact: draft())

        var edited = try store.readBack()
        edited.phoneNumbers[0].value = "+1 555 0199"
        edited.emailAddresses = []
        try store.manager.save(contact: edited)
        try store.manager.save(contact: try store.readBack())

        #expect(try store.values() == ["+1 555 0199", original[1], original[3]])
        let unlinked = try store.rows().filter { $0.owner == nil }
        #expect(unlinked.count == 7, "four replaced by the first save, three by the second")
        #expect(unlinked.allSatisfy { $0.columns.allSatisfy(\.isEmpty) })

        try DatabaseMigration.migrateUnlinkedContactRows(modelContext: ModelContext(store.container))

        #expect(try store.values() == ["+1 555 0199", original[1], original[3]])
        #expect(try store.rows().count == 3)
    }

    @Test("After an edit no file of the store holds what was replaced", .ambientTestKeyManager)
    func replacedValuesLeaveTheFiles() throws {
        let store = try Store()
        try store.manager.save(contact: draft())
        let before = try store.rows().map { $0.columns[1] }
        #expect(try before.allSatisfy { try store.filesHold($0) }, "the search must be able to see what was stored")

        var edited = try store.readBack()
        edited.phoneNumbers[0].value = "+1 555 0199"
        edited.emailAddresses = []
        edited.postalAddresses = []
        edited.urlAddresses[0].value = "https://zyxwell.example/new"
        try store.manager.save(contact: edited)

        for column in before {
            #expect(try !store.filesHold(column))
        }
    }

    // MARK: Rows already stored

    @Test("The purge deletes the unlinked rows and leaves every linked one as it was", .ambientTestKeyManager)
    func purgeDeletesOnlyUnlinkedRows() throws {
        let store = try Store()
        try store.manager.save(contact: draft())
        try store.manager.deleteContact(identifier: try #require(try store.manager.fetchAllContacts().first).identifier)
        try store.manager.save(contact: draft())
        try store.leaveRowsBehind()
        let before = try store.rows()
        #expect(before.filter { $0.owner == nil }.count == 8, "the four left behind, and the deleted contact's four")
        #expect(before.filter { $0.owner != nil }.count == 4, "the live contact's")

        // Opened afresh, so the relationship is read from the file.
        let reopened = try ModelContainer(
            for: OccultaApp.schema, configurations: ModelConfiguration(schema: OccultaApp.schema, url: store.url, cloudKitDatabase: .none)
        )
        try DatabaseMigration.migrateUnlinkedContactRows(modelContext: ModelContext(reopened))

        #expect(try store.rows() == before.filter { $0.owner != nil })

        let again = ModelContext(reopened)
        try DatabaseMigration.migrateUnlinkedContactRows(modelContext: again)
        #expect(try store.rows() == before.filter { $0.owner != nil })
    }

    @Test("The launch sequence purges the unlinked rows and leaves none of them in the files", .ambientTestKeyManager)
    func launchPurgesAndScrubs() throws {
        let store = try Store()
        let locations = KeyReseal.Locations(applicationSupport: store.directory, store: store.url)
        // Once first, so the key reseal is done and rewrites nothing on the launch under test.
        LaunchSequence.run(context: ModelContext(store.container), locations: locations)
        try store.manager.save(contact: draft())
        try store.leaveRowsBehind()
        let leftovers = try store.rows().filter { $0.owner == nil }.map { $0.columns[1] }
        #expect(leftovers.count == 4)
        #expect(try leftovers.allSatisfy { try store.filesHold($0) })

        LaunchSequence.run(context: ModelContext(store.container), locations: locations)

        #expect(try store.rows().count == 4)
        #expect(try store.values() == replacement)
        for column in leftovers {
            #expect(try !store.filesHold(column))
        }
    }

    // MARK: The screen that was showing the contact

    /// `ContactDetailV2` reads the rows through the main context while `ContactManager` saves in its own.
    @Test("A view reading the contact through the main context survives an edit", .ambientTestKeyManager, arguments: [true, false])
    func mainContextReaderSurvivesAnEdit(drewBeforeTheEdit: Bool) throws {
        let store = try Store()
        try store.manager.save(contact: draft())
        let profile = try #require(try store.container.mainContext.fetch(FetchDescriptor<Contact.Profile>()).first)

        if drewBeforeTheEdit {
            #expect((profile.phoneNumbers ?? []).compactMap { opened($0.value) } == [original[0]])
        }

        var edited = try store.readBack()
        edited.phoneNumbers[0].value = "+1 555 0199"
        try store.manager.save(contact: edited)

        // Before the view's query runs again. Reading a deleted row traps, which ends the test process.
        _ = (profile.phoneNumbers ?? []).map { [$0.label, $0.value] }
        _ = (profile.emailAddresses ?? []).map { [$0.label, $0.value] }

        // As `@Query` does after a save.
        _ = try store.container.mainContext.fetch(FetchDescriptor<Contact.Profile>())
        #expect((profile.phoneNumbers ?? []).compactMap { opened($0.value) } == ["+1 555 0199"])
        #expect((profile.emailAddresses ?? []).compactMap { opened($0.value) } == [original[2]])
    }
}

// MARK: - Deleting

/// The columns on a contact's own row that say who it was, the empty ones left out.
private func text(_ row: Contact.Profile) -> [String] {
    let birthday: String = row.birthday ?? ""
    let all: [String] = [
        row.givenName, row.familyName, row.middleName, row.namePrefix, row.nameSuffix, row.nickname,
        row.organizationName, row.departmentName, row.jobTitle,
        row.phoneticGivenName, row.phoneticMiddleName, row.phoneticFamilyName, row.note, birthday
    ]

    return all.filter { !$0.isEmpty }
}

private func blobs(_ row: Contact.Profile) -> [Data] {
    let all: [Data?] = [row.imageData, row.thumbnailImageData, row.signedAttributes, row.maxBundleVersion]

    return all.compactMap { $0 }
}

private func childCount(_ row: Contact.Profile) -> Int {
    var count: Int = row.phoneNumbers?.count ?? 0
    count += row.emailAddresses?.count ?? 0
    count += row.postalAddresses?.count ?? 0
    count += row.urlAddresses?.count ?? 0
    count += row.contactPublicKeys?.count ?? 0

    return count
}

extension Store {
    /// A contact with something in every column that names them, a key among it.
    func addFullContact() throws -> Contact.Profile {
        var contact = draft()
        contact.familyName = "Zyxwell"
        contact.middleName = "Byron"
        contact.namePrefix = "Ms"
        contact.nameSuffix = "III"
        contact.nickname = "Countess"
        contact.organizationName = "Analytical Engines"
        contact.departmentName = "Notes"
        contact.jobTitle = "Analyst"
        contact.birthday = "1815-12-10"
        contact.note = "met by the river"
        contact.imageData = Data(repeating: 0xA1, count: 4_000)
        contact.thumbnailImageData = Data(repeating: 0xB2, count: 400)
        let before = Set(try self.manager.fetchAllContacts().map(\.identifier))
        try self.manager.save(contact: contact)

        let row = try #require(try self.manager.fetchAllContacts().first { !before.contains($0.identifier) })
        row.phoneticGivenName = try sealed("AY-da")
        row.phoneticMiddleName = try sealed("BY-ron")
        row.phoneticFamilyName = try sealed("ZY-kswel")
        row.signedAttributes = Data(base64Encoded: try sealed("signed"))
        row.maxBundleVersion = Data(base64Encoded: try sealed("4"))
        row.contactPublicKeys = [Contact.Profile.Key(
            material: Data(base64Encoded: try sealed("peer public key")), owner: Data(repeating: 7, count: 32),
            date: Data(base64Encoded: try sealed("2026-01-01"))!,
            quantumKeyMaterialEncrypted: Data(base64Encoded: try sealed("quantum material"))
        )]
        try self.manager.modelContext.save()

        return row
    }

    /// Every contact row, read by a context that has nothing cached.
    func profiles(deleted: Bool) throws -> [Contact.Profile] {
        try ModelContext(self.container).fetch(FetchDescriptor<Contact.Profile>()).filter { ($0.deletionToken != nil) == deleted }
    }

    /// The sealed values that name the contact, as they sit in the files.
    func sealedValues(of row: Contact.Profile) -> [Data] {
        var strings: [String] = text(row)
        strings.append(row.identifier)
        strings += (row.phoneNumbers ?? []).map(\.value)
        strings += (row.emailAddresses ?? []).map(\.value)
        strings += (row.postalAddresses ?? []).map(\.street)
        strings += (row.urlAddresses ?? []).map(\.value)

        var values: [Data] = strings.map { Data($0.utf8) }
        values += blobs(row)
        for key in row.contactPublicKeys ?? [] {
            if let material = key.material { values.append(material) }
            if let quantum = key.quantumKeyMaterialEncrypted { values.append(quantum) }
        }

        // A part of each: a value longer than a page is split over several.
        return values.map { Data($0.prefix(32)) }
    }

    func filesHold(_ bytes: Data) throws -> Bool {
        try FileManager.default.contentsOfDirectory(at: self.directory, includingPropertiesForKeys: nil)
            .contains { try Data(contentsOf: $0).range(of: bytes) != nil }
    }

    /// What builds before the fix did: mark the row and leave everything on it.
    func markDeleted(_ row: Contact.Profile) throws {
        row.deletionToken = try Data([1]).encrypt()
        try self.manager.modelContext.save()
    }
}

@Suite("Bug 255 — a deleted contact keeps nothing that names them", .serialized)
@MainActor
struct DeletedContactDetailsTests {

    @Test("Deleting a contact keeps the row and empties it", .ambientTestKeyManager)
    func deletionEmptiesTheRow() throws {
        let store = try Store()
        let contact = try store.addFullContact()
        let identifier = contact.identifier
        #expect(text(contact).count + blobs(contact).count == 18, "every column that names them is filled")
        #expect(childCount(contact) == 5)

        try store.manager.deleteContact(identifier: identifier)

        let row = try #require(try store.profiles(deleted: true).first)
        #expect(text(row) == [])
        #expect(blobs(row) == [])
        #expect(childCount(row) == 0)
        #expect(row.identifier != identifier)
        #expect(opened(row.identifier).flatMap(UUID.init(uuidString:)) != nil, "as a new contact's does")
        #expect(try store.rows().allSatisfy { $0.owner == nil && $0.columns.allSatisfy(\.isEmpty) })

        let keys = try ModelContext(store.container).fetch(FetchDescriptor<Contact.Profile.Key>())
        #expect(keys.allSatisfy { $0.profile == nil && $0.material == nil && $0.owner.isEmpty && $0.quantumKeyMaterialEncrypted == nil })

        try DatabaseMigration.migrateUnlinkedContactRows(modelContext: ModelContext(store.container))
        #expect(try store.rows() == [])
        #expect(try ModelContext(store.container).fetchCount(FetchDescriptor<Contact.Profile.Key>()) == 0)
    }

    @Test("A deleted import no longer says which address-book entry it was", .ambientTestKeyManager)
    func deletionDropsTheAddressBookIdentifier() throws {
        let store = try Store()
        let entry = CNMutableContact()
        entry.givenName = "Ada"
        try store.manager.createContacts(from: [entry])
        let identifier = try #require(try store.manager.fetchAllContacts().first).identifier
        #expect(opened(identifier) == entry.identifier)

        try store.manager.deleteContact(identifier: identifier)

        let row = try #require(try store.profiles(deleted: true).first)
        #expect(opened(row.identifier) != entry.identifier)
        #expect(try !store.filesHold(identifier))
    }

    @Test("After a delete no file of the store holds what named the contact", .ambientTestKeyManager)
    func deletedValuesLeaveTheFiles() throws {
        let store = try Store()
        let contact = try store.addFullContact()
        let values = store.sealedValues(of: contact)
        #expect(try values.allSatisfy { try store.filesHold($0) }, "the search must be able to see what was stored")

        try store.manager.deleteContact(identifier: contact.identifier)

        for value in values {
            #expect(try !store.filesHold(value))
        }
    }

    @Test("Launch empties the rows earlier builds deleted, and no other", .ambientTestKeyManager)
    func launchEmptiesRowsAlreadyDeleted() throws {
        let store = try Store()
        let locations = KeyReseal.Locations(applicationSupport: store.directory, store: store.url)
        // Once first, so the key reseal is done and rewrites nothing on the launch under test.
        LaunchSequence.run(context: ModelContext(store.container), locations: locations)
        let gone = try store.addFullContact()
        let values = store.sealedValues(of: gone)
        try store.markDeleted(gone)
        let kept = try store.addFullContact()
        let before = (kept.identifier, text(kept), blobs(kept), childCount(kept))

        LaunchSequence.run(context: ModelContext(store.container), locations: locations)

        let row = try #require(try store.profiles(deleted: true).first)
        #expect(text(row) == [])
        #expect(blobs(row) == [])
        #expect(childCount(row) == 0)
        for value in values {
            #expect(try !store.filesHold(value))
        }
        let live = try #require(try store.profiles(deleted: false).first)
        #expect(live.identifier == before.0)
        #expect(text(live) == before.1)
        #expect(blobs(live) == before.2)
        #expect(childCount(live) == before.3)
        #expect(try ModelContext(store.container).fetchCount(FetchDescriptor<Contact.Profile.Key>()) == 1)

        // Nothing left to empty, so the row isn't written again.
        try DatabaseMigration.migrateEmptyDeletedContacts(modelContext: ModelContext(store.container))
        #expect(try #require(try store.profiles(deleted: true).first).identifier == row.identifier)
    }

    /// The screen that deletes a contact is showing it.
    @Test("A view reading the contact through the main context survives a delete", .ambientTestKeyManager)
    func mainContextReaderSurvivesADelete() throws {
        let store = try Store()
        let contact = try store.addFullContact()
        let profile = try #require(try store.container.mainContext.fetch(FetchDescriptor<Contact.Profile>()).first)
        #expect(childCount(profile) == 5)

        try store.manager.deleteContact(identifier: contact.identifier)

        // Reading a deleted row traps, which ends the test process.
        _ = (profile.phoneNumbers ?? []).map { [$0.label, $0.value] }
        _ = (profile.contactPublicKeys ?? []).map { [$0.material, $0.owner] }

        _ = try store.container.mainContext.fetch(FetchDescriptor<Contact.Profile>())
        #expect(childCount(profile) == 0)
    }
}
