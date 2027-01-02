//
//  PostalAddressStorageTests.swift
//  OccultaTests
//
//  Bug 253 — `PostalAddress.init` assigned only `label`, so no address was ever stored, and `createContacts` built
//  the imported URLs without handing them to the new contact.
//
//  These run under `.ambientTestKeyManager`: the local DB key is the only key involved.
//

import Testing
import Foundation
import SwiftData
import Contacts
@testable import Occulta

// MARK: - Helpers

private let schema = Schema([
    Group.self,
    Contact.Profile.self,
    Contact.Profile.PhoneNumber.self,
    Contact.Profile.EmailAddress.self,
    Contact.Profile.PostalAddress.self,
    Contact.Profile.URLAddress.self,
    Contact.Profile.Key.self,
])

@MainActor
private func makeContactManager(storedAt url: URL? = nil) throws -> ContactManager {
    let configuration = url.map { ModelConfiguration(schema: schema, url: $0) }
        ?? ModelConfiguration(schema: schema, isStoredInMemoryOnly: true)
    let container = try ModelContainer(for: schema, configurations: configuration)
    let security  = Manager.Security(modelContainer: container, keyManager: TestKeyManager())

    return ContactManager(modelContainer: container, security: security)
}

/// An address-book entry with every part of an address filled in. The values are unlike anything else in a store, so a
/// byte search for them means something.
private func addressBookContact(country: String = "United Kingdom", isoCountryCode: String = "GB") -> CNMutableContact {
    let address = CNMutablePostalAddress()
    address.street = "4471 Zyxwell Lane"
    address.subLocality = "Vantablack Quarter"
    address.city = "Quillfeather"
    address.subAdministrativeArea = "Mossgrove District"
    address.state = "Harrowshire"
    address.postalCode = "QF7 9ZX"
    address.country = country
    address.isoCountryCode = isoCountryCode

    let contact = CNMutableContact()
    contact.givenName = "Ada"
    contact.postalAddresses = [CNLabeledValue(label: CNLabelHome, value: address)]

    return contact
}

private func draft(identifier: String = UUID().uuidString) -> Contact.Draft {
    Contact.Draft(
        identifier: identifier,
        givenName: "Ada",
        postalAddresses: [
            Contact.Draft.PostalAddress(
                label: "billing", street: "4471 Zyxwell Lane", city: "Quillfeather", state: "Harrowshire",
                postalCode: "QF7 9ZX", country: .init(code: "GB")
            )
        ]
    )
}

@MainActor
private func readBack(_ manager: ContactManager) throws -> Contact.Draft {
    let stored = try #require(try manager.fetchAllContacts().first)

    return try manager.convertToMutableCopy(using: stored.identifier)
}

private func opened(_ column: String) -> String? {
    guard let data = Data(base64Encoded: column), let plain = try? Manager.Crypto().decrypt(data: data) else { return nil }

    return String(data: plain, encoding: .utf8)
}

private func columns(_ address: Contact.Profile.PostalAddress) -> [String] {
    [address.label, address.street, address.city, address.state, address.postalCode, address.country, address.isoCountryCode]
}

// MARK: - Tests

@Suite("Bug 253 — postal addresses are stored, sealed", .serialized)
@MainActor
struct PostalAddressStorageTests {

    // MARK: Hand entry

    @Test("A saved address reads back with every field", .ambientTestKeyManager)
    func savedAddressReadsBack() throws {
        let manager = try makeContactManager()

        try manager.save(contact: draft())

        let address = try #require(try readBack(manager).postalAddresses.first)
        #expect(address.label == "billing")
        #expect(address.type == .billing)
        #expect(address.street == "4471 Zyxwell Lane")
        #expect(address.city == "Quillfeather")
        #expect(address.state == "Harrowshire")
        #expect(address.postalCode == "QF7 9ZX")
        #expect(address.country.code == "GB")
        #expect(address.country.name == Contact.Draft.PostalAddress.Country(code: "GB").name)
    }

    @Test("A saved address is stored sealed, field by field", .ambientTestKeyManager)
    func savedAddressIsSealed() throws {
        let manager = try makeContactManager()

        try manager.save(contact: draft())

        let context = ModelContext(manager.modelContext.container)
        let stored = try #require(try context.fetch(FetchDescriptor<Contact.Profile.PostalAddress>()).first)
        let name = Contact.Draft.PostalAddress.Country(code: "GB").name
        #expect(columns(stored).map(opened) == [
            "billing", "4471 Zyxwell Lane", "Quillfeather", "Harrowshire", "QF7 9ZX", name, "GB",
        ])
    }

    // MARK: Address-book import

    @Test("An imported address reads back with every field", .ambientTestKeyManager)
    func importedAddressReadsBack() throws {
        let manager = try makeContactManager()

        try manager.importPicked([addressBookContact()])

        let address = try #require(try readBack(manager).postalAddresses.first)
        #expect(address.label == CNLabelHome)
        #expect(address.street == "4471 Zyxwell Lane, Vantablack Quarter, Mossgrove District")
        #expect(address.city == "Quillfeather")
        #expect(address.state == "Harrowshire")
        #expect(address.postalCode == "QF7 9ZX")
        #expect(address.country.code == "GB")
    }

    @Test("An imported address is stored sealed, field by field", .ambientTestKeyManager)
    func importedAddressIsSealed() throws {
        let manager = try makeContactManager()
        let contact = addressBookContact()
        let source = try #require(contact.postalAddresses.first?.value)

        try manager.importPicked([contact])

        let context = ModelContext(manager.modelContext.container)
        let stored = try #require(try context.fetch(FetchDescriptor<Contact.Profile.PostalAddress>()).first)
        #expect(columns(stored).map(opened) == [
            CNLabelHome, "4471 Zyxwell Lane, Vantablack Quarter, Mossgrove District", "Quillfeather", "Harrowshire",
            "QF7 9ZX", "United Kingdom", source.isoCountryCode,
        ])
    }

    @Test("No file of the store holds any part of an address in the clear", .ambientTestKeyManager)
    func storeFilesHoldNoPlaintext() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let manager = try makeContactManager(storedAt: folder.appendingPathComponent("contacts.store"))

        try manager.importPicked([addressBookContact()])
        try manager.save(contact: draft())

        let stored = try #require(try manager.modelContext.fetch(FetchDescriptor<Contact.Profile.PostalAddress>()).first)
        let files = try #require(FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil))
        let bytes = files.compactMap { try? Data(contentsOf: try #require($0 as? URL)) }.reduce(Data(), +)
        #expect(bytes.range(of: Data(stored.street.utf8)) != nil, "the search must be able to see what was stored")

        for plaintext in ["Zyxwell", "Vantablack", "Quillfeather", "Mossgrove", "Harrowshire", "QF7 9ZX", "United Kingdom"] {
            #expect(bytes.range(of: Data(plaintext.utf8)) == nil, "\(plaintext) is in the store in the clear")
        }
    }

    // MARK: Editing and older rows

    @Test("Saving an edit keeps the address, and a changed field is stored", .ambientTestKeyManager)
    func editKeepsTheAddress() throws {
        let manager = try makeContactManager()
        try manager.importPicked([addressBookContact()])

        var edited = try readBack(manager)
        edited.givenName = "Augusta"
        try manager.save(contact: edited)

        var again = try readBack(manager)
        #expect(again.postalAddresses.first?.street == "4471 Zyxwell Lane, Vantablack Quarter, Mossgrove District")
        #expect(again.postalAddresses.first?.country.code == "GB")

        again.postalAddresses[0].city = "Elsewhere"
        try manager.save(contact: again)

        let last = try readBack(manager)
        #expect(last.postalAddresses.count == 1)
        #expect(last.postalAddresses.first?.city == "Elsewhere")
        #expect(last.postalAddresses.first?.postalCode == "QF7 9ZX")
    }

    @Test("A country with a name and no ISO code keeps its name through an edit", .ambientTestKeyManager)
    func countryWithoutCodeSurvivesAnEdit() throws {
        let manager = try makeContactManager()
        try manager.importPicked([addressBookContact(country: "Freedonia", isoCountryCode: "")])

        #expect(try readBack(manager).postalAddresses.first?.country.name == "Freedonia")

        try manager.save(contact: try readBack(manager))

        #expect(try readBack(manager).postalAddresses.first?.country.name == "Freedonia")
    }

    @Test("A row saved by an older build, holding only its label, reads as empty", .ambientTestKeyManager)
    func olderRowReadsAsEmpty() throws {
        let manager = try makeContactManager()
        try manager.save(contact: draft())
        let row = try #require(try manager.modelContext.fetch(FetchDescriptor<Contact.Profile.PostalAddress>()).first)
        // What the old initializer left: the sealed label, and every other column at its default.
        row.street = ""
        row.city = ""
        row.state = ""
        row.postalCode = ""
        row.country = ""
        row.isoCountryCode = ""
        try manager.modelContext.save()

        let read = try readBack(manager)
        try manager.save(contact: read)

        for address in [try #require(read.postalAddresses.first), try #require(try readBack(manager).postalAddresses.first)] {
            #expect(address.label == "billing")
            #expect([address.street, address.city, address.state, address.postalCode] == ["", "", "", ""])
            #expect([address.country.code, address.country.name] == ["", ""])
        }
    }

    // MARK: The other dropped value

    @Test("An imported web address is stored, sealed, and reads back", .ambientTestKeyManager)
    func importedURLReadsBack() throws {
        let manager = try makeContactManager()
        let contact = addressBookContact()
        contact.urlAddresses = [CNLabeledValue(label: CNLabelURLAddressHomePage, value: "https://zyxwell.example" as NSString)]

        try manager.importPicked([contact])

        let url = try #require(try readBack(manager).urlAddresses.first)
        #expect(url.label == CNLabelURLAddressHomePage)
        #expect(url.value == "https://zyxwell.example")

        let stored = try #require(try manager.modelContext.fetch(FetchDescriptor<Contact.Profile.URLAddress>()).first)
        #expect(opened(stored.value) == "https://zyxwell.example")
    }
}
