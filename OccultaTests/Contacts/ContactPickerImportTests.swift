//
//  ContactPickerImportTests.swift
//  OccultaTests
//
//  "Browse contacts" imports through `CNContactPickerViewController`, not `ContactAccessButton`. The button
//  stopped offering a contact once the system had granted it, which kept the same one from being imported
//  twice. The picker lists everything, so `ContactManager.importPicked` has to do that itself, and only against
//  the contacts the current depth can see: a pick that vanished because of a contact hidden at this depth
//  would tell a coercer that contact exists.
//
//  These run under `.ambientTestKeyManager`: the local DB key is the only key involved, and nothing here touches
//  the Enclave.
//

import Testing
import Foundation
import SwiftData
import Contacts
import ContactsUI
@testable import Occulta

// MARK: - Helpers

@MainActor
private func makeContactManager() throws -> ContactManager {
    let schema = Schema([
        Group.self,
        Contact.Profile.self,
        Contact.Profile.PhoneNumber.self,
        Contact.Profile.EmailAddress.self,
        Contact.Profile.PostalAddress.self,
        Contact.Profile.URLAddress.self,
        Contact.Profile.Key.self,
    ])
    let container = try ModelContainer(for: schema, configurations: ModelConfiguration(isStoredInMemoryOnly: true))
    let security  = Manager.Security(modelContainer: container, keyManager: TestKeyManager())
    return ContactManager(modelContainer: container, security: security)
}

/// A contact as the picker hands it over. An unsaved `CNMutableContact` gets its own identifier, as a picked one has.
private func picked(_ givenName: String, familyName: String = "") -> CNContact {
    let contact = CNMutableContact()
    contact.givenName = givenName
    contact.familyName = familyName
    return contact
}

@MainActor
private func storedIdentifiers(_ manager: ContactManager) throws -> [String] {
    // `createContacts` seals with the ambient key manager, so read back with the same one.
    let crypto = Manager.Crypto()
    return try manager.fetchAllContacts().compactMap {
        guard let plain = try crypto.decrypt(data: Data(base64Encoded: $0.identifier)) else { return nil }
        return String(data: plain, encoding: .utf8)
    }
}

// MARK: - Import

@MainActor
@Suite("ContactManager.importPicked")
struct ContactPickerImportTests {

    @Test("A picked contact is imported under its own identifier", .ambientTestKeyManager)
    func pickedContactIsImported() throws {
        let manager = try makeContactManager()
        let ada = picked("Ada", familyName: "Lovelace")

        try manager.importPicked([ada])

        #expect(try storedIdentifiers(manager) == [ada.identifier])
    }

    @Test("Several picked contacts are all imported", .ambientTestKeyManager)
    func severalPickedContactsAreImported() throws {
        let manager = try makeContactManager()
        let contacts = [picked("Ada"), picked("Grace"), picked("Alan")]

        try manager.importPicked(contacts)

        #expect(Set(try storedIdentifiers(manager)) == Set(contacts.map(\.identifier)))
    }

    @Test("An empty pick creates nothing", .ambientTestKeyManager)
    func emptyPickCreatesNothing() throws {
        let manager = try makeContactManager()

        try manager.importPicked([])

        #expect(try manager.fetchAllContacts().isEmpty)
    }

    // MARK: Duplicates

    @Test("Picking a contact already imported does not add a second row", .ambientTestKeyManager)
    func pickingAHeldContactAgainAddsNothing() throws {
        let manager = try makeContactManager()
        let ada = picked("Ada")
        try manager.importPicked([ada])

        try manager.importPicked([ada])

        #expect(try manager.fetchAllContacts().count == 1)
    }

    // Skipping is not enough if it only skips the new row. What the app holds for a contact (its keys, its
    // exchange state, the fields it sealed) is not in the system Contacts app and cannot be rebuilt from it, so a
    // re-pick must leave the row alone, even when the system entry has since changed. Every sealed column is
    // written with a fresh nonce, so byte-identical columns mean the row was not rewritten.
    @Test("Re-picking a held contact leaves its row, keys and state exactly as they were", .ambientTestKeyManager)
    func repickingAHeldContactDoesNotOverwriteIt() throws {
        let manager = try makeContactManager()
        let original = picked("Ada", familyName: "Lovelace")
        try manager.importPicked([original])

        let row = try #require(try manager.fetchAllContacts().first)
        // What an exchange writes and an overwrite would lose.
        row.contactPublicKeys = [Contact.Profile.Key(material: Data([1, 2, 3]), owner: Data([4, 5]), date: Data([6]))]
        try manager.modelContext.save()

        func snapshot(_ row: Contact.Profile) -> [Data?] {
            [
                Data(row.identifier.utf8), Data(row.givenName.utf8), Data(row.familyName.utf8),
                row.prekeyRecordEncrypted, row.challengeStateEncrypted,
                row.visibleThroughDepth, row.originDepth,
                row.contactPublicKeys?.first?.material, row.contactPublicKeys?.first?.owner,
            ]
        }
        let before = snapshot(row)
        let rowID = row.persistentModelID

        // The same contact, renamed in the system Contacts app since the first import, picked with a new one.
        let renamed = try #require(original.mutableCopy() as? CNMutableContact)
        renamed.givenName = "Augusta"
        #expect(renamed.identifier == original.identifier, "the premise: same contact, edited")
        try manager.importPicked([renamed, picked("Grace")])

        let after = try #require(try manager.fetchAllContacts().first { $0.persistentModelID == rowID })
        #expect(snapshot(after) == before, "the held contact's stored row must not be rewritten")
        #expect(after.contactPublicKeys?.count == 1, "its keys must survive")
        #expect(try manager.fetchAllContacts().count == 2, "only Grace is new")
    }

    @Test("Of a mixed pick, only the contacts not already held are added", .ambientTestKeyManager)
    func mixedPickAddsOnlyTheNewOnes() throws {
        let manager = try makeContactManager()
        let ada = picked("Ada")
        let grace = picked("Grace")
        try manager.importPicked([ada])

        try manager.importPicked([ada, grace])

        #expect(Set(try storedIdentifiers(manager)) == [ada.identifier, grace.identifier])
        #expect(try manager.fetchAllContacts().count == 2)
    }

    @Test("A contact imported at the real depth is held at a duress depth too", .ambientTestKeyManager)
    func realDepthContactIsHeldAtADuressDepth() throws {
        let manager = try makeContactManager()
        let ada = picked("Ada")
        try manager.importPicked([ada], currentDepth: 0)

        // A real-depth contact shows at every depth, so a second row for it would be a visible duplicate.
        try manager.importPicked([ada], currentDepth: 1)

        #expect(try manager.fetchAllContacts().count == 1)
    }

    // MARK: Depth

    // A contact born at depth 2 is hidden from depth 0. If that hid the pick, the pick would disappear
    // for a reason only someone who knows the hidden contact exists can explain.
    @Test("A contact hidden at this depth does not make the pick vanish", .ambientTestKeyManager)
    func hiddenContactDoesNotSwallowThePick() throws {
        let manager = try makeContactManager()
        let ada = picked("Ada")
        try manager.importPicked([ada], currentDepth: 2)

        try manager.importPicked([ada], currentDepth: 0)

        #expect(try manager.fetchAllContacts().count == 2, "the pick must import, whatever is hidden from this depth")
    }

    @Test("At the depth that holds it, a duress-depth contact is a duplicate", .ambientTestKeyManager)
    func duressContactIsHeldAtItsOwnDepth() throws {
        let manager = try makeContactManager()
        let ada = picked("Ada")
        try manager.importPicked([ada], currentDepth: 2)

        try manager.importPicked([ada], currentDepth: 2)

        #expect(try manager.fetchAllContacts().count == 1)
    }
}

// MARK: - Picker

@MainActor
@Suite("ContactPicker coordinator")
struct ContactPickerCoordinatorTests {

    @Test("Selecting contacts hands them over whole, not as identifiers")
    func selectionReturnsTheContacts() {
        var received: [CNContact]?
        let picker = ContactPicker { received = $0 }
        let ada = picked("Ada")

        picker.makeCoordinator().contactPicker(CNContactPickerViewController(), didSelect: [ada])

        #expect(received?.map(\.identifier) == [ada.identifier])
        #expect(received?.first?.givenName == "Ada")
    }

    @Test("Cancelling hands over an empty pick, so the sheet can close")
    func cancelReturnsNothing() {
        var received: [CNContact]?
        let picker = ContactPicker { received = $0 }

        picker.makeCoordinator().contactPickerDidCancel(CNContactPickerViewController())

        #expect(received?.isEmpty == true)
    }
}
