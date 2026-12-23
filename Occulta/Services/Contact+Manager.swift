//
//  ContactManager.swift
//  Occulta
//
//  Created by Yura on 11/5/25.
//


import SwiftData
import Contacts
import SwiftUI
import Combine
import CoreData
import Foundation
import CryptoKit
import OccultaFormats
import OccultaCore

@Observable
class ContactManager {
    private let modelExecutor: any ModelExecutor
    private let modelContainer: ModelContainer
    // Internal (not private) so Manager.Security can flush the context during key rotation.
    // Swift `private` is file-scoped; extensions in other files cannot see it.
    var modelContext: ModelContext { self.modelExecutor.modelContext }
    
    private let cryptoManager: CryptoProtocol = Manager.Crypto()

    #if DEBUG
    /// A test sets this to make the next `update(key:for:pairing:)` or `reset(identity:)` fail at its `save()`, after the card state, the tier, the
    /// challenge, the retired rows and the new row have all changed: no other failure comes that late. Reset by that use.
    @ObservationIgnored var failNextKeySave = false

    struct InjectedKeySaveFault: Error, Equatable {}

    /// A test sets this to make the save at the end of a send (`sendBundle`, `encryptGroupBundle`) fail once the bundle is
    /// already delivered. Reset by that use.
    @ObservationIgnored var failNextSendSave = false
    #endif

    /// Prepare the Contacts system to return the names of matching people
    let keys = [
        CNContactFormatter.descriptorForRequiredKeys(for: .fullName),
        CNContactIdentifierKey as any CNKeyDescriptor,
        CNContactGivenNameKey as any CNKeyDescriptor,
        CNContactFamilyNameKey as any CNKeyDescriptor,
        CNContactMiddleNameKey as any CNKeyDescriptor,
        CNContactImageDataKey as any CNKeyDescriptor,
        CNContactImageDataAvailableKey as any CNKeyDescriptor,
        CNContactThumbnailImageDataKey as any CNKeyDescriptor,
        CNContactEmailAddressesKey as CNKeyDescriptor,
        CNContactPhoneNumbersKey as CNKeyDescriptor,
        CNContactPostalAddressesKey as CNKeyDescriptor,
        CNContactUrlAddressesKey as CNKeyDescriptor,
        CNContactNamePrefixKey as CNKeyDescriptor,
        CNContactNameSuffixKey as CNKeyDescriptor,
        CNContactOrganizationNameKey as CNKeyDescriptor,
        CNContactDepartmentNameKey as CNKeyDescriptor,
        CNContactJobTitleKey as CNKeyDescriptor,
        CNContactNicknameKey as CNKeyDescriptor,
        CNContactBirthdayKey as CNKeyDescriptor,
    ]
    
    var contactKeyUpdated: PassthroughSubject<String, Never> = .init()
    /// Emitted (with the contact's identifier) when `update(key:for:)` stores a
    /// key whose P-256 fingerprint differs from the previously active key.
    /// Subscribers (e.g. ShardCustodyManager) use this to schedule auto-returns.
    var contactKeyRotated: PassthroughSubject<String, Never> = .init()
    /// A contact was deleted. `RootView` reconciles the current depth's backup-key pieces, so a
    /// deleted trustee's piece shows as lost at once (`bugs.md` Bug 144).
    var contactDeleted: PassthroughSubject<String, Never> = .init()

    @ObservationIgnored
    let security: Manager.Security

    /// The Enclave keys and the ML-KEM provider introduction cards use (`ContactManager+Cards.swift`). Injected so
    /// tests can run with software keys; `cardPostQuantum` is nil below iOS 26, where cards are unsupported.
    @ObservationIgnored
    let cardKeys: any CardKeyProviding
    @ObservationIgnored
    let cardPostQuantum: (any PostQuantumProvider)?
    /// Opens the Enclave blobs of a pair-key pairing's keys (`bugs.md` Bug 196, stage 2). Injected so tests can run with
    /// software keys.
    @ObservationIgnored
    let pairKeys: any CardKeyProviding

    init(
        modelContainer: ModelContainer,
        security: Manager.Security,
        cardKeys: any CardKeyProviding = EnclaveCardKeys(),
        cardPostQuantum: (any PostQuantumProvider)? = PostQuantumProviderFactory.create(),
        pairKeys: any CardKeyProviding = EnclaveCardKeys()
    ) {
        self.modelExecutor = DefaultSerialModelExecutor(modelContext: ModelContext(modelContainer))
        self.modelContainer = modelContainer
        self.security = security
        self.cardKeys = cardKeys
        self.cardPostQuantum = cardPostQuantum
        self.pairKeys = pairKeys
    }
    
    var dateFormatter: DateFormatter {
        let formatter = DateFormatter()
        
        formatter.dateStyle = .short
        
        return formatter
    }
    
    // MARK: - Create
    
    /// Creates a contact from a `CNContact` object when a user imports a contact.
    ///
    /// All properties are encrypted before being stored in the local database.
    /// - Parameter cnContact: Apple's contact object.
    /// - Parameter currentDepth: Secure Mode depth at creation time. 0 = true layer (default).
    func createContacts(from cnContacts: [CNContact], currentDepth: Int = 0) throws {
        for contact in cnContacts {
            let encryptedIdentifier = try self.cryptoManager.encrypt(data: contact.identifier.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedGivenName = try self.cryptoManager.encrypt(data: contact.givenName.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedFamilyName = try self.cryptoManager.encrypt(data: contact.familyName.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedMiddleName = try self.cryptoManager.encrypt(data: contact.middleName.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedNamePrefix = try self.cryptoManager.encrypt(data: contact.namePrefix.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedNameSuffix = try self.cryptoManager.encrypt(data: contact.nameSuffix.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedNickname = try self.cryptoManager.encrypt(data: contact.nickname.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedOrganizationName = try self.cryptoManager.encrypt(data: contact.organizationName.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedDepartmentName = try self.cryptoManager.encrypt(data: contact.departmentName.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedJobTitle = try self.cryptoManager.encrypt(data: contact.jobTitle.data(using: .utf8))?.base64EncodedString() ?? ""
            
            let encryptedImageData = try self.cryptoManager.encrypt(data: contact.imageData)
            let encryptedThumbnailImageData = try self.cryptoManager.encrypt(data: contact.thumbnailImageData)
            
            var encryptedEmailAddresses: [CNLabeledValue<NSString>] = []
            
            contact.emailAddresses.forEach { email in
                do {
                    let label = try self.cryptoManager.encrypt(data: email.label?.data(using: .utf8))?.base64EncodedString() ?? ""
                    let value = try self.cryptoManager.encrypt(data: String(email.value).data(using: .utf8))?.base64EncodedString() ?? ""
                    
                    encryptedEmailAddresses.append(CNLabeledValue(label: label, value: value as NSString))
                } catch {
                    
                }
            }
            
            var encryptedPhoneNumbers: [CNLabeledValue<CNPhoneNumber>] = []
            
            contact.phoneNumbers.forEach { phoneNumber in
                do {
                    let label = try self.cryptoManager.encrypt(data: phoneNumber.label?.data(using: .utf8))?.base64EncodedString() ?? ""
                    let value = try self.cryptoManager.encrypt(data: phoneNumber.value.stringValue.data(using: .utf8))?.base64EncodedString() ?? ""
                    
                    encryptedPhoneNumbers.append(CNLabeledValue(label: label, value: CNPhoneNumber(stringValue: value)))
                } catch {
                    
                }
            }
            
            var encryptedPostalAddresses: [Contact.Profile.PostalAddress] = []
            
            contact.postalAddresses.forEach { postalAddress in
                do {
                    // Joined before sealing: the model has one street column, and `PostalAddress(from:)` can't join ciphertexts.
                    let street = [postalAddress.value.street, postalAddress.value.subLocality, postalAddress.value.subAdministrativeArea]
                        .filter { !$0.isEmpty }.joined(separator: ", ")
                    let encryptedStreet = try self.cryptoManager.encrypt(data: street.data(using: .utf8))?.base64EncodedString() ?? ""
                    let encryptedCity = try self.cryptoManager.encrypt(data: postalAddress.value.city.data(using: .utf8))?.base64EncodedString() ?? ""
                    let encryptedState = try self.cryptoManager.encrypt(data: postalAddress.value.state.data(using: .utf8))?.base64EncodedString() ?? ""
                    let encryptedPostalCode = try self.cryptoManager.encrypt(data: postalAddress.value.postalCode.data(using: .utf8))?.base64EncodedString() ?? ""
                    let encryptedCountry = try self.cryptoManager.encrypt(data: postalAddress.value.country.data(using: .utf8))?.base64EncodedString() ?? ""
                    let encryptedIsoCountryCode = try self.cryptoManager.encrypt(data: postalAddress.value.isoCountryCode.data(using: .utf8))?.base64EncodedString() ?? ""
                    
                    let mutable = CNMutablePostalAddress()
                    
                    mutable.street = encryptedStreet
                    mutable.city = encryptedCity
                    mutable.state = encryptedState
                    mutable.postalCode = encryptedPostalCode
                    mutable.country = encryptedCountry
                    mutable.isoCountryCode = encryptedIsoCountryCode
                    
                    let encryptedLabel = try self.cryptoManager.encrypt(data: postalAddress.label?.data(using: .utf8))?.base64EncodedString() ?? ""
                    
                    encryptedPostalAddresses.append(Contact.Profile.PostalAddress(from: CNLabeledValue<CNMutablePostalAddress>(label: encryptedLabel, value: mutable)))
                } catch {
                    
                }
            }
            
            var encryptedURLs: [Contact.Profile.URLAddress] = []
            
            contact.urlAddresses.forEach { urlAddress in
                do {
                    let encryptedLabel = try self.cryptoManager.encrypt(data: urlAddress.label?.data(using: .utf8))?.base64EncodedString() ?? ""
                    let url = urlAddress.value as String
                    let encryptedURL = try self.cryptoManager.encrypt(data: url.data(using: .utf8))?.base64EncodedString() ?? ""
                    
                    encryptedURLs.append(Contact.Profile.URLAddress(label: encryptedLabel, value: encryptedURL))
                } catch {
                    
                }
            }
            
            var encryptedBirthday: String = ""
            
            if let birthday = contact.birthday?.date {
                encryptedBirthday = try self.cryptoManager.encrypt(data: self.dateFormatter.string(from: birthday).data(using: .utf8))?.base64EncodedString() ?? ""
            }
            
            /// Need to request an entitlement from Apple to retrieve the `note` field.
            
            let newContact = Contact.Profile(
                identifier: encryptedIdentifier,
                givenName: encryptedGivenName,
                familyName: encryptedFamilyName,
                middleName: encryptedMiddleName,
                namePrefix: encryptedNamePrefix, nameSuffix: encryptedNameSuffix, nickname: encryptedNickname,
                organizationName: encryptedOrganizationName,
                departmentName: encryptedDepartmentName,
                jobTitle: encryptedJobTitle,
                birthday: encryptedBirthday,
                note: "",
                imageData: encryptedImageData,
                thumbnailImageData: encryptedThumbnailImageData,
                phoneNumbers: encryptedPhoneNumbers.map { Contact.Profile.PhoneNumber(from: $0) },
                emailAddresses: encryptedEmailAddresses.map { Contact.Profile.EmailAddress(from: $0) },
                postalAddresses: encryptedPostalAddresses,
                urlAddresses: encryptedURLs
            )
            
            // visibleThroughDepth is always encrypted, never nil.
            // Depth 0 imports are safe contacts → Int.max (visible everywhere).
            // Depth N > 0 contacts are stamped with N (hidden from deeper layers).
            let depthValue = currentDepth == 0 ? Int.max : currentDepth
            newContact.visibleThroughDepth = try DepthCodec.encode(depthValue).encrypt()
            // globalTrusteeDepth is always an encrypted -1: Global Trustees are retired,
            // and every row keeps the same benign stamp until the field leaves the schema.
            newContact.globalTrusteeDepth = try DepthCodec.encode(-1).encrypt()
            // originDepth is always encrypted, never nil — currentDepth directly, no
            // ternary needed: 0 already means "real depth, no confinement" (the sentinel),
            // and any N > 0 means "born at duress depth N" (see Contact.Profile.originDepth).
            newContact.originDepth = try DepthCodec.encode(currentDepth).encrypt()
            // The prekey record is never nil either: an empty one, the same size as any other, so the field
            // doesn't tell contacts who've exchanged messages from those who haven't (Bug 161).
            try self.store(PrekeyRecord.empty, for: newContact)
            // Never nil either, for the same reason: the introduction card field, empty and the same size as any other.
            try self.store(CardState.empty, for: newContact)
            // And the identity challenge state: empty, one slot per depth, the same size as any other (Bug 180).
            try self.store(ChallengeState.empty, for: newContact)
            self.modelContext.insert(newContact)
        }

        try self.modelContext.save()
    }

    /// Imports contacts picked in `ContactPicker`, skipping any this depth already holds.
    ///
    /// The picker lists every contact on the device, including ones already imported, so
    /// keeping the same one from being imported twice is our check. It looks only at contacts visible at `currentDepth`: a contact hidden at this depth
    /// must not be what makes a pick vanish, or the pick would reveal it.
    func importPicked(_ cnContacts: [CNContact], currentDepth: Int = 0) throws {
        guard let key = try Manager.Ambient.keyManager.createHybridLocalEncryptionKey() else {
            throw Errors.encryptionFailed
        }

        let held = Set(try self.fetchAllContacts()
            .filter { $0.isVisible(atDepth: currentDepth, usingKey: key) }
            .compactMap { contact -> String? in
                guard let data = Data(base64Encoded: contact.identifier),
                      let plain = try? self.cryptoManager.decrypt(data: data)
                else { return nil }
                return String(data: plain, encoding: .utf8)
            })

        try self.createContacts(from: cnContacts.filter { !held.contains($0.identifier) }, currentDepth: currentDepth)
    }

    func save(contacts: [Contact.Draft]) throws {
        for contact in contacts {
            try self.save(contact: contact)
        }
    }
    
    /// Save a new custom contact or update an existing contact.
    /// - Parameter contact: Custom contact. Thread safe.
    /// - Parameter currentDepth: Secure Mode depth at creation time. 0 = true layer (default).
    func save(contact: Contact.Draft, currentDepth: Int = 0) throws {
        try self.save(contact: contact, currentDepth: currentDepth, using: self.cryptoManager)
    }

    /// Injectable-crypto overload, for callers that need a `CryptoProtocol` other than
    /// `self.cryptoManager` — currently only tests. Identical to `save(contact:currentDepth:)`
    /// but uses `crypto` instead of `self.cryptoManager`.
    func save(contact: Contact.Draft, currentDepth: Int = 0, using crypto: any CryptoProtocol) throws {
        // Not encrypted here despite the name this held before — `save` is dual-purpose
        // (create or update). For an edit, this is already the exact value stored at
        // creation time, and the lookup below only works comparing it as-is; encrypting
        // it here (a fresh nonce every call) would never match the stored ciphertext,
        // turning every edit into a duplicate-creating "not found". Only the genuinely
        // new-contact branch below encrypts it once, before it's ever stored.
        let rawIdentifier = contact.identifier
        let encryptedGivenName = try crypto.encrypt(data: contact.givenName.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedFamilyName = try crypto.encrypt(data: contact.familyName.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedMiddleName = try crypto.encrypt(data: contact.middleName.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedNamePrefix = try crypto.encrypt(data: contact.namePrefix.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedNameSuffix = try crypto.encrypt(data: contact.nameSuffix.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedNickname = try crypto.encrypt(data: contact.nickname.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedOrganizationName = try crypto.encrypt(data: contact.organizationName.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedDepartmentName = try crypto.encrypt(data: contact.departmentName.data(using: .utf8))?.base64EncodedString() ?? ""
        let encryptedJobTitle = try crypto.encrypt(data: contact.jobTitle.data(using: .utf8))?.base64EncodedString() ?? ""

        let encryptedImageData = try crypto.encrypt(data: contact.imageData)
        let encryptedThumbnailImageData = try crypto.encrypt(data: contact.thumbnailImageData)

        var encryptedEmailAddresses: [CNLabeledValue<NSString>] = []

        contact.emailAddresses.forEach { email in
            do {
                let label = try crypto.encrypt(data: email.label.data(using: .utf8))?.base64EncodedString() ?? ""
                let value = try crypto.encrypt(data: String(email.value).data(using: .utf8))?.base64EncodedString() ?? ""

                encryptedEmailAddresses.append(CNLabeledValue(label: label, value: value as NSString))
            } catch {
                #if DEBUG
                debugPrint("Contact not saved: \(error)")
                #endif
            }
        }

        var encryptedPhoneNumbers: [CNLabeledValue<CNPhoneNumber>] = []

        contact.phoneNumbers.forEach { phoneNumber in
            do {
                let label = try crypto.encrypt(data: phoneNumber.label.data(using: .utf8))?.base64EncodedString() ?? ""
                let value = try crypto.encrypt(data: phoneNumber.value.data(using: .utf8))?.base64EncodedString() ?? ""

                encryptedPhoneNumbers.append(CNLabeledValue(label: label, value: CNPhoneNumber(stringValue: value)))
            } catch {
                #if DEBUG
                debugPrint("Contact not saved: \(error)")
                #endif
            }
        }

        var encryptedPostalAddresses: [Contact.Profile.PostalAddress] = []

        contact.postalAddresses.forEach { postalAddress in
            do {
                let encryptedStreet = try crypto.encrypt(data: postalAddress.street.data(using: .utf8))?.base64EncodedString() ?? ""
                let encryptedCity = try crypto.encrypt(data: postalAddress.city.data(using: .utf8))?.base64EncodedString() ?? ""
                let encryptedState = try crypto.encrypt(data: postalAddress.state.data(using: .utf8))?.base64EncodedString() ?? ""
                let encryptedPostalCode = try crypto.encrypt(data: postalAddress.postalCode.data(using: .utf8))?.base64EncodedString() ?? ""
                let encryptedCountry = try crypto.encrypt(data: postalAddress.country.name.data(using: .utf8))?.base64EncodedString() ?? ""
                let encryptedIsoCountryCode = try crypto.encrypt(data: postalAddress.country.code.data(using: .utf8))?.base64EncodedString() ?? ""

                let mutable = CNMutablePostalAddress()

                mutable.street = encryptedStreet
                mutable.city = encryptedCity
                mutable.state = encryptedState
                mutable.postalCode = encryptedPostalCode
                mutable.country = encryptedCountry
                mutable.isoCountryCode = encryptedIsoCountryCode

                let encryptedLabel = try crypto.encrypt(data: postalAddress.label.data(using: .utf8))?.base64EncodedString() ?? ""

                encryptedPostalAddresses.append(Contact.Profile.PostalAddress(from: CNLabeledValue<CNMutablePostalAddress>(label: encryptedLabel, value: mutable)))
            } catch {
                #if DEBUG
                debugPrint("Contact not saved: \(error)")
                #endif
            }
        }

        var encryptedURLs: [Contact.Profile.URLAddress] = []

        contact.urlAddresses.forEach { urlAddress in
            do {
                let encryptedLabel = try crypto.encrypt(data: urlAddress.label.data(using: .utf8))?.base64EncodedString() ?? ""
                let url = urlAddress.value as String
                let encryptedURL = try crypto.encrypt(data: url.data(using: .utf8))?.base64EncodedString() ?? ""

                encryptedURLs.append(Contact.Profile.URLAddress(label: encryptedLabel, value: encryptedURL))
            } catch {
                #if DEBUG
                debugPrint("Contact not saved: \(error)")
                #endif
            }
        }

        let encryptedBirthday: String = try crypto.encrypt(data: contact.birthday?.data(using: .utf8))?.base64EncodedString() ?? ""

        let encryptedNote = try crypto.encrypt(data: contact.note.data(using: .utf8))?.base64EncodedString() ?? ""
        
        /// Storing
        
        if let existing = try self.fetchContact(by: rawIdentifier) {
            // Assigning a new array only unlinks the old rows, and each would go on holding its sealed value. Empty them
            // here and let the next launch delete them (`migrateUnlinkedContactRows`): deleting one now traps whatever
            // still reads it through another context, as the contact's screen does (`bugs.md` Bug 254).
            existing.phoneNumbers?.forEach { row in
                row.label = ""
                row.value = ""
            }
            existing.emailAddresses?.forEach { row in
                row.label = ""
                row.value = ""
            }
            existing.postalAddresses?.forEach { row in
                row.label = ""
                row.street = ""
                row.city = ""
                row.state = ""
                row.postalCode = ""
                row.country = ""
                row.isoCountryCode = ""
            }
            existing.urlAddresses?.forEach { row in
                row.label = ""
                row.value = ""
            }

            /// Replace fields with new values
            existing.givenName = encryptedGivenName
            existing.familyName = encryptedFamilyName
            existing.middleName = encryptedMiddleName
            existing.nickname = encryptedNickname
            existing.organizationName = encryptedOrganizationName
            existing.departmentName = encryptedDepartmentName
            existing.jobTitle = encryptedJobTitle
            existing.birthday = encryptedBirthday
            if let encryptedImageData          { existing.imageData          = encryptedImageData }
            if let encryptedThumbnailImageData { existing.thumbnailImageData = encryptedThumbnailImageData }
            existing.phoneNumbers = encryptedPhoneNumbers.map { Contact.Profile.PhoneNumber(from: $0) }
            existing.emailAddresses = encryptedEmailAddresses.map { Contact.Profile.EmailAddress(from: $0) }
            existing.postalAddresses = encryptedPostalAddresses
            existing.urlAddresses = encryptedURLs
            existing.namePrefix = encryptedNamePrefix
            existing.nameSuffix = encryptedNameSuffix
            existing.note = encryptedNote
            existing.encryptionScheme = EncryptionScheme.v2_hybridPQ.rawValue
            
            debugPrint("Updated existing contact")
        } else {
            // Encrypted once, here, before this identifier is ever stored — matching
            // createContacts' treatment of imported contacts' identifiers (SecurityReview
            // 2026-07-24, finding #11). Safe specifically because this is the
            // never-before-persisted branch: nothing later needs to re-derive this value
            // from the raw UUID, only read back whatever ends up stored.
            let encryptedIdentifier = try crypto.encrypt(data: rawIdentifier.data(using: .utf8))?.base64EncodedString() ?? rawIdentifier
            let newContact = Contact.Profile(
                identifier: encryptedIdentifier,
                givenName: encryptedGivenName,
                familyName: encryptedFamilyName,
                middleName: encryptedMiddleName,
                namePrefix: encryptedNamePrefix,
                nameSuffix: encryptedNameSuffix,
                nickname: encryptedNickname,
                organizationName: encryptedOrganizationName,
                departmentName: encryptedDepartmentName,
                jobTitle: encryptedJobTitle,
                birthday: encryptedBirthday,
                note: encryptedNote,
                imageData: encryptedImageData,
                thumbnailImageData: encryptedThumbnailImageData,
                phoneNumbers: encryptedPhoneNumbers.map { Contact.Profile.PhoneNumber(from: $0) },
                emailAddresses: encryptedEmailAddresses.map { Contact.Profile.EmailAddress(from: $0) },
                postalAddresses: encryptedPostalAddresses,
                urlAddresses: encryptedURLs,
                encryptionScheme: EncryptionScheme.v2_hybridPQ.rawValue
            )
            
            // visibleThroughDepth is always encrypted, never nil.
            // Depth 0 contacts are safe by default → Int.max (visible everywhere).
            // Depth N > 0 contacts are stamped with N (hidden from deeper layers).
            let depthValue = currentDepth == 0 ? Int.max : currentDepth
            newContact.visibleThroughDepth = try DepthCodec.encode(depthValue).encrypt()
            // globalTrusteeDepth is always an encrypted -1: Global Trustees are retired,
            // and every row keeps the same benign stamp until the field leaves the schema.
            newContact.globalTrusteeDepth = try DepthCodec.encode(-1).encrypt()
            // originDepth is always encrypted, never nil — currentDepth directly, no
            // ternary needed: 0 already means "real depth, no confinement" (the sentinel),
            // and any N > 0 means "born at duress depth N" (see Contact.Profile.originDepth).
            newContact.originDepth = try DepthCodec.encode(currentDepth).encrypt()
            // The prekey record is never nil either: an empty one, the same size as any other, so the field
            // doesn't tell contacts who've exchanged messages from those who haven't (Bug 161).
            try self.store(PrekeyRecord.empty, for: newContact)
            // Never nil either, for the same reason: the introduction card field, empty and the same size as any other.
            try self.store(CardState.empty, for: newContact)
            // And the identity challenge state: empty, one slot per depth, the same size as any other (Bug 180).
            try self.store(ChallengeState.empty, for: newContact)
            self.modelContext.insert(newContact)
            // A draft's keys are not installed (Bug 202): a key comes only from an in-person exchange, through
            // `update(key:for:)`, and a draft can come from a file.

            #if DEBUG
            debugPrint("Inserted new contact, id = \(encryptedIdentifier), name - \(String(describing: encryptedGivenName)) \(String(describing: encryptedFamilyName))")
            #endif
        }

        try self.modelContext.save()
        // Zeroes what the replaced values leave on freed pages. After every save, so that it says nothing about what changed.
        self.security.checkpointStore()
    }

    // MARK: - Read
    
    /// Fetches all contacts from the SwiftData context.
    func fetchAllContacts() throws -> [Contact.Profile] {
        let predicate = #Predicate<Contact.Profile> { $0.deletionToken == nil }
        let descriptor = FetchDescriptor<Contact.Profile>(predicate: predicate, sortBy: [SortDescriptor(\.familyName)])
        return try self.modelContext.fetch(descriptor)
    }

    /// Identifiers of the non-deleted contacts visible at `depth`, in the stored form an
    /// inbound bundle's sender resolves to. `VaultManager.restoreBackup` counts only banked
    /// shards whose sender is in this set (`RECOVERY_BUFFER_LAYERING.md` §9.4).
    func visibleContactIdentifiers(atDepth depth: Int) -> Set<String> {
        guard let key = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey() else { return [] }
        return Set(((try? self.fetchAllContacts()) ?? [])
            .filter { $0.isVisible(atDepth: depth, usingKey: key) }
            .map(\.identifier))
    }
    
    /// Fetches a contact by its identifier.
    func fetchContact(by identifier: String) throws -> Contact.Profile? {
        let predicate = #Predicate<Contact.Profile> { $0.identifier == identifier }
        let descriptor = FetchDescriptor<Contact.Profile>(predicate: predicate)
        let contacts = try self.modelContext.fetch(descriptor)

        return contacts.first
    }

    /// Decrypted x963-uncompressed P-256 public key (65 bytes) for the contact's
    /// most recent unexpired key record, or nil if none.
    ///
    /// Used by inbound routers (e.g. ShardCustodyManager) that need a stable
    /// per-contact identifier (`SHA-256(publicKey)`) after `decryptSealed` has
    /// already resolved the sender by `identifier`.
    func currentPublicKey(forIdentifier identifier: String) throws -> Data? {
        guard
            let contact   = try self.fetchContact(by: identifier),
            let keyRecord = contact.currentKey,
            let pubKey    = try? self.cryptoManager.decrypt(data: keyRecord.material)
        else { return nil }
        return pubKey
    }
    
    // MARK: - Delete
    
    /// Soft-deletes a contact by marking it with an encrypted sentinel.
    /// The row remains in SwiftData but is excluded from all public queries.
    /// Enforces a cap of 50 soft-deleted rows: if the cap is reached, one
    /// existing soft-deleted row is hard-deleted before the new marker is written.
    ///
    /// A deleted contact is purged from every group's membership at every depth — see
    /// `Group.purgeMember(_:)`. Unlike classification's duress-only wipe, this is safe to
    /// run regardless of depth: it only ever touches the one identifier being removed
    /// and leaves every other member untouched, so it can't destroy decoy content
    /// prepared for a different depth.
    ///
    /// `shardCustodyManager` is an optional, nil-safe parameter — following the same
    /// shape as `encryptGroupBundle`/`activateSecureMode` — so a call site without it
    /// just skips shard-custody cleanup rather than failing. When provided, purges
    /// `CustodyShard`/`PendingShardDistribute`/`PotentiallyLostShard` for this
    /// identifier (see `ShardCustodyManager.purgeCustody(for:)`). A backup-key piece this
    /// contact held is marked lost by reconcile (`ShardCustodyManager.reconcileBackupPieces`):
    /// at once at the current depth, through `contactDeleted`, and at other depths at their
    /// own next unlock. Global-trustee status needs no
    /// separate purge — it lives on the contact's own (now soft-deleted) row.
    func deleteContact(
        identifier: String,
        shardCustodyManager: ShardCustodyManager? = nil
    ) throws {
        guard let contact = try self.fetchContact(by: identifier) else {
            throw ContactManager.Errors.contactNotFound
        }

        let softDeleted = try self.fetchSoftDeletedContacts()
        if softDeleted.count >= 50, let victim = softDeleted.first {
            self.modelContext.delete(victim)
        }

        // Scrub the three depth stamps before marking the row deleted, sealed under the same
        // key the rest of the row already uses (Bug 89).
        //
        // Soft-deleted rows are the one population rotation never re-keys — `fetchAllContacts`
        // filters `deletionToken == nil` — so whatever these hold at deletion time is what a
        // forensic examiner reads for as long as the row survives, and the true values name
        // the layer the contact lived in.
        //
        // Sealed benign values rather than random bytes: until the next rotation this row's
        // other fields still decrypt, so three that did not would not read as concealment but
        // as evidence something was deliberately destroyed. `Int.max` / `-1` / `0` are what an
        // ordinary contact holds on a device that never activated Secure Mode, which is the
        // baseline this has to blend into. Written unconditionally — no branch on secret state.
        contact.visibleThroughDepth = try DepthCodec.encode(Int.max).encrypt()
        contact.globalTrusteeDepth  = try DepthCodec.encode(-1).encrypt()
        contact.originDepth         = try DepthCodec.encode(0).encrypt()
        // The prekey record, for the same reason: an empty record, the same size as any other, drops our private
        // keys for this contact while reading as an ordinary row.
        try self.store(PrekeyRecord.empty, for: contact)
        // The card field too: empty at the same size, which drops the Enclave keys a card holds.
        try self.store(CardState.empty, for: contact)
        // And the challenge state, every depth's slot: a pending challenge to a deleted contact goes with them.
        try self.store(ChallengeState.empty, for: contact)
        // The routing key of every key the contact held: the sealed empty state, the same size (Bug 196).
        for key in contact.contactPublicKeys ?? [] { try self.store(PairingState.empty, in: key) }

        contact.deletionToken = try Data([1]).encrypt()
        Message.Draft.purge(recipientID: identifier, in: self.modelContext)
        Manager.PrekeySecretsManager().deleteAllKeys(for: identifier)
        try self.modelContext.save()

        // Derived once and reused across every group in the pass below, instead of once
        // per group — see `ContactManager.cleanUpGroupDuressMembership`, which applies
        // the same fix for the identical cost on the classification path.
        guard let key = try Manager.Ambient.keyManager.createHybridLocalEncryptionKey() else {
            throw GroupError.keyUnavailable
        }
        try self.forEachGroup { try $0.purgeMember(identifier, usingKey: key) }

        // Checkpoint after the group purge's own save, not before — see the identical
        // comment in ContactManager+Classification.swift's saveClassification/
        // setVisibility (SecurityReview2026-07-24, finding #10).
        self.security.checkpointStore()

        try shardCustodyManager?.purgeCustody(for: identifier)
        self.contactDeleted.send(identifier)
    }

    /// Hard-deletes a single Contact.Profile row from the store.
    /// Only for use in Secure Mode activation — normal deletions use `deleteContact(:)`.
    func hardDeleteContact(_ profile: Contact.Profile) throws {
        self.modelContext.delete(profile)
        try self.modelContext.save()
    }

    /// Hard-deletes all contacts, including soft-deleted rows. Used for panic wipe only.
    func deleteAllContacts() throws {
        try self.modelContext.delete(model: Contact.Profile.self)
        try self.modelContext.save()
    }

    /// Deletes every `Message.Draft` row and the whole `Drafts/` directory, including folders whose
    /// row is already gone. Part of Erase All Data (bugs.md Bug 179). Needs no key: it never opens a draft.
    ///
    /// `root` is the directory removed, the real `Drafts/` unless a test gives its own: the tests run in one process, and
    /// removing the real one takes the files of every other test that is writing there.
    func deleteAllDrafts(root: URL = Message.Draft.attachmentsRoot) throws {
        for draft in try self.modelContext.fetch(FetchDescriptor<Message.Draft>()) {
            Message.Draft.delete(draft, in: self.modelContext)
        }
        try self.modelContext.save()
        try? FileManager.default.removeItem(at: root)
    }

    private func fetchSoftDeletedContacts() throws -> [Contact.Profile] {
        let predicate = #Predicate<Contact.Profile> { $0.deletionToken != nil }
        let descriptor = FetchDescriptor<Contact.Profile>(predicate: predicate)
        
        return try self.modelContext.fetch(descriptor)
    }
}

extension ContactManager {
    /// Rotate private key.
    func rotate() throws {
        
    }
    
    /// Store public keying material of the contact.
    /// - Parameters:
    ///   - key: Keying material.
    ///   - identifier: Identifier of the owner.
    ///   - method: Acquisition method. Nearby Interaction - secure, or something else.
    ///   - pairing: What the exchange handed over when both phones sent a prekey batch (`bugs.md` Bug 196): our first batch
    ///     and the peer's, installed with the key in this save, and the peer recorded at the pairing tier, which a
    ///     phone that sent a batch is. `nil` for a peer that can't hold a routing key, and the record is left as it was.
    func update(key: Contact.Draft.Key, for identifier: String, pairing: PairingOffer? = nil) throws {
        guard
            let contact = try self.fetchContact(by: identifier),
            let encryptedMaterial = try self.cryptoManager.encrypt(data: key.material),
            let encryptedOwner = try self.cryptoManager.encrypt(data: key.owner),
            let encryptedCreationDate = try self.cryptoManager.encrypt(data: key.acquiredAt.data(using: .utf8))
        else {
            throw ContactManager.Errors.identityNotSaved
        }
        
        var encryptedQuantumKeyMaterial: Data? = nil
        
        if let quantum = key.quantumKeyMaterial {
            let encodedQuantum = try JSONEncoder().encode(quantum)
            
            encryptedQuantumKeyMaterial = try self.cryptoManager.encrypt(data: encodedQuantum)
        }
        
        // Detect fingerprint change before appending the new key. Against the most recent record, revoked or not:
        // `reset(identity:)` expires the last key and leaves no unexpired one, so comparing with that would never see a
        // revoked contact's new phone (Bug 195).
        var keyRotated = false

        if let newMaterial = key.material,
           let currentRecord = contact.displayedKey,
           let storedMaterial = try? self.cryptoManager.decrypt(data: currentRecord.material) {
            keyRotated = SHA256.hash(data: storedMaterial) != SHA256.hash(data: newMaterial)
        }

        // Everything that can fail on its own, before anything changes: a pairing state that does not fit its column, the
        // retired rows' empty state and the stamp (the challenge state is sealed inside the guarded block below). Nothing below can then leave the context half-changed for the next save to commit.
        let sealedPairing = try self.sealedPairing(key.pairing)
        let sealedEmpty = try self.sealedPairing(PairingState.empty)
        let retiredOn = try self.cryptoManager.encrypt(data: String(Date.now.timeIntervalSince1970).data(using: .utf8))

        // A re-exchange that gives no pair keys to a contact whose pairing has them would overwrite their Enclave blobs with a
        // plainer pairing: a peer on an older build can't be that contact, so it is a message that went missing, a phone
        // whose Enclave failed, or someone interfering. Nothing is saved; the exchange can be run again.
        if let current = contact.currentKey, key.pairing.keys == nil, self.readablePairingState(of: current)?.keys != nil {
            throw ContactManager.Errors.pairingWouldBeWeaker
        }

        // The same for ML-KEM (Bug 199): an exchange that gives none to a contact whose current pairing has it would replace a
        // hybrid pairing with a classical one, which a message that went missing or one that was interfered with does as well as
        // a phone that can't do ML-KEM. Refused here; to save a classical pairing on purpose the person revokes the contact's key
        // first, which leaves no current key to compare with, and exchanges again. Compared with the current key only: another
        // contact record, or none, is not looked at, so nothing here depends on what other depths hold.
        if let current = contact.currentKey, key.quantumKeyMaterial == nil, current.quantumKeyMaterialEncrypted != nil {
            throw ContactManager.Errors.pairingWouldLoseQuantum
        }

        // What the block below can change, as it was. `rollback()` forgets the unsaved changes but does not put the values back
        // on objects already in memory, and the next save of the same object would commit them, so a failure restores them
        // itself first.
        let before = (
            card: contact.introductionCardEncrypted, record: contact.prekeyRecordEncrypted, tier: contact.maxBundleVersion,
            challenges: contact.challengeStateEncrypted,
            rows: (contact.contactPublicKeys ?? []).map { (row: $0, expiredOn: $0.expiredOn, pairing: $0.pairingEncrypted) }
        )
        var newRow: Contact.Profile.Key?

        var clearedCard = false
        var droppedInbound = false
        do {
            // The contact now holds in-person keys, so any card conversation ends in this same save (SPEC §7).
            clearedCard = try self.clearCard(afterMeetingOf: contact)

            // Their old phone's prekeys are of no use to the new one (Bug 194). Same material keeps them: a reinstall. Before the
            // pairing's own batches go in, which are the new phone's.
            droppedInbound = try keyRotated ? self.dropInboundPrekeys(of: contact) : false

            // The first prekeys of this pairing, and the peer's tier, in the same save as the key (Bug 196).
            if let pairing { try self.installPairingPrekeys(pairing, in: contact) }

            // A re-pair retires every key the contact held, in the save that adds this one: a to-many relationship has no order
            // of its own, so two current rows would leave "the latest" to chance, and the file key and routing key with it.
            // What a retired pairing held goes with it: its pair keys are Enclave blobs this phone could still use, so the
            // column is overwritten with the sealed empty state, the same size as any other (Bug 196).
            var formChanges = key.pairing.keys != nil
            for held in contact.contactPublicKeys ?? [] where held.expiredOn == nil {
                // An unreadable column may have held pair keys: its challenge goes too.
                let heldState = self.readablePairingState(of: held)
                formChanges = formChanges || heldState == nil || heldState?.keys != nil
                held.expiredOn = retiredOn
                held.pairingEncrypted = sealedEmpty
            }
            // A challenge outstanding when the form of the pairing changes, plain to pair-key or pair-key to anything, was made
            // with a key the new pairing doesn't answer with, so no response can verify. It is dropped, at every depth's slot,
            // and what was verified before stays true; a stale answer then reads as "not ours" and shows nothing (the Bug 166
            // rule), in place of "verification failed" (Bug 196).
            if formChanges {
                var challenges = contact.challengeState
                if challenges.removeOutstandingChallenges() { try self.store(challenges, for: contact) }
            }

            // The pairing goes in as the row is inserted, not in a second save, which would mark the row updated in place.
            // A key with none, from a peer that can't hold one, gets the sealed empty state like every other row.
            let row = Contact.Profile.Key(
                material: encryptedMaterial, owner: encryptedOwner, date: encryptedCreationDate,
                quantumKeyMaterialEncrypted: encryptedQuantumKeyMaterial, pairingEncrypted: sealedPairing
            )
            newRow = row
            contact.contactPublicKeys?.append(row)

            #if DEBUG
            debugPrint("Updated key, owner hash = \(key.owner)")
            if self.failNextKeySave { self.failNextKeySave = false; throw InjectedKeySaveFault() }
            #endif

            try self.modelContext.save()
        } catch {
            // The prekey record, the card state and the retired rows were changed in memory; none of it is saved, and none of it
            // should be by the next unrelated save. The values go back first, then `rollback()` clears what the context
            // thinks is pending.
            contact.introductionCardEncrypted = before.card
            contact.prekeyRecordEncrypted = before.record
            contact.maxBundleVersion = before.tier
            self.restore(sealedChallengeState: before.challenges, for: contact)
            for held in before.rows {
                held.row.expiredOn = held.expiredOn
                held.row.pairingEncrypted = held.pairing
            }
            if let newRow {
                contact.contactPublicKeys?.removeAll { $0 === newRow }
                self.modelContext.delete(newRow)
            }
            self.modelContext.rollback()
            throw error
        }
        if clearedCard || droppedInbound { self.security.checkpointStore() }

        self.contactKeyUpdated.send(identifier)
        if keyRotated { self.contactKeyRotated.send(identifier) }
    }
    
    /// Remove all keys of a contact.
    ///
    /// Their prekeys go with them (Bug 194), and so do the routing key and pair keys of the row it expires and any
    /// challenge outstanding to that pairing (Bug 201). The next exchange compares the new key with the unexpired one, and
    /// a revoked contact has none, so it can't be relied on to see the change.
    /// - Parameter identifier: Contact's ID.
    func reset(identity identifier: String) throws {
        guard
            let contact = try self.fetchContact(by: identifier)
        else {
            throw ContactManager.Errors.contactNotFound
        }

        let expiration = String(Date.now.timeIntervalSince1970).data(using: .utf8)
        let encrypted = try self.cryptoManager.encrypt(data: expiration)
        // Before anything changes, so a failure to seal leaves the contact as it was.
        let sealedEmpty = try self.sealedPairing(PairingState.empty)

        // What the steps below change, as it was: a failure puts it back, so the next unrelated save does not write a revoke that
        // reported failure (as `update(key:for:)` does).
        let before = (
            record: contact.prekeyRecordEncrypted, challenges: contact.challengeStateEncrypted,
            current: contact.currentKey.map { (row: $0, expiredOn: $0.expiredOn, pairing: $0.pairingEncrypted) }
        )
        var droppedInbound = false
        do {
            droppedInbound = try self.dropInboundPrekeys(of: contact)

            // A challenge outstanding to the pairing being revoked can't be answered: what was verified before stays true.
            var challenges = contact.challengeState
            if challenges.removeOutstandingChallenges() { try self.store(challenges, for: contact) }

            // The current key, not "the last": a re-pair leaves a retired row beside it, and a to-many relationship has no order,
            // so "the last" can be the retired one and Revoke would stamp it again and leave the current key in use (Bug 196).
            //
            // The row's pairing column is overwritten with the sealed empty state, as a re-pair does to the rows it retires: what
            // an expired row held, the routing key and the Enclave blobs of the pair keys, is of no use to it and must not stay.
            if let current = contact.currentKey {
                current.expiredOn = encrypted
                current.pairingEncrypted = sealedEmpty
            }

            #if DEBUG
            if self.failNextKeySave { self.failNextKeySave = false; throw InjectedKeySaveFault() }
            #endif
            try self.modelContext.save()
        } catch {
            contact.prekeyRecordEncrypted = before.record
            self.restore(sealedChallengeState: before.challenges, for: contact)
            if let held = before.current {
                held.row.expiredOn = held.expiredOn
                held.row.pairingEncrypted = held.pairing
            }
            self.modelContext.rollback()
            throw error
        }
        if droppedInbound { self.security.checkpointStore() }
    }
    
    /// Derives the stable per-contact base key used to encrypt file attachments at rest.
    /// Callers pass this into `AttachmentManager(contactKey:)`.
    ///
    /// The identity ECDH under a label of its own (`SaltInfo.kAttachmentBaseKeyInfo`), not the transport key's: before
    /// Bug 196 this was the same key as a classical long-term slot's. Files sealed under that one are moved to this one by
    /// `resealAttachmentKeys` (`Contact+Manager+AttachmentKey.swift`). It stays a function of the identity keys, so a re-pair,
    /// which changes the pair keys and not the identity key, leaves every file readable.
    func fileEncryptionKey(for identifier: String) throws -> SymmetricKey {
        guard let contact = try self.fetchContact(by: identifier) else {
            throw ContactManager.Errors.contactNotFound
        }
        guard let encrypted = contact.displayedKey?.material,
              let material   = try? self.cryptoManager.decrypt(data: encrypted)
        else { throw ContactManager.Errors.contactHasNoKeys }
        guard let key = Manager.Key().createAttachmentBaseKey(using: material) else {
            throw ContactManager.Errors.contactHasNoKeys
        }
        return key
    }

    private func decrypt(message: Data?, for identifier: String) throws -> Data? {
        guard
            let payload = message, payload.isEmpty == false
        else {
            throw ContactManager.Errors.messageHasNoData
        }
        
        guard
            let contact = try self.fetchContact(by: identifier)
        else {
            throw ContactManager.Errors.contactNotFound
        }
        
        guard
            let encrypted = contact.currentKey?.material,
            let publicKeyingMaterial = try self.cryptoManager.decrypt(data: encrypted)
        else {
            throw ContactManager.Errors.contactHasNoKeys
        }
        
        let decrypted = try self.cryptoManager.decrypt(message: payload, using: publicKeyingMaterial)
        
        return decrypted
    }
}

// MARK: - Error Handling

extension ContactManager {
    enum Errors: Error, Equatable {
        case contactNotFound
        case identityNotSaved
        case contactHasNoKeys
        case invalidBase64
        case decryptionFailed
        case messageHasNoData
        case noDataToExport
        case encryptionFailed
        case noPublicKeyToEncryptWith
        case invalidPrekeySyncBatch
        case unsupportedBundleVersion
        case invalidBundleFormat
        case quantumKeyMaterialCorrupted
        case trusteeLacksQuantumMaterial
        case groupIDMissing
        case groupHasNoMembers
        /// An identity challenge or response travels alone: no basket, piece operations or manifest with it
        /// (prekey continuity §3.4, D5).
        case identityChallengeNotAlone
        /// An identity challenge or response in group format, to a contact below `.bodyDigestCapable`, whose build
        /// would refuse it. Those get the long-term format (prekey continuity §3.4).
        case identityChallengeBelowTier
        /// `purgeUnreadableGroups` was given a key that doesn't open the rest of the store (Bug 191).
        case keyDoesNotOpenStore
        /// A pairing's sealed state can't be read, so it can't be told from a pair-key pairing, which is never sent to the old
        /// way (Bug 196).
        case pairingUnreadable
        /// A re-exchange gave no pair keys to a contact whose current pairing has them. Saving it would overwrite the Enclave
        /// blobs of the better pairing with a plainer one.
        case pairingWouldBeWeaker
        /// Members of the group, at the current depth, with no current key (a revoked key), that the caller didn't say to
        /// leave out. Identifiers, not names: the caller resolves them. The send stops, so nobody is left out unseen.
        case groupMembersWithoutKeys([String])
        /// A re-exchange gave no ML-KEM key to a contact whose current pairing has one. Nothing is saved; revoking the contact's
        /// key and exchanging again saves a classical pairing (Bug 199).
        case pairingWouldLoseQuantum
    }
}

extension ContactManager {
    @MainActor static var preview: ContactManager {
        let sharedModelContainer: ModelContainer = {
            let schema = Schema([
                Contact.Profile.self,
                Contact.Profile.PhoneNumber.self,
                Contact.Profile.EmailAddress.self,
                Contact.Profile.PostalAddress.self,
                Contact.Profile.URLAddress.self
            ])
            
            let modelConfiguration = ModelConfiguration(schema: schema, isStoredInMemoryOnly: true)

            do {
                return try ModelContainer(for: schema, configurations: [modelConfiguration])
            } catch {
                fatalError("Could not create ModelContainer: \(error)")
            }
        }()
        
        let security = Manager.Security(modelContainer: sharedModelContainer, enabled: false)
        let manager = ContactManager(modelContainer: sharedModelContainer, security: security)
        
        do {
            let cryptoManager = manager.cryptoManager
            
            let encryptedIdentifier = try cryptoManager.encrypt(data: UUID().uuidString.data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedGivenName = try cryptoManager.encrypt(data: "Alice".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedFamilyName = try cryptoManager.encrypt(data: "Wonderland".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedMiddleName: String = try cryptoManager.encrypt(data: "Elizabeth".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedNickname: String = try cryptoManager.encrypt(data: "AW".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedOrganizationName: String = try cryptoManager.encrypt(data: "Wonderland Enterprises".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedDepartmentName: String = try cryptoManager.encrypt(data: "Engineering".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedJobTitle: String = try cryptoManager.encrypt(data: "Software Engineer".data(using: .utf8))?.base64EncodedString() ?? ""
            let encryptedKey = try cryptoManager.encrypt(data: Data.randomBytes(32))
            
            let testing = Contact.Profile(identifier: encryptedIdentifier, givenName: encryptedGivenName, familyName: encryptedFamilyName, middleName: encryptedMiddleName, nickname: encryptedNickname, organizationName: encryptedOrganizationName, departmentName: encryptedDepartmentName, jobTitle: encryptedJobTitle)
            testing.contactPublicKeys?.append(Contact.Profile.Key(material: encryptedKey, owner: try Manager.Key().retrieveIdentity(), date: Data()))
            
            sharedModelContainer.mainContext.insert(testing)
            
            try sharedModelContainer.mainContext.save()
        } catch {
            debugPrint("Could not create a test contact, error: \(error)")
        }
        
        return manager
    }
}

extension ContactManager {
    /// Returns a fully decrypted, mutable copy of a contact for editing.
    /// - Parameter identifier: The encrypted unique identifier of the contact.
    /// - Returns: Contact with all fields decrypted and ready for UI or encryption with a new key.
    func convertToMutableCopy(using identifier: String) throws -> Contact.Draft {
        guard
            let storedContact = try self.fetchContact(by: identifier)
        else {
            throw Errors.contactNotFound
        }
        
        func decryptString(_ base64: String) throws -> String {
            guard
                let data = Data(base64Encoded: base64)
            else {
                throw Errors.invalidBase64
            }

            guard
                !data.isEmpty
            else {
                return ""
            }

            guard
                let decryptedData = try self.cryptoManager.decrypt(data: data),
                let string = String(data: decryptedData, encoding: .utf8)
            else {
                throw Errors.decryptionFailed
            }

            return string
        }
        
        func decryptImageData(from base64Data: Data?) throws -> Data? {
            guard
                let encrypted = base64Data, !encrypted.isEmpty
            else {
                return nil
            }
            
            return try self.cryptoManager.decrypt(data: encrypted)
        }
        
        // MARK: - Decrypt scalar fields
        
        let givenName           = try decryptString(storedContact.givenName)
        let familyName          = try decryptString(storedContact.familyName)
        let middleName          = try decryptString(storedContact.middleName)
        let namePrefix          = try decryptString(storedContact.namePrefix)
        let nameSuffix          = try decryptString(storedContact.nameSuffix)
        let nickname            = try decryptString(storedContact.nickname)
        
        let organizationName    = try decryptString(storedContact.organizationName)
        let departmentName      = try decryptString(storedContact.departmentName)
        let jobTitle            = try decryptString(storedContact.jobTitle)
        
        let phoneticGivenName   = try decryptString(storedContact.phoneticGivenName)
        let phoneticMiddleName  = try decryptString(storedContact.phoneticMiddleName)
        let phoneticFamilyName  = try decryptString(storedContact.phoneticFamilyName)
        
        let note                = try decryptString(storedContact.note)
        
        let birthday            = try decryptString(storedContact.birthday ?? "")
        
        let thumbnailImageData  = try decryptImageData(from: storedContact.thumbnailImageData)
        let imageData           = try decryptImageData(from: storedContact.imageData)
        
        // MARK: - Decrypt relationships
        
        let phoneNumbers: [Contact.Draft.PhoneNumber]? = try storedContact.phoneNumbers?.map { stored in
            let label = try decryptString(stored.label)
            let value = try decryptString(stored.value)
            
            var phone = Contact.Draft.PhoneNumber(label: label, value: value)
            
            phone.type = Contact.Draft.PhoneNumber.PhoneType.allCases
                .first { $0.rawValue.localizedCaseInsensitiveCompare(label) == .orderedSame } ?? .other
            return phone
        }
        
        let emailAddresses: [Contact.Draft.EmailAddress]? = try storedContact.emailAddresses?.map { stored in
            let label = try decryptString(stored.label)
            let value = try decryptString(stored.value)
            
            var email = Contact.Draft.EmailAddress(label: label, value: value)
            
            email.type = Contact.Draft.EmailAddress.EmailType.allCases
                .first { $0.rawValue.localizedCaseInsensitiveCompare(label) == .orderedSame } ?? .other
            
            return email
        }
        
        let postalAddresses: [Contact.Draft.PostalAddress]? = try storedContact.postalAddresses?.map { stored in
            let label       = try decryptString(stored.label)
            let street      = try decryptString(stored.street)
            let city        = try decryptString(stored.city)
            let state       = try decryptString(stored.state)
            let postalCode  = try decryptString(stored.postalCode)
            let countryCode = try decryptString(stored.isoCountryCode)
            var country     = Contact.Draft.PostalAddress.Country(code: countryCode.uppercased())
            // An address-book entry can name a country and carry no code: keep the name, or the next save writes it empty.
            if country.name.isEmpty { country.name = try decryptString(stored.country) }
            
            var address = Contact.Draft.PostalAddress(
                label: label,
                street: street,
                city: city,
                state: state,
                postalCode: postalCode,
                country: country
            )
            address.type = Contact.Draft.PostalAddress.AddressType.allCases
                .first { $0.rawValue.localizedCaseInsensitiveCompare(label) == .orderedSame } ?? .other
            
            return address
        }
        
        let urlAddresses: [Contact.Draft.URLAddress]? = try storedContact.urlAddresses?.map { stored in
            let label = try decryptString(stored.label)
            let value = try decryptString(stored.value)
            
            var url = Contact.Draft.URLAddress(label: label, value: value)
            
            url.type = Contact.Draft.URLAddress.WebsiteType.allCases
                .first { $0.rawValue.localizedCaseInsensitiveCompare(label) == .orderedSame } ?? .other
            
            return url
        }
        
        let encryptedPublicKeys = storedContact.contactPublicKeys
        let plaintextPublicKeys = encryptedPublicKeys?.compactMap { record -> Contact.Draft.Key? in
            let material = try? self.cryptoManager.decrypt(data: record.material)
            let ownerHash = (try? self.cryptoManager.decrypt(data: record.owner)) ?? Data()
            let date = String(data: (try? self.cryptoManager.decrypt(data: record.acquiredAt)) ?? Data(), encoding: .utf8) ?? ""

            let quantumMaterial: QuantumKeyMaterial? = {
                guard let enc = record.quantumKeyMaterialEncrypted,
                      let dec = try? self.cryptoManager.decrypt(data: enc)
                else { return nil }
                return try? JSONDecoder().decode(QuantumKeyMaterial.self, from: dec)
            }()

            // ownerHash is already SHA-256(identity_key) from the DB.
            // Draft.Key.init would sha256 it again (double-hash) — override after construction.
            var key = Contact.Draft.Key(material: material, owner: ownerHash, date: date, quantumKeyMaterial: quantumMaterial)
            key?.owner = ownerHash
            return key
        }
        
        // MARK: - Build final Draft
        
        return Contact.Draft(
            identifier: identifier,
            givenName: givenName,
            familyName: familyName,
            middleName: middleName,
            namePrefix: namePrefix,
            nameSuffix: nameSuffix,
            nickname: nickname,
            organizationName: organizationName,
            departmentName: departmentName,
            jobTitle: jobTitle,
            phoneticGivenName: phoneticGivenName,
            phoneticMiddleName: phoneticMiddleName,
            phoneticFamilyName: phoneticFamilyName,
            birthday: birthday,
            note: note,
            imageData: imageData,
            thumbnailImageData: thumbnailImageData,
            phoneNumbers: phoneNumbers ?? [],
            emailAddresses: emailAddresses ?? [],
            postalAddresses: postalAddresses ?? [],
            urlAddresses: urlAddresses ?? [],
            contactPublicKeys: plaintextPublicKeys ?? []
        )
    }
}

extension ContactManager {
    /// Find the rightful owner of the message, the originator, and decrypt it using the right key.
    /// - Parameter text: Encrypted text.
    /// - Returns: Plaintext.
    func decrypt(data: Data?) throws -> (plaintext: Data, ownerID: String) {
        guard
            let data
        else {
            throw ContactManager.Errors.messageHasNoData
        }
        
        let contacts = try self.fetchAllContacts()
        
        // A pairing that began with a routing key refuses an old-form file (Bug 196): this raw trial decrypt is the oldest form
        // of all, and matches any record that holds the sender's identity key, the twin record this fix tells apart included.
        for contact in contacts where self.acceptsOldForm(from: contact) {
            do {
                if let decrypted = try self.decrypt(message: data, for: contact.identifier) {
                    return (decrypted, contact.identifier)
                }
            } catch {
                /// Keep iterating.
            }
        }
        
        throw ContactManager.Errors.noPublicKeyToEncryptWith
    }
}
 
// MARK: - Bundle encryption

extension ContactManager {
    /// Encrypt a bundle for a single contact.
    ///
    /// ## Path routing
    ///
    /// The send path is determined by `resolveTargetVersion(for:)`:
    ///
    /// **≥ 1.9.0 (`groupCapable`) → group bundle format**
    ///   - Calls `seal(message:groupID:recipients:)` with a single-entry ephemeral group.
    ///   - `groupID` is a fresh `UUID()` per bundle — not stored in the Group entity.
    ///   - Shard ops (`isCarryingShard == true`) require a prekey. If none is available,
    ///     shard operations are silently dropped and the basket is sent on `longTermFallback`.
    ///     This ensures message delivery is never blocked by prekey exhaustion — shard content
    ///     simply defers to the next bundle that has a prekey available.
    ///   - Shard-only sends (`basket == nil`) use `Data()` as the message sentinel. The
    ///     receiver detects the empty message and skips basket decode.
    ///   - Message sends pop a prekey (FS when available, longTermFallback when exhausted)
    ///     and attach a pending prekey sync batch.
    ///
    /// **< 1.9.0 → single-recipient legacy format (`seal(message:contactPrekey:...)`)**
    ///   - Shard ops on this path skip prekey pop and use longTermFallback (no FS mandate).
    ///
    /// ## Identity challenges (prekey continuity §3.4)
    /// `identityChallenge` sends a challenge or response like a message, to a contact at `.bodyDigestCapable`
    /// only: below it, `IdentityChallenge.Manager` seals the long-term format itself. It travels alone.
    ///
    /// ## Pending batch delivery guarantee (message mode)
    /// A pending batch is attached to every message until the contact sends back
    /// a `.forwardSecret` bundle using one of our prekeys — cryptographic proof they stored
    /// it. Only then is the batch cleared.
    func encryptBundle(
        basket: Basket? = nil,
        for identifier: String,
        shardOperations: [OccultaBundle.ShardOperation]? = nil,
        custodyManifest: [UUID]? = nil,
        identityChallenge: IdentityChallengeEnvelope? = nil
    ) throws -> Data {
        let sent = try self.sendBundle(
            basket: basket, for: identifier, shardOperations: shardOperations,
            custodyManifest: custodyManifest, identityChallenge: identityChallenge, output: .memory
        )
        guard let data = sent.data else { throw Errors.messageHasNoData }
        return data
    }

    /// `encryptBundle`, written to a file: the destination of `output`.
    ///
    /// The layout is chosen here, once, from the recipient's recorded tier (§10.2): streamed when they can read
    /// it, otherwise inline under the memory guard. Either way the file is ciphertext. A refusal by the guard
    /// happens before any prekey is taken or any file written.
    @discardableResult
    func encryptBundle(
        basket: Basket? = nil,
        for identifier: String,
        shardOperations: [OccultaBundle.ShardOperation]? = nil,
        custodyManifest: [UUID]? = nil,
        identityChallenge: IdentityChallengeEnvelope? = nil,
        output: BundleOutput
    ) throws -> BundleLayout {
        try self.sendBundle(
            basket: basket, for: identifier, shardOperations: shardOperations,
            custodyManifest: custodyManifest, identityChallenge: identityChallenge, output: output
        ).layout
    }

    private func sendBundle(
        basket: Basket?,
        for identifier: String,
        shardOperations: [OccultaBundle.ShardOperation]?,
        custodyManifest: [UUID]?,
        identityChallenge: IdentityChallengeEnvelope?,
        output: BundleOutput
    ) throws -> SentBundle {
        guard basket != nil || shardOperations != nil || custodyManifest != nil || identityChallenge != nil else {
            throw Errors.messageHasNoData
        }
        guard identityChallenge == nil || (basket == nil && shardOperations == nil && custodyManifest == nil) else {
            throw Errors.identityChallengeNotAlone
        }
        
        guard let contact = try self.fetchContact(by: identifier) else { throw Errors.contactNotFound }

        // A card conversation seals under the card keys, never the identity key (introduction cards, SPEC §3).
        if contact.cardState.isCardContact {
            return try self.sendCardBundle(
                basket: basket, for: contact, shardOperations: shardOperations,
                custodyManifest: custodyManifest, identityChallenge: identityChallenge, output: output
            )
        }

        // Shard ops carry private key material — ML-KEM is always required so a
        // quantum adversary cannot retroactively break the wrapping key.
        let isCarryingShard = shardOperations?.contains(where: { $0.attribute != nil }) == true

        // ── 1. Resolve recipient key material ─────────────────────────────
        let (recipientMaterial, quantumMaterial) = try self.resolveKeyMaterial(for: contact, requireQuantum: isCarryingShard)

        #if DEBUG
        let modeTag = isCarryingShard ? "shard (ML-KEM required)" : "message"
        debugPrint("Sealing \(modeTag) bundle, quantum: \(quantumMaterial != nil)")
        #endif

        // ── 2. Prekey handling ────────────────────────────────────────────
        // Message mode: pop prekey (→ .forwardSecret or .longTermFallback);
        //               attach pending batch if one exists.
        // Shard mode (group path): pop prekey — FS preferred for shards;
        //               shard ops dropped silently if no prekey available;
        //               attach pending batch too (Bug 152).
        // Shard mode (old path, <1.9.0): skip prekey — keep longTermFallback.
        var contactPrekey: Prekey? = nil
        // The contact's last-resort key, when they have no one-time key of ours left (prekey continuity §3.1).
        // Kept apart from `contactPrekey`, so everything that requires a one-time key still sees none.
        var lastResortPrekey: Prekey? = nil
        var outboundBatch: OccultaBundle.SealedPayload.PrekeySyncBatch? = nil

        // ── 3. Resolve target wire format for this contact ────────────────
        let cryptoOps     = Manager.Crypto()
        let targetVersion = Self.resolveTargetVersion(for: contact, using: cryptoOps)
        // .groupCapable/.groupShardCapable are capability signals, not real wire
        // formats — the wire byte for .v4, .groupCapable, and .groupShardCapable is
        // all 0x04, and the receiver always decodes it back as .v4. Passing either
        // capability case to seal() would embed its own raw value in the AAD while
        // the receiver reconstructs "v4" → authentication failure.
        let wireVersion   = targetVersion.supportsGroups ? OccultaBundle.Version.v4 : targetVersion
        // Before any prekey is taken below.
        if identityChallenge != nil, !targetVersion.isAtLeast(.bodyDigestCapable) {
            throw Errors.identityChallengeBelowTier
        }

        // A pairing whose sealed state can't be read may be a pair-key pairing; sending it the old way would be the fallback to the
        // identity key that pair keys exist to end. Nothing is taken or sent (Bug 196).
        guard self.pairingIsReadable(for: contact) else { throw Errors.pairingUnreadable }

        // The layout, chosen before anything is taken (§10.2): streamed when the recipient can read it, which
        // implies the group format. Otherwise inline, and then a staged file is read into memory here, if it fits.
        let streams = output.destination != nil && targetVersion.isAtLeast(.streamedBodyCapable)
        let basket  = streams ? basket : try output.inlineBasket(basket)

        // Pop a prekey for forward secrecy.
        // Message sends always attempt FS; shard sends on the group path require it.
        // Old-path (<1.9.0) shard sends skip this and use longTermFallback.
        let needsPrekey = !isCarryingShard || targetVersion.supportsGroups
        // The record as it is sealed now. Taking a key writes the shortened one onto the contact before the steps that can
        // still throw, and a throw leaves it there for whatever saves next: put the sealed one back, unless the bundle
        // was delivered: its key is spent then, and the record that still holds it must not stay (Bug 205).
        let sealedRecordBefore = contact.prekeyRecordEncrypted
        var recordChanged = false
        var sendCompleted = false
        defer { if !sendCompleted, contact.prekeyRecordEncrypted != sealedRecordBefore { contact.prekeyRecordEncrypted = sealedRecordBefore } }
        if needsPrekey {
            var record = try self.prekeyRecord(for: contact)
            let recordBefore = record

            #if DEBUG
            debugPrint("Encrypting \(isCarryingShard ? "shard" : "message") bundle for contact. Inbound prekeys: \(record.inboundBatches.reduce(0) { $0 + $1.keys.count }), pending batch: \(PrekeyBookkeeper().hasPendingBatch(record))")
            #endif

            // A key with an ML-KEM half is sealed to with §3.1 only, which needs the slot's field: the group format, and
            // a provider and the pairing's secrets. Otherwise it is skipped, never sealed to the old way
            // (`PQ_FORWARD_SECRECY.md` §3.3). The single-recipient form below has no slot and is left as it was.
            let canSealKEM = targetVersion.supportsGroups && Self.canSealKEM(quantumMaterial: quantumMaterial)
            contactPrekey = PrekeyBookkeeper().takeInboundPrekey(from: &record, contactID: contact.identifier, canSealKEM: canSealKEM)
            // Changed by a key taken, or by keys that couldn't be sealed to and were dropped (Bug 204).
            if record != recordBefore {
                try self.store(record, for: contact)
                recordChanged = true
            }
            if contactPrekey == nil, targetVersion.supportsGroups {
                // Group format only: there the sender's ephemeral signature authenticates the slot.
                lastResortPrekey = PrekeyBookkeeper().lastResortPrekey(in: record, contactID: contact.identifier, canSealKEM: canSealKEM)
            }
            // Attached whether or not a piece rides along: a queued piece goes with every
            // message until the trustee confirms it, and the trustee can only confirm in a
            // forward-secret reply, which needs this batch once our prekeys run out
            // (`bugs.md` Bug 152).
            outboundBatch = self.pendingBatchForWire(in: record)
        }

        // ── 4. Build and seal payload ─────────────────────────────────────
        // Padded so the bundle's length doesn't say how many pieces we hold for this contact (`bugs.md` Bug 162).
        let custodyManifest = custodyManifest.map { Self.paddedCustodyManifest($0) }

        let messageData: Data
        var streamedFiles: StreamedFiles?
        if let basket {
            if streams {
                let parts = try output.streamedParts(basket)
                guard let message = parts.message else { throw Errors.messageHasNoData }
                streamedFiles = parts.files
                messageData   = message
            } else {
                messageData = wireVersion == .v4
                    ? try WireHandle.encode(basket: basket)
                    : try JSONEncoder().encode(basket)
            }
        } else if let identityChallenge {
            // The same text the long-term format carries, for the same size. Nothing at this tier shows it: the
            // receiver routes on the envelope (`bugs.md` Bug 167 holds the size question).
            messageData = Data((identityChallenge.kind == .challenge
                ? IdentityChallenge.challengeFallbackMessage
                : IdentityChallenge.responseFallbackMessage).utf8)
        } else {
            messageData = Data("Occulta vault operation. Please update your app.".utf8)
        }

        // A bundle with no basket (a challenge, a shard operation) streams nothing but its manifest. It takes the
        // same layout as a message to the same recipient: one that didn't would be told apart by it (§3).
        if streams, streamedFiles == nil { streamedFiles = try output.streamedParts(nil).files }

        // 1.9.0+ contacts: all sends use the group bundle format with an ephemeral
        // single-recipient envelope. Shard ops require forward secrecy — the FS
        // wrapping key is consumed after one use, so a harvested bundle cannot be
        // decrypted later even if the shard itself is later obtained.
        if targetVersion.supportsGroups {
            // Drop all shard-protocol fields — not just ops — if no prekey is
            // available. FS is required for shard content on this path (ops and
            // custody manifest alike); message delivery must not be blocked by
            // prekey exhaustion.
            let hasShardContent = isCarryingShard || custodyManifest != nil
            let onFallback       = hasShardContent && contactPrekey == nil
            // Shard-only bundles (basket == nil) use Data() as a sentinel so the
            // receiver can detect "no basket" without trying to parse the payload.
            let groupMessage = basket != nil || identityChallenge != nil ? messageData : Data()
            let sealedPayload = OccultaBundle.SealedPayload(
                message:           groupMessage,
                identityChallenge: identityChallenge,
                shardOperations:   onFallback ? nil : shardOperations,
                custodyManifest:   onFallback ? nil : custodyManifest,
                appVersion:        Bundle.main.appVersion
            )
            let recipients = [GroupRecipient(
                publicKey:       recipientMaterial,
                quantumMaterial: quantumMaterial,
                contactPrekey:   contactPrekey ?? lastResortPrekey,
                contactPrekeyIsLastResort: contactPrekey == nil && lastResortPrekey != nil,
                pendingBatch:    outboundBatch,
                prefixesEphemeralSignature: targetVersion.isAtLeast(.prefixedSenderSignatureCapable),
                pairing:      self.pairingSlotKeys(for: contact)
            )]
            let sent: SentBundle
            if let streamedFiles {
                try Manager.Crypto().sealStreamed(
                    sealedPayload: sealedPayload, groupID: UUID(), recipients: recipients, files: streamedFiles
                )
                sent = SentBundle(data: nil, layout: .streamed)
            } else {
                let bundle = try Manager.Crypto().seal(sealedPayload: sealedPayload, groupID: UUID(), recipients: recipients)
                sent = try output.deliver(try bundle.encoded(version: .v4))
            }
            // Delivered: the key it used is spent whether or not the save below succeeds (Bug 205).
            sendCompleted = true
            if recordChanged { try self.saveSend() }
            return sent
        }

        // The pre-1.9.0 form seals with the identity key, which holds nothing of a pair-key pairing: such a pairing has
        // no key of its own to seal it with here, and falling back to the identity key would be the downgrade it exists
        // to prevent (Bug 196, stage 2).
        guard self.pairingState(for: contact).keys == nil else { throw Errors.noPublicKeyToEncryptWith }

        let sealedPayload = OccultaBundle.SealedPayload(
            message:         messageData,
            prekeyBatch:     outboundBatch,
            shardOperations: shardOperations,
            custodyManifest: custodyManifest,
            appVersion:      Bundle.main.appVersion
        )
        let encoded = wireVersion == .v4
            ? try WireHandle.encode(payload: sealedPayload)
            : try JSONEncoder().encode(sealedPayload)

        // contactPrekey == nil in shard mode → Manager.Crypto.seal uses longTermFallback.
        let bundle = try Manager.Crypto().seal(
            message:           encoded,
            contactPrekey:     contactPrekey,
            recipientMaterial: recipientMaterial,
            quantumMaterial:   quantumMaterial,
            version:           wireVersion
        )
        let sent = try output.deliver(try bundle.encoded(version: wireVersion))
        // Delivered: the key it used is spent whether or not the save below succeeds (Bug 205).
        sendCompleted = true

        if recordChanged {
            // Persist prekey state only when it was mutated (message mode).
            try self.saveSend()
        }

        return sent
    }
}

extension ContactManager {
    /// The save at the end of a send.
    fileprivate func saveSend() throws {
        #if DEBUG
        if self.failNextSendSave { self.failNextSendSave = false; throw InjectedKeySaveFault() }
        #endif
        try self.modelContext.save()
    }
}

// MARK: - Group bundle encryption

/// Per-member intermediate between pass 1 (resolve key material + real shard
/// content) and pass 2 (pad to the shared tiers computed across all members)
/// in `ContactManager.encryptGroupBundle`.
private struct PendingGroupRecipient {
    let publicKey: Data
    let quantumMaterial: QuantumKeyMaterial?
    let contactPrekey: Prekey?
    let contactPrekeyIsLastResort: Bool
    let pendingBatch: OccultaBundle.SealedPayload.PrekeySyncBatch?
    let realShardOperations: [OccultaBundle.ShardOperation]
    /// Whether this member's build verifies the domain-separated ephemeral signature.
    /// Resolved per member, since a group's members can be on different builds.
    let prefixesEphemeralSignature: Bool
    /// The pair keys and routing key to seal this member's slot with, for a pair-key pairing (`bugs.md` Bug 196).
    let pairing: PairingSlotKeys?
}

extension ContactManager {

    /// Encrypt a basket for all members of a group in the given layer.
    ///
    /// Each member gets an independent wrapping key (FS or fallback) and, in their
    /// own slot, the prekey batch pending for them, if one is waiting. A batch is
    /// pending from when that member's long-term message arrives until they use a
    /// key from it. The shared ciphertext is sealed once with a random session key
    /// bound to the group UUID.
    ///
    /// Shard distribution (`shardCustodyManager`) is per-member: a member only
    /// receives real shard ops if their build is `.groupShardCapable`, they have
    /// ML-KEM material, and a prekey was available for this send (forward secrecy
    /// required — shard content must never travel on the fallback path). Every
    /// member's ops — real or not — are padded to the same tier computed across
    /// this send's whole membership, so a recipient's ciphertext length never
    /// reveals whether they carry real shard content (see `ShardPadding`). No
    /// custody manifest is sent to group members (`bugs.md` Bug 141).
    ///
    /// A member with no current key (a revoked key) stops the send with `groupMembersWithoutKeys`, unless the caller
    /// lists their identifier in `skipping`. `skipping` excuses only those: an identifier of a member who can receive is
    /// ignored, so a caller can never drop someone who could have been sent to.
    func encryptGroupBundle(
        basket: Basket,
        groupID: UUID,
        shardCustodyManager: ShardCustodyManager? = nil,
        skipping: Set<String> = []
    ) throws -> Data {
        let sent = try self.sendGroupBundle(
            basket: basket, groupID: groupID, shardCustodyManager: shardCustodyManager, skipping: skipping, output: .memory
        )
        guard let data = sent.data else { throw Errors.messageHasNoData }
        return data
    }

    /// `encryptGroupBundle`, written to a file. Streamed only when **every** member's recorded tier can read it, and
    /// inline, under the memory guard, when any one cannot (§10.2).
    @discardableResult
    func encryptGroupBundle(
        basket: Basket,
        groupID: UUID,
        shardCustodyManager: ShardCustodyManager? = nil,
        skipping: Set<String> = [],
        output: BundleOutput
    ) throws -> BundleLayout {
        try self.sendGroupBundle(
            basket: basket, groupID: groupID, shardCustodyManager: shardCustodyManager, skipping: skipping, output: output
        ).layout
    }

    /// The group's members at the current depth, as the send and the group screens see them.
    ///
    /// A group's stored membership is independent of each contact's own visibleThroughDepth — a member classified
    /// as sensitive after being added to this group's list at the current depth must still be excluded here, exactly
    /// as GroupDetailV3 and Group+FormV3 already filter for display. Without this, a message could be encrypted for a
    /// contact the UI shows as absent from the group at the current security depth.
    private func visibleMembers(of group: Group) throws -> [Contact.Profile] {
        let identifierList = group.members(atDepth: self.security.currentDepth)

        guard !identifierList.isEmpty else { throw Errors.groupHasNoMembers }

        let predicate = #Predicate<Contact.Profile> {
            identifierList.contains($0.identifier) && $0.deletionToken == nil
        }
        return try self.modelContext.fetch(FetchDescriptor<Contact.Profile>(predicate: predicate))
            .filter { $0.isVisible(atDepth: self.security.currentDepth) }
    }

    private func sendGroupBundle(
        basket: Basket,
        groupID: UUID,
        shardCustodyManager: ShardCustodyManager?,
        skipping: Set<String>,
        output: BundleOutput
    ) throws -> SentBundle {
        // Pass 1 below pops each member's oldest prekey (mutating
        // contact.prekeyRecordEncrypted in memory) before any of the fallible work
        // that follows — the per-member `buildShardOperations` call still inside pass 1,
        // and `seal`/`WireHandle.encode`/`bundle.encoded` in pass 2. If any of that
        // throws, the explicit `self.modelContext.save()` near the bottom of this
        // function is never reached, but the in-memory pop is still live on
        // `self.modelContext`. Autosave being off for the duration holds it back only
        // until this function returns: the `defer` below turns autosave back on with the
        // changed objects still in the context, and the next autosave (backgrounding, or
        // any other incidental `.save()` on this same shared context) writes them,
        // silently burning a contact's forward-secrecy prekey stock for a message that
        // was never sent, on every attempt (Bug 205). So a send that does not complete
        // puts each member's sealed record back first, unless the bundle was delivered.
        self.modelContext.autosaveEnabled = false
        defer { self.modelContext.autosaveEnabled = true }

        var sealedRecordsBefore: [(contact: Contact.Profile, sealed: Data?)] = []
        var sendCompleted = false
        // Declared after the one above, so it runs first: the records are back before autosave is.
        defer {
            if !sendCompleted {
                for entry in sealedRecordsBefore where entry.contact.prekeyRecordEncrypted != entry.sealed {
                    entry.contact.prekeyRecordEncrypted = entry.sealed
                }
            }
        }

        guard let grp = try self.group(withID: groupID) else { throw Errors.groupIDMissing }

        let visible = try self.visibleMembers(of: grp)

        // Before the key check: a card contact holds no ordinary key, so it would otherwise read as a revoked one.
        guard !visible.contains(where: { $0.cardState.isCardContact }) else { throw CardError.hardBlocked }

        // A member with no current key can't be sealed to. Stop unless the caller named them, so nobody is left out
        // unseen (`Docs/Bugs/v2.1.0/Revoked-Contact-Stays-In-Group-...`).
        let unkeyed = visible.filter { !$0.hasCurrentKey }.map(\.identifier)
        let unexcused = unkeyed.filter { !skipping.contains($0) }
        guard unexcused.isEmpty else { throw Errors.groupMembersWithoutKeys(unexcused) }

        let members = visible.filter(\.hasCurrentKey)

        guard !members.isEmpty else { throw Errors.groupHasNoMembers }

        var prekeyConsumed = false
        let cryptoOps = Manager.Crypto()

        // The layout, before any member's prekey is taken (§10.2): streamed only when every member can read it. A
        // card contact in the list is refused below, in pass 1, whichever layout this would have been.
        let streams = output.destination != nil
            && members.allSatisfy { Self.resolveTargetVersion(for: $0, using: cryptoOps).isAtLeast(.streamedBodyCapable) }
        let basket = streams ? basket : (try output.inlineBasket(basket) ?? basket)

        // ── Pass 1: resolve per-member key material + real (unpadded) shard content ──
        let pending: [PendingGroupRecipient] = try members.map { contact in
            // Groups refuse a card contact (SPEC §8), whatever the form let through.
            guard !contact.cardState.isCardContact else { throw CardError.hardBlocked }
            guard self.pairingIsReadable(for: contact) else { throw Errors.pairingUnreadable }
            let (recipientMaterial, quantumMaterial) = try self.resolveKeyMaterial(for: contact)

            var record = try self.prekeyRecord(for: contact)
            let recordBefore = record
            sealedRecordsBefore.append((contact, contact.prekeyRecordEncrypted))
            let canSealKEM = Self.canSealKEM(quantumMaterial: quantumMaterial)
            let contactPrekey = PrekeyBookkeeper().takeInboundPrekey(from: &record, contactID: contact.identifier, canSealKEM: canSealKEM)
            // Changed by a key taken, or by keys that couldn't be sealed to and were dropped (Bug 204).
            if record != recordBefore {
                try self.store(record, for: contact)
                prekeyConsumed = true
            }
            // Out of one-time keys: their last-resort key (prekey continuity §3.1), never removed by use. Shard
            // content below still requires a one-time key, so a last-resort slot carries none (D5).
            let lastResortPrekey = contactPrekey == nil
                ? PrekeyBookkeeper().lastResortPrekey(in: record, contactID: contact.identifier, canSealKEM: canSealKEM)
                : nil

            let pendingBatch = self.pendingBatchForWire(in: record)

            // `isAtLeast`, not `==`. Equality asks "is this contact exactly at the shard tier",
            // which stops being the right question the moment a tier is added above it — and
            // one was, in 1.10.0. Every contact on 1.10.0+ resolves to `.senderSignatureCapable`
            // and failed this check, so shard operations, custody manifests and expected-shard
            // lists were silently dropped for exactly the contacts most likely to support them.
            let memberVersion = Self.resolveTargetVersion(for: contact, using: cryptoOps)
            let memberIsShardCapable = memberVersion.isAtLeast(.groupShardCapable)
            let canReceiveShardContent = memberIsShardCapable && quantumMaterial != nil && contactPrekey != nil

            var realOps: [OccultaBundle.ShardOperation] = []
            if canReceiveShardContent, let shardCustodyManager {
                realOps = try shardCustodyManager.buildShardOperations(for: contact.identifier, currentContactPublicKey: recipientMaterial, isCardContact: false)
            }
            // No custody manifest in group bundles: it travels only under
            // `shardMetadataAttempted`, which a v1.10.3 member reads as "an
            // expected-shards list is present" — and a missing list as "delete
            // everything you hold from me" (bugs.md Bug 141). 1:1 bundles carry it.

            return PendingGroupRecipient(
                publicKey:              recipientMaterial,
                quantumMaterial:        quantumMaterial,
                contactPrekey:          contactPrekey ?? lastResortPrekey,
                contactPrekeyIsLastResort: lastResortPrekey != nil,
                pendingBatch:           pendingBatch,
                realShardOperations:    realOps,
                prefixesEphemeralSignature: memberVersion.isAtLeast(.prefixedSenderSignatureCapable),
                pairing:             self.pairingSlotKeys(for: contact)
            )
        }

        // ── Shared per-field tiers across every member in this send ──
        let opsTier = ShardPadding.tier(for: pending.map { $0.realShardOperations.count }.max() ?? 0)

        // ── Pass 2: pad every member — including fully-ineligible ones — to those tiers ──
        let recipients: [GroupRecipient] = pending.map { p in
            GroupRecipient(
                publicKey:              p.publicKey,
                quantumMaterial:        p.quantumMaterial,
                contactPrekey:          p.contactPrekey,
                contactPrekeyIsLastResort: p.contactPrekeyIsLastResort,
                pendingBatch:           p.pendingBatch,
                shardOperations:        Self.paddedShardOperations(p.realShardOperations, to: opsTier),
                prefixesEphemeralSignature: p.prefixesEphemeralSignature,
                pairing:             p.pairing
            )
        }

        let sent: SentBundle
        if streams {
            let parts = try output.streamedParts(basket)
            guard let message = parts.message else { throw Errors.messageHasNoData }
            try Manager.Crypto().sealStreamed(
                sealedPayload: OccultaBundle.SealedPayload(message: message, appVersion: Bundle.main.appVersion),
                groupID: groupID, recipients: recipients, files: parts.files
            )
            sent = SentBundle(data: nil, layout: .streamed)
        } else {
            let bundle = try Manager.Crypto().seal(
                message:    try WireHandle.encode(basket: basket),
                groupID:    groupID,
                recipients: recipients
            )
            sent = try output.deliver(try bundle.encoded(version: .v4))
        }

        // Delivered: the keys it used are spent whether or not the save below succeeds (Bug 205).
        sendCompleted = true

        if prekeyConsumed {
            try self.saveSend()
        }

        return sent
    }

    /// Pad `real` with filler `ShardOperation`s (`kind: .unsupported`, already
    /// silently ignored by `ShardCustodyManager.handleInbound`'s dispatch) up to
    /// `tier` entries. Filler carries a plausibly-sized `SignedAttribute` — real
    /// `.shard` attributes are already near-constant size (fixed label, fixed-length
    /// share, near-constant signature) — so filler and real entries aren't
    /// distinguishable by size within the array.
    ///
    /// **Every optional member of a real op has to be filled here, not omitted.** This is
    /// tier padding's blind spot: it equalises the op *count* per recipient, and the sealed
    /// payload's length then still varies with what those ops contain. `entryID` is ~50
    /// encoded bytes, so a filler missing it is a keyless per-recipient distinguisher in a
    /// bundle whose `wrappedPayload` lengths are cleartext. (`attestation` no longer exists
    /// as a field to worry about here — `bugs.md` Bug 125 removed it from the wire format
    /// entirely.)
    private static func paddedShardOperations(
        _ real: [OccultaBundle.ShardOperation],
        to tier: Int
    ) -> [OccultaBundle.ShardOperation] {
        var padded = real
        while padded.count < tier { padded.append(Self.fillerShardOperation()) }
        return padded
    }

    /// Pads a custody manifest with random IDs to at least `custodyManifestFloor` entries, then to
    /// the next doubling tier. Each of an owner's depths with a backup sends us its own piece, so
    /// the number of IDs, which the ciphertext length shows, would tell how many of the owner's
    /// depths have one (`bugs.md` Bug 162). It would also tell apart a contact we hold nothing for.
    ///
    /// The receiver needs nothing to strip them: every owner build since manifests began (1.7.0)
    /// only looks up the IDs it queued or watches, so an ID it never sent is ignored. A random
    /// UUID encodes to the same size as a real one.
    ///
    /// Not `private`: `CustodyManifestPaddingTests` checks the sizes.
    static func paddedCustodyManifest(_ real: [UUID]) -> [UUID] {
        let target = max(Self.custodyManifestFloor, ShardPadding.tier(for: real.count))
        return real + (0..<(target - real.count)).map { _ in UUID() }
    }

    /// One ID per possible depth, so every owner's backup-key pieces fit under it.
    static let custodyManifestFloor = AppLayerConfig.maxDepthCount

    /// Not `private`: `ShardOperationPaddingTests` encodes this against a real handback op
    /// to catch the next field that gets added to one and not the other.
    ///
    /// One residual it does not close, far below the size a mismatched field would be.
    /// `kind` is `.unsupported` (11 bytes) against a real `.handback` (8) or `.distribute`
    /// (10), and that spelling is load-bearing — it is what makes the receiver skip the op.
    /// And a real `.replace` carries an `attributeID` no other op has; matching it would
    /// mean giving filler one too, which would make filler the outlier against the far more
    /// common `.distribute`.
    static func fillerShardOperation() -> OccultaBundle.ShardOperation {
        let filler = SignedAttribute(
            // The same label as a real piece, so the two are the same size.
            label:     SignedAttribute.backupKeyPieceLabel,
            value:     Data((0..<33).map { _ in UInt8.random(in: .min ... .max) }),
            category:  .shard,
            signature: Data((0..<72).map { _ in UInt8.random(in: .min ... .max) }),
            // Real `.shard` attributes always carry one; nil here is a ~50-byte tell.
            entryID:   UUID()
        )
        return OccultaBundle.ShardOperation(kind: .unsupported, attribute: filler)
    }
}

// MARK: - Shard bundle helpers

extension ContactManager {

    /// Contacts eligible to be SSS trustees — those with ML-KEM key material.
    ///
    /// Only UWB-exchanged contacts carry ML-KEM material. Bluetooth-only contacts
    /// are excluded; shard bundles require the hybrid session key for HNDL protection.
    func fetchTrusteeEligibleContacts() throws -> [Contact.Profile] {
        try self.fetchAllContacts().filter { contact in
            guard let key = contact.currentKey else {
                return false
            }
            return key.quantumKeyMaterialEncrypted != nil
        }
    }

    /// Decrypt a contact's stored key record and return the P-256 recipient material
    /// and ML-KEM quantum key material (if present).
    ///
    /// - `requireQuantum`: when `true`, throws `trusteeLacksQuantumMaterial` if the
    ///   contact has no quantum key material. Shard mode always passes `true`.
    fileprivate func resolveKeyMaterial(for contact: Contact.Profile, requireQuantum: Bool = false) throws -> (recipientMaterial: Data, quantumMaterial: QuantumKeyMaterial?) {
        let cryptoOps = Manager.Crypto()
        
        guard
            let keyRecord         = contact.currentKey,
            let recipientMaterial = try? cryptoOps.decrypt(data: keyRecord.material),
            recipientMaterial.count == 65
        else { throw Errors.contactHasNoKeys }

        let quantumMaterial: QuantumKeyMaterial?
        
        if let encrypted = keyRecord.quantumKeyMaterialEncrypted,
           let decrypted = try? cryptoOps.decrypt(data: encrypted) {
            quantumMaterial = try? JSONDecoder().decode(QuantumKeyMaterial.self, from: decrypted)
        } else {
            quantumMaterial = nil
        }

        if requireQuantum, quantumMaterial == nil {
            throw Errors.trusteeLacksQuantumMaterial
        }
        return (recipientMaterial, quantumMaterial)
    }
}

// MARK: - v3fs bundle decryption

extension ContactManager {
    /// The exchange secrets a send to `contact` seals with: a card conversation's own, held in its state, and otherwise the
    /// pairing's from the contact's current key. What `encryptBundle` and `sendCardBundle` read, so the indicator reads the
    /// same.
    func quantumMaterialForSend(to contact: Contact.Profile) -> QuantumKeyMaterial? {
        switch contact.cardState {
        case .conversation(_, _, _, _, let held, _, _): return held
        case .empty:                                    return try? self.resolveKeyMaterial(for: contact).quantumMaterial
        default:                                        return nil
        }
    }

    /// Whether a batch of ours for `sender` carries ML-KEM halves: this phone has ML-KEM and the pairing holds exchange
    /// secrets (`PQ_FORWARD_SECRECY.md` §7.1). Nothing about the contact's build or the Secure Mode depth is in it.
    ///
    /// A card conversation holds its secrets in its state and has no key row, so they are read there, as
    /// `quantumMaterialForSend` reads them for the send (§7.3; Bug 248).
    fileprivate func issuesHalves(to sender: Contact.Profile, using cryptoOps: Manager.Crypto) -> Bool {
        if case .conversation(_, _, _, _, let held, _, _) = sender.cardState {
            return Self.canSealKEM(quantumMaterial: held)
        }
        return Self.canSealKEM(quantumMaterial: try? self.resolveQuantumMaterial(for: sender, using: cryptoOps))
    }

    /// Resolves the sender's ML-KEM quantum key material for hybrid session key derivation.
    ///
    /// Only called for `.forwardSecret` and `.longTermFallback` modes — the two paths
    /// that fold quantum material into the session key. NoPQ modes never call this.
    ///
    /// - Throws: `quantumKeyMaterialCorrupted` if the stored ciphertext exists but
    ///   cannot be decoded. A missing field (`nil`) is not an error — it simply means
    ///   no quantum material was exchanged and classical derivation should be used.
    fileprivate func resolveQuantumMaterial(
        for sender: Contact.Profile,
        using cryptoOps: Manager.Crypto
    ) throws -> QuantumKeyMaterial? {
        let validKey = sender.currentKey
        guard
            let enc       = validKey?.quantumKeyMaterialEncrypted,
            let decrypted = try? cryptoOps.decrypt(data: enc)
        else { return nil }

        do {
            #if DEBUG
            debugPrint("Opening bundle using quantum material to derive session key...")
            #endif
            return try JSONDecoder().decode(QuantumKeyMaterial.self, from: decrypted)
        } catch {
            throw Errors.quantumKeyMaterialCorrupted
        }
    }
}
 
extension ContactManager {

    /// Resolve the wire format version to use when sending to a contact.
    /// Reads the encrypted `maxBundleVersion` byte and maps it back to a `Version`.
    /// The three distinguishable states of `Contact.Profile.maxBundleVersion`.
    ///
    /// `resolveTargetVersion` flattens `.unrecorded` and `.unreadable` into `.v3fs`, which is
    /// right for send-path callers — they want a tier, not its provenance. The signature gate
    /// in `openGroup`, the high-water mark in `updateMaxVersion`, and the group-eligibility
    /// message all need the distinction; Bug 80 existed because it was not available to them.
    enum BundleVersionState {
        /// No bundle has ever been received from this contact.
        case unrecorded
        /// A tier was recorded and still decrypts.
        case readable(OccultaBundle.Version)
        /// A tier was recorded but was stranded by a key rotation and cannot be read.
        case unreadable
    }

    /// One decrypt, all three answers. Every caller below is built on this so that asking
    /// "which tier?" and "was it readable?" costs a single Secure Enclave round trip rather
    /// than one each — `Manager.Crypto` re-derives the hybrid key on every `decrypt` call.
    private static func bundleVersionState(
        for contact: Contact.Profile,
        decrypting decrypt: (Data) -> Data?
    ) -> BundleVersionState {
        guard let encoded = contact.maxBundleVersion else { return .unrecorded }
        guard let raw = decrypt(encoded), let byte = raw.first else { return .unreadable }
        if let known = WireHandle.byteToVersion(byte) { return .readable(known) }

        // A byte we cannot map is either newer than this build or junk, and the two must not
        // be treated alike. Mapping both to `.v3fs` — as this did until 2026-08-12 — reads
        // "newer than I understand" as "older than everything", which fails *open* on the
        // signature gate in `openGroup`: a contact whose build post-dates ours is recorded as
        // unable to sign, so an unsigned forward-secret bundle from them is accepted.
        //
        // Above the highest byte we know means a newer build, so assume our own top tier. That
        // is right for every consumer, not just the gate: the send paths pick our newest format
        // for them, and group eligibility says yes — both correct for a contact ahead of us. It
        // also gives the `updateMaxVersion` high-water mark a real floor, so a later low claim
        // cannot walk the tier back down.
        //
        // Below it, an unmappable byte is legacy or corrupt, not future, and stays at the floor.
        // `WireHandle.byteToVersion` deliberately keeps returning nil for both — only the
        // interpretation lives here.
        return .readable(byte > OccultaBundle.Version.highestKnownWireByte
                         ? OccultaBundle.Version.mostCapable
                         : .v3fs)
    }

    static func bundleVersionState(for contact: Contact.Profile, using crypto: Manager.Crypto) -> BundleVersionState {
        Self.bundleVersionState(for: contact) { try? crypto.decrypt(data: $0) }
    }

    /// Key-taking variant, for callers classifying many contacts in one pass — derive once,
    /// pass the same key to every call. Mirrors `Contact.Profile.isVisible(atDepth:usingKey:)`.
    static func bundleVersionState(for contact: Contact.Profile, using key: SymmetricKey) -> BundleVersionState {
        Self.bundleVersionState(for: contact) { $0.decrypt(using: key) }
    }

    static func resolveTargetVersion(for contact: Contact.Profile, using crypto: Manager.Crypto) -> OccultaBundle.Version {
        guard case .readable(let version) = Self.bundleVersionState(for: contact, using: crypto) else {
            return .v3fs
        }
        return version
    }

    private func verifyConsistency(for bundle: OccultaBundle) throws {
        guard bundle.version == .v3fs || bundle.version == .v4 || bundle.version == .streamedBodyCapable else {
            throw Errors.unsupportedBundleVersion
        }
        // Defence-in-depth: never touch a bundle whose version or mode was
        // produced by a future build we don't understand. `Version`/`Mode` both
        // decode unknown raw values to `.unsupported` — see OccultaBundle.swift.
        guard bundle.secrecy.mode != .unsupported else { throw OccultaBundle.BundleError.unsupportedMode }
    }
    
    private func identifyOwner(for bundle: OccultaBundle, body: BundleBody? = nil) throws -> Contact.Profile {
        try self.verifyConsistency(for: bundle)
        
        let cryptoOps     = Manager.Crypto()
        
        let contacts = try self.fetchAllContacts()
        var sender: Contact.Profile?
        var cardHolders: [Contact.Profile] = []
 
        let localKey = try? Manager.Ambient.keyManager.createHybridLocalEncryptionKey()

        // A pairing's routing tag names its contact outright (Bug 196): a file of the new form is not matched by identity, and an
        // old-form file is not matched to a pairing that holds a routing key. Routing tags are checked for every contact first,
        // so a twin that holds the same identity key can't take a file whose routing tag belongs to another.
        if let tagged = contacts.first(where: { self.bundleCarriesRoutingTag(of: $0, in: bundle) }) {
            return tagged
        }

        for contact in contacts {
            if
                self.acceptsOldForm(from: contact),
                let keyRecord = contact.currentKey,
                let pubKey    = try? cryptoOps.decrypt(data: keyRecord.material),
                contact.isLikelySender(of: bundle, contactPublicKey: pubKey)
            {
                sender = contact
                
                break
            }

            // A card conversation's sender is the peer's card agreement key (SPEC §6.6 step 2).
            if
                let localKey,
                let cardKey = self.cardPeerAgreementKey(of: contact, using: localKey),
                contact.isLikelySender(of: bundle, contactPublicKey: cardKey)
            {
                cardHolders.append(contact)
            }
        }

        if sender == nil, !cardHolders.isEmpty { sender = self.cardHolder(among: cardHolders, of: bundle) }

        // No match: the bundle may redeem one of our issued cards (SPEC §6.6 step 4), at every depth.
        if sender == nil { sender = try self.redeemCard(for: bundle, body: body) }

        guard let sender else { throw Errors.noPublicKeyToEncryptWith }
        
        return sender
    }
    
    /// The contact a card conversation's bundle is for, when more than one holds the same peer card key: the same
    /// card imported at two depths (the same-card check skips a contact hidden at the current depth, SPEC §6.3).
    /// Only one of them holds the keys the peer seals to, so the one a slot's `prekeyID` names is it. Read from the
    /// record, so nothing is consumed. A long-term slot names no prekey: then the first.
    private func cardHolder(among holders: [Contact.Profile], of bundle: OccultaBundle) -> Contact.Profile {
        guard holders.count > 1 else { return holders[0] }
        let prekeyIDs = (bundle.group?.recipients ?? []).compactMap(\.secrecyContext.prekeyID)
        let bookkeeper = PrekeyBookkeeper()
        return holders.first { holder in
            guard let record = try? self.prekeyRecord(for: holder) else { return false }
            return prekeyIDs.contains { bookkeeper.blob(forPrekeyID: $0, in: record) != nil }
        } ?? holders[0]
    }

    func identifyOwner(of bundle: OccultaBundle, body: BundleBody? = nil) throws -> String? {
        let sender = try self.identifyOwner(for: bundle, body: body)
        
        return sender.identifier
    }
    /// Decrypt a v3fs bundle and return the plaintext message bytes.
    ///
    /// Regular message path. For identity-challenge traffic the caller needs
    /// the full `SealedPayload` so it can route on `identityChallenge` — use
    /// ``decryptSealed(bundle:)`` instead.
    func decrypt(bundle: OccultaBundle) throws -> (plaintext: Data, ownerID: String) {
        let (sealed, ownerID) = try self.decryptSealed(bundle: bundle)
        return (sealed.message, ownerID)
    }

    /// Decrypt a v3fs bundle and return the full decoded ``SealedPayload``.
    ///
    /// Needed by the identity-challenge routing hook in `OccultaApp`, which
    /// inspects `identityChallenge` to decide whether to hand the bundle to
    /// the basket pipeline or to the `IdentityChallenge.Coordinator`.
    func decryptSealed(bundle: OccultaBundle) throws -> (sealed: OccultaBundle.SealedPayload, ownerID: String) {
        try self.verifyConsistency(for: bundle)
        guard bundle.secrecy.mode != .group else { throw OccultaBundle.BundleError.unsupportedMode }

        let cryptoOps     = Manager.Crypto()

        // ── 1. Identify sender by fingerprint ───────────────────────────
        let sender  = try self.identifyOwner(for: bundle)
        let prekeys = try self.senderPrekeys(for: sender)

        // ── 2. Key derivation + open ─────────────────────────────────────
        #if DEBUG
        debugPrint("Opening message, using mode: \(bundle.secrecy.mode)")
        #endif

        let quantumMaterial = try self.resolveQuantumMaterial(mode: bundle.secrecy.mode, for: sender, using: cryptoOps)
        let senderPublicKey = try self.resolveSenderPublicKey(for: sender, using: cryptoOps)

        let (sessionKey, used) = try cryptoOps.deriveInboundKey(
            secrecy: bundle.secrecy,
            senderContactID: sender.identifier,
            senderPublicKey: senderPublicKey,
            quantumMaterial: quantumMaterial,
            prekeys: prekeys
        )
        // A last-resort key is only ever sealed to in group format, where the sender's ephemeral signature
        // authenticates it (prekey continuity §3.1). A single-recipient bundle naming one is no bundle of a sender's.
        if case .lastResort = used { throw Manager.Crypto.EncryptionError.keyDerivationFailed }
        let payloadData = try cryptoOps.open(bundle, using: sessionKey)

        // ── 3. Consume the prekey ────────────────────────────────────────
        // Now, before anything below can reject the bundle: the key has done its work, and a
        // rejection must not leave it alive (§2.2). `SenderPrekeys` saves the record at once.
        if let consumable = used.consumable {
            #if DEBUG
            debugPrint("Opened bundle using prekey = \(consumable), consuming key...")
            #endif
            prekeys.consume(prekeyID: consumable.id, contactID: consumable.contactID)
        }

        // ── 4. Decode, update capability, store inbound batch ────────────
        var decodedPayload = try self.decodePayload(payloadData, version: bundle.version)
        #if DEBUG
        debugPrint("Contact's reported app version: \(decodedPayload.appVersion ?? "nil"), bundle wire version: \(bundle.version), maps to: \(OccultaBundle.Version.max(forAppVersion: decodedPayload.appVersion ?? ""))")
        #endif
        try self.updateMaxVersion(from: decodedPayload.appVersion, for: sender, using: cryptoOps)
        #if DEBUG
        debugPrint("Stored maxBundleVersion for contact now resolves to: \(Self.resolveTargetVersion(for: sender, using: cryptoOps))")
        #endif
        try self.acceptInboundBatch(decodedPayload.prekeyBatch, openedWith: used, into: prekeys)

        // Shard-protocol content requires forward secrecy. If this bundle used the
        // long-term-key fallback path, treat any shard-protocol fields as
        // untrusted/unexpected and drop them here — regardless of what the sender
        // claims — rather than relying on the sender to have gated correctly.
        if bundle.secrecy.mode == .longTermFallback || bundle.secrecy.mode == .longTermNoPQ {
            decodedPayload = Self.withoutShardContent(decodedPayload)
        }

        // ── 5. A new batch if the sender is out of our keys ──────────────
        // After every check that can throw (`bugs.md` Bug 159). Clearing the pending batch is no
        // longer here: using a key from it already did, at consumption (Bug 157).
        //
        // Not for an identity challenge or response. An older contact seals those with the long-term key
        // whatever keys of ours they hold, so it says nothing about their stock, and the batch would replace
        // keys they haven't used (`bugs.md` Bug 155). A contact at `.bodyDigestCapable` sends them in group
        // format, where a long-term slot does mean they're out, and `openGroup` makes the batch.
        if decodedPayload.identityChallenge == nil {
            try self.replenish(after: used, into: prekeys, issuingHalves: self.issuesHalves(to: sender, using: cryptoOps))
        }

        // ── 6. Persist ───────────────────────────────────────────────────
        // Also the sweep on receipt, now that the bundle has passed every check, and a consume-time save that failed.
        try self.save(prekeys, for: sender)

        #if DEBUG
        // Identifier prefix, not the decrypted name. Enough to correlate lines about the same
        // contact across a session, without putting a plaintext name in the console — the
        // identifier is already ciphertext and is never decrypted here.
        debugPrint("Saved after decrypt. Inbound prekeys now: \(prekeys.record.inboundBatches.reduce(0) { $0 + $1.keys.count }), sender: \(sender.identifier.prefix(12))…, pending batch: \(PrekeyBookkeeper().hasPendingBatch(prekeys.record))")
        #endif

        return (decodedPayload, sender.identifier)
    }
}

// MARK: - Decrypt helpers (private)

extension ContactManager {

    /// `payload` without its piece operations and custody manifest, for a bundle that mustn't carry them.
    static func withoutShardContent(_ payload: OccultaBundle.SealedPayload) -> OccultaBundle.SealedPayload {
        OccultaBundle.SealedPayload(
            message:           payload.message,
            prekeyBatch:       payload.prekeyBatch,
            identityChallenge: payload.identityChallenge,
            appVersion:        payload.appVersion,
            senderProof:       payload.senderProof,
            groupID:           payload.groupID
        )
    }

    /// The custody manifest `payload` carries for this recipient, or `nil` for "skip verification" (see the comment
    /// where `openGroup` calls this). `custodyManifestCount` is the sender's number, decoded as an `Int` with no range
    /// check, and `prefix(_:)` traps on a negative one (`bugs.md` Bug 175). A negative count is treated as not
    /// attempted, not as an empty list: an empty one is the "sender holds none of yours" signal.
    static func receivedManifest(_ payload: OccultaBundle.RecipientPayload, isFallback: Bool) -> [UUID]? {
        guard !isFallback, payload.shardMetadataAttempted, payload.custodyManifestCount >= 0 else { return nil }
        return Array(payload.custodyManifest.prefix(payload.custodyManifestCount))
    }

    private func resolveSenderPublicKey(for sender: Contact.Profile, using cryptoOps: Manager.Crypto) throws -> Data {
        guard
            let keyRecord = sender.currentKey,
            let decrypted = try cryptoOps.decrypt(data: keyRecord.material)
        else { throw Errors.decryptionFailed }
        return decrypted
    }

    private func resolveQuantumMaterial(
        mode: OccultaBundle.Mode,
        for sender: Contact.Profile,
        using cryptoOps: Manager.Crypto
    ) throws -> QuantumKeyMaterial? {
        switch mode {
        case .forwardSecret, .longTermFallback:
            return try self.resolveQuantumMaterial(for: sender, using: cryptoOps)
        default:
            return nil
        }
    }

    private func decodePayload(_ data: Data, version: OccultaBundle.Version) throws -> OccultaBundle.SealedPayload {
        if version == .v4 {
            return try WireHandle.decode(payload: data)
        } else {
            return try BoundedJSON.decode(OccultaBundle.SealedPayload.self, from: data)
        }
    }

    /// Records the sender's capability tier as a **high-water mark** — it may rise, never fall.
    ///
    /// `appVersion` comes from the sealed payload, so it is authenticated only by the session
    /// key. In FS mode that key carries no sender identity (finding #8,
    /// SecurityReview2026-07-24), so whoever can build an FS bundle can also choose this value.
    /// Overwriting unconditionally — as this did until 2026-08-12 — made the
    /// `senderEphemeralSignature` gate in `openGroup` bypassable in two messages: claim an old
    /// `appVersion` in a signed bundle to lower the recorded tier, then send an unsigned one
    /// and watch the gate skip. Capability reflects an installed build and only moves upward in
    /// practice, so refusing to lower it costs nothing real and closes that path.
    ///
    /// A **stranded** marker (present, unreadable) is treated as the top tier rather than as
    /// unknown. `resolveTargetVersion` would report `.v3fs` for it, which any claim clears —
    /// letting an attacker convert "we cannot prove they are incapable" into a recorded "they
    /// are incapable" and reopen the gate. The cost is that a genuinely pre-1.10.0 contact
    /// whose marker was stranded stays gated until they update; that is the same interop trade
    /// the fail-closed check in `openGroup` makes, kept consistent here so the two cannot
    /// disagree.
    /// Not `private` so the high-water-mark rule can be unit tested directly; it is the
    /// security-relevant half of this function and asserting it through a full bundle round
    /// trip would test the transport more than the rule.
    func updateMaxVersion(from appVersion: String?, for sender: Contact.Profile, using cryptoOps: Manager.Crypto) throws {
        guard let appVersion else { return }
        let maxVersion = OccultaBundle.Version.max(forAppVersion: appVersion)
        guard let byte = maxVersion.wireByte else { return }

        // The floor is what makes this a high-water mark: a claim below it is ignored, so a
        // contact's recorded tier can rise but never fall.
        //
        // `.unreadable` pinning the floor at `.senderSignatureCapable` is Bug 81's mechanism,
        // and it is easy to read as unrelated. A stranded marker means we cannot know whether
        // this contact signs, so `openGroup`'s gate rejects their unsigned FS bundles; letting a
        // *claimed* low version overwrite the stranded marker would reopen Bug 80, since an
        // attacker could then claim 1.9.0 to switch the requirement off. The consequence is that
        // a genuine 1.9.x contact can never clear this floor, so their marker stays stranded and
        // they stay blocked — permanently, and with no action available to either side until
        // they reach 1.10.0. That is one decision, not two: the thing that keeps Bug 80 closed
        // is the same thing that keeps Bug 81 open.
        //
        // Pinned to the tier the gate keys off, deliberately, not to the newest tier. Raising it
        // as tiers are added would widen Bug 81 to every version below the new top.
        //
        // See also Bug 83: monotonicity is safe for capability decisions but not for decisions
        // that change what we put on the wire.
        let floor: OccultaBundle.Version
        switch Self.bundleVersionState(for: sender, using: cryptoOps) {
        case .unreadable:            floor = .senderSignatureCapable
        case .readable(let current): floor = current
        case .unrecorded:            floor = .v3fs
        }

        guard maxVersion.isAtLeast(floor) else { return }

        sender.maxBundleVersion = try cryptoOps.encrypt(data: Data([byte]))
    }
}

// MARK: - Group bundle decryption

extension ContactManager {

    /// The single decrypt entry point for all inbound bundles with `secrecy.mode == .group`.
    ///
    /// This handles every bundle type sent by ≥ 1.9.0 contacts: basket messages, shard
    /// operations, custody manifests, and identity challenge envelopes. The caller
    /// (`buildOwnedBasket`) dispatches to this function whenever `bundle.group != nil`,
    /// then inspects `sealed` to route identity challenges, shard/custody ops, and the
    /// empty-message sentinel before returning a basket to the UI.
    ///
    /// `groupID` in the return value comes from the decrypted `SealedPayload.groupID`,
    /// not the cleartext `GroupEnvelope`. Callers use it to locate the matching Group record.
    ///
    /// `ownerID`: pass the identifier already returned by `identifyOwner(of:)` to skip
    /// the O(contacts) fingerprint re-scan inside this method.
    ///
    /// The three `recipient*` return fields are this recipient's own shard-related
    /// content, already stripped of the fixed-size tier padding `encryptGroupBundle`
    /// applies to every recipient (real ops filtered by `kind != .unsupported`;
    /// manifest/expected-shards truncated to their real-count fields) — same
    /// nil-or-populated shape as `SealedPayload`'s own shard fields, so callers can
    /// feed either into `ShardCustodyManager.handleInbound` interchangeably.
    func openGroup(bundle: OccultaBundle, ownerID: String? = nil) throws -> (
        sealed:                   OccultaBundle.SealedPayload,
        ownerID:                  String,
        groupID:                  UUID,
        recipientShardOperations: [OccultaBundle.ShardOperation]?,
        recipientCustodyManifest: [UUID]?,
        challenge:                IdentityChallenge.Authenticated?
    ) {
        let opened = try self.openGroup(bundle: bundle, body: .inline(bundle), ownerID: ownerID)
        return (opened.sealed, opened.ownerID, opened.groupID, opened.recipientShardOperations,
                opened.recipientCustodyManifest, opened.challenge)
    }

    /// A streamed bundle's steps 1 to 6 (`STREAMING_SPEC.md` §5.2): parse the header and sections, identify the
    /// sender, open our slot, check the digest (pass 1) and the header, and open the manifest, with every
    /// check `openGroup` runs on it. Returns the body, whose file stays open, and the opening.
    ///
    /// Nothing here reads the depth. A failure before the header check has recorded no prekey as used.
    func openStreamedBundle(_ reader: NoCacheFile.Reader) async throws -> (body: StreamedBody, opened: GroupOpening) {
        let body = try StreamedBody(reader: reader)

        // Pass 1 off the main thread: hashing the stream is the one step that reads all of it. The slot check
        // below finds the digest already made.
        _ = try await Task.detached(priority: .userInitiated) { try body.digest() }.value

        let ownerID = try self.identifyOwner(of: body.bundle, body: .streamed(body))
        let opened  = try self.openGroup(bundle: body.bundle, body: .streamed(body), ownerID: ownerID)
        return (body, opened)
    }

    /// What `openGroup` returns, with the body's cursor for the streamed layout.
    struct GroupOpening {
        let sealed:                   OccultaBundle.SealedPayload
        let ownerID:                  String
        let groupID:                  UUID
        let recipientShardOperations: [OccultaBundle.ShardOperation]?
        let recipientCustodyManifest: [UUID]?
        let challenge:                IdentityChallenge.Authenticated?
        /// Where pass 2 resumes. Nil for the inline layout, whose files are in `sealed`.
        let cursor:                   StreamCursor?
    }

    /// `openGroup` for either layout. `body` is the bundle's body: `.inline(bundle)`, or the streamed one whose
    /// header is `bundle` (`STREAMING_SPEC.md` §5.2 steps 3–6). Every check below runs on the manifest, written once.
    func openGroup(bundle: OccultaBundle, body: BundleBody, ownerID: String? = nil) throws -> GroupOpening {
        guard bundle.secrecy.mode == .group, let envelope = bundle.group else {
            throw OccultaBundle.BundleError.unsupportedMode
        }

        switch envelope.version {
        case 1:
            break
        default:
            throw GroupDecryptError.unknownEnvelopeVersion
        }

        let cryptoOps     = Manager.Crypto()

        // ── 1. Identify sender ──────────────────────────────────────────
        // Skip the fingerprint scan when the caller already identified the sender.
        let sender: Contact.Profile
        if let ownerID {
            guard let found = try self.fetchContact(by: ownerID) else { throw Errors.contactNotFound }
            sender = found
        } else {
            sender = try self.identifyOwner(for: bundle, body: body)
        }
        // A pairing that can't be read may be a pair-key pairing: a caller that names the owner does not get a slot tried with
        // the identity key, as identification does not give one (Bug 196). The same error as any slot that is not ours.
        guard self.pairingIsReadable(for: sender) else { throw GroupDecryptError.recipientSlotNotFound }
        let prekeys = try self.senderPrekeys(for: sender)

        // ── 2. Resolve sender key material ─────────────────────────────
        // A card conversation's sender has the peer's card keys in place of an identity key (SPEC §3).
        let cardContext = try self.cardReceiveContext(for: sender)
        let senderPublicKey: Data
        let recipientPayload: OccultaBundle.RecipientPayload
        let used: InboundPrekeyUse
        let recipientMode: OccultaBundle.Mode
        let slotEphemeralKey: Data
        var cardOpening: CardSlotOpening?
        /// The routing tag that routed us to the slot, for a file of the pairing form (Bug 196).
        var slotRoutingTag: Data?

        // ── 3. Find our slot (by the pairing routing tag, or trial decryption) and open it ─────
        if let cardContext {
            senderPublicKey = cardContext.peerAgreementKey
            let opening = try cryptoOps.openCardSlot(
                in: bundle, blind: envelope.blind, senderContactID: sender.identifier, card: cardContext, prekeys: prekeys,
                body: body
            )
            try self.checkCardIntroduction(opening, for: sender)
            (recipientPayload, used, recipientMode, slotEphemeralKey) = (opening.payload, opening.used, opening.mode, opening.ephemeralPublicKey)
            cardOpening = opening
        } else {
            senderPublicKey = try self.resolveSenderPublicKey(for: sender, using: cryptoOps)
            let quantumMaterial = try self.resolveQuantumMaterial(for: sender, using: cryptoOps)
            let opened = try cryptoOps.openSlot(
                in: bundle,
                blind: envelope.blind,
                senderContactID: sender.identifier,
                senderPublicKey: senderPublicKey,
                quantumMaterial: quantumMaterial,
                prekeys: prekeys,
                body: body,
                pairing: self.pairingSlotKeys(for: sender)
            )
            (recipientPayload, used, recipientMode, slotEphemeralKey) = (opened.payload, opened.used, opened.mode, opened.ephemeralPublicKey)
            slotRoutingTag = opened.matchedRoutingTag
        }

        // ── 3.5. Enforce sender-ephemeral-signature once the sender is known-capable ──
        // FS mode's session key never involves the sender's long-term identity (finding
        // #8, SecurityReview2026-07-24) — senderEphemeralSignature is the actual binding
        // for that mode, verified inside findAndOpenRecipientSlot if present. Require it
        // only once this contact has previously demonstrated (via appVersion) that their
        // build produces one; older contacts can't, so their absence is accepted as before.
        //
        // Fails closed on a stranded marker (Bug 80). `resolveTargetVersion` reports `.v3fs`
        // both when a contact has never been seen and when their recorded version was
        // stranded by a pre-1.10.2 key rotation — and `.v3fs` is not
        // `senderSignatureCapable`, so a stranded marker silently skipped this check on
        // every install that had ever activated Secure Mode. Absence still accepts (a contact
        // we have genuinely never heard from cannot be assumed capable, and rejecting would
        // break first contact); unreadable-but-present now rejects, because it means we
        // cannot establish that the sender is incapable, and this check is the only thing
        // binding an FS-mode bundle to the sender's identity.
        let isFSMode = recipientMode == .forwardSecret || recipientMode == .forwardSecretNoPQ
        
        if isFSMode, recipientPayload.senderEphemeralSignature == nil {
            switch Self.bundleVersionState(for: sender, using: cryptoOps) {
            case .readable(let version) where version.isAtLeast(.senderSignatureCapable):
                // Known to sign, and did not — treat as a forgery signal.
                throw GroupDecryptError.missingSenderEphemeralSignature
            case .unreadable:
                // Capability unknowable (stranded marker). Same rejection, different cause, and
                // the caller needs to be able to tell them apart to say anything useful.
                throw GroupDecryptError.senderSignatureCapabilityUnknown
            case .readable, .unrecorded:
                break
            }
        }

        // ── 3.6. Require the body digest once the sender is known to send it ──
        // Every recipient holds the session key, so without the digest the body could be another
        // recipient's (`bugs.md` Bug 165); a matching one was checked as the slot opened. Required only from a
        // sender recorded at the tier, which only rises, so a claim can't switch it off. A stranded marker
        // accepts, unlike the signature gate above: refusing would block 1.10.2–1.11.x contacts whose marker
        // was stranded, and refusing only there would tell whether Secure Mode was used on 1.10.0/1.10.1. Their
        // first bundle from the tier repairs the marker.
        if recipientPayload.bodyDigest == nil,
           case .readable(let version) = Self.bundleVersionState(for: sender, using: cryptoOps),
           version.isAtLeast(.bodyDigestCapable) {
            throw GroupDecryptError.missingBodyDigest
        }

        #if DEBUG
        debugPrint("Opening group bundle, recipient mode: \(recipientMode), used: \(used), sender pending batch: \(PrekeyBookkeeper().hasPendingBatch(prekeys.record))")
        #endif

        // ── 5. Open shared ciphertext ────────────────────────────────────
        let sessionKey  = SymmetricKey(data: recipientPayload.sessionKey)
        let openedManifest = try body.openManifest(sessionKey: sessionKey)
        let decoded        = openedManifest.payload

        // ── 5.1. An identity challenge or response: authenticated here, or not at all ──
        // Only a 2.0.0 sender puts one in a group body (prekey continuity §3.4), so it must carry what every such
        // sender sends: the body digest, since an older sender's group bundle is exactly what a recipient would
        // rewrite (`bugs.md` Bug 165); and on a forward-secret slot, the sender's signature over its ephemeral key
        // in the prefixed form, whatever tier is recorded. Unsigned is refused here even from a contact with no tier
        // recorded, which the gate in 3.5 lets through for messages. `IdentityChallenge.Authenticated` can only be
        // built in this file, so nothing else can hand the coordinator an envelope as if it had passed these checks.
        // A card contact is refused identity challenges (SPEC §8): reject as an unrecognised sender.
        if cardOpening != nil, decoded.identityChallenge != nil { throw Errors.noPublicKeyToEncryptWith }
        let challenge: IdentityChallenge.Authenticated?
        if let identityChallenge = decoded.identityChallenge {
            guard recipientPayload.bodyDigest != nil else { throw GroupDecryptError.missingBodyDigest }
            if isFSMode {
                // The signature verified in `openRecipientSlot` against our slot's ephemeral key, in either form.
                // Once more against that key, in the prefixed form only.
                // A pair-key pairing's slot was signed by the pair signing key, so that is what it is checked against.
                let pair = slotRoutingTag == nil ? nil : self.pairingSlotKeys(for: sender)
                guard let signature = recipientPayload.senderEphemeralSignature,
                      pair.map({ $0.verifies(signature, ephemeralPublicKey: slotEphemeralKey, using: cryptoOps) })
                        ?? cryptoOps.verifySenderEphemeralSignature(
                            signature, ephemeralPublicKey: slotEphemeralKey,
                            senderPublicKey: senderPublicKey, acceptsBareForm: false
                        )
                else { throw GroupDecryptError.missingSenderEphemeralSignature }
            }
            challenge = IdentityChallenge.Authenticated(identityChallenge)
        } else {
            challenge = nil
        }

        // A body claiming a build that always sends the digest, without one, isn't from that build: it's a rewrite
        // of an older bundle. Refused before `updateMaxVersion` below reads the claim, which would otherwise let the
        // rewriter raise the sender's recorded tier and change how we send to them.
        if recipientPayload.bodyDigest == nil, let appVersion = decoded.appVersion,
           OccultaBundle.Version.max(forAppVersion: appVersion).isAtLeast(.bodyDigestCapable) {
            throw GroupDecryptError.missingBodyDigest
        }

        // ── 5.5. Verify sender proof ─────────────────────────────────────
        // Confirms the cleartext senderFingerprint / fingerprintNonce routing fields
        // were not replaced after sealing. A mismatch means a group member tampered
        // with the bundle to frame a different sender.
        if let slotRoutingTag, let routingKey = self.pairingState(for: sender).routingKey {
            // The pairing form: the proof is in the slot, keyed by the routing key, and covers the slot's routing tag.
            // `SealedPayload.senderProof` is random filler here and is not read.
            guard let slotProof = recipientPayload.slotProof,
                  RoutingKey.isValidSlotProof(slotProof, routingKey: routingKey, routingTag: slotRoutingTag, senderPublicKey: senderPublicKey)
            else { throw GroupDecryptError.senderProofMismatch }
        } else {
            guard let proof = decoded.senderProof,
                  HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: senderPublicKey, using: sessionKey) else {
                throw GroupDecryptError.senderProofMismatch
            }
        }

        // ── 6. Post-processing ────────────────────────────────────────────
        #if DEBUG
        debugPrint("Contact's reported app version: \(decoded.appVersion ?? "nil"), maps to: \(OccultaBundle.Version.max(forAppVersion: decoded.appVersion ?? ""))")
        #endif
        try self.updateMaxVersion(from: decoded.appVersion, for: sender, using: cryptoOps)
        #if DEBUG
        debugPrint("Stored maxBundleVersion for contact now resolves to: \(Self.resolveTargetVersion(for: sender, using: cryptoOps))")
        debugPrint("Recipient payload prekeyBatch present: \(recipientPayload.prekeyBatch != nil), count: \(recipientPayload.prekeyBatch?.prekeys.count ?? -1)")
        #endif
        try self.acceptInboundBatch(recipientPayload.prekeyBatch, openedWith: used, into: prekeys)
        // The card field's step, stored with the record below (SPEC §6.6 step 3).
        if let cardOpening { try self.applyCardOpening(cardOpening, to: sender) }

        // ── 6.5. A new batch if the sender is out of our keys ────────────
        // A one-time prekey is already gone — `findAndOpenRecipientSlot` consumes it the moment
        // the slot opens, and `SenderPrekeys` saves that and its bookkeeping at once (§2.2;
        // delivery of the pending batch, Bug 157). Generating stays behind every check above that
        // can throw (`bugs.md` Bug 159), so a rejected bundle can't make us issue keys.
        try self.replenish(after: used, into: prekeys, issuingHalves: self.issuesHalves(to: sender, using: cryptoOps))
        try self.save(prekeys, for: sender)

        #if DEBUG
        // Identifier prefix, not the decrypted name — see the same log on the direct path.
        debugPrint("Saved after group decrypt. Inbound prekeys now: \(prekeys.record.inboundBatches.reduce(0) { $0 + $1.keys.count }), sender: \(sender.identifier.prefix(12))…, pending batch: \(PrekeyBookkeeper().hasPendingBatch(prekeys.record))")
        #endif

        guard let groupID = decoded.groupID else { throw GroupDecryptError.missingGroupID }

        // ── 7. De-pad this recipient's shard content ──────────────────────
        // Shard-protocol content requires forward secrecy. If THIS recipient's own
        // slot used the long-term-key fallback path, treat any shard-protocol fields
        // as untrusted/unexpected and drop them here — regardless of what the sender
        // claims — rather than relying on the sender to have gated correctly.
        // A last-resort slot is treated the same: its key stays, so the bundle opens again
        // on every redelivery, and a replayed piece operation could undo a newer one (D5).
        let isFallback = recipientMode == .longTermFallback || recipientMode == .longTermNoPQ || used.isLastResort
                      || cardOpening != nil // shard content needs a verified contact (SPEC §8)
        let recipOps = isFallback ? [] : recipientPayload.shardOperations.filter { $0.kind != .unsupported }

        // custodyManifest: `custodyManifestCount == 0` is genuinely ambiguous on its
        // own — it means either "sender attempted this and found nothing" (a real
        // signal: loss detection, which must reach
        // ShardCustodyManager.processInboundManifest) or "sender never attempted this at all"
        // (ineligible member, or their vault was locked at send time — no signal was
        // intended). `shardMetadataAttempted` is the explicit flag that tells the two
        // apart (see its doc comment on RecipientPayload); a fallback slot is treated
        // as not-attempted regardless of what the sender claims, same as shardOperations
        // above. Returning `nil` means "skip verification"; a real, possibly-empty
        // array means "process it" — silently converting a real empty array to `nil`
        // here would drop that signal exactly the way this fix closes.
        let recipManifest = Self.receivedManifest(recipientPayload, isFallback: isFallback)

        // The shared payload too: a one-to-one bundle carries its piece operations and manifest there, not per
        // recipient, and the caller falls back to them. Stripping only the per-recipient fields left those applied
        // on a fallback slot (`bugs.md` Bug 164).
        return GroupOpening(
            sealed:                   isFallback ? Self.withoutShardContent(decoded) : decoded,
            ownerID:                  sender.identifier,
            groupID:                  groupID,
            recipientShardOperations: recipOps.isEmpty ? nil : recipOps,
            recipientCustodyManifest: recipManifest,
            challenge:                challenge,
            cursor:                   openedManifest.cursor
        )
    }
}

extension IdentityChallenge {
    /// An identity challenge or response that arrived in a group body and passed `openGroup`'s checks: its slot
    /// opened, the body matches the slot's digest, and a forward-secret slot carries the sender's signature in the
    /// prefixed form. `Coordinator.handleAuthenticatedChallenge` trusts it without reopening the bundle with the
    /// long-term key, so it's built nowhere but `openGroup`: the initializer is private to this file
    /// (prekey continuity §3.4).
    struct Authenticated {
        let envelope: IdentityChallengeEnvelope

        fileprivate init(_ envelope: IdentityChallengeEnvelope) {
            self.envelope = envelope
        }
    }
}
