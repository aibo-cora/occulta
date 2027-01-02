//
//  StoreScrubTests.swift
//  OccultaTests
//
//  `StoreScrub` on a store file with the app's schema (Bugs 210 and 229). Each test first shows that the old bytes are
//  still in the file without it, so it fails, not passes, if SwiftData ever starts scrubbing by itself.
//

import Testing
import Foundation
import SwiftData
import SQLite3

@testable import Occulta

@MainActor
@Suite("Store scrub — nothing deleted or replaced stays in the store file", .serialized, .ambientTestKeyManager)
struct StoreScrubTests {

    /// A store on disk with the app's schema, open in SwiftData for the whole test.
    private final class Store {
        let url: URL
        let container: ModelContainer
        let context: ModelContext

        init() throws {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("StoreScrubTests-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            self.url = directory.appendingPathComponent("default.store")
            self.container = try ModelContainer(
                for: OccultaApp.schema,
                configurations: ModelConfiguration(schema: OccultaApp.schema, url: self.url, cloudKitDatabase: .none)
            )
            self.context = ModelContext(self.container)
            self.context.autosaveEnabled = false
        }

        deinit { try? FileManager.default.removeItem(at: self.url.deletingLastPathComponent()) }

        /// A contact with a random record of the prekey column's real size.
        @discardableResult
        func addContact(_ identifier: String) throws -> Contact.Profile {
            let profile = Contact.Profile(
                identifier: identifier, givenName: "", familyName: "", middleName: "",
                nickname: "", organizationName: "", departmentName: "", jobTitle: ""
            )
            profile.prekeyRecordEncrypted = Self.sealedRecord()
            self.context.insert(profile)
            try self.context.save()
            return profile
        }

        static func sealedRecord() -> Data { StoreScrubTests.random(PrekeyRecordCodec.capacity + 28) }

        /// What the app did before the scrub: the WAL emptied, the free pages left.
        func checkpointOnly() { _ = self.integer("PRAGMA wal_checkpoint(TRUNCATE)") }

        func integer(_ sql: String) -> Int? {
            var database: OpaquePointer?
            defer { sqlite3_close(database) }
            guard sqlite3_open_v2(self.url.path, &database, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK else { return nil }
            var statement: OpaquePointer?
            defer { sqlite3_finalize(statement) }
            guard sqlite3_prepare_v2(database, sql, -1, &statement, nil) == SQLITE_OK, sqlite3_step(statement) == SQLITE_ROW else { return nil }
            return Int(sqlite3_column_int64(statement, 0))
        }

        var file: Data { (try? Data(contentsOf: self.url)) ?? Data() }

        /// How many of 20 pieces, one for each 4 KB of `record`, are in the store file or its WAL.
        func pieces(of record: Data) -> Int {
            let files = self.file + ((try? Data(contentsOf: URL(fileURLWithPath: self.url.path + "-wal"))) ?? Data())
            return stride(from: 2_000, to: record.count - 16, by: 4_096).filter { files.range(of: record[$0..<($0 + 16)]) != nil }.count
        }

        /// The free pages of the file, read from its free list, and how many hold any content.
        func freePages() -> (count: Int, dirty: Int) {
            let bytes = [UInt8](self.file)
            func word(_ offset: Int) -> Int { bytes[offset..<(offset + 4)].reduce(0) { $0 << 8 | Int($1) } }
            let size = word(16) >> 16
            let pages = bytes.count / size
            var (trunk, count, dirty) = (word(32), 0, 0)
            while trunk != 0 {
                let start = (trunk - 1) * size
                let leaves = word(start + 4)
                if stride(from: start + 8 + 4 * leaves, to: start + size, by: 4).contains(where: { word($0) > pages }) { dirty += 1 }
                for leaf in 0..<leaves {
                    let page = (word(start + 8 + 4 * leaf) - 1) * size
                    if bytes[page..<(page + size)].contains(where: { $0 != 0 }) { dirty += 1 }
                }
                count += 1 + leaves
                trunk = word(start)
            }
            return (count, dirty)
        }
    }

    nonisolated private static func random(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }

    // MARK: - What it removes

    @Test("A deleted contact's record is gone, the file keeps its size and SwiftData goes on working")
    func deletedRow() throws {
        let store = try Store()
        try store.addContact("kept")
        let kept = try #require(try store.context.fetch(FetchDescriptor<Contact.Profile>()).first?.prekeyRecordEncrypted)
        let contact = try store.addContact("deleted")
        let record = try #require(contact.prekeyRecordEncrypted)

        store.context.delete(contact)
        try store.context.save()
        store.checkpointOnly()
        #expect(store.pieces(of: record) > 15, "SwiftData left nothing behind: this test shows nothing")
        let (size, cookie, rows, free) = (store.file.count, store.integer("PRAGMA schema_version"),
                                          store.integer("SELECT count(*) FROM Z_MODELCACHE"), store.freePages().count)

        #expect(StoreScrub.run(at: store.url))

        #expect(store.pieces(of: record) == 0)
        #expect(store.freePages().dirty == 0)
        #expect(store.freePages().count == free)
        #expect(store.file.count == size)
        #expect(store.integer("PRAGMA schema_version") == cookie, "the header would count the scrubs")
        #expect(store.integer("SELECT count(*) FROM Z_MODELCACHE") == rows)
        #expect(store.integer("SELECT count(*) FROM pragma_integrity_check WHERE integrity_check = 'ok'") == 1)

        try store.addContact("after")
        let profiles = try ModelContext(store.container).fetch(FetchDescriptor<Contact.Profile>())
        #expect(Set(profiles.map(\.identifier)) == ["kept", "after"])
        #expect(profiles.first { $0.identifier == "kept" }?.prekeyRecordEncrypted == kept)
    }

    @Test("A record overwritten and deleted in one save is gone, which the overwrite alone doesn't do")
    func overwrittenAndDeletedInOneSave() throws {
        let store = try Store()
        let contact = try store.addContact("moved")
        let record = try #require(contact.prekeyRecordEncrypted)

        contact.prekeyRecordEncrypted = Store.sealedRecord()
        store.context.delete(contact)
        try store.context.save()
        store.checkpointOnly()
        #expect(store.pieces(of: record) > 15, "the overwrite reached the file: this test shows nothing")

        #expect(StoreScrub.run(at: store.url))
        #expect(store.pieces(of: record) == 0)
    }

    @Test("The old copy an edit leaves, with the prekeys it held, is gone")
    func replacedRecord() throws {
        let store = try Store()
        let contact = try store.addContact("edited")
        let record = try #require(contact.prekeyRecordEncrypted)

        contact.note = String(repeating: "n", count: 400)
        try store.context.save()
        contact.prekeyRecordEncrypted = Store.sealedRecord()
        try store.context.save()
        store.checkpointOnly()
        #expect(store.pieces(of: record) > 15, "the edit left no copy: this test shows nothing")

        #expect(StoreScrub.run(at: store.url))
        #expect(store.pieces(of: record) == 0)
        #expect(store.freePages().dirty == 0)
    }

    @Test("Deleting a contact through ContactManager leaves none of its record")
    func deleteContact() throws {
        let store = try Store()
        let security = Manager.Security(modelContainer: store.container, keyManager: TestKeyManager(), storeURL: store.url)
        let contacts = ContactManager(modelContainer: store.container, security: security)
        let record = try #require(try store.addContact("deleted").prekeyRecordEncrypted)
        #expect(store.pieces(of: record) > 15)

        try contacts.deleteContact(identifier: "deleted")

        #expect(store.pieces(of: record) == 0)
        #expect(store.freePages().dirty == 0)
    }

    // MARK: - How it runs

    @Test("A free list of several trunks is zeroed, a scrub with nothing to do writes nothing, and a later deletion is found")
    func longFreeList() throws {
        let store = try Store()
        // Two in three stay: Core Data shrinks a file that is mostly free at its next save, which would drop the pages.
        let contacts = try (0..<180).map { try store.addContact("\($0)") }
        contacts.prefix(60).forEach { store.context.delete($0) }
        try store.context.save()
        store.checkpointOnly()
        #expect(store.freePages().count > 1_023, "one trunk: this test shows nothing")
        #expect(store.freePages().dirty > 1_000)

        #expect(StoreScrub.run(at: store.url))
        #expect(store.freePages().dirty == 0)

        // The header's change counter would move if it wrote.
        let clean = store.file
        #expect(StoreScrub.run(at: store.url))
        #expect(store.file == clean)

        store.context.delete(try #require(contacts.last))
        try store.context.save()
        store.checkpointOnly()
        #expect(store.freePages().dirty > 0)
        #expect(StoreScrub.run(at: store.url))
        #expect(store.freePages().dirty == 0)
    }

    @Test("With a read open elsewhere it says it didn't finish, and the next run does")
    func openRead() throws {
        let store = try Store()
        let contact = try store.addContact("deleted")
        let record = try #require(contact.prekeyRecordEncrypted)
        store.context.delete(contact)
        try store.context.save()
        store.checkpointOnly()

        var reader: OpaquePointer?
        #expect(sqlite3_open_v2(store.url.path, &reader, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK)
        #expect(sqlite3_exec(reader, "BEGIN; SELECT count(*) FROM Z_MODELCACHE", nil, nil, nil) == SQLITE_OK)
        #expect(!StoreScrub.run(at: store.url))
        sqlite3_exec(reader, "COMMIT", nil, nil, nil)
        sqlite3_close(reader)

        #expect(StoreScrub.run(at: store.url))
        #expect(store.pieces(of: record) == 0)
        #expect(store.freePages().dirty == 0)
    }

    @Test("No file at the URL: nothing is done and none is made")
    func missingFile() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("no-store-\(UUID().uuidString)")
        #expect(!StoreScrub.run(at: url))
        #expect(!FileManager.default.fileExists(atPath: url.path))
    }
}
