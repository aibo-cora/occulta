//
//  StoreScrub.swift
//  Occulta
//
//  Flushes the store's write-ahead log and zeroes its free pages (`forensic-trace-avoidance.md` S2, Bugs 210 and 229).
//
//  SwiftData's own connection runs with `secure_delete = FAST`, whatever another connection sets: the setting belongs to
//  a connection and is not stored in the file. So a deleted row, or the old copy of a record whose row changed size, stays
//  on the pages it freed until something reuses them. SwiftData exposes no way to set the pragma, so this fills those pages
//  with zeros from a connection of its own, and frees them again.
//
//  Not `VACUUM`: that shrinks the file, which shows in one image that something was deleted.
//
//  Not covered: the unused end of a page that a live row reused before a scrub ran can keep old bytes, less than one
//  page's worth each. Open, needs a decision.
//

import Foundation
import SQLite3

nonisolated enum StoreScrub {

    /// A failure of one SQLite call.
    private struct Failure: Error { let code: Int32 }

    /// How long to wait for another connection's write or read to finish.
    private static let busyTimeout: Int32 = 500

    /// Empties the WAL into the store at `url`, zeroes the free pages that hold anything, and empties the WAL again. The
    /// file keeps its size and its schema. Safe while SwiftData has the store open. Does nothing if there is no file.
    ///
    /// The fill is one transaction, so a crash leaves the store as it was. Nothing is thrown: a scrub that can't run (the
    /// phone locked, no disk space, a read still open) leaves the pages for the next call, which looks at them all again.
    ///
    /// - Returns: whether the WAL is empty and no free page holds anything.
    @discardableResult
    static func run(at url: URL) -> Bool {
        var database: OpaquePointer?
        defer { sqlite3_close(database) }
        guard sqlite3_open_v2(url.path, &database, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let database else { return false }
        sqlite3_busy_timeout(database, Self.busyTimeout)

        // First, so the file read below holds what was last committed.
        let flushed = Self.checkpoint(database)
        do {
            guard try Self.zeroFreePages(of: database, fileIsCurrent: flushed) else { return flushed }
        } catch {
            sqlite3_exec(database, "ROLLBACK", nil, nil, nil)
            return false
        }
        return Self.checkpoint(database)
    }

    private static func checkpoint(_ database: OpaquePointer) -> Bool {
        sqlite3_wal_checkpoint_v2(database, nil, SQLITE_CHECKPOINT_TRUNCATE, nil, nil) == SQLITE_OK
    }

    // MARK: - Filling

    /// - Returns: whether anything was written.
    private static func zeroFreePages(of database: OpaquePointer, fileIsCurrent: Bool) throws -> Bool {
        try Self.execute("PRAGMA secure_delete = ON", on: database)
        try Self.execute("BEGIN IMMEDIATE", on: database)

        let free = try Self.integer("PRAGMA freelist_count", on: database)
        let pageSize = try Self.integer("PRAGMA page_size", on: database)
        let pageCount = try Self.integer("PRAGMA page_count", on: database)
        // Every free page when the file can't be read for which ones need it.
        let toFill = (fileIsCurrent ? Self.pagesToFill(in: database, free: free, pageSize: pageSize, pageCount: pageCount) : nil) ?? free
        guard toFill > 0 else {
            try Self.execute("ROLLBACK", on: database)
            return false
        }

        // Core Data's own table, which every store has: one of ours would raise the schema cookie in the file's header
        // twice per scrub, a count of them. The rows never outlive the transaction.
        let lastRow = try Self.integer("SELECT ifnull(max(rowid), 0) FROM Z_MODELCACHE", on: database)

        /// Inserts one row of zeros, and undoes it if the free pages didn't hold it and the file would grow.
        func insert(bytes: Int) throws -> Bool {
            try Self.execute("SAVEPOINT fill", on: database)
            try Self.execute("INSERT INTO Z_MODELCACHE (Z_CONTENT) VALUES (zeroblob(\(bytes)))", on: database)
            let fits = try Self.integer("PRAGMA page_count", on: database) <= pageCount
            if !fits { try Self.execute("ROLLBACK TO fill", on: database) }
            try Self.execute("RELEASE fill", on: database)
            return fits
        }

        // An overflow page holds its size less a 4-byte pointer, so a row of `n` times that takes `n` pages, and sometimes
        // one or two more for the table's own tree. The last free pages are taken one at a time.
        let overflow = pageSize - 4
        var step = 2048
        while true {
            let left = try Self.integer("PRAGMA freelist_count", on: database) - (free - toFill)
            guard left > 0 else { break }
            step = min(step, left)
            if step > 1 {
                if try !insert(bytes: step * overflow) { step /= 2 }
            } else if try !insert(bytes: overflow), try !insert(bytes: pageSize * 3 / 4) {
                break
            }
        }

        // `secure_delete` is on here, so this writes zeros over each page as it frees it.
        try Self.execute("DELETE FROM Z_MODELCACHE WHERE rowid > \(lastRow)", on: database)
        try Self.execute("COMMIT", on: database)
        return true
    }

    // MARK: - Finding what to fill

    /// How many pages to take from the front of the free list to reach the last one that holds anything, 0 if none does.
    /// `nil` if the file and the open transaction disagree about the list.
    ///
    /// The free list (sqlite.org/fileformat2.html, "The Freelist") is a chain of trunk pages, each listing leaf pages.
    /// SQLite takes pages from the first trunk until it is used up, so a whole trunk is filled or none of it. That keeps
    /// a store with many zeroed free pages from rewriting them all on every call.
    ///
    /// Read through SQLite's own file handle: opening and closing the file any other way would drop the locks that this
    /// process's connections hold on it (sqlite.org/howtocorrupt.html, §2.2).
    private static func pagesToFill(in database: OpaquePointer, free: Int, pageSize: Int, pageCount: Int) -> Int? {
        var file: UnsafeMutablePointer<sqlite3_file>?
        guard sqlite3_file_control(database, "main", SQLITE_FCNTL_FILE_POINTER, &file) == SQLITE_OK,
              let file, let read = file.pointee.pMethods?.pointee.xRead else { return nil }

        func page(_ number: Int) -> [UInt8]? {
            guard (1...pageCount).contains(number) else { return nil }
            var bytes = [UInt8](repeating: 0, count: pageSize)
            let status = read(file, &bytes, Int32(pageSize), sqlite3_int64((number - 1) * pageSize))
            return status == SQLITE_OK ? bytes : nil
        }
        func word(_ bytes: [UInt8], _ offset: Int) -> Int {
            bytes[offset..<(offset + 4)].reduce(0) { $0 << 8 | Int($1) }
        }

        guard let header = page(1), word(header, 36) == free else { return nil }
        var trunk = word(header, 32)
        var seen = 0
        var toFill = 0
        while trunk != 0 {
            guard let bytes = page(trunk) else { return nil }
            let leaves = word(bytes, 4)
            let end = 8 + 4 * leaves
            guard end <= pageSize, seen + 1 + leaves <= free else { return nil }

            // Past its list a trunk may hold numbers of pages it listed before: those are no content.
            var holdsContent = stride(from: end, to: pageSize, by: 4).contains { word(bytes, $0) > pageCount }
            for leaf in 0..<leaves where !holdsContent {
                guard let content = page(word(bytes, 8 + 4 * leaf)) else { return nil }
                holdsContent = content.contains { $0 != 0 }
            }
            seen += 1 + leaves
            if holdsContent { toFill = seen }
            trunk = word(bytes, 0)
        }
        return seen == free ? toFill : nil
    }

    // MARK: - SQLite

    private static func execute(_ sql: String, on database: OpaquePointer) throws {
        let status = sqlite3_exec(database, sql, nil, nil, nil)
        guard status == SQLITE_OK else { throw Failure(code: status) }
    }

    private static func integer(_ sql: String, on database: OpaquePointer) throws -> Int {
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        let prepared = sqlite3_prepare_v2(database, sql, -1, &statement, nil)
        guard prepared == SQLITE_OK else { throw Failure(code: prepared) }
        let status = sqlite3_step(statement)
        guard status == SQLITE_ROW else { throw Failure(code: status) }
        return Int(sqlite3_column_int64(statement, 0))
    }
}
