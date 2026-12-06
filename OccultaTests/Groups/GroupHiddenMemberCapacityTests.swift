//
//  GroupHiddenMemberCapacityTests.swift
//  OccultaTests
//
//  Validation of the audit lead `group-raw-member-count-includes-hidden` (`Docs/Audit/SkillTrial2026-10-20/
//  NEEDS-VALIDATION.md`): at a deeper duress depth a group's member list can hold a contact the depth cannot see,
//  and that contact still takes one of the 32 slots.
//
//  `Group.FormV3.atCapacity` gates on the raw list, `selectedIdentifiers.count >= Group.slotCount`, seeded from
//  `Group.members(atDepth:)`, while the header's count is the visible members only. The form is a `View` and is not
//  driven here. These tests pin the state it reads: the raw list holds an invisible member, the raw count reaches
//  the limit while the visible count is below it, and the next `addMember` is refused. With that state reachable,
//  the form's orange header and blocked rows follow from its source.
//
//  The tests describe the data, not the fix. Gating the form on the visible count leaves them as they are. Purging
//  a hidden contact from deeper lists on a hide from any depth would change the first assertion of each, and these
//  would be rewritten then.
//

import Testing
import Foundation
import SwiftData
@testable import Occulta

@MainActor
@Suite("Group — hidden members at a deeper depth", .ambientTestKeyManager, .serialized)
struct GroupHiddenMemberCapacityTests {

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

    @discardableResult
    private func insertContact(in cm: ContactManager) throws -> String {
        let identifier = UUID().uuidString
        try cm.insertProfile(Contact.Profile(
            identifier: identifier, givenName: "", familyName: "", middleName: "",
            nickname: "", organizationName: "", departmentName: "", jobTitle: ""
        ))
        return identifier
    }

    /// The contact is a member of the group at depth 2, then hidden from depth 1: not depth 0, where the hide would
    /// purge it (`ContactManager.cleanUpGroupDuressMembership`). Returns the group and the hidden contact.
    private func groupWithMemberHiddenFromDepth1(in cm: ContactManager) throws -> (group: Group, hidden: String) {
        let group  = try cm.createGroup(name: "G")
        let hidden = try self.insertContact(in: cm)
        try group.addMember(hidden, atDepth: 2)

        cm.security.applyVerifyState(for: .normal(depth: 1))
        try cm.setVisibility(for: hidden, isSensitive: true)
        cm.security.applyVerifyState(for: .normal(depth: 2))

        return (group, hidden)
    }

    @Test func contactHiddenFromADuressDepth_staysInTheDeeperMemberList_whileInvisibleThere() throws {
        let cm = try self.makeContactManager()
        let (group, hidden) = try self.groupWithMemberHiddenFromDepth1(in: cm)

        let profile = try #require(try cm.fetchContact(by: hidden))

        #expect(cm.security.currentDepth == 2)
        #expect(group.members(atDepth: 2).contains(hidden))
        #expect(profile.isVisible(atDepth: 2) == false)
    }

    /// The same hide from depth 0 does purge it, which is what makes the depth-1 case the reachable one.
    @Test func theSameHideFromDepth0_purgesIt() throws {
        let cm = try self.makeContactManager()
        let group  = try cm.createGroup(name: "G")
        let hidden = try self.insertContact(in: cm)
        try group.addMember(hidden, atDepth: 2)

        try cm.setVisibility(for: hidden, isSensitive: true)

        #expect(group.members(atDepth: 2).contains(hidden) == false)
    }

    @Test func hiddenMembers_takeSlots_soTheRawCountReachesTheLimitBeforeTheVisibleCount() throws {
        let cm = try self.makeContactManager()
        let (group, hidden) = try self.groupWithMemberHiddenFromDepth1(in: cm)

        // The rest of the 32 slots, filled with contacts the depth can see.
        for _ in 0..<(Group.slotCount - 1) {
            try group.addMember(try self.insertContact(in: cm), atDepth: 2)
        }

        let raw     = group.members(atDepth: 2)
        let visible = try raw.filter { try #require(try cm.fetchContact(by: $0)).isVisible(atDepth: 2) }

        // What `Group.FormV3.atCapacity` compares with the limit, and what its header prints.
        #expect(raw.count >= Group.slotCount)
        #expect(visible.count == Group.slotCount - 1)
        #expect(visible.contains(hidden) == false)

        // A visible contact cannot be added, though the screen could only ever show 31 members.
        #expect(throws: GroupError.capacityExceeded) {
            try group.addMember(try self.insertContact(in: cm), atDepth: 2)
        }
    }
}
