//
//  TrustSectionTests.swift
//  OccultaTests
//
//  The scenario list's grouping, as data: which section each scenario is in, in what order, and what the
//  contact-detail list keeps. Nothing here takes a depth, a contact or a view: the sections are the same at every
//  depth because there is nothing in them that could differ.
//

import Testing
@testable import Occulta

@MainActor
@Suite("Trust Check — scenarios grouped by urgency")
struct TrustSectionTests {

    /// What the Contacts tab offers: every scenario the build offers.
    private var offered: [TrustScenario] { TrustScenario.offered(forContactIn: nil) }

    @Test("The sections, their headers and their rows are in the approved order")
    func fixedOrder() {
        #expect(TrustSection.allCases.map(\.header) == ["Act now", "Not sure about someone", "Other problems"])
        #expect(TrustSection.actNow.scenarios == [.lostPhone, .suspiciousMessage, .newPhone])
        #expect(TrustSection.notSure.scenarios == [.notVerified, .strangerCard])
        #expect(TrustSection.otherProblems.scenarios == [.fileWontOpen, .signedText, .other])
        #expect(TrustSection.settingHeader == "Setting")
    }

    @Test("Every scenario's section is the one that lists it", arguments: TrustScenario.allCases)
    func sectionMatchesListing(_ scenario: TrustScenario) {
        #expect(TrustSection.allCases.filter { $0.scenarios.contains(scenario) } == [scenario.section])
    }

    @Test("Every offered scenario is in exactly one section, and nothing else is")
    func everyOfferedScenarioOnce() {
        let listed = TrustSection.groups(of: self.offered).flatMap(\.scenarios)

        #expect(listed.count == Set(listed).count)
        #expect(Set(listed) == Set(self.offered))
    }

    @Test("The top level lists the three sections in order")
    func topLevel() {
        let groups = TrustSection.groups(of: self.offered)

        #expect(groups.map(\.section) == [.actNow, .notSure, .otherProblems])
        #expect(groups[0].scenarios == [.lostPhone, .suspiciousMessage, .newPhone])
        #expect(groups[1].scenarios == [.notVerified, .strangerCard])
    }

    @Test("The signed-text scenario is listed only when it is offered")
    func signedTextOnlyWhenOffered() {
        let listed = TrustSection.groups(of: self.offered).flatMap(\.scenarios)

        #expect(listed.contains(.signedText) == TrustScenario.signedText.isOffered)

        // Whatever the build, a list that leaves it out leaves it out of every section.
        let without = TrustSection.groups(of: TrustScenario.allCases.filter { $0 != .signedText })
        #expect(!without.flatMap(\.scenarios).contains(.signedText))
        #expect(without.last?.scenarios == [.fileWontOpen, .other])
    }

    @Test("Contact detail keeps only the scenarios that apply to the contact, and no empty section")
    func contactDetail() {
        for status in [VerificationStatus.verified, .unverified, .pending] {
            let applicable = TrustScenario.offered(forContactIn: status)
            let groups = TrustSection.groups(of: applicable)

            #expect(Set(groups.flatMap(\.scenarios)) == Set(applicable), "\(status)")
            #expect(groups.allSatisfy { !$0.scenarios.isEmpty }, "\(status)")
            #expect(!groups.contains { $0.section == .otherProblems }, "\(status)")
        }

        let verified = TrustSection.groups(of: TrustScenario.offered(forContactIn: .verified))
        #expect(verified == [TrustSection.Group(section: .actNow, scenarios: [.lostPhone, .suspiciousMessage, .newPhone])])

        let unverified = TrustSection.groups(of: TrustScenario.offered(forContactIn: .unverified))
        #expect(unverified == [
            TrustSection.Group(section: .actNow, scenarios: [.lostPhone, .suspiciousMessage, .newPhone]),
            TrustSection.Group(section: .notSure, scenarios: [.notVerified]),
        ])
    }

    @Test("Nothing to list gives no sections")
    func empty() {
        #expect(TrustSection.groups(of: []).isEmpty)
    }
}
