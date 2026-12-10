//
//  CardHalvesIssuanceTests.swift
//  OccultaTests
//
//  Audit lead N1 (SecurityAudit2026-12-06): after bootstrap, card peers get ML-KEM halves by §7.1's rule like anyone
//  else, since redemption gives the conversation its exchange secrets (PQ_FORWARD_SECRECY.md §7.3, D-PQ11). The
//  batches made on the receive path decide halves with `issuesHalves`, which reads only the in-person key row, and a
//  card contact has none.
//
//  Needs an Enclave: importing and redeeming a card make prekey batches. Needs iOS 26 for ML-KEM.
//

import Testing
import Foundation
@testable import Occulta
@testable import OccultaFormats

private func enclaveAvailable() -> Bool { TestSupport.secureEnclaveAvailable() }

private func allHalved(_ batch: PrekeyRecord.OwnBatch) -> Bool {
    (batch.keys + [batch.lastResort].compactMap { $0 }).allSatisfy { $0.kemSealedSeed != nil }
}

@Suite("Audit lead N1 — card peers get ML-KEM halves after bootstrap", .serialized)
@MainActor
struct CardHalvesIssuanceTests {

    @available(iOS 26, *)
    @Test("Carol's introduction batch carries halves (precondition for the rest)", .enabled(if: enclaveAvailable()))
    func introductionBatchHasHalves() throws {
        let pair = try CardPhonePair()
        let batch = try #require(try pair.carol.record(pair.carolSide).ownBatches.first(where: \.isPending))
        #expect(allHalved(batch))
    }

    @available(iOS 26, *)
    @Test("The batch Bob makes for Carol when he redeems her card carries halves", .enabled(if: enclaveAvailable()))
    func bobsFirstBatchHasHalves() throws {
        let pair = try CardPhonePair()
        _ = try pair.redeem()

        guard case .conversation = try pair.bob.state(pair.bobSide) else {
            Issue.record("precondition: Bob holds the conversation, and with it the exchange secrets"); return
        }
        let batch = try #require(try pair.bob.record(pair.bobSide).ownBatches.first(where: \.isPending),
                                 "precondition: Bob made a batch for Carol on redemption")
        #expect(allHalved(batch), "Bob's batch for a card peer holding the exchange secrets has no ML-KEM halves")
    }

    @available(iOS 26, *)
    @Test("Carol holds Bob's keys with their halves once he replies", .enabled(if: enclaveAvailable()))
    func carolHoldsBobsHalves() throws {
        let pair = try CardPhonePair()
        try pair.converse()

        let held = try pair.carol.record(pair.carolSide).inboundBatches.flatMap(\.keys)
        #expect(!held.isEmpty, "precondition: Carol holds Bob's keys")
        #expect(held.allSatisfy { $0.kemPublicKey != nil }, "Carol's messages to Bob can't be sealed with the combiner")
    }
}
