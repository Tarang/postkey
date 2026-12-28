import XCTest
@testable import Postkey

final class SpendingLimitsTests: XCTestCase {
    private func pocket(smart: Bool = false, verified: Bool = true) -> PocketConfiguration {
        PocketConfiguration(
            pocketMode: smart ? .smartAccountP256 : .standardEOA,
            pocketAddress: "0x" + String(repeating: "a", count: 40),
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil, smartAccountSaltHex: nil,
            isBackupVerified: verified, createdAt: Date(timeIntervalSince1970: 1_000_000))
    }

    func testExactCentsAndFactoryCeilings() throws {
        let amounts = try XCTUnwrap(PhoneSpendingLimits(dailyUSD: "12,5", feeUSD: "0.01", requirePrices: true))
        XCTAssertEqual(amounts.dailyUSD, "12.50")
        XCTAssertEqual(amounts.feeUSD, "0.01")
        for invalid in ["", ".", "1.", "  ", "0", "-1", "50.009", "+1", "1,000", "1,2.3", "½", "1e1", "500.01"] {
            XCTAssertNil(PhoneSpendingLimits(dailyUSD: invalid, feeUSD: "1", requirePrices: false), invalid)
        }
        XCTAssertNil(PhoneSpendingLimits(dailyUSD: "100", feeUSD: "15.01", requirePrices: false))
        XCTAssertNotNil(PhoneSpendingLimits(dailyUSD: "500.00", feeUSD: "15", requirePrices: false))
    }

    @MainActor
    func testLegacyDataAndStrictPricesSurviveRelaunch() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let wallet = pocket()
        var legacy = PersistedLocalPolicyState()
        legacy.pocketConfig = wallet
        let data = try JSONEncoder().encode(legacy)
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("requirePriceEstimates"))
        try data.write(to: url)
        let store = LocalPolicyStore(storageURL: url)
        let original = try XCTUnwrap(PhoneSpendingLimits(state: store.state))
        XCTAssertFalse(original.requirePrices)
        XCTAssertNoThrow(try store.checkRequiredPrices(estimate(spend: nil, fee: nil)))
        let lower = try XCTUnwrap(PhoneSpendingLimits(dailyUSD: "45.75", feeUSD: "2", requirePrices: true))
        try await store.updateSpendLimits(.init(wallet: wallet, previous: original, proposed: lower)) {
            XCTFail("Tightening limits should work without a biometric prompt")
            return false
        }
        let reloaded = LocalPolicyStore(storageURL: url)
        XCTAssertEqual(PhoneSpendingLimits(state: reloaded.state), lower)
        XCTAssertEqual(reloaded.state.spendLimits.maxFeePerTxWei, CumulativeSpendLimit.default.maxFeePerTxWei)
        XCTAssertEqual(reloaded.state.spendLimits.rolling24hAssetCapsAtomic, CumulativeSpendLimit.default.rolling24hAssetCapsAtomic)
        XCTAssertThrowsError(try reloaded.checkRequiredPrices(estimate(spend: nil, fee: "100")))
        XCTAssertThrowsError(try reloaded.checkRequiredPrices(estimate(spend: "100", fee: nil)))
        XCTAssertThrowsError(try reloaded.checkRequiredPrices(estimate(spend: "100", fee: "-1")))
        XCTAssertNoThrow(try reloaded.checkRequiredPrices(estimate(spend: "1250000", fee: "0")))
    }

    @MainActor
    func testRaisingEitherLimitOrRemovingPriceChecksRequiresConfirmation() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let store = LocalPolicyStore(storageURL: url)
        let wallet = pocket(smart: true)
        store.savePocketConfiguration(wallet)
        let original = try XCTUnwrap(PhoneSpendingLimits(state: store.state))
        let lower = try XCTUnwrap(PhoneSpendingLimits(dailyUSD: "20", feeUSD: "3", requirePrices: true))
        try await store.updateSpendLimits(.init(wallet: wallet, previous: original, proposed: lower)) { false }
        for (day, fee, prices) in [("21", "2", true), ("10", "4", true), ("10", "1", false)] {
            let relaxed = try XCTUnwrap(PhoneSpendingLimits(dailyUSD: day, feeUSD: fee, requirePrices: prices))
            let change = SpendingLimitChange(wallet: wallet, previous: lower, proposed: relaxed)
            XCTAssertTrue(change.needsAuthorization)
            do {
                try await store.updateSpendLimits(change) { false }
                XCTFail("Denied confirmation should leave limits unchanged")
            } catch {
                XCTAssertEqual(error as? SpendingLimitError, .notConfirmed)
            }
            XCTAssertEqual(PhoneSpendingLimits(state: store.state), lower)
        }

        let restore = SpendingLimitChange(wallet: wallet, previous: lower, proposed: original)
        try await store.updateSpendLimits(restore) {
            store.recordCommittedSpend(approvalId: "new", assetId: "asset", amountAtomic: "1", usdEstimate: "1.00")
            return true
        }
        XCTAssertEqual(PhoneSpendingLimits(state: store.state), original)
        XCTAssertEqual(store.state.spendHistory.count, 1)
        do {
            try await store.updateSpendLimits(restore) { true }
            XCTFail("A review cannot overwrite a newer setting")
        } catch {
            XCTAssertEqual(error as? SpendingLimitError, .staleReview)
        }
    }

    @MainActor
    func testFreezeDuringConfirmationAndDiskFailureLeaveLimitsUnchanged() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = LocalPolicyStore(storageURL: dir.appendingPathComponent("local.json"))
        let wallet = pocket()
        store.savePocketConfiguration(wallet)
        let original = try XCTUnwrap(PhoneSpendingLimits(state: store.state))
        let lower = try XCTUnwrap(PhoneSpendingLimits(dailyUSD: "20", feeUSD: "5", requirePrices: false))
        try await store.updateSpendLimits(.init(wallet: wallet, previous: original, proposed: lower)) { false }
        do {
            try await store.updateSpendLimits(.init(wallet: wallet, previous: lower, proposed: original)) {
                store.activateLocalPanicFreeze(reason: "Test")
                return true
            }
            XCTFail("A freeze should prevent raising a limit")
        } catch {
            XCTAssertEqual(error as? SpendingLimitError, .frozen)
        }
        try FileManager.default.removeItem(at: dir)
        let tighter = try XCTUnwrap(PhoneSpendingLimits(dailyUSD: "10", feeUSD: "1", requirePrices: true))
        do {
            try await store.updateSpendLimits(.init(wallet: wallet, previous: lower, proposed: tighter)) { false }
            XCTFail("A failed write should be reported")
        } catch {
            XCTAssertEqual(error as? SpendingLimitError, .saveFailed)
        }
        XCTAssertEqual(PhoneSpendingLimits(state: store.state), lower)
    }

    @MainActor
    func testStandardWalletSwitchCommitsPolicyBeforePublishingNewIdentity() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("policy.json")
        let store = LocalPolicyStore(storageURL: url)
        let original = pocket()
        XCTAssertTrue(try store.saveStandardWallet(original))
        XCTAssertFalse(try store.saveStandardWallet(original))
        XCTAssertThrowsError(try store.saveStandardWallet(pocket(smart: true)))
        XCTAssertEqual(LocalPolicyStore(storageURL: url).pocketConfig, original)
        try FileManager.default.removeItem(at: dir)
        XCTAssertThrowsError(try store.saveStandardWallet(pocket(verified: false)))
        XCTAssertEqual(store.pocketConfig, original)
    }

    @MainActor
    func testStandardBackupReviewRequiresMatchingWalletAndDurableState() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("policy.json")
        let store = LocalPolicyStore(storageURL: url)
        let pending = pocket(verified: false)
        try store.saveStandardWallet(pending)
        XCTAssertThrowsError(try store.markStandardBackupVerified("0x" + String(repeating: "b", count: 40)))
        XCTAssertEqual(store.pocketConfig, pending)
        try store.clearUnverifiedStandardPocket()
        XCTAssertNil(LocalPolicyStore(storageURL: url).pocketConfig)
        try store.saveStandardWallet(pending)
        try FileManager.default.removeItem(at: dir)
        XCTAssertThrowsError(try store.markStandardBackupVerified(pending.pocketAddress))
        XCTAssertThrowsError(try store.clearUnverifiedStandardPocket())
        XCTAssertEqual(store.pocketConfig, pending)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try store.markStandardBackupVerified(pending.pocketAddress)
        XCTAssertThrowsError(try store.clearUnverifiedStandardPocket())
        XCTAssertEqual(LocalPolicyStore(storageURL: url).pocketConfig?.isBackupVerified, true)
    }

    @MainActor
    func testLedgerActivationRequiresMatchingUnpairedPendingWallet() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let store = LocalPolicyStore(storageURL: url)
        let pending = pocket(smart: true, verified: false)
        XCTAssertThrowsError(try store.saveNewLedgerWallet(pocket(verified: false)))
        XCTAssertThrowsError(try store.saveNewLedgerWallet(pocket(smart: true)))
        try store.saveNewLedgerWallet(pending)
        XCTAssertThrowsError(try store.saveNewLedgerWallet(pending))
        XCTAssertThrowsError(try store.clearUnverifiedStandardPocket())
        XCTAssertThrowsError(try store.markStandardBackupVerified(pending.pocketAddress))
        store.markBackupVerified()
        XCTAssertEqual(store.pocketConfig, pending)
        XCTAssertThrowsError(try store.confirmLedgerWallet("0x" + String(repeating: "b", count: 40)))
        let restored = LocalPolicyStore(storageURL: url)
        XCTAssertEqual(restored.pocketConfig, pending)
        try restored.confirmLedgerWallet(pending.pocketAddress.uppercased())
        XCTAssertTrue(LocalPolicyStore(storageURL: url).pocketConfig?.isBackupVerified == true)
        XCTAssertThrowsError(try restored.confirmLedgerWallet(pending.pocketAddress))
    }

    @MainActor
    func testLedgerEnrollmentPreservesExistingConnectionAndPendingStateOnDiskFailure() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let url = dir.appendingPathComponent("local.json")
        let store = LocalPolicyStore(storageURL: url)
        let pending = pocket(smart: true, verified: false)
        XCTAssertThrowsError(try store.saveNewLedgerWallet(pending))
        XCTAssertNil(store.pocketConfig)

        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let connection = PairedWorkerConfig(
            workerURL: URL(string: "https://example.org")!, workerId: "fixture",
            workerPubEd25519Base64Url: "fixture", workerPubMlDsa65Base64Url: "fixture",
            workerPubFingerprint: "fixture", deviceId: "test", pocketId: "existing", pairedAt: Date())
        store.savePairedWorker(connection)
        XCTAssertThrowsError(try store.saveNewLedgerWallet(pending))
        XCTAssertEqual(store.pairedWorker, connection)
        store.clearPairing()
        try store.saveNewLedgerWallet(pending)
        try FileManager.default.removeItem(at: dir)
        XCTAssertThrowsError(try store.confirmLedgerWallet(pending.pocketAddress))
        XCTAssertEqual(store.pocketConfig, pending)
    }

    private func estimate(spend: String?, fee: String?) -> EstimatedOutcomeSection {
        EstimatedOutcomeSection(
            simulationStatus: "", simulationBlockHash: nil, balanceDiffs: [],
            independentPriceCheckSummary: nil, estimatedSpendUsd: nil,
            spendUsdMicros: spend, maxFeeUsdMicros: fee,
            oracleExpectedOutAtomic: nil, warnings: [], antiPoisoningMatch: nil,
            counterpartyIsContract: nil, counterpartyVerified: nil)
    }
}
