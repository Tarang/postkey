import XCTest
@testable import Postkey

final class LedgerProfileTests: XCTestCase {
    @MainActor
    func testLegacyIdentifiersStayInPlaceAndLedgerUsesDifferentKeychainServices() async {
        let primaryDevice = KeychainDeviceKeyStore()
        let ledgerDevice = KeychainDeviceKeyStore(ledgerProfile: true)
        XCTAssertEqual(primaryDevice.service, "org.postkey.wallet.device-identity")
        XCTAssertNotEqual(primaryDevice.service, ledgerDevice.service)

        let primary = SecureEnclaveSpendingKeyStore()
        let ledger = SecureEnclaveSpendingKeyStore(ledgerProfile: true)
        XCTAssertEqual(primary.keychainService, "org.postkey.wallet.spending")
        XCTAssertEqual(primary.wrappingTag, "org.postkey.spending.eoa.se-ecies-wrapper.v1")
        XCTAssertNotEqual(primary.keychainService, ledger.keychainService)
        XCTAssertNotEqual(primary.wrappingTag, ledger.wrappingTag)
        // The secondary profile cannot run standard wallet backup operations.
        XCTAssertThrowsError(try ledger.createStandardPocketWrappingKey())
        XCTAssertThrowsError(try ledger.storeSealedStandardVaultBlob(Data(), wrappedKek: Data()))
        XCTAssertThrowsError(try ledger.deleteAllSpendingKeys())

        let bio = BiometricRecoveryManager()
        let ledgerBio = BiometricRecoveryManager(ledgerProfile: true)
        XCTAssertEqual(bio.domainStateStorageKey, "org.postkey.biometry.evaluatedDomainState.v1")
        XCTAssertNotEqual(bio.domainStateStorageKey, ledgerBio.domainStateStorageKey)
        let storage = LedgerProfile.storageURL("receipts.json")
        XCTAssertEqual(storage.deletingLastPathComponent().lastPathComponent, "Ledger-v2")
        XCTAssertNotEqual(storage, LedgerProfile.storageURL("nonces.json"))
    }

    @MainActor
    func testSwitchingDoesNotReplacePocketOrShareDeviceAndFreezeState() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "org.postkey.tests.ledger.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: directory)
        }
        let standardFile = directory.appendingPathComponent("original.json")
        let ledgerFile = directory.appending(path: "ledger/local-policy-state.json")
        let original = LocalPolicyStore(storageURL: standardFile)
        let primary = Self.container(policy: original, directory: directory)
        let standard = Self.wallet(.standardEOA)
        original.savePocketConfiguration(standard)
        original.activateLocalPanicFreeze(reason: "Original wallet only")
        let historicalState = try Data(contentsOf: standardFile)
        let firstID = try primary.loadOrInitializeDeviceIdentity().deviceId

        @MainActor func createProfiles() -> LedgerProfile {
            LedgerProfile(primary: primary, defaults: defaults, policyURL: ledgerFile) {
                Self.container(policy: $0, directory: ledgerFile.deletingLastPathComponent())
            }
        }
        let profiles = createProfiles()
        XCTAssertFalse(profiles.isSecondary)
        XCTAssertFalse(profiles.hasLedger)
        XCTAssertTrue(profiles.switchToLedger())
        XCTAssertTrue(profiles.isSecondary)
        XCTAssertFalse(profiles.hasLedger)
        let ledger = profiles.container
        XCTAssertNil(ledger.policyStore.pocketConfig)
        XCTAssertFalse(ledger.policyStore.isLocallyFrozen)
        XCTAssertNotEqual(try ledger.loadOrInitializeDeviceIdentity().deviceId, firstID)

        let smart = Self.wallet(.smartAccountP256)
        ledger.policyStore.savePocketConfiguration(smart)
        XCTAssertTrue(profiles.hasLedger)
        XCTAssertTrue(profiles.switchToPrimary())
        XCTAssertTrue(profiles.container === primary)
        XCTAssertEqual(profiles.container.policyStore.pocketConfig, standard)
        XCTAssertTrue(profiles.container.policyStore.isLocallyFrozen)
        XCTAssertEqual(try profiles.container.loadOrInitializeDeviceIdentity().deviceId, firstID)
        XCTAssertEqual(try Data(contentsOf: standardFile), historicalState)
        XCTAssertTrue(profiles.switchToLedger())
        XCTAssertTrue(profiles.container === ledger)

        let reloaded = createProfiles()
        XCTAssertTrue(reloaded.isSecondary)
        XCTAssertEqual(reloaded.container.policyStore.pocketConfig, smart)
        XCTAssertTrue(reloaded.switchToPrimary())
        XCTAssertFalse(createProfiles().isSecondary)
    }

    @MainActor
    func testUnreadableOrWrongWalletNeverRestartsLedgerSetup() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "org.postkey.tests.ledger.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: directory)
        }
        let file = directory.appendingPathComponent("ledger.json")
        let primary = Self.container(policy: LocalPolicyStore(storageURL: directory.appendingPathComponent("primary.json")),
                                     directory: directory)
        let profiles = LedgerProfile(primary: primary, defaults: defaults, policyURL: file) {
            XCTFail("No secondary identity should be created")
            return Self.container(policy: $0, directory: directory)
        }
        let damaged = Data("truncated".utf8)
        try damaged.write(to: file)
        XCTAssertFalse(profiles.switchToLedger())
        XCTAssertNotNil(profiles.switchError)
        XCTAssertTrue(profiles.container === primary)
        XCTAssertEqual(try Data(contentsOf: file), damaged)
        LocalPolicyStore(storageURL: file).savePocketConfiguration(Self.wallet(.standardEOA))
        XCTAssertFalse(profiles.switchToLedger())
        XCTAssertFalse(profiles.isSecondary)
    }

    @MainActor
    private static func container(policy: LocalPolicyStore, directory: URL) -> AppContainer {
        AppContainer(
            coreBridge: DefaultPostkeyCoreBridge(),
            spendingStore: SpySpendingKeyStore(),
            deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: policy,
            nonceTracker: NonceTrackerStore(storageURL: directory.appendingPathComponent("nonces.json"))
        )
    }

    private static func wallet(_ mode: PocketMode) -> PocketConfiguration {
        PocketConfiguration(
            pocketMode: mode,
            pocketAddress: "0x" + String(repeating: mode == .standardEOA ? "a" : "b", count: 40),
            smartAccountP256PubKeyHex: nil, ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil, smartAccountSaltHex: nil, isBackupVerified: true,
            createdAt: Date(timeIntervalSince1970: 1_730_000_000)
        )
    }
}
