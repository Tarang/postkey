import XCTest
@testable import Postkey

final class BackupPasswordTests: XCTestCase {
    // Synthetic markers, never a wallet credential.
    private static func sample(_ count: Int, separator: String = " ") -> String {
        Array(repeating: "testonly", count: count).joined(separator: separator)
    }

    func testRecoveryWordsBlockedInNewPasswords() {
        for count in [12, 15, 18, 21, 24] {
            for separator in [" ", "  ", "\n", "\t", ", ", "\u{3000}"] {
                let words = Self.sample(count, separator: separator)
                XCTAssertEqual(BackupInput.newPasswordIssue(words), BackupInput.recoveryWordsHint)
            }
        }
        XCTAssertNotNil(BackupInput.newPasswordIssue("too short"))
        XCTAssertNotNil(BackupInput.newPasswordIssue(String(repeating: " ", count: 12)))
        XCTAssertNil(BackupInput.newPasswordIssue("A made-up long backup password"))
        XCTAssertNil(BackupInput.newPasswordIssue("Password_010"))
    }

    func testOnlyEncryptedPostkeyEnvelopesCanPromptForRestorePassword() {
        for invalid in ["", Self.sample(12), "unrelated text", "{}", #"{"format":"postkey-recovery/v1"}"#] {
            let issue = BackupInput.kitIssue(invalid)
            XCTAssertNotNil(issue)
            XCTAssertFalse(issue?.contains("testonly") == true)
        }
        let example = #"{"format":"postkey-recovery/v1","kdf":"argon2id","ciphertext_b64u":"example"}"#
        XCTAssertNil(BackupInput.kitIssue(example))
        XCTAssertNotNil(BackupInput.kitIssue(example + String(repeating: " ", count: SafeBackupFileReader.maxBackupBytes)))
    }

    @MainActor
    func testInvalidInputCannotCreateOrReplaceWalletAndLegacyBackupStillOpens() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let spending = SpySpendingKeyStore()
        let core = DefaultPostkeyCoreBridge()
        let policy = LocalPolicyStore(storageURL: root.appendingPathComponent("policy.json"))
        let container = AppContainer(
            coreBridge: core, spendingStore: spending, deviceKeyStore: InMemoryDeviceKeyStore(),
            policyStore: policy, nonceTracker: NonceTrackerStore(storageURL: root.appendingPathComponent("nonce.json"))
        )
        let vm = OnboardingViewModel(container: container)
        vm.proceedFromWelcome()
        let words = Self.sample(12)
        vm.recoveryPassphrase = words
        vm.confirmPassphrase = words
        await vm.createStandardPocket()
        XCTAssertEqual(vm.errorMessage, BackupInput.recoveryWordsHint)
        XCTAssertEqual(vm.step, .setupStandardPassword)
        XCTAssertTrue(vm.recoveryPassphrase.isEmpty && vm.confirmPassphrase.isEmpty)
        XCTAssertNil(policy.pocketConfig)
        XCTAssertEqual(spending.wrapCount, 0)

        await vm.regenerateUnverifiedBackupWithFaceID(passphrase: words)
        XCTAssertEqual(vm.errorMessage, BackupInput.recoveryWordsHint)
        XCTAssertEqual(spending.unwrapCount, 0)

        // A backup made before the new-password check must remain recoverable.
        let old = try core.generateEoaPocketWithRecoveryKit(passphrase: words)
        vm.goBack()
        vm.restoreKitJson = old.recoveryKitJson
        vm.restorePassphrase = words
        await vm.restoreOfflineFromKit()
        XCTAssertNil(vm.errorMessage)
        XCTAssertEqual(policy.pocketConfig?.pocketAddress, old.handle.address)
        XCTAssertEqual(spending.wrapCount, 1)

        vm.restoreKitJson = words
        vm.restorePassphrase = "anything"
        await vm.restoreOfflineFromKit()
        XCTAssertTrue(vm.errorMessage?.contains("recovery words") == true)
        XCTAssertTrue(vm.restoreKitJson.isEmpty && vm.restorePassphrase.isEmpty)
        XCTAssertEqual(policy.pocketConfig?.pocketAddress, old.handle.address)
        XCTAssertEqual(spending.wrapCount, 1)
    }
}
