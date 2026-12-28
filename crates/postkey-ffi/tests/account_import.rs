//! Public BIP-39 interoperability fixtures. No network or user wallet involved.
use postkey_ffi::{import_eoa_account, restore_eoa_pocket_from_recovery_kit, unseal_spending_key};

#[test]
fn first_account_uses_the_standard_evm_path() {
    let words = "  ABANDON\n".repeat(11) + "about ";
    let handle = import_eoa_account(words, 0).unwrap();
    assert_eq!(
        handle.address(),
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );
}

#[test]
fn second_account_survives_device_seal_and_encrypted_backup() {
    // BIP-39 zero-entropy test vector. Address cross-checked with viem/accounts.
    let words = "abandon ".repeat(23) + "art";
    let expected = "0xf785bD075874b8423D3583728a981399f31e95aA";
    let handle = import_eoa_account(words, 1).unwrap();
    assert_eq!(handle.address(), expected);
    let wrapping_key = vec![0x42; 32];
    let sealed = handle.seal_for_keystore(wrapping_key.clone()).unwrap();
    let unlocked = unseal_spending_key(sealed, wrapping_key).unwrap();
    assert_eq!(unlocked.address(), expected);

    // Retaining the source mnemonic would restore index zero instead.
    let password = "offline-test-password";
    let kit = unlocked.export_recovery_kit(password.into()).unwrap();
    let restored = restore_eoa_pocket_from_recovery_kit(kit, password.into()).unwrap();
    assert_eq!(restored.address(), expected);
}

#[test]
fn malformed_input_and_nonstandard_indexes_are_rejected() {
    for (words, index) in [
        ("abandon ".repeat(12), 0),
        ("abandon ".repeat(11) + "unknown-word-placeholder", 0),
        ("abandon ".repeat(14) + "address", 0),
        ("abandon ".repeat(11) + "about", 0x8000_0000),
    ] {
        let err = import_eoa_account(words, index).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid argument: Check your recovery words and account number."
        );
    }
}
