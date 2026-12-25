// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PostkeySmartAccount} from "./PostkeySmartAccount.sol";

/// @title PostkeyAccountFactory
/// @notice Deterministic CREATE2 factory for non-upgradeable, zero-proxy `PostkeySmartAccount` instances.
/// @dev Every constructor parameter (`ENTRY_POINT`, `ownerQx`, `ownerQy`, `recoveryOwner`, `recoveryDelay`)
///      is committed into BOTH the CREATE2 initCode and the derived CREATE2 salt, making front-running
///      with substituted owners impossible and enabling counterfactual address verification in Rust/Worker.
contract PostkeyAccountFactory {
    /// @notice Pinned ERC-4337 v0.7 EntryPoint address passed to every deployed smart account.
    address public immutable ENTRY_POINT;

    event AccountCreated(
        address indexed account,
        bytes32 indexed ownerQx,
        bytes32 indexed ownerQy,
        address recoveryOwner,
        uint64 recoveryDelay,
        uint256 salt
    );

    error ZeroEntryPoint();

    constructor(address entryPoint_) {
        if (entryPoint_ == address(0)) revert ZeroEntryPoint();
        ENTRY_POINT = entryPoint_;
    }

    /// @notice Idempotently deploys a `PostkeySmartAccount` via CREATE2 (ERC-4337 factory convention).
    function createAccount(
        bytes32 ownerQx,
        bytes32 ownerQy,
        address recoveryOwner,
        uint64 recoveryDelay,
        uint256 salt
    ) external returns (PostkeySmartAccount account) {
        address predicted = getAddress(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt);
        if (predicted.code.length > 0) {
            return PostkeySmartAccount(payable(predicted));
        }

        bytes32 create2Salt = computeSalt(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt);
        account = new PostkeySmartAccount{salt: create2Salt}(
            ENTRY_POINT,
            ownerQx,
            ownerQy,
            recoveryOwner,
            recoveryDelay
        );

        emit AccountCreated(
            address(account),
            ownerQx,
            ownerQy,
            recoveryOwner,
            recoveryDelay,
            salt
        );
    }

    /// @notice Computes the deterministic counterfactual address before deployment.
    function getAddress(
        bytes32 ownerQx,
        bytes32 ownerQy,
        address recoveryOwner,
        uint64 recoveryDelay,
        uint256 salt
    ) public view returns (address) {
        bytes32 create2Salt = computeSalt(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt);
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(PostkeySmartAccount).creationCode,
                abi.encode(ENTRY_POINT, ownerQx, ownerQy, recoveryOwner, recoveryDelay)
            )
        );
        return address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(bytes1(0xff), address(this), create2Salt, initCodeHash)
                    )
                )
            )
        );
    }

    /// @notice Computes the exact CREATE2 salt binding all account ownership parameters.
    function computeSalt(
        bytes32 ownerQx,
        bytes32 ownerQy,
        address recoveryOwner,
        uint64 recoveryDelay,
        uint256 salt
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt));
    }

    /// @notice Returns `keccak256(type(PostkeySmartAccount).creationCode)` for off-chain integrity verification.
    function accountCreationCodeHash() external pure returns (bytes32) {
        return keccak256(type(PostkeySmartAccount).creationCode);
    }
}
