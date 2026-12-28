// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, IEntryPoint, PackedUserOperation} from "../../src/interfaces/IERC4337.sol";

/// @notice EntryPoint v0.7 test fixture supporting policy nonce invalidation and expiry.
contract MockEntryPointV2 is IEntryPoint {
    mapping(address => mapping(uint192 => uint256)) private _nonces;
    mapping(address => uint256) private _deposits;

    error FailedOp(uint256 opIndex, string reason);
    error InvalidNonce();
    error InsufficientDeposit();
    error WithdrawFailed();

    receive() external payable {
        _deposits[msg.sender] += msg.value;
    }

    function depositTo(address account) external payable override {
        _deposits[account] += msg.value;
    }

    function balanceOf(address account) external view override returns (uint256) {
        return _deposits[account];
    }

    function withdrawTo(address payable withdrawAddress, uint256 withdrawAmount) external override {
        if (_deposits[msg.sender] < withdrawAmount) revert InsufficientDeposit();
        _deposits[msg.sender] -= withdrawAmount;
        (bool ok,) = withdrawAddress.call{value: withdrawAmount}("");
        if (!ok) revert WithdrawFailed();
    }

    function incrementNonce(uint192 key) external {
        _nonces[msg.sender][key] += 1;
    }

    function getNonce(address sender, uint192 key) external view override returns (uint256) {
        return (uint256(key) << 64) | _nonces[sender][key];
    }

    /// @notice Canonical ERC-4337 v0.7 `getUserOpHash` computation.
    function getUserOpHash(PackedUserOperation calldata userOp) public view override returns (bytes32) {
        bytes32 opHash = keccak256(
            abi.encode(
                userOp.sender,
                userOp.nonce,
                keccak256(userOp.initCode),
                keccak256(userOp.callData),
                userOp.accountGasLimits,
                userOp.preVerificationGas,
                userOp.gasFees,
                keccak256(userOp.paymasterAndData)
            )
        );
        return keccak256(abi.encode(opHash, address(this), block.chainid));
    }

    /// @notice Executes a single UserOperation with realistic ERC-4337 v0.7 validation, prefund & execution.
    function handleOp(PackedUserOperation calldata op, uint256 requiredPrefund)
        external
        returns (bool execSuccess, bytes memory execRet)
    {
        uint192 key = uint192(op.nonce >> 64);
        uint64 seq = uint64(op.nonce);
        if (_nonces[op.sender][key] != seq) revert InvalidNonce();

        bytes32 userOpHash = getUserOpHash(op);

        uint256 currentDeposit = _deposits[op.sender];
        uint256 missingFunds = requiredPrefund > currentDeposit ? requiredPrefund - currentDeposit : 0;

        uint256 balBefore = address(this).balance;
        uint256 validationData = IAccount(op.sender).validateUserOp(op, userOpHash, missingFunds);
        _nonces[op.sender][key] = seq + 1;
        _checkValidity(validationData);
        if (missingFunds > 0) {
            uint256 received = address(this).balance - balBefore;
            if (received < missingFunds) {
                revert FailedOp(0, "AA21 didn't pay prefund");
            }
            _deposits[op.sender] += received;
        }
        if (requiredPrefund > 0) {
            _deposits[op.sender] -= requiredPrefund;
        }

        (execSuccess, execRet) = op.sender.call(op.callData);
    }

    function _checkValidity(uint256 validationData) private view {
        if (uint160(validationData) != 0) {
            revert FailedOp(0, "AA24 signature error");
        }
        uint48 validUntil = uint48(validationData >> 160);
        uint48 validAfter = uint48(validationData >> 208);
        if ((validUntil != 0 && block.timestamp > validUntil) || block.timestamp < validAfter) {
            revert FailedOp(0, "AA22 expired or not due");
        }
    }

    /// @notice Helper that bubbles execution revert directly (convenient for testing revert assertions).
    function handleOpStrict(PackedUserOperation calldata op, uint256 requiredPrefund) external {
        (bool ok, bytes memory ret) = this.handleOp(op, requiredPrefund);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}
