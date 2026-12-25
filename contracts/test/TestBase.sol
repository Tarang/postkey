// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Minimal zero-external-dependency Foundry Vm cheatcodes interface.
interface Vm {
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function chainId(uint256 newChainId) external;
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address account, uint256 newBalance) external;
    function addr(uint256 privateKey) external pure returns (address keyAddr);
    function signP256(uint256 privateKey, bytes32 digest) external pure returns (bytes32 r, bytes32 s);
    function publicKeyP256(uint256 privateKey) external pure returns (uint256 x, uint256 y);
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData) external;
    function assume(bool condition) external pure;
    function label(address account, string calldata newLabel) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

/// @notice Minimal zero-external-dependency Foundry Test base contract.
abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    error AssertionFailed(string message);
    error AssertionEqUintFailed(uint256 a, uint256 b, string message);
    error AssertionEqAddrFailed(address a, address b, string message);
    error AssertionEqBytes32Failed(bytes32 a, bytes32 b, string message);
    error AssertionEqBytes4Failed(bytes4 a, bytes4 b, string message);

    function assertTrue(bool cond, string memory msg_) internal pure {
        if (!cond) revert AssertionFailed(msg_);
    }

    function assertTrue(bool cond) internal pure {
        if (!cond) revert AssertionFailed("assertTrue failed");
    }

    function assertFalse(bool cond, string memory msg_) internal pure {
        if (cond) revert AssertionFailed(msg_);
    }

    function assertFalse(bool cond) internal pure {
        if (cond) revert AssertionFailed("assertFalse failed");
    }

    function assertEq(uint256 a, uint256 b, string memory msg_) internal pure {
        if (a != b) revert AssertionEqUintFailed(a, b, msg_);
    }

    function assertEq(uint256 a, uint256 b) internal pure {
        if (a != b) revert AssertionEqUintFailed(a, b, "uint256 mismatch");
    }

    function assertEq(address a, address b, string memory msg_) internal pure {
        if (a != b) revert AssertionEqAddrFailed(a, b, msg_);
    }

    function assertEq(address a, address b) internal pure {
        if (a != b) revert AssertionEqAddrFailed(a, b, "address mismatch");
    }

    function assertEq(bytes32 a, bytes32 b, string memory msg_) internal pure {
        if (a != b) revert AssertionEqBytes32Failed(a, b, msg_);
    }

    function assertEq(bytes32 a, bytes32 b) internal pure {
        if (a != b) revert AssertionEqBytes32Failed(a, b, "bytes32 mismatch");
    }

    function assertEqBytes4(bytes4 a, bytes4 b, string memory msg_) internal pure {
        if (a != b) revert AssertionEqBytes4Failed(a, b, msg_);
    }

    function assertEqBytes4(bytes4 a, bytes4 b) internal pure {
        if (a != b) revert AssertionEqBytes4Failed(a, b, "bytes4 mismatch");
    }

    function assertEq(bool a, bool b) internal pure {
        if (a != b) revert AssertionFailed("bool mismatch");
    }

    function assertNotEq(address a, address b) internal pure {
        if (a == b) revert AssertionFailed("addresses unexpectedly equal");
    }

    function bound(uint256 x, uint256 min, uint256 max) internal pure returns (uint256) {
        require(min <= max, "bound min > max");
        if (x >= min && x <= max) return x;
        uint256 size = max - min + 1;
        return min + (x % size);
    }
}
