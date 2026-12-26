// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TestBase} from "./TestBase.sol";
import {PostkeyAccountFactoryV2} from "../src/PostkeyAccountFactoryV2.sol";
import {PostkeySmartAccountV2} from "../src/PostkeySmartAccountV2.sol";
import {MockEntryPointV2} from "./mocks/MockEntryPointV2.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

contract PostkeyRecoveryV2Test is TestBase {
    address private constant LEDGER = address(0x1111);
    address private constant REPLACEMENT = address(0x2222);
    address private constant BACKUP = address(0x3333);
    address private constant USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;

    MockEntryPointV2 private ep;
    PostkeyAccountFactoryV2 private factory;
    PostkeySmartAccountV2 private wallet;
    bytes32 private qx;
    bytes32 private qy;
    bytes32 private nextX;
    bytes32 private nextY;
    uint64 private until;

    function setUp() public {
        vm.chainId(8453);
        vm.warp(1_800_000_000);
        until = uint64(block.timestamp + 30 days);
        (uint256 x, uint256 y) = vm.publicKeyP256(1);
        qx = bytes32(x);
        qy = bytes32(y);
        (x, y) = vm.publicKeyP256(2);
        nextX = bytes32(x);
        nextY = bytes32(y);
        ep = new MockEntryPointV2();
        factory = new PostkeyAccountFactoryV2(address(ep));
        wallet = factory.createAccount(qx, qy, LEDGER, 0, 42);
        vm.etch(USDC, address(new MockERC20("USD Coin", "USDC", 6)).code);
    }

    function _enable() private {
        vm.prank(LEDGER);
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
    }

    function _assertDisabled() private view {
        (address token, uint128 perPayment, uint128 daily, uint64 expiry,,) = wallet.spendingPolicy();
        assertEq(token, address(0));
        assertEq(perPayment, 0);
        assertEq(daily, 0);
        assertEq(expiry, 0);
        assertEq(wallet.gasRemaining(), 0);
    }

    function test_FactoryBindsPhoneRecoveryDelayAndSalt() public {
        assertEq(address(wallet), factory.getAddress(qx, qy, LEDGER, 0, 42));
        assertNotEq(address(wallet), factory.getAddress(nextX, nextY, LEDGER, 0, 42));
        assertNotEq(address(wallet), factory.getAddress(qx, qy, REPLACEMENT, 0, 42));
        assertNotEq(address(wallet), factory.getAddress(qx, qy, LEDGER, 1, 42));
        assertNotEq(address(wallet), factory.getAddress(qx, qy, LEDGER, 0, 43));
        assertEq(wallet.ACCOUNT_VERSION(), 2);
        assertEq(wallet.ENTRY_POINT(), address(ep));
        assertEq(wallet.ownerQx(), qx);
        assertEq(wallet.ownerQy(), qy);
        assertEq(wallet.recoveryOwner(), LEDGER);
        _assertDisabled();

        _enable();
        PostkeySmartAccountV2 again = factory.createAccount(qx, qy, LEDGER, 0, 42);
        assertEq(address(again), address(wallet));
        (address token, uint128 perPayment, uint128 daily, uint64 expiry, uint128 used,) = again.spendingPolicy();
        assertEq(token, USDC);
        assertEq(perPayment, 100e6);
        assertEq(daily, 500e6);
        assertEq(expiry, until);
        assertEq(used, 0);
        assertEq(again.gasRemaining(), 0.03 ether);
    }

    function test_FactoryRequiresValidPhoneAndRecoverySettings() public {
        vm.expectRevert();
        factory.createAccount(bytes32(0), bytes32(0), LEDGER, 0, 1);
        vm.expectRevert();
        factory.createAccount(qx, qy, address(0), 0, 2);
        vm.expectRevert();
        factory.createAccount(qx, qy, address(ep), 0, 3);
        vm.expectRevert();
        factory.createAccount(qx, qy, LEDGER, 31 days, 4);
    }

    function test_LedgerPolicyRejectsInvalidLimitsAndDates() public {
        vm.startPrank(LEDGER);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 0, 500e6, until);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 0, until);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 101e6, 100e6, until);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, uint64(block.timestamp));
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until + 1);
        vm.stopPrank();
        _assertDisabled();
    }

    function test_LedgerPolicyRequiresCanonicalUSDCForEachChain() public {
        uint256[4] memory chains = [uint256(8453), 42161, 84532, 421614];
        address[4] memory tokens = [
            USDC,
            0xaf88d065e77c8cC2239327C5EDb3A432268e5831,
            0x036CbD53842c5426634e7929541eC2318f3dCF7e,
            0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d
        ];
        address other = address(new MockERC20("USD Coin", "USDC", 6));
        for (uint256 i = 0; i < chains.length; i++) {
            vm.chainId(chains[i]);
            vm.etch(tokens[i], other.code);
            vm.startPrank(LEDGER);
            vm.expectRevert();
            wallet.setSpendingPolicy(other, 100e6, 500e6, until);
            wallet.setSpendingPolicy(tokens[i], 100e6, 500e6, until);
            vm.stopPrank();
            (address enabled,,,,,) = wallet.spendingPolicy();
            assertEq(enabled, tokens[i]);
        }
        vm.chainId(137);
        vm.prank(LEDGER);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
    }

    function test_LedgerPolicyRequiresSixDecimalsAndDeployedToken() public {
        vm.etch(USDC, "");
        vm.prank(LEDGER);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
        vm.etch(USDC, address(new MockERC20("USD Coin", "USDC", 18)).code);
        vm.prank(LEDGER);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
        _assertDisabled();
    }

    function test_OnlyLedgerCanManagePolicyOrRecover() public {
        _enable();
        vm.deal(address(wallet), 1 ether);
        MockERC20(USDC).mint(address(wallet), 500e6);
        ep.depositTo{value: 1 ether}(address(wallet));
        vm.startPrank(address(ep));
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 200e6, 600e6, until);
        vm.expectRevert();
        wallet.revokeSpendingPolicy();
        vm.expectRevert();
        wallet.freeze();
        vm.expectRevert();
        wallet.rotateOwner(nextX, nextY);
        vm.expectRevert();
        wallet.proposeRecoveryOwner(REPLACEMENT);
        vm.expectRevert();
        wallet.recoverNative(payable(BACKUP), 1 ether);
        vm.expectRevert();
        wallet.recoverErc20(USDC, BACKUP, 500e6);
        vm.expectRevert();
        wallet.recoverEntryPointDeposit(payable(BACKUP), 1 ether);
        vm.stopPrank();

        vm.prank(LEDGER);
        wallet.freeze();
        vm.expectRevert();
        wallet.unfreeze();
        assertTrue(wallet.frozen());
        _assertDisabled();

        // Freeze restricts phone activity while Ledger recovery remains available.
        vm.startPrank(LEDGER);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
        wallet.recoverNative(payable(BACKUP), 1 ether);
        wallet.recoverErc20(USDC, BACKUP, 500e6);
        wallet.recoverEntryPointDeposit(payable(BACKUP), 1 ether);
        wallet.unfreeze();
        vm.stopPrank();
        assertEq(BACKUP.balance, 2 ether);
        assertEq(MockERC20(USDC).balanceOf(BACKUP), 500e6);
        assertEq(ep.balanceOf(address(wallet)), 0);
        assertFalse(wallet.frozen());
        _assertDisabled();
    }

    function test_RevocationAdvancesPhoneNonceAndPolicyVersion() public {
        _enable();
        uint256 increments = ep.getNonce(address(wallet), 0);
        (,,,,, uint64 before) = wallet.spendingPolicy();
        vm.prank(LEDGER);
        wallet.revokeSpendingPolicy();
        _assertDisabled();
        (,,,,, uint64 afterRevocation) = wallet.spendingPolicy();
        assertTrue(afterRevocation > before);
        assertEq(ep.getNonce(address(wallet), 0), increments + 1);
        _enable();
        (,,,,, uint64 afterRenewal) = wallet.spendingPolicy();
        assertTrue(afterRenewal > afterRevocation);
    }

    function test_ReplacementPhoneRequiresFreshPolicy() public {
        _enable();
        vm.prank(LEDGER);
        wallet.rotateOwner(nextX, nextY);
        assertEq(wallet.ownerQx(), nextX);
        assertEq(wallet.ownerQy(), nextY);
        _assertDisabled();
        _enable();
    }

    function test_DelayedRotationHonorsEarliestExecutionTime() public {
        wallet = factory.createAccount(qx, qy, LEDGER, 2 days, 43);
        _enable();
        vm.startPrank(LEDGER);
        vm.expectRevert();
        wallet.rotateOwner(nextX, nextY);
        wallet.initiateOwnerRotation(nextX, nextY);
        (,, uint64 earliest) = wallet.pendingOwnerRotation();
        assertEq(earliest, block.timestamp + 2 days);
        vm.warp(earliest - 1);
        vm.expectRevert();
        wallet.finalizeOwnerRotation();
        vm.warp(earliest);
        wallet.finalizeOwnerRotation();
        vm.stopPrank();
        assertEq(wallet.ownerQx(), nextX);
        assertEq(wallet.ownerQy(), nextY);
        _assertDisabled();
    }

    function test_CancelPendingRecoveryChangesKeepsOriginalOwners() public {
        wallet = factory.createAccount(qx, qy, LEDGER, 1 days, 45);
        vm.startPrank(LEDGER);
        wallet.initiateOwnerRotation(nextX, nextY);
        wallet.cancelOwnerRotation();
        wallet.proposeRecoveryOwner(REPLACEMENT);
        wallet.cancelRecoveryOwnerProposal();
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert();
        wallet.finalizeOwnerRotation();
        vm.stopPrank();
        vm.prank(REPLACEMENT);
        vm.expectRevert();
        wallet.acceptRecoveryOwner();
        assertEq(wallet.recoveryOwner(), LEDGER);
        assertEq(wallet.ownerQx(), qx);
        assertEq(wallet.ownerQy(), qy);
        assertEq(wallet.pendingRecoveryOwner(), address(0));
    }

    function test_RecoveryOwnerHandoffClearsRotationAndPolicy() public {
        wallet = factory.createAccount(qx, qy, LEDGER, 2 days, 44);
        _enable();
        vm.startPrank(LEDGER);
        wallet.initiateOwnerRotation(nextX, nextY);
        wallet.proposeRecoveryOwner(REPLACEMENT);
        vm.expectRevert();
        wallet.acceptRecoveryOwner();
        vm.stopPrank();
        assertEq(wallet.recoveryOwner(), LEDGER);
        vm.prank(REPLACEMENT);
        wallet.acceptRecoveryOwner();
        assertEq(wallet.recoveryOwner(), REPLACEMENT);
        assertEq(wallet.pendingRecoveryOwner(), address(0));
        (,, uint64 earliest) = wallet.pendingOwnerRotation();
        assertEq(earliest, 0);
        _assertDisabled();
        vm.prank(LEDGER);
        vm.expectRevert();
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
        vm.prank(REPLACEMENT);
        wallet.setSpendingPolicy(USDC, 100e6, 500e6, until);
    }
}
