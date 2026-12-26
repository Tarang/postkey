// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TestBase} from "./TestBase.sol";
import {PostkeySmartAccountV2} from "../src/PostkeySmartAccountV2.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {P256Verifier} from "../src/libraries/P256Verifier.sol";
import {SafeToken} from "../src/libraries/SafeToken.sol";
import {MockEntryPointV2} from "./mocks/MockEntryPointV2.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

contract PostkeySmartAccountV2Test is TestBase {
    uint256 private constant PHONE = 42;
    address private constant LEDGER = address(0xabc);
    address private constant RECIPIENT = address(0xcafe);
    MockERC20 private constant USDC = MockERC20(0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913);
    uint256 private constant START = 1_800_000_000;
    uint256 private constant MAX_COST = 710_000 * 2 gwei;

    MockEntryPointV2 private entryPoint;
    PostkeySmartAccountV2 private wallet;

    function setUp() public {
        vm.warp(START);
        vm.chainId(8453);
        (uint256 x, uint256 y) = vm.publicKeyP256(PHONE);
        entryPoint = new MockEntryPointV2();
        wallet = new PostkeySmartAccountV2(address(entryPoint), bytes32(x), bytes32(y), LEDGER, 0);
        vm.etch(address(USDC), address(new MockERC20("USD Coin", "USDC", 6)).code);
        USDC.mint(address(wallet), 1000e6);
        vm.deal(address(wallet), 0.1 ether);
    }

    function _policy(uint128 perPayment, uint128 rollingLimit) private {
        vm.prank(LEDGER);
        wallet.setSpendingPolicy(address(USDC), perPayment, rollingLimit, uint64(block.timestamp + 30 days));
    }

    function _payment(uint256 amount) private pure returns (bytes memory) {
        return abi.encodeCall(
            PostkeySmartAccountV2.execute, (address(USDC), 0, abi.encodeCall(MockERC20.transfer, (RECIPIENT, amount)))
        );
    }

    function _operation(bytes memory data) private view returns (PackedUserOperation memory op) {
        op.sender = address(wallet);
        op.nonce = wallet.getNonce(0);
        op.callData = data;
        op.accountGasLimits = bytes32(uint256(350_000) << 128 | uint256(300_000));
        op.preVerificationGas = 60_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | uint256(2 gwei));
        return _sign(op);
    }

    function _sign(PackedUserOperation memory op) private view returns (PackedUserOperation memory) {
        bytes32 digest = wallet.getUserOpDigest(entryPoint.getUserOpHash(op));
        (bytes32 r, bytes32 rawS) = vm.signP256(PHONE, digest);
        uint256 s = uint256(rawS);
        if (s > P256Verifier.HALF_N) s = P256Verifier.N - s;
        op.signature = abi.encodePacked(uint8(1), r, bytes32(s));
        return op;
    }

    function _spent() private view returns (uint128 spent) {
        (,,,, spent,) = wallet.spendingPolicy();
    }

    function _pay(uint256 amount) private {
        PackedUserOperation memory op = _operation(_payment(amount));
        entryPoint.handleOpStrict(op, MAX_COST);
    }

    function _blocked(bytes memory data, bytes4 selector) private {
        PackedUserOperation memory op = _operation(data);
        vm.expectRevert(selector);
        entryPoint.handleOpStrict(op, 0);
    }

    function test_PolicyStartsDisabledAndPhoneSignaturesArePerPayment() public {
        _blocked(_payment(1), PostkeySmartAccountV2.InactivePolicy.selector);
        _policy(100e6, 500e6);
        PackedUserOperation memory op = _operation(_payment(100e6));
        assertEq(op.nonce, 1);
        assertEq(wallet.getUserOpSigningPayload(entryPoint.getUserOpHash(op)).length, 121);
        assertEqBytes4(wallet.isValidSignature(entryPoint.getUserOpHash(op), op.signature), 0xffffffff);
        entryPoint.handleOpStrict(op, MAX_COST);
        assertEq(USDC.balanceOf(RECIPIENT), 100e6);
        assertEq(_spent(), 100e6);
        assertEq(wallet.gasRemaining(), 0.03 ether - MAX_COST);
        assertEq(wallet.getNonce(0), 2);
        vm.expectRevert(MockEntryPointV2.InvalidNonce.selector);
        entryPoint.handleOpStrict(op, 0);
        op.nonce = 2;
        vm.expectRevert(abi.encodeWithSelector(MockEntryPointV2.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(op, 0);
        assertEq(_spent(), 100e6);
        assertEq(USDC.balanceOf(RECIPIENT), 100e6);
    }

    function test_PerPaymentAndRollingCapUseExactSixDecimalUnits() public {
        _policy(100e6, 500e6);
        _blocked(_payment(0), PostkeySmartAccountV2.PaymentLimitExceeded.selector);
        _blocked(_payment(100e6 + 1), PostkeySmartAccountV2.PaymentLimitExceeded.selector);
        _pay(100e6 - 1);
        _pay(1);
        vm.warp(START + 1 hours);
        for (uint256 i; i < 4; ++i) _pay(100e6);
        assertEq(_spent(), 500e6);
        vm.warp(START + 1 days - 1);
        _blocked(_payment(1), PostkeySmartAccountV2.RollingLimitExceeded.selector);
        vm.warp(START + 1 days);
        assertEq(_spent(), 400e6);
        _pay(100e6);
        assertEq(_spent(), 500e6);
        vm.warp(START + 25 hours);
        assertEq(_spent(), 100e6);
        vm.warp(START + 2 days);
        assertEq(_spent(), 0);
    }

    function test_PolicyRenewalAndRevocationPreserveRollingTotalAndInvalidatePendingPayment() public {
        _policy(100e6, 500e6);
        _pay(90e6);
        PackedUserOperation memory op = _operation(_payment(5e6));
        vm.prank(LEDGER);
        wallet.revokeSpendingPolicy();
        _blocked(_payment(1), PostkeySmartAccountV2.InactivePolicy.selector);
        _policy(25e6, 100e6);
        vm.expectRevert(MockEntryPointV2.InvalidNonce.selector);
        entryPoint.handleOpStrict(op, 0);
        assertEq(_spent(), 90e6);
        _pay(10e6);
        _blocked(_payment(1), PostkeySmartAccountV2.RollingLimitExceeded.selector);
        _policy(10e6, 25e6);
        _blocked(_payment(1), PostkeySmartAccountV2.RollingLimitExceeded.selector);
        assertEq(_spent(), 100e6);
    }

    function test_EntryPointHonorsExclusiveExpiryAndFreezeRevokesAccess() public {
        _policy(100e6, 500e6);
        vm.warp(START + 30 days - 1);
        _pay(1);
        vm.warp(START + 30 days);
        PackedUserOperation memory op = _operation(_payment(1));
        vm.expectRevert(abi.encodeWithSelector(MockEntryPointV2.FailedOp.selector, 0, "AA22 expired or not due"));
        entryPoint.handleOpStrict(op, MAX_COST);
        assertEq(wallet.gasRemaining(), 0.03 ether - MAX_COST);
        _policy(100e6, 500e6);
        vm.prank(LEDGER);
        wallet.freeze();
        _blocked(_payment(1), PostkeySmartAccountV2.AccountIsFrozen.selector);
        vm.prank(LEDGER);
        wallet.unfreeze();
        _blocked(_payment(1), PostkeySmartAccountV2.InactivePolicy.selector);
        assertEq(_spent(), 1);
    }

    function test_PhoneOnlyTransfersCanonicalUSDC() public {
        _policy(100e6, 500e6);
        bytes memory transfer = abi.encodeCall(MockERC20.transfer, (RECIPIENT, 1));
        bytes memory approve = abi.encodeCall(MockERC20.approve, (RECIPIENT, 1));
        bytes4 rejected = PostkeySmartAccountV2.UnsupportedPayment.selector;
        _blocked(abi.encodeCall(wallet.execute, (address(USDC), 0, approve)), rejected);
        _blocked(abi.encodeCall(wallet.execute, (address(0x1234), 0, transfer)), rejected);
        _blocked(abi.encodeCall(wallet.execute, (RECIPIENT, 1 ether, "")), rejected);
        _blocked(abi.encodeCall(wallet.execute, (address(USDC), 1, transfer)), rejected);
        _blocked(
            abi.encodeCall(wallet.execute, (address(USDC), 0, abi.encodeCall(MockERC20.transfer, (address(0), 1)))),
            PostkeySmartAccountV2.InvalidRecipient.selector
        );
        _blocked(abi.encodeCall(wallet.revokeSpendingPolicy, ()), rejected);
        assertEq(USDC.allowance(address(wallet), RECIPIENT), 0);
        assertEq(USDC.balanceOf(RECIPIENT), 0);
        assertEq(wallet.gasRemaining(), 0.03 ether);
    }

    function test_ExecutionRequiresValidatedPaymentUnderSamePolicy() public {
        _policy(100e6, 500e6);
        PackedUserOperation memory op = _operation(_payment(1));
        bytes32 hash = entryPoint.getUserOpHash(op);
        vm.prank(address(entryPoint));
        wallet.validateUserOp(op, hash, 0);
        _policy(100e6, 500e6);
        vm.prank(address(entryPoint));
        vm.expectRevert(PostkeySmartAccountV2.MissingValidation.selector);
        wallet.execute(address(USDC), 0, abi.encodeCall(MockERC20.transfer, (RECIPIENT, 1)));
    }

    function test_FailedExecutionOnlyUsesGasBudget() public {
        _policy(100e6, 500e6);
        vm.prank(LEDGER);
        wallet.recoverErc20(address(USDC), LEDGER, 1000e6);
        (bool ok, bytes memory data) = entryPoint.handleOp(_operation(_payment(1)), MAX_COST);
        assertFalse(ok);
        assertEqBytes4(bytes4(data), SafeToken.TransferFailed.selector);
        assertEq(_spent(), 0);
        assertEq(wallet.gasRemaining(), 0.03 ether - MAX_COST);
        assertEq(wallet.getNonce(0), 2);
    }

    function test_GasCeilingsApplyToMaxCostEvenIfDepositAlreadyFunded() public {
        _policy(100e6, 500e6);
        entryPoint.depositTo{value: 0.03 ether}(address(wallet));
        PackedUserOperation memory op = _operation(_payment(1));
        vm.expectRevert(PostkeySmartAccountV2.GasLimitExceeded.selector);
        entryPoint.handleOpStrict(op, 0.03 ether + MAX_COST + 1);
        op.preVerificationGas = 350_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | (uint256(10 gwei) + 1));
        op = _sign(op);
        vm.expectRevert(PostkeySmartAccountV2.GasLimitExceeded.selector);
        entryPoint.handleOpStrict(op, 0);
        op.gasFees = bytes32(uint256(1 gwei) << 128 | uint256(10 gwei));
        for (uint256 i; i < 3; i++) {
            op.nonce = wallet.getNonce(0);
            entryPoint.handleOpStrict(_sign(op), 0.01 ether);
        }
        assertEq(wallet.gasRemaining(), 0);
        _blocked(_payment(1), PostkeySmartAccountV2.GasLimitExceeded.selector);
        _policy(100e6, 500e6);
        assertEq(wallet.gasRemaining(), 0.03 ether);
        assertEq(_spent(), 3);
    }

    function test_UsesOneNonceLaneAndNoPaymasterOrDeployment() public {
        _policy(100e6, 500e6);
        PackedUserOperation memory op = _operation(_payment(1));
        op.nonce = wallet.getNonce(1);
        op = _sign(op);
        vm.expectRevert(PostkeySmartAccountV2.UnsupportedPayment.selector);
        entryPoint.handleOpStrict(op, 0);
        op = _operation(_payment(1));
        op.paymasterAndData = hex"0102";
        op = _sign(op);
        vm.expectRevert(PostkeySmartAccountV2.UnsupportedPayment.selector);
        entryPoint.handleOpStrict(op, 0);
        op.paymasterAndData = "";
        op.initCode = hex"0102";
        op = _sign(op);
        vm.expectRevert(PostkeySmartAccountV2.UnsupportedPayment.selector);
        entryPoint.handleOpStrict(op, 0);
    }

    function testFuzz_ExactRollingBoundary(uint32 offset, uint32 amount) public {
        uint256 delay = bound(offset, 1, 1 days - 1);
        uint256 paid = bound(amount, 1, 100e6);
        _policy(100e6, 100e6);
        _pay(paid);
        vm.warp(START + delay);
        uint256 remaining = 100e6 - paid;
        if (remaining != 0) _pay(remaining);
        vm.warp(START + 1 days - 1);
        assertEq(_spent(), 100e6);
        vm.warp(START + 1 days);
        assertEq(_spent(), remaining);
        _pay(paid);
        assertEq(_spent(), 100e6);
        vm.warp(START + delay + 1 days);
        assertEq(_spent(), paid);
    }
}
