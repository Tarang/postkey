// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TestBase} from "./TestBase.sol";
import {SwapGuard} from "../src/SwapGuard.sol";
import {GuardedSwapParams} from "../src/interfaces/ISwapGuard.sol";
import {SafeToken} from "../src/libraries/SafeToken.sol";
import {MockERC20, MockFeeOnTransferERC20, MockReturnFalseERC20} from "./mocks/MockERC20.sol";
import {MockUSDT} from "./mocks/MockUSDT.sol";
import {
    HonestRouter,
    MockAllowanceHolder,
    AllowanceHolderRouter,
    OverdraftRouter,
    SandwichRouter,
    ReentrantRouter,
    RevertingRouter
} from "./mocks/MockRouters.sol";
import {MockReenteringToken} from "./mocks/MockReenteringToken.sol";

struct PairedSwapArgs {
    SwapGuard guard;
    uint64 deadline;
    address tokenIn;
    address tokenOut;
    uint256 maxSpend;
    uint256 minGain;
    address router;
    address allowanceTarget;
    uint256 approveAmt;
    bool resetAllowanceAfter;
    uint256 ethValue;
    bytes routerData;
}

/// @notice Minimal harness acting as a caller for paired SwapGuard open/close tests.
contract GuardBatchCaller {
    receive() external payable {}

    function runPairedSwap(PairedSwapArgs calldata a) external returns (uint256 spent, uint256 received) {
        a.guard.open(a.deadline, a.tokenIn, a.tokenOut, a.maxSpend, a.minGain);
        if (a.tokenIn != address(0) && a.approveAmt > 0) {
            SafeToken.safeForceApprove(a.tokenIn, a.allowanceTarget, a.approveAmt);
        }
        (bool ok, bytes memory ret) = a.router.call{value: a.ethValue}(a.routerData);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        if (a.tokenIn != address(0) && a.resetAllowanceAfter) {
            SafeToken.safeForceApprove(a.tokenIn, a.allowanceTarget, 0);
        }
        return a.guard.close(a.router, a.allowanceTarget);
    }

    function runSequentialTwoSwaps(
        SwapGuard guard,
        uint64 deadline,
        address tokenIn,
        address tokenOut,
        address router,
        uint256 amt1,
        uint256 out1,
        uint256 amt2,
        uint256 out2
    ) external {
        // First swap
        guard.open(deadline, tokenIn, tokenOut, amt1, out1);
        SafeToken.safeForceApprove(tokenIn, router, amt1);
        HonestRouter(payable(router)).swapErc20ToErc20(tokenIn, tokenOut, address(this), address(this), amt1, out1);
        SafeToken.safeForceApprove(tokenIn, router, 0);
        guard.close(router, router);

        // Second swap in same tx (must succeed because transient slots were cleared)
        guard.open(deadline, tokenIn, tokenOut, amt2, out2);
        SafeToken.safeForceApprove(tokenIn, router, amt2);
        HonestRouter(payable(router)).swapErc20ToErc20(tokenIn, tokenOut, address(this), address(this), amt2, out2);
        SafeToken.safeForceApprove(tokenIn, router, 0);
        guard.close(router, router);
    }

    function openTwice(
        SwapGuard guard,
        uint64 deadline,
        address tokenIn,
        address tokenOut,
        uint256 maxSpend,
        uint256 minGain
    ) external {
        guard.open(deadline, tokenIn, tokenOut, maxSpend, minGain);
        guard.open(deadline, tokenIn, tokenOut, maxSpend, minGain);
    }

    function openThenClose(
        SwapGuard guard,
        uint64 deadline,
        address tokenIn,
        address tokenOut,
        uint256 maxSpend,
        uint256 minGain,
        address router,
        address allowanceTarget
    ) external {
        guard.open(deadline, tokenIn, tokenOut, maxSpend, minGain);
        guard.close(router, allowanceTarget);
    }

    function approveRaw(address token, address spender, uint256 amount) external {
        SafeToken.safeForceApprove(token, spender, amount);
    }

    function execGuarded(SwapGuard guard, GuardedSwapParams calldata params)
        external
        payable
        returns (uint256, uint256)
    {
        return guard.executeGuardedSwap{value: msg.value}(params);
    }
}

contract SwapGuardTest is TestBase {
    address internal constant CANONICAL_EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    SwapGuard internal guard;
    GuardBatchCaller internal caller;
    MockERC20 internal usdc;
    MockERC20 internal weth;
    MockUSDT internal usdt;
    HonestRouter internal honestRouter;
    MockAllowanceHolder internal holder;
    AllowanceHolderRouter internal holderRouter;
    OverdraftRouter internal overdraftRouter;
    SandwichRouter internal sandwichRouter;
    ReentrantRouter internal reentrantRouter;
    RevertingRouter internal revertingRouter;

    function setUp() public {
        vm.warp(1_760_000_000);
        guard = new SwapGuard(CANONICAL_EP);
        caller = new GuardBatchCaller();

        usdc = new MockERC20("USD Coin", "USDC", 6);
        weth = new MockERC20("Wrapped Ether", "WETH", 18);
        usdt = new MockUSDT();

        honestRouter = new HonestRouter();
        holder = new MockAllowanceHolder();
        holderRouter = new AllowanceHolderRouter(holder);
        overdraftRouter = new OverdraftRouter();
        sandwichRouter = new SandwichRouter();
        reentrantRouter = new ReentrantRouter();
        revertingRouter = new RevertingRouter();

        usdc.mint(address(caller), 10_000e6);
        usdt.mint(address(caller), 10_000e6);
        weth.mint(address(honestRouter), 100 ether);
        weth.mint(address(holderRouter), 100 ether);
        weth.mint(address(overdraftRouter), 100 ether);
        weth.mint(address(sandwichRouter), 100 ether);
        usdc.mint(address(honestRouter), 100_000e6);
        vm.deal(address(caller), 20 ether);
        vm.deal(address(honestRouter), 20 ether);
    }

    // -------------------------------------------------------------------------
    // Paired open / close Happy Paths
    // -------------------------------------------------------------------------

    function test_PairedSwap_ERC20ToERC20_AndClearsTransientSlot() public {
        uint64 deadline = uint64(block.timestamp); // exact boundary succeeds
        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(usdc), address(weth), address(caller), address(caller), 500e6, 0.2 ether)
        );

        assertFalse(guard.isGuardOpen(address(caller)), "guard initially closed");
        (uint256 spent, uint256 received) = caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                deadline,
                address(usdc),
                address(weth),
                500e6,
                0.2 ether,
                address(honestRouter),
                address(honestRouter),
                500e6,
                true,
                0,
                data
            )
        );

        assertEq(spent, 500e6);
        assertEq(received, 0.2 ether);
        assertEq(usdc.allowance(address(caller), address(honestRouter)), 0);
        assertFalse(guard.isGuardOpen(address(caller)), "guard transient slot cleared");
    }

    function test_PairedSwap_NativeEthToERC20_WithRefund() public {
        bytes memory data = abi.encodeCall(
            HonestRouter.swapEthToErc20,
            (address(usdc), address(caller), 2_500e6, 0.1 ether)
        );

        (uint256 spent, uint256 received) = caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(0),
                address(usdc),
                1 ether,
                2_500e6,
                address(honestRouter),
                address(0),
                0,
                false,
                1 ether,
                data
            )
        );

        // Sent 1 ETH, received 0.1 ETH refund => net spent 0.9 ETH <= 1 ETH maxSpend
        assertEq(spent, 0.9 ether);
        assertEq(received, 2_500e6);
        assertFalse(guard.isGuardOpen(address(caller)));
    }

    function test_PairedSwap_ERC20ToNativeEth() public {
        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToEth,
            (address(usdc), address(caller), payable(address(caller)), 1_000e6, 0.4 ether)
        );

        (uint256 spent, uint256 received) = caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(0),
                1_000e6,
                0.4 ether,
                address(honestRouter),
                address(honestRouter),
                1_000e6,
                true,
                0,
                data
            )
        );

        assertEq(spent, 1_000e6);
        assertEq(received, 0.4 ether);
    }

    function test_PairedSwap_SeparateAllowanceHolder_AndUSDT() public {
        // Simulate pre-existing dirty non-zero USDT allowance to AllowanceHolder!
        vm.prank(address(caller));
        usdt.approve(address(holder), 123);
        assertEq(usdt.allowance(address(caller), address(holder)), 123);

        bytes memory data = abi.encodeCall(
            AllowanceHolderRouter.swapViaHolder,
            (address(usdt), address(weth), address(caller), address(caller), 500e6, 0.2 ether)
        );

        (uint256 spent, uint256 received) = caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdt),
                address(weth),
                500e6,
                0.2 ether,
                address(holderRouter),
                address(holder),
                500e6,
                true,
                0,
                data
            )
        );

        assertEq(spent, 500e6);
        assertEq(received, 0.2 ether);
        assertEq(usdt.allowance(address(caller), address(holder)), 0);
        assertEq(usdt.allowance(address(caller), address(holderRouter)), 0);
    }

    function test_PairedSwap_SequentialSwapsInSameTx() public {
        caller.runSequentialTwoSwaps(
            guard,
            uint64(block.timestamp + 60),
            address(usdc),
            address(weth),
            address(honestRouter),
            100e6,
            0.04 ether,
            200e6,
            0.08 ether
        );
        assertFalse(guard.isGuardOpen(address(caller)));
    }

    // -------------------------------------------------------------------------
    // Adversarial Tests: Overdraft, Sandwich, Expired, Leftover Allowance
    // -------------------------------------------------------------------------

    function test_Revert_HostileOverdraftRouter_ExceedsMaxSpend() public {
        // Suppose caller had excessive approval (501e6) while guard maxSpend is 500e6
        bytes memory data = abi.encodeCall(
            OverdraftRouter.drainExcess,
            (address(usdc), address(weth), address(caller), 500e6 + 1, 0.2 ether)
        );

        vm.expectRevert(
            abi.encodeWithSelector(SwapGuard.MaxSpendExceeded.selector, 500e6 + 1, 500e6)
        );
        caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                0.2 ether,
                address(overdraftRouter),
                address(overdraftRouter),
                500e6 + 1,
                true,
                0,
                data
            )
        );
    }

    function test_Revert_SandwichRouter_ReturnsMinGainMinusOne() public {
        uint256 minGain = 0.2 ether;
        bytes memory data = abi.encodeCall(
            SandwichRouter.sandwichSwap,
            (address(usdc), address(weth), address(caller), 500e6, minGain - 1)
        );

        vm.expectRevert(
            abi.encodeWithSelector(SwapGuard.MinGainNotMet.selector, minGain - 1, minGain)
        );
        caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                minGain,
                address(sandwichRouter),
                address(sandwichRouter),
                500e6,
                true,
                0,
                data
            )
        );
    }

    function test_Revert_ExpiredDeadline() public {
        uint64 expired = uint64(block.timestamp - 1);
        vm.expectRevert(
            abi.encodeWithSelector(SwapGuard.DeadlineExpired.selector, expired, block.timestamp)
        );
        vm.prank(address(caller));
        guard.open(expired, address(usdc), address(weth), 500e6, 0.2 ether);
    }

    function test_Revert_LeftoverAllowanceAttack_ToAllowanceTarget() public {
        // Router only pulls 400e6 out of 500e6 approved, and batch fails to reset allowance to 0!
        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(usdc), address(weth), address(caller), address(caller), 400e6, 0.2 ether)
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                SwapGuard.ResidualAllowanceNonZero.selector,
                address(usdc),
                address(honestRouter),
                100e6
            )
        );
        caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                0.2 ether,
                address(honestRouter),
                address(honestRouter),
                500e6,
                false, // forgot to reset allowance!
                0,
                data
            )
        );
    }

    function test_Revert_LeftoverAllowanceAttack_ToRouterWhenDistinctFromHolder() public {
        // Pre-existing rogue allowance directly to holderRouter even though allowanceTarget is holder!
        caller.approveRaw(address(usdc), address(holderRouter), 1);

        bytes memory data = abi.encodeCall(
            AllowanceHolderRouter.swapViaHolder,
            (address(usdc), address(weth), address(caller), address(caller), 500e6, 0.2 ether)
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                SwapGuard.ResidualAllowanceNonZero.selector,
                address(usdc),
                address(holderRouter),
                1
            )
        );
        caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                0.2 ether,
                address(holderRouter),
                address(holder),
                500e6,
                true,
                0,
                data
            )
        );
    }

    // -------------------------------------------------------------------------
    // Adversarial Tests: Reentrancy & Forbidden Router/Target Rejection
    // -------------------------------------------------------------------------

    function test_Revert_DoubleOpenReentrancy() public {
        vm.expectRevert(abi.encodeWithSelector(SwapGuard.GuardAlreadyOpen.selector, address(caller)));
        caller.openTwice(
            guard,
            uint64(block.timestamp + 60),
            address(usdc),
            address(weth),
            500e6,
            1
        );
    }

    function test_TransientStorageAutoClearsAcrossSeparateTransactions() public {
        // Under EIP-1153 (and Foundry isolate=true), transient storage is wiped at tx boundary.
        vm.prank(address(caller));
        guard.open(uint64(block.timestamp + 60), address(usdc), address(weth), 500e6, 1);

        assertFalse(guard.isGuardOpen(address(caller)), "transient slot cleared across tx");
    }

    function test_Revert_CloseWithoutOpen() public {
        vm.prank(address(caller));
        vm.expectRevert(abi.encodeWithSelector(SwapGuard.GuardNotOpen.selector, address(caller)));
        guard.close(address(honestRouter), address(honestRouter));
    }

    function test_Revert_RouterReentersSwapGuardClose() public {
        // Router tries to close caller's guard: reverts GuardNotOpen(reentrantRouter) because keyed by msg.sender!
        bytes memory data = abi.encodeCall(
            ReentrantRouter.attack,
            (
                ReentrantRouter.AttackMode.ReenterGuardClose,
                address(guard),
                address(0),
                address(usdc),
                address(weth),
                500e6
            )
        );

        vm.expectRevert(abi.encodeWithSelector(SwapGuard.GuardNotOpen.selector, address(reentrantRouter)));
        caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                1,
                address(reentrantRouter),
                address(reentrantRouter),
                500e6,
                true,
                0,
                data
            )
        );
    }

    function test_Revert_MaliciousReenteringTokenOnApprove() public {
        MockReenteringToken evilToken = new MockReenteringToken();
        evilToken.mint(address(caller), 1_000);
        // Token tries to call SwapGuard.open during approve (note: msg.sender to guard is evilToken,
        // so evilToken's own guard open fails because tokenIn == msg.sender!).
        evilToken.configureAttack(address(guard), address(weth), true, false, false);

        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(evilToken), address(weth), address(caller), address(caller), 100, 1 ether)
        );

        vm.expectRevert();
        caller.runPairedSwap(
            PairedSwapArgs(
                guard,
                uint64(block.timestamp + 60),
                address(evilToken),
                address(weth),
                100,
                1 ether,
                address(honestRouter),
                address(honestRouter),
                100,
                true,
                0,
                data
            )
        );
    }

    function test_Revert_ForbiddenRoutersInClose() public {
        address[7] memory forbidden = [
            address(0),
            address(usdc),       // tokenIn
            address(weth),       // tokenOut
            address(caller),     // msg.sender
            CANONICAL_EP,        // EntryPoint
            address(guard),      // SwapGuard itself
            address(0xBEEF)      // EOA (no code)
        ];

        for (uint256 i = 0; i < forbidden.length; i++) {
            vm.expectRevert(abi.encodeWithSelector(SwapGuard.InvalidRouter.selector, forbidden[i]));
            caller.openThenClose(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                1,
                forbidden[i],
                address(honestRouter)
            );
        }
    }

    function test_Revert_ForbiddenAllowanceTargetsInCloseAndExecuteGuardedSwap() public {
        address eoa = address(0xCAFE);
        address[7] memory forbidden = [
            address(0),
            address(usdc),       // tokenIn
            address(weth),       // tokenOut
            address(caller),     // msg.sender
            CANONICAL_EP,        // EntryPoint
            address(guard),      // SwapGuard itself
            eoa                  // EOA (zero code)
        ];

        for (uint256 i = 0; i < forbidden.length; i++) {
            vm.expectRevert(abi.encodeWithSelector(SwapGuard.InvalidAllowanceTarget.selector, forbidden[i]));
            caller.openThenClose(
                guard,
                uint64(block.timestamp + 60),
                address(usdc),
                address(weth),
                500e6,
                1,
                address(honestRouter),
                forbidden[i]
            );
        }

        // Also reject EOA allowanceTarget in standalone SwapGuard.executeGuardedSwap
        GuardedSwapParams memory pEoa = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(weth),
            amountIn: 100e6,
            maxSpend: 100e6,
            minGain: 1,
            router: address(honestRouter),
            allowanceTarget: eoa,
            routerCalldata: ""
        });
        vm.expectRevert(abi.encodeWithSelector(SwapGuard.InvalidAllowanceTarget.selector, eoa));
        caller.execGuarded(guard, pEoa);
    }

    function test_Revert_UnexpectedDirectEthToSwapGuard() public {
        vm.expectRevert(SwapGuard.UnexpectedEth.selector);
        (bool ok, ) = address(guard).call{value: 1 ether}("");
        // Forge expectRevert intercepts low-level call revert if checked properly; force check:
        assertTrue(ok);
    }

    // -------------------------------------------------------------------------
    // Standalone SwapGuard.executeGuardedSwap Tests (USDT, FOT, ReturnFalse, ETH)
    // -------------------------------------------------------------------------

    function test_ExecuteGuardedSwap_USDT_NoBoolAndNonZeroReset() public {
        // Pollute SwapGuard's own USDT allowance to honestRouter first via prank to force zero-reset path!
        vm.prank(address(guard));
        usdt.approve(address(honestRouter), 777);
        assertEq(usdt.allowance(address(guard), address(honestRouter)), 777);

        // Caller approves exact amountIn to SwapGuard (using USDT approve).
        caller.approveRaw(address(usdt), address(guard), 500e6);

        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(usdt), address(weth), address(guard), address(caller), 500e6, 0.2 ether)
        );

        GuardedSwapParams memory p = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdt),
            tokenOut: address(weth),
            amountIn: 500e6,
            maxSpend: 500e6,
            minGain: 0.2 ether,
            router: address(honestRouter),
            allowanceTarget: address(honestRouter),
            routerCalldata: data
        });

        (uint256 spent, uint256 received) = caller.execGuarded(guard, p);
        assertEq(spent, 500e6);
        assertEq(received, 0.2 ether);
        assertEq(usdt.allowance(address(guard), address(honestRouter)), 0);
        assertEq(usdt.allowance(address(caller), address(guard)), 0);
        assertFalse(guard.isGuardOpen(address(caller)));
    }

    function test_ExecuteGuardedSwap_ReturnFalseERC20_Reverts() public {
        MockReturnFalseERC20 bad = new MockReturnFalseERC20();
        bad.mint(address(caller), 1_000e6);
        caller.approveRaw(address(bad), address(guard), 500e6);

        // Force approve(0) to return false without reverting!
        bad.setFailModes(false, true, false);

        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(bad), address(weth), address(guard), address(caller), 500e6, 0.2 ether)
        );

        GuardedSwapParams memory p = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(bad),
            tokenOut: address(weth),
            amountIn: 500e6,
            maxSpend: 500e6,
            minGain: 0.2 ether,
            router: address(honestRouter),
            allowanceTarget: address(honestRouter),
            routerCalldata: data
        });

        vm.expectRevert(
            abi.encodeWithSelector(SafeToken.ApproveFailed.selector, address(bad), address(honestRouter), 0)
        );
        caller.execGuarded(guard, p);
    }

    function test_ExecuteGuardedSwap_FeeOnTransfer_DoesNotLeakPreexistingDust() public {
        MockFeeOnTransferERC20 fot = new MockFeeOnTransferERC20("FeeToken", "FOT", 6, 500); // 5% fee
        fot.mint(address(guard), 999e6); // pre-existing dust stuck on SwapGuard
        fot.mint(address(caller), 1_000e6);
        caller.approveRaw(address(fot), address(guard), 500e6);

        // Caller loses 500e6; SwapGuard receives 475e6 (5% fee); router pulls exact 475e6!
        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(fot), address(weth), address(guard), address(caller), 475e6, 0.19 ether)
        );

        GuardedSwapParams memory p = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(fot),
            tokenOut: address(weth),
            amountIn: 500e6,
            maxSpend: 500e6,
            minGain: 0.19 ether,
            router: address(honestRouter),
            allowanceTarget: address(honestRouter),
            routerCalldata: data
        });

        (uint256 spent, uint256 received) = caller.execGuarded(guard, p);
        assertEq(spent, 500e6);
        assertEq(received, 0.19 ether);
        assertEq(fot.balanceOf(address(guard)), 999e6, "pre-existing dust untouched");
    }

    function test_ExecuteGuardedSwap_ERC20ToEth_RouterSendsEthToSwapGuardForwardedToCaller() public {
        caller.approveRaw(address(usdc), address(guard), 1_000e6);
        // Router sends ETH to SwapGuard (msg.sender from router POV); SwapGuard forwards to caller!
        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToEth,
            (address(usdc), address(guard), payable(address(guard)), 1_000e6, 0.5 ether)
        );

        GuardedSwapParams memory p = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(0),
            amountIn: 1_000e6,
            maxSpend: 1_000e6,
            minGain: 0.5 ether,
            router: address(honestRouter),
            allowanceTarget: address(honestRouter),
            routerCalldata: data
        });

        uint256 ethBefore = address(caller).balance;
        (uint256 spent, uint256 received) = caller.execGuarded(guard, p);
        assertEq(spent, 1_000e6);
        assertEq(received, 0.5 ether);
        assertEq(address(caller).balance, ethBefore + 0.5 ether);
        assertEq(address(guard).balance, 0);
    }

    function test_ExecuteGuardedSwap_NativeEthToERC20_WithRefund() public {
        bytes memory data = abi.encodeCall(
            HonestRouter.swapEthToErc20,
            (address(usdc), address(caller), 2_000e6, 0.25 ether)
        );

        GuardedSwapParams memory p = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(0),
            tokenOut: address(usdc),
            amountIn: 1 ether,
            maxSpend: 1 ether,
            minGain: 2_000e6,
            router: address(honestRouter),
            allowanceTarget: address(0),
            routerCalldata: data
        });

        (uint256 spent, uint256 received) = caller.execGuarded{value: 1 ether}(guard, p);
        assertEq(spent, 0.75 ether);
        assertEq(received, 2_000e6);
        assertEq(address(guard).balance, 0);
    }

    function test_ExecuteGuardedSwap_RevertsOnReentrancyAndBubblesRouterRevert() public {
        caller.approveRaw(address(usdc), address(guard), 100e6);

        // 1. Router attempts to re-enter SwapGuard.executeGuardedSwap using a valid distinct router address
        bytes memory attackData = abi.encodeCall(
            ReentrantRouter.attack,
            (
                ReentrantRouter.AttackMode.ReenterGuardExecute,
                address(guard),
                address(honestRouter),
                address(usdc),
                address(weth),
                100e6
            )
        );
        GuardedSwapParams memory p1 = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(weth),
            amountIn: 100e6,
            maxSpend: 100e6,
            minGain: 1,
            router: address(reentrantRouter),
            allowanceTarget: address(reentrantRouter),
            routerCalldata: attackData
        });
        vm.expectRevert(SwapGuard.ReentrancyBlocked.selector);
        caller.execGuarded(guard, p1);

        // 2. Reverting router bubbles custom error cleanly
        GuardedSwapParams memory p2 = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(weth),
            amountIn: 100e6,
            maxSpend: 100e6,
            minGain: 1,
            router: address(revertingRouter),
            allowanceTarget: address(revertingRouter),
            routerCalldata: abi.encodeCall(RevertingRouter.alwaysRevert, (42))
        });
        vm.expectRevert(abi.encodeWithSelector(RevertingRouter.RouterCustomFailure.selector, 42));
        caller.execGuarded(guard, p2);
    }

    // -------------------------------------------------------------------------
    // Fuzz Test: Exact Bound Invariant Enforcement
    // -------------------------------------------------------------------------

    function testFuzz_SwapGuardEnforcesExactSpendAndGainBounds(
        uint256 actualSpend,
        uint256 maxSpend,
        uint256 actualGain,
        uint256 minGain
    ) public {
        actualSpend = bound(actualSpend, 1, 5_000e6);
        maxSpend = bound(maxSpend, 1, 5_000e6);
        actualGain = bound(actualGain, 1, 50 ether);
        minGain = bound(minGain, 1, 50 ether);

        bytes memory data = abi.encodeCall(
            HonestRouter.swapErc20ToErc20,
            (address(usdc), address(weth), address(caller), address(caller), actualSpend, actualGain)
        );

        PairedSwapArgs memory args = PairedSwapArgs(
            guard,
            uint64(block.timestamp + 60),
            address(usdc),
            address(weth),
            maxSpend,
            minGain,
            address(honestRouter),
            address(honestRouter),
            actualSpend,
            true,
            0,
            data
        );

        if (actualSpend > maxSpend) {
            vm.expectRevert(
                abi.encodeWithSelector(SwapGuard.MaxSpendExceeded.selector, actualSpend, maxSpend)
            );
            caller.runPairedSwap(args);
        } else if (actualGain < minGain) {
            vm.expectRevert(
                abi.encodeWithSelector(SwapGuard.MinGainNotMet.selector, actualGain, minGain)
            );
            caller.runPairedSwap(args);
        } else {
            (uint256 spent, uint256 received) = caller.runPairedSwap(args);
            assertEq(spent, actualSpend);
            assertEq(received, actualGain);
            assertFalse(guard.isGuardOpen(address(caller)));
        }
    }
}
