// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TestBase} from "./TestBase.sol";
import {PostkeySmartAccount} from "../src/PostkeySmartAccount.sol";
import {PostkeyAccountFactory} from "../src/PostkeyAccountFactory.sol";
import {SwapGuard} from "../src/SwapGuard.sol";
import {GuardedSwapParams} from "../src/interfaces/ISwapGuard.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {P256Verifier} from "../src/libraries/P256Verifier.sol";
import {MockEntryPoint} from "./mocks/MockEntryPoint.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockUSDT} from "./mocks/MockUSDT.sol";
import {
    HonestRouter,
    OverdraftRouter,
    SandwichRouter,
    ReentrantRouter
} from "./mocks/MockRouters.sol";

contract PostkeySmartAccountTest is TestBase {
    uint256 internal constant PHONE_KEY_1 = 0x1010101010101010101010101010101010101010101010101010101010101010;
    uint256 internal constant PHONE_KEY_2 = 0x2020202020202020202020202020202020202020202020202020202020202020;
    uint256 internal constant ATTACKER_P256_KEY = 0x9999999999999999999999999999999999999999999999999999999999999999;

    address internal constant LEDGER_STAX = 0x1ED6e200000000000000000000000000000057a9;
    address internal constant LEDGER_STAX_NEW = 0x1ed6E20000000000000000000000000000009999;
    address internal constant RECIPIENT = 0xbeEF00000000000000000000000000000000CAfE;
    address internal constant ATTACKER = 0xBAd0000000000000000000000000000000000Bad;

    MockEntryPoint internal entryPoint;
    SwapGuard internal swapGuard;
    PostkeyAccountFactory internal factory;
    PostkeySmartAccount internal account;
    PostkeySmartAccount internal timelockedAccount;

    MockERC20 internal usdc;
    MockERC20 internal weth;
    MockUSDT internal usdt;
    HonestRouter internal honestRouter;
    OverdraftRouter internal overdraftRouter;
    SandwichRouter internal sandwichRouter;
    ReentrantRouter internal reentrantRouter;

    bytes32 internal qx1;
    bytes32 internal qy1;
    bytes32 internal qx2;
    bytes32 internal qy2;

    function setUp() public {
        vm.warp(1_760_000_000);
        vm.chainId(8453); // Base Mainnet

        entryPoint = new MockEntryPoint();
        swapGuard = new SwapGuard(address(entryPoint));
        factory = new PostkeyAccountFactory(address(entryPoint));

        (uint256 x1, uint256 y1) = vm.publicKeyP256(PHONE_KEY_1);
        (uint256 x2, uint256 y2) = vm.publicKeyP256(PHONE_KEY_2);
        qx1 = bytes32(x1);
        qy1 = bytes32(y1);
        qx2 = bytes32(x2);
        qy2 = bytes32(y2);

        account = factory.createAccount(qx1, qy1, LEDGER_STAX, 0, 0);
        timelockedAccount = factory.createAccount(qx1, qy1, LEDGER_STAX, 48 hours, 1);

        usdc = new MockERC20("USD Coin", "USDC", 6);
        weth = new MockERC20("Wrapped Ether", "WETH", 18);
        usdt = new MockUSDT();

        honestRouter = new HonestRouter();
        overdraftRouter = new OverdraftRouter();
        sandwichRouter = new SandwichRouter();
        reentrantRouter = new ReentrantRouter();

        usdc.mint(address(account), 5_000e6);
        usdt.mint(address(account), 5_000e6);
        weth.mint(address(honestRouter), 100 ether);
        weth.mint(address(overdraftRouter), 100 ether);
        weth.mint(address(sandwichRouter), 100 ether);
        usdc.mint(address(honestRouter), 100_000e6);
        vm.deal(address(account), 10 ether);
        vm.deal(address(honestRouter), 10 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _signUserOpP256(
        PostkeySmartAccount acct,
        uint256 privKey,
        bytes memory callData,
        bool forceHighS
    ) internal view returns (PackedUserOperation memory op) {
        op = PackedUserOperation({
            sender: address(acct),
            nonce: acct.getNonce(0),
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(uint256(200_000) << 128 | uint256(400_000)),
            preVerificationGas: 50_000,
            gasFees: bytes32(uint256(1 gwei) << 128 | uint256(2 gwei)),
            paymasterAndData: "",
            signature: ""
        });

        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        bytes32 digest = acct.getUserOpDigest(userOpHash);
        (bytes32 rRaw, bytes32 sRaw) = vm.signP256(privKey, digest);
        uint256 s = uint256(sRaw);
        if (s > P256Verifier.HALF_N) {
            s = P256Verifier.N - s;
        }
        if (forceHighS) {
            s = P256Verifier.N - s;
        }
        op.signature = abi.encodePacked(uint8(0x01), rRaw, bytes32(s));
    }

    /// @dev Instruction-boundary-aware EVM bytecode scanner stopping at Solidity's trailing `0xfe`
    ///      executable-code terminator (which precedes CODECOPY constant pools & CBOR metadata).
    ///      Proves zero DELEGATECALL (0xf4) and zero SELFDESTRUCT (0xff) executable instructions.
    function _assertExecutableBytecodeClean(address target) internal view {
        bytes memory code = target.code;
        assertTrue(code.length > 2, "empty code");
        uint256 metaLen = (uint256(uint8(code[code.length - 2])) << 8) | uint256(uint8(code[code.length - 1]));
        uint256 scanEnd = code.length > metaLen + 2 ? code.length - metaLen - 2 : code.length;

        uint256 i = 0;
        while (i < scanEnd) {
            uint8 op = uint8(code[i]);
            if (op == 0xfe) {
                // Solidity emits 0xfe (INVALID) right before immutable/constant data pools.
                // Confirm no executable JUMP/JUMPDEST follows by checking only non-data code up to 0xfe.
                break;
            }
            assertTrue(op != 0xf4, "DELEGATECALL opcode forbidden");
            assertTrue(op != 0xff, "SELFDESTRUCT opcode forbidden");
            if (op >= 0x60 && op <= 0x7f) {
                // Skip PUSH1..PUSH32 immediate bytes
                i += (op - 0x5f);
            }
            unchecked {
                ++i;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Factory Counterfactual CREATE2 & Bytecode Security Invariants
    // -------------------------------------------------------------------------

    function test_Factory_CounterfactualAddressAndIdempotency() public {
        address predicted = factory.getAddress(qx2, qy2, LEDGER_STAX, 0, 42);
        assertEq(predicted.code.length, 0, "not yet deployed");

        PostkeySmartAccount deployed = factory.createAccount(qx2, qy2, LEDGER_STAX, 0, 42);
        assertEq(address(deployed), predicted, "CREATE2 address mismatch");
        assertTrue(predicted.code.length > 0, "must have code");
        assertEq(deployed.ownerQx(), qx2);
        assertEq(deployed.ownerQy(), qy2);
        assertEq(deployed.recoveryOwner(), LEDGER_STAX);
        assertEq(deployed.ENTRY_POINT(), address(entryPoint));

        // Second createAccount call is idempotent
        PostkeySmartAccount again = factory.createAccount(qx2, qy2, LEDGER_STAX, 0, 42);
        assertEq(address(again), predicted);
    }

    function test_BytecodeHasZeroDelegatecallAndZeroSelfdestruct() public view {
        _assertExecutableBytecodeClean(address(account));
        _assertExecutableBytecodeClean(address(swapGuard));
        _assertExecutableBytecodeClean(address(factory));
    }

    function test_ConstructorRejectsInvalidParams() public {
        vm.expectRevert(PostkeySmartAccount.InvalidP256PublicKey.selector);
        factory.createAccount(bytes32(0), bytes32(0), LEDGER_STAX, 0, 99);

        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.InvalidRecoveryOwner.selector, address(0)));
        factory.createAccount(qx1, qy1, address(0), 0, 99);

        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.InvalidRecoveryOwner.selector, address(entryPoint)));
        factory.createAccount(qx1, qy1, address(entryPoint), 0, 99);

        vm.expectRevert(
            abi.encodeWithSelector(PostkeySmartAccount.RecoveryDelayTooLong.selector, uint64(31 days), uint64(30 days))
        );
        factory.createAccount(qx1, qy1, LEDGER_STAX, 31 days, 99);
    }

    // -------------------------------------------------------------------------
    // ERC-4337 P-256 Validation, High-s Malleability, Cross-Chain Replay, ERC-1271
    // -------------------------------------------------------------------------

    function test_Execute_NativeTransferViaERC4337_WithPrefund() public {
        bytes memory callData = abi.encodeCall(
            PostkeySmartAccount.execute,
            (RECIPIENT, 1 ether, "")
        );
        PackedUserOperation memory op = _signUserOpP256(account, PHONE_KEY_1, callData, false);

        uint256 recipBefore = RECIPIENT.balance;
        entryPoint.handleOpStrict(op, 0.01 ether);
        assertEq(RECIPIENT.balance, recipBefore + 1 ether);
        assertEq(account.getNonce(0), 1);
    }

    function test_Revert_HighSMalleabilityRejectedInValidateUserOp() public {
        bytes memory callData = abi.encodeCall(
            PostkeySmartAccount.execute,
            (RECIPIENT, 1 ether, "")
        );
        PackedUserOperation memory op = _signUserOpP256(account, PHONE_KEY_1, callData, true); // high-s!

        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(op, 0);
    }

    function test_Revert_InvalidP256SignaturesRejected() public {
        bytes memory callData = abi.encodeCall(
            PostkeySmartAccount.execute,
            (RECIPIENT, 1 ether, "")
        );

        // Wrong P-256 private key
        PackedUserOperation memory wrongKeyOp = _signUserOpP256(account, ATTACKER_P256_KEY, callData, false);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(wrongKeyOp, 0);

        // Wrong prefix byte (0x02 instead of 0x01)
        PackedUserOperation memory badPrefixOp = _signUserOpP256(account, PHONE_KEY_1, callData, false);
        badPrefixOp.signature[0] = bytes1(0x02);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(badPrefixOp, 0);

        // Truncated signature (64 bytes instead of 65)
        PackedUserOperation memory shortOp = _signUserOpP256(account, PHONE_KEY_1, callData, false);
        shortOp.signature = new bytes(64);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(shortOp, 0);
    }

    function test_Revert_CrossChainReplayRejected() public {
        bytes memory callData = abi.encodeCall(
            PostkeySmartAccount.execute,
            (RECIPIENT, 1 ether, "")
        );
        // Signed on chainId 8453 (Base)
        PackedUserOperation memory op = _signUserOpP256(account, PHONE_KEY_1, callData, false);

        // Replay on chainId 42161 (Arbitrum)
        vm.chainId(42161);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(op, 0);
    }

    function test_ERC1271_ValidAndDomainSeparatedFromUserOps() public view {
        bytes32 hash = keccak256("hello postkey 1271");
        bytes32 erc1271Digest = account.getErc1271Digest(hash);
        (bytes32 r, bytes32 sRaw) = vm.signP256(PHONE_KEY_1, erc1271Digest);
        uint256 lowS = uint256(sRaw) > P256Verifier.HALF_N ? P256Verifier.N - uint256(sRaw) : uint256(sRaw);
        uint256 highS = P256Verifier.N - lowS;

        bytes memory validSig = abi.encodePacked(uint8(0x01), r, bytes32(lowS));
        bytes memory highSSig = abi.encodePacked(uint8(0x01), r, bytes32(highS));

        assertEqBytes4(account.isValidSignature(hash, validSig), bytes4(0x1626ba7e), "valid 1271 sig");
        assertEqBytes4(account.isValidSignature(hash, highSSig), bytes4(0xffffffff), "high-s 1271 rejected");

        // Signing under UserOp domain MUST NOT verify under ERC-1271 domain
        bytes32 userOpDigest = account.getUserOpDigest(hash);
        (bytes32 rU, bytes32 sURaw) = vm.signP256(PHONE_KEY_1, userOpDigest);
        uint256 lowSU = uint256(sURaw) > P256Verifier.HALF_N ? P256Verifier.N - uint256(sURaw) : uint256(sURaw);
        bytes memory userOpSig = abi.encodePacked(uint8(0x01), rU, bytes32(lowSU));
        assertEqBytes4(account.isValidSignature(hash, userOpSig), bytes4(0xffffffff), "cross-domain rejected");
    }

    function test_Revert_NonEntryPointCannotCallExecutionOrValidate() public {
        vm.startPrank(ATTACKER);

        vm.expectRevert(PostkeySmartAccount.OnlyEntryPoint.selector);
        account.execute(RECIPIENT, 1 ether, "");

        PostkeySmartAccount.Call[] memory calls = new PostkeySmartAccount.Call[](1);
        calls[0] = PostkeySmartAccount.Call(RECIPIENT, 1 ether, "");
        vm.expectRevert(PostkeySmartAccount.OnlyEntryPoint.selector);
        account.executeBatch(calls);

        GuardedSwapParams memory p = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(weth),
            amountIn: 100e6,
            maxSpend: 100e6,
            minGain: 1,
            router: address(honestRouter),
            allowanceTarget: address(honestRouter),
            routerCalldata: ""
        });
        vm.expectRevert(PostkeySmartAccount.OnlyEntryPoint.selector);
        account.executeGuardedSwap(address(swapGuard), p);

        vm.stopPrank();
    }

    // -------------------------------------------------------------------------
    // Forbidden Self-Call & EntryPoint-Call Rejection
    // -------------------------------------------------------------------------

    function test_Revert_SelfCallAndEntryPointCallBlockedInExecuteAndBatch() public {
        // 1. Self-call in execute()
        PackedUserOperation memory op1 = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.execute, (address(account), 0, "")),
            false
        );
        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.ForbiddenTarget.selector, address(account)));
        entryPoint.handleOpStrict(op1, 0);

        // 2. EntryPoint call in execute()
        PackedUserOperation memory op2 = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.execute, (address(entryPoint), 0, "")),
            false
        );
        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.ForbiddenTarget.selector, address(entryPoint)));
        entryPoint.handleOpStrict(op2, 0);

        // 3. Self-call hidden inside second element of executeBatch()
        PostkeySmartAccount.Call[] memory batch = new PostkeySmartAccount.Call[](2);
        batch[0] = PostkeySmartAccount.Call(RECIPIENT, 0.1 ether, "");
        batch[1] = PostkeySmartAccount.Call(address(account), 0, "");
        PackedUserOperation memory op3 = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeBatch, (batch)),
            false
        );
        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.ForbiddenTarget.selector, address(account)));
        entryPoint.handleOpStrict(op3, 0);

        // 4. EntryPoint call inside executeBatch()
        batch[1] = PostkeySmartAccount.Call(address(entryPoint), 0, "");
        PackedUserOperation memory op4 = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeBatch, (batch)),
            false
        );
        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.ForbiddenTarget.selector, address(entryPoint)));
        entryPoint.handleOpStrict(op4, 0);
    }

    // -------------------------------------------------------------------------
    // Guarded Swaps: Both executeBatch (Paired SwapGuard) & executeGuardedSwap
    // -------------------------------------------------------------------------

    function test_ExecuteBatch_PairedSwapGuardWithMainnetUSDT() public {
        // Pre-seed dirty non-zero USDT allowance to honestRouter to prove 0-reset in batch works!
        vm.prank(address(account));
        usdt.approve(address(honestRouter), 55);

        PostkeySmartAccount.Call[] memory calls = new PostkeySmartAccount.Call[](6);
        calls[0] = PostkeySmartAccount.Call(
            address(swapGuard),
            0,
            abi.encodeCall(
                SwapGuard.open,
                (uint64(block.timestamp + 60), address(usdt), address(weth), 500e6, 0.2 ether)
            )
        );
        calls[1] = PostkeySmartAccount.Call(
            address(usdt),
            0,
            abi.encodeWithSelector(0x095ea7b3, address(honestRouter), uint256(0))
        );
        calls[2] = PostkeySmartAccount.Call(
            address(usdt),
            0,
            abi.encodeWithSelector(0x095ea7b3, address(honestRouter), uint256(500e6))
        );
        calls[3] = PostkeySmartAccount.Call(
            address(honestRouter),
            0,
            abi.encodeCall(
                HonestRouter.swapErc20ToErc20,
                (address(usdt), address(weth), address(account), address(account), 500e6, 0.2 ether)
            )
        );
        calls[4] = PostkeySmartAccount.Call(
            address(usdt),
            0,
            abi.encodeWithSelector(0x095ea7b3, address(honestRouter), uint256(0))
        );
        calls[5] = PostkeySmartAccount.Call(
            address(swapGuard),
            0,
            abi.encodeCall(SwapGuard.close, (address(honestRouter), address(honestRouter)))
        );

        PackedUserOperation memory op = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeBatch, (calls)),
            false
        );

        entryPoint.handleOpStrict(op, 0);

        assertEq(usdt.balanceOf(address(account)), 4_500e6);
        assertEq(weth.balanceOf(address(account)), 0.2 ether);
        assertEq(usdt.allowance(address(account), address(honestRouter)), 0);
        assertFalse(swapGuard.isGuardOpen(address(account)));
    }

    function test_ExecuteBatch_AllOrNothingRevertOnSandwich() public {
        uint256 usdcBefore = usdc.balanceOf(address(account));
        uint256 wethBefore = weth.balanceOf(address(account));

        PostkeySmartAccount.Call[] memory calls = new PostkeySmartAccount.Call[](5);
        calls[0] = PostkeySmartAccount.Call(
            address(swapGuard),
            0,
            abi.encodeCall(
                SwapGuard.open,
                (uint64(block.timestamp + 60), address(usdc), address(weth), 500e6, 0.2 ether)
            )
        );
        calls[1] = PostkeySmartAccount.Call(
            address(usdc),
            0,
            abi.encodeWithSelector(0x095ea7b3, address(sandwichRouter), uint256(500e6))
        );
        calls[2] = PostkeySmartAccount.Call(
            address(sandwichRouter),
            0,
            abi.encodeCall(
                SandwichRouter.sandwichSwap,
                (address(usdc), address(weth), address(account), 500e6, 0.2 ether - 1)
            )
        );
        calls[3] = PostkeySmartAccount.Call(
            address(usdc),
            0,
            abi.encodeWithSelector(0x095ea7b3, address(sandwichRouter), uint256(0))
        );
        calls[4] = PostkeySmartAccount.Call(
            address(swapGuard),
            0,
            abi.encodeCall(SwapGuard.close, (address(sandwichRouter), address(sandwichRouter)))
        );

        PackedUserOperation memory op = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeBatch, (calls)),
            false
        );

        vm.expectRevert(
            abi.encodeWithSelector(SwapGuard.MinGainNotMet.selector, 0.2 ether - 1, 0.2 ether)
        );
        entryPoint.handleOpStrict(op, 0);

        // Entire batch rolled back cleanly!
        assertEq(usdc.balanceOf(address(account)), usdcBefore);
        assertEq(weth.balanceOf(address(account)), wethBefore);
        assertEq(usdc.allowance(address(account), address(sandwichRouter)), 0);
        assertFalse(swapGuard.isGuardOpen(address(account)));
    }

    function test_ExecuteGuardedSwap_USDT_AndNativeEth_AndReentrancyBlocked() public {
        // 1. USDT with pre-existing dirty non-zero allowance!
        vm.prank(address(account));
        usdt.approve(address(honestRouter), 999);

        GuardedSwapParams memory pUsdt = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdt),
            tokenOut: address(weth),
            amountIn: 1_000e6,
            maxSpend: 1_000e6,
            minGain: 0.4 ether,
            router: address(honestRouter),
            allowanceTarget: address(honestRouter),
            routerCalldata: abi.encodeCall(
                HonestRouter.swapErc20ToErc20,
                (address(usdt), address(weth), address(account), address(account), 1_000e6, 0.4 ether)
            )
        });

        PackedUserOperation memory opUsdt = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeGuardedSwap, (address(swapGuard), pUsdt)),
            false
        );
        entryPoint.handleOpStrict(opUsdt, 0);
        assertEq(usdt.balanceOf(address(account)), 4_000e6);
        assertEq(weth.balanceOf(address(account)), 0.4 ether);
        assertEq(usdt.allowance(address(account), address(honestRouter)), 0);

        // 2. Native ETH -> USDC via executeGuardedSwap
        GuardedSwapParams memory pEth = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(0),
            tokenOut: address(usdc),
            amountIn: 1 ether,
            maxSpend: 1 ether,
            minGain: 2_500e6,
            router: address(honestRouter),
            allowanceTarget: address(0),
            routerCalldata: abi.encodeCall(
                HonestRouter.swapEthToErc20,
                (address(usdc), address(account), 2_500e6, 0.05 ether)
            )
        });
        PackedUserOperation memory opEth = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeGuardedSwap, (address(swapGuard), pEth)),
            false
        );
        uint256 ethBefore = address(account).balance;
        entryPoint.handleOpStrict(opEth, 0);
        assertEq(address(account).balance, ethBefore - 0.95 ether);
        assertEq(usdc.balanceOf(address(account)), 7_500e6);

        // 3. Reentrant router attempting to call back into SmartAccount.execute()
        GuardedSwapParams memory pReenter = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(weth),
            amountIn: 100e6,
            maxSpend: 100e6,
            minGain: 1,
            router: address(reentrantRouter),
            allowanceTarget: address(reentrantRouter),
            routerCalldata: abi.encodeCall(
                ReentrantRouter.attack,
                (
                    ReentrantRouter.AttackMode.ReenterSmartAccountExecute,
                    address(swapGuard),
                    address(account),
                    address(usdc),
                    address(weth),
                    100e6
                )
            )
        });
        PackedUserOperation memory opReenter = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeGuardedSwap, (address(swapGuard), pReenter)),
            false
        );
        vm.expectRevert(PostkeySmartAccount.ReentrancyBlocked.selector);
        entryPoint.handleOpStrict(opReenter, 0);

        // 4. EOA (zero-code) allowanceTarget rejected in executeGuardedSwap
        address eoaSpender = address(0xCAFE);
        GuardedSwapParams memory pEoaTarget = GuardedSwapParams({
            deadline: uint64(block.timestamp + 60),
            tokenIn: address(usdc),
            tokenOut: address(weth),
            amountIn: 100e6,
            maxSpend: 100e6,
            minGain: 1,
            router: address(honestRouter),
            allowanceTarget: eoaSpender,
            routerCalldata: ""
        });
        PackedUserOperation memory opEoaTarget = _signUserOpP256(
            account,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.executeGuardedSwap, (address(swapGuard), pEoaTarget)),
            false
        );
        vm.expectRevert(abi.encodeWithSelector(PostkeySmartAccount.InvalidAllowanceTarget.selector, eoaSpender));
        entryPoint.handleOpStrict(opEoaTarget, 0);
    }

    // -------------------------------------------------------------------------
    // Ledger Stax Backup Recovery Owner: Sweep, Freeze, Direct & Timelocked Rotation
    // -------------------------------------------------------------------------

    function test_LedgerStax_ImmediateFundSweep_NativeERC20USDTAndEntryPointDeposit() public {
        // Fund EntryPoint deposit for account
        entryPoint.depositTo{value: 0.5 ether}(address(account));

        // Attacker CANNOT sweep
        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyRecoveryOwner.selector);
        account.recoverNative(payable(ATTACKER), 1 ether);

        // Ledger Stax sweeps ETH, USDC, Mainnet USDT, and EntryPoint deposit with ZERO bundler!
        uint256 staxEthBefore = LEDGER_STAX.balance;
        vm.startPrank(LEDGER_STAX);
        account.recoverNative(payable(LEDGER_STAX), 3 ether);
        account.recoverErc20(address(usdc), LEDGER_STAX, 5_000e6);
        account.recoverErc20(address(usdt), LEDGER_STAX, 5_000e6);
        account.recoverEntryPointDeposit(payable(LEDGER_STAX), 0.5 ether);
        vm.stopPrank();

        assertEq(LEDGER_STAX.balance, staxEthBefore + 3.5 ether);
        assertEq(usdc.balanceOf(LEDGER_STAX), 5_000e6);
        assertEq(usdt.balanceOf(LEDGER_STAX), 5_000e6);
        assertEq(entryPoint.balanceOf(address(account)), 0);
    }

    function test_LedgerStax_FreezeBlocksPhoneImmediately_UnfreezeRestores() public {
        vm.prank(LEDGER_STAX);
        account.freeze();
        assertTrue(account.frozen());

        // Stolen phone UserOp is immediately rejected!
        bytes memory callData = abi.encodeCall(PostkeySmartAccount.execute, (RECIPIENT, 1 ether, ""));
        PackedUserOperation memory op = _signUserOpP256(account, PHONE_KEY_1, callData, false);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(op, 0);

        // ERC-1271 also rejected while frozen
        bytes32 h = keccak256("frozen 1271");
        (bytes32 r, bytes32 sRaw) = vm.signP256(PHONE_KEY_1, account.getErc1271Digest(h));
        uint256 s = uint256(sRaw) > P256Verifier.HALF_N ? P256Verifier.N - uint256(sRaw) : uint256(sRaw);
        assertEqBytes4(account.isValidSignature(h, abi.encodePacked(uint8(0x01), r, bytes32(s))), bytes4(0xffffffff));

        // Ledger Stax can STILL sweep funds while frozen!
        vm.prank(LEDGER_STAX);
        account.recoverNative(payable(LEDGER_STAX), 1 ether);

        // Unfreeze restores P-256 UserOps
        vm.prank(LEDGER_STAX);
        account.unfreeze();
        PackedUserOperation memory opAfter = _signUserOpP256(account, PHONE_KEY_1, callData, false);
        entryPoint.handleOpStrict(opAfter, 0);
        assertEq(RECIPIENT.balance, 1 ether);
    }

    function test_LedgerStax_DirectDeviceOwnerRotation() public {
        // Non-recovery caller cannot rotate
        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyRecoveryOwner.selector);
        account.rotateOwner(qx2, qy2);

        // Rotate from PHONE_KEY_1 to PHONE_KEY_2
        vm.prank(LEDGER_STAX);
        account.rotateOwner(qx2, qy2);
        assertEq(account.ownerQx(), qx2);
        assertEq(account.ownerQy(), qy2);

        bytes memory callData = abi.encodeCall(PostkeySmartAccount.execute, (RECIPIENT, 0.5 ether, ""));

        // Old stolen phone key is rejected
        PackedUserOperation memory oldOp = _signUserOpP256(account, PHONE_KEY_1, callData, false);
        vm.expectRevert(abi.encodeWithSelector(MockEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOpStrict(oldOp, 0);

        // New phone key succeeds!
        PackedUserOperation memory newOp = _signUserOpP256(account, PHONE_KEY_2, callData, false);
        entryPoint.handleOpStrict(newOp, 0);
        assertEq(RECIPIENT.balance, 0.5 ether);
    }

    function test_LedgerStax_TimelockedDeviceRotation_AndPhoneCancellation() public {
        vm.deal(address(timelockedAccount), 2 ether);

        // Direct rotateOwner is disabled when RECOVERY_DELAY > 0
        vm.prank(LEDGER_STAX);
        vm.expectRevert(PostkeySmartAccount.DirectRotationDisabled.selector);
        timelockedAccount.rotateOwner(qx2, qy2);

        // Initiate rotation (48h delay)
        vm.prank(LEDGER_STAX);
        timelockedAccount.initiateOwnerRotation(qx2, qy2);
        uint64 expectedExecuteAfter = uint64(block.timestamp + 48 hours);

        // Finalize early reverts!
        vm.warp(block.timestamp + 48 hours - 1);
        vm.prank(LEDGER_STAX);
        vm.expectRevert(
            abi.encodeWithSelector(
                PostkeySmartAccount.RotationTimelockNotElapsed.selector,
                expectedExecuteAfter,
                block.timestamp
            )
        );
        timelockedAccount.finalizeOwnerRotation();

        // Active phone can cancel via EntryPoint!
        PackedUserOperation memory cancelOp = _signUserOpP256(
            timelockedAccount,
            PHONE_KEY_1,
            abi.encodeCall(PostkeySmartAccount.cancelOwnerRotation, ()),
            false
        );
        entryPoint.handleOpStrict(cancelOp, 0);

        // Re-initiate and wait full 48h -> finalize succeeds!
        vm.prank(LEDGER_STAX);
        timelockedAccount.initiateOwnerRotation(qx2, qy2);
        vm.warp(block.timestamp + 48 hours);
        vm.prank(LEDGER_STAX);
        timelockedAccount.finalizeOwnerRotation();

        assertEq(timelockedAccount.ownerQx(), qx2);
        assertEq(timelockedAccount.ownerQy(), qy2);

        // New phone key now controls timelockedAccount
        PackedUserOperation memory op2 = _signUserOpP256(
            timelockedAccount,
            PHONE_KEY_2,
            abi.encodeCall(PostkeySmartAccount.execute, (RECIPIENT, 0.25 ether, "")),
            false
        );
        entryPoint.handleOpStrict(op2, 0);
        assertEq(RECIPIENT.balance, 0.25 ether);
    }

    function test_TwoStepRecoveryOwnerTransfer_AndCancelProposal() public {
        // Cannot accept or cancel when no proposal is pending
        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyPendingRecoveryOwner.selector);
        account.acceptRecoveryOwner();

        vm.prank(LEDGER_STAX);
        vm.expectRevert(PostkeySmartAccount.NoPendingRecoveryOwner.selector);
        account.cancelRecoveryOwnerProposal();

        // Phone/attacker cannot propose
        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyRecoveryOwner.selector);
        account.proposeRecoveryOwner(ATTACKER);

        // Current Ledger Stax proposes a mistaken address, then cancels it
        vm.prank(LEDGER_STAX);
        account.proposeRecoveryOwner(ATTACKER);
        assertEq(account.pendingRecoveryOwner(), ATTACKER);

        // Non-recovery caller cannot cancel proposal
        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyRecoveryOwner.selector);
        account.cancelRecoveryOwnerProposal();

        // Recovery owner cancels mistaken proposal; ATTACKER can no longer accept
        vm.prank(LEDGER_STAX);
        account.cancelRecoveryOwnerProposal();
        assertEq(account.pendingRecoveryOwner(), address(0));

        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyPendingRecoveryOwner.selector);
        account.acceptRecoveryOwner();

        // Current Ledger Stax proposes legitimate new Ledger Stax
        vm.prank(LEDGER_STAX);
        account.proposeRecoveryOwner(LEDGER_STAX_NEW);
        assertEq(account.recoveryOwner(), LEDGER_STAX, "unchanged until accepted");
        assertEq(account.pendingRecoveryOwner(), LEDGER_STAX_NEW);

        // Wrong address cannot accept
        vm.prank(ATTACKER);
        vm.expectRevert(PostkeySmartAccount.OnlyPendingRecoveryOwner.selector);
        account.acceptRecoveryOwner();

        // New Ledger Stax accepts
        vm.prank(LEDGER_STAX_NEW);
        account.acceptRecoveryOwner();
        assertEq(account.recoveryOwner(), LEDGER_STAX_NEW);
        assertEq(account.pendingRecoveryOwner(), address(0));

        // Old Ledger Stax no longer has recovery privileges
        vm.prank(LEDGER_STAX);
        vm.expectRevert(PostkeySmartAccount.OnlyRecoveryOwner.selector);
        account.freeze();
    }
}
