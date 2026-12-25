// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISwapGuard, GuardedSwapParams} from "./interfaces/ISwapGuard.sol";
import {SafeToken} from "./libraries/SafeToken.sol";

/// @title SwapGuard
/// @notice Audited EIP-1153 (`tstore`/`tload`) transient-storage on-chain swap bodyguard.
/// @dev Supports two non-conflicting usage patterns:
///      1. Paired `open(...)` / `close(...)` keyed per `msg.sender` in EIP-1153 transient storage,
///         designed for atomic `SmartAccount.executeBatch` or `PostkeySmartAccount.executeGuardedSwap`.
///      2. Standalone atomic `executeGuardedSwap(...)` wrapping `SafeToken.safeForceApprove` (USDT-safe),
///         router `CALL`, residual allowance wipe, and post-swap balance bound enforcement.
///      Every constraint reverts the entire transaction if violated; transient slots are cleared on close.
contract SwapGuard is ISwapGuard {
    /// @notice Sentinel address representing native ETH (or L2 native gas asset).
    address public constant override NATIVE_ETH = address(0);

    /// @notice Pinned ERC-4337 v0.7 EntryPoint address (blocked as router/allowanceTarget/token).
    address public immutable override ENTRY_POINT;

    // Transient storage domain tags (EIP-1153).
    bytes32 private constant GUARD_SLOT_DOMAIN = keccak256("postkey.SwapGuard.v1.guard");
    bytes32 private constant EXEC_LOCK_SLOT = keccak256("postkey.SwapGuard.v1.execLock");

    // Transient per-account guard state machine.
    uint256 private constant STATE_IDLE = 0;
    uint256 private constant STATE_OPEN = 1;
    uint256 private constant STATE_LOCKED = 2;

    // Offsets from per-account base transient slot.
    uint256 private constant OFF_STATE = 0;
    uint256 private constant OFF_DEADLINE = 1;
    uint256 private constant OFF_TOKEN_IN = 2;
    uint256 private constant OFF_TOKEN_OUT = 3;
    uint256 private constant OFF_MAX_SPEND = 4;
    uint256 private constant OFF_MIN_GAIN = 5;
    uint256 private constant OFF_START_BAL_IN = 6;
    uint256 private constant OFF_START_BAL_OUT = 7;

    event SwapGuardOpened(
        address indexed account,
        address indexed tokenIn,
        address indexed tokenOut,
        uint256 maxSpend,
        uint256 minGain,
        uint64 deadline
    );

    event SwapGuardClosed(
        address indexed account,
        address indexed tokenIn,
        address indexed tokenOut,
        address router,
        uint256 spent,
        uint256 received
    );

    error ZeroEntryPoint();
    error DeadlineExpired(uint64 deadline, uint256 currentTimestamp);
    error SameToken(address token);
    error InvalidToken(address token);
    error ZeroMaxSpend();
    error ZeroMinGain();
    error ZeroAmountIn();
    error AmountInExceedsMaxSpend(uint256 amountIn, uint256 maxSpend);
    error InvalidMsgValue(uint256 expected, uint256 actual);
    error GuardAlreadyOpen(address account);
    error GuardNotOpen(address account);
    error ReentrancyBlocked();
    error InvalidRouter(address router);
    error InvalidAllowanceTarget(address allowanceTarget);
    error ResidualAllowanceNonZero(address token, address spender, uint256 remaining);
    error MaxSpendExceeded(uint256 spent, uint256 maxSpend);
    error MinGainNotMet(uint256 received, uint256 minGain);
    error UnexpectedEth();
    error EthRefundFailed();

    constructor(address entryPoint_) {
        if (entryPoint_ == address(0)) revert ZeroEntryPoint();
        ENTRY_POINT = entryPoint_;
    }

    /// @notice Accepts ETH ONLY during an active `executeGuardedSwap` router call (e.g., ETH output or refund).
    receive() external payable {
        if (_tload(uint256(EXEC_LOCK_SLOT)) != 1) revert UnexpectedEth();
    }

    /// @notice Opens an EIP-1153 transient swap guard for `msg.sender`, snapshotting starting balances.
    /// @dev Enforces deadline, non-reentrancy / single active guard per `msg.sender`, and valid tokens.
    function open(
        uint64 deadline,
        address tokenIn,
        address tokenOut,
        uint256 maxSpend,
        uint256 minGain
    ) external override {
        if (block.timestamp > deadline) revert DeadlineExpired(deadline, block.timestamp);
        if (tokenIn == tokenOut) revert SameToken(tokenIn);
        if (maxSpend == 0) revert ZeroMaxSpend();
        if (minGain == 0) revert ZeroMinGain();
        _validateToken(tokenIn, msg.sender);
        _validateToken(tokenOut, msg.sender);

        uint256 base = _baseSlot(msg.sender);
        if (_tload(base + OFF_STATE) != STATE_IDLE) {
            revert GuardAlreadyOpen(msg.sender);
        }

        // Lock slot prior to external staticcalls.
        _tstore(base + OFF_STATE, STATE_LOCKED);

        uint256 startBalIn = _balanceOf(tokenIn, msg.sender);
        uint256 startBalOut = _balanceOf(tokenOut, msg.sender);

        _tstore(base + OFF_DEADLINE, uint256(deadline));
        _tstore(base + OFF_TOKEN_IN, uint256(uint160(tokenIn)));
        _tstore(base + OFF_TOKEN_OUT, uint256(uint160(tokenOut)));
        _tstore(base + OFF_MAX_SPEND, maxSpend);
        _tstore(base + OFF_MIN_GAIN, minGain);
        _tstore(base + OFF_START_BAL_IN, startBalIn);
        _tstore(base + OFF_START_BAL_OUT, startBalOut);
        _tstore(base + OFF_STATE, STATE_OPEN);

        emit SwapGuardOpened(msg.sender, tokenIn, tokenOut, maxSpend, minGain, deadline);
    }

    /// @notice Closes the active transient swap guard for `msg.sender`, asserting all post-swap invariants:
    ///         - `router` is a contract and NOT `tokenIn`, `tokenOut`, `msg.sender`, `ENTRY_POINT`, or `SwapGuard`
    ///         - residual allowance to `allowanceTarget` (and `router` if distinct) is strictly `0`
    ///         - `spent <= maxSpend` and `received >= minGain`
    ///         - all transient storage slots for `msg.sender` are cleared to `0`
    struct GuardSnapshot {
        uint64 deadline;
        address tokenIn;
        address tokenOut;
        uint256 maxSpend;
        uint256 minGain;
        uint256 startBalIn;
        uint256 startBalOut;
    }

    function close(
        address router,
        address allowanceTarget
    ) external override returns (uint256 spent, uint256 received) {
        uint256 base = _baseSlot(msg.sender);
        if (_tload(base + OFF_STATE) != STATE_OPEN) {
            revert GuardNotOpen(msg.sender);
        }
        // Prevent any re-entry into open() or close() during verification reads.
        _tstore(base + OFF_STATE, STATE_LOCKED);

        GuardSnapshot memory snap = GuardSnapshot({
            deadline: uint64(_tload(base + OFF_DEADLINE)),
            tokenIn: address(uint160(_tload(base + OFF_TOKEN_IN))),
            tokenOut: address(uint160(_tload(base + OFF_TOKEN_OUT))),
            maxSpend: _tload(base + OFF_MAX_SPEND),
            minGain: _tload(base + OFF_MIN_GAIN),
            startBalIn: _tload(base + OFF_START_BAL_IN),
            startBalOut: _tload(base + OFF_START_BAL_OUT)
        });

        if (block.timestamp > snap.deadline) revert DeadlineExpired(snap.deadline, block.timestamp);
        _validateRouter(router, snap.tokenIn, snap.tokenOut, msg.sender);

        if (snap.tokenIn == NATIVE_ETH) {
            if (allowanceTarget != address(0)) {
                revert InvalidAllowanceTarget(allowanceTarget);
            }
        } else {
            _validateAllowanceTarget(allowanceTarget, snap.tokenIn, snap.tokenOut, msg.sender);
            _assertZeroAllowance(snap.tokenIn, msg.sender, allowanceTarget);
            if (router != allowanceTarget) {
                _assertZeroAllowance(snap.tokenIn, msg.sender, router);
            }
        }

        uint256 endBalIn = _balanceOf(snap.tokenIn, msg.sender);
        uint256 endBalOut = _balanceOf(snap.tokenOut, msg.sender);

        spent = endBalIn < snap.startBalIn ? snap.startBalIn - endBalIn : 0;
        if (spent > snap.maxSpend) {
            revert MaxSpendExceeded(spent, snap.maxSpend);
        }

        if (endBalOut < snap.startBalOut) {
            revert MinGainNotMet(0, snap.minGain);
        }
        received = endBalOut - snap.startBalOut;
        if (received < snap.minGain) {
            revert MinGainNotMet(received, snap.minGain);
        }

        // Clear all transient slots for msg.sender.
        _clearGuardSlots(base);

        emit SwapGuardClosed(msg.sender, snap.tokenIn, snap.tokenOut, router, spent, received);
    }

    /// @notice Atomic standalone guarded swap wrapper using USDT-safe `SafeToken.safeForceApprove`.
    /// @dev Pulls exact `amountIn` (for ERC-20) or accepts `msg.value == amountIn` (for ETH),
    ///      approves `allowanceTarget`, executes `router.call`, resets allowance to 0, refunds any
    ///      unspent input / ETH output to `msg.sender`, and enforces `spent <= maxSpend`,
    ///      `received >= minGain`, and zero residual allowances.
    function executeGuardedSwap(
        GuardedSwapParams calldata params
    ) external payable override returns (uint256 spent, uint256 received) {
        if (block.timestamp > params.deadline) {
            revert DeadlineExpired(params.deadline, block.timestamp);
        }
        if (params.tokenIn == params.tokenOut) revert SameToken(params.tokenIn);
        if (params.amountIn == 0) revert ZeroAmountIn();
        if (params.maxSpend == 0) revert ZeroMaxSpend();
        if (params.amountIn > params.maxSpend) {
            revert AmountInExceedsMaxSpend(params.amountIn, params.maxSpend);
        }
        if (params.minGain == 0) revert ZeroMinGain();

        _validateToken(params.tokenIn, msg.sender);
        _validateToken(params.tokenOut, msg.sender);
        _validateRouter(params.router, params.tokenIn, params.tokenOut, msg.sender);

        uint256 base = _baseSlot(msg.sender);
        if (_tload(uint256(EXEC_LOCK_SLOT)) != 0 || _tload(base + OFF_STATE) != STATE_IDLE) {
            revert ReentrancyBlocked();
        }
        _tstore(uint256(EXEC_LOCK_SLOT), 1);
        _tstore(base + OFF_STATE, STATE_LOCKED);

        uint256 preGuardEth = address(this).balance - msg.value;

        if (params.tokenIn == NATIVE_ETH) {
            (spent, received) = _execEthInSwap(params, preGuardEth);
        } else {
            (spent, received) = _execErc20InSwap(params, preGuardEth);
        }

        // Clear all transient locks.
        _tstore(base + OFF_STATE, STATE_IDLE);
        _tstore(uint256(EXEC_LOCK_SLOT), 0);

        emit SwapGuardClosed(msg.sender, params.tokenIn, params.tokenOut, params.router, spent, received);
    }

    function _execEthInSwap(
        GuardedSwapParams calldata params,
        uint256 preGuardEth
    ) private returns (uint256 spent, uint256 received) {
        if (msg.value != params.amountIn) {
            revert InvalidMsgValue(params.amountIn, msg.value);
        }
        if (params.allowanceTarget != address(0)) {
            revert InvalidAllowanceTarget(params.allowanceTarget);
        }

        uint256 preAccountBalIn = msg.sender.balance + msg.value;
        uint256 preAccountBalOut = _balanceOf(params.tokenOut, msg.sender);

        (bool ok, bytes memory ret) = params.router.call{value: params.amountIn}(params.routerCalldata);
        if (!ok) _bubbleRevert(ret);

        // Return any ETH refunded to SwapGuard back to msg.sender.
        uint256 ethDelta = address(this).balance - preGuardEth;
        if (ethDelta > 0) {
            (bool refunded, ) = payable(msg.sender).call{value: ethDelta}("");
            if (!refunded) revert EthRefundFailed();
        }

        uint256 postAccountBalIn = msg.sender.balance;
        uint256 postAccountBalOut = _balanceOf(params.tokenOut, msg.sender);

        spent = postAccountBalIn < preAccountBalIn ? preAccountBalIn - postAccountBalIn : 0;
        if (spent > params.maxSpend) revert MaxSpendExceeded(spent, params.maxSpend);
        if (postAccountBalOut < preAccountBalOut) revert MinGainNotMet(0, params.minGain);
        received = postAccountBalOut - preAccountBalOut;
        if (received < params.minGain) revert MinGainNotMet(received, params.minGain);
    }

    function _execErc20InSwap(
        GuardedSwapParams calldata params,
        uint256 preGuardEth
    ) private returns (uint256 spent, uint256 received) {
        if (msg.value != 0) revert InvalidMsgValue(0, msg.value);
        _validateAllowanceTarget(params.allowanceTarget, params.tokenIn, params.tokenOut, msg.sender);

        uint256 preAccountBalIn = _balanceOf(params.tokenIn, msg.sender);
        uint256 preAccountBalOut = _balanceOf(params.tokenOut, msg.sender);
        uint256 preGuardTokenIn = _balanceOf(params.tokenIn, address(this));

        // Pull exact amountIn from caller.
        SafeToken.safeTransferFrom(params.tokenIn, msg.sender, address(this), params.amountIn);
        {
            uint256 afterPullGuardIn = _balanceOf(params.tokenIn, address(this));
            uint256 pulled = afterPullGuardIn > preGuardTokenIn ? afterPullGuardIn - preGuardTokenIn : 0;
            SafeToken.safeForceApprove(params.tokenIn, params.allowanceTarget, pulled);
        }

        (bool ok, bytes memory ret) = params.router.call(params.routerCalldata);
        if (!ok) _bubbleRevert(ret);

        SafeToken.safeForceApprove(params.tokenIn, params.allowanceTarget, 0);

        // Assert zero residual allowances on both SwapGuard and caller.
        _assertZeroAllowance(params.tokenIn, address(this), params.allowanceTarget);
        _assertZeroAllowance(params.tokenIn, msg.sender, address(this));
        _assertZeroAllowance(params.tokenIn, msg.sender, params.allowanceTarget);
        if (params.router != params.allowanceTarget) {
            _assertZeroAllowance(params.tokenIn, address(this), params.router);
            _assertZeroAllowance(params.tokenIn, msg.sender, params.router);
        }

        // Refund any unspent input tokens remaining on SwapGuard above pre-existing dust.
        {
            uint256 curGuardTokenIn = _balanceOf(params.tokenIn, address(this));
            if (curGuardTokenIn > preGuardTokenIn) {
                SafeToken.safeTransfer(params.tokenIn, msg.sender, curGuardTokenIn - preGuardTokenIn);
            }
            uint256 ethDelta = address(this).balance - preGuardEth;
            if (ethDelta > 0) {
                (bool sentEth, ) = payable(msg.sender).call{value: ethDelta}("");
                if (!sentEth) revert EthRefundFailed();
            }
        }

        uint256 postAccountBalIn = _balanceOf(params.tokenIn, msg.sender);
        uint256 postAccountBalOut = _balanceOf(params.tokenOut, msg.sender);

        spent = postAccountBalIn < preAccountBalIn ? preAccountBalIn - postAccountBalIn : 0;
        if (spent > params.maxSpend) revert MaxSpendExceeded(spent, params.maxSpend);
        if (postAccountBalOut < preAccountBalOut) revert MinGainNotMet(0, params.minGain);
        received = postAccountBalOut - preAccountBalOut;
        if (received < params.minGain) revert MinGainNotMet(received, params.minGain);
    }

    /// @notice Returns true if `account` currently has an active or locked transient swap guard.
    function isGuardOpen(address account) external view override returns (bool) {
        return _tload(_baseSlot(account) + OFF_STATE) != STATE_IDLE;
    }

    function _validateToken(address token, address account) private view {
        if (token == NATIVE_ETH) return;
        if (
            token == address(this) ||
            token == ENTRY_POINT ||
            token == account ||
            token.code.length == 0
        ) {
            revert InvalidToken(token);
        }
    }

    function _validateRouter(
        address router,
        address tokenIn,
        address tokenOut,
        address account
    ) private view {
        if (
            router == address(0) ||
            router == tokenIn ||
            router == tokenOut ||
            router == account ||
            router == ENTRY_POINT ||
            router == address(this) ||
            router.code.length == 0
        ) {
            revert InvalidRouter(router);
        }
    }

    function _validateAllowanceTarget(
        address allowanceTarget,
        address tokenIn,
        address tokenOut,
        address account
    ) private view {
        if (
            allowanceTarget == address(0) ||
            allowanceTarget == tokenIn ||
            allowanceTarget == tokenOut ||
            allowanceTarget == account ||
            allowanceTarget == ENTRY_POINT ||
            allowanceTarget == address(this) ||
            allowanceTarget.code.length == 0
        ) {
            revert InvalidAllowanceTarget(allowanceTarget);
        }
    }

    function _assertZeroAllowance(address token, address owner, address spender) private view {
        uint256 rem = SafeToken.safeAllowance(token, owner, spender);
        if (rem != 0) {
            revert ResidualAllowanceNonZero(token, spender, rem);
        }
    }

    function _balanceOf(address token, address account) private view returns (uint256) {
        if (token == NATIVE_ETH) {
            return account.balance;
        }
        return SafeToken.safeBalanceOf(token, account);
    }

    function _baseSlot(address account) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(account, GUARD_SLOT_DOMAIN)));
    }

    function _clearGuardSlots(uint256 base) private {
        _tstore(base + OFF_STATE, 0);
        _tstore(base + OFF_DEADLINE, 0);
        _tstore(base + OFF_TOKEN_IN, 0);
        _tstore(base + OFF_TOKEN_OUT, 0);
        _tstore(base + OFF_MAX_SPEND, 0);
        _tstore(base + OFF_MIN_GAIN, 0);
        _tstore(base + OFF_START_BAL_IN, 0);
        _tstore(base + OFF_START_BAL_OUT, 0);
    }

    function _tload(uint256 slot) private view returns (uint256 val) {
        assembly {
            val := tload(slot)
        }
    }

    function _tstore(uint256 slot, uint256 val) private {
        assembly {
            tstore(slot, val)
        }
    }

    function _bubbleRevert(bytes memory ret) private pure {
        assembly {
            revert(add(ret, 32), mload(ret))
        }
    }
}
