// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, IERC1271, IEntryPoint, PackedUserOperation} from "./interfaces/IERC4337.sol";
import {ISwapGuard, GuardedSwapParams} from "./interfaces/ISwapGuard.sol";
import {SafeToken} from "./libraries/SafeToken.sol";
import {P256Verifier} from "./libraries/P256Verifier.sol";

/// @title PostkeySmartAccount
/// @notice Minimal, non-upgradeable, auditable ERC-4337 v0.7 Smart Pocket Account.
/// @dev Security invariants:
///      - Native P-256 (secp256r1) device owner verified via EIP-7951/RIP-7212 precompile (0x0100)
///        with verified pure-Solidity fallback and strict low-s malleability check.
///      - Explicit Backup Recovery Owner (e.g., offline Ledger Stax ECDSA address) that can:
///        * immediately sweep native ETH, ERC-20 tokens (USDT-safe), or EntryPoint deposit;
///        * freeze/unfreeze the smart account on-chain (blocking all P-256 UserOps);
///        * rotate the P-256 device owner (direct when `RECOVERY_DELAY == 0`, or timelocked when `> 0`);
///        * transfer recovery ownership via 2-step propose/accept (never controllable by the phone!).
///      - Pinned ERC-4337 v0.7 EntryPoint.
///      - Strict CALL-only `execute`, `executeBatch`, and `executeGuardedSwap`:
///        * ZERO `delegatecall`
///        * ZERO module installation / plugin hooks
///        * ZERO upgradeability / proxy storage
///        * Unconditionally blocks self-calls (`address(this)`) and EntryPoint calls (`ENTRY_POINT`).
contract PostkeySmartAccount is IAccount, IERC1271 {
    /// @notice Batch call item matching canonical `executeBatch((address,uint256,bytes)[])` (`0x34fcd5be`).
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// @notice Pending timelocked P-256 device owner rotation (when `RECOVERY_DELAY > 0`).
    struct PendingOwnerRotation {
        bytes32 newQx;
        bytes32 newQy;
        uint64 executeAfter;
    }

    /// @notice ERC-4337 validation return constants.
    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    /// @notice ERC-1271 magic value (`bytes4(keccak256("isValidSignature(bytes32,bytes)"))`).
    bytes4 internal constant ERC1271_MAGIC_VALUE = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Signature scheme prefix for raw P-256 (SHA-256 domain-separated) device signatures.
    /// @dev Wire format: `0x01 || r (32B) || s (32B)` = exact 65 bytes (low-s enforced).
    uint8 public constant SIG_TYPE_P256 = 0x01;

    /// @notice Maximum configurable recovery timelock (30 days).
    uint64 public constant MAX_RECOVERY_DELAY = 30 days;

    /// @dev Domain separation prefixes (distinct for UserOp vs ERC-1271).
    bytes internal constant USEROP_DOMAIN = "postkey.userop.v1";
    bytes internal constant ERC1271_DOMAIN = "postkey.erc1271.v1";

    /// @dev EIP-1153 transient storage reentrancy lock slot.
    bytes32 private constant REENTRANCY_SLOT = keccak256("postkey.PostkeySmartAccount.v1.reentrancy");

    /// @notice Pinned ERC-4337 v0.7 EntryPoint address.
    address public immutable ENTRY_POINT;

    /// @notice Immutable recovery delay for P-256 owner rotation (`0` = direct Ledger Stax rotation).
    uint64 public immutable RECOVERY_DELAY;

    /// @notice Active P-256 device owner public key X coordinate.
    bytes32 public ownerQx;

    /// @notice Active P-256 device owner public key Y coordinate.
    bytes32 public ownerQy;

    /// @notice Backup recovery owner (e.g., offline Ledger Stax hardware wallet ECDSA address).
    address public recoveryOwner;

    /// @notice Pending replacement recovery owner awaiting 2-step acceptance.
    address public pendingRecoveryOwner;

    /// @notice On-chain emergency freeze state controllable strictly by `recoveryOwner`.
    bool public frozen;

    /// @notice Pending timelocked P-256 owner rotation state.
    PendingOwnerRotation public pendingOwnerRotation;

    event AccountInitialized(
        address indexed entryPoint,
        bytes32 ownerQx,
        bytes32 ownerQy,
        address indexed recoveryOwner,
        uint64 recoveryDelay
    );
    event GuardedSwapExecuted(
        address indexed swapGuard,
        address indexed tokenIn,
        address indexed tokenOut,
        address router,
        uint256 spent,
        uint256 received
    );
    event AccountFrozen(address indexed by);
    event AccountUnfrozen(address indexed by);
    event OwnerRotationInitiated(bytes32 indexed newQx, bytes32 indexed newQy, uint64 executeAfter);
    event OwnerRotationCancelled(address indexed by);
    event OwnerRotated(bytes32 indexed oldQx, bytes32 indexed oldQy, bytes32 indexed newQx, bytes32 newQy);
    event NativeRecovered(address indexed to, uint256 amount);
    event Erc20Recovered(address indexed token, address indexed to, uint256 amount);
    event EntryPointDepositRecovered(address indexed to, uint256 amount);
    event RecoveryOwnerProposed(address indexed currentRecoveryOwner, address indexed pendingRecoveryOwner);
    event RecoveryOwnerProposalCancelled(address indexed currentRecoveryOwner, address indexed cancelledPending);
    event RecoveryOwnerTransferred(address indexed oldRecoveryOwner, address indexed newRecoveryOwner);

    error ZeroEntryPoint();
    error InvalidP256PublicKey();
    error InvalidRecoveryOwner(address recoveryOwner);
    error RecoveryDelayTooLong(uint64 delay, uint64 maxDelay);
    error OnlyEntryPoint();
    error OnlyRecoveryOwner();
    error OnlyEntryPointOrRecoveryOwner();
    error OnlyPendingRecoveryOwner();
    error NoPendingRecoveryOwner();
    error AccountIsFrozen();
    error ReentrancyBlocked();
    error InvalidUserOpSender(address sender);
    error ForbiddenTarget(address target);
    error EmptyBatch();
    error InvalidSwapGuard(address swapGuard);
    error InvalidSwapParams();
    error InvalidRouter(address router);
    error InvalidAllowanceTarget(address allowanceTarget);
    error DirectRotationDisabled();
    error TimelockNotActive();
    error NoPendingRotation();
    error RotationTimelockNotElapsed(uint64 executeAfter, uint256 currentTimestamp);
    error SameOwner();
    error InvalidRecipient();
    error ZeroAmount();
    error InsufficientBalance(uint256 requested, uint256 available);
    error EthTransferFailed();

    modifier onlyEntryPoint() {
        if (msg.sender != ENTRY_POINT) revert OnlyEntryPoint();
        _;
    }

    modifier onlyRecoveryOwner() {
        if (msg.sender != recoveryOwner) revert OnlyRecoveryOwner();
        _;
    }

    modifier notFrozen() {
        if (frozen) revert AccountIsFrozen();
        _;
    }

    modifier nonReentrant() {
        bytes32 slot = REENTRANCY_SLOT;
        uint256 locked;
        assembly {
            locked := tload(slot)
        }
        if (locked != 0) revert ReentrancyBlocked();
        assembly {
            tstore(slot, 1)
        }
        _;
        assembly {
            tstore(slot, 0)
        }
    }

    constructor(
        address entryPoint_,
        bytes32 ownerQx_,
        bytes32 ownerQy_,
        address recoveryOwner_,
        uint64 recoveryDelay_
    ) {
        if (entryPoint_ == address(0)) revert ZeroEntryPoint();
        if (!P256Verifier.isValidPublicKey(uint256(ownerQx_), uint256(ownerQy_))) {
            revert InvalidP256PublicKey();
        }
        if (
            recoveryOwner_ == address(0) ||
            recoveryOwner_ == entryPoint_ ||
            recoveryOwner_ == address(this)
        ) {
            revert InvalidRecoveryOwner(recoveryOwner_);
        }
        if (recoveryDelay_ > MAX_RECOVERY_DELAY) {
            revert RecoveryDelayTooLong(recoveryDelay_, MAX_RECOVERY_DELAY);
        }

        ENTRY_POINT = entryPoint_;
        RECOVERY_DELAY = recoveryDelay_;
        ownerQx = ownerQx_;
        ownerQy = ownerQy_;
        recoveryOwner = recoveryOwner_;

        emit AccountInitialized(entryPoint_, ownerQx_, ownerQy_, recoveryOwner_, recoveryDelay_);
    }

    /// @notice Allows receiving native ETH (deposits, swap proceeds, EntryPoint refunds).
    receive() external payable {}

    // -------------------------------------------------------------------------
    // ERC-4337 v0.7 Validation & Domain Helpers
    // -------------------------------------------------------------------------

    /// @notice Returns the exact 121-byte preimage passed to Secure Enclave / StrongBox `SHA256withECDSA`.
    function getUserOpSigningPayload(bytes32 userOpHash) public view returns (bytes memory) {
        return abi.encodePacked(USEROP_DOMAIN, block.chainid, address(this), ENTRY_POINT, userOpHash);
    }

    /// @notice Returns the SHA-256 digest verified against the P-256 device signature for a UserOp.
    function getUserOpDigest(bytes32 userOpHash) public view returns (bytes32) {
        return sha256(getUserOpSigningPayload(userOpHash));
    }

    /// @notice Returns the SHA-256 digest verified for ERC-1271 signatures (distinct domain from UserOps).
    function getErc1271Digest(bytes32 hash) public view returns (bytes32) {
        return sha256(abi.encodePacked(ERC1271_DOMAIN, block.chainid, address(this), hash));
    }

    /// @notice Convenience view delegating to the pinned EntryPoint's nonce manager.
    function getNonce(uint192 key) external view returns (uint256) {
        return IEntryPoint(ENTRY_POINT).getNonce(address(this), key);
    }

    /// @inheritdoc IAccount
    /// @dev Validates P-256 device signature over domain-separated SHA-256(payload), enforcing low-s
    ///      and rejecting when frozen. Pays prefund to pinned EntryPoint when requested.
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external override onlyEntryPoint returns (uint256 validationData) {
        if (userOp.sender != address(this)) {
            revert InvalidUserOpSender(userOp.sender);
        }

        if (frozen) {
            return SIG_VALIDATION_FAILED;
        }

        if (missingAccountFunds > 0) {
            (bool success, ) = payable(ENTRY_POINT).call{value: missingAccountFunds}("");
            // Intentionally unchecked per ERC-4337 BaseAccount: EntryPoint enforces prefund receipt.
            (success);
        }

        if (_verifyP256Signature(getUserOpDigest(userOpHash), userOp.signature)) {
            return SIG_VALIDATION_SUCCESS;
        }
        return SIG_VALIDATION_FAILED;
    }

    /// @inheritdoc IERC1271
    /// @dev Rejects when frozen and uses a distinct domain separator from UserOps.
    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external view override returns (bytes4 magicValue) {
        if (frozen) return ERC1271_INVALID;
        if (_verifyP256Signature(getErc1271Digest(hash), signature)) {
            return ERC1271_MAGIC_VALUE;
        }
        return ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // Strict CALL-Only Execution (Pinned EntryPoint Only, Zero delegatecall)
    // -------------------------------------------------------------------------

    /// @notice Executes a single CALL (`0xb61d27f6`), blocking self-calls and EntryPoint calls.
    function execute(
        address target,
        uint256 value,
        bytes calldata data
    ) external nonReentrant onlyEntryPoint notFrozen {
        _validateCallTarget(target);
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) _bubbleRevert(ret);
    }

    /// @notice Executes an all-or-nothing CALL batch (`0x34fcd5be`), blocking self-calls and EntryPoint calls.
    /// @dev Supports paired `SwapGuard.open -> approve -> router -> approve(0) -> SwapGuard.close` flows.
    function executeBatch(
        Call[] calldata calls
    ) external nonReentrant onlyEntryPoint notFrozen {
        uint256 len = calls.length;
        if (len == 0) revert EmptyBatch();

        for (uint256 i = 0; i < len; ) {
            address target = calls[i].target;
            _validateCallTarget(target);
            (bool ok, bytes memory ret) = target.call{value: calls[i].value}(calls[i].data);
            if (!ok) _bubbleRevert(ret);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Atomically executes a SwapGuard-protected swap using USDT-safe `SafeToken.safeForceApprove`
    ///         directly from this Smart Account (zero extra transfer hops, zero residual allowance).
    function executeGuardedSwap(
        address swapGuard,
        GuardedSwapParams calldata params
    ) external nonReentrant onlyEntryPoint notFrozen returns (uint256 spent, uint256 received) {
        if (
            swapGuard == address(0) ||
            swapGuard == address(this) ||
            swapGuard == ENTRY_POINT ||
            swapGuard.code.length == 0
        ) {
            revert InvalidSwapGuard(swapGuard);
        }
        if (ISwapGuard(swapGuard).ENTRY_POINT() != ENTRY_POINT) {
            revert InvalidSwapGuard(swapGuard);
        }
        if (
            params.tokenIn == params.tokenOut ||
            params.amountIn == 0 ||
            params.maxSpend == 0 ||
            params.amountIn > params.maxSpend ||
            params.minGain == 0
        ) {
            revert InvalidSwapParams();
        }
        if (
            params.router == address(0) ||
            params.router == address(this) ||
            params.router == ENTRY_POINT ||
            params.router == swapGuard ||
            params.router == params.tokenIn ||
            params.router == params.tokenOut ||
            params.router.code.length == 0
        ) {
            revert InvalidRouter(params.router);
        }

        // 1. Open EIP-1153 transient swap guard keyed by address(this).
        ISwapGuard(swapGuard).open(
            params.deadline,
            params.tokenIn,
            params.tokenOut,
            params.maxSpend,
            params.minGain
        );

        // 2. Execute swap with exact approval (or exact native ETH value).
        if (params.tokenIn == address(0)) {
            if (params.allowanceTarget != address(0)) {
                revert InvalidAllowanceTarget(params.allowanceTarget);
            }
            (bool ok, bytes memory ret) = params.router.call{value: params.amountIn}(params.routerCalldata);
            if (!ok) _bubbleRevert(ret);
        } else {
            if (
                params.allowanceTarget == address(0) ||
                params.allowanceTarget == address(this) ||
                params.allowanceTarget == ENTRY_POINT ||
                params.allowanceTarget == swapGuard ||
                params.allowanceTarget == params.tokenIn ||
                params.allowanceTarget == params.tokenOut ||
                params.allowanceTarget.code.length == 0
            ) {
                revert InvalidAllowanceTarget(params.allowanceTarget);
            }

            SafeToken.safeForceApprove(params.tokenIn, params.allowanceTarget, params.amountIn);

            (bool ok, bytes memory ret) = params.router.call(params.routerCalldata);
            if (!ok) _bubbleRevert(ret);

            SafeToken.safeForceApprove(params.tokenIn, params.allowanceTarget, 0);
        }

        // 3. Close guard: verifies spent <= maxSpend, received >= minGain, residual allowance == 0, clears tstore.
        (spent, received) = ISwapGuard(swapGuard).close(params.router, params.allowanceTarget);

        emit GuardedSwapExecuted(
            swapGuard,
            params.tokenIn,
            params.tokenOut,
            params.router,
            spent,
            received
        );
    }

    // -------------------------------------------------------------------------
    // Backup Recovery Owner (e.g., Offline Ledger Stax ECDSA Hardware Wallet)
    // -------------------------------------------------------------------------

    /// @notice Immediately freezes all P-256 UserOp & ERC-1271 authorizations (e.g., lost/stolen phone).
    function freeze() external onlyRecoveryOwner {
        frozen = true;
        emit AccountFrozen(msg.sender);
    }

    /// @notice Unfreezes the account after device recovery or rotation.
    function unfreeze() external onlyRecoveryOwner {
        frozen = false;
        emit AccountUnfrozen(msg.sender);
    }

    /// @notice Immediately sweeps native ETH to `to` without bundler dependency.
    function recoverNative(
        address payable to,
        uint256 amount
    ) external nonReentrant onlyRecoveryOwner {
        if (to == address(0)) revert InvalidRecipient();
        if (amount == 0) revert ZeroAmount();
        if (amount > address(this).balance) {
            revert InsufficientBalance(amount, address(this).balance);
        }
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert EthTransferFailed();
        emit NativeRecovered(to, amount);
    }

    /// @notice Immediately sweeps ERC-20 tokens (including legacy USDT) to `to` without bundler dependency.
    function recoverErc20(
        address token,
        address to,
        uint256 amount
    ) external nonReentrant onlyRecoveryOwner {
        if (to == address(0)) revert InvalidRecipient();
        if (amount == 0) revert ZeroAmount();
        SafeToken.safeTransfer(token, to, amount);
        emit Erc20Recovered(token, to, amount);
    }

    /// @notice Sweeps this account's EntryPoint gas deposit back to `to`.
    function recoverEntryPointDeposit(
        address payable to,
        uint256 amount
    ) external nonReentrant onlyRecoveryOwner {
        if (to == address(0)) revert InvalidRecipient();
        if (amount == 0) revert ZeroAmount();
        IEntryPoint(ENTRY_POINT).withdrawTo(to, amount);
        emit EntryPointDepositRecovered(to, amount);
    }

    /// @notice Directly rotates the P-256 device owner when `RECOVERY_DELAY == 0`.
    function rotateOwner(bytes32 newQx, bytes32 newQy) external onlyRecoveryOwner {
        if (RECOVERY_DELAY != 0) revert DirectRotationDisabled();
        _applyOwnerRotation(newQx, newQy);
    }

    /// @notice Initiates a timelocked P-256 device owner rotation when `RECOVERY_DELAY > 0`.
    function initiateOwnerRotation(bytes32 newQx, bytes32 newQy) external onlyRecoveryOwner {
        if (RECOVERY_DELAY == 0) revert TimelockNotActive();
        _validateNewOwner(newQx, newQy);
        uint64 executeAfter = uint64(block.timestamp) + RECOVERY_DELAY;
        pendingOwnerRotation = PendingOwnerRotation({
            newQx: newQx,
            newQy: newQy,
            executeAfter: executeAfter
        });
        emit OwnerRotationInitiated(newQx, newQy, executeAfter);
    }

    /// @notice Finalizes a pending timelocked P-256 owner rotation once `executeAfter` has elapsed.
    function finalizeOwnerRotation() external onlyRecoveryOwner {
        PendingOwnerRotation memory pending = pendingOwnerRotation;
        if (pending.executeAfter == 0) revert NoPendingRotation();
        if (block.timestamp < pending.executeAfter) {
            revert RotationTimelockNotElapsed(pending.executeAfter, block.timestamp);
        }
        delete pendingOwnerRotation;
        _applyOwnerRotation(pending.newQx, pending.newQy);
    }

    /// @notice Cancels a pending timelocked P-256 owner rotation (callable by `recoveryOwner` OR active phone via `ENTRY_POINT`).
    function cancelOwnerRotation() external {
        if (msg.sender != recoveryOwner && msg.sender != ENTRY_POINT) {
            revert OnlyEntryPointOrRecoveryOwner();
        }
        if (msg.sender == ENTRY_POINT && frozen) {
            revert AccountIsFrozen();
        }
        if (pendingOwnerRotation.executeAfter == 0) revert NoPendingRotation();
        delete pendingOwnerRotation;
        emit OwnerRotationCancelled(msg.sender);
    }

    /// @notice Step 1 of 2-step backup recovery owner transfer (prevents typo lockout; phone can never call).
    function proposeRecoveryOwner(address newRecoveryOwner) external onlyRecoveryOwner {
        if (
            newRecoveryOwner == address(0) ||
            newRecoveryOwner == address(this) ||
            newRecoveryOwner == ENTRY_POINT ||
            newRecoveryOwner == recoveryOwner
        ) {
            revert InvalidRecoveryOwner(newRecoveryOwner);
        }
        pendingRecoveryOwner = newRecoveryOwner;
        emit RecoveryOwnerProposed(recoveryOwner, newRecoveryOwner);
    }

    /// @notice Cancels a pending backup recovery owner proposal (e.g., typo or lost replacement hardware wallet).
    function cancelRecoveryOwnerProposal() external onlyRecoveryOwner {
        address pending = pendingRecoveryOwner;
        if (pending == address(0)) revert NoPendingRecoveryOwner();
        pendingRecoveryOwner = address(0);
        emit RecoveryOwnerProposalCancelled(recoveryOwner, pending);
    }

    /// @notice Step 2 of 2-step backup recovery owner transfer (must be signed by the new hardware wallet).
    function acceptRecoveryOwner() external {
        address pending = pendingRecoveryOwner;
        if (pending == address(0) || msg.sender != pending) revert OnlyPendingRecoveryOwner();
        address old = recoveryOwner;
        recoveryOwner = pending;
        pendingRecoveryOwner = address(0);
        emit RecoveryOwnerTransferred(old, pending);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _verifyP256Signature(
        bytes32 digest,
        bytes calldata signature
    ) private view returns (bool) {
        if (signature.length != 65) return false;
        if (uint8(signature[0]) != SIG_TYPE_P256) return false;

        uint256 r;
        uint256 s;
        assembly {
            r := calldataload(add(signature.offset, 1))
            s := calldataload(add(signature.offset, 33))
        }
        return P256Verifier.verify(digest, r, s, uint256(ownerQx), uint256(ownerQy));
    }

    function _validateCallTarget(address target) private view {
        if (target == address(0) || target == address(this) || target == ENTRY_POINT) {
            revert ForbiddenTarget(target);
        }
    }

    function _validateNewOwner(bytes32 newQx, bytes32 newQy) private view {
        if (!P256Verifier.isValidPublicKey(uint256(newQx), uint256(newQy))) {
            revert InvalidP256PublicKey();
        }
        if (newQx == ownerQx && newQy == ownerQy) {
            revert SameOwner();
        }
    }

    function _applyOwnerRotation(bytes32 newQx, bytes32 newQy) private {
        _validateNewOwner(newQx, newQy);
        bytes32 oldQx = ownerQx;
        bytes32 oldQy = ownerQy;
        ownerQx = newQx;
        ownerQy = newQy;
        delete pendingOwnerRotation;
        emit OwnerRotated(oldQx, oldQy, newQx, newQy);
    }

    function _bubbleRevert(bytes memory ret) private pure {
        assembly {
            revert(add(ret, 32), mload(ret))
        }
    }
}
