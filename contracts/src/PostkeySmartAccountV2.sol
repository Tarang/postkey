// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, IERC1271, IEntryPoint, PackedUserOperation} from "./interfaces/IERC4337.sol";
import {SafeToken} from "./libraries/SafeToken.sol";
import {P256Verifier} from "./libraries/P256Verifier.sol";

interface IPostkeyNonceManager {
    function incrementNonce(uint192 key) external;
}

interface IPostkeyAsset {
    function decimals() external view returns (uint8);
}

/// @title PostkeySmartAccountV2
/// @notice A separate ERC-4337 v0.7 account for phone-authorized USDC payments.
/// @dev Recovery authority remains with the Ledger. The phone can only transfer
///      canonical USDC under an active recovery-owner policy. Existing v1
///      accounts keep their original implementation and deterministic addresses.
contract PostkeySmartAccountV2 is IAccount, IERC1271 {
    uint256 public constant ACCOUNT_VERSION = 2;
    uint64 public constant MAX_POLICY_DURATION = 30 days;
    uint256 public constant MAX_GAS_PER_OPERATION = 0.01 ether;
    uint256 public constant POLICY_GAS_BUDGET = 0.03 ether;

    // One cumulative receipt per distinct second. The oldest of 86,401
    // distinct seconds must be at least 24h old even at one block per second.
    uint256 private constant RECEIPT_CAPACITY = 1 days + 1;

    struct Receipt {
        uint64 timestamp;
        uint192 total;
    }

    Receipt[RECEIPT_CAPACITY] private _receipts;
    uint64 private _receiptCount;
    address private _token;
    uint128 private _perPayment;
    uint128 private _rollingLimit;
    uint64 private _validUntil;
    uint64 private _version;
    uint256 public gasRemaining;

    event SpendingPolicySet(
        uint64 indexed version, address indexed token, uint128 perPayment, uint128 rollingLimit, uint64 validUntil
    );
    event SpendingPolicyRevoked(uint64 indexed version);
    event Payment(uint64 indexed version, address indexed to, uint128 amount);
    error InvalidPolicy();
    error InactivePolicy();
    error UnsupportedPayment();
    error PaymentLimitExceeded();
    error RollingLimitExceeded();
    error MissingValidation();
    error GasLimitExceeded();

    /// @notice Pending timelocked P-256 device owner rotation (when `RECOVERY_DELAY > 0`).
    struct PendingOwnerRotation {
        bytes32 newQx;
        bytes32 newQy;
        uint64 executeAfter;
    }

    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Signature scheme prefix for raw P-256 (SHA-256 domain-separated) device signatures.
    /// @dev Wire format: `0x01 || r (32B) || s (32B)` = exact 65 bytes (low-s enforced).
    uint8 public constant SIG_TYPE_P256 = 0x01;

    /// @notice Maximum configurable recovery timelock (30 days).
    uint64 public constant MAX_RECOVERY_DELAY = 30 days;

    bytes internal constant USEROP_DOMAIN = "postkey.userop.v1";

    /// @dev EIP-1153 transient storage reentrancy lock slot.
    bytes32 private constant REENTRANCY_SLOT = keccak256("postkey.PostkeySmartAccount.v2.reentrancy");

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
    error OnlyPendingRecoveryOwner();
    error NoPendingRecoveryOwner();
    error AccountIsFrozen();
    error ReentrancyBlocked();
    error InvalidUserOpSender(address sender);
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
        if (recoveryOwner_ == address(0) || recoveryOwner_ == entryPoint_ || recoveryOwner_ == address(this)) {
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

    /// @notice Convenience view delegating to the pinned EntryPoint's nonce manager.
    function getNonce(uint192 key) external view returns (uint256) {
        return IEntryPoint(ENTRY_POINT).getNonce(address(this), key);
    }

    /// @notice Canonical native USDC only, matching registry/tokens.v1.json.
    function allowedToken() public view returns (address) {
        if (block.chainid == 8453) return 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
        if (block.chainid == 42161) return 0xaf88d065e77c8cC2239327C5EDb3A432268e5831;
        if (block.chainid == 84532) return 0x036CbD53842c5426634e7929541eC2318f3dCF7e;
        if (block.chainid == 421614) return 0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d;
        return address(0);
    }

    /// @notice Amounts are six-decimal USDC units (1 USD Coin = 1,000,000).
    /// @dev Limits are per chain. Renewal does not erase spend in the preceding 24h.
    function setSpendingPolicy(address token, uint128 perPayment, uint128 rollingLimit, uint64 validUntil)
        external
        onlyRecoveryOwner
        notFrozen
    {
        if (
            token == address(0) || token != allowedToken() || token.code.length == 0
                || IPostkeyAsset(token).decimals() != 6 || perPayment == 0 || rollingLimit < perPayment
                || validUntil <= block.timestamp || validUntil > block.timestamp + MAX_POLICY_DURATION
        ) revert InvalidPolicy();

        _token = token;
        _perPayment = perPayment;
        _rollingLimit = rollingLimit;
        _validUntil = validUntil;
        gasRemaining = POLICY_GAS_BUDGET;
        _advancePolicy();
        emit SpendingPolicySet(_version, token, perPayment, rollingLimit, validUntil);
    }

    function revokeSpendingPolicy() external onlyRecoveryOwner {
        _revoke();
    }

    function _revoke() private {
        delete _token;
        delete _perPayment;
        delete _rollingLimit;
        delete _validUntil;
        delete gasRemaining;
        _advancePolicy();
        emit SpendingPolicyRevoked(_version);
    }

    function _advancePolicy() private {
        // Invalidate the outstanding key-zero operation. The phone must only
        // sign the current EntryPoint nonce and must re-read it on changes.
        ++_version;
        IPostkeyNonceManager(ENTRY_POINT).incrementNonce(0);
    }

    function spendingPolicy()
        external
        view
        returns (
            address token,
            uint128 perPayment,
            uint128 rollingLimit,
            uint64 validUntil,
            uint128 spent24h,
            uint64 version
        )
    {
        return (_token, _perPayment, _rollingLimit, _validUntil, _spent24h(), _version);
    }

    /// @dev Prefix totals keep worst-case history reads logarithmic, including
    ///      after a long pause. Index 0 is an implicit zero checkpoint.
    function _spent24h() private view returns (uint128) {
        uint256 last = _receiptCount;
        if (last == 0) return 0;
        Receipt memory latest = _receipts[last % RECEIPT_CAPACITY];
        if (uint256(latest.timestamp) + 1 days <= block.timestamp) return 0;

        uint256 lo = last < RECEIPT_CAPACITY ? 0 : last - RECEIPT_CAPACITY + 1;
        uint256 hi = last;
        while (lo + 1 < hi) {
            uint256 mid = (lo + hi) / 2;
            if (uint256(_receipts[mid % RECEIPT_CAPACITY].timestamp) + 1 days <= block.timestamp) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        uint192 prior = lo == 0 ? 0 : _receipts[lo % RECEIPT_CAPACITY].total;
        // Every append below first checks the projected amount against uint128 rollingLimit.
        return uint128(latest.total - prior);
    }

    function _recordPayment(uint128 amount) private {
        if (uint256(_spent24h()) + amount > _rollingLimit) revert RollingLimitExceeded();
        uint256 last = _receiptCount;
        Receipt memory previous = _receipts[last % RECEIPT_CAPACITY];
        if (last == 0 || previous.timestamp != block.timestamp) last = ++_receiptCount;
        _receipts[last % RECEIPT_CAPACITY] = Receipt(uint64(block.timestamp), previous.total + amount);
    }

    /// @notice No generic signatures, including ERC-20 permit and order signatures.
    function isValidSignature(bytes32, bytes calldata) external pure override returns (bytes4) {
        return ERC1271_INVALID;
    }

    /// @inheritdoc IAccount
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        onlyEntryPoint
        notFrozen
        returns (uint256)
    {
        if (op.sender != address(this)) revert InvalidUserOpSender(op.sender);
        // EntryPoint enforces the sequence. Never sign in a parallel nonce lane.
        if (op.nonce >> 64 != 0 || op.initCode.length != 0 || op.paymasterAndData.length != 0) {
            revert UnsupportedPayment();
        }
        if (_token == address(0)) revert InactivePolicy();
        _checkCall(op.callData);
        uint256 maxCost = _maxCost(op);
        if (maxCost > gasRemaining || missingAccountFunds > maxCost) revert GasLimitExceeded();
        if (!_verifyP256Signature(getUserOpDigest(userOpHash), op.signature)) return SIG_VALIDATION_FAILED;

        // Debit the full signed gas ceiling, even on failed execution. Any
        // EntryPoint refund stays recoverable, but cannot expand phone authority.
        gasRemaining -= maxCost;
        bytes32 slot = _authorizationSlot(op.callData);
        assembly {
            tstore(slot, add(tload(slot), 1))
        }
        if (missingAccountFunds > 0) {
            (bool ok,) = payable(ENTRY_POINT).call{value: missingAccountFunds}("");
            if (!ok) revert EthTransferFailed();
        }

        // ERC-7562 excludes TIMESTAMP in validation. Encode exclusive expiry
        // in the ERC-4337 validation data, then check time again during execute.
        return uint256(_validUntil - 1) << 160;
    }

    function _maxCost(PackedUserOperation calldata op) private pure returns (uint256 cost) {
        uint256 gasLimits = uint256(op.accountGasLimits);
        uint256 maxFeePerGas = uint128(uint256(op.gasFees));
        uint256 units = (gasLimits >> 128) + uint128(gasLimits) + op.preVerificationGas;
        cost = units * maxFeePerGas;
        if (cost == 0 || cost > MAX_GAS_PER_OPERATION) revert GasLimitExceeded();
    }

    /// @dev Only canonical execute(USDC,0,transfer(recipient,amount)) can pass validation.
    function _checkCall(bytes calldata callData) private view {
        if (callData.length != 228) revert UnsupportedPayment();
        bytes calldata transfer = callData[132:200];
        _parseTransfer(transfer);
        if (keccak256(callData) != keccak256(abi.encodeCall(this.execute, (_token, 0, transfer)))) {
            revert UnsupportedPayment();
        }
    }

    function _parseTransfer(bytes calldata data) private view returns (address recipient, uint128 amount) {
        if (data.length != 68 || bytes4(data[:4]) != 0xa9059cbb) revert UnsupportedPayment();
        uint256 value;
        (recipient, value) = abi.decode(data[4:], (address, uint256));
        if (recipient == address(0) || recipient == address(this) || recipient == ENTRY_POINT || recipient == _token) {
            revert InvalidRecipient();
        }
        if (value == 0 || value > _perPayment) revert PaymentLimitExceeded();
        amount = uint128(value);
    }

    function _authorizationSlot(bytes calldata callData) private view returns (bytes32) {
        return keccak256(abi.encode(_version, keccak256(callData)));
    }

    /// @notice Charge the rolling budget only if the token transfer succeeds.
    function execute(address target, uint256 value, bytes calldata data)
        external
        onlyEntryPoint
        notFrozen
        nonReentrant
    {
        if (block.timestamp >= _validUntil) revert InactivePolicy();
        if (target != _token || target != allowedToken() || value != 0) revert UnsupportedPayment();
        (address recipient, uint128 amount) = _parseTransfer(data);
        // Bind each execution to a validated payment under this same policy
        // revision, including when an EntryPoint bundle executes multiple ops.
        bytes32 slot = _authorizationSlot(msg.data);
        uint256 remaining;
        assembly {
            remaining := tload(slot)
        }
        if (remaining == 0) revert MissingValidation();
        assembly {
            tstore(slot, sub(remaining, 1))
        }
        _recordPayment(amount);
        SafeToken.safeTransfer(target, recipient, amount);
        emit Payment(_version, recipient, amount);
    }

    // -------------------------------------------------------------------------
    // Backup Recovery Owner (e.g., Offline Ledger Stax ECDSA Hardware Wallet)
    // -------------------------------------------------------------------------

    /// @notice Freezes the phone and revokes the active policy (e.g., lost/stolen phone).
    function freeze() external onlyRecoveryOwner {
        frozen = true;
        _revoke();
        emit AccountFrozen(msg.sender);
    }

    /// @notice Unfreezes the account after device recovery or rotation.
    function unfreeze() external onlyRecoveryOwner {
        frozen = false;
        emit AccountUnfrozen(msg.sender);
    }

    /// @notice Immediately sweeps native ETH to `to` without bundler dependency.
    function recoverNative(address payable to, uint256 amount) external nonReentrant onlyRecoveryOwner {
        if (to == address(0)) revert InvalidRecipient();
        if (amount == 0) revert ZeroAmount();
        if (amount > address(this).balance) {
            revert InsufficientBalance(amount, address(this).balance);
        }
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert EthTransferFailed();
        emit NativeRecovered(to, amount);
    }

    /// @notice Immediately sweeps ERC-20 tokens (including legacy USDT) to `to` without bundler dependency.
    function recoverErc20(address token, address to, uint256 amount) external nonReentrant onlyRecoveryOwner {
        if (to == address(0)) revert InvalidRecipient();
        if (amount == 0) revert ZeroAmount();
        SafeToken.safeTransfer(token, to, amount);
        emit Erc20Recovered(token, to, amount);
    }

    /// @notice Sweeps this account's EntryPoint gas deposit back to `to`.
    function recoverEntryPointDeposit(address payable to, uint256 amount) external nonReentrant onlyRecoveryOwner {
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
        pendingOwnerRotation = PendingOwnerRotation({newQx: newQx, newQy: newQy, executeAfter: executeAfter});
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

    /// @notice Only the recovery owner manages timelocked device rotations.
    function cancelOwnerRotation() external onlyRecoveryOwner {
        if (pendingOwnerRotation.executeAfter == 0) revert NoPendingRotation();
        delete pendingOwnerRotation;
        emit OwnerRotationCancelled(msg.sender);
    }

    /// @notice Step 1 of 2-step backup recovery owner transfer (prevents typo lockout; phone can never call).
    function proposeRecoveryOwner(address newRecoveryOwner) external onlyRecoveryOwner {
        if (
            newRecoveryOwner == address(0) || newRecoveryOwner == address(this) || newRecoveryOwner == ENTRY_POINT
                || newRecoveryOwner == recoveryOwner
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
        _revoke();
        delete pendingOwnerRotation;
        address old = recoveryOwner;
        recoveryOwner = pending;
        pendingRecoveryOwner = address(0);
        emit RecoveryOwnerTransferred(old, pending);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _verifyP256Signature(bytes32 digest, bytes calldata signature) private view returns (bool) {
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
        _revoke();
        bytes32 oldQx = ownerQx;
        bytes32 oldQy = ownerQy;
        ownerQx = newQx;
        ownerQy = newQy;
        delete pendingOwnerRotation;
        emit OwnerRotated(oldQx, oldQy, newQx, newQy);
    }
}
