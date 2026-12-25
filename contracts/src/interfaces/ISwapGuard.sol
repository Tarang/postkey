// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Parameters for standalone SwapGuard.executeGuardedSwap.
struct GuardedSwapParams {
    uint64 deadline;
    address tokenIn;
    address tokenOut;
    uint256 amountIn;
    uint256 maxSpend;
    uint256 minGain;
    address router;
    address allowanceTarget;
    bytes routerCalldata;
}

/// @notice Interface for Postkey's EIP-1153 transient-storage on-chain swap bodyguard.
interface ISwapGuard {
    function ENTRY_POINT() external view returns (address);
    function NATIVE_ETH() external view returns (address);

    function open(
        uint64 deadline,
        address tokenIn,
        address tokenOut,
        uint256 maxSpend,
        uint256 minGain
    ) external;

    function close(
        address router,
        address allowanceTarget
    ) external returns (uint256 spent, uint256 received);

    function executeGuardedSwap(
        GuardedSwapParams calldata params
    ) external payable returns (uint256 spent, uint256 received);

    function isGuardOpen(address account) external view returns (bool);
}
