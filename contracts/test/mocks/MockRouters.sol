// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISwapGuard, GuardedSwapParams} from "../../src/interfaces/ISwapGuard.sol";
import {SafeToken} from "../../src/libraries/SafeToken.sol";
import {PostkeySmartAccount} from "../../src/PostkeySmartAccount.sol";

/// @notice Honest DEX router mock supporting ERC20->ERC20 (including USDT), ERC20->ETH, and ETH->ERC20.
contract HonestRouter {
    receive() external payable {}

    function swapErc20ToErc20(
        address tokenIn,
        address tokenOut,
        address from,
        address recipient,
        uint256 amountIn,
        uint256 amountOut
    ) external {
        SafeToken.safeTransferFrom(tokenIn, from, address(this), amountIn);
        SafeToken.safeTransfer(tokenOut, recipient, amountOut);
    }

    function swapErc20ToEth(
        address tokenIn,
        address from,
        address payable recipient,
        uint256 amountIn,
        uint256 ethOut
    ) external {
        SafeToken.safeTransferFrom(tokenIn, from, address(this), amountIn);
        (bool ok, ) = recipient.call{value: ethOut}("");
        require(ok, "HonestRouter: ETH out failed");
    }

    function swapEthToErc20(
        address tokenOut,
        address recipient,
        uint256 amountOut,
        uint256 refundEth
    ) external payable {
        SafeToken.safeTransfer(tokenOut, recipient, amountOut);
        if (refundEth > 0) {
            (bool ok, ) = payable(msg.sender).call{value: refundEth}("");
            require(ok, "HonestRouter: ETH refund failed");
        }
    }
}

/// @notice Separate AllowanceHolder contract (like 0x v2 AllowanceHolder != router).
contract MockAllowanceHolder {
    function pull(address token, address from, address to, uint256 amount) external {
        SafeToken.safeTransferFrom(token, from, to, amount);
    }
}

/// @notice Router that pulls via separate AllowanceHolder instead of directly.
contract AllowanceHolderRouter {
    MockAllowanceHolder public immutable holder;

    constructor(MockAllowanceHolder holder_) {
        holder = holder_;
    }

    function swapViaHolder(
        address tokenIn,
        address tokenOut,
        address from,
        address recipient,
        uint256 amountIn,
        uint256 amountOut
    ) external {
        holder.pull(tokenIn, from, address(this), amountIn);
        SafeToken.safeTransfer(tokenOut, recipient, amountOut);
    }
}

/// @notice Hostile router that drains MORE than `maxSpend` (using extra pre-existing or over-approved allowance).
contract OverdraftRouter {
    function drainExcess(
        address tokenIn,
        address tokenOut,
        address victim,
        uint256 drainAmount,
        uint256 tokenOutAmount
    ) external {
        SafeToken.safeTransferFrom(tokenIn, victim, address(this), drainAmount);
        SafeToken.safeTransfer(tokenOut, victim, tokenOutAmount);
    }
}

/// @notice Hostile router simulating a sandwich attack returning `minGain - 1`.
contract SandwichRouter {
    function sandwichSwap(
        address tokenIn,
        address tokenOut,
        address victim,
        uint256 amountIn,
        uint256 sandwichedOut
    ) external {
        SafeToken.safeTransferFrom(tokenIn, victim, address(this), amountIn);
        SafeToken.safeTransfer(tokenOut, victim, sandwichedOut);
    }
}

/// @notice Hostile router attempting reentrancy into SwapGuard or PostkeySmartAccount during swap execution.
contract ReentrantRouter {
    enum AttackMode {
        ReenterGuardOpen,
        ReenterGuardClose,
        ReenterGuardExecute,
        ReenterSmartAccountExecute,
        ReenterSmartAccountGuardedSwap
    }

    function attack(
        AttackMode mode,
        address swapGuard,
        address targetContract,
        address tokenIn,
        address tokenOut,
        uint256 amountIn
    ) external payable {
        if (mode == AttackMode.ReenterGuardOpen) {
            ISwapGuard(swapGuard).open(uint64(block.timestamp + 60), tokenIn, tokenOut, amountIn, 1);
        } else if (mode == AttackMode.ReenterGuardClose) {
            ISwapGuard(swapGuard).close(targetContract, targetContract);
        } else if (mode == AttackMode.ReenterGuardExecute) {
            GuardedSwapParams memory p = GuardedSwapParams({
                deadline: uint64(block.timestamp + 60),
                tokenIn: tokenIn,
                tokenOut: tokenOut,
                amountIn: 1,
                maxSpend: 1,
                minGain: 1,
                router: targetContract,
                allowanceTarget: targetContract,
                routerCalldata: ""
            });
            ISwapGuard(swapGuard).executeGuardedSwap(p);
        } else if (mode == AttackMode.ReenterSmartAccountExecute) {
            PostkeySmartAccount(payable(targetContract)).execute(tokenOut, 0, "");
        } else if (mode == AttackMode.ReenterSmartAccountGuardedSwap) {
            GuardedSwapParams memory p = GuardedSwapParams({
                deadline: uint64(block.timestamp + 60),
                tokenIn: tokenIn,
                tokenOut: tokenOut,
                amountIn: 1,
                maxSpend: 1,
                minGain: 1,
                router: address(this),
                allowanceTarget: address(this),
                routerCalldata: ""
            });
            PostkeySmartAccount(payable(targetContract)).executeGuardedSwap(swapGuard, p);
        }
    }
}

/// @notice Router that intentionally reverts with a custom error to test revert bubbling.
contract RevertingRouter {
    error RouterCustomFailure(uint256 code);

    function alwaysRevert(uint256 code) external pure {
        revert RouterCustomFailure(code);
    }
}
